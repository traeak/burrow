//! A disk store (docs/disk.md): formatting it, and writing and reading
//! records in its log. Step 1 of the design: no checkpoints or recovery
//! yet, so a store opened again starts empty.
//!
//! Locks: `write_lock` (one writer), then `lock` (the index, the write
//! order and the head; held for no I/O). Readers take `lock` only to copy
//! an entry, and check `oldest_live` (an atomic) after every read.

const std = @import("std");
const Io = std.Io;
const format = @import("format.zig");
const Meta = @import("meta.zig").Meta;

const block = format.block;
const Header = format.Header;
const Superblock = format.Superblock;

/// Bytes at the start of a file or device that must be zero for burrow
/// to format it without `force`: past the superblocks file systems and
/// volume managers keep there (btrfs's is at 64 KiB).
pub const probe_len = 1024 * 1024;

pub const FormatOptions = struct {
    /// What the index is sized for: the store holds at most
    /// `size / avg_object_bytes` objects.
    avg_object_bytes: u64 = 64 * 1024,
    /// Format over whatever is there.
    force: bool = false,
};

pub const FormatError = error{
    /// Something is there already: a burrow store, an ATS span, a file
    /// system, anything not zero.
    NotEmpty,
    AlreadyABurrowStore,
} || std.mem.Allocator.Error || Superblock.Error || Io.File.OpenError || Io.File.ReadPositionalError || Io.File.WritePositionalError || Io.File.SetLengthError || Io.File.LengthError || Io.File.SyncError;

/// Makes a store of `size` bytes at `path` (a file, created if missing).
/// Refuses anything whose first `probe_len` bytes are not all zero unless
/// `opts.force`.
pub fn formatStore(io: Io, dir: Io.Dir, path: []const u8, size: u64, opts: FormatOptions) FormatError!Superblock {
    var id: format.StoreId = undefined;
    io.random(&id);
    const sb = try Superblock.layout(id, size, opts.avg_object_bytes);

    const file = dir.openFile(io, path, .{ .mode = .read_write }) catch |err| switch (err) {
        error.FileNotFound => try dir.createFile(io, path, .{ .read = true, .truncate = false, .exclusive = true }),
        else => |e| return e,
    };
    defer file.close(io);
    if (!opts.force) {
        const probe = try std.heap.page_allocator.alloc(u8, probe_len);
        defer std.heap.page_allocator.free(probe);
        const n = try file.readPositionalAll(io, probe, 0);
        if (n >= block) {
            if (Superblock.decode(probe[0..block])) |_| return error.AlreadyABurrowStore else |_| {}
        }
        for (probe[0..n]) |b| if (b != 0) return error.NotEmpty;
    }
    if (try file.length(io) < size) try file.setLength(io, size);

    var b: [block]u8 align(block) = @splat(0);
    // The first block of each checkpoint and of the log: nothing there
    // may pass for one of ours.
    try file.writePositionalAll(io, &b, sb.checkpoint_a);
    try file.writePositionalAll(io, &b, sb.checkpoint_b);
    try file.writePositionalAll(io, &b, sb.log_start);
    try file.sync(io);
    sb.encode(&b);
    try file.writePositionalAll(io, &b, 0);
    try file.sync(io);
    return sb;
}

pub const KeyHash = u128;

pub fn keyHash(key: []const u8) KeyHash {
    var d: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash(key, &d, .{});
    return std.mem.readInt(u128, d[0..16], .little);
}

/// An index entry: the newest record of a key.
const Entry = struct {
    seq: u64,
    /// Byte offset of the record in the store.
    off: u64,
    len: u64,
};

/// A record in the log, in write order.
const Live = struct {
    seq: u64,
    off: u64,
    hash: KeyHash,
};

/// Test hooks (`*_FAULT` and `*_PAUSE` in the design's checks).
pub const Hooks = struct {
    /// Readers skip the check after reading (a negative control).
    skip_recheck: bool = false,
    /// Readers skip the header CRC and key checks (a negative control).
    skip_header_check: bool = false,
    /// The writer moves `oldest_live` after writing, not before (a
    /// negative control for the write limit).
    late_write_limit: bool = false,
    /// Called after a record is written and before it is filed.
    after_write: ?Callback = null,

    pub const Callback = struct {
        ctx: *anyopaque,
        f: *const fn (ctx: *anyopaque) void,
    };
};

pub const Store = struct {
    gpa: std.mem.Allocator,
    io: Io,
    file: Io.File,
    sb: Superblock,

    write_lock: Io.Mutex = .init,
    lock: Io.Mutex = .init,
    index: std.AutoHashMapUnmanaged(KeyHash, Entry) = .empty,
    /// Every record from the oldest live one on, in write order:
    /// `order.items[front..]`.
    order: std.ArrayList(Live) = .empty,
    front: usize = 0,
    /// Where the next record goes.
    head: u64,
    next_seq: u64 = 1,
    /// Records with a lower seq may have been overwritten: the write limit,
    /// moved before the writer overwrites them.
    oldest_live: std.atomic.Value(u64) = .init(1),
    /// Records found damaged, and dropped.
    corrupt: std.atomic.Value(u64) = .init(0),
    hooks: Hooks = .{},

    pub const OpenError = error{ OutOfMemory, Truncated } || Superblock.DecodeError || Io.File.OpenError || Io.File.ReadPositionalError;

    /// Opens the store at `path`. Refuses anything that is not one.
    pub fn open(gpa: std.mem.Allocator, io: Io, dir: Io.Dir, path: []const u8) OpenError!Store {
        const file = try dir.openFile(io, path, .{ .mode = .read_write });
        errdefer file.close(io);
        var b: [block]u8 = undefined;
        if (try file.readPositionalAll(io, &b, 0) != block) return error.NotABurrowStore;
        const sb = try Superblock.decode(&b);
        return .{ .gpa = gpa, .io = io, .file = file, .sb = sb, .head = sb.log_start };
    }

    pub fn close(s: *Store) void {
        s.index.deinit(s.gpa);
        s.order.deinit(s.gpa);
        s.file.close(s.io);
    }

    /// Records in the index.
    pub fn count(s: *Store) usize {
        s.lock.lockUncancelable(s.io);
        defer s.lock.unlock(s.io);
        return s.index.count();
    }

    // ------------------------------------------------------------ writing

    pub const PutError = error{ TooLarge, OutOfMemory } || Io.File.WritePositionalError;

    /// Writes `key`'s object at the head, replacing any older record of
    /// it. Returns its seq. One writer at a time.
    pub fn put(s: *Store, key: []const u8, meta: Meta, body: []const u8) PutError!u64 {
        const meta_bytes = try meta.encode(s.gpa);
        defer s.gpa.free(meta_bytes);
        s.write_lock.lockUncancelable(s.io);
        defer s.write_lock.unlock(s.io);

        const probe: Header = .{ .kind = .object, .store_id = s.sb.store_id, .seq = 0, .key_len = @intCast(key.len), .meta_len = @intCast(meta_bytes.len), .body_len = body.len };
        const n = probe.recordLen();
        // Half a lap at most: a record must leave room for others.
        if (n > s.sb.logLen() / 2) return error.TooLarge;
        if (s.head + n > s.sb.log_end) try s.wrap();

        const seq = s.next_seq;
        var h = probe;
        h.seq = seq;
        const rec = try format.buildRecord(s.gpa, h, key, meta_bytes, body);
        defer s.gpa.free(rec);
        try s.writeAt(rec, seq);
        {
            s.lock.lockUncancelable(s.io);
            defer s.lock.unlock(s.io);
            const hash = keyHash(key);
            try s.order.append(s.gpa, .{ .seq = seq, .off = s.head, .hash = hash });
            try s.index.put(s.gpa, hash, .{ .seq = seq, .off = s.head, .len = n });
            s.head += n;
            s.next_seq = seq + 1;
        }
        return seq;
    }

    /// The write limit, then the write: the records `rec` overwrites (and
    /// any over the index's size) leave the index, and `oldest_live` moves
    /// past them, before a byte of it is written.
    fn writeAt(s: *Store, rec: []const u8, seq: u64) !void {
        if (!s.hooks.late_write_limit) s.limit(s.head, s.head + rec.len, seq);
        try s.file.writePositionalAll(s.io, rec, s.head);
        if (s.hooks.after_write) |cb| cb.f(cb.ctx);
        if (s.hooks.late_write_limit) s.limit(s.head, s.head + rec.len, seq);
    }

    /// Drops the records starting in `[from, to)` and, past the index's
    /// size, the oldest; then `oldest_live` is the oldest left, or `seq`.
    fn limit(s: *Store, from: u64, to: u64, seq: u64) void {
        s.lock.lockUncancelable(s.io);
        defer s.lock.unlock(s.io);
        while (s.front < s.order.items.len) {
            const f = s.order.items[s.front];
            const in_range = f.off >= from and f.off < to;
            const over = s.order.items.len - s.front >= s.sb.max_entries;
            if (!in_range and !over) break;
            if (s.index.get(f.hash)) |e| if (e.seq == f.seq) {
                _ = s.index.remove(f.hash);
            };
            s.front += 1;
        }
        // Keep the list from growing without end.
        if (s.front > 1024 and s.front * 2 > s.order.items.len) {
            const rest = s.order.items.len - s.front;
            std.mem.copyForwards(Live, s.order.items[0..rest], s.order.items[s.front..]);
            s.order.shrinkRetainingCapacity(rest);
            s.front = 0;
        }
        const oldest = if (s.front < s.order.items.len) s.order.items[s.front].seq else seq;
        s.oldest_live.store(oldest, .release);
    }

    /// The end of the log: a `pad` record says the rest is skipped (none
    /// when the last record ended at `log_end`), the records there are
    /// dropped, and the head goes back to the start.
    fn wrap(s: *Store) !void {
        if (s.head == s.sb.log_end) {
            s.lock.lockUncancelable(s.io);
            defer s.lock.unlock(s.io);
            s.head = s.sb.log_start;
            return;
        }
        const seq = s.next_seq;
        s.limit(s.head, s.sb.log_end, seq);
        var b: [block]u8 align(block) = @splat(0);
        var h: Header = .{ .kind = .pad, .store_id = s.sb.store_id, .seq = seq, .key_len = 0, .meta_len = 0, .body_len = 0 };
        h.header_crc = format.headerCrc(h, "", "");
        h.encode(b[0..format.header_len]);
        try s.file.writePositionalAll(s.io, &b, s.head);
        s.lock.lockUncancelable(s.io);
        defer s.lock.unlock(s.io);
        s.head = s.sb.log_start;
        s.next_seq = seq + 1;
    }

    // ------------------------------------------------------------ reading

    /// Whether the record `seq` can still be trusted: the writer has not
    /// reached it. Checked after every read.
    pub fn stillValid(s: *const Store, seq: u64) bool {
        if (s.hooks.skip_recheck) return true;
        return seq >= s.oldest_live.load(.acquire);
    }

    pub const Found = struct {
        seq: u64,
        hash: KeyHash,
        meta: Meta,
        /// Where the body starts in the store, and its length and CRC.
        body_off: u64,
        body_len: u64,
        body_crc: u32,
    };

    pub const GetError = error{OutOfMemory} || Io.File.ReadPositionalError;

    /// `key`'s object, or null: not stored, overwritten, or found damaged
    /// (then dropped). Metadata strings are allocated with `arena`.
    pub fn get(s: *Store, arena: std.mem.Allocator, key: []const u8) GetError!?Found {
        const hash = keyHash(key);
        const e = blk: {
            s.lock.lockUncancelable(s.io);
            defer s.lock.unlock(s.io);
            break :blk s.index.get(hash) orelse return null;
        };
        // Header, key and metadata: usually within the first read.
        var buf = try arena.alloc(u8, @intCast(@min(e.len, 16 * 1024)));
        var got = try s.file.readPositionalAll(s.io, buf, e.off);
        var h: Header = undefined;
        var retried = false;
        while (true) {
            if (!s.stillValid(e.seq)) return null;
            // Less than a header: the store ends early.
            if (got < format.header_len) return s.damaged(hash, e.seq);
            h = s.checkPrefix(buf[0..got]) catch |err| switch (err) {
                error.Short => {
                    // Read again, once, as long as the header says.
                    const want = Header.decode(buf[0..format.header_len]) catch return s.damaged(hash, e.seq);
                    if (retried or want.prefixLen() > e.len) return s.damaged(hash, e.seq);
                    retried = true;
                    buf = try arena.alloc(u8, @intCast(want.prefixLen()));
                    got = try s.file.readPositionalAll(s.io, buf, e.off);
                    continue;
                },
                else => return s.damaged(hash, e.seq),
            };
            break;
        }
        const k = buf[format.header_len..][0..h.key_len];
        if (!s.hooks.skip_header_check) {
            if (h.seq != e.seq or h.kind != .object or !std.mem.eql(u8, k, key) or h.recordLen() != e.len) return s.damaged(hash, e.seq);
        }
        const meta_bytes = buf[format.header_len + h.key_len ..][0..h.meta_len];
        const meta = Meta.decode(arena, meta_bytes) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => return s.damaged(hash, e.seq),
        };
        return .{
            .seq = e.seq,
            .hash = hash,
            .meta = meta,
            .body_off = e.off + h.prefixLen(),
            .body_len = h.body_len,
            .body_crc = h.body_crc,
        };
    }

    fn checkPrefix(s: *const Store, b: []const u8) !Header {
        if (!s.hooks.skip_header_check) return format.checkPrefix(b, s.sb.store_id);
        if (b.len < format.header_len) return error.Short;
        const h = try Header.decode(b[0..format.header_len]);
        if (b.len < h.prefixLen()) return error.Short;
        return h;
    }

    /// A record that failed its checks while still valid: dropped from the
    /// index (if it is still the key's), counted, and a miss.
    fn damaged(s: *Store, hash: KeyHash, seq: u64) ?Found {
        s.dropIfSeq(hash, seq);
        _ = s.corrupt.fetchAdd(1, .monotonic);
        return null;
    }

    fn dropIfSeq(s: *Store, hash: KeyHash, seq: u64) void {
        s.lock.lockUncancelable(s.io);
        defer s.lock.unlock(s.io);
        if (s.index.get(hash)) |e| if (e.seq == seq) {
            _ = s.index.remove(hash);
        };
    }

    /// Reads a found object's body, in pieces as the caller sends it.
    pub fn bodyReader(s: *Store, f: Found) BodyReader {
        return .{ .store = s, .seq = f.seq, .hash = f.hash, .at = f.body_off, .end = f.body_off + f.body_len, .want_crc = f.body_crc };
    }
};

pub const BodyReader = struct {
    store: *Store,
    seq: u64,
    hash: KeyHash,
    at: u64,
    end: u64,
    crc: format.Crc = .init(),
    want_crc: u32,

    pub const Error = error{
        /// The writer reached the record while it was read: what was read
        /// may be another record's bytes. Nothing more can be sent.
        Overwritten,
        /// The body's CRC does not match (found at its end).
        BodyCorrupt,
        Truncated,
    } || Io.File.ReadPositionalError;

    pub fn remaining(r: *const BodyReader) u64 {
        return r.end - r.at;
    }

    /// Fills up to `dest.len` bytes; 0 at the end.
    pub fn read(r: *BodyReader, dest: []u8) Error!usize {
        if (r.at == r.end or dest.len == 0) return 0;
        const n: usize = @intCast(@min(dest.len, r.end - r.at));
        const got = try r.store.file.readPositionalAll(r.store.io, dest[0..n], r.at);
        if (!r.store.stillValid(r.seq)) return error.Overwritten;
        if (got != n) return error.Truncated;
        r.crc.update(dest[0..n]);
        r.at += n;
        if (r.at == r.end and r.crc.final() != r.want_crc and !r.store.hooks.skip_header_check) {
            r.store.dropIfSeq(r.hash, r.seq);
            _ = r.store.corrupt.fetchAdd(1, .monotonic);
            return error.BodyCorrupt;
        }
        return n;
    }
};

// ---------------------------------------------------------------- tests

const testing = std.testing;

const T = struct {
    tmp: testing.TmpDir,
    store: Store,

    fn init(size: u64, avg: u64) !T {
        var tmp = testing.tmpDir(.{});
        errdefer tmp.cleanup();
        _ = try formatStore(testing.io, tmp.dir, "store", size, .{ .avg_object_bytes = avg });
        return .{ .tmp = tmp, .store = try Store.open(testing.allocator, testing.io, tmp.dir, "store") };
    }

    fn deinit(t: *T) void {
        t.store.close();
        t.tmp.cleanup();
    }
};

fn testMeta(code: u16) Meta {
    return .{ .code = code, .origin_code = code, .storable = true, .request_time = 1, .response_time = 2, .proxy = "p", .req_fields = &.{}, .resp_fields = &.{.{ .name = "Content-Type", .value = "text/plain" }} };
}

fn readAll(gpa: std.mem.Allocator, r: *BodyReader) ![]u8 {
    const out = try gpa.alloc(u8, @intCast(r.remaining()));
    errdefer gpa.free(out);
    var at: usize = 0;
    while (at < out.len) {
        const n = try r.read(out[at..@min(out.len, at + 5000)]);
        if (n == 0) break;
        at += n;
    }
    return out;
}

test "format refuses what is there, and open refuses what is not a store" {
    const io = testing.io;
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    // Something written at the start: refused, left as it was.
    {
        const f = try tmp.dir.createFile(io, "used", .{});
        defer f.close(io);
        try f.writePositionalAll(io, "\x01\x02", 200);
        try f.setLength(io, 4 << 20);
    }
    try testing.expectError(error.NotEmpty, formatStore(io, tmp.dir, "used", 4 << 20, .{}));
    try testing.expectError(error.NotABurrowStore, Store.open(testing.allocator, io, tmp.dir, "used"));
    // A store: formatting it again is refused too.
    _ = try formatStore(io, tmp.dir, "s", 4 << 20, .{});
    try testing.expectError(error.AlreadyABurrowStore, formatStore(io, tmp.dir, "s", 4 << 20, .{}));
    // Unless forced.
    _ = try formatStore(io, tmp.dir, "used", 4 << 20, .{ .force = true });
    var s = try Store.open(testing.allocator, io, tmp.dir, "used");
    s.close();
}

test "objects read back, the newest of a key" {
    var t = try T.init(4 << 20, 4096);
    defer t.deinit();
    const gpa = testing.allocator;
    var arena_state: std.heap.ArenaAllocator = .init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    _ = try t.store.put("GET http://a/1", testMeta(200), "first");
    const nine_k: [9000]u8 = @splat('x');
    _ = try t.store.put("GET http://a/2", testMeta(203), &nine_k);
    _ = try t.store.put("GET http://a/1", testMeta(200), "second");
    const f = (try t.store.get(arena, "GET http://a/1")).?;
    var r = t.store.bodyReader(f);
    const b = try readAll(gpa, &r);
    defer gpa.free(b);
    try testing.expectEqualStrings("second", b);
    const g = (try t.store.get(arena, "GET http://a/2")).?;
    try testing.expectEqual(203, g.meta.code);
    try testing.expectEqualStrings("text/plain", g.meta.resp_fields[0].value);
    try testing.expectEqual(null, try t.store.get(arena, "GET http://a/3"));
}

// The model: the last body stored under each key, and every store in
// order with its record's length. A hit must be the key's newest; a key
// whose newest store is among the recent ones that fit in a lap less the
// largest record (and the index's size) must be a hit.
test "random stores against the model" {
    var t = try T.init(2 << 20, 4096);
    defer t.deinit();
    const gpa = testing.allocator;
    var arena_state: std.heap.ArenaAllocator = .init(gpa);
    defer arena_state.deinit();
    var prng: std.Random.DefaultPrng = .init(0x5eed);
    const rand = prng.random();

    const keys = 60;
    var latest: [keys]?[]u8 = @splat(null);
    defer for (latest) |l| if (l) |b| gpa.free(b);
    const Stored = struct { key: usize, len: u64 };
    var history: std.ArrayList(Stored) = .empty;
    defer history.deinit(gpa);
    const lap = t.store.sb.logLen();
    const max_record = format.alignUp(64 * 1024 + 1024, block);
    var hits: usize = 0;

    for (0..3000) |step| {
        const k = rand.uintLessThan(usize, keys);
        var key_buf: [32]u8 = undefined;
        const key = try std.fmt.bufPrint(&key_buf, "GET http://m/{d}", .{k});
        if (rand.boolean() or latest[k] == null) {
            const len = rand.uintLessThan(usize, 64 * 1024);
            const b = try gpa.alloc(u8, len);
            rand.bytes(b);
            const m = testMeta(200);
            const meta_len = m.encodedLen();
            _ = try t.store.put(key, m, b);
            if (latest[k]) |old| gpa.free(old);
            latest[k] = b;
            try history.append(gpa, .{ .key = k, .len = (Header{ .kind = .object, .store_id = undefined, .seq = 0, .key_len = @intCast(key.len), .meta_len = @intCast(meta_len), .body_len = len }).recordLen() });
        }
        // Every key: a hit is the newest; recent ones must hit.
        if (step % 50 != 0) continue;
        var must: [keys]bool = @splat(false);
        var room: u64 = lap - max_record - block;
        var n: usize = 0;
        var i = history.items.len;
        while (i > 0 and n + 1 < t.store.sb.max_entries) {
            i -= 1;
            const h = history.items[i];
            if (h.len > room) break;
            room -= h.len;
            n += 1;
            // Only the key's newest store counts.
            var newer = false;
            for (history.items[i + 1 ..]) |later| if (later.key == h.key) {
                newer = true;
                break;
            };
            if (!newer) must[h.key] = true;
        }
        for (0..keys) |kk| {
            _ = arena_state.reset(.retain_capacity);
            const kkey = try std.fmt.bufPrint(&key_buf, "GET http://m/{d}", .{kk});
            const f = try t.store.get(arena_state.allocator(), kkey) orelse {
                try testing.expect(!must[kk]);
                continue;
            };
            var r = t.store.bodyReader(f);
            const b = try readAll(gpa, &r);
            defer gpa.free(b);
            try testing.expectEqualSlices(u8, latest[kk].?, b);
            hits += 1;
        }
    }
    try testing.expect(hits > 1000);
    try testing.expectEqual(0, t.store.corrupt.load(.monotonic));
    // Nothing was written past the store.
    try testing.expectEqual(2 << 20, try t.store.file.length(testing.io));
}

/// A large object being read while the writer laps it.
fn lapWhileReading(hooks: Hooks) !union(enum) { overwritten, other_bytes: usize, same } {
    var t = try T.init(2 << 20, 4096);
    defer t.deinit();
    t.store.hooks = hooks;
    const gpa = testing.allocator;
    var arena_state: std.heap.ArenaAllocator = .init(gpa);
    defer arena_state.deinit();
    const big = try gpa.alloc(u8, 300 * 1024);
    defer gpa.free(big);
    @memset(big, 'A');
    _ = try t.store.put("GET http://big", testMeta(200), big);
    const f = (try t.store.get(arena_state.allocator(), "GET http://big")).?;
    var r = t.store.bodyReader(f);
    var chunk: [4096]u8 = undefined;
    _ = try r.read(&chunk);
    // Stores until the writer is past the whole object.
    const filler = try gpa.alloc(u8, 100 * 1024);
    defer gpa.free(filler);
    @memset(filler, 'B');
    var i: usize = 0;
    while (t.store.get(arena_state.allocator(), "GET http://big") catch null) |_| : (i += 1) {
        var key_buf: [32]u8 = undefined;
        _ = try t.store.put(try std.fmt.bufPrint(&key_buf, "GET http://f/{d}", .{i}), testMeta(200), filler);
    }
    // And a little more, over the object's body.
    for (0..6) |j| {
        var key_buf: [32]u8 = undefined;
        _ = try t.store.put(try std.fmt.bufPrint(&key_buf, "GET http://g/{d}", .{j}), testMeta(200), filler);
    }
    // What a client would be sent, until an error ends it.
    var other: usize = 0;
    while (true) {
        const n = r.read(&chunk) catch |err| switch (err) {
            error.Overwritten => return .overwritten,
            // At the end, after every byte was sent.
            error.BodyCorrupt => break,
            else => return err,
        };
        if (n == 0) break;
        other += std.mem.count(u8, chunk[0..n], "B");
    }
    return if (other != 0) .{ .other_bytes = other } else .same;
}

test "a read the writer laps is cut short, never other bytes" {
    try testing.expectEqual(.overwritten, try lapWhileReading(.{}));
    // Negative control: without the check after reading, the writer's
    // bytes are read as the object's.
    const control = try lapWhileReading(.{ .skip_recheck = true });
    try testing.expect(control == .other_bytes);
}

/// A reader reads during the write that overwrites its record (from the
/// `after_write` hook: the bytes are new, the record not yet filed).
const MidWrite = struct {
    reader: ?*BodyReader = null,
    result: ?BodyReader.Error!usize = null,
    buf: [4096]u8 = undefined,

    fn hook(ctx: *anyopaque) void {
        const m: *MidWrite = @ptrCast(@alignCast(ctx));
        const r = m.reader orelse return;
        if (m.result != null) return;
        // Only once the write has reached the reader's place.
        if (r.store.head > r.at or r.store.head + 300 * 1024 <= r.at) return;
        m.result = r.read(&m.buf);
    }
};

fn readDuringWrite(late_limit: bool) !?BodyReader.Error!usize {
    var t = try T.init(2 << 20, 4096);
    defer t.deinit();
    const gpa = testing.allocator;
    var arena_state: std.heap.ArenaAllocator = .init(gpa);
    defer arena_state.deinit();
    const filler = try gpa.alloc(u8, 100 * 1024);
    defer gpa.free(filler);
    @memset(filler, 'B');
    // The object first, then stores up to just before it on the next lap.
    _ = try t.store.put("GET http://obj", testMeta(200), filler[0 .. 50 * 1024]);
    const f = (try t.store.get(arena_state.allocator(), "GET http://obj")).?;
    var r = t.store.bodyReader(f);
    var mid: MidWrite = .{ .reader = &r };
    t.store.hooks = .{ .late_write_limit = late_limit, .after_write = .{ .ctx = &mid, .f = MidWrite.hook } };
    var i: usize = 0;
    while (mid.result == null and i < 100) : (i += 1) {
        var key_buf: [32]u8 = undefined;
        _ = try t.store.put(try std.fmt.bufPrint(&key_buf, "GET http://f/{d}", .{i}), testMeta(200), filler);
    }
    return mid.result;
}

test "a read during the write over it fails: the write limit comes first" {
    const got = (try readDuringWrite(false)) orelse return error.NeverOverlapped;
    try testing.expectError(error.Overwritten, got);
    // Negative control: with the limit moved after the write, the read
    // during it passes, with the writer's bytes.
    const control = (try readDuringWrite(true)) orelse return error.NeverOverlapped;
    _ = try control;
}

test "an index entry is only a hint: the record must agree" {
    for ([_]bool{ false, true }) |control| {
        var t = try T.init(4 << 20, 4096);
        defer t.deinit();
        var arena_state: std.heap.ArenaAllocator = .init(testing.allocator);
        defer arena_state.deinit();
        const arena = arena_state.allocator();
        t.store.hooks.skip_header_check = control;
        _ = try t.store.put("GET http://h/a", testMeta(200), "body a");
        _ = try t.store.put("GET http://h/b", testMeta(404), "body b");
        const ha = keyHash("GET http://h/a");
        const a = t.store.index.get(ha).?;
        const b = t.store.index.get(keyHash("GET http://h/b")).?;
        const planted = [_]Entry{
            // Another key's record.
            b,
            // The right record, but not the seq the index expects (as a
            // record of an earlier lap would be).
            .{ .seq = a.seq + 7, .off = a.off, .len = a.len },
            // The right record and seq, the wrong length.
            .{ .seq = a.seq, .off = a.off, .len = a.len + block },
        };
        var served: usize = 0;
        for (planted) |e| {
            try t.store.index.put(testing.allocator, ha, e);
            if (try t.store.get(arena, "GET http://h/a")) |_| served += 1;
        }
        // Without the checks, each is served as /h/a.
        try testing.expectEqual(if (control) planted.len else 0, served);
    }
}

test "damaged records are dropped, never served" {
    const io = testing.io;
    for ([_]bool{ false, true }) |control| {
        var t = try T.init(4 << 20, 4096);
        defer t.deinit();
        const gpa = testing.allocator;
        var arena_state: std.heap.ArenaAllocator = .init(gpa);
        defer arena_state.deinit();
        const arena = arena_state.allocator();
        t.store.hooks.skip_header_check = control;
        _ = try t.store.put("GET http://d/meta", testMeta(200), "body one");
        _ = try t.store.put("GET http://d/body", testMeta(200), "body two");
        const fm = (try t.store.get(arena, "GET http://d/meta")).?;
        const fb = (try t.store.get(arena, "GET http://d/body")).?;
        // A byte of the first's metadata (its proxy, "p"), and of the
        // second's body.
        try t.store.file.writePositionalAll(io, "q", fm.body_off - fm.meta.encodedLen() + 1 + 2 + 2 + 1 + 8 + 8 + 4);
        try t.store.file.writePositionalAll(io, "X", fb.body_off);
        const m = try t.store.get(arena, "GET http://d/meta");
        const b = (try t.store.get(arena, "GET http://d/body")).?;
        var r = t.store.bodyReader(b);
        const got = readAll(gpa, &r);
        if (!control) {
            try testing.expectEqual(null, m);
            try testing.expectError(error.BodyCorrupt, got);
            try testing.expectEqual(2, t.store.corrupt.load(.monotonic));
            try testing.expectEqual(null, try t.store.get(arena, "GET http://d/body"));
        } else {
            // Without the checks, the damage is served.
            try testing.expectEqualStrings("q", m.?.meta.proxy);
            const bytes = try got;
            defer gpa.free(bytes);
            try testing.expectEqualStrings("Xody two", bytes);
        }
    }
}
