//! A disk store (docs/disk.md): formatting it, writing and reading records
//! in its log, checkpoints, and recovery when it is opened.
//!
//! Locks, in this order: `write_lock` (one writer), `ckpt_lock` (one
//! checkpoint at a time; the writer takes it to write one before its head
//! passes the last one's), then `lock` (the index, the write order, the
//! head; held for no I/O). Readers take `lock` only to copy an entry, and
//! check `pos_limit` (an atomic) after every read.

const std = @import("std");
const builtin = @import("builtin");
const Io = std.Io;
const format = @import("format.zig");
const Meta = @import("meta.zig").Meta;

const block = format.block;
const Header = format.Header;
const table_mod = @import("table.zig");
const Table = table_mod.Table;
const Superblock = format.Superblock;

/// Bytes at the start of a file or device that must be zero for burrow
/// to format it without `force`: past the superblocks file systems and
/// volume managers keep there (btrfs's is at 64 KiB).
pub const probe_len = 1024 * 1024;

/// The most a record's key and metadata may take: replay reads that much
/// before it can check a header's CRC.
pub const max_prefix = 1024 * 1024;

pub const FormatOptions = struct {
    /// What the index is sized for: the store holds at most
    /// `size / avg_object_bytes` objects.
    avg_object_bytes: u64 = 64 * 1024,
    /// Format over whatever is there.
    force: bool = false,
    /// The cache the store is for (`Superblock.label`): "" the default.
    label: []const u8 = "",
    /// The set to join (`Superblock.set_id`); null makes a new one.
    set_id: ?format.StoreId = null,
};

pub const FormatError = error{
    /// Something is there already: a burrow store, an ATS span, a file
    /// system, anything not zero.
    NotEmpty,
    AlreadyABurrowStore,
    /// A block device smaller than the size asked for.
    DeviceTooSmall,
    /// A size of 0 (the whole device) for a file.
    SizeNeeded,
} || LockError || std.mem.Allocator.Error || Superblock.Error || Io.File.OpenError || Io.File.ReadPositionalError || Io.File.WritePositionalError || Io.File.SetLengthError || Io.File.LengthError || Io.File.SyncError;

pub const LockError = error{
    /// Another process (a running burrow, a format) has the store open.
    InUse,
    /// Neither a regular file nor a block device.
    NotAFile,
    /// A block device something other than burrow has claimed: mounted,
    /// or part of a RAID or LVM volume (its exclusive open was refused).
    DeviceBusy,
} || Io.File.StatError || Io.File.LockError;

/// Opens `path` (a regular file, or a block device) for reading and
/// writing, locked against every other process that opens it this way.
fn openLocked(io: Io, dir: Io.Dir, path: []const u8, create: bool) !Io.File {
    const st: ?Io.File.Stat = dir.statFile(io, path, .{}) catch |err| switch (err) {
        error.FileNotFound => null,
        else => |e| return e,
    };
    if (st) |x| if (x.kind == .block_device) return openDevice(io, dir, path);
    const file = dir.openFile(io, path, .{ .mode = .read_write, .lock = .exclusive, .lock_nonblocking = true }) catch |err| switch (err) {
        error.WouldBlock => return error.InUse,
        error.FileNotFound => if (create)
            dir.createFile(io, path, .{ .read = true, .truncate = false, .exclusive = true, .lock = .exclusive, .lock_nonblocking = true }) catch |e| switch (e) {
                error.WouldBlock => return error.InUse,
                else => return e,
            }
        else
            return err,
        else => return err,
    };
    errdefer file.close(io);
    if ((try file.stat(io)).kind != .file) return error.NotAFile;
    return file;
}

/// A block device, opened exclusively (O_EXCL: the kernel refuses a
/// device that is mounted or otherwise claimed, and claims it against
/// them while open) and locked as a file is. The claim and the lock
/// belong to the open file description, so a burrow holding the store's
/// passed fd holds both.
fn openDevice(io: Io, dir: Io.Dir, path: []const u8) !Io.File {
    var busy_tries: u32 = 0;
    const fd = while (true) break std.posix.openat(dir.handle, path, .{ .ACCMODE = .RDWR, .EXCL = true, .CLOEXEC = true }, 0) catch |err| switch (err) {
        // Claimed: by burrow (the lock is held), or by the system. A
        // burrow that let it go between the two (one handing over as it
        // ends) leaves neither: tried again, briefly, before the device
        // is taken for the system's.
        error.DeviceBusy => {
            if (lockHeld(io, dir, path)) return error.InUse;
            busy_tries += 1;
            if (busy_tries == device_lock_tries) return error.DeviceBusy;
            try io.sleep(.fromMilliseconds(20), .awake);
            continue;
        },
        error.FileNotFound => return error.FileNotFound,
        error.AccessDenied => return error.AccessDenied,
        error.PermissionDenied => return error.PermissionDenied,
        error.NoDevice => return error.NoDevice,
        else => return error.Unexpected,
    };
    const file: Io.File = .{ .handle = fd, .flags = .{ .nonblocking = false } };
    errdefer file.close(io);
    // Exclusive open got, the lock held: not by a burrow (its open is
    // exclusive too, so ours would have been refused) but by udev, which
    // holds a shared lock while it probes a device after any process
    // closes it from writing: burrow's own close as it stops, a format.
    // Waited for briefly.
    var tries: u32 = 0;
    while (!try file.tryLock(io, .exclusive)) {
        tries += 1;
        if (tries == device_lock_tries) return error.InUse;
        try io.sleep(.fromMilliseconds(20), .awake);
    }
    return file;
}

/// How often a device's lock is tried, 20 ms apart, before `InUse`.
const device_lock_tries = 50;

/// Whether another open file description holds `path`'s lock.
pub fn lockHeld(io: Io, dir: Io.Dir, path: []const u8) bool {
    const f = dir.openFile(io, path, .{}) catch return false;
    defer f.close(io);
    const got = f.tryLock(io, .shared) catch return false;
    if (got) f.unlock(io);
    return !got;
}

/// A store's length: a file's, or a block device's (BLKGETSIZE64).
pub fn storeLength(io: Io, file: Io.File) !u64 {
    if ((try file.stat(io)).kind != .block_device) return file.length(io);
    const blkgetsize64 = 0x80081272; // _IOR(0x12, 114, u64)
    var n: u64 = 0;
    const rc = std.os.linux.ioctl(file.handle, blkgetsize64, @intFromPtr(&n));
    if (std.os.linux.errno(rc) != .SUCCESS) return error.Unexpected;
    return n;
}

/// Makes a store of `size` bytes at `path`: a file (created if missing,
/// and grown to `size`), or a block device (at least `size` bytes; 0 for
/// the whole device). Refuses anything whose first `probe_len` bytes are
/// not all zero unless `opts.force`.
pub fn formatStore(io: Io, dir: Io.Dir, path: []const u8, size: u64, opts: FormatOptions) FormatError!Superblock {
    const file = try openLocked(io, dir, path, true);
    defer file.close(io);
    const device = (try file.stat(io)).kind == .block_device;
    const have = if (device) try storeLength(io, file) else 0;
    const want = if (size != 0) size else if (device) have else return error.SizeNeeded;
    if (device and want > have) return error.DeviceTooSmall;

    var id: format.StoreId = undefined;
    io.random(&id);
    var sb = try Superblock.layout(id, want, opts.avg_object_bytes);
    try sb.setLabel(opts.label);
    if (opts.set_id) |set| sb.set_id = set else io.random(&sb.set_id);

    if (!opts.force) {
        const probe = try std.heap.page_allocator.alloc(u8, probe_len);
        defer std.heap.page_allocator.free(probe);
        const n = try file.readPositionalAll(io, probe, 0);
        if (n >= block) {
            if (Superblock.decode(probe[0..block])) |_| return error.AlreadyABurrowStore else |_| {}
        }
        for (probe[0..n]) |b| if (b != 0) return error.NotEmpty;
    }
    if (!device and try file.length(io) < want) try file.setLength(io, want);
    try writeFirstCheckpoint(io, file, sb);
    var b: [block]u8 align(block) = @splat(0);
    sb.encode(&b);
    try file.writePositionalAll(io, &b, 0);
    try file.sync(io);
    return sb;
}

/// The superblock of the store at `path`, read without opening the store
/// (a running burrow may have it open).
pub fn readSuperblock(io: Io, dir: Io.Dir, path: []const u8) (Superblock.DecodeError || Io.File.OpenError || Io.File.ReadPositionalError)!Superblock {
    const file = try dir.openFile(io, path, .{});
    defer file.close(io);
    var b: [block]u8 = undefined;
    if (try file.readPositionalAll(io, &b, 0) != block) return error.NotABurrowStore;
    return Superblock.decode(&b);
}

/// An empty checkpoint (generation 1) in A, nothing in B, and nothing at
/// the start of the log that could pass for a record; synced.
fn writeFirstCheckpoint(io: Io, file: Io.File, sb: Superblock) !void {
    var b: [block]u8 align(block) = @splat(0);
    try file.writePositionalAll(io, &b, sb.checkpoint_b);
    try file.writePositionalAll(io, &b, sb.log_start);
    const c: format.Checkpoint = .{ .store_id = sb.store_id, .gen = 1, .head = sb.log_start, .next_seq = 1, .count = 0, .entries_crc = format.Crc.hash("") };
    c.encode(b[0..format.checkpoint_header_len]);
    try file.writePositionalAll(io, &b, sb.checkpoint_a);
    try file.sync(io);
}

pub const KeyHash = u128;

pub fn keyHash(key: []const u8) KeyHash {
    var d: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash(key, &d, .{});
    return std.mem.readInt(u128, d[0..16], .little);
}

/// An index entry: the newest record of a key.
pub const Entry = struct {
    seq: u64,
    /// Byte offset of the record in the store.
    off: u64,
    len: u64,
    /// The record holding the body: this one, or for an update the
    /// earlier record of the key it refers to (whose eviction drops it).
    body_seq: u64,
    body_off: u64,
};

/// A key's entry as the table gives it (`Store.lookup`, `take`): its
/// record's offset, length (rounded up), position and the low bits of
/// its seq. An update's body is found from its header (`refOf`).
pub const Placed = table_mod.Entry;

/// Where a key's body is, for an update to refer to: the record (its seq,
/// position and offset), where the body starts, its length and CRC.
pub const BodyRef = struct {
    seq: u64,
    pos: u64,
    off: u64,
    at: u64,
    len: u64,
    crc: u32,
};

/// A record in the log, in write order.
const Live = struct {
    seq: u64,
    off: u64,
    hash: KeyHash,

    fn bySeq(_: void, a: Live, b: Live) bool {
        return a.seq < b.seq;
    }

    fn orderSeq(seq: u64, l: Live) std.math.Order {
        return std.math.order(seq, l.seq);
    }
};

/// The index: a key's hash to its entry, in maps by the hash's top bits
/// (a SHA-256's, so even), which an open fills on several threads, a map
/// to each (`Store.buildIndex`).
pub const Index = struct {
    pub const shard_bits = 6;
    pub const shards = 1 << shard_bits;
    pub const Map = std.AutoHashMapUnmanaged(KeyHash, Entry);

    maps: [shards]Map = @splat(.empty),
    /// Removes from each map since it was last rehashed: at most that many
    /// tombstones (an insert may reuse one). A std hash map leaves one
    /// where a key is removed and never clears them on its own, so a
    /// full store's steady evictions would use up its free slots, and a
    /// missing key's lookup (every miss) would walk the whole map.
    removed: [shards]u32 = @splat(0),

    pub fn shardOf(h: KeyHash) usize {
        return @intCast(h >> (128 - shard_bits));
    }

    pub fn deinit(x: *Index, gpa: std.mem.Allocator) void {
        for (&x.maps) |*m| m.deinit(gpa);
    }

    pub fn count(x: *const Index) usize {
        var n: usize = 0;
        for (&x.maps) |*m| n += m.count();
        return n;
    }

    /// What the maps' slots take, used or not: a key, an entry and a
    /// control byte each (a map's small header left out).
    pub fn bytes(x: *const Index) u64 {
        var n: u64 = 0;
        for (&x.maps) |*m| n += m.capacity();
        return n * (1 + @sizeOf(KeyHash) + @sizeOf(Entry));
    }

    pub fn get(x: *const Index, h: KeyHash) ?Entry {
        return x.maps[shardOf(h)].get(h);
    }

    pub fn contains(x: *const Index, h: KeyHash) bool {
        return x.maps[shardOf(h)].contains(h);
    }

    pub fn put(x: *Index, gpa: std.mem.Allocator, h: KeyHash, e: Entry) error{OutOfMemory}!void {
        return x.maps[shardOf(h)].put(gpa, h, e);
    }

    pub fn fetchPut(x: *Index, gpa: std.mem.Allocator, h: KeyHash, e: Entry) error{OutOfMemory}!?Map.KV {
        return x.maps[shardOf(h)].fetchPut(gpa, h, e);
    }

    pub fn fetchRemove(x: *Index, h: KeyHash) ?Map.KV {
        const i = shardOf(h);
        const m = &x.maps[i];
        const kv = m.fetchRemove(h) orelse return null;
        x.removed[i] += 1;
        // Rehashed in place, tombstones cleared, once the entries and
        // those that may be tombstones could fill 7/8 of it: with at least
        // an eighth of the slots free, a missing key's probe stays short.
        // At a map's most (4/5 full) that is a rehash every 3/40 of its
        // capacity in removes; less full, fewer.
        if (m.capacity() * 7 < (m.count() + x.removed[i]) * 8) {
            m.rehash(std.hash_map.AutoContext(KeyHash){});
            x.removed[i] = 0;
        }
        return kv;
    }

    pub fn iterator(x: *const Index) Iterator {
        return .{ .x = x, .it = x.maps[0].iterator() };
    }

    pub fn keyIterator(x: *const Index) KeyIterator {
        return .{ .it = x.iterator() };
    }

    /// Every entry, map by map.
    pub const Iterator = struct {
        x: *const Index,
        shard: usize = 0,
        it: Map.Iterator,

        pub fn next(i: *Iterator) ?Map.Entry {
            while (true) {
                if (i.it.next()) |kv| return kv;
                if (shards <= i.shard + 1) return null;
                i.shard += 1;
                i.it = i.x.maps[i.shard].iterator();
            }
        }
    };

    pub const KeyIterator = struct {
        it: Iterator,

        pub fn next(i: *KeyIterator) ?*KeyHash {
            return if (i.it.next()) |kv| kv.key_ptr else null;
        }
    };
};

test "an index under steady removes keeps free slots in every map" {
    // A full store: each step a new key in, the oldest out. Without the
    // rehash in `fetchRemove`, the tombstones take the maps' free slots
    // (this check fails then), and a lookup of a key not there walks
    // most of a map.
    const gpa = std.testing.allocator;
    var x: Index = .{};
    defer x.deinit(gpa);
    const live = 32 * 1024;
    var prng: std.Random.DefaultPrng = .init(7);
    const r = prng.random();
    const keys = try gpa.alloc(KeyHash, live);
    defer gpa.free(keys);
    const e: Entry = .{ .seq = 0, .off = 0, .len = 0, .body_seq = 0, .body_off = 0 };
    for (keys) |*k| {
        k.* = r.int(KeyHash);
        try x.put(gpa, k.*, e);
    }
    for (0..40 * live) |n| {
        const at = n % live;
        try std.testing.expect(x.fetchRemove(keys[at]) != null);
        keys[at] = r.int(KeyHash);
        try x.put(gpa, keys[at], e);
    }
    try std.testing.expectEqual(@as(usize, live), x.count());
    for (&x.maps) |*m| {
        var free: usize = 0;
        for (m.metadata.?[0..m.capacity()]) |md| {
            if (md.isFree()) free += 1;
        }
        try std.testing.expect(m.capacity() <= free * 8);
    }
    for (keys) |k| try std.testing.expect(x.contains(k));
}

/// Runs `f(ctx, i)` for each i below `n`, on up to `threads` threads, this
/// one among them; returns when all are done. CPU work only: the others
/// are plain threads, which may not call an Io. With no thread to be had,
/// fewer do it, this one at least.
fn forEach(threads: usize, n: usize, ctx: anytype, comptime f: fn (@TypeOf(ctx), usize) void) void {
    const W = struct {
        next: std.atomic.Value(usize) = .init(0),
        n: usize,
        ctx: @TypeOf(ctx),

        fn run(w: *@This()) void {
            while (true) {
                const i = w.next.fetchAdd(1, .monotonic);
                if (w.n <= i) return;
                f(w.ctx, i);
            }
        }
    };
    var w: W = .{ .n = n, .ctx = ctx };
    var spawned: [max_open_threads]?std.Thread = @splat(null);
    const others = @min(threads, n, max_open_threads) -| 1;
    for (spawned[0..others]) |*t| t.* = std.Thread.spawn(.{}, W.run, .{&w}) catch null;
    w.run();
    for (spawned[0..others]) |t| if (t) |x| x.join();
}

/// The most threads one store's open uses (`OpenOptions.threads`).
pub const max_open_threads = 16;

/// Where a crash test stops the store, as a crash there would (the
/// design's kills at fault points). The store must then be closed and
/// opened again, as after a restart.
pub const Crash = enum {
    /// A record's first 40 bytes are written: a torn header.
    record_header,
    /// A record's header, key, metadata and half its body are written.
    record_body,
    /// A record is filed but never written, and the store goes on: a
    /// write a power cut lost while later ones were kept.
    lose_record,
    /// A checkpoint is copied and the store synced, and nothing written.
    checkpoint_copied,
    /// Half a checkpoint is written.
    checkpoint_half,
};

/// Test hooks (`*_FAULT` and `*_PAUSE` in the design's checks).
pub const Hooks = struct {
    /// Readers skip the check after reading (a negative control).
    skip_recheck: bool = false,
    /// Readers skip the header CRC and key checks (a negative control).
    skip_header_check: bool = false,
    /// The writer moves the write limit after writing, not before (a
    /// negative control).
    late_write_limit: bool = false,
    /// The writer leaves `pos_limit` where it is (a negative control: no
    /// record is ever taken for written over).
    stale_pos_limit: bool = false,
    /// An open starts positions at the head's place in the log, not at
    /// the checkpoint's: laps before the open are not counted, as when
    /// positions were each process's own, before docs/index-size.md step
    /// 3 (a negative control for the positions two burrows of a hand-over
    /// agree on).
    pos_from_open: bool = false,
    /// Lookups are not compared with the maps (a test that sets the
    /// table's entries itself, which the maps do not follow).
    no_table_check: bool = false,
    /// A record of another key found at a key's entry drops the entry, as
    /// a damaged one does (a negative control: the entry is the other
    /// key's, which shares its tag).
    drop_other_key: bool = false,
    /// An update's body is placed by its offset against the head at the
    /// time of the read, not behind the update's own position (a negative
    /// control: a body written over passes for the one now at its offset).
    body_pos_from_head: bool = false,
    /// An update is not put in the table (a negative control: the table
    /// keeps the record before, at another offset).
    table_skips_updates: bool = false,
    /// Each entry put in the table a block past its record (a negative
    /// control: every lookup of it is wrong).
    table_wrong_off: bool = false,
    /// Called after a record is written and before it is filed.
    after_write: ?Callback = null,

    /// Crash at `crash`, once, after passing it `crash_skip` times.
    crash: ?Crash = null,
    crash_skip: u32 = 0,

    // Negative controls for recovery.
    /// Replay takes records without checking their CRCs.
    replay_skip_crc: bool = false,
    /// Replay takes records whatever their seq.
    replay_skip_seq: bool = false,
    /// Checkpoints are loaded without checking their CRC or entries.
    skip_checkpoint_check: bool = false,
    /// The writer passes the last checkpoint's head without writing one.
    no_forced_checkpoint: bool = false,
    /// Recovery goes on from the seq replay stopped at.
    no_seq_gap: bool = false,
    /// A checkpoint walks this many records per hold of `lock` (0: the
    /// default).
    walk_chunk: usize = 0,
    /// Called between a checkpoint's chunks, `lock` not held (tests).
    between_chunks: ?Callback = null,
    /// An open on several threads works in parts of at least this many
    /// entries (0: 4096): small, for tests to have several parts.
    open_part_len: usize = 0,
    /// A negative control: entries leaving the index during a walk are
    /// not kept aside for it.
    skip_walk_notes: bool = false,
    /// Evicting a record leaves the updates that take their body from it.
    keep_orphan_updates: bool = false,
    /// Replay passes over tombstones.
    replay_skip_tombstones: bool = false,
    /// Replay files an update whatever the key's entry is.
    replay_trust_updates: bool = false,

    pub const Callback = struct {
        ctx: *anyopaque,
        f: *const fn (ctx: *anyopaque) void,
    };
};

/// What opening a store found.
pub const Recovery = struct {
    /// The checkpoint replay started from; 0 when neither checked and the
    /// store started over.
    gen: u64 = 0,
    /// Records replayed after it, pads included, and how far they took the
    /// head (a pad: to the end of the log).
    replayed: u64 = 0,
    replayed_bytes: u64 = 0,
    stop: Stop = .no_checkpoint,
    /// Index entries starting in `[dropped_from, dropped_to)` were dropped:
    /// a record torn where replay stopped may have reached them.
    dropped_from: u64 = 0,
    dropped_to: u64 = 0,
    /// How long each part of the open took, in microseconds: loading the
    /// checkpoints (reads, CRC, checks), building the index and the write
    /// order, sorting it, the replay, and the checkpoint at its end.
    times: Times = .{},

    pub const Times = struct {
        load_us: u64 = 0,
        index_us: u64 = 0,
        sort_us: u64 = 0,
        replay_us: u64 = 0,
        checkpoint_us: u64 = 0,
    };

    pub const Stop = enum {
        /// A lap after the checkpoint: the writer never goes further
        /// without writing one.
        end_of_lap,
        /// A whole record from before the checkpoint: where the log ended.
        older_record,
        /// A whole record with a later seq than the next one.
        unexpected_seq,
        /// Not a record of this store (zeros, another store, the middle of
        /// an older record).
        not_a_record,
        /// A header or key or metadata that fails its CRC.
        bad_header,
        /// A whole header with a body that fails its CRC: a torn write.
        bad_body,
        bad_length,
        unknown_kind,
        /// Neither checkpoint checked: the store started over, empty, with
        /// a new store id.
        no_checkpoint,
    };
};

pub const OpenOptions = struct {
    /// Check each body read against its CRC (`BodyReader`). Off, a body
    /// is served as read: headers, keys and metadata are still checked,
    /// and replay at start checks bodies either way.
    verify_bodies: bool = true,
    hooks: Hooks = .{},
    /// For a store a burrow handing over passed, which it still reads
    /// (docs/fast-restart.md, step 4): the write limits are published
    /// here, in memory it shares, before a byte is written over a record;
    /// it checks its reads against them (`setPeerLimit`).
    publish_limit: ?*WriteLimits = null,
    /// Threads the open decodes the checkpoint and builds the index on, this
    /// one among them (at most `max_open_threads`): plain threads, CPU
    /// work only.
    threads: u16 = 1,
};

/// A store's write limits, as one burrow publishes them to another across
/// a hand-over (`OpenOptions.publish_limit`, `Store.setPeerLimit`): in a
/// page both map, so plain atomics, zero for none.
pub const WriteLimits = extern struct {
    /// `pos_limit`: records at a lower position may have been written
    /// over. Positions are the store's, not the process's (`Store.pos`),
    /// so both burrows' agree.
    pos: std.atomic.Value(u64) = .init(0),

    comptime {
        // Two builds map the page: its layout is fixed.
        std.debug.assert(@sizeOf(WriteLimits) == 8);
    }
};

pub const Store = struct {
    gpa: std.mem.Allocator,
    io: Io,
    file: Io.File,
    sb: Superblock,

    write_lock: Io.Mutex = .init,
    ckpt_lock: Io.Mutex = .init,
    lock: Io.Mutex = .init,
    /// `OpenOptions.verify_bodies`.
    verify_bodies: bool = true,
    index: Index = .{},
    /// `OpenOptions.threads`.
    threads: u16 = 1,
    /// Every record from the oldest live one on, in write order:
    /// `order.items[front..]`.
    order: std.ArrayList(Live) = .empty,
    front: usize = 0,
    /// Where the next record goes.
    head: u64,
    next_seq: u64 = 1,
    /// How far the head has moved since the store was formatted, the space
    /// pads skip included: a checkpoint's head is passed when `pos` is a
    /// lap past where it was. Kept in each checkpoint (`head_pos`), and
    /// replay goes on from it, so it is the store's, not the process's:
    /// two burrows of a hand-over agree on it.
    pos: u64 = 0,
    /// The write limit (docs/index-size.md, steps 2 and A): a record's
    /// position is how far the head had moved when it was written
    /// (`headPos`), and records below `pos_limit` may have been written
    /// over. Moved before the writer writes over them. A record evicted
    /// early (past `max_entries`) leaves the index but is not written
    /// over: a read of it already begun goes on.
    pos_limit: std.atomic.Value(u64) = .init(0),
    /// docs/index-size.md, step 5B: the table decides (under `lock`); the
    /// maps beside it are what each lookup is compared with
    /// (`tableCheck`), until the checkpoint is the table (step 5C).
    table: Table,
    table_counts: TableCounts = .{},
    /// Records found damaged, and dropped.
    corrupt: std.atomic.Value(u64) = .init(0),
    /// `OpenOptions.publish_limit`.
    publish_limit: ?*WriteLimits = null,
    /// Another burrow's write limits for this store, which it writes now
    /// (this one handed it over, and reads it until it ends): records
    /// below them may be overwritten.
    peer_limit: std.atomic.Value(?*const WriteLimits) = .init(null),
    /// Checkpoints the writer wrote before passing the last one's head.
    forced_checkpoints: std.atomic.Value(u64) = .init(0),

    /// The newest checkpoint written whole (under `ckpt_lock`), and `pos`
    /// when it was copied (under `lock`).
    ckpt_gen: u64 = 0,
    ckpt_pos: u64 = 0,
    ckpt_buf: ?[]align(block) u8 = null,
    /// A checkpoint's walk of the write order, while one runs (under
    /// `lock`): see `checkpoint`.
    walk: ?Walk = null,
    /// The longest a checkpoint has held `lock` at once, in microseconds.
    ckpt_longest_hold_us: std.atomic.Value(u64) = .init(0),
    recovery: Recovery = .{},
    /// What the store's set last ran with (`writeSetState`).
    set: format.SetState = .{},
    hooks: Hooks = .{},

    pub const OpenError = error{
        OutOfMemory,
        /// The file is shorter than the store it holds.
        Truncated,
        Crashed,
    } || LockError || Superblock.DecodeError || Io.File.OpenError || Io.File.LengthError || Io.File.ReadPositionalError || Io.File.WritePositionalError || Io.File.SyncError;

    /// Opens the store at `path`, recovering its index (`recover`), and
    /// holds it locked until `close`. Refuses anything that is not a store,
    /// or is shorter than one.
    pub fn open(gpa: std.mem.Allocator, io: Io, dir: Io.Dir, path: []const u8, opts: OpenOptions) OpenError!Store {
        return openFile(gpa, io, try openLocked(io, dir, path, false), opts);
    }

    /// As `open`, over `file`, opened and locked already (a burrow handing
    /// over passed it), which the store owns from here, closing it on
    /// failure too.
    pub fn openFile(gpa: std.mem.Allocator, io: Io, file: Io.File, opts: OpenOptions) OpenError!Store {
        errdefer file.close(io);
        var b: [block]u8 = undefined;
        if (try file.readPositionalAll(io, &b, 0) != block) return error.NotABurrowStore;
        const sb = try Superblock.decode(&b);
        if (try storeLength(io, file) < sb.size) return error.Truncated;
        // Mapped, not allocated: what it takes grows as it fills.
        const table = Table.init(sb.max_entries, sb.log_start, sb.logLen()) catch return error.OutOfMemory;
        var s: Store = .{ .gpa = gpa, .io = io, .file = file, .sb = sb, .head = sb.log_start, .hooks = opts.hooks, .verify_bodies = opts.verify_bodies, .set = format.SetState.read(&b), .publish_limit = opts.publish_limit, .threads = @max(1, opts.threads), .table = table };
        errdefer s.freeMemory();
        try s.recover();
        s.publish(s.pos_limit.load(.acquire));
        return s;
    }

    /// Closes the store without a checkpoint (`checkpoint` first for a
    /// clean shutdown): what is written since the last one is replayed
    /// when it is opened again.
    pub fn close(s: *Store) void {
        // In tests, every store checks that the table never named another
        // record than the maps.
        if (builtin.is_test and !s.hooks.table_skips_updates and !s.hooks.table_wrong_off and !s.hooks.no_table_check and s.table_counts.wrong.load(.monotonic) != 0)
            @panic("disk store: the table and the maps name different records");
        // Nor had an entry the maps had dropped (it decides: it would be
        // served).
        if (builtin.is_test and !s.hooks.table_skips_updates and !s.hooks.table_wrong_off and !s.hooks.no_table_check and s.table_counts.extra.load(.monotonic) != 0)
            @panic("disk store: the table served an entry the maps had dropped");
        // Nor refused an entry the maps took (but from a checkpoint not
        // checked, a negative control's).
        if (builtin.is_test and !s.hooks.skip_checkpoint_check and s.table_counts.refused.load(.monotonic) != 0)
            @panic("disk store: the table refused an entry");
        s.freeMemory();
        s.file.close(s.io);
    }

    fn freeMemory(s: *Store) void {
        if (s.walk) |*w| w.side.deinit(s.gpa);
        s.walk = null;
        s.index.deinit(s.gpa);
        s.table.deinit();
        s.order.deinit(s.gpa);
        if (s.ckpt_buf) |b| s.gpa.free(b);
        s.ckpt_buf = null;
    }

    /// What the lookups found in the table against the maps.
    pub const TableCounts = struct {
        /// Both had the key's entry, at the same record.
        agree: std.atomic.Value(u64) = .init(0),
        /// The maps had it, the table not: lost to a full bucket or a
        /// shared tag, or dropped as damaged at a read. A miss now.
        lost: std.atomic.Value(u64) = .init(0),
        /// The table had a record the maps did not: none, as every drop
        /// from the maps clears the table too (`removeEntry`). The table
        /// decides, so it would be served.
        extra: std.atomic.Value(u64) = .init(0),
        /// Both had one, but not the same: another record (never, but
        /// with a tag two keys share, one in four billion a pair of a
        /// bucket), or the same at another position, shorter than the
        /// maps' or of another seq.
        wrong: std.atomic.Value(u64) = .init(0),
        /// Entries the table refused (`Table.Error`): none.
        refused: std.atomic.Value(u64) = .init(0),
    };

    /// `hash`'s entry in the table, which decides, compared with the
    /// maps' (under `lock`): for lookups.
    fn indexGet(s: *Store, hash: KeyHash) ?Placed {
        const got = s.table.get(hash, s.headPos(), s.pos_limit.load(.acquire));
        s.tableCheck(got, s.index.get(hash));
        return got;
    }

    fn tableCheck(s: *Store, got: ?Placed, e: ?Entry) void {
        if (s.hooks.no_table_check) return;
        const c = &s.table_counts;
        const which = if (e) |m| (if (got) |g| (if (same(s, g, m)) &c.agree else &c.wrong) else &c.lost) else if (got != null) &c.extra else return;
        _ = which.fetchAdd(1, .monotonic);
    }

    fn same(s: *const Store, g: @import("table.zig").Entry, m: Entry) bool {
        return g.off == m.off and g.pos == s.posOf(m.off) and m.len <= g.len and g.seq == @as(u16, @truncate(m.seq));
    }

    /// Puts a record just written at the head in the table (under `lock`).
    fn tablePut(s: *Store, hash: KeyHash, n: u64, seq: u64) void {
        const head = s.headPos();
        s.tablePutAt(hash, s.head, n, head, seq);
    }

    fn tablePutAt(s: *Store, hash: KeyHash, off: u64, n: u64, pos: u64, seq: u64) void {
        const t = &s.table;
        const skew: u64 = if (s.hooks.table_wrong_off) block else 0;
        _ = t.put(hash, off + skew, n, pos + skew, seq, s.headPos(), s.pos_limit.load(.acquire)) catch {
            _ = s.table_counts.refused.fetchAdd(1, .monotonic);
        };
    }

    fn tableRemove(s: *Store, hash: KeyHash) void {
        _ = s.table.remove(hash, s.headPos(), s.pos_limit.load(.acquire));
    }

    /// Records in the index.
    pub fn count(s: *Store) usize {
        s.lock.lockUncancelable(s.io);
        defer s.lock.unlock(s.io);
        return s.index.count();
    }

    /// What the index and the write order take in memory, and how many
    /// entries and records they hold (docs/index-size.md).
    pub const Memory = struct {
        entries: u64,
        index_bytes: u64,
        records: u64,
        order_bytes: u64,
        /// The table beside the maps (step 4): its whole mapping, though
        /// only the pages written take memory.
        table_bytes: u64 = 0,
    };

    pub fn memory(s: *Store) Memory {
        s.lock.lockUncancelable(s.io);
        defer s.lock.unlock(s.io);
        return .{
            .entries = s.index.count(),
            .index_bytes = s.index.bytes(),
            .records = s.order.items.len - s.front,
            .order_bytes = s.order.capacity * @sizeOf(Live),
            .table_bytes = s.table.bytes(),
        };
    }

    fn crashAt(s: *Store, point: Crash) bool {
        if (s.hooks.crash != point) return false;
        if (s.hooks.crash_skip > 0) {
            s.hooks.crash_skip -= 1;
            return false;
        }
        s.hooks.crash = null;
        return true;
    }

    // ------------------------------------------------------------ writing

    pub const PutError = error{ TooLarge, OutOfMemory, Crashed } || Io.File.WritePositionalError || Io.File.SyncError;

    /// Writes `key`'s object at the head, replacing any older record of
    /// it. Returns its record's position. One writer at a time.
    pub fn put(s: *Store, key: []const u8, meta: Meta, body: []const u8) PutError!u64 {
        return (try s.putUnless(key, meta, body, null)).?;
    }

    /// As `put`, but the record is not filed (null) if `cancel` is set by
    /// then. Whoever sets it and then calls `remove` for the key leaves no
    /// entry from this put: the flag is read under `lock`, which `remove`
    /// takes after setting it.
    pub fn putUnless(s: *Store, key: []const u8, meta: Meta, body: []const u8, cancel: ?*const std.atomic.Value(bool)) PutError!?u64 {
        const meta_bytes = try meta.encode(s.gpa);
        defer s.gpa.free(meta_bytes);
        s.write_lock.lockUncancelable(s.io);
        defer s.write_lock.unlock(s.io);

        const probe: Header = .{ .kind = .object, .store_id = s.sb.store_id, .seq = 0, .key_len = @intCast(key.len), .meta_len = @intCast(meta_bytes.len), .body_len = body.len };
        const n = probe.recordLen();
        // Half a lap at most: a record must leave room for others.
        if (n > s.sb.logLen() / 2 or probe.prefixLen() > max_prefix) return error.TooLarge;
        // Nor longer than an entry can say (2 GiB): written, it would
        // never be found.
        if (table_mod.roundLen(n) == null) return error.TooLarge;
        if (s.head + n > s.sb.log_end) try s.wrap();
        try s.room(n);

        const seq = s.next_seq;
        var h = probe;
        h.seq = seq;
        const rec = try format.buildRecord(s.gpa, h, key, meta_bytes, body);
        defer s.gpa.free(rec);
        try s.writeAt(rec, probe.prefixLen() + body.len / 2);
        const pos = s.headPos();
        if (!try s.fileRecord(keyHash(key), seq, n, cancel)) return null;
        return pos;
    }

    /// Sets `hash`'s entry (under `lock`), noting the one it replaces for a
    /// checkpoint's walk (`noteOld`).
    fn setEntry(s: *Store, hash: KeyHash, e: Entry) !void {
        const old = try s.index.fetchPut(s.gpa, hash, e);
        if (old) |kv| s.noteOld(hash, kv.value);
    }

    /// Drops `hash`'s entry (under `lock`), noting it as `setEntry` does.
    /// Drops every entry `owns` says is not the store's (all of them with
    /// `owns` null): only in memory, until the next checkpoint. Returns
    /// how many were dropped. For a set's change of members, before
    /// anything is served (docs/disk.md, "Several stores").
    /// Ownership goes by a key's tag (`Table.tagOf`), all the table keeps
    /// of its hash: the table's entries are walked, and the maps' dropped
    /// by the same test.
    pub fn retain(s: *Store, owns: ?Owns) error{OutOfMemory}!usize {
        s.lock.lockUncancelable(s.io);
        defer s.lock.unlock(s.io);
        var gone: std.ArrayList(KeyHash) = .empty;
        defer gone.deinit(s.gpa);
        var it = s.index.keyIterator();
        while (it.next()) |h| {
            if (!owned(owns, Table.tagOf(h.*))) try gone.append(s.gpa, h.*);
        }
        const dropped = s.table.retain(owns, owned, s.headPos(), s.pos_limit.load(.acquire));
        for (gone.items) |h| _ = s.removeEntry(h);
        return dropped;
    }

    fn owned(owns: ?Owns, tag: u32) bool {
        const o = owns orelse return false;
        return o.f(o.ctx, tag);
    }

    pub const Owns = struct {
        ctx: *const anyopaque,
        /// Whether a key whose tag (`Table.tagOf` of its hash) is `tag` is
        /// the store's.
        f: *const fn (ctx: *const anyopaque, tag: u32) bool,
    };

    /// Records what the set ran with: written to the slot the current
    /// state is not in, and synced. Call after the checkpoint that makes
    /// the entries kept for it last.
    pub fn writeSetState(s: *Store, gen: u64, members: u64) (Io.File.WritePositionalError || Io.File.SyncError)!void {
        const next: format.SetState = .{ .serial = s.set.serial + 1, .gen = gen, .members = members };
        var b: [format.SetState.slot_len]u8 align(format.SetState.slot_len) = undefined;
        next.encode(&b);
        try s.file.writePositionalAll(s.io, &b, s.set.nextSlot());
        try s.file.sync(s.io);
        s.set = next;
    }

    fn removeEntry(s: *Store, hash: KeyHash) ?Entry {
        s.tableRemove(hash);
        const kv = s.index.fetchRemove(hash) orelse return null;
        s.noteOld(hash, kv.value);
        return kv.value;
    }

    /// An entry leaving the index while a checkpoint walks the write order
    /// (under `lock`): if the checkpoint holds it (older than its start)
    /// and the walk has not reached its record yet, kept aside for the
    /// walk. Without room for it, the checkpoint fails.
    fn noteOld(s: *Store, hash: KeyHash, old: Entry) void {
        const w = &(s.walk orelse return);
        if (s.hooks.skip_walk_notes) return;
        if (old.seq >= w.start_next or old.seq <= w.cursor) return;
        w.side.put(s.gpa, old.seq, .{ .hash = hash, .e = old }) catch {
            w.failed = true;
        };
    }

    /// Files a record just written (or replayed) at the head: in the
    /// write order always (its space is used), in the index unless
    /// `cancel` is set. Whether it went in the index.
    fn fileRecord(s: *Store, hash: KeyHash, seq: u64, n: u64, cancel: ?*const std.atomic.Value(bool)) !bool {
        s.lock.lockUncancelable(s.io);
        defer s.lock.unlock(s.io);
        try s.order.append(s.gpa, .{ .seq = seq, .off = s.head, .hash = hash });
        const filed = if (cancel) |c| !c.load(.acquire) else true;
        if (filed) {
            try s.setEntry(hash, .{ .seq = seq, .off = s.head, .len = n, .body_seq = seq, .body_off = s.head });
            s.tablePut(hash, n, seq);
        }
        s.head += n;
        s.pos += n;
        s.next_seq = seq + 1;
        return filed;
    }

    /// Whether `key`'s entry is the record at position `pos` and the
    /// record holding its body is among the next `window` bytes the
    /// writer will write over (a pad's included): the oldest part of the
    /// log, soon evicted.
    /// `body_pos` is the position of the record holding the body, as the
    /// read gave it (`Found.body_pos`): the table does not keep it.
    pub fn nearEviction(s: *Store, key: []const u8, pos: u64, body_pos: u64, window: u64) bool {
        const hash = keyHash(key);
        s.lock.lockUncancelable(s.io);
        defer s.lock.unlock(s.io);
        const e = s.indexGet(hash) orelse return false;
        if (e.pos != pos) return false;
        // The writer reaches the body a lap after it was written.
        const end = body_pos + s.sb.logLen();
        if (end <= s.headPos()) return false;
        return end - s.headPos() < window;
    }

    /// `key`'s entry, if it has one.
    pub fn lookup(s: *Store, key: []const u8) ?Placed {
        s.lock.lockUncancelable(s.io);
        defer s.lock.unlock(s.io);
        return s.indexGet(keyHash(key));
    }

    /// The position of `key`'s entry's record, if it has one: which
    /// record it is (positions only grow).
    pub fn entryPos(s: *Store, key: []const u8) ?u64 {
        const hash = keyHash(key);
        s.lock.lockUncancelable(s.io);
        defer s.lock.unlock(s.io);
        const e = s.indexGet(hash) orelse return null;
        return e.pos;
    }

    /// Drops `key`'s entry, if any: it is no longer served from here.
    /// Only in memory: `putTombstone` makes it last.
    pub fn remove(s: *Store, key: []const u8) void {
        _ = s.take(key);
    }

    /// As `remove`, returning the table's entry dropped.
    pub fn take(s: *Store, key: []const u8) ?Placed {
        const hash = keyHash(key);
        s.lock.lockUncancelable(s.io);
        defer s.lock.unlock(s.io);
        const e = s.indexGet(hash);
        _ = s.removeEntry(hash);
        return e;
    }

    /// Where `p`'s body is (an entry of `key`, live or taken), read from
    /// its record and checked; null if it is gone or does not check.
    pub fn refOf(s: *Store, key: []const u8, p: Placed) !?BodyRef {
        if (!s.stillValid(p.pos)) return null;
        const buf = try s.gpa.alloc(u8, @intCast(@min(s.span(p), max_prefix + format.header_len)));
        defer s.gpa.free(buf);
        const got = try s.file.readPositionalAll(s.io, buf, p.off);
        const h = format.checkPrefix(buf[0..got], s.sb.store_id) catch return null;
        if (!s.stillValid(p.pos)) return null;
        if (@as(u16, @truncate(h.seq)) != p.seq or !std.mem.eql(u8, buf[format.header_len..][0..h.key_len], key)) return null;
        switch (h.kind) {
            .object => return .{ .seq = h.seq, .pos = p.pos, .off = p.off, .at = p.off + h.prefixLen(), .len = h.body_len, .crc = h.body_crc },
            .update => {
                const body_pos = s.bodyPos(p.pos, p.off, h) orelse return null;
                if (!s.stillValid(body_pos)) return null;
                return .{ .seq = h.body_seq, .pos = body_pos, .off = h.body_off, .at = h.body_at, .len = h.body_len, .crc = h.body_crc };
            },
            else => return null,
        }
    }

    /// How much of the log an entry's rounded length covers from its
    /// offset: up to the log's end, which no record passes.
    fn span(s: *const Store, p: Placed) u64 {
        return @min(p.len, s.sb.log_end - p.off);
    }

    /// The position of the record holding update `h`'s body, the update
    /// at `off` and position `pos`: the body was written before it, and
    /// less than a lap before (it was live when the update was filed), so
    /// its offset places it. Null if the header names no such record.
    /// Placed by `pos`, not by the head (`posOf`): read outside `lock`,
    /// the head may since have written over the body and moved on.
    fn bodyPos(s: *const Store, pos: u64, off: u64, h: Header) ?u64 {
        const sb = s.sb;
        if (h.body_off < sb.log_start or sb.log_end <= h.body_off or h.body_off % block != 0 or h.seq <= h.body_seq) return null;
        if (s.hooks.body_pos_from_head) return s.posOf(h.body_off);
        // At the update's own offset: a lap behind, written over.
        const back = if (h.body_off < off) off - h.body_off else sb.logLen() - (h.body_off - off);
        if (pos < back) return null;
        return pos - back;
    }

    /// Writes an update for `key`: `meta`, with the body at `ref` (a record
    /// of the key's, from `refOf`). Filed as `putUnless` files, and only
    /// if the body's record is still live once this one is written.
    pub fn putUpdate(s: *Store, key: []const u8, meta: Meta, ref: BodyRef, cancel: ?*const std.atomic.Value(bool)) PutError!?u64 {
        const meta_bytes = try meta.encode(s.gpa);
        defer s.gpa.free(meta_bytes);
        s.write_lock.lockUncancelable(s.io);
        defer s.write_lock.unlock(s.io);
        const probe: Header = .{ .kind = .update, .store_id = s.sb.store_id, .seq = 0, .key_len = @intCast(key.len), .meta_len = @intCast(meta_bytes.len), .body_len = ref.len, .body_crc = ref.crc, .body_seq = ref.seq, .body_off = ref.off, .body_at = ref.at };
        const n = probe.recordLen();
        if (n > s.sb.logLen() / 2 or probe.prefixLen() > max_prefix) return error.TooLarge;
        if (s.head + n > s.sb.log_end) try s.wrap();
        try s.room(n);
        const seq = s.next_seq;
        var h = probe;
        h.seq = seq;
        const rec = try format.buildRecord(s.gpa, h, key, meta_bytes, "");
        defer s.gpa.free(rec);
        try s.writeAt(rec, probe.prefixLen() / 2);
        const pos = s.headPos();
        if (!try s.fileUpdate(keyHash(key), seq, n, ref.seq, ref.pos, ref.off, cancel)) return null;
        return pos;
    }

    /// Files an update written (or replayed) at the head: in the index if
    /// not canceled and its body's record is live. `body_pos` is the body
    /// record's position, when known.
    fn fileUpdate(s: *Store, hash: KeyHash, seq: u64, n: u64, body_seq: u64, body_pos: ?u64, body_off: u64, cancel: ?*const std.atomic.Value(bool)) !bool {
        s.lock.lockUncancelable(s.io);
        defer s.lock.unlock(s.io);
        try s.order.append(s.gpa, .{ .seq = seq, .off = s.head, .hash = hash });
        const live = if (body_pos) |p| s.pos_limit.load(.acquire) <= p and body_seq < seq else false;
        const filed = live and if (cancel) |c| !c.load(.acquire) else true;
        if (filed) {
            try s.setEntry(hash, .{ .seq = seq, .off = s.head, .len = n, .body_seq = body_seq, .body_off = body_off });
            if (!s.hooks.table_skips_updates) s.tablePut(hash, n, seq);
        }
        s.head += n;
        s.pos += n;
        s.next_seq = seq + 1;
        return filed;
    }

    /// Writes a tombstone for `key`: its entry goes, and stays gone after
    /// a crash (replay applies it over the records before it).
    pub fn putTombstone(s: *Store, key: []const u8) PutError!u64 {
        s.write_lock.lockUncancelable(s.io);
        defer s.write_lock.unlock(s.io);
        const probe: Header = .{ .kind = .tombstone, .store_id = s.sb.store_id, .seq = 0, .key_len = @intCast(key.len), .meta_len = 0, .body_len = 0 };
        const n = probe.recordLen();
        if (probe.prefixLen() > max_prefix) return error.TooLarge;
        if (s.head + n > s.sb.log_end) try s.wrap();
        try s.room(n);
        const seq = s.next_seq;
        var h = probe;
        h.seq = seq;
        const rec = try format.buildRecord(s.gpa, h, key, "", "");
        defer s.gpa.free(rec);
        try s.writeAt(rec, probe.prefixLen() / 2);
        const pos = s.headPos();
        s.fileTombstone(keyHash(key), seq, n) catch |err| return err;
        return pos;
    }

    fn fileTombstone(s: *Store, hash: KeyHash, seq: u64, n: u64) !void {
        s.lock.lockUncancelable(s.io);
        defer s.lock.unlock(s.io);
        try s.order.append(s.gpa, .{ .seq = seq, .off = s.head, .hash = hash });
        _ = s.removeEntry(hash);
        s.head += n;
        s.pos += n;
        s.next_seq = seq + 1;
    }

    /// Before `n` bytes are written at the head: if they would reach the
    /// last checkpoint's head (a lap on), a checkpoint first. Replay
    /// starts at that head, so it must still hold what was written there.
    fn room(s: *Store, n: u64) CheckpointError!void {
        if (s.hooks.no_forced_checkpoint) return;
        const passes = blk: {
            s.lock.lockUncancelable(s.io);
            defer s.lock.unlock(s.io);
            break :blk s.pos + n > s.ckpt_pos + s.sb.logLen();
        };
        if (passes) {
            try s.checkpoint();
            _ = s.forced_checkpoints.fetchAdd(1, .monotonic);
        }
    }

    /// The write limit, then the write: the records `rec` overwrites (and
    /// any over the index's size) leave the index, and `pos_limit` moves
    /// past them, before a byte of it is written. `torn` is how much of it
    /// a `record_body` crash writes.
    fn writeAt(s: *Store, rec: []const u8, torn: u64) !void {
        if (!s.hooks.late_write_limit) s.limit(s.head, s.head + rec.len);
        if (s.crashAt(.record_header)) {
            try s.file.writePositionalAll(s.io, rec[0..40], s.head);
            return error.Crashed;
        }
        if (s.crashAt(.record_body)) {
            try s.file.writePositionalAll(s.io, rec[0..@intCast(torn)], s.head);
            return error.Crashed;
        }
        if (!s.crashAt(.lose_record)) try s.file.writePositionalAll(s.io, rec, s.head);
        if (s.hooks.after_write) |cb| cb.f(cb.ctx);
        if (s.hooks.late_write_limit) s.limit(s.head, s.head + rec.len);
    }

    /// Drops the records starting in `[from, to)` and, past the index's
    /// size, the oldest; then moves the write limit past `[from, to)`.
    fn limit(s: *Store, from: u64, to: u64) void {
        s.lock.lockUncancelable(s.io);
        defer s.lock.unlock(s.io);
        std.debug.assert(from == s.head);
        while (s.front < s.order.items.len) {
            const f = s.order.items[s.front];
            const in_range = f.off >= from and f.off < to;
            const over = s.order.items.len - s.front >= s.sb.max_entries;
            if (!in_range and !over) break;
            // The key's entry goes with its record, or with the record
            // holding its body (an update's).
            if (s.index.get(f.hash)) |e| if (e.seq == f.seq or (e.body_seq == f.seq and !s.hooks.keep_orphan_updates)) {
                _ = s.removeEntry(f.hash);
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
        // The records a lap behind from the head to `to` are written over.
        if (!s.hooks.stale_pos_limit) _ = s.pos_limit.fetchMax(s.headPos() - s.sb.logLen() + (to - from), .acq_rel);
        _ = s.table.sweepTo(s.headPos(), s.pos_limit.load(.acquire));
        s.publish(s.pos_limit.load(.acquire));
    }

    /// The head's position: `pos`, plus two laps so that a record a lap
    /// behind is above zero. The same in both burrows of a hand-over
    /// (`pos`).
    fn headPos(s: *const Store) u64 {
        return s.pos + 2 * s.sb.logLen();
    }

    /// The position of a live record at `off` (under `lock`): at most a
    /// lap behind the head, by how far behind it is.
    fn posOf(s: *const Store, off: u64) u64 {
        const behind = if (off < s.head) s.head - off else s.head - s.sb.log_start + (s.sb.log_end - off);
        return s.headPos() - behind;
    }

    /// `limit` for the burrow that handed the store over (`publish_limit`).
    fn publish(s: *Store, pos_limit: u64) void {
        const p = s.publish_limit orelse return;
        _ = p.pos.fetchMax(pos_limit, .acq_rel);
    }

    /// Reads are checked against `limits` too, from now on (null: no
    /// more): another burrow writes the store.
    pub fn setPeerLimit(s: *Store, limits: ?*const WriteLimits) void {
        s.peer_limit.store(limits, .release);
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
        try s.room(block);
        const seq = s.next_seq;
        s.limit(s.head, s.sb.log_end);
        var b: [block]u8 align(block) = @splat(0);
        var h: Header = .{ .kind = .pad, .store_id = s.sb.store_id, .seq = seq, .key_len = 0, .meta_len = 0, .body_len = 0 };
        h.header_crc = format.headerCrc(h, "", "");
        h.encode(b[0..format.header_len]);
        try s.file.writePositionalAll(s.io, &b, s.head);
        s.lock.lockUncancelable(s.io);
        defer s.lock.unlock(s.io);
        s.pos += s.sb.log_end - s.head;
        s.head = s.sb.log_start;
        s.next_seq = seq + 1;
    }

    // -------------------------------------------------------- checkpoints

    pub const CheckpointError = error{ OutOfMemory, Crashed } || Io.File.WritePositionalError || Io.File.SyncError;

    const Snap = struct {
        hash: KeyHash,
        e: Entry,
    };

    /// Records a checkpoint walks per hold of `lock`.
    const walk_chunk = 4096;

    /// A checkpoint's walk: the seq it started at (later records are
    /// replayed, not checkpointed), the last record walked, and the
    /// entries that left the index ahead of it, by seq.
    const Walk = struct {
        start_next: u64,
        cursor: u64 = 0,
        side: std.AutoHashMapUnmanaged(u64, Snap) = .empty,
        failed: bool = false,
    };

    /// Writes a checkpoint: the index, head and next seq copied under
    /// `lock`, then (without it) the records synced and the copy written
    /// over the older of A and B, and synced. Called every so often, at
    /// shutdown, and by the writer before its head passes the last one's.
    pub fn checkpoint(s: *Store) CheckpointError!void {
        s.ckpt_lock.lockUncancelable(s.io);
        defer s.ckpt_lock.unlock(s.io);
        if (s.ckpt_buf == null) s.ckpt_buf = try s.gpa.alignedAlloc(u8, .fromByteUnits(block), @intCast(s.sb.checkpoint_len));
        const buf = s.ckpt_buf.?;
        const hl = format.checkpoint_header_len;
        const el = format.checkpoint_entry_len;

        // The index as it is now, copied without holding `lock` for long:
        // the write order is walked a chunk at a time, and an entry that
        // leaves the index before the walk reaches its record is kept
        // aside for it (`noteOld`). Every entry older than the start is
        // then written as it was at the start, in seq order, except one
        // whose record is evicted meanwhile: the write that evicted it is
        // after the checkpoint's head, and replay evicts it again.
        var c: format.Checkpoint = undefined;
        var pos: u64 = undefined;
        {
            s.lock.lockUncancelable(s.io);
            defer s.lock.unlock(s.io);
            pos = s.pos;
            // The head sits where its position says (`loadCheckpoint`
            // refuses one that does not).
            if (builtin.is_test) std.debug.assert((s.head - s.sb.log_start) % s.sb.logLen() == pos % s.sb.logLen());
            c = .{ .store_id = s.sb.store_id, .gen = s.ckpt_gen + 1, .head = s.head, .next_seq = s.next_seq, .count = 0, .entries_crc = 0, .head_pos = pos };
            s.walk = .{ .start_next = s.next_seq };
        }
        defer {
            s.lock.lockUncancelable(s.io);
            defer s.lock.unlock(s.io);
            s.walk.?.side.deinit(s.gpa);
            s.walk = null;
        }
        const chunk_len = if (s.hooks.walk_chunk > 0) s.hooks.walk_chunk else walk_chunk;
        const chunk = try s.gpa.alloc(Snap, chunk_len);
        defer s.gpa.free(chunk);
        var n_out: usize = 0;
        while (true) {
            if (s.hooks.between_chunks) |cb| cb.f(cb.ctx);
            var got: usize = 0;
            var done = false;
            {
                s.lock.lockUncancelable(s.io);
                const t0 = Io.Clock.awake.now(s.io);
                defer {
                    const held: u64 = @intCast(@max(0, t0.durationTo(Io.Clock.awake.now(s.io)).toMicroseconds()));
                    _ = s.ckpt_longest_hold_us.fetchMax(held, .monotonic);
                    s.lock.unlock(s.io);
                }
                const w = &s.walk.?;
                if (w.failed) return error.OutOfMemory;
                const live = s.order.items[s.front..];
                // The first record after the last one walked (the list
                // may have been compacted since).
                var i = std.sort.lowerBound(Live, live, w.cursor + 1, Live.orderSeq);
                while (got < chunk.len) : (i += 1) {
                    if (i == live.len or live[i].seq >= w.start_next) {
                        done = true;
                        break;
                    }
                    const l = live[i];
                    // The key's entry if it is this record's, else the
                    // one kept aside for it, if any.
                    const cur = s.index.get(l.hash);
                    if (cur != null and cur.?.seq == l.seq) {
                        chunk[got] = .{ .hash = l.hash, .e = cur.? };
                        got += 1;
                    } else if (w.side.fetchRemove(l.seq)) |kv| {
                        chunk[got] = kv.value;
                        got += 1;
                    }
                    w.cursor = l.seq;
                }
            }
            if (n_out + got > s.sb.max_entries) return error.OutOfMemory;
            for (chunk[0..got], n_out..) |x, k| {
                const e: format.CheckpointEntry = .{ .hash = x.hash, .seq = x.e.seq, .off = x.e.off, .len = x.e.len, .body_seq = x.e.body_seq, .body_off = x.e.body_off };
                e.encode(buf[hl + k * el ..][0..el]);
            }
            n_out += got;
            if (done) break;
        }
        c.count = n_out;
        const used: usize = @intCast(format.Checkpoint.usedLen(n_out));
        const len: usize = @intCast(format.Checkpoint.len(n_out));
        c.entries_crc = format.Crc.hash(buf[hl..used]);
        c.encode(buf[0..hl]);
        @memset(buf[used..len], 0);

        // The records it names are on disk before it is.
        try s.file.sync(s.io);
        if (s.crashAt(.checkpoint_copied)) return error.Crashed;
        const at = if (c.gen % 2 == 1) s.sb.checkpoint_a else s.sb.checkpoint_b;
        if (s.crashAt(.checkpoint_half)) {
            try s.file.writePositionalAll(s.io, buf[0 .. used / 2], at);
            return error.Crashed;
        }
        try s.file.writePositionalAll(s.io, buf[0..len], at);
        try s.file.sync(s.io);
        s.ckpt_gen = c.gen;
        s.lock.lockUncancelable(s.io);
        defer s.lock.unlock(s.io);
        s.ckpt_pos = pos;
    }

    const Loaded = struct {
        c: format.Checkpoint,
        entries: []format.CheckpointEntry,
    };

    /// The checkpoint at `at`, or null if it does not check: its header
    /// and entries CRCs, store id, and entries that make sense (in write
    /// order, in the log, before its next seq).
    fn loadCheckpoint(s: *Store, at: u64) !?Loaded {
        const hl = format.checkpoint_header_len;
        var hb: [hl]u8 = undefined;
        if (try s.file.readPositionalAll(s.io, &hb, at) != hl) return null;
        const c = format.Checkpoint.decode(&hb) catch return null;
        const check = !s.hooks.skip_checkpoint_check;
        if (!std.mem.eql(u8, &c.store_id, &s.sb.store_id)) return null;
        if (c.count > s.sb.max_entries) return null;
        if (c.head < s.sb.log_start or c.head > s.sb.log_end or c.head % block != 0) return null;
        // The head's position puts it where it is in the log (at the end
        // of the log is at its start, a lap on).
        if ((c.head - s.sb.log_start) % s.sb.logLen() != c.head_pos % s.sb.logLen()) return null;
        const used: usize = @intCast(format.Checkpoint.usedLen(c.count));
        const buf = try s.gpa.alloc(u8, used);
        defer s.gpa.free(buf);
        if (try s.file.readPositionalAll(s.io, buf, at) != used) return null;
        if (check and format.Crc.hash(buf[hl..]) != c.entries_crc) return null;
        const entries = try s.gpa.alloc(format.CheckpointEntry, @intCast(c.count));
        errdefer s.gpa.free(entries);
        // Decoded and checked in parts, on `threads` threads.
        var d: Decoding = .{ .s = s, .c = c, .buf = buf[hl..], .entries = entries, .check = check, .parts = s.partsFor(entries.len) };
        forEach(s.threads, d.parts, &d, Decoding.part);
        if (d.bad.load(.monotonic)) {
            s.gpa.free(entries);
            return null;
        }
        return .{ .c = c, .entries = entries };
    }

    /// A checkpoint's entries, decoded and checked a part at a time.
    const Decoding = struct {
        s: *const Store,
        c: format.Checkpoint,
        buf: []const u8,
        entries: []format.CheckpointEntry,
        check: bool,
        parts: usize,
        bad: std.atomic.Value(bool) = .init(false),

        fn part(d: *Decoding, k: usize) void {
            const el = format.checkpoint_entry_len;
            const from, const to = partRange(d.entries.len, d.parts, k);
            // In write order across parts too: the entry before the part's
            // first is read again for its seq.
            var prev: u64 = if (from == 0) 0 else format.CheckpointEntry.decode(d.buf[(from - 1) * el ..][0..el]).seq;
            const sb = &d.s.sb;
            for (d.entries[from..to], from..) |*e, i| {
                e.* = .decode(d.buf[i * el ..][0..el]);
                const sane = prev < e.seq and e.seq < d.c.next_seq and sb.log_start <= e.off and e.off % block == 0 and
                    0 < e.len and e.len % block == 0 and e.off + e.len <= sb.log_end and
                    (e.body_seq == e.seq and e.body_off == e.off or
                        e.body_seq < e.seq and sb.log_start <= e.body_off and e.body_off < sb.log_end and e.body_off % block == 0);
                if (d.check and !sane) {
                    d.bad.store(true, .monotonic);
                    return;
                }
                prev = e.seq;
            }
        }
    };

    /// How many parts an open works `n` entries in, on `threads` threads:
    /// one, on one; else several a thread, so a slow one holds up less.
    fn partsFor(s: *const Store, n: usize) usize {
        if (s.threads <= 1) return 1;
        const len = if (s.hooks.open_part_len == 0) 4096 else s.hooks.open_part_len;
        return @max(1, @min(n / len, @as(usize, s.threads) * 4));
    }

    /// Part `k` of `parts` of `n` items: [from, to).
    fn partRange(n: usize, parts: usize, k: usize) struct { usize, usize } {
        return .{ n * k / parts, n * (k + 1) / parts };
    }

    // ----------------------------------------------------------- recovery

    /// The generation of the checkpoint at `at`, from its header alone;
    /// null if the header does not check (or is another store's).
    fn checkpointGen(s: *Store, at: u64) !?u64 {
        var hb: [format.checkpoint_header_len]u8 = undefined;
        if (try s.file.readPositionalAll(s.io, &hb, at) != hb.len) return null;
        const c = format.Checkpoint.decode(&hb) catch return null;
        if (!std.mem.eql(u8, &c.store_id, &s.sb.store_id)) return null;
        return c.gen;
    }

    /// The index and the write order from a checkpoint's entries: every
    /// entry's record, and the records updates take their bodies from
    /// (evicting those drops the update). On `threads` threads: the
    /// entries counted, then placed (in the order, and by map), in parts;
    /// then each map filled by one thread, in the entries' order, so a
    /// hash named twice ends as on one thread: the later entry.
    fn buildIndex(s: *Store, entries: []const format.CheckpointEntry) !void {
        try s.order.ensureTotalCapacity(s.gpa, 2 * entries.len);
        if (s.threads <= 1 or std.math.maxInt(u32) < entries.len) {
            // Each map sized once, for its entries.
            var in_map: [Index.shards]usize = @splat(0);
            for (entries) |e| in_map[Index.shardOf(e.hash)] += 1;
            for (&s.index.maps, in_map) |*m, n| try m.ensureTotalCapacity(s.gpa, @intCast(n));
            for (entries) |e| {
                s.order.appendAssumeCapacity(.{ .seq = e.seq, .off = e.off, .hash = e.hash });
                if (e.body_seq != e.seq) s.order.appendAssumeCapacity(.{ .seq = e.body_seq, .off = e.body_off, .hash = e.hash });
                s.index.maps[Index.shardOf(e.hash)].putAssumeCapacity(e.hash, entryOf(e));
            }
            return;
        }
        var b: Building = .{ .entries = entries, .parts = s.partsFor(entries.len), .index = &s.index };
        b.counts = try s.gpa.alloc(usize, b.parts * Index.shards);
        defer s.gpa.free(b.counts);
        b.bodies = try s.gpa.alloc(usize, b.parts);
        defer s.gpa.free(b.bodies);
        b.picks = try s.gpa.alloc(u32, entries.len);
        defer s.gpa.free(b.picks);
        forEach(s.threads, b.parts, &b, Building.count);
        // Counts made places: where each part's records start in the
        // order, and its picks in each map's run of `picks`.
        var at: usize = 0;
        for (b.bodies, 0..) |*n, k| {
            const from, const to = partRange(entries.len, b.parts, k);
            const records = to - from + n.*;
            n.* = at;
            at += records;
        }
        var pos: usize = 0;
        for (&b.map_end, &s.index.maps, 0..) |*end, *map, m| {
            const start = pos;
            for (0..b.parts) |k| {
                const c = &b.counts[k * Index.shards + m];
                const n = c.*;
                c.* = pos;
                pos += n;
            }
            end.* = pos;
            try map.ensureTotalCapacity(s.gpa, @intCast(pos - start));
        }
        s.order.items.len = at;
        b.order = s.order.items;
        forEach(s.threads, b.parts, &b, Building.place);
        forEach(s.threads, Index.shards, &b, Building.fill);
    }

    /// `buildIndex` on several threads.
    const Building = struct {
        entries: []const format.CheckpointEntry,
        parts: usize,
        index: *Index,
        /// By part, then map: the part's entries in the map; then where
        /// the next of them goes in `picks`.
        counts: []usize = &.{},
        /// By part: its records with a body elsewhere; then where its
        /// records start in `order`.
        bodies: []usize = &.{},
        /// The entries, by map (each map's run in entry order).
        picks: []u32 = &.{},
        /// Where each map's run of `picks` ends.
        map_end: [Index.shards]usize = undefined,
        order: []Live = &.{},

        fn count(b: *Building, k: usize) void {
            const from, const to = partRange(b.entries.len, b.parts, k);
            const c = b.counts[k * Index.shards ..][0..Index.shards];
            @memset(c, 0);
            var n: usize = 0;
            for (b.entries[from..to]) |e| {
                c[Index.shardOf(e.hash)] += 1;
                n += @intFromBool(e.body_seq != e.seq);
            }
            b.bodies[k] = n;
        }

        fn place(b: *Building, k: usize) void {
            const from, const to = partRange(b.entries.len, b.parts, k);
            const c = b.counts[k * Index.shards ..][0..Index.shards];
            var o = b.bodies[k];
            for (b.entries[from..to], from..) |e, i| {
                b.order[o] = .{ .seq = e.seq, .off = e.off, .hash = e.hash };
                o += 1;
                if (e.body_seq != e.seq) {
                    b.order[o] = .{ .seq = e.body_seq, .off = e.body_off, .hash = e.hash };
                    o += 1;
                }
                const m = Index.shardOf(e.hash);
                b.picks[c[m]] = @intCast(i);
                c[m] += 1;
            }
        }

        fn fill(b: *Building, m: usize) void {
            const from = if (m == 0) 0 else b.map_end[m - 1];
            const map = &b.index.maps[m];
            for (b.picks[from..b.map_end[m]]) |i| {
                const e = b.entries[i];
                map.putAssumeCapacity(e.hash, entryOf(e));
            }
        }
    };

    fn entryOf(e: format.CheckpointEntry) Entry {
        return .{ .seq = e.seq, .off = e.off, .len = e.len, .body_seq = e.body_seq, .body_off = e.body_off };
    }

    /// The newest checkpoint that checks, then the records written after
    /// it (`replay`), then a checkpoint of the result. With neither
    /// checkpoint usable, the store starts over (`startOver`).
    fn recover(s: *Store) !void {
        var t = Io.Clock.awake.now(s.io);
        var times: Recovery.Times = .{};
        // The newest checkpoint that checks: the slots by their headers'
        // generations, newest first, and only the first that checks read
        // whole (after a clean stop, both do).
        var slots = [2]u64{ s.sb.checkpoint_a, s.sb.checkpoint_b };
        const gen_a = try s.checkpointGen(slots[0]) orelse 0;
        const gen_b = try s.checkpointGen(slots[1]) orelse 0;
        if (gen_a < gen_b) std.mem.swap(u64, &slots[0], &slots[1]);
        var best: ?Loaded = null;
        defer if (best) |b| s.gpa.free(b.entries);
        for (slots) |at| {
            best = try s.loadCheckpoint(at) orelse continue;
            break;
        }
        const b = best orelse return s.startOver();
        times.load_us = sinceUs(s.io, &t);
        try s.buildIndex(b.entries);
        times.index_us = sinceUs(s.io, &t);
        std.mem.sort(Live, s.order.items, {}, Live.bySeq);
        times.sort_us = sinceUs(s.io, &t);
        s.head = if (b.c.head == s.sb.log_end) s.sb.log_start else b.c.head;
        s.next_seq = b.c.next_seq;
        // Positions go on from the checkpoint's: the store's, whichever
        // burrow wrote it (unless the hook starts them where the open is).
        s.pos = if (s.hooks.pos_from_open) s.head - s.sb.log_start else b.c.head_pos;
        s.ckpt_pos = s.pos;
        // Every record loaded is at most a lap behind the head.
        s.pos_limit.store(s.headPos() - s.sb.logLen(), .release);
        // The table beside the maps (step 4), filled from them as built
        // (a full bucket gives up its oldest by position, whatever the
        // order).
        {
            for (&s.index.maps) |*m| {
                var it = m.iterator();
                while (it.next()) |kv| {
                    const e = kv.value_ptr.*;
                    s.tablePutAt(kv.key_ptr.*, e.off, e.len, s.posOf(e.off), e.seq);
                }
            }
            times.index_us += sinceUs(s.io, &t);
        }
        s.ckpt_gen = b.c.gen;
        s.recovery = .{ .gen = b.c.gen };
        try s.replay();
        times.replay_us = sinceUs(s.io, &t);
        // Records after the one replay stopped at may have been written
        // (a power cut keeps writes out of order). Their seqs are never
        // used again: a record written over the one that stopped replay
        // must not be followed, at the next replay, by one of them.
        if (!s.hooks.no_seq_gap) s.next_seq += s.sb.logLen() / block + 1;
        try s.checkpoint();
        times.checkpoint_us = sinceUs(s.io, &t);
        s.recovery.times = times;
    }

    /// Microseconds since `t`, which moves to now.
    fn sinceUs(io: Io, t: *Io.Timestamp) u64 {
        const now = Io.Clock.awake.now(io);
        const us = t.durationTo(now).toMicroseconds();
        t.* = now;
        return @intCast(@max(us, 0));
    }

    /// Applies the records after the checkpoint's head as the writer did:
    /// each is taken only if it is whole (its CRCs, the body's too) and
    /// has the next seq, and evicts what it overwrote. Stops at the first
    /// that is not, and drops what a torn write there may have reached.
    fn replay(s: *Store) !void {
        const lap = s.sb.logLen();
        var done: u64 = 0;
        var hb: [format.header_len]u8 = undefined;
        const Stopped = struct { why: Recovery.Stop, reach: u64 };
        const stop: Stopped = while (true) {
            const h = s.head;
            if (try s.file.readPositionalAll(s.io, &hb, h) != hb.len) break .{ .why = .not_a_record, .reach = block };
            const hd = Header.decode(&hb) catch break .{ .why = .not_a_record, .reach = block };
            if (!std.mem.eql(u8, &hd.store_id, &s.sb.store_id)) break .{ .why = .not_a_record, .reach = block };
            // The header's lengths are not checked yet: only bounded.
            const prefix_len = hd.prefixLen();
            if (prefix_len > max_prefix or h + prefix_len > s.sb.log_end) break .{ .why = .bad_header, .reach = block };
            const prefix = try s.gpa.alloc(u8, @intCast(prefix_len));
            defer s.gpa.free(prefix);
            if (try s.file.readPositionalAll(s.io, prefix, h) != prefix.len) break .{ .why = .not_a_record, .reach = block };
            if (!s.hooks.replay_skip_crc) {
                _ = format.checkPrefix(prefix, s.sb.store_id) catch break .{ .why = .bad_header, .reach = block };
            }
            if (hd.seq != s.next_seq and !s.hooks.replay_skip_seq) {
                break .{ .why = if (hd.seq < s.next_seq) .older_record else .unexpected_seq, .reach = 0 };
            }
            const n = hd.recordLen();
            if (n > lap / 2 or h + n > s.sb.log_end) break .{ .why = .bad_length, .reach = block };
            // The writer never writes past a lap without a checkpoint.
            if (done + n > lap) break .{ .why = .end_of_lap, .reach = 0 };
            switch (hd.kind) {
                .pad => {
                    s.limit(h, s.sb.log_end);
                    s.lock.lockUncancelable(s.io);
                    defer s.lock.unlock(s.io);
                    done += s.sb.log_end - h;
                    s.pos += s.sb.log_end - h;
                    s.head = s.sb.log_start;
                    s.next_seq = hd.seq + 1;
                },
                .object => {
                    const body = try s.gpa.alloc(u8, @intCast(hd.body_len));
                    defer s.gpa.free(body);
                    if (try s.file.readPositionalAll(s.io, body, h + prefix_len) != body.len) break .{ .why = .bad_body, .reach = n };
                    if (!s.hooks.replay_skip_crc and format.Crc.hash(body) != hd.body_crc) break .{ .why = .bad_body, .reach = n };
                    s.limit(h, h + n);
                    _ = try s.fileRecord(keyHash(prefix[format.header_len..][0..hd.key_len]), hd.seq, n, null);
                    done += n;
                    if (s.head == s.sb.log_end) s.head = s.sb.log_start;
                },
                // As the writer filed them: an update only if its body's
                // record is still live once it is written.
                .update => {
                    s.limit(h, h + n);
                    const key = prefix[format.header_len..][0..hd.key_len];
                    const hash = keyHash(key);
                    // Only over the body the key's entry leads to: the
                    // write order holds that body's record, so its
                    // eviction drops the update. A body no checkpoint or
                    // replayed record gave the key (a checkpoint taken
                    // between the freshen and the update's write) leaves it
                    // a miss, and so does one live by position alone (a
                    // tombstone between it and an update canceled then).
                    const known = try s.replayBodyPos(hash, key, hd);
                    const skip: std.atomic.Value(bool) = .init(known == null and !s.hooks.replay_trust_updates);
                    const body_pos = known orelse if (s.hooks.replay_trust_updates) s.posOf(hd.body_off) else null;
                    _ = try s.fileUpdate(hash, hd.seq, n, hd.body_seq, body_pos, hd.body_off, &skip);
                    done += n;
                    if (s.head == s.sb.log_end) s.head = s.sb.log_start;
                },
                .tombstone => {
                    s.limit(h, h + n);
                    const hash = keyHash(prefix[format.header_len..][0..hd.key_len]);
                    if (s.hooks.replay_skip_tombstones) {
                        _ = try s.fileUpdate(hash, hd.seq, n, 0, null, 0, null);
                    } else try s.fileTombstone(hash, hd.seq, n);
                    done += n;
                    if (s.head == s.sb.log_end) s.head = s.sb.log_start;
                },
                else => break .{ .why = .unknown_kind, .reach = block },
            }
            s.recovery.replayed += 1;
        };
        s.recovery.replayed_bytes = done;
        s.recovery.stop = stop.why;
        if (stop.reach > 0) {
            s.recovery.dropped_from = s.head;
            s.recovery.dropped_to = @min(s.head + stop.reach, s.sb.log_end);
            s.limit(s.recovery.dropped_from, s.recovery.dropped_to);
        }
    }

    /// Replay of update `hd` (at the head) for `key`: the position of its
    /// body if the key's entry in the table leads to it, its record or an
    /// update naming the same body; else null.
    fn replayBodyPos(s: *Store, hash: KeyHash, key: []const u8, hd: Header) !?u64 {
        const g = blk: {
            s.lock.lockUncancelable(s.io);
            defer s.lock.unlock(s.io);
            break :blk s.table.get(hash, s.headPos(), s.pos_limit.load(.acquire)) orelse return null;
        };
        const buf = try s.gpa.alloc(u8, @intCast(@min(s.span(g), max_prefix + format.header_len)));
        defer s.gpa.free(buf);
        const got = try s.file.readPositionalAll(s.io, buf, g.off);
        const h = format.checkPrefix(buf[0..got], s.sb.store_id) catch return null;
        if (@as(u16, @truncate(h.seq)) != g.seq or !std.mem.eql(u8, buf[format.header_len..][0..h.key_len], key)) return null;
        // The body's own record, its seq whole.
        if (g.off == hd.body_off) return if (h.kind == .object and h.seq == hd.body_seq) g.pos else null;
        if (h.kind != .update or h.body_seq != hd.body_seq or h.body_off != hd.body_off) return null;
        return s.bodyPos(g.pos, g.off, h);
    }

    /// Neither checkpoint checks: the store starts over, empty, under a new
    /// store id, so that nothing in its log is taken for its own again.
    fn startOver(s: *Store) !void {
        // Seqs and positions start again: to the burrow that handed it
        // over, every record it reads may be overwritten.
        s.publish(std.math.maxInt(u64));
        s.pos = 0;
        s.ckpt_pos = 0;
        s.io.random(&s.sb.store_id);
        try writeFirstCheckpoint(s.io, s.file, s.sb);
        var b: [block]u8 align(block) = @splat(0);
        s.sb.encode(&b);
        try s.file.writePositionalAll(s.io, &b, 0);
        try s.file.sync(s.io);
        s.ckpt_gen = 1;
        s.recovery = .{ .stop = .no_checkpoint };
    }

    // ------------------------------------------------------------ reading

    /// Whether the record at position `pos` can still be trusted: no
    /// writer, this burrow's or the one it handed the store to, has
    /// reached it. Checked after every read.
    pub fn stillValid(s: *const Store, pos: u64) bool {
        if (s.hooks.skip_recheck) return true;
        if (s.peer_limit.load(.acquire)) |p| if (pos < p.pos.load(.acquire)) return false;
        return s.pos_limit.load(.acquire) <= pos;
    }

    pub const Found = struct {
        /// The entry's record's position: which record it is.
        pos: u64,
        /// The position of the record holding the body (the entry's, or an
        /// update's body's).
        body_pos: u64,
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
            break :blk s.indexGet(hash) orelse return null;
        };
        const pos = e.pos;
        // The entry's length is rounded up: the read stops at the log's
        // end, which no record passes.
        const reach = s.span(e);
        // Header, key and metadata: usually within the first read.
        var buf = try arena.alloc(u8, @intCast(@min(reach, 16 * 1024)));
        var got = try s.file.readPositionalAll(s.io, buf, e.off);
        var h: Header = undefined;
        var retried = false;
        while (true) {
            if (!s.stillValid(pos)) return null;
            // Less than a header: the store ends early.
            if (got < format.header_len) return s.damaged(hash, pos);
            h = s.checkPrefix(buf[0..got]) catch |err| switch (err) {
                error.Short => {
                    // Read again, once, as long as the header says.
                    const want = Header.decode(buf[0..format.header_len]) catch return s.damaged(hash, pos);
                    if (retried or reach < want.prefixLen()) return s.damaged(hash, pos);
                    retried = true;
                    buf = try arena.alloc(u8, @intCast(want.prefixLen()));
                    got = try s.file.readPositionalAll(s.io, buf, e.off);
                    continue;
                },
                else => return s.damaged(hash, pos),
            };
            break;
        }
        const k = buf[format.header_len..][0..h.key_len];
        var body_pos = pos;
        if (!s.hooks.skip_header_check) {
            // A whole record of another key: the entry is that key's (two
            // keys of a bucket share the tag), and stays.
            if (!std.mem.eql(u8, k, key)) {
                if (s.hooks.drop_other_key) s.dropAt(hash, pos);
                return null;
            }
            if (@as(u16, @truncate(h.seq)) != e.seq or table_mod.roundLen(h.recordLen()) != e.len) return s.damaged(hash, pos);
            switch (h.kind) {
                .object => {},
                // The body is the older record: checking it checks both.
                .update => body_pos = s.bodyPos(pos, e.off, h) orelse return s.damaged(hash, pos),
                else => return s.damaged(hash, pos),
            }
        } else if (h.kind == .update) body_pos = s.bodyPos(pos, e.off, h) orelse pos;
        if (!s.stillValid(body_pos)) return null;
        const meta_bytes = buf[format.header_len + h.key_len ..][0..h.meta_len];
        const meta = Meta.decode(arena, meta_bytes) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => return s.damaged(hash, pos),
        };
        return .{
            .pos = pos,
            .body_pos = body_pos,
            .hash = hash,
            .meta = meta,
            .body_off = if (h.kind == .update) h.body_at else e.off + h.prefixLen(),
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
    fn damaged(s: *Store, hash: KeyHash, pos: u64) ?Found {
        s.dropAt(hash, pos);
        _ = s.corrupt.fetchAdd(1, .monotonic);
        return null;
    }

    /// Drops `hash`'s entry if it is still the record at `pos`: from the
    /// table, and from the maps beside it.
    fn dropAt(s: *Store, hash: KeyHash, pos: u64) void {
        s.lock.lockUncancelable(s.io);
        defer s.lock.unlock(s.io);
        const head = s.headPos();
        const lim = s.pos_limit.load(.acquire);
        if (s.table.get(hash, head, lim)) |g| if (g.pos == pos) {
            _ = s.table.remove(hash, head, lim);
        };
        if (s.index.get(hash)) |e| if (s.posOf(e.off) == pos) {
            const kv = s.index.fetchRemove(hash).?;
            s.noteOld(hash, kv.value);
        };
    }

    /// Reads a found object's body, in pieces as the caller sends it.
    pub fn bodyReader(s: *Store, f: Found) BodyReader {
        return .{ .store = s, .pos = f.pos, .body_pos = f.body_pos, .hash = f.hash, .at = f.body_off, .end = f.body_off + f.body_len, .want_crc = f.body_crc };
    }
};

pub const BodyReader = struct {
    store: *Store,
    /// The positions of the entry's record and of the one holding the
    /// body.
    pos: u64,
    body_pos: u64,
    hash: KeyHash,
    at: u64,
    end: u64,
    crc: format.Crc = .init(),
    want_crc: u32,

    pub const Error = error{
        /// The writer reached the record while it was read: what was read
        /// may be another record's bytes. Nothing more can be sent.
        Overwritten,
        /// The body's CRC does not match (found at its end; checked only
        /// with `verify_bodies`).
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
        if (!r.store.stillValid(r.body_pos)) return error.Overwritten;
        if (got != n) return error.Truncated;
        const verify = r.store.verify_bodies and !r.store.hooks.skip_header_check;
        if (verify) r.crc.update(dest[0..n]);
        r.at += n;
        if (verify and r.at == r.end and r.crc.final() != r.want_crc) {
            r.store.dropAt(r.hash, r.pos);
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
        return .{ .tmp = tmp, .store = try Store.open(testing.allocator, testing.io, tmp.dir, "store", .{}) };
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
    try testing.expectError(error.NotABurrowStore, Store.open(testing.allocator, io, tmp.dir, "used", .{}));
    // A store: formatting it again is refused too.
    _ = try formatStore(io, tmp.dir, "s", 4 << 20, .{});
    try testing.expectError(error.AlreadyABurrowStore, formatStore(io, tmp.dir, "s", 4 << 20, .{}));
    // Unless forced.
    _ = try formatStore(io, tmp.dir, "used", 4 << 20, .{ .force = true });
    var s = try Store.open(testing.allocator, io, tmp.dir, "used", .{});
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

/// An allocator that counts the bytes live in it.
const Counting = struct {
    child: std.mem.Allocator,
    live: usize = 0,

    fn allocator(c: *Counting) std.mem.Allocator {
        return .{ .ptr = c, .vtable = &.{ .alloc = alloc, .resize = resize, .remap = remap, .free = free } };
    }

    fn alloc(ctx: *anyopaque, len: usize, a: std.mem.Alignment, ra: usize) ?[*]u8 {
        const c: *Counting = @ptrCast(@alignCast(ctx));
        const p = c.child.rawAlloc(len, a, ra) orelse return null;
        c.live += len;
        return p;
    }

    fn resize(ctx: *anyopaque, m: []u8, a: std.mem.Alignment, n: usize, ra: usize) bool {
        const c: *Counting = @ptrCast(@alignCast(ctx));
        if (!c.child.rawResize(m, a, n, ra)) return false;
        c.live = c.live - m.len + n;
        return true;
    }

    fn remap(ctx: *anyopaque, m: []u8, a: std.mem.Alignment, n: usize, ra: usize) ?[*]u8 {
        const c: *Counting = @ptrCast(@alignCast(ctx));
        const p = c.child.rawRemap(m, a, n, ra) orelse return null;
        c.live = c.live - m.len + n;
        return p;
    }

    fn free(ctx: *anyopaque, m: []u8, a: std.mem.Alignment, ra: usize) void {
        const c: *Counting = @ptrCast(@alignCast(ctx));
        c.child.rawFree(m, a, ra);
        c.live -= m.len;
    }
};

test "the index's and the write order's memory is what they allocate" {
    // The baseline for docs/index-size.md. A store filled through an
    // allocator that counts what is live; what the store says its index
    // and write order take must be what was allocated since the open.
    // The control leaves the write order out of the sum: it falls short.
    const n = 20_000;
    for ([_]bool{ false, true }) |control| {
        var counting: Counting = .{ .child = testing.allocator };
        var tmp = testing.tmpDir(.{});
        defer tmp.cleanup();
        _ = try formatStore(testing.io, tmp.dir, "store", 128 << 20, .{ .avg_object_bytes = 4096 });
        var s = try Store.open(counting.allocator(), testing.io, tmp.dir, "store", .{});
        defer s.close();
        const live0 = counting.live;
        const m0 = s.memory();
        var key_buf: [32]u8 = undefined;
        for (0..n) |i| _ = try s.put(try std.fmt.bufPrint(&key_buf, "GET http://m/{d}", .{i}), testMeta(200), "x");
        const m = s.memory();
        try testing.expectEqual(n, m.entries);
        try testing.expectEqual(n, m.records);
        const counted = counting.live - live0;
        const said = (m.index_bytes - m0.index_bytes) + if (control) 0 else m.order_bytes - m0.order_bytes;
        // Short only by the maps' headers (`bytes` leaves them out).
        const agrees = said <= counted and counted - said <= Index.shards * 64;
        try testing.expectEqual(!control, agrees);
        // Today's cost, 103-207 B an object (the maps 40-80% full, the
        // write order up to twice its records): about 131 here, maps 61%
        // full. The table of docs/index-size.md, step 4, brings it down.
        const per = (m.index_bytes + m.order_bytes) / n;
        try testing.expect(103 <= per and per <= 207);
    }
}

/// A record a test holds: its position, and the seq its header had then.
const Held = struct {
    pos: u64,
    seq: u64,

    fn of(s: *Store, pos: u64) !Held {
        var hb: [format.header_len]u8 = undefined;
        _ = try s.file.readPositionalAll(s.io, &hb, s.sb.log_start + pos % s.sb.logLen());
        const h = Header.decode(&hb) catch return .{ .pos = pos, .seq = 0 };
        return .{ .pos = pos, .seq = h.seq };
    }

    /// Whether a head at `head` has written over any of it: the writer
    /// goes on in positions, a lap past each record before it is there
    /// again.
    fn reached(h: Held, head: u64, lap: u64) bool {
        return h.pos + lap < head;
    }
};

test "a record is valid until the writer reaches it, by its position" {
    // docs/index-size.md, steps 2 and A. Records written over four laps
    // or more, wraps that leave a pad, updates whose bodies are a lap back
    // (all counted), the store reopened after a checkpoint and after a
    // close without one (replayed, as after a crash); objects found before
    // the writer reached them checked again and again: `stillValid` until
    // the head is a lap past the record's position, and its header on
    // disk unchanged while it is. The control leaves the position limit
    // where it is: records written over still look valid.
    const gpa = testing.allocator;
    for ([_]bool{ false, true }) |control| {
        var t = try T.init(1 << 20, 4096);
        defer t.deinit();
        t.store.hooks.stale_pos_limit = control;
        var arena_state: std.heap.ArenaAllocator = .init(gpa);
        defer arena_state.deinit();
        const arena = arena_state.allocator();
        var prng: std.Random.DefaultPrng = .init(11);
        const r = prng.random();
        var held: std.ArrayList(Held) = .empty;
        defer held.deinit(gpa);
        // Records of one to three blocks: wraps that leave a pad.
        const body: [11000]u8 = @splat('b');
        var key_buf: [32]u8 = undefined;
        var checked_over: usize = 0;
        var wrong: usize = 0;
        // Taken for valid with another record's header where it was.
        var stale: usize = 0;
        var laps: u64 = 0;
        var pads: usize = 0;
        var lap_back_updates: usize = 0;
        for (0..3) |round| {
            for (0..400) |_| {
                const k = try std.fmt.bufPrint(&key_buf, "GET http://p/{d}", .{r.uintLessThan(u32, 64)});
                const head = t.store.head;
                switch (r.uintLessThan(u8, 10)) {
                    0 => _ = try t.store.putTombstone(k),
                    1, 2 => if (t.store.take(k)) |p| {
                        if (try t.store.refOf(k, p)) |ref| {
                            // At or past the head: written in the lap before.
                            lap_back_updates += @intFromBool(t.store.head <= ref.off);
                            _ = try t.store.putUpdate(k, testMeta(203), ref, null);
                        }
                    },
                    else => _ = try t.store.put(k, testMeta(200), body[0..r.uintLessThan(usize, body.len)]),
                }
                // Wrapped from short of the log's end: a pad.
                pads += @intFromBool(t.store.head < head and head < t.store.sb.log_end);
                if (try t.store.get(arena, k)) |f| {
                    const h = try Held.of(&t.store, f.body_pos);
                    if (held.items.len < 200) try held.append(gpa, h) else held.items[r.uintLessThan(usize, held.items.len)] = h;
                }
                for (held.items) |h| {
                    const valid = t.store.stillValid(h.pos);
                    checked_over += @intFromBool(!valid);
                    wrong += @intFromBool(valid != !h.reached(t.store.headPos(), t.store.sb.logLen()));
                    if (valid and h.seq != (try Held.of(&t.store, h.pos)).seq) stale += 1;
                }
            }
            // What is held is checked across the reopen too: positions
            // are the store's (step 3).
            if (round == 0) try t.store.checkpoint();
            laps = t.store.pos / t.store.sb.logLen();
            // Closed without a checkpoint after round 1: replayed, as after a crash.
            t.store.close();
            t.store = try Store.open(gpa, testing.io, t.tmp.dir, "store", .{ .hooks = .{ .stale_pos_limit = control } });
            if (round == 1) try testing.expect(0 < t.store.recovery.replayed);
        }
        try testing.expect(4 <= laps and 0 < pads and 0 < lap_back_updates);
        try testing.expect(1000 < checked_over);
        try testing.expectEqual(control, 0 < wrong);
        try testing.expectEqual(control, 0 < stale);
    }
}

test "beside the maps, the table never names another record than they do" {
    // docs/index-size.md, step 4. Puts, updates, removes and tombstones
    // over several laps, reopened after a checkpoint and by replay, each
    // op's key looked up after it. Control: updates not put in the table,
    // which keeps the record before them.
    for ([_]bool{ false, true }) |control| {
        const gpa = testing.allocator;
        var t = try T.init(1 << 20, 4096);
        defer t.deinit();
        t.store.hooks.table_skips_updates = control;
        var arena_state: std.heap.ArenaAllocator = .init(gpa);
        defer arena_state.deinit();
        const arena = arena_state.allocator();
        var r: std.Random.DefaultPrng = .init(9);
        const rnd = r.random();
        const body: [11000]u8 = @splat('b');
        var key_buf: [32]u8 = undefined;
        var n_agree: u64 = 0;
        var n_lost: u64 = 0;
        var n_extra: u64 = 0;
        var n_wrong: u64 = 0;
        var updates: usize = 0;
        for (0..3) |round| {
            for (0..600) |_| {
                const k = try std.fmt.bufPrint(&key_buf, "GET http://t/{d}", .{rnd.uintLessThan(u32, 96)});
                switch (rnd.uintLessThan(u8, 10)) {
                    0 => _ = try t.store.putTombstone(k),
                    1, 2 => if (t.store.lookup(k)) |p| {
                        if (try t.store.refOf(k, p)) |ref| {
                            if (try t.store.putUpdate(k, testMeta(203), ref, null) != null) updates += 1;
                        }
                    },
                    3 => t.store.remove(k),
                    else => _ = try t.store.put(k, testMeta(200), body[0..rnd.uintLessThan(usize, body.len)]),
                }
                _ = try t.store.get(arena, k);
            }
            const c = &t.store.table_counts;
            n_agree += c.agree.load(.monotonic);
            n_lost += c.lost.load(.monotonic);
            n_extra += c.extra.load(.monotonic);
            n_wrong += c.wrong.load(.monotonic);
            try testing.expectEqual(0, c.refused.load(.monotonic));
            // Reopened after a checkpoint, then by replay.
            if (round == 0) try t.store.checkpoint();
            t.store.close();
            t.store = try Store.open(gpa, testing.io, t.tmp.dir, "store", .{ .hooks = .{ .table_skips_updates = control } });
            if (round != 0) try testing.expect(0 < t.store.recovery.replayed);
            try testing.expectEqual(0, t.store.table_counts.refused.load(.monotonic));
        }
        try testing.expect(3 * t.store.sb.logLen() < t.store.pos and 100 < updates);
        // 96 keys: no bucket fills, and nothing is lost.
        try testing.expect(1000 < n_agree);
        try testing.expectEqual(0, n_lost);
        try testing.expectEqual(0, n_extra);
        if (control) {
            try testing.expect(0 < n_wrong);
        } else {
            try testing.expectEqual(0, n_wrong);
        }
    }
}

test "positions are the store's: a reopen goes on from them, after a checkpoint or by replay" {
    // docs/index-size.md, step 3. Control: positions start again at each
    // open (`pos_from_open`), as each process's own.
    for ([_]bool{ false, true }) |control| {
        const gpa = testing.allocator;
        var t = try T.init(1 << 20, 4096);
        defer t.deinit();
        const lap = t.store.sb.logLen();
        var key_buf: [32]u8 = undefined;
        var i: usize = 0;
        // One-block records: the log ends at a record's end, with no pad.
        // Past a lap, to the log's end exactly: a checkpoint whose head is
        // the log's end.
        const small: [1000]u8 = @splat('s');
        while (t.store.pos < lap or t.store.head != t.store.sb.log_end) : (i += 1) {
            _ = try t.store.put(try std.fmt.bufPrint(&key_buf, "GET http://k/{d}", .{i}), testMeta(200), &small);
        }
        try t.store.checkpoint();
        const at_end = t.store.pos;
        t.store.close();
        t.store = try Store.open(gpa, testing.io, t.tmp.dir, "store", .{ .hooks = .{ .pos_from_open = control } });
        try testing.expectEqual(t.store.sb.log_start, t.store.head);
        const reopened = t.store.pos;
        // Records of one to three blocks: wraps that leave a pad. Closed
        // without a checkpoint: replayed.
        const big: [11000]u8 = @splat('b');
        var r: std.Random.DefaultPrng = .init(5);
        var pads: usize = 0;
        while (pads < 2) : (i += 1) {
            const head = t.store.head;
            _ = try t.store.put(try std.fmt.bufPrint(&key_buf, "GET http://k/{d}", .{i}), testMeta(200), big[0..r.random().uintLessThan(usize, big.len)]);
            pads += @intFromBool(t.store.head < head and head < t.store.sb.log_end);
        }
        const before = t.store.pos;
        t.store.close();
        t.store = try Store.open(gpa, testing.io, t.tmp.dir, "store", .{ .hooks = .{ .pos_from_open = control } });
        try testing.expect(0 < t.store.recovery.replayed);
        const replayed = t.store.pos;
        try testing.expect(lap <= at_end);
        if (control) {
            try testing.expect(reopened != at_end and replayed != before);
        } else {
            try testing.expect(at_end < before);
            try testing.expectEqual(at_end, reopened);
            try testing.expectEqual(before, replayed);
        }
    }
}

test "across a hand-over, the successor's positions are the first burrow's" {
    // docs/index-size.md, step 3: the burrow handing over checks what it
    // reads against the successor's position limit too, which holds only
    // if both count positions from the same place. Control: the successor
    // counts from its open (`pos_from_open`).
    for ([_]bool{ false, true }) |control| {
        const gpa = testing.allocator;
        var t = try T.init(2 << 20, 4096);
        defer t.deinit();
        const lap = t.store.sb.logLen();
        var key_buf: [32]u8 = undefined;
        const body: [11000]u8 = @splat('b');
        var r: std.Random.DefaultPrng = .init(7);
        var i: usize = 0;
        // The first burrow's store has laps behind it, some from before
        // its own open: its count since that open is not the store's.
        while (t.store.pos < 2 * lap) : (i += 1) {
            _ = try t.store.put(try std.fmt.bufPrint(&key_buf, "GET http://a/{d}", .{i}), testMeta(200), body[0..r.random().uintLessThan(usize, body.len)]);
        }
        try t.store.checkpoint();
        t.store.close();
        t.store = try Store.open(gpa, testing.io, t.tmp.dir, "store", .{});
        while (t.store.pos < 3 * lap) : (i += 1) {
            _ = try t.store.put(try std.fmt.bufPrint(&key_buf, "GET http://a/{d}", .{i}), testMeta(200), body[0..r.random().uintLessThan(usize, body.len)]);
        }
        // Frozen: the last checkpoint, then only reads, behind the
        // successor's limits.
        try t.store.checkpoint();
        var limits: WriteLimits = .{};
        t.store.setPeerLimit(&limits);
        var held: std.ArrayList(Placed) = .empty;
        defer held.deinit(gpa);
        for (0..i) |k| {
            if (t.store.lookup(try std.fmt.bufPrint(&key_buf, "GET http://a/{d}", .{k}))) |p| try held.append(gpa, p);
        }
        try testing.expect(50 < held.items.len);

        const fd = std.os.linux.dup(t.store.file.handle);
        try testing.expect(std.os.linux.errno(fd) == .SUCCESS);
        var next = try Store.openFile(gpa, testing.io, .{ .handle = @intCast(fd), .flags = .{ .nonblocking = false } }, .{ .publish_limit = &limits, .hooks = .{ .pos_from_open = control } });
        defer next.close();
        // The successor writes a lap and a half, over all of it; the first
        // checks what it holds as it goes: valid until the successor's
        // head (in the store's positions) is a lap past it.
        const start = next.pos;
        var over: usize = 0;
        var wrong: usize = 0;
        while (next.pos < start + lap + lap / 2) : (i += 1) {
            _ = try next.put(try std.fmt.bufPrint(&key_buf, "GET http://b/{d}", .{i}), testMeta(200), body[0..r.random().uintLessThan(usize, body.len)]);
            // The store's head: the first burrow's, frozen, and what the
            // successor wrote since (whatever it counts from).
            const store_head = t.store.headPos() + (next.pos - start);
            for (held.items) |p| {
                // Objects: the body is the record.
                const valid = t.store.stillValid(p.pos);
                over += @intFromBool(!valid);
                wrong += @intFromBool(valid != !(Held{ .pos = p.pos, .seq = 0 }).reached(store_head, lap));
            }
        }
        if (!control) try testing.expect(held.items.len * 10 < over);
        try testing.expectEqual(control, 0 < wrong);
    }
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

/// `lapWhileReading` across a hand-over: the store, checkpointed, opened
/// a second time from its file (`openFile`, as a successor does), which
/// publishes its write limit; the first reads behind it (`setPeerLimit`,
/// unless `peer` is false) and writes nothing more.
fn lapFromSuccessor(peer: bool) !union(enum) { overwritten, other_bytes: usize, same } {
    var t = try T.init(2 << 20, 4096);
    defer t.deinit();
    const gpa = testing.allocator;
    var arena_state: std.heap.ArenaAllocator = .init(gpa);
    defer arena_state.deinit();
    const big = try gpa.alloc(u8, 300 * 1024);
    defer gpa.free(big);
    @memset(big, 'A');
    _ = try t.store.put("GET http://big", testMeta(200), big);
    // Frozen: the last checkpoint, then only reads.
    try t.store.checkpoint();
    var limit: WriteLimits = .{};
    if (peer) t.store.setPeerLimit(&limit);
    const f = (try t.store.get(arena_state.allocator(), "GET http://big")).?;
    var r = t.store.bodyReader(f);
    var chunk: [4096]u8 = undefined;
    _ = try r.read(&chunk);

    const fd = std.os.linux.dup(t.store.file.handle);
    try testing.expect(std.os.linux.errno(fd) == .SUCCESS);
    var next = try Store.openFile(gpa, testing.io, .{ .handle = @intCast(fd), .flags = .{ .nonblocking = false } }, .{ .publish_limit = &limit });
    defer next.close();
    try testing.expect(try next.get(arena_state.allocator(), "GET http://big") != null);
    // The successor stores until it is past the whole object, and a
    // little more.
    const filler = try gpa.alloc(u8, 100 * 1024);
    defer gpa.free(filler);
    @memset(filler, 'B');
    var i: usize = 0;
    while (next.get(arena_state.allocator(), "GET http://big") catch null) |_| : (i += 1) {
        var key_buf: [32]u8 = undefined;
        _ = try next.put(try std.fmt.bufPrint(&key_buf, "GET http://f/{d}", .{i}), testMeta(200), filler);
    }
    for (0..6) |j| {
        var key_buf: [32]u8 = undefined;
        _ = try next.put(try std.fmt.bufPrint(&key_buf, "GET http://g/{d}", .{j}), testMeta(200), filler);
    }
    // A find in the first store now is a miss, not the successor's bytes.
    if (peer) try testing.expect(try t.store.get(arena_state.allocator(), "GET http://big") == null);
    var other: usize = 0;
    while (true) {
        const n = r.read(&chunk) catch |err| switch (err) {
            error.Overwritten => return .overwritten,
            error.BodyCorrupt => break,
            else => return err,
        };
        if (n == 0) break;
        other += std.mem.count(u8, chunk[0..n], "B");
    }
    return if (other != 0) .{ .other_bytes = other } else .same;
}

test "across a hand-over, a read the successor laps is cut short, never other bytes" {
    try testing.expectEqual(.overwritten, try lapFromSuccessor(true));
    // Negative control: without the successor's limit, its bytes are read
    // as the object's.
    const control = try lapFromSuccessor(false);
    try testing.expect(control == .other_bytes);
}

test "a successor that starts a store over: every record the first reads is stale" {
    var t = try T.init(2 << 20, 4096);
    defer t.deinit();
    const seq = try t.store.put("GET http://a", testMeta(200), "body");
    var limit: WriteLimits = .{};
    t.store.setPeerLimit(&limit);
    try testing.expect(t.store.stillValid(seq));
    var next: Store = .{ .gpa = testing.allocator, .io = testing.io, .file = t.store.file, .sb = t.store.sb, .head = t.store.sb.log_start, .publish_limit = &limit, .table = try Table.init(t.store.sb.max_entries, t.store.sb.log_start, t.store.sb.logLen()) };
    defer next.table.deinit();
    try next.startOver();
    try testing.expect(!t.store.stillValid(seq));
    try testing.expect(!t.store.stillValid(std.math.maxInt(u64) - 1));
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
        // The table's entries are set by hand: the maps do not follow.
        t.store.hooks.no_table_check = true;
        _ = try t.store.put("GET http://h/a", testMeta(200), "body a");
        _ = try t.store.put("GET http://h/b", testMeta(404), "body b");
        const ha = keyHash("GET http://h/a");
        const a = t.store.lookup("GET http://h/a").?;
        const b = t.store.lookup("GET http://h/b").?;
        const Plant = struct { e: Placed, stays: bool };
        const planted = [_]Plant{
            // Another key's record, whole (as when two keys share a tag):
            // a miss, and the entry stays.
            .{ .e = b, .stays = true },
            // The right record, but not the seq the entry expects (as a
            // record of an earlier lap would be).
            .{ .e = .{ .off = a.off, .len = a.len, .pos = a.pos, .seq = a.seq +% 7 }, .stays = false },
            // The right record and seq, the wrong length.
            .{ .e = .{ .off = a.off, .len = a.len + block, .pos = a.pos, .seq = a.seq }, .stays = false },
        };
        var served: usize = 0;
        for (planted) |p| {
            _ = try t.store.table.put(ha, p.e.off, p.e.len, p.e.pos, p.e.seq, t.store.headPos(), t.store.pos_limit.load(.acquire));
            if (try t.store.get(arena, "GET http://h/a")) |_| served += 1;
            if (!control) try testing.expectEqual(p.stays, t.store.lookup("GET http://h/a") != null);
        }
        // Without the checks, each is served as /h/a.
        try testing.expectEqual(if (control) planted.len else 0, served);
    }
}

test "a record of another key at a key's entry leaves the entry" {
    for ([_]bool{ false, true }) |control| {
        var t = try T.init(4 << 20, 4096);
        defer t.deinit();
        var arena_state: std.heap.ArenaAllocator = .init(testing.allocator);
        defer arena_state.deinit();
        const arena = arena_state.allocator();
        t.store.hooks.no_table_check = true;
        t.store.hooks.drop_other_key = control;
        _ = try t.store.put("GET http://h/a", testMeta(200), "body a");
        _ = try t.store.put("GET http://h/b", testMeta(404), "body b");
        const b = t.store.lookup("GET http://h/b").?;
        // /h/a's slot names /h/b's record, as a tag the two share would.
        _ = try t.store.table.put(keyHash("GET http://h/a"), b.off, b.len, b.pos, b.seq, t.store.headPos(), t.store.pos_limit.load(.acquire));
        try testing.expectEqual(null, try t.store.get(arena, "GET http://h/a"));
        try testing.expectEqual(0, t.store.corrupt.load(.monotonic));
        // Negative control: dropped as damaged, the entry is gone.
        try testing.expectEqual(!control, t.store.lookup("GET http://h/a") != null);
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

test "verify_bodies off: a damaged body is served, its header still checked" {
    const io = testing.io;
    var t = try T.init(4 << 20, 4096);
    defer t.deinit();
    const gpa = testing.allocator;
    var arena_state: std.heap.ArenaAllocator = .init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    t.store.verify_bodies = false;
    _ = try t.store.put("GET http://d/meta", testMeta(200), "body one");
    _ = try t.store.put("GET http://d/body", testMeta(200), "body two");
    const fm = (try t.store.get(arena, "GET http://d/meta")).?;
    const fb = (try t.store.get(arena, "GET http://d/body")).?;
    try t.store.file.writePositionalAll(io, "q", fm.body_off - fm.meta.encodedLen() + 1 + 2 + 2 + 1 + 8 + 8 + 4);
    try t.store.file.writePositionalAll(io, "X", fb.body_off);
    // The metadata is still checked: that record is dropped.
    try testing.expectEqual(null, try t.store.get(arena, "GET http://d/meta"));
    // The body is not.
    var r = t.store.bodyReader((try t.store.get(arena, "GET http://d/body")).?);
    const bytes = try readAll(gpa, &r);
    defer gpa.free(bytes);
    try testing.expectEqualStrings("Xody two", bytes);
    try testing.expectEqual(1, t.store.corrupt.load(.monotonic));
}

test "a clean restart keeps every object" {
    var t = try T.init(4 << 20, 4096);
    defer t.deinit();
    var arena_state: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena_state.deinit();
    _ = try t.store.put("GET http://r/1", testMeta(200), "one");
    _ = try t.store.put("GET http://r/2", testMeta(200), "two");
    try t.store.checkpoint();
    _ = try t.store.put("GET http://r/3", testMeta(200), "three");
    // Closed without a checkpoint: /r/3 is replayed.
    t.store.close();
    t.store = try Store.open(testing.allocator, testing.io, t.tmp.dir, "store", .{});
    try testing.expectEqual(1, t.store.recovery.replayed);
    try testing.expectEqual(3, t.store.count());
    const f = (try t.store.get(arena_state.allocator(), "GET http://r/3")).?;
    var r = t.store.bodyReader(f);
    const b = try readAll(testing.allocator, &r);
    defer testing.allocator.free(b);
    try testing.expectEqualStrings("three", b);
}

/// A run of stores, checkpoints, clean restarts and crashes on a store
/// that crashes, and of the same stores on a twin that never does.
const CrashRun = struct {
    seed: u64,
    steps: usize = 1200,
    /// Where crashes are armed, at random.
    points: []const Crash = &.{ .record_header, .record_body, .checkpoint_copied, .checkpoint_half },
    /// Per hundred steps: crashes between operations.
    crash_pct: u32 = 4,
    /// Per hundred stores: updates and tombstones instead.
    update_pct: u32 = 12,
    tombstone_pct: u32 = 8,
    /// Periodic checkpoints and clean restarts.
    checkpoints: bool = true,
    /// For the crashing store (the negative controls).
    hooks: Hooks = .{},
    /// Checkpoints walk three records at a time, and operations run
    /// between their chunks.
    walk_ops: bool = false,
};

const keys_in_run = 60;

const Outcome = struct {
    /// The two agreed after every restart.
    agreed: bool = true,
    /// The longest replay, in bytes of log.
    longest_replay: u64 = 0,
    forced_checkpoints: u64 = 0,
    /// Updates made during a checkpoint's walk of an entry it had not yet
    /// reached.
    ahead_updates: u64 = 0,
};

/// The state of a crash run, and one random operation on both stores.
const RunState = struct {
    run: *const CrashRun,
    s: *Store,
    t: *Store,
    rand: std.Random,
    latest: [keys_in_run]?[]u8 = @splat(null),
    /// Each key's newest status code: an update changes it, not the body.
    codes: [keys_in_run]u16 = @splat(200),
    updates: usize = 0,
    tombstones: usize = 0,
    /// Operations made while a checkpoint walked, and of them updates of
    /// an entry the walk had not reached (what only its notes keep).
    walk_ops: usize = 0,
    ahead_updates: usize = 0,
    /// An operation in a checkpoint's walk that failed.
    walk_err: ?anyerror = null,

    fn deinit(rs: *RunState) void {
        for (rs.latest) |l| if (l) |b| testing.allocator.free(b);
    }

    /// A store, an update or a tombstone of a random key, on both: whether
    /// the crashing store crashed.
    fn op(rs: *RunState) !bool {
        const gpa = testing.allocator;
        const s = rs.s;
        const t = rs.t;
        const rand = rs.rand;
        const run = rs.run;
        const k = rand.uintLessThan(usize, keys_in_run);
        var key_buf: [32]u8 = undefined;
        const key = try std.fmt.bufPrint(&key_buf, "GET http://c/{d}", .{k});
        const o = rand.uintLessThan(u32, 100);
        const update_pct = if (s.walk != null) 50 else run.update_pct;
        if (o >= update_pct + run.tombstone_pct or rs.latest[k] == null) {
            const b = try gpa.alloc(u8, 64 + rand.uintLessThan(usize, 64 * 1024));
            rand.bytes(b);
            if (s.put(key, testMeta(200), b)) |_| {
                _ = try t.put(key, testMeta(200), b);
                if (rs.latest[k]) |old| gpa.free(old);
                rs.latest[k] = b;
                rs.codes[k] = 200;
            } else |err| {
                gpa.free(b);
                if (err != error.Crashed) return err;
                return true;
            }
        } else if (o < update_pct) {
            // New metadata for the body the key has, on both, if both
            // still have it.
            const code: u16 = 201 + rand.uintLessThan(u16, 50);
            const se = s.lookup(key);
            const te = t.lookup(key);
            const sref = if (se) |e| try s.refOf(key, e) else null;
            const tref = if (te) |e| try t.refOf(key, e) else null;
            if (sref != null and tref != null) {
                // The entry's seq whole, from the maps beside the table.
                const seq = s.index.get(keyHash(key)).?.seq;
                if (s.putUpdate(key, testMeta(code), sref.?, null)) |_| {
                    _ = try t.putUpdate(key, testMeta(code), tref.?, null);
                    rs.codes[k] = code;
                    rs.updates += 1;
                    if (s.walk) |w| if (w.cursor < seq and seq < w.start_next) {
                        rs.ahead_updates += 1;
                    };
                } else |err| {
                    if (err != error.Crashed) return err;
                    return true;
                }
            }
        } else {
            if (s.putTombstone(key)) |_| {
                _ = try t.putTombstone(key);
                if (rs.latest[k]) |old| gpa.free(old);
                rs.latest[k] = null;
                rs.tombstones += 1;
            } else |err| {
                if (err != error.Crashed) return err;
                return true;
            }
        }
        return false;
    }

    /// Between a checkpoint's chunks: an operation now and then, with no
    /// crash armed, and only with room for it without a forced checkpoint
    /// (which would wait for this one).
    fn between(ctx: *anyopaque) void {
        const rs: *RunState = @ptrCast(@alignCast(ctx));
        if (rs.walk_err != null or rs.rand.uintLessThan(u32, 3) != 0) return;
        const s = rs.s;
        if (s.pos + 512 * 1024 > s.ckpt_pos + s.sb.logLen()) return;
        const armed = s.hooks.crash;
        s.hooks.crash = null;
        defer s.hooks.crash = armed;
        rs.walk_ops += 1;
        _ = rs.op() catch |err| {
            rs.walk_err = err;
        };
    }
};

/// Runs `run`, until the first time the two disagree.
fn crashRun(run: CrashRun) !Outcome {
    const gpa = testing.allocator;
    const io = testing.io;
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    _ = try formatStore(io, tmp.dir, "s", 2 << 20, .{ .avg_object_bytes = 4096 });
    _ = try formatStore(io, tmp.dir, "t", 2 << 20, .{ .avg_object_bytes = 4096 });
    var s_slot: ?Store = null;
    defer if (s_slot) |*s| s.close();
    var t = try Store.open(gpa, io, tmp.dir, "t", .{});
    defer t.close();
    var prng: std.Random.DefaultPrng = .init(run.seed);
    var rs: RunState = .{ .run = &run, .s = undefined, .t = &t, .rand = prng.random() };
    defer rs.deinit();
    var hooks = run.hooks;
    if (run.walk_ops) hooks.walk_chunk = 3;
    s_slot = try Store.open(gpa, io, tmp.dir, "s", .{ .hooks = hooks });
    rs.s = &s_slot.?;
    // Not during recovery's checkpoint, in `open`.
    if (run.walk_ops) rs.s.hooks.between_chunks = .{ .ctx = &rs, .f = RunState.between };
    const rand = rs.rand;
    // Entries the crashing store dropped at recovery (a torn record may
    // have reached them) that the twin still has.
    var dropped: std.AutoHashMapUnmanaged(KeyHash, u64) = .empty;
    defer dropped.deinit(gpa);
    var crashes: usize = 0;
    var out: Outcome = .{};

    for (0..run.steps) |_| {
        const s = &s_slot.?;
        if (run.points.len > 0 and s.hooks.crash == null and rand.uintLessThan(u32, 15) == 0) {
            s.hooks.crash = run.points[rand.uintLessThan(usize, run.points.len)];
            s.hooks.crash_skip = rand.uintLessThan(u32, 3);
        }
        const r = rand.uintLessThan(u32, 100);
        var crashed = false;
        var clean = false;
        if (r < run.crash_pct) {
            crashed = true;
        } else if (r < 90 or !run.checkpoints) {
            crashed = try rs.op();
        } else {
            const before = rs.walk_ops;
            s.checkpoint() catch |err| {
                if (err != error.Crashed) return err;
                crashed = true;
            };
            if (rs.walk_err) |err| return err;
            // What changed during the walk is replayed over it: crash
            // now, before another checkpoint covers it.
            if (rs.walk_ops > before) crashed = true;
            clean = !crashed and r >= 96;
        }
        if (!crashed and !clean) continue;
        if (crashed) crashes += 1;
        out.forced_checkpoints += s.forced_checkpoints.load(.monotonic);
        s.close();
        s_slot = null;
        var reopen = hooks;
        reopen.crash = null;
        s_slot = try Store.open(gpa, io, tmp.dir, "s", .{ .hooks = reopen });
        if (run.walk_ops) rs.s.hooks.between_chunks = .{ .ctx = &rs, .f = RunState.between };
        out.longest_replay = @max(out.longest_replay, s_slot.?.recovery.replayed_bytes);
        // A write that crashed after wrapping left its pad, which replay
        // keeps: the twin, which never made the write, pads too.
        if (crashed and s_slot.?.head == s_slot.?.sb.log_start and t.head != s_slot.?.head and t.head != t.sb.log_end and
            s_slot.?.recovery.dropped_from == s_slot.?.sb.log_start) try t.wrap();
        if (!try agree(&s_slot.?, &t, &rs.latest, &rs.codes, &dropped, clean)) {
            out.agreed = false;
            out.ahead_updates = rs.ahead_updates;
            return out;
        }
    }
    out.ahead_updates = rs.ahead_updates;
    try testing.expect(crashes >= 10);
    if (run.update_pct > 0) try testing.expect(rs.updates >= 20);
    if (run.tombstone_pct > 0) try testing.expect(rs.tombstones >= 20);
    return out;
}

/// Whether the store just recovered holds what its twin holds: the same
/// head, the same records for the same keys (less those it dropped where
/// replay stopped, never on a clean restart), and every one it holds read
/// back whole as the key's newest body.
fn agree(s: *Store, t: *Store, latest: *const [keys_in_run]?[]u8, codes: *const [keys_in_run]u16, dropped: *std.AutoHashMapUnmanaged(KeyHash, u64), clean: bool) !bool {
    const gpa = testing.allocator;
    // The end of the log is its start (recovery says the start).
    const t_head = if (t.head == t.sb.log_end) t.sb.log_start else t.head;
    if (s.head != t_head) return false;
    if (s.recovery.dropped_to > s.recovery.dropped_from) {
        var it = t.index.iterator();
        while (it.next()) |kv| {
            const off = kv.value_ptr.off;
            const body_off = kv.value_ptr.body_off;
            const in_range = off >= s.recovery.dropped_from and off < s.recovery.dropped_to or
                body_off >= s.recovery.dropped_from and body_off < s.recovery.dropped_to;
            if (in_range) {
                // A clean restart may stop at what an earlier crash tore,
                // but drops nothing new.
                if (clean and dropped.get(kv.key_ptr.*) != off) return false;
                try dropped.put(gpa, kv.key_ptr.*, off);
            }
        }
    }
    var it = t.index.iterator();
    while (it.next()) |kv| {
        const te = kv.value_ptr.*;
        if (s.index.get(kv.key_ptr.*)) |se| {
            if (se.off != te.off or se.len != te.len or se.body_off != te.body_off) return false;
        } else if (dropped.get(kv.key_ptr.*) != te.off) return false;
    }
    var sit = s.index.iterator();
    while (sit.next()) |kv| if (!t.index.contains(kv.key_ptr.*)) return false;

    var arena_state: std.heap.ArenaAllocator = .init(gpa);
    defer arena_state.deinit();
    for (0..keys_in_run) |k| {
        _ = arena_state.reset(.retain_capacity);
        var key_buf: [32]u8 = undefined;
        const key = try std.fmt.bufPrint(&key_buf, "GET http://c/{d}", .{k});
        // Every entry it kept must read back: a miss would be a record it
        // should have dropped.
        if (!s.index.contains(keyHash(key))) continue;
        const f = try s.get(arena_state.allocator(), key) orelse return false;
        var r = s.bodyReader(f);
        const b = readAll(gpa, &r) catch return false;
        defer gpa.free(b);
        const want = latest[k] orelse return false;
        if (!std.mem.eql(u8, want, b)) return false;
        if (f.meta.code != codes[k]) return false;
    }
    return true;
}

test "operations during a checkpoint's walk: the checkpoint is the index at its start" {
    var ahead: u64 = 0;
    for ([_]u64{ 21, 22, 23, 24 }) |seed| {
        const o = try crashRun(.{ .seed = seed, .walk_ops = true });
        try testing.expect(o.agreed);
        ahead += o.ahead_updates;
    }
    try testing.expect(ahead >= 20);
    // Negative control: without the entries kept aside, an update of an
    // entry the walk had not reached leaves the key out of the checkpoint,
    // and replay refuses the update.
    var failed = false;
    for ([_]u64{ 21, 22, 23, 24 }) |seed| {
        if (!(try crashRun(.{ .seed = seed, .walk_ops = true, .hooks = .{ .skip_walk_notes = true } })).agreed) failed = true;
    }
    try testing.expect(failed);
}

test "crashes anywhere recover to what the twin holds" {
    for ([_]u64{ 1, 2, 3, 4 }) |seed| {
        try testing.expect((try crashRun(.{ .seed = seed })).agreed);
    }
}

test "the writer checkpoints before passing the last checkpoint's head" {
    // Nothing else checkpoints, and crashes are a lap or more apart:
    // replays run up to a lap, from checkpoints the writer forced.
    const lap = (try Superblock.layout(@splat(0), 2 << 20, 4096)).logLen();
    for ([_]u64{ 8, 9 }) |seed| {
        const out = try crashRun(.{ .seed = seed, .points = &.{}, .checkpoints = false, .crash_pct = 1, .steps = 2000 });
        try testing.expect(out.agreed);
        try testing.expect(out.forced_checkpoints >= 10);
        try testing.expect(out.longest_replay > lap / 2);
    }
}

test "recovery negative controls: each check, removed, lets the crash show" {
    // Without tombstones on replay, invalidated keys come back.
    try testing.expect(!(try crashRun(.{ .seed = 9, .points = &.{}, .hooks = .{ .replay_skip_tombstones = true } })).agreed);
    // Updates kept when the record holding their body goes: their bodies
    // are another record's bytes.
    try testing.expect(!(try crashRun(.{ .seed = 10, .hooks = .{ .keep_orphan_updates = true } })).agreed);
    // Without the CRCs on replay, a torn record is taken.
    try testing.expect(!(try crashRun(.{ .seed = 5, .points = &.{.record_body}, .hooks = .{ .replay_skip_crc = true } })).agreed);
    // Without the seq check, replay goes on into the previous lap.
    try testing.expect(!(try crashRun(.{ .seed = 6, .points = &.{}, .hooks = .{ .replay_skip_seq = true } })).agreed);
    // Without the checkpoint's checks, a torn one is loaded.
    try testing.expect(!(try crashRun(.{ .seed = 7, .points = &.{.checkpoint_half}, .hooks = .{ .skip_checkpoint_check = true } })).agreed);
    // Without the checkpoint before the head passes the last one's, replay
    // finds its start overwritten.
    try testing.expect(!(try crashRun(.{ .seed = 8, .points = &.{}, .checkpoints = false, .crash_pct = 1, .steps = 2000, .hooks = .{ .no_forced_checkpoint = true } })).agreed);
}

/// A write lost to a power cut, later ones kept; after recovery the lost
/// record's place is written again by a store of the same length, and the
/// store crashes again. Returns /g/K's body.
fn lostWriteThenRewrite(no_gap: bool) ![]u8 {
    const gpa = testing.allocator;
    var t = try T.init(4 << 20, 4096);
    defer t.deinit();
    const hooks: Hooks = .{ .no_seq_gap = no_gap };
    t.store.close();
    t.store = try Store.open(gpa, testing.io, t.tmp.dir, "store", .{ .hooks = hooks });
    const old: [100]u8 = @splat('o');
    const kept: [100]u8 = @splat('r');
    const newer: [3000]u8 = @splat('n');
    _ = try t.store.put("GET http://g/K", testMeta(200), &old);
    try t.store.checkpoint();
    // /g/X is lost; /g/K's second store, after it, is kept.
    t.store.hooks.crash = .lose_record;
    _ = try t.store.put("GET http://g/X", testMeta(200), &newer);
    _ = try t.store.put("GET http://g/K", testMeta(200), &kept);
    t.store.close();
    t.store = try Store.open(gpa, testing.io, t.tmp.dir, "store", .{ .hooks = hooks });
    // Replay stopped at the lost record: /g/K is the checkpoint's.
    try testing.expectEqual(.not_a_record, t.store.recovery.stop);
    // /g/K stored again, its record as long as the lost one, where it was.
    _ = try t.store.put("GET http://g/K", testMeta(200), &newer);
    t.store.close();
    t.store = try Store.open(gpa, testing.io, t.tmp.dir, "store", .{ .hooks = hooks });
    var arena_state: std.heap.ArenaAllocator = .init(gpa);
    defer arena_state.deinit();
    const f = (try t.store.get(arena_state.allocator(), "GET http://g/K")).?;
    var r = t.store.bodyReader(f);
    return readAll(gpa, &r);
}

test "seqs are not used again after a crash: a kept record never follows a rewritten one" {
    const b = try lostWriteThenRewrite(false);
    defer testing.allocator.free(b);
    try testing.expectEqual(3000, std.mem.count(u8, b, "n"));
    // Negative control: going on from the seq replay stopped at, the
    // record kept after the lost one passes for the next, and /g/K goes
    // back to the store before the newest.
    const control = try lostWriteThenRewrite(true);
    defer testing.allocator.free(control);
    try testing.expectEqual(100, std.mem.count(u8, control, "r"));
}

test "a store with neither checkpoint starts over under a new id" {
    var t = try T.init(4 << 20, 4096);
    defer t.deinit();
    _ = try t.store.put("GET http://z/1", testMeta(200), "one");
    try t.store.checkpoint();
    const id = t.store.sb.store_id;
    const zero: [block]u8 = @splat(0);
    try t.store.file.writePositionalAll(testing.io, &zero, t.store.sb.checkpoint_a);
    try t.store.file.writePositionalAll(testing.io, &zero, t.store.sb.checkpoint_b);
    t.store.close();
    t.store = try Store.open(testing.allocator, testing.io, t.tmp.dir, "store", .{});
    try testing.expectEqual(.no_checkpoint, t.store.recovery.stop);
    try testing.expectEqual(0, t.store.count());
    try testing.expect(!std.mem.eql(u8, &id, &t.store.sb.store_id));
    // And it opens again as itself, from the checkpoint it wrote.
    t.store.close();
    t.store = try Store.open(testing.allocator, testing.io, t.tmp.dir, "store", .{});
    try testing.expectEqual(1, t.store.recovery.gen);
}

const CancelMidWrite = struct {
    store: *Store,
    flag: std.atomic.Value(bool) = .init(false),

    fn hook(ctx: *anyopaque) void {
        const c: *CancelMidWrite = @ptrCast(@alignCast(ctx));
        // A newer store or an invalidation arrives while the record is
        // being written: the flag, then the entry dropped.
        c.flag.store(true, .release);
        c.store.remove("GET http://x");
    }
};

test "a put cancelled during its write is never filed" {
    for ([_]bool{ false, true }) |control| {
        var t = try T.init(4 << 20, 4096);
        defer t.deinit();
        var arena_state: std.heap.ArenaAllocator = .init(testing.allocator);
        defer arena_state.deinit();
        var c: CancelMidWrite = .{ .store = &t.store };
        t.store.hooks.after_write = .{ .ctx = &c, .f = CancelMidWrite.hook };
        // Negative control: without the flag, filing undoes the drop.
        const filed = try t.store.putUnless("GET http://x", testMeta(200), "superseded", if (control) null else &c.flag);
        try testing.expectEqual(control, filed != null);
        try testing.expectEqual(control, try t.store.get(arena_state.allocator(), "GET http://x") != null);
    }
}

test "a store is used by one process at a time, and must be whole" {
    const io = testing.io;
    var t = try T.init(4 << 20, 4096);
    defer t.deinit();
    try testing.expectError(error.InUse, Store.open(testing.allocator, io, t.tmp.dir, "store", .{}));
    try testing.expectError(error.InUse, formatStore(io, t.tmp.dir, "store", 4 << 20, .{ .force = true }));
    t.store.close();
    {
        const f = try t.tmp.dir.openFile(io, "store", .{ .mode = .read_write });
        defer f.close(io);
        try f.setLength(io, 3 << 20);
    }
    try testing.expectError(error.Truncated, Store.open(testing.allocator, io, t.tmp.dir, "store", .{}));
    // Neither a file nor a block device (a character device): refused
    // before anything is written to it.
    try testing.expectError(error.NotAFile, formatStore(io, Io.Dir.cwd(), "/dev/null", 4 << 20, .{ .force = true }));
    try testing.expectError(error.NotAFile, Store.open(testing.allocator, io, Io.Dir.cwd(), "/dev/null", .{}));
    // Reopened for deinit.
    _ = try formatStore(io, t.tmp.dir, "store", 4 << 20, .{ .force = true, .avg_object_bytes = 4096 });
    t.store = try Store.open(testing.allocator, io, t.tmp.dir, "store", .{});
}

test "a store on a block device (BURROW_TEST_DEVICE, emptied; skipped without it)" {
    const io = testing.io;
    const path = std.mem.span(std.c.getenv("BURROW_TEST_DEVICE") orelse return error.SkipZigTest);
    const dir = Io.Dir.cwd();
    // Zero the first MiB, so the format's emptiness check passes.
    {
        const f = try dir.openFile(io, path, .{ .mode = .read_write });
        defer f.close(io);
        const zeros = try testing.allocator.alloc(u8, probe_len);
        defer testing.allocator.free(zeros);
        @memset(zeros, 0);
        try f.writePositionalAll(io, zeros, 0);
    }
    const f0 = try dir.openFile(io, path, .{});
    const have = try storeLength(io, f0);
    f0.close(io);
    try testing.expect(have >= 64 << 20);

    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    try testing.expectError(error.SizeNeeded, formatStore(io, tmp.dir, "f", 0, .{}));
    try testing.expectError(error.DeviceTooSmall, formatStore(io, dir, path, have + 4096, .{}));
    // Claimed by something else (as a mount would: an exclusive open,
    // with no lock): refused, and not taken for burrow's.
    {
        const fd = try std.posix.openat(dir.handle, path, .{ .ACCMODE = .RDONLY, .EXCL = true, .CLOEXEC = true }, 0);
        defer _ = std.os.linux.close(fd);
        try testing.expectError(error.DeviceBusy, formatStore(io, dir, path, 0, .{}));
        try testing.expectError(error.DeviceBusy, Store.open(testing.allocator, io, dir, path, .{}));
    }
    // The whole device when no size is given.
    const sb = try formatStore(io, dir, path, 0, .{ .avg_object_bytes = 1 << 20 });
    try testing.expectEqual(have, sb.size);
    try testing.expectError(error.AlreadyABurrowStore, formatStore(io, dir, path, 0, .{}));

    var arena_state: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena_state.deinit();
    const body = "on a device";
    // A shared lock held without an exclusive open, as udev holds one
    // while it probes the device: waited for while brief; past the wait,
    // `InUse`.
    for ([_]u64{ 200, 3000 }) |hold_ms| {
        const f = try dir.openFile(io, path, .{});
        try testing.expect(try f.tryLock(io, .shared));
        const th = try std.Thread.spawn(.{}, struct {
            fn run(tio: Io, tf: Io.File, ms: u64) void {
                tio.sleep(.fromMilliseconds(@intCast(ms)), .awake) catch {};
                tf.close(tio);
            }
        }.run, .{ io, f, hold_ms });
        defer th.join();
        if (hold_ms < device_lock_tries * 20) {
            var s = try Store.open(testing.allocator, io, dir, path, .{});
            s.close();
        } else try testing.expectError(error.InUse, Store.open(testing.allocator, io, dir, path, .{}));
    }
    {
        var s = try Store.open(testing.allocator, io, dir, path, .{});
        defer s.close();
        // Held: by this open (its exclusive claim and its lock).
        try testing.expectError(error.InUse, Store.open(testing.allocator, io, dir, path, .{}));
        try testing.expectError(error.InUse, formatStore(io, dir, path, 0, .{ .force = true }));
        _ = try s.put("GET http://dev", testMeta(200), body);
        try s.checkpoint();
        _ = try s.put("GET http://dev/after", testMeta(200), body);
    }
    // Reopened: one from the checkpoint, one replayed.
    var s = try Store.open(testing.allocator, io, dir, path, .{});
    defer s.close();
    for ([_][]const u8{ "GET http://dev", "GET http://dev/after" }) |key| {
        const got = (try s.get(arena_state.allocator(), key)) orelse return error.TestUnexpectedResult;
        try testing.expectEqual(@as(u64, body.len), got.body_len);
    }
}

/// A body that says which key and version it is: 16 bytes of (key,
/// version), then bytes from a generator seeded with them.
fn selfBody(buf: []u8, key: u64, version: u64) void {
    std.mem.writeInt(u64, buf[0..8], key, .little);
    std.mem.writeInt(u64, buf[8..16], version, .little);
    var g: std.Random.DefaultPrng = .init(key *% 0x9e3779b97f4a7c15 ^ version);
    g.random().bytes(buf[16..]);
}

fn selfBodyOk(b: []const u8, key: u64) bool {
    if (b.len < 16 or std.mem.readInt(u64, b[0..8], .little) != key) return false;
    const want = testing.allocator.alloc(u8, b.len) catch return false;
    defer testing.allocator.free(want);
    selfBody(want, key, std.mem.readInt(u64, b[8..16], .little));
    return std.mem.eql(u8, want, b);
}

const TwoThreads = struct {
    store: *Store,
    writes: usize,
    done: std.atomic.Value(bool) = .init(false),
    good: usize = 0,
    bad: usize = 0,
    cut: usize = 0,

    const keys = 20;

    fn write(tt: *TwoThreads) void {
        defer tt.done.store(true, .release);
        var prng: std.Random.DefaultPrng = .init(11);
        const rand = prng.random();
        var buf: [64 * 1024]u8 = undefined;
        for (0..tt.writes) |v| {
            const k = rand.uintLessThan(u64, keys);
            const b = buf[0 .. 16 + rand.uintLessThan(usize, buf.len - 16)];
            selfBody(b, k, v);
            var key_buf: [32]u8 = undefined;
            const key = std.fmt.bufPrint(&key_buf, "GET http://t/{d}", .{k}) catch unreachable;
            _ = tt.store.put(key, testMeta(200), b) catch @panic("put");
        }
    }

    fn read(tt: *TwoThreads) void {
        var arena_state: std.heap.ArenaAllocator = .init(testing.allocator);
        defer arena_state.deinit();
        var k: u64 = 0;
        while (!tt.done.load(.acquire)) : (k = (k + 1) % keys) {
            _ = arena_state.reset(.retain_capacity);
            var key_buf: [32]u8 = undefined;
            const key = std.fmt.bufPrint(&key_buf, "GET http://t/{d}", .{k}) catch unreachable;
            const f = (tt.store.get(arena_state.allocator(), key) catch @panic("get")) orelse continue;
            var r = tt.store.bodyReader(f);
            const b = readAll(testing.allocator, &r) catch {
                tt.cut += 1;
                continue;
            };
            defer testing.allocator.free(b);
            if (selfBodyOk(b, k)) tt.good += 1 else tt.bad += 1;
        }
    }

    fn run(hooks: Hooks, writes: usize) !TwoThreads {
        var t = try T.init(2 << 20, 4096);
        defer t.deinit();
        t.store.hooks = hooks;
        var tt: TwoThreads = .{ .store = &t.store, .writes = writes };
        const w = try std.Thread.spawn(.{}, write, .{&tt});
        const r = try std.Thread.spawn(.{}, read, .{&tt});
        w.join();
        r.join();
        return tt;
    }
};

test "a reader and the writer on two threads: every whole read is a stored body" {
    const tt = try TwoThreads.run(.{}, 4000);
    try testing.expectEqual(0, tt.bad);
    try testing.expect(tt.good > 100);
    // Negative control: without the check after reading and the CRCs, the
    // writer's bytes are read as the object's.
    // A run's reads catch the writer's bytes only now and then (one run
    // in three or so has none): up to 20 runs.
    var bad: usize = 0;
    for (0..20) |_| {
        const c = try TwoThreads.run(.{ .skip_recheck = true, .skip_header_check = true }, 4000);
        bad += c.bad;
        if (bad > 0) break;
    }
    try testing.expect(bad > 0);
}

test "an update serves new metadata with the old body, and goes with that body" {
    for ([_]bool{ false, true }) |control| {
        var t = try T.init(2 << 20, 4096);
        defer t.deinit();
        t.store.hooks.keep_orphan_updates = control;
        var arena_state: std.heap.ArenaAllocator = .init(testing.allocator);
        defer arena_state.deinit();
        const arena = arena_state.allocator();
        _ = try t.store.put("GET http://u", testMeta(200), "the body");
        const e = t.store.lookup("GET http://u").?;
        const ref = (try t.store.refOf("GET http://u", e)).?;
        const head = t.store.head;
        const upos = (try t.store.putUpdate("GET http://u", testMeta(299), ref, null)).?;
        // One block: the body is not written again.
        try testing.expectEqual(head + block, t.store.head);
        {
            const f = (try t.store.get(arena, "GET http://u")).?;
            try testing.expectEqual(299, f.meta.code);
            var r = t.store.bodyReader(f);
            const b = try readAll(testing.allocator, &r);
            defer testing.allocator.free(b);
            try testing.expectEqualStrings("the body", b);
            // An update of an update refers to the same body.
            const ref2 = (try t.store.refOf("GET http://u", t.store.lookup("GET http://u").?)).?;
            try testing.expectEqual(ref, ref2);
        }
        // Over the body's record, not the update's: records of a block.
        const filler: [100]u8 = @splat('f');
        var i: usize = 0;
        while (t.store.stillValid(ref.pos)) : (i += 1) {
            var key_buf: [32]u8 = undefined;
            _ = try t.store.put(try std.fmt.bufPrint(&key_buf, "GET http://f/{d}", .{i % 50}), testMeta(200), &filler);
            if (i > 2000) return error.NeverLapped;
        }
        // The update's own record is still there; the body's is not.
        try testing.expect(t.store.stillValid(upos));
        // Negative control: kept, the entry outlives the body it refers to.
        try testing.expectEqual(control, t.store.index.contains(keyHash("GET http://u")));
    }
}

test "an update's body is placed behind the update, not by the head" {
    for ([_]bool{ false, true }) |control| {
        var t = try T.init(2 << 20, 4096);
        defer t.deinit();
        // The entry outlives its body: the read alone must find it gone.
        t.store.hooks.keep_orphan_updates = true;
        t.store.hooks.body_pos_from_head = control;
        var arena_state: std.heap.ArenaAllocator = .init(testing.allocator);
        defer arena_state.deinit();
        const arena = arena_state.allocator();
        _ = try t.store.put("GET http://u", testMeta(200), "the body");
        const ref = (try t.store.refOf("GET http://u", t.store.lookup("GET http://u").?)).?;
        const upos = (try t.store.putUpdate("GET http://u", testMeta(299), ref, null)).?;
        const filler: [100]u8 = @splat('f');
        var i: usize = 0;
        while (t.store.stillValid(ref.pos)) : (i += 1) {
            var key_buf: [32]u8 = undefined;
            _ = try t.store.put(try std.fmt.bufPrint(&key_buf, "GET http://f/{d}", .{i % 50}), testMeta(200), &filler);
            if (2000 < i) return error.NeverLapped;
        }
        try testing.expect(t.store.stillValid(upos));
        try testing.expect(t.store.lookup("GET http://u") != null);
        // Negative control: placed by the head, the body's offset passes
        // for the record written over it, and is served.
        try testing.expectEqual(control, try t.store.get(arena, "GET http://u") != null);
    }
}

test "a tombstone keeps an invalidated key gone after a crash" {
    for ([_]bool{ false, true }) |control| {
        var t = try T.init(4 << 20, 4096);
        defer t.deinit();
        var arena_state: std.heap.ArenaAllocator = .init(testing.allocator);
        defer arena_state.deinit();
        _ = try t.store.put("GET http://gone", testMeta(200), "invalidated");
        _ = try t.store.put("GET http://kept", testMeta(200), "kept");
        try t.store.checkpoint();
        // The record of /gone is after no checkpoint here: put it again.
        _ = try t.store.put("GET http://gone", testMeta(200), "invalidated");
        _ = try t.store.putTombstone("GET http://gone");
        try testing.expectEqual(null, try t.store.get(arena_state.allocator(), "GET http://gone"));
        // A crash: closed without a checkpoint.
        t.store.close();
        t.store = try Store.open(testing.allocator, testing.io, t.tmp.dir, "store", .{ .hooks = .{ .replay_skip_tombstones = control } });
        // Negative control: without the tombstone, /gone comes back.
        try testing.expectEqual(control, try t.store.get(arena_state.allocator(), "GET http://gone") != null);
        try testing.expect(try t.store.get(arena_state.allocator(), "GET http://kept") != null);
    }
}

test "an update replayed over a body no checkpoint knows is not filed" {
    for ([_]bool{ false, true }) |control| {
        var t = try T.init(2 << 20, 4096);
        defer t.deinit();
        // An older object, so the oldest live record is before the body's.
        _ = try t.store.put("GET http://older", testMeta(200), "older");
        _ = try t.store.put("GET http://u", testMeta(200), "the body");
        // As `DiskTier.freshen` does: the entry taken, then a checkpoint
        // (periodic, or forced by the update's own write) before the
        // update is written.
        const e = t.store.take("GET http://u").?;
        try t.store.checkpoint();
        const ref = (try t.store.refOf("GET http://u", e)).?;
        _ = (try t.store.putUpdate("GET http://u", testMeta(299), ref, null)).?;
        // A crash.
        t.store.close();
        t.store = try Store.open(testing.allocator, testing.io, t.tmp.dir, "store", .{ .hooks = .{ .replay_trust_updates = control } });
        const filed = t.store.index.contains(keyHash("GET http://u"));
        // Fill until the body's record is gone.
        const filler: [100]u8 = @splat('f');
        var i: usize = 0;
        while (t.store.stillValid(ref.pos)) : (i += 1) {
            var key_buf: [32]u8 = undefined;
            _ = try t.store.put(try std.fmt.bufPrint(&key_buf, "GET http://f/{d}", .{i % 50}), testMeta(200), &filler);
            if (i > 2000) break;
        }
        const evicted = !t.store.stillValid(ref.pos);
        // Negative control: replay files it with nothing to drop it when
        // its body goes (the body's record is not in the write order):
        // the entry outlives its body.
        if (control) {
            try testing.expect(filed);
            try testing.expect(evicted and t.store.index.contains(keyHash("GET http://u")));
        } else try testing.expect(!filed);
    }
}

const WalkThreads = struct {
    store: *Store,
    done: std.atomic.Value(bool) = .init(false),
    checkpoints: usize = 0,
    err: ?anyerror = null,

    fn write(wt: *WalkThreads) void {
        defer wt.done.store(true, .release);
        wt.writeOps() catch |err| {
            wt.err = err;
        };
    }

    fn writeOps(wt: *WalkThreads) !void {
        const s = wt.store;
        var prng: std.Random.DefaultPrng = .init(31);
        const rand = prng.random();
        var buf: [16 * 1024]u8 = undefined;
        for (0..3000) |_| {
            var key_buf: [32]u8 = undefined;
            const key = try std.fmt.bufPrint(&key_buf, "GET http://w/{d}", .{rand.uintLessThan(u32, 200)});
            const o = rand.uintLessThan(u32, 100);
            if (o < 15) {
                const e = s.lookup(key) orelse continue;
                const ref = try s.refOf(key, e) orelse continue;
                _ = try s.putUpdate(key, testMeta(201 + rand.uintLessThan(u16, 50)), ref, null);
            } else if (o < 20) {
                _ = try s.putTombstone(key);
            } else {
                rand.bytes(&buf);
                _ = try s.put(key, testMeta(200), buf[0 .. 64 + rand.uintLessThan(usize, buf.len - 64)]);
            }
        }
    }

    fn checkpointLoop(wt: *WalkThreads) void {
        while (!wt.done.load(.acquire)) {
            wt.store.checkpoint() catch |err| {
                wt.err = err;
                return;
            };
            wt.checkpoints += 1;
        }
    }
};

test "checkpoints while the writer writes: reopened, the index is the same" {
    var t = try T.init(4 << 20, 4096);
    defer t.deinit();
    t.store.hooks.walk_chunk = 8;
    var wt: WalkThreads = .{ .store = &t.store };
    const w = try std.Thread.spawn(.{}, WalkThreads.write, .{&wt});
    const c = try std.Thread.spawn(.{}, WalkThreads.checkpointLoop, .{&wt});
    w.join();
    c.join();
    if (wt.err) |err| return err;
    try testing.expect(wt.checkpoints >= 5);
    var want: std.AutoHashMapUnmanaged(KeyHash, Entry) = .empty;
    defer want.deinit(testing.allocator);
    var it = t.store.index.iterator();
    while (it.next()) |kv| try want.put(testing.allocator, kv.key_ptr.*, kv.value_ptr.*);
    // A crash: no checkpoint at close. The last one, and replay after it.
    t.store.close();
    t.store = try Store.open(testing.allocator, testing.io, t.tmp.dir, "store", .{});
    try testing.expectEqual(want.count(), t.store.index.count());
    var wit = want.iterator();
    while (wit.next()) |kv| {
        const got = t.store.index.get(kv.key_ptr.*) orelse return error.Missing;
        try testing.expectEqual(kv.value_ptr.*, got);
    }
}

/// The index and the write order of `s`, as copies to compare.
const Built = struct {
    index: std.AutoHashMapUnmanaged(KeyHash, Entry) = .empty,
    order: []Live = &.{},

    fn of(s: *const Store) !Built {
        var b: Built = .{};
        errdefer b.deinit();
        var it = s.index.iterator();
        while (it.next()) |kv| try b.index.put(testing.allocator, kv.key_ptr.*, kv.value_ptr.*);
        b.order = try testing.allocator.dupe(Live, s.order.items[s.front..]);
        return b;
    }

    fn same(a: *const Built, b: *const Built) bool {
        if (a.index.count() != b.index.count() or a.order.len != b.order.len) return false;
        var it = a.index.iterator();
        while (it.next()) |kv| {
            const o = b.index.get(kv.key_ptr.*) orelse return false;
            if (!std.meta.eql(o, kv.value_ptr.*)) return false;
        }
        for (a.order, b.order) |x, y| if (!std.meta.eql(x, y)) return false;
        return true;
    }

    fn deinit(b: *Built) void {
        b.index.deinit(testing.allocator);
        testing.allocator.free(b.order);
    }
};

test "an open on several threads builds the index and the write order one thread does" {
    var t = try T.init(32 << 20, 4096);
    defer t.deinit();
    var kb: [32]u8 = undefined;
    for (0..2000) |i| {
        const key = try std.fmt.bufPrint(&kb, "GET http://h/{d}", .{i});
        _ = try t.store.put(key, testMeta(200), "body");
    }
    // Updates: records whose body is an earlier one's.
    for (0..2000) |i| if (i % 7 == 0) {
        const key = try std.fmt.bufPrint(&kb, "GET http://h/{d}", .{i});
        const ref = (try t.store.refOf(key, t.store.lookup(key).?)).?;
        _ = (try t.store.putUpdate(key, testMeta(304), ref, null)).?;
    };
    try t.store.checkpoint();
    t.store.close();

    t.store = try Store.open(testing.allocator, testing.io, t.tmp.dir, "store", .{});
    var one = try Built.of(&t.store);
    defer one.deinit();
    t.store.close();
    try testing.expectEqual(@as(usize, 2000), one.index.count());
    try testing.expect(2000 < one.order.len);

    t.store = try Store.open(testing.allocator, testing.io, t.tmp.dir, "store", .{ .threads = 4, .hooks = .{ .open_part_len = 64 } });
    try testing.expectEqual(@as(usize, 16), t.store.partsFor(2000));
    var four = try Built.of(&t.store);
    defer four.deinit();
    try testing.expect(one.same(&four));
    // Control: the comparison sees one entry changed.
    four.index.getPtr(keyHash("GET http://h/7")).?.len += block;
    try testing.expect(!one.same(&four));
}

test "a checkpoint decoded in parts: entries out of order where parts meet are refused" {
    var t = try T.init(4 << 20, 4096);
    defer t.deinit();
    t.store.threads = 4;
    t.store.hooks.open_part_len = 4;
    const el = format.checkpoint_entry_len;
    var buf: [32 * el]u8 = undefined;
    var entries: [32]format.CheckpointEntry = undefined;
    const c: format.Checkpoint = .{ .store_id = t.store.sb.store_id, .gen = 2, .head = t.store.sb.log_start, .next_seq = 100, .count = 32, .entries_crc = 0 };
    for (0..2) |round| {
        for (0..32) |i| {
            // Round 1: the entry that starts part 1 (of 8) goes back a seq.
            const seq: u64 = if (round == 1 and i == 4) 3 else i + 1;
            const e: format.CheckpointEntry = .{ .hash = i, .seq = seq, .off = t.store.sb.log_start + i * block, .len = block, .body_seq = seq, .body_off = t.store.sb.log_start + i * block };
            e.encode(buf[i * el ..][0..el]);
        }
        var d: Store.Decoding = .{ .s = &t.store, .c = c, .buf = &buf, .entries = &entries, .check = true, .parts = t.store.partsFor(32) };
        try testing.expectEqual(@as(usize, 8), d.parts);
        forEach(t.store.threads, d.parts, &d, Store.Decoding.part);
        // Round 0 is the control: in order, it checks.
        try testing.expectEqual(round == 1, d.bad.load(.monotonic));
    }
}
