//! A store's index (docs/index-size.md, steps 4 and 5C): a table of
//! 12-byte entries in buckets of 256 bytes, sized when the store is
//! formatted and never grown: no rehash, no tombstones, no pointers. A
//! checkpoint is a copy of it, a CRC to each block of buckets (`seal`). A key's bucket comes
//! from the top of its hash and its tag from the bottom 32 bits. An entry
//! gives its record's block, its length rounded up, its position (the
//! record's offset and its lap modulo 4) and the low bits of its seq.
//! Whether a record is live is decided by its position: behind the write
//! limit, it is dead, and its slot is free for another.
//!
//! A tag is not the key. Two keys of one bucket and tag share an entry,
//! the later replacing the earlier, and a lookup may give the other key's
//! record: the store compares the record's key with the one asked for, a
//! mismatch a miss. A full bucket gives up its oldest entry. Both lose
//! entries, which a cache may: at the load the table is sized for, about
//! 2% when every object is the size the store was formatted for
//! (docs/index-size.md has the figures).
//!
//! The table lives in a memfd (step 6), behind a page for a seal: a
//! burrow handing its stores over passes it to its successor, which maps
//! it instead of loading a checkpoint.
//!
//! A position is rebuilt from a lap modulo 4, so an entry left four laps
//! after it died would pass for a live one: `sweepTo` clears the dead, the
//! whole table once a lap.
//!
//! Not thread-safe: the store calls it under its lock.

const std = @import("std");
const linux = std.os.linux;
const format = @import("format.zig");
const block = format.block;
const Crc = format.Crc;

pub const KeyHash = u128;

/// The page before the buckets in a table's memory (`Table.page`).
pub const page_len = 4096;

pub const slots_per_bucket = 21;

/// What a table is sized for: live entries at most this share of its
/// slots, for about 2% lost to full buckets at the most (a bucket's keys
/// are near enough Poisson: 0.7% at 0.7, 2.1% at 0.8, 4.8% at 0.9).
pub const load_num = 4;
pub const load_den = 5;

/// An entry: 96 bits, all zero when empty (block 0 is the superblock: no
/// record starts there).
pub const Slot = extern struct {
    w: [3]u32 = .{ 0, 0, 0 },

    fn bits(s: Slot) u96 {
        return @as(u96, s.w[0]) | @as(u96, s.w[1]) << 32 | @as(u96, s.w[2]) << 64;
    }

    fn of(v: u96) Slot {
        return .{ .w = .{ @truncate(v), @truncate(v >> 32), @truncate(v >> 64) } };
    }

    fn used(s: Slot) bool {
        return s.w[0] != 0 or s.w[1] != 0 or s.w[2] != 0;
    }

    fn get(s: Slot, comptime f: Field) u64 {
        return @truncate((s.bits() >> f.shift) & ((@as(u96, 1) << f.len) - 1));
    }
};

pub const Bucket = extern struct {
    slots: [slots_per_bucket]Slot = @splat(.{}),
    spare: u32 = 0,
};

comptime {
    std.debug.assert(@sizeOf(Slot) == 12 and @sizeOf(Bucket) == 256);
    std.debug.assert(@offsetOf(Bucket, "spare") == 252);
}

/// Buckets in a block: a checkpoint's unit of CRC (`chunkCrc`), and the
/// table is a whole number of them.
pub const buckets_per_block: usize = @intCast(block / @sizeOf(Bucket));

/// The CRC of a block of buckets in checkpoint `gen`: the generation,
/// then the buckets, the first one's `spare` (where the CRC is kept on
/// disk) taken as zero. A block of another checkpoint does not check.
pub fn chunkCrc(gen: u64, chunk: *const [buckets_per_block]Bucket) u32 {
    var c = Crc.init();
    var g: [8]u8 = undefined;
    std.mem.writeInt(u64, &g, gen, .little);
    c.update(&g);
    const bytes = std.mem.asBytes(chunk);
    c.update(bytes[0..252]);
    c.update(&[_]u8{ 0, 0, 0, 0 });
    c.update(bytes[256..]);
    return c.final();
}

/// Puts each block's CRC in its first bucket's `spare` (a copy of the
/// table, to be written in checkpoint `gen`).
pub fn seal(gen: u64, buckets: []Bucket) void {
    std.debug.assert(buckets.len % buckets_per_block == 0);
    var i: usize = 0;
    while (i < buckets.len) : (i += buckets_per_block) {
        const chunk = buckets[i..][0..buckets_per_block];
        chunk[0].spare = chunkCrc(gen, chunk);
    }
}

const Field = struct { shift: u7, len: u7 };
/// The record's offset in blocks: up to 64 TiB a store.
const f_block: Field = .{ .shift = 0, .len = 34 };
/// Its length in blocks, rounded up (`sizeCode`).
const f_size: Field = .{ .shift = 34, .len = 8 };
const f_tag: Field = .{ .shift = 42, .len = 32 };
/// Its position's lap, modulo 4.
const f_lap: Field = .{ .shift = 74, .len = 2 };
/// The low bits of its seq, which its header has whole.
const f_seq: Field = .{ .shift = 76, .len = 16 };

/// The longest record an entry can say, in blocks (2 GiB).
pub const max_blocks: u64 = sizeBlocks(255);

/// A length in blocks (at least 1) as 8 bits, rounded up by at most a
/// sixteenth: 1 to 16 exactly, then 16 steps between each power of two;
/// null past `max_blocks`.
pub fn sizeCode(blocks: u64) ?u8 {
    const b = @max(blocks, 1);
    if (b <= 16) return @intCast(b - 1);
    var e: u6 = 1;
    while (e <= 15) : (e += 1) {
        const step = @as(u64, 1) << (e - 1);
        if (b <= 32 * step) {
            const m = (b + step - 1) / step - 17;
            return @intCast(@as(u64, e) << 4 | m);
        }
    }
    return null;
}

/// A record's length as its entry gives it back: rounded up to whole
/// blocks, then to its 8 bits (`sizeCode`); null past `max_blocks`.
pub fn roundLen(len: u64) ?u64 {
    const code = sizeCode((len + block - 1) / block) orelse return null;
    return sizeBlocks(code) * block;
}

pub fn sizeBlocks(code: u8) u64 {
    const e = code >> 4;
    const m: u64 = code & 15;
    if (e == 0) return m + 1;
    return (17 + m) << @intCast(e - 1);
}

/// An entry as the store gives and gets it.
pub const Entry = struct {
    /// The record's offset in the store.
    off: u64,
    /// Its length: as put, rounded up (by at most a sixteenth).
    len: u64,
    /// Its position (the store's: `Store.posOf`).
    pos: u64,
    /// The low 16 bits of its seq.
    seq: u16,
};

pub const Table = struct {
    buckets: []Bucket,
    /// The memfd the table lives in (docs/index-size.md, step 6): a page
    /// (`page`, for the seal a burrow handing the table over writes),
    /// then the buckets. Null where no memfd could be made: anonymous
    /// memory, which cannot be passed.
    fd: ?linux.fd_t = null,
    page: *align(page_len) [page_len]u8,
    log_start: u64,
    log_len: u64,
    /// The next bucket the sweep clears (`sweepTo`).
    swept: usize = 0,
    /// Slots in use, live or dead (a dead one until a lookup, a put or the
    /// sweep clears it): about the entries, for stats.
    used: usize = 0,
    hooks: Hooks = .{},

    pub const Hooks = struct {
        /// A full bucket gives up its newest live entry, not its oldest (a
        /// negative control).
        evict_newest: bool = false,
        /// No sweep (a negative control): dead entries stay until a full
        /// bucket gives them up.
        no_sweep: bool = false,
    };

    /// `BadEntry`: an offset that is no record's (outside the log, or
    /// not on a block), or a position that does not put it there.
    pub const Error = error{ OutOfMemory, TooLarge, BadEntry };

    /// Buckets for `entries` live at the load the table is sized for.
    /// A whole number of blocks of them (`buckets_per_block`).
    pub fn bucketsFor(entries: u64) u64 {
        const slots = (entries * load_den + load_num - 1) / load_num;
        const n = @max(1, (slots + slots_per_bucket - 1) / slots_per_bucket);
        return (n + buckets_per_block - 1) / buckets_per_block * buckets_per_block;
    }

    /// A table for `entries` live, over a log of `log_len` bytes from
    /// `log_start`: mapped, not allocated, and so zero (empty) until
    /// written.
    pub fn init(entries: u64, log_start: u64, log_len: u64) Error!Table {
        return initBuckets(bucketsFor(entries), log_start, log_len);
    }

    pub fn initBuckets(n: u64, log_start: u64, log_len: u64) Error!Table {
        const len = mappedLen(n);
        const rc = linux.memfd_create("burrow-table", linux.MFD.CLOEXEC);
        if (linux.errno(rc) == .SUCCESS) {
            const fd: linux.fd_t = @intCast(rc);
            if (linux.errno(linux.ftruncate(fd, @intCast(len))) == .SUCCESS) {
                if (mapShared(fd, n, log_start, log_len)) |t| return t;
            }
            _ = linux.close(fd);
        }
        const addr = linux.mmap(null, len, .{ .READ = true, .WRITE = true }, .{ .TYPE = .PRIVATE, .ANONYMOUS = true, .NORESERVE = true }, -1, 0);
        if (linux.errno(addr) != .SUCCESS) return error.OutOfMemory;
        return at(addr, null, n, log_start, log_len);
    }

    /// The table of `n` buckets in the memfd `fd` (another burrow's,
    /// passed), mapped as it is: null if the memfd is not of that size.
    /// The table owns `fd` once it is returned; else the caller does.
    pub fn adopt(fd: linux.fd_t, n: u64, log_start: u64, log_len: u64) ?Table {
        const size = linux.lseek(fd, 0, linux.SEEK.END);
        if (linux.errno(size) != .SUCCESS or size != mappedLen(n)) return null;
        return mapShared(fd, n, log_start, log_len);
    }

    fn mappedLen(n: u64) u64 {
        return page_len + n * @sizeOf(Bucket);
    }

    fn mapShared(fd: linux.fd_t, n: u64, log_start: u64, log_len: u64) ?Table {
        const len = mappedLen(n);
        const addr = linux.mmap(null, len, .{ .READ = true, .WRITE = true }, .{ .TYPE = .SHARED }, fd, 0);
        if (linux.errno(addr) != .SUCCESS) return null;
        // Huge pages where the system gives them to shared memory
        // (`shmem_enabled`: advise): a table is read at random.
        _ = linux.madvise(@ptrFromInt(addr), len, linux.MADV.HUGEPAGE);
        return at(addr, fd, n, log_start, log_len);
    }

    fn at(addr: usize, fd: ?linux.fd_t, n: u64, log_start: u64, log_len: u64) Table {
        const p: [*]Bucket = @ptrFromInt(addr + page_len);
        return .{ .buckets = p[0..n], .fd = fd, .page = @ptrFromInt(addr), .log_start = log_start, .log_len = log_len };
    }

    pub fn deinit(t: *Table) void {
        _ = linux.munmap(@ptrCast(t.page), mappedLen(t.buckets.len));
        if (t.fd) |fd| _ = linux.close(fd);
        t.* = undefined;
    }

    /// The table's memory, used or not.
    pub fn bytes(t: *const Table) u64 {
        return t.buckets.len * @sizeOf(Bucket);
    }

    pub fn bucketOf(t: *const Table, h: KeyHash) usize {
        return @intCast((@as(u128, @as(u64, @truncate(h >> 64))) * t.buckets.len) >> 64);
    }

    pub fn tagOf(h: KeyHash) u32 {
        return @truncate(h);
    }

    /// The entry in `s`, its position the latest before `head` that its
    /// offset and lap allow.
    fn decode(t: *const Table, s: Slot, head: u64) Entry {
        const off = s.get(f_block) * block;
        const base = off - t.log_start;
        const lap = s.get(f_lap);
        var pos: u64 = 0;
        if (base < head) {
            const q_max = (head - 1 - base) / t.log_len;
            const d = (q_max % 4 + 4 - lap) % 4;
            if (d <= q_max) pos = (q_max - d) * t.log_len + base;
        }
        return .{ .off = off, .len = sizeBlocks(@intCast(s.get(f_size))) * block, .pos = pos, .seq = @intCast(s.get(f_seq)) };
    }

    fn encode(t: *const Table, h: KeyHash, off: u64, len: u64, pos: u64, seq: u64) Error!Slot {
        const blocks = (len + block - 1) / block;
        const code = sizeCode(blocks) orelse return error.TooLarge;
        if (off % block != 0 or off < t.log_start or t.log_start + t.log_len <= off or (off - t.log_start) % t.log_len != pos % t.log_len) return error.BadEntry;
        const v: u96 = @as(u96, off / block) << f_block.shift |
            @as(u96, code) << f_size.shift |
            @as(u96, tagOf(h)) << f_tag.shift |
            @as(u96, (pos / t.log_len) % 4) << f_lap.shift |
            @as(u96, @as(u16, @truncate(seq))) << f_seq.shift;
        return Slot.of(v);
    }

    /// `h`'s entry, if its bucket has one of its tag that is live (at
    /// `limit` or past it, the head at `head`). One that is dead is
    /// cleared.
    pub fn get(t: *Table, h: KeyHash, head: u64, limit: u64) ?Entry {
        const b = &t.buckets[t.bucketOf(h)];
        const tag = tagOf(h);
        for (&b.slots) |*s| {
            if (!s.used() or s.get(f_tag) != tag) continue;
            const e = t.decode(s.*, head);
            if (e.pos < limit) {
                s.* = .{};
                t.used -= 1;
                return null;
            }
            return e;
        }
        return null;
    }

    pub const How = enum {
        /// An empty slot.
        free,
        /// A slot of the same tag: the key's entry before, or another
        /// key's that shares the tag (then lost).
        replaced,
        /// A dead entry's slot.
        dead,
        /// The bucket was full of live entries: its oldest is given up.
        evicted,
    };

    pub const Put = struct { how: How, old: ?Entry };

    /// Puts `h`'s entry: a record at `off`, `len` bytes long, at
    /// position `pos`, of seq `seq`.
    pub fn put(t: *Table, h: KeyHash, off: u64, len: u64, pos: u64, seq: u64, head: u64, limit: u64) Error!Put {
        const slot = try t.encode(h, off, len, pos, seq);
        const b = &t.buckets[t.bucketOf(h)];
        const tag = tagOf(h);
        var free: ?*Slot = null;
        var dead: ?*Slot = null;
        var pick: ?*Slot = null;
        var pick_pos: u64 = 0;
        for (&b.slots) |*s| {
            if (!s.used()) {
                if (free == null) free = s;
                continue;
            }
            const e = t.decode(s.*, head);
            if (s.get(f_tag) == tag) {
                s.* = slot;
                return .{ .how = .replaced, .old = if (limit <= e.pos) e else null };
            }
            if (e.pos < limit) {
                if (dead == null) dead = s;
                continue;
            }
            const better = if (t.hooks.evict_newest) pick_pos <= e.pos else e.pos < pick_pos;
            if (pick == null or better) {
                pick = s;
                pick_pos = e.pos;
            }
        }
        if (free) |s| {
            s.* = slot;
            t.used += 1;
            return .{ .how = .free, .old = null };
        }
        if (dead) |s| {
            s.* = slot;
            return .{ .how = .dead, .old = null };
        }
        const s = pick.?;
        const old = t.decode(s.*, head);
        s.* = slot;
        return .{ .how = .evicted, .old = old };
    }

    /// Clears `h`'s entry, if its bucket has one of its tag; returns it if
    /// it was live.
    pub fn remove(t: *Table, h: KeyHash, head: u64, limit: u64) ?Entry {
        const b = &t.buckets[t.bucketOf(h)];
        const tag = tagOf(h);
        for (&b.slots) |*s| {
            if (!s.used() or s.get(f_tag) != tag) continue;
            const e = t.decode(s.*, head);
            s.* = .{};
            t.used -= 1;
            return if (limit <= e.pos) e else null;
        }
        return null;
    }

    /// Clears the dead entries of the buckets the sweep has not reached
    /// since the head's place in the log was last given: every bucket
    /// once a lap, as long as it is called at least that often. Returns
    /// how many it cleared.
    pub fn sweepTo(t: *Table, head: u64, limit: u64) usize {
        if (t.hooks.no_sweep) return 0;
        const n = t.buckets.len;
        const to = t.sweptAt(head);
        var cleared: usize = 0;
        while (t.swept != to) {
            cleared += t.sweepBucket(&t.buckets[t.swept], head, limit);
            t.swept += 1;
            if (t.swept == n) t.swept = 0;
        }
        t.used -= cleared;
        return cleared;
    }

    /// The bucket the sweep reaches with the head at `head`.
    pub fn sweptAt(t: *const Table, head: u64) usize {
        return @intCast(@as(u128, head % t.log_len) * t.buckets.len / t.log_len);
    }

    fn sweepBucket(t: *const Table, b: *Bucket, head: u64, limit: u64) usize {
        var cleared: usize = 0;
        for (&b.slots) |*s| {
            if (!s.used()) continue;
            if (t.decode(s.*, head).pos < limit) {
                s.* = .{};
                cleared += 1;
            }
        }
        return cleared;
    }

    /// Clears every entry whose tag `keep` refuses (and the dead): the
    /// whole table walked. Returns how many live entries it cleared.
    pub fn retain(t: *Table, ctx: anytype, comptime keep: fn (@TypeOf(ctx), u32) bool, head: u64, limit: u64) usize {
        var cleared: usize = 0;
        for (t.buckets) |*b| for (&b.slots) |*s| {
            if (!s.used()) continue;
            const live = limit <= t.decode(s.*, head).pos;
            if (live and keep(ctx, @intCast(s.get(f_tag)))) continue;
            s.* = .{};
            t.used -= 1;
            cleared += @intFromBool(live);
        };
        return cleared;
    }

    /// Blocks of buckets (`buckets_per_block` each).
    pub fn blockCount(t: *const Table) usize {
        return t.buckets.len / buckets_per_block;
    }

    /// Blocks `[from, to)` of a table just read from checkpoint `gen`:
    /// each checked against its CRC (unless `check` is off), its CRC
    /// cleared, and (with `sweep`) its dead entries cleared, the head at
    /// `head`: an entry copied after the checkpoint's head, of a record
    /// written since, decodes as a lap or more behind it, and replay puts
    /// it back if it reaches the record. The slots used, or null if a
    /// block does not check. Several threads may each take a part.
    pub fn loadPart(t: *Table, gen: u64, check: bool, sweep: bool, from: usize, to: usize, head: u64, limit: u64) ?usize {
        var used: usize = 0;
        for (from..to) |k| {
            const chunk = t.buckets[k * buckets_per_block ..][0..buckets_per_block];
            if (check and chunk[0].spare != chunkCrc(gen, chunk)) return null;
            chunk[0].spare = 0;
            for (chunk) |*b| {
                if (sweep) _ = t.sweepBucket(b, head, limit);
                for (b.slots) |s| used += @intFromBool(s.used());
            }
        }
        return used;
    }

    /// After `loadPart` over every block: the slots used, and the sweep
    /// goes on from the head's place.
    pub fn loaded(t: *Table, used: usize, head: u64) void {
        t.used = used;
        t.swept = t.sweptAt(head);
    }

    /// Live entries: the whole table walked (tests and stats).
    pub fn count(t: *const Table, head: u64, limit: u64) u64 {
        var n: u64 = 0;
        for (t.buckets) |*b| for (&b.slots) |s| {
            if (s.used() and limit <= t.decode(s, head).pos) n += 1;
        };
        return n;
    }
};

const testing = std.testing;

/// Hashes as even as SHA-256's, from a counter.
fn testHash(i: u64) KeyHash {
    var z = i +% 0x9e3779b97f4a7c15;
    var out: KeyHash = 0;
    for (0..2) |_| {
        z = (z ^ (z >> 30)) *% 0xbf58476d1ce4e5b9;
        z = (z ^ (z >> 27)) *% 0x94d049bb133111eb;
        z ^= z >> 31;
        out = out << 64 | z;
        z +%= 0x9e3779b97f4a7c15;
    }
    return out;
}

test "a length rounds up to its 8 bits by at most a sixteenth" {
    var b: u64 = 1;
    while (b <= max_blocks) : (b += 1) {
        const got = sizeBlocks(sizeCode(b).?);
        try testing.expect(b <= got and got * 16 <= b * 17);
    }
    try testing.expectEqual(null, sizeCode(max_blocks + 1));
    // In order: a larger code is never a shorter length.
    for (1..256) |c| try testing.expect(sizeBlocks(@intCast(c - 1)) < sizeBlocks(@intCast(c)));
}

test "an entry comes back as put, its position over many laps" {
    const log_start = 3 * block;
    const lap = 1000 * block;
    var t = try Table.init(4000, log_start, lap);
    defer t.deinit();
    var r: std.Random.DefaultPrng = .init(3);
    for (0..2000) |i| {
        const h = testHash(i);
        const pos = 2 * lap + r.random().uintLessThan(u64, 40 * lap) / block * block;
        const off = log_start + pos % lap;
        const len = 1 + r.random().uintLessThan(u64, 3 << 20);
        const seq = r.random().int(u64);
        // The head anywhere up to a lap after it.
        const head = pos + block + r.random().uintLessThan(u64, lap - block);
        _ = try t.put(h, off, len, pos, seq, head, head - lap);
        const e = t.get(h, head, head - lap).?;
        try testing.expectEqual(off, e.off);
        try testing.expectEqual(pos, e.pos);
        try testing.expectEqual(@as(u16, @truncate(seq)), e.seq);
        try testing.expect(len <= e.len and e.len <= len + len / 16 + block);
        _ = t.remove(h, head, head - lap);
        try testing.expectEqual(null, t.get(h, head, head - lap));
    }
}

/// Twenty-two keys of one bucket, put in order: which of the first and the
/// twenty-first stay.
fn fullBucket(hooks: Table.Hooks) !struct { first: bool, last_before: bool, how: Table.How } {
    const log_start = 3 * block;
    const lap = 1000 * block;
    var t = try Table.initBuckets(8, log_start, lap);
    defer t.deinit();
    t.hooks = hooks;
    // Bucket 0: the top 64 bits small; tags 1 to 22.
    var keys: [slots_per_bucket + 1]KeyHash = undefined;
    for (&keys, 0..) |*k, i| k.* = @as(KeyHash, i) << 64 | (i + 1);
    const head = 2 * lap + 100 * block;
    var how: Table.How = .free;
    for (keys, 0..) |k, i| {
        try testing.expectEqual(0, t.bucketOf(k));
        const pos = 2 * lap + i * block;
        how = (try t.put(k, log_start + pos % lap, block, pos, i, head, head - lap)).how;
    }
    return .{ .first = t.get(keys[0], head, head - lap) != null, .last_before = t.get(keys[slots_per_bucket - 1], head, head - lap) != null, .how = how };
}

test "a full bucket gives up its oldest entry" {
    const got = try fullBucket(.{});
    try testing.expect(!got.first and got.last_before and got.how == .evicted);
    // Negative control: the newest given up instead.
    const control = try fullBucket(.{ .evict_newest = true });
    try testing.expect(control.first and !control.last_before);
}

test "a dead entry's slot is taken before a live one's, and a lookup of it is a miss" {
    const log_start = 3 * block;
    const lap = 1000 * block;
    var t = try Table.initBuckets(1, log_start, lap);
    defer t.deinit();
    var head: u64 = 2 * lap;
    for (0..slots_per_bucket) |i| {
        const pos = head;
        head += block;
        _ = try t.put(testHash(i), log_start + pos % lap, block, pos, i, head, head - lap);
    }
    // The first written over: dead.
    head = 3 * lap + block;
    try testing.expectEqual(null, t.get(testHash(0), head, head - lap));
    const p = try t.put(testHash(100), log_start + (head - block) % lap, block, head - block, 100, head, head - lap);
    try testing.expectEqual(.free, p.how);
    head += block;
    // The second, dead, taken without giving up a live one.
    const q = try t.put(testHash(101), log_start + (head - block) % lap, block, head - block, 101, head, head - lap);
    try testing.expectEqual(.dead, q.how);
    for (2..slots_per_bucket) |i| try testing.expect(t.get(testHash(i), head, head - lap) != null);
}

test "a tag that matches another key's: one entry, the later key's" {
    // The store compares the record's key: the table cannot tell.
    const log_start = 3 * block;
    const lap = 1000 * block;
    var t = try Table.initBuckets(4, log_start, lap);
    defer t.deinit();
    const a: KeyHash = 7 << 64 | 0x1234_0000_0000_0042;
    const b: KeyHash = 7 << 64 | 0x9999_0000_0000_0042;
    try testing.expectEqual(t.bucketOf(a), t.bucketOf(b));
    const head = 2 * lap + 10 * block;
    _ = try t.put(a, log_start, block, 2 * lap, 1, head, head - lap);
    const p = try t.put(b, log_start + block, block, 2 * lap + block, 2, head, head - lap);
    try testing.expectEqual(.replaced, p.how);
    try testing.expectEqual(log_start + block, t.get(a, head, head - lap).?.off);
}

/// A store's worth of one-block records, each a new key, written for
/// `laps` laps over a table of `buckets` (0: sized as `init`) with a
/// sweep after each; every so often a key written two to six laps before
/// is looked up. Returns the share of the live records the table did not
/// hold, on average at the end of each lap after the first (`missing`),
/// the share of entries a full bucket gave up while live (`evicted`: the
/// oldest of their bucket, near their end), and how many lookups gave a
/// dead record as live (its slot's position rebuilt four laps on).
fn churn(entries: u64, buckets: u64, laps: u64, hooks: Table.Hooks) !struct { missing: f64, evicted: f64, aliased: usize, probes: usize } {
    const log_start = 3 * block;
    const lap = entries * block;
    var t = try Table.initBuckets(if (buckets == 0) Table.bucketsFor(entries) else buckets, log_start, lap);
    defer t.deinit();
    t.hooks = hooks;
    var r: std.Random.DefaultPrng = .init(11);
    var evicted: u64 = 0;
    var missing: f64 = 0;
    var samples: f64 = 0;
    var aliased: usize = 0;
    var probes: usize = 0;
    const puts = laps * entries;
    // Positions from two laps on, as the store's.
    for (0..puts) |i| {
        const pos = 2 * lap + i * block;
        const head = pos + block;
        const p = try t.put(testHash(i), log_start + pos % lap, block, pos, i, head, head - lap);
        if (p.how == .evicted) evicted += 1;
        _ = t.sweepTo(head, head - lap);
        if (entries <= i and (i + 1) % entries == 0) {
            try testing.expectEqual(usedSlots(&t), t.used);
            // Every record of the last lap is live.
            missing += 1 - @as(f64, @floatFromInt(t.count(head, head - lap))) / @as(f64, @floatFromInt(entries));
            samples += 1;
        }
        if (i % 4 == 0 and 6 * entries <= i) {
            const back = 2 * entries + r.random().uintLessThan(u64, 4 * entries);
            const j = i - back;
            probes += 1;
            if (t.get(testHash(j), head, head - lap)) |e| {
                if (e.off == log_start + (2 * lap + j * block) % lap) aliased += 1;
            }
        }
    }
    return .{ .missing = missing / samples, .evicted = @as(f64, @floatFromInt(evicted)) / @as(f64, @floatFromInt(puts)), .aliased = aliased, .probes = probes };
}

test "past four laps, a dead entry never passes for live: the sweep" {
    const got = try churn(16 * 1024, 0, 8, .{});
    try testing.expectEqual(0, got.aliased);
    try testing.expect(5_000 < got.probes);
    // Negative control: no sweep, and dead entries come back as live.
    const control = try churn(16 * 1024, 0, 8, .{ .no_sweep = true });
    try testing.expect(0 < control.aliased);
}

test "sized for its load, the table misses about 2% of the live records" {
    // A full bucket gives up its oldest: it holds the newest 21 of its
    // keys, and so misses what a Poisson count of them over 21 would
    // (2.1% at the load the table is sized for). The entries it gives up
    // are many more (about 13%), each near the end of its lap.
    const got = try churn(64 * 1024, 0, 4, .{});
    try testing.expect(got.missing < 0.03);
    // Negative control: a table a fifth smaller (every slot needed).
    const control = try churn(64 * 1024, 64 * 1024 / slots_per_bucket, 4, .{});
    try testing.expect(0.05 < control.missing);
}

test "retain clears the entries of the tags refused, and keeps the rest" {
    for ([_]bool{ false, true }) |control| {
        const log_start = 3 * block;
        const lap = 1000 * block;
        var t = try Table.init(4000, log_start, lap);
        defer t.deinit();
        const head = 3 * lap;
        const limit = head - lap;
        for (0..2000) |i| {
            const pos = limit + (i % 999) * block;
            // Every fourth one dead, a lap before.
            const p = if (i % 4 == 3) pos - lap else pos;
            _ = try t.put(testHash(i), log_start + p % lap, 100, p, i, head, limit);
        }
        const Odd = struct {
            fn keep(no: bool, tag: u32) bool {
                return no or tag % 2 == 0;
            }
        };
        // Negative control: a keep that refuses nothing clears no live one.
        const cleared = t.retain(control, Odd.keep, head, limit);
        var kept: usize = 0;
        var odd: usize = 0;
        var gone: usize = 0;
        for (0..2000) |i| {
            if (i % 4 == 3) continue;
            const h = testHash(i);
            if (t.get(h, head, limit) == null) {
                gone += 1;
            } else {
                kept += 1;
                odd += Table.tagOf(h) % 2;
            }
        }
        try testing.expectEqual(gone, cleared);
        try testing.expectEqual(1500, kept + gone);
        if (control) {
            try testing.expectEqual(0, cleared);
            try testing.expect(0 < odd);
        } else {
            try testing.expectEqual(0, odd);
            try testing.expect(500 < cleared);
        }
        // The dead are cleared too, uncounted.
        try testing.expectEqual(kept, t.count(head, limit));
        try testing.expectEqual(kept, t.used);
    }
}

/// The slots in use, by a walk (what `Table.used` counts).
fn usedSlots(t: *const Table) usize {
    var n: usize = 0;
    for (t.buckets) |*b| for (b.slots) |s| {
        n += @intFromBool(s.used());
    };
    return n;
}

test "a block of buckets checks only in its checkpoint's generation" {
    const log_start = 3 * block;
    const lap = 1000 * block;
    var t = try Table.initBuckets(2 * buckets_per_block, log_start, lap);
    defer t.deinit();
    const head = 3 * lap;
    for (0..300) |i| {
        const pos = head - lap + (i % 999) * block;
        _ = try t.put(testHash(i), log_start + pos % lap, 100, pos, i, head, head - lap);
    }
    const copy = try testing.allocator.alloc(Bucket, t.buckets.len);
    defer testing.allocator.free(copy);
    var back = try Table.initBuckets(t.buckets.len, log_start, lap);
    defer back.deinit();
    @memcpy(copy, t.buckets);
    seal(7, copy);
    // Read back in its generation: every block checks, its CRC cleared.
    @memcpy(back.buckets, copy);
    try testing.expectEqual(usedSlots(&t), back.loadPart(7, true, false, 0, 2, head, head - lap).?);
    try testing.expectEqualSlices(u8, std.mem.sliceAsBytes(t.buckets), std.mem.sliceAsBytes(back.buckets));
    // In another, the blocks do not.
    @memcpy(back.buckets, copy);
    try testing.expectEqual(null, back.loadPart(8, true, false, 0, 2, head, head - lap));
    // Nor one changed by a bit.
    @memcpy(back.buckets, copy);
    back.buckets[buckets_per_block + 3].slots[0].w[1] ^= 1;
    try testing.expectEqual(null, back.loadPart(7, true, false, 1, 2, head, head - lap));
    // Negative control: unchecked, both pass.
    try testing.expect(back.loadPart(8, false, false, 0, 2, head, head - lap) != null);
}
