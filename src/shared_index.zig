//! The cache process's index, mirrored in shared memory for burrows to
//! read (docs/shared-cache.md, "The shared index"): a disk hit found here
//! needs no round trip to the cache process.
//!
//! One memfd for a cache process, every store's entries in it: written by
//! the cache process alone (each store under its own lock, the table
//! under `Table.lock`), mapped read-only by each burrow. What it holds is
//! exactly the stores' indexes (`Store.mirrorIndex`), so it is never newer
//! or older than what a `locate` would answer, but for what a `locate`
//! answers from the queue: a key with a write queued has no entry (the
//! queueing took it, `DiskTier.cancelLocked`), and a burrow asks the
//! socket for it as before.
//!
//! The layout:
//!
//!   page 0     the header: `magic`, `layout`, the slot size, the number of
//!              slots (a power of two), the seqlock, how many stores, and
//!              for each store its head, its log's bounds and the rewrite
//!              window (for a reader to tell a record about to be written
//!              over, which a `locate` would have it write again)
//!   page 1...  the slots, `slot_words` u64 each: the key's hash (two
//!              words), the entry's five, and `used` and the store
//!
//! Linear probing, deletion by moving later entries back (no tombstones),
//! at most `max_probe` slots from a key's home. One seqlock for the table:
//! odd while it changes. A reader takes it before and after its probe and
//! tries again if it moved; after a few tries, or if the table is laid out
//! otherwise, it does not answer, and the burrow asks the socket. Every
//! word is read and written atomically. What a reader finds is checked
//! again as any located record is: its header, its key and its seq, and
//! the write limit after the read (`store.View`).

const std = @import("std");
const linux = std.os.linux;
const store = @import("disk/store.zig");
const Entry = store.Entry;
pub const KeyHash = store.KeyHash;

pub const magic: u64 = 0x7864_6e69_776f_7262; // "browindx"
pub const layout: u64 = 1;
pub const slot_words = 8;
pub const slot_bytes = slot_words * 8;
pub const max_probe = 64;
pub const max_stores = 64;
const page = std.heap.page_size_min;

// Header words.
const h_magic = 0;
const h_layout = 1;
const h_slot_bytes = 2;
const h_slots = 3;
const h_seq = 4;
const h_stores = 5;
/// Each store's four words from here: head, log_start, log_end, window.
const h_store0 = 8;
const store_words = 4;

comptime {
    std.debug.assert((h_store0 + max_stores * store_words) * 8 <= page);
}

const used_bit: u64 = 1 << 63;

/// How many slots for `objects` entries: under 3/4 full, a power of two.
pub fn slotsFor(objects: u64) u64 {
    return std.math.ceilPowerOfTwo(u64, @max(1024, objects + objects / 3 + 1)) catch 1 << 62;
}

pub fn bytesFor(slots: u64) u64 {
    return page + slots * slot_bytes;
}

/// What a reader needs of a store to tell a record near eviction.
pub const StoreInfo = struct {
    head: u64,
    log_start: u64,
    log_end: u64,
    window: u64,

    /// Whether a body at `body_off` is among the next `window` bytes the
    /// writer goes over (as `Store.nearEviction`).
    pub fn near(i: StoreInfo, body_off: u64) bool {
        if (i.window == 0) return false;
        const ahead = if (body_off >= i.head) body_off - i.head else i.log_end - i.head + (body_off - i.log_start);
        return ahead < i.window;
    }
};

fn words(map: []align(page) u8) []std.atomic.Value(u64) {
    const p: [*]std.atomic.Value(u64) = @ptrCast(map.ptr);
    return p[0 .. map.len / 8];
}

fn homeOf(hash: KeyHash, mask: u64) u64 {
    return @as(u64, @truncate(hash)) & mask;
}

/// The cache process's side: the memfd, mapped to write.
pub const Table = struct {
    fd: std.posix.fd_t,
    map: []align(page) u8,
    w: []std.atomic.Value(u64),
    slots: u64,
    mask: u64,
    /// Held while the table changes: stores under their own locks write
    /// it at once. A spin lock: what it guards takes well under a µs.
    lock: std.atomic.Value(bool) = .init(false),
    /// Entries not mirrored for want of a slot within `max_probe` (a
    /// reader asks the socket for them).
    unplaced: std.atomic.Value(u64) = .init(0),
    /// Which store a key's hash belongs to, when there are several: only
    /// its entries are mirrored, as only it is asked (`DiskSet.locate`).
    /// A store that lost the key to a new member keeps its old entry
    /// until it is evicted; it must not be found here.
    owner: ?Owner = null,

    pub const Owner = struct { ctx: *const anyopaque, f: *const fn (ctx: *const anyopaque, hash: KeyHash) u32 };

    fn owns(t: *const Table, hash: KeyHash, tier: u32) bool {
        const o = t.owner orelse return true;
        return o.f(o.ctx, hash) == tier;
    }

    pub fn create(gpa: std.mem.Allocator, objects: u64, stores: usize) !*Table {
        if (stores > max_stores) return error.TooManyStores;
        const slots = slotsFor(objects);
        const rc = linux.memfd_create("burrow-cache-index", linux.MFD.CLOEXEC);
        if (linux.errno(rc) != .SUCCESS) return error.SystemResources;
        const fd: std.posix.fd_t = @intCast(rc);
        errdefer _ = linux.close(fd);
        const len = bytesFor(slots);
        if (linux.errno(linux.ftruncate(fd, @intCast(len))) != .SUCCESS) return error.SystemResources;
        const map = try std.posix.mmap(null, @intCast(len), .{ .READ = true, .WRITE = true }, .{ .TYPE = .SHARED }, fd, 0);
        errdefer std.posix.munmap(map);
        const t = try gpa.create(Table);
        t.* = .{ .fd = fd, .map = map, .w = words(map), .slots = slots, .mask = slots - 1 };
        t.w[h_layout].store(layout, .monotonic);
        t.w[h_slot_bytes].store(slot_bytes, .monotonic);
        t.w[h_slots].store(slots, .monotonic);
        t.w[h_stores].store(stores, .monotonic);
        // Last: a reader takes the table as laid out once it sees it.
        t.w[h_magic].store(magic, .release);
        return t;
    }

    pub fn destroy(t: *Table, gpa: std.mem.Allocator) void {
        std.posix.munmap(t.map);
        _ = linux.close(t.fd);
        gpa.destroy(t);
    }

    fn acquire(t: *Table) void {
        while (t.lock.cmpxchgWeak(false, true, .acquire, .monotonic) != null) std.atomic.spinLoopHint();
        // Odd: changing. Sequentially consistent: the slots' writes stay
        // after it on every architecture (acquire alone does not order
        // later stores on aarch64).
        _ = t.w[h_seq].fetchAdd(1, .seq_cst);
    }

    fn release(t: *Table) void {
        // Even again, after every write of the change.
        _ = t.w[h_seq].fetchAdd(1, .seq_cst);
        t.lock.store(false, .release);
    }

    fn slot(t: *Table, i: u64) []std.atomic.Value(u64) {
        const at = page / 8 + i * slot_words;
        return t.w[at..][0..slot_words];
    }

    fn isUsed(s: []std.atomic.Value(u64)) bool {
        return s[7].load(.monotonic) & used_bit != 0;
    }

    fn hashOf(s: []std.atomic.Value(u64)) KeyHash {
        return @as(KeyHash, s[1].load(.monotonic)) << 64 | s[0].load(.monotonic);
    }

    fn write(s: []std.atomic.Value(u64), hash: KeyHash, tier: u32, e: Entry) void {
        s[0].store(@truncate(hash), .monotonic);
        s[1].store(@truncate(hash >> 64), .monotonic);
        s[2].store(e.seq, .monotonic);
        s[3].store(e.off, .monotonic);
        s[4].store(e.len, .monotonic);
        s[5].store(e.body_seq, .monotonic);
        s[6].store(e.body_off, .monotonic);
        s[7].store(used_bit | tier, .monotonic);
    }

    fn copy(dst: []std.atomic.Value(u64), src: []std.atomic.Value(u64)) void {
        for (dst, src) |*d, *s| d.store(s.load(.monotonic), .monotonic);
    }

    /// `hash`'s entry in store `tier`, added or replaced.
    pub fn put(t: *Table, hash: KeyHash, tier: u32, e: Entry) void {
        if (!t.owns(hash, tier)) return;
        t.acquire();
        defer t.release();
        var i = homeOf(hash, t.mask);
        var free: ?u64 = null;
        for (0..max_probe) |_| {
            const s = t.slot(i);
            if (!isUsed(s)) {
                free = i;
                break;
            }
            if (hashOf(s) == hash) return write(s, hash, tier, e);
            i = (i + 1) & t.mask;
        }
        const at = free orelse {
            if (t.unplaced.fetchAdd(1, .monotonic) == 0)
                std.debug.print("burrow: cache: the shared index has no slot near a key's: such keys are located through the socket\n", .{});
            return;
        };
        write(t.slot(at), hash, tier, e);
    }

    /// `hash`'s entry gone, if store `tier` has it here (another store's
    /// is left: a set changing members may have the key in two).
    pub fn remove(t: *Table, hash: KeyHash, tier: u32) void {
        if (!t.owns(hash, tier)) return;
        t.acquire();
        defer t.release();
        var i = homeOf(hash, t.mask);
        for (0..max_probe) |_| {
            const s = t.slot(i);
            if (!isUsed(s)) return;
            if (hashOf(s) == hash) {
                if (s[7].load(.monotonic) & ~used_bit != tier) return;
                t.vacate(i);
                return;
            }
            i = (i + 1) & t.mask;
        }
    }

    /// Empties slot `hole`, moving back the entries after it whose probe
    /// passes it, so a probe still finds every key before an empty slot.
    fn vacate(t: *Table, hole_in: u64) void {
        var hole = hole_in;
        var j = (hole + 1) & t.mask;
        // At most the whole table (never full: sized for the stores'
        // entries, which they cap, under 3/4).
        for (0..t.slots) |_| {
            defer j = (j + 1) & t.mask;
            const s = t.slot(j);
            if (!isUsed(s)) break;
            const home = homeOf(hashOf(s), t.mask);
            // The hole lies on j's probe from its home: j moves into it.
            if (((hole -% home) & t.mask) < ((j -% home) & t.mask)) {
                copy(t.slot(hole), s);
                hole = j;
            }
        }
        t.slot(hole)[7].store(0, .monotonic);
    }

    pub fn setStore(t: *Table, tier: u32, info: StoreInfo) void {
        const b = h_store0 + tier * store_words;
        t.w[b + 1].store(info.log_start, .monotonic);
        t.w[b + 2].store(info.log_end, .monotonic);
        t.w[b + 3].store(info.window, .monotonic);
        t.w[b].store(info.head, .release);
    }

    pub fn setHead(t: *Table, tier: u32, head: u64) void {
        t.w[h_store0 + tier * store_words].store(head, .release);
    }

    /// How many entries it holds (for tests).
    pub fn count(t: *Table) u64 {
        var n: u64 = 0;
        for (0..t.slots) |i| n += @intFromBool(isUsed(t.slot(i)));
        return n;
    }
};

/// A burrow's side: the memfd the cache process passed, mapped to read.
pub const Reader = struct {
    map: []align(page) const u8,
    w: []const std.atomic.Value(u64),
    mask: u64,
    stores: usize,

    pub const Found = struct { tier: u32, entry: Entry };

    /// Null if the table is not laid out as this burrow reads it.
    pub fn open(fd: std.posix.fd_t) ?Reader {
        var st: linux.Statx = undefined;
        if (linux.errno(linux.statx(fd, "", linux.AT.EMPTY_PATH, .{ .SIZE = true }, &st)) != .SUCCESS) return null;
        if (st.size < page) return null;
        const map = std.posix.mmap(null, @intCast(st.size), .{ .READ = true }, .{ .TYPE = .SHARED }, fd, 0) catch return null;
        const p: [*]const std.atomic.Value(u64) = @ptrCast(map.ptr);
        const w = p[0 .. map.len / 8];
        const slots = w[h_slots].load(.monotonic);
        const ok = w[h_magic].load(.acquire) == magic and
            w[h_layout].load(.monotonic) == layout and
            w[h_slot_bytes].load(.monotonic) == slot_bytes and
            slots != 0 and std.math.isPowerOfTwo(slots) and
            bytesFor(slots) == st.size and
            w[h_stores].load(.monotonic) <= max_stores;
        if (!ok) {
            std.posix.munmap(map);
            return null;
        }
        return .{ .map = map, .w = w, .mask = slots - 1, .stores = @intCast(w[h_stores].load(.monotonic)) };
    }

    pub fn close(r: *Reader) void {
        std.posix.munmap(r.map);
    }

    pub fn storeInfo(r: *const Reader, tier: u32) StoreInfo {
        const b = h_store0 + tier * store_words;
        const head = r.w[b].load(.acquire);
        return .{ .head = head, .log_start = r.w[b + 1].load(.monotonic), .log_end = r.w[b + 2].load(.monotonic), .window = r.w[b + 3].load(.monotonic) };
    }

    /// `hash`'s entry, or null: not in the table, or the table changing
    /// through every try (the socket answers then).
    pub fn lookup(r: *const Reader, hash: KeyHash) ?Found {
        for (0..4) |_| {
            const s1 = r.w[h_seq].load(.acquire);
            if (s1 & 1 != 0) {
                std.atomic.spinLoopHint();
                continue;
            }
            const got = r.probe(hash);
            if (r.w[h_seq].load(.acquire) == s1) return got;
        }
        return null;
    }

    fn probe(r: *const Reader, hash: KeyHash) ?Found {
        var i = homeOf(hash, r.mask);
        for (0..max_probe) |_| {
            const at = page / 8 + i * slot_words;
            const s = r.w[at..][0..slot_words];
            // Acquire throughout: the seqlock's second look stays after.
            const meta = s[7].load(.acquire);
            if (meta & used_bit == 0) return null;
            const h = @as(KeyHash, s[1].load(.acquire)) << 64 | s[0].load(.acquire);
            if (h == hash) {
                const tier: u32 = @intCast(meta & 0xffff);
                if (tier >= r.stores) return null;
                return .{ .tier = tier, .entry = .{
                    .seq = s[2].load(.acquire),
                    .off = s[3].load(.acquire),
                    .len = s[4].load(.acquire),
                    .body_seq = s[5].load(.acquire),
                    .body_off = s[6].load(.acquire),
                } };
            }
            i = (i + 1) & r.mask;
        }
        return null;
    }
};

const testing = std.testing;

fn keyN(n: u64) KeyHash {
    return @as(KeyHash, n) * 0x9e3779b97f4a7c15;
}

fn entryOf(n: u64) Entry {
    return .{ .seq = n, .off = n * 10, .len = n + 1, .body_seq = n, .body_off = n * 10 + 5 };
}

test "put, replace, remove, read back through the fd" {
    const t = try Table.create(testing.allocator, 100, 2);
    defer t.destroy(testing.allocator);
    var r = Reader.open(t.fd).?;
    defer r.close();
    for (1..200) |n| t.put(keyN(n), @intCast(n % 2), entryOf(n));
    for (1..200) |n| {
        const f = r.lookup(keyN(n)).?;
        try testing.expectEqual(@as(u32, @intCast(n % 2)), f.tier);
        try testing.expectEqual(entryOf(n), f.entry);
    }
    t.put(keyN(5), 1, entryOf(1000));
    try testing.expectEqual(entryOf(1000), r.lookup(keyN(5)).?.entry);
    // Another store's removal leaves it.
    t.remove(keyN(5), 0);
    try testing.expect(r.lookup(keyN(5)) != null);
    t.remove(keyN(5), 1);
    try testing.expect(r.lookup(keyN(5)) == null);
    try testing.expect(r.lookup(12345) == null);
    try testing.expectEqual(@as(u64, 198), t.count());
}

test "removal moves a cluster back: every key still found" {
    const t = try Table.create(testing.allocator, 0, 1);
    defer t.destroy(testing.allocator);
    var r = Reader.open(t.fd).?;
    defer r.close();
    // All with the same home, wrapping past the end, and a key whose home
    // is in the middle of the cluster.
    const top: KeyHash = t.slots - 3;
    var keys: [12]KeyHash = undefined;
    for (&keys, 0..) |*k, i| k.* = top | (@as(KeyHash, i + 1) << 80);
    for (keys, 0..) |k, i| t.put(k, 0, entryOf(i + 1));
    const mid: KeyHash = 1 | (@as(KeyHash, 99) << 80);
    t.put(mid, 0, entryOf(99));
    var prng: std.Random.DefaultPrng = .init(7);
    var gone: [12]bool = @splat(false);
    for (0..12) |_| {
        const i = prng.random().uintLessThan(usize, 12);
        t.remove(keys[i], 0);
        gone[i] = true;
        for (keys, 0..) |k, j| try testing.expectEqual(!gone[j], r.lookup(k) != null);
        try testing.expectEqual(entryOf(99), r.lookup(mid).?.entry);
    }
}

test "a full probe is not placed, and counted" {
    const t = try Table.create(testing.allocator, 0, 1);
    defer t.destroy(testing.allocator);
    for (0..max_probe + 5) |i| t.put(7 | (@as(KeyHash, i + 1) << 80), 0, entryOf(i + 1));
    try testing.expectEqual(@as(u64, 5), t.unplaced.load(.monotonic));
    try testing.expectEqual(@as(u64, max_probe), t.count());
}

test "only the owning store's entries" {
    const t = try Table.create(testing.allocator, 0, 2);
    defer t.destroy(testing.allocator);
    const Odd = struct {
        fn f(_: *const anyopaque, hash: KeyHash) u32 {
            return @intCast(hash & 1);
        }
    };
    t.owner = .{ .ctx = t, .f = Odd.f };
    var r = Reader.open(t.fd).?;
    defer r.close();
    t.put(4, 1, entryOf(1));
    try testing.expect(r.lookup(4) == null);
    t.put(4, 0, entryOf(2));
    t.remove(4, 1);
    try testing.expectEqual(entryOf(2), r.lookup(4).?.entry);
}

test "another layout is not read" {
    const t = try Table.create(testing.allocator, 0, 1);
    defer t.destroy(testing.allocator);
    t.w[h_layout].store(layout + 1, .monotonic);
    try testing.expect(Reader.open(t.fd) == null);
}

test "a reader during changes sees whole entries or none" {
    const t = try Table.create(testing.allocator, 1000, 1);
    defer t.destroy(testing.allocator);
    const Writer = struct {
        fn run(tb: *Table, stop: *std.atomic.Value(bool)) void {
            var n: u64 = 1;
            while (!stop.load(.acquire)) : (n += 1) {
                const k: KeyHash = keyN(n % 500) + 1;
                if (n % 3 == 0) tb.remove(k, 0) else tb.put(k, 0, entryOf(n));
            }
        }
    };
    var stop: std.atomic.Value(bool) = .init(false);
    const th = try std.Thread.spawn(.{}, Writer.run, .{ t, &stop });
    var r = Reader.open(t.fd).?;
    defer r.close();
    var seen: u64 = 0;
    for (0..200_000) |i| {
        const k: KeyHash = keyN(i % 500) + 1;
        if (r.lookup(k)) |f| {
            // Whole: every field from one put.
            try testing.expectEqual(entryOf(f.entry.seq), f.entry);
            seen += 1;
        }
    }
    stop.store(true, .release);
    th.join();
    try testing.expect(seen > 0);
}

test "near eviction, as Store.nearEviction" {
    const i: StoreInfo = .{ .head = 1000, .log_start = 100, .log_end = 2000, .window = 300 };
    try testing.expect(i.near(1100));
    try testing.expect(!i.near(1400));
    try testing.expect(!i.near(500));
    const w: StoreInfo = .{ .head = 1900, .log_start = 100, .log_end = 2000, .window = 300 };
    try testing.expect(w.near(150));
    try testing.expect(!w.near(500));
    try testing.expect(!(StoreInfo{ .head = 0, .log_start = 0, .log_end = 1, .window = 0 }).near(0));
}
