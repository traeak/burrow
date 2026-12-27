//! A thread-safe memory cache with a soft byte limit, evicting the least
//! recently used object (Go grove `memcache` + `lru`). Split by size
//! (`initSplit`), small objects have a part of the memory and a list of
//! their own, so that large ones never push them out, nor they large ones.
//!
//! Go grove evicts in a background goroutine, so the cache can run over
//! its limit for a while; this evicts inline in `add`, under the lock.

const std = @import("std");
const cast = @import("cast").cast;
const Io = std.Io;
const cacheobj = @import("cacheobj.zig");
const CacheObj = cacheobj.CacheObj;

pub const MemCache = struct {
    gpa: std.mem.Allocator,
    io: Io,
    max_bytes: u64,
    /// Objects smaller than this are kept in `parts[0]`, the others in
    /// `parts[1]`; 0: all in `parts[1]`.
    small_below: u64 = 0,
    mutex: Io.Mutex = .init,
    /// An array hash map, not `std.StringHashMapUnmanaged`: that one
    /// leaves a tombstone where a key is removed and only a rehash
    /// clears them, so under a full cache's steady evictions its free
    /// slots run out and a lookup of a missing key (every miss) probes
    /// the whole table, under the lock. This one moves entries back on a
    /// remove and leaves none.
    map: std.StringArrayHashMapUnmanaged(*Entry) = .empty,
    /// Small objects, when split, and the others: each evicts its own.
    parts: [2]Part = .{ .{}, .{} },

    const Part = struct {
        /// Most recently used first.
        lru: std.DoublyLinkedList = .{},
        bytes: u64 = 0,
        objects: u64 = 0,
        max_bytes: u64 = 0,
    };

    /// What a part holds, and may.
    pub const PartStats = struct { bytes: u64, objects: u64, max_bytes: u64 };

    const Entry = struct {
        node: std.DoublyLinkedList.Node = .{},
        /// Owned by the entry.
        key: []u8,
        obj: *CacheObj,
        /// What it is counted as (`cost`).
        cost: u64 = 0,
        part: u1 = 1,
    };

    /// A key's place in `map`: its slot (key, value and hash) and its
    /// index entry, with the room the map keeps to grow.
    const map_slot = 64;

    /// The bytes an object of `size` (`CacheObj.size`) is counted as,
    /// under a key of `key_len` bytes: with its key and its entry.
    pub fn cost(key_len: usize, size_: u64) u64 {
        if (cacheobj.test_count_body) return size_;
        return size_ + key_len + @sizeOf(Entry) + map_slot + 2 * cacheobj.block_overhead;
    }

    /// Whether `add` would keep an object of `size` under `key`.
    pub fn holds(c: *const MemCache, key: []const u8, size_: u64) bool {
        return c.fits(cost(key.len, size_));
    }

    pub fn init(gpa: std.mem.Allocator, io: Io, max_bytes: u64) MemCache {
        var c: MemCache = .{ .gpa = gpa, .io = io, .max_bytes = max_bytes };
        c.parts[1].max_bytes = max_bytes;
        return c;
    }

    /// As `init`, objects under `small_below` bytes having `small_pct`
    /// percent of the memory to themselves (0 < small_pct < 100); with
    /// `small_below` 0, one part for all.
    pub fn initSplit(gpa: std.mem.Allocator, io: Io, max_bytes: u64, small_below: u64, small_pct: u8) MemCache {
        var c: MemCache = .init(gpa, io, max_bytes);
        if (small_below == 0) return c;
        c.small_below = small_below;
        c.parts[0].max_bytes = smallPart(max_bytes, small_pct);
        c.parts[1].max_bytes = max_bytes - c.parts[0].max_bytes;
        return c;
    }

    /// The bytes `small_pct` percent of `max_bytes` gives the small
    /// objects. Under `small_below`, some small objects would fit nowhere:
    /// a split burrow refuses (main.zig).
    pub fn smallPart(max_bytes: u64, small_pct: u8) u64 {
        return max_bytes / 100 * small_pct + max_bytes % 100 * small_pct / 100;
    }

    fn partOf(c: *const MemCache, len: u64) u1 {
        return if (len < c.small_below) 0 else 1;
    }

    /// Whether what counts as `len` bytes would be kept: its part holds it.
    pub fn fits(c: *const MemCache, len: u64) bool {
        return len <= c.parts[c.partOf(len)].max_bytes;
    }

    /// The largest object a part holds: every smaller one fits too, if the
    /// small part holds the largest small object (`smallPart`).
    pub fn maxObject(c: *const MemCache) u64 {
        if (c.small_below == 0) return c.parts[1].max_bytes;
        return @max(c.parts[1].max_bytes, @min(c.small_below - 1, c.parts[0].max_bytes));
    }

    fn link(c: *MemCache, e: *Entry, part: u1) void {
        e.part = part;
        e.cost = cost(e.key.len, e.obj.size);
        const p = &c.parts[part];
        p.lru.prepend(&e.node);
        p.bytes += e.cost;
        p.objects += 1;
        cacheobj.outside.sub(e.obj.size);
    }

    fn unlink(c: *MemCache, e: *Entry) void {
        const p = &c.parts[e.part];
        p.lru.remove(&e.node);
        p.bytes -= e.cost;
        p.objects -= 1;
        cacheobj.outside.add(e.obj.size);
    }

    pub fn deinit(c: *MemCache) void {
        for (c.map.values()) |e| {
            c.unlink(e);
            c.freeEntry(e);
        }
        c.map.deinit(c.gpa);
    }

    /// The object for `key`, with a reference the caller releases; marks
    /// it recently used.
    pub fn get(c: *MemCache, key: []const u8) ?*CacheObj {
        c.mutex.lockUncancelable(c.io);
        defer c.mutex.unlock(c.io);
        const e = c.map.get(key) orelse return null;
        const lru = &c.parts[e.part].lru;
        lru.remove(&e.node);
        lru.prepend(&e.node);
        _ = e.obj.hit_count.fetchAdd(1, .monotonic);
        return e.obj.retain();
    }

    /// As `get`, without changing recency.
    pub fn peek(c: *MemCache, key: []const u8) ?*CacheObj {
        c.mutex.lockUncancelable(c.io);
        defer c.mutex.unlock(c.io);
        const e = c.map.get(key) orelse return null;
        return e.obj.retain();
    }

    /// Stores `obj` under `key`, taking a reference of its own, replacing
    /// any earlier object, then evicts until the cache fits.
    pub fn add(c: *MemCache, key: []const u8, obj: *CacheObj) !void {
        c.mutex.lockUncancelable(c.io);
        defer c.mutex.unlock(c.io);
        // One larger than its part would only push everything else there
        // out, then itself; and any earlier object for the key is now out
        // of date.
        const len = cost(key.len, obj.size);
        const part = c.partOf(len);
        if (!c.fits(len)) {
            if (c.map.fetchSwapRemove(key)) |kv| {
                c.unlink(kv.value);
                c.freeEntry(kv.value);
            }
            return;
        }
        const gop = try c.map.getOrPut(c.gpa, key);
        if (gop.found_existing) {
            // Into the part of its new size.
            const e = gop.value_ptr.*;
            c.unlink(e);
            e.obj.release();
            e.obj = obj.retain();
            c.link(e, part);
        } else {
            errdefer _ = c.map.swapRemove(key);
            const e = try c.gpa.create(Entry);
            errdefer c.gpa.destroy(e);
            e.* = .{ .key = try c.gpa.dupe(u8, key), .obj = obj.retain() };
            gop.key_ptr.* = e.key;
            gop.value_ptr.* = e;
            c.link(e, part);
        }
        const p = &c.parts[part];
        while (p.max_bytes < p.bytes) {
            const last = p.lru.last orelse break;
            const e: *Entry = @fieldParentPtr("node", last);
            c.unlink(e);
            _ = c.map.swapRemove(e.key);
            c.freeEntry(e);
        }
    }

    /// Drops `key`'s object, if any.
    pub fn remove(c: *MemCache, key: []const u8) void {
        c.mutex.lockUncancelable(c.io);
        defer c.mutex.unlock(c.io);
        const kv = c.map.fetchSwapRemove(key) orelse return;
        c.unlink(kv.value);
        c.freeEntry(kv.value);
    }

    /// Drops every object.
    pub fn clear(c: *MemCache) void {
        c.mutex.lockUncancelable(c.io);
        defer c.mutex.unlock(c.io);
        for (c.map.values()) |e| {
            c.unlink(e);
            c.freeEntry(e);
        }
        c.map.clearRetainingCapacity();
    }

    fn freeEntry(c: *MemCache, e: *Entry) void {
        e.obj.release();
        c.gpa.free(e.key);
        c.gpa.destroy(e);
    }

    pub fn size(c: *MemCache) u64 {
        c.mutex.lockUncancelable(c.io);
        defer c.mutex.unlock(c.io);
        return c.parts[0].bytes + c.parts[1].bytes;
    }

    /// The small objects' part; null when the cache is not split.
    pub fn smallStats(c: *MemCache) ?PartStats {
        if (c.small_below == 0) return null;
        c.mutex.lockUncancelable(c.io);
        defer c.mutex.unlock(c.io);
        const p = c.parts[0];
        return .{ .bytes = p.bytes, .objects = p.objects, .max_bytes = p.max_bytes };
    }

    pub fn count(c: *MemCache) usize {
        c.mutex.lockUncancelable(c.io);
        defer c.mutex.unlock(c.io);
        return c.map.count();
    }
};

fn testObj(len: usize) !*CacheObj {
    const body = try std.testing.allocator.alloc(u8, len);
    defer std.testing.allocator.free(body);
    @memset(body, 'a');
    return CacheObj.create(std.testing.allocator, .{
        .body = body,
        .req_fields = &.{},
        .resp_fields = &.{},
        .code = 200,
        .origin_code = 200,
        .request_time = 0,
        .response_time = 0,
    });
}

/// What `testObj(len)` counts as under a key of `key_len` bytes.
fn testCost(key_len: usize, len: usize) !u64 {
    const o = try testObj(len);
    defer o.release();
    return MemCache.cost(key_len, o.size);
}

test "the bytes counted are the bytes held" {
    // What the allocator was asked for, over keys, bodies and fields of
    // several sizes. Control: bodies and response fields alone, as
    // burrow once counted.
    const testing = std.testing;
    const n = 300;
    const long: []const u8 = &@as([3000]u8, @splat('x'));
    const Case = struct { key: usize, body: usize, req: []const u8, vary: bool, resp: []const u8 };
    const cases = [_]Case{
        .{ .key = 20, .body = 0, .req = "", .vary = false, .resp = "" },
        .{ .key = 3000, .body = 0, .req = "", .vary = false, .resp = "" },
        .{ .key = 40, .body = 0, .req = long, .vary = true, .resp = "" },
        .{ .key = 40, .body = 100, .req = long, .vary = false, .resp = "" },
        .{ .key = 40, .body = 1000, .req = "gzip", .vary = true, .resp = long },
        .{ .key = 40, .body = 30_000, .req = "gzip", .vary = true, .resp = "a" },
        .{ .key = 40, .body = 300_000, .req = "", .vary = false, .resp = "" },
    };
    defer cacheobj.test_count_body = false;
    for ([_]bool{ false, true }) |control| {
        cacheobj.test_count_body = control;
        for (cases, 0..) |k, which| {
            var counting: testing.FailingAllocator = .init(testing.allocator, .{});
            const gpa = counting.allocator();
            var c: MemCache = .init(gpa, testing.io, 1 << 30);
            defer c.deinit();
            const body = try testing.allocator.alloc(u8, k.body);
            defer testing.allocator.free(body);
            @memset(body, 'b');
            const name = try testing.allocator.alloc(u8, k.key);
            defer testing.allocator.free(name);
            @memset(name, 'k');
            for (0..n) |i| {
                _ = try std.fmt.bufPrint(name, "{d:0>4}", .{i});
                const o = try CacheObj.create(gpa, .{
                    .body = body,
                    .req_fields = &.{.{ .name = "X-Client", .value = k.req }},
                    .resp_fields = &.{
                        .{ .name = "Cache-Control", .value = "public, max-age=60, stale-while-revalidate=30" },
                        .{ .name = "Vary", .value = if (k.vary) "X-Client" else "Origin" },
                        .{ .name = "X-More", .value = k.resp },
                    },
                    .code = 200,
                    .origin_code = 200,
                    .request_time = 0,
                    .response_time = 0,
                });
                defer o.release();
                try c.add(name, o);
            }
            const held = counting.allocated_bytes - counting.freed_bytes;
            errdefer std.debug.print("case {d}: held {d}, counted {d}, {d} an object\n", .{ which, held, c.size(), held / n });
            if (control) {
                // The large body is most of its object either way.
                if (k.body < 30_000) try testing.expect(c.size() < held * 9 / 10);
            } else {
                try testing.expect(held <= c.size() + c.size() / 50);
                try testing.expect(c.size() <= held + 200 * n);
            }
        }
    }
}

test "least recently used goes first" {
    const one = try testCost(1, 10);
    var c: MemCache = .init(std.testing.allocator, std.testing.io, one * 5 / 2);
    defer c.deinit();
    for ([_][]const u8{ "a", "b", "c" }) |k| {
        const o = try testObj(10);
        defer o.release();
        try c.add(k, o);
        if (std.mem.eql(u8, k, "b")) c.get("a").?.release();
    }
    // a was used after b was added, so b went.
    try std.testing.expect(c.peek("b") == null);
    const a = c.peek("a").?;
    a.release();
    try std.testing.expectEqual(2 * one, c.size());
}

/// Adds `n` objects of `len` bytes, keyed PREFIX0, PREFIX1 and so on.
fn testAdd(c: *MemCache, prefix: []const u8, n: usize, len: usize) !void {
    for (0..n) |i| {
        var buf: [32]u8 = undefined;
        const o = try testObj(len);
        defer o.release();
        try c.add(try std.fmt.bufPrint(&buf, "{s}{d}", .{ prefix, i }), o);
    }
}

fn testHeld(c: *MemCache, prefix: []const u8, n: usize) usize {
    var held: usize = 0;
    for (0..n) |i| {
        var buf: [32]u8 = undefined;
        if (c.peek(std.fmt.bufPrint(&buf, "{s}{d}", .{ prefix, i }) catch unreachable)) |o| {
            o.release();
            held += 1;
        }
    }
    return held;
}

test "split by size, small objects keep their part however many large ones come" {
    const small_len = 1000;
    const large_len = 20_000;
    for ([_]bool{ true, false }) |split| {
        // Control: in one list, the large ones push the small ones out.
        var c: MemCache = if (split) .initSplit(std.testing.allocator, std.testing.io, 400_000, 10_000, 20) else .init(std.testing.allocator, std.testing.io, 400_000);
        defer c.deinit();
        try testAdd(&c, "s", 30, small_len);
        try testAdd(&c, "l", 50, large_len);
        const small = testHeld(&c, "s", 30);
        const large = testHeld(&c, "l", 50);
        if (split) {
            try std.testing.expectEqual(30, small);
            // 320 kB for the large ones.
            try std.testing.expectEqual(320_000 / try testCost(3, large_len), large);
            const s = c.smallStats().?;
            try std.testing.expectEqual(80_000, s.max_bytes);
            try std.testing.expectEqual(30, s.objects);
            try std.testing.expect(s.bytes <= s.max_bytes);
            try std.testing.expectEqual(30 + large, c.count());
        } else {
            try std.testing.expectEqual(0, small);
            try std.testing.expect(c.smallStats() == null);
        }
        try std.testing.expect(c.size() <= 400_000);
        // Small ones push out small ones only.
        try testAdd(&c, "t", 60, small_len);
        if (split) {
            try std.testing.expectEqual(large, testHeld(&c, "l", 50));
            const s = c.smallStats().?;
            try std.testing.expect(s.bytes <= s.max_bytes);
        }
    }
}

test "split by size, an object kept again at another size moves to its part" {
    var c: MemCache = .initSplit(std.testing.allocator, std.testing.io, 100_000, 10_000, 20);
    defer c.deinit();
    try testAdd(&c, "x", 1, 1000);
    try std.testing.expectEqual(1, c.smallStats().?.objects);
    try testAdd(&c, "x", 1, 30_000);
    try std.testing.expectEqual(0, c.smallStats().?.objects);
    try std.testing.expectEqual(0, c.smallStats().?.bytes);
    try std.testing.expectEqual(1, c.count());
    // The large part's evictions now take it, not the small part's.
    try testAdd(&c, "s", 25, 1000);
    try std.testing.expectEqual(1, testHeld(&c, "x", 1));
    try testAdd(&c, "l", 3, 30_000);
    try std.testing.expectEqual(0, testHeld(&c, "x", 1));
    c.remove("s3");
    try std.testing.expectEqual(c.count(), c.smallStats().?.objects + 2);
    c.clear();
    try std.testing.expectEqual(0, c.size());
    try std.testing.expectEqual(0, c.smallStats().?.objects);
}

test "split by size, every object up to maxObject fits, where the small part holds the small ones" {
    const cases = [_]struct { u64, u64, u8 }{
        .{ 1_000_000, 65_536, 20 }, .{ 1_000_000, 65_536, 99 }, .{ 1_000_000, 199_999, 20 },
        .{ 100_000, 10_000, 10 },   .{ 100_000, 99_000, 99 },   .{ 100_000, 1_000, 1 },
    };
    for (cases) |k| {
        const max, const below, const pct = k;
        try std.testing.expect(below <= MemCache.smallPart(max, pct));
        var c: MemCache = .initSplit(std.testing.allocator, std.testing.io, max, below, pct);
        defer c.deinit();
        var len: u64 = 1;
        while (len <= c.maxObject()) : (len += 97) try std.testing.expect(c.fits(len));
        try std.testing.expect(c.fits(c.maxObject()));
        try std.testing.expect(!c.fits(c.maxObject() + 1));
    }
    // A small part under the threshold leaves sizes that fit nowhere,
    // though under maxObject: what burrow refuses at start.
    try std.testing.expect(MemCache.smallPart(4 << 20, 20) < 1 << 20);
    var band: MemCache = .initSplit(std.testing.allocator, std.testing.io, 4 << 20, 1 << 20, 20);
    defer band.deinit();
    try std.testing.expect(!band.fits((1 << 20) - 1));
    try std.testing.expect((1 << 20) - 1 <= band.maxObject());
}

test "split by size, an object larger than its part is not kept, nor the key's older one" {
    var c: MemCache = .initSplit(std.testing.allocator, std.testing.io, 100_000, 50_000, 60);
    defer c.deinit();
    // The large part has 40 kB: 45 kB fits only the small part, 50 kB none.
    try std.testing.expect(c.fits(45_000));
    try std.testing.expect(!c.fits(50_000));
    try std.testing.expect(c.fits(40_000));
    try std.testing.expectEqual(49_999, c.maxObject());
    try testAdd(&c, "x", 1, 30_000);
    try testAdd(&c, "x", 1, 45_000);
    try std.testing.expectEqual(1, testHeld(&c, "x", 1));
    try testAdd(&c, "x", 1, 60_000);
    try std.testing.expectEqual(0, testHeld(&c, "x", 1));
    try std.testing.expectEqual(0, c.size());
    var one: MemCache = .init(std.testing.allocator, std.testing.io, 100_000);
    defer one.deinit();
    try std.testing.expectEqual(100_000, one.maxObject());
    try std.testing.expect(one.fits(100_000) and !one.fits(100_001));
}

test "an object outlives its eviction while held" {
    var c: MemCache = .init(std.testing.allocator, std.testing.io, try testCost(1, 10));
    defer c.deinit();
    const o = try testObj(10);
    try c.add("a", o);
    o.release();
    const held = c.get("a").?;
    const o2 = try testObj(10);
    try c.add("b", o2);
    o2.release();
    try std.testing.expect(c.peek("a") == null);
    try std.testing.expectEqual(cast(usize, 10), held.body.len);
    held.release();
}

test "an object larger than the cache is not kept, and drops the key's older one" {
    const limit = try testCost(1, 10) * 5 / 2;
    var c: MemCache = .init(std.testing.allocator, std.testing.io, limit);
    defer c.deinit();
    const small = try testObj(10);
    defer small.release();
    try c.add("k", small);
    try c.add("other", small);
    const big = try testObj(@intCast(limit));
    defer big.release();
    try c.add("k", big);
    try std.testing.expect(c.peek("k") == null);
    // Nothing else was pushed out for it.
    const other = c.peek("other").?;
    other.release();
    try std.testing.expectEqual(MemCache.cost("other".len, small.size), c.size());
}

test "a full cache's evictions do not slow its misses" {
    // Each step a miss on a new key, its add, and the oldest evicted. A
    // map that leaves tombstones (`std.StringHashMapUnmanaged`) runs out
    // of free slots after some multiple of its size in such steps, and a
    // missing key's lookup then walks the whole table: here the later
    // runs took about 15 times the first with it.
    const live = 5000;
    const o = try testObj(16);
    defer o.release();
    var c: MemCache = .init(std.testing.allocator, std.testing.io, live * MemCache.cost("GET:http://h/0000000".len, o.size));
    defer c.deinit();
    var key: [32]u8 = undefined;
    var n: usize = 0;
    const Steps = struct {
        fn run(cache: *MemCache, obj: *CacheObj, k: *[32]u8, next: *usize, steps: usize) !u64 {
            const t0 = Io.Clock.awake.now(cache.io);
            for (0..steps) |_| {
                const name = std.fmt.bufPrint(k, "GET:http://h/{d:0>7}", .{next.*}) catch unreachable;
                next.* += 1;
                if (cache.get(name)) |hit| hit.release();
                try cache.add(name, obj);
            }
            return @intCast(t0.durationTo(Io.Clock.awake.now(cache.io)).toNanoseconds());
        }
    };
    _ = try Steps.run(&c, o, &key, &n, live);
    try std.testing.expectEqual(cast(usize, live), c.count());
    // The fastest of a few short runs, first and after the churn, so
    // that a stall of the machine counts for neither.
    var first: u64 = std.math.maxInt(u64);
    for (0..5) |_| first = @min(first, try Steps.run(&c, o, &key, &n, 1000));
    _ = try Steps.run(&c, o, &key, &n, 30 * live);
    var later: u64 = std.math.maxInt(u64);
    for (0..5) |_| later = @min(later, try Steps.run(&c, o, &key, &n, 1000));
    try std.testing.expectEqual(cast(usize, live), c.count());
    try std.testing.expect(later <= 4 * first);
}

test "clear drops every object, and the cache goes on" {
    const testing = std.testing;
    var c: MemCache = .init(testing.allocator, testing.io, 1 << 20);
    defer c.deinit();
    for (0..2) |_| {
        const obj = try CacheObj.create(testing.allocator, .{ .body = "x", .req_fields = &.{}, .resp_fields = &.{}, .code = 200, .origin_code = 200, .proxy = "", .request_time = 1, .response_time = 1, .storable = true });
        defer obj.release();
        try c.add("a", obj);
        try c.add("b", obj);
        c.clear();
        try testing.expect(c.get("a") == null and c.count() == 0 and c.size() == 0);
    }
}

test "what is held outside the cache: an object not in it yet, or evicted while in use" {
    const outside = &cacheobj.outside;
    const before = outside.bytes.load(.monotonic);
    var c: MemCache = .init(std.testing.allocator, std.testing.io, try testCost(1, 1000));
    const a = try testObj(1000);
    const size = cast(i64, a.size);
    try std.testing.expectEqual(before + size, outside.bytes.load(.monotonic));
    try c.add("a", a);
    try std.testing.expectEqual(before, outside.bytes.load(.monotonic));
    // Evicted, though `a` is still being sent.
    const b = try testObj(1000);
    try c.add("b", b);
    b.release();
    try std.testing.expectEqual(before + size, outside.bytes.load(.monotonic));
    a.release();
    try std.testing.expectEqual(before, outside.bytes.load(.monotonic));
    c.clear();
    try std.testing.expectEqual(before, outside.bytes.load(.monotonic));
    c.deinit();

    var o: cacheobj.Outside = .{};
    try std.testing.expect(o.take(60, 100));
    try std.testing.expect(!o.take(41, 100));
    try std.testing.expect(o.take(40, 100));
    try std.testing.expect(o.take(1000, 0));
    try std.testing.expectEqual(1100, o.held());
}
