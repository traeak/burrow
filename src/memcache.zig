//! A thread-safe memory cache with a soft byte limit, evicting the least
//! recently used object (Go grove `memcache` + `lru`).
//!
//! Go grove evicts in a background goroutine, so the cache can run over
//! its limit for a while; this evicts inline in `add`, under the lock.

const std = @import("std");
const as = @import("as");
const Io = std.Io;
const CacheObj = @import("cacheobj.zig").CacheObj;

pub const MemCache = struct {
    gpa: std.mem.Allocator,
    io: Io,
    max_bytes: u64,
    mutex: Io.Mutex = .init,
    /// An array hash map, not `std.StringHashMapUnmanaged`: that one
    /// leaves a tombstone where a key is removed and only a rehash
    /// clears them, so under a full cache's steady evictions its free
    /// slots run out and a lookup of a missing key (every miss) probes
    /// the whole table, under the lock. This one moves entries back on a
    /// remove and leaves none.
    map: std.StringArrayHashMapUnmanaged(*Entry) = .empty,
    /// Most recently used first.
    lru: std.DoublyLinkedList = .{},
    bytes: u64 = 0,

    const Entry = struct {
        node: std.DoublyLinkedList.Node = .{},
        /// Owned by the entry.
        key: []u8,
        obj: *CacheObj,
    };

    pub fn init(gpa: std.mem.Allocator, io: Io, max_bytes: u64) MemCache {
        return .{ .gpa = gpa, .io = io, .max_bytes = max_bytes };
    }

    pub fn deinit(c: *MemCache) void {
        for (c.map.values()) |e| c.freeEntry(e);
        c.map.deinit(c.gpa);
    }

    /// The object for `key`, with a reference the caller releases; marks
    /// it recently used.
    pub fn get(c: *MemCache, key: []const u8) ?*CacheObj {
        c.mutex.lockUncancelable(c.io);
        defer c.mutex.unlock(c.io);
        const e = c.map.get(key) orelse return null;
        c.lru.remove(&e.node);
        c.lru.prepend(&e.node);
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
        // One larger than the whole cache would only push everything else
        // out, then itself; and any earlier object for the key is now out
        // of date.
        if (obj.size > c.max_bytes) {
            if (c.map.fetchSwapRemove(key)) |kv| {
                c.lru.remove(&kv.value.node);
                c.bytes -= kv.value.obj.size;
                c.freeEntry(kv.value);
            }
            return;
        }
        const gop = try c.map.getOrPut(c.gpa, key);
        if (gop.found_existing) {
            const e = gop.value_ptr.*;
            c.bytes -= e.obj.size;
            e.obj.release();
            e.obj = obj.retain();
            c.lru.remove(&e.node);
            c.lru.prepend(&e.node);
        } else {
            errdefer _ = c.map.swapRemove(key);
            const e = try c.gpa.create(Entry);
            errdefer c.gpa.destroy(e);
            e.* = .{ .key = try c.gpa.dupe(u8, key), .obj = obj.retain() };
            gop.key_ptr.* = e.key;
            gop.value_ptr.* = e;
            c.lru.prepend(&e.node);
        }
        c.bytes += obj.size;
        while (c.bytes > c.max_bytes) {
            const last = c.lru.last orelse break;
            const e: *Entry = @fieldParentPtr("node", last);
            c.lru.remove(last);
            _ = c.map.swapRemove(e.key);
            c.bytes -= e.obj.size;
            c.freeEntry(e);
        }
    }

    /// Drops `key`'s object, if any.
    pub fn remove(c: *MemCache, key: []const u8) void {
        c.mutex.lockUncancelable(c.io);
        defer c.mutex.unlock(c.io);
        const kv = c.map.fetchSwapRemove(key) orelse return;
        const e = kv.value;
        c.lru.remove(&e.node);
        c.bytes -= e.obj.size;
        c.freeEntry(e);
    }

    /// Drops every object.
    pub fn clear(c: *MemCache) void {
        c.mutex.lockUncancelable(c.io);
        defer c.mutex.unlock(c.io);
        for (c.map.values()) |e| c.freeEntry(e);
        c.map.clearRetainingCapacity();
        c.lru = .{};
        c.bytes = 0;
    }

    fn freeEntry(c: *MemCache, e: *Entry) void {
        e.obj.release();
        c.gpa.free(e.key);
        c.gpa.destroy(e);
    }

    pub fn size(c: *MemCache) u64 {
        c.mutex.lockUncancelable(c.io);
        defer c.mutex.unlock(c.io);
        return c.bytes;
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

test "least recently used goes first" {
    var c: MemCache = .init(std.testing.allocator, std.testing.io, 25);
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
    try std.testing.expectEqual(as.u64(20), c.size());
}

test "an object outlives its eviction while held" {
    var c: MemCache = .init(std.testing.allocator, std.testing.io, 10);
    defer c.deinit();
    const o = try testObj(10);
    try c.add("a", o);
    o.release();
    const held = c.get("a").?;
    const o2 = try testObj(10);
    try c.add("b", o2);
    o2.release();
    try std.testing.expect(c.peek("a") == null);
    try std.testing.expectEqual(as.usize(10), held.body.len);
    held.release();
}

test "an object larger than the cache is not kept, and drops the key's older one" {
    var c: MemCache = .init(std.testing.allocator, std.testing.io, 25);
    defer c.deinit();
    const small = try testObj(10);
    defer small.release();
    try c.add("k", small);
    try c.add("other", small);
    const big = try testObj(30);
    defer big.release();
    try c.add("k", big);
    try std.testing.expect(c.peek("k") == null);
    // Nothing else was pushed out for it.
    const other = c.peek("other").?;
    other.release();
    try std.testing.expectEqual(as.u64(10), c.size());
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
    var c: MemCache = .init(std.testing.allocator, std.testing.io, live * o.size);
    defer c.deinit();
    var key: [32]u8 = undefined;
    var n: usize = 0;
    const Steps = struct {
        fn run(cache: *MemCache, obj: *CacheObj, k: *[32]u8, next: *usize, steps: usize) !u64 {
            const t0 = Io.Clock.awake.now(cache.io);
            for (0..steps) |_| {
                const name = std.fmt.bufPrint(k, "GET:http://h/{d}", .{next.*}) catch unreachable;
                next.* += 1;
                if (cache.get(name)) |hit| hit.release();
                try cache.add(name, obj);
            }
            return @intCast(t0.durationTo(Io.Clock.awake.now(cache.io)).toNanoseconds());
        }
    };
    _ = try Steps.run(&c, o, &key, &n, live);
    try std.testing.expectEqual(as.usize(live), c.count());
    // The fastest of a few short runs, first and after the churn, so
    // that a stall of the machine counts for neither.
    var first: u64 = std.math.maxInt(u64);
    for (0..5) |_| first = @min(first, try Steps.run(&c, o, &key, &n, 1000));
    _ = try Steps.run(&c, o, &key, &n, 30 * live);
    var later: u64 = std.math.maxInt(u64);
    for (0..5) |_| later = @min(later, try Steps.run(&c, o, &key, &n, 1000));
    try std.testing.expectEqual(as.usize(live), c.count());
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
