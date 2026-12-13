//! A thread-safe memory cache with a soft byte limit, evicting the least
//! recently used object (Go grove `memcache` + `lru`).
//!
//! Go grove evicts in a background goroutine, so the cache can run over
//! its limit for a while; this evicts inline in `add`, under the lock.

const std = @import("std");
const Io = std.Io;
const CacheObj = @import("cacheobj.zig").CacheObj;

pub const MemCache = struct {
    gpa: std.mem.Allocator,
    io: Io,
    max_bytes: u64,
    mutex: Io.Mutex = .init,
    map: std.StringHashMapUnmanaged(*Entry) = .empty,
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
        var it = c.map.valueIterator();
        while (it.next()) |e| c.freeEntry(e.*);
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
            if (c.map.fetchRemove(key)) |kv| {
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
            errdefer _ = c.map.remove(key);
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
            _ = c.map.remove(e.key);
            c.bytes -= e.obj.size;
            c.freeEntry(e);
        }
    }

    /// Drops `key`'s object, if any.
    pub fn remove(c: *MemCache, key: []const u8) void {
        c.mutex.lockUncancelable(c.io);
        defer c.mutex.unlock(c.io);
        const kv = c.map.fetchRemove(key) orelse return;
        const e = kv.value;
        c.lru.remove(&e.node);
        c.bytes -= e.obj.size;
        c.freeEntry(e);
    }

    /// Drops every object.
    pub fn clear(c: *MemCache) void {
        c.mutex.lockUncancelable(c.io);
        defer c.mutex.unlock(c.io);
        var it = c.map.valueIterator();
        while (it.next()) |e| c.freeEntry(e.*);
        c.map.clearRetainingCapacity();
        c.lru = .{};
        c.bytes = 0;
    }

    /// For a cache process's client (`cache_client.Peer`).
    pub fn evictFn(ctx: *anyopaque, key: []const u8) void {
        const c: *MemCache = @ptrCast(@alignCast(ctx));
        c.remove(key);
    }

    pub fn clearFn(ctx: *anyopaque) void {
        const c: *MemCache = @ptrCast(@alignCast(ctx));
        c.clear();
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
    try std.testing.expectEqual(@as(u64, 20), c.size());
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
    try std.testing.expectEqual(@as(usize, 10), held.body.len);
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
    try std.testing.expectEqual(@as(u64, 10), c.size());
}
