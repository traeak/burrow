//! The disk cache behind a memory cache, as the handler calls it.
//!
//! One kind so far: stores opened in this process (`DiskSet`, from
//! `.disk.path` or `.disk.paths`). A cache process's, reached through a
//! client, is to be the second (docs/shared-cache.md); a burrow run alone
//! keeps the first. So the calls here say nothing of stores, tiers or
//! locks: a `Hit` carries what `promote` needs to tell whether the key
//! changed while it was read, and a `Ticket` what `awaitTombstone` waits
//! for, whichever kind made them.

const std = @import("std");
const CacheObj = @import("cacheobj.zig").CacheObj;
const DiskSet = @import("disk_set.zig").DiskSet;
const DiskTier = @import("disk_tier.zig").DiskTier;

pub const DiskCache = union(enum) {
    local: *DiskSet,

    /// What `drop` returns, for `awaitTombstone`. The zero value waits
    /// for nothing.
    pub const Ticket = DiskSet.Ticket;
    /// An object `find` read, and how `promote` tells whether it is still
    /// the key's.
    pub const Hit = DiskTier.Hit;
    /// The counts in the stats, added up over the stores.
    pub const Stats = DiskTier.Stats;
    /// One store's counts, with its path and id.
    pub const StoreStats = DiskSet.StoreStats;

    /// Writes `obj` (whole, storable) under `key`, behind the request:
    /// queued, and dropped if the queue is full.
    pub fn keep(d: DiskCache, key: []const u8, obj: *CacheObj) void {
        switch (d) {
            .local => |s| s.keep(key, obj),
        }
    }

    /// As `keep`, for an object a 304 freshened: only its metadata is new.
    pub fn freshen(d: DiskCache, key: []const u8, obj: *CacheObj) void {
        switch (d) {
            .local => |s| s.freshen(key, obj),
        }
    }

    /// `key` is no longer stored: what `find` returns for it is null from
    /// now on. The ticket says when that is written (`awaitTombstone`).
    pub fn drop(d: DiskCache, key: []const u8) Ticket {
        return switch (d) {
            .local => |s| s.drop(key),
        };
    }

    /// Returns once `drop`'s tombstone is written, so a crash can no
    /// longer bring the key back.
    pub fn awaitTombstone(d: DiskCache, ticket: Ticket) void {
        switch (d) {
            .local => |s| s.awaitTombstone(ticket),
        }
    }

    /// `key`'s object, with a reference the caller releases, or null. One
    /// that cannot be read is a miss, not an error.
    pub fn find(d: DiskCache, key: []const u8) error{OutOfMemory}!?Hit {
        return switch (d) {
            .local => |s| s.find(key),
        };
    }

    /// Adds `hit`'s object to `mem` under `key`, unless the key was kept,
    /// freshened or dropped since `find` read it: a newer object is never
    /// replaced in memory by the older one read before it.
    pub fn promote(d: DiskCache, key: []const u8, hit: Hit, mem: anytype) void {
        switch (d) {
            .local => |s| s.promote(key, hit, mem),
        }
    }

    /// The counts added up, and each store's, in `arena`.
    pub fn stats(d: DiskCache, arena: std.mem.Allocator) error{OutOfMemory}!struct { sum: Stats, stores: []const StoreStats } {
        return switch (d) {
            .local => |s| .{ .sum = s.stats(), .stores = try s.storeStats(arena) },
        };
    }

    /// Writes what is queued, takes a checkpoint and closes the stores.
    pub fn stop(d: DiskCache) void {
        switch (d) {
            .local => |s| s.stop(),
        }
    }
};

// ---------------------------------------------------------------- tests

const testing = std.testing;
const disk = @import("disk/disk.zig");

fn testObj(body: []const u8) !*CacheObj {
    return CacheObj.create(testing.allocator, .{
        .body = body,
        .req_fields = &.{},
        .resp_fields = &.{.{ .name = "Cache-Control", .value = "max-age=60" }},
        .code = 200,
        .origin_code = 200,
        .proxy = "",
        .request_time = 100,
        .response_time = 101,
        .storable = true,
    });
}

/// Waits until the stores have written `n` objects in all.
fn awaitWritten(d: DiskCache, n: u64) !void {
    for (0..400) |_| {
        var a: std.heap.ArenaAllocator = .init(testing.allocator);
        defer a.deinit();
        if ((try d.stats(a.allocator())).sum.written >= n) return;
        try testing.io.sleep(.fromMilliseconds(5), .awake);
    }
    return error.NeverWritten;
}

/// What `promote` adds to: a memory cache of one object.
const OneObj = struct {
    key: [64]u8 = undefined,
    key_len: usize = 0,
    obj: ?*CacheObj = null,

    pub fn add(m: *OneObj, key: []const u8, obj: *CacheObj) !void {
        if (m.obj) |o| o.release();
        @memcpy(m.key[0..key.len], key);
        m.key_len = key.len;
        _ = obj.retain();
        m.obj = obj;
    }

    fn deinit(m: *OneObj) void {
        if (m.obj) |o| o.release();
    }
};

test "the in-process stores through the interface: keep, find, promote, drop, stats" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var arena_state: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    const dir = try tmp.dir.realPathFileAlloc(testing.io, ".", arena);
    const a = try disk.store.formatStore(testing.io, tmp.dir, "a", 8 << 20, .{ .avg_object_bytes = 4096 });
    _ = try disk.store.formatStore(testing.io, tmp.dir, "b", 8 << 20, .{ .avg_object_bytes = 4096, .set_id = a.set_id });
    const paths: []const []const u8 = &.{ try std.fs.path.join(arena, &.{ dir, "a" }), try std.fs.path.join(arena, &.{ dir, "b" }) };
    var why: []const u8 = "";
    const set = try DiskSet.open(testing.allocator, testing.io, arena, paths, try std.fs.path.join(arena, &.{ dir, "set.state" }), .{ .checkpoint_interval_s = 0 }, &why);
    const d: DiskCache = .{ .local = set };
    defer d.stop();

    const key = "GET:http://k/1";
    const old = try testObj("old body");
    defer old.release();
    d.keep(key, old);
    try awaitWritten(d, 1);

    // Found, and promoted while the key is unchanged.
    var mem: OneObj = .{};
    defer mem.deinit();
    {
        const hit = (try d.find(key)).?;
        defer hit.obj.release();
        try testing.expectEqualStrings("old body", hit.obj.body);
        d.promote(key, hit, &mem);
        try testing.expect(mem.obj != null);
        try testing.expectEqualStrings("old body", mem.obj.?.body);
    }

    // Kept again between find and promote: the older read is not promoted.
    mem.deinit();
    mem = .{};
    {
        const hit = (try d.find(key)).?;
        defer hit.obj.release();
        const new = try testObj("new body");
        defer new.release();
        d.keep(key, new);
        d.promote(key, hit, &mem);
        try testing.expect(mem.obj == null);
    }
    try awaitWritten(d, 2);

    // Dropped: not found once its tombstone is written.
    d.awaitTombstone(d.drop(key));
    try testing.expect(try d.find(key) == null);

    const st = try d.stats(arena);
    try testing.expectEqual(@as(usize, 2), st.stores.len);
    try testing.expectEqual(@as(u64, 2), st.sum.written);
    try testing.expectEqual(st.stores[0].stats.written + st.stores[1].stats.written, st.sum.written);
}
