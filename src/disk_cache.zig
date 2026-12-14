//! The disk cache behind a memory cache, as the handler calls it.
//!
//! Two kinds: stores opened in this process (`DiskSet`, from `.disk.path`
//! or `.disk.paths`), and a cache process's, reached through a client
//! (`.disk.socket`, docs/shared-cache.md). A burrow run alone keeps the
//! first. So the calls here say nothing of stores, tiers or locks: a
//! `Hit` carries what `promote` needs to tell whether the key changed
//! while it was read, and a `Ticket` what `awaitTombstone` waits for,
//! whichever kind made them.

const std = @import("std");
const CacheObj = @import("cacheobj.zig").CacheObj;
const DiskSet = @import("disk_set.zig").DiskSet;
const shared_index = @import("shared_index.zig");
const DiskTier = @import("disk_tier.zig").DiskTier;
const cache_client = @import("cache_client.zig");

pub const DiskCache = union(enum) {
    local: *DiskSet,
    remote: *cache_client.Client,

    /// What `drop` returns, for `awaitTombstone`. The zero value waits
    /// for nothing.
    pub const Ticket = struct {
        local: DiskSet.Ticket = .{},
        remote: ?*cache_client.Wait = null,
    };
    /// An object `find` read, and how `promote` tells whether it is still
    /// the key's.
    pub const Hit = struct {
        obj: *CacheObj,
        from: union(enum) {
            local: @FieldType(DiskTier.Hit, "from"),
            remote: u64,
        },
    };
    /// The counts in the stats, added up over the stores.
    pub const Stats = DiskTier.Stats;
    /// One store's counts, with its path and id.
    pub const StoreStats = DiskSet.StoreStats;

    /// Writes `obj` (whole, storable) under `key`, behind the request:
    /// queued, and dropped if the queue is full.
    pub fn keep(d: DiskCache, key: []const u8, obj: *CacheObj) void {
        switch (d) {
            .local => |s| s.keep(key, obj),
            .remote => |r| r.keep(key, obj),
        }
    }

    /// As `keep`, for an object a 304 freshened: only its metadata is new.
    pub fn freshen(d: DiskCache, key: []const u8, obj: *CacheObj) void {
        switch (d) {
            .local => |s| s.freshen(key, obj),
            .remote => |r| r.freshen(key, obj),
        }
    }

    /// `key` is no longer stored: what `find` returns for it is null from
    /// now on. The ticket says when that is written (`awaitTombstone`).
    pub fn drop(d: DiskCache, key: []const u8) Ticket {
        return switch (d) {
            .local => |s| .{ .local = s.drop(key) },
            .remote => |r| .{ .remote = r.drop(key) },
        };
    }

    /// Returns once `drop`'s tombstone is written, so a crash can no
    /// longer bring the key back.
    pub fn awaitTombstone(d: DiskCache, ticket: Ticket) void {
        switch (d) {
            .local => |s| s.awaitTombstone(ticket.local),
            .remote => |r| r.awaitTombstone(ticket.remote),
        }
    }

    /// `key`'s object, with a reference the caller releases, or null. One
    /// that cannot be read is a miss, not an error.
    pub fn find(d: DiskCache, key: []const u8) error{OutOfMemory}!?Hit {
        return switch (d) {
            .local => |s| if (try s.find(key)) |h| .{ .obj = h.obj, .from = .{ .local = h.from } } else null,
            .remote => |r| if (try r.find(key)) |h| .{ .obj = h.obj, .from = .{ .remote = h.gen } } else null,
        };
    }

    /// Adds `hit`'s object to `mem` under `key`, unless the key was kept,
    /// freshened or dropped since `find` read it: a newer object is never
    /// replaced in memory by the older one read before it.
    pub fn promote(d: DiskCache, key: []const u8, hit: Hit, mem: anytype) void {
        switch (d) {
            .local => |s| s.promote(key, .{ .obj = hit.obj, .from = hit.from.local }, mem),
            .remote => |r| r.promote(key, .{ .obj = hit.obj, .gen = hit.from.remote }, mem),
        }
    }

    /// What this burrow has asked of the disk that is not yet done: 0 when
    /// nothing (`DiskSet.unwritten`, `cache_client.Client.unwritten`).
    pub fn unwritten(d: DiskCache) u64 {
        return switch (d) {
            .local => |s| s.unwritten(),
            .remote => |r| r.unwritten(),
        };
    }

    /// The counts added up, and each store's, in `arena`.
    pub fn stats(d: DiskCache, arena: std.mem.Allocator) error{OutOfMemory}!struct { sum: Stats, stores: []const StoreStats } {
        return switch (d) {
            .local => |s| .{ .sum = s.stats(), .stores = try s.storeStats(arena) },
            .remote => |r| blk: {
                const got = try r.stats(arena);
                break :blk .{ .sum = got.sum, .stores = got.stores };
            },
        };
    }

    /// Writes what is queued, takes a checkpoint and closes the stores;
    /// or, a cache process's, sends what is queued and disconnects.
    pub fn stop(d: DiskCache) void {
        switch (d) {
            .local => |s| s.stop(),
            .remote => |r| r.stop(),
        }
    }
};

// ---------------------------------------------------------------- tests

const testing = std.testing;
const MemCache = @import("memcache.zig").MemCache;
const Evented = @import("io_uring.zig");

/// The Io the tests below run on: std's threads, or an io_uring test's.
var tio: std.Io = testing.io;
const disk = @import("disk/disk.zig");
const cache_server = @import("cache_server.zig");
const cache_proto = @import("cache_proto.zig");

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
        try tio.sleep(.fromMilliseconds(5), .awake);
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

/// Two stores of one set, in a temporary directory; with a cache
/// process's server over them on a socket there, for `.remote`.
const TestDisk = struct {
    tmp: testing.TmpDir,
    arena: std.heap.ArenaAllocator,
    set: *DiskSet,
    srv: ?*cache_server.Server = null,
    client: ?*cache_client.Client = null,

    sock: []const u8 = "",

    fn init(kind: std.meta.Tag(DiskCache)) !*TestDisk {
        return initWith(kind, .{ .path = "", .max_body = 1 << 20, .connections = 2 });
    }

    /// With the client's options (`path` is filled in).
    fn initWith(kind: std.meta.Tag(DiskCache), copts: cache_client.Options) !*TestDisk {
        const t = try testing.allocator.create(TestDisk);
        errdefer testing.allocator.destroy(t);
        t.* = .{ .tmp = testing.tmpDir(.{}), .arena = .init(testing.allocator), .set = undefined };
        errdefer t.arena.deinit();
        errdefer t.tmp.cleanup();
        const arena = t.arena.allocator();
        const dir = try t.tmp.dir.realPathFileAlloc(tio, ".", arena);
        const a = try disk.store.formatStore(tio, t.tmp.dir, "a", 8 << 20, .{ .avg_object_bytes = 4096 });
        _ = try disk.store.formatStore(tio, t.tmp.dir, "b", 8 << 20, .{ .avg_object_bytes = 4096, .set_id = a.set_id });
        const paths: []const []const u8 = &.{ try std.fs.path.join(arena, &.{ dir, "a" }), try std.fs.path.join(arena, &.{ dir, "b" }) };
        var why: []const u8 = "";
        t.set = try DiskSet.open(testing.allocator, tio, arena, paths, try std.fs.path.join(arena, &.{ dir, "set.state" }), .{ .checkpoint_interval_s = 0 }, &why);
        if (kind == .remote) {
            t.sock = try std.fs.path.join(arena, &.{ dir, "cache.sock" });
            try t.startServer();
            var o = copts;
            o.path = t.sock;
            const client = try cache_client.Client.start(testing.allocator, tio, o);
            t.client = client;
            if (client.awaitLabel(2000) == null) return error.NeverConnected;
            try awaitUp(client);
        }
        return t;
    }

    fn startServer(t: *TestDisk) !void {
        const addr = try std.Io.net.UnixAddress.init(t.sock);
        const srv = try t.arena.allocator().create(cache_server.Server);
        srv.* = .{ .gpa = testing.allocator, .io = tio, .set = t.set, .listener = try addr.listen(tio, .{}), .label = "", .limits = .{ .max_body = 1 << 20 } };
        try srv.start();
        t.srv = srv;
    }

    /// The cache process goes away (its stores stay open, for the next).
    fn stopServer(t: *TestDisk) !void {
        t.srv.?.stop();
        t.srv = null;
        try std.Io.Dir.cwd().deleteFile(tio, t.sock);
    }

    fn cache(t: *TestDisk) DiskCache {
        return if (t.client) |c| .{ .remote = c } else .{ .local = t.set };
    }

    fn deinit(t: *TestDisk) void {
        if (t.client) |c| c.stop();
        if (t.srv) |s| s.stop();
        t.set.stop();
        t.arena.deinit();
        t.tmp.cleanup();
        testing.allocator.destroy(t);
    }
};

test "both kinds through the interface: keep, find, promote, drop, stats" {
    for ([_]std.meta.Tag(DiskCache){ .local, .remote }) |kind| {
        const t = try TestDisk.init(kind);
        defer t.deinit();
        const d = t.cache();
        const arena = t.arena.allocator();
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
}

/// Waits until every connection of the client is up again.
fn awaitUp(c: *cache_client.Client) !void {
    for (0..400) |_| {
        var all = true;
        for (c.conns) |*k| {
            k.mutex.lockUncancelable(tio);
            defer k.mutex.unlock(tio);
            if (!k.up) all = false;
        }
        if (all) return;
        try tio.sleep(.fromMilliseconds(5), .awake);
    }
    return error.NeverUp;
}

/// Waits until every connection of the client is down.
fn awaitDown(c: *cache_client.Client) !void {
    for (0..400) |_| {
        var any = false;
        for (c.conns) |*k| {
            k.mutex.lockUncancelable(tio);
            defer k.mutex.unlock(tio);
            if (k.up) any = true;
        }
        if (!any) return;
        try tio.sleep(.fromMilliseconds(5), .awake);
    }
    return error.NeverDown;
}

test "remote: a find right after a keep sees the keep" {
    const t = try TestDisk.init(.remote);
    defer t.deinit();
    const d = t.cache();
    var kb: [32]u8 = undefined;
    for (0..50) |i| {
        const key = try std.fmt.bufPrint(&kb, "GET:http://k/{d}", .{i});
        const o = try testObj(key);
        defer o.release();
        d.keep(key, o);
        const hit = (try d.find(key)) orelse return error.KeepNotSeen;
        defer hit.obj.release();
        try testing.expectEqualStrings(key, hit.obj.body);
    }
}

test "remote: a newer keep is not replaced by an older find's promote; control: unchecked, it is" {
    for ([_]bool{ false, true }) |control| {
        const t = try TestDisk.initWith(.remote, .{ .path = "", .max_body = 1 << 20, .skip_promote_check = control });
        defer t.deinit();
        const d = t.cache();
        const key = "GET:http://k/1";
        const old = try testObj("old body");
        defer old.release();
        d.keep(key, old);
        try awaitWritten(d, 1);
        var mem: OneObj = .{};
        defer mem.deinit();
        const hit = (try d.find(key)).?;
        defer hit.obj.release();
        const new = try testObj("new body");
        defer new.release();
        d.keep(key, new);
        d.promote(key, hit, &mem);
        try testing.expectEqual(control, mem.obj != null);
    }
}

test "remote: a keep past the queue drops the key's older copy" {
    const t = try TestDisk.initWith(.remote, .{ .path = "", .max_body = 1 << 20, .queue_bytes = 100 });
    defer t.deinit();
    const d = t.cache();
    const key = "GET:http://k/1";
    const old = try testObj("old body");
    defer old.release();
    d.keep(key, old);
    try awaitWritten(d, 1);
    const big: [200]u8 = @splat('x');
    const new = try testObj(&big);
    defer new.release();
    d.keep(key, new);
    try testing.expect(try d.find(key) == null);
}

test "remote: the cache process gone, nothing waits; back, what was dropped meanwhile stays dropped; control: not replayed, it comes back" {
    for ([_]bool{ false, true }) |control| {
        const t = try TestDisk.initWith(.remote, .{ .path = "", .max_body = 1 << 20, .connections = 2, .skip_replay = control });
        defer t.deinit();
        const d = t.cache();
        const key = "GET:http://k/1";
        const o = try testObj("body");
        defer o.release();
        d.keep(key, o);
        try awaitWritten(d, 1);

        try t.stopServer();
        try awaitDown(t.client.?);
        // Down: a drop does not wait, a find misses.
        d.awaitTombstone(d.drop(key));
        try testing.expect(try d.find("GET:http://k/2") == null);

        try t.startServer();
        try awaitUp(t.client.?);
        const hit = try d.find(key);
        defer if (hit) |h| h.obj.release();
        try testing.expectEqual(control, hit != null);
    }
}

test "remote: more drops while down than the dirty list holds turn the disk tier off" {
    const t = try TestDisk.initWith(.remote, .{ .path = "", .max_body = 1 << 20, .connections = 1, .dirty_max = 1 });
    defer t.deinit();
    const d = t.cache();
    const o = try testObj("body");
    defer o.release();
    d.keep("GET:http://k/3", o);
    try awaitWritten(d, 1);
    try t.stopServer();
    try awaitDown(t.client.?);
    d.awaitTombstone(d.drop("GET:http://k/1"));
    d.awaitTombstone(d.drop("GET:http://k/2"));
    try t.startServer();
    for (0..100) |_| {
        if (t.client.?.off.load(.acquire)) break;
        try tio.sleep(.fromMilliseconds(10), .awake);
    }
    try testing.expect(t.client.?.off.load(.acquire));
    // Off: nothing found, even what the stores have.
    try testing.expect(try d.find("GET:http://k/3") == null);
}

/// A find queued in the gap between a drop's bump and its queueing (only
/// the `split_bump` control has one).
const GapFind = struct {
    client: *cache_client.Client,
    key: []const u8,
    hit: ?cache_client.Client.Hit = null,

    fn run(ctx: *anyopaque) void {
        const g: *GapFind = @ptrCast(@alignCast(ctx));
        g.hit = g.client.find(g.key) catch null;
    }
};

test "remote: a find queued before a drop is never promoted after it; control: bumped apart from queueing, it is" {
    // The control: the find, queued in the drop's gap, reads the object
    // and its generation after the bump, so promote lets it through.
    {
        const t = try TestDisk.initWith(.remote, .{ .path = "", .max_body = 1 << 20, .split_bump = true });
        defer t.deinit();
        const d = t.cache();
        const key = "GET:http://k/1";
        const o = try testObj("body");
        defer o.release();
        d.keep(key, o);
        try awaitWritten(d, 1);
        var gap: GapFind = .{ .client = t.client.?, .key = key };
        t.client.?.opts.gap_hook = .{ .ctx = &gap, .f = GapFind.run };
        d.awaitTombstone(d.drop(key));
        t.client.?.opts.gap_hook = null;
        const hit = gap.hit orelse return error.ControlFoundNothing;
        defer hit.obj.release();
        var mem: OneObj = .{};
        defer mem.deinit();
        t.client.?.promote(key, hit, &mem);
        try testing.expect(mem.obj != null); // the dropped object, back in memory
    }
    // Bumped as it is queued: finds racing drops, none promoted once its
    // drop has returned.
    {
        const t = try TestDisk.init(.remote);
        defer t.deinit();
        const d = t.cache();
        const key = "GET:http://k/1";
        const o = try testObj("body");
        defer o.release();
        for (0..100) |_| {
            d.keep(key, o);
            var racer = try tio.concurrent(findOnce, .{ t.client.?, key });
            d.awaitTombstone(d.drop(key));
            const hit = racer.await(tio) orelse continue;
            defer hit.obj.release();
            var mem: OneObj = .{};
            defer mem.deinit();
            t.client.?.promote(key, hit, &mem);
            try testing.expect(mem.obj == null);
        }
    }
}

fn findOnce(c: *cache_client.Client, key: []const u8) ?cache_client.Client.Hit {
    return c.find(key) catch null;
}

test "remote: a stalled cache process ends the connection; nothing waits past the timeout" {
    const t = try TestDisk.initWith(.remote, .{ .path = "", .max_body = 1 << 20, .connections = 1, .request_timeout_ms = 200 });
    defer t.deinit();
    const d = t.cache();
    // A server that accepts and answers the hello, then nothing.
    try t.stopServer();
    try awaitDown(t.client.?);
    const addr = try std.Io.net.UnixAddress.init(t.sock);
    var mute = try addr.listen(tio, .{});
    defer {
        mute.deinit(tio);
        std.Io.Dir.cwd().deleteFile(tio, t.sock) catch {};
    }
    const conn = try mute.accept(tio);
    defer conn.close(tio);
    var rbuf: [256]u8 = undefined;
    var rr = conn.reader(tio, &rbuf);
    const hh = try cache_proto.readHeader(&rr.interface, .{ .max_body = 1 << 20 });
    const hello = try cache_proto.readHello(&rr.interface, testing.allocator, hh);
    if (hello.name) |n| testing.allocator.free(n);
    var wbuf: [256]u8 = undefined;
    var ww = conn.writer(tio, &wbuf);
    try cache_proto.writeHello(&ww.interface, .hello_ok, "", 0);
    const no_stores = "{\"verify_bodies\":true,\"store_ids\":[]}";
    try cache_proto.writeHeader(&ww.interface, .{ .len = no_stores.len, .kind = .stores, .id = 0 });
    try ww.interface.writeAll(no_stores);
    try cache_proto.writeHeader(&ww.interface, .{ .len = 0, .kind = .index, .id = 0 });
    try ww.interface.flush();
    try awaitUp(t.client.?);
    const t0 = std.Io.Clock.awake.now(tio);
    try testing.expect(try d.find("GET:http://k/1") == null);
    d.awaitTombstone(d.drop("GET:http://k/2"));
    const took = t0.durationTo(std.Io.Clock.awake.now(tio)).toMilliseconds();
    try testing.expect(took < 1500);
}

/// Finds `n` keys, missing or not.
fn findMany(c: *cache_client.Client, n: usize) void {
    var kb: [32]u8 = undefined;
    for (0..n) |i| {
        const key = std.fmt.bufPrint(&kb, "GET:http://k/{d}", .{i % 50}) catch unreachable;
        if (c.find(key) catch null) |h| h.obj.release();
    }
}

test "remote on io_uring: the calls, the cache process stopped under load and back, and stopping" {
    var ev: Evented = undefined;
    try ev.init(testing.allocator, .{ .log2_ring_entries = 6, .thread_limit = 4 });
    defer ev.deinit();
    tio = ev.io();
    defer tio = testing.io;

    const t = try TestDisk.init(.remote);
    defer t.deinit();
    const d = t.cache();
    var kb: [32]u8 = undefined;
    for (0..50) |i| {
        const key = try std.fmt.bufPrint(&kb, "GET:http://k/{d}", .{i});
        const o = try testObj(key);
        defer o.release();
        d.keep(key, o);
    }
    try awaitWritten(d, 50);
    {
        const hit = (try d.find("GET:http://k/7")).?;
        defer hit.obj.release();
        try testing.expectEqualStrings("GET:http://k/7", hit.obj.body);
        var mem: OneObj = .{};
        defer mem.deinit();
        d.promote("GET:http://k/7", hit, &mem);
        try testing.expect(mem.obj != null);
    }
    d.awaitTombstone(d.drop("GET:http://k/8"));
    try testing.expect(try d.find("GET:http://k/8") == null);
    // Large bodies, written into the stores here.
    for (0..4) |i| {
        const body = try bigBody(i);
        defer testing.allocator.free(body);
        const o = try testObj(body);
        defer o.release();
        d.keep(try std.fmt.bufPrint(&kb, "GET:http://big/{d}", .{i}), o);
    }
    try awaitWritten(d, 54);
    for (0..4) |i| {
        const big = (try d.find(try std.fmt.bufPrint(&kb, "GET:http://big/{d}", .{i}))) orelse return error.NotFound;
        defer big.obj.release();
        const body = try bigBody(i);
        defer testing.allocator.free(body);
        try testing.expectEqualSlices(u8, body, big.obj.body);
    }
    try testing.expectEqual(@as(u64, 4), t.client.?.writes.load(.acquire));

    // Finds on four fibers while the cache process goes away: all return.
    var load: std.Io.Group = .init;
    for (0..4) |_| try load.concurrent(tio, findMany, .{ t.client.?, 400 });
    try tio.sleep(.fromMilliseconds(5), .awake);
    try t.stopServer();
    try load.await(tio);
    try t.startServer();
    try awaitUp(t.client.?);
    const hit = (try d.find("GET:http://k/9")) orelse return error.NotBack;
    hit.obj.release();

    // A second burrow: drops through the first leave its memory, under
    // finds on both.
    const b = try OtherBurrow.start(t, .{ .path = "", .max_body = 1 << 20, .connections = 2 });
    defer b.stop();
    var more: std.Io.Group = .init;
    for (0..2) |_| try more.concurrent(tio, findMany, .{ b.client, 200 });
    for (10..30) |i| {
        const key = try std.fmt.bufPrint(&kb, "GET:http://k/{d}", .{i});
        try b.load(key);
        d.awaitTombstone(d.drop(key));
        try testing.expect(!b.holds(key));
    }
    try more.await(tio);
}

/// A second burrow on `t`'s cache process: its client, with a memory
/// cache in front that other burrows' drops take keys out of.
const OtherBurrow = struct {
    mem: MemCache,
    peer: cache_client.Peer = undefined,
    client: *cache_client.Client = undefined,

    fn start(t: *TestDisk, opts: cache_client.Options) !*OtherBurrow {
        const b = try testing.allocator.create(OtherBurrow);
        errdefer testing.allocator.destroy(b);
        b.* = .{ .mem = .init(testing.allocator, tio, 1 << 20) };
        b.peer = .{ .ctx = &b.mem, .evict = MemCache.evictFn, .lost = MemCache.clearFn };
        var o = opts;
        o.path = t.sock;
        b.client = try cache_client.Client.start(testing.allocator, tio, o);
        b.client.setPeer(&b.peer);
        try awaitUp(b.client);
        return b;
    }

    fn stop(b: *OtherBurrow) void {
        b.client.stop();
        b.mem.deinit();
        testing.allocator.destroy(b);
    }

    /// `key` read through this burrow into its memory.
    fn load(b: *OtherBurrow, key: []const u8) !void {
        const hit = (try b.client.find(key)) orelse return error.NotFound;
        defer hit.obj.release();
        b.client.promote(key, hit, &b.mem);
        if (b.mem.peek(key)) |o| o.release() else return error.NotPromoted;
    }

    fn holds(b: *OtherBurrow, key: []const u8) bool {
        const o = b.mem.peek(key) orelse return false;
        o.release();
        return true;
    }
};

fn keepAll(d: DiskCache, keys: []const []const u8) !void {
    for (keys) |key| {
        const o = try testObj(key);
        defer o.release();
        d.keep(key, o);
    }
    try awaitWritten(d, keys.len);
}

test "two burrows: a drop through one is out of the other's memory when it returns; control: not passed on, it stays" {
    const t = try TestDisk.init(.remote);
    defer t.deinit();
    const d = t.cache();
    const b = try OtherBurrow.start(t, .{ .path = "", .max_body = 1 << 20, .connections = 2 });
    defer b.stop();
    try keepAll(d, &.{ "GET:http://k/1", "GET:http://k/2" });

    try b.load("GET:http://k/1");
    d.awaitTombstone(d.drop("GET:http://k/1"));
    try testing.expect(!b.holds("GET:http://k/1"));
    try testing.expect(try b.client.find("GET:http://k/1") == null);

    // The control: the cache process does not pass drops on.
    t.srv.?.skip_fanout = true;
    try b.load("GET:http://k/2");
    d.awaitTombstone(d.drop("GET:http://k/2"));
    try testing.expect(b.holds("GET:http://k/2"));
}

test "two burrows: a find through one before the other's drop is not promoted after it; control: unchecked, it is" {
    for ([_]bool{ false, true }) |unchecked| {
        const t = try TestDisk.init(.remote);
        defer t.deinit();
        const d = t.cache();
        const b = try OtherBurrow.start(t, .{ .path = "", .max_body = 1 << 20, .skip_promote_check = unchecked });
        defer b.stop();
        try keepAll(d, &.{"GET:http://k/1"});
        const hit = (try b.client.find("GET:http://k/1")).?;
        defer hit.obj.release();
        d.awaitTombstone(d.drop("GET:http://k/1"));
        b.client.promote("GET:http://k/1", hit, &b.mem);
        try testing.expectEqual(unchecked, b.holds("GET:http://k/1"));
    }
}

const Sleep = struct {
    ms: i64,
    fn run(ctx: *anyopaque) void {
        const s: *Sleep = @ptrCast(@alignCast(ctx));
        tio.sleep(.fromMilliseconds(s.ms), .awake) catch {};
    }
};

test "two burrows: one slow to evict is disconnected in the bound, and its memory emptied; the drop returns" {
    const t = try TestDisk.init(.remote);
    defer t.deinit();
    const d = t.cache();
    var slow: Sleep = .{ .ms = 1000 };
    const b = try OtherBurrow.start(t, .{ .path = "", .max_body = 1 << 20, .connections = 1, .evict_hook = .{ .ctx = &slow, .f = Sleep.run } });
    defer b.stop();
    try keepAll(d, &.{ "GET:http://k/1", "GET:http://k/2" });
    try b.load("GET:http://k/1");
    try b.load("GET:http://k/2");

    const t0 = std.Io.Clock.awake.now(tio);
    d.awaitTombstone(d.drop("GET:http://k/1"));
    const took = t0.durationTo(std.Io.Clock.awake.now(tio)).toMilliseconds();
    try testing.expect(took < 600);
    try testing.expect(!b.holds("GET:http://k/1"));
    // Disconnected: everything it held is gone once its connection ends,
    // and it is back after.
    for (0..400) |_| {
        if (!b.holds("GET:http://k/2")) break;
        try tio.sleep(.fromMilliseconds(5), .awake);
    } else return error.NotEmptied;
    slow.ms = 0;
    try awaitUp(b.client);
    try b.load("GET:http://k/2");
}

test "two burrows: a drop's bound holds while another burrow's connection is stuffed with hits it does not read" {
    const t = try TestDisk.init(.remote);
    defer t.deinit();
    const d = t.cache();
    const big = try testing.allocator.alloc(u8, 512 << 10);
    defer testing.allocator.free(big);
    @memset(big, 'x');
    const o = try testObj(big);
    defer o.release();
    d.keep("GET:http://k/big", o);
    try keepAll(d, &.{"GET:http://k/1"});

    // A burrow that asks for many hits and reads none of them.
    const addr = try std.Io.net.UnixAddress.init(t.sock);
    const conn = try addr.connect(tio);
    defer conn.close(tio);
    var wbuf: [4096]u8 = undefined;
    var ww = conn.writer(tio, &wbuf);
    try cache_proto.writeHello(&ww.interface, .hello, null, 0x5107);
    for (0..32) |i| try cache_proto.writeStringFrame(&ww.interface, .find, i + 1, "GET:http://k/big");
    try ww.interface.flush();
    try tio.sleep(.fromMilliseconds(300), .awake);

    const t0 = std.Io.Clock.awake.now(tio);
    d.awaitTombstone(d.drop("GET:http://k/1"));
    const took = t0.durationTo(std.Io.Clock.awake.now(tio)).toMilliseconds();
    try testing.expect(took < 600);
}

test "two burrows: one with a backlog of keeps answers an evict in time, not disconnected" {
    const t = try TestDisk.init(.remote);
    defer t.deinit();
    const d = t.cache();
    const b = try OtherBurrow.start(t, .{ .path = "", .max_body = 1 << 20, .connections = 1 });
    defer b.stop();
    try keepAll(d, &.{ "GET:http://k/1", "GET:http://k/2" });
    try b.load("GET:http://k/2");
    const body = try testing.allocator.alloc(u8, 256 << 10);
    defer testing.allocator.free(body);
    @memset(body, 'y');
    const o = try testObj(body);
    defer o.release();
    var kb: [32]u8 = undefined;
    for (0..200) |i| b.client.keep(try std.fmt.bufPrint(&kb, "GET:http://f/{d}", .{i}), o);
    d.awaitTombstone(d.drop("GET:http://k/1"));
    // Not disconnected: its memory still holds what it loaded.
    try testing.expect(b.holds("GET:http://k/2"));
}

test "remote: hits are found in the shared index and read from the stores here; or located; control: through the socket" {
    for ([_]enum { shared, located, socket }{ .shared, .located, .socket }) |how| {
        const through_socket = how == .socket;
        const t = try TestDisk.initWith(.remote, .{ .path = "", .max_body = 1 << 20, .connections = 2, .skip_views = through_socket, .skip_shared_index = how == .located });
        defer t.deinit();
        const d = t.cache();
        const keys = [_][]const u8{ "GET:http://k/1", "GET:http://k/2", "GET:http://k/3", "GET:http://k/4", "GET:http://k/5" };
        try keepAll(d, &keys);
        for (keys) |key| {
            const hit = (try d.find(key)) orelse return error.NotFound;
            defer hit.obj.release();
            try testing.expectEqualStrings(key, hit.obj.body);
            try testing.expectEqual(@as(u16, 200), hit.obj.code);
        }
        const c = t.client.?;
        try testing.expectEqual(@as(u64, if (through_socket) 0 else keys.len), c.reads.load(.acquire));
        try testing.expectEqual(@as(u64, 0), c.read_failures.load(.acquire));
        try testing.expectEqual(@as(u64, if (how == .shared) keys.len else 0), c.shared_hits.load(.acquire));
        // Dropped: located nowhere.
        d.awaitTombstone(d.drop("GET:http://k/1"));
        try testing.expect(try d.find("GET:http://k/1") == null);
    }
}

/// The shared index holds exactly the stores' indexes, each key's entry
/// from the store that owns it, field for field (once nothing changes).
fn expectMirrored(t: *TestDisk) !void {
    const table = t.srv.?.index.?;
    var r = shared_index.Reader.open(table.fd) orelse return error.NotMapped;
    defer r.close();
    var owned: u64 = 0;
    for (t.set.tiers, 0..) |tier, i| {
        const s = &tier.store;
        s.lock.lockUncancelable(tio);
        defer s.lock.unlock(tio);
        var it = s.index.iterator();
        while (it.next()) |kv| {
            if (DiskSet.nodeOf(t.set.nodes, kv.key_ptr.*) != i) continue;
            owned += 1;
            const f = r.lookup(kv.key_ptr.*) orelse return error.NotMirrored;
            try testing.expectEqual(@as(u32, @intCast(i)), f.tier);
            try testing.expectEqual(kv.value_ptr.*, f.entry);
        }
    }
    try testing.expectEqual(owned, table.count() + table.unplaced.load(.acquire));
}

test "remote: a burrow speaking version 4 is served as before: no index frame; one speaking 3 is refused" {
    const t = try TestDisk.init(.remote);
    defer t.deinit();
    for ([_]u16{ 4, 3 }) |v| {
        const addr = try std.Io.net.UnixAddress.init(t.sock);
        const conn = try addr.connect(tio);
        defer conn.close(tio);
        var wbuf: [4096]u8 = undefined;
        var ww = conn.writer(tio, &wbuf);
        try cache_proto.writeHelloAs(&ww.interface, .hello, v, null, 0x5108);
        try ww.interface.flush();
        var rbuf: [64 * 1024]u8 = undefined;
        var rr = conn.reader(tio, &rbuf);
        const r = &rr.interface;
        const lim: cache_proto.Limits = .{ .max_body = 1 << 20 };
        const hh = try cache_proto.readHeader(r, lim);
        if (v == 3) {
            try testing.expectEqual(cache_proto.Kind.err, hh.kind);
            continue;
        }
        try testing.expectEqual(cache_proto.Kind.hello_ok, hh.kind);
        const hello = try cache_proto.readHello(r, testing.allocator, hh);
        if (hello.name) |n| testing.allocator.free(n);
        try testing.expectEqual(@as(u16, 4), hello.version);
        const sh = try cache_proto.readHeader(r, lim);
        try testing.expectEqual(cache_proto.Kind.stores, sh.kind);
        try cache_proto.skip(r, sh.len);
        // The next frame answers its find: no index frame came between.
        try cache_proto.writeStringFrame(&ww.interface, .find, 9, "GET:http://k/none");
        try ww.interface.flush();
        const fh = try cache_proto.readHeader(r, lim);
        try testing.expectEqual(cache_proto.Kind.miss, fh.kind);
        try testing.expectEqual(@as(u64, 9), fh.id);
    }
}

/// A successor (`burrow cache -take-over`) by hand: asks for the stores
/// with `ids`; the answer's kind, and the fds passed with it (closed).
fn askAsSuccessor(sock: []const u8, ids: []const []const u8, then_close: bool) !struct { kind: cache_proto.Kind, fds: usize, conn: std.Io.net.Stream } {
    const addr = try std.Io.net.UnixAddress.init(sock);
    const conn = try addr.connect(tio);
    errdefer conn.close(tio);
    var wbuf: [4096]u8 = undefined;
    var ww = conn.writer(tio, &wbuf);
    const ask = try std.json.Stringify.valueAlloc(testing.allocator, cache_proto.Successor{ .version = cache_proto.successor_version, .store_ids = ids }, .{});
    defer testing.allocator.free(ask);
    try cache_proto.writeHeader(&ww.interface, .{ .len = @intCast(ask.len), .kind = .successor, .id = 0 });
    try ww.interface.writeAll(ask);
    try ww.interface.flush();
    var rbuf: [64 * 1024]u8 = undefined;
    var cbuf: [cache_proto.control_space]u8 align(std.Io.net.cmsg_align) = undefined;
    var sr = conn.readerWithControl(tio, &rbuf, &cbuf);
    const h = try cache_proto.readHeader(&sr.interface, .{ .max_body = 1 << 20 });
    try cache_proto.skip(&sr.interface, h.len);
    var fds: [cache_proto.max_stores + 1]std.posix.fd_t = undefined;
    const n = cache_proto.takeRights(sr.controlSlice(), &fds);
    for (fds[0..n]) |fd| _ = std.os.linux.close(fd);
    if (then_close) {
        conn.close(tio);
        return .{ .kind = h.kind, .fds = n, .conn = undefined };
    }
    return .{ .kind = h.kind, .fds = n, .conn = conn };
}

fn storeIds(t: *TestDisk) ![]const []const u8 {
    const a = t.arena.allocator();
    const ids = try a.alloc([]const u8, t.set.tiers.len);
    for (t.set.tiers, ids) |tier, *id| id.* = try std.fmt.allocPrint(a, "{x}", .{&tier.store.sb.store_id});
    return ids;
}

test "remote: a successor without these stores, or with them in another order, is refused; the cache process goes on" {
    const t = try TestDisk.init(.remote);
    defer t.deinit();
    const d = t.cache();
    const ids = try storeIds(t);
    try testing.expect(ids.len == 2);
    const swapped: []const []const u8 = &.{ ids[1], ids[0] };
    const one: []const []const u8 = &.{ids[0]};
    for ([_][]const []const u8{ swapped, one }) |asked| {
        const got = try askAsSuccessor(t.sock, asked, true);
        try testing.expectEqual(cache_proto.Kind.err, got.kind);
        try testing.expectEqual(@as(usize, 0), got.fds);
    }
    try testing.expectEqual(cache_server.Phase.serving, t.srv.?.phase.load(.acquire));
    // Still serving and writing.
    try keepAll(d, &.{"GET:http://k/after"});
    const hit = (try d.find("GET:http://k/after")) orelse return error.NotFound;
    hit.obj.release();
}

test "remote: a successor gone after frozen: the cache process ends without writing; a second successor meanwhile is refused" {
    const t = try TestDisk.init(.remote);
    defer t.deinit();
    const d = t.cache();
    try keepAll(d, &.{"GET:http://k/1"});
    const srv = t.srv.?;
    srv.serving_timeout_ms = 5000;
    const ids = try storeIds(t);
    // Frozen, the files passed (the limits' memfd and two stores), and
    // the connection held open: the hand-over waits for `serving`.
    const first = try askAsSuccessor(t.sock, ids, false);
    try testing.expectEqual(cache_proto.Kind.frozen, first.kind);
    try testing.expectEqual(@as(usize, 3), first.fds);
    try testing.expectEqual(cache_server.Phase.frozen, srv.phase.load(.acquire));
    const second = try askAsSuccessor(t.sock, ids, true);
    try testing.expectEqual(cache_proto.Kind.err, second.kind);
    // Gone without `serving`.
    first.conn.close(tio);
    for (0..400) |_| {
        if (srv.handover_end.load(.acquire) != .none) break;
        try tio.sleep(.fromMilliseconds(5), .awake);
    }
    try testing.expectEqual(cache_server.HandoverEnd.failed, srv.handover_end.load(.acquire));
    // Nothing written after: a keep now is not.
    const w0 = (try statsOf(d)).written;
    const o = try testObj("late");
    defer o.release();
    d.keep("GET:http://k/late", o);
    try tio.sleep(.fromMilliseconds(100), .awake);
    try testing.expectEqual(w0, (try statsOf(d)).written);
}

fn statsOf(d: DiskCache) !DiskTier.Stats {
    var a: std.heap.ArenaAllocator = .init(testing.allocator);
    defer a.deinit();
    return (try d.stats(a.allocator())).sum;
}

test "remote: a find right after a keep or drop sees it, not the shared index's older entry; control: read regardless" {
    for ([_]bool{ false, true }) |control| {
        const t = try TestDisk.initWith(.remote, .{ .path = "", .max_body = 1 << 20, .connections = 1, .skip_change_check = control });
        defer t.deinit();
        const d = t.cache();
        var stale: u32 = 0;
        var kb: [32]u8 = undefined;
        var bb: [32]u8 = undefined;
        for (0..20) |i| {
            const key = try std.fmt.bufPrint(&kb, "GET:http://k/{d}", .{i});
            try keepAll(d, &.{key});
            // The shared index has it now.
            const first = (try d.find(key)) orelse return error.NotFound;
            first.obj.release();
            // A newer object, found at once: from the queue, or written.
            const o = try testObj(try std.fmt.bufPrint(&bb, "new {d}", .{i}));
            defer o.release();
            d.keep(key, o);
            if (try d.find(key)) |hit| {
                defer hit.obj.release();
                if (!std.mem.startsWith(u8, hit.obj.body, "new")) stale += 1;
            }
            // Dropped, then found at once: a miss.
            d.awaitTombstone(d.drop(key));
            if (try d.find(key)) |hit| {
                hit.obj.release();
                stale += 1;
            }
        }
        for (0..400) |_| {
            if (d.unwritten() == 0) break;
            try tio.sleep(.fromMilliseconds(5), .awake);
        }
        try expectMirrored(t);
        if (control) try testing.expect(stale > 0) else try testing.expectEqual(@as(u32, 0), stale);
    }
}

test "remote: keeps, drops and evictions while finds read the shared index: every hit is its key's" {
    const t = try TestDisk.init(.remote);
    defer t.deinit();
    const d = t.cache();
    const Churn = struct {
        fn run(dc: DiskCache, stop: *std.atomic.Value(bool)) void {
            var kb: [32]u8 = undefined;
            var bb: [3000]u8 = undefined;
            var n: u64 = 0;
            while (!stop.load(.acquire)) : (n += 1) {
                const key = std.fmt.bufPrint(&kb, "GET:http://c/{d}", .{n % 300}) catch unreachable;
                if (n % 7 == 0) {
                    dc.awaitTombstone(dc.drop(key));
                    continue;
                }
                // The key, then filler: big enough that the stores wrap.
                @memset(&bb, '.');
                @memcpy(bb[0..key.len], key);
                const o = testObj(&bb) catch continue;
                defer o.release();
                dc.keep(key, o);
            }
        }
    };
    var stop: std.atomic.Value(bool) = .init(false);
    var g: std.Io.Group = .init;
    try g.concurrent(tio, Churn.run, .{ d, &stop });
    var kb: [32]u8 = undefined;
    var hits: u64 = 0;
    for (0..20_000) |i| {
        const key = try std.fmt.bufPrint(&kb, "GET:http://c/{d}", .{(i * 7919) % 300});
        if (try d.find(key)) |hit| {
            defer hit.obj.release();
            try testing.expect(std.mem.startsWith(u8, hit.obj.body, key));
            try testing.expect(hit.obj.body.len == 3000 and hit.obj.body[key.len] == '.');
            hits += 1;
        }
        if (i % 64 == 0) try tio.sleep(.fromMilliseconds(1), .awake);
    }
    stop.store(true, .release);
    g.await(tio) catch {};
    try testing.expect(hits > 0);
    try testing.expect(t.client.?.shared_hits.load(.acquire) > 0);
    // The stores wrapped: records were evicted under the finds.
    var wrapped = false;
    for (t.set.tiers) |tier| wrapped = wrapped or tier.store.pos > tier.store.sb.logLen();
    try testing.expect(wrapped);
    // Once everything is written, the table is the indexes.
    for (0..400) |_| {
        if (d.unwritten() == 0) break;
        try tio.sleep(.fromMilliseconds(5), .awake);
    }
    try expectMirrored(t);
}

test "remote: a hit about to be overwritten, read here, is sent back to be written again" {
    const t = try TestDisk.init(.remote);
    defer t.deinit();
    const d = t.cache();
    try keepAll(d, &.{"GET:http://k/old"});
    // Enough after it that the old one is near its store's head.
    const body = try testing.allocator.alloc(u8, 32 << 10);
    defer testing.allocator.free(body);
    @memset(body, 'z');
    const o = try testObj(body);
    defer o.release();
    var kb: [32]u8 = undefined;
    for (0..380) |i| d.keep(try std.fmt.bufPrint(&kb, "GET:http://f/{d}", .{i}), o);
    try awaitWritten(d, 381);
    var a: std.heap.ArenaAllocator = .init(testing.allocator);
    defer a.deinit();
    const before = (try d.stats(a.allocator())).sum.rewrites;
    const hit = (try d.find("GET:http://k/old")) orelse return error.Evicted;
    hit.obj.release();
    try testing.expectEqual(@as(u64, 1), t.client.?.reads.load(.acquire));
    for (0..400) |_| {
        if ((try d.stats(a.allocator())).sum.rewrites > before) break;
        try tio.sleep(.fromMilliseconds(5), .awake);
    } else return error.NotRewritten;
}

fn bigBody(i: usize) ![]u8 {
    const b = try testing.allocator.alloc(u8, 100 << 10);
    @memset(b, @intCast('a' + i % 26));
    return b;
}

test "remote: large bodies are written into the stores here, the cache process only reserving; control: through the socket" {
    for ([_]bool{ false, true }) |through_socket| {
        const t = try TestDisk.initWith(.remote, .{ .path = "", .max_body = 1 << 20, .connections = 2, .skip_puts = through_socket });
        defer t.deinit();
        const d = t.cache();
        var kb: [32]u8 = undefined;
        for (0..6) |i| {
            const body = try bigBody(i);
            defer testing.allocator.free(body);
            const o = try testObj(body);
            defer o.release();
            d.keep(try std.fmt.bufPrint(&kb, "GET:http://big/{d}", .{i}), o);
        }
        try awaitWritten(d, 6);
        for (0..6) |i| {
            const hit = (try d.find(try std.fmt.bufPrint(&kb, "GET:http://big/{d}", .{i}))) orelse return error.NotFound;
            defer hit.obj.release();
            const body = try bigBody(i);
            defer testing.allocator.free(body);
            try testing.expectEqualSlices(u8, body, hit.obj.body);
        }
        const c = t.client.?;
        try testing.expectEqual(@as(u64, if (through_socket) 0 else 6), c.writes.load(.acquire));
        var a: std.heap.ArenaAllocator = .init(testing.allocator);
        defer a.deinit();
        const st = (try d.stats(a.allocator())).sum;
        try testing.expectEqual(@as(u64, if (through_socket) 0 else 6), st.reserved);
        try testing.expectEqual(@as(u64, 0), st.open_bytes);
        // A drop: gone, as after a keep.
        d.awaitTombstone(d.drop("GET:http://big/0"));
        try testing.expect(try d.find("GET:http://big/0") == null);
    }
}

/// A write into a store that outlasts a request's timeout: notes, as it
/// ends, how many reservations the stores still have open.
const SlowWrite = struct {
    set: *DiskSet,
    open_at_end: std.atomic.Value(usize) = .init(99),
    fn f(ctx: *anyopaque) void {
        const s: *SlowWrite = @ptrCast(@alignCast(ctx));
        tio.sleep(.fromMilliseconds(400), .awake) catch {};
        var n: usize = 0;
        for (s.set.tiers) |tier| n += tier.store.openReservations();
        s.open_at_end.store(n, .release);
    }
};

test "remote: a connection ending during a write into a store: the cache process keeps the space until the write is done; control: the socket shut at once" {
    for ([_]bool{ false, true }) |control| {
        var slow: SlowWrite = .{ .set = undefined };
        const t = try TestDisk.initWith(.remote, .{
            .path = "",
            .max_body = 1 << 20,
            .connections = 1,
            .write_hook = .{ .ctx = &slow, .f = SlowWrite.f },
            .skip_body_wait = control,
        });
        defer t.deinit();
        slow.set = t.set;
        const d = t.cache();
        const body = try bigBody(0);
        defer testing.allocator.free(body);
        const o = try testObj(body);
        defer o.release();
        d.keep("GET:http://slow/w", o);
        for (0..200) |_| {
            if (t.set.tiers[0].store.openReservations() + t.set.tiers[1].store.openReservations() != 0) break;
            try tio.sleep(.fromMilliseconds(2), .awake);
        } else return error.NeverReserved;
        try tio.sleep(.fromMilliseconds(50), .awake);
        // The connection ends as a request's timeout ends it: its reader
        // first, while the body is being written.
        {
            const k = &t.client.?.conns[0];
            k.mutex.lockUncancelable(tio);
            defer k.mutex.unlock(tio);
            k.stream.?.shutdown(tio, .recv) catch {};
        }
        for (0..400) |_| {
            if (slow.open_at_end.load(.acquire) != 99) break;
            try tio.sleep(.fromMilliseconds(5), .awake);
        } else return error.NeverWritten;
        // Negative control: the cache process read the end of file while
        // the write was still under way, and let the space go.
        try testing.expectEqual(@as(usize, if (control) 0 else 1), slow.open_at_end.load(.acquire));
        for (0..400) |_| {
            if (t.set.tiers[0].store.openReservations() + t.set.tiers[1].store.openReservations() == 0) break;
            try tio.sleep(.fromMilliseconds(5), .awake);
        } else return error.NeverSettled;
    }
}

test "two burrows: one writing a body slower than the evict bound still answers an evict in time" {
    const t = try TestDisk.init(.remote);
    defer t.deinit();
    const d = t.cache();
    var slow: Sleep = .{ .ms = 400 };
    const b = try OtherBurrow.start(t, .{ .path = "", .max_body = 1 << 20, .connections = 1, .write_hook = .{ .ctx = &slow, .f = Sleep.run } });
    defer b.stop();
    try keepAll(d, &.{ "GET:http://k/1", "GET:http://k/2" });
    try b.load("GET:http://k/2");
    const body = try bigBody(1);
    defer testing.allocator.free(body);
    const o = try testObj(body);
    defer o.release();
    b.client.keep("GET:http://k/big", o);
    for (0..200) |_| {
        if (t.set.tiers[0].store.openReservations() + t.set.tiers[1].store.openReservations() != 0) break;
        try tio.sleep(.fromMilliseconds(2), .awake);
    } else return error.NeverReserved;
    d.awaitTombstone(d.drop("GET:http://k/1"));
    try testing.expect(!b.holds("GET:http://k/1"));
    // Not disconnected (a connection ended empties its memory, once the
    // write is done): it still holds what it loaded.
    try tio.sleep(.fromMilliseconds(700), .awake);
    try testing.expect(b.holds("GET:http://k/2"));
}

test "remote: a put refused for the connection's bound drops the key's older copy; control: left, it is found" {
    for ([_]bool{ false, true }) |control| {
        const t = try TestDisk.init(.remote);
        defer t.deinit();
        const d = t.cache();
        try keepAll(d, &.{"GET:http://k/r"});
        t.srv.?.max_open_bytes = 1024;
        t.srv.?.skip_refused_drop = control;
        const body = try bigBody(2);
        defer testing.allocator.free(body);
        const o = try testObj(body);
        defer o.release();
        d.keep("GET:http://k/r", o);
        // Answered once the put is: a find after it on the same connection.
        const hit = try d.find("GET:http://k/r");
        defer if (hit) |h| h.obj.release();
        if (control) {
            try testing.expectEqualStrings("GET:http://k/r", hit.?.obj.body);
        } else try testing.expect(hit == null);
    }
}

test "remote: the cache process stopping with a body still being written keeps its space reserved for the final writes; control: settled" {
    for ([_]bool{ false, true }) |control| {
        var slow: Sleep = .{ .ms = 300 };
        const t = try TestDisk.initWith(.remote, .{ .path = "", .max_body = 1 << 20, .connections = 1, .write_hook = .{ .ctx = &slow, .f = Sleep.run } });
        defer t.deinit();
        t.srv.?.settle_on_stop = control;
        const d = t.cache();
        const body = try bigBody(3);
        defer testing.allocator.free(body);
        const o = try testObj(body);
        defer o.release();
        d.keep("GET:http://stop/w", o);
        const open = struct {
            fn n(set: *DiskSet) usize {
                var x: usize = 0;
                for (set.tiers) |tier| x += tier.store.openReservations();
                return x;
            }
        }.n;
        for (0..200) |_| {
            if (open(t.set) != 0) break;
            try tio.sleep(.fromMilliseconds(2), .awake);
        } else return error.NeverReserved;
        try t.stopServer();
        // The writer passes it still (Store.passReservation): the burrow
        // may be writing.
        try testing.expectEqual(@as(usize, if (control) 0 else 1), open(t.set));
    }
}

test "remote: a burrow stopping right after its keeps has its bodies written, not given up" {
    // Each write a little slow: the stop comes while bodies are with the
    // body writer, out of the queue and of `pending`.
    var slow: Sleep = .{ .ms = 30 };
    const t = try TestDisk.initWith(.remote, .{ .path = "", .max_body = 1 << 20, .connections = 2, .write_hook = .{ .ctx = &slow, .f = Sleep.run } });
    defer t.deinit();
    const d = t.cache();
    var kb: [32]u8 = undefined;
    for (0..6) |i| {
        const body = try bigBody(i);
        defer testing.allocator.free(body);
        const o = try testObj(body);
        defer o.release();
        d.keep(try std.fmt.bufPrint(&kb, "GET:http://bye/{d}", .{i}), o);
    }
    t.client.?.stop();
    t.client = null;
    const st = t.set.stats();
    try testing.expectEqual(@as(u64, 6), st.written);
    try testing.expectEqual(@as(u64, 0), st.reserved_unfiled);
}
