//! Request coalescing and per-rule throttling (Go grove `thread`).

const std = @import("std");
const cast = @import("cast").cast;
const Io = std.Io;
const CacheObj = @import("cacheobj.zig").CacheObj;

/// Fans in concurrent misses for one key: the first requester (the author)
/// fetches, and the others wait for its result. If the author's object
/// cannot be used by a waiter, that waiter fetches for itself.
pub const Getter = struct {
    gpa: std.mem.Allocator,
    io: Io,
    mutex: Io.Mutex = .init,
    flights: std.StringHashMapUnmanaged(*Flight) = .empty,
    /// Requests waiting for another's fetch.
    waiting: u32 = 0,
    unshared: Unshared = .{},

    const Flight = struct {
        key: []u8,
        result: ?*CacheObj = null,
        done: bool = false,
        /// Its own waiters': one for all keys would wake every waiter
        /// there is at the end of each fetch.
        cond: Io.Condition = .init,
        /// Waiters still to collect the result, plus the author's own hold.
        holders: u32 = 1,
    };

    /// What `fetch` gets: through it the author can let its waiters go
    /// before it is done (`release`). Null `flight` for a fetch outside
    /// any flight (a waiter fetching for itself).
    pub const Lease = struct {
        g: *Getter,
        flight: ?*Flight,

        /// Ends the flight now, with no result: its waiters fetch for
        /// themselves, and a newcomer starts a flight of its own. For an
        /// author whose response cannot be shared, known before it is
        /// done (a response that will not be stored).
        pub fn release(l: *Lease) void {
            const f = l.flight orelse return;
            l.flight = null;
            const g = l.g;
            g.mutex.lockUncancelable(g.io);
            defer g.mutex.unlock(g.io);
            g.finish(f, null);
        }

        /// Gives the waiters `obj` now (a reference of its own is taken),
        /// while keeping the flight open: a newcomer gets `obj` too, at
        /// once, until the returned hold is ended. For an object still
        /// being filled, ended when the fill is. The author's `get`
        /// returns as usual.
        pub fn publish(l: *Lease, obj: *CacheObj) ?Hold {
            const f = l.flight orelse return null;
            l.flight = null;
            const g = l.g;
            g.mutex.lockUncancelable(g.io);
            defer g.mutex.unlock(g.io);
            f.result = obj.retain();
            f.done = true;
            // The waiters, and the author, so they all read a windowed
            // body from its start.
            if (obj.fill) |fl| fl.pin(f.holders);
            f.cond.broadcast(g.io);
            return .{ .g = g, .flight = f };
        }
    };

    /// A published flight still open (`Lease.publish`).
    pub const Hold = struct {
        g: *Getter,
        flight: *Flight,

        /// Closes the flight: a newcomer starts its own.
        pub fn end(h: Hold) void {
            const g = h.g;
            const f = h.flight;
            g.mutex.lockUncancelable(g.io);
            defer g.mutex.unlock(g.io);
            if (g.flights.get(f.key)) |cur| if (cur == f) {
                _ = g.flights.remove(f.key);
            };
            f.holders -= 1;
            if (f.holders == 0) g.destroy(f);
        }
    };

    pub fn init(gpa: std.mem.Allocator, io: Io) Getter {
        return .{ .gpa = gpa, .io = io };
    }

    pub fn deinit(g: *Getter) void {
        std.debug.assert(g.flights.count() == 0);
        g.flights.deinit(g.gpa);
    }

    pub fn waitingNow(g: *Getter) u32 {
        g.mutex.lockUncancelable(g.io);
        defer g.mutex.unlock(g.io);
        return g.waiting;
    }

    /// A newcomer no longer joins the fetch of `key` under way, if any, but
    /// starts one of its own. Those that wait for it already still get it.
    pub fn detach(g: *Getter, key: []const u8) void {
        g.mutex.lockUncancelable(g.io);
        defer g.mutex.unlock(g.io);
        // The flight's own: its last holder frees it.
        _ = g.flights.remove(key);
    }

    /// Returns an object with a reference for the caller (or null if the
    /// fetch failed). `fetch` returns a new reference or null; `canUse`
    /// says whether another requester's object will do. A key whose
    /// response could not be shared (`unshared`) is fetched at once, with
    /// no flight: waiting for one would only put this fetch after it. So
    /// is one that others could not share, by what this requester asks
    /// (not `leads`), unless there is a flight for it to join.
    pub fn get(
        g: *Getter,
        key: []const u8,
        leads: bool,
        ctx: anytype,
        comptime fetch: fn (@TypeOf(ctx), *Lease) ?*CacheObj,
        comptime canUse: fn (@TypeOf(ctx), *CacheObj) bool,
    ) ?*CacheObj {
        var alone: Lease = .{ .g = g, .flight = null };
        if (g.unshared.has(g.io, key)) return fetch(ctx, &alone);
        g.mutex.lockUncancelable(g.io);
        if (g.flights.get(key)) |f| {
            // A waiter.
            f.holders += 1;
            g.waiting += 1;
            while (!f.done) f.cond.waitUncancelable(g.io, &g.mutex);
            g.waiting -= 1;
            const shared = if (f.result) |r| r.retain() else null;
            f.holders -= 1;
            if (f.holders == 0) g.destroy(f);
            g.mutex.unlock(g.io);
            if (shared) |obj| {
                if (canUse(ctx, obj)) return obj;
                obj.release();
            }
            return fetch(ctx, &alone);
        }
        if (!leads) {
            g.mutex.unlock(g.io);
            return fetch(ctx, &alone);
        }

        // The author.
        const f = g.gpa.create(Flight) catch {
            g.mutex.unlock(g.io);
            return fetch(ctx, &alone);
        };
        f.* = .{ .key = g.gpa.dupe(u8, key) catch {
            g.gpa.destroy(f);
            g.mutex.unlock(g.io);
            return fetch(ctx, &alone);
        } };
        g.flights.put(g.gpa, f.key, f) catch {
            g.gpa.free(f.key);
            g.gpa.destroy(f);
            g.mutex.unlock(g.io);
            return fetch(ctx, &alone);
        };
        g.mutex.unlock(g.io);

        var lease: Lease = .{ .g = g, .flight = f };
        const obj = fetch(ctx, &lease);

        // Unless `fetch` let the flight go already.
        if (lease.flight) |held| {
            g.mutex.lockUncancelable(g.io);
            g.finish(held, obj);
            g.mutex.unlock(g.io);
        }
        return obj;
    }

    /// Ends flight `f` with `result` (a reference of its own is taken),
    /// and drops the author's hold. Called with the mutex held.
    fn finish(g: *Getter, f: *Flight, result: ?*CacheObj) void {
        // The map's entry is this flight's (no other flight starts for
        // the key while it is there).
        if (g.flights.get(f.key)) |cur| if (cur == f) {
            _ = g.flights.remove(f.key);
        };
        f.result = if (result) |o| o.retain() else null;
        f.done = true;
        f.holders -= 1;
        f.cond.broadcast(g.io);
        if (f.holders == 0) g.destroy(f);
    }

    /// Called with the mutex held, when the last holder lets go.
    fn destroy(g: *Getter, f: *Flight) void {
        if (f.result) |r| r.release();
        g.gpa.free(f.key);
        g.gpa.destroy(f);
    }
};

/// When each key was last purged, so that a request from before a purge does
/// not store what it fetched, or found, after it. No locks: a slot is shared
/// by all keys of its hash, which costs one of another key a store, once.
pub const Purges = struct {
    /// Purges so far.
    count: std.atomic.Value(u64) = .init(0),
    /// The number of the last one of a key of each slot.
    slots: [1024]std.atomic.Value(u64) = @splat(.init(0)),
    /// Those of each slot under way (`begin` to `end`).
    busy: [1024]std.atomic.Value(u32) = @splat(.init(0)),

    /// What a request for `key` keeps from before it looks in the cache.
    pub fn now(p: *const Purges, key: []const u8) u64 {
        const n = p.count.load(.seq_cst);
        // It may still find what is about to be dropped: as one from before
        // the purge. In this order: a purge not seen here has ended.
        return if (p.busy[slot(key)].load(.seq_cst) == 0) n else 0;
    }

    /// Before `key` is dropped: a store of it is then either before the
    /// drop, or after this. `end` once it is.
    pub fn begin(p: *Purges, key: []const u8) void {
        _ = p.busy[slot(key)].fetchAdd(1, .seq_cst);
        const n = p.count.fetchAdd(1, .seq_cst) + 1;
        _ = p.slots[slot(key)].fetchMax(n, .seq_cst);
    }

    pub fn end(p: *Purges, key: []const u8) void {
        _ = p.busy[slot(key)].fetchSub(1, .seq_cst);
    }

    /// Whether `key` was purged since `began` (from `now`).
    pub fn since(p: *const Purges, key: []const u8, began: u64) bool {
        return began < p.slots[slot(key)].load(.seq_cst);
    }

    fn slot(key: []const u8) usize {
        return cast(usize, std.hash.Wyhash.hash(0, key) % 1024);
    }
};

test Purges {
    var p: Purges = .{};
    const before = p.now("GET:a");
    try std.testing.expect(!p.since("GET:a", before));
    p.begin("GET:a");
    // It may have found what is dropped only after.
    const during = p.now("GET:a");
    p.end("GET:a");
    try std.testing.expect(p.since("GET:a", before));
    try std.testing.expect(p.since("GET:a", during));
    try std.testing.expect(!p.since("GET:b", before));
    const after = p.now("GET:a");
    try std.testing.expect(!p.since("GET:a", after));
    // A purge of another key is not one of this.
    p.begin("GET:b");
    p.end("GET:b");
    try std.testing.expect(!p.since("GET:a", after));
    try std.testing.expect(p.since("GET:b", after));
}

/// Keys whose last response could not be shared with other requests, for a
/// while: a fixed table with no locks. Two keys of one slot push each other
/// out, and a pushed-out key is only waited for again, once.
pub const Unshared = struct {
    /// The upper 40 bits a key's hash, the lower 24 when it was noted, in
    /// seconds of the awake clock (which wrap after 194 days). 0: empty.
    slots: [slot_count]std.atomic.Value(u64) = @splat(.init(0)),

    const slot_count = 8192;
    const seconds_mask: u64 = (1 << 24) - 1;
    /// A key asked for all along is noted again by each response.
    const kept_s = 60;

    pub fn note(u: *Unshared, io: Io, key: []const u8) void {
        u.noteAt(key, seconds(io));
    }

    pub fn has(u: *Unshared, io: Io, key: []const u8) bool {
        const h = hash(key);
        const v = u.slot(h).load(.monotonic);
        // The clock is read only for a key that is there.
        return v != 0 and (v ^ h) & ~seconds_mask == 0 and recent(v, seconds(io));
    }

    /// Its response can be shared after all.
    pub fn forget(u: *Unshared, key: []const u8) void {
        const h = hash(key);
        const s = u.slot(h);
        const v = s.load(.monotonic);
        if (v == 0 or (v ^ h) & ~seconds_mask != 0) return;
        _ = s.cmpxchgStrong(v, 0, .monotonic, .monotonic);
    }

    fn noteAt(u: *Unshared, key: []const u8, now: u64) void {
        const h = hash(key);
        u.slot(h).store((h & ~seconds_mask) | (now & seconds_mask), .monotonic);
    }

    fn recent(v: u64, now: u64) bool {
        return (now -% v) & seconds_mask < kept_s;
    }

    fn slot(u: *Unshared, h: u64) *std.atomic.Value(u64) {
        return &u.slots[cast(usize, h % slot_count)];
    }

    fn hash(key: []const u8) u64 {
        return std.hash.Wyhash.hash(0, key);
    }

    fn seconds(io: Io) u64 {
        return cast(u64, Io.Clock.awake.now(io).toSeconds());
    }
};

/// Limits how many requests run at once (a remap rule's parent requests).
pub const Throttler = struct {
    sem: ?Io.Semaphore,

    /// 0 means no limit.
    pub fn init(max: u32) Throttler {
        return .{ .sem = if (max == 0) null else .{ .permits = max } };
    }

    pub fn acquire(t: *Throttler, io: Io) void {
        if (t.sem) |*s| s.waitUncancelable(io);
    }

    pub fn release(t: *Throttler, io: Io) void {
        if (t.sem) |*s| s.post(io);
    }
};

test "a lone getter fetches" {
    var g: Getter = .init(std.testing.allocator, std.testing.io);
    defer g.deinit();
    const Ctx = struct {
        calls: u32 = 0,
        fn fetch(c: *@This(), _: *Getter.Lease) ?*CacheObj {
            c.calls += 1;
            return null;
        }
        fn canUse(_: *@This(), _: *CacheObj) bool {
            return true;
        }
    };
    var ctx: Ctx = .{};
    try std.testing.expect(g.get("k", true, &ctx, Ctx.fetch, Ctx.canUse) == null);
    try std.testing.expectEqual(cast(u32, 1), ctx.calls);
}

test "a key whose response could not be shared is not waited for, for a while" {
    const io = std.testing.io;
    var u: Unshared = .{};
    try std.testing.expect(!u.has(io, "k"));
    u.note(io, "k");
    try std.testing.expect(u.has(io, "k"));
    try std.testing.expect(!u.has(io, "other"));
    u.forget("other");
    try std.testing.expect(u.has(io, "k"));
    u.forget("k");
    try std.testing.expect(!u.has(io, "k"));
    // For a minute, across the clock's wrap too.
    const wrap: u64 = 1 << 24;
    for ([_]u64{ 1000, wrap - 5 }) |at| {
        u.noteAt("k", at);
        const v = u.slot(Unshared.hash("k")).load(.monotonic);
        try std.testing.expect(Unshared.recent(v, at) and Unshared.recent(v, at + 59));
        try std.testing.expect(!Unshared.recent(v, at + 60));
    }

    // Fetched while another's fetch of it is under way, with no flight;
    // once forgotten, it is waited for as before.
    var g: Getter = .init(std.testing.allocator, io);
    defer g.deinit();
    const Ctx = struct {
        g: *Getter,
        hold: bool,
        started: Io.Event = .unset,
        proceed: Io.Event = .unset,
        fn fetch(c: *@This(), _: *Getter.Lease) ?*CacheObj {
            c.started.set(c.g.io);
            if (c.hold) c.proceed.wait(c.g.io) catch {};
            return null;
        }
        fn canUse(_: *@This(), _: *CacheObj) bool {
            return true;
        }
        fn run(c: *@This()) void {
            _ = c.g.get("k", true, c, fetch, canUse);
        }
    };
    for ([_]bool{ true, false }) |noted| {
        if (noted) g.unshared.note(io, "k") else g.unshared.forget("k");
        var a: Ctx = .{ .g = &g, .hold = true };
        var fa = try io.concurrent(Ctx.run, .{&a});
        try a.started.wait(io);
        var b: Ctx = .{ .g = &g, .hold = false };
        var fb = try io.concurrent(Ctx.run, .{&b});
        if (noted) {
            fb.await(io);
            try std.testing.expect(b.started.isSet());
        } else while (g.waitingNow() == 0) try io.sleep(.fromMilliseconds(1), .awake);
        try std.testing.expect(noted == b.started.isSet());
        a.proceed.set(io);
        fa.await(io);
        if (!noted) fb.await(io);
    }
}

test "a requester that does not lead joins a flight, and starts none" {
    const io = std.testing.io;
    var g: Getter = .init(std.testing.allocator, io);
    defer g.deinit();
    const Ctx = struct {
        g: *Getter,
        leads: bool,
        calls: u32 = 0,
        started: Io.Event = .unset,
        proceed: Io.Event = .unset,
        fn fetch(c: *@This(), _: *Getter.Lease) ?*CacheObj {
            c.calls += 1;
            c.started.set(c.g.io);
            c.proceed.wait(c.g.io) catch {};
            return testObj() catch null;
        }
        fn canUse(_: *@This(), _: *CacheObj) bool {
            return true;
        }
        fn run(c: *@This()) void {
            if (c.g.get("k", c.leads, c, fetch, canUse)) |obj| obj.release();
        }
    };
    // Under way, it is no flight: one that leads starts its own.
    var alone: Ctx = .{ .g = &g, .leads = false };
    var f_alone = try io.concurrent(Ctx.run, .{&alone});
    try alone.started.wait(io);
    var author: Ctx = .{ .g = &g, .leads = true };
    var f_author = try io.concurrent(Ctx.run, .{&author});
    try author.started.wait(io);
    try std.testing.expectEqual(cast(u32, 0), g.waitingNow());
    // That one's flight it joins, and gets its object.
    var joins: Ctx = .{ .g = &g, .leads = false };
    var f_joins = try io.concurrent(Ctx.run, .{&joins});
    while (g.waitingNow() == 0) try io.sleep(.fromMilliseconds(1), .awake);
    author.proceed.set(io);
    f_author.await(io);
    f_joins.await(io);
    try std.testing.expectEqual(cast(u32, 0), joins.calls);
    alone.proceed.set(io);
    f_alone.await(io);
}

test "an author that lets its flight go early frees its waiters" {
    const io = std.testing.io;
    var g: Getter = .init(std.testing.allocator, io);
    defer g.deinit();
    const Ctx = struct {
        g: *Getter,
        author: bool,
        go: Io.Event = .unset,
        released: Io.Event = .unset,
        proceed: Io.Event = .unset,
        fetched: Io.Event = .unset,
        fn fetch(c: *@This(), lease: *Getter.Lease) ?*CacheObj {
            if (!c.author) {
                c.fetched.set(c.g.io);
                return null;
            }
            c.go.wait(c.g.io) catch {};
            lease.release();
            c.released.set(c.g.io);
            // Still running after letting go: a newcomer starts its own.
            c.proceed.wait(c.g.io) catch {};
            return null;
        }
        fn canUse(_: *@This(), _: *CacheObj) bool {
            return true;
        }
        fn run(c: *@This()) void {
            _ = c.g.get("k", true, c, fetch, canUse);
        }
    };
    var a: Ctx = .{ .g = &g, .author = true };
    var fa = try io.concurrent(Ctx.run, .{&a});
    // A waiter joins the author's flight.
    while (true) {
        g.mutex.lockUncancelable(io);
        const started = g.flights.count() == 1;
        g.mutex.unlock(io);
        if (started) break;
        try io.sleep(.fromMilliseconds(1), .awake);
    }
    var w: Ctx = .{ .g = &g, .author = false };
    var fw = try io.concurrent(Ctx.run, .{&w});
    while (true) {
        g.mutex.lockUncancelable(io);
        const joined = g.flights.get("k").?.holders == 2;
        g.mutex.unlock(io);
        if (joined) break;
        try io.sleep(.fromMilliseconds(1), .awake);
    }
    try std.testing.expectEqual(cast(u32, 1), g.waitingNow());
    a.go.set(io);
    try a.released.wait(io);
    // The waiter, let go with no result, fetches for itself.
    fw.await(io);
    try std.testing.expect(w.fetched.isSet());
    try std.testing.expectEqual(cast(u32, 0), g.waitingNow());
    // The flight is gone: a newcomer fetches for itself, at once.
    var b: Ctx = .{ .g = &g, .author = false };
    _ = g.get("k", true, &b, Ctx.fetch, Ctx.canUse);
    try std.testing.expect(b.fetched.isSet());
    a.proceed.set(io);
    fa.await(io);
    try std.testing.expectEqual(cast(usize, 0), g.flights.count());
}

fn testObj() !*CacheObj {
    return CacheObj.create(std.testing.allocator, .{
        .body = "x",
        .req_fields = &.{},
        .resp_fields = &.{},
        .code = 200,
        .origin_code = 200,
        .request_time = 0,
        .response_time = 0,
        .storable = true,
    });
}

test "a published flight gives its object to waiters and newcomers until ended" {
    const io = std.testing.io;
    var g: Getter = .init(std.testing.allocator, io);
    defer g.deinit();
    const Ctx = struct {
        obj: ?*CacheObj = null,
        hold: ?Getter.Hold = null,
        calls: u32 = 0,
        fn author(c: *@This(), lease: *Getter.Lease) ?*CacheObj {
            c.calls += 1;
            const o = testObj() catch return null;
            c.hold = lease.publish(o);
            return o;
        }
        fn other(c: *@This(), _: *Getter.Lease) ?*CacheObj {
            c.calls += 1;
            return null;
        }
        fn canUse(_: *@This(), _: *CacheObj) bool {
            return true;
        }
    };
    var a: Ctx = .{};
    const got_a = g.get("k", true, &a, Ctx.author, Ctx.canUse).?;
    defer got_a.release();
    try std.testing.expect(a.hold != null);
    // Still open: a newcomer gets the object without fetching.
    var b: Ctx = .{};
    const got_b = g.get("k", true, &b, Ctx.other, Ctx.canUse).?;
    got_b.release();
    try std.testing.expectEqual(got_a, got_b);
    try std.testing.expectEqual(cast(u32, 0), b.calls);
    a.hold.?.end();
    // Ended: a newcomer fetches.
    var c: Ctx = .{};
    try std.testing.expect(g.get("k", true, &c, Ctx.other, Ctx.canUse) == null);
    try std.testing.expectEqual(cast(u32, 1), c.calls);
    try std.testing.expectEqual(cast(usize, 0), g.flights.count());
}
