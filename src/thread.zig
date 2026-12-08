//! Request coalescing and per-rule throttling (Go grove `thread`).

const std = @import("std");
const Io = std.Io;
const CacheObj = @import("cacheobj.zig").CacheObj;

/// Fans in concurrent misses for one key: the first requester (the author)
/// fetches, and the others wait for its result. If the author's object
/// cannot be used by a waiter, that waiter fetches for itself.
pub const Getter = struct {
    gpa: std.mem.Allocator,
    io: Io,
    mutex: Io.Mutex = .init,
    cond: Io.Condition = .init,
    flights: std.StringHashMapUnmanaged(*Flight) = .empty,

    const Flight = struct {
        key: []u8,
        result: ?*CacheObj = null,
        done: bool = false,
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
    };

    pub fn init(gpa: std.mem.Allocator, io: Io) Getter {
        return .{ .gpa = gpa, .io = io };
    }

    pub fn deinit(g: *Getter) void {
        std.debug.assert(g.flights.count() == 0);
        g.flights.deinit(g.gpa);
    }

    /// Returns an object with a reference for the caller (or null if the
    /// fetch failed). `fetch` returns a new reference or null; `canUse`
    /// says whether another requester's object will do.
    pub fn get(
        g: *Getter,
        key: []const u8,
        ctx: anytype,
        comptime fetch: fn (@TypeOf(ctx), *Lease) ?*CacheObj,
        comptime canUse: fn (@TypeOf(ctx), *CacheObj) bool,
    ) ?*CacheObj {
        var alone: Lease = .{ .g = g, .flight = null };
        g.mutex.lockUncancelable(g.io);
        if (g.flights.get(key)) |f| {
            // A waiter.
            f.holders += 1;
            while (!f.done) g.cond.waitUncancelable(g.io, &g.mutex);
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
        g.cond.broadcast(g.io);
        if (f.holders == 0) g.destroy(f);
    }

    /// Called with the mutex held, when the last holder lets go.
    fn destroy(g: *Getter, f: *Flight) void {
        if (f.result) |r| r.release();
        g.gpa.free(f.key);
        g.gpa.destroy(f);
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
    try std.testing.expect(g.get("k", &ctx, Ctx.fetch, Ctx.canUse) == null);
    try std.testing.expectEqual(@as(u32, 1), ctx.calls);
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
            _ = c.g.get("k", c, fetch, canUse);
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
    a.go.set(io);
    try a.released.wait(io);
    // The waiter, let go with no result, fetches for itself.
    fw.await(io);
    try std.testing.expect(w.fetched.isSet());
    // The flight is gone: a newcomer fetches for itself, at once.
    var b: Ctx = .{ .g = &g, .author = false };
    _ = g.get("k", &b, Ctx.fetch, Ctx.canUse);
    try std.testing.expect(b.fetched.isSet());
    a.proceed.set(io);
    fa.await(io);
    try std.testing.expectEqual(@as(usize, 0), g.flights.count());
}
