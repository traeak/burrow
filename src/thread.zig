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
        /// Waiters still to collect the result, plus the map's own hold.
        holders: u32 = 1,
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
        comptime fetch: fn (@TypeOf(ctx)) ?*CacheObj,
        comptime canUse: fn (@TypeOf(ctx), *CacheObj) bool,
    ) ?*CacheObj {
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
            return fetch(ctx);
        }

        // The author.
        const f = g.gpa.create(Flight) catch {
            g.mutex.unlock(g.io);
            return fetch(ctx);
        };
        f.* = .{ .key = g.gpa.dupe(u8, key) catch {
            g.gpa.destroy(f);
            g.mutex.unlock(g.io);
            return fetch(ctx);
        } };
        g.flights.put(g.gpa, f.key, f) catch {
            g.gpa.free(f.key);
            g.gpa.destroy(f);
            g.mutex.unlock(g.io);
            return fetch(ctx);
        };
        g.mutex.unlock(g.io);

        const obj = fetch(ctx);

        g.mutex.lockUncancelable(g.io);
        _ = g.flights.remove(f.key);
        f.result = if (obj) |o| o.retain() else null;
        f.done = true;
        f.holders -= 1;
        if (f.holders == 0) g.destroy(f);
        g.cond.broadcast(g.io);
        g.mutex.unlock(g.io);
        return obj;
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
        fn fetch(c: *@This()) ?*CacheObj {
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
