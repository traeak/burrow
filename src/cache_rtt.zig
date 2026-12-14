//! `burrow cache-rtt`: what one round trip to a cache process costs a
//! burrow (docs/shared-cache.md, "What a round trip costs"). It is the
//! burrow's own client (`cache_client.zig`), with no memory cache in
//! front, so every find goes to the disk tier: found in the shared index
//! (no round trip), or with `-index 0` a `locate` over the socket:
//!
//! - `-fill`: keeps `-objects` objects of `-size` bytes
//!   (`GET:http://rtt/N`), and waits until the cache process has written
//!   them.
//! - `-phase hit`: finds of those keys: the locate, then the record read
//!   from the store here (`pread`) and checked, as a burrow's disk hit.
//! - `-phase miss`: finds of keys never stored: the round trip alone.
//!
//! `-inflight N` finds at once (N fibers), `-n` in all. Prints one line:
//! the latency of a find (p50, p90, p99, mean, in µs), finds a second,
//! and this process's CPU and context switches per find (all threads).

const std = @import("std");
const Io = std.Io;
const cache_client = @import("cache_client.zig");
const CacheObj = @import("cacheobj.zig").CacheObj;

pub const Phase = enum { fill, hit, miss };

pub const Options = struct {
    socket: []const u8,
    phase: Phase,
    n: u32 = 20000,
    objects: u32 = 1000,
    size: u32 = 1024,
    inflight: u32 = 1,
    connections: u32 = 4,
    /// Finds read the shared index (else every find locates).
    index: bool = true,
};

const Usage = struct { cpu_ns: u64, switches: u64 };

/// This process's CPU (user and system) and context switches, all threads.
fn usage() Usage {
    var ru: std.os.linux.rusage = undefined;
    _ = std.os.linux.getrusage(std.os.linux.rusage.SELF, &ru);
    const ns = struct {
        fn of(t: std.os.linux.timeval) u64 {
            return @as(u64, @intCast(t.sec)) * std.time.ns_per_s + @as(u64, @intCast(t.usec)) * std.time.ns_per_us;
        }
    };
    return .{ .cpu_ns = ns.of(ru.utime) + ns.of(ru.stime), .switches = @intCast(ru.nvcsw + ru.nivcsw) };
}

fn nowNs(io: Io) u64 {
    return @intCast(Io.Clock.awake.now(io).nanoseconds);
}

fn keyOf(buf: []u8, phase: Phase, i: u64) []const u8 {
    return std.fmt.bufPrint(buf, "GET:http://{s}/{d}", .{ if (phase == .miss) "rtt-miss" else "rtt", i }) catch unreachable;
}

const Worker = struct {
    c: *cache_client.Client,
    phase: Phase,
    objects: u32,
    /// This worker's share of the times, in ns.
    times: []u64,
    first: u64,
    found: u64 = 0,
    failed: bool = false,

    fn run(w: *Worker, io: Io) void {
        var kb: [64]u8 = undefined;
        for (w.times, 0..) |*t, j| {
            const i = (w.first + j) % w.objects;
            const key = keyOf(&kb, w.phase, i);
            const t0 = nowNs(io);
            const hit = w.c.find(key) catch {
                w.failed = true;
                return;
            };
            t.* = nowNs(io) - t0;
            if (hit) |h| {
                w.found += 1;
                h.obj.release();
            }
        }
    }
};

pub fn run(gpa: std.mem.Allocator, io: Io, o: Options) !void {
    const c = try cache_client.Client.start(gpa, io, .{
        .path = o.socket,
        .connections = o.connections,
        .max_body = @max(o.size, 1 << 20),
        .skip_shared_index = !o.index,
    });
    defer c.stop();
    _ = c.awaitLabel(5000) orelse return error.NoCacheProcess;

    if (o.phase == .fill) {
        const body = try gpa.alloc(u8, o.size);
        defer gpa.free(body);
        @memset(body, 'x');
        var a: std.heap.ArenaAllocator = .init(gpa);
        defer a.deinit();
        const w0 = (try c.stats(a.allocator())).sum.written;
        var kb: [64]u8 = undefined;
        for (0..o.objects) |i| {
            const obj = try CacheObj.create(gpa, .{
                .body = body,
                .req_fields = &.{},
                .resp_fields = &.{.{ .name = "Cache-Control", .value = "max-age=86400" }},
                .code = 200,
                .origin_code = 200,
                .proxy = "",
                .request_time = 100,
                .response_time = 101,
                .storable = true,
            });
            defer obj.release();
            c.keep(keyOf(&kb, .hit, i), obj);
            // Not faster than the queue: a full queue drops keeps.
            while (c.unwritten() > 32 << 20) try io.sleep(.fromMilliseconds(1), .awake);
        }
        var written: u64 = 0;
        for (0..6000) |_| {
            _ = a.reset(.retain_capacity);
            written = (try c.stats(a.allocator())).sum.written - w0;
            if (written >= o.objects) break;
            try io.sleep(.fromMilliseconds(10), .awake);
        }
        std.debug.print("filled: {d} of {d} objects of {d} bytes written\n", .{ written, o.objects, o.size });
        return;
    }

    const inflight = @max(o.inflight, 1);
    const times = try gpa.alloc(u64, o.n);
    defer gpa.free(times);
    const workers = try gpa.alloc(Worker, inflight);
    defer gpa.free(workers);
    const per = o.n / inflight;
    for (workers, 0..) |*w, i| {
        const len = if (i == inflight - 1) o.n - per * i else per;
        w.* = .{ .c = c, .phase = o.phase, .objects = o.objects, .times = times[per * i ..][0..len], .first = per * i * 7919 };
    }
    // A warm-up: the connections up and the stores' pages in the page cache.
    {
        var kb: [64]u8 = undefined;
        for (0..@min(o.objects, 2000)) |i| if (try c.find(keyOf(&kb, o.phase, i))) |h| h.obj.release();
    }
    const reads0 = c.reads.load(.monotonic);
    const shared0 = c.shared_hits.load(.monotonic);
    const before = usage();
    const t0 = nowNs(io);
    var group: Io.Group = .init;
    for (workers) |*w| try group.concurrent(io, Worker.run, .{ w, io });
    try group.await(io);
    const elapsed = nowNs(io) - t0;
    const after = usage();
    var found: u64 = 0;
    for (workers) |w| {
        if (w.failed) return error.OutOfMemory;
        found += w.found;
    }
    std.mem.sort(u64, times, {}, std.sort.asc(u64));
    var sum: u64 = 0;
    for (times) |t| sum += t;
    const us = struct {
        fn of(ns: u64) f64 {
            return @as(f64, @floatFromInt(ns)) / 1000.0;
        }
    }.of;
    const pct = struct {
        fn of(ts: []const u64, p: usize) u64 {
            return ts[@min(ts.len - 1, ts.len * p / 100)];
        }
    }.of;
    const n: f64 = @floatFromInt(o.n);
    std.debug.print("{s} size {d} inflight {d}: p50 {d:.1} p90 {d:.1} p99 {d:.1} mean {d:.1} us; {d:.0} finds/s; found {d}, read here {d}, from the shared index {d}; client {d:.2} cpu-us/find, {d:.3} switches/find\n", .{
        @tagName(o.phase),                                             o.size,                                       inflight,
        us(pct(times, 50)),                                            us(pct(times, 90)),                           us(pct(times, 99)),
        us(sum) / n,                                                   n / (@as(f64, @floatFromInt(elapsed)) / 1e9), found,
        c.reads.load(.monotonic) - reads0,                             c.shared_hits.load(.monotonic) - shared0,     us(after.cpu_ns - before.cpu_ns) / n,
        @as(f64, @floatFromInt(after.switches - before.switches)) / n,
    });
}
