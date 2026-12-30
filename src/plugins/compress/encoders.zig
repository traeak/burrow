//! Threads that compress, apart from those that serve requests: a step of
//! an encoder takes milliseconds, and an io_uring thread that ran it would
//! serve no hit meanwhile. A request hands over one step at a time and
//! waits for it, so its reads and writes stay on its own task, and
//! requests compressing at once take turns.

const std = @import("std");
const Io = std.Io;

pub const Encoders = struct {
    /// The threads' own Io: std's, which any thread may call.
    io: Io,
    /// Threads at most; started with the first step.
    limit: usize,
    gpa: std.mem.Allocator,
    threads: []std.Thread = &.{},
    started: bool = false,
    mutex: Io.Mutex = .init,
    first: ?*Job = null,
    last: ?*Job = null,
    /// Changed with each job queued, and to stop: what idle threads wait on.
    queued: std.atomic.Value(u32) = .init(0),
    stopping: bool = false,

    /// Below the threads that serve hits, where they want the same CPU.
    const niceness = 10;

    const Job = struct {
        ctx: *anyopaque,
        call: *const fn (*anyopaque) void,
        next: ?*Job = null,
        done: std.atomic.Value(u32) = .init(0),
    };

    /// Runs `f(ctx)` on one of the threads, and waits for it, on `io` (the
    /// caller's). Here, if no thread could be started. Not canceled: `ctx`
    /// is the caller's.
    pub fn run(e: *Encoders, io: Io, ctx: anytype, comptime f: fn (@TypeOf(ctx)) void) void {
        const call = struct {
            fn call(p: *anyopaque) void {
                f(@ptrCast(@alignCast(p)));
            }
        }.call;
        var job: Job = .{ .ctx = ctx, .call = call };
        e.mutex.lockUncancelable(io);
        if (!e.started) e.start();
        if (e.threads.len == 0) {
            e.mutex.unlock(io);
            return f(ctx);
        }
        if (e.last) |l| l.next = &job else e.first = &job;
        e.last = &job;
        _ = e.queued.fetchAdd(1, .release);
        e.mutex.unlock(io);
        io.futexWake(u32, &e.queued.raw, 1);
        while (job.done.load(.acquire) == 0) io.futexWaitUncancelable(u32, &job.done.raw, 0);
    }

    fn start(e: *Encoders) void {
        e.started = true;
        const all = e.gpa.alloc(std.Thread, e.limit) catch return;
        var n: usize = 0;
        for (all) |*t| {
            t.* = std.Thread.spawn(.{ .stack_size = 1 << 20 }, work, .{e}) catch break;
            n += 1;
        }
        if (n == 0) return e.gpa.free(all);
        e.threads = all[0..n];
    }

    fn work(e: *Encoders) void {
        // PRIO_PROCESS, 0: this thread alone, on Linux.
        if (@import("builtin").os.tag == .linux)
            _ = std.os.linux.syscall3(.setpriority, 0, 0, niceness);
        while (true) {
            e.mutex.lockUncancelable(e.io);
            const seen = e.queued.load(.acquire);
            const job = e.first orelse {
                const stopping = e.stopping;
                e.mutex.unlock(e.io);
                if (stopping) return;
                e.io.futexWaitUncancelable(u32, &e.queued.raw, seen);
                continue;
            };
            e.first = job.next;
            if (e.first == null) e.last = null;
            e.mutex.unlock(e.io);
            job.call(job.ctx);
            // Once done, the job is the caller's again, and may be gone:
            // only its address is used.
            const done = &job.done.raw;
            job.done.store(1, .release);
            e.io.futexWake(u32, done, 1);
        }
    }

    /// Ends the threads, once no request can hand over a step.
    pub fn deinit(e: *Encoders) void {
        e.mutex.lockUncancelable(e.io);
        e.stopping = true;
        _ = e.queued.fetchAdd(1, .release);
        e.mutex.unlock(e.io);
        e.io.futexWake(u32, &e.queued.raw, std.math.maxInt(u32));
        for (e.threads) |t| t.join();
        // As many as were asked for were allocated.
        if (e.threads.len != 0) e.gpa.free(e.threads.ptr[0..e.limit]);
        e.* = undefined;
    }
};

const testing = std.testing;

const Probe = struct {
    e: *Encoders,
    io: Io,
    sum: u64 = 0,
    /// Steps that ran on the thread that asked for them.
    own: u32 = 0,
    asker: std.Thread.Id = 0,

    fn step(p: *Probe) void {
        if (std.Thread.getCurrentId() == p.asker) p.own += 1;
        p.sum += 1;
    }

    fn ask(p: *Probe) void {
        for (0..200) |_| {
            p.asker = std.Thread.getCurrentId();
            p.e.run(p.io, p, step);
        }
    }
};

fn testMany(io: Io) !void {
    var e: Encoders = .{ .io = testing.io, .gpa = testing.allocator, .limit = 3 };
    defer e.deinit();
    var probes: [16]Probe = @splat(.{ .e = &e, .io = io });
    var futures: [16]Io.Future(void) = undefined;
    for (&futures, &probes) |*f, *p| f.* = try io.concurrent(Probe.ask, .{p});
    for (&futures) |*f| f.await(io);
    for (probes) |p| {
        try testing.expectEqual(200, p.sum);
        try testing.expectEqual(0, p.own);
    }
}

test "encoders: every step runs once, on another thread" {
    try testMany(testing.io);
}

test "encoders: asked from io_uring fibers" {
    const Evented = @import("../../io_backend.zig").Uring;
    var ev: Evented = undefined;
    ev.init(testing.allocator, .{ .log2_ring_entries = 8, .thread_limit = 3 }) catch return error.SkipZigTest;
    defer ev.deinit();
    Evented.placeChildrenInTurn();
    try testMany(ev.io());
}

test "encoders: with no thread, a step runs where it is asked" {
    var e: Encoders = .{ .io = testing.io, .gpa = testing.allocator, .limit = 0 };
    defer e.deinit();
    var p: Probe = .{ .e = &e, .io = testing.io };
    p.ask();
    try testing.expectEqual(200, p.sum);
    try testing.expectEqual(200, p.own);
}
