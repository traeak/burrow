//! Client-side timeouts. Each connection posts a deadline for what it is
//! waiting on; one watchdog task checks them all, and when one passes it
//! shuts the socket down, which wakes the connection's blocked read or
//! write (`Io.Threaded` syscalls block; shutdown makes a read see the end
//! of the stream and a write fail). The connection then finds out which
//! deadline fired and ends the connection as RFC 9112 §9.5 asks.
//!
//! A socket-level timeout (SO_RCVTIMEO) is not usable: `Io.Threaded`
//! treats the EAGAIN it produces as a bug.

const std = @import("std");
const Io = std.Io;
const net = Io.net;

/// The client timeouts, in milliseconds; 0 for none.
pub const Timeouts = struct {
    /// Waiting for the next request on a kept-alive connection.
    idle_ms: u32 = 60_000,
    /// Receiving a request head, from its first byte (or, for a
    /// connection's first request, from the accept). An absolute limit, so
    /// a head trickled a byte at a time still ends.
    header_ms: u32 = 30_000,
    /// Receiving a request body: the longest time with no progress.
    body_ms: u32 = 60_000,
    /// Sending a response: the longest time with no progress.
    write_ms: u32 = 60_000,
    /// Draining a closed connection before closing it for good (RFC 9112
    /// §9.6).
    linger_ms: u32 = 2_000,
};

/// What a connection is waiting on.
pub const Phase = enum(u3) {
    none = 0,
    idle,
    /// Waiting for a connection's first byte. Like `header` (it counts
    /// toward the first request's head timeout), but nothing has been
    /// asked yet, so a shutdown may close it like an idle connection.
    first,
    header,
    body,
    write,
    linger,
    /// Reading a response body from a parent (not a client connection).
    parent,

    /// What to shut down when the phase's deadline passes. A late request
    /// keeps the send side, for the 408.
    fn shutdownHow(p: Phase) net.ShutdownHow {
        return switch (p) {
            .header, .body => .recv,
            else => .both,
        };
    }
};

/// One connection's deadline.
pub const Deadline = struct {
    io: Io,
    stream: net.Stream,
    /// `(deadline_ms << 3) | phase` on the awake clock; 0 when disarmed.
    /// One word, so the watchdog never pairs a deadline with another
    /// phase.
    state: std.atomic.Value(u64) = .init(0),
    /// The phase whose deadline passed, once one has.
    fired_phase: std.atomic.Value(u8) = .init(0),
    node: std.DoublyLinkedList.Node = .{},

    pub fn init(io: Io, stream: net.Stream) Deadline {
        return .{ .io = io, .stream = stream };
    }

    /// Waits on `phase` for at most `ms` from now (0: no limit, though a
    /// shutdown still ends an idle wait).
    pub fn arm(d: *Deadline, phase: Phase, ms: u32) void {
        d.armAt(phase, if (ms == 0) never else nowMs(d.io) + ms);
    }

    /// Waits on `phase` until `at_ms` on the awake clock (`nowMs`).
    pub fn armAt(d: *Deadline, phase: Phase, at_ms: i64) void {
        const at: u64 = @intCast(@max(at_ms, 1));
        d.state.store((at << 3) | @backingInt(phase), .release);
    }

    /// Waits without a limit: while the request waits on a parent, which
    /// has timeouts of its own.
    pub fn disarm(d: *Deadline) void {
        d.state.store(0, .release);
    }

    /// The phase whose deadline passed, if one did.
    pub fn fired(d: *const Deadline) ?Phase {
        const p = d.fired_phase.load(.acquire);
        return if (p == 0) null else @fromBackingInt(@intCast(p));
    }
};

/// A deadline that never passes.
const never: i64 = (1 << 60) - 1;

pub fn nowMs(io: Io) i64 {
    return Io.Clock.awake.now(io).toMilliseconds();
}

pub const Watchdog = struct {
    io: Io,
    mutex: Io.Mutex = .init,
    list: std.DoublyLinkedList = .{},
    tick_ms: u32 = 100,
    /// Shutting down: connections waiting for a request (`idle`, `first`)
    /// are closed at the next tick, whatever their deadline (RFC 9112
    /// §9.5: a connection may be closed at any time; a request racing the
    /// close is the client's to retry).
    draining: std.atomic.Value(bool) = .init(false),

    pub fn register(w: *Watchdog, d: *Deadline) void {
        w.mutex.lockUncancelable(w.io);
        defer w.mutex.unlock(w.io);
        w.list.append(&d.node);
    }

    /// After this returns the watchdog will not touch `d`, or its socket:
    /// it scans and shuts down under the same mutex. Call it before
    /// closing the stream, so a reused descriptor is never shut down.
    pub fn unregister(w: *Watchdog, d: *Deadline) void {
        w.mutex.lockUncancelable(w.io);
        defer w.mutex.unlock(w.io);
        w.list.remove(&d.node);
    }

    /// Runs until canceled.
    pub fn run(w: *Watchdog) void {
        while (true) {
            w.io.sleep(.fromMilliseconds(w.tick_ms), .awake) catch return;
            w.scan();
        }
    }

    /// Shuts down every connection's socket, both ways, whatever it is
    /// doing: the end of a shutdown that took too long.
    pub fn shutdownAll(w: *Watchdog) void {
        w.mutex.lockUncancelable(w.io);
        defer w.mutex.unlock(w.io);
        var it = w.list.first;
        while (it) |node| : (it = node.next) {
            const d: *Deadline = @fieldParentPtr("node", node);
            d.stream.shutdown(w.io, .both) catch {};
        }
    }

    fn scan(w: *Watchdog) void {
        const now: u64 = @intCast(nowMs(w.io));
        const draining = w.draining.load(.acquire);
        w.mutex.lockUncancelable(w.io);
        defer w.mutex.unlock(w.io);
        var it = w.list.first;
        while (it) |node| : (it = node.next) {
            const d: *Deadline = @fieldParentPtr("node", node);
            const s = d.state.load(.acquire);
            if (s == 0) continue;
            const waiting: Phase = @fromBackingInt(@intCast(@as(u3, @truncate(s))));
            const close_idle = draining and (waiting == .idle or waiting == .first);
            if (now < s >> 3 and !close_idle) continue;
            // Only if the connection has not moved on meanwhile.
            if (d.state.cmpxchgStrong(s, 0, .acq_rel, .acquire) != null) continue;
            const phase: Phase = @fromBackingInt(@intCast(@as(u3, @truncate(s))));
            d.fired_phase.store(@backingInt(phase), .release);
            d.stream.shutdown(w.io, phase.shutdownHow()) catch {};
        }
    }
};

test "a passed deadline wakes a blocked read, and says which" {
    const io = std.testing.io;
    const addr: Io.net.IpAddress = .{ .ip4 = .loopback(0) };
    var listener = try addr.listen(io, .{});
    defer listener.deinit(io);
    const client = try listener.socket.address.connect(io, .{ .mode = .stream });
    defer client.close(io);
    const conn = try listener.accept(io);
    defer conn.close(io);

    var w: Watchdog = .{ .io = io, .tick_ms = 10 };
    var future = try io.concurrent(Watchdog.run, .{&w});
    defer future.cancel(io);
    var d: Deadline = .init(io, conn);
    w.register(&d);
    defer w.unregister(&d);

    // Re-arming moves the deadline: the first never fires.
    d.arm(.idle, 50);
    d.arm(.header, 150);
    const t0 = nowMs(io);
    var buf: [64]u8 = undefined;
    var r = conn.reader(io, &buf);
    try std.testing.expectError(error.EndOfStream, r.interface.peek(1));
    try std.testing.expect(nowMs(io) - t0 >= 150);
    try std.testing.expectEqual(Phase.header, d.fired().?);

    // The send side is still open after a header timeout, for the 408.
    var wbuf: [64]u8 = undefined;
    var wr = conn.writer(io, &wbuf);
    try wr.interface.writeAll("HTTP/1.1 408 Request Timeout\r\n\r\n");
    try wr.interface.flush();
}

test "draining closes a connection waiting for a request, even with no idle limit" {
    const io = std.testing.io;
    const addr: Io.net.IpAddress = .{ .ip4 = .loopback(0) };
    var listener = try addr.listen(io, .{});
    defer listener.deinit(io);
    const client = try listener.socket.address.connect(io, .{ .mode = .stream });
    defer client.close(io);
    const conn = try listener.accept(io);
    defer conn.close(io);

    var w: Watchdog = .{ .io = io, .tick_ms = 10 };
    var future = try io.concurrent(Watchdog.run, .{&w});
    defer future.cancel(io);
    var d: Deadline = .init(io, conn);
    w.register(&d);
    defer w.unregister(&d);

    d.arm(.idle, 0);
    w.draining.store(true, .release);
    var buf: [64]u8 = undefined;
    var r = conn.reader(io, &buf);
    try std.testing.expectError(error.EndOfStream, r.interface.peek(1));
    try std.testing.expectEqual(Phase.idle, d.fired().?);
}
