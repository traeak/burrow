//! Client-side timeouts. Each connection posts a deadline for what it is
//! waiting on; one watchdog task checks them all, and when one passes it
//! shuts the socket down, which wakes the connection's blocked read or
//! write (`Io.Threaded` syscalls block; shutdown makes a read see the end
//! of the stream and a write fail). The connection then finds out which
//! deadline fired and ends the connection as RFC 9112 §9.5 asks.
//!
//! A socket-level timeout (SO_RCVTIMEO) is not usable: `Io.Threaded`
//! treats the EAGAIN it produces as a bug.
//!
//! A write's deadline is for progress, not the whole write: when it
//! passes, the watchdog asks the kernel how much the client has
//! acknowledged (TCP_INFO), and if that grew since the deadline was set,
//! sets it again. So a response can be sent in one write, however long,
//! and a slow client that keeps reading is not cut off.
//!
//! Nor by the idle timeout. A response is often in the kernel whole long
//! before its client has it, so idle time counts from when the client has
//! acknowledged all that was sent before the wait (Linux). Until then the
//! write's limit for no progress holds. Closed sooner, the socket would be
//! the kernel's alone (an orphan), and what is still to be sent is dropped
//! when TCP is short of memory (tcp_mem).

const std = @import("std");
const storm = @import("storm.zig");
const cast = @import("cast").cast;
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
            // The connection's end then says close_notify, over TLS.
            .linger => .recv,
            else => .both,
        };
    }
};

/// One connection's deadline.
pub const Deadline = struct {
    io: Io,
    /// What a passed deadline does: shut a socket down (a connection's), or
    /// call `wake` (an HTTP/2 stream's, which must not end its
    /// connection's other streams).
    target: Target,
    /// `(deadline_ms << 3) | phase` on the awake clock; 0 when disarmed.
    /// One word, so the watchdog never pairs a deadline with another
    /// phase.
    state: std.atomic.Value(u64) = .init(0),
    /// The phase whose deadline passed, once one has.
    fired_phase: std.atomic.Value(u8) = .init(0),
    /// A write's limit, for the watchdog to set it again on progress.
    /// Written before `state`.
    write_ms: u32 = 0,
    /// The watchdog's own: the write deadline it last saw, and the bytes
    /// the client had acknowledged then.
    seen_state: u64 = 0,
    acked: u64 = 0,
    /// The watchdog's own: the idle wait it last saw.
    idle: Idle = .{},
    node: std.DoublyLinkedList.Node = .{},
    /// Asked before an `idle` wait ends the connection. Set and cleared
    /// under the watchdog's lock (`setIdleOver`).
    idle_over: ?IdleOver = null,

    /// As `Wake`, called at each tick while the `idle` wait is over: true
    /// if the connection ends by itself (HTTP/2's says GOAWAY first), false
    /// to shut its socket down.
    pub const IdleOver = struct {
        context: *anyopaque,
        call: *const fn (context: *anyopaque) bool,
    };

    /// An idle wait, by its `state`, which HTTP/2 sets again unchanged
    /// after each write (a PING's answer): that is the same wait.
    const Idle = struct {
        state: u64 = 0,
        /// When it is over; null while the client lacks some of what was
        /// sent before it.
        until: ?u64 = 0,
        /// How long the wait is.
        span: u64 = 0,
        /// What `bytesAcked` will be when the client has it all. What is
        /// sent during the wait does not count.
        owed: u64 = 0,
        acked: u64 = 0,
        /// When `acked` last grew, and when to look again.
        progress: u64 = 0,
        look: u64 = 0,
    };

    pub const Target = union(enum) {
        socket: net.Stream,
        wake: Wake,
    };

    /// Called by the watchdog, under its lock, when `phase` passed (or,
    /// `phase` none, at the end of a shutdown that took too long): must
    /// not block, nor touch the watchdog. Writes in the `write` phase are
    /// not given more time for progress, as a socket's are: the waiter
    /// arms the deadline again when it makes some.
    pub const Wake = struct {
        context: *anyopaque,
        call: *const fn (context: *anyopaque, phase: Phase) void,
    };

    pub fn init(io: Io, stream: net.Stream) Deadline {
        return .{ .io = io, .target = .{ .socket = stream } };
    }

    pub fn initWake(io: Io, wake: Wake) Deadline {
        return .{ .io = io, .target = .{ .wake = wake } };
    }

    fn fire(d: *Deadline, io: Io, phase: Phase) void {
        switch (d.target) {
            .socket => |s| s.shutdown(io, if (phase == .none) .both else phase.shutdownHow()) catch {},
            .wake => |w| w.call(w.context, phase),
        }
    }

    /// Waits on `phase` for at most `ms` from now (0: no limit, though a
    /// shutdown still ends an idle wait).
    pub fn arm(d: *Deadline, phase: Phase, ms: u32) void {
        if (phase == .write) d.write_ms = ms;
        d.armAt(phase, if (ms == 0) never else nowMs(d.io) + ms);
    }

    /// Waits on `phase` until `at_ms` on the awake clock (`nowMs`).
    pub fn armAt(d: *Deadline, phase: Phase, at_ms: i64) void {
        const at: u64 = @intCast(@max(at_ms, 1));
        d.state.store((at << 3) | @backingInt(phase), .release);
    }

    /// A write made progress: if waiting on one, its time starts again
    /// (what the watchdog does for a socket's, from TCP's acknowledgments).
    pub fn renew(d: *Deadline) void {
        const s = d.state.load(.acquire);
        if (s != 0 and @as(u3, @truncate(s)) == @backingInt(Phase.write) and d.write_ms != 0)
            _ = d.state.cmpxchgStrong(s, (cast(u64, nowMs(d.io) + d.write_ms) << 3) | @backingInt(Phase.write), .acq_rel, .acquire);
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

/// The bytes the peer has acknowledged (TCP_INFO's tcpi_bytes_acked,
/// Linux 4.1 on); null if the kernel won't say.
fn bytesAcked(stream: net.Stream) ?u64 {
    switch (@import("builtin").os.tag) {
        .linux => {},
        .macos => return bytesSentDarwin(stream),
        else => return null,
    }
    const linux = std.os.linux;
    var info: [128]u8 align(8) = undefined;
    var len: linux.socklen_t = info.len;
    const rc = linux.getsockopt(stream.socket.handle, linux.IPPROTO.TCP, linux.TCP.INFO, &info, &len);
    if (linux.errno(rc) != .SUCCESS or len < 128) return null;
    return std.mem.readInt(u64, info[120..128], .little);
}

/// The bytes written and not acknowledged yet, sent or not (tcp(7)'s
/// SIOCOUTQ). Elsewhere than on Linux, 0: idle time counts from the last
/// write there.
fn bytesUnacked(stream: net.Stream) u64 {
    if (@import("builtin").os.tag != .linux) return 0;
    const linux = std.os.linux;
    var n: c_int = 0;
    if (linux.errno(linux.ioctl(stream.socket.handle, linux.SIOCOUTQ, @intFromPtr(&n))) != .SUCCESS) return 0;
    return cast(u64, @max(n, 0));
}

/// Tests: idle time counts from the last write, delivered or not.
pub var test_idle_from_write = false;

/// Darwin has no tcpi_bytes_acked. TCP_CONNECTION_INFO's new bytes sent
/// (tcpi_txbytes less tcpi_txretransmitbytes, <netinet/tcp.h>) grow only
/// as the peer's window opens, so as it acknowledges and reads: the same
/// sign of progress.
fn bytesSentDarwin(stream: net.Stream) ?u64 {
    const TCP_CONNECTION_INFO = 0x106;
    var info: [120]u8 align(8) = undefined;
    var len: std.c.socklen_t = info.len;
    if (std.c.getsockopt(stream.socket.handle, std.c.IPPROTO.TCP, TCP_CONNECTION_INFO, &info, &len) != 0 or len < 80) return null;
    // tcpi_txpackets at 56, tcpi_txbytes at 64, tcpi_txretransmitbytes at 72.
    const sent = std.mem.readInt(u64, info[64..72], .native);
    const resent = std.mem.readInt(u64, info[72..80], .native);
    return sent -| resent;
}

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
    /// Shutting down: connections waiting between requests (`idle`) are
    /// closed at the next tick, whatever their deadline (RFC 9112 §9.5: a
    /// connection may be closed at any time; a request racing the close is
    /// the client's to retry). One waiting for its first request
    /// (`first`, a TLS handshake included) keeps its deadline: its client
    /// connected to this burrow, and with a passed socket or a hand-over
    /// another burrow serves the port meanwhile, so it is served here.
    draining: std.atomic.Value(bool) = .init(false),
    /// When the drain gives up (`nowMs`), 0 for never: what lingers ends a
    /// little before, not to make it late.
    drain_by: std.atomic.Value(i64) = .init(0),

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

    /// Sets `d.idle_over`. After it returns, the one before is not called.
    pub fn setIdleOver(w: *Watchdog, d: *Deadline, over: ?Deadline.IdleOver) void {
        w.mutex.lockUncancelable(w.io);
        defer w.mutex.unlock(w.io);
        d.idle_over = over;
    }

    /// Runs until canceled.
    pub fn run(w: *Watchdog) void {
        while (true) {
            w.io.sleep(.fromMilliseconds(w.tick_ms), .awake) catch return;
            w.scan();
            storm.flush(false);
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
            d.fire(w.io, .none);
        }
    }

    /// When the idle wait `s` is over: null, not before the client has what
    /// it was sent.
    fn idleUntil(d: *Deadline, socket: ?net.Stream, s: u64, now: u64) ?u64 {
        const at = s >> 3;
        const sock = socket orelse return at;
        if (at == never or test_idle_from_write) return at;
        const i = &d.idle;
        if (i.state != s) {
            i.* = .{ .state = s, .until = at, .span = at -| now };
            // In this order: an acknowledgment in between makes it less.
            const acked = bytesAcked(sock) orelse return at;
            const unacked = bytesUnacked(sock);
            if (unacked == 0) return at;
            i.until = null;
            i.acked = acked;
            i.owed = acked + unacked;
            i.progress = now;
        } else {
            if (i.until) |u| return u;
            if (now < i.look) return null;
            const acked = bytesAcked(sock) orelse i.owed;
            if (i.owed <= acked) {
                i.until = @max(at, now + i.span);
                return i.until;
            }
            if (i.acked < acked) {
                i.acked = acked;
                i.progress = now;
            } else if (d.write_ms != 0 and i.progress + d.write_ms <= now) {
                i.until = now;
                return now;
            }
        }
        i.look = now + @min(i.span / 10, 1000);
        return null;
    }

    fn scan(w: *Watchdog) void {
        const now: u64 = @intCast(nowMs(w.io));
        const draining = w.draining.load(.acquire);
        const drain_by = w.drain_by.load(.acquire);
        const ending = draining and drain_by != 0 and drain_by <= nowMs(w.io) + 2 * w.tick_ms;
        w.mutex.lockUncancelable(w.io);
        defer w.mutex.unlock(w.io);
        var it = w.list.first;
        while (it) |node| : (it = node.next) {
            const d: *Deadline = @fieldParentPtr("node", node);
            const s = d.state.load(.acquire);
            if (s == 0) continue;
            const waiting: Phase = @fromBackingInt(@intCast(@as(u3, @truncate(s))));
            const socket: ?net.Stream = switch (d.target) {
                .socket => |x| x,
                .wake => null,
            };
            if (waiting == .write and s != d.seen_state) if (socket) |sock| {
                // A write deadline not seen before: what is acknowledged
                // now is the mark progress is measured from.
                d.seen_state = s;
                d.acked = bytesAcked(sock) orelse 0;
            };
            const close_idle = (draining and waiting == .idle) or (ending and waiting == .linger);
            const until = if (waiting == .idle and !close_idle) idleUntil(d, socket, s, now) orelse continue else s >> 3;
            if (now < until and !close_idle) continue;
            if (waiting == .idle) if (d.idle_over) |o| if (o.call(o.context)) continue;
            if (waiting == .write and d.write_ms != 0) if (socket) |sock| {
                if (bytesAcked(sock)) |acked| if (acked > d.acked) {
                    const again: u64 = ((now + d.write_ms) << 3) | @backingInt(Phase.write);
                    if (d.state.cmpxchgStrong(s, again, .acq_rel, .acquire) == null) {
                        d.seen_state = again;
                        d.acked = acked;
                    }
                    continue;
                };
            };
            // Only if the connection has not moved on meanwhile.
            if (d.state.cmpxchgStrong(s, 0, .acq_rel, .acquire) != null) continue;
            const phase: Phase = @fromBackingInt(@intCast(@as(u3, @truncate(s))));
            d.fired_phase.store(@backingInt(phase), .release);
            d.fire(w.io, phase);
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

test "draining leaves a connection waiting for its first request to its deadline" {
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

    const t0 = nowMs(io);
    d.arm(.first, 200);
    w.draining.store(true, .release);
    var buf: [64]u8 = undefined;
    var r = conn.reader(io, &buf);
    try std.testing.expectError(error.EndOfStream, r.interface.peek(1));
    // Not at the drain's first tick: at the deadline.
    try std.testing.expect(150 <= nowMs(io) - t0);
    try std.testing.expectEqual(Phase.first, d.fired().?);
}

test "a deadline with a wake calls it, not a shutdown; a write's is not extended" {
    const io = std.testing.io;
    var w: Watchdog = .{ .io = io, .tick_ms = 10 };
    var future = try io.concurrent(Watchdog.run, .{&w});
    defer future.cancel(io);
    const Woken = struct {
        phase: std.atomic.Value(u8) = .init(0xff),
        fn call(ctx: *anyopaque, phase: Phase) void {
            const self: *@This() = @ptrCast(@alignCast(ctx));
            self.phase.store(@backingInt(phase), .release);
        }
        fn wait(self: *@This()) !Phase {
            for (0..200) |_| {
                const p = self.phase.load(.acquire);
                if (p != 0xff) return @fromBackingInt(@intCast(p));
                try io.sleep(.fromMilliseconds(5), .awake);
            }
            return error.Timeout;
        }
    };
    var woken: Woken = .{};
    var d: Deadline = .initWake(io, .{ .context = &woken, .call = Woken.call });
    w.register(&d);
    defer w.unregister(&d);
    d.arm(.write, 30);
    try std.testing.expectEqual(Phase.write, try woken.wait());
    try std.testing.expectEqual(Phase.write, d.fired().?);
    // A shutdown that took too long wakes it too, with no phase.
    woken.phase.store(0xff, .release);
    w.shutdownAll();
    try std.testing.expectEqual(Phase.none, try woken.wait());
}

fn testReadSlowly(conn: net.Stream, io: Io, total: usize, stop_after: usize) !usize {
    var rbuf: [64 * 1024]u8 = undefined;
    var r = conn.reader(io, &rbuf);
    var got: usize = 0;
    while (got < total) {
        if (got >= stop_after) return got;
        // What is there, at least a byte.
        const there = r.interface.peekGreedy(1) catch return got;
        r.interface.toss(there.len);
        got += there.len;
        try io.sleep(.fromMilliseconds(15), .awake);
    }
    return got;
}

test "a write that keeps progressing outlives its deadline; a stalled one does not" {
    const io = std.testing.io;
    const addr: Io.net.IpAddress = .{ .ip4 = .loopback(0) };
    var listener = try addr.listen(io, .{});
    defer listener.deinit(io);
    const client = try listener.socket.address.connect(io, .{ .mode = .stream });
    defer client.close(io);
    const conn = try listener.accept(io);
    defer conn.close(io);
    // A small send buffer, so the write waits on the reader.
    const small: u32 = 64 * 1024;
    try std.posix.setsockopt(conn.socket.handle, std.posix.SOL.SOCKET, std.posix.SO.SNDBUF, std.mem.asBytes(&small));

    var w: Watchdog = .{ .io = io, .tick_ms = 10 };
    var future = try io.concurrent(Watchdog.run, .{&w});
    defer future.cancel(io);
    var d: Deadline = .init(io, conn);
    w.register(&d);
    defer w.unregister(&d);

    const body = try std.testing.allocator.alloc(u8, 8 << 20);
    defer std.testing.allocator.free(body);
    @memset(body, 'x');

    // Read slowly throughout: about 2 s against a limit of 1 s, which is
    // several times what passes between two steps of progress (0.1 s is
    // common on macOS, where the peer's window opens a batch at a time).
    {
        var reading = try io.concurrent(testReadSlowly, .{ client, io, body.len, body.len });
        defer _ = reading.cancel(io) catch 0;
        const t0 = nowMs(io);
        d.arm(.write, 1000);
        var wr = conn.writer(io, &.{});
        try wr.interface.writeAll(body);
        try std.testing.expect(1000 < nowMs(io) - t0);
        d.disarm();
        try std.testing.expectEqual(body.len, try reading.await(io));
        try std.testing.expectEqual(@as(?Phase, null), d.fired());
    }
    // Stop reading partway: the write's deadline passes.
    {
        var reading = try io.concurrent(testReadSlowly, .{ client, io, body.len, 1 << 20 });
        defer _ = reading.cancel(io) catch 0;
        d.arm(.write, 1000);
        var wr = conn.writer(io, &.{});
        try std.testing.expectError(error.WriteFailed, wr.interface.writeAll(body));
        _ = try reading.await(io);
        try std.testing.expectEqual(Phase.write, d.fired().?);
    }
}

test "idle time counts from when the client has the response; one that stops reading is cut off" {
    if (@import("builtin").os.tag != .linux) return error.SkipZigTest;
    const io = std.testing.io;
    const body = try std.testing.allocator.alloc(u8, 1 << 20);
    defer std.testing.allocator.free(body);
    @memset(body, 'x');
    defer test_idle_from_write = false;
    const Case = enum { reads, stops, control };
    for ([_]Case{ .reads, .stops, .control }) |case| {
        errdefer std.debug.print("case: {s}\n", .{@tagName(case)});
        test_idle_from_write = case == .control;
        const addr: Io.net.IpAddress = .{ .ip4 = .loopback(0) };
        var listener = try addr.listen(io, .{});
        defer listener.deinit(io);
        const client = try listener.socket.address.connect(io, .{ .mode = .stream });
        defer client.close(io);
        const conn = try listener.accept(io);
        defer conn.close(io);
        // The client takes little at a time: most waits in the kernel here.
        const small: u32 = 32 * 1024;
        try std.posix.setsockopt(client.socket.handle, std.posix.SOL.SOCKET, std.posix.SO.RCVBUF, std.mem.asBytes(&small));

        var w: Watchdog = .{ .io = io, .tick_ms = 10 };
        var future = try io.concurrent(Watchdog.run, .{&w});
        defer future.cancel(io);
        var d: Deadline = .init(io, conn);
        w.register(&d);
        defer w.unregister(&d);

        d.arm(.write, 600);
        var wr = conn.writer(io, &.{});
        try wr.interface.writeAll(body);
        // Written, and not delivered.
        try std.testing.expect(body.len / 4 < bytesUnacked(conn));
        const t0 = nowMs(io);
        d.arm(.idle, 200);
        var reading = try io.concurrent(testReadSlowly, .{ client, io, body.len, if (case == .stops) body.len / 4 else body.len });
        defer _ = reading.cancel(io) catch 0;
        var buf: [64]u8 = undefined;
        var r = conn.reader(io, &buf);
        try std.testing.expectError(error.EndOfStream, r.interface.peek(1));
        const took = nowMs(io) - t0;
        const left = bytesUnacked(conn);
        try std.testing.expectEqual(Phase.idle, d.fired().?);
        switch (case) {
            // All delivered, and idle for its time after that.
            .reads => {
                try std.testing.expectEqual(body.len, try reading.await(io));
                try std.testing.expect(400 <= took);
                // No more than the end of the stream is on its way.
                try std.testing.expect(left <= 1);
            },
            .stops => {
                try std.testing.expect(600 <= took);
                try std.testing.expect(1 < left);
            },
            .control => {
                try std.testing.expect(200 <= took);
                try std.testing.expect(1 < left);
            },
        }
    }
}
