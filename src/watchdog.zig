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
    /// Retiring: the idle wait first seen, and when (the watchdog's).
    idle_seen_state: u64 = 0,
    idle_seen_ms: u64 = 0,
    node: std.DoublyLinkedList.Node = .{},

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
            _ = d.state.cmpxchgStrong(s, (@as(u64, @intCast(nowMs(d.io) + d.write_ms)) << 3) | @backingInt(Phase.write), .acq_rel, .acquire);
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
    const linux = std.os.linux;
    var info: [128]u8 align(8) = undefined;
    var len: linux.socklen_t = info.len;
    const rc = linux.getsockopt(stream.socket.handle, linux.IPPROTO.TCP, linux.TCP.INFO, &info, &len);
    if (linux.errno(rc) != .SUCCESS or len < 128) return null;
    return std.mem.readInt(u64, info[120..128], .little);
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
    /// Shutting down: connections waiting for a request (`idle`, `first`)
    /// are closed at the next tick, whatever their deadline (RFC 9112
    /// §9.5: a connection may be closed at any time; a request racing the
    /// close is the client's to retry).
    draining: std.atomic.Value(bool) = .init(false),
    /// Retiring (`retire.zig`): a connection waiting for its next request
    /// (`idle`) that has waited `retire_quiet_ms` is closed. Only its read
    /// side is shut down: HTTP/2 then sends GOAWAY (`h2.Conn.run`). The
    /// quiet spell keeps the close from racing a request the client is
    /// sending (RFC 9112 §9.3.1). A connection still waiting for its first
    /// request (`first`) is left alone: new ones are served while retiring.
    retiring: std.atomic.Value(bool) = .init(false),
    retire_quiet_ms: std.atomic.Value(u32) = .init(2000),
    /// Every close a retire makes takes one of these (`takeRetireClose`):
    /// an idle connection's here, an HTTP/1.1 response's `Connection:
    /// close`, an HTTP/2 connection's first GOAWAY. Refilled each tick, at
    /// `retire_closes_per_second`, holding at most a second's worth, so
    /// clients don't all reconnect at once. Without one, a connection
    /// stays open for now.
    retire_closes_per_second: std.atomic.Value(u32) = .init(1000),
    /// In thousandths of a close, so a rate below one a tick still adds up.
    retire_closes: std.atomic.Value(u64) = .init(0),
    /// When retiring last started: a quiet spell seen before it doesn't
    /// count.
    retire_since_ms: std.atomic.Value(u64) = .init(0),

    /// Takes one close from the retire's budget, if there is one.
    pub fn takeRetireClose(w: *Watchdog) bool {
        var n = w.retire_closes.load(.acquire);
        while (n >= 1000) n = w.retire_closes.cmpxchgWeak(n, n - 1000, .acq_rel, .acquire) orelse return true;
        return false;
    }

    /// Starts retiring: the budget a tick's worth, the quiet spells from now.
    pub fn startRetiring(w: *Watchdog, quiet_ms: u32, closes_per_second: u32) void {
        w.retire_quiet_ms.store(quiet_ms, .release);
        w.retire_closes_per_second.store(@max(1, closes_per_second), .release);
        if (w.retiring.load(.acquire)) return;
        w.retire_since_ms.store(@intCast(nowMs(w.io)), .release);
        w.retire_closes.store(w.retireRefill(), .release);
        w.retiring.store(true, .release);
    }

    pub fn stopRetiring(w: *Watchdog) void {
        w.retiring.store(false, .release);
        w.retire_closes.store(0, .release);
    }

    /// A tick's worth, in thousandths.
    fn retireRefill(w: *const Watchdog) u64 {
        return @as(u64, w.retire_closes_per_second.load(.acquire)) * w.tick_ms;
    }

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
            d.fire(w.io, .none);
        }
    }

    fn scan(w: *Watchdog) void {
        const now: u64 = @intCast(nowMs(w.io));
        const draining = w.draining.load(.acquire);
        const retiring = w.retiring.load(.acquire) and !draining;
        const quiet: u64 = w.retire_quiet_ms.load(.acquire);
        const since = w.retire_since_ms.load(.acquire);
        if (retiring) {
            const cap = @as(u64, w.retire_closes_per_second.load(.acquire)) * 1000;
            var n = w.retire_closes.load(.acquire);
            while (true) n = w.retire_closes.cmpxchgWeak(n, @min(@max(cap, 1000), n + w.retireRefill()), .acq_rel, .acquire) orelse break;
        }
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
            if (retiring and waiting == .idle and now < s >> 3) if (socket) |sock| {
                if (s != d.idle_seen_state or d.idle_seen_ms < since) {
                    d.idle_seen_state = s;
                    d.idle_seen_ms = now;
                } else if (now - d.idle_seen_ms >= quiet and w.takeRetireClose()) {
                    if (d.state.cmpxchgStrong(s, 0, .acq_rel, .acquire) != null) {
                        _ = w.retire_closes.fetchAdd(1000, .acq_rel); // not used
                    } else {
                        d.fired_phase.store(@backingInt(Phase.idle), .release);
                        sock.shutdown(w.io, .recv) catch {};
                    }
                }
                continue;
            };
            const close_idle = draining and (waiting == .idle or waiting == .first);
            if (now < s >> 3 and !close_idle) continue;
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

test "retiring closes idle connections after the quiet spell, a few a tick, never one not yet asking" {
    const io = std.testing.io;
    const addr: Io.net.IpAddress = .{ .ip4 = .loopback(0) };
    var listener = try addr.listen(io, .{});
    defer listener.deinit(io);
    var clients: [4]net.Stream = undefined;
    var conns: [4]net.Stream = undefined;
    var ds: [4]Deadline = undefined;
    // One close a scan: a tick of 1 s at one a second, a second's worth
    // held at most.
    var w: Watchdog = .{ .io = io, .tick_ms = 1000 };
    for (&clients, &conns, &ds) |*c, *k, *d| {
        c.* = try listener.socket.address.connect(io, .{ .mode = .stream });
        k.* = try listener.accept(io);
        d.* = .init(io, k.*);
        w.register(d);
    }
    defer for (&clients, &conns, &ds) |c, k, *d| {
        w.unregister(d);
        k.close(io);
        c.close(io);
    };
    // Three waiting for their next request, one for its first.
    for (ds[0..3]) |*d| d.arm(.idle, 0);
    ds[3].arm(.first, 0);
    w.startRetiring(100, 1);

    // Scanned by hand, for the count each time.
    const fired = struct {
        fn count(list: []Deadline) usize {
            var n: usize = 0;
            for (list) |*d| n += @intFromBool(d.fired() != null);
            return n;
        }
    }.count;
    w.scan(); // seen: the quiet spell starts
    try std.testing.expectEqual(0, fired(&ds));
    // Retiring cleared and started again: a spell seen before doesn't
    // count, though the wait (no idle limit) is the same.
    w.stopRetiring();
    try io.sleep(.fromMilliseconds(120), .awake);
    w.startRetiring(100, 1);
    w.scan();
    try std.testing.expectEqual(0, fired(&ds));
    try io.sleep(.fromMilliseconds(50), .awake);
    w.scan(); // not yet quiet long enough
    try std.testing.expectEqual(0, fired(&ds));
    // Activity on one: its quiet spell starts again.
    ds[2].arm(.idle, 60_000);
    try io.sleep(.fromMilliseconds(70), .awake);
    w.scan();
    try std.testing.expectEqual(1, fired(&ds));
    w.scan();
    try std.testing.expectEqual(2, fired(&ds));
    // The third's spell restarted when a scan first saw its new wait,
    // three scans ago.
    w.scan();
    try std.testing.expectEqual(2, fired(&ds));
    try io.sleep(.fromMilliseconds(110), .awake);
    w.scan();
    try std.testing.expectEqual(3, fired(&ds));
    try io.sleep(.fromMilliseconds(150), .awake);
    w.scan();
    try std.testing.expect(ds[3].fired() == null);
    for (ds[0..3]) |*d| try std.testing.expectEqual(Phase.idle, d.fired().?);

    // The read side was shut down; the write side is still open, for an
    // HTTP/2 GOAWAY.
    var buf: [64]u8 = undefined;
    var r = conns[0].reader(io, &buf);
    try std.testing.expectError(error.EndOfStream, r.interface.peek(1));
    var wbuf: [64]u8 = undefined;
    var wr = conns[0].writer(io, &wbuf);
    try wr.interface.writeAll("goaway");
    try wr.interface.flush();
    var cbuf: [64]u8 = undefined;
    var cr = clients[0].reader(io, &cbuf);
    try std.testing.expectEqualStrings("goaway", try cr.interface.peek(6));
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
        try io.sleep(.fromMilliseconds(5), .awake);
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

    // Read slowly throughout: about 0.7 s against a 100 ms limit.
    {
        var reading = try io.concurrent(testReadSlowly, .{ client, io, body.len, body.len });
        d.arm(.write, 100);
        var wr = conn.writer(io, &.{});
        try wr.interface.writeAll(body);
        d.disarm();
        try std.testing.expectEqual(body.len, try reading.await(io));
        try std.testing.expectEqual(@as(?Phase, null), d.fired());
    }
    // Stop reading partway: the write's deadline passes.
    {
        var reading = try io.concurrent(testReadSlowly, .{ client, io, body.len, 1 << 20 });
        d.arm(.write, 100);
        var wr = conn.writer(io, &.{});
        try std.testing.expectError(error.WriteFailed, wr.interface.writeAll(body));
        _ = try reading.await(io);
        try std.testing.expectEqual(Phase.write, d.fired().?);
    }
}
