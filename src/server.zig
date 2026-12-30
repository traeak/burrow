//! The listeners, plain and TLS: one task per connection (on
//! `Io.Threaded`, an OS thread), keep-alive, and a limit on connections
//! served at once (both listeners together). Connections are HTTP/1.1,
//! or HTTP/2 where enabled (src/h2/conn.zig): chosen by ALPN over TLS, or
//! by the client's preface over plain HTTP. Modelled on cyclone-d's.

const std = @import("std");
const Io = std.Io;
const net = Io.net;
const Handler = @import("handler.zig").Handler;
const Live = @import("live.zig").Live;
const Exchange = @import("exchange.zig").Exchange;
const Counted = @import("counted.zig").Counted;
const dscp = @import("dscp.zig");
const remap = @import("remap.zig");
const watchdog = @import("watchdog.zig");
const Deadline = watchdog.Deadline;
const tls = @import("tls.zig");
const io_uring = @import("io_backend.zig").Uring;
const h2 = @import("h2/conn.zig");
const Successor = @import("handover.zig").Successor;
const signals = @import("signals.zig");
const Outage = @import("outage.zig").Outage;

const read_buffer_len = 16 * 1024;
const write_buffer_len = 64 * 1024;
const body_buffer_len = 64 * 1024;
/// For TLS's ciphertext: what is read, a record and its header; what is
/// sent, several records for one send.
const tls_buffer_len = 17 * 1024 + 512;
const tls_out_len = tls.batch_len;

/// The connections accepted between two drains: a burrow that takes over
/// again from a dead successor accepts new ones, and those it was draining
/// still close after their request.
pub const Generation = struct {
    draining: std.atomic.Value(bool) = .init(false),
    active: std.atomic.Value(u32) = .init(0),
};

pub const Server = struct {
    handler: *Handler,
    listener: net.Server,
    /// HTTPS, if served: certificates from the current `Live`.
    tls_listener: ?net.Server = null,
    max_connections: u32,
    /// Connections open, of every generation.
    active: std.atomic.Value(u32) = .init(0),
    /// What connections accepted now belong to (changed only while
    /// nothing accepts), and those before it.
    gen: ?*Generation = null,
    prior: ?*Generation = null,
    first_gen: Generation = .{},
    /// The listeners are open.
    listening: bool = true,
    watchdog: watchdog.Watchdog,
    conns: Io.Group = .init,
    wd_future: ?Io.Future(void) = null,
    accept_future: ?Io.Future(void) = null,
    tls_accept_future: ?Io.Future(void) = null,
    stopping: std.atomic.Value(bool) = .init(false),

    /// Starts `n` of the Io's worker threads now, so that new connections
    /// find them waiting: each task holds its thread until all have one,
    /// so none is reused, then ends, leaving its thread idle in the pool
    /// (std's threads never exit). Each also allocates once, which binds
    /// its thread to a malloc arena. Gives up after a second, keeping the
    /// threads started by then.
    pub fn startThreads(io: Io, gpa: std.mem.Allocator, n: u32) void {
        if (n == 0) return;
        const futures = gpa.alloc(Io.Future(void), n) catch return;
        defer gpa.free(futures);
        var hold: Hold = .{ .gpa = gpa, .until_ms = watchdog.nowMs(io) + 1000 };
        var made: usize = 0;
        for (futures) |*f| {
            f.* = io.concurrent(Hold.run, .{ &hold, io }) catch break;
            made += 1;
        }
        hold.want.store(@intCast(made), .release);
        for (futures[0..made]) |*f| f.await(io);
    }

    const Hold = struct {
        gpa: std.mem.Allocator,
        until_ms: i64,
        started: std.atomic.Value(u32) = .init(0),
        want: std.atomic.Value(u32) = .init(std.math.maxInt(u32)),

        fn run(h: *Hold, io: Io) void {
            if (h.gpa.alloc(u8, 64)) |b| h.gpa.free(b) else |_| {}
            _ = h.started.fetchAdd(1, .acq_rel);
            while (h.started.load(.acquire) < h.want.load(.acquire) and watchdog.nowMs(io) < h.until_ms)
                io.sleep(.fromMilliseconds(1), .awake) catch return;
        }
    };

    /// Starts the watchdog and the accept loop, and returns. Fails only if
    /// the watchdog cannot start: serving without client timeouts would
    /// let stalled clients hold every connection.
    pub fn start(s: *Server, io: Io) !void {
        s.wd_future = try io.concurrent(watchdog.Watchdog.run, .{&s.watchdog});
        errdefer {
            s.wd_future.?.cancel(io);
            s.wd_future = null;
        }
        if (s.gen == null) s.gen = &s.first_gen;
        try s.startAccepting(io);
    }

    fn startAccepting(s: *Server, io: Io) !void {
        s.accept_future = try io.concurrent(acceptLoop, .{ s, io, false });
        if (s.tls_listener != null) s.tls_accept_future = try io.concurrent(acceptLoop, .{ s, io, true });
    }

    /// How a shutdown ended.
    pub const Drained = enum {
        /// Every request in progress finished.
        clean,
        /// The time ran out, or `abort` said to stop: connections are
        /// still open.
        timed_out,
        aborted,
        /// The successor died: this burrow is to take over again
        /// (`acceptAgain`). Connections may be open.
        successor_died,
    };

    /// Stops accepting, closes connections waiting for a request, and
    /// waits for requests in progress to finish (each response closing
    /// its connection), for at most `timeout_ms` (0: no limit) or until
    /// `abort()` returns true. Returns once every connection is closed, or
    /// at the limit; past it, connections are shut down, and those still
    /// open (waiting on a parent) are left to the caller, which should
    /// exit. With `successor`, which accepts now, the listeners are left
    /// open, and its death ends the drain early (not if this burrow was
    /// told to stop).
    pub fn drain(s: *Server, io: Io, timeout_ms: u32, abort: *const fn () bool, successor: ?*Successor) Drained {
        // Accepting stops first: a connection accepted meanwhile is
        // served, not closed (with a passed socket, those not accepted
        // wait for the next burrow).
        stopAccepting(io, &s.accept_future);
        stopAccepting(io, &s.tls_accept_future);
        if (successor == null) s.closeListeners(io);
        const deadline = watchdog.nowMs(io) + timeout_ms;
        s.gen.?.draining.store(true, .release);
        s.watchdog.drain_by.store(if (timeout_ms == 0) 0 else deadline, .release);
        s.watchdog.draining.store(true, .release);
        s.stopping.store(true, .release);

        var result: Drained = .clean;
        while (s.active.load(.acquire) != 0) {
            if (toTakeOver(successor)) return .successor_died;
            if (abort()) {
                result = .aborted;
                break;
            }
            if (timeout_ms != 0 and watchdog.nowMs(io) >= deadline) {
                result = .timed_out;
                break;
            }
            io.sleep(.fromMilliseconds(20), .awake) catch {};
        }
        if (toTakeOver(successor)) return .successor_died;
        if (result != .clean) {
            // Wake what is blocked on a client; what waits on a parent
            // stays until its parent timeout.
            s.watchdog.shutdownAll();
            const grace = watchdog.nowMs(io) + 1000;
            while (s.active.load(.acquire) != 0 and watchdog.nowMs(io) < grace)
                io.sleep(.fromMilliseconds(20), .awake) catch {};
            if (s.active.load(.acquire) != 0) return result;
        }
        s.conns.await(io) catch {};
        if (s.wd_future) |*f| f.cancel(io);
        s.wd_future = null;
        return result;
    }

    /// Whether `successor` died, this burrow not told to stop.
    pub fn toTakeOver(successor: ?*Successor) bool {
        const x = successor orelse return false;
        return x.died() and signals.stops() == 0;
    }

    /// After `drain` returned `successor_died`: accepts again, `gen` the
    /// new connections' generation. Those open close after their request,
    /// as they would have.
    pub fn acceptAgain(s: *Server, io: Io, gen: *Generation) !void {
        s.prior = s.gen;
        s.gen = gen;
        s.watchdog.draining.store(false, .release);
        s.stopping.store(false, .release);
        // Ended, if the drain was done.
        if (s.wd_future == null) s.wd_future = try io.concurrent(watchdog.Watchdog.run, .{&s.watchdog});
        try s.startAccepting(io);
    }

    /// Connections open from before `acceptAgain`.
    pub fn priorConnections(s: *const Server) u32 {
        return if (s.prior) |g| g.active.load(.acquire) else 0;
    }

    /// Connections being served.
    pub fn activeConnections(s: *const Server) u32 {
        return s.active.load(.acquire);
    }

    /// Closes this process's descriptors of the listening sockets.
    pub fn closeListeners(s: *Server, io: Io) void {
        if (!s.listening) return;
        s.listening = false;
        s.listener.deinit(io);
        if (s.tls_listener) |*l| l.deinit(io);
    }

    /// Ends `future`'s accept loop. The accept is canceled, never woken by
    /// shutting the socket down: that would stop the socket itself, which
    /// systemd (socket activation) or a successor may hold too, and they
    /// go on accepting on it. A connection the accept had taken as it was
    /// canceled is served (draining has not started yet).
    fn stopAccepting(io: Io, future: *?Io.Future(void)) void {
        if (future.*) |*f| {
            f.cancel(io);
            future.* = null;
        }
    }

    /// Accepts until the listener is shut down (or fails for good).
    fn acceptLoop(s: *Server, io: Io, secure: bool) void {
        const listener = if (secure) &s.tls_listener.? else &s.listener;
        // On io_uring, connections go to the threads in turn.
        io_uring.placeChildrenInTurn();
        const port = listener.socket.address.getPort();
        var outage: Outage = .{};
        while (true) {
            // Beyond the limit, accepting waits.
            while (s.active.load(.acquire) >= s.max_connections) {
                if (s.stopping.load(.acquire)) return;
                io.sleep(.fromMilliseconds(5), .awake) catch return;
            }
            const stream = listener.accept(io) catch |err| switch (err) {
                error.Canceled => return,
                error.ConnectionAborted => continue,
                else => {
                    if (s.stopping.load(.acquire)) return;
                    outage.failed(io, "port", port, err);
                    io.sleep(.fromMilliseconds(100), .awake) catch return;
                    continue;
                },
            };
            outage.worked(io, "port", port);
            if (s.stopping.load(.acquire)) {
                stream.close(io);
                return;
            }
            // The abuse shield: before a task, a buffer or TLS is spent
            // on it.
            const admitted = s.handler.admits(stream.socket.address) orelse {
                stream.close(io);
                continue;
            };
            _ = s.active.fetchAdd(1, .acq_rel);
            const gen = s.gen.?;
            _ = gen.active.fetchAdd(1, .acq_rel);
            // When no task can start, serve on this one: accepting waits
            // meanwhile.
            if (s.conns.concurrent(io, serveCounted, .{ s, gen, io, stream, secure, admitted })) continue else |_| {}
            serveCounted(s, gen, io, stream, secure, admitted);
        }
    }

    fn serveCounted(s: *Server, gen: *Generation, io: Io, stream: net.Stream, secure: bool, admitted: Handler.Admitted) void {
        defer _ = s.active.fetchSub(1, .acq_rel);
        defer _ = gen.active.fetchSub(1, .acq_rel);
        defer s.handler.left(admitted);
        defer stream.close(io);
        // Responses are written as their bodies arrive: what is written
        // goes at once, not held for an ACK (Nagle's algorithm) that a
        // client delays (delayed ACK).
        const one: c_int = 1;
        std.posix.setsockopt(stream.socket.handle, std.posix.IPPROTO.TCP, std.posix.TCP.NODELAY, std.mem.asBytes(&one)) catch {};
        var deadline: Deadline = .init(io, stream);
        // The first request's head timeout runs from the accept.
        const accepted = watchdog.nowMs(io);
        const header_ms = s.handler.timeouts().header_ms;
        deadline.arm(.first, header_ms);
        s.watchdog.register(&deadline);
        // Before the close, so a reused descriptor is never shut down.
        defer s.watchdog.unregister(&deadline);
        // Served even if a shutdown started meanwhile: it was accepted, so
        // its first request is answered (with Connection: close).
        serveConnection(s.handler, &gen.draining, io, stream, secure, &deadline, if (header_ms == 0) null else accepted + header_ms);
    }
};

/// Serves one connection until the client closes it, an error ends it, a
/// client timeout passes, or a shutdown starts. `secure`: TLS, with the
/// current certificates. `first_head_by` is when the first request's
/// head must have arrived (awake clock, ms), if ever; `deadline` is armed
/// `first` until then, and covers a TLS handshake too. `draining`: the
/// connection closes after its current request.
pub fn serveConnection(h: *Handler, draining: *const std.atomic.Value(bool), io: Io, stream: net.Stream, secure: bool, deadline: *Deadline, first_head_by: ?i64) void {
    const gpa = h.gpa;
    var t = h.timeouts();
    // For TLS: the ciphertext both ways, and the plaintext written.
    const tls_len: usize = if (secure) tls_buffer_len + tls_out_len + write_buffer_len else 0;
    const buffers = gpa.alloc(u8, read_buffer_len + write_buffer_len + body_buffer_len + tls_len) catch return;
    defer gpa.free(buffers);
    const read_buffer = buffers[0..read_buffer_len];
    const write_buffer = buffers[read_buffer_len..][0..write_buffer_len];
    const body_buffer = buffers[read_buffer_len + write_buffer_len ..][0..body_buffer_len];
    const tls_buffers = buffers[read_buffer_len + write_buffer_len + body_buffer_len ..];
    // The socket; for TLS, the ciphertext. Plain, what is written is
    // buffered by `counted` below, so the socket writer has no buffer.
    var raw_in = stream.reader(io, if (secure) tls_buffers[0..tls_buffer_len] else read_buffer);
    var raw_out = stream.writer(io, if (secure) tls_buffers[tls_buffer_len..][0..tls_out_len] else &.{});
    var in: *Io.Reader = &raw_in.interface;
    var out: *Io.Writer = &raw_out.interface;
    var arena_state: std.heap.ArenaAllocator = .init(gpa);
    defer arena_state.deinit();
    const client_ip: remap.Ip = .fromAddress(stream.socket.address);
    var mark: dscp.Mark = .{ .handle = stream.socket.handle };
    var session_word: u64 = 0;

    // Closing runs in this order: TLS's close_notify (unless a response
    // was cut short: its absence is then the client's sign of it), the
    // lingering close on the socket, then the TLS state is freed.
    var conn: tls.Conn = undefined;
    var secured = false;
    var clean = true;
    defer if (secured) conn.deinit();
    defer lingeringClose(io, stream, &raw_in.interface, deadline, t.linger_ms);
    defer if (secured and clean) {
        // close_notify must not wait on a client that stopped reading.
        deadline.arm(.write, t.write_ms);
        conn.close();
    };
    if (secure) {
        // The certificates are held for the handshake, which is the only
        // time they are chosen; the connection keeps the one it uses.
        const g = h.acquire();
        defer g.release();
        const certs = g.certs orelse return;
        conn.init(certs, &raw_in.interface, &raw_out.interface, read_buffer, tls_buffers[tls_buffer_len + tls_out_len ..]) catch return;
        conn.sock = &raw_out;
        secured = true;
        var judge: HelloJudge = .{ .g = g, .ip = client_ip };
        if (g.shield) |*sh| if (sh.printed != 0) {
            conn.judge = .{ .context = &judge, .refuses = HelloJudge.refuses };
        };
        defer conn.judge = null;
        conn.handshake() catch {
            clean = false;
            return;
        };
        in = &conn.reader;
        out = &conn.writer;
        // HTTP/2's streams write while its reader waits.
        if (conn.protocol() == .h2) conn.share(io);
    }
    // Everything written to the client passes through here, counted for
    // the access log.
    var counted: Counted = .init(out, write_buffer);
    out = &counted.writer;
    var server: std.http.Server = .init(in, out);
    var client: Handler.Client = .{
        .address = stream.socket.address,
        .ip = client_ip,
        .secure = secure,
        .mark = &mark,
        .session_word = &session_word,
        .counted = &counted,
        .session_id = h.next_session_id.fetchAdd(1, .monotonic),
        .draining = draining,
        .fingerprints = if (secured) conn.fingerprints else .{},
        .identity = if (secured) &conn.identity else null,
        .socket = stream,
    };

    const http2 = if (secured) conn.protocol() == .h2 else plain: {
        // Prior knowledge (RFC 9113 §3.3): the preface, where enabled. An
        // HTTP/1.1 request is longer than its first four bytes.
        const g = h.acquire();
        defer g.release();
        if (!g.http2) break :plain false;
        const b = in.peek(1) catch return;
        if (b[0] != 'P') break :plain false;
        break :plain std.mem.eql(u8, in.peek(4) catch return, "PRI ");
    };
    if (http2) {
        const max_streams, const control_frames, const cancels = max: {
            const g = h.acquire();
            defer g.release();
            break :max .{ g.http2_max_concurrent_streams, g.http2_control_frames_per_second, g.http2_canceled_requests_per_second };
        };
        var c: h2.Conn = undefined;
        c.init(gpa, io, in, out, &client, deadline, h.watchdog, .{ .context = h, .call = serveErased }, draining, body_buffer, .{
            .timeouts = t,
            .first_by = first_head_by,
            .max_concurrent_streams = max_streams,
            .control_frames_per_second = control_frames,
            .floods = &h.h2_floods,
            .canceled_requests_per_second = cancels,
            .cancel_goaways = &h.h2_cancel_goaways,
            .no_idle_goaway = test_no_idle_goaway,
            .any_repeats = test_any_repeats,
            .fault = .{ .context = h, .call = Handler.h2Fault },
        }) catch return;
        defer c.deinit();
        c.run();
        return;
    }

    var first = true;
    while (true) {
        _ = arena_state.reset(.retain_capacity);
        // Before a request: the idle timeout until it starts, then the
        // head timeout. The first request's head timeout runs from the
        // accept, and covers the wait for its first byte. A shutdown ends
        // either wait (the watchdog shuts the socket down).
        if (first) {
            _ = in.peek(1) catch return;
            if (first_head_by) |at| deadline.armAt(.header, at) else deadline.arm(.header, 0);
        } else {
            if (draining.load(.acquire)) return;
            t = h.timeouts();
            deadline.arm(.idle, t.idle_ms);
            _ = in.peek(1) catch return;
            deadline.arm(.header, t.header_ms);
        }
        first = false;
        var request = server.receiveHead() catch |err| {
            // RFC 9110 §15.5.9: 408 for a request that did not arrive in
            // full, sent while the send side is still open. A connection
            // that sent nothing at all (a preconnect, a probe) made no
            // request, and is closed without a response.
            const status: ?[]const u8 = if (deadline.fired() == .header)
                (if (err == error.HttpRequestTruncated) "408 Request Timeout" else null)
            else switch (err) {
                error.HttpHeadersOversize => "431 Request Header Fields Too Large",
                error.HttpHeadersInvalid => "400 Bad Request",
                else => null, // closed, or a read error: nothing to answer
            };
            if (status) |st| {
                deadline.arm(.write, t.write_ms);
                out.print("HTTP/1.1 {s}\r\nconnection: close\r\ncontent-length: 0\r\n\r\n", .{st}) catch {};
                out.flush() catch {};
            }
            return;
        };
        client.requests += 1;
        var ex: Exchange = .{ .h1 = .init(&request, body_buffer, arena_state.allocator()) };
        const keep_alive = h.serve(arena_state.allocator(), &ex, &client, deadline) catch {
            clean = false;
            return;
        };
        if (!keep_alive) return;
    }
}

/// Tests (the control of tools/check-h2.sh's idle connections): an idle
/// HTTP/2 connection is closed without a GOAWAY.
pub var test_no_idle_goaway: bool = false;

/// Tests (the control of tools/check-h2.sh's repeated fields): see
/// `h2.conn.Options.any_repeats`.
pub var test_any_repeats: bool = false;

/// Puts a ClientHello to the abuse shield (`tls.Conn.judge`).
const HelloJudge = struct {
    g: *Live,
    ip: remap.Ip,

    fn refuses(context: *anyopaque, fps: *const tls.fingerprint.Fingerprints) bool {
        const j: *HelloJudge = @ptrCast(@alignCast(context));
        return j.g.shield.?.hello(j.ip, fps) == .close;
    }
};

fn serveErased(context: *anyopaque, arena: std.mem.Allocator, ex: *Exchange, client: *const Handler.Client, deadline: *Deadline) anyerror!bool {
    const h: *Handler = @ptrCast(@alignCast(context));
    return h.serve(arena, ex, client, deadline);
}

/// Closes in stages (RFC 9112 §9.6): the send side first, then whatever
/// the client still sends is read and dropped, for at most `ms`, so the
/// last response is not lost to a reset.
fn lingeringClose(io: Io, stream: net.Stream, in: *Io.Reader, deadline: *Deadline, ms: u32) void {
    stream.shutdown(io, .send) catch return;
    deadline.arm(.linger, ms);
    var drained: usize = 0;
    // As much as a refused request's body may be: only its time is short.
    while (drained < 64 * 1024 * 1024) {
        const n = in.discard(.limited(64 * 1024)) catch return;
        if (n == 0) return;
        drained += n;
    }
}
