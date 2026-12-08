//! The HTTP/1.1 listener: one task per connection (on `Io.Threaded`, an
//! OS thread), keep-alive, and a limit on connections served at once.
//! Modelled on cyclone-d's.

const std = @import("std");
const Io = std.Io;
const net = Io.net;
const Handler = @import("handler.zig").Handler;
const remap = @import("remap.zig");
const watchdog = @import("watchdog.zig");
const Deadline = watchdog.Deadline;

const read_buffer_len = 16 * 1024;
const write_buffer_len = 64 * 1024;
const body_buffer_len = 64 * 1024;

pub const Server = struct {
    handler: *Handler,
    listener: net.Server,
    max_connections: u32,
    active: std.atomic.Value(u32) = .init(0),
    watchdog: watchdog.Watchdog,

    /// Accepts until the listener fails for good. Fails only if the
    /// watchdog cannot start: serving without client timeouts would let
    /// stalled clients hold every connection.
    pub fn run(s: *Server, io: Io) !void {
        var wd = try io.concurrent(watchdog.Watchdog.run, .{&s.watchdog});
        defer wd.cancel(io);
        var conns: Io.Group = .init;
        defer conns.await(io) catch {};
        while (true) {
            const stream = s.listener.accept(io) catch |err| switch (err) {
                error.Canceled => return,
                error.ConnectionAborted => continue,
                else => {
                    std.debug.print("burrow: accept: {s}\n", .{@errorName(err)});
                    io.sleep(.fromMilliseconds(100), .awake) catch return;
                    continue;
                },
            };
            // Beyond the limit, or when no task can start, serve on this
            // one: accepting waits meanwhile.
            if (s.active.fetchAdd(1, .monotonic) < s.max_connections) {
                if (conns.concurrent(io, serveCounted, .{ s, io, stream })) continue else |_| {}
            }
            serveCounted(s, io, stream);
        }
    }

    fn serveCounted(s: *Server, io: Io, stream: net.Stream) void {
        defer _ = s.active.fetchSub(1, .monotonic);
        defer stream.close(io);
        var deadline: Deadline = .init(io, stream);
        // The deadline is armed from the accept, for the first request's
        // head.
        deadline.arm(.header, s.handler.client_timeouts.header_ms);
        s.watchdog.register(&deadline);
        // Before the close, so a reused descriptor is never shut down.
        defer s.watchdog.unregister(&deadline);
        serveConnection(s.handler, io, stream, &deadline);
    }
};

/// Serves one connection until the client closes it, an error ends it, or
/// a client timeout passes.
pub fn serveConnection(h: *Handler, io: Io, stream: net.Stream, deadline: *Deadline) void {
    const gpa = h.gpa;
    const t = h.client_timeouts;
    const buffers = gpa.alloc(u8, read_buffer_len + write_buffer_len + body_buffer_len) catch return;
    defer gpa.free(buffers);
    var in = stream.reader(io, buffers[0..read_buffer_len]);
    var out = stream.writer(io, buffers[read_buffer_len..][0..write_buffer_len]);
    const body_buffer = buffers[read_buffer_len + write_buffer_len ..];
    var server: std.http.Server = .init(&in.interface, &out.interface);
    var arena_state: std.heap.ArenaAllocator = .init(gpa);
    defer arena_state.deinit();
    const client_ip: remap.Ip = .fromAddress(stream.socket.address);
    defer lingeringClose(io, stream, &in.interface, deadline, t.linger_ms);

    var first = true;
    while (true) {
        _ = arena_state.reset(.retain_capacity);
        // Between requests: the idle timeout until the next one starts,
        // then the head timeout. (The first request's head timeout runs
        // from the accept.)
        if (!first) {
            deadline.arm(.idle, t.idle_ms);
            _ = in.interface.peek(1) catch return;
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
                out.interface.print("HTTP/1.1 {s}\r\nconnection: close\r\ncontent-length: 0\r\n\r\n", .{st}) catch {};
                out.interface.flush() catch {};
            }
            return;
        };
        const keep_alive = h.serve(arena_state.allocator(), &request, client_ip, body_buffer, deadline) catch return;
        if (!keep_alive) return;
    }
}

/// Closes in stages (RFC 9112 §9.6): the send side first, then whatever
/// the client still sends is read and dropped, for at most `ms`, so the
/// last response is not lost to a reset.
fn lingeringClose(io: Io, stream: net.Stream, in: *Io.Reader, deadline: *Deadline, ms: u32) void {
    stream.shutdown(io, .send) catch return;
    deadline.arm(.linger, ms);
    var drained: usize = 0;
    while (drained < 1024 * 1024) {
        const n = in.discard(.limited(64 * 1024)) catch return;
        if (n == 0) return;
        drained += n;
    }
}
