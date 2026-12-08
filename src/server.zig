//! The HTTP/1.1 listener: one task per connection (on `Io.Threaded`, an
//! OS thread), keep-alive, and a limit on connections served at once.
//! Modelled on cyclone-d's.

const std = @import("std");
const Io = std.Io;
const net = Io.net;
const Handler = @import("handler.zig").Handler;
const remap = @import("remap.zig");

const read_buffer_len = 16 * 1024;
const write_buffer_len = 64 * 1024;
const body_buffer_len = 64 * 1024;

pub const Server = struct {
    handler: *Handler,
    listener: net.Server,
    max_connections: u32,
    active: std.atomic.Value(u32) = .init(0),

    /// Accepts until the listener fails for good.
    pub fn run(s: *Server, io: Io) void {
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
        serveConnection(s.handler, io, stream);
    }
};

/// Serves one connection until the client closes it or an error ends it.
pub fn serveConnection(h: *Handler, io: Io, stream: net.Stream) void {
    const gpa = h.gpa;
    const buffers = gpa.alloc(u8, read_buffer_len + write_buffer_len + body_buffer_len) catch return;
    defer gpa.free(buffers);
    var in = stream.reader(io, buffers[0..read_buffer_len]);
    var out = stream.writer(io, buffers[read_buffer_len..][0..write_buffer_len]);
    const body_buffer = buffers[read_buffer_len + write_buffer_len ..];
    var server: std.http.Server = .init(&in.interface, &out.interface);
    var arena_state: std.heap.ArenaAllocator = .init(gpa);
    defer arena_state.deinit();
    const client_ip: remap.Ip = .fromAddress(stream.socket.address);

    while (true) {
        _ = arena_state.reset(.retain_capacity);
        var request = server.receiveHead() catch |err| {
            const status: ?[]const u8 = switch (err) {
                error.HttpHeadersOversize => "431 Request Header Fields Too Large",
                error.HttpHeadersInvalid => "400 Bad Request",
                else => null, // closed, or a read error: nothing to answer
            };
            if (status) |st| {
                out.interface.print("HTTP/1.1 {s}\r\nconnection: close\r\ncontent-length: 0\r\n\r\n", .{st}) catch {};
                out.interface.flush() catch {};
            }
            return;
        };
        const keep_alive = h.serve(arena_state.allocator(), &request, client_ip, body_buffer) catch return;
        if (!keep_alive) return;
    }
}
