//! Listening sockets that one burrow holds alone.
//!
//! std's `ListenOptions.reuse_address` sets SO_REUSEPORT as well as
//! SO_REUSEADDR. With SO_REUSEPORT a second burrow started on the same
//! port binds without complaint and the kernel splits connections
//! between the two. `exclusive` sets SO_REUSEADDR only: a restart still
//! binds while the old process's connections sit in TIME_WAIT, but a
//! port another process listens on is `error.AddressInUse`.

const std = @import("std");
const Io = std.Io;
const net = Io.net;
const c = std.c;

pub const Error = error{ AddressInUse, AccessDenied, SystemResources, Unexpected };

pub fn exclusive(addr: net.IpAddress, backlog: u31) Error!net.Server {
    const family: c_uint = switch (addr) {
        .ip4 => c.AF.INET,
        .ip6 => c.AF.INET6,
    };
    const fd = c.socket(family, c.SOCK.STREAM | c.SOCK.CLOEXEC, 0);
    if (fd < 0) return switch (std.posix.errno(-1)) {
        .ACCES => error.AccessDenied,
        else => error.SystemResources,
    };
    errdefer _ = c.close(fd);
    const one: c_int = 1;
    if (c.setsockopt(fd, c.SOL.SOCKET, c.SO.REUSEADDR, &one, @sizeOf(c_int)) != 0) return error.SystemResources;
    const rc = switch (addr) {
        .ip4 => |a| blk: {
            const sa: c.sockaddr.in = .{
                .port = std.mem.nativeToBig(u16, a.port),
                .addr = @bitCast(a.bytes),
            };
            break :blk c.bind(fd, @ptrCast(&sa), @sizeOf(c.sockaddr.in));
        },
        .ip6 => |a| blk: {
            const sa: c.sockaddr.in6 = .{
                .port = std.mem.nativeToBig(u16, a.port),
                .flowinfo = a.flow,
                .addr = a.bytes,
                .scope_id = a.interface.index,
            };
            break :blk c.bind(fd, @ptrCast(&sa), @sizeOf(c.sockaddr.in6));
        },
    };
    if (rc != 0) return switch (std.posix.errno(-1)) {
        .ADDRINUSE => error.AddressInUse,
        .ACCES => error.AccessDenied,
        else => error.Unexpected,
    };
    if (c.listen(fd, backlog) != 0) return error.Unexpected;
    return .{ .socket = .{ .handle = fd, .address = addr }, .options = {} };
}

test "a second listener on the port is refused" {
    const io = std.testing.io;
    var first = try exclusive(.{ .ip4 = .loopback(0) }, 16);
    defer first.deinit(io);
    // Port 0 picked one: find it.
    var sa: c.sockaddr.in = undefined;
    var len: c.socklen_t = @sizeOf(c.sockaddr.in);
    try std.testing.expectEqual(@as(c_int, 0), c.getsockname(first.socket.handle, @ptrCast(&sa), &len));
    const port = std.mem.bigToNative(u16, sa.port);
    try std.testing.expectError(error.AddressInUse, exclusive(.{ .ip4 = .loopback(port) }, 16));
    try std.testing.expectError(error.AddressInUse, exclusive(.{ .ip6 = .unspecified(port) }, 16));
}

test "listens on IPv6" {
    const io = std.testing.io;
    var s = exclusive(.{ .ip6 = .loopback(0) }, 16) catch |err| switch (err) {
        error.SystemResources, error.Unexpected => return error.SkipZigTest, // no IPv6 here
        else => return err,
    };
    s.deinit(io);
}
