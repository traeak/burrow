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
    return bindListen(addr, backlog, false);
}

/// As `exclusive`, with SO_REUSEPORT as well: the socket joins the port's
/// reuseport group, which other burrow instances of the same user join
/// too, for a migration (docs/shared-cache.md, "Steering with BPF").
/// Which of them takes each new connection is the group's program's to
/// say (`steering.zig`); with none, the kernel hashes over them. A port
/// held by a socket bound without it is still `error.AddressInUse`.
pub fn reusePort(addr: net.IpAddress, backlog: u31) Error!net.Server {
    return bindListen(addr, backlog, true);
}

fn bindListen(addr: net.IpAddress, backlog: u31, reuse_port: bool) Error!net.Server {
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
    if (reuse_port and c.setsockopt(fd, c.SOL.SOCKET, c.SO.REUSEPORT, &one, @sizeOf(c_int)) != 0) return error.SystemResources;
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

test "reuseport: a second instance joins the port; an exclusive burrow does not" {
    const io = std.testing.io;
    var first = try reusePort(.{ .ip4 = .loopback(0) }, 16);
    defer first.deinit(io);
    var sa: c.sockaddr.in = undefined;
    var len: c.socklen_t = @sizeOf(c.sockaddr.in);
    try std.testing.expectEqual(@as(c_int, 0), c.getsockname(first.socket.handle, @ptrCast(&sa), &len));
    const port = std.mem.bigToNative(u16, sa.port);
    var second = try reusePort(.{ .ip4 = .loopback(port) }, 16);
    defer second.deinit(io);
    try std.testing.expectError(error.AddressInUse, exclusive(.{ .ip4 = .loopback(port) }, 16));
    // And an exclusive one keeps reuseport ones out.
    var alone = try exclusive(.{ .ip4 = .loopback(0) }, 16);
    defer alone.deinit(io);
    len = @sizeOf(c.sockaddr.in);
    try std.testing.expectEqual(@as(c_int, 0), c.getsockname(alone.socket.handle, @ptrCast(&sa), &len));
    try std.testing.expectError(error.AddressInUse, reusePort(.{ .ip4 = .loopback(std.mem.bigToNative(u16, sa.port)) }, 16));
}

test "listens on IPv6" {
    const io = std.testing.io;
    var s = exclusive(.{ .ip6 = .loopback(0) }, 16) catch |err| switch (err) {
        error.SystemResources, error.Unexpected => return error.SkipZigTest, // no IPv6 here
        else => return err,
    };
    s.deinit(io);
}

pub const UnixError = error{
    /// Another process answers on the path.
    SocketInUse,
    /// Something other than a socket is at the path; it is left alone.
    NotASocket,
    NameTooLong,
} || net.UnixAddress.ListenError;

/// Makes `path` free for a Unix socket: one that answers is another
/// process's (`error.SocketInUse`), one that does not was left by a
/// process that is gone and is removed, and anything but a socket is
/// not touched (`error.NotASocket`).
pub fn clearStaleUnix(io: Io, path: []const u8) error{ SocketInUse, NotASocket, NameTooLong }!void {
    const addr = net.UnixAddress.init(path) catch return error.NameTooLong;
    if (addr.connect(io)) |s| {
        s.close(io);
        return error.SocketInUse;
    } else |_| {}
    const st = Io.Dir.cwd().statFile(io, path, .{}) catch return;
    if (st.kind != .unix_domain_socket) return error.NotASocket;
    Io.Dir.cwd().deleteFile(io, path) catch {};
}

/// Listens on a Unix socket at `path`, after `clearStaleUnix`, and sets
/// its mode to `mode`: who may connect is decided by the file's
/// permissions, not by the process's umask.
pub fn unix(io: Io, path: []const u8, mode: std.posix.mode_t) UnixError!net.Server {
    try clearStaleUnix(io, path);
    const addr = net.UnixAddress.init(path) catch return error.NameTooLong;
    var server = try addr.listen(io, .{});
    errdefer server.deinit(io);
    var buf: [std.posix.PATH_MAX]u8 = undefined;
    const z = std.mem.printSentinel(&buf, "{s}", .{path}, 0) catch return error.NameTooLong;
    if (c.chmod(z, mode) != 0) return error.AccessDenied;
    return server;
}

test "a Unix socket: its mode set, a live one refused, a stale one replaced, a file left alone" {
    const io = std.testing.io;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var dir_buf: [std.posix.PATH_MAX]u8 = undefined;
    const dir_len = try tmp.dir.realPath(io, &dir_buf);
    const path = try std.fmt.allocPrint(std.testing.allocator, "{s}/m.sock", .{dir_buf[0..dir_len]});
    defer std.testing.allocator.free(path);

    var first = try unix(io, path, 0o600);
    const st = try Io.Dir.cwd().statFile(io, path, .{});
    try std.testing.expectEqual(@as(u32, 0o600), @as(u32, @intCast(st.permissions.toMode() & 0o777)));
    try std.testing.expectError(error.SocketInUse, unix(io, path, 0o600));
    first.deinit(io); // the file stays: stale now
    var second = try unix(io, path, 0o660);
    second.deinit(io);

    try Io.Dir.cwd().deleteFile(io, path);
    try Io.Dir.cwd().writeFile(io, .{ .sub_path = path, .data = "x" });
    try std.testing.expectError(error.NotASocket, unix(io, path, 0o600));
    try std.testing.expectEqualStrings("x", try Io.Dir.cwd().readFile(io, path, &dir_buf));
}
