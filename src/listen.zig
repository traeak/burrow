//! Listening sockets that one burrow holds alone.
//!
//! std's `ListenOptions.reuse_address` sets SO_REUSEPORT as well as
//! SO_REUSEADDR. With SO_REUSEPORT a second burrow started on the same
//! port binds without complaint and the kernel splits connections
//! between the two. `exclusive` sets SO_REUSEADDR only: a restart still
//! binds while the old process's connections sit in TIME_WAIT, but a
//! port another process listens on is `error.AddressInUse`.

const std = @import("std");
const cast = @import("cast").cast;
const Io = std.Io;
const net = Io.net;
const c = std.c;
const builtin = @import("builtin");

pub const Error = error{ AddressInUse, AccessDenied, SystemResources, Unexpected };

pub fn exclusive(addr: net.IpAddress, backlog: u31) Error!net.Server {
    const family: c_uint = switch (addr) {
        .ip4 => c.AF.INET,
        .ip6 => c.AF.INET6,
    };
    // Darwin has no SOCK_CLOEXEC: set it with fcntl after socket creation.
    const flags = if (builtin.os.tag == .macos) c.SOCK.STREAM else c.SOCK.STREAM | c.SOCK.CLOEXEC;
    const fd = c.socket(family, flags, 0);
    if (fd < 0) return switch (std.posix.errno(-1)) {
        .ACCES => error.AccessDenied,
        else => error.SystemResources,
    };
    errdefer _ = c.close(fd);
    if (builtin.os.tag == .macos and c.fcntl(fd, c.F.SETFD, cast(c_int, c.FD_CLOEXEC)) < 0) return error.SystemResources;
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

/// Listening sockets passed in by whoever started burrow: systemd socket
/// activation (`LISTEN_FDS`, sd_listen_fds(3)), or a burrow handing over
/// to its successor, which starts it the same way. They are open before
/// burrow starts and stay open after it ends, so a connection waits in
/// the backlog while burrow restarts instead of being refused.
pub const Passed = struct {
    /// The first passed fd (sd_listen_fds(3): SD_LISTEN_FDS_START).
    pub const first_fd = 3;
    pub const max = 16;

    fds: [max]c.fd_t = undefined,
    ports: [max]u16 = undefined,
    loopback: [max]bool = undefined,
    taken: [max]bool = @splat(false),
    n: usize = 0,

    /// The listening TCP sockets `env` passes to this process: none
    /// unless `LISTEN_PID` is this process's id. A passed fd that is not
    /// a listening TCP socket is a fatal error (`why` says which).
    /// Socket activation is Linux-only; a matching PID off Linux is refused.
    pub fn fromEnv(env: *const std.process.Environ.Map, why: *[]const u8) error{BadPassedSocket}!Passed {
        var p: Passed = .{};
        const pid_text = env.get("LISTEN_PID") orelse return p;
        const n_text = env.get("LISTEN_FDS") orelse return p;
        const pid = std.fmt.parseInt(c.pid_t, pid_text, 10) catch return p;
        if (pid != c.getpid()) return p;
        if (builtin.os.tag != .linux) {
            why.* = "LISTEN_FDS socket activation is only supported on Linux";
            return error.BadPassedSocket;
        }
        const n = std.fmt.parseInt(usize, n_text, 10) catch {
            why.* = "LISTEN_FDS is not a number";
            return error.BadPassedSocket;
        };
        if (max < n) {
            why.* = "LISTEN_FDS passes more sockets than burrow listens on";
            return error.BadPassedSocket;
        }
        for (0..n) |i| {
            const fd: c.fd_t = cast(c.fd_t, first_fd + i);
            const info = listening(fd) orelse {
                why.* = "a socket passed in LISTEN_FDS is not a listening TCP socket";
                return error.BadPassedSocket;
            };
            // Not passed on to anything burrow starts, but by `passOn`.
            if (c.fcntl(fd, c.F.SETFD, cast(c_int, c.FD_CLOEXEC)) < 0) {
                why.* = "could not set close-on-exec on a passed socket";
                return error.BadPassedSocket;
            }
            p.fds[i] = fd;
            p.ports[i] = info.port;
            p.loopback[i] = info.loopback;
        }
        p.n = n;
        return p;
    }

    /// The passed socket listening on `port`, taken (once). With
    /// `loopback_only`, one bound to another address is refused
    /// (`error.NotLoopback`): the management port has no credential.
    pub fn take(p: *Passed, port: u16, loopback_only: bool) error{NotLoopback}!?net.Server {
        for (0..p.n) |i| {
            if (p.taken[i] or p.ports[i] != port) continue;
            if (loopback_only and !p.loopback[i]) return error.NotLoopback;
            p.taken[i] = true;
            const addr = addressOf(p.fds[i]) orelse continue;
            return .{ .socket = .{ .handle = p.fds[i], .address = addr }, .options = {} };
        }
        return null;
    }

    /// Passed sockets no configured port took: their ports.
    pub fn untaken(p: *const Passed, out: *[max]u16) []const u16 {
        var k: usize = 0;
        for (0..p.n) |i| if (!p.taken[i]) {
            out[k] = p.ports[i];
            k += 1;
        };
        return out[0..k];
    }
};

/// `exclusive`, unless `passed` has a socket on `addr`'s port: then that.
pub fn listenOrTake(passed: *Passed, addr: net.IpAddress, backlog: u31) (Error || error{NotLoopback})!struct { server: net.Server, passed: bool } {
    const loopback_only = switch (addr) {
        .ip4 => |a| a.bytes[0] == 127,
        .ip6 => |a| std.mem.eql(u8, &a.bytes, &net.Ip6Address.loopback(0).bytes),
    };
    if (try passed.take(addr.getPort(), loopback_only)) |s| return .{ .server = s, .passed = true };
    return .{ .server = try exclusive(addr, backlog), .passed = false };
}

const Listening = struct { port: u16, loopback: bool };

/// `fd` is a listening TCP socket: its port and whether it is bound to a
/// loopback address.
fn listening(fd: c.fd_t) ?Listening {
    // Darwin defines SO_ACCEPTCONN, but getsockopt refuses it with ENOPROTOOPT.
    if (builtin.os.tag != .linux) return null;
    var v: c_int = 0;
    var len: c.socklen_t = @sizeOf(c_int);
    if (c.getsockopt(fd, c.SOL.SOCKET, c.SO.ACCEPTCONN, @ptrCast(&v), &len) != 0 or v == 0) return null;
    len = @sizeOf(c_int);
    if (c.getsockopt(fd, c.SOL.SOCKET, c.SO.TYPE, @ptrCast(&v), &len) != 0 or v != c.SOCK.STREAM) return null;
    const a = addressOf(fd) orelse return null;
    return .{ .port = a.getPort(), .loopback = switch (a) {
        .ip4 => |x| x.bytes[0] == 127,
        .ip6 => |x| std.mem.eql(u8, &x.bytes, &net.Ip6Address.loopback(0).bytes),
    } };
}

fn addressOf(fd: c.fd_t) ?net.IpAddress {
    var sa: c.sockaddr.storage = undefined;
    var len: c.socklen_t = @sizeOf(c.sockaddr.storage);
    if (c.getsockname(fd, @ptrCast(&sa), &len) != 0) return null;
    const family = @as(*const c.sockaddr, @ptrCast(&sa)).family;
    if (family == c.AF.INET) {
        const in: *const c.sockaddr.in = @ptrCast(@alignCast(&sa));
        return .{ .ip4 = .{ .bytes = @bitCast(in.addr), .port = std.mem.bigToNative(u16, in.port) } };
    }
    if (family == c.AF.INET6) {
        const in6: *const c.sockaddr.in6 = @ptrCast(@alignCast(&sa));
        return .{ .ip6 = .{ .bytes = in6.addr, .port = std.mem.bigToNative(u16, in6.port), .flow = in6.flowinfo, .interface = .{ .index = in6.scope_id } } };
    }
    return null;
}

test "a second listener on the port is refused" {
    const io = std.testing.io;
    var first = try exclusive(.{ .ip4 = .loopback(0) }, 16);
    defer first.deinit(io);
    // Port 0 picked one: find it.
    var sa: c.sockaddr.in = undefined;
    var len: c.socklen_t = @sizeOf(c.sockaddr.in);
    try std.testing.expectEqual(cast(c_int, 0), c.getsockname(first.socket.handle, @ptrCast(&sa), &len));
    const port = std.mem.bigToNative(u16, sa.port);
    try std.testing.expectError(error.AddressInUse, exclusive(.{ .ip4 = .loopback(port) }, 16));
    // Linux refuses this cross-family overlap; Darwin permits an IPv6
    // wildcard alongside an IPv4 loopback listener.
    if (builtin.os.tag == .linux) try std.testing.expectError(error.AddressInUse, exclusive(.{ .ip6 = .unspecified(port) }, 16));
}

test "listens on IPv6" {
    const io = std.testing.io;
    var s = exclusive(.{ .ip6 = .loopback(0) }, 16) catch |err| switch (err) {
        error.SystemResources, error.Unexpected => return error.SkipZigTest, // no IPv6 here
        else => return err,
    };
    s.deinit(io);
}

test "native listeners connect and passed sockets retain their address and CLOEXEC" {
    const io = std.testing.io;
    for ([_]net.IpAddress{ .{ .ip4 = .loopback(0) }, .{ .ip6 = .loopback(0) } }) |addr| {
        var s = try exclusive(addr, 16);
        defer s.deinit(io);
        const fd = s.socket.handle;
        try std.testing.expect(c.fcntl(fd, c.F.GETFD) & c.FD_CLOEXEC != 0);
        const actual = addressOf(fd) orelse return error.NoAddress;
        if (builtin.os.tag == .linux) {
            const info = listening(fd) orelse return error.NotListening;
            try std.testing.expect(info.loopback);
            try std.testing.expectEqual(actual.getPort(), info.port);
            var passed: Passed = .{};
            passed.n = 1;
            passed.fds[0] = fd;
            passed.ports[0] = info.port;
            passed.loopback[0] = true;
            const taken = (try passed.take(info.port, true)).?;
            try std.testing.expectEqual(actual, taken.socket.address);
            try std.testing.expectEqual(null, try passed.take(info.port, true));
        }

        const family: c_uint = switch (actual) {
            .ip4 => c.AF.INET,
            .ip6 => c.AF.INET6,
        };
        const client = c.socket(family, c.SOCK.STREAM, 0);
        if (client < 0) return error.SystemResources;
        defer _ = c.close(client);
        const rc = switch (actual) {
            .ip4 => |a| blk: {
                const sa: c.sockaddr.in = .{ .port = std.mem.nativeToBig(u16, a.port), .addr = @bitCast(a.bytes) };
                break :blk c.connect(client, @ptrCast(&sa), @sizeOf(c.sockaddr.in));
            },
            .ip6 => |a| blk: {
                const sa: c.sockaddr.in6 = .{ .port = std.mem.nativeToBig(u16, a.port), .flowinfo = a.flow, .addr = a.bytes, .scope_id = a.interface.index };
                break :blk c.connect(client, @ptrCast(&sa), @sizeOf(c.sockaddr.in6));
            },
        };
        try std.testing.expectEqual(cast(c_int, 0), rc);
        const accepted = c.accept(fd, null, null);
        if (accepted < 0) return error.AcceptFailed;
        _ = c.close(accepted);
    }
}

test "passed sockets fromEnv checks native PID and refuses activation off Linux" {
    var env: std.process.Environ.Map = .init(std.testing.allocator);
    defer env.deinit();
    var why: []const u8 = "";
    try env.put("LISTEN_PID", "0");
    try env.put("LISTEN_FDS", "bad");
    try std.testing.expectEqual(cast(usize, 0), (try Passed.fromEnv(&env, &why)).n);
    var buf: [32]u8 = undefined;
    try env.put("LISTEN_PID", try std.fmt.bufPrint(&buf, "{d}", .{c.getpid()}));
    try std.testing.expectError(error.BadPassedSocket, Passed.fromEnv(&env, &why));
    try env.put("LISTEN_FDS", "0");
    if (builtin.os.tag == .linux) {
        try std.testing.expectEqual(cast(usize, 0), (try Passed.fromEnv(&env, &why)).n);
    } else {
        try std.testing.expectError(error.BadPassedSocket, Passed.fromEnv(&env, &why));
        try std.testing.expectEqualStrings("LISTEN_FDS socket activation is only supported on Linux", why);
        try env.put("LISTEN_FDS", "1");
        try std.testing.expectError(error.BadPassedSocket, Passed.fromEnv(&env, &why));
        try std.testing.expectEqualStrings("LISTEN_FDS socket activation is only supported on Linux", why);
    }
}
