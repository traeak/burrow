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
const linux = std.os.linux;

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

/// Listening sockets passed in by whoever started burrow: systemd socket
/// activation (`LISTEN_FDS`, sd_listen_fds(3)), or a burrow handing over
/// to its successor, which starts it the same way. They are open before
/// burrow starts and stay open after it ends, so a connection waits in
/// the backlog while burrow restarts instead of being refused.
pub const Passed = struct {
    /// The first passed fd (sd_listen_fds(3): SD_LISTEN_FDS_START).
    pub const first_fd = 3;
    pub const max = 16;

    fds: [max]linux.fd_t = undefined,
    ports: [max]u16 = undefined,
    loopback: [max]bool = undefined,
    taken: [max]bool = @splat(false),
    n: usize = 0,

    /// The listening TCP sockets `env` passes to this process: none
    /// unless `LISTEN_PID` is this process's id. A passed fd that is not
    /// a listening TCP socket is a fatal error (`why` says which).
    pub fn fromEnv(env: *const std.process.Environ.Map, why: *[]const u8) error{BadPassedSocket}!Passed {
        var p: Passed = .{};
        const pid_text = env.get("LISTEN_PID") orelse return p;
        const n_text = env.get("LISTEN_FDS") orelse return p;
        const pid = std.fmt.parseInt(linux.pid_t, pid_text, 10) catch return p;
        if (pid != linux.getpid()) return p;
        const n = std.fmt.parseInt(usize, n_text, 10) catch {
            why.* = "LISTEN_FDS is not a number";
            return error.BadPassedSocket;
        };
        if (max < n) {
            why.* = "LISTEN_FDS passes more sockets than burrow listens on";
            return error.BadPassedSocket;
        }
        for (0..n) |i| {
            const fd: linux.fd_t = @intCast(first_fd + i);
            const info = listening(fd) orelse {
                why.* = "a socket passed in LISTEN_FDS is not a listening TCP socket";
                return error.BadPassedSocket;
            };
            // Not passed on to anything burrow starts, but by `passOn`.
            _ = linux.fcntl(fd, linux.F.SETFD, linux.FD_CLOEXEC);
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
fn listening(fd: linux.fd_t) ?Listening {
    var v: c_int = 0;
    var len: linux.socklen_t = @sizeOf(c_int);
    if (linux.errno(linux.getsockopt(fd, linux.SOL.SOCKET, linux.SO.ACCEPTCONN, @ptrCast(&v), &len)) != .SUCCESS or v != 1) return null;
    len = @sizeOf(c_int);
    if (linux.errno(linux.getsockopt(fd, linux.SOL.SOCKET, linux.SO.TYPE, @ptrCast(&v), &len)) != .SUCCESS or v != linux.SOCK.STREAM) return null;
    const a = addressOf(fd) orelse return null;
    return .{ .port = a.getPort(), .loopback = switch (a) {
        .ip4 => |x| x.bytes[0] == 127,
        .ip6 => |x| std.mem.eql(u8, &x.bytes, &net.Ip6Address.loopback(0).bytes),
    } };
}

fn addressOf(fd: linux.fd_t) ?net.IpAddress {
    var sa: linux.sockaddr.storage = undefined;
    var len: linux.socklen_t = @sizeOf(linux.sockaddr.storage);
    if (linux.errno(linux.getsockname(fd, @ptrCast(&sa), &len)) != .SUCCESS) return null;
    const family = @as(*const linux.sockaddr, @ptrCast(&sa)).family;
    if (family == linux.AF.INET) {
        const in: *const linux.sockaddr.in = @ptrCast(@alignCast(&sa));
        return .{ .ip4 = .{ .bytes = @bitCast(in.addr), .port = std.mem.bigToNative(u16, in.port) } };
    }
    if (family == linux.AF.INET6) {
        const in6: *const linux.sockaddr.in6 = @ptrCast(@alignCast(&sa));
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
