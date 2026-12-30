//! Marking the packets of a client connection with a DSCP (RFC 2474): the
//! upper six bits of IPv4's TOS byte and of IPv6's Traffic Class, the two
//! below them being ECN's (RFC 3168), left 0.
//!
//! The listeners are dual-stack IPv6 sockets, so a client's connection is
//! IPv6, or IPv4 mapped into it: both options are set, and one failing is
//! no failure.
//!
//! A connection can also carry a Linux socket mark (SO_MARK), which never
//! leaves the host: routing and netfilter rules match it. Setting one
//! needs CAP_NET_ADMIN.
//!
//! And its TCP congestion control algorithm can be chosen by name on
//! Linux. Off Linux, SO_MARK warns once and leaves the socket unchanged;
//! a congestion algorithm requested for a real socket is refused.

const std = @import("std");
const cast = @import("cast").cast;
const posix = std.posix;
const linux = std.os.linux;
const c = std.c;
const builtin = @import("builtin");

/// The mark a connection's packets carry. A request sets the one its
/// response should have; the socket is only changed when that differs.
pub const Mark = struct {
    /// Null for no socket (tests): only `current` changes.
    handle: ?posix.socket_t,
    /// What the socket is set to; a new socket's is 0.
    current: u6 = 0,
    /// The SO_MARK the socket is set to; a new socket's is 0.
    so_mark: u32 = 0,

    pub fn set(m: *Mark, value: u6) void {
        if (value == m.current) return;
        const h = m.handle orelse {
            m.current = value;
            return;
        };
        const byte: c_int = cast(c_int, value) << 2;
        const v6 = setDscpOption(h, posix.IPPROTO.IPV6, c.IPV6.TCLASS, &byte);
        const v4 = setDscpOption(h, posix.IPPROTO.IP, c.IP.TOS, &byte);
        if (v6) |_| {} else |err6| if (v4) |_| {} else |_| {
            warnOnce(&warned_dscp, "a DSCP", err6);
            return;
        }
        m.current = value;
    }

    pub fn setSoMark(m: *Mark, value: u32) void {
        if (value == m.so_mark) return;
        const h = m.handle orelse {
            m.so_mark = value;
            return;
        };
        if (builtin.os.tag != .linux) {
            warnOnce(&warned_so_mark, "an SO_MARK", error.Unsupported);
            return;
        }
        posix.setsockopt(h, posix.SOL.SOCKET, linux.SO.MARK, std.mem.asBytes(&value)) catch |err| {
            warnOnce(&warned_so_mark, "an SO_MARK", err);
            return;
        };
        m.so_mark = value;
    }

    /// Sets the socket's TCP congestion control algorithm (TCP_CONGESTION)
    /// to `name`. error.Refused when the kernel has no such algorithm, or
    /// won't let this process use it: unlike a mark, the rules asked for
    /// something the system can't give, so their error policy decides.
    pub fn setCongestion(m: *Mark, name: []const u8) error{Refused}!void {
        const h = m.handle orelse return;
        if (builtin.os.tag != .linux) return error.Refused;
        // Not posix.setsockopt, which takes EINVAL for a bug and an
        // unknown algorithm's ENOENT for an unexpected one.
        const rc = linux.setsockopt(h, posix.IPPROTO.TCP, linux.TCP.CONGESTION, name.ptr, cast(linux.socklen_t, name.len));
        if (linux.errno(rc) != .SUCCESS) return error.Refused;
    }
};

fn setDscpOption(fd: posix.socket_t, level: i32, name: u32, byte: *const c_int) !void {
    if (builtin.os.tag == .linux) return posix.setsockopt(fd, level, name, std.mem.asBytes(byte));
    // Darwin refuses IP_TOS on IPv6 sockets with EINVAL, not a programming bug.
    if (c.setsockopt(fd, level, name, byte, @sizeOf(c_int)) != 0) return error.Refused;
}

var warned_dscp: std.atomic.Value(bool) = .init(false);
var warned_so_mark: std.atomic.Value(bool) = .init(false);

/// The first failure of each kind only: one per request would flood the
/// log, and the request goes on unmarked either way.
fn warnOnce(warned: *std.atomic.Value(bool), what: []const u8, err: anyerror) void {
    if (warned.swap(true, .monotonic)) return;
    std.debug.print("burrow: could not set {s} on a client connection ({s}); responses go out unmarked\n", .{ what, @errorName(err) });
}

fn readOption(fd: posix.socket_t, level: i32, name: u32) !c_int {
    var value: c_int = 0;
    var len: posix.socklen_t = @sizeOf(c_int);
    const rc = c.getsockopt(fd, level, name, @ptrCast(&value), &len);
    if (rc != 0) return error.GetSockOpt;
    return value;
}

test "a mark sets the upper six bits, on IPv6 and mapped IPv4" {
    const fd = c.socket(c.AF.INET6, c.SOCK.STREAM, 0);
    if (fd < 0) return error.SkipZigTest;
    defer _ = c.close(fd);

    var m: Mark = .{ .handle = fd };
    m.set(10); // AF11
    try std.testing.expectEqual(cast(u6, 10), m.current);
    try std.testing.expectEqual(cast(c_int, 0x28), try readOption(fd, posix.IPPROTO.IPV6, c.IPV6.TCLASS));
    if (builtin.os.tag == .linux) try std.testing.expectEqual(cast(c_int, 0x28), try readOption(fd, posix.IPPROTO.IP, c.IP.TOS));
    m.set(46); // EF
    try std.testing.expectEqual(cast(c_int, 0xb8), try readOption(fd, posix.IPPROTO.IPV6, c.IPV6.TCLASS));
    m.set(0);
    try std.testing.expectEqual(cast(c_int, 0), try readOption(fd, posix.IPPROTO.IPV6, c.IPV6.TCLASS));
    if (builtin.os.tag == .linux) try std.testing.expectEqual(cast(c_int, 0), try readOption(fd, posix.IPPROTO.IP, c.IP.TOS));
}

test "without a socket only the value changes" {
    var m: Mark = .{ .handle = null };
    m.set(34);
    try std.testing.expectEqual(cast(u6, 34), m.current);
}

test "an SO_MARK is set when the process may, and kept as the value" {
    if (builtin.os.tag != .linux) return error.SkipZigTest;
    const fd = c.socket(c.AF.INET6, c.SOCK.STREAM, 0);
    if (fd < 0) return error.SkipZigTest;
    defer _ = c.close(fd);

    // Without CAP_NET_ADMIN the system refuses; asked first, so the test
    // writes no warning.
    const probe: u32 = 1;
    posix.setsockopt(fd, posix.SOL.SOCKET, linux.SO.MARK, std.mem.asBytes(&probe)) catch return error.SkipZigTest;
    var m: Mark = .{ .handle = fd, .so_mark = probe };
    m.setSoMark(0x1f00);
    try std.testing.expectEqual(cast(u32, 0x1f00), m.so_mark);
    try std.testing.expectEqual(cast(c_int, 0x1f00), try readOption(fd, posix.SOL.SOCKET, linux.SO.MARK));
    m.setSoMark(0xffffffff);
    try std.testing.expectEqual(cast(c_int, -1), try readOption(fd, posix.SOL.SOCKET, linux.SO.MARK));
    m.setSoMark(0);
    try std.testing.expectEqual(cast(c_int, 0), try readOption(fd, posix.SOL.SOCKET, linux.SO.MARK));
}

test "a congestion control algorithm is set by name, and one the kernel lacks is refused" {
    if (builtin.os.tag != .linux) return error.SkipZigTest;
    const fd = c.socket(c.AF.INET6, c.SOCK.STREAM, 0);
    if (fd < 0) return error.SkipZigTest;
    defer _ = c.close(fd);

    var m: Mark = .{ .handle = fd };
    // Reno is built into every Linux kernel and allowed to any process.
    try m.setCongestion("reno");
    var name: [16]u8 = @splat(0);
    var len: posix.socklen_t = name.len;
    try std.testing.expectEqual(linux.E.SUCCESS, linux.errno(linux.getsockopt(fd, posix.IPPROTO.TCP, linux.TCP.CONGESTION, &name, &len)));
    try std.testing.expectEqualStrings("reno", std.mem.sliceTo(&name, 0));
    try std.testing.expectError(error.Refused, m.setCongestion("nosuchalg"));

    var none: Mark = .{ .handle = null };
    try none.setCongestion("nosuchalg");
}

test "without a socket only the SO_MARK value changes" {
    var m: Mark = .{ .handle = null };
    m.setSoMark(7);
    try std.testing.expectEqual(cast(u32, 7), m.so_mark);
}

test "Linux socket policies are unsupported off Linux" {
    if (builtin.os.tag == .linux) return error.SkipZigTest;
    const fd = c.socket(c.AF.INET, c.SOCK.STREAM, 0);
    if (fd < 0) return error.SkipZigTest;
    defer _ = c.close(fd);
    var m: Mark = .{ .handle = fd };
    m.setSoMark(7);
    try std.testing.expectEqual(cast(u32, 0), m.so_mark);
    try std.testing.expectError(error.Refused, m.setCongestion("reno"));
}

test "a DSCP mark sets IPv4 TOS with native constants" {
    const fd = c.socket(c.AF.INET, c.SOCK.STREAM, 0);
    if (fd < 0) return error.SkipZigTest;
    defer _ = c.close(fd);
    var m: Mark = .{ .handle = fd };
    m.set(46);
    try std.testing.expectEqual(cast(u6, 46), m.current);
    try std.testing.expectEqual(cast(c_int, 0xb8), try readOption(fd, posix.IPPROTO.IP, c.IP.TOS));
    m.set(0);
    try std.testing.expectEqual(cast(c_int, 0), try readOption(fd, posix.IPPROTO.IP, c.IP.TOS));
}
