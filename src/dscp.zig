//! Marking the packets of a client connection with a DSCP (RFC 2474): the
//! upper six bits of IPv4's TOS byte and of IPv6's Traffic Class, the two
//! below them being ECN's (RFC 3168), left 0.
//!
//! The listeners are dual-stack IPv6 sockets, so a client's connection is
//! IPv6, or IPv4 mapped into it: both options are set, and one failing is
//! no failure.

const std = @import("std");
const posix = std.posix;
const linux = std.os.linux;

/// The mark a connection's packets carry. A request sets the one its
/// response should have; the socket is only changed when that differs.
pub const Mark = struct {
    /// Null for no socket (tests): only `current` changes.
    handle: ?posix.socket_t,
    /// What the socket is set to; a new socket's is 0.
    current: u6 = 0,

    pub fn set(m: *Mark, value: u6) void {
        if (value == m.current) return;
        const h = m.handle orelse {
            m.current = value;
            return;
        };
        const byte: c_int = @as(c_int, value) << 2;
        const v6 = posix.setsockopt(h, posix.IPPROTO.IPV6, linux.IPV6.TCLASS, std.mem.asBytes(&byte));
        const v4 = posix.setsockopt(h, posix.IPPROTO.IP, linux.IP.TOS, std.mem.asBytes(&byte));
        if (v6) |_| {} else |err6| if (v4) |_| {} else |_| {
            warnOnce(err6);
            return;
        }
        m.current = value;
    }
};

var warned: std.atomic.Value(bool) = .init(false);

/// The first failure only: one per request would flood the log, and the
/// request goes on unmarked either way.
fn warnOnce(err: anyerror) void {
    if (warned.swap(true, .monotonic)) return;
    std.debug.print("burrow: could not set a DSCP on a client connection ({s}); responses go out unmarked\n", .{@errorName(err)});
}

fn readOption(fd: posix.socket_t, level: i32, name: u32) !c_int {
    var value: c_int = 0;
    var len: posix.socklen_t = @sizeOf(c_int);
    const rc = linux.getsockopt(fd, level, name, @ptrCast(&value), &len);
    if (linux.errno(rc) != .SUCCESS) return error.GetSockOpt;
    return value;
}

test "a mark sets the upper six bits, on IPv6 and mapped IPv4" {
    const rc = linux.socket(linux.AF.INET6, linux.SOCK.STREAM, 0);
    if (linux.errno(rc) != .SUCCESS) return error.SkipZigTest;
    const fd: posix.socket_t = @intCast(rc);
    defer _ = linux.close(fd);

    var m: Mark = .{ .handle = fd };
    m.set(10); // AF11
    try std.testing.expectEqual(@as(u6, 10), m.current);
    try std.testing.expectEqual(@as(c_int, 0x28), try readOption(fd, posix.IPPROTO.IPV6, linux.IPV6.TCLASS));
    try std.testing.expectEqual(@as(c_int, 0x28), try readOption(fd, posix.IPPROTO.IP, linux.IP.TOS));
    m.set(46); // EF
    try std.testing.expectEqual(@as(c_int, 0xb8), try readOption(fd, posix.IPPROTO.IPV6, linux.IPV6.TCLASS));
    m.set(0);
    try std.testing.expectEqual(@as(c_int, 0), try readOption(fd, posix.IPPROTO.IPV6, linux.IPV6.TCLASS));
    try std.testing.expectEqual(@as(c_int, 0), try readOption(fd, posix.IPPROTO.IP, linux.IP.TOS));
}

test "without a socket only the value changes" {
    var m: Mark = .{ .handle = null };
    m.set(34);
    try std.testing.expectEqual(@as(u6, 34), m.current);
}
