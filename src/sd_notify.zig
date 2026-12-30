//! Notifications to systemd (sd_notify(3)), for a service of
//! `Type=notify`: `READY=1` once burrow serves, and, as one burrow hands
//! over to its successor (src/handover.zig), `MAINPID=` naming the
//! successor, sent by the old burrow while it is still the main process
//! (`NotifyAccess=main`, the default, accepts it only from that one).
//! A datagram to the AF_UNIX socket `$NOTIFY_SOCKET` names (abstract if
//! it starts with '@'); without it, nothing is sent. Off Linux this is
//! a no-op, even when NOTIFY_SOCKET is set.

const std = @import("std");
const linux = std.os.linux;
const builtin = @import("builtin");
const cast = @import("cast").cast;

/// Sends `msg` (newline-separated assignments) to the socket `env`
/// names, if any. Best effort: systemd not listening changes nothing.
pub fn notify(env: *const std.process.Environ.Map, msg: []const u8) void {
    // systemd and abstract AF_UNIX addresses are Linux-only.
    if (builtin.os.tag != .linux) return;
    const path = env.get("NOTIFY_SOCKET") orelse return;
    if (path.len == 0 or (path[0] != '/' and path[0] != '@')) return;
    var addr: linux.sockaddr.un = .{ .family = linux.AF.UNIX, .path = @splat(0) };
    if (addr.path.len <= path.len) return;
    @memcpy(addr.path[0..path.len], path);
    if (path[0] == '@') addr.path[0] = 0;
    const rc = linux.socket(linux.AF.UNIX, linux.SOCK.DGRAM | linux.SOCK.CLOEXEC, 0);
    if (linux.errno(rc) != .SUCCESS) return;
    const fd: linux.fd_t = cast(linux.fd_t, rc);
    defer _ = linux.close(fd);
    const len: linux.socklen_t = cast(linux.socklen_t, @offsetOf(linux.sockaddr.un, "path") + path.len);
    _ = linux.sendto(fd, msg.ptr, msg.len, 0, @ptrCast(&addr), len);
}

test "a notification reaches the socket NOTIFY_SOCKET names, abstract or not" {
    if (builtin.os.tag != .linux) return error.SkipZigTest;
    const gpa = std.testing.allocator;
    for ([_]bool{ false, true }) |abstract| {
        var tmp = std.testing.tmpDir(.{});
        defer tmp.cleanup();
        const dir = try tmp.dir.realPathFileAlloc(std.testing.io, ".", gpa);
        defer gpa.free(dir);
        const name = try std.fmt.allocPrint(gpa, "{s}{s}/notify-{d}", .{ if (abstract) "@" else "", dir, linux.getpid() });
        defer gpa.free(name);

        const rc = linux.socket(linux.AF.UNIX, linux.SOCK.DGRAM | linux.SOCK.CLOEXEC, 0);
        try std.testing.expectEqual(.SUCCESS, linux.errno(rc));
        const fd: linux.fd_t = cast(linux.fd_t, rc);
        defer _ = linux.close(fd);
        var addr: linux.sockaddr.un = .{ .family = linux.AF.UNIX, .path = @splat(0) };
        @memcpy(addr.path[0..name.len], name);
        if (abstract) addr.path[0] = 0;
        const len: linux.socklen_t = cast(linux.socklen_t, @offsetOf(linux.sockaddr.un, "path") + name.len);
        try std.testing.expectEqual(.SUCCESS, linux.errno(linux.bind(fd, @ptrCast(&addr), len)));

        var env: std.process.Environ.Map = .init(gpa);
        defer env.deinit();
        try env.put("NOTIFY_SOCKET", name);
        notify(&env, "READY=1");
        var buf: [64]u8 = undefined;
        const n = linux.recvfrom(fd, &buf, buf.len, linux.MSG.DONTWAIT, null, null);
        try std.testing.expectEqual(.SUCCESS, linux.errno(n));
        try std.testing.expectEqualStrings("READY=1", buf[0..n]);
    }
}

test "sd_notify is a no-op off Linux even with NOTIFY_SOCKET" {
    if (builtin.os.tag == .linux) return error.SkipZigTest;
    var env: std.process.Environ.Map = .init(std.testing.allocator);
    defer env.deinit();
    try env.put("NOTIFY_SOCKET", "@burrow-notify");
    notify(&env, "READY=1");
}
