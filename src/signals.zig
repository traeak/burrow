//! SIGTERM and SIGINT (shut down), SIGHUP (reload the config) and SIGUSR2
//! (hand over to a successor, src/handover.zig). The
//! handlers only count; the main task polls the counts. SIGIO and SIGPIPE
//! belong to `Io.Threaded` and are left alone.

const std = @import("std");
const builtin = @import("builtin");
const posix = std.posix;

var stop_count: std.atomic.Value(u32) = .init(0);
var reload_count: std.atomic.Value(u32) = .init(0);
var handover_count: std.atomic.Value(u32) = .init(0);

fn onHandOver(_: posix.SIG) callconv(.c) void {
    _ = handover_count.fetchAdd(1, .monotonic);
}

fn onStop(_: posix.SIG) callconv(.c) void {
    _ = stop_count.fetchAdd(1, .monotonic);
}

fn onReload(_: posix.SIG) callconv(.c) void {
    _ = reload_count.fetchAdd(1, .monotonic);
}

pub const supported = posix.Sigaction != void and builtin.os.tag != .windows;

/// Installs the handlers.
pub fn install() void {
    if (!supported) return;
    const stop: posix.Sigaction = .{
        .handler = .{ .handler = onStop },
        .mask = posix.sigemptyset(),
        .flags = posix.SA.RESTART,
    };
    posix.sigaction(.TERM, &stop, null);
    posix.sigaction(.INT, &stop, null);
    const reload: posix.Sigaction = .{
        .handler = .{ .handler = onReload },
        .mask = posix.sigemptyset(),
        .flags = posix.SA.RESTART,
    };
    posix.sigaction(.HUP, &reload, null);
    const handover: posix.Sigaction = .{
        .handler = .{ .handler = onHandOver },
        .mask = posix.sigemptyset(),
        .flags = posix.SA.RESTART,
    };
    posix.sigaction(.USR2, &handover, null);
}

/// Whether a hand-over was asked for since the last call.
pub fn takeHandOver() bool {
    return handover_count.swap(0, .monotonic) != 0;
}

/// How many stop signals have arrived.
pub fn stops() u32 {
    return stop_count.load(.monotonic);
}

/// A second stop signal: stop waiting for requests to finish.
pub fn stopAgain() bool {
    return stops() >= 2;
}

/// Whether a reload was asked for since the last call. Several SIGHUPs
/// before the next call make one reload.
pub fn takeReload() bool {
    return reload_count.swap(0, .monotonic) != 0;
}

test "a raised SIGHUP is seen once" {
    if (!supported) return error.SkipZigTest;
    var old: [3]posix.Sigaction = undefined;
    for ([_]posix.SIG{ .TERM, .INT, .HUP }, &old) |sig, *o| posix.sigaction(sig, null, o);
    defer for ([_]posix.SIG{ .TERM, .INT, .HUP }, &old) |sig, *o| posix.sigaction(sig, o, null);
    install();
    _ = takeReload();
    try posix.raise(.HUP);
    try std.testing.expect(takeReload());
    try std.testing.expect(!takeReload());
}
