//! When to log that connections can't be accepted: a line as it starts, and
//! one once it is over, however often it is tried in between.

const std = @import("std");
const Io = std.Io;
const nowMs = @import("watchdog.zig").nowMs;
const storm = @import("storm.zig");

/// Out of descriptors, each connection that ends lets one more in, and the
/// next try fails again: only a time without failures is the end.
const quiet_ms = 5000;

/// One accept loop's. It tries again after a failure, until it works.
pub const Outage = struct {
    /// The first and the last failure (awake clock); none now if null.
    first: ?i64 = null,
    last: i64 = 0,
    failures: u64 = 0,

    pub fn failed(o: *Outage, io: Io, what: []const u8, port: u16, err: anyerror) void {
        if (o.fail(nowMs(io))) std.debug.print("burrow: {s} {d}: accept: {s}; trying again until it works\n", .{ what, port, @errorName(err) });
    }

    /// A connection was accepted.
    pub fn worked(o: *Outage, io: Io, what: []const u8, port: u16) void {
        if (o.first == null) return;
        const e = o.end(nowMs(io)) orelse return;
        std.debug.print("burrow: {s} {d}: accepting again, after {d} failed tries in {d} ms\n", .{ what, port, e.failures, e.ms });
    }

    /// Whether to say so: each one, without a limit on messages.
    fn fail(o: *Outage, now: i64) bool {
        o.last = now;
        o.failures += 1;
        if (o.first != null) return storm.burst.load(.monotonic) == 0;
        o.first = now;
        return true;
    }

    /// What it was, if it is over.
    fn end(o: *Outage, now: i64) ?struct { failures: u64, ms: i64 } {
        const first = o.first orelse return null;
        if (now - o.last < quiet_ms) return null;
        defer o.* = .{};
        return .{ .failures = o.failures, .ms = o.last - first };
    }
};

test "said as it starts and once it is over, not each time one gets in" {
    const expect = std.testing.expect;
    var o: Outage = .{};
    try expect(o.end(0) == null);
    try expect(o.fail(1000));
    try expect(!o.fail(1100));
    // One gets in, and the next does not.
    try expect(o.end(1150) == null);
    try expect(!o.fail(1200));
    try expect(o.end(1200 + quiet_ms - 1) == null);
    const e = o.end(1200 + quiet_ms).?;
    try std.testing.expectEqual(3, e.failures);
    try std.testing.expectEqual(200, e.ms);
    try expect(o.end(9000) == null);
    // Another.
    try expect(o.fail(9100));
    try std.testing.expectEqual(1, o.end(20_000).?.failures);
}
