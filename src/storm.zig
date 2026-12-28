//! burrow's own messages, kept from flooding stderr. Those that a request,
//! a connection or an object can cause go through here: of each kind, so
//! many lines in 10 s (`log_burst`), and then one line for all the others.
//! What happens once, or as someone asks for it (a start, a reload, a
//! parent going down), is printed as it is.
//!
//! A kind is a message's format, never what is in it: that comes from
//! clients and parents, and would be another way to use up memory.

const std = @import("std");
const cast = @import("cast").cast;

const window_ms = 10_000;

/// Lines of each kind in a window; 0 for no limit
/// (`config.Config.log_burst`).
pub var burst: std.atomic.Value(u32) = .init(10);

/// The kinds that have left a line out, ever: for `flush`.
var noisy: std.atomic.Value(?*Kind) = .init(null);

/// `std.debug.print`, within the limit.
pub fn print(comptime fmt: []const u8, args: anytype) void {
    if (allows(fmt)) std.debug.print(fmt, args);
}

/// Whether one more message of the kind `fmt` may be printed; otherwise it
/// is counted.
pub fn allows(comptime fmt: []const u8) bool {
    const S = struct {
        var kind: Kind = .{ .text = plain(fmt) };
    };
    const now = nowMs();
    if (S.kind.roll(now)) |left| S.kind.say(left);
    if (S.kind.take(burst.load(.monotonic))) return true;
    if (!S.kind.listed.swap(true, .acq_rel)) {
        S.kind.next = noisy.load(.monotonic);
        while (noisy.cmpxchgWeak(S.kind.next, &S.kind, .release, .monotonic)) |other| S.kind.next = other;
    }
    return false;
}

/// Says what was left out of the windows that have passed, or, as burrow
/// ends (`all`), of any. Called several times a second.
pub fn flush(all: bool) void {
    var it = noisy.load(.acquire);
    if (it == null) return;
    const now = nowMs();
    while (it) |k| : (it = k.next) {
        if (k.left_out.load(.monotonic) == 0) continue;
        if (if (all) k.close(now) else k.roll(now)) |left| k.say(left);
    }
}

/// For `std.log` (`std.Options.logFn`): the messages of std's own code.
pub fn logFn(comptime level: std.log.Level, comptime scope: @EnumLiteral(), comptime fmt: []const u8, args: anytype) void {
    print("burrow: " ++ @tagName(scope) ++ ": " ++ comptime level.asText() ++ ": " ++ fmt ++ "\n", args);
}

const Left = struct { lines: u64, ms: i64 };

const Kind = struct {
    text: []const u8,
    /// When its window began (awake clock).
    since: std.atomic.Value(i64) = .init(std.math.minInt(i64) / 2),
    said: std.atomic.Value(u64) = .init(0),
    left_out: std.atomic.Value(u64) = .init(0),
    listed: std.atomic.Value(bool) = .init(false),
    next: ?*Kind = null,

    /// A line in this window, unless it has had `limit` (0 for none).
    fn take(k: *Kind, limit: u32) bool {
        if (limit == 0 or k.said.fetchAdd(1, .monotonic) < limit) return true;
        _ = k.left_out.fetchAdd(1, .monotonic);
        return false;
    }

    /// Begins another window once this one has passed: what it left out,
    /// if anything, for the one caller that began it.
    fn roll(k: *Kind, now: i64) ?Left {
        if (now - k.since.load(.monotonic) < window_ms) return null;
        return k.close(now);
    }

    fn close(k: *Kind, now: i64) ?Left {
        const since = k.since.load(.monotonic);
        // A line meanwhile may count for either window.
        if (k.since.cmpxchgStrong(since, now, .monotonic, .monotonic) != null) return null;
        k.said.store(0, .monotonic);
        const n = k.left_out.swap(0, .monotonic);
        return if (n == 0) null else .{ .lines = n, .ms = now - since };
    }

    fn say(k: *const Kind, left: Left) void {
        std.debug.print("burrow: {d} more in {d} s, not logged, like: {s}\n", .{ left.lines, @divTrunc(left.ms + 999, 1000), k.text });
    }
};

/// A format as a reader would like it: `...` for each value, without
/// `burrow: ` and the end of the line.
fn plain(comptime fmt: []const u8) []const u8 {
    comptime {
        @setEvalBranchQuota(10_000);
        const start = if (std.mem.startsWith(u8, fmt, "burrow: ")) "burrow: ".len else 0;
        var out: []const u8 = "";
        var in_value = false;
        for (fmt[start..]) |c| switch (c) {
            '{' => {
                in_value = true;
                out = out ++ "...";
            },
            '}' => in_value = false,
            '\n' => {},
            else => if (!in_value) {
                out = out ++ .{c};
            },
        };
        return out;
    }
}

/// The awake clock, without an `Io`: not every message has one.
fn nowMs() i64 {
    var ts: std.os.linux.timespec = undefined;
    if (std.os.linux.errno(std.os.linux.clock_gettime(.MONOTONIC, &ts)) != .SUCCESS) return 0;
    return cast(i64, ts.sec) * 1000 + @divTrunc(cast(i64, ts.nsec), 1_000_000);
}

const testing = std.testing;

test "so many in a window; the others are counted, and said once" {
    var k: Kind = .{ .text = "x" };
    try testing.expect(k.roll(100_000) == null);
    for (0..3) |_| try testing.expect(k.take(3));
    for (0..5) |_| try testing.expect(!k.take(3));
    try testing.expect(k.roll(100_000 + window_ms - 1) == null);
    // The next window has lines of its own.
    const left = k.roll(100_000 + window_ms).?;
    try testing.expectEqual(5, left.lines);
    try testing.expectEqual(window_ms, left.ms);
    try testing.expect(k.take(3));
    try testing.expect(k.roll(200_000) == null);
    // As burrow ends, a window that has not passed too.
    try testing.expect(k.take(1));
    try testing.expect(!k.take(1));
    try testing.expectEqual(1, k.close(200_100).?.lines);
    try testing.expect(k.close(200_200) == null);
    // No limit.
    for (0..50) |_| try testing.expect(k.take(0));
}

test "a kind is its format" {
    const S = struct {
        fn kind(comptime fmt: []const u8) usize {
            var n: usize = 0;
            for (0..20) |_| n += @intFromBool(allows(fmt));
            return n;
        }
    };
    try testing.expectEqual(10, S.kind("burrow: test: one {s}\n"));
    try testing.expectEqual(10, S.kind("burrow: test: another {s}\n"));
    try testing.expectEqual(0, S.kind("burrow: test: one {s}\n"));
}

test plain {
    try testing.expectEqualStrings("parent error for ... ...: ...", comptime plain("burrow: parent error for {s} {s}: {s}\n"));
    try testing.expectEqualStrings("reading ... bytes", comptime plain("reading {x:0>8} bytes"));
}
