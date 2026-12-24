//! Which parents are down (`parent_down_failures`, docs/connections.md):
//! one that fails so many times in a row is asked last for
//! `parent_down_ms`, then tried with one request. Nothing is ever ruled
//! out: marking a parent down only changes the order.

const std = @import("std");
const cast = @import("cast").cast;

/// The control of tools/check-down.sh for the single trying request: with
/// it, every request may try a parent whose time is up
/// (BURROW_TEST_DOWN_ALL_TRY).
pub var test_all_try: bool = false;
/// And for asking parents that are down when no other is left: with it,
/// none is asked (BURROW_TEST_DOWN_NO_LAST_RESORT).
pub var test_no_last_resort: bool = false;

/// burrow.zon's `parent_down_failures` and `parent_down_ms`.
pub const Limits = struct {
    /// Failures in a row that mark a parent down; 0: none do.
    failures: u32 = 0,
    ms: u32 = 0,

    pub fn on(l: Limits) bool {
        return l.failures != 0;
    }
};

/// What is known of one parent: a scheme, host and port, and the proxy it is
/// asked through. Shared by every rule that names it, and kept across
/// reloads. Times are the awake clock's, in ms.
pub const State = struct {
    /// Failures since it last answered.
    failures: std.atomic.Value(u32) = .init(0),
    /// When it last answered.
    answered_ms: std.atomic.Value(i64) = .init(std.math.minInt(i64)),
    /// 0 while up; else when it may be tried again.
    down_until: std.atomic.Value(i64) = .init(0),
    /// Times it was marked down.
    marked: std.atomic.Value(u64) = .init(0),

    pub fn isDown(s: *const State) bool {
        return s.down_until.load(.monotonic) != 0;
    }

    /// It answered, whatever the status. True if it was down until now.
    pub fn answered(s: *State, now: i64) bool {
        // Written only when they change: every miss comes here.
        if (s.answered_ms.load(.monotonic) < now) s.answered_ms.store(now, .monotonic);
        if (s.failures.load(.monotonic) != 0) s.failures.store(0, .monotonic);
        if (s.down_until.load(.monotonic) == 0) return false;
        return s.down_until.swap(0, .monotonic) != 0;
    }

    /// A request sent at `asked` failed. True if that marked it down.
    pub fn failed(s: *State, l: Limits, asked: i64, now: i64) bool {
        // It has answered another since: slow for this one, not gone.
        if (asked < s.answered_ms.load(.monotonic)) return false;
        const until = @max(1, now + l.ms);
        const n = s.failures.fetchAdd(1, .monotonic) +| 1;
        const was = s.down_until.load(.monotonic);
        if (was != 0) {
            // Still down. (Unless it just answered.)
            if (!test_all_try) _ = s.down_until.cmpxchgStrong(was, until, .monotonic, .monotonic);
            return false;
        }
        if (n < l.failures) return false;
        if (s.down_until.cmpxchgStrong(0, until, .monotonic, .monotonic) != null) return false;
        _ = s.marked.fetchAdd(1, .monotonic);
        return true;
    }

    /// Whether a request may try it, its time being up: one a period, so
    /// one that never reports back holds nothing up. `patient` waits a
    /// period more for another request to do it.
    fn claim(s: *State, l: Limits, now: i64, patient: bool) bool {
        const until = s.down_until.load(.monotonic);
        const from = if (patient) until + l.ms else until;
        if (until == 0 or now < from) return false;
        if (test_all_try) return true;
        return s.down_until.cmpxchgStrong(until, @max(1, now + l.ms), .monotonic, .monotonic) == null;
    }
};

/// Whether a request that failed so says its parent may be gone: no
/// connection, or no answer on it. What a setting is wrong for (a protocol
/// or a proxy's password), and what burrow itself stopped, do not.
pub fn counts(err: anyerror) bool {
    return switch (err) {
        error.ConnectFailed, error.ConnectTimeout, error.TlsFailed, error.HeaderTimeout, error.Timeout, error.ParentFailed => true,
        else => false,
    };
}

/// Who may try a parent whose time is up.
pub const Trying = enum {
    /// Not this request: it has tried one.
    no,
    /// It could not be sent again if that fails (RFC 9110 §9.2.2), so only
    /// if no other request has come along.
    patient,
    yes,
};

pub const Choice = struct {
    index: usize,
    /// It is down, and this request is the one to try it.
    trying: bool = false,
};

/// The parent to ask next: the first by rank that this request has not
/// asked and that is up, else the first it has not asked. With every one
/// asked, again from the start. So with none down, simply by rank.
///
/// `asked` has an entry for each parent; `ranks.at(rank)` is the index of
/// the parent ranked so, and `ranks.state(index)` its state. Null only
/// under `test_no_last_resort`.
pub fn next(asked: []bool, l: Limits, now: i64, trying: Trying, ranks: anytype) ?Choice {
    while (true) {
        for (0..asked.len) |rank| {
            const i = ranks.at(rank);
            if (asked[i]) continue;
            const s: *State = ranks.state(i);
            const try_it = s.isDown() and trying != .no and s.claim(l, now, trying == .patient);
            if (s.isDown() and !try_it) continue;
            asked[i] = true;
            return .{ .index = i, .trying = try_it };
        }
        if (test_no_last_resort) return null;
        for (0..asked.len) |rank| {
            const i = ranks.at(rank);
            if (asked[i]) continue;
            asked[i] = true;
            return .{ .index = i };
        }
        // Rank 0 is there to be asked now, so this ends.
        @memset(asked, false);
    }
}

/// What a parent's state is kept under: its URL's scheme, host and port,
/// and its proxy's `host:port` (`""` for none).
pub fn name(arena: std.mem.Allocator, url: []const u8, proxy: []const u8) error{OutOfMemory}![]const u8 {
    const via = if (proxy.len == 0) "" else " via ";
    const sep = std.mem.indexOf(u8, url, "://") orelse return std.mem.concat(arena, u8, &.{ url, via, proxy });
    var host = url[sep + 3 ..];
    host = host[0 .. std.mem.indexOfAny(u8, host, "/?#") orelse host.len];
    if (std.mem.lastIndexOfScalar(u8, host, '@')) |i| host = host[i + 1 ..];
    const scheme = url[0..sep];
    const own = if (std.ascii.eqlIgnoreCase(scheme, "https")) ":443" else ":80";
    const colon = std.mem.lastIndexOfScalar(u8, host, ':');
    const has_port = if (colon) |c| std.mem.indexOfScalar(u8, host[c..], ']') == null else false;
    const out = try std.mem.concat(arena, u8, &.{ scheme, "://", host, if (has_port) "" else own, via, proxy });
    return std.ascii.lowerString(out, out);
}

const testing = std.testing;

const limits: Limits = .{ .failures = 3, .ms = 1000 };

test "down after failures in a row, tried by one request, up again when it answers" {
    var s: State = .{};
    try testing.expect(!s.failed(limits, 10, 11));
    try testing.expect(!s.failed(limits, 12, 13));
    // An answer in between: not in a row.
    try testing.expect(!s.answered(14));
    try testing.expect(!s.failed(limits, 15, 16));
    try testing.expect(!s.failed(limits, 17, 18));
    try testing.expect(!s.isDown());
    try testing.expect(s.failed(limits, 19, 20));
    try testing.expect(s.isDown());
    // Marked once, however many more fail.
    try testing.expect(!s.failed(limits, 19, 20));
    try testing.expectEqual(cast(u64, 1), s.marked.load(.monotonic));

    try testing.expect(!s.claim(limits, 1019, false));
    try testing.expect(s.claim(limits, 1020, false));
    try testing.expect(!s.claim(limits, 1020, false));
    // That one failed: another period.
    try testing.expect(!s.failed(limits, 1020, 1500));
    try testing.expect(!s.claim(limits, 2499, false));
    try testing.expect(s.claim(limits, 2500, false));
    // That one never came back: the next period has another.
    try testing.expect(!s.claim(limits, 3499, false));
    // A request that can't go again leaves it a period longer.
    try testing.expect(!s.claim(limits, 3500, true));
    try testing.expect(!s.claim(limits, 4499, true));
    try testing.expect(s.claim(limits, 4500, true));
    try testing.expect(s.answered(4600));
    try testing.expect(!s.isDown());
    try testing.expect(!s.answered(4700));
    // From nothing again.
    try testing.expect(!s.failed(limits, 4800, 4801));
    try testing.expect(!s.failed(limits, 4800, 4801));
    try testing.expect(s.failed(limits, 4800, 4801));
}

test "a request sent before the last answer counts for nothing" {
    var s: State = .{};
    _ = s.answered(100);
    for (0..10) |_| try testing.expect(!s.failed(limits, 99, 200));
    try testing.expect(!s.isDown());
    // Control: sent since.
    for (0..2) |_| try testing.expect(!s.failed(limits, 100, 200));
    try testing.expect(s.failed(limits, 100, 200));
}

const TestRanks = struct {
    order: []const usize,
    states: []State,

    fn at(t: TestRanks, rank: usize) usize {
        return t.order[rank % t.order.len];
    }
    fn state(t: TestRanks, i: usize) *State {
        return &t.states[i];
    }
};

test "the order: by rank, those that are down last" {
    var states: [4]State = @splat(.{});
    const ranks: TestRanks = .{ .order = &.{ 2, 0, 3, 1 }, .states = &states };
    var asked: [4]bool = @splat(false);
    // None down: by rank, and round again.
    for ([_]usize{ 2, 0, 3, 1, 2, 0 }) |want| try testing.expectEqual(want, next(&asked, limits, 0, .yes, ranks).?.index);

    states[2].down_until.store(500, .monotonic);
    states[3].down_until.store(500, .monotonic);
    asked = @splat(false);
    for ([_]usize{ 0, 1, 2, 3, 0 }) |want| {
        const c = next(&asked, limits, 499, .yes, ranks).?;
        try testing.expectEqual(want, c.index);
        try testing.expect(!c.trying);
    }
    // Its time is up: in its place again, for one request.
    asked = @splat(false);
    const c = next(&asked, limits, 500, .yes, ranks).?;
    try testing.expectEqual(cast(usize, 2), c.index);
    try testing.expect(c.trying);
    asked = @splat(false);
    try testing.expectEqual(cast(usize, 0), next(&asked, limits, 500, .no, ranks).?.index);
    asked = @splat(false);
    try testing.expectEqual(cast(usize, 0), next(&asked, limits, 500, .patient, ranks).?.index);

    // All down: by rank.
    for (&states) |*s| s.down_until.store(5000, .monotonic);
    asked = @splat(false);
    for ([_]usize{ 2, 0, 3, 1, 2 }) |want| try testing.expectEqual(want, next(&asked, limits, 600, .yes, ranks).?.index);
}

test "a parent no rank leads to (weight 0 on the ring) is never asked" {
    var states: [3]State = @splat(.{});
    const ranks: TestRanks = .{ .order = &.{ 1, 0 }, .states = &states };
    var asked: [3]bool = @splat(false);
    for ([_]usize{ 1, 0, 1, 0 }) |want| try testing.expectEqual(want, next(&asked, limits, 0, .yes, ranks).?.index);
}

test "what counts" {
    try testing.expect(counts(error.ConnectFailed) and counts(error.TlsFailed) and counts(error.HeaderTimeout) and counts(error.ParentFailed));
    try testing.expect(!counts(error.ProtocolMismatch) and !counts(error.ProxyAuthRequired) and !counts(error.Canceled) and !counts(error.OutOfMemory));
}

test "one name for a parent, however its URL is written" {
    var a: std.heap.ArenaAllocator = .init(testing.allocator);
    defer a.deinit();
    const cases = [_][3][]const u8{
        .{ "http://a.test", "", "http://a.test:80" },
        .{ "HTTP://A.test:80/x/y?z", "", "http://a.test:80" },
        .{ "https://a.test/", "", "https://a.test:443" },
        .{ "http://u:p@a.test:8080/", "m1:3128", "http://a.test:8080 via m1:3128" },
        .{ "http://[::1]/a:b", "", "http://[::1]:80" },
        .{ "http://[::1]:81", "", "http://[::1]:81" },
    };
    for (cases) |c| try testing.expectEqualStrings(c[2], try name(a.allocator(), c[0], c[1]));
}
