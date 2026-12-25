//! Which parents are down (`parent_down_failures`, docs/connections.md):
//! one that fails so many times in a row is asked last for
//! `parent_down_ms`, then tried with one request. Nothing is ever ruled
//! out: marking a parent down only changes the order.
//!
//! Health checks (`checks.zig`) have a say of their own: a parent is down
//! while either says so.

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

    /// It has health checks: they try it when it is down, no request does.
    checked: std.atomic.Value(bool) = .init(false),
    /// They say it is down (if `checked`), whatever requests find.
    check_down: std.atomic.Value(bool) = .init(false),
    /// Checks in a row that failed, or that passed: one of them is 0.
    check_failures: std.atomic.Value(u32) = .init(0),
    check_passes: std.atomic.Value(u32) = .init(0),
    /// One is under way.
    checking: std.atomic.Value(bool) = .init(false),
    /// When the next is due: the checker's alone.
    next_check_ms: i64 = 0,
    checks: std.atomic.Value(u64) = .init(0),
    checks_failed: std.atomic.Value(u64) = .init(0),

    pub fn isDown(s: *const State) bool {
        return s.checksSayDown() or s.down_until.load(.monotonic) != 0;
    }

    /// As `isDown`, but one that requests marked before a reload turned that
    /// off is not.
    fn isDownBy(s: *const State, l: Limits) bool {
        return s.checksSayDown() or (l.on() and s.down_until.load(.monotonic) != 0);
    }

    fn checksSayDown(s: *const State) bool {
        return s.check_down.load(.monotonic) and s.checked.load(.monotonic);
    }

    /// Checks start, as from a parent that is up.
    pub fn startChecks(s: *State) void {
        s.check_down.store(false, .monotonic);
        s.check_failures.store(0, .monotonic);
        s.check_passes.store(0, .monotonic);
        s.checked.store(true, .monotonic);
    }

    /// No more checks: what they said no longer counts.
    pub fn endChecks(s: *State) void {
        s.checked.store(false, .monotonic);
    }

    /// A check failed. True if the parent was up until now, and with
    /// `needed` in a row is down.
    pub fn checkFailed(s: *State, l: Limits, needed: u32) bool {
        s.check_passes.store(0, .monotonic);
        const n = s.check_failures.load(.monotonic) +| 1;
        s.check_failures.store(n, .monotonic);
        if (n < needed) return false;
        const was = s.isDownBy(l);
        s.check_down.store(true, .monotonic);
        if (was or !s.checked.load(.monotonic)) return false;
        _ = s.marked.fetchAdd(1, .monotonic);
        return true;
    }

    /// A check passed. True if the parent was down until now, and with
    /// `needed` in a row is up.
    ///
    /// It says nothing of what requests find, so it leaves their failures
    /// alone. One they marked down stays so until its time is up; then the
    /// next that fails marks it again.
    pub fn checkPassed(s: *State, l: Limits, needed: u32, now: i64) bool {
        s.check_failures.store(0, .monotonic);
        const n = s.check_passes.load(.monotonic) +| 1;
        s.check_passes.store(n, .monotonic);
        if (n < needed) return false;
        const was = s.isDownBy(l);
        s.check_down.store(false, .monotonic);
        const until = s.down_until.load(.monotonic);
        if (l.on() and until != 0 and until <= now) {
            // Those sent before now that are still to fail are of the time
            // it was down (`failed`).
            if (s.answered_ms.load(.monotonic) < now) s.answered_ms.store(now, .monotonic);
            s.failures.store(l.failures - 1, .monotonic);
            _ = s.down_until.cmpxchgStrong(until, 0, .monotonic, .monotonic);
        }
        return was and !s.isDownBy(l);
    }

    /// It answered, not with one of `down_codes`. True if it was down until now.
    pub fn answered(s: *State, now: i64) bool {
        // Written only when they change: every miss comes here.
        if (s.answered_ms.load(.monotonic) < now) s.answered_ms.store(now, .monotonic);
        if (s.failures.load(.monotonic) != 0) s.failures.store(0, .monotonic);
        if (s.down_until.load(.monotonic) == 0) return false;
        return s.down_until.swap(0, .monotonic) != 0 and !s.checksSayDown();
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
        if (s.checksSayDown()) return false;
        _ = s.marked.fetchAdd(1, .monotonic);
        return true;
    }

    /// Whether a request may try it, its time being up: one a period, so
    /// one that never reports back holds nothing up. `patient` waits a
    /// period more for another request to do it.
    fn claim(s: *State, l: Limits, now: i64, patient: bool) bool {
        const until = s.down_until.load(.monotonic);
        if (s.checked.load(.monotonic) or !due(until, l, now, patient)) return false;
        if (test_all_try) return true;
        return s.down_until.cmpxchgStrong(until, @max(1, now + l.ms), .monotonic, .monotonic) == null;
    }
};

/// Whether a parent down until `until` may be tried (`State.claim`).
fn due(until: i64, l: Limits, now: i64, patient: bool) bool {
    return until != 0 and (if (patient) until + l.ms else until) <= now;
}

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

/// A group of a rule's parents: where they are among all of the rule's, and
/// how many of them its ranks lead to (a parent of weight 0 has none on the
/// ring).
pub const Span = struct { first: usize, len: usize, reach: usize };

/// Which of a rule's parents one request has asked, and so which is next.
///
/// `ranks` is what it chooses from: `ranks.count()` groups, at least one,
/// `ranks.span(group)` each, `ranks.at(group, rank)` the index of the parent
/// ranked so in a group, and `ranks.state(index)` its state.
pub const Asking = struct {
    /// For each parent.
    asked: []bool,
    /// Go on to the next group after each, not once a group is used up.
    alternate: bool = false,
    /// The group last asked.
    last: ?usize = null,

    /// The next one: of the first group with a parent that is up and not
    /// asked yet, the first such by rank. With none in any group, the same
    /// among those that are down. With every one asked, again from the
    /// start. So with none down, simply by group and rank.
    ///
    /// Null only under `test_no_last_resort`.
    pub fn next(a: *Asking, l: Limits, now: i64, trying: Trying, ranks: anytype) ?Choice {
        while (true) {
            if (a.pick(l, now, trying, ranks, false)) |c| return c;
            if (test_no_last_resort) return null;
            if (a.pick(l, now, trying, ranks, true)) |c| return c;
            // Rank 0 is there to be asked now, so this ends.
            @memset(a.asked, false);
            a.last = null;
        }
    }

    fn pick(a: *Asking, l: Limits, now: i64, trying: Trying, ranks: anytype, down_too: bool) ?Choice {
        const n = ranks.count();
        const from = if (a.alternate) (if (a.last) |g| g + 1 else 0) else 0;
        for (0..n) |k| {
            const g = (from + k) % n;
            const span: Span = ranks.span(g);
            // Ranks take hashing, so not for a group that is all down.
            if (!a.any(l, now, trying, ranks, down_too, span)) continue;
            for (0..span.reach) |rank| {
                const i = ranks.at(g, rank);
                if (a.asked[i]) continue;
                const s: *State = ranks.state(i);
                const down = !down_too and s.isDownBy(l);
                const try_it = down and trying != .no and s.claim(l, now, trying == .patient);
                if (down and !try_it) continue;
                a.asked[i] = true;
                a.last = g;
                return .{ .index = i, .trying = try_it };
            }
        }
        return null;
    }

    /// Whether `span` may have one for `pick`.
    fn any(a: *const Asking, l: Limits, now: i64, trying: Trying, ranks: anytype, down_too: bool, span: Span) bool {
        for (span.first..span.first + span.len) |i| {
            if (a.asked[i]) continue;
            if (down_too) return true;
            const s: *const State = ranks.state(i);
            if (!s.isDownBy(l)) return true;
            if (trying != .no and !s.checked.load(.monotonic) and due(s.down_until.load(.monotonic), l, now, trying == .patient)) return true;
        }
        return false;
    }
};

/// A parent's URL without its path: scheme, host and port as written.
pub fn origin(url: []const u8) []const u8 {
    const sep = std.mem.indexOf(u8, url, "://") orelse return url;
    return url[0 .. std.mem.indexOfAnyPos(u8, url, sep + 3, "/?#") orelse url.len];
}

/// What a parent's state is kept under: its URL's scheme, host and port,
/// and its proxy's `host:port` (`""` for none).
pub fn name(arena: std.mem.Allocator, url: []const u8, proxy: []const u8) error{OutOfMemory}![]const u8 {
    const via = if (proxy.len == 0) "" else " via ";
    const sep = std.mem.indexOf(u8, url, "://") orelse return std.mem.concat(arena, u8, &.{ url, via, proxy });
    var host = origin(url)[sep + 3 ..];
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

test "health checks: down after so many failed, up after so many passed" {
    // With requests marking parents too, and without.
    for ([_]Limits{ limits, .{} }) |l| {
        var s: State = .{};
        s.startChecks();
        try testing.expect(!s.checkFailed(l, 2));
        try testing.expect(!s.checkPassed(l, 2, 1));
        // Not in a row.
        try testing.expect(!s.checkFailed(l, 2));
        try testing.expect(!s.isDownBy(l));
        try testing.expect(s.checkFailed(l, 2));
        try testing.expect(s.isDownBy(l) and s.isDown());
        try testing.expect(!s.checkFailed(l, 2));
        try testing.expectEqual(cast(u64, 1), s.marked.load(.monotonic));
        // Whatever it answers requests; and none tries it, however long.
        try testing.expect(!s.answered(5));
        try testing.expect(s.isDownBy(l));
        try testing.expect(!s.claim(l, 1 << 40, false));
        try testing.expect(!s.checkPassed(l, 2, 6));
        try testing.expect(s.checkPassed(l, 2, 7));
        try testing.expect(!s.isDown());
        try testing.expect(!s.checkPassed(l, 2, 8));

        // Checks taken away by a reload: what they said goes with them, and
        // one still under way then changes nothing.
        try testing.expect(!s.checkFailed(l, 2) and s.checkFailed(l, 2));
        s.endChecks();
        try testing.expect(!s.isDown());
        try testing.expect(!s.checkFailed(l, 2));
        try testing.expect(!s.isDown());
        s.startChecks();
        try testing.expect(!s.isDown());
    }
}

test "health checks that pass, of a parent requests fail on" {
    var s: State = .{};
    s.startChecks();
    // They do not start the count of failures again...
    for (0..2) |_| {
        try testing.expect(!s.failed(limits, 10, 11));
        try testing.expect(!s.checkPassed(limits, 1, 12));
    }
    try testing.expect(s.failed(limits, 10, 20));
    // ...nor bring it back before its time is up. No request tries it then.
    try testing.expect(!s.checkPassed(limits, 1, 1019));
    try testing.expect(s.isDown());
    try testing.expect(!s.claim(limits, 1020, false));
    try testing.expect(s.checkPassed(limits, 1, 1020));
    try testing.expect(!s.isDown());
    // One sent before that says nothing new; one more after it is enough...
    try testing.expect(!s.failed(limits, 1019, 1025));
    try testing.expect(s.failed(limits, 1030, 1031));
    try testing.expect(s.checkPassed(limits, 1, 2031));
    // ...unless it answers a request.
    try testing.expect(!s.answered(2040));
    try testing.expect(!s.failed(limits, 2050, 2051));

    // Down by both: said once, and up when neither says so.
    var b: State = .{};
    b.startChecks();
    try testing.expect(b.checkFailed(limits, 1));
    for (0..3) |_| try testing.expect(!b.failed(limits, 10, 20));
    try testing.expectEqual(cast(u64, 1), b.marked.load(.monotonic));
    try testing.expect(!b.checkPassed(limits, 1, 30));
    try testing.expect(b.isDown());
    try testing.expect(b.checkPassed(limits, 1, 1020));
}

/// Groups of parents, each group's `order` the indexes by rank.
const TestRanks = struct {
    order: []const []const usize,
    spans: []const Span,
    states: []State,

    fn count(t: TestRanks) usize {
        return t.spans.len;
    }
    fn span(t: TestRanks, g: usize) Span {
        return t.spans[g];
    }
    fn at(t: TestRanks, g: usize, rank: usize) usize {
        return t.order[g][rank % t.order[g].len];
    }
    fn state(t: TestRanks, i: usize) *State {
        return &t.states[i];
    }

    fn expect(t: TestRanks, a: *Asking, now: i64, trying: Trying, want: []const usize) !void {
        for (want) |w| {
            const c = a.next(limits, now, trying, t).?;
            try testing.expectEqual(w, c.index);
            try testing.expect(!c.trying);
        }
    }
};

test "the order: by rank, those that are down last" {
    var states: [4]State = @splat(.{});
    const ranks: TestRanks = .{ .order = &.{&.{ 2, 0, 3, 1 }}, .spans = &.{.{ .first = 0, .len = 4, .reach = 4 }}, .states = &states };
    var asked: [4]bool = @splat(false);
    // None down: by rank, and round again. The same whichever way it goes on
    // to other groups, as there are none.
    for ([_]bool{ false, true }) |alternate| {
        asked = @splat(false);
        var a: Asking = .{ .asked = &asked, .alternate = alternate };
        try ranks.expect(&a, 0, .yes, &.{ 2, 0, 3, 1, 2, 0 });
    }

    states[2].down_until.store(500, .monotonic);
    states[3].down_until.store(500, .monotonic);
    asked = @splat(false);
    var a: Asking = .{ .asked = &asked };
    try ranks.expect(&a, 499, .yes, &.{ 0, 1, 2, 3, 0 });
    // With the limits off, none is.
    asked = @splat(false);
    for ([_]usize{ 2, 0, 3, 1 }) |want| try testing.expectEqual(want, a.next(.{}, 499, .yes, ranks).?.index);
    // Its time is up: in its place again, for one request.
    asked = @splat(false);
    const c = a.next(limits, 500, .yes, ranks).?;
    try testing.expectEqual(cast(usize, 2), c.index);
    try testing.expect(c.trying);
    asked = @splat(false);
    try ranks.expect(&a, 500, .no, &.{0});
    asked = @splat(false);
    try ranks.expect(&a, 500, .patient, &.{0});

    // All down: by rank.
    for (&states) |*s| s.down_until.store(5000, .monotonic);
    asked = @splat(false);
    try ranks.expect(&a, 600, .yes, &.{ 2, 0, 3, 1, 2 });
}

test "groups: one used up first, or the next each time; those with none up passed over" {
    var states: [6]State = @splat(.{});
    // Three parents, then one, then two.
    const ranks: TestRanks = .{
        .order = &.{ &.{ 1, 2, 0 }, &.{3}, &.{ 5, 4 } },
        .spans = &.{ .{ .first = 0, .len = 3, .reach = 3 }, .{ .first = 3, .len = 1, .reach = 1 }, .{ .first = 4, .len = 2, .reach = 2 } },
        .states = &states,
    };
    const Case = struct { down: []const usize, same: []const usize, alternate: []const usize };
    for ([_]Case{
        // Each parent once, then again from the start.
        .{ .down = &.{}, .same = &.{ 1, 2, 0, 3, 5, 4, 1, 2 }, .alternate = &.{ 1, 3, 5, 2, 4, 0, 1, 3 } },
        // One down: the others of its group have its requests, either way.
        .{ .down = &.{1}, .same = &.{ 2, 0, 3, 5, 4, 1, 2 }, .alternate = &.{ 2, 3, 5, 0, 4, 1, 2 } },
        // The whole first group.
        .{ .down = &.{ 0, 1, 2 }, .same = &.{ 3, 5, 4, 1, 2, 0, 3 }, .alternate = &.{ 3, 5, 4, 1, 2, 0, 3 } },
        .{ .down = &.{ 0, 1, 2, 3 }, .same = &.{ 5, 4, 1, 2, 0, 3, 5 }, .alternate = &.{ 5, 4, 1, 3, 2, 0, 5 } },
        // Every one: as if none were.
        .{ .down = &.{ 0, 1, 2, 3, 4, 5 }, .same = &.{ 1, 2, 0, 3, 5, 4, 1 }, .alternate = &.{ 1, 3, 5, 2, 4, 0, 1 } },
    }) |case| {
        for (&states) |*s| s.* = .{};
        for (case.down) |i| states[i].down_until.store(500, .monotonic);
        for ([_]bool{ false, true }) |alternate| {
            var asked: [6]bool = @splat(false);
            var a: Asking = .{ .asked = &asked, .alternate = alternate };
            try ranks.expect(&a, 100, .yes, if (alternate) case.alternate else case.same);
        }
    }
    // The first group down and its time up: one request tries it, though
    // another group is up, and goes on from there if it fails.
    for (&states) |*s| s.* = .{};
    for (0..3) |i| states[i].down_until.store(500, .monotonic);
    var asked: [6]bool = @splat(false);
    var a: Asking = .{ .asked = &asked };
    const c = a.next(limits, 500, .yes, ranks).?;
    try testing.expect(c.trying and c.index == 1);
    try ranks.expect(&a, 500, .no, &.{ 3, 5, 4, 2, 0 });
}

test "the order with a parent its checks say is down" {
    var states: [3]State = @splat(.{});
    const ranks: TestRanks = .{ .order = &.{&.{ 2, 0, 1 }}, .spans = &.{.{ .first = 0, .len = 3, .reach = 3 }}, .states = &states };
    states[2].startChecks();
    _ = states[2].checkFailed(.{}, 1);
    // Without `parent_down_failures` too; and last, not never.
    for ([_]Limits{ limits, .{} }) |l| {
        var asked: [3]bool = @splat(false);
        var a: Asking = .{ .asked = &asked };
        for ([_]usize{ 0, 1, 2, 0 }) |want| {
            const c = a.next(l, 1 << 40, .yes, ranks).?;
            try testing.expectEqual(want, c.index);
            try testing.expect(!c.trying);
        }
    }
}

test "a parent no rank leads to (weight 0 on the ring) is never asked" {
    var states: [3]State = @splat(.{});
    const ranks: TestRanks = .{ .order = &.{&.{ 1, 0 }}, .spans = &.{.{ .first = 0, .len = 3, .reach = 2 }}, .states = &states };
    var asked: [3]bool = @splat(false);
    var a: Asking = .{ .asked = &asked };
    try ranks.expect(&a, 0, .yes, &.{ 1, 0, 1, 0 });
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
