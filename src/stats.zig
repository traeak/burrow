//! Counters for the stats endpoint: requests by cache result and status
//! class, and parent attempts and errors per parent. All count since
//! start; rates come from two readings and `uptime_s`.

const std = @import("std");
const cast = @import("cast").cast;
const Io = std.Io;
const remap = @import("remap.zig");
const health = @import("health.zig");
const log_socket = @import("access_log_socket.zig");

const Counter = std.atomic.Value(u64);

/// How a request was answered, as in the access log.
pub const Result = enum { none, mem_hit, mem_revalidated, mem_stale, disk_hit, disk_revalidated, disk_stale, miss, write_through, not_cached, error_response, stats, answered };

/// A response to a Range request (RFC 9110 §14).
pub const RangeResult = enum { single, multipart, not_satisfiable };

/// How a parent request failed.
pub const ParentError = enum {
    connect_failed,
    connect_timeout,
    header_timeout,
    timeout,
    /// A response head longer than burrow takes.
    head_too_long,
    body_too_long,
    bad_response,
    /// A parent configured for HTTP/2 does not speak it (`protocol`).
    protocol_mismatch,
    /// The parent refused the request unprocessed, on every try (HTTP/2).
    unprocessed,
    /// The connection failed after the request was sent, or anything else.
    failed,

    pub fn of(err: anyerror) ParentError {
        return switch (err) {
            error.ConnectFailed => .connect_failed,
            error.ConnectTimeout => .connect_timeout,
            error.HeaderTimeout => .header_timeout,
            error.Timeout => .timeout,
            error.HeadTooLong => .head_too_long,
            error.BodyTooLong => .body_too_long,
            error.BadResponse => .bad_response,
            error.ProtocolMismatch => .protocol_mismatch,
            error.Unprocessed => .unprocessed,
            else => .failed,
        };
    }
};

const n_results = @typeInfo(Result).@"enum".field_names.len;
const n_errors = @typeInfo(ParentError).@"enum".field_names.len;

pub const Parent = struct {
    attempts: Counter = .init(0),
    /// Responses with a 5xx status.
    responses_5xx: Counter = .init(0),
    errors: [n_errors]Counter = @splat(.init(0)),
    /// Downloads another parent broke off that it went on with.
    resumed: Counter = .init(0),
    /// Whether it is down: one for all the rules' entries of the same
    /// host and proxy.
    health: *health.State,
};

/// The counters rules files declare (`burrow.counter("name")`), by name:
/// files that name the same one share it, and it counts across reloads.
/// Never freed before `deinit`.
pub const RuleCounters = struct {
    map: std.StringArrayHashMapUnmanaged(*Counter) = .empty,
    arena: std.heap.ArenaAllocator,
    mutex: Io.Mutex = .init,

    pub fn init(gpa: std.mem.Allocator) RuleCounters {
        return .{ .arena = .init(gpa) };
    }

    pub fn deinit(c: *RuleCounters) void {
        c.arena.deinit();
    }

    /// The counter named `name`, made at its first use.
    pub fn get(c: *RuleCounters, io: Io, name: []const u8) !*Counter {
        c.mutex.lockUncancelable(io);
        defer c.mutex.unlock(io);
        const a = c.arena.allocator();
        const gop = try c.map.getOrPut(a, name);
        if (!gop.found_existing) {
            gop.key_ptr.* = try a.dupe(u8, name);
            gop.value_ptr.* = try a.create(Counter);
            gop.value_ptr.*.* = .init(0);
        }
        return gop.value_ptr.*;
    }

    /// Every counter's value, by name, in `arena`.
    pub fn report(c: *RuleCounters, arena: std.mem.Allocator, io: Io) ![]const NamedCount {
        c.mutex.lockUncancelable(io);
        defer c.mutex.unlock(io);
        const out = try arena.alloc(NamedCount, c.map.count());
        for (c.map.keys(), c.map.values(), out) |k, v, *o| o.* = .{ .name = try arena.dupe(u8, k), .value = v.load(.monotonic) };
        std.mem.sort(NamedCount, out, {}, NamedCount.less);
        return out;
    }
};

pub const NamedCount = struct {
    name: []const u8,
    value: u64,

    fn less(_: void, a: NamedCount, b: NamedCount) bool {
        return std.mem.lessThan(u8, a.name, b.name);
    }
};

pub const Counters = struct {
    started: Io.Clock.Timestamp,
    /// Rules files' own counters.
    rules: RuleCounters,
    results: [n_results]Counter = @splat(.init(0)),
    /// 1xx to 5xx, sent to clients.
    status_classes: [5]Counter = @splat(.init(0)),
    ranges: [3]Counter = @splat(.init(0)),
    /// The access log's socket sinks (`access_log.path` a socket).
    access_log: log_socket.Counters = .{},
    /// The abuse shield's.
    shield: @import("plugins/abuse_shield/abuse_shield.zig").Counters,
    /// Per parent, by rule (name and `from`), URL and proxy, kept across
    /// config reloads so they count since start. Never freed before `deinit`: a parent
    /// dropped by a reload costs its counters until exit.
    parent_map: std.StringHashMapUnmanaged(*Parent) = .empty,
    /// By `health.name`, kept as long.
    health_map: std.StringHashMapUnmanaged(*health.State) = .empty,
    parent_arena: std.heap.ArenaAllocator,
    mutex: Io.Mutex = .init,

    pub fn init(gpa: std.mem.Allocator, io: Io) Counters {
        return .{ .started = .now(io, .awake), .parent_arena = .init(gpa), .rules = .init(gpa), .shield = .init(gpa) };
    }

    pub fn deinit(c: *Counters) void {
        c.parent_arena.deinit();
        c.rules.deinit();
        c.shield.deinit();
    }

    /// The counters for each rule's parents, in the rules' order, in
    /// `arena`: the same ones as before for a rule name, `from`, URL and
    /// proxy (one URL through two proxies is two parents).
    pub fn parentsFor(c: *Counters, arena: std.mem.Allocator, io: Io, rules: []const remap.Rule) ![][]*Parent {
        c.mutex.lockUncancelable(io);
        defer c.mutex.unlock(io);
        const a = c.parent_arena.allocator();
        const out = try arena.alloc([]*Parent, rules.len);
        for (rules, out) |r, *ps| {
            ps.* = try arena.alloc(*Parent, r.to.len);
            for (r.to, ps.*) |to, *p| {
                const key = try std.mem.concat(arena, u8, &.{ r.name, "\x00", r.from, "\x00", to.url, "\x00", if (to.proxy) |x| x.name else "" });
                p.* = c.parent_map.get(key) orelse new: {
                    const made = try a.create(Parent);
                    made.* = .{ .health = try c.healthOf(try health.name(arena, to.url, if (to.proxy) |x| x.name else "")) };
                    try c.parent_map.put(a, try a.dupe(u8, key), made);
                    break :new made;
                };
            }
        }
        return out;
    }

    /// The state kept under `name`. Under the mutex.
    fn healthOf(c: *Counters, name: []const u8) !*health.State {
        if (c.health_map.get(name)) |s| return s;
        const a = c.parent_arena.allocator();
        const s = try a.create(health.State);
        s.* = .{};
        try c.health_map.put(a, try a.dupe(u8, name), s);
        return s;
    }

    /// Counts a 206 or 416.
    pub fn range(c: *Counters, result: RangeResult) void {
        _ = c.ranges[@backingInt(result)].fetchAdd(1, .monotonic);
    }

    /// Counts a finished request (but not the stats endpoint's own).
    pub fn request(c: *Counters, result: Result, status: u16) void {
        if (result == .stats) return;
        _ = c.results[@backingInt(result)].fetchAdd(1, .monotonic);
        if (status >= 100 and status < 600) _ = c.status_classes[status / 100 - 1].fetchAdd(1, .monotonic);
    }

    /// A snapshot, for JSON, allocated in `arena`.
    /// `parents` is from `parentsFor(rules)`.
    pub fn report(c: *Counters, arena: std.mem.Allocator, io: Io, rules: []const remap.Rule, parents_of: []const []*Parent) !Report {
        var requests: ResultCounts = undefined;
        inline for (@typeInfo(ResultCounts).@"struct".field_names) |name|
            @field(requests, name) = c.results[@backingInt(@field(Result, name))].load(.monotonic);
        var statuses: StatusCounts = undefined;
        inline for (@typeInfo(StatusCounts).@"struct".field_names, 0..) |name, i|
            @field(statuses, name) = c.status_classes[i].load(.monotonic);

        var parents: std.ArrayList(ParentReport) = .empty;
        var totals: ErrorCounts = std.mem.zeroes(ErrorCounts);
        for (rules, parents_of) |r, ps| for (r.to, ps) |to, p| {
            var errors: ErrorCounts = undefined;
            inline for (@typeInfo(ErrorCounts).@"struct".field_names) |name| {
                const v = p.errors[@backingInt(@field(ParentError, name))].load(.monotonic);
                @field(errors, name) = v;
                @field(totals, name) += v;
            }
            try parents.append(arena, .{
                .rule = r.name,
                .group = to.group,
                .url = to.url,
                .proxy = if (to.proxy) |x| x.name else "",
                .attempts = p.attempts.load(.monotonic),
                .responses_5xx = p.responses_5xx.load(.monotonic),
                .resumed = p.resumed.load(.monotonic),
                .down = p.health.isDown(),
                .marked_down = p.health.marked.load(.monotonic),
                .health_checks = p.health.checks.load(.monotonic),
                .health_checks_failed = p.health.checks_failed.load(.monotonic),
                .errors = errors,
            });
        };
        return .{
            .uptime_s = @intCast(c.started.untilNow(io).raw.toSeconds()),
            .requests = requests,
            .status = statuses,
            .ranges = .{
                .single = c.ranges[@backingInt(RangeResult.single)].load(.monotonic),
                .multipart = c.ranges[@backingInt(RangeResult.multipart)].load(.monotonic),
                .not_satisfiable = c.ranges[@backingInt(RangeResult.not_satisfiable)].load(.monotonic),
            },
            .hit_ratio = requests.hitRatio(),
            .access_log = .{
                .sent = c.access_log.sent.load(.monotonic),
                .dropped = c.access_log.dropped.load(.monotonic),
                .connects = c.access_log.connects.load(.monotonic),
            },
            .parent_errors = totals,
            .parents = parents.items,
            .counters = try c.rules.report(arena, io),
        };
    }
};

pub const ResultCounts = struct {
    mem_hit: u64,
    mem_revalidated: u64,
    mem_stale: u64,
    /// Answered from burrow's own disk tier (`disk`).
    disk_hit: u64,
    disk_revalidated: u64,
    disk_stale: u64,
    miss: u64,
    write_through: u64,
    not_cached: u64,
    error_response: u64,
    /// Answered by a rules file (a redirect or `respond`).
    answered: u64,

    /// Of requests answered by a cache lookup, the share answered from a
    /// stored response; null without any.
    pub fn hitRatio(c: ResultCounts) ?f64 {
        const hits = c.mem_hit + c.mem_revalidated + c.mem_stale + c.disk_hit + c.disk_revalidated + c.disk_stale;
        const lookups = hits + c.miss;
        return if (lookups == 0) null else cast(f64, hits) / cast(f64, lookups);
    }

    /// All of them.
    pub fn total(c: ResultCounts) u64 {
        var n: u64 = 0;
        inline for (@typeInfo(ResultCounts).@"struct".field_names) |name| n += @field(c, name);
        return n;
    }

    /// Those counted since `before`; null if fewer are now, another
    /// burrow having started.
    pub fn since(c: ResultCounts, before: ResultCounts) ?ResultCounts {
        var d: ResultCounts = undefined;
        inline for (@typeInfo(ResultCounts).@"struct".field_names) |name|
            @field(d, name) = std.math.sub(u64, @field(c, name), @field(before, name)) catch return null;
        return d;
    }
};

/// Range responses: 206 with one part or multipart/byteranges, and 416.
pub const RangeCounts = struct { single: u64, multipart: u64, not_satisfiable: u64 };

pub const StatusCounts = struct { @"1xx": u64, @"2xx": u64, @"3xx": u64, @"4xx": u64, @"5xx": u64 };

pub const ErrorCounts = struct {
    connect_failed: u64,
    connect_timeout: u64,
    header_timeout: u64,
    timeout: u64,
    head_too_long: u64,
    body_too_long: u64,
    bad_response: u64,
    protocol_mismatch: u64,
    unprocessed: u64,
    failed: u64,
};

pub const ParentReport = struct {
    rule: []const u8,
    /// Its group in the rule's `groups`, 0 the first.
    group: u32,
    url: []const u8,
    /// `host:port` of its `proxy_url`; "" without one.
    proxy: []const u8,
    attempts: u64,
    responses_5xx: u64,
    /// Downloads another parent broke off that this one went on with.
    resumed: u64,
    /// Marked down now, and how often it was (`parent_down_failures`):
    /// the same for each rule that names its host.
    down: bool,
    marked_down: u64,
    /// Its health checks, and how many of them failed: also the same.
    health_checks: u64,
    health_checks_failed: u64,
    errors: ErrorCounts,
};

pub const Report = struct {
    uptime_s: u64,
    requests: ResultCounts,
    status: StatusCounts,
    ranges: RangeCounts,
    /// Of requests answered by a cache lookup, the share answered from a
    /// stored response (fresh, revalidated, or stale); null before any.
    hit_ratio: ?f64,
    /// All parents together.
    parent_errors: ErrorCounts,
    parents: []const ParentReport,
    /// Rules files' counters (`burrow.counter`), by name.
    counters: []const NamedCount,
    /// An access log sent to a socket: lines sent and dropped, and
    /// connections made (all 0 for a file).
    access_log: LogCounts,
};

pub const LogCounts = struct { sent: u64, dropped: u64, connects: u64 };

test "counts and the hit ratio" {
    var a: std.heap.ArenaAllocator = .init(std.testing.allocator);
    defer a.deinit();
    const io = std.testing.io;
    const rules: []const remap.Rule = &.{};
    var c: Counters = .init(std.testing.allocator, io);
    defer c.deinit();
    c.request(.mem_hit, 200);
    c.request(.disk_hit, 200);
    c.request(.disk_revalidated, 200);
    c.request(.miss, 200);
    c.request(.miss, 200);
    c.request(.write_through, 204);
    c.request(.error_response, 502);
    c.request(.stats, 200); // not counted
    const rep = try c.report(a.allocator(), io, rules, &.{});
    try std.testing.expectEqual(cast(u64, 1), rep.requests.mem_hit);
    try std.testing.expectEqual(cast(u64, 1), rep.requests.disk_hit);
    try std.testing.expectEqual(cast(u64, 6), rep.status.@"2xx");
    try std.testing.expectEqual(cast(u64, 1), rep.status.@"5xx");
    try std.testing.expectEqual(@as(?f64, 0.6), rep.hit_ratio);
}

test "parent errors by kind" {
    try std.testing.expectEqual(ParentError.header_timeout, ParentError.of(error.HeaderTimeout));
    try std.testing.expectEqual(ParentError.failed, ParentError.of(error.ParentFailed));
    // Every kind has a field in the report.
    inline for (@typeInfo(ParentError).@"enum".field_names) |name| try std.testing.expect(@hasField(ErrorCounts, name));
    inline for (@typeInfo(ResultCounts).@"struct".field_names) |name| try std.testing.expect(@hasField(Result, name));
}

test "one URL through two proxies is two parents" {
    var a: std.heap.ArenaAllocator = .init(std.testing.allocator);
    defer a.deinit();
    const io = std.testing.io;
    var c: Counters = .init(std.testing.allocator, io);
    defer c.deinit();
    const Proxy = @import("parent.zig").Proxy;
    const to: []const remap.To = &.{
        .{ .url = "http://o", .proxy = try Proxy.parse(a.allocator(), "http://u:secret@m1:80"), .timeout_ms = 1 },
        .{ .url = "http://o", .proxy = try Proxy.parse(a.allocator(), "http://m2:80"), .timeout_ms = 1 },
    };
    const rules: []const remap.Rule = &.{.{ .name = "r", .from = "http://x", .from_read = "http://x", .retry_num = 0, .timeout_ms = 1, .to = to, .retry_codes = &.{} }};
    const p = try c.parentsFor(a.allocator(), io, rules);
    _ = p[0][0].errors[@backingInt(ParentError.timeout)].fetchAdd(1, .monotonic);
    const rep = try c.report(a.allocator(), io, rules, p);
    try std.testing.expectEqual(cast(u64, 1), rep.parent_errors.timeout);
    try std.testing.expectEqual(cast(u64, 0), rep.parents[1].errors.timeout);
    try std.testing.expectEqualStrings("m1:80", rep.parents[0].proxy);
    try std.testing.expectEqualStrings("m2:80", rep.parents[1].proxy);
}

test "parent counters carry over a reload by rule name and URL" {
    var a: std.heap.ArenaAllocator = .init(std.testing.allocator);
    defer a.deinit();
    const io = std.testing.io;
    var c: Counters = .init(std.testing.allocator, io);
    defer c.deinit();
    const to_a: []const remap.To = &.{ .{ .url = "http://a", .timeout_ms = 1 }, .{ .url = "http://b", .timeout_ms = 1 } };
    const to_b: []const remap.To = &.{ to_a[1], .{ .url = "http://c", .timeout_ms = 1 } };
    const old: []const remap.Rule = &.{.{ .name = "r", .from = "http://x", .from_read = "http://x", .retry_num = 0, .timeout_ms = 1, .to = to_a, .retry_codes = &.{} }};
    const new: []const remap.Rule = &.{.{ .name = "r", .from = "http://x", .from_read = "http://x", .retry_num = 0, .timeout_ms = 1, .to = to_b, .retry_codes = &.{} }};
    const p_old = try c.parentsFor(a.allocator(), io, old);
    _ = p_old[0][1].attempts.fetchAdd(3, .monotonic);
    const p_new = try c.parentsFor(a.allocator(), io, new);
    try std.testing.expectEqual(p_old[0][1], p_new[0][0]);
    try std.testing.expectEqual(cast(u64, 3), p_new[0][0].attempts.load(.monotonic));
    try std.testing.expectEqual(cast(u64, 0), p_new[0][1].attempts.load(.monotonic));
    const rep = try c.report(a.allocator(), io, new, p_new);
    try std.testing.expectEqualStrings("http://b", rep.parents[0].url);
    try std.testing.expectEqual(cast(u64, 3), rep.parents[0].attempts);
}

test "rules share what is known of a parent" {
    var a: std.heap.ArenaAllocator = .init(std.testing.allocator);
    defer a.deinit();
    const io = std.testing.io;
    var c: Counters = .init(std.testing.allocator, io);
    defer c.deinit();
    const to: []const remap.To = &.{ .{ .url = "http://a/x", .timeout_ms = 1 }, .{ .url = "http://b", .timeout_ms = 1 } };
    const to_2: []const remap.To = &.{.{ .url = "http://A:80", .timeout_ms = 1 }};
    const rules: []const remap.Rule = &.{
        .{ .name = "r", .from = "http://x", .from_read = "http://x", .retry_num = 0, .timeout_ms = 1, .to = to, .retry_codes = &.{} },
        .{ .name = "s", .from = "http://y", .from_read = "http://y", .retry_num = 0, .timeout_ms = 1, .to = to_2, .retry_codes = &.{} },
    };
    const p = try c.parentsFor(a.allocator(), io, rules);
    try std.testing.expectEqual(p[0][0].health, p[1][0].health);
    try std.testing.expect(p[0][0] != p[1][0] and p[0][0].health != p[0][1].health);
    try std.testing.expect(p[0][0].health.failed(.{ .failures = 1, .ms = 1000 }, 1, 1));
    // Also after a reload.
    const again = try c.parentsFor(a.allocator(), io, rules);
    const rep = try c.report(a.allocator(), io, rules, again);
    try std.testing.expect(rep.parents[0].down and !rep.parents[1].down and rep.parents[2].down);
    try std.testing.expectEqual(cast(u64, 1), rep.parents[2].marked_down);
}
