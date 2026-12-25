//! Active health checks (`health_check`, docs/connections.md): burrow asks
//! each parent for a URL every few seconds, and marks it down or up by the
//! answers (`health.State`), whether or not requests come to it.

const std = @import("std");
const cast = @import("cast").cast;
const Io = std.Io;
const health = @import("health.zig");
const http = @import("http.zig");
const remap = @import("remap.zig");
const parent = @import("parent.zig");
const Handler = @import("handler.zig").Handler;
const Live = @import("live.zig").Live;
const testing = std.testing;

/// The largest answer to a check: one for people to read passes, a download
/// does not.
const max_body = 1024 * 1024;

/// One parent's checks, whichever rules name it.
pub const Check = struct {
    /// `health.name`.
    name: []const u8,
    url: []const u8,
    with: remap.HealthCheck,
    /// The first rule's that names it: the proxy and protocol it is asked by.
    to: *const remap.To,
    /// Where that is: the rule, and its place in the rule's `to`.
    rule: usize,
    index: usize,
    /// Set once the counters are there (`stats.Counters.parentsFor`).
    state: *health.State = undefined,
};

/// The checks `rules` ask for, one a parent. Null, with `why` set, if two
/// rules ask for different ones of the same parent.
pub fn collect(arena: std.mem.Allocator, rules: []const remap.Rule, why: *[]const u8) error{OutOfMemory}!?[]Check {
    var by_name: std.StringArrayHashMapUnmanaged(Check) = .empty;
    for (rules, 0..) |*r, ri| {
        const with = r.health_check orelse continue;
        for (r.to, 0..) |*to, i| {
            const gop = try by_name.getOrPut(arena, try health.name(arena, to.url, if (to.proxy) |p| p.name else ""));
            if (gop.found_existing) {
                const first = gop.value_ptr;
                if (first.with.eql(&with)) continue;
                why.* = try std.fmt.allocPrint(arena, "rules {s} and {s} have different health_checks for parent {s}: it can have one", .{ rules[first.rule].name, r.name, first.name });
                return null;
            }
            gop.value_ptr.* = .{
                .name = gop.key_ptr.*,
                .url = try std.mem.concat(arena, u8, &.{ health.origin(to.url), with.path }),
                .with = with,
                .to = to,
                .rule = ri,
                .index = i,
            };
        }
    }
    return by_name.values();
}

/// Makes the checks each is due, of the rules in effect, until canceled.
pub const Checker = struct {
    handler: *Handler,
    /// The rules' `Live.serial` it last saw; 0: none yet.
    serial: u64 = 0,
    /// The parents those have checked.
    states: std.ArrayList(*health.State) = .empty,
    /// The checks under way.
    group: Io.Group = .init,
    stopping: std.atomic.Value(bool) = .init(false),

    /// The longest it sleeps, and so takes to see new rules.
    const max_sleep_ms = 1000;

    pub fn run(c: *Checker) void {
        const io = c.handler.io;
        defer {
            c.stopping.store(true, .monotonic);
            c.group.cancel(io);
            c.states.deinit(c.handler.gpa);
        }
        while (true) {
            const ms = c.round();
            io.sleep(.fromMilliseconds(ms), .awake) catch return;
        }
    }

    /// Starts what is due; returns how long until more may be.
    fn round(c: *Checker) i64 {
        const h = c.handler;
        // Not held while it sleeps: rules replaced go once no request has
        // them.
        const live = h.acquire();
        defer live.release();
        const now = nowMs(h.io);
        if (live.serial != c.serial) c.adopt(live, now) catch return max_sleep_ms;
        var next = now + max_sleep_ms;
        for (live.checks) |*k| {
            const s = k.state;
            if (s.next_check_ms <= now) {
                s.next_check_ms = now + k.with.interval_ms;
                // One that takes longer than the interval holds up its own
                // parent's next alone.
                if (!s.checking.swap(true, .acquire)) {
                    _ = live.retain();
                    c.group.concurrent(h.io, check, .{ c, live, k }) catch {
                        s.checking.store(false, .release);
                        live.release();
                    };
                }
            }
            next = @min(next, s.next_check_ms);
        }
        return @max(1, next - now);
    }

    /// New rules: parents no longer checked are as requests find them; those
    /// that still are go on as they were.
    fn adopt(c: *Checker, live: *const Live, now: i64) !void {
        const gpa = c.handler.gpa;
        var states: std.ArrayList(*health.State) = .empty;
        errdefer states.deinit(gpa);
        try states.ensureTotalCapacity(gpa, live.checks.len);
        for (live.checks) |*k| {
            const s = k.state;
            states.appendAssumeCapacity(s);
            // Soon, but not all at once.
            const spread = cast(i64, std.hash.Wyhash.hash(0, k.name) % k.with.interval_ms);
            if (!s.checked.load(.monotonic)) {
                s.startChecks();
                s.next_check_ms = now + spread;
            } else s.next_check_ms = @min(s.next_check_ms, now + spread);
        }
        for (c.states.items) |old| {
            if (std.mem.indexOfScalar(*health.State, states.items, old) == null) old.endChecks();
        }
        c.states.deinit(gpa);
        c.states = states;
        c.serial = live.serial;
    }

    /// One check of `k`, which is of `live`.
    fn check(c: *Checker, live: *Live, k: *const Check) void {
        const h = c.handler;
        const s = k.state;
        defer live.release();
        defer s.checking.store(false, .release);
        var arena: std.heap.ArenaAllocator = .init(h.gpa);
        defer arena.deinit();

        var opts = live.parent_options;
        opts.timeout_ms = k.with.timeout_ms;
        opts.header_timeout_ms = 0;
        opts.max_body = max_body;
        opts.protocol = k.to.protocol;
        if (k.to.proxy) |*p| opts.proxy = p;
        var buf: [32]u8 = undefined;
        const failure: ?[]const u8 = if (parent.request(h.pool, arena.allocator(), "GET", k.url, &fields, null, opts)) |resp|
            (if (k.with.accepts(resp.status)) null else std.fmt.bufPrint(&buf, "status {d}", .{resp.status}) catch unreachable)
        else |err| switch (err) {
            // Nothing the parent did.
            error.Canceled, error.OutOfMemory => return,
            else => @errorName(err),
        };
        if (c.stopping.load(.monotonic)) return;

        _ = s.checks.fetchAdd(1, .monotonic);
        const l = live.parent_down;
        if (failure) |what| {
            _ = s.checks_failed.fetchAdd(1, .monotonic);
            if (s.checkFailed(l, k.with.failures))
                std.debug.print("burrow: parent {s} is down: {d} health check(s) in a row failed, the last {s}\n", .{ k.name, k.with.failures, what });
        } else if (s.checkPassed(l, k.with.passes, nowMs(h.io)))
            std.debug.print("burrow: parent {s} is up again: its health checks pass\n", .{k.name});
    }

    const fields = [_]http.Field{
        .{ .name = "User-Agent", .value = "burrow-health-check" },
        .{ .name = "Accept", .value = "*/*" },
    };

    fn nowMs(io: Io) i64 {
        return Io.Clock.awake.now(io).toMilliseconds();
    }
};

test "one check a parent, by the first rule that names it; two different ones refused" {
    var a: std.heap.ArenaAllocator = .init(testing.allocator);
    defer a.deinit();
    const parse = struct {
        fn f(arena: std.mem.Allocator, last: []const u8) !remap.Rules {
            var diag: remap.Diagnostic = .{};
            const src = try std.fmt.allocPrint(arena,
                \\.{{ .retry_num = 1, .timeout_ms = 1, .retry_codes = .{{}}, .health_check = .{{ .path = "/up" }}, .parent_selection = .round_robin, .rules = .{{
                \\    .{{ .name = "a", .from = "http://a", .to = .{{ .{{ .url = "http://p/base" }}, .{{ .url = "https://q:8443" }} }} }},
                \\    .{{ .name = "b", .from = "http://b", .to = .{{ .{{ .url = "HTTP://P:80/other" }}, .{{ .url = "http://p", .proxy_url = "http://m:3128" }} }} }},
                \\    .{{ .name = "c", .from = "http://c", {s} .to = .{{ .{{ .url = "http://p" }}, .{{ .url = "http://r" }} }} }},
                \\}} }}
            , .{last});
            return remap.parse(testing.allocator, arena, src, &diag);
        }
    }.f;
    var why: []const u8 = "";
    // The last rule has none, so its own parent has none.
    var rules = try parse(a.allocator(), ".health_check = .{ .path = \"\" },");
    defer rules.deinit(testing.allocator);
    const checks = (try collect(a.allocator(), rules.rules, &why)).?;
    const want = [_][2][]const u8{
        .{ "http://p:80", "http://p/up" },
        .{ "https://q:8443", "https://q:8443/up" },
        .{ "http://p:80 via m:3128", "http://p/up" },
    };
    try testing.expectEqual(want.len, checks.len);
    for (want, checks) |w, k| {
        try testing.expectEqualStrings(w[0], k.name);
        try testing.expectEqualStrings(w[1], k.url);
    }
    try testing.expect(checks[2].to.proxy != null and checks[0].to.proxy == null);

    var differ = try parse(a.allocator(), ".health_check = .{ .path = \"/up\", .passes = 5 },");
    defer differ.deinit(testing.allocator);
    try testing.expectEqual(null, try collect(a.allocator(), differ.rules, &why));
    try testing.expect(std.mem.indexOf(u8, why, "rules a and c") != null and std.mem.indexOf(u8, why, "http://p:80") != null);
}
