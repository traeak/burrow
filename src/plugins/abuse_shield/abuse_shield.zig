//! The abuse shield (docs/abuse-shield.md): limits each client address's
//! rate of requests, connections and HTTP/2 errors, and the connections it
//! holds open, and refuses TLS clients by their fingerprint. Ported from
//! the abuse_shield plugin of Apache Traffic Server (abuse_shield.cc,
//! config.cc). What it remembers is in table.zig.
//!
//! Four events are put to it: a connection accepted (`connection`), a TLS
//! ClientHello (`hello`), a request (`request`) and an HTTP/2 error that is
//! the client's fault (`h2Error`). Each is counted, and the rules tried in
//! order: the first that matches is acted on. A rule matches while the
//! address is over every rate it limits, whichever event this is, as in
//! ATS; one with fingerprints is tried on the ClientHello only.

const std = @import("std");
const cast = @import("cast").cast;
const Io = std.Io;
const config = @import("../../config.zig");
const remap = @import("../../remap.zig");
const access_log = @import("../../access_log.zig");
const stats = @import("../../stats.zig");
const watchdog = @import("../../watchdog.zig");
const fingerprint = @import("../jax_fingerprint/jax_fingerprint.zig");
const table = @import("table.zig");
const Rules = table.Rules;
const Table = table.Table;
const Blocks = table.Blocks;

pub const Action = enum {
    /// A line on stderr, at most one an address each `log_interval_s`.
    log,
    /// The address's connections are refused for `block_s`.
    block,
    /// The connection is closed.
    close,
    /// A request is answered 429 (RFC 6585 §4); not in ATS.
    reject,
};

/// The file `abuse_shield` names, ZON or JSON.
pub const File = struct {
    /// Addresses counted, for each kind of rate, and blocked, at most.
    slots: u32 = 50_000,
    block_s: u32 = 300,
    log_interval_s: u32 = 10,
    /// How much of an IPv6 address tells clients apart; 128 for all of
    /// it, as ATS.
    ipv6_prefix: u8 = 64,
    /// Addresses never counted nor refused: ranges, or single ones.
    trusted: []const []const u8 = &.{},
    rules: []const RuleFile = &.{},

    pub const RuleFile = struct {
        name: []const u8 = "",
        /// A second; 0 for no limit. A burst is how many seconds' worth
        /// may come at once.
        max_req_rate: u32 = 0,
        req_burst: f64 = 1,
        max_conn_rate: u32 = 0,
        conn_burst: f64 = 1,
        max_h2_error_rate: u32 = 0,
        h2_error_burst: f64 = 1,
        /// Open at once; 0 for no limit. Not in the plugin: ATS has it as
        /// proxy.config.net.per_client.max_connections_in.
        max_connections: u32 = 0,
        ja3: []const []const u8 = &.{},
        ja4: []const []const u8 = &.{},
        /// The addresses it is for; none: all but those another rule on
        /// the same rate names.
        addresses: []const []const u8 = &.{},
        actions: []const Action = &.{},
    };
};

/// What is counted.
pub const Kind = enum { request, connection, h2_error };
const n_kinds = 3;

/// What to do with what was put to the shield.
pub const Verdict = union(enum) {
    serve,
    close,
    /// Answer 429, with this many seconds in Retry-After.
    reject: u32,
};

/// Kept across reloads.
pub const Counters = struct {
    /// Events a rule matched.
    matched: Count = .init(0),
    /// Connections refused because their address is blocked.
    refused: Count = .init(0),
    /// Addresses blocked, and those there was no room for.
    blocked: Count = .init(0),
    block_failed: Count = .init(0),
    closed: Count = .init(0),
    rejected: Count = .init(0),
    logged: Count = .init(0),
    /// Lines left out because there were too many (`Gate.per_second`).
    log_dropped: Count = .init(0),
    gate: Gate = .{},
    /// The connections open now, counted without a shield too.
    open: table.Open,
    /// `matched`, for each rule by name.
    rules: stats.RuleCounters,

    const Count = std.atomic.Value(u64);

    pub fn init(gpa: std.mem.Allocator) Counters {
        return .{ .open = .{ .gpa = gpa }, .rules = .init(gpa) };
    }

    pub fn deinit(c: *Counters) void {
        c.rules.deinit();
        c.open.deinit();
    }

    fn add(c: *Count) void {
        _ = c.fetchAdd(1, .monotonic);
    }
};

/// Whether a match is logged: once an interval for an address, and no more
/// than `per_second` in all. A flood from many addresses would have the
/// threads that serve wait on stderr.
const Gate = struct {
    mutex: Io.Mutex = .init,
    /// By the address's hash; one that lands on another's takes its place.
    last: [1024]?struct { key: table.Key, at: i64 } = @splat(null),
    second: i64 = 0,
    lines: u32 = 0,

    const per_second = 100;

    const Answer = enum { log, lately, too_many };

    fn ask(g: *Gate, io: Io, key: table.Key, interval_ms: i64, now: i64) Answer {
        g.mutex.lockUncancelable(io);
        defer g.mutex.unlock(io);
        const e = &g.last[cast(usize, std.hash.Wyhash.hash(0, &key) % g.last.len)];
        if (e.*) |x| if (std.mem.eql(u8, &x.key, &key) and now - x.at < interval_ms) return .lately;
        const second = @divFloor(now, 1000);
        if (second != g.second) {
            g.second = second;
            g.lines = 0;
        }
        if (per_second <= g.lines) return .too_many;
        g.lines += 1;
        e.* = .{ .key = key, .at = now };
        return .log;
    }
};

const Rule = struct {
    name: []const u8,
    /// Empty: for every address (but see `Shield.applies`).
    addresses: []const remap.Cidr,
    actions: std.EnumSet(Action),
    /// 0: no limit.
    max_connections: u32,
    ja3: Set,
    ja4: Set,
    matched: *Counters.Count,

    const Set = std.StringHashMapUnmanaged(void);
};

pub const Shield = struct {
    io: Io,
    counters: *Counters,
    /// For messages.
    path: []const u8,
    slots: u32,
    block_ms: i64,
    log_interval_ms: i64,
    v6_bits: u8,
    trusted: []const remap.Cidr,
    rules: []const Rule,
    /// The rules that limit each rate.
    limited: [n_kinds]Rules,
    /// Those that limit the connections open; and that alone, which are
    /// looked at only as one is accepted.
    opened: Rules,
    opened_only: Rules,
    /// Those with fingerprints, and with addresses.
    printed: Rules,
    addressed: Rules,
    /// The fingerprints the rules need.
    wanted: fingerprint.Wanted,
    /// One for each rate a rule limits.
    tables: [n_kinds]?*Table,
    blocks: *Blocks,

    pub const Error = error{ InvalidShield, OutOfMemory };

    /// Reads `path`; what it holds is in `arena` but for the tables, which
    /// `deinit` lets go. On `error.InvalidShield`, `why` says what is wrong.
    pub fn load(gpa: std.mem.Allocator, arena: std.mem.Allocator, io: Io, path: []const u8, counters: *Counters, why: *[]const u8) Error!Shield {
        const bytes = Io.Dir.cwd().readFileAlloc(io, path, arena, .limited(16 << 20)) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => return fail(arena, why, "{s}", .{@errorName(err)}),
        };
        var s = try parse(gpa, arena, io, config.formatOf(path), bytes, counters, why);
        s.path = path;
        return s;
    }

    pub fn parse(gpa: std.mem.Allocator, arena: std.mem.Allocator, io: Io, format: config.Format, bytes: []const u8, counters: *Counters, why: *[]const u8) Error!Shield {
        var d: config.Diagnostic = .{};
        const f = config.parseAs(File, format, arena, bytes, &d) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => return fail(arena, why, "{d}:{d}: {s}", .{ d.line, d.column, d.message }),
        };
        if (f.slots < 1 or 1_000_000 < f.slots) return fail(arena, why, "slots: 1 to 1000000", .{});
        if (f.block_s < 1) return fail(arena, why, "block_s: at least 1", .{});
        if (f.ipv6_prefix < 1 or 128 < f.ipv6_prefix) return fail(arena, why, "ipv6_prefix: 1 to 128", .{});
        if (f.rules.len == 0) return fail(arena, why, "no rules", .{});
        if (table.max_rules < f.rules.len) return fail(arena, why, "more than {d} rules", .{table.max_rules});

        var s: Shield = .{
            .io = io,
            .counters = counters,
            .path = "",
            .slots = f.slots,
            .block_ms = cast(i64, f.block_s) * 1000,
            .log_interval_ms = cast(i64, f.log_interval_s) * 1000,
            .v6_bits = f.ipv6_prefix,
            .trusted = try ranges(arena, "trusted", f.trusted, why),
            .rules = &.{},
            .limited = @splat(0),
            .opened = 0,
            .opened_only = 0,
            .printed = 0,
            .addressed = 0,
            .wanted = .empty,
            .tables = @splat(null),
            .blocks = undefined,
        };
        const rules = try arena.alloc(Rule, f.rules.len);
        var limits: [n_kinds]std.ArrayList(table.Limit) = @splat(.empty);
        for (f.rules, rules, 0..) |r, *out, at| {
            const i = cast(u6, at);
            if (r.name.len == 0) return fail(arena, why, "rule {d} has no name", .{at + 1});
            for (r.name) |c| if (std.ascii.isControl(c)) return fail(arena, why, "rule {d}: a control character in its name", .{at + 1});
            for (f.rules[0..at]) |q| if (std.mem.eql(u8, q.name, r.name)) return fail(arena, why, "two rules named '{s}'", .{r.name});
            out.* = .{
                .name = r.name,
                .addresses = try ranges(arena, r.name, r.addresses, why),
                .actions = .initMany(r.actions),
                .max_connections = r.max_connections,
                .ja3 = try prints(arena, .ja3, r, why),
                .ja4 = try prints(arena, .ja4, r, why),
                .matched = undefined,
            };
            if (r.addresses.len != 0) s.addressed |= table.ruleBit(i);
            if (r.ja3.len != 0) s.wanted.insert(.ja3);
            if (r.ja4.len != 0) s.wanted.insert(.ja4);
            const printed = r.ja3.len != 0 or r.ja4.len != 0;
            if (printed) s.printed |= table.ruleBit(i);
            const rates = [n_kinds]u32{ r.max_req_rate, r.max_conn_rate, r.max_h2_error_rate };
            const bursts = [n_kinds]f64{ r.req_burst, r.conn_burst, r.h2_error_burst };
            const keys = [n_kinds][]const u8{ "req_burst", "conn_burst", "h2_error_burst" };
            for (rates, bursts, keys, 0..) |rate, by, key, k| {
                // Written so that NaN is refused too.
                if (!(1 <= by)) return fail(arena, why, "rule {s}: {s}: at least 1", .{ r.name, key });
                if (rate == 0) continue;
                const burst = cast(f64, rate) * by;
                if (!(burst <= max_burst)) return fail(arena, why, "rule {s}: a burst of more than {d}", .{ r.name, max_burst });
                try limits[k].append(arena, .{ .rule = i, .name = r.name, .rate = rate, .burst = cast(u32, @trunc(burst)) });
                s.limited[k] |= table.ruleBit(i);
            }
            const no_rate = r.max_req_rate == 0 and r.max_conn_rate == 0 and r.max_h2_error_rate == 0;
            if (r.max_connections != 0) {
                s.opened |= table.ruleBit(i);
                if (no_rate and !printed) s.opened_only |= table.ruleBit(i);
            } else if (!printed and no_rate)
                return fail(arena, why, "rule {s}: no limit and no fingerprint: it would never match", .{r.name});
            if (r.actions.len == 0) return fail(arena, why, "rule {s}: no actions", .{r.name});
            if (out.actions.contains(.reject)) {
                if (out.actions.contains(.close)) return fail(arena, why, "rule {s}: reject answers and close does not: one of them", .{r.name});
                if (s.opened_only & table.ruleBit(i) != 0) return fail(arena, why, "rule {s}: reject answers requests, and max_connections is looked at before any: use close", .{r.name});
                if (printed) return fail(arena, why, "rule {s}: reject answers requests, and fingerprints are looked at before any: use close (or burrow.ja4() in a rules file)", .{r.name});
            }
        }
        for (rules) |*r| r.matched = try counters.rules.get(io, r.name);
        s.rules = rules;

        s.blocks = try .init(gpa, io, s.slots);
        errdefer s.deinit();
        for (&s.tables, limits) |*t, l| if (l.items.len != 0) {
            t.* = try .init(gpa, io, s.slots, l.items);
        };
        return s;
    }

    /// As ATS: what fits an i32 in thousandths.
    const max_burst = 2_147_483;

    pub fn deinit(s: *Shield) void {
        for (s.tables) |t| if (t) |x| x.release();
        s.blocks.release();
    }

    /// Takes over what `old` remembers, before this one is used: its
    /// tables, where nothing about them changed, or else what they hold.
    pub fn takeOver(s: *Shield, old: *Shield) void {
        const now = watchdog.nowMs(s.io);
        const v4_only = s.v6_bits != old.v6_bits;
        for (&s.tables, old.tables) |*t, o| {
            const new = t.* orelse continue;
            const from = o orelse continue;
            if (!v4_only and from.isFor(s.slots, new.limits)) {
                new.release();
                t.* = from.retain();
            } else new.takeOver(from, v4_only, now);
        }
        if (!v4_only and s.slots == old.slots) {
            s.blocks.release();
            s.blocks = old.blocks.retain();
        } else {
            const lost = s.blocks.takeOver(old.blocks, v4_only, now);
            if (lost != 0) std.debug.print("burrow: shield: {d} blocked addresses let go: fewer slots than there were\n", .{lost});
        }
    }

    /// For the stats.
    pub const Report = struct {
        matched: u64,
        refused: u64,
        blocked: u64,
        block_failed: u64,
        closed: u64,
        rejected: u64,
        logged: u64,
        log_dropped: u64,
        /// Addresses blocked at this moment.
        blocked_now: u64,
        rules: []const RuleReport,
        /// Null for a rate no rule limits.
        requests: ?Table.Stats,
        connections: ?Table.Stats,
        h2_errors: ?Table.Stats,
        /// The connections open now; null if no rule limits them.
        open: ?table.Open.Stats,

        pub const RuleReport = struct { name: []const u8, matched: u64 };
    };

    /// The names in it are the shield's.
    pub fn report(s: *const Shield, arena: std.mem.Allocator) !Report {
        var r: Report = undefined;
        inline for (.{ "matched", "refused", "blocked", "block_failed", "closed", "rejected", "logged", "log_dropped" }) |name|
            @field(r, name) = @field(s.counters, name).load(.monotonic);
        r.blocked_now = s.blocks.count(watchdog.nowMs(s.io));
        const rules = try arena.alloc(Report.RuleReport, s.rules.len);
        for (s.rules, rules) |*from, *to| to.* = .{ .name = from.name, .matched = from.matched.load(.monotonic) };
        r.rules = rules;
        inline for (.{ Kind.request, Kind.connection, Kind.h2_error }, .{ "requests", "connections", "h2_errors" }) |kind, name|
            @field(r, name) = if (s.tables[@backingInt(kind)]) |t| t.stats() else null;
        r.open = if (s.opened != 0) s.counters.open.stats(s.io, s.v6_bits) else null;
        return r;
    }

    pub const Blocked = struct {
        /// Or the range counted as one ("2001:db8::/64").
        address: []const u8,
        /// Seconds left.
        for_s: u64,
    };

    pub const BlockedList = struct { total: usize, blocked: []const Blocked };

    /// The addresses blocked, the last to end first: `max` at most.
    pub fn blockedNow(s: *const Shield, arena: std.mem.Allocator, max: usize) !BlockedList {
        const now = watchdog.nowMs(s.io);
        const all = try s.blocks.list(arena, now);
        const out = try arena.alloc(Blocked, @min(max, all.len));
        for (all[0..out.len], out) |e, *o| o.* = .{
            .address = try s.keyText(arena, e.key),
            .for_s = std.math.divCeil(u64, cast(u64, e.until - now), 1000) catch unreachable,
        };
        return .{ .total = all.len, .blocked = out };
    }

    fn keyText(s: *const Shield, arena: std.mem.Allocator, key: table.Key) ![]const u8 {
        var w: Io.Writer.Allocating = .init(arena);
        access_log.writeAddress(&w.writer, (remap.Ip{ .bytes = key }).toAddress()) catch return error.OutOfMemory;
        if (!table.isV4(key) and s.v6_bits < 128) w.writer.print("/{d}", .{s.v6_bits}) catch return error.OutOfMemory;
        return w.written();
    }

    /// The address `text` is, as `blockedNow` writes it or any one in
    /// its range; null if it is none, or another range.
    pub fn parseKey(s: *const Shield, text: []const u8) ?table.Key {
        if (std.mem.indexOfScalar(u8, text, '/') == null) return s.keyOf(remap.Ip.parse(text) catch return null);
        const range = remap.Cidr.parse(text) catch return null;
        if (range.bits != @as(u8, if (table.isV4(range.ip.bytes)) 128 else s.v6_bits)) return null;
        return s.keyOf(range.ip);
    }

    /// Unblocks `key` and forgets what was counted of it: still over its
    /// rate, it would be blocked again at once. Whether it was blocked.
    pub fn unblock(s: *Shield, key: table.Key) bool {
        for (s.tables) |t| if (t) |x| x.forget(key);
        return s.blocks.unblock(key, watchdog.nowMs(s.io));
    }

    /// The same for every address (abuse_shield.clear in ATS); returns how
    /// many were blocked.
    pub fn clear(s: *Shield) usize {
        for (s.tables) |t| if (t) |x| x.clear();
        return s.blocks.clear(watchdog.nowMs(s.io));
    }

    /// A connection accepted from `ip`, counted among those open: refused
    /// if it is blocked, or too many come or are open. Never `reject`:
    /// there is no request to answer.
    pub fn connection(s: *Shield, ip: remap.Ip) Verdict {
        if (s.isTrusted(ip)) return .serve;
        const now = watchdog.nowMs(s.io);
        if (s.blocks.blocked(s.keyOf(ip), now)) {
            Counters.add(&s.counters.refused);
            return .close;
        }
        return switch (s.event(.connection, ip, now)) {
            .reject => .serve,
            else => |v| v,
        };
    }

    pub fn request(s: *Shield, ip: remap.Ip) Verdict {
        if (s.isTrusted(ip)) return .serve;
        const v = s.event(.request, ip, watchdog.nowMs(s.io));
        if (v == .reject) Counters.add(&s.counters.rejected);
        return v;
    }

    /// An HTTP/2 error that is the client's fault.
    pub fn h2Error(s: *Shield, ip: remap.Ip) Verdict {
        if (s.isTrusted(ip)) return .serve;
        return switch (s.event(.h2_error, ip, watchdog.nowMs(s.io))) {
            .reject => .serve,
            else => |v| v,
        };
    }

    /// The ClientHello of a connection from `ip`.
    pub fn hello(s: *Shield, ip: remap.Ip, fps: *const fingerprint.Fingerprints) Verdict {
        if (s.printed == 0 or s.isTrusted(ip)) return .serve;
        var left = s.printed & s.applies(ip);
        const now = watchdog.nowMs(s.io);
        while (left != 0) : (left &= left - 1) {
            const i = cast(u6, @ctz(left));
            const r = &s.rules[i];
            const which: fingerprint.Kind = if (has(r.ja3, fps.text(.ja3))) .ja3 else if (has(r.ja4, fps.text(.ja4))) .ja4 else continue;
            const bit = table.ruleBit(i);
            const over = for (s.tables, s.limited) |t, l| {
                if (l & bit != 0 and t.?.over(s.keyOf(ip), now) & bit == 0) break false;
            } else s.opened & bit == 0 or s.tooManyOpen(ip, bit) != 0;
            if (over) return s.act(i, ip, .{ .kind = which, .text = fps.text(which).? }, now);
        }
        return .serve;
    }

    fn event(s: *Shield, kind: Kind, ip: remap.Ip, now: i64) Verdict {
        const key = s.keyOf(ip);
        const mine = s.applies(ip);
        // The rules not ruled out: those that limit no rate the address is
        // within.
        var left = mine & ~s.printed;
        // About new connections: those the address has open go on.
        if (kind != .connection) left &= ~s.opened_only;
        for (s.tables, s.limited, 0..) |t, l, k| {
            const over = if (k == @backingInt(kind) and l & mine != 0) t.?.count(key, l & mine, now).over else over: {
                // Not looked up when it can't matter.
                if (left & l == 0) continue;
                break :over t.?.over(key, now);
            };
            left &= over | ~l;
        }
        if (left & s.opened != 0) left &= s.tooManyOpen(ip, left & s.opened) | ~s.opened;
        if (left == 0) return .serve;
        return s.act(cast(u6, @ctz(left)), ip, null, now);
    }

    /// Those of `rules`, which limit it, that allow `ip` fewer connections
    /// than it has open.
    fn tooManyOpen(s: *const Shield, ip: remap.Ip, rules: Rules) Rules {
        const n = s.counters.open.held(s.io, ip.bytes, s.v6_bits);
        var over: Rules = 0;
        var left = rules;
        while (left != 0) : (left &= left - 1) {
            const i = cast(u6, @ctz(left));
            if (s.rules[i].max_connections < n) over |= table.ruleBit(i);
        }
        return over;
    }

    const Print = struct { kind: fingerprint.Kind, text: []const u8 };

    fn act(s: *Shield, i: u6, ip: remap.Ip, print: ?Print, now: i64) Verdict {
        const r = &s.rules[i];
        const key = s.keyOf(ip);
        const c = s.counters;
        Counters.add(&c.matched);
        Counters.add(r.matched);
        if (r.actions.contains(.block))
            Counters.add(if (s.blocks.block(key, now + s.block_ms, now)) &c.blocked else &c.block_failed);
        if (r.actions.contains(.log)) switch (c.gate.ask(s.io, key, s.log_interval_ms, now)) {
            .log => {
                Counters.add(&c.logged);
                s.logLine(r, ip, print);
            },
            .lately => {},
            .too_many => Counters.add(&c.log_dropped),
        };
        if (r.actions.contains(.close)) {
            Counters.add(&c.closed);
            return .close;
        }
        if (r.actions.contains(.reject)) {
            var ms: u64 = 0;
            for (s.tables) |t| if (t) |x| {
                ms = @max(ms, x.waitMs(key, i, now));
            };
            return .{ .reject = cast(u32, @max(1, std.math.divCeil(u64, ms, 1000) catch unreachable)) };
        }
        return .serve;
    }

    fn logLine(s: *const Shield, r: *const Rule, ip: remap.Ip, print: ?Print) void {
        var buf: [512]u8 = undefined;
        var w: Io.Writer = .fixed(&buf);
        // A name too long for the line cuts it short.
        s.writeLine(&w, r, ip, print) catch {};
        std.debug.print("{s}\n", .{w.buffered()});
    }

    fn writeLine(s: *const Shield, w: *Io.Writer, r: *const Rule, ip: remap.Ip, print: ?Print) !void {
        try w.writeAll("burrow: shield: client=");
        try access_log.writeAddress(w, ip.toAddress());
        if (!table.isV4(ip.bytes) and s.v6_bits < 128) try w.print(" counted_as=/{d}", .{s.v6_bits});
        try w.writeAll(" actions=");
        var it = r.actions.iterator();
        var first = true;
        while (it.next()) |a| {
            if (!first) try w.writeByte(',');
            first = false;
            try w.writeAll(@tagName(a));
        }
        if (print) |p| try w.print(" {s}={s}", .{ @tagName(p.kind), p.text });
        try w.print(" rule={s}", .{r.name});
    }

    fn keyOf(s: *const Shield, ip: remap.Ip) table.Key {
        return table.keyOf(ip.bytes, s.v6_bits);
    }

    fn isTrusted(s: *const Shield, ip: remap.Ip) bool {
        return anyHas(s.trusted, ip);
    }

    /// The rules for `ip`: those that name it; and those that name none,
    /// unless another on what they limit names it (as ATS), so that
    /// some addresses can have a limit of their own.
    fn applies(s: *const Shield, ip: remap.Ip) Rules {
        const all: Rules = @as(Rules, std.math.maxInt(Rules)) >> cast(u6, table.max_rules - s.rules.len);
        var mine = all & ~s.addressed;
        var left = s.addressed;
        while (left != 0) : (left &= left - 1) {
            const i = cast(u6, @ctz(left));
            const bit = table.ruleBit(i);
            if (!anyHas(s.rules[i].addresses, ip)) continue;
            mine |= bit;
            for (s.limited ++ [_]Rules{s.opened}) |l| if (l & bit != 0) {
                mine &= ~(l & ~s.addressed);
            };
        }
        return mine;
    }
};

fn has(set: Rule.Set, text: ?[]const u8) bool {
    return set.contains(text orelse return false);
}

fn anyHas(list: []const remap.Cidr, ip: remap.Ip) bool {
    for (list) |c| if (c.contains(ip)) return true;
    return false;
}

fn fail(arena: std.mem.Allocator, why: *[]const u8, comptime fmt: []const u8, args: anytype) Shield.Error {
    why.* = try std.fmt.allocPrint(arena, fmt, args);
    return error.InvalidShield;
}

/// Ranges ("10.0.0.0/8"), or addresses.
fn ranges(arena: std.mem.Allocator, where: []const u8, list: []const []const u8, why: *[]const u8) Shield.Error![]const remap.Cidr {
    const out = try arena.alloc(remap.Cidr, list.len);
    for (list, out) |text, *c| {
        c.* = if (std.mem.indexOfScalar(u8, text, '/') == null)
            .{ .ip = remap.Ip.parse(text) catch return fail(arena, why, "{s}: '{s}' is not an address or a range", .{ where, text }), .bits = 128 }
        else
            remap.Cidr.parse(text) catch return fail(arena, why, "{s}: '{s}' is not an address or a range", .{ where, text });
    }
    return out;
}

/// A rule's fingerprints of one kind, as burrow writes them: hexadecimal
/// digits lower case.
fn prints(arena: std.mem.Allocator, kind: fingerprint.Kind, r: File.RuleFile, why: *[]const u8) Shield.Error!Rule.Set {
    var set: Rule.Set = .empty;
    for (switch (kind) {
        .ja3 => r.ja3,
        .ja4 => r.ja4,
    }) |text| {
        const t = try arena.dupe(u8, text);
        const good = switch (kind) {
            .ja3 => t.len == 32 and lowerHex(t),
            // t13d1516h2_8daaf6152771_02713d6af862: the first part has the
            // ends of an ALPN name, in their own case.
            .ja4 => t.len == 36 and t[10] == '_' and t[23] == '_' and
                std.mem.indexOfScalar(u8, "tqd", t[0]) != null and lowerHex(t[11..23]) and lowerHex(t[24..]),
        };
        if (!good) return fail(arena, why, "rule {s}: '{s}' is not a {s} fingerprint", .{ r.name, text, @tagName(kind) });
        try set.put(arena, t, {});
    }
    return set;
}

fn lowerHex(t: []u8) bool {
    for (t) |*c| {
        c.* = std.ascii.toLower(c.*);
        if (!std.ascii.isHex(c.*)) return false;
    }
    return true;
}

const testing = std.testing;

const TestShield = struct {
    arena: std.heap.ArenaAllocator,
    counters: Counters,
    s: Shield = undefined,

    fn init(t: *TestShield, format: config.Format, text: []const u8) !void {
        t.* = .{ .arena = .init(testing.allocator), .counters = .init(testing.allocator) };
        errdefer t.arena.deinit();
        errdefer t.counters.deinit();
        var why: []const u8 = "";
        t.s = Shield.parse(testing.allocator, t.arena.allocator(), testing.io, format, text, &t.counters, &why) catch |err| {
            std.debug.print("{s}\n", .{why});
            return err;
        };
    }

    fn deinit(t: *TestShield) void {
        t.s.deinit();
        t.counters.deinit();
        t.arena.deinit();
    }
};

fn addr(text: []const u8) remap.Ip {
    return remap.Ip.parse(text) catch unreachable;
}

fn timesServed(s: *Shield, kind: Kind, ip: remap.Ip, now: i64) usize {
    var n: usize = 0;
    while (n < 1000 and s.event(kind, ip, now) == .serve) n += 1;
    return n;
}

test "a shield file, in ZON and in JSON, with defaults" {
    const zon =
        \\.{
        \\    .slots = 100,
        \\    .trusted = .{ "10.0.0.0/8", "2001:db8::1" },
        \\    .rules = .{
        \\        .{ .name = "requests", .max_req_rate = 100, .req_burst = 2.5, .actions = .{ .log, .block, .close } },
        \\        .{ .name = "tls", .ja3 = .{"0123456789ABCDEF0123456789abcdef"}, .ja4 = .{"t13d1516h2_8daaf6152771_02713d6af862"}, .actions = .{.close} },
        \\        .{ .name = "some", .max_conn_rate = 1, .max_connections = 7, .addresses = .{"192.0.2.0/24"}, .actions = .{.reject} },
        \\    },
        \\}
    ;
    const json =
        \\{ "slots": 100, "trusted": ["10.0.0.0/8", "2001:db8::1"], "rules": [
        \\    { "name": "requests", "max_req_rate": 100, "req_burst": 2.5, "actions": ["log", "block", "close"] },
        \\    { "name": "tls", "ja3": ["0123456789ABCDEF0123456789abcdef"], "ja4": ["t13d1516h2_8daaf6152771_02713d6af862"], "actions": ["close"] },
        \\    { "name": "some", "max_conn_rate": 1, "max_connections": 7, "addresses": ["192.0.2.0/24"], "actions": ["reject"] } ] }
    ;
    for ([_]config.Format{ .zon, .json }, [_][]const u8{ zon, json }) |format, text| {
        var t: TestShield = undefined;
        try t.init(format, text);
        defer t.deinit();
        const s = &t.s;
        try testing.expectEqual(300_000, s.block_ms);
        try testing.expectEqual(10_000, s.log_interval_ms);
        try testing.expectEqual(64, s.v6_bits);
        try testing.expect(s.isTrusted(addr("10.1.2.3")) and s.isTrusted(addr("2001:db8::1")));
        try testing.expect(!s.isTrusted(addr("11.1.2.3")) and !s.isTrusted(addr("2001:db8::2")));
        try testing.expectEqual(3, s.rules.len);
        try testing.expectEqual(250, s.tables[0].?.limits[0].burst);
        try testing.expectEqual(1, s.tables[1].?.limits[0].burst);
        try testing.expect(s.tables[2] == null);
        try testing.expectEqual(7, s.rules[2].max_connections);
        try testing.expectEqual(table.ruleBit(2), s.opened);
        try testing.expect(s.wanted.contains(.ja3) and s.wanted.contains(.ja4));
        try testing.expect(s.rules[1].ja3.contains("0123456789abcdef0123456789abcdef"));
        try testing.expect(s.rules[0].actions.eql(.initMany(&.{ .log, .block, .close })));
    }
}

test "shield files refused, with why" {
    const r = ".{ .rules = .{ .{ .name = \"a\", ";
    const cases = [_][2][]const u8{
        .{ ".{}", "no rules" },
        .{ ".{ .slots = 0, .rules = .{} }", "slots: 1 to 1000000" },
        .{ ".{ .block_s = 0, .rules = .{} }", "block_s: at least 1" },
        .{ ".{ .ipv6_prefix = 129, .rules = .{} }", "ipv6_prefix: 1 to 128" },
        .{ ".{ .trusted = .{\"10.0.0.0/33\"}, .rules = .{ .{} } }", "trusted: '10.0.0.0/33' is not an address or a range" },
        .{ ".{ .rules = .{ .{ .max_req_rate = 1 } } }", "rule 1 has no name" },
        .{ r ++ ".max_req_rate = 1, .actions = .{.log} }, .{ .name = \"a\" } } }", "two rules named 'a'" },
        .{ r ++ ".actions = .{.log} } } }", "rule a: no limit and no fingerprint: it would never match" },
        .{ r ++ ".max_connections = 1, .actions = .{.reject} } } }", "rule a: reject answers requests, and max_connections is looked at before any: use close" },
        .{ r ++ ".max_req_rate = 1 } } }", "rule a: no actions" },
        .{ r ++ ".max_req_rate = 1, .req_burst = 0.5, .actions = .{.log} } } }", "rule a: req_burst: at least 1" },
        .{ r ++ ".max_req_rate = 1000000, .req_burst = 3, .actions = .{.log} } } }", "rule a: a burst of more than 2147483" },
        .{ r ++ ".ja3 = .{\"12\"}, .actions = .{.close} } } }", "rule a: '12' is not a ja3 fingerprint" },
        .{ r ++ ".ja4 = .{\"t13d1516h2_8daaf6152771_02713d6af86x\"}, .actions = .{.close} } } }", "rule a: 't13d1516h2_8daaf6152771_02713d6af86x' is not a ja4 fingerprint" },
        .{ r ++ ".addresses = .{\"x\"}, .max_req_rate = 1, .actions = .{.log} } } }", "a: 'x' is not an address or a range" },
        .{ r ++ ".max_req_rate = 1, .actions = .{ .reject, .close } } } }", "rule a: reject answers and close does not: one of them" },
    };
    for (cases) |c| {
        var arena: std.heap.ArenaAllocator = .init(testing.allocator);
        defer arena.deinit();
        var counters: Counters = .init(testing.allocator);
        defer counters.deinit();
        var why: []const u8 = "";
        try testing.expectError(error.InvalidShield, Shield.parse(testing.allocator, arena.allocator(), testing.io, .zon, c[0], &counters, &why));
        try testing.expectEqualStrings(c[1], why);
    }
    // A key it doesn't have, in either format: where.
    for ([_]config.Format{ .zon, .json }, [_][]const u8{ ".{\n .rate = 1 }", "{\n \"rate\": 1 }" }) |format, text| {
        var arena: std.heap.ArenaAllocator = .init(testing.allocator);
        defer arena.deinit();
        var counters: Counters = .init(testing.allocator);
        defer counters.deinit();
        var why: []const u8 = "";
        try testing.expectError(error.InvalidShield, Shield.parse(testing.allocator, arena.allocator(), testing.io, format, text, &counters, &why));
        try testing.expectStringStartsWith(why, "2:");
    }
}

test "the first rule that matches is acted on; within a rule every rate must be over" {
    var t: TestShield = undefined;
    try t.init(.zon,
        \\.{ .rules = .{
        \\    .{ .name = "both", .max_req_rate = 2, .max_conn_rate = 1, .actions = .{.close} },
        \\    .{ .name = "requests", .max_req_rate = 5, .actions = .{.reject} },
        \\} }
    );
    defer t.deinit();
    const s = &t.s;
    const ip = addr("192.0.2.1");
    // Over the first rule's rate of requests, not of connections: the
    // second's turn comes at its own rate.
    try testing.expectEqual(5, timesServed(s, .request, ip, 0));
    try testing.expectEqual(Verdict{ .reject = 1 }, s.event(.request, ip, 0));
    try testing.expectEqual(Verdict{ .reject = 1 }, s.event(.connection, ip, 0));
    // Now both of the first's.
    try testing.expectEqual(Verdict.close, s.event(.connection, ip, 0));
    try testing.expectEqual(Verdict.close, s.event(.request, ip, 0));
    // Another address is not concerned; nor this one in time.
    try testing.expectEqual(Verdict.serve, s.event(.request, addr("192.0.2.2"), 0));
    try testing.expectEqual(Verdict.serve, s.event(.request, ip, 60_000));
}

test "a rejected client is told how long to wait" {
    var t: TestShield = undefined;
    try t.init(.zon, ".{ .rules = .{ .{ .name = \"r\", .max_req_rate = 2, .actions = .{.reject} } } }");
    defer t.deinit();
    const ip = addr("192.0.2.1");
    for (0..8) |_| _ = t.s.event(.request, ip, 0);
    // Six over and one to come, at two a second.
    try testing.expectEqual(Verdict{ .reject = 4 }, t.s.event(.request, ip, 0));
    try testing.expectEqual(Verdict.serve, t.s.event(.request, ip, 4000));
}

test "a blocked address: its connections are refused, IPv6 by /64" {
    var t: TestShield = undefined;
    try t.init(.zon, ".{ .rules = .{ .{ .name = \"r\", .max_req_rate = 1, .actions = .{.block} } } }");
    defer t.deinit();
    const s = &t.s;
    try testing.expectEqual(Verdict.serve, s.connection(addr("2001:db8::1")));
    // Its own rate, spread over addresses of one /64.
    try testing.expectEqual(Verdict.serve, s.request(addr("2001:db8::1")));
    try testing.expectEqual(Verdict.serve, s.request(addr("2001:db8::2")));
    try testing.expectEqual(Verdict.close, s.connection(addr("2001:db8::3")));
    try testing.expectEqual(Verdict.serve, s.connection(addr("2001:db8:0:1::3")));
    try testing.expectEqual(1, t.counters.blocked.load(.monotonic));
    try testing.expectEqual(1, t.counters.refused.load(.monotonic));
}

test "trusted addresses are not counted; those a rule names have its limit, not the others'" {
    var t: TestShield = undefined;
    try t.init(.zon,
        \\.{ .trusted = .{"10.0.0.0/8"}, .rules = .{
        \\    .{ .name = "all", .max_req_rate = 3, .actions = .{.close} },
        \\    .{ .name = "conns", .max_conn_rate = 2, .actions = .{.close} },
        \\    .{ .name = "partner", .max_req_rate = 50, .addresses = .{"192.0.2.0/24"}, .actions = .{.close} },
        \\} }
    );
    defer t.deinit();
    const s = &t.s;
    for (0..100) |_| try testing.expectEqual(Verdict.serve, s.request(addr("10.1.1.1")));
    try testing.expectEqual(0, s.tables[0].?.stats().used);
    try testing.expectEqual(3, timesServed(s, .request, addr("198.51.100.1"), 0));
    try testing.expectEqual(50, timesServed(s, .request, addr("192.0.2.1"), 0));
    // The rate "partner" does not limit is still the general rule's.
    try testing.expectEqual(2, timesServed(s, .connection, addr("192.0.2.2"), 0));
}

test "fingerprints: either kind; with a rate, both; only on the ClientHello" {
    var t: TestShield = undefined;
    try t.init(.zon,
        \\.{ .rules = .{
        \\    .{ .name = "bad", .ja3 = .{"0123456789abcdef0123456789abcdef"}, .ja4 = .{"t13d1516h2_8daaf6152771_02713d6af862"}, .actions = .{.close} },
        \\    .{ .name = "busy", .ja4 = .{"t12d1516h2_8daaf6152771_02713d6af862"}, .max_conn_rate = 1, .actions = .{.close} },
        \\} }
    );
    defer t.deinit();
    const s = &t.s;
    const ip = addr("192.0.2.1");
    const bad3: fingerprint.Fingerprints = .{ .ja3 = "0123456789abcdef0123456789abcdef".*, .ja4 = "t13d1516h2_8daaf6152771_000000000000".* };
    const bad4: fingerprint.Fingerprints = .{ .ja4 = "t13d1516h2_8daaf6152771_02713d6af862".* };
    const good: fingerprint.Fingerprints = .{ .ja3 = "00000000000000000000000000000000".*, .ja4 = "t13d1516h2_8daaf6152771_000000000000".* };
    const busy: fingerprint.Fingerprints = .{ .ja4 = "t12d1516h2_8daaf6152771_02713d6af862".* };
    try testing.expectEqual(Verdict.close, s.hello(ip, &bad3));
    try testing.expectEqual(Verdict.close, s.hello(ip, &bad4));
    try testing.expectEqual(Verdict.serve, s.hello(ip, &good));
    try testing.expectEqual(Verdict.serve, s.hello(ip, &.{}));
    // Over the rate alone is not enough, nor the fingerprint.
    try testing.expectEqual(Verdict.serve, s.hello(ip, &busy));
    for (0..3) |_| try testing.expectEqual(Verdict.serve, s.connection(ip));
    try testing.expectEqual(Verdict.serve, s.request(ip));
    try testing.expectEqual(Verdict.close, s.hello(ip, &busy));
    try testing.expectEqual(Verdict.serve, s.hello(ip, &good));
}

test "a reload keeps balances and blocks: whether or not the rules changed" {
    const rule = ".{ .name = \"r\", .max_req_rate = 1, .req_burst = 3, .actions = .{ .block, .close } }";
    const other = ".{ .name = \"new\", .max_conn_rate = 9, .actions = .{.log} }, ";
    const ip = addr("192.0.2.1");
    const v6 = addr("2001:db8::1");
    for ([_][]const u8{
        ".{ .rules = .{" ++ rule ++ "} }",
        ".{ .rules = .{" ++ other ++ rule ++ "} }",
        ".{ .slots = 100, .rules = .{" ++ rule ++ "} }",
        ".{ .ipv6_prefix = 56, .rules = .{" ++ rule ++ "} }",
    }, 0..) |text, n| {
        var a: TestShield = undefined;
        try a.init(.zon, ".{ .rules = .{" ++ rule ++ "} }");
        defer a.deinit();
        for (0..4) |_| _ = a.s.request(ip);
        for (0..4) |_| _ = a.s.request(v6);
        try testing.expectEqual(Verdict.close, a.s.connection(v6));
        var b: TestShield = undefined;
        try b.init(.zon, text);
        defer b.deinit();
        try testing.expectEqual(Verdict.serve, b.s.connection(ip)); // control
        b.s.takeOver(&a.s);
        try testing.expectEqual(n == 0, b.s.tables[0].? == a.s.tables[0].?);
        try testing.expectEqual(Verdict.close, b.s.connection(ip));
        try testing.expectEqual(Verdict.close, b.s.request(ip));
        // IPv6 was cut to another prefix in the last.
        try testing.expectEqual(@as(Verdict, if (n == 3) .serve else .close), b.s.connection(v6));
    }
}

test "log lines: once an interval for an address, and not too many in all" {
    var g: Gate = .{};
    const io = testing.io;
    const key = addr("192.0.2.1").bytes;
    try testing.expectEqual(.log, g.ask(io, key, 10_000, 0));
    try testing.expectEqual(.lately, g.ask(io, key, 10_000, 9_999));
    try testing.expectEqual(.log, g.ask(io, key, 10_000, 10_000));
    var logged: usize = 0;
    for (0..1000) |n| {
        const k = remap.Ip.fromV4(.{ 10, 0, cast(u8, n / 256), cast(u8, n % 256) }).bytes;
        if (g.ask(io, k, 10_000, 20_000) == .log) logged += 1;
    }
    try testing.expectEqual(Gate.per_second, logged);
    try testing.expectEqual(.log, g.ask(io, key, 10_000, 21_000));
}

test "what a log line says" {
    var t: TestShield = undefined;
    try t.init(.zon, ".{ .rules = .{ .{ .name = \"too many\", .max_req_rate = 1, .actions = .{ .close, .log } } } }");
    defer t.deinit();
    var buf: [256]u8 = undefined;
    var w: Io.Writer = .fixed(&buf);
    try t.s.writeLine(&w, &t.s.rules[0], addr("192.0.2.1"), null);
    try testing.expectEqualStrings("burrow: shield: client=192.0.2.1 actions=log,close rule=too many", w.buffered());
    w = .fixed(&buf);
    try t.s.writeLine(&w, &t.s.rules[0], addr("2001:db8::1"), .{ .kind = .ja3, .text = "abc" });
    try testing.expectEqualStrings("burrow: shield: client=2001:db8::1 counted_as=/64 actions=log,close ja3=abc rule=too many", w.buffered());
}

test "blocked addresses: listed, undone by any address of their range, with what was counted" {
    var t: TestShield = undefined;
    try t.init(.zon, ".{ .rules = .{ .{ .name = \"r\", .max_req_rate = 1, .actions = .{.block} }, .{ .name = \"c\", .max_conn_rate = 1000, .actions = .{.log} } } }");
    defer t.deinit();
    const s = &t.s;
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const ips = [_]remap.Ip{ addr("192.0.2.1"), addr("192.0.2.2"), addr("2001:db8::1") };
    for (ips) |ip| for (0..3) |_| {
        _ = s.request(ip);
    };
    const list = try s.blockedNow(a, 10);
    try testing.expectEqual(3, list.total);
    try testing.expectEqual(3, list.blocked.len);
    for (list.blocked) |b| {
        try testing.expect(299 <= b.for_s and b.for_s <= 300);
        // What it says is what undoes it.
        try testing.expect(s.blocks.blocked(s.parseKey(b.address).?, watchdog.nowMs(s.io)));
    }
    try testing.expectEqualStrings("2001:db8::/64", try s.keyText(a, s.keyOf(ips[2])));
    const cut = try s.blockedNow(a, 1);
    try testing.expectEqual(3, cut.total);
    try testing.expectEqual(1, cut.blocked.len);

    const r = try s.report(a);
    try testing.expectEqual(3, r.blocked_now);
    try testing.expectEqual(6, r.rules[0].matched);
    try testing.expectEqual(0, r.rules[1].matched);
    try testing.expectEqual(9, r.requests.?.events);
    try testing.expect(r.connections != null and r.h2_errors == null);

    for ([_][]const u8{ "", "x", "192.0.2.0/24", "2001:db8::/56", "2001:db8::/64/64" }) |bad| try testing.expectEqual(null, s.parseKey(bad));
    try testing.expect(std.meta.eql(s.parseKey("192.0.2.1"), s.parseKey("192.0.2.1/32")));
    try testing.expect(s.unblock(s.parseKey("2001:db8::ffff").?));
    try testing.expect(s.unblock(s.parseKey("192.0.2.1").?));
    try testing.expect(!s.unblock(s.parseKey("192.0.2.1").?));
    // Not blocked again by what it had asked for before.
    for ([_]remap.Ip{ ips[0], ips[2] }) |ip| {
        try testing.expectEqual(Verdict.serve, s.connection(ip));
        try testing.expectEqual(Verdict.serve, s.request(ip));
        try testing.expectEqual(Verdict.serve, s.connection(ip));
    }
    try testing.expectEqual(Verdict.close, s.connection(ips[1])); // control
    try testing.expectEqual(1, s.clear());
    try testing.expectEqual(Verdict.serve, s.connection(ips[1]));
}

test "connections open: refused past the limit, IPv6 by /64; some addresses have their own; with a rate, both" {
    var t: TestShield = undefined;
    try t.init(.zon,
        \\.{ .trusted = .{"10.0.0.0/8"}, .rules = .{
        \\    .{ .name = "both", .max_req_rate = 1, .max_connections = 1, .actions = .{.reject} },
        \\    .{ .name = "all", .max_connections = 2, .actions = .{.close} },
        \\    .{ .name = "partner", .max_connections = 4, .addresses = .{"192.0.2.0/24"}, .actions = .{.close} },
        \\} }
    );
    defer t.deinit();
    const s = &t.s;
    // As the server does: counted, and taken off again if refused.
    const allowed = struct {
        fn f(sh: *Shield, n: usize, first: remap.Ip) usize {
            var ip = first;
            var got: usize = 0;
            for (0..n) |_| {
                std.debug.assert(sh.counters.open.add(sh.io, ip.bytes));
                if (sh.connection(ip) == .close) sh.counters.open.remove(sh.io, ip.bytes) else got += 1;
                if (!table.isV4(ip.bytes)) ip.bytes[15] += 1;
            }
            return got;
        }
    }.f;
    try testing.expectEqual(2, allowed(s, 5, addr("198.51.100.1")));
    try testing.expectEqual(2, allowed(s, 5, addr("2001:db8::1")));
    try testing.expectEqual(4, allowed(s, 9, addr("192.0.2.1")));
    try testing.expectEqual(9, allowed(s, 9, addr("10.0.0.1")));
    // One that ends makes room for one.
    s.counters.open.remove(s.io, addr("198.51.100.1").bytes);
    try testing.expectEqual(1, allowed(s, 5, addr("198.51.100.1")));
    // Requests on those open are no concern of the limit's alone.
    try testing.expectEqual(Verdict.serve, s.event(.request, addr("198.51.100.1"), 0));
    // The rate's turn: over both; and over the rate with one open.
    try testing.expectEqual(Verdict{ .reject = 2 }, s.event(.request, addr("198.51.100.1"), 0));
    try testing.expectEqual(1, allowed(s, 1, addr("198.51.100.2")));
    for (0..5) |_| try testing.expectEqual(Verdict.serve, s.event(.request, addr("198.51.100.2"), 0));

    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    try testing.expectEqual(table.Open.Stats{ .connections = 18, .addresses = 5, .most = 9 }, (try s.report(arena.allocator())).open.?);
}

test "a fingerprint with a limit on connections open: both" {
    var t: TestShield = undefined;
    try t.init(.zon, ".{ .rules = .{ .{ .name = \"r\", .ja4 = .{\"t13d1516h2_8daaf6152771_02713d6af862\"}, .max_connections = 1, .actions = .{.close} } } }");
    defer t.deinit();
    const s = &t.s;
    const ip = addr("192.0.2.1");
    const print: fingerprint.Fingerprints = .{ .ja4 = "t13d1516h2_8daaf6152771_02713d6af862".* };
    for ([_]Verdict{ .serve, .close }) |want| {
        try testing.expect(s.counters.open.add(s.io, ip.bytes));
        try testing.expectEqual(Verdict.serve, s.connection(ip));
        try testing.expectEqual(want, s.hello(ip, &print));
    }
    try testing.expectEqual(Verdict.serve, s.hello(ip, &.{}));
}
