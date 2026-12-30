//! Revalidation rules (docs/revalidate.md): a rule, a regular expression
//! and a time, makes every stored response whose URL it matches, and
//! that the origin last vouched for at that time or before, be validated
//! before it is served again. Rules are kept at the edge. Each request
//! an edge sends its parent carries those for its URL, signed, so that
//! the parent validates its own copy too, and so on up to the origin.
//!
//! After Apache Traffic Server's regex_revalidate, and a successor of it
//! that passes its rules up in a header.

const std = @import("std");
const cast = @import("cast").cast;
const config = @import("../../config.zig");
const http = @import("../../http.zig");
const cose = @import("../cat/cose.zig");
const regex = @import("rules").regex;
pub const commands = @import("sign.zig");

test {
    _ = commands;
}

/// The request field rules are passed up in: a list (RFC 9110 §5.6.1) of
/// `REGEX EXPIRES TIME SIGNATURE`, newest first, the expression
/// percent-encoded, the signature in base64url. Taken out of every
/// request burrow receives.
pub const field = "X-Revalidate-Rule";

/// The longest expression.
pub const max_regex_len = 1024;
/// The most rules one file has, and burrow remembers of those passed up.
const max_rules = 1024;
/// The most passed up with a request, and the bytes they may take. The
/// newest alone decides what is stale: those left out only arrive later.
const max_passed = 8;
const max_passed_len = 4096;
/// How far ahead of burrow's clock a rule's time may be, in seconds.
pub const max_ahead = 300;

/// A rule's `revalidate` file, ZON or JSON.
pub const File = struct {
    /// Those who sign rules. With any, every rule must be signed, and
    /// rules are passed up; with none, the rules are for this burrow only.
    keys: []const KeyFile = &.{},
    /// Whether rules in requests are taken: at tiers whose clients are
    /// burrows.
    accept: bool = false,
    /// Which URL the rules are matched with, here: not passed up.
    url_type: UrlType = .remap,
    rules: []const RuleText = &.{},

    pub const KeyFile = struct {
        /// es256 or ps256: a tier that checks signatures cannot make them.
        alg: cose.Algorithm,
        /// In PEM.
        public_key_file: []const u8,
    };

    pub const RuleText = struct {
        /// Matched, unanchored, with the URL `url_type` says.
        regex: []const u8,
        /// Seconds since 1970: stored responses as old as `time` are
        /// stale, until `expires`.
        time: i64,
        expires: i64,
        signature: []const u8 = "",
    };
};

/// The URL a response is stored by, after remapping (`Request.cache_url`),
/// or the client's. As `url_sig` names them.
pub const UrlType = enum { remap, pristine };

/// A rule of the file.
const Own = struct {
    /// As it is passed up; "" unless it is signed.
    wire: []const u8,
    regex: regex.Regex,
    time: i64,
    expires: i64,

    fn newer(_: void, a: Own, b: Own) bool {
        return b.time < a.time;
    }
};

/// What applies to a request.
pub const Due = struct {
    /// Stored responses as old as this are stale.
    time: i64,
    /// For the parent; "": nothing.
    passed: []const u8,
};

/// The rules a request carried, those that are good.
pub const Carried = []const One;
const One = struct { wire: []const u8, time: i64 };

pub const Revalidate = struct {
    keys: []const cose.Key,
    accept: bool,
    url_type: UrlType,
    /// Newest first.
    rules: []const Own,
    /// Who signs its rules: what is remembered for other keys is not used.
    /// Not which remap rule it is: several may share stored responses.
    scope: [32]u8,

    pub const LoadError = error{ InvalidRules, OutOfMemory };

    /// Reads the file at `path` and the keys it names; `why` is the reason it cannot. `deinit` it.
    pub fn load(arena: std.mem.Allocator, io: std.Io, path: []const u8, why: *[]const u8) LoadError!Revalidate {
        const now = std.Io.Clock.real.now(io).toSeconds();
        return parse(arena, io, config.formatOf(path), try read(arena, io, path, why), now, why);
    }

    pub fn parse(arena: std.mem.Allocator, io: std.Io, format: config.Format, bytes: []const u8, now: i64, why: *[]const u8) LoadError!Revalidate {
        var d: config.Diagnostic = .{};
        const f = config.parseAs(File, format, arena, bytes, &d) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => return fail(arena, why, "{d}:{d}: {s}", .{ d.line, d.column, d.message }),
        };
        if (f.accept and f.keys.len == 0) return fail(arena, why, "accept needs keys: rules from anyone would be taken", .{});
        if (max_rules < f.rules.len) return fail(arena, why, "more than {d} rules", .{max_rules});
        var scope: std.crypto.hash.sha2.Sha256 = .init(.{});
        var keys: std.ArrayList(cose.Key) = .empty;
        errdefer for (keys.items) |k| k.deinit();
        for (f.keys) |k| {
            try keys.ensureUnusedCapacity(arena, 1);
            const pem = try read(arena, io, k.public_key_file, why);
            var key_why: []const u8 = "";
            keys.appendAssumeCapacity(cose.Key.fromPem(k.alg, pem, &key_why) catch
                return fail(arena, why, "key '{s}': {s}", .{ k.public_key_file, key_why }));
            scope.update("\x00");
            scope.update(pem);
        }
        var rules: std.ArrayList(Own) = .empty;
        errdefer for (rules.items) |r| r.regex.deinit();
        for (f.rules) |r| {
            var rule_why: []const u8 = "";
            const re = check(arena, r, now, &rule_why) catch |err| switch (err) {
                error.OutOfMemory => return error.OutOfMemory,
                error.InvalidRules => return fail(arena, why, "rule '{s}': {s}", .{ r.regex, rule_why }),
            };
            errdefer re.deinit();
            if (keys.items.len != 0) {
                if (r.signature.len == 0) return fail(arena, why, "rule '{s}': no signature, and the file has keys", .{r.regex});
                const signature = try decode(arena, r.signature);
                if (!verified(keys.items, try signedText(arena, r), signature orelse ""))
                    return fail(arena, why, "rule '{s}': none of the keys made its signature", .{r.regex});
            }
            if (r.expires < now) {
                re.deinit();
                continue;
            }
            try rules.append(arena, .{
                .wire = if (keys.items.len == 0) "" else try wireText(arena, r),
                .regex = re,
                .time = r.time,
                .expires = r.expires,
            });
        }
        std.mem.sort(Own, rules.items, {}, Own.newer);
        return .{ .keys = keys.items, .accept = f.accept, .url_type = f.url_type, .rules = rules.items, .scope = scope.finalResult() };
    }

    pub fn deinit(v: *const Revalidate) void {
        for (v.keys) |k| k.deinit();
        for (v.rules) |r| r.regex.deinit();
    }

    /// The rules in `sent`, the values of a request's fields named
    /// `field`, that are good, newest first. `table` remembers them.
    /// The first that is not ends it, so that no request costs more than
    /// one signature checked in vain; one that is costs a check only the
    /// first time.
    pub fn take(v: *const Revalidate, arena: std.mem.Allocator, table: *Table, gpa: std.mem.Allocator, io: std.Io, sent: []const []const u8, now: i64) error{OutOfMemory}!Carried {
        if (!v.accept) return &.{};
        var out: std.ArrayList(One) = .empty;
        var seen: usize = 0;
        // Looked through without the lock, which every request takes.
        var set = table.acquire(io);
        defer if (set) |s| s.release(gpa);
        fields: for (sent) |value| {
            var it = std.mem.splitScalar(u8, value, ',');
            while (it.next()) |part| {
                const wire = std.mem.trim(u8, part, " \t");
                if (wire.len == 0) continue;
                if (seen == max_passed) break :fields;
                seen += 1;
                switch (try v.judge(arena, table, &set, gpa, io, wire, now)) {
                    .good => |time| try out.append(arena, .{ .wire = wire, .time = time }),
                    .expired => {},
                    .bad => {
                        table.refuse();
                        break :fields;
                    },
                }
            }
        }
        return out.items;
    }

    /// Good, with its time, if a key of the file's signed it. Whose an
    /// expired one is does not matter. `set`, the table's, is made anew if
    /// the rule is.
    fn judge(v: *const Revalidate, arena: std.mem.Allocator, table: *Table, set: *?*Table.Set, gpa: std.mem.Allocator, io: std.Io, wire: []const u8, now: i64) error{OutOfMemory}!union(enum) { good: i64, expired, bad } {
        const p = try Parsed.of(arena, wire) orelse return .bad;
        if (p.expires < now) return .expired;
        if (now + max_ahead < p.time) return .bad;
        if (if (set.*) |s| !s.knows(&v.scope, wire) else true) {
            _ = table.checked.fetchAdd(1, .monotonic);
            if (!verified(v.keys, p.signed, p.signature)) return .bad;
            try table.learn(gpa, io, &v.scope, wire, p.regex, p.time, p.expires, now);
            if (set.*) |s| s.release(gpa);
            set.* = table.acquire(io);
        }
        return .{ .good = p.time };
    }

    /// No rule is newer: a response the origin vouched for after this is
    /// not looked at further.
    pub fn newest(v: *const Revalidate, table: *const Table, carried: Carried) i64 {
        var t: i64 = if (v.rules.len == 0) std.math.minInt(i64) else v.rules[0].time;
        if (v.accept) t = @max(t, table.newest.load(.acquire));
        for (carried) |c| t = @max(t, c.time);
        return t;
    }

    /// What applies to a request for `url`, the one `url_type` says: the rules it carried (its
    /// sender matched them, with the URL as it has it), the file's, and
    /// those remembered.
    pub fn due(v: *const Revalidate, arena: std.mem.Allocator, table: *Table, gpa: std.mem.Allocator, io: std.Io, url: []const u8, carried: Carried, now: i64) error{OutOfMemory}!?Due {
        var all: std.ArrayList(One) = .empty;
        try all.appendSlice(arena, carried);
        for (v.rules) |*r| if (now <= r.expires and matches(r.regex, url)) try all.append(arena, .{ .wire = r.wire, .time = r.time });
        if (v.accept) if (table.acquire(io)) |set| {
            defer set.release(gpa);
            for (set.rules) |r| {
                if (r.expires < now or !std.mem.eql(u8, &r.scope, &v.scope)) continue;
                const re = r.regex orelse continue;
                if (matches(re, url)) try all.append(arena, .{ .wire = try arena.dupe(u8, r.wire), .time = r.time });
            }
        };
        if (all.items.len == 0) return null;
        std.mem.sort(One, all.items, {}, struct {
            fn newer(_: void, a: One, b: One) bool {
                return b.time < a.time;
            }
        }.newer);
        var passed: std.ArrayList(u8) = .empty;
        var n: usize = 0;
        next: for (all.items, 0..) |one, i| {
            if (one.wire.len == 0) continue;
            for (all.items[0..i]) |before| if (std.mem.eql(u8, before.wire, one.wire)) continue :next;
            if (n == max_passed or (n != 0 and max_passed_len < passed.items.len + 2 + one.wire.len)) break;
            if (n != 0) try passed.appendSlice(arena, ", ");
            try passed.appendSlice(arena, one.wire);
            n += 1;
        }
        return .{ .time = all.items[0].time, .passed = passed.items };
    }
};

/// Rules passed up to this burrow, which it applies to other requests
/// too: whichever edge has them. In memory, through a reload.
pub const Table = struct {
    mutex: std.Io.Mutex = .init,
    set: ?*Set = null,
    /// The newest rule's time.
    newest: std.atomic.Value(i64) = .init(std.math.minInt(i64)),
    forced: std.atomic.Value(u64) = .init(0),
    refused: std.atomic.Value(u64) = .init(0),
    /// Signatures checked, for the tests.
    checked: std.atomic.Value(u64) = .init(0),

    const Rule = struct {
        refs: std.atomic.Value(u32) = .init(1),
        scope: [32]u8,
        wire: []const u8,
        /// `hashOf` these two.
        hash: u64,
        /// Null: one PCRE2 does not take.
        regex: ?regex.Regex,
        time: i64,
        expires: i64,

        fn release(r: *Rule, gpa: std.mem.Allocator) void {
            if (r.refs.fetchSub(1, .acq_rel) != 1) return;
            if (r.regex) |re| re.deinit();
            gpa.free(r.wire);
            gpa.destroy(r);
        }
    };

    fn hashOf(scope: *const [32]u8, wire: []const u8) u64 {
        var h: std.hash.Wyhash = .init(0);
        h.update(scope);
        h.update(wire);
        return h.final();
    }

    /// Rules by scope and wire text. The hash needs no secret: only rules
    /// whose signature was good get in.
    const Index = std.HashMapUnmanaged(*const Rule, void, struct {
        pub fn hash(_: @This(), r: *const Rule) u64 {
            return r.hash;
        }
        pub fn eql(_: @This(), a: *const Rule, b: *const Rule) bool {
            return a == b;
        }
    }, std.hash_map.default_max_load_percentage);

    /// The rules at one time. Never changed, so requests look them up and
    /// match them without the lock.
    const Set = struct {
        refs: std.atomic.Value(u32) = .init(1),
        rules: []*Rule,
        index: Index,

        const Wanted = struct { scope: *const [32]u8, wire: []const u8 };
        const ByText = struct {
            pub fn hash(_: ByText, w: Wanted) u64 {
                return hashOf(w.scope, w.wire);
            }
            pub fn eql(_: ByText, w: Wanted, r: *const Rule) bool {
                return std.mem.eql(u8, r.wire, w.wire) and std.mem.eql(u8, &r.scope, w.scope);
            }
        };

        /// Whether `wire` is one remembered, its signature checked then.
        fn knows(s: *const Set, scope: *const [32]u8, wire: []const u8) bool {
            return s.index.containsAdapted(@as(Wanted, .{ .scope = scope, .wire = wire }), ByText{});
        }

        fn release(s: *Set, gpa: std.mem.Allocator) void {
            if (s.refs.fetchSub(1, .acq_rel) != 1) return;
            for (s.rules) |r| r.release(gpa);
            s.index.deinit(gpa);
            gpa.free(s.rules);
            gpa.destroy(s);
        }
    };

    pub const Stats = struct {
        /// Hits validated because of a rule.
        forced: u64,
        /// Rules passed up to this burrow and remembered.
        learned: u64,
        /// Requests with a rule that was not good.
        refused: u64,
    };

    pub fn deinit(t: *Table, gpa: std.mem.Allocator) void {
        if (t.set) |s| s.release(gpa);
        t.set = null;
    }

    pub fn stats(t: *Table, io: std.Io) Stats {
        t.mutex.lockUncancelable(io);
        defer t.mutex.unlock(io);
        return .{
            .forced = t.forced.load(.monotonic),
            .learned = if (t.set) |s| s.rules.len else 0,
            .refused = t.refused.load(.monotonic),
        };
    }

    fn refuse(t: *Table) void {
        if (t.refused.fetchAdd(1, .monotonic) == 0)
            std.debug.print("burrow: a request has a revalidation rule that no key here signed, or that is from the future: ignored (the stats count them)\n", .{});
    }

    fn acquire(t: *Table, io: std.Io) ?*Set {
        t.mutex.lockUncancelable(io);
        defer t.mutex.unlock(io);
        const s = t.set orelse return null;
        _ = s.refs.fetchAdd(1, .monotonic);
        return s;
    }

    /// Which of `rules` makes room for one more of `scope`: the oldest of
    /// the scope that has the most, the one more counted, and `scope` itself
    /// where another has as many. So whoever signs many pushes out their own,
    /// and not another's while they have more.
    fn leastMissed(gpa: std.mem.Allocator, rules: []const *Rule, scope: *const [32]u8) error{OutOfMemory}!usize {
        const Held = struct { n: usize = 0, oldest: usize = 0 };
        var scopes: std.AutoArrayHashMapUnmanaged([32]u8, Held) = .empty;
        defer scopes.deinit(gpa);
        for (rules, 0..) |r, i| {
            const got = try scopes.getOrPut(gpa, r.scope);
            const h = got.value_ptr;
            if (!got.found_existing) h.* = .{ .oldest = i };
            h.n += 1;
            if (r.time < rules[h.oldest].time) h.oldest = i;
        }
        var most: Held = .{};
        if (scopes.get(scope.*)) |own| most = .{ .n = own.n + 1, .oldest = own.oldest };
        for (scopes.values()) |h| if (most.n < h.n) {
            most = h;
        };
        return most.oldest;
    }

    /// Remembers a rule, also an older one of the same expression: edges
    /// send both, and one not remembered would have its signature checked
    /// each time. With no room, one goes (`leastMissed`).
    fn learn(t: *Table, gpa: std.mem.Allocator, io: std.Io, scope: *const [32]u8, wire: []const u8, pattern: []const u8, time: i64, expires: i64, now: i64) error{OutOfMemory}!void {
        const rule = try gpa.create(Rule);
        {
            errdefer gpa.destroy(rule);
            var err: regex.CompileError = .{ .offset = 0 };
            rule.* = .{
                .scope = scope.*,
                .wire = try gpa.dupe(u8, wire),
                .hash = hashOf(scope, wire),
                .regex = regex.compile(pattern, false, &err) catch null,
                .time = time,
                .expires = expires,
            };
        }
        defer rule.release(gpa);

        t.mutex.lockUncancelable(io);
        defer t.mutex.unlock(io);
        const old: []const *Rule = if (t.set) |s| s.rules else &.{};
        var keep: std.ArrayList(*Rule) = .empty;
        defer keep.deinit(gpa);
        try keep.ensureTotalCapacity(gpa, old.len + 1);
        for (old) |r| {
            if (r.expires < now) continue;
            // Learned meanwhile.
            if (std.mem.eql(u8, &r.scope, scope) and std.mem.eql(u8, r.wire, wire)) return;
            keep.appendAssumeCapacity(r);
        }
        if (max_rules <= keep.items.len) _ = keep.swapRemove(try leastMissed(gpa, keep.items, scope));
        keep.appendAssumeCapacity(rule);
        const set = try gpa.create(Set);
        errdefer gpa.destroy(set);
        var index: Index = .empty;
        errdefer index.deinit(gpa);
        try index.ensureTotalCapacity(gpa, @intCast(keep.items.len));
        for (keep.items) |r| index.putAssumeCapacity(r, {});
        set.* = .{ .rules = try gpa.dupe(*Rule, keep.items), .index = index };
        var newest: i64 = std.math.minInt(i64);
        for (set.rules) |r| {
            _ = r.refs.fetchAdd(1, .monotonic);
            newest = @max(newest, r.time);
        }
        if (t.set) |s| s.release(gpa);
        t.set = set;
        t.newest.store(newest, .release);
    }
};

/// A rule as it is passed up, taken apart.
const Parsed = struct {
    regex: []const u8,
    time: i64,
    expires: i64,
    signed: []const u8,
    signature: []const u8,

    fn of(arena: std.mem.Allocator, wire: []const u8) error{OutOfMemory}!?Parsed {
        var it = std.mem.splitScalar(u8, wire, ' ');
        const encoded = it.next() orelse return null;
        const expires = it.next() orelse return null;
        const time = it.next() orelse return null;
        const signature = it.next() orelse return null;
        if (it.next() != null or encoded.len == 0 or 3 * max_regex_len < encoded.len) return null;
        const pattern = std.Uri.percentDecodeInPlace(try arena.dupe(u8, encoded));
        return .{
            .regex = pattern,
            .time = number(time) orelse return null,
            .expires = number(expires) orelse return null,
            .signed = try std.mem.concat(arena, u8, &.{ pattern, " ", expires, " ", time }),
            .signature = try decode(arena, signature) orelse return null,
        };
    }
};

/// Digits only (parseInt would take a sign and underscores).
fn number(text: []const u8) ?i64 {
    if (text.len == 0 or 15 < text.len) return null;
    for (text) |c| if (!std.ascii.isDigit(c)) return null;
    return std.fmt.parseInt(i64, text, 10) catch null;
}

/// What a rule's signature is of.
pub fn signedText(arena: std.mem.Allocator, r: File.RuleText) error{OutOfMemory}![]const u8 {
    return std.fmt.allocPrint(arena, "{s} {d} {d}", .{ r.regex, r.expires, r.time });
}

fn wireText(arena: std.mem.Allocator, r: File.RuleText) error{OutOfMemory}![]const u8 {
    var out: std.ArrayList(u8) = .empty;
    for (r.regex) |c| {
        if (std.ascii.isAlphanumeric(c) or std.mem.indexOfScalar(u8, "-._~/:", c) != null)
            try out.append(arena, c)
        else
            try out.print(arena, "%{X:0>2}", .{c});
    }
    try out.print(arena, " {d} {d} {s}", .{ r.expires, r.time, r.signature });
    return out.items;
}

fn decode(arena: std.mem.Allocator, text: []const u8) error{OutOfMemory}!?[]const u8 {
    const d = std.base64.url_safe_no_pad.Decoder;
    const out = try arena.alloc(u8, d.calcSizeForSlice(text) catch return null);
    d.decode(out, text) catch return null;
    return out;
}

fn verified(keys: []const cose.Key, text: []const u8, signature: []const u8) bool {
    for (keys) |k| if (k.verify(signature, text)) return true;
    return false;
}

/// A URL it cannot be matched with (over 4 KiB, or one that takes too
/// long) is taken to match: a response validated for nothing is better
/// than an old one served.
fn matches(re: regex.Regex, url: []const u8) bool {
    return (regex.match(re, url) catch return true) != null;
}

/// The expression of `r` compiled, if `r` is a rule; its signature is not
/// looked at.
pub fn check(arena: std.mem.Allocator, r: File.RuleText, now: i64, why: *[]const u8) Revalidate.LoadError!regex.Regex {
    if (r.regex.len == 0) return fail(arena, why, "no regex", .{});
    if (max_regex_len < r.regex.len) return fail(arena, why, "a regex of more than {d} bytes", .{max_regex_len});
    for (r.regex) |c| if (c < 0x20 or 0x7f <= c) return fail(arena, why, "a regex has printable ASCII only", .{});
    // Zero would be a field left out; and milliseconds are not seconds.
    if (r.time <= 0 or now + max_ahead < r.time) return fail(arena, why, "its time, {d}, is not one past, in seconds since 1970", .{r.time});
    if (r.expires <= r.time) return fail(arena, why, "it expires before its time", .{});
    var err: regex.CompileError = .{ .offset = 0 };
    return regex.compile(r.regex, false, &err) catch |e| switch (e) {
        error.InvalidPattern => fail(arena, why, "regex, at byte {d}: {s}", .{ err.offset, err.text() }),
        error.TooManyGroups => fail(arena, why, "regex: more than {d} groups", .{regex.max_groups}),
        error.NoJit => fail(arena, why, "regex: PCRE2 cannot compile it", .{}),
    };
}

fn read(arena: std.mem.Allocator, io: std.Io, path: []const u8, why: *[]const u8) Revalidate.LoadError![]const u8 {
    return std.Io.Dir.cwd().readFileAlloc(io, path, arena, .limited(4 << 20)) catch |err| switch (err) {
        error.OutOfMemory => error.OutOfMemory,
        else => fail(arena, why, "'{s}': {s}", .{ path, @errorName(err) }),
    };
}

fn fail(arena: std.mem.Allocator, why: *[]const u8, comptime fmt: []const u8, args: anytype) Revalidate.LoadError {
    why.* = try std.fmt.allocPrint(arena, fmt, args);
    return error.InvalidRules;
}

const testing = std.testing;
const td = cose.testdata;

/// Keys from the test data, and rules signed with them.
const Fixture = struct {
    arena: std.heap.ArenaAllocator,
    dir: std.testing.TmpDir,
    private: cose.Key,

    fn init() !Fixture {
        var why: []const u8 = "";
        var f: Fixture = .{ .arena = .init(testing.allocator), .dir = testing.tmpDir(.{}), .private = try .fromPrivatePem(.es256, td.es256_private, &why) };
        try f.dir.dir.writeFile(testing.io, .{ .sub_path = "key.pem", .data = td.es256_public });
        return f;
    }

    fn deinit(f: *Fixture) void {
        f.private.deinit();
        f.dir.cleanup();
        f.arena.deinit();
    }

    fn signed(f: *Fixture, pattern: []const u8, time: i64, expires: i64) !File.RuleText {
        return commands.sign(f.arena.allocator(), f.private, .{ .regex = pattern, .time = time, .expires = expires });
    }

    fn keyPath(f: *Fixture) ![]const u8 {
        return std.fmt.allocPrint(f.arena.allocator(), ".zig-cache/tmp/{s}/key.pem", .{f.dir.sub_path});
    }

    fn load(f: *Fixture, accept: bool, rules: []const File.RuleText, why: *[]const u8) !Revalidate {
        const a = f.arena.allocator();
        var out: std.Io.Writer.Allocating = .init(a);
        try std.json.Stringify.value(.{ .keys = .{.{ .alg = "es256", .public_key_file = try f.keyPath() }}, .accept = accept, .rules = rules }, .{}, &out.writer);
        return .parse(a, testing.io, .json, out.written(), 1000, why);
    }
};

test "the same file in ZON and JSON, and what is wrong with others" {
    var f: Fixture = try .init();
    defer f.deinit();
    const a = f.arena.allocator();
    const r = try f.signed("^https?://a\\.test/x", 900, 2000);
    var why: []const u8 = "";
    const key = try f.keyPath();
    const zon = try std.fmt.allocPrint(a, ".{{ .keys = .{{.{{ .alg = .es256, .public_key_file = \"{s}\" }}}}, .accept = true, .url_type = .pristine, .rules = .{{ {s} }} }}", .{ key, try commands.zonText(a, r) });
    const json = try std.fmt.allocPrint(a, "{{\"keys\": [{{\"alg\": \"es256\", \"public_key_file\": \"{s}\"}}], \"accept\": true, \"url_type\": \"pristine\", \"rules\": [{s}]}}", .{ key, try commands.jsonText(a, r) });
    const one = try Revalidate.parse(a, testing.io, .zon, zon, 1000, &why);
    defer one.deinit();
    const two = try Revalidate.parse(a, testing.io, .json, json, 1000, &why);
    defer two.deinit();
    try testing.expectEqualStrings(one.rules[0].wire, two.rules[0].wire);
    try testing.expectEqual(one.scope, two.scope);
    try testing.expect(one.accept and two.accept);
    try testing.expect(one.url_type == .pristine and two.url_type == .pristine);

    const bad = [_]struct { []const u8, []const u8 }{
        .{ ".{ .accept = true }", "accept needs keys" },
        .{ ".{ .rules = .{.{ .regex = \"a(\", .time = 1, .expires = 2 }} }", "regex, at byte" },
        .{ ".{ .rules = .{.{ .regex = \"\", .time = 1, .expires = 2 }} }", "no regex" },
        .{ ".{ .rules = .{.{ .regex = \"a\", .time = 1301, .expires = 2000 }} }", "is not one past" },
        .{ ".{ .rules = .{.{ .regex = \"a\", .time = 900, .expires = 900 }} }", "expires before" },
        .{ ".{ .rules = .{.{ .regex = \"a\", .expires = 900 }} }", "time" },
    };
    for (bad) |b| {
        try testing.expectError(error.InvalidRules, Revalidate.parse(a, testing.io, .zon, b[0], 1000, &why));
        try testing.expect(std.mem.indexOf(u8, why, b[1]) != null);
    }
    var forged = r;
    forged.time += 1;
    try testing.expectError(error.InvalidRules, f.load(false, &.{forged}, &why));
    try testing.expect(std.mem.indexOf(u8, why, "none of the keys") != null);
    forged.signature = "";
    try testing.expectError(error.InvalidRules, f.load(false, &.{forged}, &why));
    // Without keys: for this burrow only, and not passed up.
    const local = try Revalidate.parse(a, testing.io, .zon, ".{ .rules = .{.{ .regex = \"a\", .time = 1, .expires = 2000 }} }", 1000, &why);
    defer local.deinit();
    try testing.expectEqual(UrlType.remap, local.url_type);
    var t: Table = .{};
    const d = (try local.due(a, &t, testing.allocator, testing.io, "http://a/", &.{}, 1000)).?;
    try testing.expectEqual(cast(i64, 1), d.time);
    try testing.expectEqualStrings("", d.passed);
}

test "an edge's rules reach its parent, which remembers them" {
    var f: Fixture = try .init();
    defer f.deinit();
    const a = f.arena.allocator();
    const gpa = testing.allocator;
    const io = testing.io;
    var why: []const u8 = "";
    const edge = try f.load(false, &.{
        try f.signed("/x", 800, 2000),
        try f.signed("^http://a\\.test/x, y$", 900, 2000),
        try f.signed("/x", 100, 999), // expired
        try f.signed("/z", 950, 2000),
    }, &why);
    defer edge.deinit();
    var none: Table = .{};
    const d = (try edge.due(a, &none, gpa, io, "http://a.test/x, y", &.{}, 1000)).?;
    try testing.expectEqual(cast(i64, 900), d.time);
    try testing.expectEqual(cast(usize, 1), std.mem.count(u8, d.passed, ","));
    try testing.expectEqual(null, try edge.due(a, &none, gpa, io, "http://a.test/q", &.{}, 1000));
    try testing.expectEqual(null, try edge.due(a, &none, gpa, io, "http://a.test/x, y", &.{}, 2001));
    try testing.expectEqual(cast(i64, 950), edge.newest(&none, &.{}));

    const mid = try f.load(true, &.{}, &why);
    defer mid.deinit();
    var t: Table = .{};
    defer t.deinit(gpa);
    const got = try mid.take(a, &t, gpa, io, &.{d.passed}, 1000);
    try testing.expectEqual(cast(usize, 2), got.len);
    try testing.expectEqual(cast(u64, 2), t.stats(io).learned);
    // For the request that carried them, whatever its URL is here; passed
    // on as they came.
    const here = (try mid.due(a, &t, gpa, io, "http://mid/other", got, 1000)).?;
    try testing.expectEqual(cast(i64, 900), here.time);
    try testing.expectEqualStrings(d.passed, here.passed);
    // For others, those that match.
    const other = (try mid.due(a, &t, gpa, io, "http://mid/x", &.{}, 1000)).?;
    try testing.expectEqual(cast(i64, 800), other.time);
    try testing.expectEqual(null, try mid.due(a, &t, gpa, io, "http://mid/q", &.{}, 1000));
    try testing.expectEqual(null, try mid.due(a, &t, gpa, io, "http://mid/x", &.{}, 2001));
    // Not where others sign, nor where they are not accepted.
    try f.dir.dir.writeFile(io, .{ .sub_path = "key.pem", .data = td.es256_public ++ "\n" });
    const elsewhere = try f.load(true, &.{}, &why);
    defer elsewhere.deinit();
    try testing.expectEqual(null, try elsewhere.due(a, &t, gpa, io, "http://mid/x", &.{}, 1000));
    try testing.expectEqual(cast(usize, 0), (try edge.take(a, &t, gpa, io, &.{d.passed}, 1000)).len);
    // Sent again, nothing changes, and no signature is checked: not of an
    // older rule either, when a newer of its expression is known.
    _ = try mid.take(a, &t, gpa, io, &.{d.passed}, 1000);
    try testing.expectEqual(cast(u64, 2), t.stats(io).learned);
    // One that is new is checked once, also if it is there twice.
    const newer = try wireText(a, try f.signed("/x", 960, 2000));
    try testing.expectEqual(cast(usize, 2), (try mid.take(a, &t, gpa, io, &.{ newer, newer }, 1000)).len);
    try testing.expectEqual(cast(u64, 3), t.checked.load(.monotonic));
    for (0..3) |_| _ = try mid.take(a, &t, gpa, io, &.{ newer, d.passed }, 1000);
    try testing.expectEqual(cast(u64, 3), t.checked.load(.monotonic));
    try testing.expectEqual(cast(u64, 3), t.stats(io).learned);
    try testing.expectEqual(cast(i64, 960), mid.newest(&t, &.{}));
    try testing.expectEqual(cast(u64, 0), t.stats(io).refused);
}

test "a rule no key signed is refused, and those after it" {
    var f: Fixture = try .init();
    defer f.deinit();
    const a = f.arena.allocator();
    const gpa = testing.allocator;
    const io = testing.io;
    var why: []const u8 = "";
    const mid = try f.load(true, &.{}, &why);
    defer mid.deinit();
    var t: Table = .{};
    defer t.deinit(gpa);
    const r = try f.signed("/x", 900, 2000);
    const good = try wireText(a, r);
    var forged = r;
    forged.regex = "/y";
    var ahead = try f.signed("/x", 1301, 2000);
    _ = &ahead;
    const bad = [_][]const u8{
        try wireText(a, forged),
        try wireText(a, ahead),
        good[0 .. good.len - 4],
        try std.mem.concat(a, u8, &.{ good, " x" }),
        "/x 2000 900",
        "/x 2000 900 ",
        "/x +2000 900 AAAA",
        "nonsense",
    };
    for (bad, 1..) |b, n| {
        const both = try std.mem.concat(a, u8, &.{ b, ", ", good });
        try testing.expectEqual(cast(usize, 0), (try mid.take(a, &t, gpa, io, &.{both}, 1000)).len);
        try testing.expectEqual(cast(u64, n), t.stats(io).refused);
        try testing.expectEqual(cast(u64, 0), t.stats(io).learned);
    }
    // Control: the good one alone. Expired, it is not refused, nor used.
    try testing.expectEqual(cast(usize, 1), (try mid.take(a, &t, gpa, io, &.{ "", good }, 1000)).len);
    try testing.expectEqual(cast(usize, 0), (try mid.take(a, &t, gpa, io, &.{good}, 2001)).len);
    try testing.expectEqual(cast(u64, bad.len), t.stats(io).refused);
    // Nor is its signature checked; and expired ones count as carried.
    const before = t.checked.load(.monotonic);
    const old = try wireText(a, try f.signed("/x", 800, 999));
    var many: [max_passed + 1][]const u8 = @splat(old);
    many[max_passed] = good;
    try testing.expectEqual(cast(usize, 0), (try mid.take(a, &t, gpa, io, &many, 1000)).len);
    try testing.expectEqual(cast(usize, 1), (try mid.take(a, &t, gpa, io, many[1..], 1000)).len);
    try testing.expectEqual(before, t.checked.load(.monotonic));
}

test "a full table forgets a rule of whoever has the most" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const gpa = testing.allocator;
    const io = testing.io;
    var t: Table = .{};
    defer t.deinit(gpa);
    const Of = struct {
        fn learn(table: *Table, al: std.mem.Allocator, who: u8, time: i64) !void {
            const wire = try std.fmt.allocPrint(al, "/x 9000 {d} AAAA", .{time});
            try table.learn(testing.allocator, testing.io, &@splat(who), wire, "/x", time, 9000, 1000);
        }
        fn knows(table: *Table, al: std.mem.Allocator, who: u8, time: i64) !bool {
            return table.set.?.knows(&@splat(who), try std.fmt.allocPrint(al, "/x 9000 {d} AAAA", .{time}));
        }
        fn count(table: *Table, who: u8) usize {
            var n: usize = 0;
            for (table.set.?.rules) |r| n += @intFromBool(r.scope[0] == who);
            return n;
        }
    };
    // Three of one's, older than all of another's, who signs without end.
    for (1..4) |i| try Of.learn(&t, a, 1, cast(i64, i));
    for (0..max_rules + 100) |i| try Of.learn(&t, a, 2, cast(i64, 100 + i));
    try testing.expectEqual(cast(u64, max_rules), t.stats(io).learned);
    for (1..4) |i| try testing.expect(try Of.knows(&t, a, 1, cast(i64, i)));
    // Of the other's, the oldest went.
    try testing.expect(!try Of.knows(&t, a, 2, 100 + 102));
    try testing.expect(try Of.knows(&t, a, 2, 100 + 103));
    try testing.expectEqual(max_rules - 3, Of.count(&t, 2));
    // One with fewer gets room, older though its rules are, up to as many;
    // one new to a full table too.
    for (4..max_rules) |i| try Of.learn(&t, a, 1, cast(i64, i) - 5000);
    try testing.expectEqual(max_rules / 2, Of.count(&t, 1));
    try testing.expectEqual(max_rules / 2, Of.count(&t, 2));
    try Of.learn(&t, a, 3, 1);
    try testing.expect(try Of.knows(&t, a, 3, 1));
    try testing.expectEqual(cast(u64, max_rules), t.stats(io).learned);
}

test "a full table forgets the oldest, and a request carries a few" {
    var f: Fixture = try .init();
    defer f.deinit();
    const a = f.arena.allocator();
    const gpa = testing.allocator;
    const io = testing.io;
    var t: Table = .{};
    defer t.deinit(gpa);
    const scope: [32]u8 = @splat(1);
    for (0..max_rules + 1) |i| {
        const wire = try std.fmt.allocPrint(a, "/{d} 2000 {d} AAAA", .{ i, 10 + i });
        try t.learn(gpa, io, &scope, wire, wire[0..std.mem.indexOfScalar(u8, wire, ' ').?], cast(i64, 10 + i), 2000, 1000);
    }
    try testing.expectEqual(cast(u64, max_rules), t.stats(io).learned);
    const set = t.set.?;
    try testing.expect(!set.knows(&scope, "/0 2000 10 AAAA"));
    for (1..max_rules + 1) |i|
        try testing.expect(set.knows(&scope, try std.fmt.allocPrint(a, "/{d} 2000 {d} AAAA", .{ i, 10 + i })));
    try testing.expect(!set.knows(&@splat(2), "/1 2000 11 AAAA"));
    // Expired ones make room.
    try t.learn(gpa, io, &scope, "/n 9000 20 AAAA", "/n", 20, 9000, 2001);
    try testing.expectEqual(cast(u64, 1), t.stats(io).learned);

    var rules: [12]File.RuleText = undefined;
    for (&rules, 0..) |*r, i| r.* = try f.signed(try std.fmt.allocPrint(a, "/x|{d}", .{i}), cast(i64, 100 + i), 2000);
    var why: []const u8 = "";
    const edge = try f.load(false, &rules, &why);
    defer edge.deinit();
    const d = (try edge.due(a, &t, gpa, io, "http://a/x", &.{}, 1000)).?;
    try testing.expectEqual(cast(usize, max_passed - 1), std.mem.count(u8, d.passed, ", "));
    try testing.expect(std.mem.startsWith(u8, d.passed, "/x%7C11 2000 111 "));
}
