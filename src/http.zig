//! Header fields as burrow handles them: a list of name/value pairs, in
//! order, with duplicates kept.

const std = @import("std");
const cast = @import("cast").cast;

pub const Field = struct {
    name: []const u8,
    value: []const u8,
};

/// The first value of `name` (case-insensitive), as Go's `Header.Get`.
pub fn get(fields: []const Field, name: []const u8) ?[]const u8 {
    for (fields) |f| if (std.ascii.eqlIgnoreCase(f.name, name)) return f.value;
    return null;
}

pub fn has(fields: []const Field, name: []const u8) bool {
    return get(fields, name) != null;
}

/// Iterates the values of `name`, in order.
pub fn values(fields: []const Field, name: []const u8) ValueIterator {
    return .{ .fields = fields, .name = name };
}

pub const ValueIterator = struct {
    fields: []const Field,
    name: []const u8,
    i: usize = 0,

    pub fn next(it: *ValueIterator) ?[]const u8 {
        while (it.i < it.fields.len) {
            const f = it.fields[it.i];
            it.i += 1;
            if (std.ascii.eqlIgnoreCase(f.name, it.name)) return f.value;
        }
        return null;
    }
};

/// A copy of `fields` without `name`, then with `name: value` appended
/// when `value` is not null (Go's `Header.Set` / `Header.Del`).
pub fn set(arena: std.mem.Allocator, fields: []const Field, name: []const u8, value: ?[]const u8) ![]Field {
    var out: std.ArrayList(Field) = try .initCapacity(arena, fields.len + 1);
    for (fields) |f| if (!std.ascii.eqlIgnoreCase(f.name, name)) out.appendAssumeCapacity(f);
    if (value) |v| out.appendAssumeCapacity(.{ .name = name, .value = v });
    return out.items;
}

/// A deep copy of `fields`; meant for an arena, which frees it.
pub fn dupe(arena: std.mem.Allocator, fields: []const Field) ![]Field {
    const out = try arena.alloc(Field, fields.len);
    for (fields, out) |f, *o| o.* = .{ .name = try arena.dupe(u8, f.name), .value = try arena.dupe(u8, f.value) };
    return out;
}

/// Hop-by-hop fields (RFC 9110 §7.6.1) and those the transport sets
/// itself: never copied between connections.
pub const hop_by_hop = [_][]const u8{
    "Connection",     "Keep-Alive",          "Proxy-Connection", "Transfer-Encoding",
    "TE",             "Trailer",             "Upgrade",          "Proxy-Authenticate",
    "Content-Length", "Proxy-Authorization",
};

pub fn isHopByHop(name: []const u8) bool {
    for (hop_by_hop) |h| if (std.ascii.eqlIgnoreCase(h, name)) return true;
    return false;
}

/// Whether a `Connection` field in `fields` names `name`: the sender's
/// connection options (RFC 9110 §7.6.1). To take them all off,
/// `withoutConnection`: this looks through `fields` for each name.
pub fn listedInConnection(fields: []const Field, name: []const u8) bool {
    for (fields) |f| {
        if (!std.ascii.eqlIgnoreCase(f.name, "Connection")) continue;
        var it = std.mem.tokenizeAny(u8, f.value, ", \t");
        while (it.next()) |t| if (std.ascii.eqlIgnoreCase(t, name)) return true;
    }
    return false;
}

/// What a client expects (RFC 9110 §10.1.1): a list, its case of no matter.
pub const Expectation = struct {
    /// `100-continue`: to be told to send the content.
    go_on: bool = false,
    /// Anything else. There is nothing else that burrow knows.
    other: bool = false,

    /// Adds what one `Expect` field says.
    pub fn add(e: *Expectation, value: []const u8) void {
        // A comma within quotes is in a member that is another one anyway.
        var it = std.mem.splitScalar(u8, value, ',');
        while (it.next()) |m| {
            const member = std.mem.trim(u8, m, " \t");
            if (member.len == 0) continue;
            if (std.ascii.eqlIgnoreCase(member, "100-continue")) e.go_on = true else e.other = true;
        }
    }
};

test Expectation {
    const cases = [_]struct { []const u8, bool, bool }{
        .{ "100-continue", true, false },
        .{ "100-Continue", true, false },
        .{ "100-continue , 100-continue,", true, false },
        .{ "", false, false },
        .{ "foo", false, true },
        .{ "foo, 100-continue", true, true },
        .{ "100-continue=1", false, true },
        .{ "a=\"b, 100-continue\"", false, true },
    };
    for (cases) |c| {
        var e: Expectation = .{};
        e.add(c[0]);
        try std.testing.expectEqual(Expectation{ .go_on = c[1], .other = c[2] }, e);
    }
}

/// Field names to look others up in, the same in any case (RFC 9110 §5.1).
/// Sorted: thousands of names cost little more each than a few, where to
/// compare every one with every other takes ms of CPU for one message. (Not
/// hashed: names made to collide would bring that back.)
pub const NameSet = struct {
    names: [][]const u8,

    /// The names that `list` fields hold, separated by commas: `Vary`,
    /// `Connection`.
    pub fn listed(arena: std.mem.Allocator, fields: []const Field, list: []const u8) !NameSet {
        var out: std.ArrayList([]const u8) = .empty;
        var lines = values(fields, list);
        while (lines.next()) |v| {
            var it = std.mem.tokenizeAny(u8, v, ", \t");
            while (it.next()) |t| try out.append(arena, t);
        }
        return .sorted(out.items);
    }

    /// The names of `fields` themselves.
    pub fn of(arena: std.mem.Allocator, fields: []const Field) !NameSet {
        const out = try arena.alloc([]const u8, fields.len);
        for (fields, out) |f, *o| o.* = f.name;
        return .sorted(out);
    }

    fn sorted(names: [][]const u8) NameSet {
        std.mem.sortUnstable([]const u8, names, {}, before);
        return .{ .names = names };
    }

    fn before(_: void, a: []const u8, b: []const u8) bool {
        return std.ascii.orderIgnoreCase(a, b) == .lt;
    }

    pub fn has(s: NameSet, name: []const u8) bool {
        if (test_pairwise) {
            for (s.names) |n| if (std.ascii.eqlIgnoreCase(n, name)) return true;
            return false;
        }
        return std.sort.binarySearch([]const u8, s.names, name, std.ascii.orderIgnoreCase) != null;
    }
};

/// Tests (the control of tools/check-many-fields.sh): a `NameSet` compares
/// with every name, and `rfc.max_vary` is no limit.
pub var test_pairwise: bool = false;

test NameSet {
    var arena: std.heap.ArenaAllocator = .init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var prng: std.Random.DefaultPrng = .init(0x4e53);
    const rand = prng.random();
    // Short names from a few letters, so that many are there twice, in
    // another case, or the start of another; against comparing each.
    for (0..200) |round| {
        _ = arena.reset(.retain_capacity);
        const fields = try a.alloc(Field, round);
        for (fields) |*f| {
            const name = try a.alloc(u8, rand.intRangeAtMost(usize, 1, 3));
            for (name) |*c| c.* = "abAB-"[rand.uintLessThan(usize, 5)];
            f.* = .{ .name = name, .value = "" };
        }
        const half = fields[0 .. fields.len / 2];
        const set_of = try NameSet.of(a, half);
        for (fields) |f| try std.testing.expectEqual(get(half, f.name) != null, set_of.has(f.name));
    }
    const l = try NameSet.listed(a, &.{ .{ .name = "vary", .value = " A,,b\t" }, .{ .name = "X", .value = "c" }, .{ .name = "Vary", .value = "D" } }, "Vary");
    try std.testing.expect(l.has("a") and l.has("B") and l.has("d") and !l.has("c") and !l.has(""));
}

/// `fields` without `Connection` and those it names, which are for the next
/// hop only: to do as a message comes in (RFC 9110 §7.6.1), so that nothing
/// is made of them that the message passed on won't bear out. Not `Host`,
/// which no sender may name there (it is for every recipient) and which has
/// said where the request goes. `fields` itself if there is no `Connection`.
pub fn withoutConnection(arena: std.mem.Allocator, fields: []const Field) ![]const Field {
    if (!has(fields, "Connection")) return fields;
    const named: NameSet = try .listed(arena, fields, "Connection");
    var out: std.ArrayList(Field) = try .initCapacity(arena, fields.len);
    for (fields) |f| {
        if (std.ascii.eqlIgnoreCase(f.name, "Connection")) continue;
        if (named.has(f.name) and !std.ascii.eqlIgnoreCase(f.name, "Host")) continue;
        out.appendAssumeCapacity(f);
    }
    return out.items;
}

test withoutConnection {
    var arena: std.heap.ArenaAllocator = .init(std.testing.allocator);
    defer arena.deinit();
    const got = try withoutConnection(arena.allocator(), &.{
        .{ .name = "X-Before", .value = "1" },
        .{ .name = "Host", .value = "a" },
        .{ .name = "connection", .value = "keep-alive, x-BEFORE,, host" },
        .{ .name = "Keep-Alive", .value = "5" },
        .{ .name = "X-After", .value = "2" },
        .{ .name = "Connection", .value = "\tClose ,X-After, Not-There" },
        .{ .name = "x-after", .value = "3" },
        .{ .name = "X-Kept", .value = "4" },
    });
    try std.testing.expectEqual(2, got.len);
    try std.testing.expectEqualStrings("Host", got[0].name);
    try std.testing.expectEqualStrings("X-Kept", got[1].name);
    // None, and none that names a field.
    const plain: []const Field = &.{ .{ .name = "A", .value = "Connection" }, .{ .name = "B", .value = "A" } };
    try std.testing.expectEqual(plain.ptr, (try withoutConnection(arena.allocator(), plain)).ptr);
    try std.testing.expectEqual(1, (try withoutConnection(arena.allocator(), &.{ .{ .name = "Connection", .value = "" }, .{ .name = "A", .value = "1" } })).len);
}

test listedInConnection {
    const fields = [_]Field{
        .{ .name = "connection", .value = "keep-alive, X-Opt" },
        .{ .name = "Connection", .value = "\tother" },
        .{ .name = "X-Opt", .value = "1" },
    };
    try std.testing.expect(listedInConnection(&fields, "x-opt"));
    try std.testing.expect(listedInConnection(&fields, "Other"));
    try std.testing.expect(!listedInConnection(&fields, "X-Op"));
    try std.testing.expect(!listedInConnection(fields[2..], "X-Opt"));
}

/// A field burrow keeps with a response whose body a plugin changed: the
/// parent's strong ETag, which the stored (weak) one was made from, so a
/// 304 to it still freshens the stored response. burrow's own: never sent
/// to a client, and dropped from a parent's response.
pub const transformed_from = "Burrow-Transformed-From";

/// RFC 9110 §5.6.2: a token, as a field's name is (§5.1).
pub fn isToken(s: []const u8) bool {
    for (s) |c| switch (c) {
        'a'...'z', 'A'...'Z', '0'...'9', '!', '#', '$', '%', '&', '\'', '*', '+', '-', '.', '^', '_', '`', '|', '~' => {},
        else => return false,
    };
    return s.len != 0;
}

/// Whether a field may be written into a message: its name a token, and
/// no CR, LF or NUL in its value (RFC 9110 §5.5). A name with a space
/// before the colon is one that only some readers take for the name
/// without it: `Transfer-Encoding : chunked` passed on is a request that
/// ends elsewhere for the parent than for burrow.
pub fn wellFormed(f: Field) bool {
    return isToken(f.name) and std.mem.indexOfAny(u8, f.value, "\r\n\x00") == null;
}

/// Checks an HTTP/1 request's head (`bytes`, request line and all),
/// which std's parser takes more loosely than is safe with a proxy in
/// front or a parent behind, where each must find the same end to the
/// request. An error is a 400, and the connection's end:
/// - a line without a colon, or with a name that is no token: whitespace
///   before the colon above all (RFC 9112 §5.1);
/// - CR, LF or NUL within a value (RFC 9110 §5.5; RFC 9112 §2.2);
/// - a Content-Length that is not all digits (RFC 9110 §8.6): parseInt
///   takes a sign, and underscores;
/// - Transfer-Encoding beside Content-Length, in HTTP/1.0 (RFC 9112
///   §6.1) or with HEAD, or that is not `chunked` alone, once: a last coding that is
///   not chunked leaves the length unknown (§6.3), and burrow undoes no
///   other.
pub fn checkRequestHead(bytes: []const u8, http10: bool) error{BadHead}!void {
    var lines = std.mem.splitSequence(u8, bytes, "\r\n");
    _ = lines.next();
    var length = false;
    var coding = false;
    while (lines.next()) |line| {
        if (line.len == 0) break;
        const colon = std.mem.indexOfScalar(u8, line, ':') orelse return error.BadHead;
        const f: Field = .{ .name = line[0..colon], .value = std.mem.trim(u8, line[colon + 1 ..], " \t") };
        if (!wellFormed(f)) return error.BadHead;
        if (std.ascii.eqlIgnoreCase(f.name, "Content-Length")) {
            if (!allDigits(f.value)) return error.BadHead;
            length = true;
        } else if (std.ascii.eqlIgnoreCase(f.name, "Transfer-Encoding")) {
            if (coding or !std.ascii.eqlIgnoreCase(f.value, "chunked")) return error.BadHead;
            coding = true;
        }
    }
    // A HEAD's body has no meaning (RFC 9110 §9.3.2), but one with a length
    // is taken off the connection as any other: "Request message framing is
    // independent of method semantics" (RFC 9112 §6). Were it left there, it
    // would be read as the next request.
    if (coding and (length or http10 or std.mem.startsWith(u8, bytes, "HEAD "))) return error.BadHead;
}

/// RFC 9110 §8.6: a Content-Length is digits only.
pub fn allDigits(s: []const u8) bool {
    for (s) |c| if (!std.ascii.isDigit(c)) return false;
    return s.len != 0;
}

/// The longest body or representation a parent may state: none is real
/// past it, and sums with it (a block's end, a gap, what is held) can't
/// wrap. As for a chunk's size (chunked.zig).
pub const max_length: u64 = 1 << 56;

/// A length or position a parent states: digits only, and at most
/// `max_length`, or null. RFC 9110 §8.6: a recipient must expect large
/// numerals, and not be broken by them.
pub fn parseLength(s: []const u8) ?u64 {
    if (!allDigits(s)) return null;
    const n = std.fmt.parseInt(u64, s, 10) catch return null;
    return if (n <= max_length) n else null;
}

test parseLength {
    try std.testing.expectEqual(0, parseLength("0").?);
    try std.testing.expectEqual(5, parseLength("005").?);
    try std.testing.expectEqual(max_length, parseLength("72057594037927936").?);
    for ([_][]const u8{ "", "+5", "-0", "0_5", " 5", "5a", "72057594037927937", "18446744073709551615", "99999999999999999999" }) |bad|
        try std.testing.expectEqual(null, parseLength(bad));
}

test checkRequestHead {
    const good = [_][]const u8{
        "",
        "X-A: 1\r\nx!#$%&'*+-.^_`|~9:\t v \r\n",
        "Content-Length: 5\r\n",
        "content-length:0\r\n",
        "Transfer-Encoding: Chunked\r\n",
        "X-Empty:\r\nX-High: \xc3\xa9\x01\r\n",
    };
    const bad = [_][]const u8{
        "Transfer-Encoding : chunked\r\n",
        "Transfer-Encoding\t: chunked\r\n",
        "Content-Length : 5\r\n",
        "X Y: 1\r\n",
        "X(Y: 1\r\n",
        ": 1\r\n",
        "no colon\r\n",
        "nocolon\r\n",
        "X-A: a\rb\r\n",
        "X-A: a\r\r\n",
        "X-A: a\nX-B: b\r\n",
        "X-A: a\x00b\r\n",
        "X\r-A: a\r\n",
        "Content-Length: +5\r\n",
        "Content-Length: -0\r\n",
        "Content-Length: 0_5\r\n",
        "Content-Length:\r\n",
        "Content-Length: 5, 5\r\n",
        "Transfer-Encoding: gzip, chunked\r\n",
        "Transfer-Encoding: gzip\r\n",
        "Transfer-Encoding: identity\r\n",
        "Transfer-Encoding: chunked\r\nTransfer-Encoding: identity\r\n",
        "Transfer-Encoding: chunked\r\nTransfer-Encoding: chunked\r\n",
        "Transfer-Encoding: chunked\r\nContent-Length: 5\r\n",
        "Content-Length: 5\r\nTransfer-Encoding: chunked\r\n",
    };
    var buf: [256]u8 = undefined;
    for (good) |g| try checkRequestHead(try std.fmt.bufPrint(&buf, "GET / HTTP/1.1\r\nHost: a\r\n{s}\r\n", .{g}), false);
    for (bad) |b| try std.testing.expectError(error.BadHead, checkRequestHead(try std.fmt.bufPrint(&buf, "GET / HTTP/1.1\r\nHost: a\r\n{s}\r\n", .{b}), false));
    try std.testing.expectError(error.BadHead, checkRequestHead("POST / HTTP/1.0\r\nTransfer-Encoding: chunked\r\n\r\n", true));
    try std.testing.expectError(error.BadHead, checkRequestHead("HEAD / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n", false));
    try checkRequestHead("POST / HTTP/1.0\r\nContent-Length: 5\r\n\r\n", true);
}

/// Whether a stored or received field may go to a client as it is: not
/// hop-by-hop, not Content-Length (std's server writes its own), not
/// burrow's own (`transformed_from`), and `wellFormed`.
pub fn sendable(f: Field) bool {
    if (isHopByHop(f.name) or std.ascii.eqlIgnoreCase(f.name, "Content-Length")) return false;
    if (std.ascii.eqlIgnoreCase(f.name, transformed_from)) return false;
    return wellFormed(f);
}

/// `fields` that are `sendable`, allocated with `a`.
pub fn sendableFields(a: std.mem.Allocator, fields: []const Field) ![]const Field {
    var out: std.ArrayList(Field) = try .initCapacity(a, fields.len);
    for (fields) |f| if (sendable(f)) out.appendAssumeCapacity(f);
    return out.items;
}

const day_names = [_][]const u8{ "Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun" };
const long_day_names = [_][]const u8{ "Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday", "Sunday" };
const month_names = [_][]const u8{ "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec" };

/// An HTTP-date in seconds since the epoch (RFC 9110 §5.6.7): an
/// IMF-fixdate (`Sun, 06 Nov 1994 08:49:37 GMT`), or one of the obsolete
/// forms recipients must also accept, RFC 850 (`Sunday, 06-Nov-94
/// 08:49:37 GMT`) and asctime (`Sun Nov  6 08:49:37 1994`). Null if it is
/// none of them, or names no real time. The day name is not checked
/// against the date. A two-digit year is 19xx from 70, else 20xx.
pub fn parseDate(text: []const u8) ?i64 {
    const t = std.mem.trim(u8, text, " \t");
    // IMF-fixdate: fixed positions.
    if (t.len == 29 and t[3] == ',' and t[4] == ' ' and t[7] == ' ' and t[11] == ' ' and t[16] == ' ' and std.mem.eql(u8, t[25..], " GMT")) {
        if (nameIndex(&day_names, t[0..3]) == null) return null;
        return civil(num(t[12..16]) orelse return null, nameIndex(&month_names, t[8..11]) orelse return null, num(t[5..7]) orelse return null, t[17..25]);
    }
    // asctime: `Sun Nov  6 08:49:37 1994`, the day of the month padded with
    // a space.
    if (t.len == 24 and t[3] == ' ' and t[7] == ' ' and t[10] == ' ' and t[19] == ' ') {
        if (nameIndex(&day_names, t[0..3]) == null) return null;
        const mday = if (t[8] == ' ') num(t[9..10]) else num(t[8..10]);
        return civil(num(t[20..24]) orelse return null, nameIndex(&month_names, t[4..7]) orelse return null, mday orelse return null, t[11..19]);
    }
    // RFC 850: `Sunday, 06-Nov-94 08:49:37 GMT`.
    const comma = std.mem.indexOfScalar(u8, t, ',') orelse return null;
    if (nameIndex(&long_day_names, t[0..comma]) == null) return null;
    const r = t[comma..];
    if (r.len != 24 or r[1] != ' ' or r[4] != '-' or r[8] != '-' or r[11] != ' ' or !std.mem.eql(u8, r[20..], " GMT")) return null;
    const yy = num(r[9..11]) orelse return null;
    return civil(if (yy >= 70) 1900 + yy else 2000 + yy, nameIndex(&month_names, r[5..8]) orelse return null, num(r[2..4]) orelse return null, r[12..20]);
}

/// The index of `s` in `names`, compared exactly (dates are
/// case-sensitive, RFC 9110 §5.6.7).
fn nameIndex(names: []const []const u8, s: []const u8) ?u32 {
    for (names, 0..) |n, i| if (std.mem.eql(u8, n, s)) return @intCast(i);
    return null;
}

/// Decimal digits only.
fn num(s: []const u8) ?u32 {
    if (s.len == 0) return null;
    var n: u32 = 0;
    for (s) |c| {
        if (!std.ascii.isDigit(c)) return null;
        n = n * 10 + (c - '0');
    }
    return n;
}

/// Seconds since the epoch for a date and `hh:mm:ss` (a leap second, 60,
/// counts as the next second), or null if out of range.
fn civil(year: u32, month0: u32, mday: u32, hms: []const u8) ?i64 {
    if (hms.len != 8 or hms[2] != ':' or hms[5] != ':') return null;
    const hh = num(hms[0..2]) orelse return null;
    const mm = num(hms[3..5]) orelse return null;
    const ss = num(hms[6..8]) orelse return null;
    if (hh > 23 or mm > 59 or ss > 60) return null;
    const leap = (year % 4 == 0 and year % 100 != 0) or year % 400 == 0;
    const month_days = [12]u32{ 31, if (leap) 29 else 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31 };
    if (mday == 0 or mday > month_days[month0]) return null;
    // Days from 1970-01-01 (Howard Hinnant's days_from_civil).
    const y: i64 = cast(i64, year) - @intFromBool(month0 < 2);
    const era = @divFloor(y, 400);
    const yoe = y - era * 400;
    const mp: i64 = (month0 + 10) % 12;
    const doy = @divFloor(153 * mp + 2, 5) + mday - 1;
    const doe = yoe * 365 + @divFloor(yoe, 4) - @divFloor(yoe, 100) + doy;
    const days = era * 146097 + doe - 719468;
    return days * 86400 + cast(i64, hh) * 3600 + cast(i64, mm) * 60 + ss;
}

/// The HTTP-date in field `name`, if present and valid.
pub fn getDate(fields: []const Field, name: []const u8) ?i64 {
    return parseDate(get(fields, name) orelse return null);
}

/// Formats `secs` (from 0) as an IMF-fixdate into `buf`.
pub fn formatDate(buf: *[29]u8, secs: i64) []const u8 {
    const es: std.time.epoch.EpochSeconds = .{ .secs = @intCast(std.math.clamp(secs, 0, 253402300799)) };
    const day = es.getEpochDay();
    const yd = day.calculateYearDay();
    const md = yd.calculateMonthDay();
    const ds = es.getDaySeconds();
    // 1970-01-01 was a Thursday.
    return std.fmt.bufPrint(buf, "{s}, {d:0>2} {s} {d:0>4} {d:0>2}:{d:0>2}:{d:0>2} GMT", .{
        day_names[@intCast((day.day + 3) % 7)], cast(u32, md.day_index) + 1, month_names[md.month.numeric() - 1],
        yd.year,                                ds.getHoursIntoDay(),        ds.getMinutesIntoHour(),
        ds.getSecondsIntoMinute(),
    }) catch unreachable;
}

test "dupe" {
    var arena: std.heap.ArenaAllocator = .init(std.testing.allocator);
    defer arena.deinit();
    const src = [_]Field{ .{ .name = "A", .value = "1" }, .{ .name = "Bb", .value = "22" } };
    const d = try dupe(arena.allocator(), &src);
    try std.testing.expectEqualStrings("22", get(d, "bb").?);
    try std.testing.expect(d[1].value.ptr != src[1].value.ptr);
}

test "dates round trip" {
    var buf: [29]u8 = undefined;
    const s = formatDate(&buf, 784111777);
    try std.testing.expectEqualStrings("Sun, 06 Nov 1994 08:49:37 GMT", s);
    try std.testing.expectEqual(@as(?i64, 784111777), parseDate(s));
    try std.testing.expectEqual(@as(?i64, null), parseDate("garbage"));
    try std.testing.expectEqualStrings("Thu, 01 Jan 1970 00:00:00 GMT", formatDate(&buf, 0));
    try std.testing.expectEqual(@as(?i64, 0), parseDate("Thu, 01 Jan 1970 00:00:00 GMT"));
}

test "the three HTTP-date forms (RFC 9110 §5.6.7)" {
    const t: ?i64 = 784111777;
    try std.testing.expectEqual(t, parseDate("Sun, 06 Nov 1994 08:49:37 GMT"));
    try std.testing.expectEqual(t, parseDate("Sunday, 06-Nov-94 08:49:37 GMT"));
    try std.testing.expectEqual(t, parseDate("Sun Nov  6 08:49:37 1994"));
    try std.testing.expectEqual(t, parseDate("  Sun, 06 Nov 1994 08:49:37 GMT "));
    // Two-digit years: 70 to 99 are 19xx, the rest 20xx.
    try std.testing.expectEqual(parseDate("Sat, 01 Jan 2000 00:00:00 GMT"), parseDate("Saturday, 01-Jan-00 00:00:00 GMT"));
    // Past 2037 and before 1970.
    try std.testing.expectEqual(@as(?i64, 4102444800), parseDate("Fri, 01 Jan 2100 00:00:00 GMT"));
    try std.testing.expectEqual(@as(?i64, -86400), parseDate("Wed, 31 Dec 1969 00:00:00 GMT"));
    // Leap days.
    try std.testing.expect(parseDate("Tue, 29 Feb 2000 00:00:00 GMT") != null);
    try std.testing.expectEqual(@as(?i64, null), parseDate("Thu, 29 Feb 1900 00:00:00 GMT"));
    for ([_][]const u8{
        "",                              "Sun, 06 Nov 1994 08:49:37 UTC",    "sun, 06 Nov 1994 08:49:37 GMT",
        "Sun, 06 nov 1994 08:49:37 GMT", "Sun, 31 Nov 1994 08:49:37 GMT",    "Sun, 06 Nov 1994 24:00:00 GMT",
        "Sun, 06 Nov 1994 08:60:00 GMT", "Sun, 6 Nov 1994 08:49:37 GMT",     "Sun, 06 Nov 94 08:49:37 GMT",
        "Sun, 06-Nov-94 08:49:37 GMT",   "Sunday, 06 Nov 1994 08:49:37 GMT", "Sun Nov 6 08:49:37 1994",
        "Sun, 0x Nov 1994 08:49:37 GMT", "Sun, 06 Nov 1994 08:49:3x GMT",
    }) |bad| try std.testing.expectEqual(@as(?i64, null), parseDate(bad));
}
