//! HTTP caching for a shared cache per RFC 9111 (with RFC 9110 for
//! conditional requests): what may be stored, whether a stored response
//! may be reused, its age, and how a 304 freshens it. Section numbers
//! below are RFC 9111's unless they say otherwise.
//!
//! Times are whole seconds since the epoch; HTTP dates have no finer
//! resolution.

const std = @import("std");
const cast = @import("cast").cast;
const http = @import("http.zig");
const Field = http.Field;

/// The value a delta-seconds is taken to be when it is too large, or a
/// calculation with it overflows (§1.2.2).
pub const max_delta: i64 = 1 << 31;

/// How a stored response may be used for a request.
pub const Reuse = enum {
    /// Serve it as it is.
    can,
    /// Validate it with the parent first; if that fails, the client gets
    /// an error, never the stored response.
    must_revalidate,
    /// Validate it with the parent first; if the parent cannot be reached
    /// or answers 5xx, the stored response may be served stale (§4.2.4,
    /// §4.3.3).
    must_revalidate_can_stale,
    /// Serve it stale now, and validate it with the parent in the
    /// background (RFC 5861 §3: `stale-while-revalidate`, within its
    /// window).
    stale_while_revalidate,
};

/// Status codes defined as heuristically cacheable (RFC 9110 §15.1).
pub fn heuristicallyCacheable(code: u16) bool {
    return switch (code) {
        200, 203, 204, 206, 300, 301, 308, 404, 405, 410, 414, 501 => true,
        else => false,
    };
}

/// Whether burrow implements the caching rules of a status code (§3,
/// "understood"). 206 is not: burrow never combines or serves ranges. 304
/// only ever freshens a stored response (§4.3.4). 428, 429, 431 and 511
/// must not be stored whatever they say (RFC 6585 §3 to §6).
pub fn understood(code: u16) bool {
    switch (code) {
        206, 304, 428, 429, 431, 511 => return false,
        200...205, 207...303, 305...427, 430, 432...510, 512...599 => {},
        else => return false,
    }
    const st: std.http.Status = @fromBackingInt(@intCast(code));
    return st.phrase() != null;
}

// Cache-Control (§5.2).

/// The directives of every Cache-Control field line, in order. Names are
/// stored lower-case (they compare case-insensitively); quoted-string
/// arguments are unquoted.
pub const CacheControl = struct {
    entries: []const Entry = &.{},
    /// From a targeted field (`responseCacheControl`): the response's
    /// Cache-Control and Expires do not apply (RFC 9213 §2.2).
    targeted: bool = false,
    /// A malformed member names max-age or s-maxage (`salvage`).
    unclear_lifetime: bool = false,

    pub const Entry = struct {
        name: []const u8,
        value: ?[]const u8,
        /// From a malformed member (`salvage`): another cache may not see it.
        salvaged: bool = false,
    };

    /// Whether the directive is present, with or without an argument. A
    /// qualified `no-cache="..."` or `private="..."` counts as the
    /// unqualified form, as §5.2.2.4 and §5.2.2.7 allow.
    pub fn has(cc: CacheControl, name: []const u8) bool {
        return cc.find(name) != null;
    }

    /// The first occurrence's argument (§4.2.1: "the first occurrence
    /// should be used").
    pub fn get(cc: CacheControl, name: []const u8) ?[]const u8 {
        const e = cc.find(name) orelse return null;
        return e.value orelse "";
    }

    fn find(cc: CacheControl, name: []const u8) ?Entry {
        for (cc.entries) |e| if (std.ascii.eqlIgnoreCase(e.name, name)) return e;
        return null;
    }

    pub const Delta = union(enum) {
        absent,
        /// Present without a valid delta-seconds argument.
        invalid,
        value: i64,
    };

    /// A delta-seconds directive (§1.2.2).
    pub fn delta(cc: CacheControl, name: []const u8) Delta {
        const e = cc.find(name) orelse return .absent;
        return if (parseDelta(e.value orelse "")) |v| .{ .value = v } else .invalid;
    }
};

/// `1*DIGIT`, saturating at `max_delta` (§1.2.2).
pub fn parseDelta(s: []const u8) ?i64 {
    if (s.len == 0) return null;
    var v: i64 = 0;
    for (s) |c| {
        if (!std.ascii.isDigit(c)) return null;
        v = @min(max_delta, v * 10 + (c - '0'));
    }
    return v;
}

/// Parses every Cache-Control field line (`#cache-directive`,
/// `cache-directive = token [ "=" ( token / quoted-string ) ]`). A
/// malformed member ("private; max-age=60") ends at the next comma; the
/// rest still count, and so does what it seems to forbid (`salvage`).
pub fn parseCacheControl(arena: std.mem.Allocator, fields: []const Field) !CacheControl {
    var cc: CacheControl = .{};
    var list: std.ArrayList(CacheControl.Entry) = .empty;
    var it = http.values(fields, "Cache-Control");
    while (it.next()) |line| {
        var i: usize = 0;
        while (i < line.len) {
            // Empty members and whitespace (RFC 9110 §5.6.1).
            while (i < line.len and (line[i] == ',' or isOws(line[i]))) i += 1;
            const start = i;
            if (try directive(arena, line, &i)) |e| {
                try list.append(arena, e);
            } else {
                i = start;
                skipMember(line, &i);
                try salvage(arena, line[start..@min(i, line.len)], &list, &cc);
            }
        }
    }
    cc.entries = list.items;
    return cc;
}

/// The directive at `line[i.*]`, up to its comma or the end; null if it is
/// malformed.
fn directive(arena: std.mem.Allocator, line: []const u8, i: *usize) !?CacheControl.Entry {
    const start = i.*;
    while (i.* < line.len and isTchar(line[i.*])) i.* += 1;
    if (i.* == start) return null;
    const name = try std.ascii.allocLowerString(arena, line[start..i.*]);
    while (i.* < line.len and isOws(line[i.*])) i.* += 1;
    var value: ?[]const u8 = null;
    if (i.* < line.len and line[i.*] == '=') {
        i.* += 1;
        while (i.* < line.len and isOws(line[i.*])) i.* += 1;
        if (i.* < line.len and line[i.*] == '"') {
            value = (try quotedString(arena, line, i)) orelse return null;
        } else {
            const vs = i.*;
            while (i.* < line.len and isTchar(line[i.*])) i.* += 1;
            value = line[vs..i.*];
        }
        while (i.* < line.len and isOws(line[i.*])) i.* += 1;
    }
    if (i.* < line.len and line[i.*] != ',') return null;
    return .{ .name = name, .value = value };
}

/// Takes from a malformed member what forbids or limits, by the directives'
/// names wherever they are in it, and nothing that allows: a sender that
/// wrote "private; max-age=60" did not mean the response for everyone.
/// §4.2.1: of directives that conflict "the most restrictive directive
/// should be honored", and invalid freshness information is best taken as
/// stale.
fn salvage(arena: std.mem.Allocator, text: []const u8, list: *std.ArrayList(CacheControl.Entry), cc: *CacheControl) !void {
    if (test_no_salvage) return;
    var i: usize = 0;
    while (i < text.len) {
        const start = i;
        while (i < text.len and isTchar(text[i])) i += 1;
        const word = text[start..i];
        if (i == start) i += 1;
        for ([_][]const u8{ "no-store", "private", "no-cache", "no-transform", "proxy-revalidate" }) |n| {
            if (std.ascii.eqlIgnoreCase(word, n)) try list.append(arena, .{ .name = n, .value = null, .salvaged = true });
        }
        // These two also allow storing what a request with Authorization
        // got (§3.5); proxy-revalidate asks the same of a shared cache,
        // and does not.
        const s_maxage = std.ascii.eqlIgnoreCase(word, "s-maxage");
        if (s_maxage or std.ascii.eqlIgnoreCase(word, "must-revalidate"))
            try list.append(arena, .{ .name = "proxy-revalidate", .value = null, .salvaged = true });
        if (s_maxage or std.ascii.eqlIgnoreCase(word, "max-age")) cc.unclear_lifetime = true;
    }
}

/// A negative control: a malformed member of Cache-Control is passed over,
/// whatever is in it.
pub var test_no_salvage: bool = false;

fn skipMember(line: []const u8, i: *usize) void {
    var quoted = false;
    while (i.* < line.len) : (i.* += 1) {
        const c = line[i.*];
        if (quoted and c == '\\') {
            i.* += 1;
        } else if (c == '"') {
            quoted = !quoted;
        } else if (c == ',' and !quoted) {
            return;
        }
    }
}

/// A quoted-string starting at `line[i.*]`, unescaped; null if it is not
/// closed.
fn quotedString(arena: std.mem.Allocator, line: []const u8, i: *usize) !?[]const u8 {
    var out: std.ArrayList(u8) = .empty;
    var j = i.* + 1;
    while (j < line.len) : (j += 1) {
        switch (line[j]) {
            '"' => {
                i.* = j + 1;
                return out.items;
            },
            '\\' => {
                j += 1;
                if (j >= line.len) return null;
                try out.append(arena, line[j]);
            },
            else => |c| try out.append(arena, c),
        }
    }
    return null;
}

fn isOws(c: u8) bool {
    return c == ' ' or c == '\t';
}

/// RFC 9110 §5.6.2.
fn isTchar(c: u8) bool {
    return std.ascii.isAlphanumeric(c) or std.mem.indexOfScalar(u8, "!#$%&'*+-.^_`|~", c) != null;
}

// Targeted cache control (RFC 9213).

/// The targeted field burrow, a CDN cache, follows (RFC 9213 §3).
pub const targeted_field = "CDN-Cache-Control";

/// The cache directives of a response for burrow: CDN-Cache-Control's if
/// it is valid and not empty (and then Cache-Control and Expires are
/// ignored), else Cache-Control's (RFC 9213 §2.2). CDN-Cache-Control is
/// passed on as received (§3), for caches further on.
pub fn responseCacheControl(arena: std.mem.Allocator, fields: []const Field) !CacheControl {
    if (try parseTargeted(arena, fields, targeted_field)) |cc| return cc;
    return parseCacheControl(arena, fields);
}

/// Directives whose argument is delta-seconds: in a targeted field, an
/// Integer (RFC 9213 §2.1).
const delta_directives = [_][]const u8{ "max-age", "s-maxage", "stale-while-revalidate", "stale-if-error" };

/// A targeted field's directives: a Structured Fields Dictionary (RFC
/// 8941 §3.2) of its field lines combined. Null, so that the field is
/// ignored, when it is absent or empty, does not parse, or gives a
/// delta-seconds directive anything but a non-negative Integer (RFC 9213
/// §2.1: values violating a directive's constraints are not consumed).
/// A Boolean true is a directive without an argument, a false one is
/// left out; parameters are ignored.
pub fn parseTargeted(arena: std.mem.Allocator, fields: []const Field, name: []const u8) !?CacheControl {
    var joined: std.ArrayList(u8) = .empty;
    var it = http.values(fields, name);
    while (it.next()) |line| {
        if (joined.items.len > 0) try joined.append(arena, ',');
        try joined.appendSlice(arena, line);
    }
    var p: SfParser = .{ .in = joined.items };
    const members = (p.dictionary(arena) catch |err| switch (err) {
        error.Invalid => return null,
        error.OutOfMemory => return error.OutOfMemory,
    }) orelse return null;
    var list: std.ArrayList(CacheControl.Entry) = .empty;
    for (members) |m| {
        const delta = for (delta_directives) |d| {
            if (std.mem.eql(u8, m.key, d)) break true;
        } else false;
        if (delta and (m.kind != .integer or m.text[0] == '-')) return null;
        switch (m.kind) {
            .boolean => if (std.mem.eql(u8, m.text, "1")) try list.append(arena, .{ .name = m.key, .value = null }),
            .integer, .string, .token => try list.append(arena, .{ .name = m.key, .value = m.text }),
            // Not an argument any directive burrow knows takes.
            .decimal, .bytes, .inner_list => try list.append(arena, .{ .name = m.key, .value = "" }),
        }
    }
    return .{ .entries = list.items, .targeted = true };
}

/// RFC 8941's parsing, enough for a Dictionary: each member's key, and
/// its value's type and text (a String's unescaped). Inner lists and
/// parameters are checked, then dropped.
const SfParser = struct {
    in: []const u8,
    i: usize = 0,

    const Kind = enum { integer, decimal, string, token, bytes, boolean, inner_list };
    const Member = struct { key: []const u8, kind: Kind, text: []const u8 };
    const Error = error{ Invalid, OutOfMemory };

    /// §4.2: the whole input; null if empty.
    fn dictionary(p: *SfParser, arena: std.mem.Allocator) Error!?[]Member {
        p.skipSp();
        if (p.i == p.in.len) return null;
        var members: std.ArrayList(Member) = .empty;
        while (true) {
            const k = try p.key();
            var m: Member = .{ .key = k, .kind = .boolean, .text = "1" };
            if (p.peek() == '=') {
                p.i += 1;
                if (p.peek() == '(') {
                    try p.innerList(arena);
                    m.kind = .inner_list;
                    m.text = "";
                } else {
                    m.kind, m.text = try p.bareItem(arena);
                    try p.parameters(arena);
                }
            } else try p.parameters(arena);
            // §4.2.2: a later member with the key overwrites the value.
            for (members.items) |*o| {
                if (std.mem.eql(u8, o.key, k)) {
                    o.* = m;
                    break;
                }
            } else try members.append(arena, m);
            p.skipOws();
            if (p.i == p.in.len) return members.items;
            if (p.peek() != ',') return error.Invalid;
            p.i += 1;
            p.skipOws();
            if (p.i == p.in.len) return error.Invalid;
        }
    }

    fn peek(p: *SfParser) u8 {
        return if (p.i < p.in.len) p.in[p.i] else 0;
    }

    fn skipSp(p: *SfParser) void {
        while (p.peek() == ' ') p.i += 1;
    }

    fn skipOws(p: *SfParser) void {
        while (p.peek() == ' ' or p.peek() == '\t') p.i += 1;
    }

    /// §4.2.3.3.
    fn key(p: *SfParser) Error![]const u8 {
        const start = p.i;
        const c = p.peek();
        if (!(std.ascii.isLower(c) or c == '*')) return error.Invalid;
        p.i += 1;
        while (p.i < p.in.len) : (p.i += 1) {
            const d = p.in[p.i];
            if (!(std.ascii.isLower(d) or std.ascii.isDigit(d) or d == '_' or d == '-' or d == '.' or d == '*')) break;
        }
        return p.in[start..p.i];
    }

    /// §4.2.3.2.
    fn parameters(p: *SfParser, arena: std.mem.Allocator) Error!void {
        while (p.peek() == ';') {
            p.i += 1;
            p.skipSp();
            _ = try p.key();
            if (p.peek() == '=') {
                p.i += 1;
                _ = try p.bareItem(arena);
            }
        }
    }

    /// §4.2.1.2.
    fn innerList(p: *SfParser, arena: std.mem.Allocator) Error!void {
        p.i += 1;
        while (p.i < p.in.len) {
            p.skipSp();
            if (p.peek() == ')') {
                p.i += 1;
                return p.parameters(arena);
            }
            _ = try p.bareItem(arena);
            try p.parameters(arena);
            if (p.peek() != ' ' and p.peek() != ')') return error.Invalid;
        }
        return error.Invalid;
    }

    /// §4.2.3.1.
    fn bareItem(p: *SfParser, arena: std.mem.Allocator) Error!struct { Kind, []const u8 } {
        const c = p.peek();
        if (c == '-' or std.ascii.isDigit(c)) return p.number();
        if (c == '"') return .{ .string, try p.string(arena) };
        if (c == '*' or std.ascii.isAlphabetic(c)) {
            const start = p.i;
            p.i += 1;
            while (p.i < p.in.len and (isTchar(p.in[p.i]) or p.in[p.i] == ':' or p.in[p.i] == '/')) p.i += 1;
            return .{ .token, p.in[start..p.i] };
        }
        if (c == ':') {
            p.i += 1;
            const start = p.i;
            while (p.i < p.in.len and p.in[p.i] != ':') : (p.i += 1) {
                const b = p.in[p.i];
                if (!(std.ascii.isAlphanumeric(b) or b == '+' or b == '/' or b == '=')) return error.Invalid;
            }
            if (p.i == p.in.len) return error.Invalid;
            p.i += 1;
            return .{ .bytes, p.in[start .. p.i - 1] };
        }
        if (c == '?') {
            p.i += 1;
            const b = p.peek();
            if (b != '0' and b != '1') return error.Invalid;
            p.i += 1;
            return .{ .boolean, p.in[p.i - 1 .. p.i] };
        }
        return error.Invalid;
    }

    /// §4.2.4: at most 15 digits, or 12 then at most 3 after the point.
    fn number(p: *SfParser) Error!struct { Kind, []const u8 } {
        const start = p.i;
        if (p.peek() == '-') p.i += 1;
        const int_start = p.i;
        while (std.ascii.isDigit(p.peek())) p.i += 1;
        const int_len = p.i - int_start;
        if (int_len == 0) return error.Invalid;
        if (p.peek() != '.') {
            if (int_len > 15) return error.Invalid;
            return .{ .integer, p.in[start..p.i] };
        }
        if (int_len > 12) return error.Invalid;
        p.i += 1;
        const frac = p.i;
        while (std.ascii.isDigit(p.peek())) p.i += 1;
        if (p.i == frac or p.i - frac > 3) return error.Invalid;
        return .{ .decimal, p.in[start..p.i] };
    }

    /// §4.2.5.
    fn string(p: *SfParser, arena: std.mem.Allocator) Error![]const u8 {
        var out: std.ArrayList(u8) = .empty;
        p.i += 1;
        while (p.i < p.in.len) : (p.i += 1) {
            const c = p.in[p.i];
            if (c == '"') {
                p.i += 1;
                return out.items;
            }
            if (c == '\\') {
                p.i += 1;
                const e = p.peek();
                if (e != '"' and e != '\\') return error.Invalid;
                try out.append(arena, e);
            } else if (c < 0x20 or c > 0x7e) {
                return error.Invalid;
            } else try out.append(arena, c);
        }
        return error.Invalid;
    }
};

// Storing (§3).

/// Whether a response may be stored by burrow, a shared cache (§3, §3.5,
/// §5.2.1.5). `req_cc` is null when request directives are not honoured
/// (they are advisory, §5.2.1).
pub fn canStore(method: []const u8, req: []const Field, req_cc: ?CacheControl, code: u16, resp: []const Field, resp_cc: CacheControl) bool {
    if (!std.mem.eql(u8, method, "GET") and !std.mem.eql(u8, method, "HEAD")) return false;
    if (req_cc) |cc| if (cc.has("no-store")) return false;
    // A final status the cache implements (§3; 206 and 304 are not, see
    // `understood`).
    if (!understood(code)) return false;
    // no-store, whatever else is said (§5.2.2.5). A cache SHOULD ignore it
    // beside must-understand (§5.2.2.3), but burrow does not: an origin that
    // sends both by mistake would have what it meant for one client shared.
    if (resp_cc.has("no-store")) return false;
    if (resp_cc.has("private")) return false;
    if (tooVaried(resp)) return false;
    // §3.5: a request with Authorization only with an explicit allowance.
    if (http.has(req, "Authorization") and
        !(resp_cc.has("must-revalidate") or resp_cc.has("public") or resp_cc.has("s-maxage"))) return false;
    // RFC 9213 §2.2: with targeted directives, Expires does not count.
    return resp_cc.has("public") or (!resp_cc.targeted and http.has(resp, "Expires")) or resp_cc.has("max-age") or
        resp_cc.has("s-maxage") or heuristicallyCacheable(code);
}

/// Whether no request at all could have had this response stored: it says so
/// itself (`no-store`, `private`, no lifetime for a status that needs one),
/// and not for what one client sent (`Authorization`, its own `no-store`, a
/// range). Not for an error, which may pass: a 404 for what is about to be
/// there, asked for early, must not have all who come for it then sent on.
pub fn neverStored(code: u16, resp: []const Field, resp_cc: CacheControl) bool {
    return code < 400 and understood(code) and !canStore("GET", &.{}, null, code, resp, resp_cc);
}

/// Whether an error response that may not be stored may still answer the
/// requests already waiting for it, where a rule asks for that
/// (`share_errors`). §4 lets collapsed requests use only a response that
/// is stored or storable, so this departs from it; never for a response
/// meant for one client: `private`, to a request with Authorization, or
/// setting a cookie.
pub fn mayShareError(req: []const Field, code: u16, resp: []const Field, resp_cc: CacheControl) bool {
    return 400 <= code and !resp_cc.has("private") and !http.has(req, "Authorization") and !http.has(resp, "Set-Cookie");
}

/// Response fields never stored (§3.1): those specific to the proxy used.
pub fn storedField(name: []const u8) bool {
    for ([_][]const u8{ "Proxy-Authenticate", "Proxy-Authentication-Info", "Proxy-Authorization" }) |n| {
        if (std.ascii.eqlIgnoreCase(name, n)) return false;
    }
    return !http.isHopByHop(name);
}

// Freshness (§4.2).

/// How to guess a freshness lifetime when the response gives none
/// (§4.2.2, which leaves the algorithm to the cache).
pub const Heuristic = struct {
    /// The fraction of the time since Last-Modified ("a typical setting
    /// of this fraction might be 10%").
    lm_factor: f64 = 0.1,
    /// The most a heuristic lifetime may be, in seconds.
    max: i64 = 24 * 60 * 60,
    /// The lifetime of a response without Last-Modified.
    no_last_modified: i64 = 0,
};

/// A stored response and when it was fetched.
pub const Stored = struct {
    code: u16,
    fields: []const Field,
    cc: CacheControl,
    /// When the request that fetched it was sent.
    request_time: i64,
    /// When the response was received.
    response_time: i64,
    /// `date()`, if already worked out (a cached object parses it once).
    date_at: ?i64 = null,
    /// `fields` that may be sent as they are (`http.sendable`), if worked
    /// out already.
    send_fields: ?[]const Field = null,

    /// The Date field, or the time the response was received without a
    /// valid one (RFC 9110 §6.6.1).
    fn date(s: Stored) i64 {
        return s.date_at orelse http.getDate(s.fields, "Date") orelse s.response_time;
    }
};

/// §4.2.1, for a shared cache. An invalid max-age or s-maxage, or an
/// invalid Expires (§5.3), makes the response already stale.
pub fn freshnessLifetime(s: Stored, h: Heuristic) i64 {
    if (s.cc.unclear_lifetime) return 0;
    switch (s.cc.delta("s-maxage")) {
        .value => |v| return v,
        .invalid => return 0,
        .absent => {},
    }
    switch (s.cc.delta("max-age")) {
        .value => |v| return v,
        .invalid => return 0,
        .absent => {},
    }
    // RFC 9213 §2.2: with targeted directives, Expires does not count.
    if (!s.cc.targeted) if (http.get(s.fields, "Expires")) |e| {
        const expires = http.parseDate(e) orelse return 0;
        return std.math.clamp(expires - s.date(), 0, max_delta);
    };
    // §4.2.2: only for heuristically cacheable statuses, or ones marked
    // cacheable with public.
    if (!heuristicallyCacheable(s.code) and !s.cc.has("public")) return 0;
    const lm = http.getDate(s.fields, "Last-Modified") orelse return h.no_last_modified;
    const since: f64 = @floatFromInt(@max(0, s.date() - lm));
    return @min(h.max, cast(i64, since * h.lm_factor));
}

/// §4.2.3: corrected_initial_age + resident_time.
pub fn currentAge(s: Stored, now: i64) i64 {
    // §5.1: the first member, ignored when invalid.
    const age_value: i64 = if (http.get(s.fields, "Age")) |a|
        parseDelta(std.mem.trim(u8, a[0 .. std.mem.indexOfScalar(u8, a, ',') orelse a.len], " \t")) orelse 0
    else
        0;
    const apparent_age = @max(0, s.response_time - s.date());
    const response_delay = @max(0, s.response_time - s.request_time);
    const corrected_age_value = age_value + response_delay;
    const corrected_initial_age = @max(apparent_age, corrected_age_value);
    const resident_time = @max(0, now - s.response_time);
    return @min(max_delta, corrected_initial_age + resident_time);
}

/// Whether a stored response may be served for a request, and if not,
/// whether it may still be served stale when validation fails (§4,
/// §4.2.4, §5.2). `req_cc` is null when request directives are not
/// honoured. Vary is checked separately (`varyMatches`).
pub fn reuse(req_cc: ?CacheControl, s: Stored, now: i64, h: Heuristic) Reuse {
    const lifetime = freshnessLifetime(s, h);
    const age = currentAge(s, now);
    // §5.2.2.4: never without validation, and never stale.
    if (s.cc.has("no-cache")) return .must_revalidate;
    if (req_cc) |rc| {
        // §5.2.1.4.
        if (rc.has("no-cache")) return .must_revalidate;
        // §5.2.1.1: the client prefers an age of at most max-age.
        switch (rc.delta("max-age")) {
            .value => |v| if (age > v) return .must_revalidate,
            .invalid, .absent => {},
        }
        // §5.2.1.3: still fresh for at least min-fresh.
        switch (rc.delta("min-fresh")) {
            .value => |v| if (lifetime - age < v) return .must_revalidate,
            .invalid, .absent => {},
        }
    }
    if (lifetime > age) return .can;

    // Stale. These forbid serving it unvalidated in any case (§4.2.4,
    // §5.2.2.2, §5.2.2.8, §5.2.2.10).
    if (s.cc.has("must-revalidate") or s.cc.has("proxy-revalidate") or s.cc.has("s-maxage"))
        return .must_revalidate;
    if (req_cc) |rc| {
        // §5.2.1.2: the client accepts a stale response, of any staleness
        // without an argument.
        if (rc.find("max-stale")) |e| {
            if (e.value == null) return .can;
            if (parseDelta(e.value.?)) |v| if (age - lifetime <= v) return .can;
        }
        // §5.2.1.1: "Unless the max-stale request directive is also
        // present, the client does not wish to receive a stale response."
        if (rc.has("max-age")) return .must_revalidate;
    }
    // RFC 5861 §3: stale for at most the window, while it is validated
    // in the background; but not for a client that asked that no
    // response to it be stored (§5.2.1.5), which that validation would.
    switch (s.cc.delta("stale-while-revalidate")) {
        .value => |w| if (age - lifetime <= w and !(if (req_cc) |rc| rc.has("no-store") else false))
            return .stale_while_revalidate,
        .invalid, .absent => {},
    }
    return .must_revalidate_can_stale;
}

// Vary (§4.1).

/// The most fields a response's Vary may name, one named twice counted so:
/// each is looked for among a request's. A response with more is not stored,
/// and matches no request, as with `Vary: *`; a cache may always do that
/// (§3, §4).
pub const max_vary = 32;

fn tooVaried(resp: []const Field) bool {
    if (http.test_pairwise) return false;
    var n: usize = 0;
    var vary = http.values(resp, "Vary");
    while (vary.next()) |v| {
        var names = std.mem.tokenizeAny(u8, v, ", \t");
        while (names.next()) |_| {
            n += 1;
            if (max_vary < n) return true;
        }
    }
    return false;
}

/// Whether a stored response may answer this request as far as Vary
/// goes: each field it names must match the request that stored it, after
/// combining field lines and ignoring whitespace around list members.
/// `Vary: *` never matches, nor one of more than `max_vary` fields.
pub fn varyMatches(req: []const Field, stored_req: []const Field, stored_resp: []const Field) bool {
    if (tooVaried(stored_resp)) return false;
    var vary = http.values(stored_resp, "Vary");
    while (vary.next()) |v| {
        var names = std.mem.tokenizeAny(u8, v, ", \t");
        while (names.next()) |name| {
            if (std.mem.eql(u8, name, "*")) return false;
            // Absent matches only absent (§4.1), not an empty one.
            if (http.has(req, name) != http.has(stored_req, name)) return false;
            if (!sameMembers(req, stored_req, name)) return false;
        }
    }
    return true;
}

/// The request fields kept with a stored response: only those its Vary
/// names (all a later request is matched on), and Authorization's presence
/// (it decides whether the response may be stored, §3.5), with its value
/// only if Vary names it. A client's cookies and credentials are kept
/// neither in memory nor on disk, and take no room there. In `arena`, the
/// stored response's own, no more than them; `gpa` is for the work.
pub fn keptRequestFields(arena: std.mem.Allocator, gpa: std.mem.Allocator, req: []const Field, resp: []const Field) ![]const Field {
    var tmp: std.heap.ArenaAllocator = .init(gpa);
    defer tmp.deinit();
    const vary: http.NameSet = try .listed(tmp.allocator(), resp, "Vary");
    const auth = http.has(req, "Authorization") and !vary.has("Authorization");
    var n: usize = @intFromBool(auth);
    for (req) |f| n += @intFromBool(vary.has(f.name));
    const out = try arena.alloc(Field, n);
    var i: usize = 0;
    for (req) |f| if (vary.has(f.name)) {
        out[i] = .{ .name = try arena.dupe(u8, f.name), .value = try arena.dupe(u8, f.value) };
        i += 1;
    };
    if (auth) out[i] = .{ .name = "Authorization", .value = "" };
    return out;
}

/// The request fields of a stored response a 304 freshened, whose Vary may
/// name more than it did (`was`, now `resp`): what the first request had in
/// the new ones was not kept. The 304 says the stored response is the one
/// for the request it answers, `req` (§4.3.4), so `req`'s are taken.
pub fn freshenedRequestFields(arena: std.mem.Allocator, kept: []const Field, was: []const Field, req: []const Field, resp: []const Field) ![]const Field {
    const before: http.NameSet = try .listed(arena, was, "Vary");
    const after: http.NameSet = try .listed(arena, resp, "Vary");
    var out: std.ArrayList(Field) = .empty;
    for (kept) |f| {
        if (before.has(f.name) or !after.has(f.name)) try out.append(arena, f);
    }
    for (req) |f| {
        if (after.has(f.name) and !before.has(f.name)) try out.append(arena, f);
    }
    return out.items;
}

/// The field names a response's Vary lists, in lower case, joined by
/// commas: what tells its variants apart (`varyKey`). Null for none, and
/// for `Vary: *` or more than `max_vary` names, which no request matches.
pub fn varyNames(arena: std.mem.Allocator, resp: []const Field) !?[]const u8 {
    if (tooVaried(resp)) return null;
    var out: std.ArrayList(u8) = .empty;
    var vary = http.values(resp, "Vary");
    while (vary.next()) |v| {
        var names = std.mem.tokenizeAny(u8, v, ", \t");
        while (names.next()) |name| {
            if (std.mem.eql(u8, name, "*")) return null;
            if (out.items.len != 0) try out.append(arena, ',');
            for (name) |c| try out.append(arena, std.ascii.toLower(c));
        }
    }
    return if (out.items.len == 0) null else out.items;
}

/// What a request has in the fields `names` (`varyNames`) lists, as
/// `varyMatches` compares them: two requests have the same key when a
/// response stored for one matches the other (and, but for values with
/// control bytes in them, only then).
pub fn varyKey(arena: std.mem.Allocator, names: []const u8, req: []const Field) ![]const u8 {
    var out: std.ArrayList(u8) = .empty;
    var it = std.mem.splitScalar(u8, names, ',');
    while (it.next()) |name| {
        try out.append(arena, 0x01);
        if (http.has(req, name)) try out.append(arena, 0x03);
        var m: Members = .{ .lines = http.values(req, name) };
        while (m.next()) |member| {
            try out.append(arena, 0x02);
            try out.appendSlice(arena, member);
        }
    }
    return out.items;
}

/// The members of every `name` line in `a` and `b`, compared in order.
fn sameMembers(a: []const Field, b: []const Field, name: []const u8) bool {
    var ia: Members = .{ .lines = http.values(a, name) };
    var ib: Members = .{ .lines = http.values(b, name) };
    while (true) {
        const ma = ia.next();
        const mb = ib.next();
        if (ma == null or mb == null) return ma == null and mb == null;
        if (!std.mem.eql(u8, ma.?, mb.?)) return false;
    }
}

const Members = struct {
    lines: http.ValueIterator,
    rest: ?std.mem.SplitIterator(u8, .scalar) = null,

    fn next(m: *Members) ?[]const u8 {
        while (true) {
            if (m.rest) |*r| while (r.next()) |part| {
                const t = std.mem.trim(u8, part, " \t");
                if (t.len != 0) return t;
            };
            const line = m.lines.next() orelse return null;
            m.rest = std.mem.splitScalar(u8, line, ',');
        }
    }
};

// Validation (§4.3).

/// Entity tags (RFC 9110 §8.8.3).
pub const ETag = struct {
    weak: bool,
    /// With its quotes.
    opaque_tag: []const u8,

    pub fn parse(s: []const u8) ?ETag {
        const t = std.mem.trim(u8, s, " \t");
        const weak = std.mem.startsWith(u8, t, "W/");
        const o = if (weak) t[2..] else t;
        if (o.len < 2 or o[0] != '"' or o[o.len - 1] != '"') return null;
        return .{ .weak = weak, .opaque_tag = o };
    }

    pub fn strongEql(a: ETag, b: ETag) bool {
        return !a.weak and !b.weak and std.mem.eql(u8, a.opaque_tag, b.opaque_tag);
    }

    pub fn weakEql(a: ETag, b: ETag) bool {
        return std.mem.eql(u8, a.opaque_tag, b.opaque_tag);
    }
};

/// The preconditions for validating a stored response (§4.3.1): its
/// entity tag in If-None-Match (a MUST), and its Last-Modified in
/// If-Modified-Since, or its Date without one (RFC 9110 §13.1.3).
pub fn validators(arena: std.mem.Allocator, s: Stored) ![]const Field {
    var out: std.ArrayList(Field) = .empty;
    if (http.get(s.fields, "ETag")) |etag| try out.append(arena, .{ .name = "If-None-Match", .value = etag });
    const lm = http.getDate(s.fields, "Last-Modified") orelse s.date();
    const buf = try arena.create([29]u8);
    try out.append(arena, .{ .name = "If-Modified-Since", .value = http.formatDate(buf, lm) });
    return out.items;
}

/// The stored fields freshened by a 304 (§3.2, §4.3.4), or null if the
/// 304 is for another representation: its entity tag must match the
/// stored one (strongly if it is strong, weakly otherwise). Date and Age
/// describe the response they came with, so the stored ones are dropped
/// either way; the new request and response times go with the result.
pub fn freshen(arena: std.mem.Allocator, stored: []const Field, not_modified: []const Field, received: i64) !?[]const Field {
    if (http.get(not_modified, "ETag")) |t| {
        const new = ETag.parse(t) orelse return null;
        const old = ETag.parse(http.get(stored, "ETag") orelse return null) orelse return null;
        if (if (new.weak) !new.weakEql(old) else !new.strongEql(old)) return null;
    }
    const new: http.NameSet = try .of(arena, not_modified);
    var out: std.ArrayList(Field) = .empty;
    for (stored) |f| {
        if (std.ascii.eqlIgnoreCase(f.name, "Date") or std.ascii.eqlIgnoreCase(f.name, "Age")) continue;
        if (updated(f.name) and new.has(f.name)) continue;
        try out.append(arena, f);
    }
    for (not_modified) |f| if (updated(f.name)) try out.append(arena, f);
    return try withDate(arena, out.items, received);
}

/// `fields`, with a Date of `received` appended if they have none (RFC
/// 9110 §6.6.1: a recipient with a clock MUST, when caching or
/// forwarding).
pub fn withDate(arena: std.mem.Allocator, fields: []const Field, received: i64) ![]const Field {
    if (http.has(fields, "Date")) return fields;
    const buf = try arena.create([29]u8);
    const out = try arena.alloc(Field, fields.len + 1);
    @memcpy(out[0..fields.len], fields);
    out[fields.len] = .{ .name = "Date", .value = http.formatDate(buf, received) };
    return out;
}

/// Whether a method is idempotent (RFC 9110 §9.2.2), so may be retried
/// automatically.
pub fn idempotentMethod(method: []const u8) bool {
    return safeMethod(method) or std.mem.eql(u8, method, "PUT") or std.mem.eql(u8, method, "DELETE");
}

/// Fields a 304 replaces (§3.2): all but those never stored and
/// Content-Length.
fn updated(name: []const u8) bool {
    return storedField(name) and !std.ascii.eqlIgnoreCase(name, "Content-Length");
}

/// Whether a client's conditional GET or HEAD is answered by a stored 200
/// with a 304 (§4.3.2, RFC 9110 §13.2.2): If-None-Match by weak
/// comparison, else If-Modified-Since against Last-Modified (or Date, or
/// the time received). If-Match and If-Unmodified-Since are for the
/// origin and not evaluated.
pub fn notModified(method: []const u8, req: []const Field, s: Stored) bool {
    if (s.code != 200) return false;
    if (!std.mem.eql(u8, method, "GET") and !std.mem.eql(u8, method, "HEAD")) return false;
    var inm = http.values(req, "If-None-Match");
    if (inm.next() != null) {
        const etag = ETag.parse(http.get(s.fields, "ETag") orelse return false) orelse return false;
        var members: Members = .{ .lines = http.values(req, "If-None-Match") };
        while (members.next()) |m| {
            if (std.mem.eql(u8, m, "*")) return true;
            if (ETag.parse(m)) |t| if (t.weakEql(etag)) return true;
        }
        return false;
    }
    // RFC 9110 §13.1.3: ignored unless a single valid HTTP-date.
    var ims_lines = http.values(req, "If-Modified-Since");
    const ims_text = ims_lines.next() orelse return false;
    if (ims_lines.next() != null) return false;
    const ims = http.parseDate(ims_text) orelse return false;
    const lm = http.getDate(s.fields, "Last-Modified") orelse s.date();
    return lm <= ims;
}

/// The fields of a 304 made from a stored response (RFC 9110 §15.4.5),
/// plus Last-Modified when there is no ETag.
pub fn notModifiedFields(arena: std.mem.Allocator, stored: []const Field) ![]const Field {
    var out: std.ArrayList(Field) = .empty;
    const has_etag = http.has(stored, "ETag");
    for (stored) |f| {
        for ([_][]const u8{ "Content-Location", "Date", "ETag", "Vary", "Cache-Control", "Expires", "Last-Modified" }) |n| {
            if (!std.ascii.eqlIgnoreCase(f.name, n)) continue;
            if (has_etag and std.ascii.eqlIgnoreCase(n, "Last-Modified")) continue;
            try out.append(arena, f);
        }
    }
    return out.items;
}

/// Whether a method is safe (RFC 9110 §9.2.1); a non-error response to
/// any other invalidates the target URI (§4.4).
pub fn safeMethod(method: []const u8) bool {
    for ([_][]const u8{ "GET", "HEAD", "OPTIONS", "TRACE" }) |m| if (std.mem.eql(u8, method, m)) return true;
    return false;
}

// Range requests (RFC 9110 §14), answered from a whole stored
// representation.

/// Bytes `start` to `end` (exclusive) of a representation.
pub const ByteRange = struct {
    start: u64,
    end: u64,

    pub fn len(r: ByteRange) u64 {
        return r.end - r.start;
    }
};

/// How to answer a request that may carry Range.
pub const RangePlan = union(enum) {
    /// The whole representation, as a 200: no Range, or one that is
    /// ignored.
    full,
    /// A 206 with these ranges, in the order to send them: one is a
    /// single part, more are multipart/byteranges.
    partial: []const ByteRange,
    /// A 416: no range overlaps the representation.
    unsatisfiable,
};

/// More range-specs than this and Range is ignored (§14.2: many small
/// ranges suggest a broken client or a denial-of-service attempt).
pub const max_ranges = 16;

/// Ranges closer than this are sent as one part: about the overhead of a
/// part's own header (§15.3.7.2).
pub const coalesce_gap = 80;

/// What to send for `method` with request fields `req`, when the stored
/// response `s` (whose content is `size` bytes) is what a 200 would carry.
/// Call it only once a 304 has been ruled out (§14.2: Range is evaluated
/// after the preconditions).
pub fn rangePlan(arena: std.mem.Allocator, method: []const u8, req: []const Field, s: Stored, size: u64) !RangePlan {
    // §14.2: GET is the only method with range handling; and only a 200
    // has ranges taken of it.
    if (!std.mem.eql(u8, method, "GET") or s.code != 200) return .full;
    var lines = http.values(req, "Range");
    const text = lines.next() orelse return .full;
    // Range is a single field value, not a list of field lines.
    if (lines.next() != null) return .full;
    // §13.1.5: when If-Range does not hold, the whole representation.
    if (!ifRangeHolds(req, s)) return .full;
    // §14.2: a server MAY ignore Range for empty content.
    if (size == 0) return .full;
    const specs = parseRange(arena, text) catch |err| switch (err) {
        error.OutOfMemory => return err,
        // §14.2: an unknown unit or an invalid specifier is ignored.
        error.BadRange => return .full,
    };

    // §14.1.2: each range against the representation's length; the
    // unsatisfiable ones drop out.
    const Indexed = struct { r: ByteRange, first: usize };
    var got: std.ArrayList(Indexed) = .empty;
    for (specs, 0..) |spec, i| if (spec.resolve(size)) |r| try got.append(arena, .{ .r = r, .first = i });
    if (got.items.len == 0) return .unsatisfiable;

    // Sorted by start, to count overlaps and to coalesce.
    std.mem.sort(Indexed, got.items, {}, struct {
        fn lt(_: void, a: Indexed, b: Indexed) bool {
            return a.r.start < b.r.start;
        }
    }.lt);
    // §14.2: more than two overlapping ranges are ignored.
    var overlapping: usize = 0;
    var reach: u64 = 0;
    for (got.items, 0..) |g, i| {
        if (i != 0 and g.r.start < reach) overlapping += 1;
        reach = @max(reach, g.r.end);
    }
    if (overlapping > 1) return .full;

    // §15.3.7.2: overlapping ranges, and those separated by less than a
    // part's overhead, become one.
    var merged: std.ArrayList(Indexed) = .empty;
    for (got.items) |g| {
        if (merged.items.len != 0) {
            const last = &merged.items[merged.items.len - 1];
            if (g.r.start <= last.r.end + coalesce_gap) {
                last.r.end = @max(last.r.end, g.r.end);
                last.first = @min(last.first, g.first);
                continue;
            }
        }
        try merged.append(arena, g);
    }
    // §15.3.7.2: the parts in the order they were asked for.
    std.mem.sort(Indexed, merged.items, {}, struct {
        fn lt(_: void, a: Indexed, b: Indexed) bool {
            return a.first < b.first;
        }
    }.lt);
    const out = try arena.alloc(ByteRange, merged.items.len);
    for (merged.items, out) |m, *o| o.* = m.r;
    return .{ .partial = out };
}

/// One range-spec (§14.1.1), before the length is known.
const RangeSpec = union(enum) {
    /// `first-last` (last inclusive) or `first-`.
    span: struct { first: u64, last: ?u64 },
    /// `-n`: the last n bytes.
    suffix: u64,

    /// §14.1.2: the bytes it selects of a representation of `size`; null
    /// when unsatisfiable.
    fn resolve(spec: RangeSpec, size: u64) ?ByteRange {
        switch (spec) {
            .span => |r| {
                if (r.first >= size) return null;
                const last = if (r.last) |l| @min(l, size - 1) else size - 1;
                return .{ .start = r.first, .end = last + 1 };
            },
            .suffix => |n| {
                if (n == 0) return null;
                return .{ .start = size - @min(n, size), .end = size };
            },
        }
    }
};

/// Parses `bytes=spec, spec, ...` (§14.1.1). Error.BadRange for another
/// unit, an invalid spec, or more than `max_ranges`.
fn parseRange(arena: std.mem.Allocator, text: []const u8) ![]const RangeSpec {
    const t = std.mem.trim(u8, text, " \t");
    const eq = std.mem.indexOfScalar(u8, t, '=') orelse return error.BadRange;
    if (!std.ascii.eqlIgnoreCase(t[0..eq], "bytes")) return error.BadRange;
    var out: std.ArrayList(RangeSpec) = .empty;
    var it = std.mem.splitScalar(u8, t[eq + 1 ..], ',');
    while (it.next()) |raw| {
        const spec = std.mem.trim(u8, raw, " \t");
        // §5.6.1: empty list elements are allowed, and do not count.
        if (spec.len == 0) continue;
        if (out.items.len == max_ranges) return error.BadRange;
        const dash = std.mem.indexOfScalar(u8, spec, '-') orelse return error.BadRange;
        const a = spec[0..dash];
        const b = spec[dash + 1 ..];
        if (a.len == 0) {
            try out.append(arena, .{ .suffix = try digits(b) });
            continue;
        }
        const first = try digits(a);
        if (b.len == 0) {
            try out.append(arena, .{ .span = .{ .first = first, .last = null } });
            continue;
        }
        const last = try digits(b);
        // §14.1.1: an int-range with last < first is invalid.
        if (last < first) return error.BadRange;
        try out.append(arena, .{ .span = .{ .first = first, .last = last } });
    }
    if (out.items.len == 0) return error.BadRange;
    return out.items;
}

fn digits(s: []const u8) error{BadRange}!u64 {
    if (s.len == 0) return error.BadRange;
    for (s) |c| if (!std.ascii.isDigit(c)) return error.BadRange;
    // A position past what u64 holds is past any representation.
    return std.fmt.parseInt(u64, s, 10) catch std.math.maxInt(u64);
}

/// §13.1.5: whether If-Range, if any, lets Range apply. An entity tag must
/// match the stored one by strong comparison; a date must exactly match
/// Last-Modified, and that must be a strong validator (§8.8.2.2: the
/// stored Date at least a second later).
fn ifRangeHolds(req: []const Field, s: Stored) bool {
    var lines = http.values(req, "If-Range");
    const text = std.mem.trim(u8, lines.next() orelse return true, " \t");
    if (lines.next() != null) return false;
    // "examining the first three characters for a DQUOTE"
    if (std.mem.indexOfScalar(u8, text[0..@min(text.len, 3)], '"') != null) {
        const want = ETag.parse(text) orelse return false;
        const have = ETag.parse(http.get(s.fields, "ETag") orelse return false) orelse return false;
        return want.strongEql(have);
    }
    const d = http.parseDate(text) orelse return false;
    const lm = http.getDate(s.fields, "Last-Modified") orelse return false;
    return lm == d and s.date() - lm >= 1;
}

/// The If-Range value for asking for more of the response `s` (§13.1.5):
/// its entity tag if strong; else, without one, its Last-Modified if that
/// is a strong validator (§8.8.2.2: the Date at least a second later).
/// Null if it has neither: no other response's parts can be combined
/// with its own (§15.3.7.3).
pub fn ifRangeValue(s: Stored) ?[]const u8 {
    if (http.get(s.fields, "ETag")) |t| {
        const tag = ETag.parse(t) orelse return null;
        return if (tag.weak) null else std.mem.trim(u8, t, " \t");
    }
    const text = http.get(s.fields, "Last-Modified") orelse return null;
    const lm = http.getDate(s.fields, "Last-Modified") orelse return null;
    if (s.date() - lm < 1) return null;
    return std.mem.trim(u8, text, " \t");
}

/// Whether a response with `fields` has the strong validator of `s`
/// (`ifRangeValue`), so its content can be combined with that of `s`
/// (§15.3.7.3).
pub fn sameStrongValidator(s: Stored, fields: []const Field) bool {
    if (ifRangeValue(s) == null) return false;
    if (http.get(s.fields, "ETag")) |t| {
        const have = ETag.parse(t) orelse return false;
        const got = ETag.parse(http.get(fields, "ETag") orelse return false) orelse return false;
        return have.strongEql(got);
    }
    // §13.1.5: by exact match, the date included.
    if (http.get(fields, "ETag") != null) return false;
    const lm = http.getDate(s.fields, "Last-Modified") orelse return false;
    return http.getDate(fields, "Last-Modified") == lm;
}

/// `bytes first-last/size` (§14.4), or `bytes */size` for a 416.
pub fn contentRange(arena: std.mem.Allocator, r: ?ByteRange, size: u64) ![]const u8 {
    if (r) |b| return std.fmt.allocPrint(arena, "bytes {d}-{d}/{d}", .{ b.start, b.end - 1, size });
    return std.fmt.allocPrint(arena, "bytes */{d}", .{size});
}

// Tests. Each cites the rule it checks.

const testing = std.testing;
const day = 24 * 60 * 60;
const t0: i64 = 1_700_000_000;

fn ccOf(arena: std.mem.Allocator, value: []const u8) !CacheControl {
    return parseCacheControl(arena, &.{.{ .name = "Cache-Control", .value = value }});
}

fn date(arena: std.mem.Allocator, secs: i64) ![]const u8 {
    const buf = try arena.create([29]u8);
    return http.formatDate(buf, secs);
}

/// A 200 received at `t0` for a request sent at `t0`.
fn storedAt(arena: std.mem.Allocator, fields: []const Field) !Stored {
    return .{ .code = 200, .fields = fields, .cc = try responseCacheControl(arena, fields), .request_time = t0, .response_time = t0 };
}

test "a response no request could have stored" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const ar = arena.allocator();
    const Case = struct { code: u16, cc: ?[]const u8, never: bool };
    for ([_]Case{
        .{ .code = 200, .cc = "no-store", .never = true },
        .{ .code = 200, .cc = "private", .never = true },
        // No lifetime, and a status with none by itself.
        .{ .code = 302, .cc = null, .never = true },
        .{ .code = 302, .cc = "max-age=1", .never = false },
        .{ .code = 200, .cc = null, .never = false },
        .{ .code = 200, .cc = "no-cache", .never = false },
        // What passes, or was one request's own.
        .{ .code = 404, .cc = "no-store", .never = false },
        .{ .code = 503, .cc = "no-store", .never = false },
        .{ .code = 206, .cc = "no-store", .never = false },
    }) |c| {
        const f: []const Field = if (c.cc) |v| try ar.dupe(Field, &.{.{ .name = "Cache-Control", .value = v }}) else &.{};
        try testing.expectEqual(c.never, neverStored(c.code, f, try responseCacheControl(ar, f)));
    }
}

test "RFC 9213: CDN-Cache-Control, a Dictionary, in place of Cache-Control and Expires" {
    var a: std.heap.ArenaAllocator = .init(testing.allocator);
    defer a.deinit();
    const ar = a.allocator();
    const T = struct {
        fn cdn(ar_: std.mem.Allocator, v: []const u8) !?CacheControl {
            return parseTargeted(ar_, &.{.{ .name = "cdn-cache-control", .value = v }}, targeted_field);
        }
    };
    // Valid: directives as Cache-Control's; parameters ignored; a later
    // key overwrites; ?0 is absent; an extension's value kept.
    const cc = (try T.cdn(ar, "foobar, max-age=3600;x=1, private, no-cache=?0, max-age=60, ext=\"a\\\"b\", t=tok/1")).?;
    try testing.expect(cc.targeted);
    try testing.expectEqual(CacheControl.Delta{ .value = 60 }, cc.delta("max-age"));
    try testing.expect(cc.has("private") and cc.has("foobar") and !cc.has("no-cache"));
    try testing.expectEqualStrings("a\"b", cc.get("ext").?);
    try testing.expectEqualStrings("tok/1", cc.get("t").?);
    // Saturating, as delta-seconds do (RFC 9111 §1.2.2).
    try testing.expectEqual(CacheControl.Delta{ .value = max_delta }, (try T.cdn(ar, "max-age=99999999999")).?.delta("max-age"));
    try testing.expect((try T.cdn(ar, "a=(1 2);p, b=1.5, c=:AAE=:")) != null);
    // Ignored: empty, not a Dictionary, or a delta that is not an Integer.
    for ([_][]const u8{
        "",                         "   ",              "max-age=10000, &&&&&", "max-age =100",
        "max-age= 100",             "MaX-aGe=3600",     "max-age=\"10000\"",    "max-age",
        "max-age=-1",               "max-age=1.5",      "a,",                   "a=1 b=2",
        "max-age=1234567890123456", "a=\"unterminated", "a=(1 2",               "a=?2",
    }) |bad| try testing.expectEqual(@as(?CacheControl, null), try T.cdn(ar, bad));

    // Present and valid: Cache-Control and Expires do not count (§2.2).
    const h: Heuristic = .{};
    const nostore_cc = [_]Field{ .{ .name = "Cache-Control", .value = "no-store" }, .{ .name = "CDN-Cache-Control", .value = "max-age=10000" } };
    try testing.expect(canStore("GET", &.{}, null, 200, &nostore_cc, try responseCacheControl(ar, &nostore_cc)));
    try testing.expectEqual(cast(i64, 10000), freshnessLifetime(try storedAt(ar, &nostore_cc), h));
    const private = [_]Field{ .{ .name = "CDN-Cache-Control", .value = "private" }, .{ .name = "Cache-Control", .value = "max-age=10000" }, .{ .name = "Expires", .value = try date(ar, t0 + 10000) } };
    try testing.expect(!canStore("GET", &.{}, null, 200, &private, try responseCacheControl(ar, &private)));
    const cdn_nostore = [_]Field{ .{ .name = "Cache-Control", .value = "max-age=10000" }, .{ .name = "CDN-Cache-Control", .value = "no-store" } };
    try testing.expect(!canStore("GET", &.{}, null, 200, &cdn_nostore, try responseCacheControl(ar, &cdn_nostore)));
    // A short CDN max-age wins over a long Cache-Control one; a future
    // Expires does not extend max-age=0; nor does a past one shorten it.
    const short = [_]Field{ .{ .name = "Cache-Control", .value = "max-age=3600" }, .{ .name = "CDN-Cache-Control", .value = "max-age=1" } };
    try testing.expectEqual(cast(i64, 1), freshnessLifetime(try storedAt(ar, &short), h));
    const zero = [_]Field{ .{ .name = "CDN-Cache-Control", .value = "max-age=0" }, .{ .name = "Expires", .value = try date(ar, t0 + 10000) } };
    try testing.expectEqual(cast(i64, 0), freshnessLifetime(try storedAt(ar, &zero), h));
    const past = [_]Field{ .{ .name = "CDN-Cache-Control", .value = "max-age=3600" }, .{ .name = "Expires", .value = try date(ar, t0 - 10000) } };
    try testing.expectEqual(cast(i64, 3600), freshnessLifetime(try storedAt(ar, &past), h));
    // Without max-age either, Expires still does not count: no explicit
    // freshness, nor a reason to store a status that needs one.
    const exp = [_]Field{ .{ .name = "CDN-Cache-Control", .value = "must-revalidate" }, .{ .name = "Expires", .value = try date(ar, t0 + 100) } };
    try testing.expectEqual(cast(i64, 0), freshnessLifetime(try storedAt(ar, &exp), h));
    const plain_exp = exp[1..];
    try testing.expect(!canStore("GET", &.{}, null, 302, &exp, try responseCacheControl(ar, &exp)));
    try testing.expect(canStore("GET", &.{}, null, 302, plain_exp, try parseCacheControl(ar, plain_exp)));
    try testing.expectEqual(cast(i64, 100), freshnessLifetime(try storedAt(ar, plain_exp), h));
    // no-cache: stored, but revalidated each time.
    const nc = [_]Field{ .{ .name = "Date", .value = try date(ar, t0) }, .{ .name = "CDN-Cache-Control", .value = "no-cache" }, .{ .name = "Cache-Control", .value = "max-age=10000" } };
    try testing.expect(reuse(null, try storedAt(ar, &nc), t0 + 1, .{}) != .can);
    // Invalid: Cache-Control applies, as without it.
    const invalid = [_]Field{ .{ .name = "CDN-Cache-Control", .value = "max-age=10000, &&&&&" }, .{ .name = "Cache-Control", .value = "no-store" } };
    try testing.expect(!canStore("GET", &.{}, null, 200, &invalid, try responseCacheControl(ar, &invalid)));
}

test "§5.2: cache-control syntax" {
    var a: std.heap.ArenaAllocator = .init(testing.allocator);
    defer a.deinit();
    const ar = a.allocator();
    const cc = try ccOf(ar, "Max-Age=60 , no-cache, private=\"a\\\"b, c\", s-maxage=5,,");
    try testing.expectEqual(CacheControl.Delta{ .value = 60 }, cc.delta("max-age"));
    try testing.expect(cc.has("NO-CACHE"));
    try testing.expectEqualStrings("a\"b, c", cc.get("private").?);
    try testing.expectEqual(CacheControl.Delta{ .value = 5 }, cc.delta("s-maxage"));
    try testing.expectEqual(CacheControl.Delta.invalid, cc.delta("private"));
    try testing.expectEqual(CacheControl.Delta.absent, cc.delta("min-fresh"));

    // Every field line counts; a malformed member is skipped alone.
    const two = try parseCacheControl(ar, &.{
        .{ .name = "Cache-Control", .value = "public, =bad, max-age" },
        .{ .name = "cache-control", .value = "no-store" },
    });
    try testing.expect(two.has("public") and two.has("no-store"));
    try testing.expectEqual(CacheControl.Delta.invalid, two.delta("max-age"));

    // A malformed member: what forbids in it counts, and what allows does
    // not; a lifetime in it makes the response stale.
    const long_ago: Field = .{ .name = "Last-Modified", .value = try date(ar, t0 - 100 * day) };
    const auth: []const Field = &.{.{ .name = "Authorization", .value = "Basic x" }};
    for ([_][]const u8{ "private; max-age=60", "max-age=60; private", "private max-age=60", "max-age=60 No-Store, public", "\"private, max-age=60\"", "private=\"Set-Cookie, max-age=60", "public;no-store", "=private, max-age=60" }) |v| {
        const bad = try ccOf(ar, v);
        try testing.expect(!canStore("GET", &.{}, null, 200, &.{}, bad));
    }
    for ([_][]const u8{ "max-age=60; must-revalidate", "s-maxage=60; x", "public; max-age=60" }) |v| {
        const f = try ar.dupe(Field, &.{ .{ .name = "Cache-Control", .value = v }, long_ago });
        const s = try storedAt(ar, f);
        try testing.expect(canStore("GET", &.{}, null, 200, f, s.cc));
        try testing.expect(!canStore("GET", auth, null, 200, f, s.cc));
        try testing.expect(!canStore("GET", &.{}, null, 302, f, s.cc));
        try testing.expectEqual(0, freshnessLifetime(s, .{}));
    }
    try testing.expectEqual(Reuse.must_revalidate, reuse(null, try storedAt(ar, &.{ .{ .name = "Cache-Control", .value = "max-age=0; must-revalidate" }, long_ago }), t0 + 1, .{}));
    try testing.expectEqual(Reuse.must_revalidate, reuse(null, try storedAt(ar, &.{ .{ .name = "Cache-Control", .value = "no-cache; x, max-age=60" }, long_ago }), t0 + 1, .{}));
    // Names must be whole; and one well formed is an argument, no more.
    for ([_][]const u8{ "privately; x, max-age=60", "ext=\"private, no-store\", max-age=60", "ext=private, max-age=60", "; , max-age=60" }) |v| {
        const s = try storedAt(ar, try ar.dupe(Field, &.{.{ .name = "Cache-Control", .value = v }}));
        try testing.expect(canStore("GET", &.{}, null, 200, s.fields, s.cc));
        try testing.expectEqual(60, freshnessLifetime(s, .{}));
    }

    // §4.2.1: the first occurrence is used.
    try testing.expectEqual(CacheControl.Delta{ .value = 1 }, (try ccOf(ar, "max-age=1, max-age=99")).delta("max-age"));
    // §1.2.2: overflow saturates at 2^31.
    try testing.expectEqual(CacheControl.Delta{ .value = max_delta }, (try ccOf(ar, "max-age=99999999999999999999999")).delta("max-age"));
}

test "§3: what may be stored" {
    var a: std.heap.ArenaAllocator = .init(testing.allocator);
    defer a.deinit();
    const ar = a.allocator();
    const none: CacheControl = .{};
    const store = struct {
        fn f(ar_: std.mem.Allocator, req: []const Field, code: u16, cc: []const u8) !bool {
            const resp: []const Field = if (cc.len == 0) &.{} else &.{.{ .name = "Cache-Control", .value = cc }};
            return canStore("GET", req, try parseCacheControl(ar_, req), code, resp, try parseCacheControl(ar_, resp));
        }
    }.f;
    try testing.expect(try store(ar, &.{}, 200, ""));
    try testing.expect(!canStore("POST", &.{}, none, 200, &.{}, none));
    // Heuristically cacheable statuses (RFC 9110 §15.1), 308 included.
    try testing.expect(try store(ar, &.{}, 308, ""));
    try testing.expect(!try store(ar, &.{}, 302, ""));
    try testing.expect(!try store(ar, &.{}, 500, ""));
    try testing.expect(try store(ar, &.{}, 500, "max-age=5"));
    try testing.expect(try store(ar, &.{}, 302, "public"));
    try testing.expect(canStore("GET", &.{}, none, 500, &.{.{ .name = "Expires", .value = "0" }}, none));
    // Not understood: partial content, 304s, 1xx, unknown codes.
    try testing.expect(!try store(ar, &.{}, 206, "max-age=5"));
    try testing.expect(!try store(ar, &.{}, 304, "max-age=5"));
    try testing.expect(!try store(ar, &.{}, 299, "max-age=5"));
    // Nor what RFC 6585 says must not be, with a lifetime or without.
    for ([_]u16{ 428, 429, 431, 511 }) |code| {
        try testing.expect(!try store(ar, &.{}, code, "max-age=60"));
        try testing.expect(!try store(ar, &.{}, code, "public, s-maxage=60"));
    }
    try testing.expect(try store(ar, &.{}, 426, "max-age=60"));
    // no-store, private (qualified too); must-understand lifts neither.
    try testing.expect(!try store(ar, &.{}, 200, "no-store"));
    try testing.expect(!try store(ar, &.{}, 200, "private"));
    try testing.expect(!try store(ar, &.{}, 200, "private=\"Set-Cookie\""));
    try testing.expect(!try store(ar, &.{}, 200, "must-understand, no-store"));
    try testing.expect(!try store(ar, &.{}, 200, "no-store, must-understand, public, max-age=60"));
    try testing.expect(!try store(ar, &.{}, 425, "no-store, must-understand, max-age=60"));
    try testing.expect(try store(ar, &.{}, 200, "must-understand, max-age=60"));
    try testing.expect(!try store(ar, &.{}, 299, "must-understand, no-store, max-age=5"));
    // no-cache may be stored; it is validated before every use.
    try testing.expect(try store(ar, &.{}, 200, "no-cache"));
    // §3.5: Authorization.
    const auth: []const Field = &.{.{ .name = "Authorization", .value = "Basic x" }};
    try testing.expect(!try store(ar, auth, 200, "max-age=60"));
    try testing.expect(try store(ar, auth, 200, "public"));
    try testing.expect(try store(ar, auth, 200, "s-maxage=60"));
    try testing.expect(try store(ar, auth, 200, "must-revalidate, max-age=60"));
    // §5.2.1.5: request no-store, when request directives are honoured.
    const no_store: []const Field = &.{.{ .name = "Cache-Control", .value = "no-store" }};
    try testing.expect(!try store(ar, no_store, 200, ""));
    try testing.expect(canStore("GET", no_store, null, 200, &.{}, none));
}

test "§4.2.1, §4.2.2: freshness lifetime" {
    var a: std.heap.ArenaAllocator = .init(testing.allocator);
    defer a.deinit();
    const ar = a.allocator();
    const h: Heuristic = .{};
    const d = try date(ar, t0);
    try testing.expectEqual(cast(i64, 7), freshnessLifetime(try storedAt(ar, &.{.{ .name = "Cache-Control", .value = "max-age=9, s-maxage=7" }}), h));
    // max-age overrides Expires (§5.3).
    try testing.expectEqual(cast(i64, 9), freshnessLifetime(try storedAt(ar, &.{
        .{ .name = "Cache-Control", .value = "max-age=9" },
        .{ .name = "Expires", .value = try date(ar, t0 + 100) },
    }), h));
    try testing.expectEqual(cast(i64, 100), freshnessLifetime(try storedAt(ar, &.{
        .{ .name = "Date", .value = d },
        .{ .name = "Expires", .value = try date(ar, t0 + 100) },
    }), h));
    // Expires without Date: against the time received.
    try testing.expectEqual(cast(i64, 50), freshnessLifetime(try storedAt(ar, &.{.{ .name = "Expires", .value = try date(ar, t0 + 50) }}), h));
    // Invalid Expires, and invalid max-age: already stale.
    try testing.expectEqual(cast(i64, 0), freshnessLifetime(try storedAt(ar, &.{.{ .name = "Expires", .value = "0" }}), h));
    try testing.expectEqual(cast(i64, 0), freshnessLifetime(try storedAt(ar, &.{
        .{ .name = "Cache-Control", .value = "max-age=\"x\"" },
        .{ .name = "Expires", .value = try date(ar, t0 + 50) },
    }), h));
    // Heuristic: 10% of the time since Last-Modified, at most a day.
    try testing.expectEqual(cast(i64, 1000), freshnessLifetime(try storedAt(ar, &.{
        .{ .name = "Date", .value = d },
        .{ .name = "Last-Modified", .value = try date(ar, t0 - 10_000) },
    }), h));
    try testing.expectEqual(cast(i64, day), freshnessLifetime(try storedAt(ar, &.{
        .{ .name = "Date", .value = d },
        .{ .name = "Last-Modified", .value = try date(ar, t0 - 365 * day) },
    }), h));
    try testing.expectEqual(cast(i64, 0), freshnessLifetime(try storedAt(ar, &.{.{ .name = "Date", .value = d }}), h));
    // Not for a status that is not heuristically cacheable.
    var s = try storedAt(ar, &.{ .{ .name = "Date", .value = d }, .{ .name = "Last-Modified", .value = try date(ar, t0 - 10_000) } });
    s.code = 302;
    try testing.expectEqual(cast(i64, 0), freshnessLifetime(s, h));
}

test "§4.2.3: age" {
    var a: std.heap.ArenaAllocator = .init(testing.allocator);
    defer a.deinit();
    const ar = a.allocator();
    // Age counts, plus the response delay.
    var s = try storedAt(ar, &.{ .{ .name = "Date", .value = try date(ar, t0) }, .{ .name = "Age", .value = "30" } });
    s.request_time = t0 - 2;
    try testing.expectEqual(cast(i64, 32 + 10), currentAge(s, t0 + 10));
    // The apparent age, when larger.
    s = try storedAt(ar, &.{ .{ .name = "Date", .value = try date(ar, t0 - 100) }, .{ .name = "Age", .value = "5" } });
    try testing.expectEqual(cast(i64, 100), currentAge(s, t0));
    // §5.1: the first member of a list; an invalid value is ignored.
    s = try storedAt(ar, &.{.{ .name = "Age", .value = "7, 9" }});
    try testing.expectEqual(cast(i64, 7), currentAge(s, t0));
    s = try storedAt(ar, &.{.{ .name = "Age", .value = "-3" }});
    try testing.expectEqual(cast(i64, 0), currentAge(s, t0));
}

test "§4, §4.2.4, §5.2: reuse" {
    var a: std.heap.ArenaAllocator = .init(testing.allocator);
    defer a.deinit();
    const ar = a.allocator();
    const h: Heuristic = .{};
    const r = struct {
        fn f(ar_: std.mem.Allocator, req_cc: []const u8, resp_cc: []const u8, age: i64) !Reuse {
            const s = try storedAt(ar_, &.{ .{ .name = "Date", .value = try date(ar_, t0) }, .{ .name = "Cache-Control", .value = resp_cc } });
            return reuse(try ccOf(ar_, req_cc), s, t0 + age, .{});
        }
    }.f;
    try testing.expectEqual(Reuse.can, try r(ar, "", "max-age=60", 10));
    try testing.expectEqual(Reuse.must_revalidate_can_stale, try r(ar, "", "max-age=60", 60));
    // no-cache: validate even when fresh; never stale.
    try testing.expectEqual(Reuse.must_revalidate, try r(ar, "", "max-age=60, no-cache", 1));
    try testing.expectEqual(Reuse.must_revalidate, try r(ar, "", "no-cache=\"Set-Cookie\"", 1));
    // Stale and forbidden from being served stale.
    try testing.expectEqual(Reuse.must_revalidate, try r(ar, "", "max-age=60, must-revalidate", 61));
    try testing.expectEqual(Reuse.must_revalidate, try r(ar, "", "max-age=60, proxy-revalidate", 61));
    try testing.expectEqual(Reuse.must_revalidate, try r(ar, "", "s-maxage=60", 61));
    try testing.expectEqual(Reuse.can, try r(ar, "", "s-maxage=60", 59));
    // Request directives.
    try testing.expectEqual(Reuse.must_revalidate, try r(ar, "no-cache", "max-age=60", 1));
    try testing.expectEqual(Reuse.must_revalidate, try r(ar, "max-age=5", "max-age=60", 10));
    try testing.expectEqual(Reuse.can, try r(ar, "max-age=15", "max-age=60", 10));
    try testing.expectEqual(Reuse.must_revalidate, try r(ar, "min-fresh=55", "max-age=60", 10));
    try testing.expectEqual(Reuse.can, try r(ar, "min-fresh=40", "max-age=60", 10));
    try testing.expectEqual(Reuse.can, try r(ar, "max-stale", "max-age=60", 1000));
    try testing.expectEqual(Reuse.can, try r(ar, "max-stale=10", "max-age=60", 70));
    try testing.expectEqual(Reuse.must_revalidate_can_stale, try r(ar, "max-stale=10", "max-age=60", 71));
    try testing.expectEqual(Reuse.must_revalidate, try r(ar, "max-stale", "max-age=60, must-revalidate", 1000));
    // RFC 5861 §3: stale-while-revalidate, within its window only, and
    // only where serving stale is allowed at all.
    try testing.expectEqual(Reuse.can, try r(ar, "", "max-age=60, stale-while-revalidate=30", 59));
    try testing.expectEqual(Reuse.stale_while_revalidate, try r(ar, "", "max-age=60, stale-while-revalidate=30", 60));
    try testing.expectEqual(Reuse.stale_while_revalidate, try r(ar, "", "max-age=60, stale-while-revalidate=30", 90));
    try testing.expectEqual(Reuse.must_revalidate_can_stale, try r(ar, "", "max-age=60, stale-while-revalidate=30", 91));
    try testing.expectEqual(Reuse.stale_while_revalidate, try r(ar, "", "max-age=1, stale-while-revalidate=99999999999", 1_000_000));
    try testing.expectEqual(Reuse.must_revalidate_can_stale, try r(ar, "", "max-age=60, stale-while-revalidate", 61));
    try testing.expectEqual(Reuse.must_revalidate_can_stale, try r(ar, "", "max-age=60, stale-while-revalidate=x", 61));
    try testing.expectEqual(Reuse.must_revalidate, try r(ar, "", "max-age=60, must-revalidate, stale-while-revalidate=30", 61));
    try testing.expectEqual(Reuse.must_revalidate, try r(ar, "", "s-maxage=60, stale-while-revalidate=30", 61));
    try testing.expectEqual(Reuse.must_revalidate, try r(ar, "", "max-age=60, no-cache, stale-while-revalidate=30", 61));
    try testing.expectEqual(Reuse.must_revalidate, try r(ar, "max-age=10", "max-age=60, stale-while-revalidate=30", 61));
    try testing.expectEqual(Reuse.must_revalidate, try r(ar, "no-cache", "max-age=60, stale-while-revalidate=30", 61));
    try testing.expectEqual(Reuse.must_revalidate_can_stale, try r(ar, "no-store", "max-age=60, stale-while-revalidate=30", 61));
    try testing.expectEqual(Reuse.can, try r(ar, "max-stale=5", "max-age=60, stale-while-revalidate=30", 61));
    // max-age without max-stale: no stale response.
    try testing.expectEqual(Reuse.must_revalidate, try r(ar, "max-age=1000", "max-age=60", 70));
    // Pragma is deprecated (§5.4) and has no effect.
    const s = try storedAt(ar, &.{.{ .name = "Cache-Control", .value = "max-age=60" }});
    try testing.expectEqual(Reuse.can, reuse(try parseCacheControl(ar, &.{.{ .name = "Pragma", .value = "no-cache" }}), s, t0, h));
    // Request directives not honoured.
    try testing.expectEqual(Reuse.can, reuse(null, s, t0, h));
}

test "§4.1: vary" {
    const resp: []const Field = &.{.{ .name = "Vary", .value = "Accept-Encoding, Accept-Language" }};
    const gz: []const Field = &.{.{ .name = "Accept-Encoding", .value = "gzip, br" }};
    try testing.expect(varyMatches(gz, gz, resp));
    // Whitespace and line splits are not differences.
    try testing.expect(varyMatches(&.{
        .{ .name = "accept-encoding", .value = "gzip" },
        .{ .name = "Accept-Encoding", .value = " br" },
    }, gz, resp));
    try testing.expect(!varyMatches(&.{.{ .name = "Accept-Encoding", .value = "identity" }}, gz, resp));
    try testing.expect(!varyMatches(&.{}, gz, resp));
    try testing.expect(varyMatches(&.{}, &.{}, resp));
    // An empty field is not an absent one.
    try testing.expect(!varyMatches(&.{.{ .name = "Accept-Encoding", .value = "" }}, &.{}, resp));
    try testing.expect(!varyMatches(gz, gz, &.{.{ .name = "Vary", .value = "*" }}));
}

test "§4.1: a Vary of more fields than are looked for is as *" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const cc = try responseCacheControl(arena.allocator(), &.{.{ .name = "Cache-Control", .value = "max-age=60" }});
    inline for (.{ max_vary, max_vary + 1 }, .{ true, false }) |n, stored| {
        const list: [n][2]u8 = @splat("a,".*);
        // On two lines, counted together.
        const resp: []const Field = &.{ .{ .name = "Vary", .value = "b" }, .{ .name = "vary", .value = std.mem.sliceAsBytes(list[1..]) } };
        try testing.expectEqual(stored, varyMatches(&.{}, &.{}, resp));
        try testing.expectEqual(stored, (try varyNames(arena.allocator(), resp)) != null);
        try testing.expectEqual(stored, canStore("GET", &.{}, null, 200, resp, cc));
    }
}

test "§4.1: a request's vary key, the same exactly when varyMatches" {
    var a: std.heap.ArenaAllocator = .init(testing.allocator);
    defer a.deinit();
    const ar = a.allocator();
    try testing.expectEqualStrings("accept-encoding,x-foo", (try varyNames(ar, &.{
        .{ .name = "Vary", .value = "Accept-Encoding" },
        .{ .name = "vary", .value = " X-Foo ," },
    })).?);
    try testing.expectEqual(null, try varyNames(ar, &.{}));
    try testing.expectEqual(null, try varyNames(ar, &.{.{ .name = "Vary", .value = " , " }}));
    try testing.expectEqual(null, try varyNames(ar, &.{.{ .name = "Vary", .value = "X-Foo, *" }}));

    const resp: []const Field = &.{.{ .name = "Vary", .value = "Accept-Encoding, X-Foo" }};
    const names = (try varyNames(ar, resp)).?;
    const reqs = [_][]const Field{
        &.{},
        &.{.{ .name = "Accept-Encoding", .value = "gzip, br" }},
        &.{ .{ .name = "accept-encoding", .value = "gzip" }, .{ .name = "Accept-Encoding", .value = " br" } },
        &.{.{ .name = "Accept-Encoding", .value = "gzip,br" }},
        &.{.{ .name = "Accept-Encoding", .value = "br, gzip" }},
        &.{.{ .name = "Accept-Encoding", .value = "" }},
        &.{.{ .name = "X-Foo", .value = "gzip, br" }},
        &.{ .{ .name = "X-Foo", .value = "1" }, .{ .name = "Accept-Encoding", .value = "gzip, br" } },
        &.{ .{ .name = "X-Foo", .value = "1" }, .{ .name = "Other", .value = "2" }, .{ .name = "Accept-Encoding", .value = "gzip, br" } },
        &.{.{ .name = "Accept-Encoding", .value = "gzip, br, x" }},
    };
    for (reqs) |x| for (reqs) |y| {
        const same = std.mem.eql(u8, try varyKey(ar, names, x), try varyKey(ar, names, y));
        try testing.expectEqual(varyMatches(x, y, resp), same);
    };
}

test "§4.3.1: validators" {
    var a: std.heap.ArenaAllocator = .init(testing.allocator);
    defer a.deinit();
    const ar = a.allocator();
    const lm = try date(ar, t0 - 50);
    const v = try validators(ar, try storedAt(ar, &.{ .{ .name = "ETag", .value = "\"x\"" }, .{ .name = "Last-Modified", .value = lm } }));
    try testing.expectEqualStrings("\"x\"", http.get(v, "If-None-Match").?);
    try testing.expectEqualStrings(lm, http.get(v, "If-Modified-Since").?);
    const no_lm = try validators(ar, try storedAt(ar, &.{}));
    try testing.expect(!http.has(no_lm, "If-None-Match"));
    try testing.expectEqualStrings(try date(ar, t0), http.get(no_lm, "If-Modified-Since").?);
}

test "§3.2, §4.3.4: freshening" {
    var a: std.heap.ArenaAllocator = .init(testing.allocator);
    defer a.deinit();
    const ar = a.allocator();
    const old: []const Field = &.{
        .{ .name = "ETag", .value = "\"v1\"" },
        .{ .name = "Cache-Control", .value = "max-age=1" },
        .{ .name = "Content-Length", .value = "10" },
        .{ .name = "Date", .value = "old" },
        .{ .name = "Age", .value = "500" },
        .{ .name = "X-Kept", .value = "k" },
    };
    const f = (try freshen(ar, old, &.{
        .{ .name = "ETag", .value = "\"v1\"" },
        .{ .name = "Cache-Control", .value = "max-age=60" },
        .{ .name = "Content-Length", .value = "0" },
        .{ .name = "Connection", .value = "close" },
    }, t0)).?;
    try testing.expectEqualStrings("max-age=60", http.get(f, "Cache-Control").?);
    try testing.expectEqualStrings("10", http.get(f, "Content-Length").?);
    try testing.expectEqualStrings("k", http.get(f, "X-Kept").?);
    // The old Date and Age go; a 304 without Date gets its receive time.
    try testing.expectEqualStrings(try date(ar, t0), http.get(f, "Date").?);
    try testing.expect(!http.has(f, "Age") and !http.has(f, "Connection"));
    // Another representation's 304 updates nothing.
    try testing.expect(try freshen(ar, old, &.{.{ .name = "ETag", .value = "\"v2\"" }}, t0) == null);
    try testing.expect(try freshen(ar, old, &.{.{ .name = "ETag", .value = "W/\"v1\"" }}, t0) != null);
    try testing.expect(try freshen(ar, &.{.{ .name = "ETag", .value = "W/\"v1\"" }}, &.{.{ .name = "ETag", .value = "\"v1\"" }}, t0) == null);
}

test "§4.3.2, RFC 9110 §13.2.2: client conditionals" {
    var a: std.heap.ArenaAllocator = .init(testing.allocator);
    defer a.deinit();
    const ar = a.allocator();
    const s = try storedAt(ar, &.{ .{ .name = "ETag", .value = "W/\"v1\"" }, .{ .name = "Last-Modified", .value = try date(ar, t0 - 100) } });
    try testing.expect(notModified("GET", &.{.{ .name = "If-None-Match", .value = "\"a\", \"v1\"" }}, s));
    try testing.expect(notModified("HEAD", &.{.{ .name = "If-None-Match", .value = "*" }}, s));
    try testing.expect(!notModified("GET", &.{.{ .name = "If-None-Match", .value = "\"v2\"" }}, s));
    try testing.expect(!notModified("POST", &.{.{ .name = "If-None-Match", .value = "*" }}, s));
    try testing.expect(notModified("GET", &.{.{ .name = "If-Modified-Since", .value = try date(ar, t0 - 100) }}, s));
    try testing.expect(!notModified("GET", &.{.{ .name = "If-Modified-Since", .value = try date(ar, t0 - 101) }}, s));
    try testing.expect(!notModified("GET", &.{.{ .name = "If-Modified-Since", .value = "garbage" }}, s));
    // If-None-Match takes precedence over If-Modified-Since.
    try testing.expect(!notModified("GET", &.{
        .{ .name = "If-None-Match", .value = "\"v2\"" },
        .{ .name = "If-Modified-Since", .value = try date(ar, t0) },
    }, s));
    var s404 = s;
    s404.code = 404;
    try testing.expect(!notModified("GET", &.{.{ .name = "If-None-Match", .value = "*" }}, s404));

    const f = try notModifiedFields(ar, &.{
        .{ .name = "ETag", .value = "\"v1\"" },
        .{ .name = "Last-Modified", .value = "x" },
        .{ .name = "Content-Type", .value = "text/plain" },
        .{ .name = "Cache-Control", .value = "max-age=5" },
    });
    try testing.expect(http.has(f, "ETag") and http.has(f, "Cache-Control"));
    try testing.expect(!http.has(f, "Last-Modified") and !http.has(f, "Content-Type"));
}

test "RFC 9110 §14.1, §14.2: range parsing and resolution" {
    var a: std.heap.ArenaAllocator = .init(testing.allocator);
    defer a.deinit();
    const ar = a.allocator();
    const s = try storedAt(ar, &.{.{ .name = "Date", .value = try date(ar, t0) }});
    const R = struct {
        fn plan(arena: std.mem.Allocator, st: Stored, method: []const u8, range: []const u8) !RangePlan {
            return rangePlan(arena, method, &.{.{ .name = "Range", .value = range }}, st, 1000);
        }
    };
    // §14.1.2's examples, for a 10000-byte representation.
    const p1 = try rangePlan(ar, "GET", &.{.{ .name = "Range", .value = "bytes=0-499" }}, s, 10000);
    try testing.expectEqualDeep(@as([]const ByteRange, &.{.{ .start = 0, .end = 500 }}), p1.partial);
    const p2 = try rangePlan(ar, "GET", &.{.{ .name = "Range", .value = "bytes=-500" }}, s, 10000);
    try testing.expectEqualDeep(@as([]const ByteRange, &.{.{ .start = 9500, .end = 10000 }}), p2.partial);
    const p3 = try rangePlan(ar, "GET", &.{.{ .name = "Range", .value = "bytes=9500-" }}, s, 10000);
    try testing.expectEqualDeep(@as([]const ByteRange, &.{.{ .start = 9500, .end = 10000 }}), p3.partial);
    // A last position past the end is clamped; a suffix longer than the
    // representation is all of it.
    try testing.expectEqualDeep(@as([]const ByteRange, &.{.{ .start = 900, .end = 1000 }}), (try R.plan(ar, s, "GET", "bytes=900-5000")).partial);
    try testing.expectEqualDeep(@as([]const ByteRange, &.{.{ .start = 0, .end = 1000 }}), (try R.plan(ar, s, "GET", "bytes=-5000")).partial);
    // The unit is case-insensitive; whitespace and empty elements are allowed.
    try testing.expectEqual(cast(usize, 2), (try R.plan(ar, s, "GET", "Bytes=0-0, ,  500-500")).partial.len);
    // §14.2: only GET; invalid specifiers and other units are ignored.
    try testing.expect(try R.plan(ar, s, "HEAD", "bytes=0-1") == .full);
    try testing.expect(try R.plan(ar, s, "GET", "bytes=5-1") == .full);
    try testing.expect(try R.plan(ar, s, "GET", "bytes=x-1") == .full);
    try testing.expect(try R.plan(ar, s, "GET", "items=0-1") == .full);
    try testing.expect(try R.plan(ar, s, "GET", "bytes=") == .full);
    // §14.1.1: unsatisfiable when no range starts inside, or only a zero
    // suffix; unsatisfiable ones among others drop out.
    try testing.expect(try R.plan(ar, s, "GET", "bytes=1000-") == .unsatisfiable);
    try testing.expect(try R.plan(ar, s, "GET", "bytes=-0") == .unsatisfiable);
    try testing.expectEqual(cast(usize, 1), (try R.plan(ar, s, "GET", "bytes=2000-3000, 0-9")).partial.len);
    // A position too large for u64 is past the end.
    try testing.expect(try R.plan(ar, s, "GET", "bytes=99999999999999999999999-") == .unsatisfiable);
    // Only a 200 has ranges taken of it; empty content is sent whole.
    var s404 = s;
    s404.code = 404;
    try testing.expect(try R.plan(ar, s404, "GET", "bytes=0-1") == .full);
    try testing.expect(try rangePlan(ar, "GET", &.{.{ .name = "Range", .value = "bytes=0-1" }}, s, 0) == .full);
}

test "RFC 9110 §14.2, §15.3.7.2: abuse limits, coalescing and order" {
    var a: std.heap.ArenaAllocator = .init(testing.allocator);
    defer a.deinit();
    const ar = a.allocator();
    const s = try storedAt(ar, &.{.{ .name = "Date", .value = try date(ar, t0) }});
    const plan = struct {
        fn f(arena: std.mem.Allocator, st: Stored, range: []const u8) !RangePlan {
            return rangePlan(arena, "GET", &.{.{ .name = "Range", .value = range }}, st, 100_000);
        }
    }.f;
    // More than max_ranges specs, or more than two overlapping: ignored.
    var many: std.ArrayList(u8) = .empty;
    try many.appendSlice(ar, "bytes=0-0");
    for (1..max_ranges + 1) |i| try many.print(ar, ",{d}-{d}", .{ i * 1000, i * 1000 });
    try testing.expect(try plan(ar, s, many.items) == .full);
    try testing.expect(try plan(ar, s, "bytes=0-500,100-600,200-700") == .full);
    // Two overlapping become one part.
    try testing.expectEqualDeep(@as([]const ByteRange, &.{.{ .start = 0, .end = 601 }}), (try plan(ar, s, "bytes=0-500,100-600")).partial);
    // A gap smaller than a part's overhead is filled.
    try testing.expectEqualDeep(@as([]const ByteRange, &.{.{ .start = 0, .end = 151 }}), (try plan(ar, s, "bytes=0-49,100-150")).partial);
    // Separate parts keep the order asked for.
    try testing.expectEqualDeep(@as([]const ByteRange, &.{ .{ .start = 5000, .end = 5001 }, .{ .start = 0, .end = 1 } }), (try plan(ar, s, "bytes=5000-5000,0-0")).partial);
}

test "RFC 9110 §13.1.5, §8.8.2.2: If-Range" {
    var a: std.heap.ArenaAllocator = .init(testing.allocator);
    defer a.deinit();
    const ar = a.allocator();
    const lm = try date(ar, t0 - 100);
    const s = try storedAt(ar, &.{
        .{ .name = "Date", .value = try date(ar, t0) },
        .{ .name = "ETag", .value = "\"v1\"" },
        .{ .name = "Last-Modified", .value = lm },
    });
    const plan = struct {
        fn f(arena: std.mem.Allocator, st: Stored, if_range: []const u8) !RangePlan {
            return rangePlan(arena, "GET", &.{ .{ .name = "Range", .value = "bytes=0-9" }, .{ .name = "If-Range", .value = if_range } }, st, 100);
        }
    }.f;
    try testing.expect(try plan(ar, s, "\"v1\"") == .partial);
    try testing.expect(try plan(ar, s, "\"v2\"") == .full);
    // Strong comparison: a weak tag never matches.
    try testing.expect(try plan(ar, s, "W/\"v1\"") == .full);
    // A date must equal Last-Modified exactly, not just be later.
    try testing.expect(try plan(ar, s, lm) == .partial);
    try testing.expect(try plan(ar, s, try date(ar, t0)) == .full);
    try testing.expect(try plan(ar, s, "garbage") == .full);
    // Last-Modified is weak when the Date is within a second of it.
    const weak = try storedAt(ar, &.{
        .{ .name = "Date", .value = lm },
        .{ .name = "Last-Modified", .value = lm },
    });
    try testing.expect(try plan(ar, weak, lm) == .full);
}

test "RFC 9110 §13.1.5, §15.3.7.3: asking for more of a response, and combining" {
    var a: std.heap.ArenaAllocator = .init(testing.allocator);
    defer a.deinit();
    const ar = a.allocator();
    const lm = try date(ar, t0 - 10);
    const later = try date(ar, t0);
    const tagged = try storedAt(ar, &.{
        .{ .name = "Date", .value = later },
        .{ .name = "ETag", .value = " \"v1\"" },
        .{ .name = "Last-Modified", .value = lm },
    });
    try testing.expectEqualStrings("\"v1\"", ifRangeValue(tagged).?);
    try testing.expect(sameStrongValidator(tagged, &.{.{ .name = "ETag", .value = "\"v1\"" }}));
    try testing.expect(!sameStrongValidator(tagged, &.{.{ .name = "ETag", .value = "\"v2\"" }}));
    try testing.expect(!sameStrongValidator(tagged, &.{.{ .name = "ETag", .value = "W/\"v1\"" }}));
    // The tag decides: the same date does not do.
    try testing.expect(!sameStrongValidator(tagged, &.{.{ .name = "Last-Modified", .value = lm }}));
    // A weak tag: no date may be used in its place.
    const weak_tag = try storedAt(ar, &.{
        .{ .name = "Date", .value = later },
        .{ .name = "ETag", .value = "W/\"v1\"" },
        .{ .name = "Last-Modified", .value = lm },
    });
    try testing.expect(ifRangeValue(weak_tag) == null);
    try testing.expect(!sameStrongValidator(weak_tag, &.{.{ .name = "ETag", .value = "W/\"v1\"" }}));
    // No tag: a strong Last-Modified, matched exactly.
    const dated = try storedAt(ar, &.{
        .{ .name = "Date", .value = later },
        .{ .name = "Last-Modified", .value = lm },
    });
    try testing.expectEqualStrings(lm, ifRangeValue(dated).?);
    try testing.expect(sameStrongValidator(dated, &.{.{ .name = "Last-Modified", .value = lm }}));
    try testing.expect(!sameStrongValidator(dated, &.{.{ .name = "Last-Modified", .value = later }}));
    try testing.expect(!sameStrongValidator(dated, &.{}));
    // A weak Last-Modified, or none at all.
    const weak_lm = try storedAt(ar, &.{
        .{ .name = "Date", .value = lm },
        .{ .name = "Last-Modified", .value = lm },
    });
    try testing.expect(ifRangeValue(weak_lm) == null);
    try testing.expect(ifRangeValue(try storedAt(ar, &.{.{ .name = "Date", .value = later }})) == null);
}

test "RFC 9110 §14.4: Content-Range" {
    var a: std.heap.ArenaAllocator = .init(testing.allocator);
    defer a.deinit();
    try testing.expectEqualStrings("bytes 0-499/1234", try contentRange(a.allocator(), .{ .start = 0, .end = 500 }, 1234));
    try testing.expectEqualStrings("bytes */1234", try contentRange(a.allocator(), null, 1234));
}

test "an error that may not be stored is shared only if it is not one client's" {
    var a: std.heap.ArenaAllocator = .init(testing.allocator);
    defer a.deinit();
    const ar = a.allocator();
    const none: []const Field = &.{};
    const no_store: []const Field = &.{.{ .name = "Cache-Control", .value = "no-store" }};
    const private: []const Field = &.{.{ .name = "Cache-Control", .value = "private" }};
    const cookie: []const Field = &.{.{ .name = "Set-Cookie", .value = "id=1" }};
    const auth: []const Field = &.{.{ .name = "Authorization", .value = "Bearer x" }};
    const cc = try responseCacheControl(ar, no_store);
    try testing.expect(mayShareError(none, 404, no_store, cc));
    try testing.expect(mayShareError(none, 400, no_store, cc));
    try testing.expect(mayShareError(none, 503, none, try responseCacheControl(ar, none)));
    try testing.expect(!mayShareError(none, 399, no_store, cc));
    try testing.expect(!mayShareError(none, 200, no_store, cc));
    try testing.expect(!mayShareError(none, 404, private, try responseCacheControl(ar, private)));
    try testing.expect(!mayShareError(none, 404, cookie, try responseCacheControl(ar, cookie)));
    try testing.expect(!mayShareError(auth, 404, no_store, cc));
}
