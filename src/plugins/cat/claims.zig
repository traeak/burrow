//! What a Common Access Token claims (CTA-5007-B §4.5 on), held against a
//! request. Only for a token whose signature is good; even so its issuer
//! is not trusted to be sensible (§4.10): what matching costs is limited.

const std = @import("std");
const cast = @import("cast").cast;
const cbor = @import("cbor.zig");
const dpop = @import("dpop.zig");
const ere = @import("ere.zig");
const http = @import("../../http.zig");
const remap = @import("../../remap.zig");
const target = @import("../../target.zig");
const regex = @import("rules").regex;
const Allocator = std.mem.Allocator;

/// Claims by their number.
pub const Claim = enum(i64) {
    iss = 1,
    sub = 2,
    aud = 3,
    exp = 4,
    nbf = 5,
    iat = 6,
    cti = 7,
    cnf = 8,
    catv = 310,
    catnip = 311,
    catreplay = 308,
    catu = 312,
    catm = 313,
    cath = 315,
    catgeoiso3166 = 316,
    catdpop = 321,
    // Not supported: here for their names.
    geohash = 282,
    catpor = 309,
    catalpn = 314,
    catgeocoord = 317,
    catgeoalt = 318,
    cattpk = 319,
    catifdata = 320,
    catif = 322,
    catr = 323,
    /// Any other: ignored (§4.3.1.5).
    _,
};

/// Where an address is: ISO 3166-1's code of the country, and ISO
/// 3166-2's of what it is in there, without the country's, the largest
/// first.
pub const Place = struct {
    country: []const u8,
    regions: [2]?[]const u8 = @splat(null),
};

pub const Request = struct {
    uri: Uri,
    method: []const u8,
    fields: []const http.Field,
    ip: remap.Ip,
    /// The AS its address is in, if that is known.
    asn: ?u64 = null,
    /// Where it is, if that is known.
    place: ?Place = null,
    /// Seconds since 1970.
    now: i64,
    /// Whose key signed the token.
    issuer: []const u8,
    /// Who burrow is, for `aud`.
    audience: []const []const u8 = &.{},
    /// The URL with its tokens, where that is another: a proof may be of
    /// either.
    sent: ?*const Uri = null,
    /// The token as it came, and how.
    token: []const u8 = "",
    scheme: dpop.Scheme = .other,
};

pub const Outcome = union(enum) {
    accept: Accepted,
    /// The claim is not true of the request.
    unacceptable: Claim,
    /// The claim is not as the document has it.
    invalid: Claim,
    /// It must come with a DPoP proof, and does not.
    unproven: dpop.Why,
    /// Not a claim set at all.
    not_claims,

    pub const Accepted = struct {
        sub: ?[]const u8,
        cti: ?[]const u8,
        /// `catreplay` 1: it is good for one request (replay.zig).
        once: bool,
        exp: ?f64,
        /// Claims not supported, which were ignored. `catreplay` is one
        /// where it asks for reuse to be detected (2).
        ignored: []const i64,
    };
};

/// Regular expressions one token may have matched.
const max_regexes = 16;

const Verdict = error{ Unacceptable, Invalid, OutOfMemory };

pub fn evaluate(arena: Allocator, payload: []const u8, r: *const Request) error{OutOfMemory}!Outcome {
    const set = cbor.decode(arena, payload) catch |err| return switch (err) {
        error.InvalidCbor => .not_claims,
        error.OutOfMemory => error.OutOfMemory,
    };
    if (set != .map) return .not_claims;
    var regexes: usize = 0;
    var ignored: std.ArrayList(i64) = .empty;
    // The cheap ones first: a pattern is not compiled for a token that
    // expired.
    for ([_]bool{ false, true }) |costly| for (set.map) |p| {
        const label = p.key.int() orelse if (p.key == .text) continue else return .not_claims;
        const claim: Claim = @fromBackingInt(label);
        if (costly != (claim == .catu or claim == .cath)) continue;
        const known = one(arena, claim, p.value, r, &regexes) catch |err| return switch (err) {
            error.Unacceptable => .{ .unacceptable = claim },
            error.Invalid => .{ .invalid = claim },
            error.OutOfMemory => error.OutOfMemory,
        };
        if (!known) try ignored.append(arena, label);
    };
    // §4.8.1. Last: it costs a signature.
    if (set.get(@backingInt(Claim.cnf))) |v| {
        const jkt = boundTo(v) catch unreachable; // `one` has looked
        const settings = set.get(@backingInt(Claim.catdpop));
        const window = if (settings) |s| s.get(0) else null;
        if (try dpop.check(arena, r, jkt, if (window) |w| w.uint else dpop.default_window)) |why| return .{ .unproven = why };
    } else if (r.scheme == .dpop) return .{ .unproven = .unbound };
    return .{
        .accept = .{
            .sub = if (set.get(@backingInt(Claim.sub))) |v| v.text else null,
            .cti = if (set.get(@backingInt(Claim.cti))) |v| v.bytes else null,
            .once = if (set.get(@backingInt(Claim.catreplay))) |v| v.uint == 1 else false,
            .exp = if (set.get(@backingInt(Claim.exp))) |v| date(v) catch unreachable else null, // `one` has looked
            .ignored = ignored.items,
        },
    };
}

/// Returns if `v` is true of `r`; false for a claim not known. A tagged
/// value is of none of the types asked for, so it is invalid (§4.5).
fn one(arena: Allocator, claim: Claim, v: cbor.Value, r: *const Request, regexes: *usize) Verdict!bool {
    switch (claim) {
        // §4.6.1: an issuer whose key this is.
        .iss => {
            if (v != .text) return error.Invalid;
            if (!std.mem.eql(u8, v.text, r.issuer)) return error.Unacceptable;
        },
        .sub => if (v != .text) return error.Invalid,
        .aud => {
            const all: []const cbor.Value = switch (v) {
                .text => &.{v},
                .array => |a| a,
                else => return error.Invalid,
            };
            for (all) |a| if (a != .text) return error.Invalid;
            for (all) |a| for (r.audience) |us| if (std.mem.eql(u8, a.text, us)) return true;
            return error.Unacceptable;
        },
        // No leeway (§4.6.3, §4.6.4). RFC 8392 §3.1.4: not accepted "on
        // or after" it.
        .exp => if (try date(v) <= cast(f64, r.now)) return error.Unacceptable,
        .nbf => if (cast(f64, r.now) < try date(v)) return error.Unacceptable,
        .iat => _ = try date(v),
        .cti => if (v != .bytes) return error.Invalid,
        // §4.6.8: MUST reject versions not supported.
        .catv => if (v != .uint or v.uint != 1) return error.Invalid,
        .catnip => try network(v, r),
        .catu => try uri(arena, v, &r.uri, regexes),
        // §4.6.11: case-sensitive, as methods are.
        .catm => {
            if (v != .array or v.array.len == 0) return error.Invalid;
            for (v.array) |m| if (m != .text) return error.Invalid;
            for (v.array) |m| if (std.mem.eql(u8, m.text, r.method)) return true;
            return error.Unacceptable;
        },
        .cath => try headers(arena, v, r.fields, regexes),
        // `evaluate` asks for the proof.
        .cnf => _ = try boundTo(v),
        .catdpop => try dpopSettings(v),
        .catgeoiso3166 => try country(v, r.place),
        // §4.6.6: what others ask for is not defined.
        .catreplay => {
            if (v != .uint or 2 < v.uint) return error.Invalid;
            return v.uint != 2;
        },
        .geohash, .catpor, .catalpn, .catgeocoord, .catgeoalt, .cattpk, .catifdata, .catif, .catr, _ => return false,
    }
    return true;
}

/// RFC 8392 §2, NumericDate: seconds since 1970, whole or not.
fn date(v: cbor.Value) error{Invalid}!f64 {
    return switch (v) {
        .uint => |n| cast(f64, n),
        .nint => |n| -1 - cast(f64, n),
        .float => |f| f,
        else => error.Invalid,
    };
}

/// `catgeoiso3166` (§4.6.14). A client burrow cannot place is in none
/// of those listed.
fn country(v: cbor.Value, place: ?Place) Verdict!void {
    if (v != .array or v.array.len == 0) return error.Invalid;
    var found = false;
    for (v.array) |c| {
        if (c != .text) return error.Invalid;
        const code = c.text;
        if (code.len < 2 or !isCountry(code[0..2])) return error.Invalid;
        const region = if (code.len == 2) null else region: {
            // ISO 3166-2: one to three letters or digits.
            if (code[2] != '-' or code.len < 4 or 6 < code.len) return error.Invalid;
            for (code[3..]) |x| if (!std.ascii.isUpper(x) and !std.ascii.isDigit(x)) return error.Invalid;
            break :region code[3..];
        };
        const at = place orelse continue;
        if (!std.mem.eql(u8, at.country, code[0..2])) continue;
        if (region) |want| {
            for (at.regions) |have| if (have) |h| if (std.mem.eql(u8, h, want)) {
                found = true;
            };
        } else found = true;
    }
    if (!found) return error.Unacceptable;
}

/// ISO 3166-1's, and XK, which is how MaxMind has Kosovo.
const countries =
    "AD AE AF AG AI AL AM AO AQ AR AS AT AU AW AX AZ BA BB BD BE BF BG BH BI BJ " ++
    "BL BM BN BO BQ BR BS BT BV BW BY BZ CA CC CD CF CG CH CI CK CL CM CN CO CR " ++
    "CU CV CW CX CY CZ DE DJ DK DM DO DZ EC EE EG EH ER ES ET FI FJ FK FM FO FR " ++
    "GA GB GD GE GF GG GH GI GL GM GN GP GQ GR GS GT GU GW GY HK HM HN HR HT HU " ++
    "ID IE IL IM IN IO IQ IR IS IT JE JM JO JP KE KG KH KI KM KN KP KR KW KY KZ " ++
    "LA LB LC LI LK LR LS LT LU LV LY MA MC MD ME MF MG MH MK ML MM MN MO MP MQ " ++
    "MR MS MT MU MV MW MX MY MZ NA NC NE NF NG NI NL NO NP NR NU NZ OM PA PE PF " ++
    "PG PH PK PL PM PN PR PS PT PW PY QA RE RO RS RU RW SA SB SC SD SE SG SH SI " ++
    "SJ SK SL SM SN SO SR SS ST SV SX SY SZ TC TD TF TG TH TJ TK TL TM TN TO TR " ++
    "TT TV TW TZ UA UG UM US UY UZ VA VC VE VG VI VN VU WF WS YE YT ZA ZM ZW " ++
    "XK ";

fn isCountry(code: *const [2]u8) bool {
    var i: usize = 0;
    while (i < countries.len) : (i += 3) if (std.mem.eql(u8, countries[i..][0..2], code)) return true;
    return false;
}

/// `catnip` (§4.6.9).
fn network(v: cbor.Value, r: *const Request) Verdict!void {
    if (v != .array or v.array.len == 0) return error.Invalid;
    var found = false;
    // All of them looked at: one that is invalid makes the token so.
    for (v.array) |n| switch (n) {
        .uint => |asn| if (r.asn == asn) {
            found = true;
        },
        .tag => |t| {
            // RFC 9164: 52 for IPv4, 54 for IPv6.
            const v4 = switch (t.number) {
                52 => true,
                54 => false,
                else => return error.Invalid,
            };
            // An address, or a prefix longer than a /24 or /56, names a
            // household: only in a token that is encrypted.
            if (t.value.* != .array or t.value.array.len != 2) return error.Invalid;
            const bits = t.value.array[0];
            const bytes = t.value.array[1];
            if (bits != .uint or bytes != .bytes) return error.Invalid;
            if (@as(u64, if (v4) 24 else 56) < bits.uint) return error.Invalid;
            if (@as(usize, if (v4) 4 else 16) < bytes.bytes.len) return error.Invalid;
            var prefix: [16]u8 = @splat(0);
            @memcpy(prefix[0..bytes.bytes.len], bytes.bytes);
            // RFC 9164 §4: no bit set past the prefix.
            if (!std.mem.eql(u8, &prefix, &masked(prefix, cast(u8, bits.uint)))) return error.Invalid;
            const address = r.ip.bytes;
            const is_v4 = std.mem.eql(u8, address[0..12], &[12]u8{ 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff });
            if (is_v4 != v4) continue;
            var ours: [16]u8 = @splat(0);
            if (v4) @memcpy(ours[0..4], address[12..]) else ours = address;
            if (std.mem.eql(u8, &prefix, &masked(ours, cast(u8, bits.uint)))) found = true;
        },
        else => return error.Invalid,
    };
    if (!found) return error.Unacceptable;
}

fn masked(bytes: [16]u8, bits: u8) [16]u8 {
    var out = bytes;
    for (&out, 0..) |*b, i| {
        const start = i * 8;
        if (bits <= start) b.* = 0 else if (bits < start + 8) b.* &= ~(cast(u8, 0xff) >> @intCast(bits - start));
    }
    return out;
}

/// `catu` (§4.6.10).
fn uri(arena: Allocator, v: cbor.Value, u: *const Uri, regexes: *usize) Verdict!void {
    if (v != .map) return error.Invalid;
    for (v.map) |p| {
        const part = switch (p.key.int() orelse return error.Invalid) {
            0 => u.scheme,
            1 => u.host,
            2 => u.port,
            3 => u.path,
            4 => u.query,
            5 => u.parent(),
            6 => u.filename(),
            7 => u.stem(),
            8 => u.extension(),
            else => return error.Invalid,
        };
        try match(arena, p.value, part, regexes);
    }
}

/// `cath` (§4.6.13).
fn headers(arena: Allocator, v: cbor.Value, fields: []const http.Field, regexes: *usize) Verdict!void {
    if (v != .map) return error.Invalid;
    for (v.map, 0..) |p, i| {
        if (p.key != .text) return error.Invalid;
        for (v.map[0..i]) |other| if (std.ascii.eqlIgnoreCase(other.key.text, p.key.text)) return error.Invalid;
    }
    for (v.map) |p| {
        // RFC 9110 §5.2: the lines of one field are one value.
        var value: std.ArrayList(u8) = .empty;
        var any = false;
        for (fields) |f| if (std.ascii.eqlIgnoreCase(f.name, p.key.text)) {
            if (any) try value.appendSlice(arena, ", ");
            try value.appendSlice(arena, f.value);
            any = true;
        };
        if (!any) return error.Unacceptable;
        try match(arena, p.value, value.items, regexes);
    }
}

/// Whether `text` matches all that `v` asks of it.
fn match(arena: Allocator, v: cbor.Value, text: []const u8, regexes: *usize) Verdict!void {
    if (v != .map) return error.Invalid;
    for (v.map) |p| {
        const kind = p.key.int() orelse return error.Invalid;
        const good = switch (kind) {
            0...3 => good: {
                if (p.value != .text) return error.Invalid;
                const want = p.value.text;
                break :good switch (kind) {
                    0 => std.mem.eql(u8, text, want),
                    1 => std.mem.startsWith(u8, text, want),
                    2 => std.mem.endsWith(u8, text, want),
                    else => std.mem.indexOf(u8, text, want) != null,
                };
            },
            4 => try matchRegex(arena, p.value, text, regexes),
            -1 => try matchHash(std.crypto.hash.sha2.Sha256, p.value, text),
            -2 => try matchHash(std.crypto.hash.sha2.Sha512_256, p.value, text),
            // Ones not supported are not matched, so the token is refused.
            else => return error.Invalid,
        };
        if (!good) return error.Unacceptable;
    }
}

fn matchHash(comptime Hash: type, v: cbor.Value, text: []const u8) error{Invalid}!bool {
    if (v != .bytes) return error.Invalid;
    var got: [Hash.digest_length]u8 = undefined;
    Hash.hash(text, &got, .{});
    return std.mem.eql(u8, &got, v.bytes);
}

fn matchRegex(arena: Allocator, v: cbor.Value, text: []const u8, regexes: *usize) Verdict!bool {
    if (v != .array or v.array.len == 0 or v.array[0] != .text) return error.Invalid;
    for (v.array[1..]) |g| if (g != .text and g != .null) return error.Invalid;
    if (regexes.* == max_regexes) return error.Invalid;
    regexes.* += 1;
    const pattern = ere.translate(arena, v.array[0].text) catch |err| return switch (err) {
        error.InvalidPattern => error.Invalid,
        error.OutOfMemory => error.OutOfMemory,
    };
    var err: regex.CompileError = .{ .offset = 0 };
    const re = regex.compile(pattern, false, &err) catch return error.Invalid;
    defer re.deinit();
    // More than the pattern has groups: a null needs one too.
    if (re.groups < v.array.len - 1) return false;
    // One that reaches its limits is no match.
    const groups = (regex.match(re, text) catch return false) orelse return false;
    for (v.array[1..], 1..) |want, i| {
        if (want == .null) continue;
        const got = groups.get(text, cast(u8, i)) orelse return false;
        if (!std.mem.eql(u8, got, want.text)) return false;
    }
    return true;
}

/// The thumbprint of the key a token is bound to (§4.8.1). Other ways to
/// name one are ignored beside it (RFC 8747 §3.1), and refused alone:
/// burrow could not say who has the key.
fn boundTo(v: cbor.Value) error{ Invalid, Unacceptable }!*const [32]u8 {
    if (v != .map) return error.Invalid;
    const jkt = v.get(323) orelse return error.Unacceptable;
    if (jkt != .bytes or jkt.bytes.len != 32) return error.Invalid;
    return jkt.bytes[0..32];
}

/// `catdpop` (§4.8.2): only its form. The window is for `evaluate`.
fn dpopSettings(v: cbor.Value) Verdict!void {
    if (v != .map) return error.Invalid;
    for (v.map) |p| switch (p.key.int() orelse return error.Invalid) {
        0, 1 => if (p.value != .uint) return error.Invalid,
        // Settings that must be understood: none burrow knows may be named.
        -1 => {
            if (p.value != .array) return error.Invalid;
            for (p.value.array) |c| switch (c.int() orelse return error.Invalid) {
                -1, 0, 1 => return error.Invalid,
                else => {},
            };
            if (p.value.array.len != 0) return error.Unacceptable;
        },
        else => {},
    };
}

/// A URL in its parts, normalized (§4.6.10: RFC 9110 §4.2.3, RFC 3986
/// §6.2.2 and §6.2.3).
pub const Uri = struct {
    scheme: []const u8,
    host: []const u8,
    /// "" for the scheme's own.
    port: []const u8,
    path: []const u8,
    query: []const u8,
    /// The path has dot segments, or slashes a parent may not take for
    /// any (`%2f`, `\`): what is matched may not be what it is asked for.
    unclear: bool,

    /// `url`: `scheme://host[:port]/path?query`, as `target.resolve` makes
    /// it, the token cut out.
    pub fn parse(arena: Allocator, url: []const u8) error{ OutOfMemory, BadUrl }!Uri {
        const sep = std.mem.indexOf(u8, url, "://") orelse return error.BadUrl;
        const scheme = try std.ascii.allocLowerString(arena, url[0..sep]);
        const rest = url[sep + 3 ..];
        const end = std.mem.indexOfAny(u8, rest, "/?") orelse rest.len;
        const authority = rest[0..end];
        const colon = if (std.mem.lastIndexOfScalar(u8, authority, ':')) |i| if (std.mem.indexOfScalarPos(u8, authority, i, ']') == null) i else null else null;
        const port = if (colon) |i| authority[i + 1 ..] else "";
        const own = if (std.mem.eql(u8, scheme, "https")) "443" else "80";
        const q = std.mem.indexOfScalarPos(u8, rest, end, '?');
        const sent = rest[end .. q orelse rest.len];
        const raw = try percent(arena, sent);
        const path = try withoutDots(arena, if (raw.len == 0) "/" else raw);
        return .{
            .scheme = scheme,
            .host = try std.ascii.allocLowerString(arena, try percent(arena, authority[0 .. colon orelse authority.len])),
            .port = if (std.mem.eql(u8, port, own)) "" else port,
            .path = path,
            .query = if (q) |i| try percent(arena, rest[i + 1 ..]) else "",
            .unclear = !target.test_any_claimed and (target.hasDotSegment(sent) or target.hidesSlash(sent)),
        };
    }

    /// The path before its last segment, without the slash.
    pub fn parent(u: *const Uri) []const u8 {
        return u.path[0 .. std.mem.lastIndexOfScalar(u8, u.path, '/') orelse 0];
    }

    pub fn filename(u: *const Uri) []const u8 {
        return if (std.mem.lastIndexOfScalar(u8, u.path, '/')) |i| u.path[i + 1 ..] else u.path;
    }

    pub fn stem(u: *const Uri) []const u8 {
        const f = u.filename();
        return f[0 .. std.mem.lastIndexOfScalar(u8, f, '.') orelse f.len];
    }

    /// With its full stop.
    pub fn extension(u: *const Uri) []const u8 {
        return u.filename()[u.stem().len..];
    }
};

/// RFC 3986 §6.2.2.1, §6.2.2.2: what need not be encoded is not, and the
/// rest is in capitals.
fn percent(arena: Allocator, text: []const u8) error{OutOfMemory}![]const u8 {
    if (std.mem.indexOfScalar(u8, text, '%') == null) return text;
    var out: std.ArrayList(u8) = try .initCapacity(arena, text.len);
    var i: usize = 0;
    while (i < text.len) : (i += 1) {
        if (text[i] == '%' and i + 2 < text.len and std.ascii.isHex(text[i + 1]) and std.ascii.isHex(text[i + 2])) {
            const c = std.fmt.parseInt(u8, text[i + 1 ..][0..2], 16) catch unreachable;
            if (std.ascii.isAlphanumeric(c) or std.mem.indexOfScalar(u8, "-._~", c) != null)
                out.appendAssumeCapacity(c)
            else
                out.appendSliceAssumeCapacity(&.{ '%', std.ascii.toUpper(text[i + 1]), std.ascii.toUpper(text[i + 2]) });
            i += 2;
        } else out.appendAssumeCapacity(text[i]);
    }
    return out.items;
}

/// RFC 3986 §5.2.4, for a path that begins with a slash.
fn withoutDots(arena: Allocator, path: []const u8) error{OutOfMemory}![]const u8 {
    if (std.mem.indexOf(u8, path, "/.") == null) return path;
    var out: std.ArrayList(u8) = try .initCapacity(arena, path.len);
    var it = std.mem.splitScalar(u8, path[1..], '/');
    while (it.next()) |segment| {
        const up = std.mem.eql(u8, segment, "..");
        if (up) out.items.len = std.mem.lastIndexOfScalar(u8, out.items, '/') orelse 0;
        if (up or std.mem.eql(u8, segment, ".")) {
            // The last: what it names is a directory.
            if (it.peek() == null) out.appendAssumeCapacity('/');
            continue;
        }
        out.appendAssumeCapacity('/');
        out.appendSliceAssumeCapacity(segment);
    }
    return out.items;
}

const testing = std.testing;
const V = cbor.Value;

fn int(n: i64) V {
    return V.ofInt(n);
}
fn str(s: []const u8) V {
    return .{ .text = s };
}
fn pair(k: V, v: V) V.Pair {
    return .{ .key = k, .value = v };
}

/// A request with one claim, or several, held against it.
const Case = struct {
    arena: std.heap.ArenaAllocator = .init(testing.allocator),
    url: []const u8 = "https://cdn.example.com/vod/a/index.m3u8?x=1",
    method: []const u8 = "GET",
    fields: []const http.Field = &.{},
    ip: []const u8 = "192.0.2.7",
    asn: ?u64 = null,
    place: ?Place = null,
    now: i64 = 1_700_000_000,
    scheme: dpop.Scheme = .other,

    fn run(c: *Case, pairs: []const V.Pair) !Outcome {
        const a = c.arena.allocator();
        var out: std.ArrayList(u8) = .empty;
        try cbor.encode(a, &out, .{ .map = pairs });
        return evaluate(a, out.items, &.{
            .uri = try .parse(a, c.url),
            .method = c.method,
            .fields = c.fields,
            .ip = try .parse(c.ip),
            .asn = c.asn,
            .place = c.place,
            .now = c.now,
            .issuer = "https://portal.example.com",
            .audience = &.{ "cdn.example.com", "burrow" },
            .token = "token",
            .scheme = c.scheme,
        });
    }

    const Want = enum { yes, no, invalid };

    fn expect(c: *Case, want: Want, claim: Claim, v: V) !void {
        const got = try c.run(&.{pair(int(@backingInt(claim)), v)});
        const is: Want = switch (got) {
            .accept => .yes,
            .unacceptable => |l| if (l == claim) .no else return error.OtherClaim,
            .invalid => |l| if (l == claim) .invalid else return error.OtherClaim,
            .unproven => return error.Unproven,
            .not_claims => return error.NotClaims,
        };
        if (is != want) {
            std.debug.print("{t}: {t}, not {t}, for {s}\n", .{ claim, is, want, c.url });
            return error.TestUnexpectedResult;
        }
    }
};

test "who, when and how: iss, aud, exp, nbf, iat, cti, catv, catm" {
    var c: Case = .{};
    defer c.arena.deinit();
    const now = c.now;
    try c.expect(.yes, .iss, str("https://portal.example.com"));
    try c.expect(.no, .iss, str("https://portal.example.org"));
    try c.expect(.invalid, .iss, int(1));
    try c.expect(.yes, .aud, str("burrow"));
    try c.expect(.yes, .aud, .{ .array = &.{ str("other"), str("cdn.example.com") } });
    try c.expect(.no, .aud, str("other"));
    try c.expect(.no, .aud, .{ .array = &.{} });
    try c.expect(.invalid, .aud, .{ .array = &.{ str("burrow"), int(1) } });
    try c.expect(.yes, .exp, int(now + 1));
    try c.expect(.no, .exp, int(now));
    try c.expect(.yes, .exp, .{ .float = 1_700_000_000.5 });
    try c.expect(.no, .exp, .{ .float = 1_699_999_999.5 });
    try c.expect(.no, .exp, int(-1));
    try c.expect(.yes, .exp, .{ .uint = std.math.maxInt(u64) });
    try c.expect(.invalid, .exp, str("never"));
    // §4.5: a date that is tagged is not valid.
    try c.expect(.invalid, .exp, .{ .tag = .{ .number = 1, .value = &int(now + 1) } });
    try c.expect(.yes, .nbf, int(now));
    try c.expect(.no, .nbf, int(now + 1));
    try c.expect(.no, .nbf, .{ .float = 1_700_000_000.5 });
    try c.expect(.yes, .iat, int(now + 100));
    try c.expect(.invalid, .iat, .null);
    try c.expect(.yes, .cti, .{ .bytes = "id" });
    try c.expect(.invalid, .cti, str("id"));
    for (0..3) |n| try c.expect(.yes, .catreplay, int(cast(i64, n)));
    for ([_]V{ int(3), int(-1), str("1"), .null }) |bad| try c.expect(.invalid, .catreplay, bad);
    try c.expect(.yes, .sub, str("someone"));
    try c.expect(.invalid, .sub, .{ .bytes = "someone" });
    try c.expect(.yes, .catv, int(1));
    try c.expect(.invalid, .catv, int(2));
    try c.expect(.yes, .catm, .{ .array = &.{ str("HEAD"), str("GET") } });
    try c.expect(.no, .catm, .{ .array = &.{str("get")} });
    try c.expect(.invalid, .catm, .{ .array = &.{} });
    try c.expect(.invalid, .catm, str("GET"));
    try c.expect(.no, .cnf, .{ .map = &.{pair(int(3), .{ .bytes = "id" })} });
    try c.expect(.invalid, .cnf, .{ .map = &.{pair(int(323), .{ .bytes = "short" })} });
    try c.expect(.invalid, .cnf, .{ .map = &.{pair(int(323), str("0123456789abcdef0123456789abcdef"))} });
    try c.expect(.invalid, .cnf, str("key"));
    try c.expect(.yes, .catdpop, .{ .map = &.{ pair(int(0), int(60)), pair(int(1), int(7)), pair(int(9), str("?")) } });
    try c.expect(.no, .catdpop, .{ .map = &.{pair(int(-1), .{ .array = &.{int(9)} })} });
    try c.expect(.invalid, .catdpop, .{ .map = &.{pair(int(-1), .{ .array = &.{int(0)} })} });
}

test "bound to a key: cnf, and the window of catdpop" {
    const cose = @import("cose.zig");
    var c: Case = .{};
    defer c.arena.deinit();
    const a = c.arena.allocator();
    var why: []const u8 = "";
    const key: cose.Key = try .fromPrivatePem(.es256, cose.testdata.es256_private, &why);
    defer key.deinit();
    const jkt = (try dpop.Public.of(a, key)).thumbprint();
    const cnf = pair(int(8), .{ .map = &.{ pair(int(3), .{ .bytes = "id" }), pair(int(323), .{ .bytes = &jkt }) } });
    const other = pair(int(8), .{ .map = &.{pair(int(323), .{ .bytes = &@as([32]u8, @splat('k')) })} });
    try testing.expectEqual(dpop.Why.missing, (try c.run(&.{cnf})).unproven);
    const proof = try dpop.prove(a, key, .{ .jti = "1", .htm = "GET", .htu = "https://cdn.example.com/vod/a/index.m3u8", .iat = c.now - 50, .token = "token" });
    c.fields = &.{.{ .name = "DPoP", .value = proof }};
    try testing.expect(try c.run(&.{cnf}) == .accept);
    try testing.expectEqual(dpop.Why.key, (try c.run(&.{other})).unproven);
    for ([_]struct { i64, bool }{ .{ 49, false }, .{ 50, true }, .{ 3600, true } }) |x| {
        const got = try c.run(&.{ cnf, pair(int(321), .{ .map = &.{pair(int(0), int(x[0]))} }) });
        if (x[1]) try testing.expect(got == .accept) else try testing.expectEqual(dpop.Why.time, got.unproven);
    }
    // By its scheme, a token is bound or is not.
    c.scheme = .dpop;
    try testing.expect(try c.run(&.{cnf}) == .accept);
    try testing.expectEqual(dpop.Why.unbound, (try c.run(&.{})).unproven);
    c.scheme = .bearer;
    try testing.expectEqual(dpop.Why.bearer, (try c.run(&.{cnf})).unproven);
    try testing.expect(try c.run(&.{}) == .accept);
}

test "networks: catnip" {
    var c: Case = .{};
    defer c.arena.deinit();
    const T = struct {
        fn prefix(tag: u64, comptime bits: u64, comptime bytes: []const u8) V {
            const parts = &[_]V{ .{ .uint = bits }, .{ .bytes = bytes } };
            const in = &V{ .array = parts };
            return .{ .tag = .{ .number = tag, .value = in } };
        }
    };
    const net4 = T.prefix(52, 24, "\xc0\x00\x02");
    const net6 = T.prefix(54, 32, "\x20\x01\x0d\xb8");
    try c.expect(.yes, .catnip, .{ .array = &.{net4} });
    try c.expect(.yes, .catnip, .{ .array = &.{ net6, net4 } });
    try c.expect(.no, .catnip, .{ .array = &.{net6} });
    try c.expect(.yes, .catnip, .{ .array = &.{T.prefix(52, 22, "\xc0")} });
    try c.expect(.no, .catnip, .{ .array = &.{T.prefix(52, 22, "\xc0\x00\x04")} });
    try c.expect(.yes, .catnip, .{ .array = &.{T.prefix(52, 0, "")} });
    // Every IPv6 address is no IPv4 one.
    try c.expect(.no, .catnip, .{ .array = &.{T.prefix(54, 0, "")} });
    // An AS is matched once burrow knows the address's.
    try c.expect(.no, .catnip, .{ .array = &.{int(64496)} });
    c.asn = 64496;
    try c.expect(.yes, .catnip, .{ .array = &.{int(64496)} });
    try c.expect(.no, .catnip, .{ .array = &.{int(64497)} });
    c.ip = "2001:db8:1::5";
    try c.expect(.yes, .catnip, .{ .array = &.{net6} });
    try c.expect(.yes, .catnip, .{ .array = &.{T.prefix(54, 48, "\x20\x01\x0d\xb8\x00\x01")} });
    try c.expect(.no, .catnip, .{ .array = &.{ net4, T.prefix(54, 48, "\x20\x01\x0d\xb8") } });
    // More than a household may be told by, in the clear; and not as RFC
    // 9164 has them. Also after one that matches.
    for ([_]V{
        T.prefix(52, 25, "\xc0\x00\x02"),
        T.prefix(54, 57, "\x20\x01\x0d\xb8"),
        .{ .tag = .{ .number = 52, .value = &.{ .bytes = "\xc0\x00\x02\x07" } } },
        .{ .tag = .{ .number = 54, .value = &.{ .array = &.{ .{ .bytes = "\x20\x01" }, int(16) } } } },
        T.prefix(53, 24, "\xc0\x00\x02"),
        T.prefix(52, 16, "\xc0\x00\x02"),
        T.prefix(52, 24, "\xc0\x00\x02\x00\x00"),
        int(-1),
        str("192.0.2.0/24"),
    }) |bad| try c.expect(.invalid, .catnip, .{ .array = &.{ net6, bad } });
    try c.expect(.invalid, .catnip, .{ .array = &.{} });
    try c.expect(.invalid, .catnip, net6);
}

test "countries and regions: catgeoiso3166" {
    var c: Case = .{};
    defer c.arena.deinit();
    const us: V = .{ .array = &.{ str("CA"), str("US") } };
    const colorado: V = .{ .array = &.{ str("CA-BC"), str("US-CO") } };
    // Not known where: in neither.
    try c.expect(.no, .catgeoiso3166, us);
    c.place = .{ .country = "US", .regions = .{ "CO", null } };
    try c.expect(.yes, .catgeoiso3166, us);
    try c.expect(.yes, .catgeoiso3166, colorado);
    c.place = .{ .country = "US" };
    try c.expect(.yes, .catgeoiso3166, us);
    try c.expect(.no, .catgeoiso3166, colorado);
    c.place = .{ .country = "GB", .regions = .{ "ENG", "WBK" } };
    try c.expect(.no, .catgeoiso3166, us);
    try c.expect(.yes, .catgeoiso3166, .{ .array = &.{str("GB-WBK")} });
    // The region of another country.
    try c.expect(.no, .catgeoiso3166, .{ .array = &.{str("US-ENG")} });
    for ([_]V{ str("XX"), str("gb"), str("GB-"), str("GBENG"), str("GB-eng"), str("GB-ENGL"), str("G"), str(""), int(44) }) |bad|
        try c.expect(.invalid, .catgeoiso3166, .{ .array = &.{ str("GB"), bad } });
    try c.expect(.invalid, .catgeoiso3166, .{ .array = &.{} });
    try c.expect(.invalid, .catgeoiso3166, str("GB"));
}

test "URLs: catu" {
    var c: Case = .{};
    defer c.arena.deinit();
    const one_of = struct {
        fn f(a: Allocator, part: i64, kind: i64, v: V) !V {
            const m = try a.dupe(V.Pair, &.{pair(int(kind), v)});
            return .{ .map = try a.dupe(V.Pair, &.{pair(int(part), .{ .map = m })}) };
        }
    }.f;
    const a = c.arena.allocator();
    // Part, kind of match, text, URL, whether it matches.
    const cases = [_]struct { i64, i64, []const u8, []const u8, bool }{
        .{ 0, 0, "https", "HTTPS://h.test/", true },
        .{ 0, 0, "https", "http://h.test/", false },
        .{ 1, 2, ".example.net", "https://NULL.eXaMpLe.nEt/x", true },
        .{ 1, 2, ".example.net", "https://example.net/x", false },
        .{ 1, 0, "[::1]", "http://[::1]:8080/", true },
        .{ 2, 0, "8080", "http://[::1]:8080/", true },
        .{ 2, 0, "", "https://h.test:443/", true },
        .{ 2, 0, "443", "https://h.test:443/", false },
        .{ 2, 0, "443", "http://h.test:443/", true },
        .{ 3, 1, "/content", "https://h.test/content/a", true },
        .{ 3, 1, "/content", "https://h.test/CONTENT/a", false },
        .{ 3, 0, "/", "https://h.test", true },
        .{ 3, 0, "/", "https://h.test?a=1", true },
        .{ 3, 0, "/a%2Fb~", "https://h.test/%61%2fb%7e", true },
        .{ 3, 1, "/free/", "https://h.test/free/../paid/a", false },
        .{ 3, 0, "/paid/a", "https://h.test/free/%2e%2E/paid/./a", true },
        .{ 3, 0, "/a/", "https://h.test/a/b/..", true },
        .{ 3, 0, "/", "https://h.test/../..", true },
        .{ 3, 0, "/a//b/.c", "https://h.test/a//b/.c", true },
        .{ 4, 0, "", "https://h.test/a", true },
        .{ 4, 3, "v=1", "https://h.test/a?u=0&v=1&w=2", true },
        .{ 4, 0, "a/../b", "https://h.test/?a/../b", true },
        .{ 5, 2, "/content", "https://h.test/files/content/f.txt", true },
        .{ 5, 2, "/content", "https://h.test/files/secret-content/f.txt", false },
        .{ 5, 0, "", "https://h.test/f.txt", true },
        .{ 6, 2, ".tar.gz", "https://h.test/file.txt.tar.gz?x=/y", true },
        .{ 6, 0, "content.tar.gz", "https://h.test/%63ontent.tar.gz", true },
        .{ 7, 0, "content.tar", "https://h.test/content.tar.gz", true },
        .{ 7, 0, "", "https://h.test/a/.htaccess", true },
        .{ 8, 0, ".htaccess", "https://h.test/a/.htaccess", true },
        .{ 8, 0, ".gz", "https://h.test/a.b/file.tar.gz", true },
        .{ 8, 0, "", "https://h.test/a.b/file", true },
        .{ 8, 0, ".", "https://h.test/file.", true },
    };
    for (cases) |t| {
        c.url = t[3];
        try c.expect(if (t[4]) .yes else .no, .catu, try one_of(a, t[0], t[1], str(t[2])));
    }
    c.url = "https://h.test/vod/abc/1.ts?q";
    // Patterns, and the groups in them.
    const R = struct { bool, []const V };
    for ([_]R{
        .{ true, &.{str("^/vod/([a-z]+)/([0-9]+)\\.(ts|m4s)$")} },
        .{ true, &.{ str("^/vod/([a-z]+)/([0-9]+)\\.(ts|m4s)$"), str("abc"), .null, str("ts") } },
        .{ true, &.{ str("^/vod/([a-z]+)/([0-9]+)\\.(ts|m4s)$"), .null } },
        .{ false, &.{ str("^/vod/([a-z]+)/([0-9]+)\\.(ts|m4s)$"), str("ab") } },
        .{ false, &.{ str("^/vod/"), .null } },
        .{ false, &.{str("^/live/")} },
    }) |t| try c.expect(if (t[0]) .yes else .no, .catu, try one_of(a, 3, 4, .{ .array = t[1] }));
    try c.expect(.invalid, .catu, try one_of(a, 3, 4, .{ .array = &.{str("(?i)vod")} }));
    try c.expect(.invalid, .catu, try one_of(a, 3, 4, .{ .array = &.{} }));
    try c.expect(.invalid, .catu, try one_of(a, 3, 4, .{ .array = &.{ str("vod"), int(1) } }));
    try c.expect(.invalid, .catu, try one_of(a, 3, 4, str("vod")));
    // Digests, by Python's hashlib.
    c.url = "https://h.test/a";
    const sha256 = "\x6a\x50\xdc\x85\x84\x13\x4c\x7d\xe5\x37\xc0\x05\x2f\xf6\xd2\x36\xbf\x87\x43\x55\xe0\x50\xc9\x05\x23\xe0\xc5\xff\x2a\x54\x3a\x28";
    const sha512_256 = "\x8d\x26\x21\x9b\xf5\x0b\xe4\x80\x4e\xd4\x18\x50\xd3\x83\x97\x19\x57\x40\x0d\xa9\x09\xa8\xc0\x84\x36\x5c\xd1\x74\xce\xab\x6a\xa7";
    try c.expect(.yes, .catu, try one_of(a, 3, -1, .{ .bytes = sha256 }));
    try c.expect(.yes, .catu, try one_of(a, 3, -2, .{ .bytes = sha512_256 }));
    try c.expect(.no, .catu, try one_of(a, 3, -1, .{ .bytes = sha512_256 }));
    try c.expect(.no, .catu, try one_of(a, 3, -1, .{ .bytes = sha256[0..16] }));
    // Not known, not of its type, or not a map.
    try c.expect(.invalid, .catu, try one_of(a, 3, 5, str("x")));
    try c.expect(.invalid, .catu, try one_of(a, 3, -25, str("x")));
    try c.expect(.invalid, .catu, try one_of(a, 9, 0, str("x")));
    try c.expect(.invalid, .catu, try one_of(a, 3, 0, .{ .bytes = "x" }));
    try c.expect(.invalid, .catu, .{ .map = &.{pair(int(3), str("/a"))} });
    try c.expect(.yes, .catu, .{ .map = &.{} });
    // All of it must match.
    const two = [_]V.Pair{ pair(int(0), .{ .map = &.{pair(int(0), str("https"))} }), pair(int(3), .{ .map = &.{ pair(int(1), str("/a")), pair(int(2), str("b")) } }) };
    try c.expect(.no, .catu, .{ .map = &two });
    c.url = "https://h.test/ab";
    try c.expect(.yes, .catu, .{ .map = &two });
    c.url = "http://h.test/ab";
    try c.expect(.no, .catu, .{ .map = &two });
}

test "patterns cost only so much" {
    var c: Case = .{ .url = "https://h.test/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa!" };
    defer c.arena.deinit();
    const a = c.arena.allocator();
    // Exponential where nothing stops it.
    const slow: V = .{ .map = &.{pair(int(3), .{ .map = &.{pair(int(4), .{ .array = &.{str("^/(a+)+$")} })} })} };
    try c.expect(.no, .catu, slow);
    for ([_]usize{ max_regexes, max_regexes + 1 }) |n| {
        const fields = try a.alloc(http.Field, n);
        const pairs = try a.alloc(V.Pair, n);
        for (fields, pairs, 0..) |*f, *p, i| {
            f.* = .{ .name = try std.fmt.allocPrint(a, "x-{d}", .{i}), .value = "v" };
            p.* = pair(str(f.name), .{ .map = &.{pair(int(4), .{ .array = &.{str("v")} })} });
        }
        c.fields = fields;
        try c.expect(if (n == max_regexes) .yes else .invalid, .cath, .{ .map = pairs });
    }
}

test "request fields: cath" {
    var c: Case = .{ .fields = &.{
        .{ .name = "User-Agent", .value = "Mozilla/5.0" },
        .{ .name = "x-list", .value = "a" },
        .{ .name = "X-List", .value = "b" },
        .{ .name = "X-Empty", .value = "" },
    } };
    defer c.arena.deinit();
    const is = struct {
        fn f(a: Allocator, name: []const u8, kind: i64, text: []const u8) !V {
            const m = try a.dupe(V.Pair, &.{pair(int(kind), str(text))});
            return .{ .map = try a.dupe(V.Pair, &.{pair(str(name), .{ .map = m })}) };
        }
    }.f;
    const a = c.arena.allocator();
    try c.expect(.yes, .cath, try is(a, "user-agent", 3, "Mozilla"));
    try c.expect(.no, .cath, try is(a, "user-agent", 3, "mozilla"));
    try c.expect(.yes, .cath, try is(a, "x-list", 0, "a, b"));
    try c.expect(.yes, .cath, try is(a, "x-empty", 0, ""));
    try c.expect(.no, .cath, try is(a, "x-none", 0, ""));
    try c.expect(.invalid, .cath, .{ .map = &.{pair(int(1), .{ .map = &.{} })} });
    try c.expect(.invalid, .cath, .{ .map = &.{ pair(str("X-List"), .{ .map = &.{} }), pair(str("x-list"), .{ .map = &.{} }) } });
}

test "a set of claims: all must hold, others are ignored and named" {
    var c: Case = .{};
    defer c.arena.deinit();
    const exp = pair(int(4), int(c.now + 1));
    const got = try c.run(&.{ exp, pair(int(2), str("u")), pair(int(7), .{ .bytes = "id" }), pair(int(282), str("u4pr")), pair(str("own"), int(1)), pair(int(-70000), .null) });
    try testing.expectEqualStrings("u", got.accept.sub.?);
    try testing.expectEqualStrings("id", got.accept.cti.?);
    try testing.expectEqualSlices(i64, &.{ 282, -70000 }, got.accept.ignored);
    try testing.expect(!got.accept.once);
    for ([_]bool{ false, true, false }, 0..) |once, n| {
        const one_use = try c.run(&.{ exp, pair(int(308), int(cast(i64, n))) });
        try testing.expectEqual(once, one_use.accept.once);
        try testing.expectEqual(cast(f64, c.now + 1), one_use.accept.exp.?);
        try testing.expectEqualSlices(i64, if (n == 2) &.{308} else &.{}, one_use.accept.ignored);
    }
    // None is required.
    try testing.expectEqual(null, (try c.run(&.{})).accept.sub);
    try testing.expectEqual(Claim.catv, (try c.run(&.{ exp, pair(int(310), int(2)) })).invalid);
    // Expired: the pattern, which is not valid, is not come to.
    const pattern = pair(int(312), .{ .map = &.{pair(int(3), .{ .map = &.{pair(int(4), .{ .array = &.{str("(")} })} })} });
    try testing.expectEqual(Claim.catu, (try c.run(&.{ pattern, exp })).invalid);
    try testing.expectEqual(Claim.exp, (try c.run(&.{ pattern, pair(int(4), int(1)) })).unacceptable);
    const r: Request = .{ .uri = try .parse(c.arena.allocator(), c.url), .method = "GET", .fields = &.{}, .ip = try .parse(c.ip), .now = 0, .issuer = "" };
    for ([_][]const u8{ "", "\x80", "\xa1\x80\x00", "\xa2\x04\x01\x04\x02", "\xd2\xa0" }) |bad|
        try testing.expectEqual(Outcome.not_claims, try evaluate(c.arena.allocator(), bad, &r));
}
