//! DPoP proofs (RFC 9449): that a client has the key its token is bound
//! to (CTA-5007-B §4.8). A proof is a JWT the client signs for one
//! request, with its public key in it.

const std = @import("std");
const cast = @import("cast").cast;
const http = @import("../../http.zig");
const cose = @import("cose.zig");
const claims = @import("claims.zig");
const Allocator = std.mem.Allocator;
const Value = std.json.Value;
const base64 = std.base64.url_safe_no_pad;

/// Why there is no proof.
pub const Why = enum {
    missing,
    /// More than one `DPoP` field.
    several,
    malformed,
    /// Signed with an algorithm burrow does not take.
    unsupported,
    /// By another key than the token is bound to.
    key,
    signature,
    /// For another method, URL or time, or another token.
    method,
    url,
    time,
    token,
    /// The token is bound to a key, and came as if it were not (§7.2).
    bearer,
    /// The token came as if bound to a key, and is not.
    unbound,
};

/// How a token came.
pub const Scheme = enum {
    /// `Authorization: Bearer`.
    bearer,
    /// `Authorization: DPoP`.
    dpop,
    /// Anywhere else.
    other,
};

/// The algorithms taken, as a challenge names them (§7.1).
pub const algorithms = "ES256 PS256";

/// How old a proof may be, in seconds, if its token does not say
/// (CTA-5007-B §4.8.2.2).
pub const default_window = 60;

/// And how far ahead of burrow's clock a client's may be, in a window that
/// is as long (§11.1).
const ahead = 30;

const max_len = 8192;

/// Whether the request `r` has a proof of the key with thumbprint `jkt`:
/// null if so. §4.3's checks, the signature last, since it costs the most.
pub fn check(arena: Allocator, r: *const claims.Request, jkt: *const [32]u8, window: u64) error{OutOfMemory}!?Why {
    // §7.2: "MUST reject".
    if (r.scheme == .bearer) return .bearer;
    var lines = http.values(r.fields, "DPoP");
    const text = std.mem.trim(u8, lines.next() orelse return .missing, " \t");
    if (lines.next() != null) return .several;
    if (max_len < text.len) return .malformed;
    var parts: [3][]const u8 = undefined;
    var it = std.mem.splitScalar(u8, text, '.');
    for (&parts) |*p| p.* = it.next() orelse return .malformed;
    if (it.next() != null) return .malformed;
    const header = try object(arena, parts[0]) orelse return .malformed;
    const payload = try object(arena, parts[1]) orelse return .malformed;
    const signature = try bytesOf(arena, parts[2]) orelse return .malformed;

    if (!std.ascii.eqlIgnoreCase(string(header, "typ") orelse return .malformed, "dpop+jwt")) return .malformed;
    // RFC 7515 §4.1.11: extensions that must be understood.
    if (header.contains("crit")) return .unsupported;
    const name = string(header, "alg") orelse return .malformed;
    const alg: cose.Algorithm = if (std.mem.eql(u8, name, "ES256")) .es256 else if (std.mem.eql(u8, name, "PS256")) .ps256 else return .unsupported;
    const jwk = header.get("jwk") orelse return .malformed;
    if (jwk != .object) return .malformed;
    const public = try Public.parse(arena, alg, &jwk.object) orelse return .malformed;
    if (!std.mem.eql(u8, &public.thumbprint(), jkt)) return .key;

    // Required (§4.2), and otherwise not looked at: burrow keeps no list
    // of those used, which `catdpop` leaves to it (CTA-5007-B §4.8.2.3).
    _ = string(payload, "jti") orelse return .malformed;
    if (!std.mem.eql(u8, string(payload, "htm") orelse return .malformed, r.method)) return .method;
    const htu = string(payload, "htu") orelse return .malformed;
    const bare = htu[0 .. std.mem.indexOfAny(u8, htu, "?#") orelse htu.len];
    const for_url = claims.Uri.parse(arena, bare) catch |err| switch (err) {
        error.BadUrl => return .url,
        error.OutOfMemory => return error.OutOfMemory,
    };
    // As it was asked for, or without its tokens.
    if (!sameResource(&for_url, &r.uri) and !sameResource(&for_url, r.sent orelse &r.uri)) return .url;
    const iat: f64 = switch (payload.get("iat") orelse return .malformed) {
        .integer => |n| cast(f64, n),
        .float => |f| f,
        else => return .malformed,
    };
    const now = cast(f64, r.now);
    if (iat < now - cast(f64, window) or now + cast(f64, @min(window, ahead)) < iat) return .time;
    // CTA-5007-B §4.4: required with the DPoP scheme. One that is there
    // is held to all the same.
    if (payload.contains("ath")) {
        var hash: [32]u8 = undefined;
        std.crypto.hash.sha2.Sha256.hash(r.token, &hash, .{});
        var want: [43]u8 = undefined;
        if (!std.mem.eql(u8, string(payload, "ath") orelse return .malformed, base64.Encoder.encode(&want, &hash))) return .token;
    } else if (r.scheme == .dpop) return .token;

    const key = cose.Key.fromDer(alg, try public.der(arena)) catch return .malformed;
    defer key.deinit();
    return if (key.verify(signature, text[0 .. parts[0].len + 1 + parts[1].len])) null else .signature;
}

/// §4.3: the URLs "ignoring any query and fragment parts", normalized.
fn sameResource(a: *const claims.Uri, b: *const claims.Uri) bool {
    return std.mem.eql(u8, a.scheme, b.scheme) and std.mem.eql(u8, a.host, b.host) and
        std.mem.eql(u8, a.port, b.port) and std.mem.eql(u8, a.path, b.path);
}

fn object(arena: Allocator, text: []const u8) error{OutOfMemory}!?std.json.ObjectMap {
    const bytes = try bytesOf(arena, text) orelse return null;
    const v = std.json.parseFromSliceLeaky(Value, arena, bytes, .{ .duplicate_field_behavior = .@"error" }) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return null,
    };
    return if (v == .object) v.object else null;
}

fn string(o: std.json.ObjectMap, name: []const u8) ?[]const u8 {
    const v = o.get(name) orelse return null;
    return if (v == .string) v.string else null;
}

/// base64url as JOSE has it (RFC 7515 §2): no padding, no other way to
/// write the same.
fn bytesOf(arena: Allocator, text: []const u8) error{OutOfMemory}!?[]u8 {
    const out = try arena.alloc(u8, base64.Decoder.calcSizeForSlice(text) catch return null);
    base64.Decoder.decode(out, text) catch return null;
    return out;
}

/// A public key as a JWK has it (RFC 7518 §6): its numbers in base64url.
pub const Public = union(enum) {
    ec: struct { x: []const u8, y: []const u8 },
    rsa: struct { e: []const u8, n: []const u8 },

    /// Null: not a key for `alg`, or a private one (§4.3, 7).
    fn parse(arena: Allocator, alg: cose.Algorithm, o: *const std.json.ObjectMap) error{OutOfMemory}!?Public {
        for ([_][]const u8{ "d", "p", "q", "dp", "dq", "qi", "oth", "k" }) |private| if (o.contains(private)) return null;
        const kty = string(o.*, "kty") orelse return null;
        const out: Public = switch (alg) {
            .es256 => ec: {
                if (!std.mem.eql(u8, kty, "EC") or !std.mem.eql(u8, string(o.*, "crv") orelse return null, "P-256")) return null;
                break :ec .{ .ec = .{ .x = string(o.*, "x") orelse return null, .y = string(o.*, "y") orelse return null } };
            },
            .ps256 => rsa: {
                if (!std.mem.eql(u8, kty, "RSA")) return null;
                break :rsa .{ .rsa = .{ .e = string(o.*, "e") orelse return null, .n = string(o.*, "n") orelse return null } };
            },
            .hs256 => return null,
        };
        switch (out) {
            // RFC 7518 §6.2.1.2: of the curve's full length.
            .ec => |k| for ([_][]const u8{ k.x, k.y }) |n| if ((try bytesOf(arena, n) orelse return null).len != 32) return null,
            // §6.3.1: no leading zeros. An exponent of any length would
            // have each check cost as much as signing.
            .rsa => |k| {
                const e = try bytesOf(arena, k.e) orelse return null;
                const n = try bytesOf(arena, k.n) orelse return null;
                if (e.len == 0 or n.len == 0 or 8 < e.len or e[0] == 0 or n[0] == 0) return null;
            },
        }
        return out;
    }

    /// `key`'s, which may be a private one.
    pub fn of(arena: Allocator, key: cose.Key) error{ OutOfMemory, InvalidKey }!Public {
        return switch (key) {
            .es256 => .{ .ec = .{ .x = try text(arena, try key.number(arena, "qx", 32)), .y = try text(arena, try key.number(arena, "qy", 32)) } },
            .ps256 => .{ .rsa = .{ .e = try text(arena, try key.number(arena, "e", 1)), .n = try text(arena, try key.number(arena, "n", 1)) } },
            .hs256 => error.InvalidKey,
        };
    }

    fn text(arena: Allocator, bytes: []const u8) error{OutOfMemory}![]const u8 {
        return base64.Encoder.encode(try arena.alloc(u8, base64.Encoder.calcSize(bytes.len)), bytes);
    }

    /// The JWK with what it must have alone, in the order RFC 7638 §3
    /// hashes it in. Its strings are base64url, so none needs escaping.
    fn write(k: Public, w: *std.Io.Writer) std.Io.Writer.Error!void {
        switch (k) {
            .ec => |p| try w.print("{{\"crv\":\"P-256\",\"kty\":\"EC\",\"x\":\"{s}\",\"y\":\"{s}\"}}", .{ p.x, p.y }),
            .rsa => |p| try w.print("{{\"e\":\"{s}\",\"kty\":\"RSA\",\"n\":\"{s}\"}}", .{ p.e, p.n }),
        }
    }

    pub fn thumbprint(k: Public) [32]u8 {
        var buf: [256]u8 = undefined;
        var hashing: std.Io.Writer.Hashing(std.crypto.hash.sha2.Sha256) = .init(&buf);
        // It writes nowhere that could fail.
        k.write(&hashing.writer) catch unreachable;
        hashing.writer.flush() catch unreachable;
        return hashing.hasher.finalResult();
    }

    /// As OpenSSL reads one: a SubjectPublicKeyInfo (RFC 5480 §2, RFC 8017
    /// appendix A.1).
    fn der(k: Public, arena: Allocator) error{OutOfMemory}![]const u8 {
        switch (k) {
            .ec => |p| {
                const head = "\x30\x59\x30\x13\x06\x07\x2a\x86\x48\xce\x3d\x02\x01\x06\x08\x2a\x86\x48\xce\x3d\x03\x01\x07\x03\x42\x00\x04";
                return std.mem.concat(arena, u8, &.{ head, (try bytesOf(arena, p.x)).?, (try bytesOf(arena, p.y)).? });
            },
            .rsa => |p| {
                const numbers = try std.mem.concat(arena, u8, &.{ try integer(arena, (try bytesOf(arena, p.n)).?), try integer(arena, (try bytesOf(arena, p.e)).?) });
                const bits = try std.mem.concat(arena, u8, &.{ "\x00", try tlv(arena, 0x30, numbers) });
                const algorithm = "\x30\x0d\x06\x09\x2a\x86\x48\x86\xf7\x0d\x01\x01\x01\x05\x00";
                return tlv(arena, 0x30, try std.mem.concat(arena, u8, &.{ algorithm, try tlv(arena, 0x03, bits) }));
            },
        }
    }
};

fn integer(arena: Allocator, bytes: []const u8) error{OutOfMemory}![]const u8 {
    // A first bit set would make it negative.
    return tlv(arena, 0x02, if (bytes[0] < 0x80) bytes else try std.mem.concat(arena, u8, &.{ "\x00", bytes }));
}

/// `content` under `tag`, its length as DER has it. Of a proof, it is
/// less than 64 KiB.
fn tlv(arena: Allocator, tag: u8, content: []const u8) error{OutOfMemory}![]const u8 {
    const n = content.len;
    const head: []const u8 = if (n < 0x80) &.{ tag, cast(u8, n) } else if (n < 0x100) &.{ tag, 0x81, cast(u8, n) } else &.{ tag, 0x82, cast(u8, n >> 8), cast(u8, n & 0xff) };
    return std.mem.concat(arena, u8, &.{ head, content });
}

pub const Claims = struct {
    /// Null: left out.
    jti: ?[]const u8,
    htm: []const u8,
    htu: []const u8,
    iat: i64,
    /// The token it goes with; null: no `ath`.
    token: ?[]const u8 = null,
};

/// A proof signed with `key`, a private one.
pub fn prove(arena: Allocator, key: cose.Key, c: Claims) ![]const u8 {
    var header: std.Io.Writer.Allocating = .init(arena);
    try header.writer.print("{{\"typ\":\"dpop+jwt\",\"alg\":\"{s}\",\"jwk\":", .{if (key == .es256) "ES256" else "PS256"});
    try (try Public.of(arena, key)).write(&header.writer);
    try header.writer.writeAll("}");
    var payload: std.Io.Writer.Allocating = .init(arena);
    const w = &payload.writer;
    try w.writeAll("{");
    if (c.jti) |jti| try w.print("\"jti\":{f},", .{std.json.fmt(jti, .{})});
    if (c.token) |token| {
        var hash: [32]u8 = undefined;
        std.crypto.hash.sha2.Sha256.hash(token, &hash, .{});
        try w.print("\"ath\":\"{s}\",", .{try Public.text(arena, &hash)});
    }
    try w.print("\"htm\":{f},\"htu\":{f},\"iat\":{d}}}", .{ std.json.fmt(c.htm, .{}), std.json.fmt(c.htu, .{}), c.iat });
    return signed(arena, key, header.written(), payload.written());
}

fn signed(arena: Allocator, key: cose.Key, header: []const u8, payload: []const u8) ![]const u8 {
    const text = try std.mem.concat(arena, u8, &.{ try Public.text(arena, header), ".", try Public.text(arena, payload) });
    return std.mem.concat(arena, u8, &.{ text, ".", try Public.text(arena, try key.sign(arena, text)) });
}

const testing = std.testing;
const testdata = @import("dpop_testdata.zig");

const Case = struct {
    arena: std.heap.ArenaAllocator = .init(testing.allocator),
    url: []const u8 = "https://cdn.test/a/b?x=1",
    sent: ?[]const u8 = null,
    method: []const u8 = "GET",
    now: i64 = 1_700_000_000,
    token: []const u8 = "0oRD",
    scheme: Scheme = .dpop,
    window: u64 = default_window,

    fn run(c: *Case, jkt: *const [32]u8, proofs: []const []const u8) !?Why {
        const a = c.arena.allocator();
        var fields: std.ArrayList(http.Field) = .empty;
        for (proofs) |p| try fields.append(a, .{ .name = "dpop", .value = p });
        const sent: ?claims.Uri = if (c.sent) |s| try .parse(a, s) else null;
        return check(a, &.{
            .uri = try .parse(a, c.url),
            .sent = if (sent) |*s| s else null,
            .method = c.method,
            .fields = fields.items,
            .ip = try .parse("192.0.2.1"),
            .now = c.now,
            .issuer = "",
            .token = c.token,
            .scheme = c.scheme,
        }, jkt, c.window);
    }
};

fn thumb(text: *const [43]u8) [32]u8 {
    var out: [32]u8 = undefined;
    base64.Decoder.decode(&out, text) catch unreachable;
    return out;
}

test "the proof of RFC 9449 §7.1, and its key's thumbprint, §6.1" {
    var c: Case = .{
        .url = "https://resource.example.org/protectedresource",
        .now = 1562262618,
        .token = "Kz~8mXK1EalYznwH-LC-1fBAo.4Ljp~zsPE_NeO.gxU",
    };
    defer c.arena.deinit();
    const jkt = thumb("0ZcOCORZNYy-DWpqq30jZyJGHTN0d2HglBV3uiguA4I");
    const proof = testdata.rfc9449;
    try testing.expectEqual(null, try c.run(&jkt, &.{proof}));
    c.now += 60;
    try testing.expectEqual(null, try c.run(&jkt, &.{proof}));
    c.now += 1;
    try testing.expectEqual(Why.time, (try c.run(&jkt, &.{proof})).?);
    c.now = 1562262618;
    const a = c.arena.allocator();
    // Its signature, changed.
    const bad = try a.dupe(u8, proof);
    bad[proof.len - 10] = if (bad[proof.len - 10] == 'A') 'B' else 'A';
    try testing.expectEqual(Why.signature, (try c.run(&jkt, &.{bad})).?);
}

test "a thumbprint of an RSA key, RFC 7638 §3.1, and a proof by one made elsewhere" {
    const key: Public = .{ .rsa = .{ .e = "AQAB", .n = testdata.rfc7638_n } };
    try testing.expectEqual(thumb("NzbLsXh8uDCcd-6MNwXF4W_7noWXFZAfHkxZsRGC9Xs"), key.thumbprint());
    var c: Case = .{};
    defer c.arena.deinit();
    const jkt = thumb(testdata.ps256_jkt);
    try testing.expectEqual(null, try c.run(&jkt, &.{testdata.ps256_proof}));
    c.method = "POST";
    try testing.expectEqual(Why.method, (try c.run(&jkt, &.{testdata.ps256_proof})).?);
}

test "what a proof is of, and what it is not" {
    var c: Case = .{};
    defer c.arena.deinit();
    const a = c.arena.allocator();
    var why: []const u8 = "";
    const td = cose.testdata;
    for ([_]cose.Key{ try .fromPrivatePem(.es256, td.es256_private, &why), try .fromPrivatePem(.ps256, td.ps256_private, &why) }) |key| {
        defer key.deinit();
        const jkt = (try Public.of(a, key)).thumbprint();
        const good: Claims = .{ .jti = "1", .htm = "GET", .htu = "https://cdn.test/a/b", .iat = c.now, .token = c.token };
        for ([_]struct { ?Why, Claims }{
            .{ null, good },
            // §4.3: normalized, and neither query nor fragment.
            .{ null, with(good, "htu", "HTTPS://CDN.test:443/a/%62?y#z") },
            .{ .url, with(good, "htu", "https://cdn.test/a/c") },
            .{ .url, with(good, "htu", "http://cdn.test/a/b") },
            .{ .url, with(good, "htu", "https://cdn.test:8443/a/b") },
            .{ .url, with(good, "htu", "https://other.test/a/b") },
            .{ .url, with(good, "htu", "/a/b") },
            .{ .method, with(good, "htm", "get") },
            .{ .malformed, with(good, "jti", null) },
            .{ null, with(good, "iat", c.now - 60) },
            .{ .time, with(good, "iat", c.now - 61) },
            .{ null, with(good, "iat", c.now + 30) },
            .{ .time, with(good, "iat", c.now + 31) },
            .{ .token, with(good, "token", null) },
            .{ .token, with(good, "token", "0oRE") },
        }) |x| try testing.expectEqual(x[0], try c.run(&jkt, &.{try prove(a, key, x[1])}));
        const proof = try prove(a, key, good);
        // Another key's.
        try testing.expectEqual(Why.key, (try c.run(&@splat(7), &.{proof})).?);
        try testing.expectEqual(Why.several, (try c.run(&jkt, &.{ proof, proof })).?);
        try testing.expectEqual(Why.missing, (try c.run(&jkt, &.{})).?);
        // The token's own window, either way.
        c.window = 5;
        try testing.expectEqual(null, try c.run(&jkt, &.{try prove(a, key, with(good, "iat", c.now - 5))}));
        try testing.expectEqual(Why.time, (try c.run(&jkt, &.{try prove(a, key, with(good, "iat", c.now - 6))})).?);
        try testing.expectEqual(Why.time, (try c.run(&jkt, &.{try prove(a, key, with(good, "iat", c.now + 6))})).?);
        c.window = default_window;
        // Not by the DPoP scheme: no `ath` needed, but right if there.
        c.scheme = .other;
        try testing.expectEqual(null, try c.run(&jkt, &.{try prove(a, key, with(good, "token", null))}));
        try testing.expectEqual(Why.token, (try c.run(&jkt, &.{try prove(a, key, with(good, "token", "0oRE"))})).?);
        // For the URL as it was sent, its token in the path.
        c.sent = "https://cdn.test/a;CAT=0oRD/b?x=1";
        try testing.expectEqual(null, try c.run(&jkt, &.{try prove(a, key, with(good, "htu", "https://cdn.test/a;CAT=0oRD/b"))}));
        try testing.expectEqual(null, try c.run(&jkt, &.{proof}));
        c.sent = null;
        c.scheme = .bearer;
        try testing.expectEqual(Why.bearer, (try c.run(&jkt, &.{proof})).?);
        c.scheme = .dpop;
    }
}

fn with(c: Claims, comptime name: []const u8, v: anytype) Claims {
    var out = c;
    @field(out, name) = v;
    return out;
}

test "proofs that are not well formed, or not for burrow" {
    var c: Case = .{};
    defer c.arena.deinit();
    const a = c.arena.allocator();
    var why: []const u8 = "";
    const key: cose.Key = try .fromPrivatePem(.es256, cose.testdata.es256_private, &why);
    defer key.deinit();
    const public = try Public.of(a, key);
    const jkt = public.thumbprint();
    const payload = try std.fmt.allocPrint(a, "{{\"jti\":\"1\",\"htm\":\"GET\",\"htu\":\"https://cdn.test/a/b\",\"iat\":{d}.5}}", .{c.now});
    c.scheme = .other;
    const jwk = try std.fmt.allocPrint(a, "\"kty\":\"EC\",\"crv\":\"P-256\",\"x\":\"{s}\",\"y\":\"{s}\"", .{ public.ec.x, public.ec.y });
    for ([_]struct { ?Why, []const u8, []const u8 }{
        // Members in any order, others ignored, a date with a fraction.
        .{ null, "\"typ\":\"dpop+jwt\",\"alg\":\"ES256\",\"kid\":1", "" },
        .{ null, "\"typ\":\"dpop+jwt\",\"alg\":\"ES256\"", ",\"use\":\"sig\"" },
        .{ .malformed, "\"typ\":\"JWT\",\"alg\":\"ES256\"", "" },
        .{ .malformed, "\"alg\":\"ES256\"", "" },
        .{ .malformed, "\"typ\":\"dpop+jwt\"", "" },
        .{ .unsupported, "\"typ\":\"dpop+jwt\",\"alg\":\"none\"", "" },
        .{ .unsupported, "\"typ\":\"dpop+jwt\",\"alg\":\"HS256\"", "" },
        .{ .unsupported, "\"typ\":\"dpop+jwt\",\"alg\":\"ES256\",\"crit\":[\"x\"]", "" },
        // A key of another kind than the algorithm's.
        .{ .malformed, "\"typ\":\"dpop+jwt\",\"alg\":\"PS256\"", "" },
        // A private key, and a member twice.
        .{ .malformed, "\"typ\":\"dpop+jwt\",\"alg\":\"ES256\"", ",\"d\":\"AA\"" },
        .{ .malformed, "\"typ\":\"dpop+jwt\",\"alg\":\"ES256\"", ",\"kty\":\"EC\"" },
        .{ .malformed, "\"typ\":\"dpop+jwt\",\"typ\":\"dpop+jwt\",\"alg\":\"ES256\"", "" },
    }) |x| {
        const header = try std.fmt.allocPrint(a, "{{{s},\"jwk\":{{{s}{s}}}}}", .{ x[1], jwk, x[2] });
        errdefer std.debug.print("{s}\n", .{header});
        try testing.expectEqual(x[0], try c.run(&jkt, &.{try signed(a, key, header, payload)}));
    }
    const good = try prove(a, key, .{ .jti = "1", .htm = "GET", .htu = "https://cdn.test/a/b", .iat = c.now });
    try testing.expectEqual(null, try c.run(&jkt, &.{good}));
    const long = try std.mem.concat(a, u8, &.{ good, &@as([max_len]u8, @splat('A')) });
    for ([_][]const u8{ "", ".", "..", "a.b.c", good[0 .. good.len - 1], long, try std.mem.concat(a, u8, &.{ good, "." }), try std.mem.concat(a, u8, &.{ good, "=" }), try std.mem.concat(a, u8, &.{ good, ", ", good }) }) |bad|
        try testing.expectEqual(Why.malformed, (try c.run(&jkt, &.{bad})).?);
    // A point that is not on the curve: its thumbprint is as good as any.
    const off: Public = .{ .ec = .{ .x = public.ec.x, .y = public.ec.x } };
    const header = try std.fmt.allocPrint(a, "{{\"typ\":\"dpop+jwt\",\"alg\":\"ES256\",\"jwk\":{{\"kty\":\"EC\",\"crv\":\"P-256\",\"x\":\"{s}\",\"y\":\"{s}\"}}}}", .{ off.ec.x, off.ec.y });
    try testing.expectEqual(Why.malformed, (try c.run(&off.thumbprint(), &.{try signed(a, key, header, payload)})).?);
}
