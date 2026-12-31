//! Common Access Tokens (CTA-5007-B): docs/cat.md. A rule's `cat` file
//! has the issuers it trusts and their keys; `Cat.check` says whether a
//! token lets a request through.

const std = @import("std");
const config = @import("../../config.zig");
const http = @import("../../http.zig");
const remap = @import("../../remap.zig");
const mmdb = @import("../../mmdb.zig");
const rfc = @import("../../rfc.zig");
pub const cbor = @import("cbor.zig");
pub const cose = @import("cose.zig");
pub const ere = @import("ere.zig");
pub const claims = @import("claims.zig");
pub const locate = @import("locate.zig");
pub const dpop = @import("dpop.zig");
pub const replay = @import("replay.zig");
pub const commands = @import("sign.zig");

test {
    _ = locate;
    _ = dpop;
    _ = replay;
    _ = commands;
    _ = cbor;
    _ = cose;
    _ = ere;
    _ = claims;
}

/// A rule's `cat` file, ZON or JSON.
pub const File = struct {
    issuers: []const Issuer = &.{},
    /// Who burrow is: a token with an `aud` must name one of these.
    audience: []const []const u8 = &.{},
    /// A MaxMind ASN database, for tokens that name AS numbers.
    asn_db: []const u8 = "",
    /// A MaxMind City or Country database, for tokens that name countries;
    /// regions take a City one.
    geo_db: []const u8 = "",
    /// The request field tokens come in.
    field: []const u8 = locate.standard_field,
    /// The parameter they come in, in the query or the path.
    name: []const u8 = "CAT",
    /// The cookie they come in; "": none is looked at.
    cookie: []const u8 = "",
    /// Whether `Authorization: Bearer` and `Authorization: DPoP` have
    /// tokens. If not, they are passed to the parent like any field.
    authorization: bool = false,

    pub const Issuer = struct {
        /// What its tokens have as `iss`, if they have one.
        iss: []const u8,
        keys: []const KeyFile = &.{},
    };

    pub const KeyFile = struct {
        /// The key's id in tokens; "": it has none.
        kid: []const u8 = "",
        alg: cose.Algorithm,
        /// es256, ps256: in PEM.
        public_key_file: []const u8 = "",
        /// hs256: in base64, 32 bytes or more.
        secret_file: []const u8 = "",
    };
};

/// A token longer than this is refused; one of 4096 must not be (§4.3.1.1).
pub const max_token_len = locate.max_len;
/// Keys of one file: a token with no key id is tried with each.
const max_keys = 32;

/// Why a token does not let a request through; its name is logged.
pub const Reason = enum {
    cat_missing,
    /// Not a token, or not one burrow takes.
    cat_malformed,
    cat_unsupported,
    /// No key of its id, or none that made its signature.
    cat_key,
    cat_signature,
    /// A claim is not true of the request, or is not well formed.
    cat_claim,
    cat_invalid_claim,
    /// It is bound to a key (§4.8.1), and has no good proof (`dpop.Why`).
    cat_proof,
    /// It is good for one request (`catreplay`), and had it.
    cat_replay,
    /// The path has dot segments: what a token is held against would not
    /// be what is asked for.
    cat_path,
};

pub const Result = union(enum) {
    accept: Accepted,
    deny: Denied,

    pub const Accepted = struct {
        sub: ?[]const u8,
        cti: ?[]const u8,
        /// It is good for one request, which this is if it is the first.
        use: ?replay.Use,
    };

    pub const Denied = struct {
        why: Reason,
        claim: ?claims.Claim = null,
        proof: ?dpop.Why = null,

        /// For the log: `cat_claim.exp`, `cat_proof.time`.
        pub fn text(d: Denied, arena: std.mem.Allocator) error{OutOfMemory}![]const u8 {
            if (d.proof) |p| return std.fmt.allocPrint(arena, "{t}.{t}", .{ d.why, p });
            const claim = d.claim orelse return @tagName(d.why);
            return std.fmt.allocPrint(arena, "{t}.{s}", .{ d.why, try claimName(arena, claim) });
        }
    };
};

fn claimName(arena: std.mem.Allocator, claim: claims.Claim) error{OutOfMemory}![]const u8 {
    return std.enums.tagName(claims.Claim, claim) orelse std.fmt.allocPrint(arena, "{d}", .{@backingInt(claim)});
}

/// Whether a request is let through, and the request without its tokens.
pub const Admission = struct {
    result: Result,
    url: []const u8,
    fields: []const http.Field,
    /// For a 401: what `WWW-Authenticate` says. Null: a 403, as no token a
    /// client could send that way would do.
    challenge: ?[]const u8 = null,
};

/// RFC 9449 §7.1 and §7.2: both schemes, and what was wrong with the one
/// used; with neither if no token came.
fn challenge(arena: std.mem.Allocator, d: Result.Denied, scheme: dpop.Scheme) error{OutOfMemory}!?[]const u8 {
    if (d.why == .cat_path) return null;
    const invalid = " error=\"invalid_token\"";
    var bearer: []const u8 = "";
    var bound: []const u8 = "";
    if (d.why != .cat_missing) {
        if (scheme != .dpop) bearer = invalid;
        if (scheme != .bearer) bound = invalid ++ ",";
        if (d.proof) |p| switch (p) {
            // The token, not the proof.
            .bearer, .unbound, .key => {},
            else => {
                bearer = "";
                bound = " error=\"invalid_dpop_proof\",";
            },
        };
    }
    return try std.fmt.allocPrint(arena, "Bearer{s}, DPoP{s} algs=\"{s}\"", .{ bearer, bound, dpop.algorithms });
}

pub const Request = struct {
    /// As the client asked; for `check`, the tokens cut out of it.
    url: []const u8,
    method: []const u8,
    fields: []const http.Field,
    ip: remap.Ip,
    now: i64,
    /// For `check`: the URL with its tokens, and how the one it is given
    /// came.
    sent: ?[]const u8 = null,
    scheme: dpop.Scheme = .other,
    /// For `admit`: those used, of the tokens good for one request. Null:
    /// they are not told from others.
    used: ?Used = null,

    pub const Used = struct { table: *replay.Table, gpa: std.mem.Allocator, io: std.Io };
};

pub const Cat = struct {
    audience: []const []const u8,
    keys: []const Key,
    asn_db: ?mmdb.Db = null,
    geo_db: ?mmdb.Db = null,
    where: locate.Where = .{},
    /// Claims ignored and said so in the log, each once; 0: room for one.
    said: ?*[16]std.atomic.Value(i64) = null,

    pub const Key = struct { iss: []const u8, kid: []const u8, key: cose.Key };

    pub const LoadError = error{ InvalidRules, OutOfMemory };

    /// Reads the file at `path` and those it names; `why` is the reason it
    /// cannot. `deinit` it.
    pub fn load(arena: std.mem.Allocator, io: std.Io, path: []const u8, why: *[]const u8) LoadError!Cat {
        return parse(arena, io, config.formatOf(path), try read(arena, io, path, why), why);
    }

    pub fn parse(arena: std.mem.Allocator, io: std.Io, format: config.Format, bytes: []const u8, why: *[]const u8) LoadError!Cat {
        var d: config.Diagnostic = .{};
        const f = config.parseAs(File, format, arena, bytes, &d) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => return fail(arena, why, "{d}:{d}: {s}", .{ d.line, d.column, d.message }),
        };
        var keys: std.ArrayList(Key) = .empty;
        errdefer for (keys.items) |k| k.key.deinit();
        for (f.issuers) |issuer| {
            if (issuer.iss.len == 0) return fail(arena, why, "an issuer with no iss", .{});
            if (issuer.keys.len == 0) return fail(arena, why, "issuer {s}: no keys", .{issuer.iss});
            for (issuer.keys) |k| {
                if (keys.items.len == max_keys) return fail(arena, why, "more than {d} keys", .{max_keys});
                // Two of one id: which made a token would be a guess.
                for (keys.items) |other| if (k.kid.len != 0 and std.mem.eql(u8, other.kid, k.kid))
                    return fail(arena, why, "two keys with the kid '{s}'", .{k.kid});
                try keys.ensureUnusedCapacity(arena, 1);
                var key_why: []const u8 = "";
                const key = loadKey(arena, io, k, &key_why) catch |err| switch (err) {
                    error.OutOfMemory => return error.OutOfMemory,
                    error.InvalidRules => return fail(arena, why, "issuer {s}, key '{s}': {s}", .{ issuer.iss, k.kid, key_why }),
                };
                keys.appendAssumeCapacity(.{ .iss = issuer.iss, .kid = k.kid, .key = key });
            }
        }
        if (keys.items.len == 0) return fail(arena, why, "no issuers", .{});
        for ([_][2][]const u8{ .{ "field", f.field }, .{ "name", f.name }, .{ "cookie", f.cookie } }) |n| {
            for (n[1]) |x| if (!std.ascii.isAlphanumeric(x) and std.mem.indexOfScalar(u8, "-._~", x) == null)
                return fail(arena, why, "{s} may have letters, digits, -, ., _ and ~", .{n[0]});
            if (n[1].len == 0 and n[0].ptr != "cookie".ptr) return fail(arena, why, "{s} is empty", .{n[0]});
        }
        const said = try arena.create([16]std.atomic.Value(i64));
        @memset(said, .init(0));
        var asn_db = try openDb(arena, "asn_db", f.asn_db, why);
        errdefer if (asn_db) |*db| db.close();
        return .{
            .audience = f.audience,
            .keys = keys.items,
            .asn_db = asn_db,
            .geo_db = try openDb(arena, "geo_db", f.geo_db, why),
            .where = .{ .field = f.field, .name = f.name, .cookie = f.cookie, .authorization = f.authorization },
            .said = said,
        };
    }

    fn openDb(arena: std.mem.Allocator, key: []const u8, path: []const u8, why: *[]const u8) LoadError!?mmdb.Db {
        if (path.len == 0) return null;
        return mmdb.Db.open(try arena.dupeSentinel(u8, path, 0)) catch |err|
            fail(arena, why, "{s} '{s}': {s}", .{ key, path, @errorName(err) });
    }

    pub fn deinit(c: *Cat) void {
        for (c.keys) |k| k.key.deinit();
        if (c.asn_db) |*db| db.close();
        if (c.geo_db) |*db| db.close();
    }

    /// The URL and fields without the tokens in them, good or not.
    pub fn without(c: *const Cat, arena: std.mem.Allocator, url: []const u8, fields: []const http.Field) error{OutOfMemory}!locate.Found {
        return locate.find(arena, url, fields, c.where);
    }

    /// Whether one of the tokens `r` has lets it through (§4.4); if none
    /// does, why the first did not.
    pub fn admit(c: *const Cat, arena: std.mem.Allocator, r: *const Request) error{OutOfMemory}!Admission {
        const found = try locate.find(arena, r.url, r.fields, c.where);
        var bare = r.*;
        bare.url = found.url;
        if (found.url.ptr != r.url.ptr) bare.sent = r.url;
        var result = deny(.cat_missing);
        for (found.tokens, 0..) |token, i| {
            bare.scheme = token.scheme;
            var one = try c.check(arena, token.text, &bare);
            // Once nothing else is against it, its proof included, so that
            // only a client it is good for uses it up.
            if (one == .accept) if (one.accept.use) |use| if (r.used) |u| {
                if (!try u.table.first(u.gpa, u.io, use, r.now)) one = deny(.cat_replay);
            };
            if (i == 0 or one == .accept) result = one;
            if (one == .accept) break;
        }
        return .{
            .result = result,
            .url = found.url,
            .fields = found.fields,
            .challenge = switch (result) {
                .accept => null,
                .deny => |d| if (!c.where.authorization) null else try challenge(arena, d, if (found.tokens.len == 0) .other else found.tokens[0].scheme),
            },
        };
    }

    /// Whether `token`, in base64url, lets `r` through.
    pub fn check(c: *const Cat, arena: std.mem.Allocator, token: []const u8, r: *const Request) error{OutOfMemory}!Result {
        const bytes = try decode(arena, token) orelse return deny(.cat_malformed);
        const m = cose.parse(arena, bytes) catch |err| return switch (err) {
            error.Malformed => deny(.cat_malformed),
            error.Unsupported => deny(.cat_unsupported),
            error.OutOfMemory => error.OutOfMemory,
        };
        var tried = false;
        const key = for (c.keys) |*k| {
            // A key id on either side that the other does not have, no
            // less than one that differs, is a key to try; §4.3.1.1.1 has
            // it optional.
            if (m.kid) |kid| if (k.kid.len != 0 and !std.mem.eql(u8, k.kid, kid)) continue;
            tried = true;
            if (try m.verify(arena, k.key)) break k;
        } else return deny(if (tried) .cat_signature else .cat_key);

        const uri = claims.Uri.parse(arena, r.url) catch |err| return switch (err) {
            error.BadUrl => deny(.cat_path),
            error.OutOfMemory => error.OutOfMemory,
        };
        if (uri.unclear) return deny(.cat_path);
        const sent: ?claims.Uri = if (r.sent) |s| claims.Uri.parse(arena, s) catch |err| switch (err) {
            error.BadUrl => null,
            error.OutOfMemory => return error.OutOfMemory,
        } else null;
        return switch (try claims.evaluate(arena, m.payload, &.{
            .uri = uri,
            .method = r.method,
            .fields = r.fields,
            .ip = r.ip,
            .asn = c.asn(r.ip),
            .place = c.place(r.ip),
            .now = r.now,
            .issuer = key.iss,
            .audience = c.audience,
            .sent = if (sent) |*s| s else null,
            .token = token,
            .scheme = r.scheme,
        })) {
            .accept => |a| accept: {
                for (a.ignored) |claim| c.sayIgnored(key.iss, claim);
                break :accept .{ .accept = .{
                    .sub = a.sub,
                    .cti = a.cti,
                    .use = if (a.once) .{ .id = replay.id(key.iss, a.cti, m.payload), .expires = replay.expiry(a.exp) } else null,
                } };
            },
            .unacceptable => |claim| .{ .deny = .{ .why = .cat_claim, .claim = claim } },
            .invalid => |claim| .{ .deny = .{ .why = .cat_invalid_claim, .claim = claim } },
            .unproven => |p| .{ .deny = .{ .why = .cat_proof, .proof = p } },
            .not_claims => deny(.cat_malformed),
        };
    }

    /// An issuer should know that a claim of its tokens does nothing here.
    fn sayIgnored(c: *const Cat, iss: []const u8, claim: i64) void {
        const said = c.said orelse return;
        for (said) |*slot| {
            const was = slot.cmpxchgStrong(0, claim, .monotonic, .monotonic) orelse {
                var buf: [32]u8 = undefined;
                // The one value of it burrow does nothing about.
                if (claim == @backingInt(claims.Claim.catreplay)) return std.debug.print("burrow: cat: tokens of {s} have catreplay 2, for reuse to be detected, which burrow does not\n", .{iss});
                const name = std.enums.tagName(claims.Claim, @fromBackingInt(claim)) orelse std.fmt.bufPrint(&buf, "no name known", .{}) catch "";
                return std.debug.print("burrow: cat: tokens of {s} have claim {d} ({s}), which burrow does not support and ignores\n", .{ iss, claim, name });
            };
            if (was == claim) return;
        }
    }

    fn place(c: *const Cat, ip: remap.Ip) ?claims.Place {
        const db = &(c.geo_db orelse return null);
        const at = db.lookup(ip.bytes) orelse return null;
        return .{
            .country = db.text(at, &.{ "country", "iso_code" }) orelse db.text(at, &.{"country_code"}) orelse return null,
            .regions = .{ db.text(at, &.{ "subdivisions", "0", "iso_code" }), db.text(at, &.{ "subdivisions", "1", "iso_code" }) },
        };
    }

    fn asn(c: *const Cat, ip: remap.Ip) ?u64 {
        const db = &(c.asn_db orelse return null);
        return db.uint(db.lookup(ip.bytes) orelse return null, &.{"autonomous_system_number"});
    }
};

fn deny(why: Reason) Result {
    return .{ .deny = .{ .why = why } };
}

fn fail(arena: std.mem.Allocator, why: *[]const u8, comptime fmt: []const u8, args: anytype) Cat.LoadError {
    why.* = try std.fmt.allocPrint(arena, fmt, args);
    return error.InvalidRules;
}

fn read(arena: std.mem.Allocator, io: std.Io, path: []const u8, why: *[]const u8) Cat.LoadError![]const u8 {
    return std.Io.Dir.cwd().readFileAlloc(io, path, arena, .limited(1 << 20)) catch |err| switch (err) {
        error.OutOfMemory => error.OutOfMemory,
        else => fail(arena, why, "'{s}': {s}", .{ path, @errorName(err) }),
    };
}

/// The secret in the file at `path`, in base64.
pub fn readSecret(arena: std.mem.Allocator, io: std.Io, path: []const u8, why: *[]const u8) Cat.LoadError![]const u8 {
    const text = std.mem.trim(u8, try read(arena, io, path, why), " \t\r\n");
    const secret = try decode(arena, text) orelse return fail(arena, why, "'{s}' is not base64", .{path});
    // RFC 2104 §3: shorter than the hash "would decrease the security
    // strength".
    if (secret.len < 32) return fail(arena, why, "'{s}': a secret of at least 32 bytes", .{path});
    return secret;
}

/// `headers`, with Cache-Control saying `private` (§4.3.1.5.1): a response
/// let out by a token is not for a shared cache further on to give to
/// those without one. CDN-Cache-Control too, if there is one, since to a
/// CDN it goes before Cache-Control (RFC 9213 §2.2).
pub fn markPrivate(arena: std.mem.Allocator, headers: []const std.http.Header) error{OutOfMemory}![]const std.http.Header {
    var out: std.ArrayList(std.http.Header) = try .initCapacity(arena, headers.len + 1);
    out.appendSliceAssumeCapacity(headers);
    for ([_][]const u8{ "Cache-Control", "CDN-Cache-Control" }, 0..) |name, i| {
        var first: ?*std.http.Header = null;
        var is = false;
        for (out.items) |*h| if (std.ascii.eqlIgnoreCase(h.name, name)) {
            if (first == null) first = h;
            const cc = try rfc.parseCacheControl(arena, &.{.{ .name = "Cache-Control", .value = h.value }});
            // `private="field"` is of that field alone (RFC 9111 §5.2.2.7).
            for (cc.entries) |e| if (std.ascii.eqlIgnoreCase(e.name, "private") and e.value == null and !e.salvaged) {
                is = true;
            };
        };
        if (is) continue;
        if (first) |h| {
            const had = std.mem.trim(u8, h.value, " ,");
            h.value = if (had.len == 0) "private" else try std.mem.concat(arena, u8, &.{ had, ", private" });
        } else if (i == 0) out.appendAssumeCapacity(.{ .name = name, .value = "private" });
    }
    return out.items;
}

fn loadKey(arena: std.mem.Allocator, io: std.Io, k: File.KeyFile, why: *[]const u8) Cat.LoadError!cose.Key {
    if (k.alg == .hs256) {
        if (k.secret_file.len == 0 or k.public_key_file.len != 0) return fail(arena, why, "hs256 takes a secret_file", .{});
        return .{ .hs256 = try readSecret(arena, io, k.secret_file, why) };
    }
    if (k.public_key_file.len == 0 or k.secret_file.len != 0) return fail(arena, why, "{t} takes a public_key_file", .{k.alg});
    var key_why: []const u8 = "";
    return cose.Key.fromPem(k.alg, try read(arena, io, k.public_key_file, why), &key_why) catch
        fail(arena, why, "'{s}': {s}", .{ k.public_key_file, key_why });
}

/// Base64, in either alphabet, padded or not (§4.3.1.1); null if it is
/// not, or is too long.
fn decode(arena: std.mem.Allocator, code: []const u8) error{OutOfMemory}!?[]const u8 {
    if (max_token_len < code.len) return null;
    const text = try arena.dupe(u8, std.mem.trimEnd(u8, code, "="));
    for (text) |*c| c.* = switch (c.*) {
        '+' => '-',
        '/' => '_',
        else => c.*,
    };
    const d = std.base64.url_safe_no_pad.Decoder;
    const out = try arena.alloc(u8, d.calcSizeForSlice(text) catch return null);
    d.decode(out, text) catch return null;
    return out;
}

const testing = std.testing;
const td = cose.testdata;

/// The files a `File` names, in a directory of their own.
const Files = struct {
    tmp: std.testing.TmpDir,
    arena: std.heap.ArenaAllocator,

    fn init() !Files {
        var f: Files = .{ .tmp = std.testing.tmpDir(.{}), .arena = .init(testing.allocator) };
        const a = f.arena.allocator();
        const io = testing.io;
        var raw: [32]u8 = undefined;
        _ = try std.fmt.hexToBytes(&raw, td.secret);
        var b64: [44]u8 = undefined;
        const secret = std.base64.standard.Encoder.encode(&b64, &raw);
        for ([_][2][]const u8{
            .{ "ec.pem", td.es256_public },
            .{ "rsa.pem", td.ps256_public },
            .{ "k1.pem", td.secp256k1_public },
            .{ "secret", try std.mem.concat(a, u8, &.{ secret, "\n" }) },
            .{ "short", "c2VzYW1l" },
            .{ "other", "c2VzYW1lIQ*" },
        }) |x| try f.tmp.dir.writeFile(io, .{ .sub_path = x[0], .data = x[1] });
        return f;
    }

    fn deinit(f: *Files) void {
        f.tmp.cleanup();
        f.arena.deinit();
    }

    /// `text` with each `@` the directory.
    fn parse(f: *Files, format: config.Format, text: []const u8, why: *[]const u8) !Cat {
        const a = f.arena.allocator();
        const dir = try std.fmt.allocPrint(a, ".zig-cache/tmp/{s}/", .{&f.tmp.sub_path});
        return Cat.parse(a, testing.io, format, try std.mem.replaceOwned(u8, a, text, "@", dir), why);
    }
};

const all_keys =
    \\.{
    \\    .issuers = .{
    \\        .{
    \\            .iss = "https://portal.example.com",
    \\            .keys = .{
    \\                .{ .kid = "ec", .alg = .es256, .public_key_file = "@ec.pem" },
    \\                .{ .kid = "rsa", .alg = .ps256, .public_key_file = "@rsa.pem" },
    \\            },
    \\        },
    \\        .{ .iss = "https://other.example.com", .keys = .{.{ .alg = .hs256, .secret_file = "@secret" }} },
    \\    },
    \\    .audience = .{"cdn.example.com"},
    \\}
;

fn base64(a: std.mem.Allocator, hex: []const u8) ![]const u8 {
    const raw = try a.alloc(u8, hex.len / 2);
    _ = try std.fmt.hexToBytes(raw, hex);
    const e = std.base64.url_safe_no_pad.Encoder;
    return e.encode(try a.alloc(u8, e.calcSize(raw.len)), raw);
}

test "a token, from its text to the request it lets through" {
    var f: Files = try .init();
    defer f.deinit();
    const a = f.arena.allocator();
    var why: []const u8 = "";
    var c = f.parse(.zon, all_keys, &why) catch |err| {
        std.debug.print("{s}\n", .{why});
        return err;
    };
    defer c.deinit();
    // iss, exp 2000000000, and a path under /vod/.
    const ok: Request = .{ .url = "https://cdn.example.com/vod/1.ts", .method = "GET", .fields = &.{}, .ip = try .parse("192.0.2.7"), .now = 1_999_999_999 };
    var late = ok;
    late.now += 1;
    var elsewhere = ok;
    elsewhere.url = "https://cdn.example.com/live/1.ts";
    var dots = ok;
    dots.url = "https://cdn.example.com/x/../vod/1.ts";
    for (td.signed[0..2]) |hex| {
        const token = try base64(a, hex);
        try testing.expect(try c.check(a, token, &ok) == .accept);
        // Padded is the same.
        try testing.expect(try c.check(a, try std.mem.concat(a, u8, &.{ token, "==" }), &ok) == .accept);
        try testing.expectEqualDeep(Result.Denied{ .why = .cat_claim, .claim = .exp }, (try c.check(a, token, &late)).deny);
        try testing.expectEqualDeep(Result.Denied{ .why = .cat_claim, .claim = .catu }, (try c.check(a, token, &elsewhere)).deny);
        try testing.expectEqual(Reason.cat_path, (try c.check(a, token, &dots)).deny.why);
        // Cut short.
        try testing.expectEqual(Reason.cat_malformed, (try c.check(a, token[0 .. token.len - 4], &ok)).deny.why);
    }
    // The other issuer's key is good, but the token says it is the first's.
    try testing.expectEqualDeep(Result.Denied{ .why = .cat_claim, .claim = .iss }, (try c.check(a, try base64(a, td.signed[2]), &ok)).deny);
    for (td.not_cose) |hex| try testing.expectEqual(Reason.cat_signature, (try c.check(a, try base64(a, hex), &ok)).deny.why);
    try testing.expectEqual(Reason.cat_unsupported, (try c.check(a, try base64(a, td.rfc8392_encrypted), &ok)).deny.why);
    for ([_][]const u8{ "", "?", "AAAA", "a b" }) |t| try testing.expectEqual(Reason.cat_malformed, (try c.check(a, t, &ok)).deny.why);
    const long = try a.alloc(u8, max_token_len + 1);
    @memset(long, 'A');
    try testing.expectEqual(Reason.cat_malformed, (try c.check(a, long, &ok)).deny.why);
    // No key of its id, where every key has one.
    var one = try f.parse(.zon, ".{ .issuers = .{.{ .iss = \"i\", .keys = .{.{ .kid = \"x\", .alg = .es256, .public_key_file = \"@ec.pem\" }} }} }", &why);
    defer one.deinit();
    try testing.expectEqual(Reason.cat_key, (try one.check(a, try base64(a, td.signed[0]), &ok)).deny.why);
}

/// A token of `payload`, with the MAC of the secret in `Files`.
fn testToken(a: std.mem.Allocator, payload: []const u8) ![]const u8 {
    var secret: [32]u8 = undefined;
    _ = try std.fmt.hexToBytes(&secret, td.secret);
    var text: std.ArrayList(u8) = .empty;
    try cbor.encode(a, &text, .{ .array = &.{ .{ .text = "MAC0" }, .{ .bytes = "" }, .{ .bytes = "" }, .{ .bytes = payload } } });
    var mac: [32]u8 = undefined;
    std.crypto.auth.hmac.sha2.HmacSha256.create(&mac, text.items, &secret);
    var out: std.ArrayList(u8) = .empty;
    try cbor.encode(a, &out, .{ .tag = .{ .number = 17, .value = &.{ .array = &.{ .{ .bytes = "" }, .{ .map = &.{} }, .{ .bytes = payload }, .{ .bytes = &mac } } } } });
    const e = std.base64.url_safe_no_pad.Encoder;
    return e.encode(try a.alloc(u8, e.calcSize(out.items.len)), out.items);
}

test "an AS number, from the database the file names" {
    var f: Files = try .init();
    defer f.deinit();
    const a = f.arena.allocator();
    const t = mmdb.testing;
    // {"autonomous_system_number": 64496}, for 192.0.2.0/24.
    var data: std.ArrayList(u8) = .empty;
    try t.control(&data, a, 7, 1);
    try t.string(&data, a, "autonomous_system_number");
    try t.uint(&data, a, 6, 64496);
    const db = try t.build(a, &.{.{ .addr = t.addr("192.0.2.0"), .prefix = 120, .entry = 0 }}, data.items, 24, 4);
    try f.tmp.dir.writeFile(testing.io, .{ .sub_path = "asn.mmdb", .data = db });
    var why: []const u8 = "";
    const keys = ".{ .issuers = .{.{ .iss = \"i\", .keys = .{.{ .alg = .hs256, .secret_file = \"@secret\" }} }}";
    var with = f.parse(.zon, keys ++ ", .asn_db = \"@asn.mmdb\" }", &why) catch |err| {
        std.debug.print("{s}\n", .{why});
        return err;
    };
    defer with.deinit();
    const here: Request = .{ .url = "https://h.test/", .method = "GET", .fields = &.{}, .ip = try .parse("192.0.2.7"), .now = 0 };
    var elsewhere = here;
    elsewhere.ip = try .parse("198.51.100.1");
    // {catnip: [64496]}
    const token = try testToken(a, "\xa1\x19\x01\x37\x81\x19\xfb\xf0");
    try testing.expect(try with.check(a, token, &here) == .accept);
    try testing.expectEqual(claims.Claim.catnip, (try with.check(a, token, &elsewhere)).deny.claim.?);
    var without = try f.parse(.zon, keys ++ " }", &why);
    defer without.deinit();
    try testing.expectEqual(claims.Claim.catnip, (try without.check(a, token, &here)).deny.claim.?);
}

test "a country, from the database the file names" {
    var f: Files = try .init();
    defer f.deinit();
    const a = f.arena.allocator();
    const t = mmdb.testing;
    // {"country": {"iso_code": "US"}, "subdivisions": [{"iso_code": "CO"}]}
    var data: std.ArrayList(u8) = .empty;
    try t.control(&data, a, 7, 2);
    try t.string(&data, a, "country");
    try t.control(&data, a, 7, 1);
    try t.string(&data, a, "iso_code");
    try t.string(&data, a, "US");
    try t.string(&data, a, "subdivisions");
    try t.control(&data, a, 11, 1);
    try t.control(&data, a, 7, 1);
    try t.string(&data, a, "iso_code");
    try t.string(&data, a, "CO");
    const db = try t.build(a, &.{.{ .addr = t.addr("192.0.2.0"), .prefix = 120, .entry = 0 }}, data.items, 24, 4);
    try f.tmp.dir.writeFile(testing.io, .{ .sub_path = "geo.mmdb", .data = db });
    var why: []const u8 = "";
    var c = try f.parse(.zon, ".{ .geo_db = \"@geo.mmdb\", .issuers = .{.{ .iss = \"i\", .keys = .{.{ .alg = .hs256, .secret_file = \"@secret\" }} }} }", &why);
    defer c.deinit();
    const here: Request = .{ .url = "https://h.test/", .method = "GET", .fields = &.{}, .ip = try .parse("192.0.2.7"), .now = 0 };
    var elsewhere = here;
    elsewhere.ip = try .parse("198.51.100.1");
    for ([_]struct { []const u8, bool }{ .{ "US", true }, .{ "US-CO", true }, .{ "US-CA", false }, .{ "DE", false } }) |x| {
        var payload: std.ArrayList(u8) = .empty;
        try cbor.encode(a, &payload, .{ .map = &.{.{ .key = .{ .uint = 316 }, .value = .{ .array = &.{.{ .text = x[0] }} } }} });
        const token = try testToken(a, payload.items);
        try testing.expectEqual(x[1], try c.check(a, token, &here) == .accept);
        try testing.expect(try c.check(a, token, &elsewhere) == .deny);
    }
}

test "where tokens come from, and the databases, in ZON and in JSON" {
    var f: Files = try .init();
    defer f.deinit();
    const a = f.arena.allocator();
    const t = mmdb.testing;
    var data: std.ArrayList(u8) = .empty;
    try t.control(&data, a, 7, 0);
    const db = try t.build(a, &.{.{ .addr = t.addr("192.0.2.0"), .prefix = 120, .entry = 0 }}, data.items, 24, 4);
    try f.tmp.dir.writeFile(testing.io, .{ .sub_path = "any.mmdb", .data = db });
    for ([_]struct { config.Format, []const u8 }{
        .{ .zon, ".{ .field = \"X-T\", .name = \"tok\", .cookie = \"c\", .authorization = true, .asn_db = \"@any.mmdb\", .geo_db = \"@any.mmdb\", .issuers = .{.{ .iss = \"i\", .keys = .{.{ .alg = .hs256, .secret_file = \"@secret\" }} }} }" },
        .{ .json, "{ \"field\": \"X-T\", \"name\": \"tok\", \"cookie\": \"c\", \"authorization\": true, \"asn_db\": \"@any.mmdb\", \"geo_db\": \"@any.mmdb\", \"issuers\": [{ \"iss\": \"i\", \"keys\": [{ \"alg\": \"hs256\", \"secret_file\": \"@secret\" }] }] }" },
    }) |x| {
        var why: []const u8 = "";
        var c = try f.parse(x[0], x[1], &why);
        defer c.deinit();
        try testing.expectEqualDeep(locate.Where{ .field = "X-T", .name = "tok", .cookie = "c", .authorization = true }, c.where);
        try testing.expect(c.asn_db != null and c.geo_db != null);
    }
}

test "several tokens: one that is good is enough, and none is in the request after" {
    var f: Files = try .init();
    defer f.deinit();
    const a = f.arena.allocator();
    var why: []const u8 = "";
    var c = try f.parse(.zon, ".{ .issuers = .{.{ .iss = \"i\", .keys = .{.{ .alg = .hs256, .secret_file = \"@secret\" }} }} }", &why);
    defer c.deinit();
    const good = try testToken(a, "\xa0");
    const expired = try testToken(a, "\xa1\x04\x01"); // exp: 1
    const unknown = try testToken(a, "\xa1\x19\x01\x1a\x61x"); // geohash
    // Labels with no name, at the ends of what one can be.
    const private_use = try testToken(a, "\xa1\x3a\x00\x01\x00\x00\x01"); // -65537
    const largest = try testToken(a, "\xa1\x1b\x7f\xff\xff\xff\xff\xff\xff\xff\x01");
    const least = try testToken(a, "\xa1\x3b\x7f\xff\xff\xff\xff\xff\xff\xff\x01");
    const base: Request = .{ .url = "", .method = "GET", .fields = &.{}, .ip = try .parse("192.0.2.7"), .now = 5 };
    const cases = [_]struct { []const []const u8, ?[]const u8 }{
        .{ &.{}, "cat_missing" },
        .{ &.{good}, null },
        .{ &.{ "x", expired, good }, null },
        .{ &.{unknown}, null },
        .{ &.{private_use}, null },
        .{ &.{largest}, null },
        .{ &.{least}, null },
        .{ &.{ expired, "x" }, "cat_claim.exp" },
        .{ &.{ "x", expired }, "cat_malformed" },
    };
    for (cases) |x| {
        var r = base;
        var url: std.ArrayList(u8) = .empty;
        try url.appendSlice(a, "https://h.test/a?b=1");
        for (x[0]) |token| try url.print(a, "&CAT={s}", .{token});
        r.url = url.items;
        const got = try c.admit(a, &r);
        try testing.expectEqualStrings("https://h.test/a?b=1", got.url);
        if (x[1]) |want| try testing.expectEqualStrings(want, try got.result.deny.text(a)) else try testing.expect(got.result == .accept);
    }
    // In the field: what the URL has is not looked at.
    var r = base;
    r.url = try std.fmt.allocPrint(a, "https://h.test/a?CAT={s}", .{good});
    r.fields = &.{.{ .name = "CTA-Common-Access-Token", .value = expired }};
    const got = try c.admit(a, &r);
    try testing.expectEqualStrings("cat_claim.exp", try got.result.deny.text(a));
    try testing.expectEqualStrings("https://h.test/a", got.url);
    try testing.expectEqual(0, got.fields.len);
}

test "a token good for one request" {
    var f: Files = try .init();
    defer f.deinit();
    const a = f.arena.allocator();
    var why: []const u8 = "";
    var c = try f.parse(.zon, ".{ .issuers = .{.{ .iss = \"i\", .keys = .{.{ .alg = .hs256, .secret_file = \"@secret\" }} }} }", &why);
    defer c.deinit();
    // {4: 9, 7: h'01', 308: N}, {4: 9, 308: 1}.
    const any = try testToken(a, "\xa3\x04\x09\x07\x41\x01\x19\x01\x34\x00");
    const once = try testToken(a, "\xa3\x04\x09\x07\x41\x01\x19\x01\x34\x01");
    const other = try testToken(a, "\xa3\x04\x09\x07\x41\x02\x19\x01\x34\x01");
    const nameless = try testToken(a, "\xa2\x04\x09\x19\x01\x34\x01");
    var table: replay.Table = .{ .limit = 10 };
    defer table.deinit(testing.allocator);
    const Try = struct {
        fn admit(cat: *const Cat, arena: std.mem.Allocator, t: ?*replay.Table, now: i64, query: []const u8) ![]const u8 {
            const got = try cat.admit(arena, &.{
                .url = try std.mem.concat(arena, u8, &.{ "https://h.test/a?", query }),
                .method = "GET",
                .fields = &.{},
                .ip = try .parse("192.0.2.7"),
                .now = now,
                .used = if (t) |x| .{ .table = x, .gpa = testing.allocator, .io = testing.io } else null,
            });
            return if (got.result == .accept) "yes" else try got.result.deny.text(arena);
        }
    };
    for ([_]struct { i64, []const []const u8, []const u8 }{
        // 0: as often as it likes, also with the id of one that may not.
        .{ 5, &.{ "CAT=", any }, "yes" },
        .{ 5, &.{ "CAT=", any }, "yes" },
        // Refused for something else, it is not used up.
        .{ 9, &.{ "CAT=", once }, "cat_claim.exp" },
        .{ 5, &.{ "CAT=", once }, "yes" },
        .{ 5, &.{ "CAT=", once }, "cat_replay" },
        // However it is written.
        .{ 5, &.{ "CAT=", once, "=" }, "cat_replay" },
        .{ 5, &.{ "CAT=", any }, "yes" },
        // One used does not stand in the way of one that is not.
        .{ 5, &.{ "CAT=", once, "&CAT=", other }, "yes" },
        .{ 5, &.{ "CAT=", once, "&CAT=", other }, "cat_replay" },
        .{ 5, &.{ "CAT=", nameless }, "yes" },
        .{ 5, &.{ "CAT=", nameless }, "cat_replay" },
    }) |x| try testing.expectEqualStrings(x[2], try Try.admit(&c, a, &table, x[0], try std.mem.concat(a, u8, x[1])));
    for (0..2) |_| try testing.expectEqualStrings("yes", try Try.admit(&c, a, null, 5, try std.mem.concat(a, u8, &.{ "CAT=", once })));
}

test "a 401's challenge" {
    var f: Files = try .init();
    defer f.deinit();
    const a = f.arena.allocator();
    var why: []const u8 = "";
    const issuers = ".issuers = .{.{ .iss = \"i\", .keys = .{.{ .alg = .hs256, .secret_file = \"@secret\" }} }} }";
    var on = try f.parse(.zon, ".{ .authorization = true, " ++ issuers, &why);
    defer on.deinit();
    var off = try f.parse(.zon, ".{ " ++ issuers, &why);
    defer off.deinit();
    const algs = " algs=\"ES256 PS256\"";
    const expired = try testToken(a, "\xa1\x04\x01"); // exp: 1
    const bound = try testToken(a, "\xa1\x08\xa1\x19\x01\x43\x58\x20" ++ "0123456789abcdef0123456789abcdef");
    const free = try testToken(a, "\xa0");
    for ([_]struct { []const u8, []const u8, []const u8, ?[]const u8 }{
        .{ "", "", "cat_missing", "Bearer, DPoP" ++ algs },
        .{ "Bearer ", expired, "cat_claim.exp", "Bearer error=\"invalid_token\", DPoP" ++ algs },
        .{ "DPoP ", expired, "cat_claim.exp", "Bearer, DPoP error=\"invalid_token\"," ++ algs },
        .{ "DPoP ", bound, "cat_proof.missing", "Bearer, DPoP error=\"invalid_dpop_proof\"," ++ algs },
        .{ "DPoP ", free, "cat_proof.unbound", "Bearer, DPoP error=\"invalid_token\"," ++ algs },
        .{ "Bearer ", bound, "cat_proof.bearer", "Bearer error=\"invalid_token\", DPoP" ++ algs },
        .{ "Bearer ", free, "", null },
    }) |x| {
        const line = try std.mem.concat(a, u8, &.{ x[0], x[1] });
        const r: Request = .{ .url = "https://h.test/a", .method = "GET", .fields = if (line.len == 0) &.{} else &.{.{ .name = "Authorization", .value = line }}, .ip = try .parse("192.0.2.7"), .now = 5 };
        const got = try on.admit(a, &r);
        if (x[3]) |want| {
            try testing.expectEqualStrings(x[2], try got.result.deny.text(a));
            try testing.expectEqualStrings(want, got.challenge.?);
        } else try testing.expect(got.result == .accept and got.challenge == null);
        // Where the field is not for burrow, there is no token in it.
        const passed = try off.admit(a, &r);
        try testing.expectEqualStrings("cat_missing", try passed.result.deny.text(a));
        try testing.expectEqual(null, passed.challenge);
        try testing.expectEqual(r.fields.len, passed.fields.len);
    }
    // A path no token is good for.
    const dots: Request = .{ .url = "https://h.test/a/../b", .method = "GET", .fields = &.{.{ .name = "Authorization", .value = try std.mem.concat(a, u8, &.{ "Bearer ", free }) }}, .ip = try .parse("192.0.2.7"), .now = 5 };
    try testing.expectEqual(null, (try on.admit(a, &dots)).challenge);
}

test markPrivate {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const H = std.http.Header;
    const cases = [_][2][]const H{
        .{ &.{}, &.{.{ .name = "Cache-Control", .value = "private" }} },
        .{ &.{.{ .name = "cache-control", .value = "max-age=60" }}, &.{.{ .name = "cache-control", .value = "max-age=60, private" }} },
        .{ &.{.{ .name = "Cache-Control", .value = "Private, max-age=60" }}, &.{.{ .name = "Cache-Control", .value = "Private, max-age=60" }} },
        .{ &.{.{ .name = "Cache-Control", .value = "" }}, &.{.{ .name = "Cache-Control", .value = "private" }} },
        // Malformed: another cache may not take it for private.
        .{ &.{.{ .name = "Cache-Control", .value = "private; x" }}, &.{.{ .name = "Cache-Control", .value = "private; x, private" }} },
        // Of one field alone, and the word in another's argument.
        .{ &.{.{ .name = "Cache-Control", .value = "private=\"x, private\"" }}, &.{.{ .name = "Cache-Control", .value = "private=\"x, private\", private" }} },
        .{ &.{ .{ .name = "Cache-Control", .value = "max-age=60" }, .{ .name = "Cache-Control", .value = "private" } }, &.{ .{ .name = "Cache-Control", .value = "max-age=60" }, .{ .name = "Cache-Control", .value = "private" } } },
        .{ &.{.{ .name = "CDN-Cache-Control", .value = "max-age=9" }}, &.{ .{ .name = "CDN-Cache-Control", .value = "max-age=9, private" }, .{ .name = "Cache-Control", .value = "private" } } },
    };
    for (cases) |c| try testing.expectEqualDeep(c[1], try markPrivate(a, c[0]));
}

test "the cat file, ZON or JSON, and what is wrong with one" {
    var f: Files = try .init();
    defer f.deinit();
    var why: []const u8 = "";
    var zon = try f.parse(.zon, all_keys, &why);
    defer zon.deinit();
    var json = try f.parse(.json,
        \\{
        \\  "issuers": [
        \\    {
        \\      "iss": "https://portal.example.com",
        \\      "keys": [
        \\        { "kid": "ec", "alg": "es256", "public_key_file": "@ec.pem" },
        \\        { "kid": "rsa", "alg": "ps256", "public_key_file": "@rsa.pem" }
        \\      ]
        \\    },
        \\    { "iss": "https://other.example.com", "keys": [{ "alg": "hs256", "secret_file": "@secret" }] }
        \\  ],
        \\  "audience": ["cdn.example.com"]
        \\}
    , &why);
    defer json.deinit();
    try testing.expectEqualDeep(zon.audience, json.audience);
    try testing.expectEqual(3, json.keys.len);
    for (zon.keys, json.keys) |x, y| {
        try testing.expectEqualStrings(x.iss, y.iss);
        try testing.expectEqualStrings(x.kid, y.kid);
        try testing.expectEqual(std.meta.activeTag(x.key), std.meta.activeTag(y.key));
    }
    try testing.expectEqualStrings(zon.keys[2].key.hs256, json.keys[2].key.hs256);

    for ([_][2][]const u8{
        .{ ".{}", "no issuers" },
        .{ ".{ .issuers = .{.{ .iss = \"i\" }} }", "no keys" },
        .{ ".{ .issuers = .{.{ .iss = \"\", .keys = .{.{ .alg = .es256, .public_key_file = \"@ec.pem\" }} }} }", "no iss" },
        .{ ".{ .issuers = .{.{ .iss = \"i\", .keys = .{.{ .alg = .es256, .public_key_file = \"@none\" }} }} }", "FileNotFound" },
        .{ ".{ .issuers = .{.{ .iss = \"i\", .keys = .{.{ .alg = .es256, .public_key_file = \"@rsa.pem\" }} }} }", "P-256" },
        .{ ".{ .issuers = .{.{ .iss = \"i\", .keys = .{.{ .alg = .es256, .public_key_file = \"@k1.pem\" }} }} }", "P-256" },
        .{ ".{ .issuers = .{.{ .iss = \"i\", .keys = .{.{ .alg = .es256, .secret_file = \"@secret\" }} }} }", "public_key_file" },
        .{ ".{ .issuers = .{.{ .iss = \"i\", .keys = .{.{ .alg = .hs256, .public_key_file = \"@ec.pem\" }} }} }", "secret_file" },
        .{ ".{ .issuers = .{.{ .iss = \"i\", .keys = .{.{ .alg = .hs256, .secret_file = \"@short\" }} }} }", "32 bytes" },
        .{ ".{ .issuers = .{.{ .iss = \"i\", .keys = .{.{ .alg = .hs256, .secret_file = \"@other\" }} }} }", "base64" },
        .{ ".{ .issuers = .{.{ .iss = \"i\", .keys = .{ .{ .kid = \"a\", .alg = .es256, .public_key_file = \"@ec.pem\" }, .{ .kid = \"a\", .alg = .ps256, .public_key_file = \"@rsa.pem\" } } }} }", "two keys" },
        .{ ".{ .issuers = .{.{ .iss = \"i\", .keys = .{.{ .alg = .es256, .public_key_file = \"@ec.pem\" }} }}, .asn_db = \"@none\" }", "asn_db" },
        .{ ".{ .issuers = .{.{ .iss = \"i\", .keys = .{.{ .alg = .es256, .public_key_file = \"@ec.pem\" }} }}, .geo_db = \"@none\" }", "geo_db" },
        .{ ".{ .issuers = .{.{ .iss = \"i\", .keys = .{.{ .alg = .es256, .public_key_file = \"@ec.pem\" }} }}, .name = \"\" }", "name is empty" },
        .{ ".{ .issuers = .{.{ .iss = \"i\", .keys = .{.{ .alg = .es256, .public_key_file = \"@ec.pem\" }} }}, .cookie = \"a=b\" }", "cookie may" },
        .{ ".{ .issuer = 1 }", "issuer" },
    }) |x| {
        why = "";
        try testing.expectError(error.InvalidRules, f.parse(.zon, x[0], &why));
        if (std.mem.indexOf(u8, why, x[1]) == null or std.mem.indexOf(u8, why, "c2VzYW1l") != null) {
            std.debug.print("{s}: {s}\n", .{ x[0], why });
            return error.TestUnexpectedResult;
        }
    }
}
