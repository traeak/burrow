//! Common Access Tokens (CTA-5007-B): docs/cat.md. A rule's `cat` file
//! has the issuers it trusts and their keys; `Cat.check` says whether a
//! token lets a request through.

const std = @import("std");
const config = @import("config.zig");
const http = @import("http.zig");
const remap = @import("remap.zig");
const mmdb = @import("mmdb.zig");
pub const cbor = @import("cat/cbor.zig");
pub const cose = @import("cat/cose.zig");
pub const ere = @import("cat/ere.zig");
pub const claims = @import("cat/claims.zig");

test {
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
pub const max_token_len = 8192;
/// Keys of one file: a token with no key id is tried with each.
const max_keys = 32;

/// Why a token does not let a request through; its name is logged.
pub const Reason = enum {
    /// Not a token, or not one burrow takes.
    cat_malformed,
    cat_unsupported,
    /// No key of its id, or none that made its signature.
    cat_key,
    cat_signature,
    /// A claim is not true of the request, or is not well formed.
    cat_claim,
    cat_invalid_claim,
    /// The path has dot segments: what a token is held against would not
    /// be what is asked for.
    cat_path,
};

pub const Result = union(enum) {
    accept: claims.Outcome.Accepted,
    deny: Denied,

    pub const Denied = struct { why: Reason, claim: ?claims.Claim = null };
};

pub const Request = struct {
    /// As the client asked, the token cut out of it.
    url: []const u8,
    method: []const u8,
    fields: []const http.Field,
    ip: remap.Ip,
    now: i64,
};

pub const Cat = struct {
    audience: []const []const u8,
    keys: []const Key,
    asn_db: ?mmdb.Db = null,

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
        const db: ?mmdb.Db = if (f.asn_db.len == 0) null else mmdb.Db.open(try arena.dupeSentinel(u8, f.asn_db, 0)) catch |err|
            return fail(arena, why, "asn_db '{s}': {s}", .{ f.asn_db, @errorName(err) });
        return .{ .audience = f.audience, .keys = keys.items, .asn_db = db };
    }

    pub fn deinit(c: *Cat) void {
        for (c.keys) |k| k.key.deinit();
        if (c.asn_db) |*db| db.close();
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
        if (uri.had_dots) return deny(.cat_path);
        return switch (try claims.evaluate(arena, m.payload, &.{
            .uri = uri,
            .method = r.method,
            .fields = r.fields,
            .ip = r.ip,
            .asn = c.asn(r.ip),
            .now = r.now,
            .issuer = key.iss,
            .audience = c.audience,
        })) {
            .accept => |a| .{ .accept = a },
            .unacceptable => |claim| .{ .deny = .{ .why = .cat_claim, .claim = claim } },
            .invalid => |claim| .{ .deny = .{ .why = .cat_invalid_claim, .claim = claim } },
            .not_claims => deny(.cat_malformed),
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

fn loadKey(arena: std.mem.Allocator, io: std.Io, k: File.KeyFile, why: *[]const u8) Cat.LoadError!cose.Key {
    if (k.alg == .hs256) {
        if (k.secret_file.len == 0 or k.public_key_file.len != 0) return fail(arena, why, "hs256 takes a secret_file", .{});
        const text = std.mem.trim(u8, try read(arena, io, k.secret_file, why), " \t\r\n");
        const secret = try decode(arena, text) orelse return fail(arena, why, "'{s}' is not base64", .{k.secret_file});
        // RFC 2104 §3: shorter than the hash "would decrease the security
        // strength".
        if (secret.len < 32) return fail(arena, why, "'{s}': a secret of at least 32 bytes", .{k.secret_file});
        return .{ .hs256 = secret };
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
