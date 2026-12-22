//! COSE (RFC 9052), the part a Common Access Token needs: one signature
//! (COSE_Sign1) or MAC (COSE_Mac0) over a payload, checked with a key
//! burrow was given. The key decides the algorithm, never the message: a
//! message that names another is refused.

const std = @import("std");
const cast = @import("cast").cast;
const cbor = @import("cbor.zig");
const Allocator = std.mem.Allocator;

// The system OpenSSL's libcrypto, as src/tls.zig uses libssl.
const EVP_PKEY = opaque {};
const EVP_PKEY_CTX = opaque {};
const EVP_MD_CTX = opaque {};
const EVP_MD = opaque {};
const BIO = opaque {};
const BIGNUM = opaque {};
extern fn BIO_new_mem_buf(buf: [*]const u8, len: c_int) ?*BIO;
extern fn BIO_free(bio: *BIO) c_int;
extern fn PEM_read_bio_PUBKEY(bio: *BIO, x: ?*?*EVP_PKEY, cb: ?*const anyopaque, u: ?*anyopaque) ?*EVP_PKEY;
extern fn PEM_read_bio_PrivateKey(bio: *BIO, x: ?*?*EVP_PKEY, cb: ?*const anyopaque, u: ?*anyopaque) ?*EVP_PKEY;
extern fn EVP_DigestSignInit(ctx: *EVP_MD_CTX, pctx: ?*?*EVP_PKEY_CTX, md: *const EVP_MD, e: ?*anyopaque, key: *EVP_PKEY) c_int;
extern fn EVP_DigestSign(ctx: *EVP_MD_CTX, sig: ?[*]u8, sig_len: *usize, data: [*]const u8, len: usize) c_int;
extern fn d2i_PUBKEY(a: ?*?*EVP_PKEY, in: *[*]const u8, len: c_long) ?*EVP_PKEY;
extern fn EVP_PKEY_get_bn_param(key: *const EVP_PKEY, name: [*:0]const u8, bn: *?*BIGNUM) c_int;
extern fn BN_num_bits(bn: *const BIGNUM) c_int;
extern fn BN_bn2binpad(bn: *const BIGNUM, to: [*]u8, len: c_int) c_int;
extern fn BN_free(bn: *BIGNUM) void;
extern fn EVP_PKEY_free(key: *EVP_PKEY) void;
extern fn EVP_PKEY_is_a(key: *const EVP_PKEY, name: [*:0]const u8) c_int;
extern fn EVP_PKEY_get_bits(key: *const EVP_PKEY) c_int;
extern fn EVP_PKEY_get_group_name(key: *const EVP_PKEY, name: [*]u8, size: usize, len: *usize) c_int;
extern fn EVP_MD_CTX_new() ?*EVP_MD_CTX;
extern fn EVP_MD_CTX_free(ctx: *EVP_MD_CTX) void;
extern fn EVP_sha256() *const EVP_MD;
extern fn EVP_DigestVerifyInit(ctx: *EVP_MD_CTX, pctx: ?*?*EVP_PKEY_CTX, md: *const EVP_MD, e: ?*anyopaque, key: *EVP_PKEY) c_int;
extern fn EVP_DigestVerify(ctx: *EVP_MD_CTX, sig: [*]const u8, sig_len: usize, data: [*]const u8, len: usize) c_int;
extern fn EVP_PKEY_CTX_set_rsa_padding(ctx: *EVP_PKEY_CTX, pad: c_int) c_int;
extern fn EVP_PKEY_CTX_set_rsa_pss_saltlen(ctx: *EVP_PKEY_CTX, len: c_int) c_int;
extern fn EVP_PKEY_CTX_set_rsa_mgf1_md(ctx: *EVP_PKEY_CTX, md: *const EVP_MD) c_int;
extern fn ERR_clear_error() void;
const RSA_PKCS1_PSS_PADDING = 6;

/// The three CTA-5007-B §4.3.1.1.1 requires.
pub const Algorithm = enum {
    /// ECDSA with SHA-256, here on P-256 alone.
    es256,
    /// RSASSA-PSS with SHA-256.
    ps256,
    /// HMAC 256/256.
    hs256,

    /// Its number in COSE (RFC 9053 §2.1, §3.1; RFC 8230 §2).
    pub fn number(a: Algorithm) i64 {
        return switch (a) {
            .es256 => -7,
            .ps256 => -37,
            .hs256 => 5,
        };
    }
};

pub const Key = union(Algorithm) {
    es256: *EVP_PKEY,
    ps256: *EVP_PKEY,
    hs256: []const u8,

    /// A public key in PEM. `why`: what is wrong with it.
    pub fn fromPem(alg: Algorithm, pem: []const u8, why: *[]const u8) error{InvalidKey}!Key {
        why.* = "not a public key in PEM";
        return read(alg, pem, why, PEM_read_bio_PUBKEY);
    }

    /// A private key in PEM, to `sign` with.
    pub fn fromPrivatePem(alg: Algorithm, pem: []const u8, why: *[]const u8) error{InvalidKey}!Key {
        why.* = "not a private key in PEM";
        return read(alg, pem, why, PEM_read_bio_PrivateKey);
    }

    fn read(alg: Algorithm, pem: []const u8, why: *[]const u8, comptime reader: anytype) error{InvalidKey}!Key {
        defer ERR_clear_error();
        const bio = BIO_new_mem_buf(pem.ptr, std.math.cast(c_int, pem.len) orelse return error.InvalidKey) orelse return error.InvalidKey;
        defer _ = BIO_free(bio);
        return checked(alg, reader(bio, null, null, null) orelse return error.InvalidKey, why);
    }

    /// A public key in DER.
    pub fn fromDer(alg: Algorithm, der: []const u8) error{InvalidKey}!Key {
        defer ERR_clear_error();
        var at = der.ptr;
        var why: []const u8 = "";
        return checked(alg, d2i_PUBKEY(null, &at, cast(c_long, der.len)) orelse return error.InvalidKey, &why);
    }

    /// `key`, if it is one for `alg`; else it is freed.
    fn checked(alg: Algorithm, key: *EVP_PKEY, why: *[]const u8) error{InvalidKey}!Key {
        errdefer EVP_PKEY_free(key);
        switch (alg) {
            .es256 => {
                why.* = "es256 takes a key on the curve P-256";
                if (EVP_PKEY_is_a(key, "EC") != 1) return error.InvalidKey;
                var name: [64]u8 = undefined;
                var len: usize = 0;
                if (EVP_PKEY_get_group_name(key, &name, name.len, &len) != 1) return error.InvalidKey;
                if (!std.mem.eql(u8, name[0..len], "prime256v1")) return error.InvalidKey;
                return .{ .es256 = key };
            },
            .ps256 => {
                // RFC 8230 §6.1: at least 2048 bits; and a limit to what
                // each request may cost.
                why.* = "ps256 takes an RSA key of 2048 to 8192 bits";
                if (EVP_PKEY_is_a(key, "RSA") != 1) return error.InvalidKey;
                const bits = EVP_PKEY_get_bits(key);
                if (bits < 2048 or 8192 < bits) return error.InvalidKey;
                return .{ .ps256 = key };
            },
            .hs256 => {
                why.* = "hs256 takes a secret, not a public key";
                return error.InvalidKey;
            },
        }
    }

    /// Whether `sig` is its signature of `text`: for ES256, r and s, 32
    /// bytes each (RFC 9053 §2.1, RFC 7518 §3.4).
    pub fn verify(k: Key, sig: []const u8, text: []const u8) bool {
        switch (k) {
            .hs256 => |secret| {
                const Hmac = std.crypto.auth.hmac.sha2.HmacSha256;
                if (sig.len != Hmac.mac_length) return false;
                var want: [Hmac.mac_length]u8 = undefined;
                Hmac.create(&want, text, secret);
                return std.crypto.timing_safe.eql([Hmac.mac_length]u8, sig[0..Hmac.mac_length].*, want);
            },
            .es256 => |pkey| {
                // OpenSSL takes them as DER.
                if (sig.len != 64) return false;
                var buf: [72]u8 = undefined;
                return publicVerify(pkey, derSignature(&buf, sig[0..64]), text, false);
            },
            .ps256 => |pkey| return publicVerify(pkey, sig, text, true),
        }
    }

    /// What `verify` takes; `k` is a private key, or a secret.
    pub fn sign(k: Key, arena: Allocator, text: []const u8) error{ OutOfMemory, SigningFailed }![]const u8 {
        switch (k) {
            .hs256 => |secret| {
                const Hmac = std.crypto.auth.hmac.sha2.HmacSha256;
                const out = try arena.create([Hmac.mac_length]u8);
                Hmac.create(out, text, secret);
                return out;
            },
            .es256 => |pkey| return rawSignature(arena, try privateSign(arena, pkey, text, false)),
            .ps256 => |pkey| return privateSign(arena, pkey, text, true),
        }
    }

    /// One of the numbers a public key is made of, by OpenSSL's name for
    /// it, in `least` bytes or as many as it takes.
    pub fn number(k: Key, arena: Allocator, name: [*:0]const u8, least: usize) error{ OutOfMemory, InvalidKey }![]const u8 {
        defer ERR_clear_error();
        const pkey = switch (k) {
            .es256, .ps256 => |p| p,
            .hs256 => return error.InvalidKey,
        };
        var bn: ?*BIGNUM = null;
        if (EVP_PKEY_get_bn_param(pkey, name, &bn) != 1) return error.InvalidKey;
        defer BN_free(bn.?);
        const out = try arena.alloc(u8, @max(least, cast(usize, @divFloor(BN_num_bits(bn.?) + 7, 8))));
        if (BN_bn2binpad(bn.?, out.ptr, cast(c_int, out.len)) < 0) return error.InvalidKey;
        return out;
    }

    pub fn deinit(k: Key) void {
        switch (k) {
            .es256, .ps256 => |p| EVP_PKEY_free(p),
            .hs256 => {},
        }
    }
};

pub const Error = error{
    /// Not a COSE message as RFC 9052 has them.
    Malformed,
    /// One burrow does not take: encrypted, signed by several, or with a
    /// header parameter it must understand and does not.
    Unsupported,
    OutOfMemory,
};

pub const Message = struct {
    /// Null: not tagged, so it is what the key is for (RFC 8392 §7.2).
    kind: ?enum { sign1, mac0 },
    protected: []const u8,
    alg: ?i64,
    kid: ?[]const u8,
    payload: []const u8,
    signature: []const u8,

    /// Whether `key` made its signature.
    pub fn verify(m: *const Message, arena: Allocator, key: Key) error{OutOfMemory}!bool {
        if (m.alg) |alg| if (alg != std.meta.activeTag(key).number()) return false;
        if (m.kind) |kind| if ((kind == .mac0) != (key == .hs256)) return false;
        return key.verify(m.signature, try signedText(arena, key, m.protected, m.payload));
    }
};

/// RFC 9052 §4.4, §6.3: what a signature or a MAC is of.
fn signedText(arena: Allocator, key: Key, protected: []const u8, payload: []const u8) error{OutOfMemory}![]const u8 {
    var text: std.ArrayList(u8) = .empty;
    try cbor.encode(arena, &text, .{ .array = &.{
        .{ .text = if (key == .hs256) "MAC0" else "Signature1" },
        .{ .bytes = protected },
        .{ .bytes = "" },
        .{ .bytes = payload },
    } });
    return text.items;
}

/// `payload` signed with `key`, as a message `parse` takes: its algorithm
/// and, unless it is "", `kid` in the protected header.
pub fn sign(arena: Allocator, key: Key, kid: []const u8, payload: []const u8) error{ OutOfMemory, SigningFailed }![]const u8 {
    const alg: cbor.Value.Pair = .{ .key = .{ .uint = 1 }, .value = .ofInt(std.meta.activeTag(key).number()) };
    const id: cbor.Value.Pair = .{ .key = .{ .uint = 4 }, .value = .{ .bytes = kid } };
    var protected: std.ArrayList(u8) = .empty;
    try cbor.encode(arena, &protected, .{ .map = if (kid.len == 0) &.{alg} else &.{ alg, id } });
    const text = try signedText(arena, key, protected.items, payload);
    const signature = try key.sign(arena, text);
    var out: std.ArrayList(u8) = .empty;
    try cbor.encode(arena, &out, .{ .tag = .{ .number = if (key == .hs256) 17 else 18, .value = &.{ .array = &.{
        .{ .bytes = protected.items },
        .{ .map = &.{} },
        .{ .bytes = payload },
        .{ .bytes = signature },
    } } } });
    return out.items;
}

fn privateSign(arena: Allocator, key: *EVP_PKEY, text: []const u8, pss: bool) error{ OutOfMemory, SigningFailed }![]const u8 {
    defer ERR_clear_error();
    const ctx = EVP_MD_CTX_new() orelse return error.OutOfMemory;
    defer EVP_MD_CTX_free(ctx);
    var pctx: ?*EVP_PKEY_CTX = null;
    if (EVP_DigestSignInit(ctx, &pctx, EVP_sha256(), null, key) != 1) return error.SigningFailed;
    if (pss) {
        if (EVP_PKEY_CTX_set_rsa_padding(pctx.?, RSA_PKCS1_PSS_PADDING) != 1) return error.SigningFailed;
        if (EVP_PKEY_CTX_set_rsa_mgf1_md(pctx.?, EVP_sha256()) != 1) return error.SigningFailed;
        if (EVP_PKEY_CTX_set_rsa_pss_saltlen(pctx.?, 32) != 1) return error.SigningFailed;
    }
    const out = try arena.alloc(u8, 1024);
    var len: usize = out.len;
    if (EVP_DigestSign(ctx, out.ptr, &len, text.ptr, text.len) != 1) return error.SigningFailed;
    return out[0..len];
}

/// r and s, 32 bytes each, of a signature in DER.
fn rawSignature(arena: Allocator, der: []const u8) error{ OutOfMemory, SigningFailed }![]const u8 {
    const out = try arena.alloc(u8, 64);
    @memset(out, 0);
    var at: usize = 2;
    for ([_][]u8{ out[0..32], out[32..] }) |half| {
        if (der.len < at + 2 or der[at] != 0x02 or der.len < at + 2 + der[at + 1]) return error.SigningFailed;
        const digits = std.mem.trimStart(u8, der[at + 2 ..][0..der[at + 1]], "\x00");
        if (half.len < digits.len) return error.SigningFailed;
        @memcpy(half[half.len - digits.len ..], digits);
        at += 2 + cast(usize, der[at + 1]);
    }
    return out;
}

fn publicVerify(key: *EVP_PKEY, sig: []const u8, text: []const u8, pss: bool) bool {
    // What OpenSSL leaves on this thread's error queue, a TLS connection
    // served next would take for its own.
    defer ERR_clear_error();
    const ctx = EVP_MD_CTX_new() orelse return false;
    defer EVP_MD_CTX_free(ctx);
    var pctx: ?*EVP_PKEY_CTX = null;
    if (EVP_DigestVerifyInit(ctx, &pctx, EVP_sha256(), null, key) != 1) return false;
    if (pss) {
        // RFC 8230 §2: MGF1 with the same hash, a salt of its length.
        if (EVP_PKEY_CTX_set_rsa_padding(pctx.?, RSA_PKCS1_PSS_PADDING) != 1) return false;
        if (EVP_PKEY_CTX_set_rsa_mgf1_md(pctx.?, EVP_sha256()) != 1) return false;
        if (EVP_PKEY_CTX_set_rsa_pss_saltlen(pctx.?, 32) != 1) return false;
    }
    return EVP_DigestVerify(ctx, sig.ptr, sig.len, text.ptr, text.len) == 1;
}

/// `SEQUENCE { INTEGER r, INTEGER s }`.
fn derSignature(buf: *[72]u8, rs: *const [64]u8) []const u8 {
    var at: usize = 2;
    for ([_][]const u8{ rs[0..32], rs[32..] }) |whole| {
        const n = std.mem.trimStart(u8, whole[0..31], "\x00");
        const digits = whole[31 - n.len ..];
        // A first bit set would make it negative.
        const pad: usize = if (digits[0] < 0x80) 0 else 1;
        buf[at] = 0x02;
        buf[at + 1] = cast(u8, digits.len + pad);
        at += 2;
        if (pad == 1) buf[at] = 0;
        at += pad;
        @memcpy(buf[at..][0..digits.len], digits);
        at += digits.len;
    }
    buf[0] = 0x30;
    buf[1] = cast(u8, at - 2);
    return buf[0..at];
}

/// The message `bytes` are, its signature not looked at yet.
pub fn parse(arena: Allocator, bytes: []const u8) Error!Message {
    var v = cbor.decode(arena, bytes) catch |err| return switch (err) {
        error.InvalidCbor => error.Malformed,
        error.OutOfMemory => error.OutOfMemory,
    };
    // RFC 8392 §7.2: after the tag for a CWT comes one of COSE's.
    const cwt = v == .tag and v.tag.number == 61;
    if (cwt) v = v.tag.value.*;
    if (cwt and v != .tag) return error.Malformed;
    var out: Message = .{ .kind = null, .protected = "", .alg = null, .kid = null, .payload = "", .signature = "" };
    if (v == .tag) {
        out.kind = switch (v.tag.number) {
            17 => .mac0,
            18 => .sign1,
            // Encrypted, or for several recipients.
            16, 96, 97, 98 => return error.Unsupported,
            else => return error.Malformed,
        };
        v = v.tag.value.*;
    }
    if (v != .array or v.array.len != 4) return error.Malformed;
    const p = v.array;
    if (p[0] != .bytes or p[1] != .map or p[2] != .bytes or p[3] != .bytes) return error.Malformed;
    out.payload = p[2].bytes;
    out.signature = p[3].bytes;

    // RFC 9052 §3: no parameters are an empty string, or an empty map in
    // one, which is signed as the empty string (§4.4).
    const protected: cbor.Value = if (p[0].bytes.len == 0) .{ .map = &.{} } else cbor.decode(arena, p[0].bytes) catch |err| return switch (err) {
        error.InvalidCbor => error.Malformed,
        error.OutOfMemory => error.OutOfMemory,
    };
    if (protected != .map) return error.Malformed;
    out.protected = if (protected.map.len == 0) "" else p[0].bytes;
    for ([_]cbor.Value{ protected, p[1] }, 0..) |headers, bucket| for (headers.map) |h| {
        const label = h.key.int() orelse if (h.key == .text) continue else return error.Malformed;
        // §3: a label in both is malformed.
        if (bucket == 1 and protected.get(label) != null) return error.Malformed;
        switch (label) {
            1 => out.alg = h.value.int() orelse if (h.value == .text) return error.Unsupported else return error.Malformed,
            // §3.1: what must be understood, itself protected.
            2 => {
                if (bucket == 1 or h.value != .array or h.value.array.len == 0) return error.Malformed;
                for (h.value.array) |c| switch (c.int() orelse return error.Unsupported) {
                    1, 4 => {},
                    else => return error.Unsupported,
                };
            },
            4 => {
                if (h.value != .bytes) return error.Malformed;
                out.kid = h.value.bytes;
            },
            else => {},
        }
    };
    return out;
}

pub const testdata = @import("cose_testdata.zig");
const testing = std.testing;

fn hex(a: Allocator, text: []const u8) ![]u8 {
    const out = try a.alloc(u8, text.len / 2);
    _ = try std.fmt.hexToBytes(out, text);
    return out;
}

test "RFC 8392's signed token, and others' keys and algorithms" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var why: []const u8 = "";
    const key: Key = try .fromPem(.es256, testdata.rfc8392_public, &why);
    defer key.deinit();
    const bytes = try hex(a, testdata.rfc8392_signed);
    const m = try parse(a, bytes);
    try testing.expectEqual(.sign1, m.kind.?);
    try testing.expectEqualStrings("AsymmetricECDSA256", m.kid.?);
    try testing.expect(try m.verify(a, key));
    // Any byte of what is signed, or of the signature, changed.
    for ([_]usize{ 2, 5, bytes.len - 70, bytes.len - 64, bytes.len - 1 }) |at| {
        const other = try a.dupe(u8, bytes);
        other[at] ^= 1;
        if (parse(a, other)) |changed| try testing.expect(!try changed.verify(a, key)) else |_| {}
    }
    // Untagged, it is what the key is for; with a CWT tag, the same.
    try testing.expect(try (try parse(a, bytes[1..])).verify(a, key));
    try testing.expect(try (try parse(a, try std.mem.concat(a, u8, &.{ "\xd8\x3d", bytes }))).verify(a, key));
    try testing.expectError(error.Malformed, parse(a, try std.mem.concat(a, u8, &.{ "\xd8\x3d", bytes[1..] })));
    // Its MAC examples are HMAC 256/64: not taken, with the key itself.
    const secret = try hex(a, testdata.rfc8392_secret);
    for (testdata.rfc8392_mac64) |t| try testing.expect(!try (try parse(a, try hex(a, t))).verify(a, .{ .hs256 = secret }));
    try testing.expectError(error.Unsupported, parse(a, try hex(a, testdata.rfc8392_encrypted)));
}

test "tokens signed by other software, each key's algorithm only its own" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var why: []const u8 = "";
    const keys = [_]Key{
        try .fromPem(.es256, testdata.es256_public, &why),
        try .fromPem(.ps256, testdata.ps256_public, &why),
        .{ .hs256 = try hex(a, testdata.secret) },
        // What "alg confusion" tries: the public key's bytes as a secret.
        .{ .hs256 = testdata.es256_public },
    };
    defer for (keys) |k| k.deinit();
    for (testdata.signed, 0..) |t, i| {
        const m = try parse(a, try hex(a, t));
        for (keys, 0..) |k, j| try testing.expectEqual(i == j, try m.verify(a, k));
    }
    // Signed well, but not as COSE has it: a 20 byte salt; PKCS #1 v1.5; a
    // DER signature; an algorithm named that is not the key's.
    for (testdata.not_cose) |t| {
        const m = try parse(a, try hex(a, t));
        for (keys) |k| try testing.expect(!try m.verify(a, k));
    }
    // r or s with bytes of zero before it (one token in 256 has one).
    for (testdata.short_rs) |t| try testing.expect(try (try parse(a, try hex(a, t))).verify(a, keys[0]));
}

test "keys that are not for their algorithm" {
    var why: []const u8 = "";
    // secp256k1, the curve of the CTA document's own example key.
    try testing.expectError(error.InvalidKey, Key.fromPem(.es256, testdata.secp256k1_public, &why));
    try testing.expect(std.mem.indexOf(u8, why, "P-256") != null);
    try testing.expectError(error.InvalidKey, Key.fromPem(.es256, testdata.ps256_public, &why));
    try testing.expectError(error.InvalidKey, Key.fromPem(.ps256, testdata.es256_public, &why));
    try testing.expectError(error.InvalidKey, Key.fromPem(.ps256, testdata.rsa1024_public, &why));
    try testing.expectError(error.InvalidKey, Key.fromPem(.hs256, testdata.es256_public, &why));
    try testing.expectError(error.InvalidKey, Key.fromPem(.es256, "", &why));
    try testing.expectError(error.InvalidKey, Key.fromPem(.es256, "-----BEGIN PUBLIC KEY-----\nAAAA\n-----END PUBLIC KEY-----\n", &why));
}

test "messages that are not COSE, or ask for more than burrow has" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const cases = [_]struct { []const u8, ?anyerror }{
        .{ "d28440a0404100", null }, // the least there is
        .{ "d28441a0a0404100", null }, // an empty map, protected
        .{ "d28340a040", error.Malformed },
        .{ "d28440a0f64100", error.Malformed }, // its payload elsewhere
        .{ "d28440404041ff", error.Malformed },
        .{ "d28441ffa0404100", error.Malformed },
        .{ "c18440a0404100", error.Malformed },
        .{ "d8628440a0404100", error.Unsupported }, // COSE_Sign
        .{ "d28443a10126a10126404100", error.Malformed }, // alg in both
        .{ "d28443a10126a1044161404100", null },
        .{ "d28443a10126a1046161404100", error.Malformed }, // kid as text
        .{ "d28446a1028118636161a0404100", error.Malformed },
        .{ "d28445a10281" ++ "1863" ++ "a0404100", error.Unsupported }, // crit: 99
        .{ "d28444a1028101a0404100", null }, // crit: alg
        .{ "d28440a1028101404100", error.Malformed }, // crit, not protected
    };
    for (cases) |c| {
        const got = parse(a, try hex(a, c[0]));
        if (c[1]) |want| testing.expectError(want, got) catch |err| {
            std.debug.print("{s}\n", .{c[0]});
            return err;
        } else _ = got catch |err| {
            std.debug.print("{s}\n", .{c[0]});
            return err;
        };
    }
}
