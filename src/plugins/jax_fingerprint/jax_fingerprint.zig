//! A client's TLS software, named by its ClientHello: JA3 and JA4, as in
//! Apache Traffic Server's jax_fingerprint plugin (Apache License 2.0),
//! which this is ported from. docs/abuse-shield.md.
//!
//! JA3 (github.com/salesforce/ja3) is the MD5 of the hello's version,
//! ciphers, extensions, groups and point formats in the order sent. JA4
//! (github.com/FoxIO-LLC/ja4, BSD 3-Clause) sorts ciphers and extensions
//! first, so a client that shuffles them keeps its fingerprint.
//!
//! Both are of the hello's own bytes (RFC 8446 §4.1.2), not of what
//! OpenSSL says of it: that leaves out extensions OpenSSL does not know.

const std = @import("std");
const cast = @import("cast").cast;

/// Which to compute (`Config.tls_fingerprints`).
pub const Kind = enum { ja3, ja4 };

pub const Wanted = std.EnumSet(Kind);

/// A connection's: null those not asked for, or of a hello that does not
/// parse.
pub const Fingerprints = struct {
    ja3: ?[32]u8 = null,
    ja4: ?[36]u8 = null,

    pub fn of(msg: []const u8, wanted: Wanted) Fingerprints {
        const h = Hello.parse(msg) orelse return .{};
        return .{
            .ja3 = if (wanted.contains(.ja3)) ja3(&h) else null,
            .ja4 = if (wanted.contains(.ja4)) ja4(&h) else null,
        };
    }

    /// The text of `kind`, if the connection has it.
    pub fn text(f: *const Fingerprints, kind: Kind) ?[]const u8 {
        return switch (kind) {
            .ja3 => if (f.ja3) |*x| x else null,
            .ja4 => if (f.ja4) |*x| x else null,
        };
    }
};

const ext_server_name = 0;
const ext_supported_groups = 10;
const ext_point_formats = 11;
const ext_signature_algorithms = 13;
const ext_alpn = 16;
const ext_supported_versions = 43;

/// The parts of a ClientHello fingerprints are made of. Slices of the
/// message.
const Hello = struct {
    version: u16,
    ciphers: Words,
    /// The extensions, whole.
    extensions: []const u8,

    /// `msg`: the handshake message, with its header; null if malformed.
    fn parse(msg: []const u8) ?Hello {
        var r: Cut = .{ .rest = msg };
        const head = r.take(4) orelse return null;
        if (head[0] != 1) return null;
        var b: Cut = .{ .rest = r.take(std.mem.readInt(u24, head[1..4], .big)) orelse return null };
        const version = b.int(u16) orelse return null;
        _ = b.take(32) orelse return null; // random
        _ = b.vector(u8) orelse return null; // session id
        const ciphers = b.vector(u16) orelse return null;
        if (ciphers.len % 2 != 0) return null;
        _ = b.vector(u8) orelse return null; // compression methods
        const extensions = if (b.rest.len == 0) "" else b.vector(u16) orelse return null;
        if (b.rest.len != 0) return null;
        // Each whole, so that `Extensions` need not check.
        var e: Cut = .{ .rest = extensions };
        while (e.rest.len != 0) {
            _ = e.int(u16) orelse return null;
            _ = e.vector(u16) orelse return null;
        }
        return .{ .version = version, .ciphers = .{ .bytes = ciphers }, .extensions = extensions };
    }

    const Extension = struct { type: u16, body: []const u8 };

    const Extensions = struct {
        cut: Cut,

        fn next(it: *Extensions) ?Extension {
            const t = it.cut.int(u16) orelse return null;
            return .{ .type = t, .body = it.cut.vector(u16) orelse return null };
        }
    };

    fn each(h: *const Hello) Extensions {
        return .{ .cut = .{ .rest = h.extensions } };
    }

    fn extension(h: *const Hello, t: u16) ?[]const u8 {
        var it = h.each();
        while (it.next()) |e| if (e.type == t) return e.body;
        return null;
    }
};

/// Bytes read from the front.
const Cut = struct {
    rest: []const u8,

    fn take(c: *Cut, n: usize) ?[]const u8 {
        if (c.rest.len < n) return null;
        defer c.rest = c.rest[n..];
        return c.rest[0..n];
    }

    fn int(c: *Cut, comptime T: type) ?T {
        const b = c.take(@sizeOf(T)) orelse return null;
        return std.mem.readInt(T, b[0..@sizeOf(T)], .big);
    }

    /// Bytes after their length, a `T`.
    fn vector(c: *Cut, comptime T: type) ?[]const u8 {
        return c.take(c.int(T) orelse return null);
    }
};

/// Big-endian 16-bit values, GREASE (RFC 8701) left out; an odd last byte
/// is ignored.
const Words = struct {
    bytes: []const u8,

    fn next(w: *Words) ?u16 {
        while (2 <= w.bytes.len) {
            const v = std.mem.readInt(u16, w.bytes[0..2], .big);
            w.bytes = w.bytes[2..];
            if (!grease(v)) return v;
        }
        return null;
    }
};

/// Values clients send to keep servers tolerant (RFC 8701): 0x0a0a, 0x1a1a
/// ... 0xfafa.
fn grease(v: u16) bool {
    return v & 0x0f0f == 0x0a0a and v >> 8 == v & 0xff;
}

/// What a list extension holds after its length, a `T`; as much as is
/// there, if the length says more.
fn list(comptime T: type, body: ?[]const u8) []const u8 {
    var c: Cut = .{ .rest = body orelse return "" };
    const n = c.int(T) orelse return "";
    return c.rest[0..@min(n, c.rest.len)];
}

const hex = "0123456789abcdef";

fn ja3(h: *const Hello) [32]u8 {
    var md5: std.crypto.hash.Md5 = .init(.{});
    var buf: [8]u8 = undefined;
    md5.update(std.fmt.bufPrint(&buf, "{d}", .{h.version}) catch unreachable);
    md5.update(",");
    decimals(&md5, h.ciphers);
    md5.update(",");
    var it = h.each();
    var first = true;
    while (it.next()) |e| if (!grease(e.type)) {
        decimal(&md5, e.type, first);
        first = false;
    };
    md5.update(",");
    decimals(&md5, .{ .bytes = list(u16, h.extension(ext_supported_groups)) });
    md5.update(",");
    for (list(u8, h.extension(ext_point_formats)), 0..) |b, i| decimal(&md5, b, i == 0);
    var digest: [16]u8 = undefined;
    md5.final(&digest);
    return std.fmt.bytesToHex(digest, .lower);
}

fn decimals(md5: *std.crypto.hash.Md5, words: Words) void {
    var w = words;
    var first = true;
    while (w.next()) |v| {
        decimal(md5, v, first);
        first = false;
    }
}

fn decimal(md5: *std.crypto.hash.Md5, v: u16, first: bool) void {
    var buf: [8]u8 = undefined;
    md5.update(std.fmt.bufPrint(&buf, "{s}{d}", .{ if (first) "" else "-", v }) catch unreachable);
}

fn ja4(h: *const Hello) [36]u8 {
    var out: [36]u8 = undefined;
    out[0] = 't'; // over TCP
    out[1..3].* = versionText(h);
    out[3] = if (h.extension(ext_server_name) != null) 'd' else 'i';

    var ciphers: Sorted = .{};
    var w = h.ciphers;
    while (w.next()) |v| ciphers.add(v);
    var extensions: Sorted = .{};
    var count: usize = 0;
    var it = h.each();
    while (it.next()) |e| if (!grease(e.type)) {
        count += 1;
        // In the count, but not the hash: they are the site's, not the
        // client's.
        if (e.type != ext_server_name and e.type != ext_alpn) extensions.add(e.type);
    };
    out[4..6].* = twoDigits(ciphers.n);
    out[6..8].* = twoDigits(count);
    out[8..10].* = alpnText(h);

    out[10] = '_';
    out[11..23].* = ciphers.hash("");
    out[23] = '_';
    // The signature algorithms as sent, after the extensions.
    out[24..36].* = extensions.hash(list(u16, h.extension(ext_signature_algorithms)));
    return out;
}

/// The highest version offered: supported_versions', or the hello's own.
fn versionText(h: *const Hello) [2]u8 {
    var v = h.version;
    if (h.extension(ext_supported_versions)) |body| {
        // Malformed (shorter than it says): the hello's own, as ATS does.
        if (body.len != 0 and body[0] < body.len) {
            var w: Words = .{ .bytes = list(u8, body) };
            v = 0;
            while (w.next()) |x| v = @max(v, x);
        }
    }
    return switch (v) {
        0x0304 => "13",
        0x0303 => "12",
        0x0302 => "11",
        0x0301 => "10",
        0x0300 => "s3",
        else => "00",
    }.*;
}

/// The first and last characters of the first protocol ALPN offers; of its
/// hexadecimal, if either is not a letter or digit; "00" without one.
fn alpnText(h: *const Hello) [2]u8 {
    var c: Cut = .{ .rest = list(u16, h.extension(ext_alpn)) };
    const p = c.vector(u8) orelse return "00".*;
    if (p.len == 0) return "00".*;
    const a = p[0];
    const z = p[p.len - 1];
    if (std.ascii.isAlphanumeric(a) and std.ascii.isAlphanumeric(z)) return .{ a, z };
    return .{ hex[a >> 4], hex[z & 0xf] };
}

fn twoDigits(n: usize) [2]u8 {
    const m: u8 = @intCast(@min(n, 99));
    return .{ '0' + m / 10, '0' + m % 10 };
}

/// Values to hash in order. A real client sends tens; past `max`, which
/// only a hello made to be odd reaches, the rest is left out.
const Sorted = struct {
    all: [max]u16 = undefined,
    n: usize = 0,

    const max = 512;

    fn add(s: *Sorted, v: u16) void {
        if (s.n == max) return;
        s.all[s.n] = v;
        s.n += 1;
    }

    /// The first 12 digits of the SHA-256 of the values, four hexadecimal
    /// digits each, separated by commas; then, after an underscore,
    /// `tail`'s, as they come. Zeros when there are none at all.
    fn hash(s: *Sorted, tail: []const u8) [12]u8 {
        std.mem.sort(u16, s.all[0..s.n], {}, std.sort.asc(u16));
        var sha: std.crypto.hash.sha2.Sha256 = .init(.{});
        for (s.all[0..s.n], 0..) |v, i| word(&sha, if (i == 0) "" else ",", v);
        var w: Words = .{ .bytes = tail };
        var any = false;
        while (w.next()) |v| {
            word(&sha, if (any) "," else "_", v);
            any = true;
        }
        if (s.n == 0 and !any) return @splat('0');
        const digest = sha.finalResult();
        return std.fmt.bytesToHex(digest[0..6].*, .lower);
    }

    fn word(sha: *std.crypto.hash.sha2.Sha256, before: []const u8, v: u16) void {
        sha.update(before);
        sha.update(&.{ hex[v >> 12], hex[v >> 8 & 0xf], hex[v >> 4 & 0xf], hex[v & 0xf] });
    }
};

const testing = std.testing;

const TestExt = struct { u16, []const u8 };

/// A ClientHello message; `buf` holds it.
fn testHello(buf: []u8, version: u16, ciphers: []const u16, extensions: []const TestExt) []const u8 {
    var w: std.Io.Writer = .fixed(buf);
    testWrite(&w, version, ciphers, extensions) catch unreachable;
    const msg = w.buffered();
    std.mem.writeInt(u24, msg[1..4], @intCast(msg.len - 4), .big);
    return msg;
}

fn testWrite(w: *std.Io.Writer, version: u16, ciphers: []const u16, extensions: []const TestExt) !void {
    try w.writeAll(&.{ 1, 0, 0, 0 });
    try w.writeInt(u16, version, .big);
    try w.splatByteAll(7, 32);
    try w.writeAll(&.{ 2, 9, 9 });
    try w.writeInt(u16, cast(u16, 2 * ciphers.len), .big);
    for (ciphers) |c| try w.writeInt(u16, c, .big);
    try w.writeAll(&.{ 1, 0 });
    var n: usize = 0;
    for (extensions) |e| n += 4 + e[1].len;
    try w.writeInt(u16, cast(u16, n), .big);
    for (extensions) |e| {
        try w.writeInt(u16, e[0], .big);
        try w.writeInt(u16, cast(u16, e[1].len), .big);
        try w.writeAll(e[1]);
    }
}

/// Chrome's, as in ATS's tests (chrome_client_hello.py): with GREASE, and
/// ALPS (0x4469), an extension OpenSSL does not know.
const chrome_ciphers = [_]u16{ 0x0a0a, 0x1301, 0x1302, 0x1303, 0xc02b, 0xc02f, 0xc02c, 0xc030, 0xcca9, 0xcca8, 0xc013, 0xc014, 0x009c, 0x009d, 0x002f, 0x0035 };
const chrome_extensions = [_]TestExt{
    .{ 0x2a2a, "" },
    .{ 0x0000, "\x00\x12\x00\x00\x0fjax.server.test" },
    .{ 0x0017, "" },
    .{ 0xff01, "\x00" },
    .{ 0x000a, "\x00\x08\x1a\x1a\x00\x1d\x00\x17\x00\x18" },
    .{ 0x000b, "\x01\x00" },
    .{ 0x0023, "" },
    .{ 0x0010, "\x00\x0c\x02h2\x08http/1.1" },
    .{ 0x0005, "\x01\x00\x00\x00\x00" },
    .{ 0x000d, "\x00\x10\x04\x03\x08\x04\x04\x01\x05\x03\x08\x05\x05\x01\x08\x06\x06\x01" },
    .{ 0x0012, "" },
    .{ 0x0033, "\x00\x00" },
    .{ 0x002d, "\x01\x01" },
    .{ 0x002b, "\x06\x3a\x3a\x03\x04\x03\x03" },
    .{ 0x001b, "\x02\x00\x02" },
    .{ 0x4469, "\x00\x03\x02h2" },
    .{ 0x9a9a, "\x00" },
    .{ 0x0015, &@as([16]u8, @splat(0)) },
};

test "Chrome's hello: the JA4 Wireshark gives, and JA3" {
    var buf: [1024]u8 = undefined;
    const f: Fingerprints = .of(testHello(&buf, 0x0303, &chrome_ciphers, &chrome_extensions), .full);
    try testing.expectEqualStrings("t13d1516h2_8daaf6152771_e5627efa2ab1", f.text(.ja4).?);
    var md5: [16]u8 = undefined;
    std.crypto.hash.Md5.hash("771,4865-4866-4867-49195-49199-49196-49200-52393-52392-49171-49172-156-157-47-53," ++
        "0-23-65281-10-11-35-16-5-13-18-51-45-43-27-17513-21,29-23-24,0", &md5, .{});
    try testing.expectEqualStrings(&std.fmt.bytesToHex(md5, .lower), f.text(.ja3).?);
}

test "shuffled extensions: another JA3, the same JA4" {
    var buf: [2][1024]u8 = undefined;
    var shuffled = chrome_extensions;
    std.mem.reverse(TestExt, &shuffled);
    const a: Fingerprints = .of(testHello(&buf[0], 0x0303, &chrome_ciphers, &chrome_extensions), .full);
    const b: Fingerprints = .of(testHello(&buf[1], 0x0303, &chrome_ciphers, &shuffled), .full);
    try testing.expectEqualStrings(a.text(.ja4).?, b.text(.ja4).?);
    try testing.expect(!std.mem.eql(u8, a.text(.ja3).?, b.text(.ja3).?));
}

test "only what is asked for" {
    var buf: [1024]u8 = undefined;
    const msg = testHello(&buf, 0x0303, &chrome_ciphers, &chrome_extensions);
    const f: Fingerprints = .of(msg, .initOne(.ja4));
    try testing.expect(f.ja3 == null and f.ja4 != null);
}

test "JA4's readable part: versions, no name, ALPN, counts, nothing to hash" {
    var buf: [2048]u8 = undefined;
    const cases = [_]struct { u16, []const TestExt, []const u8 }{
        .{ 0x0303, &.{}, "t12i010000" },
        .{ 0x0301, &.{}, "t10i010000" },
        .{ 0x0999, &.{}, "t00i010000" },
        // supported_versions before the hello's own, unless malformed.
        .{ 0x0303, &.{.{ 43, "\x02\x03\x02" }}, "t11i010100" },
        .{ 0x0303, &.{.{ 43, "\x09\x03\x04" }}, "t12i010100" },
        .{ 0x0303, &.{.{ 16, "\x00\x05\x04imap" }}, "t12i0101ip" },
        .{ 0x0303, &.{.{ 16, "\x00\x02\x01a" }}, "t12i0101aa" },
        .{ 0x0303, &.{.{ 16, "\x00\x04\x03\xabx\xcd" }}, "t12i0101ad" },
        .{ 0x0303, &.{.{ 16, "\x00" }}, "t12i010100" },
    };
    for (cases) |c| {
        const f: Fingerprints = .of(testHello(&buf, c[0], &.{0x1301}, c[1]), .full);
        try testing.expectEqualStrings(c[2], f.text(.ja4).?[0..10]);
    }
    const none: Fingerprints = .of(testHello(&buf, 0x0303, &.{0x0a0a}, &.{}), .full);
    try testing.expectEqualStrings("t12i000000_000000000000_000000000000", none.text(.ja4).?);
    var many: [120]u16 = undefined;
    for (&many, 0..) |*m, i| m.* = @intCast(i);
    const f: Fingerprints = .of(testHello(&buf, 0x0303, &many, &.{}), .full);
    try testing.expectEqualStrings("t12i990000", f.text(.ja4).?[0..10]);
}

test "a hello cut anywhere, or with bytes too many, has none" {
    var buf: [1024]u8 = undefined;
    const msg = testHello(&buf, 0x0303, &chrome_ciphers, &chrome_extensions);
    for (0..msg.len) |n| try testing.expect(Hello.parse(msg[0..n]) == null);
    // Cut, with a header that says so: only at the extensions' start is it
    // whole again.
    var copy: [1024]u8 = undefined;
    var whole: usize = 0;
    for (4..msg.len) |n| {
        @memcpy(copy[0..n], msg[0..n]);
        std.mem.writeInt(u24, copy[1..4], @intCast(n - 4), .big);
        if (Hello.parse(copy[0..n]) != null) whole += 1;
    }
    try testing.expectEqual(1, whole);
}

test "any bytes at all: no crash" {
    var prng: std.Random.DefaultPrng = .init(5);
    const r = prng.random();
    var buf: [1024]u8 = undefined;
    for (0..20_000) |_| {
        const msg = testHello(&buf, 0x0303, &chrome_ciphers, &chrome_extensions);
        for (0..1 + r.uintLessThan(usize, 6)) |_| buf[r.uintLessThan(usize, msg.len)] = r.int(u8);
        _ = Fingerprints.of(buf[0..msg.len], .full);
    }
}
