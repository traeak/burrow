//! `burrow -sign-cat`: makes a Common Access Token; `-sign-dpop` and
//! `-dpop-jkt`: a client's side of one bound to its key (docs/cat.md).

const std = @import("std");
const Io = std.Io;
const cli = @import("../../cli.zig");
const remap = @import("../../remap.zig");
const cast = @import("cast").cast;
const cat = @import("cat.zig");
const cbor = cat.cbor;
const cose = cat.cose;
const claims = cat.claims;
const dpop = cat.dpop;
const fatal = cli.fatal;
const Value = cbor.Value;

pub fn signCat(arena: std.mem.Allocator, io: Io, args: []const []const u8) !void {
    if (args.len == 0) fatal("-sign-cat needs a key file; see burrow -h", .{});
    const now = Io.Clock.real.now(io).toSeconds();
    var alg: ?cose.Algorithm = null;
    var kid: []const u8 = "";
    var b: Builder = .{ .arena = arena, .expires = now + 300 };
    var has_id = false;
    var replays = false;
    var i: usize = 1;
    while (i < args.len) : (i += 2) {
        const a = args[i];
        if (i + 1 == args.len) fatal("unknown argument '{s}', or it needs a value; see burrow -h", .{a});
        const v = args[i + 1];
        if (std.mem.eql(u8, a, "-alg")) {
            alg = std.meta.stringToEnum(cose.Algorithm, v) orelse fatal("bad algorithm '{s}': es256, ps256 or hs256", .{v});
        } else if (std.mem.eql(u8, a, "-kid")) {
            kid = v;
        } else if (std.mem.eql(u8, a, "-iss")) {
            try b.add(.iss, .{ .text = v });
        } else if (std.mem.eql(u8, a, "-sub")) {
            try b.add(.sub, .{ .text = v });
        } else if (std.mem.eql(u8, a, "-aud")) {
            try b.audience.append(arena, .{ .text = v });
        } else if (std.mem.eql(u8, a, "-for")) {
            b.expires = now + cast(i64, std.fmt.parseInt(u32, v, 10) catch fatal("bad number of seconds '{s}'", .{v}));
        } else if (std.mem.eql(u8, a, "-expires")) {
            b.expires = std.fmt.parseInt(u32, v, 10) catch fatal("bad time '{s}': seconds since 1970", .{v});
        } else if (std.mem.eql(u8, a, "-not-before")) {
            try b.add(.nbf, .{ .uint = std.fmt.parseInt(u32, v, 10) catch fatal("bad time '{s}': seconds since 1970", .{v}) });
        } else if (std.mem.eql(u8, a, "-host")) {
            b.host = try std.ascii.allocLowerString(arena, v);
        } else if (std.mem.eql(u8, a, "-path")) {
            b.path = v;
        } else if (std.mem.eql(u8, a, "-method")) {
            try b.methods.append(arena, .{ .text = v });
        } else if (std.mem.eql(u8, a, "-net")) {
            try b.networks.append(arena, try network(arena, v) orelse fatal("bad network '{s}': an address, / and its bits: at most 24 for IPv4 and 56 for IPv6", .{v}));
        } else if (std.mem.eql(u8, a, "-asn")) {
            try b.networks.append(arena, .{ .uint = std.fmt.parseInt(u32, v, 10) catch fatal("bad AS number '{s}'", .{v}) });
        } else if (std.mem.eql(u8, a, "-jkt")) {
            const jkt = try arena.create([32]u8);
            const d = std.base64.url_safe_no_pad.Decoder;
            if ((d.calcSizeForSlice(v) catch 0) != 32) fatal("bad thumbprint '{s}': 32 bytes in base64url", .{v});
            d.decode(jkt, v) catch fatal("bad thumbprint '{s}': 32 bytes in base64url", .{v});
            try b.add(.cnf, .{ .map = try arena.dupe(Value.Pair, &.{.{ .key = .{ .uint = 323 }, .value = .{ .bytes = jkt } }}) });
        } else if (std.mem.eql(u8, a, "-dpop-window")) {
            const seconds: Value = .{ .uint = std.fmt.parseInt(u32, v, 10) catch fatal("bad number of seconds '{s}'", .{v}) };
            try b.add(.catdpop, .{ .map = try arena.dupe(Value.Pair, &.{.{ .key = .{ .uint = 0 }, .value = seconds }}) });
        } else if (std.mem.eql(u8, a, "-id")) {
            try b.add(.cti, .{ .bytes = v });
            has_id = true;
        } else if (std.mem.eql(u8, a, "-replay")) {
            try b.add(.catreplay, .{ .uint = std.fmt.parseInt(u32, v, 10) catch fatal("bad -replay '{s}': 0, 1 or 2", .{v}) });
            replays = true;
        } else if (std.mem.eql(u8, a, "-country")) {
            try b.countries.append(arena, .{ .text = v });
        } else fatal("unknown argument '{s}'; see burrow -h", .{a});
    }
    const kind = alg orelse fatal("-sign-cat needs an -alg: es256, ps256 or hs256", .{});
    var why: []const u8 = "";
    const key: cose.Key = if (kind == .hs256) .{ .hs256 = cat.readSecret(arena, io, args[0], &why) catch |err| switch (err) {
        error.InvalidRules => fatal("{s}", .{why}),
        error.OutOfMemory => return err,
    } } else key: {
        const pem = Io.Dir.cwd().readFileAlloc(io, args[0], arena, .limited(1 << 20)) catch |err| fatal("'{s}': {s}", .{ args[0], @errorName(err) });
        break :key cose.Key.fromPrivatePem(kind, pem, &why) catch fatal("'{s}': {s}", .{ args[0], why });
    };
    defer key.deinit();
    // Two tokens that say the same are one without it.
    if (replays and !has_id) {
        const id = try arena.create([16]u8);
        io.randomSecure(id) catch |err| fatal("no random bytes: {s}", .{@errorName(err)});
        try b.add(.cti, .{ .bytes = id });
    }
    const payload = try b.payload();
    if (try badClaim(arena, payload)) |c| fatal("burrow would not take the token: its {t} is not valid", .{c});
    cli.output(io, try std.mem.concat(arena, u8, &.{ try token(arena, key, kid, payload), "\n" }));
}

/// `burrow -dpop-jkt`: the thumbprint of a client's key, for `-jkt`.
pub fn dpopJkt(arena: std.mem.Allocator, io: Io, args: []const []const u8) !void {
    if (args.len != 1) fatal("-dpop-jkt needs a key file; see burrow -h", .{});
    const key = clientKey(arena, io, args[0]);
    defer key.deinit();
    const public = dpop.Public.of(arena, key) catch |err| fatal("'{s}': {s}", .{ args[0], @errorName(err) });
    var text: [43]u8 = undefined;
    cli.output(io, try std.mem.concat(arena, u8, &.{ std.base64.url_safe_no_pad.Encoder.encode(&text, &public.thumbprint()), "\n" }));
}

/// `burrow -sign-dpop`: a proof for one request, on stdout.
pub fn signDpop(arena: std.mem.Allocator, io: Io, args: []const []const u8) !void {
    if (args.len == 0) fatal("-sign-dpop needs a key file; see burrow -h", .{});
    var id: [12]u8 = undefined;
    io.randomSecure(&id) catch |err| fatal("no random bytes: {s}", .{@errorName(err)});
    var id_text: [16]u8 = undefined;
    var c: dpop.Claims = .{
        .jti = std.base64.url_safe_no_pad.Encoder.encode(&id_text, &id),
        .htm = "GET",
        .htu = "",
        .iat = Io.Clock.real.now(io).toSeconds(),
    };
    var i: usize = 1;
    while (i < args.len) : (i += 2) {
        const a = args[i];
        if (i + 1 == args.len) fatal("unknown argument '{s}', or it needs a value; see burrow -h", .{a});
        const v = args[i + 1];
        if (std.mem.eql(u8, a, "-url")) {
            c.htu = v[0 .. std.mem.indexOfAny(u8, v, "?#") orelse v.len];
        } else if (std.mem.eql(u8, a, "-method")) {
            c.htm = v;
        } else if (std.mem.eql(u8, a, "-token")) {
            c.token = v;
        } else if (std.mem.eql(u8, a, "-at")) {
            c.iat = std.fmt.parseInt(u32, v, 10) catch fatal("bad time '{s}': seconds since 1970", .{v});
        } else fatal("unknown argument '{s}'; see burrow -h", .{a});
    }
    if (c.htu.len == 0) fatal("-sign-dpop needs a -url; see burrow -h", .{});
    const key = clientKey(arena, io, args[0]);
    defer key.deinit();
    const proof = dpop.prove(arena, key, c) catch |err| fatal("'{s}': {s}", .{ args[0], @errorName(err) });
    cli.output(io, try std.mem.concat(arena, u8, &.{ proof, "\n" }));
}

/// The private key in PEM at `path`, of either kind.
fn clientKey(arena: std.mem.Allocator, io: Io, path: []const u8) cose.Key {
    const pem = Io.Dir.cwd().readFileAlloc(io, path, arena, .limited(1 << 20)) catch |err| fatal("'{s}': {s}", .{ path, @errorName(err) });
    var why: []const u8 = "";
    return cose.Key.fromPrivatePem(.es256, pem, &why) catch
        cose.Key.fromPrivatePem(.ps256, pem, &why) catch
        fatal("'{s}': not a private key in PEM, on P-256 or RSA of 2048 to 8192 bits", .{path});
}

/// The text of a token of `payload`.
pub fn token(arena: std.mem.Allocator, key: cose.Key, kid: []const u8, payload: []const u8) ![]const u8 {
    const bytes = try cose.sign(arena, key, kid, payload);
    const e = std.base64.url_safe_no_pad.Encoder;
    return e.encode(try arena.alloc(u8, e.calcSize(bytes.len)), bytes);
}

const Builder = struct {
    arena: std.mem.Allocator,
    expires: i64,
    host: []const u8 = "",
    path: []const u8 = "",
    audience: std.ArrayList(Value) = .empty,
    methods: std.ArrayList(Value) = .empty,
    networks: std.ArrayList(Value) = .empty,
    countries: std.ArrayList(Value) = .empty,
    set: std.ArrayList(Value.Pair) = .empty,

    fn add(b: *Builder, claim: claims.Claim, v: Value) !void {
        for (b.set.items) |p| if (p.key.int() == @backingInt(claim)) fatal("{t} is given twice", .{claim});
        try b.set.append(b.arena, .{ .key = .ofInt(@backingInt(claim)), .value = v });
    }

    fn payload(b: *Builder) ![]const u8 {
        try b.add(.exp, .ofInt(b.expires));
        if (b.audience.items.len != 0) try b.add(.aud, .{ .array = b.audience.items });
        if (b.methods.items.len != 0) try b.add(.catm, .{ .array = b.methods.items });
        if (b.networks.items.len != 0) try b.add(.catnip, .{ .array = b.networks.items });
        if (b.countries.items.len != 0) try b.add(.catgeoiso3166, .{ .array = b.countries.items });
        // The host exactly, and what the path begins with.
        const exact = [_]Value.Pair{.{ .key = .{ .uint = 0 }, .value = .{ .text = b.host } }};
        const prefix = [_]Value.Pair{.{ .key = .{ .uint = 1 }, .value = .{ .text = b.path } }};
        var uri: std.ArrayList(Value.Pair) = .empty;
        if (b.host.len != 0) try uri.append(b.arena, .{ .key = .{ .uint = 1 }, .value = .{ .map = &exact } });
        if (b.path.len != 0) try uri.append(b.arena, .{ .key = .{ .uint = 3 }, .value = .{ .map = &prefix } });
        if (uri.items.len != 0) try b.add(.catu, .{ .map = uri.items });
        var out: std.ArrayList(u8) = .empty;
        try cbor.encode(b.arena, &out, .{ .map = b.set.items });
        return out.items;
    }
};

/// `192.0.2.0/24`, as RFC 9164 has a prefix; null if it is none a token
/// may have.
fn network(arena: std.mem.Allocator, text: []const u8) !?Value {
    const slash = std.mem.indexOfScalar(u8, text, '/') orelse return null;
    const ip = remap.Ip.parse(text[0..slash]) catch return null;
    const bits = std.fmt.parseInt(u8, text[slash + 1 ..], 10) catch return null;
    const v4 = std.mem.indexOfScalar(u8, text, ':') == null;
    const most: u8 = if (v4) 24 else 56;
    if (most < bits) return null;
    const all: []const u8 = if (v4) ip.bytes[12..] else &ip.bytes;
    // Bits past the prefix are not for a token to have.
    var bytes = try arena.dupe(u8, all);
    for (bytes, 0..) |*x, i| {
        const start = i * 8;
        if (bits <= start) x.* = 0 else if (bits < start + 8) x.* &= ~(cast(u8, 0xff) >> @intCast(bits - start));
    }
    while (bytes.len != 0 and bytes[bytes.len - 1] == 0) bytes.len -= 1;
    const parts = try arena.dupe(Value, &.{ .{ .uint = bits }, .{ .bytes = bytes } });
    const in = try arena.create(Value);
    in.* = .{ .array = parts };
    return .{ .tag = .{ .number = if (v4) 52 else 54, .value = in } };
}

/// A claim of `payload` no request could make valid.
fn badClaim(arena: std.mem.Allocator, payload: []const u8) !?claims.Claim {
    const r: claims.Request = .{ .uri = try .parse(arena, "http://h/"), .method = "", .fields = &.{}, .ip = try .parse("127.0.0.1"), .now = 0, .issuer = "" };
    for ((try cbor.decode(arena, payload)).map) |p| {
        var one: std.ArrayList(u8) = .empty;
        try cbor.encode(arena, &one, .{ .map = &.{p} });
        switch (try claims.evaluate(arena, one.items, &r)) {
            .invalid => |c| return c,
            else => {},
        }
    }
    return null;
}

const testing = std.testing;

test "what is signed is what is checked, with each kind of key" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var b: Builder = .{ .arena = a, .expires = 2_000_000_000, .host = "cdn.test", .path = "/vod/" };
    try b.add(.iss, .{ .text = "i" });
    try b.methods.append(a, .{ .text = "GET" });
    try b.networks.append(a, (try network(a, "192.0.2.9/23")).?);
    try b.networks.append(a, (try network(a, "2001:db8::/32")).?);
    const payload = try b.payload();
    try testing.expectEqual(null, try badClaim(a, payload));
    var why: []const u8 = "";
    const td = cose.testdata;
    var ok: cat.Request = .{ .url = "https://cdn.test/vod/1", .method = "GET", .fields = &.{}, .ip = try .parse("192.0.3.1"), .now = 1_999_999_999 };
    for ([_]struct { cose.Key, cose.Key }{
        .{ try .fromPrivatePem(.es256, td.es256_private, &why), try .fromPem(.es256, td.es256_public, &why) },
        .{ try .fromPrivatePem(.ps256, td.ps256_private, &why), try .fromPem(.ps256, td.ps256_public, &why) },
        .{ .{ .hs256 = "0123456789abcdef0123456789abcdef" }, .{ .hs256 = "0123456789abcdef0123456789abcdef" } },
    }) |pair| {
        defer pair[0].deinit();
        defer pair[1].deinit();
        const c: cat.Cat = .{ .audience = &.{}, .keys = &.{.{ .iss = "i", .kid = "k", .key = pair[1] }} };
        // Many times over: r or s is short in some.
        for (0..if (pair[0] == .es256) 600 else 2) |_| {
            const text = try token(a, pair[0], "k", payload);
            try testing.expect(try c.check(a, text, &ok) == .accept);
        }
        const text = try token(a, pair[0], "k", payload);
        var far = ok;
        far.ip = try .parse("192.0.4.1");
        try testing.expectEqual(claims.Claim.catnip, (try c.check(a, text, &far)).deny.claim.?);
        const other = try token(a, pair[0], "j", payload);
        try testing.expectEqual(cat.Reason.cat_key, (try c.check(a, other, &ok)).deny.why);
    }
    for ([_][]const u8{ "192.0.2.0", "192.0.2.0/25", "2001:db8::/57", "x/8", "192.0.2.0/-1" }) |bad| try testing.expectEqual(null, try network(a, bad));
    // A country no one has: said before the token is made.
    var bad: Builder = .{ .arena = a, .expires = 1 };
    try bad.countries.append(a, .{ .text = "usa" });
    try testing.expectEqual(claims.Claim.catgeoiso3166, (try badClaim(a, try bad.payload())).?);
}
