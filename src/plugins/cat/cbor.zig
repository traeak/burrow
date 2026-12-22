//! CBOR (RFC 8949), as Common Access Tokens use it: deterministically
//! encoded (§4.2), but for the order of a map's keys, and anything else
//! refused. What is read may come from anyone: how deep and how large it
//! can be is limited.

const std = @import("std");
const cast = @import("cast").cast;
const Allocator = std.mem.Allocator;

pub const Value = union(enum) {
    uint: u64,
    /// The number -1 - n.
    nint: u64,
    bytes: []const u8,
    text: []const u8,
    array: []const Value,
    map: []const Pair,
    tag: Tag,
    float: f64,
    boolean: bool,
    null,
    undefined,
    simple: u8,

    pub const Pair = struct { key: Value, value: Value };
    pub const Tag = struct { number: u64, value: *const Value };

    /// The integer this is, if it is one an i64 holds.
    pub fn int(v: Value) ?i64 {
        return switch (v) {
            .uint => |n| std.math.cast(i64, n),
            .nint => |n| -1 - (std.math.cast(i64, n) orelse return null),
            else => null,
        };
    }

    /// The value under the integer `key`, of a map.
    pub fn get(v: Value, key: i64) ?Value {
        if (v != .map) return null;
        for (v.map) |p| if (p.key.int() == key) return p.value;
        return null;
    }

    pub fn ofInt(n: i64) Value {
        return if (n < 0) .{ .nint = cast(u64, -1 - n) } else .{ .uint = cast(u64, n) };
    }
};

pub const max_depth = 16;
/// Keys of one map: finding a duplicate compares each with each.
pub const max_pairs = 256;

pub const Error = error{ InvalidCbor, OutOfMemory };

/// The one item `bytes` is. It points into `bytes`.
pub fn decode(arena: Allocator, bytes: []const u8) Error!Value {
    var r: Reader = .{ .bytes = bytes };
    const v = try r.item(arena, 0);
    if (r.at != bytes.len) return error.InvalidCbor;
    return v;
}

const Reader = struct {
    bytes: []const u8,
    at: usize = 0,

    fn take(r: *Reader, n: u64) error{InvalidCbor}![]const u8 {
        if (r.bytes.len - r.at < n) return error.InvalidCbor;
        const out = r.bytes[r.at..][0..cast(usize, n)];
        r.at += out.len;
        return out;
    }

    fn item(r: *Reader, arena: Allocator, depth: u8) Error!Value {
        if (depth == max_depth) return error.InvalidCbor;
        const first = (try r.take(1))[0];
        const info: u5 = @truncate(first);
        const major: u3 = @intCast(first >> 5);
        if (major == 7) return r.simple(info);
        const n = try r.argument(info);
        switch (major) {
            0 => return .{ .uint = n },
            1 => return .{ .nint = n },
            2 => return .{ .bytes = try r.take(n) },
            3 => {
                const t = try r.take(n);
                if (!std.unicode.utf8ValidateSlice(t)) return error.InvalidCbor;
                return .{ .text = t };
            },
            4 => {
                // Each takes a byte at least: no more memory than that.
                if (r.bytes.len - r.at < n) return error.InvalidCbor;
                const out = try arena.alloc(Value, cast(usize, n));
                for (out) |*v| v.* = try r.item(arena, depth + 1);
                return .{ .array = out };
            },
            5 => {
                if (max_pairs < n or (r.bytes.len - r.at) / 2 < n) return error.InvalidCbor;
                const out = try arena.alloc(Value.Pair, cast(usize, n));
                const keys = try arena.alloc([]const u8, out.len);
                for (out, keys, 0..) |*p, *key, i| {
                    const start = r.at;
                    p.key = try r.item(arena, depth + 1);
                    // Equal keys are equal bytes, encoded one way only.
                    key.* = r.bytes[start..r.at];
                    for (keys[0..i]) |k| if (std.mem.eql(u8, k, key.*)) return error.InvalidCbor;
                    p.value = try r.item(arena, depth + 1);
                }
                return .{ .map = out };
            },
            6 => {
                const v = try arena.create(Value);
                v.* = try r.item(arena, depth + 1);
                return .{ .tag = .{ .number = n, .value = v } };
            },
            7 => unreachable,
        }
    }

    /// An item's number, in its shortest form (§4.2.1); of no indefinite
    /// length.
    fn argument(r: *Reader, info: u5) error{InvalidCbor}!u64 {
        if (info < 24) return info;
        const size: u4 = switch (info) {
            24 => 1,
            25 => 2,
            26 => 4,
            27 => 8,
            else => return error.InvalidCbor,
        };
        const n = std.mem.readVarInt(u64, try r.take(size), .big);
        const least: u64 = switch (size) {
            1 => 24,
            2 => 1 << 8,
            4 => 1 << 16,
            else => 1 << 32,
        };
        return if (n < least) error.InvalidCbor else n;
    }

    fn simple(r: *Reader, info: u5) error{InvalidCbor}!Value {
        switch (info) {
            0...19 => return .{ .simple = info },
            20 => return .{ .boolean = false },
            21 => return .{ .boolean = true },
            22 => return .null,
            23 => return .undefined,
            24 => {
                const n = (try r.take(1))[0];
                return if (n < 32) error.InvalidCbor else .{ .simple = n };
            },
            25 => return real(cast(f64, @as(f16, @bitCast(std.mem.readInt(u16, (try r.take(2))[0..2], .big)))), 2),
            26 => return real(cast(f64, @as(f32, @bitCast(std.mem.readInt(u32, (try r.take(4))[0..4], .big)))), 4),
            27 => return real(@bitCast(std.mem.readInt(u64, (try r.take(8))[0..8], .big)), 8),
            else => return error.InvalidCbor,
        }
    }

    /// A float, of `size` bytes: CTA-5007-B §4.5 has a whole number that
    /// 64 bits hold be an integer, and has no NaN or negative zero.
    fn real(v: f64, size: u8) error{InvalidCbor}!Value {
        if (std.math.isNan(v)) return error.InvalidCbor;
        if (@trunc(v) == v and -0x1p64 <= v and v < 0x1p64) return error.InvalidCbor;
        if (size != floatSize(v)) return error.InvalidCbor;
        return .{ .float = v };
    }
};

/// The bytes of the shortest float that is `v`.
fn floatSize(v: f64) u8 {
    if (cast(f64, @as(f16, @floatCast(v))) == v) return 2;
    if (cast(f64, cast(f32, v)) == v) return 4;
    return 8;
}

/// `v`, encoded, after what `out` has.
pub fn encode(arena: Allocator, out: *std.ArrayList(u8), v: Value) error{OutOfMemory}!void {
    switch (v) {
        .uint => |n| try head(arena, out, 0, n),
        .nint => |n| try head(arena, out, 1, n),
        .bytes => |b| {
            try head(arena, out, 2, b.len);
            try out.appendSlice(arena, b);
        },
        .text => |t| {
            try head(arena, out, 3, t.len);
            try out.appendSlice(arena, t);
        },
        .array => |items| {
            try head(arena, out, 4, items.len);
            for (items) |i| try encode(arena, out, i);
        },
        .map => |pairs| {
            try head(arena, out, 5, pairs.len);
            for (pairs) |p| {
                try encode(arena, out, p.key);
                try encode(arena, out, p.value);
            }
        },
        .tag => |t| {
            try head(arena, out, 6, t.number);
            try encode(arena, out, t.value.*);
        },
        .float => |f| switch (floatSize(f)) {
            2 => {
                try out.append(arena, 0xf9);
                try out.appendSlice(arena, &std.mem.toBytes(std.mem.nativeToBig(u16, @bitCast(@as(f16, @floatCast(f))))));
            },
            4 => {
                try out.append(arena, 0xfa);
                try out.appendSlice(arena, &std.mem.toBytes(std.mem.nativeToBig(u32, @bitCast(cast(f32, f)))));
            },
            else => {
                try out.append(arena, 0xfb);
                try out.appendSlice(arena, &std.mem.toBytes(std.mem.nativeToBig(u64, @bitCast(f))));
            },
        },
        .boolean => |b| try out.append(arena, if (b) 0xf5 else 0xf4),
        .null => try out.append(arena, 0xf6),
        .undefined => try out.append(arena, 0xf7),
        .simple => |n| try head(arena, out, 7, n),
    }
}

fn head(arena: Allocator, out: *std.ArrayList(u8), major: u3, n: u64) error{OutOfMemory}!void {
    const top = cast(u8, major) << 5;
    if (n < 24) return out.append(arena, top | cast(u8, n));
    const size: u8, const info: u8 = if (n < 1 << 8) .{ 1, 24 } else if (n < 1 << 16) .{ 2, 25 } else if (n < 1 << 32) .{ 4, 26 } else .{ 8, 27 };
    try out.append(arena, top | info);
    const all = std.mem.toBytes(std.mem.nativeToBig(u64, n));
    try out.appendSlice(arena, all[8 - size ..]);
}

const testing = std.testing;

fn hex(a: Allocator, text: []const u8) ![]u8 {
    const out = try a.alloc(u8, text.len / 2);
    _ = try std.fmt.hexToBytes(out, text);
    return out;
}

test "RFC 8949's examples, read and written" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    // Appendix A, those that are deterministic, and as §4.5 of the CTA's
    // document has numbers.
    const cases = [_]struct { []const u8, Value }{
        .{ "00", .{ .uint = 0 } },
        .{ "17", .{ .uint = 23 } },
        .{ "1818", .{ .uint = 24 } },
        .{ "1903e8", .{ .uint = 1000 } },
        .{ "1a000f4240", .{ .uint = 1000000 } },
        .{ "1bffffffffffffffff", .{ .uint = 18446744073709551615 } },
        .{ "3bffffffffffffffff", .{ .nint = 18446744073709551615 } },
        .{ "20", .{ .nint = 0 } },
        .{ "3863", .{ .nint = 99 } },
        .{ "f93e00", .{ .float = 1.5 } },
        .{ "fb3ff199999999999a", .{ .float = 1.1 } },
        .{ "f90001", .{ .float = 5.960464477539063e-8 } },
        .{ "f97c00", .{ .float = std.math.inf(f64) } },
        .{ "fa7f7fffff", .{ .float = 3.4028234663852886e+38 } },
        .{ "f4", .{ .boolean = false } },
        .{ "f5", .{ .boolean = true } },
        .{ "f6", .null },
        .{ "f7", .undefined },
        .{ "f0", .{ .simple = 16 } },
        .{ "f8ff", .{ .simple = 255 } },
        .{ "c11a514b67b0", .{ .tag = .{ .number = 1, .value = &.{ .uint = 1363896240 } } } },
        .{ "4401020304", .{ .bytes = "\x01\x02\x03\x04" } },
        .{ "62c3bc", .{ .text = "ü" } },
        .{ "80", .{ .array = &.{} } },
        .{ "8301820203820405", .{ .array = &.{ .{ .uint = 1 }, .{ .array = &.{ .{ .uint = 2 }, .{ .uint = 3 } } }, .{ .array = &.{ .{ .uint = 4 }, .{ .uint = 5 } } } } } },
        .{ "a201020304", .{ .map = &.{ .{ .key = .{ .uint = 1 }, .value = .{ .uint = 2 } }, .{ .key = .{ .uint = 3 }, .value = .{ .uint = 4 } } } } },
        // Keys in another order are for the issuer to choose.
        .{ "a203040102", .{ .map = &.{ .{ .key = .{ .uint = 3 }, .value = .{ .uint = 4 } }, .{ .key = .{ .uint = 1 }, .value = .{ .uint = 2 } } } } },
    };
    for (cases) |c| {
        const bytes = try hex(a, c[0]);
        try testing.expectEqualDeep(c[1], try decode(a, bytes));
        var out: std.ArrayList(u8) = .empty;
        try encode(a, &out, c[1]);
        try testing.expectEqualSlices(u8, bytes, out.items);
    }
}

test "what is not deterministic, not whole, or too much" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const bad = [_][]const u8{
        "", // nothing
        "0000", // more than one
        "18", "1817", "190017", "1a00000017", "1b0000000000000017", // cut short; longer than need be
        "1c", "1f", "5f42010243030405ff", "9fff", "bfff", "ff", // reserved, and indefinite lengths
        "4401", "62c328", "61", // short of bytes; not UTF-8
        "9bffffffffffffffff", "bbffffffffffffffff", "5bffffffffffffffff", "81", "a101", // lengths with nothing behind them
        "a201020103", "a2616101616102", // a key twice
        "f90000", "f98000", "f93c00", "fb3ff0000000000000", "fa47c35000", // whole numbers as floats, and -0
        "f97e00", "fb7ff8000000000000", "fa3fc00000", "fb3ff8000000000000", // NaN; 1.5 at length
        "f818",   "f800",
        "8181818181818181818181818181818101", // 16 deep, and what is in it
    };
    for (bad) |t| testing.expectError(error.InvalidCbor, decode(a, try hex(a, t))) catch |err| {
        std.debug.print("{s} was taken\n", .{t});
        return err;
    };
    // Controls: 15 deep, and 256 keys; 257 are too many.
    _ = try decode(a, try hex(a, "81818181818181818181818181818101"));
    for ([_]usize{ 256, 257 }) |n| {
        const pairs = try a.alloc(Value.Pair, n);
        for (pairs, 0..) |*p, i| p.* = .{ .key = .{ .uint = i }, .value = .null };
        var out: std.ArrayList(u8) = .empty;
        try encode(a, &out, .{ .map = pairs });
        if (n == 256) {
            const v = try decode(a, out.items);
            try testing.expectEqual(.null, v.get(255).?);
            try testing.expectEqual(null, v.get(256));
        } else try testing.expectError(error.InvalidCbor, decode(a, out.items));
    }
}

test "nothing read panics" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    var prng: std.Random.DefaultPrng = .init(0x5007);
    const r = prng.random();
    var read: usize = 0;
    for (0..20_000) |_| {
        _ = arena.reset(.retain_capacity);
        const a = arena.allocator();
        var buf: [48]u8 = undefined;
        const bytes = buf[0..r.uintLessThan(usize, buf.len)];
        r.bytes(bytes);
        const v = decode(a, bytes) catch continue;
        // What is read is written as it was.
        var out: std.ArrayList(u8) = .empty;
        try encode(a, &out, v);
        try testing.expectEqualSlices(u8, bytes, out.items);
        read += 1;
    }
    try testing.expect(100 < read);
}
