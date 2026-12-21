// All the benefit of mandatory and explicit casting, but more readable

inline fn convert(comptime T: type, v: anytype) T {
    const V = @TypeOf(v);
    const dst = @typeInfo(T);
    const src = @typeInfo(V);

    if (V == T) return v;

    return switch (dst) {
        .float => switch (src) {
            .int, .comptime_int => @floatFromInt(v),
            .float, .comptime_float => @floatCast(v),
            else => @compileError("cannot convert " ++ @typeName(V) ++ " to " ++ @typeName(T)),
        },
        .int => switch (src) {
            .int, .comptime_int => @intCast(v),
            .float, .comptime_float => @intFromFloat(v),
            else => @compileError("cannot convert " ++ @typeName(V) ++ " to " ++ @typeName(T)),
        },
        else => @compileError("unsupported target type: " ++ @typeName(T)),
    };
}

pub inline fn @"f32"(v: anytype) f32 {
    return convert(f32, v);
}

pub inline fn @"f64"(v: anytype) f64 {
    return convert(f64, v);
}

pub inline fn @"i8"(v: anytype) i8 {
    return convert(i8, v);
}

pub inline fn @"i16"(v: anytype) i16 {
    return convert(i16, v);
}

pub inline fn @"i32"(v: anytype) i32 {
    return convert(i32, v);
}

pub inline fn @"i64"(v: anytype) i64 {
    return convert(i64, v);
}

pub inline fn @"u8"(v: anytype) u8 {
    return convert(u8, v);
}

pub inline fn @"u16"(v: anytype) u16 {
    return convert(u16, v);
}

pub inline fn @"u32"(v: anytype) u32 {
    return convert(u32, v);
}

pub inline fn @"u64"(v: anytype) u64 {
    return convert(u64, v);
}

pub inline fn @"usize"(v: anytype) usize {
    return convert(usize, v);
}

pub inline fn @"isize"(v: anytype) isize {
    return convert(isize, v);
}

pub inline fn @"c_int"(v: anytype) c_int {
    return convert(c_int, v);
}

pub inline fn @"c_uint"(v: anytype) c_uint {
    return convert(c_uint, v);
}

pub inline fn @"c_short"(v: anytype) c_short {
    return convert(c_short, v);
}

pub inline fn @"c_ushort"(v: anytype) c_ushort {
    return convert(c_ushort, v);
}

pub inline fn @"c_long"(v: anytype) c_long {
    return convert(c_long, v);
}

pub inline fn @"c_ulong"(v: anytype) c_ulong {
    return convert(c_ulong, v);
}

const testing = @import("std").testing;

test "each function gives its own type" {
    inline for (.{
        .{ f32, @"f32" },       .{ f64, @"f64" },         .{ i8, @"i8" },           .{ i16, @"i16" },
        .{ i32, @"i32" },       .{ i64, @"i64" },         .{ u8, @"u8" },           .{ u16, @"u16" },
        .{ u32, @"u32" },       .{ u64, @"u64" },         .{ usize, @"usize" },     .{ isize, @"isize" },
        .{ c_int, @"c_int" },   .{ c_uint, @"c_uint" },   .{ c_short, @"c_short" }, .{ c_ushort, @"c_ushort" },
        .{ c_long, @"c_long" }, .{ c_ulong, @"c_ulong" },
    }) |c| {
        const T, const cast = c;
        // From a literal, a whole number, a float, and its own type.
        var n: u7 = 100;
        var f: f64 = 100.0;
        var same: T = 100;
        _ = .{ &n, &f, &same };
        try testing.expectEqual(T, @TypeOf(cast(n)));
        try testing.expectEqual(@as(T, 100), cast(100));
        try testing.expectEqual(@as(T, 100), cast(n));
        try testing.expectEqual(@as(T, 100), cast(f));
        try testing.expectEqual(@as(T, 100), cast(same));
    }
}

test "whole numbers, to the ends of their types" {
    var big: u64 = 0xffff_ffff;
    var low: i64 = -128;
    var one: i8 = 1;
    _ = .{ &big, &low, &one };
    try testing.expectEqual(@as(u32, 0xffff_ffff), @"u32"(big));
    try testing.expectEqual(@as(i8, -128), @"i8"(low));
    try testing.expectEqual(@as(i64, -128), @"i64"(@"i8"(low)));
    try testing.expectEqual(@as(u64, 1), @"u64"(one));
    big = 0xffff_ffff_ffff_ffff;
    try testing.expectEqual(@as(u64, 0xffff_ffff_ffff_ffff), @"u64"(big));
}

test "a float to a whole number loses its fraction, toward zero" {
    var f: f64 = 2.9;
    _ = &f;
    try testing.expectEqual(@as(i32, 2), @"i32"(f));
    try testing.expectEqual(@as(i32, -2), @"i32"(-f));
    try testing.expectEqual(@as(u8, 2), @"u8"(@"f32"(f)));
}

test "floats are rounded to what the type holds" {
    var n: u64 = (1 << 53) + 1;
    var tenth: f64 = 0.1;
    _ = .{ &n, &tenth };
    // 2^53 + 1 is between two of f64's.
    try testing.expectEqual(@as(f64, 1 << 53), @"f64"(n));
    try testing.expectEqual(@as(f32, 0.1), @"f32"(tenth));
    try testing.expect(@"f64"(@"f32"(tenth)) != tenth);
    try testing.expectEqual(@as(f64, 0.5), @"f64"(@"f32"(0.5)));
}
