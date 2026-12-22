// SPDX-License-Identifier: BSD-2-Clause
//
// Numeric conversions (module `sel4_cast`, `sel4.cast`): `cast(u32, x)`
// for `@as(u32, @intCast(x))`, to any integer or float type, from any
// integer or float. A value the type cannot hold panics in the safe modes,
// as `@intCast` and `@intFromFloat` do: never give it a value a user
// controls in the kernel's sense; use `@truncate` or wrapping arithmetic
// where C wraps. Unlike `@as`, which only widens, it can lose a value's
// top or fraction; hence the name.
//
// All the benefit of mandatory and explicit casting, but more readable.

pub inline fn cast(comptime T: type, v: anytype) T {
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

const testing = @import("std").testing;

test "each type: from a literal, an integer, a float and itself" {
    inline for (.{
        f32, f64, i8, i16, i32, i64, u8, u16, u32, u64, usize, isize,
        c_int, c_uint, c_short, c_ushort, c_long, c_ulong,
    }) |T| {
        // From a literal, a whole number, a float, and its own type.
        var n: u7 = 100;
        var f: f64 = 100.0;
        var same: T = 100;
        _ = .{ &n, &f, &same };
        try testing.expectEqual(T, @TypeOf(cast(T, n)));
        try testing.expectEqual(@as(T, 100), cast(T, 100));
        try testing.expectEqual(@as(T, 100), cast(T, n));
        try testing.expectEqual(@as(T, 100), cast(T, f));
        try testing.expectEqual(@as(T, 100), cast(T, same));
    }
}

test "narrow widths: shift amounts and the like" {
    var bits: u64 = 63;
    var ctz: u7 = 15;
    var f: f32 = 9.5;
    _ = .{ &bits, &ctz, &f };
    try testing.expectEqual(u6, @TypeOf(cast(u6, bits)));
    try testing.expectEqual(@as(u6, 63), cast(u6, bits));
    try testing.expectEqual(@as(u64, 1) << 63, @as(u64, 1) << cast(u6, bits));
    try testing.expectEqual(u4, @TypeOf(cast(u4, ctz)));
    try testing.expectEqual(@as(u4, 15), cast(u4, ctz));
    try testing.expectEqual(@as(u4, 9), cast(u4, f));
    try testing.expectEqual(@as(u6, 0), cast(u6, 0));
}

test "any width: message info fields" {
    var label: u64 = (1 << 52) - 1;
    var len: usize = 120;
    var f: f64 = -3.75;
    _ = .{ &label, &len, &f };
    try testing.expectEqual(u52, @TypeOf(cast(u52, label)));
    try testing.expectEqual(@as(u52, (1 << 52) - 1), cast(u52, label));
    try testing.expectEqual(@as(u7, 120), cast(u7, len));
    try testing.expectEqual(@as(i3, -3), cast(i3, f));
    try testing.expectEqual(@as(f16, -3.75), cast(f16, f));
    try testing.expectEqual(@as(u2, 3), cast(u2, 3));
}

test "whole numbers, to the ends of their types" {
    var big: u64 = 0xffff_ffff;
    var low: i64 = -128;
    var one: i8 = 1;
    _ = .{ &big, &low, &one };
    try testing.expectEqual(@as(u32, 0xffff_ffff), cast(u32, big));
    try testing.expectEqual(@as(i8, -128), cast(i8, low));
    try testing.expectEqual(@as(i64, -128), cast(i64, cast(i8, low)));
    try testing.expectEqual(@as(u64, 1), cast(u64, one));
    big = 0xffff_ffff_ffff_ffff;
    try testing.expectEqual(@as(u64, 0xffff_ffff_ffff_ffff), cast(u64, big));
}

test "a float to a whole number loses its fraction, toward zero" {
    var f: f64 = 2.9;
    _ = &f;
    try testing.expectEqual(@as(i32, 2), cast(i32, f));
    try testing.expectEqual(@as(i32, -2), cast(i32, -f));
    try testing.expectEqual(@as(u8, 2), cast(u8, cast(f32, f)));
}

test "floats are rounded to what the type holds" {
    var n: u64 = (1 << 53) + 1;
    var tenth: f64 = 0.1;
    _ = .{ &n, &tenth };
    // 2^53 + 1 is between two of f64's.
    try testing.expectEqual(@as(f64, 1 << 53), cast(f64, n));
    try testing.expectEqual(@as(f32, 0.1), cast(f32, tenth));
    try testing.expect(cast(f64, cast(f32, tenth)) != tenth);
    try testing.expectEqual(@as(f64, 0.5), cast(f64, cast(f32, 0.5)));
}
