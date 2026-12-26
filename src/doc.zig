//! Config files as documents, for the management port: the keys a file
//! sets, in its order, as a `std.json.Value` (ZON is read into the same
//! shape, enum literals as strings), changed by JSON merge patch (RFC
//! 7396), and written back in either format. Writing walks the type the
//! file is read as: an unknown key, or a value of the wrong type, is an
//! error naming its path; enum values come out as ZON enum literals; and
//! only keys the document holds are written, so defaults stay defaults.
//! Comments are not kept.

const std = @import("std");
const Value = std.json.Value;
const config = @import("config.zig");
const Format = config.Format;

pub const Error = error{ InvalidDocument, OutOfMemory };

/// Why a document could not be read or written.
pub const Diagnostic = struct {
    message: []const u8 = "",
};

fn fail(diag: *Diagnostic, arena: std.mem.Allocator, comptime fmt: []const u8, args: anytype) Error {
    diag.message = try std.fmt.allocPrint(arena, fmt, args);
    return error.InvalidDocument;
}

/// The deepest JSON may be nested: far more than any config needs. What
/// walks a document calls itself for each level (`mergePatch`), and a body
/// of a few hundred kilobytes can have enough of them to use up the stack.
const max_depth = 32;

/// A negative control: no limit.
pub var test_any_depth: bool = false;

/// Whether `json` nests deeper than `max_depth`. A bracket too many or
/// too few is the parser's to find.
fn tooDeep(json: []const u8) bool {
    if (test_any_depth) return false;
    var depth: usize = 0;
    var quoted = false;
    var i: usize = 0;
    while (i < json.len) : (i += 1) switch (json[i]) {
        '"' => quoted = !quoted,
        '\\' => if (quoted) {
            i += 1;
        },
        '[', '{' => if (!quoted) {
            depth += 1;
            if (max_depth < depth) return true;
        },
        ']', '}' => if (!quoted) {
            depth -|= 1;
        },
        else => {},
    };
    return false;
}

/// Reads `bytes`, in `format`, as a document. Its strings may point into
/// `bytes`.
pub fn read(arena: std.mem.Allocator, format: Format, bytes: []const u8, diag: *Diagnostic) Error!Value {
    switch (format) {
        .json => if (tooDeep(bytes)) return fail(diag, arena, "JSON nested more than {d} deep", .{max_depth}) else return std.json.parseFromSliceLeaky(Value, arena, bytes, .{ .duplicate_field_behavior = .@"error" }) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => return fail(diag, arena, "not valid JSON ({s})", .{@errorName(err)}),
        },
        .zon => {
            const source = try arena.dupeSentinel(u8, bytes, 0);
            const tree = try std.zig.Ast.parse(arena, source, .{ .mode = .zon });
            if (tree.errors.len != 0) return fail(diag, arena, "not valid ZON", .{});
            const zoir = try std.zig.ZonGen.generate(arena, tree, .{});
            if (zoir.hasCompileErrors()) return fail(diag, arena, "not valid ZON", .{});
            return fromZoir(arena, &zoir, .root, diag);
        },
    }
}

fn fromZoir(arena: std.mem.Allocator, zoir: *const std.zig.Zoir, idx: std.zig.Zoir.Node.Index, diag: *Diagnostic) Error!Value {
    return switch (idx.get(zoir)) {
        .true => .{ .bool = true },
        .false => .{ .bool = false },
        .null => .null,
        .pos_inf, .neg_inf, .nan => fail(diag, arena, "inf and nan are not config values", .{}),
        .int_literal => |i| switch (i) {
            .small => |n| .{ .integer = n },
            .big => |b| .{ .integer = b.toInt(i64) catch return fail(diag, arena, "an integer out of range", .{}) },
        },
        .float_literal => |f| .{ .float = @floatCast(f) },
        .char_literal => |c| .{ .integer = c },
        .enum_literal => |s| .{ .string = s.get(zoir) },
        .string_literal => |s| .{ .string = s },
        // `.{}`: an empty struct or array; the writer takes it as either.
        .empty_literal => .{ .object = .empty },
        .array_literal => |r| a: {
            var list: std.json.Array = .init(arena);
            for (0..r.len) |i| try list.append(try fromZoir(arena, zoir, r.at(@intCast(i)), diag));
            break :a .{ .array = list };
        },
        .struct_literal => |s| o: {
            var map: std.json.ObjectMap = .empty;
            for (s.names, 0..) |name, i| {
                const key = name.get(zoir);
                const gop = try map.getOrPut(arena, key);
                if (gop.found_existing) return fail(diag, arena, "duplicate key '{s}'", .{key});
                gop.value_ptr.* = try fromZoir(arena, zoir, s.vals.at(@intCast(i)), diag);
            }
            break :o .{ .object = map };
        },
    };
}

/// RFC 7396: `patch` applied to `target`. Objects merge key by key, a
/// null removes the key (here: back to its default), anything else
/// replaces the value whole (arrays included). `target` is not changed.
pub fn mergePatch(arena: std.mem.Allocator, target: Value, patch: Value) Error!Value {
    if (patch != .object) return patch;
    var out: std.json.ObjectMap = .empty;
    if (target == .object) {
        var it = target.object.iterator();
        while (it.next()) |e| try out.put(arena, e.key_ptr.*, e.value_ptr.*);
    }
    var it = patch.object.iterator();
    while (it.next()) |e| {
        if (e.value_ptr.* == .null) {
            _ = out.orderedRemove(e.key_ptr.*);
        } else {
            const current = out.get(e.key_ptr.*) orelse .null;
            try out.put(arena, e.key_ptr.*, try mergePatch(arena, current, e.value_ptr.*));
        }
    }
    return .{ .object = out };
}

/// Writes document `doc`, read as a `T`, in `format`. Fails, naming the
/// path, on a key `T` doesn't have or a value not of its type; everything
/// else about the values (ranges between fields, URLs) is for loading
/// the result to check.
pub fn write(comptime T: type, arena: std.mem.Allocator, format: Format, doc: Value, diag: *Diagnostic) Error![]u8 {
    var out: std.Io.Writer.Allocating = .init(arena);
    var w: Writer = .{ .out = &out.writer, .format = format, .arena = arena, .diag = diag };
    w.value(T, doc, 0, "") catch |err| switch (err) {
        error.WriteFailed => return error.OutOfMemory,
        else => |e| return e,
    };
    w.out.writeByte('\n') catch return error.OutOfMemory;
    return out.written();
}

const Writer = struct {
    out: *std.Io.Writer,
    format: Format,
    arena: std.mem.Allocator,
    diag: *Diagnostic,

    const E = Error || std.Io.Writer.Error;

    fn print(w: *Writer, comptime fmt: []const u8, args: anytype) E!void {
        try w.out.print(fmt, args);
    }

    fn raw(w: *Writer, bytes: []const u8) E!void {
        try w.out.writeAll(bytes);
    }

    fn indent(w: *Writer, depth: usize) E!void {
        try w.out.splatByteAll(' ', depth * @as(usize, if (w.format == .zon) 4 else 2));
    }

    fn wrong(w: *Writer, path: []const u8, want: []const u8, got: Value) Error {
        return fail(w.diag, w.arena, "{s}: {s} expected, not {s}", .{ shown(path), want, kind(got) });
    }

    fn value(w: *Writer, comptime T: type, v: Value, depth: usize, path: []const u8) E!void {
        switch (@typeInfo(T)) {
            .bool => switch (v) {
                .bool => |b| try w.print("{}", .{b}),
                else => return w.wrong(path, "true or false", v),
            },
            .int => {
                const n: i128 = switch (v) {
                    .integer => |n| n,
                    .float => |f| if (@floor(f) == f and @abs(f) < 1e18) @intFromFloat(f) else return w.wrong(path, "an integer", v),
                    // std.json reads an integer from a string too; written
                    // back as a number.
                    .number_string, .string => |s| std.fmt.parseInt(i128, s, 10) catch return w.wrong(path, "an integer", v),
                    else => return w.wrong(path, "an integer", v),
                };
                if (std.math.cast(T, n) == null)
                    return fail(w.diag, w.arena, "{s}: {d} is out of range ({d} to {d})", .{ shown(path), n, std.math.minInt(T), std.math.maxInt(T) });
                try w.print("{d}", .{n});
            },
            .float => {
                const f: f64 = switch (v) {
                    .integer => |n| @floatFromInt(n),
                    .float => |f| f,
                    .number_string, .string => |s| std.fmt.parseFloat(f64, s) catch return w.wrong(path, "a number", v),
                    else => return w.wrong(path, "a number", v),
                };
                if (!std.math.isFinite(f)) return w.wrong(path, "a finite number", v);
                if (@floor(f) == f and @abs(f) < 1e15) try w.print("{d}.0", .{f}) else try w.print("{d}", .{f});
            },
            .@"enum" => |e| {
                const s = switch (v) {
                    .string => |s| s,
                    // std.json reads an enum from its number too; written
                    // back as its name.
                    .integer => |n| if (std.enums.fromInt(T, n)) |tag| @tagName(tag) else return w.wrong(path, "a name", v),
                    else => return w.wrong(path, "a name", v),
                };
                if (std.meta.stringToEnum(T, s) == null) {
                    var names: std.ArrayList(u8) = .empty;
                    inline for (e.field_names, 0..) |name, i| {
                        if (i != 0) try names.appendSlice(w.arena, ", ");
                        try names.appendSlice(w.arena, name);
                    }
                    return fail(w.diag, w.arena, "{s}: '{s}' is not one of: {s}", .{ shown(path), s, names.items });
                }
                switch (w.format) {
                    .zon => try w.print(".{f}", .{std.zig.fmtIdPU(s)}),
                    .json => try w.print("{f}", .{std.json.fmt(s, .{})}),
                }
            },
            .optional => |o| if (v == .null) try w.print("null", .{}) else try w.value(o.child, v, depth, path),
            .pointer => |p| {
                if (p.size != .slice) @compileError("doc: " ++ @typeName(T));
                if (p.child == u8) {
                    const s = switch (v) {
                        .string => |s| s,
                        else => return w.wrong(path, "a string", v),
                    };
                    switch (w.format) {
                        .zon => try w.print("\"{f}\"", .{std.zig.fmtString(s)}),
                        .json => try w.print("{f}", .{std.json.fmt(s, .{})}),
                    }
                } else {
                    const items: []const Value = switch (v) {
                        .array => |a| a.items,
                        // ZON's `.{}`.
                        .object => |o| if (o.count() == 0) &.{} else return w.wrong(path, "an array", v),
                        else => return w.wrong(path, "an array", v),
                    };
                    try w.list(p.child, items, depth, path);
                }
            },
            .@"struct" => |s| {
                const o = switch (v) {
                    .object => |o| o,
                    else => return w.wrong(path, "an object", v),
                };
                if (o.count() == 0) return w.raw(if (w.format == .zon) ".{}" else "{}");
                try w.raw(if (w.format == .zon) ".{\n" else "{\n");
                var it = o.iterator();
                var i: usize = 0;
                while (it.next()) |e| : (i += 1) {
                    const key = e.key_ptr.*;
                    const sub = try std.fmt.allocPrint(w.arena, "{s}{s}{s}", .{ path, if (path.len == 0) "" else ".", key });
                    try w.indent(depth + 1);
                    switch (w.format) {
                        .zon => try w.print(".{f} = ", .{std.zig.fmtIdPU(key)}),
                        .json => try w.print("{f}: ", .{std.json.fmt(key, .{})}),
                    }
                    inline for (s.field_names) |name| {
                        if (std.mem.eql(u8, name, key)) break try w.value(@FieldType(T, name), e.value_ptr.*, depth + 1, sub);
                    } else return fail(w.diag, w.arena, "{s}: no such key", .{shown(sub)});
                    if (w.format == .zon or i + 1 < o.count()) try w.print(",", .{});
                    try w.print("\n", .{});
                }
                try w.indent(depth);
                try w.print("}}", .{});
            },
            else => @compileError("doc: " ++ @typeName(T)),
        }
    }

    /// Arrays of scalars on one line; of objects, one per line.
    fn list(w: *Writer, comptime C: type, items: []const Value, depth: usize, path: []const u8) E!void {
        const open = if (w.format == .zon) ".{" else "[";
        const close = if (w.format == .zon) "}" else "]";
        if (items.len == 0) return w.print("{s}{s}", .{ open, close });
        const one_line = comptime switch (@typeInfo(C)) {
            .@"struct" => false,
            .optional => |o| @typeInfo(o.child) != .@"struct",
            else => true,
        };
        try w.print("{s}", .{open});
        for (items, 0..) |item, i| {
            const sub = try std.fmt.allocPrint(w.arena, "{s}[{d}]", .{ path, i });
            if (one_line) {
                try w.print("{s}", .{if (i == 0) (if (w.format == .zon) " " else "") else ", "});
                try w.value(C, item, depth, sub);
            } else {
                try w.print("\n", .{});
                try w.indent(depth + 1);
                try w.value(C, item, depth + 1, sub);
                if (w.format == .zon or i + 1 < items.len) try w.print(",", .{});
            }
        }
        if (one_line) {
            try w.print("{s}{s}", .{ if (w.format == .zon) " " else "", close });
        } else {
            try w.print("\n", .{});
            try w.indent(depth);
            try w.print("{s}", .{close});
        }
    }
};

fn shown(path: []const u8) []const u8 {
    return if (path.len == 0) "the document" else path;
}

fn kind(v: Value) []const u8 {
    return switch (v) {
        .null => "null",
        .bool => "true or false",
        .integer, .float, .number_string => "a number",
        .string => "a string",
        .array => "an array",
        .object => "an object",
    };
}

// ---------------------------------------------------------------- tests

const testing = std.testing;

const Sample = struct {
    port: u16 = 80,
    name: []const u8 = "",
    mode: enum { fast, slow } = .fast,
    ratio: f64 = 1.0,
    codes: []const u16 = &.{},
    inner: ?struct { path: []const u8, size: u64 = 0 } = null,
    items: []const struct { url: []const u8, weight: f64 = 1.0 } = &.{},
};

test "a ZON document is written back as it was, comments aside" {
    var a: std.heap.ArenaAllocator = .init(testing.allocator);
    defer a.deinit();
    var diag: Diagnostic = .{};
    const zon =
        \\.{
        \\    .port = 8080, // a comment
        \\    .mode = .slow,
        \\    .ratio = 2.0,
        \\    .codes = .{ 500, 502 },
        \\    .inner = .{
        \\        .path = "/x \"y\"",
        \\    },
        \\    .items = .{
        \\        .{
        \\            .url = "http://a",
        \\        },
        \\    },
        \\}
        \\
    ;
    const doc = try read(a.allocator(), .zon, zon, &diag);
    const out = try write(Sample, a.allocator(), .zon, doc, &diag);
    try testing.expectEqualStrings(
        \\.{
        \\    .port = 8080,
        \\    .mode = .slow,
        \\    .ratio = 2.0,
        \\    .codes = .{ 500, 502 },
        \\    .inner = .{
        \\        .path = "/x \"y\"",
        \\    },
        \\    .items = .{
        \\        .{
        \\            .url = "http://a",
        \\        },
        \\    },
        \\}
        \\
    , out);
    // And it parses to what the original does.
    var cd: config.Diagnostic = .{};
    try testing.expectEqualDeep(try config.parseAs(Sample, .zon, a.allocator(), zon, &cd), try config.parseAs(Sample, .zon, a.allocator(), out, &cd));
}

test "a ZON document written as JSON parses to the same values" {
    var a: std.heap.ArenaAllocator = .init(testing.allocator);
    defer a.deinit();
    var diag: Diagnostic = .{};
    const zon = ".{ .port = 1, .mode = .slow, .codes = .{}, .items = .{ .{ .url = \"u\", .weight = 0.5 } } }";
    const json = try write(Sample, a.allocator(), .json, try read(a.allocator(), .zon, zon, &diag), &diag);
    var cd: config.Diagnostic = .{};
    try testing.expectEqualDeep(try config.parseAs(Sample, .zon, a.allocator(), zon, &cd), try config.parseAs(Sample, .json, a.allocator(), json, &cd));
    // And back to ZON.
    const again = try write(Sample, a.allocator(), .zon, try read(a.allocator(), .json, json, &diag), &diag);
    try testing.expectEqualDeep(try config.parseAs(Sample, .zon, a.allocator(), zon, &cd), try config.parseAs(Sample, .zon, a.allocator(), again, &cd));
}

test "merge patch: keys merge, null removes, arrays are replaced" {
    var a: std.heap.ArenaAllocator = .init(testing.allocator);
    defer a.deinit();
    var diag: Diagnostic = .{};
    const doc = try read(a.allocator(), .json, "{\"port\": 1, \"name\": \"n\", \"codes\": [1, 2], \"inner\": {\"path\": \"/a\", \"size\": 5}}", &diag);
    const patch = try read(a.allocator(), .json, "{\"name\": null, \"codes\": [3], \"inner\": {\"size\": null}, \"mode\": \"slow\"}", &diag);
    const out = try write(Sample, a.allocator(), .json, try mergePatch(a.allocator(), doc, patch), &diag);
    try testing.expectEqualStrings(
        \\{
        \\  "port": 1,
        \\  "codes": [3],
        \\  "inner": {
        \\    "path": "/a"
        \\  },
        \\  "mode": "slow"
        \\}
        \\
    , out);
}

test "writing refuses unknown keys and wrong types, naming the path" {
    var a: std.heap.ArenaAllocator = .init(testing.allocator);
    defer a.deinit();
    var diag: Diagnostic = .{};
    const cases = [_]struct { json: []const u8, says: []const u8 }{
        .{ .json = "{\"prot\": 1}", .says = "prot: no such key" },
        .{ .json = "{\"port\": \"x\"}", .says = "port: an integer expected, not a string" },
        .{ .json = "{\"port\": 70000}", .says = "port: 70000 is out of range" },
        .{ .json = "{\"mode\": \"medium\"}", .says = "mode: 'medium' is not one of: fast, slow" },
        .{ .json = "{\"items\": [{\"url\": \"u\"}, {\"weight\": true}]}", .says = "items[1].weight: a number expected" },
        .{ .json = "{\"inner\": {\"path\": \"p\", \"x\": 1}}", .says = "inner.x: no such key" },
        .{ .json = "[1]", .says = "the document: an object expected" },
    };
    for (cases) |c| {
        const doc = try read(a.allocator(), .json, c.json, &diag);
        try testing.expectError(error.InvalidDocument, write(Sample, a.allocator(), .zon, doc, &diag));
        testing.expect(std.mem.indexOf(u8, diag.message, c.says) != null) catch |err| {
            std.debug.print("{s}: got '{s}'\n", .{ c.json, diag.message });
            return err;
        };
    }
}

test "what std.json reads leniently is written back plainly" {
    var a: std.heap.ArenaAllocator = .init(testing.allocator);
    defer a.deinit();
    var diag: Diagnostic = .{};
    const json = "{\"port\": \"8080\", \"ratio\": \"0.5\", \"mode\": 1}";
    // The loader takes these...
    var cd: config.Diagnostic = .{};
    const loaded = try config.parseAs(Sample, .json, a.allocator(), json, &cd);
    // ...so the writer does, normalizing them.
    const out = try write(Sample, a.allocator(), .zon, try read(a.allocator(), .json, json, &diag), &diag);
    try testing.expectEqualStrings(".{\n    .port = 8080,\n    .ratio = 0.5,\n    .mode = .slow,\n}\n", out);
    try testing.expectEqualDeep(loaded, try config.parseAs(Sample, .zon, a.allocator(), out, &cd));
}

test "JSON nested too deep is refused, brackets in strings aside" {
    var a: std.heap.ArenaAllocator = .init(testing.allocator);
    defer a.deinit();
    const ar = a.allocator();
    var diag: Diagnostic = .{};
    const open: [max_depth + 1]u8 = @splat('[');
    const close: [max_depth + 1]u8 = @splat(']');
    _ = try read(ar, .json, open[1..] ++ close[1..], &diag);
    try testing.expectError(error.InvalidDocument, read(ar, .json, &(open ++ close), &diag));
    try testing.expectEqualStrings("JSON nested more than 32 deep", diag.message);
    _ = try read(ar, .json, "{\"a\": \"\\\"" ++ open ++ "\"}", &diag);
    // Side by side is not deep.
    const close_open = "{}, [], {}, [], {}, [], {}, [], {}, [], {}, [], {}, [], {}, [], {}, [], {}, [], {}, [], {}, [], {}, [], {}, [], {}, [], {}, [], {}, [], ";
    _ = try read(ar, .json, "[" ++ close_open ++ "{}]", &diag);
}

test "bad input is refused when read" {
    var a: std.heap.ArenaAllocator = .init(testing.allocator);
    defer a.deinit();
    var diag: Diagnostic = .{};
    try testing.expectError(error.InvalidDocument, read(a.allocator(), .zon, ".{ .port = }", &diag));
    try testing.expectError(error.InvalidDocument, read(a.allocator(), .zon, ".{ .a = 1, .a = 2 }", &diag));
    try testing.expectError(error.InvalidDocument, read(a.allocator(), .json, "{\"a\": 1, \"a\": 2}", &diag));
    try testing.expectError(error.InvalidDocument, read(a.allocator(), .json, "{", &diag));
}
