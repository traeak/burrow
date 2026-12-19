//! POSIX extended regular expressions, which a token's `catu` and `cath`
//! have (CTA-5007-B §4.6.10), as PCRE2 patterns: it matches with limits,
//! which the C library's do not have, and §4.10 requires them.
//!
//! Where the two read a pattern alike it is copied; where they do not it
//! is written the other way; and what POSIX leaves undefined, such as
//! `\d`, `(?i)` and `a**`, is refused, so that no issuer comes to rely on
//! PCRE2's reading. One difference stays: where a pattern can match in
//! several ways, POSIX takes the longest, and PCRE2 the first of the
//! alternatives. Whether it matches is the same, but the groups may have
//! other text: `(a|ab)(c|bcd)(d*)` on "abcd".

const std = @import("std");

pub const Error = error{ InvalidPattern, OutOfMemory };

pub fn translate(arena: std.mem.Allocator, ere: []const u8) Error![]const u8 {
    var out: std.ArrayList(u8) = .empty;
    try out.ensureTotalCapacity(arena, ere.len + 16);
    // Whether what came last can be repeated.
    var atom = false;
    var open: usize = 0;
    var i: usize = 0;
    while (i < ere.len) {
        const c = ere[i];
        i += 1;
        switch (c) {
            0 => return error.InvalidPattern,
            '\\' => {
                // Escaped is punctuation; other escapes are undefined.
                if (i == ere.len or !std.ascii.isPrint(ere[i]) or std.ascii.isAlphanumeric(ere[i]) or ere[i] == ' ') return error.InvalidPattern;
                try out.appendSlice(arena, &.{ '\\', ere[i] });
                i += 1;
                atom = true;
            },
            '[' => {
                i = try bracket(arena, &out, ere, i);
                atom = true;
            },
            '(' => {
                try out.append(arena, '(');
                open += 1;
                atom = false;
            },
            ')' => {
                // Alone it is undefined.
                if (open == 0) return error.InvalidPattern;
                open -= 1;
                try out.append(arena, ')');
                atom = true;
            },
            '|', '^' => {
                try out.append(arena, c);
                atom = false;
            },
            '$' => {
                // The end, and not before a last newline.
                try out.appendSlice(arena, "\\z");
                atom = false;
            },
            '*', '+', '?' => {
                if (!atom) return error.InvalidPattern;
                try out.append(arena, c);
                atom = false;
            },
            '{' => {
                if (!atom) return error.InvalidPattern;
                const end = std.mem.indexOfScalarPos(u8, ere, i, '}') orelse return error.InvalidPattern;
                const body = ere[i..end];
                const comma = std.mem.indexOfScalar(u8, body, ',');
                const least = try times(body[0 .. comma orelse body.len]);
                if (comma) |at| if (at + 1 != body.len) if (try times(body[at + 1 ..]) < least) return error.InvalidPattern;
                try out.appendSlice(arena, ere[i - 1 .. end + 1]);
                i = end + 1;
                atom = false;
            },
            else => {
                try out.append(arena, c);
                atom = true;
            },
        }
    }
    if (open != 0) return error.InvalidPattern;
    return out.items;
}

/// A count in an interval: at most POSIX's least RE_DUP_MAX.
fn times(text: []const u8) error{InvalidPattern}!u8 {
    if (text.len == 0 or 3 < text.len) return error.InvalidPattern;
    for (text) |c| if (!std.ascii.isDigit(c)) return error.InvalidPattern;
    return std.fmt.parseInt(u8, text, 10) catch error.InvalidPattern;
}

/// A bracket expression, from after its `[`; what comes after it. A
/// backslash is itself in one, and so is a `[`.
fn bracket(arena: std.mem.Allocator, out: *std.ArrayList(u8), ere: []const u8, start: usize) Error!usize {
    var i = start;
    try out.append(arena, '[');
    if (i < ere.len and ere[i] == '^') {
        try out.append(arena, '^');
        i += 1;
    }
    const first = i;
    while (i < ere.len) : (i += 1) {
        const c = ere[i];
        switch (c) {
            0 => return error.InvalidPattern,
            ']' => {
                if (i != first) {
                    try out.append(arena, ']');
                    return i + 1;
                }
                try out.appendSlice(arena, "\\]");
            },
            '\\', '^' => try out.appendSlice(arena, &.{ '\\', c }),
            '[' => {
                const next = if (i + 1 < ere.len) ere[i + 1] else return error.InvalidPattern;
                // Collating symbols and equivalence classes are a locale's.
                if (next == '.' or next == '=') return error.InvalidPattern;
                if (next != ':') {
                    try out.appendSlice(arena, "\\[");
                    continue;
                }
                const end = std.mem.indexOfPos(u8, ere, i + 2, ":]") orelse return error.InvalidPattern;
                const names = [_][]const u8{ "alnum", "alpha", "blank", "cntrl", "digit", "graph", "lower", "print", "punct", "space", "upper", "xdigit" };
                for (names) |n| {
                    if (std.mem.eql(u8, n, ere[i + 2 .. end])) break;
                } else return error.InvalidPattern;
                try out.appendSlice(arena, ere[i .. end + 2]);
                i = end + 1;
            },
            else => try out.append(arena, c),
        }
    }
    return error.InvalidPattern;
}

const testing = std.testing;
const regex = @import("rules").regex;

test "patterns match as POSIX has them" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const cases = [_]struct { []const u8, []const u8, bool }{
        .{ "^/vod/[a-z]+/.*\\.m3u8$", "/vod/abc/x/y.m3u8", true },
        .{ "^/vod/[a-z]+/.*\\.m3u8$", "/vod/abc/x/y.m3u8x", false },
        .{ "^/vod/[a-z]+/.*\\.m3u8$", "/vod/abc/x/yqm3u8", false },
        .{ "vod", "/a/vod/b", true },
        .{ "^(a|bc){2,3}$", "abca", true },
        .{ "^(a|bc){2,3}$", "a", false },
        .{ "^[[:digit:]]{4}$", "2026", true },
        .{ "^[[:digit:]]{4}$", "202x", false },
        // A backslash in brackets: `[\d]` is a backslash or a d.
        .{ "^[\\d]$", "d", true },
        .{ "^[\\d]$", "\\", true },
        .{ "^[\\d]$", "7", false },
        .{ "^[]a]$", "]", true },
        .{ "^[^]a]$", "]", false },
        .{ "^[[a]$", "[", true },
        .{ "^[a^]$", "^", true },
        .{ "^[a\\]$", "\\", true },
        // A last newline is not the end.
        .{ "a$", "a\n", false },
        .{ "a}b", "a}b", true },
        .{ "a b#c", "a b#c", true },
        .{ "a b#c", "ab", false },
        .{ "", "x", true },
    };
    for (cases) |c| {
        var err: regex.CompileError = .{ .offset = 0 };
        const re = try regex.compile(try translate(a, c[0]), false, &err);
        defer re.deinit();
        testing.expectEqual(c[2], try regex.match(re, c[1]) != null) catch |e| {
            std.debug.print("{s} on {s}\n", .{ c[0], c[1] });
            return e;
        };
    }
}

test "what POSIX leaves undefined is refused" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    for ([_][]const u8{
        "\\d",       "\\1",    "a\\",     "a\\ b", "(?i)a", "(?:a)", "(*NO_JIT)a", "a**",     "a+?",     "a*+",
        "*a",        "|*",     "(*a)",    "^*",    "$+",    "a{",    "a{,3}",      "a{3,2}",  "a{x}",    "a{256}",
        "a{1}{2}",   "a{1}?",  "(a",      "a)",    "[a",    "[",     "[]",         "[[.a.]]", "[[=a=]]", "[[:word:]]",
        "[[:alpha]", "a\x00b", "\\Qa\\E",
    }) |p| testing.expectError(error.InvalidPattern, translate(arena.allocator(), p)) catch |err| {
        std.debug.print("{s} was taken\n", .{p});
        return err;
    };
}

test "a difference from POSIX: which alternative a group has" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    var err: regex.CompileError = .{ .offset = 0 };
    const re = try regex.compile(try translate(arena.allocator(), "(a|ab)(c|bcd)(d*)"), false, &err);
    defer re.deinit();
    // POSIX: "ab", "c", "d".
    const g = (try regex.match(re, "abcd")).?;
    try testing.expectEqualStrings("a", g.get("abcd", 1).?);
    try testing.expectEqualStrings("bcd", g.get("abcd", 2).?);
}
