//  Licensed to the Apache Software Foundation (ASF) under one
//  or more contributor license agreements.  See the NOTICE file
//  distributed with this work for additional information
//  regarding copyright ownership.  The ASF licenses this file
//  to you under the Apache License, Version 2.0 (the
//  "License"); you may not use this file except in compliance
//  with the License.  You may obtain a copy of the License at
//
//  http://www.apache.org/licenses/LICENSE-2.0
//
//  Unless required by applicable law or agreed to in writing, software
//  distributed under the License is distributed on an "AS IS" BASIS,
//  WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
//  See the License for the specific language governing permissions and
//  limitations under the License.

//! Parameters of a URL query, the part after '?': finding one parameter's
//! value and rewriting the query with parameters set, removed or kept. The
//! query is a list of parameters separated by '&', each a name, or a name,
//! '=' and a value.
//!
//! A request's parameter name matches a rule's name once both are
//! percent-decoded, so a client can't get "%64ebug=1" past a rule about
//! "debug", and a rule names "a b" as "a%20b", as a URL would. Values are
//! as the request sent them. Names compare with case, and the first of
//! several parameters of one name is the one read, as in header_rewrite's
//! documentation; origins differ on which duplicate they use.

const std = @import("std");

/// One parameter: text is all of it, value is null when it has no '='.
const Param = struct { name: []const u8, value: ?[]const u8, text: []const u8 };

const Params = struct {
    rest: []const u8,

    fn next(self: *Params) ?Param {
        while (self.rest.len != 0) {
            const end = std.mem.indexOfScalar(u8, self.rest, '&') orelse self.rest.len;
            const text = self.rest[0..end];
            self.rest = if (end == self.rest.len) "" else self.rest[end + 1 ..];
            if (text.len == 0) {
                continue;
            }
            const eq = std.mem.indexOfScalar(u8, text, '=') orelse return .{ .name = text, .value = null, .text = text };
            return .{ .name = text[0..eq], .value = text[eq + 1 ..], .text = text };
        }
        return null;
    }
};

/// Whether a rule may give name as a parameter name: printable, without
/// the query's separators, and with each '%' starting an escape, which is
/// how a name holds a space or a separator ("a%20b", "a%26b"). A bare '%'
/// would compare as itself in a request and as an escape here, so it is
/// refused rather than matched two ways.
pub fn nameAllowed(name: []const u8) bool {
    if (name.len == 0) {
        return false;
    }
    for (name, 0..) |ch, i| {
        if (ch <= ' ' or ch == 0x7f or std.mem.indexOfScalar(u8, "&=#", ch) != null) {
            return false;
        }
        if (ch == '%' and escapeAt(name, i + 1) == null) {
            return false;
        }
    }
    return true;
}

/// The byte a "%XX" escape whose hex digits start at i stands for, or null
/// if s has no escape there.
fn escapeAt(s: []const u8, i: usize) ?u8 {
    if (s.len < i + 2) {
        return null;
    }
    const hi = std.fmt.charToDigit(s[i], 16) catch return null;
    const lo = std.fmt.charToDigit(s[i + 1], 16) catch return null;
    return hi * 16 + lo;
}

/// The next byte of s from i once percent-decoded, moving i past it. A
/// malformed escape is the '%' itself.
fn decodedByte(s: []const u8, i: *usize) u8 {
    const ch = s[i.*];
    i.* += 1;
    if (ch == '%') {
        if (escapeAt(s, i.*)) |b| {
            i.* += 2;
            return b;
        }
    }
    return ch;
}

/// Whether value may be a parameter's value: one that can't end the
/// parameter, start another or end the query.
pub fn valueAllowed(value: []const u8) bool {
    for (value) |ch| {
        if (ch <= ' ' or ch == 0x7f or ch == '&' or ch == '#') {
            return false;
        }
    }
    return true;
}

/// Whether a request's raw parameter name and a rule's name are the same
/// once both are percent-decoded.
fn nameMatches(raw: []const u8, name: []const u8) bool {
    var i: usize = 0;
    var j: usize = 0;
    while (i < raw.len and j < name.len) {
        if (decodedByte(raw, &i) != decodedByte(name, &j)) {
            return false;
        }
    }
    return i == raw.len and j == name.len;
}

/// Whether raw matches one of names, which are joined by '&'.
fn inList(raw: []const u8, names: []const u8) bool {
    var it = std.mem.splitScalar(u8, names, '&');
    while (it.next()) |name| {
        if (nameMatches(raw, name)) {
            return true;
        }
    }
    return false;
}

/// The value of the first parameter named name: "" when it has no '=', and
/// null if there is none.
pub fn find(query: []const u8, name: []const u8) ?[]const u8 {
    var params: Params = .{ .rest = query };
    while (params.next()) |param| {
        if (nameMatches(param.name, name)) {
            return param.value orelse "";
        }
    }
    return null;
}

pub const Edit = union(enum) {
    /// Replaces the first parameter of this name and drops the others, or
    /// appends one.
    set: struct { name: []const u8, value: []const u8 },
    /// Drops every parameter with one of these names, joined by '&'.
    remove: []const u8,
    /// Drops every parameter without one of these names, joined by '&'.
    keep: []const u8,
};

/// Writes query with change applied into dst and returns it, "" when no
/// parameter is left; null when the query would not change. Kept
/// parameters keep their bytes and order; empty ones between "&&" go.
pub fn edit(dst: []u8, query: []const u8, change: Edit) error{NoSpaceLeft}!?[]u8 {
    var w: std.Io.Writer = .fixed(dst);
    write(&w, query, change) catch return error.NoSpaceLeft;
    const out = w.buffered();
    return if (std.mem.eql(u8, out, query)) null else out;
}

fn write(w: *std.Io.Writer, query: []const u8, change: Edit) std.Io.Writer.Error!void {
    var set_done = false;
    var params: Params = .{ .rest = query };
    while (params.next()) |param| {
        const keep = switch (change) {
            .set => |s| !nameMatches(param.name, s.name),
            .remove => |names| !inList(param.name, names),
            .keep => |names| inList(param.name, names),
        };
        if (keep) {
            try separate(w);
            try w.writeAll(param.text);
        } else if (change == .set and !set_done) {
            set_done = true;
            try separate(w);
            try w.print("{s}={s}", .{ change.set.name, change.set.value });
        }
    }
    if (change == .set and !set_done) {
        try separate(w);
        try w.print("{s}={s}", .{ change.set.name, change.set.value });
    }
}

/// The most parameters sorted can order. The parameters are collected on
/// the stack, 48 bytes each (12 KiB in all), and the query is at most
/// 32 KiB, so a client could otherwise send thousands.
pub const max_sorted_params = 256;

/// Writes query's parameters into dst ordered by name, then by the whole
/// parameter, and returns them: the order a cache key needs to treat
/// "a=1&b=2" and "b=2&a=1" alike. Names compare as sent, without decoding.
/// Every parameter keeps its bytes, duplicates included; empty ones between
/// "&&" go.
pub fn sorted(dst: []u8, query: []const u8) error{ NoSpaceLeft, TooManyParams }![]u8 {
    var params: [max_sorted_params]Param = undefined;
    var count: usize = 0;
    var it: Params = .{ .rest = query };
    while (it.next()) |param| {
        if (count == params.len) {
            return error.TooManyParams;
        }
        params[count] = param;
        count += 1;
    }
    std.mem.sort(Param, params[0..count], {}, paramLessThan);
    var w: std.Io.Writer = .fixed(dst);
    for (params[0..count]) |param| {
        separate(&w) catch return error.NoSpaceLeft;
        w.writeAll(param.text) catch return error.NoSpaceLeft;
    }
    return w.buffered();
}

/// The most parameters a pattern filter tests. Each takes a match with its
/// own backtracking limit, so a client's query could otherwise multiply it.
pub const max_matched_params = max_sorted_params;

/// Writes query's parameters into dst, those picker picks kept (keep) or
/// dropped (!keep), ordered as sorted orders them when sort, and returns
/// them: a cache key's query, without changing the request's. picker has
/// `picks(raw_name) !bool`, given each parameter's name as sent. Every
/// parameter written keeps its bytes; empty ones between "&&" go.
pub fn filtered(dst: []u8, query: []const u8, keep: bool, sort: bool, picker: anytype) ![]u8 {
    var params: [max_sorted_params]Param = undefined;
    var count: usize = 0;
    var w: std.Io.Writer = .fixed(dst);
    var it: Params = .{ .rest = query };
    while (it.next()) |param| {
        if (try picker.picks(param.name) != keep) {
            continue;
        }
        if (!sort) {
            separate(&w) catch return error.NoSpaceLeft;
            w.writeAll(param.text) catch return error.NoSpaceLeft;
            continue;
        }
        if (count == params.len) {
            return error.TooManyParams;
        }
        params[count] = param;
        count += 1;
    }
    if (sort) {
        std.mem.sort(Param, params[0..count], {}, paramLessThan);
        for (params[0..count]) |param| {
            separate(&w) catch return error.NoSpaceLeft;
            w.writeAll(param.text) catch return error.NoSpaceLeft;
        }
    }
    return w.buffered();
}

/// Picks the parameters named one of names, joined by '&', compared as
/// find compares them.
pub const Names = struct {
    names: []const u8,

    pub fn picks(n: Names, raw: []const u8) error{}!bool {
        return inList(raw, n.names);
    }
};

/// raw, a request's parameter name, percent-decoded as names are compared
/// (decodedByte), into dst; null when it doesn't fit.
pub fn decodeName(dst: []u8, raw: []const u8) ?[]u8 {
    var i: usize = 0;
    var n: usize = 0;
    while (i < raw.len) : (n += 1) {
        if (n == dst.len) {
            return null;
        }
        dst[n] = decodedByte(raw, &i);
    }
    return dst[0..n];
}

fn paramLessThan(_: void, a: Param, b: Param) bool {
    return switch (std.mem.order(u8, a.name, b.name)) {
        .lt => true,
        .gt => false,
        .eq => std.mem.lessThan(u8, a.text, b.text),
    };
}

fn separate(w: *std.Io.Writer) std.Io.Writer.Error!void {
    if (w.end != 0) {
        try w.writeByte('&');
    }
}

const testing = std.testing;

test "find reads the first parameter of a name, decoding request names" {
    const q = "a=1&b&c=&=v&d=x=y&a=2&%64ebug=1&E=3";
    try testing.expectEqualStrings("1", find(q, "a").?);
    try testing.expectEqualStrings("", find(q, "b").?);
    try testing.expectEqualStrings("", find(q, "c").?);
    try testing.expectEqualStrings("x=y", find(q, "d").?);
    try testing.expectEqualStrings("1", find(q, "debug").?);
    try testing.expect(find(q, "e") == null);
    try testing.expect(find(q, "ab") == null);
    try testing.expect(find("ab=1", "a") == null);
    try testing.expect(find("a=1&&b=2&", "b") != null);
    try testing.expect(find("", "a") == null);
    // A malformed escape compares as it is.
    try testing.expect(find("a%2=1", "a") == null);
    // A rule's escapes decode too, once: '+' is no space, and "%2541" is
    // "%41", not "A".
    try testing.expectEqualStrings("1", find("a%20b=1", "a%20b").?);
    try testing.expectEqualStrings("2", find("a+b=1&a b=2", "a%20b").?);
    try testing.expectEqualStrings("3", find("%41=3", "A").?);
    try testing.expect(find("%2541=1", "%41") == null);
    try testing.expectEqualStrings("1", find("%2541=1", "%2541").?);
}

test "filtered keeps or drops the named parameters, sorted or not, the query untouched" {
    var buf: [128]u8 = undefined;
    const q = "utm_source=x&id=7&b=2&utm_medium=y&%75tm_source=z&a=1&&a=0";
    const utm: Names = .{ .names = "utm_source&utm_medium" };
    try testing.expectEqualStrings("id=7&b=2&a=1&a=0", try filtered(&buf, q, false, false, utm));
    try testing.expectEqualStrings("a=0&a=1&b=2&id=7", try filtered(&buf, q, false, true, utm));
    try testing.expectEqualStrings("utm_source=x&utm_medium=y&%75tm_source=z", try filtered(&buf, q, true, false, utm));
    try testing.expectEqualStrings("%75tm_source=z&utm_medium=y&utm_source=x", try filtered(&buf, q, true, true, utm));
    // Nothing left; nothing to drop.
    try testing.expectEqualStrings("", try filtered(&buf, "utm_source=1", false, false, utm));
    try testing.expectEqualStrings("", try filtered(&buf, "", true, true, utm));
    try testing.expectEqualStrings("a=1&b", try filtered(&buf, "a=1&b", false, false, utm));
    // A name only as a value's prefix, or a malformed escape, is another name.
    try testing.expectEqualStrings("utm_sourcex=1&utm%5source=2", try filtered(&buf, "utm_sourcex=1&utm%5source=2", false, false, utm));
    var small: [4]u8 = undefined;
    try testing.expectError(error.NoSpaceLeft, filtered(&small, "a=12345", true, false, Names{ .names = "a" }));
}

test "filtered: escaped names in the rule, as in the request" {
    var buf: [128]u8 = undefined;
    // "a b" and "a&b", as a rule names them.
    const names: Names = .{ .names = "a%20b&a%26b" };
    const q = "a%20b=1&a b=2&a+b=3&a%26b=4&a%2520b=5&c=6";
    // '+' is not a space in a name, and a double escape decodes once.
    try testing.expectEqualStrings("a+b=3&a%2520b=5&c=6", try filtered(&buf, q, false, false, names));
    try testing.expectEqualStrings("a%20b=1&a b=2&a%26b=4", try filtered(&buf, q, true, false, names));
}

test "filtered: a picker's error ends it" {
    const Failing = struct {
        fn picks(_: @This(), _: []const u8) error{MatchFailed}!bool {
            return error.MatchFailed;
        }
    };
    var buf: [16]u8 = undefined;
    try testing.expectError(error.MatchFailed, filtered(&buf, "a=1", true, false, Failing{}));
    // No parameter, no pick.
    try testing.expectEqualStrings("", try filtered(&buf, "", true, false, Failing{}));
}

test "decodeName decodes every two-digit escape, as names compare" {
    var buf: [8]u8 = undefined;
    try testing.expectEqualStrings("utm_a", decodeName(&buf, "%75tm%5Fa").?);
    try testing.expectEqualStrings("a%4z%", decodeName(&buf, "a%4z%").?);
    try testing.expectEqualStrings("a&b", decodeName(&buf, "a%26b").?);
    try testing.expect(decodeName(&buf, "abcdefghi") == null);
}

test "edit sets, removes and keeps parameters" {
    var buf: [128]u8 = undefined;
    const cases = [_]struct { []const u8, Edit, ?[]const u8 }{
        .{ "a=1&b=2&a=3", .{ .set = .{ .name = "a", .value = "9" } }, "a=9&b=2" },
        .{ "b=2", .{ .set = .{ .name = "a", .value = "" } }, "b=2&a=" },
        .{ "", .{ .set = .{ .name = "a", .value = "1" } }, "a=1" },
        .{ "a=1&b=2", .{ .set = .{ .name = "a", .value = "1" } }, null },
        .{ "%61=1", .{ .set = .{ .name = "a", .value = "2" } }, "a=2" },
        .{ "a+b=1&a b=2&a%20b=3&c=4", .{ .remove = "a%20b" }, "a+b=1&c=4" },
        .{ "x=1&50%25=2", .{ .set = .{ .name = "50%25", .value = "3" } }, "x=1&50%25=3" },
        .{ "a%26b=1&a=2", .{ .keep = "a%26b" }, "a%26b=1" },
        .{ "utm_source=x&id=7&utm_medium=y&%75tm_source=z", .{ .remove = "utm_source&utm_medium" }, "id=7" },
        .{ "a=1&b=2", .{ .remove = "c" }, null },
        .{ "a=1&b=2", .{ .remove = "a&b" }, "" },
        .{ "a=1&&b=2&", .{ .remove = "c" }, "a=1&b=2" },
        .{ "x=1&id=7&y&lang=fr&id=8", .{ .keep = "id&lang" }, "id=7&lang=fr&id=8" },
        .{ "id=7", .{ .keep = "id" }, null },
        .{ "x=1", .{ .keep = "id" }, "" },
    };
    for (cases) |c| {
        const got = try edit(&buf, c[0], c[1]);
        if (c[2]) |want| {
            try testing.expectEqualStrings(want, got.?);
        } else {
            try testing.expect(got == null);
        }
    }
    var small: [4]u8 = undefined;
    try testing.expectError(error.NoSpaceLeft, edit(&small, "a=1", .{ .set = .{ .name = "b", .value = "2" } }));
    try testing.expectError(error.NoSpaceLeft, edit(&small, "a=1&b=2", .{ .remove = "c" }));
}

test "names and values a rule may give" {
    try testing.expect(nameAllowed("utm_source"));
    try testing.expect(nameAllowed("ids[]"));
    try testing.expect(nameAllowed("a%20b"));
    try testing.expect(nameAllowed("50%25"));
    for ([_][]const u8{ "", "a b", "a&b", "a=b", "a#", "a%", "a%2", "a%zz", "a\x7f" }) |bad| {
        try testing.expect(!nameAllowed(bad));
    }
    try testing.expect(valueAllowed(""));
    try testing.expect(valueAllowed("a=b/c?d+e%20"));
    for ([_][]const u8{ "1&admin=1", "1#f", "a b", "a\r\n" }) |bad| {
        try testing.expect(!valueAllowed(bad));
    }
}

test "sorted orders parameters by name, then by the whole parameter" {
    const Case = struct { description: []const u8, query: []const u8, expected: []const u8 };
    const cases = [_]Case{
        .{ .description = "already sorted", .query = "a=1&b=2", .expected = "a=1&b=2" },
        .{ .description = "reversed", .query = "b=2&a=1", .expected = "a=1&b=2" },
        .{ .description = "a name sorts before a longer one it starts", .query = "ab=1&a=2", .expected = "a=2&ab=1" },
        .{ .description = "duplicates kept, ordered by value", .query = "a=2&b&a=1", .expected = "a=1&a=2&b" },
        .{ .description = "empty parameters dropped", .query = "&c=3&&a=1&", .expected = "a=1&c=3" },
        .{ .description = "names compare as sent", .query = "b=1&%61=2", .expected = "%61=2&b=1" },
        .{ .description = "empty query", .query = "", .expected = "" },
    };
    for (cases) |c| {
        var buf: [64]u8 = undefined;
        const got = sorted(&buf, c.query) catch |err| {
            std.debug.print("case: {s}\n", .{c.description});
            return err;
        };
        testing.expectEqualStrings(c.expected, got) catch |err| {
            std.debug.print("case: {s}\n", .{c.description});
            return err;
        };
    }
}

test "sorted refuses more than max_sorted_params parameters and a full buffer" {
    var many: [max_sorted_params * 2 + 1]u8 = undefined;
    for (0..max_sorted_params + 1) |i| {
        many[i * 2] = 'a';
        if (i * 2 + 1 < many.len) {
            many[i * 2 + 1] = '&';
        }
    }
    var buf: [max_sorted_params * 2 + 1]u8 = undefined;
    try testing.expectError(error.TooManyParams, sorted(&buf, &many));
    try testing.expectEqualStrings(many[0 .. max_sorted_params * 2 - 1], try sorted(&buf, many[0 .. max_sorted_params * 2 - 1]));
    var small: [3]u8 = undefined;
    try testing.expectError(error.NoSpaceLeft, sorted(&small, "b=1&a=2"));
}
