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

//! The Cookie request header: finding one cookie's value and rewriting the
//! header with a cookie set, added or removed. The header is a list of
//! name=value pairs separated by ';' (RFC 6265 section 4.2). Names compare
//! exactly, as RFC 6265 says; header_rewrite ignores case when it reads a
//! cookie but not when it changes one.
//!
//! A request may carry several Cookie fields (HTTP/2 clients may split them);
//! the interpreter joins them with "; " before calling these, and writes a
//! rewritten header back as one field.

const std = @import("std");

/// One name=value pair, both trimmed of spaces and tabs. A pair without '='
/// has an empty name, as browsers treat it, and so matches no name.
const Pair = struct { name: []const u8, value: []const u8, text: []const u8 };

const Pairs = struct {
    rest: []const u8,

    fn next(self: *Pairs) ?Pair {
        while (self.rest.len != 0) {
            const end = std.mem.indexOfScalar(u8, self.rest, ';') orelse self.rest.len;
            const text = trim(self.rest[0..end]);
            self.rest = if (end == self.rest.len) "" else self.rest[end + 1 ..];
            if (text.len == 0) {
                continue;
            }
            const eq = std.mem.indexOfScalar(u8, text, '=') orelse return .{ .name = "", .value = text, .text = text };
            return .{ .name = trim(text[0..eq]), .value = trim(text[eq + 1 ..]), .text = text };
        }
        return null;
    }
};

fn trim(s: []const u8) []const u8 {
    return std.mem.trim(u8, s, " \t");
}

/// The value of the first cookie named name, or null if there is none.
pub fn find(header: []const u8, name: []const u8) ?[]const u8 {
    var pairs: Pairs = .{ .rest = header };
    while (pairs.next()) |pair| {
        if (std.mem.eql(u8, pair.name, name)) {
            return pair.value;
        }
    }
    return null;
}

/// Whether name can be a cookie name: an HTTP token (RFC 6265 section 4.1.1).
pub fn nameAllowed(name: []const u8) bool {
    if (name.len == 0) {
        return false;
    }
    for (name) |ch| {
        if (ch <= ' ' or 0x7f <= ch or std.mem.indexOfScalar(u8, "()<>@,;:\\\"/[]?={}", ch) != null) {
            return false;
        }
    }
    return true;
}

/// Whether value can be a cookie value: cookie-octets, which leave out
/// spaces, controls, '"', ',', ';' and '\' (RFC 6265 section 4.1.1). A ';'
/// would start another cookie, so a client-supplied value that held one
/// could set cookies of its choosing.
pub fn valueAllowed(value: []const u8) bool {
    for (value) |ch| {
        if (ch <= ' ' or 0x7f <= ch or ch == '"' or ch == ',' or ch == ';' or ch == '\\') {
            return false;
        }
    }
    return true;
}

pub const Edit = union(enum) {
    /// Replace the first cookie's value and drop later cookies of that name,
    /// or append the cookie if there is none.
    set: []const u8,
    /// Append the cookie only if there is none of that name.
    add: []const u8,
    /// Drop every cookie of that name.
    remove,
};

/// Writes header with edit applied to the cookies named name into dst, the
/// pairs separated by "; ". Returns null when the header doesn't change, and
/// error.NoSpaceLeft when the result doesn't fit in dst. An empty result
/// means no cookies are left.
pub fn edit(dst: []u8, header: []const u8, name: []const u8, change: Edit) error{NoSpaceLeft}!?[]u8 {
    var out: std.Io.Writer = .fixed(dst);
    var found = false;
    var pairs: Pairs = .{ .rest = header };
    while (pairs.next()) |pair| {
        if (std.mem.eql(u8, pair.name, name)) {
            if (change == .add) {
                return null;
            }
            if (change == .remove or found) {
                found = true;
                continue;
            }
            found = true;
            try writePair(&out, name, change.set);
            continue;
        }
        try writeSep(&out);
        out.writeAll(pair.text) catch return error.NoSpaceLeft;
    }
    switch (change) {
        .remove => if (!found) return null,
        .set, .add => |value| if (!found) try writePair(&out, name, value),
    }
    return out.buffered();
}

fn writeSep(out: *std.Io.Writer) error{NoSpaceLeft}!void {
    if (out.end != 0) {
        out.writeAll("; ") catch return error.NoSpaceLeft;
    }
}

fn writePair(out: *std.Io.Writer, name: []const u8, value: []const u8) error{NoSpaceLeft}!void {
    try writeSep(out);
    out.writeAll(name) catch return error.NoSpaceLeft;
    out.writeByte('=') catch return error.NoSpaceLeft;
    out.writeAll(value) catch return error.NoSpaceLeft;
}

const testing = std.testing;

test "find: exact names, trimmed values, first match" {
    const h = " a=1;b = 2 ;; flag; A=3; a=4;c=";
    try testing.expectEqualStrings("1", find(h, "a").?);
    try testing.expectEqualStrings("2", find(h, "b").?);
    try testing.expectEqualStrings("3", find(h, "A").?);
    try testing.expectEqualStrings("", find(h, "c").?);
    try testing.expectEqual(@as(?[]const u8, null), find(h, "flag"));
    try testing.expectEqual(@as(?[]const u8, null), find(h, "ab"));
    try testing.expectEqual(@as(?[]const u8, null), find("", "a"));
    // A value may hold '='.
    try testing.expectEqualStrings("x=y", find("t=x=y", "t").?);
}

test "edit: set, add and remove" {
    var buf: [64]u8 = undefined;
    const Case = struct { []const u8, []const u8, Edit, ?[]const u8 };
    const cases = [_]Case{
        .{ "a=1; b=2", "a", .{ .set = "9" }, "a=9; b=2" },
        .{ "a=1;b=2;a=3", "a", .{ .set = "9" }, "a=9; b=2" },
        .{ "b=2", "a", .{ .set = "9" }, "b=2; a=9" },
        .{ "", "a", .{ .set = "9" }, "a=9" },
        .{ "a=1", "a", .{ .add = "9" }, null },
        .{ "b=2", "a", .{ .add = "9" }, "b=2; a=9" },
        .{ "a=1; b=2; a=3", "a", .remove, "b=2" },
        .{ "a=1", "a", .remove, "" },
        .{ "b=2", "a", .remove, null },
        // Other pairs are kept as sent, apart from the separators.
        .{ " flag ;b = 2;;a=1", "a", .remove, "flag; b = 2" },
        // A different case is a different cookie.
        .{ "A=1", "a", .remove, null },
    };
    for (cases) |c| {
        const got = try edit(&buf, c[0], c[1], c[2]);
        if (c[3]) |want| {
            try testing.expectEqualStrings(want, got.?);
        } else {
            try testing.expectEqual(@as(?[]u8, null), got);
        }
    }
    var small: [4]u8 = undefined;
    try testing.expectError(error.NoSpaceLeft, edit(&small, "b=2", "a", .{ .set = "9" }));
}

test "names and values" {
    try testing.expect(nameAllowed("session_id"));
    for ([_][]const u8{ "", "a b", "a=b", "a;b", "a\x00" }) |bad| {
        try testing.expect(!nameAllowed(bad));
    }
    try testing.expect(valueAllowed(""));
    try testing.expect(valueAllowed("abc-123_=/+"));
    for ([_][]const u8{ "a b", "a;b", "a,b", "\"a\"", "a\\b", "a\r\nb", "\xc3\xa9" }) |bad| {
        try testing.expect(!valueAllowed(bad));
    }
}
