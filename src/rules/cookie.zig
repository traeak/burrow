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
//!
//! Also the attributes of a Set-Cookie response field: one cookie's
//! name=value, then attributes separated by ';' (RFC 6265bis section 4.1.1).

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

/// A Set-Cookie attribute, for setCookieAttribute.
pub const Attribute = enum(u8) {
    expires,
    max_age,
    domain,
    path,
    same_site,
    secure,
    http_only,
    partitioned,

    /// As the attribute is written; a field's attribute matches it in any case.
    pub fn name(attr: Attribute) []const u8 {
        return switch (attr) {
            .expires => "Expires",
            .max_age => "Max-Age",
            .domain => "Domain",
            .path => "Path",
            .same_site => "SameSite",
            .secure => "Secure",
            .http_only => "HttpOnly",
            .partitioned => "Partitioned",
        };
    }

    /// Whether the attribute is present or not, without a value.
    pub fn isFlag(attr: Attribute) bool {
        return attr == .secure or attr == .http_only or attr == .partitioned;
    }

    /// The attribute named text, in any case.
    pub fn parse(text: []const u8) ?Attribute {
        for (std.enums.values(Attribute)) |attr| {
            if (std.ascii.eqlIgnoreCase(text, attr.name())) {
                return attr;
            }
        }
        return null;
    }
};

/// Whether value can be an attribute's value: not empty, and av-octets,
/// which leave out controls and ';' (RFC 6265bis section 4.1.1). A ';' would
/// start another attribute.
pub fn attributeValueAllowed(value: []const u8) bool {
    if (value.len == 0) {
        return false;
    }
    for (value) |ch| {
        if (ch < ' ' or 0x7f <= ch or ch == ';') {
            return false;
        }
    }
    return true;
}

/// Whether a literal value fits attr where browsers check it: SameSite is
/// Strict, Lax or None, and Max-Age a whole number of seconds.
pub fn attributeLiteralAllowed(attr: Attribute, value: []const u8) bool {
    if (!attributeValueAllowed(value)) {
        return false;
    }
    return switch (attr) {
        .same_site => for ([_][]const u8{ "Strict", "Lax", "None" }) |v| {
            if (std.ascii.eqlIgnoreCase(value, v)) {
                break true;
            }
        } else false,
        .max_age => blk: {
            const digits = if (value[0] == '-') value[1..] else value;
            if (digits.len == 0) {
                break :blk false;
            }
            for (digits) |ch| {
                if (!std.ascii.isDigit(ch)) {
                    break :blk false;
                }
            }
            break :blk true;
        },
        else => true,
    };
}

pub const AttributeEdit = union(enum) {
    /// Replace the attribute's first occurrence and drop later ones, or
    /// append it. A flag's value is ignored.
    set: []const u8,
    /// Drop every occurrence.
    remove,
};

/// Writes the Set-Cookie field value field, with change applied to attr,
/// into dst; the cookie's pair first, then its attributes, separated by
/// "; ". Only for the cookie named name, or any with null. Returns null when
/// the field is another cookie's or doesn't change, and error.NoSpaceLeft
/// when the result doesn't fit in dst.
pub fn editAttribute(dst: []u8, field: []const u8, name: ?[]const u8, attr: Attribute, change: AttributeEdit) error{NoSpaceLeft}!?[]u8 {
    const semi = std.mem.indexOfScalar(u8, field, ';') orelse field.len;
    const pair = trim(field[0..semi]);
    if (pair.len == 0) {
        return null;
    }
    if (name) |n| {
        const eq = std.mem.indexOfScalar(u8, pair, '=') orelse return null;
        if (!std.mem.eql(u8, trim(pair[0..eq]), n)) {
            return null;
        }
    }
    var out: std.Io.Writer = .fixed(dst);
    out.writeAll(pair) catch return error.NoSpaceLeft;
    var found = false;
    var rest = if (semi == field.len) "" else field[semi + 1 ..];
    while (rest.len != 0) {
        const end = std.mem.indexOfScalar(u8, rest, ';') orelse rest.len;
        const text = trim(rest[0..end]);
        rest = if (end == rest.len) "" else rest[end + 1 ..];
        if (text.len == 0) {
            continue;
        }
        const attr_name = trim(text[0 .. std.mem.indexOfScalar(u8, text, '=') orelse text.len]);
        if (std.ascii.eqlIgnoreCase(attr_name, attr.name())) {
            if (change == .set and !found) {
                try writeAttribute(&out, attr, change.set);
            }
            found = true;
            continue;
        }
        try writeSep(&out);
        out.writeAll(text) catch return error.NoSpaceLeft;
    }
    switch (change) {
        .remove => if (!found) return null,
        .set => |value| if (!found) try writeAttribute(&out, attr, value),
    }
    if (std.mem.eql(u8, out.buffered(), field)) {
        return null;
    }
    return out.buffered();
}

fn writeAttribute(out: *std.Io.Writer, attr: Attribute, value: []const u8) error{NoSpaceLeft}!void {
    try writeSep(out);
    out.writeAll(attr.name()) catch return error.NoSpaceLeft;
    if (!attr.isFlag()) {
        out.writeByte('=') catch return error.NoSpaceLeft;
        out.writeAll(value) catch return error.NoSpaceLeft;
    }
}

const testing = std.testing;

test "editAttribute: set, replace and remove, for one cookie or any" {
    var buf: [128]u8 = undefined;
    const Case = struct { description: []const u8, field: []const u8, name: ?[]const u8, attr: Attribute, change: AttributeEdit, want: ?[]const u8 };
    const cases = [_]Case{
        .{ .description = "appends a missing attribute", .field = "sid=1; Path=/", .name = "sid", .attr = .same_site, .change = .{ .set = "Lax" }, .want = "sid=1; Path=/; SameSite=Lax" },
        .{ .description = "replaces in place, in any case", .field = "sid=1; samesite=None; Path=/", .name = "sid", .attr = .same_site, .change = .{ .set = "Lax" }, .want = "sid=1; SameSite=Lax; Path=/" },
        .{ .description = "drops later duplicates", .field = "sid=1; Max-Age=5; max-age=9", .name = null, .attr = .max_age, .change = .{ .set = "60" }, .want = "sid=1; Max-Age=60" },
        .{ .description = "a flag has no value", .field = "sid=1", .name = null, .attr = .secure, .change = .{ .set = "ignored" }, .want = "sid=1; Secure" },
        .{ .description = "a flag already there is no change", .field = "sid=1; Secure", .name = null, .attr = .secure, .change = .{ .set = "" }, .want = null },
        .{ .description = "removes every occurrence", .field = "sid=1; HttpOnly; Path=/; httponly", .name = "sid", .attr = .http_only, .change = .remove, .want = "sid=1; Path=/" },
        .{ .description = "removing a missing attribute is no change", .field = "sid=1; Path=/", .name = "sid", .attr = .domain, .change = .remove, .want = null },
        .{ .description = "another cookie is left", .field = "other=1; Path=/", .name = "sid", .attr = .secure, .change = .{ .set = "" }, .want = null },
        .{ .description = "a cookie name is exact", .field = "SID=1", .name = "sid", .attr = .secure, .change = .{ .set = "" }, .want = null },
        .{ .description = "spacing is normalized", .field = " sid=1 ;Path=/ ;; Secure", .name = "sid", .attr = .path, .change = .{ .set = "/app" }, .want = "sid=1; Path=/app; Secure" },
        .{ .description = "an attribute's prefix is another name", .field = "sid=1; Pathx=/", .name = null, .attr = .path, .change = .remove, .want = null },
        .{ .description = "an empty field is left", .field = "", .name = null, .attr = .secure, .change = .{ .set = "" }, .want = null },
    };
    for (cases) |c| {
        errdefer std.debug.print("case: {s}\n", .{c.description});
        const got = try editAttribute(&buf, c.field, c.name, c.attr, c.change);
        if (c.want) |want| {
            try testing.expectEqualStrings(want, got.?);
        } else {
            try testing.expectEqual(@as(?[]u8, null), got);
        }
    }
    var small: [8]u8 = undefined;
    try testing.expectError(error.NoSpaceLeft, editAttribute(&small, "sid=1", null, .same_site, .{ .set = "Strict" }));
}

test "attribute names and values" {
    try testing.expectEqual(Attribute.same_site, Attribute.parse("samesite").?);
    try testing.expectEqual(Attribute.max_age, Attribute.parse("Max-Age").?);
    try testing.expectEqual(@as(?Attribute, null), Attribute.parse("MaxAge"));
    try testing.expect(attributeLiteralAllowed(.same_site, "lax"));
    try testing.expect(!attributeLiteralAllowed(.same_site, "Loose"));
    try testing.expect(attributeLiteralAllowed(.max_age, "-1"));
    try testing.expect(!attributeLiteralAllowed(.max_age, "1h"));
    try testing.expect(attributeLiteralAllowed(.expires, "Wed, 21 Oct 2026 07:28:00 GMT"));
    for ([_][]const u8{ "", "a;b", "a\r\nb" }) |bad| {
        try testing.expect(!attributeValueAllowed(bad));
    }
}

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
