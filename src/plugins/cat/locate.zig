//! Where a request has its Common Access Tokens (CTA-5007-B §4.4), and
//! the request without them: what its claims are held against, and what
//! is cached and asked of a parent.

const std = @import("std");
const http = @import("../../http.zig");
const Allocator = std.mem.Allocator;

pub const standard_field = "CTA-Common-Access-Token";

pub const Where = struct {
    /// The request field.
    field: []const u8 = standard_field,
    /// The parameter, in the query or the path.
    name: []const u8 = "CAT",
    /// The cookie; "": none is looked at.
    cookie: []const u8 = "",
};

/// §4.4: at least six are processed.
const max_tokens = 8;
/// Of all together; §4.3.1.1 has it be 4096 at least.
pub const max_len = 8192;

pub const Found = struct {
    /// In the order they are processed. One that is not even the text of
    /// a token is here too.
    tokens: []const []const u8,
    url: []const u8,
    fields: []const http.Field,
};

pub fn find(arena: Allocator, url: []const u8, fields: []const http.Field, where: Where) error{OutOfMemory}!Found {
    var tokens: Tokens = .{};
    const clean = try fromUrl(arena, url, where.name, &tokens);
    const rest = if (where.cookie.len == 0) fields else try fromCookies(arena, fields, where.cookie, &tokens);
    // The field alone is processed if it is there (§4.4). Those elsewhere
    // are cut all the same: they are no less a secret, to the log and to
    // the parent, and would each have a stored response of their own.
    var lines = http.values(fields, where.field);
    if (lines.next()) |line| {
        // An Item has one line (RFC 8941 §4.2).
        const token = if (lines.next() == null) item(line) else "";
        return .{ .tokens = try arena.dupe([]const u8, &.{token}), .url = clean, .fields = try http.set(arena, rest, where.field, null) };
    }
    return .{ .tokens = try arena.dupe([]const u8, tokens.all[0..tokens.count]), .url = clean, .fields = rest };
}

const Tokens = struct {
    all: [max_tokens][]const u8 = undefined,
    count: usize = 0,
    len: usize = 0,

    /// More than there is room for are as if not there.
    fn add(t: *Tokens, token: []const u8) void {
        if (t.count == max_tokens or max_len < t.len + token.len) return;
        t.all[t.count] = token;
        t.count += 1;
        t.len += token.len;
    }
};

/// The token in the field: a Structured Field Item (RFC 8941 §3.3), a
/// String or a Token, whose parameters mean nothing. A Token may not
/// begin with a digit, as every CAT does; the document's own examples
/// are sent that way all the same, so it is taken.
fn item(line: []const u8) []const u8 {
    const text = std.mem.trim(u8, line, " ");
    if (text.len != 0 and text[0] == '"') {
        const end = std.mem.indexOfScalarPos(u8, text, 1, '"') orelse return "";
        return if (end + 1 == text.len or text[end + 1] == ';') text[1..end] else "";
    }
    return text[0 .. std.mem.indexOfScalar(u8, text, ';') orelse text.len];
}

/// `url` without its tokens: path parameters (`;CAT=`, RFC 6570 §3.2.7)
/// and those of the query (`?CAT=`, `&CAT=`, §3.2.8), left to right.
fn fromUrl(arena: Allocator, url: []const u8, name: []const u8, tokens: *Tokens) error{OutOfMemory}![]const u8 {
    const host = if (std.mem.indexOf(u8, url, "://")) |i| i + 3 else 0;
    const path = std.mem.indexOfAnyPos(u8, url, host, "/?") orelse return url;
    if (std.mem.indexOfPos(u8, url, path, name) == null) return url;
    var out: std.ArrayList(u8) = try .initCapacity(arena, url.len);
    out.appendSliceAssumeCapacity(url[0..path]);
    var in_query = false;
    var cut = false;
    var i = path;
    while (i < url.len) {
        const c = url[i];
        const before = if (in_query) c == '&' else c == ';' or c == '?';
        const was_query = in_query;
        if (c == '?') in_query = true;
        i += 1;
        if (!before) {
            out.appendAssumeCapacity(c);
            continue;
        }
        var keep = true;
        while (std.mem.startsWith(u8, url[i..], name) and i + name.len < url.len and url[i + name.len] == '=') {
            const start = i + name.len + 1;
            var end = std.mem.indexOfAnyPos(u8, url, start, ":/?#[]@!$&'()*+,;=") orelse url.len;
            // Its padding, which a template expands percent-encoded.
            const text = url[start..end];
            while (end < url.len and url[end] == '=') end += 1;
            tokens.add(unpadded(text));
            cut = true;
            // §4.6.10: up to a sub-delimiter, that goes and what is before
            // the name stays; up to anything else, the other way around.
            if (end < url.len and std.mem.indexOfScalar(u8, "!$&'()*+,;=", url[end]) != null) {
                i = end + 1;
                continue;
            }
            i = end;
            keep = false;
            in_query = was_query;
            break;
        }
        if (keep) out.appendAssumeCapacity(c);
    }
    // `?CAT=...&` leaves a query with nothing in it: the same URL as with
    // none.
    if (cut and out.items[out.items.len - 1] == '?') out.items.len -= 1;
    return out.items;
}

fn unpadded(text: []const u8) []const u8 {
    var out = text;
    while (std.ascii.endsWithIgnoreCase(out, "%3d")) out = out[0 .. out.len - 3];
    return out;
}

/// `fields` without the cookies called `name`.
fn fromCookies(arena: Allocator, fields: []const http.Field, name: []const u8, tokens: *Tokens) error{OutOfMemory}![]const http.Field {
    var out: std.ArrayList(http.Field) = try .initCapacity(arena, fields.len);
    for (fields) |f| {
        if (!std.ascii.eqlIgnoreCase(f.name, "Cookie")) {
            out.appendAssumeCapacity(f);
            continue;
        }
        var left: std.ArrayList(u8) = try .initCapacity(arena, f.value.len + 2);
        var found = false;
        var it = std.mem.splitScalar(u8, f.value, ';');
        while (it.next()) |raw| {
            const one = std.mem.trim(u8, raw, " \t");
            if (one.len == 0) continue;
            const eq = std.mem.indexOfScalar(u8, one, '=') orelse one.len;
            if (eq != one.len and std.mem.eql(u8, one[0..eq], name)) {
                // RFC 6265 §4.1.1: a value may be in quotes.
                tokens.add(std.mem.trim(u8, one[eq + 1 ..], "\""));
                found = true;
                continue;
            }
            if (left.items.len != 0) try left.appendSlice(arena, "; ");
            try left.appendSlice(arena, one);
        }
        if (!found) out.appendAssumeCapacity(f) else if (left.items.len != 0) out.appendAssumeCapacity(.{ .name = f.name, .value = left.items });
    }
    return out.items;
}

const testing = std.testing;

fn expect(where: Where, url: []const u8, fields: []const http.Field, want: []const []const u8, clean: []const u8, rest: []const http.Field) !void {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const got = try find(arena.allocator(), url, fields, where);
    errdefer std.debug.print("{s}: {d} tokens, leaves {s}\n", .{ url, got.tokens.len, got.url });
    try testing.expectEqual(want.len, got.tokens.len);
    for (want, got.tokens) |w, g| try testing.expectEqualStrings(w, g);
    try testing.expectEqualStrings(clean, got.url);
    try testing.expectEqualDeep(rest, got.fields);
}

test "tokens in a URL, and the URL without them" {
    const cases = [_]struct { []const u8, []const []const u8, []const u8 }{
        .{ "http://h/a?CAT=x-_1", &.{"x-_1"}, "http://h/a" },
        .{ "http://h/a?CAT=x&b=1", &.{"x"}, "http://h/a?b=1" },
        .{ "http://h/a?b=1&CAT=x", &.{"x"}, "http://h/a?b=1" },
        .{ "http://h/a?b=1&CAT=x&c=2", &.{"x"}, "http://h/a?b=1&c=2" },
        .{ "http://h/a?CAT=x&", &.{"x"}, "http://h/a" },
        .{ "http://h/a?CAT=x==&b=1", &.{"x"}, "http://h/a?b=1" },
        .{ "http://h/a?CAT=x%3D%3d", &.{"x"}, "http://h/a" },
        .{ "http://h/a;CAT=x/b.ts", &.{"x"}, "http://h/a/b.ts" },
        .{ "http://h/a;CAT=x;v=1/b.ts?c", &.{"x"}, "http://h/a;v=1/b.ts?c" },
        .{ "http://h/a;v=1;CAT=x=/b.ts", &.{"x"}, "http://h/a;v=1/b.ts" },
        .{ "http://h/a;CAT=x", &.{"x"}, "http://h/a" },
        .{ "http://h?CAT=x", &.{"x"}, "http://h" },
        // Several, left to right.
        .{ "http://h/a;CAT=x;CAT=y/b?CAT=z&CAT=w&c=1", &.{ "x", "y", "z", "w" }, "http://h/a/b?c=1" },
        .{ "http://h/a?CAT=x&CAT=y", &.{ "x", "y" }, "http://h/a" },
        // Not tokens: other names, another case, a place of neither form.
        .{ "http://h/a?XCAT=x&CATS=y&cat=z&CAT", &.{}, "http://h/a?XCAT=x&CATS=y&cat=z&CAT" },
        .{ "http://h/CAT=x?b=1;CAT=y", &.{}, "http://h/CAT=x?b=1;CAT=y" },
        .{ "http://CAT=x/", &.{}, "http://CAT=x/" },
        // Empty, or not a token's text: there all the same.
        .{ "http://h/a?CAT=", &.{""}, "http://h/a" },
        .{ "http://h/a?CAT=x.y%20", &.{"x.y%20"}, "http://h/a" },
        // What a reserved character ends goes on from it.
        .{ "http://h/a?CAT=x/../b", &.{"x"}, "http://h/a/../b" },
    };
    for (cases) |c| try expect(.{}, c[0], &.{}, c[1], c[2], &.{});
    try expect(.{ .name = "t" }, "http://h/a?t=x&CAT=y", &.{}, &.{"x"}, "http://h/a?CAT=y", &.{});
    // More than are processed are cut too.
    try expect(.{}, "http://h/?" ++ "CAT=x&CAT=x&CAT=x&CAT=x&CAT=x&CAT=x&CAT=x&CAT=x&CAT=x&", &.{}, &.{
        "x",
        "x",
        "x",
        "x",
        "x",
        "x",
        "x",
        "x",
    }, "http://h/", &.{});
}

test "the field, and only it when it is there" {
    const other: http.Field = .{ .name = "Accept", .value = "*/*" };
    const url = "http://h/a?CAT=x";
    const cases = [_][2][]const u8{
        .{ "0oRD", "0oRD" },
        .{ "\"0oRD==\"", "0oRD==" },
        .{ " 0oRD;a=1", "0oRD" },
        .{ "\"0oRD\";a=\"b\"", "0oRD" },
        .{ "\"0oRD", "" },
        .{ "\"0oRD\"x", "" },
        .{ "", "" },
    };
    for (cases) |c| try expect(.{}, url, &.{ .{ .name = "cta-common-access-token", .value = c[0] }, other }, &.{c[1]}, "http://h/a", &.{other});
    // Two lines are no Item.
    const line: http.Field = .{ .name = standard_field, .value = "0oRD" };
    try expect(.{}, url, &.{ line, other, line }, &.{""}, "http://h/a", &.{other});
    try expect(.{ .field = "X-Token" }, "http://h/a", &.{ line, .{ .name = "X-Token", .value = "y" } }, &.{"y"}, "http://h/a", &.{line});
}

test "cookies, where one is named" {
    const jar: http.Field = .{ .name = "Cookie", .value = "a=1; CAT=x; b=2" };
    const alone: http.Field = .{ .name = "cookie", .value = "CAT=\"y\"" };
    try expect(.{}, "http://h/a", &.{jar}, &.{}, "http://h/a", &.{jar});
    try expect(.{ .cookie = "CAT" }, "http://h/a?CAT=z", &.{ jar, alone }, &.{ "z", "x", "y" }, "http://h/a", &.{.{ .name = "Cookie", .value = "a=1; b=2" }});
    try expect(.{ .cookie = "c" }, "http://h/a", &.{jar}, &.{}, "http://h/a", &.{jar});
}
