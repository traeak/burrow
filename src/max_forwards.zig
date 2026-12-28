//! The `Max-Forwards` field (RFC 9110 §7.6.2): how often an OPTIONS or a
//! TRACE may still be sent on. burrow takes one off, and answers itself what
//! may not go further. For other methods it means nothing, and is passed on
//! as it came.

const std = @import("std");
const http = @import("http.zig");
const Field = http.Field;

/// The field is passed on as it came (BURROW_TEST_IGNORE_MAX_FORWARDS): the
/// control of tools/check-loop.sh.
pub var test_ignore: bool = false;

const name = "Max-Forwards";

/// How often the request may be sent on; null for no limit. Two fields, or
/// one that is no number, can't be counted down.
pub fn of(method: []const u8, fields: []const Field) error{Invalid}!?u32 {
    if (!std.mem.eql(u8, method, "OPTIONS") and !std.mem.eql(u8, method, "TRACE")) return null;
    if (test_ignore) return null;
    var it = http.values(fields, name);
    const text = it.next() orelse return null;
    if (it.next() != null or text.len == 0) return error.Invalid;
    var n: u32 = 0;
    // One larger than burrow counts to is the largest it does.
    for (text) |c| n = switch (c) {
        '0'...'9' => n *| 10 +| (c - '0'),
        else => return error.Invalid,
    };
    return n;
}

/// `fields` for the next hop, which `left`, not 0, lets them reach.
pub fn next(arena: std.mem.Allocator, fields: []const Field, left: u32) error{OutOfMemory}![]Field {
    return http.set(arena, fields, name, try std.fmt.allocPrint(arena, "{d}", .{left - 1}));
}

/// A TRACE as it came, for its answer's content (`message/http`, RFC 9110
/// §9.3.8), without what it may have of credentials.
pub fn message(arena: std.mem.Allocator, target: []const u8, version: []const u8, fields: []const Field) error{OutOfMemory}![]const u8 {
    var out: std.ArrayList(u8) = .empty;
    try out.print(arena, "TRACE {s} {s}\r\n", .{ target, version });
    for (fields) |f| {
        const secret = for ([_][]const u8{ "Authorization", "Proxy-Authorization", "Cookie" }) |s| {
            if (std.ascii.eqlIgnoreCase(f.name, s)) break true;
        } else false;
        if (!secret) try out.print(arena, "{s}: {s}\r\n", .{ f.name, f.value });
    }
    try out.appendSlice(arena, "\r\n");
    return out.items;
}

const testing = std.testing;

test of {
    const cases = [_]struct { []const u8, error{Invalid}!?u32 }{
        .{ "0", 0 },
        .{ "1", 1 },
        .{ "010", 10 },
        .{ "4294967295", 4294967295 },
        .{ "4294967296", 4294967295 },
        .{ "99999999999999999999999999", 4294967295 },
        .{ "", error.Invalid },
        .{ "-1", error.Invalid },
        .{ "+1", error.Invalid },
        .{ "1, 2", error.Invalid },
        .{ "x", error.Invalid },
    };
    for (cases) |c| {
        const fields = [_]Field{ .{ .name = "A", .value = "7" }, .{ .name = "max-forwards", .value = c[0] } };
        try testing.expectEqual(c[1], of("TRACE", &fields));
        try testing.expectEqual(c[1], of("OPTIONS", &fields));
        for ([_][]const u8{ "GET", "POST", "options" }) |m| try testing.expectEqual(null, try of(m, &fields));
    }
    try testing.expectEqual(null, try of("TRACE", &.{}));
    const one: Field = .{ .name = name, .value = "1" };
    try testing.expectError(error.Invalid, of("TRACE", &.{ one, one }));
}

test "one less for the next hop" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const fields = [_]Field{ .{ .name = "max-forwards", .value = "3" }, .{ .name = "A", .value = "1" } };
    const out = try next(arena.allocator(), &fields, 3);
    try testing.expectEqual(2, out.len);
    try testing.expectEqualStrings("2", http.get(out, name).?);
}

test "a TRACE's message has no credentials" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    try testing.expectEqualStrings("TRACE /a?b HTTP/1.1\r\nHost: h\r\nVia: 1.1 x\r\n\r\n", try message(arena.allocator(), "/a?b", "HTTP/1.1", &.{
        .{ .name = "Host", .value = "h" },
        .{ .name = "cookie", .value = "s=1" },
        .{ .name = "Authorization", .value = "Basic x" },
        .{ .name = "Via", .value = "1.1 x" },
    }));
}
