//! The `Via` field (RFC 9110 §7.6.3): burrow, a gateway, adds itself to each
//! request it sends on, and so knows one that has been here before: it is
//! going round in a loop of rules and parents, and is refused.

const std = @import("std");
const http = @import("http.zig");
const Field = http.Field;

/// Requests go on without it, so none is known again (BURROW_TEST_NO_VIA):
/// the control of tools/check-loop.sh.
pub var test_none: bool = false;

/// This process's name in `Via`: a pseudonym, as the field allows, so that
/// no host's name leaves the site by it. Made anew at each start, so that no
/// two burrows share one: a request through several tiers is no loop.
pub const Via = struct {
    name: [prefix.len + 16]u8 = (prefix ++ "0000000000000000").*,

    const prefix = "burrow-";

    pub fn init(io: std.Io) Via {
        var b: [8]u8 = undefined;
        io.random(&b);
        var v: Via = .{};
        _ = std.fmt.bufPrint(v.name[prefix.len..], "{x:0>16}", .{std.mem.readInt(u64, &b, .little)}) catch unreachable;
        return v;
    }

    /// Whether a request with these fields was sent on by this process. The
    /// name is looked for anywhere in them: it is random, so nothing else
    /// has it, however the hops between wrote the list or their comments.
    pub fn passed(v: *const Via, fields: []const Field) bool {
        var it = http.values(fields, "Via");
        while (it.next()) |value| if (std.mem.indexOf(u8, value, &v.name) != null) return true;
        return false;
    }

    /// `fields` with this hop's member last, on a line of its own, which
    /// adds it to the list (RFC 9110 §5.3). `proto` is the version the
    /// request came with, as in `HTTP/1.1`; the name of HTTP is left out.
    pub fn add(v: *const Via, arena: std.mem.Allocator, fields: []const Field, proto: []const u8) error{OutOfMemory}![]Field {
        if (test_none) return arena.dupe(Field, fields);
        const version = if (std.mem.startsWith(u8, proto, "HTTP/")) proto["HTTP/".len..] else proto;
        const out = try arena.alloc(Field, fields.len + 1);
        @memcpy(out[0..fields.len], fields);
        out[fields.len] = .{ .name = "Via", .value = try std.mem.concat(arena, u8, &.{ version, " ", &v.name }) };
        return out;
    }
};

const testing = std.testing;

test "each has a name of its own, and knows only that" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const one: Via = .init(testing.io);
    const two: Via = .init(testing.io);
    try testing.expect(!std.mem.eql(u8, &one.name, &two.name));

    const sent = [_]Field{ .{ .name = "Via", .value = "1.0 fred, 1.1 p.example.net (a, b)" }, .{ .name = "X", .value = "y" } };
    try testing.expect(!one.passed(&sent));
    const once = try one.add(a, &sent, "HTTP/1.1");
    try testing.expectEqual(3, once.len);
    try testing.expectEqualStrings(sent[0].value, once[0].value);
    try testing.expectEqualStrings("Via", once[2].name);
    try testing.expectEqualStrings(try std.mem.concat(a, u8, &.{ "1.1 ", &one.name }), once[2].value);
    try testing.expect(one.passed(once) and !two.passed(once));

    // Through another, on a later line, or in one line with others.
    const twice = try two.add(a, once, "HTTP/2");
    try testing.expectEqualStrings(try std.mem.concat(a, u8, &.{ "2 ", &two.name }), twice[3].value);
    try testing.expect(one.passed(twice) and two.passed(twice));
    const joined = try std.mem.concat(a, u8, &.{ "1.0 fred,1.1 ", &one.name, " (x), 2 lucy" });
    try testing.expect(one.passed(&.{.{ .name = "via", .value = joined }}));
    // In another field it says nothing.
    try testing.expect(!one.passed(&.{.{ .name = "X", .value = joined }}));
}
