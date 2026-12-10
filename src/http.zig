//! Header fields as burrow handles them: a list of name/value pairs, in
//! order, with duplicates kept. The type is cyclone's, so stored alternates
//! and client requests can be passed between the two without copying.

const std = @import("std");
const cyclone = @import("cyclone");

pub const Field = cyclone.format.http.Field;

/// The first value of `name` (case-insensitive), as Go's `Header.Get`.
pub fn get(fields: []const Field, name: []const u8) ?[]const u8 {
    for (fields) |f| if (std.ascii.eqlIgnoreCase(f.name, name)) return f.value;
    return null;
}

pub fn has(fields: []const Field, name: []const u8) bool {
    return get(fields, name) != null;
}

/// Iterates the values of `name`, in order.
pub fn values(fields: []const Field, name: []const u8) ValueIterator {
    return .{ .fields = fields, .name = name };
}

pub const ValueIterator = struct {
    fields: []const Field,
    name: []const u8,
    i: usize = 0,

    pub fn next(it: *ValueIterator) ?[]const u8 {
        while (it.i < it.fields.len) {
            const f = it.fields[it.i];
            it.i += 1;
            if (std.ascii.eqlIgnoreCase(f.name, it.name)) return f.value;
        }
        return null;
    }
};

/// A copy of `fields` without `name`, then with `name: value` appended
/// when `value` is not null (Go's `Header.Set` / `Header.Del`).
pub fn set(arena: std.mem.Allocator, fields: []const Field, name: []const u8, value: ?[]const u8) ![]Field {
    var out: std.ArrayList(Field) = try .initCapacity(arena, fields.len + 1);
    for (fields) |f| if (!std.ascii.eqlIgnoreCase(f.name, name)) out.appendAssumeCapacity(f);
    if (value) |v| out.appendAssumeCapacity(.{ .name = name, .value = v });
    return out.items;
}

/// A deep copy of `fields`; meant for an arena, which frees it.
pub fn dupe(arena: std.mem.Allocator, fields: []const Field) ![]Field {
    const out = try arena.alloc(Field, fields.len);
    for (fields, out) |f, *o| o.* = .{ .name = try arena.dupe(u8, f.name), .value = try arena.dupe(u8, f.value) };
    return out;
}

/// Hop-by-hop fields (RFC 9110 §7.6.1) and those the transport sets
/// itself: never copied between connections.
pub const hop_by_hop = [_][]const u8{
    "Connection",     "Keep-Alive",          "Proxy-Connection", "Transfer-Encoding",
    "TE",             "Trailer",             "Upgrade",          "Proxy-Authenticate",
    "Content-Length", "Proxy-Authorization",
};

pub fn isHopByHop(name: []const u8) bool {
    for (hop_by_hop) |h| if (std.ascii.eqlIgnoreCase(h, name)) return true;
    return false;
}

/// A field burrow keeps with a response whose body a plugin changed: the
/// parent's strong ETag, which the stored (weak) one was made from, so a
/// 304 to it still freshens the stored response. burrow's own: never sent
/// to a client, and dropped from a parent's response.
pub const transformed_from = "Burrow-Transformed-From";

/// Whether a stored or received field may go to a client as it is: not
/// hop-by-hop, not Content-Length (std's server writes its own), not
/// burrow's own (`transformed_from`), and no CR or LF that would split it.
pub fn sendable(f: Field) bool {
    if (isHopByHop(f.name) or std.ascii.eqlIgnoreCase(f.name, "Content-Length")) return false;
    if (std.ascii.eqlIgnoreCase(f.name, transformed_from)) return false;
    return std.mem.indexOfAny(u8, f.name, "\r\n") == null and std.mem.indexOfAny(u8, f.value, "\r\n") == null;
}

/// `fields` that are `sendable`, allocated with `a`.
pub fn sendableFields(a: std.mem.Allocator, fields: []const Field) ![]const Field {
    var out: std.ArrayList(Field) = try .initCapacity(a, fields.len);
    for (fields) |f| if (sendable(f)) out.appendAssumeCapacity(f);
    return out.items;
}

/// An HTTP-date (RFC 1123, RFC 850 or asctime) in seconds since the epoch;
/// null if it does not parse.
pub fn parseDate(text: []const u8) ?i64 {
    const t = cyclone.select.parseDate(text);
    return if (t == 0) null else t;
}

/// The HTTP-date in field `name`, if present and valid.
pub fn getDate(fields: []const Field, name: []const u8) ?i64 {
    return parseDate(get(fields, name) orelse return null);
}

/// Formats `secs` as an IMF-fixdate into `buf`.
pub fn formatDate(buf: *[29]u8, secs: i64) []const u8 {
    return cyclone.conditional.formatDate(buf, secs);
}

test "dupe" {
    var arena: std.heap.ArenaAllocator = .init(std.testing.allocator);
    defer arena.deinit();
    const src = [_]Field{ .{ .name = "A", .value = "1" }, .{ .name = "Bb", .value = "22" } };
    const d = try dupe(arena.allocator(), &src);
    try std.testing.expectEqualStrings("22", get(d, "bb").?);
    try std.testing.expect(d[1].value.ptr != src[1].value.ptr);
}

test "dates round trip" {
    var buf: [29]u8 = undefined;
    const s = formatDate(&buf, 784111777);
    try std.testing.expectEqualStrings("Sun, 06 Nov 1994 08:49:37 GMT", s);
    try std.testing.expectEqual(@as(?i64, 784111777), parseDate(s));
    try std.testing.expectEqual(@as(?i64, null), parseDate("garbage"));
}
