//! Replays parent selection data written by Go grove's own chash, so the
//! consistent hash picks the same first parent (ATS's ring). The caching rules
//! follow RFC 9111 and are tested in rfc.zig instead.
//!
//! Regenerate `testdata/go_golden.tsv` from a trafficcontrol checkout with
//! the generator in `testdata/go_golden_gen.go.txt`, added to the module
//! by an overlay rather than written into it (its imports name the module
//! github.com/apache/trafficcontrol/v8: change them to match the checkout's
//! go.mod if that differs):
//!
//!   D=$TC/grove/zzgolden
//!   printf '{"Replace":{"%s/main.go":"%s"}}' $D $PWD/src/testdata/go_golden_gen.go.txt > /tmp/overlay.json
//!   (cd $TC && GOFLAGS=-mod=vendor go run -overlay /tmp/overlay.json ./grove/zzgolden) > src/testdata/go_golden.tsv

const std = @import("std");
const cast = @import("cast").cast;
const testing = std.testing;
const http = @import("http.zig");
const chash = @import("chash.zig");
const Field = http.Field;

const golden = @embedFile("testdata/go_golden.tsv");

fn unescape(arena: std.mem.Allocator, s: []const u8) ![]const u8 {
    if (std.mem.indexOfScalar(u8, s, '\\') == null) return s;
    var out: std.ArrayList(u8) = .empty;
    var i: usize = 0;
    while (i < s.len) : (i += 1) {
        if (s[i] == '\\' and i + 1 < s.len) {
            i += 1;
            try out.append(arena, switch (s[i]) {
                't' => '\t',
                'n' => '\n',
                else => s[i],
            });
        } else try out.append(arena, s[i]);
    }
    return out.items;
}

test "parent selection matches Go grove's chash" {
    const sets = [_][]const chash.Ring.Node{
        &.{ .{ .name = "http://a.example" }, .{ .name = "http://b.example" }, .{ .name = "http://c.example" } },
        &.{ .{ .name = "http://a.example" }, .{ .name = "http://b.example", .weight = 0.5 }, .{ .name = "http://c.example:8080", .weight = 2 } },
        &.{ .{ .name = "https://x.example", .proxy_host = "proxy1.example" }, .{ .name = "https://y.example", .proxy_host = "proxy2.example" } },
    };
    var rings: [sets.len]chash.Ring = undefined;
    for (sets, &rings) |s, *r| r.* = try .init(testing.allocator, s, chash.default_replicas);
    defer for (&rings) |*r| r.deinit(testing.allocator);

    var lines = std.mem.splitScalar(u8, golden, '\n');
    var n: usize = 0;
    while (lines.next()) |line| {
        if (!std.mem.startsWith(u8, line, "chash\t")) continue;
        var cols = std.mem.splitScalar(u8, line, '\t');
        _ = cols.next();
        const si = try std.fmt.parseInt(usize, cols.next().?, 10);
        const name = cols.next().?;
        const failures = try std.fmt.parseInt(usize, cols.next().?, 10);
        const want = cols.next().?;
        // Only the first choice: retries go to the next distinct parent,
        // where Go grove takes the next ring point (often the same one).
        if (failures != 0) continue;
        const got = sets[si][rings[si].parent(name, failures).?].name;
        testing.expectEqualStrings(want, got) catch |err| {
            std.debug.print("set {d} name '{s}' failures {d}\n", .{ si, name, failures });
            return err;
        };
        n += 1;
    }
    try testing.expectEqual(cast(usize, 3 * 6), n);
}
