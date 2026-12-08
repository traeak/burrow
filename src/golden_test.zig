//! Replays golden data written by Go grove's own code (go-rfc and chash),
//! so the port is checked against what Go grove does rather than against
//! a reading of it.
//!
//! Regenerate `testdata/go_golden.tsv` from a trafficcontrol checkout with
//! the generator in `testdata/go_golden_gen.go.txt`, added to the module
//! by an overlay rather than written into it:
//!
//!   D=$TC/grove/zzgolden
//!   printf '{"Replace":{"%s/main.go":"%s"}}' $D $PWD/src/testdata/go_golden_gen.go.txt > /tmp/overlay.json
//!   (cd $TC && GOFLAGS=-mod=vendor go run -overlay /tmp/overlay.json ./grove/zzgolden) > src/testdata/go_golden.tsv

const std = @import("std");
const testing = std.testing;
const rfc = @import("rfc.zig");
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

test "cache-control parsing matches go-rfc" {
    var a: std.heap.ArenaAllocator = .init(testing.allocator);
    defer a.deinit();
    const ar = a.allocator();
    var lines = std.mem.splitScalar(u8, golden, '\n');
    var n: usize = 0;
    while (lines.next()) |line| {
        if (!std.mem.startsWith(u8, line, "cc\t")) continue;
        var cols = std.mem.splitScalar(u8, line, '\t');
        _ = cols.next();
        const value = try unescape(ar, cols.next().?);
        const want = try unescape(ar, cols.next().?);
        const fields: []const Field = &.{.{ .name = "Cache-Control", .value = value }};
        const cc = try rfc.parseCacheControl(ar, fields);
        // Go's map: last value wins, keys sorted.
        var map: std.StringArrayHashMapUnmanaged([]const u8) = .empty;
        for (cc.entries) |e| try map.put(ar, e.key, e.value);
        const keys = try ar.dupe([]const u8, map.keys());
        std.mem.sortUnstable([]const u8, keys, {}, struct {
            fn lt(_: void, x: []const u8, y: []const u8) bool {
                return std.mem.order(u8, x, y) == .lt;
            }
        }.lt);
        var got: std.ArrayList(u8) = .empty;
        for (keys, 0..) |k, i| {
            if (i != 0) try got.append(ar, '|');
            try got.print(ar, "{s}={s}", .{ k, map.get(k).? });
        }
        testing.expectEqualStrings(want, got.items) catch |err| {
            std.debug.print("Cache-Control: '{s}'\n", .{value});
            return err;
        };
        n += 1;
    }
    try testing.expect(n > 10);
}

test "storing and reuse match go-rfc" {
    var a: std.heap.ArenaAllocator = .init(testing.allocator);
    defer a.deinit();
    const ar = a.allocator();
    var now: i64 = 0;
    var lines = std.mem.splitScalar(u8, golden, '\n');
    var n: usize = 0;
    var mismatches: usize = 0;
    while (lines.next()) |line| {
        if (std.mem.startsWith(u8, line, "now\t")) now = try std.fmt.parseInt(i64, line[4..], 10);
        if (!std.mem.startsWith(u8, line, "reuse\t")) continue;
        var cols = std.mem.splitScalar(u8, line, '\t');
        _ = cols.next();
        const strict = std.mem.eql(u8, cols.next().?, "true");
        const req_cc_text = try unescape(ar, cols.next().?);
        const resp_cc_text = try unescape(ar, cols.next().?);
        const d = try std.fmt.parseInt(i64, cols.next().?, 10);
        const e = try std.fmt.parseInt(i64, cols.next().?, 10);
        const l = try std.fmt.parseInt(i64, cols.next().?, 10);
        const want_reuse: rfc.Reuse = @fromBackingInt(@intCast(try std.fmt.parseInt(u2, cols.next().?, 10)));
        const want_c200 = std.mem.eql(u8, cols.next().?, "true");
        const want_c500 = std.mem.eql(u8, cols.next().?, "true");

        var req: std.ArrayList(Field) = .empty;
        if (req_cc_text.len != 0) try req.append(ar, .{ .name = "Cache-Control", .value = req_cc_text });
        var resp: std.ArrayList(Field) = .empty;
        if (resp_cc_text.len != 0) try resp.append(ar, .{ .name = "Cache-Control", .value = resp_cc_text });
        var base = now;
        if (d != -1) {
            base = now + d;
            try resp.append(ar, .{ .name = "Date", .value = try date(ar, base) });
        }
        if (e != 0) try resp.append(ar, .{ .name = "Expires", .value = try date(ar, base + e) });
        if (l != 0) try resp.append(ar, .{ .name = "Last-Modified", .value = try date(ar, base + l) });

        const req_cc = try rfc.parseCacheControl(ar, req.items);
        const resp_cc = try rfc.parseCacheControl(ar, resp.items);
        const reuse = rfc.canReuseStored(req.items, resp.items, req_cc, resp_cc, base, now, strict);
        const c200 = try rfc.canCache(ar, "GET", req.items, 200, resp.items, strict);
        const c500 = try rfc.canCache(ar, "GET", req.items, 500, resp.items, strict);
        if (reuse != want_reuse or c200 != want_c200 or c500 != want_c500) {
            if (mismatches < 10) std.debug.print("mismatch: {s}\n  got reuse={s} c200={} c500={}\n", .{ line, @tagName(reuse), c200, c500 });
            mismatches += 1;
        }
        n += 1;
    }
    try testing.expectEqual(@as(usize, 0), mismatches);
    try testing.expect(n > 1000);
}

fn date(ar: std.mem.Allocator, secs: i64) ![]const u8 {
    const buf = try ar.create([29]u8);
    return http.formatDate(buf, secs);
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
        const got = sets[si][rings[si].parent(name, failures).?].name;
        testing.expectEqualStrings(want, got) catch |err| {
            std.debug.print("set {d} name '{s}' failures {d}\n", .{ si, name, failures });
            return err;
        };
        n += 1;
    }
    try testing.expectEqual(@as(usize, 3 * 6 * 4), n);
}
