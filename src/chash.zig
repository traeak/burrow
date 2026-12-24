//! The ATS parent selection consistent hash, ported from Go grove's
//! `chash`, so burrow deployed alongside ATS sends each URL to the same
//! parent (mid-tier) cache that ATS would. Hashes are SipHash-2-4 with a
//! zero key (ATS `ATSHash64Sip24`).

const std = @import("std");
const cast = @import("cast").cast;

const SipHash = std.crypto.auth.siphash.SipHash64(2, 4);

pub fn sipHash(data: []const u8) u64 {
    var out: [8]u8 = undefined;
    const zero_key: [16]u8 = @splat(0);
    SipHash.create(&out, data, &zero_key);
    return std.mem.readInt(u64, &out, .little);
}

pub const default_replicas = 1024;

/// A ring of points, sorted by hash, each naming a parent by index.
pub const Ring = struct {
    points: []const Point,

    pub const Point = struct { hash: u64, node: u32 };

    pub const Node = struct {
        /// The parent's URL; what is hashed unless `proxy_host` is set.
        name: []const u8,
        /// The host of the parent's proxy_url, if it has one: Go grove
        /// hashes that instead of the name.
        proxy_host: ?[]const u8 = null,
        weight: f64 = 1.0,
    };

    /// Builds the ring for `nodes`: `round(replicas × weight)` points each,
    /// at `siphash("<i>-<name>")`. A point two nodes share goes to the
    /// later one, as Go grove's map insert does.
    pub fn init(gpa: std.mem.Allocator, nodes: []const Node, replicas: u32) !Ring {
        var map: std.AutoArrayHashMapUnmanaged(u64, u32) = .empty;
        defer map.deinit(gpa);
        var buf: [512]u8 = undefined;
        for (nodes, 0..) |n, ni| {
            const count = round(cast(f64, replicas) * n.weight);
            var i: i64 = 0;
            while (i < count) : (i += 1) {
                const text = try std.fmt.bufPrint(&buf, "{d}-{s}", .{ i, n.proxy_host orelse n.name });
                try map.put(gpa, sipHash(text), @intCast(ni));
            }
        }
        const points = try gpa.alloc(Point, map.count());
        for (map.keys(), map.values(), points) |k, v, *p| p.* = .{ .hash = k, .node = v };
        std.mem.sortUnstable(Point, points, {}, struct {
            fn lt(_: void, a: Point, b: Point) bool {
                return a.hash < b.hash;
            }
        }.lt);
        return .{ .points = points };
    }

    pub fn deinit(r: *Ring, gpa: std.mem.Allocator) void {
        gpa.free(r.points);
    }

    /// The index of the first point at or after `name`'s hash, wrapping to
    /// the first; null for an empty ring or an empty name.
    pub fn lookup(r: Ring, name: []const u8) ?usize {
        if (name.len == 0 or r.points.len == 0) return null;
        const h = sipHash(name);
        const i = std.sort.lowerBound(Point, r.points, h, struct {
            fn cmp(key: u64, p: Point) std.math.Order {
                return std.math.order(key, p.hash);
            }
        }.cmp);
        return if (i == r.points.len) 0 else i;
    }

    /// The parent for `name` after `failures` failed tries: the
    /// `failures`-th distinct node met walking the ring from `name`'s
    /// point, cycling when every node has failed. Each retry so goes to
    /// another parent (the next point is usually the same node again).
    pub fn parent(r: Ring, name: []const u8, failures: usize) ?u32 {
        const start = r.lookup(name) orelse return null;
        var seen: [64]u32 = undefined;
        var n: usize = 0;
        for (0..r.points.len) |j| {
            const node = r.points[(start + j) % r.points.len].node;
            if (std.mem.indexOfScalar(u32, seen[0..n], node) != null) continue;
            if (n == failures) return node;
            seen[n] = node;
            n += 1;
            if (n == seen.len) break;
        }
        return seen[failures % n];
    }

    /// How many parents `parent` can give, one after another.
    pub fn reach(r: Ring) usize {
        var seen: [64]u32 = undefined;
        var n: usize = 0;
        for (r.points) |p| {
            if (std.mem.indexOfScalar(u32, seen[0..n], p.node) != null) continue;
            seen[n] = p.node;
            n += 1;
            if (n == seen.len) break;
        }
        return n;
    }
};

/// Go grove's `round`: half away from zero.
fn round(f: f64) i64 {
    if (@abs(f) < 0.5) return 0;
    return @intFromFloat(f + std.math.copysign(cast(f64, 0.5), f));
}

test "siphash matches the reference vector" {
    // SipHash-2-4 paper, appendix A: key 00..0f, message 00..0e.
    var key: [16]u8 = undefined;
    for (&key, 0..) |*b, i| b.* = @intCast(i);
    var msg: [15]u8 = undefined;
    for (&msg, 0..) |*b, i| b.* = @intCast(i);
    var out: [8]u8 = undefined;
    SipHash.create(&out, &msg, &key);
    try std.testing.expectEqual(cast(u64, 0xa129ca6149be45e5), std.mem.readInt(u64, &out, .little));
}

test "each retry goes to another parent" {
    const gpa = std.testing.allocator;
    var ring: Ring = try .init(gpa, &.{ .{ .name = "http://a" }, .{ .name = "http://b" }, .{ .name = "http://c" } }, default_replicas);
    defer ring.deinit(gpa);
    for ([_][]const u8{ "/", "/x", "/dp1", "/a/b?c" }) |name| {
        const p0 = ring.parent(name, 0).?;
        const p1 = ring.parent(name, 1).?;
        const p2 = ring.parent(name, 2).?;
        try std.testing.expect(p0 != p1 and p1 != p2 and p0 != p2);
        try std.testing.expectEqual(p0, ring.parent(name, 3).?);
    }
}

test "lookups are consistent and land on a node" {
    const gpa = std.testing.allocator;
    const nodes = [_]Ring.Node{ .{ .name = "foo" }, .{ .name = "bar" }, .{ .name = "baz" } };
    var r = try Ring.init(gpa, &nodes, 10);
    defer r.deinit(gpa);
    try std.testing.expectEqual(cast(usize, 30), r.points.len);
    const a = r.parent("lookupasdf", 0).?;
    try std.testing.expectEqual(a, r.parent("lookupasdf", 0).?);
    try std.testing.expect(a < nodes.len);
    try std.testing.expectEqual(@as(?u32, null), r.parent("", 0));
}
