//! Weighted rendezvous (highest random weight) hashing, for
//! `.parent_selection = .rendezvous`: each parent scores a key, and the
//! highest score wins; a retry takes the next highest. Unlike the ATS ring
//! (`chash.zig`), there are no points to tune: the keys spread in
//! proportion to the weights, and a parent added or removed moves only the
//! keys it wins or won. Not ATS compatible: a URL may go to another parent
//! than ATS picks.
//!
//! A parent's score for a key is `weight / -ln(u)`, u the key's Wyhash
//! under the parent's seed mapped into (0, 1): the weighted form whose
//! chance of winning is the parent's share of the weights (Schindelhauer
//! and Schomaker, "Weighted distributed hash tables", 2005).

const std = @import("std");
const cast = @import("cast").cast;

pub const Rendezvous = struct {
    /// Each parent's seed: its name's Wyhash.
    seeds: []const u64,
    weights: []const f64,

    /// For parents `names`, with `weights` (as many); a weight not above 0
    /// is never first, only a retry once every other has been tried.
    pub fn init(arena: std.mem.Allocator, names: []const []const u8, weights: []const f64) !Rendezvous {
        std.debug.assert(names.len == weights.len);
        const seeds = try arena.alloc(u64, names.len);
        for (names, seeds) |n, *s| s.* = std.hash.Wyhash.hash(0, n);
        return .{ .seeds = seeds, .weights = try arena.dupe(f64, weights) };
    }

    /// Parent `i`'s score for `key`.
    pub fn score(r: Rendezvous, i: usize, key: []const u8) f64 {
        const w = r.weights[i];
        if (!(0 < w)) return 0;
        const h = std.hash.Wyhash.hash(r.seeds[i], key);
        // The top 53 bits, as a double strictly between 0 and 1.
        const u = (cast(f64, h >> 11) + 0.5) / 9007199254740992.0;
        return w / -@log(u);
    }

    /// The parent ranked `rank` for `key`: 0 the highest score, 1 the
    /// next, and so on; past the last, again from the first. Ties go to the
    /// lower index.
    pub fn pick(r: Rendezvous, key: []const u8, rank: usize) usize {
        const n = r.seeds.len;
        std.debug.assert(n != 0);
        // Each rank: the best that ranks below the previous one.
        var prev_score = std.math.inf(f64);
        var prev_index: usize = 0;
        var best: usize = 0;
        for (0..rank % n + 1) |level| {
            var best_score: f64 = -1;
            best = n;
            for (0..n) |i| {
                const s = r.score(i, key);
                const below = if (level == 0) true else s < prev_score or (s == prev_score and prev_index < i);
                if (below and (best == n or best_score < s)) {
                    best_score = s;
                    best = i;
                }
            }
            prev_score = best_score;
            prev_index = best;
        }
        return best;
    }
};

const testing = std.testing;

fn keyOf(buf: []u8, i: usize) []const u8 {
    return std.fmt.bufPrint(buf, "/video/{d}/seg.ts", .{i}) catch unreachable;
}

test "keys spread in proportion to the weights" {
    var a: std.heap.ArenaAllocator = .init(testing.allocator);
    defer a.deinit();
    const names = [_][]const u8{ "http://p1", "http://p2", "http://p3" };
    for ([_][3]f64{ .{ 1, 1, 1 }, .{ 2, 1, 1 } }) |weights| {
        const r = try Rendezvous.init(a.allocator(), &names, &weights);
        var counts: [3]usize = @splat(0);
        const n = 30000;
        for (0..n) |i| {
            var buf: [32]u8 = undefined;
            counts[r.pick(keyOf(&buf, i), 0)] += 1;
        }
        const total = weights[0] + weights[1] + weights[2];
        for (counts, weights) |c, w| {
            const want = n * w / total;
            const got: f64 = @floatFromInt(c);
            // Within 3% of the share.
            try testing.expect(@abs(got - want) < 0.03 * n);
        }
    }
}

test "a parent removed moves only the keys it won; one added takes only keys" {
    var a: std.heap.ArenaAllocator = .init(testing.allocator);
    defer a.deinit();
    const three = try Rendezvous.init(a.allocator(), &.{ "http://p1", "http://p2", "http://p3" }, &.{ 1, 1, 1 });
    const two = try Rendezvous.init(a.allocator(), &.{ "http://p1", "http://p3" }, &.{ 1, 1 });
    var moved: usize = 0;
    for (0..5000) |i| {
        var buf: [32]u8 = undefined;
        const k = keyOf(&buf, i);
        const before = three.pick(k, 0);
        const after: usize = if (two.pick(k, 0) == 0) 0 else 2;
        if (before != 1) {
            // Not p2's: it stays where it was.
            try testing.expectEqual(before, after);
        } else {
            // p2's: to where its second choice was.
            try testing.expectEqual(three.pick(k, 1), after);
            moved += 1;
        }
    }
    // Control: p2 had about a third of them.
    try testing.expect(1400 < moved and moved < 1900);
}

test "ranks are every parent once, then again from the first" {
    var a: std.heap.ArenaAllocator = .init(testing.allocator);
    defer a.deinit();
    const r = try Rendezvous.init(a.allocator(), &.{ "http://p1", "http://p2", "http://p3", "http://p4" }, &.{ 1, 3, 0, 1 });
    for (0..200) |i| {
        var buf: [32]u8 = undefined;
        const k = keyOf(&buf, i);
        var seen: [4]bool = @splat(false);
        for (0..4) |rank| {
            const p = r.pick(k, rank);
            try testing.expect(!seen[p]);
            seen[p] = true;
        }
        // The weight 0 parent only once every other was tried.
        try testing.expectEqual(cast(usize, 2), r.pick(k, 3));
        try testing.expectEqual(r.pick(k, 0), r.pick(k, 4));
        try testing.expectEqual(r.pick(k, 1), r.pick(k, 5));
    }
}

test "fixed choices: a change of the hash or its use fails here, not in every edge" {
    // Every burrow sending to these parents must pick alike, whatever its
    // build: these are the picks of the first one.
    var a: std.heap.ArenaAllocator = .init(testing.allocator);
    defer a.deinit();
    try testing.expectEqual(cast(u64, 0xa82241b31545c818), std.hash.Wyhash.hash(0, "http://10.0.0.1:8080"));
    const r = try Rendezvous.init(a.allocator(), &.{ "http://10.0.0.1:8080", "http://10.0.0.2:8080", "http://10.0.0.3:8080", "http://10.0.0.4:8080" }, &.{ 1, 1, 2, 0.5 });
    const cases = [_]struct { []const u8, [4]usize }{
        .{ "/a", .{ 2, 1, 0, 3 } },
        .{ "/video/abc/seg-1.ts", .{ 2, 1, 0, 3 } },
        .{ "/obj/4096/17?v=2", .{ 1, 2, 3, 0 } },
        .{ "caf\xc3\xa9", .{ 0, 1, 2, 3 } },
    };
    for (cases) |c| {
        for (c[1], 0..) |want, rank| try testing.expectEqual(want, r.pick(c[0], rank));
    }
}

test "one parent: always it" {
    var a: std.heap.ArenaAllocator = .init(testing.allocator);
    defer a.deinit();
    const r = try Rendezvous.init(a.allocator(), &.{"http://p1"}, &.{1});
    for (0..3) |rank| try testing.expectEqual(cast(usize, 0), r.pick("/a", rank));
}
