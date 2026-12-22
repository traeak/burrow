//! Simulates the memory cache (src/memcache.zig: least recently used first
//! out, bounded in bytes) as one list, and split in two by object size
//! with a share of the memory for each, under assumed popularity.
//!
//! zig build-exe -O ReleaseFast -lc --dep cast -Mroot=tools/cache-sim.zig \
//!     -Mcast=src/cast.zig --name cache-sim
//! ./cache-sim SIZES [SEEDS] > results.tsv
//!
//! SIZES has bytes transferred, one transfer a line, in the order they
//! were made. It says how large transfers are, not which object each was,
//! so the scenarios assume that:
//! - zipf: each request is small or large as often as in SIZES, and for an
//!   object of that class by Zipf's law. An object's size is drawn from
//!   its class's. With churn, new objects take old ones' places.
//! - order: the requests are SIZES's, in order. Large transfers of one size
//!   are taken as one object, unless more than `gap` large ones came
//!   between. Small ones follow Zipf's law, as too many objects share a
//!   size; or (small_by_size) are taken the same way, which finds more hits
//!   than there were.
//!
//! Policies: shared (one list, burrow's default), admit (one list, kept on
//! the second miss, as ram_admission_threshold = 2, with an ideal table),
//! split-N (small objects have N% of the memory, large ones the rest).
//! Hits are counted over the second half of the requests. A miss here is a
//! disk read or a fetch; the disk is not simulated.

const std = @import("std");
const cast = @import("cast").cast;
const gpa = std.heap.c_allocator;

/// Below this an object is small.
const split_at = 96 * 1024;
const gb = 1e9;

const Trace = struct {
    ids: []u32,
    /// By object.
    sizes: []u32,

    fn deinit(t: Trace) void {
        gpa.free(t.ids);
        gpa.free(t.sizes);
    }
};

/// Draws ranks below `n`, rank i as often as 1 / (i + 1)^alpha (Vose's
/// alias method).
const Zipf = struct {
    keep: []f32,
    other: []u32,

    fn init(n: usize, alpha: f64) !Zipf {
        const keep = try gpa.alloc(f32, n);
        const other = try gpa.alloc(u32, n);
        const p = try gpa.alloc(f64, n);
        defer gpa.free(p);
        const work = try gpa.alloc(u32, n);
        defer gpa.free(work);
        var sum: f64 = 0;
        for (p, 1..) |*x, i| {
            x.* = std.math.pow(f64, cast(f64, i), -alpha);
            sum += x.*;
        }
        // Ranks under their fair share from the front, the others from the
        // back.
        var lo: usize = 0;
        var hi: usize = n;
        for (p, 0..) |*x, i| {
            x.* *= cast(f64, n) / sum;
            if (x.* < 1) {
                work[lo] = cast(u32, i);
                lo += 1;
            } else {
                hi -= 1;
                work[hi] = cast(u32, i);
            }
        }
        while (0 < lo and hi < n) {
            const s = work[lo - 1];
            const l = work[hi];
            keep[s] = cast(f32, p[s]);
            other[s] = l;
            p[l] -= 1 - p[s];
            if (p[l] < 1) {
                work[lo - 1] = l;
                hi += 1;
            } else lo -= 1;
        }
        for (work[0..lo]) |i| keep[i] = 1;
        for (work[hi..]) |i| keep[i] = 1;
        return .{ .keep = keep, .other = other };
    }

    fn deinit(z: Zipf) void {
        gpa.free(z.keep);
        gpa.free(z.other);
    }

    fn draw(z: Zipf, r: std.Random) u32 {
        const i = r.uintLessThan(u32, cast(u32, z.keep.len));
        return if (r.float(f32) < z.keep[i]) i else z.other[i];
    }
};

/// One class's sizes, sorted, dealt out evenly: the first objects dealt
/// cover the range as the last do, so a few popular ones aren't all large.
const Deal = struct {
    sorted: []const u32,
    at: f64,

    fn next(d: *Deal) u32 {
        d.at = @mod(d.at + 0.6180339887498949, 1);
        return d.sorted[@min(cast(usize, d.at * cast(f64, d.sorted.len)), d.sorted.len - 1)];
    }
};

const Scenario = struct {
    name: []const u8,
    /// zipf: the objects at the start, small and large together.
    objects: u32 = 1_000_000,
    /// zipf: small objects for each large one, against what gives each
    /// object of both classes as many requests (1); the counts follow
    /// from SIZES's mix (`counts`).
    small_weight: f64 = 1,
    /// Zipf's exponent for the small objects and for the large.
    alphas: [2]f64 = .{ 0.8, 0.8 },
    /// New objects a request.
    churn: f64 = 0,
    requests: usize = 20_000_000,
    /// SIZES's own order.
    order: bool = false,
    gap: u32 = std.math.maxInt(u32),
    small_by_size: bool = false,
    /// order: the small objects, by Zipf's law (`alphas[0]`).
    small_objects: u32 = 700_000,

    /// zipf: the small objects and the large, where `p_small` of the
    /// requests are for small ones.
    fn counts(s: Scenario, p_small: f64) [2]u32 {
        const w = p_small * s.small_weight;
        const small = cast(u32, @round(cast(f64, s.objects) * w / (w + 1 - p_small)));
        return .{ @max(1, small), @max(1, s.objects - small) };
    }
};

const Input = struct {
    all: []u32,
    small: []u32,
    large: []u32,

    fn init(all: []u32) !Input {
        const sorted = try gpa.dupe(u32, all);
        std.mem.sort(u32, sorted, {}, std.sort.asc(u32));
        var n: usize = 0;
        while (n < sorted.len and sorted[n] < split_at) n += 1;
        if (n == 0 or n == sorted.len) return error.OneClassOnly;
        return .{ .all = all, .small = sorted[0..n], .large = sorted[n..] };
    }

    fn smallShare(in: Input) f64 {
        return cast(f64, in.small.len) / cast(f64, in.all.len);
    }
};

fn zipfTrace(in: Input, s: Scenario, seed: u64) !Trace {
    var prng: std.Random.DefaultPrng = .init(seed);
    const r = prng.random();
    const n = s.counts(in.smallShare());
    const draws = [2]Zipf{ try .init(n[0], s.alphas[0]), try .init(n[1], s.alphas[1]) };
    defer for (draws) |z| z.deinit();
    var deals = [2]Deal{ .{ .sorted = in.small, .at = r.float(f64) }, .{ .sorted = in.large, .at = r.float(f64) } };

    var sizes: std.ArrayList(u32) = .empty;
    // The object at each rank now.
    var now: [2][]u32 = undefined;
    for (&now, &deals, n) |*c, *d, count| {
        c.* = try gpa.alloc(u32, count);
        for (c.*) |*id| {
            id.* = cast(u32, sizes.items.len);
            try sizes.append(gpa, d.next());
        }
    }
    defer for (now) |c| gpa.free(c);

    const p = in.smallShare();
    const ids = try gpa.alloc(u32, s.requests);
    for (ids) |*id| {
        if (r.float(f64) < s.churn) {
            const k: usize = if (r.float(f64) < p) 0 else 1;
            now[k][r.uintLessThan(usize, now[k].len)] = cast(u32, sizes.items.len);
            try sizes.append(gpa, deals[k].next());
        }
        const k: usize = if (r.float(f64) < p) 0 else 1;
        id.* = now[k][draws[k].draw(r)];
    }
    return .{ .ids = ids, .sizes = try sizes.toOwnedSlice(gpa) };
}

fn orderTrace(in: Input, s: Scenario, seed: u64) !Trace {
    var prng: std.Random.DefaultPrng = .init(seed);
    const r = prng.random();
    const z: Zipf = try .init(s.small_objects, s.alphas[0]);
    defer z.deinit();
    var deal: Deal = .{ .sorted = in.small, .at = r.float(f64) };
    var sizes: std.ArrayList(u32) = .empty;
    for (0..s.small_objects) |_| try sizes.append(gpa, deal.next());

    const Last = struct { id: u32, at: u32 };
    var last: std.AutoHashMapUnmanaged(u32, Last) = .empty;
    defer last.deinit(gpa);
    var n: u32 = 0;
    const ids = try gpa.alloc(u32, in.all.len);
    for (ids, in.all) |*id, size| {
        if (size < split_at and !s.small_by_size) {
            id.* = z.draw(r);
            continue;
        }
        if (split_at <= size) n += 1;
        const e = try last.getOrPut(gpa, size);
        if (!e.found_existing or (split_at <= size and s.gap < n - e.value_ptr.at)) {
            e.value_ptr.id = cast(u32, sizes.items.len);
            try sizes.append(gpa, size);
        }
        e.value_ptr.at = n;
        id.* = e.value_ptr.id;
    }
    return .{ .ids = ids, .sizes = try sizes.toOwnedSlice(gpa) };
}

const Policy = struct {
    /// Small objects' share of the memory; null for one list.
    small_share: ?f64 = null,
    admit: bool = false,
    split: u32 = split_at,
};

/// Requests and bytes, asked for and hit, for small objects and large.
const Result = struct {
    reqs: [2]u64 = @splat(0),
    hits: [2]u64 = @splat(0),
    bytes: [2]u64 = @splat(0),
    hit_bytes: [2]u64 = @splat(0),

    fn ratio(a: u64, b: u64) f64 {
        return if (b == 0) 0 else cast(f64, a) / cast(f64, b);
    }
    fn reqHit(r: Result) f64 {
        return ratio(r.hits[0] + r.hits[1], r.reqs[0] + r.reqs[1]);
    }
    fn byteHit(r: Result) f64 {
        return ratio(r.hit_bytes[0] + r.hit_bytes[1], r.bytes[0] + r.bytes[1]);
    }
};

const none = std.math.maxInt(u32);

const List = struct {
    max: u64,
    bytes: u64 = 0,
    count: u64 = 0,
    head: u32 = none,
    tail: u32 = none,
};

const Links = struct {
    prev: []u32,
    next: []u32,

    fn remove(l: Links, q: *List, id: u32) void {
        const p = l.prev[id];
        const n = l.next[id];
        if (p == none) q.head = n else l.next[p] = n;
        if (n == none) q.tail = p else l.prev[n] = p;
    }

    fn prepend(l: Links, q: *List, id: u32) void {
        l.prev[id] = none;
        l.next[id] = q.head;
        if (q.head == none) q.tail = id else l.prev[q.head] = id;
        q.head = id;
    }
};

fn simulate(t: Trace, memory: u64, p: Policy) !Result {
    const n = t.sizes.len;
    const l: Links = .{ .prev = try gpa.alloc(u32, n), .next = try gpa.alloc(u32, n) };
    defer gpa.free(l.prev);
    defer gpa.free(l.next);
    const held = try gpa.alloc(bool, n);
    defer gpa.free(held);
    @memset(held, false);
    const missed = try gpa.alloc(u32, if (p.admit) n else 0);
    defer gpa.free(missed);
    @memset(missed, 0);

    const small_max = if (p.small_share) |s| cast(u64, s * cast(f64, memory)) else 0;
    var lists = [2]List{ .{ .max = small_max }, .{ .max = memory - small_max } };
    var misses: u32 = 0;
    var res: Result = .{};
    for (t.ids, 0..) |id, i| {
        const size = t.sizes[id];
        const class: usize = if (size < split_at) 0 else 1;
        const q = &lists[if (p.small_share != null and size < p.split) 0 else 1];
        const hit = held[id];
        if (t.ids.len / 2 <= i) {
            res.reqs[class] += 1;
            res.bytes[class] += size;
            if (hit) {
                res.hits[class] += 1;
                res.hit_bytes[class] += size;
            }
        }
        if (hit) {
            l.remove(q, id);
            l.prepend(q, id);
            continue;
        }
        if (p.admit) {
            // Remembered for as many misses as four times the objects
            // held.
            misses += 1;
            const before = missed[id];
            missed[id] = misses;
            const slots = @max(1000, 4 * (lists[0].count + lists[1].count));
            if (before == 0 or slots < misses - before) continue;
        }
        if (q.max < size) continue;
        held[id] = true;
        l.prepend(q, id);
        q.bytes += size;
        q.count += 1;
        while (q.max < q.bytes) {
            const out = q.tail;
            l.remove(q, out);
            held[out] = false;
            q.bytes -= t.sizes[out];
            q.count -= 1;
        }
    }
    return res;
}

const scenarios = [_]Scenario{
    .{ .name = "even" },
    .{ .name = "even-steep", .alphas = .{ 1.0, 1.0 } },
    .{ .name = "few-hot-small", .objects = 370_000, .small_weight = 0.1, .alphas = .{ 1.0, 0.7 } },
    .{ .name = "many-cold-small", .objects = 3_300_000, .small_weight = 4.5, .alphas = .{ 0.6, 0.8 } },
    .{ .name = "few-hot-large", .objects = 730_000, .small_weight = 10, .alphas = .{ 0.7, 1.0 } },
    .{ .name = "even-churn", .churn = 0.1 },
    .{ .name = "order-even", .order = true },
    .{ .name = "order-hot-small", .order = true, .small_objects = 70_000, .alphas = .{ 1.0, 0 } },
    .{ .name = "order-hot-small-gap", .order = true, .small_objects = 70_000, .alphas = .{ 1.0, 0 }, .gap = 1000 },
    .{ .name = "order-sizes-gap", .order = true, .small_objects = 1, .alphas = .{ 0, 0 }, .gap = 1000, .small_by_size = true },
};

const policies = [_]struct { []const u8, Policy }{
    .{ "shared", .{} },
    .{ "admit", .{ .admit = true } },
    .{ "split-2", .{ .small_share = 0.02 } },
    .{ "split-5", .{ .small_share = 0.05 } },
    .{ "split-10", .{ .small_share = 0.10 } },
    .{ "split-20", .{ .small_share = 0.20 } },
    .{ "split-40", .{ .small_share = 0.40 } },
    .{ "split-10-admit", .{ .small_share = 0.10, .admit = true } },
};

/// Memory: for zipf, as a share of the catalogue's bytes at the start; in
/// SIZES's order, GB.
const shares = [_]f64{ 0.001, 0.003, 0.01, 0.03, 0.1 };
const order_gb = [_]f64{ 0.25, 1, 4, 16, 64 };

const Jobs = struct {
    t: Trace,
    memory: [shares.len]u64,
    next: std.atomic.Value(usize) = .init(0),
    out: [shares.len * policies.len]Result = undefined,

    fn run(j: *Jobs) void {
        while (true) {
            const i = j.next.fetchAdd(1, .monotonic);
            if (j.out.len <= i) return;
            j.out[i] = simulate(j.t, j.memory[i / policies.len], policies[i % policies.len][1]) catch @panic("out of memory");
        }
    }
};

fn readSizes(io: std.Io, path: []const u8) ![]u32 {
    const text = try std.Io.Dir.cwd().readFileAlloc(io, path, gpa, .unlimited);
    defer gpa.free(text);
    var sizes: std.ArrayList(u32) = .empty;
    var lines = std.mem.tokenizeAny(u8, text, " \r\n");
    while (lines.next()) |line| {
        const size = try std.fmt.parseInt(u32, line, 10);
        if (0 < size) try sizes.append(gpa, size);
    }
    return sizes.toOwnedSlice(gpa);
}

pub fn main(init: std.process.Init) !void {
    var args = init.minimal.args.iterate();
    _ = args.next();
    const in: Input = try .init(try readSizes(init.io, args.next() orelse return error.Usage));
    const seeds = try std.fmt.parseInt(u64, args.next() orelse "3", 10);

    var buf: [4096]u8 = undefined;
    var stdout = std.Io.File.stdout().writer(init.io, &buf);
    const out = &stdout.interface;
    try out.writeAll("scenario\tseed\tcatalogue-GB\tmemory-GB\tpolicy\trequest-hits\tbyte-hits\tsmall-hits\tlarge-hits\tsmall-reqs\tsmall-bytes\n");
    for (scenarios) |s| for (1..seeds + 1) |seed| {
        const t = try if (s.order) orderTrace(in, s, seed) else zipfTrace(in, s, seed);
        defer t.deinit();
        var catalogue: u64 = 0;
        const first = if (s.order) t.sizes.len else s.objects;
        for (t.sizes[0..first]) |x| catalogue += x;
        var j: Jobs = .{ .t = t, .memory = undefined };
        for (&j.memory, shares, order_gb) |*m, share, g| m.* = cast(u64, if (s.order) g * gb else share * cast(f64, catalogue));
        var threads: [8]std.Thread = undefined;
        for (&threads) |*th| th.* = try std.Thread.spawn(.{}, Jobs.run, .{&j});
        for (threads) |th| th.join();
        for (j.out, 0..) |r, i| {
            try out.print("{s}\t{d}\t{d:.1}\t{d:.3}\t{s}\t{d:.4}\t{d:.4}\t{d:.4}\t{d:.4}\t{d:.4}\t{d:.4}\n", .{
                s.name,
                seed,
                cast(f64, catalogue) / gb,
                cast(f64, j.memory[i / policies.len]) / gb,
                policies[i % policies.len][0],
                r.reqHit(),
                r.byteHit(),
                Result.ratio(r.hits[0], r.reqs[0]),
                Result.ratio(r.hits[1], r.reqs[1]),
                Result.ratio(r.reqs[0], r.reqs[0] + r.reqs[1]),
                Result.ratio(r.bytes[0], r.bytes[0] + r.bytes[1]),
            });
        }
        try out.flush();
    };
}

const testing = std.testing;

/// Two kinds of sizes, made up: 2 in 3 of about 10 KB, 1 in 3 of about 500 KB.
fn testInput() !Input {
    const all = try gpa.alloc(u32, 30_000);
    for (all, 0..) |*x, i| x.* = if (i % 3 < 2) cast(u32, 5_000 + i % 10_007) else cast(u32, 400_000 + i * 7 % 200_003);
    return .init(all);
}

// 3000 small objects and 1000 large, from testInput's 2 small to 1 large.
const test_scenario: Scenario = .{ .name = "", .objects = 4_000, .small_weight = 1.5, .requests = 1_000_000 };

test "a scenario's counts follow from the mix" {
    const in = try testInput();
    try std.testing.expectEqual([2]u32{ 3000, 1000 }, test_scenario.counts(in.smallShare()));
    try std.testing.expectEqual([2]u32{ 60, 30 }, (Scenario{ .name = "", .objects = 90 }).counts(in.smallShare()));
}

test "a trace has the file's mix of small and large, in requests and bytes" {
    const in = try testInput();
    const t = try zipfTrace(in, test_scenario, 1);
    const r = try simulate(t, 1, .{});
    var bytes: [2]f64 = @splat(0);
    for (in.small) |x| bytes[0] += cast(f64, x);
    for (in.large) |x| bytes[1] += cast(f64, x);
    try testing.expectApproxEqAbs(in.smallShare(), Result.ratio(r.reqs[0], r.reqs[0] + r.reqs[1]), 0.002);
    try testing.expectApproxEqAbs(bytes[0] / (bytes[0] + bytes[1]), Result.ratio(r.bytes[0], r.bytes[0] + r.bytes[1]), 0.003);
}

test "one list is least recently used first out, as a plain model has it" {
    const in = try testInput();
    var s = test_scenario;
    s.objects = 90;
    s.small_weight = 1;
    s.requests = 20_000;
    s.churn = 0.01;
    const t = try zipfTrace(in, s, 2);
    for ([_]u64{ 450_000, 3_000_000, 9_000_000 }) |memory| {
        var model: std.ArrayList(u32) = .empty; // most recent last
        defer model.deinit(gpa);
        var bytes: u64 = 0;
        var hits: [2]u64 = @splat(0);
        for (t.ids, 0..) |id, i| {
            if (std.mem.indexOfScalar(u32, model.items, id)) |at| {
                _ = model.orderedRemove(at);
                if (t.ids.len / 2 <= i) hits[if (t.sizes[id] < split_at) 0 else 1] += 1;
            } else if (memory < t.sizes[id]) continue else bytes += t.sizes[id];
            try model.append(gpa, id);
            while (memory < bytes) bytes -= t.sizes[model.orderedRemove(0)];
        }
        try testing.expectEqual(hits, (try simulate(t, memory, .{})).hits);
    }
}

test "a split with everything on one side is one list; a real one is two" {
    const in = try testInput();
    const t = try zipfTrace(in, test_scenario, 3);
    const memory = 40_000_000;
    const shared = try simulate(t, memory, .{});
    try testing.expectEqual(shared, try simulate(t, memory, .{ .small_share = 1, .split = none }));
    try testing.expectEqual(shared, try simulate(t, memory, .{ .small_share = 0, .split = 0 }));
    const split = try simulate(t, memory, .{ .small_share = 0.25 });
    try testing.expect(shared.hits[0] < split.hits[0]);
    // The large ones' list is theirs alone: as in a cache of that size
    // with the small ones given none.
    try testing.expectEqual(split.hits[1], (try simulate(t, memory * 3 / 4, .{ .small_share = 0 })).hits[1]);
}

test "a cache that holds everything hits always, once warm" {
    const in = try testInput();
    var s = test_scenario;
    s.objects = 90;
    s.small_weight = 1;
    const t = try zipfTrace(in, s, 4);
    for ([_]Policy{ .{}, .{ .admit = true }, .{ .small_share = 0.5 } }) |p| {
        try testing.expectEqual(1, (try simulate(t, 1 << 30, p)).reqHit());
    }
}

/// Che's approximation: an object is in the cache if it was asked for in
/// the last T requests, T being what fills the cache.
fn che(t: Trace, s: Scenario, p_small: f64, memory: f64) f64 {
    const counts = s.counts(p_small);
    const alphas = s.alphas;
    const p = gpa.alloc(f64, t.sizes.len) catch unreachable;
    defer gpa.free(p);
    var base: usize = 0;
    for (counts, alphas, [2]f64{ p_small, 1 - p_small }) |n, alpha, share| {
        var sum: f64 = 0;
        for (p[base..][0..n], 1..) |*x, i| {
            x.* = std.math.pow(f64, cast(f64, i), -alpha);
            sum += x.*;
        }
        for (p[base..][0..n]) |*x| x.* *= share / sum;
        base += n;
    }
    var lo: f64 = 0;
    var hi: f64 = 1e12;
    for (0..100) |_| {
        const mid = (lo + hi) / 2;
        var held: f64 = 0;
        for (p, t.sizes) |x, size| held += cast(f64, size) * (1 - @exp(-x * mid));
        if (held < memory) lo = mid else hi = mid;
    }
    var hit: f64 = 0;
    for (p) |x| hit += x * (1 - @exp(-x * lo));
    return hit;
}

test "one list's hits are what Che's approximation gives" {
    const in = try testInput();
    const t = try zipfTrace(in, test_scenario, 5);
    for ([_]u64{ 20_000_000, 60_000_000, 200_000_000 }) |memory| {
        const got = (try simulate(t, memory, .{})).reqHit();
        try testing.expectApproxEqAbs(che(t, test_scenario, in.smallShare(), cast(f64, memory)), got, 0.01);
    }
}

test "in the file's order, a size seen again is the same object until the gap" {
    var all = [_]u32{ 200_000, 1_000, 200_000, 300_000, 400_000, 500_000, 200_000, 1_000 };
    const in: Input = try .init(&all);
    var s: Scenario = .{ .name = "", .small_objects = 1, .alphas = .{ 0, 0 }, .order = true, .small_by_size = true };
    var t = try orderTrace(in, s, 1);
    try testing.expectEqualSlices(u32, &.{ 1, 2, 1, 3, 4, 5, 1, 2 }, t.ids);
    s.gap = 3;
    t = try orderTrace(in, s, 1);
    try testing.expectEqualSlices(u32, &.{ 1, 2, 1, 3, 4, 5, 6, 2 }, t.ids);
}
