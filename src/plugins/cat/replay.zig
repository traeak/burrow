//! Tokens good for one request (`catreplay` 1, CTA-5007-B §4.6.6): those
//! used, kept until they expire. One table for the process, not one for
//! each `cat` file: a reload of the config must not make them good again.

const std = @import("std");
const cast = @import("cast").cast;
const Io = std.Io;

/// What tells a token from every other: its issuer and its `cti`.
pub const Id = [16]u8;

/// A token with no `cti` is known by its claims. Not by its signature: from
/// one ES256 signature anyone can make another that is as good.
pub fn id(issuer: []const u8, cti: ?[]const u8, payload: []const u8) Id {
    var h: std.crypto.hash.sha2.Sha256 = .init(.{});
    h.update(if (cti != null) "cti" else "all");
    var len: [8]u8 = undefined;
    std.mem.writeInt(u64, &len, issuer.len, .little);
    h.update(&len);
    h.update(issuer);
    h.update(cti orelse payload);
    var out: [32]u8 = undefined;
    h.final(&out);
    return out[0..16].*;
}

/// A token's one use: which it is, and the second it expires.
pub const Use = struct { id: Id, expires: i64 };

/// For `exp`, in seconds and perhaps not whole; never for none.
pub fn expiry(exp: ?f64) i64 {
    const t = @ceil(exp orelse return std.math.maxInt(i64));
    return if (t < 1e15) @max(0, cast(i64, t)) else std.math.maxInt(i64);
}

pub const Table = struct {
    /// Tokens kept at most.
    limit: u32 = 1_000_000,
    mutex: Io.Mutex = .init,
    /// When each expires. An array map: what is removed leaves nothing.
    used: std.AutoArrayHashMapUnmanaged(Id, i64) = .empty,
    /// The next entry `tidy` looks at.
    at: usize = 0,
    refused: u64 = 0,
    forgotten: u64 = 0,

    /// Entries looked at for each new one: more than one, so expired ones
    /// go faster than new ones come.
    const looks = 8;

    pub fn deinit(t: *Table, gpa: std.mem.Allocator) void {
        t.used.deinit(gpa);
    }

    /// Whether this is the token's first use, which it then has had. Of
    /// several at once, one is.
    pub fn first(t: *Table, gpa: std.mem.Allocator, io: Io, use: Use, now: i64) error{OutOfMemory}!bool {
        t.mutex.lockUncancelable(io);
        defer t.mutex.unlock(io);
        if (t.used.getPtr(use.id)) |expires| {
            if (now < expires.*) {
                t.refused += 1;
                return false;
            }
            expires.* = use.expires;
            return true;
        }
        // All of it at once, when there is first a need: growing it would
        // hold requests up, longer each time.
        if (t.used.capacity() == 0) try t.used.ensureTotalCapacity(gpa, @max(1, t.limit));
        t.tidy(now);
        t.used.putAssumeCapacity(use.id, use.expires);
        return true;
    }

    /// Drops those expired among the next few; and if there is still no
    /// room, the one of them that expires first.
    fn tidy(t: *Table, now: i64) void {
        var soonest: ?usize = null;
        for (0..looks) |_| {
            const all = t.used.values();
            if (all.len == 0) return;
            if (all.len <= t.at) t.at = 0;
            if (all[t.at] <= now) {
                // The last one takes its place, and is looked at next.
                t.used.swapRemoveAt(t.at);
                soonest = null;
                continue;
            }
            if (soonest == null or all[t.at] < all[soonest.?]) soonest = t.at;
            t.at += 1;
        }
        if (t.used.count() < @max(1, t.limit)) return;
        t.used.swapRemoveAt(soonest.?);
        t.forgotten += 1;
    }

    pub const Stats = struct {
        /// Tokens kept, some perhaps expired.
        used: u64,
        /// Requests refused for a token used before.
        refused: u64,
        /// Tokens dropped for room before they expired: good once more.
        forgotten: u64,
    };

    pub fn stats(t: *Table, io: Io) Stats {
        t.mutex.lockUncancelable(io);
        defer t.mutex.unlock(io);
        return .{ .used = t.used.count(), .refused = t.refused, .forgotten = t.forgotten };
    }
};

const testing = std.testing;

fn numbered(n: u64) Id {
    var out: Id = @splat(0);
    std.mem.writeInt(u64, out[0..8], n, .little);
    return out;
}

test "a token is used once, until it expires" {
    var t: Table = .{ .limit = 100 };
    defer t.deinit(testing.allocator);
    const a: Use = .{ .id = numbered(1), .expires = 50 };
    try testing.expect(try t.first(testing.allocator, testing.io, a, 10));
    try testing.expect(!try t.first(testing.allocator, testing.io, a, 49));
    try testing.expect(try t.first(testing.allocator, testing.io, .{ .id = numbered(2), .expires = 50 }, 49));
    // Expired, its id is free: another token may have it.
    try testing.expect(try t.first(testing.allocator, testing.io, .{ .id = numbered(1), .expires = 90 }, 50));
    try testing.expect(!try t.first(testing.allocator, testing.io, a, 51));
    try testing.expectEqual(Table.Stats{ .used = 2, .refused = 2, .forgotten = 0 }, t.stats(testing.io));
}

test "expired tokens make room; with none, the one to expire first does" {
    var t: Table = .{ .limit = 64 };
    defer t.deinit(testing.allocator);
    // Ten thousand, of which some fifty are good at any time.
    for (0..10_000) |i| {
        const now = cast(i64, i);
        try testing.expect(try t.first(testing.allocator, testing.io, .{ .id = numbered(i), .expires = now + 50 }, now));
        if (0 < i) try testing.expect(!try t.first(testing.allocator, testing.io, .{ .id = numbered(i - 1), .expires = now + 49 }, now));
        try testing.expect(t.used.count() <= 64);
    }
    try testing.expectEqual(cast(u64, 0), t.forgotten);
    // Full of those that never expire, but for one.
    var full: Table = .{ .limit = 4 };
    defer full.deinit(testing.allocator);
    for (0..4) |i| _ = try full.first(testing.allocator, testing.io, .{ .id = numbered(i), .expires = if (i == 2) 99 else std.math.maxInt(i64) }, 0);
    try testing.expect(try full.first(testing.allocator, testing.io, .{ .id = numbered(9), .expires = 100 }, 0));
    try testing.expectEqual(Table.Stats{ .used = 4, .refused = 0, .forgotten = 1 }, full.stats(testing.io));
    for ([_]u64{ 0, 1, 3, 9 }) |i| try testing.expect(!try full.first(testing.allocator, testing.io, .{ .id = numbered(i), .expires = 100 }, 0));
}

test "one of many at once is first" {
    var t: Table = .{};
    defer t.deinit(testing.allocator);
    var n: std.atomic.Value(u32) = .init(0);
    const T = struct {
        fn run(table: *Table, count: *std.atomic.Value(u32)) void {
            if (table.first(testing.allocator, testing.io, .{ .id = numbered(1), .expires = 9 }, 0) catch false) _ = count.fetchAdd(1, .monotonic);
        }
    };
    var all: [16]Io.Future(void) = undefined;
    for (&all) |*f| f.* = try testing.io.concurrent(T.run, .{ &t, &n });
    for (&all) |*f| f.await(testing.io);
    try testing.expectEqual(cast(u32, 1), n.load(.monotonic));
}

test id {
    const a = id("portal", "1", "x");
    try testing.expectEqual(a, id("portal", "1", "y"));
    try testing.expect(!std.mem.eql(u8, &a, &id("other", "1", "x")));
    try testing.expect(!std.mem.eql(u8, &a, &id("portal", "2", "x")));
    try testing.expect(!std.mem.eql(u8, &id("ab", "c", ""), &id("a", "bc", "")));
    try testing.expect(!std.mem.eql(u8, &id("portal", null, "1"), &a));
    try testing.expect(!std.mem.eql(u8, &id("portal", null, "x"), &id("portal", null, "y")));
}

test expiry {
    try testing.expectEqual(std.math.maxInt(i64), expiry(null));
    try testing.expectEqual(cast(i64, 5), expiry(4.5));
    try testing.expectEqual(cast(i64, 4), expiry(4));
    for ([_]f64{ 1e300, std.math.inf(f64), std.math.nan(f64) }) |x| try testing.expectEqual(std.math.maxInt(i64), expiry(x));
}
