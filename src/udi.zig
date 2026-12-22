//! The RAM cache's admission filter: a fixed-size table of the most
//! often missed keys, after ATS's `ts::UdiTable` ("King of the Hill").
//!
//! A key already in the table has its score raised. A new key contests
//! one slot, the next under a pointer that cycles through the table: it
//! takes the slot if the slot is empty, idle longer than `window`, or
//! scores lower than the newcomer; otherwise it is refused and the
//! slot's score drops by one. Keys requested often stay in; one-off keys
//! wear each other out. Memory is fixed: per slot a 64-bit key hash, a
//! score and a last-seen time.
//!
//! Unlike ATS's table, an entry idle longer than `window` is vacated when
//! the pointer next visits it, and loses its old score if seen again, so
//! scores age with time as well as by contests. The table is split in
//! shards, each with its own lock and pointer.

const std = @import("std");
const cast = @import("cast").cast;
const Io = std.Io;

pub const Options = struct {
    /// Slots across all shards; 0 for no filter (everything admitted).
    slots: u32 = 0,
    /// Misses a key needs, counted in the table, before it is admitted.
    threshold: u32 = 2,
    /// Seconds an entry may go unseen before it counts as vacant; 0 for
    /// no limit.
    window_s: u32 = 3600,
};

pub const shard_count = 16;

pub const Table = struct {
    io: Io,
    threshold: u32,
    window_s: u32,
    shards: []Shard,
    admitted: std.atomic.Value(u64) = .init(0),
    refused: std.atomic.Value(u64) = .init(0),

    const Slot = struct {
        hash: u64 = 0,
        score: u32 = 0,
        /// Awake clock, seconds.
        seen: u32 = 0,
        used: bool = false,
    };

    const Shard = struct {
        mutex: Io.Mutex = .init,
        slots: []Slot,
        /// Key hash to slot index.
        lookup: std.AutoArrayHashMapUnmanaged(u64, u32) = .empty,
        pointer: u32 = 0,
    };

    /// Null when `opts.slots` is 0.
    pub fn init(gpa: std.mem.Allocator, io: Io, opts: Options) !?Table {
        if (opts.slots == 0) return null;
        const per = @max(1, opts.slots / shard_count);
        const shards = try gpa.alloc(Shard, shard_count);
        var made: usize = 0;
        errdefer {
            for (shards[0..made]) |*s| {
                gpa.free(s.slots);
                s.lookup.deinit(gpa);
            }
            gpa.free(shards);
        }
        for (shards) |*s| {
            s.* = .{ .slots = try gpa.alloc(Slot, per) };
            @memset(s.slots, .{});
            s.lookup.ensureTotalCapacity(gpa, per) catch |err| {
                gpa.free(s.slots);
                return err;
            };
            made += 1;
        }
        return .{ .io = io, .threshold = @max(1, opts.threshold), .window_s = opts.window_s, .shards = shards };
    }

    pub fn deinit(t: *Table, gpa: std.mem.Allocator) void {
        for (t.shards) |*s| {
            gpa.free(s.slots);
            s.lookup.deinit(gpa);
        }
        gpa.free(t.shards);
    }

    /// Counts a miss on `key`; returns whether its response may now be
    /// stored.
    pub fn admit(t: *Table, key: []const u8) bool {
        const hash = std.hash.Wyhash.hash(0, key);
        const ok = t.event(hash, nowS(t.io)) >= t.threshold;
        _ = (if (ok) &t.admitted else &t.refused).fetchAdd(1, .monotonic);
        return ok;
    }

    /// Adds one event for `hash` at `now`; returns its score, 0 when it
    /// lost its contest.
    fn event(t: *Table, hash: u64, now: u32) u32 {
        const s = &t.shards[@intCast(hash >> 60)];
        s.mutex.lockUncancelable(t.io);
        defer s.mutex.unlock(t.io);

        if (s.lookup.get(hash)) |i| {
            const slot = &s.slots[i];
            slot.score = if (t.idle(slot.*, now)) 1 else slot.score +| 1;
            slot.seen = now;
            return slot.score;
        }

        // The contest, for the slot under the pointer.
        const i = s.pointer;
        s.pointer = (s.pointer + 1) % cast(u32, s.slots.len);
        const slot = &s.slots[i];
        if (slot.used and !t.idle(slot.*, now) and slot.score >= 1) {
            slot.score -= 1;
            return 0;
        }
        if (slot.used) _ = s.lookup.swapRemove(slot.hash);
        slot.* = .{ .hash = hash, .score = 1, .seen = now, .used = true };
        s.lookup.putAssumeCapacity(hash, i);
        return 1;
    }

    pub const Stats = struct {
        slots: u64,
        used: u64,
        threshold: u32,
        window_s: u32,
        admitted: u64,
        refused: u64,
    };

    pub fn stats(t: *Table) Stats {
        var slots: u64 = 0;
        var used: u64 = 0;
        for (t.shards) |*s| {
            s.mutex.lockUncancelable(t.io);
            defer s.mutex.unlock(t.io);
            slots += s.slots.len;
            used += s.lookup.count();
        }
        return .{
            .slots = slots,
            .used = used,
            .threshold = t.threshold,
            .window_s = t.window_s,
            .admitted = t.admitted.load(.monotonic),
            .refused = t.refused.load(.monotonic),
        };
    }

    fn idle(t: *const Table, slot: Slot, now: u32) bool {
        return t.window_s != 0 and now -% slot.seen > t.window_s;
    }
};

fn nowS(io: Io) u32 {
    return @truncate(cast(u64, Io.Clock.awake.now(io).toSeconds()));
}

test "a key is admitted on its second miss; one-off keys wear each other out" {
    const gpa = std.testing.allocator;
    var t = (try Table.init(gpa, std.testing.io, .{ .slots = shard_count * 2, .threshold = 2, .window_s = 0 })).?;
    defer t.deinit(gpa);
    // All in shard 0 (top four bits zero), which has two slots.
    try std.testing.expectEqual(cast(u32, 1), t.event(1, 0));
    try std.testing.expectEqual(cast(u32, 2), t.event(1, 0));
    try std.testing.expectEqual(cast(u32, 1), t.event(2, 0)); // the empty slot
    // Full: a newcomer is refused, but weakens the slot it contested.
    try std.testing.expectEqual(cast(u32, 0), t.event(3, 0)); // slot 0 (key 1): 2 -> 1
    try std.testing.expectEqual(cast(u32, 0), t.event(3, 0)); // slot 1 (key 2): 1 -> 0
    try std.testing.expectEqual(cast(u32, 0), t.event(3, 0)); // slot 0 (key 1): 1 -> 0
    try std.testing.expectEqual(cast(u32, 1), t.event(3, 0)); // slot 1: key 2 evicted
    try std.testing.expectEqual(cast(u32, 1), t.event(1, 0)); // key 1 kept its slot
    try std.testing.expectEqual(cast(u32, 2), t.event(3, 0));
}

test "an idle entry is vacated when the pointer visits it, and loses its score" {
    const gpa = std.testing.allocator;
    var t = (try Table.init(gpa, std.testing.io, .{ .slots = shard_count, .threshold = 2, .window_s = 10 })).?;
    defer t.deinit(gpa);
    // Shard 0 has one slot.
    for (0..5) |_| _ = t.event(1, 100);
    try std.testing.expectEqual(cast(u32, 0), t.event(2, 105)); // busy: refused
    try std.testing.expectEqual(cast(u32, 1), t.event(2, 120)); // idle: taken
    try std.testing.expectEqual(cast(u32, 0), t.event(1, 121));
    for (0..3) |_| _ = t.event(2, 121);
    try std.testing.expectEqual(cast(u32, 1), t.event(2, 140)); // seen again after idling: starts over
}

test "stats count admissions and refusals" {
    const gpa = std.testing.allocator;
    var t = (try Table.init(gpa, std.testing.io, .{ .slots = shard_count, .threshold = 2 })).?;
    defer t.deinit(gpa);
    try std.testing.expect(!t.admit("a"));
    try std.testing.expect(t.admit("a"));
    const st = t.stats();
    try std.testing.expectEqual(cast(u64, shard_count), st.slots);
    try std.testing.expectEqual(cast(u64, 1), st.used);
    try std.testing.expectEqual(cast(u64, 1), st.admitted);
    try std.testing.expectEqual(cast(u64, 1), st.refused);
}

test "no slots: no table" {
    try std.testing.expect(try Table.init(std.testing.allocator, std.testing.io, .{}) == null);
}
