//! What the abuse shield (docs/abuse-shield.md) remembers of client
//! addresses, in bounded memory: a token bucket for each rule that limits
//! a rate (`Table`), and the addresses blocked (`Blocks`). Ported from the
//! abuse_shield plugin of Apache Traffic Server (ip_data.cc, and its
//! ts::UdiTable).
//!
//! **Buckets.** Each event takes a token; tokens come back at the rule's
//! rate, up to its burst. A balance may go below zero, a debt paid off at
//! the same rate: an address is over a rule's rate while it is in debt.
//!
//! **Contests.** A table has a fixed number of slots. When they are taken,
//! a new address contests one, under a pointer that goes round: the holder
//! keeps it, weakened, unless its score (its events, less the contests it
//! has won) is used up. So the busiest stay. An address in debt is passed
//! over: flooding from many addresses must not wipe out what one owes.
//!
//! Unlike ATS:
//! - A holder whose buckets are all full gives way at once: an address
//!   never seen has full buckets too, so nothing is forgotten.
//! - The tables are split into shards by address, each with its lock.
//! - Addresses are compared, not only their hashes, and the hash is seeded
//!   (as ATS's are not): clients choose their addresses, and none should be
//!   able to choose one that spends another's tokens or fills one shard.
//! - The limits of a table never change: a reload makes a new one, which
//!   takes over the old one's balances by rule name (`Table.takeOver`).
//!
//! The time is given by the caller: milliseconds on the awake clock.

const std = @import("std");
const cast = @import("cast").cast;
const Io = std.Io;

/// An address as it is counted: 16 bytes, IPv4 mapped (::ffff:a.b.c.d),
/// IPv6 cut to a prefix.
pub const Key = [16]u8;

const v4_prefix = [_]u8{ 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff };

pub fn isV4(address: [16]u8) bool {
    return std.mem.eql(u8, address[0..12], &v4_prefix);
}

/// 'v6_bits': how much of an IPv6 address tells clients apart; one
/// commonly has a whole /64. IPv4 addresses are kept whole.
pub fn keyOf(address: [16]u8, v6_bits: u8) Key {
    if (isV4(address)) return address;
    var k = address;
    for (&k, 0..) |*b, i| {
        const start = i * 8;
        if (v6_bits <= start) {
            b.* = 0;
        } else if (v6_bits < start + 8) {
            b.* &= ~(cast(u8, 0xff) >> cast(u3, v6_bits - start));
        }
    }
    return k;
}

/// At most this many rules in a shield: a set of them is a `Rules`.
pub const max_rules = 64;
/// A set of rules, a bit for each, by its place in the file.
pub const Rules = u64;

pub fn ruleBit(rule: u6) Rules {
    return cast(Rules, 1) << rule;
}

/// One rule's limit on the rate a table counts.
pub const Limit = struct {
    /// The rule's place in the file, and its name: what a balance is
    /// carried over a reload by.
    rule: u6,
    name: []const u8,
    /// Tokens a second, at least 1.
    rate: u32,
    /// The most tokens there can be, at least 1.
    burst: u32,

    fn eql(a: Limit, b: Limit) bool {
        return a.rule == b.rule and a.rate == b.rate and a.burst == b.burst and std.mem.eql(u8, a.name, b.name);
    }
};

/// A balance, in thousandths of a token: a rate in tokens a second is one
/// in thousandths a millisecond.
const Bucket = struct {
    balance: i64,
    /// When `balance` was so.
    at: i64,

    const token = 1000;
    /// Debt goes no deeper (ATS's limit, an i32 of thousandths).
    const floor: i64 = -std.math.maxInt(i32);

    fn full(l: Limit, now: i64) Bucket {
        return .{ .balance = cap(l), .at = now };
    }

    fn cap(l: Limit) i64 {
        return cast(i64, l.burst) * token;
    }

    fn balanceAt(b: Bucket, l: Limit, now: i64) i64 {
        // Threads read the clock before they take the lock, so `now` may
        // be a little before `at`.
        const elapsed = @max(0, now - b.at);
        return @min(cap(l), b.balance +| elapsed *| cast(i64, l.rate));
    }

    fn take(b: *Bucket, l: Limit, now: i64) void {
        b.* = .{ .balance = @max(floor, b.balanceAt(l, now) - token), .at = @max(b.at, now) };
    }
};

/// The connections open now, by the address they came from: every one,
/// whether or not a rule limits them, so that a rule a reload brings knows
/// of those before it. No more entries than connections, so no slots to
/// contest.
pub const Open = struct {
    gpa: std.mem.Allocator,
    mutex: Io.Mutex = .init,
    /// By whole address, and as they are counted: IPv6 cut to `v6_bits`.
    whole: Map = .empty,
    cut: Map = .empty,
    v6_bits: u8 = 64,

    /// (Not std's HashMap, which slows as entries come and go.)
    const Map = std.AutoArrayHashMapUnmanaged(Key, u32);

    pub fn deinit(o: *Open) void {
        o.whole.deinit(o.gpa);
        o.cut.deinit(o.gpa);
    }

    /// One more from `address`. False without the memory for it: it is not
    /// counted, and must not be taken off.
    pub fn add(o: *Open, io: Io, address: Key) bool {
        o.mutex.lockUncancelable(io);
        defer o.mutex.unlock(io);
        o.whole.ensureUnusedCapacity(o.gpa, 1) catch return false;
        o.cut.ensureUnusedCapacity(o.gpa, 1) catch return false;
        plus(&o.whole, address, 1);
        plus(&o.cut, keyOf(address, o.v6_bits), 1);
        return true;
    }

    /// One that `add` counted has ended.
    pub fn remove(o: *Open, io: Io, address: Key) void {
        o.mutex.lockUncancelable(io);
        defer o.mutex.unlock(io);
        minus(&o.whole, address);
        minus(&o.cut, keyOf(address, o.v6_bits));
    }

    /// How many are open from `address`, or from its range of `v6_bits`.
    pub fn held(o: *Open, io: Io, address: Key, v6_bits: u8) u32 {
        o.mutex.lockUncancelable(io);
        defer o.mutex.unlock(io);
        o.cutTo(v6_bits);
        return o.cut.get(keyOf(address, o.v6_bits)) orelse 0;
    }

    pub const Stats = struct {
        connections: u64,
        addresses: u64,
        /// From the address with the most.
        most: u64,
    };

    pub fn stats(o: *Open, io: Io, v6_bits: u8) Stats {
        o.mutex.lockUncancelable(io);
        defer o.mutex.unlock(io);
        o.cutTo(v6_bits);
        var st: Stats = .{ .connections = 0, .addresses = o.cut.count(), .most = 0 };
        for (o.cut.values()) |n| {
            st.connections += n;
            st.most = @max(st.most, n);
        }
        return st;
    }

    /// A reload changed the prefix: counted again. Without the memory, it
    /// stays as it was until the next one asks.
    fn cutTo(o: *Open, v6_bits: u8) void {
        if (v6_bits == o.v6_bits) return;
        o.cut.ensureTotalCapacity(o.gpa, o.whole.count()) catch return;
        o.cut.clearRetainingCapacity();
        o.v6_bits = v6_bits;
        for (o.whole.keys(), o.whole.values()) |k, n| plus(&o.cut, keyOf(k, v6_bits), n);
    }

    fn plus(m: *Map, key: Key, n: u32) void {
        const e = m.getOrPutAssumeCapacity(key);
        e.value_ptr.* = if (e.found_existing) e.value_ptr.* + n else n;
    }

    fn minus(m: *Map, key: Key) void {
        const n = m.getPtr(key).?;
        n.* -= 1;
        if (n.* == 0) _ = m.swapRemove(key);
    }
};

/// Shards a table is split into, each with this many slots at least: a
/// small table has fewer.
const max_shards = 64;
const min_shard_slots = 16;

fn shardsFor(slots: u32) u32 {
    return @min(max_shards, std.math.floorPowerOfTwo(u32, @max(1, slots / min_shard_slots)));
}

/// No slot, in a chain.
const none = std.math.maxInt(u32);

/// The addresses whose events of one kind (requests, connections, HTTP/2
/// errors) are counted.
pub const Table = struct {
    /// A reload that leaves the limits alone shares it.
    refs: std.atomic.Value(u32) = .init(1),
    gpa: std.mem.Allocator,
    io: Io,
    seed: u64,
    limits: []const Limit,
    shards: []Shard,

    /// Slots a new address looks at, at most, for one not in debt: the
    /// lock is held meanwhile. ATS looks at 1024, which takes 5 us when
    /// all are, in the flood this is for; the next address looks on from
    /// where this one stopped.
    const max_probes = 64;

    /// Kept a shard, under its lock.
    const Counts = struct {
        /// Events counted, and those not: their address got no slot.
        events: u64 = 0,
        untracked: u64 = 0,
        /// Of those: every slot looked at was in debt.
        no_candidate: u64 = 0,
        /// Addresses put out for another, with buckets not yet full.
        evicted: u64 = 0,
    };

    const Slot = struct {
        key: Key = @splat(0),
        used: bool = false,
        score: u32 = 0,
        /// The next slot of its chain.
        next: u32 = none,
    };

    const Shard = struct {
        /// Its own cache line: threads on other shards don't slow this one.
        mutex: Io.Mutex align(std.atomic.cache_line) = .init,
        slots: []Slot = &.{},
        /// Of each slot, one for each limit, in turn.
        buckets: []Bucket = &.{},
        /// Slots by hash: the first of each chain. A power of two.
        heads: []u32 = &.{},
        used: u32 = 0,
        pointer: u32 = 0,
        counts: Counts = .{},
    };

    /// `limits` (copied): at least one, at most one a rule.
    pub fn init(gpa: std.mem.Allocator, io: Io, slots: u32, limits: []const Limit) !*Table {
        std.debug.assert(limits.len != 0 and limits.len <= max_rules);
        const t = try gpa.create(Table);
        t.* = .{ .gpa = gpa, .io = io, .seed = randomSeed(io), .limits = &.{}, .shards = &.{} };
        errdefer t.deinit();
        {
            const copy = try gpa.alloc(Limit, limits.len);
            for (copy) |*l| l.name = "";
            t.limits = copy;
            for (copy, limits) |*l, from| {
                std.debug.assert(from.rate != 0 and from.burst != 0);
                l.* = from;
                l.name = "";
                l.name = try gpa.dupe(u8, from.name);
            }
        }
        const n = shardsFor(slots);
        t.shards = try gpa.alloc(Shard, n);
        for (t.shards) |*s| s.* = .{};
        for (t.shards, 0..) |*s, i| {
            // `slots` in all, to the slot.
            const per = @max(1, slots / n + @as(u32, if (i < slots % n) 1 else 0));
            s.slots = try gpa.alloc(Slot, per);
            @memset(s.slots, .{});
            s.buckets = try gpa.alloc(Bucket, cast(usize, per) * limits.len);
            s.heads = try gpa.alloc(u32, std.math.ceilPowerOfTwoAssert(u32, per));
            @memset(s.heads, none);
        }
        return t;
    }

    pub fn retain(t: *Table) *Table {
        _ = t.refs.fetchAdd(1, .monotonic);
        return t;
    }

    pub fn release(t: *Table) void {
        if (t.refs.fetchSub(1, .acq_rel) == 1) t.deinit();
    }

    pub fn deinit(t: *Table) void {
        for (t.shards) |*s| {
            t.gpa.free(s.slots);
            t.gpa.free(s.buckets);
            t.gpa.free(s.heads);
        }
        t.gpa.free(t.shards);
        for (t.limits) |l| t.gpa.free(l.name);
        t.gpa.free(t.limits);
        t.gpa.destroy(t);
    }

    /// Whether a table made with these would be the same: a reload then
    /// keeps this one.
    pub fn isFor(t: *const Table, slots: u32, limits: []const Limit) bool {
        if (t.size() != @max(1, slots) or t.limits.len != limits.len) return false;
        for (t.limits, limits) |a, b| if (!a.eql(b)) return false;
        return true;
    }

    pub fn size(t: *const Table) usize {
        var n: usize = 0;
        for (t.shards) |s| n += s.slots.len;
        return n;
    }

    /// What is known of an address after an event.
    pub const Outcome = struct {
        /// It has a slot. Without one it can't be told, and is served.
        tracked: bool = true,
        /// The rules whose rate it is over.
        over: Rules = 0,
    };

    /// Counts an event of `key` against those rules of `applies` that have
    /// a limit here.
    pub fn count(t: *Table, key: Key, applies: Rules, now: i64) Outcome {
        if (!t.limitsAny(applies)) return .{ .tracked = false };
        const hash = hashOf(t.seed, key);
        const s = t.shardOf(hash);
        s.mutex.lockUncancelable(t.io);
        defer s.mutex.unlock(t.io);

        const i = t.find(s, hash, key) orelse t.contest(s, hash, key, now) orelse {
            s.counts.untracked += 1;
            return .{ .tracked = false };
        };
        s.slots[i].score +|= 1;
        for (t.limits, t.bucketsOf(s, i)) |l, *b| {
            if (ruleBit(l.rule) & applies != 0) b.take(l, now);
        }
        s.counts.events += 1;
        return .{ .over = t.overAt(s, i, now) };
    }

    /// The rules whose rate `key` is over, with nothing counted.
    pub fn over(t: *Table, key: Key, now: i64) Rules {
        const hash = hashOf(t.seed, key);
        const s = t.shardOf(hash);
        s.mutex.lockUncancelable(t.io);
        defer s.mutex.unlock(t.io);
        return t.overAt(s, t.find(s, hash, key) orelse return 0, now);
    }

    /// How long until an event of `key` would be within `rule`'s rate.
    pub fn waitMs(t: *Table, key: Key, rule: u6, now: i64) u64 {
        const hash = hashOf(t.seed, key);
        const s = t.shardOf(hash);
        s.mutex.lockUncancelable(t.io);
        defer s.mutex.unlock(t.io);
        const i = t.find(s, hash, key) orelse return 0;
        for (t.limits, t.bucketsOf(s, i)) |l, b| {
            if (l.rule != rule) continue;
            const short = Bucket.token - b.balanceAt(l, now);
            if (short <= 0) return 0;
            return std.math.divCeil(u64, cast(u64, short), l.rate) catch unreachable;
        }
        return 0;
    }

    /// Forgets what is known of `key`: it starts afresh.
    pub fn forget(t: *Table, key: Key) void {
        const hash = hashOf(t.seed, key);
        const s = t.shardOf(hash);
        s.mutex.lockUncancelable(t.io);
        defer s.mutex.unlock(t.io);
        t.drop(s, t.find(s, hash, key) orelse return);
    }

    /// Forgets every address; what was counted in all stays.
    pub fn clear(t: *Table) void {
        for (t.shards) |*s| {
            s.mutex.lockUncancelable(t.io);
            defer s.mutex.unlock(t.io);
            @memset(s.slots, .{});
            @memset(s.heads, none);
            s.used = 0;
            s.pointer = 0;
        }
    }

    pub const Stats = struct { slots: u64, used: u64, events: u64, untracked: u64, no_candidate: u64, evicted: u64 };

    pub fn stats(t: *Table) Stats {
        var st: Stats = .{ .slots = t.size(), .used = 0, .events = 0, .untracked = 0, .no_candidate = 0, .evicted = 0 };
        for (t.shards) |*s| {
            s.mutex.lockUncancelable(t.io);
            defer s.mutex.unlock(t.io);
            st.used += s.used;
            inline for (@typeInfo(Counts).@"struct".field_names) |f| @field(st, f) += @field(s.counts, f);
        }
        return st;
    }

    /// Takes over what `from` knows, before anything is counted here: the
    /// balances of rules of the same name, those in debt first if not all
    /// fit; and its counts. `from` may still be in use, by requests that
    /// started before the reload: what they count after is lost. With
    /// `v4_only`, IPv6 addresses are left out: they were cut to another
    /// prefix.
    pub fn takeOver(t: *Table, from: *Table, v4_only: bool, now: i64) void {
        for ([_]bool{ true, false }) |in_debt| for (from.shards) |*fs| {
            fs.mutex.lockUncancelable(from.io);
            defer fs.mutex.unlock(from.io);
            for (fs.slots, 0..) |old, fi| {
                if (!old.used or (v4_only and !isV4(old.key))) continue;
                const theirs = from.bucketsOf(fs, cast(u32, fi));
                if ((from.overAt(fs, cast(u32, fi), now) != 0) != in_debt) continue;
                const hash = hashOf(t.seed, old.key);
                const s = t.shardOf(hash);
                s.mutex.lockUncancelable(t.io);
                defer s.mutex.unlock(t.io);
                if (s.used == s.slots.len) continue;
                // Filled in turn, as contests take them.
                const i = s.used;
                t.put(s, i, hash, old.key, now);
                s.pointer = if (i + 1 == s.slots.len) 0 else i + 1;
                s.slots[i].score = old.score;
                for (t.limits, t.bucketsOf(s, i)) |l, *b| for (from.limits, theirs) |fl, fb| {
                    if (!std.mem.eql(u8, l.name, fl.name)) continue;
                    b.balance = @min(Bucket.cap(l), fb.balanceAt(fl, now));
                };
            }
        };
        // The sums are what is asked for: any shard will do.
        const before = from.stats();
        const s = &t.shards[0];
        s.mutex.lockUncancelable(t.io);
        defer s.mutex.unlock(t.io);
        inline for (@typeInfo(Counts).@"struct".field_names) |f| @field(s.counts, f) += @field(before, f);
    }

    fn limitsAny(t: *const Table, rules: Rules) bool {
        for (t.limits) |l| if (ruleBit(l.rule) & rules != 0) return true;
        return false;
    }

    fn shardOf(t: *Table, hash: u64) *Shard {
        return &t.shards[cast(usize, (hash >> 32) & (t.shards.len - 1))];
    }

    fn headOf(s: *Shard, hash: u64) *u32 {
        return &s.heads[cast(usize, hash & (s.heads.len - 1))];
    }

    fn bucketsOf(t: *const Table, s: *Shard, i: u32) []Bucket {
        return s.buckets[cast(usize, i) * t.limits.len ..][0..t.limits.len];
    }

    fn overAt(t: *const Table, s: *Shard, i: u32, now: i64) Rules {
        var r: Rules = 0;
        for (t.limits, t.bucketsOf(s, i)) |l, b| {
            if (b.balanceAt(l, now) < 0) r |= ruleBit(l.rule);
        }
        return r;
    }

    fn allFull(t: *const Table, s: *Shard, i: u32, now: i64) bool {
        for (t.limits, t.bucketsOf(s, i)) |l, b| if (b.balanceAt(l, now) < Bucket.cap(l)) return false;
        return true;
    }

    fn find(t: *const Table, s: *Shard, hash: u64, key: Key) ?u32 {
        _ = t;
        var i = headOf(s, hash).*;
        while (i != none) : (i = s.slots[i].next) {
            if (std.mem.eql(u8, &s.slots[i].key, &key)) return i;
        }
        return null;
    }

    /// The slot `key` won, its buckets full; null when it won none.
    fn contest(t: *Table, s: *Shard, hash: u64, key: Key, now: i64) ?u32 {
        for (0..@min(s.slots.len, max_probes)) |_| {
            const i = s.pointer;
            s.pointer = if (i + 1 == s.slots.len) 0 else i + 1;
            const slot = &s.slots[i];
            if (slot.used and !t.allFull(s, i, now)) {
                if (t.overAt(s, i, now) != 0) continue;
                if (slot.score != 0) {
                    slot.score -= 1;
                    return null;
                }
                s.counts.evicted += 1;
            }
            if (slot.used) t.drop(s, i);
            t.put(s, i, hash, key, now);
            return i;
        }
        s.counts.no_candidate += 1;
        return null;
    }

    fn put(t: *Table, s: *Shard, i: u32, hash: u64, key: Key, now: i64) void {
        const head = headOf(s, hash);
        s.slots[i] = .{ .key = key, .used = true, .next = head.* };
        head.* = i;
        s.used += 1;
        for (t.limits, t.bucketsOf(s, i)) |l, *b| b.* = .full(l, now);
    }

    fn drop(t: *Table, s: *Shard, i: u32) void {
        var at = headOf(s, hashOf(t.seed, s.slots[i].key));
        while (at.* != i) at = &s.slots[at.*].next;
        at.* = s.slots[i].next;
        s.slots[i] = .{};
        s.used -= 1;
    }
};

fn hashOf(seed: u64, key: Key) u64 {
    return std.hash.Wyhash.hash(seed, &key);
}

fn randomSeed(io: Io) u64 {
    var seed: u64 = undefined;
    io.random(std.mem.asBytes(&seed));
    return seed;
}

/// The addresses blocked, each until a time. When full, no more are
/// blocked: none is let go before its time.
pub const Blocks = struct {
    refs: std.atomic.Value(u32) = .init(1),
    gpa: std.mem.Allocator,
    io: Io,
    seed: u64,
    shards: []Shard,
    /// Of all shards: with none, `blocked` takes no lock.
    len: std.atomic.Value(usize) = .init(0),

    const Map = std.ArrayHashMapUnmanaged(Key, i64, Context, true);

    const Context = struct {
        seed: u64,

        pub fn hash(c: Context, key: Key) u32 {
            return @truncate(hashOf(c.seed, key));
        }

        pub fn eql(_: Context, a: Key, b: Key, _: usize) bool {
            return std.mem.eql(u8, &a, &b);
        }
    };

    const Shard = struct {
        mutex: Io.Mutex = .init,
        /// Until when.
        map: Map = .empty,
        max: usize = 0,
        /// None ends before this: looking for ended ones is in vain.
        first_end: i64 = std.math.maxInt(i64),
    };

    /// Room for `max` addresses.
    pub fn init(gpa: std.mem.Allocator, io: Io, max: u32) !*Blocks {
        const b = try gpa.create(Blocks);
        b.* = .{ .gpa = gpa, .io = io, .seed = randomSeed(io), .shards = &.{} };
        errdefer b.deinit();
        const n = shardsFor(max);
        b.shards = try gpa.alloc(Shard, n);
        for (b.shards) |*s| s.* = .{};
        for (b.shards, 0..) |*s, i| {
            s.max = @max(1, max / n + @as(u32, if (i < max % n) 1 else 0));
            try s.map.ensureTotalCapacityContext(gpa, s.max, .{ .seed = b.seed });
        }
        return b;
    }

    pub fn retain(b: *Blocks) *Blocks {
        _ = b.refs.fetchAdd(1, .monotonic);
        return b;
    }

    pub fn release(b: *Blocks) void {
        if (b.refs.fetchSub(1, .acq_rel) == 1) b.deinit();
    }

    pub fn deinit(b: *Blocks) void {
        for (b.shards) |*s| s.map.deinit(b.gpa);
        b.gpa.free(b.shards);
        b.gpa.destroy(b);
    }

    pub fn size(b: *const Blocks) usize {
        var n: usize = 0;
        for (b.shards) |s| n += s.max;
        return n;
    }

    /// Blocks `key` until `until`, or for longer if it was already. False
    /// if there is no room.
    pub fn block(b: *Blocks, key: Key, until: i64, now: i64) bool {
        const s = b.shardOf(key);
        s.mutex.lockUncancelable(b.io);
        defer s.mutex.unlock(b.io);
        if (s.map.getPtrContext(key, b.context())) |at| {
            at.* = @max(at.*, until);
            return true;
        }
        if (s.map.count() == s.max and s.first_end <= now) b.dropEnded(s, now);
        if (s.map.count() == s.max) return false;
        s.map.putAssumeCapacityContext(key, until, b.context());
        s.first_end = @min(s.first_end, until);
        _ = b.len.fetchAdd(1, .monotonic);
        return true;
    }

    pub fn blocked(b: *Blocks, key: Key, now: i64) bool {
        if (b.len.load(.monotonic) == 0) return false;
        const s = b.shardOf(key);
        s.mutex.lockUncancelable(b.io);
        defer s.mutex.unlock(b.io);
        const until = s.map.getContext(key, b.context()) orelse return false;
        if (now < until) return true;
        b.remove(s, key);
        return false;
    }

    /// Whether it was blocked.
    pub fn unblock(b: *Blocks, key: Key, now: i64) bool {
        const s = b.shardOf(key);
        s.mutex.lockUncancelable(b.io);
        defer s.mutex.unlock(b.io);
        const until = s.map.getContext(key, b.context()) orelse return false;
        b.remove(s, key);
        return now < until;
    }

    /// Unblocks every address; returns how many were blocked.
    pub fn clear(b: *Blocks, now: i64) usize {
        var n: usize = 0;
        for (b.shards) |*s| {
            s.mutex.lockUncancelable(b.io);
            defer s.mutex.unlock(b.io);
            for (s.map.values()) |until| n += @intFromBool(now < until);
            _ = b.len.fetchSub(s.map.count(), .monotonic);
            s.map.clearRetainingCapacity();
            s.first_end = std.math.maxInt(i64);
        }
        return n;
    }

    /// How many are blocked now.
    pub fn count(b: *Blocks, now: i64) usize {
        var n: usize = 0;
        for (b.shards) |*s| {
            s.mutex.lockUncancelable(b.io);
            defer s.mutex.unlock(b.io);
            for (s.map.values()) |until| n += @intFromBool(now < until);
        }
        return n;
    }

    pub const Entry = struct { key: Key, until: i64 };

    /// Those blocked now, the last to end first.
    pub fn list(b: *Blocks, arena: std.mem.Allocator, now: i64) ![]Entry {
        var all: std.ArrayList(Entry) = .empty;
        for (b.shards) |*s| {
            // The room is made without the lock.
            try all.ensureUnusedCapacity(arena, s.max);
            s.mutex.lockUncancelable(b.io);
            defer s.mutex.unlock(b.io);
            for (s.map.keys(), s.map.values()) |key, until| {
                if (now < until) all.appendAssumeCapacity(.{ .key = key, .until = until });
            }
        }
        std.mem.sort(Entry, all.items, {}, struct {
            fn before(_: void, x: Entry, y: Entry) bool {
                if (x.until != y.until) return y.until < x.until;
                return std.mem.lessThan(u8, &x.key, &y.key);
            }
        }.before);
        return all.items;
    }

    /// Blocks what `from` has blocked, as far as there is room; returns how
    /// many there was none for. `v4_only`: as `Table.takeOver`.
    pub fn takeOver(b: *Blocks, from: *Blocks, v4_only: bool, now: i64) usize {
        var lost: usize = 0;
        for (from.shards) |*s| {
            s.mutex.lockUncancelable(from.io);
            defer s.mutex.unlock(from.io);
            for (s.map.keys(), s.map.values()) |key, until| {
                if (v4_only and !isV4(key)) continue;
                if (now < until and !b.block(key, until, now)) lost += 1;
            }
        }
        return lost;
    }

    fn context(b: *const Blocks) Context {
        return .{ .seed = b.seed };
    }

    fn shardOf(b: *Blocks, key: Key) *Shard {
        return &b.shards[cast(usize, (hashOf(b.seed, key) >> 32) & (b.shards.len - 1))];
    }

    fn remove(b: *Blocks, s: *Shard, key: Key) void {
        _ = s.map.swapRemoveContext(key, b.context());
        _ = b.len.fetchSub(1, .monotonic);
    }

    fn dropEnded(b: *Blocks, s: *Shard, now: i64) void {
        s.first_end = std.math.maxInt(i64);
        var i: usize = 0;
        while (i < s.map.count()) {
            const until = s.map.values()[i];
            if (until <= now) {
                // The last takes its place.
                b.remove(s, s.map.keys()[i]);
            } else {
                s.first_end = @min(s.first_end, until);
                i += 1;
            }
        }
    }
};

const testing = std.testing;

fn v4(n: u32) Key {
    var k: Key = @splat(0);
    k[0..12].* = v4_prefix;
    std.mem.writeInt(u32, k[12..16], n, .big);
    return k;
}

fn one(rate: u32, burst: u32) [1]Limit {
    return .{.{ .rule = 0, .name = "r", .rate = rate, .burst = burst }};
}

fn tableOf(slots: u32, limits: []const Limit) !*Table {
    return .init(testing.allocator, testing.io, slots, limits);
}

test "keys: IPv4 whole, IPv6 to the prefix" {
    try testing.expectEqual(v4(0x01020304), keyOf(v4(0x01020304), 64));
    var a: Key = @splat(0xab);
    var want: Key = @splat(0);
    @memset(want[0..8], 0xab);
    try testing.expectEqual(want, keyOf(a, 64));
    want[8] = 0xa0;
    try testing.expectEqual(want, keyOf(a, 68));
    try testing.expectEqual(a, keyOf(a, 128));
    try testing.expectEqual(@as(Key, @splat(0)), keyOf(a, 0));
    a[15] = 1;
    try testing.expectEqual(keyOf(@splat(0xab), 64), keyOf(a, 64));
}

test "a burst, then the rate; the excess is debt, paid off in time" {
    const t = try tableOf(16, &one(10, 20));
    defer t.deinit();
    const k = v4(1);
    for (0..20) |_| try testing.expectEqual(0, t.count(k, 1, 1000).over);
    try testing.expectEqual(1, t.count(k, 1, 1000).over);
    // One token over: back in 100 ms, and the next event is within the
    // rate 100 ms after that.
    try testing.expectEqual(1, t.over(k, 1099));
    try testing.expectEqual(0, t.over(k, 1100));
    try testing.expectEqual(200, t.waitMs(k, 0, 1000));
    try testing.expectEqual(0, t.waitMs(k, 0, 1200));
    // Control: a moment sooner it is over again.
    try testing.expectEqual(1, t.count(k, 1, 1199).over);
    // Looking takes nothing; the burst is the most there can be.
    for (0..100) |_| try testing.expectEqual(0, t.over(k, 1_000_000));
    for (0..20) |_| try testing.expectEqual(0, t.count(k, 1, 1_000_000).over);
    try testing.expectEqual(1, t.count(k, 1, 1_000_000).over);
}

test "debt has a floor; a clock read a little early gives nothing back" {
    const t = try tableOf(1, &one(1, 1));
    defer t.deinit();
    _ = t.count(v4(1), 1, 5000);
    const b = &t.shards[0].buckets[0];
    b.balance = Bucket.floor + 1;
    _ = t.count(v4(1), 1, 5000);
    try testing.expectEqual(Bucket.floor, b.balance);
    b.balance = 0;
    _ = t.count(v4(1), 1, 4000);
    try testing.expectEqual(5000, b.at);
    try testing.expectEqual(-1000, b.balance);
    // Nor does a very long time overflow.
    try testing.expectEqual(0, t.over(v4(1), std.math.maxInt(i64) - 1));
}

test "each rule has its bucket, and counts only what applies to it" {
    const t = try tableOf(16, &.{
        .{ .rule = 2, .name = "slow", .rate = 1, .burst = 1 },
        .{ .rule = 5, .name = "fast", .rate = 1, .burst = 3 },
    });
    defer t.deinit();
    const k = v4(1);
    const both = ruleBit(2) | ruleBit(5);
    try testing.expectEqual(0, t.count(k, both, 0).over);
    try testing.expectEqual(ruleBit(2), t.count(k, both, 0).over);
    _ = t.count(k, both, 0);
    try testing.expectEqual(both, t.count(k, both, 0).over);
    // Another address, to which only one applies.
    for (0..3) |_| try testing.expectEqual(0, t.count(v4(2), ruleBit(5), 0).over);
    try testing.expectEqual(ruleBit(5), t.count(v4(2), ruleBit(5), 0).over);
    // Rules without a limit here take no slot.
    try testing.expect(!t.count(v4(3), ruleBit(0), 0).tracked);
    try testing.expectEqual(2, t.stats().used);
}

test "a full table: the busiest stay, a newcomer wears the others down" {
    const t = try tableOf(1, &one(1, 100));
    defer t.deinit();
    for (0..3) |_| _ = t.count(v4(1), 1, 0);
    for (0..3) |_| try testing.expect(!t.count(v4(2), 1, 0).tracked);
    try testing.expect(t.count(v4(2), 1, 0).tracked);
    try testing.expect(!t.count(v4(1), 1, 0).tracked);
    const st = t.stats();
    try testing.expectEqual(1, st.used);
    try testing.expectEqual(4, st.events);
    try testing.expectEqual(4, st.untracked);
    try testing.expectEqual(1, st.evicted);
    try testing.expectEqual(0, st.no_candidate);
}

test "a holder with full buckets gives way at once, whatever its score" {
    const t = try tableOf(1, &one(10, 100));
    defer t.deinit();
    for (0..50) |_| _ = t.count(v4(1), 1, 0);
    // Control: a moment before they are full, it holds.
    try testing.expect(!t.count(v4(2), 1, 4999).tracked);
    try testing.expect(t.count(v4(2), 1, 5000).tracked);
    try testing.expectEqual(0, t.stats().evicted);
}

test "an address in debt is not put out, until time has paid it" {
    const t = try tableOf(1, &one(1, 10));
    defer t.deinit();
    const debtor = v4(1);
    const other = 2;
    for (0..15) |_| _ = t.count(debtor, 1, 0);
    for (0..1000) |_| try testing.expect(!t.count(v4(other), 1, 0).tracked);
    try testing.expectEqual(1000, t.stats().no_candidate);
    try testing.expectEqual(1, t.over(debtor, 0));
    // Five tokens of debt, a second each: then it can be contested, though
    // it did nothing more.
    try testing.expect(!t.count(v4(other), 1, 4999).tracked);
    try testing.expectEqual(1001, t.stats().no_candidate);
    for (0..15) |_| try testing.expect(!t.count(v4(other), 1, 5000).tracked);
    try testing.expectEqual(1001, t.stats().no_candidate);
    try testing.expect(t.count(v4(other), 1, 5000).tracked);
}

test "many more addresses than slots: never more than the slots, all found" {
    const t = try tableOf(100, &one(1, 2));
    defer t.deinit();
    try testing.expectEqual(100, t.size());
    var prng: std.Random.DefaultPrng = .init(1);
    var now: i64 = 0;
    for (0..50_000) |_| {
        now += prng.random().uintLessThan(u8, 3);
        _ = t.count(v4(prng.random().uintLessThan(u32, 500)), 1, now);
    }
    var used: usize = 0;
    for (t.shards) |*s| for (s.slots, 0..) |slot, i| if (slot.used) {
        used += 1;
        const hash = hashOf(t.seed, slot.key);
        try testing.expectEqual(s, t.shardOf(hash));
        try testing.expectEqual(cast(u32, i), t.find(s, hash, slot.key).?);
    };
    try testing.expectEqual(used, t.stats().used);
    try testing.expect(used <= 100);
}

test "a reload: the same limits keep the table; others take over by name" {
    const old = try tableOf(64, &.{
        .{ .rule = 0, .name = "a", .rate = 1, .burst = 10 },
        .{ .rule = 1, .name = "b", .rate = 1, .burst = 10 },
    });
    defer old.deinit();
    for (0..15) |_| _ = old.count(v4(1), 3, 0);
    for (0..4) |_| _ = old.count(v4(2), 3, 0);
    try testing.expect(old.isFor(64, old.limits));
    try testing.expect(!old.isFor(65, old.limits));
    try testing.expect(!old.isFor(64, old.limits[0..1]));

    // "b" comes first, with a smaller burst; "a" is gone, "c" is new.
    const new = try tableOf(32, &.{
        .{ .rule = 0, .name = "b", .rate = 1, .burst = 5 },
        .{ .rule = 1, .name = "c", .rate = 1, .burst = 1 },
    });
    defer new.deinit();
    new.takeOver(old, false, 1000);
    // Five in debt, a second of it paid.
    try testing.expectEqual(ruleBit(0), new.over(v4(1), 1000));
    try testing.expectEqual(5000, new.waitMs(v4(1), 0, 1000));
    // Six of ten left is now five of five.
    for (0..5) |_| try testing.expectEqual(0, new.count(v4(2), ruleBit(0), 1000).over);
    try testing.expectEqual(ruleBit(0), new.count(v4(2), ruleBit(0), 1000).over);
    try testing.expectEqual(old.stats().events + 6, new.stats().events);
}

test "taking over into fewer slots: those in debt come first" {
    const old = try tableOf(64, &one(1, 2));
    defer old.deinit();
    for (0..40) |n| _ = old.count(v4(cast(u32, n)), 1, 0);
    const debtor = for (0..40) |n| {
        const k = v4(cast(u32, 39 - n));
        if (old.count(k, 1, 0).tracked) break k;
    } else unreachable;
    for (0..5) |_| _ = old.count(debtor, 1, 0);
    const new = try tableOf(1, &one(1, 2));
    defer new.deinit();
    new.takeOver(old, false, 0);
    try testing.expectEqual(1, new.stats().used);
    try testing.expectEqual(1, new.over(debtor, 0));
}

test "threads counting one address lose no event" {
    const t = try tableOf(16, &one(1, 1_000_000));
    defer t.deinit();
    const Task = struct {
        fn run(table: *Table) void {
            for (0..5000) |_| _ = table.count(v4(1), 1, 0);
        }
    };
    var threads: [4]std.Thread = undefined;
    for (&threads) |*th| th.* = try .spawn(.{}, Task.run, .{t});
    for (threads) |th| th.join();
    try testing.expectEqual(20_000, t.stats().events);
    const s = t.shardOf(hashOf(t.seed, v4(1)));
    const i = t.find(s, hashOf(t.seed, v4(1)), v4(1)).?;
    try testing.expectEqual((1_000_000 - 20_000) * Bucket.token, t.bucketsOf(s, i)[0].balance);
}

test "blocks: until their time, the later one; undone, one or all" {
    const b: *Blocks = try .init(testing.allocator, testing.io, 64);
    defer b.deinit();
    try testing.expect(!b.blocked(v4(1), 0));
    try testing.expect(b.block(v4(1), 100, 0));
    try testing.expect(b.block(v4(1), 50, 0));
    try testing.expect(b.blocked(v4(1), 99));
    try testing.expect(!b.blocked(v4(2), 99));
    try testing.expect(!b.blocked(v4(1), 100));
    try testing.expectEqual(0, b.len.load(.monotonic));

    for (1..4) |n| try testing.expect(b.block(v4(cast(u32, n)), cast(i64, n * 100), 0));
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const l = try b.list(arena.allocator(), 100);
    try testing.expectEqualSlices(Blocks.Entry, &.{ .{ .key = v4(3), .until = 300 }, .{ .key = v4(2), .until = 200 } }, l);
    try testing.expect(b.unblock(v4(3), 100));
    try testing.expect(!b.unblock(v4(3), 100));
    try testing.expect(!b.blocked(v4(3), 100));
    try testing.expectEqual(1, b.clear(100));
    try testing.expect(!b.blocked(v4(2), 100));
}

test "full: no more are blocked, and none let go before its time" {
    const b: *Blocks = try .init(testing.allocator, testing.io, 1);
    defer b.deinit();
    try testing.expectEqual(1, b.size());
    try testing.expect(b.block(v4(1), 100, 0));
    try testing.expect(!b.block(v4(2), 500, 99));
    try testing.expect(b.blocked(v4(1), 99));
    try testing.expect(b.block(v4(2), 500, 100));
    try testing.expect(b.blocked(v4(2), 100));
    try testing.expectEqual(1, b.len.load(.monotonic));

    const larger: *Blocks = try .init(testing.allocator, testing.io, 64);
    defer larger.deinit();
    try testing.expect(larger.block(v4(3), 600, 100));
    try testing.expectEqual(0, larger.takeOver(b, false, 100));
    try testing.expect(larger.blocked(v4(2), 499) and larger.blocked(v4(3), 499));
    // And into a full one: told how many are lost.
    try testing.expectEqual(1, b.takeOver(larger, false, 100));
}

test "running out of memory leaks nothing" {
    const Make = struct {
        fn all(gpa: std.mem.Allocator) !void {
            const t: *Table = try .init(gpa, testing.io, 40, &one(1, 1));
            t.deinit();
            const b: *Blocks = try .init(gpa, testing.io, 40);
            b.deinit();
        }
    };
    try testing.checkAllAllocationFailures(testing.allocator, Make.all, .{});
}

test "an address forgotten starts afresh, and the others don't; or all do" {
    const t: *Table = try .init(testing.allocator, testing.io, 100, &.{.{ .rule = 0, .name = "r", .rate = 1, .burst = 1 }});
    defer t.release();
    for (1..4) |n| for (0..3) |_| {
        _ = t.count(v4(cast(u32, n)), 1, 0);
    };
    t.forget(v4(1));
    t.forget(v4(9)); // never seen
    try testing.expectEqual(0, t.over(v4(1), 0));
    try testing.expectEqual(1, t.over(v4(2), 0));
    try testing.expectEqual(2, t.stats().used);
    t.clear();
    try testing.expectEqual(0, t.over(v4(2), 0));
    try testing.expectEqual(0, t.stats().used);
    try testing.expectEqual(9, t.stats().events);
    try testing.expectEqual(0, t.count(v4(2), 1, 0).over);
    try testing.expectEqual(1, t.stats().used);
}

test "connections open: by address, IPv6 by its prefix, and by another after a reload" {
    const io = testing.io;
    var o: Open = .{ .gpa = testing.allocator };
    defer o.deinit();
    var four = v4_prefix ++ [_]u8{ 192, 0, 2, 1 };
    const a = [_]u8{ 0x20, 1, 0xd, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1 };
    var b = a;
    b[15] = 2;
    for ([_]Key{ four, four, a, b, b }) |k| try testing.expect(o.add(io, k));
    four[15] = 9;
    try testing.expectEqual(0, o.held(io, four, 64));
    four[15] = 1;
    try testing.expectEqual(2, o.held(io, four, 64));
    try testing.expectEqual(3, o.held(io, a, 64));
    try testing.expectEqual(Open.Stats{ .connections = 5, .addresses = 2, .most = 3 }, o.stats(io, 64));
    try testing.expectEqual(1, o.held(io, a, 128));
    try testing.expectEqual(2, o.held(io, b, 128));
    try testing.expectEqual(2, o.held(io, four, 128));
    o.remove(io, b);
    try testing.expectEqual(2, o.held(io, a, 64));
    for ([_]Key{ four, four, a, b }) |k| o.remove(io, k);
    try testing.expectEqual(Open.Stats{ .connections = 0, .addresses = 0, .most = 0 }, o.stats(io, 64));
    try testing.expectEqual(0, o.whole.count());
}

test "connections open: one there is no memory for is not counted" {
    var failing: std.testing.FailingAllocator = .init(testing.allocator, .{ .fail_index = 1 });
    var o: Open = .{ .gpa = failing.allocator() };
    defer o.deinit();
    const a: Key = @splat(1);
    try testing.expect(!o.add(testing.io, a));
    try testing.expectEqual(0, o.held(testing.io, a, 64));
}
