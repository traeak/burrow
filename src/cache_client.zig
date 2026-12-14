//! A burrow's side of the protocol (`cache_proto.zig`): the disk tier
//! when it is a cache process's (`.disk.socket`).
//!
//! What the in-process tier guarantees under its lock, kept across the
//! socket:
//!
//! - **Order for each key.** A key always goes on the same connection
//!   (of `connections`), and a connection sends from one queue, in order,
//!   which the cache process applies in order: a find after a keep of the
//!   key sees the keep.
//! - **A newer object is never replaced in memory by an older one read
//!   before it** (`promote`). Every keep, freshen and drop of a key bumps
//!   a generation (one of `gen_slots`, by the key's hash; keys that share
//!   one only skip a promote now and then) as it takes its place in the
//!   connection's queue, under the connection's lock; a find notes it as
//!   it takes its place, and promote adds the object to memory only if it
//!   is unchanged, under the same lock. So a drop queued after a find
//!   always stops that find's promote, and one queued before it is seen
//!   by the find itself.
//! - **A keep that is not written still invalidates.** When a
//!   connection's queue is full (`queue_bytes`), a drop of the key goes
//!   in the keep's place.
//! - **No request waits on a cache process that is gone, or stalled.**
//!   When a connection ends, every find waiting is a miss, and every drop
//!   waiting returns; one not answered in `request_timeout_ms` ends its
//!   connection.
//! - **An invalidation is not lost while the connection is down.** A
//!   keep, freshen or drop not confirmed when it ended, or asked for while
//!   it was down, leaves its key in the connection's dirty list, sent as
//!   drops when it is back, before anything else. More than `dirty_max`
//!   keys, and the disk tier is off until burrow restarts: what was
//!   invalidated meanwhile is no longer known. (Interim: emptying the
//!   stores instead is open.)
//! - **A body written here lands only where the store allows it.** A
//!   large body is written into the store through the passed file
//!   (`put`, then `write_at`), by the connection's body writer, so the
//!   reader goes on reading (an evict is answered in its bound whatever
//!   the disk is doing). The socket's sending side is shut down only once
//!   the reader has ended and the body writer has nothing left: the cache
//!   process takes the end of file as the end of this connection's
//!   writes.

const std = @import("std");
const Io = std.Io;
const net = Io.net;
const proto = @import("cache_proto.zig");
const server = @import("cache_server.zig");
const CacheObj = @import("cacheobj.zig").CacheObj;
const DiskTier = @import("disk_tier.zig").DiskTier;
const DiskSet = @import("disk_set.zig").DiskSet;
const disk_tier = @import("disk_tier.zig");
const store = @import("disk/store.zig");
const shared_index = @import("shared_index.zig");
const crc = @import("disk/crc.zig");

pub const Options = struct {
    /// The cache process's socket.
    path: []const u8,
    /// The cache name from the config, if it gives one: the stores' label
    /// must be it.
    name: ?[]const u8 = null,
    connections: u32 = 4,
    /// Bytes of objects waiting to be sent, for each connection.
    queue_bytes: u64 = 64 << 20,
    max_body: u64,
    /// Keys kept to drop when a connection is back.
    dirty_max: usize = 65536,
    /// A find, drop or stats not answered in this long ends its
    /// connection (a cache process stalled, not gone).
    request_timeout_ms: u32 = 2000,
    /// While the cache process hands over (told `hold`, or `moved`), a
    /// request waits up to this instead: its freeze is a checkpoint, and
    /// the successor has 30 s to serve.
    handover_timeout_ms: u32 = 40_000,
    /// Negative controls for tests: promote whatever the generation;
    /// forget the dirty list rather than send it; and bump a keep's,
    /// freshen's or drop's generation apart from queueing it, calling
    /// `gap_hook` between the two.
    skip_promote_check: bool = false,
    skip_replay: bool = false,
    split_bump: bool = false,
    gap_hook: ?Hook = null,
    /// Tests: read through the socket even when the stores were passed.
    skip_views: bool = false,
    /// Tests and benches: every find locates through the socket, the
    /// shared index passed or not.
    skip_shared_index: bool = false,
    /// A negative control: the shared index is read even with a keep,
    /// freshen or drop of the key not yet answered (which it may not
    /// show yet).
    skip_change_check: bool = false,
    /// For tests: called after an evict is applied, before it is
    /// answered (a burrow slow to answer).
    evict_hook: ?Hook = null,
    /// Bodies of at least this many bytes are written into the store here
    /// (`put`) when the stores were passed; smaller ones go whole through
    /// the socket, for which one send costs less than two round trips.
    put_min_body: u64 = 64 * 1024,
    /// Tests: every body through the socket.
    skip_puts: bool = false,
    /// Tests: called before a body is written into the store (a write
    /// that is slow).
    write_hook: ?Hook = null,
    /// A negative control: the socket is shut down as the reader ends,
    /// a write into a store under way or not.
    skip_body_wait: bool = false,

    pub const Hook = struct { ctx: *anyopaque, f: *const fn (*anyopaque) void };
};

/// The memory cache in front of the disk, for other burrows' drops:
/// `evict` takes a key out of it, `lost` empties it (a connection ended:
/// an evict may have been missed).
pub const Peer = struct {
    ctx: *anyopaque,
    evict: *const fn (ctx: *anyopaque, key: []const u8) void,
    lost: *const fn (ctx: *anyopaque) void,
};

pub const Stats = DiskTier.Stats;
pub const StoreStats = DiskSet.StoreStats;

const gen_slots = 4096;

pub const Client = struct {
    gpa: std.mem.Allocator,
    io: Io,
    opts: Options,
    conns: []Conn,
    limits: proto.Limits,
    group: Io.Group = .init,
    /// Connections' fibers not yet ended.
    running: std.atomic.Value(u32) = .init(0),
    stopping: std.atomic.Value(bool) = .init(false),
    /// Lost invalidations (a dirty list overflowed): off until restart.
    off: std.atomic.Value(bool) = .init(false),
    /// Records read from the stores here, and reads of them that failed
    /// (then read through the socket).
    reads: std.atomic.Value(u64) = .init(0),
    read_failures: std.atomic.Value(u64) = .init(0),
    /// Bodies written into the stores here, and writes that failed.
    writes: std.atomic.Value(u64) = .init(0),
    write_failures: std.atomic.Value(u64) = .init(0),
    /// Under the key's connection's `mutex`.
    gens: [gen_slots]u64 = @splat(0),
    /// Bumped as a connection ends, before memory forgets everything: a
    /// find read before (through the old cache process's views, say)
    /// and promoted after would put back what memory forgot. In the top
    /// bits of a hit's generation (`genOf`).
    epoch: std.atomic.Value(u64) = .init(0),
    /// Keeps, freshens and drops sent and not yet answered, by the slot of
    /// `gens`: while one is, the key's finds go through the socket, after
    /// it, as the shared index may not show it yet.
    changing: [gen_slots]std.atomic.Value(u32) = @splat(.init(0)),
    /// The seq of the record last sent back to be written again, by slot
    /// of `gens`: a hit near eviction found in the shared index sends its
    /// body once, not with every find until the rewrite lands.
    rewrote: [gen_slots]std.atomic.Value(u64) = @splat(.init(0)),
    /// Finds answered from the shared index, without asking: in all, and
    /// by store (added to the cache process's hits in `stats`).
    shared_hits: std.atomic.Value(u64) = .init(0),
    shared_hits_by: [proto.max_stores]std.atomic.Value(u64) = @splat(.init(0)),

    /// Sent in each hello: the cache process passes on other burrows'
    /// drops by it, and not this one's own.
    instance: u64,
    peer: std.atomic.Value(?*const Peer) = .init(null),

    label_mutex: Io.Mutex = .init,
    label: ?[]u8 = null,
    label_ready: Io.Event = .unset,

    /// Starts connecting (on fibers): it is no error if the cache process
    /// is not there yet.
    pub fn start(gpa: std.mem.Allocator, io: Io, opts: Options) !*Client {
        const c = try gpa.create(Client);
        errdefer gpa.destroy(c);
        var o = opts;
        o.path = try gpa.dupe(u8, opts.path);
        errdefer gpa.free(o.path);
        if (opts.name) |n| o.name = try gpa.dupe(u8, n);
        errdefer if (o.name) |n| gpa.free(n);
        const conns = try gpa.alloc(Conn, @max(opts.connections, 1));
        errdefer gpa.free(conns);
        var instance: u64 = 0;
        while (instance == 0) io.random(std.mem.asBytes(&instance));
        c.* = .{ .gpa = gpa, .io = io, .opts = o, .conns = conns, .limits = .{ .max_body = opts.max_body }, .instance = instance };
        for (conns) |*k| k.* = .{ .client = c };
        for (conns) |*k| {
            _ = c.running.fetchAdd(1, .acq_rel);
            c.group.concurrent(io, Conn.run, .{k}) catch |err| {
                _ = c.running.fetchSub(1, .acq_rel);
                return err;
            };
        }
        return c;
    }

    /// This burrow's requests to the cache process not yet answered or
    /// sent (puts and their bodies, drops, finds, answers to write): 0 when
    /// it has nothing outstanding there (a retiring burrow's idle). The
    /// cache process's own queue, shared with other burrows, is not
    /// counted.
    pub fn unwritten(c: *Client) u64 {
        var n: u64 = 0;
        for (c.conns) |*k| {
            k.mutex.lockUncancelable(c.io);
            defer k.mutex.unlock(c.io);
            n += k.outstandingLocked();
        }
        return n;
    }

    /// Sends what is queued (for up to a second), then closes every
    /// connection and frees the client.
    pub fn stop(c: *Client) void {
        const io = c.io;
        const until = Io.Clock.awake.now(io).addDuration(.fromSeconds(1));
        for (c.conns) |*k| {
            while (Io.Clock.awake.now(io).compare(.lt, until)) {
                k.mutex.lockUncancelable(io);
                const idle = k.outstandingLocked() == 0;
                k.mutex.unlock(io);
                if (idle) break;
                io.sleep(.fromMilliseconds(5), .awake) catch break;
            }
        }
        c.stopping.store(true, .release);
        for (c.conns) |*k| k.wake();
        // The fibers end on their own, their sockets shut down. Not
        // canceled while they do: on io_uring (src/io_uring.zig) a fiber
        // canceled while awaiting its reader's group was not woken when
        // the reader ended. Canceled only if one is still there in 2 s.
        const deadline = Io.Clock.awake.now(io).addDuration(.fromSeconds(2));
        while (c.running.load(.acquire) != 0 and Io.Clock.awake.now(io).compare(.lt, deadline))
            io.sleep(.fromMilliseconds(5), .awake) catch break;
        if (c.running.load(.acquire) == 0) c.group.await(io) catch {} else c.group.cancel(io);
        for (c.conns) |*k| k.deinit();
        c.gpa.free(c.conns);
        if (c.label) |l| c.gpa.free(l);
        if (c.opts.name) |n| c.gpa.free(n);
        c.gpa.free(c.opts.path);
        c.gpa.destroy(c);
    }

    /// The stores' label, once a connection has said it; waits up to
    /// `timeout_ms` for one.
    pub fn awaitLabel(c: *Client, timeout_ms: u32) ?[]const u8 {
        const until = Io.Clock.awake.now(c.io).addDuration(.fromMilliseconds(timeout_ms));
        while (!c.label_ready.isSet()) {
            if (Io.Clock.awake.now(c.io).compare(.gt, until)) return null;
            c.io.sleep(.fromMilliseconds(10), .awake) catch return null;
        }
        return c.label;
    }

    fn hashOf(key: []const u8) u64 {
        return std.hash.Wyhash.hash(0x6275_7272_6f77, key);
    }

    /// The generation a hit carries: the slot's, with the epoch above.
    fn genOf(c: *Client, slot: usize) u64 {
        return c.gens[slot] ^ (c.epoch.load(.acquire) << 48);
    }

    fn connOf(c: *Client, h: u64) *Conn {
        return &c.conns[@intCast((h >> 32) % c.conns.len)];
    }

    /// A keep, freshen or drop: the key's generation bumped as it is
    /// queued (apart, with `split_bump`: a negative control).
    fn change(c: *Client, kind: proto.Kind, key: []const u8, obj: ?*CacheObj) ?*Wait {
        const h = hashOf(key);
        const k = c.connOf(h);
        if (!c.opts.split_bump) return k.send(kind, key, obj, .{ .bump = true });
        k.mutex.lockUncancelable(c.io);
        c.gens[h % gen_slots] += 1;
        k.mutex.unlock(c.io);
        if (c.opts.gap_hook) |g| g.f(g.ctx);
        return k.send(kind, key, obj, .{});
    }

    pub fn keep(c: *Client, key: []const u8, obj: *CacheObj) void {
        _ = c.change(.keep, key, obj);
    }

    pub fn freshen(c: *Client, key: []const u8, obj: *CacheObj) void {
        _ = c.change(.freshen, key, obj);
    }

    /// The wait for the drop's tombstone, or null if there is none to wait
    /// for (the connection is down: the key is in its dirty list).
    pub fn drop(c: *Client, key: []const u8) ?*Wait {
        return c.change(.drop, key, null);
    }

    pub fn awaitTombstone(c: *Client, w: ?*Wait) void {
        const wait = w orelse return;
        c.connOf(wait.hash).await(wait);
    }

    pub const Hit = struct { obj: *CacheObj, gen: u64 };

    /// Located by the cache process and read from its store here, when it
    /// passed its stores; else (or if that read fails: overwritten
    /// meanwhile, say) through the socket.
    pub fn find(c: *Client, key: []const u8) error{OutOfMemory}!?Hit {
        const h = hashOf(key);
        var gen: u64 = 0;
        const k = c.connOf(h);
        if (!c.opts.skip_shared_index and !c.opts.skip_views) if (c.findShared(k, key, h)) |hit| return hit;
        var views: ?*Views = null;
        const w = k.send(.find, key, null, .{ .gen = &gen, .views = if (c.opts.skip_views) null else &views }) orelse return null;
        defer if (views) |v| v.release();
        k.await(w);
        defer k.free(w);
        if (w.hit) |obj| return .{ .obj = obj, .gen = gen };
        const l = w.loc orelse return null;
        if (c.readLocated(views.?, key, l)) |obj| {
            _ = c.reads.fetchAdd(1, .monotonic);
            if (l.rewrite) _ = k.send(.rewrite, key, obj, .{ .seq = l.seq });
            return .{ .obj = obj, .gen = gen };
        }
        _ = c.read_failures.fetchAdd(1, .monotonic);
        // The generation noted before the locate stands: a change since
        // then stops the promote.
        const w2 = k.send(.find, key, null, .{}) orelse return null;
        k.await(w2);
        defer k.free(w2);
        const obj = w2.hit orelse return null;
        return .{ .obj = obj, .gen = gen };
    }

    /// `key`'s object, found in the shared index and read from its store
    /// here, without asking; null if it is not there (or cannot be read,
    /// or the index may not show this burrow's own change yet: the key's
    /// find then asks the socket, as before).
    fn findShared(c: *Client, k: *Conn, key: []const u8, h: u64) ?Hit {
        const slot = h % gen_slots;
        const v, const gen = blk: {
            k.mutex.lockUncancelable(c.io);
            defer k.mutex.unlock(c.io);
            // Not while moving: the views are the old process's.
            if (!k.up or k.moving or c.off.load(.acquire)) return null;
            const v = k.views orelse return null;
            if (v.index == null) return null;
            if (!c.opts.skip_change_check and c.changing[slot].load(.acquire) != 0) return null;
            break :blk .{ v.retain(), c.genOf(slot) };
        };
        defer v.release();
        const r = &v.index.?;
        const found = r.lookup(store.keyHash(key)) orelse return null;
        const e = found.entry;
        const l: proto.Located = .{ .tier = found.tier, .rewrite = false, .seq = e.seq, .off = e.off, .len = e.len, .body_seq = e.body_seq, .body_off = e.body_off };
        const obj = c.readLocated(v, key, l) orelse {
            _ = c.read_failures.fetchAdd(1, .monotonic);
            return null;
        };
        _ = c.reads.fetchAdd(1, .monotonic);
        _ = c.shared_hits.fetchAdd(1, .monotonic);
        _ = c.shared_hits_by[found.tier].fetchAdd(1, .monotonic);
        // About to be written over: written again (the cache process
        // checks again, as for a located hit).
        if (r.storeInfo(found.tier).near(e.body_off) and c.rewrote[slot].swap(e.seq, .monotonic) != e.seq)
            _ = k.send(.rewrite, key, obj, .{ .seq = e.seq });
        return .{ .obj = obj, .gen = gen };
    }

    /// The located record's object, read from its store and checked; null
    /// if it cannot be (then read through the socket).
    fn readLocated(c: *Client, v: *Views, key: []const u8, l: proto.Located) ?*CacheObj {
        if (l.tier >= v.views.len) return null;
        const view = &v.views[l.tier];
        var arena: std.heap.ArenaAllocator = .init(c.gpa);
        defer arena.deinit();
        const e: store.Entry = .{ .seq = l.seq, .off = l.off, .len = l.len, .body_seq = l.body_seq, .body_off = l.body_off };
        const f = (view.readEntry(arena.allocator(), key, e) catch return null) orelse return null;
        return disk_tier.readObject(c.gpa, view.bodyReader(f), f, c.opts.max_body) catch null;
    }

    pub fn promote(c: *Client, key: []const u8, hit: Hit, mem: anytype) void {
        const h = hashOf(key);
        const k = c.connOf(h);
        k.mutex.lockUncancelable(c.io);
        defer k.mutex.unlock(c.io);
        if (!c.opts.skip_promote_check and c.genOf(h % gen_slots) != hit.gen) return;
        mem.add(key, hit.obj) catch {};
    }

    /// The memory cache other burrows' drops take keys out of; `p` lives
    /// as long as the client.
    pub fn setPeer(c: *Client, p: *const Peer) void {
        c.peer.store(p, .release);
    }

    /// Another burrow dropped `key`: no find under way promotes it, and
    /// it is out of memory, before the evict is answered.
    fn evictKey(c: *Client, key: []const u8) void {
        const h = hashOf(key);
        const k = c.connOf(h);
        k.mutex.lockUncancelable(c.io);
        c.gens[h % gen_slots] += 1;
        k.mutex.unlock(c.io);
        if (c.peer.load(.acquire)) |p| p.evict(p.ctx, key);
    }

    /// Takes `name` for the stores' label if no connection has said one
    /// yet: a cache process that later says another is not used.
    pub fn pinLabel(c: *Client, name: []const u8) void {
        c.setLabel(name) catch {};
    }

    /// The cache process's counts, in `arena`; zeros while it cannot be
    /// asked.
    pub fn stats(c: *Client, arena: std.mem.Allocator) error{OutOfMemory}!struct { sum: Stats, stores: []const StoreStats } {
        const none: @TypeOf(c.stats(arena) catch unreachable) = .{ .sum = std.mem.zeroes(Stats), .stores = &.{} };
        const k = &c.conns[0];
        const w = k.send(.stats, "", null, .{}) orelse return none;
        k.await(w);
        defer k.free(w);
        const json = w.payload orelse return none;
        defer c.gpa.free(json);
        const T = struct { sum: Stats, stores: []const StoreStats };
        const got = std.json.parseFromSliceLeaky(T, arena, json, .{ .allocate = .alloc_always }) catch return none;
        // Hits it never heard of: this burrow's own from the shared index
        // (other burrows' are theirs to add).
        var sum = got.sum;
        sum.hits += c.shared_hits.load(.monotonic);
        const stores = try arena.dupe(StoreStats, got.stores);
        for (stores, 0..) |*st, i| if (i < proto.max_stores) {
            st.stats.hits += c.shared_hits_by[i].load(.monotonic);
        };
        return .{ .sum = sum, .stores = stores };
    }

    fn setLabel(c: *Client, label: []const u8) !void {
        c.label_mutex.lockUncancelable(c.io);
        defer c.label_mutex.unlock(c.io);
        if (c.label) |l| {
            if (!std.mem.eql(u8, l, label)) return error.OtherCache;
            return;
        }
        c.label = try c.gpa.dupe(u8, label);
        c.label_ready.set(c.io);
    }
};

/// A request waiting for its answer.
pub const Wait = struct {
    kind: proto.Kind,
    hash: u64,
    /// The key (owned), for the dirty list if the connection ends first.
    key: []u8,
    /// Counted in `Client.changing` until freed.
    counted: bool = false,
    /// Written on the connection (else still in `out`, for the next one
    /// after a move).
    sent: bool = false,
    event: Io.Event = .unset,
    /// No one waits: freed when answered (a keep, freshen, or a drop that
    /// took a full queue's keep's place).
    detached: bool,
    /// A find's object (or a locate's, from the queue).
    hit: ?*CacheObj = null,
    /// A locate's answer.
    loc: ?proto.Located = null,
    /// A stats answer's JSON (owned).
    payload: ?[]u8 = null,
    /// A put's object, whose body is written here, and the stores it is
    /// written into (both retained until it is answered).
    obj: ?*CacheObj = null,
    views: ?*Views = null,
};

const Out = struct { kind: proto.Kind, id: u64, key: []const u8, obj: ?*CacheObj, seq: u64 = 0 };

/// A put's body to write, where the cache process said.
const Body = struct { w: *Wait, id: u64, at: proto.WriteAt };

/// An `evicted`, or a put's `written` (`ok`).
const Answer = struct { kind: proto.Kind, id: u64, ok: bool = false };

/// A keep, freshen or drop: what changes the store (its key goes in the
/// dirty list if not confirmed).
fn changes(kind: proto.Kind) bool {
    return kind == .keep or kind == .freshen or kind == .drop or kind == .put;
}

/// The stores a cache process passed (`stores`), for reading records
/// ourselves: counted, as finds under way hold them past their
/// connection's end.
const Views = struct {
    gpa: std.mem.Allocator,
    refs: std.atomic.Value(u32) = .init(1),
    /// The limits' memfd, then each store's file.
    fds: []std.posix.fd_t,
    map: []align(std.heap.page_size_min) u8,
    views: []store.View,
    /// The shared index, if the cache process passed one (`index`).
    index: ?shared_index.Reader = null,

    fn create(gpa: std.mem.Allocator, io: Io, fds: []const std.posix.fd_t, desc: proto.Stores) !*Views {
        if (fds.len < 2 or desc.store_ids.len != fds.len - 1) return error.NoStores;
        var ids: [proto.max_stores]@import("disk/format.zig").StoreId = undefined;
        for (desc.store_ids, 0..) |hex, i| _ = std.fmt.hexToBytes(&ids[i], hex) catch return error.NoStores;
        const map = try std.posix.mmap(null, std.heap.page_size_min, .{ .READ = true }, .{ .TYPE = .SHARED }, fds[0], 0);
        errdefer std.posix.munmap(map);
        if ((fds.len - 1) * 8 > map.len) return error.NoStores;
        const v = try gpa.create(Views);
        errdefer gpa.destroy(v);
        const own = try gpa.dupe(std.posix.fd_t, fds);
        errdefer gpa.free(own);
        const views = try gpa.alloc(store.View, fds.len - 1);
        const limits: [*]const std.atomic.Value(u64) = @ptrCast(map.ptr);
        for (views, fds[1..], 0..) |*x, fd, i| x.* = .{
            .io = io,
            .file = .{ .handle = fd, .flags = .{ .nonblocking = false } },
            .store_id = ids[i],
            .verify_bodies = desc.verify_bodies,
            .oldest_live = &limits[i],
            .hooks = .{},
        };
        v.* = .{ .gpa = gpa, .fds = own, .map = map, .views = views };
        return v;
    }

    fn retain(v: *Views) *Views {
        _ = v.refs.fetchAdd(1, .monotonic);
        return v;
    }

    fn release(v: *Views) void {
        if (v.refs.fetchSub(1, .acq_rel) != 1) return;
        for (v.fds) |fd| _ = std.os.linux.close(fd);
        std.posix.munmap(v.map);
        if (v.index) |*r| r.close();
        v.gpa.free(v.fds);
        v.gpa.free(v.views);
        v.gpa.destroy(v);
    }
};

const Conn = struct {
    client: *Client,
    mutex: Io.Mutex = .init,
    /// The writer waits on it for something to send.
    cond: Io.Condition = .init,
    /// Connected, its hello answered and its dirty list sent.
    up: bool = false,
    /// The cache process hands its stores over (docs/shared-cache.md,
    /// "Upgrading the cache process"): `holding`, no change is sent (they
    /// wait in `out`, in order); `moving`, nothing more is sent on this
    /// connection, which ends once everything sent is answered
    /// (`clean_end`), and the next connects at once, to the successor,
    /// where what waits is sent. Requests made meanwhile wait for it, and
    /// the shared index is not read (the old process's is frozen: it may
    /// still hold a key the successor dropped since, its record whole).
    holding: bool = false,
    moving: bool = false,
    clean_end: bool = false,
    /// The connection ended: the writer stops.
    broken: bool = false,
    out: std.ArrayList(Out) = .empty,
    out_bytes: u64 = 0,
    /// Bodies of puts waiting for their answers (bounded by
    /// `queue_bytes`, as `out_bytes`).
    put_bytes: u64 = 0,
    /// Evicts' answers and puts' `written`, ahead of `out` (between its
    /// objects): the cache process disconnects a burrow slow to answer.
    answers: std.ArrayList(Answer) = .empty,
    pending: std.AutoHashMapUnmanaged(u64, *Wait) = .empty,
    dirty: std.StringHashMapUnmanaged(void) = .empty,
    overflow: bool = false,
    next_id: u64 = 1,
    stream: ?net.Stream = null,
    /// This connection's `stores`, while it is up.
    views: ?*Views = null,
    /// Bodies to write into the stores (`bodyLoop`), whether one is being
    /// written, and whether the reader has ended (the body writer then
    /// ends once it has nothing left); `bcond` signals each.
    bodies: std.ArrayList(Body) = .empty,
    body_busy: bool = false,
    reader_done: bool = false,
    bcond: Io.Condition = .init,

    /// What is waiting on this connection, under `mutex`: 0 when nothing
    /// (or the connection is down, which answered everything). Puts'
    /// bodies included: written, and `written` sent, or the cache process
    /// gives them up at the end of file.
    fn outstandingLocked(k: *const Conn) u64 {
        if (!k.up and !k.moving) return 0;
        return k.out.items.len + k.pending.count() + k.bodies.items.len + @intFromBool(k.body_busy) + k.answers.items.len;
    }

    fn deinit(k: *Conn) void {
        const gpa = k.client.gpa;
        k.failAll();
        k.out.deinit(gpa);
        k.answers.deinit(gpa);
        k.bodies.deinit(gpa);
        k.pending.deinit(gpa);
        var it = k.dirty.keyIterator();
        while (it.next()) |key| gpa.free(key.*);
        k.dirty.deinit(gpa);
    }

    fn wake(k: *Conn) void {
        const io = k.client.io;
        k.mutex.lockUncancelable(io);
        defer k.mutex.unlock(io);
        k.cond.broadcast(io);
        // Only its reading side: the reader ends, and shuts the rest down
        // once no write into a store is under way (`readLoop`).
        if (k.stream) |s| s.shutdown(io, .recv) catch {};
    }

    /// Under `mutex`.
    fn addDirty(k: *Conn, key: []const u8) void {
        const gpa = k.client.gpa;
        if (k.overflow or k.dirty.contains(key)) return;
        if (k.dirty.count() >= k.client.opts.dirty_max) {
            k.overflow = true;
            return;
        }
        const own = gpa.dupe(u8, key) catch {
            k.overflow = true;
            return;
        };
        k.dirty.put(gpa, own, {}) catch {
            gpa.free(own);
            k.overflow = true;
        };
    }

    /// Queues a request; null when there is nothing to wait for: the
    /// connection is down (a keep's, freshen's or drop's key goes in the
    /// dirty list; a find is a miss).
    fn send(k: *Conn, kind_in: proto.Kind, key: []const u8, obj_in: ?*CacheObj, how: struct {
        bump: bool = false,
        gen: ?*u64 = null,
        /// A find becomes a locate when the stores were passed: they are
        /// retained into it.
        views: ?*?*Views = null,
        seq: u64 = 0,
    }) ?*Wait {
        const c = k.client;
        const io = c.io;
        const gpa = c.gpa;
        var kind = kind_in;
        var obj = obj_in;
        k.mutex.lockUncancelable(io);
        defer k.mutex.unlock(io);
        const slot = Client.hashOf(key) % gen_slots;
        if (how.bump) c.gens[slot] += 1;
        if (how.gen) |g| g.* = c.genOf(slot);
        if (how.views) |out| if (kind == .find) if (k.views) |v| if (k.up or k.moving) {
            kind = .locate;
            out.* = v.retain();
        };
        if ((!k.up and !k.moving) or c.off.load(.acquire)) {
            if (changes(kind)) k.addDirty(key);
            return null;
        }
        var put_views: ?*Views = null;
        if (kind == .keep and !c.opts.skip_puts) if (obj) |o| if (k.views) |v| {
            if (o.body.len >= c.opts.put_min_body and k.put_bytes + o.body.len <= c.opts.queue_bytes) {
                kind = .put;
                put_views = v;
            }
        };
        var bytes: u64 = key.len;
        if (kind == .put) {
            // The body stays with the Wait, not the queue.
        } else if (obj) |o| {
            bytes += o.body.len;
            if (k.out_bytes + bytes > c.opts.queue_bytes) {
                // A rewrite only keeps an object longer: not sent.
                if (kind == .rewrite) return null;
                // Not sent, but what the store has is out of date.
                kind = .drop;
                obj = null;
                bytes = key.len;
            }
        }
        const w = gpa.create(Wait) catch {
            if (changes(kind)) k.addDirty(key);
            return null;
        };
        const own = gpa.dupe(u8, key) catch {
            gpa.destroy(w);
            if (changes(kind)) k.addDirty(key);
            return null;
        };
        const detached = kind == .keep or kind == .freshen or kind == .rewrite or kind == .put or (kind == .drop and kind_in != .drop);
        w.* = .{ .kind = kind, .hash = Client.hashOf(key), .key = own, .detached = detached };
        const id = k.next_id;
        k.next_id += 1;
        k.pending.put(gpa, id, w) catch {
            gpa.free(own);
            gpa.destroy(w);
            if (changes(kind)) k.addDirty(key);
            return null;
        };
        k.out.append(gpa, .{ .kind = kind, .id = id, .key = own, .obj = if (obj) |o| o.retain() else null, .seq = how.seq }) catch {
            _ = k.pending.remove(id);
            gpa.free(own);
            gpa.destroy(w);
            if (changes(kind)) k.addDirty(key);
            return null;
        };
        k.out_bytes += bytes;
        if (changes(kind)) {
            w.counted = true;
            _ = c.changing[slot].fetchAdd(1, .acq_rel);
        }
        if (put_views) |v| {
            w.obj = obj.?.retain();
            w.views = v.retain();
            k.put_bytes += obj.?.body.len;
        }
        k.cond.signal(io);
        return if (detached) null else w;
    }

    /// Waits for `w`'s answer (or the connection's end). A find's or
    /// stats's Wait is then the caller's to destroy; a drop's is freed
    /// here.
    fn await(k: *Conn, w: *Wait) void {
        const io = k.client.io;
        const t: Io.Timeout = .{ .duration = .{ .raw = .fromMilliseconds(k.client.opts.request_timeout_ms), .clock = .awake } };
        const t0 = Io.Clock.awake.now(io);
        while (true) {
            w.event.waitTimeout(io, t) catch |err| {
                if (err == error.Timeout and k.handingOver(t0)) continue;
                stalled(k, w);
            };
            break;
        }
        if (w.kind == .drop) k.free(w);
    }

    /// Told `hold` or `moved`, and within `handover_timeout_ms` of `t0`.
    fn handingOver(k: *Conn, t0: Io.Timestamp) bool {
        const io = k.client.io;
        k.mutex.lockUncancelable(io);
        defer k.mutex.unlock(io);
        if (!k.holding and !k.moving) return false;
        return t0.durationTo(Io.Clock.awake.now(io)).toMilliseconds() < k.client.opts.handover_timeout_ms;
    }

    fn stalled(k: *Conn, w: *Wait) void {
        const io = k.client.io;
        {
            // Stalled (or canceled): the connection ends, which answers it
            // (its reader first, as `wake` ends it).
            k.mutex.lockUncancelable(io);
            if (k.stream) |s| s.shutdown(io, .recv) catch {};
            k.mutex.unlock(io);
            w.event.waitUncancelable(io);
        }
    }

    /// Frees `w` (a put's under `mutex`: its bytes are counted there).
    fn free(k: *Conn, w: *Wait) void {
        if (w.counted) _ = k.client.changing[w.hash % gen_slots].fetchSub(1, .acq_rel);
        if (w.obj) |o| {
            k.put_bytes -= o.body.len;
            o.release();
        }
        if (w.views) |v| v.release();
        k.client.gpa.free(w.key);
        k.client.gpa.destroy(w);
    }

    fn freeLocked(k: *Conn, w: *Wait) void {
        const io = k.client.io;
        k.mutex.lockUncancelable(io);
        defer k.mutex.unlock(io);
        k.free(w);
    }

    /// Answers every request waiting as the connection's end does: finds
    /// miss, the keys of keeps, freshens and drops go in the dirty list.
    /// Under no lock; takes `mutex`.
    fn failAll(k: *Conn) void {
        const io = k.client.io;
        k.mutex.lockUncancelable(io);
        defer k.mutex.unlock(io);
        k.up = false;
        k.holding = false;
        k.moving = false;
        k.clean_end = false;
        if (k.views) |v| v.release();
        k.views = null;
        for (k.out.items) |o| if (o.obj) |obj| obj.release();
        k.out.clearRetainingCapacity();
        k.out_bytes = 0;
        k.answers.clearRetainingCapacity();
        var it = k.pending.valueIterator();
        while (it.next()) |wp| {
            const w = wp.*;
            if (changes(w.kind)) k.addDirty(w.key);
            if (w.detached) k.free(w) else w.event.set(io);
        }
        k.pending.clearRetainingCapacity();
    }

    /// Whether the connection ended for a move (`clean_end`): then it is
    /// down, `out` kept (with everything in `pending`: answered or not
    /// sent), the views kept, and `moving` stays set.
    fn endMoved(k: *Conn) bool {
        const io = k.client.io;
        k.mutex.lockUncancelable(io);
        defer k.mutex.unlock(io);
        if (!k.clean_end or k.client.stopping.load(.acquire)) return false;
        k.clean_end = false;
        k.up = false;
        k.answers.clearRetainingCapacity();
        return true;
    }

    /// Moving, and everything sent on this connection answered: it may
    /// end, cleanly (a body still being written is waited for as the
    /// reader ends; its reservation is the old process's to forget).
    /// Under `mutex`.
    fn drainedLocked(k: *const Conn) bool {
        if (!k.moving) return false;
        var it = k.pending.valueIterator();
        while (it.next()) |w| if (w.*.sent) return false;
        return true;
    }

    /// After each frame read: ends the reader once moved and drained.
    fn checkMoved(k: *Conn) bool {
        const io = k.client.io;
        k.mutex.lockUncancelable(io);
        defer k.mutex.unlock(io);
        if (!k.drainedLocked()) return false;
        k.clean_end = true;
        return true;
    }

    fn take(k: *Conn, id: u64) ?*Wait {
        const io = k.client.io;
        k.mutex.lockUncancelable(io);
        defer k.mutex.unlock(io);
        const kv = k.pending.fetchRemove(id) orelse return null;
        return kv.value;
    }

    /// Connects, again and again, until the client stops.
    fn run(k: *Conn) void {
        const c = k.client;
        const io = c.io;
        defer _ = c.running.fetchSub(1, .acq_rel);
        var backoff_ms: i64 = 100;
        while (!c.stopping.load(.acquire) and !c.off.load(.acquire)) {
            const ok = if (k.session()) true else |err| switch (err) {
                error.Canceled => {
                    k.failAll();
                    return;
                },
                else => false,
            };
            if (ok) backoff_ms = 100;
            const moving = blk: {
                k.mutex.lockUncancelable(io);
                defer k.mutex.unlock(io);
                break :blk k.moving;
            };
            if (moving) {
                // Moved: to the successor at once. Not reached: what waits
                // is answered as at any end.
                if (ok) continue;
                k.failAll();
            }
            // In slices, so a stop is not kept waiting.
            var slept: i64 = 0;
            while (slept < backoff_ms) : (slept += 50) {
                if (c.stopping.load(.acquire)) return;
                io.sleep(.fromMilliseconds(50), .awake) catch return;
            }
            backoff_ms = @min(backoff_ms * 2, 5000);
        }
    }

    /// One connection, until it ends.
    fn session(k: *Conn) !void {
        const c = k.client;
        const io = c.io;
        const gpa = c.gpa;
        const addr = try net.UnixAddress.init(c.opts.path);
        const stream = addr.connect(io) catch |err| switch (err) {
            error.Canceled => return error.Canceled,
            else => return error.NotConnected,
        };
        defer stream.close(io);
        {
            // A stop shuts it down from now on (the hello, the replay).
            k.mutex.lockUncancelable(io);
            defer k.mutex.unlock(io);
            if (c.stopping.load(.acquire)) return error.Canceled;
            k.stream = stream;
        }
        defer {
            k.mutex.lockUncancelable(io);
            k.stream = null;
            k.mutex.unlock(io);
        }
        proto.tuneSocket(stream.socket.handle);
        var rbuf: [64 * 1024]u8 = undefined;
        var cbuf: [proto.control_space]u8 align(net.cmsg_align) = undefined;
        var sr = stream.readerWithControl(io, &rbuf, &cbuf);
        const r = &sr.interface;
        var wbuf: [64 * 1024]u8 = undefined;
        var sw = stream.writer(io, &wbuf);
        const w = &sw.interface;

        try proto.writeHello(w, .hello, c.opts.name, c.instance);
        // The version the cache process answers in: ours, or an older one
        // it speaks (without what came after it).
        var spoken: u16 = proto.version;
        try w.flush();
        const hh = try proto.readHeader(r, c.limits);
        switch (hh.kind) {
            .hello_ok => {
                const hello = try proto.readHello(r, gpa, hh);
                defer if (hello.name) |n| gpa.free(n);
                if (hello.version < proto.min_version or hello.version > proto.version) return error.OtherVersion;
                spoken = hello.version;
                c.setLabel(hello.name orelse "") catch {
                    std.debug.print("burrow: disk: the cache process at '{s}' now serves another cache; not used\n", .{c.opts.path});
                    return error.OtherCache;
                };
            },
            .err => {
                var left: u64 = hh.len;
                const why = try proto.readString(r, gpa, &left, 1024);
                defer gpa.free(why);
                std.debug.print("burrow: disk: the cache process at '{s}' refused: {s}\n", .{ c.opts.path, why });
                return error.Refused;
            },
            else => return error.BadFrame,
        }
        // The stores, to read records from ourselves (none: through the
        // socket).
        var views: ?*Views = null;
        defer if (views) |v| v.release();
        {
            const sh = try proto.readHeader(r, c.limits);
            if (sh.kind != .stores or sh.len > 64 * 1024) return error.BadFrame;
            const json = try gpa.alloc(u8, sh.len);
            defer gpa.free(json);
            try r.readSliceAll(json);
            var fds: [proto.max_stores + 1]std.posix.fd_t = undefined;
            const n = proto.takeRights(sr.controlSlice(), &fds);
            sr.clearControl();
            var arena: std.heap.ArenaAllocator = .init(gpa);
            defer arena.deinit();
            const made: ?*Views = if (std.json.parseFromSliceLeaky(proto.Stores, arena.allocator(), json, .{})) |desc|
                Views.create(gpa, io, fds[0..n], desc) catch null
            else |_|
                null;
            if (made) |v| {
                views = v;
            } else for (fds[0..n]) |fd| {
                _ = std.os.linux.close(fd);
            }
        }
        // The shared index, from version 5 (none: every find locates).
        if (spoken >= 5) {
            const ih = try proto.readHeader(r, c.limits);
            if (ih.kind != .index or ih.len != 0) return error.BadFrame;
            var fds: [proto.max_stores + 1]std.posix.fd_t = undefined;
            const n = proto.takeRights(sr.controlSlice(), &fds);
            sr.clearControl();
            for (fds[0..n], 0..) |fd, i| {
                if (i == 0) if (views) |v| {
                    v.index = shared_index.Reader.open(fd);
                };
                _ = std.os.linux.close(fd);
            }
        }
        // Evicts come from now on; what memory took meanwhile may have
        // missed one.
        if (c.peer.load(.acquire)) |p| p.lost(p.ctx);

        // The keys invalidated while down go first, before anything else
        // may be sent: dropped, and their tombstones written. Keys that
        // become dirty meanwhile (the connection is not up yet) are sent
        // in the next round; it is up once a round finds none.
        while (true) {
            var replay: std.StringHashMapUnmanaged(void) = .empty;
            defer {
                var it = replay.keyIterator();
                while (it.next()) |key| gpa.free(key.*);
                replay.deinit(gpa);
            }
            {
                k.mutex.lockUncancelable(io);
                defer k.mutex.unlock(io);
                if (k.overflow) {
                    c.off.store(true, .release);
                    std.debug.print("burrow: disk: more than {d} invalidations while the cache process was unreachable; the disk tier is off until burrow restarts\n", .{c.opts.dirty_max});
                    return error.Off;
                }
                if (c.opts.skip_replay) {
                    var it = k.dirty.keyIterator();
                    while (it.next()) |key| gpa.free(key.*);
                    k.dirty.clearRetainingCapacity();
                }
                if (k.dirty.count() == 0) {
                    if (c.stopping.load(.acquire)) return error.Canceled;
                    k.up = true;
                    k.broken = false;
                    // Moved here: what waited is sent now, in order.
                    k.holding = false;
                    k.moving = false;
                    if (k.out.items.len != 0) k.cond.signal(io);
                    if (k.views) |old| old.release();
                    k.views = views;
                    views = null;
                    break;
                }
                replay = k.dirty;
                k.dirty = .empty;
            }
            errdefer {
                // Back in the list for the next connection.
                k.mutex.lockUncancelable(io);
                var it = replay.keyIterator();
                while (it.next()) |key| k.addDirty(key.*);
                k.mutex.unlock(io);
            }
            var it = replay.keyIterator();
            while (it.next()) |key| try proto.writeStringFrame(w, .drop, 0, key.*);
            try w.flush();
            var answered: usize = 0;
            while (answered < replay.count()) {
                const h = try proto.readHeader(r, c.limits);
                switch (h.kind) {
                    .dropped => {
                        try proto.skip(r, h.len);
                        answered += 1;
                    },
                    .evict => {
                        var left: u64 = h.len;
                        const key = try proto.readString(r, gpa, &left, c.limits.max_key);
                        defer gpa.free(key);
                        if (left != 0) return error.BadFrame;
                        c.evictKey(key);
                        try proto.writeHeader(w, .{ .len = 0, .kind = .evicted, .id = h.id });
                        try w.flush();
                    },
                    else => return error.BadFrame,
                }
            }
        }
        // Ended as the cache process handed over (`clean_end`): what waits
        // is kept for the successor, and nothing is answered. Else every
        // request is answered as at an end.
        // Either way memory forgets everything, a hit read before not
        // promoted after (`epoch`): on the successor, the evicts the old
        // process would have sent meanwhile are missed.
        defer {
            _ = c.epoch.fetchAdd(1, .acq_rel);
            if (c.peer.load(.acquire)) |p| p.lost(p.ctx);
            if (!k.endMoved()) k.failAll();
        }

        {
            k.mutex.lockUncancelable(io);
            defer k.mutex.unlock(io);
            k.reader_done = false;
        }
        var reading: Io.Group = .init;
        try reading.concurrent(io, bodyLoop, .{k});
        reading.concurrent(io, readLoop, .{ k, r }) catch |err| {
            k.endReader();
            return err;
        };
        defer reading.cancel(io);
        k.writeLoop(w) catch {};
        // The reader ends, and shuts the writing side down itself, after
        // any write into a store it was doing.
        stream.shutdown(io, .recv) catch {};
        reading.await(io) catch {};
    }

    fn writeLoop(k: *Conn, w: *Io.Writer) !void {
        const c = k.client;
        const io = c.io;
        const gpa = c.gpa;
        var batch: std.ArrayList(Out) = .empty;
        defer batch.deinit(gpa);
        var ids: std.ArrayList(Answer) = .empty;
        defer ids.deinit(gpa);
        while (true) {
            try k.writeAnswers(w, &ids);
            {
                k.mutex.lockUncancelable(io);
                defer k.mutex.unlock(io);
                if (k.answers.items.len != 0) continue;
                while (!k.sendableLocked() and k.answers.items.len == 0 and !k.broken and !c.stopping.load(.acquire)) {
                    k.cond.waitUncancelable(io, &k.mutex);
                }
                if (k.broken or c.stopping.load(.acquire)) return;
                if (k.answers.items.len != 0) continue;
                if (!k.holding) {
                    std.mem.swap(std.ArrayList(Out), &batch, &k.out);
                    k.out_bytes = 0;
                } else {
                    // Held: the changes stay, in order; the rest is sent.
                    var keep: usize = 0;
                    for (k.out.items) |o| {
                        if (changes(o.kind) or o.kind == .rewrite) {
                            k.out.items[keep] = o;
                            keep += 1;
                        } else {
                            batch.append(gpa, o) catch {
                                k.out.items[keep] = o;
                                keep += 1;
                                continue;
                            };
                            k.out_bytes -= o.key.len;
                        }
                    }
                    k.out.shrinkRetainingCapacity(keep);
                }
                for (batch.items) |o| if (k.pending.get(o.id)) |pw| {
                    pw.sent = true;
                };
            }
            defer {
                for (batch.items) |o| if (o.obj) |obj| obj.release();
                batch.clearRetainingCapacity();
            }
            for (batch.items) |o| {
                try k.writeAnswers(w, &ids);
                switch (o.kind) {
                    .keep, .freshen => {
                        const obj = o.obj.?;
                        const m = try proto.metaOf(obj).encode(gpa);
                        defer gpa.free(m);
                        try proto.writeObject(w, o.kind, o.id, o.key, m, obj.body);
                    },
                    .drop, .find, .locate => try proto.writeStringFrame(w, o.kind, o.id, o.key),
                    .put => {
                        const obj = o.obj.?;
                        const m = try proto.metaOf(obj).encode(gpa);
                        defer gpa.free(m);
                        try proto.writePut(w, o.id, o.key, m, obj.body.len, crc.Crc.hash(obj.body));
                    },
                    .rewrite => {
                        const obj = o.obj.?;
                        const m = try proto.metaOf(obj).encode(gpa);
                        defer gpa.free(m);
                        try proto.writeRewrite(w, o.id, o.key, o.seq, m, obj.body);
                    },
                    .stats => try proto.writeHeader(w, .{ .len = 0, .kind = .stats, .id = o.id }),
                    .holding => try proto.writeHeader(w, .{ .len = 0, .kind = .holding, .id = o.id }),
                    else => unreachable,
                }
            }
            try w.flush();
        }
    }

    /// Whether `out` has anything to send now (not while moving; while
    /// holding, only what is not a change). Under `mutex`.
    fn sendableLocked(k: *const Conn) bool {
        if (k.moving) return false;
        if (!k.holding) return k.out.items.len != 0;
        for (k.out.items) |o| if (!(changes(o.kind) or o.kind == .rewrite)) return true;
        return false;
    }

    fn readLoop(k: *Conn, r: *Io.Reader) void {
        k.readFrames(r) catch {};
        k.endReader();
    }

    /// The reader has ended: once the body writer has nothing left, no
    /// write into a store is under way, and the cache process may take
    /// the end of file for their end. A writer stuck on a full socket is
    /// let go then too.
    fn endReader(k: *Conn) void {
        const io = k.client.io;
        k.mutex.lockUncancelable(io);
        defer k.mutex.unlock(io);
        k.reader_done = true;
        k.bcond.broadcast(io);
        while (!k.client.opts.skip_body_wait and (k.bodies.items.len != 0 or k.body_busy)) k.bcond.waitUncancelable(io, &k.mutex);
        k.broken = true;
        k.cond.broadcast(io);
        if (k.stream) |s| s.shutdown(io, .both) catch {};
    }

    /// Writes the bodies `write_at` asked for, in turn, until the reader
    /// has ended and none is left.
    fn bodyLoop(k: *Conn) void {
        const io = k.client.io;
        while (true) {
            const b = blk: {
                k.mutex.lockUncancelable(io);
                defer k.mutex.unlock(io);
                while (k.bodies.items.len == 0 and !k.reader_done) k.bcond.waitUncancelable(io, &k.mutex);
                if (k.bodies.items.len == 0) return;
                k.body_busy = true;
                break :blk k.bodies.orderedRemove(0);
            };
            k.writeQueued(b);
            k.mutex.lockUncancelable(io);
            k.body_busy = false;
            k.bcond.broadcast(io);
            k.mutex.unlock(io);
        }
    }

    fn writeQueued(k: *Conn, b: Body) void {
        const ok = k.writeBody(b.w, b.at);
        k.queueAnswer(.{ .kind = .written, .id = b.id, .ok = ok });
        k.freeLocked(b.w);
    }

    fn readFrames(k: *Conn, r: *Io.Reader) !void {
        const c = k.client;
        const io = c.io;
        const gpa = c.gpa;
        while (true) {
            if (k.checkMoved()) return;
            const h = try proto.readHeader(r, c.limits);
            if (h.kind == .hold) {
                try proto.skip(r, h.len);
                // Answered after whatever the writer has taken already (a
                // change among it reaches the cache process first): in
                // `out`, not among the answers, which go between.
                k.mutex.lockUncancelable(io);
                defer k.mutex.unlock(io);
                k.holding = true;
                k.out.append(gpa, .{ .kind = .holding, .id = h.id, .key = "", .obj = null }) catch return error.OutOfMemory;
                k.cond.signal(io);
                continue;
            }
            if (h.kind == .moved) {
                try proto.skip(r, h.len);
                k.mutex.lockUncancelable(io);
                defer k.mutex.unlock(io);
                k.holding = true;
                k.moving = true;
                k.cond.broadcast(io);
                continue;
            }
            if (h.kind == .err) {
                var left: u64 = h.len;
                const why = try proto.readString(r, gpa, &left, 1024);
                defer gpa.free(why);
                std.debug.print("burrow: disk: the cache process ended the connection: {s}\n", .{why});
                return error.Refused;
            }
            if (h.kind == .evict) {
                var left: u64 = h.len;
                const key = try proto.readString(r, gpa, &left, c.limits.max_key);
                defer gpa.free(key);
                if (left != 0) return error.BadFrame;
                c.evictKey(key);
                if (c.opts.evict_hook) |g| g.f(g.ctx);
                k.queueAnswer(.{ .kind = .evicted, .id = h.id });
                continue;
            }
            const w = k.take(h.id) orelse {
                try proto.skip(r, h.len);
                continue;
            };
            if (w.kind == .put) {
                if (h.kind != .write_at or h.len != proto.WriteAt.len_bytes) {
                    k.freeLocked(w);
                    if (h.kind == .write_at) return error.BadFrame;
                    try proto.skip(r, h.len);
                    continue;
                }
                var b: [proto.WriteAt.len_bytes]u8 = undefined;
                r.readSliceAll(&b) catch |err| {
                    k.freeLocked(w);
                    return err;
                };
                const body: Body = .{ .w = w, .id = h.id, .at = proto.WriteAt.decode(&b) };
                // To the body writer: the reader reads on meanwhile.
                const queued = blk: {
                    k.mutex.lockUncancelable(io);
                    defer k.mutex.unlock(io);
                    k.bodies.append(gpa, body) catch break :blk false;
                    k.bcond.signal(io);
                    break :blk true;
                };
                if (!queued) k.writeQueued(body);
                continue;
            }
            switch (h.kind) {
                .hit => {
                    var left: u64 = h.len;
                    const m = proto.readString(r, gpa, &left, c.limits.max_meta) catch |err| {
                        k.giveBack(h.id, w);
                        return err;
                    };
                    defer gpa.free(m);
                    w.hit = server.readBody(gpa, r, m, left, c.limits) catch |err| {
                        k.giveBack(h.id, w);
                        return err;
                    };
                },
                .located => {
                    if (h.len != proto.Located.len_bytes) {
                        k.giveBack(h.id, w);
                        return error.BadFrame;
                    }
                    var b: [proto.Located.len_bytes]u8 = undefined;
                    r.readSliceAll(&b) catch |err| {
                        k.giveBack(h.id, w);
                        return err;
                    };
                    w.loc = proto.Located.decode(&b);
                },
                .stats_reply => {
                    const p = gpa.alloc(u8, h.len) catch |err| {
                        k.giveBack(h.id, w);
                        return err;
                    };
                    r.readSliceAll(p) catch |err| {
                        gpa.free(p);
                        k.giveBack(h.id, w);
                        return err;
                    };
                    w.payload = p;
                },
                else => try proto.skip(r, h.len),
            }
            if (w.detached) k.free(w) else w.event.set(io);
        }
    }

    /// A put's body written into its store where the cache process said;
    /// whether it was.
    fn writeBody(k: *Conn, w: *Wait, at: proto.WriteAt) bool {
        const c = k.client;
        const v = w.views orelse return false;
        const ok = blk: {
            if (at.tier >= v.views.len) break :blk false;
            if (c.opts.write_hook) |g| g.f(g.ctx);
            v.views[at.tier].file.writePositionalAll(c.io, w.obj.?.body, at.at) catch break :blk false;
            break :blk true;
        };
        _ = if (ok) c.writes.fetchAdd(1, .monotonic) else c.write_failures.fetchAdd(1, .monotonic);
        return ok;
    }

    /// An evict's answer or a put's `written`, ahead of what is queued.
    fn queueAnswer(k: *Conn, a: Answer) void {
        const io = k.client.io;
        k.mutex.lockUncancelable(io);
        defer k.mutex.unlock(io);
        if (!k.up) return;
        k.answers.append(k.client.gpa, a) catch return;
        k.cond.signal(io);
    }

    /// Writes the answers waiting, if any.
    fn writeAnswers(k: *Conn, w: *Io.Writer, ids: *std.ArrayList(Answer)) !void {
        const io = k.client.io;
        {
            k.mutex.lockUncancelable(io);
            defer k.mutex.unlock(io);
            if (k.answers.items.len == 0) return;
            std.mem.swap(std.ArrayList(Answer), ids, &k.answers);
        }
        defer ids.clearRetainingCapacity();
        for (ids.items) |a| switch (a.kind) {
            .written => {
                try proto.writeHeader(w, .{ .len = 1, .kind = .written, .id = a.id });
                try w.writeByte(@intFromBool(a.ok));
            },
            else => try proto.writeHeader(w, .{ .len = 0, .kind = .evicted, .id = a.id }),
        };
        try w.flush();
    }

    /// `w` back in `pending`, for `failAll` to answer.
    fn giveBack(k: *Conn, id: u64, w: *Wait) void {
        const io = k.client.io;
        k.mutex.lockUncancelable(io);
        defer k.mutex.unlock(io);
        k.pending.put(k.client.gpa, id, w) catch {
            if (w.detached) k.free(w) else w.event.set(io);
        };
    }
};
