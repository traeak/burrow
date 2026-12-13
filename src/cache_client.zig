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

const std = @import("std");
const Io = std.Io;
const net = Io.net;
const proto = @import("cache_proto.zig");
const server = @import("cache_server.zig");
const CacheObj = @import("cacheobj.zig").CacheObj;
const DiskTier = @import("disk_tier.zig").DiskTier;
const DiskSet = @import("disk_set.zig").DiskSet;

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
    /// Negative controls for tests: promote whatever the generation;
    /// forget the dirty list rather than send it; and bump a keep's,
    /// freshen's or drop's generation apart from queueing it, calling
    /// `gap_hook` between the two.
    skip_promote_check: bool = false,
    skip_replay: bool = false,
    split_bump: bool = false,
    gap_hook: ?Hook = null,
    /// For tests: called after an evict is applied, before it is
    /// answered (a burrow slow to answer).
    evict_hook: ?Hook = null,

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
    /// Under the key's connection's `mutex`.
    gens: [gen_slots]u64 = @splat(0),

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

    /// Sends what is queued (for up to a second), then closes every
    /// connection and frees the client.
    pub fn stop(c: *Client) void {
        const io = c.io;
        const until = Io.Clock.awake.now(io).addDuration(.fromSeconds(1));
        for (c.conns) |*k| {
            while (Io.Clock.awake.now(io).compare(.lt, until)) {
                k.mutex.lockUncancelable(io);
                const idle = !k.up or (k.out.items.len == 0 and k.pending.count() == 0);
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

    pub fn find(c: *Client, key: []const u8) error{OutOfMemory}!?Hit {
        const h = hashOf(key);
        var gen: u64 = 0;
        const k = c.connOf(h);
        const w = k.send(.find, key, null, .{ .gen = &gen }) orelse return null;
        k.await(w);
        defer k.free(w);
        const obj = w.hit orelse return null;
        return .{ .obj = obj, .gen = gen };
    }

    pub fn promote(c: *Client, key: []const u8, hit: Hit, mem: anytype) void {
        const h = hashOf(key);
        const k = c.connOf(h);
        k.mutex.lockUncancelable(c.io);
        defer k.mutex.unlock(c.io);
        if (!c.opts.skip_promote_check and c.gens[h % gen_slots] != hit.gen) return;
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
        return .{ .sum = got.sum, .stores = got.stores };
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
    event: Io.Event = .unset,
    /// No one waits: freed when answered (a keep, freshen, or a drop that
    /// took a full queue's keep's place).
    detached: bool,
    /// A find's object.
    hit: ?*CacheObj = null,
    /// A stats answer's JSON (owned).
    payload: ?[]u8 = null,
};

const Out = struct { kind: proto.Kind, id: u64, key: []const u8, obj: ?*CacheObj };

const Conn = struct {
    client: *Client,
    mutex: Io.Mutex = .init,
    /// The writer waits on it for something to send.
    cond: Io.Condition = .init,
    /// Connected, its hello answered and its dirty list sent.
    up: bool = false,
    /// The connection ended: the writer stops.
    broken: bool = false,
    out: std.ArrayList(Out) = .empty,
    out_bytes: u64 = 0,
    /// Evicts' answers, written ahead of `out` (between its objects): the
    /// cache process disconnects a burrow slow to answer.
    answers: std.ArrayList(u64) = .empty,
    pending: std.AutoHashMapUnmanaged(u64, *Wait) = .empty,
    dirty: std.StringHashMapUnmanaged(void) = .empty,
    overflow: bool = false,
    next_id: u64 = 1,
    stream: ?net.Stream = null,

    fn deinit(k: *Conn) void {
        const gpa = k.client.gpa;
        k.failAll();
        k.out.deinit(gpa);
        k.answers.deinit(gpa);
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
        if (k.stream) |s| s.shutdown(io, .both) catch {};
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
    fn send(k: *Conn, kind_in: proto.Kind, key: []const u8, obj_in: ?*CacheObj, how: struct { bump: bool = false, gen: ?*u64 = null }) ?*Wait {
        const c = k.client;
        const io = c.io;
        const gpa = c.gpa;
        var kind = kind_in;
        var obj = obj_in;
        k.mutex.lockUncancelable(io);
        defer k.mutex.unlock(io);
        const slot = Client.hashOf(key) % gen_slots;
        if (how.bump) c.gens[slot] += 1;
        if (how.gen) |g| g.* = c.gens[slot];
        if (!k.up or c.off.load(.acquire)) {
            if (kind != .find and kind != .stats) k.addDirty(key);
            return null;
        }
        var bytes: u64 = key.len;
        if (obj) |o| {
            bytes += o.body.len;
            if (k.out_bytes + bytes > c.opts.queue_bytes) {
                // Not sent, but what the store has is out of date.
                kind = .drop;
                obj = null;
                bytes = key.len;
            }
        }
        const w = gpa.create(Wait) catch {
            if (kind != .find and kind != .stats) k.addDirty(key);
            return null;
        };
        const own = gpa.dupe(u8, key) catch {
            gpa.destroy(w);
            if (kind != .find and kind != .stats) k.addDirty(key);
            return null;
        };
        const detached = kind == .keep or kind == .freshen or (kind == .drop and kind_in != .drop);
        w.* = .{ .kind = kind, .hash = Client.hashOf(key), .key = own, .detached = detached };
        const id = k.next_id;
        k.next_id += 1;
        k.pending.put(gpa, id, w) catch {
            gpa.free(own);
            gpa.destroy(w);
            if (kind != .find and kind != .stats) k.addDirty(key);
            return null;
        };
        k.out.append(gpa, .{ .kind = kind, .id = id, .key = own, .obj = if (obj) |o| o.retain() else null }) catch {
            _ = k.pending.remove(id);
            gpa.free(own);
            gpa.destroy(w);
            if (kind != .find and kind != .stats) k.addDirty(key);
            return null;
        };
        k.out_bytes += bytes;
        k.cond.signal(io);
        return if (detached) null else w;
    }

    /// Waits for `w`'s answer (or the connection's end). A find's or
    /// stats's Wait is then the caller's to destroy; a drop's is freed
    /// here.
    fn await(k: *Conn, w: *Wait) void {
        const io = k.client.io;
        const t: Io.Timeout = .{ .duration = .{ .raw = .fromMilliseconds(k.client.opts.request_timeout_ms), .clock = .awake } };
        w.event.waitTimeout(io, t) catch {
            // Stalled (or canceled): the connection ends, which answers it.
            k.mutex.lockUncancelable(io);
            if (k.stream) |s| s.shutdown(io, .both) catch {};
            k.mutex.unlock(io);
            w.event.waitUncancelable(io);
        };
        if (w.kind == .drop) k.free(w);
    }

    fn free(k: *Conn, w: *Wait) void {
        k.client.gpa.free(w.key);
        k.client.gpa.destroy(w);
    }

    /// Answers every request waiting as the connection's end does: finds
    /// miss, the keys of keeps, freshens and drops go in the dirty list.
    /// Under no lock; takes `mutex`.
    fn failAll(k: *Conn) void {
        const io = k.client.io;
        k.mutex.lockUncancelable(io);
        defer k.mutex.unlock(io);
        k.up = false;
        for (k.out.items) |o| if (o.obj) |obj| obj.release();
        k.out.clearRetainingCapacity();
        k.out_bytes = 0;
        k.answers.clearRetainingCapacity();
        var it = k.pending.valueIterator();
        while (it.next()) |wp| {
            const w = wp.*;
            if (w.kind != .find and w.kind != .stats) k.addDirty(w.key);
            if (w.detached) k.free(w) else w.event.set(io);
        }
        k.pending.clearRetainingCapacity();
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
            if (k.session()) backoff_ms = 100 else |err| switch (err) {
                error.Canceled => return,
                else => {},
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
        var sr = stream.reader(io, &rbuf);
        const r = &sr.interface;
        var wbuf: [64 * 1024]u8 = undefined;
        var sw = stream.writer(io, &wbuf);
        const w = &sw.interface;

        try proto.writeHello(w, .hello, c.opts.name, c.instance);
        try w.flush();
        const hh = try proto.readHeader(r, c.limits);
        switch (hh.kind) {
            .hello_ok => {
                const hello = try proto.readHello(r, gpa, hh);
                defer if (hello.name) |n| gpa.free(n);
                if (hello.version != proto.version) return error.OtherVersion;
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
        defer k.failAll();
        // Evicts may be missed from here until it is back up: memory
        // forgets everything first.
        defer if (c.peer.load(.acquire)) |p| p.lost(p.ctx);

        var reading: Io.Group = .init;
        try reading.concurrent(io, readLoop, .{ k, r });
        defer reading.cancel(io);
        k.writeLoop(w) catch {};
        stream.shutdown(io, .both) catch {};
        reading.await(io) catch {};
    }

    fn writeLoop(k: *Conn, w: *Io.Writer) !void {
        const c = k.client;
        const io = c.io;
        const gpa = c.gpa;
        var batch: std.ArrayList(Out) = .empty;
        defer batch.deinit(gpa);
        var ids: std.ArrayList(u64) = .empty;
        defer ids.deinit(gpa);
        while (true) {
            try k.writeAnswers(w, &ids);
            {
                k.mutex.lockUncancelable(io);
                defer k.mutex.unlock(io);
                if (k.answers.items.len != 0) continue;
                while (k.out.items.len == 0 and k.answers.items.len == 0 and !k.broken and !c.stopping.load(.acquire)) {
                    k.cond.waitUncancelable(io, &k.mutex);
                }
                if (k.broken or c.stopping.load(.acquire)) return;
                std.mem.swap(std.ArrayList(Out), &batch, &k.out);
                k.out_bytes = 0;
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
                    .drop, .find => try proto.writeStringFrame(w, o.kind, o.id, o.key),
                    .stats => try proto.writeHeader(w, .{ .len = 0, .kind = .stats, .id = o.id }),
                    else => unreachable,
                }
            }
            try w.flush();
        }
    }

    fn readLoop(k: *Conn, r: *Io.Reader) void {
        k.readFrames(r) catch {};
        const io = k.client.io;
        k.mutex.lockUncancelable(io);
        defer k.mutex.unlock(io);
        k.broken = true;
        k.cond.broadcast(io);
    }

    fn readFrames(k: *Conn, r: *Io.Reader) !void {
        const c = k.client;
        const io = c.io;
        const gpa = c.gpa;
        while (true) {
            const h = try proto.readHeader(r, c.limits);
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
                k.queueAnswer(h.id);
                continue;
            }
            const w = k.take(h.id) orelse {
                try proto.skip(r, h.len);
                continue;
            };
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

    /// An evict's answer, ahead of what is queued.
    fn queueAnswer(k: *Conn, id: u64) void {
        const io = k.client.io;
        k.mutex.lockUncancelable(io);
        defer k.mutex.unlock(io);
        if (!k.up) return;
        k.answers.append(k.client.gpa, id) catch return;
        k.cond.signal(io);
    }

    /// Writes the evicts' answers waiting, if any.
    fn writeAnswers(k: *Conn, w: *Io.Writer, ids: *std.ArrayList(u64)) !void {
        const io = k.client.io;
        {
            k.mutex.lockUncancelable(io);
            defer k.mutex.unlock(io);
            if (k.answers.items.len == 0) return;
            std.mem.swap(std.ArrayList(u64), ids, &k.answers);
        }
        defer ids.clearRetainingCapacity();
        for (ids.items) |id| try proto.writeHeader(w, .{ .len = 0, .kind = .evicted, .id = id });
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
