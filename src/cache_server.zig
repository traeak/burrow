//! The cache process's side of the protocol (`cache_proto.zig`): a Unix
//! socket that burrows connect to, each served on a fiber of its own,
//! over one disk set (`DiskSet`) this process owns.
//!
//! A connection's requests are applied in the order they arrive: a keep,
//! freshen or drop is queued on the disk set before the next request is
//! read, so a find after a keep of the same key on the connection sees
//! the keep (from the queue, if not yet written). Only the waiting is
//! done apart: a find's read, and a drop's wait for its tombstone, each on
//! a fiber of its own, answering when done. Answers are written whole,
//! one at a time.
//!
//! A drop is passed on to every other burrow connected (by the instance
//! id in their hellos): once its tombstone is written, an `evict` goes to
//! one connection of each, and the drop is answered when each has
//! answered or, after `evict_timeout_ms`, been disconnected (a burrow
//! whose connection ends empties its memory cache, so it serves nothing
//! it may have missed an evict for). Connections are counted references:
//! a drop's fiber may still be writing to another burrow's connection as
//! it ends.

const std = @import("std");
const Io = std.Io;
const net = Io.net;
const proto = @import("cache_proto.zig");
const meta = @import("disk/meta.zig");
const CacheObj = @import("cacheobj.zig").CacheObj;
const DiskSet = @import("disk_set.zig").DiskSet;
const disk_tier = @import("disk_tier.zig");
const io_uring = @import("io_uring.zig");
const shared_index = @import("shared_index.zig");

pub const Server = struct {
    gpa: std.mem.Allocator,
    io: Io,
    set: *DiskSet,
    listener: net.Server,
    /// The stores' label: the cache name a burrow may ask for.
    label: []const u8,
    limits: proto.Limits,
    /// The accept loop and every connection's fiber.
    group: Io.Group = .init,
    connections: std.atomic.Value(u32) = .init(0),
    /// How long a drop waits for each other burrow's `evicted`.
    evict_timeout_ms: u32 = 100,
    /// A negative control for tests: drops not passed on.
    skip_fanout: bool = false,
    /// Connections past their hello, each with a reference held here.
    reg_mutex: Io.Mutex = .init,
    registry: std.ArrayList(*Conn) = .empty,
    next_evict: std.atomic.Value(u64) = .init(1),
    /// Each store's write limit, mirrored for burrows reading the stores
    /// themselves: a memfd, mapped here.
    limits_fd: std.posix.fd_t = -1,
    limits_map: []align(std.heap.page_size_min) u8 = &.{},
    /// Tests: burrows read through the socket (`find`), as before.
    skip_stores: bool = false,
    /// The stores' indexes, mirrored for burrows to find records without
    /// asking (`shared_index.zig`); passed to burrows speaking version 5.
    index: ?*shared_index.Table = null,
    /// Tests and benches: no shared index (burrows locate every find).
    skip_index: bool = false,
    /// Bytes of bodies a connection's burrow may have reserved and not
    /// yet settled (`put`); past it a put is refused (the key dropped,
    /// counted as a full queue's). 0: the disk set's queues' bytes, which
    /// bound them all anyway (a fill is not refused here first).
    max_open_bytes: u64 = 0,
    /// A negative control: a put refused for that bound leaves the key's
    /// older copy.
    skip_refused_drop: bool = false,
    /// Set as `stop` starts: reservations open then, or made after, are
    /// forgotten, not settled: their space stays passed by the writer
    /// (its final writes included), a burrow perhaps still writing.
    stopping: std.atomic.Value(bool) = .init(false),
    /// A negative control: stopping settles them.
    settle_on_stop: bool = false,

    /// Starts accepting on `listener` (a Unix socket), on a fiber.
    pub fn start(s: *Server) !void {
        if (s.max_open_bytes == 0) for (s.set.tiers) |t| {
            s.max_open_bytes += t.opts.queue_bytes;
        };
        try s.shareLimits();
        errdefer s.unshareLimits();
        if (!s.skip_index) s.shareIndex() catch |err| {
            std.debug.print("burrow: cache: no shared index ({s}): burrows locate every find\n", .{@errorName(err)});
        };
        errdefer s.unshareIndex();
        try s.group.concurrent(s.io, acceptLoop, .{s});
    }

    fn shareIndex(s: *Server) !void {
        if (s.set.tiers.len > shared_index.max_stores) return error.TooManyStores;
        var objects: u64 = 0;
        for (s.set.tiers) |t| objects += t.store.sb.max_entries;
        const table = try shared_index.Table.create(s.gpa, objects, s.set.tiers.len);
        if (s.set.tiers.len > 1) table.owner = .{ .ctx = s.set, .f = ownerOf };
        for (s.set.tiers, 0..) |t, i| {
            const window = if (t.opts.rewrite_window_pct == 0) 0 else t.store.sb.logLen() / 100 * t.opts.rewrite_window_pct;
            t.store.mirrorIndex(table, @intCast(i), window);
        }
        s.index = table;
    }

    fn ownerOf(ctx: *const anyopaque, hash: shared_index.KeyHash) u32 {
        const set: *const DiskSet = @ptrCast(@alignCast(ctx));
        return DiskSet.nodeOf(set.nodes, hash);
    }

    fn unshareIndex(s: *Server) void {
        const table = s.index orelse return;
        for (s.set.tiers) |t| t.store.unmirrorIndex();
        table.destroy(s.gpa);
        s.index = null;
    }

    fn shareLimits(s: *Server) !void {
        const linux = std.os.linux;
        const rc = linux.memfd_create("burrow-cache-limits", linux.MFD.CLOEXEC);
        if (linux.errno(rc) != .SUCCESS) return error.SystemResources;
        const fd: std.posix.fd_t = @intCast(rc);
        errdefer _ = linux.close(fd);
        const len = std.mem.alignForward(usize, @max(1, s.set.tiers.len) * 8, std.heap.page_size_min);
        if (linux.errno(linux.ftruncate(fd, @intCast(len))) != .SUCCESS) return error.SystemResources;
        const map = try std.posix.mmap(null, len, .{ .READ = true, .WRITE = true }, .{ .TYPE = .SHARED }, fd, 0);
        s.limits_fd = fd;
        s.limits_map = map;
        const limits: [*]std.atomic.Value(u64) = @ptrCast(map.ptr);
        for (s.set.tiers, 0..) |t, i| t.store.mirrorLimit(&limits[i]);
    }

    fn unshareLimits(s: *Server) void {
        if (s.limits_fd < 0) return;
        for (s.set.tiers) |t| t.store.unmirrorLimit();
        std.posix.munmap(s.limits_map);
        _ = std.os.linux.close(s.limits_fd);
        s.limits_fd = -1;
        s.limits_map = &.{};
    }

    /// Stops accepting and ends every connection (their finds and drops
    /// in progress canceled). The disk set is the caller's to stop.
    pub fn stop(s: *Server) void {
        s.stopping.store(true, .release);
        s.group.cancel(s.io);
        s.listener.deinit(s.io);
        s.registry.deinit(s.gpa);
        s.unshareLimits();
        s.unshareIndex();
    }

    /// A put refused here: the key's older copy goes, as a full queue
    /// drops it, and it is counted as one.
    fn refuse(s: *Server, key: []const u8) void {
        _ = s.set.drop(key);
        _ = s.set.tiers[s.set.tierOf(key)].counters.dropped.fetchAdd(1, .monotonic);
    }

    fn register(s: *Server, c: *Conn) !void {
        s.reg_mutex.lockUncancelable(s.io);
        defer s.reg_mutex.unlock(s.io);
        try s.registry.append(s.gpa, c);
        c.retain();
    }

    fn unregister(s: *Server, c: *Conn) void {
        s.reg_mutex.lockUncancelable(s.io);
        defer s.reg_mutex.unlock(s.io);
        for (s.registry.items, 0..) |x, i| if (x == c) {
            _ = s.registry.swapRemove(i);
            c.release();
            return;
        };
    }

    /// `key` out of every other burrow's memory: an `evict` on one live
    /// connection of each, waited for until `evict_timeout_ms`; one not
    /// answered by then is disconnected.
    fn fanOut(s: *Server, from: u64, key: []const u8) void {
        const io = s.io;
        const gpa = s.gpa;
        const Out = struct { conn: *Conn, id: u64, event: Io.Event = .unset, sent: bool = false };
        var outs: std.ArrayList(Out) = .empty;
        defer outs.deinit(gpa);
        {
            s.reg_mutex.lockUncancelable(io);
            defer s.reg_mutex.unlock(io);
            next: for (s.registry.items) |x| {
                if (x.instance == from or x.dead.load(.acquire)) continue;
                for (outs.items) |o| if (o.conn.instance == x.instance) continue :next;
                outs.append(gpa, .{ .conn = x, .id = 0 }) catch break;
                x.retain();
            }
        }
        defer for (outs.items) |o| o.conn.release();
        if (outs.items.len == 0) return;
        // The bound counts from here, the sending included: a connection
        // whose socket is full (a burrow not reading) may hold its writer
        // a long time. Each is written on a fiber of its own, and one not
        // answered in time is shut down, which ends its write. The writes
        // are the server's fibers, not awaited here (each holds its own
        // key and reference): this fiber may be canceled meanwhile, and on
        // io_uring one canceled while awaiting a group of its own was not
        // woken (src/cache_client.zig, `stop`).
        const deadline: Io.Timeout = .{ .deadline = Io.Clock.Timestamp.fromNow(io, .{ .raw = .fromMilliseconds(s.evict_timeout_ms), .clock = .awake }) };
        // Every event's address is fixed from here on.
        for (outs.items) |*o| {
            o.id = s.next_evict.fetchAdd(1, .monotonic);
            o.sent = o.conn.addEvict(o.id, &o.event);
            if (!o.sent) continue;
            const own = gpa.dupe(u8, key) catch {
                o.conn.kill();
                continue;
            };
            o.conn.retain();
            s.group.concurrent(io, Conn.writeEvict, .{ o.conn, o.id, own }) catch o.conn.writeEvict(o.id, own);
        }
        for (outs.items) |*o| {
            if (!o.sent) continue;
            o.event.waitTimeout(io, deadline) catch |err| switch (err) {
                // The dropping burrow's connection ended: no one waits.
                error.Canceled => {
                    _ = o.conn.forgetEvict(o.id);
                    continue;
                },
                error.Timeout => {},
            };
            if (o.conn.forgetEvict(o.id)) {
                // Not answered: that burrow empties its memory as its
                // connection ends.
                std.debug.print("burrow cache: a burrow did not evict in {d} ms; disconnected\n", .{s.evict_timeout_ms});
                o.conn.kill();
            }
        }
    }

    fn acceptLoop(s: *Server) void {
        // On io_uring, connections go to the threads in turn (elsewhere a
        // fiber's children stay on its thread).
        io_uring.placeChildrenInTurn();
        while (true) {
            const stream = s.listener.accept(s.io) catch |err| switch (err) {
                error.Canceled => return,
                else => {
                    std.debug.print("burrow cache: accept: {s}\n", .{@errorName(err)});
                    s.io.sleep(.fromMilliseconds(100), .awake) catch return;
                    continue;
                },
            };
            s.group.concurrent(s.io, serve, .{ s, stream }) catch {
                stream.close(s.io);
                continue;
            };
        }
    }

    fn serve(s: *Server, stream: net.Stream) void {
        // And so do its finds and drops: a find reads and checks a whole
        // body (its CRC), the most of a disk hit's CPU.
        io_uring.placeChildrenInTurn();
        _ = s.connections.fetchAdd(1, .monotonic);
        defer _ = s.connections.fetchSub(1, .monotonic);
        const c = s.gpa.create(Conn) catch {
            stream.close(s.io);
            return;
        };
        c.* = .{ .srv = s, .stream = stream, .wbuf = undefined, .w = undefined };
        c.w = stream.writer(s.io, &c.wbuf);
        defer {
            // Finds and drops still waiting answer no one now; evicts
            // sent on it count as unanswered.
            c.waits.cancel(s.io);
            s.unregister(c);
            c.kill();
            c.failEvicts();
            c.release();
        }
        proto.tuneSocket(stream.socket.handle);
        var rbuf: [64 * 1024]u8 = undefined;
        var sr = stream.reader(s.io, &rbuf);
        const ended: anyerror = if (c.run(&sr.interface)) error.EndOfStream else |err| err;
        switch (ended) {
            error.EndOfStream, error.Canceled, error.ReadFailed, error.WriteFailed => {},
            else => std.debug.print("burrow cache: a burrow's connection: {s}\n", .{@errorName(ended)}),
        }
        // Reservations still open: the burrow may be writing their
        // bodies. It closes its socket only once its writes are done, so
        // they are settled at the end of file, read to it here (its frames
        // ignored) if the connection ended otherwise. Not when stopping:
        // a new cache process cannot open the stores while the burrow
        // holds them.
        if (ended != error.EndOfStream and ended != error.Canceled and c.openReservations() != 0 and !s.stopping.load(.acquire)) {
            c.kill();
            _ = sr.interface.discardRemaining() catch 0;
        }
        c.endReservations();
    }
};

const Conn = struct {
    srv: *Server,
    stream: net.Stream,
    wbuf: [64 * 1024]u8,
    w: net.Stream.Writer,
    /// Taken for each answer, written whole.
    wmutex: Io.Mutex = .init,
    /// Finds and drops waiting.
    waits: Io.Group = .init,
    /// The burrow's, from its hello.
    instance: u64 = 0,
    /// The protocol version its hello spoke (answered in it).
    version: u16 = proto.version,
    /// Its fiber's, the registry's, and each drop's writing to it.
    refs: std.atomic.Value(u32) = .init(1),
    /// Shut down: no evict is sent on it.
    dead: std.atomic.Value(bool) = .init(false),
    /// Evicts sent, waiting for `evicted`: set (under `emutex`) when
    /// answered or the connection ends.
    emutex: Io.Mutex = .init,
    evicts: std.AutoHashMapUnmanaged(u64, *Io.Event) = .empty,
    ended: bool = false,
    /// Reservations whose bodies the burrow is writing, by its put's id,
    /// and their bytes (under `rmutex`); `reads_ended` once the end of
    /// file is read (or the server stops): none are added after.
    rmutex: Io.Mutex = .init,
    reservations: std.AutoHashMapUnmanaged(u64, Reserved) = .empty,
    open_bytes: u64 = 0,
    reads_ended: bool = false,

    const Reserved = struct { tier: u32, job: *disk_tier.Job, bytes: u64 };

    fn retain(c: *Conn) void {
        _ = c.refs.fetchAdd(1, .monotonic);
    }

    /// The last reference closes the socket (not before: a drop's fiber
    /// may still write to it) and frees it.
    fn release(c: *Conn) void {
        if (c.refs.fetchSub(1, .acq_rel) != 1) return;
        const s = c.srv;
        c.stream.close(s.io);
        c.evicts.deinit(s.gpa);
        c.reservations.deinit(s.gpa);
        s.gpa.destroy(c);
    }

    /// Its side shut down: a write to it ends, the burrow reads the end
    /// of file and closes its socket once its own writes are done, and
    /// no evict is sent on it any more. Its reads go on to the end of file
    /// (`serve`), which settles its reservations.
    fn kill(c: *Conn) void {
        c.dead.store(true, .release);
        c.stream.shutdown(c.srv.io, .send) catch {};
    }

    /// Takes `bytes` of this connection's bound for a put; false past it.
    fn claim(c: *Conn, bytes: u64) bool {
        const io = c.srv.io;
        c.rmutex.lockUncancelable(io);
        defer c.rmutex.unlock(io);
        if (c.reads_ended or c.open_bytes + bytes > c.srv.max_open_bytes) return false;
        c.open_bytes += bytes;
        return true;
    }

    fn unclaim(c: *Conn, bytes: u64) void {
        const io = c.srv.io;
        c.rmutex.lockUncancelable(io);
        defer c.rmutex.unlock(io);
        c.open_bytes -= bytes;
    }

    fn openReservations(c: *Conn) usize {
        const io = c.srv.io;
        c.rmutex.lockUncancelable(io);
        defer c.rmutex.unlock(io);
        return c.reservations.count();
    }

    /// The burrow's `written` for put `id`.
    fn settleOne(c: *Conn, id: u64, written: bool) void {
        const io = c.srv.io;
        const r = blk: {
            c.rmutex.lockUncancelable(io);
            defer c.rmutex.unlock(io);
            const kv = c.reservations.fetchRemove(id) orelse return;
            c.open_bytes -= kv.value.bytes;
            break :blk kv.value;
        };
        c.srv.set.settle(r.tier, r.job, written);
    }

    /// The end of file read (or the server stopping): every reservation
    /// open is given up, its body not written.
    fn endReservations(c: *Conn) void {
        const io = c.srv.io;
        var taken: std.AutoHashMapUnmanaged(u64, Reserved) = .empty;
        {
            c.rmutex.lockUncancelable(io);
            defer c.rmutex.unlock(io);
            c.reads_ended = true;
            std.mem.swap(std.AutoHashMapUnmanaged(u64, Reserved), &taken, &c.reservations);
            // Puts still queued give their bytes back when told.
            var it = taken.valueIterator();
            while (it.next()) |r| c.open_bytes -= r.bytes;
        }
        defer taken.deinit(c.srv.gpa);
        const s = c.srv;
        const keep_open = s.stopping.load(.acquire) and !s.settle_on_stop;
        var it = taken.valueIterator();
        while (it.next()) |r| if (keep_open) s.set.forget(r.tier, r.job) else s.set.settle(r.tier, r.job, false);
    }

    /// Evict `id` to wait for, `event` set when it is answered; false if
    /// the connection is ending (as good as answered: the burrow empties
    /// its memory).
    fn addEvict(c: *Conn, id: u64, event: *Io.Event) bool {
        const io = c.srv.io;
        c.emutex.lockUncancelable(io);
        defer c.emutex.unlock(io);
        if (c.ended) return false;
        c.evicts.put(c.srv.gpa, id, event) catch return false;
        return true;
    }

    /// Takes `key` and a reference.
    fn writeEvict(c: *Conn, id: u64, key: []u8) void {
        const io = c.srv.io;
        defer c.release();
        defer c.srv.gpa.free(key);
        if (c.dead.load(.acquire)) return;
        c.wmutex.lockUncancelable(io);
        defer c.wmutex.unlock(io);
        proto.writeStringFrame(&c.w.interface, .evict, id, key) catch return c.kill();
        c.w.interface.flush() catch c.kill();
    }

    /// True if evict `id` was still unanswered (it is forgotten now).
    fn forgetEvict(c: *Conn, id: u64) bool {
        const io = c.srv.io;
        c.emutex.lockUncancelable(io);
        defer c.emutex.unlock(io);
        return c.evicts.remove(id);
    }

    fn evicted(c: *Conn, id: u64) void {
        const io = c.srv.io;
        c.emutex.lockUncancelable(io);
        defer c.emutex.unlock(io);
        if (c.evicts.fetchRemove(id)) |kv| kv.value.set(io);
    }

    fn failEvicts(c: *Conn) void {
        const io = c.srv.io;
        c.emutex.lockUncancelable(io);
        defer c.emutex.unlock(io);
        c.ended = true;
        var it = c.evicts.valueIterator();
        while (it.next()) |e| e.*.set(io);
        c.evicts.clearRetainingCapacity();
    }

    fn run(c: *Conn, r: *Io.Reader) !void {
        const s = c.srv;
        const gpa = s.gpa;
        // The hello: the version, and the name the burrow puts the disk
        // behind, if its config gives one.
        const hh = try proto.readHeader(r, s.limits);
        if (hh.kind != .hello) return c.refuse("the first frame must be the hello");
        const hello = try proto.readHello(r, gpa, hh);
        defer if (hello.name) |n| gpa.free(n);
        if (hello.version < proto.min_version or hello.version > proto.version) return c.refuse("protocol version not spoken here");
        c.version = hello.version;
        if (hello.name) |n| if (!std.mem.eql(u8, n, s.label)) return c.refuse("the stores are labeled for another cache");
        c.instance = hello.instance;
        {
            // Evicts from other burrows' drops come from now on, written
            // after the answer: the burrow empties its memory as it reads
            // it, and misses none after.
            try c.wmutex.lock(s.io);
            defer c.wmutex.unlock(s.io);
            try s.register(c);
            try proto.writeHelloAs(&c.w.interface, .hello_ok, c.version, s.label, 0);
            try c.w.interface.flush();
            try c.sendStores();
            if (c.version >= 5) try c.sendIndex();
        }

        while (true) {
            const h = try proto.readHeader(r, s.limits);
            var left: u64 = h.len;
            switch (h.kind) {
                .keep, .freshen => {
                    const key = try proto.readString(r, gpa, &left, s.limits.max_key);
                    defer gpa.free(key);
                    const obj = try readObject(gpa, r, &left, s.limits);
                    defer obj.release();
                    if (h.kind == .keep) s.set.keep(key, obj) else s.set.freshen(key, obj);
                    try c.answer(.ack, h.id, "");
                },
                .drop => {
                    const key = try proto.readString(r, gpa, &left, s.limits.max_key);
                    defer gpa.free(key);
                    if (left != 0) return error.BadFrame;
                    const ticket = s.set.drop(key);
                    const own = try gpa.dupe(u8, key);
                    c.waits.concurrent(s.io, awaitDrop, .{ c, h.id, ticket, own }) catch awaitDrop(c, h.id, ticket, own);
                },
                .evicted => {
                    try proto.skip(r, left);
                    c.evicted(h.id);
                },
                .locate => {
                    const key = try proto.readString(r, gpa, &left, s.limits.max_key);
                    defer gpa.free(key);
                    if (left != 0) return error.BadFrame;
                    const at = s.set.locate(key);
                    const loc = at.at orelse {
                        try c.answer(.miss, h.id, "");
                        continue;
                    };
                    switch (loc) {
                        .record => |rec| {
                            const l: proto.Located = .{ .tier = at.tier, .rewrite = rec.rewrite, .seq = rec.entry.seq, .off = rec.entry.off, .len = rec.entry.len, .body_seq = rec.entry.body_seq, .body_off = rec.entry.body_off };
                            try c.answer(.located, h.id, &l.encode());
                        },
                        // Waiting in the queue: sent whole, as a find's.
                        .queued => |obj| c.waits.concurrent(s.io, sendHit, .{ c, h.id, obj }) catch sendHit(c, h.id, obj),
                    }
                },
                .rewrite => {
                    const key = try proto.readString(r, gpa, &left, s.limits.max_key);
                    defer gpa.free(key);
                    if (left < 8) return error.BadFrame;
                    const seq = try r.takeInt(u64, .little);
                    left -= 8;
                    const obj = try readObject(gpa, r, &left, s.limits);
                    defer obj.release();
                    s.set.rewrite(key, seq, obj);
                    try c.answer(.ack, h.id, "");
                },
                .put => {
                    const key = try proto.readString(r, gpa, &left, s.limits.max_key);
                    defer gpa.free(key);
                    const m_bytes = try proto.readString(r, gpa, &left, s.limits.max_meta);
                    defer gpa.free(m_bytes);
                    if (left != 12) return error.BadFrame;
                    const body_len = try r.takeInt(u64, .little);
                    const body_crc = try r.takeInt(u32, .little);
                    if (body_len > s.limits.max_body) return error.BadFrame;
                    const obj = try readBody(gpa, r, m_bytes, 0, s.limits);
                    defer obj.release();
                    if (!try c.put(h.id, key, obj, body_len, body_crc)) try c.answer(.ack, h.id, "");
                },
                .written => {
                    if (left != 1) return error.BadFrame;
                    const ok = try r.takeByte();
                    c.settleOne(h.id, ok != 0);
                },
                .find => {
                    const key = try proto.readString(r, gpa, &left, s.limits.max_key);
                    if (left != 0) {
                        gpa.free(key);
                        return error.BadFrame;
                    }
                    c.waits.concurrent(s.io, find, .{ c, h.id, key }) catch find(c, h.id, key);
                },
                .stats => {
                    try proto.skip(r, left);
                    var arena: std.heap.ArenaAllocator = .init(gpa);
                    defer arena.deinit();
                    const json = try std.json.Stringify.valueAlloc(arena.allocator(), .{
                        .sum = s.set.stats(),
                        .stores = try s.set.storeStats(arena.allocator()),
                    }, .{});
                    try c.answer(.stats_reply, h.id, json);
                },
                else => return c.refuse("unknown frame"),
            }
        }
    }

    /// Queues a put on the key's store; false if not (nothing to write).
    /// Refused here, the key's older copy is dropped as a full queue
    /// drops it: what the store has is out of date.
    fn put(c: *Conn, id: u64, key: []const u8, obj: *CacheObj, body_len: u64, body_crc: u32) !bool {
        const s = c.srv;
        if (!c.claim(body_len)) {
            if (!s.skip_refused_drop) s.refuse(key);
            return false;
        }
        const p = s.gpa.create(Put) catch {
            c.unclaim(body_len);
            s.refuse(key);
            return false;
        };
        c.retain();
        p.* = .{ .conn = c, .id = id, .tier = s.set.tierOf(key), .bytes = body_len };
        if (s.set.tiers[p.tier].reserve(key, obj, body_len, body_crc, .{ .ctx = p, .f = Put.told })) return true;
        c.unclaim(body_len);
        p.free();
        return false;
    }

    /// A put waiting for the store's writer (`disk_tier.Owner`): holds a
    /// reference to its connection.
    const Put = struct {
        conn: *Conn,
        id: u64,
        tier: u32,
        bytes: u64,

        fn free(p: *Put) void {
            const c = p.conn;
            c.srv.gpa.destroy(p);
            c.release();
        }

        /// From the store's writer: the answer is written on a fiber of
        /// the server's, not the writer's to wait on a socket.
        fn told(ctx: *anyopaque, job: *disk_tier.Job, r: ?@import("disk/store.zig").Store.Reserved) void {
            const p: *Put = @ptrCast(@alignCast(ctx));
            const c = p.conn;
            const s = c.srv;
            const io = s.io;
            const res = r orelse {
                c.unclaim(p.bytes);
                if (!s.stopping.load(.acquire)) {
                    c.retain();
                    s.group.concurrent(io, Conn.answerOwned, .{ c, proto.Kind.ack, p.id, proto.WriteAt{ .tier = 0, .at = 0, .seq = 0 } }) catch c.release();
                }
                return p.free();
            };
            const kept = blk: {
                c.rmutex.lockUncancelable(io);
                defer c.rmutex.unlock(io);
                if (c.reads_ended or s.stopping.load(.acquire)) break :blk false;
                c.reservations.put(s.gpa, p.id, .{ .tier = p.tier, .job = job, .bytes = p.bytes }) catch break :blk false;
                break :blk true;
            };
            if (!kept) {
                c.unclaim(p.bytes);
                if (s.stopping.load(.acquire) and !s.settle_on_stop) s.set.forget(p.tier, job) else s.set.settle(p.tier, job, false);
                return p.free();
            }
            c.retain();
            s.group.concurrent(io, Conn.answerOwned, .{ c, proto.Kind.write_at, p.id, proto.WriteAt{ .tier = p.tier, .at = res.body_at, .seq = res.seq } }) catch {
                // Unanswered, the burrow's put times out and it ends the
                // connection, which settles the reservation.
                c.kill();
                c.release();
            };
            p.free();
        }
    };

    /// Takes a reference: `ack` (no payload) or `write_at` for put `id`.
    fn answerOwned(c: *Conn, kind: proto.Kind, id: u64, wa: proto.WriteAt) void {
        defer c.release();
        if (c.dead.load(.acquire)) return;
        if (kind == .write_at) {
            c.answer(.write_at, id, &wa.encode()) catch c.kill();
        } else c.answer(kind, id, "") catch c.kill();
    }

    /// A frame of `kind` with `payload` as it is (no length prefix).
    fn answer(c: *Conn, kind: proto.Kind, id: u64, payload: []const u8) !void {
        const io = c.srv.io;
        try c.wmutex.lock(io);
        defer c.wmutex.unlock(io);
        try proto.writeHeader(&c.w.interface, .{ .len = @intCast(payload.len), .kind = kind, .id = id });
        try c.w.interface.writeAll(payload);
        try c.w.interface.flush();
    }

    fn refuse(c: *Conn, why: []const u8) !void {
        const io = c.srv.io;
        c.wmutex.lock(io) catch return error.Canceled;
        defer c.wmutex.unlock(io);
        proto.writeStringFrame(&c.w.interface, .err, 0, why) catch {};
        c.w.interface.flush() catch {};
        std.debug.print("burrow cache: refused a burrow: {s}\n", .{why});
        return error.Refused;
    }

    fn awaitDrop(c: *Conn, id: u64, ticket: DiskSet.Ticket, key: []u8) void {
        const s = c.srv;
        defer s.gpa.free(key);
        s.set.awaitTombstone(ticket);
        if (!s.skip_fanout) s.fanOut(c.instance, key);
        c.answer(.dropped, id, "") catch {};
    }

    /// The `stores` frame: the stores' files and their limits' memfd; or
    /// none (an empty list), and the burrow reads through `find`.
    fn sendStores(c: *Conn) !void {
        const s = c.srv;
        if (s.skip_stores or s.set.tiers.len > proto.max_stores) {
            const none = "{\"verify_bodies\":true,\"store_ids\":[]}";
            try proto.writeHeader(&c.w.interface, .{ .len = none.len, .kind = .stores, .id = 0 });
            try c.w.interface.writeAll(none);
            return c.w.interface.flush();
        }
        var fds: [proto.max_stores + 1]std.posix.fd_t = undefined;
        fds[0] = s.limits_fd;
        var arena: std.heap.ArenaAllocator = .init(s.gpa);
        defer arena.deinit();
        const ids = try arena.allocator().alloc([]const u8, s.set.tiers.len);
        for (s.set.tiers, 0..) |t, i| {
            fds[i + 1] = t.store.file.handle;
            ids[i] = try std.fmt.allocPrint(arena.allocator(), "{x}", .{&t.store.sb.store_id});
        }
        const json = try std.json.Stringify.valueAlloc(arena.allocator(), proto.Stores{ .verify_bodies = s.set.tiers[0].store.verify_bodies, .store_ids = ids }, .{});
        var cbuf: [proto.control_space]u8 align(Io.net.cmsg_align) = undefined;
        c.w.control = proto.rightsControl(&cbuf, fds[0 .. s.set.tiers.len + 1]);
        try proto.writeHeader(&c.w.interface, .{ .len = @intCast(json.len), .kind = .stores, .id = 0 });
        try c.w.interface.writeAll(json);
        try c.w.interface.flush();
    }

    /// The `index` frame: the shared index's memfd, if the burrow reads
    /// the stores itself; else none (it locates every find).
    fn sendIndex(c: *Conn) !void {
        const s = c.srv;
        const table = s.index orelse return c.noIndex();
        if (s.skip_stores or s.set.tiers.len > proto.max_stores) return c.noIndex();
        var cbuf: [proto.control_space]u8 align(Io.net.cmsg_align) = undefined;
        c.w.control = proto.rightsControl(&cbuf, &.{table.fd});
        try proto.writeHeader(&c.w.interface, .{ .len = 0, .kind = .index, .id = 0 });
        try c.w.interface.flush();
    }

    fn noIndex(c: *Conn) !void {
        try proto.writeHeader(&c.w.interface, .{ .len = 0, .kind = .index, .id = 0 });
        try c.w.interface.flush();
    }

    /// Takes `obj`'s reference.
    fn sendHit(c: *Conn, id: u64, obj: *CacheObj) void {
        const s = c.srv;
        defer obj.release();
        const m = proto.metaOf(obj).encode(s.gpa) catch {
            c.answer(.miss, id, "") catch {};
            return;
        };
        defer s.gpa.free(m);
        const io = s.io;
        c.wmutex.lock(io) catch return;
        defer c.wmutex.unlock(io);
        proto.writeHit(&c.w.interface, id, m, obj.body) catch return;
        c.w.interface.flush() catch return;
    }

    fn find(c: *Conn, id: u64, key: []u8) void {
        const s = c.srv;
        defer s.gpa.free(key);
        const hit = s.set.find(key) catch null orelse {
            c.answer(.miss, id, "") catch {};
            return;
        };
        defer hit.obj.release();
        const m = proto.metaOf(hit.obj).encode(s.gpa) catch {
            c.answer(.miss, id, "") catch {};
            return;
        };
        defer s.gpa.free(m);
        const io = s.io;
        c.wmutex.lock(io) catch return;
        defer c.wmutex.unlock(io);
        proto.writeHit(&c.w.interface, id, m, hit.obj.body) catch return;
        c.w.interface.flush() catch return;
    }
};

/// The object of a `keep` or `freshen` frame, after its key: meta, then
/// the body (what is left), read straight into it.
pub fn readObject(gpa: std.mem.Allocator, r: *Io.Reader, left: *u64, limits: proto.Limits) !*CacheObj {
    const m_bytes = try proto.readString(r, gpa, left, limits.max_meta);
    defer gpa.free(m_bytes);
    return readBody(gpa, r, m_bytes, left.*, limits);
}

/// An object from its encoded meta and `body_len` bytes of body still to
/// read from `r`.
pub fn readBody(gpa: std.mem.Allocator, r: *Io.Reader, m_bytes: []const u8, body_len: u64, limits: proto.Limits) !*CacheObj {
    if (body_len > limits.max_body) return error.BadFrame;
    var arena: std.heap.ArenaAllocator = .init(gpa);
    defer arena.deinit();
    const m = meta.Meta.decode(arena.allocator(), m_bytes) catch return error.BadFrame;
    const made = try CacheObj.createUnfilled(gpa, .{
        .body = "",
        .req_fields = m.req_fields,
        .resp_fields = m.resp_fields,
        .code = m.code,
        .origin_code = m.origin_code,
        .proxy = m.proxy,
        .request_time = m.request_time,
        .response_time = m.response_time,
        .storable = m.storable,
    }, @intCast(body_len));
    errdefer made.obj.release();
    try r.readSliceAll(made.body);
    return made.obj;
}
