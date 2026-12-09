//! burrow's disk tier (docs/disk.md): a store of its own behind a memory
//! cache, written through. Every object the memory cache keeps is queued
//! (`keep`) for one writer task; a lookup that misses memory reads the
//! whole object from here, checked, before anything of it is sent.
//!
//! What the store has for a key is never older than what memory had:
//! queuing a key, or dropping it (`drop`), takes its entry out of the store
//! at once and cancels its writes still pending (`Store.putUnless`), so a
//! lookup misses until the new one is written. Until then it is answered
//! from the queue itself.
//!
//! Locks: `mutex` (the queue and `pending`), then the store's own.

const std = @import("std");
const Io = std.Io;
const http = @import("http.zig");
const Field = http.Field;
const CacheObj = @import("cacheobj.zig").CacheObj;
const disk = @import("disk/disk.zig");
const Store = disk.Store;
const KeyHash = disk.store.KeyHash;

pub const Options = struct {
    /// Bytes of objects waiting to be written; past it, a store is
    /// dropped (and counted).
    queue_bytes: u64 = 64 * 1024 * 1024,
    /// Seconds between checkpoints (0: only at shutdown and when the
    /// writer needs one).
    checkpoint_interval_s: u32 = 60,
    /// The largest body a lookup reads: anything longer is not one this
    /// burrow could have stored.
    max_body: u64 = 1 << 30,
    hooks: disk.store.Hooks = .{},
    /// A negative control: a store dropped for a full queue leaves the
    /// key's older entry in the store.
    keep_old_on_full: bool = false,
    /// Called as `promote` starts (tests).
    before_promote: ?disk.store.Hooks.Callback = null,
    /// A negative control: `promote` keeps a hit whatever changed since.
    skip_promote_check: bool = false,
};

pub const Counters = struct {
    hits: std.atomic.Value(u64) = .init(0),
    /// Hits answered from the queue, before the write.
    queued_hits: std.atomic.Value(u64) = .init(0),
    misses: std.atomic.Value(u64) = .init(0),
    /// Records that failed their checks when read, or were overwritten
    /// while read: misses.
    read_failures: std.atomic.Value(u64) = .init(0),
    queued: std.atomic.Value(u64) = .init(0),
    written: std.atomic.Value(u64) = .init(0),
    /// Stores dropped for a full queue.
    dropped: std.atomic.Value(u64) = .init(0),
    /// Writes canceled by a newer store or a drop of the key.
    canceled: std.atomic.Value(u64) = .init(0),
    write_errors: std.atomic.Value(u64) = .init(0),
    checkpoint_errors: std.atomic.Value(u64) = .init(0),
    removed: std.atomic.Value(u64) = .init(0),
};

/// An object waiting to be written, or being written.
pub const Job = struct {
    node: std.DoublyLinkedList.Node = .{},
    key: []u8,
    hash: KeyHash,
    obj: *CacheObj,
    /// Set by a newer store of the key, or a drop: not filed.
    cancel: std.atomic.Value(bool) = .init(false),
    bytes: u64,
};

pub const DiskTier = struct {
    gpa: std.mem.Allocator,
    io: Io,
    store: Store,
    opts: Options,

    mutex: Io.Mutex = .init,
    cond: Io.Condition = .init,
    queue: std.DoublyLinkedList = .{},
    queued_bytes: u64 = 0,
    /// Each key's newest job, queued or being written.
    pending: std.AutoHashMapUnmanaged(KeyHash, *Job) = .empty,
    stopping: std.atomic.Value(bool) = .init(false),
    writer: ?Io.Future(void) = null,
    checkpointer: ?Io.Future(void) = null,
    counters: Counters = .{},

    /// Opens the store at `path` (recovering it) and starts the writer
    /// and the checkpoints.
    pub fn open(gpa: std.mem.Allocator, io: Io, path: []const u8, opts: Options) !*DiskTier {
        const t = try gpa.create(DiskTier);
        errdefer gpa.destroy(t);
        t.* = .{ .gpa = gpa, .io = io, .opts = opts, .store = try Store.open(gpa, io, Io.Dir.cwd(), path, .{ .hooks = opts.hooks }) };
        errdefer t.store.close();
        t.writer = try io.concurrent(writeLoop, .{t});
        errdefer {
            t.stopping.store(true, .release);
            t.cond.broadcast(io);
            t.writer.?.await(io);
        }
        t.checkpointer = try io.concurrent(checkpointLoop, .{t});
        return t;
    }

    /// Writes what is queued, checkpoints, and closes the store. Call once
    /// nothing calls `keep` any more.
    pub fn stop(t: *DiskTier) void {
        t.stopping.store(true, .release);
        {
            t.mutex.lockUncancelable(t.io);
            defer t.mutex.unlock(t.io);
            t.cond.broadcast(t.io);
        }
        if (t.writer) |*f| f.await(t.io);
        if (t.checkpointer) |*f| f.await(t.io);
        t.store.checkpoint() catch |err| {
            _ = t.counters.checkpoint_errors.fetchAdd(1, .monotonic);
            std.debug.print("burrow: disk: checkpoint at shutdown: {s}\n", .{@errorName(err)});
        };
        t.pending.deinit(t.gpa);
        t.store.close();
        t.gpa.destroy(t);
    }

    /// Queues `obj` (a whole object the memory cache kept) to be written
    /// under `key`. Never waits for the disk: a full queue drops it.
    pub fn keep(t: *DiskTier, key: []const u8, obj: *CacheObj) void {
        const hash = disk.store.keyHash(key);
        const bytes = obj.body.len + key.len;
        t.mutex.lockUncancelable(t.io);
        defer t.mutex.unlock(t.io);
        // What the store has for the key is out of date, full queue or not.
        const full = t.stopping.load(.acquire) or t.queued_bytes + bytes > t.opts.queue_bytes;
        if (!(full and t.opts.keep_old_on_full)) t.cancelLocked(hash, key);
        if (full) {
            _ = t.counters.dropped.fetchAdd(1, .monotonic);
            return;
        }
        const job = t.gpa.create(Job) catch return t.dropOnOom();
        job.* = .{
            .key = t.gpa.dupe(u8, key) catch {
                t.gpa.destroy(job);
                return t.dropOnOom();
            },
            .hash = hash,
            .obj = obj.retain(),
            .bytes = bytes,
        };
        t.pending.put(t.gpa, hash, job) catch {
            job.obj.release();
            t.gpa.free(job.key);
            t.gpa.destroy(job);
            return t.dropOnOom();
        };
        t.queue.append(&job.node);
        t.queued_bytes += bytes;
        _ = t.counters.queued.fetchAdd(1, .monotonic);
        t.cond.signal(t.io);
    }

    fn dropOnOom(t: *DiskTier) void {
        _ = t.counters.dropped.fetchAdd(1, .monotonic);
    }

    /// `key` is no longer cached: dropped from the store, and any write of
    /// it still pending canceled.
    pub fn drop(t: *DiskTier, key: []const u8) void {
        const hash = disk.store.keyHash(key);
        t.mutex.lockUncancelable(t.io);
        defer t.mutex.unlock(t.io);
        t.cancelLocked(hash, key);
        _ = t.counters.removed.fetchAdd(1, .monotonic);
    }

    /// Cancels the key's pending job, then drops its entry: in that order,
    /// so a write being filed now is either not filed or dropped after.
    fn cancelLocked(t: *DiskTier, hash: KeyHash, key: []const u8) void {
        if (t.pending.fetchRemove(hash)) |kv| {
            kv.value.cancel.store(true, .release);
            _ = t.counters.canceled.fetchAdd(1, .monotonic);
        }
        t.store.remove(key);
    }

    /// `key`'s object, with a reference the caller releases, or null.
    pub fn lookup(t: *DiskTier, key: []const u8) !?*CacheObj {
        const hit = try t.find(key) orelse return null;
        return hit.obj;
    }

    /// A lookup's result: the object, and which version of the key it is,
    /// for `promote`.
    pub const Hit = struct {
        obj: *CacheObj,
        from: union(enum) {
            /// Read from the store: the record's seq.
            seq: u64,
            /// Answered from the queue.
            job: *Job,
        },
    };

    /// `key`'s object, with a reference the caller releases, or null: from
    /// the queue if it is waiting there, else read whole from the store
    /// and checked (its body's CRC included) before it is returned. A
    /// store that cannot be read is a miss (counted), not an error.
    pub fn find(t: *DiskTier, key: []const u8) error{OutOfMemory}!?Hit {
        const hash = disk.store.keyHash(key);
        {
            t.mutex.lockUncancelable(t.io);
            defer t.mutex.unlock(t.io);
            if (t.pending.get(hash)) |job| {
                _ = t.counters.queued_hits.fetchAdd(1, .monotonic);
                return .{ .obj = job.obj.retain(), .from = .{ .job = job } };
            }
        }
        return t.read(key) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => {
                _ = t.counters.read_failures.fetchAdd(1, .monotonic);
                _ = t.counters.misses.fetchAdd(1, .monotonic);
                std.debug.print("burrow: disk: reading {s}: {s}\n", .{ key, @errorName(err) });
                return null;
            },
        };
    }

    /// Keeps a hit in `mem` (`MemCache.add`), unless the key has changed
    /// since it was read: a newer object kept, or the key dropped. Under
    /// `mutex`, which `keep` and `drop` take before they change memory, so
    /// a hit read before them never lands in memory after them.
    pub fn promote(t: *DiskTier, key: []const u8, hit: Hit, mem: anytype) void {
        if (t.opts.before_promote) |cb| cb.f(cb.ctx);
        const hash = disk.store.keyHash(key);
        t.mutex.lockUncancelable(t.io);
        defer t.mutex.unlock(t.io);
        const current = t.opts.skip_promote_check or switch (hit.from) {
            .job => |job| t.pending.get(hash) == job,
            .seq => |seq| t.pending.get(hash) == null and t.store.entrySeq(key) == seq,
        };
        if (!current) return;
        mem.add(key, hit.obj) catch {};
    }

    fn read(t: *DiskTier, key: []const u8) !?Hit {
        var arena_state: std.heap.ArenaAllocator = .init(t.gpa);
        defer arena_state.deinit();
        const arena = arena_state.allocator();
        const f = try t.store.get(arena, key) orelse {
            _ = t.counters.misses.fetchAdd(1, .monotonic);
            return null;
        };
        if (f.body_len > t.opts.max_body) return t.readFailed();
        const body = try arena.alloc(u8, @intCast(f.body_len));
        var r = t.store.bodyReader(f);
        var n: usize = 0;
        while (n < body.len) {
            const got = r.read(body[n..]) catch |err| switch (err) {
                error.Overwritten, error.BodyCorrupt, error.Truncated => return t.readFailed(),
                else => |e| return e,
            };
            if (got == 0) return t.readFailed();
            n += got;
        }
        // An empty body's CRC is checked by no read.
        if (body.len == 0 and f.body_crc != disk.format.Crc.hash("")) return t.readFailed();
        const seq = f.seq;
        const m = f.meta;
        const obj = try CacheObj.create(t.gpa, .{
            .body = body,
            .req_fields = m.req_fields,
            .resp_fields = m.resp_fields,
            .code = m.code,
            .origin_code = m.origin_code,
            .proxy = m.proxy,
            .request_time = m.request_time,
            .response_time = m.response_time,
            .storable = m.storable,
        });
        _ = t.counters.hits.fetchAdd(1, .monotonic);
        return .{ .obj = obj, .from = .{ .seq = seq } };
    }

    pub const Stats = struct {
        objects: u64,
        hits: u64,
        queued_hits: u64,
        misses: u64,
        read_failures: u64,
        queued: u64,
        queued_bytes: u64,
        written: u64,
        dropped: u64,
        canceled: u64,
        write_errors: u64,
        checkpoint_errors: u64,
        forced_checkpoints: u64,
        removed: u64,
        /// What opening the store found.
        recovery: disk.store.Recovery,
    };

    pub fn stats(t: *DiskTier) Stats {
        const queued_bytes = blk: {
            t.mutex.lockUncancelable(t.io);
            defer t.mutex.unlock(t.io);
            break :blk t.queued_bytes;
        };
        const c = &t.counters;
        return .{
            .objects = t.store.count(),
            .hits = c.hits.load(.monotonic),
            .queued_hits = c.queued_hits.load(.monotonic),
            .misses = c.misses.load(.monotonic),
            .read_failures = c.read_failures.load(.monotonic),
            .queued = c.queued.load(.monotonic),
            .queued_bytes = queued_bytes,
            .written = c.written.load(.monotonic),
            .dropped = c.dropped.load(.monotonic),
            .canceled = c.canceled.load(.monotonic),
            .write_errors = c.write_errors.load(.monotonic),
            .checkpoint_errors = c.checkpoint_errors.load(.monotonic),
            .forced_checkpoints = t.store.forced_checkpoints.load(.monotonic),
            .removed = c.removed.load(.monotonic),
            .recovery = t.store.recovery,
        };
    }

    fn readFailed(t: *DiskTier) ?Hit {
        _ = t.counters.read_failures.fetchAdd(1, .monotonic);
        _ = t.counters.misses.fetchAdd(1, .monotonic);
        return null;
    }

    fn writeLoop(t: *DiskTier) void {
        while (true) {
            const job = blk: {
                t.mutex.lockUncancelable(t.io);
                defer t.mutex.unlock(t.io);
                while (t.queue.first == null and !t.stopping.load(.acquire)) t.cond.waitUncancelable(t.io, &t.mutex);
                const node = t.queue.popFirst() orelse return;
                const job: *Job = @alignCast(@fieldParentPtr("node", node));
                t.queued_bytes -= job.bytes;
                break :blk job;
            };
            if (!job.cancel.load(.acquire)) t.write(job);
            {
                t.mutex.lockUncancelable(t.io);
                defer t.mutex.unlock(t.io);
                if (t.pending.get(job.hash) == job) _ = t.pending.remove(job.hash);
            }
            job.obj.release();
            t.gpa.free(job.key);
            t.gpa.destroy(job);
        }
    }

    fn write(t: *DiskTier, job: *Job) void {
        var arena_state: std.heap.ArenaAllocator = .init(t.gpa);
        defer arena_state.deinit();
        const obj = job.obj;
        const req = diskRequestFields(arena_state.allocator(), obj.req_fields, obj.resp_fields) catch {
            _ = t.counters.write_errors.fetchAdd(1, .monotonic);
            return;
        };
        const meta: disk.Meta = .{
            .code = obj.code,
            .origin_code = obj.origin_code,
            .storable = obj.storable,
            .request_time = obj.request_time,
            .response_time = obj.response_time,
            .proxy = obj.proxy,
            .req_fields = req,
            .resp_fields = obj.resp_fields,
        };
        const filed = t.store.putUnless(job.key, meta, obj.body, &job.cancel) catch |err| {
            _ = t.counters.write_errors.fetchAdd(1, .monotonic);
            std.debug.print("burrow: disk: writing {s}: {s}\n", .{ job.key, @errorName(err) });
            return;
        };
        if (filed != null) _ = t.counters.written.fetchAdd(1, .monotonic);
    }

    fn checkpointLoop(t: *DiskTier) void {
        const every_ms: i64 = @as(i64, t.opts.checkpoint_interval_s) * 1000;
        if (every_ms == 0) return;
        var waited: i64 = 0;
        while (!t.stopping.load(.acquire)) {
            t.io.sleep(.fromMilliseconds(100), .awake) catch return;
            waited += 100;
            if (waited < every_ms) continue;
            waited = 0;
            t.store.checkpoint() catch |err| {
                _ = t.counters.checkpoint_errors.fetchAdd(1, .monotonic);
                std.debug.print("burrow: disk: checkpoint: {s}\n", .{@errorName(err)});
            };
        }
    }
};

/// The request fields written with an object: only those its Vary names
/// (all a later request is matched on), and Authorization's presence
/// (it decides whether the response may be stored, RFC 9111 §3.5), with
/// its value only if Vary names it. Cookies and credentials stay off disk.
pub fn diskRequestFields(arena: std.mem.Allocator, req: []const Field, resp: []const Field) ![]const Field {
    var out: std.ArrayList(Field) = .empty;
    var auth_named = false;
    for (req) |f| {
        if (varyNames(resp, f.name)) {
            if (std.ascii.eqlIgnoreCase(f.name, "Authorization")) auth_named = true;
            try out.append(arena, f);
        }
    }
    if (!auth_named and http.has(req, "Authorization")) try out.append(arena, .{ .name = "Authorization", .value = "" });
    return out.items;
}

fn varyNames(resp: []const Field, name: []const u8) bool {
    var vary = http.values(resp, "Vary");
    while (vary.next()) |v| {
        var names = std.mem.tokenizeAny(u8, v, ", \t");
        while (names.next()) |n| if (std.ascii.eqlIgnoreCase(n, name)) return true;
    }
    return false;
}

// ---------------------------------------------------------------- tests

const testing = std.testing;
const rfc = @import("rfc.zig");

test "request fields on disk: only what Vary names, and Authorization's presence" {
    var a: std.heap.ArenaAllocator = .init(testing.allocator);
    defer a.deinit();
    const req = [_]Field{
        .{ .name = "Accept-Encoding", .value = "gzip" },
        .{ .name = "Cookie", .value = "session=secret" },
        .{ .name = "Authorization", .value = "Bearer secret" },
        .{ .name = "User-Agent", .value = "x" },
    };
    const resp = [_]Field{ .{ .name = "Vary", .value = "accept-encoding" }, .{ .name = "Cache-Control", .value = "public" } };
    const kept = try diskRequestFields(a.allocator(), &req, &resp);
    try testing.expectEqual(2, kept.len);
    try testing.expectEqualStrings("gzip", kept[0].value);
    try testing.expectEqualStrings("", kept[1].value);
    // Matching and storability see what they saw with every field.
    try testing.expect(rfc.varyMatches(&req, kept, &resp));
    const cc = try rfc.parseCacheControl(a.allocator(), &resp);
    try testing.expectEqual(rfc.canStore("GET", &req, null, 200, &resp, cc), rfc.canStore("GET", kept, null, 200, &resp, cc));
    const private = [_]Field{.{ .name = "Vary", .value = "accept-encoding" }};
    const pcc = try rfc.parseCacheControl(a.allocator(), &private);
    try testing.expectEqual(rfc.canStore("GET", &req, null, 200, &private, pcc), rfc.canStore("GET", kept, null, 200, &private, pcc));
    for (kept) |f| try testing.expect(std.mem.indexOf(u8, f.value, "secret") == null);
}

fn testObj(body: []const u8, code: u16) !*CacheObj {
    return CacheObj.create(testing.allocator, .{
        .body = body,
        .req_fields = &.{ .{ .name = "Accept-Encoding", .value = "gzip" }, .{ .name = "Cookie", .value = "c=1" } },
        .resp_fields = &.{ .{ .name = "Vary", .value = "Accept-Encoding" }, .{ .name = "Cache-Control", .value = "max-age=60" } },
        .code = code,
        .origin_code = code,
        .proxy = "parent:80",
        .request_time = 100,
        .response_time = 101,
        .storable = true,
    });
}

const TestTier = struct {
    tmp: testing.TmpDir,
    path: []u8,

    fn init() !TestTier {
        var tmp = testing.tmpDir(.{});
        errdefer tmp.cleanup();
        _ = try disk.store.formatStore(testing.io, tmp.dir, "store", 4 << 20, .{ .avg_object_bytes = 4096 });
        const dir = try tmp.dir.realPathFileAlloc(testing.io, ".", testing.allocator);
        defer testing.allocator.free(dir);
        return .{ .tmp = tmp, .path = try std.fs.path.join(testing.allocator, &.{ dir, "store" }) };
    }

    fn deinit(tt: *TestTier) void {
        testing.allocator.free(tt.path);
        tt.tmp.cleanup();
    }

    fn open(tt: *TestTier, opts: Options) !*DiskTier {
        return DiskTier.open(testing.allocator, testing.io, tt.path, opts);
    }
};

/// Waits for the writer to have written `n` objects in all.
fn waitWritten(t: *DiskTier, n: u64) !void {
    for (0..400) |_| {
        if (t.counters.written.load(.acquire) >= n) return;
        try testing.io.sleep(.fromMilliseconds(5), .awake);
    }
    return error.NeverWritten;
}

test "objects kept are written, and read back after a restart" {
    var tt = try TestTier.init();
    defer tt.deinit();
    {
        const t = try tt.open(.{});
        defer t.stop();
        const o = try testObj("the body", 203);
        defer o.release();
        t.keep("GET:http://a/1", o);
        // Answered from the queue or the store, whichever it is in.
        const got = (try t.lookup("GET:http://a/1")).?;
        defer got.release();
        try testing.expectEqualStrings("the body", got.body);
    }
    const t = try tt.open(.{});
    defer t.stop();
    const got = (try t.lookup("GET:http://a/1")).?;
    defer got.release();
    try testing.expectEqual(1, t.counters.hits.load(.monotonic));
    try testing.expectEqualStrings("the body", got.body);
    try testing.expectEqual(203, got.code);
    try testing.expectEqual(101, got.response_time);
    try testing.expectEqualStrings("parent:80", got.proxy);
    // Only what Vary names went to disk.
    try testing.expectEqual(1, got.req_fields.len);
    try testing.expectEqualStrings("gzip", got.req_fields[0].value);
    try testing.expectEqual(null, try t.lookup("GET:http://a/2"));
}

test "never an older version: a store dropped for a full queue drops the old one" {
    for ([_]bool{ false, true }) |control| {
        var tt = try TestTier.init();
        defer tt.deinit();
        const t = try tt.open(.{ .queue_bytes = 64 * 1024, .keep_old_on_full = control });
        defer t.stop();
        const v1 = try testObj("version one", 200);
        defer v1.release();
        t.keep("GET:http://k", v1);
        try waitWritten(t, 1);
        // Too large for the queue: dropped.
        const big: [100 * 1024]u8 = @splat('2');
        const v2 = try testObj(&big, 200);
        defer v2.release();
        t.keep("GET:http://k", v2);
        try testing.expectEqual(1, t.counters.dropped.load(.monotonic));
        const got = try t.lookup("GET:http://k");
        defer if (got) |o| o.release();
        // Negative control: keeping the old entry serves version one.
        try testing.expectEqual(control, got != null);
    }
}

test "a newer store and a drop take the older one out at once" {
    var tt = try TestTier.init();
    defer tt.deinit();
    const t = try tt.open(.{});
    defer t.stop();
    const v1 = try testObj("one", 200);
    defer v1.release();
    const v2 = try testObj("two", 200);
    defer v2.release();
    t.keep("GET:http://n", v1);
    try waitWritten(t, 1);
    t.keep("GET:http://n", v2);
    {
        const got = (try t.lookup("GET:http://n")).?;
        defer got.release();
        try testing.expectEqualStrings("two", got.body);
    }
    try waitWritten(t, 2);
    t.drop("GET:http://n");
    try testing.expectEqual(null, try t.lookup("GET:http://n"));
}

const MemCache = @import("memcache.zig").MemCache;

/// What arrives between a disk read and its promotion: as
/// `NamedCache.keep` and `drop` do it, the disk side, then memory.
const Arrives = struct {
    t: *DiskTier,
    mem: *MemCache,
    newer: ?*CacheObj,

    fn hook(ctx: *anyopaque) void {
        const a: *Arrives = @ptrCast(@alignCast(ctx));
        if (a.newer) |o| {
            a.t.keep("GET:http://p", o);
            a.mem.add("GET:http://p", o) catch unreachable;
        } else {
            a.t.drop("GET:http://p");
            a.mem.remove("GET:http://p");
        }
    }
};

test "a disk hit read before a newer store or a drop never lands in memory after it" {
    for ([_]bool{ false, true }) |newer| {
        for ([_]bool{ false, true }) |control| {
            var tt = try TestTier.init();
            defer tt.deinit();
            var mem: MemCache = .init(testing.allocator, testing.io, 1 << 20);
            defer mem.deinit();
            const v2 = try testObj("version two", 200);
            defer v2.release();
            var arrives: Arrives = .{ .t = undefined, .mem = &mem, .newer = if (newer) v2 else null };
            const t = try tt.open(.{ .before_promote = .{ .ctx = &arrives, .f = Arrives.hook }, .skip_promote_check = control });
            defer t.stop();
            arrives.t = t;
            const v1 = try testObj("version one", 200);
            defer v1.release();
            t.keep("GET:http://p", v1);
            try waitWritten(t, 1);
            const hit = (try t.find("GET:http://p")).?;
            defer hit.obj.release();
            try testing.expectEqual(.seq, std.meta.activeTag(hit.from));
            t.promote("GET:http://p", hit, &mem);
            const in_mem = mem.get("GET:http://p");
            defer if (in_mem) |o| o.release();
            // Negative control: promoted whatever changed, version one is
            // back in memory.
            const stale = if (in_mem) |o| std.mem.eql(u8, o.body, "version one") else false;
            try testing.expectEqual(control, stale);
            if (newer and !control) try testing.expectEqualStrings("version two", in_mem.?.body);
        }
    }
}
