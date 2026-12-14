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
//! What changes the store only in memory (a drop, or a store dropped for a
//! full queue) is made to last by a tombstone, queued whatever the queue
//! holds, ahead of every object (`tombs`): replay applies it after a
//! crash. A drop's caller waits for its tombstone to be written
//! (`awaitTombstone`) before it answers, so a client never sees an
//! invalidation done that a crash could undo. A freshened object (`freshen`,
//! a 304's new fields) is written as an update: new metadata referring to
//! the body already in the store.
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
    /// Check each body read from the store against its CRC
    /// (`Store.OpenOptions.verify_bodies`).
    verify_bodies: bool = true,
    /// The cache this tier serves: the store's label must be it.
    cache_name: []const u8 = "",
    /// `cache_name` is the config's `.disk.name` (else the first store's
    /// label): for the refusal's wording.
    cache_name_given: bool = true,
    hooks: disk.store.Hooks = .{},
    /// A negative control: a store dropped for a full queue leaves the
    /// key's older entry in the store.
    keep_old_on_full: bool = false,
    /// Called as `promote` starts (tests).
    before_promote: ?disk.store.Hooks.Callback = null,
    /// A negative control: `promote` keeps a hit whatever changed since.
    skip_promote_check: bool = false,
    /// Tests: `stop` writes no checkpoint, as a crash would not.
    no_stop_checkpoint: bool = false,
    /// Hits whose body lies within this share of the log ahead of the
    /// writer (soon overwritten) are written again (0: never).
    rewrite_window_pct: u8 = 25,
    /// A negative control: a hit that queues a rewrite is returned as
    /// read from the store (which `promote` then refuses).
    rewrite_hit_as_seq: bool = false,
    /// A negative control: a freshen that cancels a pending write is still
    /// written as an update over the entry it took.
    update_over_canceled: bool = false,
    /// A negative control: `drop` queues no tombstone.
    no_tombstones: bool = false,
    /// A store another process holds (`error.InUse`) is waited for, not
    /// left out: for the cache process, whose burrows hold its stores'
    /// files (and their lock) until their sessions with the last cache
    /// process end.
    wait_in_use: bool = false,
    /// A negative control: tombstones wait behind the objects queued
    /// before them, and `awaitTombstone` does not wait.
    tombstones_last: bool = false,
    /// Tests: `stop` abandons whatever is still queued, as a process that
    /// dies does (else the writer finishes the queue first).
    abandon_on_stop: bool = false,
    /// A negative control: an update refers to the stored body whatever
    /// body the freshened object has.
    skip_body_check: bool = false,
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
    /// Hits written again, being near the oldest end of the log.
    rewrites: std.atomic.Value(u64) = .init(0),
    /// Of `written`: updates (metadata only).
    updates: std.atomic.Value(u64) = .init(0),
    /// Updates written whole instead: the body they referred to was gone
    /// or was not the object's.
    updates_whole: std.atomic.Value(u64) = .init(0),
    tombstones: std.atomic.Value(u64) = .init(0),
    /// Objects whose bodies another process wrote (`reserve`): space
    /// reserved, and of those, given up (never written, or not filed).
    reserved: std.atomic.Value(u64) = .init(0),
    reserved_unfiled: std.atomic.Value(u64) = .init(0),
};

/// Whom a reserved job (`DiskTier.reserve`) tells where its body goes.
pub const Owner = struct {
    ctx: *anyopaque,
    /// Called once, from the writer, or from `stop` for a job abandoned
    /// (or `reserve` never, when it refuses): `r` is where the body goes,
    /// the job then `ctx`'s until it calls `settle`; null, the job is gone
    /// and there is nothing to write. Must not call back into the tier.
    f: *const fn (ctx: *anyopaque, job: *Job, r: ?disk.store.Store.Reserved) void,
};

/// A write waiting, or being written.
pub const Job = struct {
    node: std.DoublyLinkedList.Node = .{},
    key: []u8,
    hash: KeyHash,
    kind: Kind = .object,
    /// The object (null for a tombstone).
    obj: ?*CacheObj,
    /// For an update: the key's entry whose body it keeps.
    base: ?disk.store.Entry = null,
    /// Set by a newer store of the key, or a drop: not filed.
    cancel: std.atomic.Value(bool) = .init(false),
    bytes: u64,
    /// A tombstone's number, in the order queued (`awaitTombstone`).
    ticket: u64 = 0,
    /// For `reserved`: the body another process holds, whom to tell where
    /// it goes, and, once told, the store's reservation.
    body_len: u64 = 0,
    body_crc: u32 = 0,
    owner: ?Owner = null,
    reservation: ?disk.store.Store.Reserved = null,

    pub const Kind = enum { object, update, tombstone, reserved };
};

/// What `cancelLocked` took away.
const Canceled = struct {
    job: bool = false,
    entry: ?disk.store.Entry = null,

    fn any(c: Canceled) bool {
        return c.job or c.entry != null;
    }
};

pub const DiskTier = struct {
    gpa: std.mem.Allocator,
    io: Io,
    store: Store,
    opts: Options,

    mutex: Io.Mutex = .init,
    cond: Io.Condition = .init,
    queue: std.DoublyLinkedList = .{},
    /// Tombstones, written before anything in `queue`.
    tombs: std.DoublyLinkedList = .{},
    queued_bytes: u64 = 0,
    /// Bytes of reserved jobs whose bodies are being written (`settle`
    /// not called yet): counted against `queue_bytes` with the queue's.
    open_bytes: u64 = 0,
    /// Tombstones queued, and the newest of them written (or failed).
    tombs_queued: u64 = 0,
    tombs_done: u64 = 0,
    /// Signaled as tombstones are written.
    tombs_cond: Io.Condition = .init,
    /// Each key's newest job, queued or being written.
    pending: std.AutoHashMapUnmanaged(KeyHash, *Job) = .empty,
    stopping: std.atomic.Value(bool) = .init(false),
    writer: ?Io.Future(void) = null,
    checkpointer: ?Io.Future(void) = null,
    /// Its writer and checkpoints stopped and a checkpoint written, the
    /// store still open for reads (`freeze`).
    frozen: bool = false,
    counters: Counters = .{},

    /// Opens the store at `path` (recovering it) and starts the writer
    /// and the checkpoints. A store labelled for another cache than
    /// `opts.cache_name` is refused (`error.WrongCache`), before its index
    /// is read.
    pub fn open(gpa: std.mem.Allocator, io: Io, path: []const u8, opts: Options) !*DiskTier {
        const sb = try disk.store.readSuperblock(io, Io.Dir.cwd(), path);
        if (!std.mem.eql(u8, sb.label(), opts.cache_name)) return error.WrongCache;
        // `start` closes the store if it fails.
        return start(gpa, io, try openStore(gpa, io, path, opts), opts);
    }

    /// Opens (and recovers) the store at `path` as a tier with `opts`
    /// would, without starting one: for a set, which may change its index
    /// before `start`.
    pub fn openStore(gpa: std.mem.Allocator, io: Io, path: []const u8, opts: Options) !Store {
        var waited_ms: u64 = 0;
        while (true) {
            return Store.open(gpa, io, Io.Dir.cwd(), path, .{ .hooks = opts.hooks, .verify_bodies = opts.verify_bodies }) catch |err| switch (err) {
                error.InUse => if (opts.wait_in_use) {
                    if (waited_ms % 5000 == 0) std.debug.print("burrow: disk '{s}': in use (by a burrow of the last cache process?); waiting for it\n", .{path});
                    try io.sleep(.fromMilliseconds(100), .awake);
                    waited_ms += 100;
                    continue;
                } else return err,
                else => return err,
            };
        }
    }

    /// Starts the writer and the checkpoints over `store` (opened), which
    /// the tier then owns, closing it on failure too.
    pub fn start(gpa: std.mem.Allocator, io: Io, store: Store, opts: Options) !*DiskTier {
        const t = gpa.create(DiskTier) catch |err| {
            var st = store;
            st.close();
            return err;
        };
        errdefer gpa.destroy(t);
        t.* = .{ .gpa = gpa, .io = io, .opts = opts, .store = store };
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
        if (!t.frozen) _ = t.quiesce(!t.opts.no_stop_checkpoint);
        t.pending.deinit(t.gpa);
        t.store.close();
        t.gpa.destroy(t);
    }

    /// Stops writing: what is queued is written first (a reservation not
    /// yet made is given up), then the writer and the checkpoints end,
    /// and a checkpoint is written if `checkpoint`. Whether it was.
    fn quiesce(t: *DiskTier, checkpoint: bool) bool {
        t.stopping.store(true, .release);
        {
            t.mutex.lockUncancelable(t.io);
            defer t.mutex.unlock(t.io);
            t.cond.broadcast(t.io);
        }
        if (t.writer) |*f| f.await(t.io);
        t.writer = null;
        if (t.checkpointer) |*f| f.await(t.io);
        t.checkpointer = null;
        if (!checkpoint) return true;
        t.store.checkpoint() catch |err| {
            _ = t.counters.checkpoint_errors.fetchAdd(1, .monotonic);
            std.debug.print("burrow: disk: checkpoint at shutdown: {s}\n", .{@errorName(err)});
            return false;
        };
        return true;
    }

    /// For a cache process handing its stores over (docs/shared-cache.md,
    /// "Upgrading the cache process"): stops writing, as `stop` does, and
    /// writes a checkpoint, but keeps the store open, to be read (finds,
    /// locates) until `stop`. Whether the checkpoint was written: if not,
    /// the stores must not be handed over.
    pub fn freeze(t: *DiskTier) bool {
        if (t.frozen) return true;
        t.frozen = true;
        return t.quiesce(true);
    }

    /// Queues `obj` (a whole object the memory cache kept) to be written
    /// under `key`. Never waits for the disk: a full queue drops it.
    pub fn keep(t: *DiskTier, key: []const u8, obj: *CacheObj) void {
        t.queueObject(key, obj, false);
    }

    /// As `keep`, for `obj` freshened (a 304's fields over the body the
    /// key had): written as an update referring to the body in the store,
    /// if it is still there.
    pub fn freshen(t: *DiskTier, key: []const u8, obj: *CacheObj) void {
        t.queueObject(key, obj, true);
    }

    /// As `keep`, for an object whose body (`body_len` bytes, CRC
    /// `body_crc`) another process holds and writes into the store itself
    /// (docs/shared-cache.md, "Writes through the store's pages"); `obj`
    /// carries the rest. When the writer comes to it, `owner.f` is told
    /// where the body goes, or that there is nothing to write. False if
    /// it was not queued (a full queue), `owner.f` then never called.
    pub fn reserve(t: *DiskTier, key: []const u8, obj: *CacheObj, body_len: u64, body_crc: u32, owner: Owner) bool {
        return t.queueJob(key, obj, .{ .reserved = .{ .len = body_len, .crc = body_crc, .owner = owner } });
    }

    /// Ends `job`'s reservation (once `Owner.f` was given one): `written`,
    /// its body is in the store, filed unless the key changed since;
    /// else given up, a hole in the log. Frees the job.
    pub fn settle(t: *DiskTier, job: *Job, written: bool) void {
        const r = job.reservation.?;
        const filed = if (written) t.store.commit(r.id, &job.cancel) catch false else blk: {
            t.store.settle(r.id);
            break :blk false;
        };
        _ = if (filed) t.counters.written.fetchAdd(1, .monotonic) else t.counters.reserved_unfiled.fetchAdd(1, .monotonic);
        {
            t.mutex.lockUncancelable(t.io);
            defer t.mutex.unlock(t.io);
            if (t.pending.get(job.hash) == job) _ = t.pending.remove(job.hash);
            t.open_bytes -= job.bytes;
        }
        t.freeJob(job);
    }

    /// Frees `job` (once `Owner.f` was given a reservation) without
    /// settling the store's reservation: for a cache process stopping,
    /// whose burrows may still write. The writer goes on passing its
    /// space, its final writes included.
    pub fn forget(t: *DiskTier, job: *Job) void {
        _ = t.counters.reserved_unfiled.fetchAdd(1, .monotonic);
        {
            t.mutex.lockUncancelable(t.io);
            defer t.mutex.unlock(t.io);
            if (t.pending.get(job.hash) == job) _ = t.pending.remove(job.hash);
            t.open_bytes -= job.bytes;
        }
        t.freeJob(job);
    }

    fn queueObject(t: *DiskTier, key: []const u8, obj: *CacheObj, freshened: bool) void {
        _ = t.queueJob(key, obj, if (freshened) .freshen else .keep);
    }

    const How = union(enum) {
        keep,
        freshen,
        reserved: struct { len: u64, crc: u32, owner: Owner },
    };

    fn queueJob(t: *DiskTier, key: []const u8, obj: *CacheObj, how: How) bool {
        const freshened = how == .freshen;
        const hash = disk.store.keyHash(key);
        const bytes = key.len + switch (how) {
            .reserved => |r| r.len,
            else => obj.body.len,
        };
        t.mutex.lockUncancelable(t.io);
        defer t.mutex.unlock(t.io);
        // What the store has for the key is out of date, full queue or not.
        const full = t.stopping.load(.acquire) or t.queued_bytes + t.open_bytes + bytes > t.opts.queue_bytes;
        const was: Canceled = if (!(full and t.opts.keep_old_on_full)) t.cancelLocked(hash, key) else .{};
        if (full) {
            _ = t.counters.dropped.fetchAdd(1, .monotonic);
            if (was.any()) _ = t.queueTombstone(hash, key);
            return false;
        }
        // An update needs the body in the store: the entry just taken. Not
        // if a write of the key was canceled: it may be on disk already,
        // and replay would file it, and refuse the update over another
        // body (the object is written whole instead).
        const base = if (freshened and (!was.job or t.opts.update_over_canceled)) was.entry else null;
        const job = t.gpa.create(Job) catch return t.dropOnOom(hash, key, was);
        job.* = .{
            .key = t.gpa.dupe(u8, key) catch {
                t.gpa.destroy(job);
                return t.dropOnOom(hash, key, was);
            },
            .hash = hash,
            .kind = if (how == .reserved) .reserved else if (base != null) .update else .object,
            .obj = obj.retain(),
            .base = base,
            .bytes = bytes,
        };
        if (how == .reserved) {
            job.body_len = how.reserved.len;
            job.body_crc = how.reserved.crc;
            job.owner = how.reserved.owner;
        }
        t.pending.put(t.gpa, hash, job) catch {
            job.obj.?.release();
            t.gpa.free(job.key);
            t.gpa.destroy(job);
            return t.dropOnOom(hash, key, was);
        };
        t.queue.append(&job.node);
        t.queued_bytes += bytes;
        _ = t.counters.queued.fetchAdd(1, .monotonic);
        t.cond.signal(t.io);
        return true;
    }

    fn dropOnOom(t: *DiskTier, hash: KeyHash, key: []const u8, was: Canceled) bool {
        _ = t.counters.dropped.fetchAdd(1, .monotonic);
        if (was.any()) _ = t.queueTombstone(hash, key);
        return false;
    }

    /// `key` is no longer cached: dropped from the store, any write of it
    /// still pending canceled, and a tombstone queued if the store may
    /// hold a record of it. Returns the tombstone's ticket (0: none) for
    /// `awaitTombstone`; the drop takes effect at once either way.
    pub fn drop(t: *DiskTier, key: []const u8) u64 {
        const hash = disk.store.keyHash(key);
        t.mutex.lockUncancelable(t.io);
        defer t.mutex.unlock(t.io);
        const was = t.cancelLocked(hash, key);
        _ = t.counters.removed.fetchAdd(1, .monotonic);
        if (was.any() and !t.opts.no_tombstones) return t.queueTombstone(hash, key);
        return 0;
    }

    /// Waits until the tombstone `ticket` (from `drop`) is written, or its
    /// write failed: from then, a crash does not bring the key back. Not
    /// from the writer (as a store hook), which would wait for itself.
    pub fn awaitTombstone(t: *DiskTier, ticket: u64) void {
        if (ticket == 0 or t.opts.tombstones_last) return;
        t.mutex.lockUncancelable(t.io);
        defer t.mutex.unlock(t.io);
        while (t.tombs_done < ticket) t.tombs_cond.waitUncancelable(t.io, &t.mutex);
    }

    /// Queues a tombstone for `key`, which the store no longer serves but
    /// replay could bring back: its entry (in the last checkpoint, or
    /// written since), or a canceled write that may be on disk. Queued
    /// whatever the queue holds (it is a block), ahead of the objects;
    /// not after `stop`, whose checkpoint records the key gone. Returns
    /// its ticket, or 0 if none was queued.
    fn queueTombstone(t: *DiskTier, hash: KeyHash, key: []const u8) u64 {
        if (t.stopping.load(.acquire)) return 0;
        const job = t.gpa.create(Job) catch {
            _ = t.counters.write_errors.fetchAdd(1, .monotonic);
            return 0;
        };
        job.* = .{
            .key = t.gpa.dupe(u8, key) catch {
                t.gpa.destroy(job);
                _ = t.counters.write_errors.fetchAdd(1, .monotonic);
                return 0;
            },
            .hash = hash,
            .kind = .tombstone,
            .obj = null,
            .bytes = 0,
            .ticket = t.tombs_queued + 1,
        };
        t.tombs_queued += 1;
        if (t.opts.tombstones_last) t.queue.append(&job.node) else t.tombs.append(&job.node);
        t.cond.signal(t.io);
        return job.ticket;
    }

    /// Cancels the key's pending job, then drops its entry: in that order,
    /// so a write being filed now is either not filed or dropped after.
    fn cancelLocked(t: *DiskTier, hash: KeyHash, key: []const u8) Canceled {
        var was: Canceled = .{};
        if (t.pending.fetchRemove(hash)) |kv| {
            kv.value.cancel.store(true, .release);
            _ = t.counters.canceled.fetchAdd(1, .monotonic);
            was.job = true;
        }
        was.entry = t.store.take(key);
        return was;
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
                // A body another process holds: nothing here to serve.
                if (job.kind == .reserved) {
                    _ = t.counters.misses.fetchAdd(1, .monotonic);
                    return null;
                }
                _ = t.counters.queued_hits.fetchAdd(1, .monotonic);
                return .{ .obj = job.obj.?.retain(), .from = .{ .job = job } };
            }
        }
        const hit = t.read(key) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => {
                _ = t.counters.read_failures.fetchAdd(1, .monotonic);
                _ = t.counters.misses.fetchAdd(1, .monotonic);
                std.debug.print("burrow: disk: reading {s}: {s}\n", .{ key, @errorName(err) });
                return null;
            },
        } orelse return null;
        return t.rewriteIfOld(key, hash, hit);
    }

    /// A hit whose body is about to be overwritten (the oldest part of the
    /// log) is queued to be written again, as `keep` would but leaving
    /// the entry in place until the new record is filed; skipped when the
    /// queue is half full or the key changed since it was read. Returned
    /// as a queue hit then, so `promote` takes it.
    fn rewriteIfOld(t: *DiskTier, key: []const u8, hash: KeyHash, hit: Hit) Hit {
        if (t.opts.rewrite_window_pct == 0) return hit;
        t.mutex.lockUncancelable(t.io);
        defer t.mutex.unlock(t.io);
        const job = t.queueRewrite(key, hash, hit.from.seq, hit.obj) orelse return hit;
        if (t.opts.rewrite_hit_as_seq) return hit;
        return .{ .obj = hit.obj, .from = .{ .job = job } };
    }

    /// Under `mutex`: queues `obj`, `key`'s record `seq`, to be written
    /// again if it is about to be overwritten, the queue under half full
    /// and the key unchanged.
    fn queueRewrite(t: *DiskTier, key: []const u8, hash: KeyHash, seq: u64, obj: *CacheObj) ?*Job {
        if (!t.wouldRewrite(key, hash, seq, obj.body.len)) return null;
        const bytes = obj.body.len + key.len;
        const job = t.gpa.create(Job) catch return null;
        job.* = .{
            .key = t.gpa.dupe(u8, key) catch {
                t.gpa.destroy(job);
                return null;
            },
            .hash = hash,
            .obj = obj.retain(),
            .bytes = bytes,
        };
        t.pending.put(t.gpa, hash, job) catch {
            obj.release();
            t.gpa.free(job.key);
            t.gpa.destroy(job);
            return null;
        };
        t.queue.append(&job.node);
        t.queued_bytes += bytes;
        _ = t.counters.rewrites.fetchAdd(1, .monotonic);
        t.cond.signal(t.io);
        return job;
    }

    /// Under `mutex`: whether `key`'s record `seq`, a body of `body_len`,
    /// would be rewritten.
    fn wouldRewrite(t: *DiskTier, key: []const u8, hash: KeyHash, seq: u64, body_len: usize) bool {
        if (t.opts.rewrite_window_pct == 0) return false;
        const window = t.store.sb.logLen() / 100 * t.opts.rewrite_window_pct;
        if (t.stopping.load(.acquire) or t.queued_bytes + body_len + key.len > t.opts.queue_bytes / 2) return false;
        return t.pending.get(hash) == null and t.store.nearEviction(key, seq, window);
    }

    /// Where `key`'s object is, for a reader in another process
    /// (docs/shared-cache.md): the object itself while it waits in the
    /// queue, else its entry, and whether, once read, it should be
    /// written again (`rewrite`). Counted as `find` counts, a hit when
    /// located (a read that then fails is the reader's to count).
    pub const Located = union(enum) {
        queued: *CacheObj,
        record: struct { entry: disk.store.Entry, rewrite: bool },
    };

    pub fn locate(t: *DiskTier, key: []const u8) ?Located {
        const hash = disk.store.keyHash(key);
        t.mutex.lockUncancelable(t.io);
        defer t.mutex.unlock(t.io);
        if (t.pending.get(hash)) |job| {
            if (job.kind == .reserved) {
                _ = t.counters.misses.fetchAdd(1, .monotonic);
                return null;
            }
            _ = t.counters.queued_hits.fetchAdd(1, .monotonic);
            return .{ .queued = job.obj.?.retain() };
        }
        const e = t.store.entryOf(key) orelse {
            _ = t.counters.misses.fetchAdd(1, .monotonic);
            return null;
        };
        _ = t.counters.hits.fetchAdd(1, .monotonic);
        // The body's length is not known here: the record's stands for it.
        return .{ .record = .{ .entry = e, .rewrite = t.wouldRewrite(key, hash, e.seq, @intCast(e.len)) } };
    }

    /// A located record's object, read by another process: queued to be
    /// written again if `seq` is still the key's and about to be
    /// overwritten (`rewriteIfOld`).
    pub fn rewrite(t: *DiskTier, key: []const u8, seq: u64, obj: *CacheObj) void {
        t.mutex.lockUncancelable(t.io);
        defer t.mutex.unlock(t.io);
        _ = t.queueRewrite(key, disk.store.keyHash(key), seq, obj);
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
        const obj = readObject(t.gpa, t.store.bodyReader(f), f, t.opts.max_body) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            error.Unreadable => return t.readFailed(),
            else => |e| return e,
        };
        const seq = f.seq;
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
        /// The longest a checkpoint held the index lock at once (what a
        /// lookup can wait for one), in microseconds.
        checkpoint_longest_hold_us: u64,
        removed: u64,
        rewrites: u64,
        updates: u64,
        updates_whole: u64,
        tombstones: u64,
        reserved: u64,
        reserved_unfiled: u64,
        /// Bytes of reserved bodies being written, and times the writer
        /// came round to one still open and passed it.
        open_bytes: u64,
        reservations_lapped: u64,
        /// What opening the store found.
        recovery: disk.store.Recovery,
    };

    /// Objects and tombstones queued or being written: 0 when everything
    /// asked of the tier is on disk (a retiring burrow's idle).
    pub fn unwritten(t: *DiskTier) u64 {
        t.mutex.lockUncancelable(t.io);
        defer t.mutex.unlock(t.io);
        var n: u64 = t.pending.count();
        if (n == 0 and (t.queue.first != null or t.tombs.first != null)) n = 1;
        return n;
    }

    pub fn stats(t: *DiskTier) Stats {
        const queued_bytes, const open_bytes = blk: {
            t.mutex.lockUncancelable(t.io);
            defer t.mutex.unlock(t.io);
            break :blk .{ t.queued_bytes, t.open_bytes };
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
            .checkpoint_longest_hold_us = t.store.ckpt_longest_hold_us.load(.monotonic),
            .removed = c.removed.load(.monotonic),
            .rewrites = c.rewrites.load(.monotonic),
            .updates = c.updates.load(.monotonic),
            .updates_whole = c.updates_whole.load(.monotonic),
            .tombstones = c.tombstones.load(.monotonic),
            .reserved = c.reserved.load(.monotonic),
            .reserved_unfiled = c.reserved_unfiled.load(.monotonic),
            .open_bytes = open_bytes,
            .reservations_lapped = t.store.lapped_reservations.load(.monotonic),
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
                while (t.tombs.first == null and t.queue.first == null and !t.stopping.load(.acquire)) t.cond.waitUncancelable(t.io, &t.mutex);
                if (t.stopping.load(.acquire) and t.opts.abandon_on_stop) return t.abandonLocked();
                const node = t.tombs.popFirst() orelse t.queue.popFirst() orelse return;
                const job: *Job = @alignCast(@fieldParentPtr("node", node));
                t.queued_bytes -= job.bytes;
                break :blk job;
            };
            // A reservation made is its owner's from here (`settle`).
            if (!job.cancel.load(.acquire) and t.write(job)) continue;
            {
                t.mutex.lockUncancelable(t.io);
                defer t.mutex.unlock(t.io);
                if (t.pending.get(job.hash) == job) _ = t.pending.remove(job.hash);
                if (job.kind == .tombstone) {
                    t.tombs_done = @max(t.tombs_done, job.ticket);
                    t.tombs_cond.broadcast(t.io);
                }
            }
            if (job.owner) |o| o.f(o.ctx, job, null);
            t.freeJob(job);
        }
    }

    fn freeJob(t: *DiskTier, job: *Job) void {
        if (job.obj) |o| o.release();
        t.gpa.free(job.key);
        t.gpa.destroy(job);
    }

    /// For `abandon_on_stop`: frees what is queued unwritten, and releases
    /// anyone waiting on a tombstone.
    fn abandonLocked(t: *DiskTier) void {
        for ([_]*std.DoublyLinkedList{ &t.tombs, &t.queue }) |list| while (list.popFirst()) |node| {
            const job: *Job = @alignCast(@fieldParentPtr("node", node));
            t.queued_bytes -= job.bytes;
            if (t.pending.get(job.hash) == job) _ = t.pending.remove(job.hash);
            if (job.owner) |o| o.f(o.ctx, job, null);
            t.freeJob(job);
        };
        t.tombs_done = t.tombs_queued;
        t.tombs_cond.broadcast(t.io);
    }

    /// Writes `job`. True only for a reservation made, which its owner
    /// was told of and now has.
    fn write(t: *DiskTier, job: *Job) bool {
        if (job.kind == .tombstone) {
            _ = t.store.putTombstone(job.key) catch |err| {
                _ = t.counters.write_errors.fetchAdd(1, .monotonic);
                std.debug.print("burrow: disk: writing a tombstone for {s}: {s}\n", .{ job.key, @errorName(err) });
                return false;
            };
            _ = t.counters.tombstones.fetchAdd(1, .monotonic);
            return false;
        }
        var arena_state: std.heap.ArenaAllocator = .init(t.gpa);
        defer arena_state.deinit();
        const obj = job.obj.?;
        const req = diskRequestFields(arena_state.allocator(), obj.req_fields, obj.resp_fields) catch {
            _ = t.counters.write_errors.fetchAdd(1, .monotonic);
            return false;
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
        if (job.kind == .reserved) {
            // Not once stopping: no one would write the body.
            if (t.stopping.load(.acquire)) return false;
            const r = t.store.reserve(job.key, meta, job.body_len, job.body_crc) catch |err| {
                _ = t.counters.write_errors.fetchAdd(1, .monotonic);
                std.debug.print("burrow: disk: reserving for {s}: {s}\n", .{ job.key, @errorName(err) });
                return false;
            };
            job.reservation = r;
            {
                t.mutex.lockUncancelable(t.io);
                defer t.mutex.unlock(t.io);
                t.open_bytes += job.bytes;
            }
            _ = t.counters.reserved.fetchAdd(1, .monotonic);
            const o = job.owner.?;
            o.f(o.ctx, job, r);
            return true;
        }
        if (job.kind == .update) update: {
            // The body the update refers to must still be the key's, and
            // the object's (else written whole).
            const ref = (t.store.refOf(job.key, job.base.?) catch null) orelse break :update;
            if (!t.opts.skip_body_check and (ref.len != obj.body.len or ref.crc != disk.format.Crc.hash(obj.body))) break :update;
            const filed = t.store.putUpdate(job.key, meta, ref, &job.cancel) catch |err| {
                _ = t.counters.write_errors.fetchAdd(1, .monotonic);
                std.debug.print("burrow: disk: updating {s}: {s}\n", .{ job.key, @errorName(err) });
                return false;
            };
            if (filed != null) {
                _ = t.counters.written.fetchAdd(1, .monotonic);
                _ = t.counters.updates.fetchAdd(1, .monotonic);
            }
            return false;
        }
        if (job.kind == .update) _ = t.counters.updates_whole.fetchAdd(1, .monotonic);
        const filed = t.store.putUnless(job.key, meta, obj.body, &job.cancel) catch |err| {
            _ = t.counters.write_errors.fetchAdd(1, .monotonic);
            std.debug.print("burrow: disk: writing {s}: {s}\n", .{ job.key, @errorName(err) });
            return false;
        };
        if (filed != null) _ = t.counters.written.fetchAdd(1, .monotonic);
        return false;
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
/// The object of a found record, its body read into it through `r` (and
/// checked, as `r` checks it). Unreadable: overwritten while read,
/// damaged, short, or past `max_body`.
pub fn readObject(gpa: std.mem.Allocator, r_in: disk.store.BodyReader, f: disk.store.View.Found, max_body: u64) (error{ OutOfMemory, Unreadable } || Io.File.ReadPositionalError)!*CacheObj {
    if (f.body_len > max_body) return error.Unreadable;
    var r = r_in;
    const m = f.meta;
    // The body is read into the object itself: no copy after.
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
    }, @intCast(f.body_len));
    const obj = made.obj;
    errdefer obj.release();
    const body = made.body;
    var n: usize = 0;
    while (n < body.len) {
        const got = r.read(body[n..]) catch |err| switch (err) {
            error.Overwritten, error.BodyCorrupt, error.Truncated => return error.Unreadable,
            else => |e| return e,
        };
        if (got == 0) return error.Unreadable;
        n += got;
    }
    // An empty body's CRC is checked by no read.
    if (body.len == 0 and r.view.verify_bodies and f.body_crc != disk.format.Crc.hash("")) return error.Unreadable;
    return obj;
}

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

test "a store is opened only for the cache its label names" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const io = testing.io;
    const sb = try disk.store.formatStore(io, tmp.dir, "media", 4 << 20, .{ .avg_object_bytes = 4096, .label = "media" });
    const set = sb.set_id;
    // Another store joins its set: a new store id, the same set.
    const other = try disk.store.formatStore(io, tmp.dir, "media2", 4 << 20, .{ .avg_object_bytes = 4096, .label = "media", .set_id = set });
    try testing.expectEqual(set, other.set_id);
    try testing.expect(!std.mem.eql(u8, &sb.store_id, &other.store_id));
    const dir = try tmp.dir.realPathFileAlloc(io, ".", testing.allocator);
    defer testing.allocator.free(dir);
    const path = try std.fs.path.join(testing.allocator, &.{ dir, "media" });
    defer testing.allocator.free(path);
    try testing.expectError(error.WrongCache, DiskTier.open(testing.allocator, io, path, .{}));
    try testing.expectError(error.WrongCache, DiskTier.open(testing.allocator, io, path, .{ .cache_name = "video" }));
    const t = try DiskTier.open(testing.allocator, io, path, .{ .cache_name = "media", .checkpoint_interval_s = 0 });
    defer t.stop();
    try testing.expectEqualStrings("media", t.store.sb.label());
    try testing.expectEqual(set, t.store.sb.set_id);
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
    t.awaitTombstone(t.drop("GET:http://n"));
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
            a.t.awaitTombstone(a.t.drop("GET:http://p"));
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

test "a drop lasts through a crash: its tombstone is replayed" {
    for ([_]bool{ false, true }) |control| {
        var tt = try TestTier.init();
        defer tt.deinit();
        const crash: Options = .{ .checkpoint_interval_s = 0, .no_stop_checkpoint = true, .no_tombstones = control };
        {
            const t = try tt.open(crash);
            defer t.stop();
            const o = try testObj("invalidated", 200);
            defer o.release();
            t.keep("GET:http://d", o);
            const k = try testObj("kept", 200);
            defer k.release();
            t.keep("GET:http://k", k);
            try waitWritten(t, 2);
            // In the checkpoint, so replay alone does not bring it back.
            try t.store.checkpoint();
            t.awaitTombstone(t.drop("GET:http://d"));
            // A drop of a key the store never had writes nothing.
            try testing.expectEqual(0, t.drop("GET:http://never"));
        }
        const t = try tt.open(.{ .checkpoint_interval_s = 0 });
        defer t.stop();
        const got = try t.lookup("GET:http://d");
        defer if (got) |o| o.release();
        // Negative control: without the tombstone the invalidated object
        // is served again.
        try testing.expectEqual(control, got != null);
        const kept = (try t.lookup("GET:http://k")).?;
        kept.release();
        if (!control) try testing.expectEqual(1, t.store.recovery.replayed);
    }
}

/// Holds the writer after its next record is written, until opened.
const Gate = struct {
    held: std.atomic.Value(bool) = .init(false),
    open: std.atomic.Value(bool) = .init(false),

    fn hook(ctx: *anyopaque) void {
        const g: *Gate = @ptrCast(@alignCast(ctx));
        g.held.store(true, .release);
        while (!g.open.load(.acquire)) testing.io.sleep(.fromMilliseconds(1), .awake) catch {};
    }
};

fn dropAndWait(t: *DiskTier, key: []const u8, done: *std.atomic.Value(bool)) void {
    t.awaitTombstone(t.drop(key));
    done.store(true, .release);
}

test "unwritten: what is queued or being written, then 0" {
    var tt = try TestTier.init();
    defer tt.deinit();
    const t = try tt.open(.{ .checkpoint_interval_s = 0 });
    defer t.stop();
    try testing.expectEqual(0, t.unwritten());
    var gate: Gate = .{};
    t.store.hooks.after_write = .{ .ctx = &gate, .f = Gate.hook };
    errdefer gate.open.store(true, .release);
    const x = try testObj("x", 200);
    defer x.release();
    t.keep("GET:http://x0", x);
    for (0..400) |_| {
        if (gate.held.load(.acquire)) break;
        try testing.io.sleep(.fromMilliseconds(5), .awake);
    }
    try testing.expect(gate.held.load(.acquire));
    // x0 written but its writer not done with it; x1 queued; a tombstone.
    try testing.expect(t.unwritten() >= 1);
    t.keep("GET:http://x1", x);
    _ = t.drop("GET:http://x2");
    try testing.expect(t.unwritten() >= 2);
    gate.open.store(true, .release);
    for (0..400) |_| {
        if (t.unwritten() == 0) break;
        try testing.io.sleep(.fromMilliseconds(5), .awake);
    }
    try testing.expectEqual(0, t.unwritten());
}

test "a drop, once answered, outlasts a crash that loses the queue" {
    for ([_]bool{ false, true }) |control| {
        var tt = try TestTier.init();
        defer tt.deinit();
        {
            const t = try tt.open(.{
                .checkpoint_interval_s = 0,
                .no_stop_checkpoint = true,
                .abandon_on_stop = true,
                .tombstones_last = control,
            });
            defer t.stop();
            const d = try testObj("invalidated", 200);
            defer d.release();
            t.keep("GET:http://d", d);
            try waitWritten(t, 1);
            // In the checkpoint, so replay alone does not bring it back.
            try t.store.checkpoint();
            // The writer is held after writing x0, with x1 and x2 queued.
            var gate: Gate = .{};
            t.store.hooks.after_write = .{ .ctx = &gate, .f = Gate.hook };
            // A failed check lets the writer go, or `stop` waits for it.
            errdefer gate.open.store(true, .release);
            const body: [1000]u8 = @splat('x');
            const x = try testObj(&body, 200);
            defer x.release();
            t.keep("GET:http://x0", x);
            for (0..400) |_| {
                if (gate.held.load(.acquire)) break;
                try testing.io.sleep(.fromMilliseconds(5), .awake);
            }
            try testing.expect(gate.held.load(.acquire));
            t.keep("GET:http://x1", x);
            t.keep("GET:http://x2", x);
            var done: std.atomic.Value(bool) = .init(false);
            var f = try testing.io.concurrent(dropAndWait, .{ t, "GET:http://d", &done });
            errdefer {
                gate.open.store(true, .release);
                f.await(testing.io);
            }
            try testing.io.sleep(.fromMilliseconds(20), .awake);
            if (done.load(.acquire)) {
                // Answered with its tombstone unwritten (only the control
                // is): the process dies here.
                try testing.expect(control);
                t.stopping.store(true, .release);
            }
            gate.open.store(true, .release);
            f.await(testing.io);
            // stop abandons the queue: a crash.
        }
        const t = try tt.open(.{ .checkpoint_interval_s = 0 });
        defer t.stop();
        const got = try t.lookup("GET:http://d");
        defer if (got) |o| o.release();
        // Negative control: the tombstone queued behind x1 and x2, and the
        // drop answered before it was written: the object comes back.
        try testing.expectEqual(control, got != null);
    }
}

test "a freshened object is written as an update over the stored body" {
    for ([_]bool{ false, true }) |control| {
        var tt = try TestTier.init();
        defer tt.deinit();
        const opts: Options = .{ .checkpoint_interval_s = 0, .no_stop_checkpoint = true, .skip_body_check = control };
        {
            const t = try tt.open(opts);
            defer t.stop();
            const v1 = try testObj("the body", 200);
            defer v1.release();
            t.keep("GET:http://f", v1);
            try waitWritten(t, 1);
            const head = t.store.head;
            // Freshened: new fields, the same body.
            const v2 = try testObj("the body", 299);
            defer v2.release();
            t.freshen("GET:http://f", v2);
            try waitWritten(t, 2);
            try testing.expectEqual(1, t.counters.updates.load(.monotonic));
            // One block, not the body again.
            try testing.expectEqual(head + disk.format.block, t.store.head);
            // A freshened object whose body is not the stored one (as the
            // handler never makes, but the check stands).
            const g1 = try testObj("old body", 200);
            defer g1.release();
            t.keep("GET:http://g", g1);
            try waitWritten(t, 3);
            const g2 = try testObj("new body", 200);
            defer g2.release();
            t.freshen("GET:http://g", g2);
            try waitWritten(t, 4);
        }
        // After a crash: replayed, the update and its body.
        const t = try tt.open(.{ .checkpoint_interval_s = 0 });
        defer t.stop();
        const f = (try t.lookup("GET:http://f")).?;
        defer f.release();
        try testing.expectEqual(299, f.code);
        try testing.expectEqualStrings("the body", f.body);
        const g = (try t.lookup("GET:http://g")).?;
        defer g.release();
        // Negative control: without the body check the update serves the
        // old body under the new fields.
        try testing.expectEqualStrings(if (control) "old body" else "new body", g.body);
    }
}

/// Keeps filler objects until `key`'s record (seq `seq`) is within the
/// rewrite window ahead of the writer. Returns how many are written.
fn fillUntilNear(t: *DiskTier, key: []const u8, seq: u64, written: u64) !u64 {
    const filler: [32 * 1024]u8 = @splat('f');
    const o = try testObj(&filler, 200);
    defer o.release();
    const window = t.store.sb.logLen() / 100 * 25;
    var n = written;
    var i: usize = 0;
    while (!t.store.nearEviction(key, seq, window)) : (i += 1) {
        if (i > 1000) return error.NeverNear;
        var key_buf: [32]u8 = undefined;
        t.keep(try std.fmt.bufPrint(&key_buf, "GET:http://fill/{d}", .{i}), o);
        n += 1;
        try waitWritten(t, n);
    }
    return n;
}

/// Keeps filler objects until the record `seq` is overwritten.
fn fillPast(t: *DiskTier, seq: u64, written: u64) !void {
    const filler: [32 * 1024]u8 = @splat('g');
    const o = try testObj(&filler, 200);
    defer o.release();
    var n = written;
    var i: usize = 0;
    while (t.store.oldest_live.load(.acquire) <= seq) : (i += 1) {
        if (i > 1000) return error.NeverPast;
        var key_buf: [32]u8 = undefined;
        t.keep(try std.fmt.bufPrint(&key_buf, "GET:http://past/{d}", .{i}), o);
        n += 1;
        try waitWritten(t, n);
    }
}

test "a hit about to be overwritten is written again" {
    for ([_]bool{ false, true }) |control| {
        var tt = try TestTier.init();
        defer tt.deinit();
        const t = try tt.open(.{ .checkpoint_interval_s = 0, .rewrite_window_pct = if (control) 0 else 25 });
        defer t.stop();
        const a = try testObj("hot object", 200);
        defer a.release();
        t.keep("GET:http://hot", a);
        try waitWritten(t, 1);
        const seq = t.store.entrySeq("GET:http://hot").?;
        var n = try fillUntilNear(t, "GET:http://hot", seq, 1);
        // In the oldest quarter: rewritten (with the window at 0, not).
        const hit = (try t.find("GET:http://hot")).?;
        hit.obj.release();
        try testing.expectEqual(@as(u64, if (control) 0 else 1), t.counters.rewrites.load(.monotonic));
        if (!control) {
            n += 1;
            try waitWritten(t, n);
        }
        try fillPast(t, seq, n);
        const got = try t.lookup("GET:http://hot");
        defer if (got) |o| o.release();
        // Negative control: never rewritten, it was overwritten.
        try testing.expectEqual(control, got == null);
        if (got) |o| try testing.expectEqualStrings("hot object", o.body);
    }
}

test "a hit that queues a rewrite is promoted to memory" {
    for ([_]bool{ false, true }) |control| {
        var tt = try TestTier.init();
        defer tt.deinit();
        var mem: MemCache = .init(testing.allocator, testing.io, 1 << 20);
        defer mem.deinit();
        const t = try tt.open(.{ .checkpoint_interval_s = 0, .rewrite_hit_as_seq = control });
        defer t.stop();
        const a = try testObj("hot object", 200);
        defer a.release();
        t.keep("GET:http://hot", a);
        try waitWritten(t, 1);
        const seq = t.store.entrySeq("GET:http://hot").?;
        _ = try fillUntilNear(t, "GET:http://hot", seq, 1);
        const hit = (try t.find("GET:http://hot")).?;
        defer hit.obj.release();
        try testing.expectEqual(1, t.counters.rewrites.load(.monotonic));
        t.promote("GET:http://hot", hit, &mem);
        const in_mem = mem.get("GET:http://hot");
        defer if (in_mem) |o| o.release();
        // Negative control: returned as read from the store, the hit is
        // refused (the key has a pending write).
        try testing.expectEqual(control, in_mem == null);
    }
}

/// While a rewrite's record is on disk but not yet filed: a freshen of
/// the key, or a drop.
const DuringRewrite = struct {
    t: *DiskTier,
    obj: ?*CacheObj,
    fired: bool = false,

    fn hook(ctx: *anyopaque) void {
        const d: *DuringRewrite = @ptrCast(@alignCast(ctx));
        if (d.fired) return;
        d.fired = true;
        if (d.obj) |o| d.t.freshen("GET:http://hot", o) else _ = d.t.drop("GET:http://hot"); // the writer: no waiting
    }
};

test "a freshen or a drop during a rewrite lasts through a crash" {
    for ([_]bool{ false, true }) |freshen| {
        for ([_]bool{ false, true }) |control| {
            var tt = try TestTier.init();
            defer tt.deinit();
            const v2 = try testObj("hot object", 299);
            defer v2.release();
            {
                const t = try tt.open(.{
                    .checkpoint_interval_s = 0,
                    .no_stop_checkpoint = true,
                    .update_over_canceled = freshen and control,
                    .no_tombstones = !freshen and control,
                });
                defer t.stop();
                const a = try testObj("hot object", 200);
                defer a.release();
                t.keep("GET:http://hot", a);
                try waitWritten(t, 1);
                const seq = t.store.entrySeq("GET:http://hot").?;
                const n = try fillUntilNear(t, "GET:http://hot", seq, 1);
                var during: DuringRewrite = .{ .t = t, .obj = if (freshen) v2 else null };
                t.store.hooks.after_write = .{ .ctx = &during, .f = DuringRewrite.hook };
                const hit = (try t.find("GET:http://hot")).?;
                hit.obj.release();
                try testing.expectEqual(1, t.counters.rewrites.load(.monotonic));
                // The rewrite is canceled; a freshen's write follows.
                if (freshen) try waitWritten(t, n + 1) else {
                    for (0..400) |_| {
                        if (t.counters.tombstones.load(.acquire) >= 1 or (control and during.fired)) break;
                        try testing.io.sleep(.fromMilliseconds(5), .awake);
                    }
                    try testing.io.sleep(.fromMilliseconds(20), .awake);
                }
                try testing.expect(during.fired);
            }
            // A crash (no checkpoint at stop): replay files the rewrite's
            // record, which was written.
            const t = try tt.open(.{ .checkpoint_interval_s = 0 });
            defer t.stop();
            const got = try t.lookup("GET:http://hot");
            defer if (got) |o| o.release();
            if (freshen) {
                // Negative control: the update over the canceled rewrite's
                // base is refused by replay; the old fields come back.
                try testing.expectEqual(@as(u16, if (control) 200 else 299), got.?.code);
            } else {
                // Negative control: without a tombstone the dropped key is
                // back.
                try testing.expectEqual(control, got != null);
            }
        }
    }
}

const TestOwner = struct {
    /// 0: not told yet; 1: a reservation; 2: nothing to write.
    got: std.atomic.Value(u8) = .init(0),
    job: ?*Job = null,
    r: disk.store.Store.Reserved = undefined,

    fn f(ctx: *anyopaque, job: *Job, r: ?disk.store.Store.Reserved) void {
        const o: *TestOwner = @ptrCast(@alignCast(ctx));
        if (r) |x| {
            o.job = job;
            o.r = x;
            o.got.store(1, .release);
        } else o.got.store(2, .release);
    }

    fn owner(o: *TestOwner) Owner {
        return .{ .ctx = o, .f = f };
    }

    fn wait(o: *TestOwner) !u8 {
        for (0..400) |_| {
            const g = o.got.load(.acquire);
            if (g != 0) return g;
            try testing.io.sleep(.fromMilliseconds(5), .awake);
        }
        return error.NeverTold;
    }
};

test "reserved: a body written by another process is found once settled; dropped meanwhile, it is not filed and the tombstone is written" {
    const io = testing.io;
    var tt = try TestTier.init();
    defer tt.deinit();
    const t = try tt.open(.{ .checkpoint_interval_s = 0 });
    defer t.stop();
    const other = try Io.Dir.cwd().openFile(io, tt.path, .{ .mode = .read_write });
    defer other.close(io);
    const body = "written by another process";
    const crc = disk.format.Crc.hash(body);
    const meta_only = try testObj("", 200);
    defer meta_only.release();

    var a: TestOwner = .{};
    try testing.expect(t.reserve("GET http://r/a", meta_only, body.len, crc, a.owner()));
    try testing.expectEqual(1, try a.wait());
    // Its body is not here: a miss until it is settled.
    try testing.expectEqual(null, try t.find("GET http://r/a"));
    try other.writePositionalAll(io, body, a.r.body_at);
    t.settle(a.job.?, true);
    const hit = (try t.find("GET http://r/a")).?;
    defer hit.obj.release();
    try testing.expectEqualStrings(body, hit.obj.body);
    try testing.expectEqual(203 - 3, hit.obj.code);

    // Dropped while its body is written: never filed, and the drop's
    // tombstone is written (replay would file the whole record).
    var b: TestOwner = .{};
    try testing.expect(t.reserve("GET http://r/b", meta_only, body.len, crc, b.owner()));
    try testing.expectEqual(1, try b.wait());
    const ticket = t.drop("GET http://r/b");
    try testing.expect(ticket != 0);
    try other.writePositionalAll(io, body, b.r.body_at);
    t.settle(b.job.?, true);
    try testing.expectEqual(null, try t.find("GET http://r/b"));
    t.awaitTombstone(ticket);
    try testing.expectEqual(1, t.counters.reserved_unfiled.load(.monotonic));
    try testing.expectEqual(0, t.stats().open_bytes);
}
