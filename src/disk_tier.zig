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
//! An object too large for memory is written as it arrives, in fragments
//! (`Stream`), and a hit on one is not read whole: it is sent from the
//! store a fragment at a time (`OnDisk`; docs/index-size.md, step 7C).
//!
//! A sliced object (docs/slicing.md) is a head and blocks: each block a
//! stream of its own (`beginBlock`), in the store its key goes to
//! (`DiskSet.Slicer`), and the head, written last, an object with no
//! body whose `sliced` gives its shape (`Sliced`).
//!
//! Locks: `mutex` (the queue and `pending`), then the store's own.

const std = @import("std");
const storm = @import("storm.zig");
const cast = @import("cast").cast;
const Io = std.Io;
const http = @import("http.zig");
const Field = http.Field;
const cacheobj = @import("cacheobj.zig");
const CacheObj = cacheobj.CacheObj;
const disk = @import("disk/disk.zig");
const Store = disk.Store;
const KeyHash = disk.store.KeyHash;

/// Bodies up to this size are read whole whatever is held already: sending
/// one in pieces takes a buffer as large.
pub const pieces_min_bytes = 64 * 1024;

pub const Options = struct {
    /// The Io a set's stores are opened on, each on a thread of its own
    /// (`DiskSet.open`): one that any thread may call (std's threaded Io),
    /// so that an open's seconds of work leave the threads serving
    /// connections alone. Null: the Io the set is opened with, which then
    /// must be such an Io too.
    open_io: ?Io = null,
    /// Threads a set's opens may use in all, beside their own, for
    /// reading checkpoints and building indexes: shared out among the
    /// stores (`DiskSet.open`; each at most `disk.store.max_open_threads`).
    /// 1: each store's open on its own thread alone.
    open_threads: u16 = 1,
    /// Bytes of objects waiting to be written; past it, a store waits
    /// for room (`queue_wait_ms`), then is dropped (and counted).
    queue_bytes: u64 = 256 * 1024 * 1024,
    /// How long a write may wait for room in the queue (a stream's piece,
    /// or a whole object) before it is dropped, a stream cut short (0:
    /// not at all). Waiting holds the fill back, and so the parent (TCP's
    /// flow control) and the clients it feeds, to the drive's speed: a
    /// cache that loses what it fetched fetches it again. The limit is for
    /// a drive that stopped, not one that is slow.
    queue_wait_ms: u32 = 30_000,
    /// A negative control: a write waiting for room is not told of a
    /// newer write or drop of its key meanwhile, and so may queue after
    /// it (an older version over a newer one).
    unordered_waits: bool = false,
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
    /// A negative control: `promote` matches a hit answered from the queue
    /// to the key's pending job by its address, not its number (a newer
    /// job may have a finished one's address).
    promote_by_address: bool = false,
    /// Tests: `stop` writes no checkpoint, as a crash would not.
    no_stop_checkpoint: bool = false,
    /// Hits whose body lies within this share of the log ahead of the
    /// writer (soon overwritten) are written again (0: never).
    rewrite_window_pct: u8 = 25,
    /// A negative control: objects served from memory are written again
    /// however little else is written.
    unpaid_renewals: bool = false,
    /// Tests (the control of tools/check-slice.sh's eviction section): a
    /// sliced object's head and blocks are not written again near
    /// eviction.
    no_slice_rewrite: bool = false,
    /// A negative control: a hit that queues a rewrite is returned as
    /// read from the store (which `promote` then refuses).
    rewrite_hit_as_read: bool = false,
    /// A negative control: a freshen that cancels a pending write is still
    /// written as an update over the entry it took.
    update_over_canceled: bool = false,
    /// A negative control: `drop` queues no tombstone, nor a stream cut
    /// short that took an older object's place.
    no_tombstones: bool = false,
    /// A negative control: tombstones wait behind the objects queued
    /// before them, and `awaitTombstone` does not wait.
    tombstones_last: bool = false,
    /// Tests: `stop` abandons whatever is still queued, as a process that
    /// dies does (else the writer finishes the queue first).
    abandon_on_stop: bool = false,
    /// A negative control: an update refers to the stored body whatever
    /// body the freshened object has.
    skip_body_check: bool = false,
    /// The largest object written as it arrives, in fragments
    /// (docs/index-size.md, step 7B; `beginStream`): one too large for
    /// memory. 0: none. Never more than half the store's log.
    max_streamed_bytes: u64 = 0,
    /// A stream's bytes are queued, and written, this many at a time: a
    /// fragment each.
    stream_piece_bytes: usize = 1 << 20,
    /// A negative control: a stream begun while another of the key is
    /// being written cancels it (else the first one is kept).
    stream_replaces: bool = false,
    /// A negative control: streams may fill the whole queue (else half,
    /// so that they never keep whole objects out).
    stream_whole_queue: bool = false,
    /// A negative control: a newer write or a drop of a key leaves its
    /// stream going (`cancelLocked`).
    no_stream_cancel: bool = false,
    /// A negative control: a freshened object in fragments is dropped,
    /// not its manifest written again (`queueObject`).
    no_remanifest: bool = false,
    /// A negative control: a head (docs/slicing.md) is read as if it were
    /// an object, its shape for a body.
    heads_as_objects: bool = false,
    /// A negative control: a head is queued as its caller says (an
    /// object, an update), not as what it is.
    heads_queued_as_objects: bool = false,
    /// A negative control: `claimSlice` claims nothing, so two slicers of
    /// a key may write at once.
    no_slice_claims: bool = false,
    /// A negative control: a sliced object's blocks all go to its head's
    /// store, not each to its own key's (`DiskSet.beginSlice`).
    blocks_with_head: bool = false,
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
    /// Of `rewrites`: objects served from memory.
    memory_rewrites: std.atomic.Value(u64) = .init(0),
    /// Of `written`: updates (metadata only).
    updates: std.atomic.Value(u64) = .init(0),
    /// Updates written whole instead: the body they referred to was gone
    /// or was not the object's.
    updates_whole: std.atomic.Value(u64) = .init(0),
    tombstones: std.atomic.Value(u64) = .init(0),
    /// Objects begun as streams (`beginStream`), and those of them
    /// written whole (their manifests filed), cut short (a full queue,
    /// the fill failing or given up, too long for the log, a stop), and
    /// refused (another stream of the key under way).
    streams: std.atomic.Value(u64) = .init(0),
    streams_written: std.atomic.Value(u64) = .init(0),
    streams_abandoned: std.atomic.Value(u64) = .init(0),
    streams_refused: std.atomic.Value(u64) = .init(0),
    /// Writes (stream pieces, blocks' and whole objects) that waited for
    /// room in the queue (`Options.queue_wait_ms`), dropped after or not,
    /// and the milliseconds they waited in all.
    queue_waits: std.atomic.Value(u64) = .init(0),
    queue_wait_ms: std.atomic.Value(u64) = .init(0),
    /// Hits on objects in fragments (`OnDisk`), counted in `hits` too,
    /// and their manifests written again with a 304's fields (counted in
    /// `updates` too).
    fragmented_hits: std.atomic.Value(u64) = .init(0),
    fragmented_updates: std.atomic.Value(u64) = .init(0),
    /// Sliced objects (docs/slicing.md): heads written (counted in
    /// `written` too), and hits on them (in `hits` too); blocks begun
    /// here, written whole (manifests filed; in `written` too), and cut
    /// short or refused; blocks read to be served, and blocks a sliced hit
    /// needed that were not there.
    heads_written: std.atomic.Value(u64) = .init(0),
    sliced_hits: std.atomic.Value(u64) = .init(0),
    blocks: std.atomic.Value(u64) = .init(0),
    blocks_written: std.atomic.Value(u64) = .init(0),
    blocks_lost: std.atomic.Value(u64) = .init(0),
    block_reads: std.atomic.Value(u64) = .init(0),
    blocks_missing: std.atomic.Value(u64) = .init(0),
    /// Runs of missing blocks fetched from the parent (step 3), counted
    /// in the head's store.
    runs_fetched: std.atomic.Value(u64) = .init(0),
    /// Blocks written again as they were served, near eviction.
    blocks_rewritten: std.atomic.Value(u64) = .init(0),
};

/// Where a store has an object held in memory (`CacheObj.in_store`): set
/// when the object is read from the store, and by the writer once it is
/// written there.
pub const Stored = struct {
    /// Once the store's write limit has passed this, its body's record is
    /// soon overwritten. All a hit in memory looks at.
    renew_at: std.atomic.Value(u64) = .init(never),
    /// The store's place in its set (`DiskTier.index`): the key's hash,
    /// which says it too, costs more than the rest of the test.
    store: std.atomic.Value(u32) = .init(0),
    /// The record's position and its body's, under the tier's mutex.
    pos: u64 = 0,
    body_pos: u64 = 0,

    /// Not in a store as far as is known, or on its way there.
    pub const never = std.math.maxInt(u64);
};

/// A hit on an object in fragments (docs/index-size.md, step 7C): not read
/// into memory, but sent from the store a fragment at a time, each read
/// whole and checked before any of it is sent (`readFragment`). Or on one
/// in a single record that there was no room to hold (`findWithin`). Where
/// there is no room for a part (a fragment, or the record's body) it is
/// read in small pieces (`partReader`), the last sent once the CRC, which
/// is the whole part's, has matched. Held by
/// its object (`CacheObj.on_disk`, in the object's arena): the tier it
/// names is used only while a request serves it or a 304 freshens it,
/// before the tier stops.
pub const OnDisk = struct {
    tier: *DiskTier,
    /// The manifest's position and its first fragment's (`Store.Found`).
    pos: u64,
    body_pos: u64,
    hash: KeyHash,
    len: u64,
    /// Empty: in one record.
    frags: []const disk.store.Frag,
    record: ?Record = null,

    /// Where a record's body starts in the store, and its CRC.
    pub const Record = struct { off: u64, crc: u32 };

    pub fn parts(od: *const OnDisk) usize {
        return if (od.record != null) 1 else od.frags.len;
    }

    pub fn partLen(od: *const OnDisk, i: usize) u64 {
        return if (od.record != null) od.len else od.frags[i].len;
    }

    /// The position of the record part `i` is in: no other part has it.
    pub fn partPos(od: *const OnDisk, i: usize) u64 {
        return if (od.record != null) od.body_pos else od.frags[i].pos;
    }

    /// Reads part `i` from `start` on; from 0, its last read fails if its
    /// CRC does not match. `od` stays while the reader is used.
    pub fn partReader(od: *const OnDisk, i: usize, start: u64) disk.store.BodyReader {
        const s = &od.tier.store;
        if (od.record) |rec| return .{ .store = s, .pos = od.pos, .body_pos = od.body_pos, .hash = od.hash, .at = rec.off + start, .end = rec.off + od.len, .want_crc = rec.crc, .unchecked = start != 0 };
        var r = s.fragmentReader(od.pos, od.body_pos, od.hash, &od.frags[i]);
        r.at = start;
        r.in = start;
        r.unchecked = start != 0;
        return r;
    }

    /// The next bytes of a part, into `buf`: at least one.
    pub fn readPart(od: *const OnDisk, r: *disk.store.BodyReader, buf: []u8) error{DiskReadFailed}![]const u8 {
        const n = r.read(buf) catch |err| return od.tier.fragmentFailed(err);
        if (n == 0) return od.tier.fragmentFailed(error.Truncated);
        return buf[0..n];
    }

    pub fn dupe(od: *const OnDisk, a: std.mem.Allocator) error{OutOfMemory}!*const OnDisk {
        const out = try a.create(OnDisk);
        out.* = od.*;
        out.frags = try a.dupe(disk.store.Frag, od.frags);
        return out;
    }

    /// The longest fragment: what `readFragment`'s buffer must hold.
    pub fn longestFragment(od: *const OnDisk) usize {
        var n: u32 = 0;
        for (od.frags) |f| n = @max(n, f.len);
        return n;
    }

    /// Fragment `i`, read whole into `buf` and checked. A failed read is
    /// counted (`read_failures`), and a damaged object dropped from the
    /// store (`BodyReader`): what was sent of it before stays sent.
    pub fn readFragment(od: *const OnDisk, i: usize, buf: []u8) error{DiskReadFailed}![]const u8 {
        const t = od.tier;
        const f = &od.frags[i];
        var r = t.store.fragmentReader(od.pos, od.body_pos, od.hash, f);
        const out = buf[0..f.len];
        var at: usize = 0;
        while (at < out.len) {
            const n = r.read(out[at..]) catch |err| return t.fragmentFailed(err);
            if (n == 0) return t.fragmentFailed(error.Truncated);
            at += n;
        }
        return out;
    }
};

/// A hit on a sliced object's head (docs/slicing.md): its shape, and the
/// key it is stored under (a variant's, with Vary), from which its blocks'
/// keys are made. Held by its object (`CacheObj.sliced`, in the object's
/// arena). The blocks are found in the cache's disk set at the time
/// (`DiskSet.block`).
pub const Sliced = struct {
    info: disk.store.SliceInfo,
    key: []const u8,

    pub fn dupe(sl: *const Sliced, a: std.mem.Allocator) error{OutOfMemory}!*const Sliced {
        const out = try a.create(Sliced);
        out.* = .{ .info = sl.info, .key = try a.dupe(u8, sl.key) };
        return out;
    }
};

/// What a sliced object's blocks became while its fill writes them
/// (`DiskSet.Slicer`): shared by the fill and each block's `Stream`, the
/// last to let go freeing it. Counted with atomics only: a block's stream
/// ends under its own tier's mutex.
pub const SliceWrite = struct {
    gpa: std.mem.Allocator,
    refs: std.atomic.Value(u32) = .init(1),
    /// Blocks begun, and of them ended, and filed whole.
    begun: std.atomic.Value(u64) = .init(0),
    ended: std.atomic.Value(u64) = .init(0),
    filed: std.atomic.Value(u64) = .init(0),
    /// A newer object of the key, or a drop of it, came while the blocks
    /// were written (`DiskTier.cancelLocked`): no head is written.
    canceled: std.atomic.Value(bool) = .init(false),

    pub fn retain(sw: *SliceWrite) *SliceWrite {
        _ = sw.refs.fetchAdd(1, .monotonic);
        return sw;
    }

    pub fn release(sw: *SliceWrite) void {
        if (sw.refs.fetchSub(1, .acq_rel) != 1) return;
        sw.gpa.destroy(sw);
    }

    /// Every block begun has ended, filed or not.
    pub fn settled(sw: *const SliceWrite) bool {
        return sw.ended.load(.acquire) == sw.begun.load(.acquire);
    }

    /// Every block begun was filed.
    pub fn whole(sw: *const SliceWrite) bool {
        return sw.filed.load(.acquire) == sw.begun.load(.acquire);
    }

    fn blockEnded(sw: *SliceWrite, filed: bool) void {
        if (filed) _ = sw.filed.fetchAdd(1, .acq_rel);
        _ = sw.ended.fetchAdd(1, .acq_rel);
    }
};

/// An object written to the store as it arrives (docs/index-size.md,
/// step 7B): too large for memory, it is never whole anywhere. A fill
/// begins it (`DiskTier.beginStream`), `feed`s it every byte as they
/// come, and then calls `finish` or `abandon`, once. None of them waits
/// on the disk, but `feed` waits for room in the queue
/// (`Options.queue_wait_ms`): the bytes are copied out and queued a
/// piece at a time (`Options.stream_piece_bytes`), and the writer writes
/// each as a fragment, then the manifest. Cut short (the queue too full, the tier
/// stopping, the key kept or dropped meanwhile, the fill failing), the
/// rest is not written, and no manifest: a miss, as before it began.
pub const Stream = struct {
    tier: *DiskTier,
    key: []u8,
    hash: KeyHash,
    /// The object's length, as its response said.
    total: u64,
    /// The filler's: bytes fed, and the piece being filled.
    fed: u64 = 0,
    buf: []u8 = &.{},
    used: usize = 0,
    /// The writer's: the fragments written.
    st: disk.store.Stream = .{},
    /// Nothing more of it is written, and no manifest filed: set by
    /// `cancelLocked` (a newer write or a drop of the key), or as it is
    /// cut short (`endLocked`).
    cancel: std.atomic.Value(bool) = .init(false),
    /// Beginning, it took the key's entry or canceled a write of it:
    /// cut short, it queues a tombstone, or replay could bring the
    /// older object back.
    took_old: bool,
    /// The filler's reference, and one for each job of it queued; under
    /// the tier's `mutex`.
    refs: u32 = 1,
    /// A sliced object's block (docs/slicing.md): its manifest is written
    /// with `Store.putBlock` (`key` is then the block's key), and what
    /// became of it is told to `slice` as it ends.
    block: ?Block = null,
    slice: ?*SliceWrite = null,
    /// Its manifest was filed.
    filed: bool = false,

    pub const Block = struct {
        /// The sliced object's key (owned), its shape, and which block.
        key: []u8,
        info: disk.store.SliceInfo,
        index: u64,
    };

    /// The fill's next bytes.
    pub fn feed(s: *Stream, bytes: []const u8) void {
        const t = s.tier;
        var rest = bytes;
        while (rest.len != 0) {
            if (s.cancel.load(.acquire)) return;
            if (s.buf.len == 0) s.buf = t.gpa.alloc(u8, t.opts.stream_piece_bytes) catch return s.cutShort();
            const n = @min(rest.len, s.buf.len - s.used);
            @memcpy(s.buf[s.used..][0..n], rest[0..n]);
            s.used += n;
            s.fed += n;
            rest = rest[n..];
            if (s.used == s.buf.len) s.queuePiece();
        }
    }

    /// The fill is whole: its last piece queued, then the manifest, with
    /// `obj`'s status and fields (if every byte it declared was fed).
    /// The stream is the tier's from here.
    pub fn finish(s: *Stream, obj: *CacheObj) void {
        const t = s.tier;
        if (s.used != 0) s.queuePiece();
        t.mutex.lockUncancelable(t.io);
        defer t.mutex.unlock(t.io);
        defer s.releaseLocked();
        // Fewer bytes than its Content-Length said: incomplete, never
        // used as the whole (RFC 9111 §3.3).
        if (s.cancel.load(.acquire) or s.fed != s.total or t.stopping.load(.acquire)) return s.endLocked();
        const job = t.gpa.create(Job) catch return s.endLocked();
        job.* = .{ .key = &.{}, .hash = s.hash, .kind = .manifest, .obj = obj.retain(), .bytes = 0, .stream = s };
        s.refs += 1;
        t.queue.append(&job.node);
        t.cond.signal(t.io);
    }

    /// As `finish`, for a block (`beginBlock`): its manifest has no
    /// metadata of its own.
    pub fn finishBlock(s: *Stream) void {
        const t = s.tier;
        if (s.used != 0) s.queuePiece();
        t.mutex.lockUncancelable(t.io);
        defer t.mutex.unlock(t.io);
        defer s.releaseLocked();
        if (s.cancel.load(.acquire) or s.fed != s.total or t.stopping.load(.acquire)) return s.endLocked();
        const job = t.gpa.create(Job) catch return s.endLocked();
        job.* = .{ .key = &.{}, .hash = s.hash, .kind = .manifest, .obj = null, .bytes = 0, .stream = s };
        s.refs += 1;
        t.queue.append(&job.node);
        t.cond.signal(t.io);
    }

    /// The fill failed, or was given up: nothing more written, no
    /// manifest. The stream is the tier's from here.
    pub fn abandon(s: *Stream) void {
        const t = s.tier;
        t.mutex.lockUncancelable(t.io);
        defer t.mutex.unlock(t.io);
        s.endLocked();
        s.releaseLocked();
    }

    fn cutShort(s: *Stream) void {
        const t = s.tier;
        t.mutex.lockUncancelable(t.io);
        defer t.mutex.unlock(t.io);
        s.endLocked();
    }

    /// Queues the piece filled, unless the stream has ended, the tier is
    /// stopping, or the queue would pass half its bytes (all of them with
    /// `stream_whole_queue`) and still does after waiting up to
    /// `queue_wait_ms` for the writer: then the stream is cut short.
    fn queuePiece(s: *Stream) void {
        const t = s.tier;
        const n = s.used;
        const piece = s.buf;
        s.buf = &.{};
        s.used = 0;
        t.mutex.lockUncancelable(t.io);
        defer t.mutex.unlock(t.io);
        const room = if (t.opts.stream_whole_queue) t.opts.queue_bytes else t.opts.queue_bytes / 2;
        const cut = s.cancel.load(.acquire) or t.stopping.load(.acquire) or
            t.roomLocked(n, room, &s.cancel, null) != .room or s.cancel.load(.acquire) or t.stopping.load(.acquire);
        const job = if (cut) null else t.gpa.create(Job) catch null;
        if (job == null) {
            t.gpa.free(piece);
            if (!s.cancel.load(.acquire)) _ = t.counters.dropped.fetchAdd(1, .monotonic);
            return s.endLocked();
        }
        job.?.* = .{ .key = &.{}, .hash = s.hash, .kind = .piece, .obj = null, .bytes = n, .stream = s, .piece = piece };
        s.refs += 1;
        t.queue.append(&job.?.node);
        t.queued_bytes += n;
        t.cond.signal(t.io);
    }

    /// Cut short, if not already ended: no longer the key's stream, and
    /// a tombstone queued if it took an older one's place.
    fn endLocked(s: *Stream) void {
        const t = s.tier;
        if (s.cancel.swap(true, .acq_rel)) return;
        if (t.streams.get(s.hash) == s) _ = t.streams.swapRemove(s.hash);
        _ = (if (s.block != null) &t.counters.blocks_lost else &t.counters.streams_abandoned).fetchAdd(1, .monotonic);
        if (s.took_old and !t.opts.no_tombstones) _ = t.queueTombstone(s.hash, s.key);
    }

    fn releaseLocked(s: *Stream) void {
        s.refs -= 1;
        if (s.refs != 0) return;
        const t = s.tier;
        // Ended without filing or cutting it short (its manifest's job
        // failed before the store): the key's stream no more.
        if (t.streams.get(s.hash) == s) _ = t.streams.swapRemove(s.hash);
        const gpa = t.gpa;
        if (s.slice) |sw| {
            sw.blockEnded(s.filed);
            sw.release();
        }
        if (s.block) |b| gpa.free(b.key);
        gpa.free(s.buf);
        s.st.deinit(gpa);
        gpa.free(s.key);
        gpa.destroy(s);
    }
};

/// A write waiting, or being written.
/// The tier's jobs by key (`DiskTier.pending`): an array hash map, not
/// `std.AutoHashMapUnmanaged`. Every job queued adds a key and every one
/// written removes it, and that map leaves a tombstone at each remove
/// that only a rehash (never done on its own) clears: its free slots run
/// out, and a lookup of a key not there (every disk lookup of a key not
/// being written) walks as many slots as the map ever had, a deep
/// queue's worth. This one moves entries back on a remove.
pub const Pending = std.AutoArrayHashMapUnmanaged(KeyHash, *Job);

pub const Job = struct {
    node: std.DoublyLinkedList.Node = .{},
    key: []u8,
    hash: KeyHash,
    kind: Kind = .object,
    /// The object (null for a tombstone).
    obj: ?*CacheObj,
    /// For an update: the key's entry whose body it keeps.
    base: ?disk.store.Placed = null,
    /// Set by a newer store of the key, or a drop: not filed.
    cancel: std.atomic.Value(bool) = .init(false),
    bytes: u64,
    /// A tombstone's number, in the order queued (`awaitTombstone`).
    ticket: u64 = 0,
    /// A stream's piece or manifest (its key the stream's), and a
    /// piece's bytes (`bytes` of them; owned).
    stream: ?*Stream = null,
    piece: []u8 = &.{},
    /// For a job in `pending`: its number, from 1 in the order queued. A
    /// hit answered from it is matched by this, not by its address, which
    /// a later job may be given once it is freed.
    seq: u64 = 0,

    /// `remanifest`: an object in fragments freshened (`OnDisk`), its
    /// manifest written again over the same fragments. `head`: a sliced
    /// object's head (docs/slicing.md), its object's `sliced` set, kept or
    /// freshened alike: written whole (`Store.putHead`), never an update.
    pub const Kind = enum { object, update, tombstone, piece, manifest, remanifest, head };
};

/// What `cancelLocked` took away.
const Canceled = struct {
    job: bool = false,
    entry: ?disk.store.Placed = null,

    fn any(c: Canceled) bool {
        return c.job or c.entry != null;
    }
};

pub const DiskTier = struct {
    gpa: std.mem.Allocator,
    io: Io,
    store: Store,
    opts: Options,
    /// Its place in its set (`DiskSet`).
    index: u32 = 0,

    mutex: Io.Mutex = .init,
    /// Bytes `renew` may still have written, and the write limit they were
    /// last added up at (`earnLocked`).
    renew_credit: u64 = 0,
    renew_seen: u64 = 0,
    cond: Io.Condition = .init,
    queue: std.DoublyLinkedList = .{},
    /// Tombstones, written before anything in `queue`.
    tombs: std.DoublyLinkedList = .{},
    queued_bytes: u64 = 0,
    /// Tombstones queued, and the newest of them written (or failed).
    tombs_queued: u64 = 0,
    tombs_done: u64 = 0,
    /// Signaled as tombstones are written.
    tombs_cond: Io.Condition = .init,
    /// Broadcast as the writer takes a job, and as the tier stops: for
    /// stream pieces waiting for room (`Stream.queuePiece`).
    room_cond: Io.Condition = .init,
    /// Each key's newest job, queued or being written.
    pending: Pending = .empty,
    /// Keys whose whole object waits for room (`roomLocked`): the
    /// newest waiter's ticket, 0 once a newer write or drop came.
    waiting: std.AutoArrayHashMapUnmanaged(KeyHash, u64) = .empty,
    wait_seq: u64 = 0,
    /// Jobs put in `pending` (`Job.seq`).
    jobs_pending: u64 = 0,
    /// The streams being written, by key: at most one a key.
    streams: std.AutoArrayHashMapUnmanaged(KeyHash, *Stream) = .empty,
    /// The sliced objects whose blocks are being written, by their key
    /// (heads are written here): at most one a key (`claimSlice`).
    slices: std.AutoArrayHashMapUnmanaged(KeyHash, *SliceWrite) = .empty,
    stopping: std.atomic.Value(bool) = .init(false),
    /// `freeze` called: nothing is written from then on, by the stop
    /// either.
    frozen: bool = false,
    writer: ?Io.Future(void) = null,
    checkpointer: ?Io.Future(void) = null,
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
        return Store.open(gpa, io, Io.Dir.cwd(), path, .{ .hooks = opts.hooks, .verify_bodies = opts.verify_bodies, .threads = opts.open_threads });
    }

    /// As `openStore`, over `file` (opened and locked: a burrow handing
    /// over passed it), publishing the write limit at `limit`
    /// (`OpenOptions.publish_limit`), with the table it passed, if any
    /// (`OpenOptions.table_fd`).
    pub fn openStoreFile(gpa: std.mem.Allocator, io: Io, file: Io.File, limit: ?*disk.store.WriteLimits, table_fd: ?std.os.linux.fd_t, opts: Options) !Store {
        return Store.openFile(gpa, io, file, .{ .hooks = opts.hooks, .verify_bodies = opts.verify_bodies, .publish_limit = limit, .threads = opts.open_threads, .table_fd = table_fd });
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
        t.renew_seen = t.store.pos_limit.load(.acquire);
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
        t.quiesce();
        // Frozen, the store is another burrow's now.
        if (!t.opts.no_stop_checkpoint and !t.frozen) t.store.checkpoint() catch |err| {
            _ = t.counters.checkpoint_errors.fetchAdd(1, .monotonic);
            std.debug.print("burrow: disk: checkpoint at shutdown: {s}\n", .{@errorName(err)});
        };
        t.pending.deinit(t.gpa);
        t.waiting.deinit(t.gpa);
        t.streams.deinit(t.gpa);
        for (t.slices.values()) |sw| sw.release();
        t.slices.deinit(t.gpa);
        t.store.close();
        t.gpa.destroy(t);
    }

    /// Tests: `quiesce`, for what is queued to be written before the
    /// counters are read.
    fn quiesceForTest(t: *DiskTier) void {
        t.quiesce();
    }

    /// Nothing more queued; what is queued is written, and the writer
    /// and the checkpoints end.
    fn quiesce(t: *DiskTier) void {
        t.stopping.store(true, .release);
        {
            t.mutex.lockUncancelable(t.io);
            defer t.mutex.unlock(t.io);
            t.cond.broadcast(t.io);
            t.room_cond.broadcast(t.io);
        }
        if (t.writer) |*f| f.await(t.io);
        t.writer = null;
        if (t.checkpointer) |*f| f.await(t.io);
        t.checkpointer = null;
    }

    /// For a burrow handing its stores over (docs/fast-restart.md, step
    /// 4): what is queued is written, then the table passed (its memfd was,
    /// docs/index-size.md, step 6: from here finds miss) or else a
    /// checkpoint, and nothing more is ever written, by `stop` either.
    /// Whether the table was passed or the checkpoint written (if not, the
    /// successor recovers the store as after a crash).
    pub fn freeze(t: *DiskTier) bool {
        if (t.frozen) return true;
        t.quiesce();
        t.frozen = true;
        if (t.store.pass_table and t.store.passTable()) return true;
        t.store.checkpoint() catch |err| {
            _ = t.counters.checkpoint_errors.fetchAdd(1, .monotonic);
            std.debug.print("burrow: disk: checkpoint handing over: {s}\n", .{@errorName(err)});
            return false;
        };
        return true;
    }

    /// Queues `obj` (a whole object the memory cache kept) to be written
    /// under `key`. A full queue makes it wait for room
    /// (`Options.queue_wait_ms`), then drops it.
    pub fn keep(t: *DiskTier, key: []const u8, obj: *CacheObj) void {
        t.queueObject(key, obj, false);
    }

    /// As `keep`, for `obj` freshened (a 304's fields over the body the
    /// key had): written as an update referring to the body in the store,
    /// if it is still there.
    pub fn freshen(t: *DiskTier, key: []const u8, obj: *CacheObj) void {
        t.queueObject(key, obj, true);
    }

    fn queueObject(t: *DiskTier, key: []const u8, obj: *CacheObj, freshened: bool) void {
        const hash = disk.store.keyHash(key);
        t.mutex.lockUncancelable(t.io);
        defer t.mutex.unlock(t.io);
        // A newer write or drop of the key came while it waited: that one
        // stands (and canceled what the store had).
        if (t.roomLocked(obj.body.len + key.len, t.opts.queue_bytes, null, hash) == .superseded) {
            _ = t.counters.canceled.fetchAdd(1, .monotonic);
            return;
        }
        t.queueObjectLocked(key, obj, freshened);
    }

    const Room = enum { room, full, superseded };

    /// Whether the queue has room for `n` more bytes within `limit` (all
    /// of it, or the streams' half), waiting under `t.mutex` for the
    /// writer, which frees room as it takes each job (`room_cond`), up to
    /// `queue_wait_ms`. The caller (a fill, and the clients it feeds)
    /// waits rather than lose what it writes. Never waits for what an
    /// empty queue could not take, nor once the tier stops or `cancel` is
    /// set. With `hash`, a newer write or drop of the key meanwhile
    /// (`cancelLocked`, or another write waiting) ends the wait:
    /// `.superseded`, and the newer one stands.
    fn roomLocked(t: *DiskTier, n: u64, limit: u64, cancel: ?*const std.atomic.Value(bool), hash: ?KeyHash) Room {
        if (t.queued_bytes + n <= limit) return .room;
        if (t.opts.queue_wait_ms == 0 or limit < n or t.stopping.load(.acquire)) return .full;
        var ticket: u64 = 0;
        if (hash) |h| if (!t.opts.unordered_waits) {
            t.wait_seq += 1;
            ticket = t.wait_seq;
            t.waiting.put(t.gpa, h, ticket) catch return .full;
        };
        defer if (ticket != 0) {
            // The last to wait for the key, or told of a newer write: no
            // one waits under this ticket now.
            const h = hash.?;
            if (t.waiting.get(h)) |v| if (v == ticket or v == 0) {
                _ = t.waiting.swapRemove(h);
            };
        };
        _ = t.counters.queue_waits.fetchAdd(1, .monotonic);
        const t0 = Io.Clock.awake.now(t.io);
        defer _ = t.counters.queue_wait_ms.fetchAdd(cast(u64, t0.durationTo(Io.Clock.awake.now(t.io)).toMilliseconds()), .monotonic);
        const deadline = (Io.Timeout{ .duration = .{ .raw = .fromMilliseconds(t.opts.queue_wait_ms), .clock = .awake } }).toDeadline(t.io);
        while (true) {
            if (ticket != 0 and (t.waiting.get(hash.?) orelse 0) != ticket) return .superseded;
            if (t.queued_bytes + n <= limit) return .room;
            if (t.stopping.load(.acquire)) return .full;
            if (cancel) |c| if (c.load(.acquire)) return .full;
            t.room_cond.waitTimeout(t.io, &t.mutex, deadline) catch {
                if (ticket != 0 and (t.waiting.get(hash.?) orelse 0) != ticket) return .superseded;
                return if (t.queued_bytes + n <= limit) .room else .full;
            };
        }
    }

    fn queueObjectLocked(t: *DiskTier, key: []const u8, obj: *CacheObj, freshened: bool) void {
        const hash = disk.store.keyHash(key);
        const bytes = obj.body.len + key.len;
        // What the store has for the key is out of date, full queue or not.
        const full = t.stopping.load(.acquire) or t.queued_bytes + bytes > t.opts.queue_bytes;
        const was: Canceled = if (!(full and t.opts.keep_old_on_full)) t.cancelLocked(hash, key) else .{};
        if (full) {
            _ = t.counters.dropped.fetchAdd(1, .monotonic);
            if (was.any()) _ = t.queueTombstone(hash, key);
            return;
        }
        // An object in fragments (a 304's fields over its body: `OnDisk`)
        // has its manifest written again; never if its fragments are in
        // another store (the set changed): then only the drop above.
        if (obj.on_disk) |od| if (od.tier != t or t.opts.no_remanifest) {
            if (was.any()) _ = t.queueTombstone(hash, key);
            return;
        };
        // An update needs the body in the store: the entry just taken. Not
        // if a write of the key was canceled: it may be on disk already,
        // and replay would file it, and refuse the update over another
        // body (the object is written whole instead).
        const base = if (freshened and (!was.job or t.opts.update_over_canceled)) was.entry else null;
        // Its body is only in the store (`OnDisk.record`): no update, no
        // object.
        const in_record = if (obj.on_disk) |od| od.record != null else false;
        if (in_record and base == null) {
            if (was.any()) _ = t.queueTombstone(hash, key);
            return;
        }
        const job = t.gpa.create(Job) catch return t.dropOnOom(hash, key, was);
        job.* = .{
            .key = t.gpa.dupe(u8, key) catch {
                t.gpa.destroy(job);
                return t.dropOnOom(hash, key, was);
            },
            .hash = hash,
            // By what the object is, whoever queues it: a head's record
            // is never an object's (`Kind`).
            .kind = if (obj.sliced != null and !t.opts.heads_queued_as_objects) .head else if (obj.on_disk != null and !in_record) .remanifest else if (base != null) .update else .object,
            .obj = obj.retain(),
            .base = base,
            .bytes = bytes,
            .seq = t.jobs_pending + 1,
        };
        t.pending.put(t.gpa, hash, job) catch {
            job.obj.?.release();
            t.gpa.free(job.key);
            t.gpa.destroy(job);
            return t.dropOnOom(hash, key, was);
        };
        t.jobs_pending += 1;
        t.queue.append(&job.node);
        t.queued_bytes += bytes;
        _ = t.counters.queued.fetchAdd(1, .monotonic);
        t.cond.signal(t.io);
    }

    /// A stream for `key`, an object of `len` bytes too large for memory,
    /// to be written as it arrives (`Stream`), or null: streams off or the
    /// object too large (`Options.max_streamed_bytes`, half the log), the
    /// tier stopping, or another stream of the key under way (the first is
    /// kept: a second fill of a large object starts while the first is
    /// still coming). What the store has for the key is dropped, as for a
    /// `keep`.
    pub fn beginStream(t: *DiskTier, key: []const u8, len: u64) ?*Stream {
        if (!t.streamable(len)) return null;
        return t.begin(key, len, null, null);
    }

    /// A stream for block `index` of the sliced object `key`, whose head
    /// will have `info` (docs/slicing.md), under the block's key `bk`:
    /// as `beginStream`, whatever `max_streamed_bytes` says (a block is
    /// never longer than half the log, or it is refused). Its end is told
    /// to `sw`, which it holds.
    pub fn beginBlock(t: *DiskTier, bk: []const u8, key: []const u8, info: disk.store.SliceInfo, index: u64, sw: *SliceWrite) ?*Stream {
        const len = info.blockLen(index);
        if (len == 0 or t.store.sb.logLen() / 2 < len) {
            _ = t.counters.blocks_lost.fetchAdd(1, .monotonic);
            return null;
        }
        const own = t.gpa.dupe(u8, key) catch return null;
        const s = t.begin(bk, len, .{ .key = own, .info = info, .index = index }, sw) orelse {
            t.gpa.free(own);
            _ = t.counters.blocks_lost.fetchAdd(1, .monotonic);
            return null;
        };
        return s;
    }

    fn begin(t: *DiskTier, key: []const u8, len: u64, block: ?Stream.Block, sw: ?*SliceWrite) ?*Stream {
        const hash = disk.store.keyHash(key);
        t.mutex.lockUncancelable(t.io);
        defer t.mutex.unlock(t.io);
        if (t.stopping.load(.acquire)) return null;
        if (!t.opts.stream_replaces and t.streams.contains(hash)) {
            _ = t.counters.streams_refused.fetchAdd(1, .monotonic);
            return null;
        }
        const s = t.gpa.create(Stream) catch return null;
        const own = t.gpa.dupe(u8, key) catch {
            t.gpa.destroy(s);
            return null;
        };
        t.streams.ensureUnusedCapacity(t.gpa, 1) catch {
            t.gpa.free(own);
            t.gpa.destroy(s);
            return null;
        };
        const was = t.cancelLocked(hash, key);
        s.* = .{ .tier = t, .key = own, .hash = hash, .total = len, .took_old = was.any(), .block = block, .slice = if (sw) |w| w.retain() else null };
        if (sw) |w| _ = w.begun.fetchAdd(1, .acq_rel);
        t.streams.putAssumeCapacity(hash, s);
        _ = (if (block != null) &t.counters.blocks else &t.counters.streams).fetchAdd(1, .monotonic);
        return s;
    }

    /// Claims `key` for a sliced object whose blocks are about to be
    /// written (docs/slicing.md): false if another one's are (the first is
    /// kept, as for streams). `keepHead` or `unclaimSlice` ends it; a
    /// newer object of the key, or a drop, cancels it (`cancelLocked`).
    pub fn claimSlice(t: *DiskTier, key: []const u8, sw: *SliceWrite) bool {
        const hash = disk.store.keyHash(key);
        t.mutex.lockUncancelable(t.io);
        defer t.mutex.unlock(t.io);
        if (t.opts.no_slice_claims) return true;
        if (t.stopping.load(.acquire) or t.slices.contains(hash)) return false;
        t.slices.put(t.gpa, hash, sw.retain()) catch {
            sw.release();
            return false;
        };
        return true;
    }

    /// Ends `sw`'s claim of `key` without a head.
    pub fn unclaimSlice(t: *DiskTier, key: []const u8, sw: *SliceWrite) void {
        const hash = disk.store.keyHash(key);
        t.mutex.lockUncancelable(t.io);
        defer t.mutex.unlock(t.io);
        if (t.slices.get(hash) != sw) return;
        _ = t.slices.swapRemove(hash);
        sw.release();
    }

    /// Queues `obj`, a sliced object's head (`CacheObj.sliced`), under
    /// `key`, once its blocks are written: unless the claim was canceled
    /// meanwhile (in the same lock, so a drop after this cancels the
    /// head's job instead). Whether it was queued.
    pub fn keepHead(t: *DiskTier, key: []const u8, obj: *CacheObj, sw: *SliceWrite) bool {
        const hash = disk.store.keyHash(key);
        t.mutex.lockUncancelable(t.io);
        defer t.mutex.unlock(t.io);
        // Waits for room as `keep` does; a cancel meanwhile is seen below.
        _ = t.roomLocked(obj.body.len + key.len, t.opts.queue_bytes, &sw.canceled, null);
        if (t.slices.get(hash) != sw) return false;
        _ = t.slices.swapRemove(hash);
        defer sw.release();
        if (sw.canceled.load(.acquire)) return false;
        t.queueObjectLocked(key, obj, false);
        return true;
    }

    /// Whether an object of `len` bytes may be streamed to the store.
    pub fn streamable(t: *const DiskTier, len: u64) bool {
        return len != 0 and len <= t.opts.max_streamed_bytes and len <= t.store.sb.logLen() / 2;
    }

    fn dropOnOom(t: *DiskTier, hash: KeyHash, key: []const u8, was: Canceled) void {
        _ = t.counters.dropped.fetchAdd(1, .monotonic);
        if (was.any()) _ = t.queueTombstone(hash, key);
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
        // A write of the key waiting for room (`roomLocked`) gives up:
        // this one is newer.
        if (t.waiting.getPtr(hash)) |p| {
            p.* = 0;
            t.room_cond.broadcast(t.io);
        }
        if (t.pending.fetchSwapRemove(hash)) |kv| {
            kv.value.cancel.store(true, .release);
            _ = t.counters.canceled.fetchAdd(1, .monotonic);
            was.job = true;
        }
        // A stream's manifest may be on its way to the disk too.
        if (t.opts.no_stream_cancel) {} else if (t.streams.fetchSwapRemove(hash)) |kv| {
            kv.value.cancel.store(true, .release);
            _ = t.counters.canceled.fetchAdd(1, .monotonic);
            was.job = true;
            // Its piece may be waiting for room.
            t.room_cond.broadcast(t.io);
        }
        // A sliced object's blocks being written: no head after them.
        if (t.opts.no_stream_cancel) {} else if (t.slices.fetchSwapRemove(hash)) |kv| {
            kv.value.canceled.store(true, .release);
            kv.value.release();
            // Its head may be waiting for room.
            t.room_cond.broadcast(t.io);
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
    pub const At = struct { pos: u64, body_pos: u64 };

    /// The queued job a hit was answered from: its number (`Job.seq`),
    /// and its address, which is only compared (the job may be freed by
    /// then), and only by the `promote_by_address` control.
    pub const Queued = struct { seq: u64, job: *const Job };

    pub const Hit = struct {
        obj: *CacheObj,
        from: union(enum) {
            /// Read from the store: the record's position, and its body's.
            pos: At,
            /// Answered from the queue.
            job: Queued,
        },
    };

    /// `key`'s object, with a reference the caller releases, or null: from
    /// the queue if it is waiting there, else read whole from the store
    /// and checked (its body's CRC included) before it is returned. A
    /// store that cannot be read is a miss (counted), not an error.
    pub fn find(t: *DiskTier, key: []const u8) error{OutOfMemory}!?Hit {
        return t.findWithin(key, 0);
    }

    /// As `find`, but a body over `pieces_min_bytes` that would take what
    /// is held outside the caches past `limit` (0: none) is left in the
    /// store, to be sent in pieces (`OnDisk.record`).
    pub fn findWithin(t: *DiskTier, key: []const u8, limit: u64) error{OutOfMemory}!?Hit {
        const hash = disk.store.keyHash(key);
        {
            t.mutex.lockUncancelable(t.io);
            defer t.mutex.unlock(t.io);
            if (t.pending.get(hash)) |job| {
                _ = t.counters.queued_hits.fetchAdd(1, .monotonic);
                return .{ .obj = job.obj.?.retain(), .from = .{ .job = .{ .seq = job.seq, .job = job } } };
            }
        }
        const hit = t.read(key, limit) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => {
                _ = t.counters.read_failures.fetchAdd(1, .monotonic);
                _ = t.counters.misses.fetchAdd(1, .monotonic);
                storm.print("burrow: disk: reading {s}: {s}\n", .{ key, @errorName(err) });
                return null;
            },
        } orelse return null;
        return t.rewriteIfOld(key, hash, hit);
    }

    /// Whether the tier has `key`: waiting in the queue, or in the store's
    /// index (not read).
    pub fn has(t: *DiskTier, key: []const u8) bool {
        {
            t.mutex.lockUncancelable(t.io);
            defer t.mutex.unlock(t.io);
            if (t.pending.contains(disk.store.keyHash(key))) return true;
        }
        return t.store.entryPos(key) != null;
    }

    /// `key`'s object as `find` would have it, but for its body, which is
    /// left in the store: with a reference the caller releases. Not counted,
    /// and not written again however near eviction.
    pub fn peek(t: *DiskTier, key: []const u8) error{OutOfMemory}!?*CacheObj {
        {
            t.mutex.lockUncancelable(t.io);
            defer t.mutex.unlock(t.io);
            if (t.pending.get(disk.store.keyHash(key))) |job| return job.obj.?.retain();
        }
        var arena_state: std.heap.ArenaAllocator = .init(t.gpa);
        defer arena_state.deinit();
        const f = t.store.get(arena_state.allocator(), key) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => {
                storm.print("burrow: disk: reading {s}: {s}\n", .{ key, @errorName(err) });
                return null;
            },
        } orelse return null;
        const m = f.meta;
        return try CacheObj.create(t.gpa, .{
            .body = "",
            .req_fields = m.req_fields,
            .resp_fields = m.resp_fields,
            .code = m.code,
            .origin_code = m.origin_code,
            .proxy = m.proxy,
            .request_time = m.request_time,
            .response_time = m.response_time,
            .storable = m.storable,
            .sliced = if (f.head) |info| &.{ .info = info, .key = key } else null,
            .on_disk = if (f.head != null) null else &.{ .tier = t, .pos = f.pos, .body_pos = f.body_pos, .hash = f.hash, .len = f.body_len, .frags = f.frags, .record = if (f.frags.len == 0) .{ .off = f.body_off, .crc = f.body_crc } else null },
        });
    }

    /// A hit whose body is about to be overwritten (the oldest part of the
    /// log) is queued to be written again, as `keep` would but leaving
    /// the entry in place until the new record is filed; skipped when the
    /// queue is half full or the key changed since it was read. Returned
    /// as a queue hit then, so `promote` takes it.
    fn rewriteIfOld(t: *DiskTier, key: []const u8, hash: KeyHash, hit: Hit) Hit {
        // An object in fragments is not held to be written again: it goes
        // when its first fragment is written over (docs/index-size.md,
        // step 7C).
        // A sliced object's head is (docs/slicing.md, step 3): a record of
        // a few hundred bytes, read on every request for its object. Its
        // blocks are written again as they are served (`blockDue`).
        if (t.opts.rewrite_window_pct == 0 or hit.obj.on_disk != null) return hit;
        if (hit.obj.sliced != null and t.opts.no_slice_rewrite) return hit;
        const obj = hit.obj;
        t.mutex.lockUncancelable(t.io);
        defer t.mutex.unlock(t.io);
        if (t.stopping.load(.acquire) or !t.rewriteFitsLocked(key, obj)) return hit;
        if (t.pending.get(hash) != null or !t.store.nearEviction(key, hit.from.pos.pos, hit.from.pos.body_pos, t.rewriteWindow())) return hit;
        const job = t.queueRewriteLocked(key, hash, obj) orelse return hit;
        if (t.opts.rewrite_hit_as_read) return hit;
        return .{ .obj = obj, .from = .{ .job = .{ .seq = job.seq, .job = job } } };
    }

    /// Whether block `bk`, read as `od`, is near eviction and is to be
    /// written again as it is served (`DiskSet.blockDue`): not while it is
    /// being written already, nor while stopping.
    pub fn blockDue(t: *DiskTier, bk: []const u8, od: *const OnDisk) bool {
        if (t.opts.rewrite_window_pct == 0 or t.opts.no_slice_rewrite) return false;
        {
            t.mutex.lockUncancelable(t.io);
            defer t.mutex.unlock(t.io);
            if (t.stopping.load(.acquire) or t.streams.contains(disk.store.keyHash(bk))) return false;
        }
        return t.store.nearEviction(bk, od.pos, od.body_pos, t.rewriteWindow());
    }

    fn rewriteWindow(t: *const DiskTier) u64 {
        return t.store.sb.logLen() / 100 * t.opts.rewrite_window_pct;
    }

    /// Whether the queue has room for a rewrite: half of it at most, so
    /// that rewrites never keep new objects out.
    fn rewriteFitsLocked(t: *const DiskTier, key: []const u8, obj: *const CacheObj) bool {
        return t.queued_bytes + obj.body.len + key.len <= t.opts.queue_bytes / 2;
    }

    /// Queues `obj`, the key's object as the store has it, to be written
    /// again; its entry stays until the new record is filed. Null: out of
    /// memory.
    fn queueRewriteLocked(t: *DiskTier, key: []const u8, hash: KeyHash, obj: *CacheObj) ?*Job {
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
            .seq = t.jobs_pending + 1,
            .kind = if (obj.sliced != null) .head else .object,
        };
        t.pending.put(t.gpa, hash, job) catch {
            obj.release();
            t.gpa.free(job.key);
            t.gpa.destroy(job);
            return null;
        };
        t.jobs_pending += 1;
        t.queue.append(&job.node);
        t.queued_bytes += bytes;
        _ = t.counters.rewrites.fetchAdd(1, .monotonic);
        // Until it is written, and the writer says where.
        obj.in_store.renew_at.store(Stored.never, .monotonic);
        t.cond.signal(t.io);
        return job;
    }

    /// `obj` was served from memory under `key`: if its record is about to
    /// be overwritten, it is written again, as a hit read from the store
    /// would be (`rewriteIfOld`). Else an object hot enough to stay in
    /// memory, so never read from the store, would be gone from it a lap
    /// after it was written, and missing after a restart. Two loads unless
    /// it is due.
    pub fn renew(t: *DiskTier, key: []const u8, obj: *CacheObj) void {
        if (t.store.pos_limit.load(.monotonic) <= obj.in_store.renew_at.load(.monotonic)) return;
        t.renewDue(key, obj);
    }

    fn renewDue(t: *DiskTier, key: []const u8, obj: *CacheObj) void {
        @branchHint(.cold);
        if (t.stopping.load(.acquire)) return;
        const hash = disk.store.keyHash(key);
        t.mutex.lockUncancelable(t.io);
        defer t.mutex.unlock(t.io);
        const st = &obj.in_store;
        const limit = t.store.pos_limit.load(.acquire);
        // Another hit saw to it meanwhile.
        if (limit <= st.renew_at.load(.monotonic)) return;
        // A newer write of the key is queued or filed, or it was dropped, or
        // its record is gone: this object is not (any longer) the store's.
        if (t.pending.get(hash) != null or t.store.entryPos(key) != st.pos)
            return st.renew_at.store(Stored.never, .monotonic);
        t.earnLocked(limit);
        // It advances the limit itself, by as much as it spends: twice its
        // size, so that rewrites are never more than half of what is
        // written, and with nothing else written stop.
        const cost = 2 * std.mem.alignForward(u64, obj.body.len + key.len + 512, disk.format.block);
        const paid = cost <= t.renew_credit or t.opts.unpaid_renewals;
        if (paid and t.rewriteFitsLocked(key, obj) and t.store.nearEviction(key, st.pos, st.body_pos, t.rewriteWindow())) {
            if (t.queueRewriteLocked(key, hash, obj) != null) {
                t.renew_credit -|= cost;
                _ = t.counters.memory_rewrites.fetchAdd(1, .monotonic);
                return;
            }
        }
        // Again a little later, not at every hit meanwhile.
        st.renew_at.store(limit + t.store.sb.logLen() / 100, .monotonic);
    }

    /// Adds what was written since the last time to what `renew` may have
    /// written: up to a rewrite window's worth.
    fn earnLocked(t: *DiskTier, limit: u64) void {
        t.renew_credit = @min(t.renew_credit + (limit -| t.renew_seen), t.rewriteWindow());
        t.renew_seen = limit;
    }

    /// `obj` is in the store, in the record at `pos`, its body in the one
    /// at `body_pos`. Under `mutex`, or with `obj` not yet shared.
    fn noteStored(t: *const DiskTier, obj: *CacheObj, at: At) void {
        obj.in_store.pos = at.pos;
        obj.in_store.body_pos = at.body_pos;
        obj.in_store.store.store(t.index, .monotonic);
        const due = if (t.opts.rewrite_window_pct == 0) Stored.never else at.body_pos -| t.rewriteWindow();
        obj.in_store.renew_at.store(due, .monotonic);
    }

    /// Keeps a hit in `mem` (`MemCache.add`), unless the key has changed
    /// since it was read: a newer object kept, or the key dropped. Under
    /// `mutex`, which `keep` and `drop` take before they change memory, so
    /// a hit read before them never lands in memory after them.
    pub fn promote(t: *DiskTier, key: []const u8, hit: Hit, mem: anytype) void {
        // Memory holds whole bodies only: not one in fragments, nor a head.
        if (hit.obj.on_disk != null or hit.obj.sliced != null) return;
        if (t.opts.before_promote) |cb| cb.f(cb.ctx);
        const hash = disk.store.keyHash(key);
        t.mutex.lockUncancelable(t.io);
        defer t.mutex.unlock(t.io);
        const current = t.opts.skip_promote_check or switch (hit.from) {
            // By number: the job may be written and freed, and a newer
            // store of the key given its address.
            .job => |q| if (t.pending.get(hash)) |job| (if (t.opts.promote_by_address) job == q.job else job.seq == q.seq) else false,
            .pos => |at| t.pending.get(hash) == null and t.store.entryPos(key) == at.pos,
        };
        if (!current) return;
        mem.add(key, hit.obj) catch {};
    }

    fn read(t: *DiskTier, key: []const u8, limit: u64) !?Hit {
        var arena_state: std.heap.ArenaAllocator = .init(t.gpa);
        defer arena_state.deinit();
        const arena = arena_state.allocator();
        const f = try t.store.get(arena, key) orelse {
            _ = t.counters.misses.fetchAdd(1, .monotonic);
            return null;
        };
        const m = f.meta;
        // A sliced object's head (docs/slicing.md): its object, with no
        // body; its blocks are read as it is sent.
        if (f.head) |info| if (!t.opts.heads_as_objects) {
            const obj = try CacheObj.create(t.gpa, .{
                .body = "",
                .req_fields = m.req_fields,
                .resp_fields = m.resp_fields,
                .code = m.code,
                .origin_code = m.origin_code,
                .proxy = m.proxy,
                .request_time = m.request_time,
                .response_time = m.response_time,
                .storable = m.storable,
                .sliced = &.{ .info = info, .key = key },
            });
            _ = t.counters.hits.fetchAdd(1, .monotonic);
            _ = t.counters.sliced_hits.fetchAdd(1, .monotonic);
            return .{ .obj = obj, .from = .{ .pos = .{ .pos = f.pos, .body_pos = f.body_pos } } };
        };
        if (f.frags.len == 0 and t.opts.max_body < f.body_len) return t.readFailed();
        const counted = f.frags.len == 0 and pieces_min_bytes < f.body_len;
        if (f.frags.len != 0 or (counted and !cacheobj.outside.take(f.body_len, limit))) {
            // Not read whole into memory: sent from the store a fragment at
            // a time (`OnDisk`; docs/index-size.md, step 7C), or, with no
            // room for it, in pieces.
            const obj = try CacheObj.create(t.gpa, .{
                .body = "",
                .req_fields = m.req_fields,
                .resp_fields = m.resp_fields,
                .code = m.code,
                .origin_code = m.origin_code,
                .proxy = m.proxy,
                .request_time = m.request_time,
                .response_time = m.response_time,
                .storable = m.storable,
                .on_disk = &.{ .tier = t, .pos = f.pos, .body_pos = f.body_pos, .hash = f.hash, .len = f.body_len, .frags = f.frags, .record = if (f.frags.len == 0) .{ .off = f.body_off, .crc = f.body_crc } else null },
            });
            _ = t.counters.hits.fetchAdd(1, .monotonic);
            if (f.frags.len != 0) _ = t.counters.fragmented_hits.fetchAdd(1, .monotonic);
            return .{ .obj = obj, .from = .{ .pos = .{ .pos = f.pos, .body_pos = f.body_pos } } };
        }
        // The body is read into the object itself: no copy after.
        const made = made: {
            // The object counts it itself from here.
            defer if (counted) cacheobj.outside.sub(f.body_len);
            break :made try CacheObj.createUnfilled(t.gpa, .{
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
        };
        const obj = made.obj;
        errdefer obj.release();
        const body = made.body;
        var r = t.store.bodyReader(f);
        var n: usize = 0;
        while (n < body.len) {
            const got = r.read(body[n..]) catch |err| switch (err) {
                error.Overwritten, error.BodyCorrupt, error.Truncated => {
                    obj.release();
                    return t.readFailed();
                },
                else => |e| return e,
            };
            if (got == 0) {
                obj.release();
                return t.readFailed();
            }
            n += got;
        }
        // An empty body's CRC is checked by no read.
        if (body.len == 0 and t.opts.verify_bodies and f.body_crc != disk.format.Crc.hash("")) {
            obj.release();
            return t.readFailed();
        }
        _ = t.counters.hits.fetchAdd(1, .monotonic);
        const at: At = .{ .pos = f.pos, .body_pos = f.body_pos };
        t.noteStored(obj, at);
        return .{ .obj = obj, .from = .{ .pos = at } };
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
        /// Table blocks (4 KiB) checkpoints wrote: only those changed
        /// since the area last had them. And checkpoints not written,
        /// nothing having changed since the last.
        checkpoint_blocks: u64,
        checkpoints_skipped: u64,
        /// Checkpoints written; the last one's time (start to its header
        /// synced) and its syncs' share; the longest one's. Microseconds.
        checkpoints_written: u64,
        checkpoint_last_us: u64,
        checkpoint_last_sync_us: u64,
        checkpoint_longest_us: u64,
        removed: u64,
        /// What the store's index takes in memory: its table's mapping
        /// (`Store.memory`; docs/index-size.md), and the entries it
        /// refused (`Store.refused`: none).
        table_bytes: u64,
        table_refused: u64,
        rewrites: u64,
        memory_rewrites: u64,
        updates: u64,
        updates_whole: u64,
        tombstones: u64,
        streams: u64,
        streams_written: u64,
        streams_abandoned: u64,
        streams_refused: u64,
        queue_waits: u64,
        queue_wait_ms: u64,
        fragmented_hits: u64,
        fragmented_updates: u64,
        heads_written: u64,
        sliced_hits: u64,
        blocks: u64,
        blocks_written: u64,
        blocks_lost: u64,
        block_reads: u64,
        blocks_missing: u64,
        runs_fetched: u64,
        blocks_rewritten: u64,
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
        const mem = t.store.memory();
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
            .checkpoint_blocks = t.store.ckpt_blocks_written.load(.monotonic),
            .checkpoints_skipped = t.store.ckpt_skipped.load(.monotonic),
            .checkpoints_written = t.store.ckpt_written.load(.monotonic),
            .checkpoint_last_us = t.store.ckpt_last_us.load(.monotonic),
            .checkpoint_last_sync_us = t.store.ckpt_last_sync_us.load(.monotonic),
            .checkpoint_longest_us = t.store.ckpt_longest_us.load(.monotonic),
            .removed = c.removed.load(.monotonic),
            .table_bytes = mem.table_bytes,
            .table_refused = t.store.refused.load(.monotonic),
            .rewrites = c.rewrites.load(.monotonic),
            .memory_rewrites = c.memory_rewrites.load(.monotonic),
            .updates = c.updates.load(.monotonic),
            .updates_whole = c.updates_whole.load(.monotonic),
            .tombstones = c.tombstones.load(.monotonic),
            .streams = c.streams.load(.monotonic),
            .streams_written = c.streams_written.load(.monotonic),
            .streams_abandoned = c.streams_abandoned.load(.monotonic),
            .streams_refused = c.streams_refused.load(.monotonic),
            .queue_waits = c.queue_waits.load(.monotonic),
            .queue_wait_ms = c.queue_wait_ms.load(.monotonic),
            .fragmented_hits = c.fragmented_hits.load(.monotonic),
            .fragmented_updates = c.fragmented_updates.load(.monotonic),
            .heads_written = c.heads_written.load(.monotonic),
            .sliced_hits = c.sliced_hits.load(.monotonic),
            .blocks = c.blocks.load(.monotonic),
            .blocks_written = c.blocks_written.load(.monotonic),
            .blocks_lost = c.blocks_lost.load(.monotonic),
            .block_reads = c.block_reads.load(.monotonic),
            .blocks_missing = c.blocks_missing.load(.monotonic),
            .runs_fetched = c.runs_fetched.load(.monotonic),
            .blocks_rewritten = c.blocks_rewritten.load(.monotonic),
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
                if (job.bytes != 0) t.room_cond.broadcast(t.io);
                break :blk job;
            };
            const at = if (!job.cancel.load(.acquire)) t.write(job) else null;
            {
                t.mutex.lockUncancelable(t.io);
                defer t.mutex.unlock(t.io);
                if (at) |a| t.noteStored(job.obj.?, a);
                if (t.pending.get(job.hash) == job) _ = t.pending.swapRemove(job.hash);
                if (job.kind == .tombstone) {
                    t.tombs_done = @max(t.tombs_done, job.ticket);
                    t.tombs_cond.broadcast(t.io);
                }
                if (job.stream) |s| s.releaseLocked();
            }
            t.freeJob(job);
        }
    }

    fn freeJob(t: *DiskTier, job: *Job) void {
        if (job.obj) |o| o.release();
        t.gpa.free(job.piece);
        t.gpa.free(job.key);
        t.gpa.destroy(job);
    }

    /// For `abandon_on_stop`: frees what is queued unwritten, and releases
    /// anyone waiting on a tombstone.
    fn abandonLocked(t: *DiskTier) void {
        for ([_]*std.DoublyLinkedList{ &t.tombs, &t.queue }) |list| while (list.popFirst()) |node| {
            const job: *Job = @alignCast(@fieldParentPtr("node", node));
            t.queued_bytes -= job.bytes;
            if (t.pending.get(job.hash) == job) _ = t.pending.swapRemove(job.hash);
            if (job.stream) |s| s.releaseLocked();
            t.freeJob(job);
        };
        t.tombs_done = t.tombs_queued;
        t.tombs_cond.broadcast(t.io);
    }

    /// Where a whole object, or an update, was filed: null for anything
    /// else, and for one that was not.
    fn write(t: *DiskTier, job: *Job) ?At {
        if (job.kind == .tombstone) {
            _ = t.store.putTombstone(job.key) catch |err| {
                _ = t.counters.write_errors.fetchAdd(1, .monotonic);
                storm.print("burrow: disk: writing a tombstone for {s}: {s}\n", .{ job.key, @errorName(err) });
                return null;
            };
            _ = t.counters.tombstones.fetchAdd(1, .monotonic);
            return null;
        }
        if (job.kind == .piece) {
            t.writePiece(job);
            return null;
        }
        // A block's manifest: no metadata of its own.
        if (job.kind == .manifest and job.stream.?.block != null) {
            t.writeManifest(job.stream.?, Store.block_meta);
            return null;
        }
        const obj = job.obj.?;
        const meta: disk.Meta = .{
            .code = obj.code,
            .origin_code = obj.origin_code,
            .storable = obj.storable,
            .request_time = obj.request_time,
            .response_time = obj.response_time,
            .proxy = obj.proxy,
            .req_fields = obj.req_fields,
            .resp_fields = obj.resp_fields,
        };
        if (job.kind == .manifest or job.kind == .remanifest) {
            if (job.kind == .manifest) t.writeManifest(job.stream.?, meta) else t.writeRemanifest(job, meta);
            return null;
        }
        if (job.kind == .head) {
            const filed = t.store.putHead(job.key, meta, obj.sliced.?.info, &job.cancel) catch |err| {
                _ = t.counters.write_errors.fetchAdd(1, .monotonic);
                storm.print("burrow: disk: writing the head of {s}: {s}\n", .{ job.key, @errorName(err) });
                return null;
            };
            if (filed != null) {
                _ = t.counters.written.fetchAdd(1, .monotonic);
                _ = t.counters.heads_written.fetchAdd(1, .monotonic);
            }
            // Not in memory: no place to note.
            return null;
        }
        if (job.kind == .update) update: {
            // The body the update refers to must still be the key's, and
            // the object's (else written whole).
            const ref = (t.store.refOf(job.key, job.base.?) catch null) orelse break :update;
            const len, const crc = if (obj.on_disk) |od| .{ od.len, od.record.?.crc } else .{ obj.body.len, disk.format.Crc.hash(obj.body) };
            if (!t.opts.skip_body_check and (ref.len != len or ref.crc != crc)) break :update;
            const filed = t.store.putUpdate(job.key, meta, ref, &job.cancel) catch |err| {
                _ = t.counters.write_errors.fetchAdd(1, .monotonic);
                storm.print("burrow: disk: updating {s}: {s}\n", .{ job.key, @errorName(err) });
                return null;
            };
            const pos = filed orelse return null;
            _ = t.counters.written.fetchAdd(1, .monotonic);
            _ = t.counters.updates.fetchAdd(1, .monotonic);
            return .{ .pos = pos, .body_pos = ref.pos };
        }
        // Its body was in the store alone, and is gone: a miss.
        if (obj.on_disk != null) return null;
        if (job.kind == .update) _ = t.counters.updates_whole.fetchAdd(1, .monotonic);
        const filed = t.store.putUnless(job.key, meta, obj.body, &job.cancel) catch |err| {
            _ = t.counters.write_errors.fetchAdd(1, .monotonic);
            storm.print("burrow: disk: writing {s}: {s}\n", .{ job.key, @errorName(err) });
            return null;
        };
        const pos = filed orelse return null;
        _ = t.counters.written.fetchAdd(1, .monotonic);
        return .{ .pos = pos, .body_pos = pos };
    }

    /// A stream's piece, as a fragment; a stream cut short or canceled
    /// writes nothing more.
    fn writePiece(t: *DiskTier, job: *Job) void {
        const s = job.stream.?;
        if (s.cancel.load(.acquire)) return;
        t.store.putFragment(&s.st, job.piece[0..@intCast(job.bytes)]) catch |err| {
            // Too long for the log (its first fragment would be written
            // over): not an error of the disk.
            if (err != error.TooLarge) {
                _ = t.counters.write_errors.fetchAdd(1, .monotonic);
                storm.print("burrow: disk: writing a piece of {s}: {s}\n", .{ s.key, @errorName(err) });
            }
            t.mutex.lockUncancelable(t.io);
            defer t.mutex.unlock(t.io);
            s.endLocked();
        };
    }

    /// A stream's manifest, filed unless the stream was canceled (by a
    /// newer write or a drop of the key, which then write a tombstone:
    /// replay files a manifest on disk, canceled or not).
    fn writeManifest(t: *DiskTier, s: *Stream, meta: disk.Meta) void {
        if (s.cancel.load(.acquire)) return;
        const put = if (s.block) |b| t.store.putBlock(b.key, b.info, b.index, &s.st, &s.cancel) else t.store.putManifest(s.key, meta, &s.st, &s.cancel);
        const filed = put catch |err| {
            // Too long for the log, as for a piece: not an error of the
            // disk.
            if (err != error.TooLarge) {
                _ = t.counters.write_errors.fetchAdd(1, .monotonic);
                storm.print("burrow: disk: writing the manifest of {s}: {s}\n", .{ s.key, @errorName(err) });
            }
            t.mutex.lockUncancelable(t.io);
            defer t.mutex.unlock(t.io);
            s.endLocked();
            return;
        };
        t.mutex.lockUncancelable(t.io);
        defer t.mutex.unlock(t.io);
        if (t.streams.get(s.hash) == s) _ = t.streams.swapRemove(s.hash);
        if (filed != null) {
            s.filed = true;
            _ = t.counters.written.fetchAdd(1, .monotonic);
            _ = (if (s.block != null) &t.counters.blocks_written else &t.counters.streams_written).fetchAdd(1, .monotonic);
        } else if (s.block != null) _ = t.counters.blocks_lost.fetchAdd(1, .monotonic);
    }

    /// A freshened object in fragments (`OnDisk`): its manifest written
    /// again, with the new metadata, over the same fragments, filed only
    /// if the first is still live and the write not canceled. Else the
    /// key stays dropped (`queueObject` took its entry): a miss.
    fn writeRemanifest(t: *DiskTier, job: *Job, meta: disk.Meta) void {
        const od = job.obj.?.on_disk.?;
        var st = disk.store.Stream.ofFrags(t.gpa, od.frags) catch {
            _ = t.counters.write_errors.fetchAdd(1, .monotonic);
            return;
        };
        defer st.deinit(t.gpa);
        const filed = t.store.putManifest(job.key, meta, &st, &job.cancel) catch |err| {
            // Its first fragment about to be written over: not an error
            // of the disk.
            if (err != error.TooLarge) {
                _ = t.counters.write_errors.fetchAdd(1, .monotonic);
                storm.print("burrow: disk: writing the manifest of {s} again: {s}\n", .{ job.key, @errorName(err) });
            }
            return;
        };
        if (filed != null) {
            _ = t.counters.written.fetchAdd(1, .monotonic);
            _ = t.counters.updates.fetchAdd(1, .monotonic);
            _ = t.counters.fragmented_updates.fetchAdd(1, .monotonic);
        }
    }

    /// A fragment of a hit that could not be read (`OnDisk.readFragment`).
    fn fragmentFailed(t: *DiskTier, err: anyerror) error{DiskReadFailed} {
        _ = t.counters.read_failures.fetchAdd(1, .monotonic);
        storm.print("burrow: disk: reading a fragment: {s}\n", .{@errorName(err)});
        return error.DiskReadFailed;
    }

    fn checkpointLoop(t: *DiskTier) void {
        const every_ms: i64 = cast(i64, t.opts.checkpoint_interval_s) * 1000;
        if (every_ms == 0) return;
        var waited: i64 = 0;
        while (!t.stopping.load(.acquire)) {
            t.io.sleep(.fromMilliseconds(100), .awake) catch return;
            waited += 100;
            if (waited < every_ms) continue;
            waited = 0;
            t.store.checkpoint() catch |err| {
                _ = t.counters.checkpoint_errors.fetchAdd(1, .monotonic);
                storm.print("burrow: disk: checkpoint: {s}\n", .{@errorName(err)});
            };
        }
    }
};

// ---------------------------------------------------------------- tests

const testing = std.testing;
const rfc = @import("rfc.zig");

test "pending jobs: a deep queue drained, then steady writes, keep lookups short" {
    // As `DiskTier` uses `Pending`: a queue grown deep (many keys), drained
    // to a few, then a key added for each write queued and removed as it
    // is written, while lookups ask for keys not queued. With
    // `std.AutoHashMapUnmanaged` here the later lookups walk the slots the
    // deep queue left, and this check fails (they took about 1600 times
    // the first).
    const gpa = std.testing.allocator;
    var m: Pending = .empty;
    defer m.deinit(gpa);
    var job: Job = undefined;
    var prng: std.Random.DefaultPrng = .init(3);
    const r = prng.random();
    const deep = 50_000;
    const few = 100;
    const keys = try gpa.alloc(KeyHash, deep);
    defer gpa.free(keys);
    for (keys) |*k| {
        k.* = r.int(KeyHash);
        try m.put(gpa, k.*, &job);
    }
    for (keys[few..]) |k| _ = m.swapRemove(k);
    const Lookups = struct {
        fn time(map: *const Pending, rand: std.Random, io: Io) u64 {
            var best: u64 = std.math.maxInt(u64);
            for (0..5) |_| {
                const t0 = Io.Clock.awake.now(io);
                for (0..2000) |_| std.mem.doNotOptimizeAway(map.get(rand.int(KeyHash)));
                best = @min(best, cast(u64, t0.durationTo(Io.Clock.awake.now(io)).toNanoseconds()));
            }
            return best;
        }
    };
    // Against a map that only ever held the few; the fastest of a few
    // short runs each, so that a stall of the machine counts for neither.
    var fresh: Pending = .empty;
    defer fresh.deinit(gpa);
    for (keys[0..few]) |k| try fresh.put(gpa, k, &job);
    const first = Lookups.time(&fresh, r, std.testing.io);
    for (0..20 * deep) |n| {
        const at = n % few;
        _ = m.swapRemove(keys[at]);
        keys[at] = r.int(KeyHash);
        try m.put(gpa, keys[at], &job);
    }
    try std.testing.expectEqual(cast(usize, few), m.count());
    const later = Lookups.time(&m, r, std.testing.io);
    try std.testing.expect(later <= 4 * first);
}

test "request fields kept: only what Vary names, and Authorization's presence" {
    var a: std.heap.ArenaAllocator = .init(testing.allocator);
    defer a.deinit();
    const req = [_]Field{
        .{ .name = "Accept-Encoding", .value = "gzip" },
        .{ .name = "Cookie", .value = "session=secret" },
        .{ .name = "Authorization", .value = "Bearer secret" },
        .{ .name = "User-Agent", .value = "x" },
    };
    const resp = [_]Field{ .{ .name = "Vary", .value = "accept-encoding" }, .{ .name = "Cache-Control", .value = "public" } };
    const kept = try rfc.keptRequestFields(a.allocator(), testing.allocator, &req, &resp);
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

test "request fields of a response whose 304 varies by more" {
    var a: std.heap.ArenaAllocator = .init(testing.allocator);
    defer a.deinit();
    const was = [_]Field{.{ .name = "Vary", .value = "Accept-Encoding" }};
    const now = [_]Field{.{ .name = "Vary", .value = "Accept-Encoding, X-Lang, Authorization" }};
    const first = [_]Field{ .{ .name = "Accept-Encoding", .value = "gzip" }, .{ .name = "X-Lang", .value = "en" }, .{ .name = "Authorization", .value = "a" } };
    const later = [_]Field{ .{ .name = "Accept-Encoding", .value = "gzip" }, .{ .name = "X-Lang", .value = "en" }, .{ .name = "Authorization", .value = "b" } };
    const kept = try rfc.keptRequestFields(a.allocator(), testing.allocator, &first, &was);
    const got = try rfc.freshenedRequestFields(a.allocator(), kept, &was, &later, &now);
    try testing.expect(rfc.varyMatches(&later, got, &now));
    try testing.expect(!rfc.varyMatches(&first, got, &now));
    // Not for a request without them: what the kept ones alone say.
    try testing.expect(!rfc.varyMatches(later[0..1], got, &now));
    try testing.expect(rfc.varyMatches(later[0..1], kept[0..1], &now));
    // Vary as it was: the first request's stay.
    const same = try rfc.freshenedRequestFields(a.allocator(), kept, &was, &later, &was);
    try testing.expect(rfc.varyMatches(&first, same, &was));
    try testing.expect(http.has(same, "Authorization"));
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

/// Waits for the writer to have taken every job queued.
fn waitTaken(t: *DiskTier) !void {
    for (0..400) |_| {
        {
            t.mutex.lockUncancelable(t.io);
            defer t.mutex.unlock(t.io);
            if (t.queue.first == null) return;
        }
        try testing.io.sleep(.fromMilliseconds(5), .awake);
    }
    return error.NeverTaken;
}

/// Waits for the writer to have written `n` objects in all.
fn waitWritten(t: *DiskTier, n: u64) !void {
    for (0..400) |_| {
        if (t.counters.written.load(.acquire) >= n) return;
        try testing.io.sleep(.fromMilliseconds(5), .awake);
    }
    return error.NeverWritten;
}

test "a sliced object's head is read as one, with no body, never as an object" {
    for ([_]bool{ false, true }) |control| {
        var tt = try TestTier.init();
        defer tt.deinit();
        const t = try tt.open(.{ .checkpoint_interval_s = 0, .heads_as_objects = control });
        defer t.stop();
        const key = "GET:http://big/1";
        const meta: disk.Meta = .{ .code = 200, .origin_code = 200, .storable = true, .request_time = 1, .response_time = 2, .proxy = "", .req_fields = &.{}, .resp_fields = &.{} };
        const info: disk.store.SliceInfo = .{ .length = 10 << 20, .block_bytes = 4 << 20, .id = 5 };
        _ = (try t.store.putHead(key, meta, info, null)).?;
        const hit = (try t.find(key)).?;
        defer hit.obj.release();
        // Control: read as an object, its body the head's 24 bytes.
        try testing.expectEqual(@as(usize, if (control) 24 else 0), hit.obj.body.len);
        try testing.expectEqual(control, hit.obj.sliced == null);
        if (hit.obj.sliced) |sl| {
            try testing.expectEqual(info, sl.info);
            try testing.expectEqualStrings(key, sl.key);
        }
    }
}

test "a head kept or freshened is written as a head, and written again as one near eviction, never promoted" {
    for ([_]bool{ false, true }) |control| {
        var tt = try TestTier.init();
        defer tt.deinit();
        const t = try tt.open(.{ .checkpoint_interval_s = 0, .heads_queued_as_objects = control, .rewrite_window_pct = 100 });
        defer t.stop();
        const key = "GET:http://big/1";
        const info: disk.store.SliceInfo = .{ .length = 10 << 20, .block_bytes = 4 << 20, .id = 9 };
        const head = try CacheObj.create(testing.allocator, .{
            .body = "",
            .req_fields = &.{},
            .resp_fields = &.{.{ .name = "ETag", .value = "\"a\"" }},
            .code = 200,
            .origin_code = 200,
            .request_time = 1,
            .response_time = 2,
            .storable = true,
            .sliced = &.{ .info = info, .key = key },
        });
        defer head.release();
        for ([_]bool{ false, true }) |freshened| {
            const before = t.counters.written.load(.monotonic);
            if (freshened) t.freshen(key, head) else t.keep(key, head);
            try waitWritten(t, before + 1);
            var arena: std.heap.ArenaAllocator = .init(testing.allocator);
            defer arena.deinit();
            const f = (try t.store.get(arena.allocator(), key)).?;
            // Control: written as an object, with an empty body.
            try testing.expectEqual(control, f.head == null);
            if (control) continue;
            try testing.expectEqual(info, f.head.?);
            // Read back (within the whole log's rewrite window): queued to
            // be written again, as a head (docs/slicing.md, step 3), and
            // memory never takes it. Control: `no_slice_rewrite`.
            for ([_]bool{ true, false }) |rewrite| {
                t.opts.no_slice_rewrite = !rewrite;
                const rewrites = t.counters.rewrites.load(.monotonic);
                const written = t.counters.written.load(.monotonic);
                const hit = (try t.find(key)).?;
                defer hit.obj.release();
                try testing.expectEqual(rewrites + (if (rewrite) @as(u64, 1) else 0), t.counters.rewrites.load(.monotonic));
                try testing.expect((hit.from == .job) == rewrite);
                var mem: NoMem = .{};
                t.promote(key, hit, &mem);
                try testing.expect(!mem.added);
                if (!rewrite) continue;
                try waitWritten(t, written + 1);
                var a2: std.heap.ArenaAllocator = .init(testing.allocator);
                defer a2.deinit();
                try testing.expectEqual(info, (try t.store.get(a2.allocator(), key)).?.head.?);
            }
        }
    }
}

/// A memory cache that notes whether `promote` gave it anything.
const NoMem = struct {
    added: bool = false,
    fn add(m: *NoMem, _: []const u8, _: *CacheObj) !void {
        m.added = true;
    }
};

// docs/index-size.md, step 7B: objects written as they arrive.

fn streamOpts() Options {
    return .{ .checkpoint_interval_s = 0, .max_streamed_bytes = 1 << 20, .stream_piece_bytes = 16 * 1024 };
}

fn streamBody() [100 * 1024 + 17]u8 {
    var b: [100 * 1024 + 17]u8 = undefined;
    for (&b, 0..) |*x, i| x.* = @truncate(i * 7 + i / 251);
    return b;
}

/// Feeds `body` in uneven bites; all of it, or `short` bytes less.
fn feedAll(s: *Stream, body: []const u8, short: usize) void {
    var at: usize = 0;
    const end = body.len - short;
    while (at < end) {
        const n = @min(7001, end - at);
        s.feed(body[at..][0..n]);
        at += n;
    }
}

/// What the store has for `key`: its body read through the fragments
/// (null if not an object in fragments), or error.NotFound.
fn readStreamed(t: *DiskTier, key: []const u8) !?[]u8 {
    var arena_state: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena_state.deinit();
    const f = try t.store.get(arena_state.allocator(), key) orelse return error.NotFound;
    if (f.frags.len == 0) return null;
    var r = t.store.bodyReader(f);
    const out = try testing.allocator.alloc(u8, @intCast(r.remaining()));
    errdefer testing.allocator.free(out);
    var at: usize = 0;
    while (at < out.len) at += try r.read(out[at..]);
    return out;
}

test "a stream is written in fragments, and read back after a restart; a hit on it is read a fragment at a time, never into memory" {
    // Control: streams off (`max_streamed_bytes` 0): none begins.
    var off = try TestTier.init();
    defer off.deinit();
    {
        var o = streamOpts();
        o.max_streamed_bytes = 0;
        const t = try off.open(o);
        defer t.stop();
        try testing.expectEqual(null, t.beginStream("GET:http://big/1", 1000));
    }
    var tt = try TestTier.init();
    defer tt.deinit();
    const body = streamBody();
    {
        const t = try tt.open(streamOpts());
        defer t.stop();
        // Past half the log: refused.
        try testing.expectEqual(null, t.beginStream("GET:http://big/0", t.store.sb.logLen() / 2 + 1));
        const s = t.beginStream("GET:http://big/1", body.len).?;
        feedAll(s, &body, 0);
        const meta = try testObj("", 200);
        defer meta.release();
        s.finish(meta);
        try waitWritten(t, 1);
        try testing.expectEqual(1, t.counters.streams_written.load(.monotonic));
        const small = try testObj("small", 200);
        defer small.release();
        t.keep("GET:http://small/1", small);
        try waitWritten(t, 2);
    }
    // Every hit near eviction would be written again (`rewrite_window_pct`
    // 100), and promoted: a small one is, not one in fragments.
    var o = streamOpts();
    o.rewrite_window_pct = 100;
    const t = try tt.open(o);
    defer t.stop();
    var mem: MemCache = .init(testing.allocator, testing.io, 1 << 20);
    defer mem.deinit();
    // The writer is held before the rewrite is filed, so that it is still
    // pending at `promote` (else the hit is refused).
    var gate: Gate = .{};
    t.store.hooks.after_write = .{ .ctx = &gate, .f = Gate.hook };
    defer gate.open.store(true, .release);
    {
        const small = (try t.find("GET:http://small/1")).?;
        defer small.obj.release();
        try testing.expectEqual(1, t.counters.rewrites.load(.monotonic));
        t.promote("GET:http://small/1", small, &mem);
        gate.open.store(true, .release);
        const in_mem = mem.get("GET:http://small/1").?;
        in_mem.release();
    }
    const got = (try readStreamed(t, "GET:http://big/1")).?;
    defer testing.allocator.free(got);
    try testing.expectEqualSlices(u8, &body, got);
    const hit = (try t.find("GET:http://big/1")).?;
    defer hit.obj.release();
    try testing.expectEqual(1, t.counters.fragmented_hits.load(.monotonic));
    try testing.expectEqual(1, t.counters.rewrites.load(.monotonic));
    try testing.expectEqual(.pos, std.meta.activeTag(hit.from));
    try testing.expectEqualStrings("", hit.obj.body);
    const read = try readOnDisk(hit.obj.on_disk.?);
    defer testing.allocator.free(read);
    try testing.expectEqualSlices(u8, &body, read);
    t.promote("GET:http://big/1", hit, &mem);
    try testing.expectEqual(null, mem.get("GET:http://big/1"));
}

/// A hit in fragments read the way the handler sends it, a fragment at a
/// time.
fn readOnDisk(od: *const OnDisk) ![]u8 {
    const out = try testing.allocator.alloc(u8, @intCast(od.len));
    errdefer testing.allocator.free(out);
    const buf = try testing.allocator.alloc(u8, od.longestFragment());
    defer testing.allocator.free(buf);
    var at: usize = 0;
    for (0..od.frags.len) |i| {
        const piece = try od.readFragment(i, buf);
        @memcpy(out[at..][0..piece.len], piece);
        at += piece.len;
    }
    try testing.expectEqual(out.len, at);
    return out;
}

/// Writes `body` as a stream under `key`, and waits for it.
fn writeStreamed(t: *DiskTier, key: []const u8, body: []const u8, written: u64) !void {
    const s = t.beginStream(key, body.len).?;
    feedAll(s, body, 0);
    const meta = try testObj("", 200);
    defer meta.release();
    s.finish(meta);
    try waitWritten(t, written);
}

test "a damaged fragment of a hit fails its read, the fragments before it whole, and the object is dropped" {
    // Control: bodies not checked (`verify_bodies` off): the damaged
    // byte is read, and the object stays.
    for ([_]bool{ false, true }) |control| {
        var tt = try TestTier.init();
        defer tt.deinit();
        const body = streamBody();
        var o = streamOpts();
        o.verify_bodies = !control;
        const t = try tt.open(o);
        defer t.stop();
        try writeStreamed(t, "GET:http://big/1", &body, 1);
        const hit = (try t.find("GET:http://big/1")).?;
        defer hit.obj.release();
        const od = hit.obj.on_disk.?;
        try testing.expect(3 <= od.frags.len);
        const f = od.frags[1];
        var b: [1]u8 = undefined;
        _ = try t.store.file.readPositionalAll(testing.io, &b, f.off + disk.format.header_len + 5);
        b[0] ^= 0xff;
        try t.store.file.writePositionalAll(testing.io, &b, f.off + disk.format.header_len + 5);
        const buf = try testing.allocator.alloc(u8, od.longestFragment());
        defer testing.allocator.free(buf);
        try testing.expectEqualSlices(u8, body[0..od.frags[0].len], try od.readFragment(0, buf));
        if (control) {
            const piece = try od.readFragment(1, buf);
            try testing.expectEqual(b[0], piece[5]);
            const again = (try t.lookup("GET:http://big/1")).?;
            again.release();
        } else {
            try testing.expectError(error.DiskReadFailed, od.readFragment(1, buf));
            try testing.expectEqual(1, t.counters.read_failures.load(.monotonic));
            try testing.expectEqual(null, try t.lookup("GET:http://big/1"));
        }
    }
}

/// A hit's body read as the handler does without room: part by part, in
/// small pieces, from `start` in each.
fn readPieces(od: *const OnDisk, start: u64, out: []u8) ![]u8 {
    var buf: [10_000]u8 = undefined;
    var n: usize = 0;
    for (0..od.parts()) |i| {
        var r = od.partReader(i, start);
        while (0 < r.remaining()) {
            const b = try od.readPart(&r, &buf);
            @memcpy(out[n..][0..b.len], b);
            n += b.len;
        }
    }
    return out[0..n];
}

test "a hit there is no room for stays in the store: sent in pieces, freshened by a 304 over the same body" {
    var tt = try TestTier.init();
    defer tt.deinit();
    const body = streamBody();
    var out: [body.len]u8 = undefined;
    const key = "GET:http://whole/1";
    {
        var o = streamOpts();
        o.no_stop_checkpoint = true;
        const t = try tt.open(o);
        defer t.stop();
        const obj = try testObj(&body, 200);
        defer obj.release();
        t.keep(key, obj);
        try waitWritten(t, 1);
        const small = try testObj("small", 200);
        defer small.release();
        t.keep("GET:http://small/1", small);
        try waitWritten(t, 2);
        // Control: with no limit, whole.
        const had = cacheobj.outside.held();
        {
            const hit = (try t.findWithin(key, 0)).?;
            defer hit.obj.release();
            try testing.expectEqual(null, hit.obj.on_disk);
            try testing.expectEqualSlices(u8, &body, hit.obj.body);
            // Counted once.
            try testing.expectEqual(had + hit.obj.size, cacheobj.outside.held());
        }
        try testing.expectEqual(had, cacheobj.outside.held());
        // A small one is read whole all the same.
        const s = (try t.findWithin("GET:http://small/1", 1)).?;
        defer s.obj.release();
        try testing.expectEqualStrings("small", s.obj.body);
        const hit = (try t.findWithin(key, 1)).?;
        defer hit.obj.release();
        const od = hit.obj.on_disk.?;
        try testing.expectEqualStrings("", hit.obj.body);
        try testing.expectEqual(1, od.parts());
        try testing.expectEqualSlices(u8, &body, try readPieces(od, 0, &out));
        try testing.expectEqualSlices(u8, body[70_001..], try readPieces(od, 70_001, &out));
        const fresh = try CacheObj.create(testing.allocator, .{
            .body = "",
            .req_fields = hit.obj.req_fields,
            .resp_fields = &.{ .{ .name = "Cache-Control", .value = "max-age=60" }, .{ .name = "X-Freshened", .value = "1" } },
            .code = 200,
            .origin_code = 304,
            .request_time = 200,
            .response_time = 201,
            .storable = true,
            .on_disk = od,
        });
        defer fresh.release();
        t.freshen(key, fresh);
        try waitWritten(t, 3);
        try testing.expectEqual(1, t.counters.updates.load(.monotonic));
        // Dropped meanwhile, there is no body to write: never an empty one.
        t.awaitTombstone(t.drop(key));
        t.freshen(key, fresh);
        try testing.expectEqual(null, try t.find(key));
        t.keep(key, obj);
        try waitWritten(t, 4);
        const again = (try t.findWithin(key, 1)).?;
        defer again.obj.release();
        const fresh2 = try CacheObj.create(testing.allocator, .{
            .body = "",
            .req_fields = hit.obj.req_fields,
            .resp_fields = fresh.resp_fields,
            .code = 200,
            .origin_code = 304,
            .request_time = 200,
            .response_time = 201,
            .storable = true,
            .on_disk = again.obj.on_disk,
        });
        defer fresh2.release();
        t.freshen(key, fresh2);
        try waitWritten(t, 5);
    }
    // After a crash.
    const t = try tt.open(streamOpts());
    defer t.stop();
    const whole = (try t.find(key)).?;
    defer whole.obj.release();
    try testing.expectEqualStrings("1", http.get(whole.obj.resp_fields, "X-Freshened").?);
    try testing.expectEqualSlices(u8, &body, whole.obj.body);
    const hit = (try t.findWithin(key, 1)).?;
    defer hit.obj.release();
    try testing.expectEqualSlices(u8, &body, try readPieces(hit.obj.on_disk.?, 0, &out));
}

test "a damaged part read in pieces fails at its last one, and the object is dropped: in a record, and in fragments" {
    // Control: bodies not checked: read to the end, the damage in it.
    for ([_]bool{ false, true }) |control| for ([_]bool{ false, true }) |streamed| {
        var tt = try TestTier.init();
        defer tt.deinit();
        const body = streamBody();
        const key = "GET:http://big/1";
        var o = streamOpts();
        o.verify_bodies = !control;
        const t = try tt.open(o);
        defer t.stop();
        if (streamed) try writeStreamed(t, key, &body, 1) else {
            const obj = try testObj(&body, 200);
            defer obj.release();
            t.keep(key, obj);
            try waitWritten(t, 1);
        }
        const hit = (try t.findWithin(key, 1)).?;
        defer hit.obj.release();
        const od = hit.obj.on_disk.?;
        const at = if (streamed) od.frags[0].off + disk.format.header_len + 5 else od.record.?.off + 5;
        var b: [1]u8 = undefined;
        _ = try t.store.file.readPositionalAll(testing.io, &b, at);
        b[0] ^= 0xff;
        try t.store.file.writePositionalAll(testing.io, &b, at);
        var out: [body.len]u8 = undefined;
        if (control) {
            const got = try readPieces(od, 0, &out);
            try testing.expectEqual(body.len, got.len);
            try testing.expectEqual(b[0], got[5]);
            continue;
        }
        var buf: [10_000]u8 = undefined;
        var r = od.partReader(0, 0);
        while (buf.len < r.remaining()) _ = try od.readPart(&r, &buf);
        try testing.expectError(error.DiskReadFailed, od.readPart(&r, &buf));
        try testing.expectEqual(null, try t.find(key));
    };
}

test "a hit in fragments freshened by a 304, then dropped: gone after a crash" {
    var tt = try TestTier.init();
    defer tt.deinit();
    const body = streamBody();
    {
        var o = streamOpts();
        o.no_stop_checkpoint = true;
        const t = try tt.open(o);
        defer t.stop();
        try writeStreamed(t, "GET:http://big/1", &body, 1);
        try t.store.checkpoint();
        const hit = (try t.find("GET:http://big/1")).?;
        defer hit.obj.release();
        const fresh = try CacheObj.create(testing.allocator, .{
            .body = "",
            .req_fields = hit.obj.req_fields,
            .resp_fields = &.{.{ .name = "Cache-Control", .value = "max-age=60" }},
            .code = 200,
            .origin_code = 304,
            .request_time = 200,
            .response_time = 201,
            .storable = true,
            .on_disk = hit.obj.on_disk,
        });
        defer fresh.release();
        t.freshen("GET:http://big/1", fresh);
        try waitWritten(t, 2);
        t.awaitTombstone(t.drop("GET:http://big/1"));
    }
    const t = try tt.open(streamOpts());
    defer t.stop();
    try testing.expectEqual(null, try t.find("GET:http://big/1"));
}

test "a hit in fragments freshened by a 304: its manifest written again over the same fragments, replayed after a crash" {
    // Control: the freshened object dropped instead (`no_remanifest`):
    // gone after the crash.
    for ([_]bool{ false, true }) |control| {
        var tt = try TestTier.init();
        defer tt.deinit();
        const body = streamBody();
        {
            var o = streamOpts();
            o.no_stop_checkpoint = true;
            o.no_remanifest = control;
            const t = try tt.open(o);
            defer t.stop();
            try writeStreamed(t, "GET:http://big/1", &body, 1);
            try t.store.checkpoint();
            const hit = (try t.find("GET:http://big/1")).?;
            defer hit.obj.release();
            const fresh = try CacheObj.create(testing.allocator, .{
                .body = "",
                .req_fields = hit.obj.req_fields,
                .resp_fields = &.{ .{ .name = "Cache-Control", .value = "max-age=60" }, .{ .name = "X-Freshened", .value = "1" } },
                .code = 200,
                .origin_code = 304,
                .request_time = 200,
                .response_time = 201,
                .storable = true,
                .on_disk = hit.obj.on_disk,
            });
            defer fresh.release();
            t.freshen("GET:http://big/1", fresh);
            if (control) {
                for (0..400) |_| {
                    if (t.counters.tombstones.load(.acquire) == 1) break;
                    try testing.io.sleep(.fromMilliseconds(5), .awake);
                }
                try testing.expectEqual(1, t.counters.tombstones.load(.acquire));
            } else {
                try waitWritten(t, 2);
                try testing.expectEqual(1, t.counters.fragmented_updates.load(.monotonic));
            }
        }
        const t = try tt.open(streamOpts());
        defer t.stop();
        const got = try t.find("GET:http://big/1");
        if (control) {
            try testing.expectEqual(null, got);
            continue;
        }
        const hit = got.?;
        defer hit.obj.release();
        try testing.expectEqualStrings("1", http.get(hit.obj.resp_fields, "X-Freshened").?);
        try testing.expectEqual(201, hit.obj.response_time);
        const read = try readOnDisk(hit.obj.on_disk.?);
        defer testing.allocator.free(read);
        try testing.expectEqualSlices(u8, &body, read);
    }
}

test "a stream fed short, or abandoned, leaves no manifest, and the key's older object stays gone after a crash" {
    // Control: no tombstone for the stream cut short (`no_tombstones`):
    // the older object comes back.
    for ([_]bool{ false, true }) |control| for ([_]bool{ false, true }) |abandon| {
        var tt = try TestTier.init();
        defer tt.deinit();
        const body = streamBody();
        {
            var o = streamOpts();
            o.no_tombstones = control;
            o.no_stop_checkpoint = true;
            const t = try tt.open(o);
            defer t.stop();
            const old = try testObj("the old one", 200);
            defer old.release();
            t.keep("GET:http://big/1", old);
            try waitWritten(t, 1);
            try t.store.checkpoint();
            const s = t.beginStream("GET:http://big/1", body.len).?;
            feedAll(s, &body, 100);
            if (abandon) s.abandon() else s.finish(old);
            try testing.expectEqual(1, t.counters.streams_abandoned.load(.monotonic));
        }
        const t = try tt.open(streamOpts());
        defer t.stop();
        if (control) {
            try testing.expectEqual(null, try readStreamed(t, "GET:http://big/1"));
        } else try testing.expectError(error.NotFound, readStreamed(t, "GET:http://big/1"));
    };
}

test "a stream is canceled by a newer object or a drop of the key, and stays gone after a crash" {
    // Control: streams are left going (`no_stream_cancel`): the manifest
    // is filed over the newer object, or after the drop.
    for ([_]bool{ false, true }) |control| for ([_]bool{ false, true }) |by_drop| {
        var tt = try TestTier.init();
        defer tt.deinit();
        const body = streamBody();
        {
            var o = streamOpts();
            o.no_stream_cancel = control;
            o.no_stop_checkpoint = true;
            const t = try tt.open(o);
            defer t.stop();
            const s = t.beginStream("GET:http://big/1", body.len).?;
            feedAll(s, &body, 1000);
            const newer = try testObj("newer", 200);
            defer newer.release();
            if (by_drop) t.awaitTombstone(t.drop("GET:http://big/1")) else t.keep("GET:http://big/1", newer);
            s.feed(body[body.len - 1000 ..]);
            s.finish(newer);
        }
        const t = try tt.open(streamOpts());
        defer t.stop();
        const got = readStreamed(t, "GET:http://big/1");
        if (control) {
            const g = (try got).?;
            testing.allocator.free(g);
        } else if (by_drop) {
            try testing.expectError(error.NotFound, got);
        } else {
            try testing.expectEqual(null, try got);
            const o = (try t.lookup("GET:http://big/1")).?;
            defer o.release();
            try testing.expectEqualStrings("newer", o.body);
        }
    };
}

test "a second stream of a key is refused while the first is written" {
    // Control: it replaces the first (`stream_replaces`), whose manifest
    // is then not filed.
    for ([_]bool{ false, true }) |control| {
        var tt = try TestTier.init();
        defer tt.deinit();
        var o = streamOpts();
        o.stream_replaces = control;
        const t = try tt.open(o);
        defer t.stop();
        const body = streamBody();
        const meta = try testObj("", 200);
        defer meta.release();
        const first = t.beginStream("GET:http://big/1", body.len).?;
        feedAll(first, &body, 0);
        const second = t.beginStream("GET:http://big/1", body.len);
        try testing.expectEqual(control, second != null);
        if (second) |s2| s2.abandon();
        first.finish(meta);
        t.quiesceForTest();
        try testing.expectEqual(@as(u64, if (control) 0 else 1), t.counters.streams_written.load(.monotonic));
        try testing.expectEqual(@as(u64, if (control) 0 else 1), t.counters.streams_refused.load(.monotonic));
    }
}

test "a stream that would fill more than half the queue is cut short" {
    // Control: streams may fill all of it (`stream_whole_queue`).
    for ([_]bool{ false, true }) |control| {
        var tt = try TestTier.init();
        defer tt.deinit();
        var o = streamOpts();
        o.stream_whole_queue = control;
        o.queue_bytes = 16 * 1024;
        const t = try tt.open(o);
        defer t.stop();
        const body = streamBody();
        const meta = try testObj("", 200);
        defer meta.release();
        // One piece: the whole queue's bytes.
        const s = t.beginStream("GET:http://big/1", 16 * 1024).?;
        s.feed(body[0 .. 16 * 1024]);
        s.finish(meta);
        t.quiesceForTest();
        try testing.expectEqual(@as(u64, if (control) 1 else 0), t.counters.streams_written.load(.monotonic));
        try testing.expectEqual(@as(u64, if (control) 0 else 1), t.counters.dropped.load(.monotonic));
    }
}

/// An `after_write` hook: each write takes `ms` more.
const SlowWrites = struct {
    io: Io,
    ms: i64,
    fn hook(ctx: *anyopaque) void {
        const w: *SlowWrites = @ptrCast(@alignCast(ctx));
        w.io.sleep(.fromMilliseconds(w.ms), .awake) catch {};
    }
};

test "a stream's piece waits for room while the writer catches up, and is written" {
    // Control: no waiting (`queue_wait_ms` 0): the burst is cut short.
    for ([_]bool{ false, true }) |control| {
        var tt = try TestTier.init();
        defer tt.deinit();
        var slow: SlowWrites = .{ .io = testing.io, .ms = 5 };
        var o = streamOpts();
        o.queue_bytes = 64 * 1024; // two pieces for streams
        o.queue_wait_ms = if (control) 0 else 5000;
        o.hooks.after_write = .{ .ctx = &slow, .f = SlowWrites.hook };
        const t = try tt.open(o);
        defer t.stop();
        const body = streamBody();
        const meta = try testObj("", 200);
        defer meta.release();
        // Seven pieces at once, faster than the writer takes them.
        const s = t.beginStream("GET:http://big/1", body.len).?;
        feedAll(s, &body, 0);
        s.finish(meta);
        t.quiesceForTest();
        try testing.expectEqual(@as(u64, if (control) 0 else 1), t.counters.streams_written.load(.monotonic));
        try testing.expectEqual(@as(u64, if (control) 1 else 0), t.counters.streams_abandoned.load(.monotonic));
        if (!control) try testing.expect(0 < t.counters.queue_waits.load(.monotonic));
    }
}

test "a stream's piece waits for room at most queue_wait_ms, then the stream is cut short" {
    // Control: a wait longer than the writer's: it waits, and is written.
    for ([_]bool{ false, true }) |control| {
        var tt = try TestTier.init();
        defer tt.deinit();
        var slow: SlowWrites = .{ .io = testing.io, .ms = 200 };
        var o = streamOpts();
        o.queue_bytes = 64 * 1024;
        o.queue_wait_ms = if (control) 10_000 else 10;
        o.hooks.after_write = .{ .ctx = &slow, .f = SlowWrites.hook };
        const t = try tt.open(o);
        defer t.stop();
        const body = streamBody();
        const meta = try testObj("", 200);
        defer meta.release();
        const s = t.beginStream("GET:http://big/1", body.len).?;
        const t0 = Io.Clock.awake.now(testing.io);
        feedAll(s, &body, 0);
        const fed_ms = t0.durationTo(Io.Clock.awake.now(testing.io)).toMilliseconds();
        s.finish(meta);
        t.quiesceForTest();
        if (control) {
            try testing.expectEqual(1, t.counters.streams_written.load(.monotonic));
            // It waited out the writer's 200 ms writes.
            try testing.expect(150 <= fed_ms);
        } else {
            try testing.expectEqual(1, t.counters.streams_abandoned.load(.monotonic));
            // One 10 ms wait, not the writer's 200 ms.
            try testing.expect(fed_ms < 150);
        }
    }
}

test "a whole object kept while the queue is full waits for room, and is written" {
    // Control: no waiting (`queue_wait_ms` 0): it is dropped.
    for ([_]bool{ false, true }) |control| {
        var tt = try TestTier.init();
        defer tt.deinit();
        var slow: SlowWrites = .{ .io = testing.io, .ms = 100 };
        const t = try tt.open(.{ .queue_bytes = 64 * 1024, .queue_wait_ms = if (control) 0 else 10_000 });
        defer t.stop();
        t.store.hooks.after_write = .{ .ctx = &slow, .f = SlowWrites.hook };
        const big: [60 * 1024]u8 = @splat('a');
        const a = try testObj(&big, 200);
        defer a.release();
        // One being written, one filling the queue.
        t.keep("GET:http://a0", a);
        try waitTaken(t);
        t.keep("GET:http://a1", a);
        // 5 KiB: past the room left.
        const five: [5 * 1024]u8 = @splat('c');
        const c = try testObj(&five, 200);
        defer c.release();
        t.keep("GET:http://c", c);
        try testing.expectEqual(@as(u64, if (control) 1 else 0), t.counters.dropped.load(.monotonic));
        const got = try t.lookup("GET:http://c");
        defer if (got) |o| o.release();
        try testing.expectEqual(!control, got != null);
        if (!control) try testing.expect(0 < t.counters.queue_waits.load(.monotonic));
    }
}

fn keepFor(t: *DiskTier, key: []const u8, obj: *CacheObj) void {
    t.keep(key, obj);
}

test "a whole object waiting for room gives way to a newer one of its key" {
    // Control (`unordered_waits`): the older one, queued after the
    // newer, takes its place.
    for ([_]bool{ false, true }) |control| {
        var tt = try TestTier.init();
        defer tt.deinit();
        const t = try tt.open(.{ .queue_bytes = 64 * 1024, .unordered_waits = control });
        defer t.stop();
        // The writer is held after writing a0, with a1 filling the queue.
        var gate: Gate = .{};
        t.store.hooks.after_write = .{ .ctx = &gate, .f = Gate.hook };
        // A failed check lets the writer go, or `stop` waits for it.
        errdefer gate.open.store(true, .release);
        const big: [60 * 1024]u8 = @splat('a');
        const a = try testObj(&big, 200);
        defer a.release();
        t.keep("GET:http://a0", a);
        for (0..400) |_| {
            if (gate.held.load(.acquire)) break;
            try testing.io.sleep(.fromMilliseconds(5), .awake);
        }
        try testing.expect(gate.held.load(.acquire));
        t.keep("GET:http://a1", a);
        // Version one, 5 KiB: no room, it waits.
        const one: [5 * 1024]u8 = @splat('1');
        const v1 = try testObj(&one, 200);
        defer v1.release();
        var f = try testing.io.concurrent(keepFor, .{ t, "GET:http://k", v1 });
        errdefer {
            gate.open.store(true, .release);
            f.await(testing.io);
        }
        for (0..400) |_| {
            if (t.counters.queue_waits.load(.acquire) == 1) break;
            try testing.io.sleep(.fromMilliseconds(5), .awake);
        }
        try testing.expectEqual(1, t.counters.queue_waits.load(.acquire));
        // Version two, smaller, fits the room left: queued at once.
        const v2 = try testObj("2", 200);
        defer v2.release();
        t.keep("GET:http://k", v2);
        gate.open.store(true, .release);
        f.await(testing.io);
        const got = (try t.lookup("GET:http://k")).?;
        defer got.release();
        try testing.expectEqualStrings(if (control) &one else "2", got.body);
    }
}

test "a stream under way when the tier freezes writes nothing more, and is not found by the successor" {
    // Control: not frozen: written.
    for ([_]bool{ false, true }) |control| {
        var tt = try TestTier.init();
        defer tt.deinit();
        const body = streamBody();
        {
            const t = try tt.open(streamOpts());
            defer t.stop();
            const meta = try testObj("", 200);
            defer meta.release();
            const s = t.beginStream("GET:http://big/1", body.len).?;
            feedAll(s, body[0 .. body.len / 2], 0);
            if (!control) try testing.expect(t.freeze());
            feedAll(s, body[body.len / 2 ..], 0);
            s.finish(meta);
            if (!control) try testing.expectEqual(1, t.counters.streams_abandoned.load(.monotonic));
        }
        const t = try tt.open(streamOpts());
        defer t.stop();
        const got = readStreamed(t, "GET:http://big/1");
        if (control) {
            const g = (try got).?;
            defer testing.allocator.free(g);
            try testing.expectEqualSlices(u8, &body, g);
        } else try testing.expectError(error.NotFound, got);
    }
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

test "frozen: what was queued is written and checkpointed, then nothing, by the stop either" {
    for ([_]bool{ true, false }) |frozen| {
        var tt = try TestTier.init();
        defer tt.deinit();
        var gen: u64 = 0;
        {
            const t = try tt.open(.{ .checkpoint_interval_s = 0 });
            defer t.stop();
            const o1 = try testObj("one", 200);
            defer o1.release();
            t.keep("GET:http://a/1", o1);
            if (frozen) try testing.expect(t.freeze());
            gen = t.store.ckpt_gen;
            const o2 = try testObj("two", 200);
            defer o2.release();
            t.keep("GET:http://a/2", o2);
            // Still read: in memory, but for what the queue held.
            const got = (try t.lookup("GET:http://a/1")).?;
            got.release();
        }
        const t = try tt.open(.{ .checkpoint_interval_s = 0 });
        defer t.stop();
        const one = try t.lookup("GET:http://a/1");
        defer if (one) |o| o.release();
        try testing.expect(one != null);
        const two = try t.lookup("GET:http://a/2");
        defer if (two) |o| o.release();
        if (frozen) {
            // The freeze's checkpoint is the last; nothing after it.
            try testing.expectEqual(gen, t.store.recovery.gen);
            try testing.expectEqual(0, t.store.recovery.replayed);
            try testing.expect(two == null);
        } else {
            // Control: a stop writes what is queued and checkpoints.
            try testing.expect(gen < t.store.recovery.gen);
            try testing.expect(two != null);
        }
    }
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
            try testing.expectEqual(.pos, std.meta.activeTag(hit.from));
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

/// Keeps filler objects until `key`'s record (pos `pos`) is within the
/// rewrite window ahead of the writer. Returns how many are written.
fn fillUntilNear(t: *DiskTier, key: []const u8, pos: u64, written: u64) !u64 {
    const filler: [32 * 1024]u8 = @splat('f');
    const o = try testObj(&filler, 200);
    defer o.release();
    const window = t.store.sb.logLen() / 100 * 25;
    var n = written;
    var i: usize = 0;
    while (!t.store.nearEviction(key, pos, pos, window)) : (i += 1) {
        if (i > 1000) return error.NeverNear;
        var key_buf: [32]u8 = undefined;
        t.keep(try std.fmt.bufPrint(&key_buf, "GET:http://fill/{d}", .{i}), o);
        n += 1;
        try waitWritten(t, n);
    }
    return n;
}

/// Keeps filler objects until the record `pos` is overwritten.
fn fillPast(t: *DiskTier, pos: u64, written: u64) !void {
    const filler: [32 * 1024]u8 = @splat('g');
    const o = try testObj(&filler, 200);
    defer o.release();
    var n = written;
    var i: usize = 0;
    while (t.store.pos_limit.load(.acquire) <= pos) : (i += 1) {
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
        const pos = t.store.entryPos("GET:http://hot").?;
        var n = try fillUntilNear(t, "GET:http://hot", pos, 1);
        // In the oldest quarter: rewritten (with the window at 0, not).
        const hit = (try t.find("GET:http://hot")).?;
        hit.obj.release();
        try testing.expectEqual(@as(u64, if (control) 0 else 1), t.counters.rewrites.load(.monotonic));
        if (!control) {
            n += 1;
            try waitWritten(t, n);
        }
        try fillPast(t, pos, n);
        const got = try t.lookup("GET:http://hot");
        defer if (got) |o| o.release();
        // Negative control: never rewritten, it was overwritten.
        try testing.expectEqual(control, got == null);
        if (got) |o| try testing.expectEqualStrings("hot object", o.body);
    }
}

test "an object served from memory is written again before it is written over" {
    const Case = enum { renewed, never_renewed, unpaid, dropped, freshened };
    for (std.enums.values(Case)) |case| {
        var tt = try TestTier.init();
        defer tt.deinit();
        const t = try tt.open(.{ .checkpoint_interval_s = 0 });
        defer t.stop();
        var a = try testObj("hot object", 200);
        defer a.release();
        t.keep("GET:http://hot", a);
        try waitWritten(t, 1);
        var n: u64 = 1;
        const body_pos = t.store.entryPos("GET:http://hot").?;
        if (case == .freshened) {
            // Its body stays in the first record: that one's age counts,
            // not the update's, which is newer.
            const b = try testObj("hot object", 200);
            t.freshen("GET:http://hot", b);
            a.release();
            a = b;
            n += 1;
            try waitWritten(t, n);
            try testing.expectEqual(1, t.counters.updates.load(.monotonic));
        }
        const pos = t.store.entryPos("GET:http://hot").?;
        // Not near yet: a hit does nothing.
        t.renew("GET:http://hot", a);
        try testing.expectEqual(0, t.counters.rewrites.load(.monotonic));
        const window = t.rewriteWindow();
        const filler: [32 * 1024]u8 = @splat('f');
        const o = try testObj(&filler, 200);
        defer o.release();
        var i: usize = 0;
        while (!t.store.nearEviction("GET:http://hot", pos, body_pos, window)) : (i += 1) {
            if (1000 < i) return error.NeverNear;
            var key_buf: [32]u8 = undefined;
            t.keep(try std.fmt.bufPrint(&key_buf, "GET:http://fill/{d}", .{i}), o);
            n += 1;
            try waitWritten(t, n);
        }
        // The writer is past where a hit looks (its limit, not its head).
        t.keep("GET:http://fill/last", o);
        n += 1;
        try waitWritten(t, n);
        switch (case) {
            .renewed, .freshened => {
                t.renew("GET:http://hot", a);
                // Queued once, however many hits.
                t.renew("GET:http://hot", a);
                try testing.expectEqual(1, t.counters.memory_rewrites.load(.monotonic));
                n += 1;
                try waitWritten(t, n);
            },
            // Negative control: no hit asks, and it is written over.
            .never_renewed => {},
            // With nothing written to pay for it, not now (but later).
            .unpaid => {
                t.renew_credit = 0;
                t.renew_seen = t.store.pos_limit.load(.acquire);
                t.renew("GET:http://hot", a);
                try testing.expectEqual(0, t.counters.rewrites.load(.monotonic));
                const later = a.in_store.renew_at.load(.monotonic);
                try testing.expect(t.renew_seen < later and later < Stored.never);
                // Control: not limited, it would be written.
                t.opts.unpaid_renewals = true;
                a.in_store.renew_at.store(0, .monotonic);
                t.renew("GET:http://hot", a);
                try testing.expectEqual(1, t.counters.rewrites.load(.monotonic));
                continue;
            },
            // Dropped, but still being served from memory by a request
            // that had it: it does not come back.
            .dropped => {
                t.awaitTombstone(t.drop("GET:http://hot"));
                t.renew("GET:http://hot", a);
                try testing.expectEqual(0, t.counters.rewrites.load(.monotonic));
                try testing.expectEqual(null, try t.lookup("GET:http://hot"));
                continue;
            },
        }
        try fillPast(t, @max(pos, body_pos), n);
        const got = try t.lookup("GET:http://hot");
        defer if (got) |x| x.release();
        try testing.expectEqual(case == .never_renewed, got == null);
        if (got) |x| try testing.expectEqualStrings("hot object", x.body);
    }
}

test "a hit that queues a rewrite is promoted to memory" {
    for ([_]bool{ false, true }) |control| {
        var tt = try TestTier.init();
        defer tt.deinit();
        var mem: MemCache = .init(testing.allocator, testing.io, 1 << 20);
        defer mem.deinit();
        const t = try tt.open(.{ .checkpoint_interval_s = 0, .rewrite_hit_as_read = control });
        defer t.stop();
        const a = try testObj("hot object", 200);
        defer a.release();
        t.keep("GET:http://hot", a);
        try waitWritten(t, 1);
        const pos = t.store.entryPos("GET:http://hot").?;
        _ = try fillUntilNear(t, "GET:http://hot", pos, 1);
        // The writer is held once the rewrite's record is written, before
        // it is filed: a rewrite done before `promote` would leave the key
        // changed since the hit, and the hit refused.
        var gate: Gate = .{};
        t.store.hooks.after_write = .{ .ctx = &gate, .f = Gate.hook };
        defer gate.open.store(true, .release);
        const hit = (try t.find("GET:http://hot")).?;
        defer hit.obj.release();
        try testing.expectEqual(1, t.counters.rewrites.load(.monotonic));
        t.promote("GET:http://hot", hit, &mem);
        gate.open.store(true, .release);
        const in_mem = mem.get("GET:http://hot");
        defer if (in_mem) |o| o.release();
        // Negative control: returned as read from the store, the hit is
        // refused (the key has a pending write).
        try testing.expectEqual(control, in_mem == null);
    }
}

/// Hands the last block of a `Job`'s size freed to the next request for
/// one, as an allocator may: a newer job at a finished one's address.
const ReuseJobs = struct {
    child: std.mem.Allocator,
    held: std.atomic.Value(usize) = .init(0),

    fn allocator(r: *ReuseJobs) std.mem.Allocator {
        return .{ .ptr = r, .vtable = &.{ .alloc = alloc, .resize = resize, .remap = remap, .free = free } };
    }

    fn isJob(len: usize, a: std.mem.Alignment) bool {
        return len == @sizeOf(Job) and a == std.mem.Alignment.of(Job);
    }

    fn alloc(ctx: *anyopaque, len: usize, a: std.mem.Alignment, ret: usize) ?[*]u8 {
        const r: *ReuseJobs = @ptrCast(@alignCast(ctx));
        if (isJob(len, a)) {
            const p = r.held.swap(0, .acq_rel);
            if (p != 0) return @ptrFromInt(p);
        }
        return r.child.rawAlloc(len, a, ret);
    }

    fn resize(ctx: *anyopaque, memory: []u8, a: std.mem.Alignment, new_len: usize, ret: usize) bool {
        const r: *ReuseJobs = @ptrCast(@alignCast(ctx));
        return r.child.rawResize(memory, a, new_len, ret);
    }

    fn remap(ctx: *anyopaque, memory: []u8, a: std.mem.Alignment, new_len: usize, ret: usize) ?[*]u8 {
        const r: *ReuseJobs = @ptrCast(@alignCast(ctx));
        return r.child.rawRemap(memory, a, new_len, ret);
    }

    fn free(ctx: *anyopaque, memory: []u8, a: std.mem.Alignment, ret: usize) void {
        const r: *ReuseJobs = @ptrCast(@alignCast(ctx));
        if (!isJob(memory.len, a)) return r.child.rawFree(memory, a, ret);
        const p = r.held.swap(@intFromPtr(memory.ptr), .acq_rel);
        if (p != 0) r.child.rawFree(@as([*]u8, @ptrFromInt(p))[0..memory.len], a, ret);
    }

    fn deinit(r: *ReuseJobs) void {
        const p = r.held.swap(0, .acq_rel);
        if (p != 0) r.child.rawFree(@as([*]u8, @ptrFromInt(p))[0..@sizeOf(Job)], .of(Job), 0);
    }
};

test "a hit answered from a write since finished never lands in memory over a newer store whose job has its address" {
    for ([_]bool{ false, true }) |control| {
        var tt = try TestTier.init();
        defer tt.deinit();
        var reuse: ReuseJobs = .{ .child = testing.allocator };
        defer reuse.deinit();
        var mem: MemCache = .init(testing.allocator, testing.io, 1 << 20);
        defer mem.deinit();
        const t = try DiskTier.open(reuse.allocator(), testing.io, tt.path, .{ .checkpoint_interval_s = 0, .promote_by_address = control });
        defer t.stop();
        const v1 = try testObj("version one", 200);
        defer v1.release();
        t.keep("GET:http://hot", v1);
        try waitWritten(t, 1);
        const pos = t.store.entryPos("GET:http://hot").?;
        const n = try fillUntilNear(t, "GET:http://hot", pos, 1);
        // Answered from the rewrite it queues; the rewrite is then written
        // and its job freed.
        const hit = (try t.find("GET:http://hot")).?;
        defer hit.obj.release();
        try testing.expectEqual(1, t.counters.rewrites.load(.monotonic));
        const q = hit.from.job;
        try waitWritten(t, n + 1);
        for (0..400) |_| {
            if (reuse.held.load(.acquire) == @intFromPtr(q.job)) break;
            try testing.io.sleep(.fromMilliseconds(5), .awake);
        }
        try testing.expectEqual(@intFromPtr(q.job), reuse.held.load(.acquire));
        // A newer store of the key, kept in memory as well: the writer is
        // held while it is pending, its job at the rewrite's address.
        var gate: Gate = .{};
        t.store.hooks.after_write = .{ .ctx = &gate, .f = Gate.hook };
        defer gate.open.store(true, .release);
        const v2 = try testObj("version two", 200);
        defer v2.release();
        t.keep("GET:http://hot", v2);
        try mem.add("GET:http://hot", v2);
        {
            t.mutex.lockUncancelable(t.io);
            defer t.mutex.unlock(t.io);
            const job = t.pending.get(disk.store.keyHash("GET:http://hot")).?;
            try testing.expectEqual(@intFromPtr(q.job), @intFromPtr(job));
        }
        t.promote("GET:http://hot", hit, &mem);
        gate.open.store(true, .release);
        const in_mem = mem.get("GET:http://hot").?;
        defer in_mem.release();
        // Negative control: matched by address, the old hit is taken for
        // the newer job; version one is back in memory.
        try testing.expectEqualStrings(if (control) "version one" else "version two", in_mem.body);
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
                const pos = t.store.entryPos("GET:http://hot").?;
                const n = try fillUntilNear(t, "GET:http://hot", pos, 1);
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
