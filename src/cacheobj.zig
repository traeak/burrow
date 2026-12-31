//! A response held in memory.
//!
//! Each object owns an arena holding everything it points to, and a
//! reference count: the memory cache holds one reference, and every
//! request serving it holds another, so eviction never frees an object
//! that is still being sent.

const std = @import("std");
const cast = @import("cast").cast;
const Io = std.Io;
const http = @import("http.zig");
const rfc = @import("rfc.zig");
const Field = http.Field;
const OnDisk = @import("disk_tier.zig").OnDisk;
const Sliced = @import("disk_tier.zig").Sliced;
const Stored = @import("disk_tier.zig").Stored;

/// The memory response bodies take outside the memory caches: every
/// object's (`CacheObj.size`) but for those a cache holds, which count
/// there, and what is held of a body still being read whole
/// (`config.Config.response_body_memory_bytes`).
pub const Outside = struct {
    /// Signed: an object in two caches is taken off twice.
    bytes: std.atomic.Value(i64) = .init(0),

    pub fn add(o: *Outside, n: u64) void {
        _ = o.bytes.fetchAdd(cast(i64, n), .monotonic);
    }

    pub fn sub(o: *Outside, n: u64) void {
        _ = o.bytes.fetchSub(cast(i64, n), .monotonic);
    }

    /// Adds `n`, unless that passes `limit` (0: none).
    pub fn take(o: *Outside, n: u64, limit: u64) bool {
        const now = o.bytes.fetchAdd(cast(i64, n), .monotonic) + cast(i64, n);
        if (limit == 0 or now <= @min(limit, std.math.maxInt(i64))) return true;
        o.sub(n);
        return false;
    }

    pub fn held(o: *const Outside) u64 {
        return cast(u64, @max(0, o.bytes.load(.monotonic)));
    }
};

pub var outside: Outside = .{};

pub const CacheObj = struct {
    arena: std.heap.ArenaAllocator,
    refs: std.atomic.Value(u32) = .init(1),

    body: []const u8,
    /// Of the request that fetched it, those Vary names
    /// (`rfc.keptRequestFields`).
    req_fields: []const Field,
    resp_fields: []const Field,
    resp_cc: rfc.CacheControl,
    /// The Date field (or `response_time` without a valid one), parsed
    /// once: every hit works out the object's age from it.
    resp_date: i64,
    /// `resp_fields` that may go to a client as they are
    /// (`http.sendable`), worked out once.
    send_fields: []const Field,
    /// The status sent to clients.
    code: u16,
    /// The status the parent answered (304 after a revalidation).
    origin_code: u16,
    /// The parent's proxy host, for the event log.
    proxy: []const u8,
    /// When burrow sent the request to the parent, or last validated the
    /// response (seconds; RFC 9111 §4.2.3 request_time).
    request_time: i64,
    /// When burrow received that response (response_time).
    response_time: i64,
    /// Whether the response may be stored (RFC 9111 §3), so shared with
    /// other requests: concurrent ones collapsed onto its fetch included.
    storable: bool,
    /// An error that may not be stored, but answers the requests already
    /// waiting for its fetch (`rfc.mayShareError`).
    shared_error: bool,
    /// burrow made it, as no parent answered: for all who waited.
    no_answer: bool,
    /// What the body is in, of its exact length and not the arena's, which
    /// takes half as much again as it is asked for.
    body_buf: []u8 = &.{},
    /// Bytes counted against the cache: all the object holds
    /// (`footprint`). Its key and place there are counted beside it
    /// (`MemCache.cost`).
    size: u64,
    hit_count: std.atomic.Value(u64) = .init(1),
    /// A background validation of it is under way (RFC 5861 §3): one at
    /// a time, however many requests are served it stale meanwhile.
    revalidating: std.atomic.Value(bool) = .init(false),
    /// Set while the body is still arriving (`createFilling`): only its
    /// first `Fill.wait` bytes are there yet. A windowed fill (one too
    /// large to keep) never has its whole body here at all.
    fill: ?*Fill = null,
    /// Too large to keep, it is written to disk as it arrives
    /// (docs/index-size.md, step 7B), and what it supersedes was dropped
    /// before that began: not again after (`dropSuperseded`), which would
    /// cancel it.
    streamed: bool = false,
    /// A hit on an object in fragments in the disk tier's store
    /// (docs/index-size.md, step 7C): `body` is empty, and the body is
    /// sent from the store a fragment at a time. Never kept in memory.
    on_disk: ?*const OnDisk = null,
    /// A sliced object's head (docs/slicing.md): `body` is empty, and the
    /// body is sent from its blocks, in the disk tier's stores. Never kept
    /// in memory.
    sliced: ?*const Sliced = null,
    /// Where the disk tier's store has it, so that one served from memory
    /// is written again before that is written over (`DiskTier.renew`).
    in_store: Stored = .{},

    /// A body being filled by one task while others read what has come.
    ///
    /// Whole: `buf` is the body, and readers read it directly, up to
    /// `wait`. Windowed: `buf` (at most as long as the body) is a ring
    /// holding the last `buf.len` bytes, and readers copy out under the
    /// mutex (`attach`, `copy`, `detach`). The filler stays within `ahead`
    /// of the leading reader, so a fast parent does not push the readers
    /// out of it: the rest of the ring holds what the leader has read, for
    /// those behind it. Before overwriting what the slowest reader has
    /// still to read, the filler waits `grace_ms` for it (a reader as fast
    /// as the rest that fell back for a moment keeps up); a reader that
    /// falls behind the ring all the same must get the rest some other
    /// way.
    pub const Fill = struct {
        io: Io,
        buf: []u8,
        /// The body's length.
        total: usize,
        /// `buf` is a ring (see above).
        ring: bool = false,
        /// Windowed: how far the filler may get past the leading reader.
        /// Only enough to keep it from waiting on the parent: a client
        /// is mostly slower, and a reader may lag the leader by the rest.
        ahead: usize = 0,
        mutex: Io.Mutex = .init,
        /// Readers wait on it for bytes, or the end.
        cond: Io.Condition = .init,
        /// The filler waits on it for readers to move (windowed).
        room: Io.Condition = .init,
        filled: usize = 0,
        /// The first byte still in `buf` (windowed: earlier ones are
        /// overwritten, or about to be).
        low: usize = 0,
        /// The furthest any reader has got (windowed).
        lead: usize = 0,
        /// The readers attached (windowed).
        first: ?*Reader = null,
        readers: u32 = 0,
        /// Readers expected to attach (`pin`): until they have, or until
        /// `pins_until_ms`, the first byte stays in the ring.
        pins: u32 = 0,
        pins_until_ms: i64 = 0,
        /// When the filler stops waiting for the slowest reader.
        evict_at_ms: ?i64 = null,
        state: State = .filling,
        /// For `failed`: the status a client that has had nothing yet
        /// is given (502, or 504 if the parent stopped sending).
        fail_code: u16 = 502,

        pub const State = enum {
            filling,
            done,
            failed,
            /// Windowed: no longer read from the parent (`stop`), though
            /// it did not fail. A reader gets the rest some other way.
            stopped,
        };

        /// A reader of a windowed fill, attached from `attach` to
        /// `detach`: where it has got to.
        pub const Reader = struct {
            pos: usize = 0,
            prev: ?*Reader = null,
            next: ?*Reader = null,
        };

        /// A windowed fill with no reader for this long, and none able to
        /// join, stops.
        pub const idle_ms = 10_000;

        /// How long `pin` holds the first byte for readers that do not
        /// attach (a HEAD, a 304, a client gone).
        pub const pin_ms = 200;

        /// How long the filler waits for the slowest reader before
        /// overwriting what it has still to read.
        pub const grace_ms = 100;

        pub fn windowed(f: *const Fill) bool {
            return f.ring;
        }

        fn nowMs(f: *const Fill) i64 {
            return Io.Clock.awake.now(f.io).toMilliseconds();
        }

        /// Where the slowest reader still in the ring has got to. One
        /// already left behind is not waited for, though attached until
        /// its client takes what it was given.
        fn slowest(f: *const Fill) ?usize {
            var min: ?usize = null;
            var it = f.first;
            while (it) |r| : (it = r.next) {
                if (r.pos < f.low) continue;
                min = if (min) |m| @min(m, r.pos) else r.pos;
            }
            return min;
        }

        /// The filler: where the next bytes go, at offset `filled`. Whole:
        /// all that is left. Windowed: what is free of readers, waiting
        /// for the leading one to come within `ahead`, and for a while for
        /// the slowest (see above); fails with `error.Abandoned` once no
        /// reader is left and none can join (or none came for `idle_ms`).
        pub fn reserve(f: *Fill) error{ Canceled, Abandoned }![]u8 {
            f.mutex.lockUncancelable(f.io);
            defer f.mutex.unlock(f.io);
            if (!f.windowed()) return f.buf[f.filled..];
            var idle_until_ms: ?i64 = null;
            while (true) {
                if (f.state == .stopped) return error.Abandoned;
                const now = f.nowMs();
                if (f.pins > 0 and now >= f.pins_until_ms) f.pins = 0;
                if (f.readers == 0 and f.low > 0) return error.Abandoned;
                if (f.readers > 0 or f.pins > 0) {
                    idle_until_ms = null;
                } else if (idle_until_ms) |t| if (now >= t) return error.Abandoned;
                var limit = @min(f.total, f.lead + f.ahead);
                if (f.pins > 0) limit = @min(limit, f.buf.len);
                var wake_ms: ?i64 = if (f.pins > 0) f.pins_until_ms else null;
                if (f.filled < limit) {
                    const at = f.filled % f.buf.len;
                    var n = @min(limit - f.filled, f.buf.len - at);
                    // Up to what the slowest reader has still to read.
                    const keep = if (f.slowest()) |s| s + f.buf.len else std.math.maxInt(usize);
                    if (f.filled + n <= keep) {
                        f.evict_at_ms = null;
                    } else if (f.filled < keep) {
                        n = keep - f.filled;
                        f.evict_at_ms = null;
                    } else {
                        const at_ms = f.evict_at_ms orelse now + grace_ms;
                        if (now < at_ms) {
                            f.evict_at_ms = at_ms;
                            wake_ms = if (wake_ms) |w| @min(w, at_ms) else at_ms;
                            n = 0;
                        } else f.evict_at_ms = null;
                    }
                    if (n > 0) {
                        // Readers stay off what is about to be overwritten.
                        if (f.filled + n > f.buf.len) f.low = @max(f.low, f.filled + n - f.buf.len);
                        return f.buf[at..][0..n];
                    }
                }
                if (f.readers == 0 and f.pins == 0) {
                    const t = idle_until_ms orelse now + idle_ms;
                    idle_until_ms = t;
                    wake_ms = if (wake_ms) |w| @min(w, t) else t;
                }
                const until: Io.Timeout = if (wake_ms) |w| .{ .duration = .{ .raw = .fromMilliseconds(@max(0, w - now)), .clock = .awake } } else .none;
                f.room.waitTimeout(f.io, &f.mutex, until) catch |err| switch (err) {
                    error.Timeout => {},
                    error.Canceled => |e| return e,
                };
            }
        }

        /// The filler: `n` more bytes are in what `reserve` gave.
        pub fn add(f: *Fill, n: usize) void {
            f.mutex.lockUncancelable(f.io);
            defer f.mutex.unlock(f.io);
            f.filled += n;
            f.cond.broadcast(f.io);
        }

        /// The filler: the body is whole, or will not be.
        pub fn end(f: *Fill, ok: bool, fail_code: u16) void {
            f.mutex.lockUncancelable(f.io);
            defer f.mutex.unlock(f.io);
            std.debug.assert(f.state == .filling);
            if (ok) std.debug.assert(f.filled == f.total);
            f.state = if (ok) .done else .failed;
            f.fail_code = fail_code;
            f.cond.broadcast(f.io);
        }

        /// The filler, windowed: no more is read (no reader is left, or
        /// none can be served this way). Readers get the rest elsewhere.
        pub fn stop(f: *Fill) void {
            f.mutex.lockUncancelable(f.io);
            defer f.mutex.unlock(f.io);
            if (f.state != .filling) return;
            f.state = .stopped;
            f.cond.broadcast(f.io);
            f.room.signal(f.io);
        }

        /// Whole fills: waits until more than `have` bytes are there (or
        /// all are), and returns how many are. Fails once the fill has
        /// failed.
        pub fn wait(f: *Fill, have: usize) error{FillFailed}!usize {
            std.debug.assert(!f.windowed());
            f.mutex.lockUncancelable(f.io);
            defer f.mutex.unlock(f.io);
            while (true) {
                if (f.state == .failed) return error.FillFailed;
                if (f.filled > have or f.filled == f.total) return f.filled;
                f.cond.waitUncancelable(f.io, &f.mutex);
            }
        }

        /// Windowed: attaches `r` to read from `start`, if those bytes are
        /// still in the ring, or the next to come (not further ahead: that
        /// would drag the filler on, past the other readers). Then it
        /// must `detach`.
        pub fn attach(f: *Fill, r: *Reader, start: usize) bool {
            f.mutex.lockUncancelable(f.io);
            defer f.mutex.unlock(f.io);
            if (f.pins > 0) f.pins -= 1;
            f.room.signal(f.io);
            if (f.state == .stopped) return false;
            if (start < f.low or start > @max(f.filled, f.lead)) return false;
            r.* = .{ .pos = start, .next = f.first };
            if (f.first) |n| n.prev = r;
            f.first = r;
            f.readers += 1;
            return true;
        }

        pub fn detach(f: *Fill, r: *Reader) void {
            f.mutex.lockUncancelable(f.io);
            defer f.mutex.unlock(f.io);
            if (r.prev) |p| p.next = r.next else f.first = r.next;
            if (r.next) |n| n.prev = r.prev;
            f.readers -= 1;
            f.room.signal(f.io);
        }

        /// Windowed: `n` readers are about to attach (the request that
        /// fetched it, and those collapsed onto it): the first byte is
        /// kept for them, as long as `pin_ms`, so each can read it all
        /// from the ring however fast the first to attach reads.
        pub fn pin(f: *Fill, n: u32) void {
            if (!f.windowed() or n == 0) return;
            f.mutex.lockUncancelable(f.io);
            defer f.mutex.unlock(f.io);
            f.pins += n;
            f.pins_until_ms = f.nowMs() + pin_ms;
        }

        /// Windowed, attached: copies bytes from where `r` has got to into
        /// `dest`, moving it on, and returns how many (0 only when `dest`
        /// is empty or the body has all been read). Without `block`, null
        /// when none are there yet. `error.Behind`: they are gone from the
        /// ring, or will not come (`stop`).
        pub fn copy(f: *Fill, r: *Reader, dest: []u8, block: bool) error{ FillFailed, Behind }!?usize {
            f.mutex.lockUncancelable(f.io);
            defer f.mutex.unlock(f.io);
            while (true) {
                if (f.state == .failed) return error.FillFailed;
                if (r.pos < f.low) return error.Behind;
                if (r.pos == f.total or dest.len == 0) return 0;
                if (f.filled > r.pos) {
                    const at = r.pos % f.buf.len;
                    const n = @min(dest.len, f.filled - r.pos, f.buf.len - at);
                    @memcpy(dest[0..n], f.buf[at..][0..n]);
                    r.pos += n;
                    f.lead = @max(f.lead, r.pos);
                    f.room.signal(f.io);
                    return n;
                }
                if (f.state == .stopped) return error.Behind;
                if (!block) return null;
                f.cond.waitUncancelable(f.io, &f.mutex);
            }
        }

        /// Whether a newcomer can still read it all: a whole fill not
        /// failed, or a windowed one still holding its first byte.
        pub fn joinable(f: *Fill) bool {
            f.mutex.lockUncancelable(f.io);
            defer f.mutex.unlock(f.io);
            return (f.state == .filling or f.state == .done) and f.low == 0;
        }

        /// The state, once the first byte is there or the fill has ended.
        pub fn started(f: *Fill) State {
            f.mutex.lockUncancelable(f.io);
            defer f.mutex.unlock(f.io);
            while (f.state == .filling and f.filled == 0 and f.total != 0) f.cond.waitUncancelable(f.io, &f.mutex);
            return f.state;
        }

        pub fn failed(f: *Fill) bool {
            f.mutex.lockUncancelable(f.io);
            defer f.mutex.unlock(f.io);
            return f.state == .failed;
        }
    };

    pub const Init = struct {
        body: []const u8,
        req_fields: []const Field,
        resp_fields: []const Field,
        code: u16,
        origin_code: u16,
        proxy: []const u8 = "",
        request_time: i64,
        response_time: i64,
        storable: bool = false,
        shared_error: bool = false,
        no_answer: bool = false,
        /// Copied with its fragments' list.
        on_disk: ?*const OnDisk = null,
        /// Copied with its key.
        sliced: ?*const Sliced = null,
    };

    /// Copies `in` into a new object with one reference.
    pub fn create(gpa: std.mem.Allocator, in: Init) !*CacheObj {
        const obj = try gpa.create(CacheObj);
        errdefer gpa.destroy(obj);
        obj.arena = .init(gpa);
        errdefer obj.arena.deinit();
        const a = obj.arena.allocator();
        // One block for the fields, about as large as they need: an arena
        // left to grow has several, each half as large again as the last.
        const need = fieldBytes(in.resp_fields) + 2 * @sizeOf(Field) * in.resp_fields.len + in.proxy.len + 384;
        a.free(try a.alloc(u8, need * 2 / 3));
        const resp = try http.dupe(a, in.resp_fields);
        const body = try gpa.dupe(u8, in.body);
        errdefer gpa.free(body);
        obj.* = .{
            .arena = obj.arena,
            .body = body,
            .body_buf = body,
            .req_fields = try rfc.keptRequestFields(a, gpa, in.req_fields, resp),
            .resp_fields = resp,
            .resp_cc = try rfc.responseCacheControl(a, resp),
            .resp_date = http.getDate(resp, "Date") orelse in.response_time,
            .send_fields = try http.sendableFields(a, resp),
            .code = in.code,
            .origin_code = in.origin_code,
            .proxy = try a.dupe(u8, in.proxy),
            .request_time = in.request_time,
            .response_time = in.response_time,
            .storable = in.storable,
            .shared_error = in.shared_error,
            .no_answer = in.no_answer,
            .size = 0,
            .on_disk = if (in.on_disk) |od| try od.dupe(a) else null,
            .sliced = if (in.sliced) |sl| try sl.dupe(a) else null,
        };
        obj.measure();
        return obj;
    }

    /// Sets `size`, and counts it as `outside` until a cache has it.
    fn measure(obj: *CacheObj) void {
        outside.sub(obj.size);
        obj.size = obj.footprint();
        outside.add(obj.size);
    }

    /// The memory the object holds, as the allocator has it, not what was
    /// asked of it: small objects are mostly fields and slack.
    fn footprint(obj: *const CacheObj) u64 {
        if (test_count_body) return obj.body_buf.len + fieldBytes(obj.resp_fields);
        return @sizeOf(CacheObj) + obj.arena.queryCapacity() + obj.body_buf.len + 3 * block_overhead;
    }

    /// Like `create`, with a body of `len` bytes for the caller to fill
    /// before the object is shared: returned as `body`, so it is read
    /// where it stays instead of copied in. `in.body` is not used.
    pub fn createUnfilled(gpa: std.mem.Allocator, in: Init, len: usize) !struct { obj: *CacheObj, body: []u8 } {
        var init = in;
        init.body = "";
        const obj = try create(gpa, init);
        errdefer obj.release();
        const body = try gpa.alloc(u8, len);
        obj.body = body;
        obj.body_buf = body;
        obj.measure();
        return .{ .obj = obj, .body = body };
    }

    /// Like `create`, with a body of `len` bytes still to come: write them
    /// where `Fill.reserve` says, saying so with `Fill.add`, then
    /// `Fill.end`. With a `window`, only that much is held at once
    /// (`Fill.windowed`), and `body` stays empty: the object
    /// is never whole, so never stored. `in.body` is not used.
    pub fn createFilling(gpa: std.mem.Allocator, io: Io, in: Init, len: usize, window: ?usize) !*CacheObj {
        var init = in;
        init.body = "";
        const obj = try create(gpa, init);
        errdefer obj.release();
        const buf = try gpa.alloc(u8, if (window) |w| @min(w, len) else len);
        obj.body_buf = buf;
        const f = try obj.arena.allocator().create(Fill);
        f.* = .{ .io = io, .buf = buf, .total = len, .ring = window != null, .ahead = @max(1, buf.len / 8) };
        obj.body = if (f.windowed()) "" else buf;
        obj.measure();
        obj.fill = f;
        return obj;
    }

    /// Whether the whole body is there (never, windowed).
    pub fn complete(obj: *const CacheObj) bool {
        const f = obj.fill orelse return true;
        if (f.windowed()) return false;
        f.mutex.lockUncancelable(f.io);
        defer f.mutex.unlock(f.io);
        return f.state == .done;
    }

    /// Whether the body is passed through a window (`Fill.windowed`):
    /// shared while it arrives, never stored.
    pub fn windowed(obj: *const CacheObj) bool {
        const f = obj.fill orelse return false;
        return f.windowed();
    }

    /// The whole body's length, wherever the body is.
    pub fn bodyLen(obj: *const CacheObj) u64 {
        if (obj.sliced) |sl| return sl.info.length;
        if (obj.on_disk) |od| return od.len;
        if (obj.fill) |f| return f.total;
        return obj.body.len;
    }

    /// The object as RFC 9111's rules see it.
    pub fn stored(obj: *const CacheObj) rfc.Stored {
        return .{ .code = obj.code, .fields = obj.resp_fields, .cc = obj.resp_cc, .request_time = obj.request_time, .response_time = obj.response_time, .date_at = obj.resp_date, .send_fields = obj.send_fields };
    }

    pub fn retain(obj: *CacheObj) *CacheObj {
        _ = obj.refs.fetchAdd(1, .monotonic);
        return obj;
    }

    pub fn release(obj: *CacheObj) void {
        if (obj.refs.fetchSub(1, .acq_rel) != 1) return;
        const gpa = obj.arena.child_allocator;
        outside.sub(obj.size);
        gpa.free(obj.body_buf);
        obj.arena.deinit();
        gpa.destroy(obj);
    }
};

/// Counted for each block of memory, for what malloc keeps beside it.
pub const block_overhead = 16;

/// Only bodies and response fields are counted, as burrow once did
/// (BURROW_TEST_COUNT_BODY): the control of tools/check-memory.sh.
pub var test_count_body: bool = false;

fn fieldBytes(fields: []const Field) u64 {
    var n: u64 = 0;
    for (fields) |f| n += f.name.len + f.value.len + 4;
    return n;
}

test "create, retain, release" {
    const gpa = std.testing.allocator;
    var body = [_]u8{ 'h', 'i' };
    const obj = try CacheObj.create(gpa, .{
        .body = &body,
        .req_fields = &.{},
        .resp_fields = &.{.{ .name = "Cache-Control", .value = "max-age=9" }},
        .code = 200,
        .origin_code = 200,
        .request_time = 1,
        .response_time = 2,
    });
    body[0] = 'x';
    try std.testing.expectEqualStrings("hi", obj.body);
    try std.testing.expectEqual(rfc.CacheControl.Delta{ .value = 9 }, obj.resp_cc.delta("max-age"));
    _ = obj.retain();
    obj.release();
    obj.release();
}

test "an unfilled body is counted as create counts it" {
    const gpa = std.testing.allocator;
    const in: CacheObj.Init = .{
        .body = "hello",
        .req_fields = &.{},
        .resp_fields = &.{.{ .name = "Cache-Control", .value = "max-age=9" }},
        .code = 200,
        .origin_code = 200,
        .request_time = 1,
        .response_time = 2,
    };
    const whole = try CacheObj.create(gpa, in);
    defer whole.release();
    const made = try CacheObj.createUnfilled(gpa, in, 5);
    defer made.obj.release();
    @memcpy(made.body, "hello");
    try std.testing.expectEqual(whole.size, made.obj.size);
    try std.testing.expectEqualStrings("hello", made.obj.body);
}

test "a filling body: readers see bytes in order, and a failure wakes them" {
    const io = std.testing.io;
    const gpa = std.testing.allocator;
    const obj = try CacheObj.createFilling(gpa, io, .{ .body = "", .req_fields = &.{}, .resp_fields = &.{}, .code = 200, .origin_code = 200, .request_time = 0, .response_time = 0 }, 6, null);
    defer obj.release();
    const f = obj.fill.?;
    try std.testing.expect(!obj.complete());
    @memcpy((try f.reserve())[0..3], "abc");
    f.add(3);
    try std.testing.expectEqual(cast(usize, 3), try f.wait(0));
    try std.testing.expectEqual(CacheObj.Fill.State.filling, f.started());
    const Reader = struct {
        fn run(fl: *CacheObj.Fill) error{FillFailed}!usize {
            return fl.wait(3);
        }
    };
    var later = try io.concurrent(Reader.run, .{f});
    @memcpy((try f.reserve())[0..3], "def");
    f.add(3);
    try std.testing.expectEqual(cast(usize, 6), try later.await(io));
    f.end(true, 0);
    try std.testing.expect(obj.complete());
    try std.testing.expectEqualStrings("abcdef", obj.body);

    const o2 = try CacheObj.createFilling(gpa, io, .{ .body = "", .req_fields = &.{}, .resp_fields = &.{}, .code = 200, .origin_code = 200, .request_time = 0, .response_time = 0 }, 6, null);
    defer o2.release();
    var waiting = try io.concurrent(Reader.run, .{o2.fill.?});
    o2.fill.?.end(false, 504);
    try std.testing.expectError(error.FillFailed, waiting.await(io));
    try std.testing.expectEqual(CacheObj.Fill.State.failed, o2.fill.?.started());
    try std.testing.expectEqual(cast(u16, 504), o2.fill.?.fail_code);
}

test "a windowed body: paced by the leading reader, wrapping, and left behind" {
    const io = std.testing.io;
    const gpa = std.testing.allocator;
    const obj = try CacheObj.createFilling(gpa, io, .{ .body = "", .req_fields = &.{}, .resp_fields = &.{}, .code = 200, .origin_code = 200, .request_time = 0, .response_time = 0 }, 20, 8);
    defer obj.release();
    const f = obj.fill.?;
    f.ahead = 4;
    try std.testing.expect(f.windowed());
    try std.testing.expect(!obj.complete());
    try std.testing.expectEqual(cast(usize, 0), obj.body.len);
    var out: [16]u8 = undefined;
    var a: CacheObj.Fill.Reader = .{};
    try std.testing.expect(f.attach(&a, 0));
    // `ahead` of the leading reader, no further.
    try std.testing.expectEqual(cast(usize, 4), try Filler.step(f));
    try std.testing.expectEqual(@as(?usize, 3), try f.copy(&a, out[0..3], false));
    try std.testing.expectEqualSlices(u8, &.{ 0, 1, 2 }, out[0..3]);
    try std.testing.expectEqual(cast(usize, 3), try Filler.step(f));
    try std.testing.expectEqual(@as(?usize, 4), try f.copy(&a, &out, false));
    try std.testing.expectEqualSlices(u8, &.{ 3, 4, 5, 6 }, out[0..4]);
    // To the ring's end, then around it: the first bytes go.
    try std.testing.expectEqual(cast(usize, 1), try Filler.step(f));
    try std.testing.expectEqual(cast(usize, 0), f.low);
    try std.testing.expect(f.joinable());
    try std.testing.expectEqual(cast(usize, 3), try Filler.step(f));
    try std.testing.expectEqual(cast(usize, 3), f.low);
    try std.testing.expect(!f.joinable());
    // A copy stops at the ring's end.
    try std.testing.expectEqual(@as(?usize, 1), try f.copy(&a, &out, false));
    try std.testing.expectEqual(cast(u8, 7), out[0]);
    try std.testing.expectEqual(@as(?usize, 3), try f.copy(&a, &out, false));
    try std.testing.expectEqualSlices(u8, &.{ 8, 9, 10 }, out[0..3]);
    try std.testing.expectEqual(@as(?usize, null), try f.copy(&a, &out, false));
    // Only from what is in the ring, or comes next.
    var b: CacheObj.Fill.Reader = .{};
    try std.testing.expect(!f.attach(&b, 2));
    try std.testing.expect(!f.attach(&b, 12));
    try std.testing.expect(f.attach(&b, 5));
    // The slowest keeps what it has to read: at first entirely, then
    // for `grace_ms`, and then it is left behind.
    try std.testing.expectEqual(cast(usize, 2), try Filler.step(f)); // 11, 12: up to 5 + 8
    const t0 = Io.Clock.awake.now(io).toMilliseconds();
    try std.testing.expectEqual(cast(usize, 2), try Filler.step(f)); // 13, 14: after the grace
    try std.testing.expect(Io.Clock.awake.now(io).toMilliseconds() - t0 >= CacheObj.Fill.grace_ms - 5);
    try std.testing.expectError(error.Behind, f.copy(&b, &out, false));
    try std.testing.expectEqual(@as(?usize, 4), try f.copy(&a, &out, false));
    try std.testing.expectEqualSlices(u8, &.{ 11, 12, 13, 14 }, out[0..4]);
    // One left behind is not waited for again, attached or not.
    const t1 = Io.Clock.awake.now(io).toMilliseconds();
    try std.testing.expectEqual(cast(usize, 1), try Filler.step(f)); // 15, to the ring's end
    try std.testing.expectEqual(cast(usize, 3), try Filler.step(f)); // 16..18 (lead 15 + 4)
    try std.testing.expect(Io.Clock.awake.now(io).toMilliseconds() - t1 < CacheObj.Fill.grace_ms / 2);
    f.detach(&b);
    // A filler waiting on the reader goes on once it reads.
    var later = try io.concurrent(Filler.step, .{f});
    try std.testing.expectEqual(@as(?usize, 1), try f.copy(&a, &out, true));
    try std.testing.expectEqual(cast(u8, 15), out[0]);
    try std.testing.expectEqual(cast(usize, 1), try later.await(io)); // 19, the last
    try std.testing.expectEqual(@as(?usize, 4), try f.copy(&a, &out, true));
    try std.testing.expectEqualSlices(u8, &.{ 16, 17, 18, 19 }, out[0..4]);
    f.end(true, 0);
    try std.testing.expectEqual(@as(?usize, 0), try f.copy(&a, &out, true));
    f.detach(&a);

    // A window larger than the body is still a window: never whole.
    const o3 = try CacheObj.createFilling(gpa, io, .{ .body = "", .req_fields = &.{}, .resp_fields = &.{}, .code = 200, .origin_code = 200, .request_time = 0, .response_time = 0 }, 6, 8);
    defer o3.release();
    try std.testing.expect(o3.windowed());
    try std.testing.expectEqual(cast(usize, 6), o3.fill.?.buf.len);
    try std.testing.expectEqual(cast(usize, 0), o3.body.len);
    try std.testing.expect(!o3.complete());

    // The last reader leaving, once newcomers cannot join, stops it.
    const o2 = try CacheObj.createFilling(gpa, io, .{ .body = "", .req_fields = &.{}, .resp_fields = &.{}, .code = 200, .origin_code = 200, .request_time = 0, .response_time = 0 }, 20, 8);
    defer o2.release();
    const f2 = o2.fill.?;
    f2.ahead = 4;
    try std.testing.expect(f2.attach(&a, 0));
    _ = try Filler.step(f2);
    _ = try f2.copy(&a, &out, false);
    _ = try Filler.step(f2);
    _ = try f2.copy(&a, &out, false);
    _ = try Filler.step(f2);
    try std.testing.expect(f2.low > 0);
    var stopped = try io.concurrent(Filler.step, .{f2});
    f2.detach(&a);
    try std.testing.expectError(error.Abandoned, stopped.await(io));
    // Stopped, not failed: newcomers, and readers still there, are sent
    // elsewhere for what it does not hold.
    try std.testing.expect(f2.attach(&a, 8));
    f2.stop();
    try std.testing.expectEqual(CacheObj.Fill.State.stopped, f2.started());
    try std.testing.expect(!f2.joinable());
    try std.testing.expect(!f2.attach(&b, 12));
    try std.testing.expectEqual(@as(?usize, 4), try f2.copy(&a, &out, true));
    try std.testing.expectEqualSlices(u8, &.{ 8, 9, 10, 11 }, out[0..4]);
    try std.testing.expectError(error.Behind, f2.copy(&a, &out, true));
    f2.detach(&a);
    try std.testing.expectError(error.Abandoned, Filler.step(f2));

    // A reader waiting on a failed fill is woken.
    const o4 = try CacheObj.createFilling(gpa, io, .{ .body = "", .req_fields = &.{}, .resp_fields = &.{}, .code = 200, .origin_code = 200, .request_time = 0, .response_time = 0 }, 20, 8);
    defer o4.release();
    const f4 = o4.fill.?;
    try std.testing.expect(f4.attach(&a, 0));
    const Wait = struct {
        fn copy(fl: *CacheObj.Fill, r: *CacheObj.Fill.Reader) !?usize {
            var buf: [4]u8 = undefined;
            return fl.copy(r, &buf, true);
        }
    };
    var waiting = try io.concurrent(Wait.copy, .{ f4, &a });
    f4.end(false, 502);
    try std.testing.expectError(error.FillFailed, waiting.await(io));
    f4.detach(&a);
}

/// Fills what `reserve` gives with each byte's offset.
const Filler = struct {
    fn step(fl: *CacheObj.Fill) !usize {
        const dest = try fl.reserve();
        for (dest, 0..) |*b, i| b.* = @intCast(fl.filled + i);
        fl.add(dest.len);
        return dest.len;
    }
};

test "a windowed body keeps its first byte for the readers pinned" {
    const io = std.testing.io;
    const gpa = std.testing.allocator;
    const obj = try CacheObj.createFilling(gpa, io, .{ .body = "", .req_fields = &.{}, .resp_fields = &.{}, .code = 200, .origin_code = 200, .request_time = 0, .response_time = 0 }, 40, 8);
    defer obj.release();
    const f = obj.fill.?;
    f.ahead = 4;
    var out: [16]u8 = undefined;
    var a: CacheObj.Fill.Reader = .{};
    var b: CacheObj.Fill.Reader = .{};
    f.pin(2);
    try std.testing.expect(f.attach(&a, 0));
    // The first reader races on; the ring fills, but no further.
    while (f.filled < 8) {
        _ = try Filler.step(f);
        _ = try f.copy(&a, &out, false);
    }
    try std.testing.expectEqual(cast(usize, 0), f.low);
    var later = try io.concurrent(Filler.step, .{f});
    // The second attaches at the start, and reads; the filler goes on.
    try std.testing.expect(f.attach(&b, 0));
    try std.testing.expectEqual(@as(?usize, 8), try f.copy(&b, &out, false));
    try std.testing.expect(try later.await(io) > 0);
    try std.testing.expect(f.low > 0);
    f.detach(&a);
    f.detach(&b);

    // A pinned reader that never attaches holds it only for `pin_ms`.
    const o2 = try CacheObj.createFilling(gpa, io, .{ .body = "", .req_fields = &.{}, .resp_fields = &.{}, .code = 200, .origin_code = 200, .request_time = 0, .response_time = 0 }, 40, 8);
    defer o2.release();
    const f2 = o2.fill.?;
    f2.ahead = 4;
    f2.pin(2);
    try std.testing.expect(f2.attach(&a, 0));
    while (f2.filled < 8) {
        _ = try Filler.step(f2);
        _ = try f2.copy(&a, &out, false);
    }
    const t0 = Io.Clock.awake.now(io).toMilliseconds();
    try std.testing.expect(try Filler.step(f2) > 0);
    try std.testing.expect(Io.Clock.awake.now(io).toMilliseconds() - t0 >= CacheObj.Fill.pin_ms - 5);
    try std.testing.expect(f2.low > 0);
    f2.detach(&a);
}
