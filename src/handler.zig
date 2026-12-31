//! Serving one request: remap, cache lookup (memory, then burrow's disk
//! tier), reuse or revalidation as RFC 9111 allows, and fetching from the
//! parents with retries.

const std = @import("std");
const storm = @import("storm.zig");
const cast = @import("cast").cast;
const Io = std.Io;
const http = @import("http.zig");
const exchange = @import("exchange.zig");
const Exchange = exchange.Exchange;
const Body = exchange.Body;
const Field = http.Field;
const rfc = @import("rfc.zig");
const remap = @import("remap.zig");
const target_mod = @import("target.zig");
const via = @import("via.zig");
const max_forwards = @import("max_forwards.zig");
const url_sig = @import("plugins/url_sig/url_sig.zig");
const cat = @import("plugins/cat/cat.zig");
const revalidate = @import("plugins/revalidate/revalidate.zig");
const compress = @import("plugins/compress/compress.zig");
const parent = @import("parent.zig");
const cacheobj = @import("cacheobj.zig");
const CacheObj = cacheobj.CacheObj;
const MemCache = @import("memcache.zig").MemCache;
const DiskTier = @import("disk_tier.zig").DiskTier;
const DiskSet = @import("disk_set.zig").DiskSet;
const DiskSlot = @import("disk_slot.zig").DiskSlot;
const OnDisk = @import("disk_tier.zig").OnDisk;
const BodyReader = @import("disk/disk.zig").store.BodyReader;
const Sliced = @import("disk_tier.zig").Sliced;
const handover = @import("handover.zig");

/// The successor this burrow hands over to, while it drains: every
/// invalidation is sent to it too (`NamedCache.drop`).
/// Tests (tools/check-disk.sh): a negative control, `dropSuperseded`
/// drops what a streamed response supersedes after the stream began as
/// well, canceling it.
pub var test_drop_after_stream: bool = false;
/// Tests (tools/check-purge.sh): a negative control, a purge drops what is
/// stored and no more: a fetch under way stores the old one after it.
pub var test_purge_drops_only: bool = false;
/// Tests (the control of tools/check-cache.sh's uncacheable URLs and
/// `no-store` requests): requests wait for another's fetch though its last
/// response could not be shared, or this one cannot be.
pub var test_always_collapse: bool = false;
/// Tests (tools/check-disk.sh): a negative control, a hit in fragments is
/// answered without reading the first one it needs (`Request.readFirst`).
pub var test_no_first_read: bool = false;
/// Tests (a control of tools/check-disk.sh): a range sent in pieces does
/// not have the whole part's CRC checked first.
pub var test_range_unchecked: bool = false;
/// Tests (the control of tools/check-slice.sh's objects kept whole): a
/// sliced rule slices a response of one block or less too.
pub var test_slice_small: bool = false;
/// Tests (the control of tools/check-slice.sh's 304): a 304 over a sliced
/// object makes an object without its head's shape.
pub var test_freshen_unsliced: bool = false;
/// Tests (the control of tools/check-slice.sh's missing blocks): a sliced
/// hit missing any block it needs is a miss, fetched whole (step 2).
pub var test_refetch_whole: bool = false;
/// Tests (the control of tools/check-slice.sh's changed representation):
/// a run is taken whatever validator its answer has.
pub var test_run_any_validator: bool = false;
/// Tests (the control of tools/check-slice.sh's client that leaves): a
/// sliced fill given up drops the block under way (7B's rule).
pub var test_slice_give_up: bool = false;
/// Tests (the control of tools/check-slice.sh's collapsing): a sliced
/// fill's head is written as it begins.
pub var test_head_first: bool = false;
/// Tests (controls of tools/check-slice.sh, step 4): a stale sliced head
/// is revalidated for a Range request as for any (whole, conditionally);
/// a new representation's head keeps the old one's id.
pub var test_no_range_reval: bool = false;
pub var test_keep_slice_id: bool = false;
/// Tests (controls of tools/check-slice.sh, step 4): a validation's 206 of
/// the head's own representation leaves it stale; a sliced object served
/// stale is sent without its first block checked.
pub var test_no_run_freshen: bool = false;
pub var test_stale_unchecked: bool = false;
/// Tests (the control of tools/check-slice.sh's parent failing for a run):
/// a run the parent failed drops the head, as a changed one does.
pub var test_failed_run_drops: bool = false;
/// Tests (the control of tools/check-slice.sh's first request with Range):
/// a Range miss in a sliced rule goes on as in any other rule.
pub var test_no_range_slice: bool = false;
/// Negative controls of tools/check-compress.sh (docs/compress.md): the
/// client's Accept-Encoding kept as it came, not narrowed to its coding;
/// no `Vary: Accept-Encoding` on what a rule compresses; a Range request
/// given a compressed copy.
pub var test_compress_raw_accept: bool = false;
/// Every request body is read first, whatever the request, and with no
/// limit for all together (BURROW_TEST_BODY_FIRST): the control of
/// tools/check-bodies.sh.
pub var test_body_first: bool = false;
/// A GET or HEAD with a body is cached as one without
/// (BURROW_TEST_CACHE_WITH_BODY): another control of that check.
pub var test_cache_with_body: bool = false;
/// A parent's 502 or 504 goes to all who wait, whatever it says
/// (BURROW_TEST_SHARE_ALL_502): a control of tools/check-hold.sh.
pub var test_share_all_502: bool = false;
/// Request heads are not checked (BURROW_TEST_LAX_HEAD): the control of
/// tools/check-targets.sh.
pub var test_lax_head: bool = false;
/// A download a parent breaks off is not resumed (BURROW_TEST_NO_RESUME),
/// or is from any version of the file (BURROW_TEST_RESUME_ANY_VALIDATOR):
/// the controls of tools/check-resume.sh.
pub var test_no_resume: bool = false;
pub var test_resume_any_validator: bool = false;
pub var test_compress_no_vary: bool = false;
/// Tests (the control of tools/check-cache.sh's `Connection`): the fields a
/// client's `Connection` names are taken off as the parent is asked, not as
/// the request comes.
pub var test_connection_late: bool = false;
pub var test_compress_ranges: bool = false;
/// Another: a body the parent encoded is compressed again.
pub var test_compress_encoded: bool = false;

/// How this request's response is compressed (docs/compress.md): the
/// rule's settings, and the coding the client gets.
const Compressing = struct {
    c: *const compress.Compress,
    coding: compress.Coding,
};

/// What makes a response's body in place of the parent's.
const Transform = union(enum) {
    plugin: *const plugin.Instance,
    compress: Compressing,
};

pub var handing_over: std.atomic.Value(?*handover.Successor) = .init(null);
const thread = @import("thread.zig");
const watchdog = @import("watchdog.zig");
const udi = @import("udi.zig");
const tls = @import("tls.zig");
const tls_fingerprint = @import("plugins/jax_fingerprint/jax_fingerprint.zig");
const shield = @import("plugins/abuse_shield/abuse_shield.zig");
const stats = @import("stats.zig");
const health = @import("health.zig");
const Live = @import("live.zig").Live;
const rules_host = @import("rules_host.zig");
const plugin = @import("plugin.zig");
const dscp = @import("dscp.zig");
const access_log = @import("access_log.zig");
const Counted = @import("counted.zig").Counted;
const Deadline = watchdog.Deadline;

/// The status sent when no parent could be reached.
pub const code_connect_failure: u16 = 502;
/// The status sent when no parent answered in time.
pub const code_gateway_timeout: u16 = 504;

/// A status burrow makes up when no parent answers; a parent, burrow
/// itself or another proxy, may send it too.
fn noParent(code: u16) bool {
    return code == code_connect_failure or code == code_gateway_timeout;
}

/// A cache a remap rule can name: memory, with burrow's own disk tier
/// behind it if configured.
pub const NamedCache = struct {
    name: []const u8,
    mem: *MemCache,
    /// Written through: every whole object memory keeps (`keep`). Not
    /// there while it opens (`DiskSlot`).
    disk: ?*DiskSlot = null,
    /// Which new objects the memory cache takes; null: all.
    admission: ?*udi.Table = null,

    /// Whether a new object for `key` may go into memory: counts a miss.
    fn admit(c: *const NamedCache, key: []const u8) bool {
        const t = c.admission orelse return true;
        return t.admit(key);
    }

    /// Stores `obj` under `key` in memory and, when it is whole and
    /// memory can hold it, queues it for the disk tier. The disk first: a
    /// disk hit read before is then not promoted over it (`promote`).
    /// `freshened` by a 304 (the body it had, new fields): the disk tier
    /// writes only the new metadata. A response with Vary is kept as one of
    /// the URL's variants (`variantKey`).
    fn keepAs(c: *const NamedCache, key: []const u8, obj: *CacheObj, freshened: bool) !void {
        var a: std.heap.ArenaAllocator = .init(c.mem.gpa);
        defer a.deinit();
        const at = try c.variantKey(a.allocator(), key, obj) orelse key;
        return c.keepAt(at, obj, freshened);
    }

    // Variants (RFC 9111 §4.1). A URL whose responses vary keeps, under
    // its own key, a record: the field names its Vary lists, and a random
    // generation. Each response is kept under the key, the generation,
    // and what its request had in those fields (`rfc.varyKey`), so one
    // for each combination of them is kept at once. Dropping the URL's
    // key drops the record, and with it every variant: none can be found
    // again, since the next record has another generation; they are
    // evicted in time, as anything no longer asked for is.

    /// The field that holds a record's generation. A parent's response
    /// is never taken for a record: its status is never 0, and it never
    /// keeps the field (`storedFields`).
    const variants_field = "Burrow-Variants";

    fn isRecord(obj: *const CacheObj) bool {
        return obj.code == 0 and http.get(obj.resp_fields, variants_field) != null;
    }

    /// Where `obj` is kept, if its response has Vary: as a variant of
    /// `key`'s record, made here if `key` has none for the same field
    /// names (replacing whatever `key` had, and so every variant of
    /// other names).
    fn variantKey(c: *const NamedCache, arena: std.mem.Allocator, key: []const u8, obj: *const CacheObj) !?[]const u8 {
        const names = try rfc.varyNames(arena, obj.resp_fields) orelse return null;
        const gen: []const u8 = gen: {
            if (try c.peekAt(key)) |cur| {
                defer cur.release();
                if (isRecord(cur) and std.mem.eql(u8, http.get(cur.resp_fields, "Vary") orelse "", names))
                    break :gen try arena.dupe(u8, http.get(cur.resp_fields, variants_field).?);
            }
            var id: [8]u8 = undefined;
            c.mem.io.random(&id);
            const hex = try std.fmt.allocPrint(arena, "{x}", .{&id});
            const rec = try CacheObj.create(c.mem.gpa, .{
                .body = "",
                .req_fields = &.{},
                .resp_fields = &.{ .{ .name = "Vary", .value = names }, .{ .name = variants_field, .value = hex } },
                .code = 0,
                .origin_code = 0,
                .request_time = obj.request_time,
                .response_time = obj.response_time,
                .storable = true,
            });
            defer rec.release();
            try c.keepAt(key, rec, false);
            break :gen hex;
        };
        return try variantAt(arena, key, gen, names, obj.req_fields);
    }

    fn variantAt(arena: std.mem.Allocator, key: []const u8, gen: []const u8, names: []const u8, req: []const Field) ![]const u8 {
        return std.mem.concat(arena, u8, &.{ key, "\x00", gen, try rfc.varyKey(arena, names, req) });
    }

    /// `key`'s object, from memory or the disk tier, as it is: not
    /// counted as a hit, nor brought into memory.
    fn peekAt(c: *const NamedCache, key: []const u8) !?*CacheObj {
        if (c.mem.peek(key)) |obj| return obj;
        const d = (c.disk orelse return null).get() orelse return null;
        // Its body is not wanted: left in the store.
        const hit = try d.findWithin(key, 1) orelse return null;
        return hit.obj;
    }

    /// As `peekAt`, and not counted at all, nor written again near
    /// eviction: the cache is as if it had not been looked at.
    fn quietAt(c: *const NamedCache, key: []const u8) !?*CacheObj {
        if (c.mem.peek(key)) |obj| return obj;
        const d = (c.disk orelse return null).get() orelse return null;
        return d.peek(key);
    }

    fn keepAt(c: *const NamedCache, key: []const u8, obj: *CacheObj, freshened: bool) !void {
        var tombstone: DiskSet.Ticket = .{};
        // While the tier opens, the key is noted: the store's copy is
        // older than this one, and is dropped as it opens.
        const disk = if (c.disk) |slot| slot.getOrNote(key) else null;
        if (disk) |d| {
            if (obj.sliced != null) {
                // A head (docs/slicing.md): written again with a 304's
                // fields, over the same blocks; never kept in memory.
                if (obj.storable) d.freshen(key, obj) else tombstone = d.drop(key);
            } else if (obj.on_disk != null and obj.storable) {
                // In fragments (a 304 over a hit on one): its manifest
                // written again, with the new fields (docs/index-size.md,
                // step 7C).
                d.freshen(key, obj);
            } else if (!obj.storable or !obj.complete() or !c.mem.holds(key, obj.size) or obj.on_disk != null) {
                // Not written: what the disk has for the key is out of date.
                tombstone = d.drop(key);
            } else if (freshened) d.freshen(key, obj) else d.keep(key, obj);
        }
        defer if (disk) |d| d.awaitTombstone(tombstone);
        // Handing over: this burrow's stores are frozen (or soon), so
        // neither the keep nor the drop reaches them; the successor drops
        // its copy (the stores' older one, which it may have opened), and
        // fetches the key again.
        c.elsewhere(key, disk);
        // Memory holds whole bodies only: one in fragments stays on disk,
        // and what memory had for the key goes.
        if (obj.on_disk != null or obj.sliced != null) return c.mem.remove(key);
        try c.mem.add(key, obj);
    }

    /// `key` is no longer cached, on disk or in memory (in that order, as
    /// `keep`). Returns once the disk's tombstone for it is written, so
    /// the request that dropped it is answered only when a crash can no
    /// longer bring it back.
    fn drop(c: *const NamedCache, key: []const u8) void {
        // Handing over: the successor drops it too before this is
        // answered, or it could serve it.
        c.elsewhere(key, c.dropHere(key));
    }

    /// The tier it was dropped from, if open.
    fn dropHere(c: *const NamedCache, key: []const u8) ?*DiskSet {
        // While the tier opens, noted: dropped from it as it opens.
        const disk = if (c.disk) |slot| slot.getOrNote(key) else null;
        const tombstone: DiskSet.Ticket = if (disk) |d| d.drop(key) else .{};
        c.mem.remove(key);
        if (disk) |d| d.awaitTombstone(tombstone);
        return disk;
    }

    /// `key` changed here, in `disk` (null: no tier, or noted). Handing
    /// over, the successor drops it too. If it does not say so, or this
    /// burrow took over from it since (`disk`, frozen, is the tier no
    /// more), the key is noted: the stores' copy is older.
    fn elsewhere(c: *const NamedCache, key: []const u8, disk: ?*DiskSet) void {
        // In this order: a take-over changes the tier, then `handing_over`.
        if (handing_over.load(.acquire)) |succ| {
            if (succ.forwardDrop(c.name, key)) return;
            if (!succ.died()) storm.print("burrow: hand-over: the successor did not confirm dropping '{s}'\n", .{key});
            if (c.disk) |slot| slot.note(key);
        } else if (disk != null) if (c.disk) |slot| if (slot.get() != disk) slot.note(key);
    }

    /// The object stored for a request for `key` with fields `req`: the
    /// key's own, or the variant its record has for `req` (which may
    /// still not match it: `rfc.varyMatches` decides). With a reference
    /// the caller releases. `limit`: as `lookupAt`'s.
    fn lookup(c: *const NamedCache, arena: std.mem.Allocator, key: []const u8, req: []const Field, limit: u64, from_disk: *bool) !?*CacheObj {
        const obj = try c.lookupAt(key, limit, from_disk) orelse return null;
        if (!isRecord(obj)) return obj;
        defer obj.release();
        const at = try variantAt(arena, key, http.get(obj.resp_fields, variants_field).?, http.get(obj.resp_fields, "Vary") orelse "", req);
        return c.lookupAt(at, limit, from_disk);
    }

    /// `key`'s object from memory, or else from the disk tier (and then
    /// kept in memory if admitted). With a reference the caller releases.
    /// On disk, and too large to hold within `limit` (`heldLimit`), its
    /// body stays there (`DiskTier.findWithin`).
    fn lookupAt(c: *const NamedCache, key: []const u8, limit: u64, from_disk: *bool) !?*CacheObj {
        from_disk.* = false;
        if (c.mem.get(key)) |obj| {
            // Its copy on disk may be about to be written over.
            if (c.disk) |slot| if (slot.get()) |d| d.renew(key, obj);
            return obj;
        }
        const d = (c.disk orelse return null).get() orelse return null;
        const hit = try d.findWithin(key, limit) orelse return null;
        from_disk.* = true;
        // Into memory only (the disk has it), unless the key changed
        // while it was read (or the tier did: memory was emptied).
        if (c.admit(key) and c.disk.?.get() == d) d.promote(key, hit, c.mem);
        return hit.obj;
    }
};

pub const Handler = struct {
    gpa: std.mem.Allocator,
    io: Io,
    /// The rules and settings a reload replaces; see `acquire`.
    live: *Live,
    live_mutex: Io.Mutex = .init,
    caches: []const NamedCache,
    getter: thread.Getter,
    /// Tokens good for one request that had it. Not a config
    /// generation's: a reload forgets none.
    cat_used: cat.replay.Table = .{},
    /// Revalidation rules other burrows passed up. A reload keeps them
    /// too.
    revalidate_rules: revalidate.Table = .{},
    purges: thread.Purges = .{},
    /// Threads that compress responses (docs/compress.md); null: on the
    /// request's own.
    encoders: ?*compress.Encoders = null,
    /// Connections to the parents.
    pool: *parent.Pool,
    /// Bounds reads of parent bodies passed on as they arrive.
    watchdog: ?*watchdog.Watchdog = null,
    /// Bodies being read into memory on their own (`Request.FillJob`):
    /// canceled at shutdown.
    fills: Io.Group = .init,
    /// The largest request body forwarded; a larger one gets 413.
    max_request_body: usize = 64 * 1024 * 1024,
    /// The request bodies in memory now, small ones apart, and those there
    /// was no room for (`config.Config.request_body_memory_bytes`).
    bodies: struct { bytes: std.atomic.Value(u64) = .init(0), refused: std.atomic.Value(u64) = .init(0) } = .{},
    /// Responses passed on as they came, for want of room to hold them
    /// (`config.Config.response_body_memory_bytes`).
    passed_on: std.atomic.Value(u64) = .init(0),
    /// Hits sent from the disk tier in small pieces, for want of room.
    in_pieces: std.atomic.Value(u64) = .init(0),
    /// HTTP/2 connections ended for control frames without end
    /// (`config.Config.http2_control_frames_per_second`).
    h2_floods: std.atomic.Value(u64) = .init(0),
    /// And told GOAWAY for requests opened and canceled
    /// (`config.Config.http2_canceled_requests_per_second`).
    h2_cancel_goaways: std.atomic.Value(u64) = .init(0),
    counters: *stats.Counters,
    /// Request ids, for the access log and `X-Request-Id`.
    ids: access_log.Ids = .{ .prefix = 0 },
    /// This burrow in `Via`, and the requests refused for having it.
    via: via.Via = .{},
    loops: std.atomic.Value(u64) = .init(0),
    /// For rules: the UUID made at startup, and the next request's and
    /// client connection's ids.
    process_id: [36]u8 = "00000000-0000-0000-0000-000000000000".*,
    next_txn_id: std.atomic.Value(u64) = .init(0),
    next_session_id: std.atomic.Value(u64) = .init(0),

    /// One client connection, as its requests see it.
    pub const Client = struct {
        address: Io.net.IpAddress,
        ip: remap.Ip,
        secure: bool,
        /// Its DSCP mark.
        mark: *dscp.Mark,
        /// Its rules' session fields (`burrow.sessionFlag` and the like),
        /// 0 on a new connection.
        session_word: *u64,
        /// Everything written to it, counted.
        counted: *const Counted,
        /// Its id, for rules, and the requests it has carried, the one
        /// being served included.
        session_id: u64 = 0,
        requests: u64 = 0,
        /// Of its TLS ClientHello (`Config.tls_fingerprints`).
        fingerprints: tls_fingerprint.Fingerprints = .{},
        /// Who it showed itself to be, over HTTPS.
        identity: ?*const tls.Identity = null,
        /// Shutting down: every response on it closes it.
        draining: *const std.atomic.Value(bool) = &never,
        /// Its socket, for `cut`.
        socket: ?Io.net.Stream = null,

        /// Ends the connection now, both ways: what waits on it fails.
        /// Closed after, it is reset: a client in the middle of sending,
        /// its window full, may never hear of a plain close, and would
        /// wait until it gives up.
        pub fn cut(c: *const Client, io: Io) void {
            const s = c.socket orelse return;
            const reset: extern struct { on: c_int, seconds: c_int } = .{ .on = 1, .seconds = 0 };
            std.posix.setsockopt(s.socket.handle, std.posix.SOL.SOCKET, std.posix.SO.LINGER, std.mem.asBytes(&reset)) catch {};
            s.shutdown(io, .both) catch {};
        }

        pub const never: std.atomic.Value(bool) = .init(false);
    };

    /// The current rules and settings, with a reference for the caller.
    pub fn acquire(h: *Handler) *Live {
        h.live_mutex.lockUncancelable(h.io);
        defer h.live_mutex.unlock(h.io);
        return h.live.retain();
    }

    /// Makes `new` current, taking over the caller's reference to it.
    /// Requests already running keep the old one until they end.
    pub fn swap(h: *Handler, new: *Live) void {
        // Reloads come one at a time: the current one stays so meanwhile.
        if (new.shield) |*s| if (h.live.shield) |*old| s.takeOver(old);
        storm.burst.store(new.cfg.log_burst, .monotonic);
        h.pool.h2_control_frames.store(new.cfg.http2_control_frames_per_second, .monotonic);
        h.pool.setTls(&new.parent_tls);
        h.live_mutex.lockUncancelable(h.io);
        const old = h.live;
        h.live = new;
        h.live_mutex.unlock(h.io);
        old.release();
    }

    /// Counts a connection from `address`, just accepted, among those open,
    /// and puts it to the abuse shield: null if that refuses it. Otherwise
    /// `left` is told once it is closed, with what this returned.
    pub fn admits(h: *Handler, address: Io.net.IpAddress) ?Admitted {
        const g = h.acquire();
        defer g.release();
        const ip: remap.Ip = .fromAddress(address);
        const a: Admitted = .{ .ip = ip, .counted = h.counters.shield.open.add(h.io, ip.bytes) };
        if (g.shield) |*s| if (s.connection(ip) == .close) {
            h.left(a);
            return null;
        };
        return a;
    }

    pub const Admitted = struct { ip: remap.Ip, counted: bool };

    pub fn left(h: *Handler, a: Admitted) void {
        if (a.counted) h.counters.shield.open.remove(h.io, a.ip.bytes);
    }

    /// An HTTP/2 error that is the fault of the client `c` (`h2.Conn`):
    /// returns whether its connection was ended for it.
    pub fn h2Fault(context: *anyopaque, c: *const Client) bool {
        const h: *Handler = @ptrCast(@alignCast(context));
        const g = h.acquire();
        defer g.release();
        const s = if (g.shield) |*x| x else return false;
        if (s.h2Error(c.ip) != .close) return false;
        c.cut(h.io);
        return true;
    }

    /// The stats report (what the stats endpoint answers), as JSON.
    pub fn statsJson(h: *Handler, arena: std.mem.Allocator) ![]u8 {
        const g = h.acquire();
        defer g.release();
        var out: std.Io.Writer.Allocating = .init(arena);
        try std.json.Stringify.value(try Stats.of(h, g, arena), .{ .whitespace = .indent_2 }, &out.writer);
        try out.writer.writeByte('\n');
        return out.written();
    }

    /// Where a GET for `url` with the fields `sent` would look in the cache.
    /// It goes the way such a request does, through the same rules, so that
    /// it finds what the request would; but it is nobody's: who may ask, a
    /// signature and a token are not looked at (the last two are cut out),
    /// nothing is counted, and no parent is asked.
    fn locate(h: *Handler, g: *Live, arena: std.mem.Allocator, url: []const u8, sent: []const Field) !Located {
        const not_a_url: Located = .{ .refused = .{ .status = 400, .why = "not a URL a request could be for: http://HOST/PATH or https://HOST/PATH is" } };
        const scheme = try std.ascii.allocLowerString(arena, url[0 .. std.mem.indexOf(u8, url, "://") orelse return not_a_url]);
        if (!std.mem.eql(u8, scheme, "http") and !std.mem.eql(u8, scheme, "https")) return not_a_url;
        const asked = target_mod.resolve(arena, scheme, "GET", url, "") catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => return not_a_url,
        };
        const rule = g.rules.find(asked.url) orelse return .{ .refused = .{ .status = 404, .why = "no remap rule is for this URL" } };
        const index = g.ruleIndex(rule);

        const mark = try arena.create(dscp.Mark);
        mark.* = .{ .handle = null };
        const session_word = try arena.create(u64);
        session_word.* = 0;
        const r = try arena.create(Request);
        r.* = .{
            .h = h,
            .g = g,
            .arena = arena,
            // Never used: nothing here answers a client, or waits for one.
            .ex = undefined,
            .deadline = undefined,
            .proto = "HTTP/1.1",
            .start = Io.Clock.awake.now(h.io),
            .method = "GET",
            .rule = rule,
            .rule_set = g.rule_sets[index],
            .target = asked.target,
            .from_uri = asked.url,
            .fields = try http.set(arena, try http.withoutConnection(arena, sent), "Host", asked.host orelse return not_a_url),
            .now = Io.Clock.real.now(h.io).toSeconds(),
            .mark = mark,
            .session_word = session_word,
            .client_ip = remap.Ip.parse("127.0.0.1") catch unreachable,
            .txn_id = 0,
            .session_id = 0,
            .txn_count = 1,
            .request_id = "",
            .keep_alive = false,
            .looking = true,
            .logging = false,
        };
        const origin = r.from_uri.len - r.target.len;
        if (g.url_sigs[index]) |*sig| {
            const mapped = try remap.join(arena, rule.to[0].url, r.from_uri[rule.from.len..]);
            r.from_uri = switch (try sig.check(arena, r.from_uri, mapped, r.client_ip.?, r.now)) {
                .pass => |clean| clean,
                .deny => try sig.without(arena, r.from_uri),
            };
        }
        if (g.cats[index]) |*c| {
            const found = try c.without(arena, r.from_uri, r.fields);
            r.from_uri = found.url;
            r.fields = found.fields;
        }
        if (r.from_uri.len <= origin or g.rules.find(r.from_uri) != rule or try g.rules.misread(arena, r.from_uri, rule))
            return .{ .refused = .{ .status = 400, .why = "a request for this URL is refused: a parent could read it as another rule's" } };
        r.target = r.from_uri[origin..];
        r.mapped = .{ .suffix = r.from_uri[rule.from.len..] };
        // Copied: the rules may go with `g`, before the answer is written.
        var found: Look.Found = .{ .url = try Look.text(arena, r.from_uri), .rule = try arena.dupe(u8, rule.name), .cache = try arena.dupe(u8, rule.cache_name) };
        var cache_key: ?[]const u8 = null;
        if (r.rule_set.has(.remap)) switch (try r.runRemap(rule)) {
            .go_on => |k| cache_key = k.cache_key,
            .answer => |a| {
                found.answered = switch (a) {
                    inline else => |x| x.status,
                };
                return .{ .answered = found };
            },
            .failed => {
                found.answered = 500;
                return .{ .answered = found };
            },
        };
        r.cache_url = cache_key orelse try r.mappedUri(rule, rule.to[0].url, rule.query_string.cache);
        const cache = h.cacheFor(rule.cache_name) orelse return .{ .refused = .{ .status = 500, .why = "the rule's cache_name is no cache of this burrow" } };
        try r.chooseCoding(rule);
        const key = try r.cacheKey("GET");
        found.key = try Look.text(arena, key);
        const set = if (cache.disk) |slot| slot.get() else null;
        found.disk = if (cache.disk) |slot| (if (set != null) .no else if (slot.opening()) .opening else .off) else .off;
        return .{ .at = .{ .r = r, .cache = cache, .key = key, .set = set, .found = found } };
    }

    const Located = union(enum) {
        at: struct { r: *Request, cache: *const NamedCache, key: []const u8, set: ?*DiskSet, found: Look.Found },
        /// The rule's rules file answers, before the cache.
        answered: Look.Found,
        refused: Look.Refused,
    };

    /// What a GET for `url` with the fields `sent` would find in the cache
    /// (management.zig, `GET /cache`), which is left as it is.
    pub fn look(h: *Handler, arena: std.mem.Allocator, url: []const u8, sent: []const Field) !Look {
        const g = h.acquire();
        defer g.release();
        const l = switch (try h.locate(g, arena, url, sent)) {
            .at => |l| l,
            .answered => |f| return .{ .found = f },
            .refused => |x| return .{ .refused = x },
        };
        const r = l.r;
        const cache = l.cache;
        const key = l.key;
        const set = l.set;
        var found = l.found;

        const first = try cache.quietAt(key) orelse return .{ .found = found };
        var at: []const u8 = key;
        const obj = if (!NamedCache.isRecord(first)) first else variant: {
            defer first.release();
            const names = try arena.dupe(u8, http.get(first.resp_fields, "Vary") orelse "");
            found.vary = try Look.text(arena, names);
            at = try NamedCache.variantAt(arena, key, http.get(first.resp_fields, NamedCache.variants_field).?, names, r.fields);
            break :variant try cache.quietAt(at) orelse return .{ .found = found };
        };
        defer obj.release();
        if (!rfc.varyMatches(r.fields, obj.req_fields, obj.resp_fields)) return .{ .found = found };
        found.cached = true;
        if (cache.mem.peek(at)) |o| {
            o.release();
            found.memory = true;
        }
        if (set) |d| if (d.has(at)) {
            found.disk = .yes;
        };
        const s = obj.stored();
        found.status = obj.code;
        found.bytes = obj.bodyLen();
        found.age_s = rfc.currentAge(s, r.now);
        found.fresh_for_s = rfc.freshnessLifetime(s, g.heuristic) - found.age_s.?;
        found.state = switch (rfc.reuse(null, s, r.now, g.heuristic)) {
            .can => .fresh,
            .stale_while_revalidate => .stale_while_revalidate,
            .must_revalidate_can_stale => .stale,
            .must_revalidate => .must_revalidate,
        };
        if ((found.state == .fresh or found.state == .stale_while_revalidate) and try r.outdated(obj)) found.state = .revalidate_rule;
        if (obj.sliced) |sl| if (set) |d| {
            found.blocks = .{ .stored = try d.blocksStored(sl), .total = sl.info.blocks(), .bytes = sl.info.block_bytes };
        };
        const fields = try arena.alloc(Field, obj.resp_fields.len);
        for (obj.resp_fields, fields) |f, *o| o.* = .{ .name = try arena.dupe(u8, f.name), .value = try Look.text(arena, f.value) };
        found.fields = fields;
        return .{ .found = found };
    }

    /// Drops what is stored for `url`: every copy of it, for whatever
    /// request (a variant is found only by the key's record). Found as
    /// `look` finds it. Once this returns, no request that comes gets the
    /// old one, nor does a crash bring it back; one under way still sends
    /// it, but does not store it.
    pub fn purge(h: *Handler, arena: std.mem.Allocator, url: []const u8, sent: []const Field) !Purge {
        const g = h.acquire();
        defer g.release();
        const l = switch (try h.locate(g, arena, url, sent)) {
            .at => |l| l,
            .answered => |f| return .{ .done = .{ .url = f.url, .rule = f.rule, .cache = f.cache, .answered = f.answered } },
            .refused => |x| return .{ .refused = x },
        };
        var done: Purge.Done = .{ .url = l.found.url, .rule = l.found.rule, .cache = l.found.cache, .key = l.found.key, .disk = l.found.disk };
        // What was there: only to say so. Dropped whatever this finds.
        if (l.cache.mem.peek(l.key)) |o| {
            o.release();
            done.memory = true;
        }
        if (l.set) |d| if (d.has(l.key)) {
            done.disk = .yes;
        };
        if (try l.cache.quietAt(l.key)) |o| {
            defer o.release();
            // On its way to the disk, perhaps.
            if (!done.memory) done.disk = .yes;
            if (NamedCache.isRecord(o)) done.vary = try Look.text(arena, http.get(o.resp_fields, "Vary") orelse "");
        }
        done.purged = done.memory or done.disk == .yes;
        h.purges.begin(l.key);
        defer h.purges.end(l.key);
        if (!test_purge_drops_only) h.getter.detach(l.key);
        l.cache.drop(l.key);
        return .{ .done = done };
    }

    /// Stores `obj` as `NamedCache.keep` (or `freshen`) does, for a request
    /// that `began` then, unless `key` was purged since.
    fn keep(h: *const Handler, cache: *const NamedCache, key: []const u8, obj: *CacheObj, began: u64, freshened: bool) !void {
        if (h.purgedSince(key, began)) return;
        try cache.keepAs(key, obj, freshened);
        // Purged between the two: the purge may have come too early for it.
        if (h.purgedSince(key, began)) cache.drop(key);
    }

    /// Whether `key` was purged since `began` (`Request.began`).
    fn purgedSince(h: *const Handler, key: []const u8, began: u64) bool {
        return !test_purge_drops_only and h.purges.since(key, began);
    }

    /// The current client timeouts.
    pub fn timeouts(h: *Handler) watchdog.Timeouts {
        const l = h.acquire();
        defer l.release();
        return l.client_timeouts;
    }

    /// An invalidation the burrow handing over to this one made: `key`
    /// leaves cache `cache` (memory, and the disk tier or its notes).
    pub fn dropFromPredecessor(ctx: *anyopaque, cache: []const u8, key: []const u8) void {
        const h: *Handler = @ptrCast(@alignCast(ctx));
        for (h.caches) |*c| if (std.mem.eql(u8, c.name, cache)) {
            _ = c.dropHere(key);
            return;
        };
    }

    pub fn cacheFor(h: *const Handler, name: []const u8) ?*const NamedCache {
        for (h.caches) |*c| if (std.mem.eql(u8, c.name, name)) return c;
        return null;
    }

    /// Serves the request `ex` carries, from `client`, and answers it
    /// through `ex`. Returns whether the connection may be reused.
    pub fn serve(h: *Handler, arena: std.mem.Allocator, ex: *Exchange, client: *const Client, deadline: *Deadline) !bool {
        const start = Io.Clock.awake.now(h.io);
        const arrived_ms = Io.Clock.real.now(h.io).toMilliseconds();
        const sent_before = client.counted.count();
        const scheme: []const u8 = if (client.secure) "https" else "http";
        const client_ip = client.ip;
        const mark = client.mark;
        // One version of the rules and settings for the whole request.
        const g = h.acquire();
        defer g.release();
        var ctx: Request = .{
            .h = h,
            .g = g,
            .arena = arena,
            .ex = ex,
            .proto = ex.version(),
            .start = start,
            .method = ex.method(),
            .now = Io.Clock.real.now(h.io).toSeconds(),
            .deadline = deadline,
            .mark = mark,
            .session_word = client.session_word,
            .request_id = "",
            .keep_alive = ex.clientKeepAlive() and !g.connection_close and !client.draining.load(.acquire),
            .draining = client.draining,
            .txn_id = h.next_txn_id.fetchAdd(1, .monotonic),
            .session_id = client.session_id,
            .txn_count = client.requests,
            .fingerprints = client.fingerprints,
            .identity = client.identity,
            .client_port = client.address.getPort(),
        };
        if (g.connection_close) ex.closeConnection();
        // Every request with a response, early refusals (400, 408, 413)
        // included.
        defer if (ctx.responded) h.counters.request(ctx.result, ctx.status_sent);
        // The access log line, once the response has ended, however it did.
        var failure: ?anyerror = null;
        defer {
            const bytes = client.counted.count() - sent_before;
            if (ctx.logging) if (g.access_log) |*sink| {
                if (ctx.debug or sink.wants(ctx.txn_id, if (ctx.responded) ctx.status_sent else 0, failure != null))
                    ctx.logLine(sink, client, arrived_ms, bytes, failure);
            };
            // With the access log's fields, if there is one, so the two
            // lines read alike.
            if (ctx.debug and storm.allows("a request a rules file flagged (setDebug)")) ctx.logLine(&.{
                .fd = 2,
                .owned = false,
                .options = if (g.access_log) |*s| s.options else .{},
                .header_keys = if (g.access_log) |*s| s.header_keys else &.{},
                .response_keys = if (g.access_log) |*s| s.response_keys else &.{},
            }, client, arrived_ms, bytes, failure);
        }
        // Every request counts, whatever comes of it.
        const verdict: shield.Verdict = if (g.shield) |*s| s.request(client_ip) else .serve;
        if (verdict == .close) {
            // The shield's log says so: no line for each here.
            ctx.logging = false;
            client.cut(h.io);
            return false;
        }
        return serveRest(&ctx, h, g, arena, ex, scheme, client_ip, mark, deadline, verdict, &failure) catch |err| {
            failure = err;
            return err;
        };
    }

    /// The rest of `serve`, with the request made: its result is what
    /// the access log records as the failure, if any.
    fn serveRest(r: *Request, h: *Handler, g: *Live, arena: std.mem.Allocator, ex: *Exchange, scheme: []const u8, client_ip: remap.Ip, mark: *dscp.Mark, deadline: *Deadline, verdict: shield.Verdict, failure: *?anyerror) !bool {
        // A head others may read otherwise is answered 400, and the
        // connection closed: what else it carries can't be told apart.
        if (!ex.headOk() and !test_lax_head) {
            r.keep_alive = false;
            deadline.arm(.write, g.client_timeouts.write_ms);
            try r.sendError(400);
            return false;
        }
        // Copy the request fields: the head's bytes are invalidated once a
        // response starts.
        var sent: std.ArrayList(Field) = .empty;
        var it = ex.fields();
        while (it.next()) |f| try sent.append(arena, .{ .name = try arena.dupe(u8, f.name), .value = try arena.dupe(u8, f.value) });
        // What is for this hop only goes before anything is made of it: the
        // parent won't have it, so it may choose no variant (RFC 9111 §4.1)
        // and no rule's answer; and `Connection` itself, or it would take
        // from the parent's request what burrow and its rules put there.
        const received = if (test_connection_late) sent.items else try http.withoutConnection(arena, sent.items);
        var fields: std.ArrayList(Field) = try .initCapacity(arena, received.len + 1);
        var host: []const u8 = "";
        var hosts: usize = 0;
        var passed_rules: std.ArrayList([]const u8) = .empty;
        for (received) |f| {
            if (std.ascii.eqlIgnoreCase(f.name, "Host")) {
                hosts += 1;
                host = f.value;
            }
            if (std.ascii.eqlIgnoreCase(f.name, "X-Request-Id")) {
                // The client's first id, if it is one that can be
                // logged and passed on; any other is dropped.
                if (r.request_id.len == 0 and access_log.usableRequestId(f.value)) r.request_id = f.value;
                continue;
            }
            // For burrow alone, which reads the body before it asks a
            // parent, and so has nothing for that one to expect (RFC 9110
            // §10.1.1: least of all with no content).
            if (std.ascii.eqlIgnoreCase(f.name, "Expect") and !exchange.test_std_expect) {
                r.expects.add(f.value);
                continue;
            }
            // Never passed on as it came: from a client, it would make
            // the tiers above take its word (`Request.run`).
            if (std.ascii.eqlIgnoreCase(f.name, revalidate.field)) {
                try passed_rules.append(arena, f.value);
                continue;
            }
            try fields.append(arena, f);
        }
        r.passed_rules = passed_rules.items;
        // One id for the request, given to its parents: the client's, or
        // a new one.
        if (r.request_id.len == 0) r.request_id = h.ids.take(try arena.create([access_log.Ids.len]u8));
        try fields.append(arena, .{ .name = "X-Request-Id", .value = r.request_id });
        r.fields = fields.items;
        r.target = try arena.dupe(u8, ex.target());
        // CONNECT's target is an authority, and no rule is for it (`run`).
        if (!std.mem.eql(u8, r.method, "CONNECT")) {
            // RFC 9112 §3.2: 400 for an HTTP/1.1 request without a Host
            // field, or any with two or an invalid one. The connection
            // closes: what else it carries is not to be trusted.
            const asked = if (1 < hosts or (hosts == 0 and ex.needsHost()))
                error.BadTarget
            else
                target_mod.resolve(arena, scheme, r.method, r.target, host);
            if (asked) |u| {
                r.target = u.target;
                r.from_uri = u.url;
                if (u.host) |h1| r.fields = try http.set(arena, r.fields, "Host", h1);
            } else |err| {
                r.keep_alive = false;
                deadline.arm(.write, g.client_timeouts.write_ms);
                switch (err) {
                    error.OutOfMemory => return error.OutOfMemory,
                    error.BadTarget => try r.sendError(400),
                    // RFC 9110 §15.5.20.
                    error.Misdirected => try r.sendError(421),
                }
                return false;
            }
        }
        const target = r.target;
        // The connection keeps its marks between requests: each response
        // starts from its own rule's, or none (no rule, the stats).
        const marked_rule = if (g.stats_path.len == 0 or !std.mem.eql(u8, pathOf(target), g.stats_path))
            g.rules.find(r.from_uri)
        else
            null;
        mark.set(if (marked_rule) |rule| rule.dscp else 0);
        mark.setSoMark(if (marked_rule) |rule| rule.mark else 0);

        // Over the shield's limit: RFC 6585 §4, with a Retry-After in
        // seconds (RFC 9110 §10.2.3). A body still to come is not read, so
        // HTTP/1.1 can't go on with the connection.
        if (verdict == .reject) {
            r.unread = ex.hasBody();
            deadline.arm(.write, g.client_timeouts.write_ms);
            try r.sendOwn(429, &.{
                .{ .name = "Content-Type", .value = "text/plain; charset=utf-8" },
                .{ .name = "Retry-After", .value = try std.fmt.allocPrint(arena, "{d}", .{verdict.reject}) },
            }, "Too Many Requests");
            return r.keepAlive();
        }

        // A small body is read at once, so that whatever the answer, the
        // connection can go on. Any other waits until the request is known
        // to be for a parent (`run`).
        r.unread = ex.hasBody();
        defer r.freeBody();
        const at_once = if (ex.bodyLength()) |n| n <= small_body else false;
        if (r.unread and (at_once or test_body_first) and !try r.readBody()) return false;
        // Writing is what is left to wait on, but for the parent.
        deadline.arm(.write, g.client_timeouts.write_ms);

        r.run(client_ip) catch |err| {
            if (!r.responded) {
                storm.print("burrow: answering {s} {s}: {s}\n", .{ r.method, r.from_uri, @errorName(err) });
                failure.* = err;
                try r.sendError(500);
            } else return err;
        };
        return r.keepAlive();
    }
};

/// The largest request body read before it is known what the request is
/// for: no more than a connection's own buffers take.
const small_body = 16 * 1024;
/// Where larger ones are: whole mappings, which grow without a copy (on
/// Linux) and are given back at once.
const body_pages = std.heap.page_allocator;

/// How a request was answered, for the log.
const Result = stats.Result;

/// One request in flight.
const Request = struct {
    h: *Handler,
    /// Its connection's (`Client.draining`).
    draining: *const std.atomic.Value(bool) = &Handler.Client.never,
    identity: ?*const tls.Identity = null,
    /// The rules and settings this request uses throughout.
    g: *Live,
    arena: std.mem.Allocator,
    /// The request and how it is answered on the wire.
    ex: *Exchange,
    /// The HTTP version it came in, for the access log.
    proto: []const u8,
    /// When it arrived.
    start: Io.Timestamp,
    method: []const u8,
    /// The rule matched, once it is.
    rule: ?*const remap.Rule = null,
    /// The rules files the rule runs (none: no hook runs).
    rule_set: rules_host.Set = .{},
    /// What the parent is asked for, after the rule's `from`: the client's
    /// target, or the path and query a rules file set.
    mapped: Mapped = .{ .suffix = "" },
    /// The path and query a rules file set, for parent selection; null
    /// for the client's own.
    changed_target: ?[]const u8 = null,
    /// What consistent hashing picks a parent by, if a rules file set one
    /// (`setParentKey`): in place of the path and query.
    parent_key: ?[]const u8 = null,
    /// The URL the cache is keyed on (`remap.Rule.cacheUrl`, or a rules
    /// file's key), set once the rule is matched.
    cache_url: []const u8 = "",
    /// For the rules: the cache lookup's outcome (`plan.cache_statuses`),
    /// and the key it used.
    cache_status: []const u8 = "none",
    lookup_key: ?[]const u8 = null,
    /// Set while the 500 for a failed `send_response` is sent: no rules
    /// run on it.
    rules_failed: bool = false,
    client_ip: ?remap.Ip = null,
    /// The client connection's port, for the rules.
    client_port: ?u16 = null,
    /// The client request and its URL as the rules see them, made at the
    /// first hook that runs.
    rules_req: ?*rules_host.Msg = null,
    rules_url: ?*rules_host.ClientUrl = null,
    /// The path and query asked for (origin form, `target.Asked`); as
    /// sent, for CONNECT or a target refused.
    target: []const u8 = "",
    /// The whole URL asked for, as rules are matched (`target.Asked.url`).
    from_uri: []const u8 = "",
    fields: []const Field = &.{},
    /// The revalidation rules it came with, as sent (they are not in
    /// `fields`), and those of them that are good.
    passed_rules: []const []const u8 = &.{},
    carried: revalidate.Carried = &.{},
    /// The revalidation rules that apply to it, once looked for (`due`).
    due_rules: ??revalidate.Due = null,
    /// The request body, once read; and whether there is one that is not.
    body: ?[]const u8 = null,
    unread: bool = false,
    /// What the client's `Expect` fields say.
    expects: http.Expectation = .{},
    /// Where it is, and what `Handler.bodies` counts of it.
    body_buf: std.ArrayList(u8) = .empty,
    body_counted: u64 = 0,
    /// Null when request directives are not honoured.
    req_cc: ?rfc.CacheControl = null,
    now: i64,
    deadline: *Deadline,
    /// The client connection's DSCP mark.
    mark: *dscp.Mark,
    /// The client connection's session fields, for rules.
    session_word: *u64,
    /// What the rules files remember for this request (`burrow.state`).
    rules_states: rules_host.States = .{},
    /// For rules: this request's id, its client connection's, and the
    /// requests that connection has carried, this one included.
    txn_id: u64,
    session_id: u64,
    txn_count: u64,
    /// The client's, kept by value: a revalidation outlives the connection.
    fingerprints: tls_fingerprint.Fingerprints = .{},
    /// `X-Request-Id`: the client's, or one burrow made.
    request_id: []const u8,
    /// For the access log: the last parent asked, its status, the time to
    /// its response, and the attempts made, all fetches together.
    log_parent: ?[]const u8 = null,
    log_parent_status: ?u16 = null,
    log_parent_us: ?u64 = null,
    log_attempts: u32 = 0,
    log_range: ?stats.RangeResult = null,
    /// The response's fields the access log asks for, copied: what they
    /// were taken from is let go before the line is written.
    log_response: std.ArrayList(Field) = .empty,
    /// When the response's head was ready to send.
    head_at: ?Io.Timestamp = null,
    /// Why its URL's signature, or its token, was refused.
    log_refused: ?[]const u8 = null,
    /// Its rule takes tokens: every response says `private`.
    private: bool = false,
    keep_alive: bool,
    /// `Purges.now` from before it looked in the cache.
    began: u64 = 0,
    /// No client's: made to see where one would look (`Handler.locate`).
    looking: bool = false,
    responded: bool = false,
    /// Set by a rules file's `setDebug`: the access log line goes to
    /// stderr as well.
    debug: bool = false,
    /// Cleared by a rules file's `setHttpCntl(.logging, false)`: no access
    /// log line.
    logging: bool = true,
    /// Set by a rules file's `setHttpCntl(.server_no_store, true)`: the
    /// parent's response is treated as one marked no-store.
    no_store: bool = false,
    /// How the response is compressed, on a rule with `compress`.
    compressing: ?Compressing = null,
    /// Set by a rules file's `setEffectiveAddress`: `clientIp()` from then
    /// on, and logged as `effective`.
    effective_ip: ?remap.Ip = null,
    /// Set by a rules file's `setOriginTimeout`.
    origin_timeouts: rules_host.OriginTimeouts = .{},
    status_sent: u16 = 0,
    result: Result = .none,
    /// The fragment last read of a hit in the disk tier's store
    /// (`diskPiece`): the first one is read before the head is sent.
    disk_piece: DiskPiece = .{},
    /// The rule's cache, once chosen: where a sliced hit's blocks are
    /// (`writeSliced`).
    named_cache: ?*const NamedCache = null,
    /// A run of a sliced object's missing blocks being fetched
    /// (`fetchRun`), ended with the request at the latest.
    sliced_run: ?SlicedRun = null,

    const DiskPiece = struct {
        /// For a whole fragment, counted as held (`pieceRoom`).
        buf: []u8 = &.{},
        /// What `buf` holds, checked; null: nothing.
        held: ?struct { at: Part, bytes: []const u8 } = null,
        // Where there is no room for that, the part in small pieces:
        small: []u8 = &.{},
        /// The part begun before the head was sent: its first bytes, in
        /// `small`, and the reader after them.
        begun: ?struct { at: Part, reader: BodyReader, bytes: []const u8 } = null,
        /// The part last read through and found whole (`checkPart`).
        checked: ?Part = null,
        /// This request is in `Handler.in_pieces`.
        counted: bool = false,

        /// Which part of which object: no two records have a position.
        const Part = struct {
            tier: *const anyopaque,
            pos: u64,

            fn of(od: *const OnDisk, i: usize) Part {
                return .{ .tier = od.tier, .pos = od.partPos(i) };
            }
        };

        fn begunAt(p: *const DiskPiece, at: Part) bool {
            return if (p.begun) |b| std.meta.eql(b.at, at) else false;
        }
    };

    /// Whether the connection stays open after the response being sent:
    /// decided as it starts, so a response sent once a shutdown has begun
    /// closes its connection (RFC 9112 §9.6), even for a request that came
    /// in before.
    fn keepAlive(r: *Request) bool {
        // A body not read: HTTP/1.1 can't go on past it (std would read it
        // here, however long). Over HTTP/2 only its stream ends.
        if (r.unread or r.draining.load(.acquire)) r.keep_alive = false;
        return r.keep_alive;
    }

    /// Reads the request body, each part within the body timeout, into
    /// `body`. False: it cannot be, and the client has its answer.
    fn readBody(r: *Request) !bool {
        const h = r.h;
        const ex = r.ex;
        const ms = r.g.client_timeouts;
        const cap = if (test_body_first) 0 else r.g.request_body_memory_bytes;
        const most: u64 = if (cap == 0) h.max_request_body else @min(h.max_request_body, cap);
        const length = ex.bodyLength();
        // RFC 9110 §15.5.14: without a byte of it read.
        if (length) |n| if (most < n) return r.refuseBody(413);
        r.deadline.arm(.write, ms.write_ms); // a 100-continue
        const reader = ex.bodyReader() catch {
            r.keep_alive = false;
            return false;
        };
        // One byte more than it may have, to see that it ends there.
        const room = @min(length orelse most, most) + 1;
        const small = room <= small_body + 1;
        if (small) r.body_buf = .initBuffer(try r.arena.alloc(u8, cast(usize, room)));
        while (true) {
            if (r.body_buf.items.len == r.body_buf.capacity) {
                if (room <= r.body_buf.capacity) return r.refuseBody(413);
                // As it comes, not as announced: what is only promised
                // must not keep others' bodies out.
                const grown = @min(room, @max(64 * 1024, 2 * cast(u64, r.body_buf.capacity)));
                // Not the byte more, or one as large as may be never fits.
                const more = @min(grown, most) - @min(r.body_buf.capacity, most);
                if (cap != 0 and cap < h.bodies.bytes.fetchAdd(more, .monotonic) + more) {
                    _ = h.bodies.bytes.fetchSub(more, .monotonic);
                    _ = h.bodies.refused.fetchAdd(1, .monotonic);
                    return r.refuseBody(503);
                }
                r.body_counted += if (cap != 0) more else 0;
                try r.body_buf.ensureTotalCapacityPrecise(body_pages, cast(usize, grown));
            }
            r.deadline.arm(.body, ms.body_ms);
            const spare = r.body_buf.unusedCapacitySlice();
            var w: Io.Writer = .fixed(spare[0..@min(spare.len, 64 * 1024)]);
            const n = reader.stream(&w, .limited(w.buffer.len)) catch |err| switch (err) {
                error.EndOfStream => break,
                error.WriteFailed => unreachable, // there is room
                error.ReadFailed => {
                    r.keep_alive = false;
                    // RFC 9110 §15.5.9; the send side is still open.
                    if (r.deadline.fired() == .body) try r.sendError(408) else if (ex.bodyMalformed()) try r.sendError(400);
                    return false;
                },
            };
            r.body_buf.items.len += n;
        }
        // A receive side shut by the body timeout reads as the end of
        // the stream; and a body shorter than its Content-Length is
        // never forwarded as if complete.
        // With a Content-Length, the length decides: a body that is all
        // there is complete, even if its deadline passed as it landed.
        const incomplete = if (length) |n|
            r.body_buf.items.len != n
        else
            r.deadline.fired() == .body;
        if (incomplete) {
            r.keep_alive = false;
            try r.sendError(if (r.deadline.fired() == .body) 408 else 400);
            return false;
        }
        r.unread = false;
        r.body = r.body_buf.items;
        // Writing is what is left to wait on, but for the parent.
        r.deadline.arm(.write, ms.write_ms);
        return true;
    }

    /// `status` for a body too large, or one there is no memory for now
    /// (RFC 9110 §15.6.4), without the rest of it.
    fn refuseBody(r: *Request, status: u16) !bool {
        r.keep_alive = false;
        r.deadline.arm(.write, r.g.client_timeouts.write_ms);
        if (status == 503) try r.sendOwn(503, &.{
            .{ .name = "Content-Type", .value = "text/plain; charset=utf-8" },
            .{ .name = "Cache-Control", .value = "no-store" },
            .{ .name = "Retry-After", .value = "1" },
        }, "Service Unavailable") else try r.sendError(status);
        return false;
    }

    fn freeBody(r: *Request) void {
        // A small one is the arena's.
        if (small_body + 1 < r.body_buf.capacity) r.body_buf.deinit(body_pages);
        r.body_buf = .empty;
        r.body = null;
        _ = r.h.bodies.bytes.fetchSub(r.body_counted, .monotonic);
        r.body_counted = 0;
    }

    fn noteRange(r: *Request, kind: stats.RangeResult) void {
        r.h.counters.range(kind);
        r.log_range = kind;
    }

    /// The response is about to be sent, as `status`: from here on, the
    /// client's reading is part of the time taken.
    fn starting(r: *Request, status: u16) void {
        r.responded = true;
        r.status_sent = status;
        if (r.head_at == null) r.head_at = Io.Clock.awake.now(r.h.io);
    }

    /// Writes the request's access log line. `bytes` is what was written
    /// to the client for it, head included.
    fn logLine(r: *Request, sink: *const access_log.Sink, client: *const Handler.Client, arrived_ms: i64, bytes: u64, failure: ?anyerror) void {
        const host = for (r.fields) |f| {
            if (std.ascii.eqlIgnoreCase(f.name, "Host")) break f.value;
        } else "";
        const q = std.mem.indexOfScalar(u8, r.target, '?');
        const buf = r.arena.alloc(u8, access_log.max_line_len) catch return;
        var w: Io.Writer = .fixed(buf);
        access_log.format(&w, sink, .{
            .ts_ms = arrived_ms,
            .id = r.request_id,
            .client = client.address,
            .effective = if (r.effective_ip) |ip| ip.toAddress() else null,
            .tls = client.secure,
            .ja3 = client.fingerprints.text(.ja3),
            .ja4 = client.fingerprints.text(.ja4),
            .cert = if (client.identity) |id| id.logged(r.g.certs) else null,
            .proto = r.proto,
            .method = r.method,
            .host = host,
            .path = r.target[0 .. q orelse r.target.len],
            .query = if (q) |i| r.target[i + 1 ..] else "",
            .status = if (r.responded) r.status_sent else 0,
            .result = @tagName(r.result),
            .rule = if (r.rule) |rule| rule.name else null,
            .refused = r.log_refused,
            .parent = r.log_parent,
            .parent_status = r.log_parent_status,
            .attempts = r.log_attempts,
            .bytes = bytes,
            .range = if (r.log_range) |k| @tagName(k) else null,
            .dscp = r.mark.current,
            .mark = r.mark.so_mark,
            .debug = r.debug,
            .parent_us = r.log_parent_us,
            .head_us = if (r.head_at) |at| cast(u64, r.start.durationTo(at).toMicroseconds()) else null,
            .us = cast(u64, r.start.durationTo(Io.Clock.awake.now(r.h.io)).toMicroseconds()),
            .err = if (failure) |e| @errorName(e) else null,
            .fields = r.fields,
            .response_fields = r.log_response.items,
        }) catch {
            // Only with more logged headers than the line has room for:
            // it is cut there, and still ends.
            buf[buf.len - 1] = '\n';
            w.end = buf.len;
        };
        sink.write(w.buffered());
    }

    /// The status for a client whose certificate has none of `names`; null
    /// if it has, or needs none. On a connection made before the CAs now in
    /// effect were, that is 421: the client may ask again on another (RFC
    /// 9110 §15.5.20).
    fn refusesClient(r: *Request, names: ?[]const []const u8) ?u16 {
        const want = names orelse return null;
        const id = r.identity orelse return 403;
        switch (id.is(want, r.g.certs)) {
            .yes => return null,
            .no => return 403,
            .other_ca => {
                r.keep_alive = false;
                r.ex.endConnection();
                return 421;
            },
        }
    }

    fn run(r: *Request, client_ip: remap.Ip) !void {
        const h = r.h;
        defer r.freeDiskPiece();
        defer r.endRun();
        // burrow is a reverse proxy and never tunnels (RFC 9110 §9.3.6):
        // 501, "not capable of supporting it for any resource" (§15.6.2).
        // The connection closes, since a client may already be sending
        // what it meant for the tunnel.
        if (std.mem.eql(u8, r.method, "CONNECT")) {
            r.keep_alive = false;
            return r.sendError(501);
        }
        const g = r.g;
        if (g.stats_path.len != 0 and std.mem.eql(u8, pathOf(r.target), g.stats_path)) return r.sendStats(client_ip);
        const rule = g.rules.find(r.from_uri) orelse return r.sendError(404);
        const index = g.ruleIndex(rule);
        // With a signature or a token in it, which the log must not have, a
        // URL is looked at by `signed` and `admitted`, once it is cut out.
        if (g.url_sigs[index] == null and g.cats[index] == null and try g.rules.misread(r.arena, r.from_uri, rule)) return r.sendError(400);
        if (!rule.allowed(client_ip)) return r.sendError(403);
        if (r.refusesClient(rule.client_certs)) |code| return r.sendError(code);
        // RFC 9110 §15.5.18, whatever is stored: what is expected is not
        // known, and so can't be met.
        if (r.expects.other) return r.sendOwn(417, &.{
            .{ .name = "Content-Type", .value = "text/plain; charset=utf-8" },
            .{ .name = "Cache-Control", .value = "no-store" },
        }, "Expectation Failed");
        // Before the cache: a request that comes round for the same URL
        // would wait for the fetch it is itself a part of. 508 is WebDAV's
        // for a loop (RFC 5842 §7.2), and in use for this one.
        // One that goes no further is answered below: it may be to find out
        // where the loop is.
        const last = (max_forwards.of(r.method, r.fields) catch null) == 0;
        if (!last and h.via.passed(r.fields)) {
            _ = h.loops.fetchAdd(1, .monotonic);
            return r.sendOwn(508, &.{
                .{ .name = "Content-Type", .value = "text/plain; charset=utf-8" },
                .{ .name = "Cache-Control", .value = "no-store" },
            }, "Loop Detected");
        }
        r.rule = rule;
        r.client_ip = client_ip;
        if (rule.connection_close) {
            r.keep_alive = false; // RFC 9112 §9.6
            r.ex.closeConnection(); // RFC 9113 §6.8
        }
        r.rule_set = g.rule_sets[index];
        // Before the cache: a stored response is for signed URLs too.
        if (g.url_sigs[index]) |*sig| if (!try r.signed(rule, sig, client_ip)) return;
        if (g.cats[index]) |*c| if (!try r.admitted(rule, c, client_ip)) return;
        if (r.passed_rules.len != 0) if (g.revalidates[g.ruleIndex(rule)]) |*v| {
            r.carried = try v.take(r.arena, &h.revalidate_rules, h.gpa, h.io, r.passed_rules, r.now);
        };
        r.mapped = .{ .suffix = r.from_uri[rule.from.len..] };
        const asked = r.fields;
        var cache_key: ?[]const u8 = null;
        if (r.rule_set.has(.remap)) {
            switch (try r.remapHook(rule)) {
                .go_on => |k| {
                    cache_key = k.cache_key;
                    r.parent_key = k.parent_key;
                },
                .answered => return,
            }
        }
        // After the rules, which may refuse it.
        const left = max_forwards.of(r.method, r.fields) catch return r.sendError(400);
        if (left == 0) return r.answerLast(asked);
        // Not before: a client refused above can't make burrow hold one.
        if (r.unread and !try r.readBody()) return;
        r.cache_url = cache_key orelse try r.mappedUri(rule, rule.to[0].url, rule.query_string.cache);
        const cache = h.cacheFor(rule.cache_name) orelse return r.sendError(500);
        r.named_cache = cache;
        try r.chooseCoding(rule);

        // RFC 9111 §4: unsafe methods are written through, never answered
        // from or collapsed onto a cache entry.
        if (!rfc.safeMethod(r.method)) return r.writeThrough(rule, cache);
        if (!cacheableMethod(r.method)) {
            r.result = .not_cached;
            r.cache_status = "skipped";
            return r.sendGot(r.fetchFromParents(rule, null, .{}), null);
        }

        if (g.request_cache_control) r.req_cc = try rfc.parseCacheControl(r.arena, r.fields);
        // §5.2.1.7: a stored response, or 504.
        const only_if_cached = if (r.req_cc) |cc| cc.has("only-if-cached") else false;
        // RFC 9110 §9.3.1: a GET's body has no defined meaning, but a parent
        // may give it one, and the key does not have it. So its response is
        // for this client alone: not stored, not from the cache, and nobody
        // waits for it.
        if (r.body) |b| if (b.len != 0 and !test_cache_with_body) {
            if (only_if_cached) return r.sendError(504);
            r.result = .not_cached;
            r.cache_status = "skipped";
            // A Range goes along (`sendRelay` would ask again for it), but
            // not where a plugin may change the body, as on a miss.
            const as_sent = r.rangeRequested() and !r.rule_set.transforms();
            return r.sendRelay(rule, .{ .got = r.fetchFromParents(rule, null, .{ .as_sent = as_sent }) }, as_sent);
        };
        const key = try r.cacheKey(r.method);
        // Before the lookup: what it finds may be purged as it is validated.
        r.began = h.purges.now(key);
        r.lookup_key = r.cache_url;
        r.cache_status = "miss";

        // Memory, then the disk tier: for a URL whose responses vary, the
        // variant stored for this request's values of the fields Vary
        // names, if there is one.
        var from_disk = false;
        if (try cache.lookup(r.arena, key, r.fields, r.heldLimit(false), &from_disk)) |obj| mem: {
            defer obj.release();
            if (!rfc.varyMatches(r.fields, obj.req_fields, obj.resp_fields)) break :mem;
            // In fragments, and the first one needed cannot be read: a
            // miss, as a small object's failed read is. Before a stale
            // one is validated too: a 304 would leave no body to send.
            if (obj.on_disk) |od| if (!try r.readFirst(obj, od)) break :mem;
            var fresh_enough = rfc.reuse(r.req_cc, obj.stored(), r.now, g.heuristic);
            // Fresh by its own fields, but a rule says otherwise: validated
            // now, not behind this response. If the parent cannot be
            // reached it is served all the same, as it may be.
            if ((fresh_enough == .can or fresh_enough == .stale_while_revalidate) and try r.outdated(obj)) {
                fresh_enough = .must_revalidate_can_stale;
                _ = h.revalidate_rules.forced.fetchAdd(1, .monotonic);
            }
            const reuse = switch (fresh_enough) {
                // RFC 5861 §3: served stale, while a task of its own
                // validates it; or, where that cannot be done, validated
                // first, as any stale response.
                .stale_while_revalidate => if (r.mayRevalidateLater()) {
                    // Sliced: its first block read or fetched first; if
                    // the parent has another representation, a miss
                    // (`slicedReady`). Not before a validation, whose
                    // fetch it would hold the rule's turn against.
                    if (obj.sliced) |sl| if (!try r.slicedReady(obj, sl)) break :mem;
                    r.cache_status = "hit-stale";
                    r.result = if (from_disk) .disk_stale else .mem_stale;
                    r.revalidateLater(rule, cache, key, obj);
                    return r.sendObj(obj, rfc.currentAge(obj.stored(), r.now));
                } else .must_revalidate_can_stale,
                else => |v| v,
            };
            r.cache_status = if (reuse == .can) "hit-fresh" else "hit-stale";
            if (reuse == .can) {
                if (obj.sliced) |sl| if (!try r.slicedReady(obj, sl)) break :mem;
                r.result = if (from_disk) .disk_hit else .mem_hit;
                return r.sendObj(obj, rfc.currentAge(obj.stored(), r.now));
            }
            if (only_if_cached) return r.sendError(504);
            const fresh = switch (r.fetch(rule, cache, key, obj)) {
                .obj => |o| o,
                .sent => |failure| {
                    r.result = .miss;
                    if (failure) |err| return err;
                    return;
                },
                .relay => |rl_in| {
                    var rl = rl_in;
                    // §4.2.4: a failing parent's large answer gives way
                    // to the stale response, where that is allowed.
                    if (reuse == .must_revalidate_can_stale and rl.got.status >= 500) {
                        rl.drop(h);
                        r.result = if (from_disk) .disk_stale else .mem_stale;
                        return r.sendStale(obj);
                    }
                    r.result = .miss;
                    r.freeDiskPiece();
                    return r.sendRelay(rule, rl, false);
                },
            };
            defer fresh.release();
            const fill_failed = r.fillFailure(fresh);
            // §4.2.4, §4.3.3: stale when the parent cannot be reached or
            // fails, unless that is forbidden.
            if (reuse == .must_revalidate_can_stale and (serverFailed(fresh.origin_code) or fill_failed != null)) {
                r.result = if (from_disk) .disk_stale else .mem_stale;
                return r.sendStale(obj);
            }
            if (fill_failed) |code| {
                r.result = .miss;
                return r.sendError(code);
            }
            r.result = if (fresh.origin_code != 304) .miss else if (from_disk) .disk_revalidated else .mem_revalidated;
            // A sliced object (freshened, or a new head): its first block
            // read, or fetched, before its head is sent.
            if (fresh.sliced) |sl| if (!try r.slicedReady(fresh, sl)) return r.sendError(code_connect_failure);
            return r.sendObj(fresh, null);
        }

        if (only_if_cached) return r.sendError(504);
        r.cache_status = "miss";
        // Nothing stored will do: a Range request may go to the parent as
        // it is.
        // (Not where a plugin may change the body: it is fetched whole, so
        // the ranges are of the changed one.)
        // A sliced rule: the blocks around the client's range, sliced
        // (docs/slicing.md, step 3); if that does not do, as below.
        if (rule.slice and !test_no_range_slice and r.rangeRequested() and !r.rule_set.transforms()) if (try r.sliceRangeMiss(rule, cache, key)) return;
        if (rule.range_miss == .forward and r.rangeRequested() and !r.rule_set.transforms()) return r.forward(rule);
        r.result = .miss;
        const obj = switch (r.fetch(rule, cache, key, null)) {
            .obj => |o| o,
            .sent => |failure| if (failure) |err| return err else return,
            .relay => |rl| return r.sendRelay(rule, rl, false),
        };
        defer obj.release();
        if (r.fillFailure(obj)) |code| return r.sendError(code);
        try r.sendObj(obj, null);
    }

    /// Answers an OPTIONS or a TRACE that may go no further (RFC 9110
    /// §7.6.2) as its final recipient: the TRACE with the message it is, of
    /// `fields`, as it came but for its tokens and before any rules
    /// (§9.3.8). An OPTIONS gets no `Allow`: what the resource allows only
    /// its origin knows.
    fn answerLast(r: *Request, fields: []const Field) !void {
        r.result = .answered;
        const trace = std.mem.eql(u8, r.method, "TRACE");
        const headers: []const std.http.Header = &.{
            .{ .name = "Cache-Control", .value = "no-store" },
            .{ .name = "Content-Type", .value = "message/http" },
        };
        var head: Head = .{
            .status = 200,
            .headers = try r.arena.dupe(std.http.Header, headers[0..if (trace) 2 else 1]),
            .body = if (trace) try max_forwards.message(r.arena, r.target, r.proto, fields) else "",
        };
        if (!try r.sendResponseHook(&head, true)) return r.sendRulesFailure();
        return r.respondWhole(head, head.body orelse "");
    }

    /// Whether a revalidation rule is for this request, and as new as
    /// `obj` or newer. An object is as old as the origin's last word on
    /// it, through whatever caches that came (RFC 9111 §4.2.3): one a
    /// parent without the rule answered with stays stale.
    fn outdated(r: *Request, obj: *const CacheObj) !bool {
        const v = if (r.g.revalidates[r.g.ruleIndex(r.rule.?)]) |*v| v else return false;
        const vouched = r.now - rfc.currentAge(obj.stored(), r.now);
        // Before any matching: nearly every hit ends here.
        if (v.newest(&r.h.revalidate_rules, r.carried) < vouched) return false;
        const d = try r.due() orelse return false;
        return vouched <= d.time;
    }

    /// The revalidation rules for this request: for what it is stored as,
    /// so one answer for a stored response whichever URL it is asked for
    /// by, or (`url_type`) for the client's URL. Not before `cache_url` is
    /// set.
    fn due(r: *Request) !?revalidate.Due {
        if (r.due_rules) |d| return d;
        const rule = r.rule orelse return null;
        const d = if (r.g.revalidates[r.g.ruleIndex(rule)]) |*v|
            try v.due(r.arena, &r.h.revalidate_rules, r.h.gpa, r.h.io, switch (v.url_type) {
                .remap => r.cache_url,
                .pristine => r.from_uri,
            }, r.carried, r.now)
        else
            null;
        r.due_rules = d;
        return d;
    }

    /// Whether the client asked for ranges of a GET (RFC 9110 §14.2).
    fn rangeRequested(r: *const Request) bool {
        return std.mem.eql(u8, r.method, "GET") and http.get(r.fields, "Range") != null;
    }

    /// Sends the request, Range and conditionals included, to the parent,
    /// and passes the answer on as it arrives, never stored.
    fn forward(r: *Request, rule: *const remap.Rule) !void {
        r.result = .miss;
        const got = r.fetchFromParents(rule, null, .{ .as_sent = true });
        return r.sendRelay(rule, .{ .got = got }, true);
    }

    /// Sends an unsafe request to the parent, and invalidates the target
    /// URI after a non-error response (§4.4).
    fn writeThrough(r: *Request, rule: *const remap.Rule, cache: *const NamedCache) !void {
        r.cache_status = "skipped";
        const got = r.fetchFromParents(rule, null, .{});
        if (!got.failed and got.status >= 200 and got.status < 400) cache.drop(try r.cacheKey("GET"));
        r.result = .write_through;
        return r.sendGot(got, null);
    }

    /// After a validation, a response that may not be stored supersedes
    /// the stored one, which must not be served again, stale or not.
    fn dropSuperseded(cache: *const NamedCache, key: []const u8, obj: *CacheObj) void {
        // A shared response too large to keep is not stored either,
        // unless it is written to disk as it arrives: that dropped it
        // before it began (`startFill`).
        if ((obj.storable and !obj.windowed()) or (obj.streamed and !test_drop_after_stream) or serverFailed(obj.origin_code)) return;
        cache.drop(key);
    }

    /// Fetches through the coalescer: concurrent misses for one key make
    /// one parent request. Never fails: a failure is a 502 or 504 object.
    /// A response that may not be shared lets the other requests go at
    /// once (each then fetches for itself); so does one too large to keep
    /// that cannot be shared through a window (`shareable`), which comes
    /// back as a relay, its body still to pass on.
    /// Nobody waits for a request whose response may not be stored by its
    /// own `no-store` (RFC 9111 §5.2.1.5), as §4 lets them share only one
    /// that may; it still joins a fetch under way, whose response it may
    /// use. But a validation's 304 freshens what is stored, whoever asked,
    /// and an error may be shared by the rule (`share_errors`).
    fn fetch(r: *Request, rule: *const remap.Rule, cache: *const NamedCache, key: []const u8, reval: ?*CacheObj) Fetched {
        // Waiting on the parent, or on another request's fetch: no client
        // deadline (the parent has its own).
        r.deadline.disarm();
        defer r.armWrite();
        var f: Fetch = .{ .r = r, .rule = rule, .cache = cache, .key = key, .reval = reval };
        const no_store = if (r.req_cc) |cc| cc.has("no-store") else false;
        // Nor for one that may be about what was purged since it began.
        const leads = (!no_store or reval != null or rule.share_errors or test_always_collapse) and !r.h.purgedSince(key, r.began);
        if (r.h.getter.get(key, leads, &f, Fetch.run, Fetch.canUse)) |obj| return .{ .obj = obj };
        if (f.relay) |rl| return .{ .relay = rl };
        if (f.sent) |failure| return .{ .sent = failure };
        return .{ .obj = f.failure() };
    }

    /// Whether this request can be repeated on a task of its own, with
    /// no client (`Revalidation`): only where no rules or plugin act on
    /// the parent's request or response, which may answer the client.
    fn mayRevalidateLater(r: *const Request) bool {
        return !r.rule_set.has(.send_request) and !r.rule_set.has(.read_response);
    }

    /// Validates `obj` with the parent on a task of its own, once this
    /// request has been served it stale (RFC 5861 §3): what the parent
    /// answers replaces it as a validation in the foreground would. One
    /// at a time per object; where none can start, the next request
    /// tries again.
    fn revalidateLater(r: *Request, rule: *const remap.Rule, cache: *const NamedCache, key: []const u8, obj: *CacheObj) void {
        if (obj.revalidating.swap(true, .acq_rel)) return;
        const h = r.h;
        const job = Revalidation.create(r, rule, cache, key, obj) catch {
            obj.revalidating.store(false, .release);
            return;
        };
        h.fills.concurrent(h.io, Revalidation.run, .{job}) catch job.destroy();
    }

    /// A copy of the request in `a`, to ask the parents with after it is
    /// gone. Its client is not there: nothing may be answered with it. The
    /// caller holds its rules' version (`g`).
    fn detached(r: *const Request, rule: *const remap.Rule, a: std.mem.Allocator, deadline: *Deadline, mark: *dscp.Mark, session_word: *u64) !Request {
        // Not the client's range: with no client, a whole validation
        // (and no run of a sliced object left open, docs/slicing.md).
        var fields = try a.alloc(Field, r.fields.len);
        var nf: usize = 0;
        for (r.fields) |f| {
            if (std.ascii.eqlIgnoreCase(f.name, "Range") or std.ascii.eqlIgnoreCase(f.name, "If-Range")) continue;
            fields[nf] = .{ .name = try a.dupe(u8, f.name), .value = try a.dupe(u8, f.value) };
            nf += 1;
        }
        fields = fields[0..nf];
        return .{
            .h = r.h,
            .g = r.g,
            .arena = a,
            // Never used: with no rules on the parent's request or
            // response, fetching writes nothing to a client.
            .ex = undefined,
            .proto = r.proto,
            .start = r.start,
            .method = try a.dupe(u8, r.method),
            .rule = rule,
            .rule_set = r.rule_set,
            .mapped = switch (r.mapped) {
                .suffix => |v| .{ .suffix = try a.dupe(u8, v) },
                .path => |v| .{ .path = try a.dupe(u8, v) },
            },
            .changed_target = if (r.changed_target) |t| try a.dupe(u8, t) else null,
            .parent_key = if (r.parent_key) |k| try a.dupe(u8, k) else null,
            .cache_url = try a.dupe(u8, r.cache_url),
            .target = try a.dupe(u8, r.target),
            .from_uri = try a.dupe(u8, r.from_uri),
            .fields = fields,
            .now = r.now,
            .deadline = deadline,
            .mark = mark,
            .session_word = session_word,
            .txn_id = r.txn_id,
            .session_id = r.session_id,
            .txn_count = r.txn_count,
            .fingerprints = r.fingerprints,
            .request_id = try a.dupe(u8, r.request_id),
            .keep_alive = false,
            .logging = false,
            .no_store = r.no_store,
            .began = r.began,
            .origin_timeouts = r.origin_timeouts,
            // Looked for now: what it is made of is the request's.
            .due_rules = if (try @constCast(r).due()) |d| .{ .time = d.time, .passed = try a.dupe(u8, d.passed) } else @as(?revalidate.Due, null),
        };
    }

    /// The deadline of a `detached` one: nothing it waits on is a client.
    fn ignoreDeadline(_: *anyopaque, _: watchdog.Phase) void {}

    /// A stale response's validation in the background, for a request
    /// that may no longer have a client: a copy of it, in an arena of its
    /// own, holding its rules' version and the object.
    const Revalidation = struct {
        arena: std.heap.ArenaAllocator,
        req: Request,
        rule: *const remap.Rule,
        cache: *const NamedCache,
        key: []const u8,
        obj: *CacheObj,
        /// Never watched: nothing here waits on a client.
        deadline: Deadline,
        mark: dscp.Mark = .{ .handle = null },
        session_word: u64 = 0,

        fn create(r: *const Request, rule: *const remap.Rule, cache: *const NamedCache, key: []const u8, obj: *CacheObj) !*Revalidation {
            const h = r.h;
            const j = try h.gpa.create(Revalidation);
            errdefer h.gpa.destroy(j);
            j.* = .{
                .arena = .init(h.gpa),
                .req = undefined,
                .rule = rule,
                .cache = cache,
                .key = "",
                .obj = obj,
                .deadline = .initWake(h.io, .{ .context = j, .call = ignoreDeadline }),
            };
            errdefer j.arena.deinit();
            const a = j.arena.allocator();
            j.key = try a.dupe(u8, key);
            j.req = try r.detached(rule, a, &j.deadline, &j.mark, &j.session_word);
            // Held last: nothing above can fail after.
            _ = r.g.retain();
            _ = obj.retain();
            return j;
        }

        fn run(j: *Revalidation) void {
            defer j.destroy();
            const r = &j.req;
            r.now = Io.Clock.real.now(r.h.io).toSeconds();
            switch (r.fetch(j.rule, j.cache, j.key, j.obj)) {
                .obj => |o| o.release(),
                .relay => |rl| {
                    var left = rl;
                    left.drop(r.h);
                },
                .sent => {},
            }
        }

        fn destroy(j: *Revalidation) void {
            const gpa = j.req.h.gpa;
            j.obj.revalidating.store(false, .release);
            j.obj.release();
            j.req.g.release();
            j.arena.deinit();
            gpa.destroy(j);
        }
    };

    const Fetched = union(enum) {
        obj: *CacheObj,
        relay: Relay,
        /// The client has its answer (a changed body too large to keep,
        /// sent as it was made), or as much as could be sent: the error
        /// that cut it short.
        sent: ?anyerror,
    };

    /// A parent response being passed on as it arrives, not stored:
    /// `prefix` (already read), then the rest of `got.stream`.
    const Relay = struct {
        got: Got,
        prefix: []const u8 = "",
        /// What `prefix` is in.
        held: Held = .{},

        fn drop(rl: *Relay, h: *Handler) void {
            rl.got.finish(h.io);
            rl.prefix = "";
            rl.held.free(h.gpa);
        }
    };

    /// A body read into memory, counted as it grows (`cacheobj.outside`).
    const Held = struct {
        list: std.ArrayList(u8) = .empty,

        /// Makes room for `more` bytes, up to `most` in all. False: there
        /// is none for them (`response_body_memory_bytes`).
        fn room(b: *Held, h: *Handler, limit: u64, more: usize, most: usize) error{OutOfMemory}!bool {
            const need = b.list.items.len + more;
            const has = b.list.capacity;
            if (need <= has) return true;
            const grown = @max(need, @min(most, @max(held_min_bytes, 2 * has)));
            if (!cacheobj.outside.take(grown - has, if (grown <= held_min_bytes) 0 else limit)) return false;
            errdefer cacheobj.outside.sub(grown - has);
            try b.list.ensureTotalCapacityPrecise(h.gpa, grown);
            return true;
        }

        fn free(b: *Held, gpa: std.mem.Allocator) void {
            cacheobj.outside.sub(b.list.capacity);
            b.list.deinit(gpa);
            b.list = .empty;
        }
    };

    /// Bodies up to this size are held whatever others take: passing one on
    /// takes a buffer as large.
    const held_min_bytes = 64 * 1024;

    /// Reads `got`'s body, up to `cap` bytes and as long as there is room.
    /// False: it goes on, and the rest is still to read.
    fn readHeld(r: *Request, got: *Got, length: ?u64, cap: usize, limit: u64, b: *Held) !bool {
        if (length) |n| if (n <= cap) if (!try b.room(r.h, limit, cast(usize, n), cast(usize, n))) return false;
        while (true) {
            // Past the limit only if there is more.
            if (cap <= b.list.items.len) return got.ended();
            if (b.list.items.len == b.list.capacity) {
                if (got.ended()) return true;
                if (!try b.room(r.h, limit, 1, cap)) return false;
            }
            const spare = b.list.unusedCapacitySlice();
            const n = try got.read(spare[0..@min(spare.len, cap - b.list.items.len)]);
            if (n == 0) return true;
            b.list.items.len += n;
        }
    }

    /// What bodies outside the caches may take when one more is to be held
    /// (0: no limit). Half for one that may not be stored: those alone,
    /// which any number of stalled clients may hold, never keep what may
    /// be from the cache.
    fn heldLimit(r: *const Request, storable: bool) u64 {
        const all = r.g.response_body_memory_bytes;
        return if (storable or all == 0) all else @max(1, all / 2);
    }

    /// No room to hold it: collapsed requests go to fetch their own, and
    /// this client gets it as it comes.
    fn passOnAsItComes(r: *Request, got: *Got, lease: ?*thread.Getter.Lease) Settled {
        _ = r.h.passed_on.fetchAdd(1, .monotonic);
        if (lease) |l| l.release();
        return .{ .relay = .{ .got = got.* } };
    }

    const Fetch = struct {
        r: *Request,
        rule: *const remap.Rule,
        cache: *const NamedCache,
        key: []const u8,
        reval: ?*CacheObj,
        relay: ?Relay = null,
        sent: ??anyerror = null,

        fn run(f: *Fetch, lease: *thread.Getter.Lease) ?*CacheObj {
            const r = f.r;
            const vals: ?[]const Field = if (f.reval) |o| rfc.validators(r.arena, o.stored()) catch return null else null;
            // A stale sliced head, for a client that asked for a range: the
            // run around it, on the same condition (docs/slicing.md, step
            // 4). The condition is evaluated before Range (RFC 9110
            // §13.2.2): a 304 if the head is current, else a 206 of the new
            // representation, made a new head; only this run is fetched.
            const asked: ?Got = ask: {
                const old = f.reval orelse break :ask null;
                const sl = old.sliced orelse break :ask null;
                const v = vals orelse break :ask null;
                if (!f.rule.slice or test_no_range_reval or r.rule_set.transforms()) break :ask null;
                const ask = (r.runAsked(f.rule.slice_bytes) catch return null) orelse break :ask null;
                const ranged = std.mem.concat(r.arena, Field, &.{ v, &.{.{ .name = "Range", .value = ask.range }} }) catch return null;
                var got = r.fetchFromParents(f.rule, ranged, .{});
                // A 304, a 200 (Range ignored), an error: dealt with as
                // the answer to a whole validation would be.
                if (got.status != 206) break :ask got;
                if (r.headFrom206(f.cache, f.key, &got, ask, sl) catch null) |head| return head;
                // A 206 that cannot be sliced: asked again, whole.
                got.finish(r.h.io);
                break :ask null;
            };
            var got = asked orelse r.fetchFromParents(f.rule, vals, .{});
            if (f.reval) |old| if (got.status == 304) {
                got.finish(r.h.io);
                if (freshenStored(r.arena, old.resp_fields, got.fields, got.resp_time) catch return null) |fields| {
                    const obj = r.storeFreshened(f.cache, f.key, old, got, fields) catch return null;
                    dropSuperseded(f.cache, f.key, obj);
                    return obj;
                }
                // §4.3.4: a 304 for another representation updates nothing.
                got = r.fetchFromParents(f.rule, null, .{});
            };
            const settled = r.settle(f.cache, f.key, &got, f.reval != null, if (f.reval != null) .memory else .none, lease) catch return null;
            switch (settled) {
                .obj => |obj| {
                    if (f.reval != null) dropSuperseded(f.cache, f.key, obj);
                    return obj;
                },
                .relay => |rl| {
                    if (f.reval != null) f.cache.drop(f.key); // superseded by a response not stored
                    f.relay = rl;
                    return null;
                },
                .sent => |cut| {
                    if (f.reval != null) f.cache.drop(f.key); // superseded by a response not stored
                    f.sent = cut;
                    return null;
                },
            }
        }

        /// Whether a request collapsed onto another's fetch may use its
        /// result (RFC 9111 §4): only a storable response, a failure to
        /// reach the parent, or an error that is shared (`sharesError`; not
        /// with a request of one client's own), and only for the same Vary
        /// field values; one still arriving only while it can all be read
        /// (`Fill.joinable`).
        fn canUse(f: *Fetch, obj: *CacheObj) bool {
            const shared_error = obj.shared_error and !http.has(f.r.fields, "Authorization");
            const no_parent = obj.no_answer or (test_share_all_502 and noParent(obj.origin_code));
            if (!obj.storable and !no_parent and !shared_error) return false;
            if (obj.fill) |fl| if (!fl.joinable()) return false;
            return rfc.varyMatches(f.r.fields, obj.req_fields, obj.resp_fields);
        }

        fn failure(f: *Fetch) *CacheObj {
            return CacheObj.create(f.r.h.gpa, .{
                .body = "Bad Gateway",
                .req_fields = &.{},
                .resp_fields = &.{},
                .code = code_connect_failure,
                .origin_code = code_connect_failure,
                .request_time = f.r.now,
                .response_time = f.r.now,
            }) catch @panic("out of memory");
        }
    };

    const Got = struct {
        status: u16,
        fields: []const Field,
        body: []const u8,
        req_time: i64,
        resp_time: i64,
        /// No parent answered: `status` is 502, or 504 after timeouts.
        failed: bool = false,
        /// The parent's status, when `read_response` rules changed it.
        origin_status: ?u16 = null,
        /// burrow made it in place of the parent's response
        /// (`setBodyFrom`), so it is not stored.
        generated: bool = false,
        proxy: []const u8 = "",
        /// The body, still on the parent connection (GET and HEAD); `body`
        /// is empty meanwhile. Holds the rule's throttler until finished.
        stream: ?*parent.Body = null,
        /// The pool `stream` came from (and is freed to).
        pool: ?*parent.Pool = null,
        throttler: ?*thread.Throttler = null,
        /// The parent's counters, for a failure while reading the body.
        counters: ?*stats.Parent = null,
        /// The exchanges the parent connection carried before this one.
        parent_uses: ?u32 = null,
        /// The most a body read whole may take (0 for no limit): the
        /// parent's `timeout_ms`, or the rules' `.active`.
        whole_body_ms: u32 = 0,
        /// What makes the body in place of `stream`'s: a plugin, or the
        /// rule's compression (`readResponseHook`).
        transform: ?Transform = null,
        /// How to go on with the body if the parent breaks it off; null:
        /// it is then cut short.
        resuming: ?*Resume = null,

        /// Reads the body, as `parent.Body.read`; the rest of one a parent
        /// breaks off, from another (`Resume`).
        pub fn read(got: *Got, dest: []u8) parent.Error!usize {
            if (got.resuming) |x| return x.read(got, dest);
            return got.stream.?.read(dest);
        }

        pub fn ended(got: *const Got) bool {
            if (got.resuming) |x| if (x.pos == x.end) return true;
            return got.stream.?.ended();
        }

        /// Closes the body (the connection is reused only if it was read
        /// to its end) and lets the rule's next request go.
        fn finish(got: *Got, io: Io) void {
            if (got.stream) |b| b.destroy(got.pool.?);
            got.stream = null;
            if (got.throttler) |t| t.release(io);
            got.throttler = null;
        }

        /// Counts a failure reading the body.
        fn bodyFailed(got: *const Got, err: anyerror) void {
            if (got.counters) |c| _ = c.errors[@backingInt(stats.ParentError.of(err))].fetchAdd(1, .monotonic);
        }
    };

    /// How far a request has come down its rule's parents.
    const Tries = struct {
        parents: Parents,
        /// Attempts made: up to `retry_num` and `extra`, after the first.
        made: usize = 0,
        /// One more try where the first was of a parent that had been down:
        /// that it still is should cost the client nothing but time.
        extra: usize = 0,
        /// Its task was: no more is asked.
        canceled: bool = false,
    };

    /// A parent's body that can be gone on with if the parent breaks it
    /// off (docs/connections.md, "Broken downloads"): the next parent is
    /// asked for the bytes still missing (RFC 9110 §14.2), as long as it
    /// has the same representation (If-Range, §13.1.5), shown by its strong
    /// entity tag; only such parts may be combined (§15.3.7.3). Each parent
    /// asked is one of the request's `retry_num`.
    const Resume = struct {
        /// Who asks: the request, or its copy (`Detached`).
        r: *Request,
        rule: *const remap.Rule,
        tries: Tries,
        etag: []const u8,
        /// Of the representation: the next byte to read, the end of what
        /// was asked for, and its length.
        pos: u64,
        end: u64,
        total: u64,
        /// The body is no longer the first parent's.
        resumed: bool = false,

        /// For the answer `got` as its parent gave it: a 200 of known
        /// length or a 206 of one range, with a strong entity tag, if
        /// another parent may still be asked.
        fn of(r: *Request, rule: *const remap.Rule, got: *const Got, tries: Tries) !?*Resume {
            if (rule.retry_num + tries.extra < tries.made) return null;
            if (!cacheableMethod(r.method) or r.body != null or r.unread) return null;
            const length = (got.stream orelse return null).content_length orelse return null;
            const etag = std.mem.trim(u8, http.get(got.fields, "ETag") orelse return null, " \t");
            if ((rfc.ETag.parse(etag) orelse return null).weak) return null;
            var pos: u64 = 0;
            var total = length;
            if (got.status == 206) {
                const cr = parseContentRange(http.get(got.fields, "Content-Range") orelse return null) orelse return null;
                if (cr.end + 1 - cr.start != length) return null;
                pos = cr.start;
                total = cr.total;
            } else if (got.status != 200) return null;
            const x = try r.arena.create(Resume);
            x.* = .{ .r = r, .rule = rule, .tries = tries, .etag = etag, .pos = pos, .end = pos + length, .total = total };
            return x;
        }

        fn read(x: *Resume, got: *Got, dest: []u8) parent.Error!usize {
            if (dest.len == 0) return 0;
            const body = got.stream.?;
            // Broken off before, and not gone on with.
            if (!body.open) return error.ParentFailed;
            const left = x.end - x.pos;
            // The first body ends by its own framing; one after it may go
            // on past what is wanted (a 200).
            if (x.resumed and left == 0) return 0;
            const n = body.read(if (x.resumed) dest[0..cast(usize, @min(dest.len, left))] else dest) catch |err| switch (err) {
                error.ParentFailed, error.Timeout => return if (left == 0) err else x.goOn(got, dest, err),
                else => return err,
            };
            if (n == 0 and left != 0) return x.goOn(got, dest, error.ParentFailed);
            x.pos += @min(n, left);
            return n;
        }

        /// The parent broke the body off (`broke`, returned if no other
        /// goes on with it).
        fn goOn(x: *Resume, got: *Got, dest: []u8, broke: parent.Error) parent.Error!usize {
            if (test_no_resume) return broke;
            const r = x.r;
            const io = r.h.io;
            const old = got.stream.?;
            // Within what a body read whole may take, each parent anew.
            const whole = old.read_until_ms != null;
            old.close();
            const vals = [_]Field{
                .{ .name = "Range", .value = try std.fmt.allocPrint(r.arena, "bytes={d}-{d}", .{ x.pos, x.end - 1 }) },
                .{ .name = "If-Range", .value = x.etag },
            };
            while (true) {
                var next = r.fetchFromParents(x.rule, &vals, .{ .go_on = &x.tries });
                // Still waiting on a parent, not the client.
                r.deadline.disarm();
                if (x.tries.canceled) {
                    next.finish(io);
                    return error.Canceled;
                }
                if (next.failed) return broke;
                if (x.unfit(&next)) |why| {
                    storm.print("burrow: {s}, broken off at byte {d}, not resumed from {s}: {s}\n", .{ r.from_uri, x.pos, r.log_parent orelse "", why });
                    next.finish(io);
                    continue;
                }
                const body = next.stream.?;
                if (whole and next.whole_body_ms != 0) body.read_until_ms = watchdog.nowMs(io) + next.whole_body_ms;
                const n = x.firstRead(body, dest, if (next.status == 200) x.pos else 0) catch |err| {
                    if (err != error.Canceled) next.bodyFailed(err);
                    next.finish(io);
                    if (err == error.Canceled) return err;
                    continue;
                };
                storm.print("burrow: parent body for {s}: {s} at byte {d}; resumed from {s}\n", .{ r.from_uri, @errorName(broke), x.pos, r.log_parent orelse "" });
                got.bodyFailed(broke);
                if (next.counters) |c| _ = c.resumed.fetchAdd(1, .monotonic);
                old.destroy(got.pool.?);
                got.stream = body;
                got.counters = next.counters;
                got.whole_body_ms = next.whole_body_ms;
                x.resumed = true;
                x.pos += n;
                return n;
            }
        }

        /// Past `skip` bytes had already, at least one more.
        fn firstRead(x: *const Resume, body: *parent.Body, dest: []u8, skip: u64) parent.Error!usize {
            var past = skip;
            while (true) {
                const most = if (past != 0) past else x.end - x.pos;
                const n = try body.read(dest[0..cast(usize, @min(dest.len, most))]);
                if (n == 0) return error.ParentFailed;
                if (past == 0) return n;
                past -= n;
            }
        }

        /// Why the rest can't be taken from the answer `next`; null: it can.
        fn unfit(x: *const Resume, next: *const Got) ?[]const u8 {
            const body = next.stream orelse return "no body";
            switch (next.status) {
                206 => {
                    const cr = parseContentRange(http.get(next.fields, "Content-Range") orelse return "no Content-Range") orelse return "a bad Content-Range";
                    if (cr.start != x.pos or cr.end + 1 != x.end or cr.total != x.total) return "another Content-Range";
                    if (body.content_length) |n| if (n != x.end - x.pos) return "another length";
                },
                // It ignores Range (§14.2), or has another representation.
                200 => {
                    if (body.content_length != x.total) return "another version";
                    if (max_run_skip < x.pos) return "all of it, not the range asked for";
                },
                else => return "no such answer",
            }
            if (test_resume_any_validator) return null;
            const have = rfc.ETag.parse(http.get(next.fields, "ETag") orelse return "no ETag") orelse return "a bad ETag";
            return if (have.strongEql(rfc.ETag.parse(x.etag).?)) null else "another version (its ETag)";
        }

        /// One that outlives its request, in an arena of its own: for a
        /// body read on another task (`FillJob`), which holds the rules'
        /// version.
        const Detached = struct {
            arena: std.heap.ArenaAllocator,
            req: Request,
            deadline: Deadline,
            mark: dscp.Mark = .{ .handle = null },
            session_word: u64 = 0,
            x: Resume,

            /// Null where rules act on the parent's request: they need the
            /// client's.
            fn create(from: *const Resume) !?*Detached {
                const r = from.r;
                if (r.rule_set.has(.send_request)) return null;
                const h = r.h;
                const d = try h.gpa.create(Detached);
                errdefer h.gpa.destroy(d);
                d.* = .{
                    .arena = .init(h.gpa),
                    .req = undefined,
                    .deadline = .initWake(h.io, .{ .context = d, .call = ignoreDeadline }),
                    .x = from.*,
                };
                errdefer d.arena.deinit();
                const a = d.arena.allocator();
                d.req = try r.detached(from.rule, a, &d.deadline, &d.mark, &d.session_word);
                d.req.compressing = r.compressing;
                d.x.r = &d.req;
                d.x.etag = try a.dupe(u8, from.etag);
                // The parents asked, and in which order.
                const had = &from.tries.parents;
                const p = &d.x.tries.parents;
                const sel = d.req.selection();
                p.r = &d.req;
                p.path = sel.path;
                p.query = sel.query;
                p.key = d.req.parent_key;
                p.starts = try a.dupe(?usize, had.starts);
                p.asking.asked = try a.dupe(bool, had.asking.asked);
                return d;
            }

            fn destroy(d: *Detached) void {
                const gpa = d.req.h.gpa;
                d.arena.deinit();
                gpa.destroy(d);
            }
        };
    };

    /// What `settle` made of a response.
    const Settled = union(enum) {
        /// Read whole; stored if it may be.
        obj: *CacheObj,
        relay: Relay,
        /// As `Fetched.sent`.
        sent: ?anyerror,
    };

    /// Decides at the response head whether a streamed response is read
    /// whole (and stored, if it may be: within `max_object_bytes` and the
    /// memory cache), shared through a window (too large to keep, but
    /// `shareable`), or passed on as it arrives. One that cannot be shared
    /// with collapsed requests lets them go (`lease`) at once; so does one
    /// that turns out too large while being read.
    fn settle(r: *Request, cache: *const NamedCache, key: []const u8, got: *Got, revalidating: bool, replaces: Replaces, lease: ?*thread.Getter.Lease) !Settled {
        const io = r.h.io;
        const body = got.stream orelse return .{ .obj = try r.store(cache, key, got.*, revalidating, replaces) };
        errdefer got.finish(io);
        const fields = try storedFields(r.arena, got.fields);
        const cc = try rfc.responseCacheControl(r.arena, fields);
        const storable = r.mayStore(if (cacheableMethod(r.method)) "GET" else r.method, r.fields, r.req_cc, got.status, fields, cc);
        // Collapsed requests can use only what may be stored, or an error
        // that is shared (`Fetch.canUse`).
        if (storable) {
            r.h.getter.unshared.forget(key);
        } else if (!try r.sharesError(got.status, fields) and !(test_share_all_502 and noParent(got.status))) {
            if (lease) |l| l.release();
            // Nor is the next one waited for, if it was the response's own
            // doing: a wait for nothing.
            if ((rfc.neverStored(got.status, fields, cc) or (got.status < 400 and r.cookieForbids(fields))) and !test_always_collapse) r.h.getter.unshared.note(io, key);
        }
        const cap: u64 = @min(r.g.max_object_bytes, cache.mem.maxObject());
        const limit = r.heldLimit(storable);
        if (got.transform != null) return r.settleTransformed(cache, key, got, revalidating, replaces, lease, @intCast(cap), limit);
        // A sliced rule's response longer than one block, whatever its
        // size: kept as blocks on disk (docs/slicing.md), shared through a
        // window as it arrives.
        const window = r.g.share_window_bytes;
        if (body.content_length) |n| if (try r.sliceable(cache, got, fields, storable, n, lease)) |block_bytes| {
            // Taken until the object is there, and counts itself.
            const need = @min(n, window);
            if (!cacheobj.outside.take(need, limit)) return r.passOnAsItComes(got, lease);
            defer cacheobj.outside.sub(need);
            return .{ .obj = try r.startFill(cache, key, got, @intCast(n), replaces, lease, @intCast(window), block_bytes) };
        };
        if (body.content_length) |n| if (n > cap) {
            // Too large to keep, but shared with requests collapsed onto
            // this one, and those that come while it arrives.
            if (try r.shareable(got, fields, storable, lease)) {
                const need = @min(n, window);
                if (!cacheobj.outside.take(need, limit)) return r.passOnAsItComes(got, lease);
                defer cacheobj.outside.sub(need);
                return .{ .obj = try r.startFill(cache, key, got, @intCast(n), replaces, lease, @intCast(window), null) };
            }
            if (lease) |l| l.release();
            return .{ .relay = .{ .got = got.* } };
        };
        // A storable 200 of known length, not small: sent to the client
        // (and to collapsed requests) as it arrives, while it is read and
        // then stored.
        if (storable and got.status == 200) if (body.content_length) |n| if (n > fill_min_bytes) {
            if (!cacheobj.outside.take(n, limit)) return r.passOnAsItComes(got, lease);
            defer cacheobj.outside.sub(n);
            return .{ .obj = try r.startFill(cache, key, got, @intCast(n), replaces, lease, null, null) };
        };
        // Read the body as it comes, with no client deadline; all of it
        // within the parent's `timeout_ms`, as a body read whole always
        // was (nothing but the parent sets the pace here).
        r.deadline.disarm();
        defer r.armWrite();
        if (got.whole_body_ms != 0) body.read_until_ms = watchdog.nowMs(io) + got.whole_body_ms;
        var held: Held = .{};
        defer held.free(r.h.gpa);
        const read = r.readHeld(got, body.content_length, @intCast(cap), limit, &held);
        // Not after: the body may be passed on, or freed. (Another's, if
        // it was resumed.)
        got.stream.?.read_until_ms = null;
        const whole = read catch |err| switch (err) {
            error.OutOfMemory => return err,
            else => {
                got.bodyFailed(err);
                storm.print("burrow: parent body for {s}: {s}\n", .{ r.from_uri, @errorName(err) });
                got.finish(io);
                var failed = r.failedGot();
                if (err == error.Timeout) failed.status = code_gateway_timeout;
                return .{ .obj = try r.store(cache, key, failed, revalidating, replaces) };
            },
        };
        if (!whole) {
            if (held.list.items.len < cap) _ = r.h.passed_on.fetchAdd(1, .monotonic);
            if (lease) |l| l.release();
            // The relay's now, to free.
            defer held = .{};
            return .{ .relay = .{ .got = got.*, .prefix = held.list.items, .held = held } };
        }
        got.body = held.list.items;
        defer got.body = "";
        got.finish(io);
        return .{ .obj = try r.store(cache, key, got.*, revalidating, replaces) };
    }

    /// Whether the requests waiting for this one's fetch get the parent's
    /// error, though it may not be stored: where the rule says so
    /// (`share_errors`); and a 502 or 504, as a tier above gives when it
    /// got no answer, unless it is `no-store`. Never one for one client.
    fn sharesError(r: *Request, code: u16, fields: []const Field) !bool {
        const rule = r.rule orelse return false;
        const cc = try rfc.responseCacheControl(r.arena, fields);
        if (!rfc.mayShareError(r.fields, code, fields, cc)) return false;
        return rule.share_errors or (noParent(code) and !r.no_store and !cc.has("no-store"));
    }

    /// Bodies up to this size are read whole before anything is sent.
    const fill_min_bytes = 256 * 1024;

    /// A body a plugin makes (`Got.transform`), on this request's task:
    /// kept whole, and stored as a parent's would be, up to `cap` bytes;
    /// past that, passed on to this client as it is made, and not stored.
    /// Its length is known only at its end, so it is never shared through
    /// a fill while it is made: collapsed requests wait for it, or, past
    /// the cap, are let go to fetch their own.
    fn settleTransformed(r: *Request, cache: *const NamedCache, key: []const u8, got: *Got, revalidating: bool, replaces: Replaces, lease: ?*thread.Getter.Lease, cap: usize, limit: u64) !Settled {
        const io = r.h.io;
        const body = got.stream.?;
        var x: Transforming = .{ .r = r, .got = got, .cap = cap, .limit = limit, .lease = lease };
        defer x.out.free(r.h.gpa);
        const raw: plugin.abi.BodyIo = .{
            .handle = &x,
            .read = Transforming.read,
            .write = Transforming.write,
            .field_get = Transforming.fieldGet,
            .status = got.status,
        };
        // Kept whole, all of it within the parent's `timeout_ms`, as a body
        // read whole is; no limit once passed on (`Transforming.write`).
        r.deadline.disarm();
        if (got.whole_body_ms != 0) body.read_until_ms = watchdog.nowMs(io) + got.whole_body_ms;
        const ok = switch (got.transform.?) {
            .plugin => |p| p.transform(&raw),
            .compress => |z| z.c.transform(r.h.gpa, z.coding, body.content_length, &raw, if (r.h.encoders) |e| .{ .encoders = e, .io = io } else null),
        };
        got.stream.?.read_until_ms = null;
        r.armWrite();
        // Read to its end or not: the connection is reused only if so.
        got.finish(io);
        const failure: ?anyerror = x.failure orelse if (ok) null else error.TransformFailed;
        if (x.bw) |*bw| {
            if (failure) |err| {
                // Cut short: the client must not take it as whole (RFC
                // 9112 §8).
                storm.print("burrow: changing the body of {s}: {s}\n", .{ r.from_uri, @errorName(err) });
                r.keep_alive = false;
                return .{ .sent = err };
            }
            bw.end() catch |err| return .{ .sent = err };
            return .{ .sent = null };
        }
        if (x.answered) return .{ .sent = x.failure };
        if (failure) |err| {
            if (x.read_failure) |e| got.bodyFailed(e);
            storm.print("burrow: changing the body of {s}: {s}\n", .{ r.from_uri, @errorName(err) });
            var failed = r.failedGot();
            if (x.read_failure) |e| if (e == error.Timeout) {
                failed.status = code_gateway_timeout;
            };
            return .{ .obj = try r.store(cache, key, failed, revalidating, replaces) };
        }
        got.body = x.out.list.items;
        defer got.body = "";
        return .{ .obj = try r.store(cache, key, got.*, revalidating, replaces) };
    }

    /// The calls a plugin's `transform` makes (`plugin.abi.BodyIo`).
    const Transforming = struct {
        r: *Request,
        got: *Got,
        cap: usize,
        /// `heldLimit`.
        limit: u64,
        lease: ?*thread.Getter.Lease,
        /// The body so far, while it is within `cap`.
        out: Held = .{},
        /// Past `cap`, or what there is room for: the client's response,
        /// being sent.
        bw: ?Body = null,
        /// The client had its answer without the body (a 304 to its
        /// conditional, a rules failure, ...).
        answered: bool = false,
        /// What went wrong, whatever the plugin returns: a failed read of
        /// the parent's body (`read_failure` too), or a failed write to the
        /// client. Every call after one fails.
        failure: ?anyerror = null,
        read_failure: ?anyerror = null,

        fn of(handle: *anyopaque) *Transforming {
            return @ptrCast(@alignCast(handle));
        }

        fn read(handle: *anyopaque, buf: [*]u8, len: usize, n: *usize) callconv(.c) plugin.abi.Rc {
            const x = of(handle);
            n.* = 0;
            if (x.failure != null or x.answered) return .failed;
            // Waiting on the parent (its own deadline), not the client.
            x.r.deadline.disarm();
            n.* = x.got.read(buf[0..len]) catch |err| {
                x.failure = err;
                x.read_failure = err;
                return .failed;
            };
            return .ok;
        }

        fn write(handle: *anyopaque, bytes: plugin.abi.Str) callconv(.c) plugin.abi.Rc {
            const x = of(handle);
            if (x.failure != null or x.answered) return .failed;
            const data = bytes.slice();
            if (x.bw == null) {
                const h = x.r.h;
                const fits = x.out.list.items.len + data.len <= x.cap;
                if (fits and (x.out.room(h, x.limit, data.len, x.cap) catch |err| {
                    x.failure = err;
                    return .failed;
                })) {
                    x.out.list.appendSliceAssumeCapacity(data);
                    return .ok;
                }
                if (fits) _ = h.passed_on.fetchAdd(1, .monotonic);
                x.startSending() catch |err| {
                    // Partway into the answer, perhaps: nothing more may
                    // be sent on the connection.
                    x.failure = err;
                    x.answered = true;
                    return .failed;
                };
                if (x.bw == null) {
                    x.answered = true;
                    return .failed;
                }
                x.send(x.out.list.items) catch return .failed;
                x.out.free(h.gpa);
            }
            x.send(data) catch return .failed;
            return .ok;
        }

        /// Too large to keep: collapsed requests go to fetch their own,
        /// and this client is answered now, without a length.
        fn startSending(x: *Transforming) !void {
            if (x.lease) |l| l.release();
            x.lease = null;
            // Bounded per read only, as a body passed on is.
            x.got.stream.?.read_until_ms = null;
            x.bw = try x.r.relayHead(x.got, false, null);
        }

        fn send(x: *Transforming, bytes: []const u8) !void {
            x.r.armWrite();
            defer x.r.deadline.disarm();
            x.bw.?.writer().writeAll(bytes) catch |err| {
                x.failure = err;
                return err;
            };
        }

        fn fieldGet(handle: *anyopaque, name: plugin.abi.Str, nth: u32, out: *plugin.abi.Str) callconv(.c) plugin.abi.Rc {
            const x = of(handle);
            var seen: u32 = 0;
            for (x.got.fields) |f| if (std.ascii.eqlIgnoreCase(f.name, name.slice())) {
                if (seen == nth) {
                    out.* = .of(f.value);
                    return .ok;
                }
                seen += 1;
            };
            return .absent;
        }
    };

    /// The block size a response is sliced in (docs/slicing.md), or null:
    /// its rule does not slice, its cache's disk tier is not open, it is no
    /// longer than one block, or it could not be shared through a window
    /// (`shareable`: a storable 200 to a whole GET, with a strong
    /// validator, which shows blocks fetched apart to be of one
    /// representation, RFC 9111 §3.4).
    fn sliceable(r: *Request, cache: *const NamedCache, got: *const Got, fields: []const Field, storable: bool, len: u64, lease: ?*thread.Getter.Lease) !?u32 {
        const rule = r.rule orelse return null;
        if (!rule.slice or (len <= rule.slice_bytes and !test_slice_small)) return null;
        const slot = cache.disk orelse return null;
        if (slot.get() == null) return null;
        if (!try r.shareable(got, fields, storable, lease)) return null;
        return rule.slice_bytes;
    }

    /// Whether a response too large to keep is shared through a window
    /// (`CacheObj.Fill.windowed`): a storable 200 to a whole GET, with a
    /// flight to share it on, and a strong validator, so a client that
    /// falls behind the window can be given the rest from the parent with
    /// Range (RFC 9110 §13.1.5, §15.3.7.3).
    fn shareable(r: *Request, got: *const Got, fields: []const Field, storable: bool, lease: ?*thread.Getter.Lease) !bool {
        const l = lease orelse return false;
        if (l.flight == null or !storable or got.status != 200) return false;
        if (!std.mem.eql(u8, r.method, "GET") or http.get(r.fields, "Range") != null) return false;
        const s: rfc.Stored = .{
            .code = got.status,
            .fields = fields,
            .cc = try rfc.responseCacheControl(r.arena, fields),
            .request_time = got.req_time,
            .response_time = got.resp_time,
        };
        return rfc.ifRangeValue(s) != null;
    }

    /// Makes the object for `got` (a storable 200 whose body of `len`
    /// bytes is still on the parent connection), gives it to collapsed
    /// requests at once (`lease`), and fills it: whether it will be stored
    /// is decided now. With a `window`, only that much is held at once,
    /// and it is never stored. The fill takes over `got`'s body and
    /// throttler.
    fn startFill(r: *Request, cache: *const NamedCache, key: []const u8, got: *Got, len: usize, replaces: Replaces, lease: ?*thread.Getter.Lease, window: ?usize, slice_bytes: ?u32) !*CacheObj {
        const h = r.h;
        const fields = try storedFields(r.arena, got.fields);
        const obj = try CacheObj.createFilling(h.gpa, h.io, .{
            .body = "",
            .req_fields = r.fields,
            .resp_fields = fields,
            .code = got.status,
            .origin_code = got.origin_status orelse got.status,
            .proxy = got.proxy,
            .request_time = got.req_time,
            .response_time = got.resp_time,
            .storable = true,
        }, len, window);
        errdefer obj.release();
        // As `store` decides, at the head. A windowed object is never
        // stored in memory: what it supersedes is dropped
        // (`dropSuperseded`), and it is written to disk as it arrives if
        // the cache's tier takes it (docs/index-size.md, step 7B).
        const purged = h.purgedSince(key, r.began);
        const add = !purged and !obj.windowed() and (replaces == .memory or cache.admit(key));
        const set: ?*DiskSet = if (!purged and obj.windowed()) if (cache.disk) |slot| slot.get() else null else null;
        // Under memory's admission rules, as what `keep` writes: the
        // disk holds what memory would have kept.
        const streams = if (set) |d| slice_bytes == null and d.streamable(len) and (replaces == .memory or cache.admit(key)) else false;

        const job = try h.gpa.create(FillJob);
        errdefer h.gpa.destroy(job);
        const key_copy = try h.gpa.dupe(u8, key);
        errdefer h.gpa.free(key_copy);
        const url_copy = try h.gpa.dupe(u8, r.from_uri);
        errdefer h.gpa.free(url_copy);
        job.* = .{
            .h = h,
            .live = r.g.retain(),
            .obj = obj.retain(),
            .got = got.*,
            .cache = cache,
            .key = key_copy,
            .url = url_copy,
            .began = r.began,
            .add = add,
            .hold = if (lease) |l| l.publish(obj) else null,
        };
        // What is the request's goes with it.
        job.got.fields = &.{};
        job.got.body = "";
        job.got.resuming = null;
        if (got.resuming) |x| if (Resume.Detached.create(x) catch null) |d| {
            job.resuming = d;
            job.got.resuming = &d.x;
        };
        if (slice_bytes) |bb| if (set) |d| if (replaces == .memory or cache.admit(key)) {
            // As a stream: what it supersedes, first.
            if (replaces == .memory) cache.drop(key);
            obj.streamed = true;
            // Under the key a `keep` would use (RFC 9111 §4.1). Not sliced
            // if another fill's blocks of the key are being written:
            // shared, and not kept.
            const at: ?[]const u8 = if (cache.variantKey(r.arena, key, obj) catch null) |v| v else if (http.get(obj.resp_fields, "Vary") == null) key else null;
            if (at) |k| job.slicer = d.beginSlice(h.io, k, len, bb);
            // The control of the fill's collapsing: the head at once.
            if (test_head_first) if (job.slicer) |s| job.writeHead(s);
        };
        if (streams) {
            // What it supersedes, first: `dropSuperseded` after would
            // cancel the stream.
            if (replaces == .memory) cache.drop(key);
            obj.streamed = true;
            // Under the key a `keep` would use: a variant's own, for one
            // with Vary (RFC 9111 §4.1). Not streamed if that fails.
            if (cache.variantKey(r.arena, key, obj) catch null) |at| {
                job.stream = set.?.beginStream(at, len);
            } else if (http.get(obj.resp_fields, "Vary") == null) {
                job.stream = set.?.beginStream(key, len);
            }
        }
        // Purged as they began: this cancels both. Later, the purge did.
        if (obj.streamed and h.purgedSince(key, r.began)) cache.drop(key);
        got.stream = null;
        got.throttler = null;
        // On its own task, so no client (the author's included) sets the
        // parent's pace. Where no task can start: a whole body is read
        // here, and the client gets it once it has all come; a windowed
        // one is not read at all (no client could read it as it came),
        // and each client asks the parent for it with Range instead.
        h.fills.concurrent(h.io, FillJob.run, .{job}) catch {
            if (obj.fill.?.windowed()) obj.fill.?.stop();
            job.run();
        };
        return obj;
    }

    /// Reads a body into its object (`CacheObj.Fill`), then stores the
    /// object if it was so decided; on its own, outliving the request
    /// that started it.
    const FillJob = struct {
        h: *Handler,
        /// Holds the throttler's generation.
        live: *Live,
        obj: *CacheObj,
        /// The parent's body, without the head's fields.
        got: Got,
        /// What its `resuming` is of.
        resuming: ?*Resume.Detached = null,
        cache: *const NamedCache,
        key: []u8,
        url: []u8,
        /// `Request.began`.
        began: u64,
        add: bool,
        /// The flight collapsed requests join, open until the fill ends.
        hold: ?thread.Getter.Hold,
        /// Written to disk as it comes (docs/index-size.md, step 7B):
        /// finished or abandoned as the fill ends.
        stream: ?*@import("disk_tier.zig").Stream = null,
        /// Sliced (docs/slicing.md): cut into blocks written to disk as it
        /// comes, and its head written once they all are.
        slicer: ?*DiskSet.Slicer = null,
        /// Its head is written, or will not be (`writeHead`).
        head_done: bool = false,

        /// Waits for a sliced fill's blocks to be written (`Slicer.settle`),
        /// then writes its head, if every block was, and every byte came.
        /// Writes a sliced fill's head (docs/slicing.md, step 3), once: when
        /// no newcomer can join the fill any more (so those that could have
        /// joined are not sent to the head and its missing blocks), or as
        /// the fill ends, however it ends, once a block was begun. Blocks
        /// not written by then are fetched when asked for. Not after the key
        /// was dropped or replaced meanwhile (`Slicer.keepHead`).
        fn writeHead(j: *FillJob, s: *DiskSet.Slicer) void {
            if (j.head_done) return;
            j.head_done = true;
            if (s.sw.begun.load(.acquire) == 0 and !test_head_first) return;
            const o = j.obj;
            const head = CacheObj.create(j.h.gpa, .{
                .body = "",
                .req_fields = o.req_fields,
                .resp_fields = o.resp_fields,
                .code = o.code,
                .origin_code = o.origin_code,
                .proxy = o.proxy,
                .request_time = o.request_time,
                .response_time = o.response_time,
                .storable = true,
                .sliced = &.{ .info = s.info, .key = s.key },
            }) catch return;
            defer head.release();
            _ = s.keepHead(head);
        }

        /// No client is left: the block being filled is read to its end
        /// from the parent (at most a block more), so that it is not lost,
        /// then the fill stops (docs/slicing.md, "Decisions").
        fn finishBlock(j: *FillJob, s: *DiskSet.Slicer) void {
            var buf: [64 * 1024]u8 = undefined;
            while (0 < s.blockLeft()) {
                const n = j.got.stream.?.read(buf[0..cast(usize, @min(buf.len, s.blockLeft()))]) catch return;
                if (n == 0) return;
                s.feed(buf[0..n]);
            }
        }

        fn run(j: *FillJob) void {
            const io = j.h.io;
            const f = j.obj.fill.?;
            // Each read must make progress within the parent's
            // `timeout_ms` (`Body.watch`); there is no bound on the whole,
            // since clients are sent it as it comes.
            var failure: ?anyerror = null;
            var filled: usize = 0;
            while (filled < f.total) {
                const dest = f.reserve() catch |err| {
                    failure = err;
                    break;
                };
                // Once a newcomer could not read it all, it starts a fetch
                // of its own (others then collapse onto that one).
                if (j.hold) |hd| if (!f.joinable()) {
                    hd.end();
                    j.hold = null;
                    if (j.slicer) |s| j.writeHead(s);
                };
                const n = j.got.read(dest) catch |err| {
                    failure = err;
                    break;
                };
                if (n == 0) {
                    failure = error.ParentFailed;
                    break;
                }
                // Copied out before the ring can be written over.
                if (j.stream) |s| s.feed(dest[0..n]);
                if (j.slicer) |s| s.feed(dest[0..n]);
                filled += n;
                f.add(n);
            }
            // Whole, its manifest; else the stream is given up (the
            // parent failed, or no client is left to read it).
            if (j.stream) |s| if (failure == null) s.finish(j.obj) else s.abandon();
            // Sliced, and given up for want of clients: the block under way
            // is finished first.
            if (j.slicer) |s| if (failure) |err| if (err == error.Abandoned and !test_slice_give_up) j.finishBlock(s);
            j.got.finish(io);
            if (j.resuming) |d| d.destroy();
            j.got.resuming = null;
            if (failure) |err| {
                if (err == error.Abandoned) {
                    // No reader was left, and none could come: any that
                    // does gets the body elsewhere.
                    f.stop();
                } else {
                    j.got.bodyFailed(err);
                    storm.print("burrow: parent body for {s}: {s}\n", .{ j.url, @errorName(err) });
                    f.end(false, if (err == error.Timeout) code_gateway_timeout else code_connect_failure);
                }
            } else {
                f.end(true, 0);
                // Stored before the flight closes: no newcomer misses it.
                if (j.add) j.h.keep(j.cache, j.key, j.obj, j.began, false) catch {};
            }
            if (j.hold) |hd| hd.end();
            if (j.slicer) |s| {
                j.writeHead(s);
                s.destroy();
            }
            j.obj.release();
            j.live.release();
            j.h.gpa.free(j.key);
            j.h.gpa.free(j.url);
            j.h.gpa.destroy(j);
        }
    };

    /// For an object still being filled: waits for its first byte (or
    /// the end of the fill), and gives the status to send instead if the
    /// fill failed first. A parent that stops after its head gives a 504,
    /// as when the body was read whole.
    fn fillFailure(r: *Request, obj: *CacheObj) ?u16 {
        const f = obj.fill orelse return null;
        r.deadline.disarm();
        defer r.armWrite();
        return if (f.started() == .failed) f.fail_code else null;
    }

    /// Passes a parent response on as it arrives: `rl.prefix`, then the
    /// rest of its body. `as_sent`: a forwarded request's answer (206,
    /// 416, 304 included), with its range fields. If the parent fails
    /// partway, the client connection is closed with the response short
    /// (RFC 9112 §8), never ended as if complete.
    fn sendRelay(r: *Request, rule: *const remap.Rule, rl_in: Relay, as_sent: bool) anyerror!void {
        var rl = rl_in;
        const io = r.h.io;
        defer rl.drop(r.h);
        const got = &rl.got;
        // Ranges of a representation too large to store, whose length is
        // known: ask the parent for them rather than pass all of it.
        if (!as_sent and rl.prefix.len == 0 and r.rangeRequested() and got.status == 200) if (got.stream) |b| if (b.content_length != null) {
            got.finish(io);
            return r.forward(rule);
        };
        if (got.failed and got.stream == null) return r.sendGot(got.*, null);
        const length: ?u64 = if (got.stream) |b| b.content_length else null;
        var bw = (try r.relayHead(got, as_sent, length)) orelse return;
        if (bw.isEliding()) {
            // HEAD: the fields only (the writer still counts the length).
            // The parent connection is dropped.
            if (length) |n| try bw.writer().splatByteAll(0, @intCast(n));
            r.armWrite();
            return bw.end();
        }
        var rest = rl.prefix;
        while (rest.len > 0) {
            const n = @min(rest.len, 64 * 1024);
            r.armWrite();
            try bw.writer().writeAll(rest[0..n]);
            rest = rest[n..];
        }
        rl.prefix = "";
        rl.held.free(r.h.gpa);
        while (true) {
            r.armWrite();
            const dest = try bw.writer().writableSliceGreedy(1);
            // Waiting on the parent (its own deadline), not the client.
            r.deadline.disarm();
            const n = got.read(dest) catch |err| {
                got.bodyFailed(err);
                storm.print("burrow: parent body for {s}: {s}\n", .{ r.from_uri, @errorName(err) });
                r.keep_alive = false;
                return error.ParentBodyFailed;
            };
            if (n == 0) break;
            bw.writer().advance(n);
        }
        r.armWrite();
        try bw.end();
    }

    /// Answers the client with `got`'s head: burrow's answer to the
    /// client's own conditionals (unless `as_sent`), or the response, as
    /// `send_response` leaves it. The body writer for a body still to come
    /// (of `length`, if known); null when the answer is whole.
    fn relayHead(r: *Request, got: *const Got, as_sent: bool, length: ?u64) !?Body {
        // The client's own conditionals were not sent: burrow answers them
        // (RFC 9111 §4.3.2), as for a stored response.
        if (!as_sent) {
            const s: rfc.Stored = .{
                .code = got.status,
                .fields = got.fields,
                .cc = try rfc.responseCacheControl(r.arena, got.fields),
                .request_time = got.req_time,
                .response_time = got.resp_time,
            };
            if (try r.sendNotModified(s, null)) return null;
        }
        var headers: std.ArrayList(std.http.Header) = .fromOwnedSlice(try r.responseHeadersKeeping(got.fields, null, as_sent));
        // burrow asks the parent for ranges of it (`sendRelay`).
        if (!as_sent and got.status == 200 and got.stream != null and length != null and cacheableMethod(r.method))
            try headers.append(r.arena, .{ .name = "Accept-Ranges", .value = "bytes" });
        var head: Head = .{ .status = got.status, .headers = headers.items };
        if (!try r.sendResponseHook(&head, got.failed and got.stream == null)) {
            try r.sendRulesFailure();
            return null;
        }
        r.starting(head.status);
        const st = head.status;
        if (st == 304 or st == 204 or (st >= 100 and st < 200)) {
            try r.ex.respondNoBody(st, head.reason, try r.outgoing(head.headers), r.keepAlive());
            return null;
        }
        if (got.stream == null) {
            if (head.body) |b| {
                try r.respondWhole(head, b);
                return null;
            }
            // Read whole already (a bodiless or failed answer).
            var bw = try r.ex.respondStreaming(st, head.reason, try r.outgoing(head.headers), got.body.len, r.keepAlive());
            try r.writeContent(&bw, .{ .memory = got.body }, .{ .start = 0, .end = got.body.len });
            r.armWrite();
            try bw.end();
            return null;
        }
        // Without a length, an HTTP/1.0 client knows the end by the close
        // (it has no chunked coding).
        if (length == null and r.ex.endsByClose()) r.keep_alive = false;
        return try r.ex.respondStreaming(st, head.reason, try r.outgoing(head.headers), length, r.keepAlive());
    }

    /// How `fetchFromParents` sends the request.
    const FetchOptions = struct {
        /// As the client sent it: its Range and conditionals go too.
        as_sent: bool = false,
        /// Bytes of a shared body for a client that fell behind
        /// (`catchUp`): checked against what was sent as the parent sent
        /// it, so `read_response` does not run on it.
        catch_up: bool = false,
        /// The rest of a body broken off (`Resume`): from the parent after
        /// those asked. As `catch_up`; and the caller has the rule's
        /// throttler already.
        go_on: ?*Tries = null,
    };

    /// Tries the rule's parents in turn, up to `retry_num` retries, moving
    /// on after a connection failure or a retry code. Throttled per rule.
    /// `validators` are burrow's own preconditions (RFC 9111 §4.3.1).
    /// For GET and HEAD the body is left open (`Got.stream`), and the
    /// rule's throttler held, until `Got.finish`.
    fn fetchFromParents(r: *Request, rule: *const remap.Rule, validators: ?[]const Field, fo: FetchOptions) Got {
        const h = r.h;
        r.deadline.disarm();
        defer r.armWrite();
        const g = r.g;
        const ri = g.ruleIndex(rule);
        if (fo.go_on == null) g.throttlers[ri].acquire(h.io);
        var held = fo.go_on != null;
        defer if (!held) g.throttlers[ri].release(h.io);
        // Its `read_response` rules are for a response of its own.
        const own = !fo.catch_up and fo.go_on == null;

        var fields = r.fields;
        // A compressing rule's parent is asked for the plain body, which
        // burrow compresses (docs/compress.md).
        if (r.compressing != null) fields = http.set(r.arena, fields, "Accept-Encoding", "identity") catch return r.failedGot();
        // A HEAD miss is fetched as a GET: HEAD shares GET's cache key, so
        // what is stored must have the body.
        const method = if (std.mem.eql(u8, r.method, "HEAD")) "GET" else r.method;
        const streamed = cacheableMethod(r.method);
        if (streamed and !fo.as_sent) {
            // The client's own conditionals and ranges are not passed on:
            // the answer (a 304 or a 206) could not be stored. burrow
            // evaluates the conditionals itself.
            for (client_only_fields) |name| fields = http.set(r.arena, fields, name, null) catch return r.failedGot();
            if (validators) |vs| for (vs) |v| {
                fields = http.set(r.arena, fields, v.name, v.value) catch return r.failedGot();
            };
        }
        // With the rules for it: a parent's copy may be as old as ours, or
        // older.
        if (streamed) if (r.due() catch return r.failedGot()) |d| if (d.passed.len != 0) {
            fields = http.set(r.arena, fields, revalidate.field, d.passed) catch return r.failedGot();
        };
        if (max_forwards.of(r.method, fields) catch null) |left| if (left != 0) {
            fields = max_forwards.next(r.arena, fields, left) catch return r.failedGot();
        };
        // Here, not in the request's own: a response varies by what the
        // client sent.
        fields = h.via.add(r.arena, fields, r.proto) catch return r.failedGot();
        // Hashed on the client's path and query, or on those a rules file
        // set, or on the key it set.
        const sel = r.selection();
        const send_rules = r.rule_set.has(.send_request);

        const idempotent = rfc.idempotentMethod(r.method);
        var last: Got = r.failedGot();
        var first: Tries = undefined;
        const tries = fo.go_on orelse blk: {
            first = .{ .parents = r.parentsOf(rule, sel.path, sel.query, r.parent_key) catch return last };
            break :blk &first;
        };
        const parents = &tries.parents;
        while (tries.made <= rule.retry_num + tries.extra) {
            const failures = tries.made;
            tries.made += 1;
            const chosen = parents.next(failures, idempotent) orelse break;
            const to = &rule.to[chosen.index];
            const uri = r.mappedUri(rule, to.url, rule.query_string.remap) catch return last;
            var opts = g.parent_options;
            const ot = r.origin_timeouts;
            opts.timeout_ms = ot.active orelse to.timeout_ms;
            if (to.header_timeout_ms) |t| opts.header_timeout_ms = t;
            // Nothing comes from the parent before its head, so waiting
            // for it is a wait without activity.
            if (ot.inactive) |t| opts.header_timeout_ms = t;
            if (ot.connect) |t| opts.connect_timeout_ms = t;
            if (to.proxy) |*p| opts.proxy = p;
            opts.protocol = to.protocol;
            // Each exchange's request, as the rules leave it: they run
            // once the connection is chosen, for `serverTxnCount()`.
            var send_ctx: SendRules = .{ .r = r, .uri = uri, .fields = fields };
            const before_send: parent.BeforeSend = .{ .ctx = &send_ctx, .edit = SendRules.edit };
            if (send_rules) opts.before_send = &before_send;
            const counters = g.parents[ri][chosen.index];
            _ = counters.attempts.fetchAdd(1, .monotonic);
            r.log_parent = to.url;
            r.log_attempts += 1;
            r.log_parent_status = null;
            r.log_parent_us = null;
            const asked = Io.Clock.awake.now(h.io);
            const out = if (streamed) parent.Body.create(h.pool) catch return last else undefined;
            const resp = (if (streamed)
                parent.open(h.pool, r.arena, method, uri, fields, r.body, opts, out)
            else
                parent.request(h.pool, r.arena, method, uri, fields, r.body, opts)) catch |err| {
                if (streamed) out.destroy(h.pool);
                if (err == error.SendRulesFailed) {
                    // An earlier answer (a retry code) is not wanted.
                    if (last.stream) |b| b.destroy(h.pool);
                    return r.rulesFailedGot();
                }
                _ = counters.errors[@backingInt(stats.ParentError.of(err))].fetchAdd(1, .monotonic);
                storm.print("burrow: parent error for {s} {s}: {s}\n", .{ method, uri, @errorName(err) });
                // Its task is to end: another request could not be stopped.
                if (err == error.Canceled) {
                    tries.canceled = true;
                    break;
                }
                parents.failed(chosen, err, asked);
                if (chosen.trying and parents.others()) tries.extra = 1;
                // When every parent timed out, the client is told so.
                if (last.failed) {
                    const timed_out = err == error.Timeout or err == error.ConnectTimeout or err == error.HeaderTimeout;
                    last.status = if (timed_out) code_gateway_timeout else code_connect_failure;
                    last.body = if (timed_out) "Gateway Timeout" else "Bad Gateway";
                }
                // RFC 9110 §9.2.2: a non-idempotent request is sent again
                // only if it was never sent.
                const unsent = err == error.ConnectFailed or err == error.ConnectTimeout or err == error.ProtocolMismatch or err == error.Unprocessed;
                if (!idempotent and !unsent) break;
                continue;
            };
            const down_code = parents.answered(chosen, resp.status, asked);
            if (down_code and chosen.trying and parents.others()) tries.extra = 1;
            r.log_parent_status = resp.status;
            r.log_parent_us = @intCast(asked.durationTo(Io.Clock.awake.now(h.io)).toMicroseconds());
            if (resp.status >= 500) _ = counters.responses_5xx.fetchAdd(1, .monotonic);
            // An earlier answer (a retry code) is not wanted.
            if (last.stream) |b| b.destroy(h.pool);
            // A response with no body has no stream.
            if (streamed and resp.stream == null) out.destroy(h.pool);
            last = .{ .status = resp.status, .fields = &.{}, .body = resp.body, .req_time = resp.req_time, .resp_time = resp.resp_time, .proxy = if (to.proxy) |p| p.name else "", .stream = resp.stream, .pool = h.pool, .counters = counters, .parent_uses = resp.conn_uses, .whole_body_ms = opts.timeout_ms };
            if (resp.stream) |b| if (h.watchdog) |wd| b.watch(wd, ot.inactive orelse ot.active orelse to.timeout_ms);
            const from_parent = if (http.has(resp.fields, http.transformed_from))
                http.set(r.arena, resp.fields, http.transformed_from, null) catch return r.failedGot()
            else
                resp.fields;
            last.fields = rfc.withDate(r.arena, from_parent, resp.resp_time) catch {
                if (last.stream) |b| b.destroy(h.pool);
                return r.failedGot();
            };
            if (!idempotent or !(down_code or remap.Rule.isRetryCode(rule.retry_codes, resp.status))) break;
        }
        // Of the answer as the parent gave it, before any rules.
        if (fo.go_on == null and !last.failed) last.resuming = Resume.of(r, rule, &last, tries.*) catch null;
        if (!last.failed and own and r.rule_set.has(.read_response)) {
            if (!(r.readResponseHook(&last, fo.as_sent) catch false)) {
                if (last.stream) |b| b.destroy(h.pool);
                return r.rulesFailedGot();
            }
        }
        // After the rules, as a plugin's transform is chosen there: a body
        // a plugin makes is not compressed (docs/compress.md).
        if (!last.failed and own and !fo.as_sent and streamed and last.transform == null) if (r.compressing) |z| {
            r.compressResponse(&last, z) catch {
                if (last.stream) |b| b.destroy(h.pool);
                return r.failedGot();
            };
        };
        if (last.stream != null and fo.go_on == null) {
            held = true;
            last.throttler = &g.throttlers[ri];
        }
        return last;
    }

    /// The parents of one request, in the order it is to ask them.
    const Parents = struct {
        r: *Request,
        rule: *const remap.Rule,
        counters: []const *stats.Parent,
        path: []const u8,
        query: []const u8,
        /// Chosen by it instead, if set (`setParentKey`).
        key: ?[]const u8,
        /// Per group, `firstParent`'s, once the request has come to it.
        starts: []?usize,
        /// No entries where the order is simply by rank: one group, and
        /// none is ever down.
        asking: health.Asking,
        tried: bool = false,

        /// The next one, after `failures` that failed. `again`: the
        /// request may be sent again if this one fails.
        fn next(p: *Parents, failures: usize, again: bool) ?health.Choice {
            const l = p.r.g.parent_down;
            if (p.asking.asked.len == 0) return .{ .index = p.at(0, failures) };
            const trying: health.Trying = if (p.tried) .no else if (again) .yes else .patient;
            const c = p.asking.next(l, p.nowMs(), trying, p) orelse return null;
            if (c.trying) p.tried = true;
            return c;
        }

        /// Whether there is one not asked yet.
        fn others(p: *const Parents) bool {
            return std.mem.indexOfScalar(bool, p.asking.asked, false) != null;
        }

        pub fn count(p: *const Parents) usize {
            return p.rule.groups.len;
        }

        pub fn span(p: *const Parents, group: usize) health.Span {
            const g = &p.rule.groups[group];
            return .{ .first = g.first, .len = g.to.len, .reach = g.reach };
        }

        pub fn at(p: *Parents, group: usize, rank: usize) usize {
            const g = &p.rule.groups[group];
            // A turn is taken only of a group that is asked: a backup's
            // would else go with the first group's, and not come round.
            const start = p.starts[group] orelse g.firstParent();
            p.starts[group] = start;
            const to = if (p.key) |k| g.parentByKey(k, rank, start) else g.parent(p.path, p.query, rank, start);
            return (@intFromPtr(to) - @intFromPtr(p.rule.to.ptr)) / @sizeOf(remap.To);
        }

        pub fn state(p: *const Parents, i: usize) *health.State {
            return p.counters[i].health;
        }

        fn nowMs(p: *const Parents) i64 {
            return Io.Clock.awake.now(p.r.h.io).toMilliseconds();
        }

        /// A request sent to it at `asked` failed so.
        fn failed(p: *const Parents, c: health.Choice, err: anyerror, asked: Io.Timestamp) void {
            if (health.counts(err)) p.countFailure(c, asked, @errorName(err));
        }

        /// Its response head came, with `status`, for a request sent to it
        /// at `asked`. True if that is one of `down_codes`: a failure.
        fn answered(p: *const Parents, c: health.Choice, status: u16, asked: Io.Timestamp) bool {
            if (remap.Rule.isRetryCode(p.rule.down_codes, status)) {
                var buf: [16]u8 = undefined;
                p.countFailure(c, asked, std.fmt.bufPrint(&buf, "status {d}", .{status}) catch "");
                return true;
            }
            if (p.r.g.parent_down.on() and p.state(c.index).answered(p.nowMs()))
                std.debug.print("burrow: parent {s} is up again\n", .{p.nameOf(c)});
            return false;
        }

        /// Counts a failure towards marking it down.
        fn countFailure(p: *const Parents, c: health.Choice, asked: Io.Timestamp, what: []const u8) void {
            const l = p.r.g.parent_down;
            if (l.on() and p.state(c.index).failed(l, asked.toMilliseconds(), p.nowMs()))
                std.debug.print("burrow: parent {s} is down: {d} failures in a row, the last {s}\n", .{ p.nameOf(c), l.failures, what });
        }

        /// For a message: without the path or any password.
        fn nameOf(p: *const Parents, c: health.Choice) []const u8 {
            const to = &p.rule.to[c.index];
            return health.name(p.r.arena, to.url, if (to.proxy) |x| x.name else "") catch "";
        }
    };

    /// What its parents are chosen by, where no key was set.
    fn selection(r: *const Request) struct { path: []const u8, query: []const u8 } {
        const t = r.changed_target orelse r.target;
        const q = std.mem.indexOfScalar(u8, t, '?');
        return .{ .path = t[0 .. q orelse t.len], .query = if (q) |i| t[i + 1 ..] else "" };
    }

    fn parentsOf(r: *Request, rule: *const remap.Rule, path: []const u8, query: []const u8, key: ?[]const u8) !Parents {
        const ri = r.g.ruleIndex(rule);
        const by_rank = rule.groups.len == 1 and !r.g.parent_down.on() and !r.g.checked[ri];
        const asked: []bool = if (by_rank) &.{} else try r.arena.alloc(bool, rule.to.len);
        @memset(asked, false);
        const starts = try r.arena.alloc(?usize, rule.groups.len);
        @memset(starts, null);
        return .{ .r = r, .rule = rule, .counters = r.g.parents[ri], .path = path, .query = query, .key = key, .starts = starts, .asking = .{ .asked = asked, .alternate = rule.retry_group == .next } };
    }

    fn armWrite(r: *Request) void {
        r.deadline.arm(.write, r.g.client_timeouts.write_ms);
    }

    /// The answer when `send_request` or `read_response` rules failed
    /// under `.fail_closed`: nothing from the parent is used.
    fn rulesFailedGot(r: *Request) Got {
        return .{ .status = 500, .fields = &.{}, .body = "Internal Server Error", .req_time = r.now, .resp_time = r.now, .failed = true };
    }

    fn failedGot(r: *Request) Got {
        return .{ .status = code_connect_failure, .fields = &.{}, .body = "Bad Gateway", .req_time = r.now, .resp_time = r.now, .failed = true };
    }

    /// Whether a response may be stored: as RFC 9111 §3 allows
    /// (`rfc.canStore`), unless its rules or its cookie forbid it.
    fn mayStore(r: *const Request, method: []const u8, req: []const Field, req_cc: ?rfc.CacheControl, code: u16, fields: []const Field, cc: rfc.CacheControl) bool {
        return !r.no_store and !r.cookieForbids(fields) and rfc.canStore(method, req, req_cc, code, fields, cc);
    }

    /// Whether a response sets a cookie its rule does not have stored
    /// (`store_set_cookie`). RFC 9111 §7.3: Set-Cookie "does not inhibit
    /// caching", but a cookie is most often one client's own, and a cache
    /// need not store what it may.
    fn cookieForbids(r: *const Request, fields: []const Field) bool {
        return http.has(fields, "Set-Cookie") and !(if (r.rule) |rule| rule.store_set_cookie else false);
    }

    /// Makes the object for a parent response, and stores it in memory if
    /// RFC 9111 §3 allows and the cache admits it. While revalidating, a
    /// 5xx does not replace the stored response (§4.3.3). A response that
    /// replaces an object in memory needs no admission.
    fn store(r: *Request, cache: *const NamedCache, key: []const u8, got: Got, revalidating: bool, replaces: Replaces) !*CacheObj {
        const h = r.h;
        const fields = try storedFields(r.arena, got.fields);
        const storable = !got.failed and !got.generated and
            r.mayStore(if (cacheableMethod(r.method)) "GET" else r.method, r.fields, r.req_cc, got.status, fields, try rfc.responseCacheControl(r.arena, fields));
        const obj = try CacheObj.create(h.gpa, .{
            .body = got.body,
            .req_fields = r.fields,
            .resp_fields = fields,
            .code = got.status,
            .origin_code = got.origin_status orelse got.status,
            .proxy = got.proxy,
            .request_time = got.req_time,
            .response_time = got.resp_time,
            .storable = storable,
            .no_answer = got.failed and noParent(got.origin_status orelse got.status),
            .shared_error = !storable and !got.failed and !got.generated and try r.sharesError(got.status, fields),
        });
        errdefer obj.release();
        if (storable and !(revalidating and got.status >= 500)) {
            if (replaces == .memory or cache.admit(key)) try h.keep(cache, key, obj, r.began, false);
        }
        return obj;
    }

    /// What a response given to `store` replaces.
    const Replaces = enum { none, memory };

    /// A stored response freshened by a 304 (RFC 9111 §4.3.4), now as old
    /// as that 304.
    fn storeFreshened(r: *Request, cache: *const NamedCache, key: []const u8, old: *CacheObj, got: Got, fields: []const Field) !*CacheObj {
        const cc = try rfc.responseCacheControl(r.arena, fields);
        const storable = r.mayStore("GET", old.req_fields, null, old.code, fields, cc);
        const obj = try CacheObj.create(r.h.gpa, .{
            .body = old.body,
            .req_fields = try rfc.freshenedRequestFields(r.arena, old.req_fields, old.resp_fields, r.fields, fields),
            .resp_fields = fields,
            .code = old.code,
            .origin_code = 304,
            .proxy = got.proxy,
            .request_time = got.req_time,
            .response_time = got.resp_time,
            .storable = storable,
            .on_disk = old.on_disk,
            .sliced = if (test_freshen_unsliced) null else old.sliced,
        });
        errdefer obj.release();
        if (storable) try r.h.keep(cache, key, obj, r.began, true);
        return obj;
    }

    // burrow rules (`rules_host`).

    /// What the parent is asked for after the rule's `from`.
    const Mapped = union(enum) {
        /// What follows `from` in the client's URL, appended to a parent's.
        suffix: []const u8,
        /// The path (with its slash) and query a rules file set, in place
        /// of a parent URL's whole path.
        path: []const u8,
    };

    /// This request's URL at the parent `base` (a `to` URL), without the
    /// query unless `keep_query`.
    fn mappedUri(r: *Request, rule: *const remap.Rule, base: []const u8, keep_query: bool) ![]const u8 {
        _ = rule;
        var uri = switch (r.mapped) {
            .suffix => |sfx| try remap.join(r.arena, base, sfx),
            .path => |p| try std.mem.concat(r.arena, u8, &.{ originOf(base), p }),
        };
        if (!keep_query) {
            if (std.mem.indexOfScalar(u8, uri, '?')) |i| uri = uri[0..i];
        }
        return uri;
    }

    /// Which coding of the response this request is for.
    fn chooseCoding(r: *Request, rule: *const remap.Rule) !void {
        if (!cacheableMethod(r.method)) return;
        // A plugin may change bodies: they are fetched unencoded (RFC 9110
        // §12.5.3), so it can read them, and one stored body then stands
        // for every encoding the client accepts. Stored and matched so
        // too, so a `Vary: Accept-Encoding` does not split it per client.
        if (r.rule_set.transforms()) {
            r.fields = try http.set(r.arena, r.fields, "Accept-Encoding", "identity");
        } else if (r.g.compresses[r.g.ruleIndex(rule)]) |*z| {
            // docs/compress.md: the request asks for the one coding this
            // client gets, so that it is matched to that copy whatever
            // way it put it. A Range request gets the identity copy.
            const coding: compress.Coding = if (http.get(r.fields, "Range") != null and !test_compress_ranges) .identity else z.choose(r.fields);
            if (!test_compress_raw_accept) r.fields = try http.set(r.arena, r.fields, "Accept-Encoding", coding.name());
            r.compressing = .{ .c = z, .coding = coding };
        }
    }

    /// Go grove's cache key: `METHOD:URL`, HEAD sharing GET's key.
    fn cacheKey(r: *Request, method: []const u8) ![]const u8 {
        const m = if (std.mem.eql(u8, method, "HEAD")) "GET" else method;
        return std.mem.concat(r.arena, u8, &.{ m, ":", r.cache_url });
    }

    /// Whether the request's URL has a signature `sig` takes: then it goes
    /// on without it, so that all who were given one share a stored
    /// response, and neither rules, the parent nor the log see it. False:
    /// the client has its answer.
    fn signed(r: *Request, rule: *const remap.Rule, sig: *const url_sig.UrlSig, client_ip: remap.Ip) !bool {
        const mapped = try remap.join(r.arena, rule.to[0].url, r.from_uri[rule.from.len..]);
        const why: url_sig.Reason = switch (try sig.check(r.arena, r.from_uri, mapped, client_ip, r.now)) {
            .pass => |clean| pass: {
                // Cut from the path, it must leave a URL of the same rule.
                if (r.g.rules.find(clean) != rule or try r.g.rules.misread(r.arena, clean, rule)) break :pass .url_sig_path;
                const origin = r.from_uri.len - r.target.len;
                r.from_uri = clean;
                r.target = clean[origin..];
                return true;
            },
            .deny => |why| why,
        };
        r.log_refused = @tagName(why);
        if (sig.file.error_url.len == 0) {
            // RFC 9110 §15.5.4.
            try r.sendError(403);
            return false;
        }
        // §15.4.3; as for any redirect of burrow's own, not to be stored:
        // the same URL may be good for the next client.
        try r.sendOwn(302, &.{
            .{ .name = "Location", .value = sig.file.error_url },
            .{ .name = "Cache-Control", .value = "no-store" },
        }, "");
        return false;
    }

    /// Whether a token lets the request through (docs/cat.md): then it
    /// goes on without its tokens. False: the client has its answer.
    fn admitted(r: *Request, rule: *const remap.Rule, c: *const cat.Cat, client_ip: remap.Ip) !bool {
        r.private = true;
        const a = try c.admit(r.arena, &.{ .url = r.from_uri, .method = r.method, .fields = r.fields, .ip = client_ip, .now = r.now, .used = .{ .table = &r.h.cat_used, .gpa = r.h.gpa, .io = r.h.io } });
        // Also one refused is logged without: it may be good elsewhere.
        const origin = r.from_uri.len - r.target.len;
        r.from_uri = a.url;
        r.target = if (origin < a.url.len) a.url[origin..] else "/";
        r.fields = a.fields;
        r.log_refused = switch (a.result) {
            .deny => |d| try d.text(r.arena),
            // Cut from the path, it must leave a URL of the same rule.
            .accept => if (r.g.rules.find(a.url) == rule and !try r.g.rules.misread(r.arena, a.url, rule)) return true else @tagName(cat.Reason.cat_path),
        };
        // §4.4 allows a 401, which must have a challenge (RFC 9110
        // §15.5.2): there is one where `Authorization` is for burrow.
        if (a.challenge) |c401| {
            try r.sendOwn(401, &.{
                .{ .name = "Content-Type", .value = "text/plain; charset=utf-8" },
                .{ .name = "WWW-Authenticate", .value = c401 },
            }, "Unauthorized");
        } else try r.sendError(403);
        return false;
    }

    /// The fields that go out: what a token let through is `private`,
    /// whatever made the response and whatever rules did to it. Those the
    /// access log asks for are kept for its line.
    fn outgoing(r: *Request, headers: []const std.http.Header) ![]const std.http.Header {
        const out = if (r.private) try cat.markPrivate(r.arena, headers) else headers;
        if (r.g.access_log) |*sink| for (sink.options.response_headers) |name| {
            for (out) |hd| if (std.ascii.eqlIgnoreCase(hd.name, name)) {
                try r.log_response.append(r.arena, .{ .name = name, .value = try r.arena.dupe(u8, hd.value) });
                break;
            };
        };
        return out;
    }

    /// The engine's view of this request, with the client request, which
    /// every hook can read.
    fn rulesHost(r: *Request) !rules_host.Host {
        if (r.rules_req == null) {
            const rule = r.rule.?;
            const m = try r.arena.create(rules_host.Msg);
            m.* = try .init(r.arena, r.fields, 0);
            const u = try r.arena.create(rules_host.ClientUrl);
            const base = try remap.join(r.arena, rule.to[0].url, r.from_uri[rule.from.len..]);
            u.* = rules_host.ClientUrl.parse(base) orelse return error.BadRuleUrl;
            r.rules_req = m;
            r.rules_url = u;
        }
        var host: rules_host.Host = .{
            .arena = r.arena,
            .request_method = r.method,
            .client_ip = r.effective_ip orelse r.client_ip,
            .client_port = r.client_port,
            .effective_ip = &r.effective_ip,
            .now_s = r.now,
            .cache_status = r.cache_status,
            .lookup_key = r.lookup_key,
            .url = r.rules_url,
            .mark = r.mark,
            .session_word = r.session_word,
            .debug = &r.debug,
            .logging = &r.logging,
            .no_store = &r.no_store,
            .origin_timeouts = &r.origin_timeouts,
            .states = &r.rules_states,
            .io = r.h.io,
            .txn_id = r.txn_id,
            .session_id = r.session_id,
            .txn_count = r.txn_count,
            .process_id = &r.h.process_id,
            .fingerprints = &r.fingerprints,
            .identity = r.identity,
            .certs = r.g.certs,
            .counting = !r.looking,
        };
        host.msgs[@backingInt(rules_host.Target.client_request)] = r.rules_req;
        return host;
    }

    const RemapOutcome = union(enum) {
        /// On to the cache, with the keys the rules set, if any.
        go_on: struct { cache_key: ?[]const u8, parent_key: ?[]const u8 },
        /// The client has its answer.
        answered,
    };

    /// As `RemapOutcome`, with no client answered yet.
    const Remapped = union(enum) {
        go_on: @FieldType(RemapOutcome, "go_on"),
        answer: rules_host.Answer,
        failed,
    };

    /// Runs the rule's `remap` rules on the client request: they may
    /// change its fields, its path and query (what the parents are asked
    /// for, and the cache key), set the cache key, or answer it.
    fn remapHook(r: *Request, rule: *const remap.Rule) !RemapOutcome {
        switch (try r.runRemap(rule)) {
            .go_on => |k| return .{ .go_on = k },
            .answer => |a| try r.sendAnswer(a),
            .failed => try r.sendError(500),
        }
        return .answered;
    }

    fn runRemap(r: *Request, rule: *const remap.Rule) !Remapped {
        var host = try r.rulesHost();
        // Only remap may read them.
        host.from_url = rules_host.ClientUrl.parse(rule.from);
        host.to_url = rules_host.ClientUrl.parse(rule.to[0].url);
        const req = r.rules_req.?;
        const url = r.rules_url.?;
        if (rules_host.run(r.rule_set, .remap, &host) == .failed) return .failed;
        if (req.changed) r.fields = try req.fields(r.arena);
        if (url.changed) {
            const target = try url.target(r.arena);
            const base = rule.to[0].url;
            const full = try std.mem.concat(r.arena, u8, &.{ originOf(base), target });
            // Under the first parent's path, a segment at a time: other
            // parents get the rest after their own.
            const under = std.mem.startsWith(u8, full, base) and
                (base.len == full.len or base[base.len - 1] == '/' or full[base.len] == '/' or full[base.len] == '?');
            r.mapped = if (under) .{ .suffix = full[base.len..] } else .{ .path = target };
            r.changed_target = target;
        }
        if (host.answer) |a| return .{ .answer = a };
        return .{ .go_on = .{ .cache_key = host.cache_key, .parent_key = host.parent_key } };
    }

    const SendRequest = union(enum) {
        send: struct { fields: []const Field, host: ?[]const u8 },
        failed,
    };

    fn failedSendRequest(_: *Request) SendRequest {
        return .failed;
    }

    /// One attempt's `send_request` rules, run by `parent` on each
    /// exchange's request.
    const SendRules = struct {
        r: *Request,
        uri: []const u8,
        fields: []const Field,

        fn edit(ctx: *anyopaque, conn_uses: u32) error{SendRulesFailed}!parent.BeforeSend.Edited {
            const s: *SendRules = @ptrCast(@alignCast(ctx));
            const hooked = s.r.sendRequestHook(s.uri, s.fields, conn_uses) catch s.r.failedSendRequest();
            return switch (hooked) {
                .send => |sr| .{ .fields = sr.fields, .host_field = sr.host },
                .failed => error.SendRulesFailed,
            };
        }
    };

    /// Runs the rule's `send_request` rules on one exchange's request to
    /// the parent at `uri`, `fields` with its Host, on a connection that
    /// carried `conn_uses` exchanges before.
    fn sendRequestHook(r: *Request, uri: []const u8, fields: []const Field, conn_uses: u32) !SendRequest {
        var host = try r.rulesHost();
        host.server_txn_count = conn_uses;
        if (rules_host.ClientUrl.parse(uri)) |u| {
            host.next_hop = .{ .host = u.host, .port = if (u.port != 0) u.port else if (std.ascii.eqlIgnoreCase(u.scheme, "https")) 443 else 80 };
            host.server_url = u;
        }
        const authority = authorityOf(uri);
        var with_host: std.ArrayList(Field) = try .initCapacity(r.arena, fields.len + 1);
        with_host.appendAssumeCapacity(.{ .name = "Host", .value = authority });
        for (fields) |f| if (!std.ascii.eqlIgnoreCase(f.name, "Host")) with_host.appendAssumeCapacity(f);
        var sreq = try rules_host.Msg.init(r.arena, with_host.items, 0);
        host.msgs[@backingInt(rules_host.Target.server_request)] = &sreq;
        if (rules_host.run(r.rule_set, .send_request, &host) == .failed) return .failed;
        if (!sreq.changed) return .{ .send = .{ .fields = fields, .host = null } };
        const out = try sreq.fields(r.arena);
        const host_value = http.get(out, "Host");
        return .{ .send = .{
            .fields = out,
            .host = if (host_value) |v| (if (std.mem.eql(u8, v, authority)) null else v) else null,
        } };
    }

    /// Runs the rule's `read_response` rules on the parent's response
    /// head, before burrow decides whether to store it. False if they
    /// failed under `.fail_closed`.
    fn readResponseHook(r: *Request, got: *Got, as_sent: bool) !bool {
        var host = try r.rulesHost();
        host.server_txn_count = if (got.parent_uses) |n| n else null;
        // A plugin may choose to change the body (`Host.transform`) of a
        // body burrow reads whole from the parent; whether it is changed
        // is decided on the response as the hook leaves it.
        host.transform_ok = !as_sent and got.stream != null and cacheableMethod(r.method);
        var resp = try rules_host.Msg.init(r.arena, got.fields, got.status);
        host.msgs[@backingInt(rules_host.Target.server_response)] = &resp;
        if (rules_host.run(r.rule_set, .read_response, &host) == .failed) return false;
        if (resp.changed) {
            got.fields = try resp.fields(r.arena);
            if (resp.status != got.status) {
                got.origin_status = got.status;
                got.status = resp.status;
            }
        }
        if (host.body_from) |from| try r.answerWithBodyFrom(got, from.url, from.content_type);
        if (host.transform) |t| if (got.stream != null and try transformable(r.arena, got.status, got.fields)) {
            got.transform = .{ .plugin = t };
            got.fields = try transformedFields(r.arena, got.fields);
        };
        return true;
    }

    /// docs/compress.md: a response the rule may compress varies by
    /// Accept-Encoding, every copy of it, identity too, so each client is
    /// matched to the copy for its coding (RFC 9110 §12.5.5); a copy for
    /// a coding is made as the body is read (`settleTransformed`). One
    /// longer than burrow keeps is left alone, for every client.
    fn compressResponse(r: *Request, got: *Got, z: Compressing) !void {
        const body = got.stream orelse return;
        const judged = if (test_compress_encoded) try http.set(r.arena, got.fields, "Content-Encoding", null) else got.fields;
        if (!try transformable(r.arena, got.status, judged)) return;
        const cap: u64 = if (r.named_cache) |c| @min(r.g.max_object_bytes, c.mem.maxObject()) else r.g.max_object_bytes;
        if (body.content_length) |n| if (cap < n) return;
        if (!z.c.compressible(r.target, http.get(got.fields, "Content-Type"), body.content_length)) return;
        if (!test_compress_no_vary) got.fields = try withVary(r.arena, got.fields, "Accept-Encoding");
        if (z.coding == .identity) return;
        got.transform = .{ .compress = z };
        got.fields = try http.set(r.arena, try transformedFields(r.arena, got.fields), "Content-Encoding", z.coding.name());
    }

    /// `setBodyFrom`: the body of `url` in place of the parent's
    /// response, as a response burrow made, with the response's status if
    /// an error and otherwise 500, since the body now stands for one. A
    /// fetch that fails, or answers other than 200 with a body, leaves the
    /// parent's response.
    fn answerWithBodyFrom(r: *Request, got: *Got, url: []const u8, content_type: ?[]const u8) !void {
        const fetched = r.fetchBodyFrom(url) orelse return;
        var fields: std.ArrayList(Field) = .empty;
        if (content_type orelse http.get(fetched.fields, "Content-Type")) |t|
            try fields.append(r.arena, .{ .name = "Content-Type", .value = t });
        const out = try rfc.withDate(r.arena, fields.items, got.resp_time);
        // Not read to its end, so the connection is not reused.
        if (got.stream) |b| b.destroy(r.h.pool);
        got.stream = null;
        got.resuming = null;
        if (got.origin_status == null) got.origin_status = got.status;
        if (got.status < 400 or 599 < got.status) got.status = 500;
        got.fields = out;
        got.body = fetched.body;
        got.generated = true;
    }

    /// The response to `asked` for `setBodyFrom`, if a 200 with a body of
    /// at most `max_object_bytes`, the most burrow holds of a response in
    /// memory, from a parent of the remap rule it matches. Neither the
    /// cache nor that rule's rules take part, so a page under the same
    /// rules can't fetch itself; nor its throttler, which this request may
    /// hold. It has the client's `Via` and this burrow's: the parent may be
    /// this burrow, and the page's own request come here again.
    fn fetchBodyFrom(r: *Request, asked: []const u8) ?parent.Response {
        const g = r.g;
        const url = target_mod.normalize(r.arena, asked) catch return null;
        const rule = g.rules.find(url) orelse return null;
        const authority = url[(std.mem.indexOf(u8, url, "://") orelse return null) + 3 ..];
        const target = authority[std.mem.indexOfAny(u8, authority, "/?") orelse authority.len ..];
        const q = std.mem.indexOfScalar(u8, target, '?');
        var parents = r.parentsOf(rule, target[0 .. q orelse target.len], if (q) |i| target[i + 1 ..] else "", null) catch return null;
        // Asked once, so not the one to try a parent that was down.
        const chosen = parents.next(0, false) orelse return null;
        const to = &rule.to[chosen.index];
        const uri = remap.join(r.arena, to.url, url[rule.from.len..]) catch return null;
        var opts = g.parent_options;
        opts.max_body = @intCast(@min(g.max_object_bytes, std.math.maxInt(usize)));
        opts.timeout_ms = to.timeout_ms;
        if (to.header_timeout_ms) |t| opts.header_timeout_ms = t;
        if (to.proxy) |*p| opts.proxy = p;
        var passed: std.ArrayList(Field) = .empty;
        var it = http.values(r.fields, "Via");
        while (it.next()) |v| passed.append(r.arena, .{ .name = "Via", .value = v }) catch return null;
        const fields = r.h.via.add(r.arena, passed.items, r.proto) catch return null;
        const sent = Io.Clock.awake.now(r.h.io);
        const resp = parent.request(r.h.pool, r.arena, "GET", uri, fields, null, opts) catch |err| {
            parents.failed(chosen, err, sent);
            storm.print("burrow: setBodyFrom fetch of {s}: {s}\n", .{ uri, @errorName(err) });
            return null;
        };
        _ = parents.answered(chosen, resp.status, sent);
        if (resp.status != 200 or resp.body.len == 0) return null;
        return resp;
    }

    /// A response head on its way to the client.
    const Head = struct {
        status: u16,
        headers: []const std.http.Header,
        /// From `setBody`, for a response burrow made.
        body: ?[]const u8 = null,
        /// From `setReason`; null for the standard one, or a stored one.
        reason: ?[]const u8 = null,
    };

    /// Runs the rule's `send_response` rules on `head`. `generated`: burrow
    /// made the response (an error, a 416, a rules file's answer), so the
    /// rules may replace its body. False if they failed under
    /// `.fail_closed`: nothing has been sent, and the client is to get a
    /// 500 (`sendRulesFailure`).
    fn sendResponseHook(r: *Request, head: *Head, generated: bool) !bool {
        if (r.rules_failed or !r.rule_set.has(.send_response)) return true;
        var host = try r.rulesHost();
        host.generated = generated;
        var fields: std.ArrayList(Field) = try .initCapacity(r.arena, head.headers.len);
        for (head.headers) |hd| fields.appendAssumeCapacity(.{ .name = hd.name, .value = hd.value });
        var resp = try rules_host.Msg.init(r.arena, fields.items, head.status);
        host.msgs[@backingInt(rules_host.Target.client_response)] = &resp;
        if (rules_host.run(r.rule_set, .send_response, &host) == .failed) return false;
        if (host.body) |b| {
            // The body and its type replace the response's.
            _ = resp.setValue(r.arena, "Content-Type", if (b.body.len != 0) b.content_type else null) catch {};
            head.body = b.body;
            resp.changed = true;
        }
        if (!resp.changed) return true;
        head.status = resp.status;
        head.reason = resp.reason;
        const out = try resp.fields(r.arena);
        const headers = try r.arena.alloc(std.http.Header, out.len);
        for (out, headers) |f, *hd| hd.* = .{ .name = f.name, .value = f.value };
        head.headers = headers;
        return true;
    }

    /// The 500 for rules that failed as the response was about to go: no
    /// rules run on it.
    fn sendRulesFailure(r: *Request) !void {
        r.rules_failed = true;
        return r.sendError(500);
    }

    /// A rules file's own answer, in place of the parent's: a redirect
    /// (RFC 9110 §15.4, with Location, §10.2.2) or `respond`.
    fn sendAnswer(r: *Request, a: rules_host.Answer) !void {
        r.result = .answered;
        var head: Head = switch (a) {
            .redirect => |rd| .{
                .status = rd.status,
                .headers = try r.arena.dupe(std.http.Header, &.{
                    .{ .name = "Location", .value = rd.location },
                    .{ .name = "Content-Type", .value = "text/plain; charset=utf-8" },
                }),
                .body = try std.fmt.allocPrint(r.arena, "Redirecting to {s}\n", .{rd.location}),
            },
            .respond => |rs| .{
                .status = rs.status,
                .headers = try r.arena.dupe(std.http.Header, &.{.{ .name = "Content-Type", .value = rs.content_type }}),
                .body = rs.body,
            },
        };
        if (!try r.sendResponseHook(&head, true)) return r.sendRulesFailure();
        return r.respondWhole(head, head.body orelse "");
    }

    /// Sends `head` with its whole body (`head.body`, or none).
    fn respondWhole(r: *Request, head: Head, body: []const u8) !void {
        r.starting(head.status);
        try r.ex.respond(head.status, head.reason, try r.outgoing(head.headers), body, r.keepAlive());
    }

    // Responding.

    /// The response headers, without hop-by-hop fields; with `age` as the
    /// Age field when given (RFC 9111 §4: replacing any stored one).
    fn responseHeaders(r: *Request, fields: []const Field, age: ?i64) ![]std.http.Header {
        return r.responseHeadersKeeping(fields, age, false);
    }

    /// As `responseHeaders`; `keep_ranges` keeps the parent's
    /// Accept-Ranges and Content-Range (a forwarded Range request's
    /// answer).
    fn responseHeadersKeeping(r: *Request, fields: []const Field, age: ?i64, keep_ranges: bool) ![]std.http.Header {
        return r.responseHeadersFiltered(fields, false, age, keep_ranges);
    }

    /// As `responseHeadersKeeping`; `filtered`: `fields` are all
    /// `http.sendable` already (a cached object's `send_fields`).
    fn responseHeadersFiltered(r: *Request, fields: []const Field, filtered: bool, age: ?i64, keep_ranges: bool) ![]std.http.Header {
        var out: std.ArrayList(std.http.Header) = try .initCapacity(r.arena, fields.len + 1);
        const ranges_own = cacheableMethod(r.method) and !keep_ranges;
        for (fields) |f| {
            if (!filtered and !http.sendable(f)) continue;
            // For GET and HEAD, ranges are burrow's own: it serves them
            // from the whole representation, whatever the parent supports.
            // Other methods' responses are passed on as they are.
            if (ranges_own and (std.ascii.eqlIgnoreCase(f.name, "Accept-Ranges") or std.ascii.eqlIgnoreCase(f.name, "Content-Range"))) continue;
            if (age != null and std.ascii.eqlIgnoreCase(f.name, "Age")) continue;
            out.appendAssumeCapacity(.{ .name = f.name, .value = f.value });
        }
        if (age) |a| out.appendAssumeCapacity(.{ .name = "Age", .value = try std.fmt.allocPrint(r.arena, "{d}", .{a}) });
        return out.items;
    }

    fn sendGot(r: *Request, got: Got, age: ?i64) !void {
        const obj = try CacheObj.create(r.h.gpa, .{
            .body = got.body,
            .req_fields = &.{},
            .resp_fields = got.fields,
            .code = got.status,
            .origin_code = got.origin_status orelse got.status,
            .request_time = got.req_time,
            .response_time = got.resp_time,
        });
        defer obj.release();
        return r.sendObj(obj, age);
    }

    /// A client's conditional GET or HEAD the response satisfies is
    /// answered 304 (RFC 9111 §4.3.2).
    fn sendNotModified(r: *Request, s: rfc.Stored, age: ?i64) !bool {
        if (!rfc.notModified(r.method, r.fields, s)) return false;
        var head: Head = .{ .status = 304, .headers = try r.responseHeaders(try rfc.notModifiedFields(r.arena, s.fields), age) };
        if (!try r.sendResponseHook(&head, false)) {
            try r.sendRulesFailure();
            return true;
        }
        r.starting(304);
        try r.ex.respondNoBody(304, head.reason, try r.outgoing(head.headers), r.keepAlive());
        return true;
    }

    fn sendObj(r: *Request, obj: *CacheObj, age: ?i64) !void {
        if (obj.sliced != null) return r.sendContent(obj.stored(), .{ .sliced = obj }, age);
        if (obj.on_disk) |od| return r.sendContent(obj.stored(), .{ .disk = od }, age);
        // Read for a stale hit that a whole response replaced.
        r.freeDiskPiece();
        if (obj.fill != null and !obj.complete()) return r.sendContent(obj.stored(), .{ .filling = obj }, age);
        return r.sendContent(obj.stored(), .{ .memory = obj.body }, age);
    }

    /// Where a response's content comes from.
    const Content = union(enum) {
        memory: []const u8,
        /// A body still arriving (`CacheObj.Fill`).
        filling: *CacheObj,
        /// A body in the disk tier's store (`OnDisk`).
        disk: *const OnDisk,
        /// A sliced object's, in its blocks (docs/slicing.md): the head's
        /// object.
        sliced: *const CacheObj,

        fn size(c: Content) u64 {
            return switch (c) {
                .memory => |b| b.len,
                .filling => |o| o.fill.?.total,
                .disk => |od| od.len,
                .sliced => |o| o.sliced.?.info.length,
            };
        }
    };

    /// Sends the response `s` with `content`: a 304 if the client's
    /// conditionals allow, else the whole of it, or the ranges the client
    /// asked for (RFC 9110 §14), or a 416.
    fn sendContent(r: *Request, s: rfc.Stored, content: Content, age: ?i64) !void {
        if (try r.sendNotModified(s, age)) return;
        var headers: std.ArrayList(std.http.Header) = .fromOwnedSlice(if (s.send_fields) |sf|
            try r.responseHeadersFiltered(sf, true, age, false)
        else
            try r.responseHeaders(s.fields, age));
        if (s.code == 304 or s.code == 204 or (s.code >= 100 and s.code < 200)) {
            var head: Head = .{ .status = s.code, .headers = headers.items };
            if (!try r.sendResponseHook(&head, false)) return r.sendRulesFailure();
            r.starting(s.code);
            return r.ex.respondNoBody(s.code, head.reason, try r.outgoing(head.headers), r.keepAlive());
        }
        const size = content.size();
        const plan = try rfc.rangePlan(r.arena, r.method, r.fields, s, size);
        // §14.3: a 200 to a GET or HEAD says ranges of it can be asked for.
        if (s.code == 200 and cacheableMethod(r.method)) try headers.append(r.arena, .{ .name = "Accept-Ranges", .value = "bytes" });
        switch (plan) {
            .full => {
                var head: Head = .{ .status = s.code, .headers = headers.items };
                if (!try r.sendResponseHook(&head, madeHere(s))) return r.sendRulesFailure();
                // A body from `setBody` (on a response burrow made).
                if (head.body) |b| return r.respondWhole(head, b);
                r.starting(head.status);
                var bw = try r.ex.respondStreaming(head.status, head.reason, try r.outgoing(head.headers), size, r.keepAlive());
                try r.writeContent(&bw, content, .{ .start = 0, .end = size });
                r.armWrite();
                try bw.end();
            },
            .unsatisfiable => {
                var head: Head = .{
                    .status = 416,
                    .headers = try r.arena.dupe(std.http.Header, &.{
                        .{ .name = "Content-Range", .value = try rfc.contentRange(r.arena, null, size) },
                        .{ .name = "Content-Type", .value = "text/plain; charset=utf-8" },
                    }),
                    .body = "Range Not Satisfiable",
                };
                if (!try r.sendResponseHook(&head, true)) return r.sendRulesFailure();
                r.noteRange(.not_satisfiable);
                try r.respondWhole(head, head.body orelse "");
            },
            .partial => |ranges| {
                if (ranges.len == 1) {
                    // §15.3.7.1: one part, described by Content-Range.
                    try headers.append(r.arena, .{ .name = "Content-Range", .value = try rfc.contentRange(r.arena, ranges[0], size) });
                    var head: Head = .{ .status = 206, .headers = headers.items };
                    if (!try r.sendResponseHook(&head, false)) return r.sendRulesFailure();
                    r.noteRange(.single);
                    r.starting(206);
                    var bw = try r.ex.respondStreaming(206, head.reason, try r.outgoing(head.headers), ranges[0].len(), r.keepAlive());
                    try r.writeContent(&bw, content, ranges[0]);
                    r.armWrite();
                    return bw.end();
                }
                // §15.3.7.2, §14.6: multipart/byteranges, each part with the
                // representation's Content-Type and its own Content-Range.
                var boundary_bytes: [12]u8 = undefined;
                r.h.io.random(&boundary_bytes);
                const boundary = try std.fmt.allocPrint(r.arena, "{x}", .{&boundary_bytes});
                const ctype = http.get(s.fields, "Content-Type");
                const part_heads = try r.arena.alloc([]const u8, ranges.len);
                var total: u64 = 0;
                for (ranges, part_heads, 0..) |range, *ph, i| {
                    ph.* = try std.fmt.allocPrint(r.arena, "{s}--{s}\r\n{s}{s}{s}Content-Range: {s}\r\n\r\n", .{
                        if (i == 0) "" else "\r\n",
                        boundary,
                        if (ctype != null) "Content-Type: " else "",
                        ctype orelse "",
                        if (ctype != null) "\r\n" else "",
                        try rfc.contentRange(r.arena, range, size),
                    });
                    total += ph.len + range.len();
                }
                const tail = try std.fmt.allocPrint(r.arena, "\r\n--{s}--\r\n", .{boundary});
                total += tail.len;
                // The rules see the representation's fields; the
                // multipart Content-Type is burrow's.
                var head: Head = .{ .status = 206, .headers = headers.items };
                if (!try r.sendResponseHook(&head, false)) return r.sendRulesFailure();
                r.noteRange(.multipart);
                r.starting(206);
                var out: std.ArrayList(std.http.Header) = .empty;
                for (head.headers) |hd| if (!std.ascii.eqlIgnoreCase(hd.name, "Content-Type")) try out.append(r.arena, hd);
                try out.append(r.arena, .{ .name = "Content-Type", .value = try std.fmt.allocPrint(r.arena, "multipart/byteranges; boundary={s}", .{boundary}) });
                var bw = try r.ex.respondStreaming(206, head.reason, try r.outgoing(out.items), total, r.keepAlive());
                for (ranges, part_heads) |range, ph| {
                    r.armWrite();
                    try bw.writer().writeAll(ph);
                    try r.writeContent(&bw, content, range);
                }
                r.armWrite();
                try bw.writer().writeAll(tail);
                try bw.end();
            },
        }
    }

    /// Writes `bytes` past `w`'s buffer, with whatever it holds: `writeAll`
    /// would copy a part that fits the body writer's buffer (64 KiB) into
    /// it first. The connection's writer still gathers a small one with
    /// the head, and sends a large one with it in one syscall.
    fn passOn(w: *std.Io.Writer, bytes: []const u8) !void {
        var rest = bytes;
        while (rest.len > 0) rest = rest[try w.vtable.drain(w, &.{rest}, 1)..];
    }

    /// Writes bytes `range` of `content`. What is in memory goes in one
    /// write: its deadline is for progress (the watchdog extends it while
    /// the client acknowledges data), so a slow client that keeps reading
    /// is not cut off, and the kernel gets the whole body at once (eight
    /// 128 KiB writes of a 1 MiB body cost a third more kernel time).
    fn writeContent(r: *Request, bw: *Body, content: Content, range: rfc.ByteRange) !void {
        if (bw.isEliding()) return bw.writer().splatByteAll(0, @intCast(range.len()));
        switch (content) {
            .memory => |body| {
                r.armWrite();
                try passOn(bw.writer(), body[@intCast(range.start)..@intCast(range.end)]);
            },
            .filling => |obj| {
                // Each part as it arrives: waiting on the parent, not the
                // client. If the fill fails, the response is cut short
                // and the connection closed (RFC 9112 §8).
                const f = obj.fill.?;
                if (f.windowed()) return r.writeShared(bw, obj, range);
                const end: usize = @intCast(range.end);
                var pos: usize = @intCast(range.start);
                while (pos < end) {
                    r.deadline.disarm();
                    const there = f.wait(pos) catch {
                        r.armWrite();
                        return r.cutShort();
                    };
                    const upto = @min(there, end);
                    r.armWrite();
                    try passOn(bw.writer(), f.buf[pos..upto]);
                    pos = upto;
                    // What is written is sent before waiting again.
                    r.armWrite();
                    try bw.writer().flush();
                }
            },
            .disk => |od| try r.writeFromDisk(bw, od, range),
            .sliced => |o| try r.writeSliced(bw, o, range),
        }
    }

    /// Bytes `range` of a sliced object (docs/slicing.md): block by block,
    /// each from its own store, a fragment at a time (`writeFromDisk`), or,
    /// missing, from the parent: a run of the missing blocks from there on
    /// (`fetchRun`), each block sent and written to its store as it
    /// comes (step 3). A run that cannot be had, or a damaged fragment,
    /// cuts the response short.
    fn writeSliced(r: *Request, bw: *Body, obj: *const CacheObj, range: rfc.ByteRange) !void {
        if (range.end <= range.start) return;
        const sl = obj.sliced.?;
        const set = r.slicedSet() orelse return r.diskCut();
        const bb: u64 = sl.info.block_bytes;
        // Each block's manifest read into a scratch arena of its own,
        // reset for the next: a long object does not grow the request's.
        var scratch: std.heap.ArenaAllocator = .init(r.h.gpa);
        defer scratch.deinit();
        var i = range.start / bb;
        while (i * bb < range.end) : (i += 1) {
            const from = i * bb;
            const sub: rfc.ByteRange = .{ .start = @max(range.start, from) - from, .end = @min(range.end, from + sl.info.blockLen(i)) - from };
            if (r.sliced_run) |cur| if (cur.next == i) {
                try r.runBlock(bw, sub);
                continue;
            };
            r.endRun();
            _ = scratch.reset(.retain_capacity);
            if (try set.block(scratch.allocator(), sl, i)) |od| {
                // (Not while there is no room to read it whole.)
                if (try set.blockDue(scratch.allocator(), sl, i, &od) and try r.pieceRoom(&od)) if (set.beginRewrite(sl, i)) |w| {
                    try r.rewriteBlock(bw, &od, sub, w);
                    continue;
                };
                try r.writeFromDisk(bw, &od, sub);
                continue;
            }
            switch (try r.fetchRun(obj, i, (range.end - 1) / bb)) {
                .run => |sr| r.sliced_run = sr,
                .changed => {
                    // The parent no longer has it as the head says: the
                    // head goes, and the next request fetches it whole.
                    r.named_cache.?.drop(sl.key);
                    return r.cutShort();
                },
                .failed => {
                    if (test_failed_run_drops) r.named_cache.?.drop(sl.key);
                    return r.cutShort();
                },
            }
            try r.runBlock(bw, sub);
        }
    }

    /// Block `od`, about to be written over, read whole and written again
    /// by `w` as it is served (`sub` of it to the client): so a sliced
    /// object read often lives on as a whole one does (docs/slicing.md,
    /// step 3). A client that fails meanwhile: the block is read to its
    /// end even so, then the error returned. A fragment that cannot be
    /// read: the rewrite given up, and the response cut short.
    fn rewriteBlock(r: *Request, bw: *Body, od: *const OnDisk, sub: rfc.ByteRange, w: *DiskSet.Slicer) !void {
        defer w.destroy();
        var client_err: ?anyerror = null;
        var start: u64 = 0;
        for (od.frags, 0..) |f, i| {
            const from = start;
            start += f.len;
            const piece = r.diskPiece(od, i) catch return r.diskCut();
            w.feed(piece);
            const lo = @max(from, sub.start);
            const hi = @min(start, sub.end);
            if (client_err == null and lo < hi and !bw.isEliding()) {
                r.armWrite();
                passOn(bw.writer(), piece[cast(usize, lo - from)..cast(usize, hi - from)]) catch |err| {
                    client_err = err;
                };
            }
        }
        if (client_err) |err| return err;
    }

    fn slicedSet(r: *const Request) ?*DiskSet {
        const c = r.named_cache orelse return null;
        return (c.disk orelse return null).get();
    }

    /// A run of a sliced object's missing blocks being fetched from the
    /// parent (docs/slicing.md, step 3), `next` to `last`, written to the
    /// stores as they come (`writer`).
    const SlicedRun = struct {
        got: Got,
        writer: *DiskSet.Slicer,
        next: u64,
        last: u64,
        /// A 200 (a parent that ignores Range): bytes to read past before
        /// block `next`.
        skip: u64,
        buf: []u8,
    };

    /// The most blocks a run asks for (docs/slicing.md, "Filling").
    const max_run_blocks = 4;
    /// The most of a 200 (a parent that ignores Range) read past to reach
    /// a run: further in, the run is not had.
    const max_run_skip = 64 << 20;

    /// Asks the parent for the run of blocks of `obj` (sliced) from
    /// `first`, which is missing, through the next ones missing, up to
    /// `last_needed` and `max_run_blocks`: with Range, and If-Range its
    /// validator (RFC 9110 §13.1.5). Taken if it is those bytes of the same
    /// representation (§15.3.7.3): a 206 for exactly them, or a 200 of the
    /// whole with the same strong validator, the run within `max_run_skip`
    /// of its start. `.changed` if it shows another representation, or
    /// none (a 404); `.failed` if the parent failed (a 5xx, none
    /// answering), or the run cannot be had for now.
    fn fetchRun(r: *Request, obj: *const CacheObj, first: u64, last_needed: u64) !RunFetch {
        const io = r.h.io;
        const sl = obj.sliced.?;
        const rule = r.rule orelse return .failed;
        const set = r.slicedSet() orelse return .failed;
        const s = obj.stored();
        const validator = rfc.ifRangeValue(s) orelse return .failed;
        var last = first;
        {
            var scratch: std.heap.ArenaAllocator = .init(r.h.gpa);
            defer scratch.deinit();
            while (last < last_needed and last - first + 1 < max_run_blocks) : (last += 1) {
                _ = scratch.reset(.retain_capacity);
                if (try set.hasBlock(scratch.allocator(), sl, last + 1)) break;
            }
        }
        const bb: u64 = sl.info.block_bytes;
        const start = first * bb;
        const end = @min((last + 1) * bb, sl.info.length);
        const vals = [_]Field{
            .{ .name = "Range", .value = try std.fmt.allocPrint(r.arena, "bytes={d}-{d}", .{ start, end - 1 }) },
            .{ .name = "If-Range", .value = validator },
        };
        var got = r.fetchFromParents(rule, &vals, .{ .catch_up = true });
        var kept = false;
        defer if (!kept) got.finish(io);
        // No parent answered, or it failed (RFC 9110 §15.6): the head and
        // its blocks stand; only this request goes without.
        if (got.failed or 500 <= got.status) return .failed;
        const body = got.stream orelse return .failed;
        var skip: u64 = 0;
        switch (got.status) {
            206 => {
                const want = try rfc.contentRange(r.arena, .{ .start = start, .end = end }, sl.info.length);
                const have = http.get(got.fields, "Content-Range") orelse return .changed;
                if (!std.mem.eql(u8, std.mem.trim(u8, have, " \t"), want)) return .changed;
                if (body.content_length) |n| if (n != end - start) return .changed;
            },
            200 => {
                if (body.content_length != sl.info.length) return .changed;
                // Right, but too far in to read past: not had this time.
                if (max_run_skip < start) return if (rfc.sameStrongValidator(s, got.fields)) .failed else .changed;
                skip = start;
            },
            // A 404, a 410: the object is gone (or moved) at the parent.
            else => return .changed,
        }
        if (!test_run_any_validator and !rfc.sameStrongValidator(s, got.fields)) return .changed;
        const writer = set.beginRun(sl.key, sl.info, first) orelse return .failed;
        kept = true;
        return .{ .run = .{ .got = got, .writer = writer, .next = first, .last = last, .skip = skip, .buf = try r.arena.alloc(u8, 64 * 1024) } };
    }

    /// What `fetchRun` had: the run; the parent has another
    /// representation now (or none), so the head goes; or the parent failed,
    /// and the head stays.
    const RunFetch = union(enum) {
        run: SlicedRun,
        changed,
        failed,
    };

    /// Block `run.next` of the run under way, read whole from the parent
    /// and written to its store; its bytes `sub` (within the block) sent.
    /// A client gone meanwhile does not stop the block: it is read to its
    /// end, then the error returned. The run ends after its last block.
    fn runBlock(r: *Request, bw: *Body, sub: rfc.ByteRange) !void {
        const sr = &r.sliced_run.?;
        const sl_info = sr.writer.info;
        r.deadline.disarm();
        while (0 < sr.skip) {
            const n = sr.got.read(sr.buf[0..cast(usize, @min(sr.buf.len, sr.skip))]) catch |err| return r.runFailed(err);
            if (n == 0) return r.runFailed(error.ParentFailed);
            sr.skip -= n;
        }
        const len = sl_info.blockLen(sr.next);
        var at: u64 = 0;
        var client_err: ?anyerror = null;
        while (at < len) {
            r.deadline.disarm();
            const n = sr.got.read(sr.buf[0..cast(usize, @min(sr.buf.len, len - at))]) catch |err| return r.runFailed(err);
            if (n == 0) return r.runFailed(error.ParentFailed);
            sr.writer.feed(sr.buf[0..n]);
            const lo = @max(at, sub.start);
            const hi = @min(at + n, sub.end);
            if (client_err == null and lo < hi and !bw.isEliding()) {
                r.armWrite();
                passOn(bw.writer(), sr.buf[cast(usize, lo - at)..cast(usize, hi - at)]) catch |err| {
                    client_err = err;
                };
            }
            at += n;
        }
        sr.next += 1;
        if (sr.last < sr.next) r.endRun();
        r.armWrite();
        if (client_err) |err| return err;
    }

    fn runFailed(r: *Request, err: anyerror) error{ParentBodyFailed} {
        if (r.sliced_run) |*sr| sr.got.bodyFailed(err);
        storm.print("burrow: parent body for {s} (a run of blocks): {s}\n", .{ r.from_uri, @errorName(err) });
        r.endRun();
        return r.cutShort();
    }

    /// Ends the run under way, if any: a block it left half read is not
    /// written.
    fn endRun(r: *Request) void {
        var sr = r.sliced_run orelse return;
        r.sliced_run = null;
        sr.writer.destroy();
        sr.got.finish(r.h.io);
    }

    /// Before a hit on a sliced object's head is answered: the first block
    /// the answer sends is read (its first fragment, checked), or, missing,
    /// fetched (`fetchRun`, kept for `writeSliced`). If that cannot be
    /// had (the parent has another representation now), the head is
    /// dropped and the hit is a miss. An answer with no bytes of the body
    /// (HEAD, a 304, a 416) needs none. Blocks missing further on are
    /// fetched as they are reached.
    fn slicedReady(r: *Request, obj: *const CacheObj, sl: *const Sliced) !bool {
        if (test_no_first_read or !std.mem.eql(u8, r.method, "GET")) return true;
        // Its first run is this request's already (`headFrom206`).
        if (r.sliced_run != null) return true;
        const s = obj.stored();
        if (rfc.notModified(r.method, r.fields, s)) return true;
        const set = r.slicedSet() orelse return false;
        const whole = [_]rfc.ByteRange{.{ .start = 0, .end = sl.info.length }};
        const ranges: []const rfc.ByteRange = switch (try rfc.rangePlan(r.arena, r.method, r.fields, s, sl.info.length)) {
            .full => &whole,
            .unsatisfiable => return true,
            .partial => |rs| rs,
        };
        const bb: u64 = sl.info.block_bytes;
        var scratch: std.heap.ArenaAllocator = .init(r.h.gpa);
        defer scratch.deinit();
        // The control: step 2's way, any block missing makes it a miss.
        if (test_refetch_whole) for (ranges) |range| {
            if (range.end <= range.start) continue;
            var i = range.start / bb;
            while (i * bb < range.end) : (i += 1) {
                _ = scratch.reset(.retain_capacity);
                if (!try set.hasBlock(scratch.allocator(), sl, i)) return r.slicedGone(sl);
            }
        };
        const first = ranges[0];
        if (first.end <= first.start) return true;
        const i = first.start / bb;
        if (try set.block(scratch.allocator(), sl, i)) |od| {
            const at = first.start - i * bb;
            var end: u64 = 0;
            for (od.frags, 0..) |f, fi| {
                const from = end;
                end += f.len;
                if (end <= at) continue;
                r.readyPart(&od, fi, at - from, @min(first.end - i * bb, end) - from) catch |err| switch (err) {
                    // Damaged (and dropped by the store): fetched below.
                    error.DiskReadFailed => {
                        r.freeDiskPiece();
                        break;
                    },
                    error.OutOfMemory => return err,
                };
                return true;
            }
        }
        switch (try r.fetchRun(obj, i, (first.end - 1) / bb)) {
            .run => |sr| r.sliced_run = sr,
            .changed => return r.slicedGone(sl),
            // A miss (asked for whole, or as sliceRangeMiss asks), the
            // head kept: if the parent fails again, the client has its
            // error; if not, its answer.
            .failed => return if (test_failed_run_drops) r.slicedGone(sl) else false,
        }
        return true;
    }

    /// A stale object served in place of a parent's failure (RFC 9111
    /// §4.2.4): a sliced one only if its first block can be read or
    /// fetched, else the failure, never a response cut short at once.
    fn sendStale(r: *Request, obj: *CacheObj) !void {
        if (obj.sliced) |sl| if (!test_stale_unchecked) if (!try r.slicedReady(obj, sl)) return r.sendError(code_connect_failure);
        return r.sendObj(obj, rfc.currentAge(obj.stored(), r.now));
    }

    /// A Range miss in a sliced rule (docs/slicing.md, "Filling", step 3):
    /// the parent is asked for the block-aligned run around the client's
    /// range (one range, `bytes=A-B` or `bytes=A-`; at most
    /// `max_run_blocks`), without If-Range. A 206 of a representation
    /// longer than one block, storable as a 200 would be (RFC 9111 §3.3
    /// lets a stored 206 stand for an incomplete 200), with a strong
    /// validator and no Vary, is sliced: its head written (or, written
    /// meanwhile for the same representation, its id taken), the run's
    /// blocks written as they pass, and the client answered from them, and
    /// from runs for the rest. Anything else (a 200, one block or less):
    /// false, nothing sent, and the miss goes on as in any rule, with
    /// another parent request: only a collapsed fetch can share or keep a
    /// response this size (`shareable`), and this is not one.
    fn sliceRangeMiss(r: *Request, rule: *const remap.Rule, cache: *const NamedCache, key: []const u8) !bool {
        const ask = try r.runAsked(rule.slice_bytes) orelse return false;
        const vals = [_]Field{.{ .name = "Range", .value = ask.range }};
        var got = r.fetchFromParents(rule, &vals, .{});
        const head = r.headFrom206(cache, key, &got, ask, null) catch |err| {
            got.finish(r.h.io);
            return err;
        } orelse {
            got.finish(r.h.io);
            return false;
        };
        defer head.release();
        r.result = .miss;
        try r.sendObj(head, null);
        return true;
    }

    /// The block-aligned run around the client's one byte range, in blocks
    /// of `bb`: up to `max_run_blocks`, as a Range field value. Null for
    /// anything but one range (`bytes=A-B` or `bytes=A-`) of a GET, and for
    /// one too far on (`blockRun`).
    fn runAsked(r: *Request, bb: u64) !?RunAsk {
        if (!std.mem.eql(u8, r.method, "GET")) return null;
        const spec = parseByteRange(http.get(r.fields, "Range") orelse return null) orelse return null;
        const blocks = blockRun(spec.start, spec.end, bb) orelse return null;
        return .{ .first = blocks.first, .last = blocks.last, .bb = bb, .range = try std.fmt.allocPrint(r.arena, "bytes={d}-{d}", .{ blocks.first * bb, blocks.end - 1 }) };
    }

    /// The blocks of `bb` bytes around `start` to `last_byte` (null: to
    /// the end), at most `max_run_blocks`, and where the last one ends.
    /// Null if that is past what a u64 holds: the positions are the
    /// client's word, any number that parses (RFC 9110 §14.1.1).
    fn blockRun(start: u64, last_byte: ?u64, bb: u64) ?struct { first: u64, last: u64, end: u64 } {
        const first = start / bb;
        const most = std.math.add(u64, first, max_run_blocks - 1) catch return null;
        const last = if (last_byte) |b| @min(b / bb, most) else most;
        const after = std.math.add(u64, last, 1) catch return null;
        return .{ .first = first, .last = last, .end = std.math.mul(u64, after, bb) catch return null };
    }

    const RunAsk = struct { first: u64, last: u64, bb: u64, range: []const u8 };

    /// A parent's 206 to `ask`, made a sliced object's head (docs/slicing.md,
    /// step 3 and 4): if it is exactly that run, of a representation longer
    /// than one block, with a strong validator and no Vary, and storable as
    /// its 200 would be (RFC 9111 §3.3 lets a stored 206 stand for an
    /// incomplete 200). Its head is written at once with a new id (or, one
    /// of the same representation stored meanwhile, that one's id taken),
    /// and the run is this request's (`sliced_run`, which takes `got`).
    /// Returned with a reference the caller releases. Null: `got` is left
    /// as it was. `prev`: the head it replaces (a revalidation's).
    fn headFrom206(r: *Request, cache: *const NamedCache, key: []const u8, got: *Got, ask: RunAsk, prev: ?*const Sliced) !?*CacheObj {
        const io = r.h.io;
        const set = (cache.disk orelse return null).get() orelse return null;
        if (r.h.purgedSince(key, r.began)) return null;
        const body = got.stream orelse return null;
        if (got.transform != null or got.status != 206) return null;
        const bb = ask.bb;
        const cr = parseContentRange(http.get(got.fields, "Content-Range") orelse return null) orelse return null;
        if (cr.start != ask.first * bb or cr.end + 1 != @min((ask.last + 1) * bb, cr.total)) return null;
        if (body.content_length != cr.end + 1 - cr.start) return null;
        // As the 200 it stands for (RFC 9110 §15.3.7): no Content-Range,
        // and the complete length.
        var fields = try storedFields(r.arena, got.fields);
        fields = try http.set(r.arena, fields, "Content-Range", null);
        fields = try http.set(r.arena, fields, "Content-Length", try std.fmt.allocPrint(r.arena, "{d}", .{cr.total}));
        if (http.get(fields, "Vary") != null) return null;
        const cc = try rfc.responseCacheControl(r.arena, fields);
        if (!r.mayStore("GET", r.fields, r.req_cc, 200, fields, cc)) return null;
        const s: rfc.Stored = .{ .code = 200, .fields = fields, .cc = cc, .request_time = got.req_time, .response_time = got.resp_time };
        if (rfc.ifRangeValue(s) == null) return null;
        // One block or less: not sliced.
        if (cr.total <= bb) return null;
        // Another request's head for this representation: its id, not a
        // second head that would strand its blocks.
        if (try cache.peekAt(key)) |found| {
            var cur = found;
            if (cur.sliced) |sl| if (sl.info.length == cr.total and sl.info.block_bytes == bb and rfc.sameStrongValidator(cur.stored(), fields)) {
                // By value: `cur` may be released below.
                const info = sl.info;
                // A validation answered with the head's own representation
                // (a parent that ignored the condition): the head
                // freshened with its fields, as a 304 would (RFC 9111
                // §4.3.4), so it is not validated again at every request.
                if (prev != null and !test_no_run_freshen) {
                    if (freshenStored(r.arena, cur.resp_fields, fields, got.resp_time) catch null) |ff| {
                        const fo = r.storeFreshened(cache, key, cur, got.*, ff) catch |err| {
                            cur.release();
                            return err;
                        };
                        cur.release();
                        cur = fo;
                    }
                }
                const w = set.beginRun(key, info, ask.first) orelse {
                    cur.release();
                    return null;
                };
                r.sliced_run = .{ .got = got.*, .writer = w, .next = ask.first, .last = @min(ask.last, info.blocks() - 1), .skip = 0, .buf = try r.arena.alloc(u8, 64 * 1024) };
                return cur;
            };
            cur.release();
        }
        const slicer = set.beginSlice(io, key, cr.total, cast(u32, bb)) orelse return null;
        // The control of step 4's check: the old representation's id kept,
        // so its blocks pass for the new one's.
        if (test_keep_slice_id) if (prev) |p| {
            slicer.info.id = p.info.id;
        };
        slicer.index = ask.first;
        slicer.fed = ask.first * bb;
        const obj = CacheObj.create(r.h.gpa, .{
            .body = "",
            .req_fields = r.fields,
            .resp_fields = fields,
            .code = 200,
            .origin_code = got.origin_status orelse 206,
            .proxy = got.proxy,
            .request_time = got.req_time,
            .response_time = got.resp_time,
            .storable = true,
            .sliced = &.{ .info = slicer.info, .key = key },
        }) catch |err| {
            slicer.destroy();
            return err;
        };
        _ = slicer.keepHead(obj);
        if (r.h.purgedSince(key, r.began)) cache.drop(key);
        r.sliced_run = .{ .got = got.*, .writer = slicer, .next = ask.first, .last = @min(ask.last, slicer.info.blocks() - 1), .skip = 0, .buf = try r.arena.alloc(u8, 64 * 1024) };
        return obj;
    }

    /// A sliced hit that cannot be answered: its head dropped, a miss.
    fn slicedGone(r: *Request, sl: *const Sliced) bool {
        r.named_cache.?.drop(sl.key);
        return false;
    }

    /// Bytes `range` of a body in the disk tier's store, in fragments
    /// (docs/index-size.md, step 7C): each fragment the range touches read
    /// whole and checked before any of it is sent, the first before the
    /// head was (`readFirst`); in smaller pieces with no room for that
    /// (`writeInPieces`). A read that fails after that cuts the
    /// response short and closes the connection (RFC 9112 §8); in h2 the
    /// stream is reset (RFC 9113 §8.1).
    fn writeFromDisk(r: *Request, bw: *Body, od: *const OnDisk, range: rfc.ByteRange) !void {
        if (range.end <= range.start) return;
        var start: u64 = 0;
        for (0..od.parts()) |i| {
            const end = start + od.partLen(i);
            const from = start;
            start = end;
            if (end <= range.start) continue;
            if (range.end <= from) break;
            const lo = @max(from, range.start) - from;
            const hi = @min(end, range.end) - from;
            if (!try r.pieceRoom(od)) {
                try r.writeInPieces(bw, od, i, lo, hi);
                continue;
            }
            const piece = r.diskPiece(od, i) catch return r.diskCut();
            r.armWrite();
            try passOn(bw.writer(), piece[cast(usize, lo)..cast(usize, hi)]);
        }
    }

    /// Bytes `lo` to `hi` of part `i` of `od`, for which there is no room:
    /// a small piece at a time. Its CRC is the whole part's, so all of it
    /// is sent as it is read, but for the last piece, which waits for the
    /// CRC: damaged, the response never looks complete. Some of it is sent
    /// once the part was read through and found whole (`checkPart`).
    fn writeInPieces(r: *Request, bw: *Body, od: *const OnDisk, i: usize, lo: u64, hi: u64) !void {
        const p = &r.disk_piece;
        const at: DiskPiece.Part = .of(od, i);
        const whole = lo == 0 and hi == od.partLen(i);
        if (!whole) r.checkPart(od, i) catch |err| switch (err) {
            error.DiskReadFailed => return r.diskCut(),
            error.OutOfMemory => return err,
        };
        const buf = try r.smallPiece();
        var reader = od.partReader(i, lo);
        var bytes: []const u8 = "";
        if (whole and p.begunAt(at)) {
            const b = p.begun.?;
            // The object it was begun for may be gone (`od` has the same
            // fragment).
            const frags = reader.frags;
            reader = b.reader;
            reader.frags = frags;
            bytes = b.bytes;
        }
        p.begun = null;
        var left = hi - lo;
        while (0 < left) {
            if (bytes.len == 0) bytes = od.readPart(&reader, buf[0..cast(usize, @min(left, buf.len))]) catch return r.diskCut();
            r.armWrite();
            try passOn(bw.writer(), bytes);
            left -= bytes.len;
            bytes = "";
        }
    }

    /// Reads part `i` of `od` through, a small piece at a time, unless
    /// that was done: fails if its CRC does not match.
    fn checkPart(r: *Request, od: *const OnDisk, i: usize) error{ OutOfMemory, DiskReadFailed }!void {
        const at: DiskPiece.Part = .of(od, i);
        const p = &r.disk_piece;
        if (p.checked) |c| if (std.meta.eql(c, at)) return;
        if (test_range_unchecked) return;
        const buf = try r.smallPiece();
        p.begun = null;
        var reader = od.partReader(i, 0);
        while (0 < reader.remaining()) _ = try od.readPart(&reader, buf);
        p.checked = at;
    }

    /// The buffer for small pieces, and the request counted as one that
    /// needed it.
    fn smallPiece(r: *Request) error{OutOfMemory}![]u8 {
        const p = &r.disk_piece;
        if (p.small.len == 0) {
            p.small = try r.h.gpa.alloc(u8, held_min_bytes);
            cacheobj.outside.add(p.small.len);
        }
        if (!p.counted) _ = r.h.in_pieces.fetchAdd(1, .monotonic);
        p.counted = true;
        return p.small;
    }

    /// Before the head is sent: bytes `lo` to `hi` of part `i` can be read.
    fn readyPart(r: *Request, od: *const OnDisk, i: usize, lo: u64, hi: u64) error{ OutOfMemory, DiskReadFailed }!void {
        if (try r.pieceRoom(od)) {
            _ = try r.diskPiece(od, i);
            return;
        }
        if (lo != 0 or hi != od.partLen(i)) return r.checkPart(od, i);
        const buf = try r.smallPiece();
        r.disk_piece.begun = null;
        var reader = od.partReader(i, 0);
        const bytes = try od.readPart(&reader, buf);
        r.disk_piece.begun = .{ .at = .of(od, i), .reader = reader, .bytes = bytes };
    }

    /// Reads the first fragment the answer to this request needs of `obj`,
    /// a hit in fragments, before its head is sent. False if it cannot be
    /// read (damaged, or overwritten since the lookup): the hit is a miss.
    /// An answer with no bytes of the body (HEAD, a 304, a 416) needs none.
    fn readFirst(r: *Request, obj: *const CacheObj, od: *const OnDisk) !bool {
        if (test_no_first_read or !std.mem.eql(u8, r.method, "GET")) return true;
        const s = obj.stored();
        if (rfc.notModified(r.method, r.fields, s)) return true;
        const first: rfc.ByteRange = switch (try rfc.rangePlan(r.arena, r.method, r.fields, s, od.len)) {
            .full => .{ .start = 0, .end = od.len },
            .unsatisfiable => return true,
            .partial => |ranges| ranges[0],
        };
        var end: u64 = 0;
        for (0..od.parts()) |i| {
            const from = end;
            end += od.partLen(i);
            if (end <= first.start) continue;
            r.readyPart(od, i, first.start - from, @min(first.end, end) - from) catch |err| switch (err) {
                error.DiskReadFailed => {
                    r.freeDiskPiece();
                    return false;
                },
                error.OutOfMemory => return err,
            };
            break;
        }
        return true;
    }

    /// Whether there is room for `od`'s fragments, one at a time: the
    /// buffer for them, counted as held until the request ends. Never for
    /// a record's body, for which there was none (`DiskTier.findWithin`).
    fn pieceRoom(r: *Request, od: *const OnDisk) error{OutOfMemory}!bool {
        if (od.record != null) return false;
        const p = &r.disk_piece;
        const need = od.longestFragment();
        if (need <= p.buf.len) return true;
        if (!cacheobj.outside.take(need, if (need <= held_min_bytes) 0 else r.heldLimit(false))) return false;
        errdefer cacheobj.outside.sub(need);
        const buf = try r.h.gpa.alloc(u8, need);
        cacheobj.outside.sub(p.buf.len);
        r.h.gpa.free(p.buf);
        p.buf = buf;
        p.held = null;
        return true;
    }

    /// Fragment `i` of `od`, for which there is room (`pieceRoom`), read
    /// whole and checked: the one held, if it is that one (a 304's object
    /// has the fragments of the one it freshened).
    fn diskPiece(r: *Request, od: *const OnDisk, i: usize) error{DiskReadFailed}![]const u8 {
        const p = &r.disk_piece;
        const at: DiskPiece.Part = .of(od, i);
        if (p.held) |h| if (std.meta.eql(h.at, at)) return h.bytes;
        p.held = null;
        const bytes = try od.readFragment(i, p.buf);
        p.held = .{ .at = at, .bytes = bytes };
        return bytes;
    }

    fn freeDiskPiece(r: *Request) void {
        const p = &r.disk_piece;
        cacheobj.outside.sub(p.buf.len + p.small.len);
        r.h.gpa.free(p.buf);
        r.h.gpa.free(p.small);
        p.* = .{ .counted = p.counted };
    }

    /// Bytes `range` of a shared body (`CacheObj.Fill.windowed`): from
    /// the window while this client keeps up with it, and the rest from
    /// the parent (`catchUp`).
    fn writeShared(r: *Request, bw: *Body, obj: *CacheObj, range: rfc.ByteRange) !void {
        const f = obj.fill.?;
        const end: usize = @intCast(range.end);
        var pos: usize = @intCast(range.start);
        if (pos == end) return;
        var reader: CacheObj.Fill.Reader = .{};
        if (f.attach(&reader, pos)) {
            defer f.detach(&reader);
            while (pos < end) {
                const n = r.copyShared(bw, f, &reader, end - pos) catch |err| switch (err) {
                    error.Behind => break,
                    error.FillFailed => return r.cutShort(),
                    else => |e| return e,
                };
                pos += n;
            }
        }
        if (pos < end) try r.catchUp(bw, obj, pos, end);
    }

    /// Copies what there is for `reader` (up to `max` bytes) into the
    /// client's buffer; if nothing yet, sends what is buffered and waits
    /// for it.
    fn copyShared(r: *Request, bw: *Body, f: *CacheObj.Fill, reader: *CacheObj.Fill.Reader, max: usize) !usize {
        r.armWrite();
        var dest = try bw.writer().writableSliceGreedy(1);
        var n = try f.copy(reader, dest[0..@min(dest.len, max)], false);
        if (n == null) {
            try bw.writer().flush();
            dest = try bw.writer().writableSliceGreedy(1);
            // Waiting on the parent, not the client.
            r.deadline.disarm();
            n = try f.copy(reader, dest[0..@min(dest.len, max)], true);
        }
        bw.writer().advance(n.?);
        return n.?;
    }

    /// Bytes `pos` to `end` of a shared body, for a client that fell
    /// behind its window (or came too late, or asked too far ahead):
    /// asked of the parent with Range (RFC 9110 §14.2), as long as the
    /// representation is still the one being sent (If-Range, §13.1.5).
    /// An answer whose content cannot be combined with what was sent
    /// (§15.3.7.3) cuts the response short; a 200 to the same
    /// representation (a parent that ignores Range) is read from `pos`.
    fn catchUp(r: *Request, bw: *Body, obj: *CacheObj, pos: usize, end: usize) !void {
        const io = r.h.io;
        const rule = r.rule orelse return r.cutShort();
        const s = obj.stored();
        const validator = rfc.ifRangeValue(s) orelse return r.cutShort();
        const total = obj.fill.?.total;
        const vals = [_]Field{
            .{ .name = "Range", .value = try std.fmt.allocPrint(r.arena, "bytes={d}-{d}", .{ pos, end - 1 }) },
            .{ .name = "If-Range", .value = validator },
        };
        // What was written goes before waiting on the parent.
        r.armWrite();
        try bw.writer().flush();
        var got = r.fetchFromParents(rule, &vals, .{ .catch_up = true });
        defer got.finish(io);
        const body = got.stream orelse return r.cutShort();
        var skip: usize = 0;
        switch (got.status) {
            206 => {
                const want = try rfc.contentRange(r.arena, .{ .start = pos, .end = end }, total);
                const have = http.get(got.fields, "Content-Range") orelse return r.cutShort();
                if (!std.mem.eql(u8, std.mem.trim(u8, have, " \t"), want)) return r.cutShort();
                if (body.content_length) |n| if (n != end - pos) return r.cutShort();
            },
            200 => {
                if (body.content_length != total) return r.cutShort();
                skip = pos;
            },
            else => return r.cutShort(),
        }
        if (!rfc.sameStrongValidator(s, got.fields)) return r.cutShort();
        r.deadline.disarm();
        if (skip > 0) {
            const scratch = try r.arena.alloc(u8, 64 * 1024);
            while (skip > 0) {
                const n = got.read(scratch[0..@min(scratch.len, skip)]) catch |err| return r.catchUpFailed(&got, err);
                if (n == 0) return r.catchUpFailed(&got, error.ParentFailed);
                skip -= n;
            }
        }
        var left = end - pos;
        while (left > 0) {
            r.armWrite();
            const dest = try bw.writer().writableSliceGreedy(1);
            r.deadline.disarm();
            const n = got.read(dest[0..@min(dest.len, left)]) catch |err| return r.catchUpFailed(&got, err);
            if (n == 0) return r.catchUpFailed(&got, error.ParentFailed);
            bw.writer().advance(n);
            left -= n;
        }
        r.armWrite();
    }

    fn catchUpFailed(r: *Request, got: *const Got, err: anyerror) error{ParentBodyFailed} {
        got.bodyFailed(err);
        storm.print("burrow: parent body for {s}: {s}\n", .{ r.from_uri, @errorName(err) });
        return r.cutShort();
    }

    /// The response cannot be completed: the connection closes with it
    /// short (RFC 9112 §8), never ended as if complete.
    /// As `cutShort`, for a body from the disk tier that could not be
    /// read: the store's fault, not the parent's.
    fn diskCut(r: *Request) error{DiskReadFailed} {
        r.keep_alive = false;
        return error.DiskReadFailed;
    }

    fn cutShort(r: *Request) error{ParentBodyFailed} {
        r.keep_alive = false;
        return error.ParentBodyFailed;
    }

    /// The status and its text.
    /// The stats endpoint: the memory caches and their admission tables,
    /// as JSON. Never stored (`no-store`).
    fn sendStats(r: *Request, client_ip: remap.Ip) !void {
        const h = r.h;
        if (!r.g.rules.statsAllowed(client_ip)) return r.sendError(403);
        if (r.refusesClient(r.g.rules.stats_client_certs)) |code| return r.sendError(code);
        if (!cacheableMethod(r.method)) {
            // RFC 9110 §15.5.6: a 405 lists the methods supported.
            r.starting(405);
            r.result = .error_response;
            return r.ex.respond(405, null, try r.outgoing(&.{
                .{ .name = "Allow", .value = "GET, HEAD" },
                .{ .name = "Content-Type", .value = "text/plain; charset=utf-8" },
            }), "Method Not Allowed", r.keepAlive());
        }
        var out: std.Io.Writer.Allocating = .init(r.arena);
        try std.json.Stringify.value(try Stats.of(h, r.g, r.arena), .{ .whitespace = .indent_2 }, &out.writer);
        try out.writer.writeByte('\n');
        r.result = .stats;
        r.starting(200);
        try r.ex.respond(200, null, try r.outgoing(&.{
            .{ .name = "Content-Type", .value = "application/json" },
            .{ .name = "Cache-Control", .value = "no-store" },
        }), out.written(), r.keepAlive());
    }

    fn sendError(r: *Request, code: u16) !void {
        const st: std.http.Status = @fromBackingInt(@intCast(code));
        return r.sendOwn(code, &.{.{ .name = "Content-Type", .value = "text/plain; charset=utf-8" }}, st.phrase() orelse "");
    }

    /// A response burrow makes, in place of one asked for.
    fn sendOwn(r: *Request, code: u16, headers: []const std.http.Header, body: []const u8) !void {
        r.result = .error_response;
        var head: Head = .{
            .status = code,
            .headers = try r.arena.dupe(std.http.Header, headers),
            .body = body,
        };
        if (!try r.sendResponseHook(&head, true)) {
            r.rules_failed = true;
            head = .{ .status = 500, .headers = head.headers, .body = "Internal Server Error" };
        }
        return r.respondWhole(head, head.body orelse "");
    }
};

/// What `Handler.look` found, all of it in the arena given, or why there is
/// nothing to look for.
pub const Look = union(enum) {
    found: Found,
    refused: Refused,

    pub const Refused = struct { status: u16, why: []const u8 };

    pub const Found = struct {
        /// As rules match it, without a signature or token.
        url: []const u8,
        rule: []const u8,
        /// "" for the default cache.
        cache: []const u8,
        /// Null if the rule's rules file answers instead.
        key: ?[]const u8 = null,
        /// The status a rules file answers with, before the cache.
        answered: ?u16 = null,
        cached: bool = false,
        memory: bool = false,
        disk: Disk = .off,
        /// The rest is null (or empty) if it is not cached, but for `vary`:
        /// the URL may have copies for other values of those fields.
        vary: ?[]const u8 = null,
        state: ?State = null,
        status: ?u16 = null,
        bytes: ?u64 = null,
        age_s: ?i64 = null,
        /// Negative: for how long it has been stale.
        fresh_for_s: ?i64 = null,
        /// A sliced object's (docs/slicing.md).
        blocks: ?Blocks = null,
        /// The response's, as stored.
        fields: []const Field = &.{},
    };

    /// A copy of `s` that JSON can have as a string: what is not UTF-8 is
    /// taken for ISO-8859-1, as field values once were (RFC 9110 §5.5).
    fn text(arena: std.mem.Allocator, s: []const u8) ![]const u8 {
        if (std.unicode.utf8ValidateSlice(s)) return arena.dupe(u8, s);
        var out: std.ArrayList(u8) = try .initCapacity(arena, 2 * s.len);
        for (s) |c| if (c < 0x80) out.appendAssumeCapacity(c) else out.appendSliceAssumeCapacity(&.{ 0xc0 | (c >> 6), 0x80 | (c & 0x3f) });
        return out.items;
    }

    /// `stored`: null if there are too many to look for each.
    pub const Blocks = struct { stored: ?u64, total: u64, bytes: u32 };

    /// `off`: the cache has no disk tier, or it did not open.
    pub const Disk = enum { yes, no, opening, off };

    pub const State = enum {
        /// Served as it is.
        fresh,
        /// Served, and validated behind it (RFC 5861 §3).
        stale_while_revalidate,
        /// Validated first; served stale if the parent fails.
        stale,
        /// Validated first, and never served stale (RFC 9111 §4.2.4).
        must_revalidate,
        /// Stale because a revalidation rule says so.
        revalidate_rule,
    };
};

test "Look.text" {
    var arena_state: std.heap.ArenaAllocator = .init(std.testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    try std.testing.expectEqualStrings("caf\xc3\xa9", try Look.text(arena, "caf\xe9"));
    try std.testing.expectEqualStrings("caf\xc3\xa9", try Look.text(arena, "caf\xc3\xa9"));
    try std.testing.expectEqualStrings("\xc3\xbf\xc2\x80", try Look.text(arena, "\xff\x80"));
}

/// What `Handler.purge` did; as `Look`.
pub const Purge = union(enum) {
    done: Done,
    refused: Look.Refused,

    pub const Done = struct {
        url: []const u8,
        rule: []const u8,
        cache: []const u8,
        key: ?[]const u8 = null,
        answered: ?u16 = null,
        /// Something was cached.
        purged: bool = false,
        /// Where it was.
        memory: bool = false,
        disk: Look.Disk = .off,
        /// It had a copy for each value of these fields: all are gone.
        vary: ?[]const u8 = null,
    };
};

/// What the stats endpoint reports.
const Stats = struct {
    uptime_s: u64,
    requests: stats.ResultCounts,
    status: stats.StatusCounts,
    ranges: stats.RangeCounts,
    hit_ratio: ?f64,
    parent_errors: stats.ErrorCounts,
    parents: []const stats.ParentReport,
    /// Rules files' counters.
    counters: []const stats.NamedCount,
    /// An access log sent to a socket.
    access_log: stats.LogCounts,
    /// Requests waiting, now, for another's fetch of the same URL.
    waiting: u32,
    /// Request bodies in memory now, and those refused for want of it.
    request_bodies: struct { bytes: u64, refused: u64 },
    /// Response bodies in memory now outside the caches, and those passed
    /// on as they came for want of room.
    response_bodies: struct { bytes: u64, passed_on: u64, in_pieces: u64 },
    /// HTTP/2 connections ended for control frames without end: clients'
    /// and parents'.
    http2: struct { floods: u64, parent_floods: u64, cancel_goaways: u64 },
    /// Requests refused for having been here before (`Via`).
    loops: u64,
    /// Common Access Tokens good for one request.
    cat_replay: cat.replay.Table.Stats,
    /// Revalidation rules.
    revalidate: revalidate.Table.Stats,
    /// Null without an abuse shield.
    shield: ?shield.Shield.Report,
    caches: []const CacheStats,

    const CacheStats = struct {
        /// "" for the default cache.
        name: []const u8,
        bytes: u64,
        objects: u64,
        /// Small objects' part of it (`ram_small_object_bytes`), of
        /// `bytes` and `objects`; null when the cache is not split.
        small: ?MemCache.PartStats,
        /// Null when the cache has no admission table.
        admission: ?udi.Table.Stats,
        /// Null when the cache has no disk tier. With several stores,
        /// their counts added up (`recovery` the first's).
        disk: ?DiskTier.Stats,
        /// Each store's own, with its path and id (empty without a disk
        /// tier).
        disk_stores: []const DiskSet.StoreStats,
    };

    fn of(h: *Handler, g: *const Live, arena: std.mem.Allocator) !Stats {
        const caches = try arena.alloc(CacheStats, h.caches.len);
        for (h.caches, caches) |c, *o| o.* = .{
            .name = c.name,
            .bytes = c.mem.size(),
            .objects = c.mem.count(),
            .small = c.mem.smallStats(),
            .admission = if (c.admission) |t| t.stats() else null,
            .disk = if (c.disk) |slot| if (slot.get()) |d| d.stats() else null else null,
            .disk_stores = if (c.disk) |slot| if (slot.get()) |d| try d.storeStats(arena) else &.{} else &.{},
        };
        const rep = try h.counters.report(arena, h.io, g.rules.rules, g.parents);
        return .{
            .uptime_s = rep.uptime_s,
            .requests = rep.requests,
            .status = rep.status,
            .ranges = rep.ranges,
            .hit_ratio = rep.hit_ratio,
            .parent_errors = rep.parent_errors,
            .parents = rep.parents,
            .counters = rep.counters,
            .access_log = rep.access_log,
            .waiting = h.getter.waitingNow(),
            .request_bodies = .{ .bytes = h.bodies.bytes.load(.monotonic), .refused = h.bodies.refused.load(.monotonic) },
            .response_bodies = .{ .bytes = cacheobj.outside.held(), .passed_on = h.passed_on.load(.monotonic), .in_pieces = h.in_pieces.load(.monotonic) },
            .http2 = .{ .floods = h.h2_floods.load(.monotonic), .parent_floods = h.pool.h2_floods.load(.monotonic), .cancel_goaways = h.h2_cancel_goaways.load(.monotonic) },
            .loops = h.loops.load(.monotonic),
            .cat_replay = h.cat_used.stats(h.io),
            .revalidate = h.revalidate_rules.stats(h.io),
            .shield = if (g.shield) |*s| try s.report(arena) else null,
            .caches = caches,
        };
    }
};

/// The path of a request target (origin or absolute form), without its
/// query.
fn pathOf(target: []const u8) []const u8 {
    var t = target;
    // Absolute form (RFC 9112 §3.2.2) never starts with '/'.
    if (!std.mem.startsWith(u8, t, "/")) if (std.mem.indexOf(u8, t, "://")) |i| {
        const rest = t[i + 3 ..];
        t = if (std.mem.indexOfAny(u8, rest, "/?#")) |j| (if (rest[j] == '/') rest[j..] else "/") else "/";
    };
    return t[0 .. std.mem.indexOfAny(u8, t, "?#") orelse t.len];
}

/// `scheme://authority` of an absolute URL.
fn originOf(url: []const u8) []const u8 {
    const sep = std.mem.indexOf(u8, url, "://") orelse return url;
    const rest = url[sep + 3 ..];
    return url[0 .. sep + 3 + (std.mem.indexOfAny(u8, rest, "/?") orelse rest.len)];
}

/// The authority (host and port) of an absolute URL.
fn authorityOf(url: []const u8) []const u8 {
    const origin = originOf(url);
    const sep = std.mem.indexOf(u8, origin, "://") orelse return origin;
    return origin[sep + 3 ..];
}

/// Whether burrow made the response `s` itself, as when no parent could be
/// reached: one from a parent always has fields (a Date at least,
/// `rfc.withDate`).
fn madeHere(s: rfc.Stored) bool {
    return s.fields.len == 0;
}

fn cacheableMethod(m: []const u8) bool {
    return std.mem.eql(u8, m, "GET") or std.mem.eql(u8, m, "HEAD");
}

/// The parent could not be reached, or answered 5xx (RFC 9111 §4.3.3).
fn serverFailed(code: u16) bool {
    return code >= 500;
}

/// The response fields worth keeping (RFC 9111 §3.1).
/// Whether a proxy may change a response's body: a 200 (whose body is
/// the representation), not marked `no-transform` (RFC 9111 §5.2.2.6),
/// and not content-coded (a plugin reads it as the parent sent it).
fn transformable(arena: std.mem.Allocator, status: u16, fields: []const Field) !bool {
    if (status != 200) return false;
    // no-transform in either field: CDN-Cache-Control's targets burrow's
    // caching, and the origin's wish not to transform holds either way.
    if ((try rfc.parseCacheControl(arena, fields)).has("no-transform")) return false;
    if ((try rfc.parseTargeted(arena, fields, rfc.targeted_field) orelse rfc.CacheControl{}).has("no-transform")) return false;
    if (http.get(fields, "Content-Encoding")) |ce| if (!std.ascii.eqlIgnoreCase(std.mem.trim(u8, ce, " \t"), "identity")) return false;
    return true;
}

/// The fields of a response whose body a plugin changes: none that
/// describe the parent's bytes (their length and digests), and its ETag
/// weak (RFC 9110 §8.8.1: a strong one names those exact bytes; a weak
/// one still matches the parent's, as `If-None-Match` compares weakly).
/// The parent's strong ETag is kept, for burrow only
/// (`http.transformed_from`).
fn transformedFields(arena: std.mem.Allocator, fields: []const Field) ![]const Field {
    const dropped = [_][]const u8{ "Content-Length", "Content-MD5", "Digest", "Content-Digest", "Repr-Digest", http.transformed_from };
    var out: std.ArrayList(Field) = try .initCapacity(arena, fields.len + 1);
    var strong: ?[]const u8 = null;
    next: for (fields) |f| {
        for (dropped) |d| if (std.ascii.eqlIgnoreCase(f.name, d)) continue :next;
        if (std.ascii.eqlIgnoreCase(f.name, "ETag")) {
            const v = std.mem.trim(u8, f.value, " \t");
            if (!std.mem.startsWith(u8, v, "W/")) {
                strong = v;
                out.appendAssumeCapacity(.{ .name = f.name, .value = try std.mem.concat(arena, u8, &.{ "W/", v }) });
                continue;
            }
        }
        out.appendAssumeCapacity(f);
    }
    if (strong) |v| out.appendAssumeCapacity(.{ .name = http.transformed_from, .value = v });
    return out.items;
}

/// `fields` with `name` in their Vary (RFC 9110 §12.5.5), unless it is
/// there already, or `*` is.
fn withVary(arena: std.mem.Allocator, fields: []const Field, name: []const u8) ![]const Field {
    var it = http.values(fields, "Vary");
    while (it.next()) |v| {
        var items = std.mem.splitScalar(u8, v, ',');
        while (items.next()) |item| {
            const t = std.mem.trim(u8, item, " \t");
            if (std.mem.eql(u8, t, "*") or std.ascii.eqlIgnoreCase(t, name)) return fields;
        }
    }
    var out: std.ArrayList(Field) = try .initCapacity(arena, fields.len + 1);
    out.appendSliceAssumeCapacity(fields);
    out.appendAssumeCapacity(.{ .name = "Vary", .value = name });
    return out.items;
}

/// A stored response freshened by a 304 (`rfc.freshen`). One whose body a
/// plugin changed is freshened as the parent's response it was made from
/// (its strong ETag, which the 304 names), and stays as changed: its ETag
/// weak, no length or digests the 304 brings.
fn freshenStored(arena: std.mem.Allocator, stored: []const Field, not_modified: []const Field, received: i64) !?[]const Field {
    const from = http.get(stored, http.transformed_from) orelse return rfc.freshen(arena, stored, not_modified, received);
    const as_parent = try http.set(arena, stored, "ETag", from);
    const out = (try rfc.freshen(arena, as_parent, not_modified, received)) orelse return null;
    return try transformedFields(arena, out);
}

/// One range of a Range field, `bytes=A-B` or `bytes=A-` (RFC 9110
/// §14.1.2): null for anything else (suffix, several, another unit).
fn parseByteRange(v: []const u8) ?struct { start: u64, end: ?u64 } {
    const t = std.mem.trim(u8, v, " \t");
    if (!std.ascii.startsWithIgnoreCase(t, "bytes=")) return null;
    const spec = std.mem.trim(u8, t[6..], " \t");
    if (std.mem.indexOfScalar(u8, spec, ',') != null) return null;
    const dash = std.mem.indexOfScalar(u8, spec, '-') orelse return null;
    if (dash == 0) return null;
    const start = std.fmt.parseInt(u64, spec[0..dash], 10) catch return null;
    if (dash + 1 == spec.len) return .{ .start = start, .end = null };
    const end = std.fmt.parseInt(u64, spec[dash + 1 ..], 10) catch return null;
    if (end < start) return null;
    return .{ .start = start, .end = end };
}

/// A 206's Content-Range, `bytes A-B/N` (RFC 9110 §14.4), with a known
/// complete length, none longer than `http.max_length`: null for
/// anything else.
fn parseContentRange(v: []const u8) ?struct { start: u64, end: u64, total: u64 } {
    const t = std.mem.trim(u8, v, " \t");
    if (!std.ascii.startsWithIgnoreCase(t, "bytes ")) return null;
    const spec = t[6..];
    const dash = std.mem.indexOfScalar(u8, spec, '-') orelse return null;
    const slash = std.mem.indexOfScalar(u8, spec, '/') orelse return null;
    if (slash < dash) return null;
    const start = http.parseLength(spec[0..dash]) orelse return null;
    const end = http.parseLength(spec[dash + 1 .. slash]) orelse return null;
    const total = http.parseLength(spec[slash + 1 ..]) orelse return null;
    if (end < start or total <= end) return null;
    return .{ .start = start, .end = end, .total = total };
}

test "what a broken download may go on with" {
    const x: Request.Resume = .{ .r = undefined, .rule = undefined, .tries = undefined, .etag = "\"a\"", .pos = 100, .end = 200, .total = 1000 };
    var body: parent.Body = .{ .content_length = 100, .via = undefined };
    var got: Request.Got = .{ .status = 206, .fields = undefined, .body = "", .req_time = 0, .resp_time = 0, .stream = &body };
    const tag: Field = .{ .name = "ETag", .value = "\"a\"" };
    const range: Field = .{ .name = "Content-Range", .value = "bytes 100-199/1000" };
    got.fields = &.{ tag, range };
    try std.testing.expectEqual(null, x.unfit(&got));
    for ([_][]const Field{
        &.{range},
        &.{ .{ .name = "ETag", .value = "\"b\"" }, range },
        &.{ .{ .name = "ETag", .value = "W/\"a\"" }, range },
        &.{tag},
        &.{ tag, .{ .name = "Content-Range", .value = "bytes 101-200/1000" } },
        &.{ tag, .{ .name = "Content-Range", .value = "bytes 100-150/1000" } },
        &.{ tag, .{ .name = "Content-Range", .value = "bytes 100-199/1001" } },
        &.{ tag, .{ .name = "Content-Range", .value = "bytes 100-199/*" } },
    }) |bad| {
        got.fields = bad;
        try std.testing.expect(x.unfit(&got) != null);
    }
    got.fields = &.{ tag, range };
    body.content_length = 99;
    try std.testing.expect(x.unfit(&got) != null);
    // All of it: of the same length, and not too far in.
    got.status = 200;
    try std.testing.expect(x.unfit(&got) != null);
    body.content_length = 1000;
    try std.testing.expectEqual(null, x.unfit(&got));
    const far: Request.Resume = .{ .r = undefined, .rule = undefined, .tries = undefined, .etag = "\"a\"", .pos = Request.max_run_skip + 1, .end = 1 << 30, .total = 1 << 30 };
    body.content_length = 1 << 30;
    try std.testing.expect(far.unfit(&got) != null);
    got.status = 404;
    try std.testing.expect(x.unfit(&got) != null);
    got.stream = null;
    try std.testing.expect(x.unfit(&got) != null);
}

test "the blocks around a range, up to the last a u64 can place" {
    const run = Request.blockRun;
    const max = std.math.maxInt(u64);
    const bb = 65536;
    // The first block of the last run whose end fits.
    const top = max / bb - Request.max_run_blocks;
    const Want = struct { start: u64, last: ?u64, first_block: u64, last_block: u64 };
    for ([_]Want{
        .{ .start = 100, .last = null, .first_block = 0, .last_block = 3 },
        .{ .start = 100, .last = 199, .first_block = 0, .last_block = 0 },
        .{ .start = bb - 1, .last = bb, .first_block = 0, .last_block = 1 },
        .{ .start = 0, .last = max, .first_block = 0, .last_block = 3 },
        .{ .start = top * bb, .last = null, .first_block = top, .last_block = top + 3 },
        .{ .start = (top + 3) * bb, .last = (top + 3) * bb, .first_block = top + 3, .last_block = top + 3 },
    }) |w| {
        const got = run(w.start, w.last, bb).?;
        try std.testing.expectEqual(w.first_block, got.first);
        try std.testing.expectEqual(w.last_block, got.last);
        try std.testing.expectEqual((w.last_block + 1) * bb, got.end);
    }
    try std.testing.expectEqual(null, run((top + 1) * bb, null, bb));
    try std.testing.expectEqual(null, run(max, null, bb));
    try std.testing.expectEqual(null, run(max, max, bb));
    try std.testing.expectEqual(null, run(max, null, 1));
}

test "parseByteRange and parseContentRange" {
    const a = parseByteRange("bytes=100-199").?;
    try std.testing.expectEqual(@as(u64, 100), a.start);
    try std.testing.expectEqual(@as(?u64, 199), a.end);
    try std.testing.expectEqual(@as(?u64, null), parseByteRange("bytes=5-").?.end);
    for ([_][]const u8{ "bytes=-5", "bytes=1-2,4-5", "items=1-2", "bytes=9-3", "bytes=x-" }) |bad| try std.testing.expectEqual(null, parseByteRange(bad));
    const c = parseContentRange("bytes 0-99/1000").?;
    try std.testing.expectEqual(@as(u64, 1000), c.total);
    for ([_][]const u8{ "bytes 0-99/*", "bytes 5-3/10", "bytes 0-10/10", "bytes */10", "bytes 0-9/18446744073709551615", "bytes +0-9/10" }) |bad| try std.testing.expectEqual(null, parseContentRange(bad));
}

fn storedFields(arena: std.mem.Allocator, fields: []const Field) ![]const Field {
    var out: std.ArrayList(Field) = try .initCapacity(arena, fields.len);
    for (fields) |f| {
        // Only burrow's own records of variants have it (rules could give
        // a response the status they have).
        if (std.ascii.eqlIgnoreCase(f.name, NamedCache.variants_field)) continue;
        if (rfc.storedField(f.name)) out.appendAssumeCapacity(f);
    }
    return out.items;
}

/// Request fields only the client's own request may carry to a parent.
const client_only_fields = [_][]const u8{ "If-None-Match", "If-Modified-Since", "If-Match", "If-Unmodified-Since", "If-Range", "Range" };

test "a parent's response never keeps the field of a record of variants" {
    var a: std.heap.ArenaAllocator = .init(std.testing.allocator);
    defer a.deinit();
    const got = try storedFields(a.allocator(), &.{
        .{ .name = "Vary", .value = "Foo" },
        .{ .name = "burrow-variants", .value = "0707070707070707" },
        .{ .name = "Connection", .value = "close" },
    });
    try std.testing.expectEqual(1, got.len);
    try std.testing.expectEqualStrings("Vary", got[0].name);
}

test pathOf {
    try std.testing.expectEqualStrings("/_stats", pathOf("/_stats"));
    try std.testing.expectEqualStrings("/_stats", pathOf("/_stats?x=1"));
    try std.testing.expectEqualStrings("/_stats", pathOf("http://h:80/_stats?x"));
    try std.testing.expectEqualStrings("/", pathOf("http://h"));
    try std.testing.expectEqualStrings("/", pathOf("http://h?x=/_stats"));
    try std.testing.expectEqualStrings("/_stats", pathOf("/_stats?u=http://x/y"));
}

test "a changed body's fields: a weak ETag, and a 304 to the parent's freshens it" {
    var a: std.heap.ArenaAllocator = .init(std.testing.allocator);
    defer a.deinit();
    const ar = a.allocator();
    const parent_fields = [_]Field{
        .{ .name = "ETag", .value = "\"v1\"" },
        .{ .name = "Content-Length", .value = "10" },
        .{ .name = "Repr-Digest", .value = "sha-256=:x:" },
        .{ .name = "Cache-Control", .value = "max-age=0" },
    };
    try std.testing.expect(try transformable(ar, 200, &parent_fields));
    try std.testing.expect(!try transformable(ar, 206, &parent_fields));
    try std.testing.expect(!try transformable(ar, 200, &.{.{ .name = "Cache-Control", .value = "max-age=60, no-transform" }}));
    try std.testing.expect(!try transformable(ar, 200, &.{.{ .name = "Content-Encoding", .value = "gzip" }}));
    try std.testing.expect(try transformable(ar, 200, &.{.{ .name = "Content-Encoding", .value = "identity" }}));

    const stored = try transformedFields(ar, &parent_fields);
    try std.testing.expectEqualStrings("W/\"v1\"", http.get(stored, "ETag").?);
    try std.testing.expectEqualStrings("\"v1\"", http.get(stored, http.transformed_from).?);
    try std.testing.expect(http.get(stored, "Content-Length") == null and http.get(stored, "Repr-Digest") == null);
    // Never sent.
    try std.testing.expect(!http.sendable(.{ .name = http.transformed_from, .value = "\"v1\"" }));

    // The parent's 304, naming its strong ETag: the stored response is
    // freshened, and stays as changed.
    const nm = [_]Field{ .{ .name = "ETag", .value = "\"v1\"" }, .{ .name = "Cache-Control", .value = "max-age=60" }, .{ .name = "Repr-Digest", .value = "sha-256=:x:" } };
    const fresh = (try freshenStored(ar, stored, &nm, 1000)).?;
    try std.testing.expectEqualStrings("W/\"v1\"", http.get(fresh, "ETag").?);
    try std.testing.expectEqualStrings("max-age=60", http.get(fresh, "Cache-Control").?);
    try std.testing.expect(http.get(fresh, "Repr-Digest") == null);
    try std.testing.expectEqualStrings("\"v1\"", http.get(fresh, http.transformed_from).?);
    // A 304 for another representation freshens nothing.
    try std.testing.expect(try freshenStored(ar, stored, &.{.{ .name = "ETag", .value = "\"v2\"" }}, 1000) == null);
}
