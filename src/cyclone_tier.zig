//! The ATS disk cache as a read-only tier behind the memory cache, read
//! in-process through cyclone.
//!
//! An object is found the way ATS finds it: the cache key is the MD5 of
//! the cache-key URL (burrow's `Rule.cacheUrl`, the post-remap URL ATS
//! keys on), and the alternate is chosen from the client's own request
//! fields with ATS's `SelectFromAlternates`. Freshness is then burrow's
//! decision (`rfc.reuse`), as for memory objects.
//!
//! The spans must not be in use by ATS while burrow reads them; nothing is
//! ever written to them.

const std = @import("std");
const Io = std.Io;
const cyclone = @import("cyclone");
const Config = @import("config.zig").Cyclone;
const http = @import("http.zig");
const Field = http.Field;

pub const Tier = struct {
    gpa: std.mem.Allocator,
    io: Io,
    spans: []cyclone.Span,
    cache: cyclone.Cache,
    select_config: cyclone.select.Config,
    hash_type: cyclone.HashType,

    pub const InitError = error{ NoSpans, NoStripes, BadHashType } || std.mem.Allocator.Error;

    /// Opens the spans and every stripe, and loads the directories into
    /// memory if configured. Diagnostics go to stderr.
    pub fn init(t: *Tier, gpa: std.mem.Allocator, io: Io, cfg: Config) !void {
        if (cfg.spans.len == 0) return error.NoSpans;
        const hash_type = cyclone.HashType.parse(cfg.hash) orelse return error.BadHashType;
        var select_config: cyclone.select.Config = .{};
        for (cfg.records) |r| cyclone.cli.parseRecord(&select_config, r);

        const spans = try gpa.alloc(cyclone.Span, cfg.spans.len);
        errdefer gpa.free(spans);
        var opened: usize = 0;
        errdefer for (spans[0..opened]) |*sp| sp.close(gpa, io);
        for (cfg.spans, spans) |s, *sp| {
            sp.* = cyclone.Span.open(gpa, io, s.path, .{ .seed = s.seed, .skip = s.skip }) catch |err| {
                std.debug.print("burrow: cyclone: {s}: cannot open the span: {s}\n", .{ s.path, @errorName(err) });
                return err;
            };
            opened += 1;
        }
        t.* = .{
            .gpa = gpa,
            .io = io,
            .spans = spans,
            .cache = try cyclone.Cache.init(gpa, io, spans, .{
                .hash_type = hash_type,
                .avg_obj_size = cfg.avg_obj_size,
                .volumes = cfg.volumes,
            }),
            .select_config = select_config,
            .hash_type = hash_type,
        };
        errdefer t.cache.deinit();
        // Every stripe is opened up front, so lookups from many threads
        // only read shared state.
        const unusable = try t.cache.openAll();
        if (unusable != 0) std.debug.print("burrow: cyclone: {d} stripe(s) have no usable directory (is avg_obj_size right?); their objects will miss\n", .{unusable});
        if (cfg.load_directories) {
            const t0 = Io.Clock.awake.now(io);
            const bytes = try t.cache.loadDirectories();
            const ms = t0.durationTo(Io.Clock.awake.now(io)).toMilliseconds();
            std.debug.print("burrow: cyclone: directories in memory: {Bi:.1} in {d} ms\n", .{ bytes, ms });
        }
    }

    pub fn deinit(t: *Tier) void {
        t.cache.deinit();
        for (t.spans) |*sp| sp.close(t.gpa, t.io);
        t.gpa.free(t.spans);
    }

    /// A stored response that can be served.
    pub const Hit = struct {
        status: u16,
        reason: []const u8,
        /// The stored response fields.
        resp_fields: []const Field,
        /// The request that stored it.
        req_fields: []const Field,
        /// When ATS sent the request and received the response (seconds).
        req_time: i64,
        resp_time: i64,
        size: u64,
        body: *cyclone.object.BodyReader,
        /// Which alternate, for logs and `rangeReader`.
        alternate: usize,
        head: *const cyclone.object.Head,
    };

    pub const Lookup = union(enum) {
        hit: Hit,
        miss,
        /// The object is there but cannot be served: no alternate matches
        /// the request, or fragments are missing. ATS would go to the
        /// parent; so does burrow.
        unusable: []const u8,
    };

    /// Looks `url` up, choosing the alternate for a GET with `request`.
    /// Everything is allocated in `arena`, which must outlive reading the
    /// body.
    pub fn lookup(t: *Tier, arena: std.mem.Allocator, url: []const u8, request: []const Field, now: i64) !Lookup {
        const key = cyclone.url.cacheKey(url, t.hash_type, .{}) catch return .{ .unusable = "the URL does not parse as ATS parses it" };
        const head = try arena.create(cyclone.object.Head);
        head.* = (cyclone.object.openHead(arena, &t.cache, &key) catch |err|
            return .{ .unusable = @errorName(err) }) orelse return .miss;
        if (head.alternates.len == 0) return .{ .unusable = "not an HTTP object" };

        const normalized = try cyclone.select.normalizeAcceptEncoding(arena, request, t.select_config.normalize_ae);
        const sel = try cyclone.select.select(arena, t.select_config, normalized, head.alternates, now);
        const alt_index = sel.index orelse return .{ .unusable = "no alternate matches the request" };

        const c = cyclone.object.chain(arena, &t.cache, head, alt_index, null) catch |err|
            return .{ .unusable = @errorName(err) };
        if (!c.complete) return .{ .unusable = "fragments are missing" };

        const alt = head.alternates[alt_index];
        const resp = alt.response orelse return .{ .unusable = "no stored response" };
        const reader = try arena.create(cyclone.object.BodyReader);
        reader.* = .init(&t.cache, head, c);
        return .{ .hit = .{
            .status = @intCast(@max(0, resp.status)),
            .reason = resp.reason,
            .resp_fields = resp.fields,
            .req_fields = if (alt.request) |r| r.fields else &.{},
            .req_time = alt.request_sent_time,
            .resp_time = alt.response_received_time,
            .size = reader.remaining(),
            .body = reader,
            .alternate = alt_index,
            .head = head,
        } };
    }

    /// A reader for bytes `start` to `end` (exclusive) of `hit`'s body,
    /// starting at the fragment that holds `start` rather than reading
    /// what comes before it. Allocated in `arena`, as for `lookup`.
    pub fn rangeReader(t: *Tier, arena: std.mem.Allocator, hit: Hit, start: u64, end: u64) !*cyclone.object.BodyReader {
        std.debug.assert(start < end and end <= hit.size);
        const c = try cyclone.object.chain(arena, &t.cache, hit.head, hit.alternate, .{ .span = .{ .first = start, .last = end - 1 } });
        if (!c.complete) return error.Incomplete;
        const reader = try arena.create(cyclone.object.BodyReader);
        reader.* = .init(&t.cache, hit.head, c);
        std.debug.assert(reader.remaining() == end - start);
        return reader;
    }
};
