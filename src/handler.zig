//! Serving one request: remap, cache lookup (memory, then burrow's disk
//! tier, then the cyclone tier), reuse or revalidation as RFC 9111 allows, and fetching from the
//! parents with retries.

const std = @import("std");
const Io = std.Io;
const http = @import("http.zig");
const Field = http.Field;
const rfc = @import("rfc.zig");
const remap = @import("remap.zig");
const parent = @import("parent.zig");
const CacheObj = @import("cacheobj.zig").CacheObj;
const MemCache = @import("memcache.zig").MemCache;
const Tier = @import("cyclone_tier.zig").Tier;
const DiskTier = @import("disk_tier.zig").DiskTier;
const thread = @import("thread.zig");
const watchdog = @import("watchdog.zig");
const udi = @import("udi.zig");
const stats = @import("stats.zig");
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

/// A status burrow made up because no parent answered.
fn noParent(code: u16) bool {
    return code == code_connect_failure or code == code_gateway_timeout;
}

/// URLs a non-error response to an unsafe request invalidated (RFC 9111
/// §4.4), with when. The cyclone tier is read-only, so its copies of them
/// are validated before use instead of removed. Held in memory, so lost on
/// restart; past `max_entries`, an arbitrary entry is dropped.
pub const Invalidations = struct {
    mutex: Io.Mutex = .init,
    map: std.StringHashMapUnmanaged(i64) = .empty,

    pub const max_entries = 64 * 1024;

    pub fn deinit(inv: *Invalidations, gpa: std.mem.Allocator) void {
        var it = inv.map.keyIterator();
        while (it.next()) |k| gpa.free(k.*);
        inv.map.deinit(gpa);
    }

    pub fn mark(inv: *Invalidations, gpa: std.mem.Allocator, io: Io, url: []const u8, at: i64) void {
        inv.mutex.lockUncancelable(io);
        defer inv.mutex.unlock(io);
        if (inv.map.getPtr(url)) |t| {
            t.* = at;
            return;
        }
        if (inv.map.count() >= max_entries) {
            var it = inv.map.keyIterator();
            const k = it.next().?.*;
            _ = inv.map.remove(k);
            gpa.free(k);
        }
        const k = gpa.dupe(u8, url) catch return;
        inv.map.put(gpa, k, at) catch gpa.free(k);
    }

    pub fn since(inv: *Invalidations, io: Io, url: []const u8) ?i64 {
        inv.mutex.lockUncancelable(io);
        defer inv.mutex.unlock(io);
        return inv.map.get(url);
    }
};

/// A cache a remap rule can name: memory, with burrow's own disk tier
/// and a cyclone tier behind it, either optional.
pub const NamedCache = struct {
    name: []const u8,
    mem: *MemCache,
    /// Written through: every whole object memory keeps (`keep`).
    disk: ?*DiskTier = null,
    tier: ?*Tier = null,
    /// Bodies up to this size are copied from the tier into memory.
    promote_max: u64 = 0,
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
    fn keep(c: *const NamedCache, key: []const u8, obj: *CacheObj) !void {
        return c.keepAs(key, obj, false);
    }

    /// As `keep`, for an object freshened by a 304 (the body it had, new
    /// fields): the disk tier writes only the new metadata.
    fn freshen(c: *const NamedCache, key: []const u8, obj: *CacheObj) !void {
        return c.keepAs(key, obj, true);
    }

    fn keepAs(c: *const NamedCache, key: []const u8, obj: *CacheObj, freshened: bool) !void {
        if (c.disk) |d| {
            if (!obj.storable or obj.tier_body or !obj.complete() or obj.size > c.mem.max_bytes) {
                // Not written: what the disk has for the key is out of date.
                d.drop(key);
            } else if (freshened) d.freshen(key, obj) else d.keep(key, obj);
        }
        try c.mem.add(key, obj);
    }

    /// `key` is no longer cached, on disk or in memory (in that order, as
    /// `keep`).
    fn drop(c: *const NamedCache, key: []const u8) void {
        if (c.disk) |d| d.drop(key);
        c.mem.remove(key);
    }

    /// `key`'s object from memory, or else from the disk tier (and then
    /// kept in memory if admitted). With a reference the caller releases.
    fn lookup(c: *const NamedCache, key: []const u8, from_disk: *bool) !?*CacheObj {
        from_disk.* = false;
        if (c.mem.get(key)) |obj| return obj;
        const d = c.disk orelse return null;
        const hit = try d.find(key) orelse return null;
        from_disk.* = true;
        // Into memory only (the disk has it), unless the key changed
        // while it was read.
        if (c.admit(key)) d.promote(key, hit, c.mem);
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
    /// Connections to the parents.
    pool: *parent.Pool,
    /// Shutting down: every response closes its connection.
    draining: std.atomic.Value(bool) = .init(false),
    /// Bounds reads of parent bodies passed on as they arrive.
    watchdog: ?*watchdog.Watchdog = null,
    /// Bodies being read into memory on their own (`Request.FillJob`):
    /// canceled at shutdown.
    fills: Io.Group = .init,
    /// URLs invalidated by unsafe requests, for the read-only tier.
    invalidated: Invalidations = .{},
    /// The largest request body forwarded; a larger one gets 413.
    max_request_body: usize = 64 * 1024 * 1024,
    counters: *stats.Counters,
    /// Request ids, for the access log and `X-Request-Id`.
    ids: access_log.Ids = .{ .prefix = 0 },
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
        h.live_mutex.lockUncancelable(h.io);
        const old = h.live;
        h.live = new;
        h.live_mutex.unlock(h.io);
        old.release();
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

    /// The current client timeouts.
    pub fn timeouts(h: *Handler) watchdog.Timeouts {
        const l = h.acquire();
        defer l.release();
        return l.client_timeouts;
    }

    pub fn isDraining(h: *const Handler) bool {
        return h.draining.load(.acquire);
    }

    pub fn cacheFor(h: *const Handler, name: []const u8) ?*const NamedCache {
        for (h.caches) |*c| if (std.mem.eql(u8, c.name, name)) return c;
        return null;
    }

    /// Serves `request`, read from a client at `client_ip` over `scheme`
    /// ("http" or "https"). Returns whether the connection may be reused.
    pub fn serve(h: *Handler, arena: std.mem.Allocator, request: *std.http.Server.Request, client: *const Client, body_buffer: []u8, deadline: *Deadline) !bool {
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
            .request = request,
            .method = @tagName(request.head.method),
            .now = Io.Clock.real.now(h.io).toSeconds(),
            .body_buffer = body_buffer,
            .deadline = deadline,
            .mark = mark,
            .session_word = client.session_word,
            .request_id = "",
            .keep_alive = request.head.keep_alive and !g.connection_close and !h.isDraining(),
            .txn_id = h.next_txn_id.fetchAdd(1, .monotonic),
            .session_id = client.session_id,
            .txn_count = client.requests,
        };
        // Every request with a response, early refusals (400, 408, 413)
        // included.
        defer if (ctx.responded) h.counters.request(ctx.result, ctx.status_sent);
        // The access log line, once the response has ended, however it did.
        var failure: ?anyerror = null;
        defer {
            const bytes = client.counted.count() - sent_before;
            if (ctx.logging) if (g.access_log) |*sink| ctx.logLine(sink, client, arrived_ms, start, bytes, failure);
            // With the access log's fields, if there is one, so the two
            // lines read alike.
            if (ctx.debug) ctx.logLine(&.{
                .fd = 2,
                .owned = false,
                .options = if (g.access_log) |*s| s.options else .{},
                .header_keys = if (g.access_log) |*s| s.header_keys else &.{},
            }, client, arrived_ms, start, bytes, failure);
        }
        return serveRest(&ctx, h, g, arena, request, scheme, client_ip, mark, body_buffer, deadline, &failure) catch |err| {
            failure = err;
            return err;
        };
    }

    /// The rest of `serve`, with the request made: its result is what
    /// the access log records as the failure, if any.
    fn serveRest(r: *Request, h: *Handler, g: *Live, arena: std.mem.Allocator, request: *std.http.Server.Request, scheme: []const u8, client_ip: remap.Ip, mark: *dscp.Mark, body_buffer: []u8, deadline: *Deadline, failure: *?anyerror) !bool {
        // Copy the request fields: the head's bytes are invalidated once a
        // response starts.
        var fields: std.ArrayList(Field) = .empty;
        var host: []const u8 = "";
        var it = request.iterateHeaders();
        while (it.next()) |f| {
            const copy: Field = .{ .name = try arena.dupe(u8, f.name), .value = try arena.dupe(u8, f.value) };
            if (std.ascii.eqlIgnoreCase(f.name, "Host") and host.len == 0) host = copy.value;
            if (std.ascii.eqlIgnoreCase(f.name, "X-Request-Id")) {
                // The client's first id, if it is one that can be
                // logged and passed on; any other is dropped.
                if (r.request_id.len == 0 and access_log.usableRequestId(copy.value)) r.request_id = copy.value;
                continue;
            }
            try fields.append(arena, copy);
        }
        // One id for the request, given to its parents: the client's, or
        // a new one.
        if (r.request_id.len == 0) r.request_id = h.ids.take(try arena.create([access_log.Ids.len]u8));
        try fields.append(arena, .{ .name = "X-Request-Id", .value = r.request_id });
        r.fields = fields.items;
        const target = try arena.dupe(u8, request.head.target);
        r.target = target;
        r.from_uri = try std.mem.concat(arena, u8, &.{ scheme, "://", host, target });
        // The connection keeps its marks between requests: each response
        // starts from its own rule's, or none (no rule, the stats).
        const marked_rule = if (g.stats_path.len == 0 or !std.mem.eql(u8, pathOf(target), g.stats_path))
            g.rules.find(r.from_uri)
        else
            null;
        mark.set(if (marked_rule) |rule| rule.dscp else 0);
        mark.setSoMark(if (marked_rule) |rule| rule.mark else 0);

        // The request body, forwarded to the parent: read in chunks, each
        // within the body timeout.
        if (request.head.content_length != null or request.head.transfer_encoding != .none) {
            deadline.arm(.write, g.client_timeouts.write_ms); // a 100-continue
            const reader = request.readerExpectContinue(body_buffer) catch {
                r.keep_alive = false;
                return false;
            };
            var body: Io.Writer.Allocating = .init(arena);
            while (true) {
                deadline.arm(.body, g.client_timeouts.body_ms);
                _ = reader.stream(&body.writer, .limited(64 * 1024)) catch |err| switch (err) {
                    error.EndOfStream => break,
                    error.WriteFailed => return error.OutOfMemory,
                    error.ReadFailed => {
                        r.keep_alive = false;
                        // RFC 9110 §15.5.9; the send side is still open.
                        if (deadline.fired() == .body) try r.sendError(408);
                        return false;
                    },
                };
                if (body.written().len > h.max_request_body) {
                    r.keep_alive = false;
                    try r.sendError(413);
                    return false;
                }
            }
            // A receive side shut by the body timeout reads as the end of
            // the stream; and a body shorter than its Content-Length is
            // never forwarded as if complete.
            // With a Content-Length, the length decides: a body that is all
            // there is complete, even if its deadline passed as it landed.
            const incomplete = if (request.head.content_length) |n|
                body.written().len != n
            else
                deadline.fired() == .body;
            if (incomplete) {
                r.keep_alive = false;
                try r.sendError(if (deadline.fired() == .body) 408 else 400);
                return false;
            }
            r.body = body.written();
        }
        // Writing is what is left to wait on, but for the parent.
        deadline.arm(.write, g.client_timeouts.write_ms);

        r.run(client_ip) catch |err| {
            if (!r.responded) {
                std.debug.print("burrow: {s} {s}: {s}\n", .{ r.method, r.from_uri, @errorName(err) });
                failure.* = err;
                try r.sendError(500);
            } else return err;
        };
        return r.keepAlive();
    }
};

/// How a request was answered, for the log.
const Result = stats.Result;

/// One request in flight.
const Request = struct {
    h: *Handler,
    /// The rules and settings this request uses throughout.
    g: *Live,
    arena: std.mem.Allocator,
    request: *std.http.Server.Request,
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
    /// The client request and its URL as the rules see them, made at the
    /// first hook that runs.
    rules_req: ?*rules_host.Msg = null,
    rules_url: ?*rules_host.ClientUrl = null,
    target: []const u8 = "",
    from_uri: []const u8 = "",
    fields: []const Field = &.{},
    body: ?[]const u8 = null,
    /// Null when request directives are not honoured.
    req_cc: ?rfc.CacheControl = null,
    now: i64,
    body_buffer: []u8,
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
    /// `X-Request-Id`: the client's, or one burrow made.
    request_id: []const u8,
    /// For the access log: the last parent asked, its status, the time to
    /// its response, and the attempts made, all fetches together.
    log_parent: ?[]const u8 = null,
    log_parent_status: ?u16 = null,
    log_parent_us: ?u64 = null,
    log_attempts: u32 = 0,
    log_range: ?stats.RangeResult = null,
    keep_alive: bool,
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
    /// Set by a rules file's `setEffectiveAddress`: `clientIp()` from then
    /// on, and logged as `effective`.
    effective_ip: ?remap.Ip = null,
    /// Set by a rules file's `setOriginTimeout`.
    origin_timeouts: rules_host.OriginTimeouts = .{},
    status_sent: u16 = 0,
    result: Result = .none,

    /// Whether the connection stays open after the response being sent:
    /// decided as it starts, so a response sent once a shutdown has begun
    /// closes its connection (RFC 9112 §9.6), even for a request that came
    /// in before.
    fn keepAlive(r: *Request) bool {
        if (r.h.isDraining()) r.keep_alive = false;
        return r.keep_alive;
    }

    fn noteRange(r: *Request, kind: stats.RangeResult) void {
        r.h.counters.range(kind);
        r.log_range = kind;
    }

    /// Writes the request's access log line. `bytes` is what was written
    /// to the client for it, head included.
    fn logLine(r: *Request, sink: *const access_log.Sink, client: *const Handler.Client, arrived_ms: i64, start: Io.Timestamp, bytes: u64, failure: ?anyerror) void {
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
            .method = r.method,
            .host = host,
            .path = r.target[0 .. q orelse r.target.len],
            .query = if (q) |i| r.target[i + 1 ..] else "",
            .status = if (r.responded) r.status_sent else 0,
            .result = @tagName(r.result),
            .rule = if (r.rule) |rule| rule.name else null,
            .parent = r.log_parent,
            .parent_status = r.log_parent_status,
            .attempts = r.log_attempts,
            .bytes = bytes,
            .range = if (r.log_range) |k| @tagName(k) else null,
            .dscp = r.mark.current,
            .mark = r.mark.so_mark,
            .debug = r.debug,
            .parent_us = r.log_parent_us,
            .us = @intCast(start.durationTo(Io.Clock.awake.now(r.h.io)).toMicroseconds()),
            .err = if (failure) |e| @errorName(e) else null,
            .fields = r.fields,
        }) catch {
            // Only with more logged headers than the line has room for:
            // it is cut there, and still ends.
            buf[buf.len - 1] = '\n';
            w.end = buf.len;
        };
        sink.write(w.buffered());
    }

    fn run(r: *Request, client_ip: remap.Ip) !void {
        const h = r.h;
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
        if (!rule.allowed(client_ip)) return r.sendError(403);
        r.rule = rule;
        r.client_ip = client_ip;
        if (rule.connection_close) r.keep_alive = false;
        r.rule_set = g.rule_sets[g.ruleIndex(rule)];
        r.mapped = .{ .suffix = r.from_uri[rule.from.len..] };
        var cache_key: ?[]const u8 = null;
        if (r.rule_set.has(.remap)) {
            switch (try r.remapHook(rule)) {
                .go_on => |k| cache_key = k,
                .answered => return,
            }
        }
        r.cache_url = cache_key orelse try r.mappedUri(rule, rule.to[0].url, rule.query_string.cache);
        const cache = h.cacheFor(rule.cache_name) orelse return r.sendError(500);
        // A plugin may change bodies: they are fetched unencoded (RFC 9110
        // §12.5.3), so it can read them, and one stored body then stands
        // for every encoding the client accepts. Stored and matched so
        // too, so a `Vary: Accept-Encoding` does not split it per client.
        if (cacheableMethod(r.method) and r.rule_set.transforms())
            r.fields = try http.set(r.arena, r.fields, "Accept-Encoding", "identity");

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
        const key = try r.cacheKey(r.method);
        r.lookup_key = r.cache_url;
        r.cache_status = "miss";

        // Memory, then the disk tier. An object stored for a request with
        // other Vary field values is passed over (and replaced by the next
        // fetch).
        var from_disk = false;
        if (try cache.lookup(key, &from_disk)) |obj| mem: {
            defer obj.release();
            if (!rfc.varyMatches(r.fields, obj.req_fields, obj.resp_fields)) break :mem;
            const reuse = rfc.reuse(r.req_cc, obj.stored(), r.now, g.heuristic);
            r.cache_status = if (reuse == .can) "hit-fresh" else "hit-stale";
            if (reuse == .can) {
                r.result = if (from_disk) .disk_hit else .mem_hit;
                if (try r.sendStored(rule, cache, obj, rfc.currentAge(obj.stored(), r.now))) return;
                cache.drop(key);
                break :mem;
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
                        rl.got.finish(h.io);
                        r.result = if (from_disk) .disk_stale else .mem_stale;
                        if (try r.sendStored(rule, cache, obj, rfc.currentAge(obj.stored(), r.now))) return;
                        return r.sendError(rl.got.status);
                    }
                    r.result = .miss;
                    return r.sendRelay(rule, rl, false);
                },
            };
            defer fresh.release();
            const fill_failed = r.fillFailure(fresh);
            // §4.2.4, §4.3.3: stale when the parent cannot be reached or
            // fails, unless that is forbidden.
            if (reuse == .must_revalidate_can_stale and (serverFailed(fresh.origin_code) or fill_failed != null)) {
                r.result = if (from_disk) .disk_stale else .mem_stale;
                if (try r.sendStored(rule, cache, obj, rfc.currentAge(obj.stored(), r.now))) return;
            }
            if (fill_failed) |code| {
                r.result = .miss;
                return r.sendError(code);
            }
            r.result = if (fresh.origin_code != 304) .miss else if (from_disk) .disk_revalidated else .mem_revalidated;
            if (try r.sendStored(rule, cache, fresh, null)) return;
            cache.drop(key);
        }

        // The cyclone tier.
        if (cache.tier) |tier| {
            const url = r.cache_url;
            switch (try tier.lookup(r.arena, url, r.fields, r.now)) {
                .hit => |hit| return r.serveTierHit(rule, cache, key, url, hit, only_if_cached),
                .miss, .unusable => {},
            }
        }

        if (only_if_cached) return r.sendError(504);
        r.cache_status = "miss";
        // Nothing stored will do: a Range request may go to the parent as
        // it is.
        // (Not where a plugin may change the body: it is fetched whole, so
        // the ranges are of the changed one.)
        if (rule.range_miss == .forward and r.rangeRequested() and !r.rule_set.transforms()) return r.forward(rule);
        r.result = .miss;
        const obj = switch (r.fetch(rule, cache, key, null)) {
            .obj => |o| o,
            .sent => |failure| if (failure) |err| return err else return,
            .relay => |rl| return r.sendRelay(rule, rl, false),
        };
        defer obj.release();
        if (r.fillFailure(obj)) |code| return r.sendError(code);
        _ = try r.sendStored(rule, cache, obj, null);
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
        const h = r.h;
        r.cache_status = "skipped";
        const got = r.fetchFromParents(rule, null, .{});
        if (!got.failed and got.status >= 200 and got.status < 400) {
            cache.drop(try r.cacheKey("GET"));
            if (cache.tier != null) h.invalidated.mark(h.gpa, h.io, r.cache_url, r.now);
        }
        r.result = .write_through;
        return r.sendGot(got, null);
    }

    /// A stored ATS response: reuse it, or validate it with the parent.
    fn serveTierHit(r: *Request, rule: *const remap.Rule, cache: *const NamedCache, key: []const u8, url: []const u8, hit: Tier.Hit, only_if_cached: bool) !void {
        const h = r.h;
        const stored: rfc.Stored = .{
            .code = hit.status,
            .fields = hit.resp_fields,
            .cc = try rfc.parseCacheControl(r.arena, hit.resp_fields),
            .request_time = hit.req_time,
            .response_time = hit.resp_time,
        };
        // What ATS stored under other rules (for an authenticated request,
        // or private) is not served: treated as a miss.
        if (!rfc.canStore("GET", hit.req_fields, null, hit.status, hit.resp_fields, stored.cc)) {
            if (only_if_cached) return r.sendError(504);
            r.result = .miss;
            const obj = switch (r.fetch(rule, cache, key, null)) {
                .obj => |o| o,
                .sent => |failure| if (failure) |err| return err else return,
                .relay => |rl| return r.sendRelay(rule, rl, false),
            };
            defer obj.release();
            _ = try r.sendStored(rule, cache, obj, null);
            return;
        }
        var reuse = rfc.reuse(r.req_cc, stored, r.now, r.g.heuristic);
        // Invalidated since ATS stored it: validate first (§4.4).
        if (h.invalidated.since(h.io, url)) |t| if (t >= hit.resp_time) {
            reuse = .must_revalidate;
        };
        r.cache_status = if (reuse == .can) "hit-fresh" else "hit-stale";
        if (reuse == .can) {
            r.result = .tier_hit;
            const obj = try r.keepTier(cache, key, hit, stored, hit.resp_fields, hit.req_time, hit.resp_time, false);
            defer obj.release();
            return r.sendKept(cache.tier.?, hit, obj, rfc.currentAge(obj.stored(), r.now));
        }
        if (only_if_cached) return r.sendError(504);

        var got = r.fetchFromParents(rule, try rfc.validators(r.arena, stored), .{});
        if (got.status == 304) {
            got.finish(h.io);
            if (try rfc.freshen(r.arena, hit.resp_fields, got.fields, got.resp_time)) |fields| {
                r.result = .tier_revalidated;
                const obj = try r.keepTier(cache, key, hit, stored, fields, got.req_time, got.resp_time, true);
                defer obj.release();
                r.dropSuperseded(rule, cache, key, obj);
                return r.sendKept(cache.tier.?, hit, obj, null);
            }
            // §4.3.4: a 304 for another representation updates nothing.
            got = r.fetchFromParents(rule, null, .{});
        }
        if (reuse == .must_revalidate_can_stale and (got.failed or got.status >= 500)) {
            got.finish(h.io);
            r.result = .tier_stale;
            return r.sendTier(cache.tier.?, hit, stored, rfc.currentAge(stored, r.now));
        }
        const obj = switch (try r.settle(cache, key, &got, true, .{ .tier = rule }, null)) {
            .obj => |o| o,
            .sent => |failure| {
                r.dropStored(rule, cache, key);
                r.result = .tier_refreshed;
                if (failure) |err| return err;
                return;
            },
            .relay => |rl| {
                r.dropStored(rule, cache, key);
                r.result = .tier_refreshed;
                return r.sendRelay(rule, rl, false);
            },
        };
        defer obj.release();
        if (r.fillFailure(obj)) |code| {
            if (reuse == .must_revalidate_can_stale) {
                r.result = .tier_stale;
                return r.sendTier(cache.tier.?, hit, stored, rfc.currentAge(stored, r.now));
            }
            return r.sendError(code);
        }
        r.dropSuperseded(rule, cache, key, obj);
        r.result = .tier_refreshed;
        _ = try r.sendStored(rule, cache, obj, null);
    }

    /// Keeps a tier response in memory with `fields` and the times it was
    /// last validated: with its body when that is small enough, else as
    /// fields alone (`tier_body`), so it is not validated again on every
    /// request. The body reader is left unread. `validated`: `fields` are
    /// from a parent's 304, which `no_store` keeps out as it would its 200.
    fn keepTier(r: *Request, cache: *const NamedCache, key: []const u8, hit: Tier.Hit, stored: rfc.Stored, fields: []const Field, request_time: i64, response_time: i64, validated: bool) !*CacheObj {
        const cc = try rfc.parseCacheControl(r.arena, fields);
        const storable = !(validated and r.no_store) and rfc.canStore("GET", hit.req_fields, null, stored.code, fields, cc);
        const small = hit.size <= cache.promote_max;
        var body: []u8 = &.{};
        if (small) {
            body = try r.arena.alloc(u8, hit.size);
            var n: usize = 0;
            while (n < body.len) {
                const got = try hit.body.read(body[n..]);
                if (got == 0) return error.Truncated;
                n += got;
            }
        }
        const obj = try CacheObj.create(r.h.gpa, .{
            .body = body,
            .req_fields = hit.req_fields,
            .resp_fields = fields,
            .code = hit.status,
            .origin_code = hit.status,
            .request_time = request_time,
            .response_time = response_time,
            .storable = storable,
            .tier_body = !small,
            .tier_stamp = hit.resp_time,
        });
        errdefer obj.release();
        // A tier hit served as it is need not be kept without its body:
        // the tier has it all already.
        if (storable and (small or response_time != hit.resp_time) and cache.admit(key)) try cache.keep(key, obj);
        return obj;
    }

    /// After a validation, a response that may not be stored supersedes
    /// the stored one, which must not be served again, stale or not: the
    /// memory copy goes, and the tier copy is marked for validation.
    fn dropSuperseded(r: *Request, rule: *const remap.Rule, cache: *const NamedCache, key: []const u8, obj: *CacheObj) void {
        // A shared response too large to keep is not stored either.
        if ((obj.storable and !obj.windowed()) or serverFailed(obj.origin_code)) return;
        _ = rule;
        cache.drop(key);
        if (cache.tier != null) r.h.invalidated.mark(r.h.gpa, r.h.io, r.cache_url, r.now);
    }

    /// Sends what `keepTier` made: from memory when it read the body,
    /// else streamed from the tier.
    fn sendKept(r: *Request, tier: *Tier, hit: Tier.Hit, obj: *CacheObj, age: ?i64) !void {
        if (obj.tier_body) return r.sendTier(tier, hit, obj.stored(), age);
        return r.sendObj(obj, age);
    }

    /// Fetches through the coalescer: concurrent misses for one key make
    /// one parent request. Never fails: a failure is a 502 or 504 object.
    /// A response that may not be shared lets the other requests go at
    /// once (each then fetches for itself); so does one too large to keep
    /// that cannot be shared through a window (`shareable`), which comes
    /// back as a relay, its body still to pass on.
    fn fetch(r: *Request, rule: *const remap.Rule, cache: *const NamedCache, key: []const u8, reval: ?*CacheObj) Fetched {
        // Waiting on the parent, or on another request's fetch: no client
        // deadline (the parent has its own).
        r.deadline.disarm();
        defer r.armWrite();
        var f: Fetch = .{ .r = r, .rule = rule, .cache = cache, .key = key, .reval = reval };
        if (r.h.getter.get(key, &f, Fetch.run, Fetch.canUse)) |obj| return .{ .obj = obj };
        if (f.relay) |rl| return .{ .relay = rl };
        if (f.sent) |failure| return .{ .sent = failure };
        return .{ .obj = f.failure() };
    }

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
    };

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
            var got = r.fetchFromParents(f.rule, vals, .{});
            if (f.reval) |old| if (got.status == 304) {
                got.finish(r.h.io);
                if (freshenStored(r.arena, old.resp_fields, got.fields, got.resp_time) catch return null) |fields| {
                    const obj = r.storeFreshened(f.cache, f.key, old, got, fields) catch return null;
                    r.dropSuperseded(f.rule, f.cache, f.key, obj);
                    return obj;
                }
                // §4.3.4: a 304 for another representation updates nothing.
                got = r.fetchFromParents(f.rule, null, .{});
            };
            const settled = r.settle(f.cache, f.key, &got, f.reval != null, if (f.reval != null) .memory else .none, lease) catch return null;
            switch (settled) {
                .obj => |obj| {
                    if (f.reval != null) r.dropSuperseded(f.rule, f.cache, f.key, obj);
                    return obj;
                },
                .relay => |rl| {
                    if (f.reval != null) r.dropStored(f.rule, f.cache, f.key);
                    f.relay = rl;
                    return null;
                },
                .sent => |cut| {
                    if (f.reval != null) r.dropStored(f.rule, f.cache, f.key);
                    f.sent = cut;
                    return null;
                },
            }
        }

        /// Whether a request collapsed onto another's fetch may use its
        /// result (RFC 9111 §4): only a storable response, or a failure to
        /// reach the parent, and only for the same Vary field values; one
        /// still arriving only while it can all be read (`Fill.joinable`).
        fn canUse(f: *Fetch, obj: *CacheObj) bool {
            if (!obj.storable and !noParent(obj.origin_code)) return false;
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
        /// The plugin that makes the body in place of `stream`'s
        /// (`readResponseHook`).
        transform: ?*const plugin.Instance = null,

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
        const storable = !r.no_store and rfc.canStore(if (cacheableMethod(r.method)) "GET" else r.method, r.fields, r.req_cc, got.status, fields, try rfc.parseCacheControl(r.arena, fields));
        // Collapsed requests can use only what may be stored, or a
        // parent's failure (`Fetch.canUse`).
        if (!storable and !noParent(got.status)) if (lease) |l| l.release();
        const cap: u64 = @min(r.g.max_object_bytes, cache.mem.max_bytes);
        if (got.transform != null) return r.settleTransformed(cache, key, got, revalidating, replaces, lease, @intCast(cap));
        if (body.content_length) |n| if (n > cap) {
            // Too large to keep, but shared with requests collapsed onto
            // this one, and those that come while it arrives.
            if (try r.shareable(got, fields, storable, lease))
                return .{ .obj = try r.startFill(cache, key, got, @intCast(n), replaces, lease, @intCast(r.g.share_window_bytes)) };
            if (lease) |l| l.release();
            return .{ .relay = .{ .got = got.* } };
        };
        // A storable 200 of known length, not small: sent to the client
        // (and to collapsed requests) as it arrives, while it is read and
        // then stored.
        if (storable and got.status == 200) if (body.content_length) |n| if (n > fill_min_bytes) {
            return .{ .obj = try r.startFill(cache, key, got, @intCast(n), replaces, lease, null) };
        };
        // Read the body as it comes, with no client deadline; all of it
        // within the parent's `timeout_ms`, as a body read whole always
        // was (nothing but the parent sets the pace here).
        r.deadline.disarm();
        defer r.armWrite();
        if (got.whole_body_ms != 0) body.read_until_ms = watchdog.nowMs(io) + got.whole_body_ms;
        const read = body.readUpTo(r.arena, @intCast(cap));
        // Not after: the body may be passed on, or freed.
        body.read_until_ms = null;
        const part = read catch |err| switch (err) {
            error.OutOfMemory => return err,
            else => {
                got.bodyFailed(err);
                std.debug.print("burrow: parent body for {s}: {s}\n", .{ r.from_uri, @errorName(err) });
                got.finish(io);
                var failed = r.failedGot();
                if (err == error.Timeout) failed.status = code_gateway_timeout;
                return .{ .obj = try r.store(cache, key, failed, revalidating, replaces) };
            },
        };
        if (!part.full) {
            if (lease) |l| l.release();
            return .{ .relay = .{ .got = got.*, .prefix = part.data } };
        }
        got.body = part.data;
        got.finish(io);
        return .{ .obj = try r.store(cache, key, got.*, revalidating, replaces) };
    }

    /// Bodies up to this size are read whole before anything is sent.
    const fill_min_bytes = 256 * 1024;

    /// A body a plugin makes (`Got.transform`), on this request's task:
    /// kept whole, and stored as a parent's would be, up to `cap` bytes;
    /// past that, passed on to this client as it is made, and not stored.
    /// Its length is known only at its end, so it is never shared through
    /// a fill while it is made: collapsed requests wait for it, or, past
    /// the cap, are let go to fetch their own.
    fn settleTransformed(r: *Request, cache: *const NamedCache, key: []const u8, got: *Got, revalidating: bool, replaces: Replaces, lease: ?*thread.Getter.Lease, cap: usize) !Settled {
        const io = r.h.io;
        const body = got.stream.?;
        var x: Transforming = .{ .r = r, .got = got, .cap = cap, .lease = lease };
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
        const ok = got.transform.?.transform(&raw);
        body.read_until_ms = null;
        r.armWrite();
        // Read to its end or not: the connection is reused only if so.
        got.finish(io);
        const failure: ?anyerror = x.failure orelse if (ok) null else error.TransformFailed;
        if (x.bw) |*bw| {
            if (failure) |err| {
                // Cut short: the client must not take it as whole (RFC
                // 9112 §8).
                std.debug.print("burrow: changing the body of {s}: {s}\n", .{ r.from_uri, @errorName(err) });
                r.keep_alive = false;
                return .{ .sent = err };
            }
            bw.end() catch |err| return .{ .sent = err };
            return .{ .sent = null };
        }
        if (x.answered) return .{ .sent = x.failure };
        if (failure) |err| {
            if (x.read_failure) |e| got.bodyFailed(e);
            std.debug.print("burrow: changing the body of {s}: {s}\n", .{ r.from_uri, @errorName(err) });
            var failed = r.failedGot();
            if (x.read_failure) |e| if (e == error.Timeout) {
                failed.status = code_gateway_timeout;
            };
            return .{ .obj = try r.store(cache, key, failed, revalidating, replaces) };
        }
        got.body = x.out.items;
        return .{ .obj = try r.store(cache, key, got.*, revalidating, replaces) };
    }

    /// The calls a plugin's `transform` makes (`plugin.abi.BodyIo`).
    const Transforming = struct {
        r: *Request,
        got: *Got,
        cap: usize,
        lease: ?*thread.Getter.Lease,
        /// The body so far, while it is within `cap`.
        out: std.ArrayList(u8) = .empty,
        /// Past `cap`: the client's response, being sent.
        bw: ?std.http.BodyWriter = null,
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
            n.* = x.got.stream.?.read(buf[0..len]) catch |err| {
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
                if (x.out.items.len + data.len <= x.cap) {
                    x.out.appendSlice(x.r.arena, data) catch |err| {
                        x.failure = err;
                        return .failed;
                    };
                    return .ok;
                }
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
                x.send(x.out.items) catch return .failed;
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
            x.bw.?.writer.writeAll(bytes) catch |err| {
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
            .cc = try rfc.parseCacheControl(r.arena, fields),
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
    fn startFill(r: *Request, cache: *const NamedCache, key: []const u8, got: *Got, len: usize, replaces: Replaces, lease: ?*thread.Getter.Lease, window: ?usize) !*CacheObj {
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
        // stored: what it supersedes is dropped (`dropSuperseded`).
        const add = !obj.windowed() and (replaces == .memory or cache.admit(key));
        if (!add and !obj.windowed() and replaces == .tier) r.h.invalidated.mark(h.gpa, h.io, r.cache_url, r.now);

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
            .body = got.stream.?,
            .pool = got.pool.?,
            .throttler = got.throttler,
            .counters = got.counters,
            .cache = cache,
            .key = key_copy,
            .url = url_copy,
            .add = add,
            .hold = if (lease) |l| l.publish(obj) else null,
        };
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
        body: *parent.Body,
        pool: *parent.Pool,
        throttler: ?*thread.Throttler,
        counters: ?*stats.Parent,
        cache: *const NamedCache,
        key: []u8,
        url: []u8,
        add: bool,
        /// The flight collapsed requests join, open until the fill ends.
        hold: ?thread.Getter.Hold,

        fn run(j: *FillJob) void {
            const io = j.h.io;
            const f = j.obj.fill.?;
            const b = j.body;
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
                };
                const n = b.read(dest) catch |err| {
                    failure = err;
                    break;
                };
                if (n == 0) {
                    failure = error.ParentFailed;
                    break;
                }
                filled += n;
                f.add(n);
            }
            b.destroy(j.pool);
            if (j.throttler) |t| t.release(io);
            if (failure) |err| {
                if (err == error.Abandoned) {
                    // No reader was left, and none could come: any that
                    // does gets the body elsewhere.
                    f.stop();
                } else {
                    if (j.counters) |c| _ = c.errors[@backingInt(stats.ParentError.of(err))].fetchAdd(1, .monotonic);
                    std.debug.print("burrow: parent body for {s}: {s}\n", .{ j.url, @errorName(err) });
                    f.end(false, if (err == error.Timeout) code_gateway_timeout else code_connect_failure);
                }
            } else {
                f.end(true, 0);
                // Stored before the flight closes: no newcomer misses it.
                if (j.add) j.cache.keep(j.key, j.obj) catch {};
            }
            if (j.hold) |hd| hd.end();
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
        defer rl.got.finish(io);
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
        const stream = got.stream.?;
        if (bw.isEliding()) {
            // HEAD: the fields only (the writer still counts the length).
            // The parent connection is dropped.
            if (length) |n| try bw.writer.splatByteAll(0, @intCast(n));
            r.armWrite();
            return bw.end();
        }
        var rest = rl.prefix;
        while (rest.len > 0) {
            const n = @min(rest.len, 64 * 1024);
            r.armWrite();
            try bw.writer.writeAll(rest[0..n]);
            rest = rest[n..];
        }
        while (true) {
            r.armWrite();
            const dest = try bw.writer.writableSliceGreedy(1);
            // Waiting on the parent (its own deadline), not the client.
            r.deadline.disarm();
            const n = stream.read(dest) catch |err| {
                got.bodyFailed(err);
                std.debug.print("burrow: parent body for {s}: {s}\n", .{ r.from_uri, @errorName(err) });
                r.keep_alive = false;
                return error.ParentBodyFailed;
            };
            if (n == 0) break;
            bw.writer.advance(n);
        }
        r.armWrite();
        try bw.end();
    }

    /// Answers the client with `got`'s head: burrow's answer to the
    /// client's own conditionals (unless `as_sent`), or the response, as
    /// `send_response` leaves it. The body writer for a body still to come
    /// (of `length`, if known); null when the answer is whole.
    fn relayHead(r: *Request, got: *const Got, as_sent: bool, length: ?u64) !?std.http.BodyWriter {
        // The client's own conditionals were not sent: burrow answers them
        // (RFC 9111 §4.3.2), as for a stored response.
        if (!as_sent) {
            const s: rfc.Stored = .{
                .code = got.status,
                .fields = got.fields,
                .cc = try rfc.parseCacheControl(r.arena, got.fields),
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
        r.responded = true;
        r.status_sent = head.status;
        const st = head.status;
        if (st == 304 or st == 204 or (st >= 100 and st < 200)) {
            try respondWithoutBody(r.request, st, head.reason, head.headers, r.keepAlive());
            return null;
        }
        if (got.stream == null) {
            if (head.body) |b| {
                try r.respondWhole(head, b);
                return null;
            }
            // Read whole already (a bodiless or failed answer).
            var bw = try r.request.respondStreaming(r.body_buffer, .{
                .content_length = got.body.len,
                .respond_options = .{ .status = @fromBackingInt(@intCast(st)), .reason = head.reason, .keep_alive = r.keepAlive(), .extra_headers = try joinHeaders(r.arena, head.headers) },
            });
            try r.writeContent(&bw, .{ .memory = got.body }, .{ .start = 0, .end = got.body.len });
            r.armWrite();
            try bw.end();
            return null;
        }
        // Without a length, an HTTP/1.0 client knows the end by the close
        // (it has no chunked coding).
        const http10 = r.request.head.version == .@"HTTP/1.0";
        if (length == null and http10) r.keep_alive = false;
        return try r.request.respondStreaming(r.body_buffer, .{
            .content_length = length,
            .respond_options = .{
                .status = @fromBackingInt(@intCast(st)),
                .reason = head.reason,
                .keep_alive = r.keepAlive(),
                .extra_headers = try joinHeaders(r.arena, head.headers),
                .transfer_encoding = if (length == null and http10) .none else null,
            },
        });
    }

    /// The stored response for `key` was superseded by one that is not
    /// stored (passed on as it arrived): it must not be served again.
    fn dropStored(r: *Request, rule: *const remap.Rule, cache: *const NamedCache, key: []const u8) void {
        _ = rule;
        cache.drop(key);
        if (cache.tier != null) r.h.invalidated.mark(r.h.gpa, r.h.io, r.cache_url, r.now);
    }

    /// How `fetchFromParents` sends the request.
    const FetchOptions = struct {
        /// As the client sent it: its Range and conditionals go too.
        as_sent: bool = false,
        /// Bytes of a shared body for a client that fell behind
        /// (`catchUp`): checked against what was sent as the parent sent
        /// it, so `read_response` does not run on it.
        catch_up: bool = false,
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
        g.throttlers[ri].acquire(h.io);
        var held = false;
        defer if (!held) g.throttlers[ri].release(h.io);

        var fields = r.fields;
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
        // Hashed on the client's path and query, or on those a rules file
        // set.
        const sel_target = r.changed_target orelse r.target;
        const q = std.mem.indexOfScalar(u8, sel_target, '?');
        const path = sel_target[0 .. q orelse sel_target.len];
        const query = if (q) |i| sel_target[i + 1 ..] else "";
        const send_rules = r.rule_set.has(.send_request);

        const idempotent = rfc.idempotentMethod(r.method);
        var last: Got = r.failedGot();
        var failures: usize = 0;
        const start = rule.firstParent();
        while (failures <= rule.retry_num) : (failures += 1) {
            const to = rule.parent(path, query, failures, start);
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
            // Each exchange's request, as the rules leave it: they run
            // once the connection is chosen, for `serverTxnCount()`.
            var send_ctx: SendRules = .{ .r = r, .uri = uri, .fields = fields };
            const before_send: parent.BeforeSend = .{ .ctx = &send_ctx, .edit = SendRules.edit };
            if (send_rules) opts.before_send = &before_send;
            const counters = g.parents[ri][(@intFromPtr(to) - @intFromPtr(rule.to.ptr)) / @sizeOf(remap.To)];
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
                std.debug.print("burrow: parent error for {s} {s}: {s}\n", .{ method, uri, @errorName(err) });
                // When every parent timed out, the client is told so.
                if (last.failed) {
                    const timed_out = err == error.Timeout or err == error.ConnectTimeout or err == error.HeaderTimeout;
                    last.status = if (timed_out) code_gateway_timeout else code_connect_failure;
                    last.body = if (timed_out) "Gateway Timeout" else "Bad Gateway";
                }
                // RFC 9110 §9.2.2: a non-idempotent request is sent again
                // only if it was never sent.
                const unsent = err == error.ConnectFailed or err == error.ConnectTimeout;
                if (!idempotent and !unsent) break;
                continue;
            };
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
            if (!idempotent or !remap.Rule.isRetryCode(rule.retry_codes, resp.status)) break;
        }
        if (!last.failed and !fo.catch_up and r.rule_set.has(.read_response)) {
            if (!(r.readResponseHook(&last, fo.as_sent) catch false)) {
                if (last.stream) |b| b.destroy(h.pool);
                return r.rulesFailedGot();
            }
        }
        if (last.stream != null) {
            held = true;
            last.throttler = &g.throttlers[ri];
        }
        return last;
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

    /// Makes the object for a parent response, and stores it in memory if
    /// RFC 9111 §3 allows and the cache admits it. While revalidating, a
    /// 5xx does not replace the stored response (§4.3.3). A response that
    /// replaces an object in memory needs no admission; one replacing a
    /// tier object does, and if refused, the tier copy (now superseded,
    /// though kept nowhere) is marked so it is validated before any reuse
    /// and never served stale.
    fn store(r: *Request, cache: *const NamedCache, key: []const u8, got: Got, revalidating: bool, replaces: Replaces) !*CacheObj {
        const h = r.h;
        const fields = try storedFields(r.arena, got.fields);
        const storable = !got.failed and !got.generated and !r.no_store and
            rfc.canStore(if (cacheableMethod(r.method)) "GET" else r.method, r.fields, r.req_cc, got.status, fields, try rfc.parseCacheControl(r.arena, fields));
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
        });
        errdefer obj.release();
        if (storable and !(revalidating and got.status >= 500)) {
            if (replaces == .memory or cache.admit(key)) {
                try cache.keep(key, obj);
            } else if (replaces == .tier) {
                r.h.invalidated.mark(r.h.gpa, r.h.io, r.cache_url, r.now);
            }
        }
        return obj;
    }

    /// What a response given to `store` replaces.
    const Replaces = union(enum) {
        none,
        memory,
        /// A tier object, for the rule's cache URL.
        tier: *const remap.Rule,
    };

    /// A stored response freshened by a 304 (RFC 9111 §4.3.4), now as old
    /// as that 304.
    fn storeFreshened(r: *Request, cache: *const NamedCache, key: []const u8, old: *CacheObj, got: Got, fields: []const Field) !*CacheObj {
        const cc = try rfc.parseCacheControl(r.arena, fields);
        const storable = !r.no_store and rfc.canStore("GET", old.req_fields, null, old.code, fields, cc);
        const obj = try CacheObj.create(r.h.gpa, .{
            .body = old.body,
            .req_fields = old.req_fields,
            .resp_fields = fields,
            .code = old.code,
            .origin_code = 304,
            .proxy = got.proxy,
            .request_time = got.req_time,
            .response_time = got.resp_time,
            .storable = storable,
            .tier_body = old.tier_body,
            .tier_stamp = old.tier_stamp,
        });
        errdefer obj.release();
        if (storable) try cache.freshen(key, obj);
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
            .suffix => |sfx| try std.mem.concat(r.arena, u8, &.{ base, sfx }),
            .path => |p| try std.mem.concat(r.arena, u8, &.{ originOf(base), p }),
        };
        if (!keep_query) {
            if (std.mem.indexOfScalar(u8, uri, '?')) |i| uri = uri[0..i];
        }
        return uri;
    }

    /// Go grove's cache key: `METHOD:URL`, HEAD sharing GET's key.
    fn cacheKey(r: *Request, method: []const u8) ![]const u8 {
        const m = if (std.mem.eql(u8, method, "HEAD")) "GET" else method;
        return std.mem.concat(r.arena, u8, &.{ m, ":", r.cache_url });
    }

    /// The engine's view of this request, with the client request, which
    /// every hook can read.
    fn rulesHost(r: *Request) !rules_host.Host {
        if (r.rules_req == null) {
            const rule = r.rule.?;
            const m = try r.arena.create(rules_host.Msg);
            m.* = try .init(r.arena, r.fields, 0);
            const u = try r.arena.create(rules_host.ClientUrl);
            const base = try std.mem.concat(r.arena, u8, &.{ rule.to[0].url, r.from_uri[rule.from.len..] });
            u.* = rules_host.ClientUrl.parse(base) orelse return error.BadRuleUrl;
            r.rules_req = m;
            r.rules_url = u;
        }
        var host: rules_host.Host = .{
            .arena = r.arena,
            .request_method = r.method,
            .client_ip = r.effective_ip orelse r.client_ip,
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
        };
        host.msgs[@backingInt(rules_host.Target.client_request)] = r.rules_req;
        return host;
    }

    const RemapOutcome = union(enum) {
        /// On to the cache, with the key the rules set, if any.
        go_on: ?[]const u8,
        /// The client has its answer.
        answered,
    };

    /// Runs the rule's `remap` rules on the client request: they may
    /// change its fields, its path and query (what the parents are asked
    /// for, and the cache key), set the cache key, or answer it.
    fn remapHook(r: *Request, rule: *const remap.Rule) !RemapOutcome {
        var host = try r.rulesHost();
        const req = r.rules_req.?;
        const url = r.rules_url.?;
        if (rules_host.run(r.rule_set, .remap, &host) == .failed) {
            try r.sendError(500);
            return .answered;
        }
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
        if (host.answer) |a| {
            try r.sendAnswer(a);
            return .answered;
        }
        return .{ .go_on = host.cache_key };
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
            got.transform = t;
            got.fields = try transformedFields(r.arena, got.fields);
        };
        return true;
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
        if (got.origin_status == null) got.origin_status = got.status;
        if (got.status < 400 or 599 < got.status) got.status = 500;
        got.fields = out;
        got.body = fetched.body;
        got.generated = true;
    }

    /// The response to `url` for `setBodyFrom`, if a 200 with a body of
    /// at most `max_object_bytes`, the most burrow holds of a response in
    /// memory, from a parent of the remap rule it matches. Neither the
    /// cache nor that rule's rules take part, so a page under the same
    /// rules can't fetch itself; nor its throttler, which this request may
    /// hold.
    fn fetchBodyFrom(r: *Request, url: []const u8) ?parent.Response {
        const g = r.g;
        const rule = g.rules.find(url) orelse return null;
        const authority = url[(std.mem.indexOf(u8, url, "://") orelse return null) + 3 ..];
        const target = authority[std.mem.indexOfAny(u8, authority, "/?") orelse authority.len ..];
        const q = std.mem.indexOfScalar(u8, target, '?');
        const to = rule.parent(target[0 .. q orelse target.len], if (q) |i| target[i + 1 ..] else "", 0, rule.firstParent());
        const uri = std.mem.concat(r.arena, u8, &.{ to.url, url[rule.from.len..] }) catch return null;
        var opts = g.parent_options;
        opts.max_body = @intCast(@min(g.max_object_bytes, std.math.maxInt(usize)));
        opts.timeout_ms = to.timeout_ms;
        if (to.header_timeout_ms) |t| opts.header_timeout_ms = t;
        if (to.proxy) |*p| opts.proxy = p;
        const resp = parent.request(r.h.pool, r.arena, "GET", uri, &.{}, null, opts) catch |err| {
            std.debug.print("burrow: setBodyFrom fetch of {s}: {s}\n", .{ uri, @errorName(err) });
            return null;
        };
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
        r.responded = true;
        r.status_sent = head.status;
        const st: std.http.Status = @fromBackingInt(@intCast(head.status));
        try r.request.respond(body, .{
            .status = st,
            .reason = head.reason,
            .keep_alive = r.keepAlive(),
            // std's `respond` checks each header for CRLF where safety
            // checks are on, which a joined one has.
            .extra_headers = if (std.debug.runtime_safety) head.headers else try joinHeaders(r.arena, head.headers),
        });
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

    /// Sends `obj`; with `age` when served from storage without
    /// validation. Returns false if its body was in the tier and is gone,
    /// with nothing sent.
    fn sendStored(r: *Request, rule: *const remap.Rule, cache: *const NamedCache, obj: *CacheObj, age: ?i64) !bool {
        if (!obj.tier_body) {
            try r.sendObj(obj, age);
            return true;
        }
        _ = rule;
        const tier = cache.tier orelse return false;
        const hit = switch (try tier.lookup(r.arena, r.cache_url, r.fields, r.now)) {
            .hit => |hit| hit,
            .miss, .unusable => return false,
        };
        // The same ATS object the fields were kept for.
        if (hit.resp_time != obj.tier_stamp) return false;
        try r.sendTier(tier, hit, obj.stored(), age);
        return true;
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
        r.responded = true;
        r.status_sent = 304;
        try respondWithoutBody(r.request, 304, head.reason, head.headers, r.keepAlive());
        return true;
    }

    fn sendObj(r: *Request, obj: *CacheObj, age: ?i64) !void {
        if (obj.fill != null and !obj.complete()) return r.sendContent(obj.stored(), "", .{ .filling = obj }, age);
        return r.sendContent(obj.stored(), "", .{ .memory = obj.body }, age);
    }

    /// Streams a tier hit's body from the spans, with the fields of `s`.
    fn sendTier(r: *Request, tier: *Tier, hit: Tier.Hit, s: rfc.Stored, age: ?i64) !void {
        return r.sendContent(s, hit.reason, .{ .tier = .{ .tier = tier, .hit = hit } }, age);
    }

    /// Where a response's content comes from.
    const Content = union(enum) {
        memory: []const u8,
        /// A body still arriving (`CacheObj.Fill`).
        filling: *CacheObj,
        tier: struct { tier: *Tier, hit: Tier.Hit },

        fn size(c: Content) u64 {
            return switch (c) {
                .memory => |b| b.len,
                .filling => |o| o.fill.?.total,
                .tier => |t| t.hit.size,
            };
        }
    };

    /// Sends the response `s` with `content`: a 304 if the client's
    /// conditionals allow, else the whole of it, or the ranges the client
    /// asked for (RFC 9110 §14), or a 416. `reason` is the stored reason
    /// phrase, if any.
    fn sendContent(r: *Request, s: rfc.Stored, reason: []const u8, content: Content, age: ?i64) !void {
        if (try r.sendNotModified(s, age)) return;
        var headers: std.ArrayList(std.http.Header) = .fromOwnedSlice(if (s.send_fields) |sf|
            try r.responseHeadersFiltered(sf, true, age, false)
        else
            try r.responseHeaders(s.fields, age));
        if (s.code == 304 or s.code == 204 or (s.code >= 100 and s.code < 200)) {
            var head: Head = .{ .status = s.code, .headers = headers.items };
            if (!try r.sendResponseHook(&head, false)) return r.sendRulesFailure();
            r.responded = true;
            r.status_sent = s.code;
            return respondWithoutBody(r.request, s.code, head.reason, head.headers, r.keepAlive());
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
                r.responded = true;
                r.status_sent = head.status;
                var bw = try r.request.respondStreaming(r.body_buffer, .{
                    .content_length = size,
                    .respond_options = .{
                        .status = @fromBackingInt(@intCast(head.status)),
                        .reason = head.reason orelse if (reason.len != 0 and head.status == s.code) reason else null,
                        .keep_alive = r.keepAlive(),
                        .extra_headers = try joinHeaders(r.arena, head.headers),
                    },
                });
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
                    r.responded = true;
                    r.status_sent = 206;
                    var bw = try r.request.respondStreaming(r.body_buffer, .{
                        .content_length = ranges[0].len(),
                        .respond_options = .{ .status = .partial_content, .reason = head.reason, .keep_alive = r.keepAlive(), .extra_headers = try joinHeaders(r.arena, head.headers) },
                    });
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
                r.responded = true;
                r.status_sent = 206;
                var out: std.ArrayList(std.http.Header) = .empty;
                for (head.headers) |hd| if (!std.ascii.eqlIgnoreCase(hd.name, "Content-Type")) try out.append(r.arena, hd);
                try out.append(r.arena, .{ .name = "Content-Type", .value = try std.fmt.allocPrint(r.arena, "multipart/byteranges; boundary={s}", .{boundary}) });
                var bw = try r.request.respondStreaming(r.body_buffer, .{
                    .content_length = total,
                    .respond_options = .{ .status = .partial_content, .reason = head.reason, .keep_alive = r.keepAlive(), .extra_headers = try joinHeaders(r.arena, out.items) },
                });
                for (ranges, part_heads) |range, ph| {
                    r.armWrite();
                    try bw.writer.writeAll(ph);
                    try r.writeContent(&bw, content, range);
                }
                r.armWrite();
                try bw.writer.writeAll(tail);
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
    /// 128 KiB writes of a 1 MiB body cost a third more kernel time). Tier
    /// content is read from the fragment that holds the range's start.
    fn writeContent(r: *Request, bw: *std.http.BodyWriter, content: Content, range: rfc.ByteRange) !void {
        if (bw.isEliding()) return bw.writer.splatByteAll(0, @intCast(range.len()));
        switch (content) {
            .memory => |body| {
                r.armWrite();
                try passOn(&bw.writer, body[@intCast(range.start)..@intCast(range.end)]);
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
                    try passOn(&bw.writer, f.buf[pos..upto]);
                    pos = upto;
                    // What is written is sent before waiting again.
                    r.armWrite();
                    try bw.writer.flush();
                }
            },
            .tier => |t| {
                const whole = range.start == 0 and range.end == t.hit.size;
                const reader = if (whole) t.hit.body else try t.tier.rangeReader(r.arena, t.hit, range.start, range.end);
                var sent: u64 = 0;
                while (true) {
                    r.armWrite();
                    const dest = try bw.writer.writableSliceGreedy(1);
                    const n = try reader.read(dest);
                    if (n == 0) break;
                    bw.writer.advance(n);
                    sent += n;
                }
                if (sent != range.len()) return error.Truncated;
            },
        }
    }

    /// Bytes `range` of a shared body (`CacheObj.Fill.windowed`): from
    /// the window while this client keeps up with it, and the rest from
    /// the parent (`catchUp`).
    fn writeShared(r: *Request, bw: *std.http.BodyWriter, obj: *CacheObj, range: rfc.ByteRange) !void {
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
    fn copyShared(r: *Request, bw: *std.http.BodyWriter, f: *CacheObj.Fill, reader: *CacheObj.Fill.Reader, max: usize) !usize {
        r.armWrite();
        var dest = try bw.writer.writableSliceGreedy(1);
        var n = try f.copy(reader, dest[0..@min(dest.len, max)], false);
        if (n == null) {
            try bw.writer.flush();
            dest = try bw.writer.writableSliceGreedy(1);
            // Waiting on the parent, not the client.
            r.deadline.disarm();
            n = try f.copy(reader, dest[0..@min(dest.len, max)], true);
        }
        bw.writer.advance(n.?);
        return n.?;
    }

    /// Bytes `pos` to `end` of a shared body, for a client that fell
    /// behind its window (or came too late, or asked too far ahead):
    /// asked of the parent with Range (RFC 9110 §14.2), as long as the
    /// representation is still the one being sent (If-Range, §13.1.5).
    /// An answer whose content cannot be combined with what was sent
    /// (§15.3.7.3) cuts the response short; a 200 to the same
    /// representation (a parent that ignores Range) is read from `pos`.
    fn catchUp(r: *Request, bw: *std.http.BodyWriter, obj: *CacheObj, pos: usize, end: usize) !void {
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
        try bw.writer.flush();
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
                const n = body.read(scratch[0..@min(scratch.len, skip)]) catch |err| return r.catchUpFailed(&got, err);
                if (n == 0) return r.catchUpFailed(&got, error.ParentFailed);
                skip -= n;
            }
        }
        var left = end - pos;
        while (left > 0) {
            r.armWrite();
            const dest = try bw.writer.writableSliceGreedy(1);
            r.deadline.disarm();
            const n = body.read(dest[0..@min(dest.len, left)]) catch |err| return r.catchUpFailed(&got, err);
            if (n == 0) return r.catchUpFailed(&got, error.ParentFailed);
            bw.writer.advance(n);
            left -= n;
        }
        r.armWrite();
    }

    fn catchUpFailed(r: *Request, got: *const Got, err: anyerror) error{ParentBodyFailed} {
        got.bodyFailed(err);
        std.debug.print("burrow: parent body for {s}: {s}\n", .{ r.from_uri, @errorName(err) });
        return r.cutShort();
    }

    /// The response cannot be completed: the connection closes with it
    /// short (RFC 9112 §8), never ended as if complete.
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
        if (!cacheableMethod(r.method)) {
            // RFC 9110 §15.5.6: a 405 lists the methods supported.
            r.responded = true;
            r.status_sent = 405;
            r.result = .error_response;
            return r.request.respond("Method Not Allowed", .{
                .status = .method_not_allowed,
                .keep_alive = r.keepAlive(),
                .extra_headers = &.{
                    .{ .name = "Allow", .value = "GET, HEAD" },
                    .{ .name = "Content-Type", .value = "text/plain; charset=utf-8" },
                },
            });
        }
        var out: std.Io.Writer.Allocating = .init(r.arena);
        try std.json.Stringify.value(try Stats.of(h, r.g, r.arena), .{ .whitespace = .indent_2 }, &out.writer);
        try out.writer.writeByte('\n');
        r.result = .stats;
        r.responded = true;
        r.status_sent = 200;
        try r.request.respond(out.written(), .{
            .keep_alive = r.keepAlive(),
            .extra_headers = &.{
                .{ .name = "Content-Type", .value = "application/json" },
                .{ .name = "Cache-Control", .value = "no-store" },
            },
        });
    }

    fn sendError(r: *Request, code: u16) !void {
        const st: std.http.Status = @fromBackingInt(@intCast(code));
        r.result = .error_response;
        var head: Head = .{
            .status = code,
            .headers = try r.arena.dupe(std.http.Header, &.{.{ .name = "Content-Type", .value = "text/plain; charset=utf-8" }}),
            .body = st.phrase() orelse "",
        };
        if (!try r.sendResponseHook(&head, true)) {
            r.rules_failed = true;
            head = .{ .status = 500, .headers = head.headers, .body = "Internal Server Error" };
        }
        return r.respondWhole(head, head.body orelse "");
    }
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
    caches: []const CacheStats,

    const CacheStats = struct {
        /// "" for the default cache.
        name: []const u8,
        bytes: u64,
        objects: u64,
        /// Null when the cache has no admission table.
        admission: ?udi.Table.Stats,
        /// Null when the cache has no disk tier.
        disk: ?DiskTier.Stats,
    };

    fn of(h: *Handler, g: *const Live, arena: std.mem.Allocator) !Stats {
        const caches = try arena.alloc(CacheStats, h.caches.len);
        for (h.caches, caches) |c, *o| o.* = .{
            .name = c.name,
            .bytes = c.mem.size(),
            .objects = c.mem.count(),
            .admission = if (c.admission) |t| t.stats() else null,
            .disk = if (c.disk) |d| d.stats() else null,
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
    if ((try rfc.parseCacheControl(arena, fields)).has("no-transform")) return false;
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

fn storedFields(arena: std.mem.Allocator, fields: []const Field) ![]const Field {
    var out: std.ArrayList(Field) = try .initCapacity(arena, fields.len);
    for (fields) |f| if (rfc.storedField(f.name)) out.appendAssumeCapacity(f);
    return out.items;
}

/// Request fields only the client's own request may carry to a parent.
const client_only_fields = [_][]const u8{ "If-None-Match", "If-Modified-Since", "If-Match", "If-Unmodified-Since", "If-Range", "Range" };

/// A 304, 204 or 1xx: no Content-Length at all (`respond` would send
/// `content-length: 0`, which for a 304 claims an empty representation).
fn respondWithoutBody(request: *std.http.Server.Request, status: u16, reason: ?[]const u8, headers: []const std.http.Header, keep_alive: bool) !void {
    // Any request body has been read in full by now (`Handler.serve`).
    const ka = keep_alive and request.head.keep_alive;
    if (ka) request.server.reader.state = .ready;
    const out = request.server.out;
    const st: std.http.Status = @fromBackingInt(@intCast(status));
    try out.print("HTTP/1.1 {d} {s}\r\n", .{ status, reason orelse st.phrase() orelse "" });
    switch (request.head.version) {
        .@"HTTP/1.0" => if (ka) try out.writeAll("connection: keep-alive\r\n"),
        .@"HTTP/1.1" => if (!ka) try out.writeAll("connection: close\r\n"),
    }
    for (headers) |hd| {
        var vecs: [4][]const u8 = .{ hd.name, ": ", hd.value, "\r\n" };
        try out.writeVecAll(&vecs);
    }
    try out.writeAll("\r\n");
    try out.flush();
}

/// `headers` as the one header std's server writes the same bytes for:
/// the first's name, and a value that runs on through the others
/// ("v1\r\nName2: v2..."). std writes each header with `writeVecAll` of
/// four pieces, a third of a small hit's CPU; one header is one call.
/// Only for writing: rules and checks see `headers` as they are.
fn joinHeaders(arena: std.mem.Allocator, headers: []const std.http.Header) ![]const std.http.Header {
    if (headers.len < 2) return headers;
    var len: usize = headers[0].value.len;
    for (headers[1..]) |hd| len += 2 + hd.name.len + 2 + hd.value.len;
    const v = try arena.alloc(u8, len);
    var at: usize = 0;
    for (headers, 0..) |hd, i| {
        if (i > 0) {
            for ([_][]const u8{ "\r\n", hd.name, ": " }) |part| {
                @memcpy(v[at..][0..part.len], part);
                at += part.len;
            }
        }
        @memcpy(v[at..][0..hd.value.len], hd.value);
        at += hd.value.len;
    }
    std.debug.assert(at == len);
    const one = try arena.alloc(std.http.Header, 1);
    one[0] = .{ .name = headers[0].name, .value = v };
    return one;
}

test joinHeaders {
    var arena_state: std.heap.ArenaAllocator = .init(std.testing.allocator);
    defer arena_state.deinit();
    const a = arena_state.allocator();
    const hs: []const std.http.Header = &.{ .{ .name = "A", .value = "1" }, .{ .name = "Bee", .value = "" }, .{ .name = "C", .value = "x y" } };
    const one = try joinHeaders(a, hs);
    try std.testing.expectEqual(1, one.len);
    var w: std.Io.Writer.Allocating = .init(a);
    for (one) |hd| try w.writer.print("{s}: {s}\r\n", .{ hd.name, hd.value });
    try std.testing.expectEqualStrings("A: 1\r\nBee: \r\nC: x y\r\n", w.written());
    try std.testing.expectEqual(hs.ptr, (try joinHeaders(a, hs[0..1])).ptr);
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
