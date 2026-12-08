//! Serving one request: remap, cache lookup (memory, then the cyclone
//! tier), reuse or revalidation as RFC 7234 allows, and fetching from the
//! parents with retries (Go grove `cache.Handler` and `Retrier`).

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
const thread = @import("thread.zig");

/// The status sent when no parent could be reached.
pub const code_connect_failure: u16 = 502;
/// The status sent when no parent answered in time.
pub const code_gateway_timeout: u16 = 504;

/// A status grove made up because no parent answered.
fn noParent(code: u16) bool {
    return code == code_connect_failure or code == code_gateway_timeout;
}

/// A cache a remap rule can name: memory, with an optional cyclone tier
/// behind it.
pub const NamedCache = struct {
    name: []const u8,
    mem: *MemCache,
    tier: ?*Tier = null,
    /// Bodies up to this size are copied from the tier into memory.
    promote_max: u64 = 0,
};

pub const Handler = struct {
    gpa: std.mem.Allocator,
    io: Io,
    rules: *const remap.Rules,
    caches: []const NamedCache,
    getter: thread.Getter,
    /// One per rule, in rule order.
    throttlers: []thread.Throttler,
    client: *std.http.Client,
    /// `rfc_compliant`.
    strict: bool,
    connection_close: bool,
    scheme: []const u8 = "http",
    access_log: bool = false,
    parent_options: parent.Options = .{},

    pub fn cacheFor(h: *const Handler, name: []const u8) ?*const NamedCache {
        for (h.caches) |*c| if (std.mem.eql(u8, c.name, name)) return c;
        return null;
    }

    /// Serves `request`, read from a client at `client_ip`. Returns whether
    /// the connection may be reused.
    pub fn serve(h: *Handler, arena: std.mem.Allocator, request: *std.http.Server.Request, client_ip: remap.Ip, body_buffer: []u8) !bool {
        const start = Io.Clock.awake.now(h.io);
        var ctx: Request = .{
            .h = h,
            .arena = arena,
            .request = request,
            .method = @tagName(request.head.method),
            .now = Io.Clock.real.now(h.io).toSeconds(),
            .body_buffer = body_buffer,
            .keep_alive = request.head.keep_alive and !h.connection_close,
        };
        // Copy the request fields: the head's bytes are invalidated once a
        // response starts.
        var fields: std.ArrayList(Field) = .empty;
        var host: []const u8 = "";
        var it = request.iterateHeaders();
        while (it.next()) |f| {
            const copy: Field = .{ .name = try arena.dupe(u8, f.name), .value = try arena.dupe(u8, f.value) };
            if (std.ascii.eqlIgnoreCase(f.name, "Host") and host.len == 0) host = copy.value;
            try fields.append(arena, copy);
        }
        ctx.fields = fields.items;
        const target = try arena.dupe(u8, request.head.target);
        ctx.target = target;
        ctx.from_uri = try std.mem.concat(arena, u8, &.{ h.scheme, "://", host, target });

        ctx.run(client_ip) catch |err| {
            if (!ctx.responded) {
                std.debug.print("grove: {s} {s}: {s}\n", .{ ctx.method, ctx.from_uri, @errorName(err) });
                try ctx.sendError(500);
            } else return err;
        };
        if (h.access_log) {
            const us = start.durationTo(Io.Clock.awake.now(h.io)).toMicroseconds();
            std.debug.print("{s} {s} {d} {s} {d}us\n", .{ ctx.method, ctx.from_uri, ctx.status_sent, @tagName(ctx.result), us });
        }
        return ctx.keep_alive;
    }
};

/// How a request was answered, for the log.
const Result = enum { none, mem_hit, mem_revalidated, tier_hit, tier_revalidated, tier_refreshed, tier_stale, miss, error_response };

/// One request in flight.
const Request = struct {
    h: *Handler,
    arena: std.mem.Allocator,
    request: *std.http.Server.Request,
    method: []const u8,
    target: []const u8 = "",
    from_uri: []const u8 = "",
    fields: []const Field = &.{},
    req_cc: rfc.CacheControl = .{},
    now: i64,
    body_buffer: []u8,
    keep_alive: bool,
    responded: bool = false,
    status_sent: u16 = 0,
    result: Result = .none,

    fn run(r: *Request, client_ip: remap.Ip) !void {
        const h = r.h;
        const rule = h.rules.find(r.from_uri) orelse return r.sendError(404);
        if (!rule.allowed(client_ip)) return r.sendError(403);
        if (rule.connection_close) r.keep_alive = false;
        const cache = h.cacheFor(rule.cache_name) orelse return r.sendError(500);

        r.req_cc = try rfc.parseCacheControl(r.arena, r.fields);
        const key = try rule.cacheKey(r.arena, r.method, r.from_uri);
        const cacheable_method = cacheableMethod(r.method);

        // Memory. An object stored for a request with other Vary field
        // values is passed over (and replaced by the next fetch).
        if (cache.mem.get(key)) |obj| mem: {
            defer obj.release();
            if (!rfc.varyMatches(r.fields, obj.req_fields, obj.resp_fields)) break :mem;
            const reuse = rfc.canReuseStored(r.fields, obj.resp_fields, r.req_cc, obj.resp_cc, obj.resp_resp_time, r.now, h.strict);
            switch (reuse) {
                .can => {
                    r.result = .mem_hit;
                    return r.sendObj(obj);
                },
                .cannot => return r.fetchAndSend(rule, cache, key, null),
                .must_revalidate, .must_revalidate_can_stale => {
                    const fresh = r.fetch(rule, cache, key, obj);
                    defer fresh.release();
                    if (noParent(fresh.origin_code) and reuse == .must_revalidate_can_stale) {
                        r.result = .mem_hit;
                        return r.sendObj(obj);
                    }
                    r.result = if (fresh.origin_code == 304) .mem_revalidated else .miss;
                    return r.sendObj(fresh);
                },
            }
        }

        // The cyclone tier.
        if (cache.tier) |tier| if (cacheable_method) {
            switch (try tier.lookup(r.arena, try rule.cacheUrl(r.arena, r.from_uri), r.fields, r.now)) {
                .hit => |hit| return r.serveTierHit(rule, cache, key, hit),
                .miss, .unusable => {},
            }
        };

        return r.fetchAndSend(rule, cache, key, null);
    }

    /// A stored ATS response: reuse it, or revalidate it with the parent.
    fn serveTierHit(r: *Request, rule: *const remap.Rule, cache: *const NamedCache, key: []const u8, hit: Tier.Hit) !void {
        const h = r.h;
        const resp_cc = try rfc.parseCacheControl(r.arena, hit.resp_fields);
        const reuse = rfc.canReuseStored(r.fields, hit.resp_fields, r.req_cc, resp_cc, hit.resp_time, r.now, h.strict);
        if (reuse == .can) {
            r.result = .tier_hit;
            if (hit.size <= cache.promote_max) {
                const obj = try r.promote(cache, key, hit);
                defer obj.release();
                return r.sendObj(obj);
            }
            return r.sendTier(hit, hit.resp_fields);
        }
        if (reuse == .cannot) return r.fetchAndSend(rule, cache, key, null);

        // Revalidate: If-Modified-Since from the stored Last-Modified, or
        // its Date (as Go grove's `LastModified`).
        const lm = http.getDate(hit.resp_fields, "Last-Modified") orelse http.getDate(hit.resp_fields, "Date") orelse hit.resp_time;
        const got = r.fetchFromParents(rule, lm);
        if (got.status == 304) {
            r.result = .tier_revalidated;
            // The stored response, with the parent's new Date.
            var fields = hit.resp_fields;
            if (http.get(got.fields, "Date")) |d| fields = try http.set(r.arena, fields, "Date", d);
            return r.sendTier(hit, fields);
        }
        if (got.failed and reuse == .must_revalidate_can_stale) {
            r.result = .tier_stale;
            return r.sendTier(hit, hit.resp_fields);
        }
        const obj = try r.store(cache, key, got, null);
        defer obj.release();
        r.result = .tier_refreshed;
        return r.sendObj(obj);
    }

    /// Copies a tier hit into a memory object, and stores it.
    fn promote(r: *Request, cache: *const NamedCache, key: []const u8, hit: Tier.Hit) !*CacheObj {
        const body = try r.arena.alloc(u8, hit.size);
        var n: usize = 0;
        while (n < body.len) {
            const got = try hit.body.read(body[n..]);
            if (got == 0) return error.Truncated;
            n += got;
        }
        const obj = try CacheObj.create(r.h.gpa, .{
            .body = body,
            .req_fields = hit.req_fields,
            .resp_fields = hit.resp_fields,
            .code = hit.status,
            .origin_code = hit.status,
            .req_time = hit.req_time,
            .req_resp_time = hit.resp_time,
            .resp_resp_time = http.getDate(hit.resp_fields, "Date") orelse hit.resp_time,
            .last_modified = http.getDate(hit.resp_fields, "Last-Modified") orelse hit.resp_time,
        });
        errdefer obj.release();
        try cache.mem.add(key, obj);
        return obj;
    }

    fn fetchAndSend(r: *Request, rule: *const remap.Rule, cache: *const NamedCache, key: []const u8, reval: ?*CacheObj) !void {
        const obj = r.fetch(rule, cache, key, reval);
        defer obj.release();
        r.result = .miss;
        return r.sendObj(obj);
    }

    /// Fetches through the coalescer: concurrent misses for one key make
    /// one parent request. Never fails: a failure is a 502 object.
    fn fetch(r: *Request, rule: *const remap.Rule, cache: *const NamedCache, key: []const u8, reval: ?*CacheObj) *CacheObj {
        var f: Fetch = .{ .r = r, .rule = rule, .cache = cache, .key = key, .reval = reval };
        if (r.h.getter.get(key, &f, Fetch.run, Fetch.canUse)) |obj| return obj;
        return f.failure();
    }

    const Fetch = struct {
        r: *Request,
        rule: *const remap.Rule,
        cache: *const NamedCache,
        key: []const u8,
        reval: ?*CacheObj,

        fn run(f: *Fetch) ?*CacheObj {
            const lm: ?i64 = if (f.reval) |o| o.last_modified else null;
            const got = f.r.fetchFromParents(f.rule, lm);
            return f.r.store(f.cache, f.key, got, f.reval) catch null;
        }

        /// Go grove `cacheobj.CanReuse`, revalidation allowed.
        fn canUse(f: *Fetch, obj: *CacheObj) bool {
            if (!rfc.varyMatches(f.r.fields, obj.req_fields, obj.resp_fields)) return false;
            const reuse = rfc.canReuseStored(f.r.fields, obj.resp_fields, f.r.req_cc, obj.resp_cc, obj.resp_resp_time, f.r.now, f.r.h.strict);
            return reuse == .can or reuse == .must_revalidate;
        }

        fn failure(f: *Fetch) *CacheObj {
            return CacheObj.create(f.r.h.gpa, .{
                .body = "Bad Gateway",
                .req_fields = &.{},
                .resp_fields = &.{},
                .code = code_connect_failure,
                .origin_code = code_connect_failure,
                .req_time = f.r.now,
                .req_resp_time = f.r.now,
                .resp_resp_time = f.r.now,
                .last_modified = 0,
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
        proxy: []const u8 = "",
    };

    /// Tries the rule's parents in turn, up to `retry_num` retries, moving
    /// on after a connection failure or a retry code (Go grove
    /// `retryingGet`). Throttled per rule.
    fn fetchFromParents(r: *Request, rule: *const remap.Rule, if_modified_since: ?i64) Got {
        const h = r.h;
        const ri = (@intFromPtr(rule) - @intFromPtr(h.rules.rules.ptr)) / @sizeOf(remap.Rule);
        h.throttlers[ri].acquire(h.io);
        defer h.throttlers[ri].release(h.io);

        var fields = r.fields;
        // A HEAD miss is fetched as a GET: HEAD shares GET's cache key, so
        // what is stored must have the body.
        const method = if (std.mem.eql(u8, r.method, "HEAD")) "GET" else r.method;
        if (cacheableMethod(r.method)) {
            // The client's own conditionals and ranges are not passed on:
            // the answer (a 304 or a 206) would be stored as the object.
            for (client_only_fields) |name| fields = http.set(r.arena, fields, name, null) catch return r.failedGot();
        }
        if (if_modified_since) |t| {
            const buf = r.arena.create([29]u8) catch return r.failedGot();
            fields = http.set(r.arena, fields, "If-Modified-Since", http.formatDate(buf, t)) catch return r.failedGot();
        } else {
            fields = http.set(r.arena, fields, "If-Modified-Since", null) catch return r.failedGot();
        }
        const q = std.mem.indexOfScalar(u8, r.target, '?');
        const path = r.target[0 .. q orelse r.target.len];
        const query = if (q) |i| r.target[i + 1 ..] else "";

        var last: Got = r.failedGot();
        var failures: usize = 0;
        while (failures <= rule.retry_num) : (failures += 1) {
            const to = rule.parent(path, query, failures);
            const uri = rule.parentUri(r.arena, to, r.from_uri) catch return last;
            var opts = h.parent_options;
            opts.timeout_ms = to.timeout_ms;
            const resp = parent.request(h.client, r.arena, method, uri, fields, opts) catch |err| {
                std.debug.print("grove: parent error for {s} {s}: {s}\n", .{ method, uri, @errorName(err) });
                // When every parent timed out, the client is told so.
                if (last.failed) {
                    const timed_out = err == error.Timeout or err == error.ConnectTimeout;
                    last.status = if (timed_out) code_gateway_timeout else code_connect_failure;
                    last.body = if (timed_out) "Gateway Timeout" else "Bad Gateway";
                }
                continue;
            };
            last = .{ .status = resp.status, .fields = resp.fields, .body = resp.body, .req_time = resp.req_time, .resp_time = resp.resp_time, .proxy = to.proxy_url orelse "" };
            if (!remap.Rule.isRetryCode(rule.retry_codes, resp.status)) break;
        }
        return last;
    }

    fn failedGot(r: *Request) Got {
        return .{ .status = code_connect_failure, .fields = &.{}, .body = "Bad Gateway", .req_time = r.now, .resp_time = r.now, .failed = true };
    }

    /// Makes the object for a parent response, and stores it in memory if
    /// it may be cached (Go grove `GetAndCache`). After a 304 to a
    /// revalidation, the object is the old one with the new Date.
    fn store(r: *Request, cache: *const NamedCache, key: []const u8, got: Got, reval: ?*CacheObj) !*CacheObj {
        const h = r.h;
        const date = http.getDate(got.fields, "Date") orelse got.resp_time;
        // A 304 that does not answer grove's own revalidation is passed on,
        // never stored.
        if (got.failed or (got.status == 304 and reval == null)) {
            return CacheObj.create(h.gpa, .{ .body = got.body, .req_fields = r.fields, .resp_fields = &.{}, .code = got.status, .origin_code = got.status, .proxy = got.proxy, .req_time = got.req_time, .req_resp_time = got.resp_time, .resp_resp_time = got.resp_time, .last_modified = 0 });
        }
        if (reval) |old| if (got.status == 304) {
            const fields = if (http.get(got.fields, "Date")) |d| try http.set(r.arena, old.resp_fields, "Date", d) else old.resp_fields;
            const obj = try CacheObj.create(h.gpa, .{
                .body = old.body,
                .req_fields = old.req_fields,
                .resp_fields = fields,
                .code = old.code,
                .origin_code = 304,
                .proxy = got.proxy,
                .req_time = got.req_time,
                .req_resp_time = got.resp_time,
                .resp_resp_time = date,
                .last_modified = old.last_modified,
            });
            errdefer obj.release();
            try cache.mem.add(key, obj);
            return obj;
        };
        const obj = try CacheObj.create(h.gpa, .{
            .body = got.body,
            .req_fields = r.fields,
            .resp_fields = got.fields,
            .code = got.status,
            .origin_code = got.status,
            .proxy = got.proxy,
            .req_time = got.req_time,
            .req_resp_time = got.resp_time,
            .resp_resp_time = date,
            .last_modified = http.getDate(got.fields, "Last-Modified") orelse date,
        });
        errdefer obj.release();
        // A retry code reaches here only from the last parent tried; Go
        // grove then caches it like any other response, if allowed.
        if (try rfc.canCache(r.arena, if (cacheableMethod(r.method)) "GET" else r.method, r.fields, got.status, got.fields, h.strict)) try cache.mem.add(key, obj);
        return obj;
    }

    // Responding.

    fn responseHeaders(r: *Request, fields: []const Field) ![]std.http.Header {
        var out: std.ArrayList(std.http.Header) = try .initCapacity(r.arena, fields.len);
        for (fields) |f| {
            if (http.isHopByHop(f.name) or std.ascii.eqlIgnoreCase(f.name, "Content-Length")) continue;
            if (std.mem.indexOfAny(u8, f.name, "\r\n") != null or std.mem.indexOfAny(u8, f.value, "\r\n") != null) continue;
            out.appendAssumeCapacity(.{ .name = f.name, .value = f.value });
        }
        return out.items;
    }

    fn sendObj(r: *Request, obj: *CacheObj) !void {
        const headers = try r.responseHeaders(obj.resp_fields);
        r.responded = true;
        r.status_sent = obj.code;
        if (obj.code == 304 or obj.code == 204 or (obj.code >= 100 and obj.code < 200))
            return respondWithoutBody(r.request, obj.code, headers, r.keep_alive);
        try r.request.respond(obj.body, .{
            .status = @fromBackingInt(@intCast(obj.code)),
            .keep_alive = r.keep_alive,
            .extra_headers = headers,
        });
    }

    /// Streams a tier hit's body from the spans.
    fn sendTier(r: *Request, hit: Tier.Hit, fields: []const Field) !void {
        const headers = try r.responseHeaders(fields);
        r.responded = true;
        r.status_sent = hit.status;
        if (hit.status == 304 or hit.status == 204)
            return respondWithoutBody(r.request, hit.status, headers, r.keep_alive);
        var bw = try r.request.respondStreaming(r.body_buffer, .{
            .content_length = hit.size,
            .respond_options = .{
                .status = @fromBackingInt(@intCast(hit.status)),
                .reason = if (hit.reason.len != 0) hit.reason else null,
                .keep_alive = r.keep_alive,
                .extra_headers = headers,
            },
        });
        if (bw.isEliding()) {
            try bw.writer.splatByteAll(0, @intCast(hit.size));
        } else {
            var sent: u64 = 0;
            while (true) {
                const dest = try bw.writer.writableSliceGreedy(1);
                const n = try hit.body.read(dest);
                if (n == 0) break;
                bw.writer.advance(n);
                sent += n;
            }
            if (sent != hit.size) return error.Truncated;
        }
        try bw.end();
    }

    /// Go grove `web.ServeErr`: the status and its text.
    fn sendError(r: *Request, code: u16) !void {
        const st: std.http.Status = @fromBackingInt(@intCast(code));
        r.responded = true;
        r.status_sent = code;
        r.result = .error_response;
        try r.request.respond(st.phrase() orelse "", .{
            .status = st,
            .keep_alive = r.keep_alive,
            .extra_headers = &.{.{ .name = "Content-Type", .value = "text/plain; charset=utf-8" }},
        });
    }
};

fn cacheableMethod(m: []const u8) bool {
    return std.mem.eql(u8, m, "GET") or std.mem.eql(u8, m, "HEAD");
}

/// Request fields only the client's own request may carry to a parent.
const client_only_fields = [_][]const u8{ "If-None-Match", "If-Match", "If-Unmodified-Since", "If-Range", "Range" };

/// A 304, 204 or 1xx: no Content-Length at all (`respond` would send
/// `content-length: 0`, which for a 304 claims an empty representation).
fn respondWithoutBody(request: *std.http.Server.Request, status: u16, headers: []const std.http.Header, keep_alive: bool) !void {
    // A request body is never read (Go grove drops them too), so the
    // connection cannot be reused after one.
    const ka = keep_alive and request.head.keep_alive and request.head.content_length == null and
        request.head.transfer_encoding == .none;
    if (ka) request.server.reader.state = .ready;
    const out = request.server.out;
    const st: std.http.Status = @fromBackingInt(@intCast(status));
    try out.print("HTTP/1.1 {d} {s}\r\n", .{ status, st.phrase() orelse "" });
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
