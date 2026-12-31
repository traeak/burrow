//! The management port: stats, and the config and remap rules read and
//! changed over HTTP/1.1 in JSON, on 127.0.0.1 only. There is no
//! credential: whatever can reach the port can change the config. To
//! reach it from elsewhere, a remap rule on the public port forwards to
//! it, and that rule's own guards (allow lists, rules files) decide who
//! may. Every answer is JSON and `Cache-Control: no-store`, so burrow
//! never caches one it forwards.
//!
//!   GET    /                    what is here
//!   GET    /stats               the stats report
//!   GET    /config              the config file, as JSON
//!   GET    /cache?url=URL       what a request for URL would find cached
//!   DELETE /cache?url=URL       drop it, every copy
//!   GET    /config/effective    every setting in effect, defaults included
//!                               (restart-only keys as burrow started)
//!   PUT    /config              replace the config file
//!   PATCH  /config              change it (RFC 7396 merge patch)
//!   GET    /remap               the remap rules file, as JSON
//!   PUT    /remap               replace it
//!   PATCH  /remap               change it (merge patch: a list is replaced whole)
//!   GET    /remap/rules/NAME    one rule
//!   PUT    /remap/rules/NAME    replace it, or add it after the others
//!   DELETE /remap/rules/NAME    remove it
//!   POST   /reload              read the files again (as SIGHUP)
//!   GET    /shield/blocks       the addresses the abuse shield blocks
//!                               (?limit=N, 1000 unless given)
//!   DELETE /shield/blocks       unblock them all
//!   DELETE /shield/blocks/ADDR  unblock one
//!
//! A change is checked as burrow would load it, written to the file in
//! its own format (ZON or JSON; comments are not kept, the old file is
//! kept as FILE.prev), and only then takes effect (`control.zig`). A
//! request with a body must say it is JSON (`Content-Type:
//! application/json`, or `application/merge-patch+json` for PATCH): a web
//! page cannot send that to another site without the browser asking
//! first, which this port never agrees to. And the Host must be
//! localhost, refusing a name pointed at 127.0.0.1 (DNS rebinding).

const std = @import("std");
const Exchange = @import("exchange.zig").Exchange;
const Io = std.Io;
const net = Io.net;
const control = @import("control.zig");
const io_uring = @import("io_backend.zig").Uring;
const Control = control.Control;
const doc = @import("doc.zig");
const http = @import("http.zig");
const live = @import("live.zig");
const watchdog = @import("watchdog.zig");
const Deadline = watchdog.Deadline;
const Outage = @import("outage.zig").Outage;

const max_connections = 16;
const max_body = 16 << 20;
/// For a request's head and body, and a response.
const timeout_ms = 30_000;
/// For a connection's next request: longer than a parent pool keeps an
/// idle connection by default (30 s), so a proxy in front closes first.
const idle_ms = 120_000;

/// A failed accept ends the port (BURROW_TEST_ACCEPT_ONCE): the control of
/// tools/check-management.sh.
pub var test_accept_once = false;

pub const Management = struct {
    control: *Control,
    listener: net.Server,
    watchdog: *watchdog.Watchdog,
    active: std.atomic.Value(u32) = .init(0),
    conns: Io.Group = .init,
    accept_future: ?Io.Future(void) = null,

    /// Listens on 127.0.0.1:`port`, refusing a port another process
    /// holds (see `listen.exclusive`): two burrows sharing it would take
    /// changes at random. A port in use is `error.AddressInUse`.
    /// One passed in on `port` (systemd socket activation) is taken
    /// instead, if it is bound to a loopback address.
    pub fn listen(io: Io, port: u16, passed: *@import("listen.zig").Passed) !net.Server {
        _ = io;
        return (try @import("listen.zig").listenOrTake(passed, .{ .ip4 = .loopback(port) }, 128)).server;
    }

    pub fn start(m: *Management, io: Io) !void {
        m.accept_future = try io.concurrent(acceptLoop, .{ m, io });
    }

    /// Stops accepting, and ends the connections open. The socket stays
    /// open: `start` accepts on it again.
    pub fn stop(m: *Management, io: Io) void {
        // Canceled, not shut down: the socket may be systemd's too
        // (see `Server.stopListening`).
        if (m.accept_future) |*f| {
            f.cancel(io);
            m.accept_future = null;
        }
        m.conns.cancel(io);
    }

    fn acceptLoop(m: *Management, io: Io) void {
        io_uring.placeChildrenInTurn(); // on io_uring, connections in turn
        const port = m.listener.socket.address.getPort();
        var outage: Outage = .{};
        while (true) {
            const stream = m.listener.accept(io) catch |err| switch (err) {
                error.Canceled => return,
                error.ConnectionAborted => continue,
                // Out of descriptors, say: tried again until there are
                // some, as the port is what shows why.
                else => {
                    outage.failed(io, "management port", port, err);
                    if (test_accept_once) return;
                    io.sleep(.fromMilliseconds(100), .awake) catch return;
                    continue;
                },
            };
            outage.worked(io, "management port", port);
            if (m.active.load(.acquire) >= max_connections) {
                // Busy: answered at once, not queued.
                var wb: [256]u8 = undefined;
                var w = stream.writer(io, &wb);
                w.interface.writeAll("HTTP/1.1 503 Service Unavailable\r\nconnection: close\r\ncontent-length: 0\r\n\r\n") catch {};
                w.interface.flush() catch {};
                stream.close(io);
                continue;
            }
            _ = m.active.fetchAdd(1, .acq_rel);
            if (m.conns.concurrent(io, serveCounted, .{ m, io, stream })) continue else |_| {}
            serveCounted(m, io, stream);
        }
    }

    fn serveCounted(m: *Management, io: Io, stream: net.Stream) void {
        defer _ = m.active.fetchSub(1, .acq_rel);
        defer stream.close(io);
        var deadline: Deadline = .init(io, stream);
        deadline.arm(.header, timeout_ms);
        m.watchdog.register(&deadline);
        defer m.watchdog.unregister(&deadline);
        m.serveConnection(io, stream, &deadline);
    }

    fn serveConnection(m: *Management, io: Io, stream: net.Stream, deadline: *Deadline) void {
        const gpa = m.control.gpa;
        var rbuf: [16 * 1024]u8 = undefined;
        var wbuf: [16 * 1024]u8 = undefined;
        var body_buf: [16 * 1024]u8 = undefined;
        var in = stream.reader(io, &rbuf);
        var out = stream.writer(io, &wbuf);
        var server: std.http.Server = .init(&in.interface, &out.interface);
        var arena_state: std.heap.ArenaAllocator = .init(gpa);
        defer arena_state.deinit();
        var first = true;
        while (true) {
            _ = arena_state.reset(.retain_capacity);
            if (!first) {
                deadline.arm(.idle, idle_ms);
                _ = in.interface.peek(1) catch return;
            }
            first = false;
            deadline.arm(.header, timeout_ms);
            var request = server.receiveHead() catch return;
            deadline.arm(.body, timeout_ms);
            const keep = m.serveRequest(arena_state.allocator(), &request, &body_buf, deadline) catch return;
            if (!keep) return;
        }
    }

    const Answer = struct {
        status: std.http.Status = .ok,
        body: []const u8,
        allow: ?[]const u8 = null,
    };

    fn serveRequest(m: *Management, arena: std.mem.Allocator, request: *std.http.Server.Request, body_buf: []u8, deadline: *Deadline) !bool {
        const ans = m.answer(arena, request, body_buf) catch |err| switch (err) {
            error.OutOfMemory => Answer{ .status = .internal_server_error, .body = "{\"error\": \"out of memory\"}\n" },
            error.BodyTooLarge => Answer{ .status = .payload_too_large, .body = "{\"error\": \"the body is too large\"}\n" },
            else => return err,
        };
        var headers: [3]std.http.Header = undefined;
        var n: usize = 0;
        headers[n] = .{ .name = "Content-Type", .value = "application/json" };
        n += 1;
        headers[n] = .{ .name = "Cache-Control", .value = "no-store" };
        n += 1;
        if (ans.allow) |a| {
            headers[n] = .{ .name = "Allow", .value = a };
            n += 1;
        }
        // A body not asked for is not read past: the connection ends.
        const unread = request.server.reader.state == .received_head and request.head.transfer_encoding != .none;
        const keep = request.head.keep_alive and !unread;
        deadline.arm(.write, timeout_ms);
        try request.respond(ans.body, .{ .status = ans.status, .keep_alive = keep, .extra_headers = headers[0..n] });
        return keep;
    }

    fn answer(m: *Management, arena: std.mem.Allocator, request: *std.http.Server.Request, body_buf: []u8) !Answer {
        const head = request.head;
        if (!localHost(request)) return errorAnswer(arena, .misdirected_request, "the Host must be localhost, 127.0.0.1 or [::1]");
        if (head.method != .GET and head.method != .HEAD and !sameOrigin(request)) return errorAnswer(arena, .forbidden, "a page of another origin may not change anything");
        const target = head.target;
        const path = target[0 .. std.mem.indexOfScalar(u8, target, '?') orelse target.len];
        const method = head.method;
        const c = m.control;

        if (std.mem.eql(u8, path, "/")) {
            if (method != .GET and method != .HEAD) return notAllowed(arena, "GET, HEAD");
            return .{ .body = index };
        }
        if (std.mem.eql(u8, path, "/stats")) {
            if (method != .GET and method != .HEAD) return notAllowed(arena, "GET, HEAD");
            return .{ .body = try c.handler.statsJson(arena) };
        }
        if (std.mem.eql(u8, path, "/reload")) {
            if (method != .POST) return notAllowed(arena, "POST");
            return outcomeAnswer(arena, c.reloadFiles(arena));
        }
        if (std.mem.eql(u8, path, "/config/effective")) {
            if (method != .GET and method != .HEAD) return notAllowed(arena, "GET, HEAD");
            const l = c.handler.acquire();
            defer l.release();
            var out: std.Io.Writer.Allocating = .init(arena);
            try std.json.Stringify.value(live.inEffect(c.running, &l.cfg), .{ .whitespace = .indent_2 }, &out.writer);
            try out.writer.writeByte('\n');
            return .{ .body = out.written() };
        }
        if (std.mem.eql(u8, path, "/cache")) {
            if (method != .GET and method != .HEAD and method != .DELETE) return notAllowed(arena, "GET, HEAD, DELETE");
            const q = try cacheQuery(arena, target[path.len..]) orelse
                return errorAnswer(arena, .bad_request, "url=URL expected, percent-encoded, and header=NAME:VALUE for each field of the request, if any");
            if (method == .DELETE) return switch (try c.handler.purge(arena, q.url, q.fields)) {
                .done => |d| jsonAnswer(arena, d),
                .refused => |x| errorAnswer(arena, @fromBackingInt(@intCast(x.status)), x.why),
            };
            return switch (try c.handler.look(arena, q.url, q.fields)) {
                .found => |f| jsonAnswer(arena, f),
                .refused => |x| errorAnswer(arena, @fromBackingInt(@intCast(x.status)), x.why),
            };
        }
        const blocks_path = "/shield/blocks";
        if (std.mem.eql(u8, path, blocks_path)) switch (method) {
            .GET, .HEAD => {
                const max = limitOf(target[path.len..]) orelse return errorAnswer(arena, .bad_request, "limit: a number expected");
                const l = c.handler.acquire();
                defer l.release();
                const s = if (l.shield) |*x| x else return errorAnswer(arena, .not_found, no_shield);
                return jsonAnswer(arena, try s.blockedNow(arena, max));
            },
            .DELETE => return unblockAnswer(arena, c.unblock(null)),
            else => return notAllowed(arena, "GET, HEAD, DELETE"),
        };
        if (std.mem.startsWith(u8, path, blocks_path ++ "/")) {
            if (method != .DELETE) return notAllowed(arena, "DELETE");
            return unblockAnswer(arena, c.unblock(try percentDecode(arena, path[blocks_path.len + 1 ..])));
        }
        const target_file: ?Control.Target = if (std.mem.eql(u8, path, "/config"))
            .config
        else if (std.mem.eql(u8, path, "/remap"))
            .remap
        else
            null;
        if (target_file) |t| switch (method) {
            .GET, .HEAD => return switch (c.show(arena, t)) {
                .ok => |s| .{ .body = s.json },
                .failed => |o| outcomeAnswer(arena, o),
            },
            .PUT, .PATCH => {
                const v = switch (try readJson(arena, request, body_buf, method == .PATCH)) {
                    .ok => |v| v,
                    .failed => |a| return a,
                };
                return outcomeAnswer(arena, c.edit(arena, t, if (method == .PUT) .{ .replace = v } else .{ .merge = v }));
            },
            else => return notAllowed(arena, "GET, HEAD, PUT, PATCH"),
        };
        const rules_prefix = "/remap/rules/";
        if (std.mem.startsWith(u8, path, rules_prefix) and path.len > rules_prefix.len) {
            const name = try percentDecode(arena, path[rules_prefix.len..]);
            switch (method) {
                .GET, .HEAD => {
                    const shown = switch (c.show(arena, .remap)) {
                        .ok => |s| s,
                        .failed => |o| return outcomeAnswer(arena, o),
                    };
                    return switch (control.showRule(arena, shown.json, name)) {
                        .ok => |json| .{ .body = json },
                        .failed => |o| outcomeAnswer(arena, o),
                    };
                },
                .PUT => {
                    const v = switch (try readJson(arena, request, body_buf, false)) {
                        .ok => |v| v,
                        .failed => |a| return a,
                    };
                    return outcomeAnswer(arena, c.edit(arena, .remap, .{ .put_rule = .{ .name = name, .rule = v } }));
                },
                .DELETE => return outcomeAnswer(arena, c.edit(arena, .remap, .{ .delete_rule = name })),
                else => return notAllowed(arena, "GET, HEAD, PUT, DELETE"),
            }
        }
        return errorAnswer(arena, .not_found, "no such endpoint; GET / lists them");
    }

    const index =
        \\{
        \\  "endpoints": [
        \\    "GET /stats",
        \\    "GET /config", "GET /config/effective", "PUT /config", "PATCH /config",
        \\    "GET /remap", "PUT /remap", "PATCH /remap",
        \\    "GET /remap/rules/NAME", "PUT /remap/rules/NAME", "DELETE /remap/rules/NAME",
        \\    "POST /reload",
        \\    "GET /cache?url=URL", "DELETE /cache?url=URL",
        \\    "GET /shield/blocks", "DELETE /shield/blocks", "DELETE /shield/blocks/ADDRESS"
        \\  ]
        \\}
        \\
    ;
};

const JsonBody = union(enum) { ok: std.json.Value, failed: Management.Answer };

/// The request's body, which must say it is JSON, parsed.
fn readJson(arena: std.mem.Allocator, request: *std.http.Server.Request, body_buf: []u8, patch: bool) !JsonBody {
    const ct = request.head.content_type orelse "";
    const media = std.mem.trim(u8, ct[0 .. std.mem.indexOfScalar(u8, ct, ';') orelse ct.len], " ");
    const json = std.ascii.eqlIgnoreCase(media, "application/json") or
        (patch and std.ascii.eqlIgnoreCase(media, "application/merge-patch+json"));
    if (!json) return .{ .failed = try errorAnswer(arena, .unsupported_media_type, if (patch)
        "the body must be application/json or application/merge-patch+json"
    else
        "the body must be application/json") };
    var ex: Exchange = .{ .h1 = .{ .request = request, .buffer = body_buf, .arena = arena } };
    const reader = ex.bodyReader() catch return error.ReadFailed;
    const bytes = reader.allocRemaining(arena, .limited(max_body)) catch |err| switch (err) {
        error.StreamTooLong => return error.BodyTooLarge,
        error.OutOfMemory => return error.OutOfMemory,
        else => return error.ReadFailed,
    };
    var diag: doc.Diagnostic = .{};
    const v = doc.read(arena, .json, bytes, &diag) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        error.InvalidDocument => return .{ .failed = try errorAnswer(arena, .bad_request, diag.message) },
    };
    return .{ .ok = v };
}

/// Whether the request's Host is this machine by address or as
/// localhost (any port, or none).
fn localHost(request: *const std.http.Server.Request) bool {
    var it = request.iterateHeaders();
    while (it.next()) |h| {
        if (!std.ascii.eqlIgnoreCase(h.name, "host")) continue;
        return isLocalHost(h.value);
    }
    return false;
}

fn isLocalHost(value: []const u8) bool {
    const host = if (std.mem.startsWith(u8, value, "["))
        value[0 .. (std.mem.indexOfScalar(u8, value, ']') orelse return false) + 1]
    else
        value[0 .. std.mem.lastIndexOfScalar(u8, value, ':') orelse value.len];
    return std.ascii.eqlIgnoreCase(host, "localhost") or std.mem.eql(u8, host, "127.0.0.1") or std.mem.eql(u8, host, "[::1]");
}

/// Whether the request comes from no web page, or one of this port's own:
/// a browser names the page's origin with every request but GET and HEAD
/// (Fetch's `Origin` header). A form on any page can POST here without
/// asking first, where a PUT, or a body marked JSON, has to.
fn sameOrigin(request: *const std.http.Server.Request) bool {
    var host: []const u8 = "";
    var it = request.iterateHeaders();
    while (it.next()) |h| if (std.ascii.eqlIgnoreCase(h.name, "host")) {
        host = h.value;
        break;
    };
    it = request.iterateHeaders();
    while (it.next()) |h| if (std.ascii.eqlIgnoreCase(h.name, "origin") and !isOriginOf(h.value, host)) return false;
    return true;
}

fn isOriginOf(origin: []const u8, host: []const u8) bool {
    const scheme = "http://";
    return std.mem.startsWith(u8, origin, scheme) and std.ascii.eqlIgnoreCase(origin[scheme.len..], host);
}

test isOriginOf {
    try std.testing.expect(isOriginOf("http://127.0.0.1:9900", "127.0.0.1:9900"));
    try std.testing.expect(!isOriginOf("http://127.0.0.1:3000", "127.0.0.1:9900"));
    try std.testing.expect(!isOriginOf("http://evil.example.com", "127.0.0.1:9900"));
    try std.testing.expect(!isOriginOf("null", "127.0.0.1:9900"));
}

test isLocalHost {
    try std.testing.expect(isLocalHost("127.0.0.1:9900"));
    try std.testing.expect(isLocalHost("localhost"));
    try std.testing.expect(isLocalHost("LocalHost:1"));
    try std.testing.expect(isLocalHost("[::1]:9900"));
    try std.testing.expect(!isLocalHost("evil.example.com:9900"));
    try std.testing.expect(!isLocalHost("127.0.0.1.evil.example.com"));
    try std.testing.expect(!isLocalHost(""));
}

const no_shield = "no abuse shield is configured (abuse_shield)";

fn unblockAnswer(arena: std.mem.Allocator, u: Control.Unblocked) !Management.Answer {
    return switch (u) {
        .ok => |n| jsonAnswer(arena, .{ .unblocked = n }),
        .no_shield => errorAnswer(arena, .not_found, no_shield),
        .bad_address => errorAnswer(arena, .bad_request, "not an address, or a range the shield counts as one"),
    };
}

fn jsonAnswer(arena: std.mem.Allocator, value: anytype) !Management.Answer {
    var out: std.Io.Writer.Allocating = .init(arena);
    try std.json.Stringify.value(value, .{ .whitespace = .indent_2 }, &out.writer);
    try out.writer.writeByte('\n');
    return .{ .body = out.written() };
}

/// The `limit` of a query ("?limit=10", or none).
fn limitOf(query: []const u8) ?usize {
    if (query.len == 0) return 1000;
    var it = std.mem.splitScalar(u8, query[1..], '&');
    while (it.next()) |p| {
        if (std.mem.startsWith(u8, p, "limit=")) return std.fmt.parseInt(usize, p["limit=".len..], 10) catch null;
    }
    return 1000;
}

test limitOf {
    try std.testing.expectEqual(1000, limitOf(""));
    try std.testing.expectEqual(1000, limitOf("?x=1"));
    try std.testing.expectEqual(5, limitOf("?x=1&limit=5"));
    try std.testing.expectEqual(null, limitOf("?limit=-1"));
}

fn percentDecode(arena: std.mem.Allocator, s: []const u8) ![]const u8 {
    const out = try arena.dupe(u8, s);
    return std.Uri.percentDecodeInPlace(out);
}

const CacheQuery = struct { url: []const u8, fields: []const http.Field };

/// The query of `/cache`: `?url=URL&header=NAME:VALUE...`, each value
/// percent-encoded. Null: no URL, or two, or something else in it.
fn cacheQuery(arena: std.mem.Allocator, query: []const u8) !?CacheQuery {
    if (query.len == 0) return null;
    var url: ?[]const u8 = null;
    var fields: std.ArrayList(http.Field) = .empty;
    var it = std.mem.splitScalar(u8, query[1..], '&');
    while (it.next()) |p| {
        const eq = std.mem.indexOfScalar(u8, p, '=') orelse return null;
        const value = try percentDecode(arena, p[eq + 1 ..]);
        if (std.mem.eql(u8, p[0..eq], "url")) {
            if (url != null) return null;
            url = value;
        } else if (std.mem.eql(u8, p[0..eq], "header")) {
            const colon = std.mem.indexOfScalar(u8, value, ':') orelse return null;
            if (!http.isToken(value[0..colon])) return null;
            const v = std.mem.trim(u8, value[colon + 1 ..], " \t");
            for (v) |ch| if ((ch < 0x20 and ch != '\t') or ch == 0x7f) return null;
            try fields.append(arena, .{ .name = value[0..colon], .value = v });
        } else return null;
    }
    return .{ .url = url orelse return null, .fields = fields.items };
}

test cacheQuery {
    var arena_state: std.heap.ArenaAllocator = .init(std.testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    const q = (try cacheQuery(arena, "?url=http%3A%2F%2Fa.test%2Fb%3Fc%3D1%26d&header=Accept-Encoding:%20br&header=X-A:")).?;
    try std.testing.expectEqualStrings("http://a.test/b?c=1&d", q.url);
    try std.testing.expectEqual(2, q.fields.len);
    try std.testing.expectEqualStrings("Accept-Encoding", q.fields[0].name);
    try std.testing.expectEqualStrings("br", q.fields[0].value);
    for ([_][]const u8{ "", "?", "?url", "?header=A:b", "?url=a&url=b", "?url=a&header=b", "?url=a&header=a%20b:c", "?url=a&header=a:b%0Ac", "?url=a&x=1" }) |bad|
        try std.testing.expectEqual(null, try cacheQuery(arena, bad));
}

fn notAllowed(arena: std.mem.Allocator, allow: []const u8) !Management.Answer {
    var a = try errorAnswer(arena, .method_not_allowed, "method not allowed here");
    a.allow = allow;
    return a;
}

fn errorAnswer(arena: std.mem.Allocator, status: std.http.Status, message: []const u8) !Management.Answer {
    var out: std.Io.Writer.Allocating = .init(arena);
    try std.json.Stringify.value(.{ .@"error" = message }, .{}, &out.writer);
    try out.writer.writeByte('\n');
    return .{ .status = status, .body = out.written() };
}

fn outcomeAnswer(arena: std.mem.Allocator, o: Control.Outcome) !Management.Answer {
    if (o.status != 200) return errorAnswer(arena, @fromBackingInt(@intCast(o.status)), o.message);
    var out: std.Io.Writer.Allocating = .init(arena);
    try std.json.Stringify.value(.{
        .changed = o.changed,
        .message = o.message,
        .written = o.written,
        .restart_required = o.restart_required,
        .rules = o.rules,
    }, .{ .whitespace = .indent_2 }, &out.writer);
    try out.writer.writeByte('\n');
    return .{ .body = out.written() };
}
