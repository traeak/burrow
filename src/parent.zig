//! Requests to parents (origins or mid-tier caches) over HTTP/1.1.
//!
//! Connections, TLS and the connection pool come from `std.http.Client`,
//! but the exchange itself is done here: the std client refuses responses
//! whose Content-Encoding it cannot decode (br, for one), and a proxy must
//! pass any encoding through untouched. Bodies are read whole into memory,
//! as Go grove does.

const std = @import("std");
const Io = std.Io;
const http = @import("http.zig");
const Field = http.Field;

pub const Response = struct {
    status: u16,
    fields: []const Field,
    body: []const u8,
    /// When the request was sent and the response received (seconds).
    req_time: i64,
    resp_time: i64,
};

/// The connections to parents: `std.http.Client`'s pool, plus how long
/// each idle one has been unused. A connection idle longer than
/// `idle_timeout_ms`, or one the parent has closed meanwhile, is not used
/// again; it is closed when met. The parent usually closes an idle
/// connection itself after its own keep-alive time, and a request sent on
/// it then fails: for GET and HEAD that costs a retry, for POST a 502.
pub const Pool = struct {
    client: *std.http.Client,
    gpa: std.mem.Allocator,
    /// 0 for no limit.
    idle_timeout_ms: u32 = 30_000,
    mutex: Io.Mutex = .init,
    /// When each pooled connection was last released. A connection found
    /// in the pool without an entry counts as expired.
    released: std.AutoHashMapUnmanaged(*Connection, i64) = .empty,
    last_sweep: i64 = 0,

    const Connection = std.http.Client.Connection;

    pub fn deinit(p: *Pool) void {
        p.released.deinit(p.gpa);
    }

    /// A pooled connection that is neither expired nor closed by the
    /// parent, else a new one.
    fn connect(p: *Pool, host: Io.net.HostName, port: u16, protocol: std.http.Client.Protocol) !*Connection {
        const io = p.client.io;
        const pool = &p.client.connection_pool;
        while (try pool.findConnection(io, .{ .host = host, .port = port, .protocol = protocol })) |conn| {
            if (p.usable(conn)) return conn;
            p.forget(conn);
            conn.closing = true;
            pool.release(conn, io); // closes it
        }
        return p.client.connect(host, port, protocol);
    }

    /// Returns a connection: to the pool if `reusable`, else closed.
    fn release(p: *Pool, conn: *Connection, reusable: bool) void {
        const io = p.client.io;
        conn.closing = conn.closing or !reusable;
        if (conn.closing) {
            p.forget(conn);
        } else {
            p.mutex.lockUncancelable(io);
            p.released.put(p.gpa, conn, nowMs(io)) catch {
                conn.closing = true; // untracked would count as expired anyway
            };
            p.mutex.unlock(io);
        }
        p.client.connection_pool.release(conn, io);
        p.sweep();
    }

    fn usable(p: *Pool, conn: *Connection) bool {
        const io = p.client.io;
        p.mutex.lockUncancelable(io);
        const since = p.released.get(conn);
        p.mutex.unlock(io);
        const t = since orelse return false;
        if (p.idle_timeout_ms != 0 and nowMs(io) - t > p.idle_timeout_ms) return false;
        return parentKeptOpen(conn);
    }

    fn forget(p: *Pool, conn: *Connection) void {
        const io = p.client.io;
        p.mutex.lockUncancelable(io);
        defer p.mutex.unlock(io);
        _ = p.released.remove(conn);
    }

    /// Closes expired idle connections, so their sockets are not held, at
    /// most once a second; and drops entries for connections the pool
    /// closed on its own (to stay within its size).
    fn sweep(p: *Pool) void {
        const io = p.client.io;
        const now_ms = nowMs(io);
        const pool = &p.client.connection_pool;
        p.mutex.lockUncancelable(io);
        defer p.mutex.unlock(io);
        if (now_ms - p.last_sweep < 1000) return;
        p.last_sweep = now_ms;
        pool.mutex.lockUncancelable(io);
        defer pool.mutex.unlock(io);
        var live: std.AutoHashMapUnmanaged(*Connection, void) = .empty;
        defer live.deinit(p.gpa);
        var it = pool.free.first;
        while (it) |node| {
            it = node.next;
            const conn: *Connection = @alignCast(@fieldParentPtr("pool_node", node));
            const t = p.released.get(conn);
            const expired = t == null or (p.idle_timeout_ms != 0 and now_ms - t.? > p.idle_timeout_ms);
            if (expired) {
                pool.free.remove(node);
                pool.free_len -= 1;
                _ = p.released.remove(conn);
                conn.destroy(io);
            } else live.put(p.gpa, conn, {}) catch return;
        }
        // Entries for connections in use stay; the rest are gone.
        var used = pool.used.first;
        while (used) |node| : (used = node.next) {
            live.put(p.gpa, @alignCast(@fieldParentPtr("pool_node", node)), {}) catch return;
        }
        var keys = p.released.keyIterator();
        var stale: std.ArrayList(*Connection) = .empty;
        defer stale.deinit(p.gpa);
        while (keys.next()) |k| if (!live.contains(k.*)) stale.append(p.gpa, k.*) catch return;
        for (stale.items) |k| _ = p.released.remove(k);
    }
};

/// Whether the parent has left an idle connection open: a non-blocking
/// peek finds neither its close nor stray bytes. (Linux; elsewhere the
/// idle timeout alone decides.)
fn parentKeptOpen(conn: *std.http.Client.Connection) bool {
    if (conn.stream_reader.interface.bufferedLen() != 0) return false;
    if (@import("builtin").os.tag != .linux) return true;
    const linux = std.os.linux;
    var byte: [1]u8 = undefined;
    const rc = linux.recvfrom(conn.stream_reader.stream.socket.handle, &byte, 1, linux.MSG.PEEK | linux.MSG.DONTWAIT, null, null);
    return switch (linux.errno(rc)) {
        .AGAIN => true, // nothing to read: still open
        else => false, // closed (0 bytes), data, or an error
    };
}

fn nowMs(io: Io) i64 {
    return Io.Clock.awake.now(io).toMilliseconds();
}

pub const Options = struct {
    /// Largest body accepted; a larger one fails the request.
    max_body: usize = 1024 * 1024 * 1024,
    max_head: usize = 64 * 1024,
    /// Time to connect, TLS handshake included; 0 for no limit.
    connect_timeout_ms: u32 = 0,
    /// Time for the whole request, from connecting to the last body byte;
    /// 0 for no limit.
    timeout_ms: u32 = 0,
    /// Time from having a connection (new, or taken from the pool) to the
    /// whole response head, sending the request included; 0 for no
    /// limit.
    header_timeout_ms: u32 = 0,
};

pub const Error = error{
    BadUri,
    UnsupportedUriScheme,
    BadResponse,
    BodyTooLong,
    ParentFailed,
    /// No connection could be made: nothing was sent.
    ConnectFailed,
    /// No connection within `connect_timeout_ms`.
    ConnectTimeout,
    /// No complete response within `timeout_ms`.
    Timeout,
    /// No response head within `header_timeout_ms` of connecting.
    HeaderTimeout,
    /// The request's task was canceled (by the watcher, on a timeout).
    Canceled,
} || std.mem.Allocator.Error;

/// Sends `method uri` with `fields` (hop-by-hop fields and Host are
/// dropped; Host is set from `uri`) and reads the whole response.
/// Everything returned is allocated in `arena`.
///
/// With timeouts, the request runs as a task of its own beside a watcher;
/// when a limit passes, the request is canceled (its blocking connect,
/// read or write returns) and its connection is discarded.
pub fn request(pool: *Pool, arena: std.mem.Allocator, method: []const u8, uri: []const u8, fields: []const Field, body: ?[]const u8, opts: Options) Error!Response {
    const client = pool.client;
    if (opts.timeout_ms == 0 and opts.connect_timeout_ms == 0 and opts.header_timeout_ms == 0) return requestUntimed(pool, arena, method, uri, fields, body, opts, null);
    const io = client.io;
    var progress: Progress = .{};
    var buf: [2]Race = undefined;
    var sel: Io.Select(Race) = .init(io, &buf);
    // Without a unit of concurrency to spare, the request runs without
    // its limits rather than not at all.
    sel.concurrent(.done, requestUntimed, .{ pool, arena, method, uri, fields, body, opts, &progress }) catch
        return requestUntimed(pool, arena, method, uri, fields, body, opts, null);
    sel.concurrent(.limit, watch, .{ io, &progress, opts }) catch {};
    const first = sel.await() catch {
        sel.cancelDiscard();
        return error.ParentFailed;
    };
    // The other task is canceled and waited for; the arena is not used by
    // two tasks at once.
    sel.cancelDiscard();
    return switch (first) {
        .done => |r| r,
        .limit => |l| switch (l) {
            .connect => error.ConnectTimeout,
            .header => error.HeaderTimeout,
            .total => error.Timeout,
            .phase => unreachable,
            // Only after the request finished, which then came first.
            .canceled => error.ParentFailed,
        },
    };
}

const Race = union(enum) {
    done: Error!Response,
    limit: Limit,
};

/// `phase` is internal to `watch`: the current phase's own limit passed.
const Limit = enum { connect, header, total, phase, canceled };

/// What the request has got to, for the watcher.
const Progress = struct {
    connected: Io.Event = .unset,
    /// When `connected` was set (awake clock, ns).
    connected_at: std.atomic.Value(i64) = .init(0),
    head: Io.Event = .unset,

    fn setConnected(p: *Progress, io: Io) void {
        if (p.connected.isSet()) return; // a retry's new connection
        p.connected_at.store(nowNs(io), .release);
        p.connected.set(io);
    }
};

const ns_per_ms = std.time.ns_per_ms;

/// Waits for the request to connect, then for its response head, then for
/// the rest, each within its limit and all within the total; returns the
/// limit that passed first, or `canceled` once the request finished.
/// (In nanoseconds: whole milliseconds could end a wait up to 1 ms early.)
fn watch(io: Io, progress: *Progress, opts: Options) Limit {
    const start = nowNs(io);
    const total_end: ?i64 = if (opts.timeout_ms != 0) start + @as(i64, opts.timeout_ms) * ns_per_ms else null;

    // Connecting.
    const connect_end: ?i64 = if (opts.connect_timeout_ms != 0) start + @as(i64, opts.connect_timeout_ms) * ns_per_ms else null;
    if (waitUntil(io, &progress.connected, connect_end, total_end)) |l| return if (l == .phase) .connect else l;

    // The response head.
    const header_end: ?i64 = if (opts.header_timeout_ms != 0)
        progress.connected_at.load(.acquire) + @as(i64, opts.header_timeout_ms) * ns_per_ms
    else
        null;
    if (waitUntil(io, &progress.head, header_end, total_end)) |l| return if (l == .phase) .header else l;

    // The rest.
    const end = total_end orelse {
        while (true) io.sleep(.fromSeconds(3600), .awake) catch return .canceled;
    };
    const left = end - nowNs(io);
    if (left > 0) io.sleep(.fromNanoseconds(left), .awake) catch return .canceled;
    return .total;
}

/// Waits for `event` until the earlier of `phase_end` and `total_end`.
/// Null once it is set; else `.phase` if `phase_end` passed first (the
/// caller names the phase), `.total` if `total_end` did, `.canceled` if
/// canceled.
fn waitUntil(io: Io, event: *Io.Event, phase_end: ?i64, total_end: ?i64) ?Limit {
    const end: ?i64 = if (phase_end) |p| (if (total_end) |t| @min(p, t) else p) else total_end;
    const e = end orelse {
        event.wait(io) catch return .canceled;
        return null;
    };
    const left = @max(0, e - nowNs(io));
    event.waitTimeout(io, .{ .duration = .{ .raw = .fromNanoseconds(left), .clock = .awake } }) catch |err| switch (err) {
        error.Timeout => return if (phase_end != null and phase_end.? == e) .phase else .total,
        error.Canceled => return .canceled,
    };
    return null;
}

fn nowNs(io: Io) i64 {
    return @intCast(Io.Clock.awake.now(io).toNanoseconds());
}

/// A pooled connection the parent has meanwhile closed fails before any
/// response arrives; GET and HEAD are then sent again on another
/// connection.
fn requestUntimed(pool: *Pool, arena: std.mem.Allocator, method: []const u8, uri: []const u8, fields: []const Field, body: ?[]const u8, opts: Options, progress: ?*Progress) Error!Response {
    const idempotent = std.mem.eql(u8, method, "GET") or std.mem.eql(u8, method, "HEAD");
    var attempts: usize = if (idempotent) 3 else 1;
    while (true) {
        attempts -= 1;
        // A cancelation is delivered once: retrying after one would block
        // with nothing left to stop it.
        return exchange(pool, arena, method, uri, fields, body, opts, progress) catch |err| switch (err) {
            error.NoResponse => if (attempts > 0) continue else error.ParentFailed,
            else => |e| e,
        };
    }
}

fn exchange(pool: *Pool, arena: std.mem.Allocator, method: []const u8, uri: []const u8, fields: []const Field, req_body: ?[]const u8, opts: Options, progress: ?*Progress) (Error || error{NoResponse})!Response {
    const io = pool.client.io;
    const target = splitUri(uri) orelse return error.BadUri;
    const protocol: std.http.Client.Protocol = if (std.ascii.eqlIgnoreCase(target.scheme, "http"))
        .plain
    else if (std.ascii.eqlIgnoreCase(target.scheme, "https"))
        .tls
    else
        return error.UnsupportedUriScheme;
    const port = target.port orelse defaultPort(protocol);
    const host = Io.net.HostName.init(target.host) catch return error.BadUri;

    const req_time = now(io);
    const conn = pool.connect(host, port, protocol) catch |err| return switch (err) {
        error.Canceled => error.Canceled,
        else => error.ConnectFailed,
    };
    if (progress) |p| p.setConnected(io);
    var reusable = false;
    defer pool.release(conn, reusable);

    // The request head.
    const w = conn.writer();
    writeHead(w, method, target, port, protocol, fields, req_body) catch return failure(conn, error.NoResponse);
    if (req_body) |b| w.writeAll(b) catch return failure(conn, error.NoResponse);
    conn.flush() catch return failure(conn, error.NoResponse);

    // The response head. 1xx responses before the final one are skipped.
    var reader: std.http.Reader = .{
        .in = conn.reader(),
        .interface = undefined,
        .state = .ready,
        .max_head_len = opts.max_head,
        .side = .response,
    };
    var head: Head = undefined;
    var first = true;
    while (true) {
        const bytes = reader.receiveHead() catch return failure(conn, if (first) error.NoResponse else error.ParentFailed);
        first = false;
        head = try parseHead(arena, bytes);
        if (head.status >= 200 or head.status == 101) break;
        reader.state = .ready;
    }
    if (progress) |p| p.head.set(io);
    const resp_time = now(io);

    // The body: none for HEAD, 204 and 304 (RFC 9112 §6.3).
    var body: []const u8 = &.{};
    const bodiless = std.mem.eql(u8, method, "HEAD") or head.status == 204 or head.status == 304;
    if (bodiless) {
        reader.state = .ready;
    } else {
        var transfer_buf: [64 * 1024]u8 = undefined;
        const br = reader.bodyReader(&transfer_buf, head.transfer_encoding, head.content_length);
        body = br.allocRemaining(arena, .limited(opts.max_body)) catch |err| return switch (err) {
            error.StreamTooLong => error.BodyTooLong,
            error.OutOfMemory => error.OutOfMemory,
            else => failure(conn, error.ParentFailed),
        };
    }
    reusable = head.keep_alive and reader.state == .ready;
    return .{ .status = head.status, .fields = head.fields, .body = body, .req_time = req_time, .resp_time = resp_time };
}

/// `otherwise`, unless the connection failed because the task was
/// canceled.
fn failure(conn: *std.http.Client.Connection, otherwise: (Error || error{NoResponse})) (Error || error{NoResponse}) {
    if (conn.stream_reader.err) |e| if (e == error.Canceled) return error.Canceled;
    if (conn.stream_writer.err) |e| if (e == error.Canceled) return error.Canceled;
    return otherwise;
}

fn defaultPort(p: std.http.Client.Protocol) u16 {
    return switch (p) {
        .plain => 80,
        .tls => 443,
    };
}

fn now(io: Io) i64 {
    return Io.Clock.real.now(io).toSeconds();
}

const Target = struct {
    scheme: []const u8,
    host: []const u8,
    port: ?u16,
    /// Path and query, as given; "/" when empty. A bare "?query" is sent
    /// as "/?query".
    path: []const u8,
};

/// Splits `scheme://host[:port]/path?query`; the fragment is dropped.
fn splitUri(uri: []const u8) ?Target {
    const sep = std.mem.indexOf(u8, uri, "://") orelse return null;
    const scheme = uri[0..sep];
    const rest = uri[sep + 3 ..];
    const auth_end = std.mem.indexOfAny(u8, rest, "/?#") orelse rest.len;
    var authority = rest[0..auth_end];
    if (std.mem.lastIndexOfScalar(u8, authority, '@')) |i| authority = authority[i + 1 ..];
    var path = rest[auth_end..];
    if (std.mem.indexOfScalar(u8, path, '#')) |i| path = path[0..i];
    if (path.len == 0) path = "/";

    var host = authority;
    var port: ?u16 = null;
    if (host.len > 0 and host[0] == '[') {
        const close = std.mem.indexOfScalar(u8, host, ']') orelse return null;
        if (close + 1 < host.len) {
            if (host[close + 1] != ':') return null;
            port = std.fmt.parseInt(u16, host[close + 2 ..], 10) catch return null;
        }
        host = host[1..close];
    } else if (std.mem.lastIndexOfScalar(u8, host, ':')) |i| {
        port = std.fmt.parseInt(u16, host[i + 1 ..], 10) catch return null;
        host = host[0..i];
    }
    if (host.len == 0) return null;
    return .{ .scheme = scheme, .host = host, .port = port, .path = path };
}

/// The request head; with `body`, its Content-Length (the client's
/// framing fields are not passed on).
fn writeHead(w: *Io.Writer, method: []const u8, t: Target, port: u16, protocol: std.http.Client.Protocol, fields: []const Field, body: ?[]const u8) !void {
    const slash = if (t.path[0] == '?') "/" else "";
    try w.print("{s} {s}{s} HTTP/1.1\r\n", .{ method, slash, t.path });
    // Host: the parent's FQDN, with the port when it is not the default.
    const bracket = std.mem.indexOfScalar(u8, t.host, ':') != null;
    try w.writeAll("Host: ");
    if (bracket) try w.writeByte('[');
    try w.writeAll(t.host);
    if (bracket) try w.writeByte(']');
    if (port != defaultPort(protocol)) try w.print(":{d}", .{port});
    try w.writeAll("\r\n");
    for (fields) |f| {
        if (std.ascii.eqlIgnoreCase(f.name, "Host") or std.ascii.eqlIgnoreCase(f.name, "Content-Length") or http.isHopByHop(f.name)) continue;
        if (std.mem.indexOfAny(u8, f.name, "\r\n:") != null or std.mem.indexOfAny(u8, f.value, "\r\n") != null) continue;
        try w.print("{s}: {s}\r\n", .{ f.name, f.value });
    }
    if (body) |b| try w.print("Content-Length: {d}\r\n", .{b.len});
    try w.writeAll("\r\n");
}

const Head = struct {
    status: u16,
    fields: []const Field,
    keep_alive: bool,
    transfer_encoding: std.http.TransferEncoding,
    content_length: ?u64,
};

/// Parses a response head. Header values are kept as sent; only the
/// framing (Transfer-Encoding, Content-Length, Connection) is interpreted.
fn parseHead(arena: std.mem.Allocator, bytes: []const u8) Error!Head {
    var lines = std.mem.splitSequence(u8, bytes, "\r\n");
    const status_line = lines.next() orelse return error.BadResponse;
    if (status_line.len < 12 or !std.mem.startsWith(u8, status_line, "HTTP/1.")) return error.BadResponse;
    const http10 = status_line[7] == '0';
    const status = std.fmt.parseInt(u16, status_line[9..12], 10) catch return error.BadResponse;

    var fields: std.ArrayList(Field) = .empty;
    var h: Head = .{ .status = status, .fields = &.{}, .keep_alive = !http10, .transfer_encoding = .none, .content_length = null };
    var it = std.http.HeaderIterator.init(bytes);
    while (it.next()) |f| {
        try fields.append(arena, .{ .name = try arena.dupe(u8, f.name), .value = try arena.dupe(u8, f.value) });
        if (std.ascii.eqlIgnoreCase(f.name, "Connection")) {
            var toks = std.mem.tokenizeAny(u8, f.value, ", ");
            while (toks.next()) |t| {
                if (std.ascii.eqlIgnoreCase(t, "close")) h.keep_alive = false;
                if (std.ascii.eqlIgnoreCase(t, "keep-alive")) h.keep_alive = true;
            }
        } else if (std.ascii.eqlIgnoreCase(f.name, "Transfer-Encoding")) {
            // Chunked must be last (RFC 9112 §6.1); other codings stay in
            // the body, which burrow passes on as received.
            const v = std.mem.trim(u8, f.value, " \t");
            const last = if (std.mem.lastIndexOfScalar(u8, v, ',')) |i| std.mem.trim(u8, v[i + 1 ..], " \t") else v;
            if (std.ascii.eqlIgnoreCase(last, "chunked")) h.transfer_encoding = .chunked else return error.BadResponse;
        } else if (std.ascii.eqlIgnoreCase(f.name, "Content-Length")) {
            const n = std.fmt.parseInt(u64, std.mem.trim(u8, f.value, " \t"), 10) catch return error.BadResponse;
            if (h.content_length) |prev| if (prev != n) return error.BadResponse;
            h.content_length = n;
        }
    }
    // With both, Transfer-Encoding wins and the connection is not reused.
    if (h.transfer_encoding == .chunked and h.content_length != null) {
        h.content_length = null;
        h.keep_alive = false;
    }
    h.fields = fields.items;
    return h;
}

test "split uri" {
    const t = splitUri("https://user@[::1]:8443/a/b?c=1#frag").?;
    try std.testing.expectEqualStrings("::1", t.host);
    try std.testing.expectEqual(@as(?u16, 8443), t.port);
    try std.testing.expectEqualStrings("/a/b?c=1", t.path);
    const u = splitUri("http://example.com").?;
    try std.testing.expectEqualStrings("/", u.path);
    try std.testing.expectEqual(@as(?u16, null), u.port);
}

test "parse head keeps any content-encoding" {
    var a: std.heap.ArenaAllocator = .init(std.testing.allocator);
    defer a.deinit();
    const h = try parseHead(a.allocator(), "HTTP/1.1 200 OK\r\nContent-Encoding: br\r\nContent-Length: 3\r\nConnection: close\r\n\r\n");
    try std.testing.expectEqual(@as(u16, 200), h.status);
    try std.testing.expectEqual(@as(?u64, 3), h.content_length);
    try std.testing.expect(!h.keep_alive);
    try std.testing.expectEqualStrings("br", http.get(h.fields, "content-encoding").?);
}

test "a parent that never answers times out" {
    const io = std.testing.io;
    // The kernel completes the handshake from the backlog; nothing ever
    // reads or answers.
    const addr: Io.net.IpAddress = .{ .ip4 = .loopback(0) };
    var listener = try addr.listen(io, .{});
    defer listener.deinit(io);
    var client: std.http.Client = .{ .allocator = std.testing.allocator, .io = io };
    defer client.deinit();
    var pool: Pool = .{ .client = &client, .gpa = std.testing.allocator };
    defer pool.deinit();
    var arena: std.heap.ArenaAllocator = .init(std.testing.allocator);
    defer arena.deinit();

    var buf: [64]u8 = undefined;
    const uri = try std.fmt.bufPrint(&buf, "http://127.0.0.1:{d}/", .{listener.socket.address.getPort()});
    const t0 = Io.Clock.awake.now(io);
    try std.testing.expectError(error.Timeout, request(&pool, arena.allocator(), "GET", uri, &.{}, null, .{ .timeout_ms = 200 }));
    const ms = t0.durationTo(Io.Clock.awake.now(io)).toMilliseconds();
    try std.testing.expect(ms >= 200 and ms < 2000);
}

test "a parent that sends no response head hits the header timeout first" {
    const io = std.testing.io;
    const addr: Io.net.IpAddress = .{ .ip4 = .loopback(0) };
    var listener = try addr.listen(io, .{});
    defer listener.deinit(io);
    var client: std.http.Client = .{ .allocator = std.testing.allocator, .io = io };
    defer client.deinit();
    var pool: Pool = .{ .client = &client, .gpa = std.testing.allocator };
    defer pool.deinit();
    var arena: std.heap.ArenaAllocator = .init(std.testing.allocator);
    defer arena.deinit();

    var buf: [64]u8 = undefined;
    const uri = try std.fmt.bufPrint(&buf, "http://127.0.0.1:{d}/", .{listener.socket.address.getPort()});
    const t0 = Io.Clock.awake.now(io);
    try std.testing.expectError(error.HeaderTimeout, request(&pool, arena.allocator(), "GET", uri, &.{}, null, .{
        .connect_timeout_ms = 5000,
        .header_timeout_ms = 200,
        .timeout_ms = 5000,
    }));
    const ms = t0.durationTo(Io.Clock.awake.now(io)).toMilliseconds();
    try std.testing.expect(ms >= 200 and ms < 2000);
}
