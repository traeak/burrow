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

pub const Options = struct {
    /// Largest body accepted; a larger one fails the request.
    max_body: usize = 1024 * 1024 * 1024,
    max_head: usize = 64 * 1024,
};

pub const Error = error{
    BadUri,
    UnsupportedUriScheme,
    BadResponse,
    BodyTooLong,
    ParentFailed,
} || std.mem.Allocator.Error;

/// Sends `method uri` with `fields` (hop-by-hop fields and Host are
/// dropped; Host is set from `uri`) and reads the whole response.
/// Everything returned is allocated in `arena`.
///
/// A pooled connection the parent has meanwhile closed fails before any
/// response arrives; GET and HEAD are then sent again on another
/// connection, as Go's transport does for idempotent requests.
pub fn request(client: *std.http.Client, arena: std.mem.Allocator, method: []const u8, uri: []const u8, fields: []const Field, opts: Options) Error!Response {
    const idempotent = std.mem.eql(u8, method, "GET") or std.mem.eql(u8, method, "HEAD");
    var attempts: usize = if (idempotent) 3 else 1;
    while (true) {
        attempts -= 1;
        return exchange(client, arena, method, uri, fields, opts) catch |err| switch (err) {
            error.NoResponse => if (attempts > 0) continue else error.ParentFailed,
            else => |e| e,
        };
    }
}

fn exchange(client: *std.http.Client, arena: std.mem.Allocator, method: []const u8, uri: []const u8, fields: []const Field, opts: Options) (Error || error{NoResponse})!Response {
    const io = client.io;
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
    const conn = client.connect(host, port, protocol) catch return error.ParentFailed;
    var reusable = false;
    defer {
        conn.closing = conn.closing or !reusable;
        client.connection_pool.release(conn, io);
    }

    // The request head.
    const w = conn.writer();
    writeHead(w, method, target, port, protocol, fields) catch return error.NoResponse;
    conn.flush() catch return error.NoResponse;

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
        const bytes = reader.receiveHead() catch return if (first) error.NoResponse else error.ParentFailed;
        first = false;
        head = try parseHead(arena, bytes);
        if (head.status >= 200 or head.status == 101) break;
        reader.state = .ready;
    }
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
            else => error.ParentFailed,
        };
    }
    reusable = head.keep_alive and reader.state == .ready;
    return .{ .status = head.status, .fields = head.fields, .body = body, .req_time = req_time, .resp_time = resp_time };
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

fn writeHead(w: *Io.Writer, method: []const u8, t: Target, port: u16, protocol: std.http.Client.Protocol, fields: []const Field) !void {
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
        if (std.ascii.eqlIgnoreCase(f.name, "Host") or http.isHopByHop(f.name)) continue;
        if (std.mem.indexOfAny(u8, f.name, "\r\n:") != null or std.mem.indexOfAny(u8, f.value, "\r\n") != null) continue;
        try w.print("{s}: {s}\r\n", .{ f.name, f.value });
    }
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
            // the body, which grove passes on as received.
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
