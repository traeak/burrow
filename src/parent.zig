//! Requests to parents (origins or mid-tier caches) over HTTP/1.1.
//!
//! Connections, TLS and the connection pool come from `std.http.Client`,
//! but the exchange itself is done here: the std client refuses responses
//! whose Content-Encoding it cannot decode (br, for one), and a proxy must
//! pass any encoding through untouched. `request` reads the body whole
//! into memory; `open` returns at the response head, with the body left
//! to read (`Body`).

const std = @import("std");
const Io = std.Io;
const http = @import("http.zig");
const watchdog = @import("watchdog.zig");
const tls = @import("tls.zig");
const Field = http.Field;

pub const Response = struct {
    status: u16,
    fields: []const Field,
    /// The whole body, from `request`; empty from `open`.
    body: []const u8,
    /// When the request was sent and the response received (seconds).
    req_time: i64,
    resp_time: i64,
    /// From `open`: the body, still to read, unless the response has none
    /// (HEAD, 204, 304). The caller must `close` it.
    stream: ?*Body = null,
    /// The exchanges the connection carried before this one: 0 for a new
    /// connection.
    conn_uses: u32 = 0,
};

/// A response body still on the parent connection. Lives at a fixed
/// address (its reader points into it), in storage the caller gives
/// `open`. Reading may be bounded by a deadline (`watch`); closing gives
/// the connection back only if the body was read to its end. What the
/// protocol keeps is in `via`; the rest is any body's.
pub const Body = struct {
    /// The Content-Length, when the parent gave one.
    content_length: ?u64,
    open: bool = false,
    /// Read to its end (by its framing, RFC 9112 §8).
    complete: bool = false,
    received: u64 = 0,
    deadline: ?watchdog.Deadline = null,
    wd: ?*watchdog.Watchdog = null,
    /// No progress for this long ends a read (0: no limit).
    read_timeout_ms: u32 = 0,
    /// If set, no read goes past this (awake clock, ms): a body read whole
    /// is bounded in all, as a request read whole is.
    read_until_ms: ?i64 = null,
    via: Via,

    pub const Via = union(enum) {
        h1: H1,
    };

    /// An HTTP/1.1 body: read through the connection's reader, framed by
    /// its Content-Length or chunked coding, or by the close.
    pub const H1 = struct {
        pool: *Pool,
        link: Link,
        reader: std.http.Reader,
        transfer_buf: [64 * 1024]u8,
        in: *Io.Reader,
        keep_alive: bool,

        fn read(h: *H1, b: *Body, dest: []u8) Error!usize {
            var w: Io.Writer = .fixed(dest);
            while (true) {
                const n = h.in.stream(&w, .limited(dest.len)) catch |err| switch (err) {
                    error.EndOfStream => {
                        // A passed deadline shuts the socket down, which
                        // reads as the end of the stream.
                        if (b.deadline) |*d| if (d.fired() == .parent) return error.Timeout;
                        // §8: complete by its framing, or, without any, by
                        // the close.
                        if (h.reader.state == .ready or h.reader.state == .body_none) {
                            b.complete = true;
                            return 0;
                        }
                        return error.ParentFailed;
                    },
                    error.ReadFailed => return h.readFailure(b),
                    error.WriteFailed => unreachable,
                };
                if (n == 0) continue;
                b.received += n;
                if (h.reader.state == .ready) b.complete = true;
                return n;
            }
        }

        fn readFailure(h: *H1, b: *Body) Error {
            if (b.deadline) |*d| if (d.fired() == .parent) return error.Timeout;
            return switch (failure(h.link, error.ParentFailed)) {
                error.Canceled => error.Canceled,
                else => error.ParentFailed,
            };
        }

        fn release(h: *H1, b: *const Body, fired: bool) void {
            h.pool.releaseLink(h.link, b.complete and !fired and h.keep_alive and h.reader.state == .ready);
        }
    };

    /// Bounds each read: a read that makes no progress for `ms` fails with
    /// `error.Timeout` (the watchdog shuts the socket down).
    pub fn watch(b: *Body, wd: *watchdog.Watchdog, ms: u32) void {
        if (b.wd != null) return;
        b.deadline = switch (b.via) {
            .h1 => |*h| .init(wd.io, h.link.stream()),
        };
        b.wd = wd;
        b.read_timeout_ms = ms;
        wd.register(&b.deadline.?);
    }

    /// Reads up to `dest.len` bytes; 0 at the end of the body. A body cut
    /// short (a Content-Length not reached, a chunked coding not
    /// terminated) fails with `error.ParentFailed`.
    pub fn read(b: *Body, dest: []u8) Error!usize {
        if (b.complete or dest.len == 0) return 0;
        if (b.deadline) |*d| {
            const progress: ?i64 = if (b.read_timeout_ms != 0) watchdog.nowMs(d.io) + b.read_timeout_ms else null;
            const at: ?i64 = if (progress) |p| (if (b.read_until_ms) |u| @min(p, u) else p) else b.read_until_ms;
            if (at) |t| d.armAt(.parent, t) else d.disarm();
        }
        defer if (b.deadline) |*d| d.disarm();
        return switch (b.via) {
            .h1 => |*h| h.read(b, dest),
        };
    }

    /// Reads the rest of the body into `arena`, up to `max` bytes. `full`
    /// is false when the body goes on past `max`: what was read is
    /// returned, and the rest is still to read.
    pub fn readUpTo(b: *Body, arena: std.mem.Allocator, max: usize) Error!struct { data: []u8, full: bool } {
        var out: std.ArrayList(u8) = .empty;
        if (b.content_length) |n| if (n <= max) try out.ensureTotalCapacity(arena, @intCast(n));
        while (true) {
            if (out.items.len >= max) {
                // Past the limit only if there is more.
                if (b.complete) return .{ .data = out.items, .full = true };
                return .{ .data = out.items, .full = false };
            }
            try out.ensureUnusedCapacity(arena, @min(64 * 1024, max - out.items.len));
            const room = out.unusedCapacitySlice();
            const n = try b.read(room[0..@min(room.len, max - out.items.len)]);
            if (n == 0) return .{ .data = out.items, .full = true };
            out.items.len += n;
        }
    }

    /// A body to give `open`, from the pool's allocator: it can outlive
    /// the request that opened it. Free it with `destroy`.
    pub fn create(pool: *Pool) error{OutOfMemory}!*Body {
        const b = try pool.gpa.create(Body);
        b.open = false;
        b.wd = null;
        b.deadline = null;
        return b;
    }

    /// Closes the body (if open) and frees it.
    pub fn destroy(b: *Body, pool: *Pool) void {
        b.close();
        pool.gpa.destroy(b);
    }

    /// Releases the connection: back to the pool if the body was read to
    /// its end and the parent keeps it alive, else closed.
    pub fn close(b: *Body) void {
        if (!b.open) return;
        b.open = false;
        // Before the connection goes: the watchdog must not shut down a
        // socket that has moved on.
        if (b.wd) |wd| wd.unregister(&b.deadline.?);
        const fired = if (b.deadline) |*d| d.fired() != null else false;
        switch (b.via) {
            .h1 => |*h| h.release(b, fired),
        }
    }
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
    /// When each pooled connection was last released, and the exchanges
    /// it has carried. A connection found in the pool without an entry
    /// counts as expired.
    released: std.AutoHashMapUnmanaged(*Connection, Idle) = .empty,
    last_sweep: i64 = 0,
    /// For https parents; without it, an https parent fails.
    tls_client: ?*const tls.Client = null,
    /// Idle TLS connections, oldest first; at most the std pool's
    /// `free_size` of them.
    tls_idle: std.DoublyLinkedList = .{},
    tls_idle_len: usize = 0,

    const Connection = std.http.Client.Connection;
    const Idle = struct { at_ms: i64, uses: u32 };

    /// The exchanges `link` carried before the one about to start: 0 for
    /// a new connection.
    fn earlierUses(p: *Pool, link: Link) u32 {
        switch (link) {
            .tls => |t| return t.uses,
            .plain => |c| {
                const io = p.client.io;
                p.mutex.lockUncancelable(io);
                defer p.mutex.unlock(io);
                return if (p.released.get(c)) |idle| idle.uses else 0;
            },
        }
    }

    pub fn deinit(p: *Pool) void {
        p.released.deinit(p.gpa);
        while (p.tls_idle.popFirst()) |node| p.destroyTls(@fieldParentPtr("node", node));
        p.tls_idle_len = 0;
    }

    fn releaseLink(p: *Pool, link: Link, reusable: bool) void {
        switch (link) {
            .plain => |c| p.release(c, reusable),
            .tls => |t| p.releaseTls(t, reusable),
        }
    }

    /// An idle TLS connection to `host:port` through `proxy` (or none)
    /// that is neither expired nor closed, else a new one: through the
    /// proxy, a CONNECT tunnel first (RFC 9110 §9.3.6), then TLS with the
    /// parent.
    fn connectTls(p: *Pool, host: []const u8, port: u16, proxy: ?*const Proxy) Error!*TlsLink {
        const io = p.client.io;
        const client = p.tls_client orelse return error.UnsupportedUriScheme;
        const proxy_name = if (proxy) |x| x.name else "";
        while (p.takeIdleTls(proxy_name, host, port)) |t| {
            if (p.usableTls(t)) return t;
            p.destroyTls(t);
        }
        const hn = Io.net.HostName.init(if (proxy) |x| x.host else host) catch return error.BadUri;
        const stream = hn.connect(io, if (proxy) |x| x.port else port, .{ .mode = .stream }) catch |err| return switch (err) {
            error.Canceled => error.Canceled,
            else => error.ConnectFailed,
        };
        const t = p.gpa.create(TlsLink) catch {
            stream.close(io);
            return error.OutOfMemory;
        };
        t.* = .{ .stream = stream, .sock_reader = undefined, .sock_writer = undefined, .conn = undefined, .port = port };
        t.sock_reader = stream.reader(io, &t.sock_rbuf);
        t.sock_writer = stream.writer(io, &t.sock_wbuf);
        errdefer p.destroyTls(t);
        if (proxy_name.len + host.len > t.key_buf.len) return error.BadUri;
        @memcpy(t.key_buf[0..proxy_name.len], proxy_name);
        @memcpy(t.key_buf[proxy_name.len..][0..host.len], host);
        t.proxy = t.key_buf[0..proxy_name.len];
        t.host = t.key_buf[proxy_name.len..][0..host.len];
        if (proxy) |x| try t.tunnel(x);
        t.conn.initClient(client, host, &t.sock_reader.interface, &t.sock_writer.interface, &t.rbuf, &t.wbuf) catch |err| return switch (err) {
            error.OutOfMemory => error.OutOfMemory,
            error.InvalidServerName => error.BadUri,
        };
        t.ready = true;
        var why: []const u8 = "";
        t.conn.connect(&why) catch {
            if (t.canceled()) return error.Canceled;
            std.debug.print("burrow: TLS with parent {s}:{d}: {s}\n", .{ host, port, why });
            return error.TlsFailed;
        };
        return t;
    }

    fn takeIdleTls(p: *Pool, proxy_name: []const u8, host: []const u8, port: u16) ?*TlsLink {
        const io = p.client.io;
        p.mutex.lockUncancelable(io);
        defer p.mutex.unlock(io);
        var it = p.tls_idle.last;
        while (it) |node| : (it = node.prev) {
            const t: *TlsLink = @fieldParentPtr("node", node);
            if (t.port == port and std.mem.eql(u8, t.host, host) and std.mem.eql(u8, t.proxy, proxy_name)) {
                p.tls_idle.remove(node);
                p.tls_idle_len -= 1;
                return t;
            }
        }
        return null;
    }

    fn usableTls(p: *Pool, t: *TlsLink) bool {
        if (p.idle_timeout_ms != 0 and nowMs(p.client.io) - t.released_ms > p.idle_timeout_ms) return false;
        if (t.conn.reader.bufferedLen() != 0) return false;
        return keptOpen(&t.sock_reader.interface, t.stream);
    }

    fn releaseTls(p: *Pool, t: *TlsLink, reusable: bool) void {
        const io = p.client.io;
        if (!reusable or t.conn.failed) return p.destroyTls(t);
        t.released_ms = nowMs(io);
        t.uses +|= 1;
        var evicted: ?*TlsLink = null;
        p.mutex.lockUncancelable(io);
        p.tls_idle.append(&t.node);
        p.tls_idle_len += 1;
        if (p.tls_idle_len > p.client.connection_pool.free_size) {
            evicted = @fieldParentPtr("node", p.tls_idle.popFirst().?);
            p.tls_idle_len -= 1;
        }
        p.mutex.unlock(io);
        if (evicted) |e| p.destroyTls(e);
        p.sweep();
    }

    fn destroyTls(p: *Pool, t: *TlsLink) void {
        const io = p.client.io;
        if (t.ready) {
            t.conn.close();
            t.conn.deinit();
        }
        t.stream.close(io);
        p.gpa.destroy(t);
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
            const uses = if (p.released.get(conn)) |idle| idle.uses else 0;
            p.released.put(p.gpa, conn, .{ .at_ms = nowMs(io), .uses = uses +| 1 }) catch {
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
        const t = (since orelse return false).at_ms;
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
        if (p.idle_timeout_ms != 0) {
            var it = p.tls_idle.first;
            while (it) |node| {
                it = node.next;
                const t: *TlsLink = @fieldParentPtr("node", node);
                if (now_ms - t.released_ms <= p.idle_timeout_ms) continue;
                p.tls_idle.remove(node);
                p.tls_idle_len -= 1;
                // Closed at once: nothing is sent on an expired one.
                t.conn.failed = true;
                p.destroyTls(t);
            }
        }
        pool.mutex.lockUncancelable(io);
        defer pool.mutex.unlock(io);
        var live: std.AutoHashMapUnmanaged(*Connection, void) = .empty;
        defer live.deinit(p.gpa);
        var it = pool.free.first;
        while (it) |node| {
            it = node.next;
            const conn: *Connection = @alignCast(@fieldParentPtr("pool_node", node));
            const t = p.released.get(conn);
            const expired = t == null or (p.idle_timeout_ms != 0 and now_ms - t.?.at_ms > p.idle_timeout_ms);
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
    return keptOpen(&conn.stream_reader.interface, conn.stream_reader.stream);
}

fn keptOpen(in: *Io.Reader, stream: Io.net.Stream) bool {
    if (in.bufferedLen() != 0) return false;
    if (@import("builtin").os.tag != .linux) return true;
    const linux = std.os.linux;
    var byte: [1]u8 = undefined;
    const rc = linux.recvfrom(stream.socket.handle, &byte, 1, linux.MSG.PEEK | linux.MSG.DONTWAIT, null, null);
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
    /// The Host field to send in place of the parent's own name (a rules
    /// file's `send_request` set it). Not through a proxy: there Host is
    /// the target's authority (RFC 9112 §3.2).
    host_field: ?[]const u8 = null,
    /// The forward proxy to send the request through (`proxy_url`): for an
    /// http parent the request itself, for an https one a CONNECT tunnel.
    proxy: ?*const Proxy = null,
    /// Edits each exchange's request once its connection is chosen, so it
    /// can depend on that connection; it replaces the fields and
    /// `host_field`.
    before_send: ?*const BeforeSend = null,
};

/// A rules file's `send_request`, run on each exchange's request.
pub const BeforeSend = struct {
    ctx: *anyopaque,
    /// Given the exchanges the connection carried before this one, the
    /// fields to send and the Host field to use, or a failure that ends
    /// the request without sending it.
    edit: *const fn (ctx: *anyopaque, conn_uses: u32) error{SendRulesFailed}!Edited,

    pub const Edited = struct { fields: []const Field, host_field: ?[]const u8 };
};

/// A forward proxy a parent is asked through: burrow connects to it and
/// sends the request with its target in absolute form (RFC 9112 §3.2.2).
pub const Proxy = struct {
    host: []const u8,
    port: u16,
    /// "host:port", without the credentials: what is recorded of the proxy.
    name: []const u8 = "",
    /// The Proxy-Authorization value (RFC 9110 §11.7.2), Basic from the
    /// URL's user and password, as Go's transport sends it.
    authorization: ?[]const u8 = null,

    pub const ParseError = error{
        /// Not http://: an https or socks5 proxy isn't supported.
        ProxySchemeUnsupported,
        /// No host, a bad port, or a path, query or fragment.
        ProxyUrlInvalid,
    } || std.mem.Allocator.Error;

    /// Parses `http://[user[:password]@]host[:port][/]`, host a name or an
    /// IPv4 address; the user and
    /// password are percent-decoded.
    pub fn parse(arena: std.mem.Allocator, url: []const u8) ParseError!Proxy {
        const sep = std.mem.indexOf(u8, url, "://") orelse return error.ProxyUrlInvalid;
        if (!std.ascii.eqlIgnoreCase(url[0..sep], "http")) return error.ProxySchemeUnsupported;
        var rest = url[sep + 3 ..];
        if (std.mem.endsWith(u8, rest, "/")) rest = rest[0 .. rest.len - 1];
        if (std.mem.indexOfAny(u8, rest, "/?#") != null) return error.ProxyUrlInvalid;
        var out: Proxy = .{ .host = undefined, .port = 80 };
        if (std.mem.lastIndexOfScalar(u8, rest, '@')) |at| {
            const info = rest[0..at];
            rest = rest[at + 1 ..];
            const colon = std.mem.indexOfScalar(u8, info, ':');
            const user = try decodeUserinfo(arena, if (colon) |c| info[0..c] else info);
            const pass = try decodeUserinfo(arena, if (colon) |c| info[c + 1 ..] else "");
            const plain = try std.fmt.allocPrint(arena, "{s}:{s}", .{ user, pass });
            const enc = std.base64.standard.Encoder;
            const b64 = try arena.alloc(u8, enc.calcSize(plain.len));
            out.authorization = try std.fmt.allocPrint(arena, "Basic {s}", .{enc.encode(b64, plain)});
        }
        // A name or an IPv4 address: as for parents, std's HostName takes
        // no IPv6 literal.
        var host = rest;
        if (std.mem.lastIndexOfScalar(u8, host, ':')) |i| {
            out.port = std.fmt.parseInt(u16, host[i + 1 ..], 10) catch return error.ProxyUrlInvalid;
            host = host[0..i];
        }
        if (out.port == 0) return error.ProxyUrlInvalid;
        _ = Io.net.HostName.init(host) catch return error.ProxyUrlInvalid;
        out.host = host;
        out.name = try std.fmt.allocPrint(arena, "{s}:{d}", .{ host, out.port });
        return out;
    }

    fn decodeUserinfo(arena: std.mem.Allocator, s: []const u8) ParseError![]const u8 {
        const out = try arena.alloc(u8, s.len);
        var n: usize = 0;
        var i: usize = 0;
        while (i < s.len) : (i += 1) {
            if (s[i] == '%') {
                if (i + 2 >= s.len) return error.ProxyUrlInvalid;
                out[n] = std.fmt.parseInt(u8, s[i + 1 .. i + 3], 16) catch return error.ProxyUrlInvalid;
                i += 2;
            } else out[n] = s[i];
            n += 1;
        }
        return out[0..n];
    }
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
    /// `before_send` failed: nothing was sent.
    SendRulesFailed,
    /// The proxy answered 407: it wants credentials `proxy_url` didn't
    /// have, or refused them.
    ProxyAuthRequired,
    /// The TLS handshake with an https parent failed, as when its
    /// certificate isn't trusted or doesn't name it.
    TlsFailed,
} || std.mem.Allocator.Error;

/// Sends `method uri` with `fields` (hop-by-hop fields and Host are
/// dropped; Host is set from `uri`) and reads the whole response.
/// Everything returned is allocated in `arena`.
///
/// With timeouts, the request runs as a task of its own beside a watcher;
/// when a limit passes, the request is canceled (its blocking connect,
/// read or write returns) and its connection is discarded.
pub fn request(pool: *Pool, arena: std.mem.Allocator, method: []const u8, uri: []const u8, fields: []const Field, body: ?[]const u8, opts: Options) Error!Response {
    const out = try arena.create(Body);
    return run(pool, arena, method, uri, fields, body, opts, .whole, out);
}

/// As `request`, but returns at the response head, with the body (if
/// any) open in `out`, which must stay put until it is closed. The
/// timeouts cover connecting and the head (`timeout_ms` included); bound
/// the body's reads with `Body.watch`.
pub fn open(pool: *Pool, arena: std.mem.Allocator, method: []const u8, uri: []const u8, fields: []const Field, body: ?[]const u8, opts: Options, out: *Body) Error!Response {
    return run(pool, arena, method, uri, fields, body, opts, .open, out);
}

const Mode = enum { whole, open };

fn run(pool: *Pool, arena: std.mem.Allocator, method: []const u8, uri: []const u8, fields: []const Field, body: ?[]const u8, opts: Options, mode: Mode, out: *Body) Error!Response {
    const client = pool.client;
    out.open = false;
    if (opts.timeout_ms == 0 and opts.connect_timeout_ms == 0 and opts.header_timeout_ms == 0) return requestUntimed(pool, arena, method, uri, fields, body, opts, null, mode, out);
    const io = client.io;
    var progress: Progress = .{};
    var buf: [2]Race = undefined;
    var sel: Io.Select(Race) = .init(io, &buf);
    // Without a unit of concurrency to spare, the request runs without
    // its limits rather than not at all.
    sel.concurrent(.done, requestUntimed, .{ pool, arena, method, uri, fields, body, opts, &progress, mode, out }) catch
        return requestUntimed(pool, arena, method, uri, fields, body, opts, null, mode, out);
    sel.concurrent(.limit, watch, .{ io, &progress, opts }) catch {};
    const first = sel.await() catch {
        sel.cancelDiscard();
        out.close();
        return error.ParentFailed;
    };
    // The other task is canceled and waited for; the arena is not used by
    // two tasks at once.
    sel.cancelDiscard();
    // A limit that won the race just as the request finished: the body
    // that request opened is not wanted.
    if (first != .done) out.close();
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
fn requestUntimed(pool: *Pool, arena: std.mem.Allocator, method: []const u8, uri: []const u8, fields: []const Field, body: ?[]const u8, opts: Options, progress: ?*Progress, mode: Mode, out: *Body) Error!Response {
    const idempotent = std.mem.eql(u8, method, "GET") or std.mem.eql(u8, method, "HEAD");
    var attempts: usize = if (idempotent) 3 else 1;
    while (true) {
        attempts -= 1;
        // A cancelation is delivered once: retrying after one would block
        // with nothing left to stop it.
        return exchange(pool, arena, method, uri, fields, body, opts, progress, mode, out) catch |err| switch (err) {
            error.NoResponse => if (attempts > 0) continue else error.ParentFailed,
            else => |e| e,
        };
    }
}

fn exchange(pool: *Pool, arena: std.mem.Allocator, method: []const u8, uri: []const u8, fields: []const Field, req_body: ?[]const u8, opts: Options, progress: ?*Progress, mode: Mode, out: *Body) (Error || error{NoResponse})!Response {
    const io = pool.client.io;
    const target = splitUri(uri) orelse return error.BadUri;
    const protocol: std.http.Client.Protocol = if (std.ascii.eqlIgnoreCase(target.scheme, "http"))
        .plain
    else if (std.ascii.eqlIgnoreCase(target.scheme, "https"))
        .tls
    else
        return error.UnsupportedUriScheme;
    const port = target.port orelse defaultPort(protocol);
    const proxy = opts.proxy;

    const req_time = now(io);
    const conn: Link = switch (protocol) {
        // Through a proxy, inside a CONNECT tunnel.
        .tls => .{ .tls = try pool.connectTls(target.host, port, proxy) },
        .plain => plain: {
            const host = Io.net.HostName.init(if (proxy) |p| p.host else target.host) catch return error.BadUri;
            break :plain .{ .plain = pool.connect(host, if (proxy) |p| p.port else port, protocol) catch |err| return switch (err) {
                error.Canceled => error.Canceled,
                else => error.ConnectFailed,
            } };
        },
    };
    const conn_uses = pool.earlierUses(conn);
    // The proxy that sees the request itself: a tunnel's sees only CONNECT.
    const forward_proxy = if (protocol == .plain) proxy else null;
    if (progress) |p| p.setConnected(io);
    var reusable = false;
    // Unless the body is handed over open, in `out`.
    var handed = false;
    defer if (!handed) pool.releaseLink(conn, reusable);

    // The request head.
    const w = conn.writer();
    var send_fields = fields;
    var host_field = opts.host_field;
    if (opts.before_send) |bs| {
        // The connection is closed: it carried no exchange.
        const edited = try bs.edit(bs.ctx, conn_uses);
        send_fields = edited.fields;
        host_field = edited.host_field;
    }
    writeHead(w, method, target, port, protocol, host_field, send_fields, req_body, forward_proxy) catch return failure(conn, error.NoResponse);
    if (req_body) |b| w.writeAll(b) catch return failure(conn, error.NoResponse);
    conn.flush() catch return failure(conn, error.NoResponse);

    // The response head. 1xx responses before the final one are skipped.
    // The reader lives in `out`: an open body reads through it.
    out.via = .{ .h1 = .{
        .pool = pool,
        .link = conn,
        .reader = .{
            .in = conn.reader(),
            .interface = undefined,
            .state = .ready,
            .max_head_len = opts.max_head,
            .side = .response,
        },
        .transfer_buf = undefined,
        .in = undefined,
        .keep_alive = false,
    } };
    const h1 = &out.via.h1;
    const reader = &h1.reader;
    var head: Head = undefined;
    var first = true;
    while (true) {
        const bytes = reader.receiveHead() catch return failure(conn, if (first) error.NoResponse else error.ParentFailed);
        first = false;
        head = try parseHead(arena, bytes);
        if (head.status >= 200 or head.status == 101) break;
        reader.state = .ready;
    }
    // The proxy's own refusal, not the parent's answer; the connection,
    // with its body unread, is closed.
    if (forward_proxy != null and head.status == 407) return error.ProxyAuthRequired;
    if (progress) |p| p.head.set(io);
    const resp_time = now(io);

    // The body: none for HEAD, 204 and 304 (RFC 9112 §6.3).
    const bodiless = std.mem.eql(u8, method, "HEAD") or head.status == 204 or head.status == 304;
    if (bodiless) {
        reader.state = .ready;
        reusable = head.keep_alive;
        return .{ .status = head.status, .fields = head.fields, .body = &.{}, .req_time = req_time, .resp_time = resp_time, .conn_uses = conn_uses };
    }
    // Every field set, the rest to their defaults (a retry may reuse
    // `out`); the reader, which holds the head's state, stays where it is.
    out.content_length = head.content_length;
    out.complete = false;
    out.received = 0;
    out.deadline = null;
    out.wd = null;
    out.read_timeout_ms = 0;
    out.read_until_ms = null;
    h1.keep_alive = head.keep_alive;
    h1.in = reader.bodyReader(&h1.transfer_buf, head.transfer_encoding, head.content_length);
    if (head.content_length == 0) out.complete = true;
    out.open = true;
    handed = true;
    switch (mode) {
        .open => return .{ .status = head.status, .fields = head.fields, .body = &.{}, .req_time = req_time, .resp_time = resp_time, .conn_uses = conn_uses, .stream = out },
        .whole => {
            defer out.close();
            const got = out.readUpTo(arena, opts.max_body) catch |err| return switch (err) {
                error.OutOfMemory => error.OutOfMemory,
                error.Canceled => error.Canceled,
                else => error.ParentFailed,
            };
            if (!got.full) return error.BodyTooLong;
            return .{ .status = head.status, .fields = head.fields, .body = got.data, .req_time = req_time, .resp_time = resp_time, .conn_uses = conn_uses };
        },
    }
}

/// `otherwise`, unless the connection failed because the task was
/// canceled.
fn failure(link: Link, otherwise: (Error || error{NoResponse})) (Error || error{NoResponse}) {
    return if (link.canceled()) error.Canceled else otherwise;
}

/// A connection to a parent (or its proxy): std's for plain HTTP,
/// burrow's own for TLS.
const Link = union(enum) {
    plain: *std.http.Client.Connection,
    tls: *TlsLink,

    fn writer(l: Link) *Io.Writer {
        return switch (l) {
            .plain => |c| c.writer(),
            .tls => |t| &t.conn.writer,
        };
    }

    fn reader(l: Link) *Io.Reader {
        return switch (l) {
            .plain => |c| c.reader(),
            .tls => |t| &t.conn.reader,
        };
    }

    fn flush(l: Link) Io.Writer.Error!void {
        return switch (l) {
            .plain => |c| c.flush(),
            .tls => |t| t.conn.writer.flush(),
        };
    }

    fn stream(l: Link) Io.net.Stream {
        return switch (l) {
            .plain => |c| c.stream_reader.stream,
            .tls => |t| t.stream,
        };
    }

    /// Whether it failed because the task was canceled.
    fn canceled(l: Link) bool {
        switch (l) {
            .plain => |c| {
                if (c.stream_reader.err) |e| if (e == error.Canceled) return true;
                if (c.stream_writer.err) |e| if (e == error.Canceled) return true;
                return false;
            },
            .tls => |t| return t.canceled(),
        }
    }
};

/// A TLS connection to an https parent, direct or through a proxy's
/// CONNECT tunnel; OpenSSL over the socket (`tls.Conn`). Lives at a fixed
/// address, from the pool's allocator.
const TlsLink = struct {
    stream: Io.net.Stream,
    sock_reader: Io.net.Stream.Reader,
    sock_writer: Io.net.Stream.Writer,
    conn: tls.Conn,
    /// `conn` was set up (and must be freed).
    ready: bool = false,
    /// What it connects to: the proxy's name ("" for none), the parent.
    proxy: []const u8 = "",
    host: []const u8 = "",
    port: u16,
    key_buf: [512]u8 = undefined,
    released_ms: i64 = 0,
    /// The exchanges it has carried.
    uses: u32 = 0,
    node: std.DoublyLinkedList.Node = .{},
    // A TLS record whole; the response head; the request head.
    sock_rbuf: [17 * 1024]u8 = undefined,
    sock_wbuf: [17 * 1024]u8 = undefined,
    rbuf: [64 * 1024]u8 = undefined,
    wbuf: [4096]u8 = undefined,

    fn canceled(t: *const TlsLink) bool {
        if (t.sock_reader.err) |e| if (e == error.Canceled) return true;
        if (t.sock_writer.err) |e| if (e == error.Canceled) return true;
        return false;
    }

    /// CONNECT host:port (RFC 9110 §9.3.6): a 2xx opens the tunnel, and
    /// what follows its head is the parent's.
    fn tunnel(t: *TlsLink, proxy: *const Proxy) Error!void {
        const w = &t.sock_writer.interface;
        const r = &t.sock_reader.interface;
        (blk: {
            w.print("CONNECT {s}:{d} HTTP/1.1\r\nHost: {s}:{d}\r\n", .{ t.host, t.port, t.host, t.port }) catch |e| break :blk e;
            if (proxy.authorization) |a| w.print("Proxy-Authorization: {s}\r\n", .{a}) catch |e| break :blk e;
            w.writeAll("\r\n") catch |e| break :blk e;
            w.flush() catch |e| break :blk e;
        }) catch return if (t.canceled()) error.Canceled else error.ConnectFailed;
        var status: u16 = 0;
        var first = true;
        while (true) {
            const line = r.takeDelimiterInclusive('\n') catch return if (t.canceled()) error.Canceled else error.ConnectFailed;
            if (first) {
                first = false;
                // HTTP/1.x NNN reason
                if (line.len < 12 or !std.mem.startsWith(u8, line, "HTTP/1.")) return error.ConnectFailed;
                status = std.fmt.parseInt(u16, line[9..12], 10) catch return error.ConnectFailed;
                continue;
            }
            if (std.mem.eql(u8, line, "\r\n") or std.mem.eql(u8, line, "\n")) break;
        }
        if (status / 100 == 2) return;
        if (status == 407) return error.ProxyAuthRequired;
        std.debug.print("burrow: proxy {s} refused CONNECT {s}:{d}: {d}\n", .{ proxy.name, t.host, t.port, status });
        return error.ConnectFailed;
    }
};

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
/// Through a proxy, the target is in absolute form (RFC 9112 §3.2.2), Host
/// is its authority (§3.2) whatever `host_field` says, and the proxy's
/// credentials follow.
fn writeHead(w: *Io.Writer, method: []const u8, t: Target, port: u16, protocol: std.http.Client.Protocol, host_field: ?[]const u8, fields: []const Field, body: ?[]const u8, proxy: ?*const Proxy) !void {
    const slash = if (t.path[0] == '?') "/" else "";
    try w.print("{s} ", .{method});
    if (proxy != null) {
        try w.writeAll("http://");
        try writeAuthority(w, t, port, protocol);
    }
    try w.print("{s}{s} HTTP/1.1\r\n", .{ slash, t.path });
    if (host_field != null and proxy == null) {
        try w.print("Host: {s}\r\n", .{host_field.?});
    } else try writeHost(w, t, port, protocol);
    if (proxy) |p| if (p.authorization) |a| try w.print("Proxy-Authorization: {s}\r\n", .{a});
    for (fields) |f| {
        if (std.ascii.eqlIgnoreCase(f.name, "Host") or std.ascii.eqlIgnoreCase(f.name, "Content-Length") or http.isHopByHop(f.name)) continue;
        // The client's connection options (RFC 9110 §7.6.1).
        if (http.listedInConnection(fields, f.name)) continue;
        if (std.mem.indexOfAny(u8, f.name, "\r\n:") != null or std.mem.indexOfAny(u8, f.value, "\r\n") != null) continue;
        try w.print("{s}: {s}\r\n", .{ f.name, f.value });
    }
    if (body) |b| try w.print("Content-Length: {d}\r\n", .{b.len});
    try w.writeAll("\r\n");
}

/// Host: the parent's FQDN, with the port when it is not the default.
fn writeHost(w: *Io.Writer, t: Target, port: u16, protocol: std.http.Client.Protocol) !void {
    try w.writeAll("Host: ");
    try writeAuthority(w, t, port, protocol);
    try w.writeAll("\r\n");
}

fn writeAuthority(w: *Io.Writer, t: Target, port: u16, protocol: std.http.Client.Protocol) !void {
    const bracket = std.mem.indexOfScalar(u8, t.host, ':') != null;
    if (bracket) try w.writeByte('[');
    try w.writeAll(t.host);
    if (bracket) try w.writeByte(']');
    if (port != defaultPort(protocol)) try w.print(":{d}", .{port});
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
    // RFC 9112 §4: three digits; RFC 9110 §15: 100 to 599, any other
    // invalid.
    for (status_line[9..12]) |c| if (!std.ascii.isDigit(c)) return error.BadResponse;
    const status = std.fmt.parseInt(u16, status_line[9..12], 10) catch return error.BadResponse;
    if (status < 100 or status > 599) return error.BadResponse;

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
    // The parent's connection options go no further than burrow: not to
    // clients, not into the cache (RFC 9110 §7.6.1).
    var kept: std.ArrayList(Field) = try .initCapacity(arena, fields.items.len);
    for (fields.items) |f| {
        if (!http.listedInConnection(fields.items, f.name)) kept.appendAssumeCapacity(f);
    }
    h.fields = kept.items;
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

test "parse head drops the fields Connection names (RFC 9110 §7.6.1)" {
    var a: std.heap.ArenaAllocator = .init(std.testing.allocator);
    defer a.deinit();
    const h = try parseHead(a.allocator(), "HTTP/1.1 200 OK\r\nA: 1\r\nConnection: a, Keep-Alive\r\nKeep-Alive: timeout=5\r\nB: 2\r\nconnection: b\r\nC: 3\r\nContent-Length: 0\r\n\r\n");
    try std.testing.expect(!http.has(h.fields, "A") and !http.has(h.fields, "B"));
    try std.testing.expect(http.has(h.fields, "C"));
    try std.testing.expect(h.keep_alive);
}

test "a request's connection options are not sent on" {
    var buf: [512]u8 = undefined;
    var w: Io.Writer = .fixed(&buf);
    const t = splitUri("http://p.example/x").?;
    try writeHead(&w, "GET", t, 80, .plain, null, &.{
        .{ .name = "Connection", .value = "X-Hop" },
        .{ .name = "X-Hop", .value = "1" },
        .{ .name = "X-Kept", .value = "2" },
    }, null, null);
    const out = w.buffered();
    try std.testing.expect(std.mem.indexOf(u8, out, "X-Hop") == null);
    try std.testing.expect(std.mem.indexOf(u8, out, "X-Kept: 2\r\n") != null);
}

test "parse head takes a status of three digits, 100 to 599 (RFC 9112 §4, RFC 9110 §15)" {
    var a: std.heap.ArenaAllocator = .init(std.testing.allocator);
    defer a.deinit();
    for ([_][]const u8{ "100", "200", "599" }) |code| {
        const h = try parseHead(a.allocator(), try std.mem.concat(a.allocator(), u8, &.{ "HTTP/1.1 ", code, " X\r\nContent-Length: 0\r\n\r\n" }));
        try std.testing.expectEqual(try std.fmt.parseInt(u16, code, 10), h.status);
    }
    for ([_][]const u8{ "000", "099", "600", "999", "+99", "2 0", "20x" }) |code| {
        const bytes = try std.mem.concat(a.allocator(), u8, &.{ "HTTP/1.1 ", code, " X\r\nContent-Length: 0\r\n\r\n" });
        try std.testing.expectError(error.BadResponse, parseHead(a.allocator(), bytes));
    }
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

/// Accepts one connection on `listener`, reads a request head, and sends
/// `reply`, then closes the connection.
fn replyOnce(io: Io, listener: *Io.net.Server, reply: []const u8) void {
    const conn = listener.accept(io) catch return;
    defer conn.close(io);
    var rbuf: [4096]u8 = undefined;
    var r = conn.reader(io, &rbuf);
    while (true) {
        const line = r.interface.takeDelimiterInclusive('\n') catch return;
        if (std.mem.eql(u8, line, "\r\n")) break;
    }
    var wbuf: [256]u8 = undefined;
    var w = conn.writer(io, &wbuf);
    w.interface.writeAll(reply) catch return;
    w.interface.flush() catch return;
}

/// As replyOnce, keeping the request head in `head`.
fn captureOnce(io: Io, listener: *Io.net.Server, reply: []const u8, head: *std.ArrayList(u8)) void {
    const conn = listener.accept(io) catch return;
    defer conn.close(io);
    var rbuf: [4096]u8 = undefined;
    var r = conn.reader(io, &rbuf);
    while (true) {
        const line = r.interface.takeDelimiterInclusive('\n') catch return;
        head.appendSlice(std.testing.allocator, line) catch return;
        if (std.mem.eql(u8, line, "\r\n")) break;
    }
    var wbuf: [256]u8 = undefined;
    var w = conn.writer(io, &wbuf);
    w.interface.writeAll(reply) catch return;
    w.interface.flush() catch return;
}

test "through a proxy, the target is in absolute form with the proxy's credentials" {
    const io = std.testing.io;
    const addr: Io.net.IpAddress = .{ .ip4 = .loopback(0) };
    var listener = try addr.listen(io, .{});
    defer listener.deinit(io);
    var head: std.ArrayList(u8) = .empty;
    defer head.deinit(std.testing.allocator);
    var server = try io.concurrent(captureOnce, .{ io, &listener, "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok", &head });
    var client: std.http.Client = .{ .allocator = std.testing.allocator, .io = io };
    defer client.deinit();
    var pool: Pool = .{ .client = &client, .gpa = std.testing.allocator };
    defer pool.deinit();
    var arena: std.heap.ArenaAllocator = .init(std.testing.allocator);
    defer arena.deinit();
    var proxy = try Proxy.parse(arena.allocator(), "http://user:pw@127.0.0.1");
    proxy.port = listener.socket.address.getPort();
    const fields = [_]Field{
        .{ .name = "Proxy-Authorization", .value = "Basic client" },
        .{ .name = "X-A", .value = "1" },
    };
    const resp = try request(&pool, arena.allocator(), "GET", "http://parent.example:8080/a/b?q=1", &fields, null, .{ .proxy = &proxy, .host_field = "ignored.example" });
    server.await(io);
    try std.testing.expectEqualStrings("ok", resp.body);
    try std.testing.expectEqualStrings(
        "GET http://parent.example:8080/a/b?q=1 HTTP/1.1\r\n" ++
            "Host: parent.example:8080\r\n" ++
            "Proxy-Authorization: Basic dXNlcjpwdw==\r\n" ++
            "X-A: 1\r\n\r\n",
        head.items,
    );
}

test "a 407 from the proxy fails the request" {
    const io = std.testing.io;
    const addr: Io.net.IpAddress = .{ .ip4 = .loopback(0) };
    var listener = try addr.listen(io, .{});
    defer listener.deinit(io);
    var server = try io.concurrent(replyOnce, .{ io, &listener, "HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic\r\nContent-Length: 0\r\n\r\n" });
    defer server.cancel(io);
    var client: std.http.Client = .{ .allocator = std.testing.allocator, .io = io };
    defer client.deinit();
    var pool: Pool = .{ .client = &client, .gpa = std.testing.allocator };
    defer pool.deinit();
    var arena: std.heap.ArenaAllocator = .init(std.testing.allocator);
    defer arena.deinit();
    const proxy: Proxy = .{ .host = "127.0.0.1", .port = listener.socket.address.getPort() };
    try std.testing.expectError(error.ProxyAuthRequired, request(&pool, arena.allocator(), "GET", "http://parent.example/", &.{}, null, .{ .proxy = &proxy }));
}

test "an https parent through a proxy is asked with CONNECT, and a 407 fails it" {
    const io = std.testing.io;
    try tls.init();
    var tdiag: tls.Diagnostic = .{};
    var tc = try tls.Client.init(null, &tdiag);
    defer tc.deinit();
    const addr: Io.net.IpAddress = .{ .ip4 = .loopback(0) };
    var listener = try addr.listen(io, .{});
    defer listener.deinit(io);
    var head: std.ArrayList(u8) = .empty;
    defer head.deinit(std.testing.allocator);
    var server = try io.concurrent(captureOnce, .{ io, &listener, "HTTP/1.1 407 Proxy Authentication Required\r\nContent-Length: 0\r\n\r\n", &head });
    var client: std.http.Client = .{ .allocator = std.testing.allocator, .io = io };
    defer client.deinit();
    var pool: Pool = .{ .client = &client, .gpa = std.testing.allocator, .tls_client = &tc };
    defer pool.deinit();
    var arena: std.heap.ArenaAllocator = .init(std.testing.allocator);
    defer arena.deinit();
    var proxy = try Proxy.parse(arena.allocator(), "http://user:pw@127.0.0.1");
    proxy.port = listener.socket.address.getPort();
    try std.testing.expectError(error.ProxyAuthRequired, request(&pool, arena.allocator(), "GET", "https://parent.example/a", &.{.{ .name = "X-A", .value = "1" }}, null, .{ .proxy = &proxy }));
    server.await(io);
    // Only the CONNECT: no request, and the port though it is the default.
    try std.testing.expectEqualStrings(
        "CONNECT parent.example:443 HTTP/1.1\r\n" ++
            "Host: parent.example:443\r\n" ++
            "Proxy-Authorization: Basic dXNlcjpwdw==\r\n\r\n",
        head.items,
    );
}

test "an https parent fails without TLS set up for parents" {
    var client: std.http.Client = .{ .allocator = std.testing.allocator, .io = std.testing.io };
    defer client.deinit();
    var pool: Pool = .{ .client = &client, .gpa = std.testing.allocator };
    defer pool.deinit();
    var arena: std.heap.ArenaAllocator = .init(std.testing.allocator);
    defer arena.deinit();
    try std.testing.expectError(error.UnsupportedUriScheme, request(&pool, arena.allocator(), "GET", "https://parent.example/", &.{}, null, .{}));
}

test "Proxy.parse" {
    var arena: std.heap.ArenaAllocator = .init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const p = try Proxy.parse(a, "HTTP://10.0.0.1:3128/");
    try std.testing.expectEqualStrings("10.0.0.1", p.host);
    try std.testing.expectEqualStrings("10.0.0.1:3128", p.name);
    try std.testing.expectError(error.ProxyUrlInvalid, Proxy.parse(a, "http://[::1]:3128"));
    try std.testing.expectEqual(@as(?[]const u8, null), p.authorization);
    try std.testing.expectEqual(@as(u16, 80), (try Proxy.parse(a, "http://proxy")).port);
    try std.testing.expectEqualStrings("Basic dTo=", (try Proxy.parse(a, "http://u@proxy")).authorization.?);
    try std.testing.expectError(error.ProxyUrlInvalid, Proxy.parse(a, "http://u:%zz@proxy"));
    try std.testing.expectError(error.ProxyUrlInvalid, Proxy.parse(a, "http://proxy:0"));
    try std.testing.expectError(error.ProxyUrlInvalid, Proxy.parse(a, "http://proxy?x"));
    try std.testing.expectError(error.ProxySchemeUnsupported, Proxy.parse(a, "https://proxy"));
}

/// Accepts one connection on `listener` and answers `n` requests on it,
/// each with `reply`.
fn replyKeptOpen(io: Io, listener: *Io.net.Server, reply: []const u8, n: usize) void {
    const conn = listener.accept(io) catch return;
    defer conn.close(io);
    var rbuf: [4096]u8 = undefined;
    var r = conn.reader(io, &rbuf);
    var wbuf: [256]u8 = undefined;
    var w = conn.writer(io, &wbuf);
    for (0..n) |_| {
        while (true) {
            const line = r.interface.takeDelimiterInclusive('\n') catch return;
            if (std.mem.eql(u8, line, "\r\n")) break;
        }
        w.interface.writeAll(reply) catch return;
        w.interface.flush() catch return;
    }
}

test "a response says how many exchanges its connection carried before it" {
    const io = std.testing.io;
    const addr: Io.net.IpAddress = .{ .ip4 = .loopback(0) };
    var listener = try addr.listen(io, .{});
    defer listener.deinit(io);
    var server = try io.concurrent(replyKeptOpen, .{ io, &listener, "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok", 3 });
    defer server.cancel(io);
    var client: std.http.Client = .{ .allocator = std.testing.allocator, .io = io };
    defer client.deinit();
    var pool: Pool = .{ .client = &client, .gpa = std.testing.allocator };
    defer pool.deinit();
    var arena: std.heap.ArenaAllocator = .init(std.testing.allocator);
    defer arena.deinit();
    var buf: [64]u8 = undefined;
    const uri = try std.fmt.bufPrint(&buf, "http://127.0.0.1:{d}/", .{listener.socket.address.getPort()});
    for (0..3) |i| {
        const resp = try request(&pool, arena.allocator(), "GET", uri, &.{}, null, .{});
        try std.testing.expectEqualStrings("ok", resp.body);
        try std.testing.expectEqual(@as(u32, @intCast(i)), resp.conn_uses);
    }
}

test "before_send sees the connection's count, and its failure sends nothing" {
    const io = std.testing.io;
    const addr: Io.net.IpAddress = .{ .ip4 = .loopback(0) };
    var listener = try addr.listen(io, .{});
    defer listener.deinit(io);
    var server = try io.concurrent(replyKeptOpen, .{ io, &listener, "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok", 3 });
    defer server.cancel(io);
    var client: std.http.Client = .{ .allocator = std.testing.allocator, .io = io };
    defer client.deinit();
    var pool: Pool = .{ .client = &client, .gpa = std.testing.allocator };
    defer pool.deinit();
    var arena: std.heap.ArenaAllocator = .init(std.testing.allocator);
    defer arena.deinit();
    var buf: [64]u8 = undefined;
    const uri = try std.fmt.bufPrint(&buf, "http://127.0.0.1:{d}/", .{listener.socket.address.getPort()});

    const Seen = struct {
        uses: [3]?u32 = @splat(null),
        n: usize = 0,
        fail: bool = false,

        fn edit(ctx: *anyopaque, conn_uses: u32) error{SendRulesFailed}!BeforeSend.Edited {
            const seen: *@This() = @ptrCast(@alignCast(ctx));
            seen.uses[seen.n] = conn_uses;
            seen.n += 1;
            if (seen.fail) return error.SendRulesFailed;
            return .{ .fields = &.{}, .host_field = null };
        }
    };
    var seen: Seen = .{};
    const before_send: BeforeSend = .{ .ctx = &seen, .edit = Seen.edit };
    const opts: Options = .{ .before_send = &before_send };
    for (0..2) |_| _ = try request(&pool, arena.allocator(), "GET", uri, &.{}, null, opts);
    seen.fail = true;
    try std.testing.expectError(error.SendRulesFailed, request(&pool, arena.allocator(), "GET", uri, &.{}, null, opts));
    try std.testing.expectEqual([3]?u32{ 0, 1, 2 }, seen.uses);
}

test "a body shorter than its Content-Length fails (RFC 9112 §8)" {
    const io = std.testing.io;
    const addr: Io.net.IpAddress = .{ .ip4 = .loopback(0) };
    var listener = try addr.listen(io, .{});
    defer listener.deinit(io);
    var server = try io.concurrent(replyOnce, .{ io, &listener, "HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\nabc" });
    defer server.cancel(io);
    var client: std.http.Client = .{ .allocator = std.testing.allocator, .io = io };
    defer client.deinit();
    var pool: Pool = .{ .client = &client, .gpa = std.testing.allocator };
    defer pool.deinit();
    var arena: std.heap.ArenaAllocator = .init(std.testing.allocator);
    defer arena.deinit();
    var buf: [64]u8 = undefined;
    const uri = try std.fmt.bufPrint(&buf, "http://127.0.0.1:{d}/", .{listener.socket.address.getPort()});
    try std.testing.expectError(error.ParentFailed, request(&pool, arena.allocator(), "GET", uri, &.{}, null, .{}));
}

test "an open body read up to a limit says whether there is more" {
    const io = std.testing.io;
    const addr: Io.net.IpAddress = .{ .ip4 = .loopback(0) };
    var listener = try addr.listen(io, .{});
    defer listener.deinit(io);
    var server = try io.concurrent(replyOnce, .{ io, &listener, "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n" });
    defer server.cancel(io);
    var client: std.http.Client = .{ .allocator = std.testing.allocator, .io = io };
    defer client.deinit();
    var pool: Pool = .{ .client = &client, .gpa = std.testing.allocator };
    defer pool.deinit();
    var arena: std.heap.ArenaAllocator = .init(std.testing.allocator);
    defer arena.deinit();
    var buf: [64]u8 = undefined;
    const uri = try std.fmt.bufPrint(&buf, "http://127.0.0.1:{d}/", .{listener.socket.address.getPort()});
    var body: Body = undefined;
    const resp = try open(&pool, arena.allocator(), "GET", uri, &.{}, null, .{}, &body);
    const b = resp.stream.?;
    defer b.close();
    try std.testing.expectEqual(@as(?u64, null), b.content_length);
    const first = try b.readUpTo(arena.allocator(), 7);
    try std.testing.expect(!first.full);
    try std.testing.expectEqualStrings("hello w", first.data);
    var rest: [16]u8 = undefined;
    var n: usize = 0;
    while (true) {
        const k = try b.read(rest[n..]);
        if (k == 0) break;
        n += k;
    }
    try std.testing.expectEqualStrings("orld", rest[0..n]);
    try std.testing.expect(b.complete);
}
