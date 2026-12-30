//! Requests to parents (origins or mid-tier caches) over HTTP/1.1 or
//! HTTP/2 (`Protocol`).
//!
//! HTTP/1.1: connections and the connection pool come from
//! `std.http.Client` (TLS is burrow's own), but the exchange itself is
//! done here: the std client refuses responses
//! whose Content-Encoding it cannot decode (br, for one), and a proxy must
//! pass any encoding through untouched. `request` reads the body whole
//! into memory; `open` returns at the response head, with the body left
//! to read (`Body`).
//!
//! HTTP/2: a connection per parent for each io_uring thread (`H2Link`,
//! src/h2/client.zig; on std's threads, as many shared ones, taken in
//! turn), carrying that thread's requests to it, each on a stream of its
//! own; made by the first request that needs it, while the others wait.
//! A keeper task per connection closes it once idle, or once the parent
//! stops answering PING.

const std = @import("std");
const storm = @import("storm.zig");
const cast = @import("cast").cast;
const Io = std.Io;
const http = @import("http.zig");
const chunked = @import("chunked.zig");
const watchdog = @import("watchdog.zig");
const tls = @import("tls.zig");
const h2 = @import("h2/client.zig");
const frame = @import("h2/frame.zig");
const io_uring = @import("io_backend.zig").Uring;
const Field = http.Field;

/// HTTP/1.1 or HTTP/2 to a parent (a `to`'s `protocol`).
pub const Protocol = enum {
    /// https: ALPN offers HTTP/2 and HTTP/1.1, and the parent chooses
    /// (RFC 7301); http: HTTP/1.1.
    auto,
    http1,
    /// https: ALPN offers HTTP/2 alone; http: HTTP/2 by prior knowledge
    /// (RFC 9113 §3.3). A parent that does not speak it fails the request
    /// with `error.ProtocolMismatch`, before anything is sent.
    http2,
};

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
        h2: H2,
    };

    /// An HTTP/2 body: a stream on a shared connection, framed by its
    /// END_STREAM (and checked against its content-length).
    pub const H2 = struct {
        link: *H2Link,
        stream: *h2.Stream,

        fn read(h: *H2, b: *Body, dest: []u8) Error!usize {
            const n = h.stream.read(dest) catch |err| return switch (err) {
                error.Canceled => error.Canceled,
                error.Timeout => error.Timeout,
                error.OutOfMemory => error.OutOfMemory,
                else => error.ParentFailed,
            };
            if (n == 0) b.complete = true;
            b.received += n;
            return n;
        }

        /// The stream ends (reset, if not read to its end); the
        /// connection stays for the others.
        fn release(h: *H2) void {
            h.stream.close();
            h.link.release();
        }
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
            // Not the socket: the connection is the other streams' too.
            .h2 => |*h| .initWake(wd.io, .{ .context = h.stream, .call = h2.Stream.wake }),
        };
        b.wd = wd;
        b.read_timeout_ms = ms;
        wd.register(&b.deadline.?);
        switch (b.via) {
            .h1 => {},
            .h2 => |*h| h.stream.watchWith(&b.deadline.?),
        }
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
            .h2 => |*h| h.read(b, dest),
        };
    }

    /// Reads the rest of the body into `arena`, up to `max` bytes. `full`
    /// is false when the body goes on past `max`: what was read is
    /// returned, and the rest is still to read.
    pub fn readUpTo(b: *Body, arena: std.mem.Allocator, max: usize) Error!UpTo {
        return readAll(b, b.content_length, arena, max);
    }

    pub const UpTo = struct { data: []u8, full: bool };

    /// `readUpTo` of any `source` with this `read` and `ended`, of
    /// `length` bytes if known.
    pub fn readAll(source: anytype, length: ?u64, arena: std.mem.Allocator, max: usize) Error!UpTo {
        var out: std.ArrayList(u8) = .empty;
        if (length) |n| if (n <= max) try out.ensureTotalCapacity(arena, @intCast(n));
        while (true) {
            // Past the limit only if there is more.
            if (max <= out.items.len) return .{ .data = out.items, .full = source.ended() };
            try out.ensureUnusedCapacity(arena, @min(64 * 1024, max - out.items.len));
            const room = out.unusedCapacitySlice();
            const n = try source.read(room[0..@min(room.len, max - out.items.len)]);
            if (n == 0) return .{ .data = out.items, .full = true };
            out.items.len += n;
        }
    }

    pub fn ended(b: *const Body) bool {
        return b.complete;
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
            .h2 => |*h| h.release(),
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
    /// For https parents; without it, an https parent fails. Under `mutex`,
    /// a reference of the pool's own (`setTls`).
    tls_client: ?tls.Client = null,
    /// Changes with what `tls_client` trusts or shows: a connection made
    /// before takes no more requests.
    tls_turn: std.atomic.Value(u32) = .init(0),
    /// Idle TLS connections, oldest first; at most the std pool's
    /// `free_size` of them.
    tls_idle: std.DoublyLinkedList = .{},
    tls_idle_len: usize = 0,
    /// HTTP/2: the connections, a shard for each io_uring thread (by its
    /// `io_uring.threadIndex`), so a thread's requests go on its own
    /// connections; elsewhere, shards in turn. The first `h2_shard_count`
    /// are used.
    h2_shards: [max_h2_shards]H2Shard = @splat(.{}),
    h2_shard_count: u32 = 1,
    /// The next shard, off io_uring.
    h2_turn: std.atomic.Value(u32) = .init(0),
    /// Parents (by `acquireH2`'s key) that chose HTTP/1.1 when ALPN
    /// offered both (`.auto`), until when (awake ms): `.auto` requests go
    /// HTTP/1.1 at once, on any thread, reusing their connections; after,
    /// the next asks again. Under `mutex`.
    h2_http1: std.StringHashMapUnmanaged(i64) = .empty,
    /// The HTTP/2 connections' readers and keepers.
    h2_tasks: Io.Group = .init,
    h2_options: h2.Options = .{},
    /// `h2_options.control_frames_per_second` for new connections: a reload
    /// may change it.
    h2_control_frames: std.atomic.Value(u32) = .init(100),
    /// Connections ended for control frames without end.
    h2_floods: std.atomic.Value(u64) = .init(0),
    /// The most a response head may take over HTTP/1.1; over HTTP/2 it is
    /// `h2_options.max_header_list_size`.
    max_response_head: usize = max_head,
    /// How often a keeper looks at its connection.
    h2_tick_ms: u32 = 1000,
    /// Nothing heard from the parent for this long: a PING asks.
    h2_ping_after_ms: u32 = 10_000,
    /// A PING unanswered for this long: the parent is gone, and the
    /// connection is closed (its streams fail, retried as the method
    /// allows).
    h2_ping_timeout_ms: u32 = 5_000,
    /// For the HTTP/2 connections' write deadlines; none without it.
    watchdog: ?*watchdog.Watchdog = null,

    pub const max_h2_shards = 64;

    /// The shard count for `threads` threads.
    pub fn h2Shards(threads: usize) u32 {
        return @intCast(std.math.clamp(threads, 1, max_h2_shards));
    }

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

    /// Has new connections to https parents made with `c`. If it is not
    /// what they were made with, those there are finish what they carry
    /// and are then closed.
    pub fn setTls(p: *Pool, c: *const tls.Client) void {
        const io = p.client.io;
        const new = c.retain();
        p.mutex.lockUncancelable(io);
        const old = p.tls_client;
        p.tls_client = new;
        var idle: std.DoublyLinkedList = .{};
        if (old) |o| if (!std.mem.eql(u8, &o.id, &new.id)) {
            _ = p.tls_turn.fetchAdd(1, .monotonic);
            std.mem.swap(std.DoublyLinkedList, &idle, &p.tls_idle);
            p.tls_idle_len = 0;
        };
        p.mutex.unlock(io);
        if (old) |o| o.deinit();
        while (idle.popFirst()) |node| {
            const t: *TlsLink = @fieldParentPtr("node", node);
            // Closed at once, as in `sweep`: a parent that reads nothing
            // must not hold up a reload.
            t.conn.failed = true;
            p.destroyTls(t);
        }
    }

    pub fn deinit(p: *Pool) void {
        const io = p.client.io;
        defer if (p.tls_client) |c| c.deinit();
        // The HTTP/2 connections: GOAWAY, then closed; their readers and
        // keepers end, and with them the connections.
        for (&p.h2_shards) |*sh| {
            sh.mutex.lockUncancelable(io);
            defer sh.mutex.unlock(io);
            var it = sh.slots.valueIterator();
            while (it.next()) |slot| if (slot.*.conn) |l| {
                slot.*.conn = null;
                l.conn.goAway();
                l.shutdown();
                l.release();
            };
        }
        p.h2_tasks.cancel(io);
        for (&p.h2_shards) |*sh| {
            var it = sh.slots.iterator();
            while (it.next()) |e| {
                p.gpa.free(e.key_ptr.*);
                p.gpa.destroy(e.value_ptr.*);
            }
            sh.slots.deinit(p.gpa);
        }
        var h1 = p.h2_http1.keyIterator();
        while (h1.next()) |k| p.gpa.free(k.*);
        p.h2_http1.deinit(p.gpa);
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
        const proxy_name = if (proxy) |x| x.name else "";
        while (p.takeIdleTls(proxy_name, host, port)) |t| {
            if (p.usableTls(t)) return t;
            p.destroyTls(t);
        }
        return p.newTls(host, port, proxy, &.{});
    }

    /// A new TLS connection to `host:port`, through `proxy`'s tunnel if
    /// any, ALPN offering `offer`. The parent refusing all of it is
    /// `error.ProtocolMismatch`.
    fn newTls(p: *Pool, host: []const u8, port: u16, proxy: ?*const Proxy, offer: []const tls.Protocol) Error!*TlsLink {
        const io = p.client.io;
        const client, const turn = with: {
            p.mutex.lockUncancelable(io);
            defer p.mutex.unlock(io);
            const c = if (p.tls_client) |*c| c.retain() else return error.UnsupportedUriScheme;
            break :with .{ c, p.tls_turn.load(.monotonic) };
        };
        defer client.deinit();
        const proxy_name = if (proxy) |x| x.name else "";
        const hn = Io.net.HostName.init(if (proxy) |x| x.host else host) catch return error.BadUri;
        const stream = hn.connect(io, if (proxy) |x| x.port else port, .{ .mode = .stream }) catch |err| return switch (err) {
            error.Canceled => error.Canceled,
            else => error.ConnectFailed,
        };
        const t = p.gpa.create(TlsLink) catch {
            stream.close(io);
            return error.OutOfMemory;
        };
        noDelay(stream);
        t.* = .{ .stream = stream, .sock_reader = undefined, .sock_writer = undefined, .conn = undefined, .port = port, .turn = turn };
        t.sock_reader = stream.reader(io, &t.sock_rbuf);
        t.sock_writer = stream.writer(io, &t.sock_wbuf);
        errdefer p.destroyTls(t);
        if (proxy_name.len + host.len > t.key_buf.len) return error.BadUri;
        @memcpy(t.key_buf[0..proxy_name.len], proxy_name);
        @memcpy(t.key_buf[proxy_name.len..][0..host.len], host);
        t.proxy = t.key_buf[0..proxy_name.len];
        t.host = t.key_buf[proxy_name.len..][0..host.len];
        if (proxy) |x| try t.tunnel(x);
        t.conn.initClient(&client, host, offer, &t.sock_reader.interface, &t.sock_writer.interface, &t.rbuf, &t.wbuf) catch |err| return switch (err) {
            error.OutOfMemory => error.OutOfMemory,
            error.InvalidServerName => error.BadUri,
        };
        t.ready = true;
        var why: []const u8 = "";
        t.conn.connect(&why) catch |err| {
            if (t.canceled()) return error.Canceled;
            storm.print("burrow: TLS with parent {s}:{d}: {s}\n", .{ host, port, why });
            return switch (err) {
                error.NoApplicationProtocol => error.ProtocolMismatch,
                error.Handshake => error.TlsFailed,
            };
        };
        return t;
    }

    /// The HTTP/2 connection for `host:port` (through `proxy`'s tunnel,
    /// if any), held for the caller: the slot's, or one made now, while
    /// other requests for it wait. Asked by ALPN (`.auto`), the parent may
    /// choose HTTP/1.1 instead.
    fn acquireH2(p: *Pool, protocol: std.http.Client.Protocol, host: []const u8, port: u16, proxy: ?*const Proxy, want: Protocol) Error!H2Choice {
        const io = p.client.io;
        const proxy_name = if (proxy) |x| x.name else "";
        var key_buf: [600]u8 = undefined;
        const key = std.fmt.bufPrint(&key_buf, "{s} {s} {d} {s}", .{ @tagName(protocol), host, port, proxy_name }) catch return error.BadUri;
        // This thread's shard (read once: a fiber stays on its thread, so
        // its connection's reader is there too); off io_uring, in turn.
        const n = @min(p.h2_shard_count, max_h2_shards);
        const sh = &p.h2_shards[if (io_uring.threadIndex()) |t| t % n else p.h2_turn.fetchAdd(1, .monotonic) % n];
        var slot: *H2Slot = undefined;
        {
            sh.mutex.lockUncancelable(io);
            defer sh.mutex.unlock(io);
            const gop = try sh.slots.getOrPut(p.gpa, key);
            if (!gop.found_existing) {
                gop.key_ptr.* = p.gpa.dupe(u8, key) catch |err| {
                    sh.slots.removeByPtr(gop.key_ptr);
                    return err;
                };
                gop.value_ptr.* = p.gpa.create(H2Slot) catch |err| {
                    p.gpa.free(gop.key_ptr.*);
                    sh.slots.removeByPtr(gop.key_ptr);
                    return err;
                };
                gop.value_ptr.*.* = .{ .key = gop.key_ptr.* };
            }
            slot = gop.value_ptr.*;
            while (true) {
                if (slot.conn) |l| {
                    if (l.current() and l.conn.usable()) {
                        l.retain();
                        return .{ .h2 = l };
                    }
                    // Its open streams finish; no new ones.
                    slot.conn = null;
                    l.release();
                }
                if (want == .auto) if (p.http1Until(key)) |until| {
                    // Still HTTP/1.1, or being asked again: no wait.
                    if (nowMs(io) < until or slot.connecting) return .{ .h1 = null };
                };
                if (!slot.connecting) break;
                sh.cond.wait(io, &sh.mutex) catch return error.Canceled;
            }
            slot.connecting = true;
        }
        defer {
            sh.mutex.lockUncancelable(io);
            slot.connecting = false;
            sh.cond.broadcast(io);
            sh.mutex.unlock(io);
        }

        const l = try p.gpa.create(H2Link);
        switch (protocol) {
            .tls => {
                const offer: []const tls.Protocol = if (want == .http2) &.{.h2} else &.{ .h2, .http1_1 };
                const t = p.newTls(host, port, proxy, offer) catch |err| {
                    p.gpa.destroy(l);
                    return err;
                };
                if (t.conn.chosen() != .h2) {
                    p.gpa.destroy(l);
                    if (want == .http2) {
                        storm.print("burrow: parent {s}:{d} does not offer HTTP/2 (ALPN)\n", .{ host, port });
                        p.destroyTls(t);
                        return error.ProtocolMismatch;
                    }
                    p.setHttp1(key, nowMs(io) + http1_memory_ms);
                    return .{ .h1 = t };
                }
                // One task reads while others write.
                t.conn.share(io);
                l.* = .{ .pool = p, .shard = sh, .slot = slot, .transport = .{ .tls = t }, .deadline = .init(io, t.stream) };
            },
            .plain => {
                const x = p.gpa.create(H2Link.Plain) catch |err| {
                    p.gpa.destroy(l);
                    return err;
                };
                const hn = Io.net.HostName.init(host) catch {
                    p.gpa.destroy(x);
                    p.gpa.destroy(l);
                    return error.BadUri;
                };
                x.stream = hn.connect(io, port, .{ .mode = .stream }) catch |err| {
                    p.gpa.destroy(x);
                    p.gpa.destroy(l);
                    return switch (err) {
                        error.Canceled => error.Canceled,
                        else => error.ConnectFailed,
                    };
                };
                noDelay(x.stream);
                x.reader = x.stream.reader(io, &x.rbuf);
                x.writer = x.stream.writer(io, &x.wbuf);
                l.* = .{ .pool = p, .shard = sh, .slot = slot, .transport = .{ .plain = x }, .deadline = .init(io, x.stream) };
            },
        }
        var options = p.h2_options;
        options.control_frames_per_second = p.h2_control_frames.load(.monotonic);
        options.floods = &p.h2_floods;
        if (p.watchdog) |wd| {
            wd.register(&l.deadline);
            options.write_deadline = &l.deadline;
        }
        const in, const out = switch (l.transport) {
            .plain => |x| .{ &x.reader.interface, &x.writer.interface },
            .tls => |t| .{ &t.conn.reader, &t.conn.writer },
        };
        l.conn.init(p.gpa, io, in, out, &l.payload, options) catch {
            // Not yet a connection to free.
            if (p.watchdog) |wd| wd.unregister(&l.deadline);
            switch (l.transport) {
                .plain => |x| {
                    x.stream.close(io);
                    p.gpa.destroy(x);
                },
                .tls => |t| p.destroyTls(t),
            }
            p.gpa.destroy(l);
            return error.OutOfMemory;
        };
        // From here on, `release` frees it.
        errdefer {
            l.shutdown();
            l.release();
        }
        l.conn.start() catch return error.ConnectFailed;
        l.retain();
        p.h2_tasks.concurrent(io, H2Link.readLoop, .{l}) catch {
            l.release();
            return error.ConnectFailed;
        };
        l.retain();
        p.h2_tasks.concurrent(io, H2Link.keep, .{l}) catch {
            l.release();
            return error.ConnectFailed;
        };
        // Whether the parent speaks HTTP/2: before any request is sent on
        // it, so a mismatch sends nothing.
        l.conn.awaitSettings() catch |err| switch (err) {
            error.Canceled => return error.Canceled,
            error.Closed => {
                if (l.conn.failure == .not_http2) {
                    storm.print("burrow: parent {s}:{d} does not speak HTTP/2\n", .{ host, port });
                    return error.ProtocolMismatch;
                }
                if (l.transport == .tls and l.transport.tls.conn.alert != 0) return error.TlsFailed;
                return error.ConnectFailed;
            },
        };
        p.setHttp1(key, null);
        sh.mutex.lockUncancelable(io);
        defer sh.mutex.unlock(io);
        // The slot takes the maker's reference; the caller gets its own.
        slot.conn = l;
        l.retain();
        return .{ .h2 = l };
    }

    /// Until when the parent `key` is known to choose HTTP/1.1, if it is
    /// (`h2_http1`). Under a shard's mutex or none.
    fn http1Until(p: *Pool, key: []const u8) ?i64 {
        const io = p.client.io;
        p.mutex.lockUncancelable(io);
        defer p.mutex.unlock(io);
        return p.h2_http1.get(key);
    }

    fn setHttp1(p: *Pool, key: []const u8, until: ?i64) void {
        const io = p.client.io;
        p.mutex.lockUncancelable(io);
        defer p.mutex.unlock(io);
        const t = until orelse {
            if (p.h2_http1.fetchRemove(key)) |kv| p.gpa.free(kv.key);
            return;
        };
        const gop = p.h2_http1.getOrPut(p.gpa, key) catch return;
        if (!gop.found_existing) gop.key_ptr.* = p.gpa.dupe(u8, key) catch {
            p.h2_http1.removeByPtr(gop.key_ptr);
            return;
        };
        gop.value_ptr.* = t;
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

    /// Closes the idle TLS connections to `host:port`.
    fn dropIdleTls(p: *Pool, host: []const u8, port: u16, proxy: ?*const Proxy) void {
        while (p.takeIdleTls(if (proxy) |x| x.name else "", host, port)) |t| p.destroyTls(t);
    }

    fn usableTls(p: *Pool, t: *TlsLink) bool {
        if (t.turn != p.tls_turn.load(.monotonic)) return false;
        if (p.idle_timeout_ms != 0 and nowMs(p.client.io) - t.released_ms > p.idle_timeout_ms) return false;
        if (t.conn.reader.bufferedLen() != 0) return false;
        return keptOpen(&t.sock_reader.interface, t.stream);
    }

    fn releaseTls(p: *Pool, t: *TlsLink, reusable: bool) void {
        const io = p.client.io;
        if (!reusable or t.conn.failed or t.turn != p.tls_turn.load(.monotonic)) return p.destroyTls(t);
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
            if (t.conn.refusal()) |why| storm.print("burrow: TLS with parent {s}:{d}: {s}\n", .{ t.host, t.port, why });
            t.conn.close();
            t.conn.deinit();
        }
        t.stream.close(io);
        p.gpa.destroy(t);
    }

    /// Small writes (WINDOW_UPDATE, the end of a request) go at once, not
    /// held for an ACK the parent delays (Nagle's algorithm): a window
    /// update held 40 ms stalls every stream of the connection.
    fn noDelay(stream: Io.net.Stream) void {
        const one: c_int = 1;
        std.posix.setsockopt(stream.socket.handle, std.posix.IPPROTO.TCP, std.posix.TCP.NODELAY, std.mem.asBytes(&one)) catch {};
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
        const conn = try p.client.connect(host, port, protocol);
        // A request longer than its write buffer (1 KB: a cookie does it)
        // leaves in several writes, each held for the last one's ACK.
        if (!test_nagle) noDelay(conn.stream_writer.stream);
        return conn;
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

/// Plain HTTP/1.1 connections to parents keep Nagle's algorithm
/// (BURROW_TEST_NAGLE): the control of tools/check-delay.sh.
pub var test_nagle: bool = false;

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

/// The most `Pool.max_response_head` may be: a TLS connection's buffer.
pub const max_head = 64 * 1024;

pub const Options = struct {
    /// Largest body accepted; a larger one fails the request.
    max_body: usize = 1024 * 1024 * 1024,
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
    protocol: Protocol = .auto,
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
    /// A response head longer than `parent_response_header_bytes`.
    HeadTooLong,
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
    /// The parent does not speak the protocol `protocol` asks for (or
    /// ALPN found none in common): nothing was sent.
    ProtocolMismatch,
    /// The parent refused the request without processing it (HTTP/2's
    /// REFUSED_STREAM, or a GOAWAY before it, RFC 9113 §8.7), again on
    /// each try: it may go to another parent, whatever its method.
    Unprocessed,
} || std.mem.Allocator.Error;

/// One exchange's failure: as the request's, or it may go again.
const Failure = Error || error{
    /// The connection ended before any of the response.
    NoResponse,
    /// It was to go away, before any of the request was sent (`unsent`).
    NotSent,
};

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
    const first = sel.await() catch |err| {
        sel.cancelDiscard();
        out.close();
        // This task is to end: told so once, it must not ask again.
        return err;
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
    const total_end: ?i64 = if (opts.timeout_ms != 0) start + cast(i64, opts.timeout_ms) * ns_per_ms else null;

    // Connecting.
    const connect_end: ?i64 = if (opts.connect_timeout_ms != 0) start + cast(i64, opts.connect_timeout_ms) * ns_per_ms else null;
    if (waitUntil(io, &progress.connected, connect_end, total_end)) |l| return if (l == .phase) .connect else l;

    // The response head.
    const header_end: ?i64 = if (opts.header_timeout_ms != 0)
        progress.connected_at.load(.acquire) + cast(i64, opts.header_timeout_ms) * ns_per_ms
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
    // Not processed: any method may go again (RFC 9113 §8.7).
    var refusals: usize = 2;
    while (true) {
        // A cancelation is delivered once: retrying after one would block
        // with nothing left to stop it.
        return exchange(pool, arena, method, uri, fields, body, opts, progress, mode, out, refusals != 0) catch |err| switch (err) {
            error.NoResponse => {
                attempts -= 1;
                if (attempts > 0) continue;
                return error.ParentFailed;
            },
            error.NotSent => continue,
            error.Unprocessed => {
                if (refusals == 0) return error.Unprocessed;
                refusals -= 1;
                continue;
            },
            else => |e| e,
        };
    }
}

fn exchange(pool: *Pool, arena: std.mem.Allocator, method: []const u8, uri: []const u8, fields: []const Field, req_body: ?[]const u8, opts: Options, progress: ?*Progress, mode: Mode, out: *Body, may_go_again: bool) Failure!Response {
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
    // HTTP/2 where asked for, or offered over TLS; an http parent's proxy
    // carries HTTP/1.1 only (the rules refuse http2 there).
    const try_h2 = switch (opts.protocol) {
        .http1 => false,
        .auto => protocol == .tls,
        .http2 => protocol == .tls or proxy == null,
    };
    var fresh_tls: ?*TlsLink = null;
    if (try_h2) switch (try pool.acquireH2(protocol, target.host, port, proxy, opts.protocol)) {
        .h2 => |l| {
            // A free stream first: waiting for one is part of connecting.
            const s = l.conn.reserve(std.mem.eql(u8, method, "HEAD"), .{}) catch |err| {
                defer l.release();
                return unsent(err, l.uses.load(.monotonic));
            };
            return exchangeH2(pool, l, s, arena, method, target, port, protocol, fields, req_body, opts, progress, mode, out, req_time, may_go_again);
        },
        .h1 => |t| fresh_tls = t,
    };
    const conn: Link = switch (protocol) {
        // Through a proxy, inside a CONNECT tunnel.
        .tls => .{ .tls = fresh_tls orelse try pool.connectTls(target.host, port, proxy) },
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
    // Those for this hop only (RFC 9110 §7.6.1).
    send_fields = try http.withoutConnection(arena, send_fields);
    writeHead(w, method, target, port, protocol, host_field, send_fields, req_body, forward_proxy) catch return failure(conn, error.NoResponse);
    if (req_body) |b| w.writeAll(b) catch return failure(conn, error.NoResponse);
    conn.flush() catch return failure(conn, error.NoResponse);

    // The response head. 1xx responses before the final one are skipped.
    // The reader lives in `out`: an open body reads through it.
    out.via = .{
        .h1 = .{
            .pool = pool,
            .link = conn,
            .reader = .{
                .in = conn.reader(),
                .interface = undefined,
                .state = .ready,
                // No more than its buffer holds: std has nowhere to read on to.
                .max_head_len = @min(pool.max_response_head, conn.reader().buffer.len),
                .side = .response,
            },
            .transfer_buf = undefined,
            .in = undefined,
            .keep_alive = false,
        },
    };
    const h1 = &out.via.h1;
    const reader = &h1.reader;
    var head: Head = undefined;
    var first = true;
    while (true) {
        const bytes = reader.receiveHead() catch |err| return switch (err) {
            // An answer, and it would be the same again.
            error.HttpHeadersOversize => error.HeadTooLong,
            else => failure(conn, if (first) error.NoResponse else error.ParentFailed),
        };
        // std looks only before it reads on: a buffer may hold more.
        if (pool.max_response_head < bytes.len) return error.HeadTooLong;
        first = false;
        head = try parseHead(arena, bytes);
        if (head.status >= 200 or head.status == 101) break;
        reader.state = .ready;
    }
    // The proxy's own refusal, not the parent's answer; the connection,
    // with its body unread, is closed.
    if (forward_proxy != null and head.status == 407) return error.ProxyAuthRequired;
    if (may_go_again and wrongConnection(head.status, protocol, conn_uses)) {
        pool.dropIdleTls(target.host, port, proxy);
        return error.Unprocessed;
    }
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
    h1.in = chunked.bodyReader(reader, &h1.transfer_buf, head.transfer_encoding, head.content_length);
    if (head.content_length == 0) out.complete = true;
    out.open = true;
    handed = true;
    return finish(arena, opts, mode, out, .{ .status = head.status, .fields = head.fields, .body = &.{}, .req_time = req_time, .resp_time = resp_time, .conn_uses = conn_uses });
}

/// A response with its body open in `out`: returned so (`.open`), or with
/// the body read whole and closed (`.whole`).
fn finish(arena: std.mem.Allocator, opts: Options, mode: Mode, out: *Body, resp: Response) Error!Response {
    var r = resp;
    switch (mode) {
        .open => {
            r.stream = out;
            return r;
        },
        .whole => {
            defer out.close();
            const got = out.readUpTo(arena, opts.max_body) catch |err| return switch (err) {
                error.OutOfMemory => error.OutOfMemory,
                error.Canceled => error.Canceled,
                else => error.ParentFailed,
            };
            if (!got.full) return error.BodyTooLong;
            r.body = got.data;
            return r;
        },
    }
}

/// The failure of a request before any of it was sent, on a connection that
/// `uses` others had taken. One the parent ends (RFC 9113 §6.8) while the
/// request waits its turn is no try of it: with many waiting, a few in a row
/// may; the time to connect bounds them all. One that is no use from the
/// start counts, or this might not end.
fn unsent(err: h2.Error, uses: u32) Failure {
    if (err == error.Refused and uses != 0 and !test_count_waits) return error.NotSent;
    return h2Failure(err);
}

/// A negative control: such a wait counts.
var test_count_waits = false;

/// The exchange on `s`, a stream of `l`, which the caller holds and this
/// gives back (or hands to `out` with the body).
fn exchangeH2(pool: *Pool, l: *H2Link, s: *h2.Stream, arena: std.mem.Allocator, method: []const u8, target: Target, port: u16, protocol: std.http.Client.Protocol, fields: []const Field, req_body: ?[]const u8, opts: Options, progress: ?*Progress, mode: Mode, out: *Body, req_time: i64, may_go_again: bool) Failure!Response {
    const io = pool.client.io;
    var held = true;
    defer if (held) l.release();
    var stream_held = true;
    defer if (stream_held) s.close();
    const conn_uses = l.uses.fetchAdd(1, .monotonic);
    if (progress) |p| p.setConnected(io);

    var send_fields = fields;
    var host_field = opts.host_field;
    if (opts.before_send) |bs| {
        const edited = try bs.edit(bs.ctx, conn_uses);
        send_fields = edited.fields;
        host_field = edited.host_field;
    }
    send_fields = try http.withoutConnection(arena, send_fields);
    // As for HTTP/1.1: the fields of this connection only, and the
    // framing, are not passed on; Host goes as :authority (RFC 9113
    // §8.3.1).
    var list: std.ArrayList(Field) = try .initCapacity(arena, send_fields.len);
    for (send_fields) |f| {
        if (std.ascii.eqlIgnoreCase(f.name, "Host") or std.ascii.eqlIgnoreCase(f.name, "Content-Length") or http.isHopByHop(f.name)) continue;
        if (!http.wellFormed(f)) continue;
        list.appendAssumeCapacity(f);
    }
    const authority = host_field orelse authority: {
        var aw: Io.Writer.Allocating = .init(arena);
        writeAuthority(&aw.writer, target, port, protocol) catch return error.OutOfMemory;
        break :authority aw.written();
    };
    s.send(.{
        .method = method,
        .scheme = if (protocol == .tls) "https" else "http",
        .authority = authority,
        .path = if (target.path[0] == '?') try std.mem.concat(arena, u8, &.{ "/", target.path }) else target.path,
        .fields = list.items,
        .body = req_body,
    }) catch |err| return if (s.id == 0) unsent(err, conn_uses) else h2Failure(err);
    const head = s.head() catch |err| return h2Failure(err);
    if (may_go_again and wrongConnection(head.status, protocol, conn_uses)) {
        l.retire();
        return error.Unprocessed;
    }
    if (progress) |p| p.head.set(io);
    const resp_time = now(io);
    // The stream's arena goes with the stream.
    const resp_fields = try http.dupe(arena, head.fields);

    const bodiless = std.mem.eql(u8, method, "HEAD") or head.status == 204 or head.status == 304;
    const resp: Response = .{ .status = head.status, .fields = resp_fields, .body = &.{}, .req_time = req_time, .resp_time = resp_time, .conn_uses = conn_uses };
    if (bodiless) return resp;
    var content_length: ?u64 = null;
    if (http.get(resp_fields, "content-length")) |v| content_length = http.parseLength(v);
    out.* = .{
        .content_length = content_length,
        .via = .{ .h2 = .{ .link = l, .stream = s } },
        .open = true,
    };
    if (content_length == 0) out.complete = true;
    held = false;
    stream_held = false;
    return finish(arena, opts, mode, out, resp);
}

/// Whether an answer is about the connection, not the request: a 421, which
/// may go again on another whatever its method (RFC 9110 §15.5.20). A parent
/// sends one where it trusts other CAs than when the connection was made, as
/// burrow does. On a new connection it is the answer.
fn wrongConnection(status: u16, protocol: std.http.Client.Protocol, conn_uses: u32) bool {
    return status == 421 and protocol == .tls and conn_uses != 0;
}

/// A stream's failure, as the request's: whether it may go again.
fn h2Failure(err: h2.Error) Failure {
    return switch (err) {
        error.Refused => error.Unprocessed,
        // Before the head: as an HTTP/1.1 connection that closed.
        error.Closed => error.NoResponse,
        error.Malformed => error.BadResponse,
        error.HeadTooLong => error.HeadTooLong,
        error.Reset, error.Timeout => error.ParentFailed,
        error.Canceled => error.Canceled,
        error.OutOfMemory => error.OutOfMemory,
    };
}

/// `otherwise`, unless the connection failed because the task was
/// canceled, or a new one because the parent refused burrow's certificate,
/// or its having none: the same again on another.
fn failure(link: Link, otherwise: Failure) Failure {
    if (link == .tls and link.tls.uses == 0 and link.tls.conn.alert != 0) return error.TlsFailed;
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
    /// `Pool.tls_turn` when it was made.
    turn: u32,
    key_buf: [512]u8 = undefined,
    released_ms: i64 = 0,
    /// The exchanges it has carried.
    uses: u32 = 0,
    node: std.DoublyLinkedList.Node = .{},
    // A TLS record whole; the response head; the request head.
    sock_rbuf: [17 * 1024]u8 = undefined,
    sock_wbuf: [17 * 1024]u8 = undefined,
    rbuf: [max_head]u8 = undefined,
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
        storm.print("burrow: proxy {s} refused CONNECT {s}:{d}: {d}\n", .{ proxy.name, t.host, t.port, status });
        return error.ConnectFailed;
    }
};

/// One thread's HTTP/2 connections, by parent (`acquireH2`'s key).
/// Slots are never removed before `Pool.deinit`.
const H2Shard = struct {
    mutex: Io.Mutex = .init,
    /// Broadcast when a connection being made is made, or not.
    cond: Io.Condition = .init,
    slots: std.StringHashMapUnmanaged(*H2Slot) = .empty,
};

/// What is known of a parent's HTTP/2 connection, in one shard.
const H2Slot = struct {
    /// Its own in the shard: "scheme host port proxy".
    key: []const u8,
    /// The connection requests share; the slot holds a reference.
    conn: ?*H2Link = null,
    /// A request is making one: the others wait for it.
    connecting: bool = false,
};

/// How long a parent that chose HTTP/1.1 over HTTP/2 is not asked again.
const http1_memory_ms = 5 * 60 * 1000;

/// What `acquireH2` found: an HTTP/2 connection, held for the caller; or
/// HTTP/1.1 for this parent, on a new TLS connection the parent chose it
/// on, or (null) on any.
const H2Choice = union(enum) {
    h2: *H2Link,
    h1: ?*TlsLink,
};

/// An HTTP/2 connection to a parent, shared by its requests. Counted:
/// whoever made it until the slot takes it, the slot, the reader task,
/// and each request (then its body) hold a reference; the last frees it.
const H2Link = struct {
    pool: *Pool,
    /// Where it is kept, while it is.
    shard: *H2Shard,
    slot: *H2Slot,
    transport: Transport,
    conn: h2.Conn = undefined,
    /// The socket's, for writes (`h2.Options.write_deadline`); on the
    /// pool's watchdog, if it has one.
    deadline: watchdog.Deadline,
    payload: [frame.min_max_frame_size]u8 = undefined,
    refs: std.atomic.Value(u32) = .init(1),
    /// Streams opened on it so far.
    uses: std.atomic.Value(u32) = .init(0),

    const Transport = union(enum) {
        plain: *Plain,
        tls: *TlsLink,
    };

    /// A plain socket and its buffers.
    const Plain = struct {
        stream: Io.net.Stream,
        reader: Io.net.Stream.Reader,
        writer: Io.net.Stream.Writer,
        rbuf: [32 * 1024]u8,
        wbuf: [32 * 1024]u8,
    };

    fn socket(l: *const H2Link) Io.net.Stream {
        return switch (l.transport) {
            .plain => |x| x.stream,
            .tls => |t| t.stream,
        };
    }

    /// Whether it was made with what `Pool.setTls` last had.
    fn current(l: *const H2Link) bool {
        return switch (l.transport) {
            .plain => true,
            .tls => |t| t.turn == l.pool.tls_turn.load(.monotonic),
        };
    }

    fn retain(l: *H2Link) void {
        _ = l.refs.fetchAdd(1, .monotonic);
    }

    fn release(l: *H2Link) void {
        if (l.refs.fetchSub(1, .acq_rel) != 1) return;
        const p = l.pool;
        const io = p.client.io;
        if (p.watchdog) |wd| wd.unregister(&l.deadline);
        l.conn.deinit();
        switch (l.transport) {
            .plain => |x| {
                x.stream.close(io);
                p.gpa.destroy(x);
            },
            .tls => |t| p.destroyTls(t),
        }
        p.gpa.destroy(l);
    }

    /// Ends the connection: its reader sees the end, and its streams.
    fn shutdown(l: *H2Link) void {
        l.socket().shutdown(l.pool.client.io, .both) catch {};
    }

    /// No new request takes it: the slot lets it go, if it still has it.
    fn retire(l: *H2Link) void {
        const io = l.pool.client.io;
        const drop = drop: {
            l.shard.mutex.lockUncancelable(io);
            defer l.shard.mutex.unlock(io);
            if (l.slot.conn != l) break :drop false;
            l.slot.conn = null;
            break :drop true;
        };
        if (drop) l.release();
    }

    /// The reader's task: until the connection ends.
    fn readLoop(l: *H2Link) void {
        l.conn.run();
        if (l.conn.failure == .flood) {
            var of = std.mem.tokenizeScalar(u8, l.slot.key, ' ');
            _ = of.next();
            storm.print("burrow: parent {s}:{s} sent HTTP/2 control frames without end; connection closed\n", .{ of.next() orelse "?", of.next() orelse "?" });
        }
        l.retire();
        l.release();
    }

    /// The keeper's task: closes the connection once no stream has been
    /// open for the pool's `idle_timeout_ms` (GOAWAY first), or at all once
    /// it is not `current`; once the
    /// parent sent GOAWAY and its last stream ended, or once a PING
    /// (sent after `h2_ping_after_ms` of silence) goes unanswered for
    /// `h2_ping_timeout_ms`.
    fn keep(l: *H2Link) void {
        defer l.release();
        const p = l.pool;
        const io = p.client.io;
        while (true) {
            io.sleep(.fromMilliseconds(p.h2_tick_ms), .awake) catch return;
            const h = l.conn.health();
            if (h.closed) return;
            const t = nowMs(io);
            if (h.active == 0 and !h.usable) {
                l.retire();
                l.shutdown();
                return;
            }
            // GOAWAY decided with no stream open: a request that took it
            // meanwhile is refused, unprocessed, and goes on a new one.
            const idle_ms: ?u32 = if (!l.current()) 0 else if (p.idle_timeout_ms != 0) p.idle_timeout_ms else null;
            if (h.active == 0 and idle_ms != null and l.conn.goAwayIfIdle(idle_ms.?)) {
                l.retire();
                l.shutdown();
                return;
            }
            if (h.ping_since_ms) |at| {
                if (t - at > p.h2_ping_timeout_ms) {
                    storm.print("burrow: HTTP/2 parent connection: no answer to PING in {d} ms; closed\n", .{p.h2_ping_timeout_ms});
                    l.retire();
                    l.shutdown();
                    return;
                }
            } else if (t - h.last_frame_ms > p.h2_ping_after_ms) {
                l.conn.ping() catch return;
            }
        }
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
/// framing fields are not passed on), and no `Connection` nor what it names
/// (`http.withoutConnection`, before).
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
        if (!http.wellFormed(f)) continue;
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
    while (it.next()) |raw| {
        // RFC 9112 §5.1: whitespace before the colon is taken off a
        // response's field before it is passed on (and read).
        const f: Field = .{ .name = std.mem.trimEnd(u8, raw.name, " \t"), .value = raw.value };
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
            const n = http.parseLength(f.value) orelse return error.BadResponse;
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
    h.fields = try http.withoutConnection(arena, fields.items);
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

test "parse head: whitespace before a colon, and a Content-Length of digits only, no longer than is taken (RFC 9112 §5.1, RFC 9110 §8.6)" {
    var a: std.heap.ArenaAllocator = .init(std.testing.allocator);
    defer a.deinit();
    const h = try parseHead(a.allocator(), "HTTP/1.1 200 OK\r\nTransfer-Encoding : chunked\r\nX-A\t: 1\r\n\r\n");
    try std.testing.expectEqual(.chunked, h.transfer_encoding);
    try std.testing.expectEqualStrings("1", http.get(h.fields, "X-A").?);
    for ([_][]const u8{ "+5", "0_5", "-0", "", "72057594037927937", "18446744073709551615" }) |v| {
        const bytes = try std.mem.concat(a.allocator(), u8, &.{ "HTTP/1.1 200 OK\r\nContent-Length: ", v, "\r\n\r\n" });
        try std.testing.expectError(error.BadResponse, parseHead(a.allocator(), bytes));
    }
}

test "a request's framing and malformed fields are not sent on" {
    var buf: [512]u8 = undefined;
    var w: Io.Writer = .fixed(&buf);
    const t = splitUri("http://p.example/x").?;
    try writeHead(&w, "GET", t, 80, .plain, null, &.{
        .{ .name = "Connection", .value = "close" },
        .{ .name = "X-Kept", .value = "2" },
        // Not well formed: no name another reader may take for one.
        .{ .name = "Transfer-Encoding ", .value = "chunked" },
        .{ .name = "X-Nul", .value = "a\x00b" },
    }, null, null);
    const out = w.buffered();
    try std.testing.expect(std.mem.indexOf(u8, out, "Connection") == null);
    try std.testing.expect(std.mem.indexOf(u8, out, "Transfer-Encoding") == null);
    try std.testing.expect(std.mem.indexOf(u8, out, "X-Nul") == null);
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
    try std.testing.expectEqual(cast(u16, 200), h.status);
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
    var tc = try tls.Client.init(std.testing.allocator, .{}, &tdiag);
    defer tc.deinit();
    const addr: Io.net.IpAddress = .{ .ip4 = .loopback(0) };
    var listener = try addr.listen(io, .{});
    defer listener.deinit(io);
    var head: std.ArrayList(u8) = .empty;
    defer head.deinit(std.testing.allocator);
    var server = try io.concurrent(captureOnce, .{ io, &listener, "HTTP/1.1 407 Proxy Authentication Required\r\nContent-Length: 0\r\n\r\n", &head });
    var client: std.http.Client = .{ .allocator = std.testing.allocator, .io = io };
    defer client.deinit();
    var pool: Pool = .{ .client = &client, .gpa = std.testing.allocator };
    defer pool.deinit();
    pool.setTls(&tc);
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
    try std.testing.expectEqual(cast(u16, 80), (try Proxy.parse(a, "http://proxy")).port);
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
        try std.testing.expectEqual(cast(u32, i), resp.conn_uses);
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

// HTTP/2 to parents, against burrow's own HTTP/2 server.

const H2Origin = struct {
    io: Io,
    /// Connections accepted, and those ended since.
    accepted: std.atomic.Value(u32) = .init(0),
    ended: std.atomic.Value(u32) = .init(0),
    stall: Io.Event = .unset,
    tasks: Io.Group = .init,
    /// The first connection refuses its streams (GOAWAY, then
    /// REFUSED_STREAM: a server shutting down).
    drain_first: bool = false,
    /// SETTINGS_MAX_CONCURRENT_STREAMS.
    max_streams: u32 = 100,
    /// Each connection is told to go away after its first response.
    closes: bool = false,

    fn serve(context: *anyopaque, arena: std.mem.Allocator, ex: *@import("exchange.zig").Exchange, client: *const @import("handler.zig").Handler.Client, deadline: *watchdog.Deadline) anyerror!bool {
        _ = .{ client, deadline };
        const o: *H2Origin = @ptrCast(@alignCast(context));
        const target = ex.target();
        if (o.closes) ex.closeConnection();
        if (std.mem.startsWith(u8, target, "/len/")) {
            const n = try std.fmt.parseInt(usize, target[5..], 10);
            const body = try arena.alloc(u8, n);
            for (body, 0..) |*b, i| b.* = @truncate(i *% 7);
            var auth: []const u8 = "";
            var it = ex.fields();
            while (it.next()) |f| if (std.mem.eql(u8, f.name, "host")) {
                auth = f.value;
            };
            try ex.respond(200, null, &.{ .{ .name = "X-Authority", .value = auth }, .{ .name = "X-Method", .value = ex.method() } }, body, true);
        } else if (std.mem.eql(u8, target, "/echo")) {
            var body: Io.Writer.Allocating = .init(arena);
            _ = try (try ex.bodyReader()).streamRemaining(&body.writer);
            try ex.respond(201, null, &.{}, body.written(), true);
        } else if (std.mem.eql(u8, target, "/never")) {
            try o.stall.wait(o.io);
            try ex.respond(200, null, &.{}, "late", true);
        } else if (std.mem.eql(u8, target, "/stall")) {
            var bw = try ex.respondStreaming(200, null, &.{}, 10, true);
            try bw.writer().writeAll("abcde");
            try bw.writer().flush();
            try o.stall.wait(o.io);
        } else try ex.respond(404, null, &.{}, "", true);
        return true;
    }

    /// Waits until `n` connections have ended, and no more.
    fn expectEnded(o: *H2Origin, n: u32) !void {
        for (0..1000) |_| {
            if (n <= o.ended.load(.monotonic)) break;
            try o.io.sleep(.fromMilliseconds(5), .awake);
        }
        try std.testing.expectEqual(n, o.ended.load(.monotonic));
    }

    fn acceptLoop(o: *H2Origin, listener: *Io.net.Server) void {
        defer o.tasks.cancel(o.io);
        while (true) {
            const stream = listener.accept(o.io) catch return;
            const first = o.accepted.fetchAdd(1, .monotonic) == 0;
            o.tasks.concurrent(o.io, connection, .{ o, stream, first and o.drain_first }) catch {
                stream.close(o.io);
                return;
            };
        }
    }

    fn connection(o: *H2Origin, stream: Io.net.Stream, refuse: bool) void {
        const io = o.io;
        defer stream.close(io);
        defer _ = o.ended.fetchAdd(1, .monotonic);
        var rbuf: [16 * 1024]u8 = undefined;
        var wbuf: [16 * 1024]u8 = undefined;
        var raw_in = stream.reader(io, &rbuf);
        var raw_out = stream.writer(io, &wbuf);
        var mark: @import("dscp.zig").Mark = .{ .handle = null };
        var word: u64 = 0;
        var counted: @import("counted.zig").Counted = .tally();
        const client: @import("handler.zig").Handler.Client = .{
            .address = stream.socket.address,
            .ip = .fromAddress(stream.socket.address),
            .secure = false,
            .mark = &mark,
            .session_word = &word,
            .counted = &counted,
        };
        var deadline: watchdog.Deadline = .init(io, stream);
        var draining: std.atomic.Value(bool) = .init(false);
        var payload: [frame.min_max_frame_size]u8 = undefined;
        var c: @import("h2/conn.zig").Conn = undefined;
        c.init(std.testing.allocator, io, &raw_in.interface, &raw_out.interface, &client, &deadline, null, .{ .context = o, .call = serve }, &draining, &payload, .{ .max_concurrent_streams = o.max_streams, .go_away_at_start = refuse, .closing_after_ms = 0 }) catch return;
        defer c.deinit();
        c.run();
    }
};

fn h2Fetch(pool: *Pool, uri: []const u8, n: usize) anyerror!void {
    var arena: std.heap.ArenaAllocator = .init(std.testing.allocator);
    defer arena.deinit();
    const resp = try request(pool, arena.allocator(), "GET", uri, &.{.{ .name = "Connection", .value = "close" }}, null, .{ .protocol = .http2, .timeout_ms = 10_000 });
    try std.testing.expectEqual(200, resp.status);
    try std.testing.expectEqual(n, resp.body.len);
    for (resp.body, 0..) |b, i| if (b != @as(u8, @truncate(i *% 7))) return error.TestUnexpectedByte;
}

test "http2 to an http parent: prior knowledge, one connection for requests at once, bodies and fields" {
    try h2PriorKnowledge(std.testing.io);
}

test "http2 to an http parent, on io_uring" {
    if (!@import("io_backend.zig").supported) return error.SkipZigTest;
    const Evented = io_uring;
    var ev: Evented = undefined;
    try ev.init(std.testing.allocator, .{ .log2_ring_entries = 8, .thread_limit = 4 });
    defer ev.deinit();
    Evented.placeChildrenInTurn();
    try h2PriorKnowledge(ev.io());
}

fn h2PriorKnowledge(io: Io) !void {
    const addr: Io.net.IpAddress = .{ .ip4 = .loopback(0) };
    var listener = try addr.listen(io, .{});
    defer listener.deinit(io);
    var origin: H2Origin = .{ .io = io };
    var server = try io.concurrent(H2Origin.acceptLoop, .{ &origin, &listener });
    defer server.cancel(io);
    var client: std.http.Client = .{ .allocator = std.testing.allocator, .io = io };
    defer client.deinit();
    var pool: Pool = .{ .client = &client, .gpa = std.testing.allocator };
    defer pool.deinit();
    var arena: std.heap.ArenaAllocator = .init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const port = listener.socket.address.getPort();

    var futures: [20]Io.Future(anyerror!void) = undefined;
    for (&futures, 0..) |*f, i| f.* = try io.concurrent(h2Fetch, .{ &pool, try std.fmt.allocPrint(a, "http://127.0.0.1:{d}/len/{d}", .{ port, i * 9001 }), i * 9001 });
    for (&futures) |*f| try f.await(io);
    try std.testing.expectEqual(1, origin.accepted.load(.monotonic));

    // :authority from the URI, or Host as rules set it.
    var resp = try request(&pool, a, "HEAD", try std.fmt.allocPrint(a, "http://127.0.0.1:{d}/len/3", .{port}), &.{}, null, .{ .protocol = .http2 });
    try std.testing.expectEqual(200, resp.status);
    try std.testing.expectEqual(0, resp.body.len);
    try std.testing.expectEqualStrings(try std.fmt.allocPrint(a, "127.0.0.1:{d}", .{port}), http.get(resp.fields, "x-authority").?);
    try std.testing.expectEqualStrings("HEAD", http.get(resp.fields, "x-method").?);
    resp = try request(&pool, a, "GET", try std.fmt.allocPrint(a, "http://127.0.0.1:{d}/len/3", .{port}), &.{}, null, .{ .protocol = .http2, .host_field = "o.example" });
    try std.testing.expectEqualStrings("o.example", http.get(resp.fields, "x-authority").?);
    try std.testing.expectEqual(1, resp.conn_uses -| 20);

    // A request body.
    resp = try request(&pool, a, "POST", try std.fmt.allocPrint(a, "http://127.0.0.1:{d}/echo", .{port}), &.{}, "posted body", .{ .protocol = .http2 });
    try std.testing.expectEqual(201, resp.status);
    try std.testing.expectEqualStrings("posted body", resp.body);
    try std.testing.expectEqual(1, origin.accepted.load(.monotonic));
}

test "http2 to an http parent: an open body's reads end at its deadline; the connection goes on" {
    const io = std.testing.io;
    const addr: Io.net.IpAddress = .{ .ip4 = .loopback(0) };
    var listener = try addr.listen(io, .{});
    defer listener.deinit(io);
    var origin: H2Origin = .{ .io = io };
    var server = try io.concurrent(H2Origin.acceptLoop, .{ &origin, &listener });
    defer server.cancel(io);
    var wd: watchdog.Watchdog = .{ .io = io, .tick_ms = 10 };
    var wd_task = try io.concurrent(watchdog.Watchdog.run, .{&wd});
    defer wd_task.cancel(io);
    var client: std.http.Client = .{ .allocator = std.testing.allocator, .io = io };
    defer client.deinit();
    var pool: Pool = .{ .client = &client, .gpa = std.testing.allocator, .watchdog = &wd };
    defer pool.deinit();
    var arena: std.heap.ArenaAllocator = .init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const port = listener.socket.address.getPort();

    const out = try Body.create(&pool);
    defer out.destroy(&pool);
    const resp = try open(&pool, a, "GET", try std.fmt.allocPrint(a, "http://127.0.0.1:{d}/stall", .{port}), &.{}, null, .{ .protocol = .http2 }, out);
    try std.testing.expectEqual(200, resp.status);
    try std.testing.expectEqual(10, out.content_length.?);
    out.watch(&wd, 200);
    var buf: [16]u8 = undefined;
    try std.testing.expectEqual(5, try out.read(&buf));
    try std.testing.expectError(error.Timeout, out.read(&buf));
    out.close();
    origin.stall.set(io);
    // The same connection.
    try h2Fetch(&pool, try std.fmt.allocPrint(a, "http://127.0.0.1:{d}/len/100", .{port}), 100);
    try std.testing.expectEqual(1, origin.accepted.load(.monotonic));
}

test "http2 to an http parent that speaks HTTP/1.1: a protocol mismatch, nothing sent" {
    const io = std.testing.io;
    const addr: Io.net.IpAddress = .{ .ip4 = .loopback(0) };
    var listener = try addr.listen(io, .{});
    defer listener.deinit(io);
    var server = try io.concurrent(replyOnce, .{ io, &listener, "HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n" });
    defer server.cancel(io);
    var client: std.http.Client = .{ .allocator = std.testing.allocator, .io = io };
    defer client.deinit();
    var pool: Pool = .{ .client = &client, .gpa = std.testing.allocator };
    defer pool.deinit();
    var arena: std.heap.ArenaAllocator = .init(std.testing.allocator);
    defer arena.deinit();
    var buf: [64]u8 = undefined;
    const uri = try std.fmt.bufPrint(&buf, "http://127.0.0.1:{d}/", .{listener.socket.address.getPort()});
    try std.testing.expectError(error.ProtocolMismatch, request(&pool, arena.allocator(), "POST", uri, &.{}, "x", .{ .protocol = .http2 }));
}

test "http2 to an http parent: a request past its header timeout ends its stream, not the connection" {
    const io = std.testing.io;
    const addr: Io.net.IpAddress = .{ .ip4 = .loopback(0) };
    var listener = try addr.listen(io, .{});
    defer listener.deinit(io);
    var origin: H2Origin = .{ .io = io };
    var server = try io.concurrent(H2Origin.acceptLoop, .{ &origin, &listener });
    defer server.cancel(io);
    defer origin.stall.set(io);
    var client: std.http.Client = .{ .allocator = std.testing.allocator, .io = io };
    defer client.deinit();
    var pool: Pool = .{ .client = &client, .gpa = std.testing.allocator };
    defer pool.deinit();
    var arena: std.heap.ArenaAllocator = .init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const port = listener.socket.address.getPort();
    try std.testing.expectError(error.HeaderTimeout, request(&pool, a, "GET", try std.fmt.allocPrint(a, "http://127.0.0.1:{d}/never", .{port}), &.{}, null, .{ .protocol = .http2, .header_timeout_ms = 200 }));
    try std.testing.expectError(error.Timeout, request(&pool, a, "GET", try std.fmt.allocPrint(a, "http://127.0.0.1:{d}/never", .{port}), &.{}, null, .{ .protocol = .http2, .timeout_ms = 200 }));
    try h2Fetch(&pool, try std.fmt.allocPrint(a, "http://127.0.0.1:{d}/len/10", .{port}), 10);
    try std.testing.expectEqual(1, origin.accepted.load(.monotonic));
}

test "http2 to an http parent: a POST refused unprocessed goes again, on a new connection after GOAWAY" {
    const io = std.testing.io;
    const addr: Io.net.IpAddress = .{ .ip4 = .loopback(0) };
    var listener = try addr.listen(io, .{});
    defer listener.deinit(io);
    var origin: H2Origin = .{ .io = io, .drain_first = true };
    var server = try io.concurrent(H2Origin.acceptLoop, .{ &origin, &listener });
    defer server.cancel(io);
    var client: std.http.Client = .{ .allocator = std.testing.allocator, .io = io };
    defer client.deinit();
    var pool: Pool = .{ .client = &client, .gpa = std.testing.allocator };
    defer pool.deinit();
    var arena: std.heap.ArenaAllocator = .init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const port = listener.socket.address.getPort();
    const resp = try request(&pool, a, "POST", try std.fmt.allocPrint(a, "http://127.0.0.1:{d}/echo", .{port}), &.{}, "again", .{ .protocol = .http2 });
    try std.testing.expectEqual(201, resp.status);
    try std.testing.expectEqualStrings("again", resp.body);
    try std.testing.expectEqual(2, origin.accepted.load(.monotonic));
}

/// How many of 40 requests at once fail, asked of a parent that takes one at
/// a time and ends each connection after a response.
fn testManyWait() !u32 {
    const io = std.testing.io;
    const addr: Io.net.IpAddress = .{ .ip4 = .loopback(0) };
    var listener = try addr.listen(io, .{});
    defer listener.deinit(io);
    var origin: H2Origin = .{ .io = io, .max_streams = 1, .closes = true };
    var server = try io.concurrent(H2Origin.acceptLoop, .{ &origin, &listener });
    defer server.cancel(io);
    var client: std.http.Client = .{ .allocator = std.testing.allocator, .io = io };
    defer client.deinit();
    var pool: Pool = .{ .client = &client, .gpa = std.testing.allocator, .h2_shard_count = 1 };
    defer pool.deinit();
    var buf: [64]u8 = undefined;
    const uri = try std.fmt.bufPrint(&buf, "http://127.0.0.1:{d}/len/10", .{listener.socket.address.getPort()});
    var tasks: [40]Io.Future(anyerror!void) = undefined;
    for (&tasks) |*t| t.* = try io.concurrent(h2Fetch, .{ &pool, uri, 10 });
    var failed: u32 = 0;
    for (&tasks) |*t| t.await(io) catch |err| {
        if (err != error.Unprocessed) return err;
        failed += 1;
    };
    return failed;
}

test "http2: requests waiting for a stream outlast the connections a parent ends" {
    try std.testing.expectEqual(0, try testManyWait());
    // The control: each such connection is one of a request's three tries.
    test_count_waits = true;
    defer test_count_waits = false;
    try std.testing.expect(try testManyWait() != 0);
}

/// An HTTP/2 server that sends its SETTINGS and then nothing at all, nor
/// reads: a parent gone silent behind a firewall.
const SilentH2 = struct {
    io: Io,
    accepted: std.atomic.Value(u32) = .init(0),
    tasks: Io.Group = .init,

    fn acceptLoop(o: *SilentH2, listener: *Io.net.Server) void {
        defer o.tasks.cancel(o.io);
        while (true) {
            const stream = listener.accept(o.io) catch return;
            _ = o.accepted.fetchAdd(1, .monotonic);
            o.tasks.concurrent(o.io, connection, .{ o, stream }) catch {
                stream.close(o.io);
                return;
            };
        }
    }

    fn connection(o: *SilentH2, stream: Io.net.Stream) void {
        defer stream.close(o.io);
        var wbuf: [64]u8 = undefined;
        var w = stream.writer(o.io, &wbuf);
        frame.writeSettings(&w.interface, &.{}) catch return;
        w.interface.flush() catch return;
        o.io.sleep(.fromSeconds(3600), .awake) catch {};
    }
};

test "http2 to a parent gone silent: an unanswered PING closes the connection, and the next request makes another" {
    const io = std.testing.io;
    const addr: Io.net.IpAddress = .{ .ip4 = .loopback(0) };
    var listener = try addr.listen(io, .{});
    defer listener.deinit(io);
    var origin: SilentH2 = .{ .io = io };
    var server = try io.concurrent(SilentH2.acceptLoop, .{ &origin, &listener });
    defer server.cancel(io);
    var client: std.http.Client = .{ .allocator = std.testing.allocator, .io = io };
    defer client.deinit();
    var pool: Pool = .{ .client = &client, .gpa = std.testing.allocator, .h2_tick_ms = 20, .h2_ping_after_ms = 100, .h2_ping_timeout_ms = 200 };
    defer pool.deinit();
    var arena: std.heap.ArenaAllocator = .init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const uri = try std.fmt.allocPrint(a, "http://127.0.0.1:{d}/", .{listener.socket.address.getPort()});
    try std.testing.expectError(error.HeaderTimeout, request(&pool, a, "GET", uri, &.{}, null, .{ .protocol = .http2, .header_timeout_ms = 100 }));
    try std.testing.expectEqual(1, origin.accepted.load(.monotonic));
    // Silent past PING's 100 ms and its 200 ms to answer.
    try io.sleep(.fromMilliseconds(500), .awake);
    try std.testing.expectError(error.HeaderTimeout, request(&pool, a, "GET", uri, &.{}, null, .{ .protocol = .http2, .header_timeout_ms = 100 }));
    try std.testing.expectEqual(2, origin.accepted.load(.monotonic));
}

test "http2 to an http parent: idle connections close; GOAWAY'd ones close once empty" {
    const io = std.testing.io;
    const addr: Io.net.IpAddress = .{ .ip4 = .loopback(0) };
    var listener = try addr.listen(io, .{});
    defer listener.deinit(io);
    var origin: H2Origin = .{ .io = io, .drain_first = true };
    var server = try io.concurrent(H2Origin.acceptLoop, .{ &origin, &listener });
    defer server.cancel(io);
    var client: std.http.Client = .{ .allocator = std.testing.allocator, .io = io };
    defer client.deinit();
    var pool: Pool = .{ .client = &client, .gpa = std.testing.allocator, .idle_timeout_ms = 1000, .h2_tick_ms = 20 };
    defer pool.deinit();
    var arena: std.heap.ArenaAllocator = .init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const uri = try std.fmt.allocPrint(a, "http://127.0.0.1:{d}/len/10", .{listener.socket.address.getPort()});
    // The first connection refuses and goes away: the retry is on a
    // second, and the first is closed at once, its last stream ended.
    try h2Fetch(&pool, uri, 10);
    try std.testing.expectEqual(2, origin.accepted.load(.monotonic));
    try origin.expectEnded(1);
    // In use, it stays; idle past 1 s, it closes.
    for (0..5) |_| {
        try io.sleep(.fromMilliseconds(250), .awake);
        try h2Fetch(&pool, uri, 10);
    }
    try std.testing.expectEqual(1, origin.ended.load(.monotonic));
    try origin.expectEnded(2);
    try h2Fetch(&pool, uri, 10);
    try std.testing.expectEqual(3, origin.accepted.load(.monotonic));
}

test "http2 to an http parent off io_uring: as many connections as shards, taken in turn" {
    const io = std.testing.io;
    const addr: Io.net.IpAddress = .{ .ip4 = .loopback(0) };
    var listener = try addr.listen(io, .{});
    defer listener.deinit(io);
    var origin: H2Origin = .{ .io = io };
    var server = try io.concurrent(H2Origin.acceptLoop, .{ &origin, &listener });
    defer server.cancel(io);
    var client: std.http.Client = .{ .allocator = std.testing.allocator, .io = io };
    defer client.deinit();
    var pool: Pool = .{ .client = &client, .gpa = std.testing.allocator, .h2_shard_count = 3 };
    defer pool.deinit();
    var arena: std.heap.ArenaAllocator = .init(std.testing.allocator);
    defer arena.deinit();
    const uri = try std.fmt.allocPrint(arena.allocator(), "http://127.0.0.1:{d}/len/10", .{listener.socket.address.getPort()});
    for (0..7) |_| try h2Fetch(&pool, uri, 10);
    try std.testing.expectEqual(3, origin.accepted.load(.monotonic));
}

const ThreadProbe = struct {
    used: [Pool.max_h2_shards]std.atomic.Value(bool) = @splat(.init(false)),

    fn fetch(t: *ThreadProbe, pool: *Pool, uri: []const u8) anyerror!void {
        t.used[io_uring.threadIndex().?].store(true, .monotonic);
        try h2Fetch(pool, uri, 1000);
        try h2Fetch(pool, uri, 1000);
    }
};

test "http2 to an http parent on io_uring: a connection for each thread that asks" {
    if (!@import("io_backend.zig").supported) return error.SkipZigTest;
    var ev: io_uring = undefined;
    try ev.init(std.testing.allocator, .{ .log2_ring_entries = 8, .thread_limit = 3 });
    defer ev.deinit();
    const io = ev.io();
    const addr: Io.net.IpAddress = .{ .ip4 = .loopback(0) };
    var listener = try addr.listen(io, .{});
    defer listener.deinit(io);
    var origin: H2Origin = .{ .io = io };
    var server = try io.concurrent(H2Origin.acceptLoop, .{ &origin, &listener });
    defer server.cancel(io);
    var client: std.http.Client = .{ .allocator = std.testing.allocator, .io = io };
    defer client.deinit();
    var pool: Pool = .{ .client = &client, .gpa = std.testing.allocator, .h2_shard_count = Pool.h2Shards(ev.threadCount()) };
    defer pool.deinit();
    var arena: std.heap.ArenaAllocator = .init(std.testing.allocator);
    defer arena.deinit();
    const uri = try std.fmt.allocPrint(arena.allocator(), "http://127.0.0.1:{d}/len/1000", .{listener.socket.address.getPort()});
    var probe: ThreadProbe = .{};
    io_uring.placeChildrenInTurn();
    var futures: [12]Io.Future(anyerror!void) = undefined;
    for (&futures) |*f| f.* = try io.concurrent(ThreadProbe.fetch, .{ &probe, &pool, uri });
    for (&futures) |*f| try f.await(io);
    var threads: u32 = 0;
    for (&probe.used) |*u| threads += @intFromBool(u.load(.monotonic));
    try std.testing.expect(threads >= 2);
    try std.testing.expectEqual(threads, origin.accepted.load(.monotonic));
}

test "http2 to an http parent: waiting for a free stream counts against the connect timeout" {
    const io = std.testing.io;
    const addr: Io.net.IpAddress = .{ .ip4 = .loopback(0) };
    var listener = try addr.listen(io, .{});
    defer listener.deinit(io);
    var origin: H2Origin = .{ .io = io, .max_streams = 1 };
    var server = try io.concurrent(H2Origin.acceptLoop, .{ &origin, &listener });
    defer server.cancel(io);
    defer origin.stall.set(io);
    var client: std.http.Client = .{ .allocator = std.testing.allocator, .io = io };
    defer client.deinit();
    var pool: Pool = .{ .client = &client, .gpa = std.testing.allocator };
    defer pool.deinit();
    var arena: std.heap.ArenaAllocator = .init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const port = listener.socket.address.getPort();
    // The one stream, held.
    const out = try Body.create(&pool);
    defer out.destroy(&pool);
    _ = try open(&pool, a, "GET", try std.fmt.allocPrint(a, "http://127.0.0.1:{d}/stall", .{port}), &.{}, null, .{ .protocol = .http2 }, out);
    try std.testing.expectError(error.ConnectTimeout, request(&pool, a, "GET", try std.fmt.allocPrint(a, "http://127.0.0.1:{d}/len/1", .{port}), &.{}, null, .{ .protocol = .http2, .connect_timeout_ms = 200 }));
    try std.testing.expectEqual(1, origin.accepted.load(.monotonic));
}
