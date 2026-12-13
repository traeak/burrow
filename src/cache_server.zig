//! The cache process's side of the protocol (`cache_proto.zig`): a Unix
//! socket that burrows connect to, each served on a fiber of its own,
//! over one disk set (`DiskSet`) this process owns.
//!
//! A connection's requests are applied in the order they arrive: a keep,
//! freshen or drop is queued on the disk set before the next request is
//! read, so a find after a keep of the same key on the connection sees
//! the keep (from the queue, if not yet written). Only the waiting is
//! done apart: a find's read, and a drop's wait for its tombstone, each on
//! a fiber of its own, answering when done. Answers are written whole,
//! one at a time.

const std = @import("std");
const Io = std.Io;
const net = Io.net;
const proto = @import("cache_proto.zig");
const meta = @import("disk/meta.zig");
const CacheObj = @import("cacheobj.zig").CacheObj;
const DiskSet = @import("disk_set.zig").DiskSet;
const io_uring = @import("io_uring.zig");

pub const Server = struct {
    gpa: std.mem.Allocator,
    io: Io,
    set: *DiskSet,
    listener: net.Server,
    /// The stores' label: the cache name a burrow may ask for.
    label: []const u8,
    limits: proto.Limits,
    /// The accept loop and every connection's fiber.
    group: Io.Group = .init,
    connections: std.atomic.Value(u32) = .init(0),

    /// Starts accepting on `listener` (a Unix socket), on a fiber.
    pub fn start(s: *Server) !void {
        try s.group.concurrent(s.io, acceptLoop, .{s});
    }

    /// Stops accepting and ends every connection (their finds and drops
    /// in progress canceled). The disk set is the caller's to stop.
    pub fn stop(s: *Server) void {
        s.group.cancel(s.io);
        s.listener.deinit(s.io);
    }

    fn acceptLoop(s: *Server) void {
        // On io_uring, connections go to the threads in turn (elsewhere a
        // fiber's children stay on its thread).
        io_uring.placeChildrenInTurn();
        while (true) {
            const stream = s.listener.accept(s.io) catch |err| switch (err) {
                error.Canceled => return,
                else => {
                    std.debug.print("burrow cache: accept: {s}\n", .{@errorName(err)});
                    s.io.sleep(.fromMilliseconds(100), .awake) catch return;
                    continue;
                },
            };
            s.group.concurrent(s.io, serve, .{ s, stream }) catch {
                stream.close(s.io);
                continue;
            };
        }
    }

    fn serve(s: *Server, stream: net.Stream) void {
        // And so do its finds and drops: a find reads and checks a whole
        // body (its CRC), the most of a disk hit's CPU.
        io_uring.placeChildrenInTurn();
        _ = s.connections.fetchAdd(1, .monotonic);
        defer _ = s.connections.fetchSub(1, .monotonic);
        var c: Conn = .{ .srv = s, .stream = stream, .wbuf = undefined, .w = undefined };
        c.w = stream.writer(s.io, &c.wbuf);
        defer {
            // Finds and drops still waiting answer no one now.
            c.waits.cancel(s.io);
            stream.close(s.io);
        }
        proto.tuneSocket(stream.socket.handle);
        var rbuf: [64 * 1024]u8 = undefined;
        var sr = stream.reader(s.io, &rbuf);
        c.run(&sr.interface) catch |err| switch (err) {
            error.EndOfStream, error.Canceled, error.ReadFailed, error.WriteFailed => {},
            else => std.debug.print("burrow cache: a burrow's connection: {s}\n", .{@errorName(err)}),
        };
    }
};

const Conn = struct {
    srv: *Server,
    stream: net.Stream,
    wbuf: [64 * 1024]u8,
    w: net.Stream.Writer,
    /// Taken for each answer, written whole.
    wmutex: Io.Mutex = .init,
    /// Finds and drops waiting.
    waits: Io.Group = .init,

    fn run(c: *Conn, r: *Io.Reader) !void {
        const s = c.srv;
        const gpa = s.gpa;
        // The hello: the version, and the name the burrow puts the disk
        // behind, if its config gives one.
        const hh = try proto.readHeader(r, s.limits);
        if (hh.kind != .hello) return c.refuse("the first frame must be the hello");
        const hello = try proto.readHello(r, gpa, hh);
        defer if (hello.name) |n| gpa.free(n);
        if (hello.version != proto.version) return c.refuse("protocol version not spoken here");
        if (hello.name) |n| if (!std.mem.eql(u8, n, s.label)) return c.refuse("the stores are labeled for another cache");
        {
            try c.wmutex.lock(s.io);
            defer c.wmutex.unlock(s.io);
            try proto.writeHello(&c.w.interface, .hello_ok, s.label);
            try c.w.interface.flush();
        }

        while (true) {
            const h = try proto.readHeader(r, s.limits);
            var left: u64 = h.len;
            switch (h.kind) {
                .keep, .freshen => {
                    const key = try proto.readString(r, gpa, &left, s.limits.max_key);
                    defer gpa.free(key);
                    const obj = try readObject(gpa, r, &left, s.limits);
                    defer obj.release();
                    if (h.kind == .keep) s.set.keep(key, obj) else s.set.freshen(key, obj);
                    try c.answer(.ack, h.id, "");
                },
                .drop => {
                    const key = try proto.readString(r, gpa, &left, s.limits.max_key);
                    defer gpa.free(key);
                    if (left != 0) return error.BadFrame;
                    const ticket = s.set.drop(key);
                    c.waits.concurrent(s.io, awaitDrop, .{ c, h.id, ticket }) catch awaitDrop(c, h.id, ticket);
                },
                .find => {
                    const key = try proto.readString(r, gpa, &left, s.limits.max_key);
                    if (left != 0) {
                        gpa.free(key);
                        return error.BadFrame;
                    }
                    c.waits.concurrent(s.io, find, .{ c, h.id, key }) catch find(c, h.id, key);
                },
                .stats => {
                    try proto.skip(r, left);
                    var arena: std.heap.ArenaAllocator = .init(gpa);
                    defer arena.deinit();
                    const json = try std.json.Stringify.valueAlloc(arena.allocator(), .{
                        .sum = s.set.stats(),
                        .stores = try s.set.storeStats(arena.allocator()),
                    }, .{});
                    try c.answer(.stats_reply, h.id, json);
                },
                else => return c.refuse("unknown frame"),
            }
        }
    }

    /// A frame of `kind` with `payload` as it is (no length prefix).
    fn answer(c: *Conn, kind: proto.Kind, id: u64, payload: []const u8) !void {
        const io = c.srv.io;
        try c.wmutex.lock(io);
        defer c.wmutex.unlock(io);
        try proto.writeHeader(&c.w.interface, .{ .len = @intCast(payload.len), .kind = kind, .id = id });
        try c.w.interface.writeAll(payload);
        try c.w.interface.flush();
    }

    fn refuse(c: *Conn, why: []const u8) !void {
        const io = c.srv.io;
        c.wmutex.lock(io) catch return error.Canceled;
        defer c.wmutex.unlock(io);
        proto.writeStringFrame(&c.w.interface, .err, 0, why) catch {};
        c.w.interface.flush() catch {};
        std.debug.print("burrow cache: refused a burrow: {s}\n", .{why});
        return error.Refused;
    }

    fn awaitDrop(c: *Conn, id: u64, ticket: DiskSet.Ticket) void {
        c.srv.set.awaitTombstone(ticket);
        c.answer(.dropped, id, "") catch {};
    }

    fn find(c: *Conn, id: u64, key: []u8) void {
        const s = c.srv;
        defer s.gpa.free(key);
        const hit = s.set.find(key) catch null orelse {
            c.answer(.miss, id, "") catch {};
            return;
        };
        defer hit.obj.release();
        const m = proto.metaOf(hit.obj).encode(s.gpa) catch {
            c.answer(.miss, id, "") catch {};
            return;
        };
        defer s.gpa.free(m);
        const io = s.io;
        c.wmutex.lock(io) catch return;
        defer c.wmutex.unlock(io);
        proto.writeHit(&c.w.interface, id, m, hit.obj.body) catch return;
        c.w.interface.flush() catch return;
    }
};

/// The object of a `keep` or `freshen` frame, after its key: meta, then
/// the body (what is left), read straight into it.
pub fn readObject(gpa: std.mem.Allocator, r: *Io.Reader, left: *u64, limits: proto.Limits) !*CacheObj {
    const m_bytes = try proto.readString(r, gpa, left, limits.max_meta);
    defer gpa.free(m_bytes);
    return readBody(gpa, r, m_bytes, left.*, limits);
}

/// An object from its encoded meta and `body_len` bytes of body still to
/// read from `r`.
pub fn readBody(gpa: std.mem.Allocator, r: *Io.Reader, m_bytes: []const u8, body_len: u64, limits: proto.Limits) !*CacheObj {
    if (body_len > limits.max_body) return error.BadFrame;
    var arena: std.heap.ArenaAllocator = .init(gpa);
    defer arena.deinit();
    const m = meta.Meta.decode(arena.allocator(), m_bytes) catch return error.BadFrame;
    const made = try CacheObj.createUnfilled(gpa, .{
        .body = "",
        .req_fields = m.req_fields,
        .resp_fields = m.resp_fields,
        .code = m.code,
        .origin_code = m.origin_code,
        .proxy = m.proxy,
        .request_time = m.request_time,
        .response_time = m.response_time,
        .storable = m.storable,
    }, @intCast(body_len));
    errdefer made.obj.release();
    try r.readSliceAll(made.body);
    return made.obj;
}
