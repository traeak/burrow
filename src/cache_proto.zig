//! The protocol between a burrow and its cache process (`burrow cache`,
//! docs/shared-cache.md), over a Unix stream socket.
//!
//! Every message is a frame: a 16-byte header (the payload's length, the
//! kind, three zero bytes, an id; little-endian) and the payload. A
//! burrow's requests carry ids of its own choosing; the answer to one
//! carries the same id, in any order. The cache process's `evict` carries
//! an id of its own, which the burrow's `evicted` answers.
//!
//! The first frame each way is the hello: the protocol version, the cache
//! name the burrow puts the disk behind (when its config gives one) or
//! the stores' label (the answer), and the burrow's instance id (random,
//! chosen as it starts: its connections share it; 0 in the answer).
//!
//! A drop through one burrow is passed on to every other: once its
//! tombstone is written, the cache process sends `evict` (the key) on one
//! connection of each other burrow, and answers the drop `dropped` when
//! each has answered `evicted` (the key gone from its memory) or has been
//! disconnected for not answering in time.
//!
//! Disk hits are read by the burrow itself (docs/shared-cache.md, the
//! second data path): right after `hello_ok` the cache process sends
//! `stores`, a JSON payload and, as SCM_RIGHTS, a memfd holding each
//! store's write limit (a u64 each, in order) then each store's file. A
//! `locate` is answered `located` (the store, its entry, whether to send
//! the object back with `rewrite` once read), `hit` (the object waits in
//! the queue: sent whole) or `miss`. The burrow reads the record and
//! checks it, the limit included, as the cache process's own readers do.
//!
//! A large body is written by the burrow itself, through the same files
//! (docs/shared-cache.md, "Writes through the store's pages"): `put`
//! carries the object without its body, and the body's length and CRC.
//! When the store's writer comes to it, it is answered `write_at` (the
//! store, where the body goes, the record's seq), or `ack` if there is
//! nothing to write (a full queue, the key changed since). The burrow
//! writes the body there and sends `written` (one byte: 1 written, 0 not)
//! with the put's id, unanswered. A burrow closes its socket only once
//! its writes are done: until then the space stays reserved.
//!
//! A version the other end does not
//! speak, or a name that is not the stores' label, ends the connection
//! with an `err` frame saying why.
//!
//! Strings are a u32 length and the bytes. An object is its key, its
//! metadata as a store record has it (`disk/meta.zig`), and its body, the
//! rest of the payload. Every length read is bounded (`Limits`): a peer
//! cannot make the other allocate past them.

const std = @import("std");
const Io = std.Io;
const meta = @import("disk/meta.zig");

pub const version: u16 = 6;
/// The oldest version still spoken: a 4 is answered as before, without
/// the shared index (`index`), a 5 without `hold` and `moved` (it is
/// disconnected when the cache process hands over), so burrows of any
/// of them share a cache process during a migration.
pub const min_version: u16 = 4;

/// Both ends' socket buffers (SO_SNDBUF, SO_RCVBUF), the kernel's limit
/// permitting: a 256 KiB body crosses in one or two writes, not many
/// (disk-256k through the cache process: +9% req/s, p99 5.5 to 3.2 ms).
pub const sockbuf: c_int = 4 << 20;

pub fn tuneSocket(fd: std.posix.fd_t) void {
    const linux = std.os.linux;
    _ = linux.setsockopt(fd, linux.SOL.SOCKET, linux.SO.SNDBUF, std.mem.asBytes(&sockbuf), @sizeOf(c_int));
    _ = linux.setsockopt(fd, linux.SOL.SOCKET, linux.SO.RCVBUF, std.mem.asBytes(&sockbuf), @sizeOf(c_int));
}

pub const Kind = enum(u8) {
    // A burrow's.
    hello = 1,
    /// Write the object (key, meta, body). Answered `ack` once queued (or
    /// dropped, the queue being full).
    keep = 2,
    /// As `keep`, for an object a 304 freshened.
    freshen = 3,
    /// The key is no longer stored. Answered `dropped` once its tombstone
    /// is written.
    drop = 4,
    /// The key's object: answered `hit` (meta, body) or `miss`.
    find = 5,
    /// The counts: answered `stats` (JSON).
    stats = 6,
    /// The answer to an `evict` (its id; no payload).
    evicted = 7,
    /// Where the key's object is (a string): answered `located`, `hit` or
    /// `miss`.
    locate = 8,
    /// A located object read and to be written again (key, the record's
    /// seq as a u64, meta, body), if still the key's. Answered `ack`.
    rewrite = 9,
    /// An object whose body the burrow writes itself: key, meta, the
    /// body's length (u64) and CRC (u32). Answered `write_at` or `ack`.
    put = 10,
    /// A `put`'s body written (1) or not (0), with its id. Unanswered.
    written = 11,
    /// From version 6, the answer to `hold` (its id): no keep, freshen,
    /// drop, put or rewrite is sent from here.
    holding = 12,
    /// In place of a hello: a new cache process taking the stores over
    /// (`Successor`, JSON; docs/shared-cache.md, "Upgrading the cache
    /// process"). Then `serving`, once it serves on the socket's path.
    successor = 32,
    serving = 33,

    // The cache process's.
    hello_ok = 64,
    ack = 65,
    dropped = 66,
    miss = 67,
    hit = 68,
    stats_reply = 69,
    /// Why the connection ends (a string).
    err = 70,
    /// Another burrow dropped the key (a string): out of memory with it,
    /// and answer `evicted`.
    evict = 71,
    /// `Located`.
    located = 72,
    /// `Stores` (JSON), with the files (above).
    stores = 73,
    /// `WriteAt`.
    write_at = 74,
    /// From version 5, right after `stores`: the shared index
    /// (`shared_index.zig`), its memfd passed with it; an empty payload
    /// and no fd when there is none.
    index = 75,
    /// From version 6: hold every change until `moved` (answer `holding`).
    hold = 76,
    /// From version 6: the stores have a new cache process, on the same
    /// path: connect to it, send it what was held, and end this
    /// connection once everything sent on it is answered.
    moved = 77,
    /// To a successor: `Frozen` (JSON), with the limits' memfd and the
    /// stores' files. Nothing is written by this process from here.
    frozen = 78,
    _,
};

pub const header_len = 16;

pub const Header = struct {
    len: u32,
    kind: Kind,
    id: u64,

    pub fn encode(h: Header) [header_len]u8 {
        var b: [header_len]u8 = @splat(0);
        std.mem.writeInt(u32, b[0..4], h.len, .little);
        b[4] = @backingInt(h.kind);
        std.mem.writeInt(u64, b[8..16], h.id, .little);
        return b;
    }

    pub fn decode(b: *const [header_len]u8) error{BadFrame}!Header {
        if (b[5] != 0 or b[6] != 0 or b[7] != 0) return error.BadFrame;
        return .{
            .len = std.mem.readInt(u32, b[0..4], .little),
            .kind = @fromBackingInt(@intCast(b[4])),
            .id = std.mem.readInt(u64, b[8..16], .little),
        };
    }
};

/// What either end accepts from the other.
pub const Limits = struct {
    max_key: u32 = 64 * 1024,
    max_meta: u32 = 1 << 20,
    max_body: u64,
    /// The largest frame: an object at its largest.
    pub fn maxFrame(l: Limits) u64 {
        return 4 + @as(u64, l.max_key) + 4 + l.max_meta + l.max_body;
    }
};

pub const ReadError = error{ BadFrame, FrameTooLarge, EndOfStream, ReadFailed, OutOfMemory };

/// Reads one frame's header; `maxFrame` bounds its length.
pub fn readHeader(r: *Io.Reader, limits: Limits) ReadError!Header {
    const b = try r.takeArray(header_len);
    const h = try Header.decode(b);
    if (h.len > limits.maxFrame()) return error.FrameTooLarge;
    return h;
}

pub fn writeHeader(w: *Io.Writer, h: Header) Io.Writer.Error!void {
    try w.writeAll(&h.encode());
}

/// A string at the start of a payload, the payload's length so far
/// counted down in `left`.
pub fn readString(r: *Io.Reader, gpa: std.mem.Allocator, left: *u64, max: u32) ReadError![]u8 {
    if (left.* < 4) return error.BadFrame;
    const n = try r.takeInt(u32, .little);
    left.* -= 4;
    if (n > max or n > left.*) return error.BadFrame;
    const s = try gpa.alloc(u8, n);
    errdefer gpa.free(s);
    try r.readSliceAll(s);
    left.* -= n;
    return s;
}

pub fn writeString(w: *Io.Writer, s: []const u8) Io.Writer.Error!void {
    try w.writeInt(u32, @intCast(s.len), .little);
    try w.writeAll(s);
}

/// Skips what is left of a payload.
pub fn skip(r: *Io.Reader, left: u64) ReadError!void {
    try r.discardAll64(left);
}

/// A frame of one string (`hello`'s name, `err`'s reason, `drop`'s and
/// `find`'s key) and nothing else.
pub fn writeStringFrame(w: *Io.Writer, kind: Kind, id: u64, s: []const u8) Io.Writer.Error!void {
    try writeHeader(w, .{ .len = @intCast(4 + s.len), .kind = kind, .id = id });
    try writeString(w, s);
}

/// The hello's payload: the version, a flag, and the name (laid out alike
/// from `min_version` to `version`).
pub fn writeHello(w: *Io.Writer, kind: Kind, name: ?[]const u8, instance: u64) Io.Writer.Error!void {
    return writeHelloAs(w, kind, version, name, instance);
}

pub fn writeHelloAs(w: *Io.Writer, kind: Kind, v: u16, name: ?[]const u8, instance: u64) Io.Writer.Error!void {
    const s = name orelse "";
    try writeHeader(w, .{ .len = @intCast(2 + 1 + 4 + s.len + 8), .kind = kind, .id = 0 });
    try w.writeInt(u16, v, .little);
    try w.writeByte(@intFromBool(name != null));
    try writeString(w, s);
    try w.writeInt(u64, instance, .little);
}

pub const Hello = struct { version: u16, name: ?[]u8, instance: u64 = 0 };

pub fn readHello(r: *Io.Reader, gpa: std.mem.Allocator, h: Header) ReadError!Hello {
    var left: u64 = h.len;
    if (left < 3) return error.BadFrame;
    const v = try r.takeInt(u16, .little);
    const given = try r.takeByte();
    left -= 3;
    // Another version's hello may be laid out otherwise: only its version
    // is read, for the answer to say so.
    if (v < min_version or v > version) {
        try skip(r, left);
        return .{ .version = v, .name = null };
    }
    const name = try readString(r, gpa, &left, 1024);
    errdefer gpa.free(name);
    if (left != 8) return error.BadFrame;
    const instance = try r.takeInt(u64, .little);
    if (given == 0) {
        gpa.free(name);
        return .{ .version = v, .name = null, .instance = instance };
    }
    return .{ .version = v, .name = name, .instance = instance };
}

/// A `located` answer: which store, its entry for the key, and whether to
/// `rewrite`.
pub const Located = struct {
    tier: u32,
    rewrite: bool,
    seq: u64,
    off: u64,
    len: u64,
    body_seq: u64,
    body_off: u64,

    pub const len_bytes = 48;

    pub fn encode(l: Located) [len_bytes]u8 {
        var b: [len_bytes]u8 = @splat(0);
        std.mem.writeInt(u32, b[0..4], l.tier, .little);
        b[4] = @intFromBool(l.rewrite);
        inline for (.{ "seq", "off", "len", "body_seq", "body_off" }, 0..) |f, i|
            std.mem.writeInt(u64, b[8 + i * 8 ..][0..8], @field(l, f), .little);
        return b;
    }

    pub fn decode(b: *const [len_bytes]u8) Located {
        var l: Located = .{ .tier = std.mem.readInt(u32, b[0..4], .little), .rewrite = b[4] != 0, .seq = 0, .off = 0, .len = 0, .body_seq = 0, .body_off = 0 };
        inline for (.{ "seq", "off", "len", "body_seq", "body_off" }, 0..) |f, i|
            @field(l, f) = std.mem.readInt(u64, b[8 + i * 8 ..][0..8], .little);
        return l;
    }
};

/// A `write_at` answer: which store, where in it the body goes, and the
/// record's seq.
pub const WriteAt = struct {
    tier: u32,
    at: u64,
    seq: u64,

    pub const len_bytes = 24;

    pub fn encode(x: WriteAt) [len_bytes]u8 {
        var b: [len_bytes]u8 = @splat(0);
        std.mem.writeInt(u32, b[0..4], x.tier, .little);
        std.mem.writeInt(u64, b[8..16], x.at, .little);
        std.mem.writeInt(u64, b[16..24], x.seq, .little);
        return b;
    }

    pub fn decode(b: *const [len_bytes]u8) WriteAt {
        return .{ .tier = std.mem.readInt(u32, b[0..4], .little), .at = std.mem.readInt(u64, b[8..16], .little), .seq = std.mem.readInt(u64, b[16..24], .little) };
    }
};

/// A `put` frame: key, meta, the body's length and CRC.
pub fn writePut(w: *Io.Writer, id: u64, key: []const u8, m: []const u8, body_len: u64, body_crc: u32) Io.Writer.Error!void {
    try writeHeader(w, .{ .len = @intCast(4 + key.len + 4 + m.len + 12), .kind = .put, .id = id });
    try writeString(w, key);
    try writeString(w, m);
    try w.writeInt(u64, body_len, .little);
    try w.writeInt(u32, body_crc, .little);
}

/// A `stores` frame's JSON: each store's id (hex), in the files' order,
/// and whether bodies are checked against their CRCs.
pub const Stores = struct {
    verify_bodies: bool,
    store_ids: []const []const u8,
};

/// The successor exchange's own version: the two cache processes are of
/// different versions by definition.
pub const successor_version: u16 = 1;

/// A successor's ask: its config's stores, in its order (hex ids; the
/// stores it can read).
pub const Successor = struct {
    version: u16,
    store_ids: []const []const u8,
};

/// The stores handed over, in the order of the files passed after the
/// limits' memfd (the old process's order, which the new one keeps: the
/// limits are by it).
pub const Frozen = struct {
    version: u16,
    store_ids: []const []const u8,
};

/// The most stores one `stores` frame passes.
pub const max_stores = 64;

/// SCM_RIGHTS control data passing `fds`, in `buf`.
pub fn rightsControl(buf: []align(Io.net.cmsg_align) u8, fds: []const std.posix.fd_t) []const u8 {
    const data_len = fds.len * @sizeOf(std.posix.fd_t);
    const hdr: *align(Io.net.cmsg_align) std.os.linux.cmsghdr = @ptrCast(buf.ptr);
    hdr.* = .{ .len = Io.net.cmsg.len(data_len), .level = std.os.linux.SOL.SOCKET, .type = std.os.linux.SCM.RIGHTS };
    @memcpy(Io.net.cmsg.data(hdr)[0..data_len], std.mem.sliceAsBytes(fds));
    return buf[0..Io.net.cmsg.space(data_len)];
}

pub const control_space = Io.net.cmsg.space((max_stores + 1) * @sizeOf(std.posix.fd_t));

/// The fds an SCM_RIGHTS message in `control` passed, into `out`; any
/// past `out.len` are closed.
pub fn takeRights(control: []align(Io.net.cmsg_align) u8, out: []std.posix.fd_t) usize {
    var it: Io.net.cmsg.Iterator = .{ .control = control };
    var n: usize = 0;
    while (it.next()) |m| {
        if (m.header.level != std.os.linux.SOL.SOCKET or m.header.type != std.os.linux.SCM.RIGHTS) continue;
        const fds = std.mem.bytesAsSlice(std.posix.fd_t, m.data[0 .. m.data.len - m.data.len % @sizeOf(std.posix.fd_t)]);
        for (fds) |fd| {
            if (n < out.len) {
                out[n] = fd;
                n += 1;
            } else _ = std.os.linux.close(fd);
        }
    }
    return n;
}

/// An object frame (`keep`, `freshen`): key, meta, body.
pub fn writeObject(w: *Io.Writer, kind: Kind, id: u64, key: []const u8, m: []const u8, body: []const u8) Io.Writer.Error!void {
    try writeHeader(w, .{ .len = @intCast(4 + key.len + 4 + m.len + body.len), .kind = kind, .id = id });
    try writeString(w, key);
    try writeString(w, m);
    try w.writeAll(body);
}

/// A `rewrite` frame: key, seq, meta, body.
pub fn writeRewrite(w: *Io.Writer, id: u64, key: []const u8, seq: u64, m: []const u8, body: []const u8) Io.Writer.Error!void {
    try writeHeader(w, .{ .len = @intCast(4 + key.len + 8 + 4 + m.len + body.len), .kind = .rewrite, .id = id });
    try writeString(w, key);
    try w.writeInt(u64, seq, .little);
    try writeString(w, m);
    try w.writeAll(body);
}

/// A `hit` frame: meta, body.
pub fn writeHit(w: *Io.Writer, id: u64, m: []const u8, body: []const u8) Io.Writer.Error!void {
    try writeHeader(w, .{ .len = @intCast(4 + m.len + body.len), .kind = .hit, .id = id });
    try writeString(w, m);
    try w.writeAll(body);
}

/// The metadata of `obj`, as a store record has it.
pub fn metaOf(obj: anytype) meta.Meta {
    return .{
        .code = obj.code,
        .origin_code = obj.origin_code,
        .storable = obj.storable,
        .request_time = obj.request_time,
        .response_time = obj.response_time,
        .proxy = obj.proxy,
        .req_fields = obj.req_fields,
        .resp_fields = obj.resp_fields,
    };
}

// ---------------------------------------------------------------- tests

const testing = std.testing;

test "a header goes and comes back; nonzero padding and an oversized frame are refused" {
    const h: Header = .{ .len = 1234, .kind = .find, .id = 0x0102030405060708 };
    const b = h.encode();
    const back = try Header.decode(&b);
    try testing.expectEqual(h.len, back.len);
    try testing.expectEqual(h.kind, back.kind);
    try testing.expectEqual(h.id, back.id);
    var bad = b;
    bad[6] = 1;
    try testing.expectError(error.BadFrame, Header.decode(&bad));

    const limits: Limits = .{ .max_body = 100 };
    var big = (Header{ .len = @intCast(limits.maxFrame() + 1), .kind = .keep, .id = 1 }).encode();
    var r: Io.Reader = .fixed(&big);
    try testing.expectError(error.FrameTooLarge, readHeader(&r, limits));
}

test "hello and an object frame read back; a string past its frame is refused" {
    var buf: [512]u8 = undefined;
    var w: Io.Writer = .fixed(&buf);
    try writeHello(&w, .hello, "media", 0xfeed);
    try writeObject(&w, .keep, 7, "GET:http://k/1", "META", "body!");
    try writeStringFrame(&w, .find, 8, "GET:http://k/2");

    var r: Io.Reader = .fixed(w.buffered());
    const limits: Limits = .{ .max_body = 1 << 20 };
    const hh = try readHeader(&r, limits);
    try testing.expectEqual(Kind.hello, hh.kind);
    const hello = try readHello(&r, testing.allocator, hh);
    defer if (hello.name) |n| testing.allocator.free(n);
    try testing.expectEqual(version, hello.version);
    try testing.expectEqualStrings("media", hello.name.?);
    try testing.expectEqual(@as(u64, 0xfeed), hello.instance);

    const kh = try readHeader(&r, limits);
    try testing.expectEqual(Kind.keep, kh.kind);
    try testing.expectEqual(@as(u64, 7), kh.id);
    var left: u64 = kh.len;
    const key = try readString(&r, testing.allocator, &left, limits.max_key);
    defer testing.allocator.free(key);
    const m = try readString(&r, testing.allocator, &left, limits.max_meta);
    defer testing.allocator.free(m);
    try testing.expectEqualStrings("GET:http://k/1", key);
    try testing.expectEqualStrings("META", m);
    var body: [5]u8 = undefined;
    try testing.expectEqual(@as(u64, 5), left);
    try r.readSliceAll(&body);
    try testing.expectEqualStrings("body!", &body);

    const fh = try readHeader(&r, limits);
    left = fh.len;
    const k2 = try readString(&r, testing.allocator, &left, limits.max_key);
    defer testing.allocator.free(k2);
    try testing.expectEqualStrings("GET:http://k/2", k2);

    // A string longer than what is left of its frame.
    var bad_buf: [64]u8 = undefined;
    var bw: Io.Writer = .fixed(&bad_buf);
    try writeString(&bw, "twelve bytes");
    var br: Io.Reader = .fixed(bw.buffered());
    var short: u64 = 10;
    try testing.expectError(error.BadFrame, readString(&br, testing.allocator, &short, 1024));
}
