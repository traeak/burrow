//! A record's metadata: the stored fields of burrow's `CacheObj` (its
//! status codes, times and header fields), length-prefixed and versioned.

const std = @import("std");
const Field = @import("../http.zig").Field;

pub const version: u8 = 1;

pub const Meta = struct {
    /// The status sent to clients.
    code: u16,
    /// The status the parent answered (304 after a revalidation).
    origin_code: u16,
    storable: bool,
    /// RFC 9111 §4.2.3's request_time and response_time (seconds).
    request_time: i64,
    response_time: i64,
    /// The parent's proxy host, for the event log.
    proxy: []const u8,
    /// The request that fetched it (for Vary).
    req_fields: []const Field,
    /// The stored response fields.
    resp_fields: []const Field,

    pub fn encodedLen(m: Meta) usize {
        var n: usize = 1 + 2 + 2 + 1 + 8 + 8 + 4 + m.proxy.len + 4 + 4;
        for (m.req_fields) |f| n += 8 + f.name.len + f.value.len;
        for (m.resp_fields) |f| n += 8 + f.name.len + f.value.len;
        return n;
    }

    /// Allocates the encoding.
    pub fn encode(m: Meta, gpa: std.mem.Allocator) ![]u8 {
        const out = try gpa.alloc(u8, m.encodedLen());
        var w: Writer = .{ .b = out };
        w.int(u8, version);
        w.int(u16, m.code);
        w.int(u16, m.origin_code);
        w.int(u8, @intFromBool(m.storable));
        w.int(i64, m.request_time);
        w.int(i64, m.response_time);
        w.str(m.proxy);
        w.fields(m.req_fields);
        w.fields(m.resp_fields);
        std.debug.assert(w.at == out.len);
        return out;
    }

    pub const DecodeError = error{ BadMeta, UnknownMetaVersion, OutOfMemory };

    /// The furthest a time is taken to be from 1970, in seconds (some
    /// 35,000 years): ages are differences of them (RFC 9111 §4.2.3),
    /// which cannot wrap within it.
    const max_time = 1 << 40;

    /// Whether `code` is a status a stored response may have: three
    /// digits (RFC 9110 §15), and not the interim 100, which cannot be
    /// sent as an answer; or 0, of a record that is no response (a
    /// block's, a list of variants).
    fn goodCode(code: u16) bool {
        return code == 0 or (100 < code and code < 1000);
    }

    fn goodTime(t: i64) bool {
        return -max_time <= t and t <= max_time;
    }

    /// Decodes `b`; strings point into it, field slices are allocated.
    pub fn decode(arena: std.mem.Allocator, b: []const u8) DecodeError!Meta {
        var r: Reader = .{ .b = b };
        if (try r.int(u8) != version) return error.UnknownMetaVersion;
        const m: Meta = .{
            .code = try r.int(u16),
            .origin_code = try r.int(u16),
            .storable = try r.int(u8) != 0,
            .request_time = try r.int(i64),
            .response_time = try r.int(i64),
            .proxy = try r.str(),
            .req_fields = try r.fields(arena),
            .resp_fields = try r.fields(arena),
        };
        if (r.at != b.len) return error.BadMeta;
        // As much as is trusted of what is read: the CRC is no proof
        // (`format.Header.decode`).
        if (!goodCode(m.code) or !goodCode(m.origin_code) or !goodTime(m.request_time) or !goodTime(m.response_time)) return error.BadMeta;
        return m;
    }
};

const Writer = struct {
    b: []u8,
    at: usize = 0,

    fn int(w: *Writer, comptime T: type, v: T) void {
        std.mem.writeInt(T, w.b[w.at..][0..@sizeOf(T)], v, .little);
        w.at += @sizeOf(T);
    }

    fn str(w: *Writer, s: []const u8) void {
        w.int(u32, @intCast(s.len));
        @memcpy(w.b[w.at..][0..s.len], s);
        w.at += s.len;
    }

    fn fields(w: *Writer, fs: []const Field) void {
        w.int(u32, @intCast(fs.len));
        for (fs) |f| {
            w.str(f.name);
            w.str(f.value);
        }
    }
};

const Reader = struct {
    b: []const u8,
    at: usize = 0,

    fn int(r: *Reader, comptime T: type) error{BadMeta}!T {
        if (r.b.len - r.at < @sizeOf(T)) return error.BadMeta;
        defer r.at += @sizeOf(T);
        return std.mem.readInt(T, r.b[r.at..][0..@sizeOf(T)], .little);
    }

    fn str(r: *Reader) error{BadMeta}![]const u8 {
        const n = try r.int(u32);
        if (r.b.len - r.at < n) return error.BadMeta;
        defer r.at += n;
        return r.b[r.at..][0..n];
    }

    fn fields(r: *Reader, arena: std.mem.Allocator) error{ BadMeta, OutOfMemory }![]Field {
        const n = try r.int(u32);
        // Each field takes at least 8 bytes: a count past that is damage.
        if (n > (r.b.len - r.at) / 8) return error.BadMeta;
        const fs = try arena.alloc(Field, n);
        for (fs) |*f| f.* = .{ .name = try r.str(), .value = try r.str() };
        return fs;
    }
};

test "metadata round trip" {
    var arena_state: std.heap.ArenaAllocator = .init(std.testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    const m: Meta = .{
        .code = 200,
        .origin_code = 304,
        .storable = true,
        .request_time = 1700000000,
        .response_time = 1700000001,
        .proxy = "parent.example:8080",
        .req_fields = &.{.{ .name = "Accept-Encoding", .value = "gzip" }},
        .resp_fields = &.{ .{ .name = "Content-Type", .value = "text/plain" }, .{ .name = "Vary", .value = "Accept-Encoding" } },
    };
    const b = try m.encode(arena);
    const back = try Meta.decode(arena, b);
    try std.testing.expectEqual(m.code, back.code);
    try std.testing.expectEqual(m.origin_code, back.origin_code);
    try std.testing.expectEqual(m.response_time, back.response_time);
    try std.testing.expectEqualStrings(m.proxy, back.proxy);
    try std.testing.expectEqual(2, back.resp_fields.len);
    try std.testing.expectEqualStrings("Accept-Encoding", back.resp_fields[1].value);
    try std.testing.expectError(error.BadMeta, Meta.decode(arena, b[0 .. b.len - 1]));
    const longer = try std.mem.concat(arena, u8, &.{ b, &[_]u8{0} });
    try std.testing.expectError(error.BadMeta, Meta.decode(arena, longer));
    // A status that is none, a time no clock has: refused.
    for ([_]u16{ 100, 1000, 65535 }) |code| {
        var bad = m;
        bad.code = code;
        try std.testing.expectError(error.BadMeta, Meta.decode(arena, try bad.encode(arena)));
        bad = m;
        bad.origin_code = code;
        try std.testing.expectError(error.BadMeta, Meta.decode(arena, try bad.encode(arena)));
    }
    for ([_]i64{ Meta.max_time + 1, -Meta.max_time - 1, std.math.minInt(i64), std.math.maxInt(i64) }) |t| {
        var bad = m;
        bad.request_time = t;
        try std.testing.expectError(error.BadMeta, Meta.decode(arena, try bad.encode(arena)));
        bad = m;
        bad.response_time = t;
        try std.testing.expectError(error.BadMeta, Meta.decode(arena, try bad.encode(arena)));
    }
}
