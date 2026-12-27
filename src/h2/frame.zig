//! HTTP/2 frames (RFC 9113 §4, §6), as a server reads and writes them.
//! Pure: a frame header from 9 bytes, a frame from its header and
//! payload, frames written to a `std.Io.Writer`; no I/O of its own.
//!
//! What a frame breaks is an error whose name says its scope, connection
//! or stream, and `failure` gives its code (§5.4, §7). The connection
//! layer answers a connection error with GOAWAY and a stream error with
//! RST_STREAM. Rules that need a stream's state (§5.1) are the connection
//! layer's; those a frame breaks alone are checked here.

const std = @import("std");

/// What a client sends first (§3.4), before its SETTINGS.
pub const preface = "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";

pub const header_len = 9;

/// The largest frame payload either side may refuse to go below, and the
/// size frames have until a peer's SETTINGS_MAX_FRAME_SIZE says more
/// (§4.2, §6.5.2).
pub const min_max_frame_size = 1 << 14;
pub const max_max_frame_size = (1 << 24) - 1;
/// The largest a flow-control window may be (§6.9.1).
pub const max_window = (1 << 31) - 1;

pub const Type = enum(u8) {
    data = 0x0,
    headers = 0x1,
    priority = 0x2,
    rst_stream = 0x3,
    settings = 0x4,
    push_promise = 0x5,
    ping = 0x6,
    goaway = 0x7,
    window_update = 0x8,
    continuation = 0x9,
    _,
};

pub const flags = struct {
    pub const end_stream = 0x1;
    pub const ack = 0x1;
    pub const end_headers = 0x4;
    pub const padded = 0x8;
    pub const priority = 0x20;
};

/// Error codes (§7). Unknown codes are kept: §7 says they are not to
/// trigger special behaviour, and may be treated as INTERNAL_ERROR.
pub const ErrorCode = enum(u32) {
    no_error = 0x0,
    protocol_error = 0x1,
    internal_error = 0x2,
    flow_control_error = 0x3,
    settings_timeout = 0x4,
    stream_closed = 0x5,
    frame_size_error = 0x6,
    refused_stream = 0x7,
    cancel = 0x8,
    compression_error = 0x9,
    connect_error = 0xa,
    enhance_your_calm = 0xb,
    inadequate_security = 0xc,
    http_1_1_required = 0xd,
    _,
};

/// A frame's error. A connection error ends the connection (§5.4.1), a
/// stream error only the frame's stream (§5.4.2).
pub const Error = error{
    ConnectionProtocolError,
    ConnectionFrameSizeError,
    ConnectionFlowControlError,
    /// A field block over the bytes or frames allowed (§10.5): it cannot
    /// be skipped without decoding it, so the connection goes.
    ConnectionEnhanceYourCalm,
    StreamProtocolError,
    StreamFrameSizeError,
};

pub const Failure = struct {
    code: ErrorCode,
    connection: bool,
};

/// The code and scope of a frame's error.
pub fn failure(err: Error) Failure {
    return switch (err) {
        error.ConnectionProtocolError => .{ .code = .protocol_error, .connection = true },
        error.ConnectionFrameSizeError => .{ .code = .frame_size_error, .connection = true },
        error.ConnectionFlowControlError => .{ .code = .flow_control_error, .connection = true },
        error.ConnectionEnhanceYourCalm => .{ .code = .enhance_your_calm, .connection = true },
        error.StreamProtocolError => .{ .code = .protocol_error, .connection = false },
        error.StreamFrameSizeError => .{ .code = .frame_size_error, .connection = false },
    };
}

/// A frame header (§4.1).
pub const Header = struct {
    length: u24,
    type: Type,
    flags: u8,
    /// The reserved bit is dropped (§4.1: ignored on receipt).
    stream: u31,

    pub fn parse(b: *const [header_len]u8) Header {
        return .{
            .length = std.mem.readInt(u24, b[0..3], .big),
            .type = @fromBackingInt(@intCast(b[3])),
            .flags = b[4],
            .stream = @truncate(std.mem.readInt(u32, b[5..9], .big)),
        };
    }

    pub fn bytes(h: Header) [header_len]u8 {
        var b: [header_len]u8 = undefined;
        std.mem.writeInt(u24, b[0..3], h.length, .big);
        b[3] = @backingInt(h.type);
        b[4] = h.flags;
        std.mem.writeInt(u32, b[5..9], h.stream, .big);
        return b;
    }

    /// Checks the length against this side's SETTINGS_MAX_FRAME_SIZE
    /// before the payload is read (§4.2). Any oversized frame is taken as
    /// a connection error: §4.2 requires it for most types, §5.4.1 allows
    /// it for the rest, and the payload is not worth reading to skip.
    pub fn checkLength(h: Header, max_frame_size: u24) Error!void {
        if (h.length > max_frame_size) return error.ConnectionFrameSizeError;
    }
};

pub const Frame = union(enum) {
    data: Data,
    headers: Headers,
    /// Read and dropped: RFC 9113 deprecates its signals (§5.3.2).
    priority: u31,
    rst_stream: struct { stream: u31, code: ErrorCode },
    settings: SettingsFrame,
    ping: Ping,
    goaway: GoAway,
    window_update: struct { stream: u31, increment: u31 },
    continuation: Continuation,
    /// A frame of a type not known, to be dropped (§4.1, §5.5).
    unknown,

    pub const Data = struct {
        stream: u31,
        end_stream: bool,
        data: []const u8,
        /// The whole payload's length, padding included: what flow
        /// control counts (§6.1, §6.9).
        flow_length: u24,
    };
    pub const Headers = struct {
        stream: u31,
        end_stream: bool,
        end_headers: bool,
        fragment: []const u8,
    };
    pub const SettingsFrame = struct {
        ack: bool,
        /// Whole 6-byte parameters, checked: see `Settings.iterator`.
        params: []const u8,

        pub fn iterator(s: SettingsFrame) SettingsIterator {
            return .{ .rest = s.params };
        }
    };
    pub const Ping = struct { ack: bool, data: [8]u8 };
    pub const GoAway = struct { last_stream: u31, code: ErrorCode, debug: []const u8 };
    pub const Continuation = struct {
        stream: u31,
        end_headers: bool,
        fragment: []const u8,
    };

    /// Parses a frame's payload; `payload` is `h.length` bytes, and the
    /// frame refers to it.
    pub fn parse(h: Header, payload: []const u8) Error!Frame {
        std.debug.assert(payload.len == h.length);
        switch (h.type) {
            .data => {
                // §6.1.
                if (h.stream == 0) return error.ConnectionProtocolError;
                return .{ .data = .{
                    .stream = h.stream,
                    .end_stream = h.flags & flags.end_stream != 0,
                    .data = try unpad(h, payload, 0),
                    .flow_length = h.length,
                } };
            },
            .headers => {
                // §6.2.
                if (h.stream == 0) return error.ConnectionProtocolError;
                const prio: usize = if (h.flags & flags.priority != 0) 5 else 0;
                return .{ .headers = .{
                    .stream = h.stream,
                    .end_stream = h.flags & flags.end_stream != 0,
                    .end_headers = h.flags & flags.end_headers != 0,
                    .fragment = try unpad(h, payload, prio),
                } };
            },
            .priority => {
                // §6.3.
                if (h.stream == 0) return error.ConnectionProtocolError;
                if (payload.len != 5) return error.StreamFrameSizeError;
                return .{ .priority = h.stream };
            },
            .rst_stream => {
                // §6.4.
                if (h.stream == 0) return error.ConnectionProtocolError;
                if (payload.len != 4) return error.ConnectionFrameSizeError;
                return .{ .rst_stream = .{ .stream = h.stream, .code = @fromBackingInt(@intCast(std.mem.readInt(u32, payload[0..4], .big))) } };
            },
            .settings => {
                // §6.5.
                if (h.stream != 0) return error.ConnectionProtocolError;
                const ack = h.flags & flags.ack != 0;
                if (ack and payload.len != 0) return error.ConnectionFrameSizeError;
                if (payload.len % 6 != 0) return error.ConnectionFrameSizeError;
                var it: SettingsIterator = .{ .rest = payload };
                while (it.next()) |p| try p.check();
                return .{ .settings = .{ .ack = ack, .params = payload } };
            },
            // §8.4: a client cannot push; a server takes PUSH_PROMISE as a
            // connection error.
            .push_promise => return error.ConnectionProtocolError,
            .ping => {
                // §6.7.
                if (h.stream != 0) return error.ConnectionProtocolError;
                if (payload.len != 8) return error.ConnectionFrameSizeError;
                return .{ .ping = .{ .ack = h.flags & flags.ack != 0, .data = payload[0..8].* } };
            },
            .goaway => {
                // §6.8.
                if (h.stream != 0) return error.ConnectionProtocolError;
                if (payload.len < 8) return error.ConnectionFrameSizeError;
                return .{ .goaway = .{
                    .last_stream = @truncate(std.mem.readInt(u32, payload[0..4], .big)),
                    .code = @fromBackingInt(@intCast(std.mem.readInt(u32, payload[4..8], .big))),
                    .debug = payload[8..],
                } };
            },
            .window_update => {
                // §6.9.
                if (payload.len != 4) return error.ConnectionFrameSizeError;
                const increment: u31 = @truncate(std.mem.readInt(u32, payload[0..4], .big));
                if (increment == 0) return if (h.stream == 0) error.ConnectionProtocolError else error.StreamProtocolError;
                return .{ .window_update = .{ .stream = h.stream, .increment = increment } };
            },
            .continuation => {
                // §6.10.
                if (h.stream == 0) return error.ConnectionProtocolError;
                return .{ .continuation = .{
                    .stream = h.stream,
                    .end_headers = h.flags & flags.end_headers != 0,
                    .fragment = payload,
                } };
            },
            _ => return .unknown,
        }
    }
};

/// A DATA or HEADERS payload without its padding (§6.1, §6.2) and the
/// `skip` bytes after the pad length (HEADERS' priority fields).
fn unpad(h: Header, payload: []const u8, skip: usize) Error![]const u8 {
    var p = payload;
    var pad: usize = 0;
    if (h.flags & flags.padded != 0) {
        // No room for the pad length: too small for the mandatory data.
        if (p.len < 1) return error.ConnectionFrameSizeError;
        pad = p[0];
        p = p[1..];
    }
    if (p.len < skip) return error.ConnectionFrameSizeError;
    p = p[skip..];
    // "If the length of the padding is the length of the frame payload or
    // greater": a connection error.
    if (pad > p.len) return error.ConnectionProtocolError;
    return p[0 .. p.len - pad];
}

pub const Setting = enum(u16) {
    header_table_size = 0x1,
    enable_push = 0x2,
    max_concurrent_streams = 0x3,
    initial_window_size = 0x4,
    max_frame_size = 0x5,
    max_header_list_size = 0x6,
    _,
};

pub const Param = struct {
    id: Setting,
    value: u32,

    /// §6.5.2's bounds. As a server's, enable_push 1 from a client is
    /// allowed (it is the initial value, of no effect on a server).
    fn check(p: Param) Error!void {
        switch (p.id) {
            .enable_push => if (p.value > 1) return error.ConnectionProtocolError,
            .initial_window_size => if (p.value > max_window) return error.ConnectionFlowControlError,
            .max_frame_size => if (p.value < min_max_frame_size or p.value > max_max_frame_size)
                return error.ConnectionProtocolError,
            else => {},
        }
    }
};

pub const SettingsIterator = struct {
    rest: []const u8,

    pub fn next(it: *SettingsIterator) ?Param {
        if (it.rest.len < 6) return null;
        defer it.rest = it.rest[6..];
        return .{
            .id = @fromBackingInt(@intCast(std.mem.readInt(u16, it.rest[0..2], .big))),
            .value = std.mem.readInt(u32, it.rest[2..6], .big),
        };
    }
};

/// A peer's settings: the initial values (§6.5.2), then each SETTINGS
/// frame applied in order (§6.5.3).
pub const Settings = struct {
    header_table_size: u32 = 4096,
    enable_push: bool = true,
    /// No limit at first.
    max_concurrent_streams: u32 = std.math.maxInt(u32),
    initial_window_size: u31 = 65535,
    max_frame_size: u24 = min_max_frame_size,
    /// No limit at first.
    max_header_list_size: u32 = std.math.maxInt(u32),

    /// Applies a SETTINGS frame that `Frame.parse` checked. Unknown
    /// settings are ignored (§6.5.2).
    pub fn apply(s: *Settings, f: Frame.SettingsFrame) void {
        var it = f.iterator();
        while (it.next()) |p| switch (p.id) {
            .header_table_size => s.header_table_size = p.value,
            .enable_push => s.enable_push = p.value == 1,
            .max_concurrent_streams => s.max_concurrent_streams = p.value,
            .initial_window_size => s.initial_window_size = @intCast(p.value),
            .max_frame_size => s.max_frame_size = @intCast(p.value),
            .max_header_list_size => s.max_header_list_size = p.value,
            _ => {},
        };
    }
};

/// Gathers a field block from a HEADERS frame and the CONTINUATION frames
/// after it (§4.3, §6.10), into a buffer of its own; bounded in bytes and
/// in frames, as an endless run of CONTINUATION is a known attack.
pub const FieldBlock = struct {
    buf: std.ArrayList(u8) = .empty,
    /// The stream whose block is open, or 0.
    stream: u31 = 0,
    end_stream: bool = false,
    frames: u32 = 0,
    max_bytes: usize,
    max_frames: u32,

    pub fn deinit(b: *FieldBlock, gpa: std.mem.Allocator) void {
        b.buf.deinit(gpa);
    }

    /// A block is open: until it ends, only CONTINUATION frames for its
    /// stream may come (§4.3, §6.10); see `check`.
    pub fn open(b: *const FieldBlock) bool {
        return b.stream != 0;
    }

    /// Checks a frame header against an open block: the frame must be its
    /// CONTINUATION, and a CONTINUATION needs an open block (§6.10).
    pub fn check(b: *const FieldBlock, h: Header) Error!void {
        if (h.type == .continuation) {
            if (h.stream != b.stream or b.stream == 0) return error.ConnectionProtocolError;
        } else if (b.open()) return error.ConnectionProtocolError;
    }

    /// Takes a HEADERS frame; returns the whole block if it ends here.
    pub fn begin(b: *FieldBlock, gpa: std.mem.Allocator, f: Frame.Headers) (Error || error{OutOfMemory})!?[]const u8 {
        std.debug.assert(!b.open());
        b.buf.clearRetainingCapacity();
        b.stream = f.stream;
        b.end_stream = f.end_stream;
        b.frames = 0;
        return b.add(gpa, f.fragment, f.end_headers);
    }

    /// Takes a CONTINUATION frame that `check` passed.
    pub fn more(b: *FieldBlock, gpa: std.mem.Allocator, f: Frame.Continuation) (Error || error{OutOfMemory})!?[]const u8 {
        std.debug.assert(f.stream == b.stream);
        return b.add(gpa, f.fragment, f.end_headers);
    }

    fn add(b: *FieldBlock, gpa: std.mem.Allocator, fragment: []const u8, end: bool) (Error || error{OutOfMemory})!?[]const u8 {
        b.frames += 1;
        if (b.frames > b.max_frames or b.buf.items.len + fragment.len > b.max_bytes)
            return error.ConnectionEnhanceYourCalm;
        try b.buf.appendSlice(gpa, fragment);
        if (!end) return null;
        b.stream = 0;
        return b.buf.items;
    }
};

// Writers. Frames go out with no padding and no unused flags (§4.1).

pub fn writeHeader(w: *std.Io.Writer, length: usize, t: Type, fl: u8, stream: u31) std.Io.Writer.Error!void {
    const h: Header = .{ .length = @intCast(length), .type = t, .flags = fl, .stream = stream };
    const b = h.bytes();
    try w.writeAll(&b);
}

fn be32(v: u32) [4]u8 {
    var b: [4]u8 = undefined;
    std.mem.writeInt(u32, &b, v, .big);
    return b;
}

/// Writes a field block as HEADERS and, past `max_frame_size` (the
/// peer's), CONTINUATION frames (§4.3).
pub fn writeHeaders(w: *std.Io.Writer, stream: u31, block: []const u8, end_stream: bool, max_frame_size: u24) std.Io.Writer.Error!void {
    std.debug.assert(stream != 0);
    var rest = block;
    var t: Type = .headers;
    while (true) {
        const n = @min(rest.len, max_frame_size);
        const last = n == rest.len;
        var fl: u8 = if (last) flags.end_headers else 0;
        if (t == .headers and end_stream) fl |= flags.end_stream;
        try writeHeader(w, n, t, fl, stream);
        try w.writeAll(rest[0..n]);
        if (last) return;
        rest = rest[n..];
        t = .continuation;
    }
}

/// Writes the header of a DATA frame of `length` bytes, to be followed by
/// them; `length` is at most the peer's max frame size.
pub fn writeDataHeader(w: *std.Io.Writer, stream: u31, length: u24, end_stream: bool) std.Io.Writer.Error!void {
    std.debug.assert(stream != 0);
    try writeHeader(w, length, .data, if (end_stream) flags.end_stream else 0, stream);
}

pub fn writeSettings(w: *std.Io.Writer, params: []const Param) std.Io.Writer.Error!void {
    try writeHeader(w, params.len * 6, .settings, 0, 0);
    for (params) |p| {
        var b: [6]u8 = undefined;
        std.mem.writeInt(u16, b[0..2], @backingInt(p.id), .big);
        std.mem.writeInt(u32, b[2..6], p.value, .big);
        try w.writeAll(&b);
    }
}

pub fn writeSettingsAck(w: *std.Io.Writer) std.Io.Writer.Error!void {
    try writeHeader(w, 0, .settings, flags.ack, 0);
}

pub fn writePing(w: *std.Io.Writer, data: [8]u8, ack: bool) std.Io.Writer.Error!void {
    try writeHeader(w, 8, .ping, if (ack) flags.ack else 0, 0);
    try w.writeAll(&data);
}

pub fn writeGoAway(w: *std.Io.Writer, last_stream: u31, code: ErrorCode, debug: []const u8) std.Io.Writer.Error!void {
    try writeHeader(w, 8 + debug.len, .goaway, 0, 0);
    try w.writeAll(&be32(last_stream));
    try w.writeAll(&be32(@backingInt(code)));
    try w.writeAll(debug);
}

pub fn writeRstStream(w: *std.Io.Writer, stream: u31, code: ErrorCode) std.Io.Writer.Error!void {
    std.debug.assert(stream != 0);
    try writeHeader(w, 4, .rst_stream, 0, stream);
    try w.writeAll(&be32(@backingInt(code)));
}

pub fn writeWindowUpdate(w: *std.Io.Writer, stream: u31, increment: u31) std.Io.Writer.Error!void {
    std.debug.assert(increment != 0);
    try writeHeader(w, 4, .window_update, 0, stream);
    try w.writeAll(&be32(increment));
}

// Tests.

const testing = std.testing;

fn hdr(length: u24, t: Type, fl: u8, stream: u32) [header_len]u8 {
    var b: [header_len]u8 = undefined;
    std.mem.writeInt(u24, b[0..3], length, .big);
    b[3] = @backingInt(t);
    b[4] = fl;
    std.mem.writeInt(u32, b[5..9], stream, .big);
    return b;
}

fn parseBytes(b: []const u8) Error!Frame {
    const h: Header = .parse(b[0..header_len]);
    return Frame.parse(h, b[header_len..]);
}

fn frameOf(comptime t: Type, fl: u8, stream: u32, payload: []const u8) Error!Frame {
    return Frame.parse(.parse(&hdr(@intCast(payload.len), t, fl, stream)), payload);
}

test "the frame header: round trip, the reserved bit ignored (§4.1)" {
    const h: Header = .parse(&hdr(0x123456, .headers, 0x25, 0x8000_0007));
    try testing.expectEqual(0x123456, h.length);
    try testing.expectEqual(Type.headers, h.type);
    try testing.expectEqual(0x25, h.flags);
    try testing.expectEqual(7, h.stream);
    try testing.expectEqualSlices(u8, &hdr(0x123456, .headers, 0x25, 7), &h.bytes());
    // Unknown types survive parsing and are dropped (§4.1, §5.5).
    try testing.expectEqual(Frame.unknown, try frameOf(@fromBackingInt(@intCast(0xfa)), 0xff, 1, "anything"));
    // §4.2: a frame over our SETTINGS_MAX_FRAME_SIZE.
    try Header.checkLength(.parse(&hdr(16384, .data, 0, 1)), 16384);
    try testing.expectError(error.ConnectionFrameSizeError, Header.checkLength(.parse(&hdr(16385, .data, 0, 1)), 16384));
}

test "DATA and HEADERS: padding, priority fields, stream 0 (§6.1, §6.2)" {
    // Unpadded, END_STREAM.
    var f = try frameOf(.data, flags.end_stream, 1, "hello");
    try testing.expectEqualStrings("hello", f.data.data);
    try testing.expect(f.data.end_stream);
    try testing.expectEqual(5, f.data.flow_length);
    // Padded: pad length 3, "hi", 3 zeros; flow control counts all 6.
    f = try frameOf(.data, flags.padded, 1, "\x03hi\x00\x00\x00");
    try testing.expectEqualStrings("hi", f.data.data);
    try testing.expectEqual(6, f.data.flow_length);
    // Padding filling all but the pad length: empty data, allowed.
    f = try frameOf(.data, flags.padded, 1, "\x02\x00\x00");
    try testing.expectEqualStrings("", f.data.data);
    // Padding the length of the payload or more: connection error.
    try testing.expectError(error.ConnectionProtocolError, frameOf(.data, flags.padded, 1, "\x03\x00\x00"));
    try testing.expectError(error.ConnectionFrameSizeError, frameOf(.data, flags.padded, 1, ""));
    try testing.expectError(error.ConnectionProtocolError, frameOf(.data, 0, 0, "x"));
    // HEADERS with priority fields (skipped) and padding.
    f = try frameOf(.headers, flags.padded | flags.priority | flags.end_headers, 3, "\x01\x80\x00\x00\x01\x10\x82\x00");
    try testing.expectEqualSlices(u8, "\x82", f.headers.fragment);
    try testing.expect(f.headers.end_headers);
    try testing.expect(!f.headers.end_stream);
    try testing.expectError(error.ConnectionFrameSizeError, frameOf(.headers, flags.priority, 3, "\x00\x00\x00"));
    try testing.expectError(error.ConnectionProtocolError, frameOf(.headers, flags.padded | flags.priority, 3, "\x01\x00\x00\x00\x00\x10"));
    try testing.expectError(error.ConnectionProtocolError, frameOf(.headers, 0, 0, "\x82"));
}

test "PRIORITY, RST_STREAM, PING, GOAWAY, WINDOW_UPDATE: sizes and streams (§6.3–§6.9)" {
    try testing.expectEqual(5, (try frameOf(.priority, 0, 5, "\x00\x00\x00\x01\x10")).priority);
    try testing.expectError(error.StreamFrameSizeError, frameOf(.priority, 0, 5, "\x00\x00\x00\x01"));
    try testing.expectError(error.ConnectionProtocolError, frameOf(.priority, 0, 0, "\x00\x00\x00\x01\x10"));

    const r = try frameOf(.rst_stream, 0, 5, "\x00\x00\x00\x08");
    try testing.expectEqual(ErrorCode.cancel, r.rst_stream.code);
    try testing.expectEqual(@as(ErrorCode, @fromBackingInt(@intCast(0x99))), (try frameOf(.rst_stream, 0, 5, "\x00\x00\x00\x99")).rst_stream.code);
    try testing.expectError(error.ConnectionFrameSizeError, frameOf(.rst_stream, 0, 5, "\x00\x00\x08"));
    try testing.expectError(error.ConnectionProtocolError, frameOf(.rst_stream, 0, 0, "\x00\x00\x00\x08"));

    const p = try frameOf(.ping, flags.ack, 0, "12345678");
    try testing.expect(p.ping.ack);
    try testing.expectEqualStrings("12345678", &p.ping.data);
    try testing.expectError(error.ConnectionFrameSizeError, frameOf(.ping, 0, 0, "1234567"));
    try testing.expectError(error.ConnectionProtocolError, frameOf(.ping, 0, 1, "12345678"));

    const g = try frameOf(.goaway, 0, 0, "\x80\x00\x00\x07\x00\x00\x00\x0bcalm down");
    try testing.expectEqual(7, g.goaway.last_stream);
    try testing.expectEqual(ErrorCode.enhance_your_calm, g.goaway.code);
    try testing.expectEqualStrings("calm down", g.goaway.debug);
    try testing.expectError(error.ConnectionFrameSizeError, frameOf(.goaway, 0, 0, "\x00\x00\x00\x07"));
    try testing.expectError(error.ConnectionProtocolError, frameOf(.goaway, 0, 1, "\x00\x00\x00\x07\x00\x00\x00\x00"));

    const u = try frameOf(.window_update, 0, 0, "\xff\xff\xff\xff");
    try testing.expectEqual(max_window, u.window_update.increment);
    try testing.expectError(error.StreamProtocolError, frameOf(.window_update, 0, 1, "\x00\x00\x00\x00"));
    try testing.expectError(error.ConnectionProtocolError, frameOf(.window_update, 0, 0, "\x80\x00\x00\x00"));
    try testing.expectError(error.ConnectionFrameSizeError, frameOf(.window_update, 0, 1, "\x00\x00\x01"));

    try testing.expectError(error.ConnectionProtocolError, frameOf(.push_promise, flags.end_headers, 1, "\x00\x00\x00\x02\x82"));
    try testing.expectError(error.ConnectionProtocolError, frameOf(.continuation, flags.end_headers, 0, "\x82"));
}

test "SETTINGS: checked, applied in order, unknown ones ignored (§6.5)" {
    var s: Settings = .{};
    const payload = "\x00\x01\x00\x00\x10\x00" ++ // header_table_size 4096
        "\x00\x05\x00\x00\x80\x00" ++ // max_frame_size 32768
        "\x00\x04\x00\x01\x00\x00" ++ // initial_window_size 65536
        "\x00\x99\xff\xff\xff\xff" ++ // unknown
        "\x00\x05\x00\x00\x40\x00" ++ // max_frame_size again: 16384
        "\x00\x02\x00\x00\x00\x00" ++ // enable_push 0
        "\x00\x03\x00\x00\x00\x64"; // max_concurrent_streams 100
    const f = try frameOf(.settings, 0, 0, payload);
    s.apply(f.settings);
    try testing.expectEqual(16384, s.max_frame_size);
    try testing.expectEqual(65536, s.initial_window_size);
    try testing.expectEqual(100, s.max_concurrent_streams);
    try testing.expect(!s.enable_push);
    try testing.expectEqual(std.math.maxInt(u32), s.max_header_list_size);

    try testing.expect((try frameOf(.settings, flags.ack, 0, "")).settings.ack);
    try testing.expectError(error.ConnectionFrameSizeError, frameOf(.settings, flags.ack, 0, "\x00\x01\x00\x00\x10\x00"));
    try testing.expectError(error.ConnectionFrameSizeError, frameOf(.settings, 0, 0, "\x00\x01\x00\x00\x10"));
    try testing.expectError(error.ConnectionProtocolError, frameOf(.settings, 0, 1, ""));
    try testing.expectError(error.ConnectionProtocolError, frameOf(.settings, 0, 0, "\x00\x02\x00\x00\x00\x02"));
    try testing.expectError(error.ConnectionFlowControlError, frameOf(.settings, 0, 0, "\x00\x04\x80\x00\x00\x00"));
    _ = try frameOf(.settings, 0, 0, "\x00\x04\x7f\xff\xff\xff");
    try testing.expectError(error.ConnectionProtocolError, frameOf(.settings, 0, 0, "\x00\x05\x00\x00\x3f\xff"));
    try testing.expectError(error.ConnectionProtocolError, frameOf(.settings, 0, 0, "\x00\x05\x01\x00\x00\x00"));
    _ = try frameOf(.settings, 0, 0, "\x00\x05\x00\xff\xff\xff");
    try testing.expectEqual(Failure{ .code = .flow_control_error, .connection = true }, failure(error.ConnectionFlowControlError));
}

test "field blocks: CONTINUATION only right after, bounded (§4.3, §6.10)" {
    const gpa = testing.allocator;
    var b: FieldBlock = .{ .max_bytes = 10, .max_frames = 3 };
    defer b.deinit(gpa);
    // A CONTINUATION with no block open.
    try testing.expectError(error.ConnectionProtocolError, b.check(.parse(&hdr(1, .continuation, 0, 1))));
    try b.check(.parse(&hdr(1, .headers, 0, 1)));
    try testing.expectEqual(null, try b.begin(gpa, .{ .stream = 1, .end_stream = true, .end_headers = false, .fragment = "abc" }));
    // While open: another type, or another stream, is a connection error.
    try testing.expectError(error.ConnectionProtocolError, b.check(.parse(&hdr(8, .ping, 0, 0))));
    try testing.expectError(error.ConnectionProtocolError, b.check(.parse(&hdr(1, .continuation, 0, 3))));
    try testing.expectError(error.ConnectionProtocolError, b.check(.parse(&hdr(1, .headers, 0, 3))));
    try b.check(.parse(&hdr(1, .continuation, 0, 1)));
    try testing.expectEqual(null, try b.more(gpa, .{ .stream = 1, .end_headers = false, .fragment = "de" }));
    const whole = (try b.more(gpa, .{ .stream = 1, .end_headers = true, .fragment = "f" })).?;
    try testing.expectEqualStrings("abcdef", whole);
    try testing.expect(b.end_stream);
    try testing.expect(!b.open());
    // Too many bytes, then too many frames (empty CONTINUATIONs).
    _ = try b.begin(gpa, .{ .stream = 5, .end_stream = false, .end_headers = false, .fragment = "0123456789" });
    try testing.expectError(error.ConnectionEnhanceYourCalm, b.more(gpa, .{ .stream = 5, .end_headers = true, .fragment = "x" }));
    b.stream = 0;
    _ = try b.begin(gpa, .{ .stream = 7, .end_stream = false, .end_headers = false, .fragment = "" });
    _ = try b.more(gpa, .{ .stream = 7, .end_headers = false, .fragment = "" });
    _ = try b.more(gpa, .{ .stream = 7, .end_headers = false, .fragment = "" });
    try testing.expectError(error.ConnectionEnhanceYourCalm, b.more(gpa, .{ .stream = 7, .end_headers = false, .fragment = "" }));
}

test "writers: what they write parses back" {
    var buf: [256]u8 = undefined;
    var w: std.Io.Writer = .fixed(&buf);
    try writeSettings(&w, &.{ .{ .id = .enable_push, .value = 0 }, .{ .id = .max_concurrent_streams, .value = 100 } });
    try writeSettingsAck(&w);
    try writePing(&w, "abcdefgh".*, true);
    try writeGoAway(&w, 9, .no_error, "bye");
    try writeRstStream(&w, 3, .refused_stream);
    try writeWindowUpdate(&w, 0, 1 << 20);
    try writeDataHeader(&w, 1, 2, true);
    try w.writeAll("ok");
    // A 10-byte block at a max frame size of 4: HEADERS 4, CONTINUATION 4,
    // CONTINUATION 2 with END_HEADERS; END_STREAM on the HEADERS only.
    try writeHeaders(&w, 1, "0123456789", true, 4);
    try writeHeaders(&w, 3, "", false, 4);

    var rest = w.buffered();
    var got: std.ArrayList(Frame) = .empty;
    defer got.deinit(testing.allocator);
    var hs: std.ArrayList(Header) = .empty;
    defer hs.deinit(testing.allocator);
    while (rest.len > 0) {
        const h: Header = .parse(rest[0..header_len]);
        try got.append(testing.allocator, try Frame.parse(h, rest[header_len..][0..h.length]));
        try hs.append(testing.allocator, h);
        rest = rest[header_len + h.length ..];
    }
    try testing.expectEqual(11, got.items.len);
    var s: Settings = .{};
    s.apply(got.items[0].settings);
    try testing.expect(!s.enable_push);
    try testing.expectEqual(100, s.max_concurrent_streams);
    try testing.expect(got.items[1].settings.ack);
    try testing.expectEqualStrings("abcdefgh", &got.items[2].ping.data);
    try testing.expectEqualStrings("bye", got.items[3].goaway.debug);
    try testing.expectEqual(ErrorCode.refused_stream, got.items[4].rst_stream.code);
    try testing.expectEqual(1 << 20, got.items[5].window_update.increment);
    try testing.expectEqualStrings("ok", got.items[6].data.data);
    try testing.expect(got.items[6].data.end_stream);
    try testing.expectEqual(flags.end_stream, hs.items[7].flags);
    try testing.expectEqualStrings("0123", got.items[7].headers.fragment);
    try testing.expectEqual(0, hs.items[8].flags);
    try testing.expectEqualStrings("4567", got.items[8].continuation.fragment);
    try testing.expectEqual(flags.end_headers, hs.items[9].flags);
    try testing.expectEqualStrings("89", got.items[9].continuation.fragment);
    try testing.expectEqual(flags.end_headers, hs.items[10].flags);
    try testing.expectEqual(0, hs.items[10].length);
}

test "random frames: an error or a frame within its payload, never a crash" {
    var prng: std.Random.DefaultPrng = .init(0xf4a3e);
    const rnd = prng.random();
    var buf: [64]u8 = undefined;
    for (0..100_000) |_| {
        const n = rnd.uintLessThan(usize, buf.len);
        rnd.bytes(buf[0..n]);
        const h: Header = .{
            .length = @intCast(n),
            .type = @fromBackingInt(@intCast(rnd.uintLessThan(u8, 12))),
            .flags = rnd.int(u8),
            .stream = rnd.uintLessThan(u31, 4),
        };
        const f = Frame.parse(h, buf[0..n]) catch continue;
        const inside = struct {
            fn check(s: []const u8, p: []const u8) !void {
                if (s.len == 0) return;
                try testing.expect(@intFromPtr(s.ptr) >= @intFromPtr(p.ptr));
                try testing.expect(@intFromPtr(s.ptr) + s.len <= @intFromPtr(p.ptr) + p.len);
            }
        }.check;
        switch (f) {
            .data => |d| try inside(d.data, buf[0..n]),
            .headers => |x| try inside(x.fragment, buf[0..n]),
            .continuation => |x| try inside(x.fragment, buf[0..n]),
            .goaway => |x| try inside(x.debug, buf[0..n]),
            .settings => |x| {
                var s: Settings = .{};
                s.apply(x);
                try testing.expect(s.max_frame_size >= min_max_frame_size);
            },
            else => {},
        }
    }
}

test "frames another implementation wrote parse (hyperframe 6)" {
    // Serialized by python-hyperframe: padded DATA, HEADERS with priority
    // and padding, PRIORITY, RST_STREAM, SETTINGS, PING, GOAWAY,
    // WINDOW_UPDATE, CONTINUATION.
    const hex = "00000d000900000001057061796c6f6164000000000000000a012c0000000302800000010f8286000000000502000000000500000003c800000403000000000500000008000018040000000000000100010000000400100000000500008000000600002000000008060000000000010203040506070800000d070000000000000000070000000164656275670000040800000000030000303900000109040000000384";
    var bytes: [hex.len / 2]u8 = undefined;
    _ = try std.fmt.hexToBytes(&bytes, hex);
    var rest: []const u8 = &bytes;
    var fs: [9]Frame = undefined;
    for (&fs) |*f| {
        const h: Header = .parse(rest[0..header_len]);
        f.* = try Frame.parse(h, rest[header_len..][0..h.length]);
        rest = rest[header_len + h.length ..];
    }
    try testing.expectEqual(0, rest.len);
    try testing.expectEqualStrings("payload", fs[0].data.data);
    try testing.expect(fs[0].data.end_stream);
    try testing.expectEqual(13, fs[0].data.flow_length);
    try testing.expectEqualSlices(u8, "\x82\x86", fs[1].headers.fragment);
    try testing.expectEqual(3, fs[1].headers.stream);
    try testing.expectEqual(5, fs[2].priority);
    try testing.expectEqual(ErrorCode.cancel, fs[3].rst_stream.code);
    var s: Settings = .{};
    s.apply(fs[4].settings);
    try testing.expectEqual(65536, s.header_table_size);
    try testing.expectEqual(1 << 20, s.initial_window_size);
    try testing.expectEqual(1 << 15, s.max_frame_size);
    try testing.expectEqual(8192, s.max_header_list_size);
    try testing.expectEqualSlices(u8, "\x01\x02\x03\x04\x05\x06\x07\x08", &fs[5].ping.data);
    try testing.expectEqualStrings("debug", fs[6].goaway.debug);
    try testing.expectEqual(ErrorCode.protocol_error, fs[6].goaway.code);
    try testing.expectEqual(12345, fs[7].window_update.increment);
    try testing.expectEqualSlices(u8, "\x84", fs[8].continuation.fragment);
}
