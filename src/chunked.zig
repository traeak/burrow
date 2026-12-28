//! The chunked coding (RFC 9112 §7.1), read strictly: in place of std's
//! reader, whose length arithmetic a size near 2^64 overflows (a panic, or
//! where that is not checked a body that ends elsewhere), and which takes
//! `+5` for the last chunk and `G` for a digit. burrow and whoever sent
//! the body, or a proxy between, must find its end in the same place.

const std = @import("std");
const Io = std.Io;
const Reader = std.http.Reader;

/// A larger chunk is refused: none is real, and sums with it can't wrap.
const max_size = @import("http.zig").max_length;
/// A size's line, its extensions included (§7.1.1 asks for a limit).
const max_line = 4096;
/// The trailer section, which is read past and dropped (§7.1.2).
const max_trailers = 16 * 1024;

/// Tests (the control of tools/check-targets.sh): std's reader is used.
pub var test_std: bool = false;

/// `Reader.bodyReader`, a chunked body read by this file. As std's, it
/// fails with `error.ReadFailed`, and `body_err` says why.
pub fn bodyReader(r: *Reader, buffer: []u8, coding: std.http.TransferEncoding, length: ?u64) *Io.Reader {
    const in = r.bodyReader(buffer, coding, length);
    if (coding == .chunked and !test_std) in.vtable = &.{ .stream = stream, .discard = discard };
    return in;
}

fn stream(io_r: *Io.Reader, w: *Io.Writer, limit: Io.Limit) Io.Reader.StreamError!usize {
    const r: *Reader = @alignCast(@fieldParentPtr("interface", io_r));
    const left = try dataLeft(r) orelse return error.EndOfStream;
    const n = r.in.stream(w, limit.min(.limited64(left))) catch |err| switch (err) {
        error.EndOfStream => return failed(r, error.HttpChunkTruncated),
        else => |e| return e,
    };
    setLeft(r, left + 2 - n);
    return n;
}

fn discard(io_r: *Io.Reader, limit: Io.Limit) Io.Reader.Error!usize {
    const r: *Reader = @alignCast(@fieldParentPtr("interface", io_r));
    const left = try dataLeft(r) orelse return error.EndOfStream;
    const n = r.in.discard(limit.min(.limited64(left))) catch |err| switch (err) {
        error.EndOfStream => return failed(r, error.HttpChunkTruncated),
        else => |e| return e,
    };
    setLeft(r, left + 2 - n);
    return n;
}

/// The state is std's: the bytes left of the chunk and the CRLF after its
/// data, 0 before a size.
fn setLeft(r: *Reader, n: u64) void {
    r.state = .{ .body_remaining_chunk_len = .init(n) };
}

fn failed(r: *Reader, err: Reader.BodyError) error{ReadFailed} {
    r.body_err = err;
    return error.ReadFailed;
}

/// Reads up to a chunk's data: how much of it is left, or null at the end
/// of the body.
fn dataLeft(r: *Reader) error{ReadFailed}!?u64 {
    return next(r) catch |err| switch (err) {
        error.ReadFailed => error.ReadFailed,
        error.EndOfStream => failed(r, error.HttpChunkTruncated),
        else => |e| failed(r, e),
    };
}

fn next(r: *Reader) (Reader.BodyError || Io.Reader.Error)!?u64 {
    var left = switch (r.state) {
        .ready => return null,
        .body_remaining_chunk_len => |n| n.int(),
        else => unreachable,
    };
    if (2 < left) return left - 2;
    if (left != 0) {
        if (!std.mem.eql(u8, try r.in.peekArray(2), "\r\n")) return error.HttpChunkInvalid;
        r.in.toss(2);
        setLeft(r, 0);
    }
    const line = try peekLine(r.in);
    left = try sizeOf(line, r.side);
    r.in.toss(line.len + 2);
    if (left == 0) {
        try skipTrailers(r.in);
        r.state = .ready;
        return null;
    }
    setLeft(r, left + 2);
    return left;
}

/// The next line, without its CRLF, which is still to be tossed.
fn peekLine(in: *Io.Reader) (Reader.BodyError || Io.Reader.Error)![]const u8 {
    var seen: usize = 0;
    while (true) {
        const b = in.buffered();
        if (std.mem.indexOfScalarPos(u8, b, seen, '\n')) |i| {
            // A bare LF ends no line here, nor CR or NUL one's contents.
            if (i == 0 or b[i - 1] != '\r') return error.HttpChunkInvalid;
            const line = b[0 .. i - 1];
            if (std.mem.indexOfAny(u8, line, "\r\x00") != null) return error.HttpChunkInvalid;
            return line;
        }
        seen = b.len;
        if (@min(max_line, in.buffer.len) <= seen) return error.HttpHeadersOversize;
        try in.fillMore();
    }
}

/// `chunk-size [ chunk-ext ]`: hexadecimal digits, then nothing, or an
/// extension, which is ignored.
fn sizeOf(line: []const u8, side: @FieldType(Reader, "side")) error{HttpChunkInvalid}!u64 {
    var size: u64 = 0;
    var i: usize = 0;
    while (i < line.len) : (i += 1) {
        const digit = std.fmt.charToDigit(line[i], 16) catch break;
        size = size * 16 + digit;
        if (max_size < size) return error.HttpChunkInvalid;
    }
    if (i == 0) return error.HttpChunkInvalid;
    const rest = std.mem.trimStart(u8, line[i..], " \t");
    if (rest.len != 0) return if (rest[0] == ';') size else error.HttpChunkInvalid;
    // Some old servers pad the size with spaces; no client needs to.
    if (i != line.len and side == .request) return error.HttpChunkInvalid;
    return size;
}

fn skipTrailers(in: *Io.Reader) (Reader.BodyError || Io.Reader.Error)!void {
    var total: usize = 0;
    while (true) {
        const len = (try peekLine(in)).len;
        in.toss(len + 2);
        if (len == 0) return;
        total += len + 2;
        if (max_trailers < total) return error.HttpHeadersOversize;
    }
}

const testing = std.testing;

/// `wire` read as a chunked body, `step` bytes at a time: the body, with
/// what follows it left in the stream.
fn testRead(wire: []const u8, step: usize, side: @FieldType(Reader, "side"), after: *[]const u8, out: *Io.Writer) !void {
    // A buffer no larger than a line may be, filled a little at a time.
    var buf: [max_line]u8 = undefined;
    var src: testing.Reader = .init(&buf, &.{.{ .buffer = wire }});
    src.artificial_limit = .limited(step);
    var r: Reader = .{ .in = &src.interface, .interface = undefined, .state = .received_head, .max_head_len = 4096, .side = side };
    const in = bodyReader(&r, &.{}, .chunked, null);
    while (true) {
        _ = in.stream(out, .limited(7)) catch |err| switch (err) {
            error.EndOfStream => break,
            error.ReadFailed => return r.body_err.?,
            else => |e| return e,
        };
    }
    try testing.expect(r.state == .ready);
    after.* = wire[wire.len - (try src.interface.discardRemaining()) ..];
}

test "chunked bodies, and where they end" {
    const good = [_][3][]const u8{
        .{ "0\r\n\r\n", "", "" },
        .{ "5\r\nhello\r\n0\r\n\r\n", "hello", "" },
        .{ "5\r\nhello\r\n6\r\n world\r\n0\r\n\r\nGET /", "hello world", "GET /" },
        .{ "a\r\n0123456789\r\nA\r\n0123456789\r\n000\r\n\r\nx", "01234567890123456789", "x" },
        .{ "5;a=b;c=\"d\"\r\nhello\r\n0 ; x\r\n\r\n", "hello", "" },
        .{ "00000000000000000000005\r\nhello\r\n0\r\nX-T: 1\r\nX-U: 2\r\n\r\nx", "hello", "x" },
    };
    for (good) |c| for ([_]usize{ 1, 3, 4096 }) |step| {
        var buf: [64]u8 = undefined;
        var out: Io.Writer = .fixed(&buf);
        var after: []const u8 = undefined;
        try testRead(c[0], step, .request, &after, &out);
        try testing.expectEqualStrings(c[1], out.buffered());
        try testing.expectEqualStrings(c[2], after);
    };
    // Spaces after a size, from a server only.
    var buf: [64]u8 = undefined;
    var out: Io.Writer = .fixed(&buf);
    var after: []const u8 = undefined;
    try testRead("5  \r\nhello\r\n0\r\n\r\n", 4096, .response, &after, &out);
    try testing.expectEqualStrings("hello", out.buffered());
}

test "chunked bodies that are refused" {
    const bad = [_][]const u8{
        "ffffffffffffffff\r\nhello",
        "fffffffffffffffe\r\nhello",
        "10000000000000000\r\nhello",
        "+5\r\nhello\r\n0\r\n\r\n",
        "-5\r\nhello\r\n0\r\n\r\n",
        "0x5\r\nhello\r\n0\r\n\r\n",
        "G\r\nhello\r\n0\r\n\r\n",
        "5_0\r\nhello\r\n0\r\n\r\n",
        " 5\r\nhello\r\n0\r\n\r\n",
        "5 \r\nhello\r\n0\r\n\r\n",
        "5 5\r\nhello\r\n0\r\n\r\n",
        "\r\n\r\n",
        ";a\r\n\r\n",
        "5\nhello\r\n0\r\n\r\n",
        "5;a\nhello\r\n0\r\n\r\n",
        "5;a\rb\r\nhello\r\n0\r\n\r\n",
        "5\r\nhelloXX0\r\n\r\n",
        "5\r\nhello\n0\r\n\r\n",
        "0\r\n\n",
        "0\r\nX: 1\nY: 2\r\n\r\n",
    };
    var buf: [64]u8 = undefined;
    var after: []const u8 = undefined;
    for (bad) |wire| for ([_]usize{ 1, 4096 }) |step| {
        var out: Io.Writer = .fixed(&buf);
        try testing.expectError(error.HttpChunkInvalid, testRead(wire, step, .request, &after, &out));
    };
    for ([_][]const u8{ "", "5", "5\r\nhel", "5\r\nhello", "5\r\nhello\r\n", "0\r\n", "0\r\nX: 1\r\n" }) |wire| {
        var out: Io.Writer = .fixed(&buf);
        try testing.expectError(error.HttpChunkTruncated, testRead(wire, 4096, .request, &after, &out));
    }
    // A line, and a trailer section, without end.
    var out: Io.Writer = .fixed(&buf);
    try testing.expectError(error.HttpHeadersOversize, testRead("5;" ++ @as([5000]u8, @splat('a')) ++ "\r\nhello\r\n0\r\n\r\n", 4096, .request, &after, &out));
    const lines: [3000][6]u8 = @splat("X: 1\r\n".*);
    const long = try std.mem.concat(testing.allocator, u8, &.{ "0\r\n", std.mem.sliceAsBytes(&lines), "\r\n" });
    defer testing.allocator.free(long);
    try testing.expectError(error.HttpHeadersOversize, testRead(long, 4096, .request, &after, &out));
}
