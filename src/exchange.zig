//! One request and its response as the handler sees them, whatever
//! protocol carries them: the request's method, target, fields and body,
//! and the ways to answer it (whole, without a body, or streamed). The
//! handler decides what to send; an `Exchange` decides how it goes on
//! the wire: HTTP/1.1 (and 1.0, `H1`), or an HTTP/2 stream (`h2`,
//! src/h2/conn.zig).
//!
//! Keep-alive is still the handler's to decide, passed to each response:
//! for HTTP/1.1 it is the `Connection` field and whether the connection
//! is reused. HTTP/2 has no use for it: a stream ends with its response,
//! and its connection goes on.

const std = @import("std");
const Io = std.Io;
const Header = std.http.Header;
const h2 = @import("h2/conn.zig");
const http = @import("http.zig");
const chunked = @import("chunked.zig");

pub const Exchange = union(enum) {
    h1: H1,
    h2: *h2.Stream,

    /// The request method, as sent.
    pub fn method(x: *const Exchange) []const u8 {
        return switch (x.*) {
            .h1 => |*e| @tagName(e.request.head.method),
            .h2 => |s| s.method,
        };
    }

    /// After this response the client is to use another connection. HTTP/2
    /// says so with GOAWAY (RFC 9113 §6.8), once it is sent; HTTP/1.1 with
    /// the response's own `keep_alive`.
    pub fn endConnection(x: *Exchange) void {
        switch (x.*) {
            .h1 => {},
            .h2 => |s| s.last = true,
        }
    }

    /// The client's connection is to end (`connection_close`), with no
    /// request lost and no haste: HTTP/2's once it has been open a moment
    /// (`h2.Options.closing_after_ms`), HTTP/1.1's with the response's own
    /// `keep_alive`.
    pub fn closeConnection(x: *Exchange) void {
        switch (x.*) {
            .h1 => {},
            .h2 => |s| s.closing = true,
        }
    }

    /// The request target, as sent (origin form, or absolute).
    pub fn target(x: *const Exchange) []const u8 {
        return switch (x.*) {
            .h1 => |*e| e.request.head.target,
            .h2 => |s| s.target,
        };
    }

    /// The HTTP version, as RFC 9112 §2.3 and RFC 9113 §1 write it.
    pub fn version(x: *const Exchange) []const u8 {
        return switch (x.*) {
            .h1 => |*e| @tagName(e.request.head.version),
            .h2 => "HTTP/2",
        };
    }

    /// Whether the request must have a Host field (RFC 9112 §3.2): in
    /// HTTP/1.1. HTTP/2 has `:authority` (RFC 9113 §8.3.1).
    pub fn needsHost(x: *const Exchange) bool {
        return switch (x.*) {
            .h1 => |*e| e.request.head.version == .@"HTTP/1.1",
            .h2 => false,
        };
    }

    /// Whether the head is one to act on (`http.checkRequestHead`).
    /// HTTP/2's was checked as it was decoded (RFC 9113 §8.2.1).
    pub fn headOk(x: *const Exchange) bool {
        return switch (x.*) {
            .h1 => |*e| if (http.checkRequestHead(e.request.head_buffer, e.request.head.version == .@"HTTP/1.0")) true else |_| false,
            .h2 => true,
        };
    }

    /// The request's fields, in order. Their bytes last until a response
    /// starts.
    pub fn fields(x: *Exchange) FieldIterator {
        return switch (x.*) {
            .h1 => |*e| .{ .h1 = e.request.iterateHeaders() },
            .h2 => |s| .{ .h2 = .{ .fields = s.fields } },
        };
    }

    /// Whether the client asked to keep the connection after this. std
    /// finds `close` only as all of the last `Connection`; it ends the
    /// connection wherever it is listed (RFC 9112 §9.3, §9.6).
    pub fn clientKeepAlive(x: *const Exchange) bool {
        return switch (x.*) {
            .h1 => |*e| keep: {
                if (!e.request.head.keep_alive) break :keep false;
                var it = e.request.iterateHeaders();
                while (it.next()) |f| {
                    if (http.listedInConnection(&.{.{ .name = f.name, .value = f.value }}, "close")) break :keep false;
                }
                break :keep true;
            },
            .h2 => true,
        };
    }

    /// Whether the request has a body.
    pub fn hasBody(x: *const Exchange) bool {
        return switch (x.*) {
            .h1 => |*e| e.request.head.content_length != null or e.request.head.transfer_encoding != .none,
            .h2 => |s| s.has_body,
        };
    }

    /// The length the request said its body has, if it said.
    pub fn bodyLength(x: *const Exchange) ?u64 {
        return switch (x.*) {
            .h1 => |*e| e.request.head.content_length,
            .h2 => |s| s.content_length,
        };
    }

    /// The request body, read as it arrives (a `100 Continue` first, if
    /// the client waits for one).
    pub fn bodyReader(x: *Exchange) !*Io.Reader {
        return switch (x.*) {
            .h1 => |*e| {
                // As `readerExpectContinue`, but for the chunked coding.
                const rq = e.request;
                const waits = rq.head.expect != null;
                try rq.writeExpectContinue();
                if (waits) try rq.server.out.flush();
                return chunked.bodyReader(&rq.server.reader, e.buffer, rq.head.transfer_encoding, rq.head.content_length);
            },
            .h2 => |s| s.bodyReader(),
        };
    }

    /// Whether reading the body failed for what it is: a chunked coding
    /// that is none (RFC 9112 §7.1).
    pub fn bodyMalformed(x: *const Exchange) bool {
        return switch (x.*) {
            .h1 => |*e| if (e.request.server.reader.body_err) |err| err != error.HttpChunkTruncated else false,
            .h2 => false,
        };
    }

    /// Whether a response body of unknown length can only be ended by
    /// closing the connection (an HTTP/1.0 client has no chunked coding).
    pub fn endsByClose(x: *const Exchange) bool {
        return switch (x.*) {
            .h1 => |*e| e.request.head.version == .@"HTTP/1.0",
            .h2 => false,
        };
    }

    /// A final response with the client's `Expect: 100-continue` not yet
    /// answered is the answer (RFC 9110 §10.1.1): std would send the 100
    /// first, and so ask for the body that is not wanted.
    fn withoutContinue(rq: *std.http.Server.Request) void {
        if (test_std_expect) if (rq.head.expect) |v| if (!std.mem.eql(u8, v, "100-continue")) return;
        rq.head.expect = null;
    }

    /// Sends a response with all of its body (none for HEAD).
    pub fn respond(x: *Exchange, status: u16, reason: ?[]const u8, headers: []const Header, body: []const u8, keep_alive: bool) !void {
        if (x.* == .h1) withoutContinue(x.h1.request);
        return switch (x.*) {
            .h1 => |*e| e.request.respond(body, .{
                .status = @fromBackingInt(@intCast(status)),
                .reason = reason,
                .keep_alive = keep_alive,
                // std's `respond` checks each header for CRLF where safety
                // checks are on, which a joined one has.
                .extra_headers = if (std.debug.runtime_safety) headers else try joinHeaders(e.arena, headers),
            }),
            .h2 => |s| s.respond(status, headers, body),
        };
    }

    /// Sends a 304, 204 or 1xx: no body, and no length either.
    pub fn respondNoBody(x: *Exchange, status: u16, reason: ?[]const u8, headers: []const Header, keep_alive: bool) !void {
        return switch (x.*) {
            .h1 => |*e| respondWithoutBody(e.request, status, reason, headers, keep_alive),
            .h2 => |s| s.respondNoBody(status, headers),
        };
    }

    /// Sends the response head, for a body written after through the
    /// returned `Body`: of `length` bytes, or of unknown length (chunked;
    /// ended by closing, without keep-alive, where `endsByClose`).
    pub fn respondStreaming(x: *Exchange, status: u16, reason: ?[]const u8, headers: []const Header, length: ?u64, keep_alive: bool) !Body {
        if (x.* == .h1) withoutContinue(x.h1.request);
        return switch (x.*) {
            .h1 => |*e| .{ .h1 = try e.request.respondStreaming(e.buffer, .{
                .content_length = length,
                .respond_options = .{
                    .status = @fromBackingInt(@intCast(status)),
                    .reason = reason,
                    .keep_alive = keep_alive,
                    .extra_headers = try joinHeaders(e.arena, headers),
                    .transfer_encoding = if (length == null and e.request.head.version == .@"HTTP/1.0") .none else null,
                },
            }) },
            .h2 => |s| .{ .h2 = try s.respondStreaming(status, headers, length) },
        };
    }
};

/// `Expect` is left to std, and passed on (BURROW_TEST_STD_EXPECT): the
/// control of tools/check-bodies.sh.
pub var test_std_expect: bool = false;

/// An HTTP/1.1 (or 1.0) request, read by `std.http.Server`.
pub const H1 = struct {
    request: *std.http.Server.Request,
    /// For the request body as it is read, then the response body as it
    /// is written.
    buffer: []u8,
    /// The request's: joined headers live here.
    arena: std.mem.Allocator,

    pub fn init(request: *std.http.Server.Request, buffer: []u8, arena: std.mem.Allocator) H1 {
        // std has the last `Expect` field, and fails every response to one
        // that is not `100-continue` to the letter. It gets that, or none:
        // the rest is the handler's. RFC 9110 §10.1.1: from an HTTP/1.0
        // client it must be ignored.
        if (request.head.expect != null and !test_std_expect) {
            var e: http.Expectation = .{};
            var it = request.iterateHeaders();
            while (it.next()) |f| if (std.ascii.eqlIgnoreCase(f.name, "Expect")) e.add(f.value);
            request.head.expect = if (e.go_on and request.head.version != .@"HTTP/1.0") "100-continue" else null;
        }
        return .{ .request = request, .buffer = buffer, .arena = arena };
    }
};

pub const FieldIterator = union(enum) {
    h1: std.http.HeaderIterator,
    h2: struct {
        fields: []const Header,
        i: usize = 0,
    },

    pub fn next(it: *FieldIterator) ?Header {
        return switch (it.*) {
            .h1 => |*i| i.next(),
            .h2 => |*i| {
                if (i.i == i.fields.len) return null;
                defer i.i += 1;
                return i.fields[i.i];
            },
        };
    }
};

/// A response body being written. Stays where it is while written: its
/// writer is part of it.
pub const Body = union(enum) {
    h1: std.http.BodyWriter,
    h2: h2.BodyWriter,

    pub fn writer(b: *Body) *Io.Writer {
        return switch (b.*) {
            .h1 => |*w| &w.writer,
            .h2 => |*w| &w.writer,
        };
    }

    /// Whether the body is not sent at all (HEAD): what is written is
    /// counted and dropped.
    pub fn isEliding(b: *const Body) bool {
        return switch (b.*) {
            .h1 => |*w| w.isEliding(),
            .h2 => |*w| w.isEliding(),
        };
    }

    /// Ends the body, and sends what is buffered.
    pub fn end(b: *Body) !void {
        return switch (b.*) {
            .h1 => |*w| w.end(),
            .h2 => |*w| w.end(),
        };
    }
};

/// A 304, 204 or 1xx: no Content-Length at all (`respond` would send
/// `content-length: 0`, which for a 304 claims an empty representation).
fn respondWithoutBody(request: *std.http.Server.Request, status: u16, reason: ?[]const u8, headers: []const Header, keep_alive: bool) !void {
    // Any request body has been read in full by now, or `keep_alive` is
    // false (`handler.Request.keepAlive`).
    const ka = keep_alive and request.head.keep_alive;
    if (ka) request.server.reader.state = .ready;
    const out = request.server.out;
    const st: std.http.Status = @fromBackingInt(@intCast(status));
    try out.print("HTTP/1.1 {d} {s}\r\n", .{ status, reason orelse st.phrase() orelse "" });
    switch (request.head.version) {
        .@"HTTP/1.0" => if (ka) try out.writeAll("connection: keep-alive\r\n"),
        .@"HTTP/1.1" => if (!ka) try out.writeAll("connection: close\r\n"),
    }
    for (headers) |hd| {
        var vecs: [4][]const u8 = .{ hd.name, ": ", hd.value, "\r\n" };
        try out.writeVecAll(&vecs);
    }
    try out.writeAll("\r\n");
    try out.flush();
}

/// `headers` as the one header std's server writes the same bytes for:
/// the first's name, and a value that runs on through the others
/// ("v1\r\nName2: v2..."). std writes each header with `writeVecAll` of
/// four pieces, a third of a small hit's CPU; one header is one call.
/// Only for writing: rules and checks see `headers` as they are.
fn joinHeaders(arena: std.mem.Allocator, headers: []const Header) ![]const Header {
    if (headers.len < 2) return headers;
    var len: usize = headers[0].value.len;
    for (headers[1..]) |hd| len += 2 + hd.name.len + 2 + hd.value.len;
    const v = try arena.alloc(u8, len);
    var at: usize = 0;
    for (headers, 0..) |hd, i| {
        if (i > 0) {
            for ([_][]const u8{ "\r\n", hd.name, ": " }) |part| {
                @memcpy(v[at..][0..part.len], part);
                at += part.len;
            }
        }
        @memcpy(v[at..][0..hd.value.len], hd.value);
        at += hd.value.len;
    }
    std.debug.assert(at == len);
    const one = try arena.alloc(Header, 1);
    one[0] = .{ .name = headers[0].name, .value = v };
    return one;
}

test joinHeaders {
    var arena_state: std.heap.ArenaAllocator = .init(std.testing.allocator);
    defer arena_state.deinit();
    const a = arena_state.allocator();
    const hs: []const Header = &.{ .{ .name = "A", .value = "1" }, .{ .name = "Bee", .value = "" }, .{ .name = "C", .value = "x y" } };
    const one = try joinHeaders(a, hs);
    try std.testing.expectEqual(1, one.len);
    var w: std.Io.Writer.Allocating = .init(a);
    for (one) |hd| try w.writer.print("{s}: {s}\r\n", .{ hd.name, hd.value });
    try std.testing.expectEqualStrings("A: 1\r\nBee: \r\nC: x y\r\n", w.written());
    try std.testing.expectEqual(hs.ptr, (try joinHeaders(a, hs[0..1])).ptr);
}
