//! The access log: one logfmt line per request, written once its response
//! has ended.
//!
//! logfmt is `key=value` pairs separated by spaces, in a fixed order. A
//! value with a space, `=`, `"`, a backslash or a control character, or an
//! empty one, is quoted, with `\"`, `\\`, `\n`, `\r`, `\t` and `\xNN`
//! escapes. A field with no value for a request (no parent was asked, say)
//! is left out.
//!
//! To a file, each line is one appending write(2), so lines from requests
//! running at once never interleave, and nothing is held in a buffer a
//! crash could lose. To a socket (src/access_log_socket.zig), lines queue
//! in a bounded buffer a thread sends from, and are dropped (counted) when
//! it is full: requests never wait on the socket. A `Sink` belongs to one
//! version of the config (`Live`): a reload opens the file or socket
//! again, which is how a rotated log is taken up, and the old one is
//! closed once the last request using it has ended.

const std = @import("std");
const cast = @import("cast").cast;
const linux = std.os.linux;
const Io = std.Io;
const http = @import("http.zig");
pub const socket = @import("access_log_socket.zig");

test {
    _ = socket;
}

/// `access_log` in burrow.zon.
pub const Options = struct {
    /// A file, appended to; "stdout" or "stderr"; a Unix domain socket:
    /// `unix:PATH` (a stream) or `unixgram:PATH` (datagrams); "" for no
    /// access log.
    path: []const u8 = "",
    /// A socket sink's buffer of lines waiting to be sent (two of them:
    /// one fills while the other is sent). Past it, lines are dropped and
    /// counted.
    buffer_bytes: u32 = 4 * 1024 * 1024,
    /// Log the query. Queries can carry tokens and personal data.
    query: bool = true,
    /// Request fields to log, by name. Each is logged under its name in
    /// lower case with `-` as `_`: `User-Agent` as `user_agent`.
    headers: []const []const u8 = &.{},
};

/// Where lines go.
pub const Sink = struct {
    /// A file's (-1 for a socket).
    fd: linux.fd_t,
    /// Ours to close: not stdout or stderr.
    owned: bool,
    /// A socket's.
    remote: ?*socket.Remote = null,
    options: Options,
    /// Log keys for `options.headers`, in their order.
    header_keys: []const []const u8,

    pub const OpenError = error{ OpenFailed, InvalidHeaderName, OutOfMemory };

    /// What a socket sink needs: memory of its own (it outlives the
    /// config), and the counts across reloads.
    pub const Sockets = struct {
        gpa: std.mem.Allocator,
        counters: *socket.Counters,
    };

    /// Null for no access log. `arena` holds the header keys, and must
    /// outlive the sink. A socket target needs `sockets`. A socket no one
    /// listens on yet is no error: the sink connects when it can.
    pub fn open(arena: std.mem.Allocator, options: Options, sockets: ?Sockets, why: *[]const u8) OpenError!?Sink {
        if (options.path.len == 0) return null;
        const keys = try arena.alloc([]const u8, options.headers.len);
        for (options.headers, keys) |name, *key| {
            key.* = headerKey(arena, name) catch |err| {
                why.* = std.fmt.allocPrint(arena, "access_log header '{s}': {s}", .{ name, switch (err) {
                    error.InvalidHeaderName => "not a field name",
                    error.ReservedKey => "its key is one the log already has",
                    error.OutOfMemory => return error.OutOfMemory,
                } }) catch "access_log: a header is invalid";
                return error.InvalidHeaderName;
            };
        }
        if (std.mem.eql(u8, options.path, "stdout")) return .{ .fd = 1, .owned = false, .options = options, .header_keys = keys };
        if (std.mem.eql(u8, options.path, "stderr")) return .{ .fd = 2, .owned = false, .options = options, .header_keys = keys };
        var target_why: []const u8 = "";
        if (socket.parseTarget(options.path, &target_why) catch {
            why.* = std.fmt.allocPrint(arena, "access_log '{s}': {s}", .{ options.path, target_why }) catch "access_log: a bad socket";
            return error.OpenFailed;
        }) |target| {
            const env = sockets orelse {
                why.* = "access_log: a socket is not possible here";
                return error.OpenFailed;
            };
            if (options.buffer_bytes < max_line_len) {
                why.* = std.fmt.allocPrint(arena, "access_log buffer_bytes: at least {d}, a line's most", .{max_line_len}) catch "access_log: buffer_bytes is too small";
                return error.OpenFailed;
            }
            const r = socket.Remote.start(env.gpa, target, options.buffer_bytes, env.counters) catch |err| {
                why.* = std.fmt.allocPrint(arena, "access_log '{s}': {s}", .{ options.path, @errorName(err) }) catch "access_log: cannot start the socket's thread";
                return error.OpenFailed;
            };
            return .{ .fd = -1, .owned = false, .remote = r, .options = options, .header_keys = keys };
        }
        const path_z = try arena.dupeSentinel(u8, options.path, 0);
        const rc = linux.open(path_z, .{ .ACCMODE = .WRONLY, .CREAT = true, .APPEND = true, .CLOEXEC = true }, 0o644);
        switch (linux.errno(rc)) {
            .SUCCESS => {},
            else => |e| {
                why.* = std.fmt.allocPrint(arena, "access_log '{s}': {s}", .{ options.path, @tagName(e) }) catch "access_log: cannot open the file";
                return error.OpenFailed;
            },
        }
        return .{ .fd = @intCast(rc), .owned = true, .options = options, .header_keys = keys };
    }

    /// A socket's thread sends what is queued, then ends: this does not
    /// wait for it (`socket.awaitWriters` does). Closing twice is safe.
    pub fn close(s: *Sink) void {
        if (s.remote) |r| r.finish();
        s.remote = null;
        if (s.owned) _ = linux.close(s.fd);
        s.owned = false;
    }

    /// Writes `line`, which ends in a newline. To a file, a failure is
    /// reported once for the whole process, and the line is lost; to a
    /// socket, it is queued (or dropped, counted, when the queue is full).
    pub fn write(s: *const Sink, line: []const u8) void {
        if (s.remote) |r| return r.push(line);
        var rest = line;
        while (rest.len > 0) {
            const rc = linux.write(s.fd, rest.ptr, rest.len);
            switch (linux.errno(rc)) {
                .SUCCESS => rest = rest[rc..],
                .INTR => continue,
                else => |e| return warnOnce(e),
            }
        }
    }
};

var warned: std.atomic.Value(bool) = .init(false);

fn warnOnce(e: linux.E) void {
    if (warned.swap(true, .monotonic)) return;
    std.debug.print("burrow: writing the access log failed ({s}); lines are lost until it works again\n", .{@tagName(e)});
}

/// The keys every line can have, in order.
const fixed_keys = [_][]const u8{ "ts", "id", "client", "effective", "tls", "method", "host", "path", "query", "status", "result", "rule", "refused", "parent", "parent_status", "attempts", "bytes", "range", "dscp", "mark", "debug", "parent_ms", "ms", "error" };

/// `User-Agent` -> `user_agent`. A key that would repeat a fixed one is
/// refused, so a line never has a key twice.
fn headerKey(arena: std.mem.Allocator, name: []const u8) error{ InvalidHeaderName, ReservedKey, OutOfMemory }![]const u8 {
    if (name.len == 0) return error.InvalidHeaderName;
    const key = try arena.alloc(u8, name.len);
    for (name, key) |c, *k| {
        if (!isTokenChar(c)) return error.InvalidHeaderName;
        k.* = if (c == '-') '_' else std.ascii.toLower(c);
    }
    for (fixed_keys) |f| if (std.mem.eql(u8, f, key)) return error.ReservedKey;
    return key;
}

/// `a` without its port (and an IPv6 one without brackets).
pub fn writeAddress(w: *Io.Writer, a: Io.net.IpAddress) Io.Writer.Error!void {
    switch (a) {
        .ip4 => |v4| try w.print("{d}.{d}.{d}.{d}", .{ v4.bytes[0], v4.bytes[1], v4.bytes[2], v4.bytes[3] }),
        .ip6 => |v6| {
            var buf: [64]u8 = undefined;
            var t: Io.Writer = .fixed(&buf);
            try t.print("{f}", .{v6});
            const text = t.buffered();
            const close = std.mem.lastIndexOfScalar(u8, text, ']') orelse text.len;
            try w.writeAll(text[@intFromBool(text.len != 0 and text[0] == '[')..close]);
        },
    }
}

/// RFC 9110 §5.6.2.
fn isTokenChar(c: u8) bool {
    return std.ascii.isAlphanumeric(c) or std.mem.indexOfScalar(u8, "!#$%&'*+-.^_`|~", c) != null;
}

/// One request, as logged.
pub const Entry = struct {
    /// When the request arrived: milliseconds since 1970, UTC.
    ts_ms: i64,
    id: []const u8,
    client: ?Io.net.IpAddress = null,
    /// The address a rules file's `setEffectiveAddress` gave the request.
    effective: ?Io.net.IpAddress = null,
    tls: bool,
    /// The client's TLS fingerprints, those `tls_fingerprints` asks for.
    ja3: ?[]const u8 = null,
    ja4: ?[]const u8 = null,
    method: []const u8,
    host: []const u8,
    path: []const u8,
    query: []const u8 = "",
    /// 0: no response was sent.
    status: u16,
    result: []const u8,
    rule: ?[]const u8 = null,
    /// Why its URL's signature (`url_sig.Reason`), or its token
    /// (`cat.Reason`), was refused.
    refused: ?[]const u8 = null,
    /// The last parent asked, if any.
    parent: ?[]const u8 = null,
    parent_status: ?u16 = null,
    attempts: u32 = 0,
    bytes: u64 = 0,
    range: ?[]const u8 = null,
    dscp: u6 = 0,
    mark: u32 = 0,
    /// Whether a rules file called `setDebug`.
    debug: bool = false,
    /// Microseconds to the parent's response head, if a parent answered.
    parent_us: ?u64 = null,
    /// Microseconds from the request's arrival to its response's end.
    us: u64,
    /// Why the response failed or was cut short.
    err: ?[]const u8 = null,
    /// The request's fields, for `Options.headers`.
    fields: []const Field = &.{},

    pub const Field = http.Field;
};

/// Writes `e` as one line, ending in a newline.
pub fn format(w: *Io.Writer, sink: *const Sink, e: Entry) Io.Writer.Error!void {
    try w.writeAll("ts=");
    try writeTimestamp(w, e.ts_ms);
    try w.writeAll(" id=");
    try writeValue(w, e.id);
    if (e.client) |c| try w.print(" client={f}", .{c});
    if (e.effective) |a| {
        try w.writeAll(" effective=");
        try writeAddress(w, a);
    }
    try w.print(" tls={}", .{e.tls});
    if (e.ja3) |x| try pair(w, "ja3", x);
    if (e.ja4) |x| try pair(w, "ja4", x);
    try pair(w, "method", e.method);
    try pair(w, "host", e.host);
    try pair(w, "path", e.path);
    if (sink.options.query and e.query.len != 0) try pair(w, "query", e.query);
    if (e.status != 0) try w.print(" status={d}", .{e.status});
    try pair(w, "result", e.result);
    if (e.rule) |r| try pair(w, "rule", r);
    if (e.refused) |r| try pair(w, "refused", r);
    if (e.parent) |p| try pair(w, "parent", p);
    if (e.parent_status) |s| try w.print(" parent_status={d}", .{s});
    if (e.attempts != 0) try w.print(" attempts={d}", .{e.attempts});
    try w.print(" bytes={d}", .{e.bytes});
    if (e.range) |r| try pair(w, "range", r);
    if (e.dscp != 0) try w.print(" dscp={d}", .{e.dscp});
    if (e.mark != 0) try w.print(" mark=0x{x}", .{e.mark});
    if (e.debug) try w.writeAll(" debug=true");
    if (e.parent_us) |us| try writeMs(w, "parent_ms", us);
    try writeMs(w, "ms", e.us);
    if (e.err) |err| try pair(w, "error", err);
    for (sink.options.headers, sink.header_keys) |name, key| {
        for (e.fields) |f| if (std.ascii.eqlIgnoreCase(f.name, name)) {
            try pair(w, key, f.value);
            break;
        };
    }
    try w.writeByte('\n');
}

/// The most of one value a line holds; more is cut, and marked with `...`.
/// With the escapes, a value takes at most four times this.
pub const max_value_len = 512;

fn pair(w: *Io.Writer, key: []const u8, value: []const u8) Io.Writer.Error!void {
    try w.print(" {s}=", .{key});
    if (value.len <= max_value_len) return writeValue(w, value);
    try writeValueCut(w, value[0..max_value_len]);
}

/// A value cut short: always quoted, ending in `...` inside the quotes.
fn writeValueCut(w: *Io.Writer, v: []const u8) Io.Writer.Error!void {
    var buf: [4 * max_value_len + 2]u8 = undefined;
    var inner: Io.Writer = .fixed(&buf);
    writeValue(&inner, v) catch unreachable;
    const quoted = inner.buffered();
    // Without its closing quote (and its opening one, if it had them).
    const body = if (quoted[0] == '"') quoted[1 .. quoted.len - 1] else quoted;
    try w.print("\"{s}...\"", .{body});
}

/// The longest line: room for the fixed keys, and every value at its
/// longest, escaped, for up to 8 logged headers.
pub const max_line_len = 16 * 1024;

/// Milliseconds with three decimals: `ms=13.104`.
fn writeMs(w: *Io.Writer, key: []const u8, us: u64) Io.Writer.Error!void {
    try w.print(" {s}={d}.{d:0>3}", .{ key, us / 1000, us % 1000 });
}

/// RFC 3339, UTC, to the millisecond: `2026-12-09T14:03:22.418Z`.
fn writeTimestamp(w: *Io.Writer, ms: i64) Io.Writer.Error!void {
    const secs: u64 = @intCast(@max(ms, 0) / 1000);
    const es: std.time.epoch.EpochSeconds = .{ .secs = secs };
    const yd = es.getEpochDay().calculateYearDay();
    const md = yd.calculateMonthDay();
    const ds = es.getDaySeconds();
    try w.print("{d:0>4}-{d:0>2}-{d:0>2}T{d:0>2}:{d:0>2}:{d:0>2}.{d:0>3}Z", .{
        yd.year,                       md.month.numeric(),      cast(u32, md.day_index) + 1,
        ds.getHoursIntoDay(),          ds.getMinutesIntoHour(), ds.getSecondsIntoMinute(),
        cast(u64, @max(ms, 0)) % 1000,
    });
}

fn needsQuotes(v: []const u8) bool {
    if (v.len == 0) return true;
    for (v) |c| if (c <= ' ' or c == '=' or c == '"' or c == '\\' or c >= 0x7f) return true;
    return false;
}

/// A value as it is, or quoted with its specials escaped. Bytes from 0x80
/// up are escaped too, so a line is always ASCII whatever a client sent.
fn writeValue(w: *Io.Writer, v: []const u8) Io.Writer.Error!void {
    if (!needsQuotes(v)) return w.writeAll(v);
    try w.writeByte('"');
    for (v) |c| switch (c) {
        '"' => try w.writeAll("\\\""),
        '\\' => try w.writeAll("\\\\"),
        '\n' => try w.writeAll("\\n"),
        '\r' => try w.writeAll("\\r"),
        '\t' => try w.writeAll("\\t"),
        0...8, 11, 12, 14...31, 0x7f...0xff => try w.print("\\x{x:0>2}", .{c}),
        else => try w.writeByte(c),
    };
    try w.writeByte('"');
}

/// Request ids: a prefix chosen at startup, so two burrows or two runs
/// don't repeat each other's, then a count.
pub const Ids = struct {
    prefix: u32,
    next: std.atomic.Value(u64) = .init(1),

    pub const len = 24;

    pub fn init(io: Io) Ids {
        var b: [4]u8 = undefined;
        io.random(&b);
        return .{ .prefix = std.mem.readInt(u32, &b, .little) };
    }

    /// 24 hex digits: the prefix, then a 64-bit count, which never wraps.
    pub fn take(ids: *Ids, buf: *[len]u8) []const u8 {
        const n = ids.next.fetchAdd(1, .monotonic);
        return std.fmt.bufPrint(buf, "{x:0>8}{x:0>16}", .{ ids.prefix, n }) catch unreachable;
    }
};

/// A random (version 4) UUID, as RFC 9562 §5.4 lays it out.
pub fn uuid4(io: Io) [36]u8 {
    var b: [16]u8 = undefined;
    io.random(&b);
    b[6] = (b[6] & 0x0f) | 0x40;
    b[8] = (b[8] & 0x3f) | 0x80;
    var out: [36]u8 = undefined;
    _ = std.fmt.bufPrint(&out, "{x}-{x}-{x}-{x}-{x}", .{ b[0..4], b[4..6], b[6..8], b[8..10], b[10..16] }) catch unreachable;
    return out;
}

/// Whether a client's `X-Request-Id` is kept as the request's id: 1-128
/// visible ASCII characters with no quotes or backslashes, so it is safe
/// in a log line and a header.
pub fn usableRequestId(v: []const u8) bool {
    if (v.len == 0 or v.len > 128) return false;
    for (v) |c| if (c <= ' ' or c >= 0x7f or c == '"' or c == '\\') return false;
    return true;
}

const testing = std.testing;

fn testSink(arena: std.mem.Allocator, options: Options) !Sink {
    var why: []const u8 = "";
    var opts = options;
    if (opts.path.len == 0) opts.path = "stdout";
    return (try Sink.open(arena, opts, null, &why)).?;
}

test "a line has its fields in order, and leaves out the absent ones" {
    var a: std.heap.ArenaAllocator = .init(testing.allocator);
    defer a.deinit();
    const sink = try testSink(a.allocator(), .{ .headers = &.{ "User-Agent", "Referer" } });
    var buf: [1024]u8 = undefined;
    var w: Io.Writer = .fixed(&buf);
    try format(&w, &sink, .{
        .ts_ms = 1796825002418,
        .id = "0a1b2c3d00000001",
        .client = try Io.net.IpAddress.parse("10.0.0.7", 51234),
        .effective = try Io.net.IpAddress.parse("2001:db8::9", 0),
        .tls = true,
        .ja4 = "t13d1516h2_8daaf6152771_e5627efa2ab1",
        .method = "GET",
        .host = "www.example.com",
        .path = "/v1/items",
        .query = "id=7",
        .status = 200,
        .result = "miss",
        .rule = "www",
        .parent = "http://10.0.0.5:8080",
        .parent_status = 200,
        .attempts = 1,
        .bytes = 5123,
        .dscp = 10,
        .mark = 0x1f00,
        .debug = true,
        .parent_us = 12_400,
        .us = 13_104,
        .fields = &.{ .{ .name = "user-agent", .value = "curl/8.9 (x86_64)" }, .{ .name = "Host", .value = "x" } },
    });
    try testing.expectEqualStrings(
        "ts=2026-12-09T14:03:22.418Z id=0a1b2c3d00000001 client=10.0.0.7:51234 effective=2001:db8::9 tls=true ja4=t13d1516h2_8daaf6152771_e5627efa2ab1 " ++
            "method=GET host=www.example.com path=/v1/items query=\"id=7\" status=200 result=miss rule=www parent=http://10.0.0.5:8080 parent_status=200 " ++
            "attempts=1 bytes=5123 dscp=10 mark=0x1f00 debug=true parent_ms=12.400 ms=13.104 user_agent=\"curl/8.9 (x86_64)\"\n",
        w.buffered(),
    );
}

test "a request with no rule and no parent" {
    var a: std.heap.ArenaAllocator = .init(testing.allocator);
    defer a.deinit();
    const sink = try testSink(a.allocator(), .{ .query = false });
    var buf: [512]u8 = undefined;
    var w: Io.Writer = .fixed(&buf);
    try format(&w, &sink, .{ .ts_ms = 0, .id = "x", .tls = false, .method = "GET", .host = "", .path = "/a", .query = "token=s3cret", .status = 404, .result = "error_response", .us = 50 });
    try testing.expectEqualStrings("ts=1970-01-01T00:00:00.000Z id=x tls=false method=GET host=\"\" path=/a status=404 result=error_response bytes=0 ms=0.050\n", w.buffered());
}

test "values a client sent are escaped" {
    var buf: [256]u8 = undefined;
    var w: Io.Writer = .fixed(&buf);
    try writeValue(&w, "a \"b\"\\c\n\x01\xc3\xa9");
    try testing.expectEqualStrings("\"a \\\"b\\\"\\\\c\\n\\x01\\xc3\\xa9\"", w.buffered());
}

test "header keys" {
    var a: std.heap.ArenaAllocator = .init(testing.allocator);
    defer a.deinit();
    try testing.expectEqualStrings("x_forwarded_for", try headerKey(a.allocator(), "X-Forwarded-For"));
    try testing.expectError(error.ReservedKey, headerKey(a.allocator(), "Host"));
    try testing.expectError(error.InvalidHeaderName, headerKey(a.allocator(), "a b"));
    var why: []const u8 = "";
    try testing.expectError(error.InvalidHeaderName, Sink.open(a.allocator(), .{ .path = "stdout", .headers = &.{"Path"} }, null, &why));
    try testing.expect(std.mem.indexOf(u8, why, "Path") != null);
}

test "request ids" {
    var ids: Ids = .{ .prefix = 0xdeadbeef };
    var buf: [Ids.len]u8 = undefined;
    try testing.expectEqualStrings("deadbeef0000000000000001", ids.take(&buf));
    try testing.expectEqualStrings("deadbeef0000000000000002", ids.take(&buf));
    ids.next.store(1 << 40, .monotonic);
    try testing.expectEqualStrings("deadbeef0000010000000000", ids.take(&buf));
    try testing.expect(usableRequestId("abc-123"));
    try testing.expect(!usableRequestId("a b"));
    try testing.expect(!usableRequestId(""));
    const long: [129]u8 = @splat('x');
    try testing.expect(!usableRequestId(&long));
}

test "a process id is a version 4 UUID" {
    const id = uuid4(testing.io);
    try testing.expectEqual(cast(usize, 36), id.len);
    for (id, 0..) |c, i| switch (i) {
        8, 13, 18, 23 => try testing.expectEqual(cast(u8, '-'), c),
        else => try testing.expect(std.ascii.isHex(c) and !std.ascii.isUpper(c)),
    };
    try testing.expectEqual(cast(u8, '4'), id[14]);
    try testing.expect(std.mem.indexOfScalar(u8, "89ab", id[19]) != null);
    try testing.expect(!std.mem.eql(u8, &id, &uuid4(testing.io)));
}

test "a file sink appends whole lines" {
    var a: std.heap.ArenaAllocator = .init(testing.allocator);
    defer a.deinit();
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const dir = try std.fmt.allocPrint(a.allocator(), ".zig-cache/tmp/{s}/access.log", .{tmp.sub_path});
    var why: []const u8 = "";
    var sink = (try Sink.open(a.allocator(), .{ .path = dir }, null, &why)).?;
    sink.write("one\n");
    sink.write("two\n");
    sink.close();
    var again = (try Sink.open(a.allocator(), .{ .path = dir }, null, &why)).?;
    again.write("three\n");
    again.close();
    const got = try tmp.dir.readFileAlloc(testing.io, "access.log", a.allocator(), .limited(1024));
    try testing.expectEqualStrings("one\ntwo\nthree\n", got);
}

test "long values are cut, so the fixed keys always fit" {
    var a: std.heap.ArenaAllocator = .init(testing.allocator);
    defer a.deinit();
    const sink = try testSink(a.allocator(), .{ .headers = &.{ "A", "B", "C", "D", "E", "F", "G", "H" } });
    const long: [6000]u8 = @splat('\n');
    var fields: [8]Entry.Field = undefined;
    for (&fields, sink.options.headers) |*f, n| f.* = .{ .name = n, .value = &long };
    var buf: [max_line_len]u8 = undefined;
    var w: Io.Writer = .fixed(&buf);
    try format(&w, &sink, .{ .ts_ms = 0, .id = "x", .tls = false, .method = &long, .host = &long, .path = &long, .query = &long, .status = 200, .result = "miss", .us = 7, .fields = &fields });
    const line = w.buffered();
    try testing.expect(std.mem.indexOf(u8, line, " status=200 result=miss bytes=0 ms=0.007 ") != null);
    try testing.expect(std.mem.endsWith(u8, line, "...\"\n"));
    try testing.expectEqual(cast(usize, 1), std.mem.count(u8, line, "\n"));
}
