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
const storm = @import("storm.zig");
const cast = @import("cast").cast;
const sys = if (@import("builtin").os.tag == .linux) std.os.linux else std.c;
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
    /// Response fields to log, as sent to the client. Each is logged as
    /// `headers` are, after `resp_`: `Content-Type` as
    /// `resp_content_type`.
    response_headers: []const []const u8 = &.{},
    /// Log one in this many requests, picked at random. A request that
    /// went wrong (`Sink.wants`), or that a rules file flagged
    /// (`setDebug`), is logged whatever this is. 1: all.
    sample: u32 = 1,
};

/// Where lines go.
pub const Sink = struct {
    /// A file's (-1 for a socket).
    fd: sys.fd_t,
    /// Ours to close: not stdout or stderr.
    owned: bool,
    /// A socket's.
    remote: ?*socket.Remote = null,
    /// What `ready` still has to do.
    pending: union(enum) { none, create: [:0]const u8, connect: socket.Target } = .none,
    options: Options,
    /// Log keys for `options.headers`, in their order.
    header_keys: []const []const u8,
    /// And for `options.response_headers`.
    response_keys: []const []const u8,

    pub const OpenError = error{ OpenFailed, InvalidHeaderName, InvalidSample, OutOfMemory };

    /// What a socket sink needs: memory of its own (it outlives the
    /// config), and the counts across reloads.
    pub const Sockets = struct {
        gpa: std.mem.Allocator,
        counters: *socket.Counters,
    };

    /// What `options` ask for, nothing opened yet.
    const Asked = struct {
        header_keys: []const []const u8,
        response_keys: []const []const u8,
        to: union(enum) { fd: sys.fd_t, socket: socket.Target, file: [:0]const u8 },

        /// Null for no access log.
        fn of(arena: std.mem.Allocator, options: Options, why: *[]const u8) OpenError!?Asked {
            if (options.path.len == 0) return null;
            if (options.sample == 0) {
                why.* = "access_log sample: 1 (every request) or more";
                return error.InvalidSample;
            }
            const keys = try headerKeys(arena, .request, options.headers, &.{}, why);
            const resp_keys = try headerKeys(arena, .response, options.response_headers, keys, why);
            var asked: Asked = .{ .header_keys = keys, .response_keys = resp_keys, .to = undefined };
            var target_why: []const u8 = "";
            if (std.mem.eql(u8, options.path, "stdout")) {
                asked.to = .{ .fd = 1 };
            } else if (std.mem.eql(u8, options.path, "stderr")) {
                asked.to = .{ .fd = 2 };
            } else if (socket.parseTarget(options.path, &target_why) catch {
                why.* = std.fmt.allocPrint(arena, "access_log '{s}': {s}", .{ options.path, target_why }) catch "access_log: a bad socket";
                return error.OpenFailed;
            }) |target| {
                if (options.buffer_bytes < max_line_len) {
                    why.* = std.fmt.allocPrint(arena, "access_log buffer_bytes: at least {d}, a line's most", .{max_line_len}) catch "access_log: buffer_bytes is too small";
                    return error.OpenFailed;
                }
                asked.to = .{ .socket = target };
            } else asked.to = .{ .file = try arena.dupeSentinel(u8, options.path, 0) };
            return asked;
        }
    };

    /// Null for no access log. `arena` holds the header keys, and must
    /// outlive the sink. This makes nothing and connects to nothing, as
    /// the config that asks may yet be refused: a file already there is
    /// opened, and one that is not needs a directory it can be made in.
    /// `ready` does the rest, before the first line.
    pub fn open(arena: std.mem.Allocator, options: Options, why: *[]const u8) OpenError!?Sink {
        const asked = try Asked.of(arena, options, why) orelse return null;
        var sink: Sink = .{ .fd = -1, .owned = false, .options = options, .header_keys = asked.header_keys, .response_keys = asked.response_keys };
        switch (asked.to) {
            .fd => |fd| sink.fd = fd,
            .socket => |target| sink.pending = .{ .connect = target },
            .file => |path| switch (sink.openFile(path, false)) {
                .SUCCESS => {},
                .NOENT => {
                    const dir = try arena.dupeSentinel(u8, std.fs.path.dirname(try linkedTo(arena, path)) orelse ".", 0);
                    const e = sys.errno(sys.access(dir, sys.W_OK | sys.X_OK));
                    if (e != .SUCCESS) return cannotOpen(arena, path, e, why);
                    sink.pending = .{ .create = path };
                },
                else => |e| return cannotOpen(arena, path, e, why),
            },
        }
        return sink;
    }

    /// Creates the file `open` found missing, or starts on the socket. One
    /// that no one listens on yet is no error: the sink connects when it
    /// can. `arena` is for `why`.
    pub fn ready(s: *Sink, arena: std.mem.Allocator, sockets: Sockets, why: *[]const u8) error{OpenFailed}!void {
        switch (s.pending) {
            .none => {},
            .create => |path| {
                const e = s.openFile(path, true);
                if (e != .SUCCESS) return cannotOpen(arena, path, e, why);
            },
            .connect => |target| s.remote = socket.Remote.start(sockets.gpa, target, s.options.buffer_bytes, sockets.counters) catch |err| {
                why.* = std.fmt.allocPrint(arena, "access_log '{s}': {s}", .{ s.options.path, @errorName(err) }) catch "access_log: cannot start the socket's thread";
                return error.OpenFailed;
            },
        }
        s.pending = .none;
    }

    /// Opens `path` for appending as the sink's file, if it can.
    fn openFile(s: *Sink, path: [:0]const u8, create: bool) sys.E {
        // Not waited for: a FIFO no one reads would hold the start for
        // good (open(2): ENXIO instead).
        const rc = sys.open(path, .{ .ACCMODE = .WRONLY, .CREAT = create, .APPEND = true, .NONBLOCK = true, .CLOEXEC = true }, cast(sys.mode_t, 0o640));
        if (sys.errno(rc) != .SUCCESS) return sys.errno(rc);
        s.fd = cast(sys.fd_t, rc);
        // Writes wait, as they do to a file.
        const flags: sys.O = .{ .ACCMODE = .WRONLY, .APPEND = true };
        _ = sys.fcntl(s.fd, sys.F.SETFL, @as(u32, @bitCast(flags)));
        s.owned = true;
        return .SUCCESS;
    }

    /// The file `ready` would create at `path`, which is not there: where
    /// it leads, if it is a symlink.
    fn linkedTo(arena: std.mem.Allocator, path: [:0]const u8) error{OutOfMemory}![:0]const u8 {
        var at = path;
        // As many as the kernel follows.
        for (0..40) |_| {
            var buf: [std.fs.max_path_bytes]u8 = undefined;
            const rc = sys.readlink(at, &buf, buf.len);
            if (sys.errno(rc) != .SUCCESS) break;
            const to = buf[0..cast(usize, rc)];
            at = if (std.fs.path.isAbsolute(to))
                try arena.dupeSentinel(u8, to, 0)
            else
                try std.fmt.allocPrintSentinel(arena, "{s}/{s}", .{ std.fs.path.dirname(at) orelse ".", to }, 0);
        }
        return at;
    }

    fn cannotOpen(arena: std.mem.Allocator, path: []const u8, e: sys.E, why: *[]const u8) error{OpenFailed} {
        why.* = std.fmt.allocPrint(arena, "access_log '{s}': {s}", .{ path, @tagName(e) }) catch "access_log: cannot open the file";
        return error.OpenFailed;
    }

    /// Whether a request is logged: always when it went wrong (no
    /// response, a 4xx or 5xx, or one that ended early), else one in
    /// `sample`. `n` is a number no other request has; mixed, so clients
    /// that take turns are not picked in step.
    pub fn wants(s: *const Sink, n: u64, status: u16, failed: bool) bool {
        if (s.options.sample <= 1 or wentWrong(status, failed)) return true;
        return std.hash.int(n) % s.options.sample == 0;
    }

    /// A socket's thread sends what is queued, then ends: this does not
    /// wait for it (`socket.awaitWriters` does). Closing twice is safe.
    pub fn close(s: *Sink) void {
        if (s.remote) |r| r.finish();
        s.remote = null;
        if (s.owned) _ = sys.close(s.fd);
        s.owned = false;
    }

    /// Writes `line`, which ends in a newline. To a file, a failure is
    /// reported once for the whole process, and the line is lost; to a
    /// socket, it is queued (or dropped, counted, when the queue is full).
    pub fn write(s: *const Sink, line: []const u8) void {
        if (s.remote) |r| return r.push(line);
        var rest = line;
        while (0 < rest.len) {
            const rc = sys.write(s.fd, rest.ptr, rest.len);
            switch (sys.errno(rc)) {
                .SUCCESS => rest = rest[cast(usize, rc)..],
                .INTR => continue,
                else => |e| return storm.print("burrow: writing an access log line failed ({s}): it is lost\n", .{@tagName(e)}),
            }
        }
    }
};

/// The keys every line can have, in order.
const fixed_keys = [_][]const u8{ "ts", "id", "client", "effective", "tls", "ja3", "ja4", "cert", "proto", "method", "host", "path", "query", "status", "result", "rule", "refused", "parent", "parent_status", "attempts", "bytes", "range", "dscp", "mark", "debug", "parent_ms", "head_ms", "ms", "error", "sample" };

/// A request that is logged whatever `Options.sample` is.
fn wentWrong(status: u16, failed: bool) bool {
    return failed or status == 0 or 400 <= status;
}

const Side = enum { request, response };

/// The keys of the fields `names`, none of them another's or in `taken`.
fn headerKeys(arena: std.mem.Allocator, side: Side, names: []const []const u8, taken: []const []const u8, why: *[]const u8) error{ InvalidHeaderName, OutOfMemory }![]const []const u8 {
    const keys = try arena.alloc([]const u8, names.len);
    for (names, 0..) |name, i| {
        keys[i] = headerKey(arena, side, name, taken, keys[0..i]) catch |err| {
            why.* = std.fmt.allocPrint(arena, "access_log {s} '{s}': {s}", .{ switch (side) {
                .request => "header",
                .response => "response header",
            }, name, switch (err) {
                error.InvalidHeaderName => "not a field name",
                error.ReservedKey => "its key is one the log already has",
                error.NotSeen => "written with the response's framing, not logged",
                error.OutOfMemory => return error.OutOfMemory,
            } }) catch "access_log: a header is invalid";
            return error.InvalidHeaderName;
        };
    }
    return keys;
}

/// `User-Agent` -> `user_agent`, and for a response `resp_user_agent`. A
/// key that would repeat another is refused, so a line never has a key
/// twice.
fn headerKey(arena: std.mem.Allocator, side: Side, name: []const u8, taken: []const []const u8, before: []const []const u8) error{ InvalidHeaderName, ReservedKey, NotSeen, OutOfMemory }![]const u8 {
    if (name.len == 0) return error.InvalidHeaderName;
    // What the connection writes for itself (Content-Length, Connection,
    // Transfer-Encoding) is not among the fields a response is given.
    if (side == .response and !http.sendable(.{ .name = name, .value = "" })) return error.NotSeen;
    const prefix = if (side == .response) "resp_" else "";
    const key = try arena.alloc(u8, prefix.len + name.len);
    @memcpy(key[0..prefix.len], prefix);
    for (name, key[prefix.len..]) |c, *k| {
        if (!isTokenChar(c)) return error.InvalidHeaderName;
        k.* = if (c == '-') '_' else std.ascii.toLower(c);
    }
    for ([_][]const []const u8{ &fixed_keys, taken, before }) |list| {
        for (list) |f| if (std.mem.eql(u8, f, key)) return error.ReservedKey;
    }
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
    /// The names of the client's certificate (`tls.Identity.logged`).
    cert: ?[]const u8 = null,
    /// The HTTP version the request came in.
    proto: []const u8,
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
    /// Microseconds from the request's arrival until its response's head
    /// was ready to send, if there was a response.
    head_us: ?u64 = null,
    /// Microseconds from the request's arrival to its response's end.
    us: u64,
    /// Why the response failed or was cut short.
    err: ?[]const u8 = null,
    /// The request's fields, for `Options.headers`.
    fields: []const Field = &.{},
    /// The response's, for `Options.response_headers`.
    response_fields: []const Field = &.{},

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
    if (e.cert) |x| try pair(w, "cert", x);
    try pair(w, "proto", e.proto);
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
    if (e.head_us) |us| try writeMs(w, "head_ms", us);
    try writeMs(w, "ms", e.us);
    if (e.err) |err| try pair(w, "error", err);
    // How many requests the line stands for, if not one.
    if (1 < sink.options.sample and !e.debug and !wentWrong(e.status, e.err != null)) try w.print(" sample={d}", .{sink.options.sample});
    try headerPairs(w, sink.options.headers, sink.header_keys, e.fields);
    try headerPairs(w, sink.options.response_headers, sink.response_keys, e.response_fields);
    try w.writeByte('\n');
}

fn headerPairs(w: *Io.Writer, names: []const []const u8, keys: []const []const u8, fields: []const http.Field) Io.Writer.Error!void {
    for (names, keys) |name, key| if (http.get(fields, name)) |v| try pair(w, key, v);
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
/// longest, escaped, for up to 8 logged headers (request and response).
pub const max_line_len = 16 * 1024;

/// Milliseconds with three decimals: `ms=13.104`.
fn writeMs(w: *Io.Writer, key: []const u8, us: u64) Io.Writer.Error!void {
    try w.print(" {s}={d}.{d:0>3}", .{ key, us / 1000, us % 1000 });
}

/// RFC 3339, UTC, to the millisecond: `2026-12-09T14:03:22.418Z`.
fn writeTimestamp(w: *Io.Writer, ms: i64) Io.Writer.Error!void {
    const secs = cast(u64, @max(ms, 0) / 1000);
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
    for (v) |c| if (c <= ' ' or c == '=' or c == '"' or c == '\\' or 0x7f <= c) return true;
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
    if (v.len == 0 or 128 < v.len) return false;
    for (v) |c| if (c <= ' ' or 0x7f <= c or c == '"' or c == '\\') return false;
    return true;
}

// libc's FIFO constructor is not exposed by std.c.
extern "c" fn mkfifo(path: [*:0]const u8, mode: std.c.mode_t) c_int;

const testing = std.testing;

fn testSink(arena: std.mem.Allocator, options: Options) !Sink {
    var why: []const u8 = "";
    var opts = options;
    if (opts.path.len == 0) opts.path = "stdout";
    return (try Sink.open(arena, opts, &why)).?;
}

/// For sinks that are not sockets.
const no_sockets: Sink.Sockets = .{ .gpa = testing.failing_allocator, .counters = undefined };

test "open creates no file; ready does" {
    var a: std.heap.ArenaAllocator = .init(testing.allocator);
    defer a.deinit();
    const ar = a.allocator();
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var why: []const u8 = "";
    const path = try std.fmt.allocPrint(ar, ".zig-cache/tmp/{s}/access.log", .{tmp.sub_path});
    var refused = (try Sink.open(ar, .{ .path = path }, &why)).?;
    refused.close();
    try testing.expectError(error.FileNotFound, tmp.dir.statFile(testing.io, "access.log", .{}));
    var sink = (try Sink.open(ar, .{ .path = path }, &why)).?;
    try sink.ready(ar, no_sockets, &why);
    sink.write("one\n");
    sink.close();
    // One there is appended to, with nothing left for `ready`.
    var again = (try Sink.open(ar, .{ .path = path }, &why)).?;
    try testing.expect(again.pending == .none);
    try again.ready(ar, no_sockets, &why);
    again.write("two\n");
    again.close();
    try testing.expectEqualStrings("one\ntwo\n", try tmp.dir.readFileAlloc(testing.io, "access.log", ar, .limited(100)));
    const in_none = try std.fmt.allocPrint(ar, "{s}.d/access.log", .{path});
    try testing.expectError(error.OpenFailed, Sink.open(ar, .{ .path = in_none }, &why));
    // A directory gone since: `ready` says so.
    try tmp.dir.createDir(testing.io, "gone", .default_dir);
    var late = (try Sink.open(ar, .{ .path = try std.fmt.allocPrint(ar, ".zig-cache/tmp/{s}/gone/a.log", .{tmp.sub_path}) }, &why)).?;
    defer late.close();
    try tmp.dir.deleteDir(testing.io, "gone");
    try testing.expectError(error.OpenFailed, late.ready(ar, no_sockets, &why));
    try testing.expect(std.mem.endsWith(u8, why, "/gone/a.log': NOENT"));
}

test "links and FIFOs: what cannot be made is refused by open, which waits for no reader" {
    var a: std.heap.ArenaAllocator = .init(testing.allocator);
    defer a.deinit();
    const ar = a.allocator();
    const io = testing.io;
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const dir = try std.fmt.allocPrint(ar, ".zig-cache/tmp/{s}", .{tmp.sub_path});
    try tmp.dir.createDir(io, "sub", .default_dir);
    // Through two links, each from its own directory.
    try tmp.dir.symLink(io, "sub/second", "good", .{});
    try tmp.dir.symLink(io, "../made.log", "sub/second", .{});
    try tmp.dir.symLink(io, "nowhere/x.log", "dangling", .{});
    const fifo = try std.fmt.allocPrintSentinel(ar, "{s}/fifo", .{dir}, 0);
    const rc_fifo = if (@import("builtin").os.tag == .linux)
        sys.mknod(fifo, sys.S.IFIFO | 0o600, 0)
    else
        mkfifo(fifo, 0o600);
    try testing.expectEqual(.SUCCESS, sys.errno(rc_fifo));
    var why: []const u8 = "";
    for ([_]struct { []const u8, ?[]const u8 }{
        .{ "good", null },
        .{ "dangling", "NOENT" },
        .{ "fifo", "NXIO" },
    }) |case| {
        const opts: Options = .{ .path = try std.fmt.allocPrint(ar, "{s}/{s}", .{ dir, case[0] }) };
        if (case[1]) |e| {
            try testing.expectError(error.OpenFailed, Sink.open(ar, opts, &why));
            try testing.expect(std.mem.endsWith(u8, why, e));
        } else {
            var sink = (try Sink.open(ar, opts, &why)).?;
            defer sink.close();
            try sink.ready(ar, no_sockets, &why);
        }
    }
    _ = try tmp.dir.statFile(io, "made.log", .{});
    // One that is read is taken, and its writes wait for room.
    const rc = sys.open(fifo, .{ .ACCMODE = .RDONLY, .NONBLOCK = true, .CLOEXEC = true }, cast(sys.mode_t, 0));
    try testing.expectEqual(.SUCCESS, sys.errno(rc));
    defer _ = sys.close(cast(sys.fd_t, rc));
    var sink = (try Sink.open(ar, .{ .path = fifo }, &why)).?;
    defer sink.close();
    const flags: sys.O = @bitCast(cast(u32, sys.fcntl(sink.fd, sys.F.GETFL, cast(c_int, 0))));
    try testing.expect(!flags.NONBLOCK and flags.APPEND);
    try testing.expectEqual(sys.FD_CLOEXEC, sys.fcntl(sink.fd, sys.F.GETFD, cast(c_int, 0)));
}

test "a line has its fields in order, and leaves out the absent ones" {
    var a: std.heap.ArenaAllocator = .init(testing.allocator);
    defer a.deinit();
    const sink = try testSink(a.allocator(), .{ .headers = &.{ "User-Agent", "Referer" }, .response_headers = &.{ "Content-Type", "Age" } });
    var buf: [1024]u8 = undefined;
    var w: Io.Writer = .fixed(&buf);
    try format(&w, &sink, .{
        .ts_ms = 1796825002418,
        .id = "0a1b2c3d00000001",
        .client = try Io.net.IpAddress.parse("10.0.0.7", 51234),
        .effective = try Io.net.IpAddress.parse("2001:db8::9", 0),
        .tls = true,
        .ja4 = "t13d1516h2_8daaf6152771_e5627efa2ab1",
        .cert = "Ops Laptop",
        .proto = "HTTP/2",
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
        .head_us = 12_750,
        .us = 13_104,
        .fields = &.{ .{ .name = "user-agent", .value = "curl/8.9 (x86_64)" }, .{ .name = "Host", .value = "x" } },
        .response_fields = &.{ .{ .name = "content-type", .value = "text/html" }, .{ .name = "Vary", .value = "x" } },
    });
    try testing.expectEqualStrings(
        "ts=2026-12-09T14:03:22.418Z id=0a1b2c3d00000001 client=10.0.0.7:51234 effective=2001:db8::9 tls=true ja4=t13d1516h2_8daaf6152771_e5627efa2ab1 cert=\"Ops Laptop\" proto=HTTP/2 " ++
            "method=GET host=www.example.com path=/v1/items query=\"id=7\" status=200 result=miss rule=www parent=http://10.0.0.5:8080 parent_status=200 " ++
            "attempts=1 bytes=5123 dscp=10 mark=0x1f00 debug=true parent_ms=12.400 head_ms=12.750 ms=13.104 user_agent=\"curl/8.9 (x86_64)\" resp_content_type=text/html\n",
        w.buffered(),
    );
}

test "a request with no rule and no parent" {
    var a: std.heap.ArenaAllocator = .init(testing.allocator);
    defer a.deinit();
    const sink = try testSink(a.allocator(), .{ .query = false });
    var buf: [512]u8 = undefined;
    var w: Io.Writer = .fixed(&buf);
    try format(&w, &sink, .{ .ts_ms = 0, .id = "x", .tls = false, .proto = "HTTP/1.1", .method = "GET", .host = "", .path = "/a", .query = "token=s3cret", .status = 404, .result = "error_response", .us = 50 });
    try testing.expectEqualStrings("ts=1970-01-01T00:00:00.000Z id=x tls=false proto=HTTP/1.1 method=GET host=\"\" path=/a status=404 result=error_response bytes=0 ms=0.050\n", w.buffered());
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
    const al = a.allocator();
    try testing.expectEqualStrings("x_forwarded_for", try headerKey(al, .request, "X-Forwarded-For", &.{}, &.{}));
    try testing.expectEqualStrings("resp_x_a", try headerKey(al, .response, "X-A", &.{}, &.{}));
    for ([_][]const u8{ "Host", "JA4", "Cert", "Proto", "Head-Ms", "Sample" }) |n|
        try testing.expectError(error.ReservedKey, headerKey(al, .request, n, &.{}, &.{}));
    try testing.expectError(error.InvalidHeaderName, headerKey(al, .request, "a b", &.{}, &.{}));
    // Written below the handler, so never seen: refused, not left out.
    for ([_][]const u8{ "Content-Length", "Connection", "Transfer-Encoding" }) |n|
        try testing.expectError(error.NotSeen, headerKey(al, .response, n, &.{}, &.{}));
    var why: []const u8 = "";
    try testing.expectError(error.InvalidHeaderName, Sink.open(a.allocator(), .{ .path = "stdout", .headers = &.{"Path"} }, &why));
    try testing.expect(std.mem.indexOf(u8, why, "Path") != null);
    // Asked for twice, and a request field whose key is a response's.
    try testing.expectError(error.InvalidHeaderName, Sink.open(al, .{ .path = "stdout", .headers = &.{ "Referer", "referer" } }, &why));
    try testing.expectError(error.InvalidHeaderName, Sink.open(al, .{ .path = "stdout", .headers = &.{"Resp-Age"}, .response_headers = &.{"Age"} }, &why));
    try testing.expect(std.mem.indexOf(u8, why, "response header 'Age'") != null);
}

test "sampling keeps one in N, and every request that went wrong" {
    var a: std.heap.ArenaAllocator = .init(testing.allocator);
    defer a.deinit();
    var why: []const u8 = "";
    try testing.expectError(error.InvalidSample, Sink.open(a.allocator(), .{ .path = "stdout", .sample = 0 }, &why));
    const all = try testSink(a.allocator(), .{});
    const some = try testSink(a.allocator(), .{ .sample = 10 });
    var kept: usize = 0;
    // Every tenth request alone: picked no more or less than the others.
    var kept_in_step: usize = 0;
    for (0..100_000) |i| {
        try testing.expect(all.wants(i, 200, false));
        try testing.expect(some.wants(i, 404, false) and some.wants(i, 502, false) and some.wants(i, 0, false) and some.wants(i, 200, true));
        if (!some.wants(i, 200, false)) continue;
        kept += 1;
        if (i % 10 == 0) kept_in_step += 1;
    }
    try testing.expect(9_000 < kept and kept < 11_000);
    try testing.expect(700 < kept_in_step and kept_in_step < 1_300);

    // A line says how many it stands for; one kept for its error, or
    // flagged, does not.
    var buf: [512]u8 = undefined;
    var w: Io.Writer = .fixed(&buf);
    try format(&w, &some, .{ .ts_ms = 0, .id = "x", .tls = false, .proto = "HTTP/1.1", .method = "GET", .host = "", .path = "/", .status = 200, .result = "mem_hit", .us = 1 });
    try testing.expect(std.mem.endsWith(u8, w.buffered(), " ms=0.001 sample=10\n"));
    for ([_]u16{ 404, 200 }) |status| {
        w.end = 0;
        try format(&w, &some, .{ .ts_ms = 0, .id = "x", .tls = false, .proto = "HTTP/1.1", .method = "GET", .host = "", .path = "/", .status = status, .result = "miss", .debug = status == 200, .us = 1 });
        try testing.expect(std.mem.endsWith(u8, w.buffered(), " ms=0.001\n"));
    }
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
    var sink = (try Sink.open(a.allocator(), .{ .path = dir }, &why)).?;
    try sink.ready(a.allocator(), no_sockets, &why);
    sink.write("one\n");
    sink.write("two\n");
    sink.close();
    var again = (try Sink.open(a.allocator(), .{ .path = dir }, &why)).?;
    try again.ready(a.allocator(), no_sockets, &why);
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
    try format(&w, &sink, .{ .ts_ms = 0, .id = "x", .tls = false, .cert = &long, .proto = "HTTP/1.1", .method = &long, .host = &long, .path = &long, .query = &long, .status = 200, .result = "miss", .us = 7, .fields = &fields });
    const line = w.buffered();
    try testing.expect(std.mem.indexOf(u8, line, " status=200 result=miss bytes=0 ms=0.007 ") != null);
    try testing.expect(std.mem.endsWith(u8, line, "...\"\n"));
    try testing.expectEqual(cast(usize, 1), std.mem.count(u8, line, "\n"));
}
