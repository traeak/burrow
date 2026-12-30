//! Compressing responses (docs/compress.md): a port of Apache Traffic
//! Server's compress plugin (plugins/compress, Apache License 2.0). A rule
//! with `compress` stores a compressed copy of each response it may
//! compress, one for each coding its clients get, and serves each client
//! the copy for the coding it accepts best (`choose`). Bodies are
//! compressed on misses only: a hit is a stored copy like any other.
//!
//! Where this differs from the plugin: Accept-Encoding is narrowed to the
//! one coding a client gets, so a URL has at most four copies (identity,
//! zstd, gzip, br); `q=0` means not acceptable, and a client's q values
//! come before the rule's order (RFC 9110 §12.5.3); compressed copies are
//! always stored (no `cache false`); the parent is always asked for
//! identity; a Range request gets the identity copy; deflate is not
//! offered. zstd and br use the system's libzstd and libbrotlienc, loaded
//! when a rule asks for them. The encoders run on threads of their own
//! (encoders.zig), so that no hit waits for one.

const std = @import("std");
const cast = @import("cast").cast;
const config = @import("../../config.zig");
const http = @import("../../http.zig");
const abi = @import("burrow_plugin").abi;
pub const Encoders = @import("encoders.zig").Encoders;

pub const Coding = enum {
    identity,
    gzip,
    zstd,
    br,

    pub fn name(c: Coding) []const u8 {
        return @tagName(c);
    }
};

/// A rule's `compress` file, ZON or JSON.
pub const File = struct {
    /// The codings offered, the one preferred first where a client likes
    /// several as much: of zstd, gzip and br.
    algorithms: []const []const u8 = &.{ "zstd", "gzip", "br" },
    /// Media types compressed (without parameters, case-insensitive):
    /// wildcard patterns (`*` any run, `?` one character); one starting
    /// with `!` excludes. The last that matches decides.
    content_types: []const []const u8 = &.{ "text/*", "*javascript*", "application/json", "*+json", "application/xml", "*+xml" },
    /// Request targets (path and query) compressed, as patterns as above;
    /// none: every one. The last that matches decides.
    allow: []const []const u8 = &.{},
    /// A body whose Content-Length is smaller is not compressed.
    min_bytes: u64 = 1024,
    /// 1-9.
    gzip_level: u8 = 6,
    /// 1-22.
    zstd_level: i32 = 12,
    /// 0-11.
    brotli_level: u8 = 6,
    /// 10-24: a window of 2^lgwin bytes.
    brotli_lgwin: u8 = 16,
};

pub const Compress = struct {
    file: File,
    /// `file.algorithms`, in its order.
    codings: []const Coding,
    zstd: ?Zstd = null,
    brotli: ?Brotli = null,

    /// Reads and checks the file at `path`; `why` is the reason it cannot.
    /// `deinit` it.
    pub fn load(arena: std.mem.Allocator, io: std.Io, path: []const u8, why: *[]const u8) error{ InvalidRules, OutOfMemory }!Compress {
        const bytes = std.Io.Dir.cwd().readFileAlloc(io, path, arena, .limited(1 << 20)) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => return fail(arena, why, "{s}", .{@errorName(err)}),
        };
        return parse(arena, config.formatOf(path), bytes, why);
    }

    pub fn parse(arena: std.mem.Allocator, format: config.Format, bytes: []const u8, why: *[]const u8) error{ InvalidRules, OutOfMemory }!Compress {
        var d: config.Diagnostic = .{};
        const f = config.parseAs(File, format, arena, bytes, &d) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => return fail(arena, why, "{d}:{d}: not a compress file: algorithms, content_types, allow, min_bytes, gzip_level, zstd_level, brotli_level and brotli_lgwin are its fields", .{ d.line, d.column }),
        };
        var codings: std.ArrayList(Coding) = .empty;
        for (f.algorithms) |a| {
            const c = std.meta.stringToEnum(Coding, a) orelse return fail(arena, why, "algorithms: '{s}' is not one of gzip, zstd and br", .{a});
            if (c == .identity) return fail(arena, why, "algorithms: identity is not a compression", .{});
            if (std.mem.indexOfScalar(Coding, codings.items, c) != null) return fail(arena, why, "algorithms: {s} twice", .{a});
            try codings.append(arena, c);
        }
        if (codings.items.len == 0) return fail(arena, why, "algorithms: none", .{});
        if (f.gzip_level < 1 or 9 < f.gzip_level) return fail(arena, why, "gzip_level: 1 to 9", .{});
        if (f.zstd_level < 1 or 22 < f.zstd_level) return fail(arena, why, "zstd_level: 1 to 22", .{});
        if (11 < f.brotli_level) return fail(arena, why, "brotli_level: 0 to 11", .{});
        if (f.brotli_lgwin < 10 or 24 < f.brotli_lgwin) return fail(arena, why, "brotli_lgwin: 10 to 24", .{});
        for ([_][]const []const u8{ f.content_types, f.allow }) |list| for (list) |p| {
            const bare = if (std.mem.startsWith(u8, p, "!")) p[1..] else p;
            if (bare.len == 0) return fail(arena, why, "an empty pattern", .{});
        };
        var out: Compress = .{ .file = f, .codings = codings.items };
        errdefer out.deinit();
        for (codings.items) |c| switch (c) {
            .zstd => out.zstd = Zstd.open() orelse return fail(arena, why, "zstd: {s} does not load", .{Zstd.lib_name}),
            .br => out.brotli = Brotli.open() orelse return fail(arena, why, "br: {s} does not load", .{Brotli.lib_name}),
            else => {},
        };
        return out;
    }

    pub fn deinit(c: *const Compress) void {
        if (c.zstd) |z| _ = std.c.dlclose(z.lib);
        if (c.brotli) |b| _ = std.c.dlclose(b.lib);
    }

    /// The coding a request with `fields` gets: of the rule's codings the
    /// client accepts (a q above 0, or one `*` gives), the one it prefers
    /// most, ties going to the rule's order; identity if none (RFC 9110
    /// §12.5.3). x-gzip is gzip (§8.4.1.3).
    pub fn choose(c: *const Compress, fields: []const http.Field) Coding {
        var q: [4]?u16 = @splat(null);
        var star: ?u16 = null;
        var it = http.values(fields, "Accept-Encoding");
        while (it.next()) |v| {
            var items = std.mem.splitScalar(u8, v, ',');
            while (items.next()) |item| {
                var parts = std.mem.splitScalar(u8, item, ';');
                const tok = std.mem.trim(u8, parts.first(), " \t");
                var w: u16 = 1000;
                while (parts.next()) |p| {
                    const t = std.mem.trim(u8, p, " \t");
                    if (2 <= t.len and (t[0] == 'q' or t[0] == 'Q') and t[1] == '=') w = parseQ(t[2..]) orelse 0;
                }
                if (std.mem.eql(u8, tok, "*")) {
                    star = w;
                } else if (std.ascii.eqlIgnoreCase(tok, "x-gzip")) {
                    q[@backingInt(Coding.gzip)] = w;
                } else for ([_]Coding{ .gzip, .zstd, .br }) |cd| {
                    if (std.ascii.eqlIgnoreCase(tok, cd.name())) q[@backingInt(cd)] = w;
                }
            }
        }
        var best: Coding = .identity;
        var best_q: u16 = 0;
        for (c.codings) |cd| {
            const w = q[@backingInt(cd)] orelse star orelse 0;
            if (best_q < w) {
                best = cd;
                best_q = w;
            }
        }
        return best;
    }

    /// Whether a response may be compressed: its media type one of
    /// `content_types`, the request's target (path and query) allowed,
    /// and its length, if known, at least `min_bytes`.
    pub fn compressible(c: *const Compress, target: []const u8, content_type: ?[]const u8, length: ?u64) bool {
        if (length) |n| if (n < c.file.min_bytes) return false;
        const ct = content_type orelse return false;
        const media = std.mem.trim(u8, ct[0 .. std.mem.indexOfScalar(u8, ct, ';') orelse ct.len], " \t");
        if (!decide(c.file.content_types, media, true, false)) return false;
        return c.file.allow.len == 0 or decide(c.file.allow, target, false, true);
    }

    /// Where a transform's encoder runs: on `encoders`' threads, waited
    /// for on `io`.
    pub const On = struct { encoders: *Encoders, io: std.Io };

    /// Writes the parent's body, read from `body`, compressed with `coding`
    /// to it: false if reading or writing failed, or the encoder did.
    /// `length`: the body's, if known. `on` null: encoded on this thread.
    pub fn transform(c: *const Compress, gpa: std.mem.Allocator, coding: Coding, length: ?u64, body: *const abi.BodyIo, on: ?On) bool {
        if (coding == .identity) return false;
        const w = gpa.create(Work) catch return false;
        defer gpa.destroy(w);
        w.* = .{ .c = c, .gpa = gpa, .coding = coding, .length = length, .out = .init(gpa) };
        defer w.out.deinit();
        // An encoder is freed where it ran: zstd's is tens of megabytes.
        defer if (w.encoder != .none) {
            if (on) |o| o.encoders.run(o.io, w, Work.close) else w.close();
        };
        while (!w.end) {
            w.n = 0;
            while (w.n < w.in.len) {
                const n = readSome(body, w.in[w.n..]) catch return false;
                if (n == 0) {
                    w.end = true;
                    break;
                }
                w.n += n;
            }
            if (on) |o| o.encoders.run(o.io, w, Work.step) else w.step();
            if (w.failed) return false;
            put(body, w.out.written()) catch return false;
            w.out.clearRetainingCapacity();
        }
        return true;
    }
};

/// One body being compressed, a step at a time: `in` (all of the body that
/// is left, if `end`) to `out`.
const Work = struct {
    c: *const Compress,
    gpa: std.mem.Allocator,
    coding: Coding,
    length: ?u64,
    in: [64 * 1024]u8 = undefined,
    n: usize = 0,
    end: bool = false,
    out: std.Io.Writer.Allocating,
    failed: bool = false,
    encoder: union(enum) {
        none,
        gzip: *Gzip,
        zstd: *anyopaque,
        br: *anyopaque,
    } = .none,

    const flate = std.compress.flate;
    const Gzip = struct { st: flate.Compress, window: [flate.max_window_len]u8 };

    fn step(w: *Work) void {
        w.encode() catch {
            w.failed = true;
        };
        if (w.failed or w.end) w.close();
    }

    fn open(w: *Work) !void {
        const f = &w.c.file;
        switch (w.coding) {
            .identity => unreachable,
            .gzip => {
                // The encoder writes to a buffer it needs there from the start.
                try w.out.ensureUnusedCapacity(w.in.len);
                const g = try w.gpa.create(Gzip);
                errdefer w.gpa.destroy(g);
                g.st = try flate.Compress.init(&w.out.writer, &g.window, .gzip, gzip_levels[f.gzip_level - 1]);
                w.encoder = .{ .gzip = g };
            },
            .zstd => {
                const z = &w.c.zstd.?;
                const st = z.create() orelse return error.OutOfMemory;
                w.encoder = .{ .zstd = st };
                if (z.is_error(z.set(st, Zstd.c_compression_level, f.zstd_level)) != 0) return error.EncoderFailed;
                // Sizes the encoder's tables to the body: for a small one,
                // most of the time is spent clearing them.
                if (w.length) |n| if (z.is_error(z.pledge(st, n)) != 0) return error.EncoderFailed;
            },
            .br => {
                const b = &w.c.brotli.?;
                const st = b.create(null, null, null) orelse return error.OutOfMemory;
                w.encoder = .{ .br = st };
                if (b.set(st, Brotli.param_quality, f.brotli_level) == 0) return error.EncoderFailed;
                if (b.set(st, Brotli.param_lgwin, f.brotli_lgwin) == 0) return error.EncoderFailed;
            },
        }
    }

    fn close(w: *Work) void {
        switch (w.encoder) {
            .none => {},
            .gzip => |g| w.gpa.destroy(g),
            .zstd => |st| _ = w.c.zstd.?.free(st),
            .br => |st| w.c.brotli.?.destroy(st),
        }
        w.encoder = .none;
    }

    fn encode(w: *Work) !void {
        if (w.encoder == .none) try w.open();
        const in = w.in[0..w.n];
        const out = &w.out.writer;
        switch (w.encoder) {
            .none => unreachable,
            .gzip => |g| {
                try g.st.writer.writeAll(in);
                if (w.end) try g.st.finish();
            },
            .zstd => |st| {
                const z = &w.c.zstd.?;
                var ib: Zstd.InBuf = .{ .src = in.ptr, .size = in.len, .pos = 0 };
                while (true) {
                    const room = try out.writableSliceGreedy(16 * 1024);
                    var ob: Zstd.OutBuf = .{ .dst = room.ptr, .size = room.len, .pos = 0 };
                    const left = z.stream(st, &ob, &ib, if (w.end) Zstd.e_end else Zstd.e_continue);
                    if (z.is_error(left) != 0) return error.EncoderFailed;
                    out.advance(ob.pos);
                    if (if (w.end) left == 0 else ib.pos == ib.size) return;
                }
            },
            .br => |st| {
                const b = &w.c.brotli.?;
                var avail_in: usize = in.len;
                var next_in: [*]const u8 = in.ptr;
                while (true) {
                    const room = try out.writableSliceGreedy(16 * 1024);
                    var avail_out: usize = room.len;
                    var next_out: [*]u8 = room.ptr;
                    if (b.stream(st, if (w.end) Brotli.op_finish else Brotli.op_process, &avail_in, &next_in, &avail_out, &next_out, null) == 0) return error.EncoderFailed;
                    out.advance(room.len - avail_out);
                    if (if (w.end) b.finished(st) != 0 else avail_in == 0 and b.more(st) == 0) return;
                }
            },
        }
    }
};

const gzip_levels = [9]std.compress.flate.Compress.Options{
    .level_1, .level_2, .level_3, .level_4, .level_5, .level_6, .level_7, .level_8, .level_9,
};

fn readSome(body: *const abi.BodyIo, buf: []u8) !usize {
    var n: usize = 0;
    if (body.read(body.handle, buf.ptr, buf.len, &n) != .ok) return error.ReadFailed;
    return n;
}

fn put(body: *const abi.BodyIo, bytes: []const u8) !void {
    if (bytes.len == 0) return;
    if (body.write(body.handle, .of(bytes)) != .ok) return error.WriteFailed;
}

/// A q value (RFC 9110 §12.4.2), in thousandths; null if not one.
fn parseQ(s: []const u8) ?u16 {
    if (s.len == 0 or 5 < s.len) return null;
    if (s[0] != '0' and s[0] != '1') return null;
    var v: u16 = cast(u16, s[0] - '0') * 1000;
    if (s.len == 1) return v;
    if (s[1] != '.') return null;
    var scale: u16 = 100;
    for (s[2..]) |ch| {
        if (ch < '0' or '9' < ch) return null;
        v += cast(u16, ch - '0') * scale;
        scale /= 10;
    }
    if (1000 < v) return null;
    return v;
}

/// What the last of `patterns` that matches `s` says (one starting with `!`
/// excludes), or `none` if none matches.
fn decide(patterns: []const []const u8, s: []const u8, fold: bool, none: bool) bool {
    var out = none;
    for (patterns) |p| {
        const neg = std.mem.startsWith(u8, p, "!");
        if (glob(if (neg) p[1..] else p, s, fold)) out = !neg;
    }
    return out;
}

/// Whether `s` matches `p`: `*` any run of characters, `?` any one.
fn glob(p: []const u8, s: []const u8, fold: bool) bool {
    var pi: usize = 0;
    var si: usize = 0;
    var star: ?usize = null;
    var mark: usize = 0;
    while (si < s.len) {
        if (pi < p.len and (p[pi] == '?' or same(p[pi], s[si], fold))) {
            pi += 1;
            si += 1;
        } else if (pi < p.len and p[pi] == '*') {
            star = pi;
            mark = si;
            pi += 1;
        } else if (star) |st| {
            pi = st + 1;
            mark += 1;
            si = mark;
        } else return false;
    }
    while (pi < p.len and p[pi] == '*') pi += 1;
    return pi == p.len;
}

fn same(a: u8, b: u8, fold: bool) bool {
    return if (fold) std.ascii.toLower(a) == std.ascii.toLower(b) else a == b;
}

fn fail(arena: std.mem.Allocator, why: *[]const u8, comptime fmt: []const u8, args: anytype) error{ InvalidRules, OutOfMemory } {
    why.* = try std.fmt.allocPrint(arena, fmt, args);
    return error.InvalidRules;
}

/// A library's names to load it by: its soname on Linux; on macOS its
/// install name, then Homebrew's prefixes (dyld's default search has
/// neither /opt/homebrew/lib nor, lately, /usr/local/lib).
fn libNames(comptime base: []const u8) []const [:0]const u8 {
    return if (comptime @import("builtin").os.tag.isDarwin())
        &.{ base ++ ".1.dylib", "/opt/homebrew/lib/" ++ base ++ ".1.dylib", "/usr/local/lib/" ++ base ++ ".1.dylib" }
    else
        &.{base ++ ".so.1"};
}

fn openLib(names: []const [:0]const u8) ?*anyopaque {
    for (names) |n| if (std.c.dlopen(n, .{ .NOW = true })) |lib| return lib;
    return null;
}

fn sym(comptime T: type, lib: *anyopaque, name: [:0]const u8) ?T {
    return @ptrCast(@alignCast(std.c.dlsym(lib, name) orelse return null));
}

/// libzstd's streaming compression, as loaded.
const Zstd = struct {
    lib: *anyopaque,
    create: *const fn () callconv(.c) ?*anyopaque,
    free: *const fn (?*anyopaque) callconv(.c) usize,
    set: *const fn (*anyopaque, c_int, c_int) callconv(.c) usize,
    pledge: *const fn (*anyopaque, c_ulonglong) callconv(.c) usize,
    stream: *const fn (*anyopaque, *OutBuf, *InBuf, c_int) callconv(.c) usize,
    is_error: *const fn (usize) callconv(.c) c_uint,

    const lib_names = libNames("libzstd");
    const lib_name = lib_names[0];
    /// zstd.h: ZSTD_c_compressionLevel, ZSTD_e_continue, ZSTD_e_end.
    const c_compression_level: c_int = 100;
    const e_continue: c_int = 0;
    const e_end: c_int = 2;
    const InBuf = extern struct { src: ?*const anyopaque, size: usize, pos: usize };
    const OutBuf = extern struct { dst: ?*anyopaque, size: usize, pos: usize };

    fn open() ?Zstd {
        const lib = openLib(lib_names) orelse return null;
        return .{
            .lib = lib,
            .create = sym(@FieldType(Zstd, "create"), lib, "ZSTD_createCCtx") orelse return close(lib),
            .free = sym(@FieldType(Zstd, "free"), lib, "ZSTD_freeCCtx") orelse return close(lib),
            .set = sym(@FieldType(Zstd, "set"), lib, "ZSTD_CCtx_setParameter") orelse return close(lib),
            .pledge = sym(@FieldType(Zstd, "pledge"), lib, "ZSTD_CCtx_setPledgedSrcSize") orelse return close(lib),
            .stream = sym(@FieldType(Zstd, "stream"), lib, "ZSTD_compressStream2") orelse return close(lib),
            .is_error = sym(@FieldType(Zstd, "is_error"), lib, "ZSTD_isError") orelse return close(lib),
        };
    }

    fn close(lib: *anyopaque) ?Zstd {
        _ = std.c.dlclose(lib);
        return null;
    }
};

/// libbrotlienc's streaming compression, as loaded.
const Brotli = struct {
    lib: *anyopaque,
    create: *const fn (?*anyopaque, ?*anyopaque, ?*anyopaque) callconv(.c) ?*anyopaque,
    destroy: *const fn (*anyopaque) callconv(.c) void,
    set: *const fn (*anyopaque, c_int, u32) callconv(.c) c_int,
    stream: *const fn (*anyopaque, c_int, *usize, *[*]const u8, *usize, *[*]u8, ?*usize) callconv(.c) c_int,
    finished: *const fn (*anyopaque) callconv(.c) c_int,
    more: *const fn (*anyopaque) callconv(.c) c_int,

    const lib_names = libNames("libbrotlienc");
    const lib_name = lib_names[0];
    /// encode.h: BROTLI_PARAM_QUALITY, BROTLI_PARAM_LGWIN,
    /// BROTLI_OPERATION_PROCESS, BROTLI_OPERATION_FINISH.
    const param_quality: c_int = 1;
    const param_lgwin: c_int = 2;
    const op_process: c_int = 0;
    const op_finish: c_int = 2;

    fn open() ?Brotli {
        const lib = openLib(lib_names) orelse return null;
        return .{
            .lib = lib,
            .create = sym(@FieldType(Brotli, "create"), lib, "BrotliEncoderCreateInstance") orelse return close(lib),
            .destroy = sym(@FieldType(Brotli, "destroy"), lib, "BrotliEncoderDestroyInstance") orelse return close(lib),
            .set = sym(@FieldType(Brotli, "set"), lib, "BrotliEncoderSetParameter") orelse return close(lib),
            .stream = sym(@FieldType(Brotli, "stream"), lib, "BrotliEncoderCompressStream") orelse return close(lib),
            .finished = sym(@FieldType(Brotli, "finished"), lib, "BrotliEncoderIsFinished") orelse return close(lib),
            .more = sym(@FieldType(Brotli, "more"), lib, "BrotliEncoderHasMoreOutput") orelse return close(lib),
        };
    }

    fn close(lib: *anyopaque) ?Brotli {
        _ = std.c.dlclose(lib);
        return null;
    }
};

const testing = std.testing;

test "the coding a client gets: its preference, then the rule's order; q=0 is a refusal" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    var why: []const u8 = "";
    const c = try Compress.parse(arena.allocator(), .zon, ".{ .algorithms = .{ \"gzip\" } }", &why);
    const z = try Compress.parse(arena.allocator(), .zon, ".{}", &why);
    defer z.deinit();
    const ae = struct {
        fn f(v: []const u8) [1]http.Field {
            return .{.{ .name = "Accept-Encoding", .value = v }};
        }
    }.f;
    try testing.expectEqual(Coding.identity, c.choose(&.{}));
    try testing.expectEqual(Coding.gzip, c.choose(&ae("gzip")));
    try testing.expectEqual(Coding.gzip, c.choose(&ae("GZip;q=0.5")));
    try testing.expectEqual(Coding.gzip, c.choose(&ae("x-gzip")));
    try testing.expectEqual(Coding.gzip, c.choose(&ae("*")));
    try testing.expectEqual(Coding.identity, c.choose(&ae("gzip;q=0")));
    try testing.expectEqual(Coding.identity, c.choose(&ae("gzip;q=0.000, br")));
    try testing.expectEqual(Coding.identity, c.choose(&ae("*;q=0")));
    try testing.expectEqual(Coding.identity, c.choose(&ae("deflate, compress")));
    try testing.expectEqual(Coding.identity, c.choose(&ae("gzip;q=x")));
    // Every coding at the same q: the rule's order (zstd, gzip, br).
    try testing.expectEqual(Coding.zstd, z.choose(&ae("gzip, deflate, br, zstd")));
    try testing.expectEqual(Coding.gzip, z.choose(&ae("br, gzip")));
    try testing.expectEqual(Coding.br, z.choose(&ae("br")));
    // The client's preference first.
    try testing.expectEqual(Coding.br, z.choose(&ae("gzip;q=0.5, br")));
    try testing.expectEqual(Coding.zstd, z.choose(&ae("gzip;q=0.5, *;q=0.8")));
    // Values spread over several fields.
    try testing.expectEqual(Coding.br, z.choose(&.{ .{ .name = "Accept-Encoding", .value = "gzip;q=0.1" }, .{ .name = "accept-encoding", .value = "br" } }));
}

test "q values" {
    try testing.expectEqual(@as(?u16, 1000), parseQ("1"));
    try testing.expectEqual(@as(?u16, 1000), parseQ("1.000"));
    try testing.expectEqual(@as(?u16, 500), parseQ("0.5"));
    try testing.expectEqual(@as(?u16, 123), parseQ("0.123"));
    try testing.expectEqual(@as(?u16, 0), parseQ("0"));
    try testing.expectEqual(@as(?u16, null), parseQ("1.5"));
    try testing.expectEqual(@as(?u16, null), parseQ("0.1234"));
    try testing.expectEqual(@as(?u16, null), parseQ("2"));
    try testing.expectEqual(@as(?u16, null), parseQ(""));
}

test "what may be compressed: type, target, length; the last pattern that matches decides" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    var why: []const u8 = "";
    const c = try Compress.parse(arena.allocator(), .zon,
        \\.{ .algorithms = .{ "gzip" }, .content_types = .{ "text/*", "!text/event-stream", "*javascript*" },
        \\   .allow = .{ "!/raw/*", "/raw/ok?" }, .min_bytes = 100 }
    , &why);
    try testing.expect(c.compressible("/a.html", "text/html; charset=utf-8", 5000));
    try testing.expect(c.compressible("/a.html", "Text/HTML", null));
    try testing.expect(c.compressible("/a.js", "application/javascript", 100));
    try testing.expect(!c.compressible("/a.html", "text/html", 99));
    try testing.expect(!c.compressible("/s", "text/event-stream", 5000));
    try testing.expect(!c.compressible("/i.png", "image/png", 5000));
    try testing.expect(!c.compressible("/a.html", null, 5000));
    try testing.expect(!c.compressible("/raw/a.txt", "text/plain", 5000));
    try testing.expect(c.compressible("/raw/ok1", "text/plain", 5000));
    try testing.expect(!c.compressible("/raw/ok12", "text/plain", 5000));
}

test "glob" {
    try testing.expect(glob("*", "", false));
    try testing.expect(glob("a*c", "abbbc", false));
    try testing.expect(glob("a*c*", "abcxc", false));
    try testing.expect(glob("*.js", "/x/y.js", false));
    try testing.expect(!glob("*.js", "/x/y.jsx", false));
    try testing.expect(glob("a?c", "abc", false));
    try testing.expect(!glob("a?c", "ac", false));
    try testing.expect(glob("TEXT/*", "text/html", true));
    try testing.expect(!glob("TEXT/*", "text/html", false));
}

test "a compress file, in ZON and in JSON; what it refuses" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var why: []const u8 = "";
    const zon = try Compress.parse(a, .zon, ".{ .algorithms = .{ \"gzip\" }, .min_bytes = 10, .gzip_level = 9 }", &why);
    try testing.expectEqualSlices(Coding, &.{.gzip}, zon.codings);
    try testing.expectEqual(10, zon.file.min_bytes);
    const json = try Compress.parse(a, .json, "{ \"algorithms\": [\"gzip\"], \"content_types\": [\"text/*\"], \"gzip_level\": 1 }", &why);
    try testing.expectEqual(1, json.file.gzip_level);
    try testing.expectEqualStrings("text/*", json.file.content_types[0]);
    for ([_][]const u8{
        ".{ .algorithms = .{ \"deflate\" } }",
        ".{ .algorithms = .{ \"identity\" } }",
        ".{ .algorithms = .{ \"gzip\", \"gzip\" } }",
        ".{ .algorithms = .{} }",
        ".{ .algorithms = .{ \"gzip\" }, .gzip_level = 0 }",
        ".{ .algorithms = .{ \"gzip\" }, .zstd_level = 23 }",
        ".{ .algorithms = .{ \"gzip\" }, .brotli_level = 12 }",
        ".{ .algorithms = .{ \"gzip\" }, .brotli_lgwin = 9 }",
        ".{ .algorithms = .{ \"gzip\" }, .allow = .{ \"!\" } }",
        ".{ .algorithms = .{ \"gzip\" }, .level = 3 }",
    }) |src| try testing.expectError(error.InvalidRules, Compress.parse(a, .zon, src, &why));
}

/// A parent's body read in small pieces, and the body made.
const FakeBody = struct {
    in: []const u8,
    piece: usize,
    out: std.ArrayList(u8) = .empty,
    fail_write: bool = false,

    fn read(h: *anyopaque, buf: [*]u8, len: usize, n: *usize) callconv(.c) abi.Rc {
        const b: *FakeBody = @ptrCast(@alignCast(h));
        const k = @min(len, b.piece, b.in.len);
        @memcpy(buf[0..k], b.in[0..k]);
        b.in = b.in[k..];
        n.* = k;
        return .ok;
    }
    fn write(h: *anyopaque, bytes: abi.Str) callconv(.c) abi.Rc {
        const b: *FakeBody = @ptrCast(@alignCast(h));
        if (b.fail_write) return .failed;
        b.out.appendSlice(testing.allocator, bytes.slice()) catch return .failed;
        return .ok;
    }
    fn fieldGet(_: *anyopaque, _: abi.Str, _: u32, _: *abi.Str) callconv(.c) abi.Rc {
        return .absent;
    }
    fn io(b: *FakeBody) abi.BodyIo {
        return .{ .handle = b, .read = read, .write = write, .field_get = fieldGet, .status = 200 };
    }
};

fn testText(buf: []u8) []u8 {
    var prng: std.Random.DefaultPrng = .init(7);
    const words = [_][]const u8{ "burrow ", "cache ", "hit ", "miss ", "fill ", "block ", "\n" };
    var i: usize = 0;
    while (i < buf.len) {
        const w = words[prng.random().uintLessThan(usize, words.len)];
        const k = @min(w.len, buf.len - i);
        @memcpy(buf[i..][0..k], w[0..k]);
        i += k;
    }
    return buf;
}

fn compressed(c: *const Compress, coding: Coding, text: []const u8) !std.ArrayList(u8) {
    var fb: FakeBody = .{ .in = text, .piece = 777 };
    errdefer fb.out.deinit(testing.allocator);
    const raw = fb.io();
    // On this thread, its length unknown; then on another, known: the
    // second is the one returned.
    try testing.expect(c.transform(testing.allocator, coding, null, &raw, null));
    if (text.len != 0) try testing.expect(fb.out.items.len < text.len / 3);
    fb.out.clearRetainingCapacity();
    fb.in = text;
    var e: Encoders = .{ .io = testing.io, .gpa = testing.allocator, .limit = 2 };
    defer e.deinit();
    try testing.expect(c.transform(testing.allocator, coding, text.len, &raw, .{ .encoders = &e, .io = testing.io }));
    return fb.out;
}

test "gzip: the body made decompresses to the parent's" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    var why: []const u8 = "";
    const c = try Compress.parse(arena.allocator(), .zon, ".{ .algorithms = .{ \"gzip\" } }", &why);
    var buf: [300 * 1024]u8 = undefined;
    const text = testText(&buf);
    var out = try compressed(&c, .gzip, text);
    defer out.deinit(testing.allocator);
    try testing.expect(out.items.len < text.len / 3);
    var r: std.Io.Reader = .fixed(out.items);
    var window: [std.compress.flate.max_window_len]u8 = undefined;
    var d: std.compress.flate.Decompress = .init(&r, .gzip, &window);
    const back = try d.reader.allocRemaining(testing.allocator, .unlimited);
    defer testing.allocator.free(back);
    try testing.expectEqualSlices(u8, text, back);
    // An empty body is a valid empty stream.
    var empty = try compressed(&c, .gzip, "");
    defer empty.deinit(testing.allocator);
    var r0: std.Io.Reader = .fixed(empty.items);
    var d0: std.compress.flate.Decompress = .init(&r0, .gzip, &window);
    const back0 = try d0.reader.allocRemaining(testing.allocator, .unlimited);
    defer testing.allocator.free(back0);
    try testing.expectEqual(0, back0.len);
}

test "a failed write fails the transform" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    var why: []const u8 = "";
    const c = try Compress.parse(arena.allocator(), .zon, ".{ .algorithms = .{ \"gzip\" } }", &why);
    var buf: [100 * 1024]u8 = undefined;
    for ([_]bool{ false, true }) |fail_write| {
        var fb: FakeBody = .{ .in = testText(&buf), .piece = 4096, .fail_write = fail_write };
        defer fb.out.deinit(testing.allocator);
        const raw = fb.io();
        try testing.expectEqual(!fail_write, c.transform(testing.allocator, .gzip, null, &raw, null));
    }
}

test "zstd and br: the bodies made decompress to the parent's" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    var why: []const u8 = "";
    const c = Compress.parse(arena.allocator(), .zon, ".{ .algorithms = .{ \"zstd\", \"br\" } }", &why) catch |err| {
        if (err == error.InvalidRules) return error.SkipZigTest; // the libraries are not here
        return err;
    };
    defer c.deinit();
    var buf: [300 * 1024]u8 = undefined;
    const text = testText(&buf);
    const back = try testing.allocator.alloc(u8, text.len + 1);
    defer testing.allocator.free(back);
    {
        var out = try compressed(&c, .zstd, text);
        defer out.deinit(testing.allocator);
        try testing.expect(out.items.len < text.len / 3);
        const decompress = sym(*const fn ([*]u8, usize, [*]const u8, usize) callconv(.c) usize, c.zstd.?.lib, "ZSTD_decompress").?;
        const n = decompress(back.ptr, back.len, out.items.ptr, out.items.len);
        try testing.expectEqual(0, c.zstd.?.is_error(n));
        try testing.expectEqualSlices(u8, text, back[0..n]);
    }
    {
        var out = try compressed(&c, .br, text);
        defer out.deinit(testing.allocator);
        try testing.expect(out.items.len < text.len / 3);
        const dec = openLib(comptime libNames("libbrotlidec")) orelse return error.SkipZigTest;
        defer _ = std.c.dlclose(dec);
        const decompress = sym(*const fn (usize, [*]const u8, *usize, [*]u8) callconv(.c) c_int, dec, "BrotliDecoderDecompress").?;
        var n: usize = back.len;
        try testing.expectEqual(1, decompress(out.items.len, out.items.ptr, &n, back.ptr));
        try testing.expectEqualSlices(u8, text, back[0..n]);
    }
}
