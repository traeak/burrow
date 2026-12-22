//! burrow plugins: what a plugin imports (`@import("burrow_plugin")`).
//!
//! A plugin is a shared library that exports `burrow_plugin_v1`, which
//! returns its descriptor (`abi.Plugin`). burrow loads it per config
//! generation: a reload loads a fresh copy of the library, new requests go
//! to it, and the old copy is unloaded once the last request using it has
//! ended. So a plugin must leave nothing running when `deinit` returns: no
//! thread, no callback registered with a library, nothing pointing into
//! its code.
//!
//! Everything that crosses between burrow and a plugin is in `abi`: extern
//! structs and C calling convention, so a plugin built by another Zig
//! version, or in another build mode, still fits. A plugin need not use
//! `abi` itself: `exportPlugin` makes the descriptor from a Zig type, and
//! `Txn` wraps burrow's functions.
//!
//! ```
//! const bp = @import("burrow_plugin");
//!
//! const Auth = struct {
//!     token: []const u8,
//!
//!     pub fn init(config: []const u8) !*Auth { ... }
//!     pub fn deinit(a: *Auth) void { ... }
//!     pub fn remap(a: *Auth, txn: bp.Txn) !void {
//!         const got = txn.header(.client_request, "Authorization") orelse "";
//!         if (!std.mem.eql(u8, got, a.token)) try txn.respond(401, "", "text/plain");
//!     }
//! };
//!
//! comptime {
//!     bp.exportPlugin(Auth, "auth");
//! }
//! ```
//!
//! Hooks run in the request, on whichever thread or fiber serves it, many
//! at once: a plugin's own state must be safe to share, and a hook must
//! not block. Strings burrow gives a hook live until the request ends;
//! strings a hook gives burrow are copied.

const std = @import("std");

/// The interface between burrow and a plugin.
pub const abi = @import("plugin_abi.zig");

/// burrow's functions, set when the first instance is made. Each loaded
/// copy of a library has its own.
var host_api: *const abi.Host = undefined;
var descriptor: *const abi.Plugin = undefined;

pub const Target = abi.Target;
pub const UrlPart = abi.UrlPart;

/// A call into burrow that could not be done here (see `abi.Rc.failed`).
pub const Error = error{HostFailure};

fn check(rc: abi.Rc) Error!void {
    if (rc != .ok) return error.HostFailure;
}

/// A request, in a hook.
pub const Txn = struct {
    raw: *abi.Handle,

    /// The first value of field `name`, if it has one.
    pub fn header(t: Txn, target: Target, name: []const u8) ?[]const u8 {
        return t.headerNth(target, name, 0);
    }

    /// The `n`th value (from 0) of field `name`.
    pub fn headerNth(t: Txn, target: Target, name: []const u8, n: u32) ?[]const u8 {
        var out: abi.Str = .{};
        return if (host_api.field_get(t.raw, target, .of(name), n, &out) == .ok) out.slice() else null;
    }

    pub const Field = struct { name: []const u8, value: []const u8 };

    pub const Fields = struct {
        txn: Txn,
        target: Target,
        i: u32 = 0,

        pub fn next(it: *Fields) ?Field {
            var name: abi.Str = .{};
            var value: abi.Str = .{};
            if (host_api.field_at(it.txn.raw, it.target, it.i, &name, &value) != .ok) return null;
            it.i += 1;
            return .{ .name = name.slice(), .value = value.slice() };
        }
    };

    /// The message's fields, in order.
    pub fn headers(t: Txn, target: Target) Fields {
        return .{ .txn = t, .target = target };
    }

    /// Replaces every value of `name` with `value`, or adds it.
    pub fn setHeader(t: Txn, target: Target, name: []const u8, value: []const u8) Error!void {
        return check(host_api.field_set(t.raw, target, .of(name), .of(value)));
    }

    pub fn addHeader(t: Txn, target: Target, name: []const u8, value: []const u8) Error!void {
        return check(host_api.field_add(t.raw, target, .of(name), .of(value)));
    }

    pub fn removeHeader(t: Txn, target: Target, name: []const u8) Error!void {
        return check(host_api.field_remove(t.raw, target, .of(name)));
    }

    /// A response's status.
    pub fn status(t: Txn, target: Target) Error!u16 {
        var out: u16 = 0;
        try check(host_api.status_get(t.raw, target, &out));
        return out;
    }

    pub fn setStatus(t: Txn, target: Target, code: u16) Error!void {
        return check(host_api.status_set(t.raw, target, code));
    }

    pub fn method(t: Txn) []const u8 {
        var out: abi.Str = .{};
        return if (host_api.method(t.raw, &out) == .ok) out.slice() else "";
    }

    pub fn url(t: Txn, part: UrlPart) Error![]const u8 {
        var out: abi.Str = .{};
        try check(host_api.url_get(t.raw, part, &out));
        return out.slice();
    }

    /// The path is without its leading slash, as in burrow rules (and
    /// Traffic Server); the query is without its `?`.
    pub fn setUrl(t: Txn, part: UrlPart, value: []const u8) Error!void {
        return check(host_api.url_set(t.raw, part, .of(value)));
    }

    pub fn clientAddr(t: Txn) ?[]const u8 {
        var out: abi.Str = .{};
        return if (host_api.client_addr(t.raw, &out) == .ok) out.slice() else null;
    }

    pub fn cacheStatus(t: Txn) []const u8 {
        var out: abi.Str = .{};
        return if (host_api.cache_status(t.raw, &out) == .ok) out.slice() else "";
    }

    /// The client's TLS fingerprint, "ja3" or "ja4"; null if burrow has
    /// none (plain HTTP, or `tls_fingerprints` without it).
    pub fn tlsFingerprint(t: Txn, kind: []const u8) ?[]const u8 {
        if (!host_api.has("tls_fingerprint")) return null;
        var out: abi.Str = .{};
        return if (host_api.tls_fingerprint(t.raw, .of(kind), &out) == .ok) out.slice() else null;
    }

    pub fn setCacheKey(t: Txn, key: []const u8) Error!void {
        return check(host_api.set_cache_key(t.raw, .of(key)));
    }

    pub fn redirect(t: Txn, code: u16, location: []const u8) Error!void {
        return check(host_api.redirect(t.raw, code, .of(location)));
    }

    pub fn respond(t: Txn, code: u16, body: []const u8, content_type: []const u8) Error!void {
        return check(host_api.respond(t.raw, code, .of(body), .of(content_type)));
    }

    pub fn state(t: Txn, name: []const u8) ?[]const u8 {
        var out: abi.Str = .{};
        return if (host_api.state_get(t.raw, .of(name), &out) == .ok) out.slice() else null;
    }

    /// null clears it.
    pub fn setState(t: Txn, name: []const u8, value: ?[]const u8) Error!void {
        const v: abi.Str = if (value) |s| .of(s) else .{};
        return check(host_api.state_set(t.raw, .of(name), if (value != null) &v else null));
    }

    pub fn id(t: Txn) u64 {
        return host_api.txn_id(t.raw);
    }

    /// In `readResponse`: this plugin's `transformBody` makes the body of
    /// this response, which burrow then stores and serves as it would the
    /// parent's. False when this response's body cannot be changed: not a
    /// 200 with a body; `Cache-Control: no-transform`; a Content-Encoding
    /// (remove Accept-Encoding in `sendRequest`, or let burrow, which asks
    /// for identity where a plugin can transform); a Range request sent
    /// on as it came; another plugin already chose to.
    pub fn transformBody(t: Txn) bool {
        if (!host_api.has("transform_body")) return false;
        return host_api.transform_body(t.raw) == .ok;
    }
};

/// A response body on its way through `transformBody`: `in` is the
/// parent's body, `out` the body that replaces it. Reading waits for the
/// parent; a failure to read or write means the parent failed or the
/// client went, and the transform should return the error.
pub const Body = struct {
    raw: *const abi.BodyIo,
    in: std.Io.Reader,
    out: std.Io.Writer,

    pub fn status(b: *const Body) u16 {
        return b.raw.status;
    }

    /// The first value of the response's field `name`.
    pub fn header(b: *const Body, name: []const u8) ?[]const u8 {
        var out: abi.Str = .{};
        return if (b.raw.field_get(b.raw.handle, .of(name), 0, &out) == .ok) out.slice() else null;
    }

    /// The rest of the parent's body, up to `limit` bytes (more is
    /// `error.StreamTooLong`): for a transform that needs it whole.
    pub fn readAll(b: *Body, gpa: std.mem.Allocator, limit: usize) ![]u8 {
        return b.in.allocRemaining(gpa, .limited(limit));
    }

    fn stream(r: *std.Io.Reader, w: *std.Io.Writer, limit: std.Io.Limit) std.Io.Reader.StreamError!usize {
        const b: *Body = @alignCast(@fieldParentPtr("in", r));
        const dest = limit.slice(try w.writableSliceGreedy(1));
        var n: usize = 0;
        if (b.raw.read(b.raw.handle, dest.ptr, dest.len, &n) != .ok) return error.ReadFailed;
        if (n == 0) return error.EndOfStream;
        w.advance(n);
        return n;
    }

    fn drain(w: *std.Io.Writer, data: []const []const u8, splat: usize) std.Io.Writer.Error!usize {
        const b: *Body = @alignCast(@fieldParentPtr("out", w));
        try b.put(w.buffered());
        w.end = 0;
        var n: usize = 0;
        for (data[0 .. data.len - 1]) |d| {
            try b.put(d);
            n += d.len;
        }
        const last = data[data.len - 1];
        for (0..splat) |_| try b.put(last);
        return n + last.len * splat;
    }

    fn put(b: *Body, bytes: []const u8) std.Io.Writer.Error!void {
        if (bytes.len == 0) return;
        if (b.raw.write(b.raw.handle, .of(bytes)) != .ok) return error.WriteFailed;
    }
};

/// A line in burrow's log (stderr), after the plugin's name.
pub fn log(level: abi.Level, comptime fmt: []const u8, args: anytype) void {
    var buf: [1024]u8 = undefined;
    const msg = std.fmt.bufPrint(&buf, fmt, args) catch buf[0..];
    host_api.log(descriptor, level, .of(msg));
}

/// The methods of `T` that are hooks, by name.
const hook_methods = .{
    .{ "remap", abi.Hook.remap },
    .{ "sendRequest", abi.Hook.send_request },
    .{ "readResponse", abi.Hook.read_response },
    .{ "sendResponse", abi.Hook.send_response },
};

/// Exports `T` as the library's plugin, `name` in burrow's messages. `T`
/// has:
///
/// - `pub fn init(config: []const u8) !*T`: an instance, for the config
///   string remap.zon gives it.
/// - `pub fn deinit(self: *T) void`.
/// - Any of `pub fn remap`, `sendRequest`, `readResponse`, `sendResponse`,
///   each `fn (self: *T, txn: Txn) !void`. An error is logged and gives
///   the client a 500.
/// - `pub fn transformBody(self: *T, body: *Body) !void`, to change the
///   bodies of the responses `readResponse` chose (`Txn.transformBody`):
///   read `body.in`, write `body.out`.
///
/// Call it in a `comptime` block of the plugin's root file.
pub fn exportPlugin(comptime T: type, comptime name: []const u8) void {
    const S = struct {
        const desc: abi.Plugin = .{
            .name = .{ .ptr = name.ptr, .len = name.len },
            .hooks = blk: {
                var bits: u32 = 0;
                for (hook_methods) |m| {
                    if (@hasDecl(T, m[0])) bits |= m[1].bit();
                }
                break :blk bits;
            },
            .init = init,
            .deinit = deinit,
            .run = run,
            .transform = if (@hasDecl(T, "transformBody")) transform else null,
        };

        fn transform(instance: ?*anyopaque, raw: *const abi.BodyIo) callconv(.c) abi.Result {
            const self: *T = @ptrCast(@alignCast(instance.?));
            var in_buf: [16 * 1024]u8 = undefined;
            var out_buf: [16 * 1024]u8 = undefined;
            var body: Body = .{
                .raw = raw,
                .in = .{ .vtable = &.{ .stream = Body.stream }, .buffer = &in_buf, .seek = 0, .end = 0 },
                .out = .{ .vtable = &.{ .drain = Body.drain }, .buffer = &out_buf, .end = 0 },
            };
            T.transformBody(self, &body) catch |err| {
                // burrow knows of a failed read or write itself.
                if (err != error.ReadFailed and err != error.WriteFailed) log(.err, "transformBody: {s}", .{@errorName(err)});
                return .fail;
            };
            body.out.flush() catch return .fail;
            return .proceed;
        }

        fn get() callconv(.c) *const abi.Plugin {
            return &desc;
        }

        fn init(host: *const abi.Host, config: abi.Str, why: *abi.Message) callconv(.c) ?*anyopaque {
            host_api = host;
            descriptor = &desc;
            const self = T.init(config.slice()) catch |err| {
                const msg = std.fmt.bufPrint(&why.buf, "{s}", .{@errorName(err)}) catch why.buf[0..];
                why.len = msg.len;
                return null;
            };
            return self;
        }

        fn deinit(instance: ?*anyopaque) callconv(.c) void {
            const self: *T = @ptrCast(@alignCast(instance.?));
            self.deinit();
        }

        fn run(instance: ?*anyopaque, hook: abi.Hook, raw: *abi.Handle) callconv(.c) abi.Result {
            const self: *T = @ptrCast(@alignCast(instance.?));
            const txn: Txn = .{ .raw = raw };
            inline for (hook_methods) |m| {
                if (@hasDecl(T, m[0]) and hook == m[1]) {
                    @field(T, m[0])(self, txn) catch |err| {
                        log(.err, "{s}: {s}", .{ @tagName(m[1]), @errorName(err) });
                        return .fail;
                    };
                    return .proceed;
                }
            }
            return .proceed;
        }
    };
    @export(&S.get, .{ .name = abi.symbol });
}
