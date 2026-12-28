//! Plugins (docs/plugins.md): shared libraries a remap rule runs in its
//! hooks, beside its rules files. `plugin_sdk.zig` is what a plugin sees;
//! this is burrow's side: loading a library, and the functions it calls
//! (`host`), over the request as burrow rules see it (`rules_host.Host`).
//!
//! Each config generation (`live.Live`) loads its own copy of each
//! library, from a memfd, so a reload picks up a rebuilt library and the
//! old copy is unloaded when the old generation's last request ends.

const std = @import("std");
const storm = @import("storm.zig");
const cast = @import("cast").cast;
const sdk = @import("burrow_plugin");
const engine = @import("rules");
const rules_host = @import("rules_host.zig");

pub const abi = sdk.abi;
const linux = std.os.linux;
const plan = engine.plan;
const Host = rules_host.Host;

comptime {
    // The interface numbers hooks and messages as the rules engine does.
    for (@typeInfo(plan.Hook).@"enum".field_names, @typeInfo(plan.Hook).@"enum".field_values) |n, v| std.debug.assert(@backingInt(@field(abi.Hook, n)) == v);
    for (@typeInfo(plan.Target).@"enum".field_names, @typeInfo(plan.Target).@"enum".field_values) |n, v| std.debug.assert(@backingInt(@field(abi.Target, n)) == v);
}

/// Why loading failed.
pub const Diagnostic = struct {
    buf: [512]u8 = undefined,
    message: []const u8 = "",

    fn set(d: *Diagnostic, comptime fmt: []const u8, args: anytype) void {
        d.message = std.fmt.bufPrint(&d.buf, fmt, args) catch d.buf[0..];
    }
};

pub const Error = error{InvalidPlugin};

/// Copies loaded, for unique memfd names.
var loads: std.atomic.Value(u64) = .init(0);

/// Tests: a negative control, `close` leaves what std.debug knows.
pub var test_keep_debug_info: bool = false;

/// dlclose, with what std.debug knows of the loaded libraries forgotten.
/// It keeps their address ranges and where their unwind tables are, and
/// never finds that one was unloaded: a later library loaded over part of
/// its range would be unwound by tables no longer mapped. Every allocation
/// of a Debug build's allocator takes a stack trace, so that crashed burrow
/// after a reload. Under std.debug's own lock, so that no other thread
/// finds the library again, or uses its tables, while it goes.
fn close(handle: *anyopaque) void {
    if (std.debug.SelfInfo == void or test_keep_debug_info) {
        _ = std.c.dlclose(handle);
        return;
    }
    const io = std.Options.debug_io;
    const known = std.debug.getSelfDebugInfo() catch unreachable;
    known.rwlock.lockUncancelable(io);
    defer known.rwlock.unlock(io);
    known.deinit(io);
    known.modules = .empty;
    known.ranges = .empty;
    known.unwind_cache = null;
    _ = std.c.dlclose(handle);
}

/// One loaded copy of a plugin library.
pub const Library = struct {
    gpa: std.mem.Allocator,
    /// As remap.zon names it.
    file: []const u8,
    handle: *anyopaque,
    /// The memfd the copy was loaded from, kept open while it is loaded:
    /// the loader knows a library by its path, `/proc/self/fd/N`, and a
    /// reused N must not find this one.
    fd: linux.fd_t,
    desc: *const abi.Plugin,
    /// The memfd's name, as `/proc/self/maps` shows the copy.
    memfd_name: []const u8,

    /// Loads a copy of `dir`/`file`. `file` is a file name: plugins load
    /// only from `dir`.
    pub fn load(gpa: std.mem.Allocator, io: std.Io, dir: []const u8, file: []const u8, diag: *Diagnostic) (Error || error{OutOfMemory})!*Library {
        if (dir.len == 0) {
            diag.set("plugin '{s}': no plugin_dir in the config, so no plugins", .{file});
            return error.InvalidPlugin;
        }
        if (file.len == 0 or std.mem.indexOfScalar(u8, file, '/') != null or std.mem.eql(u8, file, ".") or std.mem.eql(u8, file, "..")) {
            diag.set("plugin '{s}': a file name in plugin_dir, without a /", .{file});
            return error.InvalidPlugin;
        }
        const path = try std.fs.path.join(gpa, &.{ dir, file });
        defer gpa.free(path);
        const bytes = std.Io.Dir.cwd().readFileAlloc(io, path, gpa, .limited(1 << 30)) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => {
                diag.set("plugin '{s}': {s}", .{ path, @errorName(err) });
                return error.InvalidPlugin;
            },
        };
        defer gpa.free(bytes);

        const n = loads.fetchAdd(1, .monotonic);
        var name_buf: [128]u8 = undefined;
        const memfd_name = std.fmt.bufPrintSentinel(&name_buf, "burrow-plugin-{d}-{s}", .{ n, file[0..@min(file.len, 80)] }, 0) catch unreachable;
        const fd = try memfd(memfd_name, bytes, path, diag);
        errdefer _ = linux.close(fd);

        var proc_buf: [32]u8 = undefined;
        const proc_path = std.fmt.bufPrintSentinel(&proc_buf, "/proc/self/fd/{d}", .{fd}, 0) catch unreachable;
        // Every symbol bound now, so a missing one fails here rather than
        // in a request; and kept to itself.
        const handle = std.c.dlopen(proc_path, .{ .NOW = true }) orelse {
            diag.set("plugin '{s}': {s}", .{ path, dlerror() });
            return error.InvalidPlugin;
        };
        errdefer close(handle);
        const sym = std.c.dlsym(handle, abi.symbol) orelse {
            diag.set("plugin '{s}': no {s} (bp.exportPlugin)", .{ path, abi.symbol });
            return error.InvalidPlugin;
        };
        const get: *const fn () callconv(.c) *const abi.Plugin = @ptrCast(sym);
        const desc = get();
        if (desc.version != abi.version or desc.size < abi.Plugin.first_size) {
            diag.set("plugin '{s}': plugin interface version {d}; burrow has {d}", .{ path, desc.version, abi.version });
            return error.InvalidPlugin;
        }
        if (desc.hooks & abi.Hook.read_request.bit() != 0) {
            diag.set("plugin '{s}': read_request runs before remap, so a remap rule cannot use it; use remap", .{path});
            return error.InvalidPlugin;
        }
        const known = abi.Hook.remap.bit() | abi.Hook.send_request.bit() | abi.Hook.read_response.bit() | abi.Hook.send_response.bit();
        if (desc.hooks & ~known != 0) {
            diag.set("plugin '{s}': hooks 0x{x}: unknown", .{ path, desc.hooks });
            return error.InvalidPlugin;
        }

        const lib = try gpa.create(Library);
        errdefer gpa.destroy(lib);
        const file_copy = try gpa.dupe(u8, file);
        errdefer gpa.free(file_copy);
        lib.* = .{
            .gpa = gpa,
            .file = file_copy,
            .handle = handle,
            .fd = fd,
            .desc = desc,
            .memfd_name = try gpa.dupe(u8, memfd_name),
        };
        return lib;
    }

    /// Unloads the copy: no instance of it may be left.
    pub fn unload(lib: *Library) void {
        close(lib.handle);
        // A library the loader keeps (one with thread-local destructors,
        // say) stays mapped; its memfd stays open, so its path is never
        // another's.
        if (mapped(lib.memfd_name)) {
            std.debug.print("burrow: plugin {s}: still loaded after unloading; kept\n", .{lib.file});
        } else {
            _ = linux.close(lib.fd);
        }
        const gpa = lib.gpa;
        gpa.free(lib.memfd_name);
        gpa.free(lib.file);
        gpa.destroy(lib);
    }

    pub fn name(lib: *const Library) []const u8 {
        return lib.desc.name.slice();
    }
};

/// The copy of `bytes`, in a memfd that may be executed.
fn memfd(name: [:0]const u8, bytes: []const u8, path: []const u8, diag: *Diagnostic) Error!linux.fd_t {
    // MFD_EXEC: where memfds are no-exec by default (vm.memfd_noexec);
    // a kernel before 6.3 does not know the flag.
    const mfd_exec = 0x0010;
    var made = linux.memfd_create(name, linux.MFD.CLOEXEC | mfd_exec);
    if (linux.errno(made) == .INVAL) made = linux.memfd_create(name, linux.MFD.CLOEXEC);
    if (linux.errno(made) != .SUCCESS) {
        diag.set("plugin '{s}': memfd_create: {s}", .{ path, @tagName(linux.errno(made)) });
        return error.InvalidPlugin;
    }
    const fd: linux.fd_t = @intCast(made);
    var off: usize = 0;
    while (off < bytes.len) {
        const w = linux.write(fd, bytes[off..].ptr, bytes.len - off);
        switch (linux.errno(w)) {
            .SUCCESS => off += w,
            .INTR => {},
            else => |e| {
                _ = linux.close(fd);
                diag.set("plugin '{s}': copying: {s}", .{ path, @tagName(e) });
                return error.InvalidPlugin;
            },
        }
    }
    return fd;
}

/// Whether `/proc/self/maps` has the memfd `name`.
pub fn mapped(name: []const u8) bool {
    var buf: [64 * 1024]u8 = undefined;
    const fd = std.posix.openatZ(std.posix.AT.FDCWD, "/proc/self/maps", .{ .CLOEXEC = true }, 0) catch return false;
    defer _ = linux.close(fd);
    var needle_buf: [160]u8 = undefined;
    const needle = std.fmt.bufPrint(&needle_buf, "/memfd:{s} ", .{name}) catch return false;
    // Lines may straddle reads: keep the tail of each.
    var have: usize = 0;
    while (true) {
        const n = linux.read(fd, buf[have..].ptr, buf.len - have);
        if (linux.errno(n) == .INTR) continue;
        if (linux.errno(n) != .SUCCESS or n == 0) return false;
        have += n;
        if (std.mem.indexOf(u8, buf[0..have], needle) != null) return true;
        const keep = @min(have, needle.len);
        std.mem.copyForwards(u8, buf[0..keep], buf[have - keep .. have]);
        have = keep;
    }
}

fn dlerror() []const u8 {
    const e = std.c.dlerror() orelse return "dlopen failed";
    return std.mem.span(e);
}

/// One place a plugin is listed: a library and the instance its config
/// made.
pub const Instance = struct {
    lib: *Library,
    state: ?*anyopaque,
    hooks: u32,
    /// The plugin can make response bodies (`transform`).
    can_transform: bool = false,

    pub fn init(gpa: std.mem.Allocator, lib: *Library, config: []const u8, diag: *Diagnostic) (Error || error{OutOfMemory})!*Instance {
        var why: abi.Message = .{};
        const state = lib.desc.init(&host_api, .of(config), &why) orelse {
            diag.set("plugin '{s}': {s}", .{ lib.file, if (why.len != 0) why.buf[0..@min(why.len, why.buf.len)] else "init failed" });
            return error.InvalidPlugin;
        };
        const inst = gpa.create(Instance) catch |err| {
            lib.desc.deinit(state);
            return err;
        };
        inst.* = .{
            .lib = lib,
            .state = state,
            .hooks = lib.desc.hooks,
            .can_transform = lib.desc.has("transform") and lib.desc.transform != null,
        };
        return inst;
    }

    pub fn deinit(inst: *Instance, gpa: std.mem.Allocator) void {
        inst.lib.desc.deinit(inst.state);
        gpa.destroy(inst);
    }

    pub fn has(inst: *const Instance, hook: plan.Hook) bool {
        return inst.hooks & (cast(u32, 1) << @intCast(@backingInt(hook))) != 0;
    }

    /// Runs the plugin's `transform` on `body`; false if it failed.
    pub fn transform(inst: *const Instance, body: *const abi.BodyIo) bool {
        const f = inst.lib.desc.transform.?;
        return f(inst.state, body) == .proceed;
    }

    /// Runs the plugin's `hook` on `host`'s request; false if it failed.
    pub fn run(inst: *const Instance, hook: plan.Hook, host: *Host) bool {
        const r = inst.lib.desc.run(inst.state, @fromBackingInt(@intCast(@backingInt(hook))), @ptrCast(host));
        return r == .proceed;
    }
};

// The functions a plugin calls.

pub const host_api: abi.Host = .{
    .version = abi.version,
    .size = @sizeOf(abi.Host),
    .log = hLog,
    .field_get = fieldGet,
    .field_at = fieldAt,
    .field_set = fieldSet,
    .field_add = fieldAdd,
    .field_remove = fieldRemove,
    .status_get = statusGet,
    .status_set = statusSet,
    .method = method,
    .url_get = urlGet,
    .url_set = urlSet,
    .client_addr = clientAddr,
    .cache_status = cacheStatus,
    .set_cache_key = setCacheKey,
    .redirect = redirect,
    .respond = respond,
    .state_get = stateGet,
    .state_set = stateSet,
    .txn_id = txnId,
    .transform_body = transformBody,
    .tls_fingerprint = tlsFingerprint,
};

fn hostOf(txn: *abi.Handle) *Host {
    return @ptrCast(@alignCast(txn));
}

fn target(t: abi.Target) ?plan.Target {
    return switch (t) {
        .client_request, .server_request, .server_response, .client_response => @fromBackingInt(@intCast(@backingInt(t))),
        _ => null,
    };
}

fn rc(r: Host.Error!void) abi.Rc {
    r catch return .failed;
    return .ok;
}

/// What burrow rules may change, as `loader.checkBurrow` holds them to at
/// load time; a plugin is held to it per call. Only the message the hook
/// is for (a change to another would not reach anyone), and not a field
/// burrow writes itself: for its framing and connections (RFC 9112 §6,
/// RFC 9110 §7.6.1), a request's Via (§7.6.3) and Max-Forwards (§7.6.2), the
/// ranges it serves, and the Age it computes.
fn writable(h: *const Host, hdr: plan.Target, name: []const u8) bool {
    if (!plan.canWrite(h.hook, hdr)) return false;
    const framing = [_][]const u8{ "Content-Length", "Transfer-Encoding", "Connection", "Keep-Alive", "Proxy-Connection", "TE", "Trailer", "Upgrade" };
    if (inList(&framing, name)) return false;
    const response = hdr == .server_response or hdr == .client_response;
    if (!response and inList(&.{ "Via", "Max-Forwards" }, name)) return false;
    if (response and std.ascii.eqlIgnoreCase(name, "Content-Range")) return false;
    if (hdr == .client_response and inList(&.{ "Accept-Ranges", "Age" }, name)) return false;
    return true;
}

fn inList(list: []const []const u8, name: []const u8) bool {
    for (list) |n| if (std.ascii.eqlIgnoreCase(n, name)) return true;
    return false;
}

/// RFC 9110 §5.1: a field name is a token.
fn validName(name: []const u8) bool {
    if (name.len == 0) return false;
    for (name) |c| if (!isTchar(c)) return false;
    return true;
}

fn isTchar(c: u8) bool {
    return switch (c) {
        'a'...'z', 'A'...'Z', '0'...'9', '!', '#', '$', '%', '&', '\'', '*', '+', '-', '.', '^', '_', '`', '|', '~' => true,
        else => false,
    };
}

/// §5.5: no CR, LF or NUL, which would end the field or the message (and
/// no other control but tab).
fn validValue(value: []const u8) bool {
    for (value) |c| if ((c < 0x20 and c != '\t') or c == 0x7f) return false;
    return true;
}

/// A URL part, a location or a type: no space and no control.
fn validToken(value: []const u8) bool {
    for (value) |c| if (c <= 0x20 or c == 0x7f) return false;
    return true;
}

fn hLog(plugin: *const abi.Plugin, level: abi.Level, msg: abi.Str) callconv(.c) void {
    const tag = switch (level) {
        .err => "error",
        .warn => "warning",
        .info => "info",
        _ => "?",
    };
    storm.print("burrow: plugin {s}: {s}: {s}\n", .{ plugin.name.slice(), tag, msg.slice() });
}

fn fieldGet(txn: *abi.Handle, t: abi.Target, name: abi.Str, nth: u32, out: *abi.Str) callconv(.c) abi.Rc {
    const h = hostOf(txn);
    const hdr = target(t) orelse return .failed;
    var f = (h.fieldFind(hdr, name.slice()) catch return .failed) orelse return .absent;
    var i: u32 = 0;
    while (i < nth) : (i += 1) f = (h.fieldNextDup(hdr, f) catch return .failed) orelse return .absent;
    out.* = .of(h.fieldValue(hdr, f) catch return .failed);
    return .ok;
}

fn fieldAt(txn: *abi.Handle, t: abi.Target, i: u32, name: *abi.Str, value: *abi.Str) callconv(.c) abi.Rc {
    const h = hostOf(txn);
    const m = h.msgs[@backingInt(target(t) orelse return .failed)] orelse return .failed;
    var seen: u32 = 0;
    for (m.entries.items) |e| {
        if (!e.linked or e.destroyed) continue;
        if (seen == i) {
            name.* = .of(e.name);
            value.* = .of(e.value);
            return .ok;
        }
        seen += 1;
    }
    return .absent;
}

fn fieldSet(txn: *abi.Handle, t: abi.Target, name: abi.Str, value: abi.Str) callconv(.c) abi.Rc {
    const h = hostOf(txn);
    const hdr = target(t) orelse return .failed;
    if (!validName(name.slice()) or !validValue(value.slice()) or !writable(h, hdr, name.slice())) return .failed;
    if (h.fieldFind(hdr, name.slice()) catch return .failed) |first| {
        h.fieldSetValue(hdr, first, value.slice()) catch return .failed;
        var next = h.fieldNextDup(hdr, first) catch return .failed;
        while (next) |f| {
            next = h.fieldNextDup(hdr, f) catch return .failed;
            h.fieldDestroy(hdr, f) catch return .failed;
        }
        return .ok;
    }
    return addField(h, hdr, name.slice(), value.slice());
}

fn addField(h: *Host, hdr: plan.Target, name: []const u8, value: []const u8) abi.Rc {
    const f = h.fieldCreate(hdr, name) catch return .failed;
    h.fieldSetValue(hdr, f, value) catch return .failed;
    return rc(h.fieldAppend(hdr, f));
}

fn fieldAdd(txn: *abi.Handle, t: abi.Target, name: abi.Str, value: abi.Str) callconv(.c) abi.Rc {
    const h = hostOf(txn);
    const hdr = target(t) orelse return .failed;
    if (!validName(name.slice()) or !validValue(value.slice()) or !writable(h, hdr, name.slice())) return .failed;
    return addField(h, hdr, name.slice(), value.slice());
}

fn fieldRemove(txn: *abi.Handle, t: abi.Target, name: abi.Str) callconv(.c) abi.Rc {
    const h = hostOf(txn);
    const hdr = target(t) orelse return .failed;
    if (!writable(h, hdr, name.slice())) return .failed;
    var next = h.fieldFind(hdr, name.slice()) catch return .failed;
    while (next) |f| {
        next = h.fieldNextDup(hdr, f) catch return .failed;
        h.fieldDestroy(hdr, f) catch return .failed;
    }
    return .ok;
}

fn statusGet(txn: *abi.Handle, t: abi.Target, out: *u16) callconv(.c) abi.Rc {
    out.* = hostOf(txn).status(target(t) orelse return .failed) catch return .failed;
    return .ok;
}

/// Only the response the hook is for; and not to a status without a body
/// (RFC 9110 §15.3.5, §15.3.6, §15.4.5), nor a 206, whose ranges burrow
/// chose, as rules may not.
fn statusSet(txn: *abi.Handle, t: abi.Target, code: u16) callconv(.c) abi.Rc {
    const h = hostOf(txn);
    const hdr = target(t) orelse return .failed;
    if (plan.statusTarget(h.hook) != hdr) return .failed;
    if (code < 200 or code > 599 or code == 204 or code == 205 or code == 206 or code == 304) return .failed;
    return rc(h.setStatus(hdr, code));
}

fn method(txn: *abi.Handle, out: *abi.Str) callconv(.c) abi.Rc {
    out.* = .of(hostOf(txn).request_method);
    return .ok;
}

fn urlGet(txn: *abi.Handle, part: abi.UrlPart, out: *abi.Str) callconv(.c) abi.Rc {
    const h = hostOf(txn);
    const u = h.url orelse return .failed;
    out.* = .of(switch (part) {
        .scheme => u.scheme,
        .host => u.host,
        .path => u.path,
        .query => u.query,
        .port => std.fmt.allocPrint(h.arena, "{d}", .{h.urlPort(.client_request, {}) catch return .failed}) catch return .failed,
        _ => return .failed,
    });
    return .ok;
}

fn urlSet(txn: *abi.Handle, part: abi.UrlPart, value: abi.Str) callconv(.c) abi.Rc {
    const h = hostOf(txn);
    // As the client request's fields: only remap's change reaches the
    // parent.
    if (h.hook != .remap or h.url == null or !validToken(value.slice())) return .failed;
    const p: plan.UrlPart = switch (part) {
        .path => .path,
        .query => .query,
        else => return .failed,
    };
    return rc(h.urlSet(.client_request, {}, p, value.slice()));
}

fn clientAddr(txn: *abi.Handle, out: *abi.Str) callconv(.c) abi.Rc {
    const h = hostOf(txn);
    const a = (h.addr(.client) catch return .failed) orelse return .absent;
    // In the host's own buffer, which the next call reuses: the request's.
    out.* = .of(h.arena.dupe(u8, a.text) catch return .failed);
    return .ok;
}

fn cacheStatus(txn: *abi.Handle, out: *abi.Str) callconv(.c) abi.Rc {
    out.* = .of(hostOf(txn).cache_status);
    return .ok;
}

fn tlsFingerprint(txn: *abi.Handle, kind: abi.Str, out: *abi.Str) callconv(.c) abi.Rc {
    const f = hostOf(txn).fingerprints orelse return .absent;
    const k = std.meta.stringToEnum(@import("plugins/jax_fingerprint/jax_fingerprint.zig").Kind, kind.slice()) orelse return .absent;
    out.* = .of(f.text(k) orelse return .absent);
    return .ok;
}

fn setCacheKey(txn: *abi.Handle, key: abi.Str) callconv(.c) abi.Rc {
    const h = hostOf(txn);
    if (h.hook != .remap or key.len == 0) return .failed;
    return rc(h.setCacheKey(key.slice()));
}

fn redirect(txn: *abi.Handle, code: u16, location: abi.Str) callconv(.c) abi.Rc {
    const h = hostOf(txn);
    if (h.hook != .remap or code < 300 or code > 399 or !validToken(location.slice())) return .failed;
    return rc(h.redirect(code, location.slice()));
}

fn respond(txn: *abi.Handle, code: u16, body: abi.Str, content_type: abi.Str) callconv(.c) abi.Rc {
    const h = hostOf(txn);
    // §15.3.6: a 205 has no content, so no body can go with it.
    if (h.hook != .remap or code < 200 or code > 599 or code == 205 or !validValue(content_type.slice())) return .failed;
    return rc(h.setBody(code, body.slice(), content_type.slice()));
}

fn stateGet(txn: *abi.Handle, name: abi.Str, out: *abi.Str) callconv(.c) abi.Rc {
    const s = hostOf(txn).states orelse return .failed;
    out.* = .of(s.get(name.slice()) orelse return .absent);
    return .ok;
}

fn stateSet(txn: *abi.Handle, name: abi.Str, value: ?*const abi.Str) callconv(.c) abi.Rc {
    const h = hostOf(txn);
    const s = h.states orelse return .failed;
    if (name.len == 0) return .failed;
    const n = h.arena.dupe(u8, name.slice()) catch return .failed;
    const v = if (value) |p| h.arena.dupe(u8, p.slice()) catch return .failed else null;
    s.set(h.arena, n, v) catch return .failed;
    return .ok;
}

/// Only the plugin running, in read_response, for a response the handler
/// says may be changed (`Host.transform_ok`), and only one plugin per
/// response.
fn transformBody(txn: *abi.Handle) callconv(.c) abi.Rc {
    const h = hostOf(txn);
    if (h.hook != .read_response) return .failed;
    const p = h.plugin orelse return .failed;
    if (!p.can_transform) return .failed;
    if (!h.transform_ok) return .absent;
    if (h.transform) |t| return if (t == p) .ok else .absent;
    h.transform = p;
    return .ok;
}

fn txnId(txn: *abi.Handle) callconv(.c) u64 {
    return hostOf(txn).txn_id;
}
