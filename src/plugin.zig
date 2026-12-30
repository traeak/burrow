//! Plugins (docs/plugins.md): shared libraries a remap rule runs in its
//! hooks, beside its rules files. `plugin_sdk.zig` is what a plugin sees;
//! this is burrow's side: loading a library, and the functions it calls
//! (`host`), over the request as burrow rules see it (`rules_host.Host`).
//!
//! Each config generation (`live.Live`) loads its own copy of each
//! library, from a memfd on Linux or a private temporary file on macOS,
//! so a reload picks up a rebuilt library. The old copy is dlclosed when
//! the old generation's last request ends (dyld can retain TLS images).

const std = @import("std");
const builtin = @import("builtin");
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

/// Copies loaded, for unique copy names.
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
    if (builtin.os.tag == .macos) {
        known.mutex.lockUncancelable(io);
        defer known.mutex.unlock(io);
        known.deinit(io);
        known.modules = .empty;
        _ = std.c.dlclose(handle);
        return;
    }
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
    /// The copy's fd, kept open while loaded: on Linux the loader knows
    /// `/proc/self/fd/N`, and a reused N must not find this library.
    fd: std.posix.fd_t,
    desc: *const abi.Plugin,
    /// The memfd's name on Linux; the private copy's path on macOS.
    memfd_name: [:0]const u8,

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
        var copy_buf: [256]u8 = undefined;
        const fd = if (builtin.os.tag == .macos)
            try temporaryCopy(n, bytes, path, &copy_buf, diag)
        else
            try memfd(memfd_name, bytes, path, diag);
        const copy_name = if (builtin.os.tag == .macos) copy_buf[0..std.mem.indexOfScalar(u8, &copy_buf, 0).? :0] else memfd_name;
        errdefer discardCopy(fd, copy_name);

        var proc_buf: [32]u8 = undefined;
        const proc_path = if (builtin.os.tag == .macos) copy_name else std.fmt.bufPrintSentinel(&proc_buf, "/proc/self/fd/{d}", .{fd}, 0) catch unreachable;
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
        const get: *const fn () callconv(.c) *const abi.Plugin = @ptrCast(@alignCast(sym));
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
            .memfd_name = try gpa.dupeSentinel(u8, copy_name, 0),
        };
        return lib;
    }

    /// Unloads the copy: no instance of it may be left.
    pub fn unload(lib: *Library) void {
        close(lib.handle);
        // dyld can retain images with TLS after dlclose. Its random,
        // generation-specific path is never reused, so remove the macOS
        // backing copy anyway. Linux must keep the fd if still mapped:
        // otherwise /proc/self/fd/N could name another library later.
        if (builtin.os.tag == .macos) {
            discardCopy(lib.fd, lib.memfd_name);
        } else if (mapped(lib.memfd_name)) {
            std.debug.print("burrow: plugin {s}: still loaded after unloading; kept\n", .{lib.file});
        } else {
            discardCopy(lib.fd, lib.memfd_name);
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

extern "c" fn mkdtemp(template: [*:0]u8) ?[*:0]u8;

/// dyld must see a distinct path and inode for every generation. A private
/// mkdtemp directory prevents another user replacing the copy before dlopen.
/// Keep the file until dlclose: debug info may need to read it meanwhile.
fn temporaryCopy(n: u64, bytes: []const u8, path: []const u8, buf: *[256]u8, diag: *Diagnostic) Error!std.posix.fd_t {
    var dir_buf: [128]u8 = undefined;
    const dir = std.fmt.bufPrintSentinel(&dir_buf, "/private/tmp/burrow-plugin-{d}-XXXXXX", .{n}, 0) catch unreachable;
    if (mkdtemp(dir.ptr) == null) {
        diag.set("plugin '{s}': mkdtemp: {s}", .{ path, @tagName(std.posix.errno(-1)) });
        return error.InvalidPlugin;
    }
    errdefer _ = std.c.rmdir(dir.ptr);
    const copy_path = std.fmt.bufPrintSentinel(buf, "{s}/plugin.dylib", .{dir}, 0) catch unreachable;
    const fd = std.posix.openatZ(std.posix.AT.FDCWD, copy_path, .{ .ACCMODE = .RDWR, .CREAT = true, .EXCL = true, .CLOEXEC = true }, 0o600) catch |err| {
        diag.set("plugin '{s}': temporary copy: {s}", .{ path, @errorName(err) });
        return error.InvalidPlugin;
    };
    errdefer {
        _ = std.c.close(fd);
        _ = std.c.unlink(copy_path.ptr);
    }
    var off: usize = 0;
    while (off < bytes.len) {
        const w = std.c.write(fd, bytes[off..].ptr, bytes.len - off);
        switch (std.posix.errno(w)) {
            .SUCCESS => {
                if (w == 0) {
                    diag.set("plugin '{s}': copying: no progress", .{path});
                    return error.InvalidPlugin;
                }
                off += cast(usize, w);
            },
            .INTR => {},
            else => |e| {
                diag.set("plugin '{s}': copying: {s}", .{ path, @tagName(e) });
                return error.InvalidPlugin;
            },
        }
    }
    return fd;
}

fn discardCopy(fd: std.posix.fd_t, name: [:0]const u8) void {
    if (builtin.os.tag == .macos) {
        _ = std.c.close(fd);
        _ = std.c.unlink(name.ptr);
        var buf: [256]u8 = undefined;
        const dir = std.fmt.bufPrintSentinel(&buf, "{s}", .{std.fs.path.dirname(name).?}, 0) catch unreachable;
        _ = std.c.rmdir(dir.ptr);
    } else {
        _ = linux.close(fd);
    }
}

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
    const fd = cast(linux.fd_t, made);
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

/// Whether the loader still maps this copy (a memfd name or macOS path).
pub fn mapped(name: []const u8) bool {
    if (builtin.os.tag == .macos) {
        var i: u32 = 0;
        while (i < std.c._dyld_image_count()) : (i += 1) {
            if (std.mem.eql(u8, name, std.mem.span(std.c._dyld_get_image_name(i)))) return true;
        }
        return false;
    }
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
