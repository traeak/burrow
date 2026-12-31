//! burrow rules in a request: the rules files a remap rule runs (`Set`),
//! and the host the engine runs them against (`Host`), over a request's
//! messages as burrow holds them.
//!
//! A message a hook can change is copied into a `Msg` first, a list of
//! entries the engine addresses by index: entries are never moved or
//! removed while it runs, only marked, so a handle stays valid after a
//! destroy, as the engine's contract requires. `Msg.fields` gives the
//! message back as burrow sends it.

const std = @import("std");
const storm = @import("storm.zig");
const tls_fingerprint = @import("plugins/jax_fingerprint/jax_fingerprint.zig");
const cast = @import("cast").cast;
const engine = @import("rules");
const http = @import("http.zig");
const remap = @import("remap.zig");
const dscp = @import("dscp.zig");
const stats = @import("stats.zig");
const plugin = @import("plugin.zig");
const tls = @import("tls.zig");

const Field = http.Field;
const plan = engine.plan;
const interp = engine.interp;
const loader = engine.loader;
const file_check = engine.file_check;
const mmdb = @import("mmdb.zig");
pub const Hook = plan.Hook;
pub const Target = plan.Target;

pub const Diagnostic = loader.Diagnostic;
pub const max_source_len = loader.max_source_len;

/// Bounds one built value, as in Traffic Server: on the stack, so a
/// request's rules never allocate for it.
const scratch_size = 8192;

/// One loaded rules file.
pub const File = struct {
    path: []const u8,
    rules: loader.Rules,
    /// The statistic behind each of `rules.counters`.
    counters: []const *std.atomic.Value(u64),
    /// An instance of each plugin the file declares (`burrow.plugin`), in
    /// declaration order: set by whoever loads the plugins (`live`), and
    /// unloaded with them.
    plugins: []const *plugin.Instance = &.{},
    /// The check of each file `burrow.fileReadable` names, which every
    /// request shares.
    checks: []file_check.FileCheck,
    /// Each geolocation database the rules declare (`burrow.geoDb`), in
    /// declaration order, mapped while the file is loaded.
    geo_dbs: []mmdb.Db,

    /// Loads and checks the rules file at `path` (`source` is its text).
    /// On error.InvalidRules, `diag` says where and why.
    pub fn load(gpa: std.mem.Allocator, path: []const u8, source: []const u8, io: std.Io, registry: *stats.RuleCounters, diag: *loader.Diagnostic) !*File {
        var rules = try loader.load(gpa, source, diag);
        errdefer rules.deinit();
        try loader.checkBurrow(&rules, diag);
        try checkPlugins(&rules, diag);
        const a = rules.arena.allocator();
        const counters = try a.alloc(*std.atomic.Value(u64), rules.counters.len);
        for (rules.counters, counters) |decl, *c| c.* = try registry.get(io, decl.name);
        // From the rules file's directory unless absolute, as for burrow.file;
        // each takes its first answer now.
        const checks = try a.alloc(file_check.FileCheck, rules.checks.len);
        const dir = std.fs.path.dirname(path) orelse ".";
        const now_s = file_check.monotonicSeconds();
        for (rules.checks, checks) |decl, *c| {
            const full = if (std.fs.path.isAbsolute(decl.path)) decl.path else try std.fmt.allocPrintSentinel(a, "{s}/{s}", .{ dir, decl.path }, 0);
            c.* = .init(full, now_s, file_check.canRead);
        }
        const geo_dbs = try a.alloc(mmdb.Db, rules.geo_dbs.len);
        var opened: usize = 0;
        errdefer for (geo_dbs[0..opened]) |*db| db.close();
        for (rules.geo_dbs, geo_dbs) |decl, *db| {
            const full = if (std.fs.path.isAbsolute(decl.path))
                try std.fmt.allocPrintSentinel(a, "{s}", .{decl.path}, 0)
            else
                try std.fmt.allocPrintSentinel(a, "{s}/{s}", .{ dir, decl.path }, 0);
            db.* = mmdb.Db.open(full) catch |err| return refuseFmt(diag, decl.line, decl.column, "cannot open {s}: {s}", .{ full, switch (err) {
                error.CannotOpen => "no such readable file",
                error.InvalidDatabase => "not a MaxMind DB file",
            } });
            opened += 1;
        }
        const f = try gpa.create(File);
        f.* = .{ .path = try a.dupe(u8, path), .rules = rules, .counters = counters, .checks = checks, .geo_dbs = geo_dbs };
        return f;
    }

    /// A plugin a rules file declares is a file in `plugin_dir`, as in
    /// remap.zon, given its config string as its one argument (or none).
    fn checkPlugins(rules: *const loader.Rules, diag: *loader.Diagnostic) error{InvalidRules}!void {
        for (rules.plugins) |p| {
            const bad_name = p.path.len == 0 or std.mem.indexOfScalar(u8, p.path, '/') != null or
                std.mem.eql(u8, p.path, ".") or std.mem.eql(u8, p.path, "..");
            if (bad_name) return refuse(diag, p, "a plugin is a file name in plugin_dir, without a /");
            if (p.args.len > 1) return refuse(diag, p, "a burrow plugin takes one argument, its config string");
        }
    }

    /// Reads each file the rules answer with (`burrow.file`), from the
    /// rules file's directory unless its path is absolute. A file over
    /// `max` bytes is refused, as burrow holds no larger response. On
    /// error.InvalidRules, `diag` says which file and why.
    pub fn readBodies(f: *File, gpa: std.mem.Allocator, io: std.Io, max: u64, diag: *loader.Diagnostic) error{ OutOfMemory, InvalidRules }!void {
        const dir = std.fs.path.dirname(f.path) orelse ".";
        const limit: usize = @intCast(@min(max, std.math.maxInt(usize) - 1));
        for (f.rules.files, 0..) |decl, i| {
            const full = if (std.fs.path.isAbsolute(decl.path)) try gpa.dupe(u8, decl.path) else try std.fs.path.join(gpa, &.{ dir, decl.path });
            defer gpa.free(full);
            const contents = std.Io.Dir.cwd().readFileAlloc(io, full, gpa, .limited(limit + 1)) catch |err| switch (err) {
                error.OutOfMemory => return error.OutOfMemory,
                error.StreamTooLong => return refuseFmt(diag, decl.line, decl.column, "body file {s} is larger than max_object_bytes, {d} bytes", .{ full, max }),
                else => return refuseFmt(diag, decl.line, decl.column, "cannot read body file {s}: {s}", .{ full, @errorName(err) }),
            };
            defer gpa.free(contents);
            try f.rules.setFile(i, contents);
        }
    }

    fn refuseFmt(diag: *loader.Diagnostic, line: usize, column: usize, comptime fmt: []const u8, args: anytype) error{InvalidRules} {
        var w: std.Io.Writer = .fixed(&diag.buf);
        // A message too long for buf is kept truncated.
        w.print(fmt, args) catch {};
        diag.* = .{ .line = line, .column = column, .buf = diag.buf, .len = w.end };
        return error.InvalidRules;
    }

    fn refuse(diag: *loader.Diagnostic, p: loader.PluginDecl, msg: []const u8) error{InvalidRules} {
        const n = @min(msg.len, diag.buf.len);
        @memcpy(diag.buf[0..n], msg[0..n]);
        diag.* = .{ .line = p.line, .column = p.column, .buf = diag.buf, .len = n };
        return error.InvalidRules;
    }

    pub fn destroy(f: *File, gpa: std.mem.Allocator) void {
        for (f.geo_dbs) |*db| db.close();
        f.rules.deinit();
        gpa.destroy(f);
    }
};

/// What a remap rule runs in its hooks, in order: remap.zon's top-level
/// rules file and plugins, then the rule's own.
pub const Set = struct {
    steps: []const Step = &.{},

    pub const Step = union(enum) {
        file: *File,
        plugin: *plugin.Instance,
    };

    pub fn has(s: Set, hook: Hook) bool {
        for (s.steps) |step| switch (step) {
            .file => |f| if (f.rules.planFor(hook) != null) return true,
            .plugin => |p| if (p.has(hook)) return true,
        };
        return false;
    }

    /// Whether a plugin of the set can change response bodies, so
    /// burrow asks parents for them unencoded and whole.
    pub fn transforms(s: Set) bool {
        for (s.steps) |step| switch (step) {
            .file => {},
            .plugin => |p| if (p.can_transform and p.has(.read_response)) return true,
        };
        return false;
    }
};

/// The states a request's rules have set (`burrow.state`), by name, so the
/// rules files of a request share them. Values live in the request's
/// arena; a request starts with none.
pub const States = struct {
    entries: std.ArrayList(Entry) = .empty,

    const Entry = struct { name: []const u8, value: []const u8 };

    pub fn get(s: *const States, name: []const u8) ?[]const u8 {
        for (s.entries.items) |e| if (std.mem.eql(u8, e.name, name)) return e.value;
        return null;
    }

    /// `name` and `value` must already be the request's own copies; null
    /// clears.
    pub fn set(s: *States, arena: std.mem.Allocator, name: []const u8, value: ?[]const u8) !void {
        for (s.entries.items, 0..) |*e, i| if (std.mem.eql(u8, e.name, name)) {
            if (value) |v| e.value = v else _ = s.entries.swapRemove(i);
            return;
        };
        if (value) |v| try s.entries.append(arena, .{ .name = name, .value = v });
    }
};

/// How running a hook's rules ended.
pub const Outcome = enum {
    /// Every file's rules ran, or stopped at an answer (`Host.answer`).
    done,
    /// An operation failed under `.fail_closed`: the client gets a 500.
    failed,
};

/// Runs `hook` of every step in `set` against `host`, in order: a rules
/// file's rules, or a plugin. A file whose rules fail under `.fail_open`
/// skips the rest of its own rules only; a plugin that fails fails the
/// request, as `.fail_closed` rules do. An answer (a redirect or a
/// respond) ends the hook.
pub fn run(set: Set, hook: Hook, host: *Host) Outcome {
    // The interpreter only reads scratch bytes it has written.
    var scratch: [scratch_size]u8 = undefined;
    host.hook = hook;
    for (set.steps) |step| {
        switch (step) {
            .file => |f| {
                const p = f.rules.planFor(hook) orelse continue;
                host.file = f;
                host.positions = f.rules.op_positions[@backingInt(hook)];
                const result = interp.run(Host, host, p, &scratch);
                if (result.outcome == .failed_closed) return .failed;
            },
            .plugin => |p| {
                if (!p.has(hook)) continue;
                host.file = null;
                host.positions = &.{};
                host.plugin = p;
                defer host.plugin = null;
                if (!p.run(hook, host)) return .failed;
            },
        }
        if (host.answer != null) break;
    }
    return .done;
}

/// One message's fields, as a hook changes them.
/// Timeouts a rules file gave the request's parent requests, in
/// milliseconds; null keeps remap.zon's.
pub const OriginTimeouts = struct {
    /// In place of the parent's `timeout_ms`.
    active: ?u32 = null,
    /// The wait for the response head, and between reads of its body.
    inactive: ?u32 = null,
    /// In place of `parent_request_timeout_ms`.
    connect: ?u32 = null,
};

pub const Msg = struct {
    entries: std.ArrayList(Entry) = .empty,
    /// A response's status.
    status: u16 = 0,
    /// A reason phrase `setReason` gave the response; null for the
    /// status's standard one.
    reason: ?[]const u8 = null,
    /// Whether the rules changed a field.
    changed: bool = false,

    const Entry = struct {
        name: []const u8,
        value: []const u8,
        /// Appended to the message; a created field is not part of it
        /// until then.
        linked: bool,
        destroyed: bool = false,
    };

    pub fn init(arena: std.mem.Allocator, from: []const Field, status: u16) !Msg {
        var m: Msg = .{ .status = status };
        try m.entries.ensureTotalCapacity(arena, from.len + 4);
        for (from) |f| m.entries.appendAssumeCapacity(.{ .name = f.name, .value = f.value, .linked = true });
        return m;
    }

    /// Sets the first field named `name` to `value`, removing the others;
    /// with null, removes them all.
    pub fn setValue(m: *Msg, arena: std.mem.Allocator, name: []const u8, value: ?[]const u8) !void {
        var set = value == null;
        for (m.entries.items) |*e| {
            if (!e.linked or e.destroyed or !std.ascii.eqlIgnoreCase(e.name, name)) continue;
            if (set) {
                e.destroyed = true;
            } else {
                e.value = value.?;
                set = true;
            }
        }
        if (!set) try m.entries.append(arena, .{ .name = name, .value = value.?, .linked = true });
        m.changed = true;
    }

    /// The fields as the rules left them, in order.
    pub fn fields(m: *const Msg, arena: std.mem.Allocator) ![]const Field {
        var out: std.ArrayList(Field) = try .initCapacity(arena, m.entries.items.len);
        for (m.entries.items) |e| if (e.linked and !e.destroyed) out.appendAssumeCapacity(.{ .name = e.name, .value = e.value });
        return out.items;
    }
};

/// The client request's URL, as the rules see it: the URL the rule maps
/// the request to, for its first parent (`remap.Rule.to`).
pub const ClientUrl = struct {
    scheme: []const u8,
    /// As in the URL: an IPv6 address keeps its brackets.
    host: []const u8,
    /// The port the URL names; 0 for the scheme's default.
    port: u16,
    /// Without the leading slash, as Traffic Server gives it.
    path: []const u8,
    query: []const u8,
    /// Whether the rules changed the path or the query.
    changed: bool = false,

    /// Splits an absolute URL (`scheme://authority/path?query`); null if
    /// it is not one.
    pub fn parse(url: []const u8) ?ClientUrl {
        const sep = std.mem.indexOf(u8, url, "://") orelse return null;
        const rest = url[sep + 3 ..];
        const auth_end = std.mem.indexOfAny(u8, rest, "/?") orelse rest.len;
        const authority = rest[0..auth_end];
        var host = authority;
        var port: u16 = 0;
        const close = if (authority.len > 0 and authority[0] == '[') std.mem.indexOfScalar(u8, authority, ']') orelse return null else 0;
        if (std.mem.lastIndexOfScalar(u8, authority, ':')) |c| if (c > close) {
            host = authority[0..c];
            port = std.fmt.parseInt(u16, authority[c + 1 ..], 10) catch return null;
        };
        const after = rest[auth_end..];
        const q = std.mem.indexOfScalar(u8, after, '?');
        const path = after[0 .. q orelse after.len];
        return .{
            .scheme = url[0..sep],
            .host = host,
            .port = port,
            .path = if (path.len > 0 and path[0] == '/') path[1..] else path,
            .query = if (q) |i| after[i + 1 ..] else "",
        };
    }

    /// The path with its leading slash, and the query after a `?` if
    /// there is one: the URL's request target.
    pub fn target(u: ClientUrl, arena: std.mem.Allocator) ![]const u8 {
        return std.mem.concat(arena, u8, &.{ "/", u.path, if (u.query.len != 0) "?" else "", u.query });
    }
};

/// What the rules answered the client with in place of the parent.
pub const Answer = union(enum) {
    redirect: struct { status: u16, location: []const u8 },
    respond: struct { status: u16, body: []const u8, content_type: []const u8 },
};

/// The engine's view of one request. Fields that do not apply to a hook
/// are left at their defaults: the plans' validation keeps the rules to
/// the messages their hook has.
pub const Host = struct {
    arena: std.mem.Allocator,
    /// The hook running (set by `run`).
    hook: Hook = .remap,
    /// The plugin running, if one is.
    plugin: ?*const plugin.Instance = null,
    /// In read_response: whether the response's body may be changed
    /// (a plugin's `transform`), and the plugin that will.
    transform_ok: bool = false,
    transform: ?*const plugin.Instance = null,
    /// The messages the hook can read or change, indexed by Target.
    msgs: [4]?*Msg = @splat(null),
    url: ?*ClientUrl = null,
    request_method: []const u8 = "",
    client_ip: ?remap.Ip = null,
    /// The client connection's port.
    client_port: ?u16 = null,
    /// The remap rule's source and target URLs (its `from` and its first
    /// parent), for `fromUrl` and `toUrl`.
    from_url: ?ClientUrl = null,
    to_url: ?ClientUrl = null,
    /// The parent a `send_request` sends to.
    next_hop: ?struct { host: []const u8, port: u16 } = null,
    /// The URL a `send_request` sends to: the parent's, with the request's
    /// path and query, for `serverUrl`.
    server_url: ?ClientUrl = null,
    /// Seconds since 1970.
    now_s: i64,
    /// One of `plan.cache_statuses`.
    cache_status: []const u8 = "none",
    /// The key the cache lookup used, if there was one.
    lookup_key: ?[]const u8 = null,
    /// Whether the response was made by burrow, not a parent or a cache,
    /// so `setBody` may replace its body.
    generated: bool = false,

    /// The client connection's mark, for `setDscp` and `setMark`.
    mark: ?*dscp.Mark = null,
    /// The client connection's word of session fields: requests on one
    /// connection are served one at a time, so it needs no lock.
    session_word: ?*u64 = null,
    /// Whether the rules' counters count this request: not for one made
    /// only to look (`Handler.look`).
    counting: bool = true,
    /// The request's debug flag, for `setDebug`; null, it does nothing.
    debug: ?*bool = null,
    /// Whether the request is logged, for `setHttpCntl(.logging, ...)`;
    /// null, it does nothing.
    logging: ?*bool = null,
    /// Whether the parent's response is kept out of the cache, for
    /// `setHttpCntl(.server_no_store, ...)`; null, it does nothing.
    no_store: ?*bool = null,
    /// Where `setEffectiveAddress` keeps the request's address; null, it
    /// changes only this hook's `clientIp()`.
    effective_ip: ?*?remap.Ip = null,
    /// The request's own timeouts to its parents, for `setOriginTimeout`;
    /// null, it does nothing.
    origin_timeouts: ?*OriginTimeouts = null,
    /// The request's states.
    states: ?*States = null,
    /// For `burrow.random`; without it, drawing fails.
    io: ?std.Io = null,
    /// burrow's id for the request and for its client connection, the
    /// requests that connection has carried (this one included), and, in
    /// `read_response`, those the parent connection carried before it.
    txn_id: u64 = 0,
    session_id: u64 = 0,
    txn_count: u64 = 0,
    server_txn_count: ?u64 = null,
    /// The UUID burrow made when it started.
    process_id: []const u8 = "",
    /// The client's TLS fingerprints; null for none.
    fingerprints: ?*const tls_fingerprint.Fingerprints = null,
    /// Who the client is, and the certificates and CAs now in effect it is
    /// judged by; null over plain HTTP.
    identity: ?*const tls.Identity = null,
    certs: ?*const tls.Certs = null,

    /// Set by the rules.
    cache_key: ?[]const u8 = null,
    /// What consistent-hash parent selection hashes, in place of the path
    /// and query (`setParentKey`).
    parent_key: ?[]const u8 = null,
    answer: ?Answer = null,
    body: ?struct { body: []const u8, content_type: []const u8 } = null,
    /// From `setBodyFrom`: the URL whose body answers in place of the
    /// parent's response, and the type that replaces the fetched one.
    body_from: ?struct { url: []const u8, content_type: ?[]const u8 } = null,
    failed: bool = false,

    /// The file running, for messages.
    file: ?*const File = null,
    positions: []const loader.Position = &.{},
    client_text: [64]u8 = undefined,
    /// A remap URL's port, in decimal, for `txnText`.
    port_text: [5]u8 = undefined,

    pub const Error = error{HostFailure};
    pub const Hdr = Target;
    pub const Field = u32;
    pub const Url = void;

    fn msg(h: *Host, hdr: Hdr) Error!*Msg {
        return h.msgs[@backingInt(hdr)] orelse error.HostFailure;
    }

    fn entry(h: *Host, hdr: Hdr, field: u32) Error!*Msg.Entry {
        const m = try h.msg(hdr);
        if (field >= m.entries.items.len) return error.HostFailure;
        const e = &m.entries.items[field];
        if (e.destroyed) return error.HostFailure;
        return e;
    }

    fn findFrom(h: *Host, hdr: Hdr, name: []const u8, start: usize) Error!?u32 {
        const m = try h.msg(hdr);
        for (m.entries.items[start..], start..) |e, i| {
            if (e.linked and !e.destroyed and std.ascii.eqlIgnoreCase(e.name, name)) return @intCast(i);
        }
        return null;
    }

    fn dupe(h: *Host, bytes: []const u8) Error![]const u8 {
        return h.arena.dupe(u8, bytes) catch error.HostFailure;
    }

    pub fn hdrGet(h: *Host, target: Target) Error!Hdr {
        _ = try h.msg(target);
        return target;
    }

    pub fn hdrRelease(_: *Host, _: Hdr) void {}

    pub fn fieldFind(h: *Host, hdr: Hdr, name: []const u8) Error!?u32 {
        return h.findFrom(hdr, name, 0);
    }

    pub fn fieldNextDup(h: *Host, hdr: Hdr, field: u32) Error!?u32 {
        const e = try h.entry(hdr, field);
        return h.findFrom(hdr, e.name, field + 1);
    }

    pub fn fieldRelease(_: *Host, _: Hdr, _: u32) void {}

    pub fn fieldValue(h: *Host, hdr: Hdr, field: u32) Error![]const u8 {
        return (try h.entry(hdr, field)).value;
    }

    pub fn fieldCreate(h: *Host, hdr: Hdr, name: []const u8) Error!u32 {
        const m = try h.msg(hdr);
        const owned = try h.dupe(name);
        m.entries.append(h.arena, .{ .name = owned, .value = "", .linked = false }) catch return error.HostFailure;
        return @intCast(m.entries.items.len - 1);
    }

    pub fn fieldSetValue(h: *Host, hdr: Hdr, field: u32, value: []const u8) Error!void {
        const e = try h.entry(hdr, field);
        e.value = try h.dupe(value);
        (try h.msg(hdr)).changed = true;
    }

    pub fn fieldAppend(h: *Host, hdr: Hdr, field: u32) Error!void {
        const e = try h.entry(hdr, field);
        e.linked = true;
        (try h.msg(hdr)).changed = true;
    }

    pub fn fieldDestroy(h: *Host, hdr: Hdr, field: u32) Error!void {
        const e = try h.entry(hdr, field);
        e.destroyed = true;
        (try h.msg(hdr)).changed = true;
    }

    pub fn urlGet(h: *Host, hdr: Hdr) Error!void {
        if (hdr != .client_request or h.url == null) return error.HostFailure;
    }

    pub fn urlRelease(_: *Host, _: Hdr, _: void) void {}

    pub fn urlHost(h: *Host, _: Hdr, _: void) Error![]const u8 {
        return h.url.?.host;
    }

    pub fn urlPath(h: *Host, _: Hdr, _: void) Error![]const u8 {
        return h.url.?.path;
    }

    pub fn urlQuery(h: *Host, _: Hdr, _: void) Error![]const u8 {
        return h.url.?.query;
    }

    pub fn urlScheme(h: *Host, _: Hdr, _: void) Error![]const u8 {
        return h.url.?.scheme;
    }

    pub fn urlPort(h: *Host, _: Hdr, _: void) Error!u16 {
        const u = h.url.?;
        if (u.port != 0) return u.port;
        return if (std.ascii.eqlIgnoreCase(u.scheme, "https")) 443 else 80;
    }

    /// Only the path and the query: a rule's requests go to its parents
    /// (`loader.checkBurrow` refuses the other setters).
    pub fn urlSet(h: *Host, _: Hdr, _: void, part: plan.UrlPart, value: []const u8) Error!void {
        const u = h.url.?;
        switch (part) {
            .path => u.path = try h.dupe(value),
            .query => u.query = try h.dupe(value),
            .host, .scheme, .port => return error.HostFailure,
        }
        u.changed = true;
    }

    pub fn urlSetPort(_: *Host, _: Hdr, _: void, _: u16) Error!void {
        return error.HostFailure;
    }

    pub fn redirect(h: *Host, code: u16, location: []const u8) Error!void {
        h.answer = .{ .redirect = .{ .status = code, .location = try h.dupe(location) } };
    }

    /// In remap (`status` set), answers in place of the parent; in
    /// send_response, replaces the body of a response burrow made.
    pub fn setBody(h: *Host, code: u16, body: []const u8, content_type: []const u8) Error!void {
        if (code != 0) {
            h.answer = .{ .respond = .{ .status = code, .body = try h.dupe(body), .content_type = try h.dupe(content_type) } };
            return;
        }
        // A response from a parent or a cache keeps its body.
        if (!h.generated) return;
        h.body = .{ .body = try h.dupe(body), .content_type = try h.dupe(content_type) };
    }

    /// The handler fetches `url` once the rules finish; a later call
    /// replaces an earlier one.
    pub fn setBodyFrom(h: *Host, url: []const u8, content_type: ?[]const u8) Error!void {
        h.body_from = .{ .url = try h.dupe(url), .content_type = if (content_type) |t| try h.dupe(t) else null };
    }

    /// Only `.peer`, the one source burrow has; `checkBurrow` refuses the
    /// others.
    pub fn setIpSource(_: *Host, source: plan.IpSource) Error!void {
        if (source != .peer) return error.HostFailure;
    }

    /// `clientIp()` gives it from here on, in this hook and the request's
    /// later ones.
    pub fn setEffectiveAddress(h: *Host, address: plan.Address) Error!void {
        const ip: remap.Ip = if (address.v4) .fromV4(address.bytes[0..4].*) else .{ .bytes = address.bytes };
        h.client_ip = ip;
        if (h.effective_ip) |e| e.* = ip;
    }

    /// Only the client's: `checkBurrow` refuses the others.
    pub fn addr(h: *Host, which: plan.Addr) Error!?interp.ConnAddr {
        if (which != .client) return null;
        const ip = h.client_ip orelse return null;
        var got: interp.ConnAddr = .{ .v4 = false, .bytes = ip.bytes, .text = "" };
        const mapped = std.mem.eql(u8, ip.bytes[0..12], &[_]u8{ 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff });
        var w: std.Io.Writer = .fixed(&h.client_text);
        if (mapped) {
            got.v4 = true;
            @memcpy(got.bytes[0..4], ip.bytes[12..16]);
            const a = std.Io.net.Ip4Address{ .bytes = ip.bytes[12..16].*, .port = 0 };
            w.print("{f}", .{a}) catch return error.HostFailure;
            // Ip4Address formats with its port.
            if (std.mem.lastIndexOfScalar(u8, w.buffered(), ':')) |c| w.end = c;
        } else {
            const a = std.Io.net.Ip6Address{ .bytes = ip.bytes, .port = 0 };
            w.print("{f}", .{a}) catch return error.HostFailure;
            // As "[addr]:port": the address alone.
            const text = w.buffered();
            if (text.len > 0 and text[0] == '[') {
                const close = std.mem.indexOfScalar(u8, text, ']') orelse return error.HostFailure;
                std.mem.copyForwards(u8, h.client_text[0..], text[1..close]);
                w.end = close - 1;
            }
        }
        got.text = w.buffered();
        return got;
    }

    pub fn now(h: *Host) Error!i64 {
        return h.now_s;
    }

    pub fn cacheStatus(h: *Host) Error![]const u8 {
        return h.cache_status;
    }

    pub fn fileReadable(h: *Host, index: u16) Error!bool {
        const f = h.file orelse return error.HostFailure;
        if (f.checks.len <= index) return error.HostFailure;
        return f.checks[index].isReadable(file_check.monotonicSeconds());
    }

    pub fn increment(h: *Host, index: u16) Error!void {
        const f = h.file orelse return error.HostFailure;
        if (index >= f.counters.len) return error.HostFailure;
        if (!h.counting) return;
        _ = f.counters[index].fetchAdd(1, .monotonic);
    }

    pub fn txnNumber(h: *Host, which: plan.TxnNumber) Error!?u64 {
        return switch (which) {
            .txn_id => h.txn_id,
            .session_id => h.session_id,
            .txn_count => h.txn_count,
            .server_txn_count => h.server_txn_count,
            .client_port => if (h.client_port) |p| p else null,
            .next_hop_port => if (h.next_hop) |n| n.port else null,
            // Every request burrow runs rules on is a client's: a
            // `setBodyFrom` fetch runs none.
            .internal => 0,
            // `checkBurrow` refuses it.
            .local_port => null,
            .tcp_rtt, .tcp_rto, .tcp_snd_cwnd, .tcp_retrans => tcpInfo(h, which),
        };
    }

    /// A field of the client connection's TCP_INFO (Linux's struct
    /// tcp_info), or null when there is no socket or the kernel says
    /// nothing.
    fn tcpInfo(h: *Host, which: plan.TxnNumber) ?u64 {
        if (@import("builtin").os.tag != .linux) return null;
        const m = h.mark orelse return null;
        const fd = m.handle orelse return null;
        // After eight one-byte fields, u32s: rto is the first, retrans the
        // eighth, rtt the sixteenth and snd_cwnd the nineteenth.
        const offset: usize = switch (which) {
            .tcp_rto => 8,
            .tcp_retrans => 36,
            .tcp_rtt => 68,
            .tcp_snd_cwnd => 80,
            else => return null,
        };
        var info: [104]u8 align(4) = @splat(0);
        var len: std.posix.socklen_t = info.len;
        const rc = std.os.linux.getsockopt(fd, std.posix.IPPROTO.TCP, std.os.linux.TCP.INFO, &info, &len);
        if (std.os.linux.errno(rc) != .SUCCESS or len < offset + 4) return null;
        return std.mem.readInt(u32, info[offset..][0..4], .native);
    }

    /// A text field from the `db`th geolocation database's entry for the
    /// client's address: MaxMind's nested layout first, then the flat one
    /// some other databases use.
    pub fn geoText(h: *Host, read: plan.GeoRead) Error!?[]const u8 {
        const db, const at = try h.geoEntry(read.db) orelse return null;
        return switch (read.field) {
            .country => db.text(at, &.{ "country", "iso_code" }) orelse db.text(at, &.{"country_code"}),
            .continent => db.text(at, &.{ "continent", "code" }) orelse db.text(at, &.{"continent"}),
            .asn_name => db.text(at, &.{"autonomous_system_organization"}),
        };
    }

    pub fn geoAsn(h: *Host, index: u8) Error!?u64 {
        const db, const at = try h.geoEntry(index) orelse return null;
        return db.uint(at, &.{"autonomous_system_number"});
    }

    /// A flag of MaxMind's Anonymous IP databases, which leave out those
    /// that are false.
    pub fn geoFlag(h: *Host, read: plan.GeoFlagRead) Error!bool {
        const db, const at = try h.geoEntry(read.db) orelse return false;
        return db.boolean(at, &.{switch (read.flag) {
            .anonymous => "is_anonymous",
            .tor => "is_tor_exit_node",
        }}) orelse false;
    }

    fn geoEntry(h: *Host, index: u8) Error!?struct { *const mmdb.Db, mmdb.Entry } {
        const f = h.file orelse return error.HostFailure;
        if (f.geo_dbs.len <= index) return error.HostFailure;
        const ip = h.client_ip orelse return null;
        const db = &f.geo_dbs[index];
        return .{ db, db.lookup(ip.bytes) orelse return null };
    }

    /// The remap rule's URLs, and the parent `send_request` sends to and
    /// the URL it sends; `checkBurrow` refuses the rest.
    pub fn txnText(h: *Host, which: plan.TxnText) Error!?[]const u8 {
        if (which == .next_hop_host) return if (h.next_hop) |n| n.host else null;
        if (which == .ja3) return if (h.fingerprints) |f| f.text(.ja3) else null;
        if (which == .ja4) return if (h.fingerprints) |f| f.text(.ja4) else null;
        if (which.isClientCert()) {
            const id = h.identity orelse return null;
            return id.field(h.certs, h.arena, which.certField().?) catch error.HostFailure;
        }
        const whole = which == .from_url or which == .to_url or which == .server_url;
        const url: plan.TxnText.Url = if (which.isServerUrl())
            .server
        else if (!which.isRemapUrl())
            return null
        else if (which == .to_url or (!whole and @backingInt(plan.TxnText.to_scheme) <= @backingInt(which)))
            .to
        else
            .from;
        const u = switch (url) {
            .from => h.from_url,
            .to => h.to_url,
            .server => h.server_url,
        } orelse return null;
        if (whole) {
            // Written out from its parts, as Traffic Server's TSUrlStringGet
            // does: the port only when the URL names one.
            var port_buf: [6]u8 = undefined;
            const port = if (u.port == 0) "" else std.fmt.bufPrint(&port_buf, ":{d}", .{u.port}) catch unreachable;
            const query_sep = if (u.query.len == 0) "" else "?";
            return std.mem.concat(h.arena, u8, &.{ u.scheme, "://", u.host, port, "/", u.path, query_sep, u.query }) catch error.HostFailure;
        }
        const first = plan.TxnText.urlPart(url, .scheme);
        return switch (@backingInt(which) - @backingInt(first)) {
            0 => u.scheme,
            1 => u.host,
            2 => blk: {
                const port: u16 = if (u.port != 0) u.port else if (std.ascii.eqlIgnoreCase(u.scheme, "https")) 443 else 80;
                break :blk std.fmt.bufPrint(&h.port_text, "{d}", .{port}) catch return error.HostFailure;
            },
            3 => u.path,
            else => u.query,
        };
    }

    /// The session word is the connection's: under HTTP/2 its requests
    /// run at once, so it is read and changed atomically.
    pub fn sessionGet(h: *Host, field: plan.SessionField) Error!u16 {
        const w = h.session_word orelse return error.HostFailure;
        return field.get(@atomicLoad(u64, w, .monotonic));
    }

    pub fn sessionSet(h: *Host, field: plan.SessionField, value: u16) Error!void {
        const w = h.session_word orelse return error.HostFailure;
        var old = @atomicLoad(u64, w, .monotonic);
        while (@cmpxchgWeak(u64, w, old, (old & ~field.mask()) | (cast(u64, value) << field.shift()), .monotonic, .monotonic)) |seen| old = seen;
    }

    pub fn processId(h: *Host) Error![]const u8 {
        return h.process_id;
    }

    /// From 0 to n - 1. A u64 reduced modulo n: the bias is under n / 2^64.
    pub fn random(h: *Host, n: u16) Error!u16 {
        const io = h.io orelse return error.HostFailure;
        if (n == 0) return error.HostFailure;
        var b: [8]u8 = undefined;
        io.random(&b);
        return @intCast(std.mem.readInt(u64, &b, .little) % n);
    }

    pub fn setStrategy(_: *Host, _: ?u16) Error!void {
        return error.HostFailure;
    }

    fn stateName(h: *Host, index: u16) Error![]const u8 {
        const f = h.file orelse return error.HostFailure;
        if (index >= f.rules.states.len) return error.HostFailure;
        return f.rules.states[index].name;
    }

    pub fn stateGet(h: *Host, index: u16) Error!?[]const u8 {
        const s = h.states orelse return error.HostFailure;
        return s.get(try h.stateName(index));
    }

    pub fn stateSet(h: *Host, index: u16, value: ?[]const u8) Error!void {
        const s = h.states orelse return error.HostFailure;
        const name = try h.stateName(index);
        const copy = if (value) |v| try h.dupe(v) else null;
        s.set(h.arena, name, copy) catch return error.HostFailure;
    }

    /// Applied at once: the hooks that have it (remap, send_response) run
    /// before the response to the client goes out.
    pub fn setDscp(h: *Host, value: u6) Error!void {
        const m = h.mark orelse return error.HostFailure;
        m.set(value);
    }

    /// Applied at once, as `setDscp` is.
    pub fn setMark(h: *Host, value: u32) Error!void {
        const m = h.mark orelse return error.HostFailure;
        m.setSoMark(value);
    }

    /// Applied at once, as `setDscp` is; a name the kernel refuses fails.
    pub fn setCongestionControl(h: *Host, name: []const u8) Error!void {
        const m = h.mark orelse return error.HostFailure;
        m.setCongestion(name) catch return error.HostFailure;
    }

    /// Never fails: the rules that call it are valid in every hook, so
    /// a rules file that runs under Traffic Server runs here too.
    pub fn setDebug(h: *Host) Error!void {
        if (h.debug) |d| d.* = true;
    }

    /// Only the controls `checkBurrow` lets a rules file have.
    /// The controls burrow keeps; `checkBurrow` refuses the others.
    pub fn httpCntl(h: *Host, cntl: plan.HttpCntl) Error!bool {
        const flag = switch (cntl) {
            .logging => h.logging,
            .txn_debug => h.debug,
            .server_no_store => h.no_store,
            .intercept_retry, .resp_cacheable, .req_cacheable, .skip_remap => return error.HostFailure,
        };
        return if (flag) |f| f.* else error.HostFailure;
    }

    pub fn setHttpCntl(h: *Host, cntl: plan.HttpCntl, on: bool) Error!void {
        const flag = switch (cntl) {
            .logging => h.logging,
            .txn_debug => h.debug,
            .server_no_store => h.no_store,
            .intercept_retry, .resp_cacheable, .req_cacheable, .skip_remap => return error.HostFailure,
        };
        if (flag) |f| f.* = on;
    }

    /// Only the timeouts `checkBurrow` lets a rules file have.
    pub fn setOriginTimeout(h: *Host, kind: plan.OriginTimeout, ms: u32) Error!void {
        const t = h.origin_timeouts orelse return;
        switch (kind) {
            .active => t.active = ms,
            .inactive => t.inactive = ms,
            .connect => t.connect = ms,
            .dns => return error.HostFailure,
        }
    }

    /// The first key set stays, as in Traffic Server.
    pub fn setCacheKey(h: *Host, key: []const u8) Error!void {
        if (h.cache_key != null) return;
        h.cache_key = try h.dupe(key);
    }

    /// The first key set stays, as a cache key's does.
    pub fn setParentKey(h: *Host, key: []const u8) Error!void {
        if (h.parent_key != null) return;
        h.parent_key = try h.dupe(key);
    }

    pub fn cacheKey(h: *Host, dst: []u8) Error!?usize {
        const key = h.lookup_key orelse return null;
        if (key.len > dst.len) return error.HostFailure;
        @memcpy(dst[0..key.len], key);
        return key.len;
    }

    pub fn method(h: *Host, hdr: Hdr) Error![]const u8 {
        if (hdr != .client_request and hdr != .server_request) return error.HostFailure;
        return h.request_method;
    }

    pub fn status(h: *Host, hdr: Hdr) Error!u16 {
        const m = try h.msg(hdr);
        if (m.status == 0) return error.HostFailure;
        return m.status;
    }

    /// A response with no body (1xx, 204, 205, 304) keeps its status, as does
    /// a 206: burrow has framed it as one already. `loader.checkBurrow`
    /// refuses those statuses as new ones.
    pub fn setStatus(h: *Host, hdr: Hdr, code: u16) Error!void {
        const m = try h.msg(hdr);
        if (m.status == 0 or framed(m.status) or framed(code)) return error.HostFailure;
        m.status = code;
        // As in Traffic Server: a new status brings its standard reason.
        m.reason = null;
        m.changed = true;
    }

    /// Only on the client response: burrow writes the standard reason for
    /// a parent's status, so `loader.checkBurrow` refuses one in
    /// read_response.
    pub fn setReason(h: *Host, hdr: Hdr, reason: []const u8) Error!void {
        if (hdr != .client_response) return error.HostFailure;
        const m = try h.msg(hdr);
        if (m.status == 0) return error.HostFailure;
        m.reason = try h.dupe(reason);
        m.changed = true;
    }

    /// Runs the `index`th plugin the running file declares, in remap
    /// (the plan allows calls nowhere else): its `remap` hook, on this
    /// request. A plugin that fails is an op that fails. One that answers
    /// ends the hook, as a redirect does.
    pub fn callPlugin(h: *Host, index: u16) Error!interp.PluginResult {
        const f = h.file orelse return error.HostFailure;
        if (index >= f.plugins.len) return error.HostFailure;
        if (!f.plugins[index].run(.remap, h)) return error.HostFailure;
        return .{ .status = 0, .redirect = h.answer != null };
    }

    pub fn setConfig(_: *Host, _: u16, _: interp.ConfigArg) Error!void {
        return error.HostFailure;
    }

    pub fn failTransaction(h: *Host) void {
        h.failed = true;
    }

    pub fn recordError(h: *Host, err: anyerror, op_index: usize) void {
        const path = if (h.file) |f| f.path else "rules";
        if (op_index < h.positions.len) {
            const at = h.positions[op_index];
            storm.print("burrow: rules {s}:{d}:{d}: {s}\n", .{ path, at.line, at.column, @errorName(err) });
        } else {
            storm.print("burrow: rules {s}: {s}\n", .{ path, @errorName(err) });
        }
    }
};

/// Statuses whose framing burrow decides: no body (1xx, 204, 304, and 205,
/// RFC 9110 §15.3.6), or ranges of one (206).
fn framed(code: u16) bool {
    return code < 200 or code == 204 or code == 205 or code == 206 or code == 304;
}

test "Url.parse" {
    const u = ClientUrl.parse("http://origin.example:8080/base/a?x=1").?;
    try std.testing.expectEqualStrings("http", u.scheme);
    try std.testing.expectEqualStrings("origin.example", u.host);
    try std.testing.expectEqual(cast(u16, 8080), u.port);
    try std.testing.expectEqualStrings("base/a", u.path);
    try std.testing.expectEqualStrings("x=1", u.query);
    const v = ClientUrl.parse("https://[::1]/").?;
    try std.testing.expectEqualStrings("[::1]", v.host);
    try std.testing.expectEqual(cast(u16, 0), v.port);
    try std.testing.expectEqualStrings("", v.path);
    const w = ClientUrl.parse("http://h?q").?;
    try std.testing.expectEqualStrings("", w.path);
    try std.testing.expectEqualStrings("q", w.query);
    try std.testing.expect(ClientUrl.parse("nothing") == null);
}

test "a hook's rules change a message" {
    const a = std.testing.allocator;
    var arena_state: std.heap.ArenaAllocator = .init(a);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    var registry: stats.RuleCounters = .init(a);
    defer registry.deinit();
    var diag: loader.Diagnostic = .{};
    const f = try File.load(a, "t.zig",
        \\const burrow = @import("burrow");
        \\const seen = burrow.counter("rules.seen");
        \\pub fn send_response(resp: burrow.ClientResponse, req: burrow.ClientRequest) void {
        \\    resp.rmHeader("Server");
        \\    resp.setHeader("X-Path", req.path());
        \\    resp.addHeader("Via", "burrow");
        \\    if (resp.status().in(500, 599)) {
        \\        resp.setHeader("Cache-Control", "no-store");
        \\        resp.setStatus(503);
        \\    }
        \\    seen.increment();
        \\}
    , std.testing.io, &registry, &diag);
    defer f.destroy(a);
    var req = try Msg.init(arena, &.{.{ .name = "Host", .value = "h" }}, 0);
    var resp = try Msg.init(arena, &.{ .{ .name = "Server", .value = "x" }, .{ .name = "Via", .value = "a" }, .{ .name = "server", .value = "y" } }, 502);
    var url = ClientUrl.parse("http://o/a/b?q").?;
    var host: Host = .{ .arena = arena, .now_s = 0, .url = &url };
    host.msgs[@backingInt(Target.client_request)] = &req;
    host.msgs[@backingInt(Target.client_response)] = &resp;
    try std.testing.expectEqual(Outcome.done, run(.{ .steps = &.{.{ .file = f }} }, .send_response, &host));
    const out = try resp.fields(arena);
    try std.testing.expectEqual(cast(usize, 4), out.len);
    try std.testing.expectEqualStrings("Via", out[0].name);
    try std.testing.expectEqualStrings("X-Path", out[1].name);
    try std.testing.expectEqualStrings("a/b", out[1].value);
    try std.testing.expectEqualStrings("Via", out[2].name);
    try std.testing.expectEqualStrings("burrow", out[2].value);
    try std.testing.expectEqualStrings("Cache-Control", out[3].name);
    try std.testing.expectEqual(cast(u16, 503), resp.status);
    try std.testing.expectEqual(cast(u64, 1), (try registry.get(std.testing.io, "rules.seen")).load(.monotonic));
}

test "burrow.file answers with a file read from the rules file's directory, and refuses one it can't read or that is too large" {
    const a = std.testing.allocator;
    const io = std.testing.io;
    var arena_state: std.heap.ArenaAllocator = .init(a);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    var registry: stats.RuleCounters = .init(a);
    defer registry.deinit();
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.createDirPath(io, "rules/errors");
    // Larger than a built value may be: a body from a file is used as it is.
    const big: [scratch_size + 100]u8 = @splat('x');
    try tmp.dir.writeFile(io, .{ .sub_path = "rules/errors/403.html", .data = &big });
    const path = try std.fmt.allocPrint(arena, ".zig-cache/tmp/{s}/rules/t.zig", .{tmp.sub_path});
    const source =
        \\const burrow = @import("burrow");
        \\pub fn remap(req: burrow.ClientRequest) void {
        \\    req.respond(403, burrow.file("errors/403.html"), "text/html");
        \\}
    ;

    var diag: loader.Diagnostic = .{};
    const f = try File.load(a, path, source, io, &registry, &diag);
    defer f.destroy(a);
    try f.readBodies(a, io, big.len, &diag);
    var req = try Msg.init(arena, &.{.{ .name = "Host", .value = "h" }}, 0);
    var url = ClientUrl.parse("http://o/a").?;
    var host: Host = .{ .arena = arena, .now_s = 0, .url = &url };
    host.msgs[@backingInt(Target.client_request)] = &req;
    try std.testing.expectEqual(Outcome.done, run(.{ .steps = &.{.{ .file = f }} }, .remap, &host));
    const answer = host.answer.?.respond;
    try std.testing.expectEqual(cast(u16, 403), answer.status);
    try std.testing.expectEqualStrings(&big, answer.body);
    try std.testing.expectEqualStrings("text/html", answer.content_type);

    // One byte over the cap.
    try std.testing.expectError(error.InvalidRules, f.readBodies(a, io, big.len - 1, &diag));
    try std.testing.expectEqual(cast(usize, 3), diag.line);
    try std.testing.expectEqual(cast(usize, 34), diag.column);
    try std.testing.expect(std.mem.endsWith(u8, diag.message(), "/rules/errors/403.html is larger than max_object_bytes, 8291 bytes"));

    const missing = try File.load(a, path, "const burrow = @import(\"burrow\");\npub fn remap(req: burrow.ClientRequest) void {\n    req.respond(403, burrow.file(\"no.html\"), \"text/html\");\n}", io, &registry, &diag);
    defer missing.destroy(a);
    try std.testing.expectError(error.InvalidRules, missing.readBodies(a, io, big.len, &diag));
    try std.testing.expect(std.mem.endsWith(u8, diag.message(), "/rules/no.html: FileNotFound"));
}

test "burrow.fileReadable reads a file beside the rules file, and sees it go" {
    const a = std.testing.allocator;
    const io = std.testing.io;
    var arena_state: std.heap.ArenaAllocator = .init(a);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    var registry: stats.RuleCounters = .init(a);
    defer registry.deinit();
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.createDirPath(io, "rules");
    try tmp.dir.writeFile(io, .{ .sub_path = "rules/healthy", .data = "" });
    const path = try std.fmt.allocPrint(arena, ".zig-cache/tmp/{s}/rules/t.zig", .{tmp.sub_path});
    const source =
        \\const burrow = @import("burrow");
        \\pub fn remap(req: burrow.ClientRequest) void {
        \\    if (burrow.fileReadable("healthy")) {
        \\        req.setHeader("X-Healthy", "1");
        \\    }
        \\    if (!burrow.fileReadable("draining")) {
        \\        req.setHeader("X-Not-Draining", "1");
        \\    }
        \\}
    ;
    var diag: loader.Diagnostic = .{};
    const f = try File.load(a, path, source, io, &registry, &diag);
    defer f.destroy(a);
    try std.testing.expectEqual(cast(usize, 2), f.checks.len);

    const HEALTHY = true;
    const GONE = false;
    for ([_]bool{ HEALTHY, GONE }) |healthy| {
        if (!healthy) {
            try tmp.dir.deleteFile(io, "rules/healthy");
            // Due now, rather than a second from now.
            f.checks[0].next_s.store(0, .monotonic);
        }
        var req = try Msg.init(arena, &.{}, 0);
        var host: Host = .{ .arena = arena, .now_s = 0 };
        host.msgs[@backingInt(Target.client_request)] = &req;
        try std.testing.expectEqual(Outcome.done, run(.{ .steps = &.{.{ .file = f }} }, .remap, &host));
        const out = try req.fields(arena);
        try std.testing.expectEqual(@as(usize, if (healthy) 2 else 1), out.len);
        try std.testing.expectEqualStrings(if (healthy) "X-Healthy" else "X-Not-Draining", out[0].name);
    }
}

test "burrow.geoDb reads databases beside the rules file, by the client's address" {
    const a = std.testing.allocator;
    const io = std.testing.io;
    var arena_state: std.heap.ArenaAllocator = .init(a);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    var registry: stats.RuleCounters = .init(a);
    defer registry.deinit();
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.createDirPath(io, "rules/geo");

    // MaxMind's nested layout, for 127/8 and 2001:db8::/32, and a flat
    // one with an ASN, for 127/8.
    const T = mmdb.testing;
    var nested: std.ArrayList(u8) = .empty;
    defer nested.deinit(a);
    try T.control(&nested, a, 7, 2);
    try T.string(&nested, a, "country");
    try T.control(&nested, a, 7, 1);
    try T.string(&nested, a, "iso_code");
    try T.string(&nested, a, "US");
    try T.string(&nested, a, "continent");
    try T.control(&nested, a, 7, 1);
    try T.string(&nested, a, "code");
    try T.string(&nested, a, "NA");
    var flat: std.ArrayList(u8) = .empty;
    defer flat.deinit(a);
    try T.control(&flat, a, 7, 4);
    try T.string(&flat, a, "country_code");
    try T.string(&flat, a, "DE");
    try T.string(&flat, a, "continent");
    try T.string(&flat, a, "EU");
    try T.string(&flat, a, "autonomous_system_number");
    try T.uint(&flat, a, 6, 64500);
    try T.string(&flat, a, "autonomous_system_organization");
    try T.string(&flat, a, "Example Net");
    var loopback = T.addr("127.0.0.0");
    // An IPv6 tree's IPv4 networks are under ::/96.
    @memset(loopback[10..12], 0);
    const nested_db = try T.build(a, &.{
        .{ .addr = loopback, .prefix = 96 + 8, .entry = 0 },
        .{ .addr = T.addr("2001:db8::"), .prefix = 32, .entry = 0 },
    }, nested.items, 28, 6);
    defer a.free(nested_db);
    const flat_db = try T.build(a, &.{.{ .addr = T.addr("127.0.0.0"), .prefix = 96 + 8, .entry = 0 }}, flat.items, 24, 4);
    defer a.free(flat_db);
    try tmp.dir.writeFile(io, .{ .sub_path = "rules/geo/city.mmdb", .data = nested_db });
    try tmp.dir.writeFile(io, .{ .sub_path = "rules/asn.mmdb", .data = flat_db });
    try tmp.dir.writeFile(io, .{ .sub_path = "rules/text.mmdb", .data = "not a database" });
    const path = try std.fmt.allocPrint(arena, ".zig-cache/tmp/{s}/rules/t.zig", .{tmp.sub_path});
    const source =
        \\const burrow = @import("burrow");
        \\const city = burrow.geoDb("geo/city.mmdb");
        \\const asn = burrow.geoDb("asn.mmdb");
        \\pub fn remap(req: burrow.ClientRequest) void {
        \\    req.setHeader("X-City", .{ city.country(), "|", city.continent() });
        \\    req.setHeader("X-Asn", .{ asn.country(), "|", asn.continent(), "|", asn.asn(), "|", asn.asnName() });
        \\    if (asn.asn().in(64496, 64511)) {
        \\        req.setHeader("X-Private-Asn", "1");
        \\    }
        \\}
    ;
    var diag: loader.Diagnostic = .{};
    const f = try File.load(a, path, source, io, &registry, &diag);
    defer f.destroy(a);

    const Case = struct { description: []const u8, client: ?[]const u8, city: []const u8, asn: []const u8, is_private: bool };
    const cases = [_]Case{
        .{ .description = "IPv4 in both", .client = "127.0.0.1", .city = "US|NA", .asn = "DE|EU|64500|Example Net", .is_private = true },
        .{ .description = "IPv6 in the nested one", .client = "2001:db8::7", .city = "US|NA", .asn = "|||", .is_private = false },
        .{ .description = "in neither", .client = "192.0.2.9", .city = "|", .asn = "|||", .is_private = false },
        .{ .description = "no client address", .client = null, .city = "|", .asn = "|||", .is_private = false },
    };
    for (cases) |c| {
        errdefer std.debug.print("case: {s}\n", .{c.description});
        var req = try Msg.init(arena, &.{}, 0);
        var host: Host = .{ .arena = arena, .now_s = 0, .client_ip = if (c.client) |ip| .{ .bytes = T.addr(ip) } else null };
        host.msgs[@backingInt(Target.client_request)] = &req;
        try std.testing.expectEqual(Outcome.done, run(.{ .steps = &.{.{ .file = f }} }, .remap, &host));
        const out = try req.fields(arena);
        try std.testing.expectEqual(@as(usize, if (c.is_private) 3 else 2), out.len);
        try std.testing.expectEqualStrings(c.city, out[0].value);
        try std.testing.expectEqualStrings(c.asn, out[1].value);
    }

    for ([_]struct { []const u8, []const u8 }{
        .{ "missing.mmdb", "/rules/missing.mmdb: no such readable file" },
        .{ "text.mmdb", "/rules/text.mmdb: not a MaxMind DB file" },
    }) |bad| {
        errdefer std.debug.print("database: {s}\n", .{bad[0]});
        const bad_source = try std.fmt.allocPrint(arena, "const burrow = @import(\"burrow\");\nconst ok = burrow.geoDb(\"asn.mmdb\");\nconst db = burrow.geoDb(\"{s}\");\npub fn remap(req: burrow.ClientRequest) void {{\n    req.setHeader(\"X\", .{{ ok.country(), db.country() }});\n}}", .{bad[0]});
        try std.testing.expectError(error.InvalidRules, File.load(a, path, bad_source, io, &registry, &diag));
        try std.testing.expectEqual(cast(usize, 3), diag.line);
        try std.testing.expect(std.mem.endsWith(u8, diag.message(), bad[1]));
    }
}

test "isAnon and isTor read an anonymous-IP database by the client's address" {
    const a = std.testing.allocator;
    const io = std.testing.io;
    var arena_state: std.heap.ArenaAllocator = .init(a);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    var registry: stats.RuleCounters = .init(a);
    defer registry.deinit();
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    // A Tor exit node, and a VPN's address: false flags are left out.
    const T = mmdb.testing;
    var d: std.ArrayList(u8) = .empty;
    try T.control(&d, arena, 7, 2);
    try T.string(&d, arena, "is_anonymous");
    try T.control(&d, arena, 14, 1);
    try T.string(&d, arena, "is_tor_exit_node");
    try T.control(&d, arena, 14, 1);
    const vpn = d.items.len;
    try T.control(&d, arena, 7, 2);
    try T.string(&d, arena, "is_anonymous");
    try T.control(&d, arena, 14, 1);
    try T.string(&d, arena, "is_anonymous_vpn");
    try T.control(&d, arena, 14, 1);
    const db = try T.build(arena, &.{
        .{ .addr = T.addr("198.51.100.0"), .prefix = 96 + 24, .entry = 0 },
        .{ .addr = T.addr("203.0.113.0"), .prefix = 96 + 24, .entry = vpn },
    }, d.items, 24, 4);
    try tmp.dir.writeFile(io, .{ .sub_path = "anon.mmdb", .data = db });
    const path = try std.fmt.allocPrint(arena, ".zig-cache/tmp/{s}/t.zig", .{tmp.sub_path});
    var diag: loader.Diagnostic = .{};
    const f = try File.load(a, path,
        \\const burrow = @import("burrow");
        \\const anon = burrow.geoDb("anon.mmdb");
        \\pub fn remap(req: burrow.ClientRequest) void {
        \\    req.setHeader("X-Anon", "no");
        \\    req.setHeader("X-Tor", "no");
        \\    if (anon.isAnon()) {
        \\        req.setHeader("X-Anon", "yes");
        \\    }
        \\    if (anon.isTor()) {
        \\        req.setHeader("X-Tor", "yes");
        \\    }
        \\}
    , io, &registry, &diag);
    defer f.destroy(a);
    for ([_]struct { ?[]const u8, []const u8, []const u8 }{
        .{ "198.51.100.7", "yes", "yes" },
        .{ "203.0.113.7", "yes", "no" },
        .{ "192.0.2.7", "no", "no" },
        .{ null, "no", "no" },
    }) |c| {
        errdefer std.debug.print("client: {s}\n", .{c[0] orelse "none"});
        var req = try Msg.init(arena, &.{}, 0);
        var host: Host = .{ .arena = arena, .now_s = 0, .client_ip = if (c[0]) |ip| .{ .bytes = T.addr(ip) } else null };
        host.msgs[@backingInt(Target.client_request)] = &req;
        try std.testing.expectEqual(Outcome.done, run(.{ .steps = &.{.{ .file = f }} }, .remap, &host));
        const out = try req.fields(arena);
        try std.testing.expectEqual(2, out.len);
        try std.testing.expectEqualStrings(c[1], out[0].value);
        try std.testing.expectEqualStrings(c[2], out[1].value);
    }
}

test "tcpInfo reads the client socket's TCP_INFO, and nothing without one" {
    if (@import("builtin").os.tag != .linux) return error.SkipZigTest;
    const linux = std.os.linux;
    const a = std.testing.allocator;
    var arena_state: std.heap.ArenaAllocator = .init(a);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    var registry: stats.RuleCounters = .init(a);
    defer registry.deinit();
    var diag: loader.Diagnostic = .{};
    const f = try File.load(a, "tcp.zig",
        \\const burrow = @import("burrow");
        \\pub fn remap(req: burrow.ClientRequest) void {
        \\    req.setHeader("X-Tcp", .{ req.tcpInfo(.rtt), "|", req.tcpInfo(.rto), "|", req.tcpInfo(.snd_cwnd), "|", req.tcpInfo(.retrans) });
        \\}
    , std.testing.io, &registry, &diag);
    defer f.destroy(a);

    const rc = linux.socket(linux.AF.INET6, linux.SOCK.STREAM, 0);
    if (linux.errno(rc) != .SUCCESS) return error.SkipZigTest;
    const fd: std.posix.socket_t = @intCast(rc);
    defer _ = linux.close(fd);
    var socket: dscp.Mark = .{ .handle = fd };
    var no_socket: dscp.Mark = .{ .handle = null };

    // A socket not yet connected has measured no round trip and resent
    // nothing, with the kernel's initial timeout (1 s) and window (10).
    const Case = struct { description: []const u8, mark: ?*dscp.Mark, tcp: []const u8 };
    for ([_]Case{
        .{ .description = "a new socket", .mark = &socket, .tcp = "0|1000000|10|0" },
        .{ .description = "no socket", .mark = &no_socket, .tcp = "|||" },
        .{ .description = "no connection", .mark = null, .tcp = "|||" },
    }) |c| {
        errdefer std.debug.print("case: {s}\n", .{c.description});
        var req = try Msg.init(arena, &.{}, 0);
        var host: Host = .{ .arena = arena, .now_s = 0, .mark = c.mark };
        host.msgs[@backingInt(Target.client_request)] = &req;
        try std.testing.expectEqual(Outcome.done, run(.{ .steps = &.{.{ .file = f }} }, .remap, &host));
        try std.testing.expectEqualStrings(c.tcp, (try req.fields(arena))[0].value);
    }
}

test "session fields last the connection's word, from one request to the next" {
    const a = std.testing.allocator;
    var arena_state: std.heap.ArenaAllocator = .init(a);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    var registry: stats.RuleCounters = .init(a);
    defer registry.deinit();
    var diag: loader.Diagnostic = .{};
    const f = try File.load(a, "s.zig",
        \\const burrow = @import("burrow");
        \\const seen = burrow.sessionFlag(2);
        \\const count = burrow.sessionInt8(0);
        \\pub fn remap(req: burrow.ClientRequest) void {
        \\    if (count.eql(0)) {
        \\        count.set(1);
        \\    } else {
        \\        count.set(2);
        \\        seen.set(true);
        \\    }
        \\    req.setHeader("X-Count", count);
        \\}
    , std.testing.io, &registry, &diag);
    defer f.destroy(a);
    const set: Set = .{ .steps = &.{.{ .file = f }} };

    var word: u64 = 0;
    for ([_]struct { []const u8, u64 }{ .{ "1", 1 << 16 }, .{ "2", 1 << 2 | 2 << 16 } }) |c| {
        var req = try Msg.init(arena, &.{.{ .name = "Host", .value = "h" }}, 0);
        var url = ClientUrl.parse("http://o/a").?;
        var host: Host = .{ .arena = arena, .now_s = 0, .url = &url, .session_word = &word };
        host.msgs[@backingInt(Target.client_request)] = &req;
        try std.testing.expectEqual(Outcome.done, run(set, .remap, &host));
        try std.testing.expectEqual(c[1], word);
        const out = try req.fields(arena);
        try std.testing.expectEqualStrings(c[0], out[1].value);
    }

    // No connection to keep them: the rules fail, as the error policy says.
    var req = try Msg.init(arena, &.{.{ .name = "Host", .value = "h" }}, 0);
    var url = ClientUrl.parse("http://o/a").?;
    var host: Host = .{ .arena = arena, .now_s = 0, .url = &url };
    host.msgs[@backingInt(Target.client_request)] = &req;
    try std.testing.expectEqual(Outcome.failed, run(set, .remap, &host));
}

test "rules files share a request's states across hooks" {
    const a = std.testing.allocator;
    var arena_state: std.heap.ArenaAllocator = .init(a);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    var registry: stats.RuleCounters = .init(a);
    defer registry.deinit();
    var diag: loader.Diagnostic = .{};
    const top = try File.load(a, "top.zig",
        \\const burrow = @import("burrow");
        \\const tier = burrow.state("tier");
        \\pub fn remap(req: burrow.ClientRequest) void {
        \\    tier.set("gold");
        \\    if (req.path().startsWith("free/")) {
        \\        tier.set(req.header("X-Plan"));
        \\    }
        \\}
    , std.testing.io, &registry, &diag);
    defer top.destroy(a);
    const own = try File.load(a, "own.zig",
        \\const burrow = @import("burrow");
        \\const plan = burrow.state("tier");
        \\const unset = burrow.state("never");
        \\pub fn send_response(resp: burrow.ClientResponse) void {
        \\    if (plan.eql("free")) {
        \\        resp.setHeader("Cache-Control", "no-store");
        \\    }
        \\    if (plan.exists() and !unset.exists()) {
        \\        resp.setHeader("X-Tier", plan);
        \\        resp.setHeader("X-Never", unset);
        \\    }
        \\}
    , std.testing.io, &registry, &diag);
    defer own.destroy(a);
    const set: Set = .{ .steps = &.{ .{ .file = top }, .{ .file = own } } };

    for ([_]struct { []const u8, []const u8, bool }{
        .{ "http://o/free/a", "free", true },
        .{ "http://o/paid/a", "gold", false },
    }) |case| {
        var states: States = .{};
        var req = try Msg.init(arena, &.{.{ .name = "X-Plan", .value = "free" }}, 0);
        var resp = try Msg.init(arena, &.{}, 200);
        var url = ClientUrl.parse(case[0]).?;
        var host: Host = .{ .arena = arena, .now_s = 0, .url = &url, .states = &states };
        host.msgs[@backingInt(Target.client_request)] = &req;
        host.msgs[@backingInt(Target.client_response)] = &resp;
        try std.testing.expectEqual(Outcome.done, run(set, .remap, &host));
        // The state is never part of a message.
        try std.testing.expectEqual(cast(usize, 1), (try req.fields(arena)).len);
        try std.testing.expectEqual(Outcome.done, run(set, .send_response, &host));
        const out = try resp.fields(arena);
        var tier: ?[]const u8 = null;
        var no_store = false;
        for (out) |f| {
            if (std.mem.eql(u8, f.name, "X-Tier")) tier = f.value;
            if (std.mem.eql(u8, f.name, "Cache-Control")) no_store = true;
            if (std.mem.eql(u8, f.name, "X-Never")) try std.testing.expectEqualStrings("", f.value);
        }
        try std.testing.expectEqualStrings(case[1], tier.?);
        try std.testing.expectEqual(case[2], no_store);
    }
}

test "rules read burrow's ids and counts, and draw numbers" {
    const a = std.testing.allocator;
    var arena_state: std.heap.ArenaAllocator = .init(a);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    var registry: stats.RuleCounters = .init(a);
    defer registry.deinit();
    var diag: loader.Diagnostic = .{};
    const f = try File.load(a, "ids.zig",
        \\const burrow = @import("burrow");
        \\pub fn send_response(resp: burrow.ClientResponse) void {
        \\    resp.setHeader("X-Ids", .{ burrow.txnId(), "/", burrow.sessionId(), "/", burrow.txnCount() });
        \\    resp.setHeader("X-Unique", burrow.uniqueId());
        \\    resp.setHeader("X-Roll", burrow.random(1));
        \\    if (burrow.txnCount().in(2, 3) and burrow.random(4).in(0, 3)) {
        \\        resp.setHeader("X-Again", "yes");
        \\    }
        \\}
        \\pub fn read_response(resp: burrow.ServerResponse) void {
        \\    if (burrow.serverTxnCount().eql(0)) {
        \\        resp.setHeader("X-New-Conn", "yes");
        \\    }
        \\}
    , std.testing.io, &registry, &diag);
    defer f.destroy(a);
    const set: Set = .{ .steps = &.{.{ .file = f }} };

    var resp = try Msg.init(arena, &.{}, 200);
    var host: Host = .{
        .arena = arena,
        .now_s = 0,
        .io = std.testing.io,
        .txn_id = 41,
        .session_id = 9,
        .txn_count = 2,
        .process_id = "8f0e7a52-5d1c-4a8e-9b1a-2c3d4e5f6a7b",
    };
    host.msgs[@backingInt(Target.client_response)] = &resp;
    try std.testing.expectEqual(Outcome.done, run(set, .send_response, &host));
    const out = try resp.fields(arena);
    try std.testing.expectEqual(cast(usize, 4), out.len);
    try std.testing.expectEqualStrings("41/9/2", out[0].value);
    try std.testing.expectEqualStrings("8f0e7a52-5d1c-4a8e-9b1a-2c3d4e5f6a7b-41", out[1].value);
    try std.testing.expectEqualStrings("0", out[2].value);
    try std.testing.expectEqualStrings("X-Again", out[3].name);

    // A parent connection's count is known only once a parent answered.
    for ([_]struct { ?u64, bool }{ .{ 0, true }, .{ 3, false }, .{ null, false } }) |case| {
        var sresp = try Msg.init(arena, &.{}, 200);
        var h2: Host = .{ .arena = arena, .now_s = 0, .server_txn_count = case[0] };
        h2.msgs[@backingInt(Target.server_response)] = &sresp;
        try std.testing.expectEqual(Outcome.done, run(set, .read_response, &h2));
        try std.testing.expectEqual(case[1], (try sresp.fields(arena)).len == 1);
    }
}

test "setDebug sets the request's flag, and without one does nothing" {
    var arena_state: std.heap.ArenaAllocator = .init(std.testing.allocator);
    defer arena_state.deinit();
    var flag = false;
    var host: Host = .{ .arena = arena_state.allocator(), .now_s = 0, .debug = &flag };
    try host.setDebug();
    try std.testing.expect(flag);
    var bare: Host = .{ .arena = arena_state.allocator(), .now_s = 0 };
    try bare.setDebug();
}

test "setEffectiveAddress becomes clientIp, and is kept for the request" {
    var arena_state: std.heap.ArenaAllocator = .init(std.testing.allocator);
    defer arena_state.deinit();
    var effective: ?remap.Ip = null;
    var host: Host = .{ .arena = arena_state.allocator(), .now_s = 0, .client_ip = .fromV4(.{ 192, 0, 2, 7 }), .effective_ip = &effective };
    try std.testing.expectEqualStrings("192.0.2.7", (try host.addr(.client)).?.text);
    try host.setEffectiveAddress(plan.parseAddress("198.51.100.9").?);
    try std.testing.expectEqualStrings("198.51.100.9", (try host.addr(.client)).?.text);
    try std.testing.expectEqual(remap.Ip.fromV4(.{ 198, 51, 100, 9 }), effective.?);
    try host.setEffectiveAddress(plan.parseAddress("2001:db8::9").?);
    try std.testing.expectEqualStrings("2001:db8::9", (try host.addr(.client)).?.text);
}

test "setOriginTimeout keeps each timeout the rules set" {
    var arena_state: std.heap.ArenaAllocator = .init(std.testing.allocator);
    defer arena_state.deinit();
    var timeouts: OriginTimeouts = .{};
    var host: Host = .{ .arena = arena_state.allocator(), .now_s = 0, .origin_timeouts = &timeouts };
    try host.setOriginTimeout(.active, 120000);
    try host.setOriginTimeout(.connect, 2000);
    try host.setOriginTimeout(.connect, 3000);
    try std.testing.expectEqual(OriginTimeouts{ .active = 120000, .connect = 3000 }, timeouts);
    try std.testing.expectError(error.HostFailure, host.setOriginTimeout(.dns, 10));
}

test "setReason gives the client response a reason, until a new status" {
    var arena_state: std.heap.ArenaAllocator = .init(std.testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    var resp = try Msg.init(arena, &.{}, 503);
    var host: Host = .{ .arena = arena, .now_s = 0 };
    host.msgs[@backingInt(Target.client_response)] = &resp;
    try host.setReason(.client_response, "Down For Maintenance");
    try std.testing.expectEqualStrings("Down For Maintenance", resp.reason.?);
    try std.testing.expect(resp.changed);
    try host.setStatus(.client_response, 404);
    try std.testing.expectEqual(@as(?[]const u8, null), resp.reason);
    var sresp = try Msg.init(arena, &.{}, 200);
    host.msgs[@backingInt(Target.server_response)] = &sresp;
    try std.testing.expectError(error.HostFailure, host.setReason(.server_response, "x"));
}

test "setHttpCntl sets the request's flags burrow has" {
    var arena_state: std.heap.ArenaAllocator = .init(std.testing.allocator);
    defer arena_state.deinit();
    var debug = false;
    var logging = true;
    var no_store = false;
    var host: Host = .{ .arena = arena_state.allocator(), .now_s = 0, .debug = &debug, .logging = &logging, .no_store = &no_store };
    try host.setHttpCntl(.logging, false);
    try host.setHttpCntl(.txn_debug, true);
    try host.setHttpCntl(.server_no_store, true);
    try std.testing.expect(!logging and debug and no_store);
    try host.setHttpCntl(.txn_debug, false);
    try std.testing.expect(!debug);
    try std.testing.expectError(error.HostFailure, host.setHttpCntl(.req_cacheable, true));
}

test "rules read the client's port, the remap rule's URLs, the parent and the controls" {
    const a = std.testing.allocator;
    var arena_state: std.heap.ArenaAllocator = .init(a);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    var registry: stats.RuleCounters = .init(a);
    defer registry.deinit();
    var diag: loader.Diagnostic = .{};
    const f = try File.load(a, "conn.zig",
        \\const burrow = @import("burrow");
        \\pub fn remap(req: burrow.ClientRequest) void {
        \\    req.setHeader("X-Conn", .{ req.clientIp(), "|", req.clientPort() });
        \\    req.setHeader("X-From", .{ burrow.fromUrl(.scheme), "://", burrow.fromUrl(.host), ":", burrow.fromUrl(.port), "/", burrow.fromUrl(.path) });
        \\    req.setHeader("X-To", .{ burrow.toUrl(.host), ":", burrow.toUrl(.port), "/", burrow.toUrl(.path), "?", burrow.toUrl(.query) });
        \\    req.setHeader("X-Whole", .{ burrow.fromUrl(.url), " -> ", burrow.toUrl(.url) });
        \\    if (burrow.httpCntl(.logging) and !burrow.isInternal()) {
        \\        req.setHeader("X-Logged", "1");
        \\    }
        \\}
        \\pub fn send_request(sreq: burrow.ServerRequest) void {
        \\    sreq.setHeader("X-Next-Hop", .{ burrow.nextHopHost(), ":", burrow.nextHopPort() });
        \\    sreq.setHeader("X-Server-Url", .{ burrow.serverUrl(.scheme), "://", burrow.serverUrl(.host), ":", burrow.serverUrl(.port), "/", burrow.serverUrl(.path), "?", burrow.serverUrl(.query) });
        \\    sreq.setHeader("X-Sent", burrow.serverUrl(.url));
        \\}
    , std.testing.io, &registry, &diag);
    defer f.destroy(a);
    const set: Set = .{ .steps = &.{.{ .file = f }} };

    const LOGGED = true;
    const UNLOGGED = false;
    for ([_]struct { logging: bool, logged: bool }{ .{ .logging = LOGGED, .logged = true }, .{ .logging = UNLOGGED, .logged = false } }) |case| {
        var logging = case.logging;
        var req = try Msg.init(arena, &.{}, 0);
        var host: Host = .{
            .arena = arena,
            .now_s = 0,
            .client_ip = .fromV4(.{ 192, 0, 2, 7 }),
            .client_port = 51234,
            .from_url = ClientUrl.parse("http://www.example.com:8080/app/"),
            .to_url = ClientUrl.parse("https://origin.example.com/base?k=v"),
            .logging = &logging,
        };
        host.msgs[@backingInt(Target.client_request)] = &req;
        try std.testing.expectEqual(Outcome.done, run(set, .remap, &host));
        const out = try req.fields(arena);
        try std.testing.expectEqualStrings("192.0.2.7|51234", out[0].value);
        try std.testing.expectEqualStrings("http://www.example.com:8080/app/", out[1].value);
        try std.testing.expectEqualStrings("origin.example.com:443/base?k=v", out[2].value);
        // A whole URL names a port only when it has one of its own.
        try std.testing.expectEqualStrings("http://www.example.com:8080/app/ -> https://origin.example.com/base?k=v", out[3].value);
        try std.testing.expectEqual(case.logged, out.len == 5);
    }

    var sreq = try Msg.init(arena, &.{}, 0);
    var host: Host = .{
        .arena = arena,
        .now_s = 0,
        .next_hop = .{ .host = "10.0.0.5", .port = 8080 },
        .server_url = ClientUrl.parse("https://10.0.0.5/app/items?id=7"),
    };
    host.msgs[@backingInt(Target.server_request)] = &sreq;
    try std.testing.expectEqual(Outcome.done, run(set, .send_request, &host));
    const sent = try sreq.fields(arena);
    try std.testing.expectEqualStrings("10.0.0.5:8080", sent[0].value);
    // The URL's own port is the scheme's when it names none.
    try std.testing.expectEqualStrings("https://10.0.0.5:443/app/items?id=7", sent[1].value);
    try std.testing.expectEqualStrings("https://10.0.0.5/app/items?id=7", sent[2].value);
}

test "burrow refuses what it cannot run" {
    const a = std.testing.allocator;
    var registry: stats.RuleCounters = .init(a);
    defer registry.deinit();
    const cases = [_]struct { src: []const u8, msg: []const u8 }{
        .{ .src = "pub fn remap(req: burrow.ClientRequest) void {\n    req.setHost(\"x\");\n}", .msg = "only the path and query" },
        .{ .src = "pub fn remap(req: burrow.ClientRequest) void {\n    req.setUrl(\"http://x/\");\n}", .msg = "only the path and query" },
        .{ .src = "pub fn send_response(resp: burrow.ClientResponse) void {\n    resp.setHeader(\"Content-Length\", \"1\");\n}", .msg = "writes Content-Length itself" },
        .{ .src = "pub fn send_request(sreq: burrow.ServerRequest) void {\n    sreq.rmHeader(\"connection\");\n}", .msg = "writes connection itself" },
        .{ .src = "pub fn send_response(resp: burrow.ClientResponse) void {\n    resp.rmHeader(\"Age\");\n}", .msg = "writes Age itself" },
        .{ .src = "pub fn send_response(resp: burrow.ClientResponse) void {\n    resp.setStatus(304);\n}", .msg = "has no body" },
        .{ .src = "pub fn send_response(resp: burrow.ClientResponse) void {\n    resp.setStatus(205);\n}", .msg = "has no body" },
        .{ .src = "pub fn send_response(resp: burrow.ClientResponse) void {\n    resp.setStatus(206);\n}", .msg = "ranges burrow chose" },
        .{ .src = "pub fn remap(req: burrow.ClientRequest) void {\n    req.respond(205, \"x\", \"text/plain\");\n}", .msg = "205 has no body" },
        .{ .src = "pub fn read_request(req: burrow.ClientRequest) void {\n    req.rmHeader(\"x\");\n}", .msg = "use remap" },
        .{ .src = "const p = burrow.plugin(\"../x.so\", .{});\n", .msg = "file name in plugin_dir" },
        .{ .src = "const p = burrow.plugin(\"x.so\", .{ \"a\", \"b\" });\n", .msg = "one argument" },
        .{ .src = "pub fn remap(req: burrow.ClientRequest) void {\n    burrow.setHttpCntl(.req_cacheable, true);\n}", .msg = "caches only GET and HEAD, so .req_cacheable" },
        .{ .src = "pub fn read_response(resp: burrow.ServerResponse) void {\n    burrow.setHttpCntl(.resp_cacheable, true);\n}", .msg = "caches only GET and HEAD, so .resp_cacheable" },
        .{ .src = "pub fn remap(req: burrow.ClientRequest) void {\n    burrow.setHttpCntl(.intercept_retry, true);\n}", .msg = "no intercept can fail" },
        .{ .src = "pub fn read_response(resp: burrow.ServerResponse) void {\n    resp.setReason(\"Slow\");\n}", .msg = "only send_response can change it" },
        .{ .src = "pub fn remap(req: burrow.ClientRequest) void {\n    burrow.setOriginTimeout(.dns, 100);\n}", .msg = "use .connect" },
        .{ .src = "pub fn remap(req: burrow.ClientRequest) void {\n    burrow.setPluginCntl(.inbound_ip_source, .proxy);\n}", .msg = "reads no PROXY protocol header" },
        .{ .src = "pub fn remap(req: burrow.ClientRequest) void {\n    burrow.setPluginCntl(.inbound_ip_source, .plugin);\n}", .msg = "no plugin can verify" },
        .{ .src = "pub fn send_request(sreq: burrow.ServerRequest) void {\n    burrow.setOriginTimeout(.inactive, 100);\n}", .msg = "set it in remap" },
        .{ .src = "pub fn remap(req: burrow.ClientRequest) void {\n    req.setHeader(\"X\", req.localIp());\n}", .msg = "its own address" },
        .{ .src = "pub fn remap(req: burrow.ClientRequest) void {\n    if (req.localIp().inCidr(\"10.0.0.0/8\")) {\n        req.setHeader(\"X\", \"1\");\n    }\n}", .msg = "its own address" },
        .{ .src = "pub fn remap(req: burrow.ClientRequest) void {\n    req.setHeader(\"X\", req.localPort());\n}", .msg = "its own port" },
        .{ .src = "pub fn send_request(sreq: burrow.ServerRequest) void {\n    sreq.setHeader(\"X\", burrow.serverIp());\n}", .msg = "connections to parents" },
        .{ .src = "pub fn send_request(sreq: burrow.ServerRequest) void {\n    sreq.setHeader(\"X\", burrow.outboundIp());\n}", .msg = "connections to parents" },
        .{ .src = "pub fn remap(req: burrow.ClientRequest) void {\n    req.setHeader(\"X\", req.protocolStack());\n}", .msg = "client's protocols" },
        .{ .src = "pub fn remap(req: burrow.ClientRequest) void {\n    req.setHeader(\"X\", burrow.nextHopStrategy());\n}", .msg = "no next-hop strategies" },
        .{ .src = "pub fn read_response(resp: burrow.ServerResponse) void {\n    resp.setHeader(\"X\", burrow.nextHopHost());\n}", .msg = "only in send_request" },
        .{ .src = "pub fn send_response(resp: burrow.ClientResponse) void {\n    if (burrow.nextHopPort().eql(80)) {\n        resp.setHeader(\"X\", \"1\");\n    }\n}", .msg = "only in send_request" },
        .{ .src = "pub fn remap(req: burrow.ClientRequest) void {\n    if (burrow.httpCntl(.skip_remap)) {\n        req.setHeader(\"X\", \"1\");\n    }\n}", .msg = "keeps only the .logging" },
        .{ .src = "pub fn send_response(resp: burrow.ClientResponse) void {\n    resp.setHeader(\"X\", burrow.serverUrl(.path));\n}", .msg = "burrow.serverUrl() is only in send_request" },
        .{ .src = "pub fn remap(req: burrow.ClientRequest) void {\n    req.setHeader(\"X\", req.localCert(.pem));\n}", .msg = "its own certificate" },
    };
    for (cases) |c| {
        var diag: loader.Diagnostic = .{};
        const src = try std.mem.concat(a, u8, &.{ "const burrow = @import(\"burrow\");\n", c.src });
        defer a.free(src);
        try std.testing.expectError(error.InvalidRules, File.load(a, "t.zig", src, std.testing.io, &registry, &diag));
        if (std.mem.indexOf(u8, diag.message(), c.msg) == null) {
            std.debug.print("expected '{s}' in '{s}'\n", .{ c.msg, diag.message() });
            return error.TestUnexpectedResult;
        }
    }
}

test "the examples burrow can run load, and the others say why not" {
    // The examples are the language's, from Traffic Server, which can do
    // more: the loader's own tests use them all.
    const a = std.testing.allocator;
    var registry: stats.RuleCounters = .init(a);
    defer registry.deinit();
    const examples = [_]struct { name: []const u8, source: []const u8, refused: ?[]const u8 = null }{
        .{ .name = "best_effort", .source = @embedFile("rules/examples/best_effort.zig") },
        .{ .name = "cache_report", .source = @embedFile("rules/examples/cache_report.zig") },
        .{ .name = "client_ip", .source = @embedFile("rules/examples/client_ip.zig") },
        .{ .name = "cors", .source = @embedFile("rules/examples/cors.zig") },
        .{ .name = "debug", .source = @embedFile("rules/examples/debug.zig") },
        .{ .name = "hello", .source = @embedFile("rules/examples/hello.zig") },
        .{ .name = "origin_errors", .source = @embedFile("rules/examples/origin_errors.zig") },
        .{ .name = "origin_request", .source = @embedFile("rules/examples/origin_request.zig") },
        .{ .name = "overview", .source = @embedFile("rules/examples/overview.zig"), .refused = "one argument" },
        .{ .name = "patterns", .source = @embedFile("rules/examples/patterns.zig") },
        .{ .name = "plugins", .source = @embedFile("rules/examples/plugins.zig") },
        .{ .name = "redirects", .source = @embedFile("rules/examples/redirects.zig") },
        .{ .name = "security_headers", .source = @embedFile("rules/examples/security_headers.zig") },
        .{ .name = "settings", .source = @embedFile("rules/examples/settings.zig"), .refused = "no settings setConfig" },
        .{ .name = "tenants", .source = @embedFile("rules/examples/tenants.zig") },
        .{ .name = "urls", .source = @embedFile("rules/examples/urls.zig"), .refused = "only the path and query" },
    };
    for (examples) |e| {
        var diag: loader.Diagnostic = .{};
        if (File.load(a, e.name, e.source, std.testing.io, &registry, &diag)) |f| {
            f.destroy(a);
            try std.testing.expect(e.refused == null);
        } else |err| {
            try std.testing.expectEqual(error.InvalidRules, err);
            const want = e.refused orelse {
                std.debug.print("{s}: {d}:{d}: {s}\n", .{ e.name, diag.line, diag.column, diag.message() });
                return error.TestUnexpectedResult;
            };
            try std.testing.expect(std.mem.indexOf(u8, diag.message(), want) != null);
        }
    }
}
