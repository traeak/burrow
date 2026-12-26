//! Changes to the running config: a reload of the files (SIGHUP, or the
//! management port's /reload), or an edit through the management port.
//! One at a time. An edit reads the file afresh (a hand edit not yet
//! reloaded is kept), applies the change to it as a document (`doc`),
//! loads the result in full exactly as it will be written, writes it in
//! place of the file (atomically, the old one kept as FILE.prev), and
//! only then makes it current. Nothing changes if any step fails, or if
//! the change leaves the document as it was; the access log it names is
//! not made until only the rename is left.

const std = @import("std");
const cast = @import("cast").cast;
const Io = std.Io;
const Value = std.json.Value;
const config = @import("config.zig");
const remap = @import("remap.zig");
const doc = @import("doc.zig");
const live_mod = @import("live.zig");
const Live = live_mod.Live;
const stats = @import("stats.zig");
const Handler = @import("handler.zig").Handler;

/// The access log is made before the change can still be refused
/// (BURROW_TEST_LOG_EARLY): the control of tools/check-management.sh.
pub var test_log_early = false;

pub const Control = struct {
    gpa: std.mem.Allocator,
    io: Io,
    handler: *Handler,
    cfg_path: []const u8,
    /// The config burrow started with: what restart-only keys are
    /// compared with.
    running: *const config.Config,
    cache_names: []const []const u8,
    /// The caches with a disk tier (`Live.Sources.disk_caches`).
    disk_caches: []const []const u8 = &.{},
    counters: *stats.Counters,
    serving_https: bool,
    mutex: Io.Mutex = .init,

    /// What became of a reload or an edit.
    pub const Outcome = struct {
        /// 200 when it took effect (or changed nothing); 400 for a change
        /// that is not valid; 404, 409 for a rule not there, or named
        /// twice; 500 when the file could not be read or written.
        status: u16 = 200,
        /// Why it failed; or what was done.
        message: []const u8 = "",
        /// Whether the config in effect changed.
        changed: bool = false,
        /// The file written, if one was.
        written: ?[]const u8 = null,
        /// Keys changed that take effect at the next restart.
        restart_required: []const []const u8 = &.{},
        /// Remap rules in effect afterwards.
        rules: usize = 0,
    };

    /// The files `edit` can change.
    pub const Target = enum { config, remap };

    /// An edit to a file's document.
    pub const Edit = union(enum) {
        /// The whole document.
        replace: Value,
        /// RFC 7396 merge patch.
        merge: Value,
        /// The remap rule named so: replaced, or added after the others.
        put_rule: struct { name: []const u8, rule: Value },
        delete_rule: []const u8,
    };

    /// Reads the config file and the remap rules again, as SIGHUP does.
    pub fn reloadFiles(c: *Control, arena: std.mem.Allocator) Outcome {
        c.mutex.lockUncancelable(c.io);
        defer c.mutex.unlock(c.io);
        return c.install(arena, .{ .cfg_path = c.cfg_path }, null);
    }

    /// What `unblock` did.
    pub const Unblocked = union(enum) {
        /// How many addresses were blocked.
        ok: usize,
        no_shield,
        bad_address,
    };

    /// Unblocks `address`, or every one, and forgets what the abuse
    /// shield counted of it. Not during a reload, whose new shield may
    /// have copied the old one's blocks already.
    pub fn unblock(c: *Control, address: ?[]const u8) Unblocked {
        c.mutex.lockUncancelable(c.io);
        defer c.mutex.unlock(c.io);
        const l = c.handler.acquire();
        defer l.release();
        const s = if (l.shield) |*x| x else return .no_shield;
        const n = if (address) |a| @intFromBool(s.unblock(s.parseKey(a) orelse return .bad_address)) else s.clear();
        if (address) |a|
            std.debug.print("burrow: management: shield: {s} {s}\n", .{ a, if (n == 0) "was not blocked; its counts are cleared" else "unblocked" })
        else
            std.debug.print("burrow: management: shield: cleared: {d} addresses unblocked\n", .{n});
        return .{ .ok = n };
    }

    /// The file `target` is, now: for the remap rules, the one the config
    /// file names (what a change is loaded with), or if it can't be read,
    /// the one in effect.
    pub fn pathOf(c: *Control, arena: std.mem.Allocator, target: Target) ![]const u8 {
        return switch (target) {
            .config => c.cfg_path,
            .remap => p: {
                var cdiag: config.Diagnostic = .{};
                if (config.load(arena, c.io, c.cfg_path, &cdiag)) |cfg| break :p cfg.remap_rules_file else |_| {}
                const l = c.handler.acquire();
                defer l.release();
                break :p try arena.dupe(u8, l.cfg.remap_rules_file);
            },
        };
    }

    /// `target`'s document, read from its file now, as JSON.
    pub fn show(c: *Control, arena: std.mem.Allocator, target: Target) Result(Shown) {
        const path = c.pathOf(arena, target) catch return .{ .failed = .{ .status = 500, .message = "out of memory" } };
        const bytes = Io.Dir.cwd().readFileAlloc(c.io, path, arena, .limited(64 << 20)) catch |err|
            return .{ .failed = failed(arena, 500, "reading {s}: {s}", .{ path, @errorName(err) }) };
        var diag: doc.Diagnostic = .{};
        const d = doc.read(arena, config.formatOf(path), bytes, &diag) catch |err|
            return .{ .failed = failed(arena, 500, "{s}: {s}", .{ path, if (err == error.OutOfMemory) "out of memory" else diag.message }) };
        const json = switch (target) {
            .config => doc.write(config.Config, arena, .json, d, &diag),
            .remap => doc.write(remap.RulesFile, arena, .json, d, &diag),
        } catch |err| return .{ .failed = failed(arena, 500, "{s}: {s}", .{ path, if (err == error.OutOfMemory) "out of memory" else diag.message }) };
        return .{ .ok = .{ .path = path, .json = json } };
    }

    pub const Shown = struct { path: []const u8, json: []const u8 };

    /// A value, or why there is none.
    pub fn Result(comptime T: type) type {
        return union(enum) { ok: T, failed: Outcome };
    }

    /// Applies `edit` to `target`'s file and makes the result current.
    pub fn edit(c: *Control, arena: std.mem.Allocator, target: Target, e: Edit) Outcome {
        c.mutex.lockUncancelable(c.io);
        defer c.mutex.unlock(c.io);
        return switch (target) {
            .config => c.editAs(config.Config, arena, target, e),
            .remap => c.editAs(remap.RulesFile, arena, target, e),
        };
    }

    fn editAs(c: *Control, comptime T: type, arena: std.mem.Allocator, target: Target, e: Edit) Outcome {
        const path = c.pathOf(arena, target) catch return .{ .status = 500, .message = "out of memory" };
        const format = config.formatOf(path);
        const old_bytes = Io.Dir.cwd().readFileAlloc(c.io, path, arena, .limited(64 << 20)) catch |err|
            return failed(arena, 500, "reading {s}: {s}", .{ path, @errorName(err) });
        var diag: doc.Diagnostic = .{};
        const old = doc.read(arena, format, old_bytes, &diag) catch |err|
            return failed(arena, 500, "{s}: {s}", .{ path, if (err == error.OutOfMemory) "out of memory" else diag.message });
        const new = switch (e) {
            .replace => |v| v,
            .merge => |p| doc.mergePatch(arena, old, p) catch return .{ .status = 500, .message = "out of memory" },
            .put_rule => |r| putRule(arena, old, r.name, r.rule) catch |err| return ruleFailed(arena, err, r.name),
            .delete_rule => |name| deleteRule(arena, old, name) catch |err| return ruleFailed(arena, err, name),
        };
        const bytes = doc.write(T, arena, format, new, &diag) catch |err|
            return failed(arena, if (err == error.OutOfMemory) 500 else 400, "{s}", .{if (err == error.OutOfMemory) "out of memory" else diag.message});
        // The file as it would be written unchanged: the same, so nothing
        // to do (and a hand-written file keeps its comments).
        if (doc.write(T, arena, format, old, &diag)) |same| {
            if (std.mem.eql(u8, same, bytes)) {
                const l = c.handler.acquire();
                defer l.release();
                return .{ .message = "no change", .rules = l.rules.rules.len };
            }
        } else |_| {}
        const sources: Live.Sources = switch (target) {
            .config => .{ .cfg_path = c.cfg_path, .cfg_bytes = bytes },
            .remap => .{ .cfg_path = c.cfg_path, .remap_bytes = bytes },
        };
        const o = c.install(arena, sources, .{ .path = path, .bytes = bytes });
        if (o.status == 200) {
            std.debug.print("burrow: management: {s} changed and written; {d} remap rule(s)\n", .{ path, o.rules });
            for (o.restart_required) |name| std.debug.print("burrow: management: '{s}' changed; restart to apply it\n", .{name});
        } else std.debug.print("burrow: management: change to {s} refused: {s}\n", .{ path, o.message });
        return o;
    }

    const Write = struct { path: []const u8, bytes: []const u8 };

    /// Loads `sources` in full; if that works, writes `write` (if any)
    /// beside its file, opens the access log, puts what it wrote in the
    /// file's place, then makes the result current.
    fn install(c: *Control, arena: std.mem.Allocator, sources: Live.Sources, write: ?Write) Outcome {
        var ldiag: Live.Diagnostic = .{};
        var from = sources;
        from.plugin_dir = c.running.plugin_dir;
        from.disk_caches = c.disk_caches;
        const new = Live.loadFrom(c.gpa, c.io, from, c.cache_names, c.counters, &ldiag) catch |err|
            return failed(arena, if (err == error.OutOfMemory) 500 else 400, "{s}", .{if (err == error.OutOfMemory) "out of memory" else ldiag.message});
        if (test_log_early) new.openLog(c.cfg_path, c.counters, &ldiag) catch {};
        if (c.serving_https and new.certs == null) {
            new.release();
            return .{ .status = 400, .message = "HTTPS is being served, so cert_file and key_file are needed (a restart turns HTTPS off)" };
        }
        var staged: ?Staged = if (write) |w| Staged.init(c.io, arena, w.path, w.bytes) catch |err| {
            new.release();
            return failed(arena, 500, "writing {s}: {s}", .{ w.path, @errorName(err) });
        } else null;
        defer if (staged) |*s| s.deinit(c.io);
        new.openLog(c.cfg_path, c.counters, &ldiag) catch {
            new.release();
            return failed(arena, 500, "{s}", .{ldiag.message});
        };
        if (staged) |*s| s.replace(c.io) catch |err| {
            new.release();
            return failed(arena, 500, "writing {s}: {s}", .{ write.?.path, @errorName(err) });
        };
        var keys: std.ArrayList([]const u8) = .empty;
        const Add = struct {
            list: *std.ArrayList([]const u8),
            arena: std.mem.Allocator,
            fn f(a: @This(), name: []const u8) void {
                a.list.append(a.arena, name) catch {};
            }
        };
        live_mod.restartOnlyChanges(c.running, &new.cfg, Add{ .list = &keys, .arena = arena }, Add.f);
        if (!c.serving_https and new.certs != null) keys.append(arena, "cert_file") catch {};
        const n = new.rules.rules.len;
        new.logWarnings();
        c.handler.swap(new);
        return .{
            .changed = true,
            .message = if (write != null) "applied and written" else "reloaded",
            .written = if (write) |w| w.path else null,
            .restart_required = keys.items,
            .rules = n,
        };
    }
};

fn failed(arena: std.mem.Allocator, status: u16, comptime fmt: []const u8, args: anytype) Control.Outcome {
    return .{ .status = status, .message = std.fmt.allocPrint(arena, fmt, args) catch "out of memory" };
}

const RuleError = error{ OutOfMemory, NotARulesDocument, NoSuchRule, NamedTwice, NameDiffers, NotAnObject };

fn ruleFailed(arena: std.mem.Allocator, err: RuleError, name: []const u8) Control.Outcome {
    return switch (err) {
        error.OutOfMemory => .{ .status = 500, .message = "out of memory" },
        error.NotARulesDocument => .{ .status = 500, .message = "the remap rules file has no list of rules" },
        error.NoSuchRule => failed(arena, 404, "no rule named '{s}'", .{name}),
        error.NamedTwice => failed(arena, 409, "more than one rule is named '{s}'; change them with PUT /remap", .{name}),
        error.NameDiffers => failed(arena, 400, "the rule's name is not '{s}'", .{name}),
        error.NotAnObject => .{ .status = 400, .message = "a rule must be an object" },
    };
}

/// The rules list of a remap document, and the index of the one named
/// `name` (null if none).
fn findRule(d: Value, name: []const u8) RuleError!struct { list: []const Value, at: ?usize } {
    if (d != .object) return error.NotARulesDocument;
    const rules = d.object.get("rules") orelse return .{ .list = &.{}, .at = null };
    const list: []const Value = switch (rules) {
        .array => |a| a.items,
        .object => |o| if (o.count() == 0) &.{} else return error.NotARulesDocument,
        else => return error.NotARulesDocument,
    };
    var at: ?usize = null;
    for (list, 0..) |r, i| {
        if (r != .object) continue;
        const n = r.object.get("name") orelse continue;
        if (n == .string and std.mem.eql(u8, n.string, name)) {
            if (at != null) return error.NamedTwice;
            at = i;
        }
    }
    return .{ .list = list, .at = at };
}

/// `d` with the rule named `name` replaced by `rule`, or `rule` added
/// after the others.
fn putRule(arena: std.mem.Allocator, d: Value, name: []const u8, rule: Value) RuleError!Value {
    if (rule != .object) return error.NotAnObject;
    var r = try rule.object.clone(arena);
    if (r.get("name")) |n| {
        if (n != .string or !std.mem.eql(u8, n.string, name)) return error.NameDiffers;
    } else try r.put(arena, "name", .{ .string = name });
    const found = try findRule(d, name);
    var list: std.json.Array = .init(arena);
    try list.appendSlice(found.list);
    if (found.at) |i| list.items[i] = .{ .object = r } else try list.append(.{ .object = r });
    return withRules(arena, d, list);
}

fn deleteRule(arena: std.mem.Allocator, d: Value, name: []const u8) RuleError!Value {
    const found = try findRule(d, name);
    const i = found.at orelse return error.NoSuchRule;
    var list: std.json.Array = .init(arena);
    try list.appendSlice(found.list[0..i]);
    try list.appendSlice(found.list[i + 1 ..]);
    return withRules(arena, d, list);
}

fn withRules(arena: std.mem.Allocator, d: Value, list: std.json.Array) RuleError!Value {
    var o = try d.object.clone(arena);
    try o.put(arena, "rules", .{ .array = list });
    return .{ .object = o };
}

/// The remap rule named `name` in the rules file's document, as JSON.
pub fn showRule(arena: std.mem.Allocator, rules_json: []const u8, name: []const u8) Control.Result([]const u8) {
    const oom: Control.Result([]const u8) = .{ .failed = .{ .status = 500, .message = "out of memory" } };
    var diag: doc.Diagnostic = .{};
    const d = doc.read(arena, .json, rules_json, &diag) catch return oom;
    const found = findRule(d, name) catch |err| return .{ .failed = ruleFailed(arena, err, name) };
    const i = found.at orelse return .{ .failed = ruleFailed(arena, error.NoSuchRule, name) };
    var out: std.Io.Writer.Allocating = .init(arena);
    std.json.Stringify.value(found.list[i], .{ .whitespace = .indent_2 }, &out.writer) catch return oom;
    out.writer.writeByte('\n') catch return oom;
    return .{ .ok = out.written() };
}

/// What is to replace the file at `path` (through a symlink, the file it
/// names), written beside it, with its permissions, and its old contents
/// kept as PATH.prev. `replace` renames it into place: a reader sees the
/// old file or the new, never part of one.
const Staged = struct {
    af: Io.File.Atomic,

    fn init(io: Io, arena: std.mem.Allocator, path: []const u8, bytes: []const u8) !Staged {
        const cwd = Io.Dir.cwd();
        const real: []const u8 = cwd.realPathFileAlloc(io, path, arena) catch |err| switch (err) {
            error.FileNotFound => path,
            else => |e| return e,
        };
        const st: ?Io.File.Stat = cwd.statFile(io, real, .{}) catch null;
        if (st != null) try cwd.copyFile(real, cwd, try std.fmt.allocPrint(arena, "{s}.prev", .{real}), io, .{});
        var af = try cwd.createFileAtomic(io, real, .{
            .permissions = if (st) |s| s.permissions else .default_file,
            .replace = true,
        });
        errdefer af.deinit(io);
        try af.file.writeStreamingAll(io, bytes);
        try af.file.sync(io);
        return .{ .af = af };
    }

    fn replace(s: *Staged, io: Io) !void {
        return s.af.replace(io);
    }

    /// Removes what was written, unless it was put in place.
    fn deinit(s: *Staged, io: Io) void {
        s.af.deinit(io);
    }
};

/// For the test below.
fn writeAtomic(io: Io, arena: std.mem.Allocator, path: []const u8, bytes: []const u8) !void {
    var s: Staged = try .init(io, arena, path, bytes);
    defer s.deinit(io);
    try s.replace(io);
}

test "a staged file replaces the old one, which is kept; dropped, nothing is left of it" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var a: std.heap.ArenaAllocator = .init(std.testing.allocator);
    defer a.deinit();
    const io = std.testing.io;
    const dir_path = try tmp.dir.realPathFileAlloc(io, ".", a.allocator());
    const path = try std.fmt.allocPrint(a.allocator(), "{s}/c.zon", .{dir_path});
    try writeAtomic(io, a.allocator(), path, "one\n");
    try writeAtomic(io, a.allocator(), path, "two\n");
    try std.testing.expectEqualStrings("two\n", try tmp.dir.readFileAlloc(io, "c.zon", a.allocator(), .limited(100)));
    try std.testing.expectEqualStrings("one\n", try tmp.dir.readFileAlloc(io, "c.zon.prev", a.allocator(), .limited(100)));
    // Through a symlink: the file it names changes, the link stays.
    try tmp.dir.symLink(io, "c.zon", "link.zon", .{});
    try writeAtomic(io, a.allocator(), try std.fmt.allocPrint(a.allocator(), "{s}/link.zon", .{dir_path}), "three\n");
    try std.testing.expectEqualStrings("three\n", try tmp.dir.readFileAlloc(io, "c.zon", a.allocator(), .limited(100)));
    const st = try tmp.dir.statFile(io, "link.zon", .{ .follow_symlinks = false });
    try std.testing.expectEqual(Io.File.Kind.sym_link, st.kind);
    // Not put in place: the file is as it was, and no other is there.
    var s: Staged = try .init(io, a.allocator(), path, "four\n");
    s.deinit(io);
    try std.testing.expectEqualStrings("three\n", try tmp.dir.readFileAlloc(io, "c.zon", a.allocator(), .limited(100)));
    var n: usize = 0;
    var list = try Io.Dir.cwd().openDir(io, dir_path, .{ .iterate = true });
    defer list.close(io);
    var it = list.iterate();
    while (try it.next(io)) |_| n += 1;
    try std.testing.expectEqual(cast(usize, 3), n); // c.zon, c.zon.prev, link.zon
}

test "rules are put and deleted by name, in place or after the others" {
    var a: std.heap.ArenaAllocator = .init(std.testing.allocator);
    defer a.deinit();
    const ar = a.allocator();
    var diag: doc.Diagnostic = .{};
    const d = try doc.read(ar, .json, "{\"rules\": [{\"name\": \"a\", \"from\": \"x\"}, {\"name\": \"b\"}]}", &diag);
    const rule = try doc.read(ar, .json, "{\"from\": \"y\"}", &diag);
    const replaced = try putRule(ar, d, "a", rule);
    try std.testing.expectEqualStrings("y", replaced.object.get("rules").?.array.items[0].object.get("from").?.string);
    try std.testing.expectEqual(cast(usize, 2), replaced.object.get("rules").?.array.items.len);
    const added = try putRule(ar, d, "c", rule);
    try std.testing.expectEqualStrings("c", added.object.get("rules").?.array.items[2].object.get("name").?.string);
    // The original is unchanged.
    try std.testing.expectEqualStrings("x", d.object.get("rules").?.array.items[0].object.get("from").?.string);
    const deleted = try deleteRule(ar, d, "a");
    try std.testing.expectEqualStrings("b", deleted.object.get("rules").?.array.items[0].object.get("name").?.string);
    try std.testing.expectError(error.NoSuchRule, deleteRule(ar, d, "z"));
    try std.testing.expectError(error.NameDiffers, putRule(ar, d, "a", try doc.read(ar, .json, "{\"name\": \"q\"}", &diag)));
    const twice = try doc.read(ar, .json, "{\"rules\": [{\"name\": \"a\"}, {\"name\": \"a\"}]}", &diag);
    try std.testing.expectError(error.NamedTwice, deleteRule(ar, twice, "a"));
}
