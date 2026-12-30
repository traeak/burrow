//! Plugins, loaded: the example plugin (examples/plugins/stamp.zig), built
//! twice, as "a" and "b".

const std = @import("std");
const builtin = @import("builtin");
const cast = @import("cast").cast;
const burrow = @import("burrow");
const paths = @import("test_plugins");

const plugin = burrow.plugin;
const rules_host = burrow.rules_host;
const Live = burrow.live.Live;
const Host = rules_host.Host;
const Msg = rules_host.Msg;

const testing = std.testing;

/// A plugin directory with `stamp.so`, built as `which`.
const Dir = struct {
    tmp: testing.TmpDir,
    path: [:0]const u8,

    fn init(a: std.mem.Allocator, which: []const u8) !Dir {
        var tmp = testing.tmpDir(.{});
        errdefer tmp.cleanup();
        const path = try tmp.dir.realPathFileAlloc(testing.io, ".", a);
        var d: Dir = .{ .tmp = tmp, .path = path };
        try d.put(a, which);
        return d;
    }

    /// Replaces `stamp.so` with the `which` build, as a rebuild would.
    fn put(d: *Dir, a: std.mem.Allocator, which: []const u8) !void {
        const src = if (std.mem.eql(u8, which, "a")) paths.stamp_a else paths.stamp_b;
        const bytes = try std.Io.Dir.cwd().readFileAlloc(testing.io, src, a, .limited(64 << 20));
        defer a.free(bytes);
        try d.tmp.dir.writeFile(testing.io, .{ .sub_path = "stamp.so.new", .data = bytes });
        try d.tmp.dir.rename("stamp.so.new", d.tmp.dir, "stamp.so", testing.io);
    }

    fn deinit(d: *Dir, a: std.mem.Allocator) void {
        a.free(d.path);
        d.tmp.cleanup();
    }
};

/// A request as a hook sees it.
const Req = struct {
    req: Msg,
    resp: Msg,
    url: rules_host.ClientUrl,
    states: rules_host.States = .{},
    host: Host,
    outcome: rules_host.Outcome = .done,

    fn init(r: *Req, arena: std.mem.Allocator, fields: []const burrow.http.Field) !void {
        r.* = .{
            .req = try .init(arena, fields, 0),
            .resp = try .init(arena, &.{.{ .name = "Content-Type", .value = "text/plain" }}, 200),
            .url = rules_host.ClientUrl.parse("http://o/a?q").?,
            .host = .{ .arena = arena, .now_s = 0, .txn_id = 7 },
        };
        r.host.url = &r.url;
        r.host.states = &r.states;
        r.host.msgs[@backingInt(rules_host.Target.client_request)] = &r.req;
        r.host.msgs[@backingInt(rules_host.Target.client_response)] = &r.resp;
    }

    fn header(r: *Req, m: *const Msg, name: []const u8) !?[]const u8 {
        const fields = try m.fields(r.host.arena);
        return burrow.http.get(fields, name);
    }
};

test "a plugin changes messages, answers in remap, and sets states" {
    const a = testing.allocator;
    var arena_state: std.heap.ArenaAllocator = .init(a);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    var dir: Dir = try .init(a, "a");
    defer dir.deinit(a);

    var diag: plugin.Diagnostic = .{};
    const lib = try plugin.Library.load(a, testing.io, dir.path, "stamp.so", &diag);
    defer lib.unload();
    try testing.expectEqualStrings("stamp", lib.name());
    const inst = try plugin.Instance.init(a, lib, "one", &diag);
    defer inst.deinit(a);
    inline for (.{ .remap, .send_request, .read_response, .send_response }) |hook| try testing.expect(inst.has(hook));
    try testing.expect(!inst.has(.read_request));
    const set: rules_host.Set = .{ .steps = &.{.{ .plugin = inst }} };
    try testing.expect(set.has(.remap) and !(rules_host.Set{}).has(.remap));

    var r: Req = undefined;
    try r.init(arena, &.{.{ .name = "Host", .value = "h" }});
    try testing.expectEqual(rules_host.Outcome.done, rules_host.run(set, .remap, &r.host));
    try testing.expect(r.host.answer == null);
    try testing.expectEqualStrings("a", (try r.header(&r.req, "X-Stamp-Seen")).?);
    try testing.expectEqualStrings("one", r.states.get("stamp").?);
    try testing.expectEqual(rules_host.Outcome.done, rules_host.run(set, .send_response, &r.host));
    try testing.expectEqualStrings("a/one", (try r.header(&r.resp, "X-Stamp")).?);

    // X-Deny: answered, in remap.
    var d: Req = undefined;
    try d.init(arena, &.{.{ .name = "X-Deny", .value = "1" }});
    try testing.expectEqual(rules_host.Outcome.done, rules_host.run(set, .remap, &d.host));
    try testing.expectEqual(cast(u16, 403), d.host.answer.?.respond.status);
    try testing.expectEqualStrings("denied by stamp\n", d.host.answer.?.respond.body);

    // read_response: it chooses to change the body of a response that
    // may be changed (`transform_ok`), for a request that asks.
    var t: Req = undefined;
    try t.init(arena, &.{.{ .name = "X-Transform", .value = "one" }});
    var sresp = try Msg.init(arena, &.{}, 200);
    t.host.msgs[@backingInt(rules_host.Target.server_response)] = &sresp;
    t.host.transform_ok = true;
    try testing.expect(inst.can_transform and set.transforms());
    try testing.expectEqual(rules_host.Outcome.done, rules_host.run(set, .read_response, &t.host));
    try testing.expectEqual(@as(?*const plugin.Instance, inst), t.host.transform);
    // Not when burrow says the body may not be changed.
    t.host.transform = null;
    t.host.transform_ok = false;
    try testing.expectEqual(rules_host.Outcome.done, rules_host.run(set, .read_response, &t.host));
    try testing.expect(t.host.transform == null);
    // Nor outside read_response, nor from outside a plugin.
    t.host.transform_ok = true;
    t.host.hook = .send_response;
    try testing.expectEqual(.failed, plugin.host_api.transform_body(@ptrCast(&t.host)));

    // The client's TLS fingerprints: those burrow has.
    const fps: burrow.tls_fingerprint.Fingerprints = .{ .ja4 = "t13d1516h2_8daaf6152771_e5627efa2ab1".* };
    var out: plugin.abi.Str = .{};
    try testing.expectEqual(.absent, plugin.host_api.tls_fingerprint(@ptrCast(&t.host), .of("ja4"), &out));
    t.host.fingerprints = &fps;
    try testing.expectEqual(.ok, plugin.host_api.tls_fingerprint(@ptrCast(&t.host), .of("ja4"), &out));
    try testing.expectEqualStrings(&fps.ja4.?, out.slice());
    for ([_][]const u8{ "ja3", "ja4h" }) |none|
        try testing.expectEqual(.absent, plugin.host_api.tls_fingerprint(@ptrCast(&t.host), .of(none), &out));

    // A hook's error fails the request.
    var f: Req = undefined;
    try f.init(arena, &.{.{ .name = "X-Fail", .value = "1" }});
    try testing.expectEqual(rules_host.Outcome.failed, rules_host.run(set, .remap, &f.host));
}

test "the host refuses what a hook cannot do" {
    const a = testing.allocator;
    var arena_state: std.heap.ArenaAllocator = .init(a);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    const api = &plugin.host_api;
    var r: Req = undefined;
    try r.init(arena, &.{ .{ .name = "A", .value = "1" }, .{ .name = "a", .value = "2" }, .{ .name = "B", .value = "3" } });
    r.host.hook = .remap;
    const txn: *burrow.plugin.abi.Handle = @ptrCast(&r.host);
    const S = burrow.plugin.abi.Str;
    var out: S = .{};
    // The nth value, and the fields in order.
    try testing.expectEqual(.ok, api.field_get(txn, .client_request, .of("a"), 1, &out));
    try testing.expectEqualStrings("2", out.slice());
    try testing.expectEqual(.absent, api.field_get(txn, .client_request, .of("a"), 2, &out));
    var name: S = .{};
    try testing.expectEqual(.ok, api.field_at(txn, .client_request, 2, &name, &out));
    try testing.expectEqualStrings("B", name.slice());
    try testing.expectEqual(.absent, api.field_at(txn, .client_request, 3, &name, &out));
    // Set replaces every value; remove takes them all.
    try testing.expectEqual(.ok, api.field_set(txn, .client_request, .of("A"), .of("x")));
    try testing.expectEqual(.absent, api.field_get(txn, .client_request, .of("A"), 1, &out));
    try testing.expectEqual(.ok, api.field_remove(txn, .client_request, .of("a")));
    try testing.expectEqual(.absent, api.field_get(txn, .client_request, .of("A"), 0, &out));
    // A value that would end the field, a name that is not a token.
    try testing.expectEqual(.failed, api.field_set(txn, .client_request, .of("C"), .of("x\r\nEvil: 1")));
    try testing.expectEqual(.failed, api.field_add(txn, .client_request, .of("C D"), .of("x")));
    // In send_response, from here.
    r.host.hook = .send_response;
    // A message this hook does not have.
    try testing.expectEqual(.failed, api.field_get(txn, .server_response, .of("A"), 0, &out));
    // One it has but is not for: a change would reach no one.
    try testing.expectEqual(.failed, api.field_set(txn, .client_request, .of("C"), .of("x")));
    try testing.expectEqual(.failed, api.field_remove(txn, .client_request, .of("B")));
    try testing.expectEqual(.failed, api.url_set(txn, .path, .of("b")));
    // Fields burrow writes itself.
    try testing.expectEqual(.ok, api.field_set(txn, .client_response, .of("X-Ok"), .of("1")));
    try testing.expectEqual(.ok, api.field_add(txn, .client_response, .of("Via"), .of("1.1 x")));
    for ([_][]const u8{ "Content-Length", "transfer-encoding", "Connection", "Age", "Accept-Ranges", "Content-Range" }) |n| {
        try testing.expectEqual(.failed, api.field_set(txn, .client_response, .of(n), .of("1")));
        try testing.expectEqual(.failed, api.field_remove(txn, .client_response, .of(n)));
    }
    // Statuses: the hook's response only; none without a body, no 206.
    try testing.expectEqual(.ok, api.status_set(txn, .client_response, 503));
    for ([_]u16{ 101, 204, 205, 206, 304, 600 }) |code| try testing.expectEqual(.failed, api.status_set(txn, .client_response, code));
    try testing.expectEqual(.failed, api.status_set(txn, .client_request, 503));
    // Answers are for remap.
    try testing.expectEqual(.failed, api.respond(txn, 403, .of(""), .of("text/plain")));
    try testing.expectEqual(.failed, api.redirect(txn, 302, .of("http://x/")));
    // Nor the request to the parent's own Via, by which a loop is seen.
    var sreq = try rules_host.Msg.init(arena, &.{.{ .name = "Via", .value = "1.1 burrow" }}, 0);
    r.host.msgs[@backingInt(rules_host.Target.server_request)] = &sreq;
    r.host.hook = .send_request;
    try testing.expectEqual(.ok, api.field_set(txn, .server_request, .of("C"), .of("x")));
    try testing.expectEqual(.failed, api.field_remove(txn, .server_request, .of("Via")));
    try testing.expectEqual(.failed, api.field_set(txn, .server_request, .of("via"), .of("x")));
    try testing.expectEqual(.failed, api.field_set(txn, .server_request, .of("Max-Forwards"), .of("9")));
    r.host.hook = .remap;
    try testing.expectEqual(.failed, api.respond(txn, 205, .of(""), .of("text/plain")));
    try testing.expectEqual(.failed, api.field_set(txn, .client_request, .of("Content-Length"), .of("1")));
    try testing.expectEqual(.failed, api.field_remove(txn, .client_request, .of("via")));
    try testing.expectEqual(.failed, api.field_remove(txn, .client_request, .of("max-forwards")));
    try testing.expectEqual(.ok, api.field_set(txn, .client_request, .of("C"), .of("x")));
    try testing.expectEqual(.failed, api.redirect(txn, 200, .of("http://x/")));
    try testing.expectEqual(.failed, api.redirect(txn, 302, .of("http://x/\r\nA: b")));
    try testing.expectEqual(.ok, api.redirect(txn, 302, .of("http://x/")));
    // Only the path and the query are set.
    try testing.expectEqual(.failed, api.url_set(txn, .host, .of("evil")));
    try testing.expectEqual(.ok, api.url_set(txn, .path, .of("b/c")));
    try testing.expectEqualStrings("/b/c?q", try r.url.target(arena));
    try testing.expectEqual(.ok, api.url_get(txn, .port, &out));
    try testing.expectEqualStrings("80", out.slice());
    try testing.expectEqual(cast(u64, 7), api.txn_id(txn));
}

test "plugins that cannot load are refused, with why" {
    const a = testing.allocator;
    var dir: Dir = try .init(a, "a");
    defer dir.deinit(a);
    var diag: plugin.Diagnostic = .{};
    try testing.expectError(error.InvalidPlugin, plugin.Library.load(a, testing.io, "", "stamp.so", &diag));
    try testing.expect(std.mem.indexOf(u8, diag.message, "plugin_dir") != null);
    try testing.expectError(error.InvalidPlugin, plugin.Library.load(a, testing.io, dir.path, "../stamp.so", &diag));
    try testing.expectError(error.InvalidPlugin, plugin.Library.load(a, testing.io, dir.path, "nothing.so", &diag));
    try testing.expect(std.mem.indexOf(u8, diag.message, "FileNotFound") != null);
    // Not a library.
    try dir.tmp.dir.writeFile(testing.io, .{ .sub_path = "text.so", .data = "not a library" });
    try testing.expectError(error.InvalidPlugin, plugin.Library.load(a, testing.io, dir.path, "text.so", &diag));

    const lib = try plugin.Library.load(a, testing.io, dir.path, "stamp.so", &diag);
    defer lib.unload();
    try testing.expectError(error.InvalidPlugin, plugin.Instance.init(a, lib, "fail", &diag));
    try testing.expect(std.mem.indexOf(u8, diag.message, "ConfigRefused") != null);
}

test "plugin macOS copies are private, unique, and removed on unload" {
    if (builtin.os.tag != .macos) return error.SkipZigTest;
    const a = testing.allocator;
    var dir: Dir = try .init(a, "a");
    defer dir.deinit(a);
    var diag: plugin.Diagnostic = .{};
    const first = try plugin.Library.load(a, testing.io, dir.path, "stamp.so", &diag);
    var first_loaded = true;
    defer if (first_loaded) first.unload();
    const copy = try a.dupe(u8, first.memfd_name);
    defer a.free(copy);
    const cwd = std.Io.Dir.cwd();
    const file_stat = try cwd.statFile(testing.io, copy, .{});
    const dir_stat = try cwd.statFile(testing.io, std.fs.path.dirname(copy).?, .{});
    try testing.expectEqual(0, file_stat.permissions.toMode() & 0o077);
    try testing.expectEqual(0, dir_stat.permissions.toMode() & 0o077);
    const second = try plugin.Library.load(a, testing.io, dir.path, "stamp.so", &diag);
    defer second.unload();
    try testing.expect(!std.mem.eql(u8, first.memfd_name, second.memfd_name));
    try testing.expect(first.handle != second.handle);
    try testing.expect(plugin.mapped(copy));
    try traceThrough(first);
    const fd = first.fd;
    first.unload();
    first_loaded = false;
    try testing.expectEqual(-1, std.c.fcntl(fd, std.c.F.GETFD));
    // dyld may retain a TLS-bearing image; its backing copy must still go.
    try testing.expectError(error.FileNotFound, cwd.statFile(testing.io, copy, .{}));
    try testing.expectError(error.FileNotFound, cwd.statFile(testing.io, std.fs.path.dirname(copy).?, .{}));
    try testing.expect(plugin.mapped(second.memfd_name));
    try traceThrough(second);
}

/// A config generation, with `remap` (ZON) as its rules.
fn loadLive(a: std.mem.Allocator, counters: *burrow.stats.Counters, plugin_dir: []const u8, remap: []const u8) !*Live {
    var diag: Live.Diagnostic = .{};
    return Live.loadFrom(a, testing.io, .{
        .cfg_path = "burrow.zon",
        .cfg_bytes = ".{ .remap_rules_file = \"remap.zon\" }",
        .remap_bytes = remap,
        .plugin_dir = plugin_dir,
    }, &.{""}, counters, &diag) catch |err| {
        std.debug.print("loadLive: {s}\n", .{diag.message});
        return err;
    };
}

const remap_zon =
    \\.{
    \\    .retry_num = 0, .timeout_ms = 1000, .retry_codes = .{}, .parent_selection = .round_robin,
    \\    .plugins = .{ .{ .file = "stamp.so", .config = "global" } },
    \\    .rules = .{
    \\        .{ .name = "r", .from = "http://x/", .to = .{ .{ .url = "http://o/" } },
    \\           .plugins = .{ .{ .file = "stamp.so", .config = "own" } } },
    \\        .{ .name = "s", .from = "http://y/", .to = .{ .{ .url = "http://o/" } } },
    \\    },
    \\}
;

/// The X-Stamp values `l`'s rule `rule` gives a response.
fn stamps(arena: std.mem.Allocator, l: *Live, rule: usize) ![]const []const u8 {
    var r: Req = undefined;
    try r.init(arena, &.{});
    try testing.expectEqual(rules_host.Outcome.done, rules_host.run(l.rule_sets[rule], .send_response, &r.host));
    var out: std.ArrayList([]const u8) = .empty;
    for (try r.resp.fields(arena)) |f| if (std.ascii.eqlIgnoreCase(f.name, "X-Stamp")) try out.append(arena, f.value);
    return out.items;
}

test "a rule whose plugin may set the cache key is not warned of" {
    const a = testing.allocator;
    var counters: burrow.stats.Counters = .init(a, testing.io);
    defer counters.deinit();
    var dir: Dir = try .init(a, "a");
    defer dir.deinit(a);
    // Control: the rule without the plugin is.
    const l = try loadLive(a, &counters, dir.path,
        \\.{
        \\    .retry_num = 0, .timeout_ms = 1000, .retry_codes = .{}, .parent_selection = .round_robin,
        \\    .rules = .{
        \\        .{ .name = "r", .from = "http://x/", .to = .{ .{ .url = "http://o/" } }, .query_string = .{ .remap = true },
        \\           .plugins = .{ .{ .file = "stamp.so", .config = "own" } } },
        \\        .{ .name = "s", .from = "http://y/", .to = .{ .{ .url = "http://o/" } }, .query_string = .{ .remap = true } },
        \\    },
        \\}
    );
    defer l.release();
    try testing.expectEqual(cast(usize, 1), l.warnings.len);
    try testing.expect(std.mem.startsWith(u8, l.warnings[0], "rule s: "));
}

test "a reload runs the rebuilt plugin; the old copy unloads when its last request ends" {
    const a = testing.allocator;
    var arena_state: std.heap.ArenaAllocator = .init(a);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    var counters: burrow.stats.Counters = .init(a, testing.io);
    defer counters.deinit();
    var dir: Dir = try .init(a, "a");
    defer dir.deinit(a);

    const old = try loadLive(a, &counters, dir.path, remap_zon);
    // One library, an instance per listing: global first, then the rule's.
    try testing.expectEqual(cast(usize, 1), old.plugins.libs.items.len);
    try testing.expectEqual(cast(usize, 2), old.plugins.instances.items.len);
    const got = try stamps(arena, old, 0);
    try testing.expectEqual(cast(usize, 2), got.len);
    try testing.expectEqualStrings("a/global", got[0]);
    try testing.expectEqualStrings("a/own", got[1]);
    try testing.expectEqualStrings("a/global", (try stamps(arena, old, 1))[0]);

    // A request in flight on the old generation; the library is rebuilt
    // and burrow reloads.
    const in_flight = old.retain();
    const old_name = try a.dupe(u8, old.plugins.libs.items[0].memfd_name);
    defer a.free(old_name);
    try dir.put(a, "b");
    const new = try loadLive(a, &counters, dir.path, remap_zon);
    defer new.release();
    old.release();

    // Each generation runs its own build.
    try testing.expectEqualStrings("b/own", (try stamps(arena, new, 0))[1]);
    try testing.expectEqualStrings("a/own", (try stamps(arena, in_flight, 0))[1]);
    try testing.expect(plugin.mapped(old_name));
    in_flight.release();
    // dyld can retain TLS-bearing images after dlclose; Linux unmaps.
    if (builtin.os.tag == .linux) {
        try testing.expect(!plugin.mapped(old_name));
    } else if (builtin.os.tag == .macos) {
        try testing.expectError(error.FileNotFound, std.Io.Dir.cwd().statFile(testing.io, old_name, .{}));
        try testing.expectError(error.FileNotFound, std.Io.Dir.cwd().statFile(testing.io, std.fs.path.dirname(old_name).?, .{}));
    }
    try testing.expect(plugin.mapped(new.plugins.libs.items[0].memfd_name));
    try testing.expectEqualStrings("b/global", (try stamps(arena, new, 1))[0]);
}

test "a config with plugins needs plugin_dir, and a plugin that loads" {
    const a = testing.allocator;
    var counters: burrow.stats.Counters = .init(a, testing.io);
    defer counters.deinit();
    var diag: Live.Diagnostic = .{};
    const sources: Live.Sources = .{
        .cfg_path = "burrow.zon",
        .cfg_bytes = ".{ .remap_rules_file = \"remap.zon\" }",
        .remap_bytes = remap_zon,
        .plugin_dir = "",
    };
    try testing.expectError(error.InvalidPlugin, Live.loadFrom(a, testing.io, sources, &.{""}, &counters, &diag));
    try testing.expect(std.mem.indexOf(u8, diag.message, "plugin_dir") != null);

    // The second instance refuses its config: the first, and the library,
    // are unloaded again.
    var dir: Dir = try .init(a, "a");
    defer dir.deinit(a);
    var refused = sources;
    refused.plugin_dir = dir.path;
    refused.remap_bytes = std.mem.replaceOwned(u8, a, remap_zon, "\"own\"", "\"fail\"") catch unreachable;
    defer a.free(refused.remap_bytes.?);
    try testing.expectError(error.InvalidPlugin, Live.loadFrom(a, testing.io, refused, &.{""}, &counters, &diag));
    try testing.expect(std.mem.indexOf(u8, diag.message, "ConfigRefused") != null);
    try testing.expect(!mappedAny());
}

/// Whether std.debug knows a library at `address`.
fn debugKnows(address: usize) bool {
    const known = std.debug.getSelfDebugInfo() catch unreachable;
    for (known.ranges.items) |r| if (r.start <= address and address < r.start + r.len) return true;
    return false;
}

test "a stack trace through a plugin loaded over part of an unloaded one's range" {
    if (builtin.os.tag != .linux or std.debug.SelfInfo == void) return error.SkipZigTest;
    const a = testing.allocator;
    const io = std.Options.debug_io;
    const page = std.heap.page_size_min;
    var dir: Dir = try .init(a, "a");
    defer dir.deinit(a);
    var diag: plugin.Diagnostic = .{};
    const known = try std.debug.getSelfDebugInfo();

    // Control: what std.debug knows is kept (`test_keep_debug_info`): it
    // still has the library once unloaded. (No trace is taken through the
    // next one then: that is the crash.)
    for ([_]bool{ true, false }) |control| {
        plugin.test_keep_debug_info = control;
        defer plugin.test_keep_debug_info = false;
        const lib = try plugin.Library.load(a, testing.io, dir.path, "stamp.so", &diag);
        const at = @intFromPtr(lib.desc);
        _ = known.getModuleName(io, at) catch {};
        try testing.expect(debugKnows(at));
        const start = try known.getModuleSlide(io, at);
        var end = start;
        for (known.ranges.items) |r| if (known.modules.items[r.module_index].load_offset == start) {
            end = @max(end, r.start + r.len);
        };
        lib.unload();
        try testing.expectEqual(control, debugKnows(at));
        if (control) continue;

        // The first copy below a gap held, the second with it given back:
        // the kernel places each as high as it fits, so they overlap.
        const gap = 64 * page;
        const size = std.mem.alignForward(usize, end - start, page);
        const room = try std.posix.mmap(null, size + gap, .{}, .{ .TYPE = .PRIVATE, .ANONYMOUS = true }, -1, 0);
        const held: []align(page) u8 = @alignCast(room[size..]);
        std.posix.munmap(@alignCast(room[0..size]));
        const first = try plugin.Library.load(a, testing.io, dir.path, "stamp.so", &diag);
        try traceThrough(first);
        first.unload();
        std.posix.munmap(held);
        const second = try plugin.Library.load(a, testing.io, dir.path, "stamp.so", &diag);
        defer second.unload();
        try traceThrough(second);
    }
}

/// Runs `lib`'s remap hook with an allocator that takes a stack trace: the
/// hook sets a state, which is copied.
fn traceThrough(lib: *plugin.Library) !void {
    const a = testing.allocator;
    var diag: plugin.Diagnostic = .{};
    const inst = try plugin.Instance.init(a, lib, "one", &diag);
    defer inst.deinit(a);
    const set: rules_host.Set = .{ .steps = &.{.{ .plugin = inst }} };
    var arena_state: std.heap.ArenaAllocator = .init(a);
    defer arena_state.deinit();
    var r: Req = undefined;
    try r.init(arena_state.allocator(), &.{.{ .name = "Host", .value = "h" }});
    // Empty: its first allocation, made for the hook, reaches `a`.
    var hook_arena: std.heap.ArenaAllocator = .init(a);
    defer hook_arena.deinit();
    r.host.arena = hook_arena.allocator();
    try testing.expectEqual(rules_host.Outcome.done, rules_host.run(set, .remap, &r.host));
    try testing.expect(hook_arena.queryCapacity() != 0);
}

/// Whether any plugin copy is still loaded (macOS: still backed on disk,
/// since dyld can retain TLS-bearing images even after dlclose).
fn mappedAny() bool {
    if (builtin.os.tag == .macos) {
        var i: u32 = 0;
        while (i < std.c._dyld_image_count()) : (i += 1) {
            const name = std.mem.span(std.c._dyld_get_image_name(i));
            if (!std.mem.startsWith(u8, name, "/private/tmp/burrow-plugin-")) continue;
            std.Io.Dir.cwd().access(testing.io, name, .{}) catch continue;
            return true;
        }
        return false;
    }
    var buf: [256 * 1024]u8 = undefined;
    const bytes = std.Io.Dir.cwd().readFile(testing.io, "/proc/self/maps", &buf) catch return true;
    return std.mem.indexOf(u8, bytes, "/memfd:burrow-plugin-") != null;
}

test "a rules file calls a plugin with burrow.plugin, in remap" {
    const a = testing.allocator;
    var arena_state: std.heap.ArenaAllocator = .init(a);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    var counters: burrow.stats.Counters = .init(a, testing.io);
    defer counters.deinit();
    var dir: Dir = try .init(a, "a");
    defer dir.deinit(a);
    // The plugin sets the state "stamp" to its config; the rules read it
    // after the call.
    try dir.tmp.dir.writeFile(testing.io, .{ .sub_path = "edge.zig", .data =
        \\const burrow = @import("burrow");
        \\const stamp = burrow.plugin("stamp.so", .{"from-rules"});
        \\const seen = burrow.state("stamp");
        \\pub fn remap(req: burrow.ClientRequest) void {
        \\    if (req.path().startsWith("call")) {
        \\        stamp.run();
        \\    }
        \\    req.setHeader("X-After", seen);
        \\}
    });
    const remap = try std.fmt.allocPrint(arena,
        \\.{{
        \\    .retry_num = 0, .timeout_ms = 1000, .retry_codes = .{{}}, .parent_selection = .round_robin,
        \\    .rules_file = "{s}/edge.zig",
        \\    .rules = .{{ .{{ .name = "r", .from = "http://x/", .to = .{{ .{{ .url = "http://o/" }} }} }} }},
        \\}}
    , .{dir.path});
    const l = try loadLive(a, &counters, dir.path, remap);
    defer l.release();
    try testing.expectEqual(cast(usize, 1), l.plugins.instances.items.len);
    const set = l.rule_sets[0];
    // Only remap: the plugin's other hooks run where remap.zon lists it.
    try testing.expect(set.has(.remap) and !set.has(.send_response));

    // Called: it ran, and the rules after it see its state.
    var called: Req = undefined;
    try runAt(arena, set, &called, "call", &.{});
    try testing.expectEqual(rules_host.Outcome.done, called.outcome);
    try testing.expectEqualStrings("a", (try called.header(&called.req, "X-Stamp-Seen")).?);
    try testing.expectEqualStrings("from-rules", (try called.header(&called.req, "X-After")).?);
    // Not called.
    var skipped: Req = undefined;
    try runAt(arena, set, &skipped, "other", &.{});
    try testing.expect(try skipped.header(&skipped.req, "X-Stamp-Seen") == null);
    const after = try skipped.header(&skipped.req, "X-After");
    try testing.expect(after == null or after.?.len == 0);
    // Its answer ends the hook: nothing after the call runs.
    var denied: Req = undefined;
    try runAt(arena, set, &denied, "call", &.{.{ .name = "X-Deny", .value = "1" }});
    try testing.expectEqual(cast(u16, 403), denied.host.answer.?.respond.status);
    try testing.expect(try denied.header(&denied.req, "X-After") == null);
    // Its failure fails the op: under .fail_closed, the request.
    var failed: Req = undefined;
    try runAt(arena, set, &failed, "call", &.{.{ .name = "X-Fail", .value = "1" }});
    try testing.expectEqual(rules_host.Outcome.failed, failed.outcome);
}

/// Runs `set`'s remap on a request for `path` with `fields`.
fn runAt(arena: std.mem.Allocator, set: rules_host.Set, out: *Req, path: []const u8, fields: []const burrow.http.Field) !void {
    try out.init(arena, fields);
    out.url = rules_host.ClientUrl.parse(try std.fmt.allocPrint(arena, "http://o/{s}", .{path})).?;
    out.outcome = rules_host.run(set, .remap, &out.host);
}

test "a rules file's plugin must load and have a remap hook" {
    const a = testing.allocator;
    var counters: burrow.stats.Counters = .init(a, testing.io);
    defer counters.deinit();
    var dir: Dir = try .init(a, "a");
    defer dir.deinit(a);
    var arena_state: std.heap.ArenaAllocator = .init(a);
    defer arena_state.deinit();
    try dir.tmp.dir.writeFile(testing.io, .{ .sub_path = "edge.zig", .data =
        \\const burrow = @import("burrow");
        \\const stamp = burrow.plugin("stamp.so", .{"fail"});
        \\pub fn remap(req: burrow.ClientRequest) void {
        \\    stamp.run();
        \\    req.setHeader("X-A", "1");
        \\}
    });
    const remap = try std.fmt.allocPrint(arena_state.allocator(),
        \\.{{
        \\    .retry_num = 0, .timeout_ms = 1000, .retry_codes = .{{}}, .parent_selection = .round_robin,
        \\    .rules_file = "{s}/edge.zig",
        \\    .rules = .{{ .{{ .name = "r", .from = "http://x/", .to = .{{ .{{ .url = "http://o/" }} }} }} }},
        \\}}
    , .{dir.path});
    var diag: Live.Diagnostic = .{};
    try testing.expectError(error.InvalidPlugin, Live.loadFrom(a, testing.io, .{
        .cfg_path = "burrow.zon",
        .cfg_bytes = ".{ .remap_rules_file = \"remap.zon\" }",
        .remap_bytes = remap,
        .plugin_dir = dir.path,
    }, &.{""}, &counters, &diag));
    try testing.expect(std.mem.indexOf(u8, diag.message, "ConfigRefused") != null);
    try testing.expect(!mappedAny());
}
