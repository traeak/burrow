//! What a config reload (SIGHUP) can change: the remap rules and the
//! settings requests read, built from the config file as one unit.
//!
//! Each request takes a reference to the current `Live` for its whole
//! life, so a reload never changes the rules under a request: requests
//! already running finish with the old one, which is freed when the last
//! of them ends.

const std = @import("std");
const cast = @import("cast").cast;
const Io = std.Io;
const config = @import("config.zig");
const remap = @import("remap.zig");
const rfc = @import("rfc.zig");
const parent = @import("parent.zig");
const thread = @import("thread.zig");
const watchdog = @import("watchdog.zig");
const stats = @import("stats.zig");
const health = @import("health.zig");
const checks_mod = @import("checks.zig");
const tls = @import("tls.zig");
const rules_host = @import("rules_host.zig");
const plugin = @import("plugin.zig");
const url_sig = @import("plugins/url_sig/url_sig.zig");
const cat = @import("plugins/cat/cat.zig");
const revalidate = @import("plugins/revalidate/revalidate.zig");
const compress = @import("plugins/compress/compress.zig");
const access_log = @import("access_log.zig");
const shield = @import("plugins/abuse_shield/abuse_shield.zig");

pub const Live = struct {
    gpa: std.mem.Allocator,
    arena_state: std.heap.ArenaAllocator,
    refs: std.atomic.Value(u32) = .init(1),
    /// The whole config file, as read. Only the keys below take effect on
    /// a reload; `restartOnlyChanges` names the others.
    cfg: config.Config,
    rules: remap.Rules,
    /// One per rule, in rule order.
    throttlers: []thread.Throttler,
    /// Per rule, per `to`, in the rules' order.
    parents: [][]*stats.Parent,
    /// The keys each rule's URLs are signed with, in rule order; null for
    /// a rule without.
    url_sigs: []?url_sig.UrlSig,
    /// The issuers whose tokens each rule's requests must have, likewise.
    cats: []?cat.Cat,
    /// The rules that make each rule's stored responses stale, likewise.
    revalidates: []?revalidate.Revalidate,
    /// How each rule's responses are compressed, likewise.
    compresses: []?compress.Compress,
    /// The rules files each rule runs, in rule order.
    rule_sets: []rules_host.Set,
    /// Every rules file loaded, each once.
    rule_files: []*rules_host.File,
    /// This generation's copy of each plugin library, each once, and an
    /// instance per place a plugin is listed. Unloaded with the
    /// generation, when the last request using it ends.
    plugins: Plugins,

    request_cache_control: bool,
    heuristic: rfc.Heuristic,
    connection_close: bool,
    /// HTTP/2 served (`Config.http2`).
    http2: bool,
    http2_max_concurrent_streams: u32,
    http2_control_frames_per_second: u32,
    http2_canceled_requests_per_second: u32,
    parent_options: parent.Options,
    /// When a parent is down (`health`).
    parent_down: health.Limits,
    /// The health checks its rules ask for (`checks.Checker` makes them).
    checks: []checks_mod.Check,
    /// For each rule, whether any of its parents has them.
    checked: []const bool,
    /// Its own number, above every earlier one's.
    serial: u64,
    stats_path: []const u8,
    client_timeouts: watchdog.Timeouts,
    max_object_bytes: u64,
    request_body_memory_bytes: u64,
    response_body_memory_bytes: u64,
    share_window_bytes: u64,
    /// The certificates for HTTPS: set when burrow.zon has `cert_file`
    /// and `key_file`. Read again on every reload.
    certs: ?*tls.Certs,
    /// For connections to https parents (`parent_ca_file` and
    /// `parent_cert_file`), read again on every reload; the pool has the
    /// current one (`Handler.swap`).
    parent_tls: tls.Client,
    /// Where request lines go; null for no access log. Opened again on
    /// every reload, which takes up a rotated file, and closed when the
    /// last request using this version ends.
    access_log: ?access_log.Sink,
    /// What loaded but is likely a mistake, a line each (`logWarnings`).
    warnings: []const []const u8,
    /// Limits on each client address; null for none. `Handler.swap` has a
    /// new one take over what the old one remembers.
    shield: ?shield.Shield,

    pub const Error = error{ InvalidConfig, InvalidRules, InvalidPlugin, UnknownCache, InvalidCertificate };

    /// Why `load` failed, in the returned `Live`'s place.
    pub const Diagnostic = struct {
        buf: [512]u8 = undefined,
        message: []const u8 = "",

        fn set(d: *Diagnostic, comptime fmt: []const u8, args: anytype) void {
            d.message = std.fmt.bufPrint(&d.buf, fmt, args) catch d.buf[0..];
        }
    };

    /// Reads the config file at `cfg_path` and the remap rules it names.
    /// Every rule's cache must be one of `cache_names`. The result has one
    /// reference, the caller's, and can log requests after `openLog`.
    pub fn load(gpa: std.mem.Allocator, io: Io, cfg_path: []const u8, cache_names: []const []const u8, counters: *stats.Counters, diag: *Diagnostic) !*Live {
        return loadFrom(gpa, io, .{ .cfg_path = cfg_path }, cache_names, counters, diag);
    }

    /// Where `loadFrom` reads the config and the remap rules: the files,
    /// or bytes given in place of either (in that file's format), to check
    /// a change before it is written.
    pub const Sources = struct {
        cfg_path: []const u8,
        cfg_bytes: ?[]const u8 = null,
        remap_bytes: ?[]const u8 = null,
        /// Where plugins load from: burrow's at start (`plugin_dir` is
        /// taken up only by a restart); null for the config's own.
        plugin_dir: ?[]const u8 = null,
        /// The caches with a disk tier, which a rule that slices needs
        /// (docs/slicing.md); null: not checked.
        disk_caches: ?[]const []const u8 = null,
    };

    /// `load`, from `sources`.
    pub fn loadFrom(gpa: std.mem.Allocator, io: Io, sources: Sources, cache_names: []const []const u8, counters: *stats.Counters, diag: *Diagnostic) !*Live {
        const cfg_path = sources.cfg_path;
        const l = try gpa.create(Live);
        errdefer gpa.destroy(l);
        l.arena_state = .init(gpa);
        errdefer l.arena_state.deinit();
        const arena = l.arena_state.allocator();

        var cdiag: config.Diagnostic = .{};
        const cfg_or = if (sources.cfg_bytes) |b|
            config.parseAs(config.Config, config.formatOf(cfg_path), arena, b, &cdiag)
        else
            config.load(arena, io, cfg_path, &cdiag);
        const cfg = cfg_or catch |err| {
            if (err == error.InvalidConfig and cdiag.line != 0)
                diag.set("config {s}:{d}:{d}: {s}", .{ cfg_path, cdiag.line, cdiag.column, cdiag.message })
            else
                diag.set("config '{s}': {s}", .{ cfg_path, if (err == error.InvalidConfig) cdiag.message else @errorName(err) });
            return error.InvalidConfig;
        };
        if (cfg.parent_down_failures != 0 and cfg.parent_down_ms == 0) {
            diag.set("config '{s}': parent_down_ms must be above 0", .{cfg_path});
            return error.InvalidConfig;
        }
        if (cfg.share_window_bytes < 16 * 1024) {
            diag.set("config '{s}': share_window_bytes: at least 16384", .{cfg_path});
            return error.InvalidConfig;
        }
        var rdiag: remap.Diagnostic = .{};
        const rules_or = if (sources.remap_bytes) |b|
            remap.parseAs(gpa, arena, config.formatOf(cfg.remap_rules_file), b, &rdiag)
        else
            remap.load(gpa, arena, io, cfg.remap_rules_file, &rdiag);
        var rules = rules_or catch |err| {
            if (err == error.InvalidRules and rdiag.line != 0)
                diag.set("remap rules {s}:{d}:{d}: {s}", .{ cfg.remap_rules_file, rdiag.line, rdiag.column, rdiag.message })
            else
                diag.set("remap rules '{s}': {s}", .{ cfg.remap_rules_file, if (err == error.InvalidRules) rdiag.message else @errorName(err) });
            return error.InvalidRules;
        };
        errdefer rules.deinit(gpa);
        for (rules.rules) |r| {
            for (cache_names) |n| {
                if (std.mem.eql(u8, n, r.cache_name)) break;
            } else {
                diag.set("rule {s}: cache name '{s}' not found", .{ r.name, r.cache_name });
                return error.UnknownCache;
            }
            // A group that is never asked is a backup that isn't there.
            const needed = r.retriesForGroups();
            if (cfg.parent_down_failures == 0 and r.health_check == null and r.retry_num < needed) {
                diag.set("rule {s}: its last group is never asked: with parent_down_failures 0 and no health_check, that takes a retry_num of at least {d}", .{ r.name, needed });
                return error.InvalidRules;
            }
            // Blocks are kept on disk only.
            if (r.slice) if (sources.disk_caches) |dcs| {
                for (dcs) |n| {
                    if (std.mem.eql(u8, n, r.cache_name)) break;
                } else {
                    diag.set("rule {s}: slice needs a disk tier, and cache '{s}' has none", .{ r.name, r.cache_name });
                    return error.InvalidRules;
                }
            };
        }
        var checks_why: []const u8 = "";
        const checks = try checks_mod.collect(arena, rules.rules, &checks_why) orelse {
            diag.set("{s}", .{checks_why});
            return error.InvalidRules;
        };
        const throttlers = try arena.alloc(thread.Throttler, rules.rules.len);
        for (rules.rules, throttlers) |r, *t| t.* = .init(if (r.concurrent_rule_requests != 0) r.concurrent_rule_requests else cfg.concurrent_rule_requests);

        const url_sigs = try arena.alloc(?url_sig.UrlSig, rules.rules.len);
        @memset(url_sigs, null);
        errdefer freeUrlSigs(url_sigs);
        for (rules.rules, url_sigs) |r, *u| if (r.url_sig) |path| {
            var sig_why: []const u8 = "";
            u.* = url_sig.UrlSig.load(arena, io, path, &sig_why) catch |err| {
                if (err == error.InvalidRules) diag.set("rule {s}: url_sig '{s}': {s}", .{ r.name, path, sig_why });
                return err;
            };
        };
        const cats = try arena.alloc(?cat.Cat, rules.rules.len);
        @memset(cats, null);
        errdefer freeCats(cats);
        for (rules.rules, cats) |r, *c| if (r.cat) |path| {
            var cat_why: []const u8 = "";
            c.* = cat.Cat.load(arena, io, path, &cat_why) catch |err| {
                if (err == error.InvalidRules) diag.set("rule {s}: cat '{s}': {s}", .{ r.name, path, cat_why });
                return err;
            };
        };

        const revalidates = try arena.alloc(?revalidate.Revalidate, rules.rules.len);
        @memset(revalidates, null);
        errdefer freeRevalidates(revalidates);
        for (rules.rules, revalidates) |r, *v| if (r.revalidate) |path| {
            var reval_why: []const u8 = "";
            v.* = revalidate.Revalidate.load(arena, io, path, &reval_why) catch |err| {
                if (err == error.InvalidRules) diag.set("rule {s}: revalidate '{s}': {s}", .{ r.name, path, reval_why });
                return err;
            };
        };

        const compresses = try arena.alloc(?compress.Compress, rules.rules.len);
        @memset(compresses, null);
        errdefer freeCompresses(compresses);
        for (rules.rules, compresses) |r, *z| if (r.compress) |path| {
            var why: []const u8 = "";
            z.* = compress.Compress.load(arena, io, path, &why) catch |err| {
                if (err == error.InvalidRules) diag.set("rule {s}: compress '{s}': {s}", .{ r.name, path, why });
                return err;
            };
        };

        var files: std.ArrayList(*rules_host.File) = .empty;
        errdefer for (files.items) |f| f.destroy(gpa);
        var plugins: Plugins = .{ .dir = sources.plugin_dir orelse cfg.plugin_dir };
        errdefer plugins.unload(gpa);
        const rule_sets = try loadRuleSets(gpa, arena, io, &rules, &counters.rules, &files, &plugins, cfg.max_object_bytes, diag);

        var limits: ?shield.Shield = null;
        if (cfg.abuse_shield.len != 0) {
            var shield_why: []const u8 = "";
            limits = shield.Shield.load(gpa, arena, io, cfg.abuse_shield, &counters.shield, &shield_why) catch |err| switch (err) {
                error.OutOfMemory => return error.OutOfMemory,
                error.InvalidShield => {
                    diag.set("abuse_shield '{s}': {s}", .{ cfg.abuse_shield, shield_why });
                    return error.InvalidConfig;
                },
            };
        }
        errdefer if (limits) |*s| s.deinit();

        // What the shield's rules need is computed too.
        var fingerprints: tls.fingerprint.Wanted = .initMany(cfg.tls_fingerprints);
        if (limits) |s| fingerprints.setUnion(s.wanted);
        const certs = try loadCerts(gpa, arena, io, &cfg, &rules, files.items, fingerprints, diag);
        errdefer if (certs) |c| c.deinit();
        const parent_tls = try loadParentTls(gpa, arena, io, &cfg, diag);
        errdefer parent_tls.deinit();

        var why: []const u8 = "";
        var log_sink = access_log.Sink.open(arena, cfg.access_log, &why) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => {
                diag.set("config '{s}': {s}", .{ cfg_path, why });
                return error.InvalidConfig;
            },
        };
        errdefer if (log_sink) |*s| s.close();

        const parents = try counters.parentsFor(arena, io, rules.rules);
        for (checks) |*k| k.state = parents[k.rule][k.index].health;
        const checked = try arena.alloc(bool, rules.rules.len);
        {
            // Also by another rule's.
            var with: std.AutoHashMapUnmanaged(*const health.State, void) = .empty;
            for (checks) |*k| try with.put(arena, k.state, {});
            for (parents, checked) |ps, *any| any.* = for (ps) |p| {
                if (with.contains(p.health)) break true;
            } else false;
        }
        var warnings: std.ArrayList([]const u8) = .empty;
        for (rules.rules, rule_sets) |r, set| if (mixesQueries(&r, set)) try warnings.append(arena, try std.fmt.allocPrint(
            arena,
            "rule {s}: query_string.remap without query_string.cache: the parent is asked with the query, but the cache key has none, so the answer to one query is served for every other; set cache = true, or a key of its own in a rules file (setCacheKey)",
            .{r.name},
        ));
        // Nothing more is allocated in the arena: its state can move into
        // the result.
        const arena_state = l.arena_state;
        l.* = .{
            .gpa = gpa,
            .arena_state = arena_state,
            .cfg = cfg,
            .rules = rules,
            .throttlers = throttlers,
            .parents = parents,
            .url_sigs = url_sigs,
            .cats = cats,
            .revalidates = revalidates,
            .compresses = compresses,
            .rule_sets = rule_sets,
            .rule_files = files.items,
            .plugins = plugins,
            .request_cache_control = cfg.request_cache_control,
            .heuristic = .{
                .lm_factor = cfg.heuristic_lm_factor,
                .max = cfg.heuristic_max_s,
                .no_last_modified = cfg.heuristic_no_last_modified_s,
            },
            .connection_close = cfg.connection_close,
            .http2 = cfg.http2,
            .http2_max_concurrent_streams = @max(1, cfg.http2_max_concurrent_streams),
            .http2_control_frames_per_second = cfg.http2_control_frames_per_second,
            .http2_canceled_requests_per_second = cfg.http2_canceled_requests_per_second,
            .parent_options = .{
                .connect_timeout_ms = cfg.parent_request_timeout_ms,
                .header_timeout_ms = cfg.parent_response_header_timeout_ms,
            },
            .parent_down = .{ .failures = cfg.parent_down_failures, .ms = cfg.parent_down_ms },
            .checks = checks,
            .checked = checked,
            .serial = serials.fetchAdd(1, .monotonic) + 1,
            .stats_path = cfg.stats_path,
            .max_object_bytes = cfg.max_object_bytes,
            .request_body_memory_bytes = cfg.request_body_memory_bytes,
            .response_body_memory_bytes = cfg.responseBodyMemory(),
            .share_window_bytes = cfg.share_window_bytes,
            .certs = certs,
            .parent_tls = parent_tls,
            .access_log = log_sink,
            .warnings = warnings.items,
            .shield = limits,
            .client_timeouts = .{
                .idle_ms = cfg.client_idle_timeout_ms,
                .header_ms = cfg.client_header_timeout_ms,
                .body_ms = cfg.client_body_timeout_ms,
                .write_ms = cfg.client_write_timeout_ms,
            },
        };
        return l;
    }

    /// Creates the access log's file, or starts on its socket: once
    /// nothing else can refuse `l`, and before a request has it.
    pub fn openLog(l: *Live, cfg_path: []const u8, counters: *stats.Counters, diag: *Diagnostic) error{InvalidConfig}!void {
        const s = if (l.access_log) |*x| x else return;
        var why: []const u8 = "";
        s.ready(l.arena_state.allocator(), .{ .gpa = l.gpa, .counters = &counters.access_log }, &why) catch {
            diag.set("config '{s}': {s}", .{ cfg_path, why });
            return error.InvalidConfig;
        };
    }

    /// Whether `r`'s parent sees a query its cache key leaves out, with
    /// nothing in `set` that may give the request another key: neither a
    /// rules file's `setCacheKey`, though it may be for some requests only,
    /// nor a plugin that runs before the lookup.
    fn mixesQueries(r: *const remap.Rule, set: rules_host.Set) bool {
        if (!r.query_string.remap or r.query_string.cache) return false;
        for (set.steps) |step| switch (step) {
            .file => |f| {
                // Plugins it runs itself (`burrow.plugin`): all in remap.
                if (f.plugins.len != 0) return false;
                const p = f.rules.planFor(.remap) orelse continue;
                for (p.ops) |op| if (op == .set_cache_key) return false;
            },
            .plugin => |p| if (p.has(.remap)) return false,
        };
        return true;
    }

    /// Says what `warnings` has: once these rules are to take effect, or
    /// for `burrow -check`.
    pub fn logWarnings(l: *const Live) void {
        for (l.warnings) |w| std.debug.print("burrow: warning: {s}\n", .{w});
    }

    var serials: std.atomic.Value(u64) = .init(0);

    pub fn retain(l: *Live) *Live {
        _ = l.refs.fetchAdd(1, .monotonic);
        return l;
    }

    pub fn release(l: *Live) void {
        if (l.refs.fetchSub(1, .acq_rel) != 1) return;
        if (l.certs) |c| c.deinit();
        l.parent_tls.deinit();
        if (l.access_log) |*s| s.close();
        if (l.shield) |*s| s.deinit();
        for (l.rule_files) |f| f.destroy(l.gpa);
        l.plugins.unload(l.gpa);
        freeUrlSigs(l.url_sigs);
        freeCats(l.cats);
        freeRevalidates(l.revalidates);
        freeCompresses(l.compresses);
        l.rules.deinit(l.gpa);
        l.arena_state.deinit();
        l.gpa.destroy(l);
    }

    fn freeUrlSigs(sigs: []const ?url_sig.UrlSig) void {
        for (sigs) |*s| if (s.*) |*u| u.deinit();
    }

    fn freeCats(cats: []?cat.Cat) void {
        for (cats) |*c| if (c.*) |*x| x.deinit();
    }

    fn freeRevalidates(all: []const ?revalidate.Revalidate) void {
        for (all) |*v| if (v.*) |*x| x.deinit();
    }

    fn freeCompresses(all: []const ?compress.Compress) void {
        for (all) |*v| if (v.*) |*x| x.deinit();
    }

    /// What each rule runs: the top-level rules file and plugins, then
    /// its own. A rules file named more than once is loaded once.
    fn loadRuleSets(gpa: std.mem.Allocator, arena: std.mem.Allocator, io: Io, rules: *const remap.Rules, registry: *stats.RuleCounters, files: *std.ArrayList(*rules_host.File), plugins: *Plugins, max_body: u64, diag: *Diagnostic) (Error || error{OutOfMemory})![]rules_host.Set {
        const sets = try arena.alloc(rules_host.Set, rules.rules.len);
        var top_steps: std.ArrayList(rules_host.Set.Step) = .empty;
        const top = if (rules.rules_file) |p| try loadRulesFile(gpa, arena, io, p, registry, files, plugins, max_body, diag) else null;
        if (top) |f| try top_steps.append(arena, .{ .file = f });
        for (rules.plugins) |ref| try top_steps.append(arena, .{ .plugin = try plugins.instance(gpa, io, ref, diag) });
        for (rules.rules, sets) |r, *set| {
            const own = if (r.rules_file) |p| try loadRulesFile(gpa, arena, io, p, registry, files, plugins, max_body, diag) else null;
            var list: std.ArrayList(rules_host.Set.Step) = .empty;
            try list.appendSlice(arena, top_steps.items);
            if (own) |f| if (f != top) try list.append(arena, .{ .file = f });
            for (r.plugins) |ref| try list.append(arena, .{ .plugin = try plugins.instance(gpa, io, ref, diag) });
            set.* = .{ .steps = list.items };
        }
        return sets;
    }

    /// A generation's plugin libraries and instances, as they are loaded.
    /// Lists in `gpa`, as they outlive the arena's move.
    pub const Plugins = struct {
        dir: []const u8,
        libs: std.ArrayList(*plugin.Library) = .empty,
        instances: std.ArrayList(*plugin.Instance) = .empty,

        fn instance(p: *Plugins, gpa: std.mem.Allocator, io: Io, ref: remap.PluginRef, diag: *Diagnostic) (Error || error{OutOfMemory})!*plugin.Instance {
            var pdiag: plugin.Diagnostic = .{};
            errdefer diag.set("{s}", .{pdiag.message});
            const lib = for (p.libs.items) |l| {
                if (std.mem.eql(u8, l.file, ref.file)) break l;
            } else blk: {
                try p.libs.ensureUnusedCapacity(gpa, 1);
                const l = try plugin.Library.load(gpa, io, p.dir, ref.file, &pdiag);
                p.libs.appendAssumeCapacity(l);
                break :blk l;
            };
            try p.instances.ensureUnusedCapacity(gpa, 1);
            const inst = try plugin.Instance.init(gpa, lib, ref.config, &pdiag);
            p.instances.appendAssumeCapacity(inst);
            return inst;
        }

        /// Every instance first, then the libraries: no code of a library
        /// may run once it is unloaded.
        fn unload(p: *Plugins, gpa: std.mem.Allocator) void {
            for (p.instances.items) |i| i.deinit(gpa);
            for (p.libs.items) |l| l.unload();
            p.instances.deinit(gpa);
            p.libs.deinit(gpa);
        }
    };

    fn loadRulesFile(gpa: std.mem.Allocator, arena: std.mem.Allocator, io: Io, path: []const u8, registry: *stats.RuleCounters, files: *std.ArrayList(*rules_host.File), plugins: *Plugins, max_body: u64, diag: *Diagnostic) (Error || error{OutOfMemory})!*rules_host.File {
        for (files.items) |f| if (std.mem.eql(u8, f.path, path)) return f;
        const source = std.Io.Dir.cwd().readFileAlloc(io, path, arena, .limited(rules_host.max_source_len + 1)) catch |err| {
            diag.set("rules file '{s}': {s}", .{ path, @errorName(err) });
            return error.InvalidRules;
        };
        try files.ensureUnusedCapacity(arena, 1);
        var rdiag: rules_host.Diagnostic = .{};
        const f = rules_host.File.load(gpa, path, source, io, registry, &rdiag) catch |err| switch (err) {
            error.InvalidRules => {
                diag.set("rules file {s}:{d}:{d}: {s}", .{ path, rdiag.line, rdiag.column, rdiag.message() });
                return error.InvalidRules;
            },
            else => |e| return e,
        };
        files.appendAssumeCapacity(f);
        f.readBodies(gpa, io, max_body, &rdiag) catch |err| switch (err) {
            error.InvalidRules => {
                diag.set("rules file {s}:{d}:{d}: {s}", .{ path, rdiag.line, rdiag.column, rdiag.message() });
                return error.InvalidRules;
            },
            else => |e| return e,
        };
        // The plugins it calls (`burrow.plugin`): an instance each, loaded
        // as remap.zon's are, with the generation.
        const instances = try arena.alloc(*plugin.Instance, f.rules.plugins.len);
        for (f.rules.plugins, instances) |decl, *inst| {
            const arg: []const u8 = if (decl.args.len != 0) decl.args[0] else "";
            inst.* = try plugins.instance(gpa, io, .{ .file = decl.path, .config = arg }, diag);
            if (!inst.*.has(.remap)) {
                diag.set("rules file {s}:{d}:{d}: plugin '{s}' has no remap hook, so a rules file cannot run it", .{ path, decl.line, decl.column, decl.path });
                return error.InvalidPlugin;
            }
        }
        f.plugins = instances;
        return f;
    }

    /// The default certificate and each rule's own, if HTTPS is
    /// configured (both `cert_file` and `key_file`); a rule's own need
    /// both files too. Clients are asked for a certificate only if a rule, the
    /// stats or a rules file needs one.
    fn loadCerts(gpa: std.mem.Allocator, arena: std.mem.Allocator, io: Io, cfg: *const config.Config, rs: *const remap.Rules, files: []const *rules_host.File, fingerprints: tls.fingerprint.Wanted, diag: *Diagnostic) (Error || error{OutOfMemory})!?*tls.Certs {
        if ((cfg.cert_file.len == 0) != (cfg.key_file.len == 0)) {
            diag.set("config: cert_file and key_file go together; HTTPS needs both", .{});
            return error.InvalidConfig;
        }
        var named: std.ArrayList(tls.Pair) = .empty;
        for (rs.rules) |r| {
            if (r.certificate_file.len == 0 and r.certificate_key_file.len == 0) continue;
            if (r.certificate_file.len == 0 or r.certificate_key_file.len == 0) {
                diag.set("rule {s}: certificate_file and certificate_key_file go together", .{r.name});
                return error.InvalidRules;
            }
            try named.append(arena, .{ .cert_file = r.certificate_file, .key_file = r.certificate_key_file });
        }
        const asks: ?[]const u8 = if (rs.stats_client_certs != null) "stats: client_certs" else for (rs.rules) |r| {
            if (r.client_certs != null) break try std.fmt.allocPrint(arena, "rule {s}: client_certs", .{r.name});
        } else for (files) |f| {
            if (f.rules.readsClientCert()) break try std.fmt.allocPrint(arena, "rules file {s}: clientCert()", .{f.path});
        } else null;
        if (asks) |who| if (cfg.client_ca_file.len == 0 or cfg.cert_file.len == 0) {
            diag.set("{s} needs burrow.zon's client_ca_file, and HTTPS (cert_file and key_file)", .{who});
            return error.InvalidRules;
        };
        if (cfg.cert_file.len == 0) return null;
        const client_ca: []const u8 = if (cfg.client_ca_file.len == 0) "" else Io.Dir.cwd().readFileAlloc(io, cfg.client_ca_file, arena, .limited(16 * 1024 * 1024)) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => {
                diag.set("client_ca_file '{s}': {s}", .{ cfg.client_ca_file, @errorName(err) });
                return error.InvalidConfig;
            },
        };
        if (cfg.client_ca_file.len != 0 and client_ca.len == 0) {
            diag.set("client_ca_file '{s}': empty", .{cfg.client_ca_file});
            return error.InvalidConfig;
        }
        var tdiag: tls.Diagnostic = .{};
        return tls.Certs.load(gpa, .{ .cert_file = cfg.cert_file, .key_file = cfg.key_file }, named.items, .{ .ktls = cfg.ktls, .h2 = cfg.http2, .fingerprints = fingerprints, .client_ca = client_ca, .ask_client = asks != null }, &tdiag) catch |err| {
            if (err == error.InvalidCertificate) diag.set("{s}", .{tdiag.message});
            return err;
        };
    }

    /// What connections to https parents trust, and show.
    fn loadParentTls(gpa: std.mem.Allocator, arena: std.mem.Allocator, io: Io, cfg: *const config.Config, diag: *Diagnostic) (Error || error{OutOfMemory})!tls.Client {
        if ((cfg.parent_cert_file.len == 0) != (cfg.parent_key_file.len == 0)) {
            diag.set("config: parent_cert_file and parent_key_file go together", .{});
            return error.InvalidConfig;
        }
        // Read before OpenSSL reads them: a file changed in between then
        // differs at the next reload.
        var hash: std.crypto.hash.sha2.Sha256 = .init(.{});
        inline for (.{ "parent_ca_file", "parent_cert_file", "parent_key_file" }) |key| {
            const path = @field(cfg, key);
            const bytes: []const u8 = if (path.len == 0) "" else Io.Dir.cwd().readFileAlloc(io, path, arena, .limited(16 * 1024 * 1024)) catch |err| switch (err) {
                error.OutOfMemory => return error.OutOfMemory,
                else => {
                    diag.set("{s} '{s}': {s}", .{ key, path, @errorName(err) });
                    return error.InvalidConfig;
                },
            };
            hash.update(std.mem.asBytes(&bytes.len));
            hash.update(bytes);
        }
        var tdiag: tls.Diagnostic = .{};
        return tls.Client.init(gpa, .{
            .ca_file = if (cfg.parent_ca_file.len == 0) null else cfg.parent_ca_file,
            .shown = if (cfg.parent_cert_file.len == 0) null else .{ .cert_file = cfg.parent_cert_file, .key_file = cfg.parent_key_file },
            .id = hash.finalResult(),
        }, &tdiag) catch |err| {
            if (err == error.OutOfMemory) return error.OutOfMemory;
            diag.set("TLS for parents: {s}", .{tdiag.message});
            return error.InvalidCertificate;
        };
    }

    /// The index of `rule`, one of `l.rules.rules`.
    pub fn ruleIndex(l: *const Live, rule: *const remap.Rule) usize {
        return (@intFromPtr(rule) - @intFromPtr(l.rules.rules.ptr)) / @sizeOf(remap.Rule);
    }
};

/// The config keys a reload takes up. The others need a restart.
const reloadable = [_][]const u8{
    "request_cache_control",
    "heuristic_lm_factor",
    "heuristic_max_s",
    "heuristic_no_last_modified_s",
    "stats_path",
    "remap_rules_file",
    "concurrent_rule_requests",
    "ktls",
    "connection_close",
    "http2",
    "tls_fingerprints",
    "abuse_shield",
    "log_burst",
    "http2_max_concurrent_streams",
    "http2_control_frames_per_second",
    "http2_canceled_requests_per_second",
    "parent_request_timeout_ms",
    "parent_response_header_timeout_ms",
    "parent_down_failures",
    "parent_down_ms",
    "client_idle_timeout_ms",
    "client_header_timeout_ms",
    "client_body_timeout_ms",
    "client_write_timeout_ms",
    "shutdown_timeout_ms",
    "max_object_bytes",
    "request_body_memory_bytes",
    "response_body_memory_bytes",
    "share_window_bytes",
    "cert_file",
    "key_file",
    "client_ca_file",
    "parent_ca_file",
    "parent_cert_file",
    "parent_key_file",
    "access_log",
};

/// Calls `f(ctx, name)` for each key that differs between `running` and
/// `new` but takes a restart to apply.
pub fn restartOnlyChanges(running: *const config.Config, new: *const config.Config, ctx: anytype, comptime f: fn (@TypeOf(ctx), []const u8) void) void {
    @setEvalBranchQuota(10_000);
    inline for (@typeInfo(config.Config).@"struct".field_names) |name| {
        const skip = comptime for (reloadable) |n| {
            if (std.mem.eql(u8, n, name)) break true;
        } else false;
        if (!skip and !deepEql(@field(running, name), @field(new, name))) f(ctx, name);
    }
}

/// The settings in effect: `loaded`'s reloadable keys, and the rest as
/// burrow started (`running`), since those take a restart.
pub fn inEffect(running: *const config.Config, loaded: *const config.Config) config.Config {
    @setEvalBranchQuota(10_000);
    var out = loaded.*;
    inline for (@typeInfo(config.Config).@"struct".field_names) |name| {
        const reloads = comptime for (reloadable) |n| {
            if (std.mem.eql(u8, n, name)) break true;
        } else false;
        if (!reloads) @field(out, name) = @field(running, name);
    }
    return out;
}

fn deepEql(a: anytype, b: @TypeOf(a)) bool {
    const T = @TypeOf(a);
    switch (@typeInfo(T)) {
        .pointer => |p| {
            if (p.size != .slice) @compileError("deepEql: " ++ @typeName(T));
            if (a.len != b.len) return false;
            for (a, b) |x, y| if (!deepEql(x, y)) return false;
            return true;
        },
        .optional => {
            if (a == null or b == null) return a == null and b == null;
            return deepEql(a.?, b.?);
        },
        .@"struct" => |s| {
            inline for (s.field_names) |name| if (!deepEql(@field(a, name), @field(b, name))) return false;
            return true;
        },
        else => return a == b,
    }
}

test "restart-only changes are named; reloadable ones are not" {
    var a: std.heap.ArenaAllocator = .init(std.testing.allocator);
    defer a.deinit();
    var d: config.Diagnostic = .{};
    const old = try config.parse(config.Config, a.allocator(),
        \\.{
        \\    .port = 8080,
        \\    .client_idle_timeout_ms = 1000,
        \\    .disk = .{ .path = "/var/cache/a" },
        \\}
    , &d);
    const new = try config.parse(config.Config, a.allocator(),
        \\.{
        \\    .port = 8081,
        \\    .client_idle_timeout_ms = 2000,
        \\    .disk = .{ .path = "/var/cache/b" },
        \\}
    , &d);
    var names: std.ArrayList([]const u8) = .empty;
    const Ctx = struct {
        list: *std.ArrayList([]const u8),
        gpa: std.mem.Allocator,
        fn add(c: @This(), name: []const u8) void {
            c.list.append(c.gpa, name) catch unreachable;
        }
    };
    restartOnlyChanges(&old, &new, Ctx{ .list = &names, .gpa = a.allocator() }, Ctx.add);
    try std.testing.expectEqual(cast(usize, 2), names.items.len);
    try std.testing.expectEqualStrings("port", names.items[0]);
    try std.testing.expectEqualStrings("disk", names.items[1]);
    // A change to the list of disk stores alone, or to the state file.
    const set1 = try config.parse(config.Config, a.allocator(),
        \\.{ .disk = .{ .paths = .{ "/srv/1", "/srv/2" }, .state = "/var/lib/s" } }
    , &d);
    for ([_][]const u8{
        \\.{ .disk = .{ .paths = .{ "/srv/1", "/srv/3" }, .state = "/var/lib/s" } }
        ,
        \\.{ .disk = .{ .paths = .{ "/srv/1", "/srv/2" }, .state = "/var/lib/t" } }
        ,
    }) |text| {
        const set2 = try config.parse(config.Config, a.allocator(), text, &d);
        names.clearRetainingCapacity();
        restartOnlyChanges(&set1, &set2, Ctx{ .list = &names, .gpa = a.allocator() }, Ctx.add);
        try std.testing.expectEqual(cast(usize, 1), names.items.len);
        try std.testing.expectEqualStrings("disk", names.items[0]);
    }
    names.clearRetainingCapacity();
    restartOnlyChanges(&set1, &set1, Ctx{ .list = &names, .gpa = a.allocator() }, Ctx.add);
    try std.testing.expectEqual(cast(usize, 0), names.items.len);
    // Several disk tiers: one tier's store changed, or its name.
    const tiers1 = try config.parse(config.Config, a.allocator(),
        \\.{ .disks = .{ .{ .path = "/dev/nvme0n1" }, .{ .name = "live", .path = "/dev/ram0" } } }
    , &d);
    for ([_][]const u8{
        \\.{ .disks = .{ .{ .path = "/dev/nvme0n1" }, .{ .name = "live", .path = "/dev/ram1" } } }
        ,
        \\.{ .disks = .{ .{ .path = "/dev/nvme0n1" }, .{ .name = "vod", .path = "/dev/ram0" } } }
        ,
    }) |text| {
        const tiers2 = try config.parse(config.Config, a.allocator(), text, &d);
        names.clearRetainingCapacity();
        restartOnlyChanges(&tiers1, &tiers2, Ctx{ .list = &names, .gpa = a.allocator() }, Ctx.add);
        try std.testing.expectEqual(cast(usize, 1), names.items.len);
        try std.testing.expectEqualStrings("disks", names.items[0]);
    }
    // Every reloadable key is a config key.
    inline for (reloadable) |n| try std.testing.expect(@hasField(config.Config, n));
}

test "a parent down for no time is refused" {
    var counters: stats.Counters = .init(std.testing.allocator, std.testing.io);
    defer counters.deinit();
    const rules = ".{ .retry_num = 0, .retry_codes = .{}, .timeout_ms = 1, .parent_selection = .round_robin, .rules = .{} }";
    for ([_][]const u8{ ".{ .parent_down_failures = 3, .parent_down_ms = 0 }", ".{ .parent_down_ms = 0 }" }, [_]bool{ false, true }) |cfg, ok| {
        var diag: Live.Diagnostic = .{};
        if (Live.loadFrom(std.testing.allocator, std.testing.io, .{ .cfg_path = "burrow.zon", .cfg_bytes = cfg, .remap_bytes = rules }, &.{""}, &counters, &diag)) |l| {
            defer l.release();
            try std.testing.expect(ok);
        } else |err| {
            try std.testing.expectEqual(error.InvalidConfig, err);
            try std.testing.expect(!ok);
            try std.testing.expect(std.mem.indexOf(u8, diag.message, "parent_down_ms") != null);
        }
    }
}

test "a rule whose last group is never asked is refused" {
    var counters: stats.Counters = .init(std.testing.allocator, std.testing.io);
    defer counters.deinit();
    const Case = struct { cfg: []const u8, retry_num: u32, retry_group: []const u8, health_path: []const u8 = "", ok: bool };
    for ([_]Case{
        .{ .cfg = ".{}", .retry_num = 1, .retry_group = ".same", .ok = false },
        .{ .cfg = ".{}", .retry_num = 2, .retry_group = ".same", .ok = true },
        .{ .cfg = ".{}", .retry_num = 0, .retry_group = ".next", .ok = false },
        .{ .cfg = ".{}", .retry_num = 1, .retry_group = ".next", .ok = true },
        // Once the first group's parents are down, it is asked.
        .{ .cfg = ".{ .parent_down_failures = 3 }", .retry_num = 0, .retry_group = ".same", .ok = true },
        .{ .cfg = ".{}", .retry_num = 0, .retry_group = ".same", .health_path = "/up", .ok = true },
    }) |c| {
        var buf: [512]u8 = undefined;
        const rules = try std.fmt.bufPrint(&buf,
            \\.{{ .retry_num = {d}, .retry_codes = .{{}}, .timeout_ms = 1, .parent_selection = .round_robin, .retry_group = {s}, .health_check = .{{ .path = "{s}" }}, .rules = .{{
            \\    .{{ .name = "g", .from = "http://a", .groups = .{{ .{{ .to = .{{ .{{ .url = "http://p" }}, .{{ .url = "http://q" }} }} }}, .{{ .to = .{{.{{ .url = "http://b" }}}} }} }} }},
            \\}} }}
        , .{ c.retry_num, c.retry_group, c.health_path });
        var diag: Live.Diagnostic = .{};
        if (Live.loadFrom(std.testing.allocator, std.testing.io, .{ .cfg_path = "burrow.zon", .cfg_bytes = c.cfg, .remap_bytes = rules }, &.{""}, &counters, &diag)) |l| {
            defer l.release();
            try std.testing.expect(c.ok);
        } else |err| {
            try std.testing.expectEqual(error.InvalidRules, err);
            try std.testing.expect(!c.ok);
            try std.testing.expect(std.mem.indexOf(u8, diag.message, "never asked") != null);
        }
    }
}

test "a rule whose parent sees a query its cache key leaves out is warned of" {
    var counters: stats.Counters = .init(std.testing.allocator, std.testing.io);
    defer counters.deinit();
    const Case = struct { flags: []const u8, warned: bool };
    for ([_]Case{
        .{ .flags = ".remap = true, .cache = false", .warned = true },
        .{ .flags = ".remap = true", .warned = true },
        .{ .flags = ".remap = true, .cache = true", .warned = false },
        .{ .flags = ".remap = false, .cache = true", .warned = false },
        .{ .flags = "", .warned = false },
    }) |c| {
        var buf: [512]u8 = undefined;
        const rules = try std.fmt.bufPrint(&buf,
            \\.{{ .retry_num = 0, .retry_codes = .{{}}, .timeout_ms = 1, .parent_selection = .round_robin, .rules = .{{
            \\    .{{ .name = "plain", .from = "http://a", .to = .{{.{{ .url = "http://p" }}}} }},
            \\    .{{ .name = "api", .from = "http://b", .query_string = .{{ {s} }}, .to = .{{.{{ .url = "http://p" }}}} }},
            \\}} }}
        , .{c.flags});
        var diag: Live.Diagnostic = .{};
        const l = try Live.loadFrom(std.testing.allocator, std.testing.io, .{ .cfg_path = "burrow.zon", .cfg_bytes = ".{}", .remap_bytes = rules }, &.{""}, &counters, &diag);
        defer l.release();
        try std.testing.expectEqual(cast(usize, @intFromBool(c.warned)), l.warnings.len);
        if (c.warned) try std.testing.expect(std.mem.startsWith(u8, l.warnings[0], "rule api: "));
    }
}

test "parent_cert_file and parent_key_file: both, and a pair; another pair is another client" {
    var counters: stats.Counters = .init(std.testing.allocator, std.testing.io);
    defer counters.deinit();
    const dir = "src/testdata/tls/";
    const Case = struct { cfg: []const u8, why: ?[]const u8 = null };
    var ids: [3]tls.Client.Id = undefined;
    var n: usize = 0;
    for ([_]Case{
        .{ .cfg = "" },
        .{ .cfg = ".parent_cert_file = \"" ++ dir ++ "client.pem\", .parent_key_file = \"" ++ dir ++ "client.key\"" },
        .{ .cfg = ".parent_cert_file = \"" ++ dir ++ "named.pem\", .parent_key_file = \"" ++ dir ++ "named.key\"" },
        .{ .cfg = ".parent_cert_file = \"" ++ dir ++ "client.pem\"", .why = "go together" },
        .{ .cfg = ".parent_key_file = \"" ++ dir ++ "client.key\"", .why = "go together" },
        .{ .cfg = ".parent_cert_file = \"" ++ dir ++ "client.pem\", .parent_key_file = \"" ++ dir ++ "named.key\"", .why = "named.key': " },
        .{ .cfg = ".parent_cert_file = \"nowhere.pem\", .parent_key_file = \"" ++ dir ++ "named.key\"", .why = "parent_cert_file 'nowhere.pem': FileNotFound" },
    }) |c| {
        var buf: [256]u8 = undefined;
        const cfg = try std.fmt.bufPrint(&buf, ".{{ {s} }}", .{c.cfg});
        var diag: Live.Diagnostic = .{};
        if (Live.loadFrom(std.testing.allocator, std.testing.io, .{ .cfg_path = "burrow.zon", .cfg_bytes = cfg, .remap_bytes = ".{}" }, &.{""}, &counters, &diag)) |l| {
            defer l.release();
            try std.testing.expect(c.why == null);
            ids[n] = l.parent_tls.id;
            n += 1;
        } else |_| try std.testing.expect(std.mem.indexOf(u8, diag.message, c.why.?) != null);
    }
    try std.testing.expectEqual(3, n);
    try std.testing.expect(!std.mem.eql(u8, &ids[0], &ids[1]) and !std.mem.eql(u8, &ids[1], &ids[2]));
}

test "client_certs, and rules that read a certificate, need client_ca_file and HTTPS" {
    var counters: stats.Counters = .init(std.testing.allocator, std.testing.io);
    defer counters.deinit();
    const rule = ".{ .name = \"a\", .from = \"https://a\", .client_certs = .{\"*\"}, .to = .{.{ .url = \"http://p\" }} }";
    const tls_files = ".cert_file = \"src/testdata/tls/default.pem\", .key_file = \"src/testdata/tls/default.key\",";
    // Rules files that read one: in a value, in a test, or not at all.
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var by_file: [5][256]u8 = undefined;
    var with_file: [5][]const u8 = undefined;
    for ([_][]const u8{
        "req.setHeader(\"X-Client\", .{ \"a \", req.clientCert(.subject) });",
        "if (!req.clientCert(.san_dns).exists()) {\n req.respond(403, \"\", \"text/plain\");\n }",
        "req.setHeader(\"X-Client\", burrow.ja4());",
        "if (req.clientCert(.san_uri).matches(\"^spiffe://(.*)$\")) |m| {\n req.setHeader(\"X-Client\", m.group(1));\n }",
        "if (req.method().eql(\"PUT\") and (req.header(\"A\").exists() or req.clientCert(.san_dns).eql(\"a\"))) {\n req.rmHeader(\"A\");\n }",
    }, &by_file, &with_file, 0..) |body, *b, *with, i| {
        var src: [512]u8 = undefined;
        var name: [16]u8 = undefined;
        const n = try std.fmt.bufPrint(&name, "{d}.zig", .{i});
        try tmp.dir.writeFile(std.testing.io, .{ .sub_path = n, .data = try std.fmt.bufPrint(&src, "const burrow = @import(\"burrow\");\npub fn remap(req: burrow.ClientRequest) void {{\n {s}\n}}\n", .{body}) });
        with.* = try std.fmt.bufPrint(b, ".{{ .name = \"a\", .from = \"https://a\", .rules_file = \".zig-cache/tmp/{s}/{s}\", .to = .{{.{{ .url = \"http://p\" }}}} }}", .{ tmp.sub_path, n });
    }
    const with_ca = tls_files ++ ".client_ca_file = \"src/testdata/tls/client-ca.pem\"";
    const Case = struct { cfg: []const u8, stats: []const u8 = "", rule: []const u8 = "", asks: bool = true, why: ?[]const u8 = null };
    for ([_]Case{
        .{ .cfg = tls_files, .rule = with_file[0], .why = "0.zig: clientCert() needs" },
        .{ .cfg = tls_files, .rule = with_file[1], .why = "1.zig: clientCert() needs" },
        .{ .cfg = with_ca, .rule = with_file[0] },
        .{ .cfg = with_ca, .rule = with_file[1] },
        .{ .cfg = with_ca, .rule = with_file[2], .asks = false },
        .{ .cfg = with_ca, .rule = with_file[3] },
        .{ .cfg = with_ca, .rule = with_file[4] },
        .{ .cfg = tls_files, .rule = rule, .why = "rule a: client_certs needs" },
        .{ .cfg = tls_files, .stats = ".client_certs = .{\"*\"}", .why = "stats: client_certs needs" },
        .{ .cfg = ".client_ca_file = \"src/testdata/tls/client-ca.pem\"", .rule = rule, .why = "and HTTPS" },
        .{ .cfg = tls_files ++ ".client_ca_file = \"nowhere.pem\"", .rule = rule, .why = "'nowhere.pem': FileNotFound" },
        .{ .cfg = tls_files ++ ".client_ca_file = \"src/testdata/tls/default.key\"", .rule = rule, .why = "no PEM certificate" },
        .{ .cfg = tls_files ++ ".client_ca_file = \"src/testdata/tls/client-ca.pem\"", .rule = rule },
        .{ .cfg = tls_files ++ ".client_ca_file = \"src/testdata/tls/client-ca.pem\"", .stats = ".client_certs = .{\"*\"}" },
        // No one is asked for what nothing needs.
        .{ .cfg = tls_files ++ ".client_ca_file = \"src/testdata/tls/client-ca.pem\"", .asks = false },
    }) |c| {
        var buf: [2][512]u8 = undefined;
        const cfg = try std.fmt.bufPrint(&buf[0], ".{{ {s} }}", .{c.cfg});
        const rules = try std.fmt.bufPrint(&buf[1], ".{{ .retry_num = 0, .retry_codes = .{{}}, .timeout_ms = 1, .parent_selection = .round_robin, .stats = .{{ {s} }}, .rules = .{{ {s} }} }}", .{ c.stats, c.rule });
        var diag: Live.Diagnostic = .{};
        if (Live.loadFrom(std.testing.allocator, std.testing.io, .{ .cfg_path = "burrow.zon", .cfg_bytes = cfg, .remap_bytes = rules }, &.{""}, &counters, &diag)) |l| {
            defer l.release();
            try std.testing.expect(c.why == null);
            try std.testing.expectEqual(c.asks, l.certs.?.client_ca != null);
        } else |_| try std.testing.expect(std.mem.indexOf(u8, diag.message, c.why.?) != null);
    }
}

test "a rule that slices needs a cache with a disk tier" {
    var counters: stats.Counters = .init(std.testing.allocator, std.testing.io);
    defer counters.deinit();
    const rules =
        \\.{ .retry_num = 1, .retry_codes = .{502}, .timeout_ms = 1000, .parent_selection = .consistent_hash,
        \\   .rules = .{
        \\       .{ .name = "plain", .from = "http://a", .to = .{.{ .url = "http://p" }} },
        \\       .{ .name = "big", .from = "http://b", .cache_name = "vod", .slice = true, .to = .{.{ .url = "http://p" }} },
        \\   } }
    ;
    const sources: Live.Sources = .{ .cfg_path = "burrow.zon", .cfg_bytes = ".{}", .remap_bytes = rules };
    const names = [_][]const u8{ "", "vod" };
    // "vod" has a disk tier: loaded. Then not: refused. Control: not
    // checked (`disk_caches` null), loaded.
    for ([_]?[]const []const u8{ &.{"vod"}, &.{""}, null }, [_]bool{ true, false, true }) |disk_caches, ok| {
        var s = sources;
        s.disk_caches = disk_caches;
        var diag: Live.Diagnostic = .{};
        if (Live.loadFrom(std.testing.allocator, std.testing.io, s, &names, &counters, &diag)) |l| {
            l.release();
            try std.testing.expect(ok);
        } else |err| {
            try std.testing.expect(!ok);
            try std.testing.expectEqual(error.InvalidRules, err);
            try std.testing.expectEqualStrings("rule big: slice needs a disk tier, and cache 'vod' has none", diag.message);
        }
    }
}
