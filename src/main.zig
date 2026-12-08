//! burrow: an HTTP caching proxy, with an ATS disk cache read through
//! cyclone as a tier behind memory.

const std = @import("std");
const Io = std.Io;
const burrow = @import("burrow");

const usage =
    \\usage: burrow -cfg FILE [--access-log]
    \\
    \\An HTTP caching proxy (RFC 9111). FILE is the TOML config (see README.md);
    \\its "cyclone" section serves objects from an ATS disk cache, read-only.
    \\ATS must not be running on those spans.
    \\
;

fn fatal(comptime fmt: []const u8, args: anytype) noreturn {
    std.debug.print("burrow: " ++ fmt ++ "\n", args);
    std.process.exit(1);
}

pub fn main(init: std.process.Init) !void {
    const gpa = init.gpa;
    const io = init.io;
    const arena = init.arena.allocator();
    const args = try init.minimal.args.toSlice(arena);

    var cfg_path: ?[]const u8 = null;
    var access_log = false;
    var i: usize = 1;
    while (i < args.len) : (i += 1) {
        const a = args[i];
        if (std.mem.eql(u8, a, "-cfg") or std.mem.eql(u8, a, "--cfg")) {
            i += 1;
            if (i == args.len) fatal("-cfg needs a file", .{});
            cfg_path = args[i];
        } else if (std.mem.eql(u8, a, "--access-log")) {
            access_log = true;
        } else if (std.mem.eql(u8, a, "-h") or std.mem.eql(u8, a, "--help")) {
            std.debug.print("{s}", .{usage});
            return;
        } else {
            fatal("unknown argument '{s}'\n\n{s}", .{ a, usage });
        }
    }
    var cdiag: burrow.config.Diagnostic = .{};
    const cfg = burrow.config.load(arena, io, cfg_path orelse fatal("no -cfg given\n\n{s}", .{usage}), &cdiag) catch |err| switch (err) {
        error.InvalidConfig => fatal("config '{s}': {s}", .{ cfg_path.?, cdiag.message }),
        else => fatal("config '{s}': {s}", .{ cfg_path.?, @errorName(err) }),
    };
    if (cfg.https_port != 0 and cfg.cert_file.len != 0) std.debug.print("burrow: HTTPS is not supported yet; serving HTTP only\n", .{});

    var diag: burrow.remap.Diagnostic = .{};
    var rules = burrow.remap.load(gpa, arena, io, cfg.remap_rules_file, &diag) catch |err| switch (err) {
        error.InvalidRules => fatal("remap rules '{s}': {s}", .{ cfg.remap_rules_file, diag.message }),
        else => fatal("remap rules '{s}': {s}", .{ cfg.remap_rules_file, @errorName(err) }),
    };
    defer rules.deinit(gpa);

    // The default memory cache, and the cyclone tier behind the cache it
    // names.
    var caches: std.ArrayList(burrow.handler.NamedCache) = .empty;
    const default_mem = try arena.create(burrow.memcache.MemCache);
    default_mem.* = .init(gpa, io, cfg.cache_size_bytes);
    defer default_mem.deinit();
    try caches.append(arena, .{ .name = "", .mem = default_mem });

    var tier: burrow.cyclone_tier.Tier = undefined;
    var have_tier = false;
    defer if (have_tier) tier.deinit();
    var tier_mem: ?*burrow.memcache.MemCache = null;
    defer if (tier_mem) |m| m.deinit();
    if (cfg.cyclone) |cy| {
        tier.init(gpa, io, cy) catch |err| fatal("cyclone: {s}", .{@errorName(err)});
        have_tier = true;
        if (cy.name.len == 0) {
            caches.items[0].tier = &tier;
            caches.items[0].promote_max = cy.promote_max_bytes;
        } else {
            const m = try arena.create(burrow.memcache.MemCache);
            m.* = .init(gpa, io, cfg.file_mem_bytes);
            tier_mem = m;
            try caches.append(arena, .{ .name = cy.name, .mem = m, .tier = &tier, .promote_max = cy.promote_max_bytes });
        }
    }
    // An admission filter for each memory cache.
    const admit_opts: burrow.udi.Options = .{
        .slots = cfg.ram_admission_slots,
        .threshold = cfg.ram_admission_threshold,
        .window_s = cfg.ram_admission_window_s,
    };
    const tables = try arena.alloc(burrow.udi.Table, caches.items.len);
    var tables_made: usize = 0;
    defer for (tables[0..tables_made]) |*t| t.deinit(gpa);
    for (caches.items, tables) |*c, *t| {
        t.* = (try burrow.udi.Table.init(gpa, io, admit_opts)) orelse break;
        tables_made += 1;
        c.admission = t;
    }

    for (rules.rules) |r| {
        var found = false;
        for (caches.items) |c| found = found or std.mem.eql(u8, c.name, r.cache_name);
        if (!found) fatal("rule {s}: cache name '{s}' not found", .{ r.name, r.cache_name });
    }

    var client: std.http.Client = .{ .allocator = gpa, .io = io };
    client.connection_pool.free_size = cfg.parent_request_max_idle_connections;
    defer client.deinit();
    var pool: burrow.parent.Pool = .{ .client = &client, .gpa = gpa, .idle_timeout_ms = cfg.parent_request_idle_connection_timeout_ms };
    defer pool.deinit();

    var counters = try burrow.stats.Counters.init(arena, io, rules.rules);

    const throttlers = try arena.alloc(burrow.thread.Throttler, rules.rules.len);
    for (rules.rules, throttlers) |r, *t| t.* = .init(if (r.concurrent_rule_requests != 0) r.concurrent_rule_requests else cfg.concurrent_rule_requests);

    var handler: burrow.handler.Handler = .{
        .gpa = gpa,
        .io = io,
        .rules = &rules,
        .caches = caches.items,
        .getter = .init(gpa, io),
        .throttlers = throttlers,
        .pool = &pool,
        .request_cache_control = cfg.request_cache_control,
        .heuristic = .{
            .lm_factor = cfg.heuristic_lm_factor,
            .max = cfg.heuristic_max_s,
            .no_last_modified = cfg.heuristic_no_last_modified_s,
        },
        .connection_close = cfg.connection_close,
        .access_log = access_log,
        .parent_options = .{
            .connect_timeout_ms = cfg.parent_request_timeout_ms,
            .header_timeout_ms = cfg.parent_response_header_timeout_ms,
        },
        .stats_path = cfg.stats_path,
        .counters = &counters,
        .client_timeouts = .{
            .idle_ms = cfg.client_idle_timeout_ms,
            .header_ms = cfg.client_header_timeout_ms,
            .body_ms = cfg.client_body_timeout_ms,
            .write_ms = cfg.client_write_timeout_ms,
        },
    };
    defer handler.getter.deinit();
    defer handler.invalidated.deinit(gpa);

    const addr: Io.net.IpAddress = .{ .ip6 = .unspecified(cfg.port) };
    const listener = addr.listen(io, .{ .reuse_address = true }) catch |err| fatal("listening on port {d}: {s}", .{ cfg.port, @errorName(err) });
    std.debug.print("burrow: listening on port {d}, {d} remap rule(s){s}\n", .{ cfg.port, rules.rules.len, if (have_tier) ", cyclone tier on" else "" });

    var server: burrow.server.Server = .{
        .handler = &handler,
        .listener = listener,
        .max_connections = cfg.max_connections,
        .watchdog = .{ .io = io },
    };
    server.run(io) catch |err| fatal("cannot start the client timeout watchdog: {s}", .{@errorName(err)});
}
