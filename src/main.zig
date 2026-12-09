//! burrow: an HTTP caching proxy, with an ATS disk cache read through
//! cyclone as a tier behind memory.

const std = @import("std");
const Io = std.Io;
const burrow = @import("burrow");

const usage =
    \\usage: burrow -cfg FILE [--access-log]
    \\
    \\An HTTP caching proxy (RFC 9111). FILE is the ZON config (see README.md);
    \\its .cyclone field serves objects from an ATS disk cache, read-only.
    \\ATS must not be running on those spans.
    \\
    \\SIGHUP reloads FILE and the remap rules; SIGTERM or SIGINT lets requests
    \\in progress finish, then exits (a second one exits at once).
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
        error.InvalidConfig => if (cdiag.line != 0)
            fatal("config {s}:{d}:{d}: {s}", .{ cfg_path.?, cdiag.line, cdiag.column, cdiag.message })
        else
            fatal("config '{s}': {s}", .{ cfg_path.?, cdiag.message }),
        else => fatal("config '{s}': {s}", .{ cfg_path.?, @errorName(err) }),
    };

    // The default memory cache, and the cyclone tier behind the cache it
    // names. These are set up once: changing them takes a restart.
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
    const cache_names = try arena.alloc([]const u8, caches.items.len);
    for (caches.items, cache_names) |c, *n| n.* = c.name;

    var counters: burrow.stats.Counters = .init(gpa, io);
    defer counters.deinit();

    // The rules and the settings a reload can change.
    var ldiag: burrow.live.Live.Diagnostic = .{};
    const live = burrow.live.Live.load(gpa, io, cfg_path.?, cache_names, &counters, &ldiag) catch |err| switch (err) {
        error.OutOfMemory => return err,
        else => fatal("{s}", .{ldiag.message}),
    };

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

    var client: std.http.Client = .{ .allocator = gpa, .io = io };
    client.connection_pool.free_size = cfg.parent_request_max_idle_connections;
    defer client.deinit();
    var pool: burrow.parent.Pool = .{ .client = &client, .gpa = gpa, .idle_timeout_ms = cfg.parent_request_idle_connection_timeout_ms };
    defer pool.deinit();

    var handler: burrow.handler.Handler = .{
        .gpa = gpa,
        .io = io,
        .live = live,
        .caches = caches.items,
        .getter = .init(gpa, io),
        .pool = &pool,
        .access_log = access_log,
        .counters = &counters,
    };
    defer handler.live.release();
    defer handler.getter.deinit();
    defer handler.invalidated.deinit(gpa);

    burrow.signals.install();
    const addr: Io.net.IpAddress = .{ .ip6 = .unspecified(cfg.port) };
    const listener = addr.listen(io, .{ .reuse_address = true }) catch |err| fatal("listening on port {d}: {s}", .{ cfg.port, @errorName(err) });
    // HTTPS: with cert_file and key_file (checked by `Live.load`).
    var tls_listener: ?Io.net.Server = null;
    if (cfg.https_port != 0 and live.certs != null) {
        burrow.tls.init() catch fatal("cannot set up TLS", .{});
        const tls_addr: Io.net.IpAddress = .{ .ip6 = .unspecified(cfg.https_port) };
        tls_listener = tls_addr.listen(io, .{ .reuse_address = true }) catch |err| fatal("listening on port {d}: {s}", .{ cfg.https_port, @errorName(err) });
    }
    if (tls_listener != null) {
        std.debug.print("burrow: listening on port {d} and {d} (HTTPS), {d} remap rule(s){s}\n", .{ cfg.port, cfg.https_port, live.rules.rules.len, if (have_tier) ", cyclone tier on" else "" });
    } else {
        std.debug.print("burrow: listening on port {d}, {d} remap rule(s){s}\n", .{ cfg.port, live.rules.rules.len, if (have_tier) ", cyclone tier on" else "" });
    }

    var server: burrow.server.Server = .{
        .handler = &handler,
        .listener = listener,
        .tls_listener = tls_listener,
        .max_connections = cfg.max_connections,
        .watchdog = .{ .io = io },
    };
    // Parent bodies passed on as they arrive are read under its deadlines.
    handler.watchdog = &server.watchdog;
    server.start(io) catch |err| fatal("cannot start the client timeout watchdog: {s}", .{@errorName(err)});

    while (burrow.signals.stops() == 0) {
        io.sleep(.fromMilliseconds(100), .awake) catch break;
        if (burrow.signals.takeReload()) reload(&handler, io, cfg_path.?, &cfg, cache_names, &counters, tls_listener != null);
    }

    const timeout_ms = handler.live.cfg.shutdown_timeout_ms;
    std.debug.print("burrow: shutting down: {d} connection(s) open; waiting up to {d} ms for requests in progress\n", .{ server.activeConnections(), timeout_ms });
    const drained = server.drain(io, timeout_ms, burrow.signals.stopAgain);
    // Bodies still being read into memory, for no one now. Requests
    // still sending one end with it: a moment for them to close.
    handler.fills.cancel(io);
    if (drained != .clean) {
        const until = burrow.watchdog.nowMs(io) + 1000;
        while (server.activeConnections() != 0 and burrow.watchdog.nowMs(io) < until)
            io.sleep(.fromMilliseconds(20), .awake) catch break;
    }
    switch (drained) {
        .clean => std.debug.print("burrow: stopped\n", .{}),
        .timed_out, .aborted => |why| {
            if (server.activeConnections() == 0) {
                std.debug.print("burrow: stopped ({s})\n", .{if (why == .aborted) "second signal" else "timed out"});
            } else {
                std.debug.print("burrow: {s}; exiting with {d} request(s) still waiting on a parent\n", .{ if (why == .aborted) "second signal" else "shutdown timed out", server.activeConnections() });
                std.process.exit(1);
            }
        },
    }
}

/// SIGHUP: reads the config file and the remap rules again. If either is
/// invalid, the running ones stay. Settings that take a restart are named.
fn reload(h: *burrow.handler.Handler, io: Io, cfg_path: []const u8, running: *const burrow.config.Config, cache_names: []const []const u8, counters: *burrow.stats.Counters, serving_https: bool) void {
    var diag: burrow.live.Live.Diagnostic = .{};
    const new = burrow.live.Live.load(h.gpa, io, cfg_path, cache_names, counters, &diag) catch |err| {
        const why = if (err == error.OutOfMemory) "out of memory" else diag.message;
        std.debug.print("burrow: reload failed, keeping the running config: {s}\n", .{why});
        return;
    };
    if (serving_https and new.certs == null) {
        new.release();
        std.debug.print("burrow: reload failed, keeping the running config: HTTPS is being served, so cert_file and key_file are needed (a restart turns HTTPS off)\n", .{});
        return;
    }
    const Warn = struct {
        fn f(_: void, name: []const u8) void {
            std.debug.print("burrow: reload: '{s}' changed; restart to apply it\n", .{name});
        }
    };
    burrow.live.restartOnlyChanges(running, &new.cfg, {}, Warn.f);
    if (!serving_https and new.certs != null) std.debug.print("burrow: reload: cert_file and key_file set; restart to serve HTTPS\n", .{});
    const n = new.rules.rules.len;
    h.swap(new);
    std.debug.print("burrow: reloaded: {d} remap rule(s)\n", .{n});
}
