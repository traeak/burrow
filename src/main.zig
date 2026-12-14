//! burrow: an HTTP caching proxy, with a disk tier of its own behind
//! memory.

const std = @import("std");
const builtin = @import("builtin");
const Io = std.Io;
const burrow = @import("burrow");

const usage =
    \\usage: burrow -cfg FILE [-instance NAME] [-management-port PORT]
    \\       burrow cache -cfg FILE [-socket PATH] [-take-over]
    \\       burrow migrate -cfg FILE [-socket PATH]
    \\       burrow -format-disk PATH [SIZE] [-avg-object BYTES] [-cache NAME]
    \\                          [-set SET_ID] [-force]
    \\
    \\An HTTP caching proxy (RFC 9111). FILE is the ZON config (see README.md);
    \\its .disk field keeps objects on disk as well as in memory, in a store
    \\made with -format-disk (or several: .disk.paths, formatted with -set).
    \\.disks lists several disk tiers, each behind the cache its .name gives
    \\(remap's cache_name): say, NVMe for one cache and a RAM disk for another.
    \\
    \\-format-disk makes a store of SIZE bytes (K, M, G or T suffixes) at
    \\PATH: a file (created if missing) or a block device (the whole device
    \\if SIZE is left out). It refuses anything with data in its first MiB,
    \\or a store, unless -force; a device mounted or otherwise claimed; and
    \\anything but a regular file or a block device.
    \\-avg-object sizes the index (default 64K): the store holds at most
    \\SIZE / BYTES objects. -cache labels the store for the cache it serves
    \\(remap's cache_name; the default cache if not given), the one burrow
    \\puts it behind unless the config's .disk.name says otherwise (then it
    \\refuses to start). -set joins a set of stores (32 hex digits, as a
    \\format of the set printed); without it the store starts a new set.
    \\
    \\`burrow cache` is a cache process (docs/shared-cache.md): it opens the
    \\stores of FILE's .disk and serves them on .disk.socket, to burrows whose
    \\.disk.socket names it. With several disk tiers on cache processes, one
    \\serves one: -socket PATH picks the tier whose .socket is PATH.
    \\-take-over upgrades the cache process serving there: the new one is
    \\handed its stores, and the old one ends once its burrows have moved.
    \\
    \\-instance NAME names this burrow (docs/shared-cache.md): it answers the
    \\management API on a Unix socket as well, INSTANCE_DIR/NAME/manage.sock
    \\(.instance_dir, /run/burrow by default), and shares its client ports with
    \\the other instances (reuseport; PUT /steering splits new connections
    \\between them). -management-port overrides
    \\FILE's .management_port (0 for none), for a burrow whose instance is
    \\reached on its socket alone.
    \\
    \\`burrow migrate` moves new connections from one instance to another
    \\sharing its ports, for a migration only (docs/shared-cache.md): it takes
    \\commands on PATH (INSTANCE_DIR/migrate.sock by default) and finds the
    \\instances under FILE's .instance_dir.
    \\
    \\SIGHUP reloads FILE and the remap rules; SIGTERM or SIGINT lets requests
    \\in progress finish, then exits (a second one exits at once).
    \\
;

const IoUring = burrow.io_uring;

/// Connections the kernel queues for accept on the HTTP and HTTPS ports
/// (capped by net.core.somaxconn). std's default, 128, overflows when a
/// few thousand clients connect at once: the overflow's handshakes then
/// hang in retransmission for minutes.
const listen_backlog = 4096;

extern "c" fn mallopt(param: c_int, value: c_int) c_int;

/// glibc's malloc serves a block over its mmap threshold (128 KiB at
/// first) from a fresh mapping, and freeing one raises the threshold to its
/// size and the trim threshold to twice that, so the heap is given back and
/// faulted in again as objects of a few hundred KiB come and go: a 256 KiB
/// disk hit took 9-60 page faults and a quarter of its kernel time. Fixed
/// at glibc's own maximum (32 MiB, the default max_object_bytes) and twice
/// that, cached objects come from the heap and their freed space is kept.
/// GLIBC_TUNABLES with malloc settings leaves glibc's choice.
fn tuneMalloc(env: *const std.process.Environ.Map) void {
    if (comptime !(builtin.link_libc and builtin.target.isGnuLibC())) return;
    if (env.get("GLIBC_TUNABLES")) |t| if (std.mem.indexOf(u8, t, "glibc.malloc.") != null) return;
    const M_TRIM_THRESHOLD = -1;
    const M_MMAP_THRESHOLD = -3;
    _ = mallopt(M_MMAP_THRESHOLD, 32 << 20);
    _ = mallopt(M_TRIM_THRESHOLD, 64 << 20);
}

fn fatal(comptime fmt: []const u8, args: anytype) noreturn {
    std.debug.print("burrow: " ++ fmt ++ "\n", args);
    std.process.exit(1);
}

pub fn main(init: std.process.Init) !void {
    const gpa = init.gpa;
    tuneMalloc(init.environ_map);
    // burrow runs on io_uring fibers (src/io_uring.zig, a fork of std's
    // Io.Uring with TCP added), a few threads for all connections; or,
    // with BURROW_IO=threaded, on std's threads, one per connection. Where
    // io_uring is unavailable (an old kernel, kernel.io_uring_disabled, a
    // container's seccomp filter), on threads, unless BURROW_IO=uring asks
    // for it. One Io for everything: chosen before anything uses one.
    var uring: IoUring = undefined;
    const io_env = init.environ_map.get("BURROW_IO") orelse "";
    const want: enum { default, uring, threaded } = if (io_env.len == 0)
        .default
    else if (std.mem.eql(u8, io_env, "uring"))
        .uring
    else if (std.mem.eql(u8, io_env, "threaded"))
        .threaded
    else
        fatal("BURROW_IO={s}: uring or threaded", .{io_env});
    const use_uring = want != .threaded and if (uring.init(gpa, .{ .log2_ring_entries = 8 })) true else |err| switch (want) {
        .uring => fatal("io_uring: {s}", .{@errorName(err)}),
        else => no: {
            std.debug.print("burrow: io_uring unavailable ({s}): a thread per connection instead\n", .{@errorName(err)});
            break :no false;
        },
    };
    defer if (use_uring) uring.deinit();
    // Fibers started from here (the accept loops, the watchdog, the disk
    // tier's) go to the threads in turn, as connections do.
    if (use_uring) IoUring.placeChildrenInTurn();
    const io = if (use_uring) uring.io() else init.io;
    const arena = init.arena.allocator();
    const args = try init.minimal.args.toSlice(arena);

    if (args.len > 1 and std.mem.eql(u8, args[1], "-format-disk")) return formatDisk(io, args[2..]);
    if (args.len > 1 and std.mem.eql(u8, args[1], "cache")) return cacheMain(gpa, io, arena, args[2..]);
    if (args.len > 1 and std.mem.eql(u8, args[1], "migrate")) return migrateMain(gpa, io, arena, args[2..]);
    if (args.len > 1 and std.mem.eql(u8, args[1], "cache-rtt")) return cacheRttMain(gpa, io, args[2..]);

    var cfg_path: ?[]const u8 = null;
    var instance: ?[]const u8 = null;
    var port_override: ?u16 = null;
    var i: usize = 1;
    while (i < args.len) : (i += 1) {
        const a = args[i];
        if (std.mem.eql(u8, a, "-cfg") or std.mem.eql(u8, a, "--cfg")) {
            i += 1;
            if (i == args.len) fatal("-cfg needs a file", .{});
            cfg_path = args[i];
        } else if (std.mem.eql(u8, a, "-instance")) {
            i += 1;
            if (i == args.len) fatal("-instance needs a name", .{});
            if (!burrow.migrate.instanceNameOk(args[i])) fatal("-instance '{s}': a name is 1 to 64 letters, digits, '-', '_' or '.', and not '.' or '..'", .{args[i]});
            instance = args[i];
        } else if (std.mem.eql(u8, a, "-management-port")) {
            i += 1;
            if (i == args.len) fatal("-management-port needs a port", .{});
            port_override = std.fmt.parseInt(u16, args[i], 10) catch fatal("-management-port '{s}': not a port", .{args[i]});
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

    // An instance's management socket, before anything else is opened or
    // bound: a name another burrow answers as is refused first.
    const mport = port_override orelse cfg.management_port;
    var identity: burrow.management.Identity = .{
        .name = instance,
        .pid = std.os.linux.getpid(),
        .socket = if (instance) |name| try instanceSocket(arena, cfg.instance_dir, name) else null,
        .config_file = Io.Dir.cwd().realPathFileAlloc(io, cfg_path.?, arena) catch null,
    };
    const unix_listener: ?Io.net.Server = if (identity.socket) |path| burrow.listen.unix(io, path, 0o660) catch |err| switch (err) {
        error.SocketInUse => fatal("instance '{s}': another burrow answers on '{s}'", .{ instance.?, path }),
        error.NotASocket => fatal("instance '{s}': '{s}' is there and is not a socket", .{ instance.?, path }),
        else => fatal("instance '{s}': listening on '{s}': {s}", .{ instance.?, path, @errorName(err) }),
    } else null;

    // The default memory cache. The caches are set up once: changing them
    // takes a restart.
    var caches: std.ArrayList(burrow.handler.NamedCache) = .empty;
    const default_mem = try arena.create(burrow.memcache.MemCache);
    default_mem.* = .init(gpa, io, cfg.cache_size_bytes);
    defer default_mem.deinit();
    try caches.append(arena, .{ .name = "", .mem = default_mem });

    // The disk tiers, each behind the memory cache of its name (made here
    // if it is not the default): burrow's own stores, or a cache
    // process's.
    const disk_cfgs = burrow.config.diskTiers(&cfg) catch fatal("config: .disk and .disks both given; use one", .{});
    checkDiskTiers(disk_cfgs);
    var disk_tiers: std.ArrayList(burrow.disk_cache.DiskCache) = .empty;
    var disk_mems: std.ArrayList(*burrow.memcache.MemCache) = .empty;
    defer for (disk_mems.items) |m| m.deinit();
    // Stopped after the handler's fills (which keep objects) are done:
    // see the end of `main`. On error returns, at least the queue is
    // written and a checkpoint taken: for every tier opened, so this is
    // set up before the first opens.
    var disk_stopped = false;
    defer if (!disk_stopped) for (disk_tiers.items) |t| t.stop();
    for (disk_cfgs, 0..) |dc, di| {
        const where = try diskWhere(arena, disk_cfgs.len, di);
        const t: burrow.disk_cache.DiskCache, const name = if (dc.socket.len != 0) remote: {
            const cl = try burrow.cache_client.Client.start(gpa, io, .{
                .path = dc.socket,
                .name = dc.name,
                .connections = dc.connections,
                .queue_bytes = dc.queue_bytes,
                .max_body = @max(cfg.cache_size_bytes, cfg.file_mem_bytes),
            });
            // The cache it serves: the config's, or else the stores' label,
            // as the cache process says it (one tier only: with several,
            // `checkDiskTiers` wants the name).
            const name = dc.name orelse cl.awaitLabel(2000) orelse unknown: {
                std.debug.print("burrow: {s}: no answer yet from the cache process at '{s}': behind the default cache (give .name to choose)\n", .{ where, dc.socket });
                break :unknown "";
            };
            // The disk is behind this cache now: a cache process serving
            // stores labeled otherwise is refused.
            cl.pinLabel(name);
            std.debug.print("burrow: {s}: the cache process at '{s}' (cache '{s}'), {d} connection(s)\n", .{ where, dc.socket, name, dc.connections });
            break :remote .{ .{ .remote = cl }, try arena.dupe(u8, name) };
        } else local: {
            const opened = try openDiskSet(gpa, io, arena, cfg, dc, where, false);
            break :local .{ .{ .local = opened.set }, opened.name };
        };
        try disk_tiers.append(arena, t);
        const mem = for (caches.items) |*c| {
            if (std.mem.eql(u8, c.name, name)) {
                if (c.disk != null) {
                    for (disk_tiers.items) |x| x.stop();
                    disk_stopped = true;
                    fatal("{s}: a second disk tier for cache '{s}' (each cache has one; give .name to tell them apart)", .{ where, name });
                }
                c.disk = t;
                break c.mem;
            }
        } else new: {
            const m = try arena.create(burrow.memcache.MemCache);
            m.* = .init(gpa, io, cfg.file_mem_bytes);
            try disk_mems.append(arena, m);
            try caches.append(arena, .{ .name = name, .mem = m, .disk = t });
            break :new m;
        };
        // Other burrows' drops, through the cache process, take keys out
        // of the memory in front of it.
        if (t == .remote) {
            const p = try arena.create(burrow.cache_client.Peer);
            p.* = .{ .ctx = mem, .evict = burrow.memcache.MemCache.evictFn, .lost = burrow.memcache.MemCache.clearFn };
            t.remote.setPeer(p);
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
    // TLS both ways: to clients (below) and to https parents.
    burrow.tls.init() catch fatal("cannot set up TLS", .{});
    var tdiag: burrow.tls.Diagnostic = .{};
    const ca_file: ?[]const u8 = if (cfg.parent_ca_file.len != 0) cfg.parent_ca_file else null;
    var parent_tls = burrow.tls.Client.init(ca_file, &tdiag) catch fatal("TLS for parents: {s}", .{tdiag.message});
    defer parent_tls.deinit();
    var pool: burrow.parent.Pool = .{ .client = &client, .gpa = gpa, .idle_timeout_ms = cfg.parent_request_idle_connection_timeout_ms, .tls_client = &parent_tls };
    defer pool.deinit();

    var handler: burrow.handler.Handler = .{
        .gpa = gpa,
        .io = io,
        .live = live,
        .caches = caches.items,
        .getter = .init(gpa, io),
        .pool = &pool,
        .counters = &counters,
        .ids = .init(io),
        .process_id = burrow.access_log.uuid4(io),
    };
    defer handler.live.release();
    defer handler.getter.deinit();

    burrow.signals.install();
    const addr: Io.net.IpAddress = .{ .ip6 = .unspecified(cfg.port) };
    // An instance shares its client ports with the other instances of a
    // migration (reuseport); a burrow run alone holds them alone.
    const listenFn = if (instance != null) &burrow.listen.reusePort else &burrow.listen.exclusive;
    const listener = listenFn(addr, listen_backlog) catch |err| fatal("listening on port {d}: {s}", .{ cfg.port, @errorName(err) });
    // HTTPS: with cert_file and key_file (checked by `Live.load`).
    var tls_listener: ?Io.net.Server = null;
    if (cfg.https_port != 0 and live.certs != null) {
        const tls_addr: Io.net.IpAddress = .{ .ip6 = .unspecified(cfg.https_port) };
        tls_listener = listenFn(tls_addr, listen_backlog) catch |err| fatal("listening on port {d}: {s}", .{ cfg.https_port, @errorName(err) });
    }
    var steer: burrow.steering.Listeners = .{
        .fds = .{ listener.socket.handle, if (tls_listener) |l| l.socket.handle else -1 },
        .count = if (tls_listener != null) 2 else 1,
        .listened_ms = burrow.watchdog.nowMs(io),
    };
    if (tls_listener != null) {
        std.debug.print("burrow: listening on port {d} and {d} (HTTPS), {d} remap rule(s)\n", .{ cfg.port, cfg.https_port, live.rules.rules.len });
    } else {
        std.debug.print("burrow: listening on port {d}, {d} remap rule(s)\n", .{ cfg.port, live.rules.rules.len });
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
    // HTTP/2 connections to parents: writes bounded by it.
    pool.watchdog = &server.watchdog;
    // A shard of HTTP/2 parent connections for each io_uring thread; on
    // std's threads, as many, taken in turn.
    pool.h2_shard_count = burrow.parent.Pool.h2Shards(if (use_uring) uring.threadCount() else std.Thread.getCpuCount() catch 1);
    if (!use_uring) burrow.server.Server.startThreads(io, gpa, @min(cfg.start_threads, cfg.max_connections));
    server.start(io) catch |err| fatal("cannot start the client timeout watchdog: {s}", .{@errorName(err)});

    // Reloads (SIGHUP) and the management port's changes, one at a time.
    var ctl: burrow.control.Control = .{
        .gpa = gpa,
        .io = io,
        .handler = &handler,
        .cfg_path = cfg_path.?,
        .running = &cfg,
        .cache_names = cache_names,
        .counters = &counters,
        .serving_https = tls_listener != null,
    };
    // The management port, and with -instance the Unix socket answering
    // the same API (bound above). A burrow may have either, both, or neither.
    var retiring: burrow.retire.Retire = .{
        .io = io,
        .handler = &handler,
        .watchdog = &server.watchdog,
        .connections = &server.active,
    };
    // Config writes refused on both while `burrow migrate` is the front door.
    var front_door: burrow.management.FrontDoor = .{};
    defer front_door.clear(io);
    // The TCP port: this burrow's from the start, or handed to it later,
    // and handed to `burrow migrate` for a migration (PortControl).
    var tcp_port: burrow.management.TcpPort = .{
        .template = .{ .control = &ctl, .listener = undefined, .watchdog = &server.watchdog, .identity = &identity, .retire = &retiring, .front_door = &front_door },
        .port = &identity.port,
    };
    var port_control: burrow.management.PortControl = .{};
    if (mport != 0) {
        tcp_port.open(io, mport) catch |err|
            fatal("listening on 127.0.0.1:{d} (management_port): {s}", .{ mport, @errorName(err) });
        std.debug.print("burrow: management on 127.0.0.1:{d}\n", .{mport});
    }
    var management_unix: ?burrow.management.Management = null;
    if (unix_listener) |ml| {
        management_unix = .{ .control = &ctl, .listener = ml, .watchdog = &server.watchdog, .identity = &identity, .retire = &retiring, .steer = &steer, .front_door = &front_door, .on_socket = true, .port_control = &port_control };
        management_unix.?.start(io) catch |err| fatal("cannot start the management socket: {s}", .{@errorName(err)});
        std.debug.print("burrow: instance '{s}', management on '{s}'\n", .{ instance.?, identity.socket.? });
    }

    // A port to take back: `burrow migrate` died holding it, and this
    // instance is its heir. Tried for a second, as the port is free once
    // that process has exited.
    var reclaim_port: u16 = 0;
    var reclaim_until: i64 = 0;
    while (burrow.signals.stops() == 0) {
        port_control.wait(io, 50) catch break;
        if (burrow.signals.takeReload()) reload(&ctl);
        if (port_control.next(io)) |a| {
            const r = tcp_port.serveAsk(io, a);
            switch (r) {
                .ok => |p| if (a.kind == .release)
                    std.debug.print("burrow: management port 127.0.0.1:{d} handed to the front door\n", .{p})
                else
                    std.debug.print("burrow: management on 127.0.0.1:{d}\n", .{p}),
                .failed => {},
            }
            port_control.finish(io, a.seq, r);
        }
        if (front_door.takeOrphan(io)) |p| if (tcp_port.held() == 0) {
            reclaim_port = p;
            reclaim_until = burrow.watchdog.nowMs(io) + 1000;
        };
        if (reclaim_port != 0) {
            if (tcp_port.open(io, reclaim_port)) |_| {
                std.debug.print("burrow: the front door is gone; management on 127.0.0.1:{d} again\n", .{reclaim_port});
                reclaim_port = 0;
            } else |err| if (err != error.AddressInUse or burrow.watchdog.nowMs(io) >= reclaim_until) {
                std.debug.print("burrow: the front door is gone; cannot take 127.0.0.1:{d} back: {s}\n", .{ reclaim_port, @errorName(err) });
                reclaim_port = 0;
            }
        }
    }
    tcp_port.close(io);
    if (management_unix) |*m| {
        m.stop(io);
        Io.Dir.cwd().deleteFile(io, identity.socket.?) catch {};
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
    // With no request left, nothing uses the disk tier: what is queued is
    // written, and it is checkpointed. Requests still running make the exit
    // below a crash, which the next start recovers from.
    if (server.activeConnections() == 0) {
        for (disk_tiers.items) |t| t.stop();
        disk_stopped = true;
    }
    // An access log sent to a socket: what is queued is sent (for about a
    // second, at most two, each sink at once), sinks of earlier configs
    // included.
    if (server.activeConnections() == 0) {
        if (handler.live.access_log) |*s| s.close();
        burrow.access_log.socket.awaitWriters(3000);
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

/// `burrow migrate -cfg FILE [-socket PATH]` (`migrate.zig`): serves its
/// commands on PATH until SIGTERM or SIGINT.
fn migrateMain(gpa: std.mem.Allocator, io: Io, arena: std.mem.Allocator, args: []const []const u8) !void {
    var cfg_path: ?[]const u8 = null;
    var socket: ?[]const u8 = null;
    var i: usize = 0;
    while (i < args.len) : (i += 1) {
        if (std.mem.eql(u8, args[i], "-cfg") or std.mem.eql(u8, args[i], "--cfg")) {
            i += 1;
            if (i == args.len) fatal("-cfg needs a file", .{});
            cfg_path = args[i];
        } else if (std.mem.eql(u8, args[i], "-socket")) {
            i += 1;
            if (i == args.len) fatal("-socket needs a path", .{});
            socket = args[i];
        } else fatal("unknown argument '{s}'\n\n{s}", .{ args[i], usage });
    }
    const path = cfg_path orelse fatal("migrate: no -cfg given\n\n{s}", .{usage});
    var cdiag: burrow.config.Diagnostic = .{};
    const cfg = burrow.config.load(arena, io, path, &cdiag) catch |err| fatal("migrate: config '{s}': {s}", .{ path, if (err == error.InvalidConfig) cdiag.message else @errorName(err) });
    const sock = socket orelse try std.fs.path.join(arena, &.{ cfg.instance_dir, "migrate.sock" });
    var listener = burrow.listen.unix(io, sock, 0o660) catch |err| switch (err) {
        error.SocketInUse => fatal("migrate: another burrow migrate answers on '{s}'", .{sock}),
        error.NotASocket => fatal("migrate: '{s}' is there and is not a socket", .{sock}),
        else => fatal("migrate: listening on '{s}': {s}", .{ sock, @errorName(err) }),
    };
    var m: burrow.migrate.Migrate = .{ .gpa = gpa, .io = io, .dir = cfg.instance_dir };
    burrow.signals.install();
    var serving = try io.concurrent(burrow.migrate.Migrate.serve, .{ &m, &listener, &stopsAsked });
    // The front door of every instance, and the TCP management port
    // taken from the one holding it, while it runs.
    var tcp = m.takePort();
    var serving_tcp: ?Io.Future(void) = if (tcp) |*l| try io.concurrent(burrow.migrate.Migrate.serve, .{ &m, l, &stopsAsked }) else null;
    var registering = try io.concurrent(burrow.migrate.Migrate.register, .{&m});
    std.debug.print("burrow migrate: on '{s}', instances under '{s}'\n", .{ sock, cfg.instance_dir });
    while (burrow.signals.stops() == 0) io.sleep(.fromMilliseconds(100), .awake) catch break;
    // Wakes the accept.
    const ls: Io.net.Stream = .{ .socket = listener.socket };
    ls.shutdown(io, .both) catch {};
    serving.cancel(io);
    listener.deinit(io);
    Io.Dir.cwd().deleteFile(io, sock) catch {};
    m.cancel.store(true, .release);
    if (m.task) |*t| t.await(io);
    m.stopping.store(true, .release);
    registering.cancel(io);
    // The port closed last, right before it is handed on: the heir can
    // bind it then, and nothing listens only for that moment.
    if (tcp) |*l| {
        const ts: Io.net.Stream = .{ .socket = l.socket };
        ts.shutdown(io, .both) catch {};
        serving_tcp.?.cancel(io);
        l.deinit(io);
    }
    m.handBack();
    m.unregister();
    std.debug.print("burrow migrate: stopped\n", .{});
}

/// `burrow cache-rtt -socket PATH -phase fill|hit|miss [-n N] [-objects N]
/// [-size BYTES] [-inflight N] [-connections N]`: a bench of the round
/// trip to a cache process (`cache_rtt.zig`, tools/bench-cache-rtt.sh).
fn cacheRttMain(gpa: std.mem.Allocator, io: Io, args: []const []const u8) !void {
    var o: burrow.cache_rtt.Options = .{ .socket = "", .phase = .hit };
    var i: usize = 0;
    while (i < args.len) : (i += 1) {
        const a = args[i];
        if (i + 1 == args.len) fatal("cache-rtt: {s} needs a value", .{a});
        i += 1;
        const v = args[i];
        if (std.mem.eql(u8, a, "-socket")) {
            o.socket = v;
        } else if (std.mem.eql(u8, a, "-phase")) {
            o.phase = std.meta.stringToEnum(burrow.cache_rtt.Phase, v) orelse fatal("cache-rtt: -phase is fill, hit or miss", .{});
        } else {
            const n = std.fmt.parseInt(u32, v, 10) catch fatal("cache-rtt: {s} '{s}': not a number", .{ a, v });
            if (std.mem.eql(u8, a, "-n")) o.n = n else if (std.mem.eql(u8, a, "-objects")) o.objects = n else if (std.mem.eql(u8, a, "-size")) o.size = n else if (std.mem.eql(u8, a, "-inflight")) o.inflight = n else if (std.mem.eql(u8, a, "-connections")) o.connections = n else if (std.mem.eql(u8, a, "-index")) o.index = n != 0 else fatal("cache-rtt: unknown argument '{s}'", .{a});
        }
    }
    if (o.socket.len == 0) fatal("cache-rtt: no -socket given", .{});
    burrow.cache_rtt.run(gpa, io, o) catch |err| fatal("cache-rtt: {s}", .{@errorName(err)});
}

fn stopsAsked() bool {
    return burrow.signals.stops() != 0;
}

/// DIR/NAME/manage.sock, making DIR/NAME (mode 0750) if it is missing;
/// DIR itself must be there (the service manager's runtime directory).
fn instanceSocket(arena: std.mem.Allocator, dir: []const u8, name: []const u8) ![]const u8 {
    const sub = try std.fs.path.join(arena, &.{ dir, name });
    const path = try std.fs.path.join(arena, &.{ sub, "manage.sock" });
    if (path.len >= @typeInfo(@FieldType(std.posix.sockaddr.un, "path")).array.len)
        fatal("instance '{s}': the socket path '{s}' is too long for a Unix socket; set a shorter .instance_dir", .{ name, path });
    const z = try arena.dupeSentinel(u8, sub, 0);
    // The mode set after, as mkdir's is less the umask.
    if (std.c.mkdir(z, 0o750) == 0) {
        if (std.c.chmod(z, 0o750) != 0) fatal("instance '{s}': setting the mode of '{s}'", .{ name, sub });
    } else switch (std.posix.errno(-1)) {
        .EXIST => {},
        .NOENT => fatal("instance '{s}': .instance_dir '{s}' is missing", .{ name, dir }),
        else => |e| fatal("instance '{s}': making '{s}': {s}", .{ name, sub, @tagName(e) }),
    }
    return path;
}

/// `burrow cache -cfg FILE [-socket PATH]`: the cache process. Opens the
/// stores of one of the config's disk tiers (the one with a `.socket`, or
/// with `.socket` PATH when several have one: a cache process per tier)
/// and serves them on that socket until SIGTERM or SIGINT, then writes
/// what is queued and checkpoints them. With `-take-over`, the stores are
/// taken over from the cache process serving on the socket (it is
/// upgraded: docs/shared-cache.md, "Upgrading the cache process").
fn cacheMain(gpa: std.mem.Allocator, io: Io, arena: std.mem.Allocator, args: []const []const u8) !void {
    var cfg_path: ?[]const u8 = null;
    var want_socket: ?[]const u8 = null;
    var take_over = false;
    // For tests: a pause after the stores are handed over, before opening
    // them (the burrows held meanwhile).
    var pause_ms: u32 = 0;
    var i: usize = 0;
    while (i < args.len) : (i += 1) {
        if (std.mem.eql(u8, args[i], "-take-over")) {
            take_over = true;
        } else if (std.mem.eql(u8, args[i], "-test-take-over-pause")) {
            i += 1;
            if (i == args.len) fatal("-test-take-over-pause needs milliseconds", .{});
            pause_ms = std.fmt.parseInt(u32, args[i], 10) catch fatal("-test-take-over-pause: not a number of milliseconds", .{});
        } else if (std.mem.eql(u8, args[i], "-cfg") or std.mem.eql(u8, args[i], "--cfg")) {
            i += 1;
            if (i == args.len) fatal("-cfg needs a file", .{});
            cfg_path = args[i];
        } else if (std.mem.eql(u8, args[i], "-socket")) {
            i += 1;
            if (i == args.len) fatal("-socket needs a path", .{});
            want_socket = args[i];
        } else fatal("unknown argument '{s}'\n\n{s}", .{ args[i], usage });
    }
    const path = cfg_path orelse fatal("cache: no -cfg given\n\n{s}", .{usage});
    var cdiag: burrow.config.Diagnostic = .{};
    const cfg = burrow.config.load(arena, io, path, &cdiag) catch |err| switch (err) {
        error.InvalidConfig => if (cdiag.line != 0)
            fatal("config {s}:{d}:{d}: {s}", .{ path, cdiag.line, cdiag.column, cdiag.message })
        else
            fatal("config '{s}': {s}", .{ path, cdiag.message }),
        else => fatal("config '{s}': {s}", .{ path, @errorName(err) }),
    };
    const disk_cfgs = burrow.config.diskTiers(&cfg) catch fatal("cache: config: .disk and .disks both given; use one", .{});
    if (disk_cfgs.len == 0) fatal("cache: the config has no .disk", .{});
    checkDiskTiers(disk_cfgs);
    const di: usize = pick: {
        var found: ?usize = null;
        var n: usize = 0;
        for (disk_cfgs, 0..) |d, k| if (d.socket.len != 0) {
            n += 1;
            if (want_socket) |w| {
                if (std.mem.eql(u8, d.socket, w)) found = k;
            } else found = k;
        };
        if (want_socket) |w| break :pick found orelse fatal("cache: no disk tier of the config has .socket '{s}'", .{w});
        if (n == 0) fatal("cache: no disk tier of the config has a .socket to serve on", .{});
        if (n > 1) {
            std.debug.print("burrow cache: the config has {d} disk tiers with a socket; one cache process serves one: give -socket PATH, one of:\n", .{n});
            for (disk_cfgs) |d| if (d.socket.len != 0) std.debug.print("  {s}\n", .{d.socket});
            std.process.exit(1);
        }
        break :pick found.?;
    };
    const dc = disk_cfgs[di];
    const where = try diskWhere(arena, disk_cfgs.len, di);
    // Checked before anything else: the path a burrow connects to.
    _ = Io.net.UnixAddress.init(dc.socket) catch fatal("cache: .disk.socket '{s}' is too long", .{dc.socket});

    // Taking over: the stores' files from the cache process there, once
    // it has frozen them; until then, anything amiss ends this process,
    // which never writes them on its own.
    var handed: ?TakenOver = null;
    if (take_over) {
        handed = takeOverStores(gpa, io, arena, dc) catch |err| fatal("cache: -take-over: {s}", .{@errorName(err)});
        if (pause_ms != 0) try io.sleep(.fromMilliseconds(pause_ms), .awake);
    } else {
        // A socket left by a cache process that is gone is replaced; one
        // that answers is another cache process's. Anything else at the
        // path is not touched.
        burrow.listen.clearStaleUnix(io, dc.socket) catch |err| switch (err) {
            error.SocketInUse => fatal("cache: a cache process already answers on '{s}' (-take-over upgrades it)", .{dc.socket}),
            error.NotASocket => fatal("cache: '{s}' (.disk.socket) is there and is not a socket", .{dc.socket}),
            error.NameTooLong => unreachable, // UnixAddress.init took it above
        };
    }

    const opened = try openDiskSetWith(gpa, io, arena, cfg, dc, where, true, if (handed) |h| h.files else null);
    var stopped = false;
    defer if (!stopped) opened.set.stop();

    burrow.signals.install();
    // Taking over, a path of its own first, renamed over the socket's
    // once serving: a burrow connecting finds one process or the other.
    const listen_path = if (handed != null) try std.fmt.allocPrint(arena, "{s}.take-over", .{dc.socket}) else dc.socket;
    if (handed != null) Io.Dir.cwd().deleteFile(io, listen_path) catch {};
    const listen_addr = Io.net.UnixAddress.init(listen_path) catch fatal("cache: '{s}' is too long", .{listen_path});
    const listener = listen_addr.listen(io, .{}) catch |err| fatal("cache: listening on '{s}': {s}", .{ listen_path, @errorName(err) });
    var srv: burrow.cache_server.Server = .{
        .gpa = gpa,
        .io = io,
        .set = opened.set,
        .listener = listener,
        .label = opened.name,
        .limits = .{ .max_body = @max(cfg.cache_size_bytes, cfg.file_mem_bytes) },
        .adopt_limits_fd = if (handed) |h| h.limits_fd else null,
        .predecessor = handed != null,
    };
    srv.start() catch |err| fatal("cache: cannot start serving: {s}", .{@errorName(err)});
    if (handed) |*h| {
        Io.Dir.cwd().rename(listen_path, Io.Dir.cwd(), dc.socket, io) catch |err| fatal("cache: -take-over: renaming '{s}' over '{s}': {s}", .{ listen_path, dc.socket, @errorName(err) });
        h.say(io);
    }
    var watching: ?Io.Future(void) = if (handed) |*h| io.concurrent(TakenOver.watch, .{ h, io, &srv }) catch blk: {
        srv.predecessor_gone.set(io);
        break :blk null;
    } else null;
    defer if (watching) |*f| f.cancel(io);
    std.debug.print("burrow cache: serving cache '{s}' on '{s}'{s}\n", .{ opened.name, dc.socket, if (handed != null) " (taken over)" else "" });

    while (burrow.signals.stops() == 0 and srv.handover_end.load(.acquire) == .none) io.sleep(.fromMilliseconds(100), .awake) catch break;
    const end = srv.handover_end.load(.acquire);
    switch (end) {
        .none => std.debug.print("burrow cache: shutting down: {d} burrow(s) connected\n", .{srv.connections.load(.monotonic)}),
        .handed => std.debug.print("burrow cache: handed over; ending\n", .{}),
        .failed => std.debug.print("burrow cache: the hand-over failed after the stores froze; ending without writing\n", .{}),
    }
    srv.stop();
    // Handed over, the path is the successor's now.
    if (end == .none) Io.Dir.cwd().deleteFile(io, dc.socket) catch {};
    opened.set.stop();
    stopped = true;
    std.debug.print("burrow cache: stopped\n", .{});
    if (end == .failed) std.process.exit(1);
}

/// "disk" for a config's one disk tier, "disks[I]" for one of several:
/// how messages name it.
fn diskWhere(arena: std.mem.Allocator, n: usize, i: usize) ![]const u8 {
    return if (n == 1) "disk" else std.fmt.allocPrint(arena, "disks[{d}]", .{i});
}

/// Refuses (fatal) disk tiers that would collide: a store, a state file or
/// a socket named by two tiers, or two tiers given the same `.name`. With
/// several tiers, one on a cache process needs its `.name`: the label the
/// cache process would say may come too late, and the default cache would
/// get it meanwhile. (A cache name read from two stores' labels is caught
/// as the tiers open.)
fn checkDiskTiers(tiers: []const burrow.config.Disk) void {
    for (tiers, 0..) |*a, i| {
        if (tiers.len > 1 and a.socket.len != 0 and a.name == null)
            fatal("disks[{d}]: on a cache process ('{s}'), it needs its .name when there are several disk tiers", .{ i, a.socket });
        for (tiers[0..i], 0..) |*b, j| {
            if (a.name != null and b.name != null and std.mem.eql(u8, a.name.?, b.name.?))
                fatal("disks[{d}] and disks[{d}] are both for cache '{s}' (each cache has one disk tier)", .{ j, i, a.name.? });
            if (a.socket.len != 0 and std.mem.eql(u8, a.socket, b.socket))
                fatal("disks[{d}] and disks[{d}] both name the socket '{s}'", .{ j, i, a.socket });
            if (a.state.len != 0 and std.mem.eql(u8, a.state, b.state))
                fatal("disks[{d}] and disks[{d}] both name the state file '{s}'", .{ j, i, a.state });
            for (storePaths(a)) |p| for (storePaths(b)) |q| if (std.mem.eql(u8, p, q))
                fatal("disks[{d}] and disks[{d}] both name the store '{s}'", .{ j, i, p });
        }
    }
}

fn storePaths(d: *const burrow.config.Disk) []const []const u8 {
    if (d.paths.len != 0) return d.paths;
    if (d.path.len != 0) return (&d.path)[0..1];
    return &.{};
}

const OpenedSet = struct { set: *burrow.disk_set.DiskSet, name: []const u8 };

/// The stores a cache process handed over (`-take-over`): by `dc`'s
/// paths, and the limits' memfd; the connection, to say `serving` on.
const TakenOver = struct {
    files: []const ?Io.File,
    limits_fd: std.posix.fd_t,
    stream: Io.net.Stream,

    /// Tells the old process this one serves on the path (it then moves
    /// its burrows).
    fn say(t: *TakenOver, io: Io) void {
        var wbuf: [64]u8 = undefined;
        var w = t.stream.writer(io, &wbuf);
        burrow.cache_proto.writeHeader(&w.interface, .{ .len = 0, .kind = .serving, .id = 0 }) catch {};
        w.interface.flush() catch {};
    }

    /// Waits for the old process to say every burrow left it (`moved`),
    /// or to end, then lets drops be answered (`predecessor_gone`).
    fn watch(t: *TakenOver, io: Io, srv: *burrow.cache_server.Server) void {
        defer srv.predecessor_gone.set(io);
        defer t.stream.close(io);
        var rbuf: [256]u8 = undefined;
        var r = t.stream.reader(io, &rbuf);
        _ = burrow.cache_proto.readHeader(&r.interface, .{ .max_body = 1 << 20 }) catch return;
    }
};

/// Asks the cache process on `dc.socket` for its stores (`successor`), and
/// waits for them (`frozen`), which it sends once it has stopped writing.
fn takeOverStores(gpa: std.mem.Allocator, io: Io, arena: std.mem.Allocator, dc: burrow.config.Disk) !TakenOver {
    const proto = burrow.cache_proto;
    const paths = storePaths(&dc);
    // Our stores' ids, by path (empty: unreadable, not asked for).
    const ids = try arena.alloc([]const u8, paths.len);
    var asked: std.ArrayList([]const u8) = .empty;
    for (paths, ids) |p, *id| {
        const sb = burrow.disk.store.readSuperblock(io, Io.Dir.cwd(), p) catch {
            id.* = "";
            continue;
        };
        id.* = try std.fmt.allocPrint(arena, "{x}", .{&sb.store_id});
        try asked.append(arena, id.*);
    }
    const addr = try Io.net.UnixAddress.init(dc.socket);
    const stream = addr.connect(io) catch |err| {
        std.debug.print("burrow cache: -take-over: no cache process answers on '{s}': {s}\n", .{ dc.socket, @errorName(err) });
        return error.NoCacheProcess;
    };
    errdefer stream.close(io);
    var wbuf: [64 * 1024]u8 = undefined;
    var sw = stream.writer(io, &wbuf);
    const ask = try std.json.Stringify.valueAlloc(arena, proto.Successor{ .version = proto.successor_version, .store_ids = asked.items }, .{});
    try proto.writeHeader(&sw.interface, .{ .len = @intCast(ask.len), .kind = .successor, .id = 0 });
    try sw.interface.writeAll(ask);
    try sw.interface.flush();
    std.debug.print("burrow cache: -take-over: asked the cache process on '{s}' for its stores\n", .{dc.socket});

    var rbuf: [64 * 1024]u8 = undefined;
    var cbuf: [proto.control_space]u8 align(Io.net.cmsg_align) = undefined;
    var sr = stream.readerWithControl(io, &rbuf, &cbuf);
    const r = &sr.interface;
    const h = try proto.readHeader(r, .{ .max_body = 1 << 20 });
    if (h.kind == .err) {
        var left: u64 = h.len;
        const why = try proto.readString(r, gpa, &left, 4096);
        defer gpa.free(why);
        std.debug.print("burrow cache: -take-over: refused: {s}\n", .{why});
        return error.Refused;
    }
    if (h.kind != .frozen or h.len > 64 * 1024) return error.BadFrame;
    const json = try arena.alloc(u8, @intCast(h.len));
    try r.readSliceAll(json);
    var fds: [proto.max_stores + 1]std.posix.fd_t = undefined;
    const n = proto.takeRights(sr.controlSlice(), &fds);
    sr.clearControl();
    // From here the stores are this process's: the old one writes no more.
    const frozen = std.json.parseFromSliceLeaky(proto.Frozen, arena, json, .{ .ignore_unknown_fields = true }) catch return error.BadFrame;
    if (n != frozen.store_ids.len + 1) return error.BadFrame;
    const files = try arena.alloc(?Io.File, paths.len);
    @memset(files, null);
    for (frozen.store_ids, fds[1..n]) |fid, fd| {
        const at = for (ids, 0..) |id, k| {
            if (std.mem.eql(u8, id, fid)) break k;
        } else {
            _ = std.os.linux.close(fd);
            continue;
        };
        files[at] = .{ .handle = fd, .flags = .{ .nonblocking = false } };
    }
    std.debug.print("burrow cache: -take-over: {d} store(s) handed over\n", .{frozen.store_ids.len});
    return .{ .files = files, .limits_fd = fds[0], .stream = stream };
}

/// Opens the stores of `dc` (`.path` or `.paths`) as a set, saying what
/// each had; the cache name is the config's, or else the first readable
/// store's label. Fatal if they cannot serve.
fn openDiskSet(gpa: std.mem.Allocator, io: Io, arena: std.mem.Allocator, cfg: burrow.config.Config, dc: burrow.config.Disk, where: []const u8, wait_in_use: bool) !OpenedSet {
    return openDiskSetWith(gpa, io, arena, cfg, dc, where, wait_in_use, null);
}

/// As `openDiskSet`, over `files` (by path) if given: a cache process's,
/// handed over.
fn openDiskSetWith(gpa: std.mem.Allocator, io: Io, arena: std.mem.Allocator, cfg: burrow.config.Config, dc: burrow.config.Disk, where: []const u8, wait_in_use: bool, files: ?[]const ?Io.File) !OpenedSet {
    if (dc.paths.len != 0 and dc.path.len != 0) fatal("{s}: .path and .paths both given; use one", .{where});
    const paths: []const []const u8 = if (dc.paths.len != 0) dc.paths else if (dc.path.len != 0) &.{dc.path} else fatal("{s}: no .path or .paths", .{where});
    if (paths.len > 1 and dc.state.len == 0) fatal("{s}: .paths needs .state, the set's state file (on a disk that is not one of the stores')", .{where});
    // The cache it serves: the config's, or else the first readable
    // store's label (the others must have it too).
    const name = dc.name orelse label: {
        for (paths) |p| {
            const sb = burrow.disk.store.readSuperblock(io, Io.Dir.cwd(), p) catch continue;
            break :label try arena.dupe(u8, sb.label());
        }
        break :label "";
    };
    var why: []const u8 = "";
    const opts: burrow.disk_tier.Options = .{
        .queue_bytes = dc.queue_bytes,
        .checkpoint_interval_s = dc.checkpoint_interval_s,
        .rewrite_window_pct = @min(dc.rewrite_window_pct, 100),
        .verify_bodies = dc.verify_bodies,
        .max_body = @max(cfg.cache_size_bytes, cfg.file_mem_bytes),
        .cache_name = name,
        .cache_name_given = dc.name != null,
        .wait_in_use = wait_in_use,
    };
    const state: ?[]const u8 = if (dc.state.len != 0) dc.state else null;
    const t = (if (files) |fs|
        burrow.disk_set.DiskSet.openFiles(gpa, io, arena, paths, fs, state, opts, &why)
    else
        burrow.disk_set.DiskSet.open(gpa, io, arena, paths, state, opts, &why)) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => fatal("{s}", .{why}),
    };
    const rep = t.report;
    for (rep.members) |m| {
        if (m.failed) |e| {
            std.debug.print("burrow: disk '{s}': {s}; started without it\n", .{ m.path, e });
            continue;
        }
        const d = t.tiers[m.tier.?];
        const rec = d.store.recovery;
        std.debug.print("burrow: disk '{s}' (cache '{s}', set {x}): {d} object(s); checkpoint {d}, {d} record(s) replayed ({d} hole(s)), stopped: {s}", .{ m.path, d.store.sb.label(), &d.store.sb.set_id, d.store.count(), rec.gen, rec.replayed, rec.holes, @tagName(rec.stop) });
        if (m.emptied) std.debug.print("; emptied (missed a change of the set)", .{});
        if (m.dropped != 0) std.debug.print("; {d} entr(ies) dropped, now another store's", .{m.dropped});
        std.debug.print("\n", .{});
    }
    if (rep.state_lost) std.debug.print("burrow: disk set: the state file '{s}' is missing: every store emptied\n", .{dc.state});
    if (rep.changed) std.debug.print("burrow: disk set: {d} store(s), generation {d} (changed)\n", .{ t.tiers.len, rep.gen });
    return .{ .set = t, .name = name };
}

/// `burrow -format-disk PATH [SIZE] [-avg-object BYTES] [-cache NAME]
/// [-set SET_ID] [-force]`.
fn formatDisk(io: Io, args: []const []const u8) !void {
    var path: ?[]const u8 = null;
    var size: ?u64 = null;
    var opts: burrow.disk.store.FormatOptions = .{};
    var i: usize = 0;
    while (i < args.len) : (i += 1) {
        const a = args[i];
        if (std.mem.eql(u8, a, "-force")) {
            opts.force = true;
        } else if (std.mem.eql(u8, a, "-avg-object")) {
            i += 1;
            if (i == args.len) fatal("-avg-object needs a size", .{});
            opts.avg_object_bytes = parseSize(args[i]) orelse fatal("bad size '{s}'", .{args[i]});
        } else if (std.mem.eql(u8, a, "-cache")) {
            i += 1;
            if (i == args.len) fatal("-cache needs a name", .{});
            opts.label = args[i];
        } else if (std.mem.eql(u8, a, "-set")) {
            i += 1;
            if (i == args.len) fatal("-set needs a set id", .{});
            var set: burrow.disk.format.StoreId = undefined;
            const got = std.fmt.hexToBytes(&set, args[i]) catch fatal("bad set id '{s}': 32 hex digits", .{args[i]});
            if (got.len != set.len) fatal("bad set id '{s}': 32 hex digits", .{args[i]});
            opts.set_id = set;
        } else if (path == null) {
            path = a;
        } else if (size == null) {
            size = parseSize(a) orelse fatal("bad size '{s}'", .{a});
        } else fatal("unknown argument '{s}'\n\n{s}", .{ a, usage });
    }
    const p = path orelse fatal("-format-disk needs a path\n\n{s}", .{usage});
    const n = size orelse 0;
    const sb = burrow.disk.store.formatStore(io, Io.Dir.cwd(), p, n, opts) catch |err| switch (err) {
        error.NotEmpty => fatal("'{s}' is not empty (its first MiB holds data); -force formats it anyway", .{p}),
        error.AlreadyABurrowStore => fatal("'{s}' is a burrow store already; -force formats it again, emptying it", .{p}),
        error.InUse => fatal("'{s}' is in use (a running burrow?)", .{p}),
        error.NotAFile => fatal("'{s}' is neither a regular file nor a block device", .{p}),
        error.DeviceBusy => fatal("'{s}' is claimed by the system (mounted, or part of a RAID or LVM volume)", .{p}),
        error.DeviceTooSmall => fatal("'{s}' is smaller than {d} bytes", .{ p, n }),
        error.SizeNeeded => fatal("-format-disk needs a size for a file\n\n{s}", .{usage}),
        error.TooSmall => fatal("{d} bytes is too small for a store", .{n}),
        error.BadLabel => fatal("bad cache name '{s}': at most {d} bytes, no control characters", .{ opts.label, burrow.disk.format.max_label }),
        else => fatal("formatting '{s}': {s}", .{ p, @errorName(err) }),
    };
    std.debug.print("burrow: formatted '{s}': {d} bytes, up to {d} objects, cache '{s}', set {x}\n", .{ p, sb.size, sb.max_entries, sb.label(), &sb.set_id });
}

/// A byte count, with an optional K, M, G or T suffix (powers of 1024).
fn parseSize(text: []const u8) ?u64 {
    if (text.len == 0) return null;
    const shift: u6 = switch (std.ascii.toUpper(text[text.len - 1])) {
        'K' => 10,
        'M' => 20,
        'G' => 30,
        'T' => 40,
        else => 0,
    };
    const digits = if (shift == 0) text else text[0 .. text.len - 1];
    const n = std.fmt.parseInt(u64, digits, 10) catch return null;
    return std.math.shlExact(u64, n, shift) catch null;
}

test parseSize {
    try std.testing.expectEqual(@as(?u64, 4 << 30), parseSize("4G"));
    try std.testing.expectEqual(@as(?u64, 512), parseSize("512"));
    try std.testing.expectEqual(@as(?u64, null), parseSize("x"));
}

/// SIGHUP: reads the config file and the remap rules again. If either is
/// invalid, the running ones stay. Settings that take a restart are named.
fn reload(ctl: *burrow.control.Control) void {
    var a: std.heap.ArenaAllocator = .init(ctl.gpa);
    defer a.deinit();
    const o = ctl.reloadFiles(a.allocator());
    if (o.status != 200) {
        std.debug.print("burrow: reload failed, keeping the running config: {s}\n", .{o.message});
        return;
    }
    for (o.restart_required) |name| std.debug.print("burrow: reload: '{s}' changed; restart to apply it\n", .{name});
    std.debug.print("burrow: reloaded: {d} remap rule(s)\n", .{o.rules});
}
