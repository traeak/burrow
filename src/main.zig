//! burrow: an HTTP caching proxy, with a disk tier of its own behind
//! memory.

const std = @import("std");
const builtin = @import("builtin");
const Io = std.Io;
const burrow = @import("burrow");

const usage =
    \\usage: burrow -cfg FILE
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
    // For a successor (SIGUSR2): this binary's path as it is now, so a
    // binary replaced since is the one started.
    const self_path = burrow.handover.selfPath(io, arena, args[0], init.environ_map) catch "";

    if (args.len > 1 and std.mem.eql(u8, args[1], "-format-disk")) return formatDisk(io, args[2..]);

    var cfg_path: ?[]const u8 = null;
    var i: usize = 1;
    while (i < args.len) : (i += 1) {
        const a = args[i];
        if (std.mem.eql(u8, a, "-cfg") or std.mem.eql(u8, a, "--cfg")) {
            i += 1;
            if (i == args.len) fatal("-cfg needs a file", .{});
            cfg_path = args[i];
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

    // The default memory cache. The caches are set up once: changing them
    // takes a restart.
    var caches: std.ArrayList(burrow.handler.NamedCache) = .empty;
    const default_mem = try arena.create(burrow.memcache.MemCache);
    default_mem.* = .init(gpa, io, cfg.cache_size_bytes);
    defer default_mem.deinit();
    try caches.append(arena, .{ .name = "", .mem = default_mem });

    // The disk tiers, each behind the memory cache of its name (made here
    // if it is not the default). Each opens in the background while
    // burrow serves (`DiskSlot`): until then requests go to memory and
    // the parents.
    const disk_cfgs = burrow.config.diskTiers(&cfg) catch fatal("config: .disk and .disks both given; use one", .{});
    checkDiskTiers(disk_cfgs);
    var disk_slots: std.ArrayList(*burrow.disk_slot.DiskSlot) = .empty;
    var disk_mems: std.ArrayList(*burrow.memcache.MemCache) = .empty;
    defer for (disk_mems.items) |m| m.deinit();
    var disk_arenas: std.ArrayList(*std.heap.ArenaAllocator) = .empty;
    defer for (disk_arenas.items) |a| a.deinit();
    defer for (disk_slots.items) |sl| sl.deinit();
    var openers: Io.Group = .init;
    // Stopped after the handler's fills (which keep objects) are done:
    // see the end of `main`. On error returns, at least the queue is
    // written and a checkpoint taken, for every tier opened.
    var disk_stopped = false;
    defer if (!disk_stopped) {
        openers.await(io) catch {};
        for (disk_slots.items) |sl| if (sl.get()) |t| t.stop();
    };
    for (disk_cfgs, 0..) |*dc, di| {
        const where = try diskWhere(arena, disk_cfgs.len, di);
        const name = try diskCacheName(io, arena, dc, where);
        checkTier(io, arena, cfg, dc, where, name);
        const slot = try arena.create(burrow.disk_slot.DiskSlot);
        slot.* = .init(gpa, io);
        try disk_slots.append(arena, slot);
        for (caches.items) |*c| {
            if (std.mem.eql(u8, c.name, name)) {
                if (c.disk != null) fatal("{s}: a second disk tier for cache '{s}' (each cache has one; give .name to tell them apart)", .{ where, name });
                c.disk = slot;
                break;
            }
        } else {
            const m = try arena.create(burrow.memcache.MemCache);
            m.* = .init(gpa, io, cfg.file_mem_bytes);
            try disk_mems.append(arena, m);
            try caches.append(arena, .{ .name = name, .mem = m, .disk = slot });
        }
        // Its own arena: the set keeps what it allocates there, and the
        // open runs beside `main`.
        const da = try arena.create(std.heap.ArenaAllocator);
        da.* = .init(gpa);
        try disk_arenas.append(arena, da);
        try openers.concurrent(io, openTier, .{ gpa, io, da.allocator(), cfg, dc, where, name, slot });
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
    // Listening sockets passed in (systemd socket activation): used for
    // the ports they listen on; the others are bound here.
    var why_passed: []const u8 = "";
    var passed = burrow.listen.Passed.fromEnv(init.environ_map, &why_passed) catch fatal("{s}", .{why_passed});
    const addr: Io.net.IpAddress = .{ .ip6 = .unspecified(cfg.port) };
    const http_l = burrow.listen.listenOrTake(&passed, addr, listen_backlog) catch |err| fatal("listening on port {d}: {s}", .{ cfg.port, @errorName(err) });
    const listener = http_l.server;
    if (http_l.passed) std.debug.print("burrow: port {d}: the listening socket passed in\n", .{cfg.port});
    // HTTPS: with cert_file and key_file (checked by `Live.load`).
    var tls_listener: ?Io.net.Server = null;
    if (cfg.https_port != 0 and live.certs != null) {
        const tls_addr: Io.net.IpAddress = .{ .ip6 = .unspecified(cfg.https_port) };
        const l = burrow.listen.listenOrTake(&passed, tls_addr, listen_backlog) catch |err| fatal("listening on port {d}: {s}", .{ cfg.https_port, @errorName(err) });
        tls_listener = l.server;
        if (l.passed) std.debug.print("burrow: port {d}: the listening socket passed in\n", .{cfg.https_port});
    }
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
    // Started by a burrow handing over: once this one is set up, it sends
    // its invalidations here, then says to accept (src/handover.zig).
    var predecessor = burrow.handover.Predecessor.fromEnv(io, init.environ_map);
    var predecessor_future: ?Io.Future(void) = null;
    defer if (predecessor_future) |*f| f.cancel(io);
    if (predecessor) |*p| {
        predecessor_future = io.concurrent(burrow.handover.Predecessor.serve, .{ p, @as(*anyopaque, &handler), burrow.handler.Handler.dropFromPredecessor }) catch
            fatal("hand-over: cannot read the channel", .{});
        if (!p.sayReady(30_000)) fatal("hand-over: the burrow handing over did not say to accept", .{});
    }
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
    var management: ?burrow.management.Management = null;
    if (cfg.management_port != 0) {
        const ml = burrow.management.Management.listen(io, cfg.management_port, &passed) catch |err|
            fatal("listening on 127.0.0.1:{d} (management_port): {s}", .{ cfg.management_port, @errorName(err) });
        management = .{ .control = &ctl, .listener = ml, .watchdog = &server.watchdog };
        management.?.start(io) catch |err| fatal("cannot start the management port: {s}", .{@errorName(err)});
        std.debug.print("burrow: management on 127.0.0.1:{d}\n", .{cfg.management_port});
    }

    {
        var ports: [burrow.listen.Passed.max]u16 = undefined;
        for (passed.untaken(&ports)) |port| std.debug.print("burrow: a listening socket on port {d} was passed in, but no port of the config is {d}: not used\n", .{ port, port });
    }

    // The burrow handing over stops accepting once told this one does
    // (and tells systemd this one is the service's main process now).
    // Else, systemd is told burrow is ready.
    if (predecessor) |*p| {
        p.sayServing();
        std.debug.print("burrow: serving; the burrow handing over stops accepting\n", .{});
    } else burrow.sd_notify.notify(init.environ_map, "READY=1");

    var successor: burrow.handover.Successor = undefined;
    var handed = false;
    while (burrow.signals.stops() == 0) {
        io.sleep(.fromMilliseconds(100), .awake) catch break;
        if (burrow.signals.takeReload()) reload(&ctl);
        if (burrow.signals.takeHandOver()) handover: {
            // Its stores' keys changed meanwhile would be lost with it.
            for (disk_slots.items) |sl| if (sl.opening()) {
                std.debug.print("burrow: hand-over refused: a disk tier is still opening (send SIGUSR2 again once it is open)\n", .{});
                break :handover;
            };
            // Tests (the control of tools/check-handover.sh): invalidations
            // not sent.
            const forward = init.environ_map.get("BURROW_TEST_HANDOVER_NO_FORWARD") == null;
            if (handOver(&successor, io, arena, self_path, args, init.environ_map, listener, tls_listener, if (management) |*m| m.listener else null, forward)) {
                // A tier still opening gives up: the stores are the
                // successor's.
                tiers_given_up.store(true, .release);
                handed = true;
                break;
            }
        }
    }
    if (management) |*m| m.stop(io);

    if (handed) {
        // To systemd, the successor is the main process now (sd_notify(3)
        // MAINPID=). Sent while this one is the main process, the only
        // one `NotifyAccess=main` hears. Not yet tried under systemd.
        var mb: [64]u8 = undefined;
        burrow.sd_notify.notify(init.environ_map, std.fmt.bufPrint(&mb, "MAINPID={d}\nSTATUS=handed over to {d}", .{ successor.pid, successor.pid }) catch unreachable);
        std.debug.print("burrow: handed over to {d}: draining\n", .{successor.pid});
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
    if (handed) {
        burrow.handler.handing_over.store(null, .release);
        successor.finish();
    }
    // With no request left, nothing uses the disk tier: what is queued is
    // written, and it is checkpointed. Requests still running make the exit
    // below a crash, which the next start recovers from.
    if (server.activeConnections() == 0) {
        // A tier still opening: done first (one waiting for its stores
        // gives up, as `stops` is set).
        openers.await(io) catch {};
        for (disk_slots.items) |sl| if (sl.get()) |t| t.stop();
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

/// "disk" for a config's one disk tier, "disks[I]" for one of several:
/// how messages name it.
fn diskWhere(arena: std.mem.Allocator, n: usize, i: usize) ![]const u8 {
    return if (n == 1) "disk" else std.fmt.allocPrint(arena, "disks[{d}]", .{i});
}

/// Refuses (fatal) disk tiers that would collide: a store or a state file
/// named by two tiers, or two tiers given the same `.name`. (A cache name
/// read from two stores' labels is caught as the tiers open.)
fn checkDiskTiers(tiers: []const burrow.config.Disk) void {
    for (tiers, 0..) |*a, i| {
        for (tiers[0..i], 0..) |*b, j| {
            if (a.name != null and b.name != null and std.mem.eql(u8, a.name.?, b.name.?))
                fatal("disks[{d}] and disks[{d}] are both for cache '{s}' (each cache has one disk tier)", .{ j, i, a.name.? });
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

/// The cache a disk tier serves: the config's `.name`, or else the first
/// readable store's label (the others must have it too). Checks the
/// paths given.
fn diskCacheName(io: Io, arena: std.mem.Allocator, dc: *const burrow.config.Disk, where: []const u8) ![]const u8 {
    const paths = diskPaths(dc, where);
    if (dc.name) |n| return n;
    for (paths) |p| {
        const sb = burrow.disk.store.readSuperblock(io, Io.Dir.cwd(), p) catch continue;
        return try arena.dupe(u8, sb.label());
    }
    return "";
}

fn diskPaths(dc: *const burrow.config.Disk, where: []const u8) []const []const u8 {
    if (dc.paths.len != 0 and dc.path.len != 0) fatal("{s}: .path and .paths both given; use one", .{where});
    const paths: []const []const u8 = if (dc.paths.len != 0) dc.paths else if (dc.path.len != 0) (&dc.path)[0..1] else fatal("{s}: no .path or .paths", .{where});
    if (paths.len > 1 and dc.state.len == 0) fatal("{s}: .paths needs .state, the set's state file (on a disk that is not one of the stores')", .{where});
    return paths;
}

/// Set once this burrow hands over: a tier still opening gives up, so
/// that it never takes a store from under the successor.
var tiers_given_up: std.atomic.Value(bool) = .init(false);

/// Opens a disk tier in the background and makes it `slot`'s. A store
/// another process holds (a burrow handing over to this one, which lets
/// it go as it ends) is waited for: opening the set without it would
/// leave it out, and so move its keys and empty it when it comes back.
/// Gives up, the tier off, if burrow is told to stop or hands over
/// meanwhile.
fn openTier(gpa: std.mem.Allocator, io: Io, arena: std.mem.Allocator, cfg: burrow.config.Config, dc: *const burrow.config.Disk, where: []const u8, name: []const u8, slot: *burrow.disk_slot.DiskSlot) void {
    const t0 = Io.Clock.awake.now(io);
    var said = false;
    var said_stopping = false;
    var held_buf: [std.fs.max_path_bytes + 32]u8 = undefined;
    const set = while (true) {
        if (tiers_given_up.load(.acquire)) return slot.fail();
        if (burrow.signals.stops() != 0) {
            // Keys changed meanwhile must reach the stores, or the next
            // start serves what they hold of them: the open is waited
            // for (the burrow handing over lets them go as it ends), but
            // for a second stop.
            if (!slot.changedMeanwhile()) return slot.fail();
            if (burrow.signals.stopAgain()) {
                std.debug.print("burrow: {s}: stopped again: keys changed while the tier opened are not dropped from it; it may serve them at the next start\n", .{where});
                return slot.fail();
            }
            if (!said_stopping) std.debug.print("burrow: {s}: stopping: waiting for the tier to open, to drop the keys changed meanwhile (stop again not to)\n", .{where});
            said_stopping = true;
        }
        var why: []const u8 = "";
        // First a look at the locks, which costs nothing: the open
        // recovers each store before it gets to one in use, then throws
        // that away.
        const held = for (diskPaths(dc, where)) |p| {
            if (burrow.disk.store.lockHeld(io, Io.Dir.cwd(), p)) break p;
        } else null;
        if (held) |p| why = std.fmt.bufPrint(&held_buf, "disk '{s}': in use", .{p}) catch "disk: a store in use";
        break (if (held != null) error.InUse else burrow.disk_set.DiskSet.openOrInUse(gpa, io, arena, diskPaths(dc, where), diskState(dc), tierOptions(cfg, dc, name), false, &why)) catch |err| switch (err) {
            error.InUse => {
                if (!said) std.debug.print("burrow: {s} (by the burrow handing over?): serving without the tier until it is free\n", .{why});
                said = true;
                io.sleep(.fromMilliseconds(20), .awake) catch return slot.fail();
                continue;
            },
            // Checked before serving (`checkTier`): what fails now is
            // the stores themselves.
            else => fatal("{s}: {s}", .{ where, if (why.len != 0) why else @errorName(err) }),
        };
    };
    sayOpened(set, dc);
    switch (slot.publish(set)) {
        .published => {},
        .off => return set.stop(),
        .must_empty => {
            // Too much changed meanwhile to drop key by key: open again,
            // every store emptied (they are this burrow's now).
            set.stop();
            var why: []const u8 = "";
            const empty = burrow.disk_set.DiskSet.openOrInUse(gpa, io, arena, diskPaths(dc, where), diskState(dc), tierOptions(cfg, dc, name), true, &why) catch |err|
                fatal("{s}: emptying the tier: {s}", .{ where, if (why.len != 0) why else @errorName(err) });
            sayOpened(empty, dc);
            if (!slot.publishEmptied(empty)) return empty.stop();
        },
    }
    std.debug.print("burrow: {s}: open after {d} ms\n", .{ where, t0.durationTo(Io.Clock.awake.now(io)).toMilliseconds() });
}

/// What opening the tier checks that needs no store's lock (so before
/// serving, while a burrow handing over still has them): fatal if it
/// would refuse the open.
fn checkTier(io: Io, arena: std.mem.Allocator, cfg: burrow.config.Config, dc: *const burrow.config.Disk, where: []const u8, name: []const u8) void {
    var why: []const u8 = "";
    burrow.disk_set.DiskSet.check(io, arena, diskPaths(dc, where), diskState(dc), tierOptions(cfg, dc, name), &why) catch |err|
        fatal("{s}: {s}", .{ where, if (why.len != 0) why else @errorName(err) });
}

fn diskState(dc: *const burrow.config.Disk) ?[]const u8 {
    return if (dc.state.len != 0) dc.state else null;
}

fn tierOptions(cfg: burrow.config.Config, dc: *const burrow.config.Disk, name: []const u8) burrow.disk_tier.Options {
    return .{
        .queue_bytes = dc.queue_bytes,
        .checkpoint_interval_s = dc.checkpoint_interval_s,
        .rewrite_window_pct = @min(dc.rewrite_window_pct, 100),
        .verify_bodies = dc.verify_bodies,
        .max_body = @max(cfg.cache_size_bytes, cfg.file_mem_bytes),
        .cache_name = name,
        .cache_name_given = dc.name != null,
    };
}

/// Says what each store of a set just opened had.
fn sayOpened(t: *burrow.disk_set.DiskSet, dc: *const burrow.config.Disk) void {
    const rep = t.report;
    for (rep.members) |m| {
        if (m.failed) |e| {
            std.debug.print("burrow: disk '{s}': {s}; started without it\n", .{ m.path, e });
            continue;
        }
        const d = t.tiers[m.tier.?];
        const rec = d.store.recovery;
        std.debug.print("burrow: disk '{s}' (cache '{s}', set {x}): {d} object(s); checkpoint {d}, {d} record(s) replayed, stopped: {s}", .{ m.path, d.store.sb.label(), &d.store.sb.set_id, d.store.count(), rec.gen, rec.replayed, @tagName(rec.stop) });
        if (m.emptied) std.debug.print("; emptied (missed a change of the set)", .{});
        if (m.dropped != 0) std.debug.print("; {d} entr(ies) dropped, now another store's", .{m.dropped});
        std.debug.print("\n", .{});
    }
    if (rep.state_lost) std.debug.print("burrow: disk set: the state file '{s}' is missing: every store emptied\n", .{dc.state});
    if (rep.changed) std.debug.print("burrow: disk set: {d} store(s), generation {d} (changed)\n", .{ t.tiers.len, rep.gen });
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

/// Starts a successor and waits for it to serve (SIGUSR2): true once it
/// does, and this burrow should stop accepting and drain. Else it is
/// killed, and this burrow goes on.
fn handOver(succ: *burrow.handover.Successor, io: Io, arena: std.mem.Allocator, self_path: [:0]const u8, args: []const [:0]const u8, env: *const std.process.Environ.Map, listener: Io.net.Server, tls_listener: ?Io.net.Server, management: ?Io.net.Server, forward: bool) bool {
    if (self_path.len == 0) {
        std.debug.print("burrow: hand-over: this binary's path is unknown\n", .{});
        return false;
    }
    var fds: [3]std.os.linux.fd_t = undefined;
    var n: usize = 0;
    fds[n] = listener.socket.handle;
    n += 1;
    if (tls_listener) |l| {
        fds[n] = l.socket.handle;
        n += 1;
    }
    if (management) |l| {
        fds[n] = l.socket.handle;
        n += 1;
    }
    std.debug.print("burrow: hand-over: starting {s}\n", .{self_path});
    succ.start(io, arena, self_path, args, env, fds[0..n]) catch |err| {
        std.debug.print("burrow: hand-over: cannot start the successor: {s}\n", .{@errorName(err)});
        return false;
    };
    // Set up, it is sent every invalidation from now on, before it can
    // cache anything; then told to accept.
    if (succ.awaitReady(30_000)) {
        if (forward) burrow.handler.handing_over.store(succ, .release);
        if (succ.sayGo() and succ.awaitServing(30_000)) return true;
    }
    burrow.handler.handing_over.store(null, .release);
    std.debug.print("burrow: hand-over: the successor ({d}) did not serve; it is stopped, and this burrow goes on\n", .{succ.pid});
    succ.kill();
    return false;
}
