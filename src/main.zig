//! burrow: an HTTP caching proxy, with a disk tier of its own behind
//! memory.

const std = @import("std");
const builtin = @import("builtin");
const Io = std.Io;
const burrow = @import("burrow");
const cast = @import("cast").cast;

/// std's own messages, as burrow's.
pub const std_options: std.Options = .{ .logFn = burrow.storm.logFn };

const usage =
    \\usage: burrow -cfg FILE
    \\       burrow -check -cfg FILE
    \\       burrow -format-disk PATH [SIZE] [-avg-object BYTES] [-cache NAME]
    \\                          [-set SET_ID] [-force]
    \\       burrow -sign-url KEY_FILE [-key N] [-for SECONDS | -expires TIME]
    \\                          [-client IP] [-parts BITS] [-md5] [-in-path] URL...
    \\       burrow -new-url-keys
    \\       burrow -sign-cat KEY_FILE -alg es256|ps256|hs256 [-kid ID] [-iss ISS]
    \\                          [-for SECONDS | -expires TIME] [-host HOST]
    \\                          [-path PREFIX] [more: docs/cat.md]
    \\       burrow -sign-dpop KEY_FILE -url URL [-method METHOD] [-token TOKEN]
    \\                          [-at TIME]
    \\       burrow -dpop-jkt KEY_FILE
    \\       burrow -sign-revalidate KEY_FILE -alg es256|ps256 -regex REGEX
    \\                          -for SECONDS | -expires TIME [-at TIME] [-json]
    \\
++ burrow.ctl.usage ++
    \\
    \\An HTTP caching proxy (RFC 9111). FILE is the ZON config (see docs/configuration.md);
    \\its .disk field keeps objects on disk as well as in memory, in a store
    \\made with -format-disk (or several: .disk.paths, formatted with -set).
    \\.disks lists several disk tiers, each behind the cache its .name gives
    \\(remap's cache_name): say, NVMe for one cache and a RAM disk for another.
    \\
    \\-check reads FILE and all it names as a start would (the rules,
    \\certificates, plugins and stores' labels), says what is wrong, and
    \\exits: 0 if burrow would start. It writes nothing and takes no port, so
    \\it can run beside a burrow that serves. Run it as the user burrow runs
    \\as, in the same directory: what may be read depends on both.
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
    \\-sign-url prints each URL signed with a key of KEY_FILE, the file a
    \\rule's url_sig names (docs/url-sig.md): with key N (0), good for
    \\SECONDS (300) or until TIME (seconds since 1970), for any client or
    \\the one at IP. BITS (1) are which parts are signed, a 0 or 1 for the
    \\host and each path segment, the last standing for the rest. -in-path
    \\puts the signature in the path, for players that drop the query.
    \\-new-url-keys prints such a file, with 16 new keys.
    \\
    \\-sign-cat prints a Common Access Token (docs/cat.md) signed with the
    \\private key in KEY_FILE (in PEM; for hs256, the secret in base64), good
    \\for SECONDS (300) or until TIME, and only for what the options say.
    \\
    \\-sign-dpop prints a DPoP proof (RFC 9449) of one request, signed with
    \\a client's private key; -dpop-jkt prints that key's thumbprint, which
    \\`-sign-cat -jkt` binds a token to.
    \\
    \\-sign-revalidate prints a revalidation rule (docs/revalidate.md) signed
    \\with the private key in KEY_FILE, for the file a rule's revalidate
    \\names: stored responses whose URL REGEX matches (after remapping, or
    \\the client's, as that file's url_type says), as old as TIME (now), are validated before they are served, until the rule
    \\expires.
    \\
    \\-ctl asks the burrow running on this machine, through its management
    \\port (docs/management.md): FILE's, or PORT, or else 9900. status is one
    \\screen of how it does, or a line of rates every SECONDS; parents is
    \\each parent's state; stats the whole report. reload reads the files
    \\again, as SIGHUP does, and says what came of it. leave on has clients
    \\leave (connection_close), and writes that to the config file. blocks
    \\lists the addresses the abuse shield blocks, and unblock lets one, or
    \\-all, back. lookup says whether URL is cached, where, and how old it
    \\is, for a request with those headers; purge drops it from the cache.
    \\-json answers in JSON.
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

const fatal = burrow.cli.fatal;

/// Names every BURROW_TEST_ variable set: many turn a protection off, as
/// the controls of burrow's own checks need, and one left set would do so
/// unseen.
fn warnOfTestSwitches(env: *const std.process.Environ.Map) void {
    for (env.keys()) |name| if (std.mem.startsWith(u8, name, "BURROW_TEST_"))
        std.debug.print("burrow: warning: {s} is set: it is for burrow's own checks, and may turn a protection off; unset it to serve\n", .{name});
}

/// Descriptors burrow has open besides connections: stores, listeners,
/// rings, logs, the management port's connections, and some to spare.
const own_descriptors = 64;

/// The descriptors burrow may have open: as many as the hard limit allows,
/// which the soft one, often 1024, is raised to.
fn raiseDescriptorLimit() !u64 {
    const lim = try std.posix.getrlimit(.NOFILE);
    if (lim.max <= lim.cur or test_keep_limit) return lim.cur;
    std.posix.setrlimit(.NOFILE, .{ .cur = lim.max, .max = lim.max }) catch return lim.cur;
    return lim.max;
}

/// Raises the descriptor limit, and warns of one that `max_connections`
/// clients, each with a connection to a parent, would still run into.
fn allowDescriptors(max_connections: u32) void {
    const limit = raiseDescriptorLimit() catch return;
    const need = 2 * cast(u64, max_connections) + own_descriptors;
    if (need <= limit) return;
    std.debug.print("burrow: warning: it may open {d} files and connections (max_connections = {d}, as many to parents, and {d} of its own) but its limit is {d}, past which connections fail; raise the hard limit (systemd's LimitNOFILE, or ulimit -n as root) or lower max_connections\n", .{ need, max_connections, own_descriptors, limit });
}

pub fn main(init: std.process.Init) !void {
    const gpa = init.gpa;
    tuneMalloc(init.environ_map);
    const arena = init.arena.allocator();
    const args = try init.minimal.args.toSlice(arena);
    // Before io_uring is set up, which it has no use for.
    if (1 < args.len and std.mem.eql(u8, args[1], "-ctl")) return burrow.ctl.run(gpa, arena, init.io, args[2..]);
    // Before any store opens (`tierOptions`).
    test_no_remanifest = init.environ_map.get("BURROW_TEST_NO_REMANIFEST") != null;
    test_ignore_mark = init.environ_map.get("BURROW_TEST_IGNORE_MARK") != null;
    test_blocks_with_head = init.environ_map.get("BURROW_TEST_BLOCKS_WITH_HEAD") != null;
    test_no_slice_rewrite = init.environ_map.get("BURROW_TEST_NO_SLICE_REWRITE") != null;
    test_no_stream_cancel = init.environ_map.get("BURROW_TEST_NO_STREAM_CANCEL") != null;
    test_keep_limit = init.environ_map.get("BURROW_TEST_KEEP_LIMIT") != null;
    // Before the rules are read: their hosts too.
    burrow.watchdog.test_idle_from_write = init.environ_map.get("BURROW_TEST_IDLE_FROM_WRITE") != null;
    burrow.handover.test_fork = init.environ_map.get("BURROW_TEST_HANDOVER_FORK") != null;
    burrow.target.test_host_case = init.environ_map.get("BURROW_TEST_HOST_CASE") != null;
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
    if (builtin.os.tag != .linux and want == .uring)
        fatal("BURROW_IO=uring is only supported on Linux; use threaded on macOS", .{});
    const use_uring = builtin.os.tag == .linux and want != .threaded and if (uring.init(gpa, .{ .log2_ring_entries = 8 })) true else |err| switch (want) {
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
    threads_io = init.io;
    // For a successor (SIGUSR2): this binary's path as it is now, so a
    // binary replaced since is the one started.
    const self_path = burrow.handover.selfPath(io, arena, args[0], init.environ_map) catch "";

    if (args.len > 1 and std.mem.eql(u8, args[1], "-format-disk")) return formatDisk(io, args[2..]);

    if (1 < args.len and std.mem.eql(u8, args[1], "-sign-url")) return burrow.url_sig.commands.signUrls(arena, io, args[2..]);
    if (1 < args.len and std.mem.eql(u8, args[1], "-new-url-keys")) return burrow.url_sig.commands.newUrlKeys(arena, io);
    if (1 < args.len and std.mem.eql(u8, args[1], "-sign-cat")) return burrow.cat.commands.signCat(arena, io, args[2..]);
    if (1 < args.len and std.mem.eql(u8, args[1], "-sign-dpop")) return burrow.cat.commands.signDpop(arena, io, args[2..]);
    if (1 < args.len and std.mem.eql(u8, args[1], "-dpop-jkt")) return burrow.cat.commands.dpopJkt(arena, io, args[2..]);

    if (1 < args.len and std.mem.eql(u8, args[1], "-sign-revalidate")) return burrow.revalidate.commands.signRule(arena, io, args[2..]);

    var cfg_path: ?[]const u8 = null;
    // Everything up to the ports as a start does it, but nothing written.
    var check_only = false;
    var i: usize = 1;
    while (i < args.len) : (i += 1) {
        const a = args[i];
        if (std.mem.eql(u8, a, "-cfg") or std.mem.eql(u8, a, "--cfg")) {
            i += 1;
            if (i == args.len) fatal("-cfg needs a file", .{});
            cfg_path = args[i];
        } else if (std.mem.eql(u8, a, "-check") or std.mem.eql(u8, a, "--check")) {
            check_only = true;
        } else if (std.mem.eql(u8, a, "-h") or std.mem.eql(u8, a, "--help")) {
            std.debug.print("{s}", .{usage});
            return;
        } else {
            fatal("unknown argument '{s}'\n\n{s}", .{ a, usage });
        }
    }
    warnOfTestSwitches(init.environ_map);
    var cdiag: burrow.config.Diagnostic = .{};
    const cfg = burrow.config.load(arena, io, cfg_path orelse fatal("no -cfg given\n\n{s}", .{usage}), &cdiag) catch |err| switch (err) {
        error.InvalidConfig => if (cdiag.line != 0)
            fatal("config {s}:{d}:{d}: {s}", .{ cfg_path.?, cdiag.line, cdiag.column, cdiag.message })
        else
            fatal("config '{s}': {s}", .{ cfg_path.?, cdiag.message }),
        else => fatal("config '{s}': {s}", .{ cfg_path.?, @errorName(err) }),
    };

    if (cfg.parent_response_header_bytes < 1024 or burrow.parent.max_head < cfg.parent_response_header_bytes)
        fatal("config: parent_response_header_bytes is {d}; give 1024 to {d}", .{ cfg.parent_response_header_bytes, burrow.parent.max_head });

    allowDescriptors(cfg.max_connections);

    // The default memory cache. The caches are set up once: changing them
    // takes a restart.
    var caches: std.ArrayList(burrow.handler.NamedCache) = .empty;
    const default_mem = try arena.create(burrow.memcache.MemCache);
    default_mem.* = memCache(gpa, io, &cfg, cfg.cache_size_bytes, "cache_size_bytes");
    defer default_mem.deinit();
    try caches.append(arena, .{ .name = "", .mem = default_mem });

    // The disk tiers, each behind the memory cache of its name (made here
    // if it is not the default). Each opens in the background while
    // burrow serves (`DiskSlot`): until then requests go to memory and
    // the parents.
    const disk_cfgs = burrow.config.diskTiers(&cfg) catch fatal("config: .disk and .disks both given; use one", .{});
    checkDiskTiers(disk_cfgs);
    // Stores a burrow handing over passed (docs/fast-restart.md, step 4):
    // opened from what it passed once it froze them. Those the config
    // does not name are closed (it holds them until it ends).
    var passed_stores_v = burrow.handover.PassedStores.fromEnv(arena, init.environ_map) catch |err|
        fatal("hand-over: the stores passed: {s}", .{@errorName(err)});
    if (passed_stores_v) |*ps| {
        ps.closeOthers(disk_cfgs, configNamesStore);
        passed_stores = ps;
    }
    var disk_slots: std.ArrayList(*burrow.disk_slot.DiskSlot) = .empty;
    var disk_mems: std.ArrayList(*burrow.memcache.MemCache) = .empty;
    defer for (disk_mems.items) |m| m.deinit();
    var disk_arenas: std.ArrayList(*std.heap.ArenaAllocator) = .empty;
    defer for (disk_arenas.items) |a| a.deinit();
    defer for (disk_slots.items) |sl| sl.deinit();
    var openers: Io.Group = .init;
    var tiers: std.ArrayList(Tier) = .empty;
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
        // Tests (tools/check-handover.sh): the keys noted in memory alone.
        if (!check_only and init.environ_map.get("BURROW_TEST_NO_NOTED_FILE") == null) loadNoted(io, arena, dc, where, slot);
        try disk_slots.append(arena, slot);
        for (caches.items) |*c| {
            if (std.mem.eql(u8, c.name, name)) {
                if (c.disk != null) fatal("{s}: a second disk tier for cache '{s}' (each cache has one; give .name to tell them apart)", .{ where, name });
                c.disk = slot;
                break;
            }
        } else {
            const m = try arena.create(burrow.memcache.MemCache);
            m.* = memCache(gpa, io, &cfg, cfg.file_mem_bytes, "file_mem_bytes");
            try disk_mems.append(arena, m);
            try caches.append(arena, .{ .name = name, .mem = m, .disk = slot });
        }
        if (check_only) continue;
        // Its own arena: the set keeps what it allocates there, and the
        // open runs beside `main`.
        const da = try arena.create(std.heap.ArenaAllocator);
        da.* = .init(gpa);
        try disk_arenas.append(arena, da);
        try tiers.append(arena, .{ .cfg = cfg, .dc = dc, .where = where, .name = name, .slot = slot });
        try openers.concurrent(io, openTier, .{ gpa, io, da.allocator(), cfg, dc, where, name, slot, passed_stores, false });
    }

    const cache_names = try arena.alloc([]const u8, caches.items.len);
    for (caches.items, cache_names) |c, *n| n.* = c.name;
    var disk_caches: std.ArrayList([]const u8) = .empty;
    for (caches.items) |c| if (c.disk != null) try disk_caches.append(arena, c.name);

    var counters: burrow.stats.Counters = .init(gpa, io);
    defer counters.deinit();

    // The rules and the settings a reload can change.
    var ldiag: burrow.live.Live.Diagnostic = .{};
    const live = burrow.live.Live.loadFrom(gpa, io, .{ .cfg_path = cfg_path.?, .disk_caches = disk_caches.items }, cache_names, &counters, &ldiag) catch |err| switch (err) {
        error.OutOfMemory => return err,
        else => fatal("{s}", .{ldiag.message}),
    };
    live.logWarnings();

    const https_port = if (live.certs != null) cfg.https_port else 0;
    if (cfg.port != 0 and cfg.port == https_port) fatal("config: port and https_port are both {d}", .{cfg.port});
    if (cfg.management_port != 0 and (cfg.management_port == cfg.port or cfg.management_port == https_port))
        fatal("config: management_port is {d}, as is {s}", .{ cfg.management_port, if (cfg.management_port == cfg.port) "port" else "https_port" });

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
    // Only here: std frees a connection by the size this has then.
    client.read_buffer_size = cfg.parent_response_header_bytes;
    defer client.deinit();
    // TLS both ways: to clients (below) and to https parents.
    burrow.tls.init() catch fatal("cannot set up TLS", .{});

    if (check_only) {
        defer live.release();
        return burrow.cli.output(io, try std.fmt.allocPrint(arena, "burrow: config '{s}' is good: {d} remap rule(s), {d} rules file(s), {d} disk tier(s), HTTPS {s}\n", .{
            cfg_path.?, live.rules.rules.len, live.rule_files.len, disk_cfgs.len, if (https_port != 0) "on" else "off",
        }));
    }
    burrow.storm.burst.store(cfg.log_burst, .monotonic);
    var pool: burrow.parent.Pool = .{ .client = &client, .gpa = gpa, .idle_timeout_ms = cfg.parent_request_idle_connection_timeout_ms, .max_response_head = cfg.parent_response_header_bytes };
    pool.setTls(&live.parent_tls);
    pool.h2_options.max_header_list_size = cfg.parent_response_header_bytes;
    pool.h2_control_frames.store(cfg.http2_control_frames_per_second, .monotonic);
    defer pool.deinit();

    var handler: burrow.handler.Handler = .{
        .gpa = gpa,
        .io = io,
        .live = live,
        .caches = caches.items,
        .getter = .init(gpa, io),
        .cat_used = .{ .limit = cfg.cat_replay_tokens },
        .pool = &pool,
        .counters = &counters,
        .ids = .init(io),
        .via = .init(io),
        .process_id = burrow.access_log.uuid4(io),
    };
    defer handler.live.release();
    defer handler.getter.deinit();
    defer handler.cat_used.deinit(gpa);
    // Half the CPUs at most compress; none started until a response is.
    var encoders: burrow.compress.Encoders = .{ .io = init.io, .gpa = gpa, .limit = @max(1, (std.Thread.getCpuCount() catch 2) / 2) };
    defer encoders.deinit();
    // Benchmarks: compressing on the threads that serve, to compare.
    if (init.environ_map.get("BURROW_TEST_COMPRESS_INLINE") == null) handler.encoders = &encoders;
    defer handler.revalidate_rules.deinit(gpa);

    burrow.signals.install();
    // Listening sockets passed in (systemd socket activation): used for
    // the ports they listen on; the others are bound here.
    var why_passed: []const u8 = "";
    // Tests (the control of tools/check-disk.sh's streamed revalidation).
    burrow.handler.test_drop_after_stream = init.environ_map.get("BURROW_TEST_STREAM_DROP_AFTER") != null;
    // Tests (the control of tools/check-purge.sh).
    burrow.handler.test_purge_drops_only = init.environ_map.get("BURROW_TEST_PURGE_DROPS_ONLY") != null;
    burrow.server.test_no_idle_goaway = init.environ_map.get("BURROW_TEST_NO_IDLE_GOAWAY") != null;
    burrow.management.test_accept_once = init.environ_map.get("BURROW_TEST_ACCEPT_ONCE") != null;
    burrow.control.test_log_early = init.environ_map.get("BURROW_TEST_LOG_EARLY") != null;
    burrow.doc.test_any_depth = init.environ_map.get("BURROW_TEST_ANY_DEPTH") != null;
    burrow.rfc.test_no_salvage = init.environ_map.get("BURROW_TEST_NO_SALVAGE") != null;
    burrow.http.test_pairwise = init.environ_map.get("BURROW_TEST_PAIRWISE") != null;
    burrow.max_forwards.test_ignore = init.environ_map.get("BURROW_TEST_IGNORE_MAX_FORWARDS") != null;
    burrow.via.test_none = init.environ_map.get("BURROW_TEST_NO_VIA") != null;
    burrow.handler.test_connection_late = init.environ_map.get("BURROW_TEST_CONNECTION_LATE") != null;
    burrow.server.test_any_repeats = init.environ_map.get("BURROW_TEST_HPACK_REPEATS") != null;
    burrow.chunked.test_std = init.environ_map.get("BURROW_TEST_STD_CHUNKS") != null;
    if (init.environ_map.get("BURROW_TEST_ANY_READING")) |v| {
        burrow.target.test_any_reading = true;
        burrow.target.test_any_claimed = std.mem.eql(u8, v, "tokens");
    }
    burrow.exchange.test_std_expect = init.environ_map.get("BURROW_TEST_STD_EXPECT") != null;
    burrow.handler.test_body_first = init.environ_map.get("BURROW_TEST_BODY_FIRST") != null;
    burrow.handler.test_cache_with_body = init.environ_map.get("BURROW_TEST_CACHE_WITH_BODY") != null;
    burrow.handler.test_share_all_502 = init.environ_map.get("BURROW_TEST_SHARE_ALL_502") != null;
    burrow.health.test_all_try = init.environ_map.get("BURROW_TEST_DOWN_ALL_TRY") != null;
    burrow.health.test_no_last_resort = init.environ_map.get("BURROW_TEST_DOWN_NO_LAST_RESORT") != null;
    burrow.parent.test_nagle = init.environ_map.get("BURROW_TEST_NAGLE") != null;
    burrow.cacheobj.test_count_body = init.environ_map.get("BURROW_TEST_COUNT_BODY") != null;
    burrow.handler.test_lax_head = init.environ_map.get("BURROW_TEST_LAX_HEAD") != null;
    burrow.handler.test_always_collapse = init.environ_map.get("BURROW_TEST_ALWAYS_COLLAPSE") != null;
    burrow.handler.test_range_unchecked = init.environ_map.get("BURROW_TEST_RANGE_UNCHECKED") != null;
    burrow.handler.test_no_first_read = init.environ_map.get("BURROW_TEST_NO_FIRST_READ") != null;
    burrow.handler.test_slice_small = init.environ_map.get("BURROW_TEST_SLICE_SMALL") != null;
    burrow.handler.test_freshen_unsliced = init.environ_map.get("BURROW_TEST_FRESHEN_UNSLICED") != null;
    burrow.handler.test_refetch_whole = init.environ_map.get("BURROW_TEST_REFETCH_WHOLE") != null;
    burrow.handler.test_run_any_validator = init.environ_map.get("BURROW_TEST_RUN_ANY_VALIDATOR") != null;
    burrow.handler.test_no_resume = init.environ_map.get("BURROW_TEST_NO_RESUME") != null;
    burrow.handler.test_resume_any_validator = init.environ_map.get("BURROW_TEST_RESUME_ANY_VALIDATOR") != null;
    burrow.handler.test_slice_give_up = init.environ_map.get("BURROW_TEST_SLICE_GIVE_UP") != null;
    burrow.handler.test_head_first = init.environ_map.get("BURROW_TEST_HEAD_FIRST") != null;
    burrow.handler.test_no_range_reval = init.environ_map.get("BURROW_TEST_NO_RANGE_REVAL") != null;
    burrow.handler.test_keep_slice_id = init.environ_map.get("BURROW_TEST_KEEP_SLICE_ID") != null;
    burrow.handler.test_no_run_freshen = init.environ_map.get("BURROW_TEST_NO_RUN_FRESHEN") != null;
    burrow.handler.test_stale_unchecked = init.environ_map.get("BURROW_TEST_STALE_UNCHECKED") != null;
    burrow.handler.test_no_range_slice = init.environ_map.get("BURROW_TEST_NO_RANGE_SLICE") != null;
    burrow.handler.test_compress_raw_accept = init.environ_map.get("BURROW_TEST_COMPRESS_RAW_ACCEPT") != null;
    burrow.handler.test_compress_no_vary = init.environ_map.get("BURROW_TEST_COMPRESS_NO_VARY") != null;
    burrow.handler.test_compress_ranges = init.environ_map.get("BURROW_TEST_COMPRESS_RANGES") != null;
    burrow.handler.test_compress_encoded = init.environ_map.get("BURROW_TEST_COMPRESS_ENCODED") != null;
    burrow.handler.test_failed_run_drops = init.environ_map.get("BURROW_TEST_FAILED_RUN_DROPS") != null;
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
    // Not before the ports are had: a second start must leave no file.
    live.openLog(cfg_path.?, &counters, &ldiag) catch fatal("{s}", .{ldiag.message});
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
    // Told when the stores passed are frozen; with no channel, never: so
    // at once (whoever passed them is not writing them).
    if (passed_stores) |ps| if (predecessor) |*p| {
        p.stores = ps;
    } else ps.frozen.set(io);
    if (predecessor) |*p| {
        predecessor_future = io.concurrent(burrow.handover.Predecessor.serve, .{ p, @as(*anyopaque, &handler), burrow.handler.Handler.dropFromPredecessor }) catch
            fatal("hand-over: cannot read the channel", .{});
        testPause(io, init.environ_map, "ready");
        if (!p.sayReady(30_000)) fatal("hand-over: the burrow handing over did not say to accept", .{});
    }
    server.start(io) catch |err| fatal("cannot start the client timeout watchdog: {s}", .{@errorName(err)});

    // Asks parents how they are, where rules have a `health_check`; ends
    // before what it uses does.
    var checker: burrow.checks.Checker = .{ .handler = &handler };
    var checking = io.concurrent(burrow.checks.Checker.run, .{&checker}) catch fatal("cannot start the parents' health checks", .{});
    defer checking.cancel(io);

    // Reloads (SIGHUP) and the management port's changes, one at a time.
    var ctl: burrow.control.Control = .{
        .gpa = gpa,
        .io = io,
        .handler = &handler,
        .cfg_path = cfg_path.?,
        .running = &cfg,
        .cache_names = cache_names,
        .disk_caches = disk_caches.items,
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
        testPause(io, init.environ_map, "serving");
        p.sayServing();
        std.debug.print("burrow: serving; the burrow handing over stops accepting\n", .{});
    } else burrow.sd_notify.notify(init.environ_map, "READY=1");

    // Serves until told to stop, or handed over; then drains. If the
    // successor dies meanwhile, this burrow takes over again, and so on.
    var successor: *burrow.handover.Successor = undefined;
    var handed = false;
    // The sets handed over and taken back: frozen, opened again as new
    // ones, and read by the requests of before. Stopped at the end.
    var retired: std.ArrayList(*burrow.disk_set.DiskSet) = .empty;
    // Tests (tools/check-handover.sh), negative controls: no take-over; one
    // that keeps what memory held.
    const take_over = init.environ_map.get("BURROW_TEST_NO_TAKE_OVER") == null;
    const keep_memory = init.environ_map.get("BURROW_TEST_TAKE_OVER_KEEP_MEMORY") != null;
    const drained = while (true) {
        handed = false;
        while (burrow.signals.stops() == 0) {
            io.sleep(.fromMilliseconds(100), .awake) catch break;
            if (burrow.signals.takeReload()) reload(&ctl);
            if (burrow.signals.takeHandOver()) handover: {
                // Its stores' keys changed meanwhile would be lost with it.
                for (disk_slots.items) |sl| if (sl.opening()) {
                    std.debug.print("burrow: hand-over refused: a disk tier is still opening (send SIGUSR2 again once it is open)\n", .{});
                    break :handover;
                };
                // The burrow that handed over to this one still reads the
                // stores, behind this one's write limits: a successor's would
                // be in a page it does not see.
                if (predecessor) |*p| if (!p.ended.load(.acquire)) {
                    std.debug.print("burrow: hand-over refused: the burrow that handed over to this one is still draining (send SIGUSR2 again once it has ended)\n", .{});
                    break :handover;
                };
                // After a take-over, the same of this burrow's own: what came
                // before it still reads the stores it had frozen.
                if (server.priorConnections() != 0) {
                    std.debug.print("burrow: hand-over refused: {d} connection(s) from before this burrow took over again are still open (send SIGUSR2 again once they have ended)\n", .{server.priorConnections()});
                    break :handover;
                }
                // Tests (the control of tools/check-handover.sh): invalidations
                // not sent.
                const forward = init.environ_map.get("BURROW_TEST_HANDOVER_NO_FORWARD") == null;
                // Tests: no store passed (the successor waits for them, as
                // when they cannot be).
                const pass: []const *burrow.disk_slot.DiskSlot = if (init.environ_map.get("BURROW_TEST_HANDOVER_NO_STORES") == null) disk_slots.items else &.{};
                // Tests: the stores passed without their tables (the successor
                // loads a checkpoint, as before docs/index-size.md, step 6).
                const pass_tables = init.environ_map.get("BURROW_TEST_HANDOVER_NO_TABLE") == null;
                successor = try arena.create(burrow.handover.Successor);
                if (handOver(successor, io, arena, self_path, args, init.environ_map, listener, tls_listener, if (management) |*m| m.listener else null, pass, forward, pass_tables)) {
                    // A tier still opening gives up: the stores are the
                    // successor's.
                    tiers_given_up.store(true, .release);
                    handed = true;
                    break;
                }
            }
        }
        if (!handed) if (predecessor) |*p| p.sayStopping();
        if (management) |*m| m.stop(io);

        if (handed) {
            // To systemd, the successor is the main process now (sd_notify(3)
            // MAINPID=). Sent while this one is the main process, the only
            // one `NotifyAccess=main` hears. (A burrow taking over
            // again is not: conf/systemd has `NotifyAccess=all`.)
            var mb: [64]u8 = undefined;
            burrow.sd_notify.notify(init.environ_map, std.fmt.bufPrint(&mb, "MAINPID={d}\nSTATUS=handed over to {d}", .{ successor.pid, successor.pid }) catch unreachable);
            std.debug.print("burrow: handed over to {d}: draining\n", .{successor.pid});
        }
        // The stores frozen and the successor told, beside the drain: what
        // this burrow still reads of them is checked against the successor's
        // writes.
        // Tests (tools/check-handover.sh): the freeze delayed, so that the
        // successor's tier waits.
        const freeze_delay_ms = std.fmt.parseInt(u32, init.environ_map.get("BURROW_TEST_FREEZE_DELAY_MS") orelse "0", 10) catch 0;
        var freezer: ?Io.Future(void) = null;
        if (handed) freezer = io.concurrent(freezeStores, .{ io, disk_slots.items, successor, freeze_delay_ms }) catch blk: {
            freezeStores(io, disk_slots.items, successor, freeze_delay_ms);
            break :blk null;
        };
        const timeout_ms = handler.live.cfg.shutdown_timeout_ms;
        std.debug.print("burrow: shutting down: {d} connection(s) open; waiting up to {d} ms for requests in progress\n", .{ server.activeConnections(), timeout_ms });
        const watched = if (handed and take_over) successor else null;
        var how = server.drain(io, timeout_ms, burrow.signals.stopAgain, watched);
        // No request left, the freeze may still run: it is waited for, the
        // successor watched to its end.
        if (how == .clean) {
            if (freezer) |*f| f.await(io);
            freezer = null;
            if (burrow.server.Server.toTakeOver(watched)) how = .successor_died;
        }
        if (how != .successor_died) {
            // Bodies still being read into memory, for no one now. Requests
            // still sending one end with it: a moment for them to close.
            handler.fills.cancel(io);
            if (how != .clean) {
                const until = burrow.watchdog.nowMs(io) + 1000;
                while (server.activeConnections() != 0 and burrow.watchdog.nowMs(io) < until)
                    io.sleep(.fromMilliseconds(20), .awake) catch break;
            }
            if (!handed) break how;
            if (freezer) |*f| f.await(io);
            burrow.handler.handing_over.store(null, .release);
            if (successor.died()) {
                // Too late to take over from: what it did not drop is
                // noted, for the next start.
                successor.kill();
                for (disk_slots.items) |sl| if (sl.reopen()) |set| try retired.append(arena, set);
            } else successor.finish();
            server.closeListeners(io);
            break how;
        }

        // The successor died. Its connections waited in the listening
        // sockets, open here all along.
        std.debug.print("burrow: hand-over: the successor ({d}) died: this burrow takes over again\n", .{successor.pid});
        successor.kill();
        tiers_given_up.store(false, .release);
        // Keys changed from here on are noted, then dropped from the
        // stores as they open again; with them those the successor noted,
        // and those it did not confirm. In this order
        // (`NamedCache.elsewhere`): the tiers, then no successor.
        const sets = try arena.alloc(?*burrow.disk_set.DiskSet, tiers.items.len);
        for (tiers.items, sets) |t, *set| {
            set.* = t.slot.reopen();
            if (set.*) |x| try retired.append(arena, x);
        }
        // The successor did not say what it invalidated or fetched anew:
        // what memory holds may be older (RFC 9111 §4.4).
        if (!keep_memory) for (caches.items) |c| c.mem.clear();
        burrow.handler.handing_over.store(null, .release);
        const gen = try arena.create(burrow.server.Generation);
        gen.* = .{};
        server.acceptAgain(io, gen) catch |err| fatal("cannot accept again: {s}", .{@errorName(err)});
        if (management) |*m| m.start(io) catch |err| std.debug.print("burrow: cannot start the management port again: {s}\n", .{@errorName(err)});
        var mb: [64]u8 = undefined;
        const pid = std.c.getpid();
        burrow.sd_notify.notify(init.environ_map, std.fmt.bufPrint(&mb, "MAINPID={d}\nSTATUS=took over again from {d}", .{ pid, successor.pid }) catch unreachable);
        // The stores, one writer at a time: the successor is gone, and the
        // sets it was passed are frozen before they are opened anew.
        if (freezer) |*f| f.await(io);
        for (tiers.items, sets) |*t, set| if (set) |old| {
            const da = try arena.create(std.heap.ArenaAllocator);
            da.* = .init(gpa);
            try disk_arenas.append(arena, da);
            reopenTier(gpa, io, da.allocator(), &openers, t, old) catch |err|
                std.debug.print("burrow: {s}: cannot open it again ({s}): serving without the tier until burrow is restarted\n", .{ t.where, @errorName(err) });
        };
    };
    if (management) |*m| m.listener.deinit(io);
    // With no request left, nothing uses the disk tier: what is queued is
    // written, and it is checkpointed. Requests still running make the exit
    // below a crash, which the next start recovers from.
    if (server.activeConnections() == 0) {
        // A tier still opening: done first (one waiting for its stores
        // gives up, as `stops` is set).
        openers.await(io) catch {};
        for (retired.items) |set| set.stop();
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
    burrow.storm.flush(true);
    switch (drained) {
        .successor_died => unreachable, // taken over from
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
/// A memory cache of `max_bytes` (the config key `what`), split by size
/// as the config asks (`ram_small_object_bytes`); refused if the split
/// leaves objects of some sizes no part to fit in.
fn memCache(gpa: std.mem.Allocator, io: Io, cfg: *const burrow.config.Config, max_bytes: u64, what: []const u8) burrow.memcache.MemCache {
    const below = cfg.ram_small_object_bytes;
    const pct = cfg.ram_small_share_pct;
    if (below != 0) {
        if (pct < 1 or 99 < pct)
            fatal("config: ram_small_share_pct is {d}; give 1 to 99 (or ram_small_object_bytes = 0 for one list)", .{pct});
        const part = burrow.memcache.MemCache.smallPart(max_bytes, pct);
        if (part < below)
            fatal("config: ram_small_object_bytes is {d}, more than the small objects' part of {s} ({d} bytes at {d}%): objects of some sizes would fit in neither part", .{ below, what, part, pct });
    }
    return .initSplit(gpa, io, max_bytes, below, pct);
}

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

/// A disk tier: its part of the config, and what it was opened with.
const Tier = struct {
    cfg: burrow.config.Config,
    dc: *const burrow.config.Disk,
    where: []const u8,
    name: []const u8,
    slot: *burrow.disk_slot.DiskSlot,
};

/// Set once this burrow hands over: a tier still opening gives up, so
/// that it never takes a store from under the successor.
var tiers_given_up: std.atomic.Value(bool) = .init(false);

/// The stores a burrow handing over to this one passed, if any.
var passed_stores: ?*burrow.handover.PassedStores = null;

fn configNamesStore(cfgs: []const burrow.config.Disk, path: []const u8) bool {
    for (cfgs) |*dc| for (storePaths(dc)) |p| if (std.mem.eql(u8, p, path)) return true;
    return false;
}

/// Gives `slot` its file of keys changed while the tier opens
/// (`DiskSlot.load`): the state file's name and ".noted", or, with no
/// state file, the store's. A block device has no file beside it.
fn loadNoted(io: Io, arena: std.mem.Allocator, dc: *const burrow.config.Disk, where: []const u8, slot: *burrow.disk_slot.DiskSlot) void {
    const paths = diskPaths(dc, where);
    const beside = diskState(dc) orelse blk: {
        const st = Io.Dir.cwd().statFile(io, paths[0], .{}) catch return;
        if (st.kind == .file) break :blk paths[0];
        std.debug.print("burrow: {s}: no .state: if burrow is killed while the tier opens, it may serve older copies of what changed meanwhile at the next start\n", .{where});
        return;
    };
    const set_id = for (paths) |p| {
        break (burrow.disk.store.readSuperblock(io, Io.Dir.cwd(), p) catch continue).set_id;
    } else return;
    slot.load(std.fmt.allocPrint(arena, "{s}.noted", .{beside}) catch return, set_id);
}

/// Opens a disk tier in the background and makes it `slot`'s. A store
/// another process holds (a burrow handing over to this one, which lets
/// it go as it ends) is waited for: opening the set without it would
/// leave it out, and so move its keys and empty it when it comes back.
/// Gives up, the tier off, if burrow is told to stop or hands over
/// meanwhile. `ps`: the stores passed, opened from what it has of them.
/// `again`: this burrow takes over again (`reopenTier`), and goes on
/// without the tier where a start would fail.
fn openTier(gpa: std.mem.Allocator, io: Io, arena: std.mem.Allocator, cfg: burrow.config.Config, dc: *const burrow.config.Disk, where: []const u8, name: []const u8, slot: *burrow.disk_slot.DiskSlot, ps: ?*burrow.handover.PassedStores, again: bool) void {
    const t0 = Io.Clock.awake.now(io);
    var said = false;
    var said_stopping = false;
    var held_buf: [std.fs.max_path_bytes + 32]u8 = undefined;
    const paths = diskPaths(dc, where);
    // Stores the burrow handing over passed: opened from what it passed,
    // once it froze them (it writes nothing more to them, and reads them
    // behind this one's write limit).
    const any_passed = if (ps) |x| for (paths) |p| {
        if (x.has(p)) break true;
    } else false else false;
    var said_frozen = false;
    const set = while (true) {
        if (tiers_given_up.load(.acquire)) return slot.fail();
        if (burrow.signals.stops() != 0) {
            // Keys changed meanwhile must reach the stores, or the next
            // start serves what they hold of them: the open is waited
            // for (the burrow handing over lets them go as it ends), but
            // for a second stop.
            if (!slot.changedMeanwhile()) return slot.fail();
            if (burrow.signals.stopAgain()) {
                if (slot.path) |p| {
                    std.debug.print("burrow: {s}: stopped again: keys changed while the tier opened are in '{s}', and dropped from it at the next start\n", .{ where, p });
                } else std.debug.print("burrow: {s}: stopped again: keys changed while the tier opened are not dropped from it; it may serve them at the next start\n", .{where});
                return slot.fail();
            }
            if (!said_stopping) std.debug.print("burrow: {s}: stopping: waiting for the tier to open, to drop the keys changed meanwhile (stop again not to)\n", .{where});
            said_stopping = true;
        }
        if (any_passed and !ps.?.frozen.isSet()) {
            if (!said_frozen) std.debug.print("burrow: {s}: serving without the tier until the burrow handing over freezes its stores\n", .{where});
            said_frozen = true;
            io.sleep(.fromMilliseconds(5), .awake) catch return slot.fail();
            continue;
        }
        var why: []const u8 = "";
        // First a look at the locks, which costs nothing: the open
        // recovers each store before it gets to one in use, then throws
        // that away. Those passed are locked by this burrow too.
        const held = for (paths) |p| {
            if (ps) |x| if (x.has(p)) continue;
            if (burrow.disk.store.lockHeld(io, Io.Dir.cwd(), p)) break p;
        } else null;
        if (held) |p| why = std.fmt.bufPrint(&held_buf, "disk '{s}': in use", .{p}) catch "disk: a store in use";
        const opened = if (held != null) error.InUse else if (any_passed) passed: {
            // Taken once: an open that fails closes them, and then the
            // stores are waited for by path, as the old burrow ends.
            const passed = arena.alloc(?burrow.disk_set.DiskSet.Passed, paths.len) catch return slot.fail();
            for (paths, passed) |p, *f| f.* = if (ps.?.take(p)) |t| .{ .file = t.file, .limit = t.limit, .table = t.table } else null;
            break :passed burrow.disk_set.DiskSet.openPassed(gpa, io, arena, paths, passed, diskState(dc), tierOptions(cfg, dc, name), false, &why);
        } else burrow.disk_set.DiskSet.openOrInUse(gpa, io, arena, paths, diskState(dc), tierOptions(cfg, dc, name), false, &why);
        break opened catch |err| switch (err) {
            error.InUse => {
                if (!said) std.debug.print("burrow: {s} (by the burrow handing over?): serving without the tier until it is free\n", .{why});
                said = true;
                io.sleep(.fromMilliseconds(20), .awake) catch return slot.fail();
                continue;
            },
            // Checked before serving (`checkTier`): what fails now is
            // the stores themselves.
            else => {
                const reason = if (why.len != 0) why else @errorName(err);
                if (!again) fatal("{s}: {s}", .{ where, reason });
                // It may be what the successor died of. What changes is
                // noted on, for the next start.
                std.debug.print("burrow: {s}: {s}: serving without the tier; restart burrow once that is put right\n", .{ where, reason });
                return;
            },
        };
    };
    sayOpened(set, dc);
    switch (slot.publish(set)) {
        .published => {},
        .off => return set.stop(),
        .must_empty => {
            // Too much changed meanwhile to drop key by key: every store
            // emptied, in place (a store passed in could not be opened
            // again while the burrow handing over has it).
            if (!set.emptyAll()) {
                if (!again) fatal("{s}: emptying the tier: a checkpoint failed", .{where});
                std.debug.print("burrow: {s}: emptying the tier: a checkpoint failed: serving without it\n", .{where});
                return set.stop();
            }
            std.debug.print("burrow: {s}: emptied\n", .{where});
            if (!slot.publishEmptied(set)) return set.stop();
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

/// std's threaded Io, which any thread may call: stores open on threads
/// of their own with it (`disk_tier.Options.open_io`).
var threads_io: ?Io = null;

/// Tests (tools/check-disk.sh): a negative control, a large object
/// freshened by a 304 dropped from disk, not its manifest written again
/// (`disk_tier.Options.no_remanifest`).
var test_no_remanifest = false;
var test_blocks_with_head = false;
var test_no_slice_rewrite = false;
var test_no_stream_cancel = false;

/// Tests (tools/check-config.sh): a negative control, the soft limit on
/// open files not raised.
var test_keep_limit = false;

/// Tests (tools/check-disk.sh): a negative control, the mark of an open
/// that wrote no checkpoint not read (`disk.store.Hooks.ignore_mark`).
var test_ignore_mark = false;

/// Tests (tools/check-handover.sh): a successor waits at stage `at` if
/// BURROW_TEST_SUCCESSOR_PAUSE names it, to be killed there.
fn testPause(io: Io, env: *const std.process.Environ.Map, at: []const u8) void {
    const want = env.get("BURROW_TEST_SUCCESSOR_PAUSE") orelse return;
    if (!std.mem.eql(u8, want, at)) return;
    std.debug.print("burrow: test: successor {d} waits before '{s}'\n", .{ std.c.getpid(), at });
    io.sleep(.fromMilliseconds(20_000), .awake) catch {};
}

fn tierOptions(cfg: burrow.config.Config, dc: *const burrow.config.Disk, name: []const u8) burrow.disk_tier.Options {
    return .{
        .open_io = threads_io,
        // Half the CPUs, for the opens' checkpoints and indexes: the
        // other half go on serving (docs/fast-restart.md, step 3).
        .open_threads = if (threads_io == null) 1 else @intCast(@max(1, @min(std.math.maxInt(u16), (std.Thread.getCpuCount() catch 2) / 2))),
        .queue_bytes = dc.queue_bytes,
        .queue_wait_ms = dc.queue_wait_ms,
        .checkpoint_interval_s = dc.checkpoint_interval_s,
        .rewrite_window_pct = @min(dc.rewrite_window_pct, 100),
        .verify_bodies = dc.verify_bodies,
        .max_streamed_bytes = dc.max_streamed_bytes,
        .no_remanifest = test_no_remanifest,
        .blocks_with_head = test_blocks_with_head,
        .no_slice_rewrite = test_no_slice_rewrite,
        .no_stream_cancel = test_no_stream_cancel,
        .hooks = .{ .ignore_mark = test_ignore_mark },
        .max_body = @max(cfg.cache_size_bytes, cfg.file_mem_bytes),
        .cache_name = name,
        .cache_name_given = dc.name != null,
    };
}

/// Says what each store of a set just opened had: each line in one print,
/// as others are written meanwhile (the tier opens beside `main`).
fn sayOpened(t: *burrow.disk_set.DiskSet, dc: *const burrow.config.Disk) void {
    const rep = t.report;
    for (rep.members) |m| {
        if (m.failed) |e| {
            std.debug.print("burrow: disk '{s}': {s}; started without it\n", .{ m.path, e });
            continue;
        }
        const d = t.tiers[m.tier.?];
        const rec = d.store.recovery;
        const ms = struct {
            fn f(us: u64) u64 {
                return us / 1000;
            }
        }.f;
        // Room for all of it: fixed words and at most six numbers.
        var buf: [512]u8 = undefined;
        var more: Io.Writer = .fixed(&buf);
        if (rec.passed) more.print("; table passed", .{}) catch {};
        if (rec.gen != 0) more.print(" (opened in ms: load {d}, replay {d}, {s} {d})", .{ ms(rec.times.load_us), ms(rec.times.replay_us), if (rec.marked) "mark" else "checkpoint", ms(rec.times.checkpoint_us) }) catch {};
        if (m.emptied) more.print("; emptied (missed a change of the set)", .{}) catch {};
        if (m.dropped != 0) more.print("; {d} entr(ies) dropped, now another store's", .{m.dropped}) catch {};
        std.debug.print("burrow: disk '{s}' (cache '{s}', set {x}): {d} object(s); checkpoint {d}, {d} record(s) replayed, stopped: {s}{s}\n", .{ m.path, d.store.sb.label(), &d.store.sb.set_id, d.store.count(), rec.gen, rec.replayed, @tagName(rec.stop), more.buffered() });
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

/// The hand-over's stores frozen (what is queued written, a checkpoint,
/// nothing more), then the successor told it may open them.
fn freezeStores(io: Io, slots: []const *burrow.disk_slot.DiskSlot, succ: *burrow.handover.Successor, delay_ms: u32) void {
    if (delay_ms != 0) io.sleep(.fromMilliseconds(delay_ms), .awake) catch {};
    var ok = true;
    for (slots) |sl| if (sl.get()) |set| {
        ok = set.freeze() and ok;
    };
    if (!ok) std.debug.print("burrow: hand-over: a store's checkpoint failed: the successor recovers it as after a crash\n", .{});
    _ = succ.sayStores();
}

/// A tier this burrow had handed over, its successor dead: opened again
/// from its own descriptors, as a successor does, by its last checkpoint
/// and the log after it (both burrows' writes): the successor may have died
/// changing the table it was passed. `old`, frozen, writes nothing; what is
/// still read of it is checked against the new set's write limits.
fn reopenTier(gpa: std.mem.Allocator, io: Io, arena: std.mem.Allocator, openers: *Io.Group, t: *const Tier, old: *burrow.disk_set.DiskSet) !void {
    _ = old.freeze();
    const entries = try arena.alloc(burrow.handover.PassedStores.Entry, old.tiers.len);
    for (old.tiers, old.paths, entries) |dt, path, *e| {
        // The limits the successor published, if it was passed the store:
        // the new set's go on from them.
        const limit: *burrow.disk.store.WriteLimits = if (dt.store.peer_limit.load(.acquire)) |l| @constCast(l) else new: {
            const l = try arena.create(burrow.disk.store.WriteLimits);
            l.* = .{};
            dt.store.setPeerLimit(l);
            break :new l;
        };
        const fd = std.c.fcntl(dt.store.file.handle, std.posix.F.DUPFD_CLOEXEC, cast(c_int, 3));
        if (fd < 0) return error.SystemResources;
        e.* = .{ .path = try arena.dupe(u8, path), .fd = fd, .limit = limit };
    }
    const ps = try arena.create(burrow.handover.PassedStores);
    ps.* = .{ .entries = entries };
    ps.frozen.set(io);
    try openers.concurrent(io, openTier, .{ gpa, io, arena, t.cfg, t.dc, t.where, t.name, t.slot, ps, true });
}

/// Starts a successor and waits for it to serve (SIGUSR2): true once it
/// does, and this burrow should stop accepting and drain. Else it is
/// killed, and this burrow goes on.
fn handOver(succ: *burrow.handover.Successor, io: Io, arena: std.mem.Allocator, self_path: [:0]const u8, args: []const [:0]const u8, env: *const std.process.Environ.Map, listener: Io.net.Server, tls_listener: ?Io.net.Server, management: ?Io.net.Server, slots: []const *burrow.disk_slot.DiskSlot, forward: bool, pass_tables: bool) bool {
    if (self_path.len == 0) {
        std.debug.print("burrow: hand-over: this binary's path is unknown\n", .{});
        return false;
    }
    if (builtin.os.tag != .linux) {
        std.debug.print("burrow: hand-over is only supported on Linux\n", .{});
        return false;
    }
    var fds: [3]std.posix.fd_t = undefined;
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
    // The stores, passed with a page for their write limits: each read
    // here is checked against the successor's from now on (nothing yet:
    // it writes them only once they are frozen).
    var stores: std.ArrayList(burrow.handover.StoreFd) = .empty;
    const limits: ?burrow.handover.Limits = burrow.handover.Limits.create() catch |err| no: {
        std.debug.print("burrow: hand-over: no page for the stores' limits ({s}): the successor opens them as this burrow ends\n", .{@errorName(err)});
        break :no null;
    };
    // Closed once passed; the page stays mapped.
    defer if (limits) |l| {
        _ = std.c.close(l.fd);
    };
    // With each, its table's memfd (docs/index-size.md, step 6): the
    // freeze passes the table instead of writing a checkpoint.
    for (slots) |sl| if (sl.get()) |set| for (set.tiers) |t| {
        t.store.pass_table = false;
    };
    if (limits) |l| for (slots) |sl| if (sl.get()) |set| for (set.tiers, set.paths) |t, p| {
        // More open when this burrow ends (they are few).
        if (stores.items.len == burrow.handover.max_stores) break;
        const table = if (pass_tables) t.store.table.fd else null;
        stores.append(arena, .{ .fd = t.store.file.handle, .path = p, .table = table }) catch break;
        t.store.setPeerLimit(&l.slots[stores.items.len - 1]);
        t.store.pass_table = table != null;
    };
    std.debug.print("burrow: hand-over: starting {s}\n", .{self_path});
    succ.start(io, arena, self_path, args, env, fds[0..n], stores.items, limits) catch |err| {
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
