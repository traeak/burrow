//! The burrow config file, plus a `disk` section for burrow's own disk
//! tier.
//!
//! The file is ZON (Zig Object Notation): one struct literal whose fields
//! are `Config`'s. A key it doesn't know, or a value of the wrong type, is
//! an error with its line and column.

const std = @import("std");
const cast = @import("cast").cast;
const access_log = @import("access_log.zig");

const gib = 1024 * 1024 * 1024;
const mib = 1024 * 1024;

pub const Config = struct {
    /// Honour the client's Cache-Control request directives (no-cache,
    /// no-store, max-age, min-fresh, max-stale, only-if-cached). RFC 9111
    /// §5.2.1 makes them advisory; false protects origins from clients
    /// that would bypass the cache.
    request_cache_control: bool = true,
    /// Freshness for responses that give none (RFC 9111 §4.2.2): this
    /// fraction of the time since Last-Modified, at most
    /// `heuristic_max_s`; `heuristic_no_last_modified_s` without
    /// Last-Modified.
    heuristic_lm_factor: f64 = 0.1,
    heuristic_max_s: u32 = 24 * 60 * 60,
    heuristic_no_last_modified_s: u32 = 0,
    port: u16 = 80,
    https_port: u16 = 443,
    /// The memory cache, in bytes (a soft limit).
    cache_size_bytes: u64 = gib,
    /// The memory caches' admission filter (one per memory cache): a
    /// fixed table of recently missed keys. A new response is kept in
    /// memory only once its key has missed `ram_admission_threshold`
    /// times, so one-off requests do not push out popular objects.
    /// 0 slots: everything storable is kept.
    ram_admission_slots: u32 = 0,
    ram_admission_threshold: u32 = 2,
    /// Seconds a key may go unseen before its count is forgotten (0: never).
    ram_admission_window_s: u32 = 3600,
    /// Objects smaller than this have a part of each memory cache to
    /// themselves (`ram_small_share_pct`), with a least-recently-used list
    /// of their own: large objects never push them out, nor they large
    /// ones. 0: one list for all.
    ram_small_object_bytes: u64 = 0,
    /// The small objects' part of each memory cache, in percent (1 to 99).
    ram_small_share_pct: u8 = 20,
    /// The path of the stats endpoint (JSON), on any host; "" for none.
    /// Who may read it: remap.zon's `stats` allow and deny.
    stats_path: []const u8 = "",
    /// The management port (docs/management.md): stats, and the config and
    /// remap rules read and changed over HTTP in JSON, on 127.0.0.1 only;
    /// 0 for none. No credential: a remap rule forwarding to it, guarded
    /// as any rule is, is how it is reached from elsewhere. A second
    /// burrow on the machine needs another port (or 0).
    management_port: u16 = 9900,
    remap_rules_file: []const u8 = "remap.zon",
    /// The directory remap.zon's plugins load from (docs/plugins.md); ""
    /// for no plugins. Taken up only at a restart, so a change to the
    /// rules over the management port cannot load code from elsewhere.
    plugin_dir: []const u8 = "",
    /// Requests in flight to one remap rule's parents; a rule's own
    /// `concurrent_rule_requests` overrides it.
    concurrent_rule_requests: u32 = 100000,
    cert_file: []const u8 = "",
    key_file: []const u8 = "",
    /// PEM certificates of the CAs that sign clients' certificates, for the
    /// rules and the stats that need one (remap.zon's `client_certs`).
    client_ca_file: []const u8 = "",
    /// HTTPS responses encrypted by the kernel (kTLS) where it can: Linux's
    /// `tls` module loaded and a cipher it has. Otherwise OpenSSL does it,
    /// which took less CPU for large responses where it was measured
    /// (docs/benchmarks.md, "Kernel TLS").
    ktls: bool = false,
    /// Serve HTTP/2 (RFC 9113): over HTTPS to clients that ask for it
    /// (ALPN), and over plain HTTP to clients that start with its
    /// preface (prior knowledge). Off, every connection is HTTP/1.1.
    http2: bool = false,
    /// Fingerprints made of each HTTPS client's TLS ClientHello, to log
    /// and for rules and plugins (docs/abuse-shield.md): `.ja3`, `.ja4`.
    tls_fingerprints: []const @import("plugins/jax_fingerprint/jax_fingerprint.zig").Kind = &.{},
    /// The most streams an HTTP/2 client may have open at once on one
    /// connection (SETTINGS_MAX_CONCURRENT_STREAMS, RFC 9113 §6.5.2);
    /// more are refused, for the client to send again. 0 is taken as 1.
    http2_max_concurrent_streams: u32 = 100,
    /// The frames an HTTP/2 client, or parent, may send a second on one
    /// connection that carry no request, response or body (PING, SETTINGS,
    /// empty DATA and the like), beyond those the requests account for; two
    /// seconds' worth may come at once. More end the connection
    /// (ENHANCE_YOUR_CALM, RFC 9113 §10.5). 0 for no limit.
    http2_control_frames_per_second: u32 = 100,
    /// Requests a client may give up before they are answered, a second on
    /// each HTTP/2 connection; at once, twice `http2_max_concurrent_streams`. For more the connection
    /// is told GOAWAY: what is in progress on it finishes, and further
    /// requests take a new one. 0 for no limit.
    http2_canceled_requests_per_second: u32 = 20,
    /// PEM certificates of CAs that https parents' certificates may chain
    /// to, trusted as well as the system's.
    parent_ca_file: []const u8 = "",
    /// The certificate burrow shows https parents that ask for one, and its
    /// key (PEM; the chain).
    parent_cert_file: []const u8 = "",
    parent_key_file: []const u8 = "",
    interface_name: []const u8 = "",
    /// Clients' connections end (to drain a cache): over HTTP/1.1 with the
    /// next response, over HTTP/2 after one, once a second old.
    connection_close: bool = false,

    /// Limits on each client address (docs/abuse-shield.md): the shield's
    /// file, ZON or JSON. Empty for none.
    abuse_shield: []const u8 = "",

    /// One logfmt line per request (docs/access-log.md); burrow's own messages
    /// go to stderr.
    access_log: access_log.Options = .{},

    /// Lines of each kind burrow logs in 10 s of what requests,
    /// connections and objects can cause; how many more there were is said
    /// in one. 0 for no limit.
    log_burst: u32 = 10,

    /// Time to connect to a parent, TLS handshake included.
    parent_request_timeout_ms: u32 = 30 * 1000,
    /// Idle parent connections kept for reuse, across all parents.
    parent_request_max_idle_connections: u32 = 100,
    /// The most a response head from a parent may take (1024 to 65536).
    /// Over HTTP/2 each field counts 32 bytes more than its name and value
    /// (RFC 9113 §6.5.2). Each plain HTTP/1.1 connection, idle ones
    /// included, holds a buffer of this size.
    parent_response_header_bytes: u32 = 8192,
    /// How long an idle parent connection is kept for reuse (0 for no
    /// limit). Best below the parents' own keep-alive time; a connection
    /// a parent has already closed is noticed and not reused anyway.
    parent_request_idle_connection_timeout_ms: u32 = 30_000,
    /// Time from having a parent connection (new or pooled) to the whole
    /// response head, sending the request included; 0 for no limit beyond
    /// `timeout_ms`. remap.zon's `header_timeout_ms` (top level, rule or
    /// to) overrides it.
    parent_response_header_timeout_ms: u32 = 0,
    /// A parent that fails this many times in a row is down: asked only
    /// when no other is left, for `parent_down_ms`, and then tried with
    /// one request. 0: none is ever down.
    parent_down_failures: u32 = 0,
    parent_down_ms: u32 = 10_000,
    /// Client timeouts (0 for none). Idle: waiting for the next request on
    /// a kept-alive connection. Header: receiving a request head, from its
    /// first byte (from the accept for a connection's first request).
    /// Body and write: the longest time without progress receiving a
    /// request body or sending a response.
    client_idle_timeout_ms: u32 = 60_000,
    client_header_timeout_ms: u32 = 30_000,
    client_body_timeout_ms: u32 = 60_000,
    client_write_timeout_ms: u32 = 60_000,

    /// The largest response body kept in memory, and so the largest
    /// fetched whole before it is sent. A larger one is passed from the
    /// parent to the client as it arrives, and not stored. (Never more
    /// than the memory cache itself.)
    max_object_bytes: u64 = 32 * mib,
    /// A larger response is shared with requests that come for it while
    /// it arrives, through a window of this many bytes (docs/caching.md).
    share_window_bytes: u64 = 4 * mib,

    /// The memory request bodies may take, all together, while they are
    /// received and passed on (those up to 16 KiB are not counted); one
    /// there is no room for gets 503. Nor may one be larger than this, or
    /// than 64 MiB (413). 0: no limit for all together.
    request_body_memory_bytes: u64 = 256 * mib,

    /// The memory response bodies may take outside the memory caches, all
    /// together: those on their way to clients that are not cached, not
    /// cached yet, or not any more (those up to 64 KiB are not limited).
    /// One there is no room for is passed on as it arrives, and not stored
    /// (docs/caching.md). Those that may not be stored get half of it. 0:
    /// no limit; null: `responseBodyMemory`.
    response_body_memory_bytes: ?u64 = null,

    /// The memory in front of each named disk cache.
    file_mem_bytes: u64 = 100 * mib,

    /// burrow's own disk cache, written through from memory (docs/disk.md).
    /// Shorthand for `disks` with one entry; not both.
    disk: ?Disk = null,
    /// Several disk tiers, each its own stores behind its own cache
    /// (`Disk.name`, which remap rules choose with `cache_name`): say,
    /// one set on NVMe for the default cache and one on a RAM disk for
    /// another. Each named cache gets `file_mem_bytes` of memory in front
    /// of its tier; the default cache keeps `cache_size_bytes`.
    disks: []const Disk = &.{},

    /// Common Access Tokens good for one request (`catreplay` 1) that are
    /// remembered once used, until they expire. Full, the table forgets
    /// those that expire soonest, which are then good once more. It takes
    /// some 40 bytes for each, from the first such token on.
    cat_replay_tokens: u32 = 1_000_000,

    /// Connections served at once; beyond that, accepting waits.
    max_connections: u32 = 1024,

    /// Worker threads started with burrow (each connection is served on
    /// one; more start as connections need them, and stay). Starting them
    /// first keeps the cost of starting one, a millisecond or more when
    /// many start at once, out of a burst of new connections' first
    /// requests. At most `max_connections`; 0 starts them as needed only.
    /// Used only with `BURROW_IO=threaded` (or where io_uring is
    /// unavailable): io_uring serves connections on fibers.
    start_threads: u32 = 64,

    /// On SIGTERM or SIGINT, how long requests in progress may take to
    /// finish before burrow exits anyway (0: no limit).
    shutdown_timeout_ms: u32 = 60_000,

    /// `response_body_memory_bytes`, or its default: a quarter of the
    /// memory cache's size, and at least 1 GiB.
    pub fn responseBodyMemory(cfg: *const Config) u64 {
        return cfg.response_body_memory_bytes orelse @max(gib, cfg.cache_size_bytes / 4);
    }
};

/// The disk tiers `cfg` asks for: `disks`, or `disk` alone; an error
/// message if both are given.
pub fn diskTiers(cfg: *const Config) error{BothDiskAndDisks}![]const Disk {
    if (cfg.disk != null and cfg.disks.len != 0) return error.BothDiskAndDisks;
    if (cfg.disk) |*d| return d[0..1];
    return cfg.disks;
}

pub const Disk = struct {
    /// The cache name remap rules use for this tier (`cache_name`): ""
    /// puts it behind the default memory cache. Not given, it is the
    /// store's label (`-format-disk -cache NAME`); given, the label must
    /// be it.
    name: ?[]const u8 = null,
    /// The store: a file made by `burrow -format-disk PATH SIZE`. Or
    /// `paths`, not both.
    path: []const u8 = "",
    /// Several stores for the one cache, each key kept on one of them
    /// (docs/disk.md, "Several stores"): formatted with the same set id
    /// (`-format-disk -set`). A store that won't open is left out.
    paths: []const []const u8 = &.{},
    /// The set's state file: which generation the stores last ran with
    /// (docs/disk.md, "Several stores"). Needed with `paths`, on a disk
    /// that is not one of the stores': a store not at its generation
    /// rejoins empty, and if the file is lost, every store does once.
    /// With one `path` it is optional; for a block device, give it: the
    /// keys changed while the tier opens are kept beside it (its name and
    /// ".noted"), for the next start if burrow crashes then.
    state: []const u8 = "",
    /// Objects waiting to be written, in bytes, for each store; past it, a
    /// new object waits for room (`queue_wait_ms`), and then is not
    /// written (and the key's older copy on disk is dropped).
    queue_bytes: u64 = 256 * mib,
    /// How long, in ms, a write may wait for room in the queue (an object
    /// kept, or a piece of a response written as it arrives:
    /// `max_streamed_bytes`, or a sliced block) before it is dropped or
    /// cut short (0: not at all). Meanwhile the fill, and the clients it
    /// feeds, wait: they go at the drive's speed rather than lose the
    /// object. The limit is for a drive that stopped, not one that is slow.
    queue_wait_ms: u32 = 30_000,
    /// Seconds between checkpoints of the index (0: only at shutdown, and
    /// when the writer needs one). What was written since the last one
    /// is replayed at start.
    checkpoint_interval_s: u32 = 60,
    /// A disk hit whose object is within this percentage of the store
    /// ahead of the writer (soon overwritten: eviction is oldest written
    /// first) is written again (0: never).
    rewrite_window_pct: u8 = 25,
    /// Check every body read from the store against its CRC before it is
    /// sent. Off, disk hits cost less CPU (about a sixth less for 256 KiB
    /// bodies), but a body damaged on disk, or overwritten by a write torn
    /// in a power cut, is served as it reads.
    verify_bodies: bool = true,
    /// The largest response written to disk as it arrives
    /// (docs/index-size.md, step 7B): a storable 200 to a GET, of known
    /// length, too large for memory (`max_object_bytes`), shared with the
    /// requests collapsed onto its fetch. 0: none. A store takes at most
    /// half its log; an object lives until its first bytes are written
    /// over. A hit on one is sent from the store a fragment at a time
    /// (step 7C), never kept in memory. Each stream under way holds a
    /// piece of 1 MiB, and
    /// streams take at most half of `queue_bytes` (under 2 MiB, none
    /// is ever written).
    max_streamed_bytes: u64 = 0,
};

/// Loads the config file `path`, ZON or JSON by its name (`formatOf`).
/// Strings point into memory owned by `arena`.
pub fn load(arena: std.mem.Allocator, io: std.Io, path: []const u8, diag: *Diagnostic) !Config {
    const bytes = try std.Io.Dir.cwd().readFileAlloc(io, path, arena, .limited(16 * mib));
    return parseAs(Config, formatOf(path), arena, bytes, diag);
}

/// The formats a config file can be in: the same keys and values either
/// way, ZON's enum literals (`.round_robin`) being strings in JSON.
pub const Format = enum { zon, json };

/// A file ending in `.json` (any case) is JSON; any other, ZON.
pub fn formatOf(path: []const u8) Format {
    return if (std.ascii.endsWithIgnoreCase(path, ".json")) .json else .zon;
}

/// Why a config file failed to load: where, when the file itself is wrong
/// (`line` 0 otherwise), and what.
pub const Diagnostic = struct {
    line: u32 = 0,
    column: u32 = 0,
    message: []const u8 = "",
};

/// Parses `bytes`, ZON, into `T` (`parseAs`).
pub fn parse(comptime T: type, arena: std.mem.Allocator, bytes: []const u8, diag: *Diagnostic) !T {
    return parseAs(T, .zon, arena, bytes, diag);
}

/// Parses `bytes`, in `format`, into `T`. Keys `T` doesn't have are
/// errors; ones left out take `T`'s defaults. The result lives in `arena`.
pub fn parseAs(comptime T: type, format: Format, arena: std.mem.Allocator, bytes: []const u8, diag: *Diagnostic) !T {
    return switch (format) {
        .zon => parseZon(T, arena, bytes, diag),
        .json => parseJson(T, arena, bytes, diag),
    };
}

fn parseJson(comptime T: type, arena: std.mem.Allocator, bytes: []const u8, diag: *Diagnostic) !T {
    var scanner: std.json.Scanner = .initCompleteInput(arena, bytes);
    var jd: std.json.Diagnostics = .{};
    scanner.enableDiagnostics(&jd);
    return std.json.parseFromTokenSourceLeaky(T, arena, &scanner, .{ .allocate = .alloc_always }) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => {
            const at: usize = @intCast(jd.getByteOffset());
            diag.* = .{
                .line = @intCast(jd.getLine()),
                .column = @intCast(@max(1, jd.getColumn())),
                .message = try jsonMessage(arena, err, bytes[0..@min(at, bytes.len)]),
            };
            return error.InvalidConfig;
        },
    };
}

/// What a std.json error means for a config file. `before` is the input
/// up to where parsing stopped: for a key, it ends with the key.
fn jsonMessage(arena: std.mem.Allocator, err: anyerror, before: []const u8) ![]const u8 {
    return switch (err) {
        error.UnknownField => if (lastString(before)) |key|
            std.fmt.allocPrint(arena, "unknown field '{s}'", .{key})
        else
            "unknown field",
        error.DuplicateField => if (lastString(before)) |key|
            std.fmt.allocPrint(arena, "duplicate field '{s}'", .{key})
        else
            "duplicate field",
        error.MissingField => "a required field is missing from the object ending here",
        error.UnexpectedToken => "unexpected value: of the wrong type here",
        error.InvalidNumber, error.InvalidCharacter => "not a number of the type expected",
        error.Overflow => "number out of range",
        error.InvalidEnumTag => if (lastString(before)) |v|
            std.fmt.allocPrint(arena, "'{s}' is not one of the values allowed here", .{v})
        else
            "not one of the values allowed here",
        error.LengthMismatch => "an array of the wrong length",
        error.UnexpectedEndOfInput => "the input ends too soon",
        error.ValueTooLong => "a value too long",
        else => "not valid JSON",
    };
}

/// The last complete string literal in `s` (without escapes undone): the
/// key or value the parser just read.
fn lastString(s: []const u8) ?[]const u8 {
    const end = std.mem.lastIndexOfScalar(u8, s, '"') orelse return null;
    var i = end;
    while (i > 0) {
        i -= 1;
        if (s[i] == '"' and (i == 0 or s[i - 1] != '\\')) return s[i + 1 .. end];
    }
    return null;
}

fn parseZon(comptime T: type, arena: std.mem.Allocator, bytes: []const u8, diag: *Diagnostic) !T {
    const source = try arena.dupeSentinel(u8, bytes, 0);
    var zd: std.zon.parse.Diagnostics = undefined;
    return std.zon.parse.fromSlice(T, .{
        .gpa = arena,
        .arena = arena,
        .source = source,
        .diagnostics = &zd,
    }) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        error.ParseZon => {
            if (zd.errors.len == 0) {
                diag.message = "not valid ZON";
            } else {
                const e = zd.errors[0];
                diag.* = .{ .line = @intCast(e.loc.line + 1), .column = @intCast(e.loc.column + 1), .message = e.msg };
            }
            return error.InvalidConfig;
        },
    };
}

test "a ZON config loads, with defaults" {
    var a: std.heap.ArenaAllocator = .init(std.testing.allocator);
    defer a.deinit();
    var diag: Diagnostic = .{};
    const cfg = try parse(Config, a.allocator(),
        \\.{
        \\    .request_cache_control = false,
        \\    .port = 8080,
        \\    .cache_size_bytes = 50000,
        \\    .remap_rules_file = "./remap.zon",
        \\    .disk = .{ .path = "/var/cache/burrow/store", .queue_bytes = 1048576 },
        \\    // A comment.
        \\}
    , &diag);
    try std.testing.expect(!cfg.request_cache_control);
    try std.testing.expectEqual(cast(u16, 8080), cfg.port);
    try std.testing.expectEqual(cast(u64, 50000), cfg.cache_size_bytes);
    try std.testing.expectEqual(cast(u32, 30000), cfg.parent_request_timeout_ms);
    // No parent is marked down unless asked for.
    try std.testing.expectEqual(cast(u32, 0), cfg.parent_down_failures);
    try std.testing.expect(!cfg.ktls);
    try std.testing.expectEqual(cast(u64, 0), cfg.ram_small_object_bytes);
    try std.testing.expectEqual(cast(u8, 20), cfg.ram_small_share_pct);
    try std.testing.expectEqual(cast(u32, 8192), cfg.parent_response_header_bytes);
    try std.testing.expectEqual(cast(u32, 100), cfg.http2_control_frames_per_second);
    try std.testing.expectEqual(20, cfg.http2_canceled_requests_per_second);
    try std.testing.expectEqual(10, cfg.log_burst);
    try std.testing.expectEqualStrings("/var/cache/burrow/store", cfg.disk.?.path);
    // No name: the store's label gives it.
    try std.testing.expectEqual(@as(?[]const u8, null), cfg.disk.?.name);
    try std.testing.expectEqual(cast(u64, 1048576), cfg.disk.?.queue_bytes);
    try std.testing.expectEqual(cast(u32, 60), cfg.disk.?.checkpoint_interval_s);
}

test "tls_fingerprints, in ZON and in JSON; none unless given, and no others" {
    var arena: std.heap.ArenaAllocator = .init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var d: Diagnostic = .{};
    const zon = try parseAs(Config, .zon, a, ".{ .tls_fingerprints = .{ .ja3, .ja4 } }", &d);
    const json = try parseAs(Config, .json, a, "{ \"tls_fingerprints\": [\"ja3\", \"ja4\"] }", &d);
    try std.testing.expectEqual(2, zon.tls_fingerprints.len);
    try std.testing.expectEqualSlices(@TypeOf(zon.tls_fingerprints[0]), zon.tls_fingerprints, json.tls_fingerprints);
    try std.testing.expectEqual(0, (try parseAs(Config, .zon, a, ".{}", &d)).tls_fingerprints.len);
    try std.testing.expectError(error.InvalidConfig, parseAs(Config, .zon, a, ".{ .tls_fingerprints = .{.ja4h} }", &d));
}

test "parent_cert_file and parent_key_file, in ZON and in JSON; none unless given" {
    var arena: std.heap.ArenaAllocator = .init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var d: Diagnostic = .{};
    for ([_]Config{
        try parseAs(Config, .zon, a, ".{ .parent_cert_file = \"a.pem\", .parent_key_file = \"a.key\" }", &d),
        try parseAs(Config, .json, a, "{ \"parent_cert_file\": \"a.pem\", \"parent_key_file\": \"a.key\" }", &d),
    }) |c| {
        try std.testing.expectEqualStrings("a.pem", c.parent_cert_file);
        try std.testing.expectEqualStrings("a.key", c.parent_key_file);
    }
    const none = try parseAs(Config, .zon, a, ".{}", &d);
    try std.testing.expect(none.parent_cert_file.len == 0 and none.parent_key_file.len == 0);
}

test "client_ca_file, in ZON and in JSON; none unless given" {
    var arena: std.heap.ArenaAllocator = .init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var d: Diagnostic = .{};
    try std.testing.expectEqualStrings("ca.pem", (try parseAs(Config, .zon, a, ".{ .client_ca_file = \"ca.pem\" }", &d)).client_ca_file);
    try std.testing.expectEqualStrings("ca.pem", (try parseAs(Config, .json, a, "{ \"client_ca_file\": \"ca.pem\" }", &d)).client_ca_file);
    try std.testing.expectEqualStrings("", (try parseAs(Config, .zon, a, ".{}", &d)).client_ca_file);
}

test "abuse_shield, in ZON and in JSON; none unless given" {
    var arena: std.heap.ArenaAllocator = .init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var d: Diagnostic = .{};
    try std.testing.expectEqualStrings("s.zon", (try parseAs(Config, .zon, a, ".{ .abuse_shield = \"s.zon\" }", &d)).abuse_shield);
    try std.testing.expectEqualStrings("s.json", (try parseAs(Config, .json, a, "{ \"abuse_shield\": \"s.json\" }", &d)).abuse_shield);
    try std.testing.expectEqualStrings("", (try parseAs(Config, .zon, a, ".{}", &d)).abuse_shield);
}

test "several disk tiers: .disks, or .disk as one; not both" {
    var a: std.heap.ArenaAllocator = .init(std.testing.allocator);
    defer a.deinit();
    var diag: Diagnostic = .{};
    const zon = try parse(Config, a.allocator(),
        \\.{ .disks = .{
        \\    .{ .paths = .{ "/dev/nvme0n1", "/dev/nvme1n1" }, .state = "/var/lib/burrow/nvme.state" },
        \\    .{ .name = "live", .path = "/dev/ram0", .queue_bytes = 1048576 },
        \\} }
    , &diag);
    const tiers = try diskTiers(&zon);
    try std.testing.expectEqual(cast(usize, 2), tiers.len);
    try std.testing.expectEqualStrings("/dev/nvme1n1", tiers[0].paths[1]);
    try std.testing.expectEqualStrings("live", tiers[1].name.?);
    try std.testing.expectEqual(cast(u64, 1048576), tiers[1].queue_bytes);
    const json = try parseAs(Config, .json, a.allocator(),
        \\{ "disks": [ { "paths": ["/dev/nvme0n1", "/dev/nvme1n1"], "state": "/var/lib/burrow/nvme.state" },
        \\             { "name": "live", "path": "/dev/ram0", "queue_bytes": 1048576 } ] }
    , &diag);
    try std.testing.expectEqualStrings("live", (try diskTiers(&json))[1].name.?);
    const one = try parse(Config, a.allocator(), ".{ .disk = .{ .path = \"/x\" } }", &diag);
    try std.testing.expectEqualStrings("/x", (try diskTiers(&one))[0].path);
    const none = try parse(Config, a.allocator(), ".{}", &diag);
    try std.testing.expectEqual(cast(usize, 0), (try diskTiers(&none)).len);
    const both = try parse(Config, a.allocator(), ".{ .disk = .{ .path = \"/x\" }, .disks = .{ .{ .path = \"/y\" } } }", &diag);
    try std.testing.expectError(error.BothDiskAndDisks, diskTiers(&both));
}

test "a disk tier's max_streamed_bytes, in ZON and in JSON; off unless given" {
    var a: std.heap.ArenaAllocator = .init(std.testing.allocator);
    defer a.deinit();
    var diag: Diagnostic = .{};
    const zon = try parse(Config, a.allocator(), ".{ .disk = .{ .path = \"/x\", .max_streamed_bytes = 4294967296 } }", &diag);
    try std.testing.expectEqual(cast(u64, 4 << 30), zon.disk.?.max_streamed_bytes);
    const json = try parseAs(Config, .json, a.allocator(), "{ \"disks\": [ { \"path\": \"/x\", \"max_streamed_bytes\": 4294967296 } ] }", &diag);
    try std.testing.expectEqual(cast(u64, 4 << 30), (try diskTiers(&json))[0].max_streamed_bytes);
    const none = try parse(Config, a.allocator(), ".{ .disk = .{ .path = \"/x\" } }", &diag);
    try std.testing.expectEqual(cast(u64, 0), none.disk.?.max_streamed_bytes);
}

test "a disk tier's queue_bytes and queue_wait_ms, in ZON and in JSON; their defaults" {
    var a: std.heap.ArenaAllocator = .init(std.testing.allocator);
    defer a.deinit();
    var diag: Diagnostic = .{};
    const zon = try parse(Config, a.allocator(), ".{ .disk = .{ .path = \"/x\", .queue_bytes = 1073741824, .queue_wait_ms = 0 } }", &diag);
    try std.testing.expectEqual(cast(u64, 1 << 30), zon.disk.?.queue_bytes);
    try std.testing.expectEqual(cast(u32, 0), zon.disk.?.queue_wait_ms);
    const json = try parseAs(Config, .json, a.allocator(), "{ \"disks\": [ { \"path\": \"/x\", \"queue_bytes\": 1073741824, \"queue_wait_ms\": 0 } ] }", &diag);
    const j = (try diskTiers(&json))[0];
    try std.testing.expectEqual(cast(u64, 1 << 30), j.queue_bytes);
    try std.testing.expectEqual(cast(u32, 0), j.queue_wait_ms);
    const none = try parse(Config, a.allocator(), ".{ .disk = .{ .path = \"/x\" } }", &diag);
    try std.testing.expectEqual(cast(u64, 256 * mib), none.disk.?.queue_bytes);
    try std.testing.expectEqual(cast(u32, 30_000), none.disk.?.queue_wait_ms);
    const none_json = try parseAs(Config, .json, a.allocator(), "{ \"disk\": { \"path\": \"/x\" } }", &diag);
    try std.testing.expectEqual(cast(u64, 256 * mib), none_json.disk.?.queue_bytes);
    try std.testing.expectEqual(cast(u32, 30_000), none_json.disk.?.queue_wait_ms);
}

test "the access log's options, in ZON and in JSON" {
    var a: std.heap.ArenaAllocator = .init(std.testing.allocator);
    defer a.deinit();
    var diag: Diagnostic = .{};
    const zon = try parse(Config, a.allocator(),
        \\.{ .access_log = .{ .path = "a.log", .headers = .{"Referer"}, .response_headers = .{ "Content-Type", "Age" }, .sample = 100 } }
    , &diag);
    const json = try parseAs(Config, .json, a.allocator(),
        \\{ "access_log": { "path": "a.log", "headers": ["Referer"], "response_headers": ["Content-Type", "Age"], "sample": 100 } }
    , &diag);
    try std.testing.expectEqualDeep(zon, json);
    try std.testing.expectEqual(cast(u32, 100), json.access_log.sample);
    try std.testing.expectEqualStrings("Age", json.access_log.response_headers[1]);
    // Left out: every request, and no response fields.
    const none = try parse(Config, a.allocator(), ".{ .access_log = .{ .path = \"a.log\" } }", &diag);
    try std.testing.expectEqual(cast(u32, 1), none.access_log.sample);
    try std.testing.expectEqual(cast(usize, 0), none.access_log.response_headers.len);
}

test "a JSON config loads, with defaults, as ZON does" {
    var a: std.heap.ArenaAllocator = .init(std.testing.allocator);
    defer a.deinit();
    var diag: Diagnostic = .{};
    const zon = try parse(Config, a.allocator(),
        \\.{ .request_cache_control = false, .port = 8080, .cache_size_bytes = 50000,
        \\   .cat_replay_tokens = 500, .ktls = true, .request_body_memory_bytes = 1048576,
        \\   .response_body_memory_bytes = 2097152,
        \\   .parent_down_failures = 3, .parent_down_ms = 5000,
        \\   .parent_response_header_bytes = 32768, .log_burst = 25, .http2_control_frames_per_second = 50,
        \\   .http2_canceled_requests_per_second = 7,
        \\   .ram_small_object_bytes = 98304, .ram_small_share_pct = 25,
        \\   .remap_rules_file = "./remap.json",
        \\   .disk = .{ .path = "/var/cache/burrow/store", .queue_bytes = 1048576 } }
    , &diag);
    const json = try parseAs(Config, .json, a.allocator(),
        \\{ "request_cache_control": false, "port": 8080, "cache_size_bytes": 50000,
        \\  "cat_replay_tokens": 500, "ktls": true, "request_body_memory_bytes": 1048576,
        \\  "response_body_memory_bytes": 2097152,
        \\  "parent_down_failures": 3, "parent_down_ms": 5000,
        \\  "parent_response_header_bytes": 32768, "log_burst": 25, "http2_control_frames_per_second": 50,
        \\  "http2_canceled_requests_per_second": 7,
        \\  "ram_small_object_bytes": 98304, "ram_small_share_pct": 25,
        \\  "remap_rules_file": "./remap.json",
        \\  "disk": { "path": "/var/cache/burrow/store", "queue_bytes": 1048576 } }
    , &diag);
    try std.testing.expectEqualDeep(zon, json);
    try std.testing.expectEqual(cast(u32, 500), json.cat_replay_tokens);
    try std.testing.expect(json.ktls);
    try std.testing.expectEqual(cast(u32, 3), json.parent_down_failures);
    try std.testing.expectEqual(cast(u32, 5000), json.parent_down_ms);
    try std.testing.expectEqual(cast(u32, 32768), json.parent_response_header_bytes);
    try std.testing.expectEqual(cast(u32, 50), json.http2_control_frames_per_second);
    try std.testing.expectEqual(7, json.http2_canceled_requests_per_second);
    try std.testing.expectEqual(25, json.log_burst);
    try std.testing.expectEqual(cast(u64, 1048576), json.request_body_memory_bytes);
    try std.testing.expectEqual(2097152, json.responseBodyMemory());
    // Left out: a quarter of the memory cache's, and at least 1 GiB.
    try std.testing.expectEqual(gib, (Config{ .cache_size_bytes = 2 * gib, .remap_rules_file = "" }).responseBodyMemory());
    try std.testing.expectEqual(16 * gib, (Config{ .cache_size_bytes = 64 * gib, .remap_rules_file = "" }).responseBodyMemory());
    try std.testing.expectEqual(0, (Config{ .response_body_memory_bytes = 0, .remap_rules_file = "" }).responseBodyMemory());
    try std.testing.expectEqual(cast(u64, 98304), json.ram_small_object_bytes);
    try std.testing.expectEqual(cast(u8, 25), json.ram_small_share_pct);
    try std.testing.expectEqual(cast(u32, 30000), json.parent_request_timeout_ms);
}

test "a JSON error says where, and names the key" {
    var a: std.heap.ArenaAllocator = .init(std.testing.allocator);
    defer a.deinit();
    var diag: Diagnostic = .{};
    try std.testing.expectError(error.InvalidConfig, parseAs(Config, .json, a.allocator(), "{\n  \"port\": \"x\"\n}", &diag));
    try std.testing.expectEqual(cast(u32, 2), diag.line);
    try std.testing.expectError(error.InvalidConfig, parseAs(Config, .json, a.allocator(), "{ \"prot\": 80 }", &diag));
    try std.testing.expect(std.mem.indexOf(u8, diag.message, "prot") != null);
    try std.testing.expectError(error.InvalidConfig, parseAs(Config, .json, a.allocator(), "{ \"port\": 80, \"port\": 81 }", &diag));
    try std.testing.expect(std.mem.indexOf(u8, diag.message, "duplicate") != null);
    try std.testing.expectError(error.InvalidConfig, parseAs(Config, .json, a.allocator(), "{ \"port\": 80", &diag));
}

test formatOf {
    try std.testing.expectEqual(Format.json, formatOf("conf/burrow.JSON"));
    try std.testing.expectEqual(Format.zon, formatOf("conf/burrow.zon"));
    try std.testing.expectEqual(Format.zon, formatOf("burrow.conf"));
}

test "a ZON error says where" {
    var a: std.heap.ArenaAllocator = .init(std.testing.allocator);
    defer a.deinit();
    var diag: Diagnostic = .{};
    try std.testing.expectError(error.InvalidConfig, parse(Config, a.allocator(), ".{\n    .port = \"x\",\n}", &diag));
    try std.testing.expectEqual(cast(u32, 2), diag.line);
    try std.testing.expectEqual(cast(u32, 13), diag.column);
    try std.testing.expectError(error.InvalidConfig, parse(Config, a.allocator(), ".{ .prot = 80 }", &diag));
    try std.testing.expect(std.mem.indexOf(u8, diag.message, "prot") != null);
}
