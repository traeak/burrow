//! The burrow config file, plus a `cyclone` section for the ATS disk cache
//! tier.
//!
//! The file is TOML. Unknown keys are ignored.

const std = @import("std");
const toml = @import("toml");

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
    disable_http2: bool = false,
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
    /// The path of the stats endpoint (JSON), on any host; "" for none.
    /// Who may read it: remap.toml's [stats] allow and deny.
    stats_path: []const u8 = "",
    remap_rules_file: []const u8 = "remap.config",
    /// Requests in flight to one remap rule's parents; a rule's own
    /// `concurrent_rule_requests` overrides it.
    concurrent_rule_requests: u32 = 100000,
    cert_file: []const u8 = "",
    key_file: []const u8 = "",
    interface_name: []const u8 = "",
    /// Send `Connection: close` with every response (to drain a cache).
    connection_close: bool = false,

    log_location_error: []const u8 = "stderr",
    log_location_warning: []const u8 = "stdout",
    log_location_info: []const u8 = "null",
    log_location_debug: []const u8 = "null",
    log_location_event: []const u8 = "stdout",

    plugins: []const []const u8 = &.{},

    /// Time to connect to a parent, TLS handshake included.
    parent_request_timeout_ms: u32 = 30 * 1000,
    /// Idle parent connections kept for reuse, across all parents.
    parent_request_max_idle_connections: u32 = 100,
    /// How long an idle parent connection is kept for reuse (0 for no
    /// limit). Best below the parents' own keep-alive time; a connection
    /// a parent has already closed is noticed and not reused anyway.
    parent_request_idle_connection_timeout_ms: u32 = 30_000,
    /// Time from having a parent connection (new or pooled) to the whole
    /// response head, sending the request included; 0 for no limit beyond
    /// `timeout_ms`. remap.toml's `header_timeout_ms` (top level, rule or
    /// to) overrides it.
    parent_response_header_timeout_ms: u32 = 0,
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
    /// it arrives, through a window of this many bytes (see README.md).
    share_window_bytes: u64 = 4 * mib,

    /// The memory in front of each named disk cache.
    file_mem_bytes: u64 = 100 * mib,

    /// The ATS cache to serve from, read-only.
    cyclone: ?Cyclone = null,

    /// Connections served at once; beyond that, accepting waits.
    max_connections: u32 = 1024,

    /// On SIGTERM or SIGINT, how long requests in progress may take to
    /// finish before burrow exits anyway (0: no limit).
    shutdown_timeout_ms: u32 = 60_000,
};

pub const Cyclone = struct {
    /// The cache name remap rules use for this tier (`cache_name`). The
    /// default, "", makes it the tier behind the default memory cache.
    name: []const u8 = "",
    /// Every span, in ATS storage.yaml order.
    spans: []const Span = &.{},
    /// proxy.config.cache.min_average_object_size.
    avg_obj_size: u32 = 8000,
    /// The host record's volumes, in order; all of them if absent.
    volumes: ?[]const i32 = null,
    /// "md5", or "sha256" for a FIPS build of ATS.
    hash: []const u8 = "md5",
    /// Keep stripe directories in memory (10 bytes per entry) rather than
    /// reading the spans for every lookup.
    load_directories: bool = true,
    /// records.yaml settings alternate selection follows, as
    /// `cyclone-d --record NAME=VALUE`.
    records: []const []const u8 = &.{},
    /// Bodies up to this size are copied into the memory cache on a hit;
    /// larger ones are always streamed from disk.
    promote_max_bytes: u64 = mib,

    pub const Span = struct {
        path: []const u8,
        /// storage.yaml `hash_seed`, or the path exactly as ATS was
        /// configured with it, if `path` differs.
        seed: ?[]const u8 = null,
        /// The span header's offset, when it is not found by probing.
        skip: ?u64 = null,
    };
};

/// Loads the TOML file `path`. Strings point into memory owned by `arena`.
pub fn load(arena: std.mem.Allocator, io: std.Io, path: []const u8, diag: *Diagnostic) !Config {
    const bytes = try std.Io.Dir.cwd().readFileAlloc(io, path, arena, .limited(16 * mib));
    return parse(Config, arena, bytes, diag);
}

/// Where a config file failed to parse.
pub const Diagnostic = struct {
    message: []const u8 = "",
};

/// Parses `bytes` into `T`, ignoring unknown keys. The result lives in
/// `arena`.
pub fn parse(comptime T: type, arena: std.mem.Allocator, bytes: []const u8, diag: *Diagnostic) !T {
    var p = toml.Parser(T).init(arena);
    defer p.deinit();
    // The parse result's own arena is a child of `arena`: never freed
    // separately, so the strings stay valid.
    const parsed = p.parseString(bytes) catch |err| {
        diag.message = if (p.error_info) |info| switch (info) {
            .parse => |pos| try std.fmt.allocPrint(arena, "{s} at line {d}, column {d}", .{ @errorName(err), pos.line, pos.pos }),
            .struct_mapping => |path| try std.fmt.allocPrint(arena, "{s} at {s}", .{ @errorName(err), try std.mem.join(arena, ".", path) }),
            .unknown_fields => try std.fmt.allocPrint(arena, "{s}", .{@errorName(err)}),
        } else try std.fmt.allocPrint(arena, "{s}", .{@errorName(err)});
        return error.InvalidConfig;
    };
    return parsed.value;
}

test "a TOML config loads, with defaults" {
    var a: std.heap.ArenaAllocator = .init(std.testing.allocator);
    defer a.deinit();
    var diag: Diagnostic = .{};
    const cfg = try parse(Config, a.allocator(),
        \\request_cache_control = false
        \\port = 8080
        \\cache_size_bytes = 50000
        \\remap_rules_file = "./remap.toml"
        \\plugins = ["ats_log", "http_stats"]
        \\some_future_key = 1
        \\
        \\[cyclone]
        \\volumes = [1]
        \\records = ["proxy.config.http.normalize_ae=2"]
        \\
        \\[[cyclone.spans]]
        \\path = "/dev/sdb"
        \\
        \\[[cyclone.spans]]
        \\path = "/x"
        \\seed = "/dev/sdc"
        \\skip = 8192
    , &diag);
    try std.testing.expect(!cfg.request_cache_control);
    try std.testing.expectEqual(@as(u16, 8080), cfg.port);
    try std.testing.expectEqual(@as(u64, 50000), cfg.cache_size_bytes);
    try std.testing.expectEqual(@as(u32, 30000), cfg.parent_request_timeout_ms);
    try std.testing.expectEqualStrings("http_stats", cfg.plugins[1]);
    const cy = cfg.cyclone.?;
    try std.testing.expectEqual(@as(usize, 2), cy.spans.len);
    try std.testing.expectEqualStrings("/dev/sdc", cy.spans[1].seed.?);
    try std.testing.expectEqual(@as(?u64, 8192), cy.spans[1].skip);
    try std.testing.expectEqual(@as(?[]const u8, null), cy.spans[0].seed);
    try std.testing.expectEqual(@as(i32, 1), cy.volumes.?[0]);
    try std.testing.expectEqual(@as(u32, 8000), cy.avg_obj_size);
    try std.testing.expect(cy.load_directories);
}

test "a TOML error says where" {
    var a: std.heap.ArenaAllocator = .init(std.testing.allocator);
    defer a.deinit();
    var diag: Diagnostic = .{};
    try std.testing.expectError(error.InvalidConfig, parse(Config, a.allocator(), "port = \"x\"\n", &diag));
    try std.testing.expect(std.mem.indexOf(u8, diag.message, "port") != null);
}
