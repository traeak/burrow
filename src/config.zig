//! The grove config file, plus a `cyclone` section for the ATS disk cache
//! tier.
//!
//! TOML is the format (a file ending in `.toml`); any other file is read
//! as Go grove's JSON, so existing config files load unchanged. Both map
//! onto the same fields, and keys this port does not use are ignored.

const std = @import("std");
const toml = @import("toml");

const gib = 1024 * 1024 * 1024;
const mib = 1024 * 1024;

pub const Config = struct {
    /// Honour client `Cache-Control: no-cache` and the like. False protects
    /// origins from clients that would bypass the cache.
    rfc_compliant: bool = true,
    port: u16 = 80,
    https_port: u16 = 443,
    disable_http2: bool = false,
    /// The memory cache, in bytes (a soft limit).
    cache_size_bytes: u64 = gib,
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

    parent_request_timeout_ms: u32 = 30 * 1000,
    parent_request_keep_alive_ms: u32 = 30 * 1000,
    parent_request_max_idle_connections: u32 = 100,
    parent_request_idle_connection_timeout_ms: u32 = 90 * 1000,

    server_idle_timeout_ms: u32 = 10 * 1000,
    server_write_timeout_ms: u32 = 3 * 1000,
    server_read_timeout_ms: u32 = 3 * 1000,

    /// The memory in front of each named disk cache.
    file_mem_bytes: u64 = 100 * mib,

    /// The ATS cache to serve from, read-only.
    cyclone: ?Cyclone = null,

    /// Connections served at once; beyond that, accepting waits.
    max_connections: u32 = 1024,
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

pub const Format = enum {
    toml,
    json,

    /// TOML for a `.toml` file, JSON (Go grove's format) for anything else.
    pub fn of(path: []const u8) Format {
        return if (std.ascii.endsWithIgnoreCase(path, ".toml")) .toml else .json;
    }
};

/// Loads `path`, in the format its name says. Strings point into memory
/// owned by `arena`.
pub fn load(arena: std.mem.Allocator, io: std.Io, path: []const u8, diag: *Diagnostic) !Config {
    const bytes = try std.Io.Dir.cwd().readFileAlloc(io, path, arena, .limited(16 * mib));
    return parse(Config, arena, bytes, Format.of(path), diag);
}

/// Where a config file failed to parse.
pub const Diagnostic = struct {
    message: []const u8 = "",
};

/// Parses `bytes` into `T`, ignoring unknown keys. The result lives in
/// `arena`.
pub fn parse(comptime T: type, arena: std.mem.Allocator, bytes: []const u8, format: Format, diag: *Diagnostic) !T {
    switch (format) {
        .json => return std.json.parseFromSliceLeaky(T, arena, bytes, .{
            .ignore_unknown_fields = true,
            .allocate = .alloc_always,
        }) catch |err| {
            diag.message = try std.fmt.allocPrint(arena, "JSON: {s}", .{@errorName(err)});
            return error.InvalidConfig;
        },
        .toml => {
            var p = toml.Parser(T).init(arena);
            defer p.deinit();
            // The parse result's own arena is a child of `arena`: never
            // freed separately, so the strings stay valid.
            const parsed = p.parseString(bytes) catch |err| {
                diag.message = if (p.error_info) |info| switch (info) {
                    .parse => |pos| try std.fmt.allocPrint(arena, "TOML: {s} at line {d}, column {d}", .{ @errorName(err), pos.line, pos.pos }),
                    .struct_mapping => |path| try std.fmt.allocPrint(arena, "TOML: {s} at {s}", .{ @errorName(err), try std.mem.join(arena, ".", path) }),
                    .unknown_fields => try std.fmt.allocPrint(arena, "TOML: {s}", .{@errorName(err)}),
                } else try std.fmt.allocPrint(arena, "TOML: {s}", .{@errorName(err)});
                return error.InvalidConfig;
            };
            return parsed.value;
        },
    }
}

test "a JSON config (Go grove's) loads, with defaults" {
    var a: std.heap.ArenaAllocator = .init(std.testing.allocator);
    defer a.deinit();
    var diag: Diagnostic = .{};
    const cfg = try parse(Config, a.allocator(),
        \\{ "rfc_compliant": false, "port": 8080, "cache_size_bytes": 50000,
        \\  "remap_rules_file": "./remap.json",
        \\  "plugins": ["ats_log", "http_stats", "if_modified_since", "record_stats"],
        \\  "log_location_error": "/var/log/grove/grove.log",
        \\  "cache_files": { "disk": [ { "path": "/x", "size_bytes": 1 } ] },
        \\  "cyclone": { "spans": [ { "path": "/dev/sdb" }, { "path": "/x", "seed": "/dev/sdc" } ], "volumes": [1] } }
    , .json, &diag);
    try std.testing.expect(!cfg.rfc_compliant);
    try std.testing.expectEqual(@as(u16, 8080), cfg.port);
    try std.testing.expectEqual(@as(u32, 30000), cfg.parent_request_timeout_ms);
    try std.testing.expectEqual(@as(usize, 4), cfg.plugins.len);
    const cy = cfg.cyclone.?;
    try std.testing.expectEqualStrings("/dev/sdc", cy.spans[1].seed.?);
    try std.testing.expectEqual(@as(u32, 8000), cy.avg_obj_size);
}

test "a TOML config loads, with defaults" {
    var a: std.heap.ArenaAllocator = .init(std.testing.allocator);
    defer a.deinit();
    var diag: Diagnostic = .{};
    const cfg = try parse(Config, a.allocator(),
        \\rfc_compliant = false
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
    , .toml, &diag);
    try std.testing.expect(!cfg.rfc_compliant);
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
    try std.testing.expectError(error.InvalidConfig, parse(Config, a.allocator(), "port = \"x\"\n", .toml, &diag));
    try std.testing.expect(std.mem.indexOf(u8, diag.message, "port") != null);
}
