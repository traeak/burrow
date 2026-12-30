//! Remap rules, ported from Go grove's `remap` and `remapdata`: literal
//! prefix matching from client URL to parent URL, the cache key, parent
//! selection, retries and client IP filtering.
//!
//! The rules file is ZON (`remap.zon`). Plugin settings are not read yet.

const std = @import("std");
const cast = @import("cast").cast;
const chash = @import("chash.zig");
const config = @import("config.zig");
const parent = @import("parent.zig");
const rendezvous = @import("rendezvous.zig");
const target = @import("target.zig");

/// How a rule picks a request's parent: by hashing its URL on ATS's ring
/// (`consistent_hash`: the parent ATS would pick) or by rendezvous
/// hashing (`rendezvous`: even by weight, not ATS's choice), or each
/// request the next in turn (`round_robin`).
pub const ParentSelection = enum { consistent_hash, round_robin, rendezvous };

/// Where a request goes on after a parent of one group failed it.
pub const RetryGroup = enum {
    /// To the group's other parents; to the next group once it has asked
    /// them all.
    same,
    /// To the next group each time, and after the last to what is left of
    /// the first.
    next,
};

/// How burrow asks a parent whether it is well, whatever requests it gets
/// (`checks.zig`): `health_check`, a rule's or the top level's.
pub const HealthCheck = struct {
    /// Asked for with GET, at the parent's root: not under its `to`'s own
    /// path. "" for no checks.
    path: []const u8,
    /// From one check to the next.
    interval_ms: u32 = 5000,
    /// For the whole answer.
    timeout_ms: u32 = 2000,
    /// Failed in a row that mark it down.
    failures: u32 = 3,
    /// Passed in a row that have it up again.
    passes: u32 = 2,
    /// The statuses that pass; none given: 200 to 399, as only 4xx and 5xx
    /// say that something is wrong (RFC 9110 §15).
    codes: []const u16 = &.{},

    pub fn accepts(h: *const HealthCheck, status: u16) bool {
        if (h.codes.len == 0) return 200 <= status and status < 400;
        return std.mem.indexOfScalar(u16, h.codes, status) != null;
    }

    pub fn eql(a: *const HealthCheck, b: *const HealthCheck) bool {
        return std.mem.eql(u8, a.path, b.path) and a.interval_ms == b.interval_ms and a.timeout_ms == b.timeout_ms and
            a.failures == b.failures and a.passes == b.passes and std.mem.eql(u16, a.codes, b.codes);
    }

    /// What is wrong with it; null: nothing.
    fn wrong(h: *const HealthCheck) ?[]const u8 {
        if (h.path.len == 0) return null;
        if (h.path[0] != '/') return "path must start with /";
        for (h.path) |c| if (c <= ' ' or 0x7f <= c or c == '#') return "path has a character no request target may have (RFC 9112 3.2)";
        if (h.interval_ms == 0 or h.timeout_ms == 0 or h.failures == 0 or h.passes == 0)
            return "interval_ms, timeout_ms, failures and passes must be above 0";
        for (h.codes) |c| if (c < 200 or 599 < c) return "codes must be 200 to 599";
        return null;
    }
};

/// What a Range request does when nothing is stored for it.
pub const RangeMiss = enum {
    /// Fetch the whole representation (to store it, if it may be and
    /// fits), and send the client its ranges of it. One too large to
    /// store is asked for again with the client's Range.
    full,
    /// Send the client's Range (and its conditionals) to the parent, and
    /// pass the answer on, never stored.
    forward,
};

pub const QueryString = struct {
    /// Pass the query string on to the parent.
    remap: bool = false,
    /// Include the query string in the cache key.
    cache: bool = false,
};

pub const To = struct {
    url: []const u8,
    weight: f64 = 1.0,
    proxy_url: ?[]const u8 = null,
    /// `proxy_url`, parsed: the parent is asked through this proxy.
    proxy: ?parent.Proxy = null,
    /// HTTP/1.1 or HTTP/2 to the parent (`parent.Protocol`).
    protocol: parent.Protocol = .auto,
    timeout_ms: u32,
    /// Time from having a connection to the whole response head; null:
    /// `parent_response_header_timeout_ms` from the config.
    header_timeout_ms: ?u32 = null,
    /// Its group in the rule's `groups`.
    group: u32 = 0,
};

/// Parents that stand in for each other, chosen among by one selection.
pub const Group = struct {
    /// A part of the rule's `to`, which starts there at `first`.
    to: []const To,
    first: usize = 0,
    parent_selection: ParentSelection,
    /// The query is hashed with the path (the rule's `query_string.remap`).
    hash_query: bool = false,
    /// How many of its parents `parent` gives, one after another: not one
    /// of weight 0 on the ring.
    reach: usize = 1,
    /// For `.consistent_hash` parent selection.
    ring: ?chash.Ring = null,
    /// For `.rendezvous` parent selection.
    hrw: ?rendezvous.Rendezvous = null,
    /// Round robin's next turn, shared by every request of the rule.
    rr_next: ?*std.atomic.Value(usize) = null,

    /// Makes what its selection needs: a ring with `gpa`, the rest in
    /// `arena`.
    fn init(g: *Group, gpa: std.mem.Allocator, arena: std.mem.Allocator) !void {
        switch (g.parent_selection) {
            .round_robin => {
                g.rr_next = try arena.create(std.atomic.Value(usize));
                g.rr_next.?.* = .init(0);
                g.reach = g.to.len;
            },
            .consistent_hash => {
                const nodes = try arena.alloc(chash.Ring.Node, g.to.len);
                for (g.to, nodes) |t, *n| n.* = .{ .name = t.url, .proxy_host = if (t.proxy_url) |p| proxyHost(p) else null, .weight = t.weight };
                g.ring = try chash.Ring.init(gpa, nodes, chash.default_replicas);
                g.reach = @max(1, g.ring.?.reach());
            },
            .rendezvous => {
                const names = try arena.alloc([]const u8, g.to.len);
                const weights = try arena.alloc(f64, g.to.len);
                // Named by all that makes it another parent: its URL, and the
                // proxy it is asked through. (The ring, as Go grove, names it by
                // the proxy's host alone.)
                for (g.to, names, weights) |t, *n, *w| {
                    n.* = if (t.proxy_url) |p| try std.mem.concat(arena, u8, &.{ t.url, " via ", p }) else t.url;
                    w.* = t.weight;
                }
                g.hrw = try rendezvous.Rendezvous.init(arena, names, weights);
                g.reach = g.to.len;
            },
        }
    }

    /// Where a request's parents in it start: for round robin the next in turn,
    /// else 0. Taken once per request that comes to it; `parent` counts from it.
    pub fn firstParent(g: *const Group) usize {
        if (g.parent_selection != .round_robin) return 0;
        const next = g.rr_next orelse return 0;
        return next.fetchAdd(1, .monotonic);
    }

    /// The parent to try after `failures` failed ones; `start` is
    /// `firstParent`'s.
    pub fn parent(g: *const Group, path: []const u8, query: []const u8, failures: usize, start: usize) *const To {
        switch (g.parent_selection) {
            .consistent_hash, .rendezvous => {
                // Hashed on the decoded path (Go's `r.URL.Path`), and the
                // raw query if it is passed on.
                var buf: [4096]u8 = undefined;
                var w: std.Io.Writer = .fixed(&buf);
                const name = blk: {
                    percentDecode(&w, path) catch break :blk path;
                    if (g.hash_query and query.len != 0) w.print("?{s}", .{query}) catch break :blk path;
                    break :blk w.buffered();
                };
                return g.parentByKey(name, failures, start);
            },
            // Each request the next parent in turn, each retry the one
            // after; weights are for the hashing ones.
            .round_robin => return &g.to[(start +% failures) % g.to.len],
        }
    }

    /// As `parent`, by `key` (a rules file's `setParentKey`), hashed as it
    /// is: no decoding, and no query added.
    pub fn parentByKey(g: *const Group, key: []const u8, failures: usize, start: usize) *const To {
        switch (g.parent_selection) {
            .consistent_hash => if (g.ring) |ring| {
                if (ring.parent(key, failures)) |i| return &g.to[i];
            },
            .rendezvous => if (g.hrw) |h| return &g.to[h.pick(key, failures)],
            .round_robin => return &g.to[(start +% failures) % g.to.len],
        }
        return &g.to[0];
    }
};

/// A sliced object's block size unless a rule says (docs/slicing.md).
pub const default_slice_bytes: u32 = 4 << 20;
/// The smallest block size a rule may have: smaller, a large object would
/// be millions of records.
pub const min_slice_bytes: u32 = 64 * 1024;

pub const Rule = struct {
    name: []const u8,
    from: []const u8,
    /// `from` as `target.reading` gives it, for `Rules.misread`.
    from_read: []const u8,
    certificate_file: []const u8 = "",
    certificate_key_file: []const u8 = "",
    /// The keys its URLs must be signed with (`url_sig.File`); null: they
    /// need no signature.
    url_sig: ?[]const u8 = null,
    /// The issuers whose Common Access Tokens its requests must have
    /// (`cat.File`); null: they need none.
    cat: ?[]const u8 = null,
    /// The rules that make its stored responses stale
    /// (`revalidate.File`); null: none.
    revalidate: ?[]const u8 = null,
    /// How its responses are compressed (`compress.File`, docs/compress.md);
    /// null: they are not.
    compress: ?[]const u8 = null,
    /// As the config's `connection_close`, for clients that ask for this rule.
    connection_close: bool = false,
    query_string: QueryString = .{},
    /// 0: the global limit.
    concurrent_rule_requests: u32 = 0,
    retry_num: u32,
    /// The DSCP (0-63) the rule's responses to clients carry; rules files
    /// can change it per request.
    dscp: u6 = 0,
    /// The SO_MARK the rule's client connections carry while its responses
    /// go out; rules files can change it per request.
    mark: u32 = 0,
    timeout_ms: u32,
    /// Every parent, group by group.
    to: []const To,
    /// Which of them are asked first, and which only then.
    groups: []const Group = &.{},
    retry_group: RetryGroup = .same,
    allow: []const Cidr = &.{},
    deny: []const Cidr = &.{},
    /// The clients it is for, by a name in the certificate they show, which
    /// a CA of burrow.zon's `client_ca_file` signed (`tls.Identity`): "*"
    /// for any. Null: they need none.
    client_certs: ?[]const []const u8 = null,
    retry_codes: []const u16,
    /// As `retry_codes`, and they count towards marking the parent down.
    down_codes: []const u16 = &.{},
    /// How its parents are checked; null: they are not, for this rule.
    health_check: ?HealthCheck = null,
    /// Which cache stores this rule's objects; "" is the default.
    cache_name: []const u8 = "",
    range_miss: RangeMiss = .full,
    /// An error that may not be stored still answers every request already
    /// waiting for it, instead of each asking the parent
    /// (`rfc.mayShareError`).
    share_errors: bool = false,
    /// Responses that set a cookie are stored as any other, and every
    /// client gets the same one (`Request.cookieForbids`).
    store_set_cookie: bool = false,
    /// Responses longer than one block (`slice_bytes`) are kept as blocks
    /// spread over the stores of the cache's disk tier (docs/slicing.md),
    /// not whole; the cache must have one.
    slice: bool = false,
    /// A sliced object's block size: at least `min_slice_bytes`.
    slice_bytes: u32 = default_slice_bytes,
    /// The rule's own rules file (burrow rules), run after the top-level
    /// one; null for none.
    rules_file: ?[]const u8 = null,
    /// The rule's own plugins, run after its rules file.
    plugins: []const PluginRef = &.{},

    pub fn allowed(r: *const Rule, ip: Ip) bool {
        return allowedBy(r.allow, r.deny, ip);
    }

    /// The URL the cache is keyed on: the first parent's URL with the path
    /// after `from`, without the query unless `query_string.cache` (as ATS
    /// keys on the URL after its own remap).
    pub fn cacheUrl(r: *const Rule, arena: std.mem.Allocator, from_uri: []const u8) ![]const u8 {
        var uri = try join(arena, r.to[0].url, from_uri[r.from.len..]);
        if (!r.query_string.cache) {
            if (std.mem.indexOfScalar(u8, uri, '?')) |i| uri = uri[0..i];
        }
        return uri;
    }

    /// Go grove's cache key: `METHOD:URL`, HEAD sharing GET's key.
    pub fn cacheKey(r: *const Rule, arena: std.mem.Allocator, method: []const u8, from_uri: []const u8) ![]const u8 {
        const m = if (std.mem.eql(u8, method, "HEAD")) "GET" else method;
        return std.mem.concat(arena, u8, &.{ m, ":", try r.cacheUrl(arena, from_uri) });
    }

    /// The retries after which every group has been asked, with no parent
    /// known to be down.
    pub fn retriesForGroups(r: *const Rule) usize {
        if (r.groups.len == 0) return 0;
        const before = r.groups[0 .. r.groups.len - 1];
        if (r.retry_group == .next) return before.len;
        var n: usize = 0;
        for (before) |g| n += g.reach;
        return n;
    }

    /// The URI to request from `to`.
    pub fn parentUri(r: *const Rule, arena: std.mem.Allocator, to: *const To, from_uri: []const u8) ![]const u8 {
        var uri = try join(arena, to.url, from_uri[r.from.len..]);
        if (!r.query_string.remap) {
            if (std.mem.indexOfScalar(u8, uri, '?')) |i| uri = uri[0..i];
        }
        return uri;
    }

    pub fn isRetryCode(codes: []const u16, code: u16) bool {
        return std.mem.indexOfScalar(u16, codes, code) != null;
    }
};

pub const Rules = struct {
    rules: []const Rule,
    /// The rules file every rule runs first; null for none.
    rules_file: ?[]const u8 = null,
    /// The plugins every rule runs, after that rules file and before the
    /// rule's own.
    plugins: []const PluginRef = &.{},
    /// Who may read the stats endpoints.
    stats_allow: []const Cidr = &.{},
    stats_deny: []const Cidr = &.{},
    /// As `Rule.client_certs`.
    stats_client_certs: ?[]const []const u8 = null,

    /// The first rule whose `from` prefixes `uri` (`scheme://host/path?q`,
    /// its host as `target.resolve` or `target.normalize` gives it).
    pub fn find(rs: *const Rules, uri: []const u8) ?*const Rule {
        for (rs.rules) |*r| if (prefixes(r.from, uri)) return r;
        return null;
    }

    /// Whether `uri`, which `rule` is found for, may be read by the
    /// parent as one of another rule: `//admin/` or `/%61dmin/`, say, where
    /// a rule is for `/admin/`. Who may ask, and all else that rule says,
    /// would then not hold. Also where it has a dot segment, which may
    /// leave what a rules file looks at, or the path of a `to`; clients
    /// take them out before they ask (RFC 3986 §5.2.4).
    pub fn misread(rs: *const Rules, arena: std.mem.Allocator, uri: []const u8, rule: *const Rule) error{OutOfMemory}!bool {
        if (target.test_any_reading or !target.hasReadings(uri)) return false;
        if (target.hasDotSegment(target.pathPart(uri))) return true;
        const read = try target.reading(arena, uri);
        for (rs.rules) |*r| if (prefixes(r.from_read, read)) return r != rule;
        return true;
    }

    pub fn statsAllowed(rs: *const Rules, ip: Ip) bool {
        return allowedBy(rs.stats_allow, rs.stats_deny, ip);
    }

    pub fn deinit(rs: *Rules, gpa: std.mem.Allocator) void {
        for (rs.rules) |*r| freeRings(gpa, r);
    }
};

fn freeRings(gpa: std.mem.Allocator, r: *const Rule) void {
    for (r.groups) |*g| if (g.ring) |*ring| @constCast(ring).deinit(gpa);
}

/// Whether `from` prefixes `uri`, its host and port whole: a `from` that
/// ends with them (`http://a.test`) is no prefix of a longer name
/// (`http://a.test.evil.test/`) or of another port (`http://a.test:81/`).
/// What is left of `uri` would otherwise go on from the parent's host.
fn prefixes(from: []const u8, uri: []const u8) bool {
    if (!std.mem.startsWith(u8, uri, from)) return false;
    if (from.len == uri.len or hasPath(from)) return true;
    return uri[from.len] == '/' or uri[from.len] == '?';
}

/// Whether `url` goes on past its authority.
fn hasPath(url: []const u8) bool {
    const sep = std.mem.indexOf(u8, url, "://") orelse return false;
    return std.mem.indexOfAny(u8, url[sep + 3 ..], "/?#") != null;
}

/// `base` (a `to` URL) with `rest`, what follows a rule's `from`, after
/// it. The host stays `base`'s whatever `rest` is: where `base` ends
/// with it and `rest` starts neither a path nor a query, a slash goes
/// between (`from` `http://a/v1` or `http://a/`, asked for `/v1@b/` or
/// `/@b/`).
pub fn join(arena: std.mem.Allocator, base: []const u8, rest: []const u8) ![]const u8 {
    const open = rest.len != 0 and rest[0] != '/' and rest[0] != '?' and !hasPath(base);
    return std.mem.concat(arena, u8, &.{ base, if (open) "/" else "", rest });
}

fn allowedBy(allow: []const Cidr, deny: []const Cidr, ip: Ip) bool {
    for (deny) |n| if (n.contains(ip)) return false;
    if (allow.len == 0) return true;
    for (allow) |n| if (n.contains(ip)) return true;
    return false;
}

/// An address as 16 bytes, IPv4 mapped into IPv6 (::ffff:a.b.c.d), so an
/// IPv4 network matches a v4-mapped client as Go's `IPNet.Contains` does.
pub const Ip = struct {
    bytes: [16]u8,

    pub fn fromAddress(a: std.Io.net.IpAddress) Ip {
        return switch (a) {
            .ip4 => |v4| fromV4(v4.bytes),
            .ip6 => |v6| .{ .bytes = v6.bytes },
        };
    }

    /// The address an IPv4-mapped one stands for, or the IPv6 one.
    pub fn toAddress(ip: Ip) std.Io.net.IpAddress {
        const mapped = std.mem.eql(u8, ip.bytes[0..12], &[_]u8{ 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff });
        if (mapped) return .{ .ip4 = .{ .bytes = ip.bytes[12..16].*, .port = 0 } };
        return .{ .ip6 = .{ .bytes = ip.bytes, .port = 0 } };
    }

    pub fn fromV4(b: [4]u8) Ip {
        var ip: Ip = .{ .bytes = @splat(0) };
        ip.bytes[10] = 0xff;
        ip.bytes[11] = 0xff;
        @memcpy(ip.bytes[12..], &b);
        return ip;
    }

    pub fn parse(text: []const u8) !Ip {
        return fromAddress(try std.Io.net.IpAddress.parse(text, 0));
    }
};

pub const Cidr = struct {
    ip: Ip,
    /// Prefix length over the 16 bytes.
    bits: u8,

    pub fn parse(text: []const u8) !Cidr {
        const slash = std.mem.indexOfScalar(u8, text, '/') orelse return error.InvalidCidr;
        const addr = std.Io.net.IpAddress.parse(text[0..slash], 0) catch return error.InvalidCidr;
        const len = std.fmt.parseInt(u8, text[slash + 1 ..], 10) catch return error.InvalidCidr;
        const v4 = addr == .ip4;
        if (len > @as(u8, if (v4) 32 else 128)) return error.InvalidCidr;
        var c: Cidr = .{ .ip = .fromAddress(addr), .bits = if (v4) len + 96 else len };
        // Keep only the network part, as Go's ParseCIDR does.
        for (&c.ip.bytes, 0..) |*b, i| b.* &= maskByte(c.bits, i);
        return c;
    }

    pub fn contains(c: Cidr, ip: Ip) bool {
        for (c.ip.bytes, ip.bytes, 0..) |n, a, i| if (a & maskByte(c.bits, i) != n) return false;
        return true;
    }

    fn maskByte(bits: u8, i: usize) u8 {
        const start = i * 8;
        if (bits >= start + 8) return 0xff;
        if (bits <= start) return 0;
        const keep: u3 = @intCast(bits - start);
        return ~(cast(u8, 0xff) >> keep);
    }
};

// The rules file, as written.

const ToFile = struct {
    url: []const u8,
    weight: ?f64 = null,
    /// Refused when set: one request's retries run across the rule's
    /// parents, so they are the rule's (or the top level's) to set.
    retry_num: ?u32 = null,
    proxy_url: ?[]const u8 = null,
    protocol: parent.Protocol = .auto,
    timeout_ms: ?u32 = null,
    header_timeout_ms: ?u32 = null,
    /// Refused when set, as `retry_num`.
    retry_codes: ?[]const u16 = null,
};

const GroupFile = struct {
    to: []const ToFile = &.{},
    /// Null: the rule's.
    parent_selection: ?ParentSelection = null,
};

const RuleFile = struct {
    name: []const u8 = "",
    from: []const u8,
    certificate_file: []const u8 = "",
    certificate_key_file: []const u8 = "",
    url_sig: ?[]const u8 = null,
    cat: ?[]const u8 = null,
    revalidate: ?[]const u8 = null,
    compress: ?[]const u8 = null,
    connection_close: bool = false,
    query_string: QueryString = .{},
    concurrent_rule_requests: u32 = 0,
    retry_num: ?u32 = null,
    dscp: u6 = 0,
    mark: u32 = 0,
    timeout_ms: ?u32 = null,
    header_timeout_ms: ?u32 = null,
    parent_selection: ?ParentSelection = null,
    /// Its parents: a list, or `groups` of them in the order they are asked.
    to: []const ToFile = &.{},
    groups: []const GroupFile = &.{},
    retry_group: ?RetryGroup = null,
    allow: []const []const u8 = &.{},
    deny: []const []const u8 = &.{},
    client_certs: ?[]const []const u8 = null,
    retry_codes: ?[]const u16 = null,
    down_codes: ?[]const u16 = null,
    health_check: ?HealthCheck = null,
    cache_name: ?[]const u8 = null,
    range_miss: ?RangeMiss = null,
    share_errors: ?bool = null,
    store_set_cookie: ?bool = null,
    slice: ?bool = null,
    slice_bytes: ?u32 = null,
    rules_file: ?[]const u8 = null,
    plugins: []const PluginRef = &.{},
};

/// A plugin a rule runs (docs/plugins.md): a library in `plugin_dir`, and
/// the string its instance is made with.
pub const PluginRef = struct {
    file: []const u8,
    config: []const u8 = "",
};

const StatsFile = struct {
    allow: []const []const u8 = &.{},
    deny: []const []const u8 = &.{},
    client_certs: ?[]const []const u8 = null,
};

/// The rules file as written (ZON or JSON), before it is checked.
pub const RulesFile = struct {
    retry_num: ?u32 = null,
    rules: []const RuleFile = &.{},
    retry_codes: ?[]const u16 = null,
    down_codes: ?[]const u16 = null,
    health_check: ?HealthCheck = null,
    timeout_ms: ?u32 = null,
    header_timeout_ms: ?u32 = null,
    parent_selection: ?ParentSelection = null,
    retry_group: ?RetryGroup = null,
    range_miss: ?RangeMiss = null,
    share_errors: ?bool = null,
    store_set_cookie: ?bool = null,
    slice: ?bool = null,
    slice_bytes: ?u32 = null,
    rules_file: ?[]const u8 = null,
    plugins: []const PluginRef = &.{},
    stats: StatsFile = .{},
};

pub const LoadError = error{InvalidRules};

/// Why loading failed, for the message: where, when the file isn't valid
/// ZON for the rules (`line` 0 otherwise), and what.
pub const Diagnostic = struct {
    line: u32 = 0,
    column: u32 = 0,
    message: []const u8 = "",
};

/// Loads and checks the rules file, ZON or JSON by its name. Everything
/// but the hash rings lives in `arena`; rings are allocated with `gpa`
/// (see `Rules.deinit`).
pub fn load(gpa: std.mem.Allocator, arena: std.mem.Allocator, io: std.Io, path: []const u8, diag: *Diagnostic) !Rules {
    const bytes = try std.Io.Dir.cwd().readFileAlloc(io, path, arena, .limited(256 * 1024 * 1024));
    return parseAs(gpa, arena, config.formatOf(path), bytes, diag);
}

/// `parseAs` for ZON.
pub fn parse(gpa: std.mem.Allocator, arena: std.mem.Allocator, bytes: []const u8, diag: *Diagnostic) !Rules {
    return parseAs(gpa, arena, .zon, bytes, diag);
}

/// Parses and checks rules in `format` (ZON or JSON).
pub fn parseAs(gpa: std.mem.Allocator, arena: std.mem.Allocator, format: config.Format, bytes: []const u8, diag: *Diagnostic) !Rules {
    var cdiag: config.Diagnostic = .{};
    const j = config.parseAs(RulesFile, format, arena, bytes, &cdiag) catch |err| switch (err) {
        error.InvalidConfig => {
            diag.* = .{ .line = cdiag.line, .column = cdiag.column, .message = cdiag.message };
            return error.InvalidRules;
        },
        else => return err,
    };

    if (j.retry_codes) |codes| for (codes) |c| if (!validCode(c)) return fail(diag, arena, "retry code invalid: {d}", .{c});

    if (j.down_codes) |codes| for (codes) |c| if (!validDownCode(c)) return fail(diag, arena, "down code invalid: {d}: 500 to 599", .{c});
    if (j.health_check) |*h| if (h.wrong()) |why| return fail(diag, arena, "health_check: {s}", .{why});

    var out: Rules = .{ .rules = &.{}, .rules_file = nonEmpty(j.rules_file), .plugins = j.plugins };
    out.stats_allow = try cidrs(arena, j.stats.allow, diag);
    out.stats_deny = try cidrs(arena, j.stats.deny, diag);
    if (j.stats.client_certs) |names| if (wrongNames(names)) |why| return fail(diag, arena, "stats: client_certs: {s}", .{why});
    out.stats_client_certs = j.stats.client_certs;

    const rules = try arena.alloc(Rule, j.rules.len);
    var built: usize = 0;
    errdefer for (rules[0..built]) |*r| freeRings(gpa, r);
    for (j.rules, rules) |jr, *r| {
        const rule_ps = jr.parent_selection orelse j.parent_selection;
        const one_group = [_]GroupFile{.{ .to = jr.to }};
        const file_groups: []const GroupFile = if (jr.groups.len != 0) jr.groups else &one_group;
        for (file_groups) |fg| if (fg.parent_selection == null and rule_ps == null)
            return fail(diag, arena, "rule {s}: no parent_selection - must be set at the top level or in the rule", .{jr.name});
        const retry_codes = jr.retry_codes orelse j.retry_codes orelse
            return fail(diag, arena, "rule {s}: no retry_codes - must be set at the top level or in the rule", .{jr.name});
        if (jr.retry_codes) |codes| for (codes) |c| if (!validCode(c)) return fail(diag, arena, "rule {s}: retry code invalid: {d}", .{ jr.name, c });
        if (jr.down_codes) |codes| for (codes) |c| if (!validDownCode(c)) return fail(diag, arena, "rule {s}: down code invalid: {d}: 500 to 599", .{ jr.name, c });
        if (jr.health_check) |*h| if (h.wrong()) |why| return fail(diag, arena, "rule {s}: health_check: {s}", .{ jr.name, why });
        const health_check = jr.health_check orelse j.health_check;
        const from = target.normalize(arena, jr.from) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => return fail(diag, arena, "rule {s}: from must be http:// or https://, a host, and a port and path if any: {s}", .{ jr.name, jr.from }),
        };
        if (jr.client_certs) |names| {
            if (wrongNames(names)) |why| return fail(diag, arena, "rule {s}: client_certs: {s}", .{ jr.name, why });
            if (!std.mem.startsWith(u8, from, "https://")) return fail(diag, arena, "rule {s}: client_certs needs an https:// from: plain HTTP has no certificates", .{jr.name});
        }
        if (jr.groups.len != 0 and jr.to.len != 0) return fail(diag, arena, "rule {s}: both to and groups - its parents are in one of them", .{jr.name});
        var parents: usize = 0;
        for (file_groups, 0..) |fg, gi| {
            if (fg.to.len == 0) return if (jr.groups.len == 0)
                fail(diag, arena, "rule {s}: no to - must have at least one parent", .{jr.name})
            else
                fail(diag, arena, "rule {s}: group {d}: no to - must have at least one parent", .{ jr.name, gi });
            parents += fg.to.len;
        }
        const range_miss = jr.range_miss orelse j.range_miss orelse .full;
        const slice_bytes = jr.slice_bytes orelse j.slice_bytes orelse default_slice_bytes;
        if (slice_bytes < min_slice_bytes) return fail(diag, arena, "rule {s}: slice_bytes must be at least {d}", .{ jr.name, min_slice_bytes });
        const rule_timeout = jr.timeout_ms orelse j.timeout_ms;
        const rule_header_timeout = jr.header_timeout_ms orelse j.header_timeout_ms;
        const retry_num = jr.retry_num orelse j.retry_num orelse
            return fail(diag, arena, "rule {s}: no retry_num - must be set at the top level or in the rule", .{jr.name});

        const tos = try arena.alloc(To, parents);
        const groups = try arena.alloc(Group, file_groups.len);
        var first: usize = 0;
        for (file_groups, groups, 0..) |fg, *g, gi| {
            const own = tos[first..][0..fg.to.len];
            g.* = .{ .to = own, .first = first, .parent_selection = fg.parent_selection orelse rule_ps.?, .hash_query = jr.query_string.remap };
            for (fg.to, own) |jt, *t| {
                // A request's retries move from parent to parent, so a
                // parent's own count or codes would have no clear meaning.
                if (jt.retry_num != null or jt.retry_codes != null)
                    return fail(diag, arena, "to {s}: retry_num and retry_codes belong to the rule or the top level, not a to", .{jt.url});
                const timeout = jt.timeout_ms orelse rule_timeout orelse
                    return fail(diag, arena, "to {s}: no timeout_ms - must be set at the top level, in the rule, or in the to", .{jt.url});
                const proxy_url = nonEmpty(jt.proxy_url);
                const proxy = if (proxy_url) |p| try parseProxy(arena, jt.url, p, diag) else null;
                // Through a proxy, an http parent's requests go to the proxy,
                // in HTTP/1.1; only an https parent's tunnel can carry HTTP/2.
                if (jt.protocol == .http2 and proxy != null and !std.ascii.startsWithIgnoreCase(jt.url, "https://"))
                    return fail(diag, arena, "to {s}: protocol http2 through proxy_url needs an https parent", .{jt.url});
                t.* = .{ .url = jt.url, .weight = jt.weight orelse 1.0, .proxy_url = proxy_url, .proxy = proxy, .protocol = jt.protocol, .timeout_ms = timeout, .header_timeout_ms = jt.header_timeout_ms orelse rule_header_timeout, .group = cast(u32, gi) };
                // One request asks each parent once, and it has one count.
                for (tos[0..first]) |o| if (std.mem.eql(u8, o.url, t.url) and std.mem.eql(u8, if (o.proxy) |p| p.name else "", if (proxy) |p| p.name else ""))
                    return fail(diag, arena, "to {s}: in two groups of rule {s}", .{ jt.url, jr.name });
            }
            first += own.len;
        }

        r.* = .{
            .name = jr.name,
            .from = from,
            .from_read = try target.reading(arena, from),
            .certificate_file = jr.certificate_file,
            .certificate_key_file = jr.certificate_key_file,
            .url_sig = nonEmpty(jr.url_sig),
            .cat = nonEmpty(jr.cat),
            .revalidate = nonEmpty(jr.revalidate),
            .compress = nonEmpty(jr.compress),
            .connection_close = jr.connection_close,
            .query_string = jr.query_string,
            .concurrent_rule_requests = jr.concurrent_rule_requests,
            // Go grove leaves these nil when unset and fails at request
            // time; the to-level check above already guarantees a value.
            .retry_num = retry_num,
            .dscp = jr.dscp,
            .mark = jr.mark,
            .timeout_ms = rule_timeout orelse tos[0].timeout_ms,
            .to = tos,
            .groups = groups,
            .retry_group = jr.retry_group orelse j.retry_group orelse .same,
            .allow = try cidrs(arena, jr.allow, diag),
            .deny = try cidrs(arena, jr.deny, diag),
            .client_certs = jr.client_certs,
            .retry_codes = retry_codes,
            .down_codes = jr.down_codes orelse j.down_codes orelse &.{},
            .health_check = if (health_check) |h| (if (h.path.len == 0) null else h) else null,
            .cache_name = jr.cache_name orelse "",
            .range_miss = range_miss,
            .share_errors = jr.share_errors orelse j.share_errors orelse false,
            .store_set_cookie = jr.store_set_cookie orelse j.store_set_cookie orelse false,
            .slice = jr.slice orelse j.slice orelse false,
            .slice_bytes = slice_bytes,
            .rules_file = nonEmpty(jr.rules_file),
            .plugins = jr.plugins,
        };
        built += 1;
        for (groups) |*g| try g.init(gpa, arena);
    }
    out.rules = rules;
    return out;
}

/// What is wrong with a `client_certs` list, if anything. An empty one
/// could be meant as anyone or as no one.
fn wrongNames(names: []const []const u8) ?[]const u8 {
    if (names.len == 0) return "empty - give the names, or \"*\" for any certificate of client_ca_file's";
    for (names) |n| {
        if (n.len == 0) return "an empty name";
        if (std.mem.eql(u8, n, "*")) continue;
        // To OpenSSL, a dot first is any name under it.
        if (n[0] == '.' or std.mem.indexOfScalar(u8, n, '*') != null) return "names are whole - \"*\" alone is any";
    }
    return null;
}

/// `%XX` decoding as Go's URL parser does for the path; `+` stays.
fn percentDecode(w: *std.Io.Writer, s: []const u8) !void {
    var i: usize = 0;
    while (i < s.len) : (i += 1) {
        if (s[i] == '%' and i + 2 < s.len) {
            if (std.fmt.parseInt(u8, s[i + 1 .. i + 3], 16)) |b| {
                try w.writeByte(b);
                i += 2;
                continue;
            } else |_| {}
        }
        try w.writeByte(s[i]);
    }
}

fn fail(d: *Diagnostic, a: std.mem.Allocator, comptime fmt: []const u8, args: anytype) LoadError {
    d.message = std.fmt.allocPrint(a, fmt, args) catch "out of memory";
    return error.InvalidRules;
}

fn parseProxy(arena: std.mem.Allocator, url: []const u8, proxy_url: []const u8, diag: *Diagnostic) (LoadError || std.mem.Allocator.Error)!parent.Proxy {
    return parent.Proxy.parse(arena, proxy_url) catch |err| switch (err) {
        error.OutOfMemory => error.OutOfMemory,
        error.ProxySchemeUnsupported => fail(diag, arena, "to {s}: proxy_url must be an http:// proxy", .{url}),
        error.ProxyUrlInvalid => fail(diag, arena, "to {s}: proxy_url must be http://[user:password@]host[:port]", .{url}),
    };
}

/// The host of a proxy URL (Go's `url.Hostname()`): no scheme, port or
/// brackets.
fn proxyHost(url: []const u8) []const u8 {
    var s = url;
    if (std.mem.indexOf(u8, s, "://")) |i| s = s[i + 3 ..];
    if (std.mem.indexOfAny(u8, s, "/?#")) |i| s = s[0..i];
    if (std.mem.lastIndexOfScalar(u8, s, '@')) |i| s = s[i + 1 ..];
    if (s.len > 0 and s[0] == '[') {
        if (std.mem.indexOfScalar(u8, s, ']')) |i| return s[1..i];
    }
    if (std.mem.lastIndexOfScalar(u8, s, ':')) |i| return s[0..i];
    return s;
}

fn nonEmpty(s: ?[]const u8) ?[]const u8 {
    const v = s orelse return null;
    return if (v.len == 0) null else v;
}

fn validCode(c: u16) bool {
    return c >= 100 and c <= 599;
}

/// A 4xx is about the request (RFC 9110 §15.5): were it one of these, any
/// client could have a parent marked down.
fn validDownCode(c: u16) bool {
    return 500 <= c and c <= 599;
}

fn cidrs(arena: std.mem.Allocator, texts: []const []const u8, diag: *Diagnostic) ![]const Cidr {
    var out: std.ArrayList(Cidr) = .empty;
    for (texts) |t| {
        const s = std.mem.trim(u8, t, " \t");
        if (s.len == 0) continue;
        try out.append(arena, Cidr.parse(s) catch {
            diag.message = try std.fmt.allocPrint(arena, "error parsing CIDR '{s}'", .{s});
            return error.InvalidRules;
        });
    }
    return out.items;
}

const testing = std.testing;

test "rules" {
    var a: std.heap.ArenaAllocator = .init(testing.allocator);
    defer a.deinit();
    var diag: Diagnostic = .{};
    var rs = parse(testing.allocator, a.allocator(),
        \\.{
        \\    .retry_num = 2,
        \\    .timeout_ms = 5000,
        \\    .retry_codes = .{ 500, 502 },
        \\    .parent_selection = .consistent_hash,
        \\    .stats = .{ .allow = .{"127.0.0.1/32"} },
        \\    .rules = .{
        \\        .{
        \\            .name = "r",
        \\            .from = "http://localhost:8080",
        \\            .allow = .{ "10.0.0.0/8", "::1/128" },
        \\            .query_string = .{ .remap = false, .cache = true },
        \\            .connection_close = true,
        \\            .to = .{
        \\                .{ .url = "https://www.example.com" },
        \\                .{ .url = "https://b.example.com", .weight = 0.5 },
        \\            },
        \\        },
        \\    },
        \\}
    , &diag) catch |err| {
        std.debug.print("{d}:{d}: {s}\n", .{ diag.line, diag.column, diag.message });
        return err;
    };
    defer rs.deinit(testing.allocator);
    const r = rs.find("http://localhost:8080/a/b?x=1").?;
    const ar = a.allocator();
    try testing.expectEqualStrings("GET:https://www.example.com/a/b?x=1", try r.cacheKey(ar, "GET", "http://localhost:8080/a/b?x=1"));
    try testing.expect(r.connection_close);
    try testing.expectEqual(cast(u32, 2), r.retry_num);
    try testing.expectEqual(cast(usize, 1024 + 512), r.groups[0].ring.?.points.len);
    try testing.expectEqualSlices(u16, &.{ 500, 502 }, r.retry_codes);
    try testing.expect(r.allowed(try Ip.parse("::1")));
    try testing.expect(rs.statsAllowed(try Ip.parse("127.0.0.1")));
    try testing.expect(!rs.statsAllowed(try Ip.parse("127.0.0.2")));
}

test "retry_num and retry_codes: the rule's or the top level's, never a to's" {
    var a: std.heap.ArenaAllocator = .init(testing.allocator);
    defer a.deinit();
    const cases = [_]struct { zon: []const u8, json: []const u8, message: []const u8 }{
        .{
            .zon = ".{ .retry_num = 1, .timeout_ms = 1, .retry_codes = .{}, .parent_selection = .round_robin, .rules = .{.{ .from = \"http://a\", .to = .{.{ .url = \"http://p\", .retry_num = 2 }} }} }",
            .json = "{ \"retry_num\": 1, \"timeout_ms\": 1, \"retry_codes\": [], \"parent_selection\": \"round_robin\", \"rules\": [{ \"from\": \"http://a\", \"to\": [{ \"url\": \"http://p\", \"retry_num\": 2 }] }] }",
            .message = "to http://p: retry_num and retry_codes belong to the rule or the top level, not a to",
        },
        .{
            .zon = ".{ .retry_num = 1, .timeout_ms = 1, .retry_codes = .{}, .parent_selection = .round_robin, .rules = .{.{ .from = \"http://a\", .to = .{.{ .url = \"http://p\", .retry_codes = .{503} }} }} }",
            .json = "{ \"retry_num\": 1, \"timeout_ms\": 1, \"retry_codes\": [], \"parent_selection\": \"round_robin\", \"rules\": [{ \"from\": \"http://a\", \"to\": [{ \"url\": \"http://p\", \"retry_codes\": [503] }] }] }",
            .message = "to http://p: retry_num and retry_codes belong to the rule or the top level, not a to",
        },
        .{
            .zon = ".{ .timeout_ms = 1, .retry_codes = .{}, .parent_selection = .round_robin, .rules = .{.{ .name = \"r\", .from = \"http://a\", .to = .{.{ .url = \"http://p\" }} }} }",
            .json = "{ \"timeout_ms\": 1, \"retry_codes\": [], \"parent_selection\": \"round_robin\", \"rules\": [{ \"name\": \"r\", \"from\": \"http://a\", \"to\": [{ \"url\": \"http://p\" }] }] }",
            .message = "rule r: no retry_num - must be set at the top level or in the rule",
        },
        .{
            .zon = ".{ .retry_num = 1, .timeout_ms = 1, .parent_selection = .round_robin, .rules = .{.{ .name = \"r\", .from = \"http://a\", .to = .{.{ .url = \"http://p\" }} }} }",
            .json = "{ \"retry_num\": 1, \"timeout_ms\": 1, \"parent_selection\": \"round_robin\", \"rules\": [{ \"name\": \"r\", \"from\": \"http://a\", \"to\": [{ \"url\": \"http://p\" }] }] }",
            .message = "rule r: no retry_codes - must be set at the top level or in the rule",
        },
    };
    for (cases) |c| for ([_]struct { config.Format, []const u8 }{ .{ .zon, c.zon }, .{ .json, c.json } }) |f| {
        var diag: Diagnostic = .{};
        try testing.expectError(error.InvalidRules, parseAs(testing.allocator, a.allocator(), f[0], f[1], &diag));
        try testing.expectEqualStrings(c.message, diag.message);
    };
    // The rule's own values win over the top level's.
    var diag: Diagnostic = .{};
    var rs = try parse(testing.allocator, a.allocator(),
        \\.{ .retry_num = 1, .timeout_ms = 1, .retry_codes = .{500}, .parent_selection = .round_robin, .rules = .{
        \\    .{ .from = "http://a", .retry_num = 3, .retry_codes = .{ 502, 503 }, .to = .{ .{ .url = "http://p" }, .{ .url = "http://q" } } },
        \\    .{ .from = "http://b", .to = .{.{ .url = "http://p" }} },
        \\} }
    , &diag);
    defer rs.deinit(testing.allocator);
    try testing.expectEqual(cast(u32, 3), rs.rules[0].retry_num);
    try testing.expectEqualSlices(u16, &.{ 502, 503 }, rs.rules[0].retry_codes);
    try testing.expectEqual(cast(u32, 1), rs.rules[1].retry_num);
    try testing.expectEqualSlices(u16, &.{500}, rs.rules[1].retry_codes);
}

test "a rule's host is matched whole, and what follows from never changes the parent's" {
    var a: std.heap.ArenaAllocator = .init(testing.allocator);
    defer a.deinit();
    const ar = a.allocator();
    var diag: Diagnostic = .{};
    var rs = try parse(testing.allocator, ar,
        \\.{ .retry_num = 0, .timeout_ms = 1, .retry_codes = .{}, .parent_selection = .round_robin,
        \\   .rules = .{
        \\    .{ .name = "host", .from = "http://a.test", .to = .{.{ .url = "http://p" }} },
        \\    .{ .name = "slash", .from = "http://b.test/", .to = .{.{ .url = "http://p" }} },
        \\    .{ .name = "path", .from = "http://c.test/v1", .to = .{.{ .url = "http://p" }} },
        \\    .{ .name = "under", .from = "http://d.test/v1", .to = .{.{ .url = "http://p/base" }} },
        \\    .{ .name = "port", .from = "http://e.test:80", .to = .{.{ .url = "http://p" }} },
        \\} }
    , &diag);
    defer rs.deinit(testing.allocator);
    const found = [_]struct { []const u8, []const u8, []const u8 }{
        .{ "http://a.test/x", "host", "http://p/x" },
        .{ "http://a.test", "host", "http://p" },
        .{ "http://b.test/x", "slash", "http://p/x" },
        .{ "http://b.test/@evil.test/x", "slash", "http://p/@evil.test/x" },
        .{ "http://c.test/v1/x", "path", "http://p/x" },
        .{ "http://c.test/v1@evil.test/x", "path", "http://p/@evil.test/x" },
        .{ "http://c.test/v1.evil.test/x", "path", "http://p/.evil.test/x" },
        .{ "http://c.test/v1:81/x", "path", "http://p/:81/x" },
        .{ "http://d.test/v1/x", "under", "http://p/base/x" },
        .{ "http://d.test/v10", "under", "http://p/base0" },
        .{ "http://e.test/x", "port", "http://p/x" },
    };
    for (found) |c| {
        const r = rs.find(c[0]) orelse return error.TestUnexpectedResult;
        try testing.expectEqualStrings(c[1], r.name);
        try testing.expectEqualStrings(c[2], try r.parentUri(ar, &r.to[0], c[0]));
        try testing.expectEqualStrings(c[2], try r.cacheUrl(ar, c[0]));
    }
    for ([_][]const u8{ "http://a.test.evil.test/x", "http://a.test:81/x", "http://a.test@evil.test/x", "http://a.tests/", "http://a.test*", "https://a.test/x" }) |u|
        try testing.expectEqual(null, rs.find(u));
    // Negative control: put together as they are, the parent is another.
    try testing.expectEqualStrings("http://p@evil.test/x", try std.mem.concat(ar, u8, &.{ "http://p", "http://c.test/v1@evil.test/x"["http://c.test/v1".len..] }));
}

test "a path that may be read as another rule's" {
    var a: std.heap.ArenaAllocator = .init(testing.allocator);
    defer a.deinit();
    const ar = a.allocator();
    var diag: Diagnostic = .{};
    var rs = try parse(testing.allocator, ar,
        \\.{ .retry_num = 0, .timeout_ms = 1, .retry_codes = .{}, .parent_selection = .round_robin,
        \\   .rules = .{
        \\    .{ .name = "admin", .from = "http://a.test/admin", .to = .{.{ .url = "http://p" }} },
        \\    .{ .name = "odd", .from = "http://a.test/o%20d;1//x/", .to = .{.{ .url = "http://p" }} },
        \\    .{ .name = "all", .from = "http://a.test", .to = .{.{ .url = "http://p" }} },
        \\} }
    , &diag);
    defer rs.deinit(testing.allocator);
    for ([_]struct { []const u8, bool }{
        .{ "/admin/x", false },
        .{ "/admin/%61//b/c;d", false },
        .{ "/x", false },
        .{ "//x//y", false },
        .{ "/x/y%2fz", false },
        .{ "/x/...", false },
        // Dots, whichever rule it is then.
        .{ "/x/../y", true },
        .{ "/admin/./x", true },
        .{ "/admin/%2e%2e", true },
        .{ "/x?u=//admin/../%61", false },
        .{ "/o%20d;1//x/y", false },
        .{ "/.well-known/admin", false },
        .{ "//admin/x", true },
        .{ "/%61dmin/x", true },
        .{ "/%2fadmin/x", true },
        .{ "/./admin/x", true },
        .{ "/x/../admin/x", true },
        .{ "/x/..%2fadmin/x", true },
        .{ "/x/..;/admin/x", true },
        .{ "/;/admin/x", true },
        .{ "/\\admin/x", true },
        .{ "/admin/../x", true },
    }) |c| {
        const uri = try std.mem.concat(ar, u8, &.{ "http://a.test", c[0] });
        try testing.expectEqual(c[1], try rs.misread(ar, uri, rs.find(uri).?));
    }
}

test "a rule's from without a scheme and a host is refused, from ZON or JSON" {
    var a: std.heap.ArenaAllocator = .init(testing.allocator);
    defer a.deinit();
    for ([_][]const u8{ "", "a.test", "http://", "http:///x", "ftp://a.test", "http://u@a.test", "http://a.test:x" }) |from| {
        const zon = try std.fmt.allocPrint(a.allocator(), ".{{ .retry_num = 0, .timeout_ms = 1, .retry_codes = .{{}}, .parent_selection = .round_robin, .rules = .{{.{{ .from = \"{s}\", .to = .{{.{{ .url = \"http://b\" }}}} }}}} }}", .{from});
        const json = try std.fmt.allocPrint(a.allocator(), "{{ \"retry_num\": 0, \"timeout_ms\": 1, \"retry_codes\": [], \"parent_selection\": \"round_robin\", \"rules\": [{{ \"from\": \"{s}\", \"to\": [{{ \"url\": \"http://b\" }}] }}] }}", .{from});
        for ([_]config.Format{ .zon, .json }, [_][]const u8{ zon, json }) |format, text| {
            var diag: Diagnostic = .{};
            try testing.expectError(error.InvalidRules, parseAs(testing.allocator, a.allocator(), format, text, &diag));
            try testing.expect(std.mem.indexOf(u8, diag.message, "from must be") != null);
        }
    }
}

test "the example rules read the same in ZON and JSON" {
    var a: std.heap.ArenaAllocator = .init(testing.allocator);
    defer a.deinit();
    var diag: config.Diagnostic = .{};
    // conf/remap.zon, without its comments.
    const zon = try config.parseAs(RulesFile, .zon, a.allocator(),
        \\.{
        \\    .retry_num = 2,
        \\    .retry_codes = .{ 500, 502, 503, 504 },
        \\    .timeout_ms = 5000,
        \\    .header_timeout_ms = 2000,
        \\    .parent_selection = .consistent_hash,
        \\    .range_miss = .full,
        \\    .share_errors = false,
        \\    .store_set_cookie = false,
        \\    .rules_file = "conf/rules/edge.zig",
        \\    .stats = .{ .allow = .{ "127.0.0.1/32", "10.0.0.0/8" }, .client_certs = .{"*"} },
        \\    .rules = .{
        \\        .{
        \\            .name = "www",
        \\            .from = "https://www.example.com",
        \\            .certificate_file = "/etc/burrow/www.pem",
        \\            .certificate_key_file = "/etc/burrow/www.key",
        \\            .client_certs = .{ "ops.example.com", "Ops Laptop" },
        \\            .url_sig = "conf/www-keys.zon",
        \\            .cat = "conf/www-cat.zon",
        \\            .revalidate = "conf/www-revalidate.zon",
        \\            .compress = "conf/www-compress.zon",
        \\            .query_string = .{ .remap = true, .cache = true },
        \\            .rules_file = "conf/rules/www.zig",
        \\            .to = .{
        \\                .{ .url = "http://10.0.0.5:8080", .weight = 2.0 },
        \\                .{ .url = "http://10.0.0.6:8080" },
        \\            },
        \\        },
        \\        .{
        \\            .name = "media",
        \\            .from = "http://media.example.com",
        \\            .dscp = 34,
        \\            .mark = 0x1f00,
        \\            .range_miss = .forward,
        \\            .share_errors = true,
        \\            .store_set_cookie = true,
        \\            .concurrent_rule_requests = 500,
        \\            .retry_group = .same,
        \\            .groups = .{
        \\                .{ .to = .{
        \\                    .{ .url = "http://10.0.1.5" },
        \\                    .{ .url = "http://10.0.1.6", .timeout_ms = 30000 },
        \\                } },
        \\                .{ .parent_selection = .round_robin, .to = .{.{ .url = "http://10.8.1.5" }} },
        \\            },
        \\        },
        \\        .{
        \\            .name = "api",
        \\            .from = "http://api.example.com/v1",
        \\            .allow = .{"10.0.0.0/8"},
        \\            .deny = .{"10.9.0.0/16"},
        \\            .query_string = .{ .remap = true, .cache = true },
        \\            .retry_codes = .{ 500, 502, 504 },
        \\            .parent_selection = .round_robin,
        \\            .to = .{.{ .url = "http://10.0.2.5:9000/api/v1" }},
        \\        },
        \\    },
        \\}
    , &diag);
    const json = try config.parseAs(RulesFile, .json, a.allocator(),
        \\{
        \\  "retry_num": 2,
        \\  "retry_codes": [500, 502, 503, 504],
        \\  "timeout_ms": 5000,
        \\  "header_timeout_ms": 2000,
        \\  "parent_selection": "consistent_hash",
        \\  "range_miss": "full",
        \\  "share_errors": false,
        \\  "store_set_cookie": false,
        \\  "rules_file": "conf/rules/edge.zig",
        \\  "stats": { "allow": ["127.0.0.1/32", "10.0.0.0/8"], "client_certs": ["*"] },
        \\  "rules": [
        \\    {
        \\      "name": "www",
        \\      "from": "https://www.example.com",
        \\      "certificate_file": "/etc/burrow/www.pem",
        \\      "certificate_key_file": "/etc/burrow/www.key",
        \\      "client_certs": ["ops.example.com", "Ops Laptop"],
        \\      "url_sig": "conf/www-keys.zon",
        \\      "cat": "conf/www-cat.zon",
        \\      "revalidate": "conf/www-revalidate.zon",
        \\      "compress": "conf/www-compress.zon",
        \\      "query_string": { "remap": true, "cache": true },
        \\      "rules_file": "conf/rules/www.zig",
        \\      "to": [
        \\        { "url": "http://10.0.0.5:8080", "weight": 2.0 },
        \\        { "url": "http://10.0.0.6:8080" }
        \\      ]
        \\    },
        \\    {
        \\      "name": "media",
        \\      "from": "http://media.example.com",
        \\      "dscp": 34,
        \\      "mark": 7936,
        \\      "range_miss": "forward",
        \\      "share_errors": true,
        \\      "store_set_cookie": true,
        \\      "concurrent_rule_requests": 500,
        \\      "retry_group": "same",
        \\      "groups": [
        \\        { "to": [
        \\          { "url": "http://10.0.1.5" },
        \\          { "url": "http://10.0.1.6", "timeout_ms": 30000 }
        \\        ] },
        \\        { "parent_selection": "round_robin", "to": [{ "url": "http://10.8.1.5" }] }
        \\      ]
        \\    },
        \\    {
        \\      "name": "api",
        \\      "from": "http://api.example.com/v1",
        \\      "allow": ["10.0.0.0/8"],
        \\      "deny": ["10.9.0.0/16"],
        \\      "query_string": { "remap": true, "cache": true },
        \\      "retry_codes": [500, 502, 504],
        \\      "parent_selection": "round_robin",
        \\      "to": [{ "url": "http://10.0.2.5:9000/api/v1" }]
        \\    }
        \\  ]
        \\}
    , &diag);
    try testing.expectEqualDeep(zon, json);
    try testing.expectEqual(cast(u32, 0x1f00), zon.rules[1].mark);
    try testing.expectEqualStrings("conf/www-compress.zon", json.rules[0].compress.?);
    try testing.expectEqual(@as(?bool, true), json.rules[1].share_errors);
    try testing.expectEqual(@as(?bool, true), json.rules[1].store_set_cookie);
}

test "a misspelt key or value in JSON says where" {
    var a: std.heap.ArenaAllocator = .init(testing.allocator);
    defer a.deinit();
    var diag: Diagnostic = .{};
    try testing.expectError(error.InvalidRules, parseAs(testing.allocator, a.allocator(), .json,
        \\{
        \\  "parent_selection": "consistent_hash",
        \\  "rules": [{ "from": "http://a", "range_miss": "sometimes", "to": [{ "url": "http://b" }] }]
        \\}
    , &diag));
    try testing.expectEqual(cast(u32, 3), diag.line);
    try testing.expect(std.mem.indexOf(u8, diag.message, "sometimes") != null);
    try testing.expectError(error.InvalidRules, parseAs(testing.allocator, a.allocator(), .json,
        \\{ "rules": [{ "from": "http://a", "query-string": {} }] }
    , &diag));
    try testing.expectEqual(cast(u32, 1), diag.line);
    try testing.expect(std.mem.indexOf(u8, diag.message, "query-string") != null);
}

test "a rule without parent selection is refused" {
    var a: std.heap.ArenaAllocator = .init(testing.allocator);
    defer a.deinit();
    var diag: Diagnostic = .{};
    try testing.expectError(error.InvalidRules, parse(testing.allocator, a.allocator(),
        \\.{ .rules = .{.{ .from = "http://a", .to = .{.{ .url = "http://b" }} }} }
    , &diag));
    try testing.expect(std.mem.indexOf(u8, diag.message, "parent_selection") != null);
}

test "a misspelt key or value says where" {
    var a: std.heap.ArenaAllocator = .init(testing.allocator);
    defer a.deinit();
    var diag: Diagnostic = .{};
    try testing.expectError(error.InvalidRules, parse(testing.allocator, a.allocator(),
        \\.{
        \\    .parent_selection = .consistent_hash,
        \\    .rules = .{.{ .from = "http://a", .range_miss = .sometimes, .to = .{.{ .url = "http://b" }} }},
        \\}
    , &diag));
    try testing.expectEqual(cast(u32, 3), diag.line);
    try testing.expectError(error.InvalidRules, parse(testing.allocator, a.allocator(),
        \\.{ .rules = .{.{ .from = "http://a", .query-string = .{} }} }
    , &diag));
    try testing.expectEqual(cast(u32, 1), diag.line);
}

test "proxy_url is parsed when the rules load, and bad ones are refused" {
    var a: std.heap.ArenaAllocator = .init(testing.allocator);
    defer a.deinit();
    const head = ".{ .retry_num = 0, .timeout_ms = 1, .retry_codes = .{}, .parent_selection = .round_robin, .rules = .{.{ .from = \"http://a\", .to = .{.{ .url = ";
    var diag: Diagnostic = .{};
    var rs = try parse(testing.allocator, a.allocator(), head ++ "\"http://b\", .proxy_url = \"http://u%40x:p@proxy.example:3128\" }} }} }", &diag);
    defer rs.deinit(testing.allocator);
    const p = rs.rules[0].to[0].proxy.?;
    try testing.expectEqualStrings("proxy.example", p.host);
    try testing.expectEqual(cast(u16, 3128), p.port);
    try testing.expectEqualStrings("proxy.example:3128", p.name);
    // base64("u@x:p")
    try testing.expectEqualStrings("Basic dUB4OnA=", p.authorization.?);
    try testing.expectEqual(parent.Protocol.auto, rs.rules[0].to[0].protocol);
    // An https parent's tunnel carries HTTP/2.
    var rs2 = try parse(testing.allocator, a.allocator(), head ++ "\"https://b\", .proxy_url = \"http://proxy:3128\", .protocol = .http2 }} }} }", &diag);
    defer rs2.deinit(testing.allocator);
    try testing.expectEqual(parent.Protocol.http2, rs2.rules[0].to[0].protocol);

    const cases = [_]struct { []const u8, []const u8 }{
        .{ "\"http://b\", .proxy_url = \"https://proxy\"", "must be an http:// proxy" },
        .{ "\"http://b\", .proxy_url = \"socks5://proxy:1080\"", "must be an http:// proxy" },
        .{ "\"http://b\", .proxy_url = \"proxy:3128\"", "must be http://[user:password@]host[:port]" },
        .{ "\"http://b\", .proxy_url = \"http://proxy/path\"", "must be http://[user:password@]host[:port]" },
        .{ "\"http://b\", .proxy_url = \"http://proxy:99999\"", "must be http://[user:password@]host[:port]" },
        .{ "\"http://b\", .proxy_url = \"http://:3128\"", "must be http://[user:password@]host[:port]" },
        .{ "\"http://b\", .proxy_url = \"http://proxy:3128\", .protocol = .http2", "protocol http2 through proxy_url needs an https parent" },
    };
    for (cases) |c| {
        diag = .{};
        const src = try std.mem.concat(a.allocator(), u8, &.{ head, c[0], " }} }} }" });
        try testing.expectError(error.InvalidRules, parse(testing.allocator, a.allocator(), src, &diag));
        if (std.mem.indexOf(u8, diag.message, c[1]) == null) {
            std.debug.print("{s}: got {s}\n", .{ c[0], diag.message });
            return error.TestUnexpectedResult;
        }
    }
}

test "round robin takes each parent in turn, and a retry the next one" {
    var a: std.heap.ArenaAllocator = .init(testing.allocator);
    defer a.deinit();
    var diag: Diagnostic = .{};
    var rs = try parse(testing.allocator, a.allocator(),
        \\.{ .retry_num = 2, .timeout_ms = 1, .retry_codes = .{}, .parent_selection = .round_robin, .rules = .{.{
        \\    .from = "http://a",
        \\    .to = .{ .{ .url = "http://p0" }, .{ .url = "http://p1" }, .{ .url = "http://p2" } },
        \\}} }
    , &diag);
    defer rs.deinit(testing.allocator);
    const r = &rs.rules[0];
    for (0..7) |i| {
        const start = r.groups[0].firstParent();
        try testing.expectEqual(i, start);
        for (0..3) |f| {
            try testing.expectEqual(&r.to[(i + f) % 3], r.groups[0].parent("/x", "", f, start));
        }
    }
}

test "a parent key picks one parent for every path that shares it; round robin ignores it" {
    var a: std.heap.ArenaAllocator = .init(testing.allocator);
    defer a.deinit();
    var diag: Diagnostic = .{};
    var rs = try parse(testing.allocator, a.allocator(),
        \\.{
        \\    .retry_num = 2,
        \\    .timeout_ms = 1,
        \\    .retry_codes = .{},
        \\    .parent_selection = .consistent_hash,
        \\    .rules = .{
        \\        .{ .from = "http://a", .to = .{ .{ .url = "http://p1" }, .{ .url = "http://p2" }, .{ .url = "http://p3" } } },
        \\        .{ .from = "http://b", .parent_selection = .round_robin, .to = .{ .{ .url = "http://p1" }, .{ .url = "http://p2" }, .{ .url = "http://p3" } } },
        \\    },
        \\}
    , &diag);
    defer rs.deinit(testing.allocator);
    const r = &rs.rules[0];
    var by_path: [3]usize = @splat(0);
    for (0..40) |i| {
        var buf: [32]u8 = undefined;
        const path = try std.fmt.bufPrint(&buf, "/video/abc/seg-{d}.ts", .{i});
        // Each retry too: the key's next parent, the same for every path.
        for (0..3) |f| try testing.expectEqual(r.groups[0].parentByKey("video/abc", f, 0), r.groups[0].parentByKey("video/abc", f, 7));
        by_path[r.groups[0].parent(path, "", 0, 0) - &r.to[0]] += 1;
    }
    try testing.expect(r.groups[0].parentByKey("video/abc", 0, 0) != r.groups[0].parentByKey("video/abc", 1, 0));
    // Control: by path, the same requests spread.
    var spread: usize = 0;
    for (by_path) |n| spread += @intFromBool(n != 0);
    try testing.expect(2 <= spread);
    // Round robin: the key changes nothing.
    const rr = &rs.rules[1];
    for (0..3) |start| try testing.expectEqual(rr.groups[0].parent("/x", "", 0, start), rr.groups[0].parentByKey("video/abc", 0, start));
}

test "rendezvous: from ZON or JSON alike, retries to other parents, not always the ring's choice" {
    var a: std.heap.ArenaAllocator = .init(testing.allocator);
    defer a.deinit();
    var diag: Diagnostic = .{};
    var zon = try parseAs(testing.allocator, a.allocator(), .zon,
        \\.{ .retry_num = 2, .timeout_ms = 1, .retry_codes = .{}, .parent_selection = .rendezvous, .rules = .{
        \\    .{ .from = "http://a", .to = .{ .{ .url = "http://p1", .weight = 2.0 }, .{ .url = "http://p2" }, .{ .url = "http://p3" } } },
        \\    .{ .from = "http://b", .parent_selection = .consistent_hash, .to = .{ .{ .url = "http://p1", .weight = 2.0 }, .{ .url = "http://p2" }, .{ .url = "http://p3" } } },
        \\} }
    , &diag);
    defer zon.deinit(testing.allocator);
    var json = try parseAs(testing.allocator, a.allocator(), .json,
        \\{ "retry_num": 2, "timeout_ms": 1, "retry_codes": [], "parent_selection": "rendezvous", "rules": [
        \\    { "from": "http://a", "to": [ { "url": "http://p1", "weight": 2.0 }, { "url": "http://p2" }, { "url": "http://p3" } ] }
        \\] }
    , &diag);
    defer json.deinit(testing.allocator);
    const r = &zon.rules[0];
    const j = &json.rules[0];
    const ring = &zon.rules[1];
    try testing.expectEqual(ParentSelection.rendezvous, r.groups[0].parent_selection);
    var counts: [3]usize = @splat(0);
    var differs: usize = 0;
    for (0..3000) |i| {
        var buf: [32]u8 = undefined;
        const path = try std.fmt.bufPrint(&buf, "/obj/{d}", .{i});
        const first = r.groups[0].parent(path, "", 0, 0) - &r.to[0];
        counts[first] += 1;
        try testing.expectEqual(first, j.groups[0].parent(path, "", 0, 0) - &j.to[0]);
        // Each retry another parent.
        const second = r.groups[0].parent(path, "", 1, 0) - &r.to[0];
        const third = r.groups[0].parent(path, "", 2, 0) - &r.to[0];
        try testing.expect(first != second and first != third and second != third);
        differs += @intFromBool(first != ring.groups[0].parent(path, "", 0, 0) - &ring.to[0]);
    }
    // p1 weighs twice the others: about half.
    try testing.expect(1350 < counts[0] and counts[0] < 1650);
    // Not ATS's ring: independent choices agree for 3/8 of paths here
    // (the sum of the squared shares), so about 1,900 differ.
    try testing.expect(500 < differs);
}

test "rendezvous: one URL through two proxies is two parents" {
    var a: std.heap.ArenaAllocator = .init(testing.allocator);
    defer a.deinit();
    var diag: Diagnostic = .{};
    var rs = try parse(testing.allocator, a.allocator(),
        \\.{ .retry_num = 0, .timeout_ms = 1, .retry_codes = .{}, .parent_selection = .rendezvous, .rules = .{
        \\    .{ .from = "http://a", .to = .{ .{ .url = "http://o", .proxy_url = "http://px1:3128" }, .{ .url = "http://o", .proxy_url = "http://px2:3128" } } },
        \\} }
    , &diag);
    defer rs.deinit(testing.allocator);
    const r = &rs.rules[0];
    var counts: [2]usize = @splat(0);
    for (0..1000) |i| {
        var buf: [32]u8 = undefined;
        counts[r.groups[0].parent(try std.fmt.bufPrint(&buf, "/obj/{d}", .{i}), "", 0, 0) - &r.to[0]] += 1;
    }
    // Named by the URL alone, both would score alike, and the first win all.
    try testing.expect(400 < counts[0] and 400 < counts[1]);
}

test "groups: ZON and JSON alike, each with its own parents, selection and turns" {
    var a: std.heap.ArenaAllocator = .init(testing.allocator);
    defer a.deinit();
    var diag: Diagnostic = .{};
    var zon = try parseAs(testing.allocator, a.allocator(), .zon,
        \\.{ .retry_num = 3, .timeout_ms = 1, .retry_codes = .{}, .parent_selection = .consistent_hash, .retry_group = .next, .rules = .{
        \\    .{ .name = "g", .from = "http://a", .retry_group = .same, .query_string = .{ .remap = true }, .groups = .{
        \\        .{ .to = .{ .{ .url = "http://p0" }, .{ .url = "http://p1", .weight = 0.0 }, .{ .url = "http://p2" } } },
        \\        .{ .parent_selection = .round_robin, .to = .{ .{ .url = "http://b0", .timeout_ms = 7 }, .{ .url = "http://b1" } } },
        \\        .{ .parent_selection = .rendezvous, .to = .{.{ .url = "http://o" }} },
        \\    } },
        \\    .{ .from = "http://b", .to = .{ .{ .url = "http://p0" }, .{ .url = "http://p2" } } },
        \\} }
    , &diag);
    defer zon.deinit(testing.allocator);
    var json = try parseAs(testing.allocator, a.allocator(), .json,
        \\{ "retry_num": 3, "timeout_ms": 1, "retry_codes": [], "parent_selection": "consistent_hash", "retry_group": "next", "rules": [
        \\    { "name": "g", "from": "http://a", "retry_group": "same", "query_string": { "remap": true }, "groups": [
        \\        { "to": [ { "url": "http://p0" }, { "url": "http://p1", "weight": 0.0 }, { "url": "http://p2" } ] },
        \\        { "parent_selection": "round_robin", "to": [ { "url": "http://b0", "timeout_ms": 7 }, { "url": "http://b1" } ] },
        \\        { "parent_selection": "rendezvous", "to": [{ "url": "http://o" }] }
        \\    ] },
        \\    { "from": "http://b", "to": [ { "url": "http://p0" }, { "url": "http://p2" } ] }
        \\] }
    , &diag);
    defer json.deinit(testing.allocator);
    for ([_]*const Rules{ &zon, &json }) |rs| {
        const r = &rs.rules[0];
        try testing.expectEqual(cast(usize, 6), r.to.len);
        try testing.expectEqual(cast(usize, 3), r.groups.len);
        for ([_]usize{ 0, 3, 5 }, [_]usize{ 2, 2, 1 }, [_]ParentSelection{ .consistent_hash, .round_robin, .rendezvous }, r.groups, 0..) |first, reach, ps, g, gi| {
            try testing.expectEqual(first, g.first);
            try testing.expectEqual(&r.to[first], &g.to[0]);
            try testing.expectEqual(reach, g.reach);
            try testing.expectEqual(ps, g.parent_selection);
            for (g.to) |t| try testing.expectEqual(gi, t.group);
        }
        try testing.expectEqual(cast(u32, 7), r.to[3].timeout_ms);
        try testing.expectEqual(RetryGroup.same, r.retry_group);
        try testing.expectEqual(cast(usize, 4), r.retriesForGroups());
        // The cache key has the first group's first parent.
        try testing.expectEqualStrings("http://p0/x", try r.cacheUrl(a.allocator(), "http://a/x"));

        // A list is one group, which picks as it would among groups.
        const plain = &rs.rules[1];
        try testing.expectEqual(RetryGroup.next, plain.retry_group);
        try testing.expectEqual(cast(usize, 1), plain.groups.len);
        try testing.expectEqual(cast(usize, 0), plain.retriesForGroups());
        for ([_][]const u8{ "/1", "/2", "/3", "/4", "/5", "/6" }) |path|
            try testing.expectEqualStrings(plain.groups[0].parent(path, "", 0, 0).url, r.groups[0].parent(path, "", 0, 0).url);

        try testing.expectEqual(cast(usize, 0), r.groups[1].firstParent());
        try testing.expectEqual(cast(usize, 1), r.groups[1].firstParent());
    }
    // With `.next`, one retry a group.
    var next = zon.rules[0];
    next.retry_group = .next;
    try testing.expectEqual(cast(usize, 2), next.retriesForGroups());
}

test "health_check: the rule's, else the top level's, else none; ZON and JSON; bad ones refused" {
    var a: std.heap.ArenaAllocator = .init(testing.allocator);
    defer a.deinit();
    var diag: Diagnostic = .{};
    var zon = try parseAs(testing.allocator, a.allocator(), .zon,
        \\.{ .retry_num = 1, .timeout_ms = 1, .retry_codes = .{}, .health_check = .{ .path = "/up" }, .parent_selection = .round_robin, .rules = .{
        \\    .{ .from = "http://a", .to = .{.{ .url = "http://p" }} },
        \\    .{ .from = "http://b", .health_check = .{ .path = "/x?y", .interval_ms = 1000, .timeout_ms = 500, .failures = 1, .passes = 4, .codes = .{ 200, 204 } }, .to = .{.{ .url = "http://q" }} },
        \\    .{ .from = "http://c", .health_check = .{ .path = "" }, .to = .{.{ .url = "http://p" }} },
        \\} }
    , &diag);
    defer zon.deinit(testing.allocator);
    var json = try parseAs(testing.allocator, a.allocator(), .json,
        \\{ "retry_num": 1, "timeout_ms": 1, "retry_codes": [], "health_check": { "path": "/up" }, "parent_selection": "round_robin", "rules": [
        \\    { "from": "http://a", "to": [{ "url": "http://p" }] },
        \\    { "from": "http://b", "health_check": { "path": "/x?y", "interval_ms": 1000, "timeout_ms": 500, "failures": 1, "passes": 4, "codes": [200, 204] }, "to": [{ "url": "http://q" }] },
        \\    { "from": "http://c", "health_check": { "path": "" }, "to": [{ "url": "http://p" }] }
        \\] }
    , &diag);
    defer json.deinit(testing.allocator);
    const second: HealthCheck = .{ .path = "/x?y", .interval_ms = 1000, .timeout_ms = 500, .failures = 1, .passes = 4, .codes = &.{ 200, 204 } };
    for ([_]*const Rules{ &zon, &json }) |rs| {
        try testing.expect(rs.rules[0].health_check.?.eql(&.{ .path = "/up" }));
        try testing.expect(rs.rules[1].health_check.?.eql(&second));
        try testing.expect(!rs.rules[1].health_check.?.eql(&.{ .path = "/up" }));
        try testing.expectEqual(null, rs.rules[2].health_check);
    }
    const first: HealthCheck = .{ .path = "/up" };
    try testing.expect(first.accepts(200) and first.accepts(399) and !first.accepts(400) and !first.accepts(503));
    try testing.expect(second.accepts(204) and !second.accepts(301));

    for ([_][2][]const u8{
        .{ ".path = \"up\"", "start with /" },
        .{ ".path = \"/a b\"", "a character" },
        .{ ".path = \"/a\\r\\nX: y\"", "a character" },
        .{ ".path = \"/\", .interval_ms = 0", "above 0" },
        .{ ".path = \"/\", .passes = 0", "above 0" },
        .{ ".path = \"/\", .codes = .{100}", "200 to 599" },
        // Settings without a path would check nothing, and say nothing.
        .{ ".interval_ms = 1000", "" },
    }) |c| for ([_]bool{ false, true }) |in_rule| {
        var buf: [512]u8 = undefined;
        var hbuf: [128]u8 = undefined;
        const h = try std.fmt.bufPrint(&hbuf, ".health_check = .{{ {s} }},", .{c[0]});
        const src = try std.fmt.bufPrint(&buf, ".{{ .retry_num = 1, .timeout_ms = 1, .retry_codes = .{{}}, {s} .parent_selection = .round_robin, .rules = .{{.{{ .from = \"http://a\", {s} .to = .{{.{{ .url = \"http://p\" }}}} }}}} }}", .{ if (in_rule) "" else h, if (in_rule) h else "" });
        try testing.expectError(error.InvalidRules, parse(testing.allocator, a.allocator(), src, &diag));
        try testing.expect(std.mem.indexOf(u8, diag.message, c[1]) != null);
    };
}

test "down_codes: the rule's, else the top level's, else none; ZON and JSON; only 5xx" {
    var a: std.heap.ArenaAllocator = .init(testing.allocator);
    defer a.deinit();
    var diag: Diagnostic = .{};
    var zon = try parseAs(testing.allocator, a.allocator(), .zon,
        \\.{ .retry_num = 1, .timeout_ms = 1, .retry_codes = .{}, .down_codes = .{503}, .parent_selection = .round_robin, .rules = .{
        \\    .{ .from = "http://a", .to = .{.{ .url = "http://p" }} },
        \\    .{ .from = "http://b", .down_codes = .{ 502, 504 }, .to = .{.{ .url = "http://p" }} },
        \\    .{ .from = "http://c", .down_codes = .{}, .to = .{.{ .url = "http://p" }} },
        \\} }
    , &diag);
    defer zon.deinit(testing.allocator);
    var json = try parseAs(testing.allocator, a.allocator(), .json,
        \\{ "retry_num": 1, "timeout_ms": 1, "retry_codes": [], "down_codes": [503], "parent_selection": "round_robin", "rules": [
        \\    { "from": "http://a", "to": [{ "url": "http://p" }] },
        \\    { "from": "http://b", "down_codes": [502, 504], "to": [{ "url": "http://p" }] },
        \\    { "from": "http://c", "down_codes": [], "to": [{ "url": "http://p" }] }
        \\] }
    , &diag);
    defer json.deinit(testing.allocator);
    for ([_]*const Rules{ &zon, &json }) |rs| {
        for (rs.rules, [_][]const u16{ &.{503}, &.{ 502, 504 }, &.{} }) |r, want| try testing.expectEqualSlices(u16, want, r.down_codes);
    }
    for ([_][2][]const u8{ .{ "404", "" }, .{ "", "499" }, .{ "600", "" } }) |c| {
        var buf: [512]u8 = undefined;
        const src = try std.fmt.bufPrint(&buf, ".{{ .retry_num = 1, .timeout_ms = 1, .retry_codes = .{{}}, .down_codes = .{{{s}}}, .parent_selection = .round_robin, .rules = .{{.{{ .from = \"http://a\", .down_codes = .{{{s}}}, .to = .{{.{{ .url = \"http://p\" }}}} }}}} }}", .{ c[0], c[1] });
        try testing.expectError(error.InvalidRules, parse(testing.allocator, a.allocator(), src, &diag));
        try testing.expect(std.mem.indexOf(u8, diag.message, "down code invalid") != null);
    }
}

test "groups: what is refused" {
    const head = ".{ .retry_num = 1, .timeout_ms = 1, .retry_codes = .{}, .rules = .{ ";
    const ok = ".{ .from = \"http://ok\", .parent_selection = .consistent_hash, .to = .{.{ .url = \"http://p\" }} }, .{ .name = \"g\", .from = \"http://a\", ";
    for ([_][2][]const u8{
        .{ ".parent_selection = .round_robin, .to = .{.{ .url = \"http://p\" }}, .groups = .{.{ .to = .{.{ .url = \"http://q\" }} }}", "both to and groups" },
        .{ ".parent_selection = .round_robin, .groups = .{ .{ .to = .{.{ .url = \"http://p\" }} }, .{} }", "group 1: no to" },
        .{ ".parent_selection = .round_robin", "rule g: no to" },
        .{ ".parent_selection = .round_robin, .groups = .{ .{ .to = .{.{ .url = \"http://p\" }} }, .{ .to = .{.{ .url = \"http://p\" }} } }", "in two groups" },
        .{ ".parent_selection = .round_robin, .groups = .{ .{ .to = .{.{ .url = \"http://p\", .proxy_url = \"http://u:w@x:1\" }} }, .{ .to = .{.{ .url = \"http://p\", .proxy_url = \"http://x:1\" }} } }", "in two groups" },
        .{ ".groups = .{ .{ .parent_selection = .round_robin, .to = .{.{ .url = \"http://p\" }} }, .{ .to = .{.{ .url = \"http://q\" }} } }", "no parent_selection" },
        .{ ".parent_selection = .round_robin, .groups = .{.{ .to = .{.{ .url = \"http://p\", .retry_num = 1 }} }}", "belong to the rule" },
    }) |c| {
        var a: std.heap.ArenaAllocator = .init(testing.allocator);
        defer a.deinit();
        var diag: Diagnostic = .{};
        const src = try std.mem.concat(a.allocator(), u8, &.{ head, ok, c[0], " } } }" });
        try testing.expectError(error.InvalidRules, parse(testing.allocator, a.allocator(), src, &diag));
        if (std.mem.indexOf(u8, diag.message, c[1]) == null) {
            std.debug.print("want {s}, got {s}\n", .{ c[1], diag.message });
            return error.TestUnexpectedResult;
        }
    }
    // Each group with a selection of its own needs none from the rule, and
    // one URL through two proxies is two parents.
    var a: std.heap.ArenaAllocator = .init(testing.allocator);
    defer a.deinit();
    var diag: Diagnostic = .{};
    var rs = try parse(testing.allocator, a.allocator(), head ++ ok ++
        ".groups = .{ .{ .parent_selection = .round_robin, .to = .{.{ .url = \"http://p\", .proxy_url = \"http://x1:1\" }} }, .{ .parent_selection = .rendezvous, .to = .{.{ .url = \"http://p\", .proxy_url = \"http://x2:1\" }} } } } } }", &diag);
    defer rs.deinit(testing.allocator);
}

test "parent hashing decodes the path" {
    var a: std.heap.ArenaAllocator = .init(testing.allocator);
    defer a.deinit();
    var diag: Diagnostic = .{};
    var rs = try parse(testing.allocator, a.allocator(),
        \\.{
        \\    .retry_num = 0,
        \\    .timeout_ms = 1,
        \\    .retry_codes = .{},
        \\    .parent_selection = .consistent_hash,
        \\    .rules = .{.{
        \\        .from = "http://a",
        \\        .to = .{ .{ .url = "http://p1" }, .{ .url = "http://p2" }, .{ .url = "http://p3" } },
        \\    }},
        \\}
    , &diag);
    defer rs.deinit(testing.allocator);
    const r = &rs.rules[0];
    for ([_][]const u8{ "/a b", "/x/y.js", "/caf\xc3\xa9" }) |decoded| {
        var buf: [64]u8 = undefined;
        var w: std.Io.Writer = .fixed(&buf);
        for (decoded) |c| if (c == ' ' or c >= 0x80) try w.print("%{X:0>2}", .{c}) else try w.writeByte(c);
        try testing.expectEqual(r.groups[0].parent(decoded, "", 0, 0), r.groups[0].parent(w.buffered(), "", 0, 0));
    }
}

test "client_certs: a rule's and stats'; none unless given; what is refused" {
    var a: std.heap.ArenaAllocator = .init(testing.allocator);
    defer a.deinit();
    const Case = struct { stats: []const u8 = "", rule: []const u8 = "", from: []const u8 = "https://a", why: ?[]const u8 = null };
    for ([_]Case{
        .{},
        .{ .rule = ".client_certs = .{\"ops.test\"}," },
        .{ .stats = ".client_certs = .{\"*\"}," },
        .{ .rule = ".client_certs = .{},", .why = "rule a: client_certs: empty" },
        .{ .stats = ".client_certs = .{},", .why = "stats: client_certs: empty" },
        .{ .rule = ".client_certs = .{\"\"},", .why = "an empty name" },
        .{ .rule = ".client_certs = .{\".ops.test\"},", .why = "names are whole" },
        .{ .rule = ".client_certs = .{ \"a\", \"*.ops.test\" },", .why = "names are whole" },
        .{ .rule = ".client_certs = .{\"ops.test\"},", .from = "http://a", .why = "needs an https:// from" },
    }) |c| {
        const text = try std.fmt.allocPrint(a.allocator(),
            \\.{{ .retry_num = 0, .retry_codes = .{{}}, .timeout_ms = 1, .parent_selection = .round_robin, .stats = .{{ {s} }},
            \\   .rules = .{{.{{ .name = "a", .from = "{s}", {s} .to = .{{.{{ .url = "http://p" }}}} }}}} }}
        , .{ c.stats, c.from, c.rule });
        var diag: Diagnostic = .{};
        if (parse(testing.allocator, a.allocator(), text, &diag)) |rules| {
            var rs = rules;
            defer rs.deinit(testing.allocator);
            try testing.expect(c.why == null);
            try testing.expectEqual(c.rule.len != 0, rs.rules[0].client_certs != null);
            try testing.expectEqual(c.stats.len != 0, rs.stats_client_certs != null);
        } else |err| {
            try testing.expectEqual(error.InvalidRules, err);
            try testing.expect(std.mem.indexOf(u8, diag.message, c.why.?) != null);
        }
    }
}

test "cidr" {
    const n = try Cidr.parse("192.168.1.77/24");
    try testing.expect(n.contains(try Ip.parse("192.168.1.5")));
    try testing.expect(!n.contains(try Ip.parse("192.168.2.5")));
    try testing.expect((try Cidr.parse("0.0.0.0/0")).contains(try Ip.parse("8.8.8.8")));
    try testing.expectError(error.InvalidCidr, Cidr.parse("1.2.3.4/33"));
}

test "header_timeout_ms: the most specific level wins" {
    var a: std.heap.ArenaAllocator = .init(std.testing.allocator);
    defer a.deinit();
    var diag: Diagnostic = .{};
    var rules = try parse(std.testing.allocator, a.allocator(),
        \\.{
        \\    .retry_num = 0,
        \\    .timeout_ms = 5000,
        \\    .header_timeout_ms = 100,
        \\    .retry_codes = .{},
        \\    .parent_selection = .consistent_hash,
        \\    .rules = .{
        \\        .{
        \\            .from = "http://a",
        \\            .header_timeout_ms = 200,
        \\            .to = .{ .{ .url = "http://p1" }, .{ .url = "http://p2", .header_timeout_ms = 300 } },
        \\        },
        \\        .{ .from = "http://b", .to = .{.{ .url = "http://p3" }} },
        \\        .{ .from = "http://c", .header_timeout_ms = 0, .to = .{.{ .url = "http://p4" }} },
        \\    },
        \\}
    , &diag);
    defer rules.deinit(std.testing.allocator);
    try std.testing.expectEqual(@as(?u32, 200), rules.rules[0].to[0].header_timeout_ms);
    try std.testing.expectEqual(@as(?u32, 300), rules.rules[0].to[1].header_timeout_ms);
    try std.testing.expectEqual(@as(?u32, 100), rules.rules[1].to[0].header_timeout_ms);
    // 0 turns the limit off for a rule, whatever the global one.
    try std.testing.expectEqual(@as(?u32, 0), rules.rules[2].to[0].header_timeout_ms);
}

test "share_errors: the rule's, else the top level's, else off" {
    inline for (.{ .{ "", false }, .{ ".share_errors = true,", true } }) |top| {
        var a: std.heap.ArenaAllocator = .init(testing.allocator);
        defer a.deinit();
        var diag: Diagnostic = .{};
        var rs = try parse(testing.allocator, a.allocator(), ".{ .retry_num = 0, .timeout_ms = 1, .retry_codes = .{}, .parent_selection = .round_robin, " ++ top[0] ++
            \\    .rules = .{
            \\        .{ .from = "http://a", .to = .{.{ .url = "http://p" }} },
            \\        .{ .from = "http://b", .share_errors = false, .to = .{.{ .url = "http://p" }} },
            \\        .{ .from = "http://c", .share_errors = true, .to = .{.{ .url = "http://p" }} },
            \\    },
            \\}
        , &diag);
        defer rs.deinit(testing.allocator);
        try testing.expectEqual(top[1], rs.rules[0].share_errors);
        try testing.expect(!rs.rules[1].share_errors);
        try testing.expect(rs.rules[2].share_errors);
    }
}

test "store_set_cookie: the rule's, else the top level's, else off" {
    inline for (.{ .{ "", false }, .{ ".store_set_cookie = true,", true } }) |top| {
        var a: std.heap.ArenaAllocator = .init(testing.allocator);
        defer a.deinit();
        var diag: Diagnostic = .{};
        var rs = try parse(testing.allocator, a.allocator(), ".{ .retry_num = 0, .timeout_ms = 1, .retry_codes = .{}, .parent_selection = .round_robin, " ++ top[0] ++
            \\    .rules = .{
            \\        .{ .from = "http://a", .to = .{.{ .url = "http://p" }} },
            \\        .{ .from = "http://b", .store_set_cookie = false, .to = .{.{ .url = "http://p" }} },
            \\        .{ .from = "http://c", .store_set_cookie = true, .to = .{.{ .url = "http://p" }} },
            \\    },
            \\}
        , &diag);
        defer rs.deinit(testing.allocator);
        try testing.expectEqual(top[1], rs.rules[0].store_set_cookie);
        try testing.expect(!rs.rules[1].store_set_cookie);
        try testing.expect(rs.rules[2].store_set_cookie);
    }
}

test "range_miss: the rule's, else the top level's, else full" {
    var a: std.heap.ArenaAllocator = .init(testing.allocator);
    defer a.deinit();
    var diag: Diagnostic = .{};
    var rs = try parse(testing.allocator, a.allocator(),
        \\.{
        \\    .retry_num = 0,
        \\    .timeout_ms = 1,
        \\    .retry_codes = .{},
        \\    .parent_selection = .round_robin,
        \\    .range_miss = .forward,
        \\    .rules = .{
        \\        .{ .name = "top", .from = "http://a", .to = .{.{ .url = "http://p" }} },
        \\        .{ .name = "own", .from = "http://b", .range_miss = .full, .to = .{.{ .url = "http://p" }} },
        \\    },
        \\}
    , &diag);
    defer rs.deinit(testing.allocator);
    try testing.expectEqual(RangeMiss.forward, rs.rules[0].range_miss);
    try testing.expectEqual(RangeMiss.full, rs.rules[1].range_miss);
}

test "slice and slice_bytes: the rule's, else the top level's, else off and 4 MiB; ZON and JSON" {
    var a = std.heap.ArenaAllocator.init(testing.allocator);
    defer a.deinit();
    var diag: Diagnostic = .{};
    const zon =
        \\.{
        \\    .retry_num = 1, .retry_codes = .{502}, .timeout_ms = 1000, .parent_selection = .consistent_hash,
        \\    .slice_bytes = 1048576,
        \\    .rules = .{
        \\        .{ .name = "plain", .from = "http://a", .to = .{.{ .url = "http://p" }} },
        \\        .{ .name = "sliced", .from = "http://b", .slice = true, .to = .{.{ .url = "http://p" }} },
        \\        .{ .name = "own", .from = "http://c", .slice = true, .slice_bytes = 8388608, .to = .{.{ .url = "http://p" }} },
        \\    },
        \\}
    ;
    var rs = try parse(testing.allocator, a.allocator(), zon, &diag);
    defer rs.deinit(testing.allocator);
    try testing.expect(!rs.rules[0].slice);
    try testing.expectEqual(@as(u32, 1 << 20), rs.rules[0].slice_bytes);
    try testing.expect(rs.rules[1].slice);
    try testing.expectEqual(@as(u32, 1 << 20), rs.rules[1].slice_bytes);
    try testing.expectEqual(@as(u32, 8 << 20), rs.rules[2].slice_bytes);

    const json =
        \\{ "retry_num": 1, "retry_codes": [502], "timeout_ms": 1000, "parent_selection": "consistent_hash", "slice": true,
        \\  "rules": [ { "from": "http://a", "to": [ { "url": "http://p" } ] },
        \\             { "from": "http://b", "slice": false, "slice_bytes": 2097152, "to": [ { "url": "http://p" } ] } ] }
    ;
    var js = try parseAs(testing.allocator, a.allocator(), .json, json, &diag);
    defer js.deinit(testing.allocator);
    try testing.expect(js.rules[0].slice);
    try testing.expectEqual(default_slice_bytes, js.rules[0].slice_bytes);
    try testing.expect(!js.rules[1].slice);
    try testing.expectEqual(@as(u32, 2 << 20), js.rules[1].slice_bytes);

    // Too small a block, in either format.
    const small_zon =
        \\.{ .retry_num = 1, .retry_codes = .{502}, .timeout_ms = 1000, .parent_selection = .consistent_hash,
        \\   .rules = .{.{ .from = "http://a", .slice = true, .slice_bytes = 4096, .to = .{.{ .url = "http://p" }} }} }
    ;
    try testing.expectError(error.InvalidRules, parse(testing.allocator, a.allocator(), small_zon, &diag));
    try testing.expect(std.mem.indexOf(u8, diag.message, "slice_bytes must be at least") != null);
    const small_json =
        \\{ "retry_num": 1, "retry_codes": [502], "timeout_ms": 1000, "parent_selection": "consistent_hash",
        \\  "rules": [ { "from": "http://a", "slice_bytes": 0, "to": [ { "url": "http://p" } ] } ] }
    ;
    try testing.expectError(error.InvalidRules, parseAs(testing.allocator, a.allocator(), .json, small_json, &diag));
}
