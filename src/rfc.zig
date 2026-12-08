//! RFC 7234 storing and reuse, ported from trafficcontrol `lib/go-rfc`
//! (caching.go), which Go grove uses to decide what to cache and serve.
//!
//! The port keeps go-rfc's behaviour, quirks included, so the Zig grove
//! caches what the Go one does; each quirk is marked "go-rfc quirk". Times
//! are seconds since the epoch (go-rfc uses nanoseconds; HTTP dates are
//! whole seconds anyway).

const std = @import("std");
const http = @import("http.zig");
const Field = http.Field;

pub const Reuse = enum {
    /// The cached response may be served.
    can,
    /// The cached response must not be served.
    cannot,
    /// It must be revalidated, and not served stale if that fails.
    must_revalidate,
    /// It must be revalidated, but may be served stale if the parent
    /// cannot be reached (RFC 7234 §4.2.4).
    must_revalidate_can_stale,
};

/// Response codes cacheable by default.
pub fn defaultCacheable(code: u16) bool {
    return switch (code) {
        200, 203, 204, 206, 300, 301, 404, 405, 410, 414, 501 => true,
        else => false,
    };
}

/// The directives of the Cache-Control fields, in the order seen. A later
/// duplicate replaces an earlier value, as go-rfc's map does.
pub const CacheControl = struct {
    entries: []const Entry = &.{},

    pub const Entry = struct { key: []const u8, value: []const u8 };

    pub fn has(cc: CacheControl, key: []const u8) bool {
        return cc.get(key) != null;
    }

    pub fn get(cc: CacheControl, key: []const u8) ?[]const u8 {
        var i = cc.entries.len;
        while (i > 0) {
            i -= 1;
            if (std.mem.eql(u8, cc.entries[i].key, key)) return cc.entries[i].value;
        }
        return null;
    }

    /// A delta-seconds directive, if present and a valid unsigned integer.
    pub fn deltaSeconds(cc: CacheControl, key: []const u8) ?i64 {
        const v = cc.get(key) orelse return null;
        const n = std.fmt.parseInt(u63, v, 10) catch return null;
        return n;
    }
};

/// Parses every Cache-Control field (go-rfc `ParseCacheControl`).
///
/// go-rfc quirk: parsing stops at the end of the first field whose last
/// directive has no value or an unterminated value, so directives in later
/// Cache-Control fields are then ignored. Keys are matched as written
/// (case-sensitive), and values are not trimmed.
pub fn parseCacheControl(arena: std.mem.Allocator, fields: []const Field) !CacheControl {
    var list: std.ArrayList(CacheControl.Entry) = .empty;
    var it = http.values(fields, "Cache-Control");
    while (it.next()) |field_value| {
        var s = field_value;
        while (s.len > 0) {
            const pos = std.mem.indexOfAny(u8, s, "=,") orelse {
                try list.append(arena, .{ .key = trim(s), .value = "" });
                return .{ .entries = list.items };
            };
            const key = trim(s[0..pos]);
            if (s[pos] == ',') {
                s = s[pos + 1 ..];
                try list.append(arena, .{ .key = key, .value = "" });
                continue;
            }
            if (s.len < pos + 2) {
                try list.append(arena, .{ .key = key, .value = "" });
                return .{ .entries = list.items };
            }
            s = s[pos + 1 ..];
            const quoted = s[0] == '"';
            const end = valueEndPos(s) orelse {
                try list.append(arena, .{ .key = key, .value = s });
                return .{ .entries = list.items };
            };
            if (s.len < end) {
                var value = s;
                if (quoted and value.len > 1) value = try stripEscapes(arena, value[1 .. value.len - 1]);
                try list.append(arena, .{ .key = key, .value = value });
                return .{ .entries = list.items };
            }
            var value = s[0..end];
            if (quoted and value.len > 1) value = try stripEscapes(arena, value[1 .. value.len - 1]);
            try list.append(arena, .{ .key = key, .value = value });
            if (s.len < end + 2) return .{ .entries = list.items };
            s = s[end + 2 ..];
        }
    }
    return .{ .entries = list.items };
}

fn trim(s: []const u8) []const u8 {
    return std.mem.trim(u8, s, " \t\r\n\x0b\x0c");
}

/// go-rfc `getValueEndPos`.
fn valueEndPos(s: []const u8) ?usize {
    if (s.len == 0) return null;
    if (s[0] != '"') return std.mem.indexOfScalar(u8, s, ',');
    return quotedValueEndPos(s);
}

/// go-rfc `getQuotedValueEndPos`, including its index arithmetic.
fn quotedValueEndPos(full: []const u8) ?usize {
    if (full.len == 0 or full[0] != '"') return null;
    const s = full[1..];
    var skip: isize = 0;
    while (true) {
        const found: isize = if (std.mem.indexOfScalar(u8, s[@intCast(skip)..], '"')) |i| @intCast(i) else -1;
        const next = found + skip;
        if (next == 0 or next == skip - 1) return @intCast(skip + 2);
        if (s[@intCast(next - 1)] == '\\') {
            skip = next + 1;
            if (skip > s.len) return @intCast(skip + 2);
            continue;
        }
        return @intCast(next + 2);
    }
}

/// go-rfc `stripEscapes`: `\x` becomes `x`, `\\` becomes `\`.
fn stripEscapes(arena: std.mem.Allocator, s: []const u8) ![]const u8 {
    if (std.mem.indexOfScalar(u8, s, '\\') == null) return s;
    var out: std.ArrayList(u8) = .empty;
    var after = s;
    while (true) {
        var i = std.mem.indexOfScalar(u8, after, '\\') orelse break;
        if (after.len <= i + 1) break;
        if (after[i + 1] == '\\') i += 1;
        try out.appendSlice(arena, after[0..i]);
        after = after[i + 1 ..];
    }
    try out.appendSlice(arena, after);
    return out.items;
}

fn cacheControlAllows(code: u16, resp: []const Field, resp_cc: CacheControl) bool {
    if (http.has(resp, "Expires")) return true;
    if (resp_cc.has("max-age") or resp_cc.has("s-maxage")) return true;
    return defaultCacheable(code);
}

fn canStoreResponse(code: u16, resp: []const Field, req_cc: CacheControl, resp_cc: CacheControl, strict: bool) bool {
    if (strict and req_cc.has("no-store")) return false;
    for ([_][]const u8{ "no-store", "no-cache", "private", "authorization" }) |d| {
        if (resp_cc.has(d)) return false;
    }
    return cacheControlAllows(code, resp, resp_cc);
}

/// RFC 7234 §3.2. go-rfc quirk: it looks for an `authorization` directive
/// in the request's Cache-Control, not an Authorization field.
fn canStoreAuthenticated(req_cc: CacheControl, resp_cc: CacheControl) bool {
    if (!req_cc.has("authorization")) return true;
    return resp_cc.has("must-revalidate") or resp_cc.has("public") or resp_cc.has("s-maxage");
}

/// Whether a response may be stored (go-rfc `CanCache`). Only GET and HEAD
/// are cacheable. Unless `strict`, request directives that would deny
/// storing (no-store) are ignored, to protect origins.
pub fn canCache(arena: std.mem.Allocator, method: []const u8, req: []const Field, code: u16, resp: []const Field, strict: bool) !bool {
    if (!std.mem.eql(u8, method, "GET") and !std.mem.eql(u8, method, "HEAD")) return false;
    const req_cc = try parseCacheControl(arena, req);
    const resp_cc = try parseCacheControl(arena, resp);
    return canStoreResponse(code, resp, req_cc, resp_cc, strict) and canStoreAuthenticated(req_cc, resp_cc);
}

const day: i64 = 24 * 60 * 60;

/// RFC 7234 §4.2.2: the smaller of a day and Date − Last-Modified; a day
/// when either is missing. go-rfc quirk: not 10% of the difference, as its
/// comment says, but all of it.
fn heuristicFreshness(resp: []const Field) i64 {
    const lm = http.getDate(resp, "Last-Modified") orelse return day;
    const date = http.getDate(resp, "Date") orelse return day;
    return @min(day, date - lm);
}

/// RFC 7234 §4.2.1.
pub fn freshnessLifetime(resp: []const Field, resp_cc: CacheControl) i64 {
    if (resp_cc.deltaSeconds("s-maxage")) |s| return s;
    if (resp_cc.deltaSeconds("max-age")) |s| return s;
    if (http.getDate(resp, "Expires")) |expires| {
        if (http.getDate(resp, "Date")) |date| return expires - date;
    }
    return heuristicFreshness(resp);
}

/// RFC 7234 §4.2.3. go-rfc quirk: the Age field is never read (it looks up
/// "date" as a delta-seconds), so only the apparent age counts.
pub fn currentAge(resp: []const Field, resp_time: i64, now: i64) i64 {
    var apparent: i64 = 0;
    if (http.getDate(resp, "Date")) |date| apparent = @max(0, resp_time - date);
    return apparent + (now - resp_time);
}

/// RFC 7234 §4.2.4, as go-rfc decides it.
fn allowedStale(req_cc: CacheControl, resp_cc: CacheControl, strict: bool, freshness: i64, age: i64) Reuse {
    if (resp_cc.has("must-revalidate") or resp_cc.has("proxy-revalidate")) return .must_revalidate;
    if (strict and req_cc.has("max-age") and !req_cc.has("max-stale")) return .must_revalidate_can_stale;
    if (resp_cc.has("no-cache") or resp_cc.has("no-store")) return .cannot;
    // go-rfc quirk: max-stale is a request directive, but it is read from
    // the response.
    const max_stale = resp_cc.deltaSeconds("max-stale") orelse return .must_revalidate_can_stale;
    if (max_stale <= age - freshness) return .must_revalidate;
    return .must_revalidate_can_stale;
}

/// Whether a stored response can be reused for a request (go-rfc
/// `CanReuseStored`, RFC 7234 §4). `resp_time` is when the response was
/// received; `now` the current time.
///
/// go-rfc quirks kept: the Vary check (§4.1) never rejects, because it
/// looks the field up by a lower-case key Go never stores, and likewise the
/// `Pragma: no-cache` check never fires. Vary on cyclone objects is
/// handled by cyclone's alternate selection instead.
pub fn canReuseStored(req: []const Field, resp: []const Field, req_cc: CacheControl, resp_cc: CacheControl, resp_time: i64, now: i64, strict: bool) Reuse {
    const freshness = freshnessLifetime(resp, resp_cc);
    const age = currentAge(resp, resp_time, now);
    if (freshness <= age) return allowedStale(req_cc, resp_cc, strict, freshness, age);
    if (strict and req_cc.has("no-cache")) return .cannot;
    if (resp_cc.has("no-cache")) return .cannot;
    if (!strict) return .can;
    _ = req;
    const min_fresh = req_cc.deltaSeconds("min-fresh") orelse return .can;
    if (min_fresh >= freshness - age) return .must_revalidate;
    return .can;
}

/// Whether a stored response may answer this request as far as Vary goes
/// (RFC 9111 §4.1): every field it names must match the request that
/// stored it, and `Vary: *` never matches. Not in go-rfc, whose check
/// never rejects (see `canReuseStored`); without it, a gzip body stored
/// for one client is served to the next client whatever it accepts.
pub fn varyMatches(req: []const Field, stored_req: []const Field, stored_resp: []const Field) bool {
    var vary = http.values(stored_resp, "Vary");
    while (vary.next()) |v| {
        var names = std.mem.tokenizeAny(u8, v, ", \t");
        while (names.next()) |name| {
            if (std.mem.eql(u8, name, "*")) return false;
            const a = http.get(req, name);
            const b = http.get(stored_req, name);
            if (a == null and b == null) continue;
            if (a == null or b == null or !std.mem.eql(u8, a.?, b.?)) return false;
        }
    }
    return true;
}

const testing = std.testing;

fn ccOf(arena: std.mem.Allocator, value: []const u8) !CacheControl {
    return parseCacheControl(arena, &.{.{ .name = "Cache-Control", .value = value }});
}

test "parse cache-control" {
    var a: std.heap.ArenaAllocator = .init(testing.allocator);
    defer a.deinit();
    const cc = try ccOf(a.allocator(), "max-age=60, no-cache, private=\"a\\\"b\", s-maxage=5");
    try testing.expectEqualStrings("60", cc.get("max-age").?);
    try testing.expect(cc.has("no-cache"));
    try testing.expectEqualStrings("a\"b", cc.get("private").?);
    try testing.expectEqual(@as(?i64, 5), cc.deltaSeconds("s-maxage"));
    try testing.expectEqual(@as(?i64, null), cc.deltaSeconds("private"));
}

test "can cache" {
    var a: std.heap.ArenaAllocator = .init(testing.allocator);
    defer a.deinit();
    const ar = a.allocator();
    try testing.expect(try canCache(ar, "GET", &.{}, 200, &.{}, true));
    try testing.expect(!try canCache(ar, "POST", &.{}, 200, &.{}, true));
    try testing.expect(!try canCache(ar, "GET", &.{}, 500, &.{}, true));
    try testing.expect(try canCache(ar, "GET", &.{}, 500, &.{.{ .name = "Cache-Control", .value = "max-age=5" }}, true));
    try testing.expect(!try canCache(ar, "GET", &.{}, 200, &.{.{ .name = "Cache-Control", .value = "private" }}, true));
    const no_store: []const Field = &.{.{ .name = "Cache-Control", .value = "no-store" }};
    try testing.expect(!try canCache(ar, "GET", no_store, 200, &.{}, true));
    try testing.expect(try canCache(ar, "GET", no_store, 200, &.{}, false));
}

test "vary" {
    const resp: []const Field = &.{.{ .name = "Vary", .value = "Accept-Encoding, Accept-Language" }};
    const gz: []const Field = &.{.{ .name = "Accept-Encoding", .value = "gzip" }};
    const id: []const Field = &.{.{ .name = "accept-encoding", .value = "identity" }};
    try testing.expect(varyMatches(gz, gz, resp));
    try testing.expect(!varyMatches(id, gz, resp));
    try testing.expect(!varyMatches(&.{}, gz, resp));
    try testing.expect(varyMatches(id, gz, &.{}));
    try testing.expect(!varyMatches(gz, gz, &.{.{ .name = "Vary", .value = "*" }}));
}
