//  Licensed to the Apache Software Foundation (ASF) under one
//  or more contributor license agreements.  See the NOTICE file
//  distributed with this work for additional information
//  regarding copyright ownership.  The ASF licenses this file
//  to you under the Apache License, Version 2.0 (the
//  "License"); you may not use this file except in compliance
//  with the License.  You may obtain a copy of the License at
//
//  http://www.apache.org/licenses/LICENSE-2.0
//
//  Unless required by applicable law or agreed to in writing, software
//  distributed under the License is distributed on an "AS IS" BASIS,
//  WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
//  See the License for the specific language governing permissions and
//  limitations under the License.

//! The executable form of a rule set for one hook, and the validator that
//! decides whether the interpreter may run it.
//!
//! A plan is straight-line code: control flow is only forward jumps, so a
//! plan of n ops executes at most n ops. Everything an op refers to (header
//! names, literals, value parts, called plugins) is an index into a table
//! owned by the plan, resolved once at load.

const std = @import("std");
const cast = @import("cast").cast;
const overridable = @import("overridable.zig");
const regex = @import("regex.zig");
pub const cookie = @import("cookie.zig");
pub const query = @import("query.zig");

pub const Regex = regex.Regex;
pub const max_groups = regex.max_groups;

/// Upper bound on captures in scope at once, which is how deeply ifs that
/// capture can nest. Each has its own slot.
pub const max_capture_slots = 4;

/// Upper bound on ops per hook. It bounds the per-transaction cost of a
/// rule set and keeps op indices within u16.
pub const max_ops: usize = 4096;

/// Upper bound on the parts one built value can concatenate.
pub const max_value_parts: usize = 16;

/// Upper bound on a value's length in Plan.parts, where each part may be
/// followed by an encode_last.
pub const max_value_slots: usize = 2 * max_value_parts;

pub const Hook = enum(u8) {
    remap,
    read_request,
    send_request,
    read_response,
    send_response,
};

/// The four HTTP messages a transaction has, as seen from the proxy.
pub const Target = enum(u8) {
    client_request,
    server_request,
    server_response,
    client_response,
};

/// Index into Plan.strings.
pub const StrId = u16;

/// The literal comparisons come before regex: the interpreter keeps them on
/// its fast path by testing that a kind is below regex.
pub const MatchKind = enum(u8) {
    /// The subject is present; value is ignored.
    exists,
    equals,
    prefix,
    suffix,
    contains,
    /// The subject matches Plan.regexes[value]; nocase is in the pattern.
    regex,
    /// The client address is in one of the ranges Plan.cidr_lists[value].
    cidr,
    /// The subject equals one of the strings Plan.string_sets[value].
    one_of,
};

/// An address range: an IPv4 or IPv6 network and its prefix length.
/// A client address setEffectiveAddress was given.
pub const Address = struct {
    v4: bool,
    /// Network byte order; an IPv4 address uses the first 4 bytes.
    bytes: [16]u8,
};

/// Parses an IPv4 or IPv6 address, without a port or prefix; null for
/// anything else.
pub fn parseAddress(text: []const u8) ?Address {
    var addr: Address = .{ .v4 = true, .bytes = @splat(0) };
    if (std.Io.net.Ip4Address.parse(text, 0)) |a| {
        @memcpy(addr.bytes[0..4], &a.bytes);
        return addr;
    } else |_| {}
    const a = std.Io.net.Ip6Address.parse(text, 0) catch return null;
    addr.v4 = false;
    addr.bytes = a.bytes;
    return addr;
}

pub const Cidr = struct {
    v4: bool,
    /// Network byte order; an IPv4 address uses the first 4 bytes.
    bytes: [16]u8,
    prefix: u8,

    pub fn contains(self: Cidr, v4: bool, addr: *const [16]u8) bool {
        if (self.v4 != v4) {
            return false;
        }
        const full = self.prefix / 8;
        if (!std.mem.eql(u8, self.bytes[0..full], addr[0..full])) {
            return false;
        }
        const rest: u3 = @intCast(self.prefix % 8);
        if (rest == 0) {
            return true;
        }
        const mask = cast(u8, 0xff) << @intCast(8 - @as(u4, rest));
        return (self.bytes[full] & mask) == (addr[full] & mask);
    }
};

/// Upper bound on the ranges one inCidr test lists.
pub const max_cidrs = 1024;

/// Upper bound on the strings one oneOf test lists.
pub const max_set_strings = 1024;

/// How a condition compares its subject against a literal or a pattern.
pub const Match = struct {
    kind: MatchKind,
    /// Index into Plan.strings; for regex into Plan.regexes, for cidr into
    /// Plan.cidr_lists and for one_of into Plan.string_sets.
    value: StrId = 0,
    nocase: bool = false,
};

/// Where a regex condition that matches keeps its captures: the groups in
/// the mask (bit n for group n) are copied into the slot, so they outlive
/// changes to the message they came from.
pub const Capture = struct { slot: u8, groups: u16 };

/// Index into Plan.captures. Ops stay small because a condition that
/// captures names its capture here instead of holding it.
pub const CaptureId = u8;
pub const no_capture: CaptureId = std.math.maxInt(CaptureId);

/// A part of the client request URL. path is the URL path without its leading
/// slash, as ATS and header_rewrite present it: "a/b" for "/a/b", and "" for
/// "/". query has no leading '?'. port is the effective port in decimal,
/// which the scheme implies when the URL names none.
pub const UrlPart = enum(u8) { host, path, query, scheme, port };

/// The redirect statuses for which core adds the Location header when a
/// remap plugin redirects.
pub fn isRemapRedirectStatus(code: u16) bool {
    return code == 301 or code == 302 or code == 307 or code == 308;
}

/// The statuses a response's redirect may take: those that redirect with a
/// Location.
pub fn isResponseRedirectStatus(code: u16) bool {
    return code == 301 or code == 302 or code == 303 or code == 307 or code == 308;
}

/// Whether respond may answer with code: one that has a body. Redirects
/// have redirect(), which adds the Location they need.
pub fn isRespondStatus(code: u16) bool {
    return (200 <= code and code <= 599) and code != 204 and code != 304 and !(300 <= code and code <= 399);
}

/// Whether value may be a body's Content-Type: core copies it into the
/// header as a C string, so it must be one printable line.
pub fn contentTypeAllowed(value: []const u8) bool {
    if (value.len == 0) {
        return false;
    }
    for (value) |ch| {
        if (ch < ' ' or ch == 0x7f) {
            return false;
        }
    }
    return true;
}

/// Whether value may be a redirect target, which ends up in the Location
/// header. Each refusal stops a target built as "/" plus client text from
/// naming another site: browsers read a backslash as a slash, so
/// `/\evil.com` goes to evil.com, as does `//evil.com`; they read
/// `https:evil.com` as `https://evil.com`; and in `https://a.example@evil.com`
/// everything before the '@' is user information. A scheme other than http
/// or https, such as ftp or file, is refused: a browser hands it to another
/// program, or a following Traffic Server can't fetch it.
pub fn redirectValueAllowed(value: []const u8) bool {
    if (value.len == 0 or std.mem.startsWith(u8, value, "//")) {
        return false;
    }
    for (value) |ch| {
        if (ch <= ' ' or ch == 0x7f or ch == '\\') {
            return false;
        }
    }
    const before_path = value[0 .. std.mem.indexOfAny(u8, value, "/?#") orelse value.len];
    const colon = std.mem.indexOfScalar(u8, before_path, ':') orelse return true;
    const scheme = value[0..colon];
    if (!std.ascii.eqlIgnoreCase(scheme, "http") and !std.ascii.eqlIgnoreCase(scheme, "https")) {
        return false;
    }
    if (!std.mem.startsWith(u8, value[colon..], "://")) {
        return false;
    }
    const rest = value[colon + 3 ..];
    const authority = rest[0 .. std.mem.indexOfAny(u8, rest, "/?#") orelse rest.len];
    return authority.len != 0 and std.mem.indexOfScalar(u8, authority, '@') == null;
}

/// Decodes src's percent escapes once into dst, as header_rewrite's [NORM]
/// does, and returns the decoded bytes; dst must be at least src.len. An
/// escape of a control character (%00-%1F, %7F) stays encoded, so a decoded
/// value can't carry CR or LF into a header. So does an escaped '?' or '#',
/// so a decoded path placed in a whole URL can't start its query or
/// fragment. A malformed escape such as
/// "%4z" or a trailing "%" is copied unchanged. Decoding once, as RFC 3986
/// says, leaves "%2569" as "%69": the "%" from "%25" is data.
pub fn percentDecode(dst: []u8, src: []const u8) []u8 {
    std.debug.assert(src.len <= dst.len);
    var out: usize = 0;
    var i: usize = 0;
    while (i < src.len) {
        if (src[i] == '%' and 2 < src.len - i) {
            const hi = std.fmt.charToDigit(src[i + 1], 16) catch 0xff;
            const lo = std.fmt.charToDigit(src[i + 2], 16) catch 0xff;
            if (hi != 0xff and lo != 0xff) {
                const byte = hi * 16 + lo;
                if (0x20 <= byte and byte != 0x7f and byte != '?' and byte != '#') {
                    dst[out] = byte;
                    out += 1;
                    i += 3;
                    continue;
                }
            }
        }
        dst[out] = src[i];
        out += 1;
        i += 1;
    }
    return dst[0..out];
}

/// Whether percentEncodeTail escapes ch: controls, space, DEL and the other
/// characters Traffic Server's cachekey plugin escapes in a key. Bytes past
/// ASCII stay as they are.
fn needsEncoding(ch: u8) bool {
    return ch <= ' ' or ch == 0x7f or std.mem.indexOfScalar(u8, "\"#%,<>[\\]^`{|}~", ch) != null;
}

/// Percent-encodes buf[start..end] in place, with upper-case digits, and
/// returns its new end, or null when buf is too short for it. '%' is encoded
/// too, so different texts never encode alike.
pub fn percentEncodeTail(buf: []u8, start: usize, end: usize) ?usize {
    var escapes: usize = 0;
    for (buf[start..end]) |ch| {
        escapes += @intFromBool(needsEncoding(ch));
    }
    if (buf.len - end < 2 * escapes) {
        return null;
    }
    const new_end = end + 2 * escapes;
    // From the back, so each byte is read before its place is written.
    var from = end;
    var to = new_end;
    while (from != to) {
        from -= 1;
        const ch = buf[from];
        if (needsEncoding(ch)) {
            to -= 3;
            const hex = "0123456789ABCDEF";
            buf[to..][0..3].* = .{ '%', hex[ch >> 4], hex[ch & 0xf] };
        } else {
            to -= 1;
            buf[to] = ch;
        }
    }
    return new_end;
}

test "percentEncodeTail escapes what a key can't hold, and nothing else" {
    const reserved = " \"#%,<>[\\]^`{|}~";
    for (0..256) |i| {
        const ch = cast(u8, i);
        var buf: [4]u8 = .{ 'x', ch, 0, 0 };
        const end = percentEncodeTail(&buf, 1, 2).?;
        const escaped = i < 0x20 or i == 0x7f or std.mem.indexOfScalar(u8, reserved, ch) != null;
        var want_buf: [4]u8 = undefined;
        const want = if (escaped) try std.fmt.bufPrint(&want_buf, "x%{X:0>2}", .{ch}) else try std.fmt.bufPrint(&want_buf, "x{c}", .{ch});
        try testing.expectEqualStrings(want, buf[0..end]);
    }
}

test "percentEncodeTail leaves what comes before the tail, and needs room for every escape" {
    const text = "a b/%2f,c";
    const want = "a b/%252f%2Cc";
    var buf: [want.len]u8 = undefined;
    @memcpy(buf[0..text.len], text);
    try testing.expectEqualStrings(want, buf[0..percentEncodeTail(&buf, 4, text.len).?]);
    @memcpy(buf[0..text.len], text);
    try testing.expectEqual(@as(?usize, null), percentEncodeTail(buf[0 .. want.len - 1], 4, text.len));
    // Nothing to encode needs no room.
    @memcpy(buf[0..3], "abc");
    try testing.expectEqual(@as(?usize, 3), percentEncodeTail(buf[0..3], 0, 3));
    try testing.expectEqual(@as(?usize, 3), percentEncodeTail(buf[0..3], 3, 3));
}

test "percentDecode decodes once and keeps controls, '?', '#' and malformed escapes" {
    var buf: [64]u8 = undefined;
    const cases = [_]struct { []const u8, []const u8 }{
        .{ "pr%69vate", "private" },
        .{ "pr%2569vate", "pr%69vate" },
        .{ "50%25-off", "50%-off" },
        .{ "%2F%2f", "//" },
        .{ "a%0D%0Ab%00%1f%7F", "a%0D%0Ab%00%1f%7F" },
        .{ "%20%7e%80%FF", " ~\x80\xff" },
        .{ "a%3Fadmin=1%23top%3f%3D", "a%3Fadmin=1%23top%3f=" },
        .{ "%4z%", "%4z%" },
        .{ "%4", "%4" },
        .{ "%%41", "%A" },
        .{ "", "" },
    };
    for (cases) |c| {
        try testing.expectEqualStrings(c[1], percentDecode(&buf, c[0]));
    }
}

/// The longest host core keeps in the Host header it writes at remap.
pub const max_host_len = 255;

/// Whether value is a host core's own URL parser would accept: a name of
/// letters, digits and -._~, or an IPv6 literal in brackets. Percent escapes
/// are refused because the cache key unescapes the host but not the path, so
/// an escaped '/' could make two URLs share a key.
fn hostAllowed(value: []const u8) bool {
    if (value.len == 0 or max_host_len < value.len) {
        return false;
    }
    if (value[0] == '[') {
        if (value.len < 3 or value[value.len - 1] != ']') {
            return false;
        }
        for (value[1 .. value.len - 1]) |ch| {
            if (!std.ascii.isHex(ch) and ch != ':' and ch != '.') {
                return false;
            }
        }
        return true;
    }
    for (value) |ch| {
        if (!std.ascii.isAlphanumeric(ch) and ch != '-' and ch != '.' and ch != '_' and ch != '~') {
            return false;
        }
    }
    return true;
}

/// Whether value may become this part of a URL. Core's URL setters copy bytes
/// as given and print them into the origin request line, so a value from a
/// client header could otherwise add a query, a fragment or a second request
/// line. path is checked after its optional leading slash is removed.
pub fn urlValueAllowed(part: UrlPart, value: []const u8) bool {
    for (value) |ch| {
        if (ch <= ' ' or ch == 0x7f) {
            return false;
        }
    }
    return switch (part) {
        .host => hostAllowed(value),
        // value is the path without its leading slash; one more would make
        // the request line's path start "//", which some origins read as a
        // host.
        .path => std.mem.indexOfAny(u8, value, "?#") == null and !std.mem.startsWith(u8, value, "/"),
        .query => std.mem.indexOfScalar(u8, value, '#') == null,
        .scheme => std.mem.eql(u8, value, "http") or std.mem.eql(u8, value, "https"),
        .port => false,
    };
}

/// A whole URL split into the parts the URL setters take. scheme is
/// "http" or "https" whatever its case was; port is 0 when the URL names
/// none, so the scheme's default applies; path has no leading slash.
pub const UrlParts = struct {
    scheme: []const u8,
    host: []const u8,
    port: u16,
    path: []const u8,
    query: []const u8,
};

/// Splits an absolute http or https URL whose every part passes
/// urlValueAllowed; null for anything else. A fragment is refused, since a
/// request URL has none, and so is user information, which hostAllowed's
/// refusal of '@' covers.
pub fn splitUrl(value: []const u8) ?UrlParts {
    const sep = std.mem.indexOf(u8, value, "://") orelse return null;
    const scheme: []const u8 = if (std.ascii.eqlIgnoreCase(value[0..sep], "http"))
        "http"
    else if (std.ascii.eqlIgnoreCase(value[0..sep], "https"))
        "https"
    else
        return null;
    const rest = value[sep + 3 ..];
    const authority_end = std.mem.indexOfAny(u8, rest, "/?#") orelse rest.len;
    const authority = rest[0..authority_end];
    // An IPv6 host keeps its brackets; a port follows the closing one.
    const host_end = if (std.mem.startsWith(u8, authority, "["))
        (std.mem.indexOfScalar(u8, authority, ']') orelse return null) + 1
    else
        std.mem.indexOfScalar(u8, authority, ':') orelse authority.len;
    var port: u16 = 0;
    if (host_end != authority.len) {
        if (authority[host_end] != ':') {
            return null;
        }
        const digits = authority[host_end + 1 ..];
        for (digits) |ch| {
            if (!std.ascii.isDigit(ch)) {
                return null;
            }
        }
        port = std.fmt.parseInt(u16, digits, 10) catch return null;
        if (port == 0) {
            return null;
        }
    }
    var path = rest[authority_end..];
    var query_text: []const u8 = "";
    if (std.mem.indexOfScalar(u8, path, '?')) |q| {
        query_text = path[q + 1 ..];
        path = path[0..q];
    }
    if (std.mem.startsWith(u8, path, "/")) {
        path = path[1..];
    }
    const parts: UrlParts = .{ .scheme = scheme, .host = authority[0..host_end], .port = port, .path = path, .query = query_text };
    if (!urlValueAllowed(.host, parts.host) or !urlValueAllowed(.path, parts.path) or !urlValueAllowed(.query, parts.query)) {
        return null;
    }
    return parts;
}

/// A part of the current time, in UTC. month and day count from 1, as on a
/// calendar; year_day is 1 on January 1; weekday is 0 on Sunday, as in
/// header_rewrite's NOW.
pub const TimeField = enum(u8) {
    year,
    month,
    day,
    hour,
    minute,
    weekday,
    year_day,

    /// The values the field takes; a test outside them could never hold.
    pub fn range(self: TimeField) struct { u16, u16 } {
        return switch (self) {
            .year => .{ 1970, max_year },
            .month => .{ 1, 12 },
            .day => .{ 1, 31 },
            .hour => .{ 0, 23 },
            .minute => .{ 0, 59 },
            .weekday => .{ 0, 6 },
            .year_day => .{ 1, 366 },
        };
    }
};

/// The last year a time converts to; a clock past it reads as its last
/// second, so a broken clock can't overflow a field.
pub const max_year = 9999;
const max_epoch_seconds: i64 = 253402300799;

/// The current time split into the fields TimeField names, in UTC.
pub const Utc = struct {
    fields: [std.enums.values(TimeField).len]u16,
    /// Seconds since 1970-01-01T00:00:00Z, clamped as the fields are.
    epoch: u64,

    pub fn get(self: Utc, field: TimeField) u16 {
        return self.fields[@backingInt(field)];
    }
};

/// The length of every HTTP date httpDate writes.
pub const http_date_len = 29;

/// Writes utc as an HTTP date, RFC 9110 §5.6.7's IMF-fixdate, the form
/// Date, Expires and Last-Modified take: "Sun, 06 Nov 1994 08:49:37 GMT".
/// Years stay four digits, since utcFromEpoch clamps them to 1970-9999.
pub fn httpDate(utc: Utc, buf: *[http_date_len]u8) []const u8 {
    const days = [_][]const u8{ "Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat" };
    const months = [_][]const u8{ "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec" };
    const text = std.fmt.bufPrint(buf, "{s}, {d:0>2} {s} {d:0>4} {d:0>2}:{d:0>2}:{d:0>2} GMT", .{
        days[utc.get(.weekday)],
        utc.get(.day),
        months[utc.get(.month) - 1],
        utc.get(.year),
        utc.get(.hour),
        utc.get(.minute),
        utc.epoch % 60,
    }) catch unreachable;
    std.debug.assert(text.len == http_date_len);
    return text;
}

/// Splits seconds since 1970-01-01T00:00:00Z into UTC fields in constant
/// time, with Howard Hinnant's days-to-civil algorithm. Times before 1970
/// or after max_year are clamped into that range.
pub fn utcFromEpoch(epoch_seconds: i64) Utc {
    const secs: u64 = @intCast(std.math.clamp(epoch_seconds, 0, max_epoch_seconds));
    const days = secs / 86400;
    const day_secs = secs % 86400;
    // Counted from 0000-03-01, so the leap day ends a year.
    const z = days + 719468;
    const era = z / 146097;
    const doe = z - era * 146097;
    const yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    const doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    const mp = (5 * doy + 2) / 153;
    const day = doy - (153 * mp + 2) / 5 + 1;
    const month = if (mp < 10) mp + 3 else mp - 9;
    const year = yoe + era * 400 + @intFromBool(month <= 2);
    const leap = (year % 4 == 0 and year % 100 != 0) or year % 400 == 0;
    const before_march: u64 = 31 + 28 + cast(u64, @intFromBool(leap));
    // doy counts from March 1.
    const year_day = if (306 <= doy) doy - 306 + 1 else doy + before_march + 1;
    var utc: Utc = .{ .fields = undefined, .epoch = secs };
    const values = [_]struct { TimeField, u64 }{
        .{ .year, year },
        .{ .month, month },
        .{ .day, day },
        .{ .hour, day_secs / 3600 },
        .{ .minute, day_secs % 3600 / 60 },
        // 1970-01-01 was a Thursday.
        .{ .weekday, (days + 4) % 7 },
        .{ .year_day, year_day },
    };
    for (values) |v| {
        utc.fields[@backingInt(v[0])] = @intCast(v[1]);
    }
    return utc;
}

/// One piece of a value built at run time. Header parts read the current
/// value of a header; a missing header contributes nothing.
/// A header field of one message, by name.
pub const FieldRef = struct { target: Target, name: StrId };

pub const Part = union(enum) {
    literal: StrId,
    header: FieldRef,
    url: UrlPart,
    /// A header or URL part percent-decoded once; see percentDecode.
    header_decoded: FieldRef,
    url_decoded: UrlPart,
    /// A cookie's value, or "" when the request has none of that name.
    cookie: FieldRef,
    /// A client request URL query parameter's value (see query.find), or ""
    /// when it has none of that name; the name indexes Plan.strings.
    query_param: StrId,
    query_param_decoded: StrId,
    method,
    /// A group a regex condition captured into slot.
    capture: struct { slot: u8, group: u8 },
    /// One of the transaction's addresses as text, or "" when it has none.
    ip: Addr,
    /// One of the transaction's addresses cut to a prefix, as text, or ""
    /// when it has none.
    ip_prefix: AddrPrefix,
    /// Text about the transaction, or "" when it has none; see TxnText.
    txn_text: TxnText,
    /// A field of a geolocation database's entry for the client's address,
    /// or "" when it has none.
    geo: GeoRead,
    /// The client request URL's query appended as header_rewrite's [QSA]
    /// does: "?" and the query, or "&" and the query when the value built
    /// so far has a '?', or nothing when there is no query.
    query_suffix,
    /// The transaction's cache lookup result; see cache_statuses.
    cache_status,
    /// The client request URL's query with its parameters sorted; see
    /// query.sorted.
    sorted_query,
    /// The URL the cache lookup used, "" when there was none.
    cache_key,
    /// The client request URL's query with some parameters kept or
    /// dropped, sorted or not: Plan.query_filters[n]. Burrow only.
    query_filter: u16,
    /// The nth state the rule set declared (n < Plan.state_count), or
    /// nothing when the request hasn't set it.
    state: u16,
    /// A number about the transaction, in decimal; see Number.
    number: Number,
    /// The UUID traffic_server made when it started.
    process_id,
    /// process_id, "-" and the transaction's id: core's unique id for the
    /// transaction, as its logs show it.
    unique_id,
    /// The current UTC time as an HTTP date, from the same instant time_in
    /// tests; see httpDate.
    http_date,
    /// Percent-encodes what the part before it added to the value; see
    /// percentEncodeTail. That part must be one encodable allows.
    encode_last,
};

/// Whether an encode_last may follow part: text from the request or a
/// response that a client or an origin wrote. A query built for a key is
/// not, since its separators must stay.
pub fn encodable(part: Part) bool {
    return switch (part) {
        .header, .header_decoded, .cookie, .query_param, .query_param_decoded, .capture => true,
        .url, .url_decoded => |p| p == .path or p == .query or p == .host,
        else => false,
    };
}

/// Which parameters a query_filter part keeps: the query's, without
/// changing the request's (`query.filtered`). Burrow only.
pub const QueryFilter = struct {
    /// Keeps the parameters picked (only, onlyMatching), or drops them
    /// (without, withoutMatching).
    keep: bool,
    /// Ordered as sorted_query orders them.
    sort: bool,
    pick: union(enum) {
        /// Parameter names, joined by '&' (as rm_query_params has them),
        /// compared as query.find compares them.
        names: StrId,
        /// Plan.regexes[n], matched against each name percent-decoded; a
        /// match failing (a bound reached) fails the op.
        pattern: u16,
    },
};

/// A value built by concatenating Plan.parts[start .. start + len].
pub const Value = struct {
    start: u16,
    len: u8,
};

/// The value a set_config op gives a setting. A string is an index into
/// Plan.strings, whose bytes outlive every transaction the plan runs for and
/// are followed by a NUL: core keeps the pointer for some string settings
/// instead of copying it, and reads them as C strings.
pub const ConfigValue = union(overridable.Type) {
    int: i64,
    float: f32,
    string: StrId,
};

/// One transaction setting change. setting indexes overridable.settings, or
/// is null for a setting the table doesn't have, which another traffic_server
/// version may; its type then comes from the value's literal.
pub const ConfigSet = struct {
    setting: ?u16,
    value: ConfigValue,
};

/// What a condition reads. Conditions only read; the result goes to the
/// interpreter's condition flag, which jump_if_true/jump_if_false test.
/// What a condition tests. The interpreter's fast path takes the subjects
/// before ip, so they must stay first.
pub const Subject = union(enum) {
    header: FieldRef,
    url: UrlPart,
    method,
    /// One of the transaction's addresses; one it lacks matches nothing.
    ip: Addr,
    /// One of the transaction's addresses cut to a prefix, as text; one it
    /// lacks matches nothing.
    ip_prefix: AddrPrefix,
    /// A header or URL part percent-decoded once; see percentDecode. Not for
    /// exists, which decoding doesn't change.
    header_decoded: FieldRef,
    url_decoded: UrlPart,
    /// A cookie of a request's Cookie header; name is the cookie's name.
    cookie: FieldRef,
    /// A parameter of the client request URL's query, by name (see
    /// query.find); decoded is not for exists.
    query_param: StrId,
    query_param_decoded: StrId,
    /// The transaction's cache lookup result; see cache_statuses.
    cache_status,
    /// The nth state the rule set declared; one the request hasn't set
    /// doesn't exist.
    state: u16,
    /// Text about the transaction; text it lacks matches nothing.
    txn_text: TxnText,
    /// A field of a geolocation database's entry for the client's address;
    /// a field the entry lacks matches nothing.
    geo: GeoRead,
};

/// What cacheStatus() reads, as header_rewrite's CACHE names it: the cache
/// lookup's result, indexed by core's TSCacheLookupResult, then "none" when
/// no lookup ran, as when remap answered the client itself.
pub const cache_statuses = [_][]const u8{ "miss", "hit-stale", "hit-fresh", "skipped", "none" };

/// The cache_statuses entry for core's lookup result; "none" for any value
/// core doesn't define, including no lookup.
pub fn cacheStatusName(result: c_int) []const u8 {
    if (result < 0 or cache_statuses.len - 1 <= result) {
        return cache_statuses[cache_statuses.len - 1];
    }
    return cache_statuses[@intCast(result)];
}

/// Whether a hook runs after the cache lookup, so cacheStatus() can tell
/// it. Remap runs before it.
pub fn cacheStatusAvailable(hook: Hook) bool {
    return hook == .send_request or hook == .read_response or hook == .send_response;
}

/// A number about the transaction and its connections that core keeps:
/// an id, a count, a port, or 0 or 1 for whether something holds.
pub const TxnNumber = enum(u8) {
    /// Core's id for the transaction, unique while traffic_server runs.
    txn_id,
    /// Core's id for the client connection.
    session_id,
    /// How many transactions the client connection has carried, this one
    /// included.
    txn_count,
    /// How many transactions the connection to the origin carried before
    /// this one: 0 on a new connection. Only send_request and
    /// read_response have one.
    server_txn_count,
    /// The client's port, from the source IpSource chose, as the client
    /// address is.
    client_port,
    /// Traffic Server's port that the client connected to.
    local_port,
    /// The next hop's port, once Traffic Server picks it.
    next_hop_port,
    /// 1 for a request Traffic Server or a plugin made itself
    /// (TSHttpTxnIsInternal), 0 for a client's.
    internal,
    /// The kernel's view of the client's TCP connection, in TcpInfo's
    /// order, as header_rewrite's TCP-INFO gives it. None for an internal
    /// request, a client not on TCP, or a system without TCP_INFO.
    tcp_rtt,
    tcp_rto,
    tcp_snd_cwnd,
    tcp_retrans,

    /// A field of the client connection's TCP_INFO.
    pub fn tcpInfo(field: TcpInfo) TxnNumber {
        return @fromBackingInt(@backingInt(TxnNumber.tcp_rtt) + @backingInt(field));
    }
};

/// The fields of TCP_INFO header_rewrite's TCP-INFO reads.
pub const TcpInfo = enum(u8) {
    /// The smoothed round-trip time, in microseconds.
    rtt,
    /// The retransmission timeout, in microseconds.
    rto,
    /// The congestion window, in segments.
    snd_cwnd,
    /// The segments sent again and not yet acknowledged.
    retrans,
};

/// A field of the client session's word, a number every transaction on the
/// connection shares, as header_rewrite's SESSION-FLAG, SESSION-INT8 and
/// SESSION-INT16 are: in its layout, 16 flags in bits 0-15, four int8s in
/// bits 16-47 and one int16 in bits 48-63. A field never set is 0.
pub const SessionField = packed struct(u8) {
    kind: Kind,
    index: u4 = 0,
    _: u2 = 0,

    pub const Kind = enum(u2) { flag, int8, int16, _ };

    pub const flag_count = 16;
    pub const int8_count = 4;

    pub fn valid(f: SessionField) bool {
        return switch (f.kind) {
            .flag => true,
            .int8 => f.index < int8_count,
            .int16 => f.index == 0,
            _ => false,
        } and f._ == 0;
    }

    /// The largest value the field holds: a flag is 0 or 1.
    pub fn max(f: SessionField) u16 {
        return switch (f.kind) {
            .flag => 1,
            .int8 => 0xff,
            else => 0xffff,
        };
    }

    pub fn shift(f: SessionField) u6 {
        return switch (f.kind) {
            .flag => f.index,
            .int8 => @as(u6, flag_count) + @as(u6, f.index) * 8,
            else => 48,
        };
    }

    /// The field's bits in the word.
    pub fn mask(f: SessionField) u64 {
        return cast(u64, f.max()) << f.shift();
    }

    /// The field's value in word.
    pub fn get(f: SessionField, word: u64) u16 {
        return @intCast((word >> f.shift()) & f.max());
    }
};

/// A number rules can test with in(lo, hi) or use in a value.
pub const Number = union(enum) {
    txn: TxnNumber,
    /// A random number from 0 to n - 1, drawn again each time it is read;
    /// 1 <= n.
    random: u16,
    session: SessionField,
    /// A state's text read as a plain decimal number, as header_rewrite's
    /// STATE-INT8 is tested: 0 while unset, and no number, so no range
    /// holds it, when the text isn't one.
    state: u16,
    /// 1 while the control is on, 0 while it is off.
    http_cntl: HttpCntl,
    /// 1 while the nth file the rule set checks is readable, as
    /// header_rewrite's ACCESS; n < Plan.check_count.
    file_readable: u16,
    /// The autonomous system number in the nth geolocation database's entry
    /// for the client's address; n < Plan.geo_count.
    geo_asn: u8,
    /// 1 when the nth geolocation database flags the client's address, 0
    /// when it does not (or has no entry for it).
    geo_flag: GeoFlagRead,
    /// A part of the current UTC time, from the same instant time_in tests.
    time: TimeField,
    /// Seconds since 1970 in UTC, header_rewrite's %{NOW}, from the same
    /// instant time_in tests.
    epoch,
};

/// Whether a hook can read number: the origin connection's count only
/// where the transaction has one.
pub fn numberAvailable(hook: Hook, number: Number) bool {
    return switch (number) {
        .txn => |t| switch (t) {
            .server_txn_count => hook == .send_request or hook == .read_response,
            .next_hop_port => originAvailable(hook),
            else => true,
        },
        .random, .session, .state, .http_cntl, .file_readable, .geo_asn, .geo_flag, .time, .epoch => true,
    };
}

pub const Op = union(enum) {
    /// flag = match(subject) != negate
    cond: struct { subject: Subject, match: Match, negate: bool = false, capture: CaptureId = no_capture },
    /// flag = (lo <= status <= hi) != negate, on the response this hook sees.
    status_in: struct { lo: u16, hi: u16, negate: bool = false },
    /// flag = (lo <= field of the current UTC time <= hi) != negate. Every
    /// time test in one run sees the same instant.
    time_in: struct { field: TimeField, lo: u16, hi: u16, negate: bool = false },
    /// flag = (lo <= number <= hi) != negate. A number the transaction
    /// lacks is in no range.
    /// With greater, the range is every number above hi, and lo is 0: a
    /// count or a state has no largest value for hi to reach. The bounds
    /// are 32 bits, since TCP_INFO's times are microseconds; aligned to 2,
    /// they make this op 14 bytes and every op 16.
    number_in: struct { number: Number, lo: u32 align(2), hi: u32 align(2), negate: bool = false, greater: bool = false },
    jump: u16,
    jump_if_true: u16,
    jump_if_false: u16,

    /// Replaces every field with this name by one field holding value.
    set_header: struct { target: Target, name: StrId, value: Value },
    /// Appends a field, leaving existing ones alone.
    add_header: struct { target: Target, name: StrId, value: Value },
    /// Removes every field with this name.
    rm_header: struct { target: Target, name: StrId },
    /// Sets cookie name in a request's Cookie header (see cookie.Edit); with
    /// add, only if the request has none of that name. A built value that is
    /// not a valid cookie value fails the op.
    set_cookie: struct { target: Target, name: StrId, value: Value, add: bool },
    /// Removes every cookie named name.
    rm_cookie: struct { target: Target, name: StrId },
    /// Sets attr on the response's Set-Cookie fields for cookie, or every
    /// one with null (see cookie.editAttribute); with on false, removes it.
    /// value is a valued attribute's; a built value that is empty changes
    /// nothing, and one that isn't an attribute value fails the op.
    set_cookie_attribute: struct { target: Target, attr: cookie.Attribute, on: bool, cookie: ?StrId, value: Value },
    set_status: u16,
    /// Sets the reason phrase of the response the hook sees (statusTarget)
    /// to the built value; an empty one leaves the reason as it is.
    set_reason: Value,
    /// Runs the nth remap plugin the rule set loaded; n < Plan.plugin_count.
    call_plugin: u16,
    /// Changes part of the client request URL, in remap only. part is never
    /// port; a built value failing urlValueAllowed fails the op.
    set_url: struct { part: UrlPart, value: Value },
    /// Sets a parameter of the client request URL's query, in remap only
    /// (see query.Edit). A built value failing query.valueAllowed fails the
    /// op.
    set_query_param: struct { name: StrId, value: Value },
    /// Removes the client request URL's query parameters named in names,
    /// or with keep those not named, in remap only. names joins names with
    /// '&', which no name holds.
    rm_query_params: struct { names: StrId, keep: bool },
    /// Replaces the client request URL with the built value, in remap only.
    /// A value splitUrl refuses fails the op.
    replace_url: Value,
    /// Sets the client request URL's port, in remap only; 1-65535.
    set_port: u16,
    /// Answers with a redirect to the built URL instead of going on to the
    /// origin, in remap only. Ends the plan, as a plugin's redirect does.
    redirect: struct { status: u16, value: Value },
    /// Turns the hook's response into a redirect to the built URL: sets its
    /// Location, then its status, in read_response and send_response only.
    /// A built value failing redirectValueAllowed fails the op before either
    /// changes.
    response_redirect: struct { target: Target, status: u16, value: Value },
    /// Answers with status and the built body instead of going on to the
    /// origin, in remap only. Ends the plan, as redirect does. An empty
    /// body leaves core's own page for that status.
    respond: struct { status: u16, body: Value, content_type: StrId },
    /// Replaces the body of a response Traffic Server generated itself,
    /// such as an error or a redirect, in send_response only; core ignores
    /// it for a response from the origin or the cache. Empty removes it.
    set_body: struct { body: Value, content_type: StrId },
    /// Fetches the built URL, an absolute http or https URL, through
    /// Traffic Server once the rules finish, and answers the client with
    /// its body in place of the origin's, in read_response only. A
    /// content type overrides the fetched response's.
    set_body_from: struct { url: Value, content_type: ?StrId },
    /// Applies Plan.configs[n] to the transaction.
    set_config: u16,
    /// Sets one of the transaction's controls, in a hook where
    /// httpCntlAvailable says it still matters.
    set_http_cntl: struct { cntl: HttpCntl, on: bool },
    /// Sets one of the transaction's timeouts to the origin, in
    /// milliseconds, 1 to max_timeout_ms, in a hook where
    /// originTimeoutAvailable says it still matters. Aligned to 2 so that
    /// Op stays 2-aligned and 16 bytes.
    set_origin_timeout: struct { kind: OriginTimeout, ms: u32 align(2) },
    /// Turns on the transaction's debug flag, so burrow writes its access
    /// log line to stderr as well. It stays on for the rest of the
    /// transaction.
    set_debug,
    /// Makes clientIp() give the address from this source, from here to the
    /// end of the transaction, in every zig_dsl instance it runs.
    set_ip_source: IpSource,
    /// Adds 1 to the nth counter the rule set declared; n < Plan.counter_count.
    increment: u16,
    /// Sets the transaction's next-hop strategy to the nth the rule set
    /// names, n < Plan.strategy_count, or with null clears it, so that
    /// parent.config applies. In remap only: parent selection reads it
    /// before any later hook.
    set_strategy: ?u16,
    /// Sets the nth state the rule set declared to the built value, or with
    /// null clears it. A state lasts the request, in every hook, and is
    /// never part of a message.
    set_state: struct { index: u16, value: ?Value },
    /// Sets a field of the client session's word to the built value, a
    /// plain decimal number from 0 to the field's max; in any hook.
    set_session: struct { field: SessionField, value: Value },
    /// Marks the packets of the response to the client with this DSCP
    /// (RFC 2474), in remap and send_response only. The last mark set
    /// before the response goes out wins.
    set_dscp: u6,
    /// Sets the Linux socket mark (SO_MARK) of the connection to the
    /// client, which routing and netfilter rules can match, in remap and
    /// send_response only. Aligned to 2 so that Op stays 2-aligned and 16
    /// bytes.
    set_mark: u32 align(2),
    /// Sets the TCP congestion control algorithm (TCP_CONGESTION) of the
    /// connection to the client, by name, in remap and send_response only.
    /// The name passes congestionControlAllowed.
    set_congestion_control: StrId,
    /// Sets the key the cache looks the transaction up and stores it under,
    /// in place of its URL; in remap only, as the lookup follows. Core keeps
    /// the first key a transaction sets. A built value failing
    /// cacheKeyAllowed fails the op.
    set_cache_key: Value,
    /// Sets what consistent-hash parent selection hashes, in place of the
    /// path and query; in remap only, as the parents are chosen after it.
    /// The first key a transaction sets stays. A built value failing
    /// cacheKeyAllowed fails the op. Burrow only.
    set_parent_key: Value,
    /// Gives the transaction the built address as the one a plugin verified
    /// for it (TSHttpTxnVerifiedAddrSet), and makes clientIp() give it from
    /// then on; in remap only, as header_rewrite's set-effective-address.
    /// A built value that is empty or not an address changes nothing.
    set_effective_address: Value,
};

/// Whether key may be a cache key: core parses it as a URL, so it is not
/// empty and holds no spaces or control characters.
pub fn cacheKeyAllowed(key: []const u8) bool {
    if (key.len == 0) {
        return false;
    }
    for (key) |ch| {
        if (ch <= ' ' or ch == 0x7f) {
            return false;
        }
    }
    return true;
}

/// The most distinct strategies one rules file may name.
pub const max_strategies = 64;

/// Whether name may be a next-hop strategy's name: what strategies.yaml can
/// hold and a C string can carry, 1-255 bytes with no spaces or controls.
pub fn strategyNameAllowed(name: []const u8) bool {
    if (name.len == 0 or 255 < name.len) {
        return false;
    }
    for (name) |ch| {
        if (ch <= ' ' or ch == 0x7f) {
            return false;
        }
    }
    return true;
}

/// The most counters one rules file may declare.
pub const max_counters = 64;

/// The most states one rules file may declare.
pub const max_states = 64;

/// The most files one rules file may check with burrow.fileReadable.
pub const max_checks = 64;

/// The most geolocation databases one rules file may declare.
pub const max_geo_dbs = 8;

/// A text field of a geolocation database's entry, as header_rewrite's GEO
/// names it. Databases lay their entries out in one of two ways, MaxMind's
/// nested one (country.iso_code) or a flat one (country_code); a host tries
/// both.
pub const GeoText = enum(u8) {
    /// The country's ISO 3166-1 alpha-2 code, such as "US".
    country,
    /// The continent's two-letter code, such as "NA".
    continent,
    /// The name of the autonomous system's organization.
    asn_name,
};

/// A text field of the nth geolocation database's entry for the client's
/// address; db < Plan.geo_count.
pub const GeoRead = struct { db: u8, field: GeoText };

/// What an anonymous-IP database says of an address, true or false.
pub const GeoFlag = enum(u8) {
    /// Any anonymous network: a VPN, a proxy, a hosting provider, Tor.
    anonymous,
    /// A Tor exit node.
    tor,
};

/// A flag of the nth geolocation database's entry for the client's
/// address; db < Plan.geo_count.
pub const GeoFlagRead = struct { db: u8, flag: GeoFlag };

/// Whether name may be a state's name, which the rules files of a request
/// share it by: letters, digits and "._-", at most 64 of them.
pub fn stateNameAllowed(name: []const u8) bool {
    if (name.len == 0 or 64 < name.len) {
        return false;
    }
    for (name) |ch| {
        if (!std.ascii.isAlphanumeric(ch) and ch != '.' and ch != '_' and ch != '-') {
            return false;
        }
    }
    return true;
}

/// Whether name may be a counter's statistic name: letters, digits and
/// "._-", at most 255 of them. Core's own statistics are named "proxy.",
/// and a counter of one of their names would add to that statistic, so
/// those names are refused.
pub fn counterNameAllowed(name: []const u8) bool {
    if (name.len == 0 or 255 < name.len or std.mem.startsWith(u8, name, "proxy.")) {
        return false;
    }
    for (name) |ch| {
        if (!std.ascii.isAlphanumeric(ch) and ch != '.' and ch != '_' and ch != '-') {
            return false;
        }
    }
    return true;
}

pub const ErrorPolicy = enum(u8) {
    /// On a failure the transaction continues as if the remaining rules
    /// did not exist.
    fail_open,
    /// On a failure the transaction is answered with an error.
    fail_closed,
};

pub const Plan = struct {
    hook: Hook,
    ops: []const Op,
    strings: []const []const u8,
    parts: []const Part,
    configs: []const ConfigSet = &.{},
    plugin_count: u16 = 0,
    counter_count: u16 = 0,
    state_count: u16 = 0,
    /// How many files the rule set checks with burrow.fileReadable.
    check_count: u16 = 0,
    /// How many geolocation databases the rule set declares.
    geo_count: u8 = 0,
    strategy_count: u16 = 0,
    regexes: []const Regex = &.{},
    captures: []const Capture = &.{},
    cidr_lists: []const []const Cidr = &.{},
    /// The strings each oneOf test compares against, as Plan.strings ids.
    string_sets: []const []const StrId = &.{},
    /// What each query_filter part keeps.
    query_filters: []const QueryFilter = &.{},
    /// Empty, or one entry per op saying how it uses the interpreter's read
    /// cache (see markRepeatedReads). Empty means no op uses it.
    cache_flags: []const CacheFlags = &.{},
    on_error: ErrorPolicy = .fail_closed,
};

/// How an op uses the interpreter's read cache.
pub const CacheFlags = packed struct(u8) {
    /// Its reads are kept in the cache and looked up there; otherwise they
    /// go to the host.
    read: bool = false,
    /// It may change a value an op before it kept, so the interpreter drops
    /// what it changes from the cache once it has run.
    forget: bool = false,
    _: u6 = 0,
};

/// A value the interpreter's read cache keeps: the first field of a
/// header, or a URL part. A cookie or query parameter is read through the
/// header or the query that holds it.
pub const Read = union(enum) {
    header: FieldRef,
    url: UrlPart,
};

/// What an op may change of what a run has read.
pub const Change = union(enum) {
    none,
    /// The fields of target's message named name, in any case.
    header: struct { target: Target, name: []const u8 },
    /// Anything: the URL, or whatever a called plugin changes.
    all,
};

/// The values a condition reads, as the read cache keeps them.
pub fn subjectRead(subject: Subject) ?Read {
    return switch (subject) {
        .header, .header_decoded => |h| .{ .header = h },
        .url, .url_decoded => |part| if (part == .port) null else .{ .url = part },
        .query_param, .query_param_decoded => .{ .url = .query },
        .method, .ip, .ip_prefix, .cookie, .cache_status, .state, .txn_text, .geo => null,
    };
}

/// The value a part of a built value reads, as the read cache keeps it.
pub fn partRead(part: Part) ?Read {
    return switch (part) {
        .header, .header_decoded => |h| .{ .header = h },
        .url, .url_decoded => |p| if (p == .port) null else .{ .url = p },
        .query_param, .query_param_decoded, .query_suffix, .sorted_query, .query_filter => .{ .url = .query },
        .literal, .cookie, .method, .capture, .ip, .ip_prefix, .txn_text, .geo, .cache_status, .cache_key, .state, .number, .process_id, .unique_id, .http_date, .encode_last => null,
    };
}

/// The value op builds, if any.
pub fn opValue(op: Op) ?Value {
    return switch (op) {
        .set_header => |h| h.value,
        .add_header => |h| h.value,
        .set_cookie => |c| c.value,
        .set_cookie_attribute => |c| c.value,
        .set_reason, .replace_url, .set_cache_key, .set_parent_key, .set_effective_address => |v| v,
        .set_url => |u| u.value,
        .set_query_param => |q| q.value,
        .redirect => |r| r.value,
        .response_redirect => |r| r.value,
        .respond => |r| r.body,
        .set_body => |b| b.body,
        .set_body_from => |b| b.url,
        .set_state => |st| st.value,
        .set_session => |st| st.value,
        .cond, .status_in, .time_in, .number_in, .jump, .jump_if_true, .jump_if_false, .rm_header, .rm_cookie => null,
        .set_status, .call_plugin, .rm_query_params, .set_port, .set_config, .set_http_cntl, .set_origin_timeout => null,
        .set_debug, .set_ip_source, .increment, .set_strategy, .set_dscp, .set_mark, .set_congestion_control => null,
    };
}

/// What op may change of the values a run has read, once it has run: its
/// own value is built first, so it reads what it changes as it was.
pub fn opChange(plan: Plan, op: Op) Change {
    const header: struct { Target, StrId } = switch (op) {
        .set_header => |h| .{ h.target, h.name },
        .add_header => |h| .{ h.target, h.name },
        .rm_header => |r| .{ r.target, r.name },
        .set_cookie => |c| return .{ .header = .{ .target = c.target, .name = "Cookie" } },
        .rm_cookie => |c| return .{ .header = .{ .target = c.target, .name = "Cookie" } },
        .set_cookie_attribute => |c| return .{ .header = .{ .target = c.target, .name = "Set-Cookie" } },
        .response_redirect => |r| return .{ .header = .{ .target = r.target, .name = "Location" } },
        .cond, .status_in, .time_in, .number_in, .jump, .jump_if_true, .jump_if_false => return .none,
        // These change no header field or URL: the status line, the
        // transaction's settings and state, or what core does later.
        .set_status, .set_reason, .set_config, .set_debug, .set_ip_source, .set_http_cntl, .set_origin_timeout => return .none,
        .increment, .set_strategy, .set_dscp, .set_mark, .set_congestion_control, .set_session, .set_state => return .none,
        .set_cache_key, .set_parent_key, .set_effective_address, .set_body_from => return .none,
        .set_url, .set_query_param, .rm_query_params, .replace_url, .set_port, .call_plugin => return .all,
        .redirect, .respond, .set_body => return .all,
    };
    if (plan.strings.len <= header[1]) {
        return .all;
    }
    return .{ .header = .{ .target = header[0], .name = plan.strings[header[1]] } };
}

/// Header names compared as the MIME API compares them, without case.
const NoCaseContext = struct {
    pub fn hash(_: NoCaseContext, name: []const u8) u64 {
        var h = std.hash.Wyhash.init(0);
        var buf: [64]u8 = undefined;
        var rest = name;
        while (rest.len != 0) {
            const n = @min(rest.len, buf.len);
            h.update(std.ascii.lowerString(&buf, rest[0..n]));
            rest = rest[n..];
        }
        return h.final();
    }

    pub fn eql(_: NoCaseContext, a: []const u8, b: []const u8) bool {
        return std.ascii.eqlIgnoreCase(a, b);
    }
};

/// Flags, for Plan.cache_flags, the ops that read a header or URL part
/// that a later op reads again before any op changes it: only there does
/// the read cache save asking the host again, and elsewhere it would cost
/// its copies and lookups for nothing. A flagged op reads every value it
/// reads through the cache, the ones that don't repeat too, so it also
/// flags each op that changes a value some flagged op before it reads: the
/// only ones that need to drop it. Jumps only go forward, so plan order
/// holds every path's order: a read that a path skips costs one copy, and a
/// change is flagged whether or not an earlier change ran. Returns an empty
/// slice when no read repeats.
pub fn markRepeatedReads(gpa: std.mem.Allocator, plan: Plan) std.mem.Allocator.Error![]const CacheFlags {
    var names: std.HashMapUnmanaged([]const u8, u16, NoCaseContext, std.hash_map.default_max_load_percentage) = .empty;
    defer names.deinit(gpa);
    const flags = try gpa.alloc(CacheFlags, plan.ops.len);
    @memset(flags, .{});
    var keys: [max_value_slots + 1]u32 = undefined;

    // The reads that repeat, and the ops that make them.
    var any_read = false;
    {
        // The op that last read each value since anything changed it.
        var last: std.AutoHashMapUnmanaged(u32, usize) = .empty;
        defer last.deinit(gpa);
        for (plan.ops, 0..) |op, i| {
            for (try opReadKeys(gpa, plan, op, &names, &keys)) |key| {
                const prev = try last.getOrPut(gpa, key);
                if (prev.found_existing) {
                    flags[prev.value_ptr.*].read = true;
                    flags[i].read = true;
                    any_read = true;
                }
                prev.value_ptr.* = i;
            }
            switch (opChange(plan, op)) {
                .none => {},
                .header => |h| if (names.get(h.name)) |id| {
                    _ = last.remove(headerReadKey(h.target, id));
                },
                .all => last.clearRetainingCapacity(),
            }
        }
    }
    if (!any_read) {
        gpa.free(flags);
        return &.{};
    }

    // The changes to what the flagged ops cache.
    {
        // Every value a flagged op so far reads. A change never removes
        // one: a path may skip that change and keep the value cached.
        var cached: std.AutoHashMapUnmanaged(u32, void) = .empty;
        defer cached.deinit(gpa);
        for (plan.ops, 0..) |op, i| {
            // An op's change runs after its reads, so an op that reads
            // what it changes drops it.
            if (flags[i].read) {
                for (try opReadKeys(gpa, plan, op, &names, &keys)) |key| {
                    try cached.put(gpa, key, {});
                }
            }
            switch (opChange(plan, op)) {
                .none => {},
                .header => |h| if (names.get(h.name)) |id| {
                    flags[i].forget = cached.contains(headerReadKey(h.target, id));
                },
                .all => flags[i].forget = cached.count() != 0,
            }
        }
    }
    return flags;
}

/// The cache keys of the headers and URL parts op reads, in out. Header
/// names get their ids from names, case ignored, in the order they are
/// first seen.
fn opReadKeys(gpa: std.mem.Allocator, plan: Plan, op: Op, names: anytype, out: *[max_value_slots + 1]u32) std.mem.Allocator.Error![]const u32 {
    var reads: [max_value_slots + 1]?Read = @splat(null);
    var n: usize = 0;
    if (op == .cond) {
        reads[0] = subjectRead(op.cond.subject);
        n = 1;
    }
    if (opValue(op)) |v| {
        const end = @min(cast(usize, v.start) + v.len, plan.parts.len);
        for (plan.parts[@min(v.start, end)..end]) |part| {
            if (n == reads.len) {
                break;
            }
            reads[n] = partRead(part);
            n += 1;
        }
    }
    var count: usize = 0;
    for (reads[0..n]) |maybe| {
        const read = maybe orelse continue;
        out[count] = switch (read) {
            .url => |part| url_read_key | @backingInt(part),
            .header => |h| blk: {
                if (plan.strings.len <= h.name) {
                    continue;
                }
                const got = try names.getOrPut(gpa, plan.strings[h.name]);
                if (!got.found_existing) {
                    got.value_ptr.* = @intCast(names.count() - 1);
                }
                break :blk headerReadKey(h.target, got.value_ptr.*);
            },
        };
        count += 1;
    }
    return out[0..count];
}

const url_read_key: u32 = 1 << 31;

fn headerReadKey(target: Target, name: u16) u32 {
    return cast(u32, @backingInt(target)) << 16 | name;
}

pub const ValidationError = error{
    TooManyOps,
    JumpNotForward,
    StringOutOfRange,
    PartsOutOfRange,
    TooManyParts,
    PluginOutOfRange,
    CounterOutOfRange,
    StateOutOfRange,
    CheckOutOfRange,
    GeoOutOfRange,
    PrefixOutOfRange,
    StrategyOutOfRange,
    StrategyNotAllowed,
    CacheKeyNotAllowed,
    InvalidCacheKey,
    ParentKeyNotAllowed,
    InvalidParentKey,
    QueryFilterOutOfRange,
    EffectiveAddressNotAllowed,
    InvalidAddress,
    DscpNotAllowed,
    MarkNotAllowed,
    InvalidSessionField,
    InvalidSessionValue,
    CongestionControlNotAllowed,
    InvalidCongestionControl,
    HttpCntlNotAllowed,
    OriginTimeoutNotAllowed,
    InvalidTimeout,
    TargetNotReadable,
    TargetNotWritable,
    StatusNotAvailable,
    PluginCallNotAllowed,
    EmptyHeaderName,
    InvalidHeaderName,
    InvalidHeaderValue,
    InvalidStatusRange,
    InvalidTimeRange,
    InvalidNumberRange,
    NumberNotAvailable,
    AddrNotAvailable,
    TxnTextNotAvailable,
    InvalidStatus,
    ConfigOutOfRange,
    ConfigTypeMismatch,
    InvalidConfigString,
    UrlChangeNotAllowed,
    InvalidUrlValue,
    InvalidPort,
    InvalidRedirectStatus,
    RegexOutOfRange,
    InvalidCapture,
    InvalidCidr,
    InvalidStringSet,
    InvalidDecode,
    InvalidEncode,
    InvalidCookie,
    InvalidQueryParam,
    BodyNotAllowed,
    InvalidContentType,
    CacheStatusNotAvailable,
    InvalidCacheStatus,
};

/// Where validation failed, for an error message with a source position
/// once the loader maps op indices back to lines.
pub const Diagnostic = struct {
    op_index: usize = 0,
};

/// Messages a hook can read: the client request always, and otherwise only
/// the message that hook is processing. Later hooks may not have a server
/// request or response at all, for example on a cache hit, so reading them
/// there is rejected at load rather than failing per transaction.
pub fn canRead(hook: Hook, target: Target) bool {
    return switch (target) {
        .client_request => true,
        .server_request => hook == .send_request,
        .server_response => hook == .read_response,
        .client_response => hook == .send_response,
    };
}

/// Messages a hook can change with effect. Changing the client request
/// after the server request was built would not reach the origin, so only
/// the message currently being processed is writable.
pub fn canWrite(hook: Hook, target: Target) bool {
    return switch (hook) {
        .remap, .read_request => target == .client_request,
        .send_request => target == .server_request,
        .read_response => target == .server_response,
        .send_response => target == .client_response,
    };
}

/// Where clientIp() takes the client's address from, as header_rewrite's
/// set-plugin-cntl INBOUND_IP_SOURCE names it.
pub const IpSource = enum(u8) {
    /// The client connection's address, as core gives it.
    peer = 0,
    /// The source address in the connection's PROXY protocol header.
    proxy = 1,
    /// The address a plugin verified for the transaction
    /// (TSHttpTxnVerifiedAddrSet).
    plugin = 2,
};

/// One of the transaction's addresses, as header_rewrite's IP names them.
pub const Addr = enum(u8) {
    /// The client's, from the source IpSource chose.
    client = 0,
    /// Traffic Server's address that the client connected to.
    local = 1,
    /// The origin's, or the parent's when one is used.
    server = 2,
    /// Traffic Server's address on its connection to the origin.
    outbound = 3,
};

/// An address cut to a prefix, as header_rewrite's %{CIDR}: the first v4
/// bits of an IPv4 address, or v6 bits of an IPv6 one, kept and the rest
/// zeroed, then written as an address.
pub const AddrPrefix = struct {
    addr: Addr,
    /// At most 32.
    v4: u8,
    /// At most 128.
    v6: u8,
};

/// Whether hook comes after Traffic Server picks the origin, so the
/// transaction can have an origin address and a next hop.
pub fn originAvailable(hook: Hook) bool {
    return hook == .send_request or hook == .read_response or hook == .send_response;
}

/// Whether hook can read addr: the origin's side only once it is picked.
pub fn addrAvailable(addr: Addr, hook: Hook) bool {
    return switch (addr) {
        .client, .local => true,
        .server, .outbound => originAvailable(hook),
    };
}

/// Text about the transaction that core keeps, as header_rewrite's INBOUND,
/// NEXT-HOP, FROM-URL and TO-URL give it.
pub const TxnText = enum(u8) {
    /// The client connection's protocol tags, the HTTP version first,
    /// joined by ',', as "h2,tls/1.3,tcp,ipv4".
    protocol_stack = 0,
    /// The name of the next hop: the parent or origin Traffic Server picked.
    next_hop_host = 1,
    /// The name of the transaction's next-hop strategy; none without one.
    next_hop_strategy = 2,
    /// Parts of the remap rule's source URL, as its from URL gives them;
    /// the port in decimal.
    from_scheme = 3,
    from_host = 4,
    from_port = 5,
    from_path = 6,
    from_query = 7,
    /// The same parts of the remap rule's target URL.
    to_scheme = 8,
    to_host = 9,
    to_port = 10,
    to_path = 11,
    to_query = 12,
    /// The same parts of the URL of the request Traffic Server sends to the
    /// origin, as header_rewrite's SERVER-URL gives them; none until it is
    /// built, in send_request.
    server_scheme = 13,
    server_host = 14,
    server_port = 15,
    server_path = 16,
    server_query = 17,
    /// The fields of the certificate the client presented for mutual TLS,
    /// in CertField's order; none when it sent none.
    client_cert_pem = 18,
    client_cert_signature = 19,
    client_cert_subject = 20,
    client_cert_issuer = 21,
    client_cert_serial = 22,
    client_cert_not_before = 23,
    client_cert_not_after = 24,
    client_cert_version = 25,
    client_cert_san_dns = 26,
    client_cert_san_ip = 27,
    client_cert_san_email = 28,
    client_cert_san_uri = 29,
    /// The same fields of Traffic Server's own certificate on the client
    /// connection, as header_rewrite's SERVER-CERT; none without TLS.
    local_cert_pem = 30,
    local_cert_signature = 31,
    local_cert_subject = 32,
    local_cert_issuer = 33,
    local_cert_serial = 34,
    local_cert_not_before = 35,
    local_cert_not_after = 36,
    local_cert_version = 37,
    local_cert_san_dns = 38,
    local_cert_san_ip = 39,
    local_cert_san_email = 40,
    local_cert_san_uri = 41,
    /// The whole of the remap rule's source URL, its target, and the URL of
    /// the request to the origin, as header_rewrite's FROM-URL:URL,
    /// TO-URL:URL and SERVER-URL:URL give them.
    from_url = 42,
    to_url = 43,
    server_url = 44,
    /// The client's TLS fingerprints (burrow's `tls_fingerprints`); none
    /// over plain HTTP, or when burrow does not compute them.
    ja3 = 45,
    ja4 = 46,

    /// Whose URL a URL part comes from.
    pub const Url = enum { from, to, server };

    /// The whole of a URL.
    pub fn wholeUrl(url: Url) TxnText {
        return switch (url) {
            .from => .from_url,
            .to => .to_url,
            .server => .server_url,
        };
    }

    /// A part of the remap rule's source URL or target, or of the request
    /// to the origin.
    pub fn urlPart(url: Url, part: UrlPart) TxnText {
        const first: u8 = switch (url) {
            .from => @backingInt(TxnText.from_scheme),
            .to => @backingInt(TxnText.to_scheme),
            .server => @backingInt(TxnText.server_scheme),
        };
        const offset: u8 = switch (part) {
            .scheme => 0,
            .host => 1,
            .port => 2,
            .path => 3,
            .query => 4,
        };
        return @fromBackingInt(@intCast(first + offset));
    }

    /// Whether the text is one of the remap rule's URLs'.
    pub fn isRemapUrl(text: TxnText) bool {
        if (text == .from_url or text == .to_url) {
            return true;
        }
        return @backingInt(TxnText.from_scheme) <= @backingInt(text) and @backingInt(text) < @backingInt(TxnText.server_scheme);
    }

    /// Whether the text is the request to the origin's URL's.
    pub fn isServerUrl(text: TxnText) bool {
        if (text == .server_url) {
            return true;
        }
        return @backingInt(TxnText.server_scheme) <= @backingInt(text) and @backingInt(text) < @backingInt(TxnText.client_cert_pem);
    }

    /// A field of the client's certificate, or of Traffic Server's own.
    pub fn cert(local: bool, field: CertField) TxnText {
        const first = if (local) @backingInt(TxnText.local_cert_pem) else @backingInt(TxnText.client_cert_pem);
        return @fromBackingInt(first + @backingInt(field));
    }

    /// The certificate field the text is, if it is one.
    pub fn certField(text: TxnText) ?CertField {
        const n = @backingInt(text);
        if (n < @backingInt(TxnText.client_cert_pem) or cert_end <= n) {
            return null;
        }
        return @fromBackingInt(@intCast((n - @backingInt(TxnText.client_cert_pem)) % cert_field_count));
    }

    pub fn isClientCert(text: TxnText) bool {
        return text.certField() != null and @backingInt(text) < @backingInt(TxnText.local_cert_pem);
    }

    const cert_field_count = @typeInfo(CertField).@"enum".field_names.len;
    const cert_end = @backingInt(TxnText.local_cert_pem) + cert_field_count;
};

/// A field of an X.509 certificate, formatted as header_rewrite's
/// CLIENT-CERT and SERVER-CERT give them.
pub const CertField = enum(u8) {
    /// The certificate in PEM, its newlines made spaces so it fits a header.
    pem,
    /// The signature in upper-case hex.
    signature,
    /// The subject and the issuer on one line, as "C = US, CN = a".
    subject,
    issuer,
    /// The serial number in hex.
    serial,
    /// When it starts and stops being valid, as "Jun  3 22:37:00 2020 GMT".
    not_before,
    not_after,
    /// X.509's version number, 0-based: 2 for a v3 certificate.
    version,
    /// The subject alternative names of each kind, joined by ';'.
    san_dns,
    san_ip,
    san_email,
    san_uri,
};

comptime {
    // TxnText.cert adds a CertField to the first of each certificate's.
    for (@typeInfo(CertField).@"enum".field_names, 0..) |name, i| {
        if (@backingInt(@field(TxnText, "client_cert_" ++ name)) != @backingInt(TxnText.client_cert_pem) + i or
            @backingInt(@field(TxnText, "local_cert_" ++ name)) != @backingInt(TxnText.local_cert_pem) + i)
        {
            @compileError("TxnText's certificate fields must follow CertField's order");
        }
    }
}

/// Whether hook can read text: the remap rule's URLs only in remap, and
/// the next hop once it is picked.
pub fn txnTextAvailable(text: TxnText, hook: Hook) bool {
    if (text.isRemapUrl()) {
        return hook == .remap;
    }
    if (text.isServerUrl()) {
        return originAvailable(hook);
    }
    return switch (text) {
        .next_hop_host => originAvailable(hook),
        else => true,
    };
}

/// A transaction control core keeps for plugins (TSHttpCntlType), named as
/// header_rewrite's set-http-cntl names it. The values are core's.
pub const HttpCntl = enum(u8) {
    logging = 0,
    intercept_retry = 1,
    resp_cacheable = 2,
    req_cacheable = 3,
    server_no_store = 4,
    txn_debug = 5,
    skip_remap = 6,
};

/// Whether setting cntl in hook can still matter: core reads each control
/// at one point of the transaction, and a later change does nothing.
/// A timeout on the transaction's side to the origin, as header_rewrite's
/// set-timeout-out names it.
pub const OriginTimeout = enum(u8) {
    /// The whole exchange with the origin.
    active = 0,
    /// The longest wait for the origin to send or take bytes.
    inactive = 1,
    /// Each attempt to connect.
    connect = 2,
    /// The origin's name lookup.
    dns = 3,
};

/// The longest timeout core takes, in milliseconds: an int.
pub const max_timeout_ms = std.math.maxInt(i32);

/// Whether setting kind in hook can still matter. Core looks the origin up
/// and connects to it right after remap, and gives the connection its
/// active timeout then; it applies the inactivity timeout again as it sends
/// the request.
pub fn originTimeoutAvailable(kind: OriginTimeout, hook: Hook) bool {
    return switch (kind) {
        .active, .connect, .dns => hook == .read_request or hook == .remap,
        .inactive => hook == .read_request or hook == .remap or hook == .send_request,
    };
}

pub fn httpCntlAvailable(cntl: HttpCntl, hook: Hook) bool {
    return switch (cntl) {
        // Read when the transaction is logged, and by every debug message.
        .logging, .txn_debug => true,
        // Read before remapping starts.
        .skip_remap => hook == .read_request,
        // Read for the cache lookup, right after remap.
        .req_cacheable => hook == .read_request or hook == .remap,
        // Read when a plugin's intercept fails, before any response.
        .intercept_retry => hook != .read_response and hook != .send_response,
        // Read when the response arrives, to decide whether to cache it.
        .resp_cacheable, .server_no_store => hook != .send_response,
    };
}

/// Whether a hook can mark the client connection: before the response to
/// the client goes out, and for that client alone. send_request and
/// read_response can run for several clients sharing one fetch.
pub fn dscpAvailable(hook: Hook) bool {
    return hook == .remap or hook == .send_response;
}

/// The message setDscp and setMark are called on in a hook that has them.
pub fn dscpTarget(hook: Hook) ?Target {
    return switch (hook) {
        .remap => .client_request,
        .send_response => .client_response,
        else => null,
    };
}

/// The response a status condition or set_status applies to, if the hook
/// has one.
pub fn statusTarget(hook: Hook) ?Target {
    return switch (hook) {
        .read_response => .server_response,
        .send_response => .client_response,
        else => null,
    };
}

/// The index in overridable.settings of the setting with this record name.
pub fn findSetting(name: []const u8) ?u16 {
    for (overridable.settings, 0..) |s, i| {
        if (std.mem.eql(u8, s.name, name)) {
            return @intCast(i);
        }
    }
    return null;
}

/// Checks everything the interpreter relies on. A plan that passes can only
/// fail at run time through the host or the scratch buffer, never through
/// its own structure.
pub fn validate(plan: Plan, diag: *Diagnostic) ValidationError!void {
    if (max_ops < plan.ops.len) {
        diag.op_index = max_ops;
        return error.TooManyOps;
    }
    for (plan.ops, 0..) |op, i| {
        diag.op_index = i;
        try validateOp(plan, op, i);
    }
}

fn validateOp(plan: Plan, op: Op, index: usize) ValidationError!void {
    switch (op) {
        .cond => |c| {
            try validateSubject(plan, c.subject);
            switch (c.match.kind) {
                .exists => {},
                .regex => {
                    if (plan.regexes.len <= c.match.value) {
                        return error.RegexOutOfRange;
                    }
                    if (c.capture != no_capture) {
                        if (plan.captures.len <= c.capture) {
                            return error.InvalidCapture;
                        }
                        const cap = plan.captures[c.capture];
                        // A negated match has no groups to keep.
                        const all_groups = (cast(u16, 2) << @intCast(plan.regexes[c.match.value].groups)) - 1;
                        if (c.negate or max_capture_slots <= cap.slot or cap.groups & ~all_groups != 0) {
                            return error.InvalidCapture;
                        }
                    }
                },
                .cidr => {
                    if (c.subject != .ip or plan.cidr_lists.len <= c.match.value) {
                        return error.InvalidCidr;
                    }
                    for (plan.cidr_lists[c.match.value]) |range| {
                        if (@as(u8, if (range.v4) 32 else 128) < range.prefix) {
                            return error.InvalidCidr;
                        }
                    }
                },
                .one_of => {
                    if (plan.string_sets.len <= c.match.value) {
                        return error.InvalidStringSet;
                    }
                    const set = plan.string_sets[c.match.value];
                    if (set.len == 0 or max_set_strings < set.len) {
                        return error.InvalidStringSet;
                    }
                    for (set) |id| {
                        _ = try string(plan, id);
                    }
                },
                else => _ = try string(plan, c.match.value),
            }
            if (c.capture != no_capture and c.match.kind != .regex) {
                return error.InvalidCapture;
            }
            if ((c.subject == .header_decoded or c.subject == .url_decoded or c.subject == .query_param_decoded) and c.match.kind == .exists) {
                return error.InvalidDecode;
            }
            if (c.subject == .cache_status) {
                try validateCacheStatusMatch(plan, c.match);
            }
        },
        .status_in => |s| {
            if (statusTarget(plan.hook) == null) {
                return error.StatusNotAvailable;
            }
            if (s.hi < s.lo) {
                return error.InvalidStatusRange;
            }
        },
        .number_in => |n| {
            try validateNumber(plan, n.number);
            if (n.greater) {
                if (n.lo != 0 or n.number == .random or n.number == .session) {
                    return error.InvalidNumberRange;
                }
                return;
            }
            if (n.hi < n.lo) {
                return error.InvalidNumberRange;
            }
            if (n.number == .random and n.number.random <= n.hi) {
                return error.InvalidNumberRange;
            }
            if (n.number == .session and n.number.session.max() < n.hi) {
                return error.InvalidNumberRange;
            }
        },
        .time_in => |t| {
            const min, const max = t.field.range();
            if (t.hi < t.lo or t.lo < min or max < t.hi) {
                return error.InvalidTimeRange;
            }
        },
        .jump, .jump_if_true, .jump_if_false => |target| {
            // Landing on ops.len means "end of plan".
            if (target <= index or plan.ops.len < target) {
                return error.JumpNotForward;
            }
        },
        .set_header => |s| try validateWrite(plan, s.target, s.name, s.value),
        .add_header => |s| try validateWrite(plan, s.target, s.name, s.value),
        .rm_header => |r| {
            if (!canWrite(plan.hook, r.target)) {
                return error.TargetNotWritable;
            }
            try validateHeaderName(try string(plan, r.name));
        },
        .set_cookie => |c| {
            try validateCookieRef(plan, c.target, c.name);
            if (!canWrite(plan.hook, c.target)) {
                return error.TargetNotWritable;
            }
            const parts = try valueParts(plan, c.value);
            for (parts) |part| {
                try validatePart(plan, part);
            }
            // A value of one literal is known now; others are checked as built.
            if (parts.len == 1 and parts[0] == .literal and !cookie.valueAllowed(try string(plan, parts[0].literal))) {
                return error.InvalidCookie;
            }
        },
        .set_cookie_attribute => |c| {
            if (c.target != .server_response and c.target != .client_response) {
                return error.InvalidCookie;
            }
            if (!canWrite(plan.hook, c.target)) {
                return error.TargetNotWritable;
            }
            if (c.cookie) |id| {
                if (!cookie.nameAllowed(try string(plan, id))) {
                    return error.InvalidCookie;
                }
            }
            if (c.on and !c.attr.isFlag()) {
                const parts = try valueParts(plan, c.value);
                for (parts) |part| {
                    try validatePart(plan, part);
                }
                if (parts.len == 1 and parts[0] == .literal and !cookie.attributeLiteralAllowed(c.attr, try string(plan, parts[0].literal))) {
                    return error.InvalidCookie;
                }
            }
        },
        .rm_cookie => |c| {
            try validateCookieRef(plan, c.target, c.name);
            if (!canWrite(plan.hook, c.target)) {
                return error.TargetNotWritable;
            }
        },
        .set_reason => |v| {
            if (statusTarget(plan.hook) == null) {
                return error.StatusNotAvailable;
            }
            for (try valueParts(plan, v)) |part| {
                try validatePart(plan, part);
                if (part == .literal) {
                    try validateHeaderValue(try string(plan, part.literal));
                }
            }
        },
        .set_status => |code| {
            if (statusTarget(plan.hook) == null) {
                return error.StatusNotAvailable;
            }
            if (code < 100 or 599 < code) {
                return error.InvalidStatus;
            }
        },
        .call_plugin => |n| {
            if (plan.hook != .remap) {
                return error.PluginCallNotAllowed;
            }
            if (plan.plugin_count <= n) {
                return error.PluginOutOfRange;
            }
        },
        .increment => |n| if (plan.counter_count <= n) {
            return error.CounterOutOfRange;
        },
        .set_session => |s| {
            if (!s.field.valid()) {
                return error.InvalidSessionField;
            }
            const parts = try valueParts(plan, s.value);
            for (parts) |part| {
                try validatePart(plan, part);
            }
            // A value of one literal is known now; others are checked as built.
            if (parts.len == 1 and parts[0] == .literal and sessionValue(s.field, try string(plan, parts[0].literal)) == null) {
                return error.InvalidSessionValue;
            }
        },
        .set_state => |s| {
            if (plan.state_count <= s.index) {
                return error.StateOutOfRange;
            }
            if (s.value) |v| {
                for (try valueParts(plan, v)) |part| {
                    try validatePart(plan, part);
                }
            }
        },
        .set_strategy => |n| {
            if (plan.hook != .remap) {
                return error.StrategyNotAllowed;
            }
            if (n) |i| {
                if (plan.strategy_count <= i) {
                    return error.StrategyOutOfRange;
                }
            }
        },
        .set_dscp => if (!dscpAvailable(plan.hook)) {
            return error.DscpNotAllowed;
        },
        .set_mark => if (!dscpAvailable(plan.hook)) {
            return error.MarkNotAllowed;
        },
        .set_congestion_control => |name| {
            if (!dscpAvailable(plan.hook)) {
                return error.CongestionControlNotAllowed;
            }
            if (!congestionControlAllowed(try string(plan, name))) {
                return error.InvalidCongestionControl;
            }
        },
        .set_cache_key => |v| {
            if (plan.hook != .remap) {
                return error.CacheKeyNotAllowed;
            }
            const parts = try valueParts(plan, v);
            for (parts) |part| {
                try validatePart(plan, part);
                if (part == .literal and !cacheKeyAllowed(try string(plan, part.literal))) {
                    return error.InvalidCacheKey;
                }
            }
        },
        .set_parent_key => |v| {
            if (plan.hook != .remap) {
                return error.ParentKeyNotAllowed;
            }
            const parts = try valueParts(plan, v);
            for (parts) |part| {
                try validatePart(plan, part);
                if (part == .literal and !cacheKeyAllowed(try string(plan, part.literal))) {
                    return error.InvalidParentKey;
                }
            }
        },
        .set_effective_address => |v| {
            if (plan.hook != .remap) {
                return error.EffectiveAddressNotAllowed;
            }
            const parts = try valueParts(plan, v);
            for (parts) |part| {
                try validatePart(plan, part);
            }
            if (parts.len == 1 and parts[0] == .literal and parseAddress(try string(plan, parts[0].literal)) == null) {
                return error.InvalidAddress;
            }
        },
        .set_url => |u| {
            if (plan.hook != .remap) {
                return error.UrlChangeNotAllowed;
            }
            if (u.part == .port) {
                return error.InvalidUrlValue;
            }
            const parts = try valueParts(plan, u.value);
            for (parts) |part| {
                try validatePart(plan, part);
            }
            // A value of one literal is known now; others are checked as built.
            if (parts.len == 1 and parts[0] == .literal) {
                var literal = try string(plan, parts[0].literal);
                if (u.part == .path and std.mem.startsWith(u8, literal, "/")) {
                    literal = literal[1..];
                }
                if (!urlValueAllowed(u.part, literal)) {
                    return error.InvalidUrlValue;
                }
            } else if (u.part == .scheme) {
                return error.InvalidUrlValue;
            }
        },
        .redirect => |r| {
            if (plan.hook != .remap) {
                return error.UrlChangeNotAllowed;
            }
            if (!isRemapRedirectStatus(r.status)) {
                return error.InvalidRedirectStatus;
            }
            const parts = try valueParts(plan, r.value);
            for (parts) |part| {
                try validatePart(plan, part);
            }
            if (parts.len == 1 and parts[0] == .literal and !redirectValueAllowed(try string(plan, parts[0].literal))) {
                return error.InvalidUrlValue;
            }
        },
        .response_redirect => |r| {
            if (statusTarget(plan.hook) != r.target) {
                return error.StatusNotAvailable;
            }
            if (!isResponseRedirectStatus(r.status)) {
                return error.InvalidRedirectStatus;
            }
            const parts = try valueParts(plan, r.value);
            for (parts) |part| {
                try validatePart(plan, part);
            }
            if (parts.len == 1 and parts[0] == .literal and !redirectValueAllowed(try string(plan, parts[0].literal))) {
                return error.InvalidUrlValue;
            }
        },
        .set_query_param => |q| {
            if (plan.hook != .remap) {
                return error.UrlChangeNotAllowed;
            }
            try validateQueryName(plan, q.name);
            const parts = try valueParts(plan, q.value);
            for (parts) |part| {
                try validatePart(plan, part);
            }
            // A value of one literal is known now; others are checked as built.
            if (parts.len == 1 and parts[0] == .literal and !query.valueAllowed(try string(plan, parts[0].literal))) {
                return error.InvalidQueryParam;
            }
        },
        .rm_query_params => |q| {
            if (plan.hook != .remap) {
                return error.UrlChangeNotAllowed;
            }
            var names = std.mem.splitScalar(u8, try string(plan, q.names), '&');
            while (names.next()) |name| {
                if (!query.nameAllowed(name)) {
                    return error.InvalidQueryParam;
                }
            }
        },
        .respond => |r| {
            if (plan.hook != .remap) {
                return error.BodyNotAllowed;
            }
            if (!isRespondStatus(r.status)) {
                return error.InvalidStatus;
            }
            try validateBody(plan, r.body, r.content_type);
        },
        .set_body => |b| {
            if (plan.hook != .send_response) {
                return error.BodyNotAllowed;
            }
            try validateBody(plan, b.body, b.content_type);
        },
        .set_body_from => |b| {
            if (plan.hook != .read_response) {
                return error.BodyNotAllowed;
            }
            const parts = try valueParts(plan, b.url);
            for (parts) |part| {
                try validatePart(plan, part);
            }
            // A value of one literal is known now; others are checked as built.
            if (parts.len == 1 and parts[0] == .literal and splitUrl(try string(plan, parts[0].literal)) == null) {
                return error.InvalidUrlValue;
            }
            if (b.content_type) |content_type| {
                if (!contentTypeAllowed(try string(plan, content_type))) {
                    return error.InvalidContentType;
                }
            }
        },
        .replace_url => |v| {
            if (plan.hook != .remap) {
                return error.UrlChangeNotAllowed;
            }
            const parts = try valueParts(plan, v);
            for (parts) |part| {
                try validatePart(plan, part);
            }
            // A value of one literal is known now; others are checked as built.
            if (parts.len == 1 and parts[0] == .literal and splitUrl(try string(plan, parts[0].literal)) == null) {
                return error.InvalidUrlValue;
            }
        },
        .set_port => |port| {
            if (plan.hook != .remap) {
                return error.UrlChangeNotAllowed;
            }
            if (port == 0) {
                return error.InvalidPort;
            }
        },
        // Any hook: the flag is the transaction's.
        .set_debug, .set_ip_source => {},
        .set_origin_timeout => |t| {
            if (!originTimeoutAvailable(t.kind, plan.hook)) {
                return error.OriginTimeoutNotAllowed;
            }
            if (t.ms == 0 or max_timeout_ms < t.ms) {
                return error.InvalidTimeout;
            }
        },
        .set_http_cntl => |c| if (!httpCntlAvailable(c.cntl, plan.hook)) {
            return error.HttpCntlNotAllowed;
        },
        .set_config => |n| {
            if (plan.configs.len <= n) {
                return error.ConfigOutOfRange;
            }
            const c = plan.configs[n];
            if (c.setting) |setting| {
                if (overridable.settings.len <= setting) {
                    return error.ConfigOutOfRange;
                }
                if (overridable.settings[setting].type != std.meta.activeTag(c.value)) {
                    return error.ConfigTypeMismatch;
                }
            }
            switch (c.value) {
                .string => |id| if (!configStringAllowed(try string(plan, id))) {
                    return error.InvalidConfigString;
                },
                .float => |f| if (!std.math.isFinite(f)) {
                    return error.ConfigTypeMismatch;
                },
                .int => {},
            }
        },
    }
}

fn validateAddrPrefix(plan: Plan, p: AddrPrefix) ValidationError!void {
    if (!addrAvailable(p.addr, plan.hook)) {
        return error.AddrNotAvailable;
    }
    if (32 < p.v4 or 128 < p.v6) {
        return error.PrefixOutOfRange;
    }
}

fn validateSubject(plan: Plan, subject: Subject) ValidationError!void {
    switch (subject) {
        .header, .header_decoded => |h| {
            if (!canRead(plan.hook, h.target)) {
                return error.TargetNotReadable;
            }
            try validateHeaderName(try string(plan, h.name));
        },
        .url, .url_decoded, .method => {},
        .ip => |addr| if (!addrAvailable(addr, plan.hook)) {
            return error.AddrNotAvailable;
        },
        .ip_prefix => |p| try validateAddrPrefix(plan, p),
        .txn_text => |text| if (!txnTextAvailable(text, plan.hook)) {
            return error.TxnTextNotAvailable;
        },
        .geo => |g| if (plan.geo_count <= g.db) {
            return error.GeoOutOfRange;
        },
        .cookie => |c| try validateCookieRef(plan, c.target, c.name),
        .query_param, .query_param_decoded => |name| try validateQueryName(plan, name),
        .cache_status => if (!cacheStatusAvailable(plan.hook)) {
            return error.CacheStatusNotAvailable;
        },
        .state => |i| if (plan.state_count <= i) {
            return error.StateOutOfRange;
        },
    }
}

/// A number the hook can read, and a random one with a range to draw from.
fn validateNumber(plan: Plan, number: Number) ValidationError!void {
    if (!numberAvailable(plan.hook, number)) {
        return error.NumberNotAvailable;
    }
    if (number == .random and number.random == 0) {
        return error.InvalidNumberRange;
    }
    if (number == .session and !number.session.valid()) {
        return error.InvalidSessionField;
    }
    if (number == .state and plan.state_count <= number.state) {
        return error.StateOutOfRange;
    }
    if (number == .file_readable and plan.check_count <= number.file_readable) {
        return error.CheckOutOfRange;
    }
    if (number == .geo_asn and plan.geo_count <= number.geo_asn) {
        return error.GeoOutOfRange;
    }
    if (number == .geo_flag and plan.geo_count <= number.geo_flag.db) {
        return error.GeoOutOfRange;
    }
}

/// The value text holds for field, a plain decimal number from 0 to its
/// max, or null.
pub fn sessionValue(field: SessionField, text: []const u8) ?u16 {
    if (text.len == 0) {
        return null;
    }
    for (text) |ch| {
        if (!std.ascii.isDigit(ch)) {
            return null;
        }
    }
    const value = std.fmt.parseInt(u16, text, 10) catch return null;
    return if (value <= field.max()) value else null;
}

fn validateWrite(plan: Plan, target: Target, name: StrId, value: Value) ValidationError!void {
    if (!canWrite(plan.hook, target)) {
        return error.TargetNotWritable;
    }
    try validateHeaderName(try string(plan, name));
    for (try valueParts(plan, value)) |part| {
        try validatePart(plan, part);
        if (part == .literal) {
            try validateHeaderValue(try string(plan, part.literal));
        }
    }
}

/// Checks a value part's references; a literal's text is checked by the
/// caller, which knows what the value is for.
fn validatePart(plan: Plan, part: Part) ValidationError!void {
    switch (part) {
        .literal => |id| _ = try string(plan, id),
        .header, .header_decoded => |h| {
            if (!canRead(plan.hook, h.target)) {
                return error.TargetNotReadable;
            }
            try validateHeaderName(try string(plan, h.name));
        },
        .cookie => |c| try validateCookieRef(plan, c.target, c.name),
        .query_param, .query_param_decoded => |name| try validateQueryName(plan, name),
        // valueParts checks where an encode_last stands.
        .url, .url_decoded, .method, .query_suffix, .sorted_query, .encode_last => {},
        .ip => |addr| if (!addrAvailable(addr, plan.hook)) {
            return error.AddrNotAvailable;
        },
        .ip_prefix => |p| try validateAddrPrefix(plan, p),
        .txn_text => |text| if (!txnTextAvailable(text, plan.hook)) {
            return error.TxnTextNotAvailable;
        },
        .geo => |g| if (plan.geo_count <= g.db) {
            return error.GeoOutOfRange;
        },
        .query_filter => |i| {
            if (plan.query_filters.len <= i) {
                return error.QueryFilterOutOfRange;
            }
            switch (plan.query_filters[i].pick) {
                .names => |id| {
                    var it = std.mem.splitScalar(u8, try string(plan, id), '&');
                    while (it.next()) |name| {
                        if (!query.nameAllowed(name)) {
                            return error.InvalidQueryParam;
                        }
                    }
                },
                .pattern => |re| if (plan.regexes.len <= re) {
                    return error.RegexOutOfRange;
                },
            }
        },
        .capture => |c| try validateCapturePart(c.slot, c.group),
        .cache_status, .cache_key => if (!cacheStatusAvailable(plan.hook)) {
            return error.CacheStatusNotAvailable;
        },
        .state => |i| if (plan.state_count <= i) {
            return error.StateOutOfRange;
        },
        .number => |n| try validateNumber(plan, n),
        .process_id, .unique_id, .http_date => {},
    }
}

/// cacheStatus() has no field to test for, and an eql against a name it
/// never takes is a typo that would make the test always false.
fn validateCacheStatusMatch(plan: Plan, match: Match) ValidationError!void {
    switch (match.kind) {
        .exists, .cidr => return error.InvalidCacheStatus,
        .equals => try validateCacheStatusName(match.nocase, try string(plan, match.value)),
        .one_of => {
            for (plan.string_sets[match.value]) |id| {
                try validateCacheStatusName(match.nocase, try string(plan, id));
            }
        },
        else => {},
    }
}

fn validateCacheStatusName(nocase: bool, expected: []const u8) ValidationError!void {
    for (cache_statuses) |name| {
        if (if (nocase) std.ascii.eqlIgnoreCase(name, expected) else std.mem.eql(u8, name, expected)) {
            return;
        }
    }
    return error.InvalidCacheStatus;
}

/// A cookie is read from or written to a request the hook can read.
fn validateCookieRef(plan: Plan, target: Target, name: StrId) ValidationError!void {
    if (target != .client_request and target != .server_request) {
        return error.InvalidCookie;
    }
    if (!canRead(plan.hook, target)) {
        return error.TargetNotReadable;
    }
    if (!cookie.nameAllowed(try string(plan, name))) {
        return error.InvalidCookie;
    }
}

fn validateQueryName(plan: Plan, name: StrId) ValidationError!void {
    if (!query.nameAllowed(try string(plan, name))) {
        return error.InvalidQueryParam;
    }
}

fn validateCapturePart(slot: u8, group: u8) ValidationError!void {
    if (max_capture_slots <= slot or max_groups < group) {
        return error.InvalidCapture;
    }
}

fn valueParts(plan: Plan, value: Value) ValidationError![]const Part {
    if (max_value_slots < value.len) {
        return error.TooManyParts;
    }
    const end = cast(usize, value.start) + value.len;
    if (plan.parts.len < end) {
        return error.PartsOutOfRange;
    }
    const parts = plan.parts[value.start..end];
    for (parts, 0..) |part, i| {
        if (part == .encode_last and (i == 0 or !encodable(parts[i - 1]))) {
            return error.InvalidEncode;
        }
    }
    return parts;
}

fn string(plan: Plan, id: StrId) ValidationError![]const u8 {
    if (plan.strings.len <= id) {
        return error.StringOutOfRange;
    }
    return plan.strings[id];
}

/// RFC 9110 token characters, so a rule can't create a field ATS would
/// emit as a malformed header line.
fn validateHeaderName(name: []const u8) ValidationError!void {
    if (name.len == 0) {
        return error.EmptyHeaderName;
    }
    for (name) |ch| {
        const ok = std.ascii.isAlphanumeric(ch) or std.mem.indexOfScalar(u8, "!#$%&'*+-.^_`|~", ch) != null;
        if (!ok) {
            return error.InvalidHeaderName;
        }
    }
}

/// Whether value may be a string setting. Core copies some, such as the
/// Server and User-Agent strings, into headers, and reads some as C strings.
pub fn configStringAllowed(value: []const u8) bool {
    for (value) |ch| {
        if ((ch < ' ' and ch != '\t') or ch == 0x7f) {
            return false;
        }
    }
    return true;
}

/// The longest congestion control name Linux and FreeBSD take: their
/// TCP_CA_NAME_MAX, 16, holds the terminating NUL.
pub const max_congestion_control_len = 15;

/// Whether a congestion control algorithm's name has the shape the kernels'
/// names do, such as "cubic", "bbr" or "newreno"; which ones a server has
/// is only known when it is set.
pub fn congestionControlAllowed(name: []const u8) bool {
    if (name.len == 0 or max_congestion_control_len < name.len) {
        return false;
    }
    for (name) |ch| {
        if (!(std.ascii.isLower(ch) or std.ascii.isDigit(ch) or ch == '_' or ch == '-')) {
            return false;
        }
    }
    return true;
}

fn validateBody(plan: Plan, body: Value, content_type: StrId) ValidationError!void {
    for (try valueParts(plan, body)) |part| {
        try validatePart(plan, part);
    }
    if (!contentTypeAllowed(try string(plan, content_type))) {
        return error.InvalidContentType;
    }
}

/// CR, LF and NUL in a literal would let a rule inject header lines.
fn validateHeaderValue(value: []const u8) ValidationError!void {
    if (std.mem.indexOfAny(u8, value, "\r\n\x00") != null) {
        return error.InvalidHeaderValue;
    }
}

const testing = std.testing;

fn expectInvalid(expected: ValidationError, plan: Plan, op_index: usize) !void {
    var diag: Diagnostic = .{};
    try testing.expectError(expected, validate(plan, &diag));
    try testing.expectEqual(op_index, diag.op_index);
}

test "validate checks query parameter names and values, and changes only in remap" {
    const strings = [_][]const u8{ "v", "a&b", "1", "1&x=2", "id&page", "id&", "a%2g" };
    const parts = [_]Part{ .{ .literal = 2 }, .{ .literal = 3 }, .{ .query_param = 0 } };
    var diag: Diagnostic = .{};
    const ok = [_]Op{
        .{ .cond = .{ .subject = .{ .query_param = 0 }, .match = .{ .kind = .exists } } },
        .{ .set_query_param = .{ .name = 0, .value = .{ .start = 0, .len = 1 } } },
        .{ .set_query_param = .{ .name = 0, .value = .{ .start = 2, .len = 1 } } },
        .{ .rm_query_params = .{ .names = 4, .keep = true } },
    };
    try validate(.{ .hook = .remap, .ops = &ok, .strings = &strings, .parts = &parts }, &diag);
    try expectInvalid(error.UrlChangeNotAllowed, .{ .hook = .read_request, .ops = ok[1..2], .strings = &strings, .parts = &parts }, 0);
    try expectInvalid(error.UrlChangeNotAllowed, .{ .hook = .send_request, .ops = ok[3..4], .strings = &strings, .parts = &parts }, 0);
    const bad = [_]Op{
        .{ .cond = .{ .subject = .{ .query_param = 1 }, .match = .{ .kind = .exists } } },
        .{ .cond = .{ .subject = .{ .query_param_decoded = 6 }, .match = .{ .kind = .equals, .value = 2 } } },
        .{ .set_query_param = .{ .name = 1, .value = .{ .start = 0, .len = 1 } } },
        .{ .set_query_param = .{ .name = 0, .value = .{ .start = 1, .len = 1 } } },
        .{ .rm_query_params = .{ .names = 5, .keep = false } },
    };
    for (0..bad.len) |i| {
        try expectInvalid(error.InvalidQueryParam, .{ .hook = .remap, .ops = bad[i .. i + 1], .strings = &strings, .parts = &parts }, 0);
    }
    const decoded_exists = [_]Op{.{ .cond = .{ .subject = .{ .query_param_decoded = 0 }, .match = .{ .kind = .exists } } }};
    try expectInvalid(error.InvalidDecode, .{ .hook = .remap, .ops = &decoded_exists, .strings = &strings, .parts = &parts }, 0);
}

test "validate accepts a plan using every op" {
    const strings = [_][]const u8{ "X-Test", "value", "GET" };
    const parts = [_]Part{ .{ .literal = 1 }, .method };
    const ops = [_]Op{
        .{ .cond = .{ .subject = .method, .match = .{ .kind = .equals, .value = 2 } } },
        .{ .jump_if_false = 4 },
        .{ .set_header = .{ .target = .client_request, .name = 0, .value = .{ .start = 0, .len = 2 } } },
        .{ .call_plugin = 0 },
        .{ .rm_header = .{ .target = .client_request, .name = 0 } },
        .{ .set_config = 0 },
        .{ .jump = 7 },
    };
    const configs = [_]ConfigSet{.{ .setting = findSetting("proxy.config.http.cache.http").?, .value = .{ .int = 0 } }};
    var diag: Diagnostic = .{};
    try validate(.{ .hook = .remap, .ops = &ops, .strings = &strings, .parts = &parts, .configs = &configs, .plugin_count = 1 }, &diag);
}

test "validate rejects settings that are unknown or of the wrong type" {
    const strings = [_][]const u8{ "ok", "a\x00b" };
    const int_setting = findSetting("proxy.config.http.cache.http").?;
    const float_setting = findSetting("proxy.config.http.cache.heuristic_lm_factor").?;
    const string_setting = findSetting("proxy.config.http.response_server_str").?;
    const configs = [_]ConfigSet{
        .{ .setting = int_setting, .value = .{ .float = 1 } },
        .{ .setting = string_setting, .value = .{ .int = 1 } },
        .{ .setting = string_setting, .value = .{ .string = 1 } },
        .{ .setting = overridable.settings.len, .value = .{ .int = 1 } },
        .{ .setting = float_setting, .value = .{ .float = std.math.inf(f32) } },
        .{ .setting = string_setting, .value = .{ .string = 0 } },
    };
    const cases = [_]struct { u16, ValidationError }{
        .{ 0, error.ConfigTypeMismatch },
        .{ 1, error.ConfigTypeMismatch },
        .{ 2, error.InvalidConfigString },
        .{ 3, error.ConfigOutOfRange },
        .{ 4, error.ConfigTypeMismatch },
        .{ 6, error.ConfigOutOfRange },
    };
    for (cases) |c| {
        const ops = [_]Op{.{ .set_config = c[0] }};
        try expectInvalid(c[1], .{ .hook = .send_response, .ops = &ops, .strings = &strings, .parts = &.{}, .configs = &configs }, 0);
    }
    const ok = [_]Op{.{ .set_config = 5 }};
    var diag: Diagnostic = .{};
    try validate(.{ .hook = .send_request, .ops = &ok, .strings = &strings, .parts = &.{}, .configs = &configs }, &diag);
    // A setting the table doesn't know takes any type.
    const unknown = [_]ConfigSet{.{ .setting = null, .value = .{ .float = 2 } }};
    const set_unknown = [_]Op{.{ .set_config = 0 }};
    try validate(.{ .hook = .remap, .ops = &set_unknown, .strings = &.{}, .parts = &.{}, .configs = &unknown }, &diag);
}

test "findSetting" {
    try testing.expectEqual(@as(?u16, 0), findSetting("proxy.config.url_remap.pristine_host_hdr"));
    try testing.expectEqual(@as(?u16, null), findSetting("proxy.config.http.cache"));
}

test "validate rejects backward, self and out of range jumps" {
    const ops = [_]Op{ .{ .jump = 1 }, .{ .jump = 1 }, .{ .jump = 0 } };
    try expectInvalid(error.JumpNotForward, .{ .hook = .remap, .ops = ops[2..3], .strings = &.{}, .parts = &.{} }, 0);
    try expectInvalid(error.JumpNotForward, .{ .hook = .remap, .ops = &ops, .strings = &.{}, .parts = &.{} }, 1);
    const past_end = [_]Op{.{ .jump_if_true = 2 }};
    try expectInvalid(error.JumpNotForward, .{ .hook = .remap, .ops = &past_end, .strings = &.{}, .parts = &.{} }, 0);
}

test "validate rejects ops on the wrong hook" {
    const strings = [_][]const u8{"X-Test"};
    const write_resp = [_]Op{.{ .rm_header = .{ .target = .client_response, .name = 0 } }};
    try expectInvalid(error.TargetNotWritable, .{ .hook = .read_request, .ops = &write_resp, .strings = &strings, .parts = &.{} }, 0);

    const read_resp = [_]Op{.{ .cond = .{ .subject = .{ .header = .{ .target = .server_response, .name = 0 } }, .match = .{ .kind = .exists } } }};
    try expectInvalid(error.TargetNotReadable, .{ .hook = .remap, .ops = &read_resp, .strings = &strings, .parts = &.{} }, 0);

    const status = [_]Op{.{ .set_status = 403 }};
    try expectInvalid(error.StatusNotAvailable, .{ .hook = .remap, .ops = &status, .strings = &.{}, .parts = &.{} }, 0);

    const plugin = [_]Op{.{ .call_plugin = 0 }};
    try expectInvalid(error.PluginCallNotAllowed, .{ .hook = .send_response, .ops = &plugin, .strings = &.{}, .parts = &.{}, .plugin_count = 1 }, 0);
    try expectInvalid(error.PluginOutOfRange, .{ .hook = .remap, .ops = &plugin, .strings = &.{}, .parts = &.{} }, 0);
}

test "validate rejects bad table references and header text" {
    const strings = [_][]const u8{ "X-Test", "bad\r\nInjected: 1", "", "Bad Name" };
    const out_of_range = [_]Op{.{ .rm_header = .{ .target = .client_request, .name = 9 } }};
    try expectInvalid(error.StringOutOfRange, .{ .hook = .remap, .ops = &out_of_range, .strings = &strings, .parts = &.{} }, 0);

    const parts = [_]Part{.{ .literal = 1 }};
    const inject = [_]Op{.{ .set_header = .{ .target = .client_request, .name = 0, .value = .{ .start = 0, .len = 1 } } }};
    try expectInvalid(error.InvalidHeaderValue, .{ .hook = .remap, .ops = &inject, .strings = &strings, .parts = &parts }, 0);

    const past_parts = [_]Op{.{ .set_header = .{ .target = .client_request, .name = 0, .value = .{ .start = 0, .len = 2 } } }};
    try expectInvalid(error.PartsOutOfRange, .{ .hook = .remap, .ops = &past_parts, .strings = &strings, .parts = &parts }, 0);

    const empty_name = [_]Op{.{ .rm_header = .{ .target = .client_request, .name = 2 } }};
    try expectInvalid(error.EmptyHeaderName, .{ .hook = .remap, .ops = &empty_name, .strings = &strings, .parts = &.{} }, 0);

    const space_name = [_]Op{.{ .rm_header = .{ .target = .client_request, .name = 3 } }};
    try expectInvalid(error.InvalidHeaderName, .{ .hook = .remap, .ops = &space_name, .strings = &strings, .parts = &.{} }, 0);
}

test "validate bounds oneOf by its sets, and each set by the strings" {
    const strings = [_][]const u8{ "X-T", "gold", "silver", "hit-fresh", "hit" };
    var diag: Diagnostic = .{};
    const sets = [_][]const StrId{ &.{ 1, 2 }, &.{}, &.{ 1, 9 }, &.{3}, &.{ 3, 4 } };
    const header: Subject = .{ .header = .{ .target = .client_request, .name = 0 } };
    const ok = [_]Op{.{ .cond = .{ .subject = header, .match = .{ .kind = .one_of, .value = 0 } } }};
    try validate(.{ .hook = .remap, .ops = &ok, .strings = &strings, .parts = &.{}, .string_sets = &sets }, &diag);

    const Case = struct { description: []const u8, subject: Subject, set: StrId, hook: Hook, expected: ValidationError };
    const cases = [_]Case{
        .{ .description = "no such set", .subject = header, .set = 5, .hook = .remap, .expected = error.InvalidStringSet },
        .{ .description = "an empty set", .subject = header, .set = 1, .hook = .remap, .expected = error.InvalidStringSet },
        .{ .description = "a string out of range", .subject = header, .set = 2, .hook = .remap, .expected = error.StringOutOfRange },
        .{ .description = "a name cacheStatus never takes", .subject = .cache_status, .set = 4, .hook = .send_response, .expected = error.InvalidCacheStatus },
    };
    for (cases) |c| {
        errdefer std.debug.print("case: {s}\n", .{c.description});
        const ops = [_]Op{.{ .cond = .{ .subject = c.subject, .match = .{ .kind = .one_of, .value = c.set } } }};
        try expectInvalid(c.expected, .{ .hook = c.hook, .ops = &ops, .strings = &strings, .parts = &.{}, .string_sets = &sets }, 0);
    }
    const cache_ok = [_]Op{.{ .cond = .{ .subject = .cache_status, .match = .{ .kind = .one_of, .value = 3 } } }};
    try validate(.{ .hook = .send_response, .ops = &cache_ok, .strings = &strings, .parts = &.{}, .string_sets = &sets }, &diag);
}

test "each hook reads the client request and its own message, and writes only its own message" {
    const T = Target;
    const cases = [_]struct { hook: Hook, readable: []const T, writable: T }{
        .{ .hook = .remap, .readable = &.{.client_request}, .writable = .client_request },
        .{ .hook = .read_request, .readable = &.{.client_request}, .writable = .client_request },
        .{ .hook = .send_request, .readable = &.{ .client_request, .server_request }, .writable = .server_request },
        .{ .hook = .read_response, .readable = &.{ .client_request, .server_response }, .writable = .server_response },
        .{ .hook = .send_response, .readable = &.{ .client_request, .client_response }, .writable = .client_response },
    };
    for (cases) |c| {
        for (std.meta.tags(T)) |t| {
            const readable = std.mem.indexOfScalar(T, c.readable, t) != null;
            try testing.expectEqual(readable, canRead(c.hook, t));
            try testing.expectEqual(t == c.writable, canWrite(c.hook, t));
        }
    }
}

test "validate rejects a value with too many parts" {
    const strings = [_][]const u8{ "X-Test", "v" };
    const parts: [max_value_slots + 1]Part = @splat(.{ .literal = 1 });
    const ops = [_]Op{.{ .set_header = .{ .target = .client_request, .name = 0, .value = .{ .start = 0, .len = max_value_slots + 1 } } }};
    try expectInvalid(error.TooManyParts, .{ .hook = .remap, .ops = &ops, .strings = &strings, .parts = &parts }, 0);
}

test "validate takes encode_last only after a part it can encode" {
    const strings = [_][]const u8{ "X-Test", "v" };
    const header: Part = .{ .header = .{ .target = .client_request, .name = 0 } };
    const cases = [_]struct { parts: []const Part, valid: bool }{
        .{ .parts = &.{ header, .encode_last }, .valid = true },
        .{ .parts = &.{ .{ .url = .path }, .encode_last, .{ .literal = 1 } }, .valid = true },
        .{ .parts = &.{.encode_last}, .valid = false },
        .{ .parts = &.{ .{ .literal = 1 }, .encode_last }, .valid = false },
        .{ .parts = &.{ .sorted_query, .encode_last }, .valid = false },
        .{ .parts = &.{ .{ .url = .port }, .encode_last }, .valid = false },
        .{ .parts = &.{ header, .encode_last, .encode_last }, .valid = false },
    };
    for (cases) |c| {
        const value: Value = .{ .start = 0, .len = cast(u8, c.parts.len) };
        // set_header and set_cache_key check their parts apart.
        const ops = [_]Op{ .{ .set_header = .{ .target = .client_request, .name = 0, .value = value } }, .{ .set_cache_key = value } };
        for (&ops) |*op| {
            const p: Plan = .{ .hook = .remap, .ops = op[0..1], .strings = &strings, .parts = c.parts };
            if (c.valid) {
                var diag: Diagnostic = .{};
                try validate(p, &diag);
            } else {
                try expectInvalid(error.InvalidEncode, p, 0);
            }
        }
    }
}

test "markRepeatedReads sees every read of a value whose parts are all encoded" {
    // Sixteen encoded headers, each read again by an op of its own.
    var strings: [max_value_parts + 1][]const u8 = undefined;
    var names: [max_value_parts][3]u8 = undefined;
    var parts: [max_value_slots + max_value_parts]Part = undefined;
    var ops: [max_value_parts + 1]Op = undefined;
    for (&names, 0..) |*n, i| {
        n.* = .{ 'X', '-', cast(u8, 'a' + i) };
        strings[i] = n;
        const read: Part = .{ .header = .{ .target = .client_request, .name = cast(StrId, i) } };
        parts[2 * i] = read;
        parts[2 * i + 1] = .encode_last;
        parts[max_value_slots + i] = read;
        ops[i + 1] = .{ .set_header = .{ .target = .client_request, .name = max_value_parts, .value = .{ .start = cast(u16, max_value_slots + i), .len = 1 } } };
    }
    strings[max_value_parts] = "X-Out";
    ops[0] = .{ .set_header = .{ .target = .client_request, .name = max_value_parts, .value = .{ .start = 0, .len = max_value_slots } } };
    const flags = try markRepeatedReads(testing.allocator, .{ .hook = .remap, .ops = &ops, .strings = &strings, .parts = &parts });
    defer testing.allocator.free(flags);
    try testing.expectEqual(ops.len, flags.len);
    for (flags) |f| {
        try testing.expect(f.read);
    }
}

test "validate rejects oversized plans and bad status values" {
    const many: [max_ops + 1]Op = @splat(.{ .set_status = 200 });
    try expectInvalid(error.TooManyOps, .{ .hook = .send_response, .ops = &many, .strings = &.{}, .parts = &.{} }, max_ops);

    const bad_status = [_]Op{.{ .set_status = 99 }};
    try expectInvalid(error.InvalidStatus, .{ .hook = .send_response, .ops = &bad_status, .strings = &.{}, .parts = &.{} }, 0);

    const bad_range = [_]Op{.{ .status_in = .{ .lo = 500, .hi = 400 } }};
    try expectInvalid(error.InvalidStatusRange, .{ .hook = .read_response, .ops = &bad_range, .strings = &.{}, .parts = &.{} }, 0);
}

test "configStringAllowed keeps header lines out of string settings" {
    try testing.expect(configStringAllowed("ATS/10"));
    try testing.expect(configStringAllowed("204 305\t404"));
    try testing.expect(configStringAllowed(""));
    for ([_][]const u8{ "a\rb", "a\nb", "a\x00b", "a\x1bb", "a\x7fb" }) |bad| {
        try testing.expect(!configStringAllowed(bad));
    }
}

test "redirectValueAllowed refuses targets a browser would send to another site" {
    for ([_][]const u8{
        "https://www.example.com/a",
        "https://www.example.com",
        "http://[::1]:8080/a?b=c#d",
        "HTTPS://www.example.com/",
        "/relative",
        "/a//b",
        "/a?next=//evil.com",
        "/a?u=x@evil.com",
        "relative/x:y",
        "?q=1",
    }) |good| {
        try testing.expect(redirectValueAllowed(good));
    }
    for ([_][]const u8{
        "",
        "/\\evil.com",
        "//evil.com",
        "//evil.com/a",
        "https:evil.com",
        "https:/evil.com",
        "https://",
        "https:///evil.com",
        "https://www.example.com@evil.com/",
        "https://user:pw@www.example.com/",
        "javascript:alert(1)",
        "ftp://www.example.com/a",
        "file:///etc/passwd",
        "data://text/plain,x",
        "https://a/ b",
        "/a\x00",
    }) |bad| {
        try testing.expect(!redirectValueAllowed(bad));
    }
}

test "splitUrl takes absolute http and https URLs whose parts the setters allow" {
    const ok = [_]struct { []const u8, UrlParts }{
        .{ "https://www.example.com/a/b?x=1&y", .{ .scheme = "https", .host = "www.example.com", .port = 0, .path = "a/b", .query = "x=1&y" } },
        .{ "HTTP://h", .{ .scheme = "http", .host = "h", .port = 0, .path = "", .query = "" } },
        .{ "http://h:8080?q", .{ .scheme = "http", .host = "h", .port = 8080, .path = "", .query = "q" } },
        .{ "http://[2001:db8::1]:443/x", .{ .scheme = "http", .host = "[2001:db8::1]", .port = 443, .path = "x", .query = "" } },
        .{ "http://h/a?b?c", .{ .scheme = "http", .host = "h", .port = 0, .path = "a", .query = "b?c" } },
    };
    for (ok) |c| {
        const got = splitUrl(c[0]) orelse return error.TestUnexpectedResult;
        try testing.expectEqualStrings(c[1].scheme, got.scheme);
        try testing.expectEqualStrings(c[1].host, got.host);
        try testing.expectEqual(c[1].port, got.port);
        try testing.expectEqualStrings(c[1].path, got.path);
        try testing.expectEqualStrings(c[1].query, got.query);
    }
    const bad = [_][]const u8{
        "",                     "/a/b",                 "//h/a",        "ftp://h/",
        "http:/h",              "http://",              "http://h:/",   "http://h:0/",
        "http://h:65536/",      "http://h:8o/",         "http://u@h/",  "http://u:p@h/",
        "http://h/a#f",         "http://h#f",           "http://h/a b", "http://h/a\r\nX: y",
        "http://h//evil.com/",  "http://h\\@evil.com/", "http://[::1/", "http://[::1]x/",
        "http://h%2fevil.com/", "http://h/a?b#c",
    };
    for (bad) |b| {
        if (splitUrl(b) != null) {
            std.debug.print("splitUrl accepted {s}\n", .{b});
            return error.TestUnexpectedResult;
        }
    }
}

test "urlValueAllowed keeps request-line and URL delimiters out of each part" {
    try testing.expect(urlValueAllowed(.host, "origin.example.com"));
    try testing.expect(urlValueAllowed(.host, "[::1]"));
    try testing.expect(urlValueAllowed(.host, "[::ffff:10.0.0.1]"));
    try testing.expect(urlValueAllowed(.host, "a-b.c_d~e.example"));
    const long_host: [max_host_len]u8 = @splat('a');
    try testing.expect(urlValueAllowed(.host, &long_host));
    const too_long: [max_host_len + 1]u8 = @splat('a');
    try testing.expect(!urlValueAllowed(.host, &too_long));
    const bad_hosts = [_][]const u8{
        "",      "a b",          "a/b", "a?b", "a#b",  "u@h", "a\\b",      "h:80",    "a\x7f",      "a\tb",
        "a%2Fb", "victim%2Ecom", "a,b", "a;b", "a\"b", "a<b", "h\xc3\xa9", "[a]:80]", "[evil.com]", "[]",
        "[::1",
    };
    for (bad_hosts) |bad| {
        try testing.expect(!urlValueAllowed(.host, bad));
    }
    try testing.expect(urlValueAllowed(.path, ""));
    try testing.expect(urlValueAllowed(.path, "v2/a%20b;x=1"));
    // The value has had its leading slash removed, so this is "//x".
    try testing.expect(!urlValueAllowed(.path, "/x"));
    for ([_][]const u8{ "a b", "a?b", "a#b", "a\r\nX: 1" }) |bad| {
        try testing.expect(!urlValueAllowed(.path, bad));
    }
    try testing.expect(urlValueAllowed(.query, "a=1&b=?"));
    try testing.expect(!urlValueAllowed(.query, "a=1#f"));
    try testing.expect(urlValueAllowed(.scheme, "https"));
    try testing.expect(!urlValueAllowed(.scheme, "ftp"));
    try testing.expect(!urlValueAllowed(.port, "80"));
}

test "counterNameAllowed keeps names to statistic characters, outside core's" {
    for ([_][]const u8{ "rules.denied", "a", "A-b_c.9", "proxyish.x" }) |good| {
        try testing.expect(counterNameAllowed(good));
    }
    const long: [256]u8 = @splat('a');
    for ([_][]const u8{ "", "proxy.process.http.completed_requests", "proxy.", "a b", "a/b", "a\n", &long }) |bad| {
        try testing.expect(!counterNameAllowed(bad));
    }
}

test "validate bounds increment by the counters declared" {
    var diag: Diagnostic = .{};
    const ops = [_]Op{ .{ .increment = 0 }, .{ .increment = 1 } };
    for ([_]Hook{ .remap, .send_request, .read_response, .send_response }) |hook| {
        try validate(.{ .hook = hook, .ops = &ops, .strings = &.{}, .parts = &.{}, .counter_count = 2 }, &diag);
    }
    try expectInvalid(error.CounterOutOfRange, .{ .hook = .remap, .ops = &ops, .strings = &.{}, .parts = &.{}, .counter_count = 1 }, 1);
}

test "validate checks number ranges and where the origin count is read" {
    var diag: Diagnostic = .{};
    const parts = [_]Part{ .{ .number = .{ .txn = .txn_id } }, .process_id, .unique_id, .{ .number = .{ .random = 10 } } };
    const ops = [_]Op{
        .{ .number_in = .{ .number = .{ .random = 100 }, .lo = 0, .hi = 99 } },
        .{ .number_in = .{ .number = .{ .txn = .txn_count }, .lo = 1, .hi = 1 } },
        .{ .set_header = .{ .target = .client_request, .name = 0, .value = .{ .start = 0, .len = 4 } } },
    };
    const strings = [_][]const u8{"X"};
    for ([_]Hook{ .remap, .send_request, .read_response, .send_response }) |hook| {
        const target: Target = switch (hook) {
            .remap, .read_request => .client_request,
            .send_request => .server_request,
            .read_response => .server_response,
            .send_response => .client_response,
        };
        var hook_ops = ops;
        hook_ops[2].set_header.target = target;
        try validate(.{ .hook = hook, .ops = &hook_ops, .strings = &strings, .parts = &parts }, &diag);
    }

    const server_count = [_]Op{.{ .number_in = .{ .number = .{ .txn = .server_txn_count }, .lo = 0, .hi = 0 } }};
    try validate(.{ .hook = .send_request, .ops = &server_count, .strings = &.{}, .parts = &.{} }, &diag);
    try validate(.{ .hook = .read_response, .ops = &server_count, .strings = &.{}, .parts = &.{} }, &diag);
    try expectInvalid(error.NumberNotAvailable, .{ .hook = .remap, .ops = &server_count, .strings = &.{}, .parts = &.{} }, 0);
    try expectInvalid(error.NumberNotAvailable, .{ .hook = .send_response, .ops = &server_count, .strings = &.{}, .parts = &.{} }, 0);

    const past_n = [_]Op{.{ .number_in = .{ .number = .{ .random = 10 }, .lo = 0, .hi = 10 } }};
    try expectInvalid(error.InvalidNumberRange, .{ .hook = .remap, .ops = &past_n, .strings = &.{}, .parts = &.{} }, 0);
    const empty = [_]Op{.{ .number_in = .{ .number = .{ .txn = .txn_count }, .lo = 2, .hi = 1 } }};
    try expectInvalid(error.InvalidNumberRange, .{ .hook = .remap, .ops = &empty, .strings = &.{}, .parts = &.{} }, 0);
    const zero = [_]Op{.{ .number_in = .{ .number = .{ .random = 0 }, .lo = 0, .hi = 0 } }};
    try expectInvalid(error.InvalidNumberRange, .{ .hook = .remap, .ops = &zero, .strings = &.{}, .parts = &.{} }, 0);

    // Above hi has no upper end, so it is for a number without a largest
    // value, and lo has no part in it.
    const above = [_]Op{.{ .number_in = .{ .number = .{ .txn = .txn_count }, .lo = 0, .hi = 65535, .greater = true } }};
    try validate(.{ .hook = .remap, .ops = &above, .strings = &.{}, .parts = &.{} }, &diag);
    const above_lo = [_]Op{.{ .number_in = .{ .number = .{ .txn = .txn_count }, .lo = 1, .hi = 5, .greater = true } }};
    try expectInvalid(error.InvalidNumberRange, .{ .hook = .remap, .ops = &above_lo, .strings = &.{}, .parts = &.{} }, 0);
    const above_random = [_]Op{.{ .number_in = .{ .number = .{ .random = 10 }, .lo = 0, .hi = 5, .greater = true } }};
    try expectInvalid(error.InvalidNumberRange, .{ .hook = .remap, .ops = &above_random, .strings = &.{}, .parts = &.{} }, 0);
    const state = [_]Op{.{ .number_in = .{ .number = .{ .state = 1 }, .lo = 0, .hi = 3 } }};
    try validate(.{ .hook = .remap, .ops = &state, .strings = &.{}, .parts = &.{}, .state_count = 2 }, &diag);
    try expectInvalid(error.StateOutOfRange, .{ .hook = .remap, .ops = &state, .strings = &.{}, .parts = &.{}, .state_count = 1 }, 0);
    const check = [_]Op{.{ .number_in = .{ .number = .{ .file_readable = 1 }, .lo = 1, .hi = 1 } }};
    try validate(.{ .hook = .send_response, .ops = &check, .strings = &.{}, .parts = &.{}, .check_count = 2 }, &diag);
    try expectInvalid(error.CheckOutOfRange, .{ .hook = .remap, .ops = &check, .strings = &.{}, .parts = &.{}, .check_count = 1 }, 0);
    const asn = [_]Op{.{ .number_in = .{ .number = .{ .geo_asn = 1 }, .lo = 15169, .hi = 15169 } }};
    try validate(.{ .hook = .read_response, .ops = &asn, .strings = &.{}, .parts = &.{}, .geo_count = 2 }, &diag);
    try expectInvalid(error.GeoOutOfRange, .{ .hook = .remap, .ops = &asn, .strings = &.{}, .parts = &.{}, .geo_count = 1 }, 0);
    const tor = [_]Op{.{ .number_in = .{ .number = .{ .geo_flag = .{ .db = 1, .flag = .tor } }, .lo = 1, .hi = 1 } }};
    try validate(.{ .hook = .read_response, .ops = &tor, .strings = &.{}, .parts = &.{}, .geo_count = 2 }, &diag);
    try expectInvalid(error.GeoOutOfRange, .{ .hook = .remap, .ops = &tor, .strings = &.{}, .parts = &.{}, .geo_count = 1 }, 0);
    const country = [_]Op{.{ .cond = .{ .subject = .{ .geo = .{ .db = 0, .field = .country } }, .match = .{ .kind = .exists } } }};
    try validate(.{ .hook = .send_response, .ops = &country, .strings = &.{}, .parts = &.{}, .geo_count = 1 }, &diag);
    try expectInvalid(error.GeoOutOfRange, .{ .hook = .remap, .ops = &country, .strings = &.{}, .parts = &.{} }, 0);
}

test "TxnText.cert and certField number each certificate's fields in CertField's order" {
    try testing.expectEqual(TxnText.client_cert_pem, TxnText.cert(false, .pem));
    try testing.expectEqual(TxnText.local_cert_san_uri, TxnText.cert(true, .san_uri));
    try testing.expectEqual(TxnText.client_cert_not_after, TxnText.cert(false, .not_after));
    try testing.expectEqual(@as(?CertField, .issuer), TxnText.local_cert_issuer.certField());
    try testing.expectEqual(@as(?CertField, null), TxnText.server_query.certField());
    try testing.expect(!TxnText.client_cert_pem.isServerUrl());
    try testing.expect(!TxnText.local_cert_pem.isRemapUrl());
    try testing.expect(TxnText.wholeUrl(.from).isRemapUrl());
    try testing.expect(TxnText.wholeUrl(.to).isRemapUrl());
    try testing.expect(!TxnText.wholeUrl(.server).isRemapUrl());
    try testing.expect(TxnText.wholeUrl(.server).isServerUrl());
    try testing.expectEqual(@as(?CertField, null), TxnText.server_url.certField());
}

test "validate reads the origin's side only once it is picked, and the remap rule's URLs only in remap" {
    const Case = struct {
        description: []const u8,
        subject: Subject,
        hook: Hook,
        expected: ?ValidationError,
    };
    const cases = [_]Case{
        .{ .description = "client address in remap", .subject = .{ .ip = .client }, .hook = .remap, .expected = null },
        .{ .description = "local address in send_response", .subject = .{ .ip = .local }, .hook = .send_response, .expected = null },
        .{ .description = "origin address in send_request", .subject = .{ .ip = .server }, .hook = .send_request, .expected = null },
        .{ .description = "origin address in remap", .subject = .{ .ip = .server }, .hook = .remap, .expected = error.AddrNotAvailable },
        .{ .description = "outbound address in read_request", .subject = .{ .ip = .outbound }, .hook = .read_request, .expected = error.AddrNotAvailable },
        .{ .description = "protocol stack in read_request", .subject = .{ .txn_text = .protocol_stack }, .hook = .read_request, .expected = null },
        .{ .description = "strategy in remap", .subject = .{ .txn_text = .next_hop_strategy }, .hook = .remap, .expected = null },
        .{ .description = "next hop in send_response", .subject = .{ .txn_text = .next_hop_host }, .hook = .send_response, .expected = null },
        .{ .description = "next hop in remap", .subject = .{ .txn_text = .next_hop_host }, .hook = .remap, .expected = error.TxnTextNotAvailable },
        .{ .description = "from URL in remap", .subject = .{ .txn_text = .from_host }, .hook = .remap, .expected = null },
        .{ .description = "to URL in send_request", .subject = .{ .txn_text = .to_path }, .hook = .send_request, .expected = error.TxnTextNotAvailable },
        .{ .description = "server URL in send_request", .subject = .{ .txn_text = .server_path }, .hook = .send_request, .expected = null },
        .{ .description = "server URL in send_response", .subject = .{ .txn_text = .server_query }, .hook = .send_response, .expected = null },
        .{ .description = "server URL in remap", .subject = .{ .txn_text = .server_host }, .hook = .remap, .expected = error.TxnTextNotAvailable },
        .{ .description = "whole server URL in remap", .subject = .{ .txn_text = .server_url }, .hook = .remap, .expected = error.TxnTextNotAvailable },
        .{ .description = "whole from URL in send_request", .subject = .{ .txn_text = .from_url }, .hook = .send_request, .expected = error.TxnTextNotAvailable },
        .{ .description = "whole to URL in remap", .subject = .{ .txn_text = .to_url }, .hook = .remap, .expected = null },
        .{ .description = "client certificate in read_request", .subject = .{ .txn_text = .client_cert_subject }, .hook = .read_request, .expected = null },
        .{ .description = "local certificate in send_response", .subject = .{ .txn_text = .local_cert_san_uri }, .hook = .send_response, .expected = null },
    };
    const strings = [_][]const u8{"v"};
    for (cases) |c| {
        errdefer std.debug.print("case: {s}\n", .{c.description});
        const cond = [_]Op{.{ .cond = .{ .subject = c.subject, .match = .{ .kind = .equals, .value = 0 } } }};
        const parts = [_]Part{switch (c.subject) {
            .ip => |which| .{ .ip = which },
            .txn_text => |which| .{ .txn_text = which },
            else => unreachable,
        }};
        const set = [_]Op{.{ .set_header = .{ .target = .client_request, .name = 0, .value = .{ .start = 0, .len = 1 } } }};
        if (c.expected) |err| {
            try expectInvalid(err, .{ .hook = c.hook, .ops = &cond, .strings = &strings, .parts = &.{} }, 0);
        } else {
            var diag: Diagnostic = .{};
            try validate(.{ .hook = c.hook, .ops = &cond, .strings = &strings, .parts = &.{} }, &diag);
        }
        // In a value only remap and read_request can set the client
        // request's headers, which the check needs.
        if (c.hook == .remap or c.hook == .read_request) {
            if (c.expected) |err| {
                try expectInvalid(err, .{ .hook = c.hook, .ops = &set, .strings = &strings, .parts = &parts }, 0);
            } else {
                var diag: Diagnostic = .{};
                try validate(.{ .hook = c.hook, .ops = &set, .strings = &strings, .parts = &parts }, &diag);
            }
        }
    }

    // A range of addresses is only for an address.
    const cidrs = [_][]const Cidr{&.{.{ .v4 = true, .bytes = @splat(0), .prefix = 8 }}};
    const local_cidr = [_]Op{.{ .cond = .{ .subject = .{ .ip = .local }, .match = .{ .kind = .cidr, .value = 0 } } }};
    var diag: Diagnostic = .{};
    try validate(.{ .hook = .remap, .ops = &local_cidr, .strings = &.{}, .parts = &.{}, .cidr_lists = &cidrs }, &diag);
    const stack_cidr = [_]Op{.{ .cond = .{ .subject = .{ .txn_text = .protocol_stack }, .match = .{ .kind = .cidr, .value = 0 } } }};
    try expectInvalid(error.InvalidCidr, .{ .hook = .remap, .ops = &stack_cidr, .strings = &.{}, .parts = &.{}, .cidr_lists = &cidrs }, 0);

    const next_hop_port = [_]Op{.{ .number_in = .{ .number = .{ .txn = .next_hop_port }, .lo = 80, .hi = 80 } }};
    try validate(.{ .hook = .send_response, .ops = &next_hop_port, .strings = &.{}, .parts = &.{} }, &diag);
    try expectInvalid(error.NumberNotAvailable, .{ .hook = .remap, .ops = &next_hop_port, .strings = &.{}, .parts = &.{} }, 0);
}

test "validate bounds states by the states declared, in any hook" {
    var diag: Diagnostic = .{};
    const strings = [_][]const u8{"v"};
    const parts = [_]Part{ .{ .literal = 0 }, .{ .state = 1 } };
    const ops = [_]Op{
        .{ .set_state = .{ .index = 0, .value = .{ .start = 0, .len = 2 } } },
        .{ .set_state = .{ .index = 1, .value = null } },
        .{ .cond = .{ .subject = .{ .state = 1 }, .match = .{ .kind = .exists } } },
    };
    for ([_]Hook{ .remap, .send_request, .read_response, .send_response }) |hook| {
        try validate(.{ .hook = hook, .ops = &ops, .strings = &strings, .parts = &parts, .state_count = 2 }, &diag);
    }
    try expectInvalid(error.StateOutOfRange, .{ .hook = .remap, .ops = &ops, .strings = &strings, .parts = &parts, .state_count = 1 }, 0);
    try expectInvalid(error.StateOutOfRange, .{ .hook = .remap, .ops = ops[1..2], .strings = &strings, .parts = &parts, .state_count = 1 }, 0);
    try expectInvalid(error.StateOutOfRange, .{ .hook = .remap, .ops = ops[2..], .strings = &strings, .parts = &parts, .state_count = 1 }, 0);
}

test "validate allows setEffectiveAddress in remap, with a literal only an address" {
    const strings = [_][]const u8{ "10.0.0.1", "10.0.0.0/8" };
    const parts = [_]Part{ .{ .literal = 0 }, .{ .literal = 1 } };
    const good = [_]Op{.{ .set_effective_address = .{ .start = 0, .len = 1 } }};
    const bad = [_]Op{.{ .set_effective_address = .{ .start = 1, .len = 1 } }};
    var diag: Diagnostic = .{};
    try validate(.{ .hook = .remap, .ops = &good, .strings = &strings, .parts = &parts }, &diag);
    try expectInvalid(error.EffectiveAddressNotAllowed, .{ .hook = .send_request, .ops = &good, .strings = &strings, .parts = &parts }, 0);
    try expectInvalid(error.InvalidAddress, .{ .hook = .remap, .ops = &bad, .strings = &strings, .parts = &parts }, 0);
}

test "validate allows each origin timeout only where core still applies it, within an int" {
    var diag: Diagnostic = .{};
    const hooks = std.enums.values(Hook);
    const cases = [_]struct { OriginTimeout, []const Hook }{
        .{ .active, &.{ .read_request, .remap } },
        .{ .connect, &.{ .read_request, .remap } },
        .{ .dns, &.{ .read_request, .remap } },
        .{ .inactive, &.{ .read_request, .remap, .send_request } },
    };
    for (cases) |c| {
        const ops = [_]Op{.{ .set_origin_timeout = .{ .kind = c[0], .ms = 1000 } }};
        for (hooks) |hook| {
            const p: Plan = .{ .hook = hook, .ops = &ops, .strings = &.{}, .parts = &.{} };
            if (std.mem.indexOfScalar(Hook, c[1], hook) != null) {
                try validate(p, &diag);
            } else {
                try expectInvalid(error.OriginTimeoutNotAllowed, p, 0);
            }
        }
    }
    for ([_]u32{ 0, max_timeout_ms + 1, std.math.maxInt(u32) }) |ms| {
        const ops = [_]Op{.{ .set_origin_timeout = .{ .kind = .active, .ms = ms } }};
        try expectInvalid(error.InvalidTimeout, .{ .hook = .remap, .ops = &ops, .strings = &.{}, .parts = &.{} }, 0);
    }
}

test "validate allows each transaction control only where core still reads it" {
    var diag: Diagnostic = .{};
    const hooks = std.enums.values(Hook);
    const cases = [_]struct { HttpCntl, []const Hook }{
        .{ .logging, hooks },
        .{ .txn_debug, hooks },
        .{ .skip_remap, &.{.read_request} },
        .{ .req_cacheable, &.{ .read_request, .remap } },
        .{ .intercept_retry, &.{ .read_request, .remap, .send_request } },
        .{ .resp_cacheable, &.{ .read_request, .remap, .send_request, .read_response } },
        .{ .server_no_store, &.{ .read_request, .remap, .send_request, .read_response } },
    };
    for (cases) |c| {
        const ops = [_]Op{.{ .set_http_cntl = .{ .cntl = c[0], .on = true } }};
        for (hooks) |hook| {
            const p: Plan = .{ .hook = hook, .ops = &ops, .strings = &.{}, .parts = &.{} };
            if (std.mem.indexOfScalar(Hook, c[1], hook) != null) {
                try validate(p, &diag);
            } else {
                try expectInvalid(error.HttpCntlNotAllowed, p, 0);
            }
        }
    }
}

test "validate allows setting a strategy only in remap, bounded by the strategies named" {
    var diag: Diagnostic = .{};
    const ops = [_]Op{ .{ .set_strategy = 0 }, .{ .set_strategy = null }, .{ .set_strategy = 1 } };
    try validate(.{ .hook = .remap, .ops = &ops, .strings = &.{}, .parts = &.{}, .strategy_count = 2 }, &diag);
    try expectInvalid(error.StrategyOutOfRange, .{ .hook = .remap, .ops = &ops, .strings = &.{}, .parts = &.{}, .strategy_count = 1 }, 2);
    for ([_]Hook{ .send_request, .read_response, .send_response }) |hook| {
        try expectInvalid(error.StrategyNotAllowed, .{ .hook = hook, .ops = ops[1..2], .strings = &.{}, .parts = &.{} }, 0);
    }
}

test "validate allows setting the cache key only in remap, with literals it can parse" {
    const strings = [_][]const u8{ "/a/", "/a b" };
    const parts = [_]Part{ .{ .literal = 0 }, .sorted_query, .{ .literal = 1 } };
    var diag: Diagnostic = .{};
    const ok = [_]Op{.{ .set_cache_key = .{ .start = 0, .len = 2 } }};
    try validate(.{ .hook = .remap, .ops = &ok, .strings = &strings, .parts = &parts }, &diag);
    for ([_]Hook{ .send_request, .read_response, .send_response }) |hook| {
        try expectInvalid(error.CacheKeyNotAllowed, .{ .hook = hook, .ops = &ok, .strings = &strings, .parts = &parts }, 0);
    }
    const spaced = [_]Op{.{ .set_cache_key = .{ .start = 1, .len = 2 } }};
    try expectInvalid(error.InvalidCacheKey, .{ .hook = .remap, .ops = &spaced, .strings = &strings, .parts = &parts }, 0);
}

test "validate allows cacheStatus only after the cache lookup, tested against its names" {
    const strings = [_][]const u8{ "hit-fresh", "hit", "HIT-STALE", "X-C" };
    const parts = [_]Part{.cache_status};
    var diag: Diagnostic = .{};
    const ok = [_]Op{
        .{ .cond = .{ .subject = .cache_status, .match = .{ .kind = .equals, .value = 0 } } },
        .{ .cond = .{ .subject = .cache_status, .match = .{ .kind = .equals, .value = 2, .nocase = true } } },
        .{ .cond = .{ .subject = .cache_status, .match = .{ .kind = .prefix, .value = 1 } } },
        .{ .set_header = .{ .target = .client_response, .name = 3, .value = .{ .start = 0, .len = 1 } } },
    };
    for ([_]Hook{ .send_request, .read_response, .send_response }) |hook| {
        try validate(.{ .hook = hook, .ops = ok[0..3], .strings = &strings, .parts = &parts }, &diag);
    }
    try validate(.{ .hook = .send_response, .ops = &ok, .strings = &strings, .parts = &parts }, &diag);
    try expectInvalid(error.CacheStatusNotAvailable, .{ .hook = .remap, .ops = ok[0..1], .strings = &strings, .parts = &parts }, 0);
    const header_in_remap = [_]Op{.{ .set_header = .{ .target = .client_request, .name = 3, .value = .{ .start = 0, .len = 1 } } }};
    try expectInvalid(error.CacheStatusNotAvailable, .{ .hook = .remap, .ops = &header_in_remap, .strings = &strings, .parts = &parts }, 0);
    const typo = [_]Op{.{ .cond = .{ .subject = .cache_status, .match = .{ .kind = .equals, .value = 1 } } }};
    try expectInvalid(error.InvalidCacheStatus, .{ .hook = .send_response, .ops = &typo, .strings = &strings, .parts = &parts }, 0);
    const wrong_case = [_]Op{.{ .cond = .{ .subject = .cache_status, .match = .{ .kind = .equals, .value = 2 } } }};
    try expectInvalid(error.InvalidCacheStatus, .{ .hook = .send_response, .ops = &wrong_case, .strings = &strings, .parts = &parts }, 0);
    const exists = [_]Op{.{ .cond = .{ .subject = .cache_status, .match = .{ .kind = .exists } } }};
    try expectInvalid(error.InvalidCacheStatus, .{ .hook = .send_response, .ops = &exists, .strings = &strings, .parts = &parts }, 0);
}

test "cacheStatusName maps core's lookup results, and anything else to none" {
    try testing.expectEqualStrings("miss", cacheStatusName(0));
    try testing.expectEqualStrings("hit-stale", cacheStatusName(1));
    try testing.expectEqualStrings("hit-fresh", cacheStatusName(2));
    try testing.expectEqualStrings("skipped", cacheStatusName(3));
    try testing.expectEqualStrings("none", cacheStatusName(4));
    try testing.expectEqualStrings("none", cacheStatusName(-1));
}

test "validate allows a response redirect only on the hook's response, with a redirect status and target" {
    const strings = [_][]const u8{ "/moved", "//evil.example/", "X-A" };
    const parts = [_]Part{ .{ .literal = 0 }, .{ .literal = 1 }, .{ .header = .{ .target = .client_request, .name = 2 } } };
    var diag: Diagnostic = .{};
    const ok = [_]Op{
        .{ .response_redirect = .{ .target = .client_response, .status = 303, .value = .{ .start = 0, .len = 1 } } },
        .{ .response_redirect = .{ .target = .client_response, .status = 302, .value = .{ .start = 2, .len = 1 } } },
    };
    try validate(.{ .hook = .send_response, .ops = &ok, .strings = &strings, .parts = &parts }, &diag);
    const server = [_]Op{.{ .response_redirect = .{ .target = .server_response, .status = 302, .value = .{ .start = 0, .len = 1 } } }};
    try validate(.{ .hook = .read_response, .ops = &server, .strings = &strings, .parts = &parts }, &diag);
    try expectInvalid(error.StatusNotAvailable, .{ .hook = .remap, .ops = ok[0..1], .strings = &strings, .parts = &parts }, 0);
    try expectInvalid(error.StatusNotAvailable, .{ .hook = .read_response, .ops = ok[0..1], .strings = &strings, .parts = &parts }, 0);
    const not_modified = [_]Op{.{ .response_redirect = .{ .target = .client_response, .status = 304, .value = .{ .start = 0, .len = 1 } } }};
    try expectInvalid(error.InvalidRedirectStatus, .{ .hook = .send_response, .ops = &not_modified, .strings = &strings, .parts = &parts }, 0);
    const off_site = [_]Op{.{ .response_redirect = .{ .target = .client_response, .status = 302, .value = .{ .start = 1, .len = 1 } } }};
    try expectInvalid(error.InvalidUrlValue, .{ .hook = .send_response, .ops = &off_site, .strings = &strings, .parts = &parts }, 0);
}

test "validate allows URL changes only in remap, with literal values a URL can hold" {
    const strings = [_][]const u8{ "/v2/x", "a b", "ftp", "X-A" };
    const parts = [_]Part{ .{ .literal = 0 }, .{ .literal = 1 }, .{ .literal = 2 }, .{ .header = .{ .target = .client_request, .name = 3 } } };
    var diag: Diagnostic = .{};
    const ok = [_]Op{
        .{ .set_url = .{ .part = .path, .value = .{ .start = 0, .len = 1 } } },
        .{ .set_url = .{ .part = .host, .value = .{ .start = 3, .len = 1 } } },
        .{ .set_port = 8080 },
    };
    try validate(.{ .hook = .remap, .ops = &ok, .strings = &strings, .parts = &parts }, &diag);
    try expectInvalid(error.UrlChangeNotAllowed, .{ .hook = .send_request, .ops = ok[0..1], .strings = &strings, .parts = &parts }, 0);
    try expectInvalid(error.UrlChangeNotAllowed, .{ .hook = .send_response, .ops = ok[2..3], .strings = &strings, .parts = &parts }, 0);
    const space = [_]Op{.{ .set_url = .{ .part = .query, .value = .{ .start = 1, .len = 1 } } }};
    try expectInvalid(error.InvalidUrlValue, .{ .hook = .remap, .ops = &space, .strings = &strings, .parts = &parts }, 0);
    const ftp = [_]Op{.{ .set_url = .{ .part = .scheme, .value = .{ .start = 2, .len = 1 } } }};
    try expectInvalid(error.InvalidUrlValue, .{ .hook = .remap, .ops = &ftp, .strings = &strings, .parts = &parts }, 0);
    const built_scheme = [_]Op{.{ .set_url = .{ .part = .scheme, .value = .{ .start = 3, .len = 1 } } }};
    try expectInvalid(error.InvalidUrlValue, .{ .hook = .remap, .ops = &built_scheme, .strings = &strings, .parts = &parts }, 0);
    const zero = [_]Op{.{ .set_port = 0 }};
    try expectInvalid(error.InvalidPort, .{ .hook = .remap, .ops = &zero, .strings = &strings, .parts = &parts }, 0);
}

test "respond only in remap and setBody only in send_response, with a status that has a body and a one-line content type" {
    var diag: Diagnostic = .{};
    const strings = [_][]const u8{ "denied\n", "text/plain", "", "text/plain\r\nX: y" };
    const parts = [_]Part{.{ .literal = 0 }};
    const respond = [_]Op{.{ .respond = .{ .status = 403, .body = .{ .start = 0, .len = 1 }, .content_type = 1 } }};
    const set_body = [_]Op{.{ .set_body = .{ .body = .{ .start = 0, .len = 1 }, .content_type = 1 } }};
    try validate(.{ .hook = .remap, .ops = &respond, .strings = &strings, .parts = &parts }, &diag);
    try validate(.{ .hook = .send_response, .ops = &set_body, .strings = &strings, .parts = &parts }, &diag);
    try expectInvalid(error.BodyNotAllowed, .{ .hook = .send_response, .ops = &respond, .strings = &strings, .parts = &parts }, 0);
    try expectInvalid(error.BodyNotAllowed, .{ .hook = .remap, .ops = &set_body, .strings = &strings, .parts = &parts }, 0);
    try expectInvalid(error.BodyNotAllowed, .{ .hook = .read_response, .ops = &set_body, .strings = &strings, .parts = &parts }, 0);
    for ([_]u16{ 100, 199, 204, 301, 304, 308, 600 }) |code| {
        const bad = [_]Op{.{ .respond = .{ .status = code, .body = .{ .start = 0, .len = 1 }, .content_type = 1 } }};
        try expectInvalid(error.InvalidStatus, .{ .hook = .remap, .ops = &bad, .strings = &strings, .parts = &parts }, 0);
    }
    for ([_]StrId{ 2, 3 }) |id| {
        const bad = [_]Op{.{ .set_body = .{ .body = .{ .start = 0, .len = 1 }, .content_type = id } }};
        try expectInvalid(error.InvalidContentType, .{ .hook = .send_response, .ops = &bad, .strings = &strings, .parts = &parts }, 0);
    }
    try testing.expect(isRespondStatus(200) and isRespondStatus(403) and isRespondStatus(599));
}

test "session fields use header_rewrite's layout, and validate checks fields and values" {
    const Case = struct { field: SessionField, max: u16, mask: u64 };
    const cases = [_]Case{
        .{ .field = .{ .kind = .flag, .index = 0 }, .max = 1, .mask = 1 },
        .{ .field = .{ .kind = .flag, .index = 15 }, .max = 1, .mask = 1 << 15 },
        .{ .field = .{ .kind = .int8, .index = 0 }, .max = 0xff, .mask = 0xff << 16 },
        .{ .field = .{ .kind = .int8, .index = 3 }, .max = 0xff, .mask = 0xff << 40 },
        .{ .field = .{ .kind = .int16 }, .max = 0xffff, .mask = 0xffff << 48 },
    };
    for (cases) |c| {
        try testing.expect(c.field.valid());
        try testing.expectEqual(c.max, c.field.max());
        try testing.expectEqual(c.mask, c.field.mask());
        try testing.expectEqual(c.max, c.field.get(c.mask));
        try testing.expectEqual(cast(u16, 0), c.field.get(~c.mask));
    }
    const bad_fields = [_]SessionField{ .{ .kind = .int8, .index = 4 }, .{ .kind = .int16, .index = 1 }, .{ .kind = @fromBackingInt(@intCast(3)) }, .{ .kind = .flag, ._ = 1 } };
    for (bad_fields) |f| {
        try testing.expect(!f.valid());
    }
    try testing.expectEqual(@as(?u16, 255), sessionValue(.{ .kind = .int8 }, "255"));
    for ([_][]const u8{ "", "256", "-1", "+1", "1.0", " 1", "99999" }) |text| {
        try testing.expectEqual(@as(?u16, null), sessionValue(.{ .kind = .int8 }, text));
    }

    var diag: Diagnostic = .{};
    const strings = [_][]const u8{ "1", "2" };
    const parts = [_]Part{ .{ .literal = 0 }, .{ .literal = 1 } };
    const flag: SessionField = .{ .kind = .flag, .index = 3 };
    const set_one = [_]Op{.{ .set_session = .{ .field = flag, .value = .{ .start = 0, .len = 1 } } }};
    try validate(.{ .hook = .send_request, .ops = &set_one, .strings = &strings, .parts = &parts }, &diag);
    const set_two = [_]Op{.{ .set_session = .{ .field = flag, .value = .{ .start = 1, .len = 1 } } }};
    try expectInvalid(error.InvalidSessionValue, .{ .hook = .remap, .ops = &set_two, .strings = &strings, .parts = &parts }, 0);
    for (bad_fields) |f| {
        const bad_set = [_]Op{.{ .set_session = .{ .field = f, .value = .{ .start = 0, .len = 1 } } }};
        try expectInvalid(error.InvalidSessionField, .{ .hook = .remap, .ops = &bad_set, .strings = &strings, .parts = &parts }, 0);
        const bad_test = [_]Op{.{ .number_in = .{ .number = .{ .session = f }, .lo = 0, .hi = 0 } }};
        try expectInvalid(error.InvalidSessionField, .{ .hook = .remap, .ops = &bad_test, .strings = &strings, .parts = &parts }, 0);
    }
    const over = [_]Op{.{ .number_in = .{ .number = .{ .session = flag }, .lo = 0, .hi = 2 } }};
    try expectInvalid(error.InvalidNumberRange, .{ .hook = .remap, .ops = &over, .strings = &strings, .parts = &parts }, 0);
}

test "validate keeps setCongestionControl to the client connection, with a kernel-shaped name" {
    var diag: Diagnostic = .{};
    const strings = [_][]const u8{ "cubic", "", "Bbr", "abcdefghijklmnop", "bb\x00r" };
    const set = [_]Op{.{ .set_congestion_control = 0 }};
    try validate(.{ .hook = .remap, .ops = &set, .strings = &strings, .parts = &.{} }, &diag);
    try validate(.{ .hook = .send_response, .ops = &set, .strings = &strings, .parts = &.{} }, &diag);
    try expectInvalid(error.CongestionControlNotAllowed, .{ .hook = .send_request, .ops = &set, .strings = &strings, .parts = &.{} }, 0);
    try expectInvalid(error.CongestionControlNotAllowed, .{ .hook = .read_response, .ops = &set, .strings = &strings, .parts = &.{} }, 0);
    for ([_]StrId{ 1, 2, 3, 4 }) |id| {
        const bad = [_]Op{.{ .set_congestion_control = id }};
        try expectInvalid(error.InvalidCongestionControl, .{ .hook = .remap, .ops = &bad, .strings = &strings, .parts = &.{} }, 0);
    }
    const out_of_range = [_]Op{.{ .set_congestion_control = 5 }};
    try expectInvalid(error.StringOutOfRange, .{ .hook = .remap, .ops = &out_of_range, .strings = &strings, .parts = &.{} }, 0);
}

test "httpDate writes RFC 9110's IMF-fixdate" {
    const Case = struct { description: []const u8, seconds: i64, date: []const u8 };
    for ([_]Case{
        .{ .description = "RFC 9110's example", .seconds = 784111777, .date = "Sun, 06 Nov 1994 08:49:37 GMT" },
        .{ .description = "the epoch", .seconds = 0, .date = "Thu, 01 Jan 1970 00:00:00 GMT" },
        .{ .description = "a leap day", .seconds = 951782400 + 59, .date = "Tue, 29 Feb 2000 00:00:59 GMT" },
        .{ .description = "the last second", .seconds = max_epoch_seconds, .date = "Fri, 31 Dec 9999 23:59:59 GMT" },
        .{ .description = "a clock before 1970", .seconds = -1, .date = "Thu, 01 Jan 1970 00:00:00 GMT" },
    }) |c| {
        errdefer std.debug.print("case: {s}\n", .{c.description});
        var buf: [http_date_len]u8 = undefined;
        try testing.expectEqualStrings(c.date, httpDate(utcFromEpoch(c.seconds), &buf));
    }

    // Any instant: the date's fields agree with std.time.epoch's.
    var prng: std.Random.DefaultPrng = .init(testing.random_seed);
    const random = prng.random();
    const months = [_][]const u8{ "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec" };
    for (0..1000) |_| {
        const secs = random.intRangeAtMost(i64, 0, max_epoch_seconds);
        var buf: [http_date_len]u8 = undefined;
        const date = httpDate(utcFromEpoch(secs), &buf);
        const es: std.time.epoch.EpochSeconds = .{ .secs = @intCast(secs) };
        const yd = es.getEpochDay().calculateYearDay();
        const md = yd.calculateMonthDay();
        const ds = es.getDaySeconds();
        var want: [64]u8 = undefined;
        const expected = try std.fmt.bufPrint(&want, "{d:0>2} {s} {d:0>4} {d:0>2}:{d:0>2}:{d:0>2} GMT", .{ md.day_index + 1, months[md.month.numeric() - 1], yd.year, ds.getHoursIntoDay(), ds.getMinutesIntoHour(), ds.getSecondsIntoMinute() });
        try testing.expectEqualStrings(expected, date[5..]);
    }
}

test "utcFromEpoch agrees with std.time.epoch and clamps a clock out of range" {
    const epoch = std.time.epoch;
    var prng: std.Random.DefaultPrng = .init(0x5eed);
    const random = prng.random();
    // Days around leap days and year ends, then times spread to max_year.
    const fixed = [_]i64{ 0, 68169599, 68169600, 951782399, 951782400, 951868800, 4107542399, 4107542400, 1782604800, max_epoch_seconds };
    for (0..2000 + fixed.len) |i| {
        const secs: i64 = if (i < fixed.len) fixed[i] else random.intRangeAtMost(i64, 0, max_epoch_seconds);
        const utc = utcFromEpoch(secs);
        const es: epoch.EpochSeconds = .{ .secs = @intCast(secs) };
        const yd = es.getEpochDay().calculateYearDay();
        const md = yd.calculateMonthDay();
        const ds = es.getDaySeconds();
        try testing.expectEqual(yd.year, utc.get(.year));
        try testing.expectEqual(cast(u16, md.month.numeric()), utc.get(.month));
        try testing.expectEqual(cast(u16, md.day_index) + 1, utc.get(.day));
        try testing.expectEqual(cast(u16, yd.day) + 1, utc.get(.year_day));
        try testing.expectEqual(cast(u16, ds.getHoursIntoDay()), utc.get(.hour));
        try testing.expectEqual(cast(u16, ds.getMinutesIntoHour()), utc.get(.minute));
    }
    // 2026-12-05 was a Saturday; 2000-02-29 a Tuesday.
    try testing.expectEqual(cast(u16, 6), utcFromEpoch(1796428800).get(.weekday));
    try testing.expectEqual(cast(u16, 2), utcFromEpoch(951782400).get(.weekday));
    try testing.expectEqual(cast(u16, 4), utcFromEpoch(0).get(.weekday));
    try testing.expectEqual(utcFromEpoch(0), utcFromEpoch(-86400));
    try testing.expectEqual(utcFromEpoch(max_epoch_seconds), utcFromEpoch(std.math.maxInt(i64)));
    try testing.expectEqual(cast(u16, max_year), utcFromEpoch(max_epoch_seconds).get(.year));
}

test "time tests hold a range within the field's values, on any hook" {
    var diag: Diagnostic = .{};
    for (std.enums.values(Hook)) |hook| {
        const ok = [_]Op{.{ .time_in = .{ .field = .hour, .lo = 0, .hi = 23 } }};
        try validate(.{ .hook = hook, .ops = &ok, .strings = &.{}, .parts = &.{} }, &diag);
    }
    const bad = [_]Op{
        .{ .time_in = .{ .field = .hour, .lo = 0, .hi = 24 } },
        .{ .time_in = .{ .field = .month, .lo = 0, .hi = 1 } },
        .{ .time_in = .{ .field = .weekday, .lo = 5, .hi = 1 } },
        .{ .time_in = .{ .field = .year, .lo = 1969, .hi = 2000 } },
        .{ .time_in = .{ .field = .year_day, .lo = 1, .hi = 367 } },
    };
    for (bad) |op| {
        try expectInvalid(error.InvalidTimeRange, .{ .hook = .remap, .ops = &.{op}, .strings = &.{}, .parts = &.{} }, 0);
    }
}

test "markRepeatedReads marks reads repeated before a change, in any case" {
    const strings = [_][]const u8{ "X-A", "x-a", "X-B", "1" };
    const parts = [_]Part{ .{ .header = .{ .target = .client_request, .name = 1 } }, .{ .url = .path }, .{ .literal = 3 } };
    const read_a: Op = .{ .cond = .{ .subject = .{ .header = .{ .target = .client_request, .name = 0 } }, .match = .{ .kind = .exists, .value = 0 } } };
    const read_path: Op = .{ .cond = .{ .subject = .{ .url = .path }, .match = .{ .kind = .exists, .value = 0 } } };
    const copy_a: Op = .{ .set_header = .{ .target = .client_request, .name = 2, .value = .{ .start = 0, .len = 1 } } };
    const write_a: Op = .{ .set_header = .{ .target = .client_request, .name = 1, .value = .{ .start = 2, .len = 1 } } };
    const write_a_from_path: Op = .{ .set_header = .{ .target = .client_request, .name = 1, .value = .{ .start = 1, .len = 1 } } };
    const bump_a: Op = .{ .set_header = .{ .target = .client_request, .name = 1, .value = .{ .start = 0, .len = 1 } } };
    const read_a_response: Op = .{ .cond = .{ .subject = .{ .header = .{ .target = .client_response, .name = 0 } }, .match = .{ .kind = .exists, .value = 0 } } };

    const none: CacheFlags = .{};
    const read: CacheFlags = .{ .read = true };
    const forget: CacheFlags = .{ .forget = true };
    const read_forget: CacheFlags = .{ .read = true, .forget = true };
    const Case = struct { description: []const u8, ops: []const Op, expected: []const CacheFlags };
    const cases = [_]Case{
        .{ .description = "a header read in a condition and a value, under two cases", .ops = &.{ read_a, copy_a }, .expected = &.{ read, read } },
        .{ .description = "a change between the reads", .ops = &.{ read_a, write_a, copy_a }, .expected = &.{} },
        .{ .description = "a change after the reads drops them", .ops = &.{ read_a, read_a, write_a }, .expected = &.{ read, read, forget } },
        .{ .description = "a change that reads the value it changes", .ops = &.{ read_a, bump_a }, .expected = &.{ read, read_forget } },
        .{ .description = "a change that reads a repeated value", .ops = &.{ read_path, write_a_from_path, read_path }, .expected = &.{ read, read, read } },
        .{ .description = "a change after another change, which a path may skip", .ops = &.{ read_a, read_a, write_a, write_a }, .expected = &.{ read, read, forget, forget } },
        .{ .description = "a change of a value nothing caches", .ops = &.{ read_path, read_path, write_a }, .expected = &.{ read, read, none } },
        .{ .description = "a plugin call between the reads", .ops = &.{ read_path, .{ .call_plugin = 0 }, read_path }, .expected = &.{} },
        .{ .description = "a plugin call after them", .ops = &.{ read_path, read_path, .{ .call_plugin = 0 } }, .expected = &.{ read, read, forget } },
        .{ .description = "the same name in another message", .ops = &.{ read_a, read_a_response }, .expected = &.{} },
        .{ .description = "a jump between the reads", .ops = &.{ read_a, .{ .jump_if_false = 2 }, read_a }, .expected = &.{ read, none, read } },
    };
    for (cases) |c| {
        errdefer std.debug.print("case: {s}\n", .{c.description});
        const flags = try markRepeatedReads(std.testing.allocator, .{ .hook = .remap, .ops = c.ops, .strings = &strings, .parts = &parts });
        defer std.testing.allocator.free(flags);
        try std.testing.expectEqualSlices(CacheFlags, c.expected, flags);
    }
}

test "NoCaseContext hashes names that differ only in case alike, past its chunk size" {
    const ctx: NoCaseContext = .{};
    const lower: [102]u8 = "x-".* ++ @as([100]u8, @splat('a'));
    var mixed = lower;
    mixed[0] = 'X';
    for (mixed[2..], 0..) |*ch, i| {
        if (i % 2 == 1) {
            ch.* = 'A';
        }
    }
    var other = lower;
    other[101] = 'b';
    try std.testing.expect(ctx.eql(&lower, &mixed));
    try std.testing.expectEqual(ctx.hash(&lower), ctx.hash(&mixed));
    try std.testing.expect(ctx.hash(&lower) != ctx.hash(&other));
}
