//! What a request asks for: the host and path its request line (or its
//! HTTP/2 pseudo-header fields) and Host field name, checked, so that
//! nothing a client sends can be read as another part of a URL. A remap
//! rule's `from` is matched against `Asked.url` and the rest of it put
//! after a parent's URL (`remap.join`): a target or host let through
//! here unchecked could name the parent.

const std = @import("std");

pub const Error = error{
    /// Not a target or Host a request may have: 400.
    BadTarget,
    /// For another scheme than the connection's: 421.
    Misdirected,
    OutOfMemory,
};

/// A target may have a "#", and a path is taken as written, whatever else
/// it may be read as (BURROW_TEST_ANY_READING): the control of the checks
/// of both.
pub var test_any_reading: bool = false;
/// Also by a token's claims (BURROW_TEST_ANY_READING=tokens).
pub var test_any_claimed: bool = false;

/// A host is taken as written, not in lower case (BURROW_TEST_HOST_CASE):
/// the control of that.
pub var test_host_case: bool = false;

pub const Asked = struct {
    /// `scheme://host[:port]/path?query`, the host in lower case, the port
    /// left out where it is the scheme's own. After the host, `*` for an
    /// `OPTIONS *`, which no rule matches.
    url: []const u8,
    /// The path and query (origin form), or `*`.
    target: []const u8,
    /// The host the target names, when it is in absolute form: it
    /// replaces the Host field (RFC 9112 §3.2.2). Null in origin form.
    host: ?[]const u8 = null,
};

/// The URL `target` asks for on a connection of `scheme` (http or
/// https), with `host` the Host field ("" for none). CONNECT's target,
/// an authority, is not for this.
pub fn resolve(arena: std.mem.Allocator, scheme: []const u8, method: []const u8, target: []const u8, host: []const u8) Error!Asked {
    // No form of a target has a fragment (RFC 9112 §3.2). Taken as part of
    // the path, it would be matched and not fetched: `/a.key#.ts`.
    for (target) |c| if (c <= 0x20 or c == 0x7f or (c == '#' and !test_any_reading)) return error.BadTarget;
    // The Host field is checked even where the target's host replaces it
    // (RFC 9112 §3.2: an invalid one is a 400, whatever the target).
    const host_authority = if (host.len == 0) "" else try authority(scheme, host);

    // Origin form (§3.2.1): a path from its slash on.
    if (std.mem.startsWith(u8, target, "/"))
        return .{ .url = try url(arena, scheme, host_authority, target), .target = target };
    // Asterisk form (§3.2.4), for OPTIONS only.
    if (std.mem.eql(u8, target, "*")) {
        if (!std.mem.eql(u8, method, "OPTIONS")) return error.BadTarget;
        return .{ .url = try url(arena, scheme, host_authority, target), .target = target };
    }
    // Absolute form (§3.2.2): "a server MUST accept the absolute-form in
    // requests", and goes by its host, not the Host field's.
    const sep = std.mem.indexOf(u8, target, "://") orelse return error.BadTarget;
    const named = target[0..sep];
    const http = std.ascii.eqlIgnoreCase(named, "http");
    if (!http and !std.ascii.eqlIgnoreCase(named, "https")) return error.BadTarget;
    // RFC 9110 §7.4: an https target is refused on a connection that is
    // not secured; and a rule for http is not reached over TLS.
    if (!std.ascii.eqlIgnoreCase(named, scheme)) return error.Misdirected;
    const rest = target[sep + 3 ..];
    const end = std.mem.indexOfAny(u8, rest, "/?#") orelse rest.len;
    const in_target = try authority(scheme, rest[0..end]);
    // An empty path is sent as "/" (RFC 9112 §3.2.1).
    const path = if (end < rest.len and rest[end] == '/') rest[end..] else try std.mem.concat(arena, u8, &.{ "/", rest[end..] });
    return .{ .url = try url(arena, scheme, in_target, path), .target = path, .host = rest[0..end] };
}

/// The host in lower case: `H.test` and `h.test` are one origin (RFC 9110
/// §4.2.3). The path stays as it is: its case may matter.
fn url(arena: std.mem.Allocator, scheme: []const u8, host: []const u8, target: []const u8) error{OutOfMemory}![]const u8 {
    const out = try std.mem.concat(arena, u8, &.{ scheme, "://", host, target });
    if (!test_host_case) for (out[scheme.len + 3 ..][0..host.len]) |*c| {
        c.* = std.ascii.toLower(c.*);
    };
    return out;
}

/// `text` as `host[:port]` (RFC 3986 §3.2.2, §3.2.3), without the port
/// where it is `scheme`'s own or empty (RFC 9110 §4.2.3: the same
/// origin). Userinfo is refused (§4.2.4).
pub fn authority(scheme: []const u8, text: []const u8) error{BadTarget}![]const u8 {
    var host_len = text.len;
    if (text.len != 0 and text[0] == '[') {
        // An IPv6 address, or a later IP version's.
        const close = std.mem.indexOfScalar(u8, text, ']') orelse return error.BadTarget;
        if (close < 3) return error.BadTarget;
        for (text[1..close]) |c| if (!std.ascii.isAlphanumeric(c) and c != ':' and c != '.') return error.BadTarget;
        host_len = close + 1;
        if (host_len < text.len and text[host_len] != ':') return error.BadTarget;
    } else {
        host_len = std.mem.indexOfScalar(u8, text, ':') orelse text.len;
        if (host_len == 0) return error.BadTarget;
        for (text[0..host_len]) |c| if (!nameChar(c)) return error.BadTarget;
    }
    if (host_len == text.len) return text;
    const port = text[host_len + 1 ..];
    if (port.len == 0) return text[0..host_len];
    // Digits only: parseInt would take a sign and underscores.
    for (port) |c| if (!std.ascii.isDigit(c)) return error.BadTarget;
    const n = std.fmt.parseInt(u16, port, 10) catch return error.BadTarget;
    const own: u16 = if (std.ascii.eqlIgnoreCase(scheme, "https")) 443 else 80;
    return if (n == own) text[0..host_len] else text;
}

/// A character of a registered name or an IPv4 address: RFC 3986's
/// unreserved and sub-delims, and the `%` of an encoded one.
fn nameChar(c: u8) bool {
    return std.ascii.isAlphanumeric(c) or std.mem.indexOfScalar(u8, "-._~%!$&'()*+,;=", c) != null;
}

/// An `http://` or `https://` URL with its authority checked and as
/// `url` and `authority` give it: what a rule's `from`, or a URL a rules
/// file asks for, is matched as.
pub fn normalize(arena: std.mem.Allocator, text: []const u8) Error![]const u8 {
    const sep = std.mem.indexOf(u8, text, "://") orelse return error.BadTarget;
    const scheme = text[0..sep];
    if (!std.mem.eql(u8, scheme, "http") and !std.mem.eql(u8, scheme, "https")) return error.BadTarget;
    const rest = text[sep + 3 ..];
    const end = std.mem.indexOfAny(u8, rest, "/?#") orelse rest.len;
    return url(arena, scheme, try authority(scheme, rest[0..end]), rest[end..]);
}

/// Whether a segment is "." or "..", percent-encoded or not, or with a
/// parameter after it (`..;x`): what some servers take as one.
pub fn hasDotSegment(path: []const u8) bool {
    var dots: usize = 0;
    // Whether all of the segment so far is dots; `params`, past its ";".
    var only = true;
    var params = false;
    var i: usize = 0;
    while (i < path.len) {
        var c = path[i];
        i += 1;
        if (c == '%' and i + 2 <= path.len) if (std.fmt.parseInt(u8, path[i .. i + 2], 16)) |b| {
            c = b;
            i += 2;
        } else |_| {};
        if (c == '/' or c == '\\') {
            if (only and dots != 0 and dots < 3) return true;
            dots = 0;
            only = true;
            params = false;
        } else if (c == ';') {
            params = true;
        } else if (!params) {
            if (c == '.') dots += 1 else only = false;
        }
    }
    return only and dots != 0 and dots < 3;
}

/// Whether a path has a slash some servers see and others don't: encoded,
/// or a backslash.
pub fn hidesSlash(path: []const u8) bool {
    if (std.mem.indexOfScalar(u8, path, '\\') != null) return true;
    var i: usize = 0;
    while (std.mem.indexOfScalarPos(u8, path, i, '%')) |at| : (i = at + 1) {
        const hex = path[at + 1 ..];
        if (2 <= hex.len and (std.ascii.eqlIgnoreCase(hex[0..2], "2f") or std.ascii.eqlIgnoreCase(hex[0..2], "5c"))) return true;
    }
    return false;
}

/// Whether `url`'s path is written in a way that servers read
/// differently: `reading` may then give another.
pub fn hasReadings(url_: []const u8) bool {
    const p = pathPart(url_);
    return std.mem.indexOfAny(u8, p, "%\\;") != null or std.mem.indexOf(u8, p, "//") != null or std.mem.indexOf(u8, p, "/.") != null;
}

/// The path of `url_`, "" for none.
pub fn pathPart(url_: []const u8) []const u8 {
    const sep = std.mem.indexOf(u8, url_, "://") orelse return "";
    const from = std.mem.indexOfAnyPos(u8, url_, sep + 3, "/?#") orelse return "";
    return url_[from .. std.mem.indexOfScalarPos(u8, url_, from, '?') orelse url_.len];
}

/// `url` with its path as the most liberal server reads it: decoded once,
/// a backslash a slash, segments without their parameters (`;x`), slashes
/// in a row one, and dot segments gone (RFC 3986 §5.2.4). To compare, not
/// to ask for.
pub fn reading(arena: std.mem.Allocator, url_: []const u8) error{OutOfMemory}![]const u8 {
    const path = pathPart(url_);
    if (path.len == 0 or path[0] != '/') return url_;
    const start = @intFromPtr(path.ptr) - @intFromPtr(url_.ptr);
    const plain = try arena.alloc(u8, path.len);
    var n: usize = 0;
    var i: usize = 0;
    while (i < path.len) : (n += 1) {
        plain[n] = path[i];
        i += 1;
        if (path[i - 1] == '%' and i + 2 <= path.len and std.ascii.isHex(path[i]) and std.ascii.isHex(path[i + 1])) {
            plain[n] = std.fmt.parseInt(u8, path[i..][0..2], 16) catch unreachable;
            i += 2;
        }
        if (plain[n] == '\\') plain[n] = '/';
    }
    var out: std.ArrayList(u8) = try .initCapacity(arena, url_.len);
    out.appendSliceAssumeCapacity(url_[0..start]);
    var it = std.mem.splitScalar(u8, plain[1..n], '/');
    while (it.next()) |whole| {
        const segment = whole[0 .. std.mem.indexOfScalar(u8, whole, ';') orelse whole.len];
        const dots = std.mem.eql(u8, segment, ".") or std.mem.eql(u8, segment, "..");
        if (segment.len == 2 and dots) out.items.len = @max(start, std.mem.lastIndexOfScalar(u8, out.items, '/') orelse start);
        // An empty last one, or a dot: what is named is a directory.
        if (dots or segment.len == 0) {
            if (it.peek() == null) out.appendAssumeCapacity('/');
            continue;
        }
        out.appendAssumeCapacity('/');
        out.appendSliceAssumeCapacity(segment);
    }
    out.appendSliceAssumeCapacity(url_[start + path.len ..]);
    return out.items;
}

const testing = std.testing;

test reading {
    var a: std.heap.ArenaAllocator = .init(testing.allocator);
    defer a.deinit();
    for ([_][2][]const u8{
        .{ "http://h", "http://h" },
        .{ "http://h?a=//b", "http://h?a=//b" },
        .{ "http://h/", "http://h/" },
        .{ "http://h/a/b?c=%61/../d", "http://h/a/b?c=%61/../d" },
        .{ "http://h//a", "http://h/a" },
        .{ "http://h/a//", "http://h/a/" },
        .{ "http://h/%61%2Fb%5cc", "http://h/a/b/c" },
        .{ "http://h/a\\b", "http://h/a/b" },
        .{ "http://h/./a/../b/.", "http://h/b/" },
        .{ "http://h/../../a", "http://h/a" },
        .{ "http://h/a/..", "http://h/" },
        .{ "http://h/x/%2e%2e;y/a", "http://h/a" },
        .{ "http://h/;/a;v=1/b", "http://h/a/b" },
        .{ "http://h/.well-known/...", "http://h/.well-known/..." },
        .{ "http://h/%2561%", "http://h/%61%" },
        .{ "http://h*", "http://h*" },
    }) |c| {
        try testing.expectEqualStrings(c[1], try reading(a.allocator(), c[0]));
        // One nothing is odd about reads as it is.
        if (!hasReadings(c[0])) try testing.expectEqualStrings(c[0], c[1]);
    }
}

test "origin form: the Host field's host, and the path" {
    var a: std.heap.ArenaAllocator = .init(testing.allocator);
    defer a.deinit();
    const cases = [_]struct { []const u8, []const u8, []const u8, []const u8 }{
        .{ "http", "h.test", "/a?b=c", "http://h.test/a?b=c" },
        .{ "http", "h.test:8080", "/", "http://h.test:8080/" },
        // The scheme's own port, and an empty one: the same origin.
        .{ "http", "h.test:80", "/", "http://h.test/" },
        .{ "http", "h.test:", "/", "http://h.test/" },
        .{ "https", "h.test:443", "/", "https://h.test/" },
        .{ "https", "h.test:80", "/", "https://h.test:80/" },
        .{ "http", "[::1]:80", "/", "http://[::1]/" },
        .{ "http", "[::1]:81", "/", "http://[::1]:81/" },
        .{ "http", "my_host", "//x/@y:z", "http://my_host//x/@y:z" },
        .{ "http", "", "/", "http:///" },
        // The host's case does not matter, the path's does.
        .{ "http", "WWW.H.Test:8080", "/A?B=C", "http://www.h.test:8080/A?B=C" },
        .{ "http", "[2001:DB8::A]", "/", "http://[2001:db8::a]/" },
    };
    for (cases) |c| {
        const got = try resolve(a.allocator(), c[0], "GET", c[2], c[1]);
        try testing.expectEqualStrings(c[3], got.url);
        try testing.expectEqualStrings(c[2], got.target);
        try testing.expectEqual(null, got.host);
    }
}

test "absolute form: the target's host, not the Host field's" {
    var a: std.heap.ArenaAllocator = .init(testing.allocator);
    defer a.deinit();
    const cases = [_]struct { []const u8, []const u8, []const u8, []const u8, []const u8 }{
        .{ "http", "http://h.test/a?b", "http://h.test/a?b", "/a?b", "h.test" },
        .{ "http", "HTTP://h.test:80", "http://h.test/", "/", "h.test:80" },
        .{ "http", "http://h.test?b=/c", "http://h.test/?b=/c", "/?b=/c", "h.test" },
        .{ "https", "https://h.test:444/a", "https://h.test:444/a", "/a", "h.test:444" },
        .{ "http", "http://H.Test/A", "http://h.test/A", "/A", "H.Test" },
    };
    for (cases) |c| {
        const got = try resolve(a.allocator(), c[0], "GET", c[1], "other.test");
        try testing.expectEqualStrings(c[2], got.url);
        try testing.expectEqualStrings(c[3], got.target);
        try testing.expectEqualStrings(c[4], got.host.?);
    }
    try testing.expectError(error.Misdirected, resolve(a.allocator(), "http", "GET", "https://h.test/", "h.test"));
    try testing.expectError(error.Misdirected, resolve(a.allocator(), "https", "GET", "http://h.test/", "h.test"));
}

test "a target or Host that could name another host is refused" {
    var a: std.heap.ArenaAllocator = .init(testing.allocator);
    defer a.deinit();
    for ([_][]const u8{
        "@evil.test/x",  ":y@evil.test/x", ".evil.test/x",     ":8080/x",            "",                  "x",
        "*",             "evil.test:443",  "http://u@h.test/", "http://u:p@h.test/", "http:///x",         "http://h.test:x/",
        "ftp://h.test/", "/a b",           "/a\r\nX: y",       "http://h.test\\@e/", "http://[::1/x",     "http://h.test:99999/",
        "/a#b",          "/a?b#c",         "http://h.test/#",  "http://h.test#a",    "http://h.test:+1/", "http://[::1]evil/x",
        "http://:80/",
    }) |t| {
        if (resolve(a.allocator(), "http", "GET", t, "h.test")) |got| {
            std.debug.print("target '{s}' taken as {s}\n", .{ t, got.url });
            return error.TestUnexpectedResult;
        } else |err| try testing.expectEqual(error.BadTarget, err);
    }
    for ([_][]const u8{ "h.test@evil.test", "h.test/x", "h.test?x", "h.test#x", "h.test\\x", "h test", "h.test:80:80", "h.test:-1", ":80", "[::1", "[]", "[::1]x", "h,test/", "h\x00" }) |h| {
        try testing.expectError(error.BadTarget, resolve(a.allocator(), "http", "GET", "/", h));
        // Also when the target brings its own host.
        try testing.expectError(error.BadTarget, resolve(a.allocator(), "http", "GET", "http://h.test/", h));
    }
    // Contrast: the same characters in a path are a path's.
    try testing.expectEqualStrings("http://h.test//@evil.test/x", (try resolve(a.allocator(), "http", "GET", "//@evil.test/x", "h.test")).url);
    try testing.expectEqualStrings("http://h.test*", (try resolve(a.allocator(), "http", "OPTIONS", "*", "h.test")).url);
}

test normalize {
    var a: std.heap.ArenaAllocator = .init(testing.allocator);
    defer a.deinit();
    try testing.expectEqualStrings("http://h", try normalize(a.allocator(), "http://h:80"));
    try testing.expectEqualStrings("https://h/a", try normalize(a.allocator(), "https://h:443/a"));
    try testing.expectEqualStrings("http://h:443/", try normalize(a.allocator(), "http://h:443/"));
    try testing.expectEqualStrings("http://h.test/A?B", try normalize(a.allocator(), "http://H.Test:80/A?B"));
    for ([_][]const u8{ "h", "http://", "http:///x", "ftp://h", "http://u@h/", "http://h:x" }) |t|
        try testing.expectError(error.BadTarget, normalize(a.allocator(), t));
}
