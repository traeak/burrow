//! Signed URLs: a port of Apache Traffic Server's url_sig plugin
//! (plugins/experimental/url_sig, Apache License 2.0). A portal that
//! shares secret keys with burrow signs the URLs it hands out, until when
//! and, if it likes, for which client; a rule with `url_sig` answers no
//! others. URLs signed for the plugin (its sign.pl) are good here.
//!
//! The signature's parameters, in the order signed, the last of them S:
//!   C  the client's address (optional)
//!   E  when it expires, in seconds since 1970
//!   A  1: HMAC-SHA1, 2: HMAC-MD5
//!   K  the key's number
//!   P  which parts are signed, a 0 or 1 each: the host, then each path
//!      segment, the last one standing for the rest
//!   S  the HMAC, in hex
//! They end the query (`?app=1&E=..&A=1&K=0&P=1&S=..`), or come in the
//! path, base64url-encoded with semicolons between them
//! (`;E=..;A=1;K=0;P=1;S=..`): in a segment of their own, the last but
//! one, or after `;ANCHOR=` at the end of any (`sig_anchor`). Signed
//! are the parts P takes, joined by slashes, and then the parameters up to
//! "S=", what the query has before them included. What follows the
//! parameters in the path is not signed (a playlist's segments).
//!
//! `sign` makes such URLs, for `burrow -sign-url`.
//!
//! Where this differs from the plugin (docs/url-sig.md): parameters are
//! found by their whole names, not wherever "E=" or "S=" turns up; a path
//! with dot segments is refused, as it could leave the part signed; and
//! the URL signed is the client's unless `url_type` says otherwise.

const std = @import("std");
const cast = @import("cast").cast;
const config = @import("../../config.zig");
const remap = @import("../../remap.zig");
const target = @import("../../target.zig");
const regex = @import("rules").regex;
pub const commands = @import("sign.zig");

/// A rule's `url_sig` file, ZON or JSON.
pub const File = struct {
    /// The keys by number, from 0; "" for a number not used.
    keys: []const []const u8 = &.{},
    /// Where a request refused is sent (302); "": it gets a 403.
    error_url: []const u8 = "",
    sig_anchor: []const u8 = "",
    /// URLs (to their "?") it matches need no signature.
    excl_regex: []const u8 = "",
    url_type: UrlType = .pristine,
    /// For tests: expired signatures are good.
    ignore_expiry: bool = false,
};

/// Which URL was signed: the client's, or that of the rule's first parent.
pub const UrlType = enum { pristine, remap };

/// As the plugin: K is at most 15, a key at most 255 bytes.
const max_keys = 16;
const max_key_len = 255;

/// Why a request is refused; its name is logged.
pub const Reason = enum {
    url_sig_missing,
    url_sig_malformed,
    url_sig_expired,
    url_sig_client,
    url_sig_key,
    url_sig_mismatch,
    url_sig_path,
};

pub const Result = union(enum) {
    /// Good: the URL without its signature.
    pass: []const u8,
    deny: Reason,
};

pub const UrlSig = struct {
    file: File,
    excl: ?regex.Regex = null,

    /// Reads and checks the file at `path`; `why` is the reason it cannot.
    /// `deinit` it.
    pub fn load(arena: std.mem.Allocator, io: std.Io, path: []const u8, why: *[]const u8) error{ InvalidRules, OutOfMemory }!UrlSig {
        const bytes = std.Io.Dir.cwd().readFileAlloc(io, path, arena, .limited(1 << 20)) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => return fail(arena, why, "{s}", .{@errorName(err)}),
        };
        return parse(arena, config.formatOf(path), bytes, why);
    }

    pub fn parse(arena: std.mem.Allocator, format: config.Format, bytes: []const u8, why: *[]const u8) error{ InvalidRules, OutOfMemory }!UrlSig {
        var d: config.Diagnostic = .{};
        const f = config.parseAs(File, format, arena, bytes, &d) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            // The message could quote the file, which holds secrets: only
            // where.
            else => return fail(arena, why, "{d}:{d}: not a url_sig file: keys, error_url, sig_anchor, excl_regex, url_type and ignore_expiry are its fields", .{ d.line, d.column }),
        };
        var any = false;
        if (max_keys < f.keys.len) return fail(arena, why, "at most {d} keys", .{max_keys});
        for (f.keys, 0..) |k, i| {
            if (k.len != 0) any = true;
            if (max_key_len < k.len) return fail(arena, why, "key {d} is longer than {d} bytes", .{ i, max_key_len });
        }
        if (!any) return fail(arena, why, "no keys", .{});
        if (f.error_url.len != 0) {
            if (!std.mem.startsWith(u8, f.error_url, "http://") and !std.mem.startsWith(u8, f.error_url, "https://"))
                return fail(arena, why, "error_url must be an http:// or https:// URL, or left out for a 403", .{});
            for (f.error_url) |c| if (c <= 0x20 or 0x7f <= c) return fail(arena, why, "error_url has a character a URL may not", .{});
        }
        if (std.mem.indexOfAny(u8, f.sig_anchor, "/;=?#%") != null) return fail(arena, why, "sig_anchor may not have any of / ; = ? # %", .{});
        var out: UrlSig = .{ .file = f };
        if (f.excl_regex.len != 0) {
            var err: regex.CompileError = .{ .offset = 0 };
            out.excl = regex.compile(f.excl_regex, false, &err) catch |e| return switch (e) {
                error.InvalidPattern => fail(arena, why, "excl_regex, at byte {d}: {s}", .{ err.offset, err.text() }),
                error.TooManyGroups => fail(arena, why, "excl_regex: more than {d} groups", .{regex.max_groups}),
                error.NoJit => fail(arena, why, "excl_regex: PCRE2 cannot compile it", .{}),
            };
        }
        return out;
    }

    pub fn deinit(u: *const UrlSig) void {
        if (u.excl) |re| re.deinit();
    }

    /// Whether `url` (`scheme://host/path?query`, as the client asked) may
    /// be answered to the client at `ip`. `mapped` is the parent's URL for
    /// it, for `url_type = .remap`. `now`: seconds since 1970.
    pub fn check(u: *const UrlSig, arena: std.mem.Allocator, url: []const u8, mapped: []const u8, ip: remap.Ip, now: i64) error{OutOfMemory}!Result {
        const own = try Split.of(arena, url, u.file.sig_anchor);
        const signed_url = switch (u.file.url_type) {
            .pristine => url,
            .remap => mapped,
        };
        // One with dot segments may be for elsewhere than it looks.
        if (u.excl) |re| if (!hasDotSegment(pathOf(url))) {
            const end = std.mem.indexOfAny(u8, signed_url, "?#") orelse signed_url.len;
            // One that cannot be matched (over 4 KiB) is not excluded.
            if ((regex.match(re, signed_url[0..end]) catch null) != null)
                // As it is: cutting out a signature no one has checked
                // would serve another URL than the one matched.
                return .{ .pass = url };
        };
        const clean = (own orelse return .{ .deny = .url_sig_missing }).clean;
        const s = switch (u.file.url_type) {
            .pristine => own.?,
            .remap => try Split.of(arena, mapped, u.file.sig_anchor) orelse return .{ .deny = .url_sig_missing },
        };
        const p = s.params;
        if (p.c) |c| {
            const want = remap.Ip.parse(c) catch return .{ .deny = .url_sig_malformed };
            if (!std.mem.eql(u8, &want.bytes, &ip.bytes)) return .{ .deny = .url_sig_client };
        }
        if (!u.file.ignore_expiry) {
            const e = number(p.e orelse return .{ .deny = .url_sig_malformed }) orelse return .{ .deny = .url_sig_malformed };
            if (e < now) return .{ .deny = .url_sig_expired };
        }
        const k = number(p.k) orelse return .{ .deny = .url_sig_malformed };
        if (u.file.keys.len <= k) return .{ .deny = .url_sig_key };
        const key = u.file.keys[cast(usize, k)];
        // An unused number: an empty key is one anybody has.
        if (key.len == 0) return .{ .deny = .url_sig_key };
        if (p.p.len == 0) return .{ .deny = .url_sig_malformed };
        for (p.p) |b| if (b != '0' and b != '1') return .{ .deny = .url_sig_malformed };

        const text = try signedText(arena, s, p.p);
        const good = if (std.mem.eql(u8, p.a, "1"))
            verify(std.crypto.auth.hmac.HmacSha1, text, key, p.s)
        else if (std.mem.eql(u8, p.a, "2"))
            verify(std.crypto.auth.hmac.HmacMd5, text, key, p.s)
        else
            return .{ .deny = .url_sig_malformed };
        if (!good) return .{ .deny = .url_sig_mismatch };
        // Only part of the path may be signed: `/free/../paid` starts with
        // `/free`, and a parent may take it for `/paid`.
        if (hasDotSegment(pathOf(clean))) return .{ .deny = .url_sig_path };
        return .{ .pass = clean };
    }
};

fn fail(arena: std.mem.Allocator, why: *[]const u8, comptime fmt: []const u8, args: anytype) error{ InvalidRules, OutOfMemory } {
    why.* = try std.fmt.allocPrint(arena, fmt, args);
    return error.InvalidRules;
}

/// What `sign` puts in a URL.
pub const SignOptions = struct {
    key: u8,
    /// Seconds since 1970.
    expires: i64,
    algorithm: enum { sha1, md5 } = .sha1,
    parts: []const u8 = "1",
    client: ?[]const u8 = null,
    /// In the path, not the query: after the file's `sig_anchor`, or with
    /// none in a segment of their own.
    in_path: bool = false,
};

/// `url` signed, with a key of `u`'s file. What it gives passes `check`;
/// null, and why, where none would.
pub fn sign(u: *const UrlSig, arena: std.mem.Allocator, url: []const u8, o: SignOptions, why: *[]const u8) error{OutOfMemory}!?[]const u8 {
    const refuse = struct {
        fn f(w: *[]const u8, text: []const u8) ?[]const u8 {
            w.* = text;
            return null;
        }
    }.f;
    // As burrow takes it: without the scheme's own port.
    const whole = target.normalize(arena, url) catch |err| return switch (err) {
        error.OutOfMemory => error.OutOfMemory,
        else => refuse(why, "not an http:// or https:// URL"),
    };
    for (whole) |c| if (c <= 0x20 or 0x7f <= c or c == '#') return refuse(why, "the URL has a space, a # or another character a request may not");
    if (u.file.keys.len <= o.key or u.file.keys[o.key].len == 0) return refuse(why, "the file has no key of that number");
    const key = u.file.keys[o.key];
    const sep: u8 = if (o.in_path) ';' else '&';
    const q = std.mem.indexOfScalar(u8, whole, '?') orelse whole.len;
    const host = std.mem.indexOf(u8, whole, "://").? + 3;

    var tail: std.ArrayList(u8) = .empty;
    if (o.in_path) {
        try tail.append(arena, ';');
    } else if (q < whole.len) {
        try tail.appendSlice(arena, whole[q..]);
        if (q + 1 < whole.len) try tail.append(arena, '&');
    } else try tail.append(arena, '?');
    if (o.client) |c| try tail.print(arena, "C={s}{c}", .{ c, sep });
    try tail.print(arena, "E={d}{c}A={d}{c}K={d}{c}P={s}{c}S=", .{ o.expires, sep, @as(u8, if (o.algorithm == .sha1) 1 else 2), sep, o.key, sep, o.parts, sep });

    for (o.parts) |b| if (b != '0' and b != '1') return refuse(why, "parts are 0s and 1s");
    if (o.parts.len == 0) return refuse(why, "parts are 0s and 1s");
    // In the path: before its last segment.
    const cut = if (o.in_path) std.mem.lastIndexOfScalar(u8, whole[0..q], '/').? else q;
    if (o.in_path and cut < host) return refuse(why, "the URL has no path");
    const text = try signedText(arena, .{ .params = undefined, .parts = whole[host..cut], .tail = tail.items, .clean = undefined }, o.parts);
    switch (o.algorithm) {
        .sha1 => try appendMac(std.crypto.auth.hmac.HmacSha1, arena, &tail, text, key),
        .md5 => try appendMac(std.crypto.auth.hmac.HmacMd5, arena, &tail, text, key),
    }
    const out = if (o.in_path) blk: {
        const e = std.base64.url_safe_no_pad.Encoder;
        const code = e.encode(try arena.alloc(u8, e.calcSize(tail.items.len)), tail.items);
        const anchor = u.file.sig_anchor;
        break :blk try std.mem.concat(arena, u8, &.{
            whole[0..cut],
            if (anchor.len != 0) ";" else "/",
            anchor,
            if (anchor.len != 0) "=" else "",
            code,
            whole[cut..],
        });
    } else try std.mem.concat(arena, u8, &.{ whole[0..q], tail.items });

    // As burrow would: an application parameter named as one of the
    // signature's, right before them, would be taken for it.
    var as_client = u.*;
    as_client.excl = null;
    as_client.file.url_type = .pristine;
    const ip = remap.Ip.parse(o.client orelse "127.0.0.1") catch return refuse(why, "the client is not an IP address");
    switch (try as_client.check(arena, out, out, ip, o.expires)) {
        .pass => |clean| if (std.mem.eql(u8, clean, if (q + 1 == whole.len) whole[0..q] else whole)) return out,
        .deny => |r| if (r == .url_sig_path) return refuse(why, "the path has a . or .. segment: burrow refuses those"),
    }
    return refuse(why, "burrow would not take it as signed: does the URL have parameters named as the signature's (C, E, A, K, P or S), or its anchor?");
}

fn appendMac(comptime Hmac: type, arena: std.mem.Allocator, out: *std.ArrayList(u8), text: []const u8, key: []const u8) error{OutOfMemory}!void {
    var mac: [Hmac.mac_length]u8 = undefined;
    Hmac.create(&mac, text, key);
    try out.print(arena, "{x}", .{&mac});
}

/// Digits only (parseInt would take a sign and underscores).
fn number(text: []const u8) ?i64 {
    if (text.len == 0) return null;
    for (text) |c| if (!std.ascii.isDigit(c)) return null;
    return std.fmt.parseInt(i64, text, 10) catch null;
}

fn verify(comptime Hmac: type, text: []const u8, key: []const u8, hex: []const u8) bool {
    if (hex.len != 2 * Hmac.mac_length) return false;
    var got: [Hmac.mac_length]u8 = undefined;
    _ = std.fmt.hexToBytes(&got, hex) catch return false;
    var want: [Hmac.mac_length]u8 = undefined;
    Hmac.create(&want, text, key);
    return std.crypto.timing_safe.eql([Hmac.mac_length]u8, got, want);
}

const Params = struct {
    c: ?[]const u8 = null,
    e: ?[]const u8 = null,
    a: []const u8,
    k: []const u8,
    p: []const u8,
    s: []const u8,
    /// Where they begin in the text they were found in, and where the
    /// value of S does.
    start: usize,
    sig: usize,

    /// The signature's parameters in `text`, separated by `sep`: the first
    /// S, and those just before it (each once, A, K and P among them).
    /// Others before them are the application's.
    fn find(text: []const u8, sep: u8) ?Params {
        var at: usize = 0;
        while (at <= text.len) {
            const end = std.mem.indexOfScalarPos(u8, text, at, sep) orelse text.len;
            if (std.mem.startsWith(u8, text[at..end], "S=")) if (before(text, at, end, sep)) |p| return p;
            at = end + 1;
        }
        return null;
    }

    fn before(text: []const u8, s_at: usize, s_end: usize, sep: u8) ?Params {
        const names = "CEAKP";
        var found: [names.len]?[]const u8 = @splat(null);
        var start = s_at;
        while (start != 0) {
            const end = start - 1; // the separator
            const at = if (std.mem.lastIndexOfScalar(u8, text[0..end], sep)) |i| i + 1 else 0;
            const one = text[at..end];
            if (one.len < 2 or one[1] != '=') break;
            const i = std.mem.indexOfScalar(u8, names, one[0]) orelse break;
            if (found[i] != null) break;
            found[i] = one[2..];
            start = at;
        }
        return .{
            .c = found[0],
            .e = found[1],
            .a = found[2] orelse return null,
            .k = found[3] orelse return null,
            .p = found[4] orelse return null,
            .s = text[s_at + 2 .. s_end],
            .start = start,
            .sig = s_at + 2,
        };
    }
};

/// A URL taken apart at its signature.
const Split = struct {
    params: Params,
    /// What P chooses from: the host and the path's segments, up to the
    /// signature.
    parts: []const u8,
    /// Signed as it is, after them: `?` or `;`, and up to "S=".
    tail: []const u8,
    /// The URL without its signature (and without what came after one in
    /// the query, which is not signed).
    clean: []const u8,

    /// Null: no signature in `url`.
    fn of(arena: std.mem.Allocator, url: []const u8, anchor: []const u8) error{OutOfMemory}!?Split {
        const host = (std.mem.indexOf(u8, url, "://") orelse return null) + 3;
        const q = std.mem.indexOfScalar(u8, url, '?') orelse url.len;
        if (q < url.len) if (Params.find(url[q + 1 ..], '&')) |p| return .{
            .params = p,
            .parts = url[host..q],
            .tail = url[q .. q + 1 + p.sig],
            // The separator, or the "?", before them goes too.
            .clean = url[0 .. q + p.start],
        };
        const at = place(url[0..q], host, anchor) orelse return null;
        const text = try decode(arena, url[at.code..at.end]) orelse return null;
        if (text.len == 0 or text[0] != ';') return null;
        const p = Params.find(text[1..], ';') orelse return null;
        if (p.start != 0) return null;
        return .{
            .params = p,
            .parts = url[host..at.cut],
            .tail = text[0 .. 1 + p.sig],
            .clean = try std.mem.concat(arena, u8, &.{ url[0..at.cut], url[at.end..] }),
        };
    }

    const Place = struct {
        /// Where what is cut out begins: the `;` before the anchor, or the
        /// slash before the segment.
        cut: usize,
        /// The encoded parameters.
        code: usize,
        end: usize,
    };

    /// Where the path of `url` (no query) may have its parameters.
    fn place(url: []const u8, host: usize, anchor: []const u8) ?Place {
        const path = std.mem.indexOfScalarPos(u8, url, host, '/') orelse return null;
        if (anchor.len != 0) {
            var i = path;
            while (std.mem.indexOfScalarPos(u8, url, i, ';')) |semi| : (i = semi + 1) {
                const rest = url[semi + 1 ..];
                if (anchor.len < rest.len and rest[anchor.len] == '=' and std.ascii.eqlIgnoreCase(rest[0..anchor.len], anchor)) {
                    const code = semi + 1 + anchor.len + 1;
                    return .{ .cut = semi, .code = code, .end = std.mem.indexOfScalarPos(u8, url, code, '/') orelse url.len };
                }
            }
        }
        const last = std.mem.lastIndexOfScalar(u8, url, '/').?;
        if (last <= path) return null;
        const slash = std.mem.lastIndexOfScalar(u8, url[0..last], '/').?;
        return .{ .cut = slash, .code = slash + 1, .end = last };
    }
};

/// Base64, in either alphabet, padded or not; null if it is not.
fn decode(arena: std.mem.Allocator, code: []const u8) error{OutOfMemory}!?[]const u8 {
    const text = try arena.dupe(u8, std.mem.trimEnd(u8, code, "="));
    for (text) |*c| c.* = switch (c.*) {
        '+' => '-',
        '/' => '_',
        else => c.*,
    };
    const d = std.base64.url_safe_no_pad.Decoder;
    const out = try arena.alloc(u8, d.calcSizeForSlice(text) catch return null);
    d.decode(out, text) catch return null;
    return out;
}

/// The parts `bits` takes, a slash between them, and the tail. Empty
/// segments are not counted, nor signed: the plugin's strtok skips them
/// (its sign.pl does not, so what that signs with one is refused, there
/// and here).
fn signedText(arena: std.mem.Allocator, s: Split, bits: []const u8) error{OutOfMemory}![]const u8 {
    var out: std.ArrayList(u8) = .empty;
    var it = std.mem.tokenizeScalar(u8, s.parts, '/');
    var i: usize = 0;
    while (it.next()) |part| : (i = @min(i + 1, bits.len - 1)) {
        if (bits[i] == '0') continue;
        if (out.items.len != 0) try out.append(arena, '/');
        try out.appendSlice(arena, part);
    }
    try out.appendSlice(arena, s.tail);
    return out.items;
}

/// The path of a URL, without its query.
fn pathOf(url: []const u8) []const u8 {
    const host = if (std.mem.indexOf(u8, url, "://")) |i| i + 3 else 0;
    const q = std.mem.indexOfScalar(u8, url, '?') orelse url.len;
    const slash = std.mem.indexOfScalar(u8, url[host..q], '/') orelse return "";
    return url[host + slash .. q];
}

/// Whether a segment is "." or "..", percent-encoded or not, or with a
/// parameter after it (`..;x`): what some servers take as one.
fn hasDotSegment(path: []const u8) bool {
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

const testing = std.testing;

/// The keys of the plugin's documentation (key0 and key1 left out).
const doc_keys =
    \\.{ .keys = .{ "", "", "YicZbmr6KlxfxPTJ3p9vYhARdPQ9WJYZ", "DTV4Tcn046eM9BzJMeYrYpm3kbqOtBs7" }
;

fn testSig(a: std.mem.Allocator, comptime more: []const u8) !UrlSig {
    var why: []const u8 = "";
    return UrlSig.parse(a, .zon, doc_keys ++ more ++ " }", &why);
}

fn expectPass(u: UrlSig, a: std.mem.Allocator, want: []const u8, url: []const u8, now: i64) !void {
    switch (try u.check(a, url, url, try .parse("1.2.3.4"), now)) {
        .pass => |got| try testing.expectEqualStrings(want, got),
        .deny => |why| {
            std.debug.print("{s}: {t}\n", .{ url, why });
            return error.TestUnexpectedResult;
        },
    }
}

fn expectDeny(u: UrlSig, a: std.mem.Allocator, want: Reason, url: []const u8, ip: []const u8, now: i64) !void {
    const got = try u.check(a, url, url, try .parse(ip), now);
    if (got == .pass) std.debug.print("{s}: passed\n", .{url});
    try testing.expectEqual(want, got.deny);
}

test "the example in the plugin's documentation" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const u = try testSig(a, "");
    const url = "https://foo.com/downloads/expensive-app.exe?C=1.2.3.4&E=1453846938&A=1&K=2&P=1&S=8c5cfa440458233452ee9b5b570063a0e71827f2";
    try expectPass(u, a, "https://foo.com/downloads/expensive-app.exe", url, 1453846938);
    // Controls: the same a second later, for another client, for another
    // URL, with another key, and with a digit changed.
    try expectDeny(u, a, .url_sig_expired, url, "1.2.3.4", 1453846939);
    try expectDeny(u, a, .url_sig_client, url, "1.2.3.5", 0);
    try expectDeny(u, a, .url_sig_mismatch, "https://foo.com/downloads/other.exe" ++ url["https://foo.com/downloads/expensive-app.exe".len..], "1.2.3.4", 0);
    const with = struct {
        fn f(b: std.mem.Allocator, from: []const u8, to: []const u8) ![]const u8 {
            return std.mem.replaceOwned(u8, b, url, from, to);
        }
    }.f;
    try expectDeny(u, a, .url_sig_mismatch, try with(a, "K=2", "K=3"), "1.2.3.4", 0);
    try expectDeny(u, a, .url_sig_mismatch, try with(a, "E=1453846938", "E=1453846939"), "1.2.3.4", 0);
    try expectDeny(u, a, .url_sig_mismatch, url[0 .. url.len - 1] ++ "3", "1.2.3.4", 0);
    // A key not set is none, not an empty one; nor is one past the last.
    try expectDeny(u, a, .url_sig_key, try with(a, "K=2", "K=0"), "1.2.3.4", 0);
    try expectDeny(u, a, .url_sig_key, try with(a, "K=2", "K=15"), "1.2.3.4", 0);
    try expectDeny(u, a, .url_sig_malformed, try with(a, "E=1453846938", "E=-1"), "1.2.3.4", 0);
    try expectDeny(u, a, .url_sig_malformed, try with(a, "A=1", "A=3"), "1.2.3.4", 0);
    try expectDeny(u, a, .url_sig_malformed, try with(a, "P=1", "P=12"), "1.2.3.4", 0);
    try expectDeny(u, a, .url_sig_malformed, try with(a, "E=1453846938&", ""), "1.2.3.4", 0);
    try expectDeny(u, a, .url_sig_missing, "https://foo.com/downloads/expensive-app.exe", "1.2.3.4", 0);
}

test "URLs the plugin's sign.pl made" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const plain = try testSig(a, "");
    const anchored = try testSig(a, ", .sig_anchor = \"urlsig\"");
    const now = 2797656223;
    // Each with the URL its signature leaves.
    const good = [_][2][]const u8{
        .{ "http://h.test/vod/a/b.m3u8?appid=2&SIZE=1&t=1", "http://h.test/vod/a/b.m3u8?appid=2&SIZE=1&t=1&E=2797656223&A=1&K=3&P=1&S=237fee385df62432b47359ec9f9d1b4ff72d6e3c" },
        .{ "http://h.test/vod/a/b.m3u8", "http://h.test/vod/a/b.m3u8?E=2797656223&A=2&K=3&P=1&S=c159e1535bc1c694b340a85516e13e2a" },
        .{ "http://h.test/free/a/b/c.ts", "http://h.test/free/a/b/c.ts?E=2797656223&A=1&K=3&P=0110&S=b5c46c2c300671073068ef7a6b878c4f10e7b87f" },
        .{ "http://h.test/free/a/c.ts", "http://h.test/free/a/c.ts?E=2797656223&A=1&K=3&P=01&S=030dc8196c0e3faed11be1ec3d6dd9ae60b9ab11" },
        .{ "http://h.test/vod/t/prog_index.m3u8", "http://h.test/vod/t/O0U9Mjc5NzY1NjIyMztBPTE7Sz0zO1A9MTtTPThkNmFmZmRjZjFmNGQ3NTlmYjM0MzFhYTgzZjVhNmFhODk1ZDA3ZDk/prog_index.m3u8" },
    };
    for (good) |g| {
        try expectPass(plain, a, g[0], g[1], now);
        try expectDeny(plain, a, .url_sig_expired, g[1], "1.2.3.4", now + 1);
    }
    const in_anchor = "http://h.test/vod/t;urlsig=O0U9Mjc5NzY1NjIyMztBPTE7Sz0zO1A9MTtTPThkNmFmZmRjZjFmNGQ3NTlmYjM0MzFhYTgzZjVhNmFhODk1ZDA3ZDk/prog_index.m3u8?appid=2&t=1";
    try expectPass(anchored, a, "http://h.test/vod/t/prog_index.m3u8?appid=2&t=1", in_anchor, now);
    // Control: the anchor is the file's.
    try expectDeny(plain, a, .url_sig_missing, in_anchor, "1.2.3.4", now);

    const v6 = "http://h.test/a?C=2001:db8::1&E=2797656223&A=1&K=3&P=1&S=c5d845a5f1cdc8013d72879bc90710a1f92df804";
    try testing.expect(try plain.check(a, v6, v6, try .parse("2001:db8::1"), now) == .pass);
    try expectDeny(plain, a, .url_sig_client, v6, "2001:db8::2", now);

    // P=0110: the host and the third segment on are not signed, the first
    // two are.
    const parts = good[2][1];
    const swap = struct {
        fn f(b: std.mem.Allocator, from: []const u8, to: []const u8) ![]const u8 {
            return std.mem.replaceOwned(u8, b, parts, from, to);
        }
    }.f;
    try expectPass(plain, a, "http://x.test/free/a/b/d.ts", try swap(a, "h.test/free/a/b/c.ts", "x.test/free/a/b/d.ts"), now);
    try expectDeny(plain, a, .url_sig_mismatch, try swap(a, "/free/a/", "/paid/a/"), "1.2.3.4", now);
    // Dot segments after the signed part lead out of it.
    for ([_][]const u8{ "..", "%2e%2E", ".%2e", "..;x", ".", "x%2f..", "..%5c" }) |dots|
        try expectDeny(plain, a, .url_sig_path, try swap(a, "/b/", try std.fmt.allocPrint(a, "/{s}/", .{dots})), "1.2.3.4", now);
    try expectPass(plain, a, "http://h.test/free/a/..b/c.ts", try swap(a, "/b/", "/..b/"), now);

    // sign.pl signs an empty segment, which the plugin skips: refused, as
    // there. Signed without it, it is good.
    try expectDeny(plain, a, .url_sig_mismatch, "http://h.test/a//b/c?E=2797656223&A=1&K=3&P=1&S=b1297f95b897f50342c2dfe8525301519c57c912", "1.2.3.4", now);
    try expectPass(plain, a, "http://h.test/a//b/c", "http://h.test/a//b/c?E=2797656223&A=1&K=3&P=1&S=043b46af17138d298ed8ae5dbe2986b7caa3fdab", now);
}

test "sign makes what sign.pl makes" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const plain = try testSig(a, "");
    const anchored = try testSig(a, ", .sig_anchor = \"urlsig\"");
    const E = 2797656223;
    var why: []const u8 = "";
    const cases = [_]struct { UrlSig, []const u8, []const u8, SignOptions }{
        .{ plain, "http://h.test/vod/a/b.m3u8?appid=2&SIZE=1&t=1&E=2797656223&A=1&K=3&P=1&S=237fee385df62432b47359ec9f9d1b4ff72d6e3c", "http://h.test/vod/a/b.m3u8?appid=2&SIZE=1&t=1", .{ .key = 3, .expires = E } },
        .{ plain, "http://h.test/vod/a/b.m3u8?E=2797656223&A=2&K=3&P=1&S=c159e1535bc1c694b340a85516e13e2a", "http://h.test:80/vod/a/b.m3u8", .{ .key = 3, .expires = E, .algorithm = .md5 } },
        .{ plain, "http://h.test/free/a/b/c.ts?E=2797656223&A=1&K=3&P=0110&S=b5c46c2c300671073068ef7a6b878c4f10e7b87f", "http://h.test/free/a/b/c.ts", .{ .key = 3, .expires = E, .parts = "0110" } },
        .{ plain, "http://h.test/a?C=2001:db8::1&E=2797656223&A=1&K=3&P=1&S=c5d845a5f1cdc8013d72879bc90710a1f92df804", "http://h.test/a", .{ .key = 3, .expires = E, .client = "2001:db8::1" } },
        .{ plain, "http://h.test/vod/t/O0U9Mjc5NzY1NjIyMztBPTE7Sz0zO1A9MTtTPThkNmFmZmRjZjFmNGQ3NTlmYjM0MzFhYTgzZjVhNmFhODk1ZDA3ZDk/prog_index.m3u8", "http://h.test/vod/t/prog_index.m3u8", .{ .key = 3, .expires = E, .in_path = true } },
        .{ anchored, "http://h.test/vod/t;urlsig=O0U9Mjc5NzY1NjIyMztBPTE7Sz0zO1A9MTtTPThkNmFmZmRjZjFmNGQ3NTlmYjM0MzFhYTgzZjVhNmFhODk1ZDA3ZDk/prog_index.m3u8?appid=2&t=1", "http://h.test/vod/t/prog_index.m3u8?appid=2&t=1", .{ .key = 3, .expires = E, .in_path = true } },
    };
    for (cases) |c| try testing.expectEqualStrings(c[1], (try sign(&c[0], a, c[2], c[3], &why)) orelse why);

    // What burrow would refuse is not made, and why is said.
    const bad = [_]struct { []const u8, SignOptions }{
        .{ "ftp://h.test/a", .{ .key = 3, .expires = E } },
        .{ "http://h.test/a b", .{ .key = 3, .expires = E } },
        .{ "http://h.test/a/../b", .{ .key = 3, .expires = E } },
        .{ "http://h.test/a", .{ .key = 0, .expires = E } },
        .{ "http://h.test/a", .{ .key = 9, .expires = E } },
        .{ "http://h.test/a", .{ .key = 3, .expires = E, .parts = "12" } },
        .{ "http://h.test/a", .{ .key = 3, .expires = E, .parts = "" } },
        .{ "http://h.test/a", .{ .key = 3, .expires = E, .client = "me" } },
        .{ "http://h.test", .{ .key = 3, .expires = E, .in_path = true } },
        .{ "http://h.test/a?C=us", .{ .key = 3, .expires = E } },
    };
    for (bad) |c| {
        why = "";
        try testing.expectEqual(null, try sign(&plain, a, c[0], c[1], &why));
        try testing.expect(why.len != 0);
    }
    // Control: the same parameter not right before them.
    try testing.expect(try sign(&plain, a, "http://h.test/a?C=us&x=1", .{ .key = 3, .expires = E }, &why) != null);
}

test "only whole parameters are the signature's" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const u = try testSig(a, "");
    for ([_][]const u8{ "", "?", "?S=1", "?SIZE=1&TIME=2&S=1", "?A=1&K=3&P=1&xS=1", "?A=1&K=3&P=1", "?A=1&K=3&x=1&P=1&S=1", "?A=1&A=1&K=3&S=1" }) |q|
        try expectDeny(u, a, .url_sig_missing, try std.mem.concat(a, u8, &.{ "http://h.test/a/b", q }), "1.2.3.4", 0);
    // What comes after the signature is not signed, and not passed on.
    try expectPass(u, a, "http://h.test/vod/a/b.m3u8", "http://h.test/vod/a/b.m3u8?E=2797656223&A=2&K=3&P=1&S=c159e1535bc1c694b340a85516e13e2a&admin=1", 0);
}

test "excluded URLs, expiry ignored, and the parent's URL signed" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const ex = try testSig(a, ", .excl_regex = \"/crossdomain\\\\.xml$\"");
    defer ex.deinit();
    try expectPass(ex, a, "http://h.test/crossdomain.xml?x=1", "http://h.test/crossdomain.xml?x=1", 0);
    try expectDeny(ex, a, .url_sig_missing, "http://h.test/a?/crossdomain.xml", "1.2.3.4", 0);
    try expectDeny(ex, a, .url_sig_missing, "http://h.test/paid/../crossdomain.xml", "1.2.3.4", 0);

    // Excluded by its depth: what looks like a signature (";A=1;K=3;P=1;S=x")
    // is a segment like any other, not one to cut out for `/secret`.
    const deep = try testSig(a, ", .excl_regex = \"^http://h.test/[^/]+/[^/]+$\"");
    defer deep.deinit();
    try expectPass(deep, a, "http://h.test/O0E9MTtLPTM7UD0xO1M9eA/secret", "http://h.test/O0E9MTtLPTM7UD0xO1M9eA/secret", 0);
    try expectDeny(deep, a, .url_sig_missing, "http://h.test/secret", "1.2.3.4", 0);

    const ever = try testSig(a, ", .ignore_expiry = true");
    try expectPass(ever, a, "http://h.test/vod/a/b.m3u8", "http://h.test/vod/a/b.m3u8?E=2797656223&A=2&K=3&P=1&S=c159e1535bc1c694b340a85516e13e2a", 2797656224);

    // Signed for the parent's URL: the client's host is another.
    const there = try testSig(a, ", .url_type = .remap");
    const asked = "http://edge.test/v/b.m3u8?E=2797656223&A=2&K=3&P=1&S=c159e1535bc1c694b340a85516e13e2a";
    const mapped = "http://h.test/vod/a/b.m3u8?E=2797656223&A=2&K=3&P=1&S=c159e1535bc1c694b340a85516e13e2a";
    const got = try there.check(a, asked, mapped, try .parse("1.2.3.4"), 0);
    try testing.expectEqualStrings("http://edge.test/v/b.m3u8", got.pass);
    try expectDeny(there, a, .url_sig_mismatch, asked, "1.2.3.4", 0);
}

test "the file, ZON or JSON, and what is wrong with one" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var why: []const u8 = "";
    const zon = try UrlSig.parse(a, .zon,
        \\.{
        \\    .keys = .{ "k0", "", "k2" },
        \\    .error_url = "https://www.example.com/login",
        \\    .sig_anchor = "urlsig",
        \\    .excl_regex = "/crossdomain\\.xml$",
        \\    .url_type = .remap,
        \\    .ignore_expiry = true,
        \\}
    , &why);
    defer zon.deinit();
    const json = try UrlSig.parse(a, .json,
        \\{
        \\  "keys": ["k0", "", "k2"],
        \\  "error_url": "https://www.example.com/login",
        \\  "sig_anchor": "urlsig",
        \\  "excl_regex": "/crossdomain\\.xml$",
        \\  "url_type": "remap",
        \\  "ignore_expiry": true
        \\}
    , &why);
    defer json.deinit();
    try testing.expectEqualDeep(zon.file, json.file);
    try testing.expectEqualStrings("k2", zon.file.keys[2]);
    try testing.expectEqual(.remap, zon.file.url_type);
    try testing.expect(zon.file.ignore_expiry);

    for ([_][]const u8{
        ".{}",
        ".{ .keys = .{ \"\", \"\" } }",
        ".{ .keys = .{\"a\"}, .error_url = \"/login\" }",
        ".{ .keys = .{\"a\"}, .error_url = \"http://h/\\r\\nX: y\" }",
        ".{ .keys = .{\"a\"}, .sig_anchor = \"a=b\" }",
        ".{ .keys = .{\"a\"}, .excl_regex = \"(\" }",
        ".{ .keys = .{ \"a\", \"a\", \"a\", \"a\", \"a\", \"a\", \"a\", \"a\", \"a\", \"a\", \"a\", \"a\", \"a\", \"a\", \"a\", \"a\", \"a\" } }",
        ".{ .keys = .{\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"} }",
        ".{ .key0 = \"sesame\" }",
        ".{ .keys = .{\"sesame\"}, sesame }",
    }) |text| {
        why = "";
        try testing.expectError(error.InvalidRules, UrlSig.parse(a, .zon, text, &why));
        try testing.expect(why.len != 0);
        // The keys are not for the log.
        try testing.expectEqual(null, std.mem.indexOf(u8, why, "sesame"));
    }
}
