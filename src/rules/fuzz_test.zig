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

//! Randomized tests of what a client controls: the Cookie and query parsers,
//! percent-decoding, pattern subjects, and whole rulesets run on requests
//! made of random parts. Each iteration seeds its own generator from
//! BURROW_FUZZ_SEED and its number, so a failure names the seed and iteration
//! that reproduce it. The unit tests run a short smoke pass with a fixed seed;
//! for a long run, set BURROW_FUZZ_ITERS (iterations per test), BURROW_FUZZ_SEED,
//! and BURROW_FUZZ_RULES (a ':'-separated list of extra rules files).
//! BURROW_FUZZ_UNFILLED leaves the scratch buffer undefined, as burrow does,
//! for a run under valgrind. A run with BURROW_FUZZ_ITERS set also says how
//! often each rules file changed something.

const std = @import("std");
const cast = @import("cast").cast;
const cookie = @import("cookie.zig");
const query = @import("query.zig");
const plan = @import("plan.zig");
const interp = @import("interp.zig");
const loader = @import("loader.zig");
const regex = @import("regex.zig");
const MockHost = @import("mock_host.zig");

const testing = std.testing;
const Target = plan.Target;
const Random = std.Random;

fn envInt(name: [*:0]const u8, default: u64) u64 {
    const v = std.c.getenv(name) orelse return default;
    return std.fmt.parseInt(u64, std.mem.span(v), 0) catch default;
}

const Run = struct { seed: u64, start: u64, iters: u64 };

fn runParams(default_iters: u64) Run {
    return .{
        .seed = envInt("BURROW_FUZZ_SEED", 0x5eed),
        .start = envInt("BURROW_FUZZ_START", 0),
        .iters = envInt("BURROW_FUZZ_ITERS", default_iters),
    };
}

fn iterRng(run: Run, i: u64) std.Random.DefaultPrng {
    return std.Random.DefaultPrng.init(run.seed ^ (i *% 0x9e3779b97f4a7c15));
}

/// Bytes clients send in cookies, queries and paths, weighted toward the
/// separators and escapes the parsers split on. CR and LF never appear: a
/// header can't carry them, and the checks look for them in the output.
const alphabet = "aab=;&%%+,\" \t\\?#/.-_2F0dA7xyz";

fn byte(r: Random) u8 {
    if (r.uintLessThan(u8, 16) == 0) {
        while (true) {
            const b = r.int(u8);
            if (b != '\r' and b != '\n') return b;
        }
    }
    return alphabet[r.uintLessThan(usize, alphabet.len)];
}

fn genLen(r: Random) usize {
    return switch (r.uintLessThan(u8, 10)) {
        0 => 0,
        1...6 => r.uintLessThan(usize, 24),
        7, 8 => r.uintLessThan(usize, 200),
        else => r.uintLessThan(usize, 2000),
    };
}

fn genStr(r: Random, a: std.mem.Allocator) ![]u8 {
    const s = try a.alloc(u8, genLen(r));
    for (s) |*c| c.* = byte(r);
    return s;
}

const names = [_][]const u8{ "a", "b", "sid", "debug", "%64ebug", "a%20b", "x", "tok", "A", "session_id" };

/// A list of pairs separated by sep, with names drawn mostly from names so
/// that rules and edits find them.
fn genList(r: Random, a: std.mem.Allocator, sep: u8) ![]u8 {
    var out: std.ArrayList(u8) = .empty;
    const n = r.uintLessThan(usize, if (r.uintLessThan(u8, 20) == 0) 400 else 8);
    for (0..n) |k| {
        if (k != 0) {
            try out.append(a, sep);
            if (sep == ';' and r.boolean()) try out.append(a, ' ');
        }
        if (r.uintLessThan(u8, 4) == 0) {
            try out.appendSlice(a, try genStr(r, a));
            continue;
        }
        try out.appendSlice(a, names[r.uintLessThan(usize, names.len)]);
        if (r.uintLessThan(u8, 5) != 0) {
            try out.append(a, '=');
            const v = try a.alloc(u8, r.uintLessThan(usize, 12));
            for (v) |*c| c.* = byte(r);
            try out.appendSlice(a, v);
        }
    }
    return out.items;
}

fn within(outer: []const u8, inner: []const u8) bool {
    if (inner.len == 0) return true;
    const o = @intFromPtr(outer.ptr);
    const i = @intFromPtr(inner.ptr);
    return o <= i and i + inner.len <= o + outer.len;
}

/// What follows value, a slice of s.
fn afterValue(s: []const u8, value: []const u8) []const u8 {
    return s[@intFromPtr(value.ptr) - @intFromPtr(s.ptr) + value.len ..];
}

fn noCrLf(s: []const u8) bool {
    return std.mem.indexOfAny(u8, s, "\r\n") == null;
}

const Failure = error{FuzzFailure};

fn fail(run: Run, i: u64, comptime what: []const u8, input: []const u8) Failure {
    std.debug.print("\nfuzz failure: " ++ what ++ "\n  BURROW_FUZZ_SEED=0x{x} BURROW_FUZZ_START={d} BURROW_FUZZ_ITERS=1\n  input ({d} bytes): \"{f}\"\n", .{ run.seed, i, input.len, std.zig.fmtString(input[0..@min(input.len, 300)]) });
    return error.FuzzFailure;
}

/// The same edit into a short buffer either fails for room or gives the
/// same result as into a large one, and a result that fits always fits.
fn sameResult(big: ?[]u8, small: error{NoSpaceLeft}!?[]u8, room: usize) bool {
    if (small) |s| {
        if (big == null or s == null) return big == null and s == null;
        return std.mem.eql(u8, big.?, s.?);
    } else |_| {
        return big == null or room < big.?.len;
    }
}

fn pickAllowed(r: Random, a: std.mem.Allocator, comptime allowed: fn ([]const u8) bool, fallback: []const u8) ![]const u8 {
    const s = if (r.boolean()) names[r.uintLessThan(usize, names.len)] else try genStr(r, a);
    return if (allowed(s)) s else fallback;
}

test "fuzz cookie.find and cookie.edit" {
    const run = runParams(2000);
    var big: [65536]u8 = undefined;
    var small: [65536]u8 = undefined;
    for (run.start..run.start + run.iters) |i| {
        var prng = iterRng(run, i);
        const r = prng.random();
        var arena = std.heap.ArenaAllocator.init(std.heap.page_allocator);
        defer arena.deinit();
        const a = arena.allocator();
        const h = try genList(r, a, ';');
        const any_name = if (r.boolean()) names[r.uintLessThan(usize, names.len)] else try genStr(r, a);
        if (cookie.find(h, any_name)) |v| {
            if (!within(h, v)) return fail(run, i, "cookie.find value outside the header", h);
        }
        const name = try pickAllowed(r, a, cookie.nameAllowed, "sid");
        const value = try pickAllowed(r, a, cookie.valueAllowed, "v");
        const change: cookie.Edit = switch (r.uintLessThan(u8, 3)) {
            0 => .{ .set = value },
            1 => .{ .add = value },
            else => .remove,
        };
        const out = cookie.edit(&big, h, name, change) catch return fail(run, i, "cookie.edit ran out of 64 KiB", h);
        const room = r.uintLessThan(usize, h.len + 64);
        if (!sameResult(out, cookie.edit(small[0..room], h, name, change), room)) return fail(run, i, "cookie.edit differs in a short buffer", h);
        const after = out orelse h;
        if (!noCrLf(after)) return fail(run, i, "cookie.edit wrote CR or LF", h);
        switch (change) {
            .set => |v| if (!std.mem.eql(u8, cookie.find(after, name) orelse return fail(run, i, "set cookie not found", h), v)) return fail(run, i, "set cookie has another value", h) else if (cookie.find(afterValue(after, cookie.find(after, name).?), name) != null) return fail(run, i, "set left a second cookie of the name", h),
            .add => |v| if (out != null) {
                if (cookie.find(h, name) != null) return fail(run, i, "add changed a header that had the cookie", h);
                if (!std.mem.eql(u8, cookie.find(after, name).?, v)) return fail(run, i, "added cookie has another value", h);
            } else if (cookie.find(h, name) == null) return fail(run, i, "add left out a missing cookie", h),
            .remove => if (cookie.find(after, name) != null) return fail(run, i, "removed cookie still found", h),
        }
    }
}

test "fuzz cookie.editAttribute" {
    const run = runParams(2000);
    var big: [65536]u8 = undefined;
    var small: [65536]u8 = undefined;
    for (run.start..run.start + run.iters) |i| {
        var prng = iterRng(run, i);
        const r = prng.random();
        var arena = std.heap.ArenaAllocator.init(std.heap.page_allocator);
        defer arena.deinit();
        const a = arena.allocator();
        const f = try genList(r, a, ';');
        const attr = r.enumValue(cookie.Attribute);
        const name: ?[]const u8 = if (r.boolean()) null else names[r.uintLessThan(usize, names.len)];
        const value = try pickAllowed(r, a, cookie.attributeValueAllowed, "x");
        const change: cookie.AttributeEdit = if (r.boolean()) .{ .set = value } else .remove;
        const out = cookie.editAttribute(&big, f, name, attr, change) catch return fail(run, i, "editAttribute ran out of 64 KiB", f);
        const room = r.uintLessThan(usize, f.len + 64);
        if (!sameResult(out, cookie.editAttribute(small[0..room], f, name, attr, change), room)) return fail(run, i, "editAttribute differs in a short buffer", f);
        if (out) |o| {
            if (!noCrLf(o)) return fail(run, i, "editAttribute wrote CR or LF", f);
            // Applying the same edit again changes nothing more.
            const again = cookie.editAttribute(&small, o, name, attr, change) catch return fail(run, i, "editAttribute twice ran out", f);
            if (again) |g| if (!std.mem.eql(u8, g, o)) return fail(run, i, "editAttribute is not idempotent", f);
        }
    }
}

test "fuzz query.find, query.edit, query.sorted and query.filtered" {
    const run = runParams(2000);
    var big: [65536]u8 = undefined;
    var small: [65536]u8 = undefined;
    for (run.start..run.start + run.iters) |i| {
        var prng = iterRng(run, i);
        const r = prng.random();
        var arena = std.heap.ArenaAllocator.init(std.heap.page_allocator);
        defer arena.deinit();
        const a = arena.allocator();
        const q = try genList(r, a, '&');
        const any_name = if (r.boolean()) names[r.uintLessThan(usize, names.len)] else try genStr(r, a);
        if (query.find(q, any_name)) |v| {
            if (!within(q, v) and v.len != 0) return fail(run, i, "query.find value outside the query", q);
        }
        {
            // Names decode as RFC 3986 section 2.1 says: '%' and two hex
            // digits. std.Uri's decoder takes "%+b" for an escape too.
            const decoded = query.decodeName(&small, any_name) orelse return fail(run, i, "decodeName ran out of 64 KiB", any_name);
            var want: std.ArrayList(u8) = .empty;
            var rest = any_name;
            while (rest.len != 0) {
                const is_escape = rest[0] == '%' and 3 <= rest.len and std.ascii.isHex(rest[1]) and std.ascii.isHex(rest[2]);
                try want.append(a, if (is_escape) try std.fmt.parseInt(u8, rest[1..3], 16) else rest[0]);
                rest = rest[if (is_escape) 3 else 1..];
            }
            if (!std.mem.eql(u8, decoded, want.items)) return fail(run, i, "decodeName differs from RFC 3986's decoding", any_name);
        }
        const name = try pickAllowed(r, a, query.nameAllowed, "a");
        const value = try pickAllowed(r, a, query.valueAllowed, "1");
        var list: std.ArrayList(u8) = .empty;
        for (0..1 + r.uintLessThan(usize, 3)) |k| {
            if (k != 0) try list.append(a, '&');
            try list.appendSlice(a, try pickAllowed(r, a, query.nameAllowed, "b"));
        }
        const change: query.Edit = switch (r.uintLessThan(u8, 3)) {
            0 => .{ .set = .{ .name = name, .value = value } },
            1 => .{ .remove = list.items },
            else => .{ .keep = list.items },
        };
        const out = query.edit(&big, q, change) catch return fail(run, i, "query.edit ran out of 64 KiB", q);
        const room = r.uintLessThan(usize, q.len + 64);
        if (!sameResult(out, query.edit(small[0..room], q, change), room)) {
            // A query an edit leaves unchanged is null only once all of it is written.
            if (!(out == null and room < q.len)) return fail(run, i, "query.edit differs in a short buffer", q);
        }
        const after = out orelse q;
        switch (change) {
            .set => |s| if (!std.mem.eql(u8, query.find(after, s.name) orelse return fail(run, i, "set parameter not found", q), s.value)) return fail(run, i, "set parameter has another value", q) else if (query.find(afterValue(after, query.find(after, s.name).?), s.name) != null) return fail(run, i, "set left a second parameter of the name", q),
            .remove => |l| {
                var it = std.mem.splitScalar(u8, l, '&');
                while (it.next()) |n| if (query.find(after, n) != null) return fail(run, i, "removed parameter still found", q);
            },
            .keep => |l| {
                var params = std.mem.splitScalar(u8, after, '&');
                while (params.next()) |p| {
                    if (p.len == 0) continue;
                    const pname = p[0 .. std.mem.indexOfScalar(u8, p, '=') orelse p.len];
                    var it = std.mem.splitScalar(u8, l, '&');
                    const kept = while (it.next()) |n| {
                        if (query.find(pname, n) != null) break true;
                    } else false;
                    if (!kept) return fail(run, i, "keep left a parameter not in the list", q);
                }
            },
        }
        if (change != .set) {
            const picker: query.Names = .{ .names = list.items };
            const picked = query.filtered(&small, q, change == .keep, false, picker) catch return fail(run, i, "filtered ran out of 64 KiB", q);
            if (!std.mem.eql(u8, picked, after)) return fail(run, i, "filtered and edit keep different parameters", q);
            var in_order: [65536]u8 = undefined;
            const both = query.filtered(&in_order, q, change == .keep, true, picker);
            var expected: [65536]u8 = undefined;
            if (query.sorted(&expected, after)) |want| {
                if (!std.mem.eql(u8, both catch return fail(run, i, "a sorted filter failed", q), want)) return fail(run, i, "a sorted filter differs from sorting its result", q);
            } else |err| if (both) |_| {
                return fail(run, i, "a sorted filter took too many parameters", q);
            } else |got| if (got != err) return fail(run, i, "a sorted filter failed another way", q);
        }
        var count: usize = 0;
        var total: usize = 0;
        var params = std.mem.splitScalar(u8, q, '&');
        while (params.next()) |p| if (p.len != 0) {
            count += 1;
            total += p.len;
        };
        if (query.sorted(&big, q)) |s| {
            if (query.max_sorted_params < count) return fail(run, i, "sorted took too many parameters", q);
            const want = if (count == 0) 0 else total + count - 1;
            if (s.len != want) return fail(run, i, "sorted lost or added bytes", q);
            const twice = query.sorted(&small, s) catch return fail(run, i, "sorted of sorted failed", q);
            if (!std.mem.eql(u8, s, twice)) return fail(run, i, "sorted is not idempotent", q);
        } else |err| switch (err) {
            error.TooManyParams => if (count <= query.max_sorted_params) return fail(run, i, "sorted refused few parameters", q),
            error.NoSpaceLeft => return fail(run, i, "sorted ran out of 64 KiB", q),
        }
    }
}

test "fuzz plan.percentDecode" {
    const run = runParams(5000);
    var dst: [4096]u8 = undefined;
    for (run.start..run.start + run.iters) |i| {
        var prng = iterRng(run, i);
        const r = prng.random();
        var src: [2048]u8 = undefined;
        const n = @min(genLen(r), src.len);
        for (src[0..n]) |*c| c.* = if (r.uintLessThan(u8, 3) == 0) '%' else if (r.boolean()) "0123456789abcdefABCDEFg"[r.uintLessThan(usize, 23)] else byte(r);
        const s = src[0..n];
        const out = plan.percentDecode(dst[0..n], s);
        if (s.len < out.len) return fail(run, i, "percentDecode grew", s);
        for ([_]u8{ '?', '#', 0x7f }) |special| {
            if (std.mem.count(u8, s, &.{special}) < std.mem.count(u8, out, &.{special})) return fail(run, i, "percentDecode decoded a reserved byte", s);
        }
        var ctl_in: usize = 0;
        var ctl_out: usize = 0;
        for (s) |c| ctl_in += @intFromBool(c < 0x20);
        for (out) |c| ctl_out += @intFromBool(c < 0x20);
        if (ctl_in < ctl_out) return fail(run, i, "percentDecode decoded a control byte", s);
    }
}

test "fuzz plan.percentEncodeTail" {
    const run = runParams(5000);
    var buf: [8192]u8 = undefined;
    for (run.start..run.start + run.iters) |i| {
        var prng = iterRng(run, i);
        const r = prng.random();
        var src: [2048]u8 = undefined;
        const n = @min(genLen(r), src.len);
        for (src[0..n]) |*c| c.* = byte(r);
        const s = src[0..n];
        const start = r.uintLessThan(usize, n + 1);
        @memcpy(buf[0..n], s);
        const end = plan.percentEncodeTail(&buf, start, n) orelse return fail(run, i, "percentEncodeTail ran out of 8 KiB", s);
        if (!std.mem.eql(u8, s[0..start], buf[0..start])) return fail(run, i, "percentEncodeTail changed the bytes before the tail", s);
        // Standard decoding gives the text back.
        const back = std.Uri.percentDecodeInPlace(buf[start..end]);
        if (!std.mem.eql(u8, s[start..], back)) return fail(run, i, "percentEncodeTail lost a byte", s);
    }
}

test "fuzz regex subjects" {
    const run = runParams(2000);
    const patterns = [_]struct { p: []const u8, nocase: bool }{
        .{ .p = "^/r(\\d+)/(.*)\\.ts$", .nocase = false },
        .{ .p = "bot|crawl|spider", .nocase = true },
        .{ .p = "^([^.]+)\\.(example)\\.com$", .nocase = false },
        .{ .p = "(a+)+b", .nocase = false },
        .{ .p = "^(?:(\\w+)=([^;]*)(?:; )?)*$", .nocase = false },
        .{ .p = "(%[0-9a-f]{2})+", .nocase = true },
    };
    var compiled: [patterns.len]regex.Regex = undefined;
    for (patterns, 0..) |p, k| {
        var err: regex.CompileError = .{ .offset = 0 };
        compiled[k] = try regex.compile(p.p, p.nocase, &err);
    }
    defer for (compiled) |re| re.deinit();
    defer regex.releaseAll();
    for (run.start..run.start + run.iters) |i| {
        var prng = iterRng(run, i);
        const r = prng.random();
        var arena = std.heap.ArenaAllocator.init(std.heap.page_allocator);
        defer arena.deinit();
        const subject = try genStr(r, arena.allocator());
        for (compiled) |re| {
            const groups = (regex.match(re, subject) catch continue) orelse continue;
            for (0..re.groups + 1) |g| {
                if (groups.get(subject, cast(u8, g))) |s| {
                    if (!within(subject, s)) return fail(run, i, "a group lies outside the subject", subject);
                }
            }
        }
    }
}

/// The rules files the whole-ruleset test runs besides any BURROW_FUZZ_RULES
/// names.
const examples = [_][]const u8{
    @embedFile("examples/cors.zig"),             @embedFile("examples/debug.zig"),
    @embedFile("examples/best_effort.zig"),      @embedFile("examples/cache_report.zig"),
    @embedFile("examples/hello.zig"),            @embedFile("examples/origin_errors.zig"),
    @embedFile("examples/origin_request.zig"),   @embedFile("examples/overview.zig"),
    @embedFile("examples/plugins.zig"),          @embedFile("examples/redirects.zig"),
    @embedFile("examples/patterns.zig"),         @embedFile("examples/client_ip.zig"),
    @embedFile("examples/security_headers.zig"), @embedFile("examples/settings.zig"),
    @embedFile("examples/tenants.zig"),          @embedFile("examples/urls.zig"),
    keys_and_filters,
};

/// What the examples leave out: keys, and queries picked for them.
const keys_and_filters =
    \\const burrow = @import("burrow");
    \\pub fn remap(req: burrow.ClientRequest) void {
    \\    req.setHeader("X-Built-Path", .{ "/", req.path().decoded() });
    \\    req.setHeader("X-Built-Query", .{ "?", req.query() });
    \\    req.setHeader("X-Without", req.query().without(.{ "a", "%64ebug" }));
    \\    req.setHeader("X-Only", req.sortedQuery().only(.{ "a", "x", "sid" }));
    \\    if (req.path().startsWith("static/")) {
    \\        req.setCacheKey(.{ "/", req.path(), "?", req.query().onlyMatching("^(v|id)$") });
    \\    } else {
    \\        req.setCacheKey(.{ "/", req.host(), "/", req.path().decoded(), "?", req.sortedQuery().withoutMatching("^utm_") });
    \\    }
    \\    req.setHeader("X-Built-Encoded", .{ req.header("X-Tenant").encoded(), "/", req.query().encoded(), "/", req.path().decoded().encoded() });
    \\    req.setParentKey(.{ "k/", req.header("X-Tenant").encoded(), "/", req.cookie("sid").encoded(), req.queryParam("id").decoded() });
    \\}
;

fn readFile(a: std.mem.Allocator, path: []const u8) ![]u8 {
    const z = try a.dupeSentinel(u8, path, 0);
    const f = std.c.fopen(z, "rb") orelse return error.FileNotFound;
    defer _ = std.c.fclose(f);
    var out: std.ArrayList(u8) = .empty;
    var buf: [4096]u8 = undefined;
    while (true) {
        const n = std.c.fread(&buf, 1, buf.len, f);
        if (n == 0) break;
        try out.appendSlice(a, buf[0..n]);
    }
    return out.items;
}

/// Runs p with a scratch buffer left undefined, as burrow does, so that
/// valgrind sees a read of bytes the interpreter never wrote.
noinline fn runUnfilled(host: *MockHost, p: plan.Plan, size: usize) interp.Result {
    @setRuntimeSafety(false);
    var scratch: [8192]u8 = undefined;
    return interp.run(MockHost, host, p, scratch[0..size]);
}

const field_names = [_][]const u8{ "Cookie", "Host", "User-Agent", "X-H0", "X-H1", "X-H2", "X-H3", "X-H4", "X-H5", "X-H6", "X-H7", "X-H8", "X-H9", "Content-Type", "Origin", "X-Debug", "Accept-Encoding", "X-Forwarded-For", "Set-Cookie", "Cache-Control", "Vary", "Authorization", "X-Tenant", "Accept", "X-Flag-0", "X-Flag-7", "X-Flag-399", "X-Route", "X-Set-3", "X-Powered-By", "Server" };
/// Values the rulesets test for, so that their conditions hold as often as
/// random bytes make them fail.
const field_values = [_][]const u8{ "v0", "v1", "v2", "v3", "v4", "v5", "v6", "v7", "v8", "v9", "on", "off", "a0", "zz", "nine", "1", "tenant-0", "tenant-17", "tenant-39", "nobody", "GoogleBot/2.1", "bot", "curl", "Application/JSON; charset=utf-8", "text/plain", "old", "older", "https://a.example", "session=abc; theme=dark", "session=xyz; theme=dark", "a=1", "Accept-Encoding", "ATS", "echo" };
/// Paths and fields that the rulesets' conditions match, so that rule bodies
/// run.
const hit_paths = [_][]const u8{ "static/app.css", "static/app.js", "static/App.css", "api/v1/users", "blog/2024/05/post", "live/stream", "downloads/big.iso", "r3/clip.ts", "p5/x", "r0/a.b.ts", "index.html", "x.css", "old/page" };
const hit_fields = [_][2][]const u8{
    .{ "Cookie", "session=abc; theme=dark" },   .{ "Cookie", "session=xyz; theme=dark" }, .{ "X-Tenant", "tenant-0" },
    .{ "X-Tenant", "tenant-17" },               .{ "X-Tenant", "tenant-39" },             .{ "X-Flag-0", "on" },
    .{ "X-Flag-7", "on" },                      .{ "X-Flag-399", "on" },                  .{ "User-Agent", "GoogleBot/2.1" },
    .{ "User-Agent", "crawler" },               .{ "Host", "api.example.com" },           .{ "X-Debug", "1" },
    .{ "Content-Type", "Application/JSON; x" }, .{ "Origin", "https://a.example" },       .{ "X-H0", "v0" },
    .{ "X-H1", "v1" },                          .{ "X-H2", "v2" },                        .{ "X-H3", "v3" },
    .{ "X-H4", "v4" },                          .{ "X-H5", "v5" },                        .{ "X-H6", "v6" },
    .{ "X-H7", "v7" },                          .{ "X-H0", "a0" },                        .{ "X-H1", "zz" },
    .{ "X-H9", "nine" },                        .{ "X-Route", "old" },                    .{ "X-Set-3", "old" },
};
const methods = [_][]const u8{ "GET", "GET", "POST", "HEAD", "PURGE", "OPTIONS", "PUT", "get", "" };
const path_parts = [_][]const u8{ "r3/clip.ts", "p5/x", "static/a.png", "static/app.css", "static/App.css", "static/app.png", "api/v1", "api", "r0/a.b.ts", "index.html", "x.css", "a", "other", "old/", "%2e%2e/", "a%0d%0ab", "%3fq", "x/../y", "" };
const queries = [_][]const u8{ "v=2&utm_source=x&id=7&utm_medium=y", "v=3", "x=1", "v=2&utm_source=x&id=7", "debug=1", "%64ebug=1" };

/// s, or, in a request chosen for it, s with CR, LF or NUL put in one time
/// in four, as a client or a lax parser setting could let through.
fn taint(r: Random, a: std.mem.Allocator, on: bool, s: []const u8) ![]const u8 {
    if (!on or r.uintLessThan(u8, 4) != 0) return s;
    const bad = [_][]const u8{ "\r", "\n", "\x00", "\r\nX-Injected: 1" };
    const at = r.uintLessThan(usize, s.len + 1);
    return std.mem.concat(a, u8, &.{ s[0..at], bad[r.uintLessThan(usize, bad.len)], s[at..] });
}

fn genValue(r: Random, a: std.mem.Allocator) ![]const u8 {
    return if (r.uintLessThan(u8, 5) < 2) field_values[r.uintLessThan(usize, field_values.len)] else try genStr(r, a);
}

fn genPath(r: Random, a: std.mem.Allocator) ![]u8 {
    var out: std.ArrayList(u8) = .empty;
    for (0..r.uintLessThan(usize, 4)) |_| {
        if (r.boolean()) try out.appendSlice(a, path_parts[r.uintLessThan(usize, path_parts.len)]) else try out.appendSlice(a, try genStr(r, a));
    }
    return out.items;
}

/// The hooks burrow runs, in order.
fn hookOrder() [4]plan.Hook {
    return .{ .remap, .send_request, .read_response, .send_response };
}

/// The fields and URL parts a request arrived with, so the checks can tell
/// what a run wrote from what it left alone.
const Snapshot = struct {
    const Field = struct { target: Target, id: u32, value: []const u8 };
    fields: std.ArrayList(Field) = .empty,
    urls: [std.meta.tags(Target).len][3][]const u8 = undefined,
    statuses: [std.meta.tags(Target).len]u16 = undefined,
    /// CR, LF and NUL bytes in all of the request's parts. Edits keep the
    /// bytes of the parts they keep, so a value the run wrote may hold at
    /// most these.
    bad_total: usize = 0,

    fn take(self: *Snapshot, a: std.mem.Allocator, host: *MockHost) !void {
        for (std.meta.tags(Target)) |t| {
            const msg = &host.messages[@backingInt(t)];
            for (msg.entries.items) |e| {
                try self.fields.append(a, .{ .target = t, .id = e.id, .value = e.value });
                self.bad_total += badCount(e.name) + badCount(e.value);
            }
            self.urls[@backingInt(t)] = .{ msg.path, msg.query, msg.host };
            if (t == .client_request) self.bad_total += badCount(msg.path) + badCount(msg.query) + badCount(msg.host);
            self.statuses[@backingInt(t)] = msg.status;
        }
    }

    fn unchanged(self: *const Snapshot, t: Target, id: u32, value: []const u8) bool {
        for (self.fields.items) |f| {
            if (f.target == t and f.id == id) return f.value.ptr == value.ptr and f.value.len == value.len;
        }
        return false;
    }
};

const bad_bytes = "\r\n\x00";

fn badCount(s: []const u8) usize {
    var n: usize = 0;
    for (s) |c| n += @intFromBool(std.mem.indexOfScalar(u8, bad_bytes, c) != null);
    return n;
}

fn checkHost(host: *MockHost, snap: *const Snapshot) ?[]const u8 {
    if (host.open_handles.items.len != 0) return "handles left open";
    if (host.bad_releases != 0) return "a handle released twice or never acquired";
    if (host.use_after_destroy != 0) return "a destroyed field used";
    for (std.meta.tags(Target)) |t| {
        const msg = &host.messages[@backingInt(t)];
        for (msg.entries.items) |e| {
            // Built whole from values, which may hold none.
            if (std.mem.startsWith(u8, e.name, "X-Built") and badCount(e.value) != 0) return "CR, LF or NUL in a built header value";
            if (snap.bad_total < badCount(e.value) and !snap.unchanged(t, e.id, e.value)) return "more CR, LF or NUL in a header value the run wrote than the request held";
            if (snap.bad_total < badCount(e.name) and !snap.unchanged(t, e.id, e.value)) return "more CR, LF or NUL in a header name the run wrote than the request held";
        }
        const was = snap.urls[@backingInt(t)];
        for ([_][]const u8{ msg.path, msg.query, msg.host }, was) |now_part, before| {
            if (snap.bad_total < badCount(now_part) and now_part.ptr != before.ptr) return "more CR, LF or NUL in a URL part the run wrote than the request held";
        }
    }
    if (snap.bad_total < badCount(host.redirect_location.items)) return "more CR, LF or NUL in a redirect than the request held";
    if (badCount(host.cache_key.items) != 0) return "CR, LF or NUL in a cache key";
    if (badCount(host.parent_key.items) != 0) return "CR, LF or NUL in a parent key";
    if (snap.bad_total < badCount(host.content_type.items)) return "more CR, LF or NUL in a content type than the request held";
    return null;
}

/// Whether the run changed anything a client or origin could see.
fn changedAnything(host: *MockHost, snap: *const Snapshot) bool {
    var fields: usize = 0;
    for (std.meta.tags(Target)) |t| {
        const msg = &host.messages[@backingInt(t)];
        for (msg.entries.items) |e| {
            fields += 1;
            if (!snap.unchanged(t, e.id, e.value)) return true;
        }
        const was = snap.urls[@backingInt(t)];
        if (msg.path.ptr != was[0].ptr or msg.query.ptr != was[1].ptr or msg.host.ptr != was[2].ptr) return true;
        if (msg.status != snap.statuses[@backingInt(t)]) return true;
    }
    if (fields != snap.fields.items.len) return true;
    for (host.counts) |c| if (c != 0) return true;
    for (host.states) |st| if (st != null) return true;
    return host.redirect_status != null or host.body_status != null or host.body_from.items.len != 0 or
        host.plugins_called.items.len != 0 or host.cache_key_calls != 0 or host.strategy_set or
        host.parent_key_calls != 0 or
        host.configs_set.items.len != 0 or host.dscps.items.len != 0 or host.marks.items.len != 0 or
        host.congestion_controls.items.len != 0 or host.http_cntls.items.len != 0 or
        host.origin_timeouts.items.len != 0 or host.debug_calls != 0;
}

test "fuzz whole rulesets on random requests" {
    const run = runParams(2000);
    var rules_list: std.ArrayList(loader.Rules) = .empty;
    defer {
        for (rules_list.items) |*rr| rr.deinit();
        rules_list.deinit(testing.allocator);
    }
    var file_arena = std.heap.ArenaAllocator.init(std.heap.page_allocator);
    defer file_arena.deinit();
    const fa = file_arena.allocator();
    var sources: std.ArrayList([]const u8) = .empty;
    var labels: std.ArrayList([]const u8) = .empty;
    for (examples, 0..) |e, k| {
        try sources.append(fa, e);
        try labels.append(fa, try std.fmt.allocPrint(fa, "example {d}", .{k}));
    }
    if (std.c.getenv("BURROW_FUZZ_RULES")) |list| {
        var it = std.mem.splitScalar(u8, std.mem.span(list), ':');
        while (it.next()) |p| if (p.len != 0) {
            try sources.append(fa, try readFile(fa, p));
            try labels.append(fa, std.fs.path.basename(p));
        };
    }
    for (sources.items, 0..) |s, k| {
        var diag: loader.Diagnostic = .{};
        var rr = loader.load(testing.allocator, s, &diag) catch {
            std.debug.print("rules {s} did not load: {d}:{d}: {s}\n", .{ labels.items[k], diag.line, diag.column, diag.message() });
            return error.TestUnexpectedResult;
        };
        for (rr.files, 0..) |_, fi| try rr.setFile(fi, "line one\nline two\n");
        try rules_list.append(testing.allocator, rr);
    }
    defer regex.releaseAll();

    const n_rules = rules_list.items.len;
    const runs = try fa.alloc(u64, n_rules);
    const changed = try fa.alloc(u64, n_rules);
    @memset(runs, 0);
    @memset(changed, 0);
    var errors: std.ArrayList(struct { name: []const u8, count: u64 }) = .empty;

    var scratch_buf: [8192]u8 = undefined;
    var outcomes: [std.meta.tags(interp.Outcome).len]u64 = @splat(0);
    defer if (std.c.getenv("BURROW_FUZZ_ITERS") != null) {
        std.debug.print("whole rulesets: {d} rules files, {d} iterations, outcomes completed {d}, failed_open {d}, failed_closed {d}\n", .{ n_rules, run.iters, outcomes[0], outcomes[1], outcomes[2] });
        for (labels.items, runs, changed) |l, n, c| std.debug.print("  reach {s}: {d}/{d} runs changed something\n", .{ l, c, n });
        for (errors.items) |e| std.debug.print("  last error {s}: {d}\n", .{ e.name, e.count });
    };
    for (run.start..run.start + run.iters) |i| {
        var prng = iterRng(run, i);
        const r = prng.random();
        var arena = std.heap.ArenaAllocator.init(std.heap.page_allocator);
        defer arena.deinit();
        const a = arena.allocator();
        const which = r.uintLessThan(usize, n_rules);
        const rules = &rules_list.items[which];

        var host = MockHost.init(testing.allocator);
        defer host.deinit();
        const tainting = r.uintLessThan(u8, 4) == 0;
        const req = &host.messages[@backingInt(Target.client_request)];
        req.method = methods[r.uintLessThan(usize, methods.len)];
        req.path = try taint(r, a, tainting, try genPath(r, a));
        req.query = try taint(r, a, tainting, if (r.uintLessThan(u8, 3) == 0) queries[r.uintLessThan(usize, queries.len)] else try genList(r, a, '&'));
        req.host = try taint(r, a, tainting, if (r.boolean()) "www.example.com" else try genStr(r, a));
        req.scheme = if (r.boolean()) "http" else "https";
        req.port = r.int(u16);
        if (r.boolean()) {
            req.path = try taint(r, a, tainting, hit_paths[r.uintLessThan(usize, hit_paths.len)]);
            for (0..1 + r.uintLessThan(usize, 6)) |_| {
                const f = hit_fields[r.uintLessThan(usize, hit_fields.len)];
                try host.addField(.client_request, f[0], try taint(r, a, tainting, f[1]));
            }
            if (r.boolean()) try host.addField(.server_response, "X-Removed", "1");
        }
        host.messages[@backingInt(Target.server_request)] = req.*;
        host.messages[@backingInt(Target.server_request)].entries = .empty;
        const statuses = [_]u16{ 200, 200, 404, 500, 503, 301 };
        host.messages[@backingInt(Target.server_response)].status = if (r.uintLessThan(u8, 4) != 0) statuses[r.uintLessThan(usize, statuses.len)] else r.intRangeAtMost(u16, 0, 999);
        host.messages[@backingInt(Target.client_response)].status = if (r.boolean()) 200 else r.intRangeAtMost(u16, 0, 999);
        for (std.meta.tags(Target)) |t| {
            for (0..r.uintLessThan(usize, if (t == .client_request) 14 else 6)) |_| {
                const fname = if (r.uintLessThan(u8, 8) == 0) try genStr(r, a) else field_names[r.uintLessThan(usize, field_names.len)];
                const v = if (std.mem.eql(u8, fname, "Cookie") or std.mem.eql(u8, fname, "Set-Cookie")) try genList(r, a, ';') else try genValue(r, a);
                try host.addField(t, fname, try taint(r, a, tainting, v));
            }
        }
        if (r.boolean()) {
            var b: [16]u8 = @splat(0);
            const v4 = r.boolean();
            r.bytes(if (v4) b[0..4] else b[0..]);
            host.client_addr = .{ .v4 = v4, .bytes = b, .text = if (v4) "10.1.2.3" else "2001:db8::1" };
        }
        host.now_seconds = r.int(i40);
        host.session_word = r.int(u64);
        const results = [_]interp.PluginResult{ .{ .status = r.intRangeAtMost(c_int, -2, 3), .redirect = r.boolean() }, .{ .status = r.int(c_int) } };
        host.plugin_results = &results;
        if (r.uintLessThan(u8, 4) == 0) host.fail_at = r.uintLessThan(usize, 60);
        for (&host.http_cntl_on) |*c| c.* = r.boolean();
        host.cache_status = if (r.boolean()) "hit-fresh" else "miss";

        var snap: Snapshot = .{};
        try snap.take(a, &host);
        runs[which] += 1;
        for (hookOrder()) |hook| {
            const p = rules.planFor(hook) orelse continue;
            const sizes = [_]usize{ 16, 64, 256, 1024, 8192, 8192, 8192 };
            const scratch = scratch_buf[0..sizes[r.uintLessThan(usize, sizes.len)]];
            const result = if (std.c.getenv("BURROW_FUZZ_UNFILLED") != null) runUnfilled(&host, p, scratch.len) else blk: {
                r.bytes(scratch);
                break :blk interp.run(MockHost, &host, p, scratch);
            };
            outcomes[@backingInt(result.outcome)] += 1;
            if (checkHost(&host, &snap)) |what| {
                std.debug.print("\nfuzz failure after hook {s} of {s}: {s}\n  BURROW_FUZZ_SEED=0x{x} BURROW_FUZZ_START={d} BURROW_FUZZ_ITERS=1\n", .{ @tagName(hook), labels.items[which], what, run.seed, i });
                const cr = &host.messages[@backingInt(Target.client_request)];
                const was = snap.urls[@backingInt(Target.client_request)];
                std.debug.print("  path \"{f}\" -> \"{f}\"\n  query \"{f}\" -> \"{f}\"\n", .{ std.zig.fmtString(was[0][0..@min(was[0].len, 200)]), std.zig.fmtString(cr.path[0..@min(cr.path.len, 200)]), std.zig.fmtString(was[1][0..@min(was[1].len, 300)]), std.zig.fmtString(cr.query[0..@min(cr.query.len, 300)]) });
                return error.FuzzFailure;
            }
        }
        if (changedAnything(&host, &snap)) changed[which] += 1;
        if (host.last_error) |err| {
            const name = @errorName(err);
            for (errors.items) |*e| {
                if (std.mem.eql(u8, e.name, name)) {
                    e.count += 1;
                    break;
                }
            } else try errors.append(fa, .{ .name = name, .count = 1 });
        }
    }
    // Control: the requests do reach the rules.
    if (500 <= run.iters) for (labels.items, changed) |l, n| if (n == 0) {
        std.debug.print("{s} never changed anything\n", .{l});
        return error.FuzzFailure;
    };
}
