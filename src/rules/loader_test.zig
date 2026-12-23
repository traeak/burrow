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

const std = @import("std");
const cast = @import("cast").cast;
const plan = @import("plan.zig");
const interp = @import("interp.zig");
const loader = @import("loader.zig");
const MockHost = @import("mock_host.zig");

const testing = std.testing;
const Target = plan.Target;

/// The overview example from the plugin's documentation, which uses most of
/// what the loader accepts. Tests count its lines from after the license
/// header, which the documentation leaves out too.
const doc_example = afterLicense(@embedFile("examples/overview.zig"));

/// The example files the documentation includes. Each must load as a remap
/// rule's rules file.
const examples = [_]struct { name: []const u8, source: []const u8 }{
    .{ .name = "cors.zig", .source = @embedFile("examples/cors.zig") },
    .{ .name = "debug.zig", .source = @embedFile("examples/debug.zig") },
    .{ .name = "best_effort.zig", .source = @embedFile("examples/best_effort.zig") },
    .{ .name = "cache_report.zig", .source = @embedFile("examples/cache_report.zig") },
    .{ .name = "hello.zig", .source = @embedFile("examples/hello.zig") },
    .{ .name = "origin_errors.zig", .source = @embedFile("examples/origin_errors.zig") },
    .{ .name = "origin_request.zig", .source = @embedFile("examples/origin_request.zig") },
    .{ .name = "overview.zig", .source = @embedFile("examples/overview.zig") },
    .{ .name = "plugins.zig", .source = @embedFile("examples/plugins.zig") },
    .{ .name = "redirects.zig", .source = @embedFile("examples/redirects.zig") },
    .{ .name = "patterns.zig", .source = @embedFile("examples/patterns.zig") },
    .{ .name = "client_ip.zig", .source = @embedFile("examples/client_ip.zig") },
    .{ .name = "security_headers.zig", .source = @embedFile("examples/security_headers.zig") },
    .{ .name = "settings.zig", .source = @embedFile("examples/settings.zig") },
    .{ .name = "tenants.zig", .source = @embedFile("examples/tenants.zig") },
    .{ .name = "urls.zig", .source = @embedFile("examples/urls.zig") },
};

fn afterLicense(comptime source: []const u8) []const u8 {
    const marker = "limitations under the License.\n\n";
    const at = std.mem.indexOf(u8, source, marker) orelse @compileError("example has no license header");
    return source[at + marker.len ..];
}

fn loadOk(source: []const u8) !loader.Rules {
    var diag: loader.Diagnostic = .{};
    return loader.load(testing.allocator, source, &diag) catch |err| {
        std.debug.print("unexpected load failure at {d}:{d}: {s}\n", .{ diag.line, diag.column, diag.message() });
        return err;
    };
}

fn expectRejected(source: []const u8, line: usize, needle: []const u8) !void {
    var diag: loader.Diagnostic = .{};
    if (loader.load(testing.allocator, source, &diag)) |rules| {
        var r = rules;
        r.deinit();
        std.debug.print("expected rejection containing \"{s}\" for:\n{s}\n", .{ needle, source });
        return error.TestUnexpectedResult;
    } else |err| {
        try testing.expectEqual(error.InvalidRules, err);
    }
    if (diag.line != line or std.mem.indexOf(u8, diag.message(), needle) == null) {
        std.debug.print("expected line {d} containing \"{s}\", got {d}:{d}: {s}\nsource:\n{s}\n", .{ line, needle, diag.line, diag.column, diag.message(), source });
        return error.TestUnexpectedResult;
    }
}

fn runRemap(rules: *const loader.Rules, host: *MockHost) interp.Result {
    var scratch: [256]u8 = undefined;
    return interp.run(MockHost, host, rules.planFor(.remap).?, &scratch);
}

fn expectHeader(host: *MockHost, target: Target, name: []const u8, expected: []const []const u8) !void {
    var buf: [8][]const u8 = undefined;
    const got = host.values(target, name, &buf);
    try testing.expectEqual(expected.len, got.len);
    for (expected, got) |e, g| {
        try testing.expectEqualStrings(e, g);
    }
}

test "the doc example loads" {
    var rules = try loadOk(doc_example);
    defer rules.deinit();

    try testing.expectEqual(plan.ErrorPolicy.fail_closed, rules.on_error);
    try testing.expectEqual(cast(usize, 2), rules.plugins.len);
    try testing.expectEqualStrings("cachekey", rules.plugins[0].name);
    try testing.expectEqualStrings("cachekey.so", rules.plugins[0].path);
    try testing.expectEqual(cast(usize, 2), rules.plugins[0].args.len);
    try testing.expectEqualStrings("--remove-all-params=true", rules.plugins[0].args[1]);
    try testing.expectEqual(cast(usize, 13), rules.plugins[1].line);
    try testing.expect(rules.planFor(.remap) != null);
    try testing.expect(rules.planFor(.send_response) != null);
    try testing.expect(rules.planFor(.read_request) == null);
}

test "the doc example routes requests" {
    var rules = try loadOk(doc_example);
    defer rules.deinit();

    const Case = struct { method: []const u8, path: []const u8, ctype: ?[]const u8, debug: bool, route: []const u8, plugins: []const u16 };
    const cases = [_]Case{
        .{ .method = "GET", .path = "static/a.png", .ctype = null, .debug = false, .route = "static", .plugins = &.{1} },
        .{ .method = "GET", .path = "x/site.css", .ctype = null, .debug = true, .route = "static", .plugins = &.{ 1, 0 } },
        .{ .method = "POST", .path = "api/v1", .ctype = "Application/JSON; charset=utf-8", .debug = false, .route = "api", .plugins = &.{} },
        .{ .method = "POST", .path = "api/v1", .ctype = "text/plain", .debug = false, .route = "web", .plugins = &.{} },
        .{ .method = "GET", .path = "", .ctype = null, .debug = true, .route = "web", .plugins = &.{0} },
    };
    for (cases) |c| {
        var host = MockHost.init(testing.allocator);
        defer host.deinit();
        const req = &host.messages[@backingInt(Target.client_request)];
        req.method = c.method;
        req.path = c.path;
        try host.addField(.client_request, "Cookie", "a=1");
        if (c.ctype) |t| {
            try host.addField(.client_request, "Content-Type", t);
        }
        if (c.debug) {
            try host.addField(.client_request, "X-Debug", "1");
        }

        const result = runRemap(&rules, &host);
        try testing.expectEqual(interp.Outcome.completed, result.outcome);
        try expectHeader(&host, .client_request, "X-Route", &.{c.route});
        try testing.expectEqualSlices(u16, c.plugins, host.plugins_called.items);
        const cookie: []const []const u8 = if (std.mem.eql(u8, c.route, "api")) &.{} else &.{"a=1"};
        try expectHeader(&host, .client_request, "Cookie", cookie);
        var info_buf: [64]u8 = undefined;
        const info = try std.fmt.bufPrint(&info_buf, "m={s};p={s}", .{ c.method, c.path });
        try expectHeader(&host, .client_request, "X-Request-Info", &.{info});
    }
}

test "the doc example's response hook uses the status" {
    var rules = try loadOk(doc_example);
    defer rules.deinit();

    for ([_]u16{ 200, 503 }) |code| {
        var host = MockHost.init(testing.allocator);
        defer host.deinit();
        host.messages[@backingInt(Target.client_response)].status = code;
        try host.addField(.client_response, "Server", "ATS");
        try host.addField(.client_request, "Origin", "https://a.example");
        try host.addField(.client_response, "Vary", "Accept-Encoding");

        var scratch: [64]u8 = undefined;
        const result = interp.run(MockHost, &host, rules.planFor(.send_response).?, &scratch);
        try testing.expectEqual(interp.Outcome.completed, result.outcome);
        try expectHeader(&host, .client_response, "Server", &.{});
        try expectHeader(&host, .client_response, "Vary", &.{ "Accept-Encoding", "Origin" });
        const cc: []const []const u8 = if (500 <= code) &.{"no-store"} else &.{};
        try expectHeader(&host, .client_response, "Cache-Control", cc);
    }
}

test "on_error, setStatus, escapes and empty tuples" {
    var rules = try loadOk(
        \\const burrow = @import("burrow");
        \\pub const on_error = .fail_closed;
        \\const p = burrow.plugin("p.so", .{});
        \\pub fn read_response(resp: burrow.ServerResponse) void {
        \\    if (resp.status().eql(404)) {
        \\        resp.setStatus(410);
        \\        resp.setHeader("X-Esc", "tab\there \x41");
        \\        resp.setHeader("X-Empty", .{});
        \\    }
        \\}
        \\pub fn remap(req: burrow.ClientRequest) void {
        \\    p.run();
        \\}
    );
    defer rules.deinit();
    try testing.expectEqual(plan.ErrorPolicy.fail_closed, rules.on_error);
    try testing.expectEqual(cast(usize, 0), rules.plugins[0].args.len);

    var host = MockHost.init(testing.allocator);
    defer host.deinit();
    host.messages[@backingInt(Target.server_response)].status = 404;
    var scratch: [64]u8 = undefined;
    const p = rules.planFor(.read_response).?;
    try testing.expectEqual(plan.ErrorPolicy.fail_closed, p.on_error);
    _ = interp.run(MockHost, &host, p, &scratch);
    try testing.expectEqual(cast(u16, 410), host.messages[@backingInt(Target.server_response)].status);
    try expectHeader(&host, .server_response, "X-Esc", &.{"tab\there A"});
    try expectHeader(&host, .server_response, "X-Empty", &.{""});
}

test "rejected at load, with the line of the problem" {
    const head = "const burrow = @import(\"burrow\");\n";
    const Case = struct { []const u8, usize, []const u8 };
    const cases = [_]Case{
        // The doc's list of load-time rejections.
        .{ head ++ "pub fn remap(req: burrow.ClientRequest, resp: burrow.ClientResponse) void {}", 2, "cannot see the client response" },
        .{ head ++ "pub fn send_response(resp: burrow.ClientResponse, req: burrow.ClientRequest) void {\n    req.setHeader(\"A\", \"b\");\n}", 3, "send_response cannot change the client request" },
        .{ head ++ "const p = burrow.plugin(\"p.so\");\npub fn send_response(resp: burrow.ClientResponse) void {\n    p.run();\n}", 4, "plugins can only run in remap" },
        .{ head ++ "pub fn remap(req: burrow.ClientRequest) void {\n    while (true) {}\n}", 3, "'while' is not allowed" },
        .{ head ++ "pub fn remap(req: burrow.ClientRequest) void {\n    for (x) |y| {}\n}", 3, "'for' is not allowed" },
        .{ head ++ "pub fn remap(req: burrow.ClientRequest) void {\n    remap(req);\n}", 3, "expected a method call" },
        .{ head ++ "pub fn remap(req: burrow.ClientRequest) void {\n    const x = 1;\n}", 3, "only if/else and method calls" },
        .{ head ++ "pub fn remap(req: burrow.ClientRequest) void {\n    x = 1;\n}", 3, "only if/else and method calls" },
        .{ head ++ "pub fn remap(req: burrow.ClientRequest) void {\n    req.setHeader(\"A\", x[0]);\n}", 3, "'[' is not allowed" },
        .{ head ++ "pub fn remap(req: burrow.ClientRequest) void {\n    req.setHeader(\"A\", 1 + 2);\n}", 3, "'+' is not allowed" },
        .{ head ++ "pub fn remap(req: burrow.ClientRequest) void {\n    req.setHeader(\"Bad Name\", \"v\");\n}", 3, "token characters" },
        .{ head ++ "pub fn remap(req: burrow.ClientRequest) void {\n    req.addHeader(\"A\", \"x\\r\\nInjected: 1\");\n}", 3, "CR, LF or NUL" },
        // Syntax and structure.
        .{ head ++ "pub fn remap(req: burrow.ClientRequest) void {\n    req.setHeader(\"A\" \"b\");\n}", 3, "expected" },
        .{ head ++ "fn remap(req: burrow.ClientRequest) void {}", 2, "only allowed in 'pub fn hook" },
        .{ head ++ "pub fn helper(req: burrow.ClientRequest) void {}", 2, "is not a hook" },
        .{ head ++ "pub fn remap(req: burrow.ClientRequest) void {}\npub fn remap(req: burrow.ClientRequest) void {}", 3, "defined twice" },
        .{ head ++ "pub fn remap(req: u32) void {}", 2, "parameter type must be" },
        .{ head ++ "pub fn remap(req: burrow.ClientRequest) u32 {}", 2, "must return void" },
        .{ head ++ "var x = 1;", 2, "'var' is not allowed" },
        .{ head ++ "const x = 1;", 2, "a declaration must be" },
        .{ head ++ "const std = @import(\"std\");", 2, "only import allowed" },
        .{ head ++ "pub const on_error = .maybe;", 2, "on_error must be" },
        .{ head ++ "const p = burrow.plugin(\"p.so\");\nconst p = burrow.plugin(\"q.so\");", 3, "already declared" },
        .{ head ++ "const p = burrow.plugin(\"\");", 2, "plugin path is empty" },
        .{ head ++ "const p = burrow.plugin(\"p.so\", .{1});", 2, "expected a string literal" },
        .{ head ++ "const p = burrow.plugin(\"p.so\\x00\");", 2, "may not contain NUL" },
        .{ head ++ "const p = burrow.plugin(\"p.so\", .{\"a\\x00b\"});", 2, "may not contain NUL" },
        .{ head ++ "pub fn remap(req: burrow.ClientRequest) void {\n    req.setHeader(\"A\", \"\\q\");\n}", 3, "invalid escape" },
        .{ head ++ "pub fn remap(req: burrow.ClientRequest) void {\n    other.setHeader(\"A\", \"b\");\n}", 3, "'other' is not a parameter" },
        .{ head ++ "pub fn remap(req: burrow.ClientRequest) void {\n    req.frob(\"A\");\n}", 3, "unknown method 'frob'" },
        .{ head ++ "pub fn remap(req: burrow.ClientRequest) void {\n    req.setHeader(\"A\");\n}", 3, "takes 2 argument" },
        .{ head ++ "pub fn remap(req: burrow.ClientRequest) void {\n    if (req.header(\"A\")) {}\n}", 3, "a condition is a test" },
        .{ head ++ "pub fn remap(req: burrow.ClientRequest) void {\n    if (req.header(\"A\").like(\"x\")) {}\n}", 3, "unknown test 'like'" },
        .{ head ++ "pub fn remap(req: burrow.ClientRequest) void {\n    if (req.path().exists()) {}\n}", 3, "exists() applies to header" },
        .{ head ++ "pub fn remap(req: burrow.ClientRequest) void {\n    if (req.status().eql(200)) {}\n}", 3, "status() is only available in read_response and send_response" },
        .{ head ++ "pub fn send_response(resp: burrow.ClientResponse, req: burrow.ClientRequest) void {\n    if (req.status().eql(200)) {\n        resp.rmHeader(\"A\");\n    }\n}", 3, "status() in send_response is only available on the client response" },
        .{ head ++ "pub fn send_request(sreq: burrow.ServerRequest) void {\n    sreq.setStatus(500);\n}", 3, "setStatus() is only available in read_response and send_response" },
        .{ head ++ "pub fn read_response(resp: burrow.ServerResponse) void {\n    resp.setStatus(700);\n}", 3, "outside 100-599" },
        .{ head ++ "pub fn read_response(resp: burrow.ServerResponse) void {\n    resp.setStatus(0x1F4);\n}", 3, "plain decimal" },
        .{ head ++ "pub fn read_response(resp: burrow.ServerResponse) void {\n    if (resp.status().in(599, 500)) {}\n}", 3, "is empty" },
        .{ head ++ "pub fn read_response(resp: burrow.ServerResponse) void {\n    resp.setHeader(\"A\", resp.path());\n}", 3, "only available on the client request" },
        .{ head ++ "pub fn send_request(sreq: burrow.ServerRequest, req: burrow.ClientRequest, r2: burrow.ClientRequest) void {}", 2, "already parameter 'req'" },
        .{ head ++ "pub fn remap(req: burrow.ClientRequest) void {\n    if (req.header(\"A\").exists()) |x| {}\n}", 3, "only matches(...) and matchesNoCase(...) can capture" },
        .{ head ++ "pub fn remap(req: burrow.ClientRequest) void {\n    req.setHeader(\"A\", .{ \"1\", \"2\", \"3\", \"4\", \"5\", \"6\", \"7\", \"8\", \"9\", \"10\", \"11\", \"12\", \"13\", \"14\", \"15\", \"16\", \"17\" });\n}", 3, "at most 16 parts" },
        .{ "const a = 1;\x00", 1, "NUL byte" },
    };
    for (cases) |c| {
        try expectRejected(c[0], c[1], c[2]);
    }
}

test "files over the size limit are rejected" {
    const big = try testing.allocator.alloc(u8, loader.max_source_len + 1);
    defer testing.allocator.free(big);
    @memset(big, ' ');
    try expectRejected(big, 1, "larger than");
}

test "the token patterns that make the parser recurse are rejected" {
    const head = "const burrow = @import(\"burrow\");\n";
    const body = head ++ "pub fn remap(req: burrow.ClientRequest) void {\n";
    const Case = struct { []const u8, usize, []const u8 };
    const cases = [_]Case{
        // An if as another if's unbraced body, or as an expression.
        .{ body ++ "    if (req.header(\"A\").exists()) if (req.header(\"B\").exists()) req.rmHeader(\"C\");\n}", 3, "'if' must start a statement" },
        .{ body ++ "    req.setHeader(\"A\", if (x) \"a\" else \"b\");\n}", 3, "'if' must start a statement" },
        // A fn type, whose return type can be another fn type.
        .{ head ++ "pub fn remap(req: fn () fn () void) void {}", 2, "only allowed in 'pub fn hook" },
        // A binary ! builds an error union type.
        .{ head ++ "pub fn remap(req: burrow.ClientRequest) a!b {}", 2, "'!' is only allowed as 'not'" },
        .{ body ++ "    pub const x = 1;\n}", 3, "'pub' is only allowed at the top level" },
    };
    for (cases) |c| {
        try expectRejected(c[0], c[1], c[2]);
    }
}

test "deep nesting is rejected before the parser recurses" {
    const pre = "const burrow = @import(\"burrow\");\npub fn remap(req: burrow.ClientRequest) void {\n";
    const post = "}\n";
    const leaf = "req.header(\"A\").exists()";
    var buf: std.ArrayList(u8) = .empty;
    defer buf.deinit(testing.allocator);

    // Parentheses, negations and nested blocks in a condition, and an
    // else-if chain, far past the limit.
    const shapes = [_][3][]const u8{
        .{ "if (", "(", leaf ++ ") {}\n" },
        .{ "if (", "!", leaf ++ ") {}\n" },
        .{ "if (", "{", leaf ++ ") {}\n" },
        .{ "if (" ++ leaf ++ ") {} ", "else if (" ++ leaf ++ ") {} ", "\n" },
    };
    for (shapes) |shape| {
        buf.clearRetainingCapacity();
        try buf.appendSlice(testing.allocator, pre);
        try buf.appendSlice(testing.allocator, shape[0]);
        for (0..5000) |_| {
            try buf.appendSlice(testing.allocator, shape[1]);
        }
        try buf.appendSlice(testing.allocator, shape[2]);
        try buf.appendSlice(testing.allocator, post);
        var diag: loader.Diagnostic = .{};
        try testing.expectError(error.InvalidRules, loader.load(testing.allocator, buf.items, &diag));
        try testing.expect(std.mem.indexOf(u8, diag.message(), "nest more than") != null);
    }
}

test "an else-if chain within the nesting limit loads and runs" {
    const n = 40;
    var buf: std.ArrayList(u8) = .empty;
    defer buf.deinit(testing.allocator);
    const a = testing.allocator;
    try buf.appendSlice(a, "const burrow = @import(\"burrow\");\npub fn remap(req: burrow.ClientRequest) void {\n");
    for (0..n) |i| {
        try buf.print(a, "    {s}if (req.header(\"X-K\").eql(\"{d}\")) {{ req.setHeader(\"X-Hit\", \"{d}\"); }}", .{ if (i == 0) "" else "else ", i, i });
    }
    try buf.appendSlice(a, " else { req.setHeader(\"X-Hit\", \"none\"); }\n}\n");
    var rules = try loadOk(buf.items);
    defer rules.deinit();

    for ([_][]const u8{ "0", "17", "39", "40" }) |k| {
        var host = MockHost.init(testing.allocator);
        defer host.deinit();
        try host.addField(.client_request, "X-K", k);
        _ = runRemap(&rules, &host);
        const expected = if (std.mem.eql(u8, k, "40")) "none" else k;
        try expectHeader(&host, .client_request, "X-Hit", &.{expected});
    }
}

/// A random boolean expression over headers A, B and C, rendered as DSL
/// source and evaluated directly as the reference.
const Expr = struct {
    source: std.ArrayList(u8) = .empty,

    fn gen(self: *Expr, a: std.mem.Allocator, rng: std.Random, depth: usize, eval: *const [3]bool, value: *bool) !void {
        const choice = if (depth == 0) 0 else rng.uintLessThan(u8, 5);
        switch (choice) {
            0, 1 => {
                const i = rng.uintLessThan(usize, 3);
                try self.source.print(a, "req.header(\"{c}\").exists()", .{"ABC"[i]});
                value.* = eval[i];
            },
            2 => {
                try self.source.appendSlice(a, "!");
                // Wrap so `!` applies to the whole operand.
                try self.source.appendSlice(a, "(");
                var v: bool = undefined;
                try self.gen(a, rng, depth - 1, eval, &v);
                try self.source.appendSlice(a, ")");
                value.* = !v;
            },
            else => {
                const is_and = choice == 3;
                var l: bool = undefined;
                var r: bool = undefined;
                try self.source.appendSlice(a, "(");
                try self.gen(a, rng, depth - 1, eval, &l);
                try self.source.appendSlice(a, if (is_and) " and " else " or ");
                try self.gen(a, rng, depth - 1, eval, &r);
                try self.source.appendSlice(a, ")");
                value.* = if (is_and) l and r else l or r;
            },
        }
    }
};

test "boolean conditions agree with a reference evaluator" {
    var prng: std.Random.DefaultPrng = .init(0x5eed);
    const rng = prng.random();
    const a = testing.allocator;

    for (0..300) |_| {
        const seed = rng.int(u64);
        // Generate once per assignment from the same seed, so the source is
        // identical and only the reference value changes.
        var results: [8]bool = undefined;
        var source: []u8 = &.{};
        defer a.free(source);
        for (0..8) |bits| {
            const eval = [3]bool{ bits & 1 != 0, bits & 2 != 0, bits & 4 != 0 };
            var gen_prng: std.Random.DefaultPrng = .init(seed);
            var expr: Expr = .{};
            defer expr.source.deinit(a);
            try expr.gen(a, gen_prng.random(), 4, &eval, &results[bits]);
            if (bits == 0) {
                source = try std.fmt.allocPrint(a,
                    \\const burrow = @import("burrow");
                    \\pub fn remap(req: burrow.ClientRequest) void {{
                    \\    if ({s}) {{ req.setHeader("X-R", "t"); }} else {{ req.setHeader("X-R", "f"); }}
                    \\}}
                , .{expr.source.items});
            }
        }

        var rules = try loadOk(source);
        defer rules.deinit();
        for (0..8) |bits| {
            var host = MockHost.init(a);
            defer host.deinit();
            for (0..3) |i| {
                if (bits & (cast(usize, 1) << @intCast(i)) != 0) {
                    try host.addField(.client_request, "ABC"[i..][0..1], "1");
                }
            }
            _ = runRemap(&rules, &host);
            const expected: []const u8 = if (results[bits]) "t" else "f";
            expectHeader(&host, .client_request, "X-R", &.{expected}) catch |err| {
                std.debug.print("assignment {b:0>3} for {s}\n", .{ bits, source });
                return err;
            };
        }
    }
}

test "a long flat and/or chain loads and evaluates" {
    const a = testing.allocator;
    // 500 operands: the parser builds them left-deep, one level each.
    const n = 500;
    for ([_][]const u8{ " or ", " and " }) |op| {
        var buf: std.ArrayList(u8) = .empty;
        defer buf.deinit(a);
        try buf.appendSlice(a, "const burrow = @import(\"burrow\");\npub fn remap(req: burrow.ClientRequest) void {\n    if (");
        for (0..n) |i| {
            if (i != 0) {
                try buf.appendSlice(a, op);
            }
            // The last operand differs, so it decides "or" when the rest are false.
            try buf.appendSlice(a, if (i == n - 1) "req.header(\"Last\").exists()" else "req.header(\"A\").exists()");
        }
        try buf.appendSlice(a, ") { req.setHeader(\"X-R\", \"t\"); } else { req.setHeader(\"X-R\", \"f\"); }\n}\n");
        var rules = try loadOk(buf.items);
        defer rules.deinit();

        const is_or = std.mem.eql(u8, op, " or ");
        for ([_][2]bool{ .{ false, false }, .{ false, true }, .{ true, false }, .{ true, true } }) |present| {
            var host = MockHost.init(a);
            defer host.deinit();
            if (present[0]) {
                try host.addField(.client_request, "A", "1");
            }
            if (present[1]) {
                try host.addField(.client_request, "Last", "1");
            }
            _ = runRemap(&rules, &host);
            const want = if (is_or) present[0] or present[1] else present[0] and present[1];
            try expectHeader(&host, .client_request, "X-R", &.{if (want) "t" else "f"});
        }
    }
}

test "every prefix of a valid file loads or fails cleanly" {
    for (0..doc_example.len + 1) |n| {
        var diag: loader.Diagnostic = .{};
        if (loader.load(testing.allocator, doc_example[0..n], &diag)) |rules| {
            var r = rules;
            r.deinit();
        } else |err| {
            try testing.expectEqual(error.InvalidRules, err);
            try testing.expect(1 <= diag.line);
        }
    }
}

fn loadForAllocFailure(gpa: std.mem.Allocator, source: []const u8) !void {
    var diag: loader.Diagnostic = .{};
    var rules = try loader.load(gpa, source, &diag);
    rules.deinit();
}

test "allocation failure anywhere in load leaks nothing" {
    try testing.checkAllAllocationFailures(testing.allocator, loadForAllocFailure, .{doc_example});
}

const NestingResult = struct { ok: bool = false };

fn loadAtLimit(source: []const u8, result: *NestingResult) void {
    var diag: loader.Diagnostic = .{};
    var rules = loader.load(std.heap.page_allocator, source, &diag) catch return;
    rules.deinit();
    result.ok = true;
}

test "a file at the nesting limit loads on a small stack" {
    // Every kind of nesting the pre-scan counts is used at once. The body's
    // brace is depth 1; the else-if chain at depth 1 has one link per unit
    // (the first if starts it, the first nested if extends it); each nested
    // if leaves a brace open; the innermost if then adds a paren and a run of
    // bangs. At the bangs: depth 17 + chain 15 + 16 bangs = 48.
    const a = testing.allocator;
    const leaf = "req.header(\"A\").exists()";
    const units = 15;
    var sources: [2][]u8 = undefined;
    for (&sources, [_]usize{ 16, 17 }) |*src, bangs| {
        var buf: std.ArrayList(u8) = .empty;
        errdefer buf.deinit(a);
        try buf.appendSlice(a, "const burrow = @import(\"burrow\");\npub fn remap(req: burrow.ClientRequest) void {\n");
        for (0..units) |_| {
            try buf.appendSlice(a, "if (" ++ leaf ++ ") {} else ");
        }
        for (0..units) |_| {
            try buf.appendSlice(a, "if (!(" ++ leaf ++ ")) { ");
        }
        try buf.appendSlice(a, "if (");
        try buf.appendNTimes(a, '!', bangs);
        try buf.appendSlice(a, "(((((" ++ leaf ++ ")))))) { req.setHeader(\"X-Deep\", \"1\"); }");
        for (0..units) |_| {
            try buf.appendSlice(a, " }");
        }
        try buf.appendSlice(a, "\n}\n");
        src.* = try buf.toOwnedSlice(a);
    }
    defer for (sources) |src| a.free(src);

    var diag: loader.Diagnostic = .{};
    try testing.expectError(error.InvalidRules, loader.load(a, sources[1], &diag));
    try testing.expect(std.mem.indexOf(u8, diag.message(), "nest more than") != null);

    // ATS threads default to 1 MiB stacks. Measured at this limit, a load
    // needs 32-64 KiB of stack in ReleaseSafe and 128-192 KiB in Debug, so
    // 256 KiB fails loudly if parsing or lowering grows much. The test
    // binary's static TLS comes out of the thread's stack, so it is added
    // on top.
    var result: NestingResult = .{};
    const thread = try std.Thread.spawn(.{ .stack_size = test_tls_allowance + 256 * 1024 }, loadAtLimit, .{ sources[0], &result });
    thread.join();
    if (!result.ok) {
        _ = loader.load(a, sources[0], &diag) catch {};
        std.debug.print("{d}:{d}: {s}\n", .{ diag.line, diag.column, diag.message() });
    }
    try testing.expect(result.ok);
}

/// The test runner's static TLS (about 256 KiB), which glibc carves out of
/// each thread's stack, rounded up. If a toolchain's TLS outgrows it,
/// Thread.spawn aborts on EINVAL instead of the test failing, so raise it.
const test_tls_allowance = 272 * 1024;

/// Repeats unit to fill budget between pre and post.
fn repeated(a: std.mem.Allocator, pre: []const u8, unit: []const u8, post: []const u8, budget: usize) ![]u8 {
    var buf: std.ArrayList(u8) = .empty;
    errdefer buf.deinit(a);
    try buf.appendSlice(a, pre);
    const room = budget -| (pre.len + post.len);
    for (0..room / unit.len) |_| {
        try buf.appendSlice(a, unit);
    }
    try buf.appendSlice(a, post);
    return buf.toOwnedSlice(a);
}

const SweepState = struct { loaded: usize = 0, rejected: usize = 0 };

fn sweepLoad(source: []const u8, state: *SweepState) void {
    var diag: loader.Diagnostic = .{};
    if (loader.load(std.heap.page_allocator, source, &diag)) |rules| {
        var r = rules;
        r.deinit();
        state.loaded += 1;
    } else |_| {
        state.rejected += 1;
    }
}

test "repeating any allowed token pattern in any position cannot overflow the stack" {
    // Each pattern is repeated to fill a short file and a file at the size
    // limit, in each position a rule can put it, and loaded on a thread
    // with a bounded stack: a stack overflow kills the test. The worst
    // case, nesting .{ to the limit, needs up to 256 KiB in ReleaseSafe
    // and 384-512 KiB in Debug, against ATS's 1 MiB thread stacks.
    const units = [_][]const u8{
        "(",               ")",               "{",                 "}",          "!",                               ".",                               ",",                                                ";",
        ":",               "=",               "a ",                "\"s\"",      "1 ",                              "@import",                         "and ",                                             "or ",
        "if ",             "else ",           "const ",            "pub ",       "fn ",                             "/// d\n",                         "//! d\n",                                          "a.",
        ".{",              "a(",              "a.b(",              "x: ",        "a = ",                            "!(",                              "(!",                                               "a and ",
        "a or ",           ".{.",             "@import(",          "a: {",       "{a: ",                            "x = .{",                          ".a = ",                                            "a.b.c",
        "a()(",            "a()",             ".a",                "= =",        "a!",                              "!a",                              "a.b().c(",                                         "if (a) ",
        "else {",          "fn () ",          "a: ",               "({",         "{(",                              ".{ .{",                           "a(.{",                                             "if (a) {",
        "else if (a) {} ", "if (a) {} else ", "pub fn x() void {", "const a = ", "req.header(\"A\").exists() and ", "!req.header(\"A\").exists() or ", "pub fn remap(req: burrow.ClientRequest) void {} ",
    };
    const hdr = "const burrow = @import(\"burrow\");\npub fn remap(req: burrow.ClientRequest) void {\n";
    const contexts = [_][2][]const u8{
        .{ "", "" },
        .{ hdr, "\n}\n" },
        .{ hdr ++ "if (", ") {}\n}\n" },
        .{ hdr ++ "req.setHeader(\"A\", ", ");\n}\n" },
        .{ "const burrow = @import(\"burrow\");\nconst p = burrow.plugin(\"x\", ", ");\n" },
        .{ "const burrow = @import(\"burrow\");\npub fn remap(", ") void {}" },
        .{ hdr ++ "if (req.header(\"A\").exists()) {} else ", "\n}\n" },
    };
    const usable: usize = if (@import("builtin").mode == .debug) 512 * 1024 else 256 * 1024;

    var state: SweepState = .{};
    for (contexts) |ctx| {
        for (units) |unit| {
            for ([_]usize{ 60, loader.max_source_len }) |budget| {
                const source = try repeated(testing.allocator, ctx[0], unit, ctx[1], budget);
                defer testing.allocator.free(source);
                const thread = try std.Thread.spawn(.{ .stack_size = test_tls_allowance + usable }, sweepLoad, .{ source, &state });
                thread.join();
            }
        }
    }
    try testing.expectEqual(contexts.len * units.len * 2, state.loaded + state.rejected);
}

test "every documentation example loads as a remap rule's rules file" {
    for (examples) |e| {
        var diag: loader.Diagnostic = .{};
        var rules = loader.load(testing.allocator, e.source, &diag) catch |err| {
            std.debug.print("{s}:{d}:{d}: {s}\n", .{ e.name, diag.line, diag.column, diag.message() });
            return err;
        };
        defer rules.deinit();
        loader.checkRemapRule(&rules, &diag) catch |err| {
            std.debug.print("{s}:{d}:{d}: {s}\n", .{ e.name, diag.line, diag.column, diag.message() });
            return err;
        };
    }
}

fn expectRemapRejected(source: []const u8, line: usize, column: usize, message: []const u8) !void {
    var diag: loader.Diagnostic = .{};
    var rules = try loader.load(testing.allocator, source, &diag);
    defer rules.deinit();
    try testing.expectError(error.InvalidRules, loader.checkRemapRule(&rules, &diag));
    try testing.expectEqualStrings(message, diag.message());
    try testing.expectEqual(line, diag.line);
    try testing.expectEqual(column, diag.column);
}

test "a remap rule's rules file cannot use read_request or call zig_dsl.so" {
    try expectRemapRejected(
        \\const burrow = @import("burrow");
        \\pub fn read_request(req: burrow.ClientRequest) void {
        \\    req.setHeader("X-A", "1");
        \\}
    , 2, 8, "read_request runs before remap, so a remap rule cannot use it; use remap");
    try expectRemapRejected(
        \\const burrow = @import("burrow");
        \\const me = burrow.plugin("/opt/ats/libexec/zig_dsl.so", .{"rules.zig"});
        \\pub fn remap(req: burrow.ClientRequest) void {
        \\    me.run();
        \\}
    , 2, 7, "a rules file cannot call zig_dsl.so itself");
}

test "a remap rule's rules file declares at most max_plugins plugins" {
    var buf: std.ArrayList(u8) = .empty;
    defer buf.deinit(testing.allocator);
    try buf.appendSlice(testing.allocator, "const burrow = @import(\"burrow\");\n");
    for (0..loader.max_plugins + 1) |i| {
        try buf.print(testing.allocator, "const p{d} = burrow.plugin(\"a.so\", .{{}});\n", .{i});
    }
    var msg: [64]u8 = undefined;
    try expectRemapRejected(buf.items, loader.max_plugins + 2, 7, try std.fmt.bufPrint(&msg, "a rules file may declare at most {d} plugins", .{loader.max_plugins}));
}

test "setConfig takes a literal of the setting's type, in any hook" {
    const source =
        \\const burrow = @import("burrow");
        \\
        \\pub fn remap(req: burrow.ClientRequest) void {
        \\    if (req.path().startsWith("live/")) {
        \\        burrow.setConfig("proxy.config.http.cache.http", false);
        \\        burrow.setConfig("proxy.config.http.cache.max_open_read_retries", -1);
        \\        burrow.setConfig("proxy.config.http.connect_attempts_timeout", 0x1E);
        \\    }
        \\}
        \\
        \\pub fn send_response() void {
        \\    burrow.setConfig("proxy.config.http.response_server_str", "edge");
        \\    burrow.setConfig("proxy.config.http.cache.heuristic_lm_factor", 0.5);
        \\    burrow.setConfig("proxy.config.http.background_fill_completed_threshold", 1);
        \\    burrow.setConfig("proxy.config.http.chunking_enabled", true);
        \\}
    ;
    var rules = try loadOk(source);
    defer rules.deinit();
    const c = rules.configs;
    try testing.expectEqual(cast(usize, 7), c.len);
    try testing.expectEqual(plan.findSetting("proxy.config.http.cache.http").?, c[0].setting);
    try testing.expectEqual(cast(i64, 0), c[0].value.int);
    try testing.expectEqual(cast(i64, -1), c[1].value.int);
    try testing.expectEqual(cast(i64, 30), c[2].value.int);
    try testing.expectEqual(cast(f32, 0.5), c[4].value.float);
    try testing.expectEqual(cast(f32, 1), c[5].value.float);
    try testing.expectEqual(cast(i64, 1), c[6].value.int);
    try testing.expectEqual(cast(usize, 12), rules.config_decls[3].line);
    try testing.expectEqual(cast(usize, 5), rules.config_decls[3].column);
    try testing.expectEqualStrings("proxy.config.http.response_server_str", rules.config_decls[3].name);

    var host = MockHost.init(testing.allocator);
    defer host.deinit();
    host.messages[@backingInt(Target.client_request)].path = "live/a";
    try testing.expectEqual(interp.Outcome.completed, runRemap(&rules, &host).outcome);
    var scratch: [1]u8 = undefined;
    try testing.expectEqual(interp.Outcome.completed, interp.run(MockHost, &host, rules.planFor(.send_response).?, &scratch).outcome);
    const set = host.configs_set.items;
    try testing.expectEqual(cast(usize, 7), set.len);
    try testing.expectEqualStrings("edge", set[3].value.string);
    try testing.expectEqual(cast(u8, 0), set[3].value.string.ptr[set[3].value.string.len]);
}

test "setConfig rejects unknown settings and values of the wrong type" {
    const head = "const burrow = @import(\"burrow\");\npub fn remap(req: burrow.ClientRequest) void {\n    ";
    const cases = [_]struct { []const u8, usize, []const u8 }{
        .{ head ++ "burrow.setConfig(\"\", 0);\n}", 3, "setting name is empty" },
        .{ head ++ "burrow.setConfig(\"proxy.config.future\", req.header(\"A\"));\n}", 3, "takes a number, true, false or a string literal" },
        .{ head ++ "burrow.setConfig(\"proxy.config.http.cache.http\", \"0\");\n}", 3, "takes an integer, true or false" },
        .{ head ++ "burrow.setConfig(\"proxy.config.http.cache.http\", 1.5);\n}", 3, "takes an integer, not 1.5" },
        .{ head ++ "burrow.setConfig(\"proxy.config.http.cache.http\", 9223372036854775808);\n}", 3, "out of range" },
        .{ head ++ "burrow.setConfig(\"proxy.config.http.cache.http\", -9223372036854775808);\n}", 0, "" },
        .{ head ++ "burrow.setConfig(\"proxy.config.http.cache.heuristic_lm_factor\", \"0.5\");\n}", 3, "takes a number" },
        .{ head ++ "burrow.setConfig(\"proxy.config.http.cache.heuristic_lm_factor\", 1e39);\n}", 3, "out of range" },
        .{ head ++ "burrow.setConfig(\"proxy.config.http.response_server_str\", 1);\n}", 3, "takes a string literal" },
        .{ head ++ "burrow.setConfig(\"proxy.config.http.response_server_str\", \"a\\x00b\");\n}", 3, "may not contain control characters" },
        .{ head ++ "burrow.setConfig(\"proxy.config.http.response_server_str\", \"ATS\\r\\nX-Injected: 1\");\n}", 3, "may not contain control characters" },
        .{ head ++ "burrow.setConfig(\"proxy.config.http.no_such_string\", \"a\\nb\");\n}", 3, "may not contain control characters" },
        .{ head ++ "burrow.setConfig(\"proxy.config.http.response_server_str\", req.header(\"A\"));\n}", 3, "takes a string literal" },
        .{ head ++ "burrow.setConfig(\"proxy.config.http.cache.http\");\n}", 3, "takes 2 argument(s), not 1" },
        .{ head ++ "burrow.setConfg(\"proxy.config.http.cache.http\", 0);\n}", 3, "unknown function 'burrow.setConfg'" },
        .{ head ++ "burrow.setConfig(\"proxy.config.http.cache.http\", - 1 - 1);\n}", 3, "only allowed as the sign of a number" },
        .{ head ++ "burrow.setConfig(\"proxy.config.http.cache.http\", --1);\n}", 3, "only allowed as the sign of a number" },
        .{ head ++ "if (req.header(\"A\").eql(-1)) {}\n}", 3, "expected a string literal" },
    };
    for (cases) |c| {
        if (c[1] == 0) {
            // The most negative i64 is a valid value.
            var rules = try loadOk(c[0]);
            rules.deinit();
            continue;
        }
        try expectRejected(c[0], c[1], c[2]);
    }
}

test "setConfig loads a setting the table doesn't have, typed by its literal" {
    const source =
        \\const burrow = @import("burrow");
        \\pub fn remap() void {
        \\    burrow.setConfig("proxy.config.future.count", -3);
        \\    burrow.setConfig("proxy.config.future.ratio", 0.25);
        \\    burrow.setConfig("proxy.config.future.name", "x");
        \\    burrow.setConfig("proxy.config.future.flag", true);
        \\    burrow.setConfig("proxy.config.diags.debug.enabled", 1);
        \\}
    ;
    var rules = try loadOk(source);
    defer rules.deinit();
    const c = rules.configs;
    try testing.expectEqual(cast(usize, 5), c.len);
    for (c) |set| {
        try testing.expectEqual(@as(?u16, null), set.setting);
    }
    try testing.expectEqual(cast(i64, -3), c[0].value.int);
    try testing.expectEqual(cast(f32, 0.25), c[1].value.float);
    try testing.expectEqualStrings("x", rules.planFor(.remap).?.strings[c[2].value.string]);
    try testing.expectEqual(cast(i64, 1), c[3].value.int);
    try testing.expectEqualStrings("proxy.config.diags.debug.enabled", rules.config_decls[4].name);
    try testing.expectEqual(cast(usize, 7), rules.config_decls[4].line);
}

test "URL accessors and setters" {
    const source =
        \\const burrow = @import("burrow");
        \\
        \\pub fn remap(req: burrow.ClientRequest) void {
        \\    if (req.path().startsWith("api/v1/") and req.query().contains("debug=1")) {
        \\        req.setPath(.{ "/v2/", req.header("X-Rest") });
        \\        req.setQuery("");
        \\    } else if (req.scheme().eql("http") and req.port().eql("80")) {
        \\        req.setHost("origin-b.example");
        \\        req.setPort(8080);
        \\        req.setScheme("https");
        \\    }
        \\    req.setHeader("X-Url", .{ req.scheme(), "://", req.host(), ":", req.port(), "/", req.path(), "?", req.query() });
        \\}
    ;
    var rules = try loadOk(source);
    defer rules.deinit();

    var host = MockHost.init(testing.allocator);
    defer host.deinit();
    const req = &host.messages[@backingInt(Target.client_request)];
    req.path = "api/v1/users";
    req.query = "debug=1&x=2";
    try host.addField(.client_request, "X-Rest", "users");
    const result = runRemap(&rules, &host);
    try testing.expectEqual(interp.Outcome.completed, result.outcome);
    try testing.expectEqual(interp.RemapStatus.did_remap, result.remap_status);
    try testing.expectEqualStrings("v2/users", req.path);
    try testing.expectEqualStrings("", req.query);

    var other = MockHost.init(testing.allocator);
    defer other.deinit();
    _ = runRemap(&rules, &other);
    var buf: [1][]const u8 = undefined;
    try testing.expectEqualStrings("https://origin-b.example:8080/?", other.values(.client_request, "X-Url", &buf)[0]);
}

test "URL setters are checked when the rules load" {
    const head = "const burrow = @import(\"burrow\");\n";
    const remap = head ++ "pub fn remap(req: burrow.ClientRequest) void {\n    ";
    const cases = [_]struct { []const u8, usize, []const u8 }{
        .{ head ++ "pub fn send_request(sreq: burrow.ServerRequest) void {\n    sreq.setPath(\"a\");\n}", 3, "only available in remap" },
        .{ head ++ "pub fn send_response(resp: burrow.ClientResponse, req: burrow.ClientRequest) void {\n    req.setHost(\"a\");\n}", 3, "only available in remap" },
        .{ remap ++ "req.setPath(\"a b\");\n}", 3, "can't be this part of a URL" },
        .{ remap ++ "req.setPath(\"a?b=1\");\n}", 3, "can't be this part of a URL" },
        .{ remap ++ "req.setHost(\"\");\n}", 3, "can't be this part of a URL" },
        .{ remap ++ "req.setHost(\"a.example:8080\");\n}", 3, "can't be this part of a URL" },
        .{ remap ++ "req.setQuery(\"a#b\");\n}", 3, "can't be this part of a URL" },
        .{ remap ++ "req.setScheme(\"ftp\");\n}", 3, "setScheme takes \"http\" or \"https\"" },
        .{ remap ++ "req.setScheme(req.header(\"X\"));\n}", 3, "setScheme takes \"http\" or \"https\"" },
        .{ remap ++ "req.setPort(0);\n}", 3, "outside 1-65535" },
        .{ remap ++ "req.setPort(65536);\n}", 3, "outside 1-65535" },
        .{ remap ++ "req.setPort(0x50);\n}", 3, "plain decimal" },
        .{ remap ++ "req.setPort(req.header(\"X\"));\n}", 3, "takes a port number" },
        .{ remap ++ "req.setPath(\"a\", \"b\");\n}", 3, "takes 1 argument(s), not 2" },
        .{ head ++ "pub fn send_request(sreq: burrow.ServerRequest) void {\n    if (sreq.query().eql(\"a\")) {}\n}", 3, "only available on the client request" },
    };
    for (cases) |c| {
        try expectRejected(c[0], c[1], c[2]);
    }
}

test "redirect in remap and in the response hooks" {
    const source =
        \\const burrow = @import("burrow");
        \\
        \\pub fn remap(req: burrow.ClientRequest) void {
        \\    if (req.scheme().eql("http")) {
        \\        req.redirect(308, .{ "https://", req.header("Host"), "/", req.path() });
        \\    }
        \\    req.setHeader("X-Not-Redirected", "1");
        \\}
        \\
        \\pub fn send_response(resp: burrow.ClientResponse) void {
        \\    if (resp.status().eql(404)) {
        \\        resp.redirect(303, "https://www.example.com/missing");
        \\    }
        \\}
    ;
    var rules = try loadOk(source);
    defer rules.deinit();

    var host = MockHost.init(testing.allocator);
    defer host.deinit();
    host.messages[@backingInt(Target.client_request)].path = "a/b";
    try host.addField(.client_request, "Host", "www.example.com");
    const result = runRemap(&rules, &host);
    try testing.expectEqual(interp.RemapStatus.did_remap, result.remap_status);
    try testing.expectEqual(@as(?u16, 308), host.redirect_status);
    try testing.expectEqualStrings("https://www.example.com/a/b", host.redirect_location.items);
    var buf: [2][]const u8 = undefined;
    try testing.expectEqual(cast(usize, 0), host.values(.client_request, "X-Not-Redirected", &buf).len);

    host.messages[@backingInt(Target.client_response)].status = 404;
    var scratch: [64]u8 = undefined;
    _ = interp.run(MockHost, &host, rules.planFor(.send_response).?, &scratch);
    try testing.expectEqual(cast(u16, 303), host.messages[@backingInt(Target.client_response)].status);
    try testing.expectEqualStrings("https://www.example.com/missing", host.values(.client_response, "Location", &buf)[0]);
}

test "a response redirect built from the request refuses targets naming another site" {
    const source =
        \\const burrow = @import("burrow");
        \\
        \\pub const on_error = .fail_open;
        \\
        \\pub fn send_response(resp: burrow.ClientResponse, req: burrow.ClientRequest) void {
        \\    resp.redirect(302, .{ "/", req.queryParam("next") });
        \\}
    ;
    var rules = try loadOk(source);
    defer rules.deinit();

    const cases = [_]struct { []const u8, ?[]const u8 }{
        .{ "next=a/b", "/a/b" },
        .{ "next=/evil.example/", null },
        .{ "next=\\evil.example/", null },
    };
    for (cases) |c| {
        var host = MockHost.init(testing.allocator);
        defer host.deinit();
        host.messages[@backingInt(Target.client_request)].query = c[0];
        host.messages[@backingInt(Target.client_response)].status = 404;
        var scratch: [64]u8 = undefined;
        _ = interp.run(MockHost, &host, rules.planFor(.send_response).?, &scratch);
        var buf: [2][]const u8 = undefined;
        const location = host.values(.client_response, "Location", &buf);
        if (c[1]) |expected| {
            try testing.expectEqual(cast(u16, 302), host.messages[@backingInt(Target.client_response)].status);
            try testing.expectEqualStrings(expected, location[0]);
        } else {
            // Refused before anything changed: no Location, and the status
            // is still the origin's.
            try testing.expectEqual(@as(?anyerror, error.InvalidUrlValue), host.last_error);
            try testing.expectEqual(cast(u16, 404), host.messages[@backingInt(Target.client_response)].status);
            try testing.expectEqual(cast(usize, 0), location.len);
        }
    }
}

test "redirect is checked when the rules load" {
    const head = "const burrow = @import(\"burrow\");\n";
    const remap = head ++ "pub fn remap(req: burrow.ClientRequest) void {\n    ";
    const cases = [_]struct { []const u8, usize, []const u8 }{
        .{ remap ++ "req.redirect(303, \"https://a/\");\n}", 3, "301, 302, 307 or 308, not 303" },
        .{ remap ++ "req.redirect(200, \"https://a/\");\n}", 3, "not 200" },
        .{ remap ++ "req.redirect(301, \"https://a/ b\");\n}", 3, "or contain spaces" },
        .{ remap ++ "req.redirect(301, \"\");\n}", 3, "a redirect target can't" },
        .{ remap ++ "req.redirect(301, \"//evil.example/\");\n}", 3, "start with \"//\"" },
        .{ remap ++ "req.redirect(301, \"https:evil.example\");\n}", 3, "a scheme without" },
        .{ remap ++ "req.redirect(301, \"ftp://www.example.com/\");\n}", 3, "a scheme other than http or https" },
        .{ remap ++ "req.redirect(301, \"https://a.example@evil.example/\");\n}", 3, "a user before the host" },
        .{ head ++ "pub fn send_response(resp: burrow.ClientResponse) void {\n    resp.redirect(302, \"/\\\\evil.example\");\n}", 3, "backslashes" },
        .{ head ++ "pub fn read_response(resp: burrow.ServerResponse) void {\n    resp.redirect(302, \"//evil.example/\");\n}", 3, "start with \"//\"" },
        .{ remap ++ "req.redirect(\"https://a/\");\n}", 3, "takes 2 argument(s), not 1" },
        .{ head ++ "pub fn send_response(resp: burrow.ClientResponse) void {\n    resp.redirect(304, \"/a\");\n}", 3, "not 304" },
        .{ head ++ "pub fn send_request(sreq: burrow.ServerRequest) void {\n    sreq.redirect(301, \"/a\");\n}", 3, "redirect() is available on the client request in remap" },
        .{ head ++ "pub fn send_response(resp: burrow.ClientResponse, req: burrow.ClientRequest) void {\n    req.redirect(301, \"/a\");\n}", 3, "redirect() is available on the client request in remap" },
    };
    for (cases) |c| {
        try expectRejected(c[0], c[1], c[2]);
    }
}

test "patterns: conditions, captures that outlive URL changes, nesting" {
    const source =
        \\const burrow = @import("burrow");
        \\
        \\pub fn remap(req: burrow.ClientRequest) void {
        \\    if (req.path().matches("^v1/(.*)$")) |m| {
        \\        req.setPath(.{ "v2/", m.group(1) });
        \\        req.setHeader("X-Old", m.group(1));
        \\    }
        \\    if (req.header("User-Agent").matchesNoCase("bot") and !req.method().matches("^P")) {
        \\        req.setHeader("X-Bot", "1");
        \\    }
        \\    if (req.host().matches("^(www)\\.(.*)$")) |h| {
        \\        if (req.path().matches("^v2/(\\w+)(/x)?")) |p| {
        \\            req.setHeader("X-Nested", .{ h.group(2), ":", p.group(1), ":", h.group(1), ":", p.group(2) });
        \\        }
        \\    } else if (req.host().matches("(.)")) |other| {
        \\        req.setHeader("X-Other", other.group(0));
        \\    }
        \\}
    ;
    var rules = try loadOk(source);
    defer rules.deinit();
    try testing.expectEqual(cast(usize, 6), rules.regexes.len);

    var buf: [2][]const u8 = undefined;
    {
        var host = MockHost.init(testing.allocator);
        defer host.deinit();
        const req = &host.messages[@backingInt(Target.client_request)];
        req.path = "v1/items/7";
        req.host = "www.example.com";
        try host.addField(.client_request, "User-Agent", "GoogleBot/2.1");
        const result = runRemap(&rules, &host);
        try testing.expectEqual(interp.Outcome.completed, result.outcome);
        try testing.expectEqualStrings("v2/items/7", req.path);
        // The capture is the client's path, though the path changed after it.
        try testing.expectEqualStrings("items/7", host.values(.client_request, "X-Old", &buf)[0]);
        try testing.expectEqualStrings("1", host.values(.client_request, "X-Bot", &buf)[0]);
        // A group that took no part in the match is "".
        try testing.expectEqualStrings("example.com:items:www:", host.values(.client_request, "X-Nested", &buf)[0]);
        try testing.expectEqual(cast(usize, 0), host.values(.client_request, "X-Other", &buf).len);
    }
    {
        var host = MockHost.init(testing.allocator);
        defer host.deinit();
        const req = &host.messages[@backingInt(Target.client_request)];
        req.path = "v3/a";
        req.method = "POST";
        try host.addField(.client_request, "User-Agent", "bot");
        _ = runRemap(&rules, &host);
        try testing.expectEqualStrings("v3/a", req.path);
        try testing.expectEqual(cast(usize, 0), host.values(.client_request, "X-Bot", &buf).len);
        try testing.expectEqualStrings("e", host.values(.client_request, "X-Other", &buf)[0]);
    }
}

test "patterns fail the op on backtracking limits and header-breaking captures" {
    const source =
        \\const burrow = @import("burrow");
        \\
        \\pub fn remap(req: burrow.ClientRequest) void {
        \\    if (req.path().matches("^(a+)+$")) {
        \\        req.setHeader("X-Never", "1");
        \\    }
        \\    if (req.header("X-In").matches("^(.*)$")) |m| {
        \\        req.setHeader("X-Copy", m.group(1));
        \\    }
        \\    req.setHeader("X-After", "1");
        \\}
    ;
    var rules = try loadOk(source);
    defer rules.deinit();
    var buf: [2][]const u8 = undefined;
    {
        var host = MockHost.init(testing.allocator);
        defer host.deinit();
        var long: [64]u8 = @splat('a');
        long[63] = 'b';
        host.messages[@backingInt(Target.client_request)].path = &long;
        const result = runRemap(&rules, &host);
        try testing.expectEqual(interp.Outcome.failed_closed, result.outcome);
        try testing.expectEqual(@as(?anyerror, error.RegexMatchFailed), host.last_error);
        try testing.expectEqual(cast(usize, 0), host.values(.client_request, "X-After", &buf).len);
    }
    {
        // "." matches a NUL (whether it matches a CR depends on how PCRE2 was
        // built), so it reaches the capture, and building a header from it
        // fails.
        var host = MockHost.init(testing.allocator);
        defer host.deinit();
        try host.addField(.client_request, "X-In", "a\x00X-Injected: 1");
        const result = runRemap(&rules, &host);
        try testing.expectEqual(interp.Outcome.failed_closed, result.outcome);
        try testing.expectEqual(@as(?anyerror, error.InvalidHeaderValue), host.last_error);
        try testing.expectEqual(cast(usize, 0), host.values(.client_request, "X-Copy", &buf).len);
    }
}

test "patterns and captures are checked when the rules load" {
    const head = "const burrow = @import(\"burrow\");\npub fn remap(req: burrow.ClientRequest) void {\n    ";
    const cases = [_]struct { []const u8, usize, []const u8 }{
        .{ head ++ "if (req.path().matches(\"a(b\")) {}\n}", 3, "invalid pattern at offset 3: missing closing parenthesis" },
        .{ head ++ "if (req.path().matches(\"(a)(b)(c)(d)(e)(f)(g)(h)(i)(j)\")) {}\n}", 3, "at most 9 capture groups" },
        .{ head ++ "if (req.path().matches(\"a\\\\Cb\")) {}\n}", 3, "invalid pattern" },
        .{ head ++ "if (req.path().matches(req.host())) {}\n}", 3, "a pattern is a string literal" },
        .{ head ++ "if (req.path().matches(\"(a)\")) |m| {\n        req.setHeader(\"X\", m.group(2));\n    }\n}", 4, "has 1 capture group(s), so group takes 0 to 1" },
        .{ head ++ "if (req.path().matches(\"(a)\")) |m| {\n        req.setHeader(\"X\", m.group(\"1\"));\n    }\n}", 4, "group takes a number from 0 to 1" },
        .{ head ++ "if (req.path().matches(\"(a)\")) |m| {\n        req.setHeader(\"X\", m.text());\n    }\n}", 4, "a capture has only group(n)" },
        .{ head ++ "if (req.path().matches(\"(a)\")) |m| {\n        req.setHeader(\"X\", \"1\");\n    }\n}", 3, "capture 'm' is never used" },
        .{ head ++ "if (req.path().matches(\"(a)\")) |_| {\n        req.setHeader(\"X\", \"1\");\n    }\n}", 3, "drop |_|" },
        .{ head ++ "if (!req.path().matches(\"(a)\")) |m| {\n        req.setHeader(\"X\", m.group(1));\n    }\n}", 3, "only a single matches(...) test can capture" },
        .{ head ++ "if (req.path().matches(\"(a)\") or req.path().eql(\"b\")) |m| {\n        req.setHeader(\"X\", m.group(1));\n    }\n}", 3, "only a single matches(...) test can capture" },
        .{ head ++ "if (req.path().eql(\"a\")) |m| {\n        req.setHeader(\"X\", m.group(1));\n    }\n}", 3, "only matches(...) and matchesNoCase(...) can capture" },
        .{ head ++ "if (req.path().matches(\"(a)\")) |req| {\n        req.setHeader(\"X\", req.group(1));\n    }\n}", 3, "'req' is already declared" },
        .{ head ++ "if (req.path().matches(\"(a)\")) |m| {\n        if (m.group(1).eql(\"a\")) {}\n        req.setHeader(\"X\", m.group(1));\n    }\n}", 4, "'m' holds captures; use m.group(n) as part of a value" },
        .{ head ++ "if (req.path().matches(\"(a)\")) |m| {\n        req.setHeader(\"X\", m.group(1));\n    }\n    req.setHeader(\"Y\", m.group(1));\n}", 6, "'m' is not a parameter of remap" },
        .{ head ++ "if (req.path().matches(\"(a)\")) |*m| {\n        req.setHeader(\"X\", m.group(1));\n    }\n}", 3, "'*' is not allowed" },
        .{ head ++ "req.setHeader(\"X\", \"a\" | \"b\");\n}", 3, "'|' is only allowed around a capture" },
        .{ head ++ "req.setHeader(\"X\", \"a\") | 1;\n}", 3, "a capture is written `) |name| {`" },
        .{ head ++ "if (req.path().matches(\"(a)\")) |a| {\n" ++
            "        if (req.path().matches(\"(a)\")) |b| {\n" ++
            "            if (req.path().matches(\"(a)\")) |c| {\n" ++
            "                if (req.path().matches(\"(a)\")) |d| {\n" ++
            "                    if (req.path().matches(\"(a)\")) |e| {\n" ++
            "                        req.setHeader(\"X\", .{ a.group(1), b.group(1), c.group(1), d.group(1), e.group(1) });\n" ++
            "                    }\n                }\n            }\n        }\n    }\n}", 7, "captures nest at most 4 deep" },
    };
    for (cases) |c| {
        try expectRejected(c[0], c[1], c[2]);
    }
}

fn v4Client(a: u8, b: u8, c: u8, d: u8, text: []const u8) interp.ConnAddr {
    var addr: interp.ConnAddr = .{ .v4 = true, .bytes = @splat(0), .text = text };
    addr.bytes[0..4].* = .{ a, b, c, d };
    return addr;
}

test "clientIp: ranges, text tests and values" {
    const source =
        \\const burrow = @import("burrow");
        \\
        \\pub fn remap(req: burrow.ClientRequest) void {
        \\    if (req.clientIp().inCidr(.{ "10.0.0.0/8", "192.168.201.0/24", "2001:db8::/32", "203.0.113.7" })) {
        \\        req.setHeader("X-Internal", "1");
        \\    }
        \\    if (req.clientIp().inCidr("172.16.0.0/12")) {
        \\        req.setHeader("X-Private", "1");
        \\    }
        \\    if (req.clientIp().startsWith("10.")) {
        \\        req.setHeader("X-Ten", "1");
        \\    }
        \\    req.setHeader("X-Client", .{ "ip=", req.clientIp() });
        \\}
        \\
        \\pub fn send_response(resp: burrow.ClientResponse, req: burrow.ClientRequest) void {
        \\    if (req.clientIp().matches("^192\\.168\\.")) {
        \\        resp.setHeader("X-Lan", "1");
        \\    }
        \\}
    ;
    var rules = try loadOk(source);
    defer rules.deinit();
    var buf: [2][]const u8 = undefined;

    const Case = struct { addr: ?interp.ConnAddr, internal: bool, private: bool, ten: bool, client: []const u8 };
    var v6: interp.ConnAddr = .{ .v4 = false, .bytes = @splat(0), .text = "2001:db8::1" };
    v6.bytes[0..4].* = .{ 0x20, 0x01, 0x0d, 0xb8 };
    v6.bytes[15] = 1;
    var v6_out = v6;
    v6_out.bytes[3] = 0xb9;
    v6_out.text = "2001:db9::1";
    const cases = [_]Case{
        .{ .addr = v4Client(10, 1, 2, 3, "10.1.2.3"), .internal = true, .private = false, .ten = true, .client = "ip=10.1.2.3" },
        .{ .addr = v4Client(192, 168, 201, 9, "192.168.201.9"), .internal = true, .private = false, .ten = false, .client = "ip=192.168.201.9" },
        .{ .addr = v4Client(192, 168, 202, 9, "192.168.202.9"), .internal = false, .private = false, .ten = false, .client = "ip=192.168.202.9" },
        .{ .addr = v4Client(172, 31, 255, 255, "172.31.255.255"), .internal = false, .private = true, .ten = false, .client = "ip=172.31.255.255" },
        .{ .addr = v4Client(172, 32, 0, 0, "172.32.0.0"), .internal = false, .private = false, .ten = false, .client = "ip=172.32.0.0" },
        .{ .addr = v4Client(203, 0, 113, 7, "203.0.113.7"), .internal = true, .private = false, .ten = false, .client = "ip=203.0.113.7" },
        .{ .addr = v4Client(203, 0, 113, 8, "203.0.113.8"), .internal = false, .private = false, .ten = false, .client = "ip=203.0.113.8" },
        .{ .addr = v6, .internal = true, .private = false, .ten = false, .client = "ip=2001:db8::1" },
        .{ .addr = v6_out, .internal = false, .private = false, .ten = false, .client = "ip=2001:db9::1" },
        // A transaction with no client address matches no range and builds "".
        .{ .addr = null, .internal = false, .private = false, .ten = false, .client = "ip=" },
    };
    for (cases) |c| {
        var host = MockHost.init(testing.allocator);
        defer host.deinit();
        host.client_addr = c.addr;
        const result = runRemap(&rules, &host);
        try testing.expectEqual(interp.Outcome.completed, result.outcome);
        try testing.expectEqual(cast(usize, @intFromBool(c.internal)), host.values(.client_request, "X-Internal", &buf).len);
        try testing.expectEqual(cast(usize, @intFromBool(c.private)), host.values(.client_request, "X-Private", &buf).len);
        try testing.expectEqual(cast(usize, @intFromBool(c.ten)), host.values(.client_request, "X-Ten", &buf).len);
        try testing.expectEqualStrings(c.client, host.values(.client_request, "X-Client", &buf)[0]);
    }

    var host = MockHost.init(testing.allocator);
    defer host.deinit();
    host.client_addr = v4Client(192, 168, 0, 1, "192.168.0.1");
    var scratch: [64]u8 = undefined;
    _ = interp.run(MockHost, &host, rules.planFor(.send_response).?, &scratch);
    try testing.expectEqualStrings("1", host.values(.client_response, "X-Lan", &buf)[0]);
}

test "prefix: the client address cut to a prefix, as text in tests and values" {
    const source =
        \\const burrow = @import("burrow");
        \\
        \\pub fn remap(req: burrow.ClientRequest) void {
        \\    req.setHeader("X-Net", req.clientIp().prefix(24, 48));
        \\    req.setHeader("X-Wide", .{ "net=", req.clientIp().prefix(8, 16) });
        \\    if (req.clientIp().prefix(16, 32).eql("192.168.0.0")) {
        \\        req.setHeader("X-Lan", "1");
        \\    }
        \\    if (req.clientIp().prefix(0, 32).oneOf(.{ "2001:db8::", "0.0.0.0" })) {
        \\        req.setHeader("X-Doc", "1");
        \\    }
        \\}
    ;
    var rules = try loadOk(source);
    defer rules.deinit();
    var buf: [2][]const u8 = undefined;

    var v6: interp.ConnAddr = .{ .v4 = false, .bytes = @splat(0), .text = "2001:db8:abcd:12::1" };
    v6.bytes[0..8].* = .{ 0x20, 0x01, 0x0d, 0xb8, 0xab, 0xcd, 0, 0x12 };
    v6.bytes[15] = 1;
    const Case = struct { description: []const u8, addr: ?interp.ConnAddr, net: []const u8, wide: []const u8, is_lan: bool, is_doc: bool };
    for ([_]Case{
        .{ .description = "IPv4 on a LAN", .addr = v4Client(192, 168, 201, 9, "192.168.201.9"), .net = "192.168.201.0", .wide = "net=192.0.0.0", .is_lan = true, .is_doc = true },
        .{ .description = "IPv4 elsewhere", .addr = v4Client(10, 1, 2, 3, "10.1.2.3"), .net = "10.1.2.0", .wide = "net=10.0.0.0", .is_lan = false, .is_doc = true },
        .{ .description = "IPv6", .addr = v6, .net = "2001:db8:abcd::", .wide = "net=2001::", .is_lan = false, .is_doc = true },
        // No address: missing, as a value is empty and no test matches.
        .{ .description = "no address", .addr = null, .net = "", .wide = "net=", .is_lan = false, .is_doc = false },
    }) |c| {
        errdefer std.debug.print("case: {s}\n", .{c.description});
        var host = MockHost.init(testing.allocator);
        defer host.deinit();
        host.client_addr = c.addr;
        try testing.expectEqual(interp.Outcome.completed, runRemap(&rules, &host).outcome);
        const net = host.values(.client_request, "X-Net", &buf);
        try testing.expectEqualStrings(c.net, if (net.len == 0) "" else net[0]);
        try testing.expectEqualStrings(c.wide, host.values(.client_request, "X-Wide", &buf)[0]);
        try testing.expectEqual(cast(usize, @intFromBool(c.is_lan)), host.values(.client_request, "X-Lan", &buf).len);
        try testing.expectEqual(cast(usize, @intFromBool(c.is_doc)), host.values(.client_request, "X-Doc", &buf).len);
    }
}

test "prefix: refused unless on an address, with bits that fit" {
    const head = "const burrow = @import(\"burrow\");\n\npub fn remap(req: burrow.ClientRequest) void {\n    ";
    const cases = .{
        .{ head ++ "req.setHeader(\"X\", req.clientIp().prefix(33, 48));\n}", 4, "an IPv4 prefix is at most 32 bits, not 33" },
        .{ head ++ "req.setHeader(\"X\", req.clientIp().prefix(24, 129));\n}", 4, "an IPv6 prefix is at most 128 bits, not 129" },
        .{ head ++ "req.setHeader(\"X\", req.clientIp().prefix(24));\n}", 4, "prefix takes the bits to keep of an IPv4 address and of an IPv6 one" },
        .{ head ++ "req.setHeader(\"X\", req.clientIp().prefix(-1, 48));\n}", 4, "an IPv4 prefix takes a plain decimal number" },
        .{ head ++ "req.setHeader(\"X\", req.path().prefix(24, 48));\n}", 4, "prefix() applies to an address" },
        .{ head ++ "req.setHeader(\"X\", req.prefix(24, 48));\n}", 4, "prefix() applies to an address" },
        .{ head ++ "if (req.clientIp().prefix(24, 48).inCidr(\"10.0.0.0/8\")) {}\n}", 4, "inCidr() applies to an address" },
        .{ head ++ "if (req.clientIp().prefix(24, 48).exists()) {}\n}", 4, "exists() applies to" },
        .{ head ++ "req.setHeader(\"X\", burrow.serverIp().prefix(24, 48));\n}", 4, "addresses of its connections to parents" },
    };
    inline for (cases) |c| {
        try expectRejected(c[0], c[1], c[2]);
    }
}

test "setPluginCntl chooses where clientIp takes the address from" {
    const source =
        \\const burrow = @import("burrow");
        \\
        \\pub fn remap(req: burrow.ClientRequest) void {
        \\    req.setHeader("X-Peer", req.clientIp());
        \\    if (req.header("X-Source").eql("proxy")) {
        \\        burrow.setPluginCntl(.inbound_ip_source, .proxy);
        \\    }
        \\    if (req.header("X-Source").eql("plugin")) {
        \\        burrow.setPluginCntl(.inbound_ip_source, .plugin);
        \\    }
        \\    req.setHeader("X-Client", req.clientIp());
        \\    if (req.clientIp().inCidr("10.0.0.0/8")) {
        \\        req.setHeader("X-Ten", "1");
        \\    }
        \\}
        \\
        \\pub fn send_response(resp: burrow.ClientResponse, req: burrow.ClientRequest) void {
        \\    resp.setHeader("X-Later", req.clientIp());
        \\}
    ;
    var rules = try loadOk(source);
    defer rules.deinit();
    var buf: [2][]const u8 = undefined;

    const Case = struct { description: []const u8, source: ?[]const u8, client: []const u8, is_ten: bool };
    const cases = [_]Case{
        .{ .description = "the connection's address by default", .source = null, .client = "192.0.2.7", .is_ten = false },
        .{ .description = "the PROXY protocol header's", .source = "proxy", .client = "10.1.2.3", .is_ten = true },
        .{ .description = "a plugin's verified address, here none", .source = "plugin", .client = "", .is_ten = false },
    };
    for (cases) |c| {
        errdefer std.debug.print("case: {s}\n", .{c.description});
        var host = MockHost.init(testing.allocator);
        defer host.deinit();
        host.client_addr = v4Client(192, 0, 2, 7, "192.0.2.7");
        host.proxy_addr = v4Client(10, 1, 2, 3, "10.1.2.3");
        if (c.source) |src| try host.addField(.client_request, "X-Source", src);
        try testing.expectEqual(interp.Outcome.completed, runRemap(&rules, &host).outcome);
        try testing.expectEqualStrings("192.0.2.7", host.values(.client_request, "X-Peer", &buf)[0]);
        try testing.expectEqualStrings(c.client, host.values(.client_request, "X-Client", &buf)[0]);
        try testing.expectEqual(cast(usize, @intFromBool(c.is_ten)), host.values(.client_request, "X-Ten", &buf).len);
        // The source holds for the rest of the transaction.
        var scratch: [64]u8 = undefined;
        _ = interp.run(MockHost, &host, rules.planFor(.send_response).?, &scratch);
        try testing.expectEqualStrings(c.client, host.values(.client_response, "X-Later", &buf)[0]);
    }
}

test "setEffectiveAddress gives clientIp the address, when it is one" {
    const source =
        \\const burrow = @import("burrow");
        \\
        \\pub fn remap(req: burrow.ClientRequest) void {
        \\    req.setEffectiveAddress(req.header("X-Real-IP"));
        \\    req.setHeader("X-Client", .{ "ip=", req.clientIp() });
        \\}
        \\
        \\pub fn send_response(resp: burrow.ClientResponse, req: burrow.ClientRequest) void {
        \\    resp.setHeader("X-Later", .{ "ip=", req.clientIp() });
        \\}
    ;
    var rules = try loadOk(source);
    defer rules.deinit();
    var buf: [2][]const u8 = undefined;

    const Case = struct { description: []const u8, real_ip: ?[]const u8, client: []const u8 };
    const cases = [_]Case{
        .{ .description = "an IPv4 address", .real_ip = "198.51.100.9", .client = "ip=198.51.100.9" },
        .{ .description = "an IPv6 address", .real_ip = "2001:db8::9", .client = "ip=2001:db8::9" },
        .{ .description = "no header leaves the connection's", .real_ip = null, .client = "ip=192.0.2.7" },
        .{ .description = "not an address leaves the connection's", .real_ip = "198.51.100.9:443", .client = "ip=192.0.2.7" },
    };
    for (cases) |c| {
        errdefer std.debug.print("case: {s}\n", .{c.description});
        var host = MockHost.init(testing.allocator);
        defer host.deinit();
        host.client_addr = v4Client(192, 0, 2, 7, "192.0.2.7");
        if (c.real_ip) |ip| try host.addField(.client_request, "X-Real-IP", ip);
        try testing.expectEqual(interp.Outcome.completed, runRemap(&rules, &host).outcome);
        try testing.expectEqualStrings(c.client, host.values(.client_request, "X-Client", &buf)[0]);
        var scratch: [64]u8 = undefined;
        _ = interp.run(MockHost, &host, rules.planFor(.send_response).?, &scratch);
        try testing.expectEqualStrings(c.client, host.values(.client_response, "X-Later", &buf)[0]);
    }
}

test "setEffectiveAddress is checked when the rules load" {
    const head = "const burrow = @import(\"burrow\");\n";
    const remap = head ++ "pub fn remap(req: burrow.ClientRequest) void {\n";
    const cases = [_]struct { []const u8, usize, []const u8 }{
        .{ remap ++ "    req.setEffectiveAddress(\"10.0.0.0/8\");\n}", 3, "an IPv4 or IPv6 address, without a port or prefix" },
        .{ remap ++ "    req.setEffectiveAddress(\"localhost\");\n}", 3, "an IPv4 or IPv6 address, without a port or prefix" },
        .{ head ++ "pub fn send_request(req: burrow.ClientRequest) void {\n    req.setEffectiveAddress(\"10.0.0.1\");\n}", 3, "only available on the client request in remap" },
        .{ head ++ "pub fn send_request(sreq: burrow.ServerRequest) void {\n    sreq.setEffectiveAddress(\"10.0.0.1\");\n}", 3, "only available on the client request in remap" },
    };
    for (cases) |c| {
        try expectRejected(c[0], c[1], c[2]);
    }
}

test "setPluginCntl is checked when the rules load" {
    const head = "const burrow = @import(\"burrow\");\npub fn remap(req: burrow.ClientRequest) void {\n    ";
    const cases = [_]struct { []const u8, usize, []const u8 }{
        .{ head ++ "burrow.setPluginCntl(.timezone, .gmt);\n}", 3, "burrow's times are always UTC" },
        .{ head ++ "burrow.setPluginCntl(.inbound_ip_source, .forwarded);\n}", 3, ".inbound_ip_source is .peer, .proxy or .plugin" },
        .{ head ++ "burrow.setPluginCntl(.inbound_ip_source, \"proxy\");\n}", 3, ".inbound_ip_source is .peer, .proxy or .plugin" },
        .{ head ++ "burrow.setPluginCntl(.ip_source, .proxy);\n}", 3, "setPluginCntl takes a control: .inbound_ip_source or .timezone" },
        .{ head ++ "burrow.setPluginCntl(.inbound_ip_source);\n}", 3, "takes 2 argument(s), not 1" },
    };
    for (cases) |c| {
        try expectRejected(c[0], c[1], c[2]);
    }
}

test "clientIp and inCidr are checked when the rules load" {
    const head = "const burrow = @import(\"burrow\");\npub fn remap(req: burrow.ClientRequest) void {\n    ";
    const cases = [_]struct { []const u8, usize, []const u8 }{
        .{ head ++ "if (req.clientIp().inCidr(\"10.0.0.0/33\")) {}\n}", 3, "is not an address range" },
        .{ head ++ "if (req.clientIp().inCidr(\"10.1.0.0/8\")) {}\n}", 3, "'10.1.0.0/8' is not an address range" },
        .{ head ++ "if (req.clientIp().inCidr(\"10.0.0.0/+8\")) {}\n}", 3, "is not an address range" },
        .{ head ++ "if (req.clientIp().inCidr(\"10.0.0.0/\")) {}\n}", 3, "is not an address range" },
        .{ head ++ "if (req.clientIp().inCidr(\"1.2.3\")) {}\n}", 3, "is not an address range" },
        .{ head ++ "if (req.clientIp().inCidr(\"2001:db8::/129\")) {}\n}", 3, "is not an address range" },
        .{ head ++ "if (req.clientIp().inCidr(\"2001:db8::1/32\")) {}\n}", 3, "is not an address range" },
        .{ head ++ "if (req.clientIp().inCidr(\"fe80::1%eth0\")) {}\n}", 3, "is not an address range" },
        .{ head ++ "if (req.clientIp().inCidr(.{})) {}\n}", 3, "inCidr needs at least one range" },
        .{ head ++ "if (req.clientIp().inCidr(.{ \"10.0.0.0/8\", req.path() })) {}\n}", 3, "a range is a string literal" },
        .{ head ++ "if (req.path().inCidr(\"10.0.0.0/8\")) {}\n}", 3, "inCidr() applies to an address" },
        .{ head ++ "if (req.clientIp().exists()) {}\n}", 3, "exists() applies to header(...)" },
        .{ head ++ "if (req.clientIp(\"x\").eql(\"1\")) {}\n}", 3, "takes 0 argument(s)" },
        .{ "const burrow = @import(\"burrow\");\npub fn send_response(resp: burrow.ClientResponse) void {\n    resp.setHeader(\"X\", resp.clientIp());\n}", 3, "clientIp() is only available on the client request" },
    };
    for (cases) |c| {
        try expectRejected(c[0], c[1], c[2]);
    }
}

test "localIp, serverIp and outboundIp: ranges and values, and nothing when the transaction lacks one" {
    const source =
        \\const burrow = @import("burrow");
        \\
        \\pub fn remap(req: burrow.ClientRequest) void {
        \\    if (req.localIp().inCidr("10.0.0.0/8")) {
        \\        req.setHeader("X-Local-Ten", "1");
        \\    }
        \\    req.setHeader("X-Local", .{ "ip=", req.localIp() });
        \\}
        \\
        \\pub fn send_request(sreq: burrow.ServerRequest) void {
        \\    if (burrow.serverIp().inCidr("192.0.2.0/24")) {
        \\        sreq.setHeader("X-Doc-Origin", "1");
        \\    }
        \\    sreq.setHeader("X-Addrs", .{ burrow.serverIp(), "/", burrow.outboundIp() });
        \\}
        \\
        \\pub fn send_response(resp: burrow.ClientResponse) void {
        \\    if (burrow.serverIp().startsWith("192.0.2.")) {
        \\        resp.setHeader("X-From-Origin", "1");
        \\    }
        \\}
    ;
    var rules = try loadOk(source);
    defer rules.deinit();
    var buf: [2][]const u8 = undefined;
    var scratch: [256]u8 = undefined;

    const Case = struct {
        description: []const u8,
        local: ?interp.ConnAddr,
        server: ?interp.ConnAddr,
        outbound: ?interp.ConnAddr,
        local_header: []const u8,
        local_ten: bool,
        addrs_header: []const u8,
        doc_origin: bool,
    };
    const cases = [_]Case{
        .{
            .description = "every address",
            .local = v4Client(10, 0, 0, 5, "10.0.0.5"),
            .server = v4Client(192, 0, 2, 9, "192.0.2.9"),
            .outbound = v4Client(10, 9, 9, 9, "10.9.9.9"),
            .local_header = "ip=10.0.0.5",
            .local_ten = true,
            .addrs_header = "192.0.2.9/10.9.9.9",
            .doc_origin = true,
        },
        .{
            .description = "addresses outside the ranges",
            .local = v4Client(172, 16, 0, 5, "172.16.0.5"),
            .server = v4Client(198, 51, 100, 1, "198.51.100.1"),
            .outbound = v4Client(172, 16, 0, 6, "172.16.0.6"),
            .local_header = "ip=172.16.0.5",
            .local_ten = false,
            .addrs_header = "198.51.100.1/172.16.0.6",
            .doc_origin = false,
        },
        .{
            .description = "no addresses, as for an internal request",
            .local = null,
            .server = null,
            .outbound = null,
            .local_header = "ip=",
            .local_ten = false,
            .addrs_header = "/",
            .doc_origin = false,
        },
    };
    for (cases) |c| {
        errdefer std.debug.print("case: {s}\n", .{c.description});
        var host = MockHost.init(testing.allocator);
        defer host.deinit();
        host.local_addr = c.local;
        host.server_addr = c.server;
        host.outbound_addr = c.outbound;
        try testing.expectEqual(interp.Outcome.completed, runRemap(&rules, &host).outcome);
        try testing.expectEqualStrings(c.local_header, host.values(.client_request, "X-Local", &buf)[0]);
        try testing.expectEqual(cast(usize, @intFromBool(c.local_ten)), host.values(.client_request, "X-Local-Ten", &buf).len);
        try testing.expectEqual(interp.Outcome.completed, interp.run(MockHost, &host, rules.planFor(.send_request).?, &scratch).outcome);
        try testing.expectEqualStrings(c.addrs_header, host.values(.server_request, "X-Addrs", &buf)[0]);
        try testing.expectEqual(cast(usize, @intFromBool(c.doc_origin)), host.values(.server_request, "X-Doc-Origin", &buf).len);
        // A cache hit never picks an origin, so send_response has none.
        try testing.expectEqual(interp.Outcome.completed, interp.run(MockHost, &host, rules.planFor(.send_response).?, &scratch).outcome);
        try testing.expectEqual(cast(usize, @intFromBool(c.doc_origin)), host.values(.client_response, "X-From-Origin", &buf).len);
    }
}

test "tcpInfo reads the client connection's TCP_INFO, missing where there is none" {
    const source =
        \\const burrow = @import("burrow");
        \\
        \\pub fn send_response(resp: burrow.ClientResponse, req: burrow.ClientRequest) void {
        \\    resp.setHeader("X-Tcp", .{ req.tcpInfo(.rtt), ";", req.tcpInfo(.rto), ";", req.tcpInfo(.snd_cwnd), ";", req.tcpInfo(.retrans) });
        \\    if (req.tcpInfo(.rtt).gt(100000)) {
        \\        resp.setHeader("X-Slow", "1");
        \\    }
        \\}
    ;
    var rules = try loadOk(source);
    defer rules.deinit();
    var buf: [2][]const u8 = undefined;
    var scratch: [256]u8 = undefined;

    const Case = struct { description: []const u8, info: ?[4]u64, text: []const u8, slow: bool };
    for ([_]Case{
        .{ .description = "a near client", .info = .{ 850, 201000, 10, 0 }, .text = "850;201000;10;0", .slow = false },
        .{ .description = "a far client, resending", .info = .{ 180000, 600000, 4, 2 }, .text = "180000;600000;4;2", .slow = true },
        .{ .description = "no TCP_INFO", .info = null, .text = ";;;", .slow = false },
    }) |c| {
        errdefer std.debug.print("case: {s}\n", .{c.description});
        var host = MockHost.init(testing.allocator);
        defer host.deinit();
        if (c.info) |info| {
            for (info, 0..) |v, i| {
                host.txn_numbers[@backingInt(plan.TxnNumber.tcpInfo(@fromBackingInt(@intCast(i))))] = v;
            }
        }
        try testing.expectEqual(interp.Outcome.completed, interp.run(MockHost, &host, rules.planFor(.send_response).?, &scratch).outcome);
        try testing.expectEqualStrings(c.text, host.values(.client_response, "X-Tcp", &buf)[0]);
        try testing.expectEqual(cast(usize, @intFromBool(c.slow)), host.values(.client_response, "X-Slow", &buf).len);
    }
}

test "clientPort, localPort, nextHopPort, isInternal and httpCntl" {
    const source =
        \\const burrow = @import("burrow");
        \\
        \\pub fn remap(req: burrow.ClientRequest) void {
        \\    if (req.clientPort().gt(1023)) {
        \\        req.setHeader("X-High-Port", "1");
        \\    }
        \\    if (req.localPort().eql(443)) {
        \\        req.setHeader("X-Tls-Port", "1");
        \\    }
        \\    req.setHeader("X-Ports", .{ req.clientPort(), "-", req.localPort() });
        \\    if (burrow.isInternal()) {
        \\        req.setHeader("X-Internal", "1");
        \\    }
        \\    if (!burrow.isInternal() and burrow.httpCntl(.logging)) {
        \\        req.setHeader("X-Logged", "1");
        \\    }
        \\    burrow.setHttpCntl(.logging, false);
        \\    if (!burrow.httpCntl(.logging)) {
        \\        req.setHeader("X-Quiet", "1");
        \\    }
        \\}
        \\
        \\pub fn send_request(sreq: burrow.ServerRequest) void {
        \\    if (burrow.nextHopPort().in(8000, 8999)) {
        \\        sreq.setHeader("X-Alt-Port", "1");
        \\    }
        \\    sreq.setHeader("X-Hop", .{ burrow.nextHopHost(), ":", burrow.nextHopPort() });
        \\}
    ;
    var rules = try loadOk(source);
    defer rules.deinit();
    var buf: [2][]const u8 = undefined;
    var scratch: [256]u8 = undefined;

    const client_port = @backingInt(plan.TxnNumber.client_port);
    const local_port = @backingInt(plan.TxnNumber.local_port);
    const next_hop_port = @backingInt(plan.TxnNumber.next_hop_port);
    const internal = @backingInt(plan.TxnNumber.internal);
    const Case = struct {
        description: []const u8,
        client_port: ?u64,
        local_port: ?u64,
        next_hop_port: ?u64,
        next_hop_host: ?[]const u8,
        internal: u64,
        logging: bool,
        ports: []const u8,
        high_port: bool,
        tls_port: bool,
        logged: bool,
        hop: []const u8,
        alt_port: bool,
    };
    const cases = [_]Case{
        .{
            .description = "a client on a high port, to 443, logged",
            .client_port = 51234,
            .local_port = 443,
            .next_hop_port = 8080,
            .next_hop_host = "origin.example",
            .internal = 0,
            .logging = true,
            .ports = "51234-443",
            .high_port = true,
            .tls_port = true,
            .logged = true,
            .hop = "origin.example:8080",
            .alt_port = true,
        },
        .{
            .description = "a low client port, to 80, not logged",
            .client_port = 1023,
            .local_port = 80,
            .next_hop_port = 80,
            .next_hop_host = "origin.example",
            .internal = 0,
            .logging = false,
            .ports = "1023-80",
            .high_port = false,
            .tls_port = false,
            .logged = false,
            .hop = "origin.example:80",
            .alt_port = false,
        },
        .{
            .description = "an internal request with no ports and no next hop",
            .client_port = null,
            .local_port = null,
            .next_hop_port = null,
            .next_hop_host = null,
            .internal = 1,
            .logging = true,
            .ports = "-",
            .high_port = false,
            .tls_port = false,
            .logged = false,
            .hop = ":",
            .alt_port = false,
        },
    };
    for (cases) |c| {
        errdefer std.debug.print("case: {s}\n", .{c.description});
        var host = MockHost.init(testing.allocator);
        defer host.deinit();
        host.txn_numbers[client_port] = c.client_port;
        host.txn_numbers[local_port] = c.local_port;
        host.txn_numbers[next_hop_port] = c.next_hop_port;
        host.txn_numbers[internal] = c.internal;
        host.txn_texts[@backingInt(plan.TxnText.next_hop_host)] = c.next_hop_host;
        host.http_cntl_on[@backingInt(plan.HttpCntl.logging)] = c.logging;
        try testing.expectEqual(interp.Outcome.completed, runRemap(&rules, &host).outcome);
        try testing.expectEqualStrings(c.ports, host.values(.client_request, "X-Ports", &buf)[0]);
        try testing.expectEqual(cast(usize, @intFromBool(c.high_port)), host.values(.client_request, "X-High-Port", &buf).len);
        try testing.expectEqual(cast(usize, @intFromBool(c.tls_port)), host.values(.client_request, "X-Tls-Port", &buf).len);
        try testing.expectEqual(cast(usize, c.internal), host.values(.client_request, "X-Internal", &buf).len);
        try testing.expectEqual(cast(usize, @intFromBool(c.logged)), host.values(.client_request, "X-Logged", &buf).len);
        // httpCntl reads the control as setHttpCntl just left it.
        try testing.expectEqual(cast(usize, 1), host.values(.client_request, "X-Quiet", &buf).len);
        try testing.expectEqual(interp.Outcome.completed, interp.run(MockHost, &host, rules.planFor(.send_request).?, &scratch).outcome);
        try testing.expectEqualStrings(c.hop, host.values(.server_request, "X-Hop", &buf)[0]);
        try testing.expectEqual(cast(usize, @intFromBool(c.alt_port)), host.values(.server_request, "X-Alt-Port", &buf).len);
    }
}

test "protocolStack, nextHopStrategy, fromUrl and toUrl" {
    const source =
        \\const burrow = @import("burrow");
        \\
        \\pub fn remap(req: burrow.ClientRequest) void {
        \\    if (req.protocolStack().contains("tls/")) {
        \\        req.setHeader("X-Tls", "1");
        \\    }
        \\    req.setHeader("X-Stack", req.protocolStack());
        \\    if (burrow.fromUrl(.host).eql("www.example.com") and burrow.fromUrl(.path).startsWith("api/")) {
        \\        req.setHeader("X-Api-Rule", "1");
        \\    }
        \\    req.setHeader("X-To", .{ burrow.toUrl(.scheme), "://", burrow.toUrl(.host), ":", burrow.toUrl(.port), "/", burrow.toUrl(.path), "?", burrow.toUrl(.query) });
        \\    if (burrow.nextHopStrategy().exists()) {
        \\        req.setHeader("X-Strategy", burrow.nextHopStrategy());
        \\    }
        \\}
    ;
    var rules = try loadOk(source);
    defer rules.deinit();
    var buf: [2][]const u8 = undefined;

    const Case = struct {
        description: []const u8,
        stack: ?[]const u8,
        from_host: []const u8,
        from_path: []const u8,
        strategy: ?[]const u8,
        tls: bool,
        api_rule: bool,
    };
    const cases = [_]Case{
        .{ .description = "TLS, the API rule, a strategy", .stack = "h2,tls/1.3,tcp,ipv4", .from_host = "www.example.com", .from_path = "api/", .strategy = "video", .tls = true, .api_rule = true },
        .{ .description = "plain HTTP, another rule, no strategy", .stack = "http/1.1,tcp,ipv6", .from_host = "static.example.com", .from_path = "api/", .strategy = null, .tls = false, .api_rule = false },
        .{ .description = "no stack, the rule's root", .stack = null, .from_host = "www.example.com", .from_path = "", .strategy = null, .tls = false, .api_rule = false },
    };
    for (cases) |c| {
        errdefer std.debug.print("case: {s}\n", .{c.description});
        var host = MockHost.init(testing.allocator);
        defer host.deinit();
        host.txn_texts[@backingInt(plan.TxnText.protocol_stack)] = c.stack;
        host.txn_texts[@backingInt(plan.TxnText.from_host)] = c.from_host;
        host.txn_texts[@backingInt(plan.TxnText.from_path)] = c.from_path;
        host.txn_texts[@backingInt(plan.TxnText.next_hop_strategy)] = c.strategy;
        host.txn_texts[@backingInt(plan.TxnText.to_scheme)] = "https";
        host.txn_texts[@backingInt(plan.TxnText.to_host)] = "origin.example";
        host.txn_texts[@backingInt(plan.TxnText.to_port)] = "8443";
        host.txn_texts[@backingInt(plan.TxnText.to_path)] = "v2/";
        host.txn_texts[@backingInt(plan.TxnText.to_query)] = "";
        try testing.expectEqual(interp.Outcome.completed, runRemap(&rules, &host).outcome);
        try testing.expectEqual(cast(usize, @intFromBool(c.tls)), host.values(.client_request, "X-Tls", &buf).len);
        try testing.expectEqualStrings(c.stack orelse "", host.values(.client_request, "X-Stack", &buf)[0]);
        try testing.expectEqual(cast(usize, @intFromBool(c.api_rule)), host.values(.client_request, "X-Api-Rule", &buf).len);
        try testing.expectEqualStrings("https://origin.example:8443/v2/?", host.values(.client_request, "X-To", &buf)[0]);
        const strategy = host.values(.client_request, "X-Strategy", &buf);
        if (c.strategy) |name| {
            try testing.expectEqualStrings(name, strategy[0]);
        } else {
            try testing.expectEqual(cast(usize, 0), strategy.len);
        }
    }
}

test "clientCert and localCert read the client connection's certificates" {
    const source =
        \\const burrow = @import("burrow");
        \\
        \\pub fn send_response(resp: burrow.ClientResponse, req: burrow.ClientRequest) void {
        \\    if (req.clientCert(.san_dns).matches("(^|;)api\\.example\\.com($|;)")) {
        \\        resp.setHeader("X-Api-Client", .{ req.clientCert(.subject), " from ", req.clientCert(.issuer) });
        \\    }
        \\    if (!req.clientCert(.pem).exists()) {
        \\        resp.setHeader("X-No-Client-Cert", "1");
        \\    }
        \\    resp.setHeader("X-Served-As", req.localCert(.subject));
        \\}
    ;
    var rules = try loadOk(source);
    defer rules.deinit();
    var buf: [2][]const u8 = undefined;
    var scratch: [256]u8 = undefined;

    const Case = struct {
        description: []const u8,
        san_dns: ?[]const u8,
        api_client: bool,
    };
    const cases = [_]Case{
        .{ .description = "the API's client", .san_dns = "web.example.com;api.example.com", .api_client = true },
        .{ .description = "another client", .san_dns = "web.example.com;api.example.com.evil", .api_client = false },
        .{ .description = "no certificate", .san_dns = null, .api_client = false },
    };
    for (cases) |c| {
        errdefer std.debug.print("case: {s}\n", .{c.description});
        var host = MockHost.init(testing.allocator);
        defer host.deinit();
        host.txn_texts[@backingInt(plan.TxnText.local_cert_subject)] = "CN = proxy.example";
        if (c.san_dns) |names| {
            host.txn_texts[@backingInt(plan.TxnText.client_cert_pem)] = "-----BEGIN CERTIFICATE----- MIIB -----END CERTIFICATE----- ";
            host.txn_texts[@backingInt(plan.TxnText.client_cert_subject)] = "CN = client";
            host.txn_texts[@backingInt(plan.TxnText.client_cert_issuer)] = "CN = ca";
            host.txn_texts[@backingInt(plan.TxnText.client_cert_san_dns)] = names;
        }
        try testing.expectEqual(interp.Outcome.completed, interp.run(MockHost, &host, rules.planFor(.send_response).?, &scratch).outcome);
        const api = host.values(.client_response, "X-Api-Client", &buf);
        try testing.expectEqual(cast(usize, @intFromBool(c.api_client)), api.len);
        if (c.api_client) {
            try testing.expectEqualStrings("CN = client from CN = ca", api[0]);
        }
        try testing.expectEqual(cast(usize, @intFromBool(c.san_dns == null)), host.values(.client_response, "X-No-Client-Cert", &buf).len);
        try testing.expectEqualStrings("CN = proxy.example", host.values(.client_response, "X-Served-As", &buf)[0]);
    }

    // A certificate's names come from the client: one that would add a
    // header line fails the op rather than reaching a header.
    var hostile = MockHost.init(testing.allocator);
    defer hostile.deinit();
    hostile.txn_texts[@backingInt(plan.TxnText.client_cert_san_dns)] = "api.example.com";
    hostile.txn_texts[@backingInt(plan.TxnText.client_cert_subject)] = "CN = a\r\nX-Admin: 1";
    _ = interp.run(MockHost, &hostile, rules.planFor(.send_response).?, &scratch);
    try testing.expectEqual(@as(?anyerror, error.InvalidHeaderValue), hostile.last_error);
    try testing.expectEqual(cast(usize, 0), hostile.values(.client_response, "X-Admin", &buf).len);
}

test "serverUrl reads the request to the origin, which a cache hit has none of" {
    const source =
        \\const burrow = @import("burrow");
        \\
        \\pub fn send_request(sreq: burrow.ServerRequest) void {
        \\    sreq.setHeader("X-Server-Url", .{ burrow.serverUrl(.scheme), "://", burrow.serverUrl(.host), ":", burrow.serverUrl(.port), "/", burrow.serverUrl(.path), "?", burrow.serverUrl(.query) });
        \\}
        \\
        \\pub fn send_response(resp: burrow.ClientResponse) void {
        \\    if (burrow.serverUrl(.path).startsWith("v2/")) {
        \\        resp.setHeader("X-V2", "1");
        \\    }
        \\    if (!burrow.serverUrl(.host).exists()) {
        \\        resp.setHeader("X-From-Cache", "1");
        \\    }
        \\}
    ;
    var rules = try loadOk(source);
    defer rules.deinit();
    var buf: [2][]const u8 = undefined;
    var scratch: [256]u8 = undefined;

    const SENT = true;
    const CACHE_HIT = false;
    for ([_]struct { description: []const u8, sent: bool }{
        .{ .description = "a request went to the origin", .sent = SENT },
        .{ .description = "a cache hit, with none", .sent = CACHE_HIT },
    }) |c| {
        errdefer std.debug.print("case: {s}\n", .{c.description});
        var host = MockHost.init(testing.allocator);
        defer host.deinit();
        if (c.sent) {
            host.txn_texts[@backingInt(plan.TxnText.server_scheme)] = "http";
            host.txn_texts[@backingInt(plan.TxnText.server_host)] = "origin.example";
            host.txn_texts[@backingInt(plan.TxnText.server_port)] = "8080";
            host.txn_texts[@backingInt(plan.TxnText.server_path)] = "v2/items";
            host.txn_texts[@backingInt(plan.TxnText.server_query)] = "id=7";
            try testing.expectEqual(interp.Outcome.completed, interp.run(MockHost, &host, rules.planFor(.send_request).?, &scratch).outcome);
            try testing.expectEqualStrings("http://origin.example:8080/v2/items?id=7", host.values(.server_request, "X-Server-Url", &buf)[0]);
        }
        try testing.expectEqual(interp.Outcome.completed, interp.run(MockHost, &host, rules.planFor(.send_response).?, &scratch).outcome);
        try testing.expectEqual(cast(usize, @intFromBool(c.sent)), host.values(.client_response, "X-V2", &buf).len);
        try testing.expectEqual(cast(usize, @intFromBool(!c.sent)), host.values(.client_response, "X-From-Cache", &buf).len);
    }
}

test "fileReadable tests each file it names, kept once per path" {
    const source =
        \\const burrow = @import("burrow");
        \\
        \\pub fn remap(req: burrow.ClientRequest) void {
        \\    if (!burrow.fileReadable("healthy")) {
        \\        req.setHeader("X-Down", "1");
        \\    }
        \\}
        \\
        \\pub fn send_response(resp: burrow.ClientResponse) void {
        \\    if (burrow.fileReadable("/etc/trafficserver/drain") or !burrow.fileReadable("healthy")) {
        \\        resp.setHeader("Connection", "close");
        \\    }
        \\}
    ;
    var rules = try loadOk(source);
    defer rules.deinit();
    try testing.expectEqual(cast(usize, 2), rules.checks.len);
    try testing.expectEqualStrings("healthy", rules.checks[0].path);
    try testing.expectEqual(cast(usize, 4), rules.checks[0].line);
    try testing.expectEqualStrings("/etc/trafficserver/drain", rules.checks[1].path);
    var buf: [2][]const u8 = undefined;
    var scratch: [256]u8 = undefined;

    const READABLE = true;
    const MISSING = false;
    const Case = struct { description: []const u8, healthy: bool, drain: bool, down: bool, close: bool };
    for ([_]Case{
        .{ .description = "healthy, not draining", .healthy = READABLE, .drain = MISSING, .down = false, .close = false },
        .{ .description = "healthy and draining", .healthy = READABLE, .drain = READABLE, .down = false, .close = true },
        .{ .description = "the health file gone", .healthy = MISSING, .drain = MISSING, .down = true, .close = true },
    }) |c| {
        errdefer std.debug.print("case: {s}\n", .{c.description});
        var host = MockHost.init(testing.allocator);
        defer host.deinit();
        host.files_readable[0] = c.healthy;
        host.files_readable[1] = c.drain;
        try testing.expectEqual(interp.Outcome.completed, runRemap(&rules, &host).outcome);
        try testing.expectEqual(cast(usize, @intFromBool(c.down)), host.values(.client_request, "X-Down", &buf).len);
        try testing.expectEqual(interp.Outcome.completed, interp.run(MockHost, &host, rules.planFor(.send_response).?, &scratch).outcome);
        try testing.expectEqual(cast(usize, @intFromBool(c.close)), host.values(.client_response, "Connection", &buf).len);
    }
}

test "a rules file checks at most max_checks files" {
    var source: std.ArrayList(u8) = .empty;
    defer source.deinit(testing.allocator);
    try source.appendSlice(testing.allocator, "const burrow = @import(\"burrow\");\npub fn remap(req: burrow.ClientRequest) void {\n");
    for (0..plan.max_checks + 1) |i| {
        try source.print(testing.allocator, "    if (burrow.fileReadable(\"f{d}\")) {{ req.setHeader(\"X\", \"1\"); }}\n", .{i});
    }
    try source.appendSlice(testing.allocator, "}\n");
    try expectRejected(source.items, plan.max_checks + 3, "at most 64 files");
}

test "fromUrl, toUrl and serverUrl read the whole URL with .url" {
    const source =
        \\const burrow = @import("burrow");
        \\
        \\pub fn remap(req: burrow.ClientRequest) void {
        \\    req.setHeader("X-Rule", .{ burrow.fromUrl(.url), " -> ", burrow.toUrl(.url) });
        \\}
        \\
        \\pub fn send_request(sreq: burrow.ServerRequest) void {
        \\    if (burrow.serverUrl(.url).exists()) {
        \\        sreq.setHeader("X-Sent", burrow.serverUrl(.url));
        \\    }
        \\}
    ;
    var rules = try loadOk(source);
    defer rules.deinit();
    var buf: [2][]const u8 = undefined;
    var scratch: [256]u8 = undefined;

    var host = MockHost.init(testing.allocator);
    defer host.deinit();
    host.txn_texts[@backingInt(plan.TxnText.from_url)] = "http://www.example.com/api/";
    host.txn_texts[@backingInt(plan.TxnText.to_url)] = "https://origin.example:8443/v2/";
    host.txn_texts[@backingInt(plan.TxnText.server_url)] = "/v2/items?id=7";
    try testing.expectEqual(interp.Outcome.completed, runRemap(&rules, &host).outcome);
    try testing.expectEqualStrings("http://www.example.com/api/ -> https://origin.example:8443/v2/", host.values(.client_request, "X-Rule", &buf)[0]);
    try testing.expectEqual(interp.Outcome.completed, interp.run(MockHost, &host, rules.planFor(.send_request).?, &scratch).outcome);
    try testing.expectEqualStrings("/v2/items?id=7", host.values(.server_request, "X-Sent", &buf)[0]);

    // No request to the origin yet: the test is false and nothing is set.
    var none = MockHost.init(testing.allocator);
    defer none.deinit();
    try testing.expectEqual(interp.Outcome.completed, interp.run(MockHost, &none, rules.planFor(.send_request).?, &scratch).outcome);
    try testing.expectEqual(cast(usize, 0), none.values(.server_request, "X-Sent", &buf).len);
}

test "the connection, next hop and remap URL reads are checked when the rules load" {
    const head = "const burrow = @import(\"burrow\");\npub fn remap(req: burrow.ClientRequest) void {\n";
    const send_response = "const burrow = @import(\"burrow\");\npub fn send_response(resp: burrow.ClientResponse) void {\n";
    const cases = [_]struct { []const u8, usize, []const u8 }{
        .{ head ++ "if (burrow.serverIp().eql(\"192.0.2.1\")) {}\n}", 3, "addresses of its connections to parents" },
        .{ head ++ "req.setHeader(\"X\", burrow.outboundIp());\n}", 3, "addresses of its connections to parents" },
        .{ head ++ "if (burrow.nextHopHost().exists()) {}\n}", 3, "burrow.nextHopHost() is about the parent" },
        .{ head ++ "if (burrow.nextHopPort().eql(80)) {}\n}", 3, "burrow.nextHopPort() is about the parent" },
        .{ send_response ++ "resp.setHeader(\"X\", burrow.fromUrl(.host));\n}", 3, "burrow.fromUrl() is the remap rule's URL" },
        .{ head ++ "if (burrow.toUrl(.fragment).eql(\"a\")) {}\n}", 3, "burrow.toUrl takes a URL part" },
        .{ head ++ "req.setHeader(\"X\", burrow.serverUrl(.path));\n}", 3, "burrow.serverUrl() is the request to the parent, which burrow knows only while sending to it" },
        .{ send_response ++ "if (burrow.serverUrl(.fragment).exists()) {}\n}", 3, "burrow.serverUrl takes a URL part" },
        .{ head ++ "req.setHeader(\"X\", burrow.serverUrl(.url));\n}", 3, "burrow.serverUrl() is the request to the parent" },
        .{ send_response ++ "resp.setHeader(\"X\", burrow.toUrl(.url));\n}", 3, "burrow.toUrl() is the remap rule's URL" },
        .{ head ++ "if (burrow.fromUrl(.uri).exists()) {}\n}", 3, "or .url for the whole URL" },
        .{ head ++ "if (req.clientCert(.cn).exists()) {}\n}", 3, "clientCert takes a field: .pem, .signature" },
        .{ head ++ "if (req.localCert().exists()) {}\n}", 3, "localCert takes 1 argument(s)" },
        .{ head ++ "req.setHeader(\"X\", req.clientCert(.subject).decoded());\n}", 3, "decoded()" },
        .{ "const burrow = @import(\"burrow\");\npub fn send_request(sreq: burrow.ServerRequest) void {\n    sreq.setHeader(\"X\", sreq.clientCert(.subject));\n}", 3, "clientCert() is the client connection's, so only available on the client request" },
        .{ head ++ "if (burrow.fromUrl(\"host\").eql(\"a\")) {}\n}", 3, "takes a URL part" },
        .{ head ++ "if (burrow.isInternal(1)) {}\n}", 3, "takes 0 argument(s)" },
        .{ head ++ "if (burrow.isInternal().eql(1)) {}\n}", 3, "burrow.isInternal() is a test on its own" },
        .{ head ++ "req.setHeader(\"X\", burrow.isInternal());\n}", 3, "burrow.isInternal() is a test on its own" },
        .{ head ++ "if (burrow.httpCntl(.nope)) {}\n}", 3, "httpCntl takes a control" },
        .{ head ++ "if (burrow.httpCntl()) {}\n}", 3, "takes 1 argument(s)" },
        .{ head ++ "req.setHeader(\"X\", burrow.httpCntl(.logging));\n}", 3, "burrow.httpCntl() is a test on its own" },
        .{ head ++ "req.setHeader(\"X\", burrow.fileReadable(\"up\"));\n}", 3, "burrow.fileReadable() is a test on its own" },
        .{ head ++ "if (req.tcpInfo(.mss).gt(0)) {}\n}", 3, "tcpInfo takes a field: .rtt, .rto, .snd_cwnd or .retrans" },
        .{ head ++ "if (req.tcpInfo().gt(0)) {}\n}", 3, "takes 1 argument(s)" },
        .{ send_response ++ "resp.setHeader(\"X\", resp.tcpInfo(.rtt));\n}", 3, "tcpInfo() is the client connection's" },
        .{ head ++ "if (burrow.fileReadable()) {}\n}", 3, "takes 1 argument(s)" },
        .{ head ++ "if (burrow.fileReadable(\"\")) {}\n}", 3, "burrow.fileReadable takes the path of a file" },
        .{ head ++ "if (burrow.fileReadable(req.path())) {}\n}", 3, "burrow.fileReadable takes the path of a file" },
        .{ head ++ "if (burrow.fileReadable(\"a\\x00b\")) {}\n}", 3, "burrow.fileReadable takes the path of a file" },
        .{ head ++ "if (req.protocolStack().inCidr(\"10.0.0.0/8\")) {}\n}", 3, "inCidr() applies to an address" },
        .{ head ++ "if (req.localPort().exists()) {}\n}", 3, "a number supports in(lo, hi)" },
        .{ head ++ "if (req.protocolStack().decoded().eql(\"h2\")) {}\n}", 3, "decoded() applies to header(...)" },
        .{ head ++ "if (burrow.fromUrl(.path).decoded().eql(\"a\")) {}\n}", 3, "decoded() applies to header(...)" },
        .{ head ++ "if (burrow.serverTxnCount().eql(0)) {}\n}", 3, "burrow.serverTxnCount() counts the origin connection's transactions" },
        .{ send_response ++ "resp.setHeader(\"X\", resp.localIp());\n}", 3, "localIp() is only available on the client request" },
    };
    for (cases) |c| {
        try expectRejected(c[0], c[1], c[2]);
    }
}

test "oneOf: the value equals one of the strings, read once" {
    const source =
        \\const burrow = @import("burrow");
        \\
        \\pub fn remap(req: burrow.ClientRequest) void {
        \\    if (req.header("X-Tier").oneOf(.{ "gold", "silver", "bronze" })) {
        \\        req.setHeader("X-Paid", "1");
        \\    }
        \\    if (req.header("X-Tier").oneOfNoCase(.{"GOLD"})) {
        \\        req.setHeader("X-Gold", "1");
        \\    }
        \\    if (!req.method().oneOf(.{ "GET", "HEAD" })) {
        \\        req.setHeader("X-Writes", "1");
        \\    }
        \\    if (req.path().decoded().oneOf(.{ "a b", "c" })) {
        \\        req.setHeader("X-Path", "1");
        \\    }
        \\}
    ;
    var rules = try loadOk(source);
    defer rules.deinit();
    var buf: [2][]const u8 = undefined;

    const Case = struct {
        description: []const u8,
        tier: ?[]const u8,
        method: []const u8,
        path: []const u8,
        is_paid: bool,
        is_gold: bool,
        writes: bool,
        path_hit: bool,
    };
    const cases = [_]Case{
        .{ .description = "the last string", .tier = "bronze", .method = "GET", .path = "x", .is_paid = true, .is_gold = false, .writes = false, .path_hit = false },
        .{ .description = "the first string", .tier = "gold", .method = "HEAD", .path = "x", .is_paid = true, .is_gold = true, .writes = false, .path_hit = false },
        .{ .description = "case matters without NoCase", .tier = "Gold", .method = "GET", .path = "x", .is_paid = false, .is_gold = true, .writes = false, .path_hit = false },
        .{ .description = "a prefix of a string is not equal", .tier = "gol", .method = "GET", .path = "x", .is_paid = false, .is_gold = false, .writes = false, .path_hit = false },
        .{ .description = "a missing header matches nothing", .tier = null, .method = "POST", .path = "x", .is_paid = false, .is_gold = false, .writes = true, .path_hit = false },
        .{ .description = "a decoded path", .tier = null, .method = "GET", .path = "a%20b", .is_paid = false, .is_gold = false, .writes = false, .path_hit = true },
    };
    for (cases) |c| {
        errdefer std.debug.print("case: {s}\n", .{c.description});
        var host = MockHost.init(testing.allocator);
        defer host.deinit();
        const req = &host.messages[@backingInt(Target.client_request)];
        req.method = c.method;
        req.path = c.path;
        if (c.tier) |tier| {
            try host.addField(.client_request, "X-Tier", tier);
        }
        const result = runRemap(&rules, &host);
        try testing.expectEqual(interp.Outcome.completed, result.outcome);
        try testing.expectEqual(cast(usize, @intFromBool(c.is_paid)), host.values(.client_request, "X-Paid", &buf).len);
        try testing.expectEqual(cast(usize, @intFromBool(c.is_gold)), host.values(.client_request, "X-Gold", &buf).len);
        try testing.expectEqual(cast(usize, @intFromBool(c.writes)), host.values(.client_request, "X-Writes", &buf).len);
        try testing.expectEqual(cast(usize, @intFromBool(c.path_hit)), host.values(.client_request, "X-Path", &buf).len);
    }
}

test "oneOf looks a header up once for the whole set" {
    const source =
        \\const burrow = @import("burrow");
        \\
        \\pub fn remap(req: burrow.ClientRequest) void {
        \\    if (req.header("X-H").oneOf(.{ "a", "b", "v" })) {
        \\        req.setHeader("X-Hit", "1");
        \\    }
        \\}
    ;
    var rules = try loadOk(source);
    defer rules.deinit();
    var host = MockHost.init(testing.allocator);
    defer host.deinit();
    try host.addField(.client_request, "X-H", "v");
    try host.addField(.client_request, "X-Hit", "0");
    _ = runRemap(&rules, &host);
    try expectHeader(&host, .client_request, "X-Hit", &.{"1"});
    // One lookup for the test and one for setHeader's own.
    try testing.expectEqual(cast(usize, 2), host.field_finds);
}

test "oneOf and cacheStatus().oneOf are checked when the rules load" {
    const head = "const burrow = @import(\"burrow\");\npub fn remap(req: burrow.ClientRequest) void {\n    ";
    const cached = "const burrow = @import(\"burrow\");\npub fn send_response(resp: burrow.ClientResponse) void {\n    ";
    const cases = [_]struct { []const u8, usize, []const u8 }{
        .{ head ++ "if (req.path().oneOf(.{})) {}\n}", 3, "oneOf needs at least one string" },
        .{ head ++ "if (req.path().oneOf(\"a\")) {}\n}", 3, "for one string use eql" },
        .{ head ++ "if (req.path().oneOf(.{ \"a\", req.host() })) {}\n}", 3, "oneOf lists string literals" },
        .{ head ++ "if (req.path().oneOf(.{\"a\"}, .{\"b\"})) {}\n}", 3, "takes 1 argument(s)" },
        .{ cached ++ "if (burrow.cacheStatus().oneOf(.{ \"hit-fresh\", \"hit\" })) { resp.setHeader(\"X\", \"1\"); }\n}", 3, "not \"hit\"" },
    };
    for (cases) |c| {
        try expectRejected(c[0], c[1], c[2]);
    }
}

test "decoded(): conditions and values see the value percent-decoded once" {
    const source =
        \\const burrow = @import("burrow");
        \\
        \\pub fn remap(req: burrow.ClientRequest) void {
        \\    if (req.path().decoded().startsWith("private/")) {
        \\        req.setHeader("X-Private", "1");
        \\    }
        \\    if (req.path().startsWith("private/")) {
        \\        req.setHeader("X-Raw-Private", "1");
        \\    }
        \\    if (req.header("X-Name").decoded().containsNoCase("admin")) {
        \\        req.setHeader("X-Admin", "1");
        \\    }
        \\    if (req.query().decoded().matches("^id=([^&]*)")) |m| {
        \\        req.setHeader("X-Id", m.group(1));
        \\    }
        \\    req.setHeader("X-Path", .{ "/", req.path().decoded() });
        \\    req.setHeader("X-Name-Decoded", req.header("X-Name").decoded());
        \\}
    ;
    var rules = try loadOk(source);
    defer rules.deinit();
    var buf: [2][]const u8 = undefined;

    var host = MockHost.init(testing.allocator);
    defer host.deinit();
    const req = &host.messages[@backingInt(Target.client_request)];
    req.path = "pr%69vate/a%20b%0D%0A";
    req.query = "id=a%2Fb&x=1";
    try host.addField(.client_request, "X-Name", "%41dm%69n%2525");
    try testing.expectEqual(interp.Outcome.completed, runRemap(&rules, &host).outcome);
    try testing.expectEqualStrings("1", host.values(.client_request, "X-Private", &buf)[0]);
    try testing.expectEqual(cast(usize, 0), host.values(.client_request, "X-Raw-Private", &buf).len);
    try testing.expectEqualStrings("1", host.values(.client_request, "X-Admin", &buf)[0]);
    // The group comes from the decoded text.
    try testing.expectEqualStrings("a/b", host.values(.client_request, "X-Id", &buf)[0]);
    // An escaped CR or LF stays escaped.
    try testing.expectEqualStrings("/private/a b%0D%0A", host.values(.client_request, "X-Path", &buf)[0]);
    // Decoded once: %2525 becomes %25, not %.
    try testing.expectEqualStrings("Admin%25", host.values(.client_request, "X-Name-Decoded", &buf)[0]);
}

test "decoded() is checked when the rules load" {
    const head = "const burrow = @import(\"burrow\");\npub fn remap(req: burrow.ClientRequest) void {\n    ";
    const cases = [_]struct { []const u8, usize, []const u8 }{
        .{ head ++ "if (req.method().decoded().eql(\"GET\")) {}\n}", 3, "decoded() applies to header(...), queryParam(...), path(), query() and host()" },
        .{ head ++ "if (req.scheme().decoded().eql(\"http\")) {}\n}", 3, "decoded() applies to header(...), queryParam(...), path(), query() and host()" },
        .{ head ++ "if (req.clientIp().decoded().eql(\"x\")) {}\n}", 3, "decoded() applies to header(...), queryParam(...), path(), query() and host()" },
        .{ head ++ "if (req.header(\"A\").decoded().exists()) {}\n}", 3, "exists() tests a value that decoded() doesn't change" },
        .{ head ++ "if (req.path().decoded(1).eql(\"x\")) {}\n}", 3, "takes 0 argument(s)" },
        .{ head ++ "req.setHeader(\"X\", req.port().decoded());\n}", 3, "decoded() applies to header(...), queryParam(...), path(), query() and host()" },
    };
    for (cases) |c| {
        try expectRejected(c[0], c[1], c[2]);
    }
}

test "cookies: read across Cookie fields, set, add and remove" {
    const source =
        \\const burrow = @import("burrow");
        \\
        \\pub fn remap(req: burrow.ClientRequest) void {
        \\    if (req.cookie("beta").eql("1")) {
        \\        req.setHeader("X-Beta", "1");
        \\    }
        \\    if (req.cookie("session").exists()) {
        \\        req.setHeader("X-Session", req.cookie("session"));
        \\    }
        \\    if (!req.cookie("missing").exists()) {
        \\        req.setHeader("X-Missing", .{ "[", req.cookie("missing"), "]" });
        \\    }
        \\    req.rmCookie("tracking");
        \\    req.setCookie("lang", .{ "x-", req.header("X-Lang") });
        \\    req.addCookie("beta", "0");
        \\    req.addCookie("seen", "1");
        \\}
    ;
    var rules = try loadOk(source);
    defer rules.deinit();
    var buf: [2][]const u8 = undefined;

    var host = MockHost.init(testing.allocator);
    defer host.deinit();
    try host.addField(.client_request, "Cookie", "session=abc; tracking=1; lang=en");
    // A second Cookie field, as an HTTP/2 client may send.
    try host.addField(.client_request, "Cookie", "beta=1; tracking=2");
    try host.addField(.client_request, "X-Lang", "fr");
    try testing.expectEqual(interp.Outcome.completed, runRemap(&rules, &host).outcome);
    try testing.expectEqualStrings("1", host.values(.client_request, "X-Beta", &buf)[0]);
    try testing.expectEqualStrings("abc", host.values(.client_request, "X-Session", &buf)[0]);
    try testing.expectEqualStrings("[]", host.values(.client_request, "X-Missing", &buf)[0]);
    // One field, every tracking cookie gone, beta kept as it was.
    const cookies = host.values(.client_request, "Cookie", &buf);
    try testing.expectEqual(cast(usize, 1), cookies.len);
    try testing.expectEqualStrings("session=abc; lang=x-fr; beta=1; seen=1", cookies[0]);
    try testing.expectEqual(cast(usize, 0), host.bad_releases);

    // With no Cookie field, setCookie and addCookie create one.
    var bare = MockHost.init(testing.allocator);
    defer bare.deinit();
    try bare.addField(.client_request, "X-Lang", "de");
    try testing.expectEqual(interp.Outcome.completed, runRemap(&rules, &bare).outcome);
    try testing.expectEqualStrings("lang=x-de; beta=0; seen=1", bare.values(.client_request, "Cookie", &buf)[0]);

    // A value a client could use to add cookies of its own fails the op.
    var inject = MockHost.init(testing.allocator);
    defer inject.deinit();
    try inject.addField(.client_request, "X-Lang", "fr; admin=1");
    try testing.expectEqual(interp.Outcome.failed_closed, runRemap(&rules, &inject).outcome);
    try testing.expectEqual(@as(?anyerror, error.InvalidCookieValue), inject.last_error);
}

test "removing the last cookie removes the Cookie field" {
    const source =
        \\const burrow = @import("burrow");
        \\
        \\pub fn send_request(sreq: burrow.ServerRequest) void {
        \\    sreq.rmCookie("a");
        \\}
    ;
    var rules = try loadOk(source);
    defer rules.deinit();
    var buf: [2][]const u8 = undefined;
    var host = MockHost.init(testing.allocator);
    defer host.deinit();
    try host.addField(.server_request, "Cookie", "a=1");
    try host.addField(.server_request, "Cookie", " a=2 ");
    var scratch: [256]u8 = undefined;
    try testing.expectEqual(interp.Outcome.completed, interp.run(MockHost, &host, rules.planFor(.send_request).?, &scratch).outcome);
    try testing.expectEqual(cast(usize, 0), host.values(.server_request, "Cookie", &buf).len);
}

test "cookies are checked when the rules load" {
    const head = "const burrow = @import(\"burrow\");\npub fn remap(req: burrow.ClientRequest) void {\n    ";
    const cases = [_]struct { []const u8, usize, []const u8 }{
        .{ head ++ "if (req.cookie(\"a b\").eql(\"1\")) {}\n}", 3, "'a b' is not a cookie name" },
        .{ head ++ "if (req.cookie(\"\").eql(\"1\")) {}\n}", 3, "'' is not a cookie name" },
        .{ head ++ "if (req.cookie(req.path()).eql(\"1\")) {}\n}", 3, "a cookie name is a string literal" },
        .{ head ++ "req.setCookie(\"a\", \"x;y=1\");\n}", 3, "a cookie value can't contain" },
        .{ head ++ "req.setCookie(\"a=b\", \"1\");\n}", 3, "'a=b' is not a cookie name" },
        .{ head ++ "req.rmCookie(\"a\", \"1\");\n}", 3, "takes 1 argument(s)" },
        .{ head ++ "if (req.cookie(\"a\").decoded().eql(\"1\")) {}\n}", 3, "decoded() applies to" },
        .{ "const burrow = @import(\"burrow\");\npub fn send_response(resp: burrow.ClientResponse) void {\n    resp.setCookie(\"a\", \"1\");\n}", 3, "setCookie applies to requests" },
        .{ "const burrow = @import(\"burrow\");\npub fn send_response(resp: burrow.ClientResponse) void {\n    if (resp.cookie(\"a\").exists()) {}\n}", 3, "cookie() is only available on requests" },
        .{ "const burrow = @import(\"burrow\");\npub fn send_response(resp: burrow.ClientResponse, req: burrow.ClientRequest) void {\n    req.rmCookie(\"a\");\n    _ = resp;\n}", 3, "send_response cannot change the client request" },
    };
    for (cases) |c| {
        try expectRejected(c[0], c[1], c[2]);
    }
}

test "large Cookie headers: read in place, rewritten up to the cookie buffer" {
    const source =
        \\const burrow = @import("burrow");
        \\
        \\pub fn remap(req: burrow.ClientRequest) void {
        \\    req.setHeader("X-Last", req.cookie("last"));
        \\    req.rmCookie("first");
        \\}
    ;
    var rules = try loadOk(source);
    defer rules.deinit();
    var buf: [2][]const u8 = undefined;

    // first=1; c0=xxxx...; c1=xxxx...; ...; last=end, built to about n bytes.
    const Header = struct {
        fn make(allocator: std.mem.Allocator, n: usize) ![]u8 {
            var list: std.ArrayList(u8) = .empty;
            errdefer list.deinit(allocator);
            try list.appendSlice(allocator, "first=1");
            var i: usize = 0;
            while (list.items.len < n) : (i += 1) {
                try list.print(allocator, "; c{d}=", .{i});
                try list.appendNTimes(allocator, 'x', 100);
            }
            try list.appendSlice(allocator, "; last=end");
            return list.toOwnedSlice(allocator);
        }
    };

    const large = try Header.make(testing.allocator, 12 * 1024);
    defer testing.allocator.free(large);
    var host = MockHost.init(testing.allocator);
    defer host.deinit();
    try host.addField(.client_request, "Cookie", large);
    try testing.expectEqual(interp.Outcome.completed, runRemap(&rules, &host).outcome);
    try testing.expectEqualStrings("end", host.values(.client_request, "X-Last", &buf)[0]);
    const cookies = host.values(.client_request, "Cookie", &buf)[0];
    try testing.expectEqual(large.len - "first=1; ".len, cookies.len);
    try testing.expect(std.mem.startsWith(u8, cookies, "c0="));

    const huge = try Header.make(testing.allocator, 24 * 1024);
    defer testing.allocator.free(huge);
    var big = MockHost.init(testing.allocator);
    defer big.deinit();
    try big.addField(.client_request, "Cookie", huge);
    try testing.expectEqual(interp.Outcome.failed_closed, runRemap(&rules, &big).outcome);
    try testing.expectEqual(@as(?anyerror, error.ScratchOverflow), big.last_error);
    // The read still worked: the failure is the rewrite.
    try testing.expectEqualStrings("end", big.values(.client_request, "X-Last", &buf)[0]);
}

test "query parameters: read, decoded, set, removed and kept" {
    const source =
        \\const burrow = @import("burrow");
        \\
        \\pub fn remap(req: burrow.ClientRequest) void {
        \\    if (req.queryParam("debug").exists()) {
        \\        req.setHeader("X-Debug", .{ "[", req.queryParam("debug"), "]" });
        \\    }
        \\    if (req.queryParam("v").eql("2")) {
        \\        req.setHost("v2.origin.example");
        \\    }
        \\    if (req.queryParam("next").decoded().startsWith("/account")) {
        \\        req.setHeader("X-Next", req.queryParam("next").decoded());
        \\    }
        \\    req.rmQueryParam(.{ "utm_source", "utm_medium", "debug" });
        \\    req.setQueryParam("lang", req.header("X-Lang"));
        \\}
    ;
    var rules = try loadOk(source);
    defer rules.deinit();

    var host = MockHost.init(testing.allocator);
    defer host.deinit();
    const req = &host.messages[@backingInt(Target.client_request)];
    // The second v and the encoded name are what a client might send to
    // get past a rule that reads or removes the first.
    req.query = "v=2&utm_source=x&%64ebug&next=%2Faccount%2Fpw&lang=en&v=1&utm_medium=y&lang=de";
    try host.addField(.client_request, "X-Lang", "fr");
    const result = runRemap(&rules, &host);
    try testing.expectEqual(interp.Outcome.completed, result.outcome);
    try testing.expectEqual(interp.RemapStatus.did_remap, result.remap_status);
    try expectHeader(&host, .client_request, "X-Debug", &.{"[]"});
    try expectHeader(&host, .client_request, "X-Next", &.{"/account/pw"});
    try testing.expectEqualStrings("v2.origin.example", req.host);
    try testing.expectEqualStrings("v=2&next=%2Faccount%2Fpw&lang=fr&v=1", req.query);
    try testing.expectEqual(cast(usize, 0), host.bad_releases);

    // A value a client could use to add parameters of its own fails the op.
    var inject = MockHost.init(testing.allocator);
    defer inject.deinit();
    try inject.addField(.client_request, "X-Lang", "fr&admin=1");
    try testing.expectEqual(interp.Outcome.failed_closed, runRemap(&rules, &inject).outcome);
    try testing.expectEqual(@as(?anyerror, error.InvalidQueryValue), inject.last_error);
}

test "a query parameter name holds escapes, and matches a request's once both are decoded" {
    const source =
        \\const burrow = @import("burrow");
        \\
        \\pub fn remap(req: burrow.ClientRequest) void {
        \\    if (req.queryParam("first%20name").exists()) {
        \\        req.setHeader("X-Name", req.queryParam("first%20name").decoded());
        \\    }
        \\    req.rmQueryParam(.{ "a%26b", "100%25" });
        \\    req.setQueryParam("q%3Dx", "1");
        \\}
    ;
    var rules = try loadOk(source);
    defer rules.deinit();

    var host = MockHost.init(testing.allocator);
    defer host.deinit();
    const req = &host.messages[@backingInt(Target.client_request)];
    // "a+b" is no "a b", and "%2526" is a "%26", not an '&'.
    req.query = "first%20name=Ann%20Lee&a%26b=1&a+b=2&%2526=3&100%25=4&q%3dx=0";
    const result = runRemap(&rules, &host);
    try testing.expectEqual(interp.Outcome.completed, result.outcome);
    try expectHeader(&host, .client_request, "X-Name", &.{"Ann Lee"});
    try testing.expectEqualStrings("first%20name=Ann%20Lee&a+b=2&%2526=3&q%3Dx=1", req.query);
}

test "keepQueryParams, and a query left as it was is not a remap" {
    const source =
        \\const burrow = @import("burrow");
        \\
        \\pub fn remap(req: burrow.ClientRequest) void {
        \\    req.keepQueryParams(.{ "id", "page" });
        \\    req.rmQueryParam("x");
        \\}
    ;
    var rules = try loadOk(source);
    defer rules.deinit();

    var host = MockHost.init(testing.allocator);
    defer host.deinit();
    const req = &host.messages[@backingInt(Target.client_request)];
    req.query = "a=1&id=7&b&page=2&ID=8";
    const result = runRemap(&rules, &host);
    try testing.expectEqual(interp.RemapStatus.did_remap, result.remap_status);
    try testing.expectEqualStrings("id=7&page=2", req.query);

    var kept = MockHost.init(testing.allocator);
    defer kept.deinit();
    kept.messages[@backingInt(Target.client_request)].query = "id=7";
    try testing.expectEqual(interp.RemapStatus.no_remap, runRemap(&rules, &kept).remap_status);

    var none = MockHost.init(testing.allocator);
    defer none.deinit();
    const none_req = &none.messages[@backingInt(Target.client_request)];
    none_req.query = "a=1";
    try testing.expectEqual(interp.RemapStatus.did_remap, runRemap(&rules, &none).remap_status);
    try testing.expectEqualStrings("", none_req.query);
}

test "large queries: read in place, changed up to the query buffer" {
    const source =
        \\const burrow = @import("burrow");
        \\
        \\pub fn remap(req: burrow.ClientRequest) void {
        \\    if (req.queryParam("last").eql("1")) {
        \\        req.setHeader("X-Last", "1");
        \\    }
        \\    req.rmQueryParam("first");
        \\}
    ;
    var rules = try loadOk(source);
    defer rules.deinit();
    const pad = "p=xxxxxxxxxxxxxxxx";
    for ([_]struct { usize, interp.Outcome }{ .{ 1500, .completed }, .{ 2000, .failed_closed } }) |c| {
        var text: std.ArrayList(u8) = .empty;
        defer text.deinit(testing.allocator);
        try text.appendSlice(testing.allocator, "first=1");
        for (0..c[0]) |_| {
            try text.appendSlice(testing.allocator, "&" ++ pad);
        }
        try text.appendSlice(testing.allocator, "&last=1");
        var host = MockHost.init(testing.allocator);
        defer host.deinit();
        host.messages[@backingInt(Target.client_request)].query = text.items;
        try testing.expectEqual(c[1], runRemap(&rules, &host).outcome);
        try expectHeader(&host, .client_request, "X-Last", &.{"1"});
        if (c[1] == .failed_closed) {
            try testing.expectEqual(@as(?anyerror, error.ScratchOverflow), host.last_error);
        } else {
            try testing.expect(std.mem.startsWith(u8, host.messages[@backingInt(Target.client_request)].query, pad));
        }
    }
}

test "query parameters are checked when the rules load" {
    const head = "const burrow = @import(\"burrow\");\npub fn remap(req: burrow.ClientRequest) void {\n    ";
    const cases = [_]struct { []const u8, usize, []const u8 }{
        .{ head ++ "if (req.queryParam(\"a b\").eql(\"1\")) {}\n}", 3, "'a b' is not a query parameter name" },
        .{ head ++ "if (req.queryParam(\"100%\").eql(\"1\")) {}\n}", 3, "'100%' is not a query parameter name; names are not empty, have no spaces, controls, '&', '=' or '#', and use '%' only in escapes such as %20" },
        .{ head ++ "req.rmQueryParam(.{ \"a\", \"b%2g\" });\n}", 3, "'b%2g' is not a query parameter name" },
        .{ head ++ "if (req.queryParam(\"\").eql(\"1\")) {}\n}", 3, "'' is not a query parameter name" },
        .{ head ++ "if (req.queryParam(req.path()).eql(\"1\")) {}\n}", 3, "a query parameter name is a string literal" },
        .{ head ++ "if (req.queryParam(\"a\").decoded().exists()) {}\n}", 3, "exists() tests a value that decoded() doesn't change" },
        .{ head ++ "req.setQueryParam(\"a\", \"1&b=2\");\n}", 3, "a query parameter value can't contain" },
        .{ head ++ "req.rmQueryParam(.{ \"a\", \"b=1\" });\n}", 3, "'b=1' is not a query parameter name" },
        .{ head ++ "req.keepQueryParams(.{});\n}", 3, "setQuery(\"\") removes them all" },
        .{ head ++ "req.rmQueryParam(\"a\", \"b\");\n}", 3, "rmQueryParam takes 1 argument(s)" },
        .{ "const burrow = @import(\"burrow\");\npub fn send_request(sreq: burrow.ServerRequest) void {\n    if (sreq.queryParam(\"a\").exists()) {}\n}", 3, "queryParam() is only available on the client request" },
        .{ "const burrow = @import(\"burrow\");\npub fn read_request(req: burrow.ClientRequest) void {\n    req.setQueryParam(\"a\", \"1\");\n}", 3, "only available in remap" },
    };
    for (cases) |c| {
        try expectRejected(c[0], c[1], c[2]);
    }
}

test "querySuffix appends the query to redirect targets and Location" {
    const source =
        \\const burrow = @import("burrow");
        \\
        \\pub fn remap(req: burrow.ClientRequest) void {
        \\    if (req.path().startsWith("old/")) {
        \\        req.redirect(301, .{ "https://new.example/", req.path(), req.querySuffix() });
        \\    }
        \\    req.redirect(302, .{ "https://edge.example/?src=edge", req.querySuffix(), "#top" });
        \\}
        \\
        \\pub fn send_response(resp: burrow.ClientResponse, req: burrow.ClientRequest) void {
        \\    if (resp.status().eql(503)) {
        \\        resp.redirect(302, .{ "https://backup.example/", req.path(), req.querySuffix() });
        \\    }
        \\}
    ;
    var rules = try loadOk(source);
    defer rules.deinit();
    const cases = [_]struct { []const u8, []const u8, []const u8 }{
        .{ "old/a", "id=7&p=2", "https://new.example/old/a?id=7&p=2" },
        .{ "old/a", "", "https://new.example/old/a" },
        .{ "b", "id=7", "https://edge.example/?src=edge&id=7#top" },
        .{ "b", "", "https://edge.example/?src=edge#top" },
    };
    for (cases) |c| {
        var host = MockHost.init(testing.allocator);
        defer host.deinit();
        const req = &host.messages[@backingInt(Target.client_request)];
        req.path = c[0];
        req.query = c[1];
        try testing.expectEqual(interp.Outcome.completed, runRemap(&rules, &host).outcome);
        try testing.expectEqualStrings(c[2], host.redirect_location.items);
    }

    var host = MockHost.init(testing.allocator);
    defer host.deinit();
    host.messages[@backingInt(Target.client_response)].status = 503;
    const req = &host.messages[@backingInt(Target.client_request)];
    req.path = "a";
    req.query = "id=7";
    var scratch: [64]u8 = undefined;
    try testing.expectEqual(interp.Outcome.completed, interp.run(MockHost, &host, rules.planFor(.send_response).?, &scratch).outcome);
    try expectHeader(&host, .client_response, "Location", &.{"https://backup.example/a?id=7"});
}

test "querySuffix is checked when the rules load" {
    const head = "const burrow = @import(\"burrow\");\npub fn remap(req: burrow.ClientRequest) void {\n    ";
    const cases = [_]struct { []const u8, usize, []const u8 }{
        .{ head ++ "req.setQuery(.{ \"a=1\", req.querySuffix() });\n}", 3, "querySuffix() is for whole URLs" },
        .{ head ++ "req.setPath(.{ \"a\", req.querySuffix() });\n}", 3, "querySuffix() is for whole URLs" },
        .{ head ++ "req.setQueryParam(\"a\", req.querySuffix());\n}", 3, "querySuffix() is for whole URLs" },
        .{ head ++ "req.setCookie(\"a\", req.querySuffix());\n}", 3, "querySuffix() is for whole URLs" },
        .{ head ++ "if (req.querySuffix().eql(\"?a\")) {}\n}", 3, "querySuffix() is part of a value; test query() instead" },
        .{ head ++ "req.setHeader(\"X\", req.querySuffix(1));\n}", 3, "querySuffix takes 0 argument(s)" },
        .{ "const burrow = @import(\"burrow\");\npub fn send_request(sreq: burrow.ServerRequest) void {\n    sreq.setHeader(\"X\", sreq.querySuffix());\n}", 3, "querySuffix() is only available on the client request" },
    };
    for (cases) |c| {
        try expectRejected(c[0], c[1], c[2]);
    }
}

test "setUrl replaces the whole client request URL" {
    const source =
        \\const burrow = @import("burrow");
        \\
        \\pub fn remap(req: burrow.ClientRequest) void {
        \\    if (req.path().startsWith("legacy/")) {
        \\        req.setUrl("https://legacy.origin.example:8443/app?v=1");
        \\    } else if (req.header("X-Target").exists()) {
        \\        req.setUrl(req.header("X-Target"));
        \\    } else {
        \\        req.setUrl(.{ "http://[2001:db8::1]/v2/", req.path(), req.querySuffix() });
        \\    }
        \\    req.setHeader("X-Port", req.port());
        \\}
    ;
    var rules = try loadOk(source);
    defer rules.deinit();
    const cases = [_]struct { []const u8, ?[]const u8, [5][]const u8 }{
        .{ "legacy/x", null, .{ "https", "legacy.origin.example", "8443", "app", "v=1" } },
        .{ "a", null, .{ "http", "[2001:db8::1]", "80", "v2/a", "id=7" } },
        .{ "a", "HTTPS://other.example/p", .{ "https", "other.example", "443", "p", "" } },
    };
    for (cases) |c| {
        var host = MockHost.init(testing.allocator);
        defer host.deinit();
        const req = &host.messages[@backingInt(Target.client_request)];
        req.path = c[0];
        req.query = "id=7";
        req.port = 8080;
        if (c[1]) |target| {
            try host.addField(.client_request, "X-Target", target);
        }
        const result = runRemap(&rules, &host);
        try testing.expectEqual(interp.Outcome.completed, result.outcome);
        try testing.expectEqual(interp.RemapStatus.did_remap, result.remap_status);
        try testing.expectEqualStrings(c[2][0], req.scheme);
        try testing.expectEqualStrings(c[2][1], req.host);
        try expectHeader(&host, .client_request, "X-Port", &.{c[2][2]});
        try testing.expectEqualStrings(c[2][3], req.path);
        try testing.expectEqualStrings(c[2][4], req.query);
    }

    // A target a client could use to reach another host, or to add a
    // request line, fails the op and leaves the URL as it was.
    for ([_][]const u8{ "http://u@evil.example/", "http://h/a b", "/relative", "http://h//evil.example/", "http://h/#f" }) |target| {
        var host = MockHost.init(testing.allocator);
        defer host.deinit();
        const req = &host.messages[@backingInt(Target.client_request)];
        req.path = "a";
        try host.addField(.client_request, "X-Target", target);
        try testing.expectEqual(interp.Outcome.failed_closed, runRemap(&rules, &host).outcome);
        try testing.expectEqual(@as(?anyerror, error.InvalidUrlValue), host.last_error);
        try testing.expectEqualStrings("example.com", req.host);
        try testing.expectEqualStrings("a", req.path);
    }
}

test "setUrl is checked when the rules load" {
    const head = "const burrow = @import(\"burrow\");\npub fn remap(req: burrow.ClientRequest) void {\n    ";
    const cases = [_]struct { []const u8, usize, []const u8 }{
        .{ head ++ "req.setUrl(\"/a/b\");\n}", 3, "setUrl takes an absolute http or https URL" },
        .{ head ++ "req.setUrl(\"ftp://h/\");\n}", 3, "setUrl takes an absolute http or https URL" },
        .{ head ++ "req.setUrl(\"http://h/a#top\");\n}", 3, "setUrl takes an absolute http or https URL" },
        .{ head ++ "req.setUrl(\"http://h:99999/\");\n}", 3, "setUrl takes an absolute http or https URL" },
        .{ head ++ "req.setUrl(\"http://h/\", \"x\");\n}", 3, "setUrl takes 1 argument(s)" },
        .{ "const burrow = @import(\"burrow\");\npub fn read_request(req: burrow.ClientRequest) void {\n    req.setUrl(\"http://h/\");\n}", 3, "only available in remap" },
        .{ "const burrow = @import(\"burrow\");\npub fn send_request(sreq: burrow.ServerRequest) void {\n    sreq.setUrl(\"http://h/\");\n}", 3, "only available in remap" },
    };
    for (cases) |c| {
        try expectRejected(c[0], c[1], c[2]);
    }
}

test "respond answers in remap, and setBody replaces a generated body" {
    const source =
        \\const burrow = @import("burrow");
        \\
        \\pub fn remap(req: burrow.ClientRequest) void {
        \\    if (req.path().eql("health")) {
        \\        req.respond(200, "ok\n", "text/plain");
        \\    } else if (req.path().startsWith("gone/")) {
        \\        req.respond(410, .{ "{\"gone\": \"", req.path(), "\"}\n" }, "application/json");
        \\    } else if (req.path().eql("default")) {
        \\        req.respond(403, "", "text/plain");
        \\    }
        \\    req.setHeader("X-Not-Answered", "1");
        \\}
        \\
        \\pub fn send_response(resp: burrow.ClientResponse) void {
        \\    if (resp.status().eql(502)) {
        \\        resp.setBody("upstream down\n", "text/plain; charset=utf-8");
        \\    }
        \\}
    ;
    var rules = try loadOk(source);
    defer rules.deinit();

    const cases = [_]struct { []const u8, u16, []const u8, []const u8 }{
        .{ "health", 200, "ok\n", "text/plain" },
        .{ "gone/a", 410, "{\"gone\": \"gone/a\"}\n", "application/json" },
        .{ "default", 403, "", "text/plain" },
    };
    var buf: [2][]const u8 = undefined;
    for (cases) |c| {
        var host = MockHost.init(testing.allocator);
        defer host.deinit();
        host.messages[@backingInt(Target.client_request)].path = c[0];
        const result = runRemap(&rules, &host);
        try testing.expectEqual(interp.Outcome.completed, result.outcome);
        // Stopping, so a plugin chained after zig_dsl in the same rule
        // doesn't act on a request that is already answered.
        try testing.expectEqual(interp.RemapStatus.no_remap_stop, result.remap_status);
        try testing.expectEqual(@as(?u16, c[1]), host.body_status);
        try testing.expectEqualStrings(c[2], host.body.items);
        try testing.expectEqualStrings(c[3], host.content_type.items);
        // Core answers the client, so no rule after respond runs.
        try testing.expectEqual(cast(usize, 0), host.values(.client_request, "X-Not-Answered", &buf).len);
    }

    var host = MockHost.init(testing.allocator);
    defer host.deinit();
    host.messages[@backingInt(Target.client_request)].path = "other";
    _ = runRemap(&rules, &host);
    try testing.expectEqual(@as(?u16, null), host.body_status);
    try expectHeader(&host, .client_request, "X-Not-Answered", &.{"1"});

    host.messages[@backingInt(Target.client_response)].status = 502;
    var scratch: [64]u8 = undefined;
    try testing.expectEqual(interp.Outcome.completed, interp.run(MockHost, &host, rules.planFor(.send_response).?, &scratch).outcome);
    try testing.expectEqual(@as(?u16, 0), host.body_status);
    try testing.expectEqualStrings("upstream down\n", host.body.items);
    try testing.expectEqualStrings("text/plain; charset=utf-8", host.content_type.items);
}

test "respond and setBody are checked when the rules load" {
    const head = "const burrow = @import(\"burrow\");\n";
    const remap = head ++ "pub fn remap(req: burrow.ClientRequest) void {\n    ";
    const send = head ++ "pub fn send_response(resp: burrow.ClientResponse) void {\n    ";
    const cases = [_]struct { []const u8, usize, []const u8 }{
        .{ remap ++ "req.respond(204, \"x\", \"text/plain\");\n}", 3, "not 204" },
        .{ remap ++ "req.respond(304, \"x\", \"text/plain\");\n}", 3, "not 304" },
        .{ remap ++ "req.respond(301, \"x\", \"text/plain\");\n}", 3, "which is redirect(); not 301" },
        .{ remap ++ "req.respond(199, \"x\", \"text/plain\");\n}", 3, "not 199" },
        .{ remap ++ "req.respond(403, \"x\", req.header(\"Accept\"));\n}", 3, "a content type is a non-empty string literal" },
        .{ remap ++ "req.respond(403, \"x\", \"\");\n}", 3, "a content type is a non-empty string literal" },
        .{ remap ++ "req.respond(403, \"x\", \"text/plain\\r\\nX: y\");\n}", 3, "a content type is a non-empty string literal" },
        .{ remap ++ "req.respond(403, \"x\");\n}", 3, "respond takes 3 argument(s)" },
        .{ remap ++ "req.setBody(\"x\", \"text/plain\");\n}", 3, "only available on the response in send_response" },
        .{ send ++ "resp.respond(403, \"x\", \"text/plain\");\n}", 3, "only available on the client request in remap" },
        .{ head ++ "pub fn read_response(resp: burrow.ServerResponse) void {\n    resp.setBody(\"x\", \"text/plain\");\n}", 3, "only available on the response in send_response" },
        .{ send ++ "resp.setBody(\"x\", \"text/plain\", \"y\");\n}", 3, "setBody takes 2 argument(s)" },
    };
    for (cases) |c| {
        try expectRejected(c[0], c[1], c[2]);
    }
}

test "burrow.file is a body whose contents the loader's caller gives, each path once" {
    const source =
        \\const burrow = @import("burrow");
        \\
        \\pub fn remap(req: burrow.ClientRequest) void {
        \\    if (req.path().startsWith("admin/")) {
        \\        req.respond(403, burrow.file("errors/403.json"), "application/json");
        \\    } else if (req.path().eql("big")) {
        \\        req.respond(503, burrow.file("big.html"), "text/html");
        \\    }
        \\}
        \\
        \\pub fn send_response(resp: burrow.ClientResponse) void {
        \\    resp.setBody(burrow.file("errors/403.json"), "application/json");
        \\}
    ;
    var rules = try loadOk(source);
    defer rules.deinit();
    try testing.expectEqual(cast(usize, 2), rules.files.len);
    try testing.expectEqualStrings("errors/403.json", rules.files[0].path);
    try testing.expectEqual(cast(usize, 5), rules.files[0].line);
    try testing.expectEqual(cast(usize, 38), rules.files[0].column);
    try testing.expectEqualStrings("big.html", rules.files[1].path);

    // Larger than runRemap's scratch buffer: a body from a file is used
    // as it is.
    const big: [300]u8 = @splat('x');
    try rules.setFile(0, "{\"denied\": true}\n");
    try rules.setFile(1, &big);
    var scratch: [64]u8 = undefined;

    const cases = [_]struct { []const u8, u16, []const u8 }{
        .{ "admin/x", 403, "{\"denied\": true}\n" },
        .{ "big", 503, &big },
    };
    for (cases) |c| {
        var host = MockHost.init(testing.allocator);
        defer host.deinit();
        host.messages[@backingInt(Target.client_request)].path = c[0];
        try testing.expectEqual(interp.Outcome.completed, runRemap(&rules, &host).outcome);
        try testing.expectEqual(@as(?u16, c[1]), host.body_status);
        try testing.expectEqualStrings(c[2], host.body.items);
    }

    // The same path is one file, so send_response has its contents too.
    var host = MockHost.init(testing.allocator);
    defer host.deinit();
    try testing.expectEqual(interp.Outcome.completed, interp.run(MockHost, &host, rules.planFor(.send_response).?, &scratch).outcome);
    try testing.expectEqualStrings("{\"denied\": true}\n", host.body.items);
}

test "burrow.file is checked when the rules load" {
    const head = "const burrow = @import(\"burrow\");\n";
    const remap = head ++ "pub fn remap(req: burrow.ClientRequest) void {\n    ";
    const cases = [_]struct { []const u8, usize, []const u8 }{
        .{ remap ++ "req.respond(403, .{ \"a\", burrow.file(\"x.html\") }, \"text/html\");\n}", 3, "burrow.file is a whole body" },
        .{ remap ++ "req.setHeader(\"X\", burrow.file(\"x.html\"));\n}", 3, "burrow.file is a whole body" },
        .{ remap ++ "req.respond(403, burrow.file(req.path()), \"text/html\");\n}", 3, "burrow.file takes the path of a file" },
        .{ remap ++ "req.respond(403, burrow.file(\"\"), \"text/html\");\n}", 3, "burrow.file takes the path of a file" },
        .{ remap ++ "req.respond(403, burrow.file(\"a\", \"b\"), \"text/html\");\n}", 3, "burrow.file takes the path of a file" },
    };
    for (cases) |c| {
        try expectRejected(c[0], c[1], c[2]);
    }
}

test "setBodyFrom asks for a URL's body in read_response, and a later call replaces an earlier one" {
    const source =
        \\const burrow = @import("burrow");
        \\
        \\pub fn read_response(resp: burrow.ServerResponse, req: burrow.ClientRequest) void {
        \\    if (resp.status().eql(404)) {
        \\        resp.setBodyFrom("http://errors.example/404.html");
        \\        resp.setBodyFrom(.{ "http://errors.example/", req.path() }, "application/json");
        \\    } else if (resp.status().eql(410)) {
        \\        resp.setBodyFrom("https://errors.example:8443/gone.html");
        \\    } else if (resp.status().eql(503)) {
        \\        resp.setBodyFrom(.{ "/errors/", req.path() });
        \\    }
        \\    resp.setHeader("X-After", "1");
        \\}
    ;
    var rules = try loadOk(source);
    defer rules.deinit();
    var scratch: [64]u8 = undefined;

    const cases = [_]struct { u16, []const u8, ?[]const u8 }{
        .{ 404, "http://errors.example/a/b", "application/json" },
        .{ 410, "https://errors.example:8443/gone.html", null },
        .{ 200, "", null },
    };
    for (cases) |c| {
        var host = MockHost.init(testing.allocator);
        defer host.deinit();
        host.messages[@backingInt(Target.client_request)].path = "a/b";
        host.messages[@backingInt(Target.server_response)].status = c[0];
        try testing.expectEqual(interp.Outcome.completed, interp.run(MockHost, &host, rules.planFor(.read_response).?, &scratch).outcome);
        try testing.expectEqualStrings(c[1], host.body_from.items);
        if (c[2]) |content_type| {
            try testing.expectEqualStrings(content_type, host.body_from_type.?.items);
        } else {
            try testing.expectEqual(null, host.body_from_type);
        }
        // The fetch waits for the rules, so the ones after it still run.
        try expectHeader(&host, .server_response, "X-After", &.{"1"});
    }

    // A built value that isn't an absolute URL fails the rules, as the
    // default policy fails closed, and asks for no fetch.
    var host = MockHost.init(testing.allocator);
    defer host.deinit();
    host.messages[@backingInt(Target.client_request)].path = "a/b";
    host.messages[@backingInt(Target.server_response)].status = 503;
    try testing.expectEqual(interp.Outcome.failed_closed, interp.run(MockHost, &host, rules.planFor(.read_response).?, &scratch).outcome);
    try testing.expectEqualStrings("", host.body_from.items);
}

test "setBodyFrom is checked when the rules load" {
    const head = "const burrow = @import(\"burrow\");\n";
    const read = head ++ "pub fn read_response(resp: burrow.ServerResponse) void {\n    ";
    const cases = [_]struct { []const u8, usize, []const u8 }{
        .{ head ++ "pub fn send_response(resp: burrow.ClientResponse) void {\n    resp.setBodyFrom(\"http://e.example/\");\n}", 3, "only available on the server response in read_response" },
        .{ head ++ "pub fn remap(req: burrow.ClientRequest) void {\n    req.setBodyFrom(\"http://e.example/\");\n}", 3, "only available on the server response in read_response" },
        .{ read ++ "resp.setBodyFrom(\"/404.html\");\n}", 3, "absolute" },
        .{ read ++ "resp.setBodyFrom(\"ftp://e.example/404.html\");\n}", 3, "absolute" },
        .{ read ++ "resp.setBodyFrom(\"http://e.example/\", \"\");\n}", 3, "a content type is a non-empty string literal" },
        .{ read ++ "resp.setBodyFrom();\n}", 3, "setBodyFrom takes a URL and an optional content type" },
        .{ read ++ "resp.setBodyFrom(\"http://e.example/\", \"text/html\", \"x\");\n}", 3, "setBodyFrom takes a URL and an optional content type" },
    };
    for (cases) |c| {
        try expectRejected(c[0], c[1], c[2]);
    }
}

test "burrow.now() tests the current UTC time, read once per run" {
    const source =
        \\const burrow = @import("burrow");
        \\
        \\pub fn remap(req: burrow.ClientRequest) void {
        \\    if (burrow.now().weekday().in(1, 5) and burrow.now().hour().in(9, 16)) {
        \\        req.setHeader("X-Hours", "office");
        \\    } else if (burrow.now().hour().in(22, 23) or burrow.now().hour().in(0, 5)) {
        \\        req.setHeader("X-Hours", "night");
        \\    }
        \\    if (burrow.now().month().eql(12) and burrow.now().day().in(24, 26)) {
        \\        req.setHeader("X-Holiday", "1");
        \\    }
        \\    if (burrow.now().year().eql(2026) and burrow.now().yearDay().eql(339) and !burrow.now().minute().in(30, 59)) {
        \\        req.setHeader("X-Day", "339");
        \\    }
        \\}
        \\
        \\pub fn send_response(resp: burrow.ClientResponse) void {
        \\    if (burrow.now().hour().eql(23)) {
        \\        resp.setHeader("X-Late", "1");
        \\    }
        \\}
    ;
    var rules = try loadOk(source);
    defer rules.deinit();

    const cases = [_]struct { i64, ?[]const u8, bool, bool }{
        // Saturday 2026-12-05 00:15: a weekend night, the year's 339th day.
        .{ 1796429700, "night", false, true },
        // Friday 2026-12-04 09:00 and 16:59, then 17:00.
        .{ 1796374800, "office", false, false },
        .{ 1796403540, "office", false, false },
        .{ 1796403600, null, false, false },
        // Thursday 2026-12-24 23:59.
        .{ 1798156740, "night", true, false },
    };
    var buf: [2][]const u8 = undefined;
    for (cases) |c| {
        var host = MockHost.init(testing.allocator);
        defer host.deinit();
        host.now_seconds = c[0];
        const result = runRemap(&rules, &host);
        try testing.expectEqual(interp.Outcome.completed, result.outcome);
        // Every test in the run sees the same instant.
        try testing.expectEqual(cast(usize, 1), host.now_calls);
        const hours = host.values(.client_request, "X-Hours", &buf);
        if (c[1]) |want| {
            try expectHeader(&host, .client_request, "X-Hours", &.{want});
        } else {
            try testing.expectEqual(cast(usize, 0), hours.len);
        }
        try testing.expectEqual(cast(usize, @intFromBool(c[2])), host.values(.client_request, "X-Holiday", &buf).len);
        try testing.expectEqual(cast(usize, @intFromBool(c[3])), host.values(.client_request, "X-Day", &buf).len);
    }

    var host = MockHost.init(testing.allocator);
    defer host.deinit();
    host.now_seconds = 1798156740;
    var scratch: [64]u8 = undefined;
    try testing.expectEqual(interp.Outcome.completed, interp.run(MockHost, &host, rules.planFor(.send_response).?, &scratch).outcome);
    try expectHeader(&host, .client_response, "X-Late", &.{"1"});
}

test "burrow.now() parts and epoch() in values and tests, from the run's one instant" {
    const source =
        \\const burrow = @import("burrow");
        \\
        \\pub fn remap(req: burrow.ClientRequest) void {
        \\    req.setHeader("X-Now", .{ burrow.now().year(), "-", burrow.now().month(), "-", burrow.now().day(), " ", burrow.now().hour(), ":", burrow.now().minute(), " wd", burrow.now().weekday(), " yd", burrow.now().yearDay() });
        \\    req.setHeader("X-Epoch", burrow.now().epoch());
        \\    req.setHeader("X-Date", burrow.now().httpDate());
        \\    if (burrow.now().epoch().gt(1798156739)) {
        \\        req.setHeader("X-After", "1");
        \\    }
        \\    if (burrow.now().epoch().in(1796374800, 1796403599) and burrow.now().hour().in(9, 16)) {
        \\        req.setHeader("X-Window", "1");
        \\    }
        \\}
    ;
    var rules = try loadOk(source);
    defer rules.deinit();

    const is_after = true;
    const is_in_window = true;
    const Case = struct { description: []const u8, seconds: i64, now: []const u8, epoch: []const u8, date: []const u8, is_after: bool, is_in_window: bool };
    for ([_]Case{
        .{ .description = "Thursday 2026-12-24 23:59", .seconds = 1798156740, .now = "2026-12-24 23:59 wd4 yd358", .epoch = "1798156740", .date = "Thu, 24 Dec 2026 23:59:00 GMT", .is_after = is_after, .is_in_window = !is_in_window },
        .{ .description = "Friday 2026-12-04 09:00, numbers without padding", .seconds = 1796374800, .now = "2026-12-4 9:0 wd5 yd338", .epoch = "1796374800", .date = "Fri, 04 Dec 2026 09:00:00 GMT", .is_after = !is_after, .is_in_window = is_in_window },
        .{ .description = "the epoch itself", .seconds = 0, .now = "1970-1-1 0:0 wd4 yd1", .epoch = "0", .date = "Thu, 01 Jan 1970 00:00:00 GMT", .is_after = !is_after, .is_in_window = !is_in_window },
        .{ .description = "a clock before 1970 is clamped to it", .seconds = -86400, .now = "1970-1-1 0:0 wd4 yd1", .epoch = "0", .date = "Thu, 01 Jan 1970 00:00:00 GMT", .is_after = !is_after, .is_in_window = !is_in_window },
    }) |c| {
        errdefer std.debug.print("case: {s}\n", .{c.description});
        var host = MockHost.init(testing.allocator);
        defer host.deinit();
        host.now_seconds = c.seconds;
        try testing.expectEqual(interp.Outcome.completed, runRemap(&rules, &host).outcome);
        // Values and tests all read the one instant.
        try testing.expectEqual(cast(usize, 1), host.now_calls);
        try expectHeader(&host, .client_request, "X-Now", &.{c.now});
        try expectHeader(&host, .client_request, "X-Epoch", &.{c.epoch});
        try expectHeader(&host, .client_request, "X-Date", &.{c.date});
        var buf: [2][]const u8 = undefined;
        try testing.expectEqual(cast(usize, @intFromBool(c.is_after)), host.values(.client_request, "X-After", &buf).len);
        try testing.expectEqual(cast(usize, @intFromBool(c.is_in_window)), host.values(.client_request, "X-Window", &buf).len);
    }
}

test "burrow.now() tests are checked when the rules load" {
    const head = "const burrow = @import(\"burrow\");\n";
    const remap = head ++ "pub fn remap(req: burrow.ClientRequest) void {\n    ";
    const cases = [_]struct { []const u8, usize, []const u8 }{
        .{ remap ++ "if (burrow.now().hour().in(9, 24)) req.setHeader(\"A\", \"1\");\n}", 3, "hour() is 0-23, in UTC; 24 is outside it" },
        .{ remap ++ "if (burrow.now().month().eql(0)) req.setHeader(\"A\", \"1\");\n}", 3, "month() is 1-12, in UTC; 0 is outside it" },
        .{ remap ++ "if (burrow.now().yearDay().eql(367)) req.setHeader(\"A\", \"1\");\n}", 3, "yearDay() is 1-366" },
        .{ remap ++ "if (burrow.now().year().eql(99999)) req.setHeader(\"A\", \"1\");\n}", 3, "year() is 1970-9999" },
        .{ remap ++ "if (burrow.now().hour().in(22, 6)) req.setHeader(\"A\", \"1\");\n}", 3, "range 22-6 is empty; to wrap around, test in(22, 23) or in(0, 6)" },
        .{ remap ++ "if (burrow.now().hour().eql(0x9)) req.setHeader(\"A\", \"1\");\n}", 3, "a time is a plain decimal number" },
        .{ remap ++ "if (burrow.now().hour().eql(req.header(\"H\"))) req.setHeader(\"A\", \"1\");\n}", 3, "expected a number" },
        .{ remap ++ "if (burrow.now().hour().startsWith(\"1\")) req.setHeader(\"A\", \"1\");\n}", 3, "a time supports in(lo, hi) and eql(n)" },
        .{ remap ++ "if (burrow.now().second().eql(1)) req.setHeader(\"A\", \"1\");\n}", 3, "burrow.now() has year(), month()" },
        .{ remap ++ "if (burrow.now(1).hour().eql(1)) req.setHeader(\"A\", \"1\");\n}", 3, "now takes 0 argument(s), not 1" },
        .{ remap ++ "if (burrow.now().hour(1).eql(1)) req.setHeader(\"A\", \"1\");\n}", 3, "hour takes 0 argument(s), not 1" },
        .{ remap ++ "req.setHeader(\"A\", burrow.now());\n}", 3, "burrow.now() is the current time; read a part of it" },
        .{ remap ++ "req.setHeader(\"A\", burrow.now().second());\n}", 3, "burrow.now() has year(), month(), day(), hour(), minute(), weekday(), yearDay(), epoch() and httpDate(), not 'second'" },
        .{ remap ++ "if (burrow.now().httpDate().eql(\"x\")) req.setHeader(\"A\", \"1\");\n}", 3, "burrow.now().httpDate() is part of a value, such as a Date or Expires header's" },
        .{ remap ++ "req.setHeader(\"A\", burrow.now().httpDate(1));\n}", 3, "httpDate takes 0 argument(s), not 1" },
        .{ remap ++ "req.setHeader(\"A\", burrow.now().epoch(1));\n}", 3, "epoch takes 0 argument(s), not 1" },
        .{ remap ++ "if (burrow.now().epoch().eql(4294967296)) req.setHeader(\"A\", \"1\");\n}", 3, "a number" },
        .{ remap ++ "if (burrow.now().epoch().startsWith(\"1\")) req.setHeader(\"A\", \"1\");\n}", 3, "a number supports in(lo, hi), eql(n), lt(n) and gt(n)" },
    };
    for (cases) |c| {
        try expectRejected(c[0], c[1], c[2]);
    }
}

test "cacheStatus() in conditions and values after the cache lookup" {
    const source =
        \\const burrow = @import("burrow");
        \\
        \\pub fn send_response(resp: burrow.ClientResponse) void {
        \\    resp.setHeader("X-Cache", .{ "cache=", burrow.cacheStatus() });
        \\    if (burrow.cacheStatus().eql("hit-fresh") or burrow.cacheStatus().eqlNoCase("HIT-STALE")) {
        \\        resp.setHeader("X-Hit", "1");
        \\    }
        \\}
    ;
    var rules = try loadOk(source);
    defer rules.deinit();

    const cases = [_]struct { []const u8, bool }{
        .{ "miss", false },
        .{ "hit-fresh", true },
        .{ "hit-stale", true },
        .{ "none", false },
    };
    for (cases) |c| {
        var host = MockHost.init(testing.allocator);
        defer host.deinit();
        host.cache_status = c[0];
        var scratch: [64]u8 = undefined;
        _ = interp.run(MockHost, &host, rules.planFor(.send_response).?, &scratch);
        var buf: [16]u8 = undefined;
        try expectHeader(&host, .client_response, "X-Cache", &.{try std.fmt.bufPrint(&buf, "cache={s}", .{c[0]})});
        try expectHeader(&host, .client_response, "X-Hit", if (c[1]) &.{"1"} else &.{});
    }
}

test "cacheStatus() is checked when the rules load" {
    const head = "const burrow = @import(\"burrow\");\n";
    const send = head ++ "pub fn send_response(resp: burrow.ClientResponse) void {\n    ";
    const cases = [_]struct { []const u8, usize, []const u8 }{
        .{ head ++ "pub fn remap(req: burrow.ClientRequest) void {\n    req.setHeader(\"X\", burrow.cacheStatus());\n}", 3, "comes after remap" },
        .{ head ++ "pub fn remap(req: burrow.ClientRequest) void {\n    if (burrow.cacheStatus().eql(\"miss\")) {\n        req.setHeader(\"X\", \"1\");\n    }\n}", 3, "comes after remap" },
        .{ send ++ "if (burrow.cacheStatus().eql(\"hit\")) {\n        resp.setHeader(\"X\", \"1\");\n    }\n}", 3, "not \"hit\"" },
        .{ send ++ "if (burrow.cacheStatus().eql(\"HIT-FRESH\")) {\n        resp.setHeader(\"X\", \"1\");\n    }\n}", 3, "not \"HIT-FRESH\"" },
        .{ send ++ "if (burrow.cacheStatus().exists()) {\n        resp.setHeader(\"X\", \"1\");\n    }\n}", 3, "exists() applies to" },
        .{ send ++ "resp.setHeader(\"X\", burrow.cacheStatus(1));\n}", 3, "takes 0 argument(s), not 1" },
        .{ send ++ "resp.setHeader(\"X\", burrow.cacheStatus().decoded());\n}", 3, "decoded() applies to" },
    };
    for (cases) |c| {
        try expectRejected(c[0], c[1], c[2]);
    }
}

test "counters are declared once and incremented in any hook" {
    const source =
        \\const burrow = @import("burrow");
        \\const denied = burrow.counter("rules.denied");
        \\const seen = burrow.counter("rules.seen");
        \\
        \\pub fn remap(req: burrow.ClientRequest) void {
        \\    seen.increment();
        \\    if (req.path().startsWith("private/")) {
        \\        denied.increment();
        \\        req.respond(403, "denied", "text/plain");
        \\    }
        \\}
        \\
        \\pub fn send_response() void {
        \\    seen.increment();
        \\}
    ;
    var rules = try loadOk(source);
    defer rules.deinit();
    try testing.expectEqual(cast(usize, 2), rules.counters.len);
    try testing.expectEqualStrings("rules.denied", rules.counters[0].name);
    try testing.expectEqual(cast(usize, 2), rules.counters[0].line);

    var host = MockHost.init(testing.allocator);
    defer host.deinit();
    host.messages[@backingInt(Target.client_request)].path = "private/x";
    _ = runRemap(&rules, &host);
    var scratch: [64]u8 = undefined;
    _ = interp.run(MockHost, &host, rules.planFor(.send_response).?, &scratch);
    try testing.expectEqualSlices(u32, &.{ 1, 2 }, host.counts[0..2]);

    host.messages[@backingInt(Target.client_request)].path = "public/x";
    _ = runRemap(&rules, &host);
    try testing.expectEqualSlices(u32, &.{ 1, 3 }, host.counts[0..2]);
}

test "counters are checked when the rules load" {
    const head = "const burrow = @import(\"burrow\");\n";
    const remap = "pub fn remap() void {\n    c.increment();\n}";
    const cases = [_]struct { []const u8, usize, []const u8 }{
        .{ head ++ "const c = burrow.counter(\"proxy.process.http.completed_requests\");\n" ++ remap, 2, "not core's \"proxy.\" statistics" },
        .{ head ++ "const c = burrow.counter(\"\");\n" ++ remap, 2, "a counter's name is 1-255" },
        .{ head ++ "const c = burrow.counter(\"a b\");\n" ++ remap, 2, "a counter's name is 1-255" },
        .{ head ++ "const c = burrow.counter(\"a\", \"b\");\n" ++ remap, 2, "burrow.counter takes the statistic's name" },
        .{ head ++ "const c = burrow.counter(\"a\");\nconst c = burrow.counter(\"b\");\n" ++ remap, 3, "'c' is already declared" },
        .{ head ++ "const c = burrow.counter(\"a\");\npub fn remap() void {\n    c.add(2);\n}", 4, "a counter only has increment()" },
        .{ head ++ "const c = burrow.counter(\"a\");\npub fn remap() void {\n    c.increment(2);\n}", 4, "takes 0 argument(s), not 1" },
        .{ head ++ "pub fn remap() void {\n    burrow.counter(\"a\");\n}", 3, "session fields such as burrow.sessionFlag(n) are declared at the top level" },
        .{ head ++ "const c = burrow.counter(\"a\");\npub fn remap(req: burrow.ClientRequest) void {\n    req.setHeader(\"X\", c);\n}", 4, "" },
    };
    for (cases) |c| {
        try expectRejected(c[0], c[1], c[2]);
    }
}

test "states are set, cleared, tested and used in values" {
    const source =
        \\const burrow = @import("burrow");
        \\const tier = burrow.state("tier");
        \\const note = burrow.state("note");
        \\
        \\pub fn remap(req: burrow.ClientRequest) void {
        \\    tier.set("gold");
        \\    note.set(req.path());
        \\    if (req.path().startsWith("free/")) {
        \\        tier.set(.{ "free-", req.method() });
        \\        note.clear();
        \\    }
        \\    if (tier.startsWith("free") and !note.exists()) {
        \\        req.setHeader("X-Tier", tier);
        \\    }
        \\    if (tier.matches("^gold$")) {
        \\        req.setHeader("X-Gold", note);
        \\    }
        \\}
    ;
    var rules = try loadOk(source);
    defer rules.deinit();
    try testing.expectEqual(cast(usize, 2), rules.states.len);
    try testing.expectEqualStrings("tier", rules.states[0].name);

    var host = MockHost.init(testing.allocator);
    defer host.deinit();
    host.messages[@backingInt(Target.client_request)].path = "free/x";
    try testing.expectEqual(interp.Outcome.completed, runRemap(&rules, &host).outcome);
    try expectHeader(&host, .client_request, "X-Tier", &.{"free-GET"});
    try expectHeader(&host, .client_request, "X-Gold", &.{});

    var paid = MockHost.init(testing.allocator);
    defer paid.deinit();
    paid.messages[@backingInt(Target.client_request)].path = "paid/x";
    _ = runRemap(&rules, &paid);
    try expectHeader(&paid, .client_request, "X-Tier", &.{});
    try expectHeader(&paid, .client_request, "X-Gold", &.{"paid/x"});
}

test "states are checked when the rules load" {
    const head = "const burrow = @import(\"burrow\");\n";
    const remap = "pub fn remap() void {\n    s.set(\"a\");\n}";
    const cases = [_]struct { []const u8, usize, []const u8 }{
        .{ head ++ "const s = burrow.state(\"\");\n" ++ remap, 2, "a state's name is 1-64" },
        .{ head ++ "const s = burrow.state(\"a b\");\n" ++ remap, 2, "a state's name is 1-64" },
        .{ head ++ "const s = burrow.state(\"a\", \"b\");\n" ++ remap, 2, "burrow.state takes the state's name" },
        .{ head ++ "const s = burrow.state(\"a\");\nconst t = burrow.state(\"a\");\n" ++ remap, 3, "state \"a\" is already declared, as s" },
        .{ head ++ "const s = burrow.state(\"a\");\nconst s = burrow.counter(\"b\");\n" ++ remap, 3, "'s' is already declared" },
        .{ head ++ "const s = burrow.state(\"a\");\npub fn remap() void {\n    s.append(\"x\");\n}", 4, "a state has set(value), set(true), set(false) and clear()" },
        .{ head ++ "const s = burrow.state(\"a\");\npub fn remap() void {\n    s.set();\n}", 4, "takes 1 argument(s), not 0" },
        .{ head ++ "const s = burrow.state(\"a\");\npub fn remap() void {\n    s.clear(\"x\");\n}", 4, "takes 0 argument(s), not 1" },
        .{ head ++ "pub fn remap() void {\n    t.set(\"a\");\n}", 3, "" },
        .{ head ++ "const s = burrow.state(\"a\");\npub fn remap() void {\n    if (s.decoded().eql(\"x\")) {\n        s.clear();\n    }\n}", 4, "" },
    };
    for (cases) |c| {
        try expectRejected(c[0], c[1], c[2]);
    }
}

test "transaction ids and counts are used in values" {
    const source =
        \\const burrow = @import("burrow");
        \\
        \\pub fn remap(req: burrow.ClientRequest) void {
        \\    req.setHeader("X-Txn", burrow.txnId());
        \\    req.setHeader("X-Session", .{ "s", burrow.sessionId() });
        \\    req.setHeader("X-Count", burrow.txnCount());
        \\    req.setHeader("X-Process", burrow.processId());
        \\    req.setHeader("X-Request-Id", burrow.uniqueId());
        \\    req.setHeader("X-Roll", burrow.random(6));
        \\}
    ;
    var rules = try loadOk(source);
    defer rules.deinit();
    var host = MockHost.init(testing.allocator);
    defer host.deinit();
    host.txn_numbers[0..4].* = .{ 18446744073709551615, 42, 3, null };
    host.random_values = &.{9};
    try testing.expectEqual(interp.Outcome.completed, runRemap(&rules, &host).outcome);
    try expectHeader(&host, .client_request, "X-Txn", &.{"18446744073709551615"});
    try expectHeader(&host, .client_request, "X-Session", &.{"s42"});
    try expectHeader(&host, .client_request, "X-Count", &.{"3"});
    try expectHeader(&host, .client_request, "X-Process", &.{host.process_id});
    try expectHeader(&host, .client_request, "X-Request-Id", &.{"8f0e7a52-5d1c-4a8e-9b1a-2c3d4e5f6a7b-18446744073709551615"});
    try expectHeader(&host, .client_request, "X-Roll", &.{"3"});
}

test "random numbers and counts are tested with in and eql" {
    const source =
        \\const burrow = @import("burrow");
        \\
        \\pub fn remap(req: burrow.ClientRequest) void {
        \\    if (burrow.random(100).in(0, 9)) {
        \\        req.setHeader("X-Sampled", "1");
        \\    }
        \\    if (burrow.txnCount().eql(1)) {
        \\        req.setHeader("X-First", "1");
        \\    }
        \\    if (!burrow.txnCount().in(1, 1)) {
        \\        req.setHeader("X-Reused", "1");
        \\    }
        \\}
        \\
        \\pub fn send_request(sreq: burrow.ServerRequest) void {
        \\    if (burrow.serverTxnCount().in(1, 65535)) {
        \\        sreq.setHeader("X-Origin-Reused", burrow.serverTxnCount());
        \\    }
        \\}
    ;
    var rules = try loadOk(source);
    defer rules.deinit();

    // Each case: the draw, the client connection's count, and what remap sets.
    const Case = struct { draw: u16, count: u64, sampled: bool, first: bool };
    for ([_]Case{
        .{ .draw = 0, .count = 1, .sampled = true, .first = true },
        .{ .draw = 9, .count = 2, .sampled = true, .first = false },
        .{ .draw = 10, .count = 1, .sampled = false, .first = true },
        .{ .draw = 105, .count = 5, .sampled = true, .first = false },
    }) |c| {
        var host = MockHost.init(testing.allocator);
        defer host.deinit();
        host.random_values = &.{c.draw};
        host.txn_numbers[@backingInt(plan.TxnNumber.txn_count)] = c.count;
        try testing.expectEqual(interp.Outcome.completed, runRemap(&rules, &host).outcome);
        try expectHeader(&host, .client_request, "X-Sampled", if (c.sampled) &.{"1"} else &.{});
        try expectHeader(&host, .client_request, "X-First", if (c.first) &.{"1"} else &.{});
        try expectHeader(&host, .client_request, "X-Reused", if (c.first) &.{} else &.{"1"});
    }

    // The origin connection's count, and none when there is no connection.
    for ([_]struct { ?u64, []const []const u8 }{ .{ 4, &.{"4"} }, .{ 0, &.{} }, .{ null, &.{} } }) |c| {
        var host = MockHost.init(testing.allocator);
        defer host.deinit();
        host.txn_numbers[@backingInt(plan.TxnNumber.server_txn_count)] = c[0];
        var scratch: [256]u8 = undefined;
        try testing.expectEqual(interp.Outcome.completed, interp.run(MockHost, &host, rules.planFor(.send_request).?, &scratch).outcome);
        try expectHeader(&host, .server_request, "X-Origin-Reused", c[1]);
    }
}

test "ids, counts and random numbers are checked when the rules load" {
    const head = "const burrow = @import(\"burrow\");\npub fn remap(req: burrow.ClientRequest) void {\n";
    const tail = "\n}";
    const cases = [_]struct { []const u8, usize, []const u8 }{
        .{ head ++ "    if (burrow.random(0).in(0, 0)) {}" ++ tail, 3, "n is at least 1" },
        .{ head ++ "    if (burrow.random(10).in(0, 10)) {}" ++ tail, 3, "burrow.random(10) is 0-9, so 10 is outside it" },
        .{ head ++ "    if (burrow.random(10).eql(10)) {}" ++ tail, 3, "burrow.random(10) is 0-9" },
        .{ head ++ "    if (burrow.random(70000).in(0, 1)) {}" ++ tail, 3, "at most 65535" },
        .{ head ++ "    if (burrow.txnCount().in(0, 4294967296)) {}" ++ tail, 3, "a number is at most 4294967295" },
        .{ head ++ "    if (burrow.random(\"10\").in(0, 1)) {}" ++ tail, 3, "takes a plain decimal number" },
        .{ head ++ "    if (burrow.random().in(0, 1)) {}" ++ tail, 3, "takes 1 argument(s), not 0" },
        .{ head ++ "    if (burrow.txnCount().in(3, 1)) {}" ++ tail, 3, "range 3-1 is empty" },
        .{ head ++ "    if (burrow.txnCount().startsWith(\"1\")) {}" ++ tail, 3, "a number supports in(lo, hi), eql(n), lt(n) and gt(n)" },
        .{ head ++ "    if (burrow.txnId().eql(1)) {}" ++ tail, 3, "burrow.txnId() is part of a value" },
        .{ head ++ "    if (burrow.sessionId().in(1, 2)) {}" ++ tail, 3, "burrow.sessionId() is part of a value" },
        .{ head ++ "    if (burrow.uniqueId().eql(\"x\")) {}" ++ tail, 3, "burrow.uniqueId() is part of a value" },
        .{ head ++ "    if (burrow.processId().exists()) {}" ++ tail, 3, "burrow.processId() is part of a value" },
        .{ head ++ "    req.setHeader(\"X\", burrow.serverTxnCount());" ++ tail, 3, "only send_request and read_response have" },
        .{ head ++ "    req.setHeader(\"X\", burrow.txnId(1));" ++ tail, 3, "takes 0 argument(s), not 1" },
        .{ "const burrow = @import(\"burrow\");\npub fn send_response(resp: burrow.ClientResponse) void {\n    if (burrow.serverTxnCount().eql(0)) {}\n}", 3, "only send_request and read_response have" },
    };
    for (cases) |c| {
        try expectRejected(c[0], c[1], c[2]);
    }
}

test "geoDb reads the client's entry, missing where the database has none" {
    const source =
        \\const burrow = @import("burrow");
        \\const country = burrow.geoDb("GeoLite2-Country.mmdb");
        \\const asn = burrow.geoDb("/var/db/GeoLite2-ASN.mmdb");
        \\
        \\pub fn send_response(resp: burrow.ClientResponse) void {
        \\    resp.setHeader("X-Geo", .{ country.country(), "|", country.continent(), "|", asn.asn(), "|", asn.asnName() });
        \\    if (!country.country().exists()) {
        \\        resp.setHeader("X-Unplaced", "1");
        \\    } else if (country.continent().eql("EU") or asn.asn().in(64496, 64511)) {
        \\        resp.setHeader("X-Near", "1");
        \\    }
        \\}
    ;
    var rules = try loadOk(source);
    defer rules.deinit();
    try testing.expectEqual(cast(usize, 2), rules.geo_dbs.len);
    try testing.expectEqualStrings("GeoLite2-Country.mmdb", rules.geo_dbs[0].path);
    try testing.expectEqualStrings("/var/db/GeoLite2-ASN.mmdb", rules.geo_dbs[1].path);
    try testing.expectEqual(cast(usize, 3), rules.geo_dbs[1].line);
    var buf: [2][]const u8 = undefined;
    var scratch: [256]u8 = undefined;

    const Case = struct { description: []const u8, country: ?[]const u8, continent: ?[]const u8, asn: ?u64, asn_name: ?[]const u8, geo: []const u8, unplaced: bool, near: bool };
    for ([_]Case{
        .{ .description = "placed in both", .country = "DE", .continent = "EU", .asn = 3320, .asn_name = "Deutsche Telekom AG", .geo = "DE|EU|3320|Deutsche Telekom AG", .unplaced = false, .near = true },
        .{ .description = "a private ASN", .country = "US", .continent = "NA", .asn = 64500, .asn_name = null, .geo = "US|NA|64500|", .unplaced = false, .near = true },
        .{ .description = "far away", .country = "JP", .continent = "AS", .asn = 2497, .asn_name = "IIJ", .geo = "JP|AS|2497|IIJ", .unplaced = false, .near = false },
        .{ .description = "in neither", .country = null, .continent = null, .asn = null, .asn_name = null, .geo = "|||", .unplaced = true, .near = false },
    }) |c| {
        errdefer std.debug.print("case: {s}\n", .{c.description});
        var host = MockHost.init(testing.allocator);
        defer host.deinit();
        host.geo_text[0][@backingInt(plan.GeoText.country)] = c.country;
        host.geo_text[0][@backingInt(plan.GeoText.continent)] = c.continent;
        host.geo_text[1][@backingInt(plan.GeoText.asn_name)] = c.asn_name;
        host.geo_asn[1] = c.asn;
        try testing.expectEqual(interp.Outcome.completed, interp.run(MockHost, &host, rules.planFor(.send_response).?, &scratch).outcome);
        try testing.expectEqualStrings(c.geo, host.values(.client_response, "X-Geo", &buf)[0]);
        try testing.expectEqual(cast(usize, @intFromBool(c.unplaced)), host.values(.client_response, "X-Unplaced", &buf).len);
        try testing.expectEqual(cast(usize, @intFromBool(c.near)), host.values(.client_response, "X-Near", &buf).len);
    }
}

test "isAnon and isTor test the database they are read from, false where it has no flag" {
    var rules = try loadOk(
        \\const burrow = @import("burrow");
        \\const country = burrow.geoDb("country.mmdb");
        \\const anon = burrow.geoDb("GeoIP2-Anonymous-IP.mmdb");
        \\
        \\pub fn send_response(resp: burrow.ClientResponse) void {
        \\    if (anon.isTor()) {
        \\        resp.setHeader("X-Is", "tor");
        \\    } else if (anon.isAnon() and !country.isAnon()) {
        \\        resp.setHeader("X-Is", "anon");
        \\    }
        \\    if (!anon.isTor()) {
        \\        resp.setHeader("X-Not-Tor", "1");
        \\    }
        \\}
    );
    defer rules.deinit();
    const Flags = std.EnumSet(plan.GeoFlag);
    for ([_]struct { Flags, Flags, ?[]const u8, bool }{
        .{ .empty, .empty, null, true },
        .{ .empty, .initOne(.anonymous), "anon", true },
        .{ .empty, .initMany(&.{ .anonymous, .tor }), "tor", false },
        .{ .initOne(.anonymous), .initOne(.anonymous), null, true },
        // The other database's flag is not this one's.
        .{ .initOne(.tor), .empty, null, true },
    }, 0..) |c, i| {
        errdefer std.debug.print("case {d}\n", .{i});
        var host = MockHost.init(testing.allocator);
        defer host.deinit();
        host.geo_flags[0] = c[0];
        host.geo_flags[1] = c[1];
        var buf: [2][]const u8 = undefined;
        var scratch: [256]u8 = undefined;
        try testing.expectEqual(interp.Outcome.completed, interp.run(MockHost, &host, rules.planFor(.send_response).?, &scratch).outcome);
        const is = host.values(.client_response, "X-Is", &buf);
        if (c[2]) |want| try testing.expectEqualStrings(want, is[0]) else try testing.expectEqual(0, is.len);
        try testing.expectEqual(cast(usize, @intFromBool(c[3])), host.values(.client_response, "X-Not-Tor", &buf).len);
    }
}

test "geolocation databases are checked when the rules load" {
    const head = "const burrow = @import(\"burrow\");\n";
    const geo = "const geo = burrow.geoDb(\"geo.mmdb\");\n";
    const remap = "pub fn remap(req: burrow.ClientRequest) void {\n";
    const cases = [_]struct { []const u8, usize, []const u8 }{
        .{ head ++ "const geo = burrow.geoDb(\"\");\n", 2, "burrow.geoDb takes the path of a MaxMind database" },
        .{ head ++ "const geo = burrow.geoDb(\"a\", \"b\");\n", 2, "burrow.geoDb takes the path of a MaxMind database" },
        .{ head ++ "const name = \"geo.mmdb\";\nconst geo = burrow.geoDb(name);\n", 2, "a declaration must be" },
        .{ head ++ "const geo = burrow.geoDb(\"x\\x00y\");\n", 2, "burrow.geoDb takes the path of a MaxMind database" },
        .{ head ++ geo ++ "const other = burrow.geoDb(\"geo.mmdb\");\n", 3, "database \"geo.mmdb\" is already declared, as geo" },
        .{ head ++ geo ++ "const geo = burrow.counter(\"plugin.x\");\n", 3, "'geo' is already declared" },
        .{ head ++ geo ++ remap ++ "    req.setHeader(\"X\", geo.city());\n}", 4, "a geolocation database has country(), continent(), asn(), asnName(), isAnon() and isTor()" },
        .{ head ++ geo ++ remap ++ "    if (geo.isTor(1)) {}\n}", 4, "takes 0 argument(s), not 1" },
        .{ head ++ geo ++ remap ++ "    req.setHeader(\"X\", geo.isAnon());\n}", 4, "isAnon() is a test on its own" },
        .{ head ++ geo ++ remap ++ "    if (geo.isTor().exists()) {}\n}", 4, "isTor() is a test on its own" },
        .{ head ++ geo ++ remap ++ "    req.setHeader(\"X\", geo.country(1));\n}", 4, "takes 0 argument(s), not 1" },
        .{ head ++ geo ++ remap ++ "    if (geo.asn().exists()) {}\n}", 4, "a number supports in(lo, hi), eql(n), lt(n) and gt(n)" },
        .{ head ++ geo ++ remap ++ "    if (geo.country()) {}\n}", 4, "a condition is a test" },
    };
    for (cases) |c| {
        try expectRejected(c[0], c[1], c[2]);
    }
}

test "a rules file declares at most max_geo_dbs geolocation databases" {
    var source: std.ArrayList(u8) = .empty;
    defer source.deinit(testing.allocator);
    try source.appendSlice(testing.allocator, "const burrow = @import(\"burrow\");\n");
    for (0..plan.max_geo_dbs + 1) |i| {
        try source.print(testing.allocator, "const g{d} = burrow.geoDb(\"g{d}.mmdb\");\n", .{ i, i });
    }
    try expectRejected(source.items, plan.max_geo_dbs + 2, "at most 8 geolocation databases");
}

test "a rules file declares at most max_states states" {
    var source: std.ArrayList(u8) = .empty;
    defer source.deinit(testing.allocator);
    try source.appendSlice(testing.allocator, "const burrow = @import(\"burrow\");\n");
    for (0..plan.max_states + 1) |i| {
        try source.print(testing.allocator, "const s{d} = burrow.state(\"s{d}\");\n", .{ i, i });
    }
    try expectRejected(source.items, plan.max_states + 2, "at most 64 states");
}

test "a rules file declares at most max_counters counters" {
    var source: std.ArrayList(u8) = .empty;
    defer source.deinit(testing.allocator);
    try source.appendSlice(testing.allocator, "const burrow = @import(\"burrow\");\n");
    for (0..plan.max_counters + 1) |i| {
        try source.print(testing.allocator, "const c{d} = burrow.counter(\"plugin.c{d}\");\n", .{ i, i });
    }
    try expectRejected(source.items, plan.max_counters + 2, "at most 64 counters");
}

test "setNextHopStrategy names each strategy once and null clears it" {
    const source =
        \\const burrow = @import("burrow");
        \\
        \\pub fn remap(req: burrow.ClientRequest) void {
        \\    if (req.path().startsWith("video/")) {
        \\        req.setNextHopStrategy("video");
        \\    } else if (req.path().startsWith("legacy/")) {
        \\        req.setNextHopStrategy(null);
        \\    } else if (req.path().startsWith("vod/")) {
        \\        req.setNextHopStrategy("video");
        \\    } else {
        \\        req.setNextHopStrategy("web");
        \\    }
        \\}
    ;
    var rules = try loadOk(source);
    defer rules.deinit();
    try testing.expectEqual(cast(usize, 2), rules.strategies.len);
    try testing.expectEqualStrings("video", rules.strategies[0].name);
    try testing.expectEqual(cast(usize, 5), rules.strategies[0].line);
    try testing.expectEqualStrings("web", rules.strategies[1].name);

    const cases = [_]struct { []const u8, ?u16 }{
        .{ "video/a", 0 },
        .{ "vod/a", 0 },
        .{ "legacy/a", null },
        .{ "other", 1 },
    };
    for (cases) |c| {
        var host = MockHost.init(testing.allocator);
        defer host.deinit();
        host.messages[@backingInt(Target.client_request)].path = c[0];
        try testing.expectEqual(interp.Outcome.completed, runRemap(&rules, &host).outcome);
        try testing.expect(host.strategy_set);
        try testing.expectEqual(c[1], host.strategy);
    }
}

test "setNextHopStrategy is checked when the rules load" {
    const head = "const burrow = @import(\"burrow\");\n";
    const remap = head ++ "pub fn remap(req: burrow.ClientRequest) void {\n";
    const cases = [_]struct { []const u8, usize, []const u8 }{
        .{ remap ++ "    req.setNextHopStrategy(req.header(\"X-S\"));\n}", 3, "takes a strategy's name as a string literal, or null" },
        .{ remap ++ "    req.setNextHopStrategy(\"\");\n}", 3, "a strategy's name is 1-255" },
        .{ remap ++ "    req.setNextHopStrategy(\"a b\");\n}", 3, "a strategy's name is 1-255" },
        .{ remap ++ "    req.setNextHopStrategy();\n}", 3, "takes 1 argument(s), not 0" },
        .{ head ++ "pub fn send_request(req: burrow.ServerRequest) void {\n    req.setNextHopStrategy(\"a\");\n}", 3, "only available on the client request in remap" },
        .{ head ++ "pub fn send_response(req: burrow.ClientRequest) void {\n    req.setNextHopStrategy(\"a\");\n}", 3, "only available on the client request in remap" },
    };
    for (cases) |c| {
        try expectRejected(c[0], c[1], c[2]);
    }
}

test "a rules file names at most max_strategies strategies" {
    var source: std.ArrayList(u8) = .empty;
    defer source.deinit(testing.allocator);
    try source.appendSlice(testing.allocator, "const burrow = @import(\"burrow\");\npub fn remap(req: burrow.ClientRequest) void {\n");
    for (0..plan.max_strategies + 1) |i| {
        try source.print(testing.allocator, "    req.setNextHopStrategy(\"s{d}\");\n", .{i});
    }
    try source.appendSlice(testing.allocator, "}\n");
    try expectRejected(source.items, plan.max_strategies + 3, "at most 64 strategies");
}

test "setCacheKey builds the key from the request, with its query sorted" {
    const source =
        \\const burrow = @import("burrow");
        \\
        \\pub fn remap(req: burrow.ClientRequest) void {
        \\    if (req.path().startsWith("static/")) {
        \\        req.setCacheKey(.{ "/", req.host(), "/", req.path() });
        \\    } else {
        \\        req.setCacheKey(.{ "/", req.host(), "/", req.path(), "?", req.sortedQuery() });
        \\    }
        \\    req.setCacheKey("/never");
        \\}
    ;
    var rules = try loadOk(source);
    defer rules.deinit();

    const Case = struct { description: []const u8, path: []const u8, query: []const u8, key: []const u8 };
    const cases = [_]Case{
        .{ .description = "static drops the query", .path = "static/a.css", .query = "v=2", .key = "/origin.example/static/a.css" },
        .{ .description = "query sorted", .path = "api", .query = "b=2&a=1", .key = "/origin.example/api?a=1&b=2" },
        .{ .description = "no query", .path = "api", .query = "", .key = "/origin.example/api?" },
    };
    for (cases) |c| {
        var host = MockHost.init(testing.allocator);
        defer host.deinit();
        const req = &host.messages[@backingInt(Target.client_request)];
        req.host = "origin.example";
        req.path = c.path;
        req.query = c.query;
        try testing.expectEqual(interp.Outcome.completed, runRemap(&rules, &host).outcome);
        testing.expectEqualStrings(c.key, host.cache_key.items) catch |err| {
            std.debug.print("case: {s}\n", .{c.description});
            return err;
        };
        // Core keeps the first key, so the later call changes nothing.
        try testing.expectEqual(cast(usize, 2), host.cache_key_calls);
    }
}

test "sortedQuery() can normalise the request's own query" {
    const source =
        \\const burrow = @import("burrow");
        \\pub fn remap(req: burrow.ClientRequest) void {
        \\    req.setQuery(req.sortedQuery());
        \\}
    ;
    var rules = try loadOk(source);
    defer rules.deinit();
    var host = MockHost.init(testing.allocator);
    defer host.deinit();
    host.messages[@backingInt(Target.client_request)].query = "z=1&&a=2&m";
    _ = runRemap(&rules, &host);
    try testing.expectEqualStrings("a=2&m&z=1", host.messages[@backingInt(Target.client_request)].query);
}

test "cacheKey() gives the lookup's key in the hooks after it" {
    const source =
        \\const burrow = @import("burrow");
        \\pub fn send_response(resp: burrow.ClientResponse) void {
        \\    resp.setHeader("X-Cache-Key", burrow.cacheKey());
        \\}
    ;
    var rules = try loadOk(source);
    defer rules.deinit();
    const cases = [_]struct { ?[]const u8, []const []const u8 }{
        .{ "http://origin.example/a?b=1", &.{"http://origin.example/a?b=1"} },
        .{ null, &.{""} },
    };
    for (cases) |c| {
        var host = MockHost.init(testing.allocator);
        defer host.deinit();
        host.lookup_key = c[0];
        var scratch: [64]u8 = undefined;
        try testing.expectEqual(interp.Outcome.completed, interp.run(MockHost, &host, rules.planFor(.send_response).?, &scratch).outcome);
        try expectHeader(&host, .client_response, "X-Cache-Key", c[1]);
    }
}

test "setCacheKey, cacheKey() and sortedQuery() are checked when the rules load" {
    const head = "const burrow = @import(\"burrow\");\n";
    const remap = head ++ "pub fn remap(req: burrow.ClientRequest) void {\n";
    const cases = [_]struct { []const u8, usize, []const u8 }{
        .{ remap ++ "    req.setCacheKey(\"\");\n}", 3, "a cache key is not empty" },
        .{ remap ++ "    req.setCacheKey(\"/a b\");\n}", 3, "no spaces or control characters" },
        .{ remap ++ "    req.setCacheKey(.{ \"/a b/\", req.path() });\n}", 3, "no spaces or control characters" },
        .{ remap ++ "    req.setCacheKey();\n}", 3, "takes 1 argument(s), not 0" },
        .{ head ++ "pub fn send_request(req: burrow.ServerRequest) void {\n    req.setCacheKey(\"/a\");\n}", 3, "only available on the client request in remap" },
        .{ remap ++ "    req.setHeader(\"X\", burrow.cacheKey());\n}", 3, "comes after remap" },
        .{ head ++ "pub fn send_response(resp: burrow.ClientResponse) void {\n    if (burrow.cacheKey().eql(\"a\")) {\n        resp.setHeader(\"X\", \"1\");\n    }\n}", 3, "can't be tested" },
        .{ remap ++ "    if (req.sortedQuery().eql(\"a\")) {\n        req.setHeader(\"X\", \"1\");\n    }\n}", 3, "test query() or queryParam() instead" },
        .{ head ++ "pub fn send_response(resp: burrow.ClientResponse) void {\n    resp.setHeader(\"X\", resp.sortedQuery());\n}", 3, "only available on the client request" },
    };
    for (cases) |c| {
        try expectRejected(c[0], c[1], c[2]);
    }
}

test "query filters pick parameters for a value, the request's query untouched" {
    const source =
        \\const burrow = @import("burrow");
        \\pub fn remap(req: burrow.ClientRequest) void {
        \\    req.setHeader("X-Without", req.query().without(.{ "utm_source", "utm_medium" }));
        \\    req.setHeader("X-Sorted-Without", req.sortedQuery().without("utm_source"));
        \\    req.setHeader("X-Only", req.query().only(.{ "id", "v" }));
        \\    req.setHeader("X-Without-Matching", req.sortedQuery().withoutMatching("^utm_"));
        \\    req.setHeader("X-Only-Matching", req.query().onlyMatching("^(id|v)$"));
        \\    req.setCacheKey(.{ "/", req.path(), "?", req.sortedQuery().withoutMatching("^utm_") });
        \\}
    ;
    var rules = try loadOk(source);
    defer rules.deinit();
    const Case = struct { query: []const u8, headers: [5][]const u8, key: []const u8 };
    const cases = [_]Case{
        .{
            .query = "v=2&utm_source=x&id=7&%75tm_medium=y&utm_campaign=z",
            .headers = .{ "v=2&id=7&utm_campaign=z", "%75tm_medium=y&id=7&utm_campaign=z&v=2", "v=2&id=7", "id=7&v=2", "v=2&id=7" },
            .key = "/p?id=7&v=2",
        },
        // Nothing left: empty values, and a key ending in "?".
        .{ .query = "utm_source=1", .headers = .{ "", "", "", "", "" }, .key = "/p?" },
        .{ .query = "", .headers = .{ "", "", "", "", "" }, .key = "/p?" },
    };
    for (cases) |c| {
        var host = MockHost.init(testing.allocator);
        defer host.deinit();
        const req = &host.messages[@backingInt(Target.client_request)];
        req.path = "p";
        req.query = c.query;
        try testing.expectEqual(interp.Outcome.completed, runRemap(&rules, &host).outcome);
        for ([_][]const u8{ "X-Without", "X-Sorted-Without", "X-Only", "X-Without-Matching", "X-Only-Matching" }, c.headers) |name, want| {
            try expectHeader(&host, .client_request, name, &.{want});
        }
        try testing.expectEqualStrings(c.key, host.cache_key.items);
        // Values only: the query the parent gets is as it was.
        try testing.expectEqualStrings(c.query, host.messages[@backingInt(Target.client_request)].query);
    }
}

test "query filters take escaped names, decoded on both sides" {
    const source =
        \\const burrow = @import("burrow");
        \\pub fn remap(req: burrow.ClientRequest) void {
        \\    req.setHeader("X-Without", req.query().without(.{ "first%20name", "utm%5Fsource" }));
        \\    req.setHeader("X-Only", req.sortedQuery().only("first%20name"));
        \\    req.setHeader("X-Only-Matching", req.query().onlyMatching("^first name$"));
        \\}
    ;
    var rules = try loadOk(source);
    defer rules.deinit();
    var host = MockHost.init(testing.allocator);
    defer host.deinit();
    const q = "first%20name=Ann&utm_source=x&first+name=Bo&id=7&first%2520name=Cy";
    host.messages[@backingInt(Target.client_request)].query = q;
    try testing.expectEqual(interp.Outcome.completed, runRemap(&rules, &host).outcome);
    // '+' is not a space in a name, and "%2520" decodes once, to "%20".
    try expectHeader(&host, .client_request, "X-Without", &.{"first+name=Bo&id=7&first%2520name=Cy"});
    try expectHeader(&host, .client_request, "X-Only", &.{"first%20name=Ann"});
    try expectHeader(&host, .client_request, "X-Only-Matching", &.{"first%20name=Ann"});
    try testing.expectEqualStrings(q, host.messages[@backingInt(Target.client_request)].query);
    // Control: a '%' that is no escape is refused when the rules load.
    try expectRejected(
        \\const burrow = @import("burrow");
        \\pub fn remap(req: burrow.ClientRequest) void {
        \\    req.setHeader("X", req.query().without("first%2name"));
        \\}
    , 3, "use '%' only in escapes");
}

test "a pattern filter that reaches a bound fails the op, as a matches() test does" {
    const source =
        \\const burrow = @import("burrow");
        \\pub fn remap(req: burrow.ClientRequest) void {
        \\    req.setCacheKey(.{ "/k?", req.query().withoutMatching("^x") });
        \\}
    ;
    var rules = try loadOk(source);
    defer rules.deinit();
    var host = MockHost.init(testing.allocator);
    defer host.deinit();
    // A name longer than a pattern may match.
    const long = try testing.allocator.alloc(u8, 5000);
    defer testing.allocator.free(long);
    @memset(long, 'a');
    host.messages[@backingInt(Target.client_request)].query = long;
    var scratch: [16384]u8 = undefined;
    try testing.expect(interp.run(MockHost, &host, rules.planFor(.remap).?, &scratch).outcome != .completed);
    try testing.expectEqual(cast(usize, 0), host.cache_key_calls);
    // Control: a short one is filtered.
    host.messages[@backingInt(Target.client_request)].query = "xa=1&b=2";
    try testing.expectEqual(interp.Outcome.completed, interp.run(MockHost, &host, rules.planFor(.remap).?, &scratch).outcome);
    try testing.expectEqualStrings("/k?b=2", host.cache_key.items);
}

test "encoded(): parts of a value are percent-encoded on their own" {
    const source =
        \\const burrow = @import("burrow");
        \\
        \\pub fn remap(req: burrow.ClientRequest) void {
        \\    if (req.path().matches("^([^/]*)/(.*)$")) |m| {
        \\        req.setCacheKey(.{ "/k%20/", m.group(1).encoded(), "/H:", req.header("X-H").encoded(), "/", req.cookie("c").encoded(), "/", m.group(2) });
        \\    }
        \\    req.setHeader("X-Path", req.path().encoded());
        \\    req.setHeader("X-Decoded", req.path().decoded().encoded());
        \\    req.setHeader("X-Param", .{ req.queryParam("q").encoded(), "|", req.query().encoded() });
        \\    req.setHeader("X-None", .{ "[", req.header("X-Absent").encoded(), "]" });
        \\}
    ;
    var rules = try loadOk(source);
    defer rules.deinit();
    var host = MockHost.init(testing.allocator);
    defer host.deinit();
    const req = &host.messages[@backingInt(Target.client_request)];
    req.path = "a%2Fb/c~d";
    req.query = "q=1,2&r=%20";
    try host.addField(.client_request, "X-H", "one two");
    try host.addField(.client_request, "Cookie", "c=x%y");
    try testing.expectEqual(interp.Outcome.completed, runRemap(&rules, &host).outcome);
    // Literals and the parts without encoded() stay as they are.
    try testing.expectEqualStrings("/k%20/a%252Fb/H:one%20two/x%25y/c~d", host.cache_key.items);
    try expectHeader(&host, .client_request, "X-Path", &.{"a%252Fb/c%7Ed"});
    try expectHeader(&host, .client_request, "X-Decoded", &.{"a/b/c%7Ed"});
    try expectHeader(&host, .client_request, "X-Param", &.{"1%2C2|q=1%2C2&r=%2520"});
    try expectHeader(&host, .client_request, "X-None", &.{"[]"});
}

test "encoded() fails the op when the scratch buffer can't hold the escapes" {
    const source =
        \\const burrow = @import("burrow");
        \\pub fn remap(req: burrow.ClientRequest) void {
        \\    req.setCacheKey(.{ "/", req.path().encoded() });
        \\}
    ;
    var rules = try loadOk(source);
    defer rules.deinit();
    const tildes: [100]u8 = @splat('~');
    // runRemap's buffer is 256 bytes: "/" and 85 escapes fill it.
    for ([_]struct { usize, usize }{ .{ 85, 1 }, .{ 86, 0 } }) |c| {
        var host = MockHost.init(testing.allocator);
        defer host.deinit();
        host.messages[@backingInt(Target.client_request)].path = tildes[0..c[0]];
        const outcome = runRemap(&rules, &host).outcome;
        try testing.expectEqual(c[1] == 1, outcome == .completed);
        try testing.expectEqual(c[1], host.cache_key_calls);
    }
}

test "a value may encode each of its 16 parts" {
    const head = "const burrow = @import(\"burrow\");\npub fn remap(req: burrow.ClientRequest) void {\n    req.setCacheKey(.{ \"/\", ";
    const one = "req.path().encoded(), ";
    const most = plan.max_value_parts - 1;
    var rules = try loadOk(head ++ @as([most * one.len]u8, @bitCast(@as([most][one.len]u8, @splat(one.*)))) ++ "});\n}");
    defer rules.deinit();
    var host = MockHost.init(testing.allocator);
    defer host.deinit();
    host.messages[@backingInt(Target.client_request)].path = "~";
    try testing.expectEqual(interp.Outcome.completed, runRemap(&rules, &host).outcome);
    try testing.expectEqual(1 + 3 * most, host.cache_key.items.len);
    try expectRejected(head ++ @as([(most + 1) * one.len]u8, @bitCast(@as([most + 1][one.len]u8, @splat(one.*)))) ++ "});\n}", 3, "joins at most 16 parts");
}

test "encoded() is checked when the rules load" {
    const head = "const burrow = @import(\"burrow\");\npub fn remap(req: burrow.ClientRequest) void {\n    ";
    const cases = [_]struct { []const u8, usize, []const u8 }{
        .{ head ++ "req.setHeader(\"X\", req.method().encoded());\n}", 3, "encoded() applies to" },
        .{ head ++ "req.setHeader(\"X\", \"a b\".encoded());\n}", 3, "encoded() applies to" },
        .{ head ++ "req.setHeader(\"X\", req.sortedQuery().encoded());\n}", 3, "encoded() applies to" },
        .{ head ++ "req.setHeader(\"X\", req.query().only(\"a\").encoded());\n}", 3, "encoded() applies to" },
        .{ head ++ "req.setHeader(\"X\", req.path().encoded(1));\n}", 3, "takes 0 argument(s)" },
        .{ head ++ "req.setHeader(\"X\", req.path().encoded().encoded());\n}", 3, "encoded() comes last" },
        .{ head ++ "req.setHeader(\"X\", req.path().encoded().decoded());\n}", 3, "encoded() comes last" },
        .{ head ++ "if (req.path().encoded().eql(\"a\")) {}\n}", 3, "can't be tested" },
    };
    for (cases) |c| {
        try expectRejected(c[0], c[1], c[2]);
    }
}

test "a pattern filter tests at most max_matched_params parameters" {
    const source =
        \\const burrow = @import("burrow");
        \\pub fn remap(req: burrow.ClientRequest) void {
        \\    req.setCacheKey(.{ "/k?", req.query().withoutMatching("^x") });
        \\    req.setCacheKey(.{ "/k?", req.query().onlyMatching("^y") });
        \\    req.setCacheKey(.{ "/k?", req.query().without("x") });
        \\}
    ;
    var rules = try loadOk(source);
    defer rules.deinit();
    const most = plan.query.max_matched_params;
    const pairs: [most + 1][2]u8 = @splat("x&".*);
    const dropped = std.mem.asBytes(&pairs);
    // Past it the first filter fails the hook. At it all three run, the one
    // by name with no such limit.
    for ([_]struct { usize, usize }{ .{ most, 3 }, .{ most + 1, 0 } }) |c| {
        var host = MockHost.init(testing.allocator);
        defer host.deinit();
        host.messages[@backingInt(Target.client_request)].query = dropped[0 .. 2 * c[0]];
        _ = runRemap(&rules, &host);
        try testing.expectEqual(c[1], host.cache_key_calls);
    }
}

test "setParentKey builds a key from the request; the first stays" {
    const source =
        \\const burrow = @import("burrow");
        \\pub fn remap(req: burrow.ClientRequest) void {
        \\    if (req.path().matches("^video/([^/]+)/")) |m| {
        \\        req.setParentKey(.{ "video/", m.group(1) });
        \\    }
        \\    req.setParentKey("/fallback");
        \\}
    ;
    var rules = try loadOk(source);
    defer rules.deinit();
    const cases = [_]struct { []const u8, []const u8, usize }{
        .{ "video/abc/seg-1.ts", "video/abc", 2 },
        .{ "video/abc/seg-2.ts", "video/abc", 2 },
        .{ "img/a.png", "/fallback", 1 },
    };
    for (cases) |c| {
        var host = MockHost.init(testing.allocator);
        defer host.deinit();
        host.messages[@backingInt(Target.client_request)].path = c[0];
        try testing.expectEqual(interp.Outcome.completed, runRemap(&rules, &host).outcome);
        try testing.expectEqualStrings(c[1], host.parent_key.items);
        try testing.expectEqual(c[2], host.parent_key_calls);
    }
}

test "query filters and setParentKey are checked when the rules load" {
    const head = "const burrow = @import(\"burrow\");\n";
    const remap = head ++ "pub fn remap(req: burrow.ClientRequest) void {\n";
    const cases = [_]struct { []const u8, usize, []const u8 }{
        .{ remap ++ "    req.setParentKey(\"\");\n}", 3, "a parent key is not empty" },
        .{ remap ++ "    req.setParentKey(\"a b\");\n}", 3, "no spaces or control characters" },
        .{ head ++ "pub fn send_request(req: burrow.ServerRequest) void {\n    req.setParentKey(\"a\");\n}", 3, "only available on the client request in remap" },
        .{ remap ++ "    req.setHeader(\"X\", req.path().without(\"a\"));\n}", 3, "applies to query() and sortedQuery()" },
        .{ remap ++ "    req.setHeader(\"X\", req.query().without(\"a=b\"));\n}", 3, "is not a query parameter name" },
        .{ remap ++ "    req.setHeader(\"X\", req.query().without(.{}));\n}", 3, "name at least one query parameter" },
        .{ remap ++ "    req.setHeader(\"X\", req.query().onlyMatching(\"(\"));\n}", 3, "invalid pattern" },
        .{ remap ++ "    req.setHeader(\"X\", req.query().only());\n}", 3, "takes 1 argument(s), not 0" },
        .{ remap ++ "    if (req.query().without(\"a\").eql(\"b\")) {\n        req.setHeader(\"X\", \"1\");\n    }\n}", 3, "is part of a value" },
        .{ head ++ "pub fn send_response(resp: burrow.ClientResponse) void {\n    resp.setHeader(\"X\", resp.query().without(\"a\"));\n}", 3, "only available on the client request" },
    };
    for (cases) |c| {
        try expectRejected(c[0], c[1], c[2]);
    }
}

test "setCookieAttribute edits a response's Set-Cookie fields" {
    const source =
        \\const burrow = @import("burrow");
        \\
        \\pub fn read_response(resp: burrow.ServerResponse) void {
        \\    resp.setCookieAttribute("sid", "samesite", "Lax");
        \\    resp.setCookieAttribute(null, "Secure", true);
        \\    resp.setCookieAttribute("tracking", "HttpOnly", false);
        \\}
        \\
        \\pub fn send_response(resp: burrow.ClientResponse, req: burrow.ClientRequest) void {
        \\    resp.setCookieAttribute(null, "Domain", req.header("X-Domain"));
        \\    resp.setCookieAttribute("sid", "Max-Age", null);
        \\}
    ;
    var rules = try loadOk(source);
    defer rules.deinit();
    var buf: [4][]const u8 = undefined;
    var scratch: [64]u8 = undefined;

    var host = MockHost.init(testing.allocator);
    defer host.deinit();
    try host.addField(.server_response, "Set-Cookie", "sid=1; Max-Age=60; SameSite=None");
    try host.addField(.server_response, "Set-Cookie", "tracking=2; HttpOnly; Path=/");
    try host.addField(.server_response, "Set-Cookie", "lang=en; Secure");
    try testing.expectEqual(interp.Outcome.completed, interp.run(MockHost, &host, rules.planFor(.read_response).?, &scratch).outcome);
    const got = host.values(.server_response, "Set-Cookie", &buf);
    try testing.expectEqual(cast(usize, 3), got.len);
    try testing.expectEqualStrings("sid=1; Max-Age=60; SameSite=Lax; Secure", got[0]);
    try testing.expectEqualStrings("tracking=2; Path=/; Secure", got[1]);
    try testing.expectEqualStrings("lang=en; Secure", got[2]);

    const Case = struct { description: []const u8, domain: ?[]const u8, outcome: interp.Outcome, want: []const u8 };
    const cases = [_]Case{
        .{ .description = "a built value", .domain = "example.com", .outcome = .completed, .want = "sid=1; Domain=example.com" },
        .{ .description = "an empty one changes nothing", .domain = null, .outcome = .completed, .want = "sid=1" },
        .{ .description = "one with ';' fails the op", .domain = "a.com; Secure", .outcome = .failed_closed, .want = "sid=1; Max-Age=5" },
    };
    for (cases) |c| {
        errdefer std.debug.print("case: {s}\n", .{c.description});
        var h = MockHost.init(testing.allocator);
        defer h.deinit();
        try h.addField(.client_response, "Set-Cookie", "sid=1; Max-Age=5");
        if (c.domain) |d| try h.addField(.client_request, "X-Domain", d);
        try testing.expectEqual(c.outcome, interp.run(MockHost, &h, rules.planFor(.send_response).?, &scratch).outcome);
        try testing.expectEqualStrings(c.want, h.values(.client_response, "Set-Cookie", &buf)[0]);
    }
}

test "setCookieAttribute is checked when the rules load" {
    const head = "const burrow = @import(\"burrow\");\n";
    const send = head ++ "pub fn send_response(resp: burrow.ClientResponse) void {\n    ";
    const cases = [_]struct { []const u8, usize, []const u8 }{
        .{ send ++ "resp.setCookieAttribute(\"sid\", \"Priority\", \"High\");\n}", 3, "a cookie attribute is Expires, Max-Age" },
        .{ send ++ "resp.setCookieAttribute(\"sid\", \"SameSite\", \"Loose\");\n}", 3, "SameSite is Strict, Lax or None" },
        .{ send ++ "resp.setCookieAttribute(\"sid\", \"Max-Age\", \"1h\");\n}", 3, "Max-Age is a whole number of seconds" },
        .{ send ++ "resp.setCookieAttribute(\"sid\", \"Path\", \"/a;b\");\n}", 3, "no ';' or control characters" },
        .{ send ++ "resp.setCookieAttribute(\"sid\", \"Secure\", \"yes\");\n}", 3, "a flag such as Secure takes true or false" },
        .{ send ++ "resp.setCookieAttribute(\"a b\", \"Secure\", true);\n}", 3, "is not a cookie name" },
        .{ send ++ "resp.setCookieAttribute(\"sid\", \"Secure\");\n}", 3, "takes 3 argument(s), not 2" },
        .{ head ++ "pub fn remap(req: burrow.ClientRequest) void {\n    req.setCookieAttribute(\"sid\", \"Secure\", true);\n}", 3, "a request's cookies change with setCookie" },
    };
    for (cases) |c| {
        try expectRejected(c[0], c[1], c[2]);
    }
}

test "setReason sets the response's reason phrase, unless the value is empty" {
    const source =
        \\const burrow = @import("burrow");
        \\
        \\pub fn read_response(resp: burrow.ServerResponse) void {
        \\    if (resp.status().in(500, 599)) {
        \\        resp.setReason(.{ "Origin Trouble ", resp.header("X-Code") });
        \\    }
        \\}
        \\
        \\pub fn send_response(resp: burrow.ClientResponse) void {
        \\    resp.setReason(resp.header("X-Reason"));
        \\}
    ;
    var rules = try loadOk(source);
    defer rules.deinit();
    var scratch: [64]u8 = undefined;

    var host = MockHost.init(testing.allocator);
    defer host.deinit();
    host.messages[@backingInt(Target.server_response)].status = 503;
    try host.addField(.server_response, "X-Code", "7");
    try testing.expectEqual(interp.Outcome.completed, interp.run(MockHost, &host, rules.planFor(.read_response).?, &scratch).outcome);
    try testing.expectEqualStrings("Origin Trouble 7", host.messages[@backingInt(Target.server_response)].reason);

    // Without X-Reason the value is empty, and the reason stays.
    try testing.expectEqual(interp.Outcome.completed, interp.run(MockHost, &host, rules.planFor(.send_response).?, &scratch).outcome);
    try testing.expectEqualStrings("OK", host.messages[@backingInt(Target.client_response)].reason);
    try host.addField(.client_response, "X-Reason", "Quite Fine");
    try testing.expectEqual(interp.Outcome.completed, interp.run(MockHost, &host, rules.planFor(.send_response).?, &scratch).outcome);
    try testing.expectEqualStrings("Quite Fine", host.messages[@backingInt(Target.client_response)].reason);
}

test "setReason is checked when the rules load" {
    const head = "const burrow = @import(\"burrow\");\n";
    const send = head ++ "pub fn send_response(resp: burrow.ClientResponse, req: burrow.ClientRequest) void {\n";
    const cases = [_]struct { []const u8, usize, []const u8 }{
        .{ head ++ "pub fn remap(req: burrow.ClientRequest) void {\n    req.setReason(\"x\");\n}", 3, "setReason() is only available in read_response and send_response" },
        .{ send ++ "    req.setReason(\"x\");\n}", 3, "setReason() in send_response is only available on the client response" },
        .{ send ++ "    resp.setReason(\"a\\r\\nX-Evil: 1\");\n}", 3, "may not contain CR, LF or NUL" },
        .{ send ++ "    resp.setReason();\n}", 3, "takes 1 argument(s), not 0" },
    };
    for (cases) |c| {
        try expectRejected(c[0], c[1], c[2]);
    }
}

test "setDscp marks the client connection in remap and send_response" {
    const source =
        \\const burrow = @import("burrow");
        \\
        \\pub fn remap(req: burrow.ClientRequest) void {
        \\    req.setDscp(10);
        \\    if (req.path().startsWith("video/")) {
        \\        req.setDscp(34);
        \\    }
        \\}
        \\
        \\pub fn send_response(resp: burrow.ClientResponse) void {
        \\    if (resp.status().in(500, 599)) {
        \\        resp.setDscp(0);
        \\    }
        \\}
    ;
    var rules = try loadOk(source);
    defer rules.deinit();

    var host = MockHost.init(testing.allocator);
    defer host.deinit();
    host.messages[@backingInt(Target.client_request)].path = "video/a.mp4";
    try testing.expectEqual(interp.Outcome.completed, runRemap(&rules, &host).outcome);
    try testing.expectEqualSlices(u6, &.{ 10, 34 }, host.dscps.items);

    var resp_host = MockHost.init(testing.allocator);
    defer resp_host.deinit();
    resp_host.messages[@backingInt(Target.client_response)].status = 503;
    var scratch: [64]u8 = undefined;
    try testing.expectEqual(interp.Outcome.completed, interp.run(MockHost, &resp_host, rules.planFor(.send_response).?, &scratch).outcome);
    try testing.expectEqualSlices(u6, &.{0}, resp_host.dscps.items);
}

test "setDscp is checked when the rules load" {
    const head = "const burrow = @import(\"burrow\");\n";
    const remap = head ++ "pub fn remap(req: burrow.ClientRequest) void {\n";
    const cases = [_]struct { []const u8, usize, []const u8 }{
        .{ remap ++ "    req.setDscp(64);\n}", 3, "outside 0-63" },
        .{ remap ++ "    req.setDscp(0x0a);\n}", 3, "plain decimal" },
        .{ remap ++ "    req.setDscp(req.path());\n}", 3, "takes a number" },
        .{ remap ++ "    req.setDscp();\n}", 3, "takes 1 argument(s), not 0" },
        .{ head ++ "pub fn send_request(sreq: burrow.ServerRequest) void {\n    sreq.setDscp(10);\n}", 3, "only available in remap and send_response" },
        .{ head ++ "pub fn read_response(resp: burrow.ServerResponse) void {\n    resp.setDscp(10);\n}", 3, "only available in remap and send_response" },
        .{ head ++ "pub fn send_response(resp: burrow.ClientResponse, req: burrow.ClientRequest) void {\n    req.setDscp(10);\n    resp.setHeader(\"X\", \"1\");\n}", 3, "setDscp is on the client response" },
    };
    for (cases) |c| {
        try expectRejected(c[0], c[1], c[2]);
    }
}

test "setMark sets the client connection's mark in remap and send_response" {
    const source =
        \\const burrow = @import("burrow");
        \\
        \\pub fn remap(req: burrow.ClientRequest) void {
        \\    req.setMark(7);
        \\    if (req.path().startsWith("video/")) {
        \\        req.setMark(0xffffffff);
        \\    }
        \\}
        \\
        \\pub fn send_response(resp: burrow.ClientResponse) void {
        \\    if (resp.status().in(500, 599)) {
        \\        resp.setMark(0x1F00);
        \\    }
        \\}
    ;
    var rules = try loadOk(source);
    defer rules.deinit();

    var host = MockHost.init(testing.allocator);
    defer host.deinit();
    host.messages[@backingInt(Target.client_request)].path = "video/a.mp4";
    try testing.expectEqual(interp.Outcome.completed, runRemap(&rules, &host).outcome);
    try testing.expectEqualSlices(u32, &.{ 7, 0xffffffff }, host.marks.items);

    var resp_host = MockHost.init(testing.allocator);
    defer resp_host.deinit();
    resp_host.messages[@backingInt(Target.client_response)].status = 503;
    var scratch: [64]u8 = undefined;
    try testing.expectEqual(interp.Outcome.completed, interp.run(MockHost, &resp_host, rules.planFor(.send_response).?, &scratch).outcome);
    try testing.expectEqualSlices(u32, &.{0x1f00}, resp_host.marks.items);
}

test "session fields last the client session, in header_rewrite's layout" {
    const source =
        \\const burrow = @import("burrow");
        \\const vip = burrow.sessionFlag(3);
        \\const tries = burrow.sessionInt8(1);
        \\const total = burrow.sessionInt16();
        \\
        \\pub fn remap(req: burrow.ClientRequest) void {
        \\    if (req.header("X-Vip").exists()) {
        \\        vip.set(true);
        \\    }
        \\    if (req.header("X-Reset").exists()) {
        \\        vip.set(false);
        \\        tries.set(0);
        \\    } else if (tries.eql(0)) {
        \\        tries.set(1);
        \\    } else if (tries.in(1, 2)) {
        \\        tries.set(3);
        \\    }
        \\    if (req.header("X-Total").exists()) {
        \\        total.set(req.header("X-Total"));
        \\    }
        \\}
        \\
        \\pub fn send_response(resp: burrow.ClientResponse) void {
        \\    resp.setHeader("X-Session", .{ vip, "-", tries, "-", total });
        \\    if (vip.isSet()) {
        \\        resp.setHeader("X-Vip", "yes");
        \\    }
        \\}
    ;
    var rules = try loadOk(source);
    defer rules.deinit();

    // One session's transactions in turn, its word carried from each to
    // the next.
    const Txn = struct { headers: []const [2][]const u8, outcome: interp.Outcome, session: []const u8, vip: bool, word: u64 };
    const txns = [_]Txn{
        .{ .headers = &.{}, .outcome = .completed, .session = "0-1-0", .vip = false, .word = 1 << 24 },
        .{ .headers = &.{.{ "X-Vip", "1" }}, .outcome = .completed, .session = "1-3-0", .vip = true, .word = 1 << 3 | 3 << 24 },
        .{ .headers = &.{.{ "X-Total", "65535" }}, .outcome = .completed, .session = "1-3-65535", .vip = true, .word = 1 << 3 | 3 << 24 | 0xffff << 48 },
        .{ .headers = &.{.{ "X-Total", "65536" }}, .outcome = .failed_closed, .session = "", .vip = false, .word = 1 << 3 | 3 << 24 | 0xffff << 48 },
        .{ .headers = &.{.{ "X-Total", "-1" }}, .outcome = .failed_closed, .session = "", .vip = false, .word = 1 << 3 | 3 << 24 | 0xffff << 48 },
        .{ .headers = &.{.{ "X-Reset", "1" }}, .outcome = .completed, .session = "0-0-65535", .vip = false, .word = 0xffff << 48 },
    };
    var word: u64 = 0;
    var scratch: [64]u8 = undefined;
    for (txns, 0..) |t, i| {
        errdefer std.debug.print("transaction {d}\n", .{i});
        var host = MockHost.init(testing.allocator);
        defer host.deinit();
        host.session_word = word;
        for (t.headers) |h| {
            try host.addField(.client_request, h[0], h[1]);
        }
        try testing.expectEqual(t.outcome, runRemap(&rules, &host).outcome);
        try testing.expectEqual(t.word, host.session_word);
        word = host.session_word;
        if (t.outcome != .completed) {
            continue;
        }
        try testing.expectEqual(interp.Outcome.completed, interp.run(MockHost, &host, rules.planFor(.send_response).?, &scratch).outcome);
        try expectHeader(&host, .client_response, "X-Session", &.{t.session});
        const vip_header: []const []const u8 = if (t.vip) &.{"yes"} else &.{};
        try expectHeader(&host, .client_response, "X-Vip", vip_header);
    }
}

test "lt and gt test a number against one end, as header_rewrite's < and >" {
    const source =
        \\const burrow = @import("burrow");
        \\const tries = burrow.sessionInt8(0);
        \\const user = burrow.sessionInt16();
        \\
        \\pub fn remap(req: burrow.ClientRequest) void {
        \\    if (tries.lt(3)) {
        \\        req.setHeader("X-Few", "1");
        \\    }
        \\    if (tries.gt(3)) {
        \\        req.setHeader("X-Many", "1");
        \\    }
        \\    if (user.gt(65534)) {
        \\        req.setHeader("X-Top", "1");
        \\    }
        \\    if (burrow.txnCount().lt(2)) {
        \\        req.setHeader("X-First", "1");
        \\    }
        \\    if (burrow.txnCount().gt(65535)) {
        \\        req.setHeader("X-Lots", "1");
        \\    }
        \\}
    ;
    var rules = try loadOk(source);
    defer rules.deinit();

    const Case = struct { tries: u64, user: u64, txn_count: u64, set: []const []const u8 };
    const cases = [_]Case{
        .{ .tries = 0, .user = 0, .txn_count = 1, .set = &.{ "X-Few", "X-First" } },
        .{ .tries = 2, .user = 65534, .txn_count = 2, .set = &.{"X-Few"} },
        .{ .tries = 3, .user = 0, .txn_count = 70000, .set = &.{"X-Lots"} },
        .{ .tries = 4, .user = 65535, .txn_count = 2, .set = &.{ "X-Many", "X-Top" } },
        .{ .tries = 255, .user = 0, .txn_count = 2, .set = &.{"X-Many"} },
    };
    const names = [_][]const u8{ "X-Few", "X-Many", "X-Top", "X-First", "X-Lots" };
    for (cases) |c| {
        errdefer std.debug.print("tries {d}, user {d}, txn_count {d}\n", .{ c.tries, c.user, c.txn_count });
        var host = MockHost.init(testing.allocator);
        defer host.deinit();
        host.session_word = c.tries << 16 | c.user << 48;
        host.txn_numbers[@backingInt(plan.TxnNumber.txn_count)] = c.txn_count;
        try testing.expectEqual(interp.Outcome.completed, runRemap(&rules, &host).outcome);
        for (names) |name| {
            const want: []const []const u8 = for (c.set) |n| {
                if (std.mem.eql(u8, n, name)) break &.{"1"};
            } else &.{};
            try expectHeader(&host, .client_request, name, want);
        }
    }
}

test "a state is a flag with set(true), set(false) and isSet(), as header_rewrite's STATE-FLAG" {
    const source =
        \\const burrow = @import("burrow");
        \\const paid = burrow.state("paid");
        \\
        \\pub fn remap(req: burrow.ClientRequest) void {
        \\    if (req.header("X-Paid").exists()) {
        \\        paid.set(true);
        \\    }
        \\    if (req.header("X-Refund").exists()) {
        \\        paid.set(false);
        \\    }
        \\    if (paid.isSet()) {
        \\        req.setHeader("X-Set", paid);
        \\    }
        \\    if (!paid.isSet()) {
        \\        req.setHeader("X-Unset", "1");
        \\    }
        \\}
    ;
    var rules = try loadOk(source);
    defer rules.deinit();

    const Case = struct { headers: []const []const u8, set: []const []const u8, unset: []const []const u8 };
    const cases = [_]Case{
        .{ .headers = &.{}, .set = &.{}, .unset = &.{"1"} },
        .{ .headers = &.{"X-Paid"}, .set = &.{"1"}, .unset = &.{} },
        .{ .headers = &.{ "X-Paid", "X-Refund" }, .set = &.{}, .unset = &.{"1"} },
    };
    for (cases) |c| {
        errdefer std.debug.print("headers {any}\n", .{c.headers});
        var host = MockHost.init(testing.allocator);
        defer host.deinit();
        for (c.headers) |name| {
            try host.addField(.client_request, name, "1");
        }
        try testing.expectEqual(interp.Outcome.completed, runRemap(&rules, &host).outcome);
        try expectHeader(&host, .client_request, "X-Set", c.set);
        try expectHeader(&host, .client_request, "X-Unset", c.unset);
    }
}

test "a state tested against a number reads its text as one, 0 while unset" {
    const source =
        \\const burrow = @import("burrow");
        \\const level = burrow.state("level");
        \\
        \\pub fn remap(req: burrow.ClientRequest) void {
        \\    if (req.header("X-Level").exists()) {
        \\        level.set(req.header("X-Level"));
        \\    }
        \\    if (level.eql(2)) {
        \\        req.setHeader("X-Two", "1");
        \\    }
        \\    if (level.lt(2)) {
        \\        req.setHeader("X-Low", "1");
        \\    }
        \\    if (level.gt(65535)) {
        \\        req.setHeader("X-Huge", "1");
        \\    }
        \\    if (level.in(2, 9)) {
        \\        req.setHeader("X-Mid", "1");
        \\    }
        \\    if (level.eql("2")) {
        \\        req.setHeader("X-Text", "1");
        \\    }
        \\}
    ;
    var rules = try loadOk(source);
    defer rules.deinit();

    const Case = struct { level: ?[]const u8, set: []const []const u8 };
    const cases = [_]Case{
        .{ .level = null, .set = &.{"X-Low"} },
        .{ .level = "0", .set = &.{"X-Low"} },
        .{ .level = "2", .set = &.{ "X-Two", "X-Mid", "X-Text" } },
        .{ .level = "02", .set = &.{ "X-Two", "X-Mid" } },
        .{ .level = "9", .set = &.{"X-Mid"} },
        .{ .level = "70000", .set = &.{"X-Huge"} },
        .{ .level = "", .set = &.{} },
        .{ .level = "-1", .set = &.{} },
        .{ .level = "2a", .set = &.{} },
        .{ .level = "99999999999999999999999", .set = &.{} },
    };
    const names = [_][]const u8{ "X-Two", "X-Low", "X-Huge", "X-Mid", "X-Text" };
    for (cases) |c| {
        errdefer std.debug.print("level {?s}\n", .{c.level});
        var host = MockHost.init(testing.allocator);
        defer host.deinit();
        if (c.level) |l| {
            try host.addField(.client_request, "X-Level", l);
        }
        try testing.expectEqual(interp.Outcome.completed, runRemap(&rules, &host).outcome);
        for (names) |name| {
            const want: []const []const u8 = for (c.set) |n| {
                if (std.mem.eql(u8, n, name)) break &.{"1"};
            } else &.{};
            try expectHeader(&host, .client_request, name, want);
        }
    }
}

test "lt and gt are checked when the rules load" {
    const head = "const burrow = @import(\"burrow\");\nconst tries = burrow.sessionInt8(0);\nconst vip = burrow.sessionFlag(0);\nconst level = burrow.state(\"level\");\npub fn remap(req: burrow.ClientRequest) void {\n    if (";
    const tail = ") {\n        req.setHeader(\"X\", \"1\");\n    }\n}";
    const cases = [_]struct { []const u8, []const u8 }{
        .{ "tries.lt(0)", "no number is less than 0" },
        .{ "tries.gt(255)", "this session field is at most 255, so nothing is greater than 255" },
        .{ "vip.gt(1)", "this session field is at most 1, so nothing is greater than 1" },
        .{ "burrow.random(10).gt(9)", "burrow.random(n) is at most 9, so nothing is greater than 9" },
        .{ "tries.lt(65536)", "this session field holds 0-255" },
        .{ "tries.lt(4294967296)", "at most 4294967295" },
        .{ "tries.gt()", "takes 1 argument(s), not 0" },
        .{ "level.lt(0)", "no number is less than 0" },
        .{ "level.in(5, 2)", "range 5-2 is empty" },
        .{ "level.gt(\"2\")", "a number takes a plain decimal number" },
        .{ "level.isSet(1)", "takes 0 argument(s), not 1" },
    };
    inline for (cases) |c| {
        try expectRejected(head ++ c[0] ++ tail, 6, c[1]);
    }
}

test "session fields are checked when the rules load" {
    const head = "const burrow = @import(\"burrow\");\n";
    const fields = head ++ "const vip = burrow.sessionFlag(15);\nconst tries = burrow.sessionInt8(3);\n";
    const remap = fields ++ "pub fn remap(req: burrow.ClientRequest) void {\n";
    const cases = [_]struct { []const u8, usize, []const u8 }{
        .{ head ++ "const a = burrow.sessionFlag(16);\n", 2, "burrow.sessionFlag(n) takes which one, 0-15" },
        .{ head ++ "const a = burrow.sessionInt8(4);\n", 2, "burrow.sessionInt8(n) takes which one, 0-3" },
        .{ head ++ "const a = burrow.sessionFlag();\n", 2, "burrow.sessionFlag(n) takes which one" },
        .{ head ++ "const a = burrow.sessionInt16(0);\n", 2, "takes no argument" },
        .{ head ++ "const a = burrow.sessionInt8(1);\nconst b = burrow.sessionInt8(1);\n", 3, "already declared, as a" },
        .{ remap ++ "    vip.set(1);\n}", 5, "a session flag's set takes true or false" },
        .{ remap ++ "    vip.set(req.path());\n}", 5, "a session flag's set takes true or false" },
        .{ remap ++ "    tries.set(256);\n}", 5, "this session field holds 0-255" },
        .{ remap ++ "    tries.set(true);\n}", 5, "holds a number, 0-255; only a flag is true or false" },
        .{ remap ++ "    tries.clear();\n}", 5, "a session field has set(value)" },
        .{ remap ++ "    if (tries.isSet()) {\n        req.setHeader(\"X\", \"1\");\n    }\n}", 5, "a number supports in(lo, hi), eql(n), lt(n) and gt(n)" },
        .{ remap ++ "    if (tries.in(1, 256)) {\n        req.setHeader(\"X\", \"1\");\n    }\n}", 5, "holds 0-255, so 256 is outside it" },
        .{ remap ++ "    if (vip.eql(2)) {\n        req.setHeader(\"X\", \"1\");\n    }\n}", 5, "holds 0-1, so 2 is outside it" },
    };
    for (cases) |c| {
        try expectRejected(c[0], c[1], c[2]);
    }
}

test "setCongestionControl sets the client connection's algorithm in remap and send_response" {
    const source =
        \\const burrow = @import("burrow");
        \\
        \\pub fn remap(req: burrow.ClientRequest) void {
        \\    req.setCongestionControl("cubic");
        \\    if (req.path().startsWith("video/")) {
        \\        req.setCongestionControl("bbr");
        \\    }
        \\}
        \\
        \\pub fn send_response(resp: burrow.ClientResponse) void {
        \\    if (resp.status().in(500, 599)) {
        \\        resp.setCongestionControl("new_reno-2");
        \\    }
        \\}
    ;
    var rules = try loadOk(source);
    defer rules.deinit();

    var host = MockHost.init(testing.allocator);
    defer host.deinit();
    host.messages[@backingInt(Target.client_request)].path = "video/a.mp4";
    try testing.expectEqual(interp.Outcome.completed, runRemap(&rules, &host).outcome);
    try testing.expectEqual(cast(usize, 2), host.congestion_controls.items.len);
    try testing.expectEqualStrings("cubic", host.congestion_controls.items[0]);
    try testing.expectEqualStrings("bbr", host.congestion_controls.items[1]);

    var resp_host = MockHost.init(testing.allocator);
    defer resp_host.deinit();
    resp_host.messages[@backingInt(Target.client_response)].status = 503;
    var scratch: [64]u8 = undefined;
    try testing.expectEqual(interp.Outcome.completed, interp.run(MockHost, &resp_host, rules.planFor(.send_response).?, &scratch).outcome);
    try testing.expectEqual(cast(usize, 1), resp_host.congestion_controls.items.len);
    try testing.expectEqualStrings("new_reno-2", resp_host.congestion_controls.items[0]);
}

test "setCongestionControl is checked when the rules load" {
    const head = "const burrow = @import(\"burrow\");\n";
    const remap = head ++ "pub fn remap(req: burrow.ClientRequest) void {\n";
    const name_rule = "an algorithm's name as a string literal";
    const cases = [_]struct { []const u8, usize, []const u8 }{
        .{ remap ++ "    req.setCongestionControl(\"\");\n}", 3, name_rule },
        .{ remap ++ "    req.setCongestionControl(\"Cubic\");\n}", 3, name_rule },
        .{ remap ++ "    req.setCongestionControl(\"cu bic\");\n}", 3, name_rule },
        .{ remap ++ "    req.setCongestionControl(\"abcdefghijklmnop\");\n}", 3, name_rule },
        .{ remap ++ "    req.setCongestionControl(req.header(\"X-Cc\"));\n}", 3, name_rule },
        .{ remap ++ "    req.setCongestionControl();\n}", 3, "takes 1 argument(s), not 0" },
        .{ head ++ "pub fn send_request(sreq: burrow.ServerRequest) void {\n    sreq.setCongestionControl(\"bbr\");\n}", 3, "only available in remap and send_response" },
        .{ head ++ "pub fn read_response(resp: burrow.ServerResponse) void {\n    resp.setCongestionControl(\"bbr\");\n}", 3, "only available in remap and send_response" },
        .{ head ++ "pub fn send_response(resp: burrow.ClientResponse, req: burrow.ClientRequest) void {\n    req.setCongestionControl(\"bbr\");\n    resp.setHeader(\"X\", \"1\");\n}", 3, "setCongestionControl is on the client response" },
    };
    for (cases) |c| {
        try expectRejected(c[0], c[1], c[2]);
    }
    // The longest name the kernels take.
    var rules = try loadOk(remap ++ "    req.setCongestionControl(\"abcdefghijklmno\");\n}");
    rules.deinit();
}

test "setMark is checked when the rules load" {
    const head = "const burrow = @import(\"burrow\");\n";
    const remap = head ++ "pub fn remap(req: burrow.ClientRequest) void {\n";
    const cases = [_]struct { []const u8, usize, []const u8 }{
        .{ remap ++ "    req.setMark(4294967296);\n}", 3, "outside 32 bits" },
        .{ remap ++ "    req.setMark(0x100000000);\n}", 3, "outside 32 bits" },
        .{ remap ++ "    req.setMark(1_000);\n}", 3, "decimal or 0x hex" },
        .{ remap ++ "    req.setMark(0o17);\n}", 3, "decimal or 0x hex" },
        .{ remap ++ "    req.setMark(1.5);\n}", 3, "decimal or 0x hex" },
        .{ remap ++ "    req.setMark(req.path());\n}", 3, "takes a number" },
        .{ remap ++ "    req.setMark();\n}", 3, "takes 1 argument(s), not 0" },
        .{ head ++ "pub fn send_request(sreq: burrow.ServerRequest) void {\n    sreq.setMark(10);\n}", 3, "only available in remap and send_response" },
        .{ head ++ "pub fn read_response(resp: burrow.ServerResponse) void {\n    resp.setMark(10);\n}", 3, "only available in remap and send_response" },
        .{ head ++ "pub fn send_response(resp: burrow.ClientResponse, req: burrow.ClientRequest) void {\n    req.setMark(10);\n    resp.setHeader(\"X\", \"1\");\n}", 3, "setMark is on the client response" },
    };
    for (cases) |c| {
        try expectRejected(c[0], c[1], c[2]);
    }
}

test "setDebug turns on the transaction's debug flag in any hook" {
    const source =
        \\const burrow = @import("burrow");
        \\
        \\pub fn remap(req: burrow.ClientRequest) void {
        \\    if (req.header("X-Debug").exists()) {
        \\        burrow.setDebug();
        \\    }
        \\}
        \\
        \\pub fn send_request(sreq: burrow.ServerRequest) void {
        \\    burrow.setDebug();
        \\}
        \\
        \\pub fn read_response(resp: burrow.ServerResponse) void {
        \\    burrow.setDebug();
        \\}
        \\
        \\pub fn send_response(resp: burrow.ClientResponse) void {
        \\    if (resp.status().in(500, 599)) {
        \\        burrow.setDebug();
        \\    }
        \\}
    ;
    var rules = try loadOk(source);
    defer rules.deinit();

    var plain = MockHost.init(testing.allocator);
    defer plain.deinit();
    try testing.expectEqual(interp.Outcome.completed, runRemap(&rules, &plain).outcome);
    try testing.expectEqual(cast(usize, 0), plain.debug_calls);

    var asked = MockHost.init(testing.allocator);
    defer asked.deinit();
    try asked.addField(.client_request, "X-Debug", "1");
    try testing.expectEqual(interp.Outcome.completed, runRemap(&rules, &asked).outcome);
    try testing.expectEqual(cast(usize, 1), asked.debug_calls);

    var later = MockHost.init(testing.allocator);
    defer later.deinit();
    var scratch: [64]u8 = undefined;
    try testing.expectEqual(interp.Outcome.completed, interp.run(MockHost, &later, rules.planFor(.send_request).?, &scratch).outcome);
    try testing.expectEqual(interp.Outcome.completed, interp.run(MockHost, &later, rules.planFor(.read_response).?, &scratch).outcome);
    try testing.expectEqual(cast(usize, 2), later.debug_calls);
}

test "setDebug is checked when the rules load" {
    const head = "const burrow = @import(\"burrow\");\n";
    const remap = head ++ "pub fn remap(req: burrow.ClientRequest) void {\n";
    const cases = [_]struct { []const u8, usize, []const u8 }{
        .{ remap ++ "    burrow.setDebug(true);\n}", 3, "takes 0 argument(s), not 1" },
        .{ remap ++ "    req.setDebug();\n}", 3, "unknown method 'setDebug'" },
        .{ remap ++ "    burrow.setDebg();\n}", 3, "burrow has setConfig, setDebug, setHttpCntl, setOriginTimeout and setPluginCntl" },
    };
    for (cases) |c| {
        try expectRejected(c[0], c[1], c[2]);
    }
}

test "setOriginTimeout sets a timeout to the origin where core still applies it" {
    const source =
        \\const burrow = @import("burrow");
        \\
        \\pub fn remap(req: burrow.ClientRequest) void {
        \\    if (req.path().startsWith("reports/")) {
        \\        burrow.setOriginTimeout(.active, 120000);
        \\        burrow.setOriginTimeout(.inactive, 30000);
        \\    }
        \\    burrow.setOriginTimeout(.connect, 2000);
        \\    burrow.setOriginTimeout(.dns, 2147483647);
        \\}
        \\
        \\pub fn send_request(sreq: burrow.ServerRequest) void {
        \\    burrow.setOriginTimeout(.inactive, 1);
        \\}
    ;
    var rules = try loadOk(source);
    defer rules.deinit();
    const Set = struct { plan.OriginTimeout, u32 };

    var host = MockHost.init(testing.allocator);
    defer host.deinit();
    host.messages[@backingInt(Target.client_request)].path = "reports/q3";
    try testing.expectEqual(interp.Outcome.completed, runRemap(&rules, &host).outcome);
    var scratch: [64]u8 = undefined;
    try testing.expectEqual(interp.Outcome.completed, interp.run(MockHost, &host, rules.planFor(.send_request).?, &scratch).outcome);
    try testing.expectEqualSlices(Set, &.{ .{ .active, 120000 }, .{ .inactive, 30000 }, .{ .connect, 2000 }, .{ .dns, 2147483647 }, .{ .inactive, 1 } }, host.origin_timeouts.items);
}

test "setOriginTimeout is checked when the rules load" {
    const head = "const burrow = @import(\"burrow\");\n";
    const remap = head ++ "pub fn remap(req: burrow.ClientRequest) void {\n";
    const cases = [_]struct { []const u8, usize, []const u8 }{
        .{ head ++ "pub fn send_request(sreq: burrow.ServerRequest) void {\n    burrow.setOriginTimeout(.connect, 10);\n}", 3, ".connect is only available in remap" },
        .{ head ++ "pub fn send_request(sreq: burrow.ServerRequest) void {\n    burrow.setOriginTimeout(.active, 10);\n}", 3, ".active is only available in remap" },
        .{ head ++ "pub fn read_response(resp: burrow.ServerResponse) void {\n    burrow.setOriginTimeout(.inactive, 10);\n}", 3, ".inactive is only available in remap and send_request" },
        .{ head ++ "pub fn send_response(resp: burrow.ClientResponse) void {\n    burrow.setOriginTimeout(.dns, 10);\n}", 3, ".dns is only available in remap" },
        .{ remap ++ "    burrow.setOriginTimeout(.active, 0);\n}", 3, "1 to 2147483647 milliseconds" },
        .{ remap ++ "    burrow.setOriginTimeout(.active, 2147483648);\n}", 3, "1 to 2147483647 milliseconds" },
        .{ remap ++ "    burrow.setOriginTimeout(.active, 99999999999999999999);\n}", 3, "1 to 2147483647 milliseconds" },
        .{ remap ++ "    burrow.setOriginTimeout(.active, 1_000);\n}", 3, "plain decimal number of milliseconds" },
        .{ remap ++ "    burrow.setOriginTimeout(.active, req.path());\n}", 3, "takes a number of milliseconds" },
        .{ remap ++ "    burrow.setOriginTimeout(.read, 10);\n}", 3, "takes a timeout: .active, .inactive, .connect or .dns" },
        .{ remap ++ "    burrow.setOriginTimeout(.active);\n}", 3, "takes 2 argument(s), not 1" },
    };
    for (cases) |c| {
        try expectRejected(c[0], c[1], c[2]);
    }
}

test "setHttpCntl sets a transaction control where core still reads it" {
    const source =
        \\const burrow = @import("burrow");
        \\
        \\pub fn remap(req: burrow.ClientRequest) void {
        \\    if (req.path().startsWith("health/")) {
        \\        burrow.setHttpCntl(.logging, false);
        \\    }
        \\    burrow.setHttpCntl(.req_cacheable, true);
        \\    burrow.setHttpCntl(.intercept_retry, true);
        \\}
        \\
        \\pub fn read_response(resp: burrow.ServerResponse) void {
        \\    if (resp.header("Set-Cookie").exists()) {
        \\        burrow.setHttpCntl(.server_no_store, true);
        \\    }
        \\    burrow.setHttpCntl(.resp_cacheable, false);
        \\}
        \\
        \\pub fn send_response(resp: burrow.ClientResponse) void {
        \\    burrow.setHttpCntl(.txn_debug, true);
        \\    burrow.setHttpCntl(.logging, true);
        \\}
    ;
    var rules = try loadOk(source);
    defer rules.deinit();
    const Set = struct { plan.HttpCntl, bool };

    var host = MockHost.init(testing.allocator);
    defer host.deinit();
    host.messages[@backingInt(Target.client_request)].path = "health/live";
    try testing.expectEqual(interp.Outcome.completed, runRemap(&rules, &host).outcome);
    try testing.expectEqualSlices(Set, &.{ .{ .logging, false }, .{ .req_cacheable, true }, .{ .intercept_retry, true } }, host.http_cntls.items);

    var resp_host = MockHost.init(testing.allocator);
    defer resp_host.deinit();
    try resp_host.addField(.server_response, "Set-Cookie", "a=1");
    var scratch: [64]u8 = undefined;
    try testing.expectEqual(interp.Outcome.completed, interp.run(MockHost, &resp_host, rules.planFor(.read_response).?, &scratch).outcome);
    try testing.expectEqual(interp.Outcome.completed, interp.run(MockHost, &resp_host, rules.planFor(.send_response).?, &scratch).outcome);
    try testing.expectEqualSlices(Set, &.{ .{ .server_no_store, true }, .{ .resp_cacheable, false }, .{ .txn_debug, true }, .{ .logging, true } }, resp_host.http_cntls.items);
}

test "setHttpCntl is checked when the rules load" {
    const head = "const burrow = @import(\"burrow\");\n";
    const remap = head ++ "pub fn remap(req: burrow.ClientRequest) void {\n";
    const cases = [_]struct { []const u8, usize, []const u8 }{
        .{ remap ++ "    burrow.setHttpCntl(.skip_remap, true);\n}", 3, "before any remap plugin runs" },
        .{ head ++ "pub fn send_request(sreq: burrow.ServerRequest) void {\n    burrow.setHttpCntl(.req_cacheable, true);\n}", 3, ".req_cacheable is only available in remap" },
        .{ head ++ "pub fn read_response(resp: burrow.ServerResponse) void {\n    burrow.setHttpCntl(.intercept_retry, true);\n}", 3, ".intercept_retry is only available in remap and send_request" },
        .{ head ++ "pub fn send_response(resp: burrow.ClientResponse) void {\n    burrow.setHttpCntl(.server_no_store, true);\n}", 3, ".server_no_store is not available in send_response" },
        .{ head ++ "pub fn send_response(resp: burrow.ClientResponse) void {\n    burrow.setHttpCntl(.resp_cacheable, true);\n}", 3, ".resp_cacheable is not available in send_response" },
        .{ remap ++ "    burrow.setHttpCntl(.LOGGING, false);\n}", 3, "setHttpCntl takes a control" },
        .{ remap ++ "    burrow.setHttpCntl(\"logging\", false);\n}", 3, "setHttpCntl takes a control" },
        .{ remap ++ "    burrow.setHttpCntl(.logging, 0);\n}", 3, "setHttpCntl takes true or false" },
        .{ remap ++ "    burrow.setHttpCntl(.logging);\n}", 3, "takes 2 argument(s), not 1" },
    };
    for (cases) |c| {
        try expectRejected(c[0], c[1], c[2]);
    }
}

test "a run reads each header and URL part from core once while nothing changes it" {
    const source =
        \\const burrow = @import("burrow");
        \\
        \\pub fn remap(req: burrow.ClientRequest) void {
        \\    if (req.header("X-Tenant").eql("a")) {
        \\        req.setHeader("X-Pool", "pa");
        \\    } else if (req.header("X-Tenant").eql("b")) {
        \\        req.setHeader("X-Pool", "pb");
        \\    } else if (req.header("X-Tenant").eql("c")) {
        \\        req.setHeader("X-Pool", "pc");
        \\    }
        \\    if (req.header("X-Missing").exists() or req.header("X-Missing").eql("m")) {
        \\        req.setHeader("X-Bad", "1");
        \\    }
        \\    if (req.path().startsWith("api/")) {
        \\        req.setHeader("X-Api", "1");
        \\    }
        \\    if (req.path().matches("^api/(v[0-9])")) |m| {
        \\        req.setHeader("X-Version", .{ m.group(1), "-", req.header("X-Tenant") });
        \\    }
        \\}
    ;
    var rules = try loadOk(source);
    defer rules.deinit();

    var host = MockHost.init(testing.allocator);
    defer host.deinit();
    host.messages[@backingInt(Target.client_request)].path = "api/v2/x";
    try host.addField(.client_request, "X-Tenant", "c");
    const result = runRemap(&rules, &host);
    try testing.expectEqual(interp.Outcome.completed, result.outcome);
    try expectHeader(&host, .client_request, "X-Pool", &.{"pc"});
    try expectHeader(&host, .client_request, "X-Bad", &.{});
    try expectHeader(&host, .client_request, "X-Api", &.{"1"});
    try expectHeader(&host, .client_request, "X-Version", &.{"v2-c"});

    // One find each for X-Tenant and X-Missing, and one for each of the
    // three setHeaders to look for a field to replace.
    const reads_once = 5;
    try testing.expectEqual(cast(usize, reads_once), host.field_finds);
    try testing.expectEqual(cast(usize, 1), host.path_reads);
}

test "a value read before a change is read again after it" {
    // Each value is read twice before the change and twice after it, so
    // the loader marks those reads for the read cache: one served from the
    // cache after the change would show the value from before it.
    const source =
        \\const burrow = @import("burrow");
        \\const p = burrow.plugin("p.so", .{});
        \\
        \\pub fn remap(req: burrow.ClientRequest) void {
        \\    req.setHeader("X-A-0", req.header("X-A"));
        \\    req.setHeader("X-A-1", req.header("X-A"));
        \\    req.setHeader("x-a", "2");
        \\    req.setHeader("X-A-2", req.header("X-A"));
        \\    req.setHeader("X-A-3", req.header("X-A"));
        \\    req.setHeader("X-B-0", req.header("X-B"));
        \\    req.setHeader("X-B-1", req.header("X-B"));
        \\    req.rmHeader("X-B");
        \\    if (req.header("X-B").exists()) {
        \\        req.setHeader("X-B-Left", "1");
        \\    }
        \\    if (req.header("X-B").exists()) {
        \\        req.setHeader("X-B-Left", "1");
        \\    }
        \\    req.setHeader("X-Cookie-0", req.header("Cookie"));
        \\    req.setHeader("X-Cookie-1", req.header("Cookie"));
        \\    req.setCookie("k", "v");
        \\    req.setHeader("X-Cookie-2", req.header("Cookie"));
        \\    req.setHeader("X-Cookie-3", req.header("Cookie"));
        \\    req.setHeader("X-Path-0", req.path());
        \\    req.setHeader("X-Path-1", req.path());
        \\    req.setPath("new");
        \\    req.setHeader("X-Path-2", req.path());
        \\    req.setHeader("X-Path-3", req.path());
        \\    if (req.header("X-From-Plugin").exists()) {
        \\        req.setHeader("X-Early", "1");
        \\    }
        \\    if (req.header("X-From-Plugin").exists()) {
        \\        req.setHeader("X-Early", "1");
        \\    }
        \\    p.run();
        \\    req.setHeader("X-Plugin-2", req.header("X-From-Plugin"));
        \\    req.setHeader("X-Plugin-3", req.header("X-From-Plugin"));
        \\}
    ;
    var rules = try loadOk(source);
    defer rules.deinit();
    try testing.expect(rules.planFor(.remap).?.cache_flags.len != 0);

    var host = MockHost.init(testing.allocator);
    defer host.deinit();
    host.messages[@backingInt(Target.client_request)].path = "old";
    host.plugin_adds = .{ .name = "X-From-Plugin", .value = "1" };
    try host.addField(.client_request, "X-A", "1");
    try host.addField(.client_request, "X-B", "b");
    const result = runRemap(&rules, &host);
    try testing.expectEqual(interp.Outcome.completed, result.outcome);

    const Case = struct { description: []const u8, name: []const u8, expected: []const []const u8 };
    const cases = [_]Case{
        .{ .description = "a header before setHeader", .name = "X-A-1", .expected = &.{"1"} },
        .{ .description = "setHeader, under the name in another case", .name = "X-A-3", .expected = &.{"2"} },
        .{ .description = "a header before rmHeader", .name = "X-B-1", .expected = &.{"b"} },
        .{ .description = "rmHeader", .name = "X-B-Left", .expected = &.{} },
        .{ .description = "Cookie before setCookie", .name = "X-Cookie-1", .expected = &.{""} },
        .{ .description = "setCookie", .name = "X-Cookie-3", .expected = &.{"k=v"} },
        .{ .description = "the path before setPath", .name = "X-Path-1", .expected = &.{"old"} },
        .{ .description = "setPath", .name = "X-Path-3", .expected = &.{"new"} },
        .{ .description = "a header before a plugin adds it", .name = "X-Early", .expected = &.{} },
        .{ .description = "a plugin's change", .name = "X-Plugin-3", .expected = &.{"1"} },
    };
    for (cases) |c| {
        errdefer std.debug.print("case: {s}\n", .{c.description});
        try expectHeader(&host, .client_request, c.name, c.expected);
    }
}

test "a value read once, beside a repeated one, is read again after a change" {
    // X-R repeats, so each op that reads it reads through the read cache,
    // and caches the other value it reads too, though that one doesn't
    // repeat before its change.
    const source =
        \\const burrow = @import("burrow");
        \\
        \\pub fn remap(req: burrow.ClientRequest) void {
        \\    req.setHeader("X-Set-0", .{ req.header("X-R"), "|", req.header("X-Set") });
        \\    req.setHeader("X-Set", "new");
        \\    req.setHeader("X-Set-1", .{ req.header("X-R"), "|", req.header("X-Set") });
        \\    req.setHeader("X-Add-0", .{ req.header("X-R"), "|", req.header("X-Add") });
        \\    req.addHeader("X-Add", "added");
        \\    req.setHeader("X-Add-1", .{ req.header("X-R"), "|", req.header("X-Add") });
        \\    req.setHeader("X-Rm-0", .{ req.header("X-R"), "|", req.header("X-Rm") });
        \\    req.rmHeader("X-Rm");
        \\    req.setHeader("X-Rm-1", .{ req.header("X-R"), "|", req.header("X-Rm") });
        \\    req.setHeader("X-Cookie-0", .{ req.header("X-R"), "|", req.header("Cookie") });
        \\    req.setCookie("k", "v");
        \\    req.setHeader("X-Cookie-1", .{ req.header("X-R"), "|", req.header("Cookie") });
        \\}
    ;
    var rules = try loadOk(source);
    defer rules.deinit();
    try testing.expect(rules.planFor(.remap).?.cache_flags.len != 0);

    var host = MockHost.init(testing.allocator);
    defer host.deinit();
    try host.addField(.client_request, "X-R", "r");
    try host.addField(.client_request, "X-Set", "old");
    try host.addField(.client_request, "X-Rm", "gone");
    const result = runRemap(&rules, &host);
    try testing.expectEqual(interp.Outcome.completed, result.outcome);

    const Case = struct { description: []const u8, name: []const u8, expected: []const []const u8 };
    const cases = [_]Case{
        .{ .description = "a header before setHeader", .name = "X-Set-0", .expected = &.{"r|old"} },
        .{ .description = "setHeader", .name = "X-Set-1", .expected = &.{"r|new"} },
        .{ .description = "a missing header before addHeader", .name = "X-Add-0", .expected = &.{"r|"} },
        .{ .description = "addHeader", .name = "X-Add-1", .expected = &.{"r|added"} },
        .{ .description = "a header before rmHeader", .name = "X-Rm-0", .expected = &.{"r|gone"} },
        .{ .description = "rmHeader", .name = "X-Rm-1", .expected = &.{"r|"} },
        .{ .description = "Cookie before setCookie", .name = "X-Cookie-0", .expected = &.{"r|"} },
        .{ .description = "setCookie", .name = "X-Cookie-1", .expected = &.{"r|k=v"} },
    };
    for (cases) |c| {
        errdefer std.debug.print("case: {s}\n", .{c.description});
        try expectHeader(&host, .client_request, c.name, c.expected);
    }
}

test "only reads that repeat before a change go through the read cache" {
    const source =
        \\const burrow = @import("burrow");
        \\
        \\pub fn remap(req: burrow.ClientRequest) void {
        \\    if (req.header("X-A").eql("1")) {
        \\        req.setHeader("X-Out-A", "1");
        \\    }
        \\    req.setHeader("X-B", "2");
        \\    req.setHeader("X-Out-B", req.header("X-B"));
        \\    req.setHeader("X-Out-Path", req.path());
        \\}
    ;
    var rules = try loadOk(source);
    defer rules.deinit();
    try testing.expectEqual(cast(usize, 0), rules.planFor(.remap).?.cache_flags.len);
}
