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

//! Interpreter tests against MockHost. Every test also checks that the run
//! left no handle open and released none twice.

const std = @import("std");
const cast = @import("cast").cast;
const plan = @import("plan.zig");
const interp = @import("interp.zig");
const regex = @import("regex.zig");
const MockHost = @import("mock_host.zig");

const testing = std.testing;
const Op = plan.Op;
const Part = plan.Part;
const Plan = plan.Plan;

fn ret(status: interp.RemapStatus) c_int {
    return @backingInt(status);
}

fn runValidated(host: *MockHost, p: Plan, scratch: []u8) !interp.Result {
    var diag: plan.Diagnostic = .{};
    try plan.validate(p, &diag);
    return interp.run(MockHost, host, p, scratch);
}

fn expectClean(host: *const MockHost) !void {
    try testing.expectEqual(cast(usize, 0), host.open_handles.items.len);
    try testing.expectEqual(cast(usize, 0), host.bad_releases);
    try testing.expectEqual(cast(usize, 0), host.use_after_destroy);
    try testing.expectEqual(cast(usize, 0), host.detachedCount());
}

fn expectValues(host: *MockHost, target: plan.Target, name: []const u8, expected: []const []const u8) !void {
    var buf: [8][]const u8 = undefined;
    const got = host.values(target, name, &buf);
    try testing.expectEqual(expected.len, got.len);
    for (expected, got) |e, g| {
        try testing.expectEqualStrings(e, g);
    }
}

test "set_header replaces every duplicate, add_header appends, rm_header removes all" {
    var host = MockHost.init(testing.allocator);
    defer host.deinit();
    try host.addField(.client_request, "X-Dup", "a");
    try host.addField(.client_request, "Other", "keep");
    try host.addField(.client_request, "x-dup", "b");
    try host.addField(.client_request, "X-Gone", "1");
    try host.addField(.client_request, "X-Gone", "2");

    const strings = [_][]const u8{ "X-Dup", "new", "X-Add", "one", "X-Gone", "X-Created" };
    const parts = [_]Part{ .{ .literal = 1 }, .{ .literal = 3 } };
    const ops = [_]Op{
        .{ .set_header = .{ .target = .client_request, .name = 0, .value = .{ .start = 0, .len = 1 } } },
        .{ .add_header = .{ .target = .client_request, .name = 2, .value = .{ .start = 1, .len = 1 } } },
        .{ .add_header = .{ .target = .client_request, .name = 2, .value = .{ .start = 1, .len = 1 } } },
        .{ .rm_header = .{ .target = .client_request, .name = 4 } },
        .{ .set_header = .{ .target = .client_request, .name = 5, .value = .{ .start = 0, .len = 1 } } },
    };
    var scratch: [64]u8 = undefined;
    const result = try runValidated(&host, .{ .hook = .remap, .ops = &ops, .strings = &strings, .parts = &parts }, &scratch);

    try testing.expectEqual(interp.Outcome.completed, result.outcome);
    try expectValues(&host, .client_request, "X-Dup", &.{"new"});
    try expectValues(&host, .client_request, "Other", &.{"keep"});
    try expectValues(&host, .client_request, "X-Add", &.{ "one", "one" });
    try expectValues(&host, .client_request, "X-Gone", &.{});
    try expectValues(&host, .client_request, "X-Created", &.{"new"});
    try expectClean(&host);
}

/// if (method == "GET" and path prefix "api/") or host == "api.example.com" (nocase)
///   set X-Backend: api
/// else
///   set X-Backend: web
const backend_ops = [_]Op{
    .{ .cond = .{ .subject = .method, .match = .{ .kind = .equals, .value = 0 } } },
    // The AND failed on its first operand: try the OR's second operand.
    .{ .jump_if_false = 4 },
    .{ .cond = .{ .subject = .{ .url = .path }, .match = .{ .kind = .prefix, .value = 1 } } },
    .{ .jump_if_true = 6 },
    .{ .cond = .{ .subject = .{ .url = .host }, .match = .{ .kind = .equals, .value = 2, .nocase = true } } },
    .{ .jump_if_false = 8 },
    .{ .set_header = .{ .target = .client_request, .name = 3, .value = .{ .start = 0, .len = 1 } } },
    .{ .jump = 9 },
    .{ .set_header = .{ .target = .client_request, .name = 3, .value = .{ .start = 1, .len = 1 } } },
};
const backend_strings = [_][]const u8{ "GET", "api/", "api.example.com", "X-Backend", "api", "web" };
const backend_parts = [_]Part{ .{ .literal = 4 }, .{ .literal = 5 } };

/// Runs the backend plan for one request and returns the X-Backend value it set.
fn backendFor(method: []const u8, path: []const u8, host_name: []const u8) ![]const u8 {
    var host = MockHost.init(testing.allocator);
    defer host.deinit();
    const req = &host.messages[@backingInt(plan.Target.client_request)];
    req.method = method;
    req.path = path;
    req.host = host_name;

    var scratch: [64]u8 = undefined;
    const result = try runValidated(&host, .{ .hook = .remap, .ops = &backend_ops, .strings = &backend_strings, .parts = &backend_parts }, &scratch);
    try testing.expectEqual(interp.Outcome.completed, result.outcome);
    try expectClean(&host);

    var buf: [2][]const u8 = undefined;
    const got = host.values(.client_request, "X-Backend", &buf);
    try testing.expectEqual(cast(usize, 1), got.len);
    // got points into host, which is freed on return.
    return if (std.mem.eql(u8, got[0], "api")) "api" else "web";
}

test "and, or and else branches with forward jumps" {
    try testing.expectEqualStrings("api", try backendFor("GET", "api/v1", "www.example.com"));
    try testing.expectEqualStrings("web", try backendFor("POST", "api/v1", "www.example.com"));
    try testing.expectEqualStrings("web", try backendFor("GET", "static", "www.example.com"));
    try testing.expectEqualStrings("api", try backendFor("POST", "static", "API.Example.com"));
}

test "negated condition and exists" {
    var host = MockHost.init(testing.allocator);
    defer host.deinit();
    try host.addField(.client_request, "Cookie", "session=1");

    const strings = [_][]const u8{ "Cookie", "X-Anon", "yes" };
    const parts = [_]Part{.{ .literal = 2 }};
    const ops = [_]Op{
        .{ .cond = .{ .subject = .{ .header = .{ .target = .client_request, .name = 0 } }, .match = .{ .kind = .exists }, .negate = true } },
        .{ .jump_if_false = 3 },
        .{ .set_header = .{ .target = .client_request, .name = 1, .value = .{ .start = 0, .len = 1 } } },
    };
    var scratch: [16]u8 = undefined;
    _ = try runValidated(&host, .{ .hook = .remap, .ops = &ops, .strings = &strings, .parts = &parts }, &scratch);
    try expectValues(&host, .client_request, "X-Anon", &.{});
    try expectClean(&host);
}

test "values concatenate literals, headers, url and method; a missing header adds nothing" {
    var host = MockHost.init(testing.allocator);
    defer host.deinit();
    try host.addField(.client_request, "X-User", "alice");
    host.messages[@backingInt(plan.Target.client_request)].path = "p";

    const strings = [_][]const u8{ "X-Info", "user=", "X-User", ";m=", "X-Missing", ";p=" };
    const parts = [_]Part{
        .{ .literal = 1 },
        .{ .header = .{ .target = .client_request, .name = 2 } },
        .{ .literal = 3 },
        .method,
        .{ .header = .{ .target = .client_request, .name = 4 } },
        .{ .literal = 5 },
        .{ .url = .path },
    };
    const ops = [_]Op{.{ .set_header = .{ .target = .client_request, .name = 0, .value = .{ .start = 0, .len = parts.len } } }};
    var scratch: [64]u8 = undefined;
    _ = try runValidated(&host, .{ .hook = .remap, .ops = &ops, .strings = &strings, .parts = &parts }, &scratch);
    try expectValues(&host, .client_request, "X-Info", &.{"user=alice;m=GET;p=p"});
    try expectClean(&host);
}

test "a value may read the header it replaces" {
    var host = MockHost.init(testing.allocator);
    defer host.deinit();
    try host.addField(.client_request, "X-Path", "a");

    const strings = [_][]const u8{ "X-Path", "/b" };
    const parts = [_]Part{ .{ .header = .{ .target = .client_request, .name = 0 } }, .{ .literal = 1 } };
    const ops = [_]Op{.{ .set_header = .{ .target = .client_request, .name = 0, .value = .{ .start = 0, .len = 2 } } }};
    var scratch: [16]u8 = undefined;
    _ = try runValidated(&host, .{ .hook = .remap, .ops = &ops, .strings = &strings, .parts = &parts }, &scratch);
    try expectValues(&host, .client_request, "X-Path", &.{"a/b"});
    try expectClean(&host);
}

test "status condition and set_status on a response hook" {
    var host = MockHost.init(testing.allocator);
    defer host.deinit();
    host.messages[@backingInt(plan.Target.client_response)].status = 404;

    const ops = [_]Op{
        .{ .status_in = .{ .lo = 400, .hi = 499 } },
        .{ .jump_if_false = 3 },
        .{ .set_status = 410 },
    };
    var scratch: [1]u8 = undefined;
    _ = try runValidated(&host, .{ .hook = .send_response, .ops = &ops, .strings = &.{}, .parts = &.{} }, &scratch);
    try testing.expectEqual(cast(u16, 410), host.messages[@backingInt(plan.Target.client_response)].status);
    try expectClean(&host);
}

test "set_config passes each setting's value, and a refused setting fails the plan" {
    const strings = [_][]const u8{"ATS/zig"};
    const configs = [_]plan.ConfigSet{
        .{ .setting = plan.findSetting("proxy.config.http.cache.http").?, .value = .{ .int = -1 } },
        .{ .setting = plan.findSetting("proxy.config.http.cache.heuristic_lm_factor").?, .value = .{ .float = 0.25 } },
        .{ .setting = plan.findSetting("proxy.config.http.response_server_str").?, .value = .{ .string = 0 } },
    };
    const ops = [_]Op{ .{ .set_config = 0 }, .{ .set_config = 1 }, .{ .set_config = 2 } };
    var scratch: [1]u8 = undefined;
    {
        var host = MockHost.init(testing.allocator);
        defer host.deinit();
        const result = try runValidated(&host, .{ .hook = .send_request, .ops = &ops, .strings = &strings, .parts = &.{}, .configs = &configs }, &scratch);
        try testing.expectEqual(interp.Outcome.completed, result.outcome);
        const set = host.configs_set.items;
        try testing.expectEqual(cast(usize, 3), set.len);
        try testing.expectEqual(cast(u16, 0), set[0].index);
        try testing.expectEqual(cast(i64, -1), set[0].value.int);
        try testing.expectEqual(cast(f32, 0.25), set[1].value.float);
        try testing.expectEqualStrings("ATS/zig", set[2].value.string);
        // The host may keep a string setting's pointer, so it is the plan's own.
        try testing.expectEqual(strings[0].ptr, set[2].value.string.ptr);
    }
    for ([_]plan.ErrorPolicy{ .fail_open, .fail_closed }) |policy| {
        var host = MockHost.init(testing.allocator);
        defer host.deinit();
        host.fail_at = 1;
        const result = try runValidated(&host, .{ .hook = .remap, .ops = &ops, .strings = &strings, .parts = &.{}, .configs = &configs, .on_error = policy }, &scratch);
        const expected: interp.Outcome = if (policy == .fail_open) .failed_open else .failed_closed;
        try testing.expectEqual(expected, result.outcome);
        try testing.expectEqual(cast(usize, 1), host.configs_set.items.len);
        try testing.expectEqual(@as(?usize, 1), host.last_error_op);
        try testing.expectEqual(policy == .fail_closed, host.failed_transaction);
    }
}

test "URL setters change the client request URL and report a remap" {
    var host = MockHost.init(testing.allocator);
    defer host.deinit();
    const req = &host.messages[@backingInt(plan.Target.client_request)];
    req.path = "api/users";
    const strings = [_][]const u8{ "/v2/", "origin.example", "a=1", "https", "X-Port" };
    const parts = [_]Part{ .{ .literal = 0 }, .{ .url = .path }, .{ .literal = 1 }, .{ .literal = 2 }, .{ .literal = 3 }, .{ .url = .port } };
    const ops = [_]Op{
        // The new path is built from the path it replaces.
        .{ .set_url = .{ .part = .path, .value = .{ .start = 0, .len = 2 } } },
        .{ .set_url = .{ .part = .host, .value = .{ .start = 2, .len = 1 } } },
        .{ .set_url = .{ .part = .query, .value = .{ .start = 3, .len = 1 } } },
        .{ .set_url = .{ .part = .scheme, .value = .{ .start = 4, .len = 1 } } },
        .{ .set_port = 8443 },
        // port() reads the new port as text.
        .{ .set_header = .{ .target = .client_request, .name = 4, .value = .{ .start = 5, .len = 1 } } },
    };
    var scratch: [64]u8 = undefined;
    const result = try runValidated(&host, .{ .hook = .remap, .ops = &ops, .strings = &strings, .parts = &parts }, &scratch);
    try testing.expectEqual(interp.Outcome.completed, result.outcome);
    try testing.expectEqual(interp.RemapStatus.did_remap, result.remap_status);
    try testing.expectEqualStrings("v2/api/users", req.path);
    try testing.expectEqualStrings("origin.example", req.host);
    try testing.expectEqualStrings("a=1", req.query);
    try testing.expectEqualStrings("https", req.scheme);
    try testing.expectEqual(cast(u16, 8443), req.port);
    try expectValues(&host, .client_request, "X-Port", &.{"8443"});
    try expectClean(&host);
}

test "a built value with CR, LF or NUL from the message fails the op" {
    const strings = [_][]const u8{ "X-Copy", "X-In" };
    const parts = [_]Part{ .{ .header = .{ .target = .client_request, .name = 1 } }, .{ .url = .path } };
    const ops = [_]Op{
        .{ .set_header = .{ .target = .client_request, .name = 0, .value = .{ .start = 0, .len = 1 } } },
        .{ .set_header = .{ .target = .client_request, .name = 0, .value = .{ .start = 1, .len = 1 } } },
    };
    var scratch: [64]u8 = undefined;
    for ([_][]const u8{ "a\r\nX-Injected: 1", "a\x00b" }) |bad| {
        for ([_]bool{ true, false }) |in_header| {
            var host = MockHost.init(testing.allocator);
            defer host.deinit();
            if (in_header) {
                try host.addField(.client_request, "X-In", bad);
            } else {
                host.messages[@backingInt(plan.Target.client_request)].path = bad;
            }
            const op_ops = if (in_header) ops[0..1] else ops[1..2];
            const result = try runValidated(&host, .{ .hook = .remap, .ops = op_ops, .strings = &strings, .parts = &parts }, &scratch);
            try testing.expectEqual(interp.Outcome.failed_closed, result.outcome);
            try testing.expectEqual(@as(?anyerror, error.InvalidHeaderValue), host.last_error);
            try expectValues(&host, .client_request, "X-Copy", &.{});
            try expectClean(&host);
        }
    }
}

test "a built URL value that would break the request line fails the op" {
    const strings = [_][]const u8{ "X-Path", "X-Host" };
    const parts = [_]Part{ .{ .header = .{ .target = .client_request, .name = 0 } }, .{ .header = .{ .target = .client_request, .name = 1 } } };
    const cases = [_]struct { name: []const u8, value: []const u8, part: plan.UrlPart, start: u16 }{
        .{ .name = "X-Path", .value = "a HTTP/1.1", .part = .path, .start = 0 },
        .{ .name = "X-Path", .value = "a?admin=1", .part = .path, .start = 0 },
        .{ .name = "X-Host", .value = "evil.example/x", .part = .host, .start = 1 },
        .{ .name = "X-Host", .value = "", .part = .host, .start = 1 },
    };
    for (cases) |c| {
        for ([_]plan.ErrorPolicy{ .fail_open, .fail_closed }) |policy| {
            var host = MockHost.init(testing.allocator);
            defer host.deinit();
            try host.addField(.client_request, c.name, c.value);
            const ops = [_]Op{.{ .set_url = .{ .part = c.part, .value = .{ .start = c.start, .len = 1 } } }};
            var scratch: [64]u8 = undefined;
            const result = try runValidated(&host, .{ .hook = .remap, .ops = &ops, .strings = &strings, .parts = &parts, .on_error = policy }, &scratch);
            try testing.expectEqual(@as(?anyerror, error.InvalidUrlValue), host.last_error);
            try testing.expectEqual(policy == .fail_closed, result.outcome == .failed_closed);
            try testing.expectEqual(if (policy == .fail_closed) interp.RemapStatus.no_remap_stop else .no_remap, result.remap_status);
            try testing.expectEqualStrings("", host.messages[@backingInt(plan.Target.client_request)].path);
            try testing.expectEqualStrings("example.com", host.messages[@backingInt(plan.Target.client_request)].host);
            try expectClean(&host);
        }
    }
}

test "redirect ends the plan and reports a remap; a bad target fails it" {
    const strings = [_][]const u8{ "https://", "X-After", "1", "X-Target" };
    const parts = [_]Part{ .{ .literal = 0 }, .{ .url = .host }, .{ .literal = 2 }, .{ .header = .{ .target = .client_request, .name = 3 } } };
    const ops = [_]Op{
        .{ .redirect = .{ .status = 301, .value = .{ .start = 0, .len = 2 } } },
        .{ .set_header = .{ .target = .client_request, .name = 1, .value = .{ .start = 2, .len = 1 } } },
    };
    var scratch: [64]u8 = undefined;
    {
        var host = MockHost.init(testing.allocator);
        defer host.deinit();
        const result = try runValidated(&host, .{ .hook = .remap, .ops = &ops, .strings = &strings, .parts = &parts }, &scratch);
        try testing.expectEqual(interp.Outcome.completed, result.outcome);
        try testing.expectEqual(interp.RemapStatus.did_remap, result.remap_status);
        try testing.expectEqual(@as(?u16, 301), host.redirect_status);
        try testing.expectEqualStrings("https://example.com", host.redirect_location.items);
        try expectValues(&host, .client_request, "X-After", &.{});
        try expectClean(&host);
    }
    // A target built from a client header with a space never reaches core.
    const from_header = [_]Op{.{ .redirect = .{ .status = 302, .value = .{ .start = 3, .len = 1 } } }};
    for ([_][]const u8{ "/a b", "" }) |target| {
        var host = MockHost.init(testing.allocator);
        defer host.deinit();
        try host.addField(.client_request, "X-Target", target);
        const result = try runValidated(&host, .{ .hook = .remap, .ops = &from_header, .strings = &strings, .parts = &parts, .on_error = .fail_open }, &scratch);
        try testing.expectEqual(interp.Outcome.failed_open, result.outcome);
        try testing.expectEqual(@as(?anyerror, error.InvalidUrlValue), host.last_error);
        try testing.expectEqual(@as(?u16, null), host.redirect_status);
        try expectClean(&host);
    }
}

test "a response redirect sets Location and status, and a failure at any host call releases all handles" {
    const strings = [_][]const u8{ "/", "X-Next" };
    const parts = [_]Part{ .{ .literal = 0 }, .{ .header = .{ .target = .client_request, .name = 1 } } };
    const ops = [_]Op{.{ .response_redirect = .{ .target = .client_response, .status = 302, .value = .{ .start = 0, .len = 2 } } }};
    const p: Plan = .{ .hook = .send_response, .ops = &ops, .strings = &strings, .parts = &parts, .on_error = .fail_open };
    var scratch: [64]u8 = undefined;

    var baseline = MockHost.init(testing.allocator);
    defer baseline.deinit();
    try baseline.addField(.client_request, "X-Next", "account");
    baseline.messages[@backingInt(plan.Target.client_response)].status = 404;
    const ok = try runValidated(&baseline, p, &scratch);
    try testing.expectEqual(interp.Outcome.completed, ok.outcome);
    try testing.expectEqual(cast(u16, 302), baseline.messages[@backingInt(plan.Target.client_response)].status);
    try expectValues(&baseline, .client_response, "Location", &.{"/account"});
    try expectClean(&baseline);

    for (0..baseline.calls) |i| {
        var host = MockHost.init(testing.allocator);
        defer host.deinit();
        try host.addField(.client_request, "X-Next", "account");
        host.messages[@backingInt(plan.Target.client_response)].status = 404;
        host.fail_at = i;
        const result = try runValidated(&host, p, &scratch);
        try testing.expectEqual(interp.Outcome.failed_open, result.outcome);
        try testing.expectEqual(@as(?anyerror, error.HostFailure), host.last_error);
        try expectClean(&host);
    }
}

test "cacheStatus in a condition and a value, and a failure at any host call releases all handles" {
    const strings = [_][]const u8{ "hit-fresh", "X-Cache", "c=" };
    const parts = [_]Part{ .{ .literal = 2 }, .cache_status };
    const ops = [_]Op{
        .{ .cond = .{ .subject = .cache_status, .match = .{ .kind = .equals, .value = 0 } } },
        .{ .jump_if_false = 3 },
        .{ .set_header = .{ .target = .client_response, .name = 1, .value = .{ .start = 0, .len = 2 } } },
    };
    const p: Plan = .{ .hook = .send_response, .ops = &ops, .strings = &strings, .parts = &parts, .on_error = .fail_open };
    var scratch: [64]u8 = undefined;

    var baseline = MockHost.init(testing.allocator);
    defer baseline.deinit();
    baseline.cache_status = "hit-fresh";
    const ok = try runValidated(&baseline, p, &scratch);
    try testing.expectEqual(interp.Outcome.completed, ok.outcome);
    try expectValues(&baseline, .client_response, "X-Cache", &.{"c=hit-fresh"});
    try expectClean(&baseline);

    for (0..baseline.calls) |i| {
        var host = MockHost.init(testing.allocator);
        defer host.deinit();
        host.cache_status = "hit-fresh";
        host.fail_at = i;
        const result = try runValidated(&host, p, &scratch);
        try testing.expectEqual(interp.Outcome.failed_open, result.outcome);
        try testing.expectEqual(@as(?anyerror, error.HostFailure), host.last_error);
        try expectClean(&host);
    }
}

test "increment adds to its counter, and a failing host stops the plan" {
    const ops = [_]Op{ .{ .increment = 1 }, .{ .increment = 0 }, .{ .increment = 1 } };
    const p: Plan = .{ .hook = .send_response, .ops = &ops, .strings = &.{}, .parts = &.{}, .counter_count = 2, .on_error = .fail_open };
    var scratch: [4]u8 = undefined;

    var host = MockHost.init(testing.allocator);
    defer host.deinit();
    const ok = try runValidated(&host, p, &scratch);
    try testing.expectEqual(interp.Outcome.completed, ok.outcome);
    try testing.expectEqualSlices(u32, &.{ 1, 2 }, host.counts[0..2]);

    var failing = MockHost.init(testing.allocator);
    defer failing.deinit();
    failing.fail_at = 1;
    const failed = try runValidated(&failing, p, &scratch);
    try testing.expectEqual(interp.Outcome.failed_open, failed.outcome);
    try testing.expectEqualSlices(u32, &.{ 0, 1 }, failing.counts[0..2]);
    try expectClean(&failing);
}

test "call_plugin reports remaps, a STOP skips later plugin calls but not header ops" {
    var host = MockHost.init(testing.allocator);
    defer host.deinit();
    host.plugin_results = &.{ .{ .status = ret(.did_remap) }, .{ .status = ret(.no_remap_stop) }, .{ .status = ret(.did_remap) } };

    const strings = [_][]const u8{ "X-After", "1" };
    const parts = [_]Part{.{ .literal = 1 }};
    const ops = [_]Op{
        .{ .call_plugin = 0 },
        .{ .call_plugin = 1 },
        .{ .call_plugin = 2 },
        .{ .set_header = .{ .target = .client_request, .name = 0, .value = .{ .start = 0, .len = 1 } } },
    };
    var scratch: [4]u8 = undefined;
    const result = try runValidated(&host, .{ .hook = .remap, .ops = &ops, .strings = &strings, .parts = &parts, .plugin_count = 3 }, &scratch);

    try testing.expectEqualSlices(u16, &.{ 0, 1 }, host.plugins_called.items);
    try testing.expectEqual(interp.RemapStatus.did_remap_stop, result.remap_status);
    try expectValues(&host, .client_request, "X-After", &.{"1"});
    try expectClean(&host);
}

test "a plugin redirect ends the plan and reports a remap" {
    var host = MockHost.init(testing.allocator);
    defer host.deinit();
    host.plugin_results = &.{ .{ .status = ret(.no_remap), .redirect = true }, .{ .status = ret(.no_remap) } };

    const strings = [_][]const u8{ "X-After", "1" };
    const parts = [_]Part{.{ .literal = 1 }};
    const ops = [_]Op{
        .{ .call_plugin = 0 },
        .{ .set_header = .{ .target = .client_request, .name = 0, .value = .{ .start = 0, .len = 1 } } },
        .{ .call_plugin = 1 },
    };
    var scratch: [4]u8 = undefined;
    const result = try runValidated(&host, .{ .hook = .remap, .ops = &ops, .strings = &strings, .parts = &parts, .plugin_count = 2 }, &scratch);

    try testing.expectEqualSlices(u16, &.{0}, host.plugins_called.items);
    try testing.expectEqual(interp.RemapStatus.did_remap, result.remap_status);
    try expectValues(&host, .client_request, "X-After", &.{});
    try expectClean(&host);
}

test "a value larger than scratch fails cleanly under the plan's policy" {
    var host = MockHost.init(testing.allocator);
    defer host.deinit();
    try host.addField(.client_request, "X-Big", "0123456789");

    const strings = [_][]const u8{ "X-Copy", "X-Big" };
    const parts = [_]Part{.{ .header = .{ .target = .client_request, .name = 1 } }};
    const ops = [_]Op{.{ .set_header = .{ .target = .client_request, .name = 0, .value = .{ .start = 0, .len = 1 } } }};
    var scratch: [8]u8 = undefined;
    const result = try runValidated(&host, .{ .hook = .remap, .ops = &ops, .strings = &strings, .parts = &parts, .on_error = .fail_open }, &scratch);

    try testing.expectEqual(interp.Outcome.failed_open, result.outcome);
    try testing.expectEqual(@as(?anyerror, error.ScratchOverflow), host.last_error);
    try testing.expectEqual(@as(?usize, 0), host.last_error_op);
    try testing.expect(!host.failed_transaction);
    try expectValues(&host, .client_request, "X-Copy", &.{});
    try expectClean(&host);
}

test "an unvalidated plan with a backward jump fails instead of looping" {
    var host = MockHost.init(testing.allocator);
    defer host.deinit();
    const ops = [_]Op{ .{ .jump = 1 }, .{ .jump = 0 } };
    var scratch: [1]u8 = undefined;
    const result = interp.run(MockHost, &host, .{ .hook = .remap, .ops = &ops, .strings = &.{}, .parts = &.{}, .on_error = .fail_open }, &scratch);
    try testing.expectEqual(interp.Outcome.failed_open, result.outcome);
    try testing.expectEqual(@as(?anyerror, error.InvalidPlan), host.last_error);
    try expectClean(&host);
}

// A plan that touches every host call the interpreter makes, used to fail
// each call in turn.
const sweep_strings = [_][]const u8{ "GET", "X-Dup", "v", "X-Gone", "X-Src", "X-New", "/", "v2/", "text/plain" };
const sweep_parts = [_]Part{
    .{ .literal = 2 },
    .{ .header = .{ .target = .client_request, .name = 4 } },
    .{ .url = .host },
    .method,
    .{ .literal = 7 },
    .{ .url = .path },
    .{ .capture = .{ .slot = 0, .group = 1 } },
};
const sweep_ops = [_]Op{
    .{ .cond = .{ .subject = .method, .match = .{ .kind = .equals, .value = 0 } } },
    .{ .jump_if_false = 7 },
    .{ .cond = .{ .subject = .{ .url = .path }, .match = .{ .kind = .prefix, .value = 6 } } },
    .{ .set_header = .{ .target = .client_request, .name = 1, .value = .{ .start = 0, .len = 4 } } },
    .{ .rm_header = .{ .target = .client_request, .name = 3 } },
    .{ .add_header = .{ .target = .client_request, .name = 5, .value = .{ .start = 1, .len = 1 } } },
    .{ .call_plugin = 0 },
    .{ .set_url = .{ .part = .path, .value = .{ .start = 4, .len = 2 } } },
    .{ .set_port = 8080 },
    .{ .cond = .{ .subject = .{ .header = .{ .target = .client_request, .name = 4 } }, .match = .{ .kind = .regex, .value = 0 }, .capture = 0 } },
    .{ .jump_if_false = 12 },
    .{ .add_header = .{ .target = .client_request, .name = 5, .value = .{ .start = 6, .len = 1 } } },
    .{ .time_in = .{ .field = .year, .lo = 1970, .hi = 1970 } },
    .{ .jump_if_false = 15 },
    .{ .respond = .{ .status = 403, .body = .{ .start = 0, .len = 1 }, .content_type = 8 } },
};

// File scope, because the host outlives sweepHost's frame.
const sweep_plugin_results = [_]interp.PluginResult{.{ .status = ret(.did_remap) }};

fn sweepHost(fail_at: ?usize) !MockHost {
    var host = MockHost.init(testing.allocator);
    errdefer host.deinit();
    try host.addField(.client_request, "X-Dup", "a");
    try host.addField(.client_request, "X-Dup", "b");
    try host.addField(.client_request, "X-Dup", "c");
    try host.addField(.client_request, "X-Gone", "1");
    try host.addField(.client_request, "X-Gone", "2");
    try host.addField(.client_request, "X-Src", "src");
    host.plugin_results = &sweep_plugin_results;
    host.fail_at = fail_at;
    return host;
}

fn sweep(policy: plan.ErrorPolicy) !void {
    var compile_err: regex.CompileError = .{ .offset = 0 };
    const re = try regex.compile("^(s)rc", false, &compile_err);
    defer re.deinit();
    const p: Plan = .{ .hook = .remap, .ops = &sweep_ops, .strings = &sweep_strings, .parts = &sweep_parts, .plugin_count = 1, .regexes = &.{re}, .captures = &.{.{ .slot = 0, .groups = 0b10 }}, .on_error = policy };
    var scratch: [64]u8 = undefined;

    var baseline = try sweepHost(null);
    const ok = try runValidated(&baseline, p, &scratch);
    const total_calls = baseline.calls;
    try testing.expectEqual(interp.Outcome.completed, ok.outcome);
    // The plan ends with respond, which stops the remap's later plugins.
    try testing.expectEqual(interp.RemapStatus.did_remap_stop, ok.remap_status);
    try expectValues(&baseline, .client_request, "X-Dup", &.{"vsrcexample.comGET"});
    try expectValues(&baseline, .client_request, "X-Gone", &.{});
    try testing.expectEqual(@as(?u16, 403), baseline.body_status);
    try testing.expectEqualStrings("v", baseline.body.items);
    try testing.expectEqual(cast(usize, 1), baseline.now_calls);
    try expectClean(&baseline);
    baseline.deinit();
    // Sanity check that the sweep covers many distinct calls.
    try testing.expect(15 <= total_calls);

    for (0..total_calls) |i| {
        var host = try sweepHost(i);
        defer host.deinit();
        const result = try runValidated(&host, p, &scratch);

        const expected: interp.Outcome = switch (policy) {
            .fail_open => .failed_open,
            .fail_closed => .failed_closed,
        };
        testing.expectEqual(expected, result.outcome) catch |err| {
            std.debug.print("failing host call {d} of {d}\n", .{ i, total_calls });
            return err;
        };
        try testing.expectEqual(cast(usize, 1), host.errors_recorded);
        try testing.expectEqual(@as(?anyerror, error.HostFailure), host.last_error);
        try testing.expect(host.last_error_op.? < sweep_ops.len);
        try testing.expectEqual(policy == .fail_closed, host.failed_transaction);
        // The plugin reports a remap, so the run does once the plugin ran,
        // even though a later op failed. The URL ops after it fail before
        // reporting one of their own.
        // Failing closed also stops the remap's later plugins.
        const remapped = host.plugins_called.items.len != 0;
        const expected_status: interp.RemapStatus = switch (policy) {
            .fail_open => if (remapped) .did_remap else .no_remap,
            .fail_closed => if (remapped) .did_remap_stop else .no_remap_stop,
        };
        try testing.expectEqual(expected_status, result.remap_status);
        expectClean(&host) catch |err| {
            std.debug.print("handle misuse after failing host call {d} of {d}\n", .{ i, total_calls });
            return err;
        };
    }
}

test "a failure at every host call releases all handles, fail open" {
    try sweep(.fail_open);
}

test "a failure at every host call releases all handles, fail closed" {
    try sweep(.fail_closed);
}

test "plugin return codes: negative means no remap, undefined values fail the plan" {
    const strings = [_][]const u8{ "X-After", "1" };
    const parts = [_]Part{.{ .literal = 1 }};
    const ops = [_]Op{
        .{ .call_plugin = 0 },
        .{ .set_header = .{ .target = .client_request, .name = 0, .value = .{ .start = 0, .len = 1 } } },
    };
    const p: Plan = .{ .hook = .remap, .ops = &ops, .strings = &strings, .parts = &parts, .plugin_count = 1, .on_error = .fail_open };
    var scratch: [4]u8 = undefined;

    {
        var host = MockHost.init(testing.allocator);
        defer host.deinit();
        host.plugin_results = &.{.{ .status = -1 }};
        const result = try runValidated(&host, p, &scratch);
        try testing.expectEqual(interp.Outcome.completed, result.outcome);
        try testing.expectEqual(interp.RemapStatus.no_remap, result.remap_status);
        try expectValues(&host, .client_request, "X-After", &.{"1"});
        try expectClean(&host);
    }
    {
        var host = MockHost.init(testing.allocator);
        defer host.deinit();
        host.plugin_results = &.{.{ .status = 7 }};
        const result = try runValidated(&host, p, &scratch);
        try testing.expectEqual(interp.Outcome.failed_open, result.outcome);
        try testing.expectEqual(@as(?anyerror, error.InvalidPluginStatus), host.last_error);
        try testing.expectEqual(@as(?usize, 0), host.last_error_op);
        try expectValues(&host, .client_request, "X-After", &.{});
        try expectClean(&host);
    }
}

test "a remap done by a plugin is still reported when a later op fails" {
    var host = MockHost.init(testing.allocator);
    defer host.deinit();
    host.plugin_results = &.{.{ .status = ret(.did_remap) }};
    try host.addField(.client_request, "X-Big", "0123456789");

    const strings = [_][]const u8{ "X-Copy", "X-Big" };
    const parts = [_]Part{.{ .header = .{ .target = .client_request, .name = 1 } }};
    const ops = [_]Op{
        .{ .call_plugin = 0 },
        .{ .set_header = .{ .target = .client_request, .name = 0, .value = .{ .start = 0, .len = 1 } } },
    };
    var scratch: [4]u8 = undefined;
    const result = try runValidated(&host, .{ .hook = .remap, .ops = &ops, .strings = &strings, .parts = &parts, .plugin_count = 1, .on_error = .fail_closed }, &scratch);

    try testing.expectEqual(interp.Outcome.failed_closed, result.outcome);
    try testing.expectEqual(interp.RemapStatus.did_remap_stop, result.remap_status);
    try testing.expectEqual(@as(?usize, 1), host.last_error_op);
    try expectClean(&host);
}

const status_strings = [_][]const u8{ "X-Status-Rewritten", "yes", "text/plain" };
const status_parts = [_]Part{.{ .literal = 1 }};
const status_ops = [_]Op{
    .{ .status_in = .{ .lo = 400, .hi = 499 } },
    .{ .jump_if_false = 5 },
    .{ .set_status = 410 },
    .{ .set_header = .{ .target = .client_response, .name = 0, .value = .{ .start = 0, .len = 1 } } },
    .{ .set_body = .{ .body = .{ .start = 0, .len = 1 }, .content_type = 2 } },
};

test "a failure at every host call on a response hook releases all handles" {
    var scratch: [16]u8 = undefined;
    for ([_]plan.ErrorPolicy{ .fail_open, .fail_closed }) |policy| {
        const p: Plan = .{ .hook = .send_response, .ops = &status_ops, .strings = &status_strings, .parts = &status_parts, .on_error = policy };
        var i: usize = 0;
        while (true) : (i += 1) {
            var host = MockHost.init(testing.allocator);
            defer host.deinit();
            host.messages[@backingInt(plan.Target.client_response)].status = 404;
            host.fail_at = i;
            const result = try runValidated(&host, p, &scratch);
            try expectClean(&host);
            if (host.calls <= i) {
                // No call was failed: the run is complete and the sweep is done.
                try testing.expectEqual(interp.Outcome.completed, result.outcome);
                try testing.expectEqual(cast(u16, 410), host.messages[@backingInt(plan.Target.client_response)].status);
                try testing.expectEqualStrings("yes", host.body.items);
                try testing.expect(5 <= i);
                break;
            }
            try testing.expectEqual(cast(usize, 1), host.errors_recorded);
            try testing.expectEqual(policy == .fail_closed, host.failed_transaction);
        }
    }
}

test "a failure at every host call while editing Set-Cookie fields releases all handles" {
    var scratch: [16]u8 = undefined;
    const ops = [_]Op{
        .{ .set_cookie_attribute = .{ .target = .client_response, .attr = .same_site, .on = true, .cookie = null, .value = .{ .start = 0, .len = 1 } } },
        .{ .set_cookie_attribute = .{ .target = .client_response, .attr = .secure, .on = false, .cookie = 1, .value = .{ .start = 0, .len = 0 } } },
    };
    const strings = [_][]const u8{ "Lax", "sid" };
    const parts = [_]plan.Part{.{ .literal = 0 }};
    for ([_]plan.ErrorPolicy{ .fail_open, .fail_closed }) |policy| {
        const p: Plan = .{ .hook = .send_response, .ops = &ops, .strings = &strings, .parts = &parts, .on_error = policy };
        var i: usize = 0;
        while (true) : (i += 1) {
            var host = MockHost.init(testing.allocator);
            defer host.deinit();
            try host.addField(.client_response, "Set-Cookie", "sid=1; Secure");
            try host.addField(.client_response, "Set-Cookie", "lang=en");
            host.fail_at = i;
            const result = try runValidated(&host, p, &scratch);
            try expectClean(&host);
            if (host.calls <= i) {
                // No call was failed: the run is complete and the sweep is done.
                try testing.expectEqual(interp.Outcome.completed, result.outcome);
                var buf: [4][]const u8 = undefined;
                const got = host.values(.client_response, "Set-Cookie", &buf);
                try testing.expectEqualStrings("sid=1; SameSite=Lax", got[0]);
                try testing.expectEqualStrings("lang=en; SameSite=Lax", got[1]);
                break;
            }
            try testing.expectEqual(cast(usize, 1), host.errors_recorded);
            try testing.expectEqual(policy == .fail_closed, host.failed_transaction);
        }
    }
}

extern "c" fn inet_ntop(af: c_int, src: *const anyopaque, dst: [*]u8, size: u32) ?[*:0]const u8;

test "prefixText writes the address as inet_ntop does" {
    // Each address whole (a prefix that keeps every bit), so the text is
    // only the formatter's, compared with libc's.
    const cases = [_][16]u8{
        @splat(0),
        .{ 0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1 },
        .{ 0x20, 0x01, 0x0d, 0xb8, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0 },
        .{ 0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 1, 0, 0, 0, 0, 0, 1, 0, 1 },
        // One zero group, which stays "0".
        .{ 0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 1, 0, 1, 0, 1, 0, 1, 0, 1 },
        // Two equal runs: the first is "::".
        .{ 0x20, 0x01, 0, 0, 0, 0, 0, 1, 0, 1, 0, 0, 0, 0, 0, 1 },
        // IPv4-compatible and IPv4-mapped tails, written dotted.
        .{ 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 192, 0, 2, 1 },
        .{ 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 192, 0, 2, 1 },
        .{ 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1 },
        .{ 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0 },
        .{ 0, 0x64, 0xff, 0x9b, 0, 0, 0, 0, 0, 0, 0, 0, 192, 0, 2, 1 },
        .{ 0, 0x64, 0xff, 0x9b, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0 },
        .{ 0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0xab, 0xcd, 0, 0, 0, 0, 0xef, 0x01 },
        .{ 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff },
        .{ 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0 },
    };
    for (cases) |bytes| {
        var want_buf: [46]u8 = undefined;
        const want = std.mem.sliceTo(inet_ntop(cast(c_int, std.posix.AF.INET6), &bytes, &want_buf, want_buf.len).?, 0);
        var buf: [interp.max_addr_text]u8 = undefined;
        const got = interp.prefixText(.{ .v4 = false, .bytes = bytes, .text = "" }, .{ .addr = .client, .v4 = 32, .v6 = 128 }, &buf);
        errdefer std.debug.print("want {s}\n", .{want});
        try testing.expectEqualStrings(want, got);
    }
}

test "prefixText keeps the prefix's bits and zeroes the rest" {
    const Case = struct { description: []const u8, v4: bool, bytes: [16]u8, v4_bits: u8, v6_bits: u8, text: []const u8 };
    const v4: [16]u8 = .{ 192, 168, 213, 77 } ++ @as([12]u8, @splat(0));
    const v6: [16]u8 = .{ 0x20, 0x01, 0x0d, 0xb8, 0xab, 0xcd, 0xef, 0x12, 0, 0, 0, 0, 0, 0, 0, 1 };
    for ([_]Case{
        .{ .description = "header_rewrite's default, IPv4", .v4 = true, .bytes = v4, .v4_bits = 24, .v6_bits = 48, .text = "192.168.213.0" },
        .{ .description = "a prefix inside a byte", .v4 = true, .bytes = v4, .v4_bits = 18, .v6_bits = 48, .text = "192.168.192.0" },
        .{ .description = "all of IPv4", .v4 = true, .bytes = v4, .v4_bits = 32, .v6_bits = 0, .text = "192.168.213.77" },
        .{ .description = "none of IPv4", .v4 = true, .bytes = v4, .v4_bits = 0, .v6_bits = 128, .text = "0.0.0.0" },
        .{ .description = "header_rewrite's default, IPv6", .v4 = false, .bytes = v6, .v4_bits = 24, .v6_bits = 48, .text = "2001:db8:abcd::" },
        .{ .description = "an IPv6 prefix inside a group", .v4 = false, .bytes = v6, .v4_bits = 24, .v6_bits = 42, .text = "2001:db8:abc0::" },
        .{ .description = "all of IPv6", .v4 = false, .bytes = v6, .v4_bits = 0, .v6_bits = 128, .text = "2001:db8:abcd:ef12::1" },
        .{ .description = "none of IPv6", .v4 = false, .bytes = v6, .v4_bits = 32, .v6_bits = 0, .text = "::" },
        .{ .description = "a prefix of one bit", .v4 = false, .bytes = v6, .v4_bits = 32, .v6_bits = 1, .text = "::" },
        .{ .description = "a prefix of three bits", .v4 = false, .bytes = v6, .v4_bits = 32, .v6_bits = 3, .text = "2000::" },
    }) |c| {
        errdefer std.debug.print("case: {s}\n", .{c.description});
        var buf: [interp.max_addr_text]u8 = undefined;
        try testing.expectEqualStrings(c.text, interp.prefixText(.{ .v4 = c.v4, .bytes = c.bytes, .text = "" }, .{ .addr = .client, .v4 = c.v4_bits, .v6 = c.v6_bits }, &buf));
    }
}
