//! Times burrow's rules on its own rules host, with and without the read
//! cache, so whether the cache pays for itself can be measured apart from
//! serving. The two runs share one binary and one loaded plan: "without"
//! empties the plan's cache flags, which turns every read into a host call.
//!
//! zig build bench-reads && taskset -c 2 zig-out/bin/bench-reads

const std = @import("std");
const cast = @import("cast").cast;
const burrow = @import("burrow");
const rules = @import("rules");
const rules_host = burrow.rules_host;
const Msg = rules_host.Msg;
const Host = rules_host.Host;
const Target = rules_host.Target;
const Hook = rules_host.Hook;

const iterations = 200_000;
const timings = 7;

/// A request's fields: the ones every request carries, filler up to
/// `count`, then the ones the rules test, so each lookup scans the list.
fn requestFields(a: std.mem.Allocator, count: usize, tested: []const burrow.http.Field) ![]const burrow.http.Field {
    var fields: std.ArrayList(burrow.http.Field) = .empty;
    try fields.appendSlice(a, &.{
        .{ .name = "Host", .value = "heavy.bench" },
        .{ .name = "User-Agent", .value = "h2load nghttp2/1.70.0" },
        .{ .name = "Accept", .value = "*/*" },
    });
    var i: usize = 0;
    while (fields.items.len + tested.len < count) : (i += 1) {
        try fields.append(a, .{ .name = try std.fmt.allocPrint(a, "X-Filler-{d}", .{i}), .value = "some value" });
    }
    try fields.appendSlice(a, tested);
    return fields.items;
}

/// An if/else-if table of n branches on X-Tenant, each setting X-Backend.
fn routingRules(a: std.mem.Allocator, n: usize) ![]const u8 {
    var out: std.Io.Writer.Allocating = .init(a);
    const w = &out.writer;
    try w.writeAll("const burrow = @import(\"burrow\");\n\npub fn remap(req: burrow.ClientRequest) void {\n");
    for (0..n) |i| {
        try w.print("    {s}if (req.header(\"X-Tenant\").eql(\"tenant-{d}\")) {{\n        req.setHeader(\"X-Backend\", \"pool-{d}\");\n    }}", .{ if (i == 0) "" else " else ", i, i });
    }
    try w.writeAll("\n}\n");
    return out.written();
}

fn now() u64 {
    var ts: std.c.timespec = undefined;
    _ = std.c.clock_gettime(.MONOTONIC, &ts);
    return cast(u64, ts.sec) * std.time.ns_per_s + cast(u64, ts.nsec);
}

const Case = struct {
    name: []const u8,
    source: []const u8,
    fields: []const burrow.http.Field,
    /// The hooks a hit runs, in order.
    hooks: []const Hook,
};

/// Best-of-`timings` nanoseconds per request: a fresh copy of the request,
/// then each hook, or only the copy when `file` is null.
fn timeCase(gpa: std.mem.Allocator, case: Case, file: ?*rules_host.File) !f64 {
    var arena_state: std.heap.ArenaAllocator = .init(gpa);
    defer arena_state.deinit();
    var best: u64 = std.math.maxInt(u64);
    for (0..timings) |_| {
        const start = now();
        for (0..iterations) |_| {
            _ = arena_state.reset(.retain_capacity);
            const arena = arena_state.allocator();
            var req = try Msg.init(arena, case.fields, 0);
            var resp = try Msg.init(arena, &.{.{ .name = "Content-Type", .value = "video/mp2t" }}, 200);
            var url = rules_host.ClientUrl.parse("http://heavy.bench/r3/clip.ts").?;
            var host: Host = .{ .arena = arena, .now_s = 0, .url = &url };
            host.msgs[@backingInt(Target.client_request)] = &req;
            host.msgs[@backingInt(Target.client_response)] = &resp;
            if (file) |f| {
                for (case.hooks) |hook| {
                    if (rules_host.run(.{ .steps = &.{.{ .file = f }} }, hook, &host) != .done) return error.RulesFailed;
                }
            }
            std.mem.doNotOptimizeAway(&host);
        }
        best = @min(best, now() - start);
    }
    return cast(f64, best) / iterations;
}

/// The request's and the response's fields after one run of `case`, as
/// text, to compare the two modes.
fn outcome(a: std.mem.Allocator, case: Case, f: *rules_host.File) ![]const u8 {
    var req = try Msg.init(a, case.fields, 0);
    var resp = try Msg.init(a, &.{.{ .name = "Content-Type", .value = "video/mp2t" }}, 200);
    var url = rules_host.ClientUrl.parse("http://heavy.bench/r3/clip.ts").?;
    var host: Host = .{ .arena = a, .now_s = 0, .url = &url };
    host.msgs[@backingInt(Target.client_request)] = &req;
    host.msgs[@backingInt(Target.client_response)] = &resp;
    for (case.hooks) |hook| {
        if (rules_host.run(.{ .steps = &.{.{ .file = f }} }, hook, &host) != .done) return error.RulesFailed;
    }
    var out: std.Io.Writer.Allocating = .init(a);
    for ([_]*Msg{ &req, &resp }) |m| {
        for (try m.fields(a)) |field| try out.writer.print("{s}: {s}\n", .{ field.name, field.value });
        try out.writer.writeAll("--\n");
    }
    return out.written();
}

/// Times `case` with the read cache and without it, net of copying the
/// request, and checks both leave the same request and response.
fn bench(gpa: std.mem.Allocator, io: std.Io, case: Case) !void {
    var registry: burrow.stats.RuleCounters = .init(gpa);
    defer registry.deinit();
    var diag: rules_host.Diagnostic = .{};
    const f = rules_host.File.load(gpa, case.name, case.source, io, &registry, &diag) catch |err| {
        std.debug.print("{s}: {d}:{d}: {s}\n", .{ case.name, diag.line, diag.column, diag.message() });
        return err;
    };
    defer f.destroy(gpa);

    var flags: [f.rules.plans.len][]const rules.plan.CacheFlags = undefined;
    var cached_hooks: usize = 0;
    for (&f.rules.plans, &flags) |*p, *saved| {
        saved.* = if (p.*) |pl| pl.cache_flags else &.{};
        if (saved.len != 0) cached_hooks += 1;
    }

    var check_arena: std.heap.ArenaAllocator = .init(gpa);
    defer check_arena.deinit();
    const by_cache = try outcome(check_arena.allocator(), case, f);

    const floor = try timeCase(gpa, case, null);
    const with = try timeCase(gpa, case, f);
    for (&f.rules.plans) |*p| {
        if (p.*) |*pl| pl.cache_flags = &.{};
    }
    if (!std.mem.eql(u8, by_cache, try outcome(check_arena.allocator(), case, f))) {
        std.debug.print("{s}: the rules leave different headers with the read cache and without\n", .{case.name});
        return error.NotTheSame;
    }
    const without = try timeCase(gpa, case, f);
    for (&f.rules.plans, flags) |*p, saved| {
        if (p.*) |*pl| pl.cache_flags = saved;
    }

    std.debug.print("{s:<34} {d:>2} fields  hooks cached {d}  with {d:>7.1} ns  without {d:>7.1} ns  saved {d:>6.1} ns  (copy {d:.1} ns)\n", .{
        case.name, case.fields.len, cached_hooks, with - floor, without - floor, without - with, floor,
    });
}

pub fn main(init: std.process.Init) !void {
    const gpa = std.heap.page_allocator;
    var arena_state: std.heap.ArenaAllocator = .init(gpa);
    defer arena_state.deinit();
    const a = arena_state.allocator();

    const heavy_source = @embedFile("heavy.zig");
    var heavy_tested: [8]burrow.http.Field = undefined;
    for (&heavy_tested, 0..) |*field, i| {
        field.* = .{ .name = try std.fmt.allocPrint(a, "X-H{d}", .{i}), .value = try std.fmt.allocPrint(a, "v{d}", .{i}) };
    }
    const tenant: []const burrow.http.Field = &.{.{ .name = "X-Tenant", .value = "tenant-39" }};
    const route40 = try routingRules(a, 40);
    const hit: []const Hook = &.{ .remap, .send_response };

    const cases = [_]Case{
        .{ .name = "route40, last branch", .source = route40, .fields = try requestFields(a, 4, tenant), .hooks = hit },
        .{ .name = "route40, last branch", .source = route40, .fields = try requestFields(a, 12, tenant), .hooks = hit },
        .{ .name = "route40, last branch", .source = route40, .fields = try requestFields(a, 30, tenant), .hooks = hit },
        .{ .name = "heavy-1k's rules, its request", .source = heavy_source, .fields = try requestFields(a, 11, &heavy_tested), .hooks = hit },
        .{ .name = "heavy-1k's rules", .source = heavy_source, .fields = try requestFields(a, 30, &heavy_tested), .hooks = hit },
    };
    for (cases) |case| try bench(gpa, init.io, case);
}
