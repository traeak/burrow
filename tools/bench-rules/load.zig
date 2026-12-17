//! Times loading burrow rules: a rules file alone, as `File.load` does it
//! on a reload, and a whole config generation (`Live.loadFrom`) whose 500
//! remap rules each name their own rules file, or all one file. The files
//! are the ones zig_dsl's load benchmark uses, so the two can be set side
//! by side.
//!
//! zig build bench-load -Doptimize=ReleaseFast && taskset -c 2 zig-out/bin/bench-load
//!
//! Writes its rules files under `bench-load.tmp` in the working directory.

const std = @import("std");
const burrow = @import("burrow");
const rules_host = burrow.rules_host;
const Live = burrow.live.Live;

/// Remap rules in the config generation, as zig_dsl's 500 instances.
const rule_count = 500;
const tmp_dir = "bench-load.tmp";

/// zig_dsl's load example: the doc example's remap rules without their
/// plugin calls.
const example_rules =
    \\const burrow = @import("burrow");
    \\
    \\pub fn remap(req: burrow.ClientRequest) void {
    \\    if (req.path().startsWith("static/") or req.path().endsWith(".css")) {
    \\        req.setHeader("X-Route", "static");
    \\    } else if (req.method().eql("POST") and req.header("Content-Type").startsWithNoCase("application/json")) {
    \\        req.setHeader("X-Route", "api");
    \\        req.rmHeader("Cookie");
    \\    } else {
    \\        req.setHeader("X-Route", "web");
    \\    }
    \\    req.addHeader("X-Request-Info", .{ "m=", req.method(), ";p=", req.path() });
    \\    if (req.header("X-Debug").exists()) {
    \\        req.setHeader("X-Dbg", "1");
    \\    }
    \\}
    \\
;

/// An if/else-if table of n branches on X-Tenant, each setting X-Backend.
fn routingRules(a: std.mem.Allocator, n: usize) ![]const u8 {
    var out: std.Io.Writer.Allocating = .init(a);
    const w = &out.writer;
    try w.writeAll("const burrow = @import(\"burrow\");\npub fn remap(req: burrow.ClientRequest) void {\n");
    for (0..n) |i| {
        try w.print("    {s}if (req.header(\"X-Tenant\").eql(\"tenant-{d}\")) {{ req.setHeader(\"X-Backend\", \"pool-{d}\"); }}\n", .{ if (i == 0) "" else "else ", i, i });
    }
    try w.writeAll("}\n");
    return out.written();
}

/// n independent ifs, each testing its own header and setting another.
fn flatRules(a: std.mem.Allocator, n: usize) ![]const u8 {
    var out: std.Io.Writer.Allocating = .init(a);
    const w = &out.writer;
    try w.writeAll("const burrow = @import(\"burrow\");\npub fn remap(req: burrow.ClientRequest) void {\n");
    for (0..n) |i| {
        try w.print("    if (req.header(\"X-Flag-{d}\").eql(\"on\")) {{ req.setHeader(\"X-Out-{d}\", \"v{d}\"); }}\n", .{ i, i, i });
    }
    try w.writeAll("}\n");
    return out.written();
}

fn now() u64 {
    var ts: std.c.timespec = undefined;
    _ = std.c.clock_gettime(.MONOTONIC, &ts);
    return @as(u64, @intCast(ts.sec)) * std.time.ns_per_s + @as(u64, @intCast(ts.nsec));
}

const Case = struct {
    name: []const u8,
    source: []const u8,
    /// The rules in the file, for the cost per rule.
    rule_count: usize,
};

/// Best of `runs` microseconds to load `case` as a rules file, as a
/// reload does once per file.
fn timeFile(gpa: std.mem.Allocator, io: std.Io, case: Case, runs: usize) !f64 {
    var registry: burrow.stats.RuleCounters = .init(gpa);
    defer registry.deinit();
    var best: u64 = std.math.maxInt(u64);
    for (0..runs) |_| {
        var diag: rules_host.Diagnostic = .{};
        const start = now();
        const f = rules_host.File.load(gpa, "bench.zig", case.source, io, &registry, &diag) catch |err| {
            std.debug.print("{s}: {s} at {d}:{d}: {s}\n", .{ case.name, @errorName(err), diag.line, diag.column, diag.message() });
            return err;
        };
        best = @min(best, now() - start);
        f.destroy(gpa);
    }
    return @as(f64, @floatFromInt(best)) / std.time.ns_per_us;
}

/// remap.zon for `rule_count` rules: none naming a rules file when
/// `files` is null, each its own copy when `shared` is false, else all
/// the first copy.
fn remapZon(a: std.mem.Allocator, files: ?[]const u8, shared: bool) ![]const u8 {
    var out: std.Io.Writer.Allocating = .init(a);
    const w = &out.writer;
    try w.writeAll(".{\n    .retry_num = 0, .timeout_ms = 1000, .retry_codes = .{}, .parent_selection = .round_robin,\n    .rules = .{\n");
    for (0..rule_count) |i| {
        try w.print("        .{{ .name = \"r{d}\", .from = \"http://h{d}.bench/\", .to = .{{.{{ .url = \"http://127.0.0.1:1/\" }}}}", .{ i, i });
        if (files) |name| try w.print(", .rules_file = \"" ++ tmp_dir ++ "/{s}-{d}.zig\"", .{ name, if (shared) 0 else i });
        try w.writeAll(" },\n");
    }
    try w.writeAll("    },\n}\n");
    return out.written();
}

/// Best of `runs` milliseconds to load a config generation from
/// `remap_zon`, reading its rules files from disk.
fn timeLive(gpa: std.mem.Allocator, io: std.Io, remap_zon: []const u8, runs: usize) !f64 {
    var counters: burrow.stats.Counters = .init(gpa, io);
    defer counters.deinit();
    var best: u64 = std.math.maxInt(u64);
    for (0..runs) |_| {
        var diag: Live.Diagnostic = .{};
        const start = now();
        const l = Live.loadFrom(gpa, io, .{
            .cfg_path = "burrow.zon",
            .cfg_bytes = ".{ .remap_rules_file = \"remap.zon\" }",
            .remap_bytes = remap_zon,
        }, &.{""}, &counters, &diag) catch |err| {
            std.debug.print("config: {s}: {s}\n", .{ @errorName(err), diag.message });
            return err;
        };
        best = @min(best, now() - start);
        l.release();
    }
    return @as(f64, @floatFromInt(best)) / std.time.ns_per_ms;
}

pub fn main(init: std.process.Init) !void {
    const gpa = init.gpa;
    const io = init.io;
    var arena_state: std.heap.ArenaAllocator = .init(std.heap.page_allocator);
    defer arena_state.deinit();
    const a = arena_state.allocator();

    const cases = [_]Case{
        .{ .name = "example", .source = example_rules, .rule_count = 3 },
        .{ .name = "route40", .source = try routingRules(a, 40), .rule_count = 40 },
        .{ .name = "flat400", .source = try flatRules(a, 400), .rule_count = 400 },
    };

    // About a second of untimed loads first: timed from an idle CPU, the
    // first case ran about 40% slow, at the clock speed idle left it in.
    const warm_start = now();
    while (now() - warm_start < std.time.ns_per_s) _ = try timeFile(gpa, io, cases[2], 1);

    for (cases) |case| {
        const us = try timeFile(gpa, io, case, 200);
        std.debug.print("file {s:<8} {d:>6} bytes  best of 200  {d:>8.1} us  {d:.2} us/rule\n", .{ case.name, case.source.len, us, us / @as(f64, @floatFromInt(case.rule_count)) });
    }

    const cwd = std.Io.Dir.cwd();
    try cwd.createDirPath(io, tmp_dir);
    for (cases) |case| {
        for (0..rule_count) |i| {
            const path = try std.fmt.allocPrint(a, tmp_dir ++ "/{s}-{d}.zig", .{ case.name, i });
            try cwd.writeFile(io, .{ .sub_path = path, .data = case.source });
        }
    }
    const runs = 7;
    const base = try timeLive(gpa, io, try remapZon(a, null, false), runs);
    std.debug.print("config {d} rules, no rules files  best of {d}  {d:>8.2} ms\n", .{ rule_count, runs, base });
    for (cases) |case| {
        const own = try timeLive(gpa, io, try remapZon(a, case.name, false), runs);
        const one = try timeLive(gpa, io, try remapZon(a, case.name, true), runs);
        std.debug.print("config {s:<8} own file each {d:>8.2} ms  {d:>7.1} us/file   one file {d:>8.2} ms\n", .{
            case.name, own, (own - base) * 1000 / rule_count, one,
        });
    }
}
