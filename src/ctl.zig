//! `burrow -ctl`: commands for the burrow running on this machine, through
//! its management port (management.zig, docs/management.md). They need
//! nothing of the server that curl could not ask of it; they save writing
//! the request, and say what the answer means.
//!
//! What a command found or did goes to stdout, and its failure to stderr,
//! with exit status 1.

const std = @import("std");
const Io = std.Io;
const cast = @import("cast").cast;
const cli = @import("cli.zig");
const config = @import("config.zig");
const parent = @import("parent.zig");
const stats = @import("stats.zig");
const http = @import("http.zig");
const Look = @import("handler.zig").Look;
const Purge = @import("handler.zig").Purge;
const watchdog = @import("watchdog.zig");
const fatal = cli.fatal;

pub const usage =
    \\       burrow -ctl [-cfg FILE | -port PORT] [-json] COMMAND
    \\           status [-every SECONDS] | parents | stats | reload |
    \\           leave [on | off] | blocks [-limit N] | unblock (ADDRESS | -all) |
    \\           lookup [-H 'NAME: VALUE']... URL
    \\           purge [-H 'NAME: VALUE']... URL
    \\
;

pub const Command = enum { status, parents, stats, reload, leave, blocks, unblock, lookup, purge };

/// The arguments after `-ctl`.
pub const Args = struct {
    command: Command,
    cfg: ?[]const u8 = null,
    port: ?u16 = null,
    json: bool = false,
    /// `status`: again after so many seconds, as rates.
    every: ?u32 = null,
    /// `blocks`: as many at most.
    limit: ?u32 = null,
    /// `unblock`.
    all: bool = false,
    /// `leave`'s on or off, `unblock`'s address, `lookup`'s and `purge`'s URL.
    operand: ?[]const u8 = null,
    /// `lookup` and `purge`: the request's fields, the first `n_headers`.
    headers: [max_headers][]const u8 = undefined,
    n_headers: usize = 0,

    const max_headers = 16;

    /// Options may stand before the command or after it.
    pub fn parse(args: []const []const u8, why: *[]const u8) error{Usage}!Args {
        var command: ?Command = null;
        var a: Args = .{ .command = undefined };
        var i: usize = 0;
        while (i < args.len) : (i += 1) {
            const s = args[i];
            if (std.mem.eql(u8, s, "-json")) {
                a.json = true;
            } else if (std.mem.eql(u8, s, "-all")) {
                a.all = true;
            } else if (std.mem.eql(u8, s, "-cfg")) {
                i += 1;
                if (i == args.len) return refuse(why, "-cfg needs a file");
                a.cfg = args[i];
            } else if (std.mem.eql(u8, s, "-port")) {
                i += 1;
                a.port = number(u16, args, i) orelse return refuse(why, "-port needs a port, 1 to 65535");
            } else if (std.mem.eql(u8, s, "-every")) {
                i += 1;
                a.every = number(u32, args, i) orelse return refuse(why, "-every needs a number of seconds, 1 or more");
            } else if (std.mem.eql(u8, s, "-limit")) {
                i += 1;
                a.limit = number(u32, args, i) orelse return refuse(why, "-limit needs a number, 1 or more");
            } else if (std.mem.eql(u8, s, "-H")) {
                i += 1;
                if (i == args.len or std.mem.indexOfScalar(u8, args[i], ':') == null) return refuse(why, "-H needs a header, 'NAME: VALUE'");
                if (a.n_headers == max_headers) return refuse(why, "too many headers");
                a.headers[a.n_headers] = args[i];
                a.n_headers += 1;
            } else if (std.mem.startsWith(u8, s, "-")) {
                return refuse(why, "an option it does not know");
            } else if (command == null) {
                command = std.meta.stringToEnum(Command, s) orelse return refuse(why, "a command it does not know");
            } else if (a.operand == null) {
                a.operand = s;
            } else return refuse(why, "too many arguments");
        }
        a.command = command orelse return refuse(why, "a command is needed");
        if (a.cfg != null and a.port != null) return refuse(why, "-cfg and -port: give one");
        if (a.every != null and a.command != .status) return refuse(why, "-every is for status");
        if (a.every != null and a.json) return refuse(why, "-every and -json: give one (for a script, read stats twice)");
        if (a.limit != null and a.command != .blocks) return refuse(why, "-limit is for blocks");
        if (a.all and a.command != .unblock) return refuse(why, "-all is for unblock");
        if (a.n_headers != 0 and a.command != .lookup and a.command != .purge) return refuse(why, "-H is for lookup and purge");
        switch (a.command) {
            .lookup, .purge => if (a.operand == null) return refuse(why, "lookup and purge take a URL"),
            .leave => if (a.operand) |o| if (!std.mem.eql(u8, o, "on") and !std.mem.eql(u8, o, "off"))
                return refuse(why, "leave takes on or off, or nothing to say which it is"),
            .unblock => if ((a.operand != null) == a.all) return refuse(why, "unblock takes an address, or -all"),
            else => if (a.operand != null) return refuse(why, "too many arguments"),
        }
        return a;
    }

    fn refuse(why: *[]const u8, reason: []const u8) error{Usage} {
        why.* = reason;
        return error.Usage;
    }

    fn number(T: type, args: []const []const u8, i: usize) ?T {
        if (i == args.len) return null;
        const n = std.fmt.parseInt(T, args[i], 10) catch return null;
        return if (n == 0) null else n;
    }
};

pub fn run(gpa: std.mem.Allocator, arena: std.mem.Allocator, io: Io, args: []const []const u8) !void {
    var why: []const u8 = "";
    const a = Args.parse(args, &why) catch fatal("-ctl: {s}\n\nusage:\n{s}", .{ why, usage });
    var client: std.http.Client = .{ .allocator = gpa, .io = io };
    defer client.deinit();
    var pool: parent.Pool = .{ .client = &client, .gpa = gpa };
    defer pool.deinit();
    const port: Port = .{ .pool = &pool, .number = portOf(arena, io, a) };

    var out: Io.Writer.Allocating = .init(arena);
    const w = &out.writer;
    switch (a.command) {
        .status => {
            if (a.every) |s| return watch(gpa, io, port, s);
            const s = try Status.read(arena, port);
            if (a.json) try writeJson(w, s) else try s.write(w, port.number);
        },
        .parents => {
            const body = try port.must(arena, "GET", "/stats", null);
            if (a.json) {
                const v = try parse(std.json.Value, arena, body, port);
                try writeJson(w, if (v == .object) v.object.get("parents") else null);
            } else try writeParents(arena, w, (try parse(Stats, arena, body, port)).parents);
        },
        .stats => try w.writeAll(try port.must(arena, "GET", "/stats", null)),
        .reload => {
            const body = try port.must(arena, "POST", "/reload", null);
            if (a.json) try w.writeAll(body) else try writeOutcome(w, try parse(Outcome, arena, body, port));
        },
        .leave => try leave(arena, w, port, a),
        .blocks => {
            const path = if (a.limit) |n| try std.fmt.allocPrint(arena, "/shield/blocks?limit={d}", .{n}) else "/shield/blocks";
            const body = try port.must(arena, "GET", path, null);
            if (a.json) try w.writeAll(body) else try writeBlocks(arena, w, try parse(Blocks, arena, body, port));
        },
        .unblock => {
            const path = if (a.operand) |x| try std.mem.concat(arena, u8, &.{ "/shield/blocks/", try escaped(arena, x) }) else "/shield/blocks";
            const body = try port.must(arena, "DELETE", path, null);
            if (a.json) try w.writeAll(body) else {
                const n = (try parse(struct { unblocked: u64 }, arena, body, port)).unblocked;
                if (a.operand) |x|
                    try w.print("{s} {s}\n", .{ x, if (n == 0) "was not blocked; what was counted of it is forgotten" else "unblocked" })
                else
                    try w.print("{d} unblocked\n", .{n});
            }
        },
        .lookup, .purge => {
            var path: Io.Writer.Allocating = .init(arena);
            try path.writer.print("/cache?url={s}", .{try escaped(arena, a.operand.?)});
            for (a.headers[0..a.n_headers]) |f| try path.writer.print("&header={s}", .{try escaped(arena, f)});
            const body = try port.must(arena, if (a.command == .purge) "DELETE" else "GET", path.written(), null);
            if (a.json) try w.writeAll(body) else if (a.command == .purge)
                try writePurged(w, try parse(Purge.Done, arena, body, port))
            else
                try writeFound(w, try parse(Found, arena, body, port));
        },
    }
    cli.output(io, if (a.json or a.command == .stats) out.written() else try printable(arena, out.written()));
}

/// `text` with the control characters in it, but for line ends, written
/// out (\x1b): what a header or a URL says must not steer the terminal.
fn printable(arena: std.mem.Allocator, text: []const u8) ![]const u8 {
    var out: Io.Writer.Allocating = .init(arena);
    var i: usize = 0;
    while (i < text.len) {
        const n = std.unicode.utf8ByteSequenceLength(text[i]) catch 1;
        var c = text[i..@min(i + n, text.len)];
        // A byte that begins no character may have a control after it.
        if (!std.unicode.utf8ValidateSlice(c)) c = c[0..1];
        i += c.len;
        // Also the C1 controls, C2 80 to C2 9F in UTF-8.
        const control = if (c.len == 1) (c[0] < 0x20 and c[0] != '\n') or 0x7f <= c[0] else c[0] == 0xc2 and c[1] < 0xa0;
        if (control) {
            for (c) |b| try out.writer.print("\\x{x:0>2}", .{b});
        } else try out.writer.writeAll(c);
    }
    return out.written();
}

/// The port asked: `-port`'s, that of `-cfg`'s file, or the default.
fn portOf(arena: std.mem.Allocator, io: Io, a: Args) u16 {
    if (a.port) |p| return p;
    const path = a.cfg orelse return (config.Config{}).management_port;
    var diag: config.Diagnostic = .{};
    const cfg = config.load(arena, io, path, &diag) catch |err| switch (err) {
        error.InvalidConfig => fatal("config '{s}': {s}", .{ path, diag.message }),
        else => fatal("config '{s}': {s}", .{ path, @errorName(err) }),
    };
    if (cfg.management_port == 0) fatal("config '{s}' has no management port (management_port = 0)", .{path});
    return cfg.management_port;
}

/// The management port of a burrow here.
const Port = struct {
    pool: *parent.Pool,
    number: u16,

    /// A reload reads certificates and compiles rules files; the rest
    /// answers at once.
    const timeout_ms = 60_000;

    /// The answer, whatever its status.
    fn ask(p: Port, arena: std.mem.Allocator, method: []const u8, path: []const u8, body: ?[]const u8) parent.Error!parent.Response {
        const uri = try std.fmt.allocPrint(arena, "http://127.0.0.1:{d}{s}", .{ p.number, path });
        const fields: []const http.Field = if (body != null) &.{.{ .name = "Content-Type", .value = "application/merge-patch+json" }} else &.{};
        return parent.request(p.pool, arena, method, uri, fields, body, .{ .protocol = .http1, .connect_timeout_ms = 5000, .timeout_ms = timeout_ms });
    }

    /// The body of an answer that is a 200; any other ends the command.
    fn must(p: Port, arena: std.mem.Allocator, method: []const u8, path: []const u8, body: ?[]const u8) ![]const u8 {
        const r = p.ask(arena, method, path, body) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            error.ConnectFailed, error.ConnectTimeout => fatal("nothing answers on 127.0.0.1:{d}: is burrow running, and is that its management_port? (-cfg FILE reads it from burrow's config, -port names it)", .{p.number}),
            else => fatal("127.0.0.1:{d}: no answer ({s})", .{ p.number, @errorName(err) }),
        };
        if (r.status == 200) return r.body;
        fatal("{s}", .{(try refusal(arena, r.body)) orelse try std.fmt.allocPrint(arena, "127.0.0.1:{d} answers {d}, not as burrow's management port does", .{ p.number, r.status })});
    }
};

/// Why the port refused: null if it does not say, as burrow's would.
fn refusal(arena: std.mem.Allocator, body: []const u8) !?[]const u8 {
    const e = std.json.parseFromSliceLeaky(struct { @"error": []const u8 }, arena, body, .{ .ignore_unknown_fields = true }) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return null,
    };
    return e.@"error";
}

fn parse(T: type, arena: std.mem.Allocator, body: []const u8, port: Port) !T {
    return std.json.parseFromSliceLeaky(T, arena, body, .{ .ignore_unknown_fields = true }) catch |err| switch (err) {
        error.OutOfMemory => error.OutOfMemory,
        else => fatal("127.0.0.1:{d} does not answer as this burrow's management port does ({s})", .{ port.number, @errorName(err) }),
    };
}

fn writeJson(w: *Io.Writer, value: anytype) !void {
    try std.json.Stringify.value(value, .{ .whitespace = .indent_2 }, w);
    try w.writeByte('\n');
}

const Counts = std.json.ArrayHashMap(u64);

fn sum(c: Counts) u64 {
    var n: u64 = 0;
    for (c.map.values()) |v| n += v;
    return n;
}

fn count(c: Counts, name: []const u8) u64 {
    return c.map.get(name) orelse 0;
}

/// What the commands use of the stats report (docs/stats.md).
const Stats = struct {
    uptime_s: u64,
    requests: stats.ResultCounts,
    status: Counts,
    hit_ratio: ?f64,
    parent_errors: Counts,
    parents: []const Parent,
    access_log: struct { dropped: u64 },
    waiting: u64,
    shield: ?struct { blocked_now: u64 },
    caches: []const Cache,

    const Parent = struct {
        rule: []const u8,
        url: []const u8,
        proxy: ?[]const u8 = null,
        attempts: u64,
        responses_5xx: u64,
        down: bool,
        marked_down: u64,
        health_checks: u64 = 0,
        health_checks_failed: u64 = 0,
        errors: Counts,
    };

    const Cache = struct {
        name: []const u8,
        bytes: u64,
        objects: u64,
        disk: ?struct { objects: u64, dropped: u64, write_errors: u64, checkpoint_errors: u64, read_failures: u64 },
    };

    /// Parents marked down now, each once however many rules have it.
    fn down(s: Stats, arena: std.mem.Allocator) ![]const []const u8 {
        var urls: std.StringArrayHashMapUnmanaged(void) = .empty;
        for (s.parents) |p| if (p.down) try urls.put(arena, p.url, {});
        return urls.keys();
    }

    /// As `down`: all of them.
    fn known(s: Stats, arena: std.mem.Allocator) !u64 {
        var urls: std.StringArrayHashMapUnmanaged(void) = .empty;
        for (s.parents) |p| try urls.put(arena, p.url, {});
        return urls.count();
    }
};

/// What they use of the config in effect.
const Effective = struct { cache_size_bytes: u64, file_mem_bytes: u64, connection_close: bool };

/// How burrow is doing, on one screen.
const Status = struct {
    uptime_s: u64,
    requests: u64,
    /// Null before any request a cache could answer.
    hit_ratio: ?f64,
    waiting: u64,
    responses: Counts,
    parent_errors: u64,
    parents: u64,
    parents_down: []const []const u8,
    caches: []const Cache,
    access_log_dropped: u64,
    /// Null without an abuse shield.
    addresses_blocked: ?u64,
    /// `connection_close`: clients are told to leave.
    leaving: bool,

    const Cache = struct {
        /// "" for the default one.
        name: []const u8,
        bytes: u64,
        max_bytes: u64,
        objects: u64,
        /// Null without a disk tier, or while it opens.
        disk_objects: ?u64,
        /// Objects not written for a full queue.
        disk_dropped: u64,
        /// Failed writes, checkpoints among them.
        disk_errors: u64,
    };

    fn read(arena: std.mem.Allocator, port: Port) !Status {
        const s = try parse(Stats, arena, try port.must(arena, "GET", "/stats", null), port);
        const e = try parse(Effective, arena, try port.must(arena, "GET", "/config/effective", null), port);
        return of(arena, s, e);
    }

    fn of(arena: std.mem.Allocator, s: Stats, e: Effective) !Status {
        const caches = try arena.alloc(Cache, s.caches.len);
        for (s.caches, caches) |c, *o| o.* = .{
            .name = c.name,
            .bytes = c.bytes,
            .max_bytes = if (c.name.len == 0) e.cache_size_bytes else e.file_mem_bytes,
            .objects = c.objects,
            .disk_objects = if (c.disk) |d| d.objects else null,
            .disk_dropped = if (c.disk) |d| d.dropped else 0,
            .disk_errors = if (c.disk) |d| d.write_errors + d.checkpoint_errors else 0,
        };
        return .{
            .uptime_s = s.uptime_s,
            .requests = s.requests.total(),
            .hit_ratio = s.hit_ratio,
            .waiting = s.waiting,
            .responses = s.status,
            .parent_errors = sum(s.parent_errors),
            .parents = try s.known(arena),
            .parents_down = try s.down(arena),
            .caches = caches,
            .access_log_dropped = s.access_log.dropped,
            .addresses_blocked = if (s.shield) |x| x.blocked_now else null,
            .leaving = e.connection_close,
        };
    }

    fn write(s: Status, w: *Io.Writer, port: u16) !void {
        try w.print("burrow on 127.0.0.1:{d}, up ", .{port});
        try writeTime(w, s.uptime_s);
        try w.print("\nrequests   {d}, hit ratio ", .{s.requests});
        if (s.hit_ratio) |h| try w.print("{d:.1}%", .{100 * h}) else try w.writeAll("-");
        try w.print(", {d} waiting\nresponses ", .{s.waiting});
        for (s.responses.map.keys(), s.responses.map.values()) |k, v| if (v != 0) try w.print(" {s} {d}", .{ k, v });
        const all = sum(s.responses);
        if (all != 0) try w.print(" ({d:.2}% 5xx)", .{100 * cast(f64, count(s.responses, "5xx")) / cast(f64, all)});
        try w.print("\nparents    {d}, {d} down, {d} failed attempts\n", .{ s.parents, s.parents_down.len, s.parent_errors });
        for (s.parents_down) |u| try w.print("  down: {s}\n", .{u});
        for (s.caches) |c| {
            try w.print("cache      {s}: memory ", .{if (c.name.len == 0) "default" else c.name});
            try writeBytes(w, c.bytes);
            try w.writeAll(" of ");
            try writeBytes(w, c.max_bytes);
            try w.print(", {d} objects", .{c.objects});
            if (c.disk_objects) |n| try w.print("; disk {d} objects", .{n});
            if (c.disk_dropped != 0) try w.print(", {d} not written (queue full)", .{c.disk_dropped});
            if (c.disk_errors != 0) try w.print(", {d} WRITES FAILED", .{c.disk_errors});
            try w.writeByte('\n');
        }
        if (s.addresses_blocked) |n| try w.print("shield     {d} addresses blocked\n", .{n});
        if (s.access_log_dropped != 0) try w.print("access log {d} lines dropped\n", .{s.access_log_dropped});
        if (s.leaving) try w.writeAll("leaving    clients are told to leave (connection_close)\n");
    }
};

/// What passed between two reports, a second.
const Rates = struct {
    requests: f64,
    /// Null when no request was one a cache could answer.
    hit_ratio: ?f64,
    responses_5xx: f64,
    parent_errors: f64,

    /// Null when the second is another burrow's, counting from its start.
    fn between(a: Stats, b: Stats, seconds: f64) ?Rates {
        if (b.uptime_s < a.uptime_s) return null;
        const requests = b.requests.since(a.requests) orelse return null;
        return .{
            .requests = cast(f64, requests.total()) / seconds,
            .hit_ratio = requests.hitRatio(),
            .responses_5xx = per(count(a.status, "5xx"), count(b.status, "5xx"), seconds),
            .parent_errors = per(sum(a.parent_errors), sum(b.parent_errors), seconds),
        };
    }

    fn per(a: u64, b: u64, seconds: f64) f64 {
        return cast(f64, b -| a) / seconds;
    }

    const heading = "    req/s    hit%    5xx/s  parent errors/s  waiting  parents down\n";

    fn write(r: Rates, w: *Io.Writer, waiting: u64, parents_down: usize) !void {
        try w.print("{d:>9.1}", .{r.requests});
        if (r.hit_ratio) |h| try w.print("{d:>8.1}", .{100 * h}) else try w.writeAll("       -");
        try w.print("{d:>9.1}{d:>17.1}{d:>9}{d:>14}\n", .{ r.responses_5xx, r.parent_errors, waiting, parents_down });
    }
};

/// `status -every`: a line of rates each `seconds`, until it is stopped. A
/// burrow that stops answering, starts again, or has no connection to
/// spare on its port (503) is waited for.
fn watch(gpa: std.mem.Allocator, io: Io, port: Port, seconds: u32) !void {
    var arenas: [2]std.heap.ArenaAllocator = .{ .init(gpa), .init(gpa) };
    defer for (&arenas) |*x| x.deinit();
    var turn: usize = 0;
    var before = try parse(Stats, arenas[0].allocator(), try port.must(arenas[0].allocator(), "GET", "/stats", null), port);
    var at = watchdog.nowMs(io);
    var lines: usize = 0;
    var silent = false;
    while (true) {
        try io.sleep(.fromMilliseconds(cast(i64, seconds) * 1000), .awake);
        const next = &arenas[1 - turn];
        _ = next.reset(.retain_capacity);
        const arena = next.allocator();
        const answer: ?parent.Response = port.ask(arena, "GET", "/stats", null) catch |err| if (err == error.OutOfMemory) return error.OutOfMemory else null;
        const r = if (answer) |x| (if (x.status == 503) null else x) else null;
        const got = r orelse {
            if (!silent) cli.output(io, "no answer: waiting for burrow\n");
            silent = true;
            continue;
        };
        if (got.status != 200) fatal("{s}", .{(try refusal(arena, got.body)) orelse "it does not answer as burrow's management port does"});
        const now = watchdog.nowMs(io);
        const s = try parse(Stats, arena, got.body, port);
        var out: Io.Writer.Allocating = .init(arena);
        if (Rates.between(before, s, cast(f64, now - at) / 1000)) |rates| {
            if (lines % 20 == 0) try out.writer.writeAll(Rates.heading);
            lines += 1;
            try rates.write(&out.writer, s.waiting, (try s.down(arena)).len);
        } else {
            try out.writer.writeAll("burrow started again: counting from there\n");
            lines = 0;
        }
        cli.output(io, out.written());
        silent = false;
        before = s;
        at = now;
        turn = 1 - turn;
    }
}

fn writeParents(arena: std.mem.Allocator, w: *Io.Writer, parents: []const Stats.Parent) !void {
    var t: Table = .init(arena, &.{ "", "rule", "parent", "attempts", "5xx", "errors", "times down", "health checks" });
    for (parents) |p| try t.row(&.{
        if (p.down) "DOWN" else "up",
        p.rule,
        if (p.proxy) |x| if (x.len == 0) p.url else try std.fmt.allocPrint(arena, "{s} by {s}", .{ p.url, x }) else p.url,
        try std.fmt.allocPrint(arena, "{d}", .{p.attempts}),
        try std.fmt.allocPrint(arena, "{d}", .{p.responses_5xx}),
        try errorsOf(arena, p.errors),
        try std.fmt.allocPrint(arena, "{d}", .{p.marked_down}),
        if (p.health_checks == 0) "-" else try std.fmt.allocPrint(arena, "{d}, {d} failed", .{ p.health_checks, p.health_checks_failed }),
    });
    if (parents.len == 0) return w.writeAll("no parents: no remap rule has any\n");
    try t.write(w);
}

/// Those that are not 0: "header_timeout 3, failed 1".
fn errorsOf(arena: std.mem.Allocator, errors: Counts) ![]const u8 {
    var out: Io.Writer.Allocating = .init(arena);
    for (errors.map.keys(), errors.map.values()) |k, n| {
        if (n == 0) continue;
        if (out.written().len != 0) try out.writer.writeAll(", ");
        try out.writer.print("{s} {d}", .{ k, n });
    }
    return if (out.written().len == 0) "0" else out.written();
}

/// The answer to a change, or a reload.
const Outcome = struct {
    message: []const u8,
    written: ?[]const u8 = null,
    restart_required: []const []const u8 = &.{},
    rules: u64 = 0,
};

fn writeOutcome(w: *Io.Writer, o: Outcome) !void {
    try w.print("{s}: {d} remap rule(s)\n", .{ o.message, o.rules });
    try writeRestart(w, o.restart_required);
}

fn writeRestart(w: *Io.Writer, keys: []const []const u8) !void {
    if (keys.len == 0) return;
    try w.writeAll("in effect only after a restart:");
    for (keys, 0..) |k, i| try w.print("{s} {s}", .{ if (i == 0) "" else ",", k });
    try w.writeByte('\n');
}

/// `leave`: whether `connection_close` is on; `on` and `off` set it, in the
/// config file too. Nothing is written if it is so already: a change
/// through the port loses the file's comments.
fn leave(arena: std.mem.Allocator, w: *Io.Writer, port: Port, a: Args) !void {
    const Set = struct { connection_close: ?bool = null };
    const now = (try parse(Set, arena, try port.must(arena, "GET", "/config/effective", null), port)).connection_close orelse false;
    const operand = a.operand orelse return sayLeaving(w, a.json, now, null);
    const want = std.mem.eql(u8, operand, "on");
    const in_file = (try parse(Set, arena, try port.must(arena, "GET", "/config", null), port)).connection_close orelse false;
    if (in_file == want) {
        if (now == want) return sayLeaving(w, a.json, now, null);
        fatal("the config file has connection_close = {} already, but burrow has not read it since: use reload", .{want});
    }
    // Off is the default: the key goes from the file (RFC 7396).
    const body = try port.must(arena, "PATCH", "/config", if (want) "{\"connection_close\": true}" else "{\"connection_close\": null}");
    const o = try parse(Outcome, arena, body, port);
    try sayLeaving(w, a.json, want, o.written);
    if (!a.json) try writeRestart(w, o.restart_required);
}

fn sayLeaving(w: *Io.Writer, json: bool, on: bool, written: ?[]const u8) !void {
    if (json) return writeJson(w, .{ .leaving = on, .written = written });
    try w.writeAll(if (on) "on: clients are told to leave, each with its next response" else "off: clients keep their connections");
    if (written) |f| try w.print(" (written to {s})", .{f});
    try w.writeByte('\n');
}

const Blocks = struct { total: u64, blocked: []const struct { address: []const u8, for_s: u64 } };

fn writeBlocks(arena: std.mem.Allocator, w: *Io.Writer, b: Blocks) !void {
    try w.print("{d} blocked", .{b.total});
    if (b.blocked.len < b.total) try w.print(", the last {d} to end:", .{b.blocked.len});
    try w.writeByte('\n');
    if (b.blocked.len == 0) return;
    var t: Table = .init(arena, &.{ "address", "for" });
    for (b.blocked) |x| {
        var time: Io.Writer.Allocating = .init(arena);
        try writeTime(&time.writer, x.for_s);
        try t.row(&.{ x.address, time.written() });
    }
    try t.write(w);
}

fn writePurged(w: *Io.Writer, d: Purge.Done) !void {
    try w.print("{s}\n  rule     {s}\n", .{ d.url, d.rule });
    if (d.answered) |code| return w.print("  nothing to purge: the rule's rules file answers it, {d}\n", .{code});
    if (d.key) |k| try w.print("  key      {s}\n", .{k});
    if (d.cache.len != 0) try w.print("  cache    {s}\n", .{d.cache});
    if (d.purged) {
        try w.print("  purged   from {s}", .{if (d.memory and d.disk == .yes) "memory and the disk tier" else if (d.memory) "memory" else "the disk tier"});
        if (d.vary) |v| try w.print(", every copy, by {s}", .{v});
    } else try w.writeAll("  was not cached");
    if (d.disk == .opening) try w.writeAll("; a copy on disk goes as the disk tier opens");
    try w.writeByte('\n');
}

test writePurged {
    var out: Io.Writer.Allocating = .init(testing.allocator);
    defer out.deinit();
    try writePurged(&out.writer, .{ .url = "http://a.test/", .rule = "a", .cache = "", .key = "GET:http://b/", .purged = true, .memory = true, .disk = .yes, .vary = "accept" });
    try writePurged(&out.writer, .{ .url = "http://a.test/", .rule = "a", .cache = "", .key = "GET:http://b/", .disk = .opening });
    try testing.expectEqualStrings(
        \\http://a.test/
        \\  rule     a
        \\  key      GET:http://b/
        \\  purged   from memory and the disk tier, every copy, by accept
        \\http://a.test/
        \\  rule     a
        \\  key      GET:http://b/
        \\  was not cached; a copy on disk goes as the disk tier opens
        \\
    , out.written());
}

/// What `GET /cache` answers (`handler.Look.Found`).
const Found = struct {
    url: []const u8,
    rule: []const u8,
    cache: []const u8,
    key: ?[]const u8,
    answered: ?u16,
    cached: bool,
    memory: bool,
    disk: Look.Disk,
    vary: ?[]const u8,
    state: ?Look.State,
    status: ?u16,
    bytes: ?u64,
    age_s: ?i64,
    fresh_for_s: ?i64,
    blocks: ?Look.Blocks,
    fields: []const http.Field,
};

fn writeFound(w: *Io.Writer, f: Found) !void {
    try w.print("{s}\n  rule     {s}\n", .{ f.url, f.rule });
    if (f.answered) |code| return w.print("  not cached: the rule's rules file answers it, {d}\n", .{code});
    if (f.key) |k| try w.print("  key      {s}\n", .{k});
    if (f.cache.len != 0) try w.print("  cache    {s}\n", .{f.cache});
    if (!f.cached) {
        try w.writeAll("  not cached");
        if (f.vary) |v| try w.print(" for this request; there may be copies for others, by {s} (-H gives a header)", .{v});
        if (f.disk == .opening) try w.writeAll(" in memory; the disk tier is still opening");
        return w.writeByte('\n');
    }
    try w.print("  cached   {s}", .{switch (f.state orelse .fresh) {
        .fresh => "fresh",
        .stale_while_revalidate => "stale: served, and validated meanwhile",
        .stale => "stale: validated before it is served",
        .must_revalidate => "validated each time before it is served",
        .revalidate_rule => "stale by a revalidation rule: validated before it is served",
    }});
    try w.writeAll("\n  age      ");
    const age = f.age_s orelse 0;
    try writeTime(w, cast(u64, @max(0, age)));
    if (f.fresh_for_s) |left| {
        try w.writeAll(if (0 < left) ", fresh for " else ", stale since ");
        try writeTime(w, @abs(left));
    }
    try w.print("\n  in       {s}\n  status   {d}, ", .{
        if (f.memory and f.disk == .yes) "memory and on disk" else if (f.memory) "memory" else "the disk tier",
        f.status orelse 0,
    });
    try writeBytes(w, f.bytes orelse 0);
    try w.writeByte('\n');
    if (f.blocks) |b| {
        try w.writeAll("  blocks   ");
        if (b.stored) |n| try w.print("{d}", .{n}) else try w.writeByte('?');
        try w.print(" of {d} stored, ", .{b.total});
        try writeBytes(w, b.bytes);
        try w.writeAll(" each\n");
    }
    if (f.vary) |v| try w.print("  varies   by {s}: this is the copy for this request\n", .{v});
    for (f.fields) |x| try w.print("  | {s}: {s}\n", .{ x.name, x.value });
}

/// Rows in columns as wide as what is in them.
const Table = struct {
    arena: std.mem.Allocator,
    heads: []const []const u8,
    rows: std.ArrayList([]const []const u8) = .empty,

    fn init(arena: std.mem.Allocator, heads: []const []const u8) Table {
        return .{ .arena = arena, .heads = heads };
    }

    fn row(t: *Table, cells: []const []const u8) !void {
        std.debug.assert(cells.len == t.heads.len);
        try t.rows.append(t.arena, try t.arena.dupe([]const u8, cells));
    }

    fn write(t: *const Table, w: *Io.Writer) !void {
        const widths = try t.arena.alloc(usize, t.heads.len);
        for (t.heads, widths) |h, *n| n.* = h.len;
        for (t.rows.items) |r| for (r, widths) |c, *n| {
            n.* = @max(n.*, c.len);
        };
        try line(w, t.heads, widths);
        for (t.rows.items) |r| try line(w, r, widths);
    }

    fn line(w: *Io.Writer, cells: []const []const u8, widths: []const usize) !void {
        for (cells, widths, 1..) |c, n, i| {
            try w.writeAll(c);
            // No spaces at a line's end.
            if (i < cells.len) try w.splatByteAll(' ', n - c.len + 2);
        }
        try w.writeByte('\n');
    }
};

/// "3d 4h", "2h 5m", "1m 40s", "9s": the two largest units.
fn writeTime(w: *Io.Writer, seconds: u64) !void {
    const units = [_]struct { u64, u8 }{ .{ 86400, 'd' }, .{ 3600, 'h' }, .{ 60, 'm' }, .{ 1, 's' } };
    for (units, 0..) |u, i| {
        if (seconds < u[0]) continue;
        try w.print("{d}{c}", .{ seconds / u[0], u[1] });
        if (i + 1 == units.len) return;
        const next = units[i + 1];
        const rest = seconds % u[0] / next[0];
        if (rest != 0) try w.print(" {d}{c}", .{ rest, next[1] });
        return;
    }
    try w.writeAll("0s");
}

fn writeBytes(w: *Io.Writer, n: u64) !void {
    const units = [_][]const u8{ "KiB", "MiB", "GiB", "TiB" };
    if (n < 1024) return w.print("{d} B", .{n});
    var v = cast(f64, n) / 1024;
    for (units, 1..) |u, i| {
        // 1023.95 would be written 1024.0.
        if (v < 1023.95 or i == units.len) return w.print("{d:.1} {s}", .{ v, u });
        v /= 1024;
    }
}

/// `s` as one segment of a path (RFC 3986 §3.3).
fn escaped(arena: std.mem.Allocator, s: []const u8) ![]const u8 {
    var out: Io.Writer.Allocating = .init(arena);
    for (s) |c| {
        if (std.ascii.isAlphanumeric(c) or std.mem.indexOfScalar(u8, "-._~:", c) != null) try out.writer.writeByte(c) else try out.writer.print("%{X:0>2}", .{c});
    }
    return out.written();
}

const testing = std.testing;

fn testParse(args: []const []const u8) ?Args {
    var why: []const u8 = "";
    return Args.parse(args, &why) catch {
        std.debug.assert(why.len != 0);
        return null;
    };
}

test "arguments: options before the command or after it, and each only where it means something" {
    const a = testParse(&.{ "-port", "9901", "status", "-every", "5" }).?;
    try testing.expectEqual(Command.status, a.command);
    try testing.expectEqual(9901, a.port.?);
    try testing.expectEqual(5, a.every.?);
    try testing.expect(testParse(&.{ "parents", "-json", "-cfg", "burrow.zon" }).?.json);
    try testing.expectEqualStrings("on", testParse(&.{ "leave", "on" }).?.operand.?);
    try testing.expectEqual(null, testParse(&.{"leave"}).?.operand);
    try testing.expect(testParse(&.{ "unblock", "-all" }).?.all);
    const l = testParse(&.{ "lookup", "-H", "Accept-Encoding: br", "http://a.test/", "-H", "X:" }).?;
    try testing.expectEqualStrings("http://a.test/", l.operand.?);
    try testing.expectEqualStrings("X:", l.headers[0..l.n_headers][1]);
    try testing.expectEqual(1, testParse(&.{ "purge", "http://a.test/", "-H", "X: 1" }).?.n_headers);
    try testing.expectEqual(null, testParse(&.{"purge"}));
    try testing.expectEqual(null, testParse(&.{"lookup"}));
    try testing.expectEqual(null, testParse(&.{ "lookup", "http://a.test/", "-H", "nothing" }));
    try testing.expectEqual(null, testParse(&.{ "stats", "-H", "a: b" }));
    try testing.expectEqualStrings("192.0.2.1", testParse(&.{ "unblock", "192.0.2.1" }).?.operand.?);
    for ([_][]const []const u8{
        &.{},                                     &.{"-json"},                            &.{"restart"},
        &.{ "status", "-evry", "5" },             &.{ "status", "-every" },               &.{ "status", "-every", "0" },
        &.{ "status", "-every", "x" },            &.{ "status", "-every", "5", "-json" }, &.{ "parents", "-every", "5" },
        &.{ "status", "now" },                    &.{ "leave", "maybe" },                 &.{ "leave", "on", "off" },
        &.{"unblock"},                            &.{ "unblock", "192.0.2.1", "-all" },   &.{ "blocks", "-all" },
        &.{ "reload", "-limit", "5" },            &.{ "-port", "70000", "status" },       &.{ "-port", "0", "status" },
        &.{ "-port", "1", "-cfg", "a", "stats" },
    }) |bad| try testing.expectEqual(null, testParse(bad));
}

fn testStats(arena: std.mem.Allocator, uptime: u64, hit: u64, miss: u64, bad: u64) !Stats {
    const text = try std.fmt.allocPrint(arena,
        \\{{"uptime_s": {d}, "requests": {{"mem_hit": {d}, "mem_revalidated": 0, "mem_stale": 0, "disk_hit": 1, "disk_revalidated": 0, "disk_stale": 0,
        \\  "miss": {d}, "write_through": 1, "not_cached": 0, "error_response": 0, "answered": 0}},
        \\ "status": {{"2xx": 90, "5xx": {d}}}, "hit_ratio": 0.755, "parent_errors": {{"failed": {d}, "timeout": 0}},
        \\ "new_key": 1, "waiting": 3, "access_log": {{"sent": 0, "dropped": 0}}, "shield": {{"blocked_now": 2}},
        \\ "parents": [
        \\  {{"rule": "a", "url": "http://p1", "attempts": 5, "responses_5xx": 0, "down": true, "marked_down": 1, "errors": {{"failed": 2, "timeout": 0, "header_timeout": 1}}}},
        \\  {{"rule": "longer", "url": "http://p1", "attempts": 5, "responses_5xx": 0, "down": true, "marked_down": 1, "errors": {{}}}},
        \\  {{"rule": "a", "url": "http://p2", "attempts": 12, "responses_5xx": 3, "down": false, "marked_down": 0, "health_checks": 9, "health_checks_failed": 1, "errors": {{"failed": 0}}}}],
        \\ "caches": [{{"name": "", "bytes": 1536, "objects": 2, "disk": null}},
        \\  {{"name": "big", "bytes": 0, "objects": 0, "disk": {{"objects": 7, "dropped": 1, "write_errors": 1, "checkpoint_errors": 1, "read_failures": 0}}}}]}}
    , .{ uptime, hit, miss, bad, bad });
    return std.json.parseFromSliceLeaky(Stats, arena, text, .{ .ignore_unknown_fields = true });
}

test "status and parents: what is written of a report" {
    var arena_state: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    const s = try testStats(arena, 100_000, 30, 10, 10);
    var out: Io.Writer.Allocating = .init(arena);
    const st = try Status.of(arena, s, .{ .cache_size_bytes = 8 << 30, .file_mem_bytes = 1 << 20, .connection_close = true });
    try st.write(&out.writer, 9900);
    try testing.expectEqualStrings(
        \\burrow on 127.0.0.1:9900, up 1d 3h
        \\requests   42, hit ratio 75.5%, 3 waiting
        \\responses  2xx 90 5xx 10 (10.00% 5xx)
        \\parents    2, 1 down, 10 failed attempts
        \\  down: http://p1
        \\cache      default: memory 1.5 KiB of 8.0 GiB, 2 objects
        \\cache      big: memory 0 B of 1.0 MiB, 0 objects; disk 7 objects, 1 not written (queue full), 2 WRITES FAILED
        \\shield     2 addresses blocked
        \\leaving    clients are told to leave (connection_close)
        \\
    , out.written());
    out.clearRetainingCapacity();
    try writeParents(arena, &out.writer, s.parents);
    try testing.expectEqualStrings(
        \\      rule    parent     attempts  5xx  errors                      times down  health checks
        \\DOWN  a       http://p1  5         0    failed 2, header_timeout 1  1           -
        \\DOWN  longer  http://p1  5         0    0                           1           -
        \\up    a       http://p2  12        3    0                           0           9, 1 failed
        \\
    , out.written());
}

test "rates between two reports; none across a restart" {
    var arena_state: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    const a = try testStats(arena, 100, 30, 10, 1);
    const r = Rates.between(a, try testStats(arena, 105, 60, 20, 6), 5).?;
    try testing.expectEqual(8, r.requests);
    try testing.expectEqual(0.75, r.hit_ratio.?);
    try testing.expectEqual(1, r.responses_5xx);
    try testing.expectEqual(1, r.parent_errors);
    try testing.expectEqual(null, Rates.between(a, a, 5).?.hit_ratio);
    // Started again: a shorter time up, or, up as long, fewer requests.
    try testing.expectEqual(null, Rates.between(a, try testStats(arena, 3, 60, 20, 6), 5));
    try testing.expectEqual(null, Rates.between(a, try testStats(arena, 105, 2, 0, 0), 5));
    var out: Io.Writer.Allocating = .init(arena);
    try out.writer.writeAll(Rates.heading);
    try r.write(&out.writer, 3, 1);
    try testing.expectEqualStrings(
        \\    req/s    hit%    5xx/s  parent errors/s  waiting  parents down
        \\      8.0    75.0      1.0              1.0        3             1
        \\
    , out.written());
}

test "what is written of an object found, or not" {
    var arena_state: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    var out: Io.Writer.Allocating = .init(arena);
    var f: Found = .{ .url = "http://a.test/b", .rule = "a", .cache = "big", .key = "GET:http://o/b", .answered = null, .cached = true, .memory = false, .disk = .yes, .vary = "accept-encoding", .state = .stale, .status = 200, .bytes = 1536, .age_s = 100, .fresh_for_s = -40, .blocks = .{ .stored = 1, .total = 3, .bytes = 512 }, .fields = &.{.{ .name = "ETag", .value = "\"1\"" }} };
    try writeFound(&out.writer, f);
    try testing.expectEqualStrings(
        \\http://a.test/b
        \\  rule     a
        \\  key      GET:http://o/b
        \\  cache    big
        \\  cached   stale: validated before it is served
        \\  age      1m 40s, stale since 40s
        \\  in       the disk tier
        \\  status   200, 1.5 KiB
        \\  blocks   1 of 3 stored, 512 B each
        \\  varies   by accept-encoding: this is the copy for this request
        \\  | ETag: "1"
        \\
    , out.written());
    out.clearRetainingCapacity();
    f.cached = false;
    try writeFound(&out.writer, f);
    try testing.expect(std.mem.endsWith(u8, out.written(), "  not cached for this request; there may be copies for others, by accept-encoding (-H gives a header)\n"));
    out.clearRetainingCapacity();
    f.answered = 302;
    try writeFound(&out.writer, f);
    try testing.expect(std.mem.endsWith(u8, out.written(), "  rule     a\n  not cached: the rule's rules file answers it, 302\n"));
}

test printable {
    var arena_state: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    try testing.expectEqualStrings("a\\x1b[2Jb\\x0d\nc\\x7f", try printable(arena, "a\x1b[2Jb\r\nc\x7f"));
    try testing.expectEqualStrings("\\xc2\\x9b caf\xc3\xa9", try printable(arena, "\xc2\x9b caf\xc3\xa9"));
    // Not UTF-8: what follows is looked at all the same.
    try testing.expectEqualStrings("\\xe9\\x1b[2J\\xe9", try printable(arena, "\xe9\x1b[2J\xe9"));
}

test "times, sizes and addresses as they are written" {
    var arena_state: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    for ([_]struct { u64, []const u8 }{ .{ 0, "0s" }, .{ 9, "9s" }, .{ 60, "1m" }, .{ 100, "1m 40s" }, .{ 7500, "2h 5m" }, .{ 86400 + 59, "1d" }, .{ 273600, "3d 4h" } }) |c| {
        var out: Io.Writer.Allocating = .init(arena);
        try writeTime(&out.writer, c[0]);
        try testing.expectEqualStrings(c[1], out.written());
    }
    for ([_]struct { u64, []const u8 }{ .{ 1023, "1023 B" }, .{ 1024, "1.0 KiB" }, .{ (1 << 20) - 1, "1.0 MiB" }, .{ 3 << 29, "1.5 GiB" }, .{ 5000 << 40, "5000.0 TiB" } }) |c| {
        var out: Io.Writer.Allocating = .init(arena);
        try writeBytes(&out.writer, c[0]);
        try testing.expectEqualStrings(c[1], out.written());
    }
    try testing.expectEqualStrings("2001:db8::%2F64", try escaped(arena, "2001:db8::/64"));
    try testing.expectEqualStrings("a%3Fb%20%25", try escaped(arena, "a?b %"));
}
