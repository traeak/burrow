//! `burrow migrate`: moves new connections from one burrow instance to
//! another sharing its ports (docs/shared-cache.md), for a migration
//! only. It takes its commands on a Unix socket of its own
//! (INSTANCE_DIR/migrate.sock), HTTP/1.1 in JSON as the instances'
//! management sockets, and talks to the instances on theirs:
//!
//!   GET  /instances   the instances under INSTANCE_DIR, by the order they
//!                     listened (their index in the ports' groups)
//!   PUT  /steering    {"blue": 90, "green": 10}: each one's share of new
//!                     connections (`PUT /steering` on an instance)
//!   POST /move        {"from": "blue", "to": "green"} and, if wanted,
//!                     "steps": [10, 50, 100], "step_ms", "quiet_ms",
//!                     "closes_per_second", "idle_timeout_ms": move the
//!                     shares in steps, retire `from`, wait for it to be
//!                     idle, stop it (SIGTERM), and take the program away
//!   GET  /move        how the move is going
//!   POST /rollback    stop the move: all to `from` again, its retire
//!                     cleared
//!   GET  /management-port  the TCP management port it holds, and which
//!                     instance is its heir
//!
//! It holds the TCP management port while it runs: taken from the
//! instance holding it (`DELETE /management-port` on its socket) at start,
//! and handed at stop to the heir, the instance it came from if that one
//! still serves, else the oldest serving (`PUT /management-port`). The
//! heir is told so all along (`PUT /migration {"pid", "port"}`), and takes
//! the port back itself if this process dies holding it. On the port, as
//! on the instances', the Host must be localhost, and a request that can
//! change anything (POST, PUT, PATCH) must say its body is JSON, which a
//! web page cannot send to another site without the browser asking.
//!
//! Steering is classic BPF (`steering.zig`): sockets are named by their
//! order in the group, so at most two instances, `from` the one that
//! listened first (the order is `listened_ms` only while no third has
//! joined and left). Each instance is watched
//! through a pidfd: if one dies during a move, the other gets every new
//! connection. Starting instances is the service manager's; stopping
//! one at the end of a move is a SIGTERM through its pidfd, which a
//! service manager sees as a clean exit.

const std = @import("std");
const Io = std.Io;
const net = Io.net;
const linux = std.os.linux;
const control = @import("control.zig");
const management = @import("management.zig");

/// An instance's name, as it appears in a path: no '/', no "." or "..",
/// nothing a shell or a unit file would need to quote.
pub fn instanceNameOk(name: []const u8) bool {
    if (name.len == 0 or name.len > 64) return false;
    if (std.mem.eql(u8, name, ".") or std.mem.eql(u8, name, "..")) return false;
    for (name) |ch| switch (ch) {
        'a'...'z', 'A'...'Z', '0'...'9', '-', '_', '.' => {},
        else => return false,
    };
    return true;
}

test instanceNameOk {
    try std.testing.expect(instanceNameOk("blue"));
    try std.testing.expect(instanceNameOk("v1.2_b-3"));
    try std.testing.expect(!instanceNameOk(""));
    try std.testing.expect(!instanceNameOk(".."));
    try std.testing.expect(!instanceNameOk("a/b"));
    try std.testing.expect(!instanceNameOk("a b"));
    const long: [65]u8 = @splat('x');
    try std.testing.expect(!instanceNameOk(&long));
}

/// One instance, as its management socket says.
pub const Instance = struct {
    name: []const u8,
    pid: i32,
    socket: []const u8,
    listened_ms: i64,
    state: []const u8,
    /// The front door set on it (`PUT /migration`), if any.
    front_door_pid: ?i32 = null,
    /// Its config file, as an absolute path.
    config_file: ?[]const u8 = null,
    /// The TCP management port it holds, if any.
    management_port: ?u16 = null,
    /// The port it is to take if the front door dies holding it.
    heir_port: ?u16 = null,
};

/// Every instance socket under `dir`, answering or not: (name, path).
pub fn sockets(arena: std.mem.Allocator, io: Io, dir_path: []const u8) ![]const [2][]const u8 {
    var list: std.ArrayList([2][]const u8) = .empty;
    var dir = Io.Dir.cwd().openDir(io, dir_path, .{ .iterate = true }) catch return list.items;
    defer dir.close(io);
    var it = dir.iterate();
    while (try it.next(io)) |e| {
        if (e.kind != .directory or !instanceNameOk(e.name)) continue;
        const sock = try std.fs.path.join(arena, &.{ dir_path, e.name, "manage.sock" });
        Io.Dir.cwd().access(io, sock, .{}) catch continue;
        try list.append(arena, .{ try arena.dupe(u8, e.name), sock });
    }
    std.mem.sort([2][]const u8, list.items, {}, struct {
        fn lt(_: void, x: [2][]const u8, y: [2][]const u8) bool {
            return std.mem.lessThan(u8, x[0], y[0]);
        }
    }.lt);
    return list.items;
}

/// The instances answering under `dir`, by `listened_ms`: their index.
pub fn discover(arena: std.mem.Allocator, io: Io, dir_path: []const u8) ![]Instance {
    var list: std.ArrayList(Instance) = .empty;
    var dir = Io.Dir.cwd().openDir(io, dir_path, .{ .iterate = true }) catch return list.items;
    defer dir.close(io);
    var it = dir.iterate();
    while (try it.next(io)) |e| {
        if (e.kind != .directory) continue;
        const sock = try std.fs.path.join(arena, &.{ dir_path, e.name, "manage.sock" });
        const r = call(arena, io, sock, "GET", "/instance", null) catch continue;
        if (r.status != 200) continue;
        const v = std.json.parseFromSliceLeaky(std.json.Value, arena, r.body, .{}) catch continue;
        if (v != .object) continue;
        const o = v.object;
        const name = o.get("name") orelse continue;
        const pid = o.get("pid") orelse continue;
        const listened = o.get("listened_ms") orelse continue;
        if (name != .string or pid != .integer or listened != .integer) continue;
        const state = o.get("state");
        try list.append(arena, .{
            .name = name.string,
            .pid = @intCast(pid.integer),
            .socket = sock,
            .listened_ms = listened.integer,
            .state = if (state != null and state.? == .string) state.?.string else "?",
            .front_door_pid = if (o.get("front_door_pid")) |f| (if (f == .integer) std.math.cast(i32, f.integer) else null) else null,
            .config_file = if (o.get("config_file")) |f| (if (f == .string) f.string else null) else null,
            .management_port = portOf(o.get("management_port")),
            .heir_port = portOf(o.get("heir_port")),
        });
    }
    std.mem.sort(Instance, list.items, {}, struct {
        fn lt(_: void, a: Instance, b: Instance) bool {
            return a.listened_ms < b.listened_ms;
        }
    }.lt);
    return list.items;
}

fn portOf(v: ?std.json.Value) ?u16 {
    const x = v orelse return null;
    return if (x == .integer) std.math.cast(u16, x.integer) else null;
}

pub const Reply = struct {
    status: u16,
    body: []const u8,
    content_type: ?[]const u8 = null,
};

/// The largest body passed either way: as the management API's.
pub const max_body = 16 << 20;

/// How long an instance has to answer one call: its socket is bound
/// before it serves, so one still opening its stores, or stuck, takes the
/// connection and says nothing.
pub const call_timeout_ms = 5000;

fn shutAfter(io: Io, stream: net.Stream, ms: u32) void {
    io.sleep(.fromMilliseconds(ms), .awake) catch return;
    stream.shutdown(io, .both) catch {};
}

/// One request to a management socket, over a connection of its own,
/// given `call_timeout_ms`.
pub fn call(arena: std.mem.Allocator, io: Io, socket: []const u8, method: []const u8, path: []const u8, body: ?[]const u8) !Reply {
    return send(arena, io, socket, method, path, if (body != null) "application/json" else null, body);
}

/// `call`, with the body's own media type.
pub fn send(arena: std.mem.Allocator, io: Io, socket: []const u8, method: []const u8, path: []const u8, content_type: ?[]const u8, body: ?[]const u8) !Reply {
    const addr = try net.UnixAddress.init(socket);
    const stream = try addr.connect(io);
    defer stream.close(io);
    var deadline = try io.concurrent(shutAfter, .{ io, stream, call_timeout_ms });
    defer deadline.cancel(io);
    var wbuf: [1024]u8 = undefined;
    var w = stream.writer(io, &wbuf);
    try w.interface.print("{s} {s} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n", .{ method, path });
    if (content_type) |ct| try w.interface.print("Content-Type: {s}\r\n", .{ct});
    if (body) |b| {
        try w.interface.print("Content-Length: {d}\r\n\r\n", .{b.len});
        try w.interface.writeAll(b);
    } else try w.interface.writeAll("\r\n");
    try w.interface.flush();
    var rbuf: [4096]u8 = undefined;
    var r = stream.reader(io, &rbuf);
    const all = try r.interface.allocRemaining(arena, .limited(max_body + 64 * 1024));
    // "HTTP/1.1 200 OK\r\n...\r\n\r\nbody"
    if (all.len < 12 or !std.mem.startsWith(u8, all, "HTTP/1.1 ")) return error.BadReply;
    const status = std.fmt.parseInt(u16, all[9..12], 10) catch return error.BadReply;
    const head_end = std.mem.indexOf(u8, all, "\r\n\r\n") orelse return error.BadReply;
    var reply_type: ?[]const u8 = null;
    var lines = std.mem.splitSequence(u8, all[0..head_end], "\r\n");
    _ = lines.next();
    while (lines.next()) |line| {
        const colon = std.mem.indexOfScalar(u8, line, ':') orelse continue;
        if (std.ascii.eqlIgnoreCase(line[0..colon], "content-type")) reply_type = std.mem.trim(u8, line[colon + 1 ..], " \t");
    }
    return .{ .status = status, .body = all[head_end + 4 ..], .content_type = reply_type };
}

/// A pidfd for `pid`, or -1.
fn pidfdOpen(pid: i32) linux.fd_t {
    const rc = linux.pidfd_open(pid, 0);
    if (linux.errno(rc) != .SUCCESS) return -1;
    return @intCast(rc);
}

/// Whether the process behind `pidfd` has exited.
fn exited(pidfd: linux.fd_t) bool {
    if (pidfd < 0) return true;
    var fds = [_]linux.pollfd{.{ .fd = pidfd, .events = linux.POLL.IN, .revents = 0 }};
    const rc = linux.poll(&fds, 1, 0);
    return linux.errno(rc) == .SUCCESS and rc == 1;
}

pub const MoveOptions = struct {
    from: []const u8,
    to: []const u8,
    steps: []const u8 = &.{ 10, 25, 50, 100 },
    step_ms: u32 = 5000,
    quiet_ms: u32 = 2000,
    closes_per_second: u32 = 1000,
    idle_timeout_ms: u32 = 600_000,
};

pub const Phase = enum { none, moving, retiring, stopping, done, rolled_back, failed };

pub const Migrate = struct {
    gpa: std.mem.Allocator,
    io: Io,
    dir: []const u8,
    mutex: Io.Mutex = .init,
    // The move, under `mutex`.
    phase: Phase = .none,
    from: [64]u8 = undefined,
    from_len: usize = 0,
    /// `from`'s socket, once the move has found it: a rollback talks to
    /// it alone, not to every instance (`to` may be the sick one).
    from_socket: [std.fs.max_path_bytes]u8 = undefined,
    from_socket_len: usize = 0,
    to: [64]u8 = undefined,
    to_len: usize = 0,
    /// The move's steps, its own copy: the request's are gone once it is
    /// answered.
    steps: [32]u8 = undefined,
    steps_len: usize = 0,
    share: u8 = 0,
    message: [256]u8 = undefined,
    message_len: usize = 0,
    cancel: std.atomic.Value(bool) = .init(false),
    task: ?Io.Future(void) = null,
    /// The connections being served, each on its own: a slow instance
    /// behind a passthrough holds up no one else.
    conns: Io.Group = .init,
    active: std.atomic.Value(u32) = .init(0),
    /// Config writes, one at a time (the front door is the files' only
    /// writer).
    writes: Io.Mutex = .init,
    stopping: std.atomic.Value(bool) = .init(false),
    /// The TCP management port taken at start (0: none), and the name of
    /// the instance it was taken from. Set before serving; read after.
    port: u16 = 0,
    port_from: [64]u8 = undefined,
    port_from_len: usize = 0,

    const max_connections = 64;

    fn setPhase(m: *Migrate, phase: Phase, comptime fmt: []const u8, args: anytype) void {
        m.mutex.lockUncancelable(m.io);
        defer m.mutex.unlock(m.io);
        m.phase = phase;
        m.message_len = if (std.fmt.bufPrint(&m.message, fmt, args)) |w| w.len else |_| 0;
    }

    /// Shares by name to the instances' order; every instance not named
    /// gets 0. At most two instances (classic BPF).
    pub fn steer(m: *Migrate, arena: std.mem.Allocator, by_name: []const struct { []const u8, u8 }) ![]const u8 {
        const list = try discover(arena, m.io, m.dir);
        if (list.len == 0) return error.NoInstances;
        if (list.len > 2) return error.TooManyInstances;
        var shares: [2]u8 = .{ 0, 0 };
        for (by_name) |kv| {
            const i = for (list, 0..) |inst, i| {
                if (std.mem.eql(u8, inst.name, kv[0])) break i;
            } else return error.UnknownInstance;
            shares[i] = kv[1];
        }
        var body: std.Io.Writer.Allocating = .init(arena);
        try body.writer.writeAll("{\"shares\": [");
        for (shares[0..list.len], 0..) |p, i| try body.writer.print("{s}{d}", .{ if (i == 0) "" else ", ", p });
        try body.writer.writeAll("]}");
        const r = try call(arena, m.io, list[0].socket, "PUT", "/steering", body.written());
        if (r.status != 200) return error.Refused;
        return r.body;
    }

    pub fn startMove(m: *Migrate, opts: MoveOptions) !void {
        m.mutex.lockUncancelable(m.io);
        defer m.mutex.unlock(m.io);
        if (m.phase == .moving or m.phase == .retiring or m.phase == .stopping) return error.MoveRunning;
        if (opts.from.len > m.from.len or opts.to.len > m.to.len) return error.NameTooLong;
        if (opts.steps.len > m.steps.len) return error.TooManySteps;
        if (m.task) |*t| {
            t.await(m.io);
            m.task = null;
        }
        @memcpy(m.from[0..opts.from.len], opts.from);
        m.from_len = opts.from.len;
        @memcpy(m.to[0..opts.to.len], opts.to);
        m.to_len = opts.to.len;
        m.share = 0;
        m.from_socket_len = 0;
        m.phase = .moving;
        m.message_len = 0;
        m.cancel.store(false, .release);
        @memcpy(m.steps[0..opts.steps.len], opts.steps);
        m.steps_len = opts.steps.len;
        var copy = opts;
        copy.from = m.from[0..m.from_len];
        copy.to = m.to[0..m.to_len];
        copy.steps = m.steps[0..m.steps_len];
        m.task = try m.io.concurrent(run, .{ m, copy });
    }

    /// All to `from` again, its retire cleared, the move stopped.
    pub fn rollback(m: *Migrate, arena: std.mem.Allocator) !void {
        m.cancel.store(true, .release);
        if (m.task) |*t| {
            t.await(m.io);
            m.task = null;
        }
        m.mutex.lockUncancelable(m.io);
        const from = try arena.dupe(u8, m.from[0..m.from_len]);
        const sock = try arena.dupe(u8, m.from_socket[0..m.from_socket_len]);
        const phase = m.phase;
        m.mutex.unlock(m.io);
        if (from.len == 0 or sock.len == 0) return error.NoMove;
        if (phase == .done) return error.MoveDone;
        // `from` holds index 0 (it listened first), and with two
        // instances [100, 0] is everything to it.
        const list_r = try call(arena, m.io, sock, "GET", "/instance", null);
        if (list_r.status != 200) return error.FromGone;
        const r = try call(arena, m.io, sock, "PUT", "/steering", "{\"shares\": [100, 0]}");
        if (r.status != 200) return error.Refused;
        _ = call(arena, m.io, sock, "DELETE", "/retire", null) catch {};
        m.setPhase(.rolled_back, "all to {s} again", .{from});
    }

    fn run(m: *Migrate, opts: MoveOptions) void {
        var arena_state: std.heap.ArenaAllocator = .init(m.gpa);
        defer arena_state.deinit();
        m.move(&arena_state, opts) catch |err| switch (err) {
            error.Canceled => {},
            else => m.setPhase(.failed, "{s}", .{@errorName(err)}),
        };
    }

    fn move(m: *Migrate, arena_state: *std.heap.ArenaAllocator, opts: MoveOptions) !void {
        const io = m.io;
        // The instances, for the whole move: `arena_state` is reset for
        // each call.
        var keep: std.heap.ArenaAllocator = .init(m.gpa);
        defer keep.deinit();
        const list = try discover(keep.allocator(), io, m.dir);
        if (list.len > 2) return error.TooManyInstances;
        var from: ?Instance = null;
        var to: ?Instance = null;
        for (list) |inst| {
            if (std.mem.eql(u8, inst.name, opts.from)) from = inst;
            if (std.mem.eql(u8, inst.name, opts.to)) to = inst;
        }
        const f = from orelse return error.NoSuchFrom;
        const t = to orelse return error.NoSuchTo;
        // The order of the group is the instances' by `listened_ms` only
        // while no third has come and gone; `from` must be index 0.
        if (f.listened_ms > t.listened_ms) return error.FromNotFirst;
        if (f.socket.len > m.from_socket.len) return error.NameTooLong;
        m.mutex.lockUncancelable(io);
        @memcpy(m.from_socket[0..f.socket.len], f.socket);
        m.from_socket_len = f.socket.len;
        m.mutex.unlock(io);
        const f_fd = pidfdOpen(f.pid);
        defer if (f_fd >= 0) {
            _ = linux.close(f_fd);
        };
        const t_fd = pidfdOpen(t.pid);
        defer if (t_fd >= 0) {
            _ = linux.close(t_fd);
        };

        // The shares, step by step, each held `step_ms`. `from` gone ends
        // them: what is left of the group is `to`.
        steps: for (opts.steps) |p| {
            if (exited(f_fd)) break :steps;
            _ = arena_state.reset(.retain_capacity);
            _ = m.steer(arena_state.allocator(), &.{ .{ opts.from, 100 - p }, .{ opts.to, p } }) catch |err| {
                if (exited(f_fd)) break :steps;
                return err;
            };
            m.mutex.lockUncancelable(io);
            m.share = p;
            m.mutex.unlock(io);
            m.setPhase(.moving, "{d}% to {s}", .{ p, opts.to });
            try m.hold(arena_state, opts, f_fd, t_fd, opts.step_ms);
        }

        // Retired, then idle.
        if (!exited(f_fd)) {
            _ = arena_state.reset(.retain_capacity);
            var body_buf: [128]u8 = undefined;
            const body = try std.fmt.bufPrint(&body_buf, "{{\"quiet_ms\": {d}, \"closes_per_second\": {d}}}", .{ opts.quiet_ms, opts.closes_per_second });
            const r = call(arena_state.allocator(), io, f.socket, "POST", "/retire", body) catch |err| if (exited(f_fd)) Reply{ .status = 200, .body = "" } else return err;
            if (r.status != 200) return error.RetireRefused;
            m.setPhase(.retiring, "{s} retiring, waiting for idle", .{opts.from});
        }
        const until = Io.Clock.awake.now(io).addDuration(.fromMilliseconds(opts.idle_timeout_ms));
        while (true) {
            if (m.cancel.load(.acquire)) return error.Canceled;
            if (exited(t_fd)) return m.toDied(arena_state, opts);
            if (exited(f_fd)) break;
            _ = arena_state.reset(.retain_capacity);
            const a = arena_state.allocator();
            if (call(a, io, f.socket, "GET", "/retire", null)) |rr| {
                if (std.mem.indexOf(u8, rr.body, "\"idle\"") != null) break;
            } else |_| {}
            if (Io.Clock.awake.now(io).compare(.gt, until)) return error.IdleTimedOut;
            try io.sleep(.fromMilliseconds(100), .awake);
        }

        // Stopped, and once gone the program taken away: the group is
        // `to` alone.
        m.setPhase(.stopping, "{s} idle, stopping it", .{opts.from});
        if (!exited(f_fd)) {
            const rc = linux.pidfd_send_signal(f_fd, .TERM, null, 0);
            if (linux.errno(rc) != .SUCCESS and !exited(f_fd)) return error.SignalFailed;
        }
        const stop_until = Io.Clock.awake.now(io).addDuration(.fromSeconds(120));
        while (!exited(f_fd)) {
            if (Io.Clock.awake.now(io).compare(.gt, stop_until)) return error.StopTimedOut;
            try io.sleep(.fromMilliseconds(50), .awake);
        }
        _ = arena_state.reset(.retain_capacity);
        const d = try call(arena_state.allocator(), io, t.socket, "DELETE", "/steering", null);
        if (d.status != 200) return error.DetachRefused;
        m.setPhase(.done, "{s} gone; {s} serves alone", .{ opts.from, opts.to });
    }

    /// Waits `ms`, watching both instances: `to` dying sends everything
    /// back to `from` and fails the move; `from` dying ends the steps.
    fn hold(m: *Migrate, arena_state: *std.heap.ArenaAllocator, opts: MoveOptions, f_fd: linux.fd_t, t_fd: linux.fd_t, ms: u32) !void {
        const until = Io.Clock.awake.now(m.io).addDuration(.fromMilliseconds(ms));
        while (Io.Clock.awake.now(m.io).compare(.lt, until)) {
            if (m.cancel.load(.acquire)) return error.Canceled;
            if (exited(t_fd)) return m.toDied(arena_state, opts);
            if (exited(f_fd)) return;
            try m.io.sleep(.fromMilliseconds(20), .awake);
        }
    }

    fn toDied(m: *Migrate, arena_state: *std.heap.ArenaAllocator, opts: MoveOptions) !void {
        _ = arena_state.reset(.retain_capacity);
        const a = arena_state.allocator();
        // `to` is gone from the group: what is left is `from`, index 0.
        const list = discover(a, m.io, m.dir) catch &.{};
        for (list) |inst| if (std.mem.eql(u8, inst.name, opts.from)) {
            _ = call(a, m.io, inst.socket, "DELETE", "/retire", null) catch {};
            _ = call(a, m.io, inst.socket, "DELETE", "/steering", null) catch {};
        };
        m.setPhase(.failed, "{s} died: all to {s}", .{ opts.to, opts.from });
        return error.Canceled;
    }

    /// Keeps itself the front door of every instance under `dir`, those
    /// started after it included (`PUT /migration`), until `stopping`.
    pub fn register(m: *Migrate) void {
        var arena_state: std.heap.ArenaAllocator = .init(m.gpa);
        defer arena_state.deinit();
        while (!m.stopping.load(.acquire)) {
            _ = arena_state.reset(.retain_capacity);
            m.registerOnce(arena_state.allocator());
            m.io.sleep(.fromMilliseconds(250), .awake) catch return;
        }
    }

    /// Itself the front door of each instance, and the heir named: the
    /// one told the port, the others told none. Only what differs is
    /// said again.
    pub fn registerOnce(m: *Migrate, a: std.mem.Allocator) void {
        const me = linux.getpid();
        const list = discover(a, m.io, m.dir) catch return;
        const heir = m.heirOf(list);
        for (list) |inst| {
            const want: u16 = if (heir != null and std.mem.eql(u8, heir.?.name, inst.name)) m.port else 0;
            if (inst.front_door_pid == me and (inst.heir_port orelse 0) == want) continue;
            const body = std.fmt.allocPrint(a, "{{\"pid\": {d}, \"port\": {d}}}", .{ me, want }) catch return;
            _ = call(a, m.io, inst.socket, "PUT", "/migration", body) catch {};
        }
    }

    /// The instance to have the TCP port after this process: the one it
    /// came from while that one serves, else the oldest serving. Never a
    /// retiring one, which is about to stop.
    fn heirOf(m: *Migrate, list: []const Instance) ?Instance {
        if (m.port == 0) return null;
        const from = m.port_from[0..m.port_from_len];
        for (list) |inst| if (std.mem.eql(u8, inst.state, "serving") and std.mem.eql(u8, inst.name, from)) return inst;
        for (list) |inst| if (std.mem.eql(u8, inst.state, "serving")) return inst;
        return null;
    }

    /// Takes the TCP management port from the oldest instance holding one
    /// (itself its front door first), and listens on it. Null if none
    /// holds one or the port cannot be had; the socket serves either way.
    pub fn takePort(m: *Migrate) ?net.Server {
        var arena_state: std.heap.ArenaAllocator = .init(m.gpa);
        defer arena_state.deinit();
        const a = arena_state.allocator();
        m.registerOnce(a);
        const list = discover(a, m.io, m.dir) catch return null;
        var holder: ?Instance = null;
        for (list) |inst| if (inst.management_port != null) {
            if (holder) |h| {
                std.debug.print("burrow migrate: instance '{s}' holds 127.0.0.1:{d} too, and keeps it: only '{s}''s port is taken\n", .{ inst.name, inst.management_port.?, h.name });
            } else holder = inst;
        };
        const h = holder orelse {
            std.debug.print("burrow migrate: no instance holds a TCP management port: commands on the socket only\n", .{});
            return null;
        };
        const port = h.management_port.?;
        const r = call(a, m.io, h.socket, "DELETE", "/management-port", null) catch |err| {
            std.debug.print("burrow migrate: instance '{s}' did not hand over 127.0.0.1:{d} ({s}): commands on the socket only\n", .{ h.name, port, @errorName(err) });
            return null;
        };
        if (r.status != 200) {
            std.debug.print("burrow migrate: instance '{s}' did not hand over 127.0.0.1:{d} ({d} {s}): commands on the socket only\n", .{ h.name, port, r.status, std.mem.trim(u8, r.body, " \n") });
            return null;
        }
        // Closed by the time it answers; a moment more, all the same.
        var tries: u32 = 0;
        const listener = while (true) : (tries += 1) {
            if (@import("listen.zig").exclusive(.{ .ip4 = .loopback(port) }, 128)) |l| break l else |err| {
                if (err != error.AddressInUse or tries == 40) {
                    std.debug.print("burrow migrate: cannot listen on 127.0.0.1:{d} ({s}): handed back to '{s}'; commands on the socket only\n", .{ port, @errorName(err), h.name });
                    const body = std.fmt.allocPrint(a, "{{\"port\": {d}}}", .{port}) catch return null;
                    _ = call(a, m.io, h.socket, "PUT", "/management-port", body) catch {};
                    return null;
                }
                m.io.sleep(.fromMilliseconds(25), .awake) catch return null;
            }
        };
        m.port = port;
        const n = @min(h.name.len, m.port_from.len);
        @memcpy(m.port_from[0..n], h.name[0..n]);
        m.port_from_len = n;
        m.registerOnce(a);
        std.debug.print("burrow migrate: management on 127.0.0.1:{d}, taken from '{s}'\n", .{ port, h.name });
        return listener;
    }

    /// The TCP port to the heir (`heirOf`), once this process has closed
    /// it; the next serving instance if the heir cannot take it.
    pub fn handBack(m: *Migrate) void {
        if (m.port == 0) return;
        var arena_state: std.heap.ArenaAllocator = .init(m.gpa);
        defer arena_state.deinit();
        const a = arena_state.allocator();
        const list = discover(a, m.io, m.dir) catch &.{};
        const body = std.fmt.allocPrint(a, "{{\"port\": {d}}}", .{m.port}) catch return;
        var order: std.ArrayList(Instance) = .empty;
        if (m.heirOf(list)) |h| order.append(a, h) catch return;
        for (list) |inst| if (std.mem.eql(u8, inst.state, "serving") and (order.items.len == 0 or !std.mem.eql(u8, inst.name, order.items[0].name)))
            order.append(a, inst) catch return;
        for (order.items) |inst| {
            const r = call(a, m.io, inst.socket, "PUT", "/management-port", body) catch |err| {
                std.debug.print("burrow migrate: instance '{s}' did not take 127.0.0.1:{d} ({s})\n", .{ inst.name, m.port, @errorName(err) });
                continue;
            };
            if (r.status == 200) {
                std.debug.print("burrow migrate: 127.0.0.1:{d} handed to '{s}'\n", .{ m.port, inst.name });
                return;
            }
            std.debug.print("burrow migrate: instance '{s}' did not take 127.0.0.1:{d} ({d} {s})\n", .{ inst.name, m.port, r.status, std.mem.trim(u8, r.body, " \n") });
        }
        std.debug.print("burrow migrate: no instance took 127.0.0.1:{d}: no one holds it now\n", .{m.port});
    }

    /// Writes taken by each instance again (`DELETE /migration`): at stop.
    pub fn unregister(m: *Migrate) void {
        const me = linux.getpid();
        var arena_state: std.heap.ArenaAllocator = .init(m.gpa);
        defer arena_state.deinit();
        const a = arena_state.allocator();
        const list = discover(a, m.io, m.dir) catch return;
        for (list) |inst| if (inst.front_door_pid == me) {
            _ = call(a, m.io, inst.socket, "DELETE", "/migration", null) catch {};
        };
    }

    pub const Status = struct {
        phase: Phase,
        from: []const u8,
        to: []const u8,
        share: u8,
        message: []const u8,
    };

    pub fn status(m: *Migrate, arena: std.mem.Allocator) !Status {
        m.mutex.lockUncancelable(m.io);
        defer m.mutex.unlock(m.io);
        return .{
            .phase = m.phase,
            .from = try arena.dupe(u8, m.from[0..m.from_len]),
            .to = try arena.dupe(u8, m.to[0..m.to_len]),
            .share = m.share,
            .message = try arena.dupe(u8, m.message[0..m.message_len]),
        };
    }

    // ------------------------------------------------------------ serving

    /// Serves commands on `listener` until `stop()` says to stop.
    pub fn serve(m: *Migrate, listener: *net.Server, stop: *const fn () bool) void {
        defer m.conns.cancel(m.io);
        while (!stop()) {
            const stream = listener.accept(m.io) catch |err| switch (err) {
                error.Canceled => return,
                error.ConnectionAborted => continue,
                else => return,
            };
            if (m.active.load(.acquire) >= max_connections) {
                // Busy: answered at once, not queued.
                var wb: [256]u8 = undefined;
                var w = stream.writer(m.io, &wb);
                w.interface.writeAll("HTTP/1.1 503 Service Unavailable\r\nconnection: close\r\ncontent-length: 0\r\n\r\n") catch {};
                w.interface.flush() catch {};
                stream.close(m.io);
                continue;
            }
            _ = m.active.fetchAdd(1, .acq_rel);
            if (m.conns.concurrent(m.io, serveOne, .{ m, stream })) continue else |_| {}
            m.serveOne(stream);
        }
    }

    /// One request a connection; the whole of it within `serve_timeout_ms`
    /// (a passthrough's call has 5 s of it).
    const serve_timeout_ms = 30_000;

    fn serveOne(m: *Migrate, stream: net.Stream) void {
        defer _ = m.active.fetchSub(1, .acq_rel);
        defer stream.close(m.io);
        var deadline = m.io.concurrent(shutAfter, .{ m.io, stream, serve_timeout_ms }) catch return;
        defer deadline.cancel(m.io);
        var rbuf: [16 * 1024]u8 = undefined;
        var wbuf: [16 * 1024]u8 = undefined;
        var in = stream.reader(m.io, &rbuf);
        var out = stream.writer(m.io, &wbuf);
        var server: std.http.Server = .init(&in.interface, &out.interface);
        var request = server.receiveHead() catch return;
        var arena_state: std.heap.ArenaAllocator = .init(m.gpa);
        defer arena_state.deinit();
        const arena = arena_state.allocator();
        var body_buf: [16 * 1024]u8 = undefined;
        const ans = m.answer(arena, &request, &body_buf) catch |err| Answer{ .status = .internal_server_error, .body = std.fmt.allocPrint(arena, "{{\"error\": \"{s}\"}}\n", .{@errorName(err)}) catch "{}\n" };
        request.respond(ans.body, .{
            .status = ans.status,
            .keep_alive = false,
            .extra_headers = &.{ .{ .name = "Content-Type", .value = ans.content_type }, .{ .name = "Cache-Control", .value = "no-store" } },
        }) catch {};
    }

    const Answer = struct {
        status: std.http.Status = .ok,
        body: []const u8,
        content_type: []const u8 = "application/json",
    };

    fn errorAnswer(arena: std.mem.Allocator, code: std.http.Status, message: []const u8) !Answer {
        var out: std.Io.Writer.Allocating = .init(arena);
        try std.json.Stringify.value(.{ .@"error" = message }, .{}, &out.writer);
        try out.writer.writeByte('\n');
        return .{ .status = code, .body = out.written() };
    }

    fn jsonAnswer(arena: std.mem.Allocator, value: anytype) !Answer {
        var out: std.Io.Writer.Allocating = .init(arena);
        try std.json.Stringify.value(value, .{ .whitespace = .indent_2 }, &out.writer);
        try out.writer.writeByte('\n');
        return .{ .body = out.written() };
    }

    fn readBody(arena: std.mem.Allocator, request: *std.http.Server.Request, buf: []u8) !std.json.Value {
        const ct = request.head.content_type orelse "";
        if (!std.mem.startsWith(u8, ct, "application/json")) return error.NotJson;
        const reader = request.readerExpectContinue(buf) catch return error.ReadFailed;
        const bytes = try reader.allocRemaining(arena, .limited(64 * 1024));
        return std.json.parseFromSliceLeaky(std.json.Value, arena, bytes, .{}) catch error.BadJson;
    }

    const Forward = struct {
        method: std.http.Method,
        target: []const u8,
        content_type: ?[]const u8,
        body: ?[]const u8,
    };

    /// The request, its head's strings copied (reading the body reuses
    /// the buffer they are in) and its body read.
    fn takeRequest(arena: std.mem.Allocator, request: *std.http.Server.Request, buf: []u8) !union(enum) { ok: Forward, too_large } {
        const f: Forward = .{
            .method = request.head.method,
            .target = try arena.dupe(u8, request.head.target),
            .content_type = if (request.head.content_type) |ct| try arena.dupe(u8, ct) else null,
            .body = null,
        };
        var out = f;
        if (f.method.requestHasBody()) {
            const reader = request.readerExpectContinue(buf) catch return error.ReadFailed;
            out.body = reader.allocRemaining(arena, .limited(max_body)) catch |err| switch (err) {
                error.StreamTooLong => return .too_large,
                else => return err,
            };
        }
        return .{ .ok = out };
    }

    fn replyAnswer(r: Reply) Answer {
        return .{
            .status = @enumFromInt(r.status),
            .body = r.body,
            .content_type = r.content_type orelse "application/octet-stream",
        };
    }

    /// The config and remap endpoints (docs/shared-cache.md, "Config
    /// writes"). A read is the oldest instance's. A change is checked by
    /// the oldest instance (`?check`: loaded in full as it would be, with
    /// its caches and its HTTPS), written here once, then `POST /reload`
    /// to every instance, each one's result in the answer.
    fn configEndpoint(m: *Migrate, arena: std.mem.Allocator, request: *std.http.Server.Request, buf: []u8) !Answer {
        const f = switch (try takeRequest(arena, request, buf)) {
            .ok => |f| f,
            .too_large => return errorAnswer(arena, .payload_too_large, "the body is too large"),
        };
        const writing = f.method == .PUT or f.method == .PATCH or f.method == .DELETE;
        if (writing) m.writes.lockUncancelable(m.io);
        defer if (writing) m.writes.unlock(m.io);
        const list = try discover(arena, m.io, m.dir);
        if (list.len == 0) return errorAnswer(arena, .service_unavailable, "no instance answers");
        const first = list[0];
        if (!writing) {
            const r = send(arena, m.io, first.socket, @tagName(f.method), f.target, f.content_type, f.body) catch |err|
                return errorAnswer(arena, .service_unavailable, try std.fmt.allocPrint(arena, "instance '{s}' does not answer ({s})", .{ first.name, @errorName(err) }));
            return replyAnswer(r);
        }
        // One file for every instance, or the front door cannot write it
        // for them.
        for (list) |inst| {
            const same = inst.config_file != null and first.config_file != null and std.mem.eql(u8, inst.config_file.?, first.config_file.?);
            if (!same) return errorAnswer(arena, .conflict, try std.fmt.allocPrint(arena, "instances '{s}' and '{s}' run from different config files ({s}, {s}): change each on its own socket once no migration runs", .{ first.name, inst.name, first.config_file orelse "?", inst.config_file orelse "?" }));
        }
        const check_target = try std.fmt.allocPrint(arena, "{s}{s}check", .{ f.target, if (std.mem.indexOfScalar(u8, f.target, '?') == null) "?" else "&" });
        const r = send(arena, m.io, first.socket, @tagName(f.method), check_target, f.content_type, f.body) catch |err|
            return errorAnswer(arena, .service_unavailable, try std.fmt.allocPrint(arena, "instance '{s}' does not answer the check ({s})", .{ first.name, @errorName(err) }));
        if (r.status != 200) return replyAnswer(r);
        const checked = std.json.parseFromSliceLeaky(std.json.Value, arena, r.body, .{}) catch return error.BadReply;
        if (checked != .object) return error.BadReply;
        const bytes_v = checked.object.get("bytes") orelse return replyAnswer(r); // "no change"
        const path_v = checked.object.get("path") orelse return error.BadReply;
        if (bytes_v != .string or path_v != .string) return error.BadReply;
        control.writeAtomic(m.io, arena, path_v.string, bytes_v.string) catch |err|
            return errorAnswer(arena, .internal_server_error, try std.fmt.allocPrint(arena, "writing {s}: {s}", .{ path_v.string, @errorName(err) }));

        const Each = struct {
            name: []const u8,
            /// null: no answer in time (it may have reloaded).
            status: ?u16,
            message: []const u8,
            restart_required: ?std.json.Value = null,
        };
        var each: std.ArrayList(Each) = .empty;
        var failed: std.ArrayList([]const u8) = .empty;
        // Every socket, not only the instances that answered a moment
        // ago: one that takes the connection and says nothing is alive
        // and running the old config, and is reported so. A socket no
        // one listens on is a dead instance's, left behind: skipped.
        for (try sockets(arena, m.io, m.dir)) |ns| {
            const name = ns[0];
            const rr = call(arena, m.io, ns[1], "POST", "/reload", null) catch |err| switch (err) {
                error.ConnectionRefused, error.FileNotFound => continue,
                else => {
                    try each.append(arena, .{ .name = name, .status = null, .message = try std.fmt.allocPrint(arena, "no answer ({s}): it may have reloaded", .{@errorName(err)}) });
                    try failed.append(arena, name);
                    continue;
                },
            };
            const v = std.json.parseFromSliceLeaky(std.json.Value, arena, rr.body, .{}) catch std.json.Value{ .null = {} };
            const msg = if (v == .object) (v.object.get("message") orelse v.object.get("error")) else null;
            try each.append(arena, .{
                .name = name,
                .status = rr.status,
                .message = if (msg != null and msg.? == .string) msg.?.string else "",
                .restart_required = if (v == .object) v.object.get("restart_required") else null,
            });
            if (rr.status != 200) try failed.append(arena, name);
        }
        return jsonAnswer(arena, .{
            .changed = true,
            .message = if (failed.items.len == 0) "checked, written, and reloaded by every instance" else "checked and written; not every instance reloaded it",
            .written = path_v.string,
            .restart_required = checked.object.get("restart_required"),
            .rules = checked.object.get("rules"),
            .reload_failed = failed.items,
            .instances = each.items,
        });
    }

    /// `/instances/NAME/ENDPOINT`: the request passed to NAME's socket
    /// as it is (method, the endpoint with its query, the body and its
    /// media type), and its answer passed back as it is.
    fn passThrough(m: *Migrate, arena: std.mem.Allocator, request: *std.http.Server.Request, buf: []u8, rest_in_head: []const u8) !Answer {
        // The head's strings live in the read buffer, which reading the
        // body reuses: copied first.
        const rest = try arena.dupe(u8, rest_in_head);
        const content_type: ?[]const u8 = if (request.head.content_type) |ct| try arena.dupe(u8, ct) else null;
        const method = request.head.method;
        const end = std.mem.indexOfAny(u8, rest, "/?") orelse rest.len;
        const name = rest[0..end];
        if (!instanceNameOk(name)) return errorAnswer(arena, .bad_request, "an instance's name is 1 to 64 letters, digits, '-', '_' or '.', and not '.' or '..'");
        const endpoint = if (end == rest.len) "/" else if (rest[end] == '?') try std.fmt.allocPrint(arena, "/{s}", .{rest[end..]}) else rest[end..];
        const dir = try std.fs.path.join(arena, &.{ m.dir, name });
        Io.Dir.cwd().access(m.io, dir, .{}) catch
            return errorAnswer(arena, .not_found, try std.fmt.allocPrint(arena, "no instance '{s}'", .{name}));
        const sock = try std.fs.path.join(arena, &.{ dir, "manage.sock" });
        var body: ?[]const u8 = null;
        if (method.requestHasBody()) {
            const reader = request.readerExpectContinue(buf) catch return error.ReadFailed;
            body = reader.allocRemaining(arena, .limited(max_body)) catch |err| switch (err) {
                error.StreamTooLong => return errorAnswer(arena, .payload_too_large, "the body is too large"),
                else => return err,
            };
        }
        const r = send(arena, m.io, sock, @tagName(method), endpoint, content_type, body) catch |err|
            return errorAnswer(arena, .service_unavailable, try std.fmt.allocPrint(arena, "instance '{s}' does not answer ({s})", .{ name, @errorName(err) }));
        return .{
            .status = @enumFromInt(r.status),
            .body = r.body,
            .content_type = r.content_type orelse "application/octet-stream",
        };
    }

    fn answer(m: *Migrate, arena: std.mem.Allocator, request: *std.http.Server.Request, buf: []u8) !Answer {
        const target = request.head.target;
        const path = target[0 .. std.mem.indexOfScalar(u8, target, '?') orelse target.len];
        const method = request.head.method;
        // As the instances': no name pointed at 127.0.0.1 (DNS rebinding).
        if (!management.localHost(request)) return errorAnswer(arena, .misdirected_request, "the Host must be localhost, 127.0.0.1 or [::1]");
        // A web page can POST a form or text/plain to 127.0.0.1 without
        // asking; JSON it cannot. Bodiless commands (POST /rollback, a
        // passed-through POST /reload) too.
        if (method == .POST or method == .PUT or method == .PATCH) {
            const ct = request.head.content_type orelse "";
            const media = std.mem.trim(u8, ct[0 .. std.mem.indexOfScalar(u8, ct, ';') orelse ct.len], " ");
            if (!std.ascii.eqlIgnoreCase(media, "application/json") and !std.ascii.eqlIgnoreCase(media, "application/merge-patch+json"))
                return errorAnswer(arena, .unsupported_media_type, "a POST, PUT or PATCH here says Content-Type: application/json (or application/merge-patch+json), with or without a body");
        }
        if (std.mem.eql(u8, path, "/management-port")) {
            if (method != .GET) return errorAnswer(arena, .method_not_allowed, "GET");
            const list = try discover(arena, m.io, m.dir);
            const heir = m.heirOf(list);
            return jsonAnswer(arena, .{
                .port = if (m.port == 0) null else @as(?u16, m.port),
                .taken_from = if (m.port == 0) null else @as(?[]const u8, m.port_from[0..m.port_from_len]),
                .heir = if (heir) |h| @as(?[]const u8, h.name) else null,
            });
        }
        if (std.mem.startsWith(u8, target, "/instances/"))
            return m.passThrough(arena, request, buf, target["/instances/".len..]);
        if (std.mem.eql(u8, path, "/config") or std.mem.eql(u8, path, "/remap") or std.mem.startsWith(u8, path, "/remap/rules/"))
            return m.configEndpoint(arena, request, buf);
        if (std.mem.eql(u8, path, "/instances")) {
            if (method != .GET) return errorAnswer(arena, .method_not_allowed, "GET");
            return jsonAnswer(arena, try discover(arena, m.io, m.dir));
        }
        if (std.mem.eql(u8, path, "/steering")) {
            if (method != .PUT) return errorAnswer(arena, .method_not_allowed, "PUT");
            const v = readBody(arena, request, buf) catch return errorAnswer(arena, .bad_request, "the body is JSON: {\"blue\": 90, \"green\": 10}");
            if (v != .object) return errorAnswer(arena, .bad_request, "the body is an object of shares by name");
            var pairs: std.ArrayList(struct { []const u8, u8 }) = .empty;
            var it = v.object.iterator();
            while (it.next()) |e| {
                const p = switch (e.value_ptr.*) {
                    .integer => |n| std.math.cast(u8, n) orelse return errorAnswer(arena, .bad_request, "a share is 0 to 100"),
                    else => return errorAnswer(arena, .bad_request, "a share is a whole number"),
                };
                try pairs.append(arena, .{ e.key_ptr.*, p });
            }
            const got = m.steer(arena, pairs.items) catch |err| return errorAnswer(arena, switch (err) {
                error.TooManyInstances => .conflict,
                error.NoInstances, error.UnknownInstance => .not_found,
                else => .bad_request,
            }, switch (err) {
                error.TooManyInstances => "more than two instances: classic BPF steers between two",
                error.NoInstances => "no instance answers",
                error.UnknownInstance => "no such instance",
                error.Refused => "the instance refused the shares (they must add up to 100)",
                else => @errorName(err),
            });
            return .{ .body = got };
        }
        if (std.mem.eql(u8, path, "/move")) {
            switch (method) {
                .GET => return jsonAnswer(arena, try m.status(arena)),
                .POST => {},
                else => return errorAnswer(arena, .method_not_allowed, "GET, POST"),
            }
            const v = readBody(arena, request, buf) catch return errorAnswer(arena, .bad_request, "the body is JSON: {\"from\": \"blue\", \"to\": \"green\"}");
            if (v != .object) return errorAnswer(arena, .bad_request, "the body is an object");
            var opts: MoveOptions = .{ .from = "", .to = "" };
            var steps: std.ArrayList(u8) = .empty;
            var it = v.object.iterator();
            while (it.next()) |e| {
                const k = e.key_ptr.*;
                const val = e.value_ptr.*;
                if (std.mem.eql(u8, k, "from") or std.mem.eql(u8, k, "to")) {
                    if (val != .string) return errorAnswer(arena, .bad_request, "from and to are names");
                    if (k[0] == 'f') opts.from = val.string else opts.to = val.string;
                } else if (std.mem.eql(u8, k, "steps")) {
                    if (val != .array or val.array.items.len == 0) return errorAnswer(arena, .bad_request, "steps is a list of percents, the last 100");
                    for (val.array.items) |s| {
                        if (s != .integer or s.integer < 0 or s.integer > 100) return errorAnswer(arena, .bad_request, "a step is 0 to 100");
                        try steps.append(arena, @intCast(s.integer));
                    }
                    if (steps.items[steps.items.len - 1] != 100) return errorAnswer(arena, .bad_request, "the last step is 100");
                    opts.steps = steps.items;
                } else {
                    const n: u32 = switch (val) {
                        .integer => |x| std.math.cast(u32, x) orelse return errorAnswer(arena, .bad_request, "a value out of range"),
                        else => return errorAnswer(arena, .bad_request, "values are whole numbers"),
                    };
                    if (std.mem.eql(u8, k, "step_ms")) opts.step_ms = n else if (std.mem.eql(u8, k, "quiet_ms")) opts.quiet_ms = n else if (std.mem.eql(u8, k, "closes_per_second")) opts.closes_per_second = n else if (std.mem.eql(u8, k, "idle_timeout_ms")) opts.idle_timeout_ms = n else return errorAnswer(arena, .bad_request, try std.fmt.allocPrint(arena, "unknown key '{s}'", .{k}));
                }
            }
            if (opts.from.len == 0 or opts.to.len == 0 or std.mem.eql(u8, opts.from, opts.to))
                return errorAnswer(arena, .bad_request, "from and to name two instances");
            m.startMove(opts) catch |err| return errorAnswer(arena, .conflict, switch (err) {
                error.MoveRunning => "a move is running: GET /move, or POST /rollback",
                else => @errorName(err),
            });
            var a = try jsonAnswer(arena, try m.status(arena));
            a.status = .accepted;
            return a;
        }
        if (std.mem.eql(u8, path, "/rollback")) {
            if (method != .POST) return errorAnswer(arena, .method_not_allowed, "POST");
            m.rollback(arena) catch |err| return errorAnswer(arena, .conflict, switch (err) {
                error.NoMove => "no move to roll back",
                error.MoveDone => "the move is done: the old instance is gone",
                error.FromGone => "the old instance does not answer",
                else => @errorName(err),
            });
            return jsonAnswer(arena, try m.status(arena));
        }
        if (std.mem.eql(u8, path, "/")) return .{ .body = "{\"endpoints\": [\"GET /instances\", \"ANY /instances/NAME/ENDPOINT\", \"GET, PUT, PATCH /config\", \"GET, PUT, PATCH /remap\", \"GET, PUT, DELETE /remap/rules/NAME\", \"PUT /steering\", \"POST /move\", \"GET /move\", \"POST /rollback\", \"GET /management-port\"]}\n" };
        return errorAnswer(arena, .not_found, "no such endpoint; GET / lists them");
    }
};
