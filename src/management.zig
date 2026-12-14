//! The management port: stats, and the config and remap rules read and
//! changed over HTTP/1.1 in JSON, on 127.0.0.1 only. There is no
//! credential: whatever can reach the port can change the config. To
//! reach it from elsewhere, a remap rule on the public port forwards to
//! it, and that rule's own guards (allow lists, rules files) decide who
//! may. Every answer is JSON and `Cache-Control: no-store`, so burrow
//! never caches one it forwards.
//!
//!   GET    /                    what is here
//!   GET    /stats               the stats report
//!   GET    /config              the config file, as JSON
//!   GET    /config/effective    every setting in effect, defaults included
//!                               (restart-only keys as burrow started)
//!   PUT    /config              replace the config file
//!   PATCH  /config              change it (RFC 7396 merge patch)
//!   GET    /remap               the remap rules file, as JSON
//!   PUT    /remap               replace it
//!   PATCH  /remap               change it (merge patch: a list is replaced whole)
//!   GET    /remap/rules/NAME    one rule
//!   PUT    /remap/rules/NAME    replace it, or add it after the others
//!   DELETE /remap/rules/NAME    remove it
//!   POST   /reload              read the files again (as SIGHUP)
//!   GET    /instance            which burrow this is: name, pid, sockets, state
//!   POST   /retire              start retiring (`retire.zig`); a JSON body,
//!                               `{}` or {"quiet_ms": N, "closes_per_second": N}
//!   DELETE /retire              stop retiring
//!   GET    /retire              retiring and idle, and what idle waits for
//!   GET    /steering            an instance's client ports' steering
//!   PUT    /steering            {"shares": [P0, P1, ...]}: percent of new
//!                               connections to each socket of the ports'
//!                               reuseport groups, by the order they listened
//!   DELETE /steering            no program: the kernel hashes over them
//!   GET    /migration           the front door (`burrow migrate`) set here
//!   PUT    /migration           {"pid": N}: config writes refused here (409)
//!                               while that process runs; on the socket only
//!   DELETE /migration           writes taken here again
//!
//! A write with `?check` is checked as it would be made and answered with
//! the file's absolute path and the bytes that would be written; nothing
//! is written and nothing changes (the front door's check).
//!
//! A burrow started with `-instance NAME` answers the same API on a Unix
//! socket of its own as well (docs/shared-cache.md, "Management ports"),
//! whose file mode decides who may use it.
//!
//! A change is checked as burrow would load it, written to the file in
//! its own format (ZON or JSON; comments are not kept, the old file is
//! kept as FILE.prev), and only then takes effect (`control.zig`). A
//! request with a body must say it is JSON (`Content-Type:
//! application/json`, or `application/merge-patch+json` for PATCH): a web
//! page cannot send that to another site without the browser asking
//! first, which this port never agrees to. And the Host must be
//! localhost, refusing a name pointed at 127.0.0.1 (DNS rebinding).

const std = @import("std");
const linux = std.os.linux;
const Io = std.Io;
const net = Io.net;
const control = @import("control.zig");
const io_uring = @import("io_uring.zig");
const Control = control.Control;
const doc = @import("doc.zig");
const live = @import("live.zig");
const watchdog = @import("watchdog.zig");
const Deadline = watchdog.Deadline;
const retire = @import("retire.zig");
const steering = @import("steering.zig");

const max_connections = 16;
const max_body = 16 << 20;
/// For a request's head and body, and a response.
const timeout_ms = 30_000;
/// For a connection's next request: longer than a parent pool keeps an
/// idle connection by default (30 s), so a proxy in front closes first.
const idle_ms = 120_000;

/// Which burrow answers: `GET /instance`, on its port and its socket.
pub const Identity = struct {
    /// `-instance NAME`; null for a burrow run without one.
    name: ?[]const u8 = null,
    pid: i32,
    /// The management socket's path, if it has one.
    socket: ?[]const u8 = null,
    /// The TCP management port it holds; 0 for none.
    port: u16 = 0,
    /// The config file, as an absolute path: `burrow migrate` writes to
    /// it for every instance, so they must share it.
    config_file: ?[]const u8 = null,
};

/// `burrow migrate` running as the front door for this burrow
/// (docs/shared-cache.md, "Config writes"): while it is, a change to the
/// config or the remap rules is refused here (409) and made through the
/// front door, which writes the file once and has every instance reload
/// it. Watched through a pidfd: once that process is gone, writes are
/// taken here again.
pub const FrontDoor = struct {
    mutex: Io.Mutex = .init,
    pid: i32 = 0,
    pidfd: linux.fd_t = -1,

    pub fn set(f: *FrontDoor, io: Io, pid: i32) error{NoSuchProcess}!void {
        const rc = linux.pidfd_open(pid, 0);
        if (linux.errno(rc) != .SUCCESS) return error.NoSuchProcess;
        f.mutex.lockUncancelable(io);
        defer f.mutex.unlock(io);
        f.clearLocked();
        f.pid = pid;
        f.pidfd = @intCast(rc);
    }

    pub fn clear(f: *FrontDoor, io: Io) void {
        f.mutex.lockUncancelable(io);
        defer f.mutex.unlock(io);
        f.clearLocked();
    }

    fn clearLocked(f: *FrontDoor) void {
        if (f.pidfd >= 0) _ = linux.close(f.pidfd);
        f.pidfd = -1;
        f.pid = 0;
    }

    /// The front door's pid, if one is set and still running.
    pub fn holder(f: *FrontDoor, io: Io) ?i32 {
        f.mutex.lockUncancelable(io);
        defer f.mutex.unlock(io);
        if (f.pidfd < 0) return null;
        var fds = [_]linux.pollfd{.{ .fd = f.pidfd, .events = linux.POLL.IN, .revents = 0 }};
        const rc = linux.poll(&fds, 1, 0);
        if (linux.errno(rc) == .SUCCESS and rc == 1) {
            f.clearLocked();
            return null;
        }
        return f.pid;
    }
};

pub const Management = struct {
    control: *Control,
    listener: net.Server,
    watchdog: *watchdog.Watchdog,
    identity: *const Identity,
    /// Retiring and idle; null where there is none (tests).
    retire: ?*retire.Retire = null,
    /// An instance's listeners, for `/steering`; null for a burrow run
    /// alone (its ports are its own) and on the TCP port.
    steer: ?*steering.Listeners = null,
    /// Shared by the port and the socket; null in tests.
    front_door: ?*FrontDoor = null,
    /// The instance's Unix socket (not the TCP port): only it may set
    /// the front door, as only it may steer.
    on_socket: bool = false,
    active: std.atomic.Value(u32) = .init(0),
    conns: Io.Group = .init,
    accept_future: ?Io.Future(void) = null,

    /// Listens on 127.0.0.1:`port`, refusing a port another process
    /// holds (see `listen.exclusive`): two burrows sharing it would take
    /// changes at random. A port in use is `error.AddressInUse`.
    pub fn listen(io: Io, port: u16) !net.Server {
        _ = io;
        return @import("listen.zig").exclusive(.{ .ip4 = .loopback(port) }, 128);
    }

    pub fn start(m: *Management, io: Io) !void {
        m.accept_future = try io.concurrent(acceptLoop, .{ m, io });
    }

    /// Stops accepting, and ends the connections open.
    pub fn stop(m: *Management, io: Io) void {
        const ls: net.Stream = .{ .socket = m.listener.socket };
        const shut = if (ls.shutdown(io, .both)) |_| @import("builtin").os.tag == .linux else |_| false;
        if (m.accept_future) |*f| {
            if (shut) f.await(io) else f.cancel(io);
            m.accept_future = null;
        }
        m.listener.deinit(io);
        m.conns.cancel(io);
    }

    fn acceptLoop(m: *Management, io: Io) void {
        io_uring.placeChildrenInTurn(); // on io_uring, connections in turn
        while (true) {
            const stream = m.listener.accept(io) catch |err| switch (err) {
                error.Canceled => return,
                error.ConnectionAborted => continue,
                else => return,
            };
            if (m.active.load(.acquire) >= max_connections) {
                // Busy: answered at once, not queued.
                var wb: [256]u8 = undefined;
                var w = stream.writer(io, &wb);
                w.interface.writeAll("HTTP/1.1 503 Service Unavailable\r\nconnection: close\r\ncontent-length: 0\r\n\r\n") catch {};
                w.interface.flush() catch {};
                stream.close(io);
                continue;
            }
            _ = m.active.fetchAdd(1, .acq_rel);
            if (m.conns.concurrent(io, serveCounted, .{ m, io, stream })) continue else |_| {}
            serveCounted(m, io, stream);
        }
    }

    fn serveCounted(m: *Management, io: Io, stream: net.Stream) void {
        defer _ = m.active.fetchSub(1, .acq_rel);
        defer stream.close(io);
        var deadline: Deadline = .init(io, stream);
        deadline.arm(.header, timeout_ms);
        m.watchdog.register(&deadline);
        defer m.watchdog.unregister(&deadline);
        m.serveConnection(io, stream, &deadline);
    }

    fn serveConnection(m: *Management, io: Io, stream: net.Stream, deadline: *Deadline) void {
        const gpa = m.control.gpa;
        var rbuf: [16 * 1024]u8 = undefined;
        var wbuf: [16 * 1024]u8 = undefined;
        var body_buf: [16 * 1024]u8 = undefined;
        var in = stream.reader(io, &rbuf);
        var out = stream.writer(io, &wbuf);
        var server: std.http.Server = .init(&in.interface, &out.interface);
        var arena_state: std.heap.ArenaAllocator = .init(gpa);
        defer arena_state.deinit();
        var first = true;
        while (true) {
            _ = arena_state.reset(.retain_capacity);
            if (!first) {
                deadline.arm(.idle, idle_ms);
                _ = in.interface.peek(1) catch return;
            }
            first = false;
            deadline.arm(.header, timeout_ms);
            var request = server.receiveHead() catch return;
            deadline.arm(.body, timeout_ms);
            const keep = m.serveRequest(arena_state.allocator(), &request, &body_buf, deadline) catch return;
            if (!keep) return;
        }
    }

    const Answer = struct {
        status: std.http.Status = .ok,
        body: []const u8,
        allow: ?[]const u8 = null,
    };

    fn serveRequest(m: *Management, arena: std.mem.Allocator, request: *std.http.Server.Request, body_buf: []u8, deadline: *Deadline) !bool {
        const ans = m.answer(arena, request, body_buf) catch |err| switch (err) {
            error.OutOfMemory => Answer{ .status = .internal_server_error, .body = "{\"error\": \"out of memory\"}\n" },
            error.BodyTooLarge => Answer{ .status = .payload_too_large, .body = "{\"error\": \"the body is too large\"}\n" },
            else => return err,
        };
        var headers: [3]std.http.Header = undefined;
        var n: usize = 0;
        headers[n] = .{ .name = "Content-Type", .value = "application/json" };
        n += 1;
        headers[n] = .{ .name = "Cache-Control", .value = "no-store" };
        n += 1;
        if (ans.allow) |a| {
            headers[n] = .{ .name = "Allow", .value = a };
            n += 1;
        }
        const keep = request.head.keep_alive;
        deadline.arm(.write, timeout_ms);
        try request.respond(ans.body, .{ .status = ans.status, .keep_alive = keep, .extra_headers = headers[0..n] });
        return keep;
    }

    fn answer(m: *Management, arena: std.mem.Allocator, request: *std.http.Server.Request, body_buf: []u8) !Answer {
        const head = request.head;
        if (!localHost(request)) return errorAnswer(arena, .misdirected_request, "the Host must be localhost, 127.0.0.1 or [::1]");
        const target = head.target;
        const path = target[0 .. std.mem.indexOfScalar(u8, target, '?') orelse target.len];
        const method = head.method;
        const c = m.control;

        if (std.mem.eql(u8, path, "/")) {
            if (method != .GET and method != .HEAD) return notAllowed(arena, "GET, HEAD");
            return .{ .body = index };
        }
        if (std.mem.eql(u8, path, "/stats")) {
            if (method != .GET and method != .HEAD) return notAllowed(arena, "GET, HEAD");
            return .{ .body = try c.handler.statsJson(arena) };
        }
        if (std.mem.eql(u8, path, "/instance")) {
            if (method != .GET and method != .HEAD) return notAllowed(arena, "GET, HEAD");
            const id = m.identity;
            var out: std.Io.Writer.Allocating = .init(arena);
            try std.json.Stringify.value(.{
                .name = id.name,
                .pid = id.pid,
                .management_socket = id.socket,
                .management_port = if (id.port == 0) null else @as(?u16, id.port),
                .cache_protocol = @import("cache_proto.zig").version,
                .state = if (m.retire) |r| @tagName(r.report().state) else "serving",
                .listened_ms = if (m.steer) |l| @as(?i64, l.listened_ms) else null,
                .config_file = id.config_file,
                .front_door_pid = if (m.front_door) |f| f.holder(c.io) else null,
            }, .{ .whitespace = .indent_2 }, &out.writer);
            try out.writer.writeByte('\n');
            return .{ .body = out.written() };
        }
        if (std.mem.eql(u8, path, "/retire")) {
            const r = m.retire orelse return errorAnswer(arena, .not_found, "no retiring here");
            switch (method) {
                .GET, .HEAD => {},
                .POST => {
                    const v = switch (try readJson(arena, request, body_buf, false)) {
                        .ok => |v| v,
                        .failed => |a| return a,
                    };
                    var opts: retire.Options = .{};
                    if (v == .object) {
                        var it = v.object.iterator();
                        while (it.next()) |e| {
                            const field: *u32 = if (std.mem.eql(u8, e.key_ptr.*, "quiet_ms"))
                                &opts.quiet_ms
                            else if (std.mem.eql(u8, e.key_ptr.*, "closes_per_second"))
                                &opts.closes_per_second
                            else
                                return errorAnswer(arena, .bad_request, try std.fmt.allocPrint(arena, "unknown key '{s}': quiet_ms or closes_per_second", .{e.key_ptr.*}));
                            field.* = switch (e.value_ptr.*) {
                                .integer => |n| std.math.cast(u32, n) orelse return errorAnswer(arena, .bad_request, "a value out of range"),
                                else => return errorAnswer(arena, .bad_request, "values are whole numbers"),
                            };
                        }
                    } else if (v != .null) return errorAnswer(arena, .bad_request, "the body is an object: {} or {\"quiet_ms\": N, \"closes_per_second\": N}");
                    r.start(opts);
                },
                .DELETE => r.clear(),
                else => return notAllowed(arena, "GET, HEAD, POST, DELETE"),
            }
            var out: std.Io.Writer.Allocating = .init(arena);
            try std.json.Stringify.value(r.report(), .{ .whitespace = .indent_2 }, &out.writer);
            try out.writer.writeByte('\n');
            return .{ .body = out.written() };
        }
        if (std.mem.eql(u8, path, "/steering")) {
            const l = m.steer orelse return errorAnswer(arena, .conflict, "no steering here: an instance's management socket has it (-instance)");
            switch (method) {
                .GET, .HEAD => {},
                .PUT => {
                    const v = switch (try readJson(arena, request, body_buf, false)) {
                        .ok => |v| v,
                        .failed => |a| return a,
                    };
                    const list = if (v == .object) v.object.get("shares") else null;
                    if (list == null or list.? != .array or (v.object.count() != 1))
                        return errorAnswer(arena, .bad_request, "the body is {\"shares\": [P0, P1, ...]}, percents adding up to 100");
                    var shares: [steering.max_sockets]u8 = undefined;
                    if (list.?.array.items.len > shares.len) return errorAnswer(arena, .bad_request, "too many shares");
                    for (list.?.array.items, 0..) |item, i| shares[i] = switch (item) {
                        .integer => |n| std.math.cast(u8, n) orelse return errorAnswer(arena, .bad_request, "a share is 0 to 100"),
                        else => return errorAnswer(arena, .bad_request, "a share is a whole number"),
                    };
                    l.set(m.control.io, shares[0..list.?.array.items.len]) catch |err| return errorAnswer(arena, switch (err) {
                        error.AttachFailed, error.DetachFailed => .internal_server_error,
                        else => .bad_request,
                    }, switch (err) {
                        error.SharesNotHundred => "the shares must add up to 100",
                        error.NoShares => "no shares",
                        error.TooManySockets => "too many shares",
                        error.AttachFailed, error.DetachFailed => "the kernel refused the program",
                    });
                },
                .DELETE => l.clear(m.control.io) catch return errorAnswer(arena, .internal_server_error, "the kernel refused to take the program away"),
                else => return notAllowed(arena, "GET, HEAD, PUT, DELETE"),
            }
            var cur: [steering.max_sockets]u8 = undefined;
            // As numbers: JSON would write bytes as a string.
            var nums: [steering.max_sockets]u32 = undefined;
            const shown: ?[]const u32 = if (l.current(m.control.io, &cur)) |got| blk: {
                for (got, 0..) |p, i| nums[i] = p;
                break :blk nums[0..got.len];
            } else null;
            var out: std.Io.Writer.Allocating = .init(arena);
            try std.json.Stringify.value(.{
                .shares = shown,
                .listened_ms = l.listened_ms,
            }, .{ .whitespace = .indent_2 }, &out.writer);
            try out.writer.writeByte('\n');
            return .{ .body = out.written() };
        }
        if (std.mem.eql(u8, path, "/migration")) {
            const f = m.front_door orelse return errorAnswer(arena, .not_found, "no front door here");
            switch (method) {
                .GET, .HEAD => {},
                .PUT, .DELETE => {
                    if (!m.on_socket) return errorAnswer(arena, .conflict, "the front door is set on an instance's management socket (-instance)");
                    if (method == .DELETE) f.clear(c.io) else {
                        const v = switch (try readJson(arena, request, body_buf, false)) {
                            .ok => |v| v,
                            .failed => |a| return a,
                        };
                        const pid_v = if (v == .object and v.object.count() == 1) v.object.get("pid") else null;
                        const pid = if (pid_v != null and pid_v.? == .integer) std.math.cast(i32, pid_v.?.integer) else null;
                        f.set(c.io, pid orelse return errorAnswer(arena, .bad_request, "the body is {\"pid\": N}, burrow migrate's pid")) catch
                            return errorAnswer(arena, .bad_request, "no such process");
                    }
                },
                else => return notAllowed(arena, "GET, HEAD, PUT, DELETE"),
            }
            var out: std.Io.Writer.Allocating = .init(arena);
            try std.json.Stringify.value(.{ .front_door_pid = f.holder(c.io) }, .{ .whitespace = .indent_2 }, &out.writer);
            try out.writer.writeByte('\n');
            return .{ .body = out.written() };
        }
        if (std.mem.eql(u8, path, "/reload")) {
            if (method != .POST) return notAllowed(arena, "POST");
            return outcomeAnswer(arena, c.reloadFiles(arena));
        }
        if (std.mem.eql(u8, path, "/config/effective")) {
            if (method != .GET and method != .HEAD) return notAllowed(arena, "GET, HEAD");
            const l = c.handler.acquire();
            defer l.release();
            var out: std.Io.Writer.Allocating = .init(arena);
            var eff = live.inEffect(c.running, &l.cfg);
            // The port it holds: -management-port overrides the file's.
            eff.management_port = m.identity.port;
            try std.json.Stringify.value(eff, .{ .whitespace = .indent_2 }, &out.writer);
            try out.writer.writeByte('\n');
            return .{ .body = out.written() };
        }
        // `?check`: a change checked as it would be made, its file's bytes
        // answered, nothing written (`burrow migrate`'s front door writes).
        const mode: Control.Mode = if (queryHas(target, "check")) .check else .apply;
        const writing = mode == .apply and (method == .PUT or method == .PATCH or method == .DELETE);
        const is_file = std.mem.eql(u8, path, "/config") or std.mem.eql(u8, path, "/remap") or std.mem.startsWith(u8, path, "/remap/rules/");
        if (writing and is_file) if (m.front_door) |f| if (f.holder(c.io)) |pid| {
            return errorAnswer(arena, .conflict, try std.fmt.allocPrint(arena, "a migration is running: change the config through burrow migrate's front door (pid {d}), which writes it once for every instance", .{pid}));
        };
        const target_file: ?Control.Target = if (std.mem.eql(u8, path, "/config"))
            .config
        else if (std.mem.eql(u8, path, "/remap"))
            .remap
        else
            null;
        if (target_file) |t| switch (method) {
            .GET, .HEAD => return switch (c.show(arena, t)) {
                .ok => |s| .{ .body = s.json },
                .failed => |o| outcomeAnswer(arena, o),
            },
            .PUT, .PATCH => {
                const v = switch (try readJson(arena, request, body_buf, method == .PATCH)) {
                    .ok => |v| v,
                    .failed => |a| return a,
                };
                return outcomeAnswer(arena, c.editMode(arena, t, if (method == .PUT) .{ .replace = v } else .{ .merge = v }, mode));
            },
            else => return notAllowed(arena, "GET, HEAD, PUT, PATCH"),
        };
        const rules_prefix = "/remap/rules/";
        if (std.mem.startsWith(u8, path, rules_prefix) and path.len > rules_prefix.len) {
            const name = try percentDecode(arena, path[rules_prefix.len..]);
            switch (method) {
                .GET, .HEAD => {
                    const shown = switch (c.show(arena, .remap)) {
                        .ok => |s| s,
                        .failed => |o| return outcomeAnswer(arena, o),
                    };
                    return switch (control.showRule(arena, shown.json, name)) {
                        .ok => |json| .{ .body = json },
                        .failed => |o| outcomeAnswer(arena, o),
                    };
                },
                .PUT => {
                    const v = switch (try readJson(arena, request, body_buf, false)) {
                        .ok => |v| v,
                        .failed => |a| return a,
                    };
                    return outcomeAnswer(arena, c.editMode(arena, .remap, .{ .put_rule = .{ .name = name, .rule = v } }, mode));
                },
                .DELETE => return outcomeAnswer(arena, c.editMode(arena, .remap, .{ .delete_rule = name }, mode)),
                else => return notAllowed(arena, "GET, HEAD, PUT, DELETE"),
            }
        }
        return errorAnswer(arena, .not_found, "no such endpoint; GET / lists them");
    }

    const index =
        \\{
        \\  "endpoints": [
        \\    "GET /stats",
        \\    "GET /config", "GET /config/effective", "PUT /config", "PATCH /config",
        \\    "GET /remap", "PUT /remap", "PATCH /remap",
        \\    "GET /remap/rules/NAME", "PUT /remap/rules/NAME", "DELETE /remap/rules/NAME",
        \\    "POST /reload",
        \\    "GET /instance",
        \\    "POST /retire", "DELETE /retire", "GET /retire",
        \\    "GET /steering", "PUT /steering", "DELETE /steering",
        \\    "GET /migration", "PUT /migration", "DELETE /migration"
        \\  ]
        \\}
        \\
    ;
};

const JsonBody = union(enum) { ok: std.json.Value, failed: Management.Answer };

/// The request's body, which must say it is JSON, parsed.
fn readJson(arena: std.mem.Allocator, request: *std.http.Server.Request, body_buf: []u8, patch: bool) !JsonBody {
    const ct = request.head.content_type orelse "";
    const media = std.mem.trim(u8, ct[0 .. std.mem.indexOfScalar(u8, ct, ';') orelse ct.len], " ");
    const json = std.ascii.eqlIgnoreCase(media, "application/json") or
        (patch and std.ascii.eqlIgnoreCase(media, "application/merge-patch+json"));
    if (!json) return .{ .failed = try errorAnswer(arena, .unsupported_media_type, if (patch)
        "the body must be application/json or application/merge-patch+json"
    else
        "the body must be application/json") };
    const reader = request.readerExpectContinue(body_buf) catch return error.ReadFailed;
    const bytes = reader.allocRemaining(arena, .limited(max_body)) catch |err| switch (err) {
        error.StreamTooLong => return error.BodyTooLarge,
        error.OutOfMemory => return error.OutOfMemory,
        else => return error.ReadFailed,
    };
    var diag: doc.Diagnostic = .{};
    const v = doc.read(arena, .json, bytes, &diag) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        error.InvalidDocument => return .{ .failed = try errorAnswer(arena, .bad_request, diag.message) },
    };
    return .{ .ok = v };
}

/// Whether the request's Host is this machine by address or as
/// localhost (any port, or none).
fn localHost(request: *const std.http.Server.Request) bool {
    var it = request.iterateHeaders();
    while (it.next()) |h| {
        if (!std.ascii.eqlIgnoreCase(h.name, "host")) continue;
        return isLocalHost(h.value);
    }
    return false;
}

fn isLocalHost(value: []const u8) bool {
    const host = if (std.mem.startsWith(u8, value, "["))
        value[0 .. (std.mem.indexOfScalar(u8, value, ']') orelse return false) + 1]
    else
        value[0 .. std.mem.lastIndexOfScalar(u8, value, ':') orelse value.len];
    return std.ascii.eqlIgnoreCase(host, "localhost") or std.mem.eql(u8, host, "127.0.0.1") or std.mem.eql(u8, host, "[::1]");
}

test isLocalHost {
    try std.testing.expect(isLocalHost("127.0.0.1:9900"));
    try std.testing.expect(isLocalHost("localhost"));
    try std.testing.expect(isLocalHost("LocalHost:1"));
    try std.testing.expect(isLocalHost("[::1]:9900"));
    try std.testing.expect(!isLocalHost("evil.example.com:9900"));
    try std.testing.expect(!isLocalHost("127.0.0.1.evil.example.com"));
    try std.testing.expect(!isLocalHost(""));
}

/// Whether `target`'s query has `name` (`?check`, `?check=1`, `?a&check`).
fn queryHas(target: []const u8, name: []const u8) bool {
    const q = target[(std.mem.indexOfScalar(u8, target, '?') orelse return false) + 1 ..];
    var it = std.mem.splitScalar(u8, q, '&');
    while (it.next()) |part| {
        const key = part[0 .. std.mem.indexOfScalar(u8, part, '=') orelse part.len];
        if (std.mem.eql(u8, key, name)) return true;
    }
    return false;
}

test queryHas {
    try std.testing.expect(queryHas("/config?check", "check"));
    try std.testing.expect(queryHas("/config?a=1&check=1", "check"));
    try std.testing.expect(!queryHas("/config", "check"));
    try std.testing.expect(!queryHas("/config?checked", "check"));
}

fn percentDecode(arena: std.mem.Allocator, s: []const u8) ![]const u8 {
    const out = try arena.dupe(u8, s);
    return std.Uri.percentDecodeInPlace(out);
}

fn notAllowed(arena: std.mem.Allocator, allow: []const u8) !Management.Answer {
    var a = try errorAnswer(arena, .method_not_allowed, "method not allowed here");
    a.allow = allow;
    return a;
}

fn errorAnswer(arena: std.mem.Allocator, status: std.http.Status, message: []const u8) !Management.Answer {
    var out: std.Io.Writer.Allocating = .init(arena);
    try std.json.Stringify.value(.{ .@"error" = message }, .{}, &out.writer);
    try out.writer.writeByte('\n');
    return .{ .status = status, .body = out.written() };
}

fn outcomeAnswer(arena: std.mem.Allocator, o: Control.Outcome) !Management.Answer {
    if (o.status != 200) return errorAnswer(arena, @fromBackingInt(@intCast(o.status)), o.message);
    var out: std.Io.Writer.Allocating = .init(arena);
    if (o.bytes) |bytes| {
        try std.json.Stringify.value(.{
            .changed = o.changed,
            .message = o.message,
            .path = o.path,
            .bytes = bytes,
            .restart_required = o.restart_required,
            .rules = o.rules,
        }, .{ .whitespace = .indent_2 }, &out.writer);
        try out.writer.writeByte('\n');
        return .{ .body = out.written() };
    }
    try std.json.Stringify.value(.{
        .changed = o.changed,
        .message = o.message,
        .written = o.written,
        .restart_required = o.restart_required,
        .rules = o.rules,
    }, .{ .whitespace = .indent_2 }, &out.writer);
    try out.writer.writeByte('\n');
    return .{ .body = out.written() };
}
