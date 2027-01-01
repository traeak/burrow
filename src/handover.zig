//! A running burrow handing over to its successor (docs/fast-restart.md,
//! step 1). On SIGUSR2 the running burrow starts the successor itself:
//! the same binary path (as it was at start, so a binary replaced since is
//! the one run) and arguments, with its listening sockets passed as
//! systemd passes them (`LISTEN_FDS`, `listen.Passed`), and one end of a
//! socket pair, the channel, as `BURROW_HANDOVER_FD`.
//!
//! The successor, set up but not yet accepting, says `ready`. From then
//! on the old burrow sends it every invalidation it makes (`drop`), and
//! answers it only once the successor has dropped the key too (`ok`):
//! otherwise the successor's memory or disk could serve what was
//! invalidated (RFC 9111 §4.4). It then says `go`; the successor accepts
//! on the passed sockets and says `serving`. Only then does the old
//! burrow stop accepting and drain, as at a stop; the port never closes.
//!
//! The stores (step 4) are passed too: their files, opened and locked
//! (`BURROW_HANDOVER_STORES`), each with its table's memfd
//! (docs/index-size.md, step 6), and a page of memory both share
//! (`Limits`, `BURROW_HANDOVER_LIMITS`). Once the successor serves, the
//! old burrow freezes them (what is queued is written, the table sealed
//! and let go, or else a checkpoint, then nothing more) and says `stores`; the successor's tier opens them then
//! (`DiskSlot`), as the old burrow drains. The successor publishes each
//! store's write limit in the page before it writes over a record, and
//! the old burrow checks its reads against it: a record overwritten is a
//! miss, or a response cut short, as within one burrow.
//!
//! A successor that ends, or does not say `serving` in time, is killed,
//! and the old burrow goes on as before: it froze nothing yet. One that
//! dies later, while the old burrow drains (the channel ends, and it had
//! not said `stopping`), is taken over from: the old burrow, whose
//! listening sockets are still open, accepts again (`main`).
//!
//! The channel carries lines: `ready`, `go`, `serving`, `stores`,
//! `stopping`, `drop\tCACHE\tKEY` and `ok`.
//! Neither a cache name nor a key holds a tab or a newline (a key is a
//! method and a URL, which cannot).
//!
//! Linux-only: off Linux, starting a successor, mapping limits, resolving
//! its path, or adopting passed stores returns error.Unsupported. No
//! predecessor channel is adopted.

const std = @import("std");
const Io = std.Io;
const linux = std.os.linux;
const builtin = @import("builtin");
const cast = @import("cast").cast;

/// Fast restart needs Linux memfds and the fork/exec descriptor protocol.
pub const supported = builtin.os.tag == .linux;
const WriteLimits = @import("disk/store.zig").WriteLimits;

pub const env_fd = "BURROW_HANDOVER_FD";
/// The stores passed: a line each, `FD\tSLOT\tTABLE\tPATH`, TABLE the
/// table's memfd or `-` (`PassedStores`).
pub const env_stores = "BURROW_HANDOVER_STORES";
/// The memfd of the write limits (`Limits`).
pub const env_limits = "BURROW_HANDOVER_LIMITS";

/// A page of memory two burrows share across a hand-over: a store's write
/// limits in each slot (by seq and by position), published by the
/// successor, which writes the store, and read by the burrow handing over,
/// which still reads it. Never unmapped: a reader may hold a slot to the
/// end.
pub const Limits = struct {
    fd: linux.fd_t,
    slots: []WriteLimits,

    pub const len = 4096;
    pub const max_slots = len / @sizeOf(WriteLimits);

    comptime {
        std.debug.assert(max_stores <= max_slots);
    }

    /// A new page (the burrow handing over), zeroed: no limit.
    pub fn create() error{ SystemResources, Unsupported }!Limits {
        if (!supported) return error.Unsupported;
        const rc = linux.memfd_create("burrow-limits", linux.MFD.CLOEXEC);
        if (linux.errno(rc) != .SUCCESS) return error.SystemResources;
        const fd: linux.fd_t = cast(linux.fd_t, rc);
        errdefer _ = linux.close(fd);
        if (linux.errno(linux.ftruncate(fd, len)) != .SUCCESS) return error.SystemResources;
        return .{ .fd = fd, .slots = try map(fd) };
    }

    fn map(fd: linux.fd_t) error{ SystemResources, Unsupported }![]WriteLimits {
        if (!supported) return error.Unsupported;
        const addr = linux.mmap(null, len, .{ .READ = true, .WRITE = true }, .{ .TYPE = .SHARED }, fd, 0);
        if (linux.errno(addr) != .SUCCESS) return error.SystemResources;
        const p: [*]WriteLimits = @ptrFromInt(addr);
        return p[0..max_slots];
    }
};

/// The most stores passed: the child moves what it is passed from
/// `high_base` on down to 3 on, which must not reach `high_base`.
pub const max_stores = 64;
const max_listeners = 16;
const high_base = 256;

comptime {
    // The listeners, the channel, the page, the stores and their tables.
    std.debug.assert(3 + max_listeners + 2 + 2 * max_stores < high_base);
}

/// A store to pass: its file's descriptor, its table's memfd (null: none
/// passed) and its path in the config.
pub const StoreFd = struct { fd: linux.fd_t, path: []const u8, table: ?linux.fd_t = null };

/// The successor's side: the stores the burrow handing over passed.
pub const PassedStores = struct {
    entries: []Entry,
    /// The burrow handing over froze them (said `stores`), or ended: they
    /// may be opened.
    frozen: Io.Event = .unset,

    pub const Entry = struct {
        path: []const u8,
        fd: ?linux.fd_t,
        limit: *WriteLimits,
        table: ?linux.fd_t = null,
    };

    /// What `env` passes, if anything.
    pub fn fromEnv(arena: std.mem.Allocator, env: *const std.process.Environ.Map) !?PassedStores {
        const text = env.get(env_stores) orelse return null;
        if (!supported) return error.Unsupported;
        const lfd = std.fmt.parseInt(linux.fd_t, env.get(env_limits) orelse return error.NoLimits, 10) catch return error.NoLimits;
        _ = linux.fcntl(lfd, linux.F.SETFD, linux.FD_CLOEXEC);
        const slots = Limits.map(lfd) catch |err| {
            _ = linux.close(lfd);
            return err;
        };
        // The mapping stays.
        _ = linux.close(lfd);
        var entries: std.ArrayList(Entry) = .empty;
        var lines = std.mem.tokenizeScalar(u8, text, '\n');
        while (lines.next()) |line| {
            var parts = std.mem.splitScalar(u8, line, '\t');
            const fd = std.fmt.parseInt(linux.fd_t, parts.first(), 10) catch return error.BadStores;
            const slot = std.fmt.parseInt(u32, parts.next() orelse return error.BadStores, 10) catch return error.BadStores;
            if (Limits.max_slots <= slot) return error.BadStores;
            const table_text = parts.next() orelse return error.BadStores;
            const table: ?linux.fd_t = if (std.mem.eql(u8, table_text, "-")) null else std.fmt.parseInt(linux.fd_t, table_text, 10) catch return error.BadStores;
            _ = linux.fcntl(fd, linux.F.SETFD, linux.FD_CLOEXEC);
            if (table) |t| _ = linux.fcntl(t, linux.F.SETFD, linux.FD_CLOEXEC);
            try entries.append(arena, .{ .path = try arena.dupe(u8, parts.rest()), .fd = fd, .limit = &slots[slot], .table = table });
        }
        return .{ .entries = entries.items };
    }

    /// The store passed for `path`, taken (once): its file, the slot to
    /// publish its write limit in, and its table's memfd if passed.
    pub fn take(ps: *PassedStores, path: []const u8) ?struct { file: Io.File, limit: *WriteLimits, table: ?linux.fd_t } {
        for (ps.entries) |*e| if (e.fd != null and std.mem.eql(u8, e.path, path)) {
            const fd = e.fd.?;
            e.fd = null;
            const table = e.table;
            e.table = null;
            return .{ .file = .{ .handle = fd, .flags = .{ .nonblocking = false } }, .limit = e.limit, .table = table };
        };
        return null;
    }

    /// Whether a store was passed for `path` (taken or not).
    pub fn has(ps: *const PassedStores, path: []const u8) bool {
        for (ps.entries) |e| if (std.mem.eql(u8, e.path, path)) return true;
        return false;
    }

    /// Closes the stores passed whose path `keep` does not return true
    /// for (the config has no such store).
    pub fn closeOthers(ps: *PassedStores, ctx: anytype, keep: fn (@TypeOf(ctx), []const u8) bool) void {
        if (!supported) return;
        for (ps.entries) |*e| if (e.fd) |fd| if (!keep(ctx, e.path)) {
            _ = linux.close(fd);
            e.fd = null;
            if (e.table) |t| _ = linux.close(t);
            e.table = null;
        };
    }
};

/// The path this process was started by (`argv0`), made absolute
/// without following links: a successor started from it runs what is
/// there then, a binary replaced since, or a link moved to another.
/// A bare name is looked up in `PATH`.
pub fn selfPath(io: Io, arena: std.mem.Allocator, argv0: []const u8, env: *const std.process.Environ.Map) ![:0]const u8 {
    if (!supported) return error.Unsupported;
    if (std.mem.indexOfScalar(u8, argv0, '/') != null) {
        if (std.fs.path.isAbsolute(argv0)) return arena.dupeSentinel(u8, argv0, 0);
        const cwd = try std.process.currentPathAlloc(io, arena);
        return std.fs.path.joinZ(arena, &.{ cwd, argv0 });
    }
    var dirs = std.mem.tokenizeScalar(u8, env.get("PATH") orelse "", ':');
    while (dirs.next()) |d| {
        const full = try std.fs.path.joinZ(arena, &.{ d, argv0 });
        if (linux.errno(linux.access(full, linux.X_OK)) == .SUCCESS) return if (std.fs.path.isAbsolute(full)) full else error.NoSelfPath;
    }
    return error.NoSelfPath;
}

/// Tests: starts a successor by fork(2), the control of "starting a
/// successor copies no memory".
pub var test_fork = false;

/// A program to start, and the files it gets as 3, 4, ....
const Program = struct {
    exe: [*:0]const u8,
    argv: [*:null]const ?[*:0]const u8,
    envp: [*:null]const ?[*:0]const u8,
    files: []const linux.fd_t,
    /// "LISTEN_PID=" and room for the id, one of `envp`.
    pid_var: [:0]u8,

    /// In the child: only system calls until the exec. Returns if that
    /// fails.
    fn exec(p: *const Program) void {
        for (p.files, 0..) |fd, i| _ = linux.dup2(fd, cast(linux.fd_t, 3 + i));
        const digits = std.fmt.bufPrint(p.pid_var["LISTEN_PID=".len..], "{d}", .{linux.getpid()}) catch unreachable;
        p.pid_var["LISTEN_PID=".len + digits.len] = 0;
        _ = linux.execve(p.exe, p.argv, p.envp);
    }
};

/// Starts `program` without copying this process: the child runs in its
/// memory, on a stack of its own, and this thread waits until the exec
/// (CLONE_VM and CLONE_VFORK, as posix_spawn(3)). fork(2) copies the page
/// tables, tens of MiB with a cache of 16 GiB, and each page written
/// after it faults once: requests wait for both.
fn startProcess(program: Program) error{SystemResources}!linux.pid_t {
    if (test_fork) {
        const rc = linux.fork();
        if (linux.errno(rc) != .SUCCESS) return error.SystemResources;
        if (rc == 0) {
            program.exec();
            linux.exit(127);
        }
        return cast(linux.pid_t, rc);
    }
    const stack = std.posix.mmap(null, 256 << 10, .{ .READ = true, .WRITE = true }, .{ .TYPE = .PRIVATE, .ANONYMOUS = true }, -1, 0) catch return error.SystemResources;
    defer std.posix.munmap(stack);
    // No signal handler may run in the child, which would change this
    // process's memory: all are blocked until it has none.
    const all = linux.sigfillset();
    var child: Child = .{ .program = &program, .mask = undefined };
    _ = linux.sigprocmask(linux.SIG.BLOCK, &all, &child.mask);
    defer _ = linux.sigprocmask(linux.SIG.SETMASK, &child.mask, null);
    const rc = linux.clone(Child.run, @intFromPtr(stack.ptr) + stack.len, linux.CLONE.VM | linux.CLONE.VFORK | cast(u32, @backingInt(linux.SIG.CHLD)), @intFromPtr(&child), null, 0, null);
    if (linux.errno(rc) != .SUCCESS) return error.SystemResources;
    return cast(linux.pid_t, rc);
}

const Child = struct {
    program: *const Program,
    /// The signals blocked before, and in the program.
    mask: linux.sigset_t,

    fn run(arg: usize) callconv(.c) u8 {
        const c: *const Child = @ptrFromInt(arg);
        // As the exec does: a handler becomes the default, what is ignored
        // stays so. The handlers are the child's own (no CLONE_SIGHAND).
        for (1..linux.NSIG) |n| {
            const sig: linux.SIG = @fromBackingInt(@intCast(n));
            if (sig == .KILL or sig == .STOP) continue;
            var act: linux.Sigaction = undefined;
            if (linux.errno(linux.sigaction(sig, null, &act)) != .SUCCESS) continue;
            if (act.handler.handler == linux.SIG.DFL or act.handler.handler == linux.SIG.IGN) continue;
            act = .{ .handler = .{ .handler = linux.SIG.DFL }, .mask = linux.sigemptyset(), .flags = 0 };
            _ = linux.sigaction(sig, &act, null);
        }
        _ = linux.sigprocmask(linux.SIG.SETMASK, &c.mask, null);
        c.program.exec();
        return 127;
    }
};

/// The old burrow's side: the successor it started.
pub const Successor = struct {
    io: Io,
    pid: linux.pid_t,
    file: Io.File,
    mutex: Io.Mutex = .init,
    cond: Io.Condition = .init,
    /// Under `mutex`.
    ready: bool = false,
    serving: bool = false,
    /// It was told to stop: its end is no death.
    stopping: bool = false,
    ended: bool = false,
    /// `finish` or `kill` called: nothing more is written.
    closed: bool = false,
    acks: u64 = 0,
    sent: u64 = 0,
    reader: ?Io.Future(void) = null,
    wbuf: [4096]u8 = undefined,

    pub const StartError = error{ SystemResources, TooManySockets, OutOfMemory, Unsupported };

    /// Starts the successor: `exe` with `args`, the environment `env`
    /// plus the listening sockets `listeners`, the channel, and the
    /// stores `stores` with the page `limits` (slot i for `stores[i]`).
    pub fn start(s: *Successor, io: Io, arena: std.mem.Allocator, exe: [:0]const u8, args: []const [:0]const u8, env: *const std.process.Environ.Map, listeners: []const linux.fd_t, stores: []const StoreFd, limits: ?Limits) StartError!void {
        if (!supported) return error.Unsupported;
        if (max_listeners < listeners.len or max_stores < stores.len) return error.TooManySockets;
        var pair: [2]linux.fd_t = undefined;
        if (linux.errno(linux.socketpair(linux.AF.UNIX, linux.SOCK.STREAM | linux.SOCK.CLOEXEC, 0, &pair)) != .SUCCESS) return error.SystemResources;
        errdefer for (pair) |fd| {
            _ = linux.close(fd);
        };
        // Out of the way of 3, 4, ..., where the child puts them: the
        // listeners, the channel, then the page, the stores and the tables
        // passed.
        const n = listeners.len;
        const with_stores = limits != null and 0 < stores.len;
        var tables: usize = 0;
        for (stores) |st| tables += cast(usize, @intFromBool(st.table != null));
        const total = n + 1 + if (with_stores) 1 + stores.len + tables else 0;
        const high = try arena.alloc(linux.fd_t, total);
        var made: usize = 0;
        defer for (high[0..made]) |fd| {
            _ = linux.close(fd);
        };
        for (listeners) |fd| {
            high[made] = try dupHigh(fd);
            made += 1;
        }
        high[made] = try dupHigh(pair[1]);
        made += 1;
        if (with_stores) {
            high[made] = try dupHigh(limits.?.fd);
            made += 1;
            for (stores) |st| {
                high[made] = try dupHigh(st.fd);
                made += 1;
            }
            for (stores) |st| if (st.table) |t| {
                high[made] = try dupHigh(t);
                made += 1;
            };
        }

        const argv = try arena.allocSentinel(?[*:0]const u8, args.len, null);
        for (args, argv) |a, *p| p.* = a.ptr;
        // The environment, but for what is set here.
        var envs: std.ArrayList(?[*:0]const u8) = .empty;
        var it = env.iterator();
        while (it.next()) |e| {
            const k = e.key_ptr.*;
            if (std.mem.eql(u8, k, "LISTEN_FDS") or std.mem.eql(u8, k, "LISTEN_PID") or std.mem.eql(u8, k, "LISTEN_FDNAMES") or std.mem.eql(u8, k, env_fd) or std.mem.eql(u8, k, env_stores) or std.mem.eql(u8, k, env_limits)) continue;
            try envs.append(arena, try std.fmt.allocPrintSentinel(arena, "{s}={s}", .{ k, e.value_ptr.* }, 0));
        }
        try envs.append(arena, try std.fmt.allocPrintSentinel(arena, "LISTEN_FDS={d}", .{n}, 0));
        try envs.append(arena, try std.fmt.allocPrintSentinel(arena, "{s}={d}", .{ env_fd, 3 + n }, 0));
        if (with_stores) {
            try envs.append(arena, try std.fmt.allocPrintSentinel(arena, "{s}={d}", .{ env_limits, 3 + n + 1 }, 0));
            var text: std.Io.Writer.Allocating = .init(arena);
            text.writer.print("{s}=", .{env_stores}) catch return error.OutOfMemory;
            var table_at = 3 + n + 2 + stores.len;
            for (stores, 0..) |st, i| {
                text.writer.print("{d}\t{d}\t", .{ 3 + n + 2 + i, i }) catch return error.OutOfMemory;
                if (st.table != null) {
                    text.writer.print("{d}", .{table_at}) catch return error.OutOfMemory;
                    table_at += 1;
                } else text.writer.writeAll("-") catch return error.OutOfMemory;
                text.writer.print("\t{s}\n", .{st.path}) catch return error.OutOfMemory;
            }
            try envs.append(arena, try arena.dupeSentinel(u8, text.written(), 0));
        }
        // Filled in by the child, with its own id.
        const pid_var = try arena.allocSentinel(u8, "LISTEN_PID=".len + 20, 0);
        @memcpy(pid_var[0.."LISTEN_PID=".len], "LISTEN_PID=");
        try envs.append(arena, pid_var.ptr);
        try envs.append(arena, null);
        const envp: [*:null]const ?[*:0]const u8 = @ptrCast(envs.items.ptr);

        const pid = try startProcess(.{ .exe = exe.ptr, .argv = argv.ptr, .envp = envp, .files = high, .pid_var = pid_var });
        _ = linux.close(pair[1]);
        s.* = .{ .io = io, .pid = pid, .file = .{ .handle = pair[0], .flags = .{ .nonblocking = false } } };
        s.reader = io.concurrent(readLoop, .{s}) catch {
            s.kill();
            return error.SystemResources;
        };
    }

    fn dupHigh(fd: linux.fd_t) error{ SystemResources, Unsupported }!linux.fd_t {
        if (!supported) return error.Unsupported;
        const rc = linux.fcntl(fd, linux.F.DUPFD_CLOEXEC, high_base);
        if (linux.errno(rc) != .SUCCESS) return error.SystemResources;
        return cast(linux.fd_t, rc);
    }

    fn readLoop(s: *Successor) void {
        var buf: [256]u8 = undefined;
        var r = s.file.readerStreaming(s.io, &buf);
        while (true) {
            const line = r.interface.takeDelimiter('\n') catch null orelse break;
            s.mutex.lockUncancelable(s.io);
            defer s.mutex.unlock(s.io);
            if (std.mem.eql(u8, line, "ready")) s.ready = true else if (std.mem.eql(u8, line, "serving")) s.serving = true else if (std.mem.eql(u8, line, "stopping")) s.stopping = true else if (std.mem.eql(u8, line, "ok")) s.acks += 1;
            s.cond.broadcast(s.io);
        }
        s.mutex.lockUncancelable(s.io);
        s.ended = true;
        s.cond.broadcast(s.io);
        s.mutex.unlock(s.io);
    }

    /// Waits until the successor says it is ready (true), ends, or
    /// `timeout_ms` passes (both false).
    pub fn awaitReady(s: *Successor, timeout_ms: u32) bool {
        return s.awaitFlag(.ready, timeout_ms);
    }

    /// Tells the successor to accept. False if it is gone.
    pub fn sayGo(s: *Successor) bool {
        s.mutex.lockUncancelable(s.io);
        defer s.mutex.unlock(s.io);
        if (s.ended or s.closed) return false;
        var w = s.file.writerStreaming(s.io, &s.wbuf);
        w.interface.writeAll("go\n") catch return false;
        w.interface.flush() catch return false;
        return true;
    }

    /// Tells the successor the stores are frozen: its tier may open them.
    /// False if it is gone.
    pub fn sayStores(s: *Successor) bool {
        s.mutex.lockUncancelable(s.io);
        defer s.mutex.unlock(s.io);
        if (s.ended or s.closed) return false;
        var w = s.file.writerStreaming(s.io, &s.wbuf);
        w.interface.writeAll("stores\n") catch return false;
        w.interface.flush() catch return false;
        return true;
    }

    /// Waits until the successor says it serves (true), ends, or
    /// `timeout_ms` passes (both false).
    pub fn awaitServing(s: *Successor, timeout_ms: u32) bool {
        return s.awaitFlag(.serving, timeout_ms);
    }

    fn awaitFlag(s: *Successor, comptime flag: enum { ready, serving }, timeout_ms: u32) bool {
        const io = s.io;
        const deadline = (Io.Timeout{ .duration = .{ .raw = .fromMilliseconds(timeout_ms), .clock = .awake } }).toDeadline(io);
        s.mutex.lockUncancelable(io);
        defer s.mutex.unlock(io);
        while (!@field(s, @tagName(flag)) and !s.ended) s.cond.waitTimeout(io, &s.mutex, deadline) catch return false;
        return @field(s, @tagName(flag));
    }

    /// Whether the successor ended without having been told to stop.
    pub fn died(s: *Successor) bool {
        s.mutex.lockUncancelable(s.io);
        defer s.mutex.unlock(s.io);
        return s.ended and !s.stopping;
    }

    /// Kills the successor (it failed) and waits for it.
    pub fn kill(s: *Successor) void {
        if (!supported) return;
        s.mutex.lockUncancelable(s.io);
        s.closed = true;
        s.mutex.unlock(s.io);
        _ = linux.kill(s.pid, .KILL);
        var status: i32 = 0;
        _ = linux.waitpid(s.pid, &status, 0);
        if (s.reader) |*f| {
            // The child gone, the channel reads EOF.
            f.await(s.io);
            s.reader = null;
        }
        s.file.close(s.io);
    }

    /// Done with the successor (this burrow drained): the channel closed,
    /// and the successor goes on alone.
    pub fn finish(s: *Successor) void {
        // A late `forwardDrop` sees it, and writes nothing to the fd
        // closed below (or another file given its number since).
        s.mutex.lockUncancelable(s.io);
        s.closed = true;
        s.mutex.unlock(s.io);
        if (s.reader) |*f| {
            f.cancel(s.io);
            s.reader = null;
        }
        s.file.close(s.io);
    }

    /// Sends `key`'s invalidation (in cache `cache`) and waits, up to a
    /// second, for the successor to have applied it. False if it did not.
    pub fn forwardDrop(s: *Successor, cache: []const u8, key: []const u8) bool {
        const io = s.io;
        s.mutex.lockUncancelable(io);
        defer s.mutex.unlock(io);
        if (s.ended or s.closed) return false;
        var w = s.file.writerStreaming(io, &s.wbuf);
        w.interface.print("drop\t{s}\t{s}\n", .{ cache, key }) catch return false;
        w.interface.flush() catch return false;
        s.sent += 1;
        const deadline = (Io.Timeout{ .duration = .{ .raw = .fromMilliseconds(1000), .clock = .awake } }).toDeadline(io);
        while (s.acks < s.sent and !s.ended) s.cond.waitTimeout(io, &s.mutex, deadline) catch return false;
        return s.sent <= s.acks;
    }
};

/// The successor's side: the channel to the burrow handing over.
pub const Predecessor = struct {
    io: Io,
    file: Io.File,
    wmutex: Io.Mutex = .init,
    /// The file is closed (under `wmutex`).
    closed: bool = false,
    wbuf: [256]u8 = undefined,
    /// The old burrow said `go`, or ended.
    go: Io.Event = .unset,
    /// The stores it passed, told when they are frozen (`stores`).
    stores: ?*PassedStores = null,
    /// The old burrow closed the channel: it has drained. Until then this
    /// one does not hand over in turn (the old one reads the stores
    /// behind this one's write limits, in the page it shares with it).
    ended: std.atomic.Value(bool) = .init(false),

    /// The channel `env` names, if this burrow was started by one handing
    /// over to it.
    pub fn fromEnv(io: Io, env: *const std.process.Environ.Map) ?Predecessor {
        if (!supported) return null;
        const text = env.get(env_fd) orelse return null;
        const fd = std.fmt.parseInt(linux.fd_t, text, 10) catch return null;
        _ = linux.fcntl(fd, linux.F.SETFD, linux.FD_CLOEXEC);
        return .{ .io = io, .file = .{ .handle = fd, .flags = .{ .nonblocking = false } } };
    }

    fn say(p: *Predecessor, line: []const u8) void {
        p.wmutex.lockUncancelable(p.io);
        defer p.wmutex.unlock(p.io);
        if (p.closed) return;
        var w = p.file.writerStreaming(p.io, &p.wbuf);
        w.interface.writeAll(line) catch return;
        w.interface.flush() catch return;
    }

    /// Tells the old burrow this one is set up: it sends its
    /// invalidations from now on (`serve` must run), then says `go`.
    /// Waits for that, up to `timeout_ms`: false if it did not come.
    pub fn sayReady(p: *Predecessor, timeout_ms: u32) bool {
        p.say("ready\n");
        p.go.waitTimeout(p.io, .{ .duration = .{ .raw = .fromMilliseconds(timeout_ms), .clock = .awake } }) catch return false;
        return true;
    }

    /// Tells the old burrow this one accepts: it stops accepting.
    pub fn sayServing(p: *Predecessor) void {
        p.say("serving\n");
    }

    /// Tells the old burrow this one was told to stop: should it still
    /// drain, it does not take over.
    pub fn sayStopping(p: *Predecessor) void {
        p.say("stopping\n");
    }

    /// Applies the old burrow's invalidations (`drop(ctx, cache, key)`)
    /// until it ends, answering each once applied.
    pub fn serve(p: *Predecessor, ctx: *anyopaque, drop: *const fn (ctx: *anyopaque, cache: []const u8, key: []const u8) void) void {
        var buf: [64 * 1024]u8 = undefined;
        var r = p.file.readerStreaming(p.io, &buf);
        while (true) {
            const line = r.interface.takeDelimiter('\n') catch null orelse break;
            if (std.mem.eql(u8, line, "go")) {
                p.go.set(p.io);
                continue;
            }
            if (std.mem.eql(u8, line, "stores")) {
                if (p.stores) |ps| ps.frozen.set(p.io);
                continue;
            }
            var parts = std.mem.splitScalar(u8, line, '\t');
            if (!std.mem.eql(u8, parts.first(), "drop")) continue;
            const cache = parts.next() orelse continue;
            const key = parts.rest();
            drop(ctx, cache, key);
            p.say("ok\n");
        }
        p.go.set(p.io);
        if (p.stores) |ps| ps.frozen.set(p.io);
        p.wmutex.lockUncancelable(p.io);
        p.closed = true;
        p.file.close(p.io);
        p.wmutex.unlock(p.io);
        p.ended.store(true, .release);
    }
};

test "handover Linux entrypoints are unsupported off Linux" {
    if (supported) return error.SkipZigTest;
    const io = std.testing.io;
    var env: std.process.Environ.Map = .init(std.testing.allocator);
    defer env.deinit();
    try std.testing.expectError(error.Unsupported, Limits.create());
    try std.testing.expectError(error.Unsupported, Limits.map(3));
    try std.testing.expectError(error.Unsupported, selfPath(io, std.testing.allocator, "burrow", &env));
    try std.testing.expectError(error.Unsupported, selfPath(io, std.testing.allocator, "/burrow", &env));
    try std.testing.expectEqual(null, try PassedStores.fromEnv(std.testing.allocator, &env));
    try env.put(env_stores, "3\t0\t-\tstore");
    try env.put(env_limits, "4");
    try std.testing.expectError(error.Unsupported, PassedStores.fromEnv(std.testing.allocator, &env));
    try env.put(env_fd, "3");
    try std.testing.expectEqual(null, Predecessor.fromEnv(io, &env));
    var s: Successor = undefined;
    try std.testing.expectError(error.Unsupported, s.start(io, std.testing.allocator, "/burrow", &.{"burrow"}, &env, &.{}, &.{}, null));
    // Even a caller invoking cleanup after a refused start cannot kill a PID.
    s.kill();
}

test "starting a successor copies no memory" {
    if (!supported) return error.SkipZigTest;
    // After fork(2) every page this process writes faults once (copy on
    // write), the child gone or not; 32 MiB in small pages show it.
    const len = 32 << 20;
    const pages = len / std.heap.page_size_min;
    const memory = try std.posix.mmap(null, len, .{ .READ = true, .WRITE = true }, .{ .TYPE = .PRIVATE, .ANONYMOUS = true }, -1, 0);
    defer std.posix.munmap(memory);
    _ = linux.madvise(memory.ptr, len, linux.MADV.NOHUGEPAGE);
    defer test_fork = false;
    for ([_]bool{ false, true }) |control| {
        test_fork = control;
        var pid_var = "LISTEN_PID=00000000000000000000".*;
        // The program: its id is LISTEN_PID, and no signal is blocked.
        const argv = [_:null]?[*:0]const u8{ "sh", "-c", "test \"$LISTEN_PID\" = $$ && grep -q '^SigBlk:.0*$' /proc/$$/status" };
        const envp = [_:null]?[*:0]const u8{ &pid_var, "PATH=/usr/bin:/bin" };
        @memset(memory, 1);
        const pid = try startProcess(.{ .exe = "/bin/sh", .argv = &argv, .envp = &envp, .files = &.{}, .pid_var = &pid_var });
        var status: i32 = undefined;
        try std.testing.expectEqual(cast(usize, pid), linux.waitpid(pid, &status, 0));
        try std.testing.expectEqual(0, status);
        const before = faults();
        @memset(memory, 2);
        const n = faults() - before;
        if (control) try std.testing.expect(pages <= n) else try std.testing.expect(n < pages / 10);
    }
    test_fork = false;
    // A program that is not there: the child ends, this process goes on.
    var pid_var = "LISTEN_PID=00000000000000000000".*;
    const none = [_:null]?[*:0]const u8{"none"};
    const pid = try startProcess(.{ .exe = "/nonexistent", .argv = &none, .envp = &none, .files = &.{}, .pid_var = &pid_var });
    var status: i32 = undefined;
    try std.testing.expectEqual(cast(usize, pid), linux.waitpid(pid, &status, 0));
    try std.testing.expectEqual(127, linux.W.EXITSTATUS(@bitCast(status)));
}

/// This thread's page faults that read nothing from a disk.
fn faults() usize {
    var u: linux.rusage = undefined;
    _ = linux.getrusage(linux.rusage.THREAD, &u);
    return cast(usize, u.minflt);
}
