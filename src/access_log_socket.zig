//! The access log's socket sinks: lines sent to a Unix domain socket,
//! stream or datagram, rather than appended to a file.
//!
//! A request never waits on the socket. Its line is copied into a bounded
//! buffer under a short spin lock; one thread per sink (a plain OS thread,
//! outside `Io`, with blocking sockets and timeouts) takes the buffer whole
//! and sends it. When the buffer is full, a line is dropped and counted
//! (`Counters.dropped`): a collector that is slow or gone costs lines, not
//! requests.
//!
//! - A stream (`unix:PATH`) carries the lines as they are, each ending in
//!   a newline. A connection that fails is made again (backing off from
//!   100 ms to 5 s), and sending resumes at the start of the line it
//!   failed in, which the collector may so see cut short and then again
//!   whole. Lines the kernel took before the collector went away are lost
//!   without being counted: this is not delivery.
//! - A datagram (`unixgram:PATH`) carries one line, without its newline.
//!   One that cannot be sent (no receiver, its queue full past the send
//!   timeout, too big) is dropped and counted. A receiver that restarts
//!   (a new socket at the path) is connected to again.
//!
//! A sink belongs to one version of the config (`Live`), as a file does.
//! `finish` lets its thread send what is left, for about a second (at most
//! two, with a send already waiting its timeout), then end and free what
//! it had: it never waits itself. `awaitWriters` waits for every thread
//! that is finishing, before the process exits.
//!
//! Lines may be lost in a crash: up to a buffer's worth, where a file sink
//! loses none.

const std = @import("std");
const cast = @import("cast").cast;
const linux = std.os.linux;

/// The socket sinks' counts, across reloads (in `stats.Counters`).
pub const Counters = struct {
    /// Lines sent: a datagram each, or written whole to a stream.
    sent: std.atomic.Value(u64) = .init(0),
    /// Lines dropped: the buffer was full, a datagram could not be sent,
    /// or a sink being finished could not send them in time.
    dropped: std.atomic.Value(u64) = .init(0),
    /// Connections made: more than one for a sink means it reconnected.
    connects: std.atomic.Value(u64) = .init(0),
};

pub const Kind = enum { stream, datagram };

/// Where a socket sink sends.
pub const Target = struct {
    kind: Kind,
    /// The socket's path.
    path: []const u8,
};

/// The longest socket path (`sockaddr_un`'s, less its NUL).
const max_path = 107;

pub const ParseError = error{BadTarget};

/// `unix:PATH` (a stream) or `unixgram:PATH` (datagrams); null for anything
/// else, which is a file. `why` says what is wrong with a bad one.
pub fn parseTarget(s: []const u8, why: *[]const u8) ParseError!?Target {
    const prefixes = [_]struct { []const u8, Kind }{ .{ "unix:", .stream }, .{ "unixgram:", .datagram } };
    for (prefixes) |p| {
        if (!std.mem.startsWith(u8, s, p[0])) continue;
        const path = s[p[0].len..];
        if (path.len == 0) {
            why.* = "needs a socket path";
            return error.BadTarget;
        }
        if (path.len > max_path) {
            why.* = "the socket path is longer than 107 bytes";
            return error.BadTarget;
        }
        return .{ .kind = p[1], .path = path };
    }
    return null;
}

/// Sinks' threads not yet ended, for `awaitWriters`.
var writers: std.atomic.Value(u32) = .init(0);

/// Waits, at most `timeout_ms`, for every sink's thread to end. Call once
/// the sinks are finished, before the process exits.
pub fn awaitWriters(timeout_ms: u32) void {
    const until = nowMs() + timeout_ms;
    while (true) {
        const n = writers.load(.acquire);
        if (n == 0) return;
        const now = nowMs();
        if (now >= until) return;
        futexWait(&writers, n, @intCast(@min(until - now, 100)));
    }
}

/// One socket sink: its buffer, and the thread that sends from it.
pub const Remote = struct {
    gpa: std.mem.Allocator,
    target: Target,
    counters: *Counters,

    // Under `lock`: lines waiting, whole, each ending in a newline.
    lock: std.atomic.Value(u32) = .init(0),
    buf: []u8,
    len: usize = 0,
    /// The buffer the thread sends from (swapped with `buf`).
    spare: []u8,

    /// Changed by every line queued: the thread waits on it.
    wake: std.atomic.Value(u32) = .init(0),
    sleeping: std.atomic.Value(u32) = .init(0),
    closing: std.atomic.Value(bool) = .init(false),

    // The thread's own.
    fd: linux.fd_t = -1,
    retry_at_ms: i64 = 0,
    backoff_ms: u32 = min_backoff_ms,
    give_up_at_ms: i64 = 0,

    const min_backoff_ms = 100;
    const max_backoff_ms = 5000;
    /// How long a sink being finished goes on trying to send.
    const finish_ms = 1000;

    /// Starts a sink sending to `target` (copied), with two buffers of
    /// `buffer_bytes`. No connection is made yet: a collector that is not
    /// there now is tried again, and is no error.
    pub fn start(gpa: std.mem.Allocator, target: Target, buffer_bytes: usize, counters: *Counters) !*Remote {
        const r = try gpa.create(Remote);
        errdefer gpa.destroy(r);
        const buf = try gpa.alloc(u8, buffer_bytes);
        errdefer gpa.free(buf);
        const spare = try gpa.alloc(u8, buffer_bytes);
        errdefer gpa.free(spare);
        const path = try gpa.dupe(u8, target.path);
        errdefer gpa.free(path);
        r.* = .{ .gpa = gpa, .target = .{ .kind = target.kind, .path = path }, .counters = counters, .buf = buf, .spare = spare };
        _ = writers.fetchAdd(1, .acq_rel);
        errdefer _ = writers.fetchSub(1, .acq_rel);
        const thread = try std.Thread.spawn(.{}, run, .{r});
        thread.detach();
        return r;
    }

    /// Queues `line` (ending in a newline), or drops it if the buffer is
    /// full. Never waits on the socket.
    pub fn push(r: *Remote, line: []const u8) void {
        r.lockBuf();
        if (r.len + line.len > r.buf.len) {
            r.unlockBuf();
            _ = r.counters.dropped.fetchAdd(1, .monotonic);
            return;
        }
        @memcpy(r.buf[r.len..][0..line.len], line);
        r.len += line.len;
        r.unlockBuf();
        _ = r.wake.fetchAdd(1, .seq_cst);
        if (r.sleeping.load(.seq_cst) != 0) futexWake(&r.wake, 1);
    }

    /// No line follows: the thread sends what is queued (for about
    /// `finish_ms`), then ends and frees the sink. Does not wait.
    pub fn finish(r: *Remote) void {
        r.closing.store(true, .seq_cst);
        _ = r.wake.fetchAdd(1, .seq_cst);
        futexWake(&r.wake, 1);
    }

    fn lockBuf(r: *Remote) void {
        while (r.lock.cmpxchgWeak(0, 1, .acquire, .monotonic) != null) std.atomic.spinLoopHint();
    }

    fn unlockBuf(r: *Remote) void {
        r.lock.store(0, .release);
    }

    fn run(r: *Remote) void {
        while (true) {
            r.lockBuf();
            if (r.len == 0) {
                if (r.closing.load(.seq_cst)) {
                    r.unlockBuf();
                    break;
                }
                r.sleeping.store(1, .seq_cst);
                const w = r.wake.load(.seq_cst);
                r.unlockBuf();
                futexWait(&r.wake, w, 1000);
                r.sleeping.store(0, .seq_cst);
                continue;
            }
            std.mem.swap([]u8, &r.buf, &r.spare);
            const batch = r.spare[0..r.len];
            r.len = 0;
            r.unlockBuf();
            // Past a finish's deadline, nothing more is tried.
            if (r.givingUp()) {
                r.drop(batch);
                continue;
            }
            switch (r.target.kind) {
                .stream => r.sendStream(batch),
                .datagram => r.sendDatagrams(batch),
            }
        }
        r.closeFd();
        const gpa = r.gpa;
        gpa.free(r.buf);
        gpa.free(r.spare);
        gpa.free(r.target.path);
        gpa.destroy(r);
        _ = writers.fetchSub(1, .acq_rel);
        futexWake(&writers, std.math.maxInt(u32));
    }

    /// True once a sink being finished has tried for long enough.
    fn givingUp(r: *Remote) bool {
        if (!r.closing.load(.seq_cst)) return false;
        const now = nowMs();
        if (r.give_up_at_ms == 0) r.give_up_at_ms = now + finish_ms;
        return now >= r.give_up_at_ms;
    }

    fn drop(r: *Remote, bytes: []const u8) void {
        const n = std.mem.count(u8, bytes, "\n");
        if (n != 0) _ = r.counters.dropped.fetchAdd(n, .monotonic);
    }

    fn sendStream(r: *Remote, batch: []const u8) void {
        var off: usize = 0;
        while (off < batch.len) {
            if (r.givingUp()) return r.drop(batch[off..]);
            if (r.fd < 0 and !r.connectNow()) {
                r.pauseUntilRetry();
                continue;
            }
            const rc = linux.sendto(r.fd, batch[off..].ptr, batch.len - off, linux.MSG.NOSIGNAL, null, 0);
            switch (linux.errno(rc)) {
                .SUCCESS => {
                    const n = std.mem.count(u8, batch[off..][0..rc], "\n");
                    if (n != 0) _ = r.counters.sent.fetchAdd(n, .monotonic);
                    off += rc;
                },
                // Interrupted, or the send timeout (the collector is not
                // reading): tried again, until a finish gives up.
                .INTR, .AGAIN => {},
                else => {
                    r.closeFd();
                    r.scheduleRetry();
                    // Again from the start of the line it failed in.
                    off = if (std.mem.lastIndexOfScalar(u8, batch[0..off], '\n')) |i| i + 1 else 0;
                },
            }
        }
    }

    fn sendDatagrams(r: *Remote, batch: []const u8) void {
        var next: usize = 0;
        while (next < batch.len) {
            const end = std.mem.indexOfScalarPos(u8, batch, next, '\n') orelse batch.len;
            const line = batch[next..end];
            next = end + 1;
            if (r.givingUp()) {
                _ = r.counters.dropped.fetchAdd(1 + std.mem.count(u8, batch[@min(next, batch.len)..], "\n"), .monotonic);
                return;
            }
            if (r.fd < 0 and (nowMs() < r.retry_at_ms or !r.connectNow())) {
                _ = r.counters.dropped.fetchAdd(1, .monotonic);
                continue;
            }
            while (true) {
                const rc = linux.sendto(r.fd, line.ptr, line.len, linux.MSG.NOSIGNAL, null, 0);
                switch (linux.errno(rc)) {
                    .SUCCESS => _ = r.counters.sent.fetchAdd(1, .monotonic),
                    .INTR => continue,
                    // No one at the path (the receiver gone, or a new
                    // socket there): connect again later.
                    .CONNREFUSED, .NOENT, .NOTCONN => {
                        _ = r.counters.dropped.fetchAdd(1, .monotonic);
                        r.closeFd();
                        r.scheduleRetry();
                    },
                    // The receiver's queue stayed full past the send
                    // timeout, the line is too big, or anything else.
                    else => _ = r.counters.dropped.fetchAdd(1, .monotonic),
                }
                break;
            }
        }
    }

    fn scheduleRetry(r: *Remote) void {
        r.retry_at_ms = nowMs() + r.backoff_ms;
        r.backoff_ms = @min(r.backoff_ms * 2, max_backoff_ms);
    }

    /// Sleeps until the next connection attempt is due, waking early to
    /// notice a finish.
    fn pauseUntilRetry(r: *Remote) void {
        while (true) {
            const left = r.retry_at_ms - nowMs();
            if (left <= 0 or r.closing.load(.seq_cst)) return;
            sleepMs(@intCast(@min(left, 50)));
        }
    }

    fn closeFd(r: *Remote) void {
        if (r.fd >= 0) _ = linux.close(r.fd);
        r.fd = -1;
    }

    /// Connects now, or schedules the next try.
    fn connectNow(r: *Remote) bool {
        const fd = r.open() orelse {
            r.scheduleRetry();
            return false;
        };
        // A stream's send waits at most a second for room (then is tried
        // again, or given up on while finishing); a datagram's 100 ms
        // (then the line is dropped).
        const ms: i64 = if (r.target.kind == .stream) 1000 else 100;
        const tv: linux.timeval = .{ .sec = @intCast(@divTrunc(ms, 1000)), .usec = @intCast(@mod(ms, 1000) * 1000) };
        _ = linux.setsockopt(fd, linux.SOL.SOCKET, linux.SO.SNDTIMEO, std.mem.asBytes(&tv), @sizeOf(linux.timeval));
        r.fd = fd;
        r.backoff_ms = min_backoff_ms;
        _ = r.counters.connects.fetchAdd(1, .monotonic);
        return true;
    }

    fn open(r: *Remote) ?linux.fd_t {
        const sock_type: u32 = switch (r.target.kind) {
            .stream => linux.SOCK.STREAM,
            .datagram => linux.SOCK.DGRAM,
        };
        const rc = linux.socket(linux.AF.UNIX, sock_type | linux.SOCK.CLOEXEC, 0);
        if (linux.errno(rc) != .SUCCESS) return null;
        const fd: linux.fd_t = @intCast(rc);
        var sa: linux.sockaddr.un = .{ .family = linux.AF.UNIX, .path = @splat(0) };
        @memcpy(sa.path[0..r.target.path.len], r.target.path);
        if (linux.errno(linux.connect(fd, &sa, @sizeOf(linux.sockaddr.un))) != .SUCCESS) {
            _ = linux.close(fd);
            return null;
        }
        return fd;
    }
};

fn nowMs() i64 {
    var ts: linux.timespec = undefined;
    _ = linux.clock_gettime(.MONOTONIC, &ts);
    return cast(i64, ts.sec) * 1000 + @divTrunc(cast(i64, ts.nsec), std.time.ns_per_ms);
}

fn sleepMs(ms: u32) void {
    const ts: linux.timespec = .{ .sec = @intCast(ms / 1000), .nsec = @intCast(cast(u64, ms % 1000) * std.time.ns_per_ms) };
    _ = linux.nanosleep(&ts, null);
}

fn futexWait(word: *const std.atomic.Value(u32), expected: u32, ms: u32) void {
    const ts: linux.timespec = .{ .sec = @intCast(ms / 1000), .nsec = @intCast(cast(u64, ms % 1000) * std.time.ns_per_ms) };
    _ = linux.futex(&word.raw, .{ .cmd = .WAIT, .private = true }, expected, .{ .timeout = &ts }, null, 0);
}

fn futexWake(word: *const std.atomic.Value(u32), n: u32) void {
    _ = linux.futex(&word.raw, .{ .cmd = .WAKE, .private = true }, n, .{ .val2 = 0 }, null, 0);
}

// Tests: receivers are raw sockets, read with a timeout.

const testing = std.testing;

fn testPath(buf: []u8, name: []const u8) [:0]const u8 {
    return std.fmt.bufPrintSentinel(buf, "/tmp/burrow-alog-{d}-{s}.sock", .{ linux.getpid(), name }, 0) catch unreachable;
}

fn rcvTimeout(fd: linux.fd_t, ms: i64) void {
    const tv: linux.timeval = .{ .sec = @intCast(@divTrunc(ms, 1000)), .usec = @intCast(@mod(ms, 1000) * 1000) };
    _ = linux.setsockopt(fd, linux.SOL.SOCKET, linux.SO.RCVTIMEO, std.mem.asBytes(&tv), @sizeOf(linux.timeval));
}

fn unixSocket(path: [:0]const u8, sock_type: u32) !linux.fd_t {
    _ = linux.unlink(path);
    const fd: linux.fd_t = @intCast(linux.socket(linux.AF.UNIX, sock_type | linux.SOCK.CLOEXEC, 0));
    var sa: linux.sockaddr.un = .{ .family = linux.AF.UNIX, .path = @splat(0) };
    @memcpy(sa.path[0..path.len], path);
    if (linux.errno(linux.bind(fd, @ptrCast(&sa), @sizeOf(linux.sockaddr.un))) != .SUCCESS) return error.Bind;
    if (sock_type == linux.SOCK.STREAM) _ = linux.listen(fd, 8);
    rcvTimeout(fd, 2000);
    return fd;
}

fn accept(fd: linux.fd_t) !linux.fd_t {
    const rc = linux.accept4(fd, null, null, linux.SOCK.CLOEXEC);
    if (linux.errno(rc) != .SUCCESS) return error.Accept;
    const conn: linux.fd_t = @intCast(rc);
    rcvTimeout(conn, 2000);
    return conn;
}

/// Reads from a stream until `want` bytes came (or the timeout).
fn readStream(fd: linux.fd_t, buf: []u8, want: usize) []const u8 {
    var n: usize = 0;
    while (n < want) {
        const rc = linux.read(fd, buf[n..].ptr, buf.len - n);
        if (linux.errno(rc) != .SUCCESS or rc == 0) break;
        n += rc;
    }
    return buf[0..n];
}

fn recvDatagram(fd: linux.fd_t, buf: []u8) []const u8 {
    const rc = linux.recvfrom(fd, buf.ptr, buf.len, 0, null, null);
    if (linux.errno(rc) != .SUCCESS) return "";
    return buf[0..rc];
}

/// Waits (at most 3 s) for `v` to reach `want`.
fn waitFor(v: *const std.atomic.Value(u64), want: u64) u64 {
    const until = nowMs() + 3000;
    while (v.load(.monotonic) < want and nowMs() < until) sleepMs(5);
    return v.load(.monotonic);
}

/// Finishes `r` and waits for its thread, which frees it: before the test
/// ends, so the testing allocator sees nothing leaked.
fn stop(r: *Remote) !void {
    r.finish();
    awaitWriters(5000);
    try testing.expectEqual(0, writers.load(.acquire));
}

test "targets" {
    var why: []const u8 = "";
    try testing.expectEqual(null, try parseTarget("/var/log/burrow.log", &why));
    try testing.expectEqual(null, try parseTarget("stdout", &why));
    const u = (try parseTarget("unix:/run/vector.sock", &why)).?;
    try testing.expectEqual(Kind.stream, u.kind);
    try testing.expectEqualStrings("/run/vector.sock", u.path);
    const g = (try parseTarget("unixgram:/dev/log", &why)).?;
    try testing.expectEqual(Kind.datagram, g.kind);
    try testing.expectEqualStrings("/dev/log", g.path);
    try testing.expectError(error.BadTarget, parseTarget("unix:", &why));
    try testing.expectError(error.BadTarget, parseTarget("unixgram:/" ++ @as([107]u8, @splat('x')), &why));
}

test "lines reach a Unix datagram socket, one each, without the newline" {
    var pbuf: [128]u8 = undefined;
    const path = testPath(&pbuf, "dgram");
    const rx = try unixSocket(path, linux.SOCK.DGRAM);
    defer _ = linux.close(rx);
    defer _ = linux.unlink(path);
    var counters: Counters = .{};
    const r = try Remote.start(testing.allocator, .{ .kind = .datagram, .path = path }, 64 * 1024, &counters);
    r.push("a=1\n");
    r.push("b=2\n");
    var buf: [256]u8 = undefined;
    try testing.expectEqualStrings("a=1", recvDatagram(rx, &buf));
    try testing.expectEqualStrings("b=2", recvDatagram(rx, &buf));
    try testing.expectEqual(2, waitFor(&counters.sent, 2));
    try stop(r);
    try testing.expectEqual(0, counters.dropped.load(.monotonic));
}

test "lines reach a Unix stream socket, each ending in a newline" {
    var pbuf: [128]u8 = undefined;
    const path = testPath(&pbuf, "stream");
    const l = try unixSocket(path, linux.SOCK.STREAM);
    defer _ = linux.close(l);
    defer _ = linux.unlink(path);
    var counters: Counters = .{};
    const r = try Remote.start(testing.allocator, .{ .kind = .stream, .path = path }, 64 * 1024, &counters);
    r.push("a=1\n");
    r.push("b=2\n");
    const conn = try accept(l);
    defer _ = linux.close(conn);
    var buf: [256]u8 = undefined;
    try testing.expectEqualStrings("a=1\nb=2\n", readStream(conn, &buf, 8));
    try testing.expectEqual(2, waitFor(&counters.sent, 2));
    try stop(r);
    try testing.expectEqual(0, counters.dropped.load(.monotonic));
    try testing.expectEqual(1, counters.connects.load(.monotonic));
}

test "with no one listening, lines are dropped and counted" {
    var pbuf: [128]u8 = undefined;
    const path = testPath(&pbuf, "absent");
    _ = linux.unlink(path);
    var counters: Counters = .{};
    const r = try Remote.start(testing.allocator, .{ .kind = .datagram, .path = path }, 64 * 1024, &counters);
    for (0..10) |_| r.push("x=1\n");
    try testing.expectEqual(10, waitFor(&counters.dropped, 10));
    try stop(r);
    try testing.expectEqual(0, counters.sent.load(.monotonic));
}

test "a stream collector that never reads costs lines, not time" {
    var pbuf: [128]u8 = undefined;
    const path = testPath(&pbuf, "stuck");
    const l = try unixSocket(path, linux.SOCK.STREAM);
    defer _ = linux.close(l);
    defer _ = linux.unlink(path);
    var counters: Counters = .{};
    const r = try Remote.start(testing.allocator, .{ .kind = .stream, .path = path }, 64 * 1024, &counters);
    r.push("first=1\n");
    const conn = try accept(l);
    defer _ = linux.close(conn);
    // Far more than the socket and the buffer hold, none of it read.
    const line = "k=" ++ @as([1000]u8, @splat('v')) ++ "\n";
    const before = nowMs();
    for (0..20_000) |_| r.push(line);
    try testing.expect(nowMs() - before < 2000);
    try testing.expect(counters.dropped.load(.monotonic) > 0);
    // A finish gives up on the stuck collector within its deadline.
    const finish_started = nowMs();
    try stop(r);
    try testing.expect(nowMs() - finish_started < 3000);
}

test "a stream connects again, and sends from the line it failed in" {
    var pbuf: [128]u8 = undefined;
    const path = testPath(&pbuf, "again");
    const l = try unixSocket(path, linux.SOCK.STREAM);
    defer _ = linux.close(l);
    defer _ = linux.unlink(path);
    var counters: Counters = .{};
    const r = try Remote.start(testing.allocator, .{ .kind = .stream, .path = path }, 64 * 1024, &counters);
    var buf: [256]u8 = undefined;
    r.push("one=1\n");
    const first = try accept(l);
    try testing.expectEqualStrings("one=1\n", readStream(first, &buf, 6));
    _ = linux.close(first);
    // The first send after the close may still be taken by the kernel and
    // lost; keep sending until the sink notices and connects again.
    var second: linux.fd_t = -1;
    defer if (second >= 0) {
        _ = linux.close(second);
    };
    var tries: usize = 0;
    while (second < 0 and tries < 100) : (tries += 1) {
        r.push("two=2\n");
        var pfd = [1]linux.pollfd{.{ .fd = l, .events = linux.POLL.IN, .revents = 0 }};
        if (linux.poll(&pfd, 1, 50) == 1) second = try accept(l);
    }
    try testing.expect(second >= 0);
    const got = readStream(second, &buf, 6);
    try testing.expect(std.mem.startsWith(u8, got, "two=2\n"));
    try testing.expect(counters.connects.load(.monotonic) >= 2);
    try stop(r);
}

test "a Unix datagram receiver that restarts gets the lines after it" {
    var pbuf: [128]u8 = undefined;
    const path = testPath(&pbuf, "restart");
    var counters: Counters = .{};
    var rx = try unixSocket(path, linux.SOCK.DGRAM);
    defer _ = linux.unlink(path);
    const r = try Remote.start(testing.allocator, .{ .kind = .datagram, .path = path }, 64 * 1024, &counters);
    var buf: [256]u8 = undefined;
    r.push("before=1\n");
    try testing.expectEqualStrings("before=1", recvDatagram(rx, &buf));
    // A new socket at the same path, as a restarted collector binds.
    _ = linux.close(rx);
    rx = try unixSocket(path, linux.SOCK.DGRAM);
    defer _ = linux.close(rx);
    rcvTimeout(rx, 50);
    var got = false;
    var tries: usize = 0;
    while (!got and tries < 100) : (tries += 1) {
        r.push("after=1\n");
        got = std.mem.eql(u8, recvDatagram(rx, &buf), "after=1");
    }
    try testing.expect(got);
    try stop(r);
}

test "finishing sends what is queued" {
    var pbuf: [128]u8 = undefined;
    const path = testPath(&pbuf, "finish");
    const rx = try unixSocket(path, linux.SOCK.DGRAM);
    defer _ = linux.close(rx);
    defer _ = linux.unlink(path);
    var counters: Counters = .{};
    const r = try Remote.start(testing.allocator, .{ .kind = .datagram, .path = path }, 64 * 1024, &counters);
    for (0..50) |_| r.push("q=1\n");
    try stop(r);
    try testing.expectEqual(50, counters.sent.load(.monotonic) + counters.dropped.load(.monotonic));
    var buf: [64]u8 = undefined;
    var n: usize = 0;
    rcvTimeout(rx, 50);
    while (recvDatagram(rx, &buf).len != 0) n += 1;
    try testing.expectEqual(counters.sent.load(.monotonic), n);
}
