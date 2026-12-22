//! A flood for tools/bench-shield.sh: connections at a steady rate, each
//! from the next of many loopback addresses, each asking for one URL a
//! number of times, and closing.
//!
//! zig build-exe -O ReleaseFast -lc --dep cast -Mroot=tools/bench-flood.zig \
//!     -Mcast=src/cast.zig
//! ./bench-flood PORT PATH FIRST ADDRESSES CONNS_A_SECOND REQUESTS THREADS WARM_S
//!
//! Until SIGTERM; then prints one line of JSON: a second, after the first
//! WARM_S, the connections made, those ended early, and the answers by
//! status; and the share of the rate asked for that was reached.

const std = @import("std");
const cast = @import("cast").cast;
const c = std.c;
const linux = std.os.linux;

const Count = std.atomic.Value(u64);
var conns: Count = .init(0);
var cut: Count = .init(0);
var ok: Count = .init(0);
var rejected: Count = .init(0);
var other: Count = .init(0);
var stop: std.atomic.Value(bool) = .init(false);

var port: u16 = 0;
var first: u32 = 0;
var addresses: u32 = 0;
var rate: u64 = 0;
var requests: u32 = 0;
var threads: u32 = 0;
var started: u64 = 0;
var ask_buf: [512]u8 = undefined;
var ask: []const u8 = "";

fn now() u64 {
    var ts: c.timespec = undefined;
    _ = c.clock_gettime(.MONOTONIC, &ts);
    return cast(u64, ts.sec) * std.time.ns_per_s + cast(u64, ts.nsec);
}

fn sleepNs(ns: u64) void {
    const ts: c.timespec = .{ .sec = cast(i64, ns / std.time.ns_per_s), .nsec = cast(i64, ns % std.time.ns_per_s) };
    _ = c.nanosleep(&ts, null);
}

fn onTerm(_: linux.SIG) callconv(.c) void {
    stop.store(true, .release);
}

fn work(id: u32) void {
    var n: u64 = id;
    while (!stop.load(.acquire)) : (n += threads) {
        const due = started + n * std.time.ns_per_s / rate;
        const at = now();
        if (at < due) sleepNs(due - at);
        one(first + cast(u32, n % addresses));
    }
}

fn one(from: u32) void {
    const rc = linux.socket(linux.AF.INET, linux.SOCK.STREAM, 0);
    if (linux.errno(rc) != .SUCCESS) return add(&other);
    const fd = cast(i32, rc);
    defer _ = linux.close(fd);
    const on: c_int = 1;
    const reset: [2]c_int = .{ 1, 0 };
    const patience: linux.timeval = .{ .sec = 2, .usec = 0 };
    _ = linux.setsockopt(fd, linux.SOL.SOCKET, linux.SO.REUSEADDR, std.mem.asBytes(&on), 4);
    // Closed by a reset: no TIME_WAIT to run out of memory with.
    _ = linux.setsockopt(fd, linux.SOL.SOCKET, linux.SO.LINGER, std.mem.asBytes(&reset), 8);
    _ = linux.setsockopt(fd, linux.SOL.SOCKET, linux.SO.RCVTIMEO, std.mem.asBytes(&patience), @sizeOf(linux.timeval));
    _ = linux.setsockopt(fd, linux.IPPROTO.TCP, linux.TCP.NODELAY, std.mem.asBytes(&on), 4);
    const me: linux.sockaddr.in = .{ .port = 0, .addr = std.mem.nativeToBig(u32, from) };
    const to: linux.sockaddr.in = .{ .port = std.mem.nativeToBig(u16, port), .addr = std.mem.nativeToBig(u32, 0x7f000001) };
    _ = linux.bind(fd, @ptrCast(&me), @sizeOf(linux.sockaddr.in));
    _ = conns.fetchAdd(1, .monotonic);
    if (linux.errno(linux.connect(fd, @ptrCast(&to), @sizeOf(linux.sockaddr.in))) != .SUCCESS) return add(&cut);
    var buf: [8192]u8 = undefined;
    for (0..requests) |_| {
        if (linux.errno(linux.sendto(fd, ask.ptr, ask.len, linux.MSG.NOSIGNAL, null, 0)) != .SUCCESS) return add(&cut);
        const status = answer(fd, &buf) orelse return add(&cut);
        add(switch (status) {
            200 => &ok,
            429 => &rejected,
            else => &other,
        });
    }
}

fn add(count: *Count) void {
    _ = count.fetchAdd(1, .monotonic);
}

/// Reads one response, by its Content-Length; its status, null if it did
/// not come whole.
fn answer(fd: i32, buf: []u8) ?u16 {
    var have: usize = 0;
    var want: ?usize = null;
    while (want == null or have < want.?) {
        if (have == buf.len) return null;
        const rc = linux.recvfrom(fd, buf.ptr + have, buf.len - have, 0, null, null);
        if (linux.errno(rc) != .SUCCESS or rc == 0) return null;
        have += rc;
        if (want == null) if (std.mem.indexOf(u8, buf[0..have], "\r\n\r\n")) |end| {
            var it = std.mem.splitSequence(u8, buf[0..end], "\r\n");
            while (it.next()) |line| {
                const name = "content-length:";
                if (name.len < line.len and std.ascii.eqlIgnoreCase(line[0..name.len], name))
                    want = end + 4 + (std.fmt.parseInt(usize, std.mem.trim(u8, line[name.len..], " "), 10) catch return null);
            }
            if (want == null) return null;
        };
    }
    return std.fmt.parseInt(u16, buf[9..12], 10) catch null;
}

pub fn main(init: std.process.Init) !void {
    const args = try init.minimal.args.toSlice(init.arena.allocator());
    if (args.len != 9) {
        std.debug.print("usage: bench-flood PORT PATH FIRST ADDRESSES CONNS_A_SECOND REQUESTS THREADS WARM_S\n", .{});
        std.process.exit(2);
    }
    port = try std.fmt.parseInt(u16, args[1], 10);
    ask = try std.fmt.bufPrint(&ask_buf, "GET {s} HTTP/1.1\r\nHost: bench.test\r\n\r\n", .{args[2]});
    var it = std.mem.splitScalar(u8, args[3], '.');
    while (it.next()) |part| first = first << 8 | try std.fmt.parseInt(u8, part, 10);
    addresses = try std.fmt.parseInt(u32, args[4], 10);
    rate = try std.fmt.parseInt(u64, args[5], 10);
    requests = try std.fmt.parseInt(u32, args[6], 10);
    threads = try std.fmt.parseInt(u32, args[7], 10);
    const warm = try std.fmt.parseInt(u64, args[8], 10);
    const act: linux.Sigaction = .{ .handler = .{ .handler = onTerm }, .mask = linux.sigemptyset(), .flags = 0 };
    _ = linux.sigaction(.TERM, &act, null);
    started = now();
    for (0..threads) |i| (try std.Thread.spawn(.{}, work, .{cast(u32, i)})).detach();
    while (now() - started < warm * std.time.ns_per_s and !stop.load(.acquire)) sleepNs(10_000_000);
    const all = [_]*Count{ &conns, &cut, &ok, &rejected, &other };
    var before: [all.len]u64 = undefined;
    for (all, &before) |x, *b| b.* = x.load(.monotonic);
    const from = now();
    while (!stop.load(.acquire)) sleepNs(10_000_000);
    const s = cast(f64, now() - from) / 1e9;
    var a: [all.len]f64 = undefined;
    for (all, before, &a) |x, b, *o| o.* = cast(f64, x.load(.monotonic) - b) / s;
    std.debug.print("{{\"conns\":{d:.0},\"cut\":{d:.0},\"ok\":{d:.0},\"rejected\":{d:.0},\"other\":{d:.0},\"reached\":{d:.3}}}\n", .{ a[0], a[1], a[2], a[3], a[4], a[0] / cast(f64, rate) });
    std.process.exit(0);
}
