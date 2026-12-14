//! Steering new connections between burrow instances that share their
//! client ports (docs/shared-cache.md, "Steering with BPF"): a program
//! attached to the port's reuseport group picks, for each new
//! connection, which listening socket takes it.
//!
//! Classic BPF (SO_ATTACH_REUSEPORT_CBPF), which needs no privilege. It
//! cannot read a map, so the shares are constants in the program, and a
//! change attaches a new one; and it names a socket by its index in the
//! group: the order the sockets called listen(), the last moving into a
//! closed one's place. An index past the group's end, or no program
//! (`detach`), and the kernel hashes over the group. Attached through any
//! member, the program is the whole group's, and outlives the socket
//! that attached it. eBPF (SK_REUSEPORT with a REUSEPORT_SOCKARRAY map)
//! can come later behind the same idea, where burrow may load it.

const std = @import("std");
const linux = std.os.linux;

/// `struct sock_filter`.
pub const Insn = extern struct {
    code: u16,
    jt: u8,
    jf: u8,
    k: u32,
};

/// `struct sock_fprog`.
const Fprog = extern struct {
    len: u16,
    filter: [*]const Insn,
};

const SO_ATTACH_REUSEPORT_CBPF = 51;
const SO_DETACH_REUSEPORT_BPF = 68;

// Classic BPF opcodes.
const ld_w_abs = 0x20;
const alu_mod_k = 0x94;
const jge_k = 0x35;
const ret_k = 0x06;
/// SKF_AD_OFF + SKF_AD_RANDOM: a random u32 for each run.
const ad_random: u32 = 0xfffff000 + 56;

/// The most sockets a program shares between.
pub const max_sockets = 16;
/// Instructions for `max_sockets`: load, mod, a jump and a return each.
pub const max_insns = 2 + 2 * max_sockets;

pub const Error = error{ SharesNotHundred, TooManySockets, NoShares };

/// The program giving the socket at index `i` `shares[i]` percent of new
/// connections (the shares add up to 100), in `buf`.
pub fn program(shares: []const u8, buf: *[max_insns]Insn) Error![]const Insn {
    if (shares.len == 0) return error.NoShares;
    if (shares.len > max_sockets) return error.TooManySockets;
    var sum: u32 = 0;
    for (shares) |p| sum += p;
    if (sum != 100) return error.SharesNotHundred;
    const n = shares.len;
    // A = random % 100. Then for i < n-1: A >= the shares up to i's end?
    // On to the next test; else return i. The last returns n-1.
    //   0: ld random   1: mod 100   2..n: jge cum_i   n+1: ret n-1
    //   n+2..: ret 0 .. ret n-2
    var k: usize = 0;
    buf[k] = .{ .code = ld_w_abs, .jt = 0, .jf = 0, .k = ad_random };
    k += 1;
    buf[k] = .{ .code = alu_mod_k, .jt = 0, .jf = 0, .k = 100 };
    k += 1;
    var cum: u32 = 0;
    for (0..n - 1) |i| {
        cum += shares[i];
        // From instruction 2+i, `ret i` is at n+2+i: jf skips to it.
        const here = 2 + i;
        const target = n + 2 + i;
        buf[k] = .{ .code = jge_k, .jt = 0, .jf = @intCast(target - here - 1), .k = cum };
        k += 1;
    }
    buf[k] = .{ .code = ret_k, .jt = 0, .jf = 0, .k = @intCast(n - 1) };
    k += 1;
    for (0..n - 1) |i| {
        buf[k] = .{ .code = ret_k, .jt = 0, .jf = 0, .k = @intCast(i) };
        k += 1;
    }
    return buf[0..k];
}

/// Runs `prog` on `random`, as the kernel would: the index it returns.
fn run(prog: []const Insn, random: u32) u32 {
    var a: u32 = 0;
    var pc: usize = 0;
    while (true) {
        const in = prog[pc];
        switch (in.code) {
            ld_w_abs => a = random,
            alu_mod_k => a %= in.k,
            jge_k => pc += if (a >= in.k) in.jt else in.jf,
            ret_k => return in.k,
            else => unreachable,
        }
        pc += 1;
    }
}

pub const AttachError = error{ AttachFailed, DetachFailed };

/// Attaches `prog` to the reuseport group of the listening socket `fd`,
/// replacing the group's program.
pub fn attach(fd: linux.fd_t, prog: []const Insn) AttachError!void {
    const fp: Fprog = .{ .len = @intCast(prog.len), .filter = prog.ptr };
    const rc = linux.setsockopt(fd, linux.SOL.SOCKET, SO_ATTACH_REUSEPORT_CBPF, std.mem.asBytes(&fp), @sizeOf(Fprog));
    if (linux.errno(rc) != .SUCCESS) return error.AttachFailed;
}

/// Takes the group's program away: the kernel hashes over the group.
pub fn detach(fd: linux.fd_t) AttachError!void {
    const zero: c_int = 0;
    const rc = linux.setsockopt(fd, linux.SOL.SOCKET, SO_DETACH_REUSEPORT_BPF, std.mem.asBytes(&zero), @sizeOf(c_int));
    switch (linux.errno(rc)) {
        .SUCCESS, .NOENT => {}, // none attached: as asked
        else => return error.DetachFailed,
    }
}

test "the program: each index its share" {
    var buf: [max_insns]Insn = undefined;
    for ([_][]const u8{ &.{100}, &.{ 100, 0 }, &.{ 0, 100 }, &.{ 70, 30 }, &.{ 25, 25, 50 }, &.{ 1, 0, 99 } }) |shares| {
        const prog = try program(shares, &buf);
        var got: [max_sockets]u32 = @splat(0);
        for (0..100) |r| got[run(prog, @intCast(r + 100 * 7))] += 1;
        for (shares, 0..) |p, i| try std.testing.expectEqual(@as(u32, p), got[i]);
    }
    try std.testing.expectError(error.SharesNotHundred, program(&.{ 50, 40 }, &buf));
    try std.testing.expectError(error.NoShares, program(&.{}, &buf));
    const many: [max_sockets + 1]u8 = @splat(0);
    try std.testing.expectError(error.TooManySockets, program(&many, &buf));
}

test "attached to a reuseport group: 70 and 30 of 400 connections, then all to one, then detached" {
    const io = std.testing.io;
    const listen = @import("listen.zig");
    var a = try listen.reusePort(.{ .ip4 = .loopback(0) }, 1024);
    defer a.deinit(io);
    var sa: std.c.sockaddr.in = undefined;
    var len: std.c.socklen_t = @sizeOf(std.c.sockaddr.in);
    _ = std.c.getsockname(a.socket.handle, @ptrCast(&sa), &len);
    const port = std.mem.bigToNative(u16, sa.port);
    var b = try listen.reusePort(.{ .ip4 = .loopback(port) }, 1024);
    defer b.deinit(io);

    const Count = struct {
        fn of(p: u16, x: *std.Io.net.Server, y: *std.Io.net.Server, n: usize) ![2]usize {
            const t_io = std.testing.io;
            var conns: [400]std.Io.net.Stream = undefined;
            for (conns[0..n]) |*c| c.* = try (std.Io.net.IpAddress{ .ip4 = .loopback(p) }).connect(t_io, .{ .mode = .stream });
            defer for (conns[0..n]) |c| c.close(t_io);
            var got: [2]usize = .{ 0, 0 };
            // Nonblocking accepts: every connection is queued by now.
            for ([_]*std.Io.net.Server{ x, y }, 0..) |s, i| {
                const fd = s.socket.handle;
                const fl = linux.fcntl(fd, linux.F.GETFL, 0);
                _ = linux.fcntl(fd, linux.F.SETFL, fl | @as(usize, @bitCast(@as(isize, @as(u32, @bitCast(linux.O{ .NONBLOCK = true }))))));
                while (true) {
                    const rc = linux.accept4(fd, null, null, linux.SOCK.NONBLOCK | linux.SOCK.CLOEXEC);
                    if (linux.errno(rc) != .SUCCESS) break;
                    _ = linux.close(@intCast(rc));
                    got[i] += 1;
                }
            }
            return got;
        }
    };
    var buf: [max_insns]Insn = undefined;
    try attach(a.socket.handle, try program(&.{ 70, 30 }, &buf));
    const split = try Count.of(port, &a, &b, 400);
    try std.testing.expectEqual(@as(usize, 400), split[0] + split[1]);
    // Random: 120 expected; far outside, the program is wrong.
    try std.testing.expect(split[1] > 70 and split[1] < 170);
    try attach(b.socket.handle, try program(&.{ 0, 100 }, &buf));
    try std.testing.expectEqual([2]usize{ 0, 50 }, try Count.of(port, &a, &b, 50));
    try detach(a.socket.handle);
    const hashed = try Count.of(port, &a, &b, 100);
    try std.testing.expect(hashed[0] > 0 and hashed[1] > 0);
}

/// An instance's listening sockets (HTTP, and HTTPS if it serves it),
/// for `PUT /steering` on its management socket: a program attached
/// through them is their groups'.
pub const Listeners = struct {
    fds: [2]linux.fd_t,
    count: usize,
    /// When they listened (awake clock, ms, the same in every process):
    /// the instance listening first has index 0, as long as no member
    /// has closed since.
    listened_ms: i64,
    mutex: std.Io.Mutex = .init,
    /// The shares this instance last attached, if any; another member may
    /// have attached since.
    shares: [max_sockets]u8 = undefined,
    shares_len: usize = 0,

    pub fn set(l: *Listeners, io: std.Io, shares: []const u8) (Error || AttachError)!void {
        var buf: [max_insns]Insn = undefined;
        const prog = try program(shares, &buf);
        l.mutex.lockUncancelable(io);
        defer l.mutex.unlock(io);
        for (l.fds[0..l.count]) |fd| try attach(fd, prog);
        @memcpy(l.shares[0..shares.len], shares);
        l.shares_len = shares.len;
    }

    pub fn clear(l: *Listeners, io: std.Io) AttachError!void {
        l.mutex.lockUncancelable(io);
        defer l.mutex.unlock(io);
        for (l.fds[0..l.count]) |fd| try detach(fd);
        l.shares_len = 0;
    }

    /// The shares last attached here, copied into `out`, or null.
    pub fn current(l: *Listeners, io: std.Io, out: *[max_sockets]u8) ?[]const u8 {
        l.mutex.lockUncancelable(io);
        defer l.mutex.unlock(io);
        if (l.shares_len == 0) return null;
        @memcpy(out[0..l.shares_len], l.shares[0..l.shares_len]);
        return out[0..l.shares_len];
    }
};
