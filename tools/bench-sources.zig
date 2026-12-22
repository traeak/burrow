//! Preloaded into h2load by tools/bench-shield.sh: connections to loopback
//! come from the addresses of BENCH_SOURCES ("127.1.0.0 64": 64 from
//! 127.1.0.0 on) in turn, which h2load has no option for.
//!
//! zig build-lib -dynamic -O ReleaseFast -lc tools/bench-sources.zig

const std = @import("std");
const c = std.c;
const linux = std.os.linux;

var next: std.atomic.Value(u32) = .init(0);

export fn connect(fd: c_int, addr: *const linux.sockaddr, len: linux.socklen_t) c_int {
    if (addr.family == linux.AF.INET) if (source()) |a| {
        const from: linux.sockaddr.in = .{ .port = 0, .addr = std.mem.nativeToBig(u32, a) };
        _ = linux.bind(fd, @ptrCast(&from), @sizeOf(linux.sockaddr.in));
    };
    const e = linux.errno(linux.connect(fd, addr, len));
    if (e == .SUCCESS) return 0;
    c._errno().* = @backingInt(e);
    return -1;
}

fn source() ?u32 {
    const text = std.mem.span(c.getenv("BENCH_SOURCES") orelse return null);
    const space = std.mem.indexOfScalar(u8, text, ' ') orelse return null;
    const n = std.fmt.parseInt(u32, text[space + 1 ..], 10) catch return null;
    var base: u32 = 0;
    var it = std.mem.splitScalar(u8, text[0..space], '.');
    while (it.next()) |part| base = base << 8 | (std.fmt.parseInt(u8, part, 10) catch return null);
    return base + next.fetchAdd(1, .monotonic) % n;
}
