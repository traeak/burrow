//! How many frames that ask for nothing and bring nothing a peer may send:
//! they take work to read and often to answer. RFC 9113 §10.5: a peer may
//! send them without end, and a use of them that is suspicious may be taken
//! as a connection error, ENHANCE_YOUR_CALM. They are paid for by the time
//! passed, and by requests and what goes with them, as a good peer sends
//! more the more it is sent. The same count serves for requests a client
//! opens and gives up, which nothing but time pays for.

const std = @import("std");
const cast = @import("cast").cast;
const Io = std.Io;
const watchdog = @import("../watchdog.zig");

/// Control frames a request accounts for: priorities, a window, an interim
/// response.
pub const per_request = 4;
/// And a DATA frame sent, as long as burrow wanted it, besides one for each
/// KiB: two windows. (Some peers give both back every 4 KiB they read.)
pub const per_data = 2;
/// A DATA frame shorter than this counts as a control frame on a stream
/// that burrow has reset.
pub const tiny_data_len = 256;
/// Seconds' worth of control frames a peer may send at once. Each new
/// connection has them again, so few: by default, about 1 ms of CPU time in
/// PINGs.
const burst_s = 2;

pub const Allowance = struct {
    /// Frames a second; 0 for no limit.
    rate: i64 = 0,
    /// How many may come at once.
    burst: i64 = 0,
    // The reader's own.
    spare: i64 = 0,
    spare_at: i64 = 0,
    // Under the connection's `mutex`.
    /// What to add to `spare`: frames accounted for, and body bytes sent.
    earned: i64 = 0,
    earned_bytes: u64 = 0,

    pub fn init(rate: u32, now_ms: i64) Allowance {
        return .initBurst(rate, 0, now_ms);
    }

    /// `least` at once, where that is more than `burst_s` seconds' worth.
    pub fn initBurst(rate: u32, least: u32, now_ms: i64) Allowance {
        const burst = @max(least, burst_s * cast(i64, rate));
        return .{ .rate = rate, .burst = burst, .spare = burst, .spare_at = now_ms };
    }

    /// Under `mutex`: `frames` more, and what `bytes` of a body account
    /// for.
    pub fn earn(a: *Allowance, frames: i64, bytes: usize) void {
        a.earned += frames;
        a.earned_bytes += bytes;
    }

    /// The reader's: counts a frame, and says whether it may come. Takes
    /// `mutex`, but not for each.
    pub fn take(a: *Allowance, io: Io, mutex: *Io.Mutex) bool {
        if (a.rate == 0) return true;
        a.spare -= 1;
        if (0 <= a.spare) return true;
        const now = watchdog.nowMs(io);
        a.spare += @min(a.burst, @divTrunc((now - a.spare_at) *| a.rate, 1000));
        a.spare_at = now;
        mutex.lockUncancelable(io);
        a.spare += a.earned + cast(i64, a.earned_bytes / 1024);
        a.earned = 0;
        a.earned_bytes %= 1024;
        mutex.unlock(io);
        return 0 <= a.spare;
    }
};

test Allowance {
    const io = std.testing.io;
    var mutex: Io.Mutex = .init;
    // How many may come; a few more if the test itself is slow.
    const taken = struct {
        fn taken(a: *Allowance, m: *Io.Mutex) usize {
            var n: usize = 0;
            while (n < 1000 and a.take(std.testing.io, m)) n += 1;
            return n;
        }
    }.taken;
    // As if a second had passed since: five more than the ten at once.
    var a: Allowance = .init(5, watchdog.nowMs(io) - 1000);
    var n = taken(&a, &mutex);
    try std.testing.expect(15 <= n and n < 100);
    a = .init(5, watchdog.nowMs(io));
    a.earn(103, 2047);
    a.earn(0, 1);
    n = taken(&a, &mutex);
    try std.testing.expect(115 <= n and n < 200);
    a = .init(0, 0);
    try std.testing.expectEqual(1000, taken(&a, &mutex));
    a = .initBurst(5, 40, watchdog.nowMs(io));
    n = taken(&a, &mutex);
    try std.testing.expect(40 <= n and n < 140);
    a = .initBurst(50, 40, watchdog.nowMs(io));
    try std.testing.expect(100 <= taken(&a, &mutex));
}
