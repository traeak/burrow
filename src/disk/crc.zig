//! CRC-32C (Castagnoli), as std's `CRC-32/ISCSI` computes it, but folded
//! with carry-less multiplies where the CPU has them: the store checks
//! every disk hit's body, and std's three `crc32q` streams run at about
//! 16 GB/s, a large part of a hit's cost.
//!
//! Folding: a 128-bit chunk A of the message (bytes in order, bits
//! reflected as the CRC reads them) is A = Q1·x^64 + Q2, Q1 its low
//! qword. Moved D bits on, A·x^D ≡ Q1·(x^(D+64) mod P) + Q2·(x^D mod P),
//! which has fewer than 128 bits, so it can be XORed into the chunk D
//! bits on without changing the message mod P. Many chunks fold side by
//! side, are folded into one at the end, and that one and the bytes left
//! go through std's hardware CRC from a zero state. The state before is
//! XORed into the first 4 bytes, which is the same as starting from it.
//!
//! A carry-less product of two reflected 64-bit values lands one bit
//! short of where the 128-bit chunk wants it, so each constant is
//! x^(E-1) mod P instead of x^E: the product comes out multiplied by x.

const std = @import("std");
const cast = @import("cast").cast;
const builtin = @import("builtin");

const Std = std.hash.crc.@"CRC-32/ISCSI";

const x86 = builtin.cpu.arch == .x86_64;
const has_pclmul = x86 and builtin.cpu.has(.x86, .pclmul) and builtin.cpu.has(.x86, .sse4_2);
const has_vpclmul = has_pclmul and builtin.cpu.has(.x86, .vpclmulqdq) and builtin.cpu.has(.x86, .avx2);

/// Same interface as std's: `init`, `update`, `final`, `hash`.
pub const Crc = struct {
    crc: u32 = 0,

    pub fn init() Crc {
        return .{};
    }

    pub fn update(c: *Crc, bytes: []const u8) void {
        c.crc = if (has_vpclmul) fold(4, true, c.crc, bytes) else if (has_pclmul) fold(2, false, c.crc, bytes) else std_crc(c.crc, bytes);
    }

    pub fn final(c: Crc) u32 {
        return c.crc;
    }

    pub fn hash(bytes: []const u8) u32 {
        var c: Crc = .{};
        c.update(bytes);
        return c.final();
    }
};

fn std_crc(crc: u32, bytes: []const u8) u32 {
    // `crc` is a finished one. std keeps its state so too with x86's crc32
    // instruction, but elsewhere as it is before the final XOR: its initial
    // state, 0 or all ones, tells which.
    var s: Std = .init();
    s.crc ^= crc;
    s.update(bytes);
    return s.final();
}

const P: u64 = 0x1_1EDC_6F41;

/// x^e mod P, laid out as a reflected qword: degree d at bit 63-d.
fn xpow(comptime e: u32) u64 {
    @setEvalBranchQuota(100_000);
    var r: u64 = 1;
    for (0..e) |_| {
        r <<= 1;
        if (r & (1 << 32) != 0) r ^= P;
    }
    var out: u64 = 0;
    for (0..32) |d| {
        if (r >> @intCast(d) & 1 != 0) out |= cast(u64, 1) << @intCast(63 - d);
    }
    return out;
}

/// Constants to move a chunk `bits` on: {for Q1, for Q2}.
fn keys(comptime bits: u32) [2]u64 {
    return .{ xpow(bits + 64 - 1), xpow(bits - 1) };
}

/// Lo×lo and hi×hi carry-less products of each 128-bit lane, XORed.
/// `vex`: the AVX form (needed for 256 bits).
inline fn clmul(comptime n: comptime_int, comptime vex: bool, a: @Vector(n, u64), k: @Vector(n, u64)) @Vector(n, u64) {
    const V = @Vector(n, u64);
    if (vex) {
        const lo = asm ("vpclmulqdq $0x00, %[k], %[a], %[o]"
            : [o] "=x" (-> V),
            : [a] "x" (a),
              [k] "x" (k),
        );
        const hi = asm ("vpclmulqdq $0x11, %[k], %[a], %[o]"
            : [o] "=x" (-> V),
            : [a] "x" (a),
              [k] "x" (k),
        );
        return lo ^ hi;
    }
    const lo = asm ("pclmulqdq $0x00, %[k], %[o]"
        : [o] "=x" (-> V),
        : [a] "0" (a),
          [k] "x" (k),
    );
    const hi = asm ("pclmulqdq $0x11, %[k], %[o]"
        : [o] "=x" (-> V),
        : [a] "0" (a),
          [k] "x" (k),
    );
    return lo ^ hi;
}

/// Accumulators of `n` qwords (n/2 lanes) each, and four of them: each
/// step takes in 4·8·n bytes.
const ways = 4;

fn fold(comptime n: comptime_int, comptime vex: bool, crc: u32, bytes: []const u8) u32 {
    const V = @Vector(n, u64);
    const stride = ways * n * 8;
    // Two strides at least, or the folding does not pay.
    if (bytes.len < 2 * stride) return std_crc(crc, bytes);

    const load = struct {
        inline fn at(b: []const u8, off: usize) V {
            return @as(*align(1) const V, @ptrCast(b[off..].ptr)).*;
        }
    }.at;

    var acc: [ways]V = undefined;
    for (&acc, 0..) |*a, i| a.* = load(bytes, i * n * 8);
    // Start from the state: XOR it into the first 4 bytes.
    acc[0][0] ^= cast(u64, ~crc);

    const kv: V = @bitCast(@as([n / 2][2]u64, @splat(keys(stride * 8))));
    var off: usize = stride;
    while (bytes.len - off >= stride) : (off += stride) {
        inline for (&acc, 0..) |*a, i| a.* = clmul(n, vex, a.*, kv) ^ load(bytes, off + i * n * 8);
    }

    // Fold the lanes, in message order, into one.
    const k1: @Vector(2, u64) = keys(128);
    var lanes: [ways * n / 2]@Vector(2, u64) = @bitCast(acc);
    var one = lanes[0];
    for (lanes[1..]) |l| one = clmul(2, vex, one, k1) ^ l;
    // Then whole 16-byte chunks left.
    while (bytes.len - off >= 16) : (off += 16) {
        one = clmul(2, vex, one, k1) ^ @as(*align(1) const @Vector(2, u64), @ptrCast(bytes[off..].ptr)).*;
    }

    // From a zero state (std's crc of ~0), through the folded chunk and
    // the last bytes.
    const chunk: [16]u8 = @bitCast(one);
    return std_crc(std_crc(0xFFFF_FFFF, &chunk), bytes[off..]);
}

test "matches std at every length and offset" {
    var prng: std.Random.DefaultPrng = .init(0x5eed);
    const r = prng.random();
    var buf: [4096 + 64]u8 = undefined;
    r.bytes(&buf);
    var len: usize = 0;
    while (len <= 4096) : (len += if (len < 600) 1 else 37) {
        for ([_]usize{ 0, 1, 7, 13 }) |start| {
            const b = buf[start..][0..len];
            const want = std_crc(0, b);
            try std.testing.expectEqual(want, Crc.hash(b));
            if (has_pclmul) try std.testing.expectEqual(want, fold(2, false, 0, b));
            if (has_vpclmul) try std.testing.expectEqual(want, fold(2, true, 0, b));
            if (has_vpclmul) try std.testing.expectEqual(want, fold(4, true, 0, b));
        }
    }
}

test "updates in pieces as one" {
    var prng: std.Random.DefaultPrng = .init(7);
    const r = prng.random();
    var buf: [100_000]u8 = undefined;
    r.bytes(&buf);
    const want = std_crc(0, &buf);
    for ([_]usize{ 1, 255, 256, 1000, 4096, 65536 }) |piece| {
        var c: Crc = .init();
        var at: usize = 0;
        while (at < buf.len) {
            const end = @min(buf.len, at + piece + at % 3);
            c.update(buf[at..end]);
            at = end;
        }
        try std.testing.expectEqual(want, c.final());
    }
    try std.testing.expectEqual(cast(u32, 0xe3069283), Crc.hash("123456789"));
}
