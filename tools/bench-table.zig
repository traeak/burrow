//! Times lookups in a store's table (src/disk/table.zig) by the kind of
//! memory it lies in: a memfd, as burrow maps it, or anonymous memory, in
//! 4 KiB pages or 2 MiB ones (docs/index-size.md, "The table in a memfd").
//!
//! zig build-exe -O ReleaseFast -fllvm -lc --dep table \
//!     -Mroot=tools/bench-table.zig -Mtable=src/disk/table.zig
//! ./bench-table MEMORY GB [CPU]
//!
//! MEMORY is memfd (`Table.initBuckets`: huge pages only as
//! `shmem_enabled` gives them), memfd-collapse (the same, then
//! MADV_COLLAPSE), memfd-aligned (its address on 2 MiB, then
//! MADV_COLLAPSE), anon-4k or anon-2m. The table is filled to the load it
//! is sized for. Prints one line of JSON, with how much of the table the
//! kernel says is in huge pages: a run that asked for them and did not get
//! them shows it there.

const std = @import("std");
const linux = std.os.linux;
const table = @import("table");
const Table = table.Table;

const block = 4096;
const log_start = 3 * block;
const huge = 2 << 20;
const fillers = 16;

fn now() u64 {
    var ts: std.c.timespec = undefined;
    _ = std.c.clock_gettime(.MONOTONIC, &ts);
    return @as(u64, @intCast(ts.sec)) * std.time.ns_per_s + @as(u64, @intCast(ts.nsec));
}

/// The time stamp counter, after everything before it and before
/// everything after.
inline fn tsc() u64 {
    var lo: u32 = undefined;
    var hi: u32 = undefined;
    asm volatile ("mfence; lfence; rdtsc; lfence"
        : [lo] "={eax}" (lo),
          [hi] "={edx}" (hi),
        :
        : .{ .memory = true });
    return @as(u64, hi) << 32 | lo;
}

fn mix(x: u64) u64 {
    var z = x +% 0x9e3779b97f4a7c15;
    z = (z ^ (z >> 30)) *% 0xbf58476d1ce4e5b9;
    z = (z ^ (z >> 27)) *% 0x94d049bb133111eb;
    return z ^ (z >> 31);
}

/// Key `i`'s hash. Its filler (`i % fillers`) is its top bits, so each
/// filler has its own share of the buckets.
fn keyHash(i: u64) table.KeyHash {
    const hi = (i % fillers) << 60 | mix(i) >> 4;
    return @as(u128, hi) << 64 | mix(i ^ 0x5555_5555_5555_5555);
}

/// A number below `n`, from 64 random bits.
fn below(r: u64, n: u64) u64 {
    return @intCast((@as(u128, r) * n) >> 64);
}

const Bench = struct {
    t: Table,
    n: u64,
    head: u64,
    limit: u64,

    fn put(b: *Bench, t: *Table, i: u64) !Table.Put {
        return t.put(keyHash(i), log_start + i * block, block, b.limit + i * block, i, b.head, b.limit);
    }

    fn fillPart(b: *Bench, k: u64) void {
        // Its own copy: the counts in it are not shared.
        var t = b.t;
        t.hooks.no_mark = true;
        var i = k;
        while (i < b.n) : (i += fillers) _ = b.put(&t, i) catch unreachable;
    }

    const Kind = enum { none, hit, miss, put };

    /// Nanoseconds an operation, `ops` of them on random keys, each key
    /// chosen by the result before it. `none`: the loop and the key alone.
    fn chain(b: *Bench, comptime kind: Kind, ops: u64, seed: u64, found: *u64) f64 {
        var s = seed;
        var hits: u64 = 0;
        const start = now();
        for (0..ops) |_| {
            const i = below(mix(s), b.n);
            s +%= 1;
            switch (kind) {
                .none => s +%= @truncate(keyHash(i) >> 127),
                .hit, .miss => if (b.t.get(keyHash(if (kind == .hit) i else i + b.n), b.head, b.limit)) |e| {
                    hits += 1;
                    s +%= e.off;
                },
                .put => s +%= @backingInt((b.put(&b.t, i) catch unreachable).how),
            }
        }
        const took = now() - start;
        std.mem.doNotOptimizeAway(s);
        found.* = hits;
        return @as(f64, @floatFromInt(took)) / @as(f64, @floatFromInt(ops));
    }
};

fn pin(cpu: usize) void {
    var set: linux.cpu_set_t = @splat(0);
    set[cpu / @bitSizeOf(usize)] |= @as(usize, 1) << @intCast(cpu % @bitSizeOf(usize));
    linux.sched_setaffinity(0, &set) catch @panic("sched_setaffinity");
}

fn check(rc: usize) !usize {
    if (linux.errno(rc) != .SUCCESS) {
        std.debug.print("{t}\n", .{linux.errno(rc)});
        return error.Failed;
    }
    return rc;
}

/// A table of `n` buckets at an address on 2 MiB, shared or anonymous.
fn aligned(n: u64, shared: bool) !Table {
    const len = 4096 + n * 256;
    const room = try check(linux.mmap(null, len + huge, .{}, .{ .TYPE = .PRIVATE, .ANONYMOUS = true, .NORESERVE = true }, -1, 0));
    const at = std.mem.alignForward(usize, room, huge);
    var fd: i32 = -1;
    if (shared) {
        fd = @intCast(try check(linux.memfd_create("bench-table", 0)));
        _ = try check(linux.ftruncate(fd, @intCast(len)));
    }
    _ = try check(linux.mmap(@ptrFromInt(at), len, .{ .READ = true, .WRITE = true }, .{ .TYPE = if (shared) .SHARED else .PRIVATE, .ANONYMOUS = !shared, .FIXED = true }, fd, 0));
    const p: [*]table.Bucket = @ptrFromInt(at + 4096);
    var t: Table = .{ .buckets = p[0..n], .page = @ptrFromInt(at), .log_start = log_start, .log_len = 0 };
    for (&t.dirty) |*d| d.* = try std.DynamicBitSetUnmanaged.initFull(std.heap.page_allocator, n / table.buckets_per_block);
    return t;
}

/// MiB of the mapping at `addr` in huge pages, as smaps counts it.
fn hugeMiB(addr: usize) !u64 {
    const f = std.c.fopen("/proc/self/smaps", "r") orelse return error.Failed;
    defer _ = std.c.fclose(f);
    const buf = try std.heap.page_allocator.alloc(u8, 4 << 20);
    defer std.heap.page_allocator.free(buf);
    var n: usize = 0;
    while (true) {
        const got = std.c.fread(buf[n..].ptr, 1, buf.len - n, f);
        if (got == 0) break;
        n += got;
    }
    var in = false;
    var kib: u64 = 0;
    var lines = std.mem.tokenizeScalar(u8, buf[0..n], '\n');
    while (lines.next()) |l| {
        const word = l[0 .. std.mem.indexOfScalar(u8, l, ' ') orelse l.len];
        if (std.mem.indexOfScalar(u8, word, '-')) |dash| {
            const from = std.fmt.parseInt(usize, word[0..dash], 16) catch continue;
            const to = std.fmt.parseInt(usize, word[dash + 1 ..], 16) catch continue;
            in = from <= addr and addr < to;
        } else if (in and (std.mem.eql(u8, word, "AnonHugePages:") or std.mem.eql(u8, word, "ShmemPmdMapped:"))) {
            var parts = std.mem.tokenizeScalar(u8, l[word.len..], ' ');
            kib += try std.fmt.parseInt(u64, parts.next().?, 10);
        }
    }
    return kib >> 10;
}

const Reader = struct {
    b: Bench,
    cpu: usize,
    ops: u64,
    ns: f64 = 0,

    fn run(r: *Reader) void {
        pin(r.cpu);
        var found: u64 = 0;
        r.ns = r.b.chain(.hit, r.ops, mix(r.cpu + 100), &found);
    }
};

pub fn main(init: std.process.Init.Minimal) !void {
    var args = init.args.iterate();
    _ = args.next();
    const memory = args.next() orelse return error.Usage;
    const gb = try std.fmt.parseFloat(f64, args.next() orelse return error.Usage);
    const cpu = try std.fmt.parseInt(usize, args.next() orelse "8", 10);

    const buckets = @as(u64, @intFromFloat(gb * 1e9 / 256)) / 16 * 16;
    const n = buckets * table.slots_per_bucket * table.load_num / table.load_den;
    const lap = n * block;

    const anon = std.mem.startsWith(u8, memory, "anon");
    const own = anon or std.mem.eql(u8, memory, "memfd-aligned");
    var b: Bench = .{
        .t = if (own) try aligned(buckets, !anon) else try Table.initBuckets(buckets, log_start, lap),
        .n = n,
        .head = 3 * lap,
        .limit = 2 * lap,
    };
    b.t.log_len = lap;
    const addr = @intFromPtr(b.t.page);
    const len = 4096 + buckets * 256;
    if (anon) _ = try check(linux.madvise(@ptrFromInt(addr), len, if (std.mem.eql(u8, memory, "anon-2m")) linux.MADV.HUGEPAGE else linux.MADV.NOHUGEPAGE));

    var start = now();
    var threads: [fillers]std.Thread = undefined;
    for (&threads, 0..) |*th, k| th.* = try std.Thread.spawn(.{}, Bench.fillPart, .{ &b, k });
    for (threads) |th| th.join();
    const fill_ms = (now() - start) / std.time.ns_per_ms;

    start = now();
    var collapse: linux.E = .SUCCESS;
    if (std.mem.eql(u8, memory, "memfd-collapse") or std.mem.eql(u8, memory, "memfd-aligned")) {
        const MADV_COLLAPSE = 25;
        collapse = linux.errno(linux.madvise(@ptrFromInt(addr), len, MADV_COLLAPSE));
    }
    const collapse_ms = (now() - start) / std.time.ns_per_ms;
    const huge_mib = try hugeMiB(addr);

    pin(cpu);
    var found: u64 = 0;
    var missed: u64 = 0;
    var dummy: u64 = 0;
    const ops = 20_000_000;
    _ = b.chain(.hit, ops / 4, 1, &dummy);
    const none = b.chain(.none, ops, 2, &dummy);
    const hit = b.chain(.hit, ops, 3, &found);
    const miss = b.chain(.miss, ops, 4, &missed);
    const put = b.chain(.put, ops, 5, &dummy);

    // A lookup after other work has emptied the caches and the TLB: 64 MiB
    // of 4 KiB pages read between two lookups, each timed alone.
    const other = try std.heap.page_allocator.alignedAlloc(u64, .fromByteUnits(huge), (64 << 20) / 8);
    _ = linux.madvise(@ptrCast(other.ptr), 64 << 20, linux.MADV.NOHUGEPAGE);
    for (other, 0..) |*w, i| w.* = i;
    const samples = 3000;
    var cold: [samples]u64 = undefined;
    var floor: [samples]u64 = undefined;
    const c0 = tsc();
    const t0 = now();
    var s: u64 = 6;
    for (&cold, &floor) |*c, *fl| {
        const h = keyHash(below(mix(s), n));
        var sum: u64 = 0;
        var i: usize = 0;
        while (i < other.len) : (i += 8) sum +%= other[i];
        std.mem.doNotOptimizeAway(sum);
        const f0 = tsc();
        fl.* = tsc() - f0;
        const at = tsc();
        const e = b.t.get(h, b.head, b.limit);
        std.mem.doNotOptimizeAway(e);
        c.* = tsc() - at;
        s +%= 1;
    }
    const per_ns = @as(f64, @floatFromInt(tsc() - c0)) / @as(f64, @floatFromInt(now() - t0));
    std.mem.sort(u64, &cold, {}, std.sort.asc(u64));
    std.mem.sort(u64, &floor, {}, std.sort.asc(u64));
    const base = floor[samples / 2];
    const ns = struct {
        fn of(ticks: u64, less: u64, per: f64) f64 {
            return @as(f64, @floatFromInt(ticks -| less)) / per;
        }
    }.of;

    // Eight readers at once, on the eight cores of CPU 8's L3 cache.
    var readers: [8]Reader = undefined;
    for (&readers, 0..) |*r, k| r.* = .{ .b = b, .cpu = 8 + k, .ops = ops / 2 };
    var rt: [8]std.Thread = undefined;
    for (&rt, &readers) |*th, *r| th.* = try std.Thread.spawn(.{}, Reader.run, .{r});
    for (rt) |th| th.join();
    var eight: f64 = 0;
    for (readers) |r| eight += r.ns / 8;

    std.debug.print("{{\"memory\":\"{s}\",\"gb\":{d},\"entries\":{d},\"align\":{d},\"collapse\":\"{t}\",\"huge_mib\":{d},\"table_mib\":{d},\"fill_ms\":{d},\"collapse_ms\":{d},\"loop\":{d:.1},\"hit\":{d:.1},\"miss\":{d:.1},\"put\":{d:.1},\"hit8\":{d:.1},\"cold50\":{d:.0},\"cold90\":{d:.0},\"cold99\":{d:.0},\"found\":{d:.4},\"false\":{d}}}\n", .{
        memory, gb,  n,    addr % huge, collapse, huge_mib,                            len >> 20,                                fill_ms,                                    collapse_ms,
        none,   hit, miss, put,         eight,    ns(cold[samples / 2], base, per_ns), ns(cold[samples * 9 / 10], base, per_ns), ns(cold[samples * 99 / 100], base, per_ns), @as(f64, @floatFromInt(found)) / ops,
        missed,
    });
}
