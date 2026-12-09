//! A response held in memory.
//!
//! Each object owns an arena holding everything it points to, and a
//! reference count: the memory cache holds one reference, and every
//! request serving it holds another, so eviction never frees an object
//! that is still being sent.

const std = @import("std");
const Io = std.Io;
const http = @import("http.zig");
const rfc = @import("rfc.zig");
const Field = http.Field;

pub const CacheObj = struct {
    arena: std.heap.ArenaAllocator,
    refs: std.atomic.Value(u32) = .init(1),

    body: []const u8,
    /// The request that fetched it (for Vary).
    req_fields: []const Field,
    resp_fields: []const Field,
    resp_cc: rfc.CacheControl,
    /// The status sent to clients.
    code: u16,
    /// The status the parent answered (304 after a revalidation).
    origin_code: u16,
    /// The parent's proxy host, for the event log.
    proxy: []const u8,
    /// When burrow sent the request to the parent, or last validated the
    /// response (seconds; RFC 9111 §4.2.3 request_time).
    request_time: i64,
    /// When burrow received that response (response_time).
    response_time: i64,
    /// Whether the response may be stored (RFC 9111 §3), so shared with
    /// other requests: concurrent ones collapsed onto its fetch included.
    storable: bool,
    /// The body is not held here but in the cyclone tier (an ATS object
    /// too large to promote, kept here only with its freshened fields).
    tier_body: bool,
    /// For `tier_body`: the tier object's response time, to know it is
    /// still the same object.
    tier_stamp: i64,
    /// Bytes counted against the cache: the body and the response fields
    /// (all there is of a `tier_body` object).
    size: u64,
    hit_count: std.atomic.Value(u64) = .init(1),
    /// Set while the body is still arriving (`createFilling`): only its
    /// first `Fill.wait` bytes are there yet.
    fill: ?*Fill = null,

    /// A body being filled by one task while others read what has come.
    pub const Fill = struct {
        io: Io,
        buf: []u8,
        mutex: Io.Mutex = .init,
        cond: Io.Condition = .init,
        filled: usize = 0,
        state: State = .filling,
        /// For `failed`: the status a client that has had nothing yet
        /// is given (502, or 504 if the parent stopped sending).
        fail_code: u16 = 502,

        pub const State = enum { filling, done, failed };

        /// The filler: `n` more bytes are in `buf`.
        pub fn add(f: *Fill, n: usize) void {
            f.mutex.lockUncancelable(f.io);
            defer f.mutex.unlock(f.io);
            f.filled += n;
            f.cond.broadcast(f.io);
        }

        /// The filler: the body is whole, or will not be.
        pub fn end(f: *Fill, ok: bool, fail_code: u16) void {
            f.mutex.lockUncancelable(f.io);
            defer f.mutex.unlock(f.io);
            std.debug.assert(f.state == .filling);
            if (ok) std.debug.assert(f.filled == f.buf.len);
            f.state = if (ok) .done else .failed;
            f.fail_code = fail_code;
            f.cond.broadcast(f.io);
        }

        /// Waits until more than `have` bytes are there (or all are), and
        /// returns how many are. Fails once the fill has failed.
        pub fn wait(f: *Fill, have: usize) error{FillFailed}!usize {
            f.mutex.lockUncancelable(f.io);
            defer f.mutex.unlock(f.io);
            while (true) {
                if (f.state == .failed) return error.FillFailed;
                if (f.filled > have or f.filled == f.buf.len) return f.filled;
                f.cond.waitUncancelable(f.io, &f.mutex);
            }
        }

        /// The state, once the first byte is there or the fill has ended.
        pub fn started(f: *Fill) State {
            f.mutex.lockUncancelable(f.io);
            defer f.mutex.unlock(f.io);
            while (f.state == .filling and f.filled == 0 and f.buf.len != 0) f.cond.waitUncancelable(f.io, &f.mutex);
            return f.state;
        }

        pub fn failed(f: *Fill) bool {
            f.mutex.lockUncancelable(f.io);
            defer f.mutex.unlock(f.io);
            return f.state == .failed;
        }
    };

    pub const Init = struct {
        body: []const u8,
        req_fields: []const Field,
        resp_fields: []const Field,
        code: u16,
        origin_code: u16,
        proxy: []const u8 = "",
        request_time: i64,
        response_time: i64,
        storable: bool = false,
        tier_body: bool = false,
        tier_stamp: i64 = 0,
    };

    /// Copies `in` into a new object with one reference.
    pub fn create(gpa: std.mem.Allocator, in: Init) !*CacheObj {
        const obj = try gpa.create(CacheObj);
        errdefer gpa.destroy(obj);
        obj.arena = .init(gpa);
        errdefer obj.arena.deinit();
        const a = obj.arena.allocator();
        const resp = try http.dupe(a, in.resp_fields);
        obj.* = .{
            .arena = obj.arena,
            .body = try a.dupe(u8, in.body),
            .req_fields = try http.dupe(a, in.req_fields),
            .resp_fields = resp,
            .resp_cc = try rfc.parseCacheControl(a, resp),
            .code = in.code,
            .origin_code = in.origin_code,
            .proxy = try a.dupe(u8, in.proxy),
            .request_time = in.request_time,
            .response_time = in.response_time,
            .storable = in.storable,
            .tier_body = in.tier_body,
            .tier_stamp = in.tier_stamp,
            .size = in.body.len + fieldBytes(resp),
        };
        return obj;
    }

    /// Like `create`, with a body of `len` bytes still to come: write them
    /// into `obj.fill.?.buf`, saying so with `Fill.add`, then `Fill.end`.
    /// `in.body` is not used.
    pub fn createFilling(gpa: std.mem.Allocator, io: Io, in: Init, len: usize) !*CacheObj {
        var init = in;
        init.body = "";
        const obj = try create(gpa, init);
        errdefer obj.release();
        const a = obj.arena.allocator();
        const buf = try a.alloc(u8, len);
        const f = try a.create(Fill);
        f.* = .{ .io = io, .buf = buf };
        obj.body = buf;
        obj.size += len;
        obj.fill = f;
        return obj;
    }

    /// Whether the whole body is there.
    pub fn complete(obj: *const CacheObj) bool {
        const f = obj.fill orelse return true;
        f.mutex.lockUncancelable(f.io);
        defer f.mutex.unlock(f.io);
        return f.state == .done;
    }

    /// The object as RFC 9111's rules see it.
    pub fn stored(obj: *const CacheObj) rfc.Stored {
        return .{ .code = obj.code, .fields = obj.resp_fields, .cc = obj.resp_cc, .request_time = obj.request_time, .response_time = obj.response_time };
    }

    pub fn retain(obj: *CacheObj) *CacheObj {
        _ = obj.refs.fetchAdd(1, .monotonic);
        return obj;
    }

    pub fn release(obj: *CacheObj) void {
        if (obj.refs.fetchSub(1, .acq_rel) != 1) return;
        const gpa = obj.arena.child_allocator;
        obj.arena.deinit();
        gpa.destroy(obj);
    }
};

fn fieldBytes(fields: []const Field) u64 {
    var n: u64 = 0;
    for (fields) |f| n += f.name.len + f.value.len + 4;
    return n;
}

test "create, retain, release" {
    const gpa = std.testing.allocator;
    var body = [_]u8{ 'h', 'i' };
    const obj = try CacheObj.create(gpa, .{
        .body = &body,
        .req_fields = &.{},
        .resp_fields = &.{.{ .name = "Cache-Control", .value = "max-age=9" }},
        .code = 200,
        .origin_code = 200,
        .request_time = 1,
        .response_time = 2,
    });
    body[0] = 'x';
    try std.testing.expectEqualStrings("hi", obj.body);
    try std.testing.expectEqual(rfc.CacheControl.Delta{ .value = 9 }, obj.resp_cc.delta("max-age"));
    _ = obj.retain();
    obj.release();
    obj.release();
}

test "a filling body: readers see bytes in order, and a failure wakes them" {
    const io = std.testing.io;
    const gpa = std.testing.allocator;
    const obj = try CacheObj.createFilling(gpa, io, .{ .body = "", .req_fields = &.{}, .resp_fields = &.{}, .code = 200, .origin_code = 200, .request_time = 0, .response_time = 0 }, 6);
    defer obj.release();
    const f = obj.fill.?;
    try std.testing.expect(!obj.complete());
    @memcpy(f.buf[0..3], "abc");
    f.add(3);
    try std.testing.expectEqual(@as(usize, 3), try f.wait(0));
    try std.testing.expectEqual(CacheObj.Fill.State.filling, f.started());
    const Reader = struct {
        fn run(fl: *CacheObj.Fill) error{FillFailed}!usize {
            return fl.wait(3);
        }
    };
    var later = try io.concurrent(Reader.run, .{f});
    @memcpy(f.buf[3..6], "def");
    f.add(3);
    try std.testing.expectEqual(@as(usize, 6), try later.await(io));
    f.end(true, 0);
    try std.testing.expect(obj.complete());
    try std.testing.expectEqualStrings("abcdef", obj.body);

    const o2 = try CacheObj.createFilling(gpa, io, .{ .body = "", .req_fields = &.{}, .resp_fields = &.{}, .code = 200, .origin_code = 200, .request_time = 0, .response_time = 0 }, 6);
    defer o2.release();
    var waiting = try io.concurrent(Reader.run, .{o2.fill.?});
    o2.fill.?.end(false, 504);
    try std.testing.expectError(error.FillFailed, waiting.await(io));
    try std.testing.expectEqual(CacheObj.Fill.State.failed, o2.fill.?.started());
    try std.testing.expectEqual(@as(u16, 504), o2.fill.?.fail_code);
}
