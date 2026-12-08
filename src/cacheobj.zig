//! A response held in memory.
//!
//! Each object owns an arena holding everything it points to, and a
//! reference count: the memory cache holds one reference, and every
//! request serving it holds another, so eviction never frees an object
//! that is still being sent.

const std = @import("std");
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
