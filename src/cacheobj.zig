//! A response held in memory: Go grove's `cacheobj.CacheObj`.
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
    /// The request that fetched it (for Vary, and `canReuseStored`).
    req_fields: []const Field,
    resp_fields: []const Field,
    resp_cc: rfc.CacheControl,
    /// The status sent to clients.
    code: u16,
    /// The status the parent answered (304 after a revalidation).
    origin_code: u16,
    /// The parent's proxy host, for the event log.
    proxy: []const u8,
    /// When grove sent the request to the parent (seconds).
    req_time: i64,
    /// When grove received the parent's response.
    req_resp_time: i64,
    /// The parent's Date, or `req_resp_time` without one.
    resp_resp_time: i64,
    /// Last-Modified, or the Date without one.
    last_modified: i64,
    /// Bytes counted against the cache: the body (as in Go grove, headers
    /// are not counted).
    size: u64,
    hit_count: std.atomic.Value(u64) = .init(1),

    pub const Init = struct {
        body: []const u8,
        req_fields: []const Field,
        resp_fields: []const Field,
        code: u16,
        origin_code: u16,
        proxy: []const u8 = "",
        req_time: i64,
        req_resp_time: i64,
        resp_resp_time: i64,
        last_modified: i64,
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
            .req_time = in.req_time,
            .req_resp_time = in.req_resp_time,
            .resp_resp_time = in.resp_resp_time,
            .last_modified = in.last_modified,
            .size = in.body.len,
        };
        return obj;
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

test "create, retain, release" {
    const gpa = std.testing.allocator;
    var body = [_]u8{ 'h', 'i' };
    const obj = try CacheObj.create(gpa, .{
        .body = &body,
        .req_fields = &.{},
        .resp_fields = &.{.{ .name = "Cache-Control", .value = "max-age=9" }},
        .code = 200,
        .origin_code = 200,
        .req_time = 1,
        .req_resp_time = 2,
        .resp_resp_time = 2,
        .last_modified = 2,
    });
    body[0] = 'x';
    try std.testing.expectEqualStrings("hi", obj.body);
    try std.testing.expectEqual(@as(?i64, 9), obj.resp_cc.deltaSeconds("max-age"));
    _ = obj.retain();
    obj.release();
    obj.release();
}
