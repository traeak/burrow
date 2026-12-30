//! Keep the Linux fiber implementation out of non-Linux builds. The
//! application uses std.Io.Threaded there; these hooks are then no-ops.
const std = @import("std");
const builtin = @import("builtin");

pub const supported = builtin.os.tag == .linux;
pub const Uring = if (supported) @import("io_uring.zig") else Unsupported;

const Unsupported = struct {
    pub const InitOptions = struct {
        log2_ring_entries: u4 = 3,
        thread_limit: ?usize = null,
    };

    pub fn init(_: *@This(), _: std.mem.Allocator, _: InitOptions) error{UnsupportedPlatform}!void {
        return error.UnsupportedPlatform;
    }

    pub fn deinit(_: *@This()) void {}

    pub fn io(_: *@This()) std.Io {
        unreachable; // init cannot succeed on this platform.
    }

    pub fn placeChildrenInTurn() void {}
    pub fn sendDirect(_: bool) void {}
    pub fn threadIndex() ?u32 {
        return null;
    }
    pub fn threadCount(_: *const @This()) u32 {
        return 1;
    }
};

test "io_uring is unavailable off Linux" {
    if (supported) return error.SkipZigTest;
    var ev: Uring = undefined;
    try std.testing.expectError(error.UnsupportedPlatform, ev.init(std.testing.allocator, .{}));
    try std.testing.expectEqual(null, Uring.threadIndex());
}
