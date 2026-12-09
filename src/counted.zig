//! A writer that counts what passes through it to another, for the access
//! log's bytes sent. It holds the buffer; writes too large for it go
//! straight to the inner writer, so a large body is not copied twice.

const std = @import("std");
const Io = std.Io;

pub const Counted = struct {
    inner: *Io.Writer,
    /// Bytes handed to `inner`.
    passed: u64 = 0,
    writer: Io.Writer,

    pub fn init(inner: *Io.Writer, buffer: []u8) Counted {
        return .{ .inner = inner, .writer = .{ .vtable = &.{ .drain = drain, .flush = flush }, .buffer = buffer } };
    }

    /// Everything written so far, buffered bytes included.
    pub fn count(c: *const Counted) u64 {
        return c.passed + c.writer.end;
    }

    fn drain(w: *Io.Writer, data: []const []const u8, splat: usize) Io.Writer.Error!usize {
        const c: *Counted = @alignCast(@fieldParentPtr("writer", w));
        try c.pass();
        const n = try c.inner.writeSplat(data, splat);
        c.passed += n;
        return n;
    }

    fn flush(w: *Io.Writer) Io.Writer.Error!void {
        const c: *Counted = @alignCast(@fieldParentPtr("writer", w));
        try c.pass();
        try c.inner.flush();
    }

    fn pass(c: *Counted) Io.Writer.Error!void {
        const buffered = c.writer.buffered();
        if (buffered.len == 0) return;
        try c.inner.writeAll(buffered);
        c.passed += buffered.len;
        c.writer.end = 0;
    }
};

test "counts small and large writes, and passes them on in order" {
    var sink: [256]u8 = undefined;
    var inner: Io.Writer = .fixed(&sink);
    var buf: [8]u8 = undefined;
    var c: Counted = .init(&inner, &buf);
    try c.writer.writeAll("abc");
    try std.testing.expectEqual(@as(u64, 3), c.count());
    try c.writer.writeAll("0123456789abcdef");
    try c.writer.print("{d}", .{42});
    try std.testing.expectEqual(@as(u64, 21), c.count());
    try c.writer.flush();
    try std.testing.expectEqual(@as(u64, 21), c.count());
    try std.testing.expectEqualStrings("abc0123456789abcdef42", inner.buffered());
}
