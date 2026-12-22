//! A writer that counts what passes through it to another, for the access
//! log's bytes sent. It holds the buffer; writes too large for it go
//! straight to the inner writer, so a large body is not copied twice.

const std = @import("std");
const cast = @import("cast").cast;
const Io = std.Io;

pub const Counted = struct {
    inner: *Io.Writer,
    /// Bytes handed to `inner`.
    passed: u64 = 0,
    writer: Io.Writer,

    pub fn init(inner: *Io.Writer, buffer: []u8) Counted {
        return .{ .inner = inner, .writer = .{ .vtable = &.{ .drain = drain, .flush = flush }, .buffer = buffer } };
    }

    /// A count with no writer behind it, of what `add` is told: an HTTP/2
    /// stream's bytes, whose frames go out through the connection's.
    pub fn tally() Counted {
        return .{ .inner = undefined, .writer = .{ .vtable = &.{ .drain = Io.Writer.failingDrain }, .buffer = &.{} } };
    }

    pub fn add(c: *Counted, n: u64) void {
        c.passed += n;
    }

    /// Everything written so far, buffered bytes included.
    pub fn count(c: *const Counted) u64 {
        return c.passed + c.writer.end;
    }

    /// What is buffered goes with `data`, in one write: a response's
    /// head and a large body leave in one syscall (and, with TCP_NODELAY,
    /// not as a small packet of their own).
    fn drain(w: *Io.Writer, data: []const []const u8, splat: usize) Io.Writer.Error!usize {
        const c: *Counted = @alignCast(@fieldParentPtr("writer", w));
        const n = try c.inner.writeSplatHeader(w.buffered(), data, splat);
        c.passed += n;
        return w.consume(n);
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
    try std.testing.expectEqual(cast(u64, 3), c.count());
    try c.writer.writeAll("0123456789abcdef");
    try c.writer.print("{d}", .{42});
    try std.testing.expectEqual(cast(u64, 21), c.count());
    try c.writer.flush();
    try std.testing.expectEqual(cast(u64, 21), c.count());
    try std.testing.expectEqualStrings("abc0123456789abcdef42", inner.buffered());
}

test "the buffered head and a large write reach the inner writer in one drain" {
    const Inner = struct {
        drains: usize = 0,
        got: std.ArrayList(u8) = .empty,
        writer: Io.Writer = .{ .vtable = &.{ .drain = drainInner }, .buffer = &.{} },
        fn drainInner(w: *Io.Writer, data: []const []const u8, splat: usize) Io.Writer.Error!usize {
            const self: *@This() = @alignCast(@fieldParentPtr("writer", w));
            self.drains += 1;
            var n: usize = 0;
            for (data[0 .. data.len - 1]) |d| {
                self.got.appendSlice(std.testing.allocator, d) catch return error.WriteFailed;
                n += d.len;
            }
            for (0..splat) |_| {
                self.got.appendSlice(std.testing.allocator, data[data.len - 1]) catch return error.WriteFailed;
                n += data[data.len - 1].len;
            }
            return n;
        }
    };
    var inner: Inner = .{};
    defer inner.got.deinit(std.testing.allocator);
    var buf: [8]u8 = undefined;
    var c: Counted = .init(&inner.writer, &buf);
    try c.writer.writeAll("head");
    try c.writer.writeAll("a body longer than the buffer");
    try std.testing.expectEqual(cast(usize, 1), inner.drains);
    try c.writer.flush();
    try std.testing.expectEqualStrings("heada body longer than the buffer", inner.got.items);
    try std.testing.expectEqual(cast(u64, 33), c.count());
}
