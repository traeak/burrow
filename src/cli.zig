//! For burrow's commands.

const std = @import("std");

pub fn fatal(comptime fmt: []const u8, args: anytype) noreturn {
    std.debug.print("burrow: " ++ fmt ++ "\n", args);
    std.process.exit(1);
}

/// Prints `text`, the command's result.
pub fn output(io: std.Io, text: []const u8) void {
    std.Io.File.stdout().writeStreamingAll(io, text) catch |err| fatal("stdout: {s}", .{@errorName(err)});
}
