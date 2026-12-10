//! An example plugin (docs/plugins.md), in every hook: it stamps responses
//! with its build and its config, refuses requests that carry `X-Deny`,
//! fails those that carry `X-Fail`, and passes states between its hooks
//! (and to the rules files after it).
//!
//! Its config is a label. "fail" makes no instance, to show how a plugin
//! refuses a config.
//!
//!     zig build plugins   # zig-out/lib/libstamp.so

const std = @import("std");
const bp = @import("burrow_plugin");
/// `build`: a label for this build, so a test can tell two builds apart.
const options = @import("options");

const Stamp = struct {
    label: []const u8,

    const gpa = std.heap.c_allocator;

    pub fn init(config: []const u8) !*Stamp {
        if (std.mem.eql(u8, config, "fail")) return error.ConfigRefused;
        const s = try gpa.create(Stamp);
        errdefer gpa.destroy(s);
        s.* = .{ .label = try gpa.dupe(u8, config) };
        return s;
    }

    pub fn deinit(s: *Stamp) void {
        gpa.free(s.label);
        gpa.destroy(s);
    }

    pub fn remap(s: *Stamp, txn: bp.Txn) !void {
        if (txn.header(.client_request, "X-Fail") != null) return error.Asked;
        if (txn.header(.client_request, "X-Deny") != null)
            return txn.respond(403, "denied by stamp\n", "text/plain");
        try txn.setState("stamp", s.label);
        try txn.setHeader(.client_request, "X-Stamp-Seen", options.build);
    }

    /// To the parent: says which build sent it, in a state the response
    /// hook reads.
    pub fn sendRequest(_: *Stamp, txn: bp.Txn) !void {
        try txn.setHeader(.server_request, "X-Stamp-Build", options.build);
        try txn.setState("sent", options.build);
    }

    /// The parent's response, before it is stored: so a hit has it too.
    pub fn readResponse(s: *Stamp, txn: bp.Txn) !void {
        var buf: [256]u8 = undefined;
        const v = try std.fmt.bufPrint(&buf, "{s}:{s}", .{ s.label, txn.state("sent") orelse "none" });
        try txn.addHeader(.server_response, "X-Stamp-Read", v);
    }

    pub fn sendResponse(s: *Stamp, txn: bp.Txn) !void {
        var buf: [256]u8 = undefined;
        const v = try std.fmt.bufPrint(&buf, "{s}/{s}", .{ options.build, s.label });
        try txn.addHeader(.client_response, "X-Stamp", v);
    }
};

comptime {
    bp.exportPlugin(Stamp, "stamp");
}
