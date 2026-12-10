//! An example plugin (docs/plugins.md), in every hook: it stamps responses
//! with its build and its config, refuses requests that carry `X-Deny`,
//! fails those that carry `X-Fail`, and passes states between its hooks
//! (and to the rules files after it). For a request whose `X-Transform`
//! is its config, it changes the response's body: every "a" doubled.
//!
//! Its config is a label. "fail" makes no instance, to show how a plugin
//! refuses a config. "broken-early" and "broken-late" fail a transform
//! after 1000 and after 100000 bytes. "whole" reads the body whole first,
//! and puts the response's status and type before it.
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
        // Whether the body is changed depends on the request: so must
        // what a cache serves.
        try txn.addHeader(.server_response, "Vary", "X-Transform");
        const want = txn.header(.client_request, "X-Transform") orelse return;
        if (std.mem.eql(u8, want, s.label) and txn.transformBody())
            try txn.addHeader(.server_response, "X-Stamp-Transformed", s.label);
    }

    /// Every "a" doubled, as the body comes.
    pub fn transformBody(s: *Stamp, body: *bp.Body) !void {
        if (std.mem.eql(u8, s.label, "whole")) return transformWhole(body);
        const fail_after: ?usize = if (std.mem.eql(u8, s.label, "broken-early"))
            1000
        else if (std.mem.eql(u8, s.label, "broken-late")) 100_000 else null;
        var written: usize = 0;
        while (true) {
            const chunk = body.in.peekGreedy(1) catch |err| switch (err) {
                error.EndOfStream => break,
                else => |e| return e,
            };
            for (chunk) |c| {
                if (c == 'a') try body.out.writeAll("aa") else try body.out.writeByte(c);
            }
            body.in.toss(chunk.len);
            written += chunk.len;
            if (fail_after) |n| if (written >= n) return error.Broken;
        }
    }

    pub fn sendResponse(s: *Stamp, txn: bp.Txn) !void {
        var buf: [256]u8 = undefined;
        const v = try std.fmt.bufPrint(&buf, "{s}/{s}", .{ options.build, s.label });
        try txn.addHeader(.client_response, "X-Stamp", v);
    }
};

/// "whole": the body read whole, then written changed, after "[STATUS
/// TYPE]".
fn transformWhole(body: *bp.Body) !void {
    const all = try body.readAll(Stamp.gpa, 16 << 20);
    defer Stamp.gpa.free(all);
    try body.out.print("[{d} {s}]", .{ body.status(), body.header("Content-Type") orelse "?" });
    for (all) |c| {
        if (c == 'a') try body.out.writeAll("aa") else try body.out.writeByte(c);
    }
}

comptime {
    bp.exportPlugin(Stamp, "stamp");
}
