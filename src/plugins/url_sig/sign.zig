//! `burrow -sign-url` and `burrow -new-url-keys` (docs/url-sig.md).

const std = @import("std");
const Io = std.Io;
const cli = @import("../../cli.zig");
const url_sig = @import("url_sig.zig");
const fatal = cli.fatal;

/// `burrow -sign-url`: the URLs signed, a line each, on stdout.
pub fn signUrls(arena: std.mem.Allocator, io: Io, args: []const []const u8) !void {
    if (args.len == 0) fatal("-sign-url needs a key file; see burrow -h", .{});
    var why: []const u8 = "";
    const sig = url_sig.UrlSig.load(arena, io, args[0], &why) catch |err| switch (err) {
        error.InvalidRules => fatal("url_sig '{s}': {s}", .{ args[0], why }),
        error.OutOfMemory => return err,
    };
    defer sig.deinit();
    const now = Io.Clock.real.now(io).toSeconds();
    var o: url_sig.SignOptions = .{ .key = 0, .expires = now + 300 };
    var urls: std.ArrayList([]const u8) = .empty;
    var i: usize = 1;
    while (i < args.len) : (i += 1) {
        const a = args[i];
        if (std.mem.eql(u8, a, "-md5")) {
            o.algorithm = .md5;
        } else if (std.mem.eql(u8, a, "-in-path")) {
            o.in_path = true;
        } else if (a.len != 0 and a[0] == '-') {
            i += 1;
            if (i == args.len) fatal("unknown argument '{s}', or it needs a value; see burrow -h", .{a});
            const v = args[i];
            if (std.mem.eql(u8, a, "-key")) {
                o.key = std.fmt.parseInt(u8, v, 10) catch fatal("bad key number '{s}'", .{v});
            } else if (std.mem.eql(u8, a, "-for")) {
                o.expires = now + (std.fmt.parseInt(u32, v, 10) catch fatal("bad number of seconds '{s}'", .{v}));
            } else if (std.mem.eql(u8, a, "-expires")) {
                o.expires = std.fmt.parseInt(u32, v, 10) catch fatal("bad time '{s}': seconds since 1970", .{v});
            } else if (std.mem.eql(u8, a, "-client")) {
                o.client = v;
            } else if (std.mem.eql(u8, a, "-parts")) {
                o.parts = v;
            } else fatal("unknown argument '{s}'; see burrow -h", .{a});
        } else try urls.append(arena, a);
    }
    if (urls.items.len == 0) fatal("-sign-url needs a URL; see burrow -h", .{});
    var out: std.ArrayList(u8) = .empty;
    for (urls.items) |u| {
        const signed = try url_sig.sign(&sig, arena, u, o, &why) orelse fatal("'{s}': {s}", .{ u, why });
        try out.print(arena, "{s}\n", .{signed});
    }
    cli.output(io, out.items);
}

/// `burrow -new-url-keys`: a `url_sig` file of random keys, on stdout.
pub fn newUrlKeys(arena: std.mem.Allocator, io: Io) !void {
    var out: std.ArrayList(u8) = .empty;
    try out.appendSlice(arena, ".{\n    .keys = .{\n");
    for (0..16) |_| {
        var key: [24]u8 = undefined;
        io.randomSecure(&key) catch |err| fatal("no random bytes: {s}", .{@errorName(err)});
        var text: [32]u8 = undefined;
        try out.print(arena, "        \"{s}\",\n", .{std.base64.url_safe_no_pad.Encoder.encode(&text, &key)});
    }
    try out.appendSlice(arena, "    },\n}\n");
    cli.output(io, out.items);
}
