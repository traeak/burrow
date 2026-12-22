//! `burrow -sign-revalidate`: makes a revalidation rule, signed, for the
//! file a remap rule's `revalidate` names (docs/revalidate.md).

const std = @import("std");
const Io = std.Io;
const cast = @import("cast").cast;
const cli = @import("../../cli.zig");
const cose = @import("../cat/cose.zig");
const revalidate = @import("revalidate.zig");
const RuleText = revalidate.File.RuleText;
const fatal = cli.fatal;

pub fn signRule(arena: std.mem.Allocator, io: Io, args: []const []const u8) !void {
    if (args.len == 0) fatal("-sign-revalidate needs a key file; see burrow -h", .{});
    const now = Io.Clock.real.now(io).toSeconds();
    var alg: ?cose.Algorithm = null;
    var json = false;
    var lasts: ?i64 = null;
    var r: RuleText = .{ .regex = "", .time = now, .expires = 0 };
    var i: usize = 1;
    while (i < args.len) : (i += 1) {
        const a = args[i];
        if (std.mem.eql(u8, a, "-json")) {
            json = true;
            continue;
        }
        i += 1;
        if (i == args.len) fatal("unknown argument '{s}', or it needs a value; see burrow -h", .{a});
        const v = args[i];
        if (std.mem.eql(u8, a, "-alg")) {
            alg = std.meta.stringToEnum(cose.Algorithm, v) orelse fatal("bad algorithm '{s}': es256 or ps256", .{v});
        } else if (std.mem.eql(u8, a, "-regex")) {
            r.regex = v;
        } else if (std.mem.eql(u8, a, "-for")) {
            lasts = cast(i64, std.fmt.parseInt(u32, v, 10) catch fatal("bad number of seconds '{s}'", .{v}));
        } else if (std.mem.eql(u8, a, "-expires")) {
            r.expires = cast(i64, std.fmt.parseInt(u32, v, 10) catch fatal("bad time '{s}': seconds since 1970", .{v}));
        } else if (std.mem.eql(u8, a, "-at")) {
            r.time = cast(i64, std.fmt.parseInt(u32, v, 10) catch fatal("bad time '{s}': seconds since 1970", .{v}));
        } else fatal("unknown argument '{s}'; see burrow -h", .{a});
    }
    if (lasts) |s| r.expires = now + s;
    if (r.expires == 0) fatal("-sign-revalidate needs -for or -expires: as long as a response may be stored unused", .{});
    const kind = alg orelse fatal("-sign-revalidate needs an -alg: es256 or ps256", .{});
    if (kind == .hs256) fatal("-alg is es256 or ps256: with a secret, every tier could make rules", .{});
    var why: []const u8 = "";
    const re = revalidate.check(arena, r, now, &why) catch |err| switch (err) {
        error.InvalidRules => fatal("{s}", .{why}),
        error.OutOfMemory => return err,
    };
    re.deinit();
    const pem = Io.Dir.cwd().readFileAlloc(io, args[0], arena, .limited(1 << 20)) catch |err| fatal("'{s}': {s}", .{ args[0], @errorName(err) });
    const key = cose.Key.fromPrivatePem(kind, pem, &why) catch fatal("'{s}': {s}", .{ args[0], why });
    defer key.deinit();
    const out = try sign(arena, key, r);
    cli.output(io, try std.mem.concat(arena, u8, &.{ if (json) try jsonText(arena, out) else try zonText(arena, out), "\n" }));
}

/// `r`, signed with `key`.
pub fn sign(arena: std.mem.Allocator, key: cose.Key, r: RuleText) !RuleText {
    const bytes = try key.sign(arena, try revalidate.signedText(arena, r));
    const e = std.base64.url_safe_no_pad.Encoder;
    var out = r;
    out.signature = e.encode(try arena.alloc(u8, e.calcSize(bytes.len)), bytes);
    return out;
}

/// An entry of `rules`, with the comma after it.
pub fn zonText(arena: std.mem.Allocator, r: RuleText) ![]const u8 {
    return std.fmt.allocPrint(arena, ".{{ .regex = \"{f}\", .time = {d}, .expires = {d}, .signature = \"{s}\" }},", .{ std.zig.fmtString(r.regex), r.time, r.expires, r.signature });
}

pub fn jsonText(arena: std.mem.Allocator, r: RuleText) ![]const u8 {
    var out: std.Io.Writer.Allocating = .init(arena);
    try std.json.Stringify.value(r, .{}, &out.writer);
    return out.written();
}
