const std = @import("std");

pub fn build(b: *std.Build) void {
    const target = b.standardTargetOptions(.{});
    const optimize = b.standardOptimizeOption(.{});

    // cyclone reads the ATS disk cache; grove uses it as a read-only tier.
    const cyclone = b.dependency("cyclone", .{ .target = target, .optimize = optimize }).module("cyclone");
    // Config files are TOML (JSON is still read, for Go grove's files).
    const toml = b.dependency("toml", .{ .target = target, .optimize = optimize }).module("toml");

    const mod = b.addModule("grove", .{
        .root_source_file = b.path("src/root.zig"),
        .target = target,
        .optimize = optimize,
        .imports = &.{
            .{ .name = "cyclone", .module = cyclone },
            .{ .name = "toml", .module = toml },
        },
    });

    const exe = b.addExecutable(.{
        .name = "grove",
        .root_module = b.createModule(.{
            .root_source_file = b.path("src/main.zig"),
            .target = target,
            .optimize = optimize,
            .imports = &.{
                .{ .name = "grove", .module = mod },
                .{ .name = "cyclone", .module = cyclone },
            },
        }),
    });
    b.installArtifact(exe);

    const run_cmd = b.addRunArtifact(exe);
    run_cmd.step.dependOn(b.getInstallStep());
    run_cmd.addPassthruArgs();
    b.step("run", "Run grove").dependOn(&run_cmd.step);

    const test_step = b.step("test", "Run unit tests");
    test_step.dependOn(&b.addRunArtifact(b.addTest(.{ .root_module = mod })).step);
    test_step.dependOn(&b.addRunArtifact(b.addTest(.{ .root_module = exe.root_module })).step);
}
