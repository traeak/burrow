const std = @import("std");

pub fn build(b: *std.Build) void {
    const target = b.standardTargetOptions(.{});
    const optimize = b.standardOptimizeOption(.{});

    // cyclone reads the ATS disk cache; burrow uses it as a read-only tier.
    const cyclone = b.dependency("cyclone", .{ .target = target, .optimize = optimize }).module("cyclone");
    // Config files are TOML.
    const toml = b.dependency("toml", .{ .target = target, .optimize = optimize }).module("toml");

    // burrow rules: the engine keeps its safety checks in every build, so
    // a bug in it is a clean abort rather than memory corruption.
    const rules = b.createModule(.{
        .root_source_file = b.path("src/rules/root.zig"),
        .target = target,
        .optimize = switch (optimize) {
            .Debug, .ReleaseSafe => optimize,
            .ReleaseFast, .ReleaseSmall => .ReleaseSafe,
        },
        // Patterns are matched with the system PCRE2.
        .link_libc = true,
    });
    rules.linkSystemLibrary("pcre2-8", .{ .use_pkg_config = .no });

    const mod = b.addModule("burrow", .{
        .root_source_file = b.path("src/root.zig"),
        .target = target,
        .optimize = optimize,
        .imports = &.{
            .{ .name = "cyclone", .module = cyclone },
            .{ .name = "toml", .module = toml },
            .{ .name = "rules", .module = rules },
        },
        // HTTPS serving: the system OpenSSL (libssl 3).
        .link_libc = true,
    });
    mod.linkSystemLibrary("ssl", .{ .use_pkg_config = .no });
    mod.linkSystemLibrary("crypto", .{ .use_pkg_config = .no });

    const exe = b.addExecutable(.{
        .name = "burrow",
        .root_module = b.createModule(.{
            .root_source_file = b.path("src/main.zig"),
            .target = target,
            .optimize = optimize,
            .imports = &.{
                .{ .name = "burrow", .module = mod },
                .{ .name = "cyclone", .module = cyclone },
            },
        }),
    });
    b.installArtifact(exe);

    const run_cmd = b.addRunArtifact(exe);
    run_cmd.step.dependOn(b.getInstallStep());
    run_cmd.addPassthruArgs();
    b.step("run", "Run burrow").dependOn(&run_cmd.step);

    const test_step = b.step("test", "Run unit tests");
    test_step.dependOn(&b.addRunArtifact(b.addTest(.{ .root_module = mod })).step);
    test_step.dependOn(&b.addRunArtifact(b.addTest(.{ .root_module = rules })).step);
    test_step.dependOn(&b.addRunArtifact(b.addTest(.{ .root_module = exe.root_module })).step);
}
