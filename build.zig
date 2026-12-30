const std = @import("std");

pub fn build(b: *std.Build) void {
    const target = b.standardTargetOptions(.{});
    const optimize = b.standardOptimizeOption(.{});
    // LLD resolves EL8's __libc_csu_init/fini from libc_nonshared.a.
    const old_glibc = target.result.os.tag == .linux and target.result.isGnuLibC() and
        target.result.os.version_range.linux.glibc.order(.{ .major = 2, .minor = 34, .patch = 0 }) == .lt;
    const use_lld: ?bool = b.option(bool, "use-lld", "Use LLVM code generation and LLD instead of Zig's native linker") orelse
        if (old_glibc) true else null;
    const use_llvm: ?bool = if (use_lld == true) true else null;

    // burrow rules: the engine keeps its safety checks in every build, so
    // a bug in it is a clean abort rather than memory corruption.
    const checked: std.builtin.OptimizeMode = switch (optimize) {
        .Debug, .ReleaseSafe => optimize,
        .ReleaseFast, .ReleaseSmall => .ReleaseSafe,
    };

    // Number casts (src/cast.zig). Whether a cast is checked goes by this
    // module's mode, not its user's, so it has the rules'.
    const cast = b.createModule(.{
        .root_source_file = b.path("src/cast.zig"),
        .target = target,
        .optimize = checked,
    });

    const rules = b.createModule(.{
        .root_source_file = b.path("src/rules/root.zig"),
        .target = target,
        .optimize = checked,
        .imports = &.{.{ .name = "cast", .module = cast }},
        // Patterns are matched with the system PCRE2.
        .link_libc = true,
    });
    // Homebrew PCRE2 uses pkg-config; OpenSSL 3 gets an explicit prefix below.
    const pkg_config: std.Build.Module.SystemLib.UsePkgConfig = if (target.result.os.tag == .macos) .yes else .no;
    rules.linkSystemLibrary("pcre2-8", .{ .use_pkg_config = pkg_config });

    // What a plugin imports (docs/plugins.md), and burrow's side of the
    // same interface.
    const plugin_sdk = b.addModule("burrow_plugin", .{
        .root_source_file = b.path("src/plugin_sdk.zig"),
        .target = target,
        .optimize = optimize,
    });

    const mod = b.addModule("burrow", .{
        .root_source_file = b.path("src/root.zig"),
        .target = target,
        .optimize = optimize,
        .imports = &.{
            .{ .name = "cast", .module = cast },
            .{ .name = "rules", .module = rules },
            .{ .name = "burrow_plugin", .module = plugin_sdk },
        },
        // HTTPS serving: the system OpenSSL (libssl 3).
        .link_libc = true,
    });
    if (target.result.os.tag == .macos) {
        const default_prefix = if (target.result.cpu.arch == .aarch64) "/opt/homebrew/opt/openssl@3" else "/usr/local/opt/openssl@3";
        const prefix = b.option([]const u8, "openssl-prefix", "OpenSSL 3's install prefix (macOS; default Homebrew's openssl@3)") orelse default_prefix;
        mod.addLibraryPath(.{ .cwd_relative = b.pathJoin(&.{ prefix, "lib" }) });
        mod.linkSystemLibrary("ssl", .{ .use_pkg_config = .no });
        mod.linkSystemLibrary("crypto", .{ .use_pkg_config = .no });
    } else {
        // EL8 uses openssl3.pc; never probe host packages for cross-builds.
        const openssl3 = target.query.isNative() and switch (b.runFallible(&.{ "pkg-config", "--exists", "openssl3" }, .{
            .stderr_behavior = .ignore,
        })) {
            .success => true,
            else => false,
        };
        if (openssl3) {
            mod.linkSystemLibrary("ssl3", .{ .use_pkg_config = .force });
            mod.linkSystemLibrary("crypto3", .{ .use_pkg_config = .force });
        } else {
            mod.linkSystemLibrary("ssl", .{ .use_pkg_config = .no });
            mod.linkSystemLibrary("crypto", .{ .use_pkg_config = .no });
        }
    }

    const exe = b.addExecutable(.{
        .name = "burrow",
        .use_lld = use_lld,
        .use_llvm = use_llvm,
        .root_module = b.createModule(.{
            .root_source_file = b.path("src/main.zig"),
            .target = target,
            .optimize = optimize,
            .imports = &.{
                .{ .name = "cast", .module = cast },
                .{ .name = "burrow", .module = mod },
            },
        }),
    });
    b.installArtifact(exe);

    // The rules on burrow's own host, with the read cache and without
    // (tools/bench-rules/reads.zig); built only by this step.
    const bench_reads = b.addExecutable(.{
        .name = "bench-reads",
        .use_lld = use_lld,
        .use_llvm = use_llvm,
        .root_module = b.createModule(.{
            .root_source_file = b.path("tools/bench-rules/reads.zig"),
            .target = target,
            .optimize = optimize,
            .imports = &.{
                .{ .name = "cast", .module = cast },
                .{ .name = "burrow", .module = mod },
                .{ .name = "rules", .module = rules },
            },
            .link_libc = true,
        }),
    });
    b.step("bench-reads", "Build the read cache microbenchmark").dependOn(&b.addInstallArtifact(bench_reads, .{}).step);

    // Loading rules: a rules file alone, and a config of 500 rules
    // (tools/bench-rules/load.zig); built only by this step.
    const bench_load = b.addExecutable(.{
        .name = "bench-load",
        .use_lld = use_lld,
        .use_llvm = use_llvm,
        .root_module = b.createModule(.{
            .root_source_file = b.path("tools/bench-rules/load.zig"),
            .target = target,
            .optimize = optimize,
            .imports = &.{
                .{ .name = "cast", .module = cast },
                .{ .name = "burrow", .module = mod },
            },
            .link_libc = true,
        }),
    });
    b.step("bench-load", "Build the rules load benchmark").dependOn(&b.addInstallArtifact(bench_load, .{}).step);

    const run_cmd = b.addRunArtifact(exe);
    run_cmd.step.dependOn(b.getInstallStep());
    run_cmd.addPassthruArgs();
    b.step("run", "Run burrow").dependOn(&run_cmd.step);

    // The example plugin, built twice under different labels: the tests
    // load one, then reload with the other, as a rebuilt library.
    const stamp_a = stampPlugin(b, target, optimize, plugin_sdk, "a", use_lld);
    const stamp_b = stampPlugin(b, target, optimize, plugin_sdk, "b", use_lld);
    // zig-out/lib/libstamp (.so on Linux, .dylib on macOS), and "b" for
    // tools/check-plugins.sh.
    const plugins_step = b.step("plugins", "Build the example plugin");
    plugins_step.dependOn(&b.addInstallArtifact(stamp_a, .{}).step);
    plugins_step.dependOn(&b.addInstallArtifact(stamp_b, .{ .dest_sub_path = if (target.result.os.tag == .macos) "libstamp-b.dylib" else "libstamp-b.so" }).step);
    const test_plugins = b.addOptions();
    test_plugins.addOptionPath("stamp_a", stamp_a.getEmittedBin());
    test_plugins.addOptionPath("stamp_b", stamp_b.getEmittedBin());
    const plugin_test = b.createModule(.{
        .root_source_file = b.path("src/plugin_test.zig"),
        .target = target,
        .optimize = optimize,
        .imports = &.{
            .{ .name = "cast", .module = cast },
            .{ .name = "burrow", .module = mod },
            .{ .name = "test_plugins", .module = test_plugins.createModule() },
        },
        .link_libc = true,
    });

    const test_step = b.step("test", "Run unit tests");
    // `zig build test -Dtest-filter=TEXT`: only tests whose names have it.
    const filters: []const []const u8 = if (b.option([]const u8, "test-filter", "Run only the tests whose names contain this")) |f| &.{f} else &.{};
    for ([_]*std.Build.Module{ plugin_test, mod, rules, cast, exe.root_module }) |test_module| {
        test_step.dependOn(&b.addRunArtifact(b.addTest(.{
            .root_module = test_module,
            .filters = filters,
            .use_lld = use_lld,
            .use_llvm = use_llvm,
        })).step);
    }
}

/// examples/plugins/stamp.zig, as a shared library, labelled `label`.
fn stampPlugin(b: *std.Build, target: std.Build.ResolvedTarget, optimize: std.builtin.OptimizeMode, sdk: *std.Build.Module, label: []const u8, use_lld: ?bool) *std.Build.Step.Compile {
    const options = b.addOptions();
    options.addOption([]const u8, "build", label);
    return b.addLibrary(.{
        .name = "stamp",
        .linkage = .dynamic,
        .use_lld = use_lld,
        .use_llvm = if (use_lld == true) true else null,
        .root_module = b.createModule(.{
            .root_source_file = b.path("examples/plugins/stamp.zig"),
            .target = target,
            .optimize = optimize,
            .imports = &.{
                .{ .name = "burrow_plugin", .module = sdk },
                .{ .name = "options", .module = options.createModule() },
            },
            .link_libc = true,
        }),
    });
}
