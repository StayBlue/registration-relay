// Copyright (c) 2026 StayBlue
// SPDX-License-Identifier: MIT

const std = @import("std");

pub fn build(b: *std.Build) void {
    const target = b.standardTargetOptions(.{});
    const optimize = b.standardOptimizeOption(.{});

    // Comptime log verbosity. `zig build -Ddebug-log` emits the send/receive/
    // register debug lines; default builds log at .info. Debug-level std.log
    // calls below the threshold compile out entirely (zero runtime cost).
    const debug_log = b.option(bool, "debug-log", "Enable verbose debug logging") orelse false;
    const options = b.addOptions();
    options.addOption(bool, "debug_log", debug_log);

    const root_mod = b.createModule(.{
        .root_source_file = b.path("src/main.zig"),
        .target = target,
        .optimize = optimize,
    });
    root_mod.addImport("build_options", options.createModule());

    const exe = b.addExecutable(.{
        .name = "registration_relay",
        .root_module = root_mod,
    });
    b.installArtifact(exe);

    const run_cmd = b.addRunArtifact(exe);
    run_cmd.step.dependOn(b.getInstallStep());
    if (b.args) |args| run_cmd.addArgs(args);
    b.step("run", "Run the relay").dependOn(&run_cmd.step);

    const exe_tests = b.addRunArtifact(b.addTest(.{ .root_module = root_mod }));
    const test_step = b.step("test", "Run tests");
    test_step.dependOn(&exe_tests.step);
}
