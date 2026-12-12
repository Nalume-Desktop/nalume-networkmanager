const std = @import("std");

pub fn build(b: *std.Build) void {
    const target = b.standardTargetOptions(.{});
    const optimize = b.standardOptimizeOption(.{});
    const libdbus = b.dependency("libdbus", .{ .target = target, .optimize = optimize }).module("libdbus");
    const state = b.createModule(.{
        .root_source_file = b.path("src/state.zig"),
        .target = target,
        .optimize = optimize,
        .imports = &.{.{ .name = "libdbus", .module = libdbus }},
    });
    const module = b.addModule("nalume-networkmanager", .{
        .root_source_file = b.path("src/root.zig"),
        .target = target,
        .optimize = optimize,
        .imports = &.{
            .{ .name = "libdbus", .module = libdbus },
            .{ .name = "networkmanager-state", .module = state },
        },
    });
    const test_step = b.step("test", "Run NetworkManager client and state tests");
    for ([_]*std.Build.Module{ module, state }) |test_module| {
        const tests = b.addTest(.{ .use_llvm = true, .root_module = test_module });
        test_step.dependOn(&b.addRunArtifact(tests).step);
    }
}
