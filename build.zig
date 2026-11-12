const std = @import("std");

pub fn build(b: *std.Build) void {
    const target = b.standardTargetOptions(.{});
    const optimize = b.standardOptimizeOption(.{});
    const library = b.addModule("file_audit", .{ .root_source_file = b.path("src/root.zig"), .target = target, .optimize = optimize });
    const cli = b.createModule(.{ .root_source_file = b.path("src/main.zig"), .target = target, .optimize = optimize, .imports = &.{.{ .name = "file_audit", .module = library }} });
    const exe = b.addExecutable(.{ .name = "zig-file-audit", .root_module = cli });
    b.installArtifact(exe);
    const run = b.addRunArtifact(exe);
    run.addPassthruArgs();
    b.step("run", "Run the read-only filesystem auditor").dependOn(&run.step);
    const tests = b.addTest(.{ .root_module = b.createModule(.{ .root_source_file = b.path("src/tests.zig"), .target = target, .optimize = optimize, .imports = &.{.{ .name = "file_audit", .module = library }} }) });
    b.step("test", "Test filesystem identities, snapshots and duplicate accounting").dependOn(&b.addRunArtifact(tests).step);
}
