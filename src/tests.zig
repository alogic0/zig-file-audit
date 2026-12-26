const std = @import("std");
const audit = @import("file_audit");
const t = std.testing;
const Io = std.Io;

fn write(dir: Io.Dir, name: []const u8, bytes: []const u8) !void {
    const file = try dir.createFile(t.io, name, .{});
    defer file.close(t.io);
    try file.writeStreamingAll(t.io, bytes);
    try file.sync(t.io);
}
fn entry(value: audit.Snapshot, name: []const u8) !audit.Entry {
    for (value.entries) |e| if (std.mem.eql(u8, name, e.path)) return e;
    return error.MissingTestEntry;
}

test "snapshot uses known SHA256 bytes and verifies unchanged files" {
    var tmp = t.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();
    try write(tmp.dir, "data", "abc");
    const root = try tmp.dir.realPathFileAlloc(t.io, ".", t.allocator);
    defer t.allocator.free(root);
    var snapshot = try audit.scan(t.allocator, t.io, root, .{ .hash_files = true });
    defer snapshot.deinit();
    try t.expectEqual(@as(usize, 2), snapshot.value.entries.len);
    const file = try entry(snapshot.value, "data");
    try t.expectEqualStrings("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad", file.sha256.?);
    try t.expectEqual(@as(u64, 3), snapshot.value.totals.logical_file_bytes);
    try t.expectEqual(@as(usize, 1), snapshot.value.totals.unique_file_inodes);
    try audit.verify(t.allocator, t.io, snapshot.value);
}

test "duplicate savings exclude existing hardlinks and different permissions" {
    var tmp = t.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();
    try write(tmp.dir, "a", "same bytes");
    try write(tmp.dir, "b", "same bytes");
    try write(tmp.dir, "executable", "same bytes");
    try tmp.dir.hardLink("a", tmp.dir, "alias", t.io, .{});
    const executable = try tmp.dir.openFile(t.io, "executable", .{});
    defer executable.close(t.io);
    try executable.setPermissions(t.io, .fromMode(0o755));
    const root = try tmp.dir.realPathFileAlloc(t.io, ".", t.allocator);
    defer t.allocator.free(root);
    var snapshot = try audit.scan(t.allocator, t.io, root, .{ .hash_files = true });
    var duplicates = try audit.findDuplicates(t.allocator, snapshot.value);
    defer duplicates.deinit();
    const replacement = try entry(snapshot.value, "b");
    const totals = snapshot.value.totals;
    const expected_allocation = (try entry(snapshot.value, ".")).metadata.allocated_bytes + (try entry(snapshot.value, "a")).metadata.allocated_bytes + replacement.metadata.allocated_bytes + (try entry(snapshot.value, "executable")).metadata.allocated_bytes;
    snapshot.deinit(); // The duplicate result must own its strings.
    try t.expectEqual(@as(usize, 4), totals.files);
    try t.expectEqual(@as(usize, 3), totals.unique_file_inodes);
    try t.expectEqual(expected_allocation, totals.unique_allocated_bytes);
    try t.expectEqual(@as(usize, 1), duplicates.value.duplicate_paths);
    try t.expectEqualStrings("a", duplicates.value.candidates[0].retain);
    try t.expectEqualStrings("b", duplicates.value.candidates[0].replace);
    try t.expectEqual(replacement.metadata.allocated_bytes, duplicates.value.reclaimable_bytes);
}

test "equal sizes are not accepted as equal content" {
    var tmp = t.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();
    try write(tmp.dir, "a", "abc");
    try write(tmp.dir, "b", "abd");
    const root = try tmp.dir.realPathFileAlloc(t.io, ".", t.allocator);
    defer t.allocator.free(root);
    var snapshot = try audit.scan(t.allocator, t.io, root, .{ .hash_files = true });
    defer snapshot.deinit();
    var duplicates = try audit.findDuplicates(t.allocator, snapshot.value);
    defer duplicates.deinit();
    try t.expectEqual(@as(usize, 0), duplicates.value.duplicate_paths);
}

test "sparse files report allocated blocks independently of logical size" {
    var tmp = t.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();
    const sparse = try tmp.dir.createFile(t.io, "sparse", .{});
    defer sparse.close(t.io);
    try sparse.setLength(t.io, 8 * 1024 * 1024);
    const root = try tmp.dir.realPathFileAlloc(t.io, ".", t.allocator);
    defer t.allocator.free(root);
    var snapshot = try audit.scan(t.allocator, t.io, root, .{});
    defer snapshot.deinit();
    const m = (try entry(snapshot.value, "sparse")).metadata;
    try t.expectEqual(@as(u64, 8 * 1024 * 1024), m.size);
    try t.expect(m.allocated_bytes < m.size);
    try t.expectEqual(m.size, snapshot.value.totals.logical_file_bytes);
}

test "verification rejects content edits and directory membership changes" {
    var tmp = t.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();
    try write(tmp.dir, "data", "old");
    const root = try tmp.dir.realPathFileAlloc(t.io, ".", t.allocator);
    defer t.allocator.free(root);
    var original = try audit.scan(t.allocator, t.io, root, .{ .hash_files = true });
    defer original.deinit();
    try write(tmp.dir, "data", "new");
    try t.expectError(error.SnapshotChanged, audit.verify(t.allocator, t.io, original.value));
    var updated = try audit.scan(t.allocator, t.io, root, .{ .hash_files = true });
    defer updated.deinit();
    try write(tmp.dir, "added", "new");
    try t.expectError(error.SnapshotChanged, audit.verify(t.allocator, t.io, updated.value));
}

test "symlinks are recorded and never traversed including root ancestors" {
    var tmp = t.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();
    try tmp.dir.createDir(t.io, "actual", .default_dir);
    try write(tmp.dir, "actual/data", "abc");
    try tmp.dir.symLink(t.io, "actual", "link", .{ .is_directory = true });
    try tmp.dir.symLink(t.io, "absent", "dangling", .{});
    const root = try tmp.dir.realPathFileAlloc(t.io, ".", t.allocator);
    defer t.allocator.free(root);
    var snapshot = try audit.scan(t.allocator, t.io, root, .{ .hash_files = true });
    defer snapshot.deinit();
    try t.expectEqual(@as(usize, 1), snapshot.value.totals.files);
    try t.expectEqual(@as(usize, 2), snapshot.value.totals.symlinks);
    try t.expect((try entry(snapshot.value, "link")).sha256 == null);
    try t.expectError(error.MissingTestEntry, entry(snapshot.value, "link/data"));
    const alias = try std.fs.path.join(t.allocator, &.{ root, "link" });
    defer t.allocator.free(alias);
    if (audit.scan(t.allocator, t.io, alias, .{})) |value| {
        var owned = value;
        owned.deinit();
        return error.FollowedSymlinkRoot;
    } else |err| try t.expect(err == error.NotDir or err == error.SymLinkLoop or err == error.SymlinkPath);
    const m = try audit.metadata.child(t.allocator, tmp.dir, "link");
    try t.expectError(error.NotRegularFile, audit.metadata.hashFile(t.allocator, t.io, tmp.dir, "link", m));
}

test "exclusions are explicit relative subtrees and remain part of verification" {
    var tmp = t.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();
    try tmp.dir.createDir(t.io, "cache", .default_dir);
    try tmp.dir.createDir(t.io, "cache2", .default_dir);
    try write(tmp.dir, "cache/ignored", "old");
    try write(tmp.dir, "cache2/kept", "keep");
    const root = try tmp.dir.realPathFileAlloc(t.io, ".", t.allocator);
    defer t.allocator.free(root);
    var snapshot = try audit.scan(t.allocator, t.io, root, .{ .hash_files = true, .exclude_paths = &.{"cache"} });
    defer snapshot.deinit();
    try t.expectEqual(@as(usize, 1), snapshot.value.totals.files);
    _ = try entry(snapshot.value, "cache2/kept");
    try write(tmp.dir, "cache/ignored", "new");
    try audit.verify(t.allocator, t.io, snapshot.value);
    for ([_][]const u8{ "", "/absolute", "cache/", "cache/../other", ".", "x\x00y" }) |bad| {
        try t.expectError(error.InvalidExclusion, audit.scan(t.allocator, t.io, root, .{ .exclude_paths = &.{bad} }));
    }
}

test "entry and recursion limits fail without returning partial results" {
    var tmp = t.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();
    try tmp.dir.createDir(t.io, "nested", .default_dir);
    try write(tmp.dir, "nested/data", "abc");
    const root = try tmp.dir.realPathFileAlloc(t.io, ".", t.allocator);
    defer t.allocator.free(root);
    try t.expectError(error.EntryLimitExceeded, audit.scan(t.allocator, t.io, root, .{ .max_entries = 1 }));
    try t.expectError(error.DepthLimitExceeded, audit.scan(t.allocator, t.io, root, .{ .max_depth = 0 }));
    try t.expectError(error.InvalidLimits, audit.scan(t.allocator, t.io, root, .{ .max_depth = 257 }));
    try t.expectError(error.InvalidRoot, audit.scan(t.allocator, t.io, "../escape", .{}));
    try t.expectError(error.InvalidName, audit.metadata.child(t.allocator, tmp.dir, "nested/data"));
}

const base: audit.Metadata = .{ .device = 7, .inode = 11, .links = 1, .size = 3, .allocated_bytes = 4096, .mode = 0o644, .uid = 1000, .gid = 1000, .mtime_ns = 1794460216963232019, .ctime_ns = 1794460216963232021, .kind = .file };
const hash = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";

test "JSON roundtrip preserves nanoseconds and full unsigned inode range" {
    var m = base;
    m.inode = std.math.maxInt(u64);
    const bytes = try std.json.Stringify.valueAlloc(t.allocator, m, .{});
    defer t.allocator.free(bytes);
    try t.expect(std.mem.indexOf(u8, bytes, "1794460216963232019") != null);
    try t.expect(std.mem.indexOf(u8, bytes, "18446744073709551615") != null);
    const parsed = try std.json.parseFromSlice(audit.Metadata, t.allocator, bytes, .{});
    defer parsed.deinit();
    try t.expect(m.eql(parsed.value));
}

test "duplicate grouping requires matching ownership device and permissions" {
    var entries: [5]audit.Entry = undefined;
    for (&entries, [_][]const u8{ "base", "uid", "gid", "device", "mode" }, 0..) |*e, name, i| {
        var m = base;
        m.inode += i;
        switch (i) {
            1 => m.uid += 1,
            2 => m.gid += 1,
            3 => m.device += 1,
            4 => m.mode = 0o755,
            else => {},
        }
        e.* = .{ .path = name, .metadata = m, .sha256 = hash };
    }
    var report = try audit.findDuplicates(t.allocator, .{ .root = "/fixture", .options = .{ .hash_files = true }, .totals = .{}, .entries = &entries });
    defer report.deinit();
    try t.expectEqual(@as(usize, 0), report.value.duplicate_paths);
}

test "duplicate reports require full hashes and reject ambiguous paths" {
    var rows = [_]audit.Entry{.{ .path = "data", .metadata = base, .sha256 = hash }};
    var snapshot: audit.Snapshot = .{ .root = "/fixture", .options = .{}, .totals = .{}, .entries = &rows };
    try t.expectError(error.HashesRequired, audit.findDuplicates(t.allocator, snapshot));
    snapshot.options.hash_files = true;
    rows[0].sha256 = null;
    try t.expectError(error.MissingHash, audit.findDuplicates(t.allocator, snapshot));
    rows[0].sha256 = "bad";
    try t.expectError(error.InvalidHash, audit.findDuplicates(t.allocator, snapshot));
    rows[0].sha256 = hash;
    rows[0].path = "../outside";
    try t.expectError(error.InvalidPath, audit.findDuplicates(t.allocator, snapshot));
    rows[0].path = "data";
    const repeated = [_]audit.Entry{ rows[0], rows[0] };
    snapshot.entries = &repeated;
    try t.expectError(error.DuplicatePath, audit.findDuplicates(t.allocator, snapshot));
}

test "hashing refuses a stale identity before reading" {
    var tmp = t.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();
    try write(tmp.dir, "data", "old");
    const before = try audit.metadata.child(t.allocator, tmp.dir, "data");
    try write(tmp.dir, "data", "new");
    try t.expectError(error.FileChanged, audit.metadata.hashFile(t.allocator, t.io, tmp.dir, "data", before));
}

test "hashing detects a same-size edit during the actual read" {
    var tmp = t.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();
    try write(tmp.dir, "data", "old");
    const before = try audit.metadata.child(t.allocator, tmp.dir, "data");
    const State = struct {
        dir: Io.Dir,
        changed: bool = false,
        fn operate(userdata: ?*anyopaque, operation: Io.Operation) Io.Cancelable!Io.Operation.Result {
            const self: *@This() = @ptrCast(@alignCast(userdata.?));
            if (operation == .file_read_streaming and !self.changed) {
                self.changed = true;
                write(self.dir, "data", "new") catch return .{ .file_read_streaming = error.InputOutput };
            }
            return t.io.vtable.operate(t.io.userdata, operation);
        }
        fn close(userdata: ?*anyopaque, files: []const Io.File) void {
            _ = userdata;
            t.io.vtable.fileClose(t.io.userdata, files);
        }
    };
    var state: State = .{ .dir = tmp.dir };
    var vtable = t.io.vtable.*;
    vtable.operate = State.operate;
    vtable.fileClose = State.close;
    const changed_io: Io = .{ .userdata = &state, .vtable = &vtable };
    try t.expectError(error.FileChanged, audit.metadata.hashFile(t.allocator, changed_io, tmp.dir, "data", before));
    try t.expect(state.changed);
}

fn scanAndGroup(a: std.mem.Allocator, root: []const u8) !void {
    var snapshot = try audit.scan(a, t.io, root, .{ .hash_files = true });
    defer snapshot.deinit();
    var found = try audit.findDuplicates(a, snapshot.value);
    defer found.deinit();
}

test "guarded reads return exact bytes including empty files and enforce limits" {
    var tmp = t.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();
    for ([_][]const u8{ "", "abc\x00def" }) |data| {
        try write(tmp.dir, "data", data);
        const m = try audit.metadata.child(t.allocator, tmp.dir, "data");
        const bytes = try audit.metadata.readFile(t.allocator, t.io, tmp.dir, "data", m, data.len);
        defer t.allocator.free(bytes);
        try t.expectEqualStrings(data, bytes);
        if (data.len > 0) try t.expectError(error.FileTooLarge, audit.metadata.readFile(t.allocator, t.io, tmp.dir, "data", m, data.len - 1));
    }
}

test "mount identity agrees within a filesystem and distinguishes procfs" {
    var tmp = t.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();
    try write(tmp.dir, "data", "bytes");
    const file = try tmp.dir.openFile(t.io, "data", .{});
    defer file.close(t.io);
    const id = try audit.metadata.mountId(tmp.dir.handle);
    try t.expectEqual(id, try audit.metadata.mountId(file.handle));
    var proc = try audit.metadata.openRoot(t.io, "/proc");
    defer proc.close(t.io);
    try t.expect(id != try audit.metadata.mountId(proc.handle));
}

test "guarded reads reject stale files and replacement symlinks and FIFOs" {
    var tmp = t.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();
    try write(tmp.dir, "data", "old");
    const before = try audit.metadata.child(t.allocator, tmp.dir, "data");
    try write(tmp.dir, "data", "new");
    try t.expectError(error.FileChanged, audit.metadata.readFile(t.allocator, t.io, tmp.dir, "data", before, 64));
    try tmp.dir.deleteFile(t.io, "data");
    try tmp.dir.symLink(t.io, "missing", "data", .{});
    try t.expectError(error.FileChanged, audit.metadata.readFile(t.allocator, t.io, tmp.dir, "data", before, 64));
    try t.expectError(error.NotRegularFile, audit.metadata.readFile(t.allocator, t.io, tmp.dir, "data", try audit.metadata.child(t.allocator, tmp.dir, "data"), 64));
    try tmp.dir.deleteFile(t.io, "data");
    try t.expectEqual(std.os.linux.E.SUCCESS, std.os.linux.errno(std.os.linux.mknodat(tmp.dir.handle, "data", 0o010600, 0)));
    try t.expectError(error.FileChanged, audit.metadata.readFile(t.allocator, t.io, tmp.dir, "data", before, 64));
    try t.expectError(error.NotRegularFile, audit.metadata.readFile(t.allocator, t.io, tmp.dir, "data", try audit.metadata.child(t.allocator, tmp.dir, "data"), 64));
}

test "guarded reads detect a same-size edit during the actual read" {
    var tmp = t.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();
    try write(tmp.dir, "data", "old");
    const before = try audit.metadata.child(t.allocator, tmp.dir, "data");
    const State = struct {
        dir: Io.Dir,
        changed: bool = false,
        fn operate(userdata: ?*anyopaque, operation: Io.Operation) Io.Cancelable!Io.Operation.Result {
            const self: *@This() = @ptrCast(@alignCast(userdata.?));
            if (operation == .file_read_streaming and !self.changed) {
                self.changed = true;
                write(self.dir, "data", "new") catch return .{ .file_read_streaming = error.InputOutput };
            }
            return t.io.vtable.operate(t.io.userdata, operation);
        }
        fn close(_: ?*anyopaque, files: []const Io.File) void {
            t.io.vtable.fileClose(t.io.userdata, files);
        }
    };
    var state: State = .{ .dir = tmp.dir };
    var vtable = t.io.vtable.*;
    vtable.operate = State.operate;
    vtable.fileClose = State.close;
    const changed_io: Io = .{ .userdata = &state, .vtable = &vtable };
    try t.expectError(error.FileChanged, audit.metadata.readFile(t.allocator, changed_io, tmp.dir, "data", before, 64));
    try t.expect(state.changed);
}
test "allocation failures release snapshots reports and file descriptors" {
    var tmp = t.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();
    try write(tmp.dir, "a", "same");
    try write(tmp.dir, "b", "same");
    const root = try tmp.dir.realPathFileAlloc(t.io, ".", t.allocator);
    defer t.allocator.free(root);
    const before = try descriptorCount();
    try t.checkAllAllocationFailures(t.allocator, scanAndGroup, .{root});
    try t.expectEqual(before, try descriptorCount());
}

fn descriptorCount() !usize {
    var dir = try Io.Dir.openDirAbsolute(t.io, "/proc/self/fd", .{ .iterate = true });
    defer dir.close(t.io);
    var iterator = dir.iterate();
    var count: usize = 0;
    while (try iterator.next(t.io)) |_| count += 1;
    return count;
}

test "FIFO is inventoried without opening or hashing it" {
    var tmp = t.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();
    const linux = std.os.linux;
    try t.expectEqual(linux.E.SUCCESS, linux.errno(linux.mknodat(tmp.dir.handle, "fifo", linux.S.IFIFO | 0o600, 0)));
    const root = try tmp.dir.realPathFileAlloc(t.io, ".", t.allocator);
    defer t.allocator.free(root);
    var snapshot = try audit.scan(t.allocator, t.io, root, .{ .hash_files = true });
    defer snapshot.deinit();
    const fifo = try entry(snapshot.value, "fifo");
    try t.expectEqual(audit.Kind.other, fifo.metadata.kind);
    try t.expect(fifo.sha256 == null);
    try t.expectEqual(@as(usize, 1), snapshot.value.totals.other);
}

test "changed hardlink count invalidates an existing snapshot" {
    var tmp = t.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();
    try write(tmp.dir, "data", "abc");
    const root = try tmp.dir.realPathFileAlloc(t.io, ".", t.allocator);
    defer t.allocator.free(root);
    var snapshot = try audit.scan(t.allocator, t.io, root, .{ .hash_files = true });
    defer snapshot.deinit();
    try tmp.dir.hardLink("data", tmp.dir, "alias", t.io, .{});
    try t.expectError(error.SnapshotChanged, audit.verify(t.allocator, t.io, snapshot.value));
}

test "WalkFilter matches exact, suffix, prefix-suffix, and sibling names" {
    const filter: audit.WalkFilter = .{
        .exact = &.{ "report.json", "SHA256SUMS" },
        .suffixes = &.{ ".sha256", ".layout.json" },
        .prefix_suffixes = &.{
            .{ .prefix = "record-", .suffix = ".json" },
            .{ .prefix = "ab", .suffix = "bc" },
        },
        .sibling_names = &.{ ".zig-cache", "marker.txt" },
    };
    try t.expect(filter.matches("report.json"));
    try t.expect(filter.matches("SHA256SUMS"));
    try t.expect(!filter.matches("other-report.json"));
    try t.expect(filter.matches("artifact.sha256"));
    try t.expect(filter.matches("ws.layout.json"));
    try t.expect(!filter.matches("artifact.sha256.bak"));
    try t.expect(filter.matches("record-.json"));
    try t.expect(filter.matches("record-2026.json"));
    try t.expect(!filter.matches("record-2026.txt"));
    try t.expect(!filter.matches("abc")); // prefix + suffix must not overlap
    try t.expect(filter.matches("abbc"));
    try t.expect(filter.matches("abXbc"));
    try t.expect(filter.matchesSibling(".zig-cache"));
    try t.expect(filter.matchesSibling("marker.txt"));
    try t.expect(!filter.matchesSibling("zig-cache"));
}

test "walkMatches supports multi-root parallel discovery, deterministic order, max_depth, sibling tracking, and missing roots" {
    var tmp = t.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();
    try tmp.dir.createDirPath(t.io, "root_b/sub/deep");
    try tmp.dir.createDirPath(t.io, "root_a/with_sib/.zig-cache");
    try tmp.dir.createDirPath(t.io, "root_a/without_sib/nested/.zig-cache");
    try tmp.dir.createDirPath(t.io, "root_a/file_sib");

    try write(tmp.dir, "root_b/top.sha256", "1");
    try write(tmp.dir, "root_b/sub/record-1.json", "2");
    try write(tmp.dir, "root_b/sub/deep/report.json", "3");
    try write(tmp.dir, "root_a/with_sib/report.json", "4");
    try write(tmp.dir, "root_a/without_sib/report.json", "5");
    try write(tmp.dir, "root_a/without_sib/ignored.txt", "6");
    try write(tmp.dir, "root_a/file_sib/marker.txt", "7");
    try write(tmp.dir, "root_a/file_sib/report.json", "8");

    const root = try tmp.dir.realPathFileAlloc(t.io, ".", t.allocator);
    defer t.allocator.free(root);

    const before_fds = try descriptorCount();
    var arena = std.heap.ArenaAllocator.init(t.allocator);
    defer arena.deinit();

    // Missing-only roots return empty without error.
    const none = try audit.walkMatches(t.allocator, arena.allocator(), t.io, root, .{ .exact = &.{"report.json"} }, &.{ "does-not-exist", "also/missing" });
    try t.expectEqual(@as(usize, 0), none.len);

    // Multi-root unsorted input + missing root returns deterministically sorted matches.
    const all = try audit.walkMatches(t.allocator, arena.allocator(), t.io, root, .{
        .exact = &.{"report.json"},
        .suffixes = &.{".sha256"},
        .prefix_suffixes = &.{.{ .prefix = "record-", .suffix = ".json" }},
        .sibling_names = &.{ ".zig-cache", "marker.txt" },
    }, &.{ "root_b", "missing_root", "root_a" });

    const expected_paths = [_][]const u8{
        "root_a/file_sib/report.json",
        "root_a/with_sib/report.json",
        "root_a/without_sib/report.json",
        "root_b/sub/deep/report.json",
        "root_b/sub/record-1.json",
        "root_b/top.sha256",
    };
    const expected_sibs = [_]bool{ true, true, false, false, false, false };
    try t.expectEqual(expected_paths.len, all.len);
    for (expected_paths, expected_sibs, all) |exp_path, exp_sib, got| {
        try t.expectEqualStrings(exp_path, got.path);
        try t.expectEqual(exp_sib, got.dir_has_sibling);
    }

    // Empty sibling_names keeps dir_has_sibling false.
    const no_sib_track = try audit.walkMatches(t.allocator, arena.allocator(), t.io, root, .{
        .exact = &.{"report.json"},
    }, &.{"root_a/with_sib"});
    try t.expectEqual(@as(usize, 1), no_sib_track.len);
    try t.expect(!no_sib_track[0].dir_has_sibling);

    // max_depth checks on root_b: depth 1 = top.sha256, depth 2 = sub/record-1.json, depth 3 = sub/deep/report.json.
    const d0 = try audit.walkMatches(t.allocator, arena.allocator(), t.io, root, .{
        .exact = &.{"report.json"},
        .suffixes = &.{".sha256"},
        .prefix_suffixes = &.{.{ .prefix = "record-", .suffix = ".json" }},
        .max_depth = 0,
    }, &.{"root_b"});
    try t.expectEqual(@as(usize, 0), d0.len);

    const d1 = try audit.walkMatches(t.allocator, arena.allocator(), t.io, root, .{
        .exact = &.{"report.json"},
        .suffixes = &.{".sha256"},
        .prefix_suffixes = &.{.{ .prefix = "record-", .suffix = ".json" }},
        .max_depth = 1,
    }, &.{"root_b"});
    try t.expectEqual(@as(usize, 1), d1.len);
    try t.expectEqualStrings("root_b/top.sha256", d1[0].path);

    const d2 = try audit.walkMatches(t.allocator, arena.allocator(), t.io, root, .{
        .exact = &.{"report.json"},
        .suffixes = &.{".sha256"},
        .prefix_suffixes = &.{.{ .prefix = "record-", .suffix = ".json" }},
        .max_depth = 2,
    }, &.{"root_b"});
    try t.expectEqual(@as(usize, 2), d2.len);
    try t.expectEqualStrings("root_b/sub/record-1.json", d2[0].path);
    try t.expectEqualStrings("root_b/top.sha256", d2[1].path);

    const d3 = try audit.walkMatches(t.allocator, arena.allocator(), t.io, root, .{
        .exact = &.{"report.json"},
        .suffixes = &.{".sha256"},
        .prefix_suffixes = &.{.{ .prefix = "record-", .suffix = ".json" }},
        .max_depth = 3,
    }, &.{"root_b"});
    try t.expectEqual(@as(usize, 3), d3.len);
    try t.expectEqualStrings("root_b/sub/deep/report.json", d3[0].path);

    // Walking "." returns clean relative paths without "./".
    const dot_matches = try audit.walkMatches(t.allocator, arena.allocator(), t.io, root, .{
        .suffixes = &.{".sha256"},
    }, &.{"."});
    try t.expectEqual(@as(usize, 1), dot_matches.len);
    try t.expectEqualStrings("root_b/top.sha256", dot_matches[0].path);
    try t.expectEqual(before_fds, try descriptorCount());
}

test "walkMatches never traverses symlinks and fails closed on invalid or non-ENOENT errors" {
    var tmp = t.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();
    try tmp.dir.createDirPath(t.io, "outside");
    try write(tmp.dir, "outside/report.json", "secret");
    try tmp.dir.createDirPath(t.io, "tree/real");
    try write(tmp.dir, "tree/real/report.json", "real");
    try tmp.dir.symLink(t.io, "../../outside", "tree/real/link_dir", .{ .is_directory = true });
    try tmp.dir.symLink(t.io, "tree", "sym_root", .{ .is_directory = true });
    try write(tmp.dir, "plain_file", "not a dir");

    const root = try tmp.dir.realPathFileAlloc(t.io, ".", t.allocator);
    defer t.allocator.free(root);

    const before_fds = try descriptorCount();
    var arena = std.heap.ArenaAllocator.init(t.allocator);
    defer arena.deinit();

    // Symlink directory inside tree is never traversed.
    const matches = try audit.walkMatches(t.allocator, arena.allocator(), t.io, root, .{
        .exact = &.{"report.json"},
    }, &.{"tree"});
    try t.expectEqual(@as(usize, 1), matches.len);
    try t.expectEqualStrings("tree/real/report.json", matches[0].path);

    // Symlink root fails closed (not silently skipped).
    if (audit.walkMatches(t.allocator, arena.allocator(), t.io, root, .{ .exact = &.{"report.json"} }, &.{"sym_root"})) |_| {
        return error.FollowedSymlinkRoot;
    } else |err| try t.expect(err == error.NotDir or err == error.SymLinkLoop or err == error.SymlinkPath);

    // Non-directory root fails closed with NotDir.
    try t.expectError(error.NotDir, audit.walkMatches(t.allocator, arena.allocator(), t.io, root, .{ .exact = &.{"report.json"} }, &.{"plain_file"}));

    // Invalid roots and escape paths fail closed with InvalidRoot.
    try t.expectError(error.InvalidRoot, audit.walkMatches(t.allocator, arena.allocator(), t.io, "relative/root", .{}, &.{"tree"}));
    try t.expectError(error.InvalidRoot, audit.walkMatches(t.allocator, arena.allocator(), t.io, root, .{}, &.{"../outside"}));
    try t.expectError(error.InvalidRoot, audit.walkMatches(t.allocator, arena.allocator(), t.io, root, .{}, &.{"/etc"}));

    // Unreadable directory propagates AccessDenied when not running as root.
    if (std.os.linux.getuid() != 0) {
        try tmp.dir.createDirPath(t.io, "locked/sub");
        var locked = try tmp.dir.openDir(t.io, "locked/sub", .{ .iterate = true, .follow_symlinks = false });
        try locked.setPermissions(t.io, .fromMode(0o000));
        defer {
            locked.setPermissions(t.io, .fromMode(0o700)) catch {};
            locked.close(t.io);
        }
        const before_err_fds = try descriptorCount();
        try t.expectError(error.AccessDenied, audit.walkMatches(t.allocator, arena.allocator(), t.io, root, .{ .exact = &.{"report.json"} }, &.{"locked"}));
        try t.expectEqual(before_err_fds, try descriptorCount());
    }
    try t.expectEqual(before_fds, try descriptorCount());
}

test "NoFollowStatCache caches bounded prefixes, stats nested paths, and rejects symlinks" {
    var tmp = t.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();
    try tmp.dir.createDirPath(t.io, "a/b/c/d/e");
    try tmp.dir.createDirPath(t.io, "a/b/other");
    try write(tmp.dir, "top.txt", "top");
    try write(tmp.dir, "a/b/c/d/e/leaf.txt", "nested");
    try write(tmp.dir, "a/b/other/sibling.txt", "sib");
    try tmp.dir.symLink(t.io, "a/b", "sym_dir", .{ .is_directory = true });
    try tmp.dir.symLink(t.io, "../other", "a/b/sym_nested", .{ .is_directory = true });
    try tmp.dir.symLink(t.io, "top.txt", "sym_file", .{});

    const root = try tmp.dir.realPathFileAlloc(t.io, ".", t.allocator);
    defer t.allocator.free(root);

    // init rejects symlink root.
    const sym_root = try std.fs.path.join(t.allocator, &.{ root, "sym_dir" });
    defer t.allocator.free(sym_root);
    if (audit.NoFollowStatCache.init(t.allocator, t.io, sym_root)) |c| {
        var owned = c;
        owned.deinit();
        return error.FollowedSymlinkRoot;
    } else |err| try t.expect(err == error.NotDir or err == error.SymLinkLoop or err == error.SymlinkPath);

    const before_fds = try descriptorCount();
    {
        var cache = try audit.NoFollowStatCache.init(t.allocator, t.io, root);
        defer cache.deinit();

        // Root-level openDirNoFollow returns unowned root_dir.
        const root_open = try cache.openDirNoFollow(".");
        try t.expect(!root_open.owned);
        try t.expectEqual(cache.root_dir.handle, root_open.dir.handle);

        // Stat top-level and deeply nested files (>3 slashes returns owned leaf dir).
        const top_meta = try cache.stat("top.txt");
        try t.expectEqual(audit.Kind.file, top_meta.kind);
        try t.expectEqual(@as(u64, 3), top_meta.size);
        try t.expect(top_meta.eql(try audit.metadata.child(t.allocator, tmp.dir, "top.txt")));

        const leaf_meta = try cache.stat("a/b/c/d/e/leaf.txt");
        try t.expectEqual(audit.Kind.file, leaf_meta.kind);
        try t.expectEqual(@as(u64, 6), leaf_meta.size);

        // Prefix hits: a, a/b, a/b/c, a/b/c/d (<= 3 slashes) are cached; a/b/c/d/e (4 slashes) is not.
        try t.expect(cache.dirs.contains("a"));
        try t.expect(cache.dirs.contains("a/b"));
        try t.expect(cache.dirs.contains("a/b/c"));
        try t.expect(cache.dirs.contains("a/b/c/d"));
        try t.expect(!cache.dirs.contains("a/b/c/d/e"));

        const hit = try cache.openDirNoFollow("a/b");
        try t.expect(!hit.owned);
        try t.expectEqual(cache.dirs.get("a/b").?.handle, hit.dir.handle);

        // Opening sibling path reuses cached prefix "a/b" and caches "a/b/other".
        const sib_meta = try cache.stat("a/b/other/sibling.txt");
        try t.expectEqual(@as(u64, 3), sib_meta.size);
        try t.expect(cache.dirs.contains("a/b/other"));

        // Deep dir (>3 slashes) is returned owned so caller closes it.
        const deep_open = try cache.openDirNoFollow("a/b/c/d/e");
        try t.expect(deep_open.owned);
        deep_open.dir.close(t.io);

        // Symlink intermediate directories are rejected, never followed.
        for ([_][]const u8{ "sym_dir", "a/b/sym_nested" }) |bad_dir| {
            if (cache.openDirNoFollow(bad_dir)) |opened| {
                if (opened.owned) opened.dir.close(t.io);
                return error.FollowedSymlinkDir;
            } else |err| try t.expect(err == error.NotDir or err == error.SymLinkLoop or err == error.SymlinkPath);
        }
        if (cache.stat("sym_dir/other/sibling.txt")) |_| {
            return error.FollowedSymlinkDir;
        } else |err| try t.expect(err == error.NotDir or err == error.SymLinkLoop or err == error.SymlinkPath);

        // Direct stat on a symlink reports .symlink without dereferencing.
        const sym_meta = try cache.stat("sym_file");
        try t.expectEqual(audit.Kind.symlink, sym_meta.kind);

        // Invalid relative paths are rejected.
        for ([_][]const u8{ "../escape", "a/../b", "/etc/passwd", "a//b", "a/" }) |bad| {
            try t.expectError(error.InvalidName, cache.stat(bad));
        }
    }
    try t.expectEqual(before_fds, try descriptorCount());

    // initWithLimit enforces max_open strictly (including 2 and 0).
    {
        var limited = try audit.NoFollowStatCache.initWithLimit(t.allocator, t.io, root, 2);
        defer limited.deinit();
        const m = try limited.stat("a/b/c/d/e/leaf.txt");
        try t.expectEqual(@as(u64, 6), m.size);
        try t.expectEqual(@as(usize, 2), limited.dirs.count());
        const uncached = try limited.openDirNoFollow("a/b/c");
        try t.expect(uncached.owned);
        uncached.dir.close(t.io);
    }
    {
        var zero_cache = try audit.NoFollowStatCache.initWithLimit(t.allocator, t.io, root, 0);
        defer zero_cache.deinit();
        const m = try zero_cache.stat("a/b/other/sibling.txt");
        try t.expectEqual(@as(u64, 3), m.size);
        try t.expectEqual(@as(usize, 0), zero_cache.dirs.count());
    }
    try t.expectEqual(before_fds, try descriptorCount());
}

fn statWithCache(a: std.mem.Allocator, root: []const u8) !void {
    var cache = try audit.NoFollowStatCache.initWithLimit(a, t.io, root, 3);
    defer cache.deinit();
    _ = try cache.stat("a/b/c/d/e/leaf.txt");
    _ = try cache.stat("a/b/other/sibling.txt");
}

test "NoFollowStatCache allocation failures release memory and file descriptors" {
    var tmp = t.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();
    try tmp.dir.createDirPath(t.io, "a/b/c/d/e");
    try tmp.dir.createDirPath(t.io, "a/b/other");
    try write(tmp.dir, "a/b/c/d/e/leaf.txt", "nested");
    try write(tmp.dir, "a/b/other/sibling.txt", "sib");
    const root = try tmp.dir.realPathFileAlloc(t.io, ".", t.allocator);
    defer t.allocator.free(root);
    const before = try descriptorCount();
    try t.checkAllAllocationFailures(t.allocator, statWithCache, .{root});
    try t.expectEqual(before, try descriptorCount());
}
