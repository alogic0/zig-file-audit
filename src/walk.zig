const std = @import("std");
const meta = @import("metadata.zig");
const D = std.Io.Dir;

pub const PrefixSuffix = struct {
    prefix: []const u8,
    suffix: []const u8,
};

pub const WalkFilter = struct {
    exact: []const []const u8 = &.{},
    suffixes: []const []const u8 = &.{},
    prefix_suffixes: []const PrefixSuffix = &.{},
    max_depth: ?usize = null,
    /// When non-empty, sets `WalkMatch.dir_has_sibling = true` for every match
    /// whose containing directory directly contains any entry matching one of
    /// these names.
    sibling_names: []const []const u8 = &.{},

    pub fn matches(self: WalkFilter, name: []const u8) bool {
        for (self.exact) |want| if (std.mem.eql(u8, name, want)) return true;
        for (self.suffixes) |suf| if (std.mem.endsWith(u8, name, suf)) return true;
        for (self.prefix_suffixes) |ps| {
            if (name.len >= ps.prefix.len + ps.suffix.len and
                std.mem.startsWith(u8, name, ps.prefix) and
                std.mem.endsWith(u8, name, ps.suffix)) return true;
        }
        return false;
    }

    pub fn matchesSibling(self: WalkFilter, name: []const u8) bool {
        for (self.sibling_names) |want| if (std.mem.eql(u8, name, want)) return true;
        return false;
    }
};

pub const WalkMatch = struct {
    path: []const u8,
    dir_has_sibling: bool = false,
};

/// Caches bounded no-follow directory descriptors under an already opened
/// absolute root so repeated metadata queries avoid reopening shared prefixes.
pub const NoFollowStatCache = struct {
    pub const OpenedDir = struct { dir: D, owned: bool };

    gpa: std.mem.Allocator,
    io: std.Io,
    root_dir: D,
    dirs: std.StringHashMap(D),
    max_open: usize = 128,

    pub fn init(gpa: std.mem.Allocator, io: std.Io, root_abs: []const u8) !NoFollowStatCache {
        return initWithLimit(gpa, io, root_abs, 128);
    }

    pub fn initWithLimit(gpa: std.mem.Allocator, io: std.Io, root_abs: []const u8, max_open: usize) !NoFollowStatCache {
        return .{
            .gpa = gpa,
            .io = io,
            .root_dir = try meta.openRoot(io, root_abs),
            .dirs = .init(gpa),
            .max_open = max_open,
        };
    }

    pub fn deinit(self: *NoFollowStatCache) void {
        var it = self.dirs.iterator();
        while (it.next()) |entry| {
            self.gpa.free(entry.key_ptr.*);
            entry.value_ptr.close(self.io);
        }
        self.dirs.deinit();
        self.root_dir.close(self.io);
    }

    pub fn openDirNoFollow(self: *NoFollowStatCache, rel_dir: []const u8) !OpenedDir {
        if (rel_dir.len == 0 or std.mem.eql(u8, rel_dir, ".")) return .{ .dir = self.root_dir, .owned = false };
        if (self.dirs.get(rel_dir)) |cached| return .{ .dir = cached, .owned = false };
        if (std.fs.path.isAbsolute(rel_dir) or std.mem.indexOfScalar(u8, rel_dir, 0) != null) return error.InvalidName;
        var check = std.mem.splitScalar(u8, rel_dir, '/');
        while (check.next()) |part| {
            if (part.len == 0 or std.mem.eql(u8, part, ".") or std.mem.eql(u8, part, "..")) return error.InvalidName;
        }
        var cur: D = self.root_dir;
        var cur_owned = false;
        var rest: []const u8 = rel_dir;
        var built_end: usize = 0;
        var prefix: []const u8 = rel_dir;
        while (std.fs.path.dirname(prefix)) |parent| {
            if (self.dirs.get(parent)) |cached| {
                cur = cached;
                rest = rel_dir[parent.len + 1 ..];
                built_end = parent.len;
                break;
            }
            prefix = parent;
        }
        errdefer if (cur_owned) cur.close(self.io);
        var parts = std.mem.splitScalar(u8, rest, '/');
        while (parts.next()) |part| {
            if (built_end > 0) built_end += 1;
            built_end += part.len;
            const next = try cur.openDir(self.io, part, .{ .iterate = false, .follow_symlinks = false });
            if (cur_owned) cur.close(self.io);
            cur = next;
            cur_owned = true;
            const so_far = rel_dir[0..built_end];
            if (self.dirs.count() < self.max_open and std.mem.count(u8, so_far, "/") <= 3 and !self.dirs.contains(so_far)) {
                const key = try self.gpa.dupe(u8, so_far);
                errdefer self.gpa.free(key);
                try self.dirs.put(key, cur);
                cur_owned = false;
            }
        }
        return .{ .dir = cur, .owned = cur_owned };
    }

    pub fn stat(self: *NoFollowStatCache, rel_path: []const u8) !meta.Metadata {
        if (rel_path.len == 0 or std.fs.path.isAbsolute(rel_path) or std.mem.indexOfScalar(u8, rel_path, 0) != null) return error.InvalidName;
        if (rel_path[rel_path.len - 1] == '/' or std.mem.indexOf(u8, rel_path, "//") != null) return error.InvalidName;
        const dir_rel = std.fs.path.dirname(rel_path) orelse "";
        const leaf = std.fs.path.basename(rel_path);
        const opened = try self.openDirNoFollow(dir_rel);
        defer if (opened.owned) opened.dir.close(self.io);
        return meta.child(self.gpa, opened.dir, leaf);
    }
};

fn validateRootAbs(root_abs: []const u8) !void {
    if (!std.fs.path.isAbsolute(root_abs) or std.mem.indexOfScalar(u8, root_abs, 0) != null) return error.InvalidRoot;
    var parts = std.mem.tokenizeScalar(u8, root_abs, '/');
    while (parts.next()) |part| {
        if (std.mem.eql(u8, part, ".") or std.mem.eql(u8, part, "..")) return error.InvalidRoot;
    }
}

fn validateSubRoot(root: []const u8) ![]const u8 {
    if (root.len == 0 or std.mem.eql(u8, root, ".")) return "";
    if (std.fs.path.isAbsolute(root) or std.mem.indexOfScalar(u8, root, 0) != null) return error.InvalidRoot;
    var parts = std.mem.splitScalar(u8, root, '/');
    while (parts.next()) |part| {
        if (part.len == 0 or std.mem.eql(u8, part, ".") or std.mem.eql(u8, part, "..")) return error.InvalidRoot;
    }
    return root;
}

fn openSubDirNoFollow(io_ctx: std.Io, base: D, rel: []const u8) !D {
    if (rel.len == 0) {
        return base.openDir(io_ctx, ".", .{ .iterate = true, .follow_symlinks = false });
    }
    var cur = base;
    var cur_owned = false;
    errdefer if (cur_owned) cur.close(io_ctx);
    var parts = std.mem.splitScalar(u8, rel, '/');
    while (parts.next()) |part| {
        const is_last = parts.peek() == null;
        const next = try cur.openDir(io_ctx, part, .{ .iterate = is_last, .follow_symlinks = false });
        if (cur_owned) cur.close(io_ctx);
        cur = next;
        cur_owned = true;
    }
    return cur;
}

fn joinMatchPath(alloc: std.mem.Allocator, root_rel: []const u8, dir_rel: []const u8, name: []const u8) ![]u8 {
    if (root_rel.len == 0) {
        if (dir_rel.len == 0) return alloc.dupe(u8, name);
        return std.fmt.allocPrint(alloc, "{s}/{s}", .{ dir_rel, name });
    }
    if (dir_rel.len == 0) return std.fmt.allocPrint(alloc, "{s}/{s}", .{ root_rel, name });
    return std.fmt.allocPrint(alloc, "{s}/{s}/{s}", .{ root_rel, dir_rel, name });
}

/// Multi-root bounded-parallel (up to 16 threads) native directory walker
/// (`follow_symlinks = false`, fail-closed on non-ENOENT directory errors).
/// Returns deterministically lexicographically sorted matches allocated in
/// `arena`.
pub fn walkMatches(
    gpa: std.mem.Allocator,
    arena: std.mem.Allocator,
    io: std.Io,
    root_abs: []const u8,
    filter: WalkFilter,
    roots: []const []const u8,
) ![]const WalkMatch {
    try validateRootAbs(root_abs);
    const OpenedRoot = struct { rel: []const u8, dir: D };
    var opened_roots: std.ArrayList(OpenedRoot) = .empty;
    defer {
        for (opened_roots.items) |*r| r.dir.close(io);
        opened_roots.deinit(gpa);
    }
    for (roots) |root| {
        const norm_rel = try validateSubRoot(root);
        const abs = if (norm_rel.len == 0)
            try gpa.dupe(u8, root_abs)
        else
            try std.fs.path.join(gpa, &.{ root_abs, norm_rel });
        defer gpa.free(abs);
        const dir = meta.openRoot(io, abs) catch |err| switch (err) {
            error.FileNotFound => continue,
            else => return err,
        };
        errdefer dir.close(io);
        try opened_roots.append(gpa, .{ .rel = norm_rel, .dir = dir });
    }
    if (opened_roots.items.len == 0) return &.{};

    const WorkItem = struct { root_idx: usize, rel: []u8, depth: usize };
    const FoundItem = struct { path: []u8, dir_has_sibling: bool };
    const WalkState = struct {
        io: std.Io,
        gpa: std.mem.Allocator,
        roots: []const OpenedRoot,
        filter: WalkFilter,
        mutex: std.Io.Mutex = .init,
        cond: std.Io.Condition = .init,
        queue: std.ArrayList(WorkItem) = .empty,
        found: std.ArrayList(FoundItem) = .empty,
        active: usize = 0,
        first_err: ?anyerror = null,

        fn scanDir(
            alloc: std.mem.Allocator,
            io_ctx: std.Io,
            roots_slice: []const OpenedRoot,
            filter_cfg: WalkFilter,
            item: WorkItem,
            sub_dirs: *std.ArrayList(WorkItem),
            local_found: *std.ArrayList(FoundItem),
        ) !void {
            const opened = roots_slice[item.root_idx];
            var dir = openSubDirNoFollow(io_ctx, opened.dir, item.rel) catch |err| switch (err) {
                error.FileNotFound => return,
                else => return err,
            };
            defer dir.close(io_ctx);
            const child_depth = item.depth + 1;
            const can_descend = filter_cfg.max_depth == null or child_depth < filter_cfg.max_depth.?;
            const can_match = filter_cfg.max_depth == null or child_depth <= filter_cfg.max_depth.?;
            var has_sibling = false;
            const found_start = local_found.items.len;
            var it = dir.iterate();
            while (try it.next(io_ctx)) |entry| {
                if (filter_cfg.sibling_names.len != 0 and !has_sibling and filter_cfg.matchesSibling(entry.name)) {
                    has_sibling = true;
                }
                const is_dir = switch (entry.kind) {
                    .directory => true,
                    .unknown => blk: {
                        const m = meta.child(alloc, dir, entry.name) catch |err| switch (err) {
                            error.FileNotFound => continue,
                            else => return err,
                        };
                        break :blk m.kind == .directory;
                    },
                    else => false,
                };
                if (is_dir) {
                    if (can_descend) {
                        const child_rel = if (item.rel.len == 0)
                            try alloc.dupe(u8, entry.name)
                        else
                            try std.fmt.allocPrint(alloc, "{s}/{s}", .{ item.rel, entry.name });
                        errdefer alloc.free(child_rel);
                        try sub_dirs.append(alloc, .{ .root_idx = item.root_idx, .rel = child_rel, .depth = child_depth });
                    }
                } else if (can_match and filter_cfg.matches(entry.name)) {
                    const rel_file = try joinMatchPath(alloc, opened.rel, item.rel, entry.name);
                    errdefer alloc.free(rel_file);
                    try local_found.append(alloc, .{ .path = rel_file, .dir_has_sibling = false });
                }
            }
            if (has_sibling) {
                for (local_found.items[found_start..]) |*f| f.dir_has_sibling = true;
            }
        }

        fn worker(self: *@This()) void {
            while (true) {
                self.mutex.lockUncancelable(self.io);
                while (self.queue.items.len == 0) {
                    if (self.active == 0 or self.first_err != null) {
                        self.mutex.unlock(self.io);
                        return;
                    }
                    self.cond.waitUncancelable(self.io, &self.mutex);
                }
                if (self.first_err != null) {
                    self.mutex.unlock(self.io);
                    return;
                }
                const item = self.queue.pop().?;
                self.active += 1;
                self.mutex.unlock(self.io);
                defer self.gpa.free(item.rel);

                var sub_dirs: std.ArrayList(WorkItem) = .empty;
                defer {
                    for (sub_dirs.items) |d| self.gpa.free(d.rel);
                    sub_dirs.deinit(self.gpa);
                }
                var local_found: std.ArrayList(FoundItem) = .empty;
                defer {
                    for (local_found.items) |f| self.gpa.free(f.path);
                    local_found.deinit(self.gpa);
                }

                const scan_res = scanDir(self.gpa, self.io, self.roots, self.filter, item, &sub_dirs, &local_found);

                self.mutex.lockUncancelable(self.io);
                self.active -= 1;
                if (scan_res) |_| {
                    if (sub_dirs.items.len != 0) {
                        if (self.queue.ensureUnusedCapacity(self.gpa, sub_dirs.items.len)) |_| {
                            self.queue.appendSliceAssumeCapacity(sub_dirs.items);
                            sub_dirs.items.len = 0;
                            self.cond.broadcast(self.io);
                        } else |err| {
                            if (self.first_err == null) self.first_err = err;
                            self.cond.broadcast(self.io);
                        }
                    }
                    if (local_found.items.len != 0) {
                        if (self.found.ensureUnusedCapacity(self.gpa, local_found.items.len)) |_| {
                            self.found.appendSliceAssumeCapacity(local_found.items);
                            local_found.items.len = 0;
                        } else |err| {
                            if (self.first_err == null) self.first_err = err;
                            self.cond.broadcast(self.io);
                        }
                    }
                } else |err| {
                    if (self.first_err == null) self.first_err = err;
                    self.cond.broadcast(self.io);
                }
                if (self.queue.items.len == 0 and self.active == 0) self.cond.broadcast(self.io);
                self.mutex.unlock(self.io);
            }
        }
    };

    var state: WalkState = .{
        .io = io,
        .gpa = gpa,
        .roots = opened_roots.items,
        .filter = filter,
    };
    defer {
        for (state.queue.items) |d| gpa.free(d.rel);
        state.queue.deinit(gpa);
        for (state.found.items) |f| gpa.free(f.path);
        state.found.deinit(gpa);
    }
    for (0..opened_roots.items.len) |root_idx| {
        const empty_rel = try gpa.dupe(u8, "");
        errdefer gpa.free(empty_rel);
        try state.queue.append(gpa, .{ .root_idx = root_idx, .rel = empty_rel, .depth = 0 });
    }

    const worker_count: usize = if (@import("builtin").single_threaded)
        1
    else
        @min(@max(std.Thread.getCpuCount() catch 4, 1), 16);
    var threads: [15]std.Thread = undefined;
    var spawned: usize = 0;
    while (spawned + 1 < worker_count) : (spawned += 1) {
        threads[spawned] = std.Thread.spawn(.{}, WalkState.worker, .{&state}) catch break;
    }
    state.worker();
    for (threads[0..spawned]) |thread| thread.join();
    if (state.first_err) |err| return err;

    std.mem.sort(FoundItem, state.found.items, {}, struct {
        fn lt(_: void, a: FoundItem, b: FoundItem) bool {
            return std.mem.lessThan(u8, a.path, b.path);
        }
    }.lt);
    const out = try arena.alloc(WalkMatch, state.found.items.len);
    var filled: usize = 0;
    errdefer {
        for (out[0..filled]) |m| arena.free(m.path);
        arena.free(out);
    }
    for (state.found.items, out) |item, *dst| {
        dst.* = .{
            .path = try arena.dupe(u8, item.path),
            .dir_has_sibling = item.dir_has_sibling,
        };
        filled += 1;
    }
    return out;
}
