# zig-file-audit

A small, read-only filesystem audit library and CLI for Zig 0.17.1 on Linux.
It supplies the file identities, directory inventories and duplicate accounting
used by cleanup tooling. It has no dependencies outside Zig's standard library.

The `file_audit` module records device/inode identity, links, ownership,
permissions, logical size, allocated blocks, and exact integer mtime/ctime in
nanoseconds. It can hash regular files with SHA-256, verify a saved snapshot,
and propose duplicate files with matching content and metadata. It never deletes
files, changes permissions, or creates hardlinks.

```sh
zig build
zig build test

# Keep the report outside the scanned directory.
./zig-out/bin/zig-file-audit scan /path/to/completed-run --hash > /tmp/run.json
./zig-out/bin/zig-file-audit verify /tmp/run.json
./zig-out/bin/zig-file-audit duplicates /path/to/completed-run > /tmp/duplicates.json

# Exclusions are explicit relative subtree paths, not glob patterns.
./zig-out/bin/zig-file-audit scan /path/to/project --exclude .git --exclude .zig-cache
```

`scan` defaults to metadata only. `--hash` adds full content hashes, reading
each physical regular-file inode once. `duplicates` enables hashing itself.
Both commands accept `--max-entries N` (default 1,000,000) and `--max-depth N`
(default 128, maximum 256). The root counts as one entry at depth zero.
Invalid limits, unreadable files, detected changes and failed verification
return a nonzero status. Each successful command emits one compact JSON document.
`verify` accepts a snapshot document up to 256 MiB.

## Pairing with zig-json-query

`~/prog/zig-json-query` already provides JSON filtering, grouping, integer totals
and serialization. Its `jqz` 0.30.0 CLI preserves exact number tokens, including
timestamps beyond JavaScript's exact integer range. It does not need to be
modified or bundled into this library.

```sh
~/prog/zig-json-query/zig-out/bin/jqz \
  -f examples/snapshot-summary.query /tmp/run.json
~/prog/zig-json-query/zig-out/bin/jqz \
  -f examples/duplicate-summary.query /tmp/duplicates.json

# A JSON query can round-trip the snapshot without rounding its integer fields.
~/prog/zig-json-query/zig-out/bin/jqz -S '.' /tmp/run.json > /tmp/run-sorted.json
./zig-out/bin/zig-file-audit verify /tmp/run-sorted.json
```

`examples/cleanup-record.query` summarizes an existing `z_llvm` native cleanup
record without rewriting its nanosecond fields. These examples use `jqz`, not
Node or a JavaScript runtime. JSON queries can also be embedded directly using
zig-json-query's public `query.Program` API.

`jqz` 0.30.0 limits one input document to 64 MiB. For large projects, audit
individual completed run roots and exclude regenerable subtrees explicitly.

## Library use

Add a local or pinned package dependency named `file_audit`, then import
`b.dependency("file_audit", .{ .target = target, .optimize = optimize }).module("file_audit")`.
The library can be consumed independently of the CLI:

```zig
const audit = @import("file_audit");

var snapshot = try audit.scan(allocator, io, root, .{ .hash_files = true });
defer snapshot.deinit();
try audit.verify(allocator, io, snapshot.value);

var duplicates = try audit.findDuplicates(allocator, snapshot.value);
defer duplicates.deinit();
// duplicates.value owns its strings and can outlive snapshot.
```

Serialize `snapshot.value` with `std.json.Stringify` and read it with
`std.json.parseFromSlice(audit.Snapshot, ...)`. Typed integer fields preserve
64-bit values; a JavaScript-number round trip does not. Metadata comparisons
include ctime and link counts; intentional hardlink changes invalidate an old
snapshot. `metadata.child`, `metadata.descriptor`, `metadata.hashFile` and
`metadata.readFile` expose the underlying observations, guarded hashes and
bounded reads. `readFile(allocator, io, dir, name, expected, max_bytes)` returns
caller-owned bytes only when the regular file still matches the supplied
metadata after reading. Hash those returned bytes when parsing control files,
so a decision and its recorded hash describe the same version.
`metadata.mountId(fd)` distinguishes Linux mounts, including bind mounts sharing
a device. It fails if the kernel does not supply the requested mount identity.

For multi-root file discovery and repeated no-follow metadata queries, the
library also exposes `walkMatches` and `NoFollowStatCache`:

```zig
var arena = std.heap.ArenaAllocator.init(allocator);
defer arena.deinit();

const matches = try audit.walkMatches(allocator, arena.allocator(), io, root, .{
    .exact = &.{"report.json"},
    .suffixes = &.{".sha256"},
    .prefix_suffixes = &.{.{ .prefix = "record-", .suffix = ".json" }},
    .max_depth = 4,
    .sibling_names = &.{ ".zig-cache", "zig-cache" },
}, &.{ "docs", "runs" });

var cache = try audit.NoFollowStatCache.initWithLimit(allocator, io, root, 64);
defer cache.deinit();
for (matches) |m| {
    const meta = try cache.stat(m.path);
    _ = .{ meta, m.dir_has_sibling };
}
```

`walkMatches` walks multiple relative subtrees under an absolute root across up
to 16 worker threads without following symlinks, skips missing roots (`ENOENT`),
propagates non-`ENOENT` errors fail-closed, tracks optional sibling names in the
matched file's directory (`dir_has_sibling`), and returns deterministically
lexicographically sorted `WalkMatch` entries allocated in `arena`.
`NoFollowStatCache` (`init`, `initWithLimit`, `openDirNoFollow`, `stat`,
`deinit`) caches bounded component-by-component no-follow directory descriptors
under an opened absolute root to avoid reopening shared prefixes.

## Contracts

- Root and descendant directories are opened component by component without
  following symlinks. Root paths containing `..` are rejected. Symlinks and
  special files inside a root are inventoried but never traversed or hashed.
- Entry paths are sorted relative UTF-8 paths. The root entry is `.`. Invalid
  UTF-8 paths fail explicitly. All exclusions are saved in the snapshot.
- Device identifiers encode `(major << 32) | minor`; they are not libc `dev_t`
  numbers. Permissions omit file-type bits; the `kind` field records type.
- Logical file bytes count paths. Allocated bytes count each `(device,inode)`
  once, including directory and symlink allocation. Sparse-file holes do not
  count as allocated bytes. Reflink/shared extents are not detected.
- Duplicate candidates require full SHA-256, size, device, mode, uid and gid
  equality. Existing hardlinks are not savings. Only replacement inodes with
  one link are proposed. The retained path prefers the largest link count,
  then lexical order; candidates are sorted by replacement path.
- Hashing compares descriptor and pathname metadata before and after reading.
  A scan is not an atomic filesystem snapshot and does not lock writers. Files
  can change after observation. Recheck candidates before a destructive action.

The cleanup caller still owns active-process checks, retention pins, source and
result preservation, authorization, mutation journaling and the final deletion
or hardlink operation. This library's output is evidence for those decisions;
equal hashes alone do not establish that a file is disposable. `zig-process`
and the existing shared file/JSON helpers already cover process supervision,
atomic publication and logs, so those facilities are not duplicated here.

## Validation

Native x86_64 Linux Debug is the routine test mode. The tests use actual files,
hardlinks, a sparse file, symlinks and a FIFO; exercise stale identities, edits
during reads, directory membership changes and exact integer JSON; and inject
allocation failures while checking ownership and descriptor cleanup. No cleanup
of project data is performed by this package's tests.

The [initial validation record](docs/validation-20261112.json) records 16 passing
tests, an actual completed-run inventory matching `du`, duplicate hashes matching
`sha256sum`, and successful verification after a `jqz` JSON round trip.

License: MIT.
