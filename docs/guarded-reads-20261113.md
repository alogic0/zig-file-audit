# Bounded guarded reads, version 0.1.1

Cleanup control JSON must be parsed and hashed from the same observed bytes.
Reading JSON and hashing its path afterward can bind an old decision to a newer
release record. Add `metadata.readFile` using the same guarded descriptor as
`hashFile`, with an explicit byte limit and caller-owned output. This remains a
read-only library operation; policy and deletion stay in the consumer.

Implemented and validated on Linux with Zig 0.17.0. All 19 tests pass in Debug
and ReleaseFast (`zig build test`, with `-Doptimize=ReleaseFast` for the latter).
New tests cover exact bytes, empty input, limits, stale metadata, symlink/FIFO
replacement, and a same-size write during the actual read. Existing allocation
failure and descriptor-leak tests still pass after sharing the guarded open.

The caller must hash the returned bytes and revalidate observed metadata before
acting. The operation does not lock writers or guarantee future immutability.

Version 0.1.2 adds `metadata.mountId(fd)` for consumers that must reject bind
mounts even when their device identifiers match. All 20 tests pass in Debug and
ReleaseFast. The additional Linux test compares a directory with its file and
checks that procfs has a different mount identity. A privileged bind-mount
fixture was not run; the API exposes the kernel's `STATX_MNT_ID` directly.
