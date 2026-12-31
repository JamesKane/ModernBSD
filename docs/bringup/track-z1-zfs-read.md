# Track Z0 + Z1 Bring-Up Report: ZFS-Lite Contract & Read-Only Import

*Completed: 2026-12-31. Charter Decision D6 settled 2026-12-31 on ZFS-Lite. Verified across `amd64`, `arm64`, and `riscv64` against live stock FreeBSD 16 (`4ae5cb639ea4`) ZFS pools.*

Track Z0 and Z1 deliver the measured desktop FreeBSD 16 ZFS contract and ModernBSD's clean-room, 100% BSD-2-Clause, ISO C23, zero-SPL, zero-CDDL **ZFS-Lite Read-Only Import** engine. Every untrusted on-disk structure and XDR wire payload is parsed exclusively in Layer 2 (`lib/nvlist`, `lib/zfs`, `lib/src/zfs_zstd.c`) with zero raw-boundary escapes and verified under 100,000 `libFuzzer` + ASan/UBSan runs before mounting real stock FreeBSD 16 pools across all three ISAs.

## 1. Delivered Components

- **Phase Z0 — Live Contract Measurement:**
  - Extended `./mb measure --zfs` (`tools/mb/qemu.c`) with [`tests/measure/scenario-zfs.sh`](../../tests/measure/scenario-zfs.sh) and ran DTrace live under stock FreeBSD 16 GENERIC (`4ae5cb639ea4`), recording 3,555 trace lines into [`docs/contract/zfs-desktop.tsv`](../contract/zfs-desktop.tsv):
    - 26 `/dev/zfs` (`0xc0185aXX`) desktop administration ioctls exercised by unmodified `zpool`, `zfs`, and `bectl`.
    - 16 ZFS sysctls including all 11 `kstat.zfs.misc.arcstats.*` OIDs queried by stock `top(1)`.
    - Active FreeBSD 16 default desktop feature flags (`org.illumos:lz4_compress`, `org.freebsd:zstd_compress`, `org.openzfs:blake3`, `com.delphix:embedded_data`, `com.delphix:extensible_dataset`, `com.klarasystems:vdev_zaps_v2`, etc.).
  - Recorded settled §9 scoping decisions in [`docs/roadmap/ZFS-Lite.md`](../roadmap/ZFS-Lite.md).
- **Phase Z1 — Low-Level Design:**
  - Authored [`docs/lld/zfs-read.md`](../lld/zfs-read.md).
- **Layer 2 Pure Freestanding C23 Libraries (zero raw-boundary lines, zero ISA deps):**
  - [`lib/include/lib/nvlist.h`](../../lib/include/lib/nvlist.h) & [`lib/src/nvlist.c`](../../lib/src/nvlist.c): bounds-checked, zero-heap XDR `nvlist` cursor parser & bounded encoder (`NV_ENCODE_XDR`, endian-safe, nested `nvlist` and `nvlist_array` traversal).
  - [`lib/include/lib/zfs.h`](../../lib/include/lib/zfs.h) & [`lib/src/zfs.c`](../../lib/src/zfs.c):
    - End-to-end integrity: Fletcher-2, Fletcher-4, SHA-256, SHA-512/256, unkeyed and keyed BLAKE3 (32-byte MOS `"org.illumos:checksum_salt"`), and `zio_eck_t` self-verifying label/uberblock/gang tail checks.
    - Decompressors: LZ4 (OpenZFS 4-byte BE prefix), LZJB, ZLE, and ZSTD (magicless OpenZFS frame).
    - On-disk parsers: 4-label vdev probe & `features_for_read` enforcement, uberblock ring selection, `blkptr_t` (including 0-based `BP_IS_EMBEDDED` embedded blocks and gang headers), `objset_phys_t`, `dnode_phys_t`, MicroZAP & FatZAP (with 28-bit masked hash when `(zap_flags & 1) == 0`), SA registration/layout/spill attributes, legacy `znode_phys_t`, and DSL dir/dataset structs.
  - [`lib/src/zfs_zstd.c`](../../lib/src/zfs_zstd.c): clean-room RFC 8878 + OpenZFS `ZSTD_f_zstd1_magicless` decompressor (RAW/RLE/Compressed blocks, 4-stream Huffman + FSE table decoding, repeat offsets, XXH64 verification, caller-owned `mb_zfs_zstd_ws_t` workspace to respect `-Wframe-larger-than=2048`).
- **Storage Discard Plumbing Prep (for Z2 TRIM):**
  - Added `MB_BLK_DISCARD` (`drivers/include/drivers/block.h`) and `MB_BIO_DELETE` + `mb_geom_list_providers()` (`services/include/services/geom.h`, `services/geom/geom.c`).
  - Wired NVMe Dataset Management Deallocate (`0x09`) in `drivers/src/nvme.c` and explicit `MB_ENOTSUP` in `virtio_blk`, `ahci`, `sdhci`, and `xhci`.
- **Layer 5 Read-Only ZFS-Lite Engine (`services/fs/zfs.c`):**
  - SPA v5000 read-only pool discovery & mount (`mount -t zfs -o ro <pool>[/<dataset>][@<snap>] <dir>`) supporting single disks, stripes, and 2–3 way mirrors with automatic checksum-verified mirror leg failover and live telemetry (`vfs.zfs.ro.cksum_errors`, `vfs.zfs.ro.failovers`).
  - Gang block assembly, indirect block tree walks, unified L3 `mb_vm_object_t` pager (`zfs_page_in` + retained `zfs_get_vmobj` for `read(2)`/`mmap(2)` coherency), strict `EROFS` enforcement, `.zfs/snapshot/<name>/` virtual directory tree, clones, symlinks, hardlinks, dynamic `vfs.zfs.*` sysctls, and tracked-vnode clean unmount (`mb_vfs_unmount` + epoch reclamation).

## 2. Verification Results (2026-12-31)

| Gate | Scope | Result |
|---|---|---|
| `./mb check` | SPDX (`BSD-2-Clause`), layer isolation, zero raw-boundary escapes in L2/L4/L5 | **PASS** |
| `./mb build` | `amd64`, `arm64`, `riscv64` kernels (0 warnings, `-Wframe-larger-than=2048`, `-Wthread-safety`, `-Wswitch-enum`) | **PASS** |
| `./mb test` | 396 ABI headers (`4ae5cb639ea4`), 4×3 positive + 9 negative probes, 8/8 host ASan/UBSan suites (incl. `test_z1_zfs_read` and `check/` Model 59 mirror failover + GEOM orphan -> **59 models catching 63/63 planted bugs**) | **PASS** |
| `fuzz_z1` | 100,000 `libFuzzer` + ASan/UBSan runs (`tests/fuzz_z1.c`) over nvlist, labels, uberblock, blkptr, dnode, ZAP, SA, LZ4/LZJB/ZLE/ZSTD, checksums | **PASS** (0 crashes/UB/leaks) |
| `./mb zfstest` | Full 3-ISA (`amd64`, `arm64`, `riscv64`) QEMU stock FreeBSD 16 parity: 16/16 exact SHA-256 matches across `zsingle` (LZ4+Fletcher4, embedded BP, 220-entry FatZAP, symlink, hardlink, `.zfs/snapshot/s1`), `zsingle/zstd_b3` (ZSTD+BLAKE3), `zsingle/sha256_ds` (OFF+SHA-256), `zsingle/zstd_clone` (snapshot clone), and 2-way `zmirror` with leg-0 data blocks `[4..48 MiB)` corrupted (`cksum_errors=209`, `failovers=209`); `mmap(2)` == `read(2)` via L3 `mb_vm_object_t` + `EROFS` on write; clean unmount of all 5 mounts & `halt -p` | **PASS** (3/3 ISAs) |
| `./mb disktest amd64` | Regression verification of UFS2, GEOM, `virtio-blk`, `MB_BIO_DELETE`/`MB_BLK_DISCARD`, and VFS unmount | **PASS** |
