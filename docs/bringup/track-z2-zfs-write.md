# Track Z2 Bring-Up Report: ZFS-Lite Read-Write & Power-Cut Durability

*Completed: 2026-12-31. Verified across `amd64`, `arm64`, and `riscv64` bidirectionally against live stock FreeBSD 16 (`4ae5cb639ea4`) OpenZFS (`zpool scrub -w` and `zdb -e -p /dev -c -b`).*

Track Z2 delivers ModernBSD's clean-room, 100% BSD-2-Clause, ISO C23, zero-SPL, zero-CDDL **ZFS-Lite Read-Write & Power-Cut Durability** engine across Layer 2 (`lib/src/zfs_write.c`), Layer 4 (`drivers/src/virtio_blk.c`), and Layer 5 (`services/fs/{zfs_priv.h,zfs_txg.c,zfs.c}`). Every pool mutated by ModernBSD—including after multi-round mid-write `SIGKILL` power cuts, ZIL crash replays, snapshot/clone creation, mirror self-healing repairs, and live mirror leg unbinds—imports, mounts, verifies SHA-256 parity, scrubs with zero errors, and passes `zdb -e -p /dev -c -b` with zero leaked blocks on stock FreeBSD 16.

## 1. Delivered Components

- **Low-Level Design:**
  - Authored [`docs/lld/zfs-write.md`](../lld/zfs-write.md) specifying tagged state machines (`mb_zfs_txg_state`, `mb_zbc_state`, `mb_zfs_zil_state`), WITNESS lock ranks (`MB_RANK_ZFS_TXG = 13`, `MB_RANK_ZFS_ZBC = 14`), 2-pass CoW + space-map commit with pre/post `MB_BIO_FLUSH` barriers, ZBC + L3 `mb_shrinker_t`, Z2a/Z2b ZIL fast-path `fsync`, and GEOM orphan handling.
- **Layer 2 Pure Freestanding C23 Write Codecs (`lib/include/lib/zfs.h`, `lib/src/zfs_write.c`):**
  - Zero raw-boundary escapes, zero ISA dependencies, host ASan/UBSan + `libFuzzer` verified:
  - Feature-flag write-compatibility gate (`mb_zfs_features_write_ok`) enforcing clean RO fallback or `EROFS` for unsupported active write features.
  - Pure C23 metaslab extent range tree (`mb_zfs_range_tree_t`, coalescing add/remove/best-fit alloc) and Space Map v1 + v2 (`SM_DEBUG`, `SM_ALLOC`, `SM_FREE`) decoders/encoders.
  - LZ4 block compressor with OpenZFS 4-byte BE length prefix, `blkptr_t` / `dnode_phys_t` / `objset_phys_t` / `dsl_dir_phys_t` / `dsl_dataset_phys_t` / 4-label `uberblock_t` (`zio_eck_t`) encoders.
  - MicroZAP mutators, MicroZAP → FatZAP promotion, FatZAP leaf chunk allocator/inserter/u16-array inserter/remover/splitter (byte-exact `lf_next` at chunk offset `22`).
  - ZPL v5 SA bonus packer (`mb_zfs_sa_pack`) with compact 3-ACE NFSv4 default ACLs and dynamic `ZPL_SYMLINK` SA layout registration, plus ZILOG2 intent-log chain init/append/seal/verify/iter (`mb_zfs_zil_chain_*`).
- **Layer 4 Storage Discard (`drivers/src/virtio_blk.c`):**
  - Negotiated `VIRTIO_BLK_F_DISCARD` (`1 << 13`) and implemented `VIRTIO_BLK_T_DISCARD` (`11`) for `MB_BLK_DISCARD` / `MB_BIO_DELETE` TRIM passes.
- **Layer 5 Read-Write ZFS-Lite Engine (`services/fs/{zfs_priv.h,zfs_txg.c,zfs.c}`, `foundation/include/mb/sync.h`):**
  - Shared `mb_refcount_t`-managed `zfs_spa_t` per `pool_guid` so head datasets and mounted clones share one consistent MOS/allocator instance.
  - Fixed-cap ZBC metadata block cache wired to L3 `mb_shrinker_register` (`MB_RANK_ZFS_ZBC = 14`).
  - Full CoW TXG engine (`zfs_txg_sync`): quiesce → batched dnode/data/ZAP/SA CoW write with LZ4 compression → Pass A/A2 MOS + `ms_unflushed_phys_txgs` + `$MOS` / `dsl_dir` / `dsl_dataset` space accounting → Pass B log space-map v2 (`com.delphix:log_spacemap_zap` hex TXG keys) + pre-allocated MOS root update → pre-commit `MB_BIO_FLUSH` → 4-label uberblock ring commit (`L0`–`L3`) → post-commit `MB_BIO_FLUSH` → deferred extent reclaim (`free_txg + 2`) with bounded auto-TRIM.
  - Complete POSIX RW `mb_vops_t` (`create`, `write`, `ftruncate`, `mmap(MAP_SHARED)` + `msync`, `fsync` Z2a TXG-sync & Z2b in-pool ZIL, `mkdir`, `rmdir`, `unlink`, same-dir & cross-dir `rename`, `symlink`/`readlink`, hard `link`, `chmod`/`chown`/`utimes`, and clean dirty-vnode flush on unmount).
  - On-disk snapshots (`vfs.zfs.rw.snapshot`), writable clones (`vfs.zfs.rw.clone`), mirror self-healing read-repair + online scrub (`vfs.zfs.rw.scrub` covering all 3 DVAs across MOS + dataset dnodes), explicit TRIM (`vfs.zfs.rw.trim`), minimal in-pool ZIL (`zfs_zil_log_and_commit` + crash-recovery `zfs_zil_replay`), and live GEOM orphan degradation (`mb_geom_orphan` → `MB_ZFS_VDEV_REMOVED`).

## 2. Verification Results (2026-12-31)

| Gate | Scope | Result |
|---|---|---|
| `./mb check` | SPDX (`BSD-2-Clause`), layer isolation, zero raw-boundary escapes in L2/L4/L5 | **PASS** |
| `./mb build` | `amd64`, `arm64`, `riscv64` kernels (0 warnings, `-Wframe-larger-than=2048`, `-Wthread-safety`, `-Wswitch-enum`, `-Wnullability-completeness`) | **PASS** |
| `./mb test` | 396 ABI headers (`4ae5cb639ea4`), 4×3 positive + 9 negative probes, 8/8 host ASan/UBSan suites including `test_z2_zfs_write` and Models 60–62 (TXG barrier/reclaim, ZBC+L3 shrinker, GEOM orphan mid-TXG -> **62 `check/` models catching 66/66 planted bugs**) | **PASS** |
| `fuzz_z2` | 100,000 `libFuzzer` + ASan/UBSan runs (`tests/fuzz_z2.c`) over range tree, space map v1/v2, LZ4 compress, ZAP mutators, SA pack, ZILOG2 chain | **PASS** (0 crashes/UB/leaks) |
| `./mb zfstest` | Full 3-ISA (`amd64`, `arm64`, `riscv64`) Z1 read-only regression (100k `fuzz_z1` + 16/16 SHA-256 stock FreeBSD 16 parity) | **PASS** (3/3 ISAs) |
| `./mb zfswritetest` | Full 3-ISA (`amd64`, `arm64`, `riscv64`) bidirectional RW + power-cut + unbind suite against live stock FreeBSD 16 (`4ae5cb639ea4`) | **PASS** (3/3 ISAs) |

### Live 3-ISA `./mb zfswritetest` Metrics

| Metric | `amd64` | `arm64` | `riscv64` |
|---|---|---|---|
| **Phase A — Bidirectional SHA-256 parity** (files, FatZAP, symlink, hardlink, chmod/chown, `@mb_s1`, `zrw/mb_clone`, `zmirrw`) | 19/19 PASS | 19/19 PASS | 19/19 PASS |
| **Phase A — Mirror self-heal + online scrub** (`vfs.zfs.rw.scrub`) | 221 blks, 70 repaired, 0 err | 222 blks, 83 repaired, 0 err | 220 blks, 68 repaired, 0 err |
| **Phase A — `MB_BIO_DELETE` TRIM** (`vfs.zfs.rw.trim` + `txg_commits`) | 354,344,960 B (`9` TXGs) | 354,328,576 B (`9` TXGs) | 355,012,608 B (`9` TXGs) |
| **Phase A — Stock FreeBSD 16 `zpool scrub -w`** (`zrw` + `zmirrw`) | 0 errors | 0 errors | 0 errors |
| **Phase A — Stock FreeBSD 16 `zdb -e -p /dev -c -b` (`zrw`)** | **0 leaks**, 244 bps, 3.02× LZ4 | **0 leaks**, 244 bps | **0 leaks**, 241 bps, 2.99× LZ4 |
| **Phase A — Stock FreeBSD 16 `zdb -e -p /dev -c -b` (`zmirrw`)** | **0 leaks**, 80 bps, 9.59× LZ4 | **0 leaks**, 80 bps | **0 leaks**, 78 bps, 9.38× LZ4 |
| **Phase B — 2-round QEMU `SIGKILL` + ZIL crash replay** (`zil_replays`) | `zil_replays=1` | `zil_replays=1` | `zil_replays=1` |
| **Phase B — Stock FreeBSD 16 post-power-cut `scrub -w` + `zdb -c -b`** | 0 err, **0 leaks**, 77 bps (13.49×) | 0 err, **0 leaks**, 80 bps | 0 err, **0 leaks**, 77 bps (13.49×) |
| **Phase C — Forced mirror leg 0 unbind (`vtbd2`) mid-RW** | `ledger_rem=0`, TXG `0 -> 1` | `ledger_rem=0`, TXG `0 -> 1` | `ledger_rem=0`, TXG `0 -> 1` |
| **Phase C — Stock FreeBSD 16 degraded `zpool scrub -w`** (`vtbd3`) | 0 errors | 0 errors | 0 errors |
