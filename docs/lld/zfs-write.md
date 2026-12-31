# LLD: `zfs-write` (Track Z2 — Read-Write ZFS-Lite & Power-Cut Durability)

*Accepted on 2026-12-31.* Track Z2 (following Z0 contract measurement [`docs/contract/zfs-desktop.tsv`](../contract/zfs-desktop.tsv) and Z1 read-only import [`docs/lld/zfs-read.md`](zfs-read.md)). High-level designs: [ZFS-Lite](../roadmap/ZFS-Lite.md), [11 Files and storage](../design/11-storage.md), [06 Memory](../design/06-memory.md), [07 Lifetimes](../design/07-lifetimes.md).

**Purpose.** Extend ModernBSD's clean-room, 100% BSD-2-Clause, ISO C23 ZFS-Lite engine from read-only import to full crash-consistent **read-write SPA v5000** operation on single disks, simple stripes, and 2–3 way mirrors—with **zero raw-boundary lines**, zero SPL, zero CDDL code, unified L3 page cache (`mb_vm_object_t`), ZBC metadata cache wired to `mb_shrinker_register`, CoW TXG sync with flush barriers, space map v1/v2 + `log_spacemap` interoperability, snapshots & clones, mirror self-healing & online scrub, `MB_BIO_DELETE` TRIM, and minimal in-pool ZIL (Z2a TXG-sync `fsync` + Z2b in-pool ZIL replay).

---

## 1. C23 Tagged State Machines (`-Wswitch-enum`)

All Z2 lifecycles are explicit `uint8_t`-backed enums checked exhaustively by Clang 23:

- **`enum mb_zfs_pool_state : uint8_t`:** `UNIMPORTED`, `IMPORTING`, `ONLINE`, `DEGRADED`, `SUSPENDED`, `EXPORTING`, `FAULTED`.
- **`enum mb_zfs_vdev_state : uint8_t`:** `CLOSED`, `OPENING`, `HEALTHY`, `DEGRADED`, `FAULTED`, `REMOVED` (transitioned automatically on GEOM `MB_ENXIO` / `pp->orphaned`).
- **`enum mb_zfs_txg_state : uint8_t`:**
  - `MB_ZFS_TXG_OPEN` — accepting new dirty modifications into TXG `N`.
  - `MB_ZFS_TXG_QUIESCING` — new writers route to `N+1`; waiting for active `N` writers to drop to `0`.
  - `MB_ZFS_TXG_SYNCING` — writing CoW blocks, space map log, pre-commit `MB_BIO_FLUSH`, uberblock `L0..L3`, post-commit `MB_BIO_FLUSH`.
  - `MB_ZFS_TXG_COMMITTED` — durable on disk; extents freed in `N-1` (guaranteed `>= free_txg + 2`) are released back to metaslab range trees and queued for bounded `MB_BIO_DELETE` TRIM.
- **`enum mb_zbc_state : uint8_t`:** `EMPTY`, `LOADING`, `CLEAN`, `DIRTY`, `SYNCING`, `EVICTING`. Only `CLEAN` blocks with `pin_count == 0` may be evicted by the L3 `mb_shrinker_t` callback.
- **`enum mb_zfs_zil_state : uint8_t`:** `IDLE`, `LOGGING`, `COMMITTING`, `REPLAYING`, `DISABLED`.

---

## 2. Clean-Room Layer Split

### 2.1 Layer 2 Pure C23 Extensions (`lib/include/lib/zfs.h`, `lib/src/zfs.c`, `lib/src/zfs_write.c`)
Zero raw-boundary lines, zero heap, zero float, host-fuzzed (`tests/fuzz_z2.c`):

1. **LZ4 Block Compressor (`mb_zfs_compress_lz4`):** OpenZFS 4-byte BE compressed-length prefix + standard LZ4 hash-table block encoder (caller-supplied 16 KiB hash table workspace so kernel frames stay `< 2 KiB`), returning `MB_E2BIG` when incompressible (caller stores `MB_ZFS_COMP_OFF`).
2. **Extent Range Tree (`mb_zfs_range_tree_t`):** Bounded sorted non-overlapping `[start, end)` extent array (caller-owned storage, coalescing adjacent frees, splitting allocations, first-fit / best-fit aligned to `1 << ashift`, and exact 32-bucket log2 histogram computation `mb_zfs_rt_histogram()` for `spacemap_histogram`).
3. **Space Map v1 & v2 Codec (`mb_zfs_sm_*`):**
   - Decodes `space_map_phys_t` (`smp_object`, `smp_objsize`, `smp_alloc`, `smp_histogram[32]`).
   - Decodes and encodes:
     - Debug header words: `[63:62]=0b10`, `[61:60]=action (0=ALLOC, 1=FREE)`, `[59:50]=sync_pass`, `[49:0]=txg`.
     - v1 1-word entries: `[63]=0`, `[62:16]=offset_blocks`, `[15]=type (0=ALLOC, 1=FREE)`, `[14:0]=run_blocks - 1`.
     - v2 2-word entries (`spacemap_v2` / `log_spacemap`): Word 0 `[63:62]=0b11`, `[59:24]=run - 1`, `[23:0]=vdev_id`; Word 1 `[63]=type`, `[62:0]=offset`.
   - Replays both per-metaslab space maps and pool-wide `com.delphix:log_spacemap_zap` entries directly into `mb_zfs_range_tree_t`.
4. **On-Disk Structure Encoders:**
   - `mb_zfs_encode_blkptr()` (normal & embedded BPs, `hole_birth`, LE byteorder bit, `lsize`/`psize` 0-based encoding, up to 3 DVAs, `bp_fill`, `bp_birth`, `bp_phys_birth`, computed checksum `fletcher4`/`sha256`/`blake3`).
   - `mb_zfs_encode_dnode()`, `mb_zfs_encode_objset()`, `mb_zfs_encode_dsl_dir()`, `mb_zfs_encode_dsl_dataset()`.
   - `mb_zfs_encode_uberblock()` + `mb_zfs_stamp_eck_label()` (40-byte `zio_eck_t` tail with `zec_magic = 0x210da7ab10c7a11ULL` and offset-seeded SHA-256).
5. **ZAP Mutators (MicroZAP + FatZAP + Upgrade):**
   - `mb_zfs_mzap_init()`, `mb_zfs_mzap_set()`, `mb_zfs_mzap_remove()`.
   - `mb_zfs_fzap_init()`, `mb_zfs_fzap_leaf_init()`, `mb_zfs_fzap_insert()`, `mb_zfs_fzap_remove()`, `mb_zfs_mzap_to_fzap()` (seamless automatic upgrade when a MicroZAP directory exceeds capacity or receives a name `>= 50` bytes, with exact OpenZFS 28-bit masked CRC-64 hash and sorted chunk chains).
6. **System Attributes (SA) Packer:**
   - `mb_zfs_sa_pack()` encoding standard ZPL attributes (`mode`, `size`, `uid`, `gid`, `links`, `parent`, `gen`, `atime`, `mtime`, `ctime`, `crtime`, `flags`, `rdev`, optional `symlink`) into an existing dataset `SA_LAYOUTS` layout (or registering a new layout in `SA_LAYOUTS` if needed) with `SA_MAGIC = 0x2F505A` header and exact 8-byte alignment.
7. **Minimal In-Pool ZIL Codec (`mb_zfs_zil_*`):**
   - Standard SPA v5000 `zil_header_t` (at `objset_phys_t + 512`), `zil_chain_t` (with `zc_next_blk`, `zc_nused`, `zc_seq`, `zc_eck`), `lr_t` records (`TX_CREATE`, `TX_WRITE`, `TX_TRUNCATE`, `TX_UNLINK`, `TX_MKDIR`, `TX_RMDIR`, `TX_RENAME`, `TX_SYMLINK`, `TX_SETATTR`), and `ZIO_CHECKSUM_ZILOG2` verification/stamping.

### 2.2 Layer 5 Read-Write Engine (`services/fs/zfs.c`)

1. **ZBC (ZFS Metadata Block Cache) + L3 Shrinker:**
   - Fixed-cap hash + LRU cache of clean/dirty metadata blocks (MOS, objsets, dnode blocks, indirect blocks, ZAP blocks, space maps), bounded to desktop-friendly RAM limits (`<= 16 MiB` default cap in QEMU / `<= 15%` RAM) and registered with `mb_shrinker_register(&g_zbc_shrinker)`.
   - `zbc_shrink_cb()` only evicts `MB_ZBC_CLEAN` entries with `pin_count == 0`, never touching `DIRTY`, `SYNCING`, or `LOADING` blocks.
2. **Pre-Allocate-Then-Serialize 6-Step CoW TXG Sync Protocol:**
   - **Step 1 (Quiesce):** Advance `open_txg` from `T` to `T+1` under `txg_lock`; wait for `txg_writers[T % 2] == 0`.
   - **Step 2 (User/ZPL/DSL CoW Pass):** Flush dirty `mb_vm_object_t` pages (`zfs_page_out`) and dirty dnode/ZAP/SA mutations via CoW; compress (`lz4` or `off`), checksum (`fletcher4`/`sha256`/`blake3`), allocate extents from metaslab range trees, write to all `HEALTHY` mirror leaves; record old extents in deferred-free list (or dataset `ds_deadlist_obj` if `old_bp.birth <= prev_snap_txg`!). Update dataset `objset_phys_t`, `dsl_dataset_phys_t`, and `dsl_dir_phys_t` in MOS.
   - **Step 3 (Zero-Circularity MOS & Space Map Pass):** Pre-allocate the exact CoW extents for dirty space map blocks (`log_spacemap` if active, otherwise per-metaslab `sm_obj`s), dirty MOS dnode blocks, dirty MOS indirect blocks, and the new MOS `objset_phys_t`. Record those allocations and their old-block frees into TXG `T`'s space map log, serialize the space map block(s) (updating `smp_objsize`, `smp_alloc`, and `smp_histogram`), and write all pre-allocated blocks to disk.
   - **Step 4 (Pre-Commit Flush Barrier):** `mb_geom_io(pp, MB_BIO_FLUSH, ...)` to every healthy leaf vdev. On mirror leg error/orphan (`MB_ENXIO`), mark leg `REMOVED`/`FAULTED`, set pool `DEGRADED`, and continue if every top-level vdev still has `>= 1` healthy leaf.
   - **Step 5 (Uberblock Commit):** Write checksummed `uberblock_t` (`ub_txg = T`, `ub_rootbp`) to slot `T % ub_count` across all 4 vdev labels (`L0`–`L3`) of every healthy leaf.
   - **Step 6 (Post-Commit Flush Barrier & Deferred Reclaim/TRIM):** `mb_geom_io(pp, MB_BIO_FLUSH, ...)` to every healthy leaf. Only after Step 6 succeeds, return extents freed in TXG `<= T - 1` (deferred until `>= free_txg + 2`) to metaslab free range trees and dispatch bounded `MB_BIO_DELETE` TRIM to supporting leaves.
3. **Full POSIX Write VOPs (`mb_vops_t`):**
   - `create`, `mkdir`, `unlink`, `rmdir`, `rename`, `symlink`, `link`, `write`, `truncate`, `setattr` (`chmod`/`chown`/`utimes`), `fsync`, plus `zfs_pager_ops.page_out` for `MAP_SHARED` `mmap(2)` + `msync(2)` writeback.
   - Explicit RO check (`MB_EROFS`) when mounted read-only or when a pool has unsupported active write features.
4. **Snapshots & Clones (Internal L5 API + Sysctl/Test Trigger for Z2; Wired to `/dev/zfs` in Z3):**
   - `mb_zfs_snapshot(mnt, snap_name, ctx)`: forces TXG sync, allocates a new MOS `dsl_dataset_phys_t` dnode pointing at the dataset's current `ds_bp` (immutable CoW root), inserts `snap_name -> snap_ds_obj` into `ds_snapnames_zapobj`, advances `head_ds.prev_snap_obj = snap_ds_obj` & `head_ds.prev_snap_txg = T`, and commits in the next TXG. Subsequent overwrites of blocks born `<= prev_snap_txg` preserve the snapshot's blocks intact!
   - `mb_zfs_clone(mnt, snap_name, clone_name, ctx)`: creates a new child `dsl_dir_phys_t` (`origin_obj = snap_ds_obj`) + `dsl_dataset_phys_t` copying `snap_ds.bp`, registered in parent `child_dir_zapobj`, immediately mountable RW!
5. **Mirror Self-Healing Reads & Online Scrub:**
   - When a mirror read encounters a checksum mismatch on leg `A` and succeeds on leg `B`, on a RW mount ZFS-Lite immediately repairs leg `A` by writing back the verified raw physical bytes (`vfs.zfs.rw.repaired_blocks++`).
   - Online scrub (`mb_zfs_scrub_pool`) traverses the MOS and all datasets' `objset_phys_t` / dnode / indirect / data block pointers, verifying every checksum on every mirror leg and repairing corrupt mirror blocks on the fly.
6. **Z2a + Z2b `fsync` & Minimal In-Pool ZIL:**
   - Configurable via `vfs.zfs.zil.mode` (`0` = Z2a TXG-sync `fsync`; `1` = Z2b minimal in-pool ZIL, default `1` on RW pools):
   - In Z2b mode, `fsync(2)` appends committed `lr_t` records into the dataset's pre-allocated in-pool `zil_chain_t` block, stamps `zio_eck_t` (`ZIO_CHECKSUM_ZILOG2`), writes the ZIL block + `MB_BIO_FLUSH` without stalling for a full TXG sync; TXG commit advances `zh_replay_seq` and frees old ZIL blocks.
   - On RW mount after an unclean crash (`SIGKILL`), if `os_zil_header.zh_log` contains valid checksummed ZIL blocks with `zc_seq > zh_replay_seq`, ZFS-Lite automatically replays all committed `lr_t` records (`TX_CREATE`, `TX_WRITE`, `TX_TRUNCATE`, `TX_UNLINK`, `TX_MKDIR`, `TX_RMDIR`, `TX_RENAME`, `TX_SYMLINK`, `TX_SETATTR`) and commits a clean TXG!
7. **VirtIO-Blk Discard Wiring:**
   - Wire `MB_BLK_DISCARD` in `drivers/src/virtio_blk.c` (`VIRTIO_BLK_T_DISCARD = 11` when `VIRTIO_BLK_F_DISCARD` is negotiated, else `MB_ENOTSUP`) alongside NVMe DSM Deallocate (`0x09`) already wired in Z1.

---

## 3. Ownership & Lock-Rank Order (WITNESS)

Add two spinlock ranks in `foundation/include/mb/sync.h` strictly `< MB_RANK_OBJECT (30)`:
- `MB_RANK_ZFS_TXG = 13` (open-TXG writer counter & dirty-byte accounting; never held across I/O).
- `MB_RANK_ZFS_ZBC = 14` (ZBC hash/LRU & vnode cache; same tier as `MB_RANK_VFS`, never nested with `MB_RANK_VFS`).

Sleep-lock acquisition order (ranks 2–6, never inverted):
1. `spa->config_lock` (rank 2) — topology, import/export, mirror leg state transitions.
2. `spa->dsl_lock` (rank 3) — dataset/snapshot/clone tree mutations.
3. `spa->txg_lock` (rank 4) — TXG quiesce/sync serialization.
4. `node->meta_lock` / `zm->snap_lock` (rank 5) — per-file/dnode metadata & block-tree mutations.
5. `spa->alloc_lock` (rank 6) — metaslab range tree & space map updates.

---

## 4. Verification Gates (All 3 ISAs: `amd64`, `arm64`, `riscv64`)

1. **Static & Build Gates:** `./mb check` (0 raw-boundary lines in L2/L4/L5), `./mb build` (3 ISAs, 0 warnings, `-Wframe-larger-than=2048`, `-Wthread-safety`, `-Wswitch-enum`).
2. **Host Unit Tests (`tests/test_lib.c`):** LZ4 compress+decompress round-trip, range tree alloc/free/coalesce/split/histogram, space map v1 & v2 codec, blkptr/dnode/objset/uberblock/ECK round-trip, MicroZAP + FatZAP mutation & MicroZAP->FatZAP upgrade, SA pack+extract round-trip, ZIL chain/record/ZILOG2 checksum round-trip.
3. **3 New `check/` Stateless Concurrency Models (`tests/test_models.c`, Models 60–62 -> 62 models catching 66/66 planted bugs):**
   - **Model 60:** TXG state machine (`OPEN -> QUIESCING -> SYNCING -> COMMITTED`) & deferred extent reclaim barrier `>= N+2` (planted bug: premature reuse before post-uberblock flush).
   - **Model 61:** ZBC + L3 `mb_shrinker_t` concurrent eviction vs dirty/syncing pin protection (planted bug: evicting a dirty block under shrinker pressure).
   - **Model 62:** GEOM leaf vdev orphan/hot-unplug during active mirror TXG sync (verifying `mb_gate_t` drain, mirror degradation, zero lease leaks; planted bug: writing orphaned leg without quorum check).
4. **Host `libFuzzer` (`tests/fuzz_z2.c`):** 100,000+ ASan/UBSan runs pounding space map v1/v2, range tree ops, LZ4 compress/decompress, ZAP mutators/upgrade, SA pack/extract, and ZIL chain/log-record decoders (0 crashes/UB/leaks).
5. **3-ISA Live QEMU Proof (`./mb zfswritetest` across `amd64`, `arm64`, `riscv64`):**
   - **Bidirectional Stock FreeBSD 16 Round-Trip:** Stock FreeBSD 16 creates single & 2-way mirror pools -> ModernBSD mounts RW, exercises full POSIX RW (create, >256 KiB LZ4 multi-block write, overwrite, truncate, `mmap(MAP_SHARED)` + `msync`, `fsync` via ZIL & TXG-sync, `mkdir`, >100-entry MicroZAP->FatZAP upgrade, `unlink`, `rmdir`, `rename`, `symlink`, `link`, `chmod`/`chown`, snapshot & clone creation, mirror leg corruption + self-healing repair + online scrub, `MB_BIO_DELETE` TRIM) -> Stock FreeBSD 16 imports both pools, verifies exact SHA-256 of every ModernBSD-written file/snapshot/clone, and passes **`zpool scrub -w` (0 errors)** AND **`zdb -c -b` (0 errors)**!
   - **Random QEMU `SIGKILL` Power-Cut Survival Loop:** Kills QEMU mid-write across multiple rounds; verifies both ModernBSD (with ZIL crash replay) and stock FreeBSD 16 (`zpool import -f`, `zpool scrub -w`, `zdb -c -b`) report 0 errors and preserve all committed TXG + `fsync`'d ZIL data.
   - **Forced Mirror Leaf Unbind Under Active Load:** Hot-unplugs one mirror leg mid-write via GEOM orphan, verifies surviving leg continues RW TXGs cleanly with `ledger_rem == 0` and passes stock FreeBSD 16 `zpool scrub`.

---

## 5. Non-Goals (Deferred to Z3–Z4)

- Layer 6 `/dev/zfs` XDR `nvlist` ioctl cdev for unmodified stock `zpool`/`zfs`/`bectl`, `kstat.zfs.*` ARC sysctls, native `zfs.ko` module, and `loader.efi` root-on-ZFS boot (Track Z3).
- `zfs send`/`recv` and `com.datto:encryption` (Track Z4).
- RAID-Z, dRAID, dedup, L2ARC, SLOG, ZVOLs (permanently out of scope for ZFS-Lite).
