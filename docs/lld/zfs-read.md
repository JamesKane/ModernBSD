# LLD: `zfs-read` (Track Z1 — Read-Only ZFS-Lite Import)

*Accepted on 2026-12-31.* Track Z1 (Charter D6 settled on [ZFS-Lite](../roadmap/ZFS-Lite.md), following Z0 contract measurement in [`docs/contract/zfs-desktop.tsv`](../contract/zfs-desktop.tsv)). High-level designs: [11 Files and storage](../design/11-storage.md), [06 Memory](../design/06-memory.md), [07 Lifetimes](../design/07-lifetimes.md).

**Purpose.** Implement clean-room, BSD-2-Clause, ISO C23 read-only SPA v5000 ZFS import and POSIX VFS mounting (`lib/nvlist`, `lib/zfs`, `services/fs/zfs`) with **zero raw-boundary lines**, zero Solaris Porting Layer (SPL), zero CDDL code, unified L3 page cache (`mb_vm_object_t`), GEOM lease-gated leaf vdevs (single disk, simple stripe, 2/3-way mirror with checksum self-healing fallback), virtual `.zfs/snapshot/<name>/` directories, and `MB_BIO_DELETE` / `MB_BLK_DISCARD` plumbing prepared for Z2 TRIM.

## Clean-Room Split Architecture

1. **`lib/nvlist` (`lib/include/lib/nvlist.h`, `lib/src/nvlist.c` — Layer 2, pure C23, zero raw, zero heap):**
   - Zero-allocation, bounds-checked cursor-based XDR `nvlist` decoder and bounded buffer encoder over `mb_span_t` / `mb_mut_span_t`.
   - Validates the 4-byte `nvs_header_t` (`NV_ENCODE_XDR = 1`), `nvl_version = 0`, `nvl_nvflag`, and every `nvpair`'s `encoded_size` / `decoded_size` with strict overflow and recursion-depth guards (`MB_NVL_MAX_DEPTH = 16`).
   - Supports lookup and iteration over all ZFS XDR types (`BOOLEAN`, `BOOLEAN_VALUE`, `INT8/16/32/64`, `UINT8/16/32/64`, `STRING`, `BYTE_ARRAY`, `UINT64_ARRAY`, `STRING_ARRAY`, `NVLIST`, `NVLIST_ARRAY`) plus encoding for Z3 `/dev/zfs` responses and host test fixtures.
2. **`lib/zfs` (`lib/include/lib/zfs.h`, `lib/src/zfs.c`, `lib/src/zfs_zstd.c` — Layer 2, pure C23, zero raw, zero float, zero heap):**
   - **On-disk parsers (explicit LE/BE byte readers — zero unaligned pointer casts):**
     - Vdev labels (`L0`–`L3`, `256 KiB` each): `vl_vdev_phys` (`112 KiB` XDR `nvlist` + 40-byte `zio_eck_t`), uberblock ring (`128 KiB`, `max(1024, 1<<ashift)` up to `8 KiB` slots), uberblock selection (`ub_txg`, `ub_timestamp`, `ub_magic == 0x00bab10c`).
     - `blkptr_t` (`128 B`): normal & embedded (`BP_IS_EMBEDDED`, 112-byte packed payload across non-prop/non-birth words), hole detection (`hole_birth`-aware), up to 3 DVAs, gang block headers (both `512 B` legacy and `1<<ashift` dynamic).
     - `objset_phys_t`, `dnode_phys_t` (including `large_dnode` `dn_extra_slots`, bonus buffer, and `DNODE_FLAG_SPILL_BLKPTR`).
     - ZAP: MicroZAP (`ZBT_MICRO`) and FatZAP (`ZBT_HEADER`/`ZBT_LEAF`, embedded & external pointer tables, CRC-64 ZAP hash with polynomial `0xC96C5795D7870F42ULL`, arbitrary-length chunked names and values, full directory enumeration).
     - System Attributes (`DMU_OT_SA`, `SA_MAGIC = 0x2F505A`): per-dataset `SA_REGISTRY` + `SA_LAYOUTS` decoding across bonus and spill blocks (`ZPL_MODE`, `ZPL_SIZE`, `ZPL_UID`, `ZPL_GID`, `ZPL_LINKS`, `ZPL_ATIME/MTIME/CTIME`, `ZPL_RDEV`, `ZPL_FLAGS`, `ZPL_SYMLINK`), plus legacy `znode_phys_t` fallback.
     - DSL & Feature Flags: `DMU_POOL_DIRECTORY_OBJECT`, `DMU_POOL_ROOT_DATASET`, `DMU_POOL_PROPS` (`bootfs`), `DMU_POOL_CONFIG`, `DMU_POOL_CHECKSUM_SALT`, `DMU_POOL_FEATURES_FOR_READ`, `dsl_dir_phys_t`, `dsl_dataset_phys_t`, dataset path & `@snapshot` resolution, snapshot listing (`ds_snapnames_zapobj`), and strict `features_for_read` enforcement (rejecting unknown non-RO-compatible active features with `MB_ENOTSUP`).
   - **Checksums (pure C23):**
     - `ZIO_CHECKSUM_OFF`, `ZIO_CHECKSUM_LABEL` & `ZIO_CHECKSUM_GANG_HEADER` (embedded `zio_eck_t` SHA-256 with offset verifier `{off, 0, 0, 0}`), `ZIO_CHECKSUM_FLETCHER_2`, `ZIO_CHECKSUM_FLETCHER_4` (both native LE and byte-swapped), `ZIO_CHECKSUM_SHA256`, `ZIO_CHECKSUM_SHA512`, and `ZIO_CHECKSUM_BLAKE3` (salted/keyed via `spa_cksum_salt` when present).
   - **Decompression (pure C23, bounded output checks):**
     - `ZIO_COMPRESS_OFF`, `ZIO_COMPRESS_LZ4` (4-byte BE prefix + LZ4 block), `ZIO_COMPRESS_ZSTD` (8-byte BE ZFS header + RFC 8878 Zstandard frame decoder supporting Raw, RLE, and Compressed blocks with Huffman + FSE + repeat-offset sequence execution), `ZIO_COMPRESS_LZJB`, `ZIO_COMPRESS_ZLE`, `ZIO_COMPRESS_EMPTY`.
3. **`services/fs/zfs` (`services/fs/zfs.c` — Layer 5, zero raw):**
   - **Tagged state machines (`-Wswitch-enum`):**
     - `enum mb_zfs_pool_state : uint8_t`: `MB_ZFS_POOL_UNIMPORTED`, `IMPORTING`, `ONLINE`, `DEGRADED`, `EXPORTING`, `FAULTED`.
     - `enum mb_zfs_vdev_state : uint8_t`: `MB_ZFS_VDEV_CLOSED`, `HEALTHY`, `DEGRADED`, `FAULTED`, `REMOVED`.
   - **Vdev topology & mirror failover:**
     - Scans active GEOM providers (`mb_geom_list_providers`) to discover all leaf disks matching a pool name/GUID (single disk, multi-vdev stripe up to 8 top-level vdevs, or 2–3 way mirror).
     - Every leaf vdev I/O goes through `mb_geom_io(pp, MB_BIO_READ, ...)` (protected by `pp->gate` so hot-unplug cleanly returns `MB_ENXIO`).
     - Mirror read tries each `HEALTHY` child in order and verifies the block's end-to-end checksum (`mb_zfs_cksum_verify`); if one mirror leg fails I/O or returns corrupt bytes (checksum mismatch), ZFS-Lite seamlessly fails over to the surviving leg, increments `cksum_errors`, and transitions the pool state to `DEGRADED` if a leg is removed/faulted!
   - **Unified L3 Page Cache (`mb_vm_object_t`):**
     - Every regular file vnode owns an `mb_vm_object_t` backed by `zfs_pager_ops` (`page_in` reads the enclosing ZFS record, verifies checksum, decompresses, and fills the page). `read(2)` and `mmap(2)` share the exact same physical pages with zero double-caching.
   - **VFS & `.zfs/snapshot` virtual directory:**
     - Implements `mb_vops_t` (`lookup`, `read`, `readlink`, `getattr`, `readdir`, `get_vmobj`, `reclaim`; all mutating ops return `MB_EROFS` in Z1).
     - At any mounted dataset root, looking up `.zfs` synthesizes a read-only virtual directory containing `snapshot/`, whose children enumerate `ds_snapnames_zapobj` and resolve each snapshot's own `dsl_dataset_phys_t` → `objset_phys_t` tree seamlessly!
   - **Mount & sysctl plumbing:**
     - `mb_zfs_mount_ro(from, covered, mountpoint, &mnt)` wired into `nmount(2)` (`contract/syscall/src/sys_vfs.c`) for `mount -t zfs [-o ro] <pool[/dataset][@snap]|/dev/vdev> <dir>`.
     - Exposes `vfs.zfs.lite.mode=1`, `vfs.zfs.version.spa=5000`, `vfs.zfs.version.zpl=5`, and `vfs.zfs.ro.pools` / `vfs.zfs.ro.cksum_errors` via dynamic lease-backed sysctls (`core/sysctl.h`).
4. **TRIM / UNMAP Plumbing Prep (for Z2):**
   - Add `MB_BIO_DELETE` to `enum mb_bio_cmd` (`services/geom.h`) and `MB_BLK_DISCARD` to `enum mb_blk_op` (`drivers/block.h`).
   - Wire `MB_BLK_DISCARD` in `drivers/src/virtio_blk.c` (`VIRTIO_BLK_T_DISCARD = 11` when `VIRTIO_BLK_F_DISCARD` negotiated, else `MB_ENOTSUP`), `drivers/src/nvme.c` (Dataset Management Deallocate opcode `0x09`), and return `MB_ENOTSUP` cleanly in `ahci.c` / `sdhci.c` / `xhci.c` / `geom.c` (`MB_EROFS` if read-only/protected).

## Ownership, Concurrency & Lock-Rank Order

- `MB_RANK_VFS (14)` protects ZFS mount vnode cache (`zfsm->vcache_lock`) and pool registry (`g_zfs_lock`), strictly `< MB_RANK_OBJECT (30) < MB_RANK_ZONE (40) < MB_RANK_FRAMES (50)`.
- Sleepable I/O (`mb_geom_io`) never holds any spinlock.
- GEOM provider orphan races are guarded by `pp->gate` (`mb_gate_enter` / `mb_gate_leave` inside `mb_geom_io`); mirror failover loops re-check leg status without holding `g_zfs_lock`.

## Verification Gates (All 3 ISAs: `amd64`, `arm64`, `riscv64`)

1. **Zero raw-boundary lines:** `./mb check` verifies 0 raw escapes across `lib/src/nvlist.c`, `lib/src/zfs.c`, `lib/src/zfs_zstd.c`, and `services/fs/zfs.c`.
2. **Host unit tests (`tests/test_lib.c`):** XDR `nvlist` encode/decode round-trip & malformed truncation rejection; `fletcher2`/`fletcher4`/`sha256`/`sha512`/`blake3` (salted & unsalted) test vectors; `lz4`/`zstd` (raw, RLE, compressed multi-sequence Huffman+FSE)/`lzjb`/`zle` decompression vectors; label + uberblock + embedded BP + MicroZAP + FatZAP + SA + DSL + `features_for_read` rejection tests.
3. **Host `libFuzzer` + ASan/UBSan (`tests/fuzz_z1.c`):** 100,000+ iterations pounding corrupt XDR `nvlist`, vdev labels, uberblocks, `blkptr_t`, MicroZAP/FatZAP, SA bundles, LZ4, and ZSTD streams with 0 crashes, 0 UB, 0 leaks.
4. **Concurrency Model (`tests/test_models.c`, Model 59):** Stateless `check/` model of Z1 mirror failover + concurrent GEOM leg orphan/detach during RO block read (verifying checksum failover, lease drain, and planted-bug detection).
5. **Stock FreeBSD 16 Parity (`./mb zfstest` on `amd64`, `arm64`, `riscv64`):**
   - Stock FreeBSD 16 QEMU creates two real ZFS pools on raw virtio-blk disks:
     1. Single-disk pool (`ashift=12`, `lz4`, `zstd`, `fletcher4`, `sha256`, `blake3`, nested datasets, large >256 KiB files, tiny embedded files, symlinks, hardlinks, >200-entry FatZAP directory, snapshots, and a clone).
     2. 2-way mirror pool (`ashift=12`, `lz4`), followed by deliberate on-disk corruption of one mirror leg's data blocks to prove checksum-verified failover!
   - ModernBSD boots on `amd64`, `arm64`, and `riscv64`, mounts the stock pools read-only via `mount -t zfs -o ro`, verifies **100% byte-for-byte / SHA-256 parity** across every dataset, compression/checksum combination, FatZAP directory, symlink, `.zfs/snapshot/<snap>/` tree, clone, and corrupted-leg mirror self-heal!

## Non-Goals (Deferred to Z2–Z4)

- Pool/dataset mutation, space maps, CoW TXG sync, and ZIL (Track Z2).
- `/dev/zfs` L6 ioctl projection, `zfs.ko` loadable module, `kstat.zfs.*` ARC stats, and root-on-ZFS boot (Track Z3).
- `zfs send`/`recv` and native encryption (Track Z4).
- RAID-Z, dRAID, dedup, L2ARC, SLOG, ZVOLs (permanently out of scope for ZFS-Lite).
