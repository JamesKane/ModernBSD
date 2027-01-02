# ZFS-Lite

*Adopted 2026-12-31 (Charter D6 settled) — Native ISO C23, BSD-2-Clause, Zero-SPL Desktop ZFS Architecture (Track Z)*

---

## 1. Executive Summary

This document defines **ZFS-Lite**, the adopted clean-room, BSD-2-Clause, ISO C23 ZFS implementation designed natively for **ModernBSD** (settling the second half of [Charter Decision D6](../charter.md#decisions) on 2026-12-31). Instead of porting OpenZFS through a Solaris Porting Layer (SPL) or a foreign `ckpi` CDDL module, ZFS-Lite is built directly on ModernBSD's existing kernel primitives—its unified L3 page cache (`mb_vm_object_t`), slab zones (`mb_zone_t`), priority-inheriting sleep locks (`mb_sleeplock_t`), device leases (`mb_lease_t` / `mb_gate_t`), GEOM storage graph (`mb_geom_provider_t`), and native C23 loadable modules (`MB_MODULE_DEFINE`).

ZFS-Lite deliberately targets **desktop and workstation storage** (1–4 magnetic HDDs or NVMe/SATA SSDs, single disks, simple stripes, and mirrors) while discarding enterprise storage-array subsystems (RAID-Z/dRAID, deduplication, L2ARC, SLOG, special vdev classes, in-kernel Lua channel programs). At the same time, it preserves the **on-disk SPA v5000 format** (for bidirectional interoperability and unmodified `loader.efi` boot) and **familiar FreeBSD user interfaces** (`zpool`, `zfs`, `bectl`, `mount -t zfs`, `.zfs/snapshot`, and `sysctl` telemetry) by isolating FreeBSD's `/dev/zfs` XDR `nvlist` wire protocol strictly in Layer 6 (`contract/`).

### Alignment with Stated Goals

| Goal | How ZFS-Lite Achieves It |
|---|---|
| **1. Native kernel concepts only; no Solaris adapters** | Zero SPL, zero `ckpi`, zero `kmutex_t`/`taskq_t`/`kmem_cache_t`/`uio_t` shims, zero duplicate ARC for file data. Built directly on ModernBSD L0–L6 abstractions with **0 raw-boundary lines** (`raw-boundary.tsv`) and full Clang `-Wthread-safety` / `-Wswitch-enum` / `-Wnullability-completeness` enforcement. |
| **2. Scale to desktops with magnetic or SSD drives** | Focused on 1–4 local disks (single, stripe, 2–3 way mirror), end-to-end checksums, CoW crash consistency, snapshots/clones/boot environments, LZ4/ZSTD compression, `ashift=12` alignment, SSD TRIM (`MB_BIO_DELETE`), HDD elevator coalescing, and bounded dirty-data throttling so desktop interactivity never stalls. |
| **3. Retain interfaces for familiar users** | Preserves POSIX VFS + `.zfs/snapshot`, `loader.efi` root-on-ZFS boot, native `zfs.ko` (`kldload zfs`), `kstat.zfs.*` / `vfs.zfs.*` sysctls (including `kstat.zfs.misc.arcstats.size` read by stock `top(1)`), and a clean-room L6 `/dev/zfs` ioctl projection so unmodified FreeBSD `zpool`, `zfs`, and `bectl` work naturally for all desktop workflows. |

---

## 2. Goal 1: Pure Native Kernel Architecture (Zero Solaris Adapters)

OpenZFS carries a massive Solaris Porting Layer (`spl`) and parallel subsystems (`ARC`, `ZIO` multi-stage `taskq` pipelines, `abd`, `kstat`, `vnode` shims) built to abstract differences between illumos, Linux, and FreeBSD. In ModernBSD, those adapters directly violate Charter Principles #1 (*State is a type*), #5 (*Every ending is designed*), #7 (*Zero raw-boundary ceiling in L4/L5*), and #10 (*One mechanism per job*).

### 2.1 Subsystem Replacement Map

| OpenZFS / Solaris Concept | ZFS-Lite Native ModernBSD Equivalent | Benefit |
|---|---|---|
| `spl` (`kmutex_t`, `krwlock_t`, `kcondvar_t`) | `mb_sleeplock_t`, `mb_sharedlock_t`, `mb_spinlock_t`, `mb_wait_list_t` (`core/exec.h`, `mb/sync.h`) | Compile-time `-Wthread-safety`, priority inheritance, runtime WITNESS lock-rank enforcement. |
| `spl` `taskq_t` hierarchy (15+ pools) | Small fixed pool of `mb_thread_t` workers (`mb_thread_spawn`) + explicit tagged-state work rings | Predictable desktop thread count, priority-aware scheduling, model-checkable in `check/`. |
| `spl` `kmem_cache_t` / `vmem` / `abd` | `mb_zone_t` (`mb_zone_create`, `mb_zone_alloc_wait`) + `mb_frame_alloc` (`core/mem.h`) | Unified `vmstat -z` accounting, compile-time `mb_sleepable_t` checks, deterministic fault injection (`mb_alloc_fail_set`). |
| Parallel **ARC** for file data | **L3 Unified Page Cache** (`mb_vm_object_t` + `mb_pager_ops_t`) for file data + small **ZBC** (ZFS Metadata Block Cache) registered with `mb_shrinker_register` (`core/page_cache.h`) | **Zero double-caching** of file pages, native `read`/`write`/`mmap`/`sendfile` coherency, unified L3 page-daemon memory pressure handling. |
| Async **ZIO pipeline** (multi-stage callbacks) | Flat explicit C23 tagged-state I/O requests over `mb_geom_io` (`services/geom.h`) | ~10× simpler control flow, bounded stack frames (`-Wframe-larger-than=2048`), direct error propagation. |
| `vdev_geom` / ad-hoc detach handling | `mb_geom_provider_t` + `mb_lease_t` / `mb_gate_t` (`core/lease.h`, `services/geom.h`) | Hot-unplugging a USB/NVMe disk runs ModernBSD's 10-step lease ending automatically, cleanly degrading mirrors or failing I/O with `MB_ENXIO` without UAF. |
| Solaris `vnode_t` / `zpl` shim | Direct `mb_fs_ops_t` + `mb_vops_t` (`services/vfs.h`) + lock-free epoch `mb_nc_*` name cache | Zero VFS impedance mismatch; native Capsicum rights and vnode state machine. |
| `kld` / `ckpi` foreign CDDL module | Native C23 ELF64 `.ko` via `MB_MODULE_DEFINE("zfs", ..., MB_MOD_FS, ...)` (`core/kld.h`) | Checked ABI hash, W^X segment protection, lease-based clean `kldunload zfs`. |
| In-kernel `nvlist_t` everywhere | Pure L6 boundary serialization (`lib/nvlist`) parsed once at `/dev/zfs` entry into typed C23 structs | L5 core never parses untrusted wire bytes or carries XDR structures (Architecture Rule #5). |

### 2.2 Solving the ARC vs. Page Cache Split Cleanly

The hardest structural mismatch between OpenZFS and any modern OS kernel is **ARC vs. VM page cache**. ZFS-Lite resolves it with a clean two-tier native design:

1. **Uncompressed File Data → L3 Unified Page Cache (`mb_vm_object_t`):**
   - Every open ZFS regular file (`mb_vnode_t`) owns a standard `mb_vm_object_t` backed by `zfs_pager_ops`.
   - **`page_in` (record-aware prefetch):** When L3 faults or reads a 4 KiB page inside a ZFS data block (e.g., 128 KiB compressed record), `zfs_pager_ops.page_in` reads the compressed block from the vdev into a short-lived staging buffer, verifies its end-to-end checksum (`fletcher4`/`sha256`/`blake3`), decompresses (`lz4`/`zstd`), populates the requested page (and opportunistically populates adjacent clean pages in the same record into the `mb_vm_object_t`), and immediately releases the staging buffer.
   - **`page_out` (TXG-coupled writeback):** Dirty pages in `mb_vm_object_t` are gathered at record granularity during Transaction Group (TXG) sync, compressed, checksummed, allocated via CoW, and written atomically to disk.
   - **Result:** `read(2)`, `write(2)`, `mmap(2)`, and `sendfile(2)` share one physical page with zero copies and zero stale-mapping bugs.

2. **Metadata & Tree Blocks → ZFS Block Cache (ZBC):**
   - MOS, `objset_phys_t`, `dnode_phys_t` arrays, indirect block pointers, ZAP leaves, and active space maps live in a compact, fixed-cap hash/LRU cache (`ZBC`) allocated from `mb_zone_t` / `mb_frame_alloc`.
   - ZBC registers a single `mb_shrinker_t` callback via `mb_shrinker_register()` (`core/include/core/page_cache.h`), allowing L3's page daemon to reclaim clean metadata blocks directly under memory pressure—matching [06 Memory](../design/06-memory.md).
   - For desktop systems (4–64 GiB RAM), ZBC is bounded by default (e.g., max 15–20% of RAM, shrinking cooperatively on demand), avoiding the classic desktop ZFS pain point where ARC starves desktop applications, compositors, or compilers.

### 2.3 Clean-Room Module Layout (Matching ModernBSD's Layer Cake)

Following the exact `lib/ufs` + `services/fs/ufs` split established in ModernBSD ([`docs/lld/ufs.md`](../lld/ufs.md)), ZFS-Lite splits cleanly across layers with **zero raw-boundary lines** in every module:

```text
L6  contract/zfs/          /dev/zfs cdev (mb_cdev_ops_t), XDR nvlist decode/encode,
                           Capsicum/cred authorization, kstat.zfs.* & vfs.zfs.* sysctls
──────────────────────────────────────────────────────────────────────────────────────────
L5  services/fs/zfs/       Pool/SPA lifecycle, TXG sync thread, ZBC + L3 shrinker,
                           ZPL (mb_fs_ops_t, mb_vops_t, zfs_pager_ops), .zfs virtual dir,
                           desktop I/O dispatcher, mirror self-healing & scrub worker,
                           optional native .ko wrapper (MB_MODULE_DEFINE)
──────────────────────────────────────────────────────────────────────────────────────────
LIB lib/nvlist/            Pure C23 bounds-checked XDR nvlist parser/encoder (host-fuzzed)
    lib/zfs/               Pure C23 on-disk format & algorithms (host-fuzzed, zero ISA deps):
                           labels/uberblocks, blkptr, checksums (fletcher4/sha256/blake3),
                           compress (lz4/zstd), DMU/dnode/indirect trees, ZAP (micro+fat),
                           SA layouts, DSL/snapshots/clones, spacemaps & extent range tree,
                           send/recv stream framing
```

**Why this split matters for verification:** Everything that touches untrusted disk bytes or untrusted userland `nvlist` buffers lives in `lib/zfs/` and `lib/nvlist/` as pure freestanding C23 over `mb_span_t` / `mb_mut_span_t`, compiled on the host with `-fsanitize=address,undefined` and pounded by `libFuzzer` before ever touching a live kernel or disk.

---

## 3. Goal 2: Desktop Scale (Magnetic HDD & SSD Focus)

Desktops and workstations have fundamentally different storage characteristics from 100-drive datacenter SANs:
- **Drive counts:** 1 to 4 drives (typically 1 NVMe SSD, or 1 SSD + 1–2 mirrored HDDs/SSDs, plus occasional USB external drives).
- **RAM:** 8 GiB to 64 GiB shared with browsers, IDEs, compilers, GPUs, and audio/media pipelines.
- **Workload:** Interactive desktop latency matters more than multi-GB/s 64-disk sequential throughput; power-cuts, laptop lid-closes, and USB hot-unplugs are routine; boot environments (`bectl`) and transparent compression are the highest-value features.

### 3.1 Feature Scope Matrix

| Area | Included in ZFS-Lite | Explicitly Omitted (Returns `MB_ENOTSUP`) |
|---|---|---|
| **VDEV Topologies** | Single disk/partition (`mb_geom_provider_t`), simple stripe (up to 8 top-level vdevs), 2-way & 3-way mirrors, `md(4)` / file-backed vdevs for testing | RAID-Z1/Z2/Z3, dRAID, hot spares, dedicated SLOG, L2ARC, special/metadata/dedup vdev classes, multipath, online vdev removal (`vdev_indirect` RW) |
| **Data Integrity** | End-to-end checksums (`fletcher4` default, `sha256`, `blake3`), CoW atomic TXGs, mirror self-healing reads, online `zpool scrub` | Hardware RAID offloads, gang-block defragmentation optimizations |
| **Compression** | `lz4` (default), `zstd` (levels 1–9), `off` | `gzip`, `zle`, `lzjb` (read-only decode for `lzjb`/`zle` is trivial if needed for legacy pools; never written) |
| **Datasets & Snapshots** | Nested filesystems, properties (`mountpoint`, `canmount`, `readonly`, `atime`, `compression`, `recordsize`, `quota`, `reservation`, `copies=1..2`), snapshots, clones, `rollback`, `promote`, `rename`, Boot Environments (`bootfs` + `bectl`) | ZVOLs (deferred post-Z3), in-kernel Lua channel programs, `sharenfs`/`sharesmb`, delegated `zfs allow` (Phase 4+) |
| **Deduplication** | *None* | DDT (dedup tables) — rejected on import if active |
| **Encryption** | Staged post-Z3 (integrates cleanly with ModernBSD Track C4 `crypto`: `com.datto:encryption` AES-256-GCM) | Raw-send of encrypted datasets until C4 lands |
| **Backup / Replication** | Full & incremental `zfs send` / `zfs recv` (Phase Z4) | Resumable/redacted/bookmark-v2 enterprise send streams initially |
| **Intent Log (`fsync`)** | Phase Z2a: Fast TXG sync on `fsync`/`O_SYNC` (simple, fast on NVMe); Phase Z2b: minimal **in-pool ZIL** for low-latency `fsync` on spinning HDDs (no separate SLOG vdev required) | Separate SLOG vdevs, complex ZIL batching chains for 100-client NFS servers |

### 3.2 SSD & Magnetic HDD Tailoring

1. **Physical Sector Alignment (`ashift`):**
   - Query `mb_geom_provider_t.sector_size` and default new desktop pools to `ashift=12` (4 KiB blocks), preventing read-modify-write amplification on Advanced Format HDDs and NAND SSDs.
2. **SSD TRIM / UNMAP (`MB_BIO_DELETE`):**
   - Add one clean operation `MB_BIO_DELETE` to `enum mb_bio_cmd` (`services/geom.h`) and `MB_BLK_DISCARD` to `enum mb_blk_op` (`drivers/block.h`), wired to NVMe Dataset Management (Deallocate) and `virtio-blk` Discard (returning `MB_ENOTSUP` harmlessly on HDDs without discard support).
   - Support both manual `zpool trim` and gentle, bounded background auto-trim when metaslab segments are freed across TXGs.
3. **HDD & SSD-Aware Simple I/O Scheduler:**
   - **NVMe / SSD leaf vdevs:** Direct low-latency dispatch with modest queue depth cap so background scrubs never starve interactive reads.
   - **Magnetic HDD leaf vdevs:** Per-vdev sorted LBA elevator queue coalescing adjacent CoW writes during TXG sync into large sequential sweeps, dramatically reducing seek latency on spinning disks.
4. **Desktop-Friendly Dirty Data Throttling & Thermal Cooperation:**
   - Cap dirty data in flight (e.g., `min(10% RAM, 512 MiB)`, tunable via `vfs.zfs.dirty_data_max`) with smooth backpressure (`mb_wait_list_t`) so heavy copies never trigger multi-second desktop freezes.
   - Background `zpool scrub` runs at `MB_PRIO_LOW` and respects ModernBSD's L3 thermal throttling signals so a laptop/desktop under thermal load prioritizes foreground interactive/GPU/audio work.

### 3.3 On-Disk Compatibility & Feature Flag Profile

ZFS-Lite does **not** invent an incompatible proprietary disk format. It uses **standard OpenZFS SPA version 5000** with a strictly bounded **Desktop Feature Set** that is a subset of FreeBSD `loader.efi`'s `features_for_read` (`stand/libsa/zfs/zfsimpl.c`):

- **Supported Active Features (Read/Write):**
  - `org.illumos:async_destroy`
  - `org.illumos:empty_bpobj`
  - `org.illumos:lz4_compress`
  - `org.freebsd:zstd_compress`
  - `org.openzfs:blake3`
  - `com.delphix:enabled_txg`
  - `com.delphix:hole_birth`
  - `com.delphix:extensible_dataset`
  - `com.delphix:embedded_data`
  - `com.delphix:spacemap_histogram` (or classic v1 space maps)
  - `org.open-zfs:large_blocks` (read support required; write optional up to 1 MiB)
  - `com.klarasystems:vdev_zaps_v2` (read/write for FreeBSD 16 parity)
- **Interoperability Guarantee:**
  - Every pool created by ZFS-Lite imports, mounts, scrubs with 0 errors, and boots under **stock FreeBSD 16 OpenZFS** and **unmodified `loader.efi`**.
  - Pools created by stock FreeBSD with unsupported active write features (e.g., `raidz_expansion`, `fast_dedup`, `head_errlog` if not yet implemented) are either imported **read-only** (if every active non-read-only-compatible feature is in ZFS-Lite's read table) or cleanly rejected with `MB_ENOTSUP` and an explicit log naming the unsupported feature—never partially mounted or corrupted.

---

## 4. Goal 3: Retaining Familiar User Interfaces

Users coming from FreeBSD expect their existing muscle memory, scripts, `rc.d` services, and tools (`zpool`, `zfs`, `bectl`, `top`, `mount`, `loader.efi`) to work seamlessly.

### 4.1 Complete User-Visible Surface

1. **CLI Administration (`zpool`, `zfs`, `bectl`):**
   - `zpool create`, `destroy`, `import`, `export`, `status`, `list`, `iostat`, `scrub`, `trim`, `get`, `set`, `attach`, `detach`, `online`, `offline`, `history`.
   - `zfs create`, `destroy`, `list`, `get`, `set`, `inherit`, `mount`, `umount`, `snapshot`, `rollback`, `clone`, `promote`, `rename`, `send`, `recv`.
   - `bectl list`, `create`, `activate`, `mount`, `umount`, `destroy` (critical for safe atomic ModernBSD kernel/userland upgrades!).
2. **POSIX Filesystem & `.zfs` Virtual Directory:**
   - Standard `mount -t zfs <dataset> <dir>`, `umount`, `df`/`statfs`, `chflags`, extended attributes (SA-backed), `mmap`, `kqueue`, `flock`, `sendfile`, `copy_file_range`.
   - Read-only virtual `<mountpoint>/.zfs/snapshot/<name>/` directory tree synthesized dynamically in ZPL without requiring explicit manual mounts for every snapshot.
3. **Boot & Module Contract:**
   - Unmodified FreeBSD `loader.efi` reads the GPT `freebsd-zfs` partition (`MB_PKIND_FREEBSD_ZFS`, already recognized by `lib/geom`), loads `/boot/kernel/kernel` + `/boot/kernel/zfs.ko`, and passes `vfs.root.mountfrom="zfs:zroot/ROOT/default"` via `kenv`.
   - `kldload zfs` / `kldstat` / `kldunload zfs` work through ModernBSD's native Track K1 module linker (`core/kld`).
4. **`sysctl` & Telemetry Projections (L6):**
   - `kstat.zfs.misc.arcstats.size` (and core hit/miss/c_max stats) projected from ZBC + ZFS vnode page-cache residency—directly resolving the measured gap in `docs/contract/*/sysctl-missing.txt` where stock `top(1)` queries `arcstats.size`.
   - `vfs.zfs.version.spa` (`5000`), `vfs.zfs.version.zpl` (`5`), `vfs.zfs.txg.timeout`, `vfs.zfs.dirty_data_max`, `vfs.zfs.trim.enabled`, and `vfs.zfs.lite.mode` (`1`, explicitly identifying ZFS-Lite for transparency).

### 4.2 Control-Plane Architecture: Isolating `/dev/zfs` at Layer 6

To uphold both **Goal 1** (no Solaris adapters in kernel core) and **Goal 3** (unmodified FreeBSD `zfs`/`zpool`/`bectl` work out of the box), the control plane is strictly split at the L5/L6 boundary:

```text
  Unmodified FreeBSD userland: /sbin/zpool, /sbin/zfs, /sbin/bectl (libzfs)
                                    │
                          ioctl("/dev/zfs", ZFS_IOC_*, zfs_cmd_t)
                                    ▼
 ┌─────────────────────────────────────────────────────────────────────────┐
 │ L6: contract/zfs/  (Contract Projection — zero raw-boundary lines)      │
 │  • Copies in zfs_cmd_t once (arch_copyin), validates bounds             │
 │  • Decodes XDR nvlist input via lib/nvlist (Parse at the Edge)          │
 │  • Authorizes credentials & Capsicum rights (mb_authorize)              │
 │  • Dispatches to typed native L5 functions                              │
 │  • Unsupported ZFS_IOC_* → returns MB_ENOTSUP explicitly (no stubs!)    │
 │  • Encodes typed L5 result into zero-padded struct + XDR nvlist         │
 └──────────────────────────────────┬──────────────────────────────────────┘
                                    │  Pure C23 typed structs (zero XDR!)
                                    ▼
 ┌─────────────────────────────────────────────────────────────────────────┐
 │ L5: services/fs/zfs/  (Native ZFS-Lite Engine)                          │
 │  mb_zfs_pool_create(), mb_zfs_pool_import(), mb_zfs_pool_status(),      │
 │  mb_zfs_ds_create(), mb_zfs_ds_snapshot(), mb_zfs_ds_clone(),           │
 │  mb_zfs_scrub_ctl(), mb_zfs_trim_ctl(), ...                             │
 └─────────────────────────────────────────────────────────────────────────┘
```

**Why this design is ideal:**
- **Zero Solaris contamination in L5:** `services/fs/zfs` never sees `zfs_cmd_t`, `nvlist_t`, or Solaris error conventions.
- **Unmodified stock FreeBSD tools work** for every supported desktop operation.
- **Future optionality:** If ModernBSD ever ships a 100% BSD-2-Clause userland without CDDL `libzfs`, a tiny BSD-2-Clause CLI can talk directly to a clean native ioctl or the same L5 API with zero engine changes.

---

## 5. Deep Dive: Concurrency, Crash Consistency & Static Safety

### 5.1 Tagged State Machines (C23 `-Wswitch-enum`)

Every core lifecycle is an explicit fixed-width tagged enum checked exhaustively by Clang 23:

- **Pool state (`enum mb_zfs_pool_state : uint8_t`):** `UNIMPORTED`, `IMPORTING`, `ONLINE`, `DEGRADED`, `SUSPENDED`, `EXPORTING`, `FAULTED`.
- **Leaf vdev state (`enum mb_zfs_vdev_state : uint8_t`):** `CLOSED`, `OPENING`, `HEALTHY`, `DEGRADED`, `FAULTED`, `REMOVED` (entered automatically when `mb_geom_orphan` fires on its provider).
- **TXG state (`enum mb_zfs_txg_state : uint8_t`):** `OPEN`, `QUIESCING`, `SYNCING`, `COMMITTED`.
- **ZBC block state (`enum mb_zbc_state : uint8_t`):** `EMPTY`, `LOADING`, `CLEAN`, `DIRTY`, `SYNCING`, `EVICTING`.

### 5.2 Lock-Rank Integration (WITNESS)

ZFS-Lite fits cleanly into ModernBSD's existing global lock-rank hierarchy (`foundation/include/mb/sync.h` and `core/exec/rank.c`) with **zero spinlocks held across disk I/O**:

- **Sleep locks (`mb_sleeplock_t` / `mb_sharedlock_t`, ranks 1–9):**
  1. `pool->config_lock` (rank 2) — pool/vdev topology changes, import/export.
  2. `pool->dsl_lock` (rank 3) — dataset/snapshot tree mutations, property updates.
  3. `pool->txg_lock` (rank 4) — TXG state transitions & sync serialization.
  4. `znode->meta_lock` / `dnode->lock` (rank 5) — per-file/dnode block-tree updates.
  5. `metaslab->alloc_lock` (rank 6) — extent allocation & space map append.
- **Spinlocks (`mb_spinlock_t`, strictly ordered `< MB_RANK_OBJECT (30)`):**
  - `MB_RANK_ZFS_TXG (13)` — fast open-TXG counter & dirty-byte accounting.
  - `MB_RANK_ZFS_ZBC (14)` — ZBC hash bucket / LRU list manipulation.
  - Because `13 < 14 < MB_RANK_OBJECT (30) < MB_RANK_ZONE (40) < MB_RANK_FRAMES (50)`, ZFS-Lite can cleanly acquire page cache / slab / frame locks without ever inverting lock order.

### 5.3 Power-Cut Crash Consistency Protocol

Every TXG commit executes a strict, verifiable barrier sequence identical in spirit to ModernBSD's proven UFS2 durability protocol ([`docs/lld/ufs.md`](../lld/ufs.md)):

1. **Quiesce TXG `N`:** New writers move to TXG `N+1`; wait for active writers in TXG `N` to exit (`mb_wait_list_t`).
2. **CoW Write Phase:** Allocate fresh free extents (never overwriting blocks referenced by TXG `≤ N-1` or any snapshot). Compress, checksum, and write all dirty data blocks, indirect blocks, dnodes, ZAP blocks, DSL metadata, space map logs, and the new MOS `objset_phys_t`.
3. **Data/Metadata Barrier:** Issue `mb_geom_io(pp, MB_BIO_FLUSH, ...)` to every written leaf vdev and wait for completion.
4. **Uberblock Commit:** Write the new `uberblock_t` (with `ub_txg = N`, `ub_rootbp`, and label checksum) to the next ring slot (`N % 128`) across all 4 vdev labels (`L0`–`L3`) of each leaf vdev.
5. **Commit Barrier:** Issue `mb_geom_io(pp, MB_BIO_FLUSH, ...)` to every leaf vdev.
6. **Reclaim Phase:** Only *after* Step 5 succeeds may extents freed during TXG `N` be returned to metaslab allocators for future TXGs (`≥ N+2`).

If power is cut (`SIGKILL` in QEMU or wall-plug pull) at **any byte** before Step 5 completes, the highest valid checksummed uberblock in `L0`–`L3` points exclusively to TXG `N-1`, whose entire CoW tree is untouched and 100% consistent.

---

## 6. Clean-Room & Licensing Discipline

Per ModernBSD's [Charter](../charter.md#licence-and-provenance):
- **100% BSD-2-Clause** (`SPDX-License-Identifier: BSD-2-Clause`) across `lib/nvlist`, `lib/zfs`, `services/fs/zfs`, and `contract/zfs`.
- **Zero CDDL OpenZFS kernel source code** is read, translated, or linked. `ckpi` remains unbuilt.
- **Permitted sources:**
  1. Public ZFS On-Disk Specification (Sun, 2006) and public OpenZFS feature-flag design documentation.
  2. BSD-2-Clause `freebsd-src/stand/libsa/zfs/` (`zfsimpl.c`, `zfs.c`, `nvlist.c`, `nvlist.h`, `libzfs.h`, `xxhash.c`) for verified read-only format layouts, `features_for_read`, and XDR `nvlist` framing.
  3. Permissive BSD / public-domain algorithm implementations (LZ4 BSD-2-Clause, ZSTD BSD-3-Clause, SHA-256 & BLAKE3 permissive).
  4. Black-box oracle observation (`./mb oracle`, `./mb measure`, `zdb`, `ktrace`) against stock FreeBSD 16 in QEMU to verify exact `/dev/zfs` wire schemas and disk round-trip parity.

---

## 7. Phased Roadmap & Verification Gates (Track Z0–Z4)

Aligned directly with ModernBSD's [Roadmap](../roadmap.md#track-z-zfs) and [Verification](../design/14-verification.md):

| Phase | Deliverables & LLD | Hard Exit Gate (All 3 ISAs: `amd64`, `arm64`, `riscv64`) |
|---|---|---|
| **Z0: Contract Measurement — Done (2026-12-31)** | Measured stock FreeBSD 16 (`4ae5cb639ea4`) desktop ZFS sessions via `./mb measure --zfs` (`zpool`, `zfs`, `bectl`, `top`). Committed exact counted ioctl/sysctl/feature contract to [`docs/contract/zfs-desktop.tsv`](../contract/zfs-desktop.tsv). Settled Charter D6 and §9 scoping. | **Passed (2026-12-31):** 26 `ZFS_IOC_*`, 16 sysctls (incl. 11 `arcstats.*`), and active feature flags recorded from live DTrace (3,555 lines). |
| **Z1: Read-Only Import — Done (2026-12-31)** ([`docs/lld/zfs-read.md`](../lld/zfs-read.md)) | `lib/nvlist`, `lib/zfs`, `lib/src/zfs_zstd.c` (labels, uberblocks, blkptr/embedded/gang, `fletcher2`/`fletcher4`/`sha256`/`sha512`/`blake3`, `lz4`/`lzjb`/`zle`/`zstd`, DMU, MicroZAP/FatZAP, SA, DSL, `.zfs/snapshot`), `services/fs/zfs.c` RO mount for single/stripe/mirror + checksum failover + unified L3 `mb_vm_object_t` pager, `MB_BIO_DELETE`/`MB_BLK_DISCARD` plumbing prep. | **Passed (2026-12-31):** 100k `fuzz_z1` + ASan/UBSan runs (0 crashes/UB/leaks); Model 59 (`check/` 59 models / 63 planted bugs); `./mb zfstest` 16/16 SHA-256 stock FreeBSD 16 parity + corrupted-leg mirror self-heal across `amd64`, `arm64`, `riscv64`; 0 raw-boundary lines ([`docs/bringup/track-z1-zfs-read.md`](../bringup/track-z1-zfs-read.md)). |
| **Z2: Read-Write & Durability — Done (2026-12-31)** ([`docs/lld/zfs-write.md`](../lld/zfs-write.md)) | `lib/src/zfs_write.c` (range tree, space maps v1/v2, LZ4 compress, ZAP mutators, SA pack, ZILOG2 chain), `VIRTIO_BLK_T_DISCARD`, `services/fs/{zfs_priv.h,zfs_txg.c,zfs.c}` (CoW TXG engine + pre/post `MB_BIO_FLUSH` barriers, ZBC + L3 `mb_shrinker_t`, full POSIX RW `mb_vops_t`, snapshots/clones, mirror self-healing & online scrub, `MB_BIO_DELETE` TRIM, Z2a/Z2b in-pool ZIL + crash replay, GEOM orphan degradation). | **Passed (2026-12-31):** 100k `fuzz_z2` + ASan/UBSan runs (0 crashes/UB/leaks); Models 60–62 (**62 `check/` models catching 66/66 planted bugs**); `./mb zfswritetest` across `amd64`, `arm64`, `riscv64`: 19/19 bidirectional stock FreeBSD 16 SHA-256 parity + `zpool scrub -w` 0 errors + `zdb -c -b` 0 leaks, 2-round QEMU `SIGKILL` power-cut with `zil_replays=1`, and forced `vtbd2` mirror leg unbind emptying lease ledger (`ledger_rem=0`) with 0 leaks ([`docs/bringup/track-z2-zfs-write.md`](../bringup/track-z2-zfs-write.md)). |
| **Z3: Control Plane & Root-on-ZFS — Done (2027-01-02)** ([`docs/lld/zfs-control.md`](../lld/zfs-control.md)) | `NV_ENCODE_NATIVE` nvlist codec, SPA v5000 `zpool create` builders, L5 typed pool/dataset control plane (`services/fs/zfs_ctl.c`), L6 `/dev/zfs` `mb_cdev_ops_t` ioctl projection & 16 measured sysctls (`contract/zfs/`), native `zfs.ko` (`modules/zfs/zfs.c`), and Root-on-ZFS boot (`image/src/main.c`). | **Passed (2027-01-02):** 100k `fuzz_z3` + ASan/UBSan runs (0 crashes/UB/leaks); Models 63–64 (**64 `check/` models catching 68/68 planted bugs**); `./mb zfsctltest` across `amd64`, `arm64`, `riscv64`: native `zfs.ko` load/EBUSY/unload (`ledger_rem=0`), unmodified stock FreeBSD 16 `zpool`/`zfs`/`top`/`sysctl` CLI, stock FreeBSD 16 oracle SHA-256 + `zpool scrub -w` 0 errors + `zdb -c -b` 0 leaks on ModernBSD-created pool, and unmodified `loader.efi` Root-on-ZFS boot (`zroot/ROOT/default`) + stock `bectl` ([`docs/bringup/track-z3-zfs-control.md`](../bringup/track-z3-zfs-control.md)). |
| **Z4: Desktop Polish** | `zfs send` / `zfs recv` (full + incremental), native `com.datto:encryption` (AES-256-GCM over ModernBSD Track C4 `crypto`), thermal-aware background scrub pacing. | Round-trip `zfs send \| zfs recv` interop between ModernBSD and stock FreeBSD 16. |

---

## 8. Key Risks & Mitigations

| Risk | Mitigation |
|---|---|
| **`/dev/zfs` ioctl surface creep** (`libzfs` uses dozens of legacy + core `ZFS_IOC_*` variants across versions) | Measure exact stock FreeBSD 16 (`4ae5cb639ea4`) calls in Z0 first; implement only the counted desktop subset; return `MB_ENOTSUP` explicitly for everything else (never silent stubs). |
| **On-disk subtle divergence failing stock `zdb` / `scrub`** (e.g., ZAP hash salt, SA spill blocks, space map accounting, `hole_birth` TXG rules) | Every Z1/Z2 test runs stock FreeBSD `zdb -c -b` and `zpool scrub` as the ground-truth oracle on every pool mutated by ZFS-Lite; fuzz `lib/zfs` continuously. |
| **Small random sync writes (`fsync` / SQLite / `pkg`) stalling spinning HDDs** | Start Z2a with clean TXG-sync `fsync` to validate CoW correctness first, then add a minimal in-pool ZIL (Z2b) before Z3 exit so `pkg` and desktop browsers stay snappy on HDDs. |
| **Memory bloat under mixed desktop + GPU/media workloads** | File data lives in L3 Unified Page Cache (single copy); ZBC is hard-capped and wired to `mb_shrinker_register` so L3 reclaims metadata immediately under pressure. |
| **Single-disk / USB hot-unplug mid-TXG** | Bind every leaf vdev to `mb_geom_provider_t.gate` and ModernBSD's `mb_lease_t`; model-check orphan-during-TXG-sync in `check/` before Z2 exit. |

---

## 9. Settled Scoping Decisions (2026-12-31)

All five scoping decisions were confirmed before starting Z0/Z1:

1. **Userland Control Plane Strategy — Settled:** Implement the counted FreeBSD 16 `/dev/zfs` XDR `nvlist` ioctl subset (26 measured ioctls in `docs/contract/zfs-desktop.tsv`) in L6 so **unmodified stock `zpool`, `zfs`, and `bectl`** work directly.
2. **Minimum Pool Feature Interop Target — Settled:** Support reading/writing the standard FreeBSD 16 desktop/boot feature subset (single/stripe/mirror) AND define a published `modernbsd-desktop` compatibility profile; pools with unsupported active write features fall back to read-only or clean `MB_ENOTSUP`.
3. **`fsync` / ZIL Phasing — Settled:** Z2a ships TXG-sync `fsync` (fast on NVMe, minimal code for initial power-cut proofs), followed immediately by a minimal **in-pool ZIL** in Z2b (for HDD desktop responsiveness, zero SLOG complexity).
4. **Repository Structure — Settled:** Develop directly inside `ModernBSD` (`lib/nvlist`, `lib/zfs`, `services/fs/zfs`, `contract/zfs`).
5. **ZVOLs & Swap — Settled:** ZVOLs are out of scope for Z1–Z3 (desktops use GPT `freebsd-swap` partitions, already supported by ModernBSD's `lib/geom`).
