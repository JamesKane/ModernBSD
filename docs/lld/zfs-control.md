# ZFS-Lite Control Plane, Native `zfs.ko`, and Root-on-ZFS Boot (Track Z3)

*Low-Level Design — Native ISO C23, BSD-2-Clause, Zero-SPL Desktop ZFS Control Plane*

---

## 1. Purpose & Scope

Track Z3 completes the user-facing and bootable ZFS-Lite stack defined in [ZFS-Lite Roadmap](../roadmap/ZFS-Lite.md) §4 & §7:

1. **L2 Codec Extensions (`lib/nvlist`, `lib/zfs`):**
   - Pure C23, bounds-checked **`NV_ENCODE_NATIVE` (LP64 little-endian)** `nvlist` parser & bounded encoder alongside existing `NV_ENCODE_XDR`, matching the empirically measured FreeBSD 16 `/dev/zfs` wire format (`encoding=0, endian=1`).
   - Pure C23 on-disk pool bootstrap builders (`mb_zfs_format_vdev_label`, initial uberblock, MOS object directory, metaslab array/space maps, root `dsl_dir`/`dsl_dataset`, ZPL master node + SA registration/layouts + root directory) so `zpool create` produces standard SPA v5000 pools passing stock FreeBSD 16 `zpool scrub -w` and `zdb -c -b` with 0 errors and 0 leaks.
2. **L5 Typed Native Control Plane (`services/fs/`):**
   - Imported pool registry (`g_zfs_pools[]`) decoupled from mount state so pools can be created, imported, inspected, configured (`bootfs`, `comment`, `autotrim`), scrubbed, trimmed, and exported even when datasets are unmounted (`mountpoint=none`).
   - Typed C23 control API (`services/include/services/zfs_ctl.h`) with **zero `zfs_cmd_t`, zero XDR, zero `NV_ENCODE_NATIVE`, and zero raw-boundary lines**.
   - Full dataset/BE lifecycle: `create`, `destroy`, `rename`, `snapshot`, `destroy_snaps`, `clone`, `promote`, `rollback`, property get/set (persisted in `dd_props_zapobj` and `pool_props` ZAP), vdev attach/detach/online/offline, and command history ring.
   - Unified `mb_zfs_arcstats_t` telemetry projecting ZBC metadata cache + ZFS vnode L3 page-cache residency.
3. **L6 `/dev/zfs` Contract Projection & Sysctls (`contract/zfs/`):**
   - Lease-gated `/dev/zfs` character device (`mb_cdev_ops_t`) implementing the measured FreeBSD 16 desktop `ZFS_IOC_*` contract (`docs/contract/zfs-desktop.tsv`) over `zfs_iocparm_t` (24 B) + `zfs_cmd_t` (4,528 B) + `NV_ENCODE_NATIVE` `nvlist`.
   - Credential checks (mutating ioctls require root; query ioctls allowed for unprivileged readers) and explicit `MB_ENOTSUP` for every unsupported ioctl (zero silent stubs).
   - All 16 measured sysctls in `docs/contract/zfs-desktop.tsv`, including all 11 `kstat.zfs.misc.arcstats.*` OIDs queried by stock `top(1)`.
4. **Native Loadable Module (`modules/zfs/` -> `zfs.ko`):**
   - Native C23 ELF64 `.ko` using `MB_MODULE_DEFINE("zfs", 1U, MB_MOD_FS, ...)`, supporting `loader.efi` preload, `kldload zfs`, `kldstat`, `EBUSY` protection while pools/mounts are active, and lease-clean `kldunload zfs` (`ledger_rem == 0`).
5. **Root-on-ZFS Boot (`image/src/main.c`):**
   - Unmodified FreeBSD `loader.efi` loads `/boot/kernel/kernel` + preloaded `/boot/kernel/zfs.ko` from a GPT `freebsd-zfs` pool and passes `vfs.root.mountfrom="zfs:<pool>/<dataset>"` (e.g. `zfs:zroot/ROOT/default`).
   - ModernBSD attaches preloaded `.ko` modules before root mount, mounts `zfs:zroot/ROOT/default` read-write as `/`, registers the pool in the L5 pool registry so `zpool`, `zfs`, and `bectl` operate immediately on the live root pool, and boots to multi-user login across `amd64`, `arm64`, and `riscv64`.

---

## 2. Clean-Room Wire ABI (Empirically Verified Against Stock FreeBSD 16)

All wire layouts below were measured via black-box DTrace observation of unmodified FreeBSD 16 (`4ae5cb639ea4`) `/sbin/zpool`, `/sbin/zfs`, and `/sbin/bectl` in QEMU (`./mb oracle`) without reading any CDDL OpenZFS source code.

### 2.1 `zfs_iocparm_t` (24 bytes, `IOC_INOUT`, group `'Z'` = `0x5a`)

```c
typedef struct {
    uint64_t zfs_ioctl_version; /* 15 on FreeBSD 16 */
    uint64_t zfs_cmd;           /* user pointer to 4528-byte zfs_cmd_wire_t */
    uint64_t zfs_cmd_size;      /* 4528 (0x11b0) on LP64 amd64/arm64/riscv64 */
} mb_zfs_iocparm_wire_t;
static_assert(sizeof(mb_zfs_iocparm_wire_t) == 24U);
```

### 2.2 `zfs_cmd_wire_t` (4,528 bytes = `0x11b0`)

| Offset | Size | Field | Usage |
|---|---:|---|---|
| `0x000` | 1024 | `zc_name[1024]` | Pool or dataset name (in/out for `0x14`/`0x15`) |
| `0x400` | 8 | `zc_nvlist_src` | User ptr to input native nvlist |
| `0x408` | 8 | `zc_nvlist_src_size` | Input native nvlist byte length (bounded ≤ 256 KiB) |
| `0x410` | 8 | `zc_nvlist_dst` | User ptr to output native nvlist buffer |
| `0x418` | 8 | `zc_nvlist_dst_size` | In: capacity; Out: exact written/needed bytes (sets `ENOMEM` if too small) |
| `0x420` | 4 | `zc_nvlist_dst_filled` | Out: `1` if `zc_nvlist_dst` populated, else `0` |
| `0x428` | 8 | `zc_history` | User buffer ptr for `0x0a` (`POOL_GET_HISTORY`) |
| `0x430` | 2048 | `zc_value[2048]` | Secondary path/name (e.g. rename target in `0x1a`) |
| `0xc30` | 256 | `zc_string[256]` | Auxiliary string |
| `0xd30` | 8 | `zc_guid` | Pool or vdev GUID (`0x02`, `0x0d`, `0x0e`, `0x0f`) |
| `0xd38` | 8 | `zc_nvlist_conf` | User ptr to input vdev config native nvlist (`0x00`, `0x02`, `0x06`, `0x0e`) |
| `0xd40` | 8 | `zc_nvlist_conf_size` | Input config nvlist byte length (bounded ≤ 256 KiB) |
| `0xd48` | 8 | `zc_cookie` | Config generation (`0x04`), iteration cursor (`0x14`/`0x15`), vdev state (`0x0d`) |
| `0xd50` | 8 | `zc_objset_type` | Objset type (`2 = DMU_OST_ZFS`) |
| `0xd58` | 8 | `zc_perm_action` | Unused (zero) |
| `0xd60` | 8 | `zc_history_len` | In: buffer cap; Out: bytes written (`0` = EOF) |
| `0xd68` | 8 | `zc_history_offset` | In/Out: byte cursor in history log |
| `0xda8` | 288 | `zc_objset_stats` | `dds_creation_txg` (`+0`), `dds_guid` (`+8`), `dds_type` (`+16`, u32), `dds_is_snapshot` (`+20`, u8), `dds_inconsistent` (`+21`, u8), `dds_origin[256]` (`+22`) |

### 2.3 `NV_ENCODE_NATIVE` (LP64 Little-Endian) Framing in `lib/nvlist`

- **Top-level header (12 bytes):** `{ enc=0, endian=1, res1=0, res2=0 }`, `nvl_version: u32 (0)`, `nvl_nvflag: u32 (1)`.
- **Pair record:** `nvp_size: u32` (8-byte aligned; `0` terminates list), `nvp_name_sz: u32` (includes NUL), `nvp_nelem: u32`, `nvp_type: u32`, NUL-terminated name padded to `align8(nvp_name_sz)`, payload.
- **Nested `NVLIST` (`type=19`):** 24-byte `nvlist_t` header inside `nvp_size`, immediately followed after `pair_off + nvp_size` by child pair records terminated by `u32(0)`.
- **Nested `NVLIST_ARRAY` (`type=20`):** `nelem * 8` pointer slots + `nelem * 24` `nvlist_t` structs inside `nvp_size`, immediately followed by `nelem` child pair sequences each terminated by `u32(0)`.

### 2.4 Counted Desktop `/dev/zfs` Dispatch Table

| Cmd (`0xc0185aXX`) | Operation | Auth | L5 Target |
|---|---|---|---|
| `0x00` | `POOL_CREATE` | root | `mb_zfs_pool_create` |
| `0x01` | `POOL_DESTROY` | root | `mb_zfs_pool_destroy` |
| `0x02` | `POOL_IMPORT` | root | `mb_zfs_pool_import` |
| `0x03` | `POOL_EXPORT` | root | `mb_zfs_pool_export` |
| `0x04` | `POOL_CONFIGS` | read | `mb_zfs_pool_list` |
| `0x05` | `POOL_STATS` | read | `mb_zfs_pool_get_info` |
| `0x06` | `POOL_TRYIMPORT` | read | `mb_zfs_pool_tryimport` |
| `0x0a` | `POOL_GET_HISTORY` | read | `mb_zfs_pool_get_history` |
| `0x0d` | `VDEV_SETSTATE` | root | `mb_zfs_pool_vdev_setstate` |
| `0x0e` | `VDEV_ATTACH` | root | `mb_zfs_pool_vdev_attach` |
| `0x0f` | `VDEV_DETACH` | root | `mb_zfs_pool_vdev_detach` |
| `0x12` | `OBJSET_STATS` | read | `mb_zfs_ds_stat` |
| `0x13` | `OBJSET_ZPLPROPS` | read | `mb_zfs_ds_zplprops` |
| `0x14` | `DATASET_LIST_NEXT` | read | `mb_zfs_ds_list_next` |
| `0x15` | `SNAPSHOT_LIST_NEXT` | read | `mb_zfs_snap_list_next` |
| `0x16` | `SET_PROP` | root | `mb_zfs_ds_set_props` |
| `0x17` | `CREATE` | root | `mb_zfs_ds_create` |
| `0x18` | `DESTROY` | root | `mb_zfs_ds_destroy` |
| `0x19` | `ROLLBACK` | root | `mb_zfs_ds_rollback` |
| `0x1a` | `RENAME` | root | `mb_zfs_ds_rename` |
| `0x22` | `PROMOTE` | root | `mb_zfs_ds_promote` |
| `0x23` | `SNAPSHOT` | root | `mb_zfs_ds_snapshot` |
| `0x26` | `POOL_SET_PROPS` | root | `mb_zfs_pool_set_props` |
| `0x27` | `POOL_GET_PROPS` | read | `mb_zfs_pool_get_info` |
| `0x3b` | `DESTROY_SNAPS` | root | `mb_zfs_ds_destroy_snaps` |
| `0x3f` | `LOG_HISTORY` | root | `mb_zfs_pool_log_history` |
| `0x42` | `CLONE` | root | `mb_zfs_ds_clone` |
| `0x44` | `GET_BOOKMARKS` | read | returns empty nvlist (no bookmarks in ZFS-Lite) |
| `0x50` | `POOL_TRIM` | root | `mb_zfs_pool_trim` |
| `0x53` | `POOL_WAIT` | read | returns `wait_waited=true` (sync ops complete inline) |
| `0x57` | `POOL_SCAN` | root | `mb_zfs_pool_scrub` |
| `0x88` | `POOL_GET_BOOTENV` | read | returns `{ version=0, "grub:envmap"="" }` (`bectl`) |
| *all others* | Unsupported | — | **`MB_ENOTSUP`** (explicit, zero stubs) |

---

## 3. Layer 5 Pool Creation (`zpool create`) On-Disk Layout

When `mb_zfs_pool_create` formats 1–4 leaf GEOM providers (single disk, stripe, or 2–3 way mirror):

1. Validate leaf sizes ≥ 64 MiB (`MB_ZFS_SPA_MINDEVSIZE`), query physical sector size, choose `ashift = 12` (4 KiB default; honors explicit `ashift` 9..13 if requested).
2. Zero vdev label regions `L0`–`L3` and compute `asize = align_down(media_size - 4.5 MiB, 1 << metaslab_shift)` (`metaslab_shift` chosen for 4..128 metaslabs, e.g., 24 for ≤ 2 GiB, 25..29 for larger disks).
3. Construct initial **TXG 1** MOS (`objset_phys_t` + meta-dnode) containing:
   - **Obj 1 (`DMU_POOL_DIRECTORY_OBJ`):** MicroZAP with `"root_dataset"`, `"config"`, `"features_for_read"`, `"features_for_write"`, `"feature_descriptions"`, `"feature_enabled_txg"`, `"pool_props"`, `"empty_bpobj"`, `"com.delphix:vdev_zap_map"` (or per-vdev ZAPs), `"com.delphix:log_spacemap_zap"`.
   - **Obj 2 (`root_dataset` `dsl_dir`):** `dd_head_dataset_obj = 3`, `dd_child_dir_zapobj = 4`, `dd_props_zapobj = 5`, `dd_flags = 1 (DD_FLAG_USED_BREAKDOWN)`.
   - **Obj 3 (`root_dataset` `dsl_dataset`):** `ds_dir_obj = 2`, `ds_snapnames_zapobj = 6`, `ds_deadlist_obj = 7`, `ds_bp` pointing to initial ZPL v5 `objset_phys_t` (Master Node obj 1, `SA_ATTRS` obj 2, `SA_REGISTRY` obj 3, `SA_LAYOUTS` obj 4, `ROOT` dir obj 5 with standard 3-ACE SA bonus + empty MicroZAP, `DELETE_QUEUE` obj 6).
   - **Obj 8 (`config` packed XDR nvlist):** Full MOS pool config (`version=5000`, `name`, `state=0`, `txg=1`, `pool_guid`, `vdev_children`, `vdev_tree` with `metaslab_array`, `metaslab_shift`, `ashift`, `asize`, `vdev_zap_top`, `vdev_zap_leaf`, `DTL`).
   - **Obj 9..13:** `features_for_read` (`com.delphix:hole_birth=1`, `com.delphix:embedded_data=1`, `com.delphix:extensible_dataset=1`, `org.illumos:lz4_compress=1`, `com.klarasystems:vdev_zaps_v2=1`), `features_for_write` (`com.delphix:spacemap_histogram=N`, `com.delphix:enabled_txg=1`, `com.delphix:spacemap_v2=1`, `org.illumos:empty_bpobj=1`, `org.illumos:async_destroy=0`), `feature_descriptions`, `feature_enabled_txg`, `pool_props` (MicroZAP storing `bootfs`, `comment`, etc.).
   - **Obj 14 (`empty_bpobj`):** Valid empty BPOBJ header.
   - **Obj 15 (`vdev_zap_root`), Obj 16+ (per-top `metaslab_array`, `vdev_zap_top`, `vdev_zap_leaf`, `ms_sm_objs[0..n_ms-1]`, `DTL`):** Every metaslab gets a valid v1/v2 space map object initialized with the exact TXG 1 allocations so stock FreeBSD `zdb -c -b` verifies 0 leaks and 100% matching allocated bytes!
4. Write all blocks with Fletcher4 checksums, issue `MB_BIO_FLUSH`, write XDR vdev labels `L0`–`L3` + checksummed `uberblock_t` (`txg = 1`, `ub_rootbp = MOS`), issue final `MB_BIO_FLUSH`, and register the live `zfs_spa_t` in `g_zfs_pools[]`.

---

## 4. Sysctl Projections (`kstat.zfs.*` & `vfs.zfs.*`)

Registered dynamically via `mb_sysctl_register` (lease-backed when owned by `zfs.ko`):

- `kstat.zfs.misc.arcstats.size` — `zbc_bytes + zfs_page_cache_bytes` (queried by stock `top(1)`)
- `kstat.zfs.misc.arcstats.{anon_size,bonus_size,compressed_size,dbuf_size,dnode_size,hdr_size,l2_hdr_size,mfu_size,mru_size,uncompressed_size}` — projected from ZBC + ZFS L3 page cache (`l2_hdr_size = 0`)
- `vfs.zfs.compressed_arc_enabled` (`0`), `vfs.zfs.version.spa` (`5000`), `vfs.zfs.version.zpl` (`5`), `vfs.zfs.txg.timeout` (`5`), `vfs.zfs.dirty_data_max` (`min(10% RAM, 512 MiB)`), `vfs.zfs.trim.enabled` (`1`), `vfs.zfs.lite.mode` (`1`).

---

## 5. Native `zfs.ko` Lifecycle & Concurrency Safety

- `modules/zfs/zfs.c` defines `MB_MODULE_DEFINE("zfs", 1U, MB_MOD_FS, &g_zfs_mod_ops, &g_zfs_fs_ops, .dep_count = 0U)`.
- `zfs_mod_attach(lease, ...)` calls `mb_zfs_control_attach(lease)` which registers `/dev/zfs` (`mb_devfs_register_cdev("zfs", 0666U, ...)`) under `lease`.
- Every `/dev/zfs` ioctl executes inside `mb_lease_enter(lease)` / `mb_lease_leave(lease)` via `mb_devfs_cdev_ioctl`.
- `zfs_mod_quiesce(lease, priv, force)`:
  - If `!force` and any ZFS mount or imported pool is active → returns `MB_EBUSY`.
  - If idle (or `force`), exports/unmounts cleanly; `core/kld` then invokes `mb_lease_end(lease)` which drains in-flight `/dev/zfs` ioctls, revokes `/dev/zfs`, and asserts `ledger_rem == 0`.
- **Root-on-ZFS Boot (`image/src/main.c`):**
  1. `mb_kld_attach_preloaded(info, &can_sleep)` runs right after `init_pci_and_geom()` and `mb_syscall_init(info)` so a `loader.efi`-preloaded `zfs.ko` is already attached before root mount.
  2. When `root_from` starts with `"zfs:"`, `boot_userland()` calls `mb_zfs_mount(root_from + 4, nullptr, "/", false, &root_mnt)` (ensuring `/dev/zfs` is attached even if `zfs.ko` was not preloaded), sets `mb_vfs_set_root(root_mnt)`, mounts `/dev`, and launches `/sbin/init`.

---

## 6. Verification Plan (All 3 ISAs: `amd64`, `arm64`, `riscv64`)

1. **Static & Policy Gates:** `./mb check` (0 raw-boundary escapes in L2/L4/L5/L6/modules), `./mb build` (3 ISAs, 0 warnings, `-Wframe-larger-than=2048`, `-Wthread-safety`, `-Wswitch-enum`).
2. **Host Unit Tests & Concurrency Models:**
   - `NV_ENCODE_NATIVE` round-trip tests & L2 pool-create layout tests in `tests/test_lib.c`.
   - `check/` Models 63–64 in `tests/test_models.c`: `/dev/zfs` ioctl vs `zfs.ko` unload lease race + pool export vs mounted dataset VFS race (each with planted bug verification).
3. **Fuzzing:** `tests/fuzz_z3.c` — 100,000+ `libFuzzer` + ASan/UBSan runs over untrusted `zfs_cmd_wire_t` + `NV_ENCODE_NATIVE` / `NV_ENCODE_XDR` buffers.
4. **3-ISA Live QEMU Proof (`./mb zfsctltest`):**
   - **Phase A (`zfs.ko` + Unmodified FreeBSD 16 CLI):** `kldload zfs` → `kldstat` → `zpool create` (single & mirror) → `zpool list`/`status`/`get`/`set`/`scrub`/`trim`/`history` → `zfs create`/`set`/`get`/`list`/`mount`/`umount`/`snapshot`/`clone`/`rename`/`promote`/`rollback`/`destroy` → `bectl` BE workflow → `top -b -n 1` verifying `kstat.zfs.misc.arcstats.size` → `zpool export`/`import` → `zpool destroy` → `kldunload zfs` (`ledger_rem == 0`).
   - **Phase B (Stock FreeBSD 16 Oracle Cross-Check):** Import ModernBSD-created pool (`zpool create` + datasets/snapshots/clones/files) on stock FreeBSD 16 → `zpool scrub -w` (0 errors) + `zdb -e -p /dev -c -b` (0 leaks) + SHA-256 verification.
   - **Phase C (Root-on-ZFS Boot):** Build a GPT + ESP (`loader.efi`) + `freebsd-zfs` (`zroot/ROOT/default` + `/boot/kernel/kernel` + `/boot/kernel/zfs.ko` + FreeBSD userland) disk image → boot ModernBSD directly on ZFS root (`vfs.root.mountfrom="zfs:zroot/ROOT/default"`) across `amd64`, `arm64`, `riscv64` → run `bectl list`, `bectl create upgrade-test`, `bectl activate upgrade-test`, `bectl activate default`, `bectl destroy -o upgrade-test`, `top -b -n 1`, and clean `halt -p`.
   - **Phase D (Interleaved Benchmark):** Interleaved ModernBSD vs stock FreeBSD 16 ZFS read/write/metadata/snapshot/ctl benchmark meeting Charter D12 bar.
