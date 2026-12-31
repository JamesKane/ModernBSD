# 11 Files and storage

**Purpose.** Provide the VFS layer, unified page cache, filesystems, and GEOM-compatible storage graph with typed lifetimes and host-fuzzed on-disk format parsers.

## What it replaces

| FreeBSD | ModernBSD (C23) |
|---|---|
| VFS (`vnode`, `vop_vector`, namei, `VIRF_DOOMED` flags) | Explicit `mb_vnode_state_t` state machine (model-checked in `check/`) and validated `const struct mb_fs_ops *` tables |
| `struct buf` + VM object dual layer | Direct L3 page cache ([06](06-memory.md)); block-device buffering is a client of it |
| GEOM graph (classes, geoms, providers, consumers) | Same visible model (`/dev/geom.ctl`, `kern.geom.confxml`, `gpart`), powered by L3 leases ([07](07-lifetimes.md)) |
| CAM transport + `newbus` glue | Pure SCSI/ATA command-set library + `pass(4)` compatibility; lifetimes from L2/L3 |

## VFS and vnodes

```c
/* [kernel] sketch */
enum mb_vnode_state : uint8_t {
    MB_VN_CONSTRUCTING = 0,
    MB_VN_ACTIVE,       /* active user count > 0 */
    MB_VN_CACHED,       /* zero users; eligible for reclaim */
    MB_VN_RECLAIMING,   /* filesystem tearing down */
    MB_VN_DEAD,         /* revoked or forcibly unmounted */
};
```

- **Non-nesting vnode locks:** VFS acquires all locks needed for multi-vnode operations (`rename`) in canonical order; operations requiring an exclusive vnode lock take a locked handle annotated with `MB_REQUIRES(vn->lock)`.
- **Lock-free name cache:** runs over L3's epoch reclamation ([05](05-execution.md)), honours Capsicum (`O_RESOLVE_BENEATH`, no `..` escape), jail roots, optional case-insensitive mounts, and reverse file-to-path lookup.
- **Unified page cache:** `read`, `write`, `mmap`, and `sendfile` share the vnode's `mb_vm_object_t`. Filesystems supply block mapping (`bmap`); VFS handles read-ahead, write-back, `fsync`, and sticky write-error delivery to open descriptors.
- **Descriptors:** full contract for `kqueue` vnode filters, `flock`/`fcntl` locks, extended attributes, POSIX.1e/NFSv4 ACLs, `aio`, `sendfile`, `copy_file_range`, and `inotify` (designed alongside `kqueue`).

## Filesystems

Each on-disk filesystem splits into two clean modules:
1. **`lib/fs-<name>` (pure C23):** parses superblocks, inodes, directories, and journals from `mb_span_t` byte slices; compiles on the host for ASan/UBSan fuzzing and round-trip checking against stock FreeBSD images.
2. **`services/fs-<name>` (kernel):** implements `const struct mb_fs_ops` and bridges to VFS and the page cache.

| Filesystem | Role | Milestone |
|---|---|---|
| `devfs`, `tmpfs` | `/dev` projection, `/tmp` and preloaded RAM root | M2 |
| `UFS2` (soft updates + SU+J) | First persistent root filesystem (charter D6), ported from `sys/ufs` | M3 |
| `msdosfs` | EFI System Partition | M3 |
| `nullfs`, `fdescfs`, `procfs` | Jails and base utilities | M4 / C1 |
| `cd9660`, `udf`, `fusefs`, `nfs` | Media and `GENERIC` breadth | Track C |
| **ZFS (ZFS-Lite)** | Native clean-room BSD-2-Clause ISO C23 desktop ZFS (charter D6 settled 2026-12-31) | Track Z |

### ZFS (charter D6 — Settled on ZFS-Lite, 2026-12-31)

Adopted direction ([`docs/roadmap/ZFS-Lite.md`](../roadmap/ZFS-Lite.md)): **ZFS-Lite**, a native, BSD-2-Clause ISO C23 desktop ZFS compatible where it counts (SPA v5000 on-disk format + desktop feature flags, single/stripe/mirror vdevs, `/dev/zfs` XDR `nvlist` ioctls for unmodified `zfs`/`zpool`/`bectl`, and `loader.efi` boot), directly integrated with our single L3 page cache (`mb_vm_object_t`), slab zones, and lease-managed storage graph—with zero SPL, zero `ckpi`, and zero CDDL.

Because CDDL code is never mixed into or translated into BSD files, OpenZFS kernel sources remain strictly unread and unused; ZFS-Lite relies solely on public ZFS specifications, BSD-2-Clause `stand/libsa/zfs` files, permissive compression/hash algorithms, and black-box oracle testing (`zdb`, `zpool scrub`). Read-only import (`Z1`) comes first, and write support (`Z2`) requires power-cut round trips with stock FreeBSD.

## Storage graph and disks

- GEOM classes (`disk`, `part` GPT/MBR, `label`, `md`, then `mirror`/`stripe`/`eli`) register `const struct mb_geom_ops *` tables.
- `mb_bio_t` requests are single-owner handles completed exactly once; completing consumes and clears the pointer.
- NVMe talks directly to the storage graph (`nvmecontrol` pass-through preserved); SCSI, ATA, USB storage, and SD/eMMC use the shared transport library.
