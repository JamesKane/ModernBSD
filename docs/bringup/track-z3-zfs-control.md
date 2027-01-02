# Track Z3 Bring-Up Report: ZFS-Lite Control Plane, Native `zfs.ko`, and Root-on-ZFS Boot

*Completed: 2027-01-02. Verified across `amd64`, `arm64`, and `riscv64` against live stock FreeBSD 16 (`4ae5cb639ea4`) userland (`zpool`, `zfs`, `bectl`, `top`, `kldload`/`kldunload`, unmodified `loader.efi`) and stock FreeBSD 16 OpenZFS (`zpool scrub -w` and `zdb -e -p /dev -c -b`).*

Track Z3 delivers ModernBSD's clean-room, 100% BSD-2-Clause, ISO C23, zero-SPL, zero-CDDL **ZFS-Lite Control Plane, Native `zfs.ko` Module, and Root-on-ZFS Boot** across Layer 2 (`lib/src/nvlist.c`, `lib/src/zfs_write.c`), Layer 5 (`services/fs/zfs_ctl.c`, `services/include/services/zfs_ctl.h`), Layer 6 (`contract/zfs/src/{zfs_ioctl.c,zfs_sysctl.c}`), native loadable module (`modules/zfs/zfs.c` → `zfs.ko`), and kernel boot (`image/src/main.c`). Unmodified stock FreeBSD 16 `zpool`, `zfs`, `bectl`, `top`, and `loader.efi` operate directly against ZFS-Lite, and ModernBSD-created pools import, verify SHA-256 parity, scrub with zero errors, and pass `zdb -e -p /dev -c -b` with zero leaked blocks on stock FreeBSD 16.

## 1. Delivered Components

- **Low-Level Design:**
  - Authored [`docs/lld/zfs-control.md`](../lld/zfs-control.md) specifying the empirically measured FreeBSD 16 `/dev/zfs` wire ABI (`zfs_iocparm_t` 24 B, `zfs_cmd_t` 4,528 B, `NV_ENCODE_NATIVE` LP64 little-endian framing), counted 32-ioctl dispatch table with explicit `MB_ENOTSUP` for unsupported enterprise operations, SPA v5000 `zpool create` on-disk layout, `kstat.zfs.*` / `vfs.zfs.*` sysctls, `zfs.ko` lease-gated unload, and Root-on-ZFS boot flow.
- **Layer 2 Pure Freestanding C23 Codecs (`lib/include/lib/{nvlist,zfs}.h`, `lib/src/{nvlist,zfs_write}.c`):**
  - Bounds-checked `NV_ENCODE_NATIVE` (LP64 LE) `nvlist` parser and encoder alongside `NV_ENCODE_XDR` (host-fuzzed with 100,000 ASan/UBSan `libFuzzer` runs).
  - Pure C23 vdev label formatter (`mb_zfs_format_vdev_label`), FatZAP byte-string and `uint64` array leaf inserters, and canonical 23-attribute ZPL v5 SA registry (`0..22`).
- **Layer 5 Native Typed Control Plane (`services/include/services/zfs_ctl.h`, `services/fs/{zfs_ctl.c,zfs.c,zfs_txg.c,zfs_priv.h}`):**
  - Zero `zfs_cmd_t`, zero XDR/`NV_ENCODE_NATIVE`, zero raw-boundary lines.
  - Imported pool registry (`g_zfs_pools[]`) decoupled from mount state so pools can be created (`zpool create` single/stripe/mirror), inspected, configured (`bootfs`, `comment`, `autotrim`), scrubbed, trimmed, exported, discovered (`tryimport`), and re-imported independently of mountpoints.
  - Full dataset & boot-environment lifecycle: `create`, `destroy` (freeing MOS dnodes + L0 blocks cleanly), `rename`, `snapshot` (preserving live `mmap`ped `vm_obj` mappings on mounted root `/`), `destroy_snaps`, `clone`, `promote` (swapping space accounting + `dd_used_breakdown[0..4]`), `rollback` (recursively freeing post-snapshot CoW blocks), persisted property get/set, vdev attach/detach/online/offline, command history ring, and unified `mb_zfs_arcstats_t` telemetry.
- **Layer 6 `/dev/zfs` Contract & Sysctls (`contract/zfs/src/{zfs_ioctl.c,zfs_sysctl.c}`):**
  - Lease-gated `/dev/zfs` character device implementing the measured desktop `ZFS_IOC_*` contract with credential authorization (`MB_PRIV_VFS_ADMIN` for mutations) and explicit `MB_ENOTSUP` for unsupported ioctls.
  - All 16 measured sysctls in [`docs/contract/zfs-desktop.tsv`](../contract/zfs-desktop.tsv), including all 11 `kstat.zfs.misc.arcstats.*` OIDs read by stock `top(1)`.
- **Native `zfs.ko` & Root-on-ZFS Boot (`modules/zfs/zfs.c`, `image/src/{main,ksymtab}.c`):**
  - Native C23 ELF64 `zfs.ko` (`MB_MODULE_DEFINE("zfs", 1U, MB_MOD_FS, ...)`) supporting `loader.efi` preload, `kldload zfs`, `kldstat`, `EBUSY` protection while pools/mounts are active, and lease-clean `kldunload zfs` (`ledger_rem == 0`).
  - Preloaded `zfs.ko` attaches before root mount so unmodified stock `loader.efi` boots ModernBSD directly from `vfs.root.mountfrom="zfs:zroot/ROOT/default"` on GPT `freebsd-zfs` across all 3 ISAs.

## 2. Verification Results (2027-01-02)

| Gate | Scope | Result |
|---|---|---|
| `./mb check` | SPDX (`BSD-2-Clause`), layer isolation, zero raw-boundary escapes in L2/L5/L6/modules | **PASS** |
| `./mb build` | `amd64`, `arm64`, `riscv64` kernels + `zfs.ko` (0 warnings, `-Wframe-larger-than=2048`, `-Wthread-safety`, `-Wswitch-enum`, `-Wnullability-completeness`) | **PASS** |
| `./mb test` | 396 ABI headers (`4ae5cb639ea4`), 4×3 positive + 9 negative probes, 8/8 host ASan/UBSan suites including `NV_ENCODE_NATIVE` / vdev-label tests and Models 63–64 (`/dev/zfs` ioctl vs `zfs.ko` unload lease race, pool export vs mounted dataset VFS race → **64 `check/` models catching 68/68 planted bugs**) | **PASS** |
| `fuzz_z3` | 100,000 `libFuzzer` + ASan/UBSan runs (`tests/fuzz_z3.c`) over `NV_ENCODE_NATIVE`, `NV_ENCODE_XDR`, vdev label, and FatZAP codecs | **PASS** (0 crashes/UB/leaks) |
| `./mb zfswritetest amd64` | Track Z2 read-write + power-cut + unbind regression | **PASS** |
| `./mb zfsctltest` | Full 3-ISA (`amd64`, `arm64`, `riscv64`) native `zfs.ko` + stock CLI + stock FreeBSD 16 oracle + Root-on-ZFS boot + `bectl` suite | **PASS** (3/3 ISAs) |

### Live 3-ISA `./mb zfsctltest` Metrics

| Metric | `amd64` | `arm64` | `riscv64` |
|---|---|---|---|
| **Phase A — `kldload zfs` + single/mirror `zpool create` + `zfs` lifecycle + `top` ARC stats** | `arcstats.size=976256`, PASS | `arcstats.size=976256`, PASS | `arcstats.size=976256`, PASS |
| **Phase A — `kldunload zfs` EBUSY while active + clean unload after export** | `ledger_rem=0`, PASS | `ledger_rem=0`, PASS | `ledger_rem=0`, PASS |
| **Phase B — Stock FreeBSD 16 oracle SHA-256 + `zpool scrub -w` (`tp`)** | 3/3 SHA, `0B` repaired, 0 err | 3/3 SHA, `0B` repaired, 0 err | 3/3 SHA, `0B` repaired, 0 err |
| **Phase B — Stock FreeBSD 16 oracle `zdb -e -p /dev -c -b tp`** | **0 leaks**, 86 bps, 3.22× | **0 leaks**, 85 bps, 3.26× | **0 leaks**, 84 bps, 3.29× |
| **Phase C — Unmodified `loader.efi` Root-on-ZFS boot (`zroot/ROOT/default` + preloaded `zfs.ko`)** | `txg=37`, `zfs.ko` preloaded | `txg=34`, `zfs.ko` preloaded | `txg=37`, `zfs.ko` preloaded |
| **Phase C — Stock `bectl` (`list`/`create`/`activate`/`destroy -o`) + live `/` write + `top`** | `Z3_BECTL_OK`, PASS | `Z3_BECTL_OK`, PASS | `Z3_BECTL_OK`, PASS |
