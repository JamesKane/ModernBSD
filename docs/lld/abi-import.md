# LLD: `abi-import`

*M0 Step 5. High-level designs: [01 C23 discipline](../design/01-c23.md) and [13 The FreeBSD contract](../design/13-contract.md).*

**Purpose.** Bring FreeBSD's userland contract — binary layouts, `ioctl` encodings, `errno` definitions, loader metadata structures, and the system call table — directly from `../freebsd-src` into standard C23 without hand-retyping a single struct or constant, and fail the build on any layout mismatch or silent drift.

## Why C23 simplifies ABI import

Unlike a foreign-language C importer, ISO C23 includes FreeBSD's verbatim C headers directly:
- Unions, bit-fields, flexible array members, and casted `_IO*` `ioctl` macros work natively in C23 with zero shim wrappers.
- No `safe`-struct attribute workarounds are needed.
- Still critical to verify (and enforced by build checks):
  1. **`__FreeBSD__` must be defined (`#define __FreeBSD__ 16`)** before including FreeBSD headers; without it, headers such as `bsm/audit.h` silently select different layouts.
  2. **`-nostdlibinc`** is mandatory on bare-metal targets so the build machine's `/usr/include` can never leak into FreeBSD headers.
  3. **`_KERNEL` is never defined** in ABI headers: contract headers expose the userland view only.
  4. **Three separate umbrella headers** prevent macro collisions (`netlink/netlink_route.h` redefines `RTM_NEWADDR` with a different value than `net/route.h`) and keep L1 (`CLoader`) strictly isolated from L6 (`CFreeBSD`, `CNetlink`).

## Directory layout

```text
contract/abi/
├── headers.txt                     curated header list and module split
├── freebsd/                        byte-identical FreeBSD headers (recorded in IMPORTS.tsv)
│   ├── COPYRIGHT
│   ├── sys/...
│   └── include/...
├── include/
│   ├── CLoader/abi.h               generated umbrella for L1 boot metadata
│   ├── CFreeBSD/abi.h              generated umbrella for L6 FreeBSD contract
│   └── CNetlink/abi.h              generated umbrella for L6 Netlink contract
├── generated/
│   ├── layout-CLoader.c            static_assert(sizeof/alignof/offsetof) vs FreeBSD target
│   ├── layout-CFreeBSD.c           static_assert(sizeof/alignof/offsetof) vs FreeBSD target
│   ├── layout-CNetlink.c           static_assert(sizeof/alignof/offsetof) vs FreeBSD target
│   ├── syscalls.h                  syscall numbers & metadata struct (D4 cutoff = FreeBSD 14)
│   └── syscalls.c                  generated syscall descriptor table
└── CMakeLists.txt                  sets up build/<isa>/abi/include/{machine,x86} links & checks

foundation/generated/
└── mb_errno.h                      generated positive mb_errno_t constants from sys/errno.h
```

## Module boundaries

| Umbrella | Contents | Allowed consumers |
|---|---|---|
| `CLoader/abi.h` | `machine/metadata.h`, `sys/linker.h` | L1 (`arch/`) and L6 |
| `CFreeBSD/abi.h` | Curated FreeBSD contract headers (types, signals, ELF, VFS, devices, sockets, TCP/IP, audit) | L6 (`contract/`) only |
| `CNetlink/abi.h` | `netlink/*.h` | L6 netlink encoder/decoder only |

The CMake target `abi_loader` sits at layer 1 (`CLoader` only) so `arch/` can include verbatim FreeBSD `machine/metadata.h` and `sys/linker.h` without ever seeing L6 userland headers. `abi_freebsd` and `abi_netlink` sit at layer 6.

## What `./mb abi` generates and verifies

1. **Header closure & licence gate:** Runs `clang -M` against each umbrella on all 3 ISAs against `../freebsd-src`, checks every file's licence (rejecting GPL/LGPL/CDDL or unknown licences), copies byte-identical files into `contract/abi/freebsd/`, and updates `IMPORTS.tsv` (preserving non-ABI rows).
2. **Macro collision check:** Compiles each umbrella with `-Werror=macro-redefined -fsyntax-only` across all 3 ISAs.
3. **Layout assertions (`layout-<mod>.c`):** Extracts every `struct` and `union` type defined by each module, compiles a tiny probe against **FreeBSD's target triple** (`<isa>-unknown-freebsd16.0`) to extract exact `sizeof`, `alignof`, and non-bitfield field `offsetof` values directly from Clang's C evaluation (never relying on `-fdump-record-layouts` text, which can misreport `__packed`), and emits `static_assert`s compiled by **our** bare-metal cross-compiler on every build.
4. **Measured `ioctl` completeness:** Evaluates every `_IO`/`_IOR`/`_IOW`/`_IOWR` macro in the curated set and verifies that every `ioctl` hex value observed in `docs/contract/{amd64,arm64,riscv64}/{ioctl,ioctl-failed}.txt` is either covered by the curated headers or explicitly declared `unnamed` in `contract/abi/headers.txt`.
5. **Error numbers (`foundation/generated/mb_errno.h`):** Extracts positive `E*` macros from `sys/errno.h`, verifies they are identical across all three ISAs, and emits `constexpr mb_errno_t MB_<NAME> = { .code = <N> };` plus `mb_errno_name()`. Negative kernel-internal return codes (`ERESTART`, `EJUSTRETURN`) are excluded.
6. **Syscall table (`contract/abi/generated/syscalls.{h,c}`):** Parses `../freebsd-src/sys/kern/syscalls.master`, cross-checks every number and name against `../freebsd-src/sys/sys/syscall.h` (failing on any disagreement), applies charter D4's FreeBSD 14 compatibility cutoff, and emits `mb_syscall_desc_t` entries carrying number, name, `cap_enabled`, `compat_ver`, `audit_event`, and flags.
7. **Drift check (`./mb abi --check`):** Runs in `./mb test` and fails if any imported header or generated file differs from what `./mb abi` produces from `../freebsd-src`.

## Copyout padding safety

Because uninitialized struct padding leaks kernel stack/heap memory to userland, L6 never copies an arbitrary C struct directly with `arch_copyout`. Every outgoing ABI structure is constructed inside a zero-initialized `mb_abi_zero_buf` (`foundation/include/mb/abi_record.h`, M0 Step 6) and verified by a boot-time padding test over `0xAA`-filled stack memory on all three ISAs.

## Settled decisions (owner, 2026-12-27)

- Generated ABI files (`layout-*.c`, `syscalls.{h,c}`, `mb_errno.h`) are **checked into git** so moving `.freebsd-revision` surfaces every ABI change as a reviewable diff.
- `contract/abi/freebsd/` starts with the full curated contract header closure (~170 headers) from `headers.txt`.

## Non-goals

- On-disk filesystem headers (UFS, GPT, etc.) belong to their `lib/fs-*` modules, not `contract/abi`.
- Syscall dispatch and `sysctl` rendering belong to M2 (`syscall-path`) and M4 (`sysctl-projection`).
