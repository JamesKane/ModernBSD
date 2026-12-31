# Charter

*Draft of 2026-12-27. ModernBSD is a green-field FreeBSD modernization in standard C23, following KaneBSD's architecture.*

## Mission

Build a kernel that runs FreeBSD's unmodified userland on modern 64-bit UEFI machines, written in standard modern C23 (`ISO/IEC 9899:2024`), with an internal design that fits those machines.

## Goals

1. **Architecture by construction, enforced by the compiler.** Kernel state is modeled with tagged unions, strong wrapper types, exhaustive switches, and explicit capability tokens for locks, execution contexts, and device power. Illegal transitions, missing locks, sleeping in atomic contexts, and unpowered register accesses are caught at compile time wherever C23 and Clang static analysis can prove them, and verified by host sanitizers and model checking where types cannot reach.
2. **No legacy.** Three 64-bit ISAs, UEFI boot, and no code for machines outside that set.
3. **Heterogeneous compute and power first.** CPU clusters, GPUs, NPUs, DSPs, video, and display engines are all *engines*. Each has a power island, a view of memory, a performance domain, and a queue discipline. FreeBSD has little here to be compatible with, so this is where the design is freest.
4. **Standard C23 with a small, counted raw boundary.** No experimental language runtime, no foreign-function impedance mismatch with FreeBSD's C ABI headers, and no second language for low-level code. Raw hardware primitives (inline assembly, `volatile` MMIO, untyped pointer arithmetic, direct raw memory casts) are confined to small, audited boundary files counted in `raw-boundary.tsv`. For drivers and upper layers, the raw-primitive ceiling is zero.

## The one constraint

**Userland gets the same guarantees as from a stock kernel.** To make that testable:

> For a pinned revision of FreeBSD and its `GENERIC` kernel on each ISA, any program that works on the stock kernel works on ModernBSD on the same machine, running the userland built from that same revision.

The pinned revision is `main` at `4ae5cb639ea4` (16.0-CURRENT, `__FreeBSD_version` 1600033) until 16.0 is released, or until a bug that blocks us is fixed by a later upstream commit (D1).

Three consequences:

- **A feature may be left out only if a stock kernel can be configured without it.** Every omission is a line in our reference configuration, `GENERIC` minus a published list. The list starts in [What we remove](#what-we-remove).
- **The internal kernel interface is ours to change.** FreeBSD keeps its in-kernel interface (KPI) stable only within a stable branch, and only for modules. We run no stock `.ko` file, so we keep none of FreeBSD's legacy KPI ([15](design/15-modules.md)).
- **FreeBSD's userland is closer to its kernel than an ordinary program is.** `ps`, `netstat`, `ifconfig`, `gpart`, and `devinfo` read structures through `sysctl` and `ioctl` whose layouts change between releases. So the userland and the reference kernel always come from one revision, and moving to a newer revision is a deliberate step: kernel, userland, imported headers, and recorded baselines move together.

[Design 13](design/13-contract.md) defines what counts as the contract.

### When stock FreeBSD is wrong

A fault found in FreeBSD goes into `../freebsd-bugs`, with how we know. Then one of two things applies:

- if programs depend on the faulty behaviour, it is contract, and we match it;
- otherwise we do the right thing, and the difference is recorded beside the test that shows it.

Reporting a bug to FreeBSD is the owner's decision, bug by bug.

## Supported machines

All of these must be true:

- **ISA:** x86-64, ARM64 (ARMv8.2 or later), or RV64GC with an MMU. Exact baselines are D10.
- **Boot:** UEFI, through FreeBSD's own `loader.efi` (D2). U-Boot's EFI loader counts as UEFI.
- **Description:** ACPI or a devicetree, as the loader passes them. Where firmware's description is wrong, a correction is data ([03](design/03-machine-graph.md)).

### Target boards

A board is a candidate until a milestone names it. Where no permissive source describes a board's hardware, clean-room specs in `../chinese-wall/specs` are used.

| Board | ISA | Engines beside the CPU | What makes it hard |
|---|---|---|---|
| X870E desktop | x86-64 | Integrated Radeon, RTX 4070 (Ada) | Two GPUs; USB4 tunnels; the NVIDIA card waits on Nova (D15) |
| B650E desktop (Ryzen 7 9700X) | x86-64 | Integrated Radeon, RTX 5070 Ti (Blackwell) | Development machine; target only near roadmap completion. Blackwell firmware boot differs from Ada |
| Z690 build server (Core i7-12700KF) | x86-64 | Radeon RX 6700 XT (RDNA2) | Hybrid P/E cores, VT-d, I225-V Ethernet; shared host (boot from USB only) |
| Dell OptiPlex 3060 Micro (Core i3-8100T) | x86-64 | Intel UHD 630 | Plain four-core baseline, 8 GiB RAM, SATA in RAID mode, shared memory GPU |
| Mac Pro 6,1 | x86-64 | 2 × FirePro D700 | CPU and both GPUs share one heatsink and one fan |
| Orange Pi 6 Plus (CIX Sky1) | ARM64 | Mali-G720, Zhouyi NPU, Linlon VPU, display units, audio DSP | Power and clocks behind SCMI; five engine types on one heat budget |
| Radxa Dragon Q8B (Qualcomm SC8280XP) | ARM64 | Adreno 690, Hexagon CDSP, Iris VPU, MDSS | Power management behind RPMh and firmware services |
| Banana Pi BPI-SM10 (SpacemiT K3) | RV64 | GPU, VPU, AI harts | Asymmetric harts |
| Orange Pi RV2 (SpacemiT K1) | RV64 | GPU, VPU | No IOMMU |
| VisionFive 2 (JH7110) | RV64 | GPU, video codecs | No IOMMU, no cache-management instructions |

QEMU's `q35`, `virt` (ARM64), and `virt` (RV64), each with EDK2 firmware, are permanent targets.

FreeBSD already has drivers for parts of these boards (`sys/riscv/spacemit`, `sys/riscv/starfive`, `std.qcom` on arm64). They are read first, before any spec.

## What we remove

| Removed | Seen by userland? | Covered by |
|---|---|---|
| The i386, armv7, and powerpc ports | No | Different machines |
| BIOS boot, ISA and its hints, legacy PIC/PIT as primary path | No | Different machines |
| 32-bit programs (`COMPAT_FREEBSD32`) | **Yes: 32-bit binaries do not run** | Reference configuration; D3 |
| System calls kept only for binaries older than FreeBSD 14 (`COMPAT_FREEBSD4`–`13`) | **Yes: such binaries do not run** | Reference configuration; D4 |
| `/dev/kmem`, `/dev/mem` as a view of kernel structures, and `kvm(3)` on a live kernel | **Yes: `ps -M`, `kgdb` on live kernel** | D8. Default `sysctl` path works |
| Loading stock FreeBSD `.ko` binaries | **Yes, not through tools:** `kldload pf` loads our module | [15](design/15-modules.md) |
| Separate clock, regulator, reset, and CPU-frequency frameworks | No | Replaced by [04](design/04-power.md) |
| Probe order tuned by pass numbers (`BUS_PASS_*`) | No | Replaced by [03](design/03-machine-graph.md) |
| Second scheduler (`SCHED_4BSD`), Xen/Hyper-V guest support, legacy subsystems listed as measured | Some | Reference configuration |

"Legacy" means code for absent hardware or a superseded internal framework. A system call that a current program still makes is not legacy. It is contract.

## Principles

1. **State is a type.** Tagged unions with fixed-width enum tags (`enum : uint8_t`) and `-Wswitch-enum` replace ad-hoc flag words whose combinations are not all meaningful.
2. **Parse at the edge.** Bytes from userland, firmware, disks, networks, and devices become validated typed values once, on entry, or are rejected.
3. **The graph is data.** Dependencies between hardware blocks are declared and resolved in flat tables before drivers start, not discovered by attach order.
4. **No register access without power.** A driver cannot read or write a register unless it holds a live powered handle proven at compile time by capability analysis.
5. **Every ending is designed.** Detach, unplug, a hung device, and a revoked descriptor end in one ten-step lease order, written once.
6. **Firmware is a peer, not an oracle.** Its tables can be wrong and its replies can be malformed. Corrections are data, listed in one place.
7. **Raw operations are small, named, and counted.** Inline assembly, `volatile` MMIO, and raw pointer/integer casts live only in L1, `foundation`, named L3 primitives, and L6's ABI edge. Our drivers contain none.
8. **Standard C23 everywhere, assembly only where the ISA requires it.** Every `.S` file explains why it cannot be C23. Compiler extensions (Clang capability analysis, nullability, `counted_by`, scoped cleanup) live behind clean macros in `foundation/include/mb/c23.h` so the codebase stays legible ISO C23.
9. **Read FreeBSD before replacing it.** Odd-looking code often records a hardware fact or a promise to userland. We change the structure and keep the knowledge, with its authors' names.
10. **One mechanism per job.** Adding a mechanism means naming the one it replaces.

## Not goals

- A microkernel. Drivers share the kernel's address space; strict module layering, zero-raw drivers, static analysis, sanitizers, and model checking provide our safety boundaries without IPC overhead.
- A stable binary KPI for stock FreeBSD modules.
- Linux binary compatibility (Linuxulator), at least until the FreeBSD contract holds.
- A Darwin/macOS compatibility contract or a custom desktop environment (D16 — out of scope). FreeBSD's packaged compositors and Xorg run over `/dev/dri` as part of the FreeBSD userland contract.
- Upstreaming to FreeBSD. Bug reports are separate.
- Every FreeBSD driver. We support the target boards and standard buses.

## Licence and provenance

- **New code is BSD-2-Clause.** Each new file carries `SPDX-License-Identifier: BSD-2-Clause` and its copyright line.
- **A file derived from FreeBSD or KaneBSD keeps its authors.** A C23 file translated from or closely following a FreeBSD source keeps that file's copyright lines and licence text in its header, adds ours, and names the source path and commit.
- **`IMPORTS.tsv` records every derived or copied file:** its path here, source path, commit, and licence. Imported FreeBSD ABI headers stay byte-identical so a diff against `../freebsd-src` shows nothing.
- **Not everything in a BSD tree is BSD.** `sys/contrib`, `sys/cddl`, `sys/gnu`, `sys/dts`, and `contrib` hold CDDL, GPL, dual, and other licences. Check each file's header before reading it.
  - **GPL and LGPL code is never read and never imported.** That includes any GPL/LGPL tree beside this one. If such a file has been read, report it before writing more code.
  - **MIT-licensed graphics sources** (DRM UAPI headers, libdrm, Mesa, MIT kernel driver files) may be read and used file by file with their SPDX tags preserved.
  - **`../KaneBSD` and `../AbyssBSD-v2` are BSD-2-Clause, by the same owner.** Their designs and permissive code may be ported with attribution.
  - **CDDL code** (OpenZFS, DTrace) is never mixed into a BSD-licensed file, and a BSD-licensed file is never translated from it. With D6 settled on clean-room ZFS-Lite, OpenZFS kernel sources remain strictly unread and unused.
- **Clean room.** For hardware without permissive sources, read `../chinese-wall/specs` only. Order of sources: FreeBSD's BSD drivers, other permissive code, public specs, then clean-room specs.
- **Firmware blobs** keep their own licences and are loaded from the root filesystem, never committed.

## Decisions

Decisions settled by the owner (baseline carried from KaneBSD plus ModernBSD C23 decisions on 2026-12-27) are marked **Settled**; remaining open proposals are marked **Proposed**.

| # | Proposal | Alternative |
|---|---|---|
| D1 | **Settled.** Reference is FreeBSD `main` at `4ae5cb639ea4`, with `GENERIC` on each ISA. Moves forward early only for a blocking upstream fix, otherwise at 16.0-RELEASE and planned steps | Follow 15-STABLE |
| D2 | **Settled.** Booted by FreeBSD's unmodified `loader.efi`, reading its metadata. Replacing `/boot/kernel` boots ModernBSD on an existing FreeBSD install | Custom UEFI bootloader |
| D3 | **Settled.** No 32-bit FreeBSD programs (`COMPAT_FREEBSD32`) on any ISA | Keep 32-bit compatibility on x86-64/ARM64 |
| D4 | **Settled.** Keep compatibility syscalls back to FreeBSD 14; drop FreeBSD 4–13 | Keep all `GENERIC` compat syscalls |
| D5 | **Settled (2026-12-27).** Language is ISO C23 (`-std=c23`) compiled with pinned Clang 23 and LLD 23, with `-Wall -Wextra -Werror -Wswitch-enum -Wthread-safety -Wthread-safety-negative -Wnullability-completeness -fstrict-flex-arrays=3 -ftrivial-auto-var-init=zero`. Compiler attributes are wrapped in `foundation/include/mb/c23.h` so GCC 16+ remains a secondary portability check | Pure ISO C23 without Clang capability/nullability static checks, or C++23 |
| D6 | **Settled (2026-12-27; second half settled 2026-12-31).** UFS2 is the first persistent root filesystem (M3–M6). ZFS uses **ZFS-Lite** ([`docs/roadmap/ZFS-Lite.md`](roadmap/ZFS-Lite.md)): a clean-room, BSD-2-Clause, ISO C23 desktop ZFS built natively on ModernBSD's L3 page cache, leases, and GEOM (SPA v5000 on-disk compatibility, zero SPL, zero `ckpi`, zero CDDL) | OpenZFS as a foreign CDDL module over `ckpi` |
| D7 | **Settled (2026-12-28).** Native C23 ACPI table and AML interpreter in L2 (`lib/aml`), zero-raw, fuzzed and verified on live UEFI DSDT/SSDT tables | Link ACPICA directly (permissive C, faster bring-up, carries its own OS-layer abstractions) |
| D8 | **Settled.** Crash dumps use our own format with our own reader; `kvm(3)` on a live kernel is not supported | FreeBSD minidump format |
| D9 | **Settled.** DTrace and `bhyve` kernel support come after the contract holds on real hardware, with hooks designed in from the start | Omit permanently or build early |
| D10 | **Settled.** ISA baselines: x86-64 Ivy Bridge (Mac Pro 6,1); ARM64 ARMv8.2 (shared by Sky1 and SC8280XP); RV64GC with RVA22 detected at runtime | Higher baselines dropping older target boards |
| D11 | **Settled.** Graphics userland is unmodified libdrm and Mesa over `/dev/dri` with FreeBSD's ioctl encoding and discovery | Custom graphics userspace interface |
| D12 | **Settled (2026-12-28).** Performance bar: within ~5% of stock on micro-benchmarks and ~1% on broad benchmarks, measured interleaved from M6 (`./mb bench`) and enforced from M7 | Set bar after M6 measurements |
| D13 | **Settled (2026-12-27).** Front-door CLI (`./mb`), ABI generators, and model checker (`check/`) are written in standard C23 so the entire repository uses one language | Python or Rust for host tooling |
| D14 | **Settled (2026-12-30).** Native C23 DRM core and GPU/display/media drivers (following AbyssBSD-v2 / KaneBSD), no LinuxKPI, no `drm-kmod`, zero raw-boundary escapes in drivers | LinuxKPI + `drm-kmod` |
| D15 | **Settled (2026-12-31).** Native C23 NVIDIA driver (`nova.ko`) written clean-room solely from `../chinese-wall/specs/nvidia-nova` targeting Ada (`AD104`, RTX 4070) and Blackwell (`GB203`, RTX 5070 Ti) | NVIDIA binary/foreign kernel modules |
| D16 | **Settled (2026-12-27): Out of scope.** No Darwin/macOS compatibility contract (Track X) and no custom desktop project (Track U); ModernBSD focuses exclusively on FreeBSD modernization | Add a second Darwin contract and custom desktop |

## Milestones

The [roadmap](roadmap.md) lists all milestones, parallel tracks, due dates for open decisions, and just-in-time low-level designs (LLDs).

## Main risks

| Risk | Response |
|---|---|
| The contract is far larger than syscalls: `sysctl`, `ioctl`, `devfs`, routing messages, `kinfo_*` | Measure stock first (`./mb measure`). Differential testing from M2. No silent stubs ([13](design/13-contract.md), [14](design/14-verification.md)) |
| C23 lacks built-in borrow checking and affine move semantics | Enforce invariants via Clang `-Wthread-safety` capabilities (locks, contexts, power handles), `-Wnullability-completeness`, `counted_by`, `[[nodiscard]]`, scoped `CLEANUP` guards, host ASan/UBSan/fuzzing, model checking, and `raw-boundary.tsv` ([01](design/01-c23.md)) |
| Over-engineered C macros can obscure debugging and compiler errors | Keep `mb/c23.h` tiny and readable; prefer `static inline` functions and real structs over clever preprocessor DSLs ([01](design/01-c23.md)) |
| ZFS is huge either way | Scoped to desktop ZFS-Lite (D6 settled); UFS carries M3–M6; read-only first, write only after power-cut round trips |
| Draft hardware specs and closed firmware | Machine-graph corrections table; hardware-in-the-loop board notebooks |
| Native GPU drivers are large | One GPU at a time (firmware fb → virtio-gpu → Sky1 display → Mali → Radeon); core absorbs shared code |
