# Roadmap

*Draft of 2026-12-27.* What is built, in what order, and which low-level designs (LLDs) are written just-in-time before coding. This is the single source of truth for milestone state.

**Now: M0 (Foundations). Step 1 (repository, C23 cross-toolchain, compiler probes, and build checks) is complete across `amd64`, `arm64`, and `riscv64`. Next is M0 Step 2: the `loader.efi` boot experiment on all three ISAs in QEMU.**

## How to read this

- A milestone is done when its **exit test** passes on every ISA it names, not merely when code compiles.
- Only the current milestone has ordered execution steps; later milestones list work areas and gain steps when reached.
- Sizes (`S`, `M`, `L`, `XL`) are relative complexity estimates, not calendar dates.
- Measurements always precede design decisions they inform; when measurements contradict this roadmap, update this roadmap first.
- Milestones M0 through M5 run entirely in QEMU (`q35`, ARM64 `virt`, RV64 `virt` with EDK2). No physical board is touched until multi-user FreeBSD and networking work in QEMU.

## Low-level designs (LLDs)

High-level designs (`docs/design/`) state *what* and *why*. An LLD (`docs/lld/<name>.md`) states *how* in enough detail to code from, written **just in time** when its milestone starts.

Write an LLD when at least one trigger applies:

| Code | Reason | Typical sign |
|---|---|---|
| **I** | Shared **interface** | Changing it later rewrites many drivers or filesystems |
| **C** | **Concurrency** beyond unit tests | Multi-lock protocols, lock-free reads, teardown races (ships with a `check/` model) |
| **D** | **Data loss** or hardware damage | On-disk ordering, DMA isolation, power/thermal sequences |
| **P** | Structural **port** | Keeps FreeBSD's algorithm while changing ownership/locking structure |

Skip an LLD when a public spec or FreeBSD source is already the design (virtio, NVMe, FAT, UDP), or when a quick experiment answers the question sooner.

An LLD specifies: C23 types and tagged states; header interface and capability annotations; ownership and lock-rank order; failure handling; tests/models; and explicit non-goals.

Markers below: **✎** = LLD before code; **—** = straight to code; **⚗** = experiment first.

## Overview

```mermaid
flowchart LR
  M0["M0 Foundations"] --> M1["M1 Core kernel"] --> M2["M2 First program"] --> M3["M3 Disks and files"] --> M4["M4 Multi-user"] --> M5["M5 Network"] --> M6["M6 First metal"] --> M7["M7 Power proof"] --> M8["M8 Heterogeneous proof"]
  M6 --> M9["M9 RISC-V metal"]
  M7 --> M10["M10 Remaining boards"]
  M10 --> M11["M11 Development machine"]
  C --> M11
  M5 --> C["C: contract breadth"]
  M5 --> G1["G1-G2: graphics in QEMU"]
  M6 --> G3["G3: Sky1 display"]
  G1 --> G3 --> G4["G4: Mali"] --> M8
  M5 --> H["H: input and sound"]
  G1 --> U4["U4: desktop"]
  M4 --> U4
  H --> U4
  M7 --> G4
  M4 --> K["K: modules"]
  M3 --> Z["Z: ZFS"]
  M4 --> X["X: Darwin contract"]
  G1 --> X
```

| # | Milestone | Size | Exit test | LLDs |
|---|---|---|---|---|
| **M0** | [Foundations](#m0-foundations) | M | Minimal C23 kernel booted by stock `loader.efi` prints parsed boot metadata on 3 ISAs; oracle boots under same harness; probes and layer/raw checks fail on planted violations | 2 |
| **M1** | [Core kernel](#m1-core-kernel) | L | 4 CPUs run kernel threads under preemption, SMP self-tests & model checker pass on 3 ISAs | 4 |
| **M2** | [First program](#m2-first-program) | L | FreeBSD's static `/rescue/init` and `/rescue/sh` run a script and typed session matching the oracle on 3 ISAs | 4 |
| **M3** | [Disks and files](#m3-disks-and-files) | XL | UFS2 root on virtio-blk survives random power cuts and round-trips `fsck_ffs` with stock; unbind under load empties lease ledger | 6 |
| **M4** | [Multi-user](#m4-multi-user) | XL | Unmodified FreeBSD installation boots to login; tools (`ps`, `procstat`, `gpart`, `devinfo`, `sysctl`) and selected `/usr/tests` match oracle | 6 |
| **M5** | [Network](#m5-network) | XL | Installation configures networking with `dhclient` and installs a package with `pkg`; TCP survives loss/reordering | 3 |
| **M6** | [First metal](#m6-first-metal) | XL | Boots from NVMe with Ethernet and USB keyboard on Orange Pi 6 Plus and X870E; first interleaved benchmarks vs stock | 4 |
| **M7** | [Power proof](#m7-power-proof) | L | On Sky1 every idle island is off; thermal budget divides heat across engines; charter D12 performance bar enforced | 2 |
| **M8** | [Heterogeneous proof](#m8-heterogeneous-proof) | L | Video decode → GPU → display on Sky1 zero-copy under one thermal budget | 1 |
| **M9** | [RISC-V metal](#m9-risc-v-metal) | L | Boots on Orange Pi RV2 and BPI-SM10 | 1 |
| **M10** | [Remaining boards](#m10-remaining-boards) | XL | OptiPlex 3060, Z690 build server, Dragon Q8B, VisionFive 2, Mac Pro 6,1 | 1 |
| **M11** | [Development machine](#m11-development-machine) | M | B650E desktop (RTX 5070 Ti) self-hosts a full day of ModernBSD development | 0 |

| Track | Starts | Delivers |
|---|---|---|
| [**C** Contract breadth](#track-c-contract-breadth) | After M5 | Full charter guarantee: `GENERIC` minus published omissions |
| [**G** Graphics](#track-g-graphics) | G1–G2 after M5; G3 after M6; G4 after M7 | Native C23 DRM core and GPU/display drivers |
| [**H** Input and sound](#track-h-input-and-sound) | H1 with G1; H2–H3 after M6 USB | `/dev/input`, USB HID, `/dev/dsp` |
| [**K** Modules](#track-k-modules) | After M4 | Native C23 ELF `.ko` kernel linker and `kldload`/`kldunload` |
| [**Z** ZFS](#track-z-zfs) | Z0 any time; Z1 after M3 | D6 decision, then ZFS read → write → root |
| [**U** The desktop](#track-u-the-desktop) | U0–U3 on stock FreeBSD; U4 after G2 & H1 | Native desktop over both userlands |
| [**X** Darwin contract](#track-x-darwin-contract) | *Proposed (D16).* X1 after M4 | Optional unmodified 64-bit macOS applications |

## Decisions due

| Before | Settle | Reason |
|---|---|---|
| M0 Step 3 | D5 (C23 toolchain/flags), D13 (C23 host tools) | Locks in compiler baseline and `./mb` harness |
| M3 starts | D6 first half (UFS first) | Second half (ZFS approach) settled in Z0 |
| M6 starts | D7 (native C23 AML vs ACPICA), D12 (performance bar) | First real ACPI bytecode and hardware benchmarks |
| G1 starts | D14 (native DRM & GPU drivers) | Shapes L5 accel and L4 graphics |
| G7 starts | D15 (clean-room NVIDIA Nova spec) | Decides RTX 4070 / 5070 Ti bring-up |
| X1 starts | D16 (Darwin contract go/no-go) | Gates Track X |

## M0: Foundations

**Goal.** Complete C23 engineering loop around a minimal kernel booted by `loader.efi`, plus the oracle harness and measured contract baselines.

| Step | Work | LLD first? | Status |
|---|---|---|---|
| 1 | **Repo, C23 cross-toolchain, probes, and build checks.** Clang 23 + LLD + CMake presets for `amd64`, `arm64`, `riscv64`; `mb_c_module` layer isolation; `raw-boundary.tsv`; `./mb` C23 front-door CLI; positive & negative C23 compiler probes proving `-Wthread-safety` locks/contexts/power and nullability | — | **Done (2026-12-27)** |
| 2 | ⚗ **Loader experiment.** Minimal C23 kernel image booted by stock `loader.efi` under EDK2 in QEMU on all three ISAs, printing parsed `mb_boot_info_t` on serial console | — Experiment answers it | Next |
| 3 | **Oracle and comparison harness.** `./mb oracle` and `./mb compare` building stock FreeBSD `GENERIC` from `../freebsd-src` and running scripted `/rescue/sh` comparisons on 3 ISAs | — [14](design/14-verification.md) suffices | Pending |
| 4 | **Measure the contract.** `./mb measure` tracing stock from boot through `pkg install` into `docs/contract/<isa>/` | — Tool + baseline data | Pending |
| 5 | **ABI module and generators.** Import verbatim FreeBSD ABI headers into `contract/abi/` (`IMPORTS.tsv`), generate `static_assert` layout checks and `syscalls.master` table (`./mb abi`) | ✎ **`abi-import`** (I) | Pending |
| 6 | **Foundation library.** Typed locks (`mb_mutex_t`, `mb_spinlock_t`), context tokens, `mb_refcount_t`, `mb_span_t`, intrusive lists, ring buffers, bounded stack log formatter, MMIO register-block wrappers, host ASan/UBSan test suite | ✎ **`foundation`** (I) | Pending |
| 7 | **Negative build-check verification.** Automated tests confirming planted upward `#include`, uncounted raw primitive in L4, missing lock capability, and soft-float symbol each fail `./mb check` / `./mb build` | — [01](design/01-c23.md) lists them | Pending |

**Exit test.** On all three ISAs in QEMU, stock `loader.efi` boots our C23 kernel and prints parsed boot metadata; `./mb oracle` runs `/rescue/sh`; every positive and negative probe and build check passes.

## M1: Core kernel

**Goal.** L1 and L3 without devices or userland: memory, threads, timers, SMP, debugging, and the C23 model checker.

| Work | LLD first? |
|---|---|
| Entry, traps, per-CPU layout, kernel virtual memory map per ISA | ✎ **`kernel-layout`** (I) |
| Frame allocator, generic page-table walker over `arch/mmu.h`, TLB shootdown, UMA-style zones | ✎ **`kernel-memory`** (I, C) |
| Threads, context switch, preemption, wait queues, priority inheritance, lock-rank checker, AP startup | ✎ **`threads`** (I, C) |
| Static machine graph from ACPI fixed tables and FDT (no AML yet) | ✎ **`machine-graph`** (I) |
| Early console, panic, serial kernel debugger, crash dump + host dump reader | — |
| Interrupt controllers (x2APIC, GICv3, PLIC) and timers | — Public specs & FreeBSD source |
| Stateless C23 model checker (`check/`) covering `threads` and `kernel-memory` with planted bugs | — |

**Exit test.** 4-CPU SMP self-tests for memory, threads, locks, and timers pass on all three ISAs under random preemption and deterministic allocation-failure injection; `check/` catches every planted bug.

## M2: First program

**Goal.** Run unmodified FreeBSD static binaries (`/rescue/init`, `/rescue/sh`).

| Work | LLD first? |
|---|---|
| Syscall decode/authorize/encode path and tracing hooks | ✎ **`syscall-path`** (I) |
| Address spaces: `lib/maps`, VM objects, shadow chains, COW, `mmap`, faults | ✎ **`address-spaces`** (C, P) |
| Process tree, `fork`, `execve`, `exit`, `wait6`, basic signals & console TTY | ✎ **`process-lifecycle`** (C) |
| Vnode layer, path lookup, descriptors, mounts | ✎ **`vnode-layer`** (I, C) |
| `lib/elf`, `lib/archive` (tar), `lib/signals`, `tmpfs`, `devfs`, shared page, `kenv`, basic `sysctl` | — |

**Exit test.** FreeBSD's `/rescue/init` and `/rescue/sh` execute a script and interactive typed session on 4 CPUs across all three ISAs with transcripts matching the oracle; differential call tests match stock.

## M3: Disks and files

**Goal.** First zero-raw drivers under leases and a crash-consistent UFS2 root filesystem.

| Work | LLD first? |
|---|---|
| Leases, `mb_gate_t`, ledger, ten-step ending (built and model-checked before first driver) | ✎ **`leases`** (I, C) |
| Device memory views, `mb_dma_map_t`, bounce buffers, quarantine | ✎ **`device-memory`** (I, D) |
| PCI, MSI/MSI-X, virtio-blk, virtio-rng | — |
| Storage graph (GEOM): tasting, GPT/MBR, labels, `md`, orphan/spoil | ✎ **`storage-graph`** (I, C) |
| Page cache, read-ahead, write-back, `fsync`, page daemon shrinkers | ✎ **`page-cache`** (C, D) |
| Epoch/SMR lock-free reclamation and name cache | ✎ **`reclamation`** (I, C) |
| UFS2 (format in `lib/fs-ufs`, soft updates + journal) and `msdosfs` | ✎ **`ufs`** (D, P) |

**Exit test.** Root on UFS2 over virtio-blk on 3 ISAs; bidirectional disk round-trips with stock pass `fsck_ffs` including after random QEMU power cuts; forced disk unbind under load empties the lease ledger; format parsers survive `libFuzzer`.

## M4: Multi-user

**Goal.** Unmodified FreeBSD image boots to multi-user login.

| Work | LLD first? |
|---|---|
| Full signals, job control, sessions, terminals, PTYs | ✎ **`signals-and-terminals`** (C, P) |
| `kqueue`, `poll`, `select`, and `inotify` | ✎ **`kqueue`** (I, C) |
| `umtx` and `libthr` multithreading | ✎ **`umtx`** (C) |
| `sysctl` tree projections (`kinfo_*`, `dev.*`, stable opaque IDs) | ✎ **`sysctl-projection`** (I) |
| Credentials, `mb_authorize`, Capsicum rights, visibility iterators | ✎ **`authorization`** (I) |
| Socket layer, UNIX-domain sockets (`SCM_RIGHTS` cycle handling) | ✎ **`sockets`** (I, C) |
| Dynamic linking (`rtld`), `rc`, `getty`, `devd`, loopback + boot netlink/ioctl, `kld*` built-in reporting, IPC, `ptrace`/`ktrace` | — |

**Exit test.** Stock FreeBSD image boots to login on 3 ISAs; `ps`, `top`, `procstat`, `mount`, `gpart show`, `devinfo`, and `sysctl` match oracle after explicit masking; selected `/usr/tests` suites match oracle baseline; clean shutdown passes `fsck`.

## M5: Network

**Goal.** Networking configures via DHCP and installs packages via `pkg`.

| Work | LLD first? |
|---|---|
| `mb_packet_t`, external/unmapped storage, offloads, `lib/netparse` | ✎ **`packets`** (I, P) |
| `mb_netstack_t` instances, interfaces, routes, neighbours, routing socket + netlink projections | ✎ **`interfaces-and-routes`** (I, C) |
| TCP (`lib/tcp`, NewReno/CUBIC) | ✎ **`tcp`** (C, P) |
| IPv4, IPv6, ICMP, ARP/ND, UDP, virtio-net, BPF | — |

**Exit test.** `dhclient` configures networking and `pkg` installs packages from a host mirror on 3 ISAs; TCP round-trips with stock under loss and reordering; `net`, `netinet`, and `netinet6` `/usr/tests` match baseline.

## M6: First metal

**Goal.** Real hardware bring-up on Orange Pi 6 Plus (Sky1, ARM64) and X870E (x86-64), plus first valid benchmarks.

| Work | LLD first? |
|---|---|
| Native C23 ACPI AML interpreter (or ACPICA per D7) | ✎ **`aml`** (D) |
| IOMMU backends: SMMUv3, AMD-Vi, VT-d, interrupt remapping | ✎ **`iommu`** (I, C, D) |
| USB xHCI, hubs, keyboards, mass storage | ✎ **`usb`** (I, C) |
| CPU classes & energy/fairness scheduler policy | ✎ **`scheduler`** (C, P) |
| NVMe, Ethernet, SD/eMMC, UARTs, GPIO, I²C, minimal SCMI peer, hardware benchmarks | — |

**Exit test.** Both machines boot FreeBSD from NVMe with Ethernet and USB keyboard, pass M4/M5 tests, survive 24h package build without panic, and publish interleaved benchmarks vs stock.

## M7: Power proof

**Goal.** Idle islands power off; unified thermal budget governs all engines; charter D12 enforced.

| Work | LLD first? |
|---|---|
| Power islands, recipes, holds, break-even timers, rollback on Sky1 SCMI | ✎ **`islands`** (I, C, D) |
| Performance domains, sensors, thermal groups, fan actuators, emergency trip | ✎ **`thermal-budget`** (D) |
| CPU idle states, frequency scaling, `powerd` integration | — |

**Exit test.** Every idle island on Orange Pi 6 Plus is off and resumes cleanly on demand; synthetic multi-engine heat loads stay within budget; idle power measured vs stock; D12 enforced.

## M8: Heterogeneous proof

**Goal.** Zero-copy multi-engine pipeline under one thermal budget (requires G4).

| Work | LLD first? |
|---|---|
| Userspace interface for hardware video codecs and NPUs | ✎ **`media-interface`** (I) |
| Sky1 video decoder + GPU + display zero-copy fence pipeline under one thermal group | — |

**Exit test.** Video decode → GPU composite → display on Sky1 with zero CPU copy; graceful degradation under reduced thermal limit; clean mid-stream unbind of any single engine.

## M9–M11: RISC-V metal, remaining boards, development machine

- **M9 (RISC-V metal):** ✎ **`devices-without-iommu`** (D); SpacemiT K1 (Orange Pi RV2) and K3 (BPI-SM10).
- **M10 (Remaining boards):** OptiPlex 3060, Z690 build server (USB boot only — shared host), Dragon Q8B (✎ **`qualcomm-services`**), VisionFive 2, Mac Pro 6,1 (dual GPU + CPU shared heatsink thermal proof).
- **M11 (Development machine):** B650E desktop + RTX 5070 Ti (Blackwell), after C6, G5, and G7 — full self-hosted development day (booted from separate test disk).

## Parallel tracks

### Track C: Contract breadth (after M5)
- **C1:** Jails + per-jail VNET (`mb_netstack_t`) — ✎ **`jails`** (C).
- **C2:** Audit (BSM), MAC framework + base policies, `rctl`/`racct`.
- **C3:** `pf` (✎ **`pf`** C, P), bridges, VLANs, `epair`, `tun`/`tap`, `lagg`.
- **C4:** Crypto framework (✎ **`crypto`** I, D), GELI, IPsec, kTLS, WireGuard.
- **C5:** Remaining `GENERIC` items (NFS, FUSE, extra GEOM classes, SCTP) — built or finalized on omission list.
- **C6:** **The guarantee:** full `/usr/tests` matches oracle baseline minus omissions; FreeBSD builds itself on ModernBSD.

### Track G: Graphics (G1–G2 after M5; G3 after M6; G4 after M7)
- **G1:** Native DRM display core + UEFI firmware framebuffer + `vt(4)` hand-over — ✎ **`drm-core`** (I).
- **G2:** Buffers, fences, syncobjs, `dma-buf`, `sync_file`, virtio-gpu (2D + 3D/Venus) — ✎ **`drm-buffers`** (I, C).
- **G3:** Sky1 display chain (DPU + DP TX + PHY + panel + backlight) — ✎ **`display-chain`** (I, C).
- **G4:** Mali-G720 (`panthor`) — ✎ **`panthor`** (C, D).
- **G5:** Radeon RDNA2 & Southern Islands — ✎ **`radeon`** (D).
- **G6:** Adreno 690 (`msm`) & SC8280XP display — ✎ **`adreno`** (C).
- **G7:** NVIDIA Ada (RTX 4070) via `nvidia-nova` spec only (D15) — ✎ **`nvidia`** (D).
- **G8:** Intel Gen 9.5 (`i915`, UHD 630) ported from AbyssBSD-v2 — ✎ **`i915`** (C, P).

### Track H: Input and sound
- **H1:** `/dev/input` + virtio keyboard/pointer (with G1) — ✎ **`input`** (I, C).
- **H2:** USB HID (keyboards, mice, touchpads, game controllers; after M6 USB).
- **H3:** `/dev/dsp` and mixer (virtio, HD Audio, USB audio) — ✎ **`sound`** (I, C, P).

### Track K: Native C23 modules (after M4)
- **K1:** Kernel ELF64 linker (`mb_module_desc_t`, build interface hash, lease-based unload, `kldload`/`kldunload`/preloader) — ✎ **`module-linking`** (I, C). Exit test: load and unload a native C23 driver and filesystem under load.

### Track Z: ZFS
- **Z0:** Decision study for charter D6 (feature flags, `/dev/zfs` ioctls, permissive/clean-room sources vs OpenZFS `ckpi` cost).
- **Z1:** Read-only ZFS import verified by checksums against stock pools — ✎ **`zfs-read`** (P).
- **Z2:** Read-write ZFS scrubbing clean on stock after random power cuts — ✎ **`zfs-write`** (C, D).
- **Z3:** Unmodified root-on-ZFS boot with `zfs`, `zpool`, `bectl`.

### Track U (Desktop) & Track X (Darwin contract)
- **Track U:** Separate desktop repo over Otorongo; kernel owes `inotify` (M4), G1–G2, H1, and `rtprio`.
- **Track X (proposed, D16):** `lib/macho`, Darwin syscall/errno layer, 16 KiB ARM64 page contract, `services/mach` (semaphores then ports/messages), after M4 if approved.
