# Roadmap

*Draft of 2026-12-30.* What is built, in what order, and which low-level designs (LLDs) are written just-in-time before coding. This is the single source of truth for milestone state.

**Now: Track Z4 (ZFS-Lite Desktop Polish: `zfs send`/`recv`, native encryption) / Track C4–C6 (Crypto / Remaining GENERIC / `/usr/tests` Guarantee). Track Z3 (ZFS-Lite Control Plane, Native `zfs.ko`, and Root-on-ZFS Boot) completed on 2027-01-02 with [`docs/lld/zfs-control.md`](lld/zfs-control.md), `NV_ENCODE_NATIVE` nvlist & pool-create codecs (`lib/src/{nvlist,zfs_write}.c`), L5 typed control plane (`services/fs/zfs_ctl.c`), L6 `/dev/zfs` ioctl & 16-sysctl contract (`contract/zfs/`), native `zfs.ko` (`modules/zfs/zfs.c`), and Root-on-ZFS boot (`image/src/main.c`). Verified via `./mb check`, `./mb build` (3 ISAs, 0 warnings), `./mb test` (8/8 host ASan/UBSan suites including 64 `check/` models catching 68/68 planted bugs), 100,000 `fuzz_z3` runs, `./mb zfswritetest amd64`, and `./mb zfsctltest` (3 ISAs: native `zfs.ko` load/EBUSY/unload with `ledger_rem=0`, unmodified stock `zpool`/`zfs`/`top`/`sysctl`, stock FreeBSD 16 oracle SHA-256 + `zpool scrub -w` 0 errors + `zdb -c -b` 0 leaks, and unmodified `loader.efi` Root-on-ZFS boot + stock `bectl`).**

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
  M7 --> G4
  M4 --> K["K: modules"]
  M3 --> Z["Z: ZFS"]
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
| [**Z** ZFS](#track-z-zfs) | Z0 any time; Z1 after M3 | ZFS-Lite (D6 settled): contract measurement → read → write → root |

## Decisions due

D1–D16 (including D6 UFS2 first + clean-room ZFS-Lite, D7 native C23 AML, D12 performance bar, D14 native C23 DRM/GPU drivers, D15 clean-room NVIDIA Nova spec, and D16 out of scope) are all settled. No charter decisions remain open.

## M0: Foundations

**Goal.** Complete C23 engineering loop around a minimal kernel booted by `loader.efi`, plus the oracle harness and measured contract baselines.

| Step | Work | LLD first? | Status |
|---|---|---|---|
| 1 | **Repo, C23 cross-toolchain, probes, and build checks.** Clang 23 + LLD + CMake presets for `amd64`, `arm64`, `riscv64`; `mb_c_module` layer isolation; `raw-boundary.tsv`; `./mb` C23 front-door CLI; positive & negative C23 compiler probes | — | **Done (2026-12-27)** |
| 2 | ⚗ **Loader experiment.** Minimal C23 kernel image booted by stock `loader.efi` under EDK2 in QEMU on all three ISAs (`amd64`, `arm64`, `riscv64`), printing parsed `mb_boot_info_t` on serial console | — Experiment answered it | **Done (2026-12-27)** |
| 3 | **Oracle and comparison harness.** `./mb oracle` and `./mb compare` supporting shared read-only FreeBSD cache + full from-source `../freebsd-src` build, passing `tests/oracle/shell.sh` on 3 ISAs | — [14](design/14-verification.md) | **Done (2026-12-27)** |
| 4 | **Measure the contract.** `./mb measure` DTrace harness verified live in QEMU; `4ae5cb639ea4` baselines in [`docs/contract/`](contract/README.md) | — Tool + baseline data | **Done (2026-12-27)** |
| 5 | **ABI module and generators.** `./mb abi` & `./mb abi --check`: 377 verbatim FreeBSD headers in `contract/abi/freebsd/` (`IMPORTS.tsv`), 17,800+ FreeBSD-target `static_assert`s (`layout-{CLoader,CFreeBSD,CNetlink}.c`), `foundation/generated/mb_errno.h`, `contract/abi/generated/syscalls.{h,c}` (492 calls, D4 FreeBSD 14 cutoff), measured `ioctl` coverage check | ✎ [**`abi-import`**](lld/abi-import.md) (I) | **Done (2026-12-27)** |
| 6 | **Foundation library.** `mb_spinlock_t` (IRQ save/restore, `MB_GUARDED_BY`, `MB_SPIN_GUARD`), `mb_refcount_t`, `mb_late_t`, `mb_list_t`, `mb_ring_t`, bounded stack `mb_logf`, `MB_ABI_ZERO` copyout helper, `mb/mmio.h`, host ASan/UBSan + 4-thread tests, and 3-ISA in-kernel boot self-tests | ✎ [**`foundation`**](lld/foundation.md) (I) | **Done (2026-12-27)** |
| 7 | **Negative build-check verification.** Automated suite (`tests/test_build_checks.c` + 8 negative compiler probes) proving upward layer deps, zero-ceiling raw primitives, relative `#include`, misplaced `.S`, missing locks/power/contexts, float ops, and forbidden ELF symbols all fail | — [01](design/01-c23.md) | **Done (2026-12-27)** |

**Exit test.** *Passed on 2026-12-27:* `./mb test`, `./mb build`, `./mb boot` (all 3 ISAs: `MB_FOUNDATION_OK` + `MB_BOOT_OK`), and `./mb oracle tests/oracle/shell.sh` (all 3 ISAs).

## M1: Core kernel

**Goal.** L1 and L3 without devices or userland: memory, threads, timers, SMP, debugging, and the C23 model checker.

| Work | LLD first? | Status |
|---|---|---|
| Entry, traps, per-CPU layout, kernel virtual memory map per ISA | ✎ [**`kernel-layout`**](lld/kernel-layout.md) (I) | **Done (2026-12-27)** |
| Frame allocator, generic page-table walker over `arch/mmu.h`, TLB shootdown, UMA-style zones | ✎ [**`kernel-memory`**](lld/kernel-memory.md) (I, C) | **Done (2026-12-27)** |
| Threads, context switch, preemption, wait queues, priority inheritance, lock-rank checker, AP startup | ✎ [**`threads`**](lld/threads.md) (I, C) | **Done (2026-12-27)** |
| Static machine graph from ACPI fixed tables and FDT (no AML yet) | ✎ [**`machine-graph`**](lld/machine-graph.md) (I) | **Done (2026-12-27)** |
| Early console, panic, serial kernel debugger, crash dump + host dump reader (`./mb dump`) | — | **Done (2026-12-27)** |
| Interrupt controllers (LAPIC, GICv3, PLIC/SBI) and timers (HPET/LAPIC, ARM Generic, RV64 SBI) | — Public specs & FreeBSD source | **Done (2026-12-27)** |
| Stateless C23 model checker (`check/`) covering `threads` and `kernel-memory` with 9 planted bugs | — | **Done (2026-12-27)** |

**Exit test.** *Passed on 2026-12-27:* `./mb test` (7/7 host suites including 6 `check/` kernel concurrency models catching 9/9 planted bugs + `./mb dump` round-trip), `./mb build`, `./mb boot` (4/4 CPUs online on `amd64`, `arm64`, and `riscv64`, passing `normal` and `random-preempt+fail-inject` SMP passes with `MB_M1_OK` and `MB_BOOT_OK`).

## M2: First program

**Goal.** Run unmodified FreeBSD static binaries (`/rescue/init`, `/rescue/sh`).

| Work | LLD first? | Status |
|---|---|---|
| Syscall decode/authorize/encode path and tracing hooks | ✎ [**`syscall-path`**](lld/syscall-path.md) (I) | **Done (2026-12-27)** |
| Address spaces: `lib/maps`, VM objects, shadow chains, COW, `mmap`, faults | ✎ [**`address-spaces`**](lld/address-spaces.md) (C, P) | **Done (2026-12-27)** |
| Process tree, `fork`, `execve`, `exit`, `wait6`, basic signals & console TTY | ✎ [**`process-lifecycle`**](lld/process-lifecycle.md) (C) | **Done (2026-12-27)** |
| Vnode layer, path lookup, descriptors, mounts | ✎ [**`vnode-layer`**](lld/vnode-layer.md) (I, C) | **Done (2026-12-27)** |
| `lib/elf`, `lib/archive` (tar), `lib/signals`, `tmpfs`, `devfs`, shared page (`sigcode` + `vdso_timekeep`), `kenv`, basic `sysctl`, dynamic `PT_INTERP` (`ld-elf.so.1`) | — | **Done (2026-12-27)** |

**Exit test.** *Passed on 2026-12-27:* `./mb test` (8/8 host suites including `lib_core_unit` and 9 `check/` kernel concurrency models catching 12/12 planted bugs), `./mb boot` (M1 4-CPU SMP selftests preserved), `./mb compare tests/oracle/shell.sh` (exact 115-byte match on `amd64`, `arm64`, `riscv64`), `./mb compare tests/oracle/diff_calls.sh` (exact 298-byte match on `amd64`, `arm64`, `riscv64` covering VFS errnos, hardlinks/symlinks, `#!` scripts, `trap USR1` via `sigcode`/`sigreturn`, COW `fork`, 4-CPU background jobs, pipes, and `umask`), and `./mb interactive` (automated `init -s` typed `/rescue/sh` session with backspace editing and `Ctrl-C` `SIGINT` on `amd64`, `arm64`, `riscv64`).

## M3: Disks and files

**Goal.** First zero-raw drivers under leases and a crash-consistent UFS2 root filesystem.

| Work | LLD first? | Status |
|---|---|---|
| Leases, `mb_gate_t`, ledger, ten-step ending (built and model-checked before first driver) | ✎ [**`leases`**](lld/leases.md) (I, C) | **Done (2026-12-27)** |
| Device memory views, `mb_dma_map_t`, bounce buffers, quarantine | ✎ [**`device-memory`**](lld/device-memory.md) (I, D) | **Done (2026-12-27)** |
| PCI, MSI/MSI-X + INTx fallback, `virtio-blk`, `virtio-rng` | — | **Done (2026-12-27)** |
| Storage graph (GEOM): tasting, GPT/MBR, labels, `md`, orphan/spoil, `kern.geom.confxml` | ✎ [**`storage-graph`**](lld/storage-graph.md) (I, C) | **Done (2026-12-27)** |
| Page cache, read-ahead, write-back, `fsync`, page daemon shrinkers | ✎ [**`page-cache`**](lld/page-cache.md) (C, D) | **Done (2026-12-27)** |
| Epoch/SMR lock-free reclamation and name cache | ✎ [**`reclamation`**](lld/reclamation.md) (I, C) | **Done (2026-12-27)** |
| UFS2 (format in `lib/ufs`, ordered metadata + CRC32C check-hashes + exact frags + SU+J) and `msdosfs` | ✎ [**`ufs`**](lld/ufs.md) (D, P) | **Done (2026-12-27)** |

**Exit test.** *Passed on 2026-12-27:* `./mb check` (zero raw-boundary lines in `lib/`, `machine/`, `drivers/`, `services/`, `contract/syscall/`), `./mb test` (8/8 host ASan/UBSan suites including 12 `check/` models catching 15/15 planted bugs), `./mb boot`, `./mb compare tests/oracle/shell.sh`, `./mb compare tests/oracle/diff_calls.sh`, `./mb interactive` (all running off GPT+UFS2 root on `virtio-blk` across `amd64`, `arm64`, `riscv64`), and `./mb disktest` on all 3 ISAs (50,000 `libFuzzer` + ASan/UBSan parser runs; 4-CPU forced `vtbd0` unbind under active I/O emptying the lease ledger + `md0` + `virtio-rng`; bidirectional UFS2 + SU+J + `msdosfs` + stock FreeBSD `fsck_ffs -f -n` round-trip; random QEMU power-cut survival passing stock `fsck_ffs -p` and `fsck_ffs -f -n`).

## M4: Multi-user

**Goal.** Unmodified FreeBSD image boots to multi-user login.

| Work | LLD first? | Status |
|---|---|---|
| Full signals, job control, sessions, terminals, PTYs | ✎ [**`signals-and-terminals`**](lld/signals-and-terminals.md) (C, P) | **Done (2026-12-28)** |
| `kqueue`, `poll`, `select`, and `inotify` | ✎ [**`kqueue`**](lld/kqueue.md) (I, C) | **Done (2026-12-28)** |
| `umtx` and `libthr` multithreading (with FPU/SIMD switch & atomic user CAS) | ✎ [**`umtx`**](lld/umtx.md) (C) | **Done (2026-12-28)** |
| `sysctl` tree projections (`kinfo_*`, `dev.*`, `hw.bus.*`, `vm.*`, `net.*`, stable opaque IDs) | ✎ [**`sysctl-projection`**](lld/sysctl-projection.md) (I) | **Done (2026-12-28)** |
| Credentials, `mb_authorize`, Capsicum rights, visibility iterators | ✎ [**`authorization`**](lld/authorization.md) (I) | **Done (2026-12-28)** |
| Socket layer, UNIX-domain sockets (`SCM_RIGHTS` mark-and-sweep cycle GC) | ✎ [**`sockets`**](lld/sockets.md) (I, C) | **Done (2026-12-28)** |
| Dynamic linking (`rtld`), `rc`, `getty`, `devd`, `lo0` loopback + `AF_ROUTE`/`NETLINK_ROUTE`/ioctl, `kld*` built-in reporting, POSIX/SysV IPC, `flock`, `ptrace`/`ktrace` | — | **Done (2026-12-28)** |

**Exit test.** *Passed on 2026-12-28:* `./mb check`, `./mb test` (8/8 host ASan/UBSan suites including 15 `check/` models catching 18/18 planted bugs), `./mb build`, `./mb boot`, `./mb compare tests/oracle/shell.sh`, `./mb compare tests/oracle/diff_calls.sh`, `./mb interactive`, `./mb disktest`, and `./mb multiuser` on `amd64`, `arm64`, and `riscv64` (unmodified stock FreeBSD 16.0-CURRENT image boots to `login:`, `root` login runs `sysctl`, `ps`, `top`, `procstat`, `mount`, `gpart show`, `devinfo`, `dmesg`, `kldstat`, `ifconfig lo0`, `sockstat`, `script`, `su`, the 11-group cross-compiled M4 C suite, and unmodified `tests/sys/kern/pipe/{pipe_ino_test,pipe_wraparound_test}` matching stock FreeBSD oracle byte-for-byte, and clean `halt -p` passes stock `fsck_ffs -f -n` with zero warnings).

## M5: Network

**Goal.** Networking configures via DHCP and installs packages via `pkg`.

| Work | LLD first? | Status |
|---|---|---|
| `mb_packet_t`, external/unmapped storage, offloads, `lib/netparse` | ✎ [**`packets`**](lld/packets.md) (I, P) | **Done (2026-12-28)** |
| `mb_netstack_t` instances, interfaces, routes, neighbours, routing socket + netlink projections | ✎ [**`interfaces-and-routes`**](lld/interfaces-and-routes.md) (I, C) | **Done (2026-12-28)** |
| TCP (`lib/tcp`, NewReno/CUBIC) | ✎ [**`tcp`**](lld/tcp.md) (C, P) | **Done (2026-12-28)** |
| IPv4, IPv6, ICMPv4/v6, ARP/NDP+SLAAC, UDPv4/v6, raw sockets, zero-raw `virtio-net` (`vtnet0`), clonable `/dev/bpf` + BPF VM | — | **Done (2026-12-28)** |

**Exit test.** *Passed on 2026-12-28:* `./mb check` (zero raw-boundary violations), `./mb test` (8/8 host ASan/UBSan suites including `lib/netparse`, `lib/tcp`, and 18 `check/` models catching 21/21 planted bugs), `./mb build`, `./mb boot`, `./mb compare`, `./mb interactive`, `./mb disktest`, `./mb multiuser`, and `./mb nettest` across `amd64`, `arm64`, and `riscv64` (50,000 `libFuzzer` runs on `fuzz_net` with 0 crashes/UB/leaks; 100% oracle parity on stock `dhclient`, `ping`, `ping6`, `netstat -rn -4`, `arp -an`, `ndp -an`, `fetch`, `pkg bootstrap -y`, `pkg install -y mbhello`, `tcpdump`, M5 C network suite, and unmodified FreeBSD `/usr/tests/sys/{netinet/socket_afinet,netinet6/udp6}`; forced `vtnet0` unbind under active TCP traffic emptying the lease ledger; and bidirectional 128 KiB CUBIC + NewReno TCP echo between ModernBSD and stock FreeBSD GENERIC across a deterministic 5% loss + 5% reorder L2 bridge on all 3 ISAs).

## M6: First metal

**Goal.** Real hardware bring-up on Orange Pi 6 Plus (Sky1, ARM64) and X870E (x86-64), plus first valid benchmarks.

| Work | LLD first? | Status |
|---|---|---|
| Native C23 ACPI AML interpreter (Charter D7 settled) | ✎ [**`aml`**](lld/aml.md) (D) | **Done (2026-12-28)** |
| IOMMU backends: SMMUv3 (`IORT`), AMD-Vi (`IVRS`), Intel VT-d (`DMAR`) | ✎ [**`iommu`**](lld/iommu.md) (I, C, D) | **Done (2026-12-28)** |
| USB 3.0 xHCI, hubs, HID boot keyboards (`ukbd0`), BOT/SCSI mass storage (`da0`) | ✎ [**`usb`**](lld/usb.md) (I, C) | **Done (2026-12-28)** |
| CPU classes & energy/fairness scheduler policy (`lib/sched`) | ✎ [**`scheduler`**](lld/scheduler.md) (C, P) | **Done (2026-12-28)** |
| NVMe (`nda`), Intel `e1000e`/`igb`/`igc`, Realtek `rge`, SDHCI (`mmcsd0`), UARTs, GPIO, DW-I²C, minimal SCMI v2.0 peer, interleaved benchmarks (`docs/benchmarks/m6-baseline.md`), flashable UEFI metal images (`./mb metalimg`, `docs/bringup/m6-first-metal.md`) | — | **Done (2026-12-28)** |

**Exit test.** *Passed on 2026-12-28:* `./mb check` (zero raw-boundary violations), `./mb test` (8/8 host ASan/UBSan suites including `lib/aml`, `lib/sched`, and 21 `check/` models catching 24/24 planted bugs), `./mb build` (3 ISAs, 0 warnings), `./mb boot`, `./mb compare`, `./mb interactive`, `./mb disktest`, `./mb multiuser`, `./mb nettest`, `./mb metaltest` across `amd64` (Intel VT-d + AMD-Vi), `arm64` (ARM SMMUv3), and `riscv64` (FDT) (50,000 `libFuzzer` runs on `fuzz_m6`; NVMe root `nda0` + secondary `nda1`; Intel `e1000e` `em0` DHCP/ping/ping6/fetch/`pkg install mbhello`; USB 3.0 `xhci0` + `ukbd0` live HMP `sendkey` + `da0` R/W; SDHCI `mmcsd0` R/W; live ACPI AML; `pciconf -l`/`devinfo`/`gpart show`; forced `nvme1`/`xhci0` unbind emptying the lease ledger), `./mb bench` interleaved baseline saved in [`docs/benchmarks/m6-baseline.md`](benchmarks/m6-baseline.md), and `./mb metalimg` flashable UEFI GPT images built cleanly for all 3 ISAs (documented in [`docs/bringup/m6-first-metal.md`](bringup/m6-first-metal.md)).

## M7: Power proof

**Goal.** Idle islands power off; unified thermal budget governs all engines; charter D12 enforced.

| Work | LLD first? | Status |
|---|---|---|
| Power islands, recipes, holds, break-even timers, rollback on Sky1 SCMI | ✎ [**`islands`**](lld/islands.md) (I, C, D) | **Done (2026-12-30)** |
| Performance domains, sensors, thermal groups, fan actuators, emergency trip | ✎ [**`thermal-budget`**](lld/thermal-budget.md) (D) | **Done (2026-12-30)** |
| CPU idle states (C1/C2/C3), P-state frequency scaling, `/dev/acpi`, `kern.cp_time(s)`, stock `powerd(8)` integration, Charter D12 kernel hot-path optimization & enforcement | — | **Done (2026-12-30)** |

**Exit test.** *Passed on 2026-12-30:* `./mb check` (zero raw-boundary violations), `./mb test` (8/8 host ASan/UBSan suites including `lib/power` and 24 `check/` models catching 27/27 planted bugs), `./mb build` (3 ISAs, 0 warnings), `./mb powertest` across `amd64`, `arm64`, and `riscv64` (50,000 `libFuzzer` runs on `fuzz_m7` with 0 crashes/UB/leaks; 7/8 idle islands OFF at idle; demand wake & break-even auto power-down; step-2 failure reverse rollback & recovery; synthetic multi-engine thermal load strictly obeying `allocated_mw <= group_budget_mw` with 85% fan, 25 ms adaptive polling, and immediate scheduler thermal throttling; critical 97°C emergency latch; C1/C2/C3 residency; unmodified stock FreeBSD `powerd(8)` running live; and clean `halt -p` island quiescing), `./mb bench --enforce` passing 21/21 Charter D12 checks on all 3 ISAs (with full methodological disclosure in [`docs/benchmarks/m7-d12.md`](benchmarks/m7-d12.md)), bring-up report in [`docs/bringup/m7-power-proof.md`](bringup/m7-power-proof.md), and full regressions (`./mb boot`, `./mb disktest`, `./mb multiuser`, `./mb nettest`, `./mb metaltest`, `./mb metalimg`) passing across all 3 ISAs.

## M8: Heterogeneous proof

**Goal.** Zero-copy multi-engine pipeline under one thermal budget (with Track G1–G4).

| Work | LLD first? | Status |
|---|---|---|
| Track G1: Native DRM core + UEFI GOP firmware framebuffer (`simpledrm`) + `vt(4)` hand-over | ✎ [**`drm-core`**](lld/drm-core.md) (I) | **Done (2026-12-30)** |
| Track G2: `mb_buffer_t`, `mb_fence_t`/`mb_fence_signal_ctx_t`, `mb_ww_mutex_t`, `dma-buf`, `sync_file`, syncobjs, PCI `virtio_gpu` (2D + Venus) | ✎ [**`drm-buffers`**](lld/drm-buffers.md) (I, C) | **Done (2026-12-30)** |
| Track G3: Sky1 display chain aggregate (`sky1_dpu` + DP TX + USB-C PHY + panel + backlight) & seamless GOP hand-over | ✎ [**`display-chain`**](lld/display-chain.md) (I, C) | **Done (2026-12-30)** |
| Track G4: Arm Mali-G720 CSF GPU driver (`panthor`) under `gpu-mali` island & unified thermal budget | ✎ [**`panthor`**](lld/panthor.md) (C, D) | **Done (2026-12-30)** |
| Userspace interface for hardware video codecs (`/dev/media/vpu0`) and NPUs (`/dev/accel/npu0`) + Sky1 Linlon VPU & Zhouyi NPU zero-copy fence pipeline under one thermal group | ✎ [**`media-interface`**](lld/media-interface.md) (I) | **Done (2026-12-30)** |

**Exit test.** *Passed on 2026-12-30:* `./mb check` (zero raw-boundary violations), `./mb test` (`abi --check`, 4 positive × 3 ISAs + 9 negative compiler probes including `probe_neg_sleep_in_fence.c`, 8/8 host ASan/UBSan suites including `lib/accel`, and 28 `check/` models catching 31/31 planted bugs), `./mb build` (3 ISAs, 0 warnings), `./mb heterotest` across `amd64`, `arm64`, and `riscv64` (50,000 `fuzz_m8` runs; live `virtio_gpu`, `sky1_dpu`, `panthor`, `sky1-linlon-vpu`, `sky1-zhouyi-npu`; `PRIME` `dma-buf` + `sync_file` + `mmap` + `SCM_RIGHTS` + `kqueue` `EVFILT_READ` + `SYNC_IOC_MERGE`; 12-frame zero-copy VPU → Mali GPU → Display DPU + NPU pipeline with `cpu_copy_bytes == 0`; graceful thermal degradation under tight 5000 mW / 83°C cap obeying `allocated_mw <= budget_mw`; idle break-even island power-down; live open-FD mid-stream single-engine unbind of `vpu`, `gpu`, `disp` returning `ENXIO` with `ledger_rem == 0` and 0 leaked buffers/fences), bring-up report in [`docs/bringup/m8-heterogeneous-proof.md`](bringup/m8-heterogeneous-proof.md), and full regressions passing across all 3 ISAs.

## M9: RISC-V metal

**Goal.** Bare-metal RISC-V bring-up on Orange Pi RV2 (SpacemiT K1, no IOMMU) and Banana Pi BPI-SM10 (SpacemiT K3, AIA + asymmetric harts), with full DMA safety for devices without an IOMMU.

| Work | LLD first? | Status |
|---|---|---|
| Non-IOMMU DMA isolation policy, low-RAM cache-line bounce pool, `Zicbom` cache sync, checked Step 5 isolation -> Step 6 frame quarantine + ceiling, RISC-V IOMMU backend | ✎ [**`devices-without-iommu`**](lld/devices-without-iommu.md) (D) | **Done (2026-12-31)** |
| SpacemiT K1 (Orange Pi RV2) & K3 (BPI-SM10) FDT profiles, per-hart RISC-V ISA + asymmetric scheduler steal-guard, `Sstc`, AIA (`APLIC`+`IMSIC`), XScale UART, APMU clock/reset, K1 EMAC, K3 DWMAC 5.40a, K1/K3 SDHCI quirks, flashable NVMe + SDHCI UEFI images (`docs/bringup/m9-riscv-metal.md`) | — | **Done (2026-12-31)** |

**Exit test.** *Passed on 2026-12-31:* `./mb check` (zero raw-boundary escapes in L2/L4/L5/non-ABI L6), `./mb build` (3 ISAs, 0 warnings), `./mb test` (396 ABI headers, 4×3 positive + 9 negative probes, 8/8 host ASan/UBSan suites including SpacemiT K1/K3 FDTs, `lib/dma_safety`, and **49 `check/` models catching 53/53 planted bugs**), 50,000 `fuzz_m9` runs, `./mb rvmetaltest` passing across `riscv64` (Pass 1 PLIC non-IOMMU Orange Pi RV2 parity + Pass 2 AIA APLIC SpacemiT K3 parity, both with live `Zicbom=1`, `Sstc=1`, `asym_sched_ok=1`, quarantine + `ENOSPC` ceiling, SDHCI+NVMe I/O, and clean `halt -p`), `amd64`, and `arm64`, `./mb metalimg riscv64` generating flashable NVMe + SDHCI UEFI GPT images, and full regressions passing (documented in [`docs/bringup/m9-riscv-metal.md`](bringup/m9-riscv-metal.md)).

## M10: Remaining boards

**Goal.** Bare-metal support across the five remaining charter boards: Dell OptiPlex 3060 Micro, Z690 build server (USB boot only — shared host), Radxa Dragon Q8B (Qualcomm SC8280XP), StarFive VisionFive 2 (JH7110), and Mac Pro 6,1 (dual GPU + CPU shared heatsink thermal proof).

| Work | LLD first? | Status |
|---|---|---|
| Qualcomm SC8280XP services (`lib/qcom`, `drivers/src/qcom.c`): Command DB, RPMh Apps RSC DRV2 + VRM 16-byte collision guard + `"qcom-rpmh"` peer, TrustZone SCM SMC64 6-arg conduit & PAS, TCSR mutex, SMEM v12, GLINK native transport, EPSS Silver/Gold DVFS, TSENS v2, Toshiba TC956x 2.5GbE | ✎ [**`qualcomm-services`**](lld/qualcomm-services.md) (I, C, D) | **Done (2026-12-31)** |
| OptiPlex 3060 (`ahci.c` SATA-in-RAID `ada0` + RTL8168 `re0`), Z690 build server (hybrid P/E CPUID `0x1A` + serialized USB BOT `ufs:da0p2` boot image), VisionFive 2 (`jh7110.c` S7 hart 0 skip, SiFive L2 CCache flush64 hook + uncached alias, PMU domains 0/1 guard, 1500 MHz PMIC voltage interlock), Mac Pro 6,1 (`asmc.c` live bounded Apple SMC + unified Xeon E5 v2 + 2× FirePro D700 + single SMC fan thermal core + mandatory shutdown auto-fan restore + Broadcom `bge`) | — | **Done (2026-12-31)** |

**Exit test.** *Passed on 2026-12-31:* `./mb check` (zero raw-boundary escapes in L2/L4/L5/non-ABI L6), `./mb build` (3 ISAs, 0 warnings), `./mb test` (396 ABI headers, 4×3 positive + 9 negative probes, 8/8 host ASan/UBSan suites including **52 `check/` models catching 56/56 planted bugs**), 50,000 `fuzz_m10` runs, `./mb m10test` passing across `amd64` (Pass 1 live ICH9-AHCI `ada0` R/W + 10-step unbind, USB `da0` R/W, live QEMU `isa-applesmc` `hw_present=1 key_count=2`, Dragon Q8B QCom, VisionFive 2 JH7110, Mac Pro 6,1 dual-D700 thermal core proof + Pass 2 Z690 USB-only `ufs:da0p2` boot with untouched host NVMe), `arm64`, and `riscv64`, `./mb metalimg` building all 7 flashable UEFI GPT images, and full regressions passing (documented in [`docs/bringup/m10-remaining-boards.md`](bringup/m10-remaining-boards.md)).

## M11: Development machine

**Goal.** Bare-metal support and full self-hosted ModernBSD development workflow on the ASRock B650E Taichi Lite + AMD Ryzen 7 9700X desktop (RTX 5070 Ti + integrated Granite Ridge Radeon 610M), booted safely from a separate test disk with all internal host NVMe/SATA drives kernel-locked read-only.

| Work | LLD first? | Status |
|---|---|---|
| Full 256-bus on-demand PCIe ECAM scan & dynamic `.ko` PCI match fix (`pci.c`), Granite Ridge `1002:13c0` (`amdgpu.ko`), NVIDIA Blackwell `GB203` (`10de:2c05`) / Ada `AD104` clean-room BOOT_42/BAR/FSP validator preserving UEFI GOP `simpledrm`, Realtek Killer E3000 (`10ec:3000`) + XID (`rge.c`), multi-unit `hdac0..3` & `xhci0..7`, ITE IT8689E/IT87952E Super I/O EC monitor (`b650e.c`, `lib/m11_dev`), AMD Zen 5 CPUID + ASRock B650E board profile, GEOM `hw.block.protect_internal=1` irreversible `EROFS` latch, FreeBSD `amd64` `mcontext_t` / `getcontext`/`swapcontext` ABI fix, self-hosted `./mb devtest` & `modernbsd-amd64-b650e-dev.img` | — | **Done (2026-12-31)** |

**Exit test.** *Passed on 2026-12-31:* `./mb check` (zero raw-boundary escapes in L2/L4/L5/non-ABI L6), `./mb build` (3 ISAs, 0 warnings), `./mb test` (396 ABI headers, 4×3 positive + 9 negative probes, 8/8 host ASan/UBSan suites including **54 `check/` models catching 58/58 planted bugs**), 50,000 `fuzz_m11` runs, `./mb devtest` passing across `amd64` (AMD-Vi), `arm64` (SMMUv3), and `riscv64` (FDT) (separate test disk `nda1p2` with internal host NVMe `nda0` kernel-locked `EROFS` and verified 100% byte-identical post-shutdown, `hw.b650e.selftest`, USB `da0` R/W, `hdac0`/`pcm0`, `kldload`/`kldunload amdgpu.ko` preserving GOP, native `mb-check` catching injected violation + `diff`/`patch -R`, parallel stock `make -j4` running native `mb-check` + 4-thread `libthr` `mb-test-foundation` + all 54 `check/` concurrency models natively inside ModernBSD, `dhclient`/`fetch`/`pkg`/`pfctl`/`jail`, and clean `halt -p`), `./mb metalimg` building all 8 flashable UEFI GPT images (incl. `modernbsd-amd64-b650e-dev.img`), and full regressions passing (documented in [`docs/bringup/m11-dev-machine.md`](bringup/m11-dev-machine.md)).

## Parallel tracks

### Track C: Contract breadth (after M5)
- **C1:** Jails + per-jail VNET (`mb_netstack_t`, hierarchical prisons, FreeBSD 15/16 jail descriptors, dynamic `security.jail.param.*` + `kern.features.*` sysctls, `epair` + `SIOCSIFVNET`/`SIOCSIFRVNET`, VFS root confinement, unmodified stock `jail`/`jls`/`jexec`/`ifconfig`/`ping`/`ps`) — ✎ [**`jails`**](lld/jails.md) (C) — **Done (2026-12-30)** (verified via `./mb jailtest` on `amd64`, `arm64`, `riscv64`: 50,000 `fuzz_c1` runs, 40 `check/` models / 44 planted bugs, full C17 `libjail`/VNET/epair suite + stock FreeBSD utilities; report in [`docs/bringup/track-c1-jails.md`](bringup/track-c1-jails.md)).
- **C2:** Audit (OpenBSM v11 trail writer + clonable `/dev/auditpipe` + `AUDITPIPE_*` ioctls), MAC framework + 4 base policies (`mac_biba`, `mac_bsdextended`/`ugidfw`, `mac_seeotheruids`, `mac_portacl`, dynamic `security.mac.*` sysctls), `rctl`/`racct` live accounting & enforcement, and unmodified stock `praudit`/`auditreduce`/`getpmac`/`setpmac`/`getfmac`/`setfmac`/`ugidfw`/`ps`/`rctl` — ✎ [**`security-controls`**](lld/security-controls.md) (C) — **Done (2026-12-30)** (verified via `./mb sectest` on `amd64`, `arm64`, `riscv64`: 50,000 `fuzz_c2` runs, 43 `check/` models / 47 planted bugs, full C17 API/enforcement suite + unmodified stock FreeBSD utilities; report in [`docs/bringup/track-c2-security.md`](bringup/track-c2-security.md)).
- **C3:** `pf` (per-VNET stateful firewall, tables, transactional rulesets, stateful IPv4 NAT/RDR, Generic Netlink `"pfctl"` + `/dev/pf`), `if_bridge` (L2 switching + FDB), `if_vlan` (802.1Q/QinQ), `if_epair`, clonable `/dev/tun*`/`/dev/tap*` (`if_tuntap`), `if_lagg` (failover/roundrobin/loadbalance/LACP/broadcast), and unmodified stock `pfctl(8)`/`ifconfig(8)`/`jail(8)`/`ping(8)` — ✎ [**`pf`**](lld/pf.md) (C, P) — **Done (2026-12-31)** (verified via `./mb pftest` on `amd64`, `arm64`, `riscv64`: 50,000 `fuzz_c3` runs, 46 `check/` models / 50 planted bugs, full C17 `/dev/tun`+`/dev/tap`+`/dev/pf` suite + unmodified stock `ifconfig`/`pfctl` across VNET jails; report in [`docs/bringup/track-c3-pf-viface.md`](bringup/track-c3-pf-viface.md)).
- **C4:** Crypto framework (✎ **`crypto`** I, D), GELI, IPsec, kTLS, WireGuard.
- **C5:** Remaining `GENERIC` items (NFS, FUSE, extra GEOM classes, SCTP) — built or finalized on omission list.
- **C6:** **The guarantee:** full `/usr/tests` matches oracle baseline minus omissions; FreeBSD builds itself on ModernBSD.

### Track G: Graphics (Done 2026-12-31 — G1–G8 Complete)
- **G1:** Native DRM display core + UEFI firmware framebuffer + `vt(4)` hand-over — ✎ [**`drm-core`**](lld/drm-core.md) (I) — **Done (2026-12-30)**.
- **G2:** Buffers, fences, syncobjs, `dma-buf`, `sync_file`, virtio-gpu (2D + 3D/Venus) — ✎ [**`drm-buffers`**](lld/drm-buffers.md) (I, C) — **Done (2026-12-30)**.
- **G3:** Sky1 display chain (DPU + DP TX + PHY + panel + backlight) — ✎ [**`display-chain`**](lld/display-chain.md) (I, C) — **Done (2026-12-30)**.
- **G4:** Mali-G720-Immortalis CSF (`panthor`, full Panthor 1.6 UAPI, Sky1 5-step power sequence, 4-level LPAE MMU, `mali_csffw.bin`, 50 ms idle autosuspend, 10 ms turn scheduler, 5 s watchdog, hang recovery, `panthor.ko`) — ✎ [**`panthor`**](lld/panthor.md) (C, D) — **Done (2026-12-30)** (verified via `./mb panthtest` on `amd64`, `arm64`, `riscv64`: 50,000 `fuzz_g4` runs, 34 `check/` models / 38 planted bugs, full `pt_job` suite + dynamic `panthor.ko` load/unload; report in [`docs/bringup/track-g4-panthor.md`](bringup/track-g4-panthor.md)).
- **G5:** Radeon RDNA2 (Raphael `1002:164e`, Navi 22 `1002:73df`) & Southern Islands (Tahiti XT / Mac Pro 6,1 FirePro D700 `1002:6798`), native `amdgpu` 3.64.0 UAPI, 4-level/2-level GPUVM, Near/Far VRAM allocator, PM4/SDMA5/SI-DMA, `amdsync` syncobj/sync_file/timeline, ring & chip reset recovery, Mac Pro 6,1 `plimit` DPM clamping, `amdgpu.ko`, and Layer 3 dynamic lease-backed sysctl registry (`core/exec/sysctl.c`) — ✎ [**`radeon`**](lld/radeon.md) (D) — **Done (2026-12-30)** (verified via `./mb radtest` on `amd64`, `arm64`, `riscv64`: 50,000 `fuzz_g5` runs, 36 `check/` models / 40 planted bugs, full RDNA2 + SI + `amdsync` + `amdhang` + `plimit` suite + dynamic `amdgpu.ko` load/unload; report in [`docs/bringup/track-g5-radeon.md`](bringup/track-g5-radeon.md)).
- **G6:** Adreno 690 (`msm` v1.13.0, GPUCC/SMMUv2/GMU HFI v2/OOB/IFPC fenced writes/4-ring PM4 & preemption/Zap PAS 13) & SC8280XP MDSS v8.1 display (DPU1/widebus/DP AUX+LT+TU/`DISP_CC` `M/N/D`/QMP V5 Combo PHY, `msm.ko`) — ✎ [**`adreno`**](lld/adreno.md) (C) — **Done (2026-12-31)** (verified via `./mb adrentest` on `amd64`, `arm64`, `riscv64`: 50,000 `fuzz_g6` runs, 56 `check/` models, full `msm` v1.13.0 + `VM_BIND` + MDSS KMS suite + dynamic `msm.ko` load/unload; report in [`docs/bringup/track-g6-adreno.md`](bringup/track-g6-adreno.md)).
- **G7:** NVIDIA Ada Lovelace (`AD104`, RTX 4070) & Blackwell (`GB203`, RTX 5070 Ti) via `../chinese-wall/specs/nvidia-nova` only (Charter D15 settled 2026-12-31: dual-generation GSP-RM bootstrap/teardown, VBIOS/FWSEC/Booter + FSP EMEM/MCTP COT v2, `.tlv`/Radix-3, 129-page `GspMem` RPC/Sequencer, GIN interrupts, PRAMIN, MMU v2/v3, TLB flush, BAR1 VMM, `nova-drm` v0.0.0 UAPI preserving UEFI GOP, `nova.ko`) — ✎ [**`nvidia`**](lld/nvidia.md) (D) — **Done (2026-12-31)** (verified via `./mb novatest` on `amd64`, `arm64`, `riscv64`: 50,000 `fuzz_g7` runs, **58 `check/` models catching 62/62 planted bugs**, full dual-generation `nova-drm` suite + dynamic `nova.ko` load/unload; report in [`docs/bringup/track-g7-nvidia-nova.md`](bringup/track-g7-nvidia-nova.md)).
- **G8:** Intel Gen 9.5 (`i915`, UHD Graphics 630 `8086:3e91`, Coffee Lake / Kaby Lake Gen 9.5), native `i915` 1.6.0 UAPI, GGTT handover, 4-level 48-bit PPGTT, OpRegion/VBT parser, Skylake/Gen 9.5 892-block watermarks & HDMI WRPLL, strict BCS copy-engine command checker & immutable shadow batch, 4-engine execlist priority queue (`RCS0`/`BCS0`/`VCS0`/`VECS0`), RPS governor, manual RC6 sleep, HDA audio bridge, hang recovery & 3-hang context ban, dynamic lease-backed `dev.drmn.*` sysctls, and `i915kms.ko` — ✎ [**`i915`**](lld/i915.md) (C, P) — **Done (2026-12-30)** (verified via `./mb i915test` on `amd64`, `arm64`, `riscv64`: 50,000 `fuzz_g8` runs, 38 `check/` models / 42 planted bugs, full `i915` UAPI + BCS checker + KMS/CRC + hang/ban suite + dynamic `i915kms.ko` load/unload; report in [`docs/bringup/track-g8-i915.md`](bringup/track-g8-i915.md)).

### Track H: Input and sound (Done 2026-12-30)
- **H1:** `/dev/input` + virtio keyboard/pointer (`virtio-keyboard`, `virtio-mouse`, `virtio-tablet`, `virtio-multitouch`) — ✎ [**`input`**](lld/input.md) (I, C) — **Done (2026-12-30)**.
- **H2:** USB HID (keyboards, mice, touchpads/tablets, game controllers under xHCI) — **Done (2026-12-30)**.
- **H3:** `/dev/dsp`, `/dev/mixer`, `/dev/sndstat` + integer vchan mixer (`virtio-sound`, Intel HD Audio `hdac`, USB Audio Class `uaudio`) — ✎ [**`sound`**](lld/sound.md) (I, C, P) — **Done (2026-12-30)** (verified via `./mb avtest` on `amd64`, `arm64`, `riscv64`; report in [`docs/bringup/track-h-input-sound.md`](bringup/track-h-input-sound.md)).

### Track K: Native C23 modules (Done 2026-12-30)
- **K1:** Kernel ELF64 `ET_DYN` linker (`mb_module_desc_t`, build-time 64-bit `MB_MODULE_ABI_HASH`, strict W^X + 3-ISA I-cache sync, curated `.mb_ksymtab`, lease-based unload, `kldload`/`kldunload`/`kldstat`/`kldsym`/stock `loader.efi` preloader, dynamic PCI/cdev/VFS registries, `mb_c_kmodule()` CMake helper) — ✎ [**`module-linking`**](lld/module-linking.md) (I, C) — **Done (2026-12-30)** (verified via `./mb modtest` on `amd64`, `arm64`, `riscv64`: 50,000 `fuzz_k` runs, `loader.efi` preload, ABI hash `ENOEXEC` rejection, cross-module symbol resolution & `EBUSY` dep protection, and 4-thread live load/unload of native C23 driver and `mbfs` filesystem with `ledger_rem == 0`; report in [`docs/bringup/track-k-modules.md`](bringup/track-k-modules.md)).

### Track Z: ZFS (ZFS-Lite — D6 Settled 2026-12-31)
- **Z0:** Charter D6 settled on [**`ZFS-Lite`**](roadmap/ZFS-Lite.md) and live FreeBSD 16 (`4ae5cb639ea4`) desktop ZFS contract measured via `./mb measure --zfs` (3,555 DTrace lines: 26 `/dev/zfs` ioctls, 16 sysctls incl. all 11 `kstat.zfs.misc.arcstats.*`, and active feature flags) in [`docs/contract/zfs-desktop.tsv`](contract/zfs-desktop.tsv) — **Done (2026-12-31)**.
- **Z1:** Read-only ZFS-Lite import (`lib/nvlist`, `lib/zfs`, `lib/src/zfs_zstd.c`, `services/fs/zfs.c`, `MB_BIO_DELETE`/`MB_BLK_DISCARD` prep) verified by exact SHA-256 parity against real stock FreeBSD 16 pools — ✎ [**`zfs-read`**](lld/zfs-read.md) (P) — **Done (2026-12-31)** (verified via `./mb zfstest` on `amd64`, `arm64`, `riscv64`: 100,000 `fuzz_z1` runs, **59 `check/` models catching 63/63 planted bugs**, 16/16 SHA-256 parity across LZ4/ZSTD/OFF, Fletcher-4/SHA-256/BLAKE3, embedded BP, 220-entry FatZAP, symlink, hardlink, `.zfs/snapshot/s1`, clone, `mmap`+`EROFS`, and corrupted-leg mirror self-healing failover; report in [`docs/bringup/track-z1-zfs-read.md`](bringup/track-z1-zfs-read.md)).
- **Z2:** Read-write ZFS-Lite scrubbing clean on stock after random power cuts (`lib/src/zfs_write.c`, `VIRTIO_BLK_T_DISCARD`, `services/fs/{zfs_priv.h,zfs_txg.c,zfs.c}`) — ✎ [**`zfs-write`**](lld/zfs-write.md) (C, D) — **Done (2026-12-31)** (verified via `./mb zfswritetest` on `amd64`, `arm64`, `riscv64`: 100,000 `fuzz_z2` runs, **62 `check/` models catching 66/66 planted bugs**, bidirectional stock FreeBSD 16 SHA-256 parity + `zpool scrub -w` 0 errors + `zdb -c -b` 0 leaks across single/mirror/FatZAP/`mmap`/Z2a+Z2b ZIL/snapshot/clone/self-heal/TRIM, 2-round `SIGKILL` power-cut with `zil_replays=1`, and forced mirror leg unbind with `ledger_rem=0`; report in [`docs/bringup/track-z2-zfs-write.md`](bringup/track-z2-zfs-write.md)).
- **Z3:** Unmodified root-on-ZFS boot with `zfs`, `zpool`, `bectl` (`lib/src/{nvlist,zfs_write}.c`, `services/fs/zfs_ctl.c`, `contract/zfs/`, `modules/zfs/zfs.c`, `image/src/main.c`) — ✎ [**`zfs-control`**](lld/zfs-control.md) (I) — **Done (2027-01-02)** (verified via `./mb zfsctltest` on `amd64`, `arm64`, `riscv64`: 100,000 `fuzz_z3` runs, **64 `check/` models catching 68/68 planted bugs**, native `zfs.ko` load/EBUSY/unload with `ledger_rem=0`, unmodified stock `zpool`/`zfs`/`top`/`sysctl` CLI, stock FreeBSD 16 oracle SHA-256 + `zpool scrub -w` 0 errors + `zdb -c -b` 0 leaks on ModernBSD-created pool, and unmodified `loader.efi` Root-on-ZFS boot + stock `bectl`; report in [`docs/bringup/track-z3-zfs-control.md`](bringup/track-z3-zfs-control.md)).
