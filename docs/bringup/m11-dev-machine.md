# ModernBSD M11 Development Machine Bring-Up Guide

*Completed 2026-12-31. Milestone: M11 (Development machine — ASRock B650E Taichi Lite + Ryzen 7 9700X + RTX 5070 Ti + Granite Ridge Radeon 610M).*

This guide covers building, flashing, and running a full self-hosted ModernBSD development workflow on the Milestone M11 development machine (**ASRock B650E Taichi Lite** + **AMD Ryzen 7 9700X** Zen 5) booted safely from a **separate test disk** while all internal host OS/data NVMe and SATA drives remain kernel-locked read-only.

---

## 1. Hardware & Architecture Summary

| Layer | Component | Responsibility |
|---|---|---|
| **L1 (`arch/`)** | `arch_x86_cpuid_amd_family` (`platform_hw.c`), FreeBSD `mcontext_t` ABI mapping (`user.c`) | Detects AMD Zen 5 Granite Ridge (`Family 0x1A Model 0x44`, Ryzen 7 9700X); fixes exact FreeBSD `amd64` `mcontext_t` layout & `SYS_getcontext`/`SYS_swapcontext` return-code semantics across all 3 ISAs (caught by running `check/`'s 54 `ucontext` models natively inside ModernBSD!) |
| **L2 (`lib/`, `machine/`)** | `lib/m11_dev`, `lib/radeon`, `machine/src/corrections.c` | Pure zero-raw engines: NVIDIA Blackwell (`GB203` RTX 5070 Ti `10de:2c05`) & Ada (`AD104` RTX 4070) `NV_PMC_BOOT_42` / 64-bit BAR0 + slot-2 BAR1 / 52-bit DMA / FSP readiness validator (Charter D15, preserves UEFI GOP `simpledrm` until Track G7); Granite Ridge Radeon 610M (`1002:13c0`) match; Realtek Killer E3000 (`10ec:3000`) / RTL8125 / RTL8126 / RTL8127 `TXCFG` chip-ID (`XID`) decoder; ITE IT8689E (`0x8689`) & IT87952E (`0x8695`) Super I/O EC monitor state machine (strict no-exit invariant on IT87952E, IT8689E SMBus `LDN 4 0xF3[2:1]` interlock, LDN 7 pin-mux, 16-bit fan tach, ACPI RO fallback, PWM polarity sanity check); separate-test-disk internal host disk RO latch (`mb_dev_ro_latch_t`); declarative ASRock B650E Taichi Lite single-CCD profile |
| **L4 (`drivers/`)** | `pci.c`, `b650e.c`, `rge.c`, `hda.c`, `xhci.c` | Full 256-bus on-demand PCIe ECAM scan (`PCI_MAX_DEVS=128`, 256-bit visited bitmap — required for AM5 chipset switch & internal CPU root bridge buses); fixed `mb_pci_register_driver()` so dynamic `.ko` drivers (`amdgpu.ko`) claim `"none"`/`"vgapci"` PCI GPUs; Killer E3000 (`10ec:3000`) + backup MAC (`0x19E0`) in `rge.c`; multi-unit HD Audio (`hdac0..hdac3` for B650E's 3 HDA controllers); 8-unit xHCI (`xhci0..xhci7` for B650E's 5 xHCI controllers); `b650e.c` platform driver (`hw.b650e.*` sysctls) |
| **L5 (`services/`)** | `services/geom/geom.c` | Kernel-enforced `hw.block.protect_internal=1` irreversible RO latch (`EROFS`) on all internal `nda*`/`ada*` host disks other than the active root disk, propagated across `PART`/`LABEL` and `mb_geom_spoil()` re-taste, skipping even `MB_BIO_FLUSH`, exposed via `kern.geom.protected_disks` |

---

## 2. Safety Rule: Booting From a Separate Test Disk

All internal NVMe and SATA drives on the B650E desktop hold host OS and user data (`WD Blue SN570`, `Samsung 990 PRO`, `Samsung 840 EVO`) and must **never be written**.

Build the dedicated B650E flashable USB image:

```sh
./mb metalimg amd64
```

This creates `build/amd64/metal/modernbsd-amd64-b650e-dev.img` configured in `/boot/loader.conf` with:

```sh
vfs.root.mountfrom="ufs:da0p2"
hw.block.protect_internal="1"
```

and `/boot/kernel/amdgpu.ko` pre-staged. At boot, ModernBSD irreversibly latches every internal `nda*` and `ada*` disk (and all of their GPT partitions and labels) read-only before PID 1 starts (`kern.geom.protected_disks`), rejecting any write with `EROFS` and suppressing even flush commands to host drives.

---

## 3. Dual-GPU Behavior on B650E

- **NVIDIA GeForce RTX 5070 Ti (`10de:2c05`, Blackwell `GB203`):** Identified cleanly as `vgapci0` without disturbing the active UEFI GOP framebuffer (`simpledrm` on `/dev/dri/card0`) until Track G7 (`nova`) lands. `hw.b650e.nv_gop_safe=1` confirms GOP preservation.
- **AMD Radeon 610M (`1002:13c0`, Granite Ridge Zen 5 iGPU):** Matched directly by `amdgpu.ko` (`kldload amdgpu`) as RDNA2 GC 10.3.6 alongside `simpledrm`, with clean `kldunload amdgpu` (`ledger_rem=0`).

---

## 4. Verification Results (2026-12-31)

| Gate | Scope | Result |
|---|---|---|
| `./mb check` | SPDX, layer isolation, zero raw-boundary escapes in L2/L4/L5/non-ABI L6, `raw-boundary.tsv` (`arch/src/platform_hw.c` reduced from 63 -> 61) | **PASS** |
| `./mb build` | `amd64`, `arm64`, `riscv64` kernels + all `.ko` modules, 0 warnings | **PASS** |
| `./mb test` | `abi --check` (396 files), 4×3 positive + 9 negative probes, 8/8 host ASan/UBSan suites (incl. `lib/m11_dev`, B650E board graph, and **54 `check/` models catching 58/58 planted bugs**) | **PASS** |
| `fuzz_m11` | 50,000 `libFuzzer` + ASan/UBSan runs (Blackwell/Ada BOOT_42 & BARs, ITE IT8689E/IT87952E state machine & no-exit invariant, Killer E3000 XID, RO latch) | **PASS** (0 crashes/UB/leaks) |
| `./mb devtest` | Full 3-ISA (`amd64` with AMD-Vi, `arm64` with SMMUv3, `riscv64` FDT) self-hosted development day on separate test disk `nda1p2` with internal host NVMe `nda0` RO-locked (`hw.block.protect_internal=1`): `hw.b650e.selftest`, live `EROFS` rejection on `/dev/nda0` write, USB `da0` R/W, `hdac0`/`pcm0`, `/dev/input/event0`, `kldload`/`kldunload amdgpu.ko` preserving GOP, native FreeBSD `mb-check` catching injected layer violation & `diff`/`patch -R` recovery, parallel stock `make -j4` running native `mb-check` + 4-thread `libthr` `mb-test-foundation` + all **54 `check/` concurrency models (58/58 planted bugs)** natively inside ModernBSD + `tar`/`cmp`/`find`/`grep`/`awk`, `dhclient`/`ping`/`fetch`/`pkg install mbhello`, `pfctl`, `jail`, clean `halt -p`, and host `cmp` proving internal host NVMe `nda0` is **100% byte-identical** | **PASS** |
| `./mb metalimg` | 8 flashable UEFI GPT images across 3 ISAs (incl. `modernbsd-amd64-b650e-dev.img`) | **PASS** |
