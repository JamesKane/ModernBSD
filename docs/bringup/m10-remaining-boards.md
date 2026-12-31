# ModernBSD M10 Remaining Boards Bring-Up Guide

*Completed 2026-12-31. Milestone: M10 (Remaining boards).*
*LLD: [`docs/lld/qualcomm-services.md`](../lld/qualcomm-services.md).*

This guide covers building, flashing, and verifying ModernBSD across the five Milestone M10 bare-metal target boards:

1. **Dell OptiPlex 3060 Micro** (`amd64`, Core i3-8100T, 8 GiB RAM, Intel UHD 630 `i915kms.ko`, **SATA in RAID mode** `ada0`, Realtek RTL8111/8168 `re0`)
2. **Z690 Build Server** (`amd64`, Core i7-12700KF **hybrid P/E cores**, Intel VT-d, Intel I225-V `igc0`, Radeon RX 6700 XT `amdgpu.ko`, **USB boot only — shared host**)
3. **Radxa Dragon Q8B** (`arm64`, Qualcomm SC8280XP `soc_id=449`, 4× Silver + 4× Gold, **RPMh / Command DB / SCM SMC64 / TCSR Mutex / SMEM v12 / GLINK / EPSS / TSENS v2**, Toshiba TC956x 2.5GbE `tc0`)
4. **StarFive VisionFive 2** (`riscv64`, StarFive JH7110, 4× SiFive U74 harts `1..4` skipping S7 hart `0`, **no IOMMU / no `Zicbom` / no `Svpbmt`**, SiFive L2 Composable Cache `0x02010000` + `+0x4_0000_0000` uncached alias, JH7110 PMU `0x17030000`, 1500 MHz PMIC voltage interlock)
5. **Mac Pro 6,1 (Late 2013)** (`amd64`, Intel Xeon E5 v2 Ivy Bridge-EP, **2 × AMD FirePro D700 `1002:6798` + CPU sharing one heatsink and one Apple SMC fan**, Broadcom BCM57762 dual GbE `bge0`/`bge1`)

---

## 1. Architecture Summary

| Layer | Component | Responsibility |
|---|---|---|
| **L1 (`arch/`)** | `arch_smc_call6`, `arch_ioport_in8/out8`, `arch_x86_cpuid_hybrid_type`, `arch_register_ext_dcache_flush` | ARM64 6-arg SMCCC64 conduit for Qualcomm TrustZone SCM, bounded x86 I/O port helpers for Apple SMC (`0x300`–`0x31f`), Intel CPUID `0x1A` hybrid P/E core detection, and RISC-V external L2 CCache flush callback when `Zicbom` is absent |
| **L2 (`lib/`, `machine/`)** | `lib/qcom`, `lib/m10_boards`, `machine/src/{fdt,corrections}.c` | Pure zero-raw parsers/state machines for Qualcomm Command DB / RPMh active TCS VRM collision guard / SCM SMC64 / SMEM v12 / GLINK / EPSS / TSENS v2; Apple SMC codecs, bounded fan clamping & Mac Pro 6,1 unified thermal core; JH7110 PMU domain guard, 1500 MHz PMIC voltage interlock, uncached DRAM alias guard & temp ADC; Intel AHCI-in-RAID matcher & ATA IDENTIFY parser; declarative board profiles for all 5 M10 boards (including skipping VisionFive 2 S7 hart 0) |
| **L3 (`core/`)** | `core/power/islands.c`, `core/mem/dma.c` | Registered system shutdown hooks (`mb_power_register_shutdown_hook`) guaranteeing Apple SMC fan restoration to automatic mode on halt/reboot/emergency trip; physical-address `arch_dcache_sync_pa()` routing to SiFive L2 CCache on JH7110 |
| **L4 (`drivers/`)** | `ahci.c`, `qcom.c`, `jh7110.c`, `asmc.c`, `bge.c`, `rge.c` | Zero-raw PCIe AHCI (`ada0..ada7`, incl. Intel SATA-in-RAID mode), Qualcomm SC8280XP services & `"qcom-rpmh"` power peer, VisionFive 2 JH7110 L2 CCache + `"jh7110-pmu"` peer, Apple SMC (`0x300`–`0x31f`, live-tested against QEMU `isa-applesmc`) + Mac Pro 6,1 shared heatsink thermal core, Broadcom `bge` + Toshiba `tc956x`, and Realtek RTL8111/8168 `re` |

---

## 2. Flashable UEFI GPT Images (`./mb metalimg`)

```sh
./mb metalimg
```

| Image | Root Device | Target Board(s) |
|---|---|---|
| `build/amd64/metal/modernbsd-amd64-metal.img` | `ufs:nda0p2` | X870E, NVMe x86-64 hosts |
| `build/amd64/metal/modernbsd-amd64-usb-metal.img` | `ufs:da0p2` | **Z690 build server (USB boot only — shared host)**, Mac Pro 6,1 USB testing |
| `build/amd64/metal/modernbsd-amd64-sata-metal.img` | `ufs:ada0p2` | **Dell OptiPlex 3060 Micro** (SATA in RAID mode) |
| `build/arm64/metal/modernbsd-arm64-metal.img` | `ufs:nda0p2` | Orange Pi 6 Plus, **Radxa Dragon Q8B** NVMe |
| `build/arm64/metal/modernbsd-arm64-usb-metal.img` | `ufs:da0p2` | **Radxa Dragon Q8B** USB boot |
| `build/riscv64/metal/modernbsd-riscv64-metal.img` | `ufs:nda0p2` | Orange Pi RV2, BPI-SM10, **VisionFive 2** M.2 NVMe |
| `build/riscv64/metal/modernbsd-riscv64-sdhci-metal.img` | `ufs:mmcsd0p2` | Orange Pi RV2, BPI-SM10, **VisionFive 2** microSD/eMMC |

---

## 3. Per-Board Bring-Up Notes

### 3.1 Dell OptiPlex 3060 Micro (`amd64`)
- **SATA in RAID Mode:** Factory UEFI sets the Cannon Lake PCH SATA controller to PCI class `0x01:0x04` RAID (`8086:282a` / `8086:a352`). `drivers/src/ahci.c` recognizes these Intel RST IDs via `mb_ahci_is_supported_pci()` and drives BAR5 ABAR natively as `ada0` (`hw.ahci.raid_mode=1`).
- **Graphics & Network:** `kldload i915kms` drives Coffee Lake-S UHD Graphics 630 (`8086:3e91`); `rge.c` attaches onboard Realtek RTL8111/8168 (`10ec:8168`) as `re0`.

### 3.2 Z690 Build Server (`amd64`, Shared Host — USB Boot Only)
- **Non-Destructive USB Boot:** Flash `modernbsd-amd64-usb-metal.img` to a USB drive (`vfs.root.mountfrom="ufs:da0p2"`). Never mount internal host NVMe/SATA drives unless explicitly intended.
- **Hybrid P/E Scheduler:** `arch_x86_cpuid_hybrid_type()` (CPUID leaf `0x1A`) + declarative Z690 profile assigns Golden Cove P-cores capacity `1024` and Gracemont E-cores capacity `560`, feeding `lib/sched` energy/fairness placement. Intel I225-V attaches as `igc0` under Intel VT-d; RX 6700 XT uses `kldload amdgpu`.

### 3.3 Radxa Dragon Q8B (`arm64`, Qualcomm SC8280XP)
- **Bypassing Windows ACPI PEP:** Qualcomm WoA ACPI tables hide power/thermal behind `\_SB.PEP0` (`QCOM0617`). `machine/src/corrections.c` injects SC8280XP hardware tables (`RPMh RSC DRV2 @ 0x18220000`, `Command DB @ 0x80860000`, `SMEM v12 @ 0x80900000`, `TCSR Mutex @ 0x01f40000`, `EPSS0/1 @ 0x18591000/2000`, `TSENS0-3`) and asymmetric 4× Silver (`cap=680`) + 4× Gold (`cap=1024`) capacities.
- **Runtime Inspection:** `sysctl hw.qcom` exposes `soc_id=449`, `cmd_db_valid`, `rpmh_tx`, `rpmh_conflicts`, `epss_silver_opps=21`, `epss_gold_opps=21`, `tsens_temp_mc`, and live `hw.qcom.selftest`.

### 3.4 StarFive VisionFive 2 (`riscv64`, JH7110)
- **Hart Topology:** S7 monitor hart 0 (no MMU) is unconditionally skipped by `machine/src/fdt.c`, mapping logical CPUs `0..3` cleanly to SiFive U74 harts `1..4`.
- **No IOMMU / No `Zicbom` / No `Svpbmt`:** Ordinary DMA masters (Ethernet, SD/eMMC, PCIe) are coherent; non-coherent GPU/display flush through SiFive L2 Composable Cache (`0x02010000`, `FLUSH64 @ +0x200`, never touching way-enable so OpenSBI SRAM at `0x08000000` stays intact) or the validated `+0x4_0000_0000` uncached DRAM alias.
- **Hardware Safety Interlocks:** `jh7110.c` strictly refuses powering off PMU domains `0` (SYSTOP) and `1` (CPU) (`EPERM`), and strictly blocks 1500 MHz CPU scaling until AXP15060 PMIC `DCDC2 >= 1040 mV` is confirmed.

### 3.5 Mac Pro 6,1 (`amd64`, Unified Thermal Core)
- **Shared Heatsink Thermal Proof:** Intel Xeon E5 v2 + 2× AMD FirePro D700 (`1002:6798`) + single Apple SMC exhaust fan (`APP0001`, I/O `0x300`–`0x31f`) are governed by ONE `mb_macpro61_core_t` envelope:
  - Strict power invariant `cpu_budget_mw + gpu0_budget_mw + gpu1_budget_mw <= group_budget_mw`.
  - Any hot excursion (`>= 88 °C`) or SMC sensor fault (`-127 °C`, `0 °C`, or I/O error) simultaneously clamps **BOTH** FirePro D700s (`plimit=1` -> 300 MHz) and drives the SMC fan to `F0Mx` (`1900 RPM`).
  - Fan RPM writes reject `< 0` and `>= 16384` (`ERANGE`, closing FreeBSD's modulo wrap-around bug) and clamp strictly to `[F0Mn, F0Mx]`.
  - Registered `mb_power_register_shutdown_hook(mb_asmc_shutdown_restore_auto)` unconditionally restores SMC automatic fan control (`FS! = 0`, `F0Mn = fw_min`) on halt, reboot, unload, or emergency trip.

---

## 4. Verification Results (2026-12-31)

| Gate | Scope | Result |
|---|---|---|
| `./mb check` | SPDX, layer isolation, zero raw-boundary escapes in L2/L4/L5/non-ABI L6, `raw-boundary.tsv` | **PASS** |
| `./mb build` | `amd64`, `arm64`, `riscv64` kernels + all `.ko` modules, 0 warnings | **PASS** |
| `./mb test` | `abi --check` (396 files), 4×3 positive + 9 negative probes, 8/8 host ASan/UBSan suites (incl. M10 board graphs, `lib/qcom`, `lib/m10_boards`, and **52 `check/` models catching 56/56 planted bugs**) | **PASS** |
| `fuzz_m10` | 50,000 `libFuzzer` + ASan/UBSan runs (Command DB, SMEM v12, GLINK, EPSS, TSENS, ASMC/MacPro6,1, JH7110, AHCI, FDT) | **PASS** (0 crashes/UB/leaks) |
| `./mb m10test` | 3-ISA QEMU live suite (`amd64`, `arm64`, `riscv64`): live ICH9-AHCI `ada0` DMA R/W + 10-step forced unbind, USB `da0` R/W, live QEMU `isa-applesmc` on `amd64` (`hw_present=1`, `key_count=2`), Qualcomm SC8280XP selftest (`soc_id=449`, `cmd_db=1`, `rpmh_tx=1`, `conflicts=1`, `epss=21/21`, `tsens=30700mC`), VisionFive 2 JH7110 selftest (`ccache_flushes=4`, `dvfs_1500_blocked=1`), Mac Pro 6,1 dual-D700 thermal core proof (`peak=90000mC`, `budget=90000mW`, `pl=1` on both GPUs, `fan=1900rpm`, `auto_restored=1`), plus `amd64` Pass 2 Z690 USB-only `ufs:da0p2` boot to `login:` with untouched host NVMe and clean `halt -p` | **PASS** |
| `./mb metalimg` | Flashable UEFI GPT images built for all 3 ISAs (NVMe `nda0p2`, Z690 USB-only `da0p2`, OptiPlex 3060 SATA `ada0p2`, Dragon Q8B USB `da0p2`, RISC-V SDHCI `mmcsd0p2`) | **PASS** |
