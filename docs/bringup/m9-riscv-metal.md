# ModernBSD M9 RISC-V Metal Bring-Up Guide

*Completed 2026-12-31. Milestone: M9 (RISC-V metal).*
*LLD: [`docs/lld/devices-without-iommu.md`](../lld/devices-without-iommu.md).*

This guide covers building, flashing, and verifying ModernBSD on the two primary M9 bare-metal RISC-V platforms:

1. **Orange Pi RV2 (SpacemiT K1, RV64GCBV + Zicbom + Sstc, PLIC, NO hardware IOMMU, `dma-noncoherent`)**
2. **Banana Pi BPI-SM10 (SpacemiT K3, 8× asymmetric X100 + AI-matrix harts, AIA `APLIC` + `IMSIC`, Sstc, Zicbom, Synopsys DWMAC 5.40a, optional RISC-V IOMMU)**

Both boards boot unmodified FreeBSD 16.0-CURRENT `loader.efi` (under U-Boot EFI / EDK2) and unmodified FreeBSD userland, backed by ModernBSD's zero-raw C23 drivers, M9 non-IOMMU DMA safety engine (`lib/dma_safety` + `core/mem/dma.c`), and per-hart ISA-aware asymmetric scheduler.

---

## 1. Architecture Summary (`devices-without-iommu`)

| Layer | Component | Responsibility |
|---|---|---|
| **L1 (`arch/`)** | `arch_dcache_sync`, Sstc, AIA, XScale UART | Runtime-gated RISC-V `Zicbom` (`cbo.clean`/`cbo.inval`/`cbo.flush` via baseline `.insn`), ARM64 `dc cvac`/`dc civac`, RISC-V `Sstc` (`stimecmp` CSR `0x14d`), RISC-V AIA (`APLIC` direct/MSI mode + `IMSIC` `stopei` CSR `0x15c`, skipping M-mode `maplic`), and SpacemiT XScale UART (`reg-shift=2`) |
| **L2 (`lib/`, `machine/`)** | `lib/dma_safety`, `machine/src/fdt.c`, `machine/src/corrections.c` | Pure non-IOMMU DMA policy, cache-line bounce alignment, 32-bit/40-bit reachability validation, quarantine ceiling ledger, per-CPU FDT `riscv,isa`/`riscv,isa-extensions`/`riscv,cbom-block-size`/`capacity-dmips-mhz` parsing, bus-scoped `dma-noncoherent` + `dma-ranges`, and declarative board profiles (`xunlong,orangepi-rv2`, `spacemit,k1`, `bananapi,bpi-sm10`, `spacemit,k3`) |
| **L3 (`core/`)** | `frames.c`, `dma.c`, `iommu.c`, `lease.c`, `sched.c` | Low-RAM constrained lending (`mb_frame_alloc_lent_below`), cache-line-aligned bounce buffers, direction-checked pre/post DMA cache maintenance, checked Step 5 bus isolation (`mb_lease_set_bus_isolate_checked`) -> mandatory Step 6 `MB_FRAME_QUARANTINED` on unisolated teardown, 2048-frame quarantine ceiling (`MB_ENOSPC`), RISC-V IOMMU backend (`MB_IOMMU_BACKEND_RISCV`), per-hart ISA work-stealing guard, and dynamic `hw.dma.*` / `hw.riscv.*` sysctls |
| **L4 (`drivers/`)** | `drivers/src/spacemit.c`, `sdhci.c`, `platform_bus.c` | Zero-raw SpacemiT K1/K3 APMU clock & reset controller (`0xd4282800`), SpacemiT K1 32-bit Gigabit EMAC (`emac0`/`emac1`), SpacemiT K3 Synopsys DWMAC 5.40a (`dwmac0`–`dwmac2`) with APMU hard-reset Step 5 isolation, and K1/K3 SDHCI quirks (`MB_SDHCI_QUIRK_BROKEN_PRESET \| MB_SDHCI_QUIRK_BROKEN_TIMEOUT`) |

---

## 2. Build Flashable UEFI GPT Images

```sh
./mb metalimg riscv64
```

This builds two flashable UEFI GPT images for RISC-V boards:
- `build/riscv64/metal/modernbsd-riscv64-metal.img` — NVMe root (`vfs.root.mountfrom="ufs:nda0p2"`) for Orange Pi RV2 / BPI-SM10 M.2 NVMe boot.
- `build/riscv64/metal/modernbsd-riscv64-sdhci-metal.img` — microSD/eMMC root (`vfs.root.mountfrom="ufs:mmcsd0p2"`) for Orange Pi RV2 / BPI-SM10 microSD boot.

Flash to microSD or NVMe:

```sh
sudo dd if=build/riscv64/metal/modernbsd-riscv64-sdhci-metal.img of=/dev/sdX bs=4M status=progress conv=fsync
```

---

## 3. Orange Pi RV2 (SpacemiT K1)

### Hardware Profile
- **CPUs**: 8× SpacemiT X60 (`rv64imafdcbv` + `zicbom` + `sstc` + `svpbmt` + `svinval` + `svnapot` + `zicond`; cluster 0 harts 0..3 with IME AI-matrix extension `MB_ISA_RV_AI_MATRIX`, cluster 1 harts 4..7 general compute).
- **Interrupts & Timer**: PLIC (`spacemit,k1-plic` @ `0xe0000000`) + `Sstc` `stimecmp` (`24 MHz` timebase).
- **DMA / No IOMMU**: SoC bus is `dma-noncoherent` with **no hardware IOMMU** (`hw.iommu.backend=none`, `hw.iommu.enabled=0`). All platform DMA (K1 EMAC, SDHCI, USB) uses cache-line-aligned (`64B`), 32-bit clamped (`<= 0xffffffff`) bounce buffers with `Zicbom` cache maintenance (`cbo.clean`/`cbo.flush`/`cbo.inval`) and APMU reset-checked Step 5 isolation (quarantining lent frames on any unisolated teardown).
- **Peripherals**: XScale UART0 (`0xd4017000`, `reg-shift=2`, 115200 8N1), APMU CCU (`0xd4282800`), SDHCI (`mmcsd0`), dual Gigabit EMAC (`emac0`/`emac1`), PCIe NVMe (`nda0`), USB 3.0 xHCI (`da0`/`ukbd0`).

### Bring-Up Checklist
1. Connect 3.3V USB-UART adapter to UART0 (115200 8N1) and boot via U-Boot EFI / EDK2 (`\EFI\BOOT\BOOTRISCV64.EFI`).
2. Confirm kernel boot lines:
   - `machine: src=FDT id='xunlong,orangepi-rv2' cpus=8 ...`
   - `dma: bus=non-coherent line=64B zicbom=1 quarantine_cap=2048 frames`
   - `spacemit: K1 APMU clock/reset controller ready (base=0xd4282800)`
   - `spacemit: emac0 ready (base=0xcac80000 dma_max=0xffffffff noncoherent=1)`
3. At `login:`, sign in as `root` and verify:
   ```sh
   sysctl hw.iommu hw.dma hw.riscv kern.sched
   gpart show
   ifconfig emac0 up && dhclient emac0
   ```

---

## 4. Banana Pi BPI-SM10 (SpacemiT K3)

### Hardware Profile
- **CPUs**: 8× asymmetric SpacemiT X100 harts (cluster 0 harts 0..3 perf `cap=1024` with `RVV` + `H` + `Zicbom` + `Sstc` + `MB_ISA_RV_AI_MATRIX`; cluster 1 harts 4..7 `cap=768` general compute without AI-matrix). Threads requiring `MB_ISA_RV_AI_MATRIX` are restricted to cluster 0 during both initial placement and idle work-stealing.
- **Interrupts & Timer**: RISC-V AIA (`saplic@e0804000` + `simsic@e0400000`; M-mode `maplic@f1800000` automatically skipped) + `Sstc` `stimecmp`.
- **DMA & IOMMU**: Non-coherent peripheral bus (`64B` `Zicbom`), 40-bit DMA window for platform peripherals (`0xffffffffff`), and native RISC-V IOMMU backend (`MB_IOMMU_BACKEND_RISCV`, `hw.iommu.backend=riscv-iommu`) when firmware exposes `riscv,iommu` / `spacemit,k3-iommu`.
- **Peripherals**: XScale UART0 (`0xd4017000`, `reg-shift=2`), K3 APMU (`0xd4282800`), Synopsys DWMAC 5.40a Ethernet (`dwmac0`–`dwmac2` @ `0xcac80000`), SDHCI (`mmcsd0`), PCIe NVMe (`nda0`), USB 3.0 xHCI.

### Bring-Up Checklist
1. Connect debug UART (115200 8N1) and boot via UEFI `loader.efi`.
2. Verify AIA, Sstc, Zicbom, and asymmetric hart scheduling:
   ```sh
   sysctl hw.riscv.aia hw.riscv.sstc hw.riscv.zicbom hw.riscv.asym_harts hw.riscv.asym_sched_ok
   sysctl hw.iommu hw.dma
   ```

---

## 5. Verification Results (2026-12-31)

| Gate | Scope | Result |
|---|---|---|
| `./mb check` | SPDX, layer isolation, zero raw-boundary escapes in L2/L4/L5/non-ABI L6, `raw-boundary.tsv` | **PASS** |
| `./mb build` | `amd64`, `arm64`, `riscv64` kernels + all `.ko` modules, 0 warnings | **PASS** |
| `./mb test` | `abi --check` (396 files), 4×3 positive + 9 negative probes, 8/8 host ASan/UBSan suites (incl. SpacemiT K1/K3 FDTs, `lib/dma_safety`, and **49 `check/` models catching 53/53 planted bugs**) | **PASS** |
| `fuzz_m9` | 50,000 `libFuzzer` + ASan/UBSan runs (FDT SpacemiT/AIA/DMA/ISA + `lib/dma_safety` + EMAC/DWMAC/APLIC encoders) | **PASS** (0 crashes/UB/leaks) |
| `./mb rvmetaltest` | `riscv64` Pass 1 (PLIC, no IOMMU: `hw.iommu.enabled=0`, `Zicbom=1`, `Sstc=1`, `non_iommu_devices=3`, `bounce_allocs=466`, `cache_ops=3`, live Step 5 quarantine + `ENOSPC` ceiling, `mmcsd0` R/W + NVMe root, clean `halt -p`) | **PASS** |
| `./mb rvmetaltest` | `riscv64` Pass 2 (AIA `APLIC` parity: `hw.riscv.aia=1`, `Sstc=1`, `Zicbom=1`, `cpu0_isa=0xdfff`, `asym_sched_ok=1`, NVMe + SDHCI, clean `halt -p`) | **PASS** |
| `./mb rvmetaltest` | `amd64` & `arm64` cross-ISA parity | **PASS** |
| `./mb metalimg` | Flashable UEFI GPT images built for `riscv64` (NVMe + SDHCI), `amd64`, `arm64` | **PASS** |
| Regressions | `./mb boot`, `./mb metaltest riscv64`, `./mb pftest riscv64` (also fixed live `kqueue` teardown refcount race via `mb_ref_acquire_unless_zero`) | **PASS** |
