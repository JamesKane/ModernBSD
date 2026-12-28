# ModernBSD M6 First-Metal Bring-Up Guide

This guide covers building, flashing, and verifying ModernBSD on the two primary M6 reference bare-metal platforms:

1. **Orange Pi 6 Plus (Cix Sky1 SoC, ARM64 UEFI/ACPI + FDT)**
2. **AMD X870E Workstation (AMD Ryzen, AMD64 UEFI/ACPI + AMD-Vi IOMMU)**

Both platforms boot via unmodified FreeBSD 16.0-CURRENT `loader.efi` and unmodified FreeBSD userland, using ModernBSD's zero-raw C23 drivers (`nvme`, `e1000e`/`igb`/`igc`, `rge`, `xhci` + `ukbd0` + `da0`, `sdhci`, `dw-i2c`, `gpio`, `scmi`), native C23 AML interpreter (`lib/aml`), hardware IOMMU (`core/mem/iommu.c`), and CPU-class scheduler (`lib/sched`).

---

## 1. Build Flashable UEFI GPT Images

```sh
./mb metalimg amd64 arm64
```

This creates:
- `build/amd64/metal/modernbsd-amd64-metal.img` (AMD X870E / x86-64 UEFI)
- `build/arm64/metal/modernbsd-arm64-metal.img` (Orange Pi 6 Plus / ARM64 UEFI)

Flash to a USB drive, NVMe SSD, or microSD card:

```sh
sudo dd if=build/arm64/metal/modernbsd-arm64-metal.img of=/dev/sdX bs=4M status=progress conv=fsync
```

---

## 2. Orange Pi 6 Plus (Cix Sky1, ARM64)

### Hardware Profile
- **CPU topology**: Tri-cluster 12-core ARMv9 (`4x Cortex-A720 Perf [cap=1024]`, `4x Cortex-A720 Mid [cap=768]`, `4x Cortex-A520 Eff [cap=512]`), automatically populated from ACPI `PPTT` or FDT `cpu-map` + `machine/src/corrections.c` (`cix,sky1` / `CIX` board correction).
- **Firmware**: EDK2 UEFI with ACPI 6.x (`MADT` GICv3/ITS, `GTDT`, `SPCR`, `MCFG`, `IORT`, `PPTT`, `DSDT`/`SSDT`) or FDT (`arm,smmu-v3`, `arm,scmi`, `snps,dw-apb-uart/i2c/gpio`, `cix,sky1-sdhci`).
- **Storage**: PCIe Gen4 NVMe (`nda0`) + SDHCI (`mmcsd0`) + USB 3.0 xHCI (`da0`).
- **Networking**: Dual Realtek RTL8125 2.5GbE (`rge0`, `rge1`).
- **Console**: 115200 8N1 UART (`SPCR` / DW-APB UART or PL011) + USB HID boot keyboard (`ukbd0`).
- **IOMMU & Power**: ARM SMMUv3 (`IORT` / `arm,smmu-v3`) + SCMI v2.0 shared-memory mailbox peer (`drivers/src/platform_bus.c`).

### Bring-Up Checklist
1. Connect 3.3V USB-UART adapter to the 40-pin header debug UART (115200 8N1).
2. Boot UEFI with the flashed USB/NVMe/microSD image; FreeBSD `loader.efi` loads `/boot/kernel/kernel`.
3. Verify kernel boot log lines:
   - `machine: src=ACPI` (or `FDT`) `id='CIX...'` with `aml_nodes > 0`
   - `iommu: ARM SMMUv3 active`
   - `platform: SCMI v2.0 peer ready`
   - `nvme: nda0 ... (MSI-X, IOMMU)`
   - `realtek-nic: rge0 ...`
   - `xhci: xhci0 ...` + `usb: ukbd0 ...`
4. At `login:`, sign in as `root` and run:
   ```sh
   pciconf -l
   gpart show
   sysctl hw.iommu hw.acpi kern.sched hw.usb
   ifconfig rge0 up && dhclient rge0
   ```

---

## 3. AMD X870E Workstation (AMD64)

### Hardware Profile
- **Firmware**: AMI UEFI (`ALASKA` OEM ID) with ACPI (`MADT` x2APIC/LAPIC+IOAPIC, `MCFG` ECAM, `IVRS` AMD-Vi IOMMU, `DSDT`/`SSDT` native AML).
- **IOMMU**: AMD-Vi (`IVRS`, `hw.iommu.backend=amd-vi`, `hw.iommu.enabled=1`). Ensure **IOMMU = Enabled** in BIOS/UEFI Advanced -> AMD CBS -> NBIO Common Options.
- **Storage**: PCIe Gen4/Gen5 NVMe (`nda0`), USB 3.x xHCI (`da0`).
- **Networking**: Realtek RTL8126 5GbE (`rge0`) and/or Intel I225/I226 (`igc0`) / 82574L (`em0`).
- **Console**: Serial console (COM1 / SOL) and USB HID keyboard (`ukbd0`).

### Bring-Up Checklist
1. In UEFI setup: disable Secure Boot, enable IOMMU (`AMD-Vi`), enable Serial Port Console Redirection (115200 8N1) if headless.
2. Boot from the flashed `modernbsd-amd64-metal.img` USB/NVMe disk.
3. Verify kernel boot log lines:
   - `machine: src=ACPI ... aml_tables>=1 aml_nodes>0`
   - `iommu: AMD-Vi active`
   - `nvme: nda0 ... (MSI-X, IOMMU)`
   - `realtek-nic: rge0` or `intel-nic: igc0`/`em0`
   - `xhci: xhci0` + `usb: ukbd0`
4. At `login:`, verify:
   ```sh
   pciconf -lv
   sysctl hw.iommu hw.acpi kern.sched
   dhclient rge0   # or igc0 / em0
   ```

---

## 4. Pre-Metal QEMU Verification Parity

Before flashing physical hardware, run the full hardware-emulation gate across all three ISAs:

```sh
./mb metaltest        # NVMe + e1000e + xHCI (ukbd0/da0) + SDHCI + VT-d/AMD-Vi/SMMUv3 + AML + unbind
./mb bench            # Interleaved ModernBSD vs Stock FreeBSD GENERIC baseline (docs/benchmarks/m6-baseline.md)
```
