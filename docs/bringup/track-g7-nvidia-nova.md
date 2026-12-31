# Track G7 Bring-Up Report: NVIDIA Ada Lovelace (`AD104`) & Blackwell (`GB203`) (`nova`)

*Completed: 2026-12-31. Charter Decision D15 settled 2026-12-31. Target boards: X870E (GeForce RTX 4070 `AD104`) & B650E (GeForce RTX 5070 Ti `GB203`).*

Track G7 delivers ModernBSD's native ISO C23 clean-room NVIDIA GPU driver (`nova-drm` v0.0.0) as the loadable native C23 kernel module `nova.ko` — implemented **solely** from `../chinese-wall/specs/nvidia-nova` (`README.md`, `01`–`04`), with zero LinuxKPI, zero GPL/LGPL code, zero NVIDIA binary blobs, zero floating-point, and zero raw-boundary escapes.

> **Board Bring-Up Caveat & Baseline Scope:** Consistent with `nvidia-nova` §4.6.4, this baseline implements PCI enumeration, dual-generation Ada (`AD104`) and Blackwell (`GB203`) GSP-RM bootstrap & teardown, GIN interrupts, PRAMIN, MMU v2/v3, TLB invalidation, VRAM buddy + BAR1 VMM, and the `nova-drm` v0.0.0 ioctls while preserving the active UEFI GOP `simpledrm` display untouched (`GR`/`CE`/`FIFO` submission RPCs and `NVDisplay` KMS remain future work). Hardware-specific firmware revisions and board timings will be refined once booted on the physical X870E and B650E machines.

## 1. Delivered Components

- **LLD:** [`docs/lld/nvidia.md`](../lld/nvidia.md)
- **Layer 2 (`lib/include/lib/nova.h`, `lib/src/nova.c`):**
  - `NV_PMC_BOOT_0` pre-Fermi guard + `NV_PMC_BOOT_42` decoder (`AD104 = 0x194` arch `0x19`; `GB203 = 0x1b3` arch `0x1b`), 32-bit BAR0 -> BAR1 slot 1 / 47-bit DMA (`AD104`) vs 64-bit BAR0 -> BAR1 slot 2 / 52-bit DMA (`GB203`).
  - Generation-specific `sysmembar` (`NISO >> 8` on `AD104` vs `FBHUB0` unshifted 52-bit on `GB203`), LIBOS3 WPR2 heap sizing (`128 MiB` on 12 GiB `AD104`, `134 MiB` on 16 GiB `GB203`), downward-growing `AD104` VRAM carveout layout with measured RTX 4070 `hi_val << 12 + 0x20000 == frts.end` bound verification, and size-only `GB203` `GspFwWprMeta` (`pmuReservedSize = 0x1820000`, `nonWprHeapSize = 0x220000`).
  - VBIOS ROM parser (`IFR` `"NVGI"` v1/v2/v3, `PCIR`/`NPDS`, `NPDE`, `BIT` token `0x70` with contiguity adjustment, PMU lookup App ID `0x85`, `FalconUCodeDescV3`, `"DMAP"` patching for `FWSEC-FRTS 0x15` / `FWSEC-SB 0x19`), FPF fuse-version `fls` lookup, `"NVFW"` `.tlv` container parser, 3-level Radix-3 page counts, and FSP EMEM/MCTP `NVDM_PAYLOAD_COT v2` (868 B) + `PRC` SR-IOV vGPU query.
  - 129-page `GspMem` circular queue ring accounting, 32-bit `rotl64` XOR checksum, `570.144` RPC framing (`GSP_SET_SYSTEM_INFO`, `SET_REGISTRY`, `GET_GSP_STATIC_INFO`, `UNLOADING_GUEST_DRIVER`), and `AD104` CPU Sequencer (`4098`) bytecode executor.
  - Two-level GIN interrupt tree (`8` leaves / `4` subtrees on `AD104` vs `16` leaves / `8` subtrees on `GB203`), doorbell vector `129` self-test, GSP `SWGEN0` vector `155` quiesce/ISR/persistent-fault auto-disable/reverse teardown, PRAMIN 1 MiB window + trailing `read8` flush, MMU v2 (5-level) & MMU v3 (6-level + `PCF`), serialized `NV_TLB_FLUSH_*`, VRAM buddy allocator, and BAR1 VMM.
- **Layer 4 (`drivers/src/nova.c`) & Loadable Module (`modules/nova/nova.c` -> `nova.ko`):**
  - Registers `/dev/dri/card*` + `/dev/dri/renderD*` with exact `name = "nova-drm"`, `desc = "NVIDIA Graphics and Compute"`, version `0.0.0` (preserving `card0` GOP display untouched).
  - Implements `DRM_IOCTL_NOVA_INFO` (16 B header -> 168 B `drm_nova_info_gpu` with `data == 0` size probe), `DRM_IOCTL_NOVA_GEM_CREATE` (page-aligned), `DRM_IOCTL_NOVA_GEM_INFO`, PRIME, and lease-backed `dev.nova.<unit>.*` dynamic sysctls.

## 2. Verification Results (2026-12-31)

| Gate | Scope | Result |
|---|---|---|
| `./mb check` | SPDX, layer isolation, zero raw-boundary escapes in L2/L4/`nova.ko` | **PASS** |
| `./mb build` | `amd64`, `arm64`, `riscv64` kernels + `nova.ko` (W^X + ABI hash, 0 warnings) | **PASS** |
| `./mb test` | 396 ABI headers, probes, 8/8 host ASan/UBSan suites (incl. `test_g7_nvidia_nova` and `check/` Models 57–58: GIN quiesce ordering & PRAMIN serialization -> **58 models catching 62/62 planted bugs**) | **PASS** |
| `fuzz_g7` | 50,000 `libFuzzer` + ASan/UBSan runs | **PASS** (0 crashes/UB/leaks) |
| `./mb novatest` | Full 3-ISA (`amd64`, `arm64`, `riscv64`) QEMU verification (`kldload nova.ko`, active `card0` display preserved, dual `AD104` RTX 4070 + `GB203` RTX 5070 Ti `dev.nova.{0,1}.*` sysctls, C17 `nova-drm` v0.0.0 UAPI + PRIME, GIN ISR + PRAMIN + MMU v2/v3 + BAR1 VMM self-tests, `kldunload nova` with `ledger_rem == 0` and sysctl cleanup) | **PASS** |
