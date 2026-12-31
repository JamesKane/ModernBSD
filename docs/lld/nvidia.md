# LLD: NVIDIA Ada Lovelace (`AD104`) & Blackwell (`GB203`) GPU Driver (`nova`)

*Accepted on 2026-12-31.* Milestone: **Track G7** (X870E RTX 4070 `AD104` & B650E RTX 5070 Ti `GB203`; **Charter D15 settled 2026-12-31**).
High-level designs: [09 Accelerators](../design/09-accelerators.md), [07 Lifetimes](../design/07-lifetimes.md), [Charter D14 & D15](../charter.md#decisions).
Clean-room source: **strictly** `../chinese-wall/specs/nvidia-nova/` (`README.md`, `01`–`04`). Zero GPL/LGPL code, zero LinuxKPI, zero NVIDIA binary blobs in repo, zero raw-boundary lines in L2/L4.
Triggers: **I** (`nova-drm` UAPI v0.0.0 & PCI BAR/VRAM/MMU interfaces), **C** (GIN top/bottom-half ISR quiescing & teardown order, PRAMIN window serialization, two-phase MMU prepare/execute without allocations on fence-signalling paths, serialized TLB invalidation, 129-page `GspMem` lock-free split-pointer ring), **D** (WPR2 bounds & teardown, `sysmembar` PCIe flush lifetime, Falcon/FSP chain-of-trust boot, UEFI GOP preservation).

## 1. Architecture & Layer Split

```text
modules/nova/nova.c            Native C23 loadable module (`nova.ko`, MB_MODULE_DEFINE)
drivers/src/nova.c             L4 zero-raw DRM driver (name="nova-drm", v0.0.0),
                               PCI 0x10de (0x0300/0x0302) attach, dual AD104/GB203
                               boot & unload orchestration, GIN/PRAMIN/MMU/BAR1,
                               dev.nova.<unit>.* sysctls (preserves UEFI GOP simpledrm)
lib/include/lib/nova.h         L2 pure C23 zero-raw, zero-heap hardware engine:
lib/src/nova.c                 BOOT_0/BOOT_42, BAR0/BAR1, sysmembar, WPR2/VRAM layout,
                               VBIOS/BIT/PMU/FWSEC-DMAP, Falcon/FSP EMEM/MCTP/NVDM-COT,
                               .tlv & Radix-3, 129-page GspMem RPC & CPU sequencer,
                               GIN tree, PRAMIN, MMU v2 & v3, TLB flush, VRAM buddy,
                               nova-drm UAPI, and `mb_nova_sim_t`
```

## 2. Core C23 Types & Tagged States

- `enum mb_nova_arch : uint8_t`: `MB_NOVA_ARCH_TURING = 0x16`, `MB_NOVA_ARCH_AMPERE = 0x17`, `MB_NOVA_ARCH_HOPPER = 0x18`, `MB_NOVA_ARCH_ADA = 0x19`, `MB_NOVA_ARCH_BLACKWELL_GB10X = 0x1a`, `MB_NOVA_ARCH_BLACKWELL_GB20X = 0x1b`.
- `enum mb_nova_chipid : uint16_t`: `MB_NOVA_CHIP_AD104 = 0x194` (RTX 4070), `MB_NOVA_CHIP_GB203 = 0x1b3` (RTX 5070 Ti), plus full Turing–Blackwell catalog.
- `enum mb_nova_boot_state : uint8_t`: `MB_NOVA_BOOT_UNINIT = 0`, `MB_NOVA_BOOT_GFW_READY = 1`, `MB_NOVA_BOOT_SYSMEMBAR = 2`, `MB_NOVA_BOOT_WPR2_LOCKED = 3`, `MB_NOVA_BOOT_GSP_ACTIVE = 4`, `MB_NOVA_BOOT_ONLINE = 5`, `MB_NOVA_BOOT_UNLOADED = 6`, `MB_NOVA_BOOT_FAULT = 7`.
- `enum mb_nova_mmu_ver : uint8_t`: `MB_NOVA_MMU_V2 = 2` (5-level, 49-bit VA on `AD104`), `MB_NOVA_MMU_V3 = 3` (6-level, 57-bit VA, 52-bit PA + `PCF` on `GB203`).
- `enum mb_nova_irq_mode : uint8_t`: `MB_NOVA_IRQ_MSI = 0`, `MB_NOVA_IRQ_MSIX = 1`.
- **Dual-Generation Architectural Matrix (`AD104` vs `GB203`)**:
  - **BAR0/BAR1 & DMA**: 32-bit BAR0 -> BAR1 slot 1, 47-bit DMA, mirror `0x088000` (`AD104`) vs 64-bit BAR0 -> BAR1 slot 2, 52-bit DMA, mirror `0x092000` (`GB203`).
  - **Early Readiness**: `NV_PGC6_AON_SECURE_SCRATCH_GROUP_05_PRIV_LEVEL_MASK[0]==1` -> `GFW_BOOT[7:0]==0xff` (`AD104`) vs `NV_THERM_I2CS_SCRATCH(0x00ad00bc)==0xff` (`GB203`).
  - **`sysmembar`**: `NV_PFB_NISO_FLUSH_SYSMEM_ADDR_HI/LO` (`0x100c40`/`0x100c10`, `>> 8`) vs `NV_PFB_FBHUB0_PCIE_FLUSH_SYSMEM_ADDR_HI/LO` (`0x8a1d5c`/`0x8a1d58`, unshifted 52-bit).
  - **GSP Bootstrap**: VBIOS ROM (`0x300000`, `IFR`/`PCIR`/`NPDE`/`BIT`/`PMU 0x85`/`FWSEC-FRTS 0x15` on GSP Falcon) + `booter_load.tlv` on `SEC2` + `GSP_RUN_CPU_SEQUENCER (4098)` (`AD104`) vs FSP EMEM/MCTP `NVDM_PAYLOAD_COT (0x14, v2, 868 B)` + `GSP-FMC` (`fmc.tlv`) lockdown release (`GB203`).
  - **WPR2 Bounds Check**: Accepts `lo == frts.start && hi != 0`, and when validating exclusive end uses `(hi_val << 12) + 0x20000 == frts.end` (matching RTX 4070 hardware measurement).
  - **GSP Unload**: `UNLOADING_GUEST_DRIVER (47)` + `MAILBOX0[31]` suspend poll + (`FWSEC-SB 0x19` + `booter_unload.tlv` verifying `WPR2_HI == 0` on `AD104`; `RISCV_CPUCTL.halted == 1` on `GB203`).
  - **GIN Interrupts**: 8 leaves / 4 subtrees (`0x0f`) + MSI `NV_XVE_CYA_2` rearm (`AD104`) vs 16 leaves / 8 subtrees (`0xff`) + `TOP_EN_CLEAR`/`TOP_EN_SET` rearm (`GB203`); doorbell self-test (`vector 129`), GSP `SWGEN0` (`vector 155`), persistent-fault auto-disable preventing interrupt storms.
  - **PRAMIN & MMU**: `NV_PBUS_BAR0_WINDOW (0x1700)` + MMU v2 (`AD104`) vs `NV_XAL_EP_BAR0_WINDOW (0x10fd40)` + MMU v3 (`GB203`); 64 KiB window alignment + mandatory trailing `read8` PCIe flush; serialized `NV_TLB_FLUSH_* (0xb830a0..0xb830b0)`.

## 3. Header Interfaces & Capability Annotations

- `lib/include/lib/nova.h`: Pure freestanding C23 API (`[[nodiscard]]`, `MB_NONNULL`/`MB_NULLABLE`, zero raw ops).
- `drivers/include/drivers/accel.h`:
  - `MB_DRM_DEV_NOVA = 7`
  - `bool explicit_version;` on `mb_drm_dev_t` so `nova-drm` reports exact `0.0.0` via `DRM_IOCTL_VERSION`.
  - `[[nodiscard]] mb_errno_t mb_nova_module_load(mb_lease_t *MB_NONNULL mod_lease);`
  - `[[nodiscard]] mb_errno_t mb_nova_module_unload(uint32_t *MB_NONNULL out_ledger_rem);`

## 4. Ownership & Lock-Rank Order

Strict lock-acquisition order:
1. `core_lock` (`mb_sleeplock_t`, `MB_RANK_ACCEL` = 24): serializes GSP RPC exchanges, boot/unload, and DRM file/GEM state.
2. `mm_lock` (`mb_sleeplock_t`, `MB_RANK_GPU` = 35): serializes BAR1 VMM prepare phase and VRAM buddy allocations (never held across fence-signalling execute!).
3. `pramin_lock` (`mb_spinlock_t`, `MB_RANK_POWER` = 38): serializes PRAMIN 1 MiB window positioning, VRAM read/write, and mandatory trailing `read8` barrier.
4. `tlb_lock` (`mb_spinlock_t`, `MB_RANK_FENCE` = 39): serializes `NV_TLB_FLUSH_PDB_LO/HI/CTRL` programming & poll (never allocates memory while held).
- **UEFI GOP Preservation**: Because the reference Nova baseline does not implement `NVDisplay` KMS, `nova.ko` never calls `mb_accel_drm_handover_fwfb()` and leaves `simpledrm` active on `/dev/dri/card0`.

## 5. Failure Handling

- **Pre-Fermi / Unknown Chip**: `NV_PMC_BOOT_0` pre-Fermi check rejects without touching `NV_PMC_BOOT_42`.
- **Stale WPR2 on `AD104`**: If `NV_PFB_PRI_MMU_WPR2_ADDR_HI != 0` at probe, aborts with `MB_EBUSY` instead of corrupting active WPR2.
- **Persistent Falcon Fault**: If `(IRQSTAT & IRQMASK & IRQDEST) & ~SWGEN0` remains set after `IRQSCLR`, disables GIN vector `155` via `LEAF_EN_CLEAR[4]` and does **not** write `INTR_RETRIGGER` (avoiding infinite IRQ storms).
- **Malformed GSP RPC**: Bad signature (`!= "VPRC"`), bad XOR checksum (`!= 0`), or out-of-bounds length disables vector `155` and returns `MB_EIO`.
- **Exact Teardown Ordering**: `LEAF_EN_CLEAR[4]` -> synchronize/unregister ISR -> `TOP_EN_CLEAR` -> `UNLOADING_GUEST_DRIVER` -> Falcon teardown -> clear `sysmembar` -> free flush page -> `mb_lease_end` (`ledger_rem == 0`).

## 6. Tests, Concurrency Models, & Fuzzing

- **Host Unit Tests (`tests/test_lib.c`)**: `BOOT_0`/`BOOT_42`, BAR0/BAR1 slot math, `sysmembar` AD104 & GB203, WPR2 heap & downward layout (12 GiB AD104 `128 MiB`, 16 GiB GB203 `134 MiB`, `hi+0x20000` bound check), synthetic VBIOS (`IFR` + `PCIR` + `NPDE` + `BIT 0x70` + `PMU 0x85` + `FWSEC` `DMAP` patch), `"NVFW"` `.tlv` parser & Radix-3 builder, FSP EMEM/MCTP `COT v2` & `PRC`, 129-page `GspMem` wrap-around + XOR checksum + `CONTINUATION_RECORD`, CPU Sequencer opcodes `0..8`, GIN doorbell `129` + GSP `155` quiesce/fault-storm guard, PRAMIN window + trailing `read8`, MMU v2 (5-level) & MMU v3 (6-level) prepare/execute/unmap + TLB flush, VRAM buddy, full `AD104` & `GB203` sim boot/unload.
- **`check/` Concurrency Models (`tests/test_models.c`)**:
  - **Model 57 (`m57_nova_gin_quiesce_teardown`)**: GSP `SWGEN0` interrupt arrival racing with GIN quiesce (`LEAF` drain before `IRQSCLR`) and reverse teardown (`LEAF_EN_CLEAR` -> ISR sync -> `TOP_EN_CLEAR`) (planted bug: clearing `SWGEN0` before draining `LEAF[4]` wedges GSP interrupts forever).
  - **Model 58 (`m58_nova_pramin_tlb_order`)**: Concurrent PRAMIN window reposition + MMU PTE write racing with trailing `read8` flush and TLB invalidation (planted bug: repositioning PRAMIN or flushing TLB without holding `pramin_lock` + `read8` barrier reads stale/wrong VRAM address).
- **Fuzzer (`tests/fuzz_g7.c`)**: 50,000 `libFuzzer` + ASan/UBSan runs across VBIOS/IFR/PCIR/NPDE/BIT/FWSEC parser, `"NVFW"` `.tlv` parser, FSP MCTP/NVDM/PRC decoder, `GspMem` RPC + XOR checksum + CPU Sequencer bytecode parser, and MMU v2/v3 VA/PTE walkers.
- **QEMU 3-ISA Harness (`./mb novatest`)**: Loads `nova.ko` (preserving UEFI GOP `simpledrm`!), exercises both `AD104` (RTX 4070) and `GB203` (RTX 5070 Ti) units via unmodified C17 `nova-drm` UAPI (`DRM_IOCTL_VERSION == 0.0.0 "nova-drm"`, `DRM_IOCTL_NOVA_INFO` size-probe + 168-byte payload, `DRM_IOCTL_NOVA_GEM_CREATE` + page-alignment + error cases, `DRM_IOCTL_NOVA_GEM_INFO`, `mmap` + PRIME), verifies `dev.nova.0.*` / `dev.nova.1.*` sysctls & probe-time GIN doorbell + PRAMIN + MMU v2/v3 + BAR1 self-tests, and unloads `nova.ko` cleanly with `ledger_rem == 0`.

## 7. Explicit Non-Goals (Baseline Scope Boundary)

Per `nvidia-nova` §4.6.4 baseline scope:
- No `GR`/`CE`/`FIFO` (`GPFIFO`/`USERD`) engine submission RPCs yet.
- No `NVDisplay` KMS modesetting yet (UEFI GOP `simpledrm` stays active).
- No GSP-RM Client/Device handle RPCs or BAR2 `instmem` yet.
- Silicon-specific timing/firmware revisions will be refined once run on the physical X870E (RTX 4070) and B650E (RTX 5070 Ti) machines.
