# LLD: Native C23 Radeon RDNA2 & Southern Islands GPU Driver (`radeon` / `amdgpu`)

*Milestone: Track G5. Triggers: **D** (hardware DMA/reset/thermal safety), **C** (concurrent submit/reset/DPM), **I** (`amdgpu` 3.64 DRM UAPI).*

## 1. Purpose

Implement a native ISO C23 `amdgpu` 3.64 DRM driver (`drivers/src/radeon.c`) + pure Layer 2 hardware engine (`lib/include/lib/radeon.h`, `lib/src/radeon.c`) + loadable native C23 kernel module (`modules/amdgpu/amdgpu.ko`) driving:

1. **RDNA2 APU — Raphael (`1002:164e`, Radeon 610M, X870E):** GC 10.3.6, SDMA 5.2.6, DCN 3.1.5, PSP/SMU 13.0.5, IH 5.2.1; BAR5 registers, BAR2 doorbells, BAR0 256 MiB WC window over 512 MiB carved VRAM at `0xF4_0000_0000`.
2. **RDNA2 dGPU — Navi 22 (`1002:73df`, RX 6700/6750 XT, Z690):** GC 10.3.2, SDMA 5.2.2, DCN 3.0.0, PSP/SMU 11.0.11; BAR5/BAR2/BAR0 256 MiB near window + far GDDR6 (12,272 MiB total) at `0x80_0000_0000`.
3. **Southern Islands — Tahiti XT (`1002:6798`, Mac Pro 6,1 dual FirePro D700):** GCN 1.0, GFX 6.0, DCE 6.0, DMA 1.0, SMC PowerPlay DPM; **BAR2** registers (256 KiB), BAR0 256 MiB near window + 5.75 GiB far GDDR5 (6,144 MiB total) at `0xF4_0000_0000`, sharing one heatsink and fan with the Xeon CPU.

Zero LinuxKPI, zero `drm-kmod`, zero GPL/LGPL code, zero floating-point, and zero raw-boundary escapes. Sourced cleanly from AbyssBSD-v2's BSD-2-Clause/MIT Radeon & Southern Islands driver specifications and AMD's MIT `amdgpu_drm.h` UAPI.

## 2. C23 Types & Tagged States

```c
enum mb_radeon_part : uint8_t {
    MB_RADEON_PART_RAPHAEL = 0, /* 1002:164e RDNA2 APU (GC 10.3.6, DCN 3.1.5) */
    MB_RADEON_PART_NAVI22  = 1, /* 1002:73df RDNA2 dGPU (GC 10.3.2, DCN 3.0.0) */
    MB_RADEON_PART_TAHITI  = 2, /* 1002:6798 SI GCN 1.0 (GFX 6.0, DCE 6.0, D700) */
};

enum mb_radeon_engine : uint8_t {
    MB_RADEON_ENG_GFX = 0,
    MB_RADEON_ENG_DMA0 = 1,
    MB_RADEON_ENG_COMPUTE0 = 2, /* 2..9 = compute queues 0..7 (clients use 0..3) */
    MB_RADEON_ENG_DMA1 = 10,
};

enum mb_radeon_reach : uint8_t {
    MB_RADEON_REACH_NEVER = 0,          /* NO_CPU_ACCESS -> far VRAM preferred */
    MB_RADEON_REACH_NEEDED = 1,         /* CPU_ACCESS_REQUIRED -> near VRAM only */
    MB_RADEON_REACH_UNSAID_MOVABLE = 2, /* private BO: large (>1/16 near) -> far */
    MB_RADEON_REACH_UNSAID_SHARED = 3,  /* shared/scanout BO: near, else far */
};
```

## 3. Layer 2 Pure Hardware Engine (`lib/include/lib/radeon.h`, `lib/src/radeon.c`)

Zero-allocation, zero-float, zero-raw-boundary C23 library tested directly under Host ASan/UBSan and 50,000-run libFuzzer (`fuzz_g5`):

1. **IP Discovery Binary Parser (`mb_radeon_discovery_parse`, `mb_radeon_discovery_build_synth`):** validates the 10 KiB VRAM discovery region (`0x28211407` signature, 16-bit byte-sum checksums on header/IPDS/HARV/GC tables, die/IP counts, segment bases, harvested instances, and GC topology).
2. **ACPI `VFCT` & AtomBIOS VBIOS Parser (`mb_radeon_vfct_find`, `mb_radeon_vbios_parse`):** two-pass bus-matching VFCT extraction (exact PCI bus match wins for Mac Pro 6,1 dual D700s on bus 2 and bus 6; fallback otherwise), `0x55 0xAA` + `"ATOM"` validation, command/data table lookup, boot clocks (data table 4), and `BIOS_SCRATCH_4` memory-module patching for Tahiti reset.
3. **RDNA2 4-Level GPUVM (`mb_radeon_vm4_*`):** 48-bit VA, 4 KiB pages, 512 entries/table, `VALID`/`SYSTEM`/`SNOOPED`/`EXECUTABLE`/`READABLE`/`WRITEABLE`/`PRT`/`PDE_IS_PTE`, memory types (`NC`/`WC`/`CC`/`UC`), fragment runs up to 8 MiB (`LARGEST_RUN = 11`), and 2 MiB large PDEs.
4. **Southern Islands 2-Level GPUVM (`mb_radeon_vm2_*`):** 256 GiB VA, 512 KiB root directory + 8 KiB page tables (4 MiB per block), video offset vs system bus address, 8 MiB max fragment runs (`FRAGMENT = 11`), and shadow-copy comparison for VRAM survival across PCI-config reset.
5. **Near/Far Contiguous VRAM Allocator (`mb_radeon_vram_*`):** coalescing free-run allocator enforcing the `Reach` placement rules, 1/4-pool single-allocation cap, 8 MiB alignment for far runs, and `NO_CPU_ACCESS` (`EPERM`) tracking.
6. **PM4 (RDNA2 & SI) + SDMA 5.2 + SI DMA 1.0 Packet Builders & IH 5.2.1 Decoder:** type-3 PM4 headers (`WRITE_DATA`, `WAIT_REG_MEM`, `INDIRECT_BUFFER`, `RELEASE_MEM`, `ACQUIRE_MEM`, `CONTEXT_CONTROL`, `SURFACE_SYNC`, `EVENT_WRITE_EOP`, `SWITCH_BUFFER`, `FILLER`), SDMA 5.2 (`WRITE`, `COPY`, `CONST_FILL`, `POLL_REGMEM`, `FENCE`, `TRAP`, `INDIRECT`), SI DMA 1.0 (`WRITE`, `COPY`, `NOP`), and IH 5.2.1 32-byte ring entry decoding.
7. **`amdgpu` 3.64 UAPI Struct Codecs:** `DeviceInfo` (440 bytes), `HwIpInfo` (40 bytes), `memory_info` (96 bytes), `vram_gtt` (24 bytes), `firmware` (8 bytes), and `MMR_ALLOW` allow-lists for Raphael, Navi 22, and Tahiti.
8. **Southern Islands PowerPlay DPM Policy (`mb_radeon_si_dpm_plan`):** pure planner enforcing virtual-voltage resolution, no display-clock voltage floor unless a high-clock display is active, 450 µs GDDR5 vertical blank switching threshold, 120 °C hot / 90 °C cool hysteresis, and persistent `platform_limit` (forcing the 300 MHz battery state on FirePro D700 whenever the Mac Pro SMC power limit is active — state, not edge).
9. **Register-Faithful RDNA2 + Southern Islands Hardware Simulator (`mb_radeon_sim_*`):** real 4-level (RDNA2) and 2-level (SI) page-table walks, PM4 (`WRITE_DATA`, `WAIT_REG_MEM`, `INDIRECT_BUFFER`) + SDMA 5.2 (`WRITE`, `COPY`, `CONST_FILL`, `POLL_REGMEM`) + SI DMA 1.0 (`WRITE`, `COPY`) execution across GFX, Compute, and DMA rings, IH 5.2.1 interrupt ring delivery, ring reset, Mode-1/2 & PCI-config chip reset, and SI DPM / thermal state transitions.

## 4. `amdgpu` 3.64 DRM UAPI & Driver Contract (`drivers/src/radeon.c`, `modules/amdgpu/amdgpu.c`)

- Driver name: `"amdgpu"`, version `3.64.0`.
- Supported driver ioctls (`DRM_COMMAND_BASE = 0x40 + nr`):
  - `0x00 GEM_CREATE`, `0x01 GEM_MMAP`, `0x02 CTX` (`ALLOC`/`FREE`/`QUERY`/`QUERY2`/`GET_STABLE_PSTATE`/`SET_STABLE_PSTATE`), `0x03 BO_LIST` (`CREATE`/`DESTROY`/`UPDATE`), `0x04 CS` (`IB`, `FENCE`, `DEPENDENCIES`, `SYNCOBJ_IN`, `SYNCOBJ_OUT`, `BO_HANDLES`, `SYNCOBJ_TIMELINE_WAIT`, `SYNCOBJ_TIMELINE_SIGNAL`), `0x05 INFO` (`ACCEL_WORKING`, `CRTC_FROM_ID`, `HW_IP_INFO`, `HW_IP_COUNT`, `TIMESTAMP`, `FW_VERSION`, `NUM_BYTES_MOVED`, `VRAM_USAGE`, `GTT_USAGE`, `GDS_CONFIG`, `VRAM_GTT`, `READ_MMR_REG`, `DEV_INFO`, `VIS_VRAM_USAGE`, `NUM_EVICTIONS`, `MEMORY`, `VBIOS`, `SENSOR`, `NUM_VRAM_CPU_PAGE_FAULTS`, `VRAM_LOST_COUNTER`, `MAX_IBS`), `0x06 GEM_METADATA`, `0x07 GEM_WAIT_IDLE`, `0x08 GEM_VA` (`MAP`/`UNMAP`/`CLEAR`/`REPLACE`), `0x09 WAIT_CS`, `0x10 GEM_OP`, `0x12 WAIT_FENCES`, `0x13 VM`, `0x14 FENCE_TO_HANDLE`.
  - `0x16..0x18` (`USERQ`, `USERQ_SIGNAL`, `USERQ_WAIT`) return `MB_EOPNOTSUPP` (no firmware user-queue scheduler on RDNA2/SI).
- Standard DRM syncobj timeline ioctls aligned to upstream Linux/FreeBSD `drm.h` (`0xca TIMELINE_WAIT`, `0xcb QUERY`, `0xcc TRANSFER`, `0xcd TIMELINE_SIGNAL`), plus `HANDLE_TO_FD` (`0xc1`) / `FD_TO_HANDLE` (`0xc2`) supporting both `sync_file` (`flags == 1`) and syncobj object FD sharing (`flags == 0`).
- FreeBSD discovery & control sysctls: `hw.dri.<N>.{name,busid,modesetting}` and `dev.drmn.<unit>.{%desc,chip,vram,irq,resets,chip_reset,dpm,plimit,sink}`.

## 5. Ownership, Lifetimes, & Lock Ordering

- Lock order (strictly ascending, enforced by WITNESS and `check/` models):
  1. `reset_lock` (sleeplock, `MB_RANK_GPU` domain) — serializes ring/chip resets against submissions and VM updates.
  2. `core_lock` (sleeplock) — protects per-file address spaces, contexts, BO metadata, BO lists, and ring submission.
  3. `vram_lock` (spinlock) — protects Near/Far VRAM free runs.
  4. `state_lock` (spinlock) — protects DPM state, `platform_limit`, thermal telemetry, and worker wakeup.
- Fence signalling runs strictly under `mb_fence_signal_ctx_t` (`MB_EXCLUDES(g_sleepable_cap)`).
- Dynamic module lifecycle (`amdgpu.ko`): registers a PCI driver via `mb_pci_register_driver()` for `1002:{164e,73df,6798}` (and attaches simulated RDNA2 + Southern Islands D700 devices in QEMU when no physical AMD PCI GPU is present). `quiesce`/`detach` unregisters DRM nodes, stops workers, tears down child leases, and frees every DMA/memory grant before `mb_lease_end` (`ledger_rem == 0`).

## 6. Failure Handling & Recovery

- **RDNA2 ring hang (2 s watchdog):** resets the hung engine ring (`CP_VMID_RESET` / `UNMAP_QUEUES` / SDMA soft reset). The guilty context reads `STATE_RESET | STATE_GUILTY (0x5)` and fails subsequent `CS` with `ECANCELED`; contexts behind it on that ring read `STATE_RESET (0x1)` and fail with `ECANCELED`; idle and new contexts continue cleanly.
- **RDNA2 full chip reset (`dev.drmn.<N>.chip_reset=1` or failed ring reset):** halts rings, saves/restores memory layout, triggers Mode-2 (Raphael) or Mode-1 (Navi 22, incrementing `VRAM_LOST_COUNTER`) reset + `ASIC_Init`, rewrites client page tables from shadow copies, and resumes display scan-out.
- **Southern Islands full chip reset (10 s watchdog or `chip_reset=1`):** shuts down SMC DPM first, leaves RLC untouched after fault, performs PCI-config reset (`si_gpu_pci_config_reset`), preserves `BIOS_SCRATCH_4` memory module across `ASIC_Init`, compares VRAM page-table entries against shadow copies (only sets `STATE_VRAM_LOST` if entries differ), keeping idle contexts alive for Mesa's shader-upload helper context.
- **Mac Pro 6,1 thermal safety:** `platform_limit` is evaluated as persistent state under lock (including at initial DPM start) and always drops the D700 to its 300 MHz floor until both `platform_limit == false` and GPU temperature `< 90 °C`.

## 7. Verification Plan

- Host ASan/UBSan unit tests (`tests/test_lib.c` `test_radeon()`).
- 50,000-run `libFuzzer` + ASan/UBSan campaign (`tests/fuzz_g5.c`).
- Two new `check/` concurrency models (`tests/test_models.c`): Model 35 (`radeon-reset-vs-submit`) and Model 36 (`radeon-si-thermal-plimit`) — 36 models / 40 planted bugs total.
- Full 3-ISA (`amd64`, `arm64`, `riscv64`) in-guest `./mb radtest` exercising dynamic `kldload /boot/kernel/amdgpu.ko`, RDNA2 + Southern Islands `amdgpu` 3.64 UAPI, GFX/Compute/SDMA rings, `amdsync` syncobj/sync_file/timeline/kqueue, PRIME sharing, Near/Far VRAM + `NO_CPU_ACCESS`, KMS atomic modeset/flip, ring hang recovery, chip reset, Mac Pro D700 `plimit` thermal clamping, and clean `kldunload amdgpu` (`ledger_rem == 0`).

## 8. Non-Goals

- Video decode/encode engines (VCN / UVD 3.1 / VCE) and user-mode queues (`USERQ`).
- Interlaced display modes and HDMI 2.1 FRL / SCDC scrambling above 340 MHz.
