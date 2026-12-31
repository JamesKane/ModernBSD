# Track G5 Bring-Up Report: Native AMD Radeon RDNA2 & Southern Islands (`amdgpu`)

*Completed 2026-12-30 across `amd64`, `arm64`, and `riscv64`.*

## Summary

Track G5 delivers ModernBSD's native C23 AMD Radeon RDNA2 (Raphael `1002:164e`, Navi 22 `1002:73df`) and Southern Islands (Tahiti XT / Mac Pro 6,1 FirePro D700 `1002:6798`) GPU driver (`drivers/src/radeon.c`, `amdgpu` 3.64.0 UAPI), pure zero-raw Layer 2 hardware engine (`lib/src/radeon.c`), loadable `amdgpu.ko` kernel module (`modules/amdgpu/amdgpu.c`), and a Layer 3 dynamic lease-backed sysctl registry (`core/exec/sysctl.c`) — cleanly sourced from BSD-2-Clause/MIT AbyssBSD-v2 notes/code and AMD's MIT `amdgpu_drm.h`, with zero LinuxKPI, zero GPL/LGPL code, zero floating-point, and zero raw-boundary escapes.

## Implemented Components

- **Layer 2 Pure Hardware Engine (`lib/include/lib/radeon.h`, `lib/src/radeon.c`):**
  - PCI identification (`1002:164e` Raphael, `1002:73df` Navi 22, `1002:6798` Tahiti XT), `DeviceInfo` (440B), `HwIpInfo` (40B), `memory_info` (96B), `vram_gtt` (24B), and per-generation `MMR_ALLOW` register read lists.
  - RDNA2 IP Discovery 10 KiB binary table parser + synthetic builder (`mb_radeon_discovery_parse`, `mb_radeon_discovery_build_synth`).
  - Two-pass bus-matching ACPI `VFCT` extractor, AtomBIOS VBIOS parser, and Southern Islands `BIOS_SCRATCH_4` memory-module patcher.
  - RDNA2 4-level 48-bit GPUVM (4 KiB pages, up to 8 MiB contiguous fragments, 2 MiB `PDE_IS_PTE` large entries) and Southern Islands 2-level 256 GiB GPUVM (8 MiB fragments).
  - Near/Far coalescing contiguous VRAM allocator (`mb_radeon_vram_init`/`take`/`give`) implementing `Reach` rules (`NEVER`, `NEEDED`, `UNSAID_MOVABLE`, `UNSAID_SHARED`).
  - PM4 (RDNA2 + SI), SDMA 5.2, and SI-DMA 1.0 packet encoders + IH 5.2.1 32-byte interrupt ring codec.
  - Southern Islands PowerPlay DPM policy (`mb_radeon_si_d700_default_pp`, `mb_radeon_si_dpm_plan`): 120 °C hot / 90 °C cool hysteresis, persistent `platform_limit` -> 300 MHz battery state, 450 µs GDDR5 blanking threshold, no boot display-clock voltage floor.
  - Register-faithful RDNA2 + SI IB execution simulator (`mb_radeon_sim_init`, `mb_radeon_sim_exec_ib`) for QEMU verification across all 3 ISAs.
- **Layer 3 Dynamic Lease-Backed Sysctl Registry (`core/include/core/sysctl.h`, `core/exec/sysctl.c`):**
  - Replaces hardcoded per-driver/per-unit sysctl OIDs in Layer 6 (`contract/syscall/src/sys_sysctl.c`) with `mb_sysctl_register`, `mb_sysctl_unregister`, and `mb_sysctl_unregister_owner` (exported via `.mb_ksymtab` in `image/src/ksymtab.c`).
  - In-flight handler refcounting + `mb_lease_enter`/`mb_lease_leave` protection prevents teardown races; Layer 6 handles all `arch_copyin`/`arch_copyout` so drivers and `.ko` modules remain pure kernel-memory callbacks.
  - Migrated `hw.dri.<n>.{name,busid,modesetting}` (`drivers/src/accel_core.c`), `dev.panthor.<unit>.*` (`drivers/src/panthor.c`), and `dev.drmn.<unit>.*` (`drivers/src/radeon.c`) onto dynamic registration/unregistration, removing 39 hardcoded OID entries from `sys_sysctl.c`.
- **Layer 4 / Layer 5 / Layer 6 DRM Syncobj & AMDGPU Driver:**
  - `services/include/services/accel.h`, `services/accel/accel_svc.c`, `contract/syscall/src/sys_vfs.c`:
    - Aligned DRM timeline syncobj ioctls to exact upstream `drm.h` numbers (`0xca` `TIMELINE_WAIT`, `0xcb` `QUERY`, `0xcc` `TRANSFER`, `0xcd` `TIMELINE_SIGNAL`), upgraded `SYNCOBJ_HANDLE_TO_FD`/`FD_TO_HANDLE` with strict flag validation, empty-export `EINVAL`, `handle == 0` allocation on import, and shared syncobj object FDs (`flags == 0`).
    - Aligned `SYNC_IOC_FILE_INFO` to the exact upstream 56-byte `struct sync_file_info` layout with recursive merged-fence `num_fences` counting and optional `sync_fence_info` array copyout.
    - Expanded DRM ioctl copyin/copyout path in `sys_vfs.c` up to 4 KiB (supporting 288-byte `DRM_IOCTL_AMDGPU_GEM_METADATA` and arbitrary upstream structs without increasing stack frames).
    - Dynamic collision-free `card_minor` / `render_minor` allocation in `drivers/src/accel_core.c`.
  - `drivers/src/radeon.c` & `modules/amdgpu/amdgpu.c`:
    - Full native C23 `amdgpu` 3.64.0 driver (`0x00..0x18` ioctls including `EOPNOTSUPP` on `USERQ*`), PCI probe for physical AMD GPUs with dual simulated RDNA2 Raphael (`drmn0`) + Southern Islands FirePro D700 (`drmn1`) fallback in QEMU, per-FD 4-level/2-level GPUVM page tables, `NO_CPU_ACCESS` Far VRAM `EPERM` enforcement, watchdog worker thread for per-ring RDNA2 hang resets & Mode-2/PCI-config full chip resets, Mac Pro 6,1 D700 `plimit` thermal clamping, KMS atomic commit, and clean `amdgpu.ko` load/unload (`ledger_rem == 0`).

## Verification Results (All 3 ISAs: `amd64`, `arm64`, `riscv64`)

| Suite | Result |
|---|---|
| `./mb check` | PASS — zero raw-boundary lines in `lib/`, `machine/`, `drivers/`, `services/`, non-ABI `contract/`, and `modules/`; `raw-boundary.tsv` unchanged (50 entries) |
| `./mb build` | PASS — 0 warnings / 0 errors across `amd64`, `arm64`, and `riscv64`, including `amdgpu.ko` W^X & ABI verification |
| `./mb test` | PASS — `abi --check` (390 headers), 4 positive × 3 ISAs + 9 negative compiler probes, 8/8 host ASan/UBSan suites (`lib_core_unit` including `test_radeon()`), **36 `check/` kernel concurrency models catching 40/40 planted bugs** (added Model 35 `radeon-reset-vs-submit` and Model 36 `radeon-si-thermal-plimit`) |
| `fuzz_g5` (`libFuzzer` + ASan/UBSan) | PASS — 50,000 runs over IP Discovery, ACPI VFCT/VBIOS, 4-level/2-level GPUVM, Near/Far VRAM allocator, SI PowerPlay DPM planner, and PM4/SDMA5/SI-DMA IB simulator (0 crashes, 0 UB, 0 leaks) |
| `./mb radtest` (`amd64`, `arm64`, `riscv64`) | PASS on all 3 ISAs — dynamic `kldload /boot/kernel/amdgpu.ko`, `kldstat -v`, dynamic `hw.dri.{2,3}.*` & `dev.drmn.{0,1}.*` sysctls, RDNA2 Raphael (`1002:164e`) `VERSION`/`INFO`/`DEV_INFO`/`HW_IP_INFO`/`MEMORY`/`VRAM_GTT`/`VBIOS`/`READ_MMR_REG`/`SENSOR`/`USERQ(EOPNOTSUPP)`, `GEM_CREATE`/`MMAP`/`VA`/`OP`/`METADATA`/`WAIT_IDLE`/`BO_LIST`/`CTX`/`CS`/`WAIT_CS` across GFX + Compute + SDMA5 rings, full `amdsync` suite (`poll`/`kqueue`/`SYNC_IOC_MERGE`/`SYNC_IOC_FILE_INFO`/`FD_TO_HANDLE`/shared object-FD/timeline wait+signal+query+transfer), 2-FD GPUVM isolation, PRIME dma-buf sharing, KMS atomic commit, GFX + Compute + SDMA5 ring hang recovery (`guilty flags=5`, `behind flags=1`, `ECANCELED`, idle ctx survival), Mode-2 APU chip reset, Southern Islands FirePro D700 (`1002:6798`) Far VRAM `NO_CPU_ACCESS` `EPERM`, 2-level GPUVM + GFX + Compute + SI-DMA 1.0 rings 0 & 1, Mac Pro 6,1 `plimit` clamp (`850 -> 300 -> 850 MHz`), SI hang -> full PCI-config chip reset, and `kldunload amdgpu` (`ledger_rem == 0`, dynamic sysctls cleanly removed) + clean `halt -p` |
| Regressions (`./mb panthtest`, `./mb heterotest`, `./mb modtest`, `./mb boot`) | PASS across all 3 ISAs |
