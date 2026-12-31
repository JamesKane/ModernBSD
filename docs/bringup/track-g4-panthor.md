# Track G4 Bring-Up Report: Arm Mali-G720-Immortalis CSF (`panthor`)

*Completed 2026-12-30 across `amd64`, `arm64`, and `riscv64`.*

## Summary

Track G4 upgrades ModernBSD's `panthor` driver from the initial M8 pipeline shim into a complete, native C23 Arm Mali-G720-Immortalis CSF GPU driver (`drivers/src/panthor.c`), pure zero-raw Layer 2 hardware engine (`lib/src/panthor.c`), and loadable `panthor.ko` kernel module (`modules/panthor/panthor.c`) — cleanly derived from the BSD-2-Clause AbyssBSD-v2 panthor architecture and Collabora's MIT Panthor 1.6 UAPI specification, with zero LinuxKPI, zero GPL/LGPL code, and zero raw-boundary escapes.

## Implemented Components

- **Layer 1 / Layer 2 Platform & Pure CSF Engine:**
  - `arch/include/arch/platform.h`, `arch/src/platform_hw.c`: `arch_smc_call()` on `arm64` (reusing `arm64_smccc_call` without expanding `raw-boundary.tsv`) for CIX Sky1 TF-A SCMI power-domain / clock calls.
  - `machine/include/machine/graph.h`, `machine/src/{resolve.c,fdt.c,corrections.c}`: `MB_BLK_GPU`, `MB_BLK_RESET`, `MB_BLK_POWER`, FDT `arm,mali-valhall-csf` recognition, and Sky1 `CIXH5000` (RCSU `0x15000000` + GPU `0x15010000` + GSIVs `0x10d..0x10f`) and `CIXHA020` (S5 reset `0x16000000`) board entries.
  - `lib/include/lib/panthor.h`, `lib/src/panthor.c`: zero-allocation, zero-float, zero-raw-boundary Mali CSF hardware engine:
    - Register map, carry-safe 64-bit counters (`TIMESTAMP`, `CYCLE_COUNT`), `mb_panthor_probe`, and product identification (`Mali-G720-Immortalis`, `0xc870`).
    - CIX Sky1 harvesting (`mb_panthor_sky1_harvested`), ACE-Lite coherency + `SYSC_ALLOC` programming, and S5 reset bit helpers.
    - Soft reset, L2 power up/down, cache flush, and IRQ block masking.
    - 4-level AArch64 stage-1 4 KiB LPAE GPU MMU (`map`, `unmap`, `walk`, `memattr`, `transcfg`, `lockaddr`, AS commands).
    - Untrusted `mali_csffw.bin` binary parser (`mb_panthor_fw_parse`) + synthetic v3.13.0 firmware image builder (`mb_panthor_fw_build_synth`).
    - 64-bit CSF ring instruction encoder and 16-word job builder (`mb_panthor_ring_build_job`).
    - CSF v3.x/v4.x shared interface (`discover`, `configure`, `ping`, `request_halt`, `halted`, `start_group`, `stop_group`, `set_priority`, `program_stream`, `stop_stream`, `csg`/`cs`).
    - 10 ms round-robin turn scheduler (`mb_panthor_plan`, `mb_panthor_pick_priorities`, `mb_panthor_pick_csg_priority`) with 100 ms starvation boost.
    - 5 s per-queue job watchdog (`mb_panthor_watch_look`, 4-at-once `mb_panthor_held_back`).
    - Register-faithful Mali-G720 CSF + real 4-level LPAE page-table simulator (`mb_panthor_sim_*`) for QEMU verification across all 3 ISAs.
- **Layer 3 / Layer 4 / Layer 5 / Layer 6 Infrastructure & Driver:**
  - `core/exec/{wait.c,fence.c}`, `core/mem/buffer.c`, `core/include/core/lease.h`, `lib/include/lib/lease.h`: `mb_now_ns()`, `mb_delay_us()`, `mb_fence_wait_ns()`, `mb_buffer_get_phys_pages()`, `mb_vm_obj_create_page_data()`, and expanded `MB_LEASE_MAX_GRANTS` / `MB_LEASE_MAX_DMAS` (256) for multi-group GPU DMA ledgers.
  - `drivers/include/drivers/accel.h`, `drivers/src/accel_core.c`, `services/accel/accel_svc.c`, `contract/syscall/src/{sys_vfs.c,sys_mem.c,sys_sysctl.c}`:
    - Downward-only `mb_drm_ioctl_ctx_t` callback dispatch for driver-private DRM ioctls (`0x40..0x9f`), `file_closed`, `mmap_special` (`offset >= 1ULL << 43`), and `/boot/firmware/<relpath>` VFS firmware loading.
    - Full DRM binary & timeline syncobj ioctls (`SYNCOBJ_WAIT`, `SYNCOBJ_RESET`, `SYNCOBJ_SIGNAL`, `SYNCOBJ_QUERY`, `SYNCOBJ_TRANSFER`, `SYNCOBJ_TIMELINE_WAIT`, `SYNCOBJ_TIMELINE_SIGNAL`).
    - M8 synthetic zero-copy composite ioctl relocated to `0x5f` (`MB_DRM_NR_MB_COMPOSITE`) so `0x40..0x4e` match Panthor 1.6 UAPI 1:1.
    - Sysctls `hw.dri.2.{name,busid}` and `dev.panthor.0.{%desc,mcu,power,resets,test_hang,mcu_boot}`.
  - `drivers/src/panthor.c`: complete zero-raw Arm Mali-G720 CSF driver with Sky1 5-step power sequence (SCMI PD 21 via SMC `0xC2000001`, clocks 31/32/272/30, `GPUP` power gates, S5 reset line 9 without touching `gpu_rcsu_reset` 119, RCSU `0x218 |= 1`), QEMU CSF/LPAE fallback, lazy MCU boot, 50 ms idle autosuspend/resume with firmware reload & register preservation, Panthor 1.6 UAPI (`0x40..0x4e`) + `LATEST_FLUSH_ID` mmap page, 10 ms turn scheduler & 5 s watchdog worker thread, deadlock-free MMU fault AS disable before `core_lock`, hang detection & reset-before-fail recovery, tiler heaps with `CS_TILER_OOM` growth, preserved M8 zero-copy composite hook, and lease-governed unbind/rebind.
  - `modules/panthor/panthor.c` & `image/src/ksymtab.c`: loadable native C23 `panthor.ko` module with `quiesce`/`detach` cleanly unbinding `panthor0` before module lease teardown (`ledger_rem == 0`).

## Verification Results (All 3 ISAs: `amd64`, `arm64`, `riscv64`)

| Suite | Result |
|---|---|
| `./mb check` | PASS — zero raw-boundary lines in `lib/`, `machine/`, `drivers/`, `services/`, non-ABI `contract/`, and `modules/`; `raw-boundary.tsv` unchanged (50 entries) |
| `./mb build` | PASS — 0 warnings / 0 errors across `amd64`, `arm64`, and `riscv64`, including `panthor.ko` W^X & ABI verification |
| `./mb test` | PASS — `abi --check` (390 headers), 4 positive × 3 ISAs + 9 negative compiler probes, 8/8 host ASan/UBSan suites (`lib_core_unit` including `test_panthor()`), **34 `check/` kernel concurrency models catching 38/38 planted bugs** (added Model 33 `panthor-fault-lock-order` and Model 34 `panthor-hang-recovery`) |
| `fuzz_g4` (`libFuzzer` + ASan/UBSan) | PASS — 50,000 runs over untrusted `mali_csffw.bin` parser, CSF shared interface discovery, 4-level LPAE MMU map/unmap/walk, and 10 ms turn scheduler (0 crashes, 0 UB, 0 leaks) |
| `./mb panthtest` (`amd64`, `arm64`, `riscv64`) | PASS on all 3 ISAs — lazy MCU pre-boot sysctls (`MCU not started`, `off, switched off 0 times`), `DEV_QUERY` (`GPU_INFO`, `CSIF_INFO`, `TIMESTAMP_INFO`, `GROUP_PRIORITIES_INFO`), 64-bit & 32-bit `LATEST_FLUSH_ID` mmap, basic `[TARGET]+=5`, binary & timeline syncobj point 7 + `SYNCOBJ_QUERY`, tiler heap create / `CS_TILER_OOM` chunk growth / destroy, unmapped VA MMU fault (`STATE_FATAL_FAULT`), 3× 50 ms idle autosuspend/resume with saved work registers, `hang 1` (immediate MCU status IRQ, ~1.4–2.0 ms recovery) & `hang 2` (masked IRQ detected via ping, ~4.2–5.4 s recovery) with `STATE_TIMEDOUT \| STATE_INNOCENT (0x5)` and kept group survival, 5 s watchdog `limit` (3 stuck groups terminated without GPU reset while busy group completes 240+ jobs), 10 ms turn scheduler `share` (8 medium + 2 low groups across 8 CSG slots with fair medium shares and zero low-priority starvation), and live built-in `unbind` (`ledger_rem=0`) → `kldload panthor.ko` → GPU test → `kldunload panthor` (`ledger_rem=0`) + clean `halt -p` |
| Regressions (`./mb heterotest`, `./mb modtest`, `./mb boot`) | PASS across all 3 ISAs |
