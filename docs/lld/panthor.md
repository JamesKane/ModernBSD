# LLD: Arm Mali-G720 CSF GPU Driver (`panthor`)

*Milestone: Track G4 (real hardware-faithful Mali-G720 CSF driver, sourced from the clean-room panthor specification and AbyssBSD-v2's BSD-2-Clause driver). Triggers: **I** (Panthor 1.6 DRM UAPI + DRM driver hooks), **C** (firmware queue scheduling, 10 ms turns, 5 s watchdog, MMU fault lock ordering, hang recovery, idle power-down), **D** (Sky1 5-step power/reset/RCSU sequence, GPU MMU isolation, never freeing memory while mapped or while a stuck GPU runs).*

## 1. Purpose

Implement the complete, hardware-faithful native C23 Arm Mali-G720-Immortalis (`CIXH5000`) Command Stream Frontend (`panthor`) GPU driver with zero raw-boundary escapes in `lib/`, `machine/`, `drivers/`, `services/`, non-ABI `contract/`, and `modules/`:

1. **Layer 2 (`lib/panthor`):** Pure, host-testable, fuzz-hardened Mali CSF register map, GPU identification, Sky1 core harvesting & system-cache setup, soft reset / L2 power / cache flush sequences, 4-level AArch64 LPAE GPU MMU page tables & AS commands, untrusted `mali_csffw.bin` binary parser, 64-bit CSF ring instruction encoder, CSF firmware shared-memory interface (v3.x & v4.x), 10 ms turn scheduler (`plan` with 100 ms starvation protection), 5 s per-queue job watchdog (`watch` with 4-at-once `held_back` blame), and a register-faithful Mali-G720 CSF hardware simulator (`mb_panthor_sim_*`) for QEMU & host verification.
2. **Layer 4 (`drivers/src/panthor.c`) & Loadable Module (`modules/panthor/panthor.ko`):** Full Panthor 1.6 DRM render node (`/dev/dri/renderD128`), Sky1 5-step power-on sequence (SCMI domain 21 over TF-A SMC `0xC2000001`, SCMI clocks 31/32/272/30, `GPUP` `CIXH5001` `_PR0._ON`, S5 reset controller `0x16000000` line 9 without touching `gpu_rcsu_reset` 119, RCSU `PGCTRL` bit 0), lazy MCU boot (never at attach), 50 ms idle autosuspend with group suspend/resume and firmware reload, per-file GPU VMs with lock/flush/unlock `VM_BIND`, groups/queues/rings, tiler heaps with `CS_TILER_OOM` growth, MMU fault slot disable before core lock, firmware hang detection & reset recovery, `dev.panthor.0.{mcu,power,resets,test_hang,mcu_boot}` + `hw.dri.*` sysctls, and seamless M8 zero-copy `dma-buf` compositing.

## 2. C23 Types & Tagged States

```c
enum mb_panthor_group_state : uint8_t {
    MB_PANTHOR_GRP_CREATED = 0,
    MB_PANTHOR_GRP_ACTIVE = 1,
    MB_PANTHOR_GRP_TERMINATED = 2,
};

enum mb_panthor_power_phase : uint8_t {
    MB_PANTHOR_PWR_OFF = 0,
    MB_PANTHOR_PWR_ON = 1,
    MB_PANTHOR_PWR_FAULTED = 2,
    MB_PANTHOR_PWR_CLOSED = 3,
};

enum mb_panthor_watch_look : uint8_t {
    MB_PANTHOR_LOOK_IDLE = 0,
    MB_PANTHOR_LOOK_UNTIL = 1,
    MB_PANTHOR_LOOK_OVERDUE = 2,
};

enum mb_panthor_fw_cache : uint8_t {
    MB_PANTHOR_FW_CACHE_NONE = 0,
    MB_PANTHOR_FW_CACHE_CACHED = 1,
    MB_PANTHOR_FW_CACHE_UNCACHED_COH = 2,
    MB_PANTHOR_FW_CACHE_CACHED_COH = 3,
};
```

- **Register window abstraction (`mb_panthor_regs_t`):** Every register read/write goes through a 32-bit `read32`/`write32` vtable (plus 64-bit low-then-high config helpers and high/low/high carry-safe counter reads). Real Sky1 metal binds `mb_live_regs_t` capability handles; QEMU/host binds `mb_panthor_sim_t` so the exact same driver code executes against simulated Mali registers, real LPAE page tables, and real CSF instructions on `amd64`, `arm64`, and `riscv64`.
- **Panthor 1.6 UAPI (`0x40..0x4e`):** `DRM_IOCTL_PANTHOR_DEV_QUERY` (`0x40`: `GPU_INFO`, `CSIF_INFO`, `TIMESTAMP_INFO`, `GROUP_PRIORITIES_INFO`), `VM_CREATE` (`0x41`), `VM_DESTROY` (`0x42`), `VM_BIND` (`0x43`: `MAP`, `UNMAP`, `SYNC_ONLY`, sync/async), `VM_GET_STATE` (`0x44`), `BO_CREATE` (`0x45`), `BO_MMAP_OFFSET` (`0x46`), `GROUP_CREATE` (`0x47`), `GROUP_DESTROY` (`0x48`), `GROUP_SUBMIT` (`0x49`), `GROUP_GET_STATE` (`0x4a`), `TILER_HEAP_CREATE` (`0x4b`), `TILER_HEAP_DESTROY` (`0x4c`), `BO_SET_LABEL` (`0x4d`), `SET_USER_MMIO_OFFSET` (`0x4e`), plus `LATEST_FLUSH_ID` read-only `mmap` page at `1<<56` (64-bit) / `1<<43` (32-bit).
- **Standard DRM Syncobj UAPI:** 32-byte `DRM_IOCTL_SYNCOBJ_WAIT` (`0xc3`) with user handle array and absolute `CLOCK_MONOTONIC` deadline, `SYNCOBJ_RESET` (`0xc4`), `SYNCOBJ_QUERY` (`0xc8`), `SYNCOBJ_TRANSFER` (`0xc9`), `SYNCOBJ_TIMELINE_WAIT` (`0xca`), and `SYNCOBJ_TIMELINE_SIGNAL` (`0xcb`).

## 3. Sky1 Hardware Facts & Power-On Sequence

- **ACPI / FDT identity:** `CIXH5000` (RCSU `0x15000000` 64 KiB shared; GPU `0x15010000` 4.5 MiB; level GSIVs `0x10D` JOB, `0x10E` MMU, `0x10F` GPU), `CIXH5001` (`GPUP` power resource `_PR0._ON`), `CIXHA020` (S5 reset controller `0x16000000`).
- **Strict 5-step power-on order (hardware faults/SErrors if violated):**
  1. SCMI power domain 21 ON via TF-A SMC `0xC2000001` (shmem `0x84380000`).
  2. SCMI clocks `gpu_clk_core` (31), `gpu_clk_stacks` (32), `gpu_clk_200M` (272), `gpu_clk_400M` (30) enabled via CIX MBX6 (`0x06590000`).
  3. `GPUP` (`CIXH5001`) `_PR0._ON` unconditionally (even when `_STA` reads on), enabling RCSU `PGCTRL` power gates (`0xFFC | 0x1000`) and SRAM memory repair (`DMRP`).
  4. S5 reset controller `0x16000000` line 9 (`0x400` bit 6, active-low) pulsed 20 µs. **Never pulse `gpu_rcsu_reset` (119).**
  5. RCSU `PGCTRL` (`0x218`) bit 0 set to enable Q-channel clock gating.
- **Coherency & Harvesting:** `_CCA=1` is overridden to non-coherent CPU mappings (write-combined) + `COHERENCY_ACE_LITE | (coherency_features & SHAREABLE_CACHE)` so buffers share cleanly with the Sky1 display DPU. `shader_present` is masked with `RCSU_FUSES` (`0x304` bits `[27:4]`). `SYSC_PBHA_OVERRIDE3 = 0x22000000` and `SYSC_ALLOC[0..7]` are programmed before L2 power-up.

## 4. Ownership, Lifetimes, & Lock Hierarchy

- **Lock order:**
  1. `power_lock` (sleep lock rank 3): serializes runtime power-on / 50 ms idle power-off transitions.
  2. `core_lock` (sleep lock rank 4): protects VMs, groups, queues, CSG slots, MMU AS slots, and firmware state.
  3. `events_lock` (sleep lock rank 5): serializes interrupt rawstat read/clear against reset/recovery.
  4. `state_lock` (`MB_RANK_GPU = 35`): protects atomic wakeups, closed-file queue, and status strings.
- **MMU fault lock-ordering invariant:** On an MMU fault interrupt, the interrupt thread MUST disable the faulting AS slot (`mmu::disable`) *before* acquiring `core_lock`, because a thread holding `core_lock` may be waiting on the firmware that the fault stalled.
- **Memory safety invariant:** Backing pages of user BOs, page tables, rings, sync objects, suspend buffers, and tiler heap chunks are NEVER freed while mapped on an active GPU or if `soft_reset` fails (`stuck == true`, retained in `kept` quarantine).

## 5. Scheduling, Watchdog, Power, & Recovery

- **10 ms Turns (`mb_panthor_plan`):** While ≥ 2 groups have work or one waits for a CSG/AS slot, the worker rotates equal-priority groups every 10 ms. Idle resident groups stay ahead of equals for low-latency bursts; a starved lower-priority group (waiting ≥ 100 ms) leads ahead of all non-realtime groups for one turn (at most once per 100 ms).
- **5 s Watchdog (`mb_panthor_watch`):** Each queue's clock advances only during turns when its group is resident and NOT `held_back` (by a higher-priority group or by ≥ 4 higher-CSG-priority resident groups). Overdue groups are terminated with `STATE_TIMEDOUT` (`0x1`) without resetting the GPU.
- **50 ms Idle Power-Down:** After 50 ms with no work in flight, resident groups are suspended to their suspend buffers, L2 caches are flushed (`SUSPEND`), firmware is halted and stopped, AS slot 0 is unbound, L2 is powered down, soft reset runs, and the `gpu-mali` island hold is released. On next request, supplies rise, firmware reloads from cached image, and suspended groups resume with intact registers.
- **Hang Recovery:** Unexpected `MCU_STATUS != 1`, unanswered ping (every 12 s), unanswered CSG/AS command, or `CS_UNRECOVERABLE` (`0x41`) triggers reset recovery: mask blocks, flush `SUSPEND`, `MCU_CONTROL=0`, `soft_reset`, mark on-firmware groups `STATE_TIMEDOUT | STATE_INNOCENT` (`0x5`), keep suspended groups intact, reload firmware, and resume.

## 6. Verification Plan

- **Host ASan/UBSan unit tests (`tests/test_lib.c`):** Probe/harvesting, soft reset/L2/flush against register model, 4-level LPAE MMU map/unmap/walk/lockaddr, `mali_csffw.bin` parser edge cases, CSF ring encoding, CSF interface discovery/config/ping/halt/CSG/CS, `plan` fairness & starvation bounds, `watch` & `held_back`, and full `mb_panthor_sim` execution.
- **Fuzzer (`tests/fuzz_g4.c`):** 50,000 `libFuzzer` + ASan/UBSan runs covering `mali_csffw.bin` parsing, CSF shared-section discovery, LPAE MMU operations, and Panthor UAPI validation.
- **`check/` Concurrency Models (`tests/test_models.c`):**
  - Model 33 (`panthor-fault-lock-order`): proves MMU fault handler disabling the faulting AS slot before `core_lock` prevents deadlock with a synchronous firmware wait (planted bug: taking `core_lock` first deadlocks).
  - Model 34 (`panthor-hang-recovery`): proves reset-before-failing-jobs and retaining memory when reset fails prevent GPU DMA use-after-free (planted bug: freeing/completing before reset completes).
- **Live 3-ISA QEMU Integration (`./mb panthtest` + `./mb heterotest`):** Runs ported `pt_job` (basic `[TARGET]+=5`, `fault`, `idle 80` across 50 ms power-down, `hang 1` & `hang 2` via `dev.panthor.0.test_hang`, `limit 3` & `limit 4`, `share 10 2`), tiler heap create/OOM/destroy, `LATEST_FLUSH_ID` mmap, `DEV_QUERY`, timeline syncobjs, `panthor.ko` `kldload`/`kldunload` with `ledger_rem == 0`, and full M8 zero-copy pipeline across `amd64`, `arm64`, and `riscv64`.

## 7. Non-Goals

- Protected mode (DRM content protection) and Arch 14 PWR block delegation.
- Userspace shader compilation (lives in Mesa `panfrost` / `panvk`).
