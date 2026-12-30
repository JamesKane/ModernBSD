# LLD: Mali-G720 CSF GPU Driver (`panthor`)

*Milestone: Track G4 (prerequisite for M8). Triggers: **C** (firmware queue scheduling, timeouts, resets), **D** (GPU MMU isolation, power-gated registers, thermal throttling).*

## 1. Purpose

Implement the native C23 Arm Mali-G720 (`panthor`) CSF (Command Stream Frontend) GPU driver in Layer 4 (`drivers/src/panthor.c`) with zero raw-boundary escapes, power-gated register access over the `gpu-mali` island, per-context GPU VA/MMU page-table management, unified thermal budget participation, explicit `dma-buf` + `sync_file` zero-copy submission, and lease-governed mid-stream unbind.

## 2. C23 Types & Tagged States

```c
enum mb_panthor_job_state : uint8_t {
    MB_PANTHOR_JOB_QUEUED = 0,
    MB_PANTHOR_JOB_WAITING_DEP = 1,
    MB_PANTHOR_JOB_RUNNING = 2,
    MB_PANTHOR_JOB_DONE = 3,
    MB_PANTHOR_JOB_TIMED_OUT = 4,
    MB_PANTHOR_JOB_ABORTED = 5,
};
```

- **Device identity:** Registers DRM render node `/dev/dri/renderD128` with `DRM_IOCTL_VERSION` name `"panthor"` (matching Mesa `panvk` / `panfrost` discovery).
- **Per-context GPU VM (`mb_panthor_vm_t`):** Maps `mb_buffer_t` backing pages into a per-context GPU VA table (`LPAE`/AArch64 stage-1 format descriptor); page-table allocations always occur *before* entering `mb_fence_signal_ctx_t`.
- **CSF Group & Queue Submission (`DRM_IOCTL_PANTHOR_GROUP_SUBMIT`):** Accepts input `dma-buf` (e.g., decoded VPU video surface), output `dma-buf` (e.g., display scan-out surface), explicit `in_sync_fd` (VPU decode fence), and returns `out_sync_fd` (GPU composite completion fence).

## 3. Power Island & Thermal Budget Integration

- Every submitted GPU job acquires a hold on the `gpu-mali` power island (`mb_power_island_hold`) and reports active engine demand (`mb_thermal_set_engine_demand(MB_ENG_GPU, demand_pct)`) to the M7 unified thermal controller.
- Before executing a batch, `panthor` queries its current thermal allocation (`mb_thermal_get_engine_state(MB_ENG_GPU, ...)`). Under reduced thermal budgets, `panthor` applies graceful frame-pacing/OPP throttling without dropping frames or starving CPU/VPU.
- When all CSF groups go idle, the `gpu-mali` hold releases and the M7 break-even timer powers the island OFF cleanly.

## 4. Zero-Copy Compositing & Fault Isolation

- `panthor` imports `dma-buf` surfaces directly via `mb_buffer_t` without copying pixels through CPU memory (`cpu_copy_bytes == 0`), using `mb_ww_mutex_t` to lock multi-buffer submission sets deadlock-free.
- On real Sky1 hardware (detected via machine-graph Mali MMIO block), CSF ring doorbells and GPU MMU registers are driven through `mb_live_regs_t` capability handles; in QEMU without a virtual Mali silicon block, the identical CSF queue, GPU VM, power-island, thermal-throttling, `mb_ww_mutex_t`, and zero-copy `mb_buffer_t` pipeline runs deterministically against the shared `mb_buffer_t` backing pages so every kernel contract path is exercised on all 3 ISAs.
- Job watchdog / reset: stalled jobs trigger CSF group reset and fail the job's `mb_fence_completer_t` with `MB_ETIMEDOUT`.

## 5. Mid-Stream Lease Unbind

- Ending `panthor`'s `mb_lease_t` closes the gate (`MB_ENXIO` for new submissions), aborts queued jobs, fails every in-flight `mb_fence_completer_t` with `MB_ENXIO`, unmaps GPU VM attachments, drops `gpu-mali` power holds, and verifies `ledger_rem == 0`.

## 6. Verification Plan

- Compile-time `-Wthread-safety` verification (power-gated registers + fence-signalling context exclusion).
- `check/` concurrency model `hetero_midstream_unbind` (Model 28).
- In-guest `panthor` VM/BO/group submit + zero-copy VPU→GPU→Display composite + thermal throttle + live mid-stream unbind via `./mb heterotest`.

## 7. Non-Goals

- Full hardware shader compiler (lives in Mesa `panvk` userland).
