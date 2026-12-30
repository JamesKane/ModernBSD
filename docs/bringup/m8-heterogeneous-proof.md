# ModernBSD M8 Heterogeneous Proof & Track G1–G4 Bring-Up Report

*Completed: 2026-12-30.* This document summarizes the Milestone M8 (Heterogeneous proof) and prerequisite Track G1–G4 (native C23 DRM core, engine buffers/fences, Sky1 display chain, Mali-G720 `panthor`, and Sky1 Linlon VPU + Zhouyi NPU) implementation and verification across `amd64`, `arm64`, and `riscv64`.

## 1. Charter D14 & Native C23 Architecture (Zero LinuxKPI, Zero Raw Escapes)

- **Charter D14 settled:** Native C23 DRM core and GPU/display/media drivers with zero LinuxKPI, zero `drm-kmod`, and zero raw-boundary escapes in `lib/`, `core/exec/fence.c`, `core/mem/buffer.c`, `drivers/`, `services/`, and `contract/syscall/`.
- **Pure C23 `lib/accel` (`lib/include/lib/accel.h`, `lib/src/accel.c`):** Overflow-checked FourCC surface validation (`XRGB8888`, `ARGB8888`, `NV12`, `P010`, `YUYV`), EDID 1.3/1.4 parser, DisplayPort link math, pure KMS atomic commit validator (`mb_kms_atomic_check`), affine fence completer core (`mb_fence_core_t`), wound/wait multi-buffer lock core (`mb_ww_lock_core_t`), display component aggregator (`mb_comp_agg_t`), media/NPU job validators, and integer heterogeneous thermal QoS evaluator (`mb_hetero_eval_qos`).
- **L3 Core Primitives (`core/include/core/accel.h`, `core/exec/fence.c`, `core/mem/buffer.c`):**
  - `mb_fence_t` & single-use `mb_fence_completer_t` governed by `mb_fence_signal_ctx_t` (`MB_EXCLUDES(g_sleepable_cap)`), enforced at compile time (`tests/probes/probe_neg_sleep_in_fence.c`). Abandoned completers automatically fail with `MB_ECANCELED` so downstream engines and compositors never hang.
  - `mb_ww_mutex_t` wound/wait multi-buffer locks preventing AB-BA deadlocks during concurrent GPU submissions.
  - Unified `mb_buffer_t` backing DRM GEM handles, `dma-buf` FDs, VPU decoded surfaces, Mali GPU render targets, NPU tensors, and Display DPU scan-out framebuffers with zero CPU copies (`cpu_copy_bytes == 0`).

## 2. Track G1–G4 & M8 Drivers & Services

| Track / Milestone | Component | Device / Contract |
|---|---|---|
| **G1** | UEFI GOP Firmware FB (`drivers/src/fwfb.c`) & Native DRM Core (`services/accel/accel_svc.c`) | `/dev/dri/card0` (`simpledrm`), seamless `vt(4)` hand-over, `hw.dri.*`, `dev.drm.*`, FreeBSD ioctl versioning |
| **G2** | `dma-buf`, `sync_file`, Syncobj, & PCI `virtio-gpu` (`drivers/src/virtio_gpu.c`) | First-class `MB_FILE_DMABUF` & `MB_FILE_SYNC_FILE` FDs (`mmap`, `SCM_RIGHTS`, `kqueue` `EVFILT_READ`, `SYNC_IOC_MERGE`), `/dev/dri/card1` + `/dev/dri/renderD129` (`virtio_gpu`, 2D + Venus, IOMMU) |
| **G3** | Sky1 Display Chain (`drivers/src/sky1_display.c`) | 5-component aggregate (`sky1-dpu`, `sky1-dptx`, `sky1-phy`, `sky1-panel`, `sky1-backlight`), seamless hand-over from `simpledrm` → `sky1_dpu` (`/dev/dri/card0`), `display-dpu` island, atomic page-flip with `in_fence_fd` / `out_fence_fd` |
| **G4** | Arm Mali-G720 CSF GPU (`drivers/src/panthor.c`) | `/dev/dri/renderD128` (`panthor`), `gpu-mali` power island, per-context GPU VM, `mb_ww_mutex_t`, unified thermal OPP scaling, zero-copy `dma-buf` compositing |
| **M8** | Sky1 Linlon VPU & Zhouyi NPU (`drivers/src/sky1_media.c`) | `/dev/media/vpu0` (`sky1-linlon-vpu`, H.264/HEVC/AV1/VP9, `vpu-linlon` island) and `/dev/accel/npu0` (`sky1-zhouyi-npu`, 28.8 TOPS, `npu-zhouyi` island), unified `soc-package` thermal budget |

## 3. Verification Summary

| Gate | Scope | Result |
|---|---|---|
| `./mb check` | SPDX, layer includes, `.S` rules, `raw-boundary.tsv` (0 raw lines in `lib/`, `core/exec/fence.c`, `core/mem/buffer.c`, `drivers/`, `services/`, `contract/syscall/`) | **PASS** |
| `./mb test` | `abi --check`, 4 positive × 3 ISAs + **9 negative compiler probes** (incl. `probe_neg_sleep_in_fence.c`), 8/8 host ASan/UBSan suites, **28 `check/` concurrency models catching 31/31 planted bugs** (Models 25–28: `fence_abandon_nofreeze`, `ww_mutex_deadlock_free`, `display_comp_teardown`, `hetero_midstream_unbind`) | **PASS** |
| `fuzz_m8` | 50,000 `libFuzzer` + ASan/UBSan runs on EDID, DP link math, FourCC surfaces, KMS atomic checks, media/NPU validation, wound/wait locks, and component aggregation | **PASS (0 crashes/UB/leaks)** |
| `./mb heterotest` | All 3 ISAs (`amd64`, `arm64`, `riscv64`): `virtio_gpu` (PCIe + IOMMU + Venus) + `sky1_dpu` (5/5 components, seamless GOP hand-over) + `panthor` + `sky1-linlon-vpu` + `sky1-zhouyi-npu`; `PRIME` `dma-buf` + `sync_file` + `mmap` + `SCM_RIGHTS` + `kqueue` `EVFILT_READ` + `SYNC_IOC_MERGE`; 12-frame VPU → Mali GPU → Display DPU zero-copy pipeline (`cpu_copy_bytes=0`); tight thermal budget (`5000 mW` @ 83°C → `allocated_mw <= budget_mw`, Mali OPP 700→300 MHz, graceful QoS degradation); idle break-even island power-down (`islands_off=7`); live mid-stream open-FD unbind of `vpu`, `gpu`, `disp` (`ENXIO` on open FD, `ledger_rem=0`, sibling NPU healthy, `active_dmabufs=0`, `active_fences=0`); clean `halt -p` island quiesce | **PASS (3/3 ISAs)** |
| Full Regressions | `./mb build`, `./mb boot`, `./mb powertest`, `./mb bench --enforce` (21/21 Charter D12), `./mb disktest`, `./mb multiuser`, `./mb nettest`, `./mb metaltest`, `./mb metalimg` | **PASS (3/3 ISAs)** |
