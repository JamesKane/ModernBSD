# LLD: Qualcomm Adreno 690 (`msm`) & SC8280XP MDSS v8.1 Display (`adreno`)

*Accepted on 2026-12-31.* Milestone: **Track G6** (Radxa Dragon Q8B — Qualcomm SC8280XP).
High-level designs: [09 Accelerators](../design/09-accelerators.md), [04 Power](../design/04-power.md), [Charter D14](../charter.md#decisions).
Clean-room sources: `../chinese-wall/specs/adreno-a690/` (`01`–`04`) and `../chinese-wall/specs/qcom-mdss-dpu/` (`01`–`03`). Zero GPL/LGPL code, zero LinuxKPI, zero raw-boundary lines in L2/L4.
Triggers: **I** (DRM `msm` v1.13.0 UAPI & MDSS KMS integration), **C** (GMU HFI v2 queues, OOB/IFPC fenced writes, 4-ring preemption, atomic DPU flush vs vsync, lease teardown), **D** (GPUCC GDSC power ordering before MMIO, SMMUv2 CB0/CB1 isolation, 32-bit `< 4 GiB` SSPP DMA constraint, TrustZone PIL Zap PAS 13).

## 1. Architecture & Layer Split

```text
modules/msm/msm.c              Native C23 loadable module (`msm.ko`, MB_MODULE_DEFINE)
drivers/src/adreno.c           L4 zero-raw DRM/KMS driver (name="msm", v1.13.0),
                               GMU/HFI lifecycle, 4-ring submit/preempt worker,
                               MDSS v8.1 atomic commit, dev.msm.<unit>.* sysctls
lib/include/lib/adreno.h       L2 pure C23 zero-raw, zero-heap hardware engine:
lib/src/adreno.c               GPUCC/SMMUv2/GMU-HFI-v2/PM4/CP-PREEMPT/Zap-PAS13,
                               MDSS-DPU1/DP-AUX-LT-TU/DISP_CC/QMP-V5, msm 1.13 UAPI,
                               and register-faithful `mb_adreno_sim_t`
```

## 2. Core C23 Types & Tagged States

- `enum mb_adreno_power_state : uint8_t`: `MB_ADRENO_PWR_OFF = 0`, `MB_ADRENO_PWR_CX_ON = 1`, `MB_ADRENO_PWR_GMU_READY = 2`, `MB_ADRENO_PWR_ACTIVE = 3`, `MB_ADRENO_PWR_IFPC = 4`, `MB_ADRENO_PWR_SLUMBER = 5`, `MB_ADRENO_PWR_FAULT = 6`.
- `enum mb_adreno_oob_kind : uint8_t`: `MB_ADRENO_OOB_GPU = 1`, `MB_ADRENO_OOB_PERFCOUNTER = 3`.
- `enum mb_mdss_dp_rate : uint8_t`: `MB_DP_RATE_RBR = 0` (`162000 kHz`), `MB_DP_RATE_HBR = 1` (`270000 kHz`), `MB_DP_RATE_HBR2 = 2` (`540000 kHz`), `MB_DP_RATE_HBR3 = 3` (`810000 kHz`).
- `enum mb_mdss_typec_mode : uint8_t`: `MB_TYPEC_USB3_ONLY = 1`, `MB_TYPEC_DP_4LANE = 2`, `MB_TYPEC_USB3_DP_2LANE = 3`.
- `enum mb_mdss_pipe_kind : uint8_t`: `MB_MDSS_PIPE_VIG0..3`, `MB_MDSS_PIPE_DMA0..3`.
- **Hardware constants pinned from clean-room specs**:
  - Chip ID: `0x06090000` (rev0) / `0x06090001` (rev1), `MSM_PARAM_CHIP_ID = 0x0000ffff06090000ULL`, `GMEM = 4 MiB`, `HBB = 16`, `UBWC_SWIZZLE = 0x6`, `MACROTILE = 1`, `UCHE_TRAP_BASE = 0x1fffffffff000ULL`, `VA_START = 0x100000000ULL`, `VA_SIZE = 0xffff00000000ULL`.
  - ACPI `\_SB.GPU0` (`QCOM0636`): 7 memory resources with Resource 3 (`0x03d60000`, `256 KiB`) overlapping GMU (`+0x0a000`), RSCC (`+0x2c000`), and Resource 6 GPUCC (`+0x30000`); GSIVs `332` (RBBM 3D), `336` (GMU HFI), `337` (GMU AO/fault).
  - GPU SMMUv2 (`0x03da0000`): 4 KiB granule, 8 CBs (`CB0` at `+0x8000` for 3D GPU 48-bit VA; `CB1` at `+0x9000` for GMU 32-bit IOVA `icache=0x4000`, `dummy=0x60000000`, `debug=0x60400000`, dynamic `log`/`hfi`).
  - GMU HFI v2: 16 KiB shared table (3× 4 KiB rings), mandatory 4-dword `0xfafafafa` padding alignment, A690 `PERF_TABLE` (9 GX OPPs `0..690 MHz`, 3 CX OPPs `0..500 MHz`), `BW_TABLE`, `FEATURE_CTRL(IFPC)`, `CORE_FW_START`, `START`.
  - CP PM4: odd-parity `PKT4`/`PKT7` headers, 4 priority rings (`32 KiB`, `CP_RB_CNTL=0x0000020c`), GMU AHB fenced writes (`GMU_AHB_FENCE_STATUS` bit 0/1 retry), preemption records (`0xae399d6e`, `0x241350d5` + `0xdecafbad`), 12× 64-bit `ADDR_MODE_CNTL`, 50-entry `HWCG`, 35-entry `CP_PROTECT`, LLCC slices 11/12, `a660_sqe.fw` 4-byte skip, Zap shader `PAS ID 13` (`0x8bf00000`) + `PKT7(CP_SET_SECURE_MODE, 1)`.
  - MDSS v8.1 (`0x0ae00000`): `HW_VERSION=0x80010000`, UBWC 4.0 (`0x40000300`), VBIF_RT `AMEMTYPE=3` & QoS remap, DPU1 `VIG0..3`/`DMA0..3`/`LM_0..5`/`CTL_0..5`/`PP_0..5`/`INTF_0..8`, UEFI handoff (`VIG2 -> LM_2 -> CTL_2 -> PP_2 -> INTF_6 -> DP2 -> CH7218A`, `0xc6200000`, `1920x1080` `XRGB8888`), widebus (`>> 1`) timing, `DISP_CC` rational `M/N/D`, DP AUX/LT/TU + Boundary Moderation, QMP V5 5nm Combo PHY.

## 3. Header Interfaces & Capability Annotations

- `lib/include/lib/adreno.h`: Pure freestanding functions with `[[nodiscard]]`, `MB_NONNULL`/`MB_NULLABLE`, no locks or raw primitives.
- `drivers/include/drivers/accel.h`:
  - `MB_DRM_DEV_MSM = 6`
  - `[[nodiscard]] mb_errno_t mb_adreno_module_load(mb_lease_t *MB_NONNULL mod_lease);`
  - `[[nodiscard]] mb_errno_t mb_adreno_module_unload(uint32_t *MB_NONNULL out_ledger_rem);`
- `services/accel/accel_svc.c`: Dispatches `0x40..0x4e` directly to `adreno_driver_ioctl`.

## 4. Ownership & Lock-Rank Order

Strict lock-acquisition order (matches `foundation/include/mb/sync.h`):
1. `reset_lock` (`mb_sleeplock_t`, `MB_RANK_GPU` = 35): serializes GPU hang recovery, GMU cold boot/slumber, and module detach.
2. `core_lock` (`mb_sleeplock_t`, `MB_RANK_ACCEL` = 24 — acquired only *outside* `reset_lock` or wait: `MB_RANK_ACCEL` < `MB_RANK_GPU`!):
   - **Exact rank ordering**: `core_lock` (`MB_RANK_ACCEL` = 24) -> `reset_lock` (`MB_RANK_GPU` = 35) -> `ring_lock` (`mb_spinlock_t`, `MB_RANK_POWER` = 38) -> `fence` (`MB_RANK_FENCE` = 39).
   - Never sleep while holding `ring_lock`. Never access 3D/GMU/SMMU registers unless `power_state >= MB_ADRENO_PWR_CX_ON` (and `>= MB_ADRENO_PWR_ACTIVE` or `OOB_GPU` held for 3D regs).
- Every `mb_drm_dev_t`, worker thread, and `dev.msm.<unit>.*` sysctl is bound to `d->lease`; `kldunload msm` executes clean 10-step lease teardown with `ledger_rem == 0`.

## 5. Failure Handling

- **GDSC / Power Guard**: Rejects any 3D/GMU/SMMU access with `MB_ENXIO` if `CX_GDSC`/`GX_GDSC` are off (preventing ARM64 External Abort).
- **IFPC Fenced Writes**: Retries `CP_RB_WPTR` / `CP_CONTEXT_SWITCH_*` writes when `GMU_AHB_FENCE_STATUS` reports a dropped write during GX collapse; returns `MB_ETIMEDOUT` after bounded retries.
- **Relocations Forbidden on A690**: `DRM_IOCTL_MSM_GEM_SUBMIT` with `nr_relocs != 0` returns `MB_EINVAL`.
- **SSPP 32-bit Address Guard**: Rejects any scanout buffer PA/IOVA `>= 4 GiB` (`0x100000000ULL`) with `MB_EINVAL` before programming `SSPP_SRC0_ADDR`.
- **GPU Hang & SMMU Stall Fault**: Halts SQE (`CP_SQE_CNTL = 3`), terminates stalled SMMU CB0 (`CB0_RESUME = 1`), increments per-queue fault counter (exposed via `SUBMITQUEUE_QUERY`), fails guilty submission fences with `MB_ECANCELED`, and recovers cleanly.

## 6. Tests, Concurrency Models, & Fuzzing

- **Host Unit Tests (`tests/test_lib.c`)**: ACPI resource overlap split, GPUCC GDSC/PLL/RCG, SMMUv2 CB0/CB1 48-bit map/unmap/fault, GMU firmware block parser, HFI v2 4-dword `0xfafafafa` alignment & startup, OOB v2 handshake, ARC vote math, PM4 odd-parity packets, fenced writes, preemption descriptors, Zap PAS 13 transition, MDSS UBWC/DPU1/widebus/`DISP_CC` `M/N/D`/DP AUX/LT/TU boundary moderation/QMP V5 Combo PHY.
- **`check/` Concurrency Models (`tests/test_models.c`)**:
  - **Model 55 (`m55_adreno_gmu_ifpc_fence`)**: Host fenced `CP_RB_WPTR` write racing with GMU IFPC GX power collapse & `OOB_GPU_SET` wake (planted bug: missing `GMU_AHB_FENCE_STATUS` retry loses doorbell).
  - **Model 56 (`m56_mdss_atomic_vsync_flip`)**: Atomic DPU page-flip (`SSPP_SRC0_ADDR` + `CTL_FLUSH`) racing with VSYNC latch & old framebuffer reuse (planted bug: freeing old FB before `CTL_FLUSH` clears at VSYNC causes scanout UAF).
- **Fuzzer (`tests/fuzz_g6.c`)**: 50,000 `libFuzzer` + ASan/UBSan runs across `a660_gmu.bin` block parser, HFI packet decoder, PM4 validator, SMMUv2 VA walker, DP AUX/TU solver, and `DISP_CC` `M/N/D` solver.
- **QEMU 3-ISA Harness (`./mb adrentest`)**: Loads `msm.ko`, runs full C17 `msm` v1.13.0 UAPI suite (`GET_PARAM`, `SET_PARAM`, `GEM_NEW/INFO/CPU_PREP/FINI/MADVISE`, `SUBMITQUEUE_NEW/QUERY/CLOSE`, `GEM_SUBMIT` with `sync_file` & timeline `syncobj`, `WAIT_FENCE`, `VM_BIND`, `PERFCNTR_CONFIG`, PRIME, KMS atomic flip + DP TU verification, hang recovery, `dev.msm.0.*` sysctls, clean `kldunload msm` with `ledger_rem == 0`).

## 7. Explicit Non-Goals

- No LinuxKPI, no `drm-kmod`, no GPL/LGPL code.
- No DisplayPort MST multi-stream (single stream `P0` + `INTF_6`/`INTF_0`/`INTF_4` only) or DSI panel bring-up (not wired on Dragon Q8B).
- No hardware-verified board tuning yet; silicon-specific delays/voltages will be refined when run on the physical Radxa Dragon Q8B.
