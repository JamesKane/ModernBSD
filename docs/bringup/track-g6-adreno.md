# Track G6 Bring-Up Report: Qualcomm Adreno 690 (`msm`) & SC8280XP MDSS v8.1

*Completed: 2026-12-31. Target board: Radxa Dragon Q8B (Qualcomm SC8280XP, ARM64).*

Track G6 delivers ModernBSD's native ISO C23 Qualcomm **Adreno 690** 3D/compute GPU driver (`msm` v1.13.0) and **SC8280XP MDSS v8.1 / DPU1 / DisplayPort / DISP_CC / QMP V5 Combo PHY** display stack as the loadable native C23 kernel module `msm.ko` — implemented clean-room from `../chinese-wall/specs/adreno-a690` (`01`–`04`) and `../chinese-wall/specs/qcom-mdss-dpu` (`01`–`03`), with zero LinuxKPI, zero GPL/LGPL code, zero floating-point, and zero raw-boundary escapes.

> **Board Bring-Up Caveat:** All register tables, clocks, SMMUv2 layouts, GMU HFI v2 sequences, PM4 packets, DP Transfer Unit math, and QMP V5 PHY programming are derived from the clean-room specifications and verified via host ASan/UBSan tests, 50,000 libFuzzer runs, `check/` concurrency models, and 3-ISA QEMU simulation. Hardware-specific delays, UEFI handoff quirks, and silicon timings will be refined when booted on the physical Radxa Dragon Q8B.

## 1. Delivered Components

- **LLD:** [`docs/lld/adreno.md`](../lld/adreno.md)
- **Layer 2 (`lib/include/lib/adreno.h`, `lib/src/adreno.c`):**
  - ACPI `\_SB.GPU0` (`QCOM0636`) non-overlapping split of Resource 3 (`0x03d60000`) / Resource 6 (`0x03d90000` GPUCC) + fixed GSIVs (`332` RBBM, `336` GMU HFI, `337` GMU AO).
  - GPUCC GDSCs (`CX_GDSC`/`GX_GDSC`), Lucid 5LPE PLL rate math, SC8280XP 9-entry GX OPP (`0..690 MHz`) & 3-entry CX OPP (`0..500 MHz`) tables, RPMh ARC vote encoder.
  - `a660_gmu.bin` block firmware parser, HFI v2 16 KiB ring with mandatory 4-dword `0xfafafafa` padding alignment, OOB v2 (`OOB_GPU_SET` / `OOB_PERFCOUNTER_SET`) handshake.
  - PM4 odd-parity `PKT4`/`PKT7` encoder & IB privilege validator, 4 priority ringbuffers (`CP_RB_CNTL=0x0000020c`), GMU IFPC AHB fenced register write retry (`GMU_AHB_FENCE_STATUS`), preemption descriptors (`0xae399d6e`, `0x241350d5` + `0xdecafbad`), 50-entry `HWCG` & 35-entry `CP_PROTECT` tables, Zap shader `PAS ID 13` (`0x8bf00000`) non-secure mode transition (`0x70668001`).
  - SC8280XP MDSS v8.1 wrapper (`0x80010000`), UBWC 4.0 (`0x40000300`, Dragon Q8B UEFI `0x0000001e` preservation), 32-bit `< 4 GiB` SSPP address validator, DPU1 widebus (`>> 1`) `INTF` timing calculator, `DISP_CC` rational `M/N/D` continued-fraction solver, DP AUX header packer, exact fixed-point DP Transfer Unit (`TU`) + Boundary Moderation solver, and QMP V5 5nm Combo PHY Type-C pin-assignment & swing/pre-emphasis lookup tables.
- **Layer 4 (`drivers/src/adreno.c`) & Loadable Module (`modules/msm/msm.c` -> `msm.ko`):**
  - Registers `/dev/dri/card*` + `/dev/dri/renderD*` with `name = "msm"`, `desc = "MSM Snapdragon"`, version `1.13.0` (satisfying Mesa Turnip & Freedreno startup contract).
  - Full `msm` v1.13.0 UAPI (`GET_PARAM`, `SET_PARAM`, `GEM_NEW`, `GEM_INFO`, `GEM_CPU_PREP`/`FINI`, `GEM_SUBMIT` enforcing `nr_relocs == 0` + `sync_file` + timeline `syncobj`, `WAIT_FENCE`, `GEM_MADVISE`, `SUBMITQUEUE_NEW/CLOSE/QUERY`, `VM_BIND`, `PERFCNTR_CONFIG`), MDSS v8.1 `MODE_ATOMIC` KMS commit, and lease-backed `dev.msm.0.*` dynamic sysctls.

## 2. Verification Results (2026-12-31)

| Gate | Scope | Result |
|---|---|---|
| `./mb check` | SPDX, layer isolation, zero raw-boundary escapes in L2/L4/`msm.ko` | **PASS** |
| `./mb build` | `amd64`, `arm64`, `riscv64` kernels + `msm.ko` (W^X + ABI hash, 0 warnings) | **PASS** |
| `./mb test` | 396 ABI headers, probes, 8/8 host ASan/UBSan suites (incl. `test_g6_adreno_and_mdss` and `check/` Models 55–56: GMU IFPC fenced write & MDSS atomic VSYNC flip) | **PASS** |
| `fuzz_g6` | 50,000 `libFuzzer` + ASan/UBSan runs | **PASS** (0 crashes/UB/leaks) |
| `./mb adrentest` | Full 3-ISA (`amd64`, `arm64`, `riscv64`) QEMU verification (`kldload msm.ko`, `dev.msm.0.*` sysctls, C17 `msm` v1.13.0 UAPI + `VM_BIND` + timeline syncobj + PRIME + MDSS KMS atomic flip, IFPC AHB fence drop retry & 690 MHz boost, SMMU stall hang recovery, `kldunload msm` with `ledger_rem == 0` and sysctl cleanup) | **PASS** |
