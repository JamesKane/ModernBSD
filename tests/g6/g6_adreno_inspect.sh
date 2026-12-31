#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
# Track G6 In-Guest Qualcomm Adreno 690 (msm.ko) & SC8280XP MDSS v8.1 Verification.
set -eu

echo "=== 1. Dynamic kldload /boot/kernel/msm.ko ==="
kldload /boot/kernel/msm.ko
kldstat -v | grep msm

echo "=== 2. Dynamic sysctl discovery (dev.msm.0.*) ==="
sysctl dev.msm.0.chip_id dev.msm.0.gmu_fw_version dev.msm.0.gmu_freq_hz
sysctl dev.msm.0.gmu_hfi_acks dev.msm.0.dpu_hw_version dev.msm.0.dp_tu_reg

echo "=== 3. Full msm v1.13.0 UAPI, VM_BIND, Syncobj & MDSS v8.1 KMS Suite ==="
/mb/g6_adreno_test

echo "=== 4. Post-run selftest (IFPC fence retry + 690 MHz) & SMMU hang recovery ==="
sysctl dev.msm.0.selftest=1
ST=$(sysctl -n dev.msm.0.selftest)
FREQ=$(sysctl -n dev.msm.0.gmu_freq_hz)
DROPS=$(sysctl -n dev.msm.0.ahb_fence_drops)
VSYNCS=$(sysctl -n dev.msm.0.dpu_vsyncs)
echo "MSM_SELFTEST=$ST FREQ=$FREQ DROPS=$DROPS VSYNCS=$VSYNCS"
[ "$ST" = "1" ]
[ "$FREQ" = "690000000" ]
[ "$DROPS" -ge 1 ]
[ "$VSYNCS" -ge 2 ]

sysctl dev.msm.0.hang_inject=1
FAULTS=$(sysctl -n dev.msm.0.faults)
echo "MSM_FAULTS=$FAULTS"
[ "$FAULTS" -ge 1 ]

echo "=== 5. Clean kldunload msm & dynamic sysctl teardown ==="
kldunload msm
rem=$(sysctl -n kern.mb.modules.last_unload_ledger_rem)
echo "UNLOAD_MSM ledger_rem=$rem"
[ "$rem" = "0" ]

if sysctl dev.msm.0.chip_id >/dev/null 2>&1; then
    echo "FAIL: dynamic sysctl dev.msm.0.chip_id still present after kldunload"
    exit 1
fi
echo "DYNAMIC_SYSCTL_CLEANUP=OK"
echo "=== TRACK_G6_INSPECT_OK ==="
