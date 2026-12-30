#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026, James R Kane
#
# ModernBSD Milestone M8 In-Guest Verification Script.
# Runs on amd64, arm64, and riscv64 via `./mb heterotest`.
set -eu

echo "=== M8_HETERO_START ==="

# 1. Verify /dev/dri, /dev/media, /dev/accel device nodes and hw.dri.* discovery sysctls.
ls -l /dev/dri /dev/media /dev/accel
DRI_CNT=$(sysctl -n hw.dri.count)
DRI0=$(sysctl -n hw.dri.0.name)
HANDOVER=$(sysctl -n hw.mb.accel.fwfb_handed_over)
ENGINES=$(sysctl -n hw.mb.accel.engines)
echo "DISCOVERY dri_count=$DRI_CNT dri0=$DRI0 fwfb_handover=$HANDOVER engines='$ENGINES'"
if [ "$DRI_CNT" -lt 2 ] || [ "$DRI0" != "sky1_dpu" ] || [ "$HANDOVER" -ne 1 ]; then
    echo "FAIL: unexpected DRM discovery state"
    exit 1
fi

# 2. Nominal 6-frame zero-copy pipeline: VPU -> Mali-G720 -> Sky1 Display + Zhouyi NPU
/mb/m8_hetero_test

VPU_F1=$(sysctl -n hw.mb.accel.vpu_frames)
GPU_F1=$(sysctl -n hw.mb.accel.gpu_frames)
DISP_F1=$(sysctl -n hw.mb.accel.disp_flips)
NPU_J1=$(sysctl -n hw.mb.accel.npu_jobs)
HANDOFF1=$(sysctl -n hw.mb.accel.zero_copy_handoffs)
CPY1=$(sysctl -n hw.mb.accel.cpu_copy_bytes)
echo "TELEMETRY_NOMINAL vpu=$VPU_F1 gpu=$GPU_F1 disp=$DISP_F1 npu=$NPU_J1 handoffs=$HANDOFF1 cpu_copy_bytes=$CPY1"
if [ "$VPU_F1" -lt 6 ] || [ "$GPU_F1" -lt 6 ] || [ "$DISP_F1" -lt 6 ] || [ "$NPU_J1" -lt 1 ] || [ "$CPY1" -ne 0 ]; then
    echo "FAIL: nominal pipeline counters or zero-copy invariant failed"
    exit 1
fi

# 3. Tighten unified thermal budget (5000 mW @ 83C) -> graceful QoS degradation!
sysctl -n debug.mb.power.budget_cap_mw=5000 >/dev/null
sysctl -n debug.mb.power.synth_temp_mc=83000 >/dev/null
/mb/m8_hetero_test --degraded

BUD=$(sysctl -n hw.mb.power.budget_mw)
ALLOC=$(sysctl -n hw.mb.power.allocated_mw)
QOS=$(sysctl -n hw.mb.accel.qos_tier)
FPS=$(sysctl -n hw.mb.accel.fps_cap)
CPY2=$(sysctl -n hw.mb.accel.cpu_copy_bytes)
echo "TELEMETRY_THERMAL budget_mw=$BUD alloc_mw=$ALLOC qos_tier=$QOS fps_cap=$FPS cpu_copy_bytes=$CPY2"
if [ "$ALLOC" -gt "$BUD" ] || [ "$QOS" -lt 2 ] || [ "$FPS" -gt 24 ] || [ "$CPY2" -ne 0 ]; then
    echo "FAIL: thermal budget or graceful degradation check failed"
    exit 1
fi

# Restore nominal thermal cap and verify clean break-even idle power-down!
sysctl -n debug.mb.power.budget_cap_mw=0 >/dev/null
sysctl -n debug.mb.power.synth_temp_mc=0 >/dev/null
sleep 1
OFF_IDLE=$(sysctl -n hw.mb.power.islands_off)
echo "IDLE_AFTER_PIPE islands_off=$OFF_IDLE active_dmabufs=$(sysctl -n hw.mb.accel.active_dmabufs) active_fences=$(sysctl -n hw.mb.accel.active_fences)"
if [ "$OFF_IDLE" -lt 4 ]; then
    echo "FAIL: islands did not power down after heterogeneous pipeline went idle ($OFF_IDLE)"
    exit 1
fi

# 4. Clean mid-stream unbind of VPU, then GPU, then Display chain while client FD is open!
for ENG in vpu gpu disp; do
    /mb/m8_hetero_test --midstream-unbind "$ENG"
    REM=$(sysctl -n hw.mb.accel.last_unbind_ledger_rem)
    echo "UNBIND_LEDGER engine=$ENG ledger_rem=$REM"
    if [ "$REM" -ne 0 ]; then
        echo "FAIL: $ENG unbind leaked lease ledger entries ($REM)"
        exit 1
    fi
done

REM_BUFS=$(sysctl -n hw.mb.accel.active_dmabufs)
REM_FENCES=$(sysctl -n hw.mb.accel.active_fences)
echo "POST_UNBIND_LEAK_CHECK active_dmabufs=$REM_BUFS active_fences=$REM_FENCES"
if [ "$REM_BUFS" -ne 0 ] || [ "$REM_FENCES" -ne 0 ]; then
    echo "FAIL: leaked buffers/fences after display teardown (bufs=$REM_BUFS fences=$REM_FENCES)"
    exit 1
fi

echo "=== M8_HETERO_OK ==="
