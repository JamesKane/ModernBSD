#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
# Track G5 In-Guest Native AMD Radeon (RDNA2 Raphael + SI FirePro D700) Verification Script.
set -eu

echo "=== 1. Dynamic kldload /boot/kernel/amdgpu.ko ==="
kldload /boot/kernel/amdgpu.ko
kldstat -v | grep amdgpu

echo "=== 2. Dynamic sysctl discovery (hw.dri.* & dev.drmn.{0,1}.*) ==="
sysctl hw.dri.count
sysctl hw.dri.2.name hw.dri.2.busid hw.dri.2.modesetting
sysctl hw.dri.3.name hw.dri.3.busid hw.dri.3.modesetting
sysctl dev.drmn.0.%desc dev.drmn.0.chip dev.drmn.0.vram dev.drmn.0.dpm dev.drmn.0.sink
sysctl dev.drmn.1.%desc dev.drmn.1.chip dev.drmn.1.vram dev.drmn.1.dpm dev.drmn.1.sink

echo "=== 3. Full AMDGPU 3.64.0 UAPI, amdsync, amdhang, RDNA2 + SI suite ==="
/mb/g5_radeon_test

echo "=== 4. Post-run telemetry & Mac Pro 6,1 D700 plimit sysctl check ==="
sysctl dev.drmn.0.irq dev.drmn.0.resets dev.drmn.0.sink
sysctl dev.drmn.1.irq dev.drmn.1.resets dev.drmn.1.dpm
sysctl dev.drmn.1.plimit=1
DPM_LOW=$(sysctl -n dev.drmn.1.dpm)
echo "SI_PLIMIT_ON=$DPM_LOW"
case "$DPM_LOW" in
    *"sclk=300 MHz"*"low_only=1"*) ;;
    *) echo "FAIL: expected 300 MHz clamped DPM"; exit 1 ;;
esac
sysctl dev.drmn.1.plimit=0
DPM_HI=$(sysctl -n dev.drmn.1.dpm)
echo "SI_PLIMIT_OFF=$DPM_HI"
case "$DPM_HI" in
    *"sclk=850 MHz"*"low_only=0"*) ;;
    *) echo "FAIL: expected 850 MHz restored DPM"; exit 1 ;;
esac

echo "=== 5. Clean kldunload amdgpu & dynamic sysctl teardown ==="
kldunload amdgpu
rem=$(sysctl -n kern.mb.modules.last_unload_ledger_rem)
echo "UNLOAD_AMDGPU ledger_rem=$rem"
[ "$rem" = "0" ]

if sysctl dev.drmn.0.chip >/dev/null 2>&1; then
    echo "FAIL: dynamic sysctl dev.drmn.0.chip still present after kldunload"
    exit 1
fi
echo "DYNAMIC_SYSCTL_CLEANUP=OK"

echo "=== TRACK_G5_INSPECT_OK ==="
