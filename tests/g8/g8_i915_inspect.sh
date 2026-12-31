#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
# Track G8 In-Guest Native Intel Gen 9.5 (i915 / UHD 630 / i915kms.ko) Verification Script.
set -eu

echo "=== 1. Dynamic kldload /boot/kernel/i915kms.ko ==="
kldload /boot/kernel/i915kms.ko
kldstat -v | grep i915kms

echo "=== 2. Dynamic sysctl discovery (hw.dri.* & dev.drmn.0.*) ==="
sysctl hw.dri.count
sysctl hw.dri.2.name hw.dri.2.busid hw.dri.2.modesetting
sysctl dev.drmn.0.%desc dev.drmn.0.display dev.drmn.0.registers dev.drmn.0.ggtt
sysctl dev.drmn.0.monitors dev.drmn.0.sound dev.drmn.0.rps dev.drmn.0.engines

echo "=== 3. Full i915 1.6.0 UAPI, BCS Checker, PPGTT, KMS & Hang Recovery Suite ==="
/mb/g8_i915_test

echo "=== 4. Post-run telemetry, check_engines=2 self-test, and drop_jobs=1 ==="
sysctl dev.drmn.0.events dev.drmn.0.checksum dev.drmn.0.engines dev.drmn.0.rps
sysctl dev.drmn.0.check_engines=2
CHK=$(sysctl -n dev.drmn.0.check_engines)
echo "I915_CHECK_ENGINES=$CHK"
[ "$CHK" = "1" ]
sysctl dev.drmn.0.drop_jobs=1
DRP=$(sysctl -n dev.drmn.0.drop_jobs)
echo "I915_DROP_JOBS=$DRP"
[ "$DRP" = "1" ]
ENG=$(sysctl -n dev.drmn.0.engines)
echo "I915_ENGINES_FINAL=$ENG"
case "$ENG" in
    *"eu=23"*"checks=1"*) ;;
    *) echo "FAIL: unexpected dev.drmn.0.engines: $ENG"; exit 1 ;;
esac

echo "=== 5. Clean kldunload i915kms & dynamic sysctl teardown ==="
kldunload i915kms
rem=$(sysctl -n kern.mb.modules.last_unload_ledger_rem)
echo "UNLOAD_I915KMS ledger_rem=$rem"
[ "$rem" = "0" ]

if sysctl dev.drmn.0.engines >/dev/null 2>&1; then
    echo "FAIL: dynamic sysctl dev.drmn.0.engines still present after kldunload"
    exit 1
fi
echo "DYNAMIC_SYSCTL_CLEANUP=OK"

echo "=== TRACK_G8_INSPECT_OK ==="
