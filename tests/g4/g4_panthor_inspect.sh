#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
# Track G4 In-Guest Mali-G720 CSF ("panthor") Verification Script.
set -eu

echo "=== 1. Pre-boot sysctl & lazy MCU state ==="
sysctl dev.panthor.0.%desc
sysctl dev.panthor.0.mcu
sysctl dev.panthor.0.power
sysctl dev.panthor.0.resets
sysctl hw.dri.count

echo "=== 2. Full Panthor 1.6 UAPI & pt_job suite ==="
/mb/g4_panthor_test

echo "=== 3. Post-run sysctl inspection ==="
sysctl dev.panthor.0.mcu
sysctl dev.panthor.0.power
sysctl dev.panthor.0.resets

echo "=== 4. Dynamic panthor.ko unbind -> kldload -> GPU job -> kldunload ==="
sysctl debug.mb.accel.unbind=gpu
rem1=$(sysctl -n hw.mb.accel.last_unbind_ledger_rem)
echo "UNBIND_BUILTIN ledger_rem=$rem1"
[ "$rem1" = "0" ]

kldload /boot/kernel/panthor.ko
kldstat -v | grep panthor
/mb/g4_panthor_test --quick
kldunload panthor
rem2=$(sysctl -n kern.mb.modules.last_unload_ledger_rem)
echo "UNLOAD_KO ledger_rem=$rem2"
[ "$rem2" = "0" ]

echo "=== TRACK_G4_INSPECT_OK ==="
