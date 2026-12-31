#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
# Track G7 In-Guest NVIDIA Ada (AD104) & Blackwell (GB203) nova.ko Verification.
set -eu

echo "=== 0. Snapshot active card0 display driver before loading nova.ko ==="
CARD0_BEFORE=$(sysctl -n hw.dri.0.name)
echo "CARD0_BEFORE=$CARD0_BEFORE"

echo "=== 1. Dynamic kldload /boot/kernel/nova.ko ==="
kldload /boot/kernel/nova.ko
kldstat -v | grep nova

echo "=== 2. Verify active card0 display preserved & dev.nova.{0,1}.* sysctls ==="
CARD0_AFTER=$(sysctl -n hw.dri.0.name)
echo "CARD0_AFTER=$CARD0_AFTER"
[ "$CARD0_AFTER" = "$CARD0_BEFORE" ]

sysctl dev.nova.0.chipid dev.nova.0.arch dev.nova.0.mmu_version dev.nova.0.bar1_slot dev.nova.0.dma_bits dev.nova.0.gin_doorbells
sysctl dev.nova.1.chipid dev.nova.1.arch dev.nova.1.mmu_version dev.nova.1.bar1_slot dev.nova.1.dma_bits dev.nova.1.gin_doorbells

[ "$(sysctl -n dev.nova.0.arch)" = "25" ]
[ "$(sysctl -n dev.nova.0.chipid)" = "404" ]
[ "$(sysctl -n dev.nova.0.mmu_version)" = "2" ]
[ "$(sysctl -n dev.nova.0.bar1_slot)" = "1" ]
[ "$(sysctl -n dev.nova.0.dma_bits)" = "47" ]
[ "$(sysctl -n dev.nova.0.gin_doorbells)" = "2" ]

[ "$(sysctl -n dev.nova.1.arch)" = "27" ]
[ "$(sysctl -n dev.nova.1.chipid)" = "435" ]
[ "$(sysctl -n dev.nova.1.mmu_version)" = "3" ]
[ "$(sysctl -n dev.nova.1.bar1_slot)" = "2" ]
[ "$(sysctl -n dev.nova.1.dma_bits)" = "52" ]
[ "$(sysctl -n dev.nova.1.gin_doorbells)" = "2" ]

echo "=== 3. Full nova-drm v0.0.0 UAPI Suite (AD104 + GB203) ==="
/mb/g7_nova_test

echo "=== 4. Trigger GIN ISR + PRAMIN + MMU v2/v3 + BAR1 VMM self-tests ==="
sysctl dev.nova.0.selftest=1
sysctl dev.nova.1.selftest=1
[ "$(sysctl -n dev.nova.0.selftest)" = "1" ]
[ "$(sysctl -n dev.nova.1.selftest)" = "1" ]
[ "$(sysctl -n dev.nova.0.tlb_flushes)" -ge 4 ]
[ "$(sysctl -n dev.nova.1.tlb_flushes)" -ge 4 ]

echo "=== 5. Clean kldunload nova & dynamic sysctl teardown ==="
kldunload nova
rem=$(sysctl -n kern.mb.modules.last_unload_ledger_rem)
echo "UNLOAD_NOVA ledger_rem=$rem"
[ "$rem" = "0" ]

if sysctl dev.nova.0.chipid >/dev/null 2>&1; then
    echo "FAIL: dynamic sysctl dev.nova.0.chipid still present after kldunload"
    exit 1
fi
echo "DYNAMIC_SYSCTL_CLEANUP=OK"
echo "=== TRACK_G7_INSPECT_OK ==="
