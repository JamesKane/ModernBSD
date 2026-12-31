#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
set -eu

echo "=== M9 RISC-V Metal & Devices-Without-IOMMU Inspection ==="
uname -a
sysctl hw.iommu.backend hw.iommu.enabled hw.dma.bus_noncoherent hw.dma.cache_line_bytes \
    hw.dma.non_iommu_devices hw.dma.low4g_free_frames hw.riscv.cbo_block_size \
    hw.riscv.asym_sched_ok kern.sched.cpu_classes
pciconf -l | head -n 20
gpart show | head -n 20

echo "--- Running M9 C verification suite (/mb/m9_rvmetal_test) ---"
/mb/m9_rvmetal_test

echo "--- Verifying SDHCI mmcsd0 raw block I/O if present ---"
if [ -c /dev/mmcsd0 ]; then
    dd if=/dev/mmcsd0 of=/tmp/sd_r0 bs=512 count=2 2>/dev/null
    printf 'MODERNBSD_M9_SDHCI_NON_IOMMU_OK!' | dd of=/dev/mmcsd0 bs=512 count=1 conv=sync 2>/dev/null
    dd if=/dev/mmcsd0 of=/tmp/sd_r1 bs=512 count=1 2>/dev/null
    grep -q "MODERNBSD_M9_SDHCI_NON_IOMMU_OK!" /tmp/sd_r1
    echo "m9: mmcsd0 SDHCI R/W OK"
fi

echo "--- Verifying post-test hw.dma telemetry via stock sysctl(8) ---"
sysctl hw.dma.bounce_allocs hw.dma.cache_ops hw.dma.quarantined_frames \
    hw.dma.quarantine_events hw.dma.rejected_allocs hw.dma.selftest

echo "=== M9_RVMETAL_INSPECT_OK ==="
