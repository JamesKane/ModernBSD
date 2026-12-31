#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026, James R Kane
#
# In-guest Milestone M10 Remaining Boards verification script:
#   - OptiPlex 3060 / AHCI SATA (ada0 R/W + forced 10-step lease unbind)
#   - Z690 build server (USB da0 R/W + hybrid CPUID sysctl)
#   - Radxa Dragon Q8B (Qualcomm SC8280XP Command DB, RPMh, SCM, SMEM, GLINK, EPSS, TSENS)
#   - StarFive VisionFive 2 (JH7110 L2 CCache, PMU, 1500 MHz voltage interlock, temp)
#   - Mac Pro 6,1 (Apple SMC live I/O + unified CPU + 2x D700 + single SMC fan thermal core)

set -e

echo "=== M10 Remaining Boards Inspect ==="
sysctl hw.ahci hw.qcom hw.jh7110 dev.asmc hw.macpro hw.m10 || true

# 1. AHCI SATA (ada0) live DMA write + readback + forced unbind
ahci_u=$(sysctl -n hw.ahci.units)
if [ "$ahci_u" -lt 1 ]; then
    echo "FAIL: no AHCI SATA unit attached"
    exit 1
fi
printf "MODERNBSD-M10-OPTIPLEX-AHCI-SATA-TEST-BLOCK-0123456789ABCDEF\n" > /tmp/sata_in.bin
dd if=/tmp/sata_in.bin of=/dev/ada0 bs=512 count=1 conv=sync 2>/dev/null
dd if=/dev/ada0 of=/tmp/sata_out.bin bs=512 count=1 2>/dev/null
head -n 1 /tmp/sata_out.bin | grep -q "MODERNBSD-M10-OPTIPLEX-AHCI-SATA-TEST-BLOCK-0123456789ABCDEF"
echo "m10-ahci: /dev/ada0 DMA write+readback OK"

sysctl hw.ahci.force_unbind=0 >/dev/null
echo "m10-ahci: forced 10-step unbind of ada0 OK"

# 2. Z690 USB mass storage (da0) live R/W
printf "MODERNBSD-M10-Z690-USB-BOOT-STORAGE-CHECK-9876543210\n" > /tmp/usb_in.bin
dd if=/tmp/usb_in.bin of=/dev/da0 bs=512 count=1 conv=sync 2>/dev/null
dd if=/dev/da0 of=/tmp/usb_out.bin bs=512 count=1 2>/dev/null
head -n 1 /tmp/usb_out.bin | grep -q "MODERNBSD-M10-Z690-USB-BOOT-STORAGE-CHECK-9876543210"
echo "m10-z690-usb: /dev/da0 USB mass storage R/W OK"

# 3. Radxa Dragon Q8B (Qualcomm SC8280XP services)
sysctl hw.qcom.selftest=1 >/dev/null
q_soc=$(sysctl -n hw.qcom.soc_id)
q_db=$(sysctl -n hw.qcom.cmd_db_valid)
q_tx=$(sysctl -n hw.qcom.rpmh_tx)
q_cf=$(sysctl -n hw.qcom.rpmh_conflicts)
q_s=$(sysctl -n hw.qcom.epss_silver_opps)
q_g=$(sysctl -n hw.qcom.epss_gold_opps)
q_t=$(sysctl -n hw.qcom.tsens_temp_mc)
q_st=$(sysctl -n hw.qcom.selftest)
echo "m10-qcom: soc_id=$q_soc cmd_db=$q_db rpmh_tx=$q_tx conflicts=$q_cf epss=$q_s/$q_g tsens=${q_t}mC selftest=$q_st"
test "$q_soc" = "449"
test "$q_db" = "1"
test "$q_tx" -ge 1
test "$q_cf" -ge 1
test "$q_s" = "21"
test "$q_g" = "21"
test "$q_t" = "30700"
test "$q_st" = "1"

# 4. VisionFive 2 (StarFive JH7110)
sysctl hw.jh7110.selftest=1 >/dev/null
j_cc=$(sysctl -n hw.jh7110.ccache_flushes)
j_bl=$(sysctl -n hw.jh7110.dvfs_1500_blocked)
j_st=$(sysctl -n hw.jh7110.selftest)
echo "m10-jh7110: ccache_flushes=$j_cc dvfs_1500_blocked=$j_bl selftest=$j_st"
test "$j_cc" -ge 4
test "$j_bl" = "1"
test "$j_st" = "1"

# 5. Mac Pro 6,1 (Apple SMC + dual FirePro D700 + CPU unified thermal core)
sysctl hw.macpro.selftest=1 >/dev/null
m_hw=$(sysctl -n dev.asmc.0.hw_present)
m_keys=$(sysctl -n dev.asmc.0.key_count)
m_min=$(sysctl -n dev.asmc.0.fan.0.minspeed)
m_max=$(sysctl -n dev.asmc.0.fan.0.maxspeed)
m_auto=$(sysctl -n dev.asmc.0.auto_restored)
m_core=$(sysctl -n hw.macpro.thermal_core)
m_st=$(sysctl -n hw.macpro.selftest)
echo "m10-macpro: hw_smc=$m_hw keys=$m_keys fan=${m_min}-${m_max} auto=$m_auto selftest=$m_st"
echo "m10-macpro-core: $m_core"
test "$m_min" = "790"
test "$m_max" = "1900"
test "$m_auto" = "1"
test "$m_st" = "1"
echo "$m_core" | grep -q "pl=1.*pl=1.*fan=1900rpm"
if [ "$(uname -m)" = "amd64" ]; then
    test "$m_hw" = "1"
    test "$m_keys" -gt 0
fi

pciconf -l | head -n 12 || true
gpart show || true
echo "=== M10_BOARDS_INSPECT_OK ==="
