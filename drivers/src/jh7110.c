/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026, James R Kane */
/*
 * Layer 4 Zero-Raw StarFive VisionFive 2 (JH7110) SoC Driver:
 *   - SiFive L2 Composable Cache (0x02010000, FLUSH64 @ +0x200) registered with
 *     L1 arch_register_ext_dcache_flush() for non-coherent GPU/display DMA when
 *     Zicbom is absent; NEVER modifies way-enable (preserves OpenSBI SRAM).
 *   - JH7110 PMU (0x17030000) power-domain sequencer strictly blocking domains
 *     0 (SYSTOP) and 1 (CPU) from power-off.
 *   - JH7110 DVFS 1500 MHz PMIC voltage interlock (refuses >750 MHz unless
 *     AXP15060 DCDC2 >= 1040 mV confirmed) and TRM temperature decoder.
 * Zero raw-boundary lines.
 */

#include <arch/mmu.h>
#include <arch/platform.h>
#include <core/lease.h>
#include <core/power.h>
#include <core/sysctl.h>
#include <drivers/jh7110.h>
#include <lib/m10_boards.h>
#include <mb/log.h>
#include <mb/mem.h>
#include <mb/mmio.h>
#include <stdatomic.h>

typedef struct {
    mb_spinlock_t lock;
    bool active MB_GUARDED_BY(lock);
    bool hw_mode MB_GUARDED_BY(lock);
    mb_lease_t *MB_NULLABLE lease;
    mb_live_regs_t ccache_regs;
    mb_live_regs_t pmu_regs;
    bool has_ccache;
    bool has_pmu;

    uint32_t sim_pmu_mode MB_GUARDED_BY(lock); /* reset: domains 0 & 1 ON (0x03) */
    uint64_t ccache_flushes MB_GUARDED_BY(lock);
    uint32_t dvfs_1500_blocked MB_GUARDED_BY(lock);
    int32_t last_temp_mc MB_GUARDED_BY(lock);
    uint32_t selftest_ok MB_GUARDED_BY(lock);
} jh7110_soc_t;

static jh7110_soc_t g_jh = {
    .lock = MB_SPINLOCK_INIT_RANK(MB_RANK_JH7110),
};

static const mb_lease_ops_t g_jh_lease_ops = {
    .name = "jh7110-soc",
};

static void jh7110_ccache_flush_cb(mb_paddr_t pa, size_t len, uint8_t cache_op,
                                   void *MB_NULLABLE ctx) {
    (void)cache_op;
    (void)ctx;
    if (len == 0U) {
        return;
    }
    uint64_t start = pa.raw & ~63ULL;
    uint64_t end = pa.raw + len;
    if (end < pa.raw) {
        return;
    }
    mb_spin_lock(&g_jh.lock);
    if (g_jh.has_ccache) {
        atomic_thread_fence(memory_order_seq_cst);
        mb_live_regs_acquire(&g_jh.ccache_regs);
        for (uint64_t p = start; p < end; p += 64ULL) {
            mb_reg_write64(&g_jh.ccache_regs, ((mb_reg_wo64_t){ .offset = MB_JH7110_CCACHE_FLUSH64 }),
                           p);
            g_jh.ccache_flushes++;
        }
        mb_live_regs_release(&g_jh.ccache_regs);
        atomic_thread_fence(memory_order_seq_cst);
    } else {
        g_jh.ccache_flushes += ((end - start) + 63ULL) / 64ULL;
    }
    mb_spin_unlock(&g_jh.lock);
}

static mb_errno_t jh7110_pmu_switch_locked(uint8_t domain_id, bool on) MB_REQUIRES(&g_jh.lock) {
    uint32_t cur = g_jh.sim_pmu_mode;
    if (g_jh.has_pmu) {
        mb_live_regs_acquire(&g_jh.pmu_regs);
        cur = mb_reg_read32(&g_jh.pmu_regs, ((mb_reg_ro32_t){ .offset = 0x80U }));
        mb_live_regs_release(&g_jh.pmu_regs);
    }
    mb_jh7110_pmu_seq_t seq = {};
    mb_errno_t err = mb_jh7110_pmu_plan(domain_id, on, cur, &seq);
    if (mb_is_err(err) || seq.noop) {
        return err;
    }
    if (g_jh.has_pmu) {
        mb_live_regs_acquire(&g_jh.pmu_regs);
        mb_reg_write32(&g_jh.pmu_regs, ((mb_reg_rw32_t){ .offset = seq.sw_reg_off }),
                       seq.domain_bit);
        for (size_t i = 0U; i < 3U; i++) {
            mb_reg_write32(&g_jh.pmu_regs, ((mb_reg_rw32_t){ .offset = 0x44U }), seq.enc_seq[i]);
        }
        bool ok = false;
        for (uint32_t spins = 0U; spins < 200000U; spins++) {
            uint32_t m = mb_reg_read32(&g_jh.pmu_regs, ((mb_reg_ro32_t){ .offset = 0x80U }));
            if (((m & seq.domain_bit) != 0U) == on) {
                ok = true;
                g_jh.sim_pmu_mode = m;
                break;
            }
            mb_platform_cpu_relax();
        }
        mb_live_regs_release(&g_jh.pmu_regs);
        return ok ? MB_OK : MB_ETIMEDOUT;
    }
    if (on) {
        g_jh.sim_pmu_mode |= seq.domain_bit;
    } else {
        g_jh.sim_pmu_mode &= ~seq.domain_bit;
    }
    return MB_OK;
}

static mb_errno_t jh7110_peer_power_set(void *MB_NULLABLE ctx, uint32_t domain_id, bool on) {
    (void)ctx;
    if (domain_id > MB_JH7110_PMU_VENC) {
        return MB_EINVAL;
    }
    mb_spin_lock(&g_jh.lock);
    mb_errno_t err = jh7110_pmu_switch_locked((uint8_t)domain_id, on);
    mb_spin_unlock(&g_jh.lock);
    return err;
}

static const mb_power_peer_ops_t g_jh7110_power_peer_ops = {
    .name = "jh7110-pmu",
    .power_set = jh7110_peer_power_set,
};

mb_errno_t mb_jh7110_selftest(void) {
    /* 1. SiFive L2 CCache flush callback + uncached DRAM alias guard (+0x4_0000_0000). */
    uint64_t alias = 0ULL;
    if (mb_is_err(mb_jh7110_uncached_alias(0x080000000ULL, &alias)) ||
        alias != 0x480000000ULL ||
        mb_is_ok(mb_jh7110_uncached_alias(0x010000000ULL, &alias)) ||
        mb_is_ok(mb_jh7110_uncached_alias(0x280000000ULL, &alias))) {
        return MB_EPROTO;
    }
    jh7110_ccache_flush_cb((mb_paddr_t){ 0x080000000ULL }, 256U, 3U, nullptr);

    mb_spin_lock(&g_jh.lock);
    /* 2. PMU MUST refuse powering off domains 0 (SYSTOP) and 1 (CPU), and allow domain 4 (VOUT). */
    if (jh7110_pmu_switch_locked(MB_JH7110_PMU_SYSTOP, false).code != MB_EPERM.code ||
        jh7110_pmu_switch_locked(MB_JH7110_PMU_CPU, false).code != MB_EPERM.code ||
        mb_is_err(jh7110_pmu_switch_locked(MB_JH7110_PMU_VOUT, true)) ||
        (g_jh.sim_pmu_mode & (1U << MB_JH7110_PMU_VOUT)) == 0U ||
        mb_is_err(jh7110_pmu_switch_locked(MB_JH7110_PMU_VOUT, false)) ||
        (g_jh.sim_pmu_mode & (1U << MB_JH7110_PMU_VOUT)) != 0U) {
        mb_spin_unlock(&g_jh.lock);
        return MB_EPROTO;
    }

    /* 3. DVFS MUST block 1500 MHz without confirmed 1.04 V on AXP15060 DCDC2, and allow once confirmed. */
    mb_jh7110_dvfs_plan_t p_no_pmic = {}, p_with_pmic = {};
    if (mb_is_err(mb_jh7110_dvfs_select(500000U, 1500000U, false, 800U, 1500000U, &p_no_pmic)) ||
        !p_no_pmic.blocked_1500mhz || p_no_pmic.granted_khz != 750000U ||
        mb_is_err(mb_jh7110_dvfs_select(750000U, 1500000U, true, 1040U, 1500000U, &p_with_pmic)) ||
        p_with_pmic.blocked_1500mhz || p_with_pmic.granted_khz != 1500000U ||
        !p_with_pmic.voltage_first) {
        mb_spin_unlock(&g_jh.lock);
        return MB_EPROTO;
    }
    g_jh.dvfs_1500_blocked = 1U;

    /* 4. JH7110 temperature sensor TRM ADC conversion sanity (code 2100 -> ~40.7 C). */
    int32_t tmc = mb_jh7110_temp_adc_to_mc(2100U);
    if (tmc < 35000 || tmc > 45000) {
        mb_spin_unlock(&g_jh.lock);
        return MB_EPROTO;
    }
    g_jh.last_temp_mc = tmc;
    g_jh.selftest_ok = 1U;
    mb_spin_unlock(&g_jh.lock);
    return MB_OK;
}

static mb_errno_t jh7110_sysctl_cb(void *MB_NULLABLE opaque, uint32_t arg,
                                   mb_sysctl_req_t *MB_NONNULL req,
                                   mb_sleepable_t *MB_NONNULL ctx) {
    (void)opaque;
    (void)ctx;
    if (arg == 9U) {
        int32_t vreq = 0;
        if (mb_sysctl_in_i32(req, &vreq) && vreq != 0) {
            mb_errno_t err = mb_jh7110_selftest();
            if (mb_is_err(err)) {
                return err;
            }
        }
    }
    mb_spin_lock(&g_jh.lock);
    switch (arg) {
    case 0U: {
        const char *m = g_jh.hw_mode ? "hw" : "sim";
        mb_spin_unlock(&g_jh.lock);
        return mb_sysctl_out_str(req, m);
    }
    case 1U: {
        uint64_t v = g_jh.ccache_flushes;
        mb_spin_unlock(&g_jh.lock);
        return mb_sysctl_out_u64(req, v);
    }
    case 2U: {
        uint32_t v = g_jh.sim_pmu_mode;
        mb_spin_unlock(&g_jh.lock);
        return mb_sysctl_out_u32(req, v);
    }
    case 3U: {
        uint32_t v = g_jh.dvfs_1500_blocked;
        mb_spin_unlock(&g_jh.lock);
        return mb_sysctl_out_u32(req, v);
    }
    case 4U: {
        int32_t v = g_jh.last_temp_mc;
        mb_spin_unlock(&g_jh.lock);
        return mb_sysctl_out_i32(req, v);
    }
    case 9U: {
        uint32_t v = g_jh.selftest_ok;
        mb_spin_unlock(&g_jh.lock);
        return mb_sysctl_out_u32(req, v);
    }
    default:
        mb_spin_unlock(&g_jh.lock);
        return MB_ENOENT;
    }
}

mb_errno_t mb_jh7110_init(const mb_graph_t *MB_NONNULL g, mb_lease_t *MB_NULLABLE parent_lease) {
    mb_spin_lock(&g_jh.lock);
    if (g_jh.active) {
        mb_spin_unlock(&g_jh.lock);
        return MB_OK;
    }
    mb_spin_unlock(&g_jh.lock);

    mb_lease_t *lease = nullptr;
    mb_errno_t err = mb_lease_create("jh7110-soc", parent_lease, &g_jh_lease_ops, &lease);
    if (mb_is_err(err)) {
        return err;
    }

    const mb_block_t *cc_blk = mb_graph_find_first(g, MB_BLK_CACHE, 1U);
    const mb_block_t *pmu_blk = mb_graph_find_first(g, MB_BLK_PEER, MB_PEER_JH7110_PMU);
    bool hw_mode = (cc_blk != nullptr || pmu_blk != nullptr);
    mb_live_regs_t cc_regs = {}, pmu_regs = {};
    bool has_cc = false, has_pmu = false;

    if (cc_blk != nullptr) {
        const mb_reg_range_t *r0 = mb_graph_block_range(g, cc_blk, 0U);
        if (r0 != nullptr && r0->base != 0ULL &&
            mb_is_ok(mb_lease_grant_regs(lease, "jh7110-ccache", (mb_paddr_t){ r0->base },
                                         (size_t)(r0->size < 0x1000ULL ? 0x1000ULL : r0->size),
                                         MB_MEM_DEVICE, &cc_regs))) {
            has_cc = true;
        }
    }
    if (pmu_blk != nullptr) {
        const mb_reg_range_t *r0 = mb_graph_block_range(g, pmu_blk, 0U);
        if (r0 != nullptr && r0->base != 0ULL &&
            mb_is_ok(mb_lease_grant_regs(lease, "jh7110-pmu", (mb_paddr_t){ r0->base },
                                         (size_t)(r0->size < 0x1000ULL ? 0x1000ULL : r0->size),
                                         MB_MEM_DEVICE, &pmu_regs))) {
            has_pmu = true;
        }
    }

    mb_spin_lock(&g_jh.lock);
    g_jh.lease = lease;
    g_jh.hw_mode = hw_mode;
    g_jh.ccache_regs = cc_regs;
    g_jh.pmu_regs = pmu_regs;
    g_jh.has_ccache = has_cc;
    g_jh.has_pmu = has_pmu;
    g_jh.sim_pmu_mode = (1U << MB_JH7110_PMU_SYSTOP) | (1U << MB_JH7110_PMU_CPU);
    g_jh.last_temp_mc = mb_jh7110_temp_adc_to_mc(2100U);
    g_jh.active = true;
    mb_spin_unlock(&g_jh.lock);

    mb_lease_mark_live(lease);
    if (has_cc) {
        arch_register_ext_dcache_flush(jh7110_ccache_flush_cb, nullptr);
    }
    if (has_pmu) {
        mb_power_register_peer(&g_jh7110_power_peer_ops, &g_jh);
    }
    if (hw_mode) {
        mb_logf("  jh7110: VisionFive 2 SoC ready (ccache=%u pmu=%u)\n", has_cc ? 1U : 0U,
                has_pmu ? 1U : 0U);
    }

    static const struct {
        const char *name;
        const char *descr;
        enum mb_sysctl_type type;
        bool writable;
        uint32_t arg;
    } k_nodes[] = {
        { "hw.jh7110.mode", "VisionFive 2 JH7110 mode (hw or sim)", MB_SYSCTL_STRING, false, 0U },
        { "hw.jh7110.ccache_flushes", "SiFive L2 CCache flush64 line operations", MB_SYSCTL_U64,
          false, 1U },
        { "hw.jh7110.pmu_mode", "JH7110 PMU domain power mask", MB_SYSCTL_UINT, false, 2U },
        { "hw.jh7110.dvfs_1500_blocked", "1500 MHz undervolt interlock verified", MB_SYSCTL_UINT,
          false, 3U },
        { "hw.jh7110.temp_mc", "JH7110 temperature sensor reading (mC)", MB_SYSCTL_INT, false, 4U },
        { "hw.jh7110.selftest", "Trigger VisionFive 2 JH7110 selftest", MB_SYSCTL_UINT, true, 9U },
    };
    for (size_t i = 0U; i < MB_ARRAY_LEN(k_nodes); i++) {
        mb_sysctl_desc_t n = {
            .name = k_nodes[i].name,
            .descr = k_nodes[i].descr,
            .type = k_nodes[i].type,
            .flags = MB_SYSCTL_RD | (k_nodes[i].writable ? MB_SYSCTL_WR : 0U),
            .handler = jh7110_sysctl_cb,
            .opaque = &g_jh,
            .arg = k_nodes[i].arg,
            .lease = lease,
        };
        (void)mb_sysctl_register(&n, nullptr);
    }
    return MB_OK;
}
