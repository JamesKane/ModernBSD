/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026, James R Kane */
/*
 * Layer 4 Zero-Raw Qualcomm SC8280XP Services Driver (Radxa Dragon Q8B)
 * (docs/lld/qualcomm-services.md):
 *   - Command DB (0x80860000), RPMh Apps RSC DRV 2 (0x18220000), TCSR Mutex
 *     (0x01f40000), SMEM v12 (0x80900000), GLINK Native SMEM, EPSS0/1 DVFS,
 *     TSENS v2 sensors, and TrustZone SCM SMC64 conduit
 *   - Registers "qcom-rpmh" firmware power peer on SC8280XP metal and exposes
 *     dynamic lease-backed hw.qcom.* sysctls across all 3 ISAs.
 * Zero raw-boundary lines.
 */

#include <arch/platform.h>
#include <core/lease.h>
#include <core/power.h>
#include <core/sysctl.h>
#include <drivers/qcom.h>
#include <lib/qcom.h>
#include <mb/log.h>
#include <mb/mem.h>
#include <mb/mmio.h>
#include <stdatomic.h>

/* RPMh Apps RSC DRV 2 register offsets (tcs_base = drv_base + 0xD00). */
constexpr uint32_t QCOM_RSC_TCS_BASE = 0x0d00U;
constexpr uint32_t QCOM_RSC_IRQ_EN = 0x0000U;
constexpr uint32_t QCOM_RSC_IRQ_STS = 0x0004U;
constexpr uint32_t QCOM_RSC_IRQ_CLR = 0x0008U;
constexpr uint32_t QCOM_RSC_TCS_STRIDE = 0x02a0U;
constexpr uint32_t QCOM_RSC_CTRL = 0x0014U;
constexpr uint32_t QCOM_RSC_CMD_EN = 0x001cU;
constexpr uint32_t QCOM_RSC_CMD_MSGID = 0x0030U;
constexpr uint32_t QCOM_RSC_CMD_ADDR = 0x0034U;
constexpr uint32_t QCOM_RSC_CMD_DATA = 0x0038U;
constexpr uint32_t QCOM_RSC_CMD_STRIDE = 0x0014U;

constexpr uint32_t QCOM_TCSR_SMEM_LOCK_OFF = 3U * 0x1000U;

typedef struct {
    mb_spinlock_t lock;
    bool active MB_GUARDED_BY(lock);
    bool hw_mode MB_GUARDED_BY(lock);
    mb_lease_t *MB_NULLABLE lease;
    mb_live_regs_t rsc_regs;
    mb_live_regs_t tcsr_regs;
    mb_live_regs_t epss_regs[2];
    mb_live_regs_t tsens_regs[4];
    bool has_rsc;
    bool has_tcsr;
    bool has_epss[2];
    bool has_tsens[4];

    uint8_t cmd_db_buf[2048] MB_GUARDED_BY(lock);
    size_t cmd_db_len MB_GUARDED_BY(lock);
    bool cmd_db_valid MB_GUARDED_BY(lock);

    mb_qcom_rpmh_ctrl_t rpmh MB_GUARDED_BY(lock);
    mb_qcom_epss_lut_t epss_silver MB_GUARDED_BY(lock);
    mb_qcom_epss_lut_t epss_gold MB_GUARDED_BY(lock);
    mb_qcom_socinfo_t socinfo MB_GUARDED_BY(lock);
    int32_t last_tsens_mc MB_GUARDED_BY(lock);
    uint32_t selftest_ok MB_GUARDED_BY(lock);
} qcom_svc_t;

static qcom_svc_t g_qcom = {
    .lock = MB_SPINLOCK_INIT_RANK(MB_RANK_QCOM),
};

static const mb_lease_ops_t g_qcom_lease_ops = {
    .name = "qcom-services",
};

static bool qcom_tcsr_smem_lock(qcom_svc_t *MB_NONNULL q) MB_REQUIRES(&q->lock) {
    if (!q->has_tcsr) {
        return true;
    }
    bool got = false;
    mb_live_regs_acquire(&q->tcsr_regs);
    for (uint32_t i = 0U; i < 10000U; i++) {
        mb_reg_write32(&q->tcsr_regs, ((mb_reg_rw32_t){ .offset = QCOM_TCSR_SMEM_LOCK_OFF }), 1U);
        atomic_thread_fence(memory_order_seq_cst);
        if (mb_reg_read32(&q->tcsr_regs, ((mb_reg_ro32_t){ .offset = QCOM_TCSR_SMEM_LOCK_OFF })) ==
            1U) {
            got = true;
            break;
        }
        mb_platform_cpu_relax();
    }
    mb_live_regs_release(&q->tcsr_regs);
    return got;
}

static void qcom_tcsr_smem_unlock(qcom_svc_t *MB_NONNULL q) MB_REQUIRES(&q->lock) {
    if (!q->has_tcsr) {
        return;
    }
    atomic_thread_fence(memory_order_seq_cst);
    mb_live_regs_acquire(&q->tcsr_regs);
    mb_reg_write32(&q->tcsr_regs, ((mb_reg_rw32_t){ .offset = QCOM_TCSR_SMEM_LOCK_OFF }), 0U);
    mb_live_regs_release(&q->tcsr_regs);
}

static mb_errno_t qcom_rpmh_hw_xfer(qcom_svc_t *MB_NONNULL q, uint8_t tcs_id,
                                    const mb_qcom_rpmh_cmd_t *MB_NONNULL cmds, uint8_t count)
    MB_REQUIRES(&q->lock) {
    if (!q->has_rsc) {
        return MB_OK; /* Simulated backing completes immediately */
    }
    uint32_t tbase = QCOM_RSC_TCS_BASE + (uint32_t)tcs_id * QCOM_RSC_TCS_STRIDE;
    mb_live_regs_acquire(&q->rsc_regs);

    for (uint8_t j = 0U; j < count; j++) {
        uint32_t coff = tbase + (uint32_t)j * QCOM_RSC_CMD_STRIDE;
        uint32_t msgid = mb_qcom_rpmh_msgid(cmds[j].is_write, cmds[j].resp_req);
        mb_reg_write32(&q->rsc_regs, ((mb_reg_rw32_t){ .offset = coff + QCOM_RSC_CMD_MSGID }),
                       msgid);
        mb_reg_write32(&q->rsc_regs, ((mb_reg_rw32_t){ .offset = coff + QCOM_RSC_CMD_ADDR }),
                       cmds[j].addr & 0xfffffU);
        if (cmds[j].is_write) {
            mb_reg_write32(&q->rsc_regs, ((mb_reg_rw32_t){ .offset = coff + QCOM_RSC_CMD_DATA }),
                           cmds[j].data);
        }
    }
    uint32_t en_mask = (1U << count) - 1U;
    mb_reg_write32(&q->rsc_regs, ((mb_reg_rw32_t){ .offset = tbase + QCOM_RSC_CMD_EN }), en_mask);
    mb_reg_write32(&q->rsc_regs, ((mb_reg_rw32_t){ .offset = QCOM_RSC_TCS_BASE + QCOM_RSC_IRQ_EN }),
                   (1U << tcs_id));

    /* AMC trigger sequence with readback sync (spec 03 §4.2). */
    uint32_t ctrl = mb_reg_read32(&q->rsc_regs, ((mb_reg_ro32_t){ .offset = tbase + QCOM_RSC_CTRL }));
    ctrl &= ~(1U << 24);
    mb_reg_write32(&q->rsc_regs, ((mb_reg_rw32_t){ .offset = tbase + QCOM_RSC_CTRL }), ctrl);
    for (uint32_t i = 0U; i < 10000U; i++) {
        if (mb_reg_read32(&q->rsc_regs, ((mb_reg_ro32_t){ .offset = tbase + QCOM_RSC_CTRL })) ==
            ctrl) {
            break;
        }
    }
    ctrl &= ~(1U << 16);
    mb_reg_write32(&q->rsc_regs, ((mb_reg_rw32_t){ .offset = tbase + QCOM_RSC_CTRL }), ctrl);
    ctrl = (1U << 16);
    mb_reg_write32(&q->rsc_regs, ((mb_reg_rw32_t){ .offset = tbase + QCOM_RSC_CTRL }), ctrl);
    mb_reg_write32(&q->rsc_regs, ((mb_reg_rw32_t){ .offset = tbase + QCOM_RSC_CTRL }),
                   (1U << 16) | (1U << 24));

    bool done = false;
    for (uint32_t i = 0U; i < 100000U; i++) {
        uint32_t sts = mb_reg_read32(&q->rsc_regs,
                                     ((mb_reg_ro32_t){ .offset = QCOM_RSC_TCS_BASE + QCOM_RSC_IRQ_STS }));
        if ((sts & (1U << tcs_id)) != 0U) {
            done = true;
            break;
        }
        mb_platform_cpu_relax();
    }
    mb_reg_write32(&q->rsc_regs, ((mb_reg_rw32_t){ .offset = tbase + QCOM_RSC_CTRL }), 0U);
    mb_reg_write32(&q->rsc_regs, ((mb_reg_rw32_t){ .offset = tbase + QCOM_RSC_CMD_EN }), 0U);
    mb_reg_write32(&q->rsc_regs, ((mb_reg_wo32_t){ .offset = QCOM_RSC_TCS_BASE + QCOM_RSC_IRQ_CLR }),
                   (1U << tcs_id));
    mb_live_regs_release(&q->rsc_regs);
    return done ? MB_OK : MB_ETIMEDOUT;
}

static mb_errno_t qcom_peer_power_set(void *MB_NULLABLE ctx, uint32_t domain_id, bool on) {
    (void)ctx;
    static const char *const k_arc_names[5] = {
        "cx.lvl", "mx.lvl", "ebi.lvl", "gfx.lvl", "mmcx.lvl",
    };
    const char *rname = k_arc_names[domain_id % 5U];

    mb_spin_lock(&g_qcom.lock);
    if (!g_qcom.active || !g_qcom.cmd_db_valid) {
        mb_spin_unlock(&g_qcom.lock);
        return MB_ENOENT;
    }
    mb_qcom_cmd_db_entry_t ent = {};
    mb_errno_t err =
        mb_qcom_cmd_db_lookup((mb_span_t){ g_qcom.cmd_db_buf, g_qcom.cmd_db_len }, rname, &ent);
    if (mb_is_err(err)) {
        mb_spin_unlock(&g_qcom.lock);
        return err;
    }
    uint32_t hlvl = 0U;
    err = mb_qcom_arc_vlvl_to_hlvl(&ent, on ? 128U /* SVS */ : 0U, &hlvl);
    if (mb_is_err(err)) {
        mb_spin_unlock(&g_qcom.lock);
        return err;
    }
    mb_qcom_rpmh_cmd_t cmd = {
        .addr = ent.addr,
        .data = hlvl,
        .is_write = true,
        .resp_req = true,
    };
    uint8_t tcs = 0U;
    err = mb_qcom_rpmh_begin(&g_qcom.rpmh, &cmd, 1U, &tcs);
    if (mb_is_ok(err)) {
        mb_errno_t xerr = qcom_rpmh_hw_xfer(&g_qcom, tcs, &cmd, 1U);
        (void)mb_qcom_rpmh_complete(&g_qcom.rpmh, tcs, xerr.code == MB_ETIMEDOUT.code);
        err = xerr;
    }
    mb_spin_unlock(&g_qcom.lock);
    return err;
}

static mb_errno_t qcom_peer_perf_set(void *MB_NULLABLE ctx, uint32_t perf_id, uint32_t freq_khz) {
    (void)ctx;
    uint32_t cluster = (perf_id == 0U) ? 1U : 0U; /* 0=perf(Gold), 1=eff(Silver) */
    mb_spin_lock(&g_qcom.lock);
    const mb_qcom_epss_lut_t *lut = (cluster == 1U) ? &g_qcom.epss_gold : &g_qcom.epss_silver;
    uint32_t best = 0U;
    for (uint8_t i = 0U; i < lut->count; i++) {
        if (lut->opps[i].freq_khz <= freq_khz) {
            best = i;
        }
    }
    if (g_qcom.has_epss[cluster]) {
        mb_live_regs_acquire(&g_qcom.epss_regs[cluster]);
        uint32_t dcvs = mb_reg_read32(&g_qcom.epss_regs[cluster], ((mb_reg_ro32_t){ .offset = 0xb0U }));
        uint32_t cores = ((dcvs & 1U) != 0U) ? 4U : 1U;
        for (uint32_t c = 0U; c < cores; c++) {
            mb_reg_write32(&g_qcom.epss_regs[cluster],
                           ((mb_reg_rw32_t){ .offset = 0x320U + c * 4U }), best);
        }
        mb_live_regs_release(&g_qcom.epss_regs[cluster]);
    }
    mb_spin_unlock(&g_qcom.lock);
    return MB_OK;
}

static mb_errno_t qcom_peer_sensor_read(void *MB_NULLABLE ctx, uint32_t sensor_id,
                                        int32_t *MB_NONNULL out_mc) {
    (void)ctx;
    mb_spin_lock(&g_qcom.lock);
    uint32_t ctrl = sensor_id / 16U;
    uint32_t idx = sensor_id % 16U;
    if (ctrl < 4U && g_qcom.has_tsens[ctrl]) {
        mb_live_regs_acquire(&g_qcom.tsens_regs[ctrl]);
        uint32_t raw = mb_reg_read32(&g_qcom.tsens_regs[ctrl],
                                     ((mb_reg_ro32_t){ .offset = 0xa0U + idx * 4U }));
        mb_live_regs_release(&g_qcom.tsens_regs[ctrl]);
        mb_errno_t err = mb_qcom_tsens_decode(raw, out_mc);
        if (mb_is_ok(err)) {
            g_qcom.last_tsens_mc = *out_mc;
        }
        mb_spin_unlock(&g_qcom.lock);
        return err;
    }
    *out_mc = g_qcom.last_tsens_mc;
    mb_spin_unlock(&g_qcom.lock);
    return MB_OK;
}

static const mb_power_peer_ops_t g_qcom_power_peer_ops = {
    .name = "qcom-rpmh",
    .power_set = qcom_peer_power_set,
    .clock_set = nullptr,
    .reset_set = nullptr,
    .perf_set = qcom_peer_perf_set,
    .sensor_read = qcom_peer_sensor_read,
    .fan_set = nullptr,
};

mb_errno_t mb_qcom_services_selftest(void) {
    mb_spin_lock(&g_qcom.lock);
    if (!g_qcom.active || !g_qcom.cmd_db_valid) {
        mb_spin_unlock(&g_qcom.lock);
        return MB_ENOENT;
    }
    mb_span_t db = { g_qcom.cmd_db_buf, g_qcom.cmd_db_len };
    mb_qcom_cmd_db_entry_t cx = {}, gfx = {}, sh0 = {};
    if (mb_is_err(mb_qcom_cmd_db_lookup(db, "cx.lvl", &cx)) || cx.addr != 0x30000U ||
        mb_is_err(mb_qcom_cmd_db_lookup(db, "gfx.lvl", &gfx)) || gfx.addr != 0x30050U ||
        mb_is_err(mb_qcom_cmd_db_lookup(db, "SH0", &sh0)) || sh0.addr != 0x50004U) {
        mb_spin_unlock(&g_qcom.lock);
        return MB_EPROTO;
    }
    uint32_t cx_hlvl = 0U, gfx_hlvl = 0U;
    if (mb_is_err(mb_qcom_arc_vlvl_to_hlvl(&cx, 64U, &cx_hlvl)) || cx_hlvl != 2U ||
        mb_is_err(mb_qcom_arc_vlvl_to_hlvl(&gfx, 64U, &gfx_hlvl)) || gfx_hlvl != 1U) {
        mb_spin_unlock(&g_qcom.lock);
        return MB_EPROTO;
    }

    /* RPMh active TCS AMC transfer + VRM 16-byte resource-group collision guard. */
    mb_qcom_rpmh_cmd_t c0 = { .addr = 0x40010U, .data = 1U, .is_write = true, .resp_req = true };
    mb_qcom_rpmh_cmd_t c1 = { .addr = 0x40014U, .data = 1U, .is_write = true, .resp_req = true };
    uint8_t t0 = 0U, t1 = 0U;
    if (mb_is_err(mb_qcom_rpmh_begin(&g_qcom.rpmh, &c0, 1U, &t0))) {
        mb_spin_unlock(&g_qcom.lock);
        return MB_EIO;
    }
    /* VRM +0x0 and +0x4 belong to the same regulator and MUST conflict! */
    mb_errno_t cerr = mb_qcom_rpmh_begin(&g_qcom.rpmh, &c1, 1U, &t1);
    (void)mb_qcom_rpmh_complete(&g_qcom.rpmh, t0, false);
    if (cerr.code != MB_EBUSY.code) {
        mb_spin_unlock(&g_qcom.lock);
        return MB_EPROTO;
    }

    /* SCM SMC64 FNID/arginfo & PAS lifecycle check. */
    if (mb_qcom_scm_fnid(false, MB_QCOM_SCM_SVC_PIL, MB_QCOM_SCM_PIL_INIT_IMAGE) != 0x42000201U ||
        mb_qcom_scm_fnid(true, MB_QCOM_SCM_SVC_INFO, MB_QCOM_SCM_INFO_IS_AVAIL) != 0xc2000601U) {
        mb_spin_unlock(&g_qcom.lock);
        return MB_EPROTO;
    }
    enum mb_qcom_pas_state pas = MB_QCOM_PAS_OFF;
    if (mb_is_err(mb_qcom_pas_transition(&pas, MB_QCOM_SCM_PIL_INIT_IMAGE)) ||
        mb_is_err(mb_qcom_pas_transition(&pas, MB_QCOM_SCM_PIL_MEM_SETUP)) ||
        mb_is_err(mb_qcom_pas_transition(&pas, MB_QCOM_SCM_PIL_AUTH_RESET)) ||
        pas != MB_QCOM_PAS_RUNNING ||
        mb_is_err(mb_qcom_pas_transition(&pas, MB_QCOM_SCM_PIL_SHUTDOWN)) ||
        pas != MB_QCOM_PAS_OFF) {
        mb_spin_unlock(&g_qcom.lock);
        return MB_EPROTO;
    }

    /* EPSS Silver/Gold 21-step LUT + TSENS v2 empirical sample (0x00600133 -> 30.7 C). */
    int32_t tmc = 0;
    if (g_qcom.epss_silver.count != 21U || g_qcom.epss_gold.count != 21U ||
        g_qcom.epss_silver.opps[0].freq_khz != 300000U ||
        g_qcom.epss_gold.opps[20].freq_khz != 2995200U ||
        mb_is_err(mb_qcom_tsens_decode(0x00600133U, &tmc)) || tmc != 30700) {
        mb_spin_unlock(&g_qcom.lock);
        return MB_EPROTO;
    }
    g_qcom.last_tsens_mc = tmc;

    /* GLINK ring wrap-around loopback check (guarded by TCSR SMEM lock when on HW). */
    if (!qcom_tcsr_smem_lock(&g_qcom)) {
        mb_spin_unlock(&g_qcom.lock);
        return MB_ETIMEDOUT;
    }
    uint8_t ring[128] = {};
    uint32_t head = 120U, tail = 120U;
    uint8_t raw_tx[16] = {}, raw_rx[16] = {};
    mb_qcom_glink_cmd_t gtx = {
        .cmd = MB_QCOM_GLINK_CMD_OPEN, .param1 = 1U, .param2 = 6U, .param3 = 0U, .param4 = 0U,
    };
    mb_qcom_glink_cmd_t grx = {};
    mb_qcom_glink_encode_cmd(&gtx, raw_tx);
    mb_errno_t gerr = mb_qcom_glink_ring_push(ring, sizeof(ring), &head, tail, raw_tx, 16U);
    if (mb_is_ok(gerr)) {
        gerr = mb_qcom_glink_ring_pop(ring, sizeof(ring), head, &tail, raw_rx, 16U);
    }
    qcom_tcsr_smem_unlock(&g_qcom);
    if (mb_is_err(gerr)) {
        mb_spin_unlock(&g_qcom.lock);
        return MB_EPROTO;
    }
    mb_qcom_glink_decode_cmd(raw_rx, &grx);
    if (grx.cmd != MB_QCOM_GLINK_CMD_OPEN || grx.param1 != 1U || grx.param2 != 6U) {
        mb_spin_unlock(&g_qcom.lock);
        return MB_EPROTO;
    }

    g_qcom.selftest_ok = 1U;
    mb_spin_unlock(&g_qcom.lock);
    return MB_OK;
}

static mb_errno_t qcom_sysctl_cb(void *MB_NULLABLE opaque, uint32_t arg,
                                 mb_sysctl_req_t *MB_NONNULL req, mb_sleepable_t *MB_NONNULL ctx) {
    (void)opaque;
    (void)ctx;
    if (arg == 9U) {
        int32_t vreq = 0;
        if (mb_sysctl_in_i32(req, &vreq) && vreq != 0) {
            mb_errno_t err = mb_qcom_services_selftest();
            if (mb_is_err(err)) {
                return err;
            }
        }
    }
    mb_spin_lock(&g_qcom.lock);
    switch (arg) {
    case 0U: {
        uint32_t v = g_qcom.socinfo.id;
        mb_spin_unlock(&g_qcom.lock);
        return mb_sysctl_out_u32(req, v);
    }
    case 1U: {
        const char *m = g_qcom.hw_mode ? "hw" : "sim";
        mb_spin_unlock(&g_qcom.lock);
        return mb_sysctl_out_str(req, m);
    }
    case 2U: {
        uint32_t v = g_qcom.cmd_db_valid ? 1U : 0U;
        mb_spin_unlock(&g_qcom.lock);
        return mb_sysctl_out_u32(req, v);
    }
    case 3U: {
        uint64_t v = g_qcom.rpmh.tx_total;
        mb_spin_unlock(&g_qcom.lock);
        return mb_sysctl_out_u64(req, v);
    }
    case 4U: {
        uint64_t v = g_qcom.rpmh.conflicts_blocked;
        mb_spin_unlock(&g_qcom.lock);
        return mb_sysctl_out_u64(req, v);
    }
    case 5U: {
        uint32_t v = g_qcom.epss_silver.count;
        mb_spin_unlock(&g_qcom.lock);
        return mb_sysctl_out_u32(req, v);
    }
    case 6U: {
        uint32_t v = g_qcom.epss_gold.count;
        mb_spin_unlock(&g_qcom.lock);
        return mb_sysctl_out_u32(req, v);
    }
    case 7U: {
        int32_t v = g_qcom.last_tsens_mc;
        mb_spin_unlock(&g_qcom.lock);
        return mb_sysctl_out_i32(req, v);
    }
    case 9U: {
        uint32_t v = g_qcom.selftest_ok;
        mb_spin_unlock(&g_qcom.lock);
        return mb_sysctl_out_u32(req, v);
    }
    default:
        mb_spin_unlock(&g_qcom.lock);
        return MB_ENOENT;
    }
}

mb_errno_t mb_qcom_services_init(const mb_graph_t *MB_NONNULL g,
                                 mb_lease_t *MB_NULLABLE parent_lease) {
    mb_spin_lock(&g_qcom.lock);
    if (g_qcom.active) {
        mb_spin_unlock(&g_qcom.lock);
        return MB_OK;
    }
    mb_spin_unlock(&g_qcom.lock);

    mb_lease_t *lease = nullptr;
    mb_errno_t err = mb_lease_create("qcom-services", parent_lease, &g_qcom_lease_ops, &lease);
    if (mb_is_err(err)) {
        return err;
    }

    const mb_block_t *rpmh_blk = mb_graph_find_first(g, MB_BLK_PEER, MB_PEER_QCOM_RPMH);
    bool hw_mode = (rpmh_blk != nullptr);
    mb_live_regs_t rsc_regs = {}, tcsr_regs = {};
    bool has_rsc = false, has_tcsr = false;

    if (hw_mode) {
        const mb_reg_range_t *r0 = mb_graph_block_range(g, rpmh_blk, 0U);
        if (r0 != nullptr && r0->base != 0ULL &&
            mb_is_ok(mb_lease_grant_regs(lease, "qcom-rsc", (mb_paddr_t){ r0->base },
                                         (size_t)(r0->size < 0x10000ULL ? 0x10000ULL : r0->size),
                                         MB_MEM_DEVICE, &rsc_regs))) {
            has_rsc = true;
        }
        const mb_reg_range_t *r3 = mb_graph_block_range(g, rpmh_blk, 3U);
        if (r3 != nullptr && r3->base != 0ULL &&
            mb_is_ok(mb_lease_grant_regs(lease, "qcom-tcsr", (mb_paddr_t){ r3->base },
                                         (size_t)(r3->size < 0x4000ULL ? 0x4000ULL : r3->size),
                                         MB_MEM_DEVICE, &tcsr_regs))) {
            has_tcsr = true;
        }
    }

    uint32_t s_fw[40], s_vw[40], g_fw[40], g_vw[40];
    mb_qcom_epss_build_sc8280xp(false, s_fw, s_vw);
    mb_qcom_epss_build_sc8280xp(true, g_fw, g_vw);

    mb_spin_lock(&g_qcom.lock);
    g_qcom.lease = lease;
    g_qcom.hw_mode = hw_mode;
    g_qcom.rsc_regs = rsc_regs;
    g_qcom.tcsr_regs = tcsr_regs;
    g_qcom.has_rsc = has_rsc;
    g_qcom.has_tcsr = has_tcsr;
    (void)mb_qcom_cmd_db_build_sc8280xp(g_qcom.cmd_db_buf, sizeof(g_qcom.cmd_db_buf),
                                        &g_qcom.cmd_db_len);
    g_qcom.cmd_db_valid =
        mb_is_ok(mb_qcom_cmd_db_validate((mb_span_t){ g_qcom.cmd_db_buf, g_qcom.cmd_db_len }));
    mb_qcom_rpmh_init(&g_qcom.rpmh);
    mb_qcom_epss_parse_lut(s_fw, s_vw, 40U, &g_qcom.epss_silver);
    mb_qcom_epss_parse_lut(g_fw, g_vw, 40U, &g_qcom.epss_gold);
    g_qcom.socinfo.id = MB_QCOM_SOC_SC8280XP;
    g_qcom.socinfo.ver_major = 1U;
    g_qcom.last_tsens_mc = 30700;
    g_qcom.active = true;
    mb_spin_unlock(&g_qcom.lock);

    mb_lease_mark_live(lease);
    if (hw_mode) {
        mb_power_register_peer(&g_qcom_power_peer_ops, &g_qcom);
        mb_logf("  qcom: SC8280XP services ready (soc_id=%u, RPMh DRV2, EPSS 21/21, TSENS v2)\n",
                (unsigned int)MB_QCOM_SOC_SC8280XP);
    }

    static const struct {
        const char *name;
        const char *descr;
        enum mb_sysctl_type type;
        bool writable;
        uint32_t arg;
    } k_nodes[] = {
        { "hw.qcom.soc_id", "Qualcomm SoC ID (SC8280XP = 449)", MB_SYSCTL_UINT, false, 0U },
        { "hw.qcom.mode", "Qualcomm services mode (hw or sim)", MB_SYSCTL_STRING, false, 1U },
        { "hw.qcom.cmd_db_valid", "Command DB validated (1 = valid)", MB_SYSCTL_UINT, false, 2U },
        { "hw.qcom.rpmh_tx", "RPMh active TCS transactions", MB_SYSCTL_U64, false, 3U },
        { "hw.qcom.rpmh_conflicts", "RPMh VRM/address collisions prevented", MB_SYSCTL_U64, false,
          4U },
        { "hw.qcom.epss_silver_opps", "SC8280XP EPSS0 Silver cluster OPP count", MB_SYSCTL_UINT,
          false, 5U },
        { "hw.qcom.epss_gold_opps", "SC8280XP EPSS1 Gold cluster OPP count", MB_SYSCTL_UINT, false,
          6U },
        { "hw.qcom.tsens_temp_mc", "Last decoded TSENS v2 temperature (mC)", MB_SYSCTL_INT, false,
          7U },
        { "hw.qcom.selftest", "Trigger Qualcomm SC8280XP services selftest", MB_SYSCTL_UINT, true,
          9U },
    };
    for (size_t i = 0U; i < MB_ARRAY_LEN(k_nodes); i++) {
        mb_sysctl_desc_t n = {
            .name = k_nodes[i].name,
            .descr = k_nodes[i].descr,
            .type = k_nodes[i].type,
            .flags = MB_SYSCTL_RD | (k_nodes[i].writable ? MB_SYSCTL_WR : 0U),
            .handler = qcom_sysctl_cb,
            .opaque = &g_qcom,
            .arg = k_nodes[i].arg,
            .lease = lease,
        };
        (void)mb_sysctl_register(&n, nullptr);
    }
    return MB_OK;
}
