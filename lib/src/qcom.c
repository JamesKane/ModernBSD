/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026, James R Kane */
/*
 * Layer 2 Pure Qualcomm SC8280XP (Radxa Dragon Q8B) Services Engine.
 * Zero raw-boundary lines; zero heap allocations; zero floating-point.
 */

#include <lib/qcom.h>
#include <mb/mem.h>

static uint16_t rd_le16(const uint8_t *MB_NONNULL p) {
    return (uint16_t)((uint16_t)p[0] | ((uint16_t)p[1] << 8));
}

static uint32_t rd_le32(const uint8_t *MB_NONNULL p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) |
           ((uint32_t)p[3] << 24);
}

static void wr_le16(uint8_t *MB_NONNULL p, uint16_t v) {
    p[0] = (uint8_t)(v & 0xffU);
    p[1] = (uint8_t)(v >> 8);
}

static void wr_le32(uint8_t *MB_NONNULL p, uint32_t v) {
    p[0] = (uint8_t)(v & 0xffU);
    p[1] = (uint8_t)((v >> 8) & 0xffU);
    p[2] = (uint8_t)((v >> 16) & 0xffU);
    p[3] = (uint8_t)((v >> 24) & 0xffU);
}

static uint32_t align_up32(uint32_t v, uint32_t a) {
    if (a <= 1U) {
        return v;
    }
    uint32_t r = v % a;
    return (r == 0U) ? v : (v + (a - r));
}

/* ==================== Command DB ==================== */

constexpr size_t CMD_DB_DATA_BASE = 0x90U;

mb_errno_t mb_qcom_cmd_db_validate(mb_span_t blob) {
    if (blob.ptr == nullptr || blob.len < CMD_DB_DATA_BASE) {
        return MB_EINVAL;
    }
    const uint8_t *b = (const uint8_t *)blob.ptr;
    uint32_t ver = rd_le32(b + 0x00U);
    uint32_t magic = rd_le32(b + 0x04U);
    if (ver != 1U || magic != MB_QCOM_CMD_DB_MAGIC) {
        return MB_EINVAL;
    }
    for (size_t i = 0U; i < 8U; i++) {
        const uint8_t *sh = b + 0x08U + i * 16U;
        uint16_t slv_id = rd_le16(sh + 0U);
        if (slv_id == 0U) {
            break;
        }
        uint16_t hdr_off = rd_le16(sh + 2U);
        uint16_t dat_off = rd_le16(sh + 4U);
        uint16_t cnt = rd_le16(sh + 6U);
        size_t hdr_start = CMD_DB_DATA_BASE + (size_t)hdr_off;
        size_t hdr_bytes = (size_t)cnt * 24U;
        if (hdr_start > blob.len || hdr_bytes > blob.len - hdr_start) {
            return MB_EINVAL;
        }
        size_t dat_start = CMD_DB_DATA_BASE + (size_t)dat_off;
        if (dat_start > blob.len) {
            return MB_EINVAL;
        }
        for (uint16_t j = 0U; j < cnt; j++) {
            const uint8_t *eh = b + hdr_start + (size_t)j * 24U;
            uint16_t alen = rd_le16(eh + 0x14U);
            uint16_t aoff = rd_le16(eh + 0x16U);
            if (alen > 0U) {
                size_t pos = dat_start + (size_t)aoff;
                if (pos > blob.len || (size_t)alen > blob.len - pos) {
                    return MB_EINVAL;
                }
            }
        }
    }
    return MB_OK;
}

mb_errno_t mb_qcom_cmd_db_lookup(mb_span_t blob, const char *MB_NONNULL name,
                                 mb_qcom_cmd_db_entry_t *MB_NONNULL out) {
    mb_errno_t verr = mb_qcom_cmd_db_validate(blob);
    if (mb_is_err(verr)) {
        return verr;
    }
    size_t nlen = strnlen(name, 9U);
    if (nlen == 0U || nlen > 8U) {
        return MB_EINVAL;
    }
    uint8_t key[8] = {};
    memcpy(key, name, nlen);

    const uint8_t *b = (const uint8_t *)blob.ptr;
    for (size_t i = 0U; i < 8U; i++) {
        const uint8_t *sh = b + 0x08U + i * 16U;
        uint16_t slv_id = rd_le16(sh + 0U);
        if (slv_id == 0U) {
            break;
        }
        uint16_t hdr_off = rd_le16(sh + 2U);
        uint16_t dat_off = rd_le16(sh + 4U);
        uint16_t cnt = rd_le16(sh + 6U);
        size_t hdr_start = CMD_DB_DATA_BASE + (size_t)hdr_off;
        size_t dat_start = CMD_DB_DATA_BASE + (size_t)dat_off;

        for (uint16_t j = 0U; j < cnt; j++) {
            const uint8_t *eh = b + hdr_start + (size_t)j * 24U;
            if (memcmp(eh, key, 8U) == 0) {
                memset(out, 0, sizeof(*out));
                memcpy(out->name, eh, 8U);
                out->name[8] = '\0';
                out->slave_id = (slv_id == 3U) ? MB_QCOM_SLV_ARC
                                               : ((slv_id == 4U) ? MB_QCOM_SLV_VRM
                                                                 : ((slv_id == 5U)
                                                                        ? MB_QCOM_SLV_BCM
                                                                        : MB_QCOM_SLV_INVALID));
                out->addr = rd_le32(eh + 0x10U) & 0xfffffU;
                uint16_t alen = rd_le16(eh + 0x14U);
                uint16_t aoff = rd_le16(eh + 0x16U);
                uint16_t copy = (alen <= sizeof(out->aux)) ? alen : (uint16_t)sizeof(out->aux);
                if (copy > 0U) {
                    memcpy(out->aux, b + dat_start + (size_t)aoff, copy);
                }
                out->aux_len = copy;
                return MB_OK;
            }
        }
    }
    return MB_ENOENT;
}

mb_errno_t mb_qcom_arc_vlvl_to_hlvl(const mb_qcom_cmd_db_entry_t *MB_NONNULL entry,
                                    uint16_t req_vlvl, uint32_t *MB_NONNULL out_hlvl) {
    if (entry->slave_id != MB_QCOM_SLV_ARC || entry->aux_len < 4U) {
        return MB_EINVAL;
    }
    if (req_vlvl == 0U) {
        *out_hlvl = 0U;
        return MB_OK;
    }
    uint32_t n = entry->aux_len / 2U;
    if (n > 16U) {
        n = 16U;
    }
    for (uint32_t i = 0U; i < n; i++) {
        uint16_t v = rd_le16(entry->aux + i * 2U);
        if (i > 0U && v == 0U) {
            break; /* zero padding after highest level */
        }
        if (req_vlvl > 16U && v == 16U) {
            continue; /* skip RETENTION for operational corner requests */
        }
        if (v >= req_vlvl) {
            *out_hlvl = i;
            return MB_OK;
        }
    }
    return MB_ERANGE;
}

mb_errno_t mb_qcom_cmd_db_build_sc8280xp(uint8_t *MB_NONNULL buf, size_t cap,
                                         size_t *MB_NONNULL out_len) {
    if (cap < 2048U) {
        return MB_ENOSPC;
    }
    memset(buf, 0, 2048U);
    wr_le32(buf + 0x00U, 1U);
    wr_le32(buf + 0x04U, MB_QCOM_CMD_DB_MAGIC);

    /* Slave 0: ARC (id=3, 5 entries), Slave 1: VRM (id=4, 2 entries), Slave 2: BCM (id=5, 3 entries). */
    const uint16_t arc_hdr_off = 0U;
    const uint16_t arc_dat_off = 256U;
    const uint16_t vrm_hdr_off = 512U;
    const uint16_t vrm_dat_off = 640U;
    const uint16_t bcm_hdr_off = 768U;
    const uint16_t bcm_dat_off = 960U;

    wr_le16(buf + 0x08U + 0U, 3U);
    wr_le16(buf + 0x08U + 2U, arc_hdr_off);
    wr_le16(buf + 0x08U + 4U, arc_dat_off);
    wr_le16(buf + 0x08U + 6U, 5U);
    wr_le16(buf + 0x08U + 8U, 0x0100U);

    wr_le16(buf + 0x18U + 0U, 4U);
    wr_le16(buf + 0x18U + 2U, vrm_hdr_off);
    wr_le16(buf + 0x18U + 4U, vrm_dat_off);
    wr_le16(buf + 0x18U + 6U, 2U);
    wr_le16(buf + 0x18U + 8U, 0x0100U);

    wr_le16(buf + 0x28U + 0U, 5U);
    wr_le16(buf + 0x28U + 2U, bcm_hdr_off);
    wr_le16(buf + 0x28U + 4U, bcm_dat_off);
    wr_le16(buf + 0x28U + 6U, 3U);
    wr_le16(buf + 0x28U + 8U, 0x0100U);

    static const struct {
        const char *name;
        uint32_t addr;
        uint16_t levels[10];
        uint8_t nlevels;
    } k_arcs[5] = {
        { "cx.lvl", 0x30000U, { 0, 16, 64, 128, 192, 256, 384, 416, 480 }, 9U },
        { "mx.lvl", 0x30010U, { 0, 16, 128, 192, 224, 256, 320, 384, 416, 480 }, 10U },
        { "ebi.lvl", 0x30020U, { 0, 16, 128, 384 }, 4U },
        { "gfx.lvl", 0x30050U, { 0, 64, 128, 192, 224, 256, 320, 384, 416 }, 9U },
        { "mmcx.lvl", 0x30080U, { 0, 16, 64, 128, 256, 384 }, 6U },
    };

    for (size_t i = 0U; i < 5U; i++) {
        uint8_t *eh = buf + CMD_DB_DATA_BASE + arc_hdr_off + i * 24U;
        size_t nl = strlen(k_arcs[i].name);
        memcpy(eh, k_arcs[i].name, nl);
        wr_le32(eh + 0x10U, k_arcs[i].addr);
        wr_le16(eh + 0x14U, 32U);
        wr_le16(eh + 0x16U, (uint16_t)(i * 32U));
        uint8_t *ad = buf + CMD_DB_DATA_BASE + arc_dat_off + i * 32U;
        for (uint8_t l = 0U; l < k_arcs[i].nlevels; l++) {
            wr_le16(ad + (size_t)l * 2U, k_arcs[i].levels[l]);
        }
    }

    static const struct {
        const char *name;
        uint32_t addr;
    } k_vrms[2] = {
        { "ldoa1", 0x40010U },
        { "smps1", 0x40020U },
    };
    for (size_t i = 0U; i < 2U; i++) {
        uint8_t *eh = buf + CMD_DB_DATA_BASE + vrm_hdr_off + i * 24U;
        memcpy(eh, k_vrms[i].name, strlen(k_vrms[i].name));
        wr_le32(eh + 0x10U, k_vrms[i].addr);
    }

    static const struct {
        const char *name;
        uint32_t addr;
        uint32_t unit;
        uint16_t width;
        uint8_t vcd;
    } k_bcms[3] = {
        { "MC0", 0x50000U, 1000000U, 16U, 0U },
        { "SH0", 0x50004U, 9000000U, 128U, 1U },
        { "MM0", 0x50034U, 1000000U, 32U, 2U },
    };
    for (size_t i = 0U; i < 3U; i++) {
        uint8_t *eh = buf + CMD_DB_DATA_BASE + bcm_hdr_off + i * 24U;
        memcpy(eh, k_bcms[i].name, strlen(k_bcms[i].name));
        wr_le32(eh + 0x10U, k_bcms[i].addr);
        wr_le16(eh + 0x14U, 8U);
        wr_le16(eh + 0x16U, (uint16_t)(i * 8U));
        uint8_t *ad = buf + CMD_DB_DATA_BASE + bcm_dat_off + i * 8U;
        wr_le32(ad + 0U, k_bcms[i].unit);
        wr_le16(ad + 4U, k_bcms[i].width);
        ad[6] = k_bcms[i].vcd;
    }

    *out_len = 2048U;
    return MB_OK;
}

/* ==================== RPMh Apps RSC DRV 2 ==================== */

bool mb_qcom_rpmh_addr_conflicts(uint32_t addr_a, uint32_t addr_b) {
    uint32_t a = addr_a & 0xfffffU;
    uint32_t b = addr_b & 0xfffffU;
    if (a == b) {
        return true;
    }
    /* VRM slave (4) exposes 4 contiguous 4-byte registers per regulator (+0,+4,+8,+c). */
    if (((a >> 16) == 4U) && ((b >> 16) == 4U) && ((a & 0xffff0U) == (b & 0xffff0U))) {
        return true;
    }
    return false;
}

uint32_t mb_qcom_rpmh_msgid(bool is_write, bool resp_req) {
    uint32_t id = 8U; /* CMD_MSGID_LEN */
    if (is_write) {
        id |= (1U << 16);
    }
    if (resp_req) {
        id |= (1U << 8);
    }
    return id;
}

void mb_qcom_rpmh_init(mb_qcom_rpmh_ctrl_t *MB_NONNULL ctrl) {
    memset(ctrl, 0, sizeof(*ctrl));
}

mb_errno_t mb_qcom_rpmh_begin(mb_qcom_rpmh_ctrl_t *MB_NONNULL ctrl,
                              const mb_qcom_rpmh_cmd_t *MB_NONNULL cmds, uint8_t count,
                              uint8_t *MB_NONNULL out_tcs) {
    if (count == 0U || count > MB_QCOM_RPMH_MAX_CMDS) {
        return MB_EINVAL;
    }
    /* Check resource address conflicts against all currently in-flight active TCSes. */
    for (uint8_t m = 0U; m < MB_QCOM_RPMH_ACTIVE_TCS; m++) {
        if (ctrl->tcs[m].state != MB_QCOM_TCS_INFLIGHT && ctrl->tcs[m].state != MB_QCOM_TCS_ARMED) {
            continue;
        }
        for (uint8_t i = 0U; i < ctrl->tcs[m].cmd_count; i++) {
            for (uint8_t j = 0U; j < count; j++) {
                if (mb_qcom_rpmh_addr_conflicts(ctrl->tcs[m].addrs[i], cmds[j].addr)) {
                    ctrl->conflicts_blocked++;
                    return MB_EBUSY;
                }
            }
        }
    }
    for (uint8_t m = 0U; m < MB_QCOM_RPMH_ACTIVE_TCS; m++) {
        if (ctrl->tcs[m].state == MB_QCOM_TCS_IDLE) {
            ctrl->tcs[m].state = MB_QCOM_TCS_INFLIGHT;
            ctrl->tcs[m].cmd_count = count;
            for (uint8_t j = 0U; j < count; j++) {
                ctrl->tcs[m].addrs[j] = cmds[j].addr & 0xfffffU;
                ctrl->tcs[m].datas[j] = cmds[j].data;
            }
            ctrl->tx_total++;
            *out_tcs = m;
            return MB_OK;
        }
    }
    return MB_EBUSY;
}

mb_errno_t mb_qcom_rpmh_complete(mb_qcom_rpmh_ctrl_t *MB_NONNULL ctrl, uint8_t tcs_id,
                                 bool timed_out) {
    if (tcs_id >= MB_QCOM_RPMH_ACTIVE_TCS) {
        return MB_EINVAL;
    }
    if (ctrl->tcs[tcs_id].state == MB_QCOM_TCS_IDLE) {
        return MB_ENOENT;
    }
    if (timed_out) {
        ctrl->timeouts++;
    }
    ctrl->tcs[tcs_id].state = MB_QCOM_TCS_IDLE;
    ctrl->tcs[tcs_id].cmd_count = 0U;
    return timed_out ? MB_ETIMEDOUT : MB_OK;
}

/* ==================== SCM SMC64 & PAS ==================== */

uint32_t mb_qcom_scm_fnid(bool atomic, uint8_t svc, uint8_t cmd) {
    return ((atomic ? 1U : 0U) << 31) | (1U << 30) | (2U << 24) | ((uint32_t)svc << 8) |
           (uint32_t)cmd;
}

uint32_t mb_qcom_scm_arginfo(uint8_t nargs, const uint8_t *MB_NULLABLE types) {
    uint8_t n = (nargs > 10U) ? 10U : nargs;
    uint32_t info = (uint32_t)n;
    if (types != nullptr) {
        for (uint8_t i = 0U; i < n; i++) {
            info |= ((uint32_t)(types[i] & 3U)) << (4U + 2U * i);
        }
    }
    return info;
}

mb_errno_t mb_qcom_scm_status_to_errno(int32_t scm_status) {
    switch (scm_status) {
    case 0:
        return MB_OK;
    case 1:
        return MB_EAGAIN;
    case -2:
        return MB_EINVAL;
    case -3:
        return MB_EFAULT;
    case -4:
        return MB_ENOTSUP;
    case -5:
        return MB_ENOMEM;
    case -12:
        return MB_EBUSY;
    default:
        return MB_EIO;
    }
}

mb_errno_t mb_qcom_pas_transition(enum mb_qcom_pas_state *MB_NONNULL st, uint8_t pil_cmd) {
    if (pil_cmd == MB_QCOM_SCM_PIL_SHUTDOWN) {
        *st = MB_QCOM_PAS_OFF;
        return MB_OK;
    }
    switch (*st) {
    case MB_QCOM_PAS_OFF:
        if (pil_cmd == MB_QCOM_SCM_PIL_INIT_IMAGE) {
            *st = MB_QCOM_PAS_INIT_IMAGE;
            return MB_OK;
        }
        return MB_EINVAL;
    case MB_QCOM_PAS_INIT_IMAGE:
        if (pil_cmd == MB_QCOM_SCM_PIL_MEM_SETUP) {
            *st = MB_QCOM_PAS_MEM_READY;
            return MB_OK;
        }
        return MB_EINVAL;
    case MB_QCOM_PAS_MEM_READY:
        if (pil_cmd == MB_QCOM_SCM_PIL_AUTH_RESET) {
            *st = MB_QCOM_PAS_RUNNING;
            return MB_OK;
        }
        return MB_EINVAL;
    case MB_QCOM_PAS_RUNNING:
    case MB_QCOM_PAS_FAILED:
        return MB_EBUSY;
    }
    return MB_EINVAL;
}

/* ==================== SMEM v12 ==================== */

mb_errno_t mb_qcom_smem_init_synthetic(uint8_t *MB_NONNULL buf, size_t len) {
    if (len < 0x10000U || (len & 0xfffU) != 0U) {
        return MB_EINVAL;
    }
    memset(buf, 0, len);
    /* Global header: version[7] = 12 << 16, version[0] = 12 << 16, initialized = 1 */
    wr_le32(buf + 0x40U + 0U * 4U, MB_QCOM_SMEM_VERSION_12 << 16);
    wr_le32(buf + 0x40U + 7U * 4U, MB_QCOM_SMEM_VERSION_12 << 16);
    wr_le32(buf + 0xc0U, 1U);

    /* Partition 0 (global 0xfffe/0xfffe): offset 0x3000, size 0x4000.
     * Partition 1 (APPS 0 <-> ADSP 2):  offset 0x7000, size 0x8000. */
    size_t toc_off = len - 0x1000U;
    memcpy(buf + toc_off + 0x00U, "$TOC", 4U);
    wr_le32(buf + toc_off + 0x04U, 1U);
    wr_le32(buf + toc_off + 0x08U, 2U);

    /* Entry 0: global */
    uint8_t *e0 = buf + toc_off + 0x20U;
    wr_le32(e0 + 0x00U, 0x3000U);
    wr_le32(e0 + 0x04U, 0x4000U);
    wr_le16(e0 + 0x0cU, MB_QCOM_SMEM_HOST_GLOBAL);
    wr_le16(e0 + 0x0eU, MB_QCOM_SMEM_HOST_GLOBAL);
    wr_le32(e0 + 0x10U, 64U);

    /* Entry 1: APPS <-> ADSP */
    uint8_t *e1 = buf + toc_off + 0x20U + 48U;
    wr_le32(e1 + 0x00U, 0x7000U);
    wr_le32(e1 + 0x04U, 0x8000U);
    wr_le16(e1 + 0x0cU, MB_QCOM_SMEM_HOST_APPS);
    wr_le16(e1 + 0x0eU, MB_QCOM_SMEM_HOST_ADSP);
    wr_le32(e1 + 0x10U, 64U);

    /* SIII info block immediately following entries */
    uint8_t *si = buf + toc_off + 0x20U + 96U;
    memcpy(si + 0x00U, "SIII", 4U);
    wr_le32(si + 0x04U, (uint32_t)len);
    wr_le32(si + 0x08U, 0x80900000U);
    wr_le16(si + 0x0eU, 1024U);

    /* Initialize $PRT headers */
    uint8_t *p0 = buf + 0x3000U;
    memcpy(p0 + 0x00U, "$PRT", 4U);
    wr_le16(p0 + 0x04U, MB_QCOM_SMEM_HOST_GLOBAL);
    wr_le16(p0 + 0x06U, MB_QCOM_SMEM_HOST_GLOBAL);
    wr_le32(p0 + 0x08U, 0x4000U);
    wr_le32(p0 + 0x0cU, 0x20U);
    wr_le32(p0 + 0x10U, 0x4000U);

    uint8_t *p1 = buf + 0x7000U;
    memcpy(p1 + 0x00U, "$PRT", 4U);
    wr_le16(p1 + 0x04U, MB_QCOM_SMEM_HOST_APPS);
    wr_le16(p1 + 0x06U, MB_QCOM_SMEM_HOST_ADSP);
    wr_le32(p1 + 0x08U, 0x8000U);
    wr_le32(p1 + 0x0cU, 0x20U);
    wr_le32(p1 + 0x10U, 0x8000U);

    /* Populate item 137 (socinfo) in global partition: SC8280XP (id=449). */
    uint32_t off = 0U;
    mb_errno_t err =
        mb_qcom_smem_alloc_uncached(buf, len, MB_QCOM_SMEM_HOST_GLOBAL, MB_QCOM_SMEM_ITEM_SOCINFO,
                                    96U, &off);
    if (mb_is_err(err)) {
        return err;
    }
    uint8_t *soc = buf + off;
    wr_le32(soc + 0x00U, 0x00000010U); /* fmt v0.16 */
    wr_le32(soc + 0x04U, MB_QCOM_SOC_SC8280XP);
    wr_le32(soc + 0x08U, (1U << 16) | 0U);
    memcpy(soc + 0x0cU, "SC8280XP-DRAGON-Q8B", 20U);
    return MB_OK;
}

mb_errno_t mb_qcom_smem_validate(mb_span_t smem, mb_qcom_smem_info_t *MB_NONNULL out) {
    if (smem.ptr == nullptr || smem.len < 0x4000U) {
        return MB_EINVAL;
    }
    const uint8_t *b = (const uint8_t *)smem.ptr;
    uint32_t ver = rd_le32(b + 0x40U + 7U * 4U) >> 16;
    uint32_t inited = rd_le32(b + 0xc0U);
    if (ver != MB_QCOM_SMEM_VERSION_12 || inited != 1U) {
        return MB_EINVAL;
    }
    size_t toc_off = smem.len - 0x1000U;
    const uint8_t *toc = b + toc_off;
    if (memcmp(toc, "$TOC", 4U) != 0 || rd_le32(toc + 4U) != 1U) {
        return MB_EINVAL;
    }
    uint32_t nent = rd_le32(toc + 8U);
    if (nent == 0U || nent > 64U || (0x20U + (size_t)nent * 48U + 16U) > 0x1000U) {
        return MB_EINVAL;
    }
    const uint8_t *si = toc + 0x20U + (size_t)nent * 48U;
    memset(out, 0, sizeof(*out));
    out->version = ver;
    out->num_partitions = nent;
    out->smem_size = (uint32_t)smem.len;
    if (memcmp(si, "SIII", 4U) == 0) {
        out->smem_size = rd_le32(si + 4U);
        out->base_addr = rd_le32(si + 8U);
        out->max_items = rd_le16(si + 14U);
    }
    return MB_OK;
}

static bool smem_find_partition(const uint8_t *MB_NONNULL b, size_t smem_len, uint16_t host_a,
                                uint16_t host_b, uint32_t *MB_NONNULL out_off,
                                uint32_t *MB_NONNULL out_sz, uint32_t *MB_NONNULL out_cl) {
    size_t toc_off = smem_len - 0x1000U;
    const uint8_t *toc = b + toc_off;
    uint32_t nent = rd_le32(toc + 8U);
    if (nent > 64U || (0x20U + (size_t)nent * 48U) > 0x1000U) {
        return false;
    }
    for (uint32_t i = 0U; i < nent; i++) {
        const uint8_t *e = toc + 0x20U + (size_t)i * 48U;
        uint32_t off = rd_le32(e + 0U);
        uint32_t sz = rd_le32(e + 4U);
        uint16_t h0 = rd_le16(e + 12U);
        uint16_t h1 = rd_le16(e + 14U);
        uint32_t cl = rd_le32(e + 16U);
        bool match = (h0 == host_a && h1 == host_b) || (h0 == host_b && h1 == host_a);
        if (match && sz >= 0x20U && off < smem_len && sz <= smem_len - off) {
            *out_off = off;
            *out_sz = sz;
            *out_cl = (cl >= 16U && cl <= 256U) ? cl : 64U;
            return true;
        }
    }
    return false;
}

static mb_errno_t smem_scan_partition(const uint8_t *MB_NONNULL p, uint32_t psz, uint32_t cacheline,
                                      uint16_t item_id, mb_span_t *MB_NONNULL out) {
    if (psz < 0x20U || memcmp(p, "$PRT", 4U) != 0) {
        return MB_EPROTO;
    }
    uint32_t h_sz = rd_le32(p + 8U);
    if (h_sz < 0x20U || h_sz > psz) {
        return MB_EPROTO;
    }
    uint32_t free_unc = rd_le32(p + 12U);
    uint32_t free_cac = rd_le32(p + 16U);
    if (free_unc < 0x20U || free_unc > h_sz || free_cac > h_sz || free_unc > free_cac) {
        return MB_EPROTO;
    }

    /* Walk uncached heap upward. */
    uint32_t pos = 0x20U;
    for (uint32_t steps = 0U; steps < 512U && pos + 16U <= free_unc; steps++) {
        uint16_t canary = rd_le16(p + pos + 0U);
        if (canary != MB_QCOM_SMEM_CANARY) {
            return MB_EPROTO;
        }
        uint16_t id = rd_le16(p + pos + 2U);
        uint32_t esz = rd_le32(p + pos + 4U);
        uint16_t pad_data = rd_le16(p + pos + 8U);
        uint16_t pad_hdr = rd_le16(p + pos + 10U);
        if (esz > free_unc - pos - 16U || pad_data > esz || pad_hdr > 256U) {
            return MB_EPROTO;
        }
        if (id == item_id) {
            out->ptr = p + pos + 16U;
            out->len = (size_t)(esz - pad_data);
            return MB_OK;
        }
        pos += 16U + esz;
    }

    /* Walk cached heap downward. */
    uint32_t hdr_step = align_up32(16U, cacheline);
    if (hdr_step <= h_sz) {
        uint32_t cpos = h_sz - hdr_step;
        for (uint32_t steps = 0U; steps < 512U && cpos >= free_cac && cpos + 16U <= h_sz;
             steps++) {
            uint16_t canary = rd_le16(p + cpos + 0U);
            if (canary != MB_QCOM_SMEM_CANARY) {
                return MB_EPROTO;
            }
            uint16_t id = rd_le16(p + cpos + 2U);
            uint32_t esz = rd_le32(p + cpos + 4U);
            uint16_t pad_data = rd_le16(p + cpos + 8U);
            if (esz > cpos || pad_data > esz) {
                return MB_EPROTO;
            }
            if (id == item_id) {
                out->ptr = p + cpos - esz;
                out->len = (size_t)(esz - pad_data);
                return MB_OK;
            }
            if (cpos < esz + hdr_step) {
                break;
            }
            cpos -= (esz + hdr_step);
        }
    }
    return MB_ENOENT;
}

mb_errno_t mb_qcom_smem_find_item(mb_span_t smem, uint16_t remote_host, uint16_t item_id,
                                  mb_span_t *MB_NONNULL out) {
    mb_qcom_smem_info_t info = {};
    mb_errno_t verr = mb_qcom_smem_validate(smem, &info);
    if (mb_is_err(verr)) {
        return verr;
    }
    const uint8_t *b = (const uint8_t *)smem.ptr;
    uint32_t poff = 0U, psz = 0U, cl = 64U;
    if (remote_host != MB_QCOM_SMEM_HOST_GLOBAL &&
        smem_find_partition(b, smem.len, MB_QCOM_SMEM_HOST_APPS, remote_host, &poff, &psz, &cl)) {
        mb_errno_t err = smem_scan_partition(b + poff, psz, cl, item_id, out);
        if (mb_is_ok(err) || err.code == MB_EPROTO.code) {
            return err;
        }
    }
    if (smem_find_partition(b, smem.len, MB_QCOM_SMEM_HOST_GLOBAL, MB_QCOM_SMEM_HOST_GLOBAL, &poff,
                            &psz, &cl)) {
        return smem_scan_partition(b + poff, psz, cl, item_id, out);
    }
    return MB_ENOENT;
}

mb_errno_t mb_qcom_smem_alloc_uncached(uint8_t *MB_NONNULL smem, size_t smem_len,
                                       uint16_t remote_host, uint16_t item_id, uint32_t req_size,
                                       uint32_t *MB_NONNULL out_offset) {
    mb_qcom_smem_info_t info = {};
    mb_errno_t verr = mb_qcom_smem_validate((mb_span_t){ smem, smem_len }, &info);
    if (mb_is_err(verr)) {
        return verr;
    }
    uint16_t h0 = (remote_host == MB_QCOM_SMEM_HOST_GLOBAL) ? MB_QCOM_SMEM_HOST_GLOBAL
                                                            : MB_QCOM_SMEM_HOST_APPS;
    uint32_t poff = 0U, psz = 0U, cl = 64U;
    if (!smem_find_partition(smem, smem_len, h0, remote_host, &poff, &psz, &cl)) {
        return MB_ENOENT;
    }
    uint8_t *p = smem + poff;
    if (memcmp(p, "$PRT", 4U) != 0) {
        return MB_EPROTO;
    }
    uint32_t free_unc = rd_le32(p + 12U);
    uint32_t free_cac = rd_le32(p + 16U);
    uint32_t alloc_sz = align_up32(req_size, 8U);
    if (free_unc < 0x20U || free_unc > free_cac || free_cac > psz ||
        (16U + alloc_sz) > (free_cac - free_unc)) {
        return MB_ENOSPC;
    }
    wr_le16(p + free_unc + 0U, MB_QCOM_SMEM_CANARY);
    wr_le16(p + free_unc + 2U, item_id);
    wr_le32(p + free_unc + 4U, alloc_sz);
    wr_le16(p + free_unc + 8U, (uint16_t)(alloc_sz - req_size));
    wr_le16(p + free_unc + 10U, 0U);
    wr_le32(p + free_unc + 12U, 0U);
    wr_le32(p + 12U, free_unc + 16U + alloc_sz);
    *out_offset = poff + free_unc + 16U;
    return MB_OK;
}

mb_errno_t mb_qcom_smem_parse_socinfo(mb_span_t item, mb_qcom_socinfo_t *MB_NONNULL out) {
    if (item.ptr == nullptr || item.len < 0x2cU) {
        return MB_EINVAL;
    }
    const uint8_t *b = (const uint8_t *)item.ptr;
    memset(out, 0, sizeof(*out));
    out->fmt = rd_le32(b + 0x00U);
    out->id = rd_le32(b + 0x04U);
    uint32_t ver = rd_le32(b + 0x08U);
    out->ver_major = ver >> 16;
    out->ver_minor = ver & 0xffffU;
    memcpy(out->build_id, b + 0x0cU, 31U);
    out->build_id[31] = '\0';
    return MB_OK;
}

/* ==================== GLINK Native SMEM Transport ==================== */

void mb_qcom_glink_encode_cmd(const mb_qcom_glink_cmd_t *MB_NONNULL cmd,
                              uint8_t out[MB_NONNULL static 16]) {
    wr_le16(out + 0U, cmd->cmd);
    wr_le16(out + 2U, cmd->param1);
    wr_le32(out + 4U, cmd->param2);
    wr_le32(out + 8U, cmd->param3);
    wr_le32(out + 12U, cmd->param4);
}

void mb_qcom_glink_decode_cmd(const uint8_t in[MB_NONNULL static 16],
                              mb_qcom_glink_cmd_t *MB_NONNULL out) {
    out->cmd = rd_le16(in + 0U);
    out->param1 = rd_le16(in + 2U);
    out->param2 = rd_le32(in + 4U);
    out->param3 = rd_le32(in + 8U);
    out->param4 = rd_le32(in + 12U);
}

uint32_t mb_qcom_glink_ring_used(uint32_t head, uint32_t tail, uint32_t ring_sz) {
    if (ring_sz == 0U || head >= ring_sz || tail >= ring_sz) {
        return 0U;
    }
    return (head >= tail) ? (head - tail) : (ring_sz - tail + head);
}

uint32_t mb_qcom_glink_ring_free(uint32_t head, uint32_t tail, uint32_t ring_sz) {
    if (ring_sz <= 8U || head >= ring_sz || tail >= ring_sz) {
        return 0U;
    }
    uint32_t used = mb_qcom_glink_ring_used(head, tail, ring_sz);
    return (ring_sz - 8U > used) ? (ring_sz - 8U - used) : 0U;
}

mb_errno_t mb_qcom_glink_ring_push(uint8_t *MB_NONNULL ring, uint32_t ring_sz,
                                   uint32_t *MB_NONNULL head, uint32_t tail,
                                   const void *MB_NONNULL data, uint32_t len) {
    if (ring_sz < 64U || (ring_sz & (ring_sz - 1U)) != 0U || *head >= ring_sz || tail >= ring_sz) {
        return MB_EINVAL;
    }
    uint32_t padded = align_up32(len, 8U);
    if (padded > mb_qcom_glink_ring_free(*head, tail, ring_sz)) {
        return MB_EAGAIN;
    }
    const uint8_t *src = (const uint8_t *)data;
    uint32_t h = *head;
    uint32_t first = ring_sz - h;
    if (first > len) {
        first = len;
    }
    memcpy(ring + h, src, first);
    if (len > first) {
        memcpy(ring, src + first, len - first);
    }
    /* Zero alignment pad bytes to avoid leaking stale ring bytes. */
    for (uint32_t i = len; i < padded; i++) {
        ring[(h + i) & (ring_sz - 1U)] = 0U;
    }
    *head = (h + padded) & (ring_sz - 1U);
    return MB_OK;
}

mb_errno_t mb_qcom_glink_ring_pop(const uint8_t *MB_NONNULL ring, uint32_t ring_sz, uint32_t head,
                                  uint32_t *MB_NONNULL tail, void *MB_NONNULL out, uint32_t len) {
    if (ring_sz < 64U || (ring_sz & (ring_sz - 1U)) != 0U || head >= ring_sz || *tail >= ring_sz) {
        return MB_EINVAL;
    }
    uint32_t padded = align_up32(len, 8U);
    if (padded > mb_qcom_glink_ring_used(head, *tail, ring_sz)) {
        return MB_EAGAIN;
    }
    uint8_t *dst = (uint8_t *)out;
    uint32_t t = *tail;
    uint32_t first = ring_sz - t;
    if (first > len) {
        first = len;
    }
    memcpy(dst, ring + t, first);
    if (len > first) {
        memcpy(dst + first, ring, len - first);
    }
    *tail = (t + padded) & (ring_sz - 1U);
    return MB_OK;
}

/* ==================== EPSS CPU DVFS & TSENS v2 ==================== */

void mb_qcom_epss_parse_lut(const uint32_t *MB_NONNULL freq_words,
                            const uint32_t *MB_NONNULL volt_words, size_t max_entries,
                            mb_qcom_epss_lut_t *MB_NONNULL out) {
    memset(out, 0, sizeof(*out));
    size_t lim = (max_entries < MB_QCOM_EPSS_MAX_OPPS) ? max_entries : MB_QCOM_EPSS_MAX_OPPS;
    for (size_t i = 0U; i < lim; i++) {
        uint32_t fw = freq_words[i];
        uint32_t vw = volt_words[i];
        if (i > 0U && fw == freq_words[i - 1U]) {
            break; /* firmware repeats final max-freq row up to entry 39 */
        }
        bool src_pll = ((fw >> 30) & 1U) != 0U;
        uint8_t l_val = (uint8_t)(fw & 0xffU);
        uint32_t khz = src_pll ? ((uint32_t)l_val * 19200U) : 300000U;
        uint16_t mv = (uint16_t)(vw & 0xfffU);
        out->opps[out->count++] = (mb_qcom_epss_opp_t){
            .freq_khz = khz,
            .volt_mv = mv,
            .l_val = l_val,
            .src_pll = src_pll,
        };
    }
}

void mb_qcom_epss_build_sc8280xp(bool gold_cluster, uint32_t freq_words[MB_NONNULL static 40],
                                 uint32_t volt_words[MB_NONNULL static 40]) {
    /* Empirical 21-step SC8280XP Silver (epss0) and Gold (epss1) LUT tables. */
    static const uint8_t k_silver_l[21] = { 15, 21, 26, 31, 36, 42, 47, 53, 58, 63, 69,
                                            75, 81, 87, 93, 98, 104, 110, 116, 122, 127 };
    static const uint16_t k_silver_mv[21] = { 572, 572, 572, 572, 572, 592, 612, 636, 644, 664, 688,
                                              708, 800, 800, 800, 804, 836, 864, 896, 924, 952 };
    static const uint8_t k_gold_l[21] = { 43, 49, 55, 61, 67, 73, 79, 85, 91, 97, 103,
                                          108, 113, 119, 125, 130, 135, 140, 146, 151, 156 };
    static const uint16_t k_gold_mv[21] = { 568, 588, 608, 624, 644, 660, 684, 704, 716, 740, 760,
                                            772, 788, 832, 876, 908, 940, 976, 1016, 1052, 1084 };

    for (size_t i = 0U; i < 40U; i++) {
        size_t idx = (i < 21U) ? i : 20U;
        uint32_t src = (!gold_cluster && idx == 0U) ? 0U : (1U << 30);
        uint8_t lv = gold_cluster ? k_gold_l[idx] : k_silver_l[idx];
        uint16_t mv = gold_cluster ? k_gold_mv[idx] : k_silver_mv[idx];
        freq_words[i] = src | (4U << 16) | (uint32_t)lv;
        volt_words[i] = ((uint32_t)idx << 16) | (uint32_t)mv;
    }
}

mb_errno_t mb_qcom_tsens_decode(uint32_t status_reg, int32_t *MB_NONNULL out_mc) {
    if ((status_reg & (1U << 21)) == 0U) {
        return MB_EAGAIN; /* VALID bit clear: measurement in progress */
    }
    uint32_t raw = status_reg & 0xfffU;
    int32_t deci_c = ((raw & 0x800U) != 0U) ? ((int32_t)raw - 4096) : (int32_t)raw;
    int32_t mc = deci_c * 100;
    if (mc < -40000 || mc > 150000) {
        return MB_ERANGE;
    }
    *out_mc = mc;
    return MB_OK;
}
