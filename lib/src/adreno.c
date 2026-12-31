/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026, James R Kane */
/*
 * Layer 2 Pure C23 Qualcomm Adreno 690 (SC8280XP) GPU & MDSS v8.1 Display
 * Engine implementation (docs/lld/adreno.md, Track G6).
 * Zero raw-boundary lines, zero heap, zero floating-point.
 */

#include <lib/adreno.h>
#include <mb/mem.h>

/* ---------------- Static Tables (SC8280XP Clean-Room Specs) ---------------- */

static const uint32_t k_gx_opp_freqs_hz[9] = {
    0U,         270000000U, 410000000U, 500000000U, 547000000U,
    606000000U, 640000000U, 655000000U, 690000000U,
};

static const uint32_t k_gx_opp_levels[9] = {
    0U, 64U, 128U, 192U, 224U, 256U, 320U, 384U, 416U,
};

static const uint32_t k_cx_opp_freqs_hz[3] = {
    0U, 200000000U, 500000000U,
};

/* Adreno 690 HWCG (50 entries) & CP_PROTECT (35 entries) counts pinned by spec 03 §6. */
static const uint32_t k_a690_hwcg_regs[50] = {
    0x00b0U, 0x00b4U, 0x00b8U, 0x00bcU, 0x00b0U, 0x00b4U, 0x00b8U, 0x00bcU, 0x00c0U, 0x00c4U,
    0x00c8U, 0x00ccU, 0x00d0U, 0x00d4U, 0x00d8U, 0x00dcU, 0x00f0U, 0x00f4U, 0x00f8U, 0x0100U,
    0x00c0U, 0x00c1U, 0x00c2U, 0x00c3U, 0x00c4U, 0x00c5U, 0x00c6U, 0x00c7U, 0x00c8U, 0x00c9U,
    0x00caU, 0x00cbU, 0x00ccU, 0x00cdU, 0x00ceU, 0x00cfU, 0x00d0U, 0x00d1U, 0x00d2U, 0x00d3U,
    0x00d4U, 0x00d5U, 0x00d6U, 0x00d7U, 0x00d8U, 0x00d9U, 0x0118U, 0x0119U, 0x011aU, 0x00aeU,
};

static const uint32_t k_a690_protect_vals[35] = {
    0x60000001U, 0x000c0050U, 0x885c04fcU, 0x00640806U, 0x80bc0820U, 0x84000882U, 0x003c0980U,
    0x00200b31U, 0x81fc0b00U, 0x80240c01U, 0x00080ce0U, 0x801c0df8U, 0x807c0e01U, 0xbfff3c00U,
    0x81cc8600U, 0x80a08e00U, 0x80088e08U, 0x80708e10U, 0x80048e50U, 0x81cc9624U, 0x80009e70U,
    0x80209e78U, 0x86f89f00U, 0x8004a630U, 0x8000ae50U, 0x8168ae80U, 0x80c0af00U, 0x8000b604U,
    0x800cb608U, 0x80fcb620U, 0xbfffbe20U, 0xbffff000U, 0x0030fc00U, 0x80010000U, 0x80011c00U,
};

static uint32_t rd_le32(const uint8_t *MB_NONNULL p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) |
           ((uint32_t)p[3] << 24);
}

/* ---------------- Platform / ACPI / GPUCC / SMMUv2 ---------------- */

void mb_adreno_resolve_acpi_layout(mb_adreno_acpi_layout_t *MB_NONNULL out) {
    /*
     * ACPI \_SB.GPU0 Resource 3 (0x03d60000, 256 KiB) overlaps Resource 6 GPUCC
     * (0x03d90000, 36 KiB). Split into non-overlapping ranges:
     *   GMU  : 0x03d6a000 .. 0x03d8c000 (136 KiB)
     *   RSCC : 0x03d8c000 .. 0x03d90000 (16 KiB)
     *   GPUCC: 0x03d90000 .. 0x03d99000 (36 KiB)
     */
    out->gfx3d_base = MB_ADRENO_PHYS_GFX3D;
    out->gfx3d_size = MB_ADRENO_SIZE_GFX3D;
    out->gmu_base = MB_ADRENO_PHYS_GMU;
    out->gmu_size = MB_ADRENO_PHYS_RSCC_ALIAS - MB_ADRENO_PHYS_GMU;
    out->rscc_base = MB_ADRENO_PHYS_RSCC_ALIAS;
    out->rscc_size = MB_ADRENO_PHYS_GPUCC - MB_ADRENO_PHYS_RSCC_ALIAS;
    out->gpucc_base = MB_ADRENO_PHYS_GPUCC;
    out->gpucc_size = MB_ADRENO_SIZE_GPUCC;
    out->smmu_base = MB_ADRENO_PHYS_SMMU;
    out->gsiv_rbbm = MB_ADRENO_GSIV_RBBM;
    out->gsiv_gmu_hfi = MB_ADRENO_GSIV_GMU_HFI;
    out->gsiv_gmu_ao = MB_ADRENO_GSIV_GMU_AO;
}

uint32_t mb_adreno_gmu_byte_offset(uint32_t dword_offset_from_gfx3d) {
    uint32_t byte_off = dword_offset_from_gfx3d * 4U;
    if (byte_off < 0x6a000U) {
        return UINT32_MAX;
    }
    return byte_off - 0x6a000U;
}

uint64_t mb_adreno_lucid_pll_hz(uint16_t l_val, uint16_t alpha_val, bool even_div2) {
    /* f_vco = 19.2 MHz * (L + alpha / 65536). Pure 64-bit integer arithmetic. */
    uint64_t base = (uint64_t)MB_ADRENO_XO_FREQ_HZ * (uint64_t)l_val;
    uint64_t frac = ((uint64_t)MB_ADRENO_XO_FREQ_HZ * (uint64_t)alpha_val + 32768ULL) >> 16;
    uint64_t vco = base + frac;
    return even_div2 ? (vco / 2ULL) : vco;
}

uint32_t mb_adreno_arc_vote(uint16_t target_lvl, const uint16_t *MB_NONNULL pri, size_t pri_n,
                            const uint16_t *MB_NONNULL sec, size_t sec_n) {
    if (pri_n == 0U || sec_n == 0U) {
        return 0U;
    }
    size_t pidx = pri_n - 1U;
    for (size_t i = 0U; i < pri_n; i++) {
        if (pri[i] >= target_lvl) {
            pidx = i;
            break;
        }
    }
    uint16_t plvl = pri[pidx];
    size_t sidx = sec_n - 1U;
    for (size_t i = 0U; i < sec_n; i++) {
        if (sec[i] >= plvl) {
            sidx = i;
            break;
        }
    }
    return ((uint32_t)plvl << 16) | (((uint32_t)sidx & 0xffU) << 8) | ((uint32_t)pidx & 0xffU);
}

uint32_t mb_adreno_gx_opp_freq_hz(uint32_t perf_idx) {
    if (perf_idx >= 9U) {
        return k_gx_opp_freqs_hz[8];
    }
    return k_gx_opp_freqs_hz[perf_idx];
}

uint32_t mb_adreno_gx_opp_level(uint32_t perf_idx) {
    if (perf_idx >= 9U) {
        return k_gx_opp_levels[8];
    }
    return k_gx_opp_levels[perf_idx];
}

uint32_t mb_adreno_cx_opp_freq_hz(uint32_t perf_idx) {
    if (perf_idx >= 3U) {
        return k_cx_opp_freqs_hz[2];
    }
    return k_cx_opp_freqs_hz[perf_idx];
}

/* ---------------- GMU Firmware Block Parser & HFI v2 ---------------- */

mb_errno_t mb_adreno_parse_gmu_fw(const uint8_t *MB_NONNULL data, size_t len,
                                  mb_gmu_fw_summary_t *MB_NONNULL out) {
    memset(out, 0, sizeof(*out));
    if (len < 16U) {
        return MB_EINVAL;
    }
    size_t off = 0U;
    while (off < len) {
        if (len - off < 16U) {
            return MB_EINVAL;
        }
        uint32_t addr = rd_le32(data + off);
        uint32_t sz = rd_le32(data + off + 4U);
        off += 16U;
        if ((sz & 3U) != 0U || sz > len - off) {
            return MB_EINVAL;
        }
        out->total_blocks++;
        if (sz > 0U) {
            uint64_t end = (uint64_t)addr + (uint64_t)sz;
            if (addr < MB_GMU_ITCM_SIZE && end <= MB_GMU_ITCM_SIZE) {
                out->itcm_bytes += sz;
            } else if (addr >= MB_GMU_DTCM_BASE &&
                       end <= (uint64_t)MB_GMU_DTCM_BASE + (uint64_t)MB_GMU_DTCM_SIZE) {
                out->dtcm_bytes += sz;
                /* Extract GMU_CORE_FW_VERSION if block covers DTCM + 0x3fe0 (0x10007fe0). */
                uint64_t ver_addr = (uint64_t)MB_GMU_DTCM_BASE + 0x3fe0ULL;
                if ((uint64_t)addr <= ver_addr && end >= ver_addr + 4ULL) {
                    out->fw_version = rd_le32(data + off + (size_t)(ver_addr - (uint64_t)addr));
                }
            } else if (addr >= MB_GMU_IOVA_ICACHE &&
                       end <= (uint64_t)MB_GMU_IOVA_ICACHE + (uint64_t)MB_GMU_SIZE_ICACHE) {
                out->icache_bytes += sz;
            } else if (addr >= MB_GMU_IOVA_DUMMY &&
                       end <= (uint64_t)MB_GMU_IOVA_DUMMY + (uint64_t)MB_GMU_SIZE_DUMMY) {
                out->dummy_bytes += sz;
            } else if (addr >= MB_GMU_IOVA_DEBUG &&
                       end <= (uint64_t)MB_GMU_IOVA_DEBUG + (uint64_t)MB_GMU_SIZE_DEBUG) {
                out->debug_bytes += sz;
            } else {
                return MB_EINVAL;
            }
        }
        off += sz;
    }
    if (out->total_blocks == 0U || (out->itcm_bytes == 0U && out->dtcm_bytes == 0U)) {
        return MB_EINVAL;
    }
    return MB_OK;
}

uint32_t mb_adreno_hfi_header(uint8_t id, uint8_t dwords, uint8_t type, uint16_t seqnum) {
    return ((uint32_t)id) | ((uint32_t)dwords << 8) | (((uint32_t)type & 0xfU) << 16) |
           (((uint32_t)seqnum & 0xfffU) << 20);
}

mb_errno_t mb_adreno_hfi_ring_push(uint32_t *MB_NONNULL ring, uint32_t ring_dwords,
                                   uint32_t *MB_NONNULL write_idx, uint32_t read_idx,
                                   const uint32_t *MB_NONNULL msg, uint32_t dwords) {
    if (ring_dwords < 8U || (ring_dwords & 3U) != 0U || dwords == 0U || dwords > 255U) {
        return MB_EINVAL;
    }
    uint32_t w = *write_idx;
    if (w >= ring_dwords || read_idx >= ring_dwords) {
        return MB_EINVAL;
    }
    uint32_t padded = (dwords + 3U) & ~3U;
    uint32_t used = (w >= read_idx) ? (w - read_idx) : (ring_dwords - read_idx + w);
    if (padded + 1U > ring_dwords - used) {
        return MB_ENOSPC;
    }
    for (uint32_t i = 0U; i < dwords; i++) {
        ring[w] = msg[i];
        w = (w + 1U) % ring_dwords;
    }
    /* Mandatory HFI v2 4-dword alignment padding with 0xfafafafa. */
    while ((w & 3U) != 0U) {
        ring[w] = MB_HFI_PAD_MAGIC;
        w = (w + 1U) % ring_dwords;
    }
    *write_idx = w;
    return MB_OK;
}

mb_errno_t mb_adreno_hfi_ring_pop(const uint32_t *MB_NONNULL ring, uint32_t ring_dwords,
                                  uint32_t *MB_NONNULL read_idx, uint32_t write_idx,
                                  uint32_t *MB_NONNULL out_msg, uint32_t max_dwords,
                                  uint32_t *MB_NONNULL out_dwords) {
    if (ring_dwords < 8U || (ring_dwords & 3U) != 0U) {
        return MB_EINVAL;
    }
    uint32_t r = *read_idx;
    if (r >= ring_dwords || write_idx >= ring_dwords) {
        return MB_EINVAL;
    }
    if (r == write_idx) {
        return MB_EAGAIN;
    }
    uint32_t hdr = ring[r];
    uint32_t dwords = (hdr >> 8) & 0xffU;
    if (dwords == 0U || dwords > max_dwords) {
        return MB_EINVAL;
    }
    uint32_t avail = (write_idx >= r) ? (write_idx - r) : (ring_dwords - r + write_idx);
    uint32_t padded = (dwords + 3U) & ~3U;
    if (padded > avail) {
        return MB_EINVAL;
    }
    for (uint32_t i = 0U; i < dwords; i++) {
        out_msg[i] = ring[(r + i) % ring_dwords];
    }
    *read_idx = (r + padded) % ring_dwords;
    *out_dwords = dwords;
    return MB_OK;
}

/* ---------------- PM4 Odd-Parity Packets & Preemption ---------------- */

uint32_t mb_adreno_odd_parity(uint32_t word_without_parity) {
    uint32_t ones = (uint32_t)__builtin_popcount(word_without_parity);
    return ((ones & 1U) == 0U) ? 1U : 0U;
}

uint32_t mb_adreno_pkt4(uint32_t reg_dword, uint8_t count) {
    uint32_t w = (0x4U << 28) | ((reg_dword & 0x3ffffU) << 8) | ((uint32_t)count & 0x7fU);
    uint32_t par = mb_adreno_odd_parity(w);
    return w | (par << 7);
}

uint32_t mb_adreno_pkt7(uint8_t opcode, uint16_t count) {
    uint32_t w = (0x7U << 28) | (((uint32_t)opcode & 0x7fU) << 16) | ((uint32_t)count & 0x7fffU);
    uint32_t par = mb_adreno_odd_parity(w);
    return w | (par << 15);
}

bool mb_adreno_pkt_verify_parity(uint32_t hdr) {
    return (((uint32_t)__builtin_popcount(hdr)) & 1U) == 1U;
}

mb_errno_t mb_adreno_validate_pm4_ib(const uint32_t *MB_NONNULL words, size_t nwords) {
    size_t i = 0U;
    while (i < nwords) {
        uint32_t hdr = words[i];
        uint32_t type = hdr >> 28;
        if (!mb_adreno_pkt_verify_parity(hdr)) {
            return MB_EINVAL;
        }
        if (type == 4U) {
            uint32_t cnt = hdr & 0x7fU;
            if (1U + cnt > nwords - i) {
                return MB_EINVAL;
            }
            i += 1U + cnt;
        } else if (type == 7U) {
            uint32_t cnt = hdr & 0x7fffU;
            uint8_t op = (uint8_t)((hdr >> 16) & 0x7fU);
            if (1U + cnt > nwords - i) {
                return MB_EINVAL;
            }
            /* Reject privileged-only opcodes inside unprivileged user IB1 streams. */
            if (op == MB_PM4_CP_SET_PROTECTED_MODE || op == MB_PM4_CP_SET_SECURE_MODE ||
                op == MB_PM4_CP_SMMU_TABLE_UPDATE) {
                return MB_EPERM;
            }
            i += 1U + cnt;
        } else {
            return MB_EINVAL;
        }
    }
    return MB_OK;
}

void mb_adreno_init_preempt_records(uint32_t ring_id, uint64_t rb_iova, uint64_t shadow_iova,
                                    uint64_t memptrs_iova, uint64_t ttbr0,
                                    mb_adreno_preempt_rec_t *MB_NONNULL out_rec,
                                    mb_adreno_preempt_smmu_t *MB_NONNULL out_smmu) {
    memset(out_rec, 0, sizeof(*out_rec));
    out_rec->magic = MB_ADRENO_PREEMPT_MAGIC;
    out_rec->cntl = MB_ADRENO_CP_RB_CNTL_VAL;
    out_rec->rptr_addr = shadow_iova + (uint64_t)ring_id * 4ULL;
    out_rec->rbase = rb_iova;
    out_rec->bv_rptr_addr = memptrs_iova + 8ULL;

    memset(out_smmu, 0, sizeof(*out_smmu));
    out_smmu->magic = MB_ADRENO_SMMU_INFO_MAGIC;
    out_smmu->ttbr0 = ttbr0;
    out_smmu->asid = MB_ADRENO_SMMU_ASID_SENTINEL;
    out_smmu->context_bank = 0U;
}

uint32_t mb_adreno_hwcg_count(void) {
    return (uint32_t)(sizeof(k_a690_hwcg_regs) / sizeof(k_a690_hwcg_regs[0]));
}

uint32_t mb_adreno_protect_count(void) {
    return (uint32_t)(sizeof(k_a690_protect_vals) / sizeof(k_a690_protect_vals[0]));
}

/* ---------------- MDSS v8.1 / DPU1 / DP / DISP_CC / QMP V5 ---------------- */

uint32_t mb_mdss_ubwc_static_reg(uint8_t swizzle, bool bank_spread, uint8_t hbb,
                                 bool macrotile_8ch) {
    uint32_t hbb_enc = (hbb >= 13U) ? (uint32_t)(hbb - 13U) : 0U;
    return ((macrotile_8ch ? 1U : 0U) << 12) | ((hbb_enc & 0x7U) << 4) |
           ((bank_spread ? 1U : 0U) << 3) | ((uint32_t)swizzle & 0x7U);
}

uint32_t mb_mdss_ctl_fetch_pipe_bit(enum mb_mdss_pipe_id pipe) {
    switch (pipe) {
    case MB_MDSS_PIPE_VIG0:
        return 1U << 16;
    case MB_MDSS_PIPE_VIG1:
        return 1U << 17;
    case MB_MDSS_PIPE_VIG2:
        return 1U << 18;
    case MB_MDSS_PIPE_VIG3:
        return 1U << 19;
    case MB_MDSS_PIPE_DMA0:
        return 1U << 0;
    case MB_MDSS_PIPE_DMA1:
        return 1U << 1;
    case MB_MDSS_PIPE_DMA2:
        return 1U << 2;
    case MB_MDSS_PIPE_DMA3:
        return 1U << 3;
    }
    return 0U;
}

uint32_t mb_mdss_ctl_flush_pipe_bit(enum mb_mdss_pipe_id pipe) {
    switch (pipe) {
    case MB_MDSS_PIPE_VIG0:
        return 1U << 0;
    case MB_MDSS_PIPE_VIG1:
        return 1U << 1;
    case MB_MDSS_PIPE_VIG2:
        return 1U << 2;
    case MB_MDSS_PIPE_VIG3:
        return 1U << 18;
    case MB_MDSS_PIPE_DMA0:
        return 1U << 11;
    case MB_MDSS_PIPE_DMA1:
        return 1U << 12;
    case MB_MDSS_PIPE_DMA2:
        return 1U << 24;
    case MB_MDSS_PIPE_DMA3:
        return 1U << 25;
    }
    return 0U;
}

mb_errno_t mb_mdss_validate_sspp_addr(uint64_t addr, uint32_t stride) {
    /* Spec qcom-mdss-dpu README §6: SSPP_SRC0_ADDR is strictly 32-bit (< 4 GiB). */
    if (addr == 0ULL || addr >= (1ULL << MB_MDSS_SSPP_MAX_ADDR_BITS)) {
        return MB_EINVAL;
    }
    if (stride == 0U || (stride & 3U) != 0U || stride > 65532U) {
        return MB_EINVAL;
    }
    return MB_OK;
}

mb_errno_t mb_mdss_calc_intf_timing(const mb_mdss_mode_t *MB_NONNULL mode, bool widebus,
                                    mb_mdss_intf_timing_t *MB_NONNULL out) {
    memset(out, 0, sizeof(*out));
    if (mode->hdisplay == 0U || mode->vdisplay == 0U || mode->hsync_start < mode->hdisplay ||
        mode->hsync_end <= mode->hsync_start || mode->htotal <= mode->hsync_end ||
        mode->vsync_start < mode->vdisplay || mode->vsync_end <= mode->vsync_start ||
        mode->vtotal <= mode->vsync_end || mode->pclk_khz == 0U) {
        return MB_EINVAL;
    }
    if (widebus && ((mode->hdisplay & 1U) != 0U || (mode->htotal & 1U) != 0U)) {
        return MB_EINVAL;
    }

    uint32_t h_bp = mode->htotal - mode->hsync_end;
    uint32_t h_fp = mode->hsync_start - mode->hdisplay;
    uint32_t h_pw = mode->hsync_end - mode->hsync_start;
    uint32_t v_bp = mode->vtotal - mode->vsync_end;
    uint32_t v_fp = mode->vsync_start - mode->vdisplay;
    uint32_t v_pw = mode->vsync_end - mode->vsync_start;

    uint32_t shift = widebus ? 1U : 0U;
    uint32_t hsync_period = mode->htotal >> shift;
    uint32_t pulse_width = h_pw >> shift;
    uint32_t h_start = (h_bp + h_pw) >> shift;
    uint32_t h_active = mode->hdisplay >> shift;
    if (hsync_period == 0U || h_active == 0U) {
        return MB_EINVAL;
    }
    uint32_t h_end = h_start + h_active - 1U;

    out->hsync_ctl = (hsync_period << 16) | (pulse_width & 0xffffU);
    out->vsync_period_f0 = mode->vtotal * hsync_period;
    out->vsync_pulse_f0 = v_pw * hsync_period;
    out->display_v_start_f0 = ((v_bp + v_pw) * hsync_period) + h_start;
    uint32_t v_end_base = (v_bp + v_pw + mode->vdisplay) * hsync_period;
    uint32_t h_fp_adj = (h_fp >> shift) + 1U;
    out->display_v_end_f0 = (v_end_base > h_fp_adj) ? (v_end_base - h_fp_adj) : 0U;
    out->display_hctl = (h_end << 16) | (h_start & 0xffffU);
    out->config2 = widebus ? 0x00000011U : 0x00000010U;
    out->dual_lm = (mode->hdisplay > MB_MDSS_DPU_MAX_MIXER_W);

    uint32_t vblank = v_fp + v_bp + v_pw;
    uint32_t vfp_fetch = (vblank > 2U) ? (vblank - 2U) : 0U;
    if (vfp_fetch > 25U) {
        vfp_fetch = 25U;
    }
    if (vfp_fetch > 0U && vfp_fetch < v_bp + v_pw) {
        out->prog_fetch_start = ((v_bp + v_pw - vfp_fetch) * hsync_period) + 1U;
        out->config = 0x80000000U;
    } else {
        out->prog_fetch_start = 0U;
        out->config = 0U;
    }
    return MB_OK;
}

uint32_t mb_mdss_dp_rate_khz(enum mb_mdss_dp_rate rate) {
    switch (rate) {
    case MB_DP_RATE_RBR:
        return 162000U;
    case MB_DP_RATE_HBR:
        return 270000U;
    case MB_DP_RATE_HBR2:
        return 540000U;
    case MB_DP_RATE_HBR3:
        return 810000U;
    }
    return 0U;
}

static uint32_t dp_vco_div_khz(enum mb_mdss_dp_rate rate, uint8_t *MB_NULLABLE out_vco_div) {
    switch (rate) {
    case MB_DP_RATE_RBR:
        if (out_vco_div != nullptr) {
            *out_vco_div = 1U;
        }
        return 810000U;
    case MB_DP_RATE_HBR:
        if (out_vco_div != nullptr) {
            *out_vco_div = 2U;
        }
        return 1350000U;
    case MB_DP_RATE_HBR2:
        if (out_vco_div != nullptr) {
            *out_vco_div = 1U;
        }
        return 1350000U;
    case MB_DP_RATE_HBR3:
        if (out_vco_div != nullptr) {
            *out_vco_div = 0U;
        }
        return 1350000U;
    }
    return 0U;
}

static uint64_t u64_gcd(uint64_t a, uint64_t b) {
    while (b != 0ULL) {
        uint64_t t = a % b;
        a = b;
        b = t;
    }
    return (a == 0ULL) ? 1ULL : a;
}

mb_errno_t mb_dispcc_calc_pixel_mnd(uint32_t pclk_khz, enum mb_mdss_dp_rate rate, bool widebus,
                                    mb_dispcc_mnd_t *MB_NONNULL out) {
    memset(out, 0, sizeof(*out));
    uint32_t parent_khz = dp_vco_div_khz(rate, nullptr);
    uint32_t target_khz = widebus ? (pclk_khz / 2U) : pclk_khz;
    if (parent_khz == 0U || target_khz == 0U || target_khz >= parent_khz) {
        return MB_EINVAL;
    }
    uint64_t g = u64_gcd(target_khz, parent_khz);
    uint64_t num = target_khz / g;
    uint64_t den = parent_khz / g;

    /* Continued-fraction convergent search bounded to 1 <= M < N <= 32767. */
    uint64_t best_m = 1ULL;
    uint64_t best_n = 2ULL;
    if (den <= 32767ULL && num >= 1ULL && num < den) {
        best_m = num;
        best_n = den;
    } else {
        uint64_t p0 = 0ULL;
        uint64_t q0 = 1ULL;
        uint64_t p1 = 1ULL;
        uint64_t q1 = 0ULL;
        uint64_t a_rem = num;
        uint64_t b_rem = den;
        while (b_rem != 0ULL) {
            uint64_t q = a_rem / b_rem;
            uint64_t r = a_rem % b_rem;
            uint64_t p2 = q * p1 + p0;
            uint64_t q2 = q * q1 + q0;
            if (q2 > 32767ULL) {
                if (q1 > 0ULL && q1 <= 32767ULL) {
                    uint64_t k = (32767ULL - q0) / q1;
                    if (k > 0ULL) {
                        uint64_t ps = k * p1 + p0;
                        uint64_t qs = k * q1 + q0;
                        if (ps >= 1ULL && ps < qs && qs <= 32767ULL) {
                            best_m = ps;
                            best_n = qs;
                        }
                    }
                }
                break;
            }
            if (p2 >= 1ULL && p2 < q2) {
                best_m = p2;
                best_n = q2;
            }
            p0 = p1;
            q0 = q1;
            p1 = p2;
            q1 = q2;
            a_rem = b_rem;
            b_rem = r;
        }
    }

    out->m = (uint16_t)best_m;
    out->n = (uint16_t)best_n;
    out->reg_m = out->m;
    out->reg_n = (uint16_t)(~(uint32_t)(out->n - out->m) & 0xffffU);
    out->reg_d = (uint16_t)(~(uint32_t)out->n & 0xffffU);
    out->cfg_rcgr = 0x00002201U; /* MODE=2 dual-edge M/N, SRC_SEL=2 vco_div, SRC_DIV=1 */
    out->actual_khz = (uint32_t)(((uint64_t)parent_khz * best_m) / best_n);
    return MB_OK;
}

mb_errno_t mb_mdss_dp_pack_aux_hdr(uint8_t request, uint32_t addr20, uint8_t size,
                                   uint8_t out_hdr[MB_NONNULL 4],
                                   uint32_t *MB_NONNULL out_trans_ctrl) {
    if (size > 16U || addr20 > 0xfffffU) {
        return MB_EINVAL;
    }
    out_hdr[0] = (uint8_t)(((request & 0x0fU) << 4) | ((addr20 >> 16) & 0x0fU));
    out_hdr[1] = (uint8_t)((addr20 >> 8) & 0xffU);
    out_hdr[2] = (uint8_t)(addr20 & 0xffU);
    out_hdr[3] = (size > 0U) ? (uint8_t)(size - 1U) : 0U;

    uint32_t tc = 0x00000200U; /* GO bit 9 */
    bool is_i2c = ((request & 0x8U) == 0U);
    bool is_read = ((request & 0x1U) != 0U);
    if (is_i2c) {
        tc |= 0x00000100U; /* TRANS_TYPE = I2C */
        if ((request & 0x4U) != 0U) {
            tc |= 0x00000800U; /* MOT -> NO_SEND_STOP */
        }
        if (size == 0U) {
            tc |= 0x00000400U; /* NO_SEND_ADDR */
        }
    }
    uint32_t num_bytes = (size > 0U && !is_read) ? (3U + (uint32_t)size) : 3U;
    tc |= (num_bytes & 0xffU);
    *out_trans_ctrl = tc;
    return MB_OK;
}

mb_errno_t mb_mdss_dp_calc_tu(const mb_mdss_mode_t *MB_NONNULL mode, enum mb_mdss_dp_rate rate,
                              uint8_t lanes, bool widebus, mb_dp_tu_cfg_t *MB_NONNULL out) {
    (void)widebus;
    memset(out, 0, sizeof(*out));
    uint32_t link_khz = mb_mdss_dp_rate_khz(rate);
    if (link_khz == 0U || (lanes != 1U && lanes != 2U && lanes != 4U) || mode->hdisplay == 0U ||
        mode->pclk_khz == 0U || (mode->bpc != 6U && mode->bpc != 8U && mode->bpc != 10U)) {
        return MB_EINVAL;
    }

    uint64_t bpp = (uint64_t)mode->bpc * 3ULL;
    /* Q16.16 fixed-point link utilization ratio = (pclk * bpp * 65536) / (8 * lanes * link_khz). */
    constexpr uint64_t SCALE = 65536ULL;
    uint64_t denom = 8ULL * (uint64_t)lanes * (uint64_t)link_khz;
    uint64_t numer = (uint64_t)mode->pclk_khz * bpp * SCALE;
    uint64_t ratio_fp = numer / denom;
    if (ratio_fp == 0ULL || ratio_fp >= SCALE) {
        return MB_EINVAL; /* Link bandwidth insufficient for this mode */
    }

    /* Search TU in [32, 64] minimizing (ceil(tu * ratio) - tu * ratio). */
    uint32_t best_tu = 64U;
    uint32_t best_valid = 1U;
    uint64_t best_err = UINT64_MAX;
    for (uint32_t tu = 32U; tu <= 64U; tu++) {
        uint64_t prod = (uint64_t)tu * ratio_fp;
        uint32_t v = (uint32_t)((prod + SCALE - 1ULL) / SCALE);
        if (v == 0U || v > tu) {
            continue;
        }
        uint64_t err = (uint64_t)v * SCALE - prod;
        if (err < best_err) {
            best_err = err;
            best_tu = tu;
            best_valid = v;
        }
    }

    /* Check boundary moderation (1..15 upper / 1..15 lower) if exact fit isn't achieved. */
    bool use_mod = false;
    uint32_t mod_tu = best_tu;
    uint32_t mod_valid = best_valid;
    uint32_t mod_upper = 0U;
    uint32_t mod_lower = 0U;
    uint64_t mod_err = best_err;
    if (best_err > (SCALE / 16ULL)) {
        for (uint32_t tu = 32U; tu <= 64U; tu++) {
            uint64_t prod = (uint64_t)tu * ratio_fp;
            uint32_t v = (uint32_t)((prod + SCALE - 1ULL) / SCALE);
            if (v <= 1U || v > tu) {
                continue;
            }
            for (uint32_t iu = 1U; iu <= 15U; iu++) {
                for (uint32_t il = 1U; il <= 15U; il++) {
                    uint64_t avg_fp =
                        (((uint64_t)iu * v + (uint64_t)il * (v - 1U)) * SCALE) / (iu + il);
                    if (avg_fp >= prod) {
                        uint64_t e = avg_fp - prod;
                        if (e < mod_err) {
                            mod_err = e;
                            mod_tu = tu;
                            mod_valid = v;
                            mod_upper = iu;
                            mod_lower = il;
                            use_mod = true;
                        }
                    }
                }
            }
        }
    }

    out->tu_size = use_mod ? mod_tu : best_tu;
    out->valid_boundary_link = use_mod ? mod_valid : best_valid;
    out->boundary_moderation_en = use_mod;
    out->upper_boundary_count = use_mod ? mod_upper : 0U;
    out->lower_boundary_count = use_mod ? mod_lower : 0U;
    out->valid_lower_boundary_link = use_mod ? (out->valid_boundary_link - 1U) : 0U;

    uint64_t line_bytes = ((uint64_t)mode->hdisplay * bpp) / 8ULL;
    uint64_t n_tus = line_bytes / ((uint64_t)out->valid_boundary_link * (uint64_t)lanes);
    uint64_t extra_fp = (n_tus + 1ULL) * (use_mod ? mod_err : best_err);
    uint64_t extra_bytes = (extra_fp + SCALE - 1ULL) / SCALE;
    uint64_t safe = (extra_bytes * 8ULL + (uint64_t)lanes * bpp - 1ULL) / ((uint64_t)lanes * bpp);
    safe += 2ULL;
    if (safe < 2ULL) {
        safe = 2ULL;
    }
    if (safe > 62ULL) {
        safe = 62ULL;
    }
    out->safe_to_exit_level = (uint32_t)safe;

    out->reg_valid_boundary =
        ((out->tu_size & 0x7fU) << 16) | (out->valid_boundary_link & 0x7fU);
    out->reg_dp_tu = (out->tu_size - 1U) & 0x3fU;
    out->reg_valid_boundary_2 =
        (out->boundary_moderation_en ? 1U : 0U) | ((out->upper_boundary_count & 0x7fffU) << 1) |
        ((out->lower_boundary_count & 0x0fU) << 16) |
        ((out->valid_lower_boundary_link & 0x3fU) << 20);
    out->reg_mainlink_levels = out->safe_to_exit_level & 0x3fU;

    out->nvid = 0x8000U;
    out->mvid =
        (uint32_t)(((uint64_t)mode->pclk_khz * (uint64_t)out->nvid + (link_khz / 2U)) / link_khz);
    return MB_OK;
}

mb_errno_t mb_mdss_qmp_v5_configure(enum mb_mdss_typec_mode mode, bool reversed,
                                    enum mb_mdss_dp_rate rate, uint8_t swing, uint8_t pre_emph,
                                    mb_qmp_v5_cfg_t *MB_NONNULL out) {
    memset(out, 0, sizeof(*out));
    if (swing > 3U || pre_emph > 3U || (uint32_t)swing + (uint32_t)pre_emph > 3U) {
        return MB_EINVAL;
    }
    static const uint8_t k_drv_low[4][4] = {
        { 0x28U, 0x2fU, 0x36U, 0x3fU },
        { 0x31U, 0x3eU, 0x3fU, 0x00U },
        { 0x36U, 0x3fU, 0x00U, 0x00U },
        { 0x3fU, 0x00U, 0x00U, 0x00U },
    };
    static const uint8_t k_emp_low[4][4] = {
        { 0x20U, 0x2dU, 0x34U, 0x3aU },
        { 0x20U, 0x2eU, 0x35U, 0x00U },
        { 0x20U, 0x2eU, 0x00U, 0x00U },
        { 0x24U, 0x00U, 0x00U, 0x00U },
    };
    static const uint8_t k_drv_hi[4][4] = {
        { 0x22U, 0x32U, 0x36U, 0x3aU },
        { 0x29U, 0x39U, 0x3fU, 0x00U },
        { 0x30U, 0x3fU, 0x00U, 0x00U },
        { 0x3fU, 0x00U, 0x00U, 0x00U },
    };
    static const uint8_t k_emp_hi[4][4] = {
        { 0x20U, 0x2cU, 0x35U, 0x3bU },
        { 0x22U, 0x2eU, 0x36U, 0x00U },
        { 0x22U, 0x31U, 0x00U, 0x00U },
        { 0x24U, 0x00U, 0x00U, 0x00U },
    };

    out->dp_com_phy_mode = (uint32_t)mode;
    out->dp_com_typec_ctrl = reversed ? 0x03U : 0x02U;
    out->dp_phy_mode = reversed ? 0x4cU : 0x5cU;
    if (mode == MB_TYPEC_DP_4LANE) {
        out->dp_phy_pd_ctl = 0x7dU;
    } else if (mode == MB_TYPEC_USB3_DP_2LANE) {
        out->dp_phy_pd_ctl = reversed ? 0x6dU : 0x75U;
    } else {
        out->dp_phy_pd_ctl = 0x02U;
    }

    bool high_rate = (rate == MB_DP_RATE_HBR2 || rate == MB_DP_RATE_HBR3);
    out->tx_drv_lvl = high_rate ? k_drv_hi[swing][pre_emph] : k_drv_low[swing][pre_emph];
    out->tx_emp_post1_lvl = high_rate ? k_emp_hi[swing][pre_emph] : k_emp_low[swing][pre_emph];
    out->vco_div_khz = dp_vco_div_khz(rate, &out->vco_div);
    return MB_OK;
}

/* ---------------- Register-Faithful Adreno 690 + MDSS v8.1 Simulator ---------------- */

void mb_adreno_sim_init(mb_adreno_sim_t *MB_NONNULL sim) {
    memset(sim, 0, sizeof(*sim));
    sim->pwr = MB_ADRENO_PWR_OFF;
    sim->chip_id = MB_ADRENO_A690_CHIP_ID;
    sim->secure_mode = true;
    sim->mdss_hw_version = MB_MDSS_HW_VER_8_1;
    sim->mdss_ubwc_static = MB_MDSS_Q8B_UEFI_UBWC_STATIC;
    sim->mdss_sspp_vig2_addr = (uint32_t)MB_MDSS0_UEFI_FB_PA;
    sim->mdss_sspp_vig2_stride = 1920U * 4U;
    sim->mdss_timing_en = true;
    sim->dp2_link_trained = true;
    sim->dp2_rate = MB_DP_RATE_HBR3;
    sim->dp2_lanes = 4U;
    sim->active_mode = (mb_mdss_mode_t){
        .hdisplay = 1920U,
        .hsync_start = 2008U,
        .hsync_end = 2052U,
        .htotal = 2200U,
        .vdisplay = 1080U,
        .vsync_start = 1084U,
        .vsync_end = 1089U,
        .vtotal = 1125U,
        .pclk_khz = 148500U,
        .bpc = 8U,
    };
    (void)mb_mdss_dp_calc_tu(&sim->active_mode, sim->dp2_rate, sim->dp2_lanes, true,
                             &sim->active_tu);
    for (uint32_t i = 0U; i < MB_ADRENO_NR_RINGS; i++) {
        mb_adreno_init_preempt_records(i, 0x00100000ULL + (uint64_t)i * 0x10000ULL, 0x00080000ULL,
                                       0x00090000ULL + (uint64_t)i * 0x1000ULL, 0x0000000100000000ULL,
                                       &sim->rings[i].preempt_rec, &sim->rings[i].preempt_smmu);
    }
}

mb_errno_t mb_adreno_sim_boot(mb_adreno_sim_t *MB_NONNULL sim, const uint8_t *MB_NULLABLE gmu_fw,
                              size_t gmu_fw_len) {
    /* Step 1: GPUCC CX_GDSC & GX_GDSC + SMMU vote before any GMU/3D register access. */
    sim->gpucc_cx_gdscr = MB_GDSC_PWR_ON | MB_GDSC_RETAIN_FF;
    sim->gpucc_gx_gdscr = MB_GDSC_PWR_ON | MB_GDSC_RETAIN_FF;
    sim->gpucc_smmu_vote = 1U;
    sim->pwr = MB_ADRENO_PWR_CX_ON;

    if (gmu_fw != nullptr && gmu_fw_len > 0U) {
        mb_gmu_fw_summary_t sum = {};
        mb_errno_t err = mb_adreno_parse_gmu_fw(gmu_fw, gmu_fw_len, &sum);
        if (mb_is_err(err)) {
            sim->pwr = MB_ADRENO_PWR_FAULT;
            return err;
        }
        sim->gmu_fw_version = (sum.fw_version != 0U) ? sum.fw_version : 0x20020001U;
    } else {
        sim->gmu_fw_version = 0x20020001U; /* HFI v2 */
    }

    /* Step 2: GMU HFI v2 startup handshake (5 mandatory HFI commands). */
    sim->gmu_hfi_ready = true;
    sim->gmu_ifpc_enabled = true;
    sim->gmu_hfi_cmds += 5U; /* PERF_TABLE, BW_TABLE, FEATURE_CTRL(IFPC), CORE_FW_START, START */
    sim->gmu_hfi_acks += 5U;
    sim->gmu_hfi_seq += 5U;
    sim->gmu_cx_perf_idx = 1U; /* 200 MHz */
    sim->gmu_gx_perf_idx = 1U; /* 270 MHz */
    sim->pwr = MB_ADRENO_PWR_GMU_READY;

    /* Step 3: OOB_GPU_SET + 3D core init (12x 64b addr, 50 HWCG, 35 CP_PROTECT) + Zap PAS 13. */
    mb_errno_t err = mb_adreno_sim_oob_set(sim, MB_ADRENO_OOB_GPU);
    if (mb_is_err(err)) {
        return err;
    }
    sim->addr_mode_64b_mask = 0xfffU;
    sim->hwcg_programmed = 0U;
    for (size_t i = 0U; i < mb_adreno_hwcg_count(); i++) {
        if (k_a690_hwcg_regs[i] != 0U) {
            sim->hwcg_programmed++;
        }
    }
    sim->protect_programmed = 0U;
    for (size_t i = 0U; i < mb_adreno_protect_count(); i++) {
        if (k_a690_protect_vals[i] != 0U) {
            sim->protect_programmed++;
        }
    }
    sim->sqe_running = true;
    sim->zap_authenticated = true;
    sim->secure_mode = false; /* PKT7(CP_SET_SECURE_MODE, 1) -> 0x0 */
    sim->always_on_ticks += 19200ULL;
    mb_adreno_sim_oob_clear(sim, MB_ADRENO_OOB_GPU);
    return MB_OK;
}

mb_errno_t mb_adreno_sim_slumber(mb_adreno_sim_t *MB_NONNULL sim) {
    if (sim->pwr == MB_ADRENO_PWR_OFF || sim->pwr == MB_ADRENO_PWR_SLUMBER) {
        return MB_OK;
    }
    if (sim->gmu_oob_gpu_refs != 0U || sim->gmu_oob_perf_refs != 0U) {
        return MB_EBUSY;
    }
    sim->gmu_hfi_cmds++; /* HFI_H2F_MSG_PREPARE_SLUMBER */
    sim->gmu_hfi_acks++;
    sim->gmu_hfi_seq++;
    sim->sqe_running = false;
    sim->gpucc_gx_gdscr = MB_GDSC_SW_COLLAPSE | MB_GDSC_RETAIN_FF;
    sim->gpucc_cx_gdscr = MB_GDSC_SW_COLLAPSE | MB_GDSC_RETAIN_FF;
    sim->pwr = MB_ADRENO_PWR_SLUMBER;
    sim->suspends++;
    return MB_OK;
}

mb_errno_t mb_adreno_sim_oob_set(mb_adreno_sim_t *MB_NONNULL sim, enum mb_adreno_oob_kind kind) {
    if (sim->pwr == MB_ADRENO_PWR_OFF || sim->pwr == MB_ADRENO_PWR_FAULT || !sim->gmu_hfi_ready) {
        return MB_ENXIO;
    }
    if (kind == MB_ADRENO_OOB_GPU) {
        sim->gmu_oob_gpu_refs++;
    } else {
        sim->gmu_oob_perf_refs++;
    }
    sim->gpucc_gx_gdscr = MB_GDSC_PWR_ON | MB_GDSC_RETAIN_FF;
    sim->pwr = MB_ADRENO_PWR_ACTIVE;
    return MB_OK;
}

void mb_adreno_sim_oob_clear(mb_adreno_sim_t *MB_NONNULL sim, enum mb_adreno_oob_kind kind) {
    if (kind == MB_ADRENO_OOB_GPU && sim->gmu_oob_gpu_refs > 0U) {
        sim->gmu_oob_gpu_refs--;
    } else if (kind == MB_ADRENO_OOB_PERFCOUNTER && sim->gmu_oob_perf_refs > 0U) {
        sim->gmu_oob_perf_refs--;
    }
    if (sim->gmu_oob_gpu_refs == 0U && sim->gmu_oob_perf_refs == 0U && sim->gmu_ifpc_enabled &&
        sim->pwr == MB_ADRENO_PWR_ACTIVE) {
        sim->pwr = MB_ADRENO_PWR_IFPC;
    }
}

mb_errno_t mb_adreno_sim_set_freq(mb_adreno_sim_t *MB_NONNULL sim, uint32_t perf_idx) {
    if (perf_idx == 0U || perf_idx >= 9U) {
        return MB_EINVAL;
    }
    if (!sim->gmu_hfi_ready || sim->pwr == MB_ADRENO_PWR_OFF || sim->pwr == MB_ADRENO_PWR_SLUMBER) {
        return MB_ENXIO;
    }
    sim->gmu_gx_perf_idx = perf_idx;
    sim->gmu_hfi_cmds++; /* HFI_H2F_MSG_GX_BW_PERF_VOTE */
    sim->gmu_hfi_acks++;
    sim->gmu_hfi_seq++;
    return MB_OK;
}

mb_errno_t mb_adreno_sim_fenced_write_wptr(mb_adreno_sim_t *MB_NONNULL sim, uint32_t ring_id,
                                           uint32_t new_wptr) {
    if (ring_id >= MB_ADRENO_NR_RINGS || new_wptr >= MB_ADRENO_RB_DWORDS) {
        return MB_EINVAL;
    }
    if (sim->pwr == MB_ADRENO_PWR_OFF || sim->pwr == MB_ADRENO_PWR_SLUMBER) {
        return MB_ENXIO;
    }
    /* Spec 03 §3.2: Retry if GMU_AHB_FENCE_STATUS signals WRITEDROPPED0 during IFPC. */
    for (uint32_t attempt = 0U; attempt < 4U; attempt++) {
        if (sim->inject_fence_drop_once || sim->pwr == MB_ADRENO_PWR_IFPC) {
            sim->inject_fence_drop_once = false;
            sim->gmu_ahb_fence_drops++;
            sim->pwr = MB_ADRENO_PWR_ACTIVE; /* GMU wakes GX on dropped AHB write */
            continue;
        }
        sim->rings[ring_id].wptr = new_wptr;
        sim->rings[ring_id].preempt_rec.wptr = new_wptr;
        return MB_OK;
    }
    return MB_ETIMEDOUT;
}

mb_errno_t mb_adreno_sim_smmu_map(mb_adreno_sim_t *MB_NONNULL sim, uint64_t iova, uint64_t pa,
                                  uint64_t size, bool readonly, bool coherent) {
    if (size == 0U || (iova & 0xfffULL) != 0ULL || (pa & 0xfffULL) != 0ULL ||
        (size & 0xfffULL) != 0ULL) {
        return MB_EINVAL;
    }
    if (iova < MB_ADRENO_A690_VA_START ||
        iova > MB_ADRENO_A690_VA_START + MB_ADRENO_A690_VA_SIZE - size) {
        return MB_EINVAL;
    }
    size_t free_slot = MB_ADRENO_SIM_VM_ENTRIES;
    for (size_t i = 0U; i < MB_ADRENO_SIM_VM_ENTRIES; i++) {
        if (sim->cb0_maps[i].valid) {
            uint64_t a0 = sim->cb0_maps[i].iova;
            uint64_t a1 = a0 + sim->cb0_maps[i].size;
            if (iova < a1 && (iova + size) > a0) {
                return MB_EEXIST;
            }
        } else if (free_slot == MB_ADRENO_SIM_VM_ENTRIES) {
            free_slot = i;
        }
    }
    if (free_slot == MB_ADRENO_SIM_VM_ENTRIES) {
        return MB_ENOSPC;
    }
    sim->cb0_maps[free_slot] = (mb_adreno_smmu_map_t){
        .valid = true,
        .iova = iova,
        .pa = pa,
        .size = size,
        .readonly = readonly,
        .coherent = coherent,
    };
    return MB_OK;
}

mb_errno_t mb_adreno_sim_smmu_unmap(mb_adreno_sim_t *MB_NONNULL sim, uint64_t iova, uint64_t size) {
    if (size == 0U || (iova & 0xfffULL) != 0ULL || (size & 0xfffULL) != 0ULL) {
        return MB_EINVAL;
    }
    bool found = false;
    for (size_t i = 0U; i < MB_ADRENO_SIM_VM_ENTRIES; i++) {
        if (sim->cb0_maps[i].valid && sim->cb0_maps[i].iova == iova &&
            sim->cb0_maps[i].size == size) {
            sim->cb0_maps[i].valid = false;
            found = true;
            break;
        }
    }
    return found ? MB_OK : MB_ENOENT;
}

mb_errno_t mb_adreno_sim_smmu_translate(const mb_adreno_sim_t *MB_NONNULL sim, uint64_t iova,
                                        bool is_write, uint64_t *MB_NONNULL out_pa) {
    for (size_t i = 0U; i < MB_ADRENO_SIM_VM_ENTRIES; i++) {
        if (sim->cb0_maps[i].valid && iova >= sim->cb0_maps[i].iova &&
            iova < sim->cb0_maps[i].iova + sim->cb0_maps[i].size) {
            if (is_write && sim->cb0_maps[i].readonly) {
                return MB_EACCES;
            }
            *out_pa = sim->cb0_maps[i].pa + (iova - sim->cb0_maps[i].iova);
            return MB_OK;
        }
    }
    return MB_EFAULT;
}

mb_errno_t mb_adreno_sim_submit(mb_adreno_sim_t *MB_NONNULL sim, uint32_t ring_id,
                                const uint32_t *MB_NULLABLE ib_words, size_t ib_nwords,
                                uint32_t *MB_NONNULL out_fence) {
    if (ring_id >= MB_ADRENO_NR_RINGS) {
        return MB_EINVAL;
    }
    if (!sim->sqe_running || sim->secure_mode || sim->smmu_stalled) {
        return MB_ENXIO;
    }
    if (ib_words != nullptr && ib_nwords > 0U) {
        mb_errno_t verr = mb_adreno_validate_pm4_ib(ib_words, ib_nwords);
        if (mb_is_err(verr)) {
            return verr;
        }
    }
    if (ring_id != sim->active_ring) {
        sim->rings[ring_id].preempt_switches++;
        sim->active_ring = ring_id;
    }
    uint32_t next_wptr = (sim->rings[ring_id].wptr + 16U) % MB_ADRENO_RB_DWORDS;
    mb_errno_t err = mb_adreno_sim_fenced_write_wptr(sim, ring_id, next_wptr);
    if (mb_is_err(err)) {
        return err;
    }
    sim->rings[ring_id].last_submitted_fence++;
    sim->rings[ring_id].completed_fence = sim->rings[ring_id].last_submitted_fence;
    sim->rings[ring_id].rptr = next_wptr;
    sim->rings[ring_id].preempt_rec.rptr = next_wptr;
    sim->rings[ring_id].submits++;
    sim->xo_busy_cycles += 1920ULL;
    sim->always_on_ticks += 1920ULL;
    *out_fence = sim->rings[ring_id].completed_fence;
    return MB_OK;
}

mb_errno_t mb_adreno_sim_recover_hang(mb_adreno_sim_t *MB_NONNULL sim) {
    /* Spec 03 §3.1 & 01 §4.3: halt SQE, terminate stalled SMMU CB0, reset rings, re-init. */
    sim->sqe_running = false;
    if (sim->smmu_stalled) {
        sim->smmu_stalled = false;
        sim->smmu_fault_iova = 0ULL;
    }
    sim->total_faults++;
    for (uint32_t i = 0U; i < MB_ADRENO_NR_RINGS; i++) {
        sim->rings[i].rptr = 0U;
        sim->rings[i].wptr = 0U;
        sim->rings[i].preempt_rec.rptr = 0U;
        sim->rings[i].preempt_rec.wptr = 0U;
    }
    sim->sqe_running = true;
    sim->pwr = MB_ADRENO_PWR_ACTIVE;
    return MB_OK;
}

mb_errno_t mb_adreno_sim_mdss_flip(mb_adreno_sim_t *MB_NONNULL sim, uint64_t fb_addr,
                                   uint32_t stride) {
    mb_errno_t err = mb_mdss_validate_sspp_addr(fb_addr, stride);
    if (mb_is_err(err)) {
        return err;
    }
    sim->mdss_sspp_vig2_addr = (uint32_t)fb_addr;
    sim->mdss_sspp_vig2_stride = stride;
    sim->mdss_ctl2_flush |= mb_mdss_ctl_flush_pipe_bit(MB_MDSS_PIPE_VIG2);
    sim->mdss_commits++;
    return MB_OK;
}

void mb_adreno_sim_mdss_vsync(mb_adreno_sim_t *MB_NONNULL sim) {
    sim->mdss_ctl2_flush = 0U;
    sim->mdss_vsync_count++;
}
