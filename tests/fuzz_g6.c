/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026, James R Kane */
/*
 * libFuzzer + ASan/UBSan harness for Track G6 Qualcomm Adreno 690 + MDSS v8.1:
 * GMU block firmware parser, HFI v2 4-dword aligned ring, PM4 IB validator,
 * SMMUv2 map/translate, MDSS INTF timing, DISP_CC M/N/D, DP AUX & TU solver,
 * and QMP V5 Combo PHY configuration.
 */

#include <lib/adreno.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

static uint32_t f_u32(const uint8_t *p, size_t n, size_t off) {
    if (off + 4U > n) {
        return 0U;
    }
    return (uint32_t)p[off] | ((uint32_t)p[off + 1U] << 8) | ((uint32_t)p[off + 2U] << 16) |
           ((uint32_t)p[off + 3U] << 24);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 16U) {
        return 0;
    }

    /* 1. GMU block firmware parser */
    mb_gmu_fw_summary_t gsum = {};
    (void)mb_adreno_parse_gmu_fw(data, size, &gsum);

    /* 2. HFI v2 ring push/pop 4-dword alignment invariant */
    uint32_t ring[32] = {};
    uint32_t w = (uint32_t)(data[0] & 0x1cU);
    uint32_t r = w;
    uint32_t dwords = 1U + (uint32_t)(data[1] & 7U);
    uint32_t msg[8] = {};
    msg[0] = mb_adreno_hfi_header(data[2], (uint8_t)dwords, (uint8_t)(data[3] & 3U),
                                  (uint16_t)data[4]);
    for (uint32_t i = 1U; i < dwords; i++) {
        msg[i] = f_u32(data, size, (size_t)i * 4U);
    }
    if (mb_is_ok(mb_adreno_hfi_ring_push(ring, 32U, &w, r, msg, dwords))) {
        if ((w & 3U) != 0U) {
            __builtin_trap();
        }
        uint32_t out[8] = {};
        uint32_t on = 0U;
        if (mb_is_ok(mb_adreno_hfi_ring_pop(ring, 32U, &r, w, out, 8U, &on))) {
            if (on != dwords || r != w) {
                __builtin_trap();
            }
        }
    }

    /* 3. PM4 IB validator */
    size_t nw = size / 4U;
    if (nw > 64U) {
        nw = 64U;
    }
    uint32_t words[64] = {};
    for (size_t i = 0U; i < nw; i++) {
        words[i] = f_u32(data, size, i * 4U);
    }
    (void)mb_adreno_validate_pm4_ib(words, nw);

    /* 4. MDSS INTF timing, DISP_CC M/N/D, DP AUX, DP TU & QMP V5 */
    mb_mdss_mode_t mode = {
        .hdisplay = (uint32_t)(data[0] * 16U),
        .hsync_start = (uint32_t)(data[0] * 16U + data[1]),
        .hsync_end = (uint32_t)(data[0] * 16U + data[1] + data[2]),
        .htotal = (uint32_t)(data[0] * 16U + data[1] + data[2] + data[3]),
        .vdisplay = (uint32_t)(data[4] * 8U),
        .vsync_start = (uint32_t)(data[4] * 8U + (data[5] & 0x3fU)),
        .vsync_end = (uint32_t)(data[4] * 8U + (data[5] & 0x3fU) + (data[6] & 0x1fU)),
        .vtotal = (uint32_t)(data[4] * 8U + (data[5] & 0x3fU) + (data[6] & 0x1fU) + data[7]),
        .pclk_khz = (f_u32(data, size, 8U) % 1200000U),
        .bpc = (data[12] & 1U) ? 8U : ((data[12] & 2U) ? 10U : 6U),
    };
    enum mb_mdss_dp_rate rate = (enum mb_mdss_dp_rate)(data[13] & 3U);
    uint8_t lanes = (data[14] & 1U) ? 4U : ((data[14] & 2U) ? 2U : 1U);

    mb_mdss_intf_timing_t itim = {};
    (void)mb_mdss_calc_intf_timing(&mode, (data[15] & 1U) != 0U, &itim);
    mb_dispcc_mnd_t mnd = {};
    (void)mb_dispcc_calc_pixel_mnd(mode.pclk_khz, rate, (data[15] & 1U) != 0U, &mnd);
    mb_dp_tu_cfg_t tu = {};
    (void)mb_mdss_dp_calc_tu(&mode, rate, lanes, true, &tu);

    uint8_t aux_hdr[4] = {};
    uint32_t tc = 0U;
    (void)mb_mdss_dp_pack_aux_hdr(data[12] & 0x0fU, f_u32(data, size, 4U) & 0x1fffffU,
                                  data[13] & 0x1fU, aux_hdr, &tc);

    mb_qmp_v5_cfg_t qmp = {};
    enum mb_mdss_typec_mode tmode = (enum mb_mdss_typec_mode)(1U + (data[14] % 3U));
    (void)mb_mdss_qmp_v5_configure(tmode, (data[15] & 2U) != 0U, rate, data[0] & 7U, data[1] & 7U,
                                   &qmp);
    return 0;
}
