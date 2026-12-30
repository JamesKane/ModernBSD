/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026, James R Kane */
/*
 * Milestone M8 libFuzzer + ASan/UBSan target:
 * Fuzzes EDID 1.3/1.4 parsing, DP link calculation, pixel format surface math,
 * KMS atomic commit validation, media decode / NPU job validation, wound/wait
 * lock transitions, and display component aggregation.
 */

#include <lib/accel.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size);

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 8U) {
        return 0;
    }

    /* 1. Fuzz EDID 1.3/1.4 parser. */
    mb_edid_info_t edid = {};
    (void)mb_edid_parse(data, size, &edid);

    /* 2. Fuzz DP link math & FourCC surface validation. */
    uint32_t w = (uint32_t)data[0] | ((uint32_t)data[1] << 8);
    uint32_t h = (uint32_t)data[2] | ((uint32_t)data[3] << 8);
    uint32_t pitch = (uint32_t)data[4] | ((uint32_t)data[5] << 8);
    uint32_t pclk = ((uint32_t)data[6] << 10) | (uint32_t)data[7];
    static const uint32_t fmts[5] = { MB_FMT_XRGB8888, MB_FMT_ARGB8888, MB_FMT_NV12, MB_FMT_P010,
                                      MB_FMT_YUYV };
    uint32_t fcc = fmts[data[0] % 5U];

    uint64_t bytes = 0ULL;
    (void)mb_format_validate_surface(fcc, w, h, pitch, &bytes);
    mb_dp_link_cfg_t dp = {};
    (void)mb_dp_calc_link(pclk, (uint8_t)(18U + (data[1] % 32U)), (uint8_t)(1U + (data[2] % 4U)),
                          8100U, &dp);

    /* 3. Fuzz KMS atomic commit validator. */
    mb_kms_atomic_req_t req = {};
    req.crtc_count = 1U + (data[0] % MB_KMS_MAX_CRTCS);
    req.plane_count = data[1] % (MB_KMS_MAX_PLANES + 1U);
    for (uint32_t i = 0U; i < req.crtc_count && i < MB_KMS_MAX_CRTCS; i++) {
        req.crtcs[i].crtc_id = (data[(i + 2U) % size] % 4U);
        req.crtcs[i].active = (data[(i + 3U) % size] & 1U) != 0U;
        req.crtcs[i].mode_w = w;
        req.crtcs[i].mode_h = h;
        req.crtcs[i].refresh_mhz = 60000U;
    }
    for (uint32_t i = 0U; i < req.plane_count && i < MB_KMS_MAX_PLANES; i++) {
        req.planes[i].plane_id = i + 1U;
        req.planes[i].crtc_id = req.crtcs[0].crtc_id;
        req.planes[i].fb_id = (data[(i + 4U) % size] & 3U);
        req.planes[i].type = (enum mb_drm_plane_type)(data[(i + 5U) % size] % 3U);
        req.planes[i].fourcc = fcc;
        req.planes[i].fb_w = w;
        req.planes[i].fb_h = h;
        req.planes[i].fb_pitch = pitch;
        req.planes[i].fb_buf_bytes = (uint64_t)data[(i + 6U) % size] * 65536ULL;
        req.planes[i].src_x = data[(i + 1U) % size];
        req.planes[i].src_y = data[(i + 2U) % size];
        req.planes[i].src_w = w;
        req.planes[i].src_h = h;
        req.planes[i].crtc_x = (int32_t)(int8_t)data[(i + 3U) % size];
        req.planes[i].crtc_y = (int32_t)(int8_t)data[(i + 4U) % size];
        req.planes[i].crtc_w = w;
        req.planes[i].crtc_h = h;
    }
    (void)mb_kms_atomic_check(&req);

    /* 4. Fuzz Media VPU & NPU job validators + QoS evaluator. */
    (void)mb_media_validate_decode(data[0] % 6U, w, h, fcc, (uint32_t)size, (uint64_t)w * 1024ULL,
                                   (uint64_t)h * 16384ULL);
    (void)mb_npu_validate_job(data[1] % 5U, (uint32_t)size, (uint64_t)w * 256ULL,
                              (uint64_t)h * 256ULL);
    mb_hetero_qos_t qos = {};
    mb_hetero_eval_qos((uint32_t)data[2] * 100U, 15000U, (int32_t)data[3] * 500,
                       (data[4] & 1U) != 0U, &qos);

    /* 5. Fuzz component aggregator & wound/wait lock transitions. */
    mb_comp_agg_t agg;
    mb_comp_agg_init(&agg);
    for (uint8_t i = 0U; i < 5U; i++) {
        (void)mb_comp_agg_require(&agg, "c", nullptr);
    }
    mb_ww_lock_core_t lk[2];
    mb_ww_lock_core_init(&lk[0]);
    mb_ww_lock_core_init(&lk[1]);
    mb_ww_ctx_t ctx[2];
    mb_ww_ctx_init(&ctx[0], 1ULL, 1U);
    mb_ww_ctx_init(&ctx[1], 2ULL, 2U);
    for (size_t i = 8U; i < size; i++) {
        uint8_t op = data[i];
        uint8_t cidx = op % 5U;
        if ((op & 0x80U) != 0U) {
            (void)mb_comp_agg_attach(&agg, cidx);
        } else {
            if (mb_comp_agg_begin_detach(&agg, cidx)) {
                mb_comp_agg_finish_detach(&agg);
            }
        }
        uint8_t tid = (op >> 3) & 1U;
        uint8_t lid = (op >> 4) & 1U;
        if ((op & 0x40U) != 0U) {
            (void)mb_ww_lock_core_try(&lk[lid], &ctx[tid]);
        } else {
            mb_ww_lock_core_unlock(&lk[lid], &ctx[tid]);
        }
    }
    return 0;
}
