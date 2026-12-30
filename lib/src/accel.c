/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026, James R Kane */
/*
 * Pure C23 Graphics, Display, Fence, Wound/Wait, Component Aggregator, Media
 * Validation, and Heterogeneous Thermal QoS implementation.
 * Zero raw-boundary lines; zero floating-point operations.
 */

#include <lib/accel.h>
#include <mb/mem.h>

/* ---------------- Pixel Formats ---------------- */

static const mb_fmt_info_t k_formats[] = {
    { .fourcc = MB_FMT_XRGB8888, .planes = 1U, .cpp0 = 4U, .hsub = 1U, .vsub = 1U, .is_yuv = false },
    { .fourcc = MB_FMT_ARGB8888, .planes = 1U, .cpp0 = 4U, .hsub = 1U, .vsub = 1U, .is_yuv = false },
    { .fourcc = MB_FMT_NV12, .planes = 2U, .cpp0 = 1U, .hsub = 2U, .vsub = 2U, .is_yuv = true },
    { .fourcc = MB_FMT_P010, .planes = 2U, .cpp0 = 2U, .hsub = 2U, .vsub = 2U, .is_yuv = true },
    { .fourcc = MB_FMT_YUYV, .planes = 1U, .cpp0 = 2U, .hsub = 2U, .vsub = 1U, .is_yuv = true },
};

bool mb_format_lookup(uint32_t fourcc, mb_fmt_info_t *MB_NONNULL out) {
    for (size_t i = 0U; i < MB_ARRAY_LEN(k_formats); i++) {
        if (k_formats[i].fourcc == fourcc) {
            *out = k_formats[i];
            return true;
        }
    }
    return false;
}

mb_errno_t mb_format_validate_surface(uint32_t fourcc, uint32_t width, uint32_t height,
                                      uint32_t pitch0, uint64_t *MB_NONNULL out_bytes) {
    mb_fmt_info_t fi = {};
    if (!mb_format_lookup(fourcc, &fi)) {
        return MB_EINVAL;
    }
    if (width == 0U || height == 0U || width > 16384U || height > 16384U) {
        return MB_EINVAL;
    }
    if ((width % fi.hsub) != 0U || (height % fi.vsub) != 0U) {
        return MB_EINVAL;
    }
    uint64_t min_pitch = 0ULL;
    if (ckd_mul(&min_pitch, (uint64_t)width, (uint64_t)fi.cpp0)) {
        return MB_EOVERFLOW;
    }
    uint64_t use_pitch = (pitch0 == 0U) ? min_pitch : (uint64_t)pitch0;
    if (use_pitch < min_pitch) {
        return MB_EINVAL;
    }
    uint64_t plane0 = 0ULL;
    if (ckd_mul(&plane0, use_pitch, (uint64_t)height)) {
        return MB_EOVERFLOW;
    }
    uint64_t total = plane0;
    if (fi.planes == 2U) {
        uint64_t uv_rows = (uint64_t)height / (uint64_t)fi.vsub;
        uint64_t plane1 = 0ULL;
        if (ckd_mul(&plane1, use_pitch, uv_rows) || ckd_add(&total, total, plane1)) {
            return MB_EOVERFLOW;
        }
    }
    *out_bytes = total;
    return MB_OK;
}

/* ---------------- EDID 1.3/1.4 & DP Link Math ---------------- */

static const uint8_t k_edid_hdr[8] = { 0x00U, 0xffU, 0xffU, 0xffU, 0xffU, 0xffU, 0xffU, 0x00U };

mb_errno_t mb_edid_parse(const uint8_t *MB_NONNULL data, size_t len,
                         mb_edid_info_t *MB_NONNULL out) {
    memset(out, 0, sizeof(*out));
    if (len < 128U) {
        return MB_EINVAL;
    }
    if (memcmp(data, k_edid_hdr, sizeof(k_edid_hdr)) != 0) {
        return MB_EINVAL;
    }
    uint8_t sum = 0U;
    for (size_t i = 0U; i < 128U; i++) {
        sum = (uint8_t)(sum + data[i]);
    }
    if (sum != 0U) {
        return MB_EIO;
    }

    uint16_t mfg_raw = (uint16_t)(((uint16_t)data[8] << 8) | data[9]);
    out->mfg[0] = (char)('A' + (((mfg_raw >> 10) & 0x1fU) > 0U ? ((mfg_raw >> 10) & 0x1fU) - 1U : 0U));
    out->mfg[1] = (char)('A' + (((mfg_raw >> 5) & 0x1fU) > 0U ? ((mfg_raw >> 5) & 0x1fU) - 1U : 0U));
    out->mfg[2] = (char)('A' + ((mfg_raw & 0x1fU) > 0U ? (mfg_raw & 0x1fU) - 1U : 0U));
    out->mfg[3] = '\0';
    out->product_code = (uint16_t)((uint32_t)data[10] | ((uint32_t)data[11] << 8));
    out->version_major = data[18];
    out->version_minor = data[19];
    if (out->version_major != 1U) {
        return MB_EINVAL;
    }

    /* Detailed Timing Descriptor #0 at offset 54..71. */
    uint32_t pclk_10khz = (uint32_t)data[54] | ((uint32_t)data[55] << 8);
    if (pclk_10khz == 0U) {
        return MB_EINVAL;
    }
    uint32_t h_active = (uint32_t)data[56] | (((uint32_t)data[58] & 0xf0U) << 4);
    uint32_t h_blank = (uint32_t)data[57] | (((uint32_t)data[58] & 0x0fU) << 8);
    uint32_t v_active = (uint32_t)data[59] | (((uint32_t)data[61] & 0xf0U) << 4);
    uint32_t v_blank = (uint32_t)data[60] | (((uint32_t)data[61] & 0x0fU) << 8);
    if (h_active == 0U || v_active == 0U || h_active > 16384U || v_active > 16384U) {
        return MB_EINVAL;
    }
    uint64_t h_total = (uint64_t)h_active + (uint64_t)h_blank;
    uint64_t v_total = (uint64_t)v_active + (uint64_t)v_blank;
    uint64_t pixels_per_frame = 0ULL;
    if (ckd_mul(&pixels_per_frame, h_total, v_total) || pixels_per_frame == 0ULL) {
        return MB_EINVAL;
    }
    out->width = h_active;
    out->height = v_active;
    out->pixel_clock_khz = pclk_10khz * 10U;
    /* refresh_mhz = (pclk_khz * 1,000,000) / pixels_per_frame */
    uint64_t pclk_mhz = (uint64_t)out->pixel_clock_khz * 1000000ULL;
    out->refresh_mhz = (uint32_t)(pclk_mhz / pixels_per_frame);
    return MB_OK;
}

mb_errno_t mb_dp_calc_link(uint32_t pixel_clock_khz, uint8_t bpp, uint8_t max_lanes,
                           uint32_t max_rate_mbps, mb_dp_link_cfg_t *MB_NONNULL out) {
    memset(out, 0, sizeof(*out));
    if (pixel_clock_khz == 0U || bpp < 18U || bpp > 48U || max_lanes == 0U || max_lanes > 4U) {
        return MB_EINVAL;
    }
    uint64_t req_kbps = 0ULL;
    if (ckd_mul(&req_kbps, (uint64_t)pixel_clock_khz, (uint64_t)bpp)) {
        return MB_EOVERFLOW;
    }

    static const uint32_t k_rates[4] = { 1620U, 2700U, 5400U, 8100U };
    static const uint8_t k_lanes[3] = { 1U, 2U, 4U };

    for (size_t li = 0U; li < MB_ARRAY_LEN(k_lanes); li++) {
        uint8_t lanes = k_lanes[li];
        if (lanes > max_lanes) {
            continue;
        }
        for (size_t ri = 0U; ri < MB_ARRAY_LEN(k_rates); ri++) {
            uint32_t rate = k_rates[ri];
            if (rate > max_rate_mbps) {
                continue;
            }
            /* DP 8b/10b effective payload = 80% of raw link bandwidth. */
            uint64_t cap_kbps = (uint64_t)rate * 800ULL * (uint64_t)lanes;
            if (cap_kbps >= req_kbps) {
                out->lanes = lanes;
                out->link_rate_mbps = rate;
                out->required_kbps = (uint32_t)(req_kbps > UINT32_MAX ? UINT32_MAX : req_kbps);
                out->capacity_kbps = (uint32_t)(cap_kbps > UINT32_MAX ? UINT32_MAX : cap_kbps);
                return MB_OK;
            }
        }
    }
    return MB_ENOSPC;
}

/* ---------------- Pure KMS Atomic Commit Validator ---------------- */

mb_errno_t mb_kms_atomic_check(const mb_kms_atomic_req_t *MB_NONNULL req) {
    if (req->crtc_count == 0U || req->crtc_count > MB_KMS_MAX_CRTCS ||
        req->plane_count > MB_KMS_MAX_PLANES) {
        return MB_EINVAL;
    }

    for (uint32_t i = 0U; i < req->crtc_count; i++) {
        const mb_kms_crtc_req_t *c = &req->crtcs[i];
        if (c->crtc_id == 0U) {
            return MB_EINVAL;
        }
        for (uint32_t j = 0U; j < i; j++) {
            if (req->crtcs[j].crtc_id == c->crtc_id) {
                return MB_EINVAL;
            }
        }
        if (c->active) {
            if (c->mode_w == 0U || c->mode_h == 0U || c->mode_w > 16384U || c->mode_h > 16384U ||
                c->refresh_mhz < 15000U || c->refresh_mhz > 480000U) {
                return MB_EINVAL;
            }
        }
    }

    for (uint32_t i = 0U; i < req->plane_count; i++) {
        const mb_kms_plane_req_t *p = &req->planes[i];
        if (p->plane_id == 0U) {
            return MB_EINVAL;
        }
        if (p->fb_id == 0U && p->crtc_id == 0U) {
            continue; /* plane disabled */
        }
        if (p->fb_id == 0U || p->crtc_id == 0U) {
            return MB_EINVAL;
        }
        const mb_kms_crtc_req_t *crtc = nullptr;
        for (uint32_t c = 0U; c < req->crtc_count; c++) {
            if (req->crtcs[c].crtc_id == p->crtc_id) {
                crtc = &req->crtcs[c];
                break;
            }
        }
        if (crtc == nullptr || !crtc->active) {
            return MB_EINVAL;
        }

        uint64_t need_bytes = 0ULL;
        mb_errno_t ferr =
            mb_format_validate_surface(p->fourcc, p->fb_w, p->fb_h, p->fb_pitch, &need_bytes);
        if (mb_is_err(ferr)) {
            return ferr;
        }
        if (p->fb_buf_bytes < need_bytes) {
            return MB_EINVAL;
        }
        if (p->src_w == 0U || p->src_h == 0U || p->crtc_w == 0U || p->crtc_h == 0U) {
            return MB_EINVAL;
        }
        uint64_t src_x_end = (uint64_t)p->src_x + (uint64_t)p->src_w;
        uint64_t src_y_end = (uint64_t)p->src_y + (uint64_t)p->src_h;
        if (src_x_end > (uint64_t)p->fb_w || src_y_end > (uint64_t)p->fb_h) {
            return MB_EINVAL;
        }
        /* Reject >8x downscale or >8x upscale. */
        if ((uint64_t)p->src_w > (uint64_t)p->crtc_w * 8ULL ||
            (uint64_t)p->crtc_w > (uint64_t)p->src_w * 8ULL ||
            (uint64_t)p->src_h > (uint64_t)p->crtc_h * 8ULL ||
            (uint64_t)p->crtc_h > (uint64_t)p->src_h * 8ULL) {
            return MB_ERANGE;
        }
        /* Primary plane must stay within active CRTC bounds. */
        if (p->type == MB_DRM_PLANE_PRIMARY) {
            if (p->crtc_x < 0 || p->crtc_y < 0 ||
                (uint64_t)p->crtc_x + (uint64_t)p->crtc_w > (uint64_t)crtc->mode_w ||
                (uint64_t)p->crtc_y + (uint64_t)p->crtc_h > (uint64_t)crtc->mode_h) {
                return MB_EINVAL;
            }
        }
    }
    return MB_OK;
}

/* ---------------- Fence & Single-Use Completer Core ---------------- */

void mb_fence_core_init(mb_fence_core_t *MB_NONNULL f, uint32_t context_id, uint64_t seqno,
                        mb_fence_completer_core_t *MB_NONNULL out_comp) {
    f->seqno = seqno;
    f->context_id = context_id;
    atomic_init(&f->state, (uint8_t)MB_FENCE_PENDING);
    atomic_init(&f->error_code, 0);
    atomic_init(&f->timestamp_ns, 0ULL);
    f->bug_skip_abandon_fail = false;
    out_comp->fence = f;
}

bool mb_fence_core_signal(mb_fence_completer_core_t *MB_NONNULL comp, uint64_t now_ns) {
    mb_fence_core_t *f = comp->fence;
    if (f == nullptr) {
        return false;
    }
    comp->fence = nullptr;
    uint8_t expected = (uint8_t)MB_FENCE_PENDING;
    if (!atomic_compare_exchange_strong_explicit(&f->state, &expected, (uint8_t)MB_FENCE_SIGNALLED,
                                                 memory_order_acq_rel, memory_order_acquire)) {
        return false;
    }
    atomic_store_explicit(&f->timestamp_ns, now_ns, memory_order_release);
    return true;
}

bool mb_fence_core_fail(mb_fence_completer_core_t *MB_NONNULL comp, mb_errno_t err,
                        uint64_t now_ns) {
    mb_fence_core_t *f = comp->fence;
    if (f == nullptr) {
        return false;
    }
    comp->fence = nullptr;
    int32_t code = mb_is_err(err) ? (int32_t)err.code : (int32_t)MB_EIO.code;
    atomic_store_explicit(&f->error_code, code, memory_order_relaxed);
    uint8_t expected = (uint8_t)MB_FENCE_PENDING;
    if (!atomic_compare_exchange_strong_explicit(&f->state, &expected, (uint8_t)MB_FENCE_FAILED,
                                                 memory_order_acq_rel, memory_order_acquire)) {
        return false;
    }
    atomic_store_explicit(&f->timestamp_ns, now_ns, memory_order_release);
    return true;
}

void mb_fence_completer_core_drop(mb_fence_completer_core_t *MB_NONNULL comp, uint64_t now_ns) {
    mb_fence_core_t *f = comp->fence;
    if (f == nullptr) {
        return;
    }
    if (f->bug_skip_abandon_fail) {
        comp->fence = nullptr;
        return;
    }
    (void)mb_fence_core_fail(comp, MB_ECANCELED, now_ns);
}

enum mb_fence_state mb_fence_core_state(const mb_fence_core_t *MB_NONNULL f) {
    return (enum mb_fence_state)atomic_load_explicit(&f->state, memory_order_acquire);
}

mb_errno_t mb_fence_core_error(const mb_fence_core_t *MB_NONNULL f) {
    int32_t c = atomic_load_explicit(&f->error_code, memory_order_acquire);
    return (c != 0) ? (mb_errno_t){ .code = c } : MB_OK;
}

/* ---------------- Wound/Wait Multi-Buffer Lock Core ---------------- */

void mb_ww_ctx_init(mb_ww_ctx_t *MB_NONNULL ctx, uint64_t stamp, uint32_t holder_id) {
    ctx->stamp = stamp;
    ctx->holder_id = holder_id;
    ctx->acquired = 0U;
    ctx->contended = false;
}

void mb_ww_lock_core_init(mb_ww_lock_core_t *MB_NONNULL lk) {
    lk->locked = false;
    lk->owner_stamp = 0ULL;
    lk->owner_id = 0U;
    lk->bug_ignore_wound = false;
}

mb_errno_t mb_ww_lock_core_try(mb_ww_lock_core_t *MB_NONNULL lk, mb_ww_ctx_t *MB_NONNULL ctx) {
    if (!lk->locked) {
        lk->locked = true;
        lk->owner_stamp = ctx->stamp;
        lk->owner_id = ctx->holder_id;
        ctx->acquired++;
        return MB_OK;
    }
    if (lk->owner_id == ctx->holder_id && lk->owner_stamp == ctx->stamp) {
        return MB_EALREADY;
    }
    if (!lk->bug_ignore_wound && ctx->acquired > 0U && lk->owner_stamp < ctx->stamp) {
        ctx->contended = true;
        return MB_EDEADLK;
    }
    return MB_EBUSY;
}

void mb_ww_lock_core_unlock(mb_ww_lock_core_t *MB_NONNULL lk, mb_ww_ctx_t *MB_NONNULL ctx) {
    if (lk->locked && lk->owner_id == ctx->holder_id && lk->owner_stamp == ctx->stamp) {
        lk->locked = false;
        lk->owner_stamp = 0ULL;
        lk->owner_id = 0U;
        if (ctx->acquired > 0U) {
            ctx->acquired--;
        }
    }
}

/* ---------------- Display Component Aggregator ---------------- */

void mb_comp_agg_init(mb_comp_agg_t *MB_NONNULL agg) {
    memset(agg, 0, sizeof(*agg));
    agg->state = MB_COMP_WAITING;
}

mb_errno_t mb_comp_agg_require(mb_comp_agg_t *MB_NONNULL agg, const char *MB_NONNULL name,
                               uint8_t *MB_NULLABLE out_idx) {
    if (agg->count >= MB_COMP_MAX) {
        return MB_ENOSPC;
    }
    uint8_t idx = agg->count++;
    mb_comp_slot_t *s = &agg->slots[idx];
    size_t nl = strnlen(name, sizeof(s->name) - 1U);
    memcpy(s->name, name, nl);
    s->name[nl] = '\0';
    s->required = true;
    s->attached = false;
    agg->required_mask |= (uint8_t)(1U << idx);
    if (out_idx != nullptr) {
        *out_idx = idx;
    }
    return MB_OK;
}

bool mb_comp_agg_attach(mb_comp_agg_t *MB_NONNULL agg, uint8_t idx) {
    if (idx >= agg->count || agg->state == MB_COMP_TEARING) {
        return false;
    }
    agg->slots[idx].attached = true;
    agg->attached_mask |= (uint8_t)(1U << idx);
    if (agg->required_mask != 0U && (agg->attached_mask & agg->required_mask) == agg->required_mask &&
        agg->state != MB_COMP_BOUND) {
        agg->state = MB_COMP_BOUND;
        agg->bind_gen++;
        return true;
    }
    return false;
}

bool mb_comp_agg_begin_detach(mb_comp_agg_t *MB_NONNULL agg, uint8_t idx) {
    if (idx >= agg->count) {
        return false;
    }
    agg->slots[idx].attached = false;
    agg->attached_mask &= (uint8_t)~(1U << idx);
    if (agg->state == MB_COMP_BOUND) {
        agg->state = MB_COMP_TEARING;
        return true; /* caller must tear down aggregate before member frees */
    }
    return false;
}

void mb_comp_agg_finish_detach(mb_comp_agg_t *MB_NONNULL agg) {
    if (agg->state == MB_COMP_TEARING) {
        agg->state = MB_COMP_UNBOUND;
    }
}

bool mb_comp_agg_is_bound(const mb_comp_agg_t *MB_NONNULL agg) {
    return agg->state == MB_COMP_BOUND;
}

/* ---------------- Media Codec, NPU & Heterogeneous Thermal QoS ---------------- */

void mb_hetero_eval_qos(uint32_t group_budget_mw, uint32_t sustainable_mw, int32_t peak_temp_mc,
                        bool emergency, mb_hetero_qos_t *MB_NONNULL out) {
    memset(out, 0, sizeof(*out));
    if (emergency || peak_temp_mc >= 95000 || group_budget_mw <= 3500U) {
        out->tier = MB_QOS_EMERGENCY_CLAMP;
        out->fps_cap = 15U;
        out->pace_delay_us = 12000U;
        out->vpu_demand_pct = 25U;
        out->gpu_demand_pct = 25U;
        out->npu_demand_pct = 0U;
        return;
    }
    uint32_t ref_mw = (sustainable_mw > 0U) ? sustainable_mw : 15000U;
    if (peak_temp_mc >= 82000 || group_budget_mw * 100U <= ref_mw * 50U) {
        out->tier = MB_QOS_DEGRADED;
        out->fps_cap = 24U;
        out->pace_delay_us = 6000U;
        out->vpu_demand_pct = 45U;
        out->gpu_demand_pct = 45U;
        out->npu_demand_pct = 25U;
        return;
    }
    if (peak_temp_mc >= 72000 || group_budget_mw * 100U <= ref_mw * 80U) {
        out->tier = MB_QOS_PACED;
        out->fps_cap = 30U;
        out->pace_delay_us = 2500U;
        out->vpu_demand_pct = 65U;
        out->gpu_demand_pct = 65U;
        out->npu_demand_pct = 50U;
        return;
    }
    out->tier = MB_QOS_NOMINAL;
    out->fps_cap = 60U;
    out->pace_delay_us = 0U;
    out->vpu_demand_pct = 85U;
    out->gpu_demand_pct = 85U;
    out->npu_demand_pct = 75U;
}

mb_errno_t mb_media_validate_decode(uint32_t codec, uint32_t width, uint32_t height,
                                    uint32_t fourcc, uint32_t bitstream_bytes,
                                    uint64_t src_buf_bytes, uint64_t dst_buf_bytes) {
    switch (codec) {
    case MB_CODEC_H264:
    case MB_CODEC_HEVC:
    case MB_CODEC_AV1:
    case MB_CODEC_VP9:
        break;
    default:
        return MB_EINVAL;
    }
    if (width < 16U || height < 16U || width > 7680U || height > 4320U) {
        return MB_EINVAL;
    }
    if (bitstream_bytes == 0U || (uint64_t)bitstream_bytes > src_buf_bytes) {
        return MB_EINVAL;
    }
    if (fourcc != MB_FMT_NV12 && fourcc != MB_FMT_P010 && fourcc != MB_FMT_XRGB8888 &&
        fourcc != MB_FMT_ARGB8888) {
        return MB_EINVAL;
    }
    uint64_t need = 0ULL;
    mb_errno_t err = mb_format_validate_surface(fourcc, width, height, 0U, &need);
    if (mb_is_err(err)) {
        return err;
    }
    if (dst_buf_bytes < need) {
        return MB_EINVAL;
    }
    return MB_OK;
}

mb_errno_t mb_npu_validate_job(uint32_t op_code, uint32_t tensor_bytes, uint64_t in_buf_bytes,
                               uint64_t out_buf_bytes) {
    if (op_code < 1U || op_code > 3U) {
        return MB_EINVAL;
    }
    if (tensor_bytes == 0U || (uint64_t)tensor_bytes > in_buf_bytes ||
        (uint64_t)tensor_bytes > out_buf_bytes) {
        return MB_EINVAL;
    }
    return MB_OK;
}
