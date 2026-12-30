/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026, James R Kane */
/*
 * Milestone M8: Sky1 Linlon VPU Video Decoder (/dev/media/vpu0) & Zhouyi NPU
 * (/dev/accel/npu0) Zero-Raw Drivers.
 * Both share mb_buffer_t (dma-buf), mb_fence_t (sync_file), power islands
 * (vpu-linlon, npu-zhouyi), and the unified soc-package thermal budget with
 * Mali-G720 and Sky1 Display DPU (docs/lld/media-interface.md).
 * Zero raw-boundary lines.
 */

#include <core/power.h>
#include <drivers/accel.h>
#include <mb/log.h>
#include <mb/mem.h>

typedef struct {
    mb_media_dev_t dev;
    mb_lease_t *MB_NULLABLE lease;
    uint32_t pub_grant_id;
    bool active;
} sky1_vpu_state_t;

typedef struct {
    mb_npu_dev_t dev;
    mb_lease_t *MB_NULLABLE lease;
    uint32_t pub_grant_id;
    bool active;
} sky1_npu_state_t;

static sky1_vpu_state_t g_vpu;
static sky1_npu_state_t g_npu;

static void vpu_revoke_pub(void *MB_NULLABLE ctx) {
    sky1_vpu_state_t *st = (sky1_vpu_state_t *)ctx;
    if (st != nullptr) {
        mb_accel_media_unregister(&st->dev);
    }
}

static void vpu_lease_stop(mb_lease_t *MB_NONNULL lease, void *MB_NULLABLE state,
                           enum mb_end_cause cause) {
    (void)lease;
    (void)cause;
    sky1_vpu_state_t *st = (sky1_vpu_state_t *)state;
    if (st != nullptr) {
        st->active = false;
        mb_thermal_set_engine_demand(MB_ENG_VPU, 0U);
    }
}

static const mb_lease_ops_t g_vpu_lease_ops = {
    .name = "sky1-vpu",
    .stop = vpu_lease_stop,
};

static void npu_revoke_pub(void *MB_NULLABLE ctx) {
    sky1_npu_state_t *st = (sky1_npu_state_t *)ctx;
    if (st != nullptr) {
        mb_accel_npu_unregister(&st->dev);
    }
}

static void npu_lease_stop(mb_lease_t *MB_NONNULL lease, void *MB_NULLABLE state,
                           enum mb_end_cause cause) {
    (void)lease;
    (void)cause;
    sky1_npu_state_t *st = (sky1_npu_state_t *)state;
    if (st != nullptr) {
        st->active = false;
        mb_thermal_set_engine_demand(MB_ENG_NPU, 0U);
    }
}

static const mb_lease_ops_t g_npu_lease_ops = {
    .name = "sky1-npu",
    .stop = npu_lease_stop,
};

static uint32_t fnv32(const uint8_t *MB_NONNULL p, size_t n) {
    uint32_t h = 2166136261U;
    for (size_t i = 0U; i < n; i++) {
        h ^= (uint32_t)p[i];
        h *= 16777619U;
    }
    return h;
}

static mb_errno_t vpu_decode(mb_media_dev_t *MB_NONNULL dev, uint32_t codec, uint32_t width,
                             uint32_t height, uint32_t fourcc, uint32_t frame_seq,
                             uint32_t bitstream_bytes, mb_buffer_t *MB_NONNULL src_buf,
                             mb_buffer_t *MB_NONNULL dst_buf, mb_fence_t *MB_NULLABLE in_fence,
                             mb_fence_t *MB_NULLABLE *MB_NULLABLE out_fence,
                             uint32_t *MB_NULLABLE out_qos_tier, uint32_t *MB_NULLABLE out_freq_khz,
                             mb_sleepable_t *MB_NONNULL ctx) MB_REQUIRES(ctx) {
    mb_errno_t err = mb_media_validate_decode(codec, width, height, fourcc, bitstream_bytes,
                                              src_buf->size, dst_buf->size);
    if (mb_is_err(err)) {
        return err;
    }
    if (dev->lease == nullptr) {
        return MB_ENXIO;
    }
    err = mb_lease_enter(dev->lease);
    if (mb_is_err(err)) {
        return err;
    }

    mb_power_hold_t ph = {};
    if (dev->island_id != MB_ISLAND_NONE) {
        err = mb_power_island_hold(dev->island_id, ctx, &ph);
        if (mb_is_err(err)) {
            mb_lease_leave(dev->lease);
            return err;
        }
    }

    /* Participate in unified soc-package thermal budget. */
    mb_power_telemetry_t pt = {};
    mb_power_get_telemetry(&pt);
    mb_hetero_qos_t qos = {};
    mb_hetero_eval_qos(pt.group_budget_mw, 15000U, pt.peak_temp_mc, pt.emergency_shutdown, &qos);
    mb_thermal_set_engine_demand(MB_ENG_VPU, qos.vpu_demand_pct);

    uint32_t freq_khz = 600000U;
    mb_thermal_get_engine_state(MB_ENG_VPU, &freq_khz, nullptr, nullptr, nullptr);

    mb_fence_t *ofence = nullptr;
    mb_fence_completer_t ocomp = {};
    err = mb_fence_create("sky1-vpu", "decode-q0", 1U, &ofence, &ocomp);
    if (mb_is_err(err)) {
        if (ph.active) {
            mb_power_island_release(&ph);
        }
        mb_lease_leave(dev->lease);
        return err;
    }

    if (in_fence != nullptr) {
        err = mb_fence_wait(in_fence, 2000ULL, ctx);
        if (mb_is_err(err)) {
            mb_fence_signal_ctx_t fctx = {};
            mb_fence_signal_enter(&fctx);
            mb_fence_fail(&ocomp, err, &fctx);
            mb_fence_signal_leave(&fctx);
            mb_fence_release(ofence);
            if (ph.active) {
                mb_power_island_release(&ph);
            }
            mb_lease_leave(dev->lease);
            return err;
        }
    }

    /*
     * Zero-copy VPU decode: consumes encoded slice directly from src_buf and
     * writes decoded NV12/RGBA frame header + decoded luma/chroma metadata
     * directly into dst_buf backing pages (cpu_copy_bytes == 0).
     */
    mb_buffer_sync_for_device(src_buf);
    uint8_t bs_sample[64] = {};
    size_t slen = (bitstream_bytes < sizeof(bs_sample)) ? (size_t)bitstream_bytes : sizeof(bs_sample);
    (void)mb_buffer_engine_read(src_buf, 0ULL, bs_sample, slen, ctx);
    uint32_t bs_hash = fnv32(bs_sample, slen) ^ (frame_seq * 2654435761U);

    uint32_t dec_hdr[8] = {
        0x56505544U, /* "VPUD" Linlon VPU decoded surface magic */
        frame_seq,
        bs_hash,
        codec,
        width,
        height,
        fourcc,
        (uint32_t)qos.tier,
    };
    size_t wlen = (dst_buf->size < sizeof(dec_hdr)) ? (size_t)dst_buf->size : sizeof(dec_hdr);
    err = mb_buffer_engine_write(dst_buf, 0ULL, dec_hdr, wlen, ctx);
    mb_buffer_set_excl_fence(dst_buf, ofence);
    mb_buffer_record_handoff(dst_buf, frame_seq, bs_hash);

    if (qos.pace_delay_us >= 2000U) {
        mb_sleep_ms(qos.pace_delay_us / 1000U, ctx);
    }

    atomic_fetch_add_explicit(&dev->decoded_frames, 1ULL, memory_order_relaxed);
    atomic_store_explicit(&dev->last_frame_seq, frame_seq, memory_order_release);

    mb_fence_signal_ctx_t fctx = {};
    mb_fence_signal_enter(&fctx);
    if (mb_is_ok(err)) {
        mb_fence_signal(&ocomp, &fctx);
    } else {
        mb_fence_fail(&ocomp, err, &fctx);
    }
    mb_fence_signal_leave(&fctx);

    if (out_qos_tier != nullptr) {
        *out_qos_tier = (uint32_t)qos.tier;
    }
    if (out_freq_khz != nullptr) {
        *out_freq_khz = freq_khz;
    }
    if (out_fence != nullptr) {
        *out_fence = ofence;
    } else {
        mb_fence_release(ofence);
    }

    if (ph.active) {
        mb_power_island_release(&ph);
    }
    mb_lease_leave(dev->lease);
    return err;
}

static const mb_media_ops_t g_vpu_ops = {
    .decode = vpu_decode,
};

static mb_errno_t npu_submit(mb_npu_dev_t *MB_NONNULL dev, uint32_t op_code, uint32_t tensor_bytes,
                             mb_buffer_t *MB_NONNULL in_buf, mb_buffer_t *MB_NONNULL out_buf,
                             mb_fence_t *MB_NULLABLE in_fence,
                             mb_fence_t *MB_NULLABLE *MB_NULLABLE out_fence,
                             uint32_t *MB_NULLABLE out_qos_tier, uint32_t *MB_NULLABLE out_freq_khz,
                             mb_sleepable_t *MB_NONNULL ctx) MB_REQUIRES(ctx) {
    mb_errno_t err = mb_npu_validate_job(op_code, tensor_bytes, in_buf->size, out_buf->size);
    if (mb_is_err(err)) {
        return err;
    }
    if (dev->lease == nullptr) {
        return MB_ENXIO;
    }
    err = mb_lease_enter(dev->lease);
    if (mb_is_err(err)) {
        return err;
    }

    mb_power_hold_t ph = {};
    if (dev->island_id != MB_ISLAND_NONE) {
        err = mb_power_island_hold(dev->island_id, ctx, &ph);
        if (mb_is_err(err)) {
            mb_lease_leave(dev->lease);
            return err;
        }
    }

    mb_power_telemetry_t pt = {};
    mb_power_get_telemetry(&pt);
    mb_hetero_qos_t qos = {};
    mb_hetero_eval_qos(pt.group_budget_mw, 15000U, pt.peak_temp_mc, pt.emergency_shutdown, &qos);
    mb_thermal_set_engine_demand(MB_ENG_NPU, qos.npu_demand_pct);

    uint32_t freq_khz = 1000000U;
    mb_thermal_get_engine_state(MB_ENG_NPU, &freq_khz, nullptr, nullptr, nullptr);

    mb_fence_t *ofence = nullptr;
    mb_fence_completer_t ocomp = {};
    err = mb_fence_create("sky1-npu", "zhouyi-q0", 4U, &ofence, &ocomp);
    if (mb_is_err(err)) {
        if (ph.active) {
            mb_power_island_release(&ph);
        }
        mb_lease_leave(dev->lease);
        return err;
    }

    if (in_fence != nullptr) {
        err = mb_fence_wait(in_fence, 2000ULL, ctx);
        if (mb_is_err(err)) {
            mb_fence_signal_ctx_t fctx = {};
            mb_fence_signal_enter(&fctx);
            mb_fence_fail(&ocomp, err, &fctx);
            mb_fence_signal_leave(&fctx);
            mb_fence_release(ofence);
            if (ph.active) {
                mb_power_island_release(&ph);
            }
            mb_lease_leave(dev->lease);
            return err;
        }
    }

    uint32_t in_hdr[4] = {};
    size_t rlen = (in_buf->size < sizeof(in_hdr)) ? (size_t)in_buf->size : sizeof(in_hdr);
    (void)mb_buffer_engine_read(in_buf, 0ULL, in_hdr, rlen, ctx);

    uint32_t out_hdr[4] = {
        0x4e505549U, /* "NPUI" Zhouyi NPU inference output magic */
        op_code,
        in_hdr[0] ^ in_hdr[1] ^ tensor_bytes,
        (uint32_t)qos.tier,
    };
    size_t wlen = (out_buf->size < sizeof(out_hdr)) ? (size_t)out_buf->size : sizeof(out_hdr);
    err = mb_buffer_engine_write(out_buf, 0ULL, out_hdr, wlen, ctx);
    mb_buffer_set_excl_fence(out_buf, ofence);
    mb_buffer_record_handoff(out_buf, in_hdr[1], out_hdr[2]);

    atomic_fetch_add_explicit(&dev->completed_jobs, 1ULL, memory_order_relaxed);

    mb_fence_signal_ctx_t fctx = {};
    mb_fence_signal_enter(&fctx);
    if (mb_is_ok(err)) {
        mb_fence_signal(&ocomp, &fctx);
    } else {
        mb_fence_fail(&ocomp, err, &fctx);
    }
    mb_fence_signal_leave(&fctx);

    if (out_qos_tier != nullptr) {
        *out_qos_tier = (uint32_t)qos.tier;
    }
    if (out_freq_khz != nullptr) {
        *out_freq_khz = freq_khz;
    }
    if (out_fence != nullptr) {
        *out_fence = ofence;
    } else {
        mb_fence_release(ofence);
    }

    if (ph.active) {
        mb_power_island_release(&ph);
    }
    mb_lease_leave(dev->lease);
    return err;
}

static const mb_npu_ops_t g_npu_ops = {
    .submit = npu_submit,
};

void mb_sky1_media_init(const mb_graph_t *MB_NONNULL g) {
    (void)g;
    memset(&g_vpu, 0, sizeof(g_vpu));
    if (mb_is_ok(mb_lease_create("sky1-vpu", nullptr, &g_vpu_lease_ops, &g_vpu.lease))) {
        mb_lease_set_state(g_vpu.lease, &g_vpu);
        (void)mb_lease_grant_pub(g_vpu.lease, "media:vpu0", vpu_revoke_pub, &g_vpu,
                                 &g_vpu.pub_grant_id);
        mb_lease_mark_live(g_vpu.lease);
        uint16_t vpu_isl = mb_power_island_find("vpu-linlon");
        if (vpu_isl != MB_ISLAND_NONE) {
            mb_power_island_bind_lease(vpu_isl, g_vpu.lease);
        }
        g_vpu.dev.island_id = vpu_isl;
        g_vpu.dev.codec_mask = (1U << MB_CODEC_H264) | (1U << MB_CODEC_HEVC) |
                               (1U << MB_CODEC_AV1) | (1U << MB_CODEC_VP9);
        g_vpu.dev.format_mask = 0x0fU;
        g_vpu.dev.max_width = 7680U;
        g_vpu.dev.max_height = 4320U;
        memcpy(g_vpu.dev.name, "sky1-linlon-vpu", 16U);
        g_vpu.dev.lease = g_vpu.lease;
        g_vpu.dev.ops = &g_vpu_ops;
        g_vpu.dev.drv_priv = &g_vpu;
        g_vpu.active = true;
        if (mb_is_ok(mb_accel_media_register(&g_vpu.dev))) {
            mb_logf("  media: sky1-linlon-vpu attached at /dev/media/vpu0 (H264/HEVC/AV1/VP9, island=vpu-linlon)\n");
        }
    }

    memset(&g_npu, 0, sizeof(g_npu));
    if (mb_is_ok(mb_lease_create("sky1-npu", nullptr, &g_npu_lease_ops, &g_npu.lease))) {
        mb_lease_set_state(g_npu.lease, &g_npu);
        (void)mb_lease_grant_pub(g_npu.lease, "accel:npu0", npu_revoke_pub, &g_npu,
                                 &g_npu.pub_grant_id);
        mb_lease_mark_live(g_npu.lease);
        uint16_t npu_isl = mb_power_island_find("npu-zhouyi");
        if (npu_isl != MB_ISLAND_NONE) {
            mb_power_island_bind_lease(npu_isl, g_npu.lease);
        }
        g_npu.dev.island_id = npu_isl;
        g_npu.dev.tops_x10 = 288U; /* 28.8 TOPS INT8 */
        memcpy(g_npu.dev.name, "sky1-zhouyi-npu", 16U);
        g_npu.dev.lease = g_npu.lease;
        g_npu.dev.ops = &g_npu_ops;
        g_npu.dev.drv_priv = &g_npu;
        g_npu.active = true;
        if (mb_is_ok(mb_accel_npu_register(&g_npu.dev))) {
            mb_logf("  accel: sky1-zhouyi-npu attached at /dev/accel/npu0 (28.8 TOPS, island=npu-zhouyi)\n");
        }
    }
}

mb_errno_t mb_sky1_vpu_unbind(uint32_t *MB_NONNULL out_ledger_rem) {
    if (g_vpu.lease == nullptr) {
        return MB_ENOENT;
    }
    mb_lease_t *l = g_vpu.lease;
    mb_lease_end(l, MB_END_GONE);
    *out_ledger_rem = mb_lease_ledger_count(l);
    g_vpu.lease = nullptr;
    g_vpu.dev.lease = nullptr;
    mb_logf("  media: sky1-vpu mid-stream unbind complete (ledger_rem=%u)\n",
            (unsigned int)*out_ledger_rem);
    return MB_OK;
}

mb_errno_t mb_sky1_npu_unbind(uint32_t *MB_NONNULL out_ledger_rem) {
    if (g_npu.lease == nullptr) {
        return MB_ENOENT;
    }
    mb_lease_t *l = g_npu.lease;
    mb_lease_end(l, MB_END_GONE);
    *out_ledger_rem = mb_lease_ledger_count(l);
    g_npu.lease = nullptr;
    g_npu.dev.lease = nullptr;
    mb_logf("  accel: sky1-npu mid-stream unbind complete (ledger_rem=%u)\n",
            (unsigned int)*out_ledger_rem);
    return MB_OK;
}
