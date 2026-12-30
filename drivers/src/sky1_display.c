/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026, James R Kane */
/*
 * Track G3: Sky1 Display Chain (Linlon DPU + DP TX + USB-C PHY + Panel +
 * Backlight) with machine-graph component aggregation, seamless UEFI GOP
 * hand-over, fence-synchronized zero-copy atomic scan-out, power island
 * management (display-dpu), and clean mid-stream component detach
 * (docs/lld/display-chain.md). Zero raw-boundary lines.
 */

#include <core/power.h>
#include <drivers/accel.h>
#include <mb/log.h>
#include <mb/mem.h>

typedef struct {
    mb_drm_dev_t drm;
    mb_lease_t *MB_NULLABLE lease;
    mb_spinlock_t lock;
    mb_comp_agg_t agg MB_GUARDED_BY(lock);
    uint8_t idx_dpu;
    uint8_t idx_dptx;
    uint8_t idx_phy;
    uint8_t idx_panel;
    uint8_t idx_backlight;
    mb_dp_link_cfg_t dp_link;
    mb_buffer_t *MB_NULLABLE active_scanout MB_GUARDED_BY(lock);
    uint32_t pub_grant_id;
    bool active;
} sky1_disp_state_t;

static sky1_disp_state_t g_sky1_disp;

static void sky1_disp_revoke_pub(void *MB_NULLABLE ctx) {
    sky1_disp_state_t *st = (sky1_disp_state_t *)ctx;
    if (st != nullptr) {
        mb_accel_drm_unregister(&st->drm);
    }
}

static void sky1_disp_lease_stop(mb_lease_t *MB_NONNULL lease, void *MB_NULLABLE state,
                                 enum mb_end_cause cause) MB_REQUIRES(!&g_sky1_disp.lock) {
    (void)lease;
    (void)cause;
    sky1_disp_state_t *st = (sky1_disp_state_t *)state;
    if (st == nullptr) {
        return;
    }
    mb_buffer_t *old = nullptr;
    mb_spin_lock(&st->lock);
    st->active = false;
    old = st->active_scanout;
    st->active_scanout = nullptr;
    (void)mb_comp_agg_begin_detach(&st->agg, st->idx_dptx);
    mb_comp_agg_finish_detach(&st->agg);
    mb_spin_unlock(&st->lock);
    if (old != nullptr) {
        mb_buffer_release(old);
    }
}

static const mb_lease_ops_t g_sky1_disp_lease_ops = {
    .name = "sky1-display",
    .stop = sky1_disp_lease_stop,
};

static uint32_t read_scanout_sig(mb_buffer_t *MB_NONNULL buf, mb_sleepable_t *MB_NONNULL ctx)
    MB_REQUIRES(ctx) {
    uint32_t hdr[4] = {};
    if (buf->size >= sizeof(hdr) && mb_is_ok(mb_buffer_engine_read(buf, 0ULL, hdr, sizeof(hdr), ctx))) {
        return hdr[0] ^ hdr[1] ^ hdr[2] ^ hdr[3];
    }
    return 0U;
}

static mb_errno_t sky1_disp_atomic_commit(mb_drm_dev_t *MB_NONNULL dev,
                                          const mb_kms_atomic_req_t *MB_NONNULL req,
                                          mb_buffer_t *MB_NULLABLE scanout_buf,
                                          mb_fence_t *MB_NULLABLE in_fence,
                                          mb_fence_t *MB_NULLABLE *MB_NULLABLE out_fence,
                                          mb_sleepable_t *MB_NONNULL ctx)
    MB_REQUIRES(ctx) MB_REQUIRES(!&g_sky1_disp.lock) {
    /* 1. Validate atomic state via pure lib/accel check before touching hardware. */
    mb_errno_t err = mb_kms_atomic_check(req);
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

    sky1_disp_state_t *st = (sky1_disp_state_t *)dev->drv_priv;
    mb_spin_lock(&st->lock);
    bool bound = mb_comp_agg_is_bound(&st->agg);
    mb_spin_unlock(&st->lock);
    if (!bound) {
        mb_lease_leave(dev->lease);
        return MB_ENXIO;
    }

    /* 2. Acquire display-dpu power island hold. */
    mb_power_hold_t ph = {};
    if (dev->island_id != MB_ISLAND_NONE) {
        err = mb_power_island_hold(dev->island_id, ctx, &ph);
        if (mb_is_err(err)) {
            mb_lease_leave(dev->lease);
            return err;
        }
    }

    /* 3. Create vblank out-fence completer (auto-fails on any error exit). */
    mb_fence_t *vfence = nullptr;
    mb_fence_completer_t vcomp = {};
    err = mb_fence_create("sky1_dpu", "vblank", 3U, &vfence, &vcomp);
    if (mb_is_err(err)) {
        if (ph.active) {
            mb_power_island_release(&ph);
        }
        mb_lease_leave(dev->lease);
        return err;
    }

    /* 4. Wait for upstream GPU/VPU in_fence before latching scan-out buffer. */
    if (in_fence != nullptr) {
        err = mb_fence_wait(in_fence, 2000ULL, ctx);
        if (mb_is_err(err)) {
            mb_fence_signal_ctx_t fctx = {};
            mb_fence_signal_enter(&fctx);
            mb_fence_fail(&vcomp, err, &fctx);
            mb_fence_signal_leave(&fctx);
            mb_fence_release(vfence);
            if (ph.active) {
                mb_power_island_release(&ph);
            }
            mb_lease_leave(dev->lease);
            return err;
        }
    }

    /* 5. Zero-copy scan-out latch of the shared mb_buffer_t. */
    if (!req->test_only && scanout_buf != nullptr) {
        mb_buffer_sync_for_device(scanout_buf);
        uint32_t sig = read_scanout_sig(scanout_buf, ctx);
        mb_buffer_retain(scanout_buf);
        mb_buffer_t *prev = nullptr;
        mb_spin_lock(&st->lock);
        prev = st->active_scanout;
        st->active_scanout = scanout_buf;
        mb_spin_unlock(&st->lock);
        if (prev != nullptr) {
            mb_buffer_release(prev);
        }
        mb_spin_lock(&scanout_buf->lock);
        uint32_t fseq = scanout_buf->last_frame_seq;
        mb_spin_unlock(&scanout_buf->lock);
        mb_buffer_record_handoff(scanout_buf, fseq, sig);
        atomic_store_explicit(&dev->last_frame_seq, fseq, memory_order_release);
        atomic_store_explicit(&dev->last_crc32, sig, memory_order_release);
    }

    atomic_fetch_add_explicit(&dev->commits, 1ULL, memory_order_relaxed);

    /* 6. Signal vblank fence under mb_fence_signal_ctx_t (never sleeps). */
    mb_fence_signal_ctx_t fctx = {};
    mb_fence_signal_enter(&fctx);
    mb_fence_signal(&vcomp, &fctx);
    mb_fence_signal_leave(&fctx);

    if (out_fence != nullptr) {
        *out_fence = vfence;
    } else {
        mb_fence_release(vfence);
    }

    if (ph.active) {
        mb_power_island_release(&ph);
    }
    mb_lease_leave(dev->lease);
    return MB_OK;
}

static const mb_drm_ops_t g_sky1_disp_drm_ops = {
    .atomic_commit = sky1_disp_atomic_commit,
    .gpu_submit = nullptr,
};

void mb_sky1_display_init(const mb_graph_t *MB_NONNULL g) MB_REQUIRES(!&g_sky1_disp.lock) {
    (void)g;
    memset(&g_sky1_disp, 0, sizeof(g_sky1_disp));
    mb_spin_init_rank(&g_sky1_disp.lock, MB_RANK_GPU);

    if (mb_is_err(mb_lease_create("sky1-display", nullptr, &g_sky1_disp_lease_ops,
                                  &g_sky1_disp.lease))) {
        return;
    }
    mb_lease_set_state(g_sky1_disp.lease, &g_sky1_disp);

    /* Calculate DP link configuration for 1920x1080@60Hz (148.5 MHz, 24 bpp). */
    (void)mb_dp_calc_link(148500U, 24U, 4U, 8100U, &g_sky1_disp.dp_link);

    /* Aggregate all 5 Sky1 display pipeline components before publishing DRM card0. */
    mb_spin_lock(&g_sky1_disp.lock);
    mb_comp_agg_init(&g_sky1_disp.agg);
    (void)mb_comp_agg_require(&g_sky1_disp.agg, "sky1-dpu", &g_sky1_disp.idx_dpu);
    (void)mb_comp_agg_require(&g_sky1_disp.agg, "sky1-dptx", &g_sky1_disp.idx_dptx);
    (void)mb_comp_agg_require(&g_sky1_disp.agg, "sky1-phy", &g_sky1_disp.idx_phy);
    (void)mb_comp_agg_require(&g_sky1_disp.agg, "sky1-panel", &g_sky1_disp.idx_panel);
    (void)mb_comp_agg_require(&g_sky1_disp.agg, "sky1-backlight", &g_sky1_disp.idx_backlight);
    (void)mb_comp_agg_attach(&g_sky1_disp.agg, g_sky1_disp.idx_dpu);
    (void)mb_comp_agg_attach(&g_sky1_disp.agg, g_sky1_disp.idx_dptx);
    (void)mb_comp_agg_attach(&g_sky1_disp.agg, g_sky1_disp.idx_phy);
    (void)mb_comp_agg_attach(&g_sky1_disp.agg, g_sky1_disp.idx_panel);
    bool all_bound = mb_comp_agg_attach(&g_sky1_disp.agg, g_sky1_disp.idx_backlight);
    mb_spin_unlock(&g_sky1_disp.lock);

    if (!all_bound) {
        mb_lease_end(g_sky1_disp.lease, MB_END_FAILED);
        g_sky1_disp.lease = nullptr;
        return;
    }

    /* Adopt UEFI GOP scan-out cleanly and retire simpledrm. */
    mb_accel_drm_handover_fwfb("sky1_dpu");

    (void)mb_lease_grant_pub(g_sky1_disp.lease, "drm:card0", sky1_disp_revoke_pub, &g_sky1_disp,
                             &g_sky1_disp.pub_grant_id);
    mb_lease_mark_live(g_sky1_disp.lease);
    uint16_t disp_isl = mb_power_island_find("display-dpu");
    if (disp_isl != MB_ISLAND_NONE) {
        mb_power_island_bind_lease(disp_isl, g_sky1_disp.lease);
    }

    mb_drm_dev_t *d = &g_sky1_disp.drm;
    d->has_card = true;
    d->has_render = false;
    d->card_minor = 0U;
    d->render_minor = UINT32_MAX;
    d->kind = MB_DRM_DEV_DISPLAY;
    d->caps = MB_DRM_CAP_MODESET | MB_DRM_CAP_PRIME | MB_DRM_CAP_SYNCOBJ | MB_DRM_CAP_ATOMIC;
    d->island_id = disp_isl;
    memcpy(d->name, "sky1_dpu", 9U);
    memcpy(d->desc, "CIX Sky1 Linlon DPU + DP TX Display Chain", 42U);
    memcpy(d->busid, "platform:sky1-display.0", 24U);
    d->mode_w = 1920U;
    d->mode_h = 1080U;
    d->refresh_mhz = 60000U;
    d->lease = g_sky1_disp.lease;
    d->ops = &g_sky1_disp_drm_ops;
    d->drv_priv = &g_sky1_disp;
    g_sky1_disp.active = true;

    if (mb_is_ok(mb_accel_drm_register(d))) {
        mb_logf("  drm: sky1_dpu display chain bound (5/5 components, DP %uL@%uMbps, card0)\n",
                (unsigned int)g_sky1_disp.dp_link.lanes,
                (unsigned int)g_sky1_disp.dp_link.link_rate_mbps);
    }
}

mb_errno_t mb_sky1_display_unbind(uint32_t *MB_NONNULL out_ledger_rem) {
    if (g_sky1_disp.lease == nullptr) {
        return MB_ENOENT;
    }
    mb_lease_t *l = g_sky1_disp.lease;
    mb_lease_end(l, MB_END_GONE);
    *out_ledger_rem = mb_lease_ledger_count(l);
    g_sky1_disp.lease = nullptr;
    g_sky1_disp.drm.lease = nullptr;
    mb_logf("  drm: sky1_dpu mid-stream unbind complete (ledger_rem=%u)\n",
            (unsigned int)*out_ledger_rem);
    return MB_OK;
}
