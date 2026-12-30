/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026, James R Kane */
/*
 * Track G1: UEFI GOP Firmware Framebuffer DRM Driver ("simpledrm").
 * Exposes /dev/dri/card0 immediately from loader.efi GOP metadata and yields
 * cleanly without flicker when a native display chain (e.g. sky1_dpu) adopts
 * scan-out (docs/lld/drm-core.md). Zero raw-boundary lines.
 */

#include <drivers/accel.h>
#include <mb/log.h>
#include <mb/mem.h>

typedef struct {
    mb_drm_dev_t drm;
    mb_lease_t *MB_NULLABLE lease;
    uint64_t fb_pa;
    uint64_t fb_size;
    uint32_t stride;
    bool active;
} fwfb_state_t;

static fwfb_state_t g_fwfb;

static void fwfb_lease_stop(mb_lease_t *MB_NONNULL lease, void *MB_NULLABLE state,
                            enum mb_end_cause cause) {
    (void)lease;
    (void)cause;
    fwfb_state_t *st = (fwfb_state_t *)state;
    if (st != nullptr) {
        st->active = false;
    }
}

static const mb_lease_ops_t g_fwfb_lease_ops = {
    .name = "simpledrm",
    .stop = fwfb_lease_stop,
};

static mb_errno_t fwfb_atomic_commit(mb_drm_dev_t *MB_NONNULL dev,
                                     const mb_kms_atomic_req_t *MB_NONNULL req,
                                     mb_buffer_t *MB_NULLABLE scanout_buf,
                                     mb_fence_t *MB_NULLABLE in_fence,
                                     mb_fence_t *MB_NULLABLE *MB_NULLABLE out_fence,
                                     mb_sleepable_t *MB_NONNULL ctx) MB_REQUIRES(ctx) {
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
    if (in_fence != nullptr) {
        err = mb_fence_wait(in_fence, 2000ULL, ctx);
        if (mb_is_err(err)) {
            mb_lease_leave(dev->lease);
            return err;
        }
    }
    if (scanout_buf != nullptr) {
        mb_buffer_record_handoff(scanout_buf, 0U, 0U);
    }
    atomic_fetch_add_explicit(&dev->commits, 1ULL, memory_order_relaxed);
    if (out_fence != nullptr) {
        err = mb_fence_create_signalled("simpledrm", out_fence);
    }
    mb_lease_leave(dev->lease);
    return err;
}

static const mb_drm_ops_t g_fwfb_drm_ops = {
    .atomic_commit = fwfb_atomic_commit,
    .gpu_submit = nullptr,
};

void mb_fwfb_init(bool has_gop, uint64_t fb_pa, uint64_t fb_size, uint32_t w, uint32_t h,
                  uint32_t stride) {
    memset(&g_fwfb, 0, sizeof(g_fwfb));
    if (mb_is_err(mb_lease_create("simpledrm0", nullptr, &g_fwfb_lease_ops, &g_fwfb.lease))) {
        return;
    }
    mb_lease_set_state(g_fwfb.lease, &g_fwfb);
    mb_lease_mark_live(g_fwfb.lease);

    g_fwfb.fb_pa = has_gop ? fb_pa : 0ULL;
    g_fwfb.fb_size = has_gop ? fb_size : (1920ULL * 1080ULL * 4ULL);
    g_fwfb.stride = (has_gop && stride > 0U) ? stride : 1920U;
    g_fwfb.active = true;

    mb_drm_dev_t *d = &g_fwfb.drm;
    d->has_card = true;
    d->has_render = false;
    d->card_minor = 0U;
    d->render_minor = UINT32_MAX;
    d->kind = MB_DRM_DEV_FWFB;
    d->caps = MB_DRM_CAP_MODESET | MB_DRM_CAP_PRIME | MB_DRM_CAP_ATOMIC;
    d->island_id = MB_ISLAND_NONE;
    memcpy(d->name, "simpledrm", 10U);
    memcpy(d->desc, "ModernBSD UEFI GOP Firmware Framebuffer", 40U);
    memcpy(d->busid, "platform:simple-framebuffer.0", 30U);
    d->mode_w = (has_gop && w > 0U) ? w : 1920U;
    d->mode_h = (has_gop && h > 0U) ? h : 1080U;
    d->refresh_mhz = 60000U;
    d->lease = g_fwfb.lease;
    d->ops = &g_fwfb_drm_ops;
    d->drv_priv = &g_fwfb;

    if (mb_is_ok(mb_accel_drm_register(d))) {
        mb_logf("  drm: simpledrm attached (%ux%u, gop=%s)\n", (unsigned int)d->mode_w,
                (unsigned int)d->mode_h, has_gop ? "yes" : "headless");
    }
}

void mb_fwfb_retire(void) {
    if (!g_fwfb.active) {
        return;
    }
    mb_accel_drm_unregister(&g_fwfb.drm);
    if (g_fwfb.lease != nullptr) {
        mb_lease_end(g_fwfb.lease, MB_END_ASKED);
        g_fwfb.lease = nullptr;
    }
    g_fwfb.active = false;
}
