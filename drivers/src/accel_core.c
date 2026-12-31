/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026, James R Kane */
/*
 * Layer 4 Accelerator Driver Registry, Telemetry, and Mid-Stream Unbind
 * Coordinator. Zero raw-boundary lines.
 */

#include <core/power.h>
#include <core/sysctl.h>
#include <drivers/accel.h>
#include <mb/log.h>
#include <mb/mem.h>
#include <stdatomic.h>

constexpr size_t ACCEL_MAX_DRM = 16U;
constexpr size_t ACCEL_MAX_MEDIA = 4U;
constexpr size_t ACCEL_MAX_NPU = 4U;

static mb_spinlock_t g_reg_lock = MB_SPINLOCK_INIT_RANK(MB_RANK_GPU);
static mb_drm_dev_t *MB_NULLABLE g_drm_devs[ACCEL_MAX_DRM] MB_GUARDED_BY(g_reg_lock);
static mb_media_dev_t *MB_NULLABLE g_media_devs[ACCEL_MAX_MEDIA] MB_GUARDED_BY(g_reg_lock);
static mb_npu_dev_t *MB_NULLABLE g_npu_devs[ACCEL_MAX_NPU] MB_GUARDED_BY(g_reg_lock);
static uint32_t g_next_card_minor MB_GUARDED_BY(g_reg_lock) = 0U;
static uint32_t g_next_render_minor MB_GUARDED_BY(g_reg_lock) = 128U;
static atomic_bool g_fwfb_handed_over = false;
static atomic_bool g_vt_master_active = true;
static atomic_uint_least32_t g_last_unbind_ledger = 0U;
static mb_fw_file_read_fn_t MB_NULLABLE g_fw_reader = nullptr;

void mb_accel_set_fw_reader(mb_fw_file_read_fn_t MB_NULLABLE fn) {
    g_fw_reader = fn;
}

mb_errno_t mb_accel_read_firmware(const char *MB_NONNULL rel_path,
                                  uint8_t *MB_NULLABLE *MB_NONNULL out_buf,
                                  size_t *MB_NONNULL out_len, mb_sleepable_t *MB_NONNULL ctx)
    MB_REQUIRES(ctx) {
    if (g_fw_reader == nullptr) {
        *out_buf = nullptr;
        *out_len = 0U;
        return MB_ENOENT;
    }
    return g_fw_reader(rel_path, out_buf, out_len, ctx);
}

enum {
    DRM_SYSCTL_NAME = 0,
    DRM_SYSCTL_BUSID = 1,
    DRM_SYSCTL_MODESETTING = 2,
};

static mb_errno_t drm_sysctl_handler(void *MB_NULLABLE opaque, uint32_t arg,
                                     mb_sysctl_req_t *MB_NONNULL req,
                                     mb_sleepable_t *MB_NONNULL ctx) {
    (void)ctx;
    const mb_drm_dev_t *dev = (const mb_drm_dev_t *)opaque;
    if (dev == nullptr || !dev->active) {
        return MB_ENXIO;
    }
    switch (arg) {
    case DRM_SYSCTL_NAME:
        return mb_sysctl_out_str(req, dev->name);
    case DRM_SYSCTL_BUSID:
        return mb_sysctl_out_str(req, dev->busid);
    case DRM_SYSCTL_MODESETTING:
        return mb_sysctl_out_i32(req, dev->has_card ? 1 : 0);
    default:
        return MB_ENOENT;
    }
}

static uint32_t drm_alloc_card_minor_locked(void) MB_REQUIRES(g_reg_lock) {
    for (uint32_t m = 0U; m < 64U; m++) {
        bool used = false;
        for (size_t j = 0U; j < ACCEL_MAX_DRM; j++) {
            if (g_drm_devs[j] != nullptr && g_drm_devs[j]->active && g_drm_devs[j]->has_card &&
                g_drm_devs[j]->card_minor == m) {
                used = true;
                break;
            }
        }
        if (!used) {
            if (m >= g_next_card_minor) {
                g_next_card_minor = m + 1U;
            }
            return m;
        }
    }
    return g_next_card_minor++;
}

static uint32_t drm_alloc_render_minor_locked(void) MB_REQUIRES(g_reg_lock) {
    for (uint32_t m = 128U; m < 192U; m++) {
        bool used = false;
        for (size_t j = 0U; j < ACCEL_MAX_DRM; j++) {
            if (g_drm_devs[j] != nullptr && g_drm_devs[j]->active && g_drm_devs[j]->has_render &&
                g_drm_devs[j]->render_minor == m) {
                used = true;
                break;
            }
        }
        if (!used) {
            if (m >= g_next_render_minor) {
                g_next_render_minor = m + 1U;
            }
            return m;
        }
    }
    return g_next_render_minor++;
}

mb_errno_t mb_accel_drm_register(mb_drm_dev_t *MB_NONNULL dev) MB_REQUIRES(!&g_reg_lock) {
    size_t slot = ACCEL_MAX_DRM;
    mb_spin_lock(&g_reg_lock);
    for (size_t i = 0U; i < ACCEL_MAX_DRM; i++) {
        if (g_drm_devs[i] == nullptr) {
            if (dev->has_card) {
                if (dev->card_minor == UINT32_MAX) {
                    dev->card_minor = drm_alloc_card_minor_locked();
                } else if (dev->card_minor >= g_next_card_minor) {
                    g_next_card_minor = dev->card_minor + 1U;
                }
            }
            if (dev->has_render) {
                if (dev->render_minor == UINT32_MAX) {
                    dev->render_minor = drm_alloc_render_minor_locked();
                } else if (dev->render_minor >= g_next_render_minor) {
                    g_next_render_minor = dev->render_minor + 1U;
                }
            }
            dev->active = true;
            g_drm_devs[i] = dev;
            slot = i;
            break;
        }
    }
    mb_spin_unlock(&g_reg_lock);
    if (slot == ACCEL_MAX_DRM) {
        return MB_ENOSPC;
    }

    char sname[MB_SYSCTL_NAME_MAX];
    (void)mb_snprintf(sname, sizeof(sname), "hw.dri.%u.name", (unsigned int)slot);
    mb_sysctl_desc_t d_name = {
        .name = sname,
        .descr = "DRM device driver name",
        .type = MB_SYSCTL_STRING,
        .flags = MB_SYSCTL_RD,
        .handler = drm_sysctl_handler,
        .opaque = dev,
        .arg = DRM_SYSCTL_NAME,
        .lease = dev->lease,
    };
    (void)mb_sysctl_register(&d_name, nullptr);

    (void)mb_snprintf(sname, sizeof(sname), "hw.dri.%u.busid", (unsigned int)slot);
    mb_sysctl_desc_t d_bus = {
        .name = sname,
        .descr = "DRM device bus identifier",
        .type = MB_SYSCTL_STRING,
        .flags = MB_SYSCTL_RD,
        .handler = drm_sysctl_handler,
        .opaque = dev,
        .arg = DRM_SYSCTL_BUSID,
        .lease = dev->lease,
    };
    (void)mb_sysctl_register(&d_bus, nullptr);

    (void)mb_snprintf(sname, sizeof(sname), "hw.dri.%u.modesetting", (unsigned int)slot);
    mb_sysctl_desc_t d_ms = {
        .name = sname,
        .descr = "DRM device KMS modesetting enabled",
        .type = MB_SYSCTL_INT,
        .flags = MB_SYSCTL_RD,
        .handler = drm_sysctl_handler,
        .opaque = dev,
        .arg = DRM_SYSCTL_MODESETTING,
        .lease = dev->lease,
    };
    (void)mb_sysctl_register(&d_ms, nullptr);
    return MB_OK;
}

void mb_accel_drm_unregister(mb_drm_dev_t *MB_NONNULL dev) MB_REQUIRES(!&g_reg_lock) {
    mb_sysctl_unregister_owner(dev);
    mb_spin_lock(&g_reg_lock);
    for (size_t i = 0U; i < ACCEL_MAX_DRM; i++) {
        if (g_drm_devs[i] == dev) {
            g_drm_devs[i] = nullptr;
            dev->active = false;
            break;
        }
    }
    mb_spin_unlock(&g_reg_lock);
}

size_t mb_accel_drm_count(void) MB_REQUIRES(!&g_reg_lock) {
    size_t n = 0U;
    mb_spin_lock(&g_reg_lock);
    for (size_t i = 0U; i < ACCEL_MAX_DRM; i++) {
        if (g_drm_devs[i] != nullptr && g_drm_devs[i]->active) {
            n++;
        }
    }
    mb_spin_unlock(&g_reg_lock);
    return n;
}

mb_drm_dev_t *MB_NULLABLE mb_accel_drm_get(size_t idx) MB_REQUIRES(!&g_reg_lock) {
    mb_drm_dev_t *found = nullptr;
    size_t seen = 0U;
    mb_spin_lock(&g_reg_lock);
    for (size_t i = 0U; i < ACCEL_MAX_DRM; i++) {
        if (g_drm_devs[i] != nullptr && g_drm_devs[i]->active) {
            if (seen == idx) {
                found = g_drm_devs[i];
                break;
            }
            seen++;
        }
    }
    mb_spin_unlock(&g_reg_lock);
    return found;
}

mb_drm_dev_t *MB_NULLABLE mb_accel_drm_find_card(uint32_t card_minor) MB_REQUIRES(!&g_reg_lock) {
    mb_drm_dev_t *found = nullptr;
    mb_spin_lock(&g_reg_lock);
    for (size_t i = 0U; i < ACCEL_MAX_DRM; i++) {
        mb_drm_dev_t *d = g_drm_devs[i];
        if (d != nullptr && d->active && d->has_card && d->card_minor == card_minor) {
            found = d;
            break;
        }
    }
    mb_spin_unlock(&g_reg_lock);
    return found;
}

mb_drm_dev_t *MB_NULLABLE mb_accel_drm_find_render(uint32_t render_minor)
    MB_REQUIRES(!&g_reg_lock) {
    mb_drm_dev_t *found = nullptr;
    mb_spin_lock(&g_reg_lock);
    for (size_t i = 0U; i < ACCEL_MAX_DRM; i++) {
        mb_drm_dev_t *d = g_drm_devs[i];
        if (d != nullptr && d->active && d->has_render && d->render_minor == render_minor) {
            found = d;
            break;
        }
    }
    mb_spin_unlock(&g_reg_lock);
    return found;
}

void mb_accel_drm_handover_fwfb(const char *MB_NONNULL new_owner) {
    if (!atomic_exchange_explicit(&g_fwfb_handed_over, true, memory_order_acq_rel)) {
        mb_fwfb_retire();
        mb_logf("  drm: seamless UEFI GOP hand-over from simpledrm -> %s\n", new_owner);
    }
}

mb_errno_t mb_accel_media_register(mb_media_dev_t *MB_NONNULL dev) MB_REQUIRES(!&g_reg_lock) {
    mb_spin_lock(&g_reg_lock);
    for (size_t i = 0U; i < ACCEL_MAX_MEDIA; i++) {
        if (g_media_devs[i] == nullptr) {
            dev->unit = (uint32_t)i;
            dev->active = true;
            g_media_devs[i] = dev;
            mb_spin_unlock(&g_reg_lock);
            return MB_OK;
        }
    }
    mb_spin_unlock(&g_reg_lock);
    return MB_ENOSPC;
}

void mb_accel_media_unregister(mb_media_dev_t *MB_NONNULL dev) MB_REQUIRES(!&g_reg_lock) {
    mb_spin_lock(&g_reg_lock);
    for (size_t i = 0U; i < ACCEL_MAX_MEDIA; i++) {
        if (g_media_devs[i] == dev) {
            g_media_devs[i] = nullptr;
            dev->active = false;
            break;
        }
    }
    mb_spin_unlock(&g_reg_lock);
}

mb_media_dev_t *MB_NULLABLE mb_accel_media_get(uint32_t unit) MB_REQUIRES(!&g_reg_lock) {
    if (unit >= ACCEL_MAX_MEDIA) {
        return nullptr;
    }
    mb_spin_lock(&g_reg_lock);
    mb_media_dev_t *d = g_media_devs[unit];
    if (d != nullptr && !d->active) {
        d = nullptr;
    }
    mb_spin_unlock(&g_reg_lock);
    return d;
}

mb_errno_t mb_accel_npu_register(mb_npu_dev_t *MB_NONNULL dev) MB_REQUIRES(!&g_reg_lock) {
    mb_spin_lock(&g_reg_lock);
    for (size_t i = 0U; i < ACCEL_MAX_NPU; i++) {
        if (g_npu_devs[i] == nullptr) {
            dev->unit = (uint32_t)i;
            dev->active = true;
            g_npu_devs[i] = dev;
            mb_spin_unlock(&g_reg_lock);
            return MB_OK;
        }
    }
    mb_spin_unlock(&g_reg_lock);
    return MB_ENOSPC;
}

void mb_accel_npu_unregister(mb_npu_dev_t *MB_NONNULL dev) MB_REQUIRES(!&g_reg_lock) {
    mb_spin_lock(&g_reg_lock);
    for (size_t i = 0U; i < ACCEL_MAX_NPU; i++) {
        if (g_npu_devs[i] == dev) {
            g_npu_devs[i] = nullptr;
            dev->active = false;
            break;
        }
    }
    mb_spin_unlock(&g_reg_lock);
}

mb_npu_dev_t *MB_NULLABLE mb_accel_npu_get(uint32_t unit) MB_REQUIRES(!&g_reg_lock) {
    if (unit >= ACCEL_MAX_NPU) {
        return nullptr;
    }
    mb_spin_lock(&g_reg_lock);
    mb_npu_dev_t *d = g_npu_devs[unit];
    if (d != nullptr && !d->active) {
        d = nullptr;
    }
    mb_spin_unlock(&g_reg_lock);
    return d;
}

void mb_accel_set_vt_master(bool active) {
    atomic_store_explicit(&g_vt_master_active, active, memory_order_release);
}

void mb_accel_get_telemetry(mb_accel_telemetry_t *MB_NONNULL out) MB_REQUIRES(!&g_reg_lock) {
    memset(out, 0, sizeof(*out));
    mb_power_telemetry_t pt = {};
    mb_power_get_telemetry(&pt);
    mb_hetero_qos_t qos = {};
    mb_hetero_eval_qos(pt.group_budget_mw, 15000U, pt.peak_temp_mc, pt.emergency_shutdown, &qos);

    out->active_dmabufs = mb_buffer_active_count();
    out->active_fences = mb_fence_active_count();
    out->zero_copy_handoffs = mb_buffer_total_handoffs();
    out->cpu_copy_bytes = mb_buffer_total_cpu_copy_bytes();
    out->qos_tier = (uint8_t)qos.tier;
    out->fps_cap = qos.fps_cap;
    out->last_unbind_ledger_rem = atomic_load_explicit(&g_last_unbind_ledger, memory_order_acquire);
    out->fwfb_handed_over = atomic_load_explicit(&g_fwfb_handed_over, memory_order_acquire);
    out->vt_master_active = atomic_load_explicit(&g_vt_master_active, memory_order_acquire);

    mb_spin_lock(&g_reg_lock);
    for (size_t i = 0U; i < ACCEL_MAX_DRM; i++) {
        mb_drm_dev_t *d = g_drm_devs[i];
        if (d != nullptr && d->active) {
            out->drm_count++;
            out->disp_flips += atomic_load_explicit(&d->commits, memory_order_relaxed);
            out->gpu_frames += atomic_load_explicit(&d->gpu_jobs, memory_order_relaxed);
        }
    }
    for (size_t i = 0U; i < ACCEL_MAX_MEDIA; i++) {
        if (g_media_devs[i] != nullptr && g_media_devs[i]->active) {
            out->vpu_frames +=
                atomic_load_explicit(&g_media_devs[i]->decoded_frames, memory_order_relaxed);
        }
    }
    for (size_t i = 0U; i < ACCEL_MAX_NPU; i++) {
        if (g_npu_devs[i] != nullptr && g_npu_devs[i]->active) {
            out->npu_jobs +=
                atomic_load_explicit(&g_npu_devs[i]->completed_jobs, memory_order_relaxed);
        }
    }
    mb_spin_unlock(&g_reg_lock);
}

void mb_accel_format_engines(char *MB_NONNULL buf, size_t cap) MB_REQUIRES(!&g_reg_lock) {
    if (cap == 0U) {
        return;
    }
    buf[0] = '\0';
    size_t pos = 0U;
    mb_spin_lock(&g_reg_lock);
    for (size_t i = 0U; i < ACCEL_MAX_DRM && pos + 2U < cap; i++) {
        mb_drm_dev_t *d = g_drm_devs[i];
        if (d == nullptr || !d->active) {
            continue;
        }
        size_t w = mb_snprintf(buf + pos, cap - pos, "%s%s(card=%d,render=%d)",
                               pos > 0U ? " " : "", d->name,
                               d->has_card ? (int)d->card_minor : -1,
                               d->has_render ? (int)d->render_minor : -1);
        pos += (w < cap - pos) ? w : (cap - pos - 1U);
    }
    for (size_t i = 0U; i < ACCEL_MAX_MEDIA && pos + 2U < cap; i++) {
        if (g_media_devs[i] != nullptr && g_media_devs[i]->active) {
            size_t w = mb_snprintf(buf + pos, cap - pos, "%s%s(vpu%u)", pos > 0U ? " " : "",
                                   g_media_devs[i]->name, (unsigned int)g_media_devs[i]->unit);
            pos += (w < cap - pos) ? w : (cap - pos - 1U);
        }
    }
    for (size_t i = 0U; i < ACCEL_MAX_NPU && pos + 2U < cap; i++) {
        if (g_npu_devs[i] != nullptr && g_npu_devs[i]->active) {
            size_t w = mb_snprintf(buf + pos, cap - pos, "%s%s(npu%u)", pos > 0U ? " " : "",
                                   g_npu_devs[i]->name, (unsigned int)g_npu_devs[i]->unit);
            pos += (w < cap - pos) ? w : (cap - pos - 1U);
        }
    }
    mb_spin_unlock(&g_reg_lock);
}

mb_errno_t mb_accel_force_unbind(const char *MB_NONNULL engine_name,
                                 uint32_t *MB_NONNULL out_ledger_rem) {
    *out_ledger_rem = 999U;
    mb_errno_t err = MB_ENOENT;
    if (strcmp(engine_name, "vpu") == 0) {
        err = mb_sky1_vpu_unbind(out_ledger_rem);
    } else if (strcmp(engine_name, "gpu") == 0 || strcmp(engine_name, "panthor") == 0) {
        err = mb_panthor_unbind(out_ledger_rem);
    } else if (strcmp(engine_name, "disp") == 0 || strcmp(engine_name, "display") == 0) {
        err = mb_sky1_display_unbind(out_ledger_rem);
    } else if (strcmp(engine_name, "npu") == 0) {
        err = mb_sky1_npu_unbind(out_ledger_rem);
    }
    if (mb_is_ok(err)) {
        atomic_store_explicit(&g_last_unbind_ledger, *out_ledger_rem, memory_order_release);
    }
    return err;
}

void mb_accel_drivers_init(bool has_gop, uint64_t fb_pa, uint64_t fb_size, uint32_t fb_w,
                           uint32_t fb_h, uint32_t fb_stride, const mb_graph_t *MB_NONNULL g) {
    /* G1: UEFI GOP Firmware Framebuffer brings up /dev/dri/card0 immediately. */
    mb_fwfb_init(has_gop, fb_pa, fb_size, fb_w, fb_h, fb_stride);
    /* G3: Sky1 Display Chain aggregates DPU+DPTX+PHY+Panel+Backlight and adopts GOP cleanly. */
    mb_sky1_display_init(g);
    /* G4: Mali-G720 panthor CSF render GPU registers /dev/dri/renderD128. */
    mb_panthor_init(g);
    /* M8: Sky1 Linlon VPU + Zhouyi NPU register /dev/media/vpu0 and /dev/accel/npu0. */
    mb_sky1_media_init(g);
}
