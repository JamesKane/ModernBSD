/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026, James R Kane */
/*
 * Layer 4 Zero-Raw Sound / PCM Device Registry (docs/lld/sound.md).
 */

#include <drivers/sound.h>
#include <mb/mem.h>
#include <mb/sync.h>

static mb_spinlock_t g_snd_reg_lock = MB_SPINLOCK_INIT_RANK(MB_RANK_SOUND);
static mb_sound_dev_t *MB_NULLABLE g_snd_devs[MB_SOUND_MAX_DEVS] MB_GUARDED_BY(g_snd_reg_lock);
static mb_sound_unbind_cb_t g_on_snd_unbind = nullptr;
static atomic_uint_least32_t g_snd_unbinds = 0U;

void mb_sound_set_unbind_cb(mb_sound_unbind_cb_t MB_NULLABLE cb) {
    g_on_snd_unbind = cb;
}

mb_errno_t mb_sound_register(mb_sound_dev_t *MB_NONNULL dev) MB_REQUIRES(!&g_snd_reg_lock) {
    mb_spin_lock(&g_snd_reg_lock);
    for (uint32_t i = 0U; i < MB_SOUND_MAX_DEVS; i++) {
        if (g_snd_devs[i] == nullptr) {
            dev->unit = i;
            dev->active = true;
            if (dev->supported_fmts == 0U) {
                dev->supported_fmts = MB_AFMT_SUPPORTED;
            }
            if (dev->min_rate_hz == 0U) {
                dev->min_rate_hz = 8000U;
            }
            if (dev->max_rate_hz == 0U) {
                dev->max_rate_hz = 192000U;
            }
            if (dev->max_channels == 0U) {
                dev->max_channels = 2U;
            }
            atomic_init(&dev->frames_played, 0ULL);
            atomic_init(&dev->frames_captured, 0ULL);
            atomic_init(&dev->hw_irqs, 0ULL);
            atomic_init(&dev->xruns, 0ULL);
            g_snd_devs[i] = dev;
            mb_spin_unlock(&g_snd_reg_lock);
            return MB_OK;
        }
    }
    mb_spin_unlock(&g_snd_reg_lock);
    return MB_ENOSPC;
}

void mb_sound_unregister(mb_sound_dev_t *MB_NONNULL dev) MB_REQUIRES(!&g_snd_reg_lock) {
    uint32_t unit = dev->unit;
    bool removed = false;
    mb_spin_lock(&g_snd_reg_lock);
    if (unit < MB_SOUND_MAX_DEVS && g_snd_devs[unit] == dev) {
        dev->active = false;
        g_snd_devs[unit] = nullptr;
        removed = true;
    }
    mb_spin_unlock(&g_snd_reg_lock);
    if (removed && g_on_snd_unbind != nullptr) {
        g_on_snd_unbind(unit);
    }
}

mb_sound_dev_t *MB_NULLABLE mb_sound_get(uint32_t unit) MB_REQUIRES(!&g_snd_reg_lock) {
    if (unit >= MB_SOUND_MAX_DEVS) {
        return nullptr;
    }
    mb_spin_lock(&g_snd_reg_lock);
    mb_sound_dev_t *d = g_snd_devs[unit];
    if (d != nullptr && !d->active) {
        d = nullptr;
    }
    mb_spin_unlock(&g_snd_reg_lock);
    return d;
}

size_t mb_sound_count(void) MB_REQUIRES(!&g_snd_reg_lock) {
    size_t n = 0U;
    mb_spin_lock(&g_snd_reg_lock);
    for (size_t i = 0U; i < MB_SOUND_MAX_DEVS; i++) {
        if (g_snd_devs[i] != nullptr && g_snd_devs[i]->active) {
            n++;
        }
    }
    mb_spin_unlock(&g_snd_reg_lock);
    return n;
}

mb_errno_t mb_sound_force_unbind(uint32_t unit, uint32_t *MB_NONNULL out_ledger_rem)
    MB_REQUIRES(!&g_snd_reg_lock) {
    mb_sound_dev_t *dev = mb_sound_get(unit);
    if (dev == nullptr || dev->lease == nullptr) {
        return MB_ENOENT;
    }
    mb_lease_t *lease = dev->lease;
    mb_lease_end(lease, MB_END_ASKED);
    *out_ledger_rem = mb_lease_ledger_count(lease);
    atomic_fetch_add_explicit(&g_snd_unbinds, 1U, memory_order_relaxed);
    return MB_OK;
}

void mb_sound_get_stats(mb_sound_stats_t *MB_NONNULL out) MB_REQUIRES(!&g_snd_reg_lock) {
    memset(out, 0, sizeof(*out));
    mb_spin_lock(&g_snd_reg_lock);
    for (size_t i = 0U; i < MB_SOUND_MAX_DEVS; i++) {
        mb_sound_dev_t *d = g_snd_devs[i];
        if (d != nullptr && d->active) {
            out->devices_active++;
            if (d->backend == MB_SND_BACKEND_VIRTIO) {
                out->virtio_snd_count++;
            } else if (d->backend == MB_SND_BACKEND_HDA) {
                out->hda_count++;
            } else if (d->backend == MB_SND_BACKEND_USB) {
                out->usb_audio_count++;
            }
            out->total_frames_played +=
                atomic_load_explicit(&d->frames_played, memory_order_relaxed);
            out->total_frames_captured +=
                atomic_load_explicit(&d->frames_captured, memory_order_relaxed);
        }
    }
    mb_spin_unlock(&g_snd_reg_lock);
    out->unbinds = atomic_load_explicit(&g_snd_unbinds, memory_order_relaxed);
}
