/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026, James R Kane */
/*
 * Layer 4 Zero-Raw Sound / PCM Device Registry & Driver Interface
 * (docs/lld/sound.md).
 */

#ifndef MB_DRIVERS_SOUND_H
#define MB_DRIVERS_SOUND_H

#include <core/exec.h>
#include <core/lease.h>
#include <drivers/pci.h>
#include <lib/sound.h>
#include <mb/types.h>
#include <stdatomic.h>

constexpr size_t MB_SOUND_MAX_DEVS = 8U;

typedef struct mb_sound_dev mb_sound_dev_t;

typedef struct {
    mb_errno_t (*MB_NULLABLE configure)(mb_sound_dev_t *MB_NONNULL dev,
                                        const mb_pcm_params_t *MB_NONNULL params,
                                        mb_sleepable_t *MB_NONNULL ctx);
    mb_errno_t (*MB_NULLABLE start)(mb_sound_dev_t *MB_NONNULL dev, bool playback,
                                    mb_sleepable_t *MB_NONNULL ctx);
    mb_errno_t (*MB_NULLABLE stop)(mb_sound_dev_t *MB_NONNULL dev, bool playback,
                                   mb_sleepable_t *MB_NONNULL ctx);
    mb_errno_t (*MB_NULLABLE play_pcm)(mb_sound_dev_t *MB_NONNULL dev,
                                       const int16_t *MB_NONNULL samples, size_t sample_count,
                                       mb_sleepable_t *MB_NONNULL ctx);
    mb_errno_t (*MB_NULLABLE capture_pcm)(mb_sound_dev_t *MB_NONNULL dev,
                                          int16_t *MB_NONNULL samples, size_t sample_count,
                                          size_t *MB_NONNULL out_samples,
                                          mb_sleepable_t *MB_NONNULL ctx);
    mb_errno_t (*MB_NULLABLE set_volume)(mb_sound_dev_t *MB_NONNULL dev, uint8_t left_pct,
                                         uint8_t right_pct);
} mb_sound_ops_t;

struct mb_sound_dev {
    uint32_t unit; /* pcm<unit> -> /dev/dsp<unit>, /dev/mixer<unit> */
    bool active;
    enum mb_snd_backend_kind backend;
    bool has_play;
    bool has_rec;
    uint32_t supported_fmts;
    uint32_t min_rate_hz;
    uint32_t max_rate_hz;
    uint8_t max_channels;
    char name[32];    /* e.g. "vtsnd0", "hdac0", "uaudio0" */
    char desc[64];    /* e.g. "VirtIO Sound PCI", "Intel HD Audio (Realtek/QEMU)" */
    char busid[32];

    mb_lease_t *MB_NULLABLE lease;
    const mb_sound_ops_t *MB_NONNULL ops;
    void *MB_NULLABLE drv_priv;

    atomic_uint_least64_t frames_played;
    atomic_uint_least64_t frames_captured;
    atomic_uint_least64_t hw_irqs;
    atomic_uint_least64_t xruns;
};

typedef void (*mb_sound_unbind_cb_t)(uint32_t unit);

typedef struct {
    uint32_t devices_active;
    uint32_t virtio_snd_count;
    uint32_t hda_count;
    uint32_t usb_audio_count;
    uint64_t total_frames_played;
    uint64_t total_frames_captured;
    uint32_t unbinds;
} mb_sound_stats_t;

[[nodiscard]] mb_errno_t mb_sound_register(mb_sound_dev_t *MB_NONNULL dev);
void mb_sound_unregister(mb_sound_dev_t *MB_NONNULL dev);
mb_sound_dev_t *MB_NULLABLE mb_sound_get(uint32_t unit);
size_t mb_sound_count(void);
void mb_sound_set_unbind_cb(mb_sound_unbind_cb_t MB_NULLABLE cb);

/* Trigger 10-step lease unbind on pcm<unit> (returns ledger remainder). */
[[nodiscard]] mb_errno_t mb_sound_force_unbind(uint32_t unit,
                                               uint32_t *MB_NONNULL out_ledger_rem);

void mb_sound_get_stats(mb_sound_stats_t *MB_NONNULL out);

/* PCI sound driver probe hooks (called by pci.c). */
[[nodiscard]] mb_errno_t mb_virtio_snd_attach(const mb_pci_dev_t *MB_NONNULL d);
[[nodiscard]] mb_errno_t mb_hda_attach(const mb_pci_dev_t *MB_NONNULL d);

#endif /* MB_DRIVERS_SOUND_H */
