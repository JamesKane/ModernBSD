/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026, James R Kane */
/*
 * Layer 5 Native OSS Sound (/dev/dsp, /dev/mixer, /dev/sndstat) Service
 * with Multi-Client Integer Vchan Mixing (docs/lld/sound.md). Zero raw lines.
 */

#ifndef MB_SERVICES_SOUND_H
#define MB_SERVICES_SOUND_H

#include <core/exec.h>
#include <drivers/sound.h>
#include <lib/sound.h>
#include <mb/types.h>

typedef struct mb_dsp_client mb_dsp_client_t;

typedef struct {
    uint32_t fragments;
    uint32_t fragstotal;
    uint32_t fragsize;
    uint32_t bytes;
} mb_dsp_buf_info_t;

typedef struct {
    uint32_t bytes;
    uint32_t blocks;
    uint32_t ptr;
} mb_dsp_count_info_t;

void mb_sound_service_init(void);

uint32_t mb_sound_default_unit(void);
void mb_sound_set_default_unit(uint32_t unit);

/* Open a /dev/dsp<unit> client (unit = UINT32_MAX selects default unit). */
[[nodiscard]] mb_errno_t mb_dsp_open(uint32_t unit, uint32_t open_flags,
                                     mb_dsp_client_t *MB_NULLABLE *MB_NONNULL out);
void mb_dsp_retain(mb_dsp_client_t *MB_NONNULL cl);
void mb_dsp_release(mb_dsp_client_t *MB_NONNULL cl);
[[nodiscard]] uint32_t mb_dsp_unit(const mb_dsp_client_t *MB_NONNULL cl);
[[nodiscard]] bool mb_dsp_is_dead(const mb_dsp_client_t *MB_NONNULL cl);

[[nodiscard]] mb_errno_t mb_dsp_write(mb_dsp_client_t *MB_NONNULL cl, const void *MB_NONNULL buf,
                                      size_t len, bool nonblock, size_t *MB_NONNULL out_written,
                                      mb_sleepable_t *MB_NONNULL ctx) MB_REQUIRES(ctx);
[[nodiscard]] mb_errno_t mb_dsp_read(mb_dsp_client_t *MB_NONNULL cl, void *MB_NONNULL buf,
                                     size_t len, bool nonblock, size_t *MB_NONNULL out_read,
                                     mb_sleepable_t *MB_NONNULL ctx) MB_REQUIRES(ctx);
[[nodiscard]] uint16_t mb_dsp_poll(mb_dsp_client_t *MB_NONNULL cl, uint16_t events);

/* OSS DSP parameter negotiation & queries. */
[[nodiscard]] mb_errno_t mb_dsp_set_format(mb_dsp_client_t *MB_NONNULL cl, uint32_t *MB_NONNULL fmt);
[[nodiscard]] mb_errno_t mb_dsp_set_speed(mb_dsp_client_t *MB_NONNULL cl, uint32_t *MB_NONNULL hz);
[[nodiscard]] mb_errno_t mb_dsp_set_channels(mb_dsp_client_t *MB_NONNULL cl,
                                             uint32_t *MB_NONNULL ch);
[[nodiscard]] mb_errno_t mb_dsp_set_fragment(mb_dsp_client_t *MB_NONNULL cl, uint32_t arg);
[[nodiscard]] mb_errno_t mb_dsp_get_params(mb_dsp_client_t *MB_NONNULL cl,
                                           mb_pcm_params_t *MB_NONNULL out);
[[nodiscard]] mb_errno_t mb_dsp_get_ospace(mb_dsp_client_t *MB_NONNULL cl,
                                           mb_dsp_buf_info_t *MB_NONNULL out);
[[nodiscard]] mb_errno_t mb_dsp_get_ispace(mb_dsp_client_t *MB_NONNULL cl,
                                           mb_dsp_buf_info_t *MB_NONNULL out);
[[nodiscard]] mb_errno_t mb_dsp_get_optr(mb_dsp_client_t *MB_NONNULL cl,
                                         mb_dsp_count_info_t *MB_NONNULL out);
[[nodiscard]] mb_errno_t mb_dsp_get_iptr(mb_dsp_client_t *MB_NONNULL cl,
                                         mb_dsp_count_info_t *MB_NONNULL out);
[[nodiscard]] mb_errno_t mb_dsp_reset(mb_dsp_client_t *MB_NONNULL cl,
                                      mb_sleepable_t *MB_NONNULL ctx) MB_REQUIRES(ctx);
[[nodiscard]] mb_errno_t mb_dsp_sync(mb_dsp_client_t *MB_NONNULL cl,
                                     mb_sleepable_t *MB_NONNULL ctx) MB_REQUIRES(ctx);
[[nodiscard]] mb_errno_t mb_dsp_get_trigger(mb_dsp_client_t *MB_NONNULL cl, int32_t *MB_NONNULL out);
[[nodiscard]] mb_errno_t mb_dsp_set_trigger(mb_dsp_client_t *MB_NONNULL cl, int32_t trig);
[[nodiscard]] mb_errno_t mb_dsp_get_playvol(mb_dsp_client_t *MB_NONNULL cl,
                                            uint32_t *MB_NONNULL out_vol);
[[nodiscard]] mb_errno_t mb_dsp_set_playvol(mb_dsp_client_t *MB_NONNULL cl, uint32_t vol);

/* OSS Mixer (/dev/mixerN) controls. */
constexpr uint32_t MB_MIXER_MAX_CHANS = 25U;
[[nodiscard]] mb_errno_t mb_mixer_read(uint32_t unit, uint32_t channel, uint32_t *MB_NONNULL out_val);
[[nodiscard]] mb_errno_t mb_mixer_write(uint32_t unit, uint32_t channel, uint32_t *MB_NONNULL val);
[[nodiscard]] mb_errno_t mb_mixer_get_recsrc(uint32_t unit, uint32_t *MB_NONNULL out_mask);
[[nodiscard]] mb_errno_t mb_mixer_set_recsrc(uint32_t unit, uint32_t mask);
uint32_t mb_mixer_modify_counter(uint32_t unit);

/* Format FreeBSD-compatible /dev/sndstat text into buf. */
size_t mb_sound_format_sndstat(char *MB_NONNULL buf, size_t cap);

#endif /* MB_SERVICES_SOUND_H */
