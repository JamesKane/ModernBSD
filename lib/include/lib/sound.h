/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026, James R Kane */
/*
 * Layer 2 Pure C23 Sound, Integer PCM Mixer, HDA, and USB Audio Core
 * (docs/lld/sound.md). Zero raw-boundary lines, zero floating-point.
 */

#ifndef MB_LIB_SOUND_H
#define MB_LIB_SOUND_H

#include <mb/types.h>

/* OSS Audio Format Bits (matching FreeBSD sys/soundcard.h). */
constexpr uint32_t MB_AFMT_U8 = 0x00000008U;
constexpr uint32_t MB_AFMT_S16_LE = 0x00000010U;
constexpr uint32_t MB_AFMT_S16_BE = 0x00000020U;
constexpr uint32_t MB_AFMT_S24_LE = 0x00010000U;
constexpr uint32_t MB_AFMT_S32_LE = 0x00001000U;
constexpr uint32_t MB_AFMT_SUPPORTED =
    MB_AFMT_U8 | MB_AFMT_S16_LE | MB_AFMT_S16_BE | MB_AFMT_S24_LE | MB_AFMT_S32_LE;

enum mb_snd_backend_kind : uint8_t {
    MB_SND_BACKEND_VIRTIO = 0,
    MB_SND_BACKEND_HDA = 1,
    MB_SND_BACKEND_USB = 2,
};

enum mb_snd_stream_state : uint8_t {
    MB_SND_IDLE = 0,
    MB_SND_PREPARED = 1,
    MB_SND_RUNNING = 2,
    MB_SND_DRAINING = 3,
    MB_SND_DEAD = 4,
};

typedef struct {
    uint32_t format;      /* MB_AFMT_* */
    uint32_t rate_hz;     /* 8000..192000 */
    uint8_t channels;     /* 1 or 2 */
    uint32_t frag_size;   /* power of 2, 256..16384 */
    uint32_t frag_count;  /* 2..32 */
} mb_pcm_params_t;

[[nodiscard]] bool mb_pcm_format_valid(uint32_t fmt);
[[nodiscard]] uint32_t mb_pcm_sample_bytes(uint32_t fmt);
[[nodiscard]] uint32_t mb_pcm_frame_bytes(uint32_t fmt, uint8_t channels);
[[nodiscard]] mb_errno_t mb_pcm_validate_params(const mb_pcm_params_t *MB_NONNULL p);
void mb_pcm_params_default(mb_pcm_params_t *MB_NONNULL p);
[[nodiscard]] mb_errno_t mb_pcm_apply_setfragment(uint32_t arg, mb_pcm_params_t *MB_NONNULL p);

/* ---------------- Pure Integer PCM Ring Buffer ---------------- */

typedef struct {
    uint8_t *MB_NULLABLE data;
    uint32_t cap;
    uint32_t head;
    uint32_t tail;
    uint32_t used;
    uint64_t total_bytes;
    uint64_t xruns;
} mb_pcm_ring_t;

void mb_pcm_ring_init(mb_pcm_ring_t *MB_NONNULL r, uint8_t *MB_NONNULL storage, uint32_t cap);
void mb_pcm_ring_reset(mb_pcm_ring_t *MB_NONNULL r);
[[nodiscard]] uint32_t mb_pcm_ring_write(mb_pcm_ring_t *MB_NONNULL r, const uint8_t *MB_NONNULL src,
                                         uint32_t len);
[[nodiscard]] uint32_t mb_pcm_ring_read(mb_pcm_ring_t *MB_NONNULL r, uint8_t *MB_NONNULL dst,
                                        uint32_t len);
[[nodiscard]] uint32_t mb_pcm_ring_avail(const mb_pcm_ring_t *MB_NONNULL r);
[[nodiscard]] uint32_t mb_pcm_ring_free(const mb_pcm_ring_t *MB_NONNULL r);

/* ---------------- Pure Integer PCM Format Conversion & Software Mixing ---------------- */

/*
 * Convert `frames` frames of `fmt`/`channels` into stereo/mono S16_LE samples.
 * Returns number of int16_t samples written (frames * channels).
 */
[[nodiscard]] size_t mb_pcm_convert_to_s16le(uint32_t fmt, uint8_t channels,
                                             const uint8_t *MB_NONNULL src, size_t src_bytes,
                                             int16_t *MB_NONNULL dst, size_t max_samples);

/*
 * Convert `samples` S16_LE samples back into target `fmt` bytes.
 * Returns number of bytes written.
 */
[[nodiscard]] size_t mb_pcm_convert_from_s16le(uint32_t fmt, const int16_t *MB_NONNULL src,
                                               size_t samples, uint8_t *MB_NONNULL dst,
                                               size_t max_bytes);

/*
 * Apply integer stereo volume (0..100 left, 0..100 right) to S16_LE buffer in place.
 */
void mb_pcm_apply_volume_s16le(int16_t *MB_NONNULL samples, size_t count, uint8_t channels,
                               uint8_t left_pct, uint8_t right_pct);

/*
 * Saturating integer mix: dst[i] = clamp_i16(dst[i] + src[i] * gain_pct / 100).
 */
void mb_pcm_mix_s16le(int16_t *MB_NONNULL dst, const int16_t *MB_NONNULL src, size_t count,
                      uint8_t gain_pct);

/* ---------------- Intel HD Audio Pure Protocol Helpers ---------------- */

/* Encode HDA Stream Format (SDnFMT) 16-bit register value (zero FP). */
[[nodiscard]] uint16_t mb_hda_encode_fmt(uint32_t rate_hz, uint8_t bits_per_sample,
                                         uint8_t channels);

/* Encode 32-bit HDA CORB verb command. */
[[nodiscard]] uint32_t mb_hda_make_verb(uint8_t cad, uint8_t nid, uint32_t verb, uint32_t payload);

typedef struct {
    uint8_t connectivity; /* 0=jack, 1=none, 2=fixed, 3=both */
    uint8_t default_dev;  /* 0=lineout, 1=speaker, 2=hp, 8=linein, 10=mic */
    uint8_t assoc;
    uint8_t seq;
    bool is_output;
    bool is_input;
} mb_hda_pin_cfg_t;

void mb_hda_parse_pin_cfg(uint32_t raw_cfg, mb_hda_pin_cfg_t *MB_NONNULL out);

/* ---------------- USB Audio Class (UAC 1.0/2.0) Descriptor Parser ---------------- */

typedef struct {
    bool valid;
    uint8_t ac_iface;
    uint8_t play_iface;
    uint8_t play_alt;
    uint8_t play_ep;
    uint16_t play_mps;
    uint8_t rec_iface;
    uint8_t rec_alt;
    uint8_t rec_ep;
    uint16_t rec_mps;
    uint32_t default_rate_hz;
    uint8_t channels;
    uint8_t bit_depth;
} mb_uac_info_t;

[[nodiscard]] mb_errno_t mb_uac_parse_config(const uint8_t *MB_NONNULL cfg, size_t len,
                                             mb_uac_info_t *MB_NONNULL out);

#endif /* MB_LIB_SOUND_H */
