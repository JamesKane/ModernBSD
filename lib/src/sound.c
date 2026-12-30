/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026, James R Kane */
/*
 * Layer 2 Pure C23 Sound, Integer PCM Mixer, HDA, and USB Audio Core
 * (docs/lld/sound.md). Zero raw-boundary lines, zero floating-point.
 */

#include <lib/sound.h>
#include <mb/mem.h>

bool mb_pcm_format_valid(uint32_t fmt) {
    return fmt == MB_AFMT_U8 || fmt == MB_AFMT_S16_LE || fmt == MB_AFMT_S16_BE ||
           fmt == MB_AFMT_S24_LE || fmt == MB_AFMT_S32_LE;
}

uint32_t mb_pcm_sample_bytes(uint32_t fmt) {
    switch (fmt) {
    case MB_AFMT_U8:
        return 1U;
    case MB_AFMT_S16_LE:
    case MB_AFMT_S16_BE:
        return 2U;
    case MB_AFMT_S24_LE:
        return 3U;
    case MB_AFMT_S32_LE:
        return 4U;
    default:
        return 0U;
    }
}

uint32_t mb_pcm_frame_bytes(uint32_t fmt, uint8_t channels) {
    if (channels < 1U || channels > 2U) {
        return 0U;
    }
    return mb_pcm_sample_bytes(fmt) * (uint32_t)channels;
}

void mb_pcm_params_default(mb_pcm_params_t *MB_NONNULL p) {
    p->format = MB_AFMT_S16_LE;
    p->rate_hz = 48000U;
    p->channels = 2U;
    p->frag_size = 2048U;
    p->frag_count = 8U;
}

mb_errno_t mb_pcm_validate_params(const mb_pcm_params_t *MB_NONNULL p) {
    if (!mb_pcm_format_valid(p->format)) {
        return MB_EINVAL;
    }
    if (p->channels < 1U || p->channels > 2U) {
        return MB_EINVAL;
    }
    if (p->rate_hz < 8000U || p->rate_hz > 192000U) {
        return MB_EINVAL;
    }
    if (p->frag_size < 256U || p->frag_size > 16384U || (p->frag_size & (p->frag_size - 1U)) != 0U) {
        return MB_EINVAL;
    }
    if (p->frag_count < 2U || p->frag_count > 32U) {
        return MB_EINVAL;
    }
    return MB_OK;
}

mb_errno_t mb_pcm_apply_setfragment(uint32_t arg, mb_pcm_params_t *MB_NONNULL p) {
    uint32_t shift = arg & 0xffffU;
    uint32_t frags = (arg >> 16) & 0xffffU;
    if (shift < 8U) {
        shift = 8U; /* 256B minimum */
    }
    if (shift > 14U) {
        shift = 14U; /* 16 KiB maximum */
    }
    if (frags == 0U || frags == 0x7fffU) {
        frags = 8U;
    }
    if (frags < 2U) {
        frags = 2U;
    }
    if (frags > 32U) {
        frags = 32U;
    }
    p->frag_size = 1U << shift;
    p->frag_count = frags;
    return MB_OK;
}

/* ---------------- Pure Integer PCM Ring Buffer ---------------- */

void mb_pcm_ring_init(mb_pcm_ring_t *MB_NONNULL r, uint8_t *MB_NONNULL storage, uint32_t cap) {
    r->data = storage;
    r->cap = cap;
    r->head = 0U;
    r->tail = 0U;
    r->used = 0U;
    r->total_bytes = 0ULL;
    r->xruns = 0ULL;
}

void mb_pcm_ring_reset(mb_pcm_ring_t *MB_NONNULL r) {
    r->head = 0U;
    r->tail = 0U;
    r->used = 0U;
}

uint32_t mb_pcm_ring_avail(const mb_pcm_ring_t *MB_NONNULL r) {
    return r->used;
}

uint32_t mb_pcm_ring_free(const mb_pcm_ring_t *MB_NONNULL r) {
    return (r->cap > r->used) ? (r->cap - r->used) : 0U;
}

uint32_t mb_pcm_ring_write(mb_pcm_ring_t *MB_NONNULL r, const uint8_t *MB_NONNULL src,
                           uint32_t len) {
    if (r->data == nullptr || r->cap == 0U || len == 0U) {
        return 0U;
    }
    uint32_t space = mb_pcm_ring_free(r);
    uint32_t take = (len < space) ? len : space;
    if (take < len) {
        r->xruns++;
    }
    if (take == 0U) {
        return 0U;
    }
    uint32_t first = r->cap - r->tail;
    if (first > take) {
        first = take;
    }
    memcpy(r->data + r->tail, src, first);
    if (take > first) {
        memcpy(r->data, src + first, take - first);
    }
    r->tail = (r->tail + take) % r->cap;
    r->used += take;
    r->total_bytes += take;
    return take;
}

uint32_t mb_pcm_ring_read(mb_pcm_ring_t *MB_NONNULL r, uint8_t *MB_NONNULL dst, uint32_t len) {
    if (r->data == nullptr || r->cap == 0U || len == 0U) {
        return 0U;
    }
    uint32_t take = (len < r->used) ? len : r->used;
    if (take == 0U) {
        return 0U;
    }
    uint32_t first = r->cap - r->head;
    if (first > take) {
        first = take;
    }
    memcpy(dst, r->data + r->head, first);
    if (take > first) {
        memcpy(dst + first, r->data, take - first);
    }
    r->head = (r->head + take) % r->cap;
    r->used -= take;
    return take;
}

/* ---------------- Pure Integer PCM Conversion & Software Mixer ---------------- */

static inline int16_t clamp_i16(int32_t v) {
    if (v > 32767) {
        return 32767;
    }
    if (v < -32768) {
        return -32768;
    }
    return (int16_t)v;
}

size_t mb_pcm_convert_to_s16le(uint32_t fmt, uint8_t channels, const uint8_t *MB_NONNULL src,
                               size_t src_bytes, int16_t *MB_NONNULL dst, size_t max_samples) {
    uint32_t sb = mb_pcm_sample_bytes(fmt);
    if (sb == 0U || channels < 1U || channels > 2U || src_bytes < sb) {
        return 0U;
    }
    size_t n = src_bytes / sb;
    if (n > max_samples) {
        n = max_samples;
    }
    for (size_t i = 0U; i < n; i++) {
        const uint8_t *p = src + i * sb;
        int32_t s = 0;
        switch (fmt) {
        case MB_AFMT_U8:
            s = ((int32_t)p[0] - 128) * 256;
            break;
        case MB_AFMT_S16_LE:
            s = (int32_t)(int16_t)((uint16_t)p[0] | (uint16_t)((uint16_t)p[1] << 8));
            break;
        case MB_AFMT_S16_BE:
            s = (int32_t)(int16_t)((uint16_t)p[1] | (uint16_t)((uint16_t)p[0] << 8));
            break;
        case MB_AFMT_S24_LE: {
            int32_t raw24 = (int32_t)((uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16));
            if ((raw24 & 0x800000) != 0) {
                raw24 |= (int32_t)0xff000000U;
            }
            s = raw24 >> 8;
            break;
        }
        case MB_AFMT_S32_LE: {
            uint32_t u32 = (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) |
                           ((uint32_t)p[3] << 24);
            s = ((int32_t)u32) >> 16;
            break;
        }
        default:
            s = 0;
            break;
        }
        dst[i] = clamp_i16(s);
    }
    return n;
}

size_t mb_pcm_convert_from_s16le(uint32_t fmt, const int16_t *MB_NONNULL src, size_t samples,
                                 uint8_t *MB_NONNULL dst, size_t max_bytes) {
    uint32_t sb = mb_pcm_sample_bytes(fmt);
    if (sb == 0U || max_bytes < sb) {
        return 0U;
    }
    size_t n = max_bytes / sb;
    if (n > samples) {
        n = samples;
    }
    for (size_t i = 0U; i < n; i++) {
        uint8_t *p = dst + i * sb;
        int16_t v = src[i];
        uint16_t uv = (uint16_t)v;
        switch (fmt) {
        case MB_AFMT_U8:
            p[0] = (uint8_t)(((int32_t)v >> 8) + 128);
            break;
        case MB_AFMT_S16_LE:
            p[0] = (uint8_t)(uv & 0xffU);
            p[1] = (uint8_t)((uv >> 8) & 0xffU);
            break;
        case MB_AFMT_S16_BE:
            p[0] = (uint8_t)((uv >> 8) & 0xffU);
            p[1] = (uint8_t)(uv & 0xffU);
            break;
        case MB_AFMT_S24_LE:
            p[0] = 0U;
            p[1] = (uint8_t)(uv & 0xffU);
            p[2] = (uint8_t)((uv >> 8) & 0xffU);
            break;
        case MB_AFMT_S32_LE:
            p[0] = 0U;
            p[1] = 0U;
            p[2] = (uint8_t)(uv & 0xffU);
            p[3] = (uint8_t)((uv >> 8) & 0xffU);
            break;
        default:
            break;
        }
    }
    return n * sb;
}

void mb_pcm_apply_volume_s16le(int16_t *MB_NONNULL samples, size_t count, uint8_t channels,
                               uint8_t left_pct, uint8_t right_pct) {
    uint32_t lp = (left_pct > 100U) ? 100U : left_pct;
    uint32_t rp = (right_pct > 100U) ? 100U : right_pct;
    if (channels <= 1U) {
        uint32_t mp = (lp + rp) / 2U;
        for (size_t i = 0U; i < count; i++) {
            int32_t scaled = ((int32_t)samples[i] * (int32_t)mp) / 100;
            samples[i] = clamp_i16(scaled);
        }
        return;
    }
    for (size_t i = 0U; i < count; i++) {
        uint32_t gain = ((i & 1U) == 0U) ? lp : rp;
        int32_t scaled = ((int32_t)samples[i] * (int32_t)gain) / 100;
        samples[i] = clamp_i16(scaled);
    }
}

void mb_pcm_mix_s16le(int16_t *MB_NONNULL dst, const int16_t *MB_NONNULL src, size_t count,
                      uint8_t gain_pct) {
    uint32_t gp = (gain_pct > 100U) ? 100U : gain_pct;
    for (size_t i = 0U; i < count; i++) {
        int32_t scaled = ((int32_t)src[i] * (int32_t)gp) / 100;
        int32_t sum = (int32_t)dst[i] + scaled;
        dst[i] = clamp_i16(sum);
    }
}

/* ---------------- Intel HD Audio Pure Protocol Helpers ---------------- */

uint16_t mb_hda_encode_fmt(uint32_t rate_hz, uint8_t bits_per_sample, uint8_t channels) {
    uint16_t base = 0U; /* 48 kHz base */
    uint16_t mult = 0U; /* x1 */
    uint16_t div = 0U;  /* /1 */

    switch (rate_hz) {
    case 8000U:
        base = 0U;
        div = 5U; /* 48/6 */
        break;
    case 11025U:
        base = 1U;
        div = 3U; /* 44.1/4 */
        break;
    case 16000U:
        base = 0U;
        div = 2U; /* 48/3 */
        break;
    case 22050U:
        base = 1U;
        div = 1U; /* 44.1/2 */
        break;
    case 32000U:
        base = 0U;
        mult = 1U; /* x2 = 96 */
        div = 2U;  /* /3 = 32 */
        break;
    case 44100U:
        base = 1U;
        break;
    case 88200U:
        base = 1U;
        mult = 1U;
        break;
    case 96000U:
        base = 0U;
        mult = 1U;
        break;
    case 176400U:
        base = 1U;
        mult = 3U;
        break;
    case 192000U:
        base = 0U;
        mult = 3U;
        break;
    case 48000U:
    default:
        base = 0U;
        break;
    }

    uint16_t bits = 1U; /* 16-bit */
    if (bits_per_sample == 8U) {
        bits = 0U;
    } else if (bits_per_sample == 24U) {
        bits = 3U;
    } else if (bits_per_sample == 32U) {
        bits = 4U;
    }

    uint16_t ch = (channels >= 1U && channels <= 16U) ? (uint16_t)(channels - 1U) : 1U;
    return (uint16_t)((base << 14) | (mult << 11) | (div << 8) | (bits << 4) | ch);
}

uint32_t mb_hda_make_verb(uint8_t cad, uint8_t nid, uint32_t verb, uint32_t payload) {
    if ((verb & 0xf00U) != 0U) {
        /* 12-bit verb + 8-bit payload */
        return ((uint32_t)(cad & 0x0fU) << 28) | ((uint32_t)nid << 20) |
               ((verb & 0xfffU) << 8) | (payload & 0xffU);
    }
    /* 4-bit verb + 16-bit payload */
    return ((uint32_t)(cad & 0x0fU) << 28) | ((uint32_t)nid << 20) | ((verb & 0x0fU) << 16) |
           (payload & 0xffffU);
}

void mb_hda_parse_pin_cfg(uint32_t raw_cfg, mb_hda_pin_cfg_t *MB_NONNULL out) {
    out->connectivity = (uint8_t)((raw_cfg >> 30) & 0x03U);
    out->default_dev = (uint8_t)((raw_cfg >> 20) & 0x0fU);
    out->assoc = (uint8_t)((raw_cfg >> 4) & 0x0fU);
    out->seq = (uint8_t)(raw_cfg & 0x0fU);
    out->is_output = (out->connectivity != 1U) && (out->default_dev <= 0x04U);
    out->is_input = (out->connectivity != 1U) && (out->default_dev >= 0x08U && out->default_dev <= 0x0bU);
}

/* ---------------- USB Audio Class (UAC 1.0/2.0) Descriptor Parser ---------------- */

mb_errno_t mb_uac_parse_config(const uint8_t *MB_NONNULL cfg, size_t len,
                               mb_uac_info_t *MB_NONNULL out) {
    if (len < 9U) {
        return MB_EINVAL;
    }
    memset(out, 0, sizeof(*out));
    out->default_rate_hz = 48000U;
    out->channels = 2U;
    out->bit_depth = 16U;

    bool seen_ac = false;
    uint8_t cur_if = 0U;
    uint8_t cur_alt = 0U;
    uint8_t cur_class = 0U;
    uint8_t cur_sub = 0U;

    size_t pos = 0U;
    while (pos + 2U <= len) {
        uint8_t dlen = cfg[pos];
        uint8_t dtype = cfg[pos + 1U];
        if (dlen < 2U || pos + dlen > len) {
            break;
        }
        if (dtype == 4U && dlen >= 9U) {
            /* Interface descriptor */
            cur_if = cfg[pos + 2U];
            cur_alt = cfg[pos + 3U];
            cur_class = cfg[pos + 5U];
            cur_sub = cfg[pos + 6U];
            if (cur_class == 0x01U && cur_sub == 0x01U) {
                seen_ac = true;
                out->ac_iface = cur_if;
            }
        } else if (dtype == 0x24U && cur_class == 0x01U && cur_sub == 0x02U && dlen >= 11U) {
            /* CS_INTERFACE in Audio Streaming: FORMAT_TYPE (subtype 2) */
            if (cfg[pos + 2U] == 0x02U && cfg[pos + 3U] == 0x01U) {
                uint8_t ch = cfg[pos + 4U];
                uint8_t bits = cfg[pos + 6U];
                if (ch >= 1U && ch <= 2U) {
                    out->channels = ch;
                }
                if (bits == 8U || bits == 16U || bits == 24U || bits == 32U) {
                    out->bit_depth = bits;
                }
                if (dlen >= 11U) {
                    uint32_t rate = (uint32_t)cfg[pos + 8U] | ((uint32_t)cfg[pos + 9U] << 8) |
                                    ((uint32_t)cfg[pos + 10U] << 16);
                    if (rate >= 8000U && rate <= 192000U) {
                        out->default_rate_hz = rate;
                    }
                }
            }
        } else if (dtype == 5U && dlen >= 7U && cur_class == 0x01U && cur_sub == 0x02U &&
                   cur_alt > 0U) {
            /* Isochronous Audio Streaming endpoint */
            uint8_t ep_addr = cfg[pos + 2U];
            uint8_t attr = cfg[pos + 3U] & 0x03U;
            uint16_t mps = (uint16_t)((uint32_t)cfg[pos + 4U] |
                                      (((uint32_t)cfg[pos + 5U] & 0x07U) << 8));
            if (attr == 1U /* Isochronous */) {
                if ((ep_addr & 0x80U) == 0U && out->play_ep == 0U) {
                    out->play_iface = cur_if;
                    out->play_alt = cur_alt;
                    out->play_ep = ep_addr & 0x0fU;
                    out->play_mps = mps;
                } else if ((ep_addr & 0x80U) != 0U && out->rec_ep == 0U) {
                    out->rec_iface = cur_if;
                    out->rec_alt = cur_alt;
                    out->rec_ep = ep_addr & 0x0fU;
                    out->rec_mps = mps;
                }
            }
        }
        pos += dlen;
    }

    if (seen_ac && (out->play_ep != 0U || out->rec_ep != 0U)) {
        out->valid = true;
        return MB_OK;
    }
    return MB_ENOENT;
}
