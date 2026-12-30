/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026, James R Kane */
/*
 * Layer 5 Native OSS Sound Service (/dev/dsp, /dev/mixer, /dev/sndstat)
 * with Multi-Client Integer Vchan Mixing (docs/lld/sound.md). Zero raw lines.
 */

#include <core/mem.h>
#include <mb/log.h>
#include <mb/mem.h>
#include <mb/sync.h>
#include <services/event.h>
#include <services/sound.h>
#include <services/vfs.h>

constexpr size_t DSP_MAX_CLIENTS = 32U;
constexpr size_t DSP_RING_BYTES = 16384U;

struct mb_dsp_client {
    mb_refcount_t refs;
    uint32_t unit;
    bool dead;
    bool duplex;
    int32_t trigger;
    uint8_t play_vol_l;
    uint8_t play_vol_r;
    mb_pcm_params_t params;
    mb_pcm_ring_t play_ring;
    mb_pcm_ring_t rec_ring;
    uint8_t play_storage[DSP_RING_BYTES];
    uint8_t rec_storage[DSP_RING_BYTES];
    uint64_t play_bytes_total;
    uint64_t rec_bytes_total;
    uint32_t play_blocks;
    uint32_t rec_blocks;
};

typedef struct {
    bool inited;
    uint32_t levels[MB_MIXER_MAX_CHANS]; /* packed (right << 8) | left, 0..100 */
    uint32_t recsrc;
    uint32_t modify_counter;
    /* Last mixed stereo S16_LE chunk for concurrent vchan blending. */
    int16_t vchan_mix[512];
    size_t vchan_mix_len;
    uint32_t active_writers;
} snd_unit_state_t;

static mb_spinlock_t g_snd_svc_lock = MB_SPINLOCK_INIT_RANK(MB_RANK_SOUND);
static mb_dsp_client_t *MB_NULLABLE g_dsp_clients[DSP_MAX_CLIENTS] MB_GUARDED_BY(g_snd_svc_lock);
static snd_unit_state_t g_unit_state[MB_SOUND_MAX_DEVS] MB_GUARDED_BY(g_snd_svc_lock);
static atomic_uint_least32_t g_default_unit = 0U;

static void ensure_unit_mixer_locked(uint32_t unit) MB_REQUIRES(g_snd_svc_lock) {
    if (unit >= MB_SOUND_MAX_DEVS || g_unit_state[unit].inited) {
        return;
    }
    snd_unit_state_t *st = &g_unit_state[unit];
    memset(st, 0, sizeof(*st));
    st->inited = true;
    /* Default FreeBSD mixer levels: 85:85 master/PCM, 75:75 mic/rec. */
    st->levels[0] = (85U << 8) | 85U;  /* SOUND_MIXER_VOLUME */
    st->levels[4] = (85U << 8) | 85U;  /* SOUND_MIXER_PCM */
    st->levels[7] = (75U << 8) | 75U;  /* SOUND_MIXER_MIC */
    st->levels[11] = (75U << 8) | 75U; /* SOUND_MIXER_RECLEV */
    st->levels[12] = (75U << 8) | 75U; /* SOUND_MIXER_IGAIN */
    st->levels[13] = (85U << 8) | 85U; /* SOUND_MIXER_OGAIN */
    st->recsrc = (1U << 7);            /* SOUND_MIXER_MIC */
}

static void sound_on_unbind(uint32_t unit) MB_REQUIRES(!&g_snd_svc_lock) {
    mb_spin_lock(&g_snd_svc_lock);
    for (size_t i = 0U; i < DSP_MAX_CLIENTS; i++) {
        if (g_dsp_clients[i] != nullptr && g_dsp_clients[i]->unit == unit) {
            g_dsp_clients[i]->dead = true;
        }
    }
    mb_spin_unlock(&g_snd_svc_lock);
    mb_kq_notify_io();
}

void mb_sound_service_init(void) {
    mb_sound_set_unbind_cb(sound_on_unbind);
}

uint32_t mb_sound_default_unit(void) {
    uint32_t def = atomic_load_explicit(&g_default_unit, memory_order_relaxed);
    if (mb_sound_get(def) != nullptr) {
        return def;
    }
    for (uint32_t u = 0U; u < MB_SOUND_MAX_DEVS; u++) {
        if (mb_sound_get(u) != nullptr) {
            return u;
        }
    }
    return 0U;
}

void mb_sound_set_default_unit(uint32_t unit) {
    if (unit < MB_SOUND_MAX_DEVS) {
        atomic_store_explicit(&g_default_unit, unit, memory_order_relaxed);
    }
}

mb_errno_t mb_dsp_open(uint32_t unit, uint32_t open_flags,
                       mb_dsp_client_t *MB_NULLABLE *MB_NONNULL out)
    MB_REQUIRES(!&g_snd_svc_lock) {
    (void)open_flags;
    if (unit == UINT32_MAX) {
        unit = mb_sound_default_unit();
    }
    mb_sound_dev_t *dev = mb_sound_get(unit);
    if (dev == nullptr) {
        return MB_ENXIO;
    }
    mb_dsp_client_t *cl =
        (mb_dsp_client_t *)mb_kmalloc(sizeof(mb_dsp_client_t), alignof(mb_dsp_client_t));
    if (cl == nullptr) {
        return MB_ENOMEM;
    }
    memset(cl, 0, sizeof(*cl));
    mb_ref_init(&cl->refs, 1U);
    cl->unit = unit;
    cl->duplex = true;
    cl->trigger = 0x03; /* PCM_ENABLE_INPUT | PCM_ENABLE_OUTPUT */
    cl->play_vol_l = 100U;
    cl->play_vol_r = 100U;
    mb_pcm_params_default(&cl->params);
    mb_pcm_ring_init(&cl->play_ring, cl->play_storage, (uint32_t)sizeof(cl->play_storage));
    mb_pcm_ring_init(&cl->rec_ring, cl->rec_storage, (uint32_t)sizeof(cl->rec_storage));

    mb_spin_lock(&g_snd_svc_lock);
    ensure_unit_mixer_locked(unit);
    bool placed = false;
    for (size_t i = 0U; i < DSP_MAX_CLIENTS; i++) {
        if (g_dsp_clients[i] == nullptr) {
            g_dsp_clients[i] = cl;
            placed = true;
            break;
        }
    }
    mb_spin_unlock(&g_snd_svc_lock);

    if (!placed) {
        mb_kfree(cl, sizeof(mb_dsp_client_t), alignof(mb_dsp_client_t));
        return MB_ENOSPC;
    }
    *out = cl;
    return MB_OK;
}

void mb_dsp_retain(mb_dsp_client_t *MB_NONNULL cl) {
    mb_ref_acquire(&cl->refs);
}

void mb_dsp_release(mb_dsp_client_t *MB_NONNULL cl) MB_REQUIRES(!&g_snd_svc_lock) {
    if (!mb_ref_release(&cl->refs)) {
        return;
    }
    mb_spin_lock(&g_snd_svc_lock);
    for (size_t i = 0U; i < DSP_MAX_CLIENTS; i++) {
        if (g_dsp_clients[i] == cl) {
            g_dsp_clients[i] = nullptr;
            break;
        }
    }
    mb_spin_unlock(&g_snd_svc_lock);
    mb_kfree(cl, sizeof(mb_dsp_client_t), alignof(mb_dsp_client_t));
}

uint32_t mb_dsp_unit(const mb_dsp_client_t *MB_NONNULL cl) {
    return cl->unit;
}

bool mb_dsp_is_dead(const mb_dsp_client_t *MB_NONNULL cl) MB_REQUIRES(!&g_snd_svc_lock) {
    mb_spin_lock(&g_snd_svc_lock);
    bool d = cl->dead;
    mb_spin_unlock(&g_snd_svc_lock);
    return d || mb_sound_get(cl->unit) == nullptr;
}

mb_errno_t mb_dsp_write(mb_dsp_client_t *MB_NONNULL cl, const void *MB_NONNULL buf, size_t len,
                        bool nonblock, size_t *MB_NONNULL out_written,
                        mb_sleepable_t *MB_NONNULL ctx) MB_REQUIRES(ctx)
    MB_REQUIRES(!&g_snd_svc_lock) {
    (void)nonblock;
    if (mb_dsp_is_dead(cl)) {
        return MB_ENXIO;
    }
    mb_sound_dev_t *dev = mb_sound_get(cl->unit);
    if (dev == nullptr) {
        return MB_ENXIO;
    }
    if (len == 0U) {
        *out_written = 0U;
        return MB_OK;
    }

    mb_spin_lock(&g_snd_svc_lock);
    if (cl->dead) {
        mb_spin_unlock(&g_snd_svc_lock);
        return MB_ENXIO;
    }
    ensure_unit_mixer_locked(cl->unit);
    uint32_t fmt = cl->params.format;
    uint8_t ch = cl->params.channels;
    uint32_t master = g_unit_state[cl->unit].levels[0];
    uint32_t pcm_lvl = g_unit_state[cl->unit].levels[4];
    uint8_t vol_l = (uint8_t)((((master & 0xffU) * (pcm_lvl & 0xffU) / 100U) * cl->play_vol_l) / 100U);
    uint8_t vol_r =
        (uint8_t)(((((master >> 8) & 0xffU) * ((pcm_lvl >> 8) & 0xffU) / 100U) * cl->play_vol_r) /
                  100U);
    mb_spin_unlock(&g_snd_svc_lock);

    const uint8_t *src = (const uint8_t *)buf;
    size_t done = 0U;
    int16_t s16_chunk[256];

    while (done < len) {
        size_t chunk_bytes = len - done;
        uint32_t sb = mb_pcm_sample_bytes(fmt);
        if (sb == 0U) {
            return MB_EINVAL;
        }
        size_t max_bytes = MB_ARRAY_LEN(s16_chunk) * sb;
        if (chunk_bytes > max_bytes) {
            chunk_bytes = max_bytes;
        }
        size_t nsamp =
            mb_pcm_convert_to_s16le(fmt, ch, src + done, chunk_bytes, s16_chunk, MB_ARRAY_LEN(s16_chunk));
        if (nsamp == 0U) {
            break;
        }
        mb_pcm_apply_volume_s16le(s16_chunk, nsamp, ch, vol_l, vol_r);

        /* Blend into unit's vchan mix buffer so multiple concurrent clients mix cleanly. */
        int16_t hw_out[256];
        mb_spin_lock(&g_snd_svc_lock);
        snd_unit_state_t *ust = &g_unit_state[cl->unit];
        if (ust->active_writers > 0U && ust->vchan_mix_len >= nsamp) {
            memcpy(hw_out, ust->vchan_mix, nsamp * sizeof(int16_t));
            mb_pcm_mix_s16le(hw_out, s16_chunk, nsamp, 100U);
        } else {
            memcpy(hw_out, s16_chunk, nsamp * sizeof(int16_t));
        }
        memcpy(ust->vchan_mix, hw_out, nsamp * sizeof(int16_t));
        ust->vchan_mix_len = nsamp;
        ust->active_writers++;
        mb_spin_unlock(&g_snd_svc_lock);

        if (dev->ops->play_pcm != nullptr) {
            mb_errno_t perr = dev->ops->play_pcm(dev, hw_out, nsamp, ctx);
            if (mb_is_err(perr)) {
                mb_spin_lock(&g_snd_svc_lock);
                if (g_unit_state[cl->unit].active_writers > 0U) {
                    g_unit_state[cl->unit].active_writers--;
                }
                mb_spin_unlock(&g_snd_svc_lock);
                return perr;
            }
        }

        mb_spin_lock(&g_snd_svc_lock);
        if (g_unit_state[cl->unit].active_writers > 0U) {
            g_unit_state[cl->unit].active_writers--;
        }
        (void)mb_pcm_ring_write(&cl->play_ring, src + done, (uint32_t)chunk_bytes);
        uint8_t drain_tmp[256];
        while (mb_pcm_ring_avail(&cl->play_ring) > cl->params.frag_size) {
            (void)mb_pcm_ring_read(&cl->play_ring, drain_tmp, (uint32_t)sizeof(drain_tmp));
        }
        cl->play_bytes_total += chunk_bytes;
        cl->play_blocks++;
        mb_spin_unlock(&g_snd_svc_lock);

        done += chunk_bytes;
    }

    *out_written = done;
    return MB_OK;
}

mb_errno_t mb_dsp_read(mb_dsp_client_t *MB_NONNULL cl, void *MB_NONNULL buf, size_t len,
                       bool nonblock, size_t *MB_NONNULL out_read, mb_sleepable_t *MB_NONNULL ctx)
    MB_REQUIRES(ctx) MB_REQUIRES(!&g_snd_svc_lock) {
    (void)nonblock;
    if (mb_dsp_is_dead(cl)) {
        return MB_ENXIO;
    }
    mb_sound_dev_t *dev = mb_sound_get(cl->unit);
    if (dev == nullptr) {
        return MB_ENXIO;
    }
    if (len == 0U) {
        *out_read = 0U;
        return MB_OK;
    }

    mb_spin_lock(&g_snd_svc_lock);
    uint32_t fmt = cl->params.format;
    uint8_t ch = cl->params.channels;
    uint32_t rec_lvl = g_unit_state[cl->unit].levels[11];
    uint8_t rl = (uint8_t)(rec_lvl & 0xffU);
    uint8_t rr = (uint8_t)((rec_lvl >> 8) & 0xffU);
    mb_spin_unlock(&g_snd_svc_lock);

    uint32_t sb = mb_pcm_sample_bytes(fmt);
    if (sb == 0U) {
        return MB_EINVAL;
    }
    uint8_t *dst = (uint8_t *)buf;
    size_t done = 0U;
    int16_t s16_chunk[256];

    while (done + sb <= len) {
        size_t need_samp = (len - done) / sb;
        if (need_samp > MB_ARRAY_LEN(s16_chunk)) {
            need_samp = MB_ARRAY_LEN(s16_chunk);
        }
        size_t got_samp = 0U;
        if (dev->ops->capture_pcm != nullptr) {
            mb_errno_t cerr = dev->ops->capture_pcm(dev, s16_chunk, need_samp, &got_samp, ctx);
            if (mb_is_err(cerr)) {
                return cerr;
            }
        } else {
            memset(s16_chunk, 0, need_samp * sizeof(int16_t));
            got_samp = need_samp;
        }
        mb_pcm_apply_volume_s16le(s16_chunk, got_samp, ch, rl, rr);
        size_t wrote = mb_pcm_convert_from_s16le(fmt, s16_chunk, got_samp, dst + done, len - done);
        if (wrote == 0U) {
            break;
        }
        mb_spin_lock(&g_snd_svc_lock);
        cl->rec_bytes_total += wrote;
        cl->rec_blocks++;
        mb_spin_unlock(&g_snd_svc_lock);
        done += wrote;
    }

    *out_read = done;
    return MB_OK;
}

uint16_t mb_dsp_poll(mb_dsp_client_t *MB_NONNULL cl, uint16_t events)
    MB_REQUIRES(!&g_snd_svc_lock) {
    if (mb_dsp_is_dead(cl)) {
        return MB_POLLHUP | MB_POLLERR;
    }
    return (uint16_t)(events & (MB_POLLIN | MB_POLLOUT));
}

mb_errno_t mb_dsp_set_format(mb_dsp_client_t *MB_NONNULL cl, uint32_t *MB_NONNULL fmt)
    MB_REQUIRES(!&g_snd_svc_lock) {
    if (mb_dsp_is_dead(cl)) {
        return MB_ENXIO;
    }
    mb_spin_lock(&g_snd_svc_lock);
    if (*fmt != 0U) {
        if (mb_pcm_format_valid(*fmt)) {
            cl->params.format = *fmt;
        }
    }
    *fmt = cl->params.format;
    mb_spin_unlock(&g_snd_svc_lock);
    return MB_OK;
}

mb_errno_t mb_dsp_set_speed(mb_dsp_client_t *MB_NONNULL cl, uint32_t *MB_NONNULL hz)
    MB_REQUIRES(!&g_snd_svc_lock) {
    if (mb_dsp_is_dead(cl)) {
        return MB_ENXIO;
    }
    mb_spin_lock(&g_snd_svc_lock);
    if (*hz != 0U) {
        uint32_t r = *hz;
        if (r < 8000U) {
            r = 8000U;
        }
        if (r > 192000U) {
            r = 192000U;
        }
        cl->params.rate_hz = r;
    }
    *hz = cl->params.rate_hz;
    mb_spin_unlock(&g_snd_svc_lock);
    return MB_OK;
}

mb_errno_t mb_dsp_set_channels(mb_dsp_client_t *MB_NONNULL cl, uint32_t *MB_NONNULL ch)
    MB_REQUIRES(!&g_snd_svc_lock) {
    if (mb_dsp_is_dead(cl)) {
        return MB_ENXIO;
    }
    mb_spin_lock(&g_snd_svc_lock);
    if (*ch != 0U) {
        cl->params.channels = (*ch <= 1U) ? 1U : 2U;
    }
    *ch = cl->params.channels;
    mb_spin_unlock(&g_snd_svc_lock);
    return MB_OK;
}

mb_errno_t mb_dsp_set_fragment(mb_dsp_client_t *MB_NONNULL cl, uint32_t arg)
    MB_REQUIRES(!&g_snd_svc_lock) {
    if (mb_dsp_is_dead(cl)) {
        return MB_ENXIO;
    }
    mb_spin_lock(&g_snd_svc_lock);
    mb_errno_t err = mb_pcm_apply_setfragment(arg, &cl->params);
    mb_spin_unlock(&g_snd_svc_lock);
    return err;
}

mb_errno_t mb_dsp_get_params(mb_dsp_client_t *MB_NONNULL cl, mb_pcm_params_t *MB_NONNULL out)
    MB_REQUIRES(!&g_snd_svc_lock) {
    if (mb_dsp_is_dead(cl)) {
        return MB_ENXIO;
    }
    mb_spin_lock(&g_snd_svc_lock);
    *out = cl->params;
    mb_spin_unlock(&g_snd_svc_lock);
    return MB_OK;
}

mb_errno_t mb_dsp_get_ospace(mb_dsp_client_t *MB_NONNULL cl, mb_dsp_buf_info_t *MB_NONNULL out)
    MB_REQUIRES(!&g_snd_svc_lock) {
    if (mb_dsp_is_dead(cl)) {
        return MB_ENXIO;
    }
    mb_spin_lock(&g_snd_svc_lock);
    uint32_t free_b = mb_pcm_ring_free(&cl->play_ring);
    out->fragsize = cl->params.frag_size;
    out->fragstotal = cl->params.frag_count;
    out->bytes = free_b;
    out->fragments = (cl->params.frag_size > 0U) ? (free_b / cl->params.frag_size) : 0U;
    if (out->fragments > out->fragstotal) {
        out->fragments = out->fragstotal;
    }
    mb_spin_unlock(&g_snd_svc_lock);
    return MB_OK;
}

mb_errno_t mb_dsp_get_ispace(mb_dsp_client_t *MB_NONNULL cl, mb_dsp_buf_info_t *MB_NONNULL out)
    MB_REQUIRES(!&g_snd_svc_lock) {
    if (mb_dsp_is_dead(cl)) {
        return MB_ENXIO;
    }
    mb_spin_lock(&g_snd_svc_lock);
    out->fragsize = cl->params.frag_size;
    out->fragstotal = cl->params.frag_count;
    out->bytes = cl->params.frag_size;
    out->fragments = 1U;
    mb_spin_unlock(&g_snd_svc_lock);
    return MB_OK;
}

mb_errno_t mb_dsp_get_optr(mb_dsp_client_t *MB_NONNULL cl, mb_dsp_count_info_t *MB_NONNULL out)
    MB_REQUIRES(!&g_snd_svc_lock) {
    if (mb_dsp_is_dead(cl)) {
        return MB_ENXIO;
    }
    mb_spin_lock(&g_snd_svc_lock);
    out->bytes = (uint32_t)cl->play_bytes_total;
    out->blocks = cl->play_blocks;
    out->ptr = (uint32_t)(cl->play_bytes_total % (uint64_t)DSP_RING_BYTES);
    mb_spin_unlock(&g_snd_svc_lock);
    return MB_OK;
}

mb_errno_t mb_dsp_get_iptr(mb_dsp_client_t *MB_NONNULL cl, mb_dsp_count_info_t *MB_NONNULL out)
    MB_REQUIRES(!&g_snd_svc_lock) {
    if (mb_dsp_is_dead(cl)) {
        return MB_ENXIO;
    }
    mb_spin_lock(&g_snd_svc_lock);
    out->bytes = (uint32_t)cl->rec_bytes_total;
    out->blocks = cl->rec_blocks;
    out->ptr = (uint32_t)(cl->rec_bytes_total % (uint64_t)DSP_RING_BYTES);
    mb_spin_unlock(&g_snd_svc_lock);
    return MB_OK;
}

mb_errno_t mb_dsp_reset(mb_dsp_client_t *MB_NONNULL cl, mb_sleepable_t *MB_NONNULL ctx)
    MB_REQUIRES(ctx) MB_REQUIRES(!&g_snd_svc_lock) {
    if (mb_dsp_is_dead(cl)) {
        return MB_ENXIO;
    }
    mb_sound_dev_t *dev = mb_sound_get(cl->unit);
    if (dev != nullptr && dev->ops->stop != nullptr) {
        (void)dev->ops->stop(dev, true, ctx);
    }
    mb_spin_lock(&g_snd_svc_lock);
    mb_pcm_ring_reset(&cl->play_ring);
    mb_pcm_ring_reset(&cl->rec_ring);
    mb_spin_unlock(&g_snd_svc_lock);
    return MB_OK;
}

mb_errno_t mb_dsp_sync(mb_dsp_client_t *MB_NONNULL cl, mb_sleepable_t *MB_NONNULL ctx)
    MB_REQUIRES(ctx) MB_REQUIRES(!&g_snd_svc_lock) {
    (void)ctx;
    if (mb_dsp_is_dead(cl)) {
        return MB_ENXIO;
    }
    mb_spin_lock(&g_snd_svc_lock);
    mb_pcm_ring_reset(&cl->play_ring);
    mb_spin_unlock(&g_snd_svc_lock);
    return MB_OK;
}

mb_errno_t mb_dsp_get_trigger(mb_dsp_client_t *MB_NONNULL cl, int32_t *MB_NONNULL out)
    MB_REQUIRES(!&g_snd_svc_lock) {
    if (mb_dsp_is_dead(cl)) {
        return MB_ENXIO;
    }
    mb_spin_lock(&g_snd_svc_lock);
    *out = cl->trigger;
    mb_spin_unlock(&g_snd_svc_lock);
    return MB_OK;
}

mb_errno_t mb_dsp_set_trigger(mb_dsp_client_t *MB_NONNULL cl, int32_t trig)
    MB_REQUIRES(!&g_snd_svc_lock) {
    if (mb_dsp_is_dead(cl)) {
        return MB_ENXIO;
    }
    mb_spin_lock(&g_snd_svc_lock);
    cl->trigger = trig & 0x03;
    mb_spin_unlock(&g_snd_svc_lock);
    return MB_OK;
}

mb_errno_t mb_dsp_get_playvol(mb_dsp_client_t *MB_NONNULL cl, uint32_t *MB_NONNULL out_vol)
    MB_REQUIRES(!&g_snd_svc_lock) {
    if (mb_dsp_is_dead(cl)) {
        return MB_ENXIO;
    }
    mb_spin_lock(&g_snd_svc_lock);
    *out_vol = (uint32_t)cl->play_vol_l | ((uint32_t)cl->play_vol_r << 8);
    mb_spin_unlock(&g_snd_svc_lock);
    return MB_OK;
}

mb_errno_t mb_dsp_set_playvol(mb_dsp_client_t *MB_NONNULL cl, uint32_t vol)
    MB_REQUIRES(!&g_snd_svc_lock) {
    if (mb_dsp_is_dead(cl)) {
        return MB_ENXIO;
    }
    uint8_t l = (uint8_t)(vol & 0xffU);
    uint8_t r = (uint8_t)((vol >> 8) & 0xffU);
    if (l > 100U) {
        l = 100U;
    }
    if (r > 100U) {
        r = 100U;
    }
    mb_spin_lock(&g_snd_svc_lock);
    cl->play_vol_l = l;
    cl->play_vol_r = r;
    mb_spin_unlock(&g_snd_svc_lock);
    return MB_OK;
}

/* ---------------- OSS Mixer (/dev/mixerN) ---------------- */

static uint32_t resolve_mixer_unit(uint32_t unit) {
    return (unit == UINT32_MAX) ? mb_sound_default_unit() : unit;
}

mb_errno_t mb_mixer_read(uint32_t unit, uint32_t channel, uint32_t *MB_NONNULL out_val)
    MB_REQUIRES(!&g_snd_svc_lock) {
    uint32_t u = resolve_mixer_unit(unit);
    if (u >= MB_SOUND_MAX_DEVS || mb_sound_get(u) == nullptr) {
        return MB_ENXIO;
    }
    if (channel >= MB_MIXER_MAX_CHANS) {
        return MB_EINVAL;
    }
    mb_spin_lock(&g_snd_svc_lock);
    ensure_unit_mixer_locked(u);
    *out_val = g_unit_state[u].levels[channel];
    mb_spin_unlock(&g_snd_svc_lock);
    return MB_OK;
}

mb_errno_t mb_mixer_write(uint32_t unit, uint32_t channel, uint32_t *MB_NONNULL val)
    MB_REQUIRES(!&g_snd_svc_lock) {
    uint32_t u = resolve_mixer_unit(unit);
    mb_sound_dev_t *dev = mb_sound_get(u);
    if (u >= MB_SOUND_MAX_DEVS || dev == nullptr) {
        return MB_ENXIO;
    }
    if (channel >= MB_MIXER_MAX_CHANS) {
        return MB_EINVAL;
    }
    uint8_t l = (uint8_t)(*val & 0xffU);
    uint8_t r = (uint8_t)((*val >> 8) & 0xffU);
    if (l > 100U) {
        l = 100U;
    }
    if (r > 100U) {
        r = 100U;
    }
    uint32_t packed = (uint32_t)l | ((uint32_t)r << 8);
    mb_spin_lock(&g_snd_svc_lock);
    ensure_unit_mixer_locked(u);
    g_unit_state[u].levels[channel] = packed;
    g_unit_state[u].modify_counter++;
    mb_spin_unlock(&g_snd_svc_lock);

    if (channel == 0U && dev->ops->set_volume != nullptr) {
        (void)dev->ops->set_volume(dev, l, r);
    }
    *val = packed;
    return MB_OK;
}

mb_errno_t mb_mixer_get_recsrc(uint32_t unit, uint32_t *MB_NONNULL out_mask)
    MB_REQUIRES(!&g_snd_svc_lock) {
    uint32_t u = resolve_mixer_unit(unit);
    if (u >= MB_SOUND_MAX_DEVS || mb_sound_get(u) == nullptr) {
        return MB_ENXIO;
    }
    mb_spin_lock(&g_snd_svc_lock);
    ensure_unit_mixer_locked(u);
    *out_mask = g_unit_state[u].recsrc;
    mb_spin_unlock(&g_snd_svc_lock);
    return MB_OK;
}

mb_errno_t mb_mixer_set_recsrc(uint32_t unit, uint32_t mask) MB_REQUIRES(!&g_snd_svc_lock) {
    uint32_t u = resolve_mixer_unit(unit);
    if (u >= MB_SOUND_MAX_DEVS || mb_sound_get(u) == nullptr) {
        return MB_ENXIO;
    }
    mb_spin_lock(&g_snd_svc_lock);
    ensure_unit_mixer_locked(u);
    g_unit_state[u].recsrc = mask & ((1U << 6) | (1U << 7)); /* LINE | MIC */
    if (g_unit_state[u].recsrc == 0U) {
        g_unit_state[u].recsrc = (1U << 7);
    }
    g_unit_state[u].modify_counter++;
    mb_spin_unlock(&g_snd_svc_lock);
    return MB_OK;
}

uint32_t mb_mixer_modify_counter(uint32_t unit) MB_REQUIRES(!&g_snd_svc_lock) {
    uint32_t u = resolve_mixer_unit(unit);
    if (u >= MB_SOUND_MAX_DEVS) {
        return 0U;
    }
    mb_spin_lock(&g_snd_svc_lock);
    ensure_unit_mixer_locked(u);
    uint32_t c = g_unit_state[u].modify_counter;
    mb_spin_unlock(&g_snd_svc_lock);
    return c;
}

size_t mb_sound_format_sndstat(char *MB_NONNULL buf, size_t cap) {
    if (cap == 0U) {
        return 0U;
    }
    size_t pos = 0U;
    uint32_t def = mb_sound_default_unit();
    pos += (size_t)mb_snprintf(buf + pos, cap - pos, "Installed devices:\n");
    bool any = false;
    for (uint32_t u = 0U; u < MB_SOUND_MAX_DEVS && pos + 64U < cap; u++) {
        mb_sound_dev_t *d = mb_sound_get(u);
        if (d == nullptr) {
            continue;
        }
        any = true;
        pos += (size_t)mb_snprintf(buf + pos, cap - pos, "pcm%u: <%s> (%s%s%s)%s\n",
                                   (unsigned int)u, d->desc, d->has_play ? "play" : "",
                                   (d->has_play && d->has_rec) ? "/" : "",
                                   d->has_rec ? "rec" : "", (u == def) ? " default" : "");
    }
    if (!any && pos + 32U < cap) {
        pos += (size_t)mb_snprintf(buf + pos, cap - pos, "No devices installed.\n");
    }
    return pos;
}
