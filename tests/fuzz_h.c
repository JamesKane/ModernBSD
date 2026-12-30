/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026, James R Kane */
/*
 * Track H libFuzzer + ASan/UBSan target: fuzzes USB HID report descriptor
 * parsing, HID report decoding, boot kbd/mouse decoders, evdev ring overflow,
 * UAC descriptor parsing, HDA verb/format/pin-cfg helpers, and integer PCM
 * format conversion / mixing.
 */

#include <lib/input.h>
#include <lib/sound.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 2U) {
        return 0;
    }
    uint8_t mode = data[0] % 5U;
    const uint8_t *p = data + 1U;
    size_t n = size - 1U;

    if (mode == 0U) {
        /* Fuzz HID report descriptor parser + report decoder. */
        size_t rd_len = (n > 16U) ? (n - 16U) : n;
        mb_hid_rdesc_t rd = {};
        if (mb_is_ok(mb_hid_rdesc_parse(p, rd_len, &rd))) {
            const uint8_t *rep = (n > rd_len) ? (p + rd_len) : p;
            size_t rlen = (n > rd_len) ? (n - rd_len) : n;
            mb_evdev_event_t evs[MB_HID_MAX_EVENTS_PER_REPORT];
            (void)mb_hid_decode_report(&rd, rep, rlen, 12345ULL, evs, MB_ARRAY_LEN(evs));
        }
    } else if (mode == 1U) {
        /* Fuzz boot kbd/mouse decoders + evdev ring overflow. */
        mb_ev_ring_t ring;
        mb_ev_ring_init(&ring);
        mb_evdev_event_t evs[16];
        if (n >= 16U) {
            size_t c = mb_hid_decode_boot_kbd(p, p + 8U, 100ULL, evs, 16U);
            for (size_t i = 0U; i < c; i++) {
                mb_ev_ring_push(&ring, &evs[i]);
            }
        }
        uint8_t btns = 0U;
        size_t mc = mb_hid_decode_boot_mouse(p[0], p, n, 200ULL, &btns, evs, 16U);
        for (size_t i = 0U; i < mc; i++) {
            mb_ev_ring_push(&ring, &evs[i]);
        }
        mb_evdev_event_t out = {};
        while (mb_ev_ring_pop(&ring, &out)) {
        }
    } else if (mode == 2U) {
        /* Fuzz USB Audio Class (UAC) descriptor parser. */
        mb_uac_info_t uac = {};
        (void)mb_uac_parse_config(p, n, &uac);
    } else if (mode == 3U) {
        /* Fuzz HDA format, verb, and pin config helpers. */
        uint32_t raw = 0U;
        for (size_t i = 0U; i < n && i < 4U; i++) {
            raw |= (uint32_t)p[i] << (i * 8U);
        }
        mb_hda_pin_cfg_t pcfg = {};
        mb_hda_parse_pin_cfg(raw, &pcfg);
        (void)mb_hda_encode_fmt((raw & 0x3ffffU), (uint8_t)(8U * ((raw % 4U) + 1U)),
                                (uint8_t)((raw & 1U) + 1U));
        (void)mb_hda_make_verb((uint8_t)(raw & 0xfU), (uint8_t)((raw >> 4) & 0x7fU),
                               (raw >> 11) & 0xfffU, (raw >> 23) & 0xffU);
    } else {
        /* Fuzz integer PCM format conversions, volume, mixing, and setfragment. */
        static const uint32_t k_fmts[5] = {
            MB_AFMT_U8, MB_AFMT_S16_LE, MB_AFMT_S16_BE, MB_AFMT_S24_LE, MB_AFMT_S32_LE,
        };
        uint32_t fmt = k_fmts[p[0] % 5U];
        uint8_t ch = (uint8_t)((p[0] & 1U) + 1U);
        int16_t s16[64] = {};
        int16_t mix[64] = {};
        size_t ns = mb_pcm_convert_to_s16le(fmt, ch, p, n, s16, 64U);
        mb_pcm_apply_volume_s16le(s16, ns, ch, p[0], (n > 1U) ? p[1] : 50U);
        mb_pcm_mix_s16le(mix, s16, ns, (n > 2U) ? p[2] : 100U);
        uint8_t back[256] = {};
        (void)mb_pcm_convert_from_s16le(fmt, mix, ns, back, sizeof(back));

        mb_pcm_params_t pm = {};
        mb_pcm_params_default(&pm);
        uint32_t farg = (n >= 4U) ? ((uint32_t)p[0] | ((uint32_t)p[1] << 8) |
                                     ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24))
                                  : 0x0008000bU;
        (void)mb_pcm_apply_setfragment(farg, &pm);
        (void)mb_pcm_validate_params(&pm);
    }
    return 0;
}
