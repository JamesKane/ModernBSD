/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026, James R Kane */
/*
 * Layer 2 Pure C23 Input & USB HID Core implementation (docs/lld/input.md).
 * Zero raw-boundary lines, zero floating-point.
 */

#include <lib/input.h>
#include <mb/mem.h>

/* ---------------- Evdev Ring Buffer ---------------- */

void mb_ev_ring_init(mb_ev_ring_t *MB_NONNULL r) {
    memset(r, 0, sizeof(*r));
}

void mb_ev_ring_push(mb_ev_ring_t *MB_NONNULL r, const mb_evdev_event_t *MB_NONNULL ev) {
    if (r->count >= MB_EV_RING_CAP) {
        /* Drop oldest event and keep a single SYN_DROPPED marker at the head. */
        r->head = (r->head + 1U) % (uint32_t)MB_EV_RING_CAP;
        r->count--;
        r->dropped++;
        r->overflowed = true;
        r->buf[r->head] = (mb_evdev_event_t){
            .time_ns = ev->time_ns,
            .type = MB_EV_SYN,
            .code = MB_SYN_DROPPED,
            .value = 0,
        };
    }
    r->buf[r->tail] = *ev;
    r->tail = (r->tail + 1U) % (uint32_t)MB_EV_RING_CAP;
    r->count++;
}

bool mb_ev_ring_pop(mb_ev_ring_t *MB_NONNULL r, mb_evdev_event_t *MB_NONNULL out) {
    if (r->count == 0U) {
        return false;
    }
    *out = r->buf[r->head];
    r->head = (r->head + 1U) % (uint32_t)MB_EV_RING_CAP;
    r->count--;
    if (r->count == 0U) {
        r->overflowed = false;
    }
    return true;
}

bool mb_ev_ring_empty(const mb_ev_ring_t *MB_NONNULL r) {
    return r->count == 0U;
}

void mb_ev_bit_set(uint8_t *MB_NONNULL bits, size_t byte_len, uint32_t bit) {
    size_t idx = (size_t)(bit >> 3);
    if (idx < byte_len) {
        bits[idx] |= (uint8_t)(1U << (bit & 7U));
    }
}

void mb_ev_bit_clear(uint8_t *MB_NONNULL bits, size_t byte_len, uint32_t bit) {
    size_t idx = (size_t)(bit >> 3);
    if (idx < byte_len) {
        bits[idx] &= (uint8_t)~(1U << (bit & 7U));
    }
}

bool mb_ev_bit_test(const uint8_t *MB_NONNULL bits, size_t byte_len, uint32_t bit) {
    size_t idx = (size_t)(bit >> 3);
    if (idx >= byte_len) {
        return false;
    }
    return (bits[idx] & (uint8_t)(1U << (bit & 7U))) != 0U;
}

/* ---------------- USB HID Usage Page 0x07 -> Evdev KEY_* ---------------- */

static const uint16_t k_hid_to_evdev[256] = {
    [0x04] = 30U,  /* KEY_A */
    [0x05] = 48U,  /* KEY_B */
    [0x06] = 46U,  /* KEY_C */
    [0x07] = 32U,  /* KEY_D */
    [0x08] = 18U,  /* KEY_E */
    [0x09] = 33U,  /* KEY_F */
    [0x0a] = 34U,  /* KEY_G */
    [0x0b] = 35U,  /* KEY_H */
    [0x0c] = 23U,  /* KEY_I */
    [0x0d] = 36U,  /* KEY_J */
    [0x0e] = 37U,  /* KEY_K */
    [0x0f] = 38U,  /* KEY_L */
    [0x10] = 50U,  /* KEY_M */
    [0x11] = 49U,  /* KEY_N */
    [0x12] = 24U,  /* KEY_O */
    [0x13] = 25U,  /* KEY_P */
    [0x14] = 16U,  /* KEY_Q */
    [0x15] = 19U,  /* KEY_R */
    [0x16] = 31U,  /* KEY_S */
    [0x17] = 20U,  /* KEY_T */
    [0x18] = 22U,  /* KEY_U */
    [0x19] = 47U,  /* KEY_V */
    [0x1a] = 17U,  /* KEY_W */
    [0x1b] = 45U,  /* KEY_X */
    [0x1c] = 21U,  /* KEY_Y */
    [0x1d] = 44U,  /* KEY_Z */
    [0x1e] = 2U,   /* KEY_1 */
    [0x1f] = 3U,   /* KEY_2 */
    [0x20] = 4U,   /* KEY_3 */
    [0x21] = 5U,   /* KEY_4 */
    [0x22] = 6U,   /* KEY_5 */
    [0x23] = 7U,   /* KEY_6 */
    [0x24] = 8U,   /* KEY_7 */
    [0x25] = 9U,   /* KEY_8 */
    [0x26] = 10U,  /* KEY_9 */
    [0x27] = 11U,  /* KEY_0 */
    [0x28] = 28U,  /* KEY_ENTER */
    [0x29] = 1U,   /* KEY_ESC */
    [0x2a] = 14U,  /* KEY_BACKSPACE */
    [0x2b] = 15U,  /* KEY_TAB */
    [0x2c] = 57U,  /* KEY_SPACE */
    [0x2d] = 12U,  /* KEY_MINUS */
    [0x2e] = 13U,  /* KEY_EQUAL */
    [0x2f] = 26U,  /* KEY_LEFTBRACE */
    [0x30] = 27U,  /* KEY_RIGHTBRACE */
    [0x31] = 43U,  /* KEY_BACKSLASH */
    [0x33] = 39U,  /* KEY_SEMICOLON */
    [0x34] = 40U,  /* KEY_APOSTROPHE */
    [0x35] = 41U,  /* KEY_GRAVE */
    [0x36] = 51U,  /* KEY_COMMA */
    [0x37] = 52U,  /* KEY_DOT */
    [0x38] = 53U,  /* KEY_SLASH */
    [0x39] = 58U,  /* KEY_CAPSLOCK */
    [0x3a] = 59U,  /* KEY_F1 */
    [0x3b] = 60U,  /* KEY_F2 */
    [0x3c] = 61U,  /* KEY_F3 */
    [0x3d] = 62U,  /* KEY_F4 */
    [0x3e] = 63U,  /* KEY_F5 */
    [0x3f] = 64U,  /* KEY_F6 */
    [0x40] = 65U,  /* KEY_F7 */
    [0x41] = 66U,  /* KEY_F8 */
    [0x42] = 67U,  /* KEY_F9 */
    [0x43] = 68U,  /* KEY_F10 */
    [0x44] = 87U,  /* KEY_F11 */
    [0x45] = 88U,  /* KEY_F12 */
    [0x4a] = 102U, /* KEY_HOME */
    [0x4b] = 104U, /* KEY_PAGEUP */
    [0x4c] = 111U, /* KEY_DELETE */
    [0x4d] = 107U, /* KEY_END */
    [0x4e] = 109U, /* KEY_PAGEDOWN */
    [0x4f] = 106U, /* KEY_RIGHT */
    [0x50] = 105U, /* KEY_LEFT */
    [0x51] = 108U, /* KEY_DOWN */
    [0x52] = 103U, /* KEY_UP */
    [0xe0] = 29U,  /* KEY_LEFTCTRL */
    [0xe1] = 42U,  /* KEY_LEFTSHIFT */
    [0xe2] = 56U,  /* KEY_LEFTALT */
    [0xe3] = 125U, /* KEY_LEFTMETA */
    [0xe4] = 97U,  /* KEY_RIGHTCTRL */
    [0xe5] = 54U,  /* KEY_RIGHTSHIFT */
    [0xe6] = 100U, /* KEY_RIGHTALT */
    [0xe7] = 126U, /* KEY_RIGHTMETA */
};

uint16_t mb_hid_usage_to_evdev_key(uint8_t hid_code) {
    return k_hid_to_evdev[hid_code];
}

uint8_t mb_evdev_key_to_ascii(uint16_t key_code, bool shift, bool ctrl) {
    static const char k_unshifted[58] = {
        [2] = '1',  [3] = '2',  [4] = '3',  [5] = '4',  [6] = '5',  [7] = '6',  [8] = '7',
        [9] = '8',  [10] = '9', [11] = '0', [12] = '-', [13] = '=', [14] = 0x7f, [15] = '\t',
        [16] = 'q', [17] = 'w', [18] = 'e', [19] = 'r', [20] = 't', [21] = 'y', [22] = 'u',
        [23] = 'i', [24] = 'o', [25] = 'p', [26] = '[', [27] = ']', [28] = '\r', [30] = 'a',
        [31] = 's', [32] = 'd', [33] = 'f', [34] = 'g', [35] = 'h', [36] = 'j', [37] = 'k',
        [38] = 'l', [39] = ';', [40] = '\'', [41] = '`', [43] = '\\', [44] = 'z', [45] = 'x',
        [46] = 'c', [47] = 'v', [48] = 'b', [49] = 'n', [50] = 'm', [51] = ',', [52] = '.',
        [53] = '/', [57] = ' ',
    };
    static const char k_shifted[58] = {
        [2] = '!',  [3] = '@',  [4] = '#',  [5] = '$',  [6] = '%',  [7] = '^',  [8] = '&',
        [9] = '*',  [10] = '(', [11] = ')', [12] = '_', [13] = '+', [14] = 0x7f, [15] = '\t',
        [16] = 'Q', [17] = 'W', [18] = 'E', [19] = 'R', [20] = 'T', [21] = 'Y', [22] = 'U',
        [23] = 'I', [24] = 'O', [25] = 'P', [26] = '{', [27] = '}', [28] = '\r', [30] = 'A',
        [31] = 'S', [32] = 'D', [33] = 'F', [34] = 'G', [35] = 'H', [36] = 'J', [37] = 'K',
        [38] = 'L', [39] = ':', [40] = '"', [41] = '~', [43] = '|', [44] = 'Z', [45] = 'X',
        [46] = 'C', [47] = 'V', [48] = 'B', [49] = 'N', [50] = 'M', [51] = '<', [52] = '>',
        [53] = '?', [57] = ' ',
    };
    if (key_code == 1U) {
        return 0x1bU;
    }
    if (key_code >= 58U) {
        return 0U;
    }
    char base = k_unshifted[key_code];
    if (base == '\0') {
        return 0U;
    }
    if (ctrl && base >= 'a' && base <= 'z') {
        return (uint8_t)(base - 'a' + 1);
    }
    return (uint8_t)(shift ? k_shifted[key_code] : base);
}

/* ---------------- USB HID Report Descriptor Parser ---------------- */

typedef struct {
    uint16_t usage_page;
    int32_t logical_min;
    int32_t logical_max;
    uint8_t report_size;
    uint8_t report_count;
    uint8_t report_id;
} hid_global_t;

typedef struct {
    uint16_t usages[MB_HID_MAX_USAGES];
    uint8_t usage_count;
    uint16_t usage_min;
    uint16_t usage_max;
    bool has_usage_range;
} hid_local_t;

static int32_t sign_extend_u32(uint32_t val, uint8_t bytes) {
    if (bytes == 1U) {
        return (int32_t)(int8_t)(val & 0xffU);
    }
    if (bytes == 2U) {
        return (int32_t)(int16_t)(val & 0xffffU);
    }
    return (int32_t)val;
}

mb_errno_t mb_hid_rdesc_parse(const uint8_t *MB_NONNULL data, size_t len,
                              mb_hid_rdesc_t *MB_NONNULL out) {
    if (len == 0U || len > 4096U) {
        return MB_EINVAL;
    }
    memset(out, 0, sizeof(*out));
    out->kind = MB_INPUT_KIND_KEYBOARD;

    hid_global_t gstack[8] = {};
    size_t gdepth = 0U;
    hid_global_t g = {};
    hid_local_t l = {};

    /* Per-report-id bit cursor (report_id 0..15 tracked). */
    uint32_t bit_pos[16] = {};
    uint32_t coll_depth = 0U;
    bool app_set = false;
    bool has_rel = false;
    bool has_abs = false;
    bool has_mt = false;
    bool has_kbd = false;
    bool has_gamepad = false;

    size_t pos = 0U;
    while (pos < len) {
        uint8_t hdr = data[pos++];
        if (hdr == 0xfeU) {
            /* Long item: skip cleanly with bounds check. */
            if (pos + 2U > len) {
                return MB_EINVAL;
            }
            uint8_t dsz = data[pos];
            pos += 2U;
            if (pos + dsz > len) {
                return MB_EINVAL;
            }
            pos += dsz;
            continue;
        }

        uint8_t size_code = hdr & 0x03U;
        uint8_t dsz = (size_code == 3U) ? 4U : size_code;
        uint8_t type = (uint8_t)((hdr >> 2) & 0x03U);
        uint8_t tag = (uint8_t)((hdr >> 4) & 0x0fU);

        if (pos + dsz > len) {
            return MB_EINVAL;
        }
        uint32_t uval = 0U;
        for (uint8_t b = 0U; b < dsz; b++) {
            uval |= (uint32_t)data[pos + b] << (b * 8U);
        }
        int32_t sval = sign_extend_u32(uval, dsz);
        pos += dsz;

        if (type == 0U) {
            /* Main item */
            if (tag == 0x0aU) {
                /* Collection */
                if (coll_depth >= 8U) {
                    return MB_EINVAL;
                }
                if (coll_depth == 0U && !app_set) {
                    app_set = true;
                    out->app_usage_page = g.usage_page;
                    out->app_usage = (l.usage_count > 0U) ? l.usages[0] : l.usage_min;
                }
                coll_depth++;
            } else if (tag == 0x0cU) {
                /* End Collection */
                if (coll_depth == 0U) {
                    return MB_EINVAL;
                }
                coll_depth--;
            } else if (tag == 0x08U) {
                /* Input item */
                uint32_t rsize = g.report_size;
                uint32_t rcnt = g.report_count;
                if (rsize == 0U || rsize > 32U || rcnt == 0U || rcnt > 64U) {
                    memset(&l, 0, sizeof(l));
                    continue;
                }
                uint8_t rid_slot = (g.report_id < 16U) ? g.report_id : 0U;
                uint32_t cur_bit = bit_pos[rid_slot];
                uint32_t span = rsize * rcnt;
                if (cur_bit + span > 4096U) {
                    return MB_EINVAL;
                }
                bit_pos[rid_slot] = cur_bit + span;

                if ((uval & MB_HID_FLAG_CONSTANT) == 0U && out->field_count < MB_HID_MAX_FIELDS) {
                    mb_hid_field_t *f = &out->fields[out->field_count++];
                    f->report_id = g.report_id;
                    f->bit_offset = (uint16_t)cur_bit;
                    f->bit_size = (uint8_t)rsize;
                    f->report_count = (uint8_t)rcnt;
                    f->usage_page = g.usage_page;
                    f->usage_min = l.has_usage_range ? l.usage_min : 0U;
                    f->usage_max = l.has_usage_range ? l.usage_max : 0U;
                    f->usage_count = l.usage_count;
                    for (uint8_t i = 0U; i < l.usage_count; i++) {
                        f->usages[i] = l.usages[i];
                    }
                    f->logical_min = g.logical_min;
                    f->logical_max = g.logical_max;
                    f->flags = uval;

                    if (g.usage_page == 0x07U) {
                        has_kbd = true;
                    } else if (g.usage_page == 0x0dU) {
                        has_mt = true;
                    } else if (g.usage_page == 0x01U) {
                        if ((uval & MB_HID_FLAG_RELATIVE) != 0U) {
                            has_rel = true;
                        } else {
                            has_abs = true;
                        }
                    }
                }
            }
            memset(&l, 0, sizeof(l));
        } else if (type == 1U) {
            /* Global item */
            switch (tag) {
            case 0x00U:
                g.usage_page = (uint16_t)(uval & 0xffffU);
                break;
            case 0x01U:
                g.logical_min = sval;
                break;
            case 0x02U:
                g.logical_max = sval;
                break;
            case 0x07U:
                g.report_size = (uint8_t)(uval & 0xffU);
                break;
            case 0x08U:
                g.report_id = (uint8_t)(uval & 0xffU);
                if (g.report_id != 0U) {
                    out->has_report_ids = true;
                }
                break;
            case 0x09U:
                g.report_count = (uint8_t)(uval & 0xffU);
                break;
            case 0x0aU: /* Push */
                if (gdepth >= 8U) {
                    return MB_EINVAL;
                }
                gstack[gdepth++] = g;
                break;
            case 0x0bU: /* Pop */
                if (gdepth == 0U) {
                    return MB_EINVAL;
                }
                g = gstack[--gdepth];
                break;
            default:
                break;
            }
        } else if (type == 2U) {
            /* Local item */
            switch (tag) {
            case 0x00U: /* Usage */
                if (l.usage_count < MB_HID_MAX_USAGES) {
                    l.usages[l.usage_count++] = (uint16_t)(uval & 0xffffU);
                }
                break;
            case 0x01U: /* Usage Min */
                l.usage_min = (uint16_t)(uval & 0xffffU);
                l.has_usage_range = true;
                break;
            case 0x02U: /* Usage Max */
                l.usage_max = (uint16_t)(uval & 0xffffU);
                l.has_usage_range = true;
                break;
            default:
                break;
            }
        }
    }

    if (out->app_usage_page == 0x01U && (out->app_usage == 0x04U || out->app_usage == 0x05U)) {
        has_gamepad = true;
    }

    if (has_gamepad) {
        out->kind = MB_INPUT_KIND_GAMEPAD;
    } else if (out->app_usage_page == 0x0dU || has_mt) {
        out->kind = (out->app_usage == 0x05U) ? MB_INPUT_KIND_TOUCHPAD : MB_INPUT_KIND_TABLET;
    } else if (out->app_usage_page == 0x01U && out->app_usage == 0x02U) {
        out->kind = has_abs && !has_rel ? MB_INPUT_KIND_TABLET : MB_INPUT_KIND_MOUSE;
    } else if (out->app_usage_page == 0x01U && out->app_usage == 0x06U) {
        out->kind = MB_INPUT_KIND_KEYBOARD;
    } else if (has_kbd) {
        out->kind = MB_INPUT_KIND_KEYBOARD;
    } else if (has_rel) {
        out->kind = MB_INPUT_KIND_MOUSE;
    } else if (has_abs) {
        out->kind = MB_INPUT_KIND_TABLET;
    }

    return (out->field_count > 0U || app_set) ? MB_OK : MB_EINVAL;
}

int32_t mb_hid_extract_bits(const uint8_t *MB_NONNULL report, size_t report_len,
                            uint32_t bit_offset, uint8_t bit_size, bool is_signed) {
    if (bit_size == 0U || bit_size > 32U || report_len == 0U) {
        return 0;
    }
    uint64_t total_bits = (uint64_t)report_len * 8ULL;
    if ((uint64_t)bit_offset + (uint64_t)bit_size > total_bits) {
        return 0;
    }
    uint32_t acc = 0U;
    for (uint8_t i = 0U; i < bit_size; i++) {
        uint32_t bpos = bit_offset + i;
        uint8_t byte_val = report[bpos >> 3];
        if ((byte_val & (1U << (bpos & 7U))) != 0U) {
            acc |= (1U << i);
        }
    }
    if (is_signed && bit_size < 32U && (acc & (1U << (bit_size - 1U))) != 0U) {
        acc |= (~0U << bit_size);
    }
    return (int32_t)acc;
}

static void emit_ev(mb_evdev_event_t *MB_NONNULL out, size_t max_events, size_t *MB_NONNULL n,
                    uint64_t time_ns, uint16_t type, uint16_t code, int32_t value) {
    if (*n < max_events) {
        out[(*n)++] = (mb_evdev_event_t){
            .time_ns = time_ns,
            .type = type,
            .code = code,
            .value = value,
        };
    }
}

size_t mb_hid_decode_report(const mb_hid_rdesc_t *MB_NONNULL rd, const uint8_t *MB_NONNULL report,
                            size_t report_len, uint64_t time_ns, mb_evdev_event_t *MB_NONNULL out,
                            size_t max_events) {
    if (report_len == 0U || max_events == 0U) {
        return 0U;
    }
    uint8_t rid = 0U;
    const uint8_t *payload = report;
    size_t plen = report_len;
    if (rd->has_report_ids) {
        rid = report[0];
        payload = report + 1U;
        plen = report_len - 1U;
    }

    size_t n = 0U;
    for (size_t i = 0U; i < rd->field_count && n + 1U < max_events; i++) {
        const mb_hid_field_t *f = &rd->fields[i];
        if (f->report_id != rid) {
            continue;
        }
        bool is_signed = f->logical_min < 0;
        bool is_var = (f->flags & MB_HID_FLAG_VARIABLE) != 0U;
        bool is_rel = (f->flags & MB_HID_FLAG_RELATIVE) != 0U;

        for (uint8_t c = 0U; c < f->report_count && n + 1U < max_events; c++) {
            uint32_t boff = (uint32_t)f->bit_offset + (uint32_t)c * (uint32_t)f->bit_size;
            int32_t val = mb_hid_extract_bits(payload, plen, boff, f->bit_size, is_signed);
            uint16_t usage = 0U;
            if (c < f->usage_count) {
                usage = f->usages[c];
            } else if (f->usage_max >= f->usage_min && f->usage_max != 0U) {
                uint32_t u = (uint32_t)f->usage_min + c;
                usage = (u <= f->usage_max) ? (uint16_t)u : f->usage_max;
            } else if (f->usage_count > 0U) {
                usage = f->usages[f->usage_count - 1U];
            }

            if (f->usage_page == 0x09U) {
                /* Buttons */
                uint16_t btn = (rd->kind == MB_INPUT_KIND_GAMEPAD)
                                   ? (uint16_t)(MB_BTN_SOUTH + ((usage > 0U) ? (usage - 1U) : c))
                                   : (uint16_t)(MB_BTN_LEFT + ((usage > 0U) ? (usage - 1U) : c));
                emit_ev(out, max_events - 1U, &n, time_ns, MB_EV_KEY, btn, val != 0 ? 1 : 0);
            } else if (f->usage_page == 0x07U) {
                /* Keyboard */
                if (is_var) {
                    uint16_t key = mb_hid_usage_to_evdev_key((uint8_t)(usage & 0xffU));
                    if (key != 0U) {
                        emit_ev(out, max_events - 1U, &n, time_ns, MB_EV_KEY, key,
                                val != 0 ? 1 : 0);
                    }
                } else if (val >= 4 && val < 256) {
                    uint16_t key = mb_hid_usage_to_evdev_key((uint8_t)val);
                    if (key != 0U) {
                        emit_ev(out, max_events - 1U, &n, time_ns, MB_EV_KEY, key, 1);
                    }
                }
            } else if (f->usage_page == 0x01U) {
                /* Generic Desktop (X, Y, Z, Rx, Ry, Rz, Wheel, Hat Switch) */
                if (is_rel) {
                    uint16_t rc = (usage == 0x30U) ? MB_REL_X
                                                   : ((usage == 0x31U) ? MB_REL_Y : MB_REL_WHEEL);
                    if (val != 0) {
                        emit_ev(out, max_events - 1U, &n, time_ns, MB_EV_REL, rc, val);
                    }
                } else {
                    if (usage == 0x39U) {
                        /* Hat Switch (0..7 = N..NW, 8/null = centered) */
                        static const int8_t k_hx[8] = { 0, 1, 1, 1, 0, -1, -1, -1 };
                        static const int8_t k_hy[8] = { -1, -1, 0, 1, 1, 1, 0, -1 };
                        int32_t hx = (val >= 0 && val < 8) ? k_hx[val] : 0;
                        int32_t hy = (val >= 0 && val < 8) ? k_hy[val] : 0;
                        emit_ev(out, max_events - 1U, &n, time_ns, MB_EV_ABS, MB_ABS_HAT0X, hx);
                        emit_ev(out, max_events - 1U, &n, time_ns, MB_EV_ABS, MB_ABS_HAT0Y, hy);
                    } else {
                        uint16_t ac = MB_ABS_X;
                        if (usage == 0x31U) {
                            ac = MB_ABS_Y;
                        } else if (usage == 0x32U) {
                            ac = MB_ABS_Z;
                        } else if (usage == 0x33U) {
                            ac = MB_ABS_RX;
                        } else if (usage == 0x34U) {
                            ac = MB_ABS_RY;
                        } else if (usage == 0x35U) {
                            ac = MB_ABS_RZ;
                        }
                        emit_ev(out, max_events - 1U, &n, time_ns, MB_EV_ABS, ac, val);
                    }
                }
            } else if (f->usage_page == 0x0dU) {
                /* Digitizer / Touchpad */
                if (usage == 0x42U) {
                    emit_ev(out, max_events - 1U, &n, time_ns, MB_EV_KEY, MB_BTN_TOUCH,
                            val != 0 ? 1 : 0);
                } else if (usage == 0x51U) {
                    emit_ev(out, max_events - 1U, &n, time_ns, MB_EV_ABS, MB_ABS_MT_TRACKING_ID,
                            val);
                } else if (usage == 0x30U) {
                    emit_ev(out, max_events - 1U, &n, time_ns, MB_EV_ABS, MB_ABS_PRESSURE, val);
                }
            }
        }
    }

    if (n > 0U && n < max_events) {
        emit_ev(out, max_events, &n, time_ns, MB_EV_SYN, MB_SYN_REPORT, 0);
    }
    return n;
}

size_t mb_hid_decode_boot_kbd(const uint8_t prev_report[static 8], const uint8_t report[static 8],
                              uint64_t time_ns, mb_evdev_event_t *MB_NONNULL out,
                              size_t max_events) {
    if (max_events < 2U) {
        return 0U;
    }
    size_t n = 0U;
    static const uint16_t k_mod_keys[8] = {
        29U,  /* KEY_LEFTCTRL */
        42U,  /* KEY_LEFTSHIFT */
        56U,  /* KEY_LEFTALT */
        125U, /* KEY_LEFTMETA */
        97U,  /* KEY_RIGHTCTRL */
        54U,  /* KEY_RIGHTSHIFT */
        100U, /* KEY_RIGHTALT */
        126U, /* KEY_RIGHTMETA */
    };
    uint8_t mod_diff = prev_report[0] ^ report[0];
    for (uint8_t b = 0U; b < 8U; b++) {
        if ((mod_diff & (1U << b)) != 0U) {
            emit_ev(out, max_events - 1U, &n, time_ns, MB_EV_KEY, k_mod_keys[b],
                    (report[0] & (1U << b)) != 0U ? 1 : 0);
        }
    }

    /* Key releases */
    for (size_t i = 2U; i < 8U; i++) {
        uint8_t c = prev_report[i];
        if (c < 4U) {
            continue;
        }
        bool still = false;
        for (size_t j = 2U; j < 8U; j++) {
            if (report[j] == c) {
                still = true;
                break;
            }
        }
        if (!still) {
            uint16_t ek = mb_hid_usage_to_evdev_key(c);
            if (ek != 0U) {
                emit_ev(out, max_events - 1U, &n, time_ns, MB_EV_KEY, ek, 0);
            }
        }
    }

    /* Key presses */
    for (size_t i = 2U; i < 8U; i++) {
        uint8_t c = report[i];
        if (c < 4U) {
            continue;
        }
        bool was = false;
        for (size_t j = 2U; j < 8U; j++) {
            if (prev_report[j] == c) {
                was = true;
                break;
            }
        }
        if (!was) {
            uint16_t ek = mb_hid_usage_to_evdev_key(c);
            if (ek != 0U) {
                emit_ev(out, max_events - 1U, &n, time_ns, MB_EV_KEY, ek, 1);
            }
        }
    }

    if (n > 0U && n < max_events) {
        emit_ev(out, max_events, &n, time_ns, MB_EV_SYN, MB_SYN_REPORT, 0);
    }
    return n;
}

size_t mb_hid_decode_boot_mouse(uint8_t prev_buttons, const uint8_t *MB_NONNULL report,
                                size_t report_len, uint64_t time_ns,
                                uint8_t *MB_NONNULL out_buttons, mb_evdev_event_t *MB_NONNULL out,
                                size_t max_events) {
    if (report_len < 3U || max_events < 2U) {
        *out_buttons = prev_buttons;
        return 0U;
    }
    size_t n = 0U;
    uint8_t btns = report[0] & 0x1fU;
    uint8_t diff = btns ^ prev_buttons;
    static const uint16_t k_mbtns[5] = {
        MB_BTN_LEFT, MB_BTN_RIGHT, MB_BTN_MIDDLE, MB_BTN_SIDE, MB_BTN_EXTRA,
    };
    for (uint8_t b = 0U; b < 5U; b++) {
        if ((diff & (1U << b)) != 0U) {
            emit_ev(out, max_events - 1U, &n, time_ns, MB_EV_KEY, k_mbtns[b],
                    (btns & (1U << b)) != 0U ? 1 : 0);
        }
    }
    int32_t dx = (int32_t)(int8_t)report[1];
    int32_t dy = (int32_t)(int8_t)report[2];
    if (dx != 0) {
        emit_ev(out, max_events - 1U, &n, time_ns, MB_EV_REL, MB_REL_X, dx);
    }
    if (dy != 0) {
        emit_ev(out, max_events - 1U, &n, time_ns, MB_EV_REL, MB_REL_Y, dy);
    }
    if (report_len >= 4U) {
        int32_t wheel = (int32_t)(int8_t)report[3];
        if (wheel != 0) {
            emit_ev(out, max_events - 1U, &n, time_ns, MB_EV_REL, MB_REL_WHEEL, wheel);
        }
    }
    *out_buttons = btns;
    if (n > 0U && n < max_events) {
        emit_ev(out, max_events, &n, time_ns, MB_EV_SYN, MB_SYN_REPORT, 0);
    }
    return n;
}
