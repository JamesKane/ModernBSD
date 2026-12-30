/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026, James R Kane */
/*
 * Layer 4 Zero-Raw Input Device Registry (docs/lld/input.md).
 */

#include <arch/platform.h>
#include <drivers/input.h>
#include <mb/log.h>
#include <mb/mem.h>
#include <mb/sync.h>

static mb_spinlock_t g_input_reg_lock = MB_SPINLOCK_INIT_RANK(MB_RANK_INPUT);
static mb_input_dev_t *MB_NULLABLE g_input_devs[MB_INPUT_MAX_DEVS]
    MB_GUARDED_BY(g_input_reg_lock);

static mb_input_event_cb_t g_on_event = nullptr;
static mb_input_unbind_cb_t g_on_unbind = nullptr;
static mb_input_console_char_cb_t g_on_console_char = nullptr;

static atomic_uint_least64_t g_total_events = 0ULL;
static atomic_uint_least32_t g_unbinds = 0U;
static atomic_bool g_shift_held = false;
static atomic_bool g_ctrl_held = false;

void mb_input_set_callbacks(mb_input_event_cb_t MB_NULLABLE on_event,
                            mb_input_unbind_cb_t MB_NULLABLE on_unbind,
                            mb_input_console_char_cb_t MB_NULLABLE on_console_char) {
    g_on_event = on_event;
    g_on_unbind = on_unbind;
    g_on_console_char = on_console_char;
}

mb_errno_t mb_input_register(mb_input_dev_t *MB_NONNULL dev) MB_REQUIRES(!&g_input_reg_lock) {
    mb_spin_lock(&g_input_reg_lock);
    for (uint32_t i = 0U; i < MB_INPUT_MAX_DEVS; i++) {
        if (g_input_devs[i] == nullptr) {
            dev->unit = i;
            dev->active = true;
            if (dev->repeat_delay_ms == 0U) {
                dev->repeat_delay_ms = 250U;
                dev->repeat_period_ms = 33U;
            }
            mb_ev_bit_set(dev->ev_bits, sizeof(dev->ev_bits), MB_EV_SYN);
            atomic_init(&dev->events_rx, 0ULL);
            g_input_devs[i] = dev;
            mb_spin_unlock(&g_input_reg_lock);
            return MB_OK;
        }
    }
    mb_spin_unlock(&g_input_reg_lock);
    return MB_ENOSPC;
}

void mb_input_unregister(mb_input_dev_t *MB_NONNULL dev) MB_REQUIRES(!&g_input_reg_lock) {
    uint32_t unit = dev->unit;
    bool removed = false;
    mb_spin_lock(&g_input_reg_lock);
    if (unit < MB_INPUT_MAX_DEVS && g_input_devs[unit] == dev) {
        dev->active = false;
        g_input_devs[unit] = nullptr;
        removed = true;
    }
    mb_spin_unlock(&g_input_reg_lock);
    if (removed && g_on_unbind != nullptr) {
        g_on_unbind(unit);
    }
}

mb_input_dev_t *MB_NULLABLE mb_input_get(uint32_t unit) MB_REQUIRES(!&g_input_reg_lock) {
    if (unit >= MB_INPUT_MAX_DEVS) {
        return nullptr;
    }
    mb_spin_lock(&g_input_reg_lock);
    mb_input_dev_t *d = g_input_devs[unit];
    if (d != nullptr && !d->active) {
        d = nullptr;
    }
    mb_spin_unlock(&g_input_reg_lock);
    return d;
}

size_t mb_input_count(void) MB_REQUIRES(!&g_input_reg_lock) {
    size_t n = 0U;
    mb_spin_lock(&g_input_reg_lock);
    for (size_t i = 0U; i < MB_INPUT_MAX_DEVS; i++) {
        if (g_input_devs[i] != nullptr && g_input_devs[i]->active) {
            n++;
        }
    }
    mb_spin_unlock(&g_input_reg_lock);
    return n;
}

static uint64_t input_now_ns(void) {
    uint64_t freq = arch_ticks_freq();
    uint64_t ticks = arch_ticks_now();
    if (freq == 0ULL) {
        return ticks * 1000ULL;
    }
    uint64_t sec = ticks / freq;
    uint64_t rem = ticks % freq;
    return sec * 1000000000ULL + (rem * 1000000000ULL) / freq;
}

void mb_input_push_event(mb_input_dev_t *MB_NONNULL dev, uint16_t type, uint16_t code,
                         int32_t value) {
    if (!dev->active) {
        return;
    }
    if (type == MB_EV_KEY && code <= MB_KEY_MAX) {
        if (value != 0) {
            mb_ev_bit_set(dev->key_state, sizeof(dev->key_state), code);
        } else {
            mb_ev_bit_clear(dev->key_state, sizeof(dev->key_state), code);
        }
        if (code == 42U || code == 54U) {
            atomic_store_explicit(&g_shift_held, value != 0, memory_order_relaxed);
        } else if (code == 29U || code == 97U) {
            atomic_store_explicit(&g_ctrl_held, value != 0, memory_order_relaxed);
        } else if (value == 1 && dev->kind == MB_INPUT_KIND_KEYBOARD &&
                   dev->bustype != MB_BUS_USB && g_on_console_char != nullptr) {
            /* Route non-USB (e.g. virtio-keyboard) key presses to console TTY as well. */
            uint8_t ch = mb_evdev_key_to_ascii(
                code, atomic_load_explicit(&g_shift_held, memory_order_relaxed),
                atomic_load_explicit(&g_ctrl_held, memory_order_relaxed));
            if (ch != 0U) {
                g_on_console_char(ch);
            }
        }
    } else if (type == MB_EV_ABS && code < 64U) {
        dev->absinfo[code].value = value;
    }

    mb_evdev_event_t ev = {
        .time_ns = input_now_ns(),
        .type = type,
        .code = code,
        .value = value,
    };
    atomic_fetch_add_explicit(&dev->events_rx, 1ULL, memory_order_relaxed);
    atomic_fetch_add_explicit(&g_total_events, 1ULL, memory_order_relaxed);
    if (g_on_event != nullptr) {
        g_on_event(dev->unit, &ev);
    }
}

mb_errno_t mb_input_force_unbind(uint32_t unit, uint32_t *MB_NONNULL out_ledger_rem)
    MB_REQUIRES(!&g_input_reg_lock) {
    mb_input_dev_t *dev = mb_input_get(unit);
    if (dev == nullptr || dev->lease == nullptr) {
        return MB_ENOENT;
    }
    mb_lease_t *lease = dev->lease;
    mb_lease_end(lease, MB_END_ASKED);
    *out_ledger_rem = mb_lease_ledger_count(lease);
    atomic_fetch_add_explicit(&g_unbinds, 1U, memory_order_relaxed);
    return MB_OK;
}

void mb_input_get_stats(mb_input_stats_t *MB_NONNULL out) MB_REQUIRES(!&g_input_reg_lock) {
    memset(out, 0, sizeof(*out));
    mb_spin_lock(&g_input_reg_lock);
    for (size_t i = 0U; i < MB_INPUT_MAX_DEVS; i++) {
        mb_input_dev_t *d = g_input_devs[i];
        if (d != nullptr && d->active) {
            out->devices_active++;
            if (d->bustype == MB_BUS_VIRTUAL || d->bustype == MB_BUS_PCI) {
                out->virtio_devices++;
            } else if (d->bustype == MB_BUS_USB) {
                out->usb_hid_devices++;
            }
        }
    }
    mb_spin_unlock(&g_input_reg_lock);
    out->total_events = atomic_load_explicit(&g_total_events, memory_order_relaxed);
    out->unbinds = atomic_load_explicit(&g_unbinds, memory_order_relaxed);
}
