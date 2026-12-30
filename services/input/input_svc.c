/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026, James R Kane */
/*
 * Layer 5 Evdev (/dev/input/eventN) Multi-Client Fan-Out Service
 * (docs/lld/input.md). Zero raw-boundary lines.
 */

#include <arch/platform.h>
#include <core/mem.h>
#include <mb/mem.h>
#include <mb/sync.h>
#include <services/event.h>
#include <services/input.h>
#include <services/tty.h>
#include <services/vfs.h>

constexpr size_t EVDEV_MAX_CLIENTS = 32U;

struct mb_evdev_client {
    mb_refcount_t refs;
    uint32_t unit;
    bool registered;
    bool revoked;
    bool grabbed;
    int32_t clockid;
    mb_ev_ring_t ring;
    mb_wait_list_t waiters;
};

static mb_spinlock_t g_ev_lock = MB_SPINLOCK_INIT_RANK(MB_RANK_INPUT);
static mb_evdev_client_t *MB_NULLABLE g_ev_clients[EVDEV_MAX_CLIENTS] MB_GUARDED_BY(g_ev_lock);
static mb_evdev_client_t *MB_NULLABLE g_ev_grabber[MB_INPUT_MAX_DEVS] MB_GUARDED_BY(g_ev_lock);

static void input_on_event(uint32_t unit, const mb_evdev_event_t *MB_NONNULL ev)
    MB_REQUIRES(!&g_ev_lock) {
    if (unit >= MB_INPUT_MAX_DEVS) {
        return;
    }
    bool woke = false;
    mb_spin_lock(&g_ev_lock);
    mb_evdev_client_t *grab = g_ev_grabber[unit];
    for (size_t i = 0U; i < EVDEV_MAX_CLIENTS; i++) {
        mb_evdev_client_t *cl = g_ev_clients[i];
        if (cl == nullptr || cl->unit != unit || cl->revoked) {
            continue;
        }
        if (grab != nullptr && cl != grab) {
            continue;
        }
        mb_ev_ring_push(&cl->ring, ev);
        mb_wait_wake_all(&cl->waiters);
        woke = true;
    }
    mb_spin_unlock(&g_ev_lock);
    if (woke) {
        mb_kq_notify_io();
    }
}

static void input_on_unbind(uint32_t unit) MB_REQUIRES(!&g_ev_lock) {
    if (unit >= MB_INPUT_MAX_DEVS) {
        return;
    }
    mb_spin_lock(&g_ev_lock);
    if (g_ev_grabber[unit] != nullptr) {
        g_ev_grabber[unit]->grabbed = false;
        g_ev_grabber[unit] = nullptr;
    }
    for (size_t i = 0U; i < EVDEV_MAX_CLIENTS; i++) {
        mb_evdev_client_t *cl = g_ev_clients[i];
        if (cl != nullptr && cl->unit == unit) {
            cl->revoked = true;
            mb_wait_wake_all(&cl->waiters);
        }
    }
    mb_spin_unlock(&g_ev_lock);
    mb_kq_notify_io();
}

static void input_on_console_char(uint8_t ch) {
    mb_tty_t *c = mb_tty_console();
    if (c != nullptr) {
        mb_tty_input_byte(c, ch);
    }
}

void mb_input_service_init(void) {
    mb_input_set_callbacks(input_on_event, input_on_unbind, input_on_console_char);
}

mb_errno_t mb_evdev_open(uint32_t unit, mb_evdev_client_t *MB_NULLABLE *MB_NONNULL out)
    MB_REQUIRES(!&g_ev_lock) {
    if (mb_input_get(unit) == nullptr) {
        return MB_ENXIO;
    }
    mb_evdev_client_t *cl =
        (mb_evdev_client_t *)mb_kmalloc(sizeof(mb_evdev_client_t), alignof(mb_evdev_client_t));
    if (cl == nullptr) {
        return MB_ENOMEM;
    }
    memset(cl, 0, sizeof(*cl));
    mb_ref_init(&cl->refs, 1U);
    cl->unit = unit;
    cl->clockid = 4; /* CLOCK_MONOTONIC */
    mb_ev_ring_init(&cl->ring);
    mb_wait_list_init(&cl->waiters);

    mb_spin_lock(&g_ev_lock);
    bool placed = false;
    for (size_t i = 0U; i < EVDEV_MAX_CLIENTS; i++) {
        if (g_ev_clients[i] == nullptr) {
            g_ev_clients[i] = cl;
            cl->registered = true;
            placed = true;
            break;
        }
    }
    mb_spin_unlock(&g_ev_lock);

    if (!placed) {
        mb_kfree(cl, sizeof(mb_evdev_client_t), alignof(mb_evdev_client_t));
        return MB_ENOSPC;
    }
    *out = cl;
    return MB_OK;
}

void mb_evdev_retain(mb_evdev_client_t *MB_NONNULL cl) {
    mb_ref_acquire(&cl->refs);
}

void mb_evdev_release(mb_evdev_client_t *MB_NONNULL cl) MB_REQUIRES(!&g_ev_lock) {
    if (!mb_ref_release(&cl->refs)) {
        return;
    }
    mb_spin_lock(&g_ev_lock);
    if (cl->unit < MB_INPUT_MAX_DEVS && g_ev_grabber[cl->unit] == cl) {
        g_ev_grabber[cl->unit] = nullptr;
    }
    for (size_t i = 0U; i < EVDEV_MAX_CLIENTS; i++) {
        if (g_ev_clients[i] == cl) {
            g_ev_clients[i] = nullptr;
            break;
        }
    }
    mb_spin_unlock(&g_ev_lock);
    mb_kfree(cl, sizeof(mb_evdev_client_t), alignof(mb_evdev_client_t));
}

uint32_t mb_evdev_unit(const mb_evdev_client_t *MB_NONNULL cl) {
    return cl->unit;
}

bool mb_evdev_is_revoked(const mb_evdev_client_t *MB_NONNULL cl) MB_REQUIRES(!&g_ev_lock) {
    mb_spin_lock(&g_ev_lock);
    bool r = cl->revoked;
    mb_spin_unlock(&g_ev_lock);
    return r;
}

int32_t mb_evdev_clockid(const mb_evdev_client_t *MB_NONNULL cl) MB_REQUIRES(!&g_ev_lock) {
    mb_spin_lock(&g_ev_lock);
    int32_t c = cl->clockid;
    mb_spin_unlock(&g_ev_lock);
    return c;
}

void mb_evdev_set_clockid(mb_evdev_client_t *MB_NONNULL cl, int32_t clockid)
    MB_REQUIRES(!&g_ev_lock) {
    mb_spin_lock(&g_ev_lock);
    cl->clockid = clockid;
    mb_spin_unlock(&g_ev_lock);
}

mb_errno_t mb_evdev_grab(mb_evdev_client_t *MB_NONNULL cl, bool grab) MB_REQUIRES(!&g_ev_lock) {
    if (cl->unit >= MB_INPUT_MAX_DEVS) {
        return MB_ENXIO;
    }
    mb_spin_lock(&g_ev_lock);
    if (cl->revoked) {
        mb_spin_unlock(&g_ev_lock);
        return MB_ENXIO;
    }
    if (grab) {
        if (g_ev_grabber[cl->unit] != nullptr && g_ev_grabber[cl->unit] != cl) {
            mb_spin_unlock(&g_ev_lock);
            return MB_EBUSY;
        }
        g_ev_grabber[cl->unit] = cl;
        cl->grabbed = true;
    } else {
        if (g_ev_grabber[cl->unit] == cl) {
            g_ev_grabber[cl->unit] = nullptr;
            cl->grabbed = false;
        }
    }
    mb_spin_unlock(&g_ev_lock);
    return MB_OK;
}

void mb_evdev_revoke(mb_evdev_client_t *MB_NONNULL cl) MB_REQUIRES(!&g_ev_lock) {
    mb_spin_lock(&g_ev_lock);
    cl->revoked = true;
    if (cl->unit < MB_INPUT_MAX_DEVS && g_ev_grabber[cl->unit] == cl) {
        g_ev_grabber[cl->unit] = nullptr;
        cl->grabbed = false;
    }
    mb_wait_wake_all(&cl->waiters);
    mb_spin_unlock(&g_ev_lock);
    mb_kq_notify_io();
}

mb_errno_t mb_evdev_read_events(mb_evdev_client_t *MB_NONNULL cl, mb_evdev_event_t *MB_NONNULL out,
                                size_t max_events, bool nonblock, size_t *MB_NONNULL out_count,
                                mb_sleepable_t *MB_NONNULL ctx) MB_REQUIRES(ctx)
    MB_REQUIRES(!&g_ev_lock) {
    if (max_events == 0U) {
        *out_count = 0U;
        return MB_EINVAL;
    }
    uint64_t step = arch_ticks_freq() / 100ULL;
    if (step == 0ULL) {
        step = 1000ULL;
    }

    mb_spin_lock(&g_ev_lock);
    for (;;) {
        if (cl->revoked) {
            mb_spin_unlock(&g_ev_lock);
            *out_count = 0U;
            return MB_ENXIO;
        }
        if (!mb_ev_ring_empty(&cl->ring)) {
            size_t n = 0U;
            while (n < max_events && mb_ev_ring_pop(&cl->ring, &out[n])) {
                n++;
            }
            mb_spin_unlock(&g_ev_lock);
            *out_count = n;
            return MB_OK;
        }
        if (nonblock) {
            mb_spin_unlock(&g_ev_lock);
            *out_count = 0U;
            return MB_EAGAIN;
        }
        mb_wait_sleep(&g_ev_lock, &cl->waiters, arch_ticks_now() + step, ctx);
    }
}

mb_errno_t mb_evdev_write_event(mb_evdev_client_t *MB_NONNULL cl, uint16_t type, uint16_t code,
                                int32_t value) MB_REQUIRES(!&g_ev_lock) {
    if (mb_evdev_is_revoked(cl)) {
        return MB_ENXIO;
    }
    mb_input_dev_t *dev = mb_input_get(cl->unit);
    if (dev == nullptr) {
        return MB_ENXIO;
    }
    mb_input_push_event(dev, type, code, value);
    return MB_OK;
}

uint16_t mb_evdev_poll(mb_evdev_client_t *MB_NONNULL cl, uint16_t events)
    MB_REQUIRES(!&g_ev_lock) {
    uint16_t rev = 0U;
    mb_spin_lock(&g_ev_lock);
    if (cl->revoked) {
        rev = MB_POLLHUP | MB_POLLERR;
    } else if ((events & MB_POLLIN) != 0U && !mb_ev_ring_empty(&cl->ring)) {
        rev |= MB_POLLIN;
    }
    if (!cl->revoked && (events & MB_POLLOUT) != 0U) {
        rev |= MB_POLLOUT;
    }
    mb_spin_unlock(&g_ev_lock);
    return rev;
}
