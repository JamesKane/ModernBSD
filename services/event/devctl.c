/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026, James R Kane */
/*
 * Layer 5 /dev/devctl kernel device event queue for FreeBSD devd(8).
 * Zero raw-boundary lines.
 */

#include <mb/mem.h>
#include <services/event.h>

constexpr size_t DEVCTL_MAX_EVENTS = 64U;
constexpr size_t DEVCTL_MSG_CAP = 256U;

static mb_spinlock_t g_devctl_lock = MB_SPINLOCK_INIT_RANK(MB_RANK_DEVCTL);
static mb_wait_list_t g_devctl_waiters MB_GUARDED_BY(g_devctl_lock);
static char g_devctl_ring[DEVCTL_MAX_EVENTS][DEVCTL_MSG_CAP] MB_GUARDED_BY(g_devctl_lock);
static size_t g_devctl_lens[DEVCTL_MAX_EVENTS] MB_GUARDED_BY(g_devctl_lock);
static size_t g_devctl_head MB_GUARDED_BY(g_devctl_lock) = 0U;
static size_t g_devctl_tail MB_GUARDED_BY(g_devctl_lock) = 0U;
static size_t g_devctl_count MB_GUARDED_BY(g_devctl_lock) = 0U;
static bool g_devctl_ready = false;

void mb_devctl_init(void) MB_REQUIRES(!&g_devctl_lock) {
    if (g_devctl_ready) {
        return;
    }
    mb_spin_lock(&g_devctl_lock);
    mb_wait_list_init(&g_devctl_waiters);
    g_devctl_head = 0U;
    g_devctl_tail = 0U;
    g_devctl_count = 0U;
    mb_spin_unlock(&g_devctl_lock);
    g_devctl_ready = true;
}

void mb_devctl_notify(const char *MB_NONNULL msg) MB_REQUIRES(!&g_devctl_lock) {
    if (!g_devctl_ready) {
        mb_devctl_init();
    }
    size_t len = strnlen(msg, DEVCTL_MSG_CAP - 2U);
    if (len == 0U) {
        return;
    }
    mb_spin_lock(&g_devctl_lock);
    if (g_devctl_count == DEVCTL_MAX_EVENTS) {
        g_devctl_head = (g_devctl_head + 1U) % DEVCTL_MAX_EVENTS;
        g_devctl_count--;
    }
    memcpy(g_devctl_ring[g_devctl_tail], msg, len);
    if (msg[len - 1U] != '\n') {
        g_devctl_ring[g_devctl_tail][len++] = '\n';
    }
    g_devctl_ring[g_devctl_tail][len] = '\0';
    g_devctl_lens[g_devctl_tail] = len;
    g_devctl_tail = (g_devctl_tail + 1U) % DEVCTL_MAX_EVENTS;
    g_devctl_count++;
    mb_wait_wake_all(&g_devctl_waiters);
    mb_spin_unlock(&g_devctl_lock);
    mb_kq_notify_io();
}

mb_errno_t mb_devctl_read(void *MB_NONNULL buf, size_t len, bool nonblock,
                          size_t *MB_NONNULL out_read, mb_sleepable_t *MB_NONNULL ctx)
    MB_REQUIRES(ctx) MB_REQUIRES(!&g_devctl_lock) {
    if (!g_devctl_ready) {
        mb_devctl_init();
    }
    for (;;) {
        mb_spin_lock(&g_devctl_lock);
        if (g_devctl_count > 0U) {
            size_t mlen = g_devctl_lens[g_devctl_head];
            size_t n = (mlen < len) ? mlen : len;
            memcpy(buf, g_devctl_ring[g_devctl_head], n);
            g_devctl_head = (g_devctl_head + 1U) % DEVCTL_MAX_EVENTS;
            g_devctl_count--;
            mb_spin_unlock(&g_devctl_lock);
            *out_read = n;
            return MB_OK;
        }
        if (nonblock) {
            mb_spin_unlock(&g_devctl_lock);
            return MB_EAGAIN;
        }
        if (mb_vfs_has_pending_signal()) {
            mb_spin_unlock(&g_devctl_lock);
            return MB_EINTR;
        }
        mb_wait_sleep(&g_devctl_lock, &g_devctl_waiters, 0ULL, ctx);
        mb_spin_unlock(&g_devctl_lock);
    }
}

uint16_t mb_devctl_poll(uint16_t events) MB_REQUIRES(!&g_devctl_lock) {
    if (!g_devctl_ready) {
        return 0U;
    }
    uint16_t rev = 0U;
    mb_spin_lock(&g_devctl_lock);
    if ((events & MB_POLLIN) != 0U && g_devctl_count > 0U) {
        rev |= MB_POLLIN;
    }
    mb_spin_unlock(&g_devctl_lock);
    return rev;
}

uint32_t mb_devctl_queue_len(void) MB_REQUIRES(!&g_devctl_lock) {
    if (!g_devctl_ready) {
        return 0U;
    }
    mb_spin_lock(&g_devctl_lock);
    uint32_t n = (uint32_t)g_devctl_count;
    mb_spin_unlock(&g_devctl_lock);
    return n;
}
