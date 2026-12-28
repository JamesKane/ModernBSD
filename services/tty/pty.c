/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026, James R Kane */
/*
 * Layer 5 Pseudo-Terminal (PTY) subsystem: posix_openpt(2), /dev/pts/N,
 * TIOCPTMASTER, FIODGNAME, and master-close SIGHUP (docs/lld/signals-and-terminals.md).
 * Zero raw-boundary lines.
 */

#include <core/mem.h>
#include <lib/signals.h>
#include <mb/log.h>
#include <mb/mem.h>
#include <services/event.h>
#include <services/tty.h>
#include <services/vfs.h>

constexpr size_t MB_MAX_PTYS = 32U;

struct mb_pty {
    mb_refcount_t refs;
    uint32_t unit;
    mb_spinlock_t mlock;
    bool master_open MB_GUARDED_BY(mlock);
    uint32_t slave_opens MB_GUARDED_BY(mlock);
    bool slave_ever_opened MB_GUARDED_BY(mlock);
    mb_wait_list_t mread_waiters MB_GUARDED_BY(mlock);
    uint8_t outq[MB_TTY_INQ_CAP] MB_GUARDED_BY(mlock);
    size_t outq_head MB_GUARDED_BY(mlock);
    size_t outq_tail MB_GUARDED_BY(mlock);
    size_t outq_len MB_GUARDED_BY(mlock);
    mb_tty_t slave_tty;
};

static mb_spinlock_t g_pty_lock = MB_SPINLOCK_INIT_RANK(MB_RANK_TTY);
static mb_pty_t *MB_NULLABLE g_ptys[MB_MAX_PTYS] MB_GUARDED_BY(g_pty_lock);

static void pty_slave_out_hook(void *MB_NULLABLE ctx, uint8_t ch) {
    mb_pty_t *pty = (mb_pty_t *)ctx;
    if (pty == nullptr) {
        return;
    }
    mb_spin_lock(&pty->mlock);
    if (pty->outq_len < MB_TTY_INQ_CAP) {
        pty->outq[pty->outq_tail] = ch;
        pty->outq_tail = (pty->outq_tail + 1U) % MB_TTY_INQ_CAP;
        pty->outq_len++;
    }
    mb_wait_wake_all(&pty->mread_waiters);
    mb_spin_unlock(&pty->mlock);
    mb_kq_notify_io();
}

mb_errno_t mb_pty_open_master(mb_pty_t *MB_NULLABLE *MB_NONNULL out_pty) MB_REQUIRES(!&g_pty_lock) {
    mb_pty_t *pty = (mb_pty_t *)mb_kmalloc(sizeof(mb_pty_t), alignof(mb_pty_t));
    if (pty == nullptr) {
        return MB_ENOMEM;
    }
    memset(pty, 0, sizeof(*pty));
    mb_ref_init(&pty->refs, 1U);
    mb_spin_init_rank(&pty->mlock, MB_RANK_PTY);

    mb_spin_lock(&pty->mlock);
    pty->master_open = true;
    pty->slave_opens = 0U;
    pty->slave_ever_opened = false;
    mb_wait_list_init(&pty->mread_waiters);
    mb_spin_unlock(&pty->mlock);

    uint32_t slot = UINT32_MAX;
    mb_spin_lock(&g_pty_lock);
    for (uint32_t i = 0U; i < MB_MAX_PTYS; i++) {
        if (g_ptys[i] == nullptr) {
            g_ptys[i] = pty;
            slot = i;
            break;
        }
    }
    mb_spin_unlock(&g_pty_lock);

    if (slot == UINT32_MAX) {
        mb_kfree(pty, sizeof(mb_pty_t), alignof(mb_pty_t));
        return MB_ENFILE;
    }
    pty->unit = slot;
    char dname[16];
    mb_snprintf(dname, sizeof(dname), "pts/%u", (unsigned int)slot);
    mb_tty_init_instance(&pty->slave_tty, dname, pty_slave_out_hook, pty, false);
    *out_pty = pty;
    return MB_OK;
}

void mb_pty_retain(mb_pty_t *MB_NONNULL pty) {
    mb_ref_acquire(&pty->refs);
}

void mb_pty_release(mb_pty_t *MB_NONNULL pty) MB_REQUIRES(!&g_pty_lock) {
    if (!mb_ref_release(&pty->refs)) {
        return;
    }
    mb_spin_lock(&g_pty_lock);
    if (pty->unit < MB_MAX_PTYS && g_ptys[pty->unit] == pty) {
        g_ptys[pty->unit] = nullptr;
    }
    mb_spin_unlock(&g_pty_lock);
    mb_kfree(pty, sizeof(mb_pty_t), alignof(mb_pty_t));
}

void mb_pty_master_close(mb_pty_t *MB_NONNULL pty) {
    mb_spin_lock(&pty->mlock);
    pty->master_open = false;
    mb_wait_wake_all(&pty->mread_waiters);
    mb_spin_unlock(&pty->mlock);
    mb_tty_hangup(&pty->slave_tty);
    mb_kq_notify_io();
}

void mb_pty_slave_open(mb_tty_t *MB_NONNULL tty) {
    if (strncmp(tty->dev_name, "pts/", 4U) != 0 || tty->out_ctx == nullptr) {
        return;
    }
    mb_pty_t *pty = (mb_pty_t *)tty->out_ctx;
    mb_spin_lock(&pty->mlock);
    pty->slave_opens++;
    pty->slave_ever_opened = true;
    mb_spin_unlock(&pty->mlock);
}

void mb_pty_slave_close(mb_tty_t *MB_NONNULL tty) {
    if (strncmp(tty->dev_name, "pts/", 4U) != 0 || tty->out_ctx == nullptr) {
        return;
    }
    mb_pty_t *pty = (mb_pty_t *)tty->out_ctx;
    mb_spin_lock(&pty->mlock);
    if (pty->slave_opens > 0U) {
        pty->slave_opens--;
    }
    bool all_closed = (pty->slave_ever_opened && pty->slave_opens == 0U);
    if (all_closed) {
        mb_wait_wake_all(&pty->mread_waiters);
    }
    mb_spin_unlock(&pty->mlock);
    if (all_closed) {
        mb_kq_notify_io();
    }
}

mb_tty_t *MB_NONNULL mb_pty_slave_tty(mb_pty_t *MB_NONNULL pty) {
    return &pty->slave_tty;
}

uint32_t mb_pty_unit(const mb_pty_t *MB_NONNULL pty) {
    return pty->unit;
}

mb_pty_t *MB_NULLABLE mb_pty_lookup(uint32_t unit) MB_REQUIRES(!&g_pty_lock) {
    if (unit >= MB_MAX_PTYS) {
        return nullptr;
    }
    mb_spin_lock(&g_pty_lock);
    mb_pty_t *p = g_ptys[unit];
    if (p != nullptr) {
        mb_pty_retain(p);
    }
    mb_spin_unlock(&g_pty_lock);
    return p;
}

bool mb_pty_is_active(uint32_t unit) MB_REQUIRES(!&g_pty_lock) {
    if (unit >= MB_MAX_PTYS) {
        return false;
    }
    mb_spin_lock(&g_pty_lock);
    bool act = (g_ptys[unit] != nullptr);
    mb_spin_unlock(&g_pty_lock);
    return act;
}

mb_errno_t mb_pty_master_read(mb_pty_t *MB_NONNULL pty, void *MB_NONNULL buf, size_t len,
                              bool nonblock, size_t *MB_NONNULL out_read,
                              mb_sleepable_t *MB_NONNULL ctx) MB_REQUIRES(ctx) {
    if (len == 0U) {
        *out_read = 0U;
        return MB_OK;
    }
    uint8_t *dst = (uint8_t *)buf;
    for (;;) {
        bool sig_pending = mb_vfs_has_pending_signal();
        mb_spin_lock(&pty->mlock);
        if (pty->outq_len > 0U) {
            size_t got = 0U;
            while (got < len && pty->outq_len > 0U) {
                dst[got++] = pty->outq[pty->outq_head];
                pty->outq_head = (pty->outq_head + 1U) % MB_TTY_INQ_CAP;
                pty->outq_len--;
            }
            mb_spin_unlock(&pty->mlock);
            *out_read = got;
            return MB_OK;
        }
        if (!pty->master_open || (pty->slave_ever_opened && pty->slave_opens == 0U)) {
            mb_spin_unlock(&pty->mlock);
            *out_read = 0U;
            return MB_OK;
        }
        if (nonblock) {
            mb_spin_unlock(&pty->mlock);
            return MB_EAGAIN;
        }
        if (sig_pending) {
            mb_spin_unlock(&pty->mlock);
            return MB_EINTR;
        }
        mb_wait_sleep(&pty->mlock, &pty->mread_waiters, 0ULL, ctx);
        mb_spin_unlock(&pty->mlock);
    }
}

mb_errno_t mb_pty_master_write(mb_pty_t *MB_NONNULL pty, const void *MB_NONNULL buf, size_t len,
                               size_t *MB_NONNULL out_written) {
    const uint8_t *src = (const uint8_t *)buf;
    for (size_t i = 0U; i < len; i++) {
        mb_tty_input_byte(&pty->slave_tty, src[i]);
    }
    mb_kq_notify_io();
    *out_written = len;
    return MB_OK;
}

uint16_t mb_pty_master_poll(mb_pty_t *MB_NONNULL pty, uint16_t events) {
    uint16_t rev = 0U;
    mb_spin_lock(&pty->mlock);
    if ((events & MB_POLLIN) != 0U &&
        (pty->outq_len > 0U || (pty->slave_ever_opened && pty->slave_opens == 0U))) {
        rev |= MB_POLLIN;
    }
    if (pty->slave_ever_opened && pty->slave_opens == 0U) {
        rev |= MB_POLLHUP;
    }
    if ((events & MB_POLLOUT) != 0U) {
        rev |= MB_POLLOUT;
    }
    mb_spin_unlock(&pty->mlock);
    return rev;
}
