/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026, James R Kane */
/*
 * Kernel Console TTY: full canonical/raw line discipline (ICANON, ECHO, ECHOE,
 * ISIG, ICRNL, OPOST, ONLCR), Ctrl-C SIGINT to foreground pgrp, Ctrl-D EOF,
 * termios/winsize ioctls, and non-blocking UART RX polling.
 */

#include <arch/boot.h>
#include <arch/platform.h>
#include <lib/signals.h>
#include <mb/log.h>
#include <mb/mem.h>
#include <services/event.h>
#include <services/tty.h>
#include <services/vfs.h>

constexpr size_t MB_NUM_VTS = 8U;

static mb_tty_t g_console_tty;
static mb_tty_t g_vt_ttys[MB_NUM_VTS];
static bool g_tty_ready = false;
static mb_tty_sig_cb_t MB_NULLABLE g_sig_cb = nullptr;
static atomic_uint_least32_t g_rx_busy = 0U;

static void console_out_hook(void *MB_NULLABLE ctx, uint8_t ch) {
    (void)ctx;
    arch_early_putc(ch);
}

static void vt_noop_out_hook(void *MB_NULLABLE ctx, uint8_t ch) {
    (void)ctx;
    (void)ch;
}

static void tty_emit_raw(const mb_tty_t *MB_NONNULL tty, uint8_t ch) {
    if (tty->out_hook != nullptr) {
        tty->out_hook(tty->out_ctx, ch);
    } else if (tty->is_console) {
        arch_early_putc(ch);
    }
}

static void tty_emit_out(const mb_tty_t *MB_NONNULL tty, const mb_termios_t *MB_NONNULL t,
                         uint8_t ch) {
    if ((t->c_oflag & MB_OPOST) != 0U && (t->c_oflag & MB_ONLCR) != 0U && ch == '\n') {
        tty_emit_raw(tty, '\r');
    }
    tty_emit_raw(tty, ch);
}

void mb_tty_init_instance(mb_tty_t *MB_NONNULL tty, const char *MB_NONNULL dev_name,
                          mb_tty_out_hook_t MB_NULLABLE out_hook, void *MB_NULLABLE out_ctx,
                          bool is_console) {
    memset(tty, 0, sizeof(*tty));
    mb_spin_init_rank(&tty->lock, MB_RANK_TTY);
    tty->is_console = is_console;
    tty->out_hook = out_hook;
    tty->out_ctx = out_ctx;
    size_t nl = strnlen(dev_name, sizeof(tty->dev_name) - 1U);
    memcpy(tty->dev_name, dev_name, nl);
    tty->dev_name[nl] = '\0';

    mb_spin_lock(&tty->lock);
    mb_wait_list_init(&tty->read_waiters);
    tty->termios.c_iflag = MB_ICRNL | MB_IXON;
    tty->termios.c_oflag = MB_OPOST | MB_ONLCR;
    tty->termios.c_cflag = MB_CS8 | MB_CREAD | MB_CLOCAL;
    tty->termios.c_lflag =
        MB_ICANON | MB_ECHO | MB_ECHOE | MB_ECHOK | MB_ECHOCTL | MB_ISIG | MB_IEXTEN;
    memset(tty->termios.c_cc, 0xff, sizeof(tty->termios.c_cc));
    tty->termios.c_cc[MB_VEOF] = 0x04U;   /* Ctrl-D */
    tty->termios.c_cc[MB_VEOL] = 0xffU;   /* disabled */
    tty->termios.c_cc[MB_VERASE] = 0x7fU; /* DEL / Backspace */
    tty->termios.c_cc[MB_VKILL] = 0x15U;  /* Ctrl-U */
    tty->termios.c_cc[MB_VINTR] = 0x03U;  /* Ctrl-C */
    tty->termios.c_cc[MB_VQUIT] = 0x1cU;  /* Ctrl-\ */
    tty->termios.c_cc[MB_VSUSP] = 0x1aU;  /* Ctrl-Z */
    tty->termios.c_cc[MB_VMIN] = 1U;
    tty->termios.c_cc[MB_VTIME] = 0U;
    tty->termios.c_ispeed = 115200U;
    tty->termios.c_ospeed = 115200U;

    tty->winsize.ws_row = 24U;
    tty->winsize.ws_col = 80U;
    tty->fg_pgrp = is_console ? 1 : 0;
    tty->session_id = is_console ? 1 : 0;
    mb_spin_unlock(&tty->lock);
}

void mb_tty_init(void) {
    mb_tty_init_instance(&g_console_tty, "ttyu0", console_out_hook, nullptr, true);
    for (uint32_t i = 0U; i < MB_NUM_VTS; i++) {
        char name[16];
        mb_snprintf(name, sizeof(name), "ttyv%u", (unsigned int)i);
        mb_tty_init_instance(&g_vt_ttys[i], name, vt_noop_out_hook, nullptr, false);
    }
    g_tty_ready = true;
}

mb_tty_t *MB_NONNULL mb_tty_console(void) {
    if (!g_tty_ready) {
        mb_tty_init();
    }
    return &g_console_tty;
}

mb_tty_t *MB_NULLABLE mb_tty_vt(uint32_t unit) {
    if (!g_tty_ready) {
        mb_tty_init();
    }
    return (unit < MB_NUM_VTS) ? &g_vt_ttys[unit] : nullptr;
}

void mb_tty_hangup(mb_tty_t *MB_NONNULL tty) {
    mb_spin_lock(&tty->lock);
    tty->hung_up = true;
    int32_t pgrp = tty->fg_pgrp;
    mb_wait_wake_all(&tty->read_waiters);
    mb_spin_unlock(&tty->lock);
    if (g_sig_cb != nullptr && pgrp > 0) {
        g_sig_cb(pgrp, MB_SIGHUP);
    }
    mb_kq_notify_io();
}

void mb_tty_revoke(mb_tty_t *MB_NONNULL tty) {
    mb_spin_lock(&tty->lock);
    tty->inq_head = 0U;
    tty->inq_tail = 0U;
    tty->inq_len = 0U;
    tty->line_len = 0U;
    tty->hung_up = false;
    mb_wait_wake_all(&tty->read_waiters);
    mb_spin_unlock(&tty->lock);
}

void mb_tty_wake_readers(mb_tty_t *MB_NONNULL tty) {
    mb_spin_lock(&tty->lock);
    mb_wait_wake_all(&tty->read_waiters);
    mb_spin_unlock(&tty->lock);
}

const char *MB_NONNULL mb_tty_dev_name(const mb_tty_t *MB_NONNULL tty) {
    return tty->dev_name;
}

void mb_tty_set_sig_cb(mb_tty_sig_cb_t MB_NULLABLE cb) {
    g_sig_cb = cb;
}

static void inq_push_locked(mb_tty_t *MB_NONNULL tty, uint8_t ch) MB_REQUIRES(tty->lock) {
    if (tty->inq_len < MB_TTY_INQ_CAP) {
        tty->inq[tty->inq_tail] = ch;
        tty->inq_tail = (tty->inq_tail + 1U) % MB_TTY_INQ_CAP;
        tty->inq_len++;
    }
}

static void tty_input_byte_defer_sig(mb_tty_t *MB_NONNULL tty, uint8_t ch,
                                     int *MB_NONNULL out_sig, int32_t *MB_NONNULL out_pgrp) {
    *out_sig = 0;
    *out_pgrp = 0;

    mb_spin_lock(&tty->lock);
    mb_termios_t t = tty->termios;

    if ((t.c_iflag & MB_ICRNL) != 0U && ch == '\r') {
        ch = '\n';
    }

    /* Signal generation (Ctrl-C -> SIGINT, Ctrl-\ -> SIGQUIT, Ctrl-Z -> SIGTSTP). */
    if ((t.c_lflag & MB_ISIG) != 0U) {
        if (ch != 0xffU && ch == t.c_cc[MB_VINTR]) {
            *out_sig = MB_SIGINT;
            *out_pgrp = tty->fg_pgrp;
            tty->line_len = 0U;
            if ((t.c_lflag & MB_ECHO) != 0U) {
                tty_emit_raw(tty, '^');
                tty_emit_raw(tty, 'C');
                tty_emit_out(tty, &t, '\n');
            }
            mb_wait_wake_all(&tty->read_waiters);
            mb_spin_unlock(&tty->lock);
            return;
        }
        if (ch != 0xffU && ch == t.c_cc[MB_VQUIT]) {
            *out_sig = MB_SIGQUIT;
            *out_pgrp = tty->fg_pgrp;
            tty->line_len = 0U;
            mb_wait_wake_all(&tty->read_waiters);
            mb_spin_unlock(&tty->lock);
            return;
        }
        if (ch != 0xffU && ch == t.c_cc[MB_VSUSP]) {
            *out_sig = MB_SIGTSTP;
            *out_pgrp = tty->fg_pgrp;
            tty->line_len = 0U;
            if ((t.c_lflag & MB_ECHO) != 0U) {
                tty_emit_raw(tty, '^');
                tty_emit_raw(tty, 'Z');
                tty_emit_out(tty, &t, '\n');
            }
            mb_wait_wake_all(&tty->read_waiters);
            mb_spin_unlock(&tty->lock);
            return;
        }
    }

    if ((t.c_lflag & MB_ICANON) == 0U) {
        /* Raw / non-canonical mode: deliver byte immediately. */
        inq_push_locked(tty, ch);
        if ((t.c_lflag & MB_ECHO) != 0U) {
            tty_emit_out(tty, &t, ch);
        }
        mb_wait_wake_all(&tty->read_waiters);
        mb_spin_unlock(&tty->lock);
        return;
    }

    /* Canonical mode line editing. */
    if (ch == t.c_cc[MB_VERASE] || ch == '\b' || ch == 0x7fU) {
        if (tty->line_len > 0U) {
            tty->line_len--;
            if ((t.c_lflag & (MB_ECHO | MB_ECHOE)) == (MB_ECHO | MB_ECHOE)) {
                tty_emit_raw(tty, '\b');
                tty_emit_raw(tty, ' ');
                tty_emit_raw(tty, '\b');
            }
        }
        mb_spin_unlock(&tty->lock);
        return;
    }

    if (ch == t.c_cc[MB_VKILL]) {
        while (tty->line_len > 0U) {
            tty->line_len--;
            if ((t.c_lflag & (MB_ECHO | MB_ECHOE)) == (MB_ECHO | MB_ECHOE)) {
                tty_emit_raw(tty, '\b');
                tty_emit_raw(tty, ' ');
                tty_emit_raw(tty, '\b');
            }
        }
        mb_spin_unlock(&tty->lock);
        return;
    }

    if (ch == t.c_cc[MB_VEOF]) {
        if (tty->line_len > 0U) {
            for (size_t i = 0U; i < tty->line_len; i++) {
                inq_push_locked(tty, tty->line[i]);
            }
            tty->line_len = 0U;
        } else {
            tty->eof_markers++;
        }
        mb_wait_wake_all(&tty->read_waiters);
        mb_spin_unlock(&tty->lock);
        return;
    }

    if (tty->line_len < MB_TTY_LINE_CAP) {
        tty->line[tty->line_len++] = ch;
    }
    if ((t.c_lflag & MB_ECHO) != 0U) {
        tty_emit_out(tty, &t, ch);
    }

    if (ch == '\n' || (t.c_cc[MB_VEOL] != 0xffU && ch == t.c_cc[MB_VEOL])) {
        for (size_t i = 0U; i < tty->line_len; i++) {
            inq_push_locked(tty, tty->line[i]);
        }
        tty->line_len = 0U;
        mb_wait_wake_all(&tty->read_waiters);
    }
    mb_spin_unlock(&tty->lock);
}

void mb_tty_input_byte(mb_tty_t *MB_NONNULL tty, uint8_t ch) {
    int sig = 0;
    int32_t pgrp = 0;
    tty_input_byte_defer_sig(tty, ch, &sig, &pgrp);
    if (sig != 0 && g_sig_cb != nullptr && pgrp > 0) {
        g_sig_cb(pgrp, sig);
    }
}

void mb_tty_poll_rx(void) {
    if (!g_tty_ready) {
        return;
    }
    uint64_t irq = mb_platform_irq_save();
    uint32_t exp = 0U;
    if (!atomic_compare_exchange_strong_explicit(&g_rx_busy, &exp, 1U, memory_order_acquire,
                                                 memory_order_relaxed)) {
        mb_platform_irq_restore(irq);
        return;
    }
    int pending_sig = 0;
    int32_t pending_pgrp = 0;
    for (size_t i = 0U; i < 64U; i++) {
        int c = arch_console_getc_nonblock();
        if (c < 0) {
            break;
        }
        int sig = 0;
        int32_t pgrp = 0;
        tty_input_byte_defer_sig(&g_console_tty, (uint8_t)c, &sig, &pgrp);
        if (sig != 0) {
            pending_sig = sig;
            pending_pgrp = pgrp;
        }
    }
    atomic_store_explicit(&g_rx_busy, 0U, memory_order_release);
    mb_platform_irq_restore(irq);

    if (pending_sig != 0 && g_sig_cb != nullptr && pending_pgrp > 0) {
        g_sig_cb(pending_pgrp, pending_sig);
    }
}

mb_errno_t mb_tty_read(mb_tty_t *MB_NONNULL tty, void *MB_NONNULL buf, size_t len, bool nonblock,
                       size_t *MB_NONNULL out_read, mb_sleepable_t *MB_NONNULL ctx)
    MB_REQUIRES(ctx) {
    if (len == 0U) {
        *out_read = 0U;
        return MB_OK;
    }
    uint8_t *dst = (uint8_t *)buf;

    for (;;) {
        if (tty->is_console) {
            mb_tty_poll_rx();
        }

        mb_spin_lock(&tty->lock);
        if (tty->inq_len > 0U) {
            bool canon = (tty->termios.c_lflag & MB_ICANON) != 0U;
            size_t got = 0U;
            while (got < len && tty->inq_len > 0U) {
                uint8_t b = tty->inq[tty->inq_head];
                tty->inq_head = (tty->inq_head + 1U) % MB_TTY_INQ_CAP;
                tty->inq_len--;
                dst[got++] = b;
                if (canon && b == '\n') {
                    break;
                }
            }
            mb_spin_unlock(&tty->lock);
            *out_read = got;
            return MB_OK;
        }
        if (tty->hung_up) {
            mb_spin_unlock(&tty->lock);
            *out_read = 0U;
            return MB_OK;
        }
        if (tty->eof_markers > 0U) {
            tty->eof_markers--;
            mb_spin_unlock(&tty->lock);
            *out_read = 0U;
            return MB_OK;
        }
        if (nonblock) {
            mb_spin_unlock(&tty->lock);
            return MB_EAGAIN;
        }
        if (mb_vfs_has_pending_signal()) {
            mb_spin_unlock(&tty->lock);
            return MB_EINTR;
        }
        /* Wake up at least every 10 ms to catch UART RX even if no IRQ fired. */
        uint64_t step = arch_ticks_freq() / 100ULL;
        if (step == 0ULL) {
            step = 1000ULL;
        }
        uint64_t wake_at = tty->is_console ? (arch_ticks_now() + step) : 0ULL;
        mb_wait_sleep(&tty->lock, &tty->read_waiters, wake_at, ctx);
        mb_spin_unlock(&tty->lock);
    }
}

mb_errno_t mb_tty_write(mb_tty_t *MB_NONNULL tty, const void *MB_NONNULL buf, size_t len,
                        size_t *MB_NONNULL out_written) {
    const uint8_t *src = (const uint8_t *)buf;
    size_t i = 0U;
    while (i < len) {
        size_t chunk = len - i;
        if (chunk > 128U) {
            chunk = 128U;
        }
        mb_spin_lock(&tty->lock);
        mb_termios_t t = tty->termios;
        for (size_t j = 0U; j < chunk; j++) {
            tty_emit_out(tty, &t, src[i + j]);
        }
        mb_spin_unlock(&tty->lock);
        i += chunk;
        if (tty->is_console) {
            mb_tty_poll_rx();
        }
    }
    *out_written = len;
    return MB_OK;
}

uint16_t mb_tty_poll(mb_tty_t *MB_NONNULL tty, uint16_t events) {
    if (tty->is_console) {
        mb_tty_poll_rx();
    }
    uint16_t rev = 0U;
    mb_spin_lock(&tty->lock);
    if ((events & MB_POLLIN) != 0U &&
        (tty->inq_len > 0U || tty->eof_markers > 0U || tty->hung_up)) {
        rev |= MB_POLLIN;
    }
    if (tty->hung_up) {
        rev |= MB_POLLHUP;
    }
    if ((events & MB_POLLOUT) != 0U) {
        rev |= MB_POLLOUT;
    }
    mb_spin_unlock(&tty->lock);
    return rev;
}

void mb_tty_get_termios(mb_tty_t *MB_NONNULL tty, mb_termios_t *MB_NONNULL out) {
    mb_spin_lock(&tty->lock);
    *out = tty->termios;
    mb_spin_unlock(&tty->lock);
}

void mb_tty_set_termios(mb_tty_t *MB_NONNULL tty, const mb_termios_t *MB_NONNULL t, bool flush) {
    mb_spin_lock(&tty->lock);
    tty->termios = *t;
    if (flush) {
        tty->inq_head = 0U;
        tty->inq_tail = 0U;
        tty->inq_len = 0U;
        tty->line_len = 0U;
    }
    mb_spin_unlock(&tty->lock);
}

void mb_tty_get_winsize(mb_tty_t *MB_NONNULL tty, mb_winsize_t *MB_NONNULL out) {
    mb_spin_lock(&tty->lock);
    *out = tty->winsize;
    mb_spin_unlock(&tty->lock);
}

void mb_tty_set_winsize(mb_tty_t *MB_NONNULL tty, const mb_winsize_t *MB_NONNULL ws) {
    mb_spin_lock(&tty->lock);
    tty->winsize = *ws;
    mb_spin_unlock(&tty->lock);
}

int32_t mb_tty_get_pgrp(mb_tty_t *MB_NONNULL tty) {
    mb_spin_lock(&tty->lock);
    int32_t p = tty->fg_pgrp;
    mb_spin_unlock(&tty->lock);
    return p;
}

void mb_tty_set_pgrp(mb_tty_t *MB_NONNULL tty, int32_t pgrp) {
    mb_spin_lock(&tty->lock);
    tty->fg_pgrp = pgrp;
    mb_spin_unlock(&tty->lock);
}

void mb_tty_set_session(mb_tty_t *MB_NONNULL tty, int32_t sid, int32_t pgrp) {
    mb_spin_lock(&tty->lock);
    tty->session_id = sid;
    tty->fg_pgrp = pgrp;
    mb_spin_unlock(&tty->lock);
}

size_t mb_tty_bytes_available(mb_tty_t *MB_NONNULL tty) {
    mb_tty_poll_rx();
    mb_spin_lock(&tty->lock);
    size_t n = tty->inq_len;
    mb_spin_unlock(&tty->lock);
    return n;
}
