/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026, James R Kane */
/*
 * Layer 5 Console TTY with canonical/raw line discipline, echo, backspace,
 * Ctrl-C SIGINT to foreground pgrp, Ctrl-D EOF, termios, and winsize.
 */

#ifndef MB_SERVICES_TTY_H
#define MB_SERVICES_TTY_H

#include <core/exec.h>
#include <mb/sync.h>
#include <mb/types.h>

/* Native termios flag constants (matching POSIX/FreeBSD bit layout cleanly). */
constexpr uint32_t MB_ICRNL = 0x00000100U;
constexpr uint32_t MB_IXON = 0x00000200U;
constexpr uint32_t MB_OPOST = 0x00000001U;
constexpr uint32_t MB_ONLCR = 0x00000002U;

constexpr uint32_t MB_ECHOE = 0x00000002U;
constexpr uint32_t MB_ECHOK = 0x00000004U;
constexpr uint32_t MB_ECHO = 0x00000008U;
constexpr uint32_t MB_ECHOCTL = 0x00000040U;
constexpr uint32_t MB_ISIG = 0x00000080U;
constexpr uint32_t MB_ICANON = 0x00000100U;
constexpr uint32_t MB_IEXTEN = 0x00000400U;

constexpr uint32_t MB_CS8 = 0x00000300U;
constexpr uint32_t MB_CREAD = 0x00000800U;
constexpr uint32_t MB_CLOCAL = 0x00008000U;

/* c_cc indices matching FreeBSD <sys/_termios.h>. */
constexpr size_t MB_VEOF = 0U;
constexpr size_t MB_VEOL = 1U;
constexpr size_t MB_VERASE = 3U;
constexpr size_t MB_VKILL = 5U;
constexpr size_t MB_VINTR = 8U;
constexpr size_t MB_VQUIT = 9U;
constexpr size_t MB_VSUSP = 10U;
constexpr size_t MB_VMIN = 16U;
constexpr size_t MB_VTIME = 17U;
constexpr size_t MB_NCCS = 20U;

typedef struct {
    uint32_t c_iflag;
    uint32_t c_oflag;
    uint32_t c_cflag;
    uint32_t c_lflag;
    uint8_t c_cc[MB_NCCS];
    uint32_t c_ispeed;
    uint32_t c_ospeed;
} mb_termios_t;

typedef struct {
    uint16_t ws_row;
    uint16_t ws_col;
    uint16_t ws_xpixel;
    uint16_t ws_ypixel;
} mb_winsize_t;

typedef void (*mb_tty_sig_cb_t)(int32_t pgrp, int signo);
typedef void (*mb_tty_out_hook_t)(void *MB_NULLABLE ctx, uint8_t ch);

constexpr size_t MB_TTY_INQ_CAP = 4096U;
constexpr size_t MB_TTY_LINE_CAP = 1024U;

typedef struct mb_tty {
    mb_spinlock_t lock;
    mb_wait_list_t read_waiters MB_GUARDED_BY(lock);
    mb_termios_t termios MB_GUARDED_BY(lock);
    mb_winsize_t winsize MB_GUARDED_BY(lock);
    int32_t fg_pgrp MB_GUARDED_BY(lock);
    int32_t session_id MB_GUARDED_BY(lock);
    bool is_console;
    bool revoked MB_GUARDED_BY(lock);
    bool hung_up MB_GUARDED_BY(lock);
    char dev_name[16];
    mb_tty_out_hook_t MB_NULLABLE out_hook;
    void *MB_NULLABLE out_ctx;

    /* Committed bytes ready for read(2) (ring buffer). */
    uint8_t inq[MB_TTY_INQ_CAP] MB_GUARDED_BY(lock);
    size_t inq_head MB_GUARDED_BY(lock);
    size_t inq_tail MB_GUARDED_BY(lock);
    size_t inq_len MB_GUARDED_BY(lock);
    uint32_t eof_markers MB_GUARDED_BY(lock);

    /* Canonical editing buffer (flushed to inq on '\n' or Ctrl-D). */
    uint8_t line[MB_TTY_LINE_CAP] MB_GUARDED_BY(lock);
    size_t line_len MB_GUARDED_BY(lock);
} mb_tty_t;

void mb_tty_init(void);
void mb_tty_init_instance(mb_tty_t *MB_NONNULL tty, const char *MB_NONNULL dev_name,
                          mb_tty_out_hook_t MB_NULLABLE out_hook, void *MB_NULLABLE out_ctx,
                          bool is_console);
mb_tty_t *MB_NONNULL mb_tty_console(void);
mb_tty_t *MB_NULLABLE mb_tty_vt(uint32_t unit);
void mb_tty_set_sig_cb(mb_tty_sig_cb_t MB_NULLABLE cb);
void mb_tty_hangup(mb_tty_t *MB_NONNULL tty);
void mb_tty_revoke(mb_tty_t *MB_NONNULL tty);
void mb_tty_wake_readers(mb_tty_t *MB_NONNULL tty);
const char *MB_NONNULL mb_tty_dev_name(const mb_tty_t *MB_NONNULL tty);

/* ---------------- Pseudo-Terminals (PTYs: /dev/pts/N) ---------------- */

typedef struct mb_pty mb_pty_t;

[[nodiscard]] mb_errno_t mb_pty_open_master(mb_pty_t *MB_NULLABLE *MB_NONNULL out_pty);
void mb_pty_retain(mb_pty_t *MB_NONNULL pty);
void mb_pty_release(mb_pty_t *MB_NONNULL pty);
void mb_pty_master_close(mb_pty_t *MB_NONNULL pty);
void mb_pty_slave_open(mb_tty_t *MB_NONNULL tty);
void mb_pty_slave_close(mb_tty_t *MB_NONNULL tty);
mb_tty_t *MB_NONNULL mb_pty_slave_tty(mb_pty_t *MB_NONNULL pty);
uint32_t mb_pty_unit(const mb_pty_t *MB_NONNULL pty);
mb_pty_t *MB_NULLABLE mb_pty_lookup(uint32_t unit);
bool mb_pty_is_active(uint32_t unit);
[[nodiscard]] mb_errno_t mb_pty_master_read(mb_pty_t *MB_NONNULL pty, void *MB_NONNULL buf,
                                            size_t len, bool nonblock, size_t *MB_NONNULL out_read,
                                            mb_sleepable_t *MB_NONNULL ctx) MB_REQUIRES(ctx);
[[nodiscard]] mb_errno_t mb_pty_master_write(mb_pty_t *MB_NONNULL pty, const void *MB_NONNULL buf,
                                             size_t len, size_t *MB_NONNULL out_written);
uint16_t mb_pty_master_poll(mb_pty_t *MB_NONNULL pty, uint16_t events);

/* Polls hardware UART RX non-blocking and feeds bytes through the line discipline. */
void mb_tty_poll_rx(void);
void mb_tty_input_byte(mb_tty_t *MB_NONNULL tty, uint8_t ch);

[[nodiscard]] mb_errno_t mb_tty_read(mb_tty_t *MB_NONNULL tty, void *MB_NONNULL buf, size_t len,
                                     bool nonblock, size_t *MB_NONNULL out_read,
                                     mb_sleepable_t *MB_NONNULL ctx) MB_REQUIRES(ctx);
[[nodiscard]] mb_errno_t mb_tty_write(mb_tty_t *MB_NONNULL tty, const void *MB_NONNULL buf,
                                      size_t len, size_t *MB_NONNULL out_written);
uint16_t mb_tty_poll(mb_tty_t *MB_NONNULL tty, uint16_t events);

void mb_tty_get_termios(mb_tty_t *MB_NONNULL tty, mb_termios_t *MB_NONNULL out);
void mb_tty_set_termios(mb_tty_t *MB_NONNULL tty, const mb_termios_t *MB_NONNULL t, bool flush);
void mb_tty_get_winsize(mb_tty_t *MB_NONNULL tty, mb_winsize_t *MB_NONNULL out);
void mb_tty_set_winsize(mb_tty_t *MB_NONNULL tty, const mb_winsize_t *MB_NONNULL ws);
int32_t mb_tty_get_pgrp(mb_tty_t *MB_NONNULL tty);
void mb_tty_set_pgrp(mb_tty_t *MB_NONNULL tty, int32_t pgrp);
void mb_tty_set_session(mb_tty_t *MB_NONNULL tty, int32_t sid, int32_t pgrp);
size_t mb_tty_bytes_available(mb_tty_t *MB_NONNULL tty);

#endif /* MB_SERVICES_TTY_H */
