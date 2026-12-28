/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026, James R Kane */
/*
 * Bounded stack-buffered kernel log formatter (zero heap allocation, atomic per line).
 */

#ifndef MB_FOUNDATION_LOG_H
#define MB_FOUNDATION_LOG_H

#include <mb/types.h>
#include <stdarg.h>

constexpr size_t MB_LOG_LINE_CAP = 160U;

/* Platform sink receiving one formatted line at a time. */
void mb_platform_log_write(const char *MB_NONNULL buf, size_t len);

/* Freestanding bounded formatter (returns characters that would have been written). */
size_t mb_vsnprintf(char *MB_NONNULL dst, size_t cap, const char *MB_NONNULL fmt, va_list ap);
size_t mb_snprintf(char *MB_NONNULL dst, size_t cap, const char *MB_NONNULL fmt, ...)
    __attribute__((format(printf, 3, 4)));

/* Formats a line into a 160-byte stack buffer (truncating with "...") and writes it whole. */
void mb_logf(const char *MB_NONNULL fmt, ...) __attribute__((format(printf, 1, 2)));

/* Writes an untrusted byte span with control characters sanitized to '.'. */
size_t mb_sanitize_span(char *MB_NONNULL dst, size_t cap, mb_span_t src);

/* Kernel dmesg ring buffer (kern.msgbuf / /dev/klog). */
size_t mb_log_msgbuf_len(void);
size_t mb_log_msgbuf_copy(char *MB_NONNULL dst, size_t cap);
void mb_log_set_consmute(bool muted);
bool mb_log_is_consmute(void);

#endif /* MB_FOUNDATION_LOG_H */
