/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026, James R Kane */
/*
 * Freestanding bounded stack-buffered formatter and logger (docs/lld/foundation.md).
 */

#include <mb/log.h>
#include <stdatomic.h>

constexpr size_t MB_MSGBUF_CAP = 32768U;
static char g_msgbuf[MB_MSGBUF_CAP];
static atomic_size_t g_msgbuf_pos = 0U;
static atomic_bool g_consmute = false;

static void msgbuf_append(const char *MB_NONNULL buf, size_t len) {
    size_t start = atomic_fetch_add_explicit(&g_msgbuf_pos, len, memory_order_acq_rel);
    for (size_t i = 0U; i < len; i++) {
        g_msgbuf[(start + i) % MB_MSGBUF_CAP] = buf[i];
    }
}

size_t mb_log_msgbuf_len(void) {
    size_t total = atomic_load_explicit(&g_msgbuf_pos, memory_order_acquire);
    return (total < MB_MSGBUF_CAP) ? total : MB_MSGBUF_CAP;
}

size_t mb_log_msgbuf_copy(char *MB_NONNULL dst, size_t cap) {
    if (cap == 0U) {
        return 0U;
    }
    size_t total = atomic_load_explicit(&g_msgbuf_pos, memory_order_acquire);
    size_t avail = (total < MB_MSGBUF_CAP) ? total : MB_MSGBUF_CAP;
    size_t start = (total < MB_MSGBUF_CAP) ? 0U : (total - MB_MSGBUF_CAP);
    size_t n = (avail < cap) ? avail : cap;
    for (size_t i = 0U; i < n; i++) {
        dst[i] = g_msgbuf[(start + i) % MB_MSGBUF_CAP];
    }
    return n;
}

void mb_log_set_consmute(bool muted) {
    atomic_store_explicit(&g_consmute, muted, memory_order_release);
}

bool mb_log_is_consmute(void) {
    return atomic_load_explicit(&g_consmute, memory_order_acquire);
}

typedef struct {
    char *MB_NONNULL dst;
    size_t cap;
    size_t pos;
} fmt_out_t;

static void fmt_putc(fmt_out_t *MB_NONNULL out, char c) {
    if (out->cap > 0U && out->pos + 1U < out->cap) {
        out->dst[out->pos] = c;
    }
    out->pos++;
}

static void fmt_puts(fmt_out_t *MB_NONNULL out, const char *MB_NONNULL s, size_t width,
                     char pad) {
    size_t slen = 0;
    while (s[slen] != '\0') {
        slen++;
    }
    while (slen < width) {
        fmt_putc(out, pad);
        width--;
    }
    for (size_t i = 0; i < slen; i++) {
        fmt_putc(out, s[i]);
    }
}

static void fmt_uint(fmt_out_t *MB_NONNULL out, uint64_t val, uint32_t base, bool upper,
                     size_t width, char pad, bool prefix_0x) {
    static const char k_lo[] = "0123456789abcdef";
    static const char k_hi[] = "0123456789ABCDEF";
    const char *digits = upper ? k_hi : k_lo;

    char tmp[32];
    size_t n = 0;
    if (val == 0ULL) {
        tmp[n++] = '0';
    } else {
        while (val > 0ULL && n < sizeof(tmp)) {
            tmp[n++] = digits[val % base];
            val /= base;
        }
    }

    size_t total = n + (prefix_0x ? 2U : 0U);
    if (prefix_0x && pad == '0') {
        fmt_putc(out, '0');
        fmt_putc(out, 'x');
    }
    while (total < width) {
        fmt_putc(out, pad);
        total++;
    }
    if (prefix_0x && pad != '0') {
        fmt_putc(out, '0');
        fmt_putc(out, 'x');
    }
    while (n > 0U) {
        fmt_putc(out, tmp[--n]);
    }
}

static void fmt_int(fmt_out_t *MB_NONNULL out, int64_t val, size_t width, char pad) {
    uint64_t mag = 0;
    if (val < 0) {
        fmt_putc(out, '-');
        if (width > 0U) {
            width--;
        }
        mag = (uint64_t)(-(val + 1)) + 1ULL;
    } else {
        mag = (uint64_t)val;
    }
    fmt_uint(out, mag, 10U, false, width, pad, false);
}

size_t mb_vsnprintf(char *MB_NONNULL dst, size_t cap, const char *MB_NONNULL fmt, va_list ap) {
    fmt_out_t out = { .dst = dst, .cap = cap, .pos = 0U };

    for (size_t i = 0; fmt[i] != '\0'; i++) {
        if (fmt[i] != '%') {
            fmt_putc(&out, fmt[i]);
            continue;
        }
        i++;
        if (fmt[i] == '\0') {
            break;
        }

        char pad = ' ';
        if (fmt[i] == '0') {
            pad = '0';
            i++;
        }
        size_t width = 0;
        while (fmt[i] >= '0' && fmt[i] <= '9') {
            width = width * 10U + (size_t)(fmt[i] - '0');
            i++;
        }

        enum : uint8_t { LEN_NONE = 0, LEN_L, LEN_LL, LEN_Z } len_mod = LEN_NONE;
        if (fmt[i] == 'l') {
            i++;
            if (fmt[i] == 'l') {
                len_mod = LEN_LL;
                i++;
            } else {
                len_mod = LEN_L;
            }
        } else if (fmt[i] == 'z') {
            len_mod = LEN_Z;
            i++;
        }

        switch (fmt[i]) {
        case '%':
            fmt_putc(&out, '%');
            break;
        case 'c':
            fmt_putc(&out, (char)va_arg(ap, int));
            break;
        case 's': {
            const char *s = va_arg(ap, const char *);
            fmt_puts(&out, s != nullptr ? s : "(null)", width, ' ');
            break;
        }
        case 'd':
        case 'i': {
            int64_t v = 0;
            if (len_mod == LEN_LL) {
                v = va_arg(ap, long long);
            } else if (len_mod == LEN_L) {
                v = va_arg(ap, long);
            } else if (len_mod == LEN_Z) {
                v = (int64_t)va_arg(ap, ptrdiff_t);
            } else {
                v = va_arg(ap, int);
            }
            fmt_int(&out, v, width, pad);
            break;
        }
        case 'u': {
            uint64_t v = 0;
            if (len_mod == LEN_LL) {
                v = va_arg(ap, unsigned long long);
            } else if (len_mod == LEN_L) {
                v = va_arg(ap, unsigned long);
            } else if (len_mod == LEN_Z) {
                v = va_arg(ap, size_t);
            } else {
                v = va_arg(ap, unsigned int);
            }
            fmt_uint(&out, v, 10U, false, width, pad, false);
            break;
        }
        case 'x':
        case 'X': {
            bool upper = (fmt[i] == 'X');
            uint64_t v = 0;
            if (len_mod == LEN_LL) {
                v = va_arg(ap, unsigned long long);
            } else if (len_mod == LEN_L) {
                v = va_arg(ap, unsigned long);
            } else if (len_mod == LEN_Z) {
                v = va_arg(ap, size_t);
            } else {
                v = va_arg(ap, unsigned int);
            }
            fmt_uint(&out, v, 16U, upper, width, pad, false);
            break;
        }
        case 'p': {
            uintptr_t v = (uintptr_t)va_arg(ap, const void *);
            fmt_uint(&out, (uint64_t)v, 16U, false, width, pad, true);
            break;
        }
        default:
            fmt_putc(&out, '%');
            fmt_putc(&out, fmt[i]);
            break;
        }
    }

    if (cap > 0U) {
        size_t term = out.pos < cap ? out.pos : cap - 1U;
        dst[term] = '\0';
    }
    return out.pos;
}

size_t mb_snprintf(char *MB_NONNULL dst, size_t cap, const char *MB_NONNULL fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    size_t n = mb_vsnprintf(dst, cap, fmt, ap);
    va_end(ap);
    return n;
}

void mb_logf(const char *MB_NONNULL fmt, ...) {
    char line[MB_LOG_LINE_CAP];
    va_list ap;
    va_start(ap, fmt);
    size_t needed = mb_vsnprintf(line, sizeof(line), fmt, ap);
    va_end(ap);

    size_t len = needed;
    if (needed >= sizeof(line)) {
        line[sizeof(line) - 5U] = '.';
        line[sizeof(line) - 4U] = '.';
        line[sizeof(line) - 3U] = '.';
        line[sizeof(line) - 2U] = '\n';
        line[sizeof(line) - 1U] = '\0';
        len = sizeof(line) - 1U;
    }
    msgbuf_append(line, len);
    if (!mb_log_is_consmute()) {
        mb_platform_log_write(line, len);
    }
}

size_t mb_sanitize_span(char *MB_NONNULL dst, size_t cap, mb_span_t src) {
    if (cap == 0U) {
        return 0U;
    }
    size_t max_copy = cap - 1U;
    size_t n = (src.ptr == nullptr) ? 0U : (src.len < max_copy ? src.len : max_copy);
    for (size_t i = 0; i < n; i++) {
        uint8_t b = src.ptr[i];
        dst[i] = (b >= 0x20U && b <= 0x7eU) ? (char)b : '.';
    }
    dst[n] = '\0';
    return n;
}
