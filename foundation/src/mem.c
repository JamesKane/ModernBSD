/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026, James R Kane */
/*
 * Freestanding memory, string, and zero-padded ABI buffer primitives.
 * Uses aligned 64-bit word loops (4x unrolled) for fast bulk copies and fills
 * with zero raw-boundary lines.
 */

#include <mb/mem.h>
#include <stdatomic.h>

#if defined(MB_KERNEL)

void *MB_NONNULL memcpy(void *MB_NONNULL restrict dst, const void *MB_NONNULL restrict src,
                        size_t n) {
    uint8_t *d = dst;
    const uint8_t *s = src;
    if (n >= 16U && ((((uintptr_t)d ^ (uintptr_t)s) & 7U) == 0U)) {
        while (((uintptr_t)d & 7U) != 0U) {
            *d++ = *s++;
            n--;
        }
        uint64_t *dw = (uint64_t *)(void *)d;
        const uint64_t *sw = (const uint64_t *)(const void *)s;
        while (n >= 32U) {
            uint64_t v0 = sw[0];
            uint64_t v1 = sw[1];
            uint64_t v2 = sw[2];
            uint64_t v3 = sw[3];
            dw[0] = v0;
            dw[1] = v1;
            dw[2] = v2;
            dw[3] = v3;
            dw += 4;
            sw += 4;
            n -= 32U;
        }
        while (n >= 8U) {
            *dw++ = *sw++;
            n -= 8U;
        }
        d = (uint8_t *)dw;
        s = (const uint8_t *)sw;
    }
    while (n > 0U) {
        *d++ = *s++;
        n--;
    }
    return dst;
}

void *MB_NONNULL memmove(void *MB_NONNULL dst, const void *MB_NONNULL src, size_t n) {
    uint8_t *d = dst;
    const uint8_t *s = src;
    if (d == s || n == 0U) {
        return dst;
    }
    if (d < s) {
        if (n >= 16U && ((((uintptr_t)d ^ (uintptr_t)s) & 7U) == 0U)) {
            while (((uintptr_t)d & 7U) != 0U) {
                *d++ = *s++;
                n--;
            }
            uint64_t *dw = (uint64_t *)(void *)d;
            const uint64_t *sw = (const uint64_t *)(const void *)s;
            while (n >= 8U) {
                *dw++ = *sw++;
                n -= 8U;
            }
            d = (uint8_t *)dw;
            s = (const uint8_t *)sw;
        }
        while (n > 0U) {
            *d++ = *s++;
            n--;
        }
    } else {
        d += n;
        s += n;
        if (n >= 16U && ((((uintptr_t)d ^ (uintptr_t)s) & 7U) == 0U)) {
            while (((uintptr_t)d & 7U) != 0U) {
                *--d = *--s;
                n--;
            }
            uint64_t *dw = (uint64_t *)(void *)d;
            const uint64_t *sw = (const uint64_t *)(const void *)s;
            while (n >= 8U) {
                *--dw = *--sw;
                n -= 8U;
            }
            d = (uint8_t *)dw;
            s = (const uint8_t *)sw;
        }
        while (n > 0U) {
            *--d = *--s;
            n--;
        }
    }
    return dst;
}

void *MB_NONNULL memset(void *MB_NONNULL dst, int c, size_t n) {
    uint8_t *d = dst;
    uint8_t byte = (uint8_t)c;
    if (n >= 16U) {
        while (((uintptr_t)d & 7U) != 0U) {
            *d++ = byte;
            n--;
        }
        uint64_t w = (uint64_t)byte * 0x0101010101010101ULL;
        uint64_t *dw = (uint64_t *)(void *)d;
        while (n >= 32U) {
            dw[0] = w;
            dw[1] = w;
            dw[2] = w;
            dw[3] = w;
            dw += 4;
            n -= 32U;
        }
        while (n >= 8U) {
            *dw++ = w;
            n -= 8U;
        }
        d = (uint8_t *)dw;
    }
    while (n > 0U) {
        *d++ = byte;
        n--;
    }
    return dst;
}

int memcmp(const void *MB_NONNULL a, const void *MB_NONNULL b, size_t n) {
    const uint8_t *pa = a;
    const uint8_t *pb = b;
    for (size_t i = 0; i < n; i++) {
        if (pa[i] != pb[i]) {
            return (int)pa[i] - (int)pb[i];
        }
    }
    return 0;
}

size_t strlen(const char *MB_NONNULL s) {
    size_t n = 0;
    while (s[n] != '\0') {
        n++;
    }
    return n;
}

size_t strnlen(const char *MB_NONNULL s, size_t max_len) {
    size_t n = 0;
    while (n < max_len && s[n] != '\0') {
        n++;
    }
    return n;
}

int strcmp(const char *MB_NONNULL a, const char *MB_NONNULL b) {
    while (*a != '\0' && *a == *b) {
        a++;
        b++;
    }
    return (int)(unsigned char)*a - (int)(unsigned char)*b;
}

int strncmp(const char *MB_NONNULL a, const char *MB_NONNULL b, size_t n) {
    for (size_t i = 0; i < n; i++) {
        unsigned char ca = (unsigned char)a[i];
        unsigned char cb = (unsigned char)b[i];
        if (ca != cb || ca == '\0') {
            return (int)ca - (int)cb;
        }
    }
    return 0;
}

#endif /* MB_KERNEL */

void mb_abi_zero(void *MB_NONNULL ptr, size_t len) {
    __builtin_memset(ptr, 0, len);
    /* Prevent dead-store elimination before copyout across inline boundaries. */
    atomic_signal_fence(memory_order_seq_cst);
}
