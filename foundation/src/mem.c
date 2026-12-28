/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026, James R Kane */
/*
 * Freestanding memory, string, and zero-padded ABI buffer primitives.
 */

#include <mb/mem.h>
#include <stdatomic.h>

#if defined(MB_KERNEL)

void *MB_NONNULL memcpy(void *MB_NONNULL restrict dst, const void *MB_NONNULL restrict src,
                        size_t n) {
    uint8_t *d = dst;
    const uint8_t *s = src;
    for (size_t i = 0; i < n; i++) {
        d[i] = s[i];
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
        for (size_t i = 0; i < n; i++) {
            d[i] = s[i];
        }
    } else {
        for (size_t i = n; i > 0U; i--) {
            d[i - 1U] = s[i - 1U];
        }
    }
    return dst;
}

void *MB_NONNULL memset(void *MB_NONNULL dst, int c, size_t n) {
    uint8_t *d = dst;
    uint8_t byte = (uint8_t)c;
    for (size_t i = 0; i < n; i++) {
        d[i] = byte;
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
