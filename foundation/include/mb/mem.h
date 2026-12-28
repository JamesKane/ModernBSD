/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026, James R Kane */
/*
 * Freestanding memory, string, and zero-padded ABI buffer primitives.
 */

#ifndef MB_FOUNDATION_MEM_H
#define MB_FOUNDATION_MEM_H

#include <mb/types.h>

void *MB_NONNULL memcpy(void *MB_NONNULL restrict dst, const void *MB_NONNULL restrict src,
                        size_t n);
void *MB_NONNULL memmove(void *MB_NONNULL dst, const void *MB_NONNULL src, size_t n);
void *MB_NONNULL memset(void *MB_NONNULL dst, int c, size_t n);
int memcmp(const void *MB_NONNULL a, const void *MB_NONNULL b, size_t n);
size_t strlen(const char *MB_NONNULL s);
size_t strnlen(const char *MB_NONNULL s, size_t max_len);
int strcmp(const char *MB_NONNULL a, const char *MB_NONNULL b);
int strncmp(const char *MB_NONNULL a, const char *MB_NONNULL b, size_t n);

/*
 * Zeroes an outgoing ABI structure buffer in place before field population so
 * padding bytes can never leak kernel stack/heap contents to userland.
 */
void mb_abi_zero(void *MB_NONNULL ptr, size_t len);

#define MB_ABI_ZERO(obj) mb_abi_zero(&(obj), sizeof(obj))

#endif /* MB_FOUNDATION_MEM_H */
