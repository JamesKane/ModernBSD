/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026, James R Kane */
/*
 * Core C23 discipline macros and compiler-enforced static safety annotations.
 * Under Clang 23 (-Wthread-safety -Wnullability-completeness), locks, execution
 * contexts, and device power handles are statically verified at compile time.
 * Under non-Clang C23 compilers (e.g. GCC 16+ portability builds), Clang-only
 * capability and nullability attributes degrade cleanly.
 */

#ifndef MB_FOUNDATION_C23_H
#define MB_FOUNDATION_C23_H

#include <stdckdint.h>
#include <stddef.h>
#include <stdint.h>

static_assert(__STDC_VERSION__ >= 202311L, "ModernBSD requires ISO C23 (-std=c23)");

/* Nullability annotations (enforced by -Wnullability-completeness on Clang). */
#if defined(__clang__)
#define MB_NONNULL _Nonnull
#define MB_NULLABLE _Nullable
#else
#define MB_NONNULL
#define MB_NULLABLE
#endif

/* Clang Thread Safety / Capability Analysis (-Wthread-safety -Wthread-safety-negative). */
#if defined(__clang__)
#define MB_CAPABILITY(name) __attribute__((capability(name)))
#define MB_SCOPED_CAPABILITY __attribute__((scoped_lockable))
#define MB_GUARDED_BY(x) __attribute__((guarded_by(x)))
#define MB_PT_GUARDED_BY(x) __attribute__((pt_guarded_by(x)))
#define MB_REQUIRES(...) __attribute__((requires_capability(__VA_ARGS__)))
#define MB_REQUIRES_SHARED(...) __attribute__((requires_shared_capability(__VA_ARGS__)))
#define MB_ACQUIRE(...) __attribute__((acquire_capability(__VA_ARGS__)))
#define MB_ACQUIRE_SHARED(...) __attribute__((acquire_shared_capability(__VA_ARGS__)))
#define MB_RELEASE(...) __attribute__((release_capability(__VA_ARGS__)))
#define MB_RELEASE_SHARED(...) __attribute__((release_shared_capability(__VA_ARGS__)))
#define MB_TRY_ACQUIRE(...) __attribute__((try_acquire_capability(__VA_ARGS__)))
#define MB_EXCLUDES(...) __attribute__((locks_excluded(__VA_ARGS__)))
#define MB_ASSERT_CAPABILITY(x) __attribute__((assert_capability(x)))
#define MB_NO_THREAD_SAFETY_ANALYSIS __attribute__((no_thread_safety_analysis))
#else
#define MB_CAPABILITY(name)
#define MB_SCOPED_CAPABILITY
#define MB_GUARDED_BY(x)
#define MB_PT_GUARDED_BY(x)
#define MB_REQUIRES(...)
#define MB_REQUIRES_SHARED(...)
#define MB_ACQUIRE(...)
#define MB_ACQUIRE_SHARED(...)
#define MB_RELEASE(...)
#define MB_RELEASE_SHARED(...)
#define MB_TRY_ACQUIRE(...)
#define MB_EXCLUDES(...)
#define MB_ASSERT_CAPABILITY(x)
#define MB_NO_THREAD_SAFETY_ANALYSIS
#endif

/* Bounds annotations (-fstrict-flex-arrays=3). */
#if defined(__clang__) && __has_attribute(counted_by)
#define MB_COUNTED_BY(field) __attribute__((counted_by(field)))
#else
#define MB_COUNTED_BY(field)
#endif

/* Scoped cleanup (RAII-style unlock / release on scope exit). */
#define MB_CLEANUP(fn) __attribute__((cleanup(fn)))

/* Single-owner move: extracts a pointer and clears the caller's variable. */
#define MB_TAKE(ptr)                                                                               \
    ({                                                                                             \
        auto _mb_taken = (ptr);                                                                    \
        (ptr) = nullptr;                                                                           \
        _mb_taken;                                                                                 \
    })

/* Compile-time array element count. */
#define MB_ARRAY_LEN(arr) (sizeof(arr) / sizeof((arr)[0]))

/* Freestanding C23 bit helpers backed by compiler builtins. */
static inline unsigned int mb_count_ones64(uint64_t x) {
    return __builtin_stdc_count_ones(x);
}

static inline unsigned int mb_leading_zeros64(uint64_t x) {
    return __builtin_stdc_leading_zeros(x);
}

static inline unsigned int mb_trailing_zeros64(uint64_t x) {
    return __builtin_stdc_trailing_zeros(x);
}

static inline bool mb_has_single_bit64(uint64_t x) {
    return __builtin_stdc_has_single_bit(x);
}

/*
 * Explicit marker for audited raw-boundary expressions (volatile MMIO, raw casts,
 * inline assembly). Every occurrence is counted by ./mb check against raw-boundary.tsv
 * and must carry an adjacent justification comment beginning with "Sound:".
 */
#define MB_RAW_PTR_FROM_ADDR(type, addr) ((type)(uintptr_t)(addr))

#endif /* MB_FOUNDATION_C23_H */
