/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026, James R Kane */
/* Positive probe: C23 <stdckdint.h> checked arithmetic and strong address types. */

#include <mb/types.h>

[[nodiscard]] bool probe_advance(mb_paddr_t base, uint64_t pages, mb_paddr_t *MB_NONNULL out);
[[nodiscard]] bool probe_advance(mb_paddr_t base, uint64_t pages, mb_paddr_t *MB_NONNULL out) {
    uint64_t bytes = 0;
    if (ckd_mul(&bytes, pages, 4096ULL)) {
        return false;
    }
    return mb_paddr_add(base, bytes, out);
}
