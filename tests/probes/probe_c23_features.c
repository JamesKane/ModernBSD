/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026, James R Kane */
/* Positive probe: core ISO C23 features in freestanding kernel mode. */

#include <mb/types.h>

enum probe_state : uint8_t {
    PROBE_IDLE = 0,
    PROBE_ACTIVE = 1,
    PROBE_DONE = 2,
};

static_assert(sizeof(enum probe_state) == 1);

constexpr uint32_t k_magic = 0x4d425344U;
static_assert(k_magic == 0x4d425344U);

int probe_switch_exhaustive(enum probe_state s);
int probe_switch_exhaustive(enum probe_state s) {
    switch (s) {
    case PROBE_IDLE:
        return 0;
    case PROBE_ACTIVE:
        return 1;
    case PROBE_DONE:
        return 2;
    }
    unreachable();
}

bool probe_bit_ops(uint64_t x);
bool probe_bit_ops(uint64_t x) {
    return mb_has_single_bit64(x) && mb_count_ones64(x) == 1U &&
           mb_leading_zeros64(x) + mb_trailing_zeros64(x) == 63U;
}
