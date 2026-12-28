/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026, James R Kane */
/* Negative probe: MUST FAIL TO COMPILE — mixing physical and kernel-virtual address types. */

#include <mb/types.h>

uint64_t neg_takes_kv(mb_kvaddr_t va);
uint64_t neg_mix_addrs(mb_paddr_t pa);

uint64_t neg_mix_addrs(mb_paddr_t pa) {
    return neg_takes_kv(pa);
}
