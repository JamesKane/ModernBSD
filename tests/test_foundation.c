/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026, James R Kane */
/* Host unit tests for ModernBSD foundation C23 primitives (built with ASan + UBSan). */

#include <mb/types.h>

#include <assert.h>
#include <stdio.h>

static void test_checked_addresses(void) {
    mb_paddr_t base = { .raw = 0x1000ULL };
    mb_paddr_t next = {};
    assert(mb_paddr_add(base, 0x2000ULL, &next));
    assert(next.raw == 0x3000ULL);

    mb_paddr_t max_addr = { .raw = UINT64_MAX - 15ULL };
    assert(!mb_paddr_add(max_addr, 32ULL, &next));
}

static void test_bit_helpers(void) {
    assert(mb_count_ones64(0ULL) == 0U);
    assert(mb_count_ones64(0x5555555555555555ULL) == 32U);
    assert(mb_has_single_bit64(4096ULL));
    assert(!mb_has_single_bit64(4097ULL));
    assert(mb_trailing_zeros64(4096ULL) == 12U);
    assert(mb_leading_zeros64(1ULL << 63) == 0U);
}

static void test_take_move(void) {
    int value = 99;
    int *owner = &value;
    int *moved = MB_TAKE(owner);
    assert(owner == nullptr);
    assert(moved == &value);
    assert(*moved == 99);
}

static void test_errno_helpers(void) {
    assert(mb_is_ok(MB_OK));
    assert(!mb_is_err(MB_OK));
    assert(mb_is_err(MB_ENOMEM));
    assert(MB_ENOMEM.code == 12);
}

int main(void) {
    test_checked_addresses();
    test_bit_helpers();
    test_take_move();
    test_errno_helpers();
    printf("test_foundation: OK\n");
    return 0;
}
