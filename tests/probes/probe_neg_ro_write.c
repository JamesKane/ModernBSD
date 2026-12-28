/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026, James R Kane */
/* Negative probe: MUST FAIL TO COMPILE — writing to a read-only register descriptor. */

#include <mb/mmio.h>

constexpr mb_reg_ro32_t NEG_RO_REG = { .offset = 0x00 };

void neg_write_ro(const mb_live_regs_t *MB_NONNULL regs) MB_REQUIRES(regs);
void neg_write_ro(const mb_live_regs_t *MB_NONNULL regs) {
    mb_reg_write32(regs, NEG_RO_REG, 0xdeadbeefU);
}
