/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026, James R Kane */
/* Negative probe: MUST FAIL TO COMPILE — touching a hardware register without holding power. */

#include <mb/mmio.h>

constexpr mb_reg_ro32_t NEG_REG = { .offset = 0x00 };

uint32_t neg_unpowered_read(const mb_live_regs_t *MB_NONNULL regs);
uint32_t neg_unpowered_read(const mb_live_regs_t *MB_NONNULL regs) {
    return mb_reg_read32(regs, NEG_REG);
}
