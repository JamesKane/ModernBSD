/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026, James R Kane */
/*
 * M0 foundation runtime hooks (stack protector guard and failure trap).
 * Full foundation primitives land in M0 Step 6 after docs/lld/foundation.md.
 */

#include <mb/types.h>

extern uintptr_t __stack_chk_guard;
uintptr_t __stack_chk_guard = (uintptr_t)0x595e9fbd94fda766ULL;

[[noreturn]] void __stack_chk_fail(void);

[[noreturn]] void __stack_chk_fail(void) {
    for (;;) {
    }
}
