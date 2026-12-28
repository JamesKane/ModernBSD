/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026, James R Kane */
/*
 * Kernel thread context switch and stack preparation (docs/lld/kernel-layout.md).
 */

#ifndef MB_ARCH_CONTEXT_H
#define MB_ARCH_CONTEXT_H

#include <mb/types.h>

typedef void (*mb_thread_trampoline_fn_t)(void *MB_NULLABLE left_thread, uint64_t arg);

/*
 * Saves callee-saved registers onto the current stack, stores the saved SP into
 * *save_sp, loads new_sp, restores the target thread's callee-saved registers,
 * and returns `previous` on the new stack.
 */
void *MB_NULLABLE arch_context_switch(uint64_t *MB_NONNULL save_sp, uint64_t new_sp,
                                      void *MB_NULLABLE previous);

/*
 * Builds an initial saved frame at the top of a new 16 KiB kernel stack so the
 * first arch_context_switch into it enters `entry(left_thread, arg)`.
 */
uint64_t arch_thread_prepare(uint64_t stack_top, mb_thread_trampoline_fn_t MB_NONNULL entry,
                             uint64_t arg);

#endif /* MB_ARCH_CONTEXT_H */
