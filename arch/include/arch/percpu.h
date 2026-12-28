/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026, James R Kane */
/*
 * Per-CPU assembly-visible descriptor (`mb_percpu_t`) shared between .S and C23.
 * All field offsets are pinned by static_assert (docs/lld/kernel-layout.md).
 */

#ifndef MB_ARCH_PERCPU_H
#define MB_ARCH_PERCPU_H

#define MB_PERCPU_SELF        0
#define MB_PERCPU_THREAD      8
#define MB_PERCPU_CPU_ID      16
#define MB_PERCPU_HW_ID_LOW   20
#define MB_PERCPU_SCRATCH0    24
#define MB_PERCPU_SCRATCH1    32
#define MB_PERCPU_PORT        40
#define MB_PERCPU_KSTACK_TOP  48
#define MB_PERCPU_ESTACK_TOP  56
#define MB_PERCPU_ON_ESTACK   64
#define MB_PERCPU_SIZE        72

#ifndef __ASSEMBLER__

#include <mb/types.h>

typedef struct mb_percpu {
    struct mb_percpu *MB_NONNULL self;
    void *MB_NULLABLE thread;
    uint32_t cpu_id;
    uint32_t hw_id_low;
    uint64_t scratch[2];
    void *MB_NULLABLE port;
    uint64_t kernel_stack_top;
    uint64_t emergency_stack_top;
    uint64_t on_emergency_stack;
} mb_percpu_t;

static_assert(offsetof(mb_percpu_t, self) == MB_PERCPU_SELF);
static_assert(offsetof(mb_percpu_t, thread) == MB_PERCPU_THREAD);
static_assert(offsetof(mb_percpu_t, cpu_id) == MB_PERCPU_CPU_ID);
static_assert(offsetof(mb_percpu_t, hw_id_low) == MB_PERCPU_HW_ID_LOW);
static_assert(offsetof(mb_percpu_t, scratch) == MB_PERCPU_SCRATCH0);
static_assert(offsetof(mb_percpu_t, port) == MB_PERCPU_PORT);
static_assert(offsetof(mb_percpu_t, kernel_stack_top) == MB_PERCPU_KSTACK_TOP);
static_assert(offsetof(mb_percpu_t, emergency_stack_top) == MB_PERCPU_ESTACK_TOP);
static_assert(offsetof(mb_percpu_t, on_emergency_stack) == MB_PERCPU_ON_ESTACK);
static_assert(sizeof(mb_percpu_t) == MB_PERCPU_SIZE);

/* Read current CPU's per-CPU block (caller must keep thread on same CPU: IRQ masked or pinned). */
mb_percpu_t *MB_NONNULL arch_percpu(void);
uint32_t arch_cpu_id(void);
uint32_t arch_hw_cpu_id(void);

/* Fast single-instruction current-thread accessor. */
void *MB_NULLABLE arch_current_thread(void);
void arch_set_current_thread(void *MB_NULLABLE thread, uint64_t stack_top);

/* Initialize CPU 0's per-CPU area + GDT/TSS/IDT (amd64) / vectors (arm64, riscv64). */
void arch_cpu0_init(void);

#endif /* !__ASSEMBLER__ */
#endif /* MB_ARCH_PERCPU_H */
