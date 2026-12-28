/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026, James R Kane */
/*
 * WITNESS-style runtime spinlock rank stack checker (docs/lld/threads.md).
 * Overrides arch_stub's weak hooks so every spinlock acquire/release verifies
 * strictly increasing rank order in MB_DEBUG builds.
 */

#include <arch/percpu.h>
#include <core/exec.h>
#include <mb/log.h>
#include <mb/sync.h>

constexpr size_t MAX_RANK_DEPTH = 16U;

typedef struct {
    uint8_t stack[MAX_RANK_DEPTH];
    uint32_t depth;
} cpu_rank_stack_t;

static cpu_rank_stack_t g_ranks[MB_MAX_CPUS];
static bool g_ranks_enabled = false;

void mb_rank_enable(void);
void mb_rank_enable(void) {
    g_ranks_enabled = true;
}

uint32_t mb_rank_depth(void) {
    if (!g_ranks_enabled) {
        return 0U;
    }
    uint64_t irq = mb_platform_irq_save();
    uint32_t cid = arch_cpu_id();
    uint32_t depth = (cid < MB_MAX_CPUS) ? g_ranks[cid].depth : 0U;
    mb_platform_irq_restore(irq);
    return depth;
}

void mb_rank_assert_no_spinlocks(const char *MB_NONNULL where) {
    if (!g_ranks_enabled) {
        return;
    }
    uint64_t irq = mb_platform_irq_save();
    uint32_t cid = arch_cpu_id();
    if (cid < MB_MAX_CPUS && g_ranks[cid].depth != 0U) {
        uint32_t depth = g_ranks[cid].depth;
        uint8_t top = g_ranks[cid].stack[depth - 1U];
        mb_platform_irq_restore(irq);
        mb_logf("WITNESS: sleeping/rescheduling while holding spinlock (cpu=%u depth=%u top=%u) "
                "at %s\n",
                (unsigned int)cid, (unsigned int)depth, (unsigned int)top, where);
        mb_platform_panic("WITNESS: sleep while holding spinlock");
    }
    mb_platform_irq_restore(irq);
}

void mb_platform_lock_check_acquire(uint8_t rank) {
    if (!g_ranks_enabled || rank == MB_RANK_NONE) {
        return;
    }
    uint32_t cid = arch_cpu_id();
    if (cid >= MB_MAX_CPUS) {
        return;
    }
    cpu_rank_stack_t *rs = &g_ranks[cid];
    if (rs->depth > 0U) {
        uint8_t top = rs->stack[rs->depth - 1U];
        /* Allow console rank (100) from panic/debug paths; all other ranks must strictly increase
         * (equal rank allowed only for run-queue pairs ordered by lower CPU ID). */
        if (rank < top || (rank == top && rank != MB_RANK_RUNQ)) {
            mb_logf("WITNESS: lock order reversal on cpu=%u: acquiring rank %u while holding "
                    "rank %u\n",
                    (unsigned int)cid, (unsigned int)rank, (unsigned int)top);
            mb_platform_panic("WITNESS: spinlock rank inversion");
        }
    }
    if (rs->depth >= MAX_RANK_DEPTH) {
        mb_platform_panic("WITNESS: spinlock nesting depth exceeded");
    }
    rs->stack[rs->depth++] = rank;
}

void mb_platform_lock_check_release(uint8_t rank) {
    if (!g_ranks_enabled || rank == MB_RANK_NONE) {
        return;
    }
    uint32_t cid = arch_cpu_id();
    if (cid >= MB_MAX_CPUS) {
        return;
    }
    cpu_rank_stack_t *rs = &g_ranks[cid];
    if (rs->depth == 0U) {
        mb_platform_panic("WITNESS: spinlock release underflow");
    }
    /* Pop matching rank (LIFO in normal code, scan if released out of strict LIFO). */
    for (uint32_t i = rs->depth; i > 0U; i--) {
        if (rs->stack[i - 1U] == rank) {
            for (uint32_t j = i - 1U; j + 1U < rs->depth; j++) {
                rs->stack[j] = rs->stack[j + 1U];
            }
            rs->depth--;
            return;
        }
    }
    mb_platform_panic("WITNESS: releasing spinlock rank not on stack");
}
