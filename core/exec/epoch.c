/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026, James R Kane */
/*
 * Layer 3 Kernel Epoch/SMR reclamation wrapper over lib/epoch
 * (docs/lld/reclamation.md). Zero raw-boundary lines.
 */

#include <arch/percpu.h>
#include <core/epoch.h>
#include <core/exec.h>

static uint32_t kern_epoch_cpu_id(void *MB_NULLABLE ctx) {
    (void)ctx;
    return arch_cpu_id();
}

static uint32_t kern_epoch_cpu_count(void *MB_NULLABLE ctx) {
    (void)ctx;
    uint32_t n = mb_online_cpu_count();
    return n > 0U ? n : 1U;
}

static void kern_epoch_pin(void *MB_NULLABLE ctx) {
    (void)ctx;
    mb_pin();
}

static void kern_epoch_unpin(void *MB_NULLABLE ctx) {
    (void)ctx;
    mb_unpin();
}

static const mb_epoch_world_t g_kern_epoch_world = {
    .cpu_id = kern_epoch_cpu_id,
    .cpu_count = kern_epoch_cpu_count,
    .pin = kern_epoch_pin,
    .unpin = kern_epoch_unpin,
};

static mb_epoch_t g_kern_epoch;
static bool g_kern_epoch_ready = false;

void mb_kern_epoch_init(void) {
    if (!g_kern_epoch_ready) {
        mb_epoch_init(&g_kern_epoch, &g_kern_epoch_world, nullptr);
        g_kern_epoch_ready = true;
    }
}

void mb_kern_epoch_enter(void) {
    if (!g_kern_epoch_ready) {
        mb_kern_epoch_init();
    }
    mb_epoch_enter(&g_kern_epoch);
}

void mb_kern_epoch_exit(void) {
    if (g_kern_epoch_ready) {
        mb_epoch_exit(&g_kern_epoch);
    }
}

void mb_kern_epoch_retire(mb_epoch_node_t *MB_NONNULL node,
                          void (*MB_NONNULL free_fn)(mb_epoch_node_t *MB_NONNULL)) {
    if (!g_kern_epoch_ready) {
        mb_kern_epoch_init();
    }
    mb_epoch_retire(&g_kern_epoch, node, free_fn);
    if (mb_epoch_pending(&g_kern_epoch) >= 16U) {
        (void)mb_epoch_poll(&g_kern_epoch);
    }
}

size_t mb_kern_epoch_poll(void) {
    if (!g_kern_epoch_ready) {
        return 0U;
    }
    return mb_epoch_poll(&g_kern_epoch);
}
