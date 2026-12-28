/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026, James R Kane */
/*
 * Declarative board corrections keyed by machine identity (FDT root compatible
 * or ACPI OEM ID). Board quirks live exclusively here (docs/lld/machine-graph.md).
 */

#include <machine/graph.h>
#include <mb/mem.h>

typedef struct {
    const char *MB_NONNULL match_prefix;
    void (*MB_NONNULL apply)(mb_graph_t *MB_NONNULL g);
} mb_board_correction_t;

static void quirk_qemu_riscv_virt(mb_graph_t *MB_NONNULL g) {
    /* Ensure QEMU riscv virt always has an SBI timer and SBI peer even if DTB omits them. */
    bool has_sbi_peer = (mb_graph_find_first(g, MB_BLK_PEER, MB_PEER_SBI) != nullptr);
    bool has_sbi_timer = (mb_graph_find_first(g, MB_BLK_TIMER, MB_TIMER_RISCV_SBI) != nullptr);
    if (!has_sbi_peer) {
        (void)mb_graph_add_block(g, MB_BLK_PEER, MB_PEER_SBI, "sbi-peer", "riscv,sbi");
    }
    if (!has_sbi_timer) {
        uint16_t tid =
            mb_graph_add_block(g, MB_BLK_TIMER, MB_TIMER_RISCV_SBI, "sbi-timer", "riscv,timer");
        if (tid != MB_BLOCK_NONE && g->blocks[tid].freq_hz == 0ULL) {
            g->blocks[tid].freq_hz = 10000000ULL;
        }
    }
}

static void quirk_test_force_uart_shift(mb_graph_t *MB_NONNULL g) {
    for (uint16_t i = 0; i < g->block_count; i++) {
        if (g->blocks[i].kind == MB_BLK_UART && g->blocks[i].range_count > 0U) {
            g->ranges[g->blocks[i].first_range].reg_shift = 2U;
        }
    }
}

static const mb_board_correction_t g_corrections[] = {
    { "riscv-virtio", quirk_qemu_riscv_virt },
    { "modernbsd,quirk-test", quirk_test_force_uart_shift },
};

void mb_graph_apply_corrections(mb_graph_t *MB_NONNULL g) {
    size_t id_len = strlen(g->machine_id);
    if (id_len == 0U) {
        return;
    }
    for (size_t i = 0; i < MB_ARRAY_LEN(g_corrections); i++) {
        size_t plen = strlen(g_corrections[i].match_prefix);
        if (id_len >= plen && strncmp(g->machine_id, g_corrections[i].match_prefix, plen) == 0) {
            g_corrections[i].apply(g);
        }
    }
}
