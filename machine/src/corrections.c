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

static void quirk_cix_sky1_orangepi6plus(mb_graph_t *MB_NONNULL g) {
    /*
     * Orange Pi 6 Plus (CIX Sky1): 12-core tri-cluster (4x A720 big, 4x A720 mid,
     * 4x A520 little) + SCMI power/clock mailbox peer. Ensure CPU capacities and
     * SCMI peer node are present even if early UEFI tables omit OPP capacity tags.
     */
    for (uint16_t i = 0U; i < g->cpu_count; i++) {
        if (g->cpus[i].capacity == 0U) {
            if (i < 4U) {
                g->cpus[i].capacity = 512U; /* A520 efficiency cluster */
                g->cpus[i].cluster_id = 0U;
            } else if (i < 8U) {
                g->cpus[i].capacity = 820U; /* A720 mid cluster */
                g->cpus[i].cluster_id = 1U;
            } else {
                g->cpus[i].capacity = 1024U; /* A720 big cluster */
                g->cpus[i].cluster_id = 2U;
            }
        }
    }
    if (mb_graph_find_first(g, MB_BLK_PEER, MB_PEER_SCMI) == nullptr) {
        (void)mb_graph_add_block(g, MB_BLK_PEER, MB_PEER_SCMI, "sky1-scmi", "arm,scmi");
    }
    if (mb_graph_find_first(g, MB_BLK_RESET, 0U) == nullptr) {
        uint16_t rid = mb_graph_add_block(g, MB_BLK_RESET, 0U, "sky1-s5-reset", "CIXHA020");
        if (rid != MB_BLOCK_NONE) {
            (void)mb_graph_add_range(g, rid, (mb_reg_range_t){ .base = 0x16000000ULL, .size = 0x1000ULL });
        }
    }
    if (mb_graph_find_first(g, MB_BLK_GPU, 0U) == nullptr) {
        uint16_t gid = mb_graph_add_block(g, MB_BLK_GPU, 0U, "sky1-mali-g720", "CIXH5000");
        if (gid != MB_BLOCK_NONE) {
            /* Range 0 = RCSU (64 KiB shared), Range 1 = GPU (4.5 MiB), GSIVs 0x10D..0x10F. */
            (void)mb_graph_add_range(g, gid, (mb_reg_range_t){ .base = 0x15000000ULL, .size = 0x10000ULL });
            (void)mb_graph_add_range(g, gid, (mb_reg_range_t){ .base = 0x15010000ULL, .size = 0x480000ULL });
            g->blocks[gid].irq_nums[0] = 0x10dU;
            g->blocks[gid].irq_nums[1] = 0x10eU;
            g->blocks[gid].irq_nums[2] = 0x10fU;
            g->blocks[gid].irq_count = 3U;
        }
    }
}

static void quirk_amd_x870e(mb_graph_t *MB_NONNULL g) {
    /*
     * X870E desktop (AMD Ryzen 9000 / Zen 5): symmetric full-capacity performance
     * cores; ensure explicit 1024 capacity tags for scheduler uniformity.
     */
    for (uint16_t i = 0U; i < g->cpu_count; i++) {
        if (g->cpus[i].capacity == 0U) {
            g->cpus[i].capacity = 1024U;
        }
    }
}

static const mb_board_correction_t g_corrections[] = {
    { "riscv-virtio", quirk_qemu_riscv_virt },
    { "cix,sky1", quirk_cix_sky1_orangepi6plus },
    { "CIX", quirk_cix_sky1_orangepi6plus },
    { "ALASKA", quirk_amd_x870e },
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
