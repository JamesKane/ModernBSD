/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026, James R Kane */
/*
 * Declarative board corrections keyed by machine identity (FDT root compatible
 * or ACPI OEM ID). Board quirks live exclusively here (docs/lld/machine-graph.md).
 */

#include <lib/dma_safety.h>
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

static void quirk_spacemit_k1_rv2(mb_graph_t *MB_NONNULL g) {
    /*
     * Orange Pi RV2 (SpacemiT K1): 8x SpacemiT X60 RV64GCVB + Zicbom + Sstc + Svpbmt
     * harts in two 4-hart clusters (cluster 0 harts 0..3 carry SpacemiT IME AI-matrix
     * coprocessor; cluster 1 harts 4..7 are general compute). SoC fabric is
     * dma-noncoherent with NO hardware IOMMU and 32-bit DMA limits on EMAC/SDHCI.
     */
    constexpr uint64_t k1_base_isa = MB_ISA_RV_I | MB_ISA_RV_M | MB_ISA_RV_A | MB_ISA_RV_F |
                                     MB_ISA_RV_D | MB_ISA_RV_C | MB_ISA_RV_B | MB_ISA_RV_V |
                                     MB_ISA_RV_ZICBOM | MB_ISA_RV_SSTC | MB_ISA_RV_SVPBMT |
                                     MB_ISA_RV_SVINVAL | MB_ISA_RV_SVNAPOT | MB_ISA_RV_ZICOND;
    g->bus_dma_noncoherent = true;
    if (g->cbo_block_size == 0U) {
        g->cbo_block_size = 64U;
    }
    for (uint16_t i = 0U; i < g->cpu_count; i++) {
        if (g->cpus[i].capacity == 0U) {
            g->cpus[i].capacity = (i < 4U) ? 1024U : 896U;
        }
        g->cpus[i].cluster_id = (i < 4U) ? 0U : 1U;
        if (g->cpus[i].isa_features == 0ULL) {
            g->cpus[i].isa_features = k1_base_isa | ((i < 4U) ? MB_ISA_RV_AI_MATRIX : 0ULL);
        } else if (i < 4U) {
            g->cpus[i].isa_features |= MB_ISA_RV_AI_MATRIX;
        }
        if (g->cpus[i].cbo_block_size == 0U) {
            g->cpus[i].cbo_block_size = 64U;
        }
    }
    for (uint16_t i = 0U; i < g->block_count; i++) {
        mb_block_t *b = &g->blocks[i];
        b->dma_noncoherent = true;
        if (b->kind == MB_BLK_NIC || b->kind == MB_BLK_SDHCI || b->kind == MB_BLK_USB) {
            if (b->dma_max_addr == 0ULL || b->dma_max_addr > 0xffffffffULL) {
                b->dma_max_addr = 0xffffffffULL;
            }
            b->has_reset_iso = true;
        }
    }
    if (mb_graph_find_first(g, MB_BLK_CLOCK, 1U) == nullptr) {
        uint16_t cid = mb_graph_add_block(g, MB_BLK_CLOCK, 1U, "k1-apmu", "spacemit,k1-syscon-apmu");
        if (cid != MB_BLOCK_NONE) {
            (void)mb_graph_add_range(g, cid,
                                     (mb_reg_range_t){ .base = 0xd4282800ULL, .size = 0x1000ULL });
        }
    }
}

static void quirk_spacemit_k3_sm10(mb_graph_t *MB_NONNULL g) {
    /*
     * Banana Pi BPI-SM10 (SpacemiT K3): 8x SpacemiT X100 asymmetric harts (cluster 0
     * harts 0..3 perf + AI-matrix + RVV + H + Zicbom + Sstc; cluster 1 harts 4..7
     * general compute without AI-matrix), AIA (APLIC + IMSIC), dma-noncoherent bus,
     * Synopsys DWMAC 5.40a Ethernet, and optional RISC-V IOMMU.
     */
    constexpr uint64_t k3_base_isa = MB_ISA_RV_I | MB_ISA_RV_M | MB_ISA_RV_A | MB_ISA_RV_F |
                                     MB_ISA_RV_D | MB_ISA_RV_C | MB_ISA_RV_B | MB_ISA_RV_V |
                                     MB_ISA_RV_H | MB_ISA_RV_ZICBOM | MB_ISA_RV_SSTC |
                                     MB_ISA_RV_SVPBMT | MB_ISA_RV_SVINVAL | MB_ISA_RV_ZICOND;
    g->bus_dma_noncoherent = true;
    if (g->cbo_block_size == 0U) {
        g->cbo_block_size = 64U;
    }
    for (uint16_t i = 0U; i < g->cpu_count; i++) {
        if (g->cpus[i].capacity == 0U) {
            g->cpus[i].capacity = (i < 4U) ? 1024U : 768U;
        }
        g->cpus[i].cluster_id = (i < 4U) ? 0U : 1U;
        if (g->cpus[i].isa_features == 0ULL) {
            g->cpus[i].isa_features = k3_base_isa | ((i < 4U) ? MB_ISA_RV_AI_MATRIX : 0ULL);
        } else if (i < 4U) {
            g->cpus[i].isa_features |= MB_ISA_RV_AI_MATRIX;
        }
        if (g->cpus[i].cbo_block_size == 0U) {
            g->cpus[i].cbo_block_size = 64U;
        }
    }
    for (uint16_t i = 0U; i < g->block_count; i++) {
        mb_block_t *b = &g->blocks[i];
        b->dma_noncoherent = true;
        if (b->kind == MB_BLK_NIC || b->kind == MB_BLK_SDHCI || b->kind == MB_BLK_USB) {
            if (b->dma_max_addr == 0ULL) {
                b->dma_max_addr = 0xffffffffffULL; /* 40-bit DMA address reach on K3 */
            }
            b->has_reset_iso = true;
        }
    }
    if (mb_graph_find_first(g, MB_BLK_CLOCK, 2U) == nullptr) {
        uint16_t cid = mb_graph_add_block(g, MB_BLK_CLOCK, 2U, "k3-apmu", "spacemit,k3-syscon-apmu");
        if (cid != MB_BLOCK_NONE) {
            (void)mb_graph_add_range(g, cid,
                                     (mb_reg_range_t){ .base = 0xd4282800ULL, .size = 0x1000ULL });
        }
    }
}

static const mb_board_correction_t g_corrections[] = {
    { "riscv-virtio", quirk_qemu_riscv_virt },
    { "xunlong,orangepi-rv2", quirk_spacemit_k1_rv2 },
    { "spacemit,k1", quirk_spacemit_k1_rv2 },
    { "bananapi,bpi-sm10", quirk_spacemit_k3_sm10 },
    { "spacemit,k3", quirk_spacemit_k3_sm10 },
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
