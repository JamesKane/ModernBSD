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

static void quirk_amd_b650e_taichi(mb_graph_t *MB_NONNULL g) {
    /*
     * ASRock B650E Taichi Lite + AMD Ryzen 7 9700X (Zen 5 Granite Ridge,
     * Family 0x1A Model 0x44, 8C/16T single CCD 32 MiB uniform L3, xAPIC,
     * no TSC-deadline, 48 GB DDR5, RTX 5070 Ti Blackwell + Granite Ridge
     * Radeon 610M 1002:13c0 + Killer E3000 10ec:3000 + ITE Super I/O).
     * Development machine: booted from separate test disk with internal
     * host NVMe/SATA drives write-protected.
     */
    for (uint16_t i = 0U; i < g->cpu_count; i++) {
        if (g->cpus[i].capacity == 0U) {
            g->cpus[i].capacity = 1024U;
        }
        g->cpus[i].cluster_id = 0U; /* Single CCD uniform L3 */
    }
    if (mb_graph_find_first(g, MB_BLK_PEER, MB_PEER_ITE_SUPERIO) == nullptr) {
        uint16_t sid = mb_graph_add_block(g, MB_BLK_PEER, MB_PEER_ITE_SUPERIO, "ite-superio",
                                          "ITE8689");
        if (sid != MB_BLOCK_NONE) {
            (void)mb_graph_add_range(g, sid,
                                     (mb_reg_range_t){
                                         .base = 0x2eULL,
                                         .size = 0x02ULL,
                                         .is_io_port = true,
                                     });
            (void)mb_graph_add_range(g, sid,
                                     (mb_reg_range_t){
                                         .base = 0x4eULL,
                                         .size = 0x02ULL,
                                         .is_io_port = true,
                                     });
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

static void quirk_dell_optiplex_3060(mb_graph_t *MB_NONNULL g) {
    /*
     * Dell OptiPlex 3060 Micro (Core i3-8100T Coffee Lake-S, 8 GiB RAM,
     * Intel UHD 630 8086:3e91, SATA in RAID mode 8086:282a / 8086:a352).
     */
    for (uint16_t i = 0U; i < g->cpu_count; i++) {
        if (g->cpus[i].capacity == 0U) {
            g->cpus[i].capacity = 1024U;
        }
    }
}

static void quirk_intel_z690_build(mb_graph_t *MB_NONNULL g) {
    /*
     * Z690 build server (Core i7-12700KF Alder Lake hybrid: 8x Golden Cove P-cores
     * [16 HT threads] cap=1024 + 4x Gracemont E-cores cap=560, VT-d, I225-V igc,
     * RX 6700 XT Navi 22; shared host booted from USB da0 only).
     */
    for (uint16_t i = 0U; i < g->cpu_count; i++) {
        if (g->cpus[i].capacity == 0U) {
            bool is_ecore = (g->cpu_count > 16U) ? (i >= 16U) : (g->cpu_count >= 12U && i >= 8U);
            g->cpus[i].capacity = is_ecore ? 560U : 1024U;
            g->cpus[i].cluster_id = is_ecore ? 1U : 0U;
        }
    }
}

static void quirk_qcom_dragon_q8b(mb_graph_t *MB_NONNULL g) {
    /*
     * Radxa Dragon Q8B (Qualcomm SC8280XP, soc_id=449): 4x Kryo Silver (cap=680)
     * + 4x Kryo Gold (cap=1024). WoA ACPI hides power/thermal behind _SB.PEP0
     * (QCOM0617), so inject SC8280XP RPMh RSC DRV2, Command DB, SMEM, TCSR, EPSS0/1,
     * and TSENS0-3 blocks declaratively (docs/lld/qualcomm-services.md).
     */
    for (uint16_t i = 0U; i < g->cpu_count; i++) {
        if (g->cpus[i].capacity == 0U) {
            bool is_gold = (i >= 4U);
            g->cpus[i].capacity = is_gold ? 1024U : 680U;
            g->cpus[i].cluster_id = is_gold ? 1U : 0U;
        }
    }
    if (mb_graph_find_first(g, MB_BLK_PEER, MB_PEER_QCOM_RPMH) == nullptr) {
        uint16_t pid = mb_graph_add_block(g, MB_BLK_PEER, MB_PEER_QCOM_RPMH, "qcom-rpmh-rsc",
                                          "qcom,rpmh-rsc");
        if (pid != MB_BLOCK_NONE) {
            /* Range 0: Apps RSC DRV2, Range 1: Command DB, Range 2: SMEM, Range 3: TCSR mutex. */
            (void)mb_graph_add_range(g, pid,
                                     (mb_reg_range_t){ .base = 0x18220000ULL, .size = 0x10000ULL });
            (void)mb_graph_add_range(g, pid,
                                     (mb_reg_range_t){ .base = 0x80860000ULL, .size = 0x20000ULL });
            (void)mb_graph_add_range(g, pid,
                                     (mb_reg_range_t){ .base = 0x80900000ULL, .size = 0x200000ULL });
            (void)mb_graph_add_range(g, pid,
                                     (mb_reg_range_t){ .base = 0x01f40000ULL, .size = 0x20000ULL });
            g->blocks[pid].irq_nums[0] = 37U; /* GIC SPI 5 (GSIV 37) */
            g->blocks[pid].irq_count = 1U;
        }
    }
    if (mb_graph_find_first(g, MB_BLK_POWER, 1U) == nullptr) {
        uint16_t eid = mb_graph_add_block(g, MB_BLK_POWER, 1U, "qcom-epss", "qcom,sc8280xp-epss");
        if (eid != MB_BLOCK_NONE) {
            (void)mb_graph_add_range(g, eid,
                                     (mb_reg_range_t){ .base = 0x18591000ULL, .size = 0x1000ULL });
            (void)mb_graph_add_range(g, eid,
                                     (mb_reg_range_t){ .base = 0x18592000ULL, .size = 0x1000ULL });
        }
    }
    if (mb_graph_find_first(g, MB_BLK_SENSOR, 1U) == nullptr) {
        uint16_t sid =
            mb_graph_add_block(g, MB_BLK_SENSOR, 1U, "qcom-tsens", "qcom,sc8280xp-tsens");
        if (sid != MB_BLOCK_NONE) {
            (void)mb_graph_add_range(g, sid,
                                     (mb_reg_range_t){ .base = 0x0c263000ULL, .size = 0x200ULL });
            (void)mb_graph_add_range(g, sid,
                                     (mb_reg_range_t){ .base = 0x0c265000ULL, .size = 0x200ULL });
            (void)mb_graph_add_range(g, sid,
                                     (mb_reg_range_t){ .base = 0x0c251000ULL, .size = 0x200ULL });
            (void)mb_graph_add_range(g, sid,
                                     (mb_reg_range_t){ .base = 0x0c252000ULL, .size = 0x200ULL });
        }
    }
}

static void quirk_starfive_visionfive2(mb_graph_t *MB_NONNULL g) {
    /*
     * StarFive VisionFive 2 (JH7110): 4x SiFive U74 application harts (1..4; S7
     * hart 0 skipped), RV64IMAFDC + Zba + Zbb, NO IOMMU, NO Zicbom, NO Svpbmt,
     * 4 MHz timebase. Ordinary DMA masters (Ethernet, SD/eMMC, PCIe) are coherent;
     * GPU/display use SiFive L2 Composable Cache (0x02010000) or +0x4_0000_0000 alias.
     */
    constexpr uint64_t u74_isa = MB_ISA_RV_I | MB_ISA_RV_M | MB_ISA_RV_A | MB_ISA_RV_F |
                                 MB_ISA_RV_D | MB_ISA_RV_C | MB_ISA_RV_B;
    g->bus_dma_noncoherent = false;
    g->cbo_block_size = 64U;
    for (uint16_t i = 0U; i < g->cpu_count; i++) {
        if (g->cpus[i].capacity == 0U) {
            g->cpus[i].capacity = 1024U;
        }
        /* Strictly clear Zicbom & Svpbmt on U74 (neither exists on JH7110). */
        g->cpus[i].isa_features =
            (g->cpus[i].isa_features == 0ULL)
                ? u74_isa
                : (g->cpus[i].isa_features & ~(MB_ISA_RV_ZICBOM | MB_ISA_RV_SVPBMT));
        g->cpus[i].cbo_block_size = 64U;
    }
    if (mb_graph_find_first(g, MB_BLK_CACHE, 1U) == nullptr) {
        uint16_t cid = mb_graph_add_block(g, MB_BLK_CACHE, 1U, "sifive-ccache",
                                          "sifive,fu740-c000-ccache");
        if (cid != MB_BLOCK_NONE) {
            (void)mb_graph_add_range(g, cid,
                                     (mb_reg_range_t){ .base = 0x02010000ULL, .size = 0x4000ULL });
        }
    }
    if (mb_graph_find_first(g, MB_BLK_PEER, MB_PEER_JH7110_PMU) == nullptr) {
        uint16_t pid = mb_graph_add_block(g, MB_BLK_PEER, MB_PEER_JH7110_PMU, "jh7110-pmu",
                                          "starfive,jh7110-pmu");
        if (pid != MB_BLOCK_NONE) {
            (void)mb_graph_add_range(g, pid,
                                     (mb_reg_range_t){ .base = 0x17030000ULL, .size = 0x1000ULL });
            g->blocks[pid].irq_nums[0] = 111U;
            g->blocks[pid].irq_count = 1U;
        }
    }
    if (mb_graph_find_first(g, MB_BLK_SENSOR, 2U) == nullptr) {
        uint16_t sid =
            mb_graph_add_block(g, MB_BLK_SENSOR, 2U, "jh7110-temp", "starfive,jh7110-temp");
        if (sid != MB_BLOCK_NONE) {
            (void)mb_graph_add_range(g, sid,
                                     (mb_reg_range_t){ .base = 0x120e0000ULL, .size = 0x1000ULL });
        }
    }
}

static void quirk_apple_macpro61(mb_graph_t *MB_NONNULL g) {
    /*
     * Mac Pro (Late 2013, MacPro6,1): Intel Xeon E5 v2 (Ivy Bridge-EP) + 2x AMD
     * FirePro D700 sharing ONE heatsink and ONE Apple SMC (APP0001, I/O 0x300-0x31f)
     * fan. Inject Apple SMC peer block so thermal core unifies CPU + GPU0 + GPU1 + fan.
     */
    for (uint16_t i = 0U; i < g->cpu_count; i++) {
        if (g->cpus[i].capacity == 0U) {
            g->cpus[i].capacity = 1024U;
        }
    }
    if (mb_graph_find_first(g, MB_BLK_PEER, MB_PEER_APPLE_SMC) == nullptr) {
        uint16_t sid =
            mb_graph_add_block(g, MB_BLK_PEER, MB_PEER_APPLE_SMC, "apple-smc", "APP0001");
        if (sid != MB_BLOCK_NONE) {
            (void)mb_graph_add_range(g, sid,
                                     (mb_reg_range_t){
                                         .base = 0x300ULL,
                                         .size = 0x20ULL,
                                         .is_io_port = true,
                                     });
        }
    }
}

static const mb_board_correction_t g_corrections[] = {
    { "riscv-virtio", quirk_qemu_riscv_virt },
    { "xunlong,orangepi-rv2", quirk_spacemit_k1_rv2 },
    { "spacemit,k1", quirk_spacemit_k1_rv2 },
    { "bananapi,bpi-sm10", quirk_spacemit_k3_sm10 },
    { "spacemit,k3", quirk_spacemit_k3_sm10 },
    { "starfive,visionfive-2", quirk_starfive_visionfive2 },
    { "starfive,jh7110", quirk_starfive_visionfive2 },
    { "radxa,dragon-q8b", quirk_qcom_dragon_q8b },
    { "qcom,sc8280xp", quirk_qcom_dragon_q8b },
    { "QCOM", quirk_qcom_dragon_q8b },
    { "cix,sky1", quirk_cix_sky1_orangepi6plus },
    { "CIX", quirk_cix_sky1_orangepi6plus },
    { "ALASKA", quirk_amd_x870e },
    { "ASRock", quirk_amd_b650e_taichi },
    { "ASROCK", quirk_amd_b650e_taichi },
    { "B650E", quirk_amd_b650e_taichi },
    { "RYZEN9700X", quirk_amd_b650e_taichi },
    { "DELL", quirk_dell_optiplex_3060 },
    { "Dell", quirk_dell_optiplex_3060 },
    { "Z690", quirk_intel_z690_build },
    { "ALDERLAKE", quirk_intel_z690_build },
    { "APPLE", quirk_apple_macpro61 },
    { "MacPro6,1", quirk_apple_macpro61 },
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
