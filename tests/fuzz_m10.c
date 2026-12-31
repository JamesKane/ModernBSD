/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026, James R Kane */
/*
 * M10 libFuzzer target (ASan + UBSan): fuzzes Qualcomm SC8280XP Command DB,
 * SMEM v12 ($TOC/$PRT/socinfo), GLINK ring codec, EPSS LUT & TSENS v2,
 * Apple SMC & Mac Pro 6,1 thermal core, VisionFive 2 JH7110 PMU/DVFS/CCache,
 * AHCI IDENTIFY parser, and M10 FDT board graphs.
 */

#include <lib/m10_boards.h>
#include <lib/qcom.h>
#include <machine/graph.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

void mb_platform_log_write(const char *MB_NONNULL buf, size_t len) {
    (void)buf;
    (void)len;
}

static mb_graph_t g_fuzz_graph;

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 4U) {
        return 0;
    }

    uint8_t mode = data[0] & 3U;
    const uint8_t *p = data + 1U;
    size_t n = size - 1U;

    if (mode == 0U) {
        /* 1. Qualcomm Command DB + SMEM v12 + socinfo */
        mb_span_t sp = { .ptr = p, .len = n };
        (void)mb_qcom_cmd_db_validate(sp);
        mb_qcom_cmd_db_entry_t ent = {};
        if (mb_is_ok(mb_qcom_cmd_db_lookup(sp, "cx.lvl", &ent))) {
            uint32_t h = 0U;
            (void)mb_qcom_arc_vlvl_to_hlvl(&ent, (uint16_t)p[0] * 4U, &h);
        }
        mb_qcom_smem_info_t si = {};
        (void)mb_qcom_smem_validate(sp, &si);
        mb_span_t item = {};
        if (mb_is_ok(mb_qcom_smem_find_item(sp, MB_QCOM_SMEM_HOST_GLOBAL, MB_QCOM_SMEM_ITEM_SOCINFO,
                                            &item))) {
            mb_qcom_socinfo_t soc = {};
            (void)mb_qcom_smem_parse_socinfo(item, &soc);
        }
    } else if (mode == 1U) {
        /* 2. GLINK ring codec + EPSS LUT + TSENS v2 + RPMh active TCS */
        uint8_t ring[128] = {};
        uint32_t head = (uint32_t)(p[0] & 0x78U);
        uint32_t tail = head;
        uint32_t plen = (n > 48U) ? 48U : (uint32_t)n;
        if (mb_is_ok(mb_qcom_glink_ring_push(ring, sizeof(ring), &head, tail, p, plen))) {
            uint8_t out[48] = {};
            (void)mb_qcom_glink_ring_pop(ring, sizeof(ring), head, &tail, out, plen);
        }
        uint32_t fw[40] = {}, vw[40] = {};
        for (size_t i = 0U; i < 40U && (i * 2U + 1U) < n; i++) {
            fw[i] = ((uint32_t)(p[i * 2U] & 1U) << 30) | p[i * 2U + 1U];
            vw[i] = 500U + p[i * 2U];
        }
        mb_qcom_epss_lut_t lut = {};
        mb_qcom_epss_parse_lut(fw, vw, 40U, &lut);
        uint32_t ts = (n >= 4U) ? ((uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) |
                                   ((uint32_t)p[3] << 24))
                                : 0U;
        int32_t mc = 0;
        (void)mb_qcom_tsens_decode(ts, &mc);
    } else if (mode == 2U) {
        /* 3. Apple SMC + Mac Pro 6,1 thermal core + JH7110 PMU/DVFS/CCache */
        int32_t mc = 0;
        (void)mb_asmc_decode_sp78(p, &mc);
        uint16_t rpm = mb_asmc_decode_fpe2(p);
        uint8_t fpe[2] = {};
        mb_asmc_encode_fpe2(rpm, fpe);
        mb_macpro61_core_t mp = {};
        mb_macpro61_core_init(&mp);
        mp.cpu_temp_mc = 30000 + (int32_t)p[0] * 300;
        mp.gpu0_temp_mc = 30000 + (int32_t)p[1] * 300;
        mp.gpu1_temp_mc = 30000 + (int32_t)p[2] * 300;
        mp.cpu_demand_pct = p[0] % 101U;
        mp.gpu0_demand_pct = p[1] % 101U;
        mp.gpu1_demand_pct = p[2] % 101U;
        mp.sensor_fault = (p[0] & 0x80U) != 0U;
        mb_macpro61_core_step(&mp);
        if ((mp.cpu_budget_mw + mp.gpu0_budget_mw + mp.gpu1_budget_mw) > mp.group_budget_mw) {
            __builtin_trap();
        }

        uint64_t alias = 0ULL;
        (void)mb_jh7110_uncached_alias(((uint64_t)p[0] << 28), &alias);
        mb_jh7110_pmu_seq_t seq = {};
        (void)mb_jh7110_pmu_plan(p[0] & 15U, (p[1] & 1U) != 0U, p[2], &seq);
        mb_jh7110_dvfs_plan_t dp = {};
        (void)mb_jh7110_dvfs_select(500000U, (uint32_t)p[0] * 10000U, (p[1] & 1U) != 0U,
                                    700U + (uint32_t)p[2] * 2U, 1500000U, &dp);
        (void)mb_jh7110_temp_adc_to_mc((uint32_t)p[0] | ((uint32_t)p[1] << 8));
    } else {
        /* 4. AHCI IDENTIFY parser + FDT graph parser */
        uint16_t words[256] = {};
        size_t copy = (n < sizeof(words)) ? n : sizeof(words);
        memcpy(words, p, copy);
        uint64_t nsec = 0ULL;
        uint32_t ssz = 0U;
        char model[41] = {};
        mb_ahci_identify_parse(words, &nsec, &ssz, model);
        (void)mb_graph_from_fdt((mb_span_t){ .ptr = p, .len = n }, 1ULL, &g_fuzz_graph);
    }
    return 0;
}
