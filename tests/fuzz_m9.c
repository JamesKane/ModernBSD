/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026, James R Kane */
/*
 * M9 libFuzzer target (ASan + UBSan): fuzzes FDT SpacemiT/AIA/DMA/ISA parsing,
 * RISC-V ISA string/extension parsers, non-IOMMU DMA policy/cache/quarantine
 * state machine, and SpacemiT K1 EMAC / K3 DWMAC / APLIC encoders.
 */

#include <lib/dma_safety.h>
#include <lib/sched.h>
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
        /* 1. FDT parser + board corrections + resolver */
        (void)mb_graph_from_fdt((mb_span_t){ .ptr = p, .len = n }, 0ULL, &g_fuzz_graph);
    } else if (mode == 1U) {
        /* 2. RISC-V ISA string & FDT extension-list parsers */
        (void)mb_riscv_parse_isa_str((const char *)p, n);
        (void)mb_riscv_parse_ext_list(p, n);
    } else if (mode == 2U) {
        /* 3. Non-IOMMU DMA policy, reachability, alignment, cache ops, quarantine ledger */
        uint64_t bus_off = (n >= 8U) ? ((uint64_t)p[0] << 24) : 0ULL;
        uint64_t max_addr = (n >= 8U) ? (((uint64_t)p[1] << 32) | 0xffffffffULL) : 0xffffffffULL;
        uint32_t line = (n >= 4U) ? ((uint32_t)p[2] << 4) : 64U;
        mb_dma_policy_t pol = mb_dma_resolve_policy((p[0] & 1U) != 0U, (p[0] & 2U) != 0U,
                                                    (p[0] & 4U) != 0U, bus_off, max_addr, line);
        (void)mb_dma_plan_sync(&pol, p[0] % 3U, (p[0] & 8U) != 0U);
        size_t al = mb_dma_align_bounce_size((size_t)p[0] * 37U + 1U, pol.cache_line_bytes);
        (void)mb_dma_range_reachable((uint64_t)p[1] << 20, pol.bus_offset, al > 0U ? al : 1U,
                                     pol.max_addr);
        (void)mb_dma_max_phys_addr(pol.bus_offset, pol.max_addr);

        mb_dma_quarantine_state_t qs = {};
        mb_dma_quarantine_init(&qs, (uint64_t)(p[0] & 15U) + 1ULL);
        for (size_t i = 0U; i < n && i < 16U; i++) {
            uint64_t req = (uint64_t)(p[i] & 7U) + 1ULL;
            if (mb_dma_quarantine_can_alloc(&qs, &pol, req)) {
                mb_dma_quarantine_record_bounce(&qs, (size_t)req * 4096U);
                mb_dma_quarantine_record_cache_op(&qs);
                if ((p[i] & 0x80U) != 0U) {
                    mb_dma_quarantine_record(&qs, req);
                }
            }
        }
    } else {
        /* 4. SpacemiT APMU / EMAC / DWMAC / APLIC pure hardware encoders */
        uint32_t cur = (n >= 4U) ? ((uint32_t)p[0] | ((uint32_t)p[1] << 8) |
                                    ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24))
                                 : 0U;
        (void)mb_spacemit_apmu_clk_word(cur, p[0] & 7U, p[0] & 31U, (p[1] & 7U) + 1U, p[1] & 7U,
                                        p[2] & 31U, (p[2] & 7U) + 1U, p[0] & 31U, (p[0] & 1U) != 0U,
                                        p[1] & 31U, (p[1] & 1U) != 0U);
        mb_spacemit_emac_desc_t ed = {};
        if (mb_is_ok(mb_spacemit_emac_desc_encode((uint64_t)cur, (uint16_t)(cur & 0x1fffU),
                                                  (p[0] & 1U) != 0U, (p[0] & 2U) != 0U,
                                                  (p[0] & 4U) != 0U, &ed))) {
            (void)mb_spacemit_emac_desc_hw_owned(&ed);
            (void)mb_spacemit_emac_desc_rx_len(&ed);
        }
        mb_dwmac_desc_t dd = {};
        if (mb_is_ok(mb_dwmac_desc_encode(((uint64_t)p[0] << 32) | cur, (uint16_t)(cur & 0x7fffU),
                                          (p[0] & 1U) != 0U, (p[0] & 2U) != 0U, &dd))) {
            (void)mb_dwmac_desc_hw_owned(&dd);
            (void)mb_dwmac_desc_rx_len(&dd);
        }
        (void)mb_aplic_sourcecfg_word((enum mb_aplic_sm)(p[0] & 7U), (p[0] & 8U) != 0U,
                                      (uint16_t)p[1]);
    }
    return 0;
}
