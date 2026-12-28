/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026, James R Kane */
/*
 * Host unit tests for all three ISA page-table layouts (amd64, arm64, riscv64).
 */

#include <arch/mmu.h>
#include <stdio.h>
#include <stdlib.h>

static void check(bool cond, const char *msg) {
    if (!cond) {
        fprintf(stderr, "FAIL: %s\n", msg);
        exit(1);
    }
}

static void test_layout(const char *name, mb_mmu_layout_t lay, bool expect_1g, bool check_wc) {
    (void)name;
    /* Empty PTE decodes to NONE */
    mb_pte_decoded_t d0 = lay.decode(0ULL, 0U);
    check(d0.kind == MB_PTE_NONE, "zero PTE must decode to NONE");

    /* Table pointer round-trip at non-leaf levels */
    mb_paddr_t tbl_pa = { 0x0000000123456000ULL };
    uint64_t tbl_pte = lay.make_table(tbl_pa);
    for (uint8_t lvl = 1U; lvl <= lay.top_level; lvl++) {
        mb_pte_decoded_t dt = lay.decode(tbl_pte, lvl);
        check(dt.kind == MB_PTE_TABLE, "table PTE must decode to TABLE");
        check(dt.pa.raw == tbl_pa.raw, "table PTE physical address mismatch");
    }

    /* 4 KiB leaf round-trip across protections, memtypes, user/global */
    const enum mb_prot prots[] = { MB_PROT_RO, MB_PROT_RW, MB_PROT_RX };
    const enum mb_memtype types[] = { MB_MEM_NORMAL, MB_MEM_WC, MB_MEM_DEVICE };
    mb_paddr_t leaf_pa = { 0x0000000080201000ULL };

    for (size_t pi = 0; pi < 3U; pi++) {
        for (size_t ti = 0; ti < 3U; ti++) {
            for (int u = 0; u < 2; u++) {
                uint64_t pte = 0ULL;
                bool ok = lay.make_leaf(leaf_pa, 0U, prots[pi], types[ti], u != 0, u == 0, &pte);
                if (!check_wc && types[ti] == MB_MEM_WC) {
                    check(!ok, "plain riscv64 must reject WC memtype");
                    continue;
                }
                check(ok, "4 KiB leaf creation must succeed");
                mb_pte_decoded_t d = lay.decode(pte, 0U);
                check(d.kind == MB_PTE_LEAF, "4 KiB leaf must decode to LEAF");
                check(d.pa.raw == leaf_pa.raw, "4 KiB leaf PA mismatch");
                check(d.prot == prots[pi], "4 KiB leaf prot mismatch");
                check(d.user == (u != 0), "4 KiB leaf user flag mismatch");
                if (check_wc || types[ti] != MB_MEM_DEVICE) {
                    check(d.memtype == types[ti], "4 KiB leaf memtype mismatch");
                }
            }
        }
    }

    /* 2 MiB leaf */
    mb_paddr_t pa_2m = { 0x00000000c0000000ULL };
    uint64_t pte_2m = 0ULL;
    check(lay.make_leaf(pa_2m, 1U, MB_PROT_RW, MB_MEM_NORMAL, false, true, &pte_2m),
          "2 MiB leaf must succeed");
    mb_pte_decoded_t d2m = lay.decode(pte_2m, 1U);
    check(d2m.kind == MB_PTE_LEAF && d2m.pa.raw == pa_2m.raw && d2m.prot == MB_PROT_RW,
          "2 MiB leaf decode mismatch");

    /* Unaligned 2 MiB leaf must be rejected */
    mb_paddr_t bad_2m = { 0x00000000c0001000ULL };
    check(!lay.make_leaf(bad_2m, 1U, MB_PROT_RW, MB_MEM_NORMAL, false, true, &pte_2m),
          "unaligned 2 MiB leaf must fail");

    /* 1 GiB leaf */
    mb_paddr_t pa_1g = { 0x0000000100000000ULL };
    uint64_t pte_1g = 0ULL;
    bool ok_1g = lay.make_leaf(pa_1g, 2U, MB_PROT_RO, MB_MEM_NORMAL, false, true, &pte_1g);
    check(ok_1g == expect_1g, "1 GiB leaf support mismatch");
    if (ok_1g) {
        mb_pte_decoded_t d1g = lay.decode(pte_1g, 2U);
        check(d1g.kind == MB_PTE_LEAF && d1g.pa.raw == pa_1g.raw && d1g.prot == MB_PROT_RO,
              "1 GiB leaf decode mismatch");
    }

    /* Top-level leaf on 4-level ISAs must be rejected */
    if (lay.top_level == 3U) {
        uint64_t pte_top = 0ULL;
        check(!lay.make_leaf(pa_1g, 3U, MB_PROT_RW, MB_MEM_NORMAL, false, true, &pte_top),
              "level 3 leaf must fail");
    }
}

int main(void) {
    test_layout("amd64-1g", arch_mmu_layout_amd64(true), true, true);
    test_layout("amd64-no1g", arch_mmu_layout_amd64(false), false, true);
    test_layout("arm64", arch_mmu_layout_arm64(), true, true);
    test_layout("riscv64-plain", arch_mmu_layout_riscv64(false), true, false);
    test_layout("riscv64-svpbmt", arch_mmu_layout_riscv64(true), true, true);
    printf("test_mmu: all 5 ISA page-table layout variants passed\n");
    return 0;
}
