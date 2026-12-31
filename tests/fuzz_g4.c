/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026, James R Kane */
/*
 * Track G4 libFuzzer + ASan/UBSan Fuzz Harness (50,000+ runs):
 * Fuzzes untrusted mali_csffw.bin binary parsing, CSF shared-section interface
 * discovery, 4-level LPAE MMU page-table mapping/unmapping/walking, and the
 * 10 ms turn scheduler (mb_panthor_plan).
 */

#include <lib/panthor.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

typedef struct {
    const uint8_t *data;
    size_t len;
} fuzz_sh_t;

static uint32_t fuzz_sh_rd32(void *ctx, size_t off) {
    const fuzz_sh_t *f = (const fuzz_sh_t *)ctx;
    if (f == nullptr || off + 4U > f->len) {
        return 0U;
    }
    return (uint32_t)f->data[off] | ((uint32_t)f->data[off + 1U] << 8) |
           ((uint32_t)f->data[off + 2U] << 16) | ((uint32_t)f->data[off + 3U] << 24);
}

static void fuzz_sh_wr32(void *ctx, size_t off, uint32_t v) {
    (void)ctx;
    (void)off;
    (void)v;
}

typedef struct {
    uint64_t tables[16][512];
    size_t used;
} fuzz_pt_t;

static bool fuzz_pt_alloc(void *ctx, uint64_t *out_pa) {
    fuzz_pt_t *p = (fuzz_pt_t *)ctx;
    if (p->used >= 16U) {
        return false;
    }
    memset(p->tables[p->used], 0, sizeof(p->tables[0]));
    *out_pa = (uint64_t)(p->used + 1U) * 0x1000ULL;
    p->used++;
    return true;
}

static uint64_t fuzz_pt_rd(void *ctx, uint64_t pa, size_t idx) {
    const fuzz_pt_t *p = (const fuzz_pt_t *)ctx;
    size_t slot = (size_t)(pa / 0x1000ULL);
    if (slot == 0U || slot > p->used || idx >= 512U) {
        return 0ULL;
    }
    return p->tables[slot - 1U][idx];
}

static void fuzz_pt_wr(void *ctx, uint64_t pa, size_t idx, uint64_t desc) {
    fuzz_pt_t *p = (fuzz_pt_t *)ctx;
    size_t slot = (size_t)(pa / 0x1000ULL);
    if (slot == 0U || slot > p->used || idx >= 512U) {
        return;
    }
    p->tables[slot - 1U][idx] = desc;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size == 0U) {
        return 0;
    }

    /* 1. Fuzz mali_csffw.bin binary image parser */
    mb_panthor_fw_image_t img = {};
    (void)mb_panthor_fw_parse(data, size, &img);

    /* 2. Fuzz CSF shared-section discovery */
    fuzz_sh_t fsh = { .data = data, .len = size };
    mb_panthor_shared_t sh = {
        .ctx = &fsh,
        .len = size,
        .read32 = fuzz_sh_rd32,
        .write32 = fuzz_sh_wr32,
    };
    mb_panthor_csf_iface_t iface = {};
    if (mb_is_ok(mb_panthor_csf_discover(&sh, &iface))) {
        mb_panthor_csf_blocks_t b = {};
        (void)mb_panthor_csf_csg(&sh, &iface, 0U, &b);
        (void)mb_panthor_csf_cs(&sh, &iface, 0U, 0U, &b);
    }

    /* 3. Fuzz 4-level LPAE MMU map/walk/unmap */
    if (size >= 16U) {
        static fuzz_pt_t pt;
        pt.used = 0U;
        uint64_t root = 0ULL;
        if (fuzz_pt_alloc(&pt, &root)) {
            mb_panthor_tables_t tbl = {
                .ctx = &pt,
                .alloc_table = fuzz_pt_alloc,
                .read_desc = fuzz_pt_rd,
                .write_desc = fuzz_pt_wr,
            };
            uint8_t va_bits = (uint8_t)(21U + (data[0] % 28U));
            uint64_t va = ((uint64_t)data[1] << 12) | ((uint64_t)data[2] << 21);
            uint64_t pa = ((uint64_t)data[3] << 12) | 0x100000ULL;
            uint64_t len = (uint64_t)((data[4] & 7U) + 1U) * 0x1000ULL;
            mb_panthor_map_t m = {
                .read_only = (data[5] & 1U) != 0U,
                .no_exec = (data[5] & 2U) != 0U,
                .cacheable = (data[5] & 4U) != 0U,
            };
            (void)mb_panthor_mmu_map(&tbl, root, va_bits, va, pa, len, m);
            (void)mb_panthor_mmu_walk(&tbl, root, va_bits, va);
            (void)mb_panthor_mmu_unmap(&tbl, root, va_bits, va, len);
            (void)mb_panthor_mmu_lockaddr(va, va + len);
        }
    }

    /* 4. Fuzz 10 ms turn scheduler */
    size_t n = size / 8U;
    if (n > 24U) {
        n = 24U;
    }
    mb_panthor_plan_entry_t ents[24] = {};
    for (size_t i = 0U; i < n; i++) {
        const uint8_t *e = data + i * 8U;
        ents[i] = (mb_panthor_plan_entry_t){
            .user = (uint8_t)(e[0] & 3U),
            .has_csg = (e[1] & 1U) != 0U,
            .csg = (uint8_t)(e[2] & 15U),
            .space_file = e[3] & 3U,
            .space_vm = e[4] & 7U,
            .busy = (e[5] & 1U) != 0U,
            .ran = (uint64_t)e[6] * 1000000ULL,
        };
    }
    mb_panthor_plan_out_t pl = {};
    mb_panthor_plan(ents, n, (mb_panthor_plan_room_t){ .slots = 8U, .spaces = 7U },
                    (uint64_t)data[0] * 10000000ULL, (data[0] & 1U) != 0U, (data[0] & 2U) != 0U,
                    &pl);
    return 0;
}
