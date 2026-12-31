/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026, James R Kane */
/*
 * Track G5 libFuzzer + ASan/UBSan target: exercises untrusted Radeon IP
 * discovery table parsing, ACPI VFCT & AtomBIOS VBIOS parsing, RDNA2 4-level
 * & SI 2-level GPUVM page tables, Near/Far VRAM coalescing allocator, and
 * Southern Islands PowerPlay DPM planning.
 */

#include <lib/radeon.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

typedef struct {
    uint64_t tables[16][1024];
    size_t count;
} fz_pt_t;

static bool fz_alloc(void *ctx, size_t bytes, uint64_t *out_addr) {
    fz_pt_t *p = (fz_pt_t *)ctx;
    if (p->count >= 16U || bytes > sizeof(p->tables[0])) {
        return false;
    }
    size_t idx = p->count++;
    memset(p->tables[idx], 0, sizeof(p->tables[idx]));
    *out_addr = ((uint64_t)(idx + 1U)) << 20;
    return true;
}

static uint64_t fz_read(void *ctx, uint64_t addr, size_t idx) {
    const fz_pt_t *p = (const fz_pt_t *)ctx;
    size_t t = (size_t)(addr >> 20);
    if (t == 0U || t > p->count || idx >= 1024U) {
        return 0ULL;
    }
    return p->tables[t - 1U][idx];
}

static void fz_write(void *ctx, uint64_t addr, size_t idx, uint64_t d) {
    fz_pt_t *p = (fz_pt_t *)ctx;
    size_t t = (size_t)(addr >> 20);
    if (t == 0U || t > p->count || idx >= 1024U) {
        return;
    }
    p->tables[t - 1U][idx] = d;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size);
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 4U) {
        return 0;
    }

    /* 1. Untrusted IP Discovery table parser */
    mb_radeon_discovery_t disc = {};
    (void)mb_radeon_discovery_parse(data, size, &disc);

    /* 2. Untrusted VFCT & AtomBIOS VBIOS parser */
    mb_radeon_vfct_match_t vm = {};
    (void)mb_radeon_vfct_find(data, size, (mb_radeon_pci_bdf_t){ 0x1002U, 0x6798U, data[0], 0U, 0U },
                              &vm);
    mb_radeon_vbios_t vb = {};
    (void)mb_radeon_vbios_parse(data, size, &vb);

    /* 3. RDNA2 4-level & SI 2-level GPUVM map / walk / unmap */
    static fz_pt_t pt;
    pt.count = 0U;
    mb_radeon_tables_t tbl = {
        .ctx = &pt, .alloc_table = fz_alloc, .read_desc = fz_read, .write_desc = fz_write
    };
    uint64_t root = 0ULL;
    if (fz_alloc(&pt, 4096U, &root)) {
        uint64_t va = ((uint64_t)(data[0] & 0x3fU) << 12) + 0x10000ULL;
        uint64_t addrs[8];
        size_t n = (size_t)(data[1] & 7U) + 1U;
        for (size_t i = 0U; i < n; i++) {
            addrs[i] = 0x100000ULL + (uint64_t)i * 4096ULL;
        }
        mb_radeon_vm_flags_t f = {
            .readable = true, .writeable = (data[2] & 1U) != 0U, .executable = (data[2] & 2U) != 0U,
            .system = (data[2] & 4U) != 0U, .snooped = (data[2] & 8U) != 0U,
        };
        if ((data[3] & 1U) != 0U) {
            (void)mb_radeon_vm4_map_pages(&tbl, root, va, addrs, n, f, (data[3] & 2U) != 0U, true);
            uint64_t out = 0ULL;
            (void)mb_radeon_vm4_walk(&tbl, root, va, &out, nullptr);
            (void)mb_radeon_vm4_unmap(&tbl, root, va, (uint64_t)n * 4096ULL);
        } else {
            (void)mb_radeon_vm2_map_pages(&tbl, root, va, addrs, n, f);
            uint64_t out = 0ULL;
            (void)mb_radeon_vm2_walk(&tbl, root, va, &out, nullptr);
            (void)mb_radeon_vm2_unmap(&tbl, root, va, (uint64_t)n * 4096ULL);
        }
    }

    /* 4. Near/Far VRAM pool stress */
    mb_radeon_vram_t vram = {};
    mb_radeon_vram_init(&vram, 64ULL << 20, 200ULL << 20, 256ULL << 20, 1024ULL << 20);
    mb_radeon_vram_alloc_t allocs[8] = {};
    size_t ac = 0U;
    for (size_t i = 0U; i + 2U < size && ac < 8U; i += 3U) {
        uint64_t sz = (uint64_t)((data[i] & 0x3fU) + 1U) * 4096ULL;
        enum mb_radeon_reach r = (enum mb_radeon_reach)(data[i + 1U] & 3U);
        if (mb_radeon_vram_take(&vram, sz, 4096ULL, r, &allocs[ac])) {
            ac++;
        }
    }
    for (size_t i = 0U; i < ac; i++) {
        mb_radeon_vram_give(&vram, &allocs[i]);
    }

    /* 5. SI PowerPlay DPM policy */
    mb_radeon_si_pp_t pp = {};
    mb_radeon_si_d700_default_pp(&pp);
    mb_radeon_si_env_t env = {
        .displays_known = (data[0] & 1U) != 0U,
        .display_count = data[1] & 3U,
        .blank_us = (uint32_t)data[2] * 4U,
        .dispclk_10khz = (uint32_t)data[3] * 300U,
        .platform_limit = (data[0] & 2U) != 0U,
        .temp_mc = ((int32_t)data[1] - 20) * 1000,
        .prev_gpu_too_hot = (data[0] & 4U) != 0U,
    };
    mb_radeon_si_plan_t plan = {};
    (void)mb_radeon_si_dpm_plan(&pp, &env, &plan);

    return 0;
}
