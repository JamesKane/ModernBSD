/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026, James R Kane */
/*
 * Host unit tests for Layer 3 kernel memory pure components:
 * boot_memory, buddy, generic page-table walker (all 3 ISA layouts),
 * and slab zone allocator + poison + failure injection.
 */

#include <arch/mmu.h>
#include <core/mem.h>
#include <mb/log.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

void mb_platform_log_write(const char *MB_NONNULL buf, size_t len) {
    fwrite(buf, 1U, len, stdout);
}

uint64_t mb_platform_irq_save(void) {
    return 1ULL;
}

void mb_platform_irq_restore(uint64_t saved) {
    (void)saved;
}

void mb_platform_cpu_relax(void) {
}

void mb_platform_lock_check_acquire(uint8_t rank) {
    (void)rank;
}

void mb_platform_lock_check_release(uint8_t rank) {
    (void)rank;
}

void mb_platform_post_irq_enable(void) {
}

[[noreturn]] void mb_platform_panic(const char *MB_NONNULL msg) {
    fprintf(stderr, "PANIC: %s\n", msg);
    abort();
}

static void check(bool cond, const char *msg) {
    if (!cond) {
        fprintf(stderr, "FAIL: %s\n", msg);
        exit(1);
    }
}

static void test_boot_memory(void) {
    mb_boot_mem_t bm;
    mb_boot_mem_init(&bm);
    mb_boot_mem_add_ram(&bm, 0x40000000ULL, 0x20000000ULL);
    mb_boot_mem_add_ram(&bm, 0x60000000ULL, 0x20000000ULL);
    mb_boot_mem_add_usable(&bm, 0x40000000ULL, 0x40000000ULL);
    /* Subtract kernel + reserved range in the middle */
    mb_boot_mem_subtract_usable(&bm, 0x50000000ULL, 0x01000000ULL);
    mb_boot_mem_finalize(&bm);

    check(bm.ram_count == 1U, "adjacent RAM runs must merge");
    check(bm.usable_count == 2U, "middle subtraction must split usable into 2 runs");
    check(bm.direct_map_phys_base == 0x40000000ULL, "direct_map_phys_base 1G align");
    check(mb_boot_mem_overlaps_ram(&bm, 0x40001000ULL, 4096ULL), "RAM overlap true");
    check(!mb_boot_mem_overlaps_ram(&bm, 0x09000000ULL, 4096ULL), "MMIO overlap false");

    uint64_t carved = 0ULL;
    check(mb_boot_mem_carve(&bm, 0x100000ULL, 0x100000ULL, &carved), "carve 1 MiB failed");
    check((carved & 0xfffffULL) == 0ULL, "carved alignment");
    check(carved == 0x7ff00000ULL, "carve should take from top of highest usable run");
}

static void test_buddy(void) {
    constexpr uint32_t CAP = 256U;
    mb_buddy_node_t nodes[CAP];
    mb_buddy_t b;
    mb_buddy_init(&b, nodes, CAP);
    mb_buddy_add_range(&b, 0U, CAP);
    check(b.free_units == CAP, "buddy initial free count");

    uint32_t a = 0U, c = 0U, d = 0U;
    check(mb_buddy_alloc(&b, 0U, &a), "alloc order 0");
    check(mb_buddy_alloc(&b, 0U, &c), "alloc order 0 #2");
    check(mb_buddy_alloc(&b, 3U, &d), "alloc order 3");
    check((d & 7U) == 0U, "order 3 alignment");
    check(b.free_units == CAP - 10U, "free count after allocs");

    mb_buddy_free(&b, a, 0U);
    mb_buddy_free(&b, c, 0U);
    mb_buddy_free(&b, d, 3U);
    check(b.free_units == CAP, "buddy coalesce back to full");

    /* Allocate entire 256-unit block (order 8) to prove full coalescing! */
    uint32_t whole = 0U;
    check(mb_buddy_alloc(&b, 8U, &whole) && whole == 0U, "full coalesced order-8 alloc");
    mb_buddy_free(&b, whole, 8U);
}

typedef struct {
    alignas(4096) uint8_t pages[64][4096];
    size_t used;
} fake_pt_pool_t;

static uint64_t *fake_table_va(void *ctx, mb_paddr_t pa) {
    fake_pt_pool_t *p = (fake_pt_pool_t *)ctx;
    size_t idx = (size_t)(pa.raw / 4096ULL) - 1U;
    check(idx < p->used, "invalid fake table PA");
    return (uint64_t *)&p->pages[idx][0];
}

static bool fake_alloc_table(void *ctx, mb_paddr_t *out_pa) {
    fake_pt_pool_t *p = (fake_pt_pool_t *)ctx;
    if (p->used >= 64U) {
        return false;
    }
    p->used++;
    out_pa->raw = (uint64_t)p->used * 4096ULL;
    return true;
}

static void test_walker_layout(mb_mmu_layout_t lay, uint64_t base_va) {
    size_t sz = (sizeof(fake_pt_pool_t) + 4095U) & ~(size_t)4095U;
    fake_pt_pool_t *pool = aligned_alloc(4096U, sz);
    check(pool != nullptr, "alloc fake pool");
    memset(pool, 0, sizeof(*pool));
    mb_pt_ops_t ops = {
        .ctx = pool,
        .table_va = fake_table_va,
        .alloc_table = fake_alloc_table,
        .free_table = nullptr,
    };

    mb_paddr_t root = {};
    check(fake_alloc_table(pool, &root), "alloc root");

    /* Map 4 KiB RO, 2 MiB RW, and 1 GiB RW */
    check(!mb_is_err(mb_pt_map(&lay, &ops, root, (mb_kvaddr_t){ base_va + 0x1000ULL },
                               (mb_paddr_t){ 0x100000ULL }, 4096ULL, MB_PROT_RO, MB_MEM_NORMAL,
                               false, true)),
          "map 4K");
    check(!mb_is_err(mb_pt_map(&lay, &ops, root, (mb_kvaddr_t){ base_va + 0x200000ULL },
                               (mb_paddr_t){ 0x80200000ULL }, 0x200000ULL, MB_PROT_RW,
                               MB_MEM_NORMAL, false, true)),
          "map 2M");
    check(!mb_is_err(mb_pt_map(&lay, &ops, root, (mb_kvaddr_t){ base_va + 0x40000000ULL },
                               (mb_paddr_t){ 0xc0000000ULL }, 0x40000000ULL, MB_PROT_RW,
                               MB_MEM_NORMAL, false, true)),
          "map 1G");

    mb_pte_decoded_t dec = {};
    uint8_t lvl = 99U;
    check(mb_pt_lookup(&lay, &ops, root, (mb_kvaddr_t){ base_va + 0x1234ULL }, &dec, &lvl),
          "lookup 4K");
    check(lvl == 0U && dec.pa.raw == 0x100234ULL && dec.prot == MB_PROT_RO, "4K lookup value");

    check(mb_pt_lookup(&lay, &ops, root, (mb_kvaddr_t){ base_va + 0x205678ULL }, &dec, &lvl),
          "lookup 2M");
    check(lvl == 1U && dec.pa.raw == 0x80205678ULL && dec.prot == MB_PROT_RW, "2M lookup value");

    check(mb_pt_lookup(&lay, &ops, root, (mb_kvaddr_t){ base_va + 0x40123456ULL }, &dec, &lvl),
          "lookup 1G");
    uint8_t exp_lvl = lay.allow_1g_leaf ? 2U : 1U;
    check(lvl == exp_lvl && dec.pa.raw == 0xc0123456ULL, "1G lookup value");

    /* Unmap 4K page and verify lookup fails */
    mb_pt_unmap(&lay, &ops, root, (mb_kvaddr_t){ base_va + 0x1000ULL }, 4096ULL);
    check(!mb_pt_lookup(&lay, &ops, root, (mb_kvaddr_t){ base_va + 0x1000ULL }, &dec, nullptr),
          "unmapped 4K must not lookup");

    free(pool);
}

static uint32_t hz_cpu_id(void *ctx) {
    (void)ctx;
    return 0U;
}

static uint64_t hz_irq_save(void *ctx) {
    (void)ctx;
    return 0ULL;
}

static void hz_irq_restore(void *ctx, uint64_t saved) {
    (void)ctx;
    (void)saved;
}

typedef struct {
    void *pages[64];
    size_t count;
} hz_ctx_t;

static void *hz_alloc_pages(void *ctx, size_t pages) {
    hz_ctx_t *hc = (hz_ctx_t *)ctx;
    void *p = aligned_alloc(4096U, pages * 4096U);
    if (p != nullptr && hc->count < 64U) {
        hc->pages[hc->count++] = p;
    }
    return p;
}

static void hz_free_pages(void *ctx, void *ptr, size_t pages) {
    (void)ctx;
    (void)ptr;
    (void)pages;
}

static void test_zone_and_fault_injection(void) {
    static const mb_zone_world_t w = {
        .cpu_id = hz_cpu_id,
        .irq_save = hz_irq_save,
        .irq_restore = hz_irq_restore,
        .alloc_pages = hz_alloc_pages,
        .free_pages = hz_free_pages,
        .yield_wait = nullptr,
    };
    hz_ctx_t hc = {};
    mb_zone_t *z = calloc(1U, sizeof(*z));
    check(z != nullptr, "alloc zone");
    mb_zone_init_custom(z, "test-64", 64U, 16U, &w, &hc);

    void *items[128];
    for (size_t i = 0U; i < 128U; i++) {
        items[i] = mb_zone_alloc(z);
        check(items[i] != nullptr, "zone alloc");
        memset(items[i], (int)(i + 1U), 64U);
    }
    for (size_t i = 0U; i < 128U; i++) {
        mb_zone_free(z, items[i]);
    }

    /* Deterministic failure injection: fail every 3rd allocation */
    mb_alloc_fail_set(MB_FAIL_EVERY, 3U);
    size_t nulls = 0U;
    for (size_t i = 0U; i < 9U; i++) {
        void *p = mb_zone_alloc(z);
        if (p == nullptr) {
            nulls++;
        } else {
            mb_zone_free(z, p);
        }
    }
    mb_alloc_fail_set(MB_FAIL_OFF, 0U);
    check(nulls == 3U, "deterministic EVERY-3 failure injection must fail exactly 3 of 9 times");
    for (size_t i = 0U; i < hc.count; i++) {
        free(hc.pages[i]);
    }
    free(z);
}

int main(void) {
    test_boot_memory();
    test_buddy();
    test_walker_layout(arch_mmu_layout_amd64(true), 0xffff800000000000ULL);
    test_walker_layout(arch_mmu_layout_amd64(false), 0xffff800000000000ULL);
    test_walker_layout(arch_mmu_layout_arm64(), 0xffff800000000000ULL);
    test_walker_layout(arch_mmu_layout_riscv64(true), 0xffffffd000000000ULL);
    test_zone_and_fault_injection();
    printf("test_memory: boot_memory, buddy, walker (3 ISAs), zones, fault injection OK\n");
    return 0;
}
