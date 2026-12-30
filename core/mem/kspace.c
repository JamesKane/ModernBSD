/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026, James R Kane */
/*
 * Kernel address space bootstrap, W^X final page table switch, direct map,
 * dynamic 32 KiB slot mappings, and guarded 16 KiB kernel stacks.
 */

#include <arch/address_map.h>
#include <arch/boot.h>
#include <arch/mmu.h>
#include <arch/percpu.h>
#include <arch/platform.h>
#include <core/mem.h>
#include <mb/log.h>
#include <mb/mem.h>

extern char mb_kernel_text_start[];
extern char mb_kernel_data_start[];
extern char mb_kernel_image_end[];

extern void mb_zones_bootstrap(void);

constexpr size_t BOOT_PT_POOL_PAGES = 256U;
constexpr uint32_t DYN_SLOT_COUNT = 8192U; /* 8192 * 32 KiB = 256 MiB dynamic VA */
constexpr size_t PCPU_STACK_CACHE_CAP = 8U;
constexpr size_t GLOBAL_STACK_CACHE_CAP = 64U;

static alignas(4096) uint8_t g_boot_pt_pool[BOOT_PT_POOL_PAGES][4096];
static size_t g_boot_pt_used = 0U;

static mb_boot_mem_t g_boot_mem;
static mb_mmu_layout_t g_layout;
static mb_paddr_t g_kernel_root_pa = { 0ULL };
static uint64_t g_image_va_base = 0ULL;
static uint64_t g_image_pa_base = 0ULL;
static bool g_direct_map_active = false;

static mb_spinlock_t g_kspace_lock = MB_SPINLOCK_INIT_RANK(MB_RANK_KSPACE);
static mb_buddy_t g_dyn_buddy MB_GUARDED_BY(g_kspace_lock);
static mb_buddy_node_t g_dyn_nodes[DYN_SLOT_COUNT];
static uint64_t g_stack_global[GLOBAL_STACK_CACHE_CAP] MB_GUARDED_BY(g_kspace_lock);
static uint32_t g_stack_global_count MB_GUARDED_BY(g_kspace_lock) = 0U;

typedef struct {
    uint32_t count;
    uint64_t tops[PCPU_STACK_CACHE_CAP];
} pcpu_stack_cache_t;

static pcpu_stack_cache_t g_stack_cache[MB_MAX_CPUS];

static inline void *MB_NONNULL kv_to_ptr(mb_kvaddr_t va) {
    /* Sound: caller passes a mapped kernel virtual address from kspace/direct-map. */
    return MB_RAW_PTR_FROM_ADDR(void *, va.raw);
}

static uint64_t *MB_NONNULL boot_table_va(void *MB_NULLABLE ctx, mb_paddr_t pa) {
    (void)ctx;
    if (g_direct_map_active) {
        return (uint64_t *)kv_to_ptr(arch_phys_to_direct(pa));
    }
    uint64_t va = g_image_va_base + (pa.raw - g_image_pa_base);
    return (uint64_t *)kv_to_ptr((mb_kvaddr_t){ va });
}

static bool boot_alloc_table(void *MB_NULLABLE ctx, mb_paddr_t *MB_NONNULL out_pa) {
    (void)ctx;
    if (!g_direct_map_active) {
        if (g_boot_pt_used >= BOOT_PT_POOL_PAGES) {
            return false;
        }
        uint64_t va = (uint64_t)(uintptr_t)&g_boot_pt_pool[g_boot_pt_used++][0];
        out_pa->raw = g_image_pa_base + (va - g_image_va_base);
        return true;
    }
    return mb_frame_alloc(MB_USE_PAGETABLE, out_pa);
}

static const mb_pt_ops_t g_pt_ops = {
    .ctx = nullptr,
    .table_va = boot_table_va,
    .alloc_table = boot_alloc_table,
    .free_table = nullptr,
};

static void on_fdt_reserved(uint64_t base, uint64_t size, bool no_map, void *MB_NULLABLE ctx) {
    (void)no_map;
    mb_boot_mem_t *bm = (mb_boot_mem_t *)ctx;
    if (bm != nullptr) {
        mb_boot_mem_subtract_usable(bm, base, size);
    }
}

static bool direct_fw_read(void *MB_NULLABLE ctx, mb_paddr_t pa, size_t len,
                           mb_span_t *MB_NONNULL out) {
    (void)ctx;
    if (!g_direct_map_active || len == 0U) {
        return false;
    }
    uint64_t end = 0ULL;
    if (ckd_add(&end, pa.raw, len)) {
        return false;
    }
    /* Verify the requested physical span lies completely inside a mapped RAM run. */
    bool covered = false;
    for (size_t i = 0U; i < g_boot_mem.ram_count; i++) {
        uint64_t r0 = g_boot_mem.ram_runs[i].base;
        uint64_t r1 = r0 + g_boot_mem.ram_runs[i].len;
        if (pa.raw >= r0 && end <= r1) {
            covered = true;
            break;
        }
    }
    if (!covered) {
        return false;
    }
    out->ptr = kv_to_ptr(arch_phys_to_direct(pa));
    out->len = len;
    return true;
}

mb_fw_reader_t mb_mem_fw_reader(void) {
    return (mb_fw_reader_t){ .ctx = nullptr, .read_bytes = direct_fw_read };
}

mb_span_t mb_mem_dtb_span(const mb_boot_info_t *MB_NONNULL info) {
    if (!info->has_dtb || info->dtb_addr.raw == 0ULL) {
        return (mb_span_t){ .ptr = nullptr, .len = 0U };
    }
    const uint8_t *dtb = (const uint8_t *)kv_to_ptr(info->dtb_addr);
    uint32_t dtb_sz = ((uint32_t)dtb[4] << 24) | ((uint32_t)dtb[5] << 16) |
                      ((uint32_t)dtb[6] << 8) | (uint32_t)dtb[7];
    if (dtb_sz < 40U || dtb_sz > 2U * 1024U * 1024U) {
        return (mb_span_t){ .ptr = nullptr, .len = 0U };
    }
    return (mb_span_t){ .ptr = dtb, .len = dtb_sz };
}

mb_span_t mb_mem_mfs_root_span(const mb_boot_info_t *MB_NONNULL info) {
    if (!info->has_mfs_root || info->mfs_root_addr.raw == 0ULL || info->mfs_root_size == 0ULL) {
        return (mb_span_t){ .ptr = nullptr, .len = 0U };
    }
    return (mb_span_t){
        .ptr = (const uint8_t *)kv_to_ptr(info->mfs_root_addr),
        .len = (size_t)info->mfs_root_size,
    };
}

const mb_boot_mem_t *MB_NONNULL mb_mem_boot_info(void) {
    return &g_boot_mem;
}

mb_paddr_t mb_mem_kernel_root(void) {
    return g_kernel_root_pa;
}

const mb_mmu_layout_t *MB_NONNULL mb_mem_layout(void) {
    return &g_layout;
}

const mb_pt_ops_t *MB_NONNULL mb_mem_pt_ops(void) {
    return &g_pt_ops;
}

void *MB_NONNULL mb_mem_phys_to_va(mb_paddr_t pa) {
    return kv_to_ptr(arch_phys_to_direct(pa));
}

void *MB_NONNULL mb_kmap_va_to_ptr(mb_kvaddr_t va) {
    return kv_to_ptr(va);
}

static uint64_t align_up_4k(uint64_t v) {
    return (v + 4095ULL) & ~4095ULL;
}

mb_errno_t mb_mem_init(const mb_boot_info_t *MB_NONNULL info) MB_REQUIRES(!&g_kspace_lock) {
    if (!info->has_efi_map || info->efi_map_data == nullptr) {
        return MB_EINVAL;
    }

    g_layout = arch_mmu_active_layout();
    g_image_va_base = (info->kernel_addr.raw != 0ULL) ? info->kernel_addr.raw : MB_IMAGE_BASE;
    g_image_pa_base = info->phys_base.raw;
    arch_set_image_bases(g_image_va_base, g_image_pa_base);

    mb_errno_t err = mb_boot_mem_from_efi((const uint8_t *)info->efi_map_data, info->efi_desc_count,
                                          info->efi_desc_size, &g_boot_mem);
    if (mb_is_err(err)) {
        return err;
    }

    /* Subtract kernel image + loader metadata + DTB + mfs_root + preloaded .ko range from RAM. */
    uint64_t end_va_init = align_up_4k(info->kernend.raw);
    if (info->has_mfs_root && info->mfs_root_addr.raw != 0ULL && info->mfs_root_size > 0ULL) {
        uint64_t mfs_end = align_up_4k(info->mfs_root_addr.raw + info->mfs_root_size);
        if (mfs_end > end_va_init) {
            end_va_init = mfs_end;
        }
    }
    for (uint32_t pi = 0U; pi < info->preload_count && pi < MB_MAX_PRELOAD_MODS; pi++) {
        if (info->preloads[pi].addr.raw != 0ULL && info->preloads[pi].size > 0ULL) {
            uint64_t pe = align_up_4k(info->preloads[pi].addr.raw + info->preloads[pi].size);
            if (pe > end_va_init) {
                end_va_init = pe;
            }
        }
    }
    uint64_t kern_span = end_va_init - g_image_va_base;
    mb_boot_mem_subtract_usable(&g_boot_mem, g_image_pa_base, kern_span);

    /* Keep 0..1 MiB reserved on amd64 for AP real-mode SIPI trampoline & legacy BIOS data. */
#if defined(__x86_64__)
    mb_boot_mem_subtract_usable(&g_boot_mem, 0ULL, 1024ULL * 1024ULL);
#endif

    /* Subtract FDT reserved-memory regions before carving any physical memory. */
    if (info->has_dtb && info->dtb_addr.raw != 0ULL) {
        const uint8_t *dtb_ptr = (const uint8_t *)kv_to_ptr(info->dtb_addr);
        /* Read big-endian totalsize from FDT header bytes 4..7. */
        uint32_t dtb_sz = ((uint32_t)dtb_ptr[4] << 24) | ((uint32_t)dtb_ptr[5] << 16) |
                          ((uint32_t)dtb_ptr[6] << 8) | (uint32_t)dtb_ptr[7];
        if (dtb_sz >= 40U && dtb_sz <= 2U * 1024U * 1024U) {
            (void)mb_fdt_reserved_memory((mb_span_t){ dtb_ptr, dtb_sz }, on_fdt_reserved,
                                         &g_boot_mem);
        }
    }
    mb_boot_mem_finalize(&g_boot_mem);

    mb_direct_map_phys_base = g_boot_mem.direct_map_phys_base;

    /* Carve physical frames for the 48-byte mb_frame_t array covering min_ram..max_ram. */
    uint64_t frame_count = (g_boot_mem.max_ram - g_boot_mem.min_ram) / 4096ULL;
    uint64_t frame_bytes = align_up_4k(frame_count * sizeof(mb_frame_t));
    uint64_t frame_table_pa = 0ULL;
    if (!mb_boot_mem_carve(&g_boot_mem, frame_bytes, 4096ULL, &frame_table_pa)) {
        return MB_ENOMEM;
    }

    /* Allocate final kernel root page table from the static .bss boot pool. */
    g_boot_pt_used = 0U;
    g_direct_map_active = false;
    if (!boot_alloc_table(nullptr, &g_kernel_root_pa)) {
        return MB_ENOMEM;
    }
    memset(boot_table_va(nullptr, g_kernel_root_pa), 0, 4096U);

    /* 1. Map kernel image + metadata + mfs_root with strict W^X permissions. */
    uint64_t ro_start = g_image_va_base;
    uint64_t text_start = (uint64_t)(uintptr_t)mb_kernel_text_start;
    uint64_t data_start = (uint64_t)(uintptr_t)mb_kernel_data_start;
    uint64_t end_va = end_va_init;
    if (end_va < (uint64_t)(uintptr_t)mb_kernel_image_end) {
        end_va = align_up_4k((uint64_t)(uintptr_t)mb_kernel_image_end);
    }

    err = mb_pt_map(&g_layout, &g_pt_ops, g_kernel_root_pa, (mb_kvaddr_t){ ro_start },
                    (mb_paddr_t){ g_image_pa_base }, text_start - ro_start, MB_PROT_RO,
                    MB_MEM_NORMAL, false, true);
    if (mb_is_err(err)) {
        return err;
    }
    err = mb_pt_map(&g_layout, &g_pt_ops, g_kernel_root_pa, (mb_kvaddr_t){ text_start },
                    (mb_paddr_t){ g_image_pa_base + (text_start - ro_start) },
                    data_start - text_start, MB_PROT_RX, MB_MEM_NORMAL, false, true);
    if (mb_is_err(err)) {
        return err;
    }
    err = mb_pt_map(&g_layout, &g_pt_ops, g_kernel_root_pa, (mb_kvaddr_t){ data_start },
                    (mb_paddr_t){ g_image_pa_base + (data_start - ro_start) }, end_va - data_start,
                    MB_PROT_RW, MB_MEM_NORMAL, false, true);
    if (mb_is_err(err)) {
        return err;
    }

    /* 2. Map direct map for all RAM runs (read-write, non-executable, Normal, Global). */
    for (size_t i = 0U; i < g_boot_mem.ram_count; i++) {
        uint64_t rbase = g_boot_mem.ram_runs[i].base;
        uint64_t rlen = g_boot_mem.ram_runs[i].len;
        if ((rbase - mb_direct_map_phys_base) + rlen > MB_DIRECT_MAP_SIZE) {
            continue;
        }
        mb_kvaddr_t dva = arch_phys_to_direct((mb_paddr_t){ rbase });
        err = mb_pt_map(&g_layout, &g_pt_ops, g_kernel_root_pa, dva, (mb_paddr_t){ rbase }, rlen,
                        MB_PROT_RW, MB_MEM_NORMAL, false, true);
        if (mb_is_err(err)) {
            return err;
        }
    }

    /* 3. Map the 48-byte mb_frame_t array at MB_FRAME_RECORDS_BASE. */
    err = mb_pt_map(&g_layout, &g_pt_ops, g_kernel_root_pa,
                    (mb_kvaddr_t){ MB_FRAME_RECORDS_BASE }, (mb_paddr_t){ frame_table_pa },
                    frame_bytes, MB_PROT_RW, MB_MEM_NORMAL, false, true);
    if (mb_is_err(err)) {
        return err;
    }

    /* 4. Map early MMIO console (arm64 PL011) at slot 0 (MB_DYNAMIC_BASE) before switching tables. */
    uint64_t early_uart_pa = arch_early_console_phys();
    if (early_uart_pa != 0ULL) {
        err = mb_pt_map(&g_layout, &g_pt_ops, g_kernel_root_pa, (mb_kvaddr_t){ MB_DYNAMIC_BASE },
                        (mb_paddr_t){ early_uart_pa }, 4096ULL, MB_PROT_RW, MB_MEM_DEVICE, false,
                        true);
        if (mb_is_err(err)) {
            return err;
        }
    }

    /*
     * 4b. Pre-populate the top-level root entry for MB_DYNAMIC_BASE on shared-root
     * ISAs (amd64 & riscv64) so every future user vmspace shares all dynamic kmaps
     * and kernel stacks allocated after boot.
     */
#if !defined(__aarch64__)
    {
        uint64_t *root_tbl = boot_table_va(nullptr, g_kernel_root_pa);
        uint32_t dyn_idx =
            (uint32_t)((MB_DYNAMIC_BASE >> (12U + 9U * (uint32_t)g_layout.top_level)) & 0x1ffULL);
        if (root_tbl[dyn_idx] == 0ULL) {
            mb_paddr_t sub_pa = {};
            if (!boot_alloc_table(nullptr, &sub_pa)) {
                return MB_ENOMEM;
            }
            memset(boot_table_va(nullptr, sub_pa), 0, 4096U);
            root_tbl[dyn_idx] = g_layout.make_table(sub_pa);
        }
    }
#endif

    /* 5. Switch to the final W^X kernel page tables! */
    arch_table_switch(g_kernel_root_pa.raw);
    if (early_uart_pa != 0ULL) {
        arch_early_console_set_va(MB_DYNAMIC_BASE);
    }
    g_direct_map_active = true;

    /* 6. Initialize frame records & hand remaining usable RAM to physical buddy allocator. */
    mb_frame_t *frame_table = (mb_frame_t *)kv_to_ptr((mb_kvaddr_t){ MB_FRAME_RECORDS_BASE });
    mb_frames_bootstrap(frame_table, g_boot_mem.min_ram, frame_count, &g_boot_mem);

    /* 7. Initialize dynamic 32 KiB slot buddy (slot 0 reserved for early console). */
    mb_spin_lock(&g_kspace_lock);
    mb_buddy_init(&g_dyn_buddy, g_dyn_nodes, DYN_SLOT_COUNT);
    mb_buddy_add_range(&g_dyn_buddy, 1U, DYN_SLOT_COUNT - 1U);
    mb_spin_unlock(&g_kspace_lock);
    memset(g_stack_cache, 0, sizeof(g_stack_cache));

    /* 8. Initialize the 20 standard kernel slab zones. */
    mb_zones_bootstrap();

    mb_logf("  memory: ram=%llu MiB usable=%llu MiB frames=%llu boot_pts=%zu\n",
            (unsigned long long)(g_boot_mem.total_ram_bytes / (1024ULL * 1024ULL)),
            (unsigned long long)(mb_frame_free_count() * 4096ULL / (1024ULL * 1024ULL)),
            (unsigned long long)frame_count, g_boot_pt_used);
    return MB_OK;
}

static uint32_t pages_to_slot_order(size_t pages) {
    /* Include at least one guard page after every dynamic mapping, rounded up to 32 KiB slots. */
    size_t total_bytes = (pages + 1U) * 4096U;
    size_t slots = (total_bytes + MB_STACK_SLOT_SIZE - 1U) / MB_STACK_SLOT_SIZE;
    uint32_t ord = 0U;
    while ((1ULL << ord) < slots) {
        ord++;
    }
    return ord;
}

mb_errno_t mb_kmap_memory(size_t pages, enum mb_prot prot, mb_kvaddr_t *MB_NONNULL out_va)
    MB_REQUIRES(!&g_kspace_lock) {
    if (pages == 0U) {
        return MB_EINVAL;
    }
    uint32_t order = pages_to_slot_order(pages);
    if (order > MB_BUDDY_MAX_ORDER) {
        return MB_ENOMEM;
    }

    mb_spin_lock(&g_kspace_lock);
    uint32_t slot = 0U;
    if (!mb_buddy_alloc(&g_dyn_buddy, order, &slot)) {
        mb_spin_unlock(&g_kspace_lock);
        return MB_ENOMEM;
    }
    mb_spin_unlock(&g_kspace_lock);

    uint64_t base_va = MB_DYNAMIC_BASE + (uint64_t)slot * MB_STACK_SLOT_SIZE;
    size_t mapped = 0U;
    for (; mapped < pages; mapped++) {
        mb_paddr_t pa = {};
        if (!mb_frame_alloc(MB_USE_KMAP, &pa)) {
            goto fail;
        }
        memset(kv_to_ptr(arch_phys_to_direct(pa)), 0, 4096U);
        mb_spin_lock(&g_kspace_lock);
        mb_errno_t err = mb_pt_map(&g_layout, &g_pt_ops, g_kernel_root_pa,
                                   (mb_kvaddr_t){ base_va + mapped * 4096ULL }, pa, 4096ULL, prot,
                                   MB_MEM_NORMAL, false, true);
        mb_spin_unlock(&g_kspace_lock);
        if (mb_is_err(err)) {
            mb_frame_free(pa, MB_USE_KMAP);
            goto fail;
        }
    }
    arch_mmu_publish((mb_kvaddr_t){ base_va }, pages);
    out_va->raw = base_va;
    return MB_OK;

fail:
    if (mapped > 0U) {
        mb_kmap_end((mb_kvaddr_t){ base_va }, mapped, true);
    } else {
        mb_spin_lock(&g_kspace_lock);
        mb_buddy_free(&g_dyn_buddy, slot, order);
        mb_spin_unlock(&g_kspace_lock);
    }
    return MB_ENOMEM;
}

mb_errno_t mb_kmap_protect(mb_kvaddr_t va, size_t pages, enum mb_prot prot)
    MB_REQUIRES(!&g_kspace_lock) {
    if (pages == 0U || va.raw < MB_DYNAMIC_BASE || (va.raw & 4095ULL) != 0ULL) {
        return MB_EINVAL;
    }
    mb_spin_lock(&g_kspace_lock);
    for (size_t i = 0U; i < pages; i++) {
        mb_kvaddr_t pva = { va.raw + i * 4096ULL };
        mb_pte_decoded_t dec = {};
        if (!mb_pt_lookup(&g_layout, &g_pt_ops, g_kernel_root_pa, pva, &dec, nullptr) ||
            dec.kind != MB_PTE_LEAF) {
            mb_spin_unlock(&g_kspace_lock);
            return MB_ENOENT;
        }
        mb_errno_t err = mb_pt_map(&g_layout, &g_pt_ops, g_kernel_root_pa, pva, dec.pa, 4096ULL,
                                   prot, dec.memtype, false, true);
        if (mb_is_err(err)) {
            mb_spin_unlock(&g_kspace_lock);
            return err;
        }
    }
    mb_spin_unlock(&g_kspace_lock);
    if (prot == MB_PROT_RX) {
        arch_icache_sync(va, pages * 4096U);
    }
    mb_tlb_shootdown(va, pages);
    return MB_OK;
}

mb_errno_t mb_kmap_device(mb_paddr_t pa, size_t size, enum mb_memtype memtype,
                          mb_kvaddr_t *MB_NONNULL out_va) MB_REQUIRES(!&g_kspace_lock) {
    if (size == 0U) {
        return MB_EINVAL;
    }
    uint64_t page_off = pa.raw & 4095ULL;
    uint64_t pa_aligned = pa.raw & ~4095ULL;
    uint64_t span = align_up_4k(page_off + size);
    /* Refuse device mappings that overlap physical RAM (docs/lld/kernel-memory.md). */
    if (mb_boot_mem_overlaps_ram(&g_boot_mem, pa_aligned, span)) {
        return MB_EINVAL;
    }

    size_t pages = (size_t)(span / 4096ULL);
    uint32_t order = pages_to_slot_order(pages);
    if (order > MB_BUDDY_MAX_ORDER) {
        return MB_ENOMEM;
    }

    mb_spin_lock(&g_kspace_lock);
    uint32_t slot = 0U;
    if (!mb_buddy_alloc(&g_dyn_buddy, order, &slot)) {
        mb_spin_unlock(&g_kspace_lock);
        return MB_ENOMEM;
    }
    uint64_t base_va = MB_DYNAMIC_BASE + (uint64_t)slot * MB_STACK_SLOT_SIZE;
    mb_errno_t err = mb_pt_map(&g_layout, &g_pt_ops, g_kernel_root_pa, (mb_kvaddr_t){ base_va },
                               (mb_paddr_t){ pa_aligned }, span, MB_PROT_RW, memtype, false, true);
    if (mb_is_err(err)) {
        mb_buddy_free(&g_dyn_buddy, slot, order);
        mb_spin_unlock(&g_kspace_lock);
        return err;
    }
    mb_spin_unlock(&g_kspace_lock);

    arch_mmu_publish((mb_kvaddr_t){ base_va }, pages);
    out_va->raw = base_va + page_off;
    return MB_OK;
}

void mb_kmap_end(mb_kvaddr_t va, size_t pages, bool free_frames) MB_REQUIRES(!&g_kspace_lock) {
    if (pages == 0U || va.raw < MB_DYNAMIC_BASE) {
        return;
    }
    uint64_t base_va = va.raw & ~4095ULL;
    uint32_t slot = (uint32_t)((base_va - MB_DYNAMIC_BASE) / MB_STACK_SLOT_SIZE);
    uint32_t order = pages_to_slot_order(pages);

    /* Unmap and collect backing frames in 64-page batches so large modules never leak frames. */
    mb_paddr_t to_free[64];
    for (size_t off = 0U; off < pages; off += 64U) {
        size_t chunk = (pages - off < 64U) ? (pages - off) : 64U;
        size_t n_free = 0U;
        uint64_t chunk_va = base_va + off * 4096ULL;

        mb_spin_lock(&g_kspace_lock);
        if (free_frames) {
            for (size_t i = 0U; i < chunk; i++) {
                mb_pte_decoded_t dec = {};
                if (mb_pt_lookup(&g_layout, &g_pt_ops, g_kernel_root_pa,
                                 (mb_kvaddr_t){ chunk_va + i * 4096ULL }, &dec, nullptr) &&
                    dec.kind == MB_PTE_LEAF) {
                    to_free[n_free++] = dec.pa;
                }
            }
        }
        mb_pt_unmap(&g_layout, &g_pt_ops, g_kernel_root_pa, (mb_kvaddr_t){ chunk_va },
                    chunk * 4096ULL);
        mb_spin_unlock(&g_kspace_lock);

        mb_tlb_shootdown((mb_kvaddr_t){ chunk_va }, chunk);

        for (size_t i = 0U; i < n_free; i++) {
            mb_frame_free(to_free[i], MB_USE_KMAP);
        }
    }

    mb_spin_lock(&g_kspace_lock);
    mb_buddy_free(&g_dyn_buddy, slot, order);
    mb_spin_unlock(&g_kspace_lock);
}

mb_errno_t mb_kstack_alloc(uint64_t *MB_NONNULL out_stack_top) MB_REQUIRES(!&g_kspace_lock) {
    if (mb_alloc_should_fail()) {
        return MB_ENOMEM;
    }

    /* Fast path: per-CPU 8-stack cache (IRQ-masked). */
    uint64_t irq = mb_platform_irq_save();
    uint32_t cid = arch_cpu_id();
    if (cid < MB_MAX_CPUS && g_stack_cache[cid].count > 0U) {
        *out_stack_top = g_stack_cache[cid].tops[--g_stack_cache[cid].count];
        mb_platform_irq_restore(irq);
        return MB_OK;
    }
    mb_platform_irq_restore(irq);

    /* Second-level global recycle pool avoids cross-CPU TLB shootdowns on fork/exit. */
    mb_spin_lock(&g_kspace_lock);
    if (g_stack_global_count > 0U) {
        *out_stack_top = g_stack_global[--g_stack_global_count];
        mb_spin_unlock(&g_kspace_lock);
        return MB_OK;
    }
    uint32_t slot = 0U;
    if (!mb_buddy_alloc(&g_dyn_buddy, 0U, &slot)) {
        mb_spin_unlock(&g_kspace_lock);
        return MB_ENOMEM;
    }
    mb_spin_unlock(&g_kspace_lock);

    uint64_t slot_va = MB_DYNAMIC_BASE + (uint64_t)slot * MB_STACK_SLOT_SIZE;
    uint64_t stack_va = slot_va + MB_STACK_SIZE; /* +16 KiB => bit 14 == 1 */
    mb_paddr_t pages[4];
    size_t got = 0U;
    for (; got < 4U; got++) {
        if (!mb_frame_alloc(MB_USE_STACK, &pages[got])) {
            goto fail;
        }
        memset(kv_to_ptr(arch_phys_to_direct(pages[got])), 0, 4096U);
        mb_spin_lock(&g_kspace_lock);
        mb_errno_t err = mb_pt_map(&g_layout, &g_pt_ops, g_kernel_root_pa,
                                   (mb_kvaddr_t){ stack_va + got * 4096ULL }, pages[got], 4096ULL,
                                   MB_PROT_RW, MB_MEM_NORMAL, false, true);
        mb_spin_unlock(&g_kspace_lock);
        if (mb_is_err(err)) {
            mb_frame_free(pages[got], MB_USE_STACK);
            goto fail;
        }
    }
    arch_mmu_publish((mb_kvaddr_t){ stack_va }, 4U);
    *out_stack_top = slot_va + MB_STACK_SLOT_SIZE;
    return MB_OK;

fail:
    mb_spin_lock(&g_kspace_lock);
    mb_pt_unmap(&g_layout, &g_pt_ops, g_kernel_root_pa, (mb_kvaddr_t){ stack_va }, got * 4096ULL);
    mb_spin_unlock(&g_kspace_lock);
    if (got > 0U) {
        mb_tlb_shootdown((mb_kvaddr_t){ stack_va }, got);
    }
    for (size_t i = 0U; i < got; i++) {
        mb_frame_free(pages[i], MB_USE_STACK);
    }
    mb_spin_lock(&g_kspace_lock);
    mb_buddy_free(&g_dyn_buddy, slot, 0U);
    mb_spin_unlock(&g_kspace_lock);
    return MB_ENOMEM;
}

void mb_kstack_free(uint64_t stack_top) MB_REQUIRES(!&g_kspace_lock) {
    if (stack_top <= MB_DYNAMIC_BASE || (stack_top & (MB_STACK_SLOT_SIZE - 1ULL)) != 0ULL) {
        mb_platform_panic("mb_kstack_free: misaligned stack_top");
    }

    uint64_t irq = mb_platform_irq_save();
    uint32_t cid = arch_cpu_id();
    if (cid < MB_MAX_CPUS && g_stack_cache[cid].count < PCPU_STACK_CACHE_CAP) {
        g_stack_cache[cid].tops[g_stack_cache[cid].count++] = stack_top;
        mb_platform_irq_restore(irq);
        return;
    }
    mb_platform_irq_restore(irq);

    mb_spin_lock(&g_kspace_lock);
    if (g_stack_global_count < GLOBAL_STACK_CACHE_CAP) {
        g_stack_global[g_stack_global_count++] = stack_top;
        mb_spin_unlock(&g_kspace_lock);
        return;
    }
    mb_spin_unlock(&g_kspace_lock);

    uint64_t slot_va = stack_top - MB_STACK_SLOT_SIZE;
    uint64_t stack_va = slot_va + MB_STACK_SIZE;
    uint32_t slot = (uint32_t)((slot_va - MB_DYNAMIC_BASE) / MB_STACK_SLOT_SIZE);
    mb_paddr_t pages[4];
    size_t n_free = 0U;

    mb_spin_lock(&g_kspace_lock);
    for (size_t i = 0U; i < 4U; i++) {
        mb_pte_decoded_t dec = {};
        if (mb_pt_lookup(&g_layout, &g_pt_ops, g_kernel_root_pa,
                         (mb_kvaddr_t){ stack_va + i * 4096ULL }, &dec, nullptr) &&
            dec.kind == MB_PTE_LEAF) {
            pages[n_free++] = dec.pa;
        }
    }
    mb_pt_unmap(&g_layout, &g_pt_ops, g_kernel_root_pa, (mb_kvaddr_t){ stack_va }, MB_STACK_SIZE);
    mb_spin_unlock(&g_kspace_lock);

    mb_tlb_shootdown((mb_kvaddr_t){ stack_va }, 4U);

    for (size_t i = 0U; i < n_free; i++) {
        mb_frame_free(pages[i], MB_USE_STACK);
    }

    mb_spin_lock(&g_kspace_lock);
    mb_buddy_free(&g_dyn_buddy, slot, 0U);
    mb_spin_unlock(&g_kspace_lock);
}
