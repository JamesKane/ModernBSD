/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026, James R Kane */
/*
 * Boot physical memory map cleaner: merges overlapping/adjacent EFI ranges,
 * subtracts kernel/metadata/FDT reserved-memory, carves early tables.
 * Pure C23, host-testable (docs/lld/kernel-memory.md).
 */

#include <core/mem.h>
#include <mb/mem.h>

constexpr uint64_t PAGE_MASK_4K = 4095ULL;
constexpr uint64_t ALIGN_1G = 1ULL << 30;

static uint64_t align_up_u64(uint64_t v, uint64_t align) {
    uint64_t rem = v & (align - 1ULL);
    if (rem == 0ULL) {
        return v;
    }
    uint64_t out = 0ULL;
    if (ckd_add(&out, v, align - rem)) {
        return UINT64_MAX & ~(align - 1ULL);
    }
    return out;
}

static uint64_t align_down_u64(uint64_t v, uint64_t align) {
    return v & ~(align - 1ULL);
}

static void sort_and_merge(mb_phys_run_t *MB_NONNULL runs, size_t *MB_NONNULL count) {
    size_t n = *count;
    /* Insertion sort by base */
    for (size_t i = 1U; i < n; i++) {
        mb_phys_run_t key = runs[i];
        size_t j = i;
        while (j > 0U && runs[j - 1U].base > key.base) {
            runs[j] = runs[j - 1U];
            j--;
        }
        runs[j] = key;
    }
    size_t out = 0U;
    for (size_t i = 0U; i < n; i++) {
        if (runs[i].len == 0ULL) {
            continue;
        }
        if (out == 0U) {
            runs[out++] = runs[i];
            continue;
        }
        uint64_t prev_end = runs[out - 1U].base + runs[out - 1U].len;
        uint64_t cur_end = runs[i].base + runs[i].len;
        if (runs[i].base <= prev_end) {
            if (cur_end > prev_end) {
                runs[out - 1U].len = cur_end - runs[out - 1U].base;
            }
        } else {
            runs[out++] = runs[i];
        }
    }
    *count = out;
}

void mb_boot_mem_init(mb_boot_mem_t *MB_NONNULL bm) {
    memset(bm, 0, sizeof(*bm));
}

static void add_run(mb_phys_run_t *MB_NONNULL runs, size_t *MB_NONNULL count, uint64_t base,
                    uint64_t len) {
    if (len == 0ULL) {
        return;
    }
    uint64_t end = 0ULL;
    if (ckd_add(&end, base, len)) {
        return;
    }
    uint64_t b = align_up_u64(base, 4096ULL);
    uint64_t e = align_down_u64(end, 4096ULL);
    if (e <= b) {
        return;
    }
    if (*count >= MB_MAX_MEM_RUNS) {
        sort_and_merge(runs, count);
        if (*count >= MB_MAX_MEM_RUNS) {
            return;
        }
    }
    runs[(*count)++] = (mb_phys_run_t){ .base = b, .len = e - b };
}

void mb_boot_mem_add_ram(mb_boot_mem_t *MB_NONNULL bm, uint64_t base, uint64_t len) {
    add_run(bm->ram_runs, &bm->ram_count, base, len);
}

void mb_boot_mem_add_usable(mb_boot_mem_t *MB_NONNULL bm, uint64_t base, uint64_t len) {
    add_run(bm->usable_runs, &bm->usable_count, base, len);
}

void mb_boot_mem_subtract_usable(mb_boot_mem_t *MB_NONNULL bm, uint64_t base, uint64_t len) {
    if (len == 0ULL) {
        return;
    }
    uint64_t sub_start = align_down_u64(base, 4096ULL);
    uint64_t sub_end = 0ULL;
    if (ckd_add(&sub_end, base, len)) {
        sub_end = UINT64_MAX & ~PAGE_MASK_4K;
    } else {
        sub_end = align_up_u64(sub_end, 4096ULL);
    }

    mb_phys_run_t next[MB_MAX_MEM_RUNS];
    size_t n_next = 0U;

    for (size_t i = 0U; i < bm->usable_count; i++) {
        uint64_t r0 = bm->usable_runs[i].base;
        uint64_t r1 = r0 + bm->usable_runs[i].len;
        if (sub_end <= r0 || sub_start >= r1) {
            if (n_next < MB_MAX_MEM_RUNS) {
                next[n_next++] = bm->usable_runs[i];
            }
            continue;
        }
        if (sub_start > r0 && n_next < MB_MAX_MEM_RUNS) {
            next[n_next++] = (mb_phys_run_t){ .base = r0, .len = sub_start - r0 };
        }
        if (sub_end < r1 && n_next < MB_MAX_MEM_RUNS) {
            next[n_next++] = (mb_phys_run_t){ .base = sub_end, .len = r1 - sub_end };
        }
    }

    bm->usable_count = n_next;
    for (size_t i = 0U; i < n_next; i++) {
        bm->usable_runs[i] = next[i];
    }
}

void mb_boot_mem_finalize(mb_boot_mem_t *MB_NONNULL bm) {
    sort_and_merge(bm->ram_runs, &bm->ram_count);
    sort_and_merge(bm->usable_runs, &bm->usable_count);

    bm->total_ram_bytes = 0ULL;
    bm->total_usable_bytes = 0ULL;
    if (bm->ram_count > 0U) {
        bm->min_ram = bm->ram_runs[0].base;
        bm->max_ram =
            bm->ram_runs[bm->ram_count - 1U].base + bm->ram_runs[bm->ram_count - 1U].len;
        bm->direct_map_phys_base = align_down_u64(bm->min_ram, ALIGN_1G);
    } else {
        bm->min_ram = 0ULL;
        bm->max_ram = 0ULL;
        bm->direct_map_phys_base = 0ULL;
    }

    for (size_t i = 0U; i < bm->ram_count; i++) {
        bm->total_ram_bytes += bm->ram_runs[i].len;
    }
    for (size_t i = 0U; i < bm->usable_count; i++) {
        bm->total_usable_bytes += bm->usable_runs[i].len;
    }
}

bool mb_boot_mem_carve(mb_boot_mem_t *MB_NONNULL bm, uint64_t bytes, uint64_t align,
                       uint64_t *MB_NONNULL out_base) {
    if (bytes == 0ULL) {
        return false;
    }
    if (align < 4096ULL) {
        align = 4096ULL;
    }
    uint64_t need = align_up_u64(bytes, 4096ULL);
    /* Prefer carving from the top of the highest suitable usable run to preserve low RAM. */
    for (size_t rev = bm->usable_count; rev > 0U; rev--) {
        size_t i = rev - 1U;
        uint64_t r0 = bm->usable_runs[i].base;
        uint64_t r1 = r0 + bm->usable_runs[i].len;
        if (r1 < need) {
            continue;
        }
        uint64_t cand = align_down_u64(r1 - need, align);
        if (cand >= r0) {
            *out_base = cand;
            mb_boot_mem_subtract_usable(bm, cand, need);
            mb_boot_mem_finalize(bm);
            return true;
        }
    }
    return false;
}

bool mb_boot_mem_overlaps_ram(const mb_boot_mem_t *MB_NONNULL bm, uint64_t base, uint64_t len) {
    uint64_t end = 0ULL;
    if (len == 0ULL || ckd_add(&end, base, len)) {
        return true;
    }
    for (size_t i = 0U; i < bm->ram_count; i++) {
        uint64_t r0 = bm->ram_runs[i].base;
        uint64_t r1 = r0 + bm->ram_runs[i].len;
        if (base < r1 && r0 < end) {
            return true;
        }
    }
    return false;
}

static uint32_t rd_le32(const uint8_t *MB_NONNULL p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) |
           ((uint32_t)p[3] << 24);
}

static uint64_t rd_le64(const uint8_t *MB_NONNULL p) {
    return (uint64_t)rd_le32(p) | ((uint64_t)rd_le32(p + 4) << 32);
}

mb_errno_t mb_boot_mem_from_efi(const uint8_t *MB_NONNULL raw_descs, uint32_t desc_count,
                                uint64_t desc_size, mb_boot_mem_t *MB_NONNULL out) {
    if (desc_size < 40ULL || desc_count == 0U) {
        return MB_EINVAL;
    }
    mb_boot_mem_init(out);
    for (uint32_t i = 0U; i < desc_count; i++) {
        const uint8_t *d = raw_descs + (size_t)i * (size_t)desc_size;
        uint32_t type = rd_le32(d + 0U);
        uint64_t pa = rd_le64(d + 8U);
        uint64_t pages = rd_le64(d + 24U);
        uint64_t len = 0ULL;
        if (pages == 0ULL || ckd_mul(&len, pages, 4096ULL)) {
            continue;
        }
        /* EFI_MD_TYPE: 1=CODE 2=DATA 3=BS_CODE 4=BS_DATA 5=RT_CODE 6=RT_DATA 7=FREE 9=RECLAIM 10=ACPI_NVS */
        bool is_ram = (type >= 1U && type <= 7U) || type == 9U || type == 10U;
        bool is_usable = (type == 7U); /* EFI_MD_TYPE_FREE */
        if (is_ram) {
            mb_boot_mem_add_ram(out, pa, len);
        }
        if (is_usable) {
            mb_boot_mem_add_usable(out, pa, len);
        }
    }
    mb_boot_mem_finalize(out);
    return (out->ram_count > 0U && out->usable_count > 0U) ? MB_OK : MB_ENOMEM;
}
