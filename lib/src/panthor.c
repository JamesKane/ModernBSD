/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026, James R Kane */
/*
 * Layer 2 Pure Zero-Raw Arm Mali-G720 CSF ("panthor") Hardware Engine
 * (docs/lld/panthor.md). Zero allocations, zero float, zero raw-boundary lines.
 */

#include <lib/panthor.h>
#include <mb/mem.h>

/* ---------------- Helpers ---------------- */

static inline uint32_t rd_le32(const uint8_t *MB_NONNULL p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) |
           ((uint32_t)p[3] << 24);
}

static inline void wr_le32(uint8_t *MB_NONNULL p, uint32_t v) {
    p[0] = (uint8_t)(v & 0xffU);
    p[1] = (uint8_t)((v >> 8) & 0xffU);
    p[2] = (uint8_t)((v >> 16) & 0xffU);
    p[3] = (uint8_t)((v >> 24) & 0xffU);
}

static inline uint64_t rd_le64(const uint8_t *MB_NONNULL p) {
    return (uint64_t)rd_le32(p) | ((uint64_t)rd_le32(p + 4) << 32);
}

static inline void wr_le64(uint8_t *MB_NONNULL p, uint64_t v) {
    wr_le32(p, (uint32_t)(v & 0xffffffffULL));
    wr_le32(p + 4, (uint32_t)(v >> 32));
}

/* ---------------- GPU Identification & Sky1 Helpers ---------------- */

const char *MB_NONNULL mb_panthor_product_name(const mb_panthor_info_t *MB_NONNULL info) {
    uint32_t cores = mb_pt_popcount64(info->shader_present);
    bool ray = (info->gpu_features & MB_PT_FEATURE_RAY_INTERSECTION) != 0ULL;
    uint8_t maj = mb_pt_arch_major(info->gpu_id);
    uint8_t prod = mb_pt_product_major(info->gpu_id);

    if (maj == 10U) {
        if (prod == 2U) {
            return "Mali-G710";
        }
        if (prod == 3U) {
            return "Mali-G510";
        }
        if (prod == 4U) {
            return "Mali-G310";
        }
        if (prod == 7U) {
            return "Mali-G610";
        }
    } else if (maj == 11U) {
        if (prod == 2U) {
            if (cores >= 10U && ray) {
                return "Mali-G715-Immortalis";
            }
            return (cores >= 7U) ? "Mali-G715" : "Mali-G615";
        }
        if (prod == 3U) {
            return "Mali-G615";
        }
    } else if (maj == 12U) {
        if (prod == 0U) {
            if (cores >= 10U && ray) {
                return "Mali-G720-Immortalis";
            }
            return (cores >= 6U) ? "Mali-G720" : "Mali-G620";
        }
        if (prod == 1U) {
            return "Mali-G620";
        }
    } else if (maj == 13U) {
        if (prod == 0U) {
            if (cores >= 10U && ray) {
                return "Mali-G925-Immortalis";
            }
            return (cores >= 6U) ? "Mali-G725" : "Mali-G625";
        }
        if (prod == 1U) {
            return "Mali-G625";
        }
    }
    return "unknown Mali";
}

mb_errno_t mb_panthor_probe(const mb_panthor_regs_t *MB_NONNULL r,
                            mb_panthor_info_t *MB_NONNULL out) {
    memset(out, 0, sizeof(*out));
    uint32_t gpu_id = mb_pt_read32(r, MB_PT_REG_GPU_ID);
    if (gpu_id == 0U) {
        return MB_ENODEV;
    }
    uint8_t maj = mb_pt_arch_major(gpu_id);
    if (maj < 10U || maj > 13U) {
        return MB_EOPNOTSUPP;
    }
    out->gpu_id = gpu_id;
    out->csf_id = mb_pt_read32(r, MB_PT_REG_CSF_ID);
    out->revid = mb_pt_read32(r, MB_PT_REG_REVID);
    out->core_features = mb_pt_read32(r, MB_PT_REG_CORE_FEATURES);
    out->l2_features = mb_pt_read32(r, MB_PT_REG_L2_FEATURES);
    out->tiler_features = mb_pt_read32(r, MB_PT_REG_TILER_FEATURES);
    out->mem_features = mb_pt_read32(r, MB_PT_REG_MEM_FEATURES);
    out->mmu_features = mb_pt_read32(r, MB_PT_REG_MMU_FEATURES);
    out->thread_features = mb_pt_read32(r, MB_PT_REG_THREAD_FEATURES);
    out->thread_max_threads = mb_pt_read32(r, MB_PT_REG_THREAD_MAX_THREADS);
    out->thread_max_workgroup_size = mb_pt_read32(r, MB_PT_REG_THREAD_MAX_WORKGROUP_SIZE);
    out->thread_max_barrier_size = mb_pt_read32(r, MB_PT_REG_THREAD_MAX_BARRIER_SIZE);
    out->coherency_features = mb_pt_read32(r, MB_PT_REG_COHERENCY_FEATURES);
    for (uint32_t i = 0U; i < 4U; i++) {
        out->texture_features[i] = mb_pt_read32(r, MB_PT_REG_TEXTURE_FEATURES + 4U * i);
    }
    out->as_present = mb_pt_read32(r, MB_PT_REG_AS_PRESENT);
    out->gpu_features = mb_pt_read64(r, MB_PT_REG_GPU_FEATURES);
    out->shader_present = mb_pt_read64(r, MB_PT_REG_SHADER_PRESENT);
    out->tiler_present = mb_pt_read64(r, MB_PT_REG_TILER_PRESENT);
    out->l2_present = mb_pt_read64(r, MB_PT_REG_L2_PRESENT);

    if (out->l2_present == 0ULL || out->as_present == 0U) {
        return MB_EINVAL;
    }
    uint8_t pa = mb_pt_info_pa_bits(out);
    uint8_t va = mb_pt_info_va_bits(out);
    if (pa < 32U || pa > 52U || va < 32U || va > 52U) {
        return MB_EINVAL;
    }
    return MB_OK;
}

static const uint32_t k_sky1_sysc_alloc[8] = {
    0x00230000U, 0x00000023U, 0x00000000U, 0x00000000U,
    0x00523222U, 0x00523200U, 0x00000022U, 0x00000032U,
};

uint64_t mb_panthor_sky1_harvested(uint64_t shader_present, uint32_t fuses) {
    uint64_t available = (~((uint64_t)(fuses & 0x0ffffff0U) >> 4)) & MB_PT_SKY1_FULL_SHADER_PRESENT;
    return shader_present & available;
}

uint32_t mb_panthor_sky1_coherency(const mb_panthor_info_t *MB_NONNULL info) {
    return MB_PT_COHERENCY_ACE_LITE | (info->coherency_features & MB_PT_COHERENCY_SHAREABLE_CACHE);
}

bool mb_panthor_sky1_sysc_from_pairs(const uint8_t *MB_NONNULL ids,
                                     const uint8_t *MB_NONNULL policies, size_t count,
                                     uint32_t out_words[MB_NONNULL static 8]) {
    memset(out_words, 0, sizeof(uint32_t) * 8U);
    for (size_t i = 0U; i < count; i++) {
        uint8_t id = ids[i];
        size_t n = (size_t)(id / 4U);
        uint32_t k = (uint32_t)(id % 4U);
        if (n >= 8U) {
            return false;
        }
        out_words[n] |= ((uint32_t)policies[i]) << (8U * k);
    }
    return true;
}

void mb_panthor_sky1_program_sysc(const mb_panthor_regs_t *MB_NONNULL r) {
    mb_pt_write32(r, MB_PT_REG_SYSC_PBHA_OVERRIDE + 12U, MB_PT_SKY1_PBHA_OVERRIDE3);
    for (uint32_t n = 0U; n < 8U; n++) {
        mb_pt_write32(r, MB_PT_REG_SYSC_ALLOC + 4U * n, k_sky1_sysc_alloc[n]);
    }
}

bool mb_panthor_sky1_s5_reset_bit(uint32_t index, uint32_t *MB_NONNULL out_off,
                                  uint32_t *MB_NONNULL out_bit) {
    if (index == 0U) {
        *out_off = 0x304U;
        *out_bit = 0U;
        return true;
    }
    if (index == 1U) {
        *out_off = 0x308U;
        *out_bit = 0U;
        return true;
    }
    if (index == 2U) {
        *out_off = 0x30cU;
        *out_bit = 0U;
        return true;
    }
    if (index <= 29U) {
        *out_off = 0x400U;
        *out_bit = index - 3U;
        return true;
    }
    if (index <= 50U) {
        *out_off = 0x404U;
        *out_bit = index - 30U;
        return true;
    }
    if (index <= 70U) {
        *out_off = 0x408U;
        *out_bit = index - 51U;
        return true;
    }
    if (index <= 90U) {
        *out_off = 0x40cU;
        *out_bit = index - 71U;
        return true;
    }
    if (index <= 122U) {
        *out_off = 0x800U;
        *out_bit = index - 91U;
        return true;
    }
    if (index <= 142U) {
        *out_off = 0x804U;
        *out_bit = index - 123U;
        return true;
    }
    return false;
}

/* ---------------- GPU Control Sequences ---------------- */

void mb_panthor_mask_block(const mb_panthor_regs_t *MB_NONNULL r, uint32_t block) {
    mb_pt_write32(r, block + MB_PT_INT_MASK, 0U);
    mb_pt_write32(r, block + MB_PT_INT_CLEAR, UINT32_MAX);
}

void mb_panthor_unmask_block(const mb_panthor_regs_t *MB_NONNULL r, uint32_t block,
                             uint32_t events) {
    mb_pt_write32(r, block + MB_PT_INT_CLEAR, events);
    mb_pt_write32(r, block + MB_PT_INT_MASK, events);
}

mb_errno_t mb_panthor_soft_reset(const mb_panthor_regs_t *MB_NONNULL r,
                                 const mb_panthor_delay_t *MB_NONNULL d) {
    mb_pt_write32(r, MB_PT_REG_GPU_INT + MB_PT_INT_CLEAR, MB_PT_INT_RESET_COMPLETED);
    mb_pt_write32(r, MB_PT_REG_GPU_CMD, MB_PT_CMD_SOFT_RESET);
    uint32_t waited = 0U;
    for (;;) {
        if ((mb_pt_read32(r, MB_PT_REG_GPU_INT + MB_PT_INT_RAWSTAT) & MB_PT_INT_RESET_COMPLETED) !=
            0U) {
            break;
        }
        if (waited >= 100000U) {
            return MB_ETIMEDOUT;
        }
        d->delay_us(d->ctx, 100U);
        waited += 100U;
    }
    mb_pt_write32(r, MB_PT_REG_GPU_INT + MB_PT_INT_CLEAR, MB_PT_INT_RESET_COMPLETED);
    mb_panthor_mask_block(r, MB_PT_REG_GPU_INT);
    mb_panthor_mask_block(r, MB_PT_REG_JOB_INT);
    mb_panthor_mask_block(r, MB_PT_REG_MMU_INT);
    return MB_OK;
}

mb_errno_t mb_panthor_l2_power_up(const mb_panthor_regs_t *MB_NONNULL r,
                                  const mb_panthor_delay_t *MB_NONNULL d, uint32_t coherency) {
    mb_pt_write32(r, MB_PT_REG_COHERENCY_PROTOCOL, coherency);
    uint32_t waited = 0U;
    for (;;) {
        if ((mb_pt_read64(r, MB_PT_REG_L2_PWRTRANS) & 1ULL) == 0ULL) {
            break;
        }
        if (waited >= 20000U) {
            return MB_ETIMEDOUT;
        }
        d->delay_us(d->ctx, 100U);
        waited += 100U;
    }
    mb_pt_write64(r, MB_PT_REG_L2_PWRON, 1ULL);
    waited = 0U;
    for (;;) {
        if ((mb_pt_read64(r, MB_PT_REG_L2_READY) & 1ULL) == 1ULL) {
            return MB_OK;
        }
        if (waited >= 20000U) {
            return MB_ETIMEDOUT;
        }
        d->delay_us(d->ctx, 100U);
        waited += 100U;
    }
}

mb_errno_t mb_panthor_l2_power_down(const mb_panthor_regs_t *MB_NONNULL r,
                                    const mb_panthor_delay_t *MB_NONNULL d) {
    uint64_t mask = mb_pt_read64(r, MB_PT_REG_L2_PRESENT);
    uint32_t waited = 0U;
    for (;;) {
        if ((mb_pt_read64(r, MB_PT_REG_L2_PWRTRANS) & mask) == 0ULL) {
            break;
        }
        if (waited >= 20000U) {
            return MB_ETIMEDOUT;
        }
        d->delay_us(d->ctx, 100U);
        waited += 100U;
    }
    mb_pt_write64(r, MB_PT_REG_L2_PWROFF, mask);
    waited = 0U;
    for (;;) {
        if ((mb_pt_read64(r, MB_PT_REG_L2_PWRTRANS) & mask) == 0ULL) {
            return MB_OK;
        }
        if (waited >= 20000U) {
            return MB_ETIMEDOUT;
        }
        d->delay_us(d->ctx, 100U);
        waited += 100U;
    }
}

uint32_t mb_panthor_flush_cmd(mb_panthor_flush_t f) {
    uint32_t payload = (uint32_t)(f.l2 & 3U) | ((uint32_t)(f.lsc & 3U) << 4) |
                       ((uint32_t)(f.other & 3U) << 8);
    return MB_PT_CMD_FLUSH_CACHES | (payload << 8);
}

mb_errno_t mb_panthor_flush(const mb_panthor_regs_t *MB_NONNULL r,
                            const mb_panthor_delay_t *MB_NONNULL d, mb_panthor_flush_t f) {
    mb_pt_write32(r, MB_PT_REG_GPU_INT + MB_PT_INT_CLEAR, MB_PT_INT_CLEAN_CACHES_COMPLETED);
    mb_pt_write32(r, MB_PT_REG_GPU_CMD, mb_panthor_flush_cmd(f));
    uint32_t waited = 0U;
    for (;;) {
        if ((mb_pt_read32(r, MB_PT_REG_GPU_INT + MB_PT_INT_RAWSTAT) &
             MB_PT_INT_CLEAN_CACHES_COMPLETED) != 0U) {
            break;
        }
        if (waited >= 100000U) {
            return MB_ETIMEDOUT;
        }
        d->delay_us(d->ctx, 10U);
        waited += 10U;
    }
    mb_pt_write32(r, MB_PT_REG_GPU_INT + MB_PT_INT_CLEAR, MB_PT_INT_CLEAN_CACHES_COMPLETED);
    return MB_OK;
}

/* ---------------- 4-Level AArch64 Stage-1 LPAE GPU MMU ---------------- */

constexpr uint64_t LPAE_VALID_TABLE = 3ULL;
constexpr uint64_t LPAE_PAGE_DESC = 3ULL;
constexpr uint64_t LPAE_OA_MASK = 0x0000fffffffff000ULL;
constexpr uint64_t LPAE_AP1 = 1ULL << 6;
constexpr uint64_t LPAE_AP2 = 1ULL << 7;
constexpr uint64_t LPAE_AF = 1ULL << 10;
constexpr uint64_t LPAE_NG = 1ULL << 11;
constexpr uint64_t LPAE_PXN = 1ULL << 53;
constexpr uint64_t LPAE_UXN = 1ULL << 54;

uint64_t mb_panthor_mmu_page_desc(uint64_t pa, mb_panthor_map_t m) {
    uint64_t attr = m.cacheable ? 1ULL : 0ULL;
    uint64_t sh = m.cacheable ? 3ULL : 2ULL;
    uint64_t d = LPAE_PAGE_DESC | (attr << 2) | LPAE_AP1 | (sh << 8) | LPAE_AF | LPAE_NG |
                 (pa & LPAE_OA_MASK);
    if (m.read_only) {
        d |= LPAE_AP2;
    }
    if (m.no_exec) {
        d |= LPAE_PXN | LPAE_UXN;
    }
    return d;
}

uint32_t mb_panthor_mmu_levels(uint8_t va_bits) {
    if (va_bits <= 12U) {
        return 1U;
    }
    return ((uint32_t)(va_bits - 12U) + 8U) / 9U;
}

mb_errno_t mb_panthor_mmu_map(const mb_panthor_tables_t *MB_NONNULL t, uint64_t root,
                              uint8_t va_bits, uint64_t va, uint64_t pa, uint64_t len,
                              mb_panthor_map_t m) {
    if (((va | pa | len) & 0xfffULL) != 0ULL) {
        return MB_EINVAL;
    }
    if (va_bits < 21U || va_bits > 48U) {
        return MB_EINVAL;
    }
    uint64_t end = 0ULL;
    uint64_t limit = 1ULL << va_bits;
    if (ckd_add(&end, va, len) || end > limit) {
        return MB_EINVAL;
    }
    uint32_t n = mb_panthor_mmu_levels(va_bits);
    for (uint64_t off = 0ULL; off < len; off += 0x1000ULL) {
        uint64_t v = va + off;
        uint64_t table = root;
        for (uint32_t level = 4U - n; level < 3U; level++) {
            uint32_t shift = 39U - 9U * level;
            size_t idx = (size_t)((v >> shift) & 0x1ffULL);
            uint64_t d = t->read_desc(t->ctx, table, idx);
            if ((d & 3ULL) == LPAE_VALID_TABLE) {
                table = d & LPAE_OA_MASK;
            } else if (d == 0ULL) {
                uint64_t next = 0ULL;
                if (!t->alloc_table(t->ctx, &next)) {
                    return MB_ENOMEM;
                }
                t->write_desc(t->ctx, table, idx, next | LPAE_VALID_TABLE);
                table = next;
            } else {
                return MB_EINVAL;
            }
        }
        size_t l3_idx = (size_t)((v >> 12) & 0x1ffULL);
        if (t->read_desc(t->ctx, table, l3_idx) != 0ULL) {
            return MB_EEXIST;
        }
        t->write_desc(t->ctx, table, l3_idx, mb_panthor_mmu_page_desc(pa + off, m));
    }
    return MB_OK;
}

mb_errno_t mb_panthor_mmu_unmap(const mb_panthor_tables_t *MB_NONNULL t, uint64_t root,
                                uint8_t va_bits, uint64_t va, uint64_t len) {
    if (((va | len) & 0xfffULL) != 0ULL) {
        return MB_EINVAL;
    }
    if (va_bits < 21U || va_bits > 48U) {
        return MB_EINVAL;
    }
    uint64_t end = 0ULL;
    uint64_t limit = 1ULL << va_bits;
    if (ckd_add(&end, va, len) || end > limit) {
        return MB_EINVAL;
    }
    uint32_t n = mb_panthor_mmu_levels(va_bits);
    for (uint64_t off = 0ULL; off < len; off += 0x1000ULL) {
        uint64_t v = va + off;
        uint64_t table = root;
        bool present = true;
        for (uint32_t level = 4U - n; level < 3U; level++) {
            uint32_t shift = 39U - 9U * level;
            size_t idx = (size_t)((v >> shift) & 0x1ffULL);
            uint64_t d = t->read_desc(t->ctx, table, idx);
            if ((d & 3ULL) != LPAE_VALID_TABLE) {
                present = false;
                break;
            }
            table = d & LPAE_OA_MASK;
        }
        if (present) {
            t->write_desc(t->ctx, table, (size_t)((v >> 12) & 0x1ffULL), 0ULL);
        }
    }
    return MB_OK;
}

uint64_t mb_panthor_mmu_walk(const mb_panthor_tables_t *MB_NONNULL t, uint64_t root,
                             uint8_t va_bits, uint64_t va) {
    if (va_bits < 21U || va_bits > 48U || root == 0ULL) {
        return 0ULL;
    }
    uint32_t n = mb_panthor_mmu_levels(va_bits);
    uint64_t table = root;
    for (uint32_t level = 4U - n; level < 3U; level++) {
        uint32_t shift = 39U - 9U * level;
        uint64_t d = t->read_desc(t->ctx, table, (size_t)((va >> shift) & 0x1ffULL));
        if ((d & 3ULL) != LPAE_VALID_TABLE) {
            return 0ULL;
        }
        table = d & LPAE_OA_MASK;
    }
    return t->read_desc(t->ctx, table, (size_t)((va >> 12) & 0x1ffULL));
}

uint64_t mb_panthor_mmu_memattr(bool coherent) {
    return coherent ? 0x4c4c4c4c9c4c9f4cULL : 0x4c4c4c4c8c4c8f4cULL;
}

uint64_t mb_panthor_mmu_transcfg(uint8_t va_bits, bool coherent) {
    uint64_t ina = (va_bits <= 55U) ? (uint64_t)(55U - va_bits) : 7ULL;
    uint64_t sh = coherent ? 2ULL : 0ULL;
    return 6ULL | (ina << 6) | (2ULL << 24) | (sh << 28) | (1ULL << 30);
}

uint64_t mb_panthor_mmu_lockaddr(uint64_t start, uint64_t end) {
    if (end <= start) {
        return (start & ~0x7fffULL) | 14ULL;
    }
    uint64_t last = end - 1ULL;
    uint64_t diff = start ^ last;
    uint32_t h = (diff == 0ULL) ? 0U : (64U - (uint32_t)__builtin_clzll(diff));
    uint32_t w = (h > 15U ? h : 15U) - 1U;
    uint64_t mask = (w >= 63U) ? UINT64_MAX : ((1ULL << (w + 1U)) - 1ULL);
    uint64_t base = start & ~mask;
    return base | (uint64_t)w;
}

mb_errno_t mb_panthor_mmu_command(const mb_panthor_regs_t *MB_NONNULL r,
                                  const mb_panthor_delay_t *MB_NONNULL d, uint32_t slot,
                                  uint32_t cmd) {
    uint32_t st_reg = mb_panthor_mmu_as_reg(slot, MB_PT_AS_STATUS);
    for (uint32_t i = 0U; i < 10000U; i++) {
        if ((mb_pt_read32(r, st_reg) & 1U) == 0U) {
            break;
        }
        d->delay_us(d->ctx, 10U);
    }
    if ((mb_pt_read32(r, st_reg) & 1U) != 0U) {
        return MB_ETIMEDOUT;
    }
    mb_pt_write32(r, mb_panthor_mmu_as_reg(slot, MB_PT_AS_COMMAND), cmd);
    for (uint32_t i = 0U; i < 10000U; i++) {
        if ((mb_pt_read32(r, st_reg) & 1U) == 0U) {
            return MB_OK;
        }
        d->delay_us(d->ctx, 10U);
    }
    return ((mb_pt_read32(r, st_reg) & 1U) == 0U) ? MB_OK : MB_ETIMEDOUT;
}

mb_errno_t mb_panthor_mmu_enable(const mb_panthor_regs_t *MB_NONNULL r,
                                 const mb_panthor_delay_t *MB_NONNULL d, uint32_t slot,
                                 uint64_t root, uint64_t memattr, uint64_t transcfg) {
    uint32_t bit = 1U << slot;
    mb_pt_write32(r, MB_PT_REG_MMU_INT + MB_PT_INT_CLEAR, bit);
    uint32_t mask = mb_pt_read32(r, MB_PT_REG_MMU_INT + MB_PT_INT_MASK);
    mb_pt_write32(r, MB_PT_REG_MMU_INT + MB_PT_INT_MASK, mask | bit);
    mb_pt_write64(r, mb_panthor_mmu_as_reg(slot, MB_PT_AS_TRANSTAB), root);
    mb_pt_write64(r, mb_panthor_mmu_as_reg(slot, MB_PT_AS_MEMATTR), memattr);
    mb_pt_write64(r, mb_panthor_mmu_as_reg(slot, MB_PT_AS_TRANSCFG), transcfg);
    return mb_panthor_mmu_command(r, d, slot, MB_PT_AS_CMD_UPDATE);
}

mb_errno_t mb_panthor_mmu_disable(const mb_panthor_regs_t *MB_NONNULL r,
                                  const mb_panthor_delay_t *MB_NONNULL d, uint32_t slot) {
    uint32_t mask = mb_pt_read32(r, MB_PT_REG_MMU_INT + MB_PT_INT_MASK);
    mb_pt_write32(r, MB_PT_REG_MMU_INT + MB_PT_INT_MASK, mask & ~(1U << slot));
    mb_pt_write64(r, mb_panthor_mmu_as_reg(slot, MB_PT_AS_TRANSTAB), 0ULL);
    mb_pt_write64(r, mb_panthor_mmu_as_reg(slot, MB_PT_AS_MEMATTR), 0ULL);
    mb_pt_write64(r, mb_panthor_mmu_as_reg(slot, MB_PT_AS_TRANSCFG), 1ULL);
    return mb_panthor_mmu_command(r, d, slot, MB_PT_AS_CMD_UPDATE);
}

mb_errno_t mb_panthor_mmu_lock(const mb_panthor_regs_t *MB_NONNULL r,
                               const mb_panthor_delay_t *MB_NONNULL d, uint32_t slot,
                               uint64_t start, uint64_t end) {
    mb_pt_write64(r, mb_panthor_mmu_as_reg(slot, MB_PT_AS_LOCKADDR),
                  mb_panthor_mmu_lockaddr(start, end));
    return mb_panthor_mmu_command(r, d, slot, MB_PT_AS_CMD_LOCK);
}

/* ---------------- Firmware Binary Image Parser ---------------- */

constexpr size_t FW_HDR_SIZE = 0x14U;
constexpr uint32_t FW_FLAGS_KNOWN = MB_PT_FW_FLAG_RD | MB_PT_FW_FLAG_WR | MB_PT_FW_FLAG_EX |
                                    (3U << 3) | MB_PT_FW_FLAG_PROT | MB_PT_FW_FLAG_SHARED |
                                    MB_PT_FW_FLAG_ZERO;

size_t mb_panthor_fw_path(uint8_t arch_major, uint8_t arch_minor, char *MB_NONNULL out,
                          size_t cap) {
    if (cap == 0U) {
        return 0U;
    }
    const char *prefix = "arm/mali/arch";
    const char *suffix = "/mali_csffw.bin";
    size_t pos = 0U;
    for (size_t i = 0U; prefix[i] != '\0' && pos + 1U < cap; i++) {
        out[pos++] = prefix[i];
    }
    char num[8];
    size_t n = 0U;
    uint32_t v = arch_major;
    if (v == 0U) {
        num[n++] = '0';
    } else {
        while (v > 0U && n < sizeof(num)) {
            num[n++] = (char)('0' + (v % 10U));
            v /= 10U;
        }
    }
    while (n > 0U && pos + 1U < cap) {
        out[pos++] = num[--n];
    }
    if (pos + 1U < cap) {
        out[pos++] = '.';
    }
    v = arch_minor;
    if (v == 0U) {
        num[n++] = '0';
    } else {
        while (v > 0U && n < sizeof(num)) {
            num[n++] = (char)('0' + (v % 10U));
            v /= 10U;
        }
    }
    while (n > 0U && pos + 1U < cap) {
        out[pos++] = num[--n];
    }
    for (size_t i = 0U; suffix[i] != '\0' && pos + 1U < cap; i++) {
        out[pos++] = suffix[i];
    }
    out[pos] = '\0';
    return pos;
}

mb_errno_t mb_panthor_fw_parse(const uint8_t *MB_NONNULL data, size_t len,
                               mb_panthor_fw_image_t *MB_NONNULL out) {
    memset(out, 0, sizeof(*out));
    if (len < FW_HDR_SIZE) {
        return MB_EINVAL;
    }
    if (rd_le32(data) != MB_PT_FW_MAGIC) {
        return MB_ENOEXEC;
    }
    if (data[5] != 0U) { /* header major version must be 0 */
        return MB_ENOEXEC;
    }
    uint32_t img_size = rd_le32(data + 0x10U);
    if (img_size < FW_HDR_SIZE || (size_t)img_size > len) {
        return MB_EINVAL;
    }
    out->version_hash = rd_le32(data + 0x08U);

    size_t at = FW_HDR_SIZE;
    while (at < (size_t)img_size) {
        if (at + 4U > (size_t)img_size) {
            return MB_EINVAL;
        }
        uint32_t hdr = rd_le32(data + at);
        uint8_t ty = (uint8_t)(hdr & 0xffU);
        size_t elen = (size_t)((hdr >> 8) & 0xffU);
        bool optional = (hdr & (1U << 31)) != 0U;
        if (elen < 4U || (elen % 4U) != 0U || at + elen > (size_t)img_size) {
            return MB_EINVAL;
        }
        const uint8_t *p = data + at + 4U;
        size_t plen = elen - 4U;
        if (ty == 0U) {
            if (plen < 20U) {
                return MB_EINVAL;
            }
            mb_panthor_fw_section_t s = {
                .flags = rd_le32(p + 0U),
                .va_start = rd_le32(p + 4U),
                .va_end = rd_le32(p + 8U),
                .data_start = rd_le32(p + 12U),
                .data_end = rd_le32(p + 16U),
            };
            if (s.data_end < s.data_start || s.va_end < s.va_start || (size_t)s.data_end > len) {
                return MB_EINVAL;
            }
            if ((s.va_start % MB_PT_FW_PAGE) != 0U || (s.va_end % MB_PT_FW_PAGE) != 0U) {
                return MB_EINVAL;
            }
            if ((s.flags & ~FW_FLAGS_KNOWN) != 0U) {
                return MB_EINVAL;
            }
            if ((s.flags & MB_PT_FW_FLAG_PROT) != 0U) {
                out->skipped_protected++;
            } else {
                if (s.va_start == MB_PT_FW_SHARED_VA && (s.flags & MB_PT_FW_FLAG_SHARED) == 0U) {
                    return MB_EINVAL;
                }
                if ((s.data_end - s.data_start) > (s.va_end - s.va_start)) {
                    return MB_EINVAL;
                }
                if (s.va_end != s.va_start) {
                    if (out->count >= MB_PT_FW_MAX_SECTIONS) {
                        return MB_ENOSPC;
                    }
                    out->sections[out->count++] = s;
                }
            }
        } else if (ty >= 1U && ty <= 4U) {
            /* Metadata entries: ignored */
        } else if (ty == 6U) {
            /* Build info: never fatal */
            if (plen >= 8U) {
                uint32_t bs = rd_le32(p + 0U);
                uint32_t bl = rd_le32(p + 4U);
                size_t bend = 0U;
                if (!ckd_add(&bend, (size_t)bs, (size_t)bl) && bend <= len && bl > 9U &&
                    memcmp(data + bs, "git_sha: ", 9U) == 0 && data[bend - 1U] == 0U) {
                    out->has_git_sha = true;
                    out->git_sha_start = (size_t)bs + 9U;
                    out->git_sha_end = bend - 1U;
                }
            }
        } else if (!optional) {
            return MB_ENOEXEC;
        }
        at += elen;
    }

    size_t shared_cnt = 0U;
    for (size_t i = 0U; i < out->count; i++) {
        if (out->sections[i].va_start == MB_PT_FW_SHARED_VA) {
            out->shared_idx = i;
            shared_cnt++;
        }
    }
    if (shared_cnt != 1U) {
        return MB_ENOEXEC;
    }
    return MB_OK;
}

size_t mb_panthor_fw_build_synth(uint8_t *MB_NONNULL out, size_t cap) {
    /*
     * Build a spec-valid mali_csffw.bin image with:
     *   - 1 executable text section at 0x00000000 (4 KiB)
     *   - 1 shared interface section at 0x04000000 (256 KiB, FLAG_SHARED | RD | WR)
     *   - 1 protected section (skipped by parser, matching real Mali images)
     *   - 1 type-6 build-info entry ("git_sha: modernbsd-sim-3.13\0")
     */
    const char sha[] = "git_sha: modernbsd-sim-3.13";
    constexpr size_t sha_len = sizeof(sha);
    constexpr size_t ent0 = 24U;
    constexpr size_t ent1 = 24U;
    constexpr size_t ent2 = 24U;
    constexpr size_t ent3 = 12U;
    constexpr size_t img_size = FW_HDR_SIZE + ent0 + ent1 + ent2 + ent3;
    constexpr size_t total = img_size + sha_len;
    if (cap < total) {
        return 0U;
    }
    memset(out, 0, total);
    wr_le32(out + 0x00U, MB_PT_FW_MAGIC);
    out[4] = 0U;
    out[5] = 0U;
    wr_le32(out + 0x08U, 0x030d0000U); /* 3.13.0 */
    wr_le32(out + 0x10U, (uint32_t)img_size);

    size_t at = FW_HDR_SIZE;
    /* Section 0: MCU text */
    wr_le32(out + at + 0U, (0U) | ((uint32_t)ent0 << 8));
    wr_le32(out + at + 4U, MB_PT_FW_FLAG_RD | MB_PT_FW_FLAG_EX | (1U << 3));
    wr_le32(out + at + 8U, 0x00000000U);
    wr_le32(out + at + 12U, 0x00001000U);
    wr_le32(out + at + 16U, 0U);
    wr_le32(out + at + 20U, 0U);
    at += ent0;

    /* Section 1: Shared interface section at 0x04000000 (128 KiB) */
    wr_le32(out + at + 0U, (0U) | ((uint32_t)ent1 << 8));
    wr_le32(out + at + 4U,
            MB_PT_FW_FLAG_RD | MB_PT_FW_FLAG_WR | MB_PT_FW_FLAG_SHARED | MB_PT_FW_FLAG_ZERO);
    wr_le32(out + at + 8U, MB_PT_FW_SHARED_VA);
    wr_le32(out + at + 12U, MB_PT_FW_SHARED_VA + 0x20000U);
    wr_le32(out + at + 16U, 0U);
    wr_le32(out + at + 20U, 0U);
    at += ent1;

    /* Section 2: Protected section (must be skipped cleanly) */
    wr_le32(out + at + 0U, (0U) | ((uint32_t)ent2 << 8));
    wr_le32(out + at + 4U, MB_PT_FW_FLAG_RD | MB_PT_FW_FLAG_PROT);
    wr_le32(out + at + 8U, 0x00100000U);
    wr_le32(out + at + 12U, 0x00101000U);
    wr_le32(out + at + 16U, 0U);
    wr_le32(out + at + 20U, 0U);
    at += ent2;

    /* Entry 3: Build info (type 6) */
    wr_le32(out + at + 0U, (6U) | ((uint32_t)ent3 << 8));
    wr_le32(out + at + 4U, (uint32_t)img_size);
    wr_le32(out + at + 8U, (uint32_t)sha_len);
    memcpy(out + img_size, sha, sha_len);
    return total;
}

/* ---------------- CSF Ring Job Builder ---------------- */

void mb_panthor_ring_build_job(uint32_t work_regs, uint32_t scoreboards, uint64_t stream_va,
                               uint32_t stream_size, uint64_t sync_va, uint32_t flush_id,
                               uint64_t out_words[MB_NONNULL static MB_PT_RING_JOB_WORDS]) {
    memset(out_words, 0, sizeof(uint64_t) * MB_PT_RING_JOB_WORDS);
    uint8_t ra = (uint8_t)((work_regs >= 4U ? work_regs - 4U : 0U) & 0xffU);
    uint8_t rv = (uint8_t)(ra + 2U);
    uint16_t all_sb = (scoreboards >= 16U) ? 0xffffU : (uint16_t)((1U << scoreboards) - 1U);

    out_words[0] = mb_pt_cs_mov32(rv, flush_id);
    out_words[1] = mb_pt_cs_flush_cache2(rv);
    out_words[2] = mb_pt_cs_mov48(ra, stream_va);
    out_words[3] = mb_pt_cs_mov32(rv, stream_size);
    out_words[4] = mb_pt_cs_wait(1U);
    out_words[5] = mb_pt_cs_call(ra, rv);
    out_words[6] = mb_pt_cs_mov48(ra, sync_va);
    out_words[7] = mb_pt_cs_mov48(rv, 1ULL);
    out_words[8] = mb_pt_cs_wait(all_sb);
    out_words[9] = mb_pt_cs_sync_add64(ra, rv);
    out_words[10] = mb_pt_cs_error_barrier();
}

/* ---------------- CSF Shared Firmware Interface ---------------- */

constexpr size_t CSF_GLB_INPUT_SIZE = 0x84U;
constexpr size_t CSF_GLB_OUTPUT_SIZE = 0x1cU;
constexpr size_t CSF_CSG_INPUT_SIZE = 0x58U;
constexpr size_t CSF_CSG_OUTPUT_SIZE = 0x20U;
constexpr size_t CSF_CS_INPUT_SIZE = 0x58U;
constexpr size_t CSF_CS_OUTPUT_SIZE = 0xd8U;

constexpr size_t CSF_GLB_REQ = 0x00U;
constexpr size_t CSF_GLB_ACK_IRQ_MASK = 0x04U;
constexpr size_t CSF_GLB_DB_REQ = 0x08U;
constexpr size_t CSF_GLB_PROGRESS_TIMER = 0x10U;
constexpr size_t CSF_GLB_PWROFF_TIMER = 0x14U;
constexpr size_t CSF_GLB_ALLOC_EN = 0x18U;
constexpr size_t CSF_GLB_IDLE_TIMER = 0x80U;
constexpr size_t CSF_GLB_ACK = 0x00U;
constexpr size_t CSF_GLB_DB_ACK = 0x08U;
constexpr size_t CSF_GLB_HALT_STATUS = 0x10U;

static mb_errno_t csf_check_block(const mb_panthor_shared_t *MB_NONNULL s, size_t off,
                                  size_t size) {
    size_t end = 0U;
    if ((off % 4U) != 0U || ckd_add(&end, off, size) || end > s->len) {
        return MB_EINVAL;
    }
    return MB_OK;
}

static mb_errno_t csf_resolve(const mb_panthor_shared_t *MB_NONNULL s, uint32_t va, size_t size,
                              size_t *MB_NONNULL out_off) {
    if (va < MB_PT_FW_SHARED_VA) {
        return MB_EINVAL;
    }
    size_t off = (size_t)(va - MB_PT_FW_SHARED_VA);
    mb_errno_t err = csf_check_block(s, off, size);
    if (mb_is_err(err)) {
        return err;
    }
    *out_off = off;
    return MB_OK;
}

mb_errno_t mb_panthor_csf_discover(const mb_panthor_shared_t *MB_NONNULL s,
                                   mb_panthor_csf_iface_t *MB_NONNULL out) {
    memset(out, 0, sizeof(*out));
    mb_errno_t err = csf_check_block(s, 0U, 0x20U);
    if (mb_is_err(err)) {
        return err;
    }
    uint32_t vw = s->read32(s->ctx, 0U);
    if (vw == 0U) {
        return MB_EINVAL;
    }
    mb_panthor_csf_ver_t ver = {
        .major = (uint8_t)(vw >> 24),
        .minor = (uint8_t)((vw >> 16) & 0xffU),
        .patch = (uint16_t)(vw & 0xffffU),
    };
    size_t glb_in = 0U;
    size_t glb_out = 0U;
    err = csf_resolve(s, s->read32(s->ctx, 0x08U), CSF_GLB_INPUT_SIZE, &glb_in);
    if (mb_is_err(err)) {
        return err;
    }
    err = csf_resolve(s, s->read32(s->ctx, 0x0cU), CSF_GLB_OUTPUT_SIZE, &glb_out);
    if (mb_is_err(err)) {
        return err;
    }
    uint32_t groups = s->read32(s->ctx, 0x10U);
    uint32_t group_stride = s->read32(s->ctx, 0x14U);
    if (groups < 3U || groups > 31U) {
        return MB_EINVAL;
    }
    uint32_t instr_feat =
        (ver.major > 1U || (ver.major == 1U && ver.minor >= 1U)) ? s->read32(s->ctx, 0x1cU) : 0U;

    bool have_first = false;
    bool have_cs_feat = false;
    uint32_t csg_feat = 0U, susp_sz = 0U, protm_sz = 0U, streams = 0U, stream_stride = 0U;
    uint32_t cs_feat = 0U;

    for (uint32_t g = 0U; g < groups; g++) {
        size_t g_off = 0U;
        size_t base = 0U;
        if (ckd_mul(&g_off, (size_t)g, (size_t)group_stride) || ckd_add(&base, 0x1000U, g_off)) {
            return MB_EINVAL;
        }
        err = csf_check_block(s, base, 0x1cU);
        if (mb_is_err(err)) {
            return err;
        }
        uint32_t gf = s->read32(s->ctx, base + 0x00U);
        size_t dummy = 0U;
        err = csf_resolve(s, s->read32(s->ctx, base + 0x04U), CSF_CSG_INPUT_SIZE, &dummy);
        if (mb_is_err(err)) {
            return err;
        }
        err = csf_resolve(s, s->read32(s->ctx, base + 0x08U), CSF_CSG_OUTPUT_SIZE, &dummy);
        if (mb_is_err(err)) {
            return err;
        }
        uint32_t gs = s->read32(s->ctx, base + 0x0cU);
        uint32_t gp = s->read32(s->ctx, base + 0x10U);
        uint32_t gn = s->read32(s->ctx, base + 0x14U);
        uint32_t gst = s->read32(s->ctx, base + 0x18U);
        if (gn < 8U || gn > 32U) {
            return MB_EINVAL;
        }
        if (!have_first) {
            have_first = true;
            csg_feat = gf;
            susp_sz = gs;
            protm_sz = gp;
            streams = gn;
            stream_stride = gst;
        } else if (csg_feat != gf || susp_sz != gs || protm_sz != gp || streams != gn) {
            return MB_EINVAL;
        }
        for (uint32_t k = 0U; k < gn; k++) {
            size_t k_off = 0U;
            size_t cs_base = 0U;
            if (ckd_mul(&k_off, (size_t)k, (size_t)gst) ||
                ckd_add(&cs_base, base + 0x40U, k_off)) {
                return MB_EINVAL;
            }
            err = csf_check_block(s, cs_base, 0x0cU);
            if (mb_is_err(err)) {
                return err;
            }
            err = csf_resolve(s, s->read32(s->ctx, cs_base + 0x04U), CSF_CS_INPUT_SIZE, &dummy);
            if (mb_is_err(err)) {
                return err;
            }
            err = csf_resolve(s, s->read32(s->ctx, cs_base + 0x08U), CSF_CS_OUTPUT_SIZE, &dummy);
            if (mb_is_err(err)) {
                return err;
            }
            uint32_t cf = s->read32(s->ctx, cs_base);
            if (!have_cs_feat) {
                have_cs_feat = true;
                cs_feat = cf;
            } else if (cs_feat != cf) {
                return MB_EINVAL;
            }
        }
    }
    if (!have_first || !have_cs_feat) {
        return MB_EINVAL;
    }

    out->version = ver;
    out->features = s->read32(s->ctx, 0x04U);
    out->instr_features = instr_feat;
    out->glb_input = glb_in;
    out->glb_output = glb_out;
    out->groups = groups;
    out->group_stride = group_stride;
    out->csg_features = csg_feat;
    out->suspend_size = susp_sz;
    out->protm_suspend_size = protm_sz;
    out->streams = streams;
    out->stream_stride = stream_stride;
    out->cs_features = cs_feat;
    return MB_OK;
}

uint32_t mb_panthor_csf_timer(uint64_t us, uint64_t core_hz) {
    if (core_hz == 0ULL) {
        return UINT32_MAX;
    }
    constexpr uint64_t denom = 1000000ULL * 1024ULL;
    uint64_t prod = 0ULL;
    if (ckd_mul(&prod, us, core_hz)) {
        return UINT32_MAX;
    }
    uint64_t v = (prod + denom - 1ULL) / denom;
    if (v > 0x7fffffffULL) {
        v = 0x7fffffffULL;
    }
    return (uint32_t)v | (1U << 31);
}

void mb_panthor_csf_configure(const mb_panthor_shared_t *MB_NONNULL s,
                              const mb_panthor_csf_iface_t *MB_NONNULL i, uint64_t shader_present,
                              uint64_t core_hz) {
    /* 30-minute shader power-off timer avoids Sky1 FW fatal timer bug (docs/lld/panthor.md). */
    constexpr uint64_t shaders_off_us = 30ULL * 60ULL * 1000000ULL;
    size_t in = i->glb_input;
    uint32_t ack = s->read32(s->ctx, i->glb_output + CSF_GLB_ACK);
    s->write32(s->ctx, in + CSF_GLB_ALLOC_EN, (uint32_t)(shader_present & 0xffffffffULL));
    s->write32(s->ctx, in + CSF_GLB_ALLOC_EN + 4U, (uint32_t)(shader_present >> 32));
    s->write32(s->ctx, in + CSF_GLB_PWROFF_TIMER, mb_panthor_csf_timer(shaders_off_us, core_hz));
    s->write32(s->ctx, in + CSF_GLB_PROGRESS_TIMER, 2560000U);
    s->write32(s->ctx, in + CSF_GLB_IDLE_TIMER, mb_panthor_csf_timer(800ULL, core_hz));
    uint32_t mask = mb_pt_csf_has_state_field(i->version) ? 0x0400750eU : 0x0400050eU;
    s->write32(s->ctx, in + CSF_GLB_ACK_IRQ_MASK, mask);
    uint32_t req = s->read32(s->ctx, in + CSF_GLB_REQ) | MB_PT_GLB_REQ_IDLE_EN |
                   MB_PT_GLB_REQ_COUNTER_EN;
    req = (req & ~MB_PT_GLB_CONFIG_BITS) | ((~ack) & MB_PT_GLB_CONFIG_BITS);
    s->write32(s->ctx, in + CSF_GLB_REQ, req);
}

void mb_panthor_csf_ping(const mb_panthor_shared_t *MB_NONNULL s,
                         const mb_panthor_csf_iface_t *MB_NONNULL i) {
    uint32_t ack = s->read32(s->ctx, i->glb_output + CSF_GLB_ACK);
    uint32_t req = s->read32(s->ctx, i->glb_input + CSF_GLB_REQ);
    s->write32(s->ctx, i->glb_input + CSF_GLB_REQ,
               (req & ~MB_PT_GLB_REQ_PING) | ((~ack) & MB_PT_GLB_REQ_PING));
}

uint32_t mb_panthor_csf_halt_status(const mb_panthor_shared_t *MB_NONNULL s,
                                    const mb_panthor_csf_iface_t *MB_NONNULL i) {
    return s->read32(s->ctx, i->glb_output + CSF_GLB_HALT_STATUS);
}

void mb_panthor_csf_request_halt(const mb_panthor_shared_t *MB_NONNULL s,
                                 const mb_panthor_csf_iface_t *MB_NONNULL i) {
    if (mb_pt_csf_has_state_field(i->version)) {
        mb_panthor_csf_set_field(s, i->glb_input + CSF_GLB_REQ, MB_PT_GLB_REQ_STATE_MASK,
                                 MB_PT_GLB_REQ_STATE_HALT);
    } else {
        mb_panthor_csf_set_field(s, i->glb_input + CSF_GLB_REQ, MB_PT_GLB_REQ_HALT,
                                 MB_PT_GLB_REQ_HALT);
    }
}

bool mb_panthor_csf_halted(const mb_panthor_shared_t *MB_NONNULL s,
                           const mb_panthor_csf_iface_t *MB_NONNULL i, uint32_t mcu_status) {
    if (mcu_status != MB_PT_MCU_STATUS_HALTED) {
        return false;
    }
    if (!mb_pt_csf_has_state_field(i->version)) {
        return true;
    }
    return (s->read32(s->ctx, i->glb_output + CSF_GLB_ACK) & MB_PT_GLB_REQ_STATE_MASK) ==
           MB_PT_GLB_REQ_STATE_HALT;
}

bool mb_panthor_csf_acked(const mb_panthor_shared_t *MB_NONNULL s,
                          const mb_panthor_csf_iface_t *MB_NONNULL i, uint32_t bits) {
    uint32_t req = s->read32(s->ctx, i->glb_input + CSF_GLB_REQ);
    uint32_t ack = s->read32(s->ctx, i->glb_output + CSF_GLB_ACK);
    return ((req ^ ack) & bits) == 0U;
}

void mb_panthor_csf_toggle(const mb_panthor_shared_t *MB_NONNULL s, size_t req_off, size_t ack_off,
                           uint32_t mask) {
    uint32_t r = s->read32(s->ctx, req_off);
    uint32_t a = s->read32(s->ctx, ack_off);
    s->write32(s->ctx, req_off, ((~a) & mask) | (r & ~mask));
}

void mb_panthor_csf_set_field(const mb_panthor_shared_t *MB_NONNULL s, size_t req_off,
                              uint32_t mask, uint32_t val) {
    uint32_t r = s->read32(s->ctx, req_off);
    s->write32(s->ctx, req_off, (val & mask) | (r & ~mask));
}

void mb_panthor_csf_ack_events(const mb_panthor_shared_t *MB_NONNULL s, size_t req_off,
                               size_t ack_off, uint32_t mask) {
    uint32_t r = s->read32(s->ctx, req_off);
    uint32_t a = s->read32(s->ctx, ack_off);
    s->write32(s->ctx, req_off, (a & mask) | (r & ~mask));
}

uint32_t mb_panthor_csf_events(const mb_panthor_shared_t *MB_NONNULL s, size_t req_off,
                               size_t ack_off, uint32_t mask) {
    return (s->read32(s->ctx, req_off) ^ s->read32(s->ctx, ack_off)) & mask;
}

void mb_panthor_csf_ring_group(const mb_panthor_shared_t *MB_NONNULL s,
                               const mb_panthor_csf_iface_t *MB_NONNULL i, uint32_t g) {
    mb_panthor_csf_toggle(s, i->glb_input + CSF_GLB_DB_REQ, i->glb_output + CSF_GLB_DB_ACK,
                          1U << g);
}

bool mb_panthor_csf_ack_global_idle(const mb_panthor_shared_t *MB_NONNULL s,
                                    const mb_panthor_csf_iface_t *MB_NONNULL i) {
    size_t req = i->glb_input + CSF_GLB_REQ;
    size_t ack = i->glb_output + CSF_GLB_ACK;
    if (mb_panthor_csf_events(s, req, ack, MB_PT_GLB_IDLE) == 0U) {
        return false;
    }
    mb_panthor_csf_ack_events(s, req, ack, MB_PT_GLB_IDLE);
    return true;
}

mb_errno_t mb_panthor_csf_csg(const mb_panthor_shared_t *MB_NONNULL s,
                              const mb_panthor_csf_iface_t *MB_NONNULL i, uint32_t g,
                              mb_panthor_csf_blocks_t *MB_NONNULL out) {
    if (g >= i->groups) {
        return MB_EINVAL;
    }
    size_t base = 0x1000U + (size_t)g * (size_t)i->group_stride;
    mb_errno_t err = csf_check_block(s, base, 0x1cU);
    if (mb_is_err(err)) {
        return err;
    }
    err = csf_resolve(s, s->read32(s->ctx, base + 0x04U), CSF_CSG_INPUT_SIZE, &out->input);
    if (mb_is_err(err)) {
        return err;
    }
    return csf_resolve(s, s->read32(s->ctx, base + 0x08U), CSF_CSG_OUTPUT_SIZE, &out->output);
}

mb_errno_t mb_panthor_csf_cs(const mb_panthor_shared_t *MB_NONNULL s,
                             const mb_panthor_csf_iface_t *MB_NONNULL i, uint32_t g, uint32_t j,
                             mb_panthor_csf_blocks_t *MB_NONNULL out) {
    if (g >= i->groups || j >= i->streams) {
        return MB_EINVAL;
    }
    size_t base = 0x1000U + (size_t)g * (size_t)i->group_stride + 0x40U +
                  (size_t)j * (size_t)i->stream_stride;
    mb_errno_t err = csf_check_block(s, base, 0x0cU);
    if (mb_is_err(err)) {
        return err;
    }
    err = csf_resolve(s, s->read32(s->ctx, base + 0x04U), CSF_CS_INPUT_SIZE, &out->input);
    if (mb_is_err(err)) {
        return err;
    }
    return csf_resolve(s, s->read32(s->ctx, base + 0x08U), CSF_CS_OUTPUT_SIZE, &out->output);
}

uint64_t mb_panthor_csf_read64(const mb_panthor_shared_t *MB_NONNULL s, size_t off) {
    uint32_t lo = s->read32(s->ctx, off);
    uint32_t hi = s->read32(s->ctx, off + 4U);
    return (uint64_t)lo | ((uint64_t)hi << 32);
}

void mb_panthor_csf_write64(const mb_panthor_shared_t *MB_NONNULL s, size_t off, uint64_t v) {
    s->write32(s->ctx, off, (uint32_t)(v & 0xffffffffULL));
    s->write32(s->ctx, off + 4U, (uint32_t)(v >> 32));
}

void mb_panthor_csf_program_stream(const mb_panthor_shared_t *MB_NONNULL s,
                                   const mb_panthor_csf_blocks_t *MB_NONNULL cs,
                                   const mb_panthor_csf_stream_t *MB_NONNULL st) {
    mb_panthor_csf_write64(s, cs->input + MB_PT_CS_BASE, st->ring);
    s->write32(s->ctx, cs->input + MB_PT_CS_SIZE, st->ring_size);
    mb_panthor_csf_write64(s, cs->input + MB_PT_CS_USER_INPUT, st->user_input);
    mb_panthor_csf_write64(s, cs->input + MB_PT_CS_USER_OUTPUT, st->user_output);
    s->write32(s->ctx, cs->input + MB_PT_CS_CONFIG,
               ((uint32_t)st->priority & 0xfU) | ((uint32_t)st->doorbell << 8));
    s->write32(s->ctx, cs->input + MB_PT_CS_ACK_IRQ_MASK, UINT32_MAX);
    mb_panthor_csf_set_field(s, cs->input + MB_PT_CS_REQ, 0x507U, 0x501U);
}

void mb_panthor_csf_stop_stream(const mb_panthor_shared_t *MB_NONNULL s,
                                const mb_panthor_csf_blocks_t *MB_NONNULL cs) {
    mb_panthor_csf_set_field(s, cs->input + MB_PT_CS_REQ, 7U, 0U);
}

uint32_t mb_panthor_csf_endpoint(const mb_panthor_csf_group_t *MB_NONNULL g) {
    return (uint32_t)g->max_compute | ((uint32_t)g->max_fragment << 8) |
           (((uint32_t)g->max_tiler & 0xfU) << 16) | (((uint32_t)g->priority & 0xfU) << 28);
}

static void write_csg_endpoint(const mb_panthor_shared_t *MB_NONNULL s,
                               const mb_panthor_csf_iface_t *MB_NONNULL i,
                               const mb_panthor_csf_blocks_t *MB_NONNULL csg,
                               const mb_panthor_csf_group_t *MB_NONNULL g) {
    uint32_t ep = mb_panthor_csf_endpoint(g);
    if (i->version.major >= 4U) {
        mb_panthor_csf_write64(s, csg->input + MB_PT_CSG_EP_REQ_64, (uint64_t)ep);
    } else {
        s->write32(s->ctx, csg->input + MB_PT_CSG_EP_REQ, ep);
    }
}

void mb_panthor_csf_start_group(const mb_panthor_shared_t *MB_NONNULL s,
                                const mb_panthor_csf_iface_t *MB_NONNULL i,
                                const mb_panthor_csf_blocks_t *MB_NONNULL csg,
                                const mb_panthor_csf_group_t *MB_NONNULL g, uint32_t streams,
                                uint32_t state) {
    mb_panthor_csf_write64(s, csg->input + MB_PT_CSG_ALLOW_COMPUTE, g->compute);
    mb_panthor_csf_write64(s, csg->input + MB_PT_CSG_ALLOW_FRAGMENT, g->fragment);
    s->write32(s->ctx, csg->input + MB_PT_CSG_ALLOW_OTHER, g->tiler);
    write_csg_endpoint(s, i, csg, g);
    s->write32(s->ctx, csg->input + MB_PT_CSG_CONFIG, g->as_slot);
    mb_panthor_csf_write64(s, csg->input + MB_PT_CSG_SUSPEND_BUF, g->suspend);
    mb_panthor_csf_write64(s, csg->input + MB_PT_CSG_PROTM_SUSPEND_BUF, g->protm_suspend);
    s->write32(s->ctx, csg->input + MB_PT_CSG_ACK_IRQ_MASK, UINT32_MAX);
    mb_panthor_csf_toggle(s, csg->input + MB_PT_CSG_DB_REQ, csg->output + MB_PT_CSG_DB_ACK,
                          streams);
    mb_panthor_csf_set_field(s, csg->input + MB_PT_CSG_REQ, MB_PT_CSG_STATE_MASK, state);
    mb_panthor_csf_toggle(s, csg->input + MB_PT_CSG_REQ, csg->output + MB_PT_CSG_ACK,
                          MB_PT_CSG_ENDPOINT_CONFIG);
}

void mb_panthor_csf_set_priority(const mb_panthor_shared_t *MB_NONNULL s,
                                 const mb_panthor_csf_iface_t *MB_NONNULL i,
                                 const mb_panthor_csf_blocks_t *MB_NONNULL csg,
                                 const mb_panthor_csf_group_t *MB_NONNULL g) {
    write_csg_endpoint(s, i, csg, g);
    mb_panthor_csf_toggle(s, csg->input + MB_PT_CSG_REQ, csg->output + MB_PT_CSG_ACK,
                          MB_PT_CSG_ENDPOINT_CONFIG);
}

void mb_panthor_csf_stop_group(const mb_panthor_shared_t *MB_NONNULL s,
                               const mb_panthor_csf_blocks_t *MB_NONNULL csg, uint32_t state) {
    mb_panthor_csf_set_field(s, csg->input + MB_PT_CSG_REQ, MB_PT_CSG_STATE_MASK, state);
}

bool mb_panthor_csf_csg_acked(const mb_panthor_shared_t *MB_NONNULL s,
                              const mb_panthor_csf_blocks_t *MB_NONNULL csg, uint32_t mask) {
    uint32_t req = s->read32(s->ctx, csg->input + MB_PT_CSG_REQ);
    uint32_t ack = s->read32(s->ctx, csg->output + MB_PT_CSG_ACK);
    return ((req ^ ack) & (MB_PT_CSG_STATE_MASK | mask)) == 0U;
}

uint32_t mb_panthor_csf_csg_state(const mb_panthor_shared_t *MB_NONNULL s,
                                  const mb_panthor_csf_blocks_t *MB_NONNULL csg) {
    return s->read32(s->ctx, csg->output + MB_PT_CSG_ACK) & MB_PT_CSG_STATE_MASK;
}

/* ---------------- 10 ms Turn Scheduler & 5 s Job Watchdog ---------------- */

static void sort_by_csg_desc(uint8_t *MB_NONNULL arr, size_t n,
                             const mb_panthor_plan_entry_t *MB_NONNULL entries) {
    for (size_t i = 1U; i < n; i++) {
        uint8_t key = arr[i];
        uint8_t kcsg = entries[key].csg;
        size_t j = i;
        while (j > 0U && entries[arr[j - 1U]].csg < kcsg) {
            arr[j] = arr[j - 1U];
            j--;
        }
        arr[j] = key;
    }
}

static void sort_by_ran_asc(uint8_t *MB_NONNULL arr, size_t n,
                            const mb_panthor_plan_entry_t *MB_NONNULL entries) {
    for (size_t i = 1U; i < n; i++) {
        uint8_t key = arr[i];
        uint64_t kran = entries[key].ran;
        size_t j = i;
        while (j > 0U && entries[arr[j - 1U]].ran > kran) {
            arr[j] = arr[j - 1U];
            j--;
        }
        arr[j] = key;
    }
}

void mb_panthor_plan(const mb_panthor_plan_entry_t *MB_NONNULL entries, size_t count,
                     mb_panthor_plan_room_t room, uint64_t now_ns, bool full_tick, bool due,
                     mb_panthor_plan_out_t *MB_NONNULL out) {
    memset(out, 0, sizeof(*out));
    if (count > MB_PT_PLAN_MAX_ENTRIES) {
        count = MB_PT_PLAN_MAX_ENTRIES;
    }
    if (room.slots > MB_PT_PLAN_MAX_SLOTS) {
        room.slots = MB_PT_PLAN_MAX_SLOTS;
    }

    uint8_t wanted[MB_PT_PLAN_MAX_ENTRIES];
    size_t wn = 0U;

    for (int user = 3; user >= 0; user--) {
        uint8_t idle[MB_PT_PLAN_MAX_ENTRIES];
        uint8_t on[MB_PT_PLAN_MAX_ENTRIES];
        uint8_t off[MB_PT_PLAN_MAX_ENTRIES];
        size_t n_idle = 0U, n_on = 0U, n_off = 0U;

        for (size_t i = 0U; i < count; i++) {
            uint8_t u = (entries[i].user > 3U) ? 3U : entries[i].user;
            if ((int)u != user) {
                continue;
            }
            if (entries[i].has_csg && !entries[i].busy) {
                idle[n_idle++] = (uint8_t)i;
            } else if (entries[i].has_csg && entries[i].busy) {
                on[n_on++] = (uint8_t)i;
            } else if (!entries[i].has_csg && entries[i].busy) {
                off[n_off++] = (uint8_t)i;
            }
        }
        sort_by_csg_desc(idle, n_idle, entries);
        sort_by_csg_desc(on, n_on, entries);
        sort_by_ran_asc(off, n_off, entries);

        bool have_led = full_tick && n_on > 0U;
        uint8_t led = have_led ? on[0] : 0U;
        for (size_t k = 0U; k < n_idle; k++) {
            wanted[wn++] = idle[k];
        }
        for (size_t k = have_led ? 1U : 0U; k < n_on; k++) {
            wanted[wn++] = on[k];
        }
        for (size_t k = 0U; k < n_off; k++) {
            wanted[wn++] = off[k];
        }
        if (have_led) {
            wanted[wn++] = led;
        }
    }

    /* Starvation protection: at most once per 100 ms, put longest-starved non-RT group ahead. */
    bool have_starved = false;
    uint8_t starved_idx = 0U;
    if (due) {
        uint64_t oldest_ran = UINT64_MAX;
        for (size_t k = 0U; k < wn; k++) {
            uint8_t i = wanted[k];
            if (!entries[i].busy || entries[i].user >= 3U) {
                continue;
            }
            uint64_t waited = (now_ns > entries[i].ran) ? (now_ns - entries[i].ran) : 0ULL;
            if (waited < MB_PT_STARVED_NS) {
                continue;
            }
            bool higher_busy = false;
            for (size_t j = 0U; j < count; j++) {
                if (entries[j].busy && entries[j].user > entries[i].user) {
                    higher_busy = true;
                    break;
                }
            }
            if (!higher_busy) {
                continue;
            }
            if (!have_starved || entries[i].ran < oldest_ran) {
                have_starved = true;
                starved_idx = i;
                oldest_ran = entries[i].ran;
            }
        }
    }

    if (have_starved) {
        size_t pos = wn;
        for (size_t k = 0U; k < wn; k++) {
            if (wanted[k] == starved_idx) {
                pos = k;
                break;
            }
        }
        if (pos < wn) {
            for (size_t k = pos; k + 1U < wn; k++) {
                wanted[k] = wanted[k + 1U];
            }
            wn--;
            size_t ins = 0U;
            while (ins < wn && entries[wanted[ins]].user >= 3U) {
                ins++;
            }
            for (size_t k = wn; k > ins; k--) {
                wanted[k] = wanted[k - 1U];
            }
            wanted[ins] = starved_idx;
            wn++;
        }
    }

    /* Choose busy groups first, then idle resident groups while slots/AS remain. */
    bool chosen[MB_PT_PLAN_MAX_ENTRIES] = {};
    uint64_t sp_file[MB_PT_PLAN_MAX_SLOTS];
    uint32_t sp_vm[MB_PT_PLAN_MAX_SLOTS];
    size_t sp_cnt = 0U;
    size_t left = room.slots;

    for (int pass = 0; pass < 2; pass++) {
        bool want_busy = (pass == 0);
        for (size_t k = 0U; k < wn; k++) {
            uint8_t i = wanted[k];
            if (entries[i].busy != want_busy || left == 0U) {
                continue;
            }
            bool known = false;
            for (size_t s = 0U; s < sp_cnt; s++) {
                if (sp_file[s] == entries[i].space_file && sp_vm[s] == entries[i].space_vm) {
                    known = true;
                    break;
                }
            }
            if (!known && (sp_cnt >= room.spaces || sp_cnt >= MB_PT_PLAN_MAX_SLOTS)) {
                continue;
            }
            if (!known) {
                sp_file[sp_cnt] = entries[i].space_file;
                sp_vm[sp_cnt] = entries[i].space_vm;
                sp_cnt++;
            }
            left--;
            chosen[i] = true;
        }
    }

    for (size_t k = 0U; k < wn && out->count < MB_PT_PLAN_MAX_SLOTS; k++) {
        uint8_t i = wanted[k];
        if (chosen[i]) {
            out->order[out->count++] = (size_t)i;
        }
    }
    out->ahead = have_starved && chosen[starved_idx];
}

size_t mb_panthor_pick_priorities(uint16_t kept_mask, size_t n, uint8_t *MB_NONNULL out_prios) {
    size_t got = 0U;
    for (int p = 15; p >= 0 && got < n; p--) {
        if ((kept_mask & (uint16_t)(1U << (unsigned int)p)) == 0U) {
            out_prios[got++] = (uint8_t)p;
        }
    }
    return got;
}

uint8_t mb_panthor_pick_csg_priority(uint16_t taken_mask, uint8_t user_prio) {
    uint8_t u = (user_prio > 3U) ? 3U : user_prio;
    int top = 4 * (int)u + 3;
    for (int p = top; p >= 0; p--) {
        if ((taken_mask & (uint16_t)(1U << (unsigned int)p)) == 0U) {
            return (uint8_t)p;
        }
    }
    for (int p = top + 1; p < 16; p++) {
        if ((taken_mask & (uint16_t)(1U << (unsigned int)p)) == 0U) {
            return (uint8_t)p;
        }
    }
    return 0U;
}

bool mb_panthor_held_back(mb_panthor_rank_t me, const mb_panthor_rank_t *MB_NONNULL all,
                          size_t count) {
    size_t before_cnt = 0U;
    for (size_t i = 0U; i < count; i++) {
        if (all[i].csg > me.csg) {
            if (all[i].user > me.user) {
                return true;
            }
            before_cnt++;
        }
    }
    return before_cnt >= MB_PT_AT_ONCE;
}

enum mb_panthor_watch_look mb_panthor_watch_look(mb_panthor_watch_t *MB_NONNULL w, uint64_t done,
                                                 uint64_t issued, bool could_run, uint64_t now_ns,
                                                 uint64_t *MB_NULLABLE out_until) {
    bool idle = done >= issued;
    if (idle || done != w->done) {
        w->done = done;
        w->ran = 0ULL;
    } else if (could_run) {
        uint64_t delta = (now_ns > w->at) ? (now_ns - w->at) : 0ULL;
        uint64_t sum = 0ULL;
        w->ran = ckd_add(&sum, w->ran, delta) ? UINT64_MAX : sum;
    }
    w->at = now_ns;
    if (idle) {
        return MB_PANTHOR_LOOK_IDLE;
    }
    if (w->ran >= MB_PT_LIMIT_NS) {
        return MB_PANTHOR_LOOK_OVERDUE;
    }
    if (out_until != nullptr) {
        uint64_t rem = MB_PT_LIMIT_NS - w->ran;
        uint64_t u = 0ULL;
        *out_until = ckd_add(&u, now_ns, rem) ? UINT64_MAX : u;
    }
    return MB_PANTHOR_LOOK_UNTIL;
}

/* ---------------- Mali-G720 CSF + LPAE Hardware Simulator ---------------- */

/* Shared interface layout offsets inside SHARED_VA (0x04000000, 128 KiB). */
constexpr uint32_t SIM_GLB_IN_OFF = 0x0100U;
constexpr uint32_t SIM_GLB_OUT_OFF = 0x0200U;
constexpr uint32_t SIM_CSG_META_BASE = 0x1000U;
constexpr uint32_t SIM_CSG_STRIDE = 0x0400U;
constexpr uint32_t SIM_CS_META_OFF = 0x0040U;
constexpr uint32_t SIM_CS_STRIDE = 0x0020U;
constexpr uint32_t SIM_CSG_IO_BASE = 0x4000U;
constexpr uint32_t SIM_CSG_IO_STRIDE = 0x1000U; /* 0x000: csg_in, 0x100: csg_out, 0x200..: cs */
constexpr uint32_t SIM_CS_IO_STRIDE = 0x0180U;  /* 0x000: cs_in (0x58), 0x080: cs_out (0xd8) */

static bool sim_walk_va(const mb_panthor_sim_t *MB_NONNULL sim, uint32_t as_slot, uint64_t va,
                        uint64_t *MB_NONNULL out_pa) {
    if (as_slot >= MB_PT_SIM_MAX_AS) {
        return false;
    }
    uint64_t root = sim->as_transtab[as_slot];
    if (root == 0ULL || (sim->as_transcfg[as_slot] & 0xfULL) != 6ULL) {
        return false;
    }
    /* 48-bit VA -> 4-level LPAE walk using real page tables in physical memory. */
    uint64_t table = root & LPAE_OA_MASK;
    for (uint32_t level = 0U; level < 3U; level++) {
        uint32_t shift = 39U - 9U * level;
        size_t idx = (size_t)((va >> shift) & 0x1ffULL);
        uint8_t buf[8];
        if (!sim->phys.read_phys(sim->phys.ctx, table + (uint64_t)idx * 8ULL, buf, 8U)) {
            return false;
        }
        uint64_t d = rd_le64(buf);
        if ((d & 3ULL) != LPAE_VALID_TABLE) {
            return false;
        }
        table = d & LPAE_OA_MASK;
    }
    size_t l3_idx = (size_t)((va >> 12) & 0x1ffULL);
    uint8_t buf[8];
    if (!sim->phys.read_phys(sim->phys.ctx, table + (uint64_t)l3_idx * 8ULL, buf, 8U)) {
        return false;
    }
    uint64_t desc = rd_le64(buf);
    if ((desc & 3ULL) != LPAE_PAGE_DESC) {
        return false;
    }
    *out_pa = (desc & LPAE_OA_MASK) | (va & 0xfffULL);
    return true;
}

static bool sim_va_read(const mb_panthor_sim_t *MB_NONNULL sim, uint32_t as_slot, uint64_t va,
                        void *MB_NONNULL dst, size_t len) {
    uint8_t *out = (uint8_t *)dst;
    size_t done = 0U;
    while (done < len) {
        uint64_t cur = va + done;
        size_t chunk = 0x1000U - (size_t)(cur & 0xfffULL);
        if (chunk > len - done) {
            chunk = len - done;
        }
        uint64_t pa = 0ULL;
        if (!sim_walk_va(sim, as_slot, cur, &pa)) {
            return false;
        }
        if (!sim->phys.read_phys(sim->phys.ctx, pa, out + done, chunk)) {
            return false;
        }
        done += chunk;
    }
    return true;
}

static bool sim_va_write(const mb_panthor_sim_t *MB_NONNULL sim, uint32_t as_slot, uint64_t va,
                         const void *MB_NONNULL src, size_t len) {
    const uint8_t *in = (const uint8_t *)src;
    size_t done = 0U;
    while (done < len) {
        uint64_t cur = va + done;
        size_t chunk = 0x1000U - (size_t)(cur & 0xfffULL);
        if (chunk > len - done) {
            chunk = len - done;
        }
        uint64_t pa = 0ULL;
        if (!sim_walk_va(sim, as_slot, cur, &pa)) {
            return false;
        }
        if (!sim->phys.write_phys(sim->phys.ctx, pa, in + done, chunk)) {
            return false;
        }
        done += chunk;
    }
    return true;
}

static uint32_t sim_sh_rd32(const mb_panthor_sim_t *MB_NONNULL sim, uint32_t off) {
    uint8_t b[4] = {};
    (void)sim_va_read(sim, 0U, (uint64_t)MB_PT_FW_SHARED_VA + off, b, 4U);
    return rd_le32(b);
}

static void sim_sh_wr32(const mb_panthor_sim_t *MB_NONNULL sim, uint32_t off, uint32_t v) {
    uint8_t b[4];
    wr_le32(b, v);
    (void)sim_va_write(sim, 0U, (uint64_t)MB_PT_FW_SHARED_VA + off, b, 4U);
}

static uint64_t sim_sh_rd64(const mb_panthor_sim_t *MB_NONNULL sim, uint32_t off) {
    uint8_t b[8] = {};
    (void)sim_va_read(sim, 0U, (uint64_t)MB_PT_FW_SHARED_VA + off, b, 8U);
    return rd_le64(b);
}

static uint32_t sim_csg_in_off(uint32_t g) {
    return SIM_CSG_IO_BASE + g * SIM_CSG_IO_STRIDE;
}

static uint32_t sim_csg_out_off(uint32_t g) {
    return SIM_CSG_IO_BASE + g * SIM_CSG_IO_STRIDE + 0x100U;
}

static uint32_t sim_cs_in_off(uint32_t g, uint32_t j) {
    return SIM_CSG_IO_BASE + g * SIM_CSG_IO_STRIDE + 0x200U + j * SIM_CS_IO_STRIDE;
}

static uint32_t sim_cs_out_off(uint32_t g, uint32_t j) {
    return sim_cs_in_off(g, j) + 0x80U;
}

static void sim_raise_irq(mb_panthor_sim_t *MB_NONNULL sim, uint32_t line) {
    if (sim->on_irq == nullptr) {
        return;
    }
    uint32_t stat = 0U;
    if (line == 0U) {
        stat = sim->job_int_raw & sim->job_int_mask;
    } else if (line == 1U) {
        stat = sim->mmu_int_raw & sim->mmu_int_mask;
    } else {
        stat = sim->gpu_int_raw & sim->gpu_int_mask;
    }
    if (stat != 0U) {
        sim->on_irq(sim->irq_ctx, line);
    }
}

static void sim_boot_firmware(mb_panthor_sim_t *MB_NONNULL sim) {
    /* Populate CSF v3.13.0 shared interface tables in AS slot 0 at SHARED_VA. */
    uint64_t pa = 0ULL;
    if (!sim_walk_va(sim, 0U, MB_PT_FW_SHARED_VA, &pa)) {
        sim->as_faultstatus[0] = 0xc3U;
        sim->as_faultaddr[0] = MB_PT_FW_SHARED_VA;
        sim->mmu_int_raw |= 1U;
        sim_raise_irq(sim, 1U);
        return;
    }
    /* Global header */
    sim_sh_wr32(sim, 0x00U, (3U << 24) | (13U << 16) | 0U); /* v3.13.0 */
    sim_sh_wr32(sim, 0x04U, 0x00000001U);
    sim_sh_wr32(sim, 0x08U, MB_PT_FW_SHARED_VA + SIM_GLB_IN_OFF);
    sim_sh_wr32(sim, 0x0cU, MB_PT_FW_SHARED_VA + SIM_GLB_OUT_OFF);
    sim_sh_wr32(sim, 0x10U, (uint32_t)MB_PT_SIM_MAX_CSG);
    sim_sh_wr32(sim, 0x14U, SIM_CSG_STRIDE);
    sim_sh_wr32(sim, 0x1cU, 0x00000000U);
    sim_sh_wr32(sim, SIM_GLB_IN_OFF + CSF_GLB_REQ, 0U);
    sim_sh_wr32(sim, SIM_GLB_OUT_OFF + CSF_GLB_ACK, 0U);
    sim_sh_wr32(sim, SIM_GLB_IN_OFF + CSF_GLB_DB_REQ, 0U);
    sim_sh_wr32(sim, SIM_GLB_OUT_OFF + CSF_GLB_DB_ACK, 0U);

    for (uint32_t g = 0U; g < MB_PT_SIM_MAX_CSG; g++) {
        uint32_t meta = SIM_CSG_META_BASE + g * SIM_CSG_STRIDE;
        sim_sh_wr32(sim, meta + 0x00U, 0x00000001U);
        sim_sh_wr32(sim, meta + 0x04U, MB_PT_FW_SHARED_VA + sim_csg_in_off(g));
        sim_sh_wr32(sim, meta + 0x08U, MB_PT_FW_SHARED_VA + sim_csg_out_off(g));
        sim_sh_wr32(sim, meta + 0x0cU, 0x4000U); /* suspend_size = 16 KiB */
        sim_sh_wr32(sim, meta + 0x10U, 0x1000U); /* protm_suspend_size = 4 KiB */
        sim_sh_wr32(sim, meta + 0x14U, (uint32_t)MB_PT_SIM_MAX_CS);
        sim_sh_wr32(sim, meta + 0x18U, SIM_CS_STRIDE);

        sim_sh_wr32(sim, sim_csg_in_off(g) + MB_PT_CSG_REQ, 0U);
        sim_sh_wr32(sim, sim_csg_out_off(g) + MB_PT_CSG_ACK, 0U);
        sim_sh_wr32(sim, sim_csg_in_off(g) + MB_PT_CSG_DB_REQ, 0U);
        sim_sh_wr32(sim, sim_csg_out_off(g) + MB_PT_CSG_DB_ACK, 0U);
        sim_sh_wr32(sim, sim_csg_in_off(g) + MB_PT_CSG_CS_IRQ_ACK, 0U);
        sim_sh_wr32(sim, sim_csg_out_off(g) + MB_PT_CSG_CS_IRQ_REQ, 0U);

        for (uint32_t j = 0U; j < MB_PT_SIM_MAX_CS; j++) {
            uint32_t cmeta = meta + SIM_CS_META_OFF + j * SIM_CS_STRIDE;
            /* 128 work registers (0x7f), 8 scoreboards (8<<8) */
            sim_sh_wr32(sim, cmeta + 0x00U, 0x0000087fU);
            sim_sh_wr32(sim, cmeta + 0x04U, MB_PT_FW_SHARED_VA + sim_cs_in_off(g, j));
            sim_sh_wr32(sim, cmeta + 0x08U, MB_PT_FW_SHARED_VA + sim_cs_out_off(g, j));
            sim_sh_wr32(sim, sim_cs_in_off(g, j) + MB_PT_CS_REQ, 0U);
            sim_sh_wr32(sim, sim_cs_out_off(g, j) + MB_PT_CS_ACK, 0U);
        }
    }

    memset(sim->csgs, 0, sizeof(sim->csgs));
    sim->mcu_status = MB_PT_MCU_STATUS_ENABLED;
    sim->job_int_raw |= MB_PT_JOB_INT_GLOBAL;
    sim_raise_irq(sim, 0U);
}

static void sim_save_suspend(const mb_panthor_sim_t *MB_NONNULL sim, uint32_t g) {
    const mb_pt_sim_csg_t *c = &sim->csgs[g];
    if (c->suspend_va == 0ULL) {
        return;
    }
    for (uint32_t j = 0U; j < MB_PT_SIM_MAX_CS; j++) {
        uint64_t dst_va = c->suspend_va + (uint64_t)j * 1024ULL;
        (void)sim_va_write(sim, 0U, dst_va, c->streams[j].regs, sizeof(c->streams[j].regs));
    }
}

static void sim_restore_suspend(mb_panthor_sim_t *MB_NONNULL sim, uint32_t g) {
    mb_pt_sim_csg_t *c = &sim->csgs[g];
    if (c->suspend_va == 0ULL) {
        return;
    }
    for (uint32_t j = 0U; j < MB_PT_SIM_MAX_CS; j++) {
        uint64_t src_va = c->suspend_va + (uint64_t)j * 1024ULL;
        (void)sim_va_read(sim, 0U, src_va, c->streams[j].regs, sizeof(c->streams[j].regs));
    }
}

static void sim_handle_global_db(mb_panthor_sim_t *MB_NONNULL sim) {
    if (sim->mcu_status != MB_PT_MCU_STATUS_ENABLED || sim->dead) {
        return;
    }
    uint32_t greq = sim_sh_rd32(sim, SIM_GLB_IN_OFF + CSF_GLB_REQ);
    uint32_t gack = sim_sh_rd32(sim, SIM_GLB_OUT_OFF + CSF_GLB_ACK);
    uint32_t changed = greq ^ gack;

    /* Acknowledge config + ping toggles immediately. */
    uint32_t host_toggles = MB_PT_GLB_CONFIG_BITS | MB_PT_GLB_REQ_PING;
    gack = (gack & ~host_toggles) | (greq & host_toggles);

    if ((greq & MB_PT_GLB_REQ_HALT) != 0U) {
        gack |= MB_PT_GLB_REQ_HALT;
        sim_sh_wr32(sim, SIM_GLB_OUT_OFF + CSF_GLB_ACK, gack);
        sim->mcu_status = MB_PT_MCU_STATUS_HALTED;
        return;
    }
    (void)changed;
    sim_sh_wr32(sim, SIM_GLB_OUT_OFF + CSF_GLB_ACK, gack);

    /* Process CSG slot doorbells in GLB_DB_REQ. */
    uint32_t db_req = sim_sh_rd32(sim, SIM_GLB_IN_OFF + CSF_GLB_DB_REQ);
    uint32_t db_ack = sim_sh_rd32(sim, SIM_GLB_OUT_OFF + CSF_GLB_DB_ACK);
    uint32_t db_diff = db_req ^ db_ack;
    sim_sh_wr32(sim, SIM_GLB_OUT_OFF + CSF_GLB_DB_ACK, db_req);

    bool resumed_oom = false;
    for (uint32_t g = 0U; g < MB_PT_SIM_MAX_CSG; g++) {
        if ((db_diff & (1U << g)) == 0U) {
            continue;
        }
        uint32_t in = sim_csg_in_off(g);
        uint32_t out = sim_csg_out_off(g);
        uint32_t req = sim_sh_rd32(sim, in + MB_PT_CSG_REQ);
        uint32_t ack = sim_sh_rd32(sim, out + MB_PT_CSG_ACK);
        uint32_t want_state = req & MB_PT_CSG_STATE_MASK;
        mb_pt_sim_csg_t *cg = &sim->csgs[g];

        if ((req ^ ack) & MB_PT_CSG_ENDPOINT_CONFIG) {
            uint32_t ep = sim_sh_rd32(sim, in + MB_PT_CSG_EP_REQ);
            cg->csg_priority = (uint8_t)((ep >> 28) & 0xfU);
            ack = (ack & ~MB_PT_CSG_ENDPOINT_CONFIG) | (req & MB_PT_CSG_ENDPOINT_CONFIG);
        }

        if (want_state == MB_PT_CSG_START || want_state == MB_PT_CSG_RESUME) {
            cg->as_slot = sim_sh_rd32(sim, in + MB_PT_CSG_CONFIG) & 0xfU;
            cg->suspend_va = sim_sh_rd64(sim, in + MB_PT_CSG_SUSPEND_BUF);
            cg->protm_suspend_va = sim_sh_rd64(sim, in + MB_PT_CSG_PROTM_SUSPEND_BUF);
            if (want_state == MB_PT_CSG_RESUME && !cg->active) {
                sim_restore_suspend(sim, g);
            } else if (want_state == MB_PT_CSG_START && !cg->active) {
                memset(cg->streams, 0, sizeof(cg->streams));
            }
            cg->active = true;

            uint32_t sdb_req = sim_sh_rd32(sim, in + MB_PT_CSG_DB_REQ);
            sim_sh_wr32(sim, out + MB_PT_CSG_DB_ACK, sdb_req);
            for (uint32_t j = 0U; j < MB_PT_SIM_MAX_CS; j++) {
                uint32_t cin = sim_cs_in_off(g, j);
                uint32_t cout = sim_cs_out_off(g, j);
                uint32_t creq = sim_sh_rd32(sim, cin + MB_PT_CS_REQ);
                if ((creq & 7U) == 1U) {
                    mb_pt_sim_stream_t *st = &cg->streams[j];
                    st->active = true;
                    st->ring_va = sim_sh_rd64(sim, cin + MB_PT_CS_BASE);
                    st->ring_size = sim_sh_rd32(sim, cin + MB_PT_CS_SIZE);
                    st->user_in_va = sim_sh_rd64(sim, cin + MB_PT_CS_USER_INPUT);
                    st->user_out_va = sim_sh_rd64(sim, cin + MB_PT_CS_USER_OUTPUT);
                    uint32_t cfg = sim_sh_rd32(sim, cin + MB_PT_CS_CONFIG);
                    st->priority = (uint8_t)(cfg & 0xfU);
                    st->doorbell = (uint8_t)((cfg >> 8) & 0xffU);
                    uint8_t eb[8] = {};
                    if (sim_va_read(sim, 0U, st->user_out_va, eb, 8U)) {
                        st->extract = rd_le64(eb);
                    }
                    if (st->paused_oom) {
                        /* Host replied to TILER_OOM */
                        uint32_t cack = sim_sh_rd32(sim, cout + MB_PT_CS_ACK);
                        if (((creq ^ cack) & MB_PT_CS_TILER_OOM) == 0U) {
                            st->paused_oom = false;
                            resumed_oom = true;
                        }
                    }
                    uint32_t cack = sim_sh_rd32(sim, cout + MB_PT_CS_ACK);
                    cack = (cack & ~7U) | 1U;
                    sim_sh_wr32(sim, cout + MB_PT_CS_ACK, cack);
                }
            }
            ack = (ack & ~MB_PT_CSG_STATE_MASK) | want_state;
        } else if (want_state == MB_PT_CSG_SUSPEND) {
            if (cg->active) {
                sim_save_suspend(sim, g);
                cg->active = false;
            }
            ack = (ack & ~MB_PT_CSG_STATE_MASK) | MB_PT_CSG_SUSPEND;
        } else if (want_state == MB_PT_CSG_TERMINATE) {
            cg->active = false;
            memset(cg->streams, 0, sizeof(cg->streams));
            ack = (ack & ~MB_PT_CSG_STATE_MASK) | MB_PT_CSG_TERMINATE;
        }
        sim_sh_wr32(sim, out + MB_PT_CSG_ACK, ack);
    }
    if (resumed_oom) {
        mb_panthor_sim_step(sim, 64U);
    }
}

static void sim_fault_as(mb_panthor_sim_t *MB_NONNULL sim, uint32_t as_slot, uint64_t bad_va) {
    if (as_slot >= MB_PT_SIM_MAX_AS) {
        return;
    }
    sim->as_faultstatus[as_slot] = 0xc3U; /* Translation fault L3 */
    sim->as_faultaddr[as_slot] = bad_va;
    sim->mmu_int_raw |= (1U << as_slot);
    sim_raise_irq(sim, 1U);
}

static bool sim_exec_insn(mb_panthor_sim_t *MB_NONNULL sim, uint32_t g, uint32_t j,
                          mb_pt_sim_stream_t *MB_NONNULL st, uint64_t insn, bool in_call,
                          int32_t *MB_NONNULL out_pc_delta) {
    uint32_t as_slot = sim->csgs[g].as_slot;
    uint8_t op = (uint8_t)(insn >> 56);
    *out_pc_delta = 1;

    switch (op) {
    case 0x00U: /* NOP */
    case 0x03U: /* WAIT */
    case 0x24U: /* FLUSH_CACHE2 */
    case 0x2fU: /* ERROR_BARRIER */
        return true;

    case 0x01U: { /* MOV48 r, imm48 (writes pair r, r+1; we store full 48-bit in regs[r]) */
        uint8_t r = (uint8_t)((insn >> 48) & 0x7fU);
        st->regs[r] = insn & 0xffffffffffffULL;
        return true;
    }

    case 0x02U: { /* MOV32 r, imm32 */
        uint8_t r = (uint8_t)((insn >> 48) & 0x7fU);
        st->regs[r] = insn & 0xffffffffULL;
        return true;
    }

    case 0x16U: { /* BRANCH: cond in [31:28], signed 16-bit offset in [15:0] (0=next, -1=self) */
        uint32_t cond = (uint32_t)((insn >> 28) & 0xfU);
        if (cond == 6U /* ALWAYS */) {
            int16_t rel = (int16_t)(insn & 0xffffU);
            /* Spec offset is relative to next instruction: 0xffff (-1) = self, 0xfffe (-2) = -1 */
            *out_pc_delta = 1 + (int32_t)rel;
        }
        return true;
    }

    case 0x20U: { /* CALL addr_reg, size_reg */
        if (!in_call) {
            uint8_t ra = (uint8_t)((insn >> 40) & 0x7fU);
            uint8_t rs = (uint8_t)((insn >> 32) & 0x7fU);
            uint64_t target_va = st->regs[ra];
            uint32_t sz = (uint32_t)st->regs[rs];
            if (sz > 0U) {
                uint64_t pa = 0ULL;
                if (!sim_walk_va(sim, as_slot, target_va, &pa)) {
                    sim_fault_as(sim, as_slot, target_va);
                    st->active = false;
                    return false;
                }
                st->in_call = true;
                st->call_va = target_va;
                st->call_pc = 0U;
                st->call_len = sz / 8U;
            }
        }
        return true;
    }

    case 0x33U: { /* SYNC_ADD64 [addr] += val */
        uint8_t ra = (uint8_t)((insn >> 40) & 0x7fU);
        uint8_t rv = (uint8_t)((insn >> 32) & 0x7fU);
        uint64_t va = st->regs[ra];
        uint64_t add = st->regs[rv];
        uint8_t b[8] = {};
        if (!sim_va_read(sim, as_slot, va, b, 8U)) {
            sim_fault_as(sim, as_slot, va);
            st->active = false;
            return false;
        }
        uint64_t cur = rd_le64(b) + add;
        wr_le64(b, cur);
        if (!sim_va_write(sim, as_slot, va, b, 8U)) {
            sim_fault_as(sim, as_slot, va);
            st->active = false;
            return false;
        }
        return true;
    }

    case 0x3eU: { /* Simulator hook: trigger CS_TILER_OOM for heap ctx VA in regs[0] */
        uint32_t cout = sim_cs_out_off(g, j);
        uint32_t cin = sim_cs_in_off(g, j);
        uint64_t heap_ctx_va = st->regs[0];
        sim_sh_wr32(sim, cout + MB_PT_CS_HEAP_VT_START, 2U);
        sim_sh_wr32(sim, cout + MB_PT_CS_HEAP_VT_END, 1U);
        sim_sh_wr32(sim, cout + MB_PT_CS_HEAP_FRAG_END, 0U);
        sim_sh_wr32(sim, cout + MB_PT_CS_HEAP_ADDRESS, (uint32_t)(heap_ctx_va & 0xffffffffULL));
        sim_sh_wr32(sim, cout + MB_PT_CS_HEAP_ADDRESS + 4U, (uint32_t)(heap_ctx_va >> 32));
        uint32_t creq = sim_sh_rd32(sim, cin + MB_PT_CS_REQ);
        uint32_t cack = sim_sh_rd32(sim, cout + MB_PT_CS_ACK);
        cack = (cack & ~MB_PT_CS_TILER_OOM) | ((~creq) & MB_PT_CS_TILER_OOM);
        sim_sh_wr32(sim, cout + MB_PT_CS_ACK, cack);
        uint32_t csg_out = sim_csg_out_off(g);
        uint32_t csg_in = sim_csg_in_off(g);
        uint32_t ireq = sim_sh_rd32(sim, csg_out + MB_PT_CSG_CS_IRQ_REQ);
        uint32_t iack = sim_sh_rd32(sim, csg_in + MB_PT_CSG_CS_IRQ_ACK);
        ireq = (ireq & ~(1U << j)) | ((~iack) & (1U << j));
        sim_sh_wr32(sim, csg_out + MB_PT_CSG_CS_IRQ_REQ, ireq);
        st->paused_oom = true;
        if (in_call) {
            st->call_pc++;
        }
        sim->job_int_raw |= (1U << g);
        sim_raise_irq(sim, 0U);
        return false;
    }

    default:
        return true;
    }
}

void mb_panthor_sim_step(mb_panthor_sim_t *MB_NONNULL sim, uint32_t budget_insns) {
    if (sim->dead || sim->mcu_status != MB_PT_MCU_STATUS_ENABLED || !sim->l2_ready) {
        return;
    }
    sim->cycle_count += 1000ULL;
    sim->timestamp_ticks += 24000ULL;

    /* Order active CSG slots by descending CSG priority; execute top MB_PT_AT_ONCE (4) slots. */
    uint32_t order[MB_PT_SIM_MAX_CSG];
    size_t n_act = 0U;
    for (uint32_t g = 0U; g < MB_PT_SIM_MAX_CSG; g++) {
        if (sim->csgs[g].active) {
            order[n_act++] = g;
        }
    }
    for (size_t i = 1U; i < n_act; i++) {
        uint32_t key = order[i];
        uint8_t kp = sim->csgs[key].csg_priority;
        size_t k = i;
        while (k > 0U && sim->csgs[order[k - 1U]].csg_priority < kp) {
            order[k] = order[k - 1U];
            k--;
        }
        order[k] = key;
    }

    size_t ran_groups = 0U;
    for (size_t idx = 0U; idx < n_act && ran_groups < MB_PT_AT_ONCE; idx++) {
        uint32_t g = order[idx];
        mb_pt_sim_csg_t *cg = &sim->csgs[g];
        bool group_has_work = false;
        bool sync_updated = false;

        for (uint32_t j = 0U; j < MB_PT_SIM_MAX_CS; j++) {
            mb_pt_sim_stream_t *st = &cg->streams[j];
            if (!st->active || st->paused_oom || st->ring_size == 0U) {
                continue;
            }
            uint8_t ib[8] = {};
            if (!sim_va_read(sim, 0U, st->user_in_va, ib, 8U)) {
                continue;
            }
            uint64_t insert = rd_le64(ib);
            if (st->extract >= insert && !st->in_call && st->job_pc >= st->job_end) {
                continue;
            }
            group_has_work = true;

            for (uint32_t step = 0U; step < budget_insns; step++) {
                if (!st->active || st->paused_oom) {
                    break;
                }
                if (st->in_call) {
                    if (st->call_pc >= st->call_len) {
                        st->in_call = false;
                        continue;
                    }
                    uint64_t iva = st->call_va + (uint64_t)st->call_pc * 8ULL;
                    uint8_t wb[8] = {};
                    if (!sim_va_read(sim, cg->as_slot, iva, wb, 8U)) {
                        sim_fault_as(sim, cg->as_slot, iva);
                        st->active = false;
                        break;
                    }
                    int32_t delta = 1;
                    if (!sim_exec_insn(sim, g, j, st, rd_le64(wb), true, &delta)) {
                        break;
                    }
                    int64_t next_pc = (int64_t)st->call_pc + (int64_t)delta;
                    st->call_pc = (next_pc < 0) ? 0U : (uint32_t)next_pc;
                    continue;
                }

                if (st->job_pc >= st->job_end) {
                    if (st->extract >= insert) {
                        break;
                    }
                    st->job_pc = st->extract;
                    st->job_end = st->extract + MB_PT_RING_JOB_BYTES;
                }

                uint64_t off = st->job_pc % st->ring_size;
                uint8_t wb[8] = {};
                if (!sim_va_read(sim, cg->as_slot, st->ring_va + off, wb, 8U)) {
                    sim_fault_as(sim, cg->as_slot, st->ring_va + off);
                    st->active = false;
                    break;
                }
                int32_t delta = 1;
                if (!sim_exec_insn(sim, g, j, st, rd_le64(wb), false, &delta)) {
                    break;
                }
                st->job_pc += 8ULL;
                if (st->job_pc >= st->job_end && !st->in_call) {
                    st->extract = st->job_end;
                    uint8_t eb[8];
                    wr_le64(eb, st->extract);
                    (void)sim_va_write(sim, 0U, st->user_out_va, eb, 8U);
                    sync_updated = true;
                }
            }
        }

        if (group_has_work) {
            ran_groups++;
        }
        if (sync_updated) {
            uint32_t in = sim_csg_in_off(g);
            uint32_t out = sim_csg_out_off(g);
            uint32_t req = sim_sh_rd32(sim, in + MB_PT_CSG_REQ);
            uint32_t ack = sim_sh_rd32(sim, out + MB_PT_CSG_ACK);
            ack = (ack & ~MB_PT_CSG_SYNC_UPDATE) | ((~req) & MB_PT_CSG_SYNC_UPDATE);
            sim_sh_wr32(sim, out + MB_PT_CSG_ACK, ack);
            sim->job_int_raw |= (1U << g);
            sim_raise_irq(sim, 0U);
        }
    }
}

static uint32_t sim_read32(void *MB_NULLABLE ctx, uint32_t off) {
    mb_panthor_sim_t *sim = (mb_panthor_sim_t *)ctx;
    if (sim == nullptr) {
        return 0U;
    }
    switch (off) {
    case MB_PT_REG_GPU_ID:
        return 0xc8700008U; /* Sky1 Mali-G720-Immortalis arch 12.8 */
    case MB_PT_REG_L2_FEATURES:
        return 0x08130306U;
    case MB_PT_REG_CORE_FEATURES:
        return 0x00000000U;
    case MB_PT_REG_TILER_FEATURES:
        return 0x00000809U;
    case MB_PT_REG_MEM_FEATURES:
        return 0x00000301U;
    case MB_PT_REG_MMU_FEATURES:
        return 0x00002830U; /* 48-bit VA, 40-bit PA */
    case MB_PT_REG_AS_PRESENT:
        return 0x000000ffU; /* 8 address spaces */
    case MB_PT_REG_CSF_ID:
        return 0x04200412U;
    case MB_PT_REG_GPU_FEATURES:
        return (uint32_t)(MB_PT_FEATURE_RAY_INTERSECTION & 0xffffffffULL);
    case MB_PT_REG_GPU_FEATURES + 4U:
        return 0U;
    case MB_PT_REG_SHADER_PRESENT:
        return (uint32_t)MB_PT_SKY1_FULL_SHADER_PRESENT;
    case MB_PT_REG_SHADER_PRESENT + 4U:
        return 0U;
    case MB_PT_REG_TILER_PRESENT:
        return 1U;
    case MB_PT_REG_TILER_PRESENT + 4U:
        return 0U;
    case MB_PT_REG_L2_PRESENT:
        return 1U;
    case MB_PT_REG_L2_PRESENT + 4U:
        return 0U;
    case MB_PT_REG_L2_READY:
        return sim->l2_ready ? 1U : 0U;
    case MB_PT_REG_L2_READY + 4U:
    case MB_PT_REG_L2_PWRTRANS:
    case MB_PT_REG_L2_PWRTRANS + 4U:
        return 0U;
    case MB_PT_REG_THREAD_MAX_THREADS:
        return 2048U;
    case MB_PT_REG_THREAD_MAX_WORKGROUP_SIZE:
        return 1024U;
    case MB_PT_REG_THREAD_MAX_BARRIER_SIZE:
        return 1024U;
    case MB_PT_REG_THREAD_FEATURES:
        return 0x0a040000U;
    case MB_PT_REG_COHERENCY_FEATURES:
        return 0x21U;
    case MB_PT_REG_COHERENCY_PROTOCOL:
        return sim->coherency_proto;
    case MB_PT_REG_MCU_CONTROL:
        return sim->mcu_control;
    case MB_PT_REG_MCU_STATUS:
        return sim->mcu_status;
    case MB_PT_REG_GPU_INT + MB_PT_INT_RAWSTAT:
        return sim->gpu_int_raw;
    case MB_PT_REG_GPU_INT + MB_PT_INT_MASK:
        return sim->gpu_int_mask;
    case MB_PT_REG_GPU_INT + MB_PT_INT_STAT:
        return sim->gpu_int_raw & sim->gpu_int_mask;
    case MB_PT_REG_JOB_INT + MB_PT_INT_RAWSTAT:
        return sim->job_int_raw;
    case MB_PT_REG_JOB_INT + MB_PT_INT_MASK:
        return sim->job_int_mask;
    case MB_PT_REG_JOB_INT + MB_PT_INT_STAT:
        return sim->job_int_raw & sim->job_int_mask;
    case MB_PT_REG_MMU_INT + MB_PT_INT_RAWSTAT:
        return sim->mmu_int_raw;
    case MB_PT_REG_MMU_INT + MB_PT_INT_MASK:
        return sim->mmu_int_mask;
    case MB_PT_REG_MMU_INT + MB_PT_INT_STAT:
        return sim->mmu_int_raw & sim->mmu_int_mask;
    case MB_PT_REG_GPU_FAULT_STATUS:
        return sim->gpu_fault_status;
    case MB_PT_REG_GPU_FAULT_ADDR:
        return (uint32_t)(sim->gpu_fault_addr & 0xffffffffULL);
    case MB_PT_REG_GPU_FAULT_ADDR + 4U:
        return (uint32_t)(sim->gpu_fault_addr >> 32);
    case MB_PT_REG_TIMESTAMP:
        sim->timestamp_ticks += 240U;
        return (uint32_t)(sim->timestamp_ticks & 0xffffffffULL);
    case MB_PT_REG_TIMESTAMP + 4U:
        return (uint32_t)(sim->timestamp_ticks >> 32);
    case MB_PT_REG_CYCLE_COUNT:
        sim->cycle_count += 900U;
        return (uint32_t)(sim->cycle_count & 0xffffffffULL);
    case MB_PT_REG_CYCLE_COUNT + 4U:
        return (uint32_t)(sim->cycle_count >> 32);
    default:
        break;
    }
    if (off >= MB_PT_AS_BASE && off < MB_PT_AS_BASE + MB_PT_SIM_MAX_AS * MB_PT_AS_STRIDE) {
        uint32_t slot = (off - MB_PT_AS_BASE) / MB_PT_AS_STRIDE;
        uint32_t reg = (off - MB_PT_AS_BASE) % MB_PT_AS_STRIDE;
        if (reg == MB_PT_AS_STATUS) {
            return sim->dead ? 1U : 0U;
        }
        if (reg == MB_PT_AS_FAULTSTATUS) {
            return sim->as_faultstatus[slot];
        }
        if (reg == MB_PT_AS_FAULTADDRESS) {
            return (uint32_t)(sim->as_faultaddr[slot] & 0xffffffffULL);
        }
        if (reg == MB_PT_AS_FAULTADDRESS + 4U) {
            return (uint32_t)(sim->as_faultaddr[slot] >> 32);
        }
    }
    return 0U;
}

static void sim_write32(void *MB_NULLABLE ctx, uint32_t off, uint32_t v) {
    mb_panthor_sim_t *sim = (mb_panthor_sim_t *)ctx;
    if (sim == nullptr) {
        return;
    }
    switch (off) {
    case MB_PT_REG_GPU_INT + MB_PT_INT_CLEAR:
        sim->gpu_int_raw &= ~v;
        return;
    case MB_PT_REG_GPU_INT + MB_PT_INT_MASK:
        sim->gpu_int_mask = v;
        return;
    case MB_PT_REG_JOB_INT + MB_PT_INT_CLEAR:
        sim->job_int_raw &= ~v;
        return;
    case MB_PT_REG_JOB_INT + MB_PT_INT_MASK:
        sim->job_int_mask = v;
        return;
    case MB_PT_REG_MMU_INT + MB_PT_INT_CLEAR:
        sim->mmu_int_raw &= ~v;
        return;
    case MB_PT_REG_MMU_INT + MB_PT_INT_MASK:
        sim->mmu_int_mask = v;
        return;
    case MB_PT_REG_COHERENCY_PROTOCOL:
        sim->coherency_proto = v;
        return;
    case MB_PT_REG_SYSC_PBHA_OVERRIDE + 12U:
        sim->sysc_pbha3 = v;
        return;
    case MB_PT_REG_GPU_CMD:
        if (sim->dead) {
            return;
        }
        if ((v & 0xffU) == 1U) { /* SOFT_RESET */
            sim->l2_ready = false;
            sim->mcu_control = 0U;
            sim->mcu_status = MB_PT_MCU_STATUS_DISABLED;
            memset(sim->csgs, 0, sizeof(sim->csgs));
            sim->gpu_int_raw |= MB_PT_INT_RESET_COMPLETED;
        } else if ((v & 0xffU) == 4U) { /* FLUSH_CACHES */
            sim->gpu_int_raw |= MB_PT_INT_CLEAN_CACHES_COMPLETED;
        }
        return;
    case MB_PT_REG_L2_PWRON:
        if (!sim->dead && (v & 1U) != 0U) {
            sim->l2_ready = true;
        }
        return;
    case MB_PT_REG_L2_PWROFF:
        if (!sim->dead && (v & 1U) != 0U) {
            sim->l2_ready = false;
        }
        return;
    case MB_PT_REG_MCU_CONTROL: {
        uint32_t prev_status = sim->mcu_status;
        sim->mcu_control = v;
        if (sim->dead) {
            return;
        }
        if (v == MB_PT_MCU_CTRL_AUTO || v == MB_PT_MCU_CTRL_ENABLE) {
            sim_boot_firmware(sim);
        } else if (v == MB_PT_MCU_CTRL_DISABLE) {
            sim->mcu_status = MB_PT_MCU_STATUS_DISABLED;
            if (prev_status == MB_PT_MCU_STATUS_ENABLED) {
                sim->gpu_int_raw |= MB_PT_INT_MCU_STATUS_CHANGED;
                sim_raise_irq(sim, 2U);
            }
        }
        return;
    }
    case MB_PT_DOORBELL_BASE:
        sim_handle_global_db(sim);
        return;
    default:
        break;
    }
    if (off >= MB_PT_REG_SYSC_ALLOC && off < MB_PT_REG_SYSC_ALLOC + 32U) {
        sim->sysc_alloc[(off - MB_PT_REG_SYSC_ALLOC) / 4U] = v;
        return;
    }
    if (off >= MB_PT_AS_BASE && off < MB_PT_AS_BASE + MB_PT_SIM_MAX_AS * MB_PT_AS_STRIDE) {
        uint32_t slot = (off - MB_PT_AS_BASE) / MB_PT_AS_STRIDE;
        uint32_t reg = (off - MB_PT_AS_BASE) % MB_PT_AS_STRIDE;
        if (reg == MB_PT_AS_TRANSTAB) {
            sim->as_transtab[slot] = (sim->as_transtab[slot] & 0xffffffff00000000ULL) | v;
        } else if (reg == MB_PT_AS_TRANSTAB + 4U) {
            sim->as_transtab[slot] =
                (sim->as_transtab[slot] & 0x00000000ffffffffULL) | ((uint64_t)v << 32);
        } else if (reg == MB_PT_AS_MEMATTR) {
            sim->as_memattr[slot] = (sim->as_memattr[slot] & 0xffffffff00000000ULL) | v;
        } else if (reg == MB_PT_AS_MEMATTR + 4U) {
            sim->as_memattr[slot] =
                (sim->as_memattr[slot] & 0x00000000ffffffffULL) | ((uint64_t)v << 32);
        } else if (reg == MB_PT_AS_TRANSCFG) {
            sim->as_transcfg[slot] = (sim->as_transcfg[slot] & 0xffffffff00000000ULL) | v;
        } else if (reg == MB_PT_AS_TRANSCFG + 4U) {
            sim->as_transcfg[slot] =
                (sim->as_transcfg[slot] & 0x00000000ffffffffULL) | ((uint64_t)v << 32);
        } else if (reg == MB_PT_AS_LOCKADDR) {
            sim->as_lockaddr[slot] = (sim->as_lockaddr[slot] & 0xffffffff00000000ULL) | v;
        } else if (reg == MB_PT_AS_LOCKADDR + 4U) {
            sim->as_lockaddr[slot] =
                (sim->as_lockaddr[slot] & 0x00000000ffffffffULL) | ((uint64_t)v << 32);
        }
        return;
    }
    /* User CSG doorbells: 0x80000 + (slot + 1) * 0x10000 */
    if (off >= MB_PT_DOORBELL_BASE + MB_PT_DOORBELL_STRIDE &&
        off < MB_PT_DOORBELL_BASE + (MB_PT_SIM_MAX_CSG + 1U) * MB_PT_DOORBELL_STRIDE) {
        mb_panthor_sim_step(sim, 64U);
    }
}

void mb_panthor_sim_init(mb_panthor_sim_t *MB_NONNULL sim, mb_panthor_phys_ops_t phys) {
    memset(sim, 0, sizeof(*sim));
    sim->phys = phys;
    sim->rcsu_pgctrl = 0x03e77000U;
    sim->rcsu_fuses = 0x0000000fU; /* no cores fused off */
}

mb_panthor_regs_t mb_panthor_sim_regs(mb_panthor_sim_t *MB_NONNULL sim) {
    return (mb_panthor_regs_t){
        .ctx = sim,
        .read32 = sim_read32,
        .write32 = sim_write32,
    };
}
