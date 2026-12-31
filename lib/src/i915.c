/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026, James R Kane */
/*
 * Layer 2 Pure Intel Gen 9.5 (UHD Graphics 630 / Coffee Lake & Kaby Lake)
 * Hardware Engine (docs/lld/i915.md).
 *
 * Zero raw-boundary lines, zero dynamic allocation, zero floating-point.
 */

#include <lib/i915.h>
#include <mb/mem.h>

/* ---------------- Small Little-Endian Helpers ---------------- */

static uint16_t i915_u16(const uint8_t *MB_NONNULL b, size_t off) {
    return (uint16_t)b[off] | (uint16_t)((uint16_t)b[off + 1U] << 8);
}

static uint32_t i915_u32(const uint8_t *MB_NONNULL b, size_t off) {
    return (uint32_t)b[off] | ((uint32_t)b[off + 1U] << 8) | ((uint32_t)b[off + 2U] << 16) |
           ((uint32_t)b[off + 3U] << 24);
}

static void i915_put16(uint8_t *MB_NONNULL b, size_t off, uint16_t v) {
    b[off] = (uint8_t)(v & 0xffU);
    b[off + 1U] = (uint8_t)((v >> 8) & 0xffU);
}

static void i915_put32(uint8_t *MB_NONNULL b, size_t off, uint32_t v) {
    b[off] = (uint8_t)(v & 0xffU);
    b[off + 1U] = (uint8_t)((v >> 8) & 0xffU);
    b[off + 2U] = (uint8_t)((v >> 16) & 0xffU);
    b[off + 3U] = (uint8_t)((v >> 24) & 0xffU);
}

static void i915_put64(uint8_t *MB_NONNULL b, size_t off, uint64_t v) {
    i915_put32(b, off, (uint32_t)(v & 0xffffffffULL));
    i915_put32(b, off + 4U, (uint32_t)(v >> 32));
}

static uint64_t div_ceil_u64(uint64_t a, uint64_t b) {
    if (b == 0ULL) {
        return 0ULL;
    }
    return (a + b - 1ULL) / b;
}

static uint32_t popcount32(uint32_t x) {
    uint32_t n = 0U;
    while (x != 0U) {
        n += (x & 1U);
        x >>= 1;
    }
    return n;
}

static uint32_t ctz32(uint32_t x) {
    if (x == 0U) {
        return 32U;
    }
    uint32_t n = 0U;
    while ((x & 1U) == 0U) {
        n++;
        x >>= 1;
    }
    return n;
}

/* ---------------- PCI & Engine Helpers ---------------- */

bool mb_i915_match_pci(uint16_t vendor_id, uint16_t device_id,
                       enum mb_i915_chip *MB_NULLABLE out_chip) {
    if (vendor_id != MB_I915_VENDOR_INTEL) {
        return false;
    }
    enum mb_i915_chip chip = MB_I915_CHIP_CFL_S_GT2;
    switch (device_id) {
    case MB_I915_DEV_CFL_S_GT2:
    case MB_I915_DEV_CFL_S_GT2B:
    case MB_I915_DEV_CFL_S_GT2C:
        chip = MB_I915_CHIP_CFL_S_GT2;
        break;
    case MB_I915_DEV_CFL_H_GT2:
        chip = MB_I915_CHIP_CFL_H_GT2;
        break;
    case MB_I915_DEV_KBL_S_GT2:
        chip = MB_I915_CHIP_KBL_S_GT2;
        break;
    default:
        return false;
    }
    if (out_chip != nullptr) {
        *out_chip = chip;
    }
    return true;
}

const char *MB_NONNULL mb_i915_chip_name(enum mb_i915_chip chip) {
    switch (chip) {
    case MB_I915_CHIP_CFL_S_GT2:
        return "Coffee Lake-S GT2 (UHD Graphics 630)";
    case MB_I915_CHIP_CFL_H_GT2:
        return "Coffee Lake-H GT2 (UHD Graphics 630)";
    case MB_I915_CHIP_KBL_S_GT2:
        return "Kaby Lake-S GT2 (HD Graphics 630)";
    }
    return "Intel Gen 9.5";
}

uint32_t mb_i915_engine_mmio_base(enum mb_i915_engine eng) {
    switch (eng) {
    case MB_I915_ENG_RENDER:
        return 0x02000U;
    case MB_I915_ENG_COPY:
        return 0x22000U;
    case MB_I915_ENG_VIDEO:
        return 0x12000U;
    case MB_I915_ENG_ENHANCE:
        return 0x1a000U;
    }
    return 0x02000U;
}

const char *MB_NONNULL mb_i915_engine_name(enum mb_i915_engine eng) {
    switch (eng) {
    case MB_I915_ENG_RENDER:
        return "render";
    case MB_I915_ENG_COPY:
        return "copy";
    case MB_I915_ENG_VIDEO:
        return "video";
    case MB_I915_ENG_ENHANCE:
        return "video enhancement";
    }
    return "render";
}

uint16_t mb_i915_engine_class(enum mb_i915_engine eng) {
    return (uint16_t)eng;
}

size_t mb_i915_engine_lrc_pages(enum mb_i915_engine eng) {
    return (eng == MB_I915_ENG_RENDER) ? 22U : 2U;
}

bool mb_i915_engine_from_class(uint16_t cls, uint16_t instance,
                               enum mb_i915_engine *MB_NONNULL out_eng) {
    if (instance != 0U) {
        return false;
    }
    switch (cls) {
    case 0U:
        *out_eng = MB_I915_ENG_RENDER;
        return true;
    case 1U:
        *out_eng = MB_I915_ENG_COPY;
        return true;
    case 2U:
        *out_eng = MB_I915_ENG_VIDEO;
        return true;
    case 3U:
        *out_eng = MB_I915_ENG_ENHANCE;
        return true;
    default:
        return false;
    }
}

/* ---------------- GGTT & Stolen-Memory Handover ---------------- */

uint32_t mb_i915_ggtt_entries(uint16_t gmch_ctrl) {
    uint32_t n = ((uint32_t)gmch_ctrl >> 6) & 3U;
    if (n == 0U) {
        return 0U;
    }
    return (1U << n) << 17;
}

uint64_t mb_i915_ggtt_stolen_bytes(uint16_t gmch_ctrl) {
    uint64_t n = (uint64_t)(gmch_ctrl >> 8);
    if (n < 0xf0ULL) {
        return n << 25;
    }
    return (n - 0xf0ULL + 1ULL) << 22;
}

bool mb_i915_ggtt_entry(uint64_t pa, uint64_t *MB_NONNULL out_pte) {
    constexpr uint64_t GGTT_ADDR_MASK = 0x7ffffff000ULL;
    if ((pa & ~GGTT_ADDR_MASK) != 0ULL) {
        return false;
    }
    *out_pte = pa | 1ULL;
    return true;
}

mb_errno_t mb_i915_ggtt_handover(const mb_i915_fw_plane_t *MB_NULLABLE planes, size_t plane_count,
                                 uint64_t stolen_start, uint64_t stolen_end,
                                 bool (*MB_NONNULL read_pte)(void *MB_NULLABLE ctx, uint32_t idx,
                                                             uint64_t *MB_NONNULL out),
                                 void *MB_NULLABLE ctx, mb_i915_ggtt_handover_t *MB_NONNULL out) {
    if (planes == nullptr || plane_count == 0U) {
        return MB_ENOENT;
    }
    if (stolen_end <= stolen_start) {
        return MB_EINVAL;
    }
    uint64_t min_start = UINT64_MAX;
    uint64_t max_end = 0ULL;
    for (size_t i = 0U; i < plane_count; i++) {
        uint64_t s = (uint64_t)planes[i].surface_offset / MB_I915_PAGE;
        uint64_t bytes = (uint64_t)planes[i].pitch * (uint64_t)planes[i].height;
        uint64_t e = div_ceil_u64((uint64_t)planes[i].surface_offset + bytes, MB_I915_PAGE);
        if (s < min_start) {
            min_start = s;
        }
        if (e > max_end) {
            max_end = e;
        }
    }
    if (min_start > UINT32_MAX || max_end >= UINT32_MAX) {
        return MB_EINVAL;
    }
    uint32_t start = (uint32_t)min_start;
    uint32_t last = (uint32_t)max_end;
    /* Verify live pages + 1 scratch page immediately after are in stolen memory in order. */
    for (uint32_t n = start; n <= last; n++) {
        uint64_t pa = stolen_start + (uint64_t)n * MB_I915_PAGE;
        if (pa + MB_I915_PAGE > stolen_end) {
            return MB_EINVAL;
        }
        uint64_t want = 0ULL;
        uint64_t got = 0ULL;
        if (!mb_i915_ggtt_entry(pa, &want) || !read_pte(ctx, n, &got) || got != want) {
            return MB_EINVAL;
        }
    }
    out->keep_start = start;
    out->keep_end = last;
    out->scratch_pa = stolen_start + (uint64_t)last * MB_I915_PAGE;
    return MB_OK;
}

size_t mb_i915_ggtt_runs(const uint64_t *MB_NONNULL entries, size_t count,
                         mb_i915_ggtt_run_t *MB_NONNULL out_runs, size_t max_runs,
                         bool *MB_NULLABLE out_all) {
    constexpr uint64_t GGTT_ADDR_MASK = 0x7ffffff000ULL;
    size_t nruns = 0U;
    bool all = true;
    for (size_t i = 0U; i < count; i++) {
        uint64_t e = entries[i];
        bool valid = (e & 1ULL) != 0ULL;
        uint64_t pa = e & GGTT_ADDR_MASK;
        if (nruns > 0U) {
            mb_i915_ggtt_run_t *r = &out_runs[nruns - 1U];
            bool merged = false;
            if (r->target == MB_I915_GGTT_INVALID && !valid) {
                merged = true;
            } else if (r->target == MB_I915_GGTT_RANGE && valid) {
                if (pa == r->base_pa + (uint64_t)r->count * MB_I915_PAGE) {
                    merged = true;
                } else if (r->count == 1U && pa == r->base_pa) {
                    r->target = MB_I915_GGTT_PAGE;
                    merged = true;
                }
            } else if (r->target == MB_I915_GGTT_PAGE && valid && pa == r->base_pa) {
                merged = true;
            }
            if (merged) {
                r->count++;
                continue;
            }
        }
        if (nruns == max_runs) {
            all = false;
            break;
        }
        out_runs[nruns++] = (mb_i915_ggtt_run_t){
            .first = (uint32_t)i,
            .count = 1U,
            .target = valid ? MB_I915_GGTT_RANGE : MB_I915_GGTT_INVALID,
            .base_pa = valid ? pa : 0ULL,
        };
    }
    if (out_all != nullptr) {
        *out_all = all;
    }
    return nruns;
}

/* ---------------- 4-Level 48-Bit Per-Context PPGTT ---------------- */

static uint32_t ppgtt_idx(uint64_t va, uint32_t level) {
    return (uint32_t)((va >> (12U + 9U * level)) & 0x1ffU);
}

uint64_t mb_i915_ppgtt_page_pte(uint64_t pa, mb_i915_ppgtt_access_t acc) {
    uint64_t caching = acc.cached ? MB_I915_PTE_CACHED : MB_I915_PTE_UNCACHED;
    uint64_t wr = acc.writable ? MB_I915_PTE_WRITABLE : 0ULL;
    return (pa & MB_I915_PTE_ADDR_MASK) | MB_I915_PTE_PRESENT | wr | caching;
}

static void ppgtt_fill_table(const mb_i915_tbl_ops_t *MB_NONNULL ops, uint64_t table_pa,
                             uint64_t entry) {
    for (uint32_t i = 0U; i < 512U; i++) {
        ops->write_entry(ops->ctx, table_pa, i, entry);
    }
}

mb_errno_t mb_i915_ppgtt_init_nowhere(const mb_i915_tbl_ops_t *MB_NONNULL ops, uint64_t zeroes_pa,
                                      mb_i915_nowhere_t *MB_NONNULL out) {
    mb_i915_ppgtt_access_t ro = { .writable = false, .cached = true };
    out->zeroes_pa = zeroes_pa & MB_I915_PTE_ADDR_MASK;
    out->level_pte[0] = mb_i915_ppgtt_page_pte(out->zeroes_pa, ro);
    for (uint32_t lv = 0U; lv < 3U; lv++) {
        uint64_t tpa = 0ULL;
        mb_errno_t err = ops->alloc_table(ops->ctx, &tpa);
        if (mb_is_err(err)) {
            return err;
        }
        ppgtt_fill_table(ops, tpa, out->level_pte[lv]);
        out->level_pte[lv + 1U] = (tpa & MB_I915_PTE_ADDR_MASK) | MB_I915_PTE_TABLE;
    }
    return MB_OK;
}

mb_errno_t mb_i915_ppgtt_create(const mb_i915_tbl_ops_t *MB_NONNULL ops,
                                const mb_i915_nowhere_t *MB_NONNULL nowhere,
                                uint64_t *MB_NONNULL out_root_pa) {
    uint64_t root = 0ULL;
    mb_errno_t err = ops->alloc_table(ops->ctx, &root);
    if (mb_is_err(err)) {
        return err;
    }
    ppgtt_fill_table(ops, root, nowhere->level_pte[3]);
    *out_root_pa = root;
    return MB_OK;
}

mb_errno_t mb_i915_ppgtt_map(const mb_i915_tbl_ops_t *MB_NONNULL ops,
                             const mb_i915_nowhere_t *MB_NONNULL nowhere, uint64_t root_pa,
                             uint64_t va, const uint64_t *MB_NONNULL pas, size_t page_count,
                             mb_i915_ppgtt_access_t acc) {
    if ((va & (MB_I915_PAGE - 1ULL)) != 0ULL) {
        return MB_EINVAL;
    }
    if (page_count == 0U) {
        return MB_OK;
    }
    if (va >= MB_I915_PPGTT_END || (uint64_t)page_count > (MB_I915_PPGTT_END - va) / MB_I915_PAGE) {
        return MB_EINVAL;
    }

    size_t done = 0U;
    while (done < page_count) {
        uint64_t cur_va = va + (uint64_t)done * MB_I915_PAGE;
        uint64_t cur_tbl = root_pa;
        for (uint32_t lv = 3U; lv >= 1U; lv--) {
            uint32_t idx = ppgtt_idx(cur_va, lv);
            uint64_t ent = ops->read_entry(ops->ctx, cur_tbl, idx);
            if (ent == nowhere->level_pte[lv]) {
                uint64_t child_pa = 0ULL;
                mb_errno_t err = ops->alloc_table(ops->ctx, &child_pa);
                if (mb_is_err(err)) {
                    /* All-or-nothing rollback of already mapped pages. */
                    mb_i915_ppgtt_unmap(ops, nowhere, root_pa, va, done);
                    return err;
                }
                ppgtt_fill_table(ops, child_pa, nowhere->level_pte[lv - 1U]);
                ent = (child_pa & MB_I915_PTE_ADDR_MASK) | MB_I915_PTE_TABLE;
                ops->write_entry(ops->ctx, cur_tbl, idx, ent);
            }
            cur_tbl = ent & MB_I915_PTE_ADDR_MASK;
        }
        uint32_t first = ppgtt_idx(cur_va, 0U);
        size_t chunk = 512U - (size_t)first;
        if (chunk > page_count - done) {
            chunk = page_count - done;
        }
        for (size_t k = 0U; k < chunk; k++) {
            ops->write_entry(ops->ctx, cur_tbl, first + (uint32_t)k,
                             mb_i915_ppgtt_page_pte(pas[done + k], acc));
        }
        done += chunk;
    }
    return MB_OK;
}

void mb_i915_ppgtt_unmap(const mb_i915_tbl_ops_t *MB_NONNULL ops,
                         const mb_i915_nowhere_t *MB_NONNULL nowhere, uint64_t root_pa,
                         uint64_t va, size_t page_count) {
    if ((va & (MB_I915_PAGE - 1ULL)) != 0ULL || page_count == 0U || va >= MB_I915_PPGTT_END) {
        return;
    }
    size_t done = 0U;
    while (done < page_count) {
        uint64_t cur_va = va + (uint64_t)done * MB_I915_PAGE;
        uint32_t first = ppgtt_idx(cur_va, 0U);
        size_t chunk = 512U - (size_t)first;
        if (chunk > page_count - done) {
            chunk = page_count - done;
        }
        uint64_t cur_tbl = root_pa;
        bool present = true;
        for (uint32_t lv = 3U; lv >= 1U; lv--) {
            uint64_t ent = ops->read_entry(ops->ctx, cur_tbl, ppgtt_idx(cur_va, lv));
            if (ent == nowhere->level_pte[lv] || (ent & MB_I915_PTE_PRESENT) == 0ULL) {
                present = false;
                break;
            }
            cur_tbl = ent & MB_I915_PTE_ADDR_MASK;
        }
        if (present) {
            for (size_t k = 0U; k < chunk; k++) {
                ops->write_entry(ops->ctx, cur_tbl, first + (uint32_t)k, nowhere->level_pte[0]);
            }
        }
        done += chunk;
    }
}

uint64_t mb_i915_ppgtt_walk(const mb_i915_tbl_ops_t *MB_NONNULL ops, uint64_t root_pa, uint64_t va) {
    uint64_t cur_tbl = root_pa;
    uint64_t ent = 0ULL;
    for (int lv = 3; lv >= 0; lv--) {
        ent = ops->read_entry(ops->ctx, cur_tbl, ppgtt_idx(va, (uint32_t)lv));
        if ((ent & MB_I915_PTE_PRESENT) == 0ULL) {
            return 0ULL;
        }
        cur_tbl = ent & MB_I915_PTE_ADDR_MASK;
    }
    return ent;
}

uint64_t mb_i915_canonical_va(uint64_t va) {
    if ((va & (1ULL << 47)) != 0ULL) {
        return va | 0xffff000000000000ULL;
    }
    return va & 0x0000ffffffffffffULL;
}

bool mb_i915_plain_va(uint64_t canonical_va, uint64_t *MB_NONNULL out_va) {
    uint64_t low = canonical_va & 0x0000ffffffffffffULL;
    if (mb_i915_canonical_va(low) != canonical_va) {
        return false;
    }
    *out_va = low;
    return true;
}

/* ---------------- OpRegion & Video BIOS Table (VBT) ---------------- */

mb_errno_t mb_i915_vbt_parse(const uint8_t *MB_NONNULL buf, size_t len,
                             mb_i915_vbt_t *MB_NONNULL out) {
    memset(out, 0, sizeof(*out));
    if (len < 32U || memcmp(buf, "$VBT", 4U) != 0) {
        return MB_ENOENT;
    }
    size_t vbt_size = (size_t)i915_u16(buf, 24U);
    if (vbt_size < 32U || vbt_size > len) {
        return MB_EINVAL;
    }
    uint32_t bdb_off = i915_u32(buf, 28U);
    if (bdb_off > vbt_size || vbt_size - bdb_off < 22U) {
        return MB_EINVAL;
    }
    const uint8_t *bdb = buf + bdb_off;
    size_t bdb_avail = vbt_size - bdb_off;
    if (memcmp(bdb, "BIOS_DATA_BLOCK", 15U) != 0) {
        return MB_ENOENT;
    }
    uint16_t version = i915_u16(bdb, 16U);
    size_t hdr_size = (size_t)i915_u16(bdb, 18U);
    size_t bdb_size = (size_t)i915_u16(bdb, 20U);
    if (bdb_size > bdb_avail || hdr_size > bdb_size) {
        return MB_EINVAL;
    }

    /* Walk BDB blocks to locate Block 2 (General Definitions). */
    const uint8_t *defs = nullptr;
    size_t defs_len = 0U;
    size_t at = hdr_size;
    while (at < bdb_size) {
        if (bdb_size - at < 3U) {
            return MB_EINVAL;
        }
        uint8_t blk_id = bdb[at];
        size_t blk_len = (size_t)i915_u16(bdb, at + 1U);
        if (bdb_size - at - 3U < blk_len) {
            return MB_EINVAL;
        }
        if (blk_id == 2U) {
            defs = bdb + at + 3U;
            defs_len = blk_len;
            break;
        }
        at += 3U + blk_len;
    }
    if (defs == nullptr || defs_len < 5U) {
        return MB_ENOENT;
    }
    size_t entry_sz = (size_t)defs[4];
    if (entry_sz < 26U) {
        return MB_EINVAL;
    }

    out->version = version;
    static const uint8_t k_boost_tab[3] = { 1U, 3U, 7U };
    for (size_t off = 5U; off + entry_sz <= defs_len && out->output_count < MB_I915_MAX_PORTS;
         off += entry_sz) {
        const uint8_t *e = defs + off;
        uint16_t kind = i915_u16(e, 2U);
        if (kind == 0U) {
            continue;
        }
        enum mb_i915_port port = MB_I915_PORT_A;
        switch (e[16]) {
        case 1U:
        case 7U:
            port = MB_I915_PORT_B;
            break;
        case 2U:
        case 8U:
            port = MB_I915_PORT_C;
            break;
        case 3U:
        case 9U:
            port = MB_I915_PORT_D;
            break;
        case 10U:
            port = MB_I915_PORT_A;
            break;
        case 11U:
        case 12U:
            port = MB_I915_PORT_E;
            break;
        default:
            continue;
        }
        mb_i915_vbt_output_t *o = &out->outputs[out->output_count++];
        memset(o, 0, sizeof(*o));
        o->port = port;
        o->hdmi = ((kind & (1U << 4)) != 0U) && ((kind & (1U << 11)) == 0U);
        o->display_port = (kind & (1U << 2)) != 0U;
        o->internal = (kind & (1U << 12)) != 0U;

        /* CNP / H370 DDC pin mapping (3 -> 4, 4 -> 3). */
        switch (e[19]) {
        case 1U:
            o->has_ddc = true;
            o->ddc_pin = 1U;
            break;
        case 2U:
            o->has_ddc = true;
            o->ddc_pin = 2U;
            break;
        case 3U:
            o->has_ddc = true;
            o->ddc_pin = 4U;
            break;
        case 4U:
            o->has_ddc = true;
            o->ddc_pin = 3U;
            break;
        default:
            o->has_ddc = false;
            break;
        }
        if (o->display_port) {
            switch (e[25]) {
            case 0x40U:
                o->has_aux = true;
                o->aux_port = MB_I915_PORT_A;
                break;
            case 0x10U:
                o->has_aux = true;
                o->aux_port = MB_I915_PORT_B;
                break;
            case 0x20U:
                o->has_aux = true;
                o->aux_port = MB_I915_PORT_C;
                break;
            case 0x30U:
                o->has_aux = true;
                o->aux_port = MB_I915_PORT_D;
                break;
            default:
                break;
            }
        }
        if (version >= 158U) {
            o->has_hdmi_level = true;
            o->hdmi_level = (uint8_t)(e[7] & 0x1fU);
        }
        if (version >= 196U && entry_sz > 37U && (e[23] & (1U << 3)) != 0U) {
            uint8_t hb = (uint8_t)((e[37] >> 4) & 0xfU);
            uint8_t db = (uint8_t)(e[37] & 0xfU);
            if (hb < 3U) {
                o->has_hdmi_boost = true;
                o->hdmi_boost = k_boost_tab[hb];
            }
            if (db < 3U) {
                o->has_dp_boost = true;
                o->dp_boost = k_boost_tab[db];
            }
        }
        uint8_t rate_code = (entry_sz > 38U) ? (uint8_t)(e[38] & 7U) : 0U;
        if (version >= 216U && version < 230U) {
            if (rate_code == 3U) {
                o->dp_rate = MB_I915_DP_RBR;
            } else if (rate_code == 2U) {
                o->dp_rate = MB_I915_DP_HBR;
            } else if (rate_code == 1U) {
                o->dp_rate = MB_I915_DP_HBR2;
            } else {
                o->dp_rate = MB_I915_DP_HBR3;
            }
        } else if (version >= 230U) {
            if (rate_code == 1U) {
                o->dp_rate = MB_I915_DP_RBR;
            } else if (rate_code == 2U) {
                o->dp_rate = MB_I915_DP_HBR;
            } else if (rate_code == 3U) {
                o->dp_rate = MB_I915_DP_HBR2;
            } else {
                o->dp_rate = MB_I915_DP_HBR3;
            }
        } else {
            o->dp_rate = MB_I915_DP_HBR3;
        }
    }
    return MB_OK;
}

mb_errno_t mb_i915_vbt_from_opregion(const uint8_t *MB_NONNULL region, size_t len,
                                     mb_i915_vbt_t *MB_NONNULL out) {
    if (len < 0x420U || memcmp(region, "IntelGraphicsMem", 16U) != 0) {
        return MB_ENOENT;
    }
    size_t mbox_end = (len < 0x1c00U) ? len : 0x1c00U;
    return mb_i915_vbt_parse(region + 0x400U, mbox_end - 0x400U, out);
}

size_t mb_i915_vbt_build_optiplex(uint8_t *MB_NONNULL out_opregion, size_t cap) {
    if (cap < MB_I915_OPREGION_LEN) {
        return 0U;
    }
    memset(out_opregion, 0, MB_I915_OPREGION_LEN);
    memcpy(out_opregion, "IntelGraphicsMem", 16U);

    uint8_t *vbt = out_opregion + 0x400U;
    constexpr size_t ENTRY_SZ = 38U;
    constexpr size_t NUM_ENTRIES = 5U;
    constexpr size_t DEFS_LEN = 5U + ENTRY_SZ * NUM_ENTRIES;
    constexpr size_t BDB_HDR = 22U;
    constexpr size_t BLOCKS_LEN = (3U + 5U) + (3U + DEFS_LEN);
    constexpr size_t BDB_SIZE = BDB_HDR + BLOCKS_LEN;
    constexpr size_t VBT_HDR = 48U;
    constexpr size_t VBT_SIZE = VBT_HDR + BDB_SIZE;

    memcpy(vbt, "$VBT SKYLAKE        ", 20U);
    i915_put16(vbt, 20U, 100U);
    i915_put16(vbt, 22U, (uint16_t)VBT_HDR);
    i915_put16(vbt, 24U, (uint16_t)VBT_SIZE);
    i915_put32(vbt, 28U, (uint32_t)VBT_HDR);

    uint8_t *bdb = vbt + VBT_HDR;
    memcpy(bdb, "BIOS_DATA_BLOCK ", 16U);
    i915_put16(bdb, 16U, 212U);
    i915_put16(bdb, 18U, (uint16_t)BDB_HDR);
    i915_put16(bdb, 20U, (uint16_t)BDB_SIZE);

    /* Block 1 dummy (5 bytes) */
    uint8_t *p = bdb + BDB_HDR;
    p[0] = 1U;
    i915_put16(p, 1U, 5U);
    p += 8U;

    /* Block 2 General Definitions */
    p[0] = 2U;
    i915_put16(p, 1U, (uint16_t)DEFS_LEN);
    uint8_t *defs = p + 3U;
    defs[0] = 2U;
    defs[4] = (uint8_t)ENTRY_SZ;

    static const struct {
        uint16_t kind;
        uint8_t port;
        uint8_t pin;
        uint8_t aux;
    } k_opti[NUM_ENTRIES] = {
        { 0x1806U, 10U, 3U, 0x40U }, /* Port A eDP internal */
        { 0x60d2U, 1U, 1U, 0x00U },  /* Port B HDMI */
        { 0x60d6U, 8U, 2U, 0x20U },  /* Port C DP/HDMI */
        { 0x60d6U, 9U, 3U, 0x30U },  /* Port D DP/HDMI (boost on D) */
        { 0x0000U, 0U, 0U, 0x00U },  /* Unused sentinel */
    };
    for (size_t i = 0U; i < NUM_ENTRIES; i++) {
        uint8_t *e = defs + 5U + i * ENTRY_SZ;
        i915_put16(e, 2U, k_opti[i].kind);
        e[7] = 8U;
        e[16] = k_opti[i].port;
        e[19] = k_opti[i].pin;
        e[23] = (k_opti[i].port == 9U) ? 8U : 0U;
        e[25] = k_opti[i].aux;
        e[37] = 0x20U;
    }
    return MB_I915_OPREGION_LEN;
}

/* ---------------- Display Clocks (CDCLK), HDMI WRPLL & Watermarks ---------------- */

static const uint32_t k_cdclk_rates[2][4] = {
    { 337500U, 450000U, 540000U, 675000U }, /* 8100 MHz PLL */
    { 308571U, 432000U, 540000U, 617143U }, /* 8640 MHz PLL */
};
static const uint32_t k_cdclk_select[4] = { 2U, 0U, 1U, 3U };

uint32_t mb_i915_cdclk_most(bool fast_pll_8640, uint32_t skl_dfsm) {
    uint32_t limit = (skl_dfsm >> 23) & 3U;
    return k_cdclk_rates[fast_pll_8640 ? 1U : 0U][3U - limit];
}

uint32_t mb_i915_cdclk_enough(bool fast_pll_8640, uint32_t pixel_khz) {
    const uint32_t *rates = k_cdclk_rates[fast_pll_8640 ? 1U : 0U];
    for (size_t i = 0U; i < 4U; i++) {
        if (rates[i] >= pixel_khz) {
            return rates[i];
        }
    }
    return rates[3];
}

bool mb_i915_cdclk_ctl_encode(bool fast_pll_8640, uint32_t khz, uint32_t *MB_NONNULL out_sel_dec) {
    const uint32_t *rates = k_cdclk_rates[fast_pll_8640 ? 1U : 0U];
    for (size_t i = 0U; i < 4U; i++) {
        if (rates[i] == khz) {
            uint32_t dec = (khz - 1000U + 250U) / 500U;
            *out_sel_dec = (k_cdclk_select[i] << 26) | (dec & 0x7ffU);
            return true;
        }
    }
    return false;
}

static bool wrpll_nearest(uint64_t bit_clock, const uint32_t *MB_NONNULL divs, size_t count,
                          uint32_t *MB_NONNULL out_code, uint32_t *MB_NONNULL out_div) {
    static const struct {
        uint64_t centre;
        uint32_t code;
    } k_centres[3] = {
        { 8400000000ULL, 3U },
        { 9000000000ULL, 1U },
        { 9600000000ULL, 0U },
    };
    bool found = false;
    uint64_t least = UINT64_MAX;
    for (size_t c = 0U; c < 3U; c++) {
        for (size_t i = 0U; i < count; i++) {
            uint64_t osc = (uint64_t)divs[i] * bit_clock;
            uint64_t diff =
                (osc >= k_centres[c].centre) ? (osc - k_centres[c].centre) : (k_centres[c].centre - osc);
            uint64_t off = (10000ULL * diff) / k_centres[c].centre;
            uint64_t limit = (osc >= k_centres[c].centre) ? 100ULL : 600ULL;
            if (off < limit && off < least) {
                least = off;
                *out_code = k_centres[c].code;
                *out_div = divs[i];
                found = true;
            }
        }
    }
    return found;
}

static bool wrpll_factors(uint32_t div, uint32_t *MB_NONNULL p, uint32_t *MB_NONNULL q,
                          uint32_t *MB_NONNULL k) {
    if (div == 3U || div == 9U) {
        *p = 3U;
        *q = 1U;
        *k = div / 3U;
        return true;
    }
    if (div == 5U) {
        *p = 1U;
        *q = 1U;
        *k = 5U;
        return true;
    }
    if (div == 7U) {
        *p = 7U;
        *q = 1U;
        *k = 1U;
        return true;
    }
    if (div == 15U) {
        *p = 3U;
        *q = 1U;
        *k = 5U;
        return true;
    }
    if (div == 21U) {
        *p = 7U;
        *q = 1U;
        *k = 3U;
        return true;
    }
    if (div == 35U) {
        *p = 7U;
        *q = 1U;
        *k = 5U;
        return true;
    }
    if ((div & 1U) != 0U) {
        return false;
    }
    uint32_t half = div / 2U;
    if (half == 1U || half == 2U || half == 3U || half == 5U) {
        *p = 2U;
        *q = 1U;
        *k = half;
        return true;
    }
    if ((half % 2U) == 0U) {
        *p = 2U;
        *q = half / 2U;
        *k = 2U;
        return true;
    }
    if ((half % 3U) == 0U) {
        *p = 3U;
        *q = half / 3U;
        *k = 2U;
        return true;
    }
    if ((half % 7U) == 0U) {
        *p = 7U;
        *q = half / 7U;
        *k = 2U;
        return true;
    }
    return false;
}

bool mb_i915_wrpll_hdmi(uint32_t pixel_khz, mb_i915_wrpll_t *MB_NONNULL out) {
    static const uint32_t k_even[36] = {
        4U,  6U,  8U,  10U, 12U, 14U, 16U, 18U, 20U, 24U, 28U, 30U, 32U, 36U, 40U, 42U, 44U, 48U,
        52U, 54U, 56U, 60U, 64U, 66U, 68U, 70U, 72U, 76U, 78U, 80U, 84U, 88U, 90U, 92U, 96U, 98U,
    };
    static const uint32_t k_odd[7] = { 3U, 5U, 7U, 9U, 15U, 21U, 35U };
    if (pixel_khz == 0U) {
        return false;
    }
    uint64_t bit_clock = (uint64_t)pixel_khz * 5000ULL;
    uint32_t centre_code = 0U;
    uint32_t divider = 0U;
    if (!wrpll_nearest(bit_clock, k_even, 36U, &centre_code, &divider) &&
        !wrpll_nearest(bit_clock, k_odd, 7U, &centre_code, &divider)) {
        return false;
    }
    uint32_t p = 0U, q = 0U, k = 0U;
    if (!wrpll_factors(divider, &p, &q, &k)) {
        return false;
    }
    uint32_t p_enc = 0U;
    if (p == 1U) {
        p_enc = 0U;
    } else if (p == 2U) {
        p_enc = 1U;
    } else if (p == 3U) {
        p_enc = 2U;
    } else if (p == 7U) {
        p_enc = 4U;
    } else {
        return false;
    }
    uint32_t k_enc = 0U;
    if (k == 5U) {
        k_enc = 0U;
    } else if (k == 2U) {
        k_enc = 1U;
    } else if (k == 3U) {
        k_enc = 2U;
    } else if (k == 1U) {
        k_enc = 3U;
    } else {
        return false;
    }

    constexpr uint64_t REF_HZ = 24000000ULL;
    uint64_t osc = bit_clock * (uint64_t)divider;
    uint64_t whole = osc / REF_HZ;
    uint64_t millionths = ((osc % REF_HZ) * 1000000ULL) / REF_HZ;
    uint64_t part = (millionths * 0x8000ULL) / 1000000ULL;
    if (whole > 0x1ffULL || part > 0x7fffULL || q > 0xffULL) {
        return false;
    }
    out->cfgcr1 = (1U << 31) | ((uint32_t)part << 9) | (uint32_t)whole;
    out->cfgcr2 = (q << 8) | ((q != 1U ? 1U : 0U) << 7) | (k_enc << 5) | (p_enc << 2) | centre_code;
    return true;
}

uint64_t mb_i915_wrpll_freq_hz(mb_i915_wrpll_t d) {
    static const uint32_t k_p[8] = { 1U, 2U, 3U, 0U, 7U, 0U, 0U, 0U };
    static const uint32_t k_k[4] = { 5U, 2U, 3U, 1U };
    uint32_t p = k_p[(d.cfgcr2 >> 2) & 7U];
    uint32_t k = k_k[(d.cfgcr2 >> 5) & 3U];
    uint32_t q = ((d.cfgcr2 & (1U << 7)) != 0U) ? ((d.cfgcr2 >> 8) & 0xffU) : 1U;
    uint64_t denom = (uint64_t)p * (uint64_t)q * (uint64_t)k * 5ULL;
    if (denom == 0ULL) {
        return 0ULL;
    }
    uint64_t steps = (uint64_t)(d.cfgcr1 & 0x1ffU) * 0x8000ULL + ((d.cfgcr1 >> 9) & 0x7fffULL);
    return (steps * 24000000ULL) / 0x8000ULL / denom;
}

bool mb_i915_large_dimms(uint32_t ch0, uint32_t ch1) {
    uint32_t mods[4] = { ch0 & 0xffffU, ch0 >> 16, ch1 & 0xffffU, ch1 >> 16 };
    bool any = false;
    for (size_t i = 0U; i < 4U; i++) {
        uint32_t gbits = (mods[i] & 0x3fU) * 8U;
        if (gbits == 0U) {
            continue;
        }
        any = true;
        uint32_t ranks = ((mods[i] >> 10) & 1U) + 1U;
        uint32_t width = 8U << ((mods[i] >> 8) & 3U);
        uint32_t chips = (ranks * 64U) / width;
        if (chips == 0U) {
            chips = 1U;
        }
        if ((gbits / chips) == 16U) {
            return true;
        }
    }
    return !any;
}

void mb_i915_ddb_split(const uint32_t *MB_NONNULL pipe_widths, size_t pipe_count,
                       uint32_t *MB_NONNULL out_starts, uint32_t *MB_NONNULL out_ends) {
    uint64_t total = 0ULL;
    for (size_t i = 0U; i < pipe_count; i++) {
        total += (uint64_t)pipe_widths[i];
    }
    uint64_t before = 0ULL;
    for (size_t i = 0U; i < pipe_count; i++) {
        if (pipe_widths[i] == 0U || total == 0ULL) {
            out_starts[i] = 0U;
            out_ends[i] = 0U;
            continue;
        }
        uint32_t st = (uint32_t)((MB_I915_DDB_BLOCKS * before) / total);
        before += (uint64_t)pipe_widths[i];
        uint32_t en = (uint32_t)((MB_I915_DDB_BLOCKS * before) / total);
        out_starts[i] = st;
        out_ends[i] = en;
    }
}

typedef struct {
    uint32_t blocks;
    uint32_t lines;
    bool valid;
    uint32_t needs;
} wm_wanted_t;

static uint32_t wm_planned_us(uint32_t us, enum mb_i915_tiling tiling) {
    if (us == 0U) {
        return 0U;
    }
    if (tiling == MB_I915_TILING_X) {
        return us + 15U;
    }
    return us;
}

static void wm_compute_wanted(const mb_i915_wm_load_t *MB_NONNULL load,
                              const mb_i915_wm_timing_t *MB_NONNULL timing,
                              const uint32_t *MB_NONNULL latency_us,
                              wm_wanted_t *MB_NONNULL out) {
    constexpr uint64_t ONE = 1ULL << 16;
    constexpr uint64_t BLOCK_BYTES = 512ULL;
    constexpr uint64_t Y_LINES = 8ULL;
    constexpr uint32_t MAX_LINES = 31U;

    memset(out, 0, sizeof(wm_wanted_t) * MB_I915_WM_LEVELS);
    uint64_t rate = (uint64_t)timing->pixel_khz;
    uint64_t htotal = (timing->htotal > 0U) ? (uint64_t)timing->htotal : 1ULL;
    uint64_t cpp = (uint64_t)load->bytes_per_pixel;
    uint64_t line_bytes = (uint64_t)load->width * cpp;
    bool y_tiled =
        (load->tiling == MB_I915_TILING_Y) || (load->tiling == MB_I915_TILING_Y_CCS);

    uint64_t line_blocks = 1ULL;
    if (y_tiled) {
        line_blocks = div_ceil_u64(div_ceil_u64(line_bytes * Y_LINES, BLOCK_BYTES) * ONE, Y_LINES);
    } else if (load->tiling == MB_I915_TILING_X) {
        line_blocks = div_ceil_u64(line_bytes, BLOCK_BYTES) * ONE;
    } else {
        line_blocks = (div_ceil_u64(line_bytes, BLOCK_BYTES) + 1ULL) * ONE;
    }
    if (line_blocks == 0ULL) {
        line_blocks = 1ULL;
    }
    uint64_t y_min = Y_LINES * line_blocks;
    uint64_t line_us = div_ceil_u64(htotal * 1000ULL, (rate > 0ULL) ? rate : 1ULL);

    uint64_t below = 0ULL;
    for (size_t n = 0U; n < MB_I915_WM_LEVELS; n++) {
        uint64_t us = (uint64_t)wm_planned_us(latency_us[n], load->tiling);
        if (us == 0ULL) {
            continue;
        }
        uint64_t read = div_ceil_u64(us * rate * cpp * ONE, 1000ULL * BLOCK_BYTES);
        uint64_t lines_read = div_ceil_u64(us * rate, htotal * 1000ULL) * line_blocks;
        uint64_t chosen = 0ULL;
        if (y_tiled) {
            chosen = (lines_read > y_min) ? lines_read : y_min;
        } else if (cpp * htotal < BLOCK_BYTES && line_bytes < BLOCK_BYTES) {
            chosen = lines_read;
        } else if (us >= line_us) {
            chosen = (read < lines_read) ? read : lines_read;
        } else {
            chosen = read;
        }
        uint64_t blocks = div_ceil_u64(chosen, ONE) + 1ULL;
        uint64_t lines = div_ceil_u64(chosen, line_blocks);
        if (n == 0U) {
            if (load->tiling == MB_I915_TILING_Y_CCS) {
                blocks += div_ceil_u64(y_min, ONE);
            }
            lines = 0ULL;
        } else {
            uint64_t lb_ceil = div_ceil_u64(line_blocks, ONE);
            if (blocks < lb_ceil) {
                blocks = lb_ceil;
            }
            if (y_tiled) {
                blocks += div_ceil_u64(y_min, ONE);
                lines += Y_LINES;
            } else {
                blocks += 1ULL;
            }
            if (blocks < below) {
                blocks = below;
            }
        }
        below = blocks;
        if (blocks > UINT32_MAX - 1U || lines > UINT32_MAX) {
            continue;
        }
        out[n].blocks = (uint32_t)blocks;
        out[n].lines = (uint32_t)lines;
        if (lines <= MAX_LINES) {
            out[n].valid = true;
            out[n].needs = (uint32_t)blocks + 1U;
        }
    }
}

static void wm_fill_levels(const wm_wanted_t *MB_NONNULL plan, uint32_t size, size_t usable,
                           mb_i915_wm_level_t *MB_NONNULL out) {
    for (size_t n = 0U; n < MB_I915_WM_LEVELS; n++) {
        bool en = (n <= usable) && plan[n].valid && (plan[n].needs <= size);
        if (en || n == 0U) {
            out[n] = (mb_i915_wm_level_t){
                .enabled = en,
                .blocks = plan[n].blocks,
                .lines = plan[n].lines,
            };
        } else {
            out[n] = (mb_i915_wm_level_t){
                .enabled = false,
                .blocks = out[n - 1U].blocks,
                .lines = out[n - 1U].lines,
            };
        }
    }
}

bool mb_i915_wm_share(uint32_t part_start, uint32_t part_end, bool alone,
                      const mb_i915_wm_timing_t *MB_NONNULL timing,
                      const uint32_t *MB_NONNULL latency_us,
                      const mb_i915_wm_load_t *MB_NONNULL planes, size_t plane_count,
                      const mb_i915_wm_load_t *MB_NULLABLE cursor,
                      mb_i915_wm_result_t *MB_NONNULL out) {
    memset(out, 0, sizeof(*out));
    if (part_end < part_start || plane_count > MB_I915_MAX_PLANES) {
        return false;
    }
    wm_wanted_t plans[MB_I915_MAX_PLANES][MB_I915_WM_LEVELS];
    for (size_t i = 0U; i < plane_count; i++) {
        if (planes[i].active) {
            wm_compute_wanted(&planes[i], timing, latency_us, plans[i]);
        }
    }
    mb_i915_wm_load_t largest_cur = {
        .active = true,
        .width = 256U,
        .height = 256U,
        .bytes_per_pixel = 4U,
        .tiling = MB_I915_TILING_LINEAR,
    };
    wm_wanted_t largest_plan[MB_I915_WM_LEVELS];
    wm_compute_wanted(&largest_cur, timing, latency_us, largest_plan);
    uint32_t cur_needs = 0U;
    for (size_t n = 0U; n < MB_I915_WM_LEVELS; n++) {
        if (!largest_plan[n].valid) {
            break;
        }
        cur_needs = largest_plan[n].needs;
    }
    uint32_t cur_min = alone ? 32U : 8U;
    uint32_t cur_blocks = (cur_needs > cur_min) ? cur_needs : cur_min;
    uint32_t size = part_end - part_start;
    if (size < cur_blocks) {
        return false;
    }
    uint32_t left = size - cur_blocks;
    out->cursor.start = part_end - cur_blocks;
    out->cursor.end = part_end;

    bool has_cur = (cursor != nullptr && cursor->active);
    wm_wanted_t cur_plan[MB_I915_WM_LEVELS];
    if (has_cur) {
        wm_compute_wanted(cursor, timing, latency_us, cur_plan);
    }

    /* Deepest usable level whose refill fits inside vblank. */
    bool found_usable = false;
    size_t usable = 0U;
    uint64_t htotal = (timing->htotal > 0U) ? (uint64_t)timing->htotal : 1ULL;
    for (size_t r = MB_I915_WM_LEVELS; r > 0U; r--) {
        size_t n = r - 1U;
        uint64_t lines =
            (n == 0U) ? 0ULL : div_ceil_u64((uint64_t)latency_us[n] * timing->pixel_khz, 1000ULL * htotal);
        if (latency_us[n] != 0U && lines < (uint64_t)timing->vblank) {
            usable = n;
            found_usable = true;
            break;
        }
    }
    if (!found_usable) {
        return false;
    }

    bool found_deepest = false;
    size_t deepest = 0U;
    uint32_t needed = 0U;
    for (size_t r = MB_I915_WM_LEVELS; r > 0U; r--) {
        size_t n = r - 1U;
        if (has_cur && (!cur_plan[n].valid || cur_plan[n].needs > cur_blocks)) {
            continue;
        }
        uint32_t sum = 0U;
        bool ok = true;
        for (size_t i = 0U; i < plane_count; i++) {
            if (!planes[i].active) {
                continue;
            }
            if (!plans[i][n].valid) {
                ok = false;
                break;
            }
            sum += plans[i][n].needs;
        }
        if (ok && sum <= left) {
            deepest = n;
            needed = sum;
            found_deepest = true;
            break;
        }
    }
    if (!found_deepest) {
        return false;
    }

    left -= needed;
    uint64_t total_rates = 0ULL;
    for (size_t i = 0U; i < plane_count; i++) {
        if (planes[i].active) {
            total_rates +=
                (uint64_t)planes[i].width * (uint64_t)planes[i].height * planes[i].bytes_per_pixel;
        }
    }
    uint32_t start = part_start;
    out->plane_count = plane_count;
    for (size_t i = 0U; i < plane_count; i++) {
        if (!planes[i].active) {
            continue;
        }
        uint64_t pr =
            (uint64_t)planes[i].width * (uint64_t)planes[i].height * planes[i].bytes_per_pixel;
        uint64_t extra64 = div_ceil_u64((uint64_t)left * pr, (total_rates > 0ULL) ? total_rates : 1ULL);
        uint32_t extra = (extra64 > left) ? left : (uint32_t)extra64;
        left -= extra;
        total_rates -= pr;
        uint32_t end = start + plans[i][deepest].needs + extra;
        out->planes[i].start = start;
        out->planes[i].end = end;
        wm_fill_levels(plans[i], end - start, usable, out->planes[i].levels);
        start = end;
    }
    if (has_cur) {
        wm_fill_levels(cur_plan, cur_blocks, usable, out->cursor.levels);
    }

    /* Check if memory clock may change (30 us SAGV threshold at common deepest level). */
    size_t common = MB_I915_WM_LEVELS;
    for (size_t i = 0U; i < plane_count; i++) {
        if (!planes[i].active) {
            continue;
        }
        size_t d = 0U;
        for (size_t n = 0U; n < MB_I915_WM_LEVELS; n++) {
            if (out->planes[i].levels[n].enabled) {
                d = n;
            }
        }
        if (d < common) {
            common = d;
        }
    }
    if (has_cur) {
        size_t d = 0U;
        for (size_t n = 0U; n < MB_I915_WM_LEVELS; n++) {
            if (out->cursor.levels[n].enabled) {
                d = n;
            }
        }
        if (d < common) {
            common = d;
        }
    }
    bool sagv_ok = true;
    if (common < MB_I915_WM_LEVELS) {
        for (size_t i = 0U; i < plane_count; i++) {
            if (planes[i].active && wm_planned_us(latency_us[common], planes[i].tiling) < 30U) {
                sagv_ok = false;
            }
        }
        if (has_cur && wm_planned_us(latency_us[common], cursor->tiling) < 30U) {
            sagv_ok = false;
        }
    }
    out->memory_clock_may_change = sagv_ok;
    return true;
}

uint32_t mb_i915_wm_level_reg(mb_i915_wm_level_t lv) {
    return ((lv.enabled ? 1U : 0U) << 31) | ((lv.lines & 0x1fU) << 14) | (lv.blocks & 0x7ffU);
}

uint32_t mb_i915_wm_share_reg(const mb_i915_wm_share_t *MB_NONNULL sh) {
    if (sh->start >= sh->end) {
        return 0U;
    }
    return ((sh->end - 1U) << 16) | sh->start;
}

/* ---------------- HDMI / DP HDA Audio Bridge ---------------- */

bool mb_i915_sound_pack_eld(const uint8_t *MB_NONNULL data, size_t len,
                            mb_i915_sound_eld_t *MB_NONNULL out) {
    if (len > MB_I915_SOUND_ELD_WORDS * 4U) {
        return false;
    }
    memset(out, 0, sizeof(*out));
    for (size_t i = 0U; i < len; i++) {
        out->words[i / 4U] |= (uint32_t)data[i] << ((i % 4U) * 8U);
    }
    return true;
}

uint32_t mb_i915_sound_clock_reg(bool is_dp, uint32_t hdmi_pixel_khz) {
    constexpr uint32_t N_INDEX = 1U << 29;
    constexpr uint32_t N_GIVEN = 1U << 28;
    if (is_dp) {
        return N_INDEX;
    }
    static const uint32_t k_known[10] = {
        25175U, 25200U, 27000U, 27027U, 54000U, 54054U, 74176U, 74250U, 148352U, 148500U,
    };
    uint32_t pclk_idx = 1U;
    for (uint32_t i = 0U; i < 10U; i++) {
        if (k_known[i] == hdmi_pixel_khz) {
            pclk_idx = i;
            break;
        }
    }
    uint32_t n_bits = 0U;
    if (hdmi_pixel_khz == 296703U) {
        uint32_t n = 5824U;
        n_bits = N_GIVEN | ((n >> 12) << 20) | ((n & 0xfffU) << 4);
    } else if (hdmi_pixel_khz == 297000U) {
        uint32_t n = 5120U;
        n_bits = N_GIVEN | ((n >> 12) << 20) | ((n & 0xfffU) << 4);
    }
    return (pclk_idx << 16) | n_bits;
}

/* ---------------- Copy-Engine (BCS) Command Checker ---------------- */

bool mb_i915_bcs_reg_allowed(uint32_t reg_off) {
    uint32_t r = reg_off & 0x7ffffcU;
    if (r >= 0x22600U && r < 0x22680U) {
        return true;
    }
    switch (r) {
    case 0x2358U:
    case 0x235cU:
    case 0x4358U:
    case 0x435cU:
    case 0x22200U:
    case 0x22358U:
    case 0x2235cU:
    case 0x223a8U:
        return true;
    default:
        return false;
    }
}

enum bcs_len_kind : uint8_t {
    BCS_LEN_ONE = 0,
    BCS_LEN_BITS = 1,
    BCS_LEN_ONLY = 2,
};

typedef struct {
    bool valid;
    enum bcs_len_kind kind;
    uint32_t param; /* bit width or exact length */
    size_t reg_stride; /* 0 = no register operands */
} bcs_cmd_desc_t;

static bcs_cmd_desc_t bcs_decode_cmd(uint32_t head) {
    uint32_t client = head >> 29;
    if (client == 2U) {
        return (bcs_cmd_desc_t){ .valid = true, .kind = BCS_LEN_BITS, .param = 8U, .reg_stride = 0U };
    }
    if (client != 0U) {
        return (bcs_cmd_desc_t){ .valid = false };
    }
    uint32_t op = (head >> 23) & 0x3fU;
    switch (op) {
    case 0x00U:
    case 0x02U:
    case 0x03U:
    case 0x04U:
    case 0x05U:
    case 0x07U:
    case 0x08U:
    case 0x0bU:
        return (bcs_cmd_desc_t){ .valid = true, .kind = BCS_LEN_ONE, .param = 0U, .reg_stride = 0U };
    case 0x12U:
    case 0x13U:
    case 0x26U:
        return (bcs_cmd_desc_t){ .valid = true, .kind = BCS_LEN_BITS, .param = 6U, .reg_stride = 0U };
    case 0x20U:
    case 0x23U:
        return (bcs_cmd_desc_t){ .valid = true, .kind = BCS_LEN_BITS, .param = 10U, .reg_stride = 0U };
    case 0x22U:
        return (bcs_cmd_desc_t){ .valid = true, .kind = BCS_LEN_BITS, .param = 8U, .reg_stride = 2U };
    case 0x24U:
    case 0x29U:
        return (bcs_cmd_desc_t){ .valid = true, .kind = BCS_LEN_ONLY, .param = 4U, .reg_stride = 4U };
    case 0x2aU:
        return (bcs_cmd_desc_t){ .valid = true, .kind = BCS_LEN_ONLY, .param = 3U, .reg_stride = 1U };
    case 0x1aU:
    case 0x1cU:
    case 0x21U:
    case 0x2eU:
    case 0x2fU:
    case 0x36U:
        return (bcs_cmd_desc_t){ .valid = true, .kind = BCS_LEN_BITS, .param = 8U, .reg_stride = 0U };
    case 0x31U:
        return (bcs_cmd_desc_t){ .valid = true, .kind = BCS_LEN_ONLY, .param = 3U, .reg_stride = 0U };
    default:
        return (bcs_cmd_desc_t){ .valid = false };
    }
}

enum mb_i915_check_res mb_i915_bcs_check(const uint32_t *MB_NONNULL src_words, size_t src_count,
                                         uint64_t batch_va, uint32_t *MB_NONNULL dst_words,
                                         size_t dst_cap, mb_i915_bcs_checked_t *MB_NONNULL out) {
    constexpr uint32_t JUMP_EXACT = (0x31U << 23) | (1U << 8) | 1U;
    constexpr size_t MAX_BITMAP_WORDS = 128U; /* up to 8192 dwords = 32 KiB batch */
    uint64_t begun[MAX_BITMAP_WORDS];
    memset(begun, 0, sizeof(begun));
    memset(out, 0, sizeof(*out));

    size_t cap = (src_count < dst_cap) ? src_count : dst_cap;
    if (cap > MAX_BITMAP_WORDS * 64U) {
        cap = MAX_BITMAP_WORDS * 64U;
    }

    size_t at = 0U;
    for (;;) {
        if (at >= src_count) {
            return MB_I915_CHECK_BROKEN;
        }
        if (at >= cap) {
            return MB_I915_CHECK_UNREADABLE;
        }
        uint32_t head = src_words[at];
        dst_words[at] = head;
        if (head == MB_I915_MI_BATCH_BUFFER_END) {
            out->word_count = at + 1U;
            return MB_I915_CHECK_OK;
        }
        bcs_cmd_desc_t d = bcs_decode_cmd(head);
        if (!d.valid) {
            return MB_I915_CHECK_BROKEN;
        }
        size_t len = 1U;
        if (d.kind == BCS_LEN_ONE) {
            len = 1U;
        } else if (d.kind == BCS_LEN_BITS) {
            len = (size_t)(head & ((1U << d.param) - 1U)) + 2U;
        } else {
            size_t said = (size_t)(head & 0xffU) + 2U;
            if (said != (size_t)d.param) {
                return MB_I915_CHECK_BROKEN;
            }
            len = said;
        }
        if (len > src_count - at) {
            return MB_I915_CHECK_BROKEN;
        }
        if (len > cap - at) {
            return MB_I915_CHECK_UNREADABLE;
        }
        for (size_t k = 1U; k < len; k++) {
            dst_words[at + k] = src_words[at + k];
        }
        if (d.reg_stride != 0U) {
            for (size_t k = 1U; k < len; k += d.reg_stride) {
                if (!mb_i915_bcs_reg_allowed(dst_words[at + k])) {
                    return MB_I915_CHECK_FORBIDDEN;
                }
            }
        }
        begun[at / 64U] |= 1ULL << (at % 64U);

        if ((head >> 23) == 0x31U) {
            if (head != JUMP_EXACT) {
                return MB_I915_CHECK_FORBIDDEN;
            }
            uint64_t target_va = (uint64_t)dst_words[at + 1U] | ((uint64_t)dst_words[at + 2U] << 32);
            uint64_t delta = target_va - batch_va;
            if ((delta & 3ULL) != 0ULL) {
                return MB_I915_CHECK_BROKEN;
            }
            uint64_t to_word = delta / 4ULL;
            if (to_word > (uint64_t)at) {
                return MB_I915_CHECK_BROKEN;
            }
            size_t tw = (size_t)to_word;
            if ((begun[tw / 64U] & (1ULL << (tw % 64U))) == 0ULL) {
                return MB_I915_CHECK_BROKEN;
            }
            out->word_count = at + len;
            out->has_back_jump = true;
            out->jump_addr_word = at + 1U;
            out->jump_target_word = tw;
            return MB_I915_CHECK_OK;
        }
        at += len;
    }
}

void mb_i915_bcs_settle(uint32_t *MB_NONNULL words, const mb_i915_bcs_checked_t *MB_NONNULL chk,
                        uint64_t shadow_va) {
    if (!chk->has_back_jump) {
        return;
    }
    uint64_t to = shadow_va + (uint64_t)chk->jump_target_word * 4ULL;
    words[chk->jump_addr_word] = (uint32_t)(to & 0xffffffffULL);
    words[chk->jump_addr_word + 1U] = (uint32_t)(to >> 32);
}

/* ---------------- Workarounds, SSEU Topology & i915 Query Codecs ---------------- */

bool mb_i915_shape_decode(uint32_t fuse_9120, const uint32_t *MB_NONNULL eu_disable,
                          mb_i915_shape_t *MB_NONNULL out) {
    memset(out, 0, sizeof(*out));
    if (fuse_9120 == UINT32_MAX) {
        return false;
    }
    uint32_t slices = (fuse_9120 >> 25) & 7U;
    uint32_t subslices = (~(fuse_9120 >> 20)) & 0xfU;
    if (slices == 0U || subslices == 0U) {
        return false;
    }
    out->slices = slices;
    out->subslices = subslices;
    for (size_t s = 0U; s < 3U; s++) {
        if ((slices & (1U << s)) == 0U) {
            continue;
        }
        uint32_t dis = eu_disable[s];
        for (size_t ss = 0U; ss < 4U; ss++) {
            if ((subslices & (1U << ss)) != 0U) {
                uint8_t off = (uint8_t)((dis >> (ss * 8U)) & 0xffU);
                out->units[s][ss] = (uint8_t)(~off);
            }
        }
    }
    return true;
}

uint32_t mb_i915_shape_eu_count(const mb_i915_shape_t *MB_NONNULL shape) {
    uint32_t total = 0U;
    for (size_t s = 0U; s < 3U; s++) {
        for (size_t ss = 0U; ss < 4U; ss++) {
            total += popcount32((uint32_t)shape->units[s][ss]);
        }
    }
    return total;
}

uint32_t mb_i915_shape_power_rpcs(const mb_i915_shape_t *MB_NONNULL shape) {
    uint32_t nslices = popcount32(shape->slices);
    uint32_t by_slices = (nslices > 1U) ? ((1U << 18) | (nslices << 15)) : 0U;
    return (1U << 31) | by_slices | (8U << 4) | 8U;
}

size_t mb_i915_wa_chip_list(const mb_i915_shape_t *MB_NONNULL shape,
                            mb_i915_wa_fix_t *MB_NONNULL out, size_t cap) {
    mb_i915_wa_fix_t list[6] = {
        { 0x0fdcU, (3U << 26) | (3U << 24),
          (ctz32(shape->slices) << 26) | (ctz32(shape->subslices) << 24) },
        { 0x4ddcU, 0U, (1U << 31) | (1U << 27) },
        { 0x4090U, 0U, 1U << 25 },
        { 0x940cU, 0U, 1U << 14 },
        { 0x4ab0U, 0U, 1U << 18 },
        { 0x9044U, 0U, 1U << 30 },
    };
    size_t n = (cap < 6U) ? cap : 6U;
    memcpy(out, list, n * sizeof(mb_i915_wa_fix_t));
    return n;
}

size_t mb_i915_wa_display_list(mb_i915_wa_fix_t *MB_NONNULL out, size_t cap) {
    static const mb_i915_wa_fix_t k_disp[3] = {
        { 0x42080U, 0U, (1U << 15) | (1U << 3) },
        { 0x46430U, 0U, 1U << 13 },
        { 0xc2020U, 0U, 1U << 13 },
    };
    size_t n = (cap < 3U) ? cap : 3U;
    memcpy(out, k_disp, n * sizeof(mb_i915_wa_fix_t));
    return n;
}

size_t mb_i915_wa_render_list(mb_i915_wa_fix_t *MB_NONNULL out, size_t cap) {
    static const mb_i915_wa_fix_t k_ren[6] = {
        { 0x20e0U, 0U, (1U << 30) | (1U << 14) },
        { 0x20d4U, 0U, (1U << 18) | (1U << 2) },
        { 0xb004U, 0U, 1U << 7 },
        { 0xb11cU, 1U << 8, 1U << 2 },
        { 0xb118U, 1U << 22, 1U << 21 },
        { 0xb008U, 1U << 0, 0U },
    };
    size_t n = (cap < 6U) ? cap : 6U;
    memcpy(out, k_ren, n * sizeof(mb_i915_wa_fix_t));
    return n;
}

static uint32_t masked_set(uint32_t bits) {
    return (bits << 16) | bits;
}

static uint32_t masked_clear(uint32_t bits) {
    return bits << 16;
}

size_t mb_i915_wa_context_lri(uint32_t *MB_NONNULL out_words, size_t cap) {
    const struct {
        uint32_t reg;
        uint32_t val;
    } k_ctx[10] = {
        { 0x7014U, masked_set((1U << 13) | (1U << 8)) },
        { 0xe194U, masked_set((1U << 8) | (1U << 4) | (1U << 2)) },
        { 0xe4f0U, masked_set((1U << 15) | (1U << 8)) },
        { 0x7004U, masked_set((1U << 6) | (1U << 1)) },
        { 0xe188U, masked_clear(1U << 3) },
        { 0x7300U, masked_set((1U << 5) | (1U << 15) | (1U << 4)) },
        { 0xe184U, masked_set(1U << 1) },
        { 0xe180U, masked_set(1U << 13) },
        { 0x2580U, masked_clear(7U) | (1U << 2) },
        { 0xe100U, masked_set(1U << 4) },
    };
    constexpr size_t NEED = 1U + 20U + 1U;
    if (cap < NEED) {
        return 0U;
    }
    size_t w = 0U;
    out_words[w++] = MB_I915_MI_LOAD_REGISTER_IMM | (2U * 10U - 1U);
    for (size_t i = 0U; i < 10U; i++) {
        out_words[w++] = k_ctx[i].reg;
        out_words[w++] = k_ctx[i].val;
    }
    out_words[w++] = MB_I915_MI_NOOP;
    return w;
}

size_t mb_i915_query_encode_topology(const mb_i915_shape_t *MB_NONNULL shape,
                                     uint8_t *MB_NONNULL out, size_t cap) {
    constexpr size_t TOTAL = 16U + 1U + 3U + 12U; /* 32 bytes */
    if (cap < TOTAL) {
        return 0U;
    }
    memset(out, 0, TOTAL);
    i915_put16(out, 2U, 3U); /* max_slices */
    i915_put16(out, 4U, 4U); /* max_subslices */
    i915_put16(out, 6U, 8U); /* max_eus_per_subslice */
    i915_put16(out, 8U, 1U); /* subslice_offset */
    i915_put16(out, 10U, 1U); /* subslice_stride */
    i915_put16(out, 12U, 4U); /* eu_offset */
    i915_put16(out, 14U, 1U); /* eu_stride */
    out[16] = (uint8_t)(shape->slices & 0xffU);
    for (size_t s = 0U; s < 3U; s++) {
        out[17U + s] = ((shape->slices & (1U << s)) != 0U) ? (uint8_t)(shape->subslices & 0xffU) : 0U;
    }
    for (size_t s = 0U; s < 3U; s++) {
        for (size_t ss = 0U; ss < 4U; ss++) {
            out[20U + s * 4U + ss] = shape->units[s][ss];
        }
    }
    return TOTAL;
}

size_t mb_i915_query_encode_engines(uint8_t *MB_NONNULL out, size_t cap) {
    constexpr size_t HEAD = 16U;
    constexpr size_t EACH = 56U;
    constexpr size_t TOTAL = HEAD + MB_I915_ENGINE_COUNT * EACH; /* 240 bytes */
    if (cap < TOTAL) {
        return 0U;
    }
    memset(out, 0, TOTAL);
    i915_put32(out, 0U, (uint32_t)MB_I915_ENGINE_COUNT);
    for (size_t i = 0U; i < MB_I915_ENGINE_COUNT; i++) {
        uint8_t *e = out + HEAD + i * EACH;
        enum mb_i915_engine eng = (enum mb_i915_engine)i;
        i915_put16(e, 0U, mb_i915_engine_class(eng));
        i915_put16(e, 2U, 0U); /* instance 0 */
        i915_put64(e, 8U, 1ULL); /* I915_ENGINE_INFO_HAS_LOGICAL_INSTANCE */
        uint64_t caps = (eng == MB_I915_ENG_VIDEO) ? (1ULL | 2ULL) : 0ULL; /* HEVC | SCALER */
        i915_put64(e, 16U, caps);
    }
    return TOTAL;
}

size_t mb_i915_query_encode_regions(uint64_t sysmem_bytes, uint8_t *MB_NONNULL out, size_t cap) {
    constexpr size_t HEAD = 16U;
    constexpr size_t EACH = 88U;
    constexpr size_t TOTAL = HEAD + EACH; /* 104 bytes */
    if (cap < TOTAL) {
        return 0U;
    }
    memset(out, 0, TOTAL);
    i915_put32(out, 0U, 1U);
    i915_put64(out, HEAD + 8U, sysmem_bytes);  /* probed_size */
    i915_put64(out, HEAD + 16U, sysmem_bytes); /* unallocated_size */
    i915_put64(out, HEAD + 24U, sysmem_bytes); /* probed_cpu_visible_size */
    i915_put64(out, HEAD + 32U, sysmem_bytes); /* unallocated_cpu_visible_size */
    return TOTAL;
}

/* ---------------- LRC Context Image & Execlist 2-Slot Priority Queue ---------------- */

void mb_i915_lrc_prepare(uint32_t *MB_NONNULL image_words, size_t total_words,
                         enum mb_i915_engine eng, const mb_i915_lrc_start_t *MB_NONNULL start,
                         bool blank) {
    if (total_words < 2048U) {
        return;
    }
    static const uint32_t k_ring[14] = {
        0x244U, 0x034U, 0x030U, 0x038U, 0x03cU, 0x168U, 0x140U,
        0x110U, 0x11cU, 0x114U, 0x118U, 0x1c0U, 0x1c4U, 0x1c8U,
    };
    static const uint32_t k_tables[9] = {
        0x3a8U, 0x28cU, 0x288U, 0x284U, 0x280U, 0x27cU, 0x278U, 0x274U, 0x270U,
    };
    static const uint32_t k_rest[44] = {
        0x028U, 0x09cU, 0x0c0U, 0x178U, 0x17cU, 0x358U, 0x170U, 0x150U, 0x154U, 0x158U, 0x41cU,
        0x600U, 0x604U, 0x608U, 0x60cU, 0x610U, 0x614U, 0x618U, 0x61cU, 0x620U, 0x624U, 0x628U,
        0x62cU, 0x630U, 0x634U, 0x638U, 0x63cU, 0x640U, 0x644U, 0x648U, 0x64cU, 0x650U, 0x654U,
        0x658U, 0x65cU, 0x660U, 0x664U, 0x668U, 0x66cU, 0x670U, 0x674U, 0x678U, 0x67cU, 0x068U,
    };

    memset(image_words, 0, MB_I915_LRC_STATE_WORDS * sizeof(uint32_t));
    uint32_t *st = image_words + MB_I915_LRC_STATE_WORDS;
    if (blank) {
        memset(st, 0, 1024U * sizeof(uint32_t));
    }

    uint32_t base = mb_i915_engine_mmio_base(eng);
    size_t at = 1U;
    /* Load RING (14 regs, posted) */
    st[at++] = MB_I915_MI_LOAD_REGISTER_IMM | (1U << 12) | (2U * 14U - 1U);
    for (size_t i = 0U; i < 14U; i++) {
        st[at] = base + k_ring[i];
        at += 2U;
    }
    at += 3U;
    /* Load TABLES (9 regs, posted) */
    st[at++] = MB_I915_MI_LOAD_REGISTER_IMM | (1U << 12) | (2U * 9U - 1U);
    for (size_t i = 0U; i < 9U; i++) {
        st[at] = base + k_tables[i];
        at += 2U;
    }
    at += 13U;
    /* Load engine-specific register (RPCS 0xc8 for Render, 0x200 for others) */
    uint32_t own_reg = (eng == MB_I915_ENG_RENDER) ? 0xc8U : 0x200U;
    uint32_t own_posted = (eng == MB_I915_ENG_RENDER) ? 0U : (1U << 12);
    st[at++] = MB_I915_MI_LOAD_REGISTER_IMM | own_posted | 1U;
    st[at] = base + own_reg;
    at += 2U;
    at += 13U;
    /* Load REST (44 regs, posted) */
    st[at++] = MB_I915_MI_LOAD_REGISTER_IMM | (1U << 12) | (2U * 44U - 1U);
    for (size_t i = 0U; i < 44U; i++) {
        st[at] = base + k_rest[i];
        at += 2U;
    }
    if (blank) {
        st[at] = MB_I915_MI_BATCH_BUFFER_END;
    }

    constexpr uint32_t RESTORE_INHIBIT = 1U << 0;
    constexpr uint32_t RESOURCE_STREAMER = 1U << 1;
    constexpr uint32_t SAVE_INHIBIT = 1U << 2;
    constexpr uint32_t NO_WAIT_SWITCH = 1U << 3;
    st[0x03U] = masked_set(NO_WAIT_SWITCH) |
                masked_clear(RESTORE_INHIBIT | SAVE_INHIBIT | RESOURCE_STREAMER) |
                (blank ? RESTORE_INHIBIT : 0U);
    st[0x23U] = 0U; /* TIMESTAMP */
    st[0x65U] = 0U; /* BATCH_OFFSET */
    st[0x31U] = (uint32_t)(start->ppgtt_root >> 32);
    st[0x33U] = (uint32_t)(start->ppgtt_root & 0xffffffffULL);
    if (start->has_indirect) {
        st[0x1bU] = start->indirect_ggtt | (start->indirect_bytes / 64U);
        st[0x1dU] = 0x26U << 6;
    }
    st[0x55U] = (st[0x55U] & ~(1U << 8)) | masked_clear(1U << 8);
    st[0x09U] = start->ring_ggtt;
    st[0x0bU] = (start->ring_bytes - 4096U) | 1U;
    if (eng == MB_I915_ENG_RENDER) {
        st[0x43U] = start->rpcs_power;
    }
    mb_i915_lrc_rewind(image_words, 0U);
}

void mb_i915_lrc_rewind(uint32_t *MB_NONNULL image_words, uint32_t head) {
    image_words[MB_I915_LRC_STATE_WORDS + 0x05U] = head;
    image_words[MB_I915_LRC_STATE_WORDS + 0x07U] = head;
}

void mb_i915_lrc_set_tail(uint32_t *MB_NONNULL image_words, uint32_t tail) {
    image_words[MB_I915_LRC_STATE_WORDS + 0x07U] = tail;
}

uint64_t mb_i915_lrc_descriptor(uint32_t image_ggtt, uint32_t ctx_id, bool reload) {
    uint32_t flags = (1U << 0) | (3U << 3) | (1U << 8) | (reload ? (1U << 2) : 0U);
    return ((uint64_t)ctx_id << 32) | (uint64_t)(image_ggtt | flags);
}

bool mb_i915_seqno_done(uint32_t stored, uint32_t target) {
    return (int32_t)(stored - target) >= 0;
}

void mb_i915_queue_init(mb_i915_queue_t *MB_NONNULL q) {
    memset(q, 0, sizeof(*q));
}

mb_errno_t mb_i915_queue_add(mb_i915_queue_t *MB_NONNULL q, uint32_t ctx_id, int32_t priority,
                             uint32_t *MB_NONNULL out_slot) {
    for (uint32_t i = 0U; i < MB_I915_QUEUE_MAX_SLOTS; i++) {
        if (!q->slots[i].used) {
            memset(&q->slots[i], 0, sizeof(q->slots[i]));
            q->slots[i].used = true;
            q->slots[i].ctx_id = ctx_id;
            q->slots[i].priority = priority;
            *out_slot = i;
            return MB_OK;
        }
    }
    return MB_ENOSPC;
}

static bool qslot_has_slot(const mb_i915_queue_t *MB_NONNULL q, uint32_t slot) {
    if ((q->has_running[0] && q->running[0] == slot) ||
        (q->has_running[1] && q->running[1] == slot)) {
        return true;
    }
    if (q->has_given && ((q->given_present[0] && q->given[0] == slot) ||
                         (q->given_present[1] && q->given[1] == slot))) {
        return true;
    }
    return false;
}

bool mb_i915_queue_remove(mb_i915_queue_t *MB_NONNULL q, uint32_t slot) {
    if (slot >= MB_I915_QUEUE_MAX_SLOTS || !q->slots[slot].used || qslot_has_slot(q, slot)) {
        return false;
    }
    q->slots[slot].used = false;
    return true;
}

static bool qslot_has_work(const mb_i915_qslot_t *MB_NONNULL s) {
    return s->used && !s->barred && s->has_filled &&
           !mb_i915_seqno_done(s->stored_seqno, s->filled_seqno);
}

static int32_t qslot_rank(const mb_i915_qslot_t *MB_NONNULL s) {
    if (s->has_raised && !mb_i915_seqno_done(s->stored_seqno, s->raised_seqno) &&
        s->raised_prio > s->priority) {
        return s->raised_prio;
    }
    return s->priority;
}

static bool qslot_is_told(const mb_i915_qslot_t *MB_NONNULL s) {
    if (!s->has_filled) {
        return true;
    }
    return s->has_told && (s->told_tail == s->filled_end || s->told_tail == s->filled_spare);
}

void mb_i915_queue_fill(mb_i915_queue_t *MB_NONNULL q, uint32_t slot, uint32_t seqno,
                        uint32_t end_off, uint32_t spare_off) {
    if (slot >= MB_I915_QUEUE_MAX_SLOTS || !q->slots[slot].used) {
        return;
    }
    mb_i915_qslot_t *s = &q->slots[slot];
    if (!qslot_has_work(s)) {
        s->turn = ++q->clock;
    }
    s->has_filled = true;
    s->filled_seqno = seqno;
    s->filled_end = end_off;
    s->filled_spare = spare_off;
}

void mb_i915_queue_store_progress(mb_i915_queue_t *MB_NONNULL q, uint32_t slot, uint32_t seqno) {
    if (slot < MB_I915_QUEUE_MAX_SLOTS && q->slots[slot].used) {
        q->slots[slot].stored_seqno = seqno;
    }
}

void mb_i915_queue_set_priority(mb_i915_queue_t *MB_NONNULL q, uint32_t slot, int32_t priority) {
    if (slot < MB_I915_QUEUE_MAX_SLOTS && q->slots[slot].used) {
        q->slots[slot].priority = priority;
    }
}

bool mb_i915_queue_raise(mb_i915_queue_t *MB_NONNULL q, uint32_t slot, uint32_t seqno,
                         int32_t priority) {
    if (slot >= MB_I915_QUEUE_MAX_SLOTS || !q->slots[slot].used) {
        return false;
    }
    mb_i915_qslot_t *s = &q->slots[slot];
    if (priority <= s->priority || mb_i915_seqno_done(s->stored_seqno, seqno)) {
        return false;
    }
    uint32_t wish_seq = seqno;
    int32_t wish_prio = priority;
    if (s->has_raised && !mb_i915_seqno_done(s->stored_seqno, s->raised_seqno)) {
        if (mb_i915_seqno_done(s->raised_seqno, seqno)) {
            wish_seq = s->raised_seqno;
        }
        if (s->raised_prio > wish_prio) {
            wish_prio = s->raised_prio;
        }
    }
    bool changed = (!s->has_raised || s->raised_seqno != wish_seq || s->raised_prio != wish_prio);
    s->has_raised = true;
    s->raised_seqno = wish_seq;
    s->raised_prio = wish_prio;
    return changed;
}

void mb_i915_queue_bar(mb_i915_queue_t *MB_NONNULL q, uint32_t slot) {
    if (slot < MB_I915_QUEUE_MAX_SLOTS && q->slots[slot].used) {
        q->slots[slot].barred = true;
    }
}

static bool qslot_before(const mb_i915_queue_t *MB_NONNULL q, uint32_t a, uint32_t b) {
    int32_t ra = qslot_rank(&q->slots[a]);
    int32_t rb = qslot_rank(&q->slots[b]);
    if (ra != rb) {
        return ra > rb;
    }
    return q->slots[a].turn < q->slots[b].turn;
}

bool mb_i915_queue_next_list(mb_i915_queue_t *MB_NONNULL q, mb_i915_told_t *MB_NONNULL out_list) {
    memset(out_list, 0, sizeof(mb_i915_told_t) * 2U);
    if (q->has_given) {
        return false;
    }
    bool bp[2] = { false, false };
    uint32_t best[2] = { 0U, 0U };
    for (uint32_t i = 0U; i < MB_I915_QUEUE_MAX_SLOTS; i++) {
        if (!qslot_has_work(&q->slots[i])) {
            continue;
        }
        if (!bp[0] || qslot_before(q, i, best[0])) {
            bp[1] = bp[0];
            best[1] = best[0];
            bp[0] = true;
            best[0] = i;
        } else if (!bp[1] || qslot_before(q, i, best[1])) {
            bp[1] = true;
            best[1] = i;
        }
    }
    if (!bp[0]) {
        return false;
    }

    /* Compare against currently running slots that still have work. */
    bool np[2] = { false, false };
    uint32_t now[2] = { 0U, 0U };
    size_t nc = 0U;
    for (size_t k = 0U; k < 2U; k++) {
        if (q->has_running[k] && qslot_has_work(&q->slots[q->running[k]])) {
            np[nc] = true;
            now[nc] = q->running[k];
            nc++;
        }
    }
    bool same = (np[0] == bp[0] && (!np[0] || now[0] == best[0])) &&
                (np[1] == bp[1] && (!np[1] || now[1] == best[1]));
    bool all_told = qslot_is_told(&q->slots[best[0]]) &&
                    (!bp[1] || qslot_is_told(&q->slots[best[1]]));
    if (same && all_told) {
        return false;
    }

    q->has_given = true;
    for (size_t k = 0U; k < 2U; k++) {
        q->given_present[k] = bp[k];
        q->given[k] = best[k];
        if (bp[k]) {
            mb_i915_qslot_t *s = &q->slots[best[k]];
            uint32_t tail = s->filled_end;
            bool reload = false;
            /* WaIdleLiteRestore: never tell the same end twice without reload. */
            if (s->has_told && s->told_tail == s->filled_spare) {
                tail = s->filled_spare;
                reload = true;
            } else if (s->has_told && s->told_tail == s->filled_end) {
                tail = s->filled_spare;
                reload = false;
            }
            s->has_told = true;
            s->told_tail = tail;
            out_list[k] = (mb_i915_told_t){
                .present = true,
                .slot = best[k],
                .tail = tail,
                .reload = reload,
            };
        }
    }
    return true;
}

mb_errno_t mb_i915_queue_event(mb_i915_queue_t *MB_NONNULL q, uint32_t csb_status) {
    if ((csb_status & (MB_I915_CSB_WAS_IDLE | MB_I915_CSB_PREEMPTED)) != 0U) {
        if (!q->has_given) {
            return MB_EIO;
        }
        q->has_running[0] = q->given_present[0];
        q->running[0] = q->given[0];
        q->has_running[1] = q->given_present[1];
        q->running[1] = q->given[1];
        q->has_given = false;
        q->given_present[0] = false;
        q->given_present[1] = false;
        return MB_OK;
    }
    if (!q->has_running[0]) {
        return MB_EIO;
    }
    q->has_running[0] = q->has_running[1];
    q->running[0] = q->running[1];
    q->has_running[1] = false;
    q->running[1] = 0U;
    return MB_OK;
}

bool mb_i915_queue_turn_over(mb_i915_queue_t *MB_NONNULL q) {
    if (!q->has_running[0] || q->has_given) {
        return false;
    }
    uint32_t first = q->running[0];
    int32_t r0 = qslot_rank(&q->slots[first]);
    bool peer_waiting = false;
    for (uint32_t i = 0U; i < MB_I915_QUEUE_MAX_SLOTS; i++) {
        if (i != first && qslot_has_work(&q->slots[i]) && qslot_rank(&q->slots[i]) >= r0) {
            peer_waiting = true;
            break;
        }
    }
    if (!peer_waiting) {
        return false;
    }
    q->slots[first].turn = ++q->clock;
    return true;
}

bool mb_i915_queue_is_idle(const mb_i915_queue_t *MB_NONNULL q) {
    if (q->has_running[0] || q->has_running[1] || q->has_given) {
        return false;
    }
    for (uint32_t i = 0U; i < MB_I915_QUEUE_MAX_SLOTS; i++) {
        if (qslot_has_work(&q->slots[i])) {
            return false;
        }
    }
    return true;
}

void mb_i915_queue_reset_running(mb_i915_queue_t *MB_NONNULL q) {
    q->has_running[0] = false;
    q->has_running[1] = false;
    q->has_given = false;
    q->given_present[0] = false;
    q->given_present[1] = false;
}

/* ---------------- RPS Frequency Governor & Manual RC6 Sleep ---------------- */

uint32_t mb_i915_rps_mhz(uint8_t speed) {
    return ((uint32_t)speed * 50U + 2U) / 3U;
}

void mb_i915_rps_init(mb_i915_rps_t *MB_NONNULL g, mb_i915_rps_limits_t limits) {
    memset(g, 0, sizeof(*g));
    g->limits = limits;
    g->speed = limits.efficient;
    g->every_ms = 1ULL;
}

uint8_t mb_i915_rps_asked(const mb_i915_rps_t *MB_NONNULL g) {
    return g->awake ? g->speed : g->limits.slowest;
}

static uint8_t rps_clamp_move(const mb_i915_rps_t *MB_NONNULL g, int16_t delta, uint8_t floor_v) {
    int32_t v = (int32_t)g->speed + (int32_t)delta;
    if (v < (int32_t)floor_v) {
        v = (int32_t)floor_v;
    }
    if (v > (int32_t)g->limits.fastest) {
        v = (int32_t)g->limits.fastest;
    }
    return (uint8_t)v;
}

static uint64_t rps_calc_load(const uint64_t *MB_NONNULL before,
                              const uint64_t *MB_NONNULL now) {
    uint64_t d[4];
    for (size_t i = 0U; i < 4U; i++) {
        d[i] = (now[i] >= before[i]) ? (now[i] - before[i]) : 0ULL;
    }
    /* Sort descending (4 elements). */
    for (size_t i = 0U; i < 4U; i++) {
        for (size_t j = i + 1U; j < 4U; j++) {
            if (d[j] > d[i]) {
                uint64_t t = d[i];
                d[i] = d[j];
                d[j] = t;
            }
        }
    }
    return d[0] + (d[1] >> 1) + (d[2] >> 2);
}

bool mb_i915_rps_look(mb_i915_rps_t *MB_NONNULL g, uint64_t now_ns,
                      const uint64_t *MB_NONNULL busy_ns, bool works, bool hurry,
                      uint8_t *MB_NONNULL out_speed) {
    constexpr uint64_t MS_NS = 1000000ULL;
    if (!g->awake) {
        if (!works) {
            return false;
        }
        g->awake = true;
        g->at_ns = now_ns;
        memcpy(g->busy_ns, busy_ns, sizeof(g->busy_ns));
        g->every_ms = 1ULL;
        if (hurry) {
            g->speed = g->limits.fastest;
        }
        *out_speed = g->speed;
        return true;
    }
    if (hurry && g->speed < g->limits.fastest) {
        g->step = 0;
        g->at_ns = now_ns;
        memcpy(g->busy_ns, busy_ns, sizeof(g->busy_ns));
        g->every_ms = 1ULL;
        g->speed = g->limits.fastest;
        *out_speed = g->speed;
        return true;
    }
    uint64_t past = (now_ns >= g->at_ns) ? (now_ns - g->at_ns) : 0ULL;
    if (past < g->every_ms * MS_NS) {
        return false;
    }
    uint64_t load = rps_calc_load(g->busy_ns, busy_ns);
    g->at_ns = now_ns;
    memcpy(g->busy_ns, busy_ns, sizeof(g->busy_ns));
    if (load == 0ULL && !works) {
        g->awake = false;
        g->step = (g->step < 0) ? (int16_t)(g->step * 2) : -2;
        if (g->step < -256) {
            g->step = -256;
        }
        g->speed = rps_clamp_move(g, g->step, g->limits.efficient);
        if (g->speed == g->limits.efficient) {
            g->step = 0;
        }
        *out_speed = g->limits.slowest;
        return true;
    }
    bool up = (100ULL * load > 95ULL * past) && (g->speed < g->limits.fastest);
    bool down = (100ULL * load < 85ULL * past) && (g->speed > g->limits.slowest);
    if (!up && !down) {
        g->step = 0;
        g->every_ms = (g->every_ms * 2ULL < 20ULL) ? (g->every_ms * 2ULL) : 20ULL;
        return false;
    }
    bool same_way = up ? (g->step > 0) : (g->step < 0);
    if (same_way) {
        int32_t doubled = (int32_t)g->step * 2;
        if (doubled > 256) {
            doubled = 256;
        } else if (doubled < -256) {
            doubled = -256;
        }
        g->step = (int16_t)doubled;
    } else {
        g->step = up ? 1 : -1;
    }
    g->every_ms = 1ULL;
    g->speed = rps_clamp_move(g, g->step, g->limits.slowest);
    *out_speed = g->speed;
    return true;
}

bool mb_i915_rc6_is_spoilt(uint32_t kept_reg) {
    return (kept_reg == 0U || kept_reg == UINT32_MAX);
}

uint64_t mb_i915_rc6_micros(uint32_t before, uint32_t now) {
    return ((uint64_t)(now - before) * 128ULL) / 100ULL;
}

void mb_i915_rc6_init(mb_i915_rc6_t *MB_NONNULL rc6, uint32_t kept_reg) {
    memset(rc6, 0, sizeof(*rc6));
    rc6->kept_reg = kept_reg;
    rc6->spoilt = mb_i915_rc6_is_spoilt(kept_reg);
    rc6->enabled = !rc6->spoilt;
}

bool mb_i915_rc6_enter(mb_i915_rc6_t *MB_NONNULL rc6, bool all_engines_idle) {
    if (!rc6->enabled || rc6->spoilt || !all_engines_idle || rc6->sleeping) {
        return false;
    }
    if (mb_i915_rc6_is_spoilt(rc6->kept_reg)) {
        rc6->spoilt = true;
        rc6->enabled = false;
        return false;
    }
    rc6->sleeping = true;
    rc6->sleep_entries++;
    return true;
}

void mb_i915_rc6_exit(mb_i915_rc6_t *MB_NONNULL rc6, uint64_t elapsed_us) {
    if (!rc6->sleeping) {
        return;
    }
    rc6->sleeping = false;
    rc6->wake_exits++;
    rc6->slept_us += elapsed_us;
}

/* ---------------- Register-Faithful Gen 9.5 Hardware Simulator ---------------- */

static mb_errno_t sim_alloc_tbl(void *MB_NULLABLE ctx, uint64_t *MB_NONNULL out_pa) {
    mb_i915_sim_t *sim = (mb_i915_sim_t *)ctx;
    if (sim == nullptr || sim->table_used >= MB_I915_SIM_MAX_TABLES) {
        return MB_ENOMEM;
    }
    size_t idx = sim->table_used++;
    memset(&sim->tables[idx], 0, sizeof(sim->tables[idx]));
    *out_pa = MB_I915_SIM_TBL_BASE + (uint64_t)idx * MB_I915_PAGE;
    return MB_OK;
}

static uint64_t sim_read_ent(void *MB_NULLABLE ctx, uint64_t table_pa, uint32_t idx) {
    const mb_i915_sim_t *sim = (const mb_i915_sim_t *)ctx;
    if (sim == nullptr || idx >= 512U || table_pa < MB_I915_SIM_TBL_BASE) {
        return 0ULL;
    }
    size_t ti = (size_t)((table_pa - MB_I915_SIM_TBL_BASE) / MB_I915_PAGE);
    if (ti >= sim->table_used) {
        return 0ULL;
    }
    return sim->tables[ti].entries[idx];
}

static void sim_write_ent(void *MB_NULLABLE ctx, uint64_t table_pa, uint32_t idx, uint64_t val) {
    mb_i915_sim_t *sim = (mb_i915_sim_t *)ctx;
    if (sim == nullptr || idx >= 512U || table_pa < MB_I915_SIM_TBL_BASE) {
        return;
    }
    size_t ti = (size_t)((table_pa - MB_I915_SIM_TBL_BASE) / MB_I915_PAGE);
    if (ti < sim->table_used) {
        sim->tables[ti].entries[idx] = val;
    }
}

void mb_i915_sim_tbl_ops(mb_i915_sim_t *MB_NONNULL sim, mb_i915_tbl_ops_t *MB_NONNULL out) {
    out->ctx = sim;
    out->alloc_table = sim_alloc_tbl;
    out->read_entry = sim_read_ent;
    out->write_entry = sim_write_ent;
}

void mb_i915_sim_init(mb_i915_sim_t *MB_NONNULL sim, enum mb_i915_chip chip) {
    memset(sim, 0, sizeof(*sim));
    sim->chip = chip;
    if (chip == MB_I915_CHIP_KBL_S_GT2) {
        sim->device_id = MB_I915_DEV_KBL_S_GT2;
    } else if (chip == MB_I915_CHIP_CFL_H_GT2) {
        sim->device_id = MB_I915_DEV_CFL_H_GT2;
    } else {
        sim->device_id = MB_I915_DEV_CFL_S_GT2;
    }
    sim->revision = 0U;
    sim->gmch_ctrl = 0x01c1U; /* 8 MiB GGTT (1M entries), 32 MiB stolen */
    sim->stolen_base = 0xbd800000U;

    /* OptiPlex 3060 i3-8100/i5-8500 fuse layout: 1 slice, 3 subslices (0x7), 23 EUs. */
    uint32_t eu_dis[3] = { 0x00000100U, 0U, 0U };
    (void)mb_i915_shape_decode((1U << 25) | (1U << 23), eu_dis, &sim->shape);

    /* Populate OptiPlex 3060 VBT v212 outputs using sim->mem temporarily (zero stack bloat). */
    if (mb_i915_vbt_build_optiplex(sim->mem, sizeof(sim->mem)) != 0U) {
        (void)mb_i915_vbt_from_opregion(sim->mem, MB_I915_OPREGION_LEN, &sim->vbt);
    }
    memset(sim->mem, 0, MB_I915_OPREGION_LEN);

    mb_i915_rps_limits_t lim = {
        .slowest = 21U,   /* 350 MHz */
        .efficient = 21U, /* 350 MHz */
        .sure = 21U,      /* 350 MHz */
        .fastest = 66U,   /* 1100 MHz */
    };
    mb_i915_rps_init(&sim->rps, lim);
    mb_i915_rc6_init(&sim->rc6, 0xbd900000U); /* valid stolen RC6 context save base */

    sim->cdclk_khz = 337500U;
    sim->timestamp_ticks = 100000ULL;

    /* Reserve page 0 of sim->mem as read-only zeroes scratch page for PPGTT nowhere hierarchy. */
    mb_i915_tbl_ops_t ops = {};
    mb_i915_sim_tbl_ops(sim, &ops);
    (void)mb_i915_ppgtt_init_nowhere(&ops, MB_I915_SIM_MEM_BASE, &sim->nowhere);
}

static bool sim_translate(const mb_i915_sim_t *MB_NONNULL sim, uint64_t root_pa, uint64_t va,
                          bool for_write, size_t *MB_NONNULL out_off) {
    mb_i915_tbl_ops_t ops = {
        .ctx = (void *)(uintptr_t)sim,
        .alloc_table = sim_alloc_tbl,
        .read_entry = sim_read_ent,
        .write_entry = sim_write_ent,
    };
    uint64_t pte = mb_i915_ppgtt_walk(&ops, root_pa, va);
    if ((pte & MB_I915_PTE_PRESENT) == 0ULL) {
        return false;
    }
    if (for_write && (pte & MB_I915_PTE_WRITABLE) == 0ULL) {
        return false;
    }
    uint64_t pa = pte & MB_I915_PTE_ADDR_MASK;
    if (pa < MB_I915_SIM_MEM_BASE) {
        return false;
    }
    uint64_t page_off = pa - MB_I915_SIM_MEM_BASE;
    uint64_t full_off = page_off + (va & (MB_I915_PAGE - 1ULL));
    if (full_off + 4ULL > sizeof(sim->mem)) {
        return false;
    }
    *out_off = (size_t)full_off;
    return true;
}

bool mb_i915_sim_read_va(const mb_i915_sim_t *MB_NONNULL sim, uint64_t root_pa, uint64_t va,
                         uint32_t *MB_NONNULL out_val) {
    size_t off = 0U;
    if (!sim_translate(sim, root_pa, va & ~3ULL, false, &off)) {
        *out_val = 0U;
        return false;
    }
    *out_val = i915_u32(sim->mem, off);
    return true;
}

bool mb_i915_sim_write_va(mb_i915_sim_t *MB_NONNULL sim, uint64_t root_pa, uint64_t va,
                          uint32_t val) {
    size_t off = 0U;
    if (!sim_translate(sim, root_pa, va & ~3ULL, true, &off)) {
        return false;
    }
    i915_put32(sim->mem, off, val);
    return true;
}

mb_errno_t mb_i915_sim_exec_batch(mb_i915_sim_t *MB_NONNULL sim, enum mb_i915_engine eng,
                                  uint64_t root_pa, uint64_t batch_va, size_t max_words,
                                  bool *MB_NONNULL out_hung) {
    *out_hung = false;
    if (sim->wedged) {
        return MB_EIO;
    }
    if (sim->rc6.sleeping) {
        mb_i915_rc6_exit(&sim->rc6, 100ULL);
    }

    uint64_t pc = batch_va & 0x0000fffffffffffcULL;
    size_t steps = 0U;
    size_t limit = (max_words > 0U && max_words <= 4096U) ? max_words : 1024U;
    while (steps < limit) {
        uint32_t head = 0U;
        if (!mb_i915_sim_read_va(sim, root_pa, pc, &head)) {
            return MB_EFAULT;
        }
        steps++;
        sim->timestamp_ticks += 64ULL;

        if (head == MB_I915_MI_BATCH_BUFFER_END) {
            sim->engine_jobs[eng]++;
            sim->irq_count++;
            sim->consecutive_empty_resets = 0U;
            return MB_OK;
        }
        uint32_t client = head >> 29;
        if (client == 2U) {
            /* Blitter command (XY_SRC_COPY_BLT 0x53 or XY_COLOR_BLT 0x50). */
            uint32_t len = (head & 0xffU) + 2U;
            uint32_t blt_op = (head >> 22) & 0x7fU;
            if (blt_op == 0x53U && len >= 10U) {
                uint32_t wh = 0U, dst_lo = 0U, dst_hi = 0U, src_lo = 0U, src_hi = 0U;
                uint32_t br13 = 0U, spitch = 0U;
                (void)mb_i915_sim_read_va(sim, root_pa, pc + 4U, &br13);
                (void)mb_i915_sim_read_va(sim, root_pa, pc + 12U, &wh);
                (void)mb_i915_sim_read_va(sim, root_pa, pc + 16U, &dst_lo);
                (void)mb_i915_sim_read_va(sim, root_pa, pc + 20U, &dst_hi);
                (void)mb_i915_sim_read_va(sim, root_pa, pc + 28U, &spitch);
                (void)mb_i915_sim_read_va(sim, root_pa, pc + 32U, &src_lo);
                (void)mb_i915_sim_read_va(sim, root_pa, pc + 36U, &src_hi);
                uint32_t rows = (wh >> 16) & 0xffffU;
                uint32_t cols = wh & 0xffffU;
                uint32_t dpitch = br13 & 0xffffU;
                if (spitch == 0U) {
                    spitch = dpitch;
                }
                uint64_t dst_va = ((uint64_t)dst_hi << 32) | (uint64_t)dst_lo;
                uint64_t src_va = ((uint64_t)src_hi << 32) | (uint64_t)src_lo;
                for (uint32_t r = 0U; r < rows && r < 16U; r++) {
                    for (uint32_t c = 0U; c < cols && c < 1024U; c++) {
                        uint32_t v = 0U;
                        (void)mb_i915_sim_read_va(sim, root_pa, src_va + (uint64_t)r * spitch + c * 4U, &v);
                        (void)mb_i915_sim_write_va(sim, root_pa, dst_va + (uint64_t)r * dpitch + c * 4U, v);
                    }
                }
            } else if (blt_op == 0x50U && len >= 7U) {
                uint32_t br13 = 0U, wh = 0U, dst_lo = 0U, dst_hi = 0U, color = 0U;
                (void)mb_i915_sim_read_va(sim, root_pa, pc + 4U, &br13);
                (void)mb_i915_sim_read_va(sim, root_pa, pc + 12U, &wh);
                (void)mb_i915_sim_read_va(sim, root_pa, pc + 16U, &dst_lo);
                (void)mb_i915_sim_read_va(sim, root_pa, pc + 20U, &dst_hi);
                (void)mb_i915_sim_read_va(sim, root_pa, pc + 24U, &color);
                uint32_t rows = (wh >> 16) & 0xffffU;
                uint32_t cols = wh & 0xffffU;
                uint32_t dpitch = br13 & 0xffffU;
                uint64_t dst_va = ((uint64_t)dst_hi << 32) | (uint64_t)dst_lo;
                for (uint32_t r = 0U; r < rows && r < 16U; r++) {
                    for (uint32_t c = 0U; c < cols && c < 1024U; c++) {
                        (void)mb_i915_sim_write_va(sim, root_pa, dst_va + (uint64_t)r * dpitch + c * 4U, color);
                    }
                }
            }
            pc += (uint64_t)len * 4ULL;
            continue;
        }
        if (client == 3U) {
            /* 3D / PIPE_CONTROL / media packet: advance by dword length. */
            uint32_t len = (head & 0xffU) + 2U;
            pc += (uint64_t)len * 4ULL;
            continue;
        }
        if (client != 0U) {
            return MB_EINVAL;
        }

        uint32_t op = (head >> 23) & 0x3fU;
        if (op <= 0x0fU) {
            pc += 4ULL;
            continue;
        }
        if (op == 0x20U) {
            /* MI_STORE_DATA_IMM (4+ dwords: head, addr_lo, addr_hi, data0[, data1]). */
            uint32_t len = (head & 0x3ffU) + 2U;
            uint32_t lo = 0U, hi = 0U, val = 0U;
            if (len >= 4U) {
                (void)mb_i915_sim_read_va(sim, root_pa, pc + 4U, &lo);
                (void)mb_i915_sim_read_va(sim, root_pa, pc + 8U, &hi);
                uint64_t dst = ((uint64_t)hi << 32) | (uint64_t)(lo & ~3U);
                for (uint32_t k = 3U; k < len; k++) {
                    (void)mb_i915_sim_read_va(sim, root_pa, pc + (uint64_t)k * 4U, &val);
                    (void)mb_i915_sim_write_va(sim, root_pa, dst + (uint64_t)(k - 3U) * 4U, val);
                }
            }
            pc += (uint64_t)len * 4ULL;
            continue;
        }
        if (op == 0x22U) {
            /* MI_LOAD_REGISTER_IMM */
            uint32_t len = (head & 0xffU) + 2U;
            for (uint32_t k = 1U; k + 1U < len; k += 2U) {
                uint32_t reg = 0U, val = 0U;
                (void)mb_i915_sim_read_va(sim, root_pa, pc + (uint64_t)k * 4U, &reg);
                (void)mb_i915_sim_read_va(sim, root_pa, pc + (uint64_t)(k + 1U) * 4U, &val);
                if (reg >= 0x22600U && reg < 0x22680U) {
                    sim->bcs_gprs[(reg - 0x22600U) / 4U] = val;
                }
            }
            pc += (uint64_t)len * 4ULL;
            continue;
        }
        if (op == 0x2eU) {
            /* MI_COPY_MEM_MEM: dst_lo, dst_hi, src_lo, src_hi */
            uint32_t len = (head & 0xffU) + 2U;
            if (len >= 5U) {
                uint32_t dlo = 0U, dhi = 0U, slo = 0U, shi = 0U, val = 0U;
                (void)mb_i915_sim_read_va(sim, root_pa, pc + 4U, &dlo);
                (void)mb_i915_sim_read_va(sim, root_pa, pc + 8U, &dhi);
                (void)mb_i915_sim_read_va(sim, root_pa, pc + 12U, &slo);
                (void)mb_i915_sim_read_va(sim, root_pa, pc + 16U, &shi);
                uint64_t src = ((uint64_t)shi << 32) | (uint64_t)slo;
                uint64_t dst = ((uint64_t)dhi << 32) | (uint64_t)dlo;
                (void)mb_i915_sim_read_va(sim, root_pa, src, &val);
                (void)mb_i915_sim_write_va(sim, root_pa, dst, val);
            }
            pc += (uint64_t)len * 4ULL;
            continue;
        }
        if (op == 0x31U) {
            /* MI_BATCH_BUFFER_START: backward jump triggers hang watchdog detection! */
            uint32_t lo = 0U, hi = 0U;
            (void)mb_i915_sim_read_va(sim, root_pa, pc + 4U, &lo);
            (void)mb_i915_sim_read_va(sim, root_pa, pc + 8U, &hi);
            uint64_t target = (((uint64_t)hi << 32) | (uint64_t)lo) & 0x0000fffffffffffcULL;
            if (target <= pc) {
                *out_hung = true;
                return MB_EIO;
            }
            pc = target;
            continue;
        }
        /* Other valid MI commands: advance by their encoded length. */
        uint32_t len = (op == 0x12U || op == 0x13U || op == 0x26U) ? ((head & 0x3fU) + 2U)
                                                                   : ((head & 0xffU) + 2U);
        pc += (uint64_t)len * 4ULL;
    }

    *out_hung = true;
    return MB_EIO;
}

void mb_i915_sim_engine_reset(mb_i915_sim_t *MB_NONNULL sim, enum mb_i915_engine eng) {
    sim->engine_resets[eng]++;
    sim->total_resets++;
    sim->consecutive_empty_resets++;
    if (sim->consecutive_empty_resets >= 4U) {
        mb_i915_sim_gpu_reset(sim);
    }
}

void mb_i915_sim_gpu_reset(mb_i915_sim_t *MB_NONNULL sim) {
    sim->gpu_resets++;
    sim->total_resets++;
    if (sim->consecutive_empty_resets >= 8U) {
        sim->wedged = true;
    }
}

uint32_t mb_i915_sim_compute_crc(const uint8_t *MB_NONNULL data, size_t len) {
    uint32_t crc = 0xffffffffU;
    for (size_t i = 0U; i < len; i++) {
        crc ^= (uint32_t)data[i];
        for (uint32_t b = 0U; b < 8U; b++) {
            uint32_t mask = (uint32_t)-(int32_t)(crc & 1U);
            crc = (crc >> 1) ^ (0xedb88320U & mask);
        }
    }
    return ~crc;
}
