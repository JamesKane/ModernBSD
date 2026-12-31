/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026, James R Kane */
/*
 * Layer 2 Pure Zero-Raw Radeon RDNA2 & Southern Islands Hardware Engine
 * (docs/lld/radeon.md). Zero allocation, zero float, zero raw-boundary lines.
 */

#include <lib/radeon.h>
#include <mb/mem.h>
#include <stdckdint.h>

/* ---------------- Little-Endian Helpers ---------------- */

static inline uint16_t rd_le16(const uint8_t *MB_NONNULL p) {
    return (uint16_t)((uint32_t)p[0] | ((uint32_t)p[1] << 8));
}

static inline uint32_t rd_le32(const uint8_t *MB_NONNULL p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) |
           ((uint32_t)p[3] << 24);
}

static inline void wr_le16(uint8_t *MB_NONNULL p, uint16_t v) {
    p[0] = (uint8_t)(v & 0xffU);
    p[1] = (uint8_t)((v >> 8) & 0xffU);
}

static inline void wr_le32(uint8_t *MB_NONNULL p, uint32_t v) {
    p[0] = (uint8_t)(v & 0xffU);
    p[1] = (uint8_t)((v >> 8) & 0xffU);
    p[2] = (uint8_t)((v >> 16) & 0xffU);
    p[3] = (uint8_t)((v >> 24) & 0xffU);
}

static inline void wr_le64(uint8_t *MB_NONNULL p, uint64_t v) {
    wr_le32(p, (uint32_t)(v & 0xffffffffULL));
    wr_le32(p + 4U, (uint32_t)(v >> 32));
}

static uint16_t sum16(const uint8_t *MB_NONNULL p, size_t n) {
    uint32_t s = 0U;
    for (size_t i = 0U; i < n; i++) {
        s = (s + p[i]) & 0xffffU;
    }
    return (uint16_t)s;
}

/* ---------------- PCI Matching & Part Info ---------------- */

bool mb_radeon_match_pci(uint16_t vendor, uint16_t device,
                         enum mb_radeon_part *MB_NULLABLE out_part) {
    if (vendor != MB_RAD_PCI_VENDOR_AMD) {
        return false;
    }
    enum mb_radeon_part part = MB_RAD_PART_RAPHAEL;
    switch (device) {
    case MB_RAD_PCI_DEV_RAPHAEL:
    case MB_RAD_PCI_DEV_GRANITE_RIDGE:
        part = MB_RAD_PART_RAPHAEL;
        break;
    case MB_RAD_PCI_DEV_NAVI22:
    case 0x73d5U:
    case 0x73d3U:
        part = MB_RAD_PART_NAVI22;
        break;
    case MB_RAD_PCI_DEV_TAHITI:
    case 0x679aU:
    case 0x679eU:
        part = MB_RAD_PART_TAHITI;
        break;
    default:
        return false;
    }
    if (out_part != nullptr) {
        *out_part = part;
    }
    return true;
}

const char *MB_NONNULL mb_radeon_part_name(enum mb_radeon_part part) {
    switch (part) {
    case MB_RAD_PART_RAPHAEL:
        return "Radeon 610M (Raphael, RDNA2 GC 10.3.6)";
    case MB_RAD_PART_NAVI22:
        return "Radeon RX 6750 XT (Navi 22, RDNA2 GC 10.3.2)";
    case MB_RAD_PART_TAHITI:
        return "FirePro D700 (Tahiti XT, Southern Islands GCN 1.0)";
    }
    return "AMD Radeon";
}

bool mb_radeon_is_rdna2(enum mb_radeon_part part) {
    return part == MB_RAD_PART_RAPHAEL || part == MB_RAD_PART_NAVI22;
}

/* ---------------- amdgpu 3.64 UAPI Device Info & Struct Encoders ---------------- */

void mb_radeon_default_device_info(enum mb_radeon_part part,
                                   mb_radeon_device_info_t *MB_NONNULL out) {
    memset(out, 0, sizeof(*out));
    switch (part) {
    case MB_RAD_PART_RAPHAEL:
        out->device_id = MB_RAD_PCI_DEV_RAPHAEL;
        out->chip_rev = 1U;
        out->external_rev = 2U;
        out->pci_rev = 0xc2U;
        out->family = 149U;
        out->num_shader_engines = 1U;
        out->num_shader_arrays_per_engine = 1U;
        out->gpu_counter_freq = 100000U;
        out->max_engine_clock = 2200000ULL;
        out->min_engine_clock = 400000ULL;
        out->max_memory_clock = 3300000ULL;
        out->min_memory_clock = 3300000ULL;
        out->cu_active_number = 2U;
        out->cu_bitmap[0][0] = 0x3U;
        out->enabled_rb_pipes_mask = 1U;
        out->num_rb_pipes = 1U;
        out->num_hw_gfx_contexts = 8U;
        out->pcie_gen = 4U;
        out->pcie_num_lanes = 16U;
        out->ids_flags = 0x11ULL; /* APU + gang submit */
        out->virtual_address_offset = 0x10000ULL;
        out->virtual_address_max = 0x800000000000ULL;
        out->virtual_address_alignment = 4096U;
        out->pte_fragment_size = 2U << 20;
        out->gart_page_size = 4096U;
        out->ce_ram_size = 65536U;
        out->vram_type = 10U; /* DDR5 */
        out->vram_bit_width = 128U;
        out->wave_front_size = 32U;
        out->num_shader_visible_vgprs = 1024U;
        out->num_cu_per_sh = 2U;
        out->num_tcc_blocks = 2U;
        out->gs_vgt_table_depth = 32U;
        out->gs_prim_buffer_depth = 1792U;
        out->max_gs_waves_per_vgt = 32U;
        out->high_va_offset = 0xffff800000000000ULL;
        out->high_va_max = 0xffffffffffbf0000ULL;
        break;
    case MB_RAD_PART_NAVI22:
        out->device_id = MB_RAD_PCI_DEV_NAVI22;
        out->chip_rev = 0U;
        out->external_rev = 0x32U;
        out->pci_rev = 0xc0U;
        out->family = 143U;
        out->num_shader_engines = 2U;
        out->num_shader_arrays_per_engine = 2U;
        out->gpu_counter_freq = 100000U;
        out->max_engine_clock = 2600000ULL;
        out->min_engine_clock = 500000ULL;
        out->max_memory_clock = 1124000ULL;
        out->min_memory_clock = 96000ULL;
        out->cu_active_number = 40U;
        out->cu_bitmap[0][0] = 0x3ffU;
        out->cu_bitmap[0][1] = 0x3ffU;
        out->cu_bitmap[1][0] = 0x3ffU;
        out->cu_bitmap[1][1] = 0x3ffU;
        out->enabled_rb_pipes_mask = 0xffU;
        out->num_rb_pipes = 8U;
        out->num_hw_gfx_contexts = 8U;
        out->pcie_gen = 4U;
        out->pcie_num_lanes = 16U;
        out->ids_flags = 0ULL;
        out->virtual_address_offset = 0x10000ULL;
        out->virtual_address_max = 0x800000000000ULL;
        out->virtual_address_alignment = 4096U;
        out->pte_fragment_size = 4096U << MB_RAD_LARGEST_FRAG; /* 8 MiB */
        out->gart_page_size = 4096U;
        out->ce_ram_size = 65536U;
        out->vram_type = 9U; /* GDDR6 */
        out->vram_bit_width = 192U;
        out->wave_front_size = 32U;
        out->num_shader_visible_vgprs = 1024U;
        out->num_cu_per_sh = 10U;
        out->num_tcc_blocks = 12U;
        out->gs_vgt_table_depth = 32U;
        out->gs_prim_buffer_depth = 1792U;
        out->max_gs_waves_per_vgt = 32U;
        out->high_va_offset = 0xffff800000000000ULL;
        out->high_va_max = 0xffffffffffbf0000ULL;
        break;
    case MB_RAD_PART_TAHITI:
        out->device_id = MB_RAD_PCI_DEV_TAHITI;
        out->chip_rev = 0U;
        out->external_rev = 1U;
        out->pci_rev = 0x00U;
        out->family = 110U; /* SI */
        out->num_shader_engines = 2U;
        out->num_shader_arrays_per_engine = 2U;
        out->gpu_counter_freq = 27000U;
        out->max_engine_clock = 850000ULL;
        out->min_engine_clock = 300000ULL;
        out->max_memory_clock = 1370000ULL;
        out->min_memory_clock = 150000ULL;
        out->cu_active_number = 32U;
        out->cu_bitmap[0][0] = 0xffU;
        out->cu_bitmap[0][1] = 0xffU;
        out->cu_bitmap[1][0] = 0xffU;
        out->cu_bitmap[1][1] = 0xffU;
        out->enabled_rb_pipes_mask = 0xffU;
        out->num_rb_pipes = 8U;
        out->num_hw_gfx_contexts = 8U;
        out->pcie_gen = 3U;
        out->pcie_num_lanes = 16U;
        out->ids_flags = 0ULL;
        out->virtual_address_offset = 0x10000ULL;
        out->virtual_address_max = (MB_RAD_SI_VM_SPACE_PAGES * MB_RAD_PAGE) - ((4ULL << 20) + 8192ULL);
        out->virtual_address_alignment = 4096U;
        out->pte_fragment_size = 4096U << MB_RAD_LARGEST_FRAG; /* 8 MiB */
        out->gart_page_size = 4096U;
        out->ce_ram_size = 0x8000U;
        out->vram_type = 5U; /* GDDR5 */
        out->vram_bit_width = 384U;
        out->wave_front_size = 64U;
        out->num_shader_visible_vgprs = 256U;
        out->num_cu_per_sh = 8U;
        out->num_tcc_blocks = 12U;
        out->max_gs_waves_per_vgt = 32U;
        break;
    }
}

void mb_radeon_encode_device_info(const mb_radeon_device_info_t *MB_NONNULL d,
                                  uint8_t b[MB_NONNULL static MB_RAD_DEVICE_INFO_SIZE]) {
    memset(b, 0, MB_RAD_DEVICE_INFO_SIZE);
    wr_le32(b + 0U, d->device_id);
    wr_le32(b + 4U, d->chip_rev);
    wr_le32(b + 8U, d->external_rev);
    wr_le32(b + 12U, d->pci_rev);
    wr_le32(b + 16U, d->family);
    wr_le32(b + 20U, d->num_shader_engines);
    wr_le32(b + 24U, d->num_shader_arrays_per_engine);
    wr_le32(b + 28U, d->gpu_counter_freq);
    wr_le64(b + 32U, d->max_engine_clock);
    wr_le64(b + 40U, d->max_memory_clock);
    wr_le32(b + 48U, d->cu_active_number);
    for (size_t i = 0U; i < 4U; i++) {
        for (size_t j = 0U; j < 4U; j++) {
            wr_le32(b + 56U + 16U * i + 4U * j, d->cu_bitmap[i][j]);
        }
    }
    wr_le32(b + 120U, d->enabled_rb_pipes_mask);
    wr_le32(b + 124U, d->num_rb_pipes);
    wr_le32(b + 128U, d->num_hw_gfx_contexts);
    wr_le32(b + 132U, d->pcie_gen);
    wr_le64(b + 136U, d->ids_flags);
    wr_le64(b + 144U, d->virtual_address_offset);
    wr_le64(b + 152U, d->virtual_address_max);
    wr_le32(b + 160U, d->virtual_address_alignment);
    wr_le32(b + 164U, d->pte_fragment_size);
    wr_le32(b + 168U, d->gart_page_size);
    wr_le32(b + 172U, d->ce_ram_size);
    wr_le32(b + 176U, d->vram_type);
    wr_le32(b + 180U, d->vram_bit_width);
    wr_le32(b + 240U, d->wave_front_size);
    wr_le32(b + 244U, d->num_shader_visible_vgprs);
    wr_le32(b + 248U, d->num_cu_per_sh);
    wr_le32(b + 252U, d->num_tcc_blocks);
    wr_le32(b + 256U, d->gs_vgt_table_depth);
    wr_le32(b + 260U, d->gs_prim_buffer_depth);
    wr_le32(b + 264U, d->max_gs_waves_per_vgt);
    wr_le32(b + 268U, d->pcie_num_lanes);
    wr_le64(b + 336U, d->high_va_offset);
    wr_le64(b + 344U, d->high_va_max);
    wr_le32(b + 352U, d->pa_sc_tile_steering_override);
    wr_le64(b + 360U, (uint64_t)d->tcc_disabled_mask);
    wr_le64(b + 368U, d->min_engine_clock);
    wr_le64(b + 376U, d->min_memory_clock);
}

void mb_radeon_encode_hw_ip(const mb_radeon_hw_ip_t *MB_NONNULL ip,
                            uint8_t b[MB_NONNULL static MB_RAD_HW_IP_INFO_SIZE]) {
    memset(b, 0, MB_RAD_HW_IP_INFO_SIZE);
    wr_le32(b + 0U, ip->version_major);
    wr_le32(b + 4U, ip->version_minor);
    wr_le64(b + 8U, ip->capabilities);
    wr_le32(b + 16U, ip->ib_start_alignment);
    wr_le32(b + 20U, ip->ib_size_alignment);
    wr_le32(b + 24U, ip->available_rings);
    wr_le32(b + 28U, ip->ip_discovery_version);
}

void mb_radeon_encode_memory_info(const mb_radeon_heap_t *MB_NONNULL vram,
                                  const mb_radeon_heap_t *MB_NONNULL visible,
                                  const mb_radeon_heap_t *MB_NONNULL gtt,
                                  uint8_t b[MB_NONNULL static MB_RAD_MEMORY_INFO_SIZE]) {
    const mb_radeon_heap_t *hs[3] = { vram, visible, gtt };
    memset(b, 0, MB_RAD_MEMORY_INFO_SIZE);
    for (size_t i = 0U; i < 3U; i++) {
        wr_le64(b + 32U * i + 0U, hs[i]->total);
        wr_le64(b + 32U * i + 8U, hs[i]->usable);
        wr_le64(b + 32U * i + 16U, hs[i]->usage);
        wr_le64(b + 32U * i + 24U, hs[i]->max_allocation);
    }
}

void mb_radeon_encode_vram_gtt(uint64_t vram, uint64_t visible, uint64_t gtt,
                               uint8_t b[MB_NONNULL static MB_RAD_VRAM_GTT_SIZE]) {
    wr_le64(b + 0U, vram);
    wr_le64(b + 8U, visible);
    wr_le64(b + 16U, gtt);
}

bool mb_radeon_hw_ip_for_part(enum mb_radeon_part part, uint32_t ip_type,
                              mb_radeon_hw_ip_t *MB_NONNULL out) {
    memset(out, 0, sizeof(*out));
    if (part == MB_RAD_PART_TAHITI) {
        if (ip_type == MB_AMDGPU_IP_GFX) {
            *out = (mb_radeon_hw_ip_t){ .version_major = 6U,
                                        .version_minor = 0U,
                                        .ib_start_alignment = 32U,
                                        .ib_size_alignment = 32U,
                                        .available_rings = 0x1U };
            return true;
        }
        if (ip_type == MB_AMDGPU_IP_COMPUTE) {
            *out = (mb_radeon_hw_ip_t){ .version_major = 6U,
                                        .version_minor = 0U,
                                        .ib_start_alignment = 32U,
                                        .ib_size_alignment = 32U,
                                        .available_rings = 0x3U };
            return true;
        }
        if (ip_type == MB_AMDGPU_IP_DMA) {
            *out = (mb_radeon_hw_ip_t){ .version_major = 1U,
                                        .version_minor = 0U,
                                        .ib_start_alignment = 256U,
                                        .ib_size_alignment = 4U,
                                        .available_rings = 0x3U };
            return true;
        }
        return false;
    }
    uint32_t gc_disc = (part == MB_RAD_PART_RAPHAEL) ? 0x000a0306U : 0x000a0302U;
    uint32_t dma_disc = (part == MB_RAD_PART_RAPHAEL) ? 0x00050206U : 0x00050202U;
    if (ip_type == MB_AMDGPU_IP_GFX) {
        *out = (mb_radeon_hw_ip_t){ .version_major = 10U,
                                    .version_minor = 0U,
                                    .ib_start_alignment = 32U,
                                    .ib_size_alignment = 32U,
                                    .available_rings = 0x1U,
                                    .ip_discovery_version = gc_disc };
        return true;
    }
    if (ip_type == MB_AMDGPU_IP_COMPUTE) {
        *out = (mb_radeon_hw_ip_t){ .version_major = 10U,
                                    .version_minor = 0U,
                                    .ib_start_alignment = 32U,
                                    .ib_size_alignment = 32U,
                                    .available_rings = 0xfU,
                                    .ip_discovery_version = gc_disc };
        return true;
    }
    if (ip_type == MB_AMDGPU_IP_DMA) {
        *out = (mb_radeon_hw_ip_t){ .version_major = 5U,
                                    .version_minor = 2U,
                                    .ib_start_alignment = 256U,
                                    .ib_size_alignment = 4U,
                                    .available_rings = 0x1U,
                                    .ip_discovery_version = dma_disc };
        return true;
    }
    return false;
}

bool mb_radeon_mmr_allowed(enum mb_radeon_part part, uint32_t reg_dword,
                           uint32_t *MB_NULLABLE out_kept_value) {
    /* Kept registers answered from probed/configured driver values (GB_ADDR_CONFIG, etc.). */
    if (reg_dword == 0x263eU) {
        if (out_kept_value != nullptr) {
            *out_kept_value = (part == MB_RAD_PART_RAPHAEL)
                                  ? 0x42U
                                  : ((part == MB_RAD_PART_NAVI22) ? 0x344U : 0x12011003U);
        }
        return true;
    }
    if (part == MB_RAD_PART_TAHITI) {
        if (reg_dword == 0x9d8U) {
            if (out_kept_value != nullptr) {
                *out_kept_value = 0x00000055U;
            }
            return true;
        }
        if (reg_dword == 0xa0d4U) {
            if (out_kept_value != nullptr) {
                *out_kept_value = 0x2a00126aU;
            }
            return true;
        }
        if (reg_dword >= 0x2644U && reg_dword < 0x2664U) {
            if (out_kept_value != nullptr) {
                *out_kept_value = 0x00000000U;
            }
            return true;
        }
        static const uint32_t k_si_live[] = { 0x2004U, 0x2002U, 0x2005U, 0x2006U, 0x394U,  0x393U,
                                              0x340dU, 0x360dU, 0x21a0U, 0x219dU, 0x219eU, 0x219cU };
        for (size_t i = 0U; i < MB_ARRAY_LEN(k_si_live); i++) {
            if (k_si_live[i] == reg_dword) {
                if (out_kept_value != nullptr) {
                    *out_kept_value = 0U;
                }
                return true;
            }
        }
        return false;
    }

    static const uint32_t k_rdna2_live[] = { 0x2004U, 0x2002U, 0x2005U, 0x2006U, 0x200eU, 0x200fU,
                                             0x1285U, 0x1885U, 0x21a0U, 0x219dU, 0x219eU, 0x219cU,
                                             0x2087U, 0x2088U, 0x2089U, 0x2084U, 0x2085U, 0x2086U };
    for (size_t i = 0U; i < MB_ARRAY_LEN(k_rdna2_live); i++) {
        if (k_rdna2_live[i] == reg_dword) {
            if (out_kept_value != nullptr) {
                *out_kept_value = 0U;
            }
            return true;
        }
    }
    return false;
}

/* ---------------- IP Discovery Binary Table Parser ---------------- */

constexpr uint32_t DISC_IP_SIG = 0x53445049U;   /* "IPDS" */
constexpr uint32_t DISC_HARV_SIG = 0x56524148U; /* "HARV" */
constexpr uint32_t DISC_GC_ID = 0x4347U;

mb_errno_t mb_radeon_discovery_parse(const uint8_t *MB_NONNULL data, size_t len,
                                     mb_radeon_discovery_t *MB_NONNULL out) {
    memset(out, 0, sizeof(*out));
    if (len < 0x40U) {
        return MB_EINVAL;
    }
    if (rd_le32(data + 0x00U) != MB_RAD_DISC_SIG) {
        return MB_ENOEXEC;
    }
    uint16_t bin_size = rd_le16(data + 0x0aU);
    if (bin_size < 0x40U || bin_size > len || bin_size > MB_RAD_DISC_REGION_SIZE) {
        return MB_EINVAL;
    }
    uint16_t hdr_ck = rd_le16(data + 0x08U);
    /* Header checksum covers binary_header (first 0x40 bytes or up to table list) excluding [8..10]. */
    size_t hdr_len = (bin_size < 0x40U) ? bin_size : 0x40U;
    uint32_t calc = (uint32_t)sum16(data, 0x08U) + (uint32_t)sum16(data + 0x0aU, hdr_len - 0x0aU);
    if ((calc & 0xffffU) != hdr_ck) {
        return MB_EINVAL;
    }
    out->ver_major = rd_le16(data + 0x04U);
    out->ver_minor = rd_le16(data + 0x06U);

    /* Table list starts at 0x10: up to 4 entries (IP=0, GC=1, HARVEST=2, VCN=3), 8 bytes each:
     * offset(u16), checksum(u16), size(u16), padding(u16). */
    uint16_t ip_off = rd_le16(data + 0x10U);
    uint16_t ip_ck = rd_le16(data + 0x12U);
    uint16_t ip_sz = rd_le16(data + 0x14U);
    size_t ip_end = 0U;
    if (ip_sz < 16U || ckd_add(&ip_end, (size_t)ip_off, (size_t)ip_sz) || ip_end > bin_size) {
        return MB_EINVAL;
    }
    if (sum16(data + ip_off, ip_sz) != ip_ck) {
        return MB_EINVAL;
    }
    const uint8_t *ip_tbl = data + ip_off;
    if (rd_le32(ip_tbl + 0x00U) != DISC_IP_SIG) {
        return MB_ENOEXEC;
    }
    uint16_t num_dies = rd_le16(ip_tbl + 0x0aU);
    if (num_dies == 0U || num_dies > 16U) {
        return MB_EINVAL;
    }
    out->die_count = num_dies;

    size_t cur = (size_t)ip_off + 0x10U;
    for (uint16_t d = 0U; d < num_dies; d++) {
        size_t die_hdr_end = 0U;
        if (ckd_add(&die_hdr_end, cur, 4U) || die_hdr_end > ip_end) {
            return MB_EINVAL;
        }
        uint16_t num_ips = rd_le16(data + cur + 2U);
        cur = die_hdr_end;
        for (uint16_t i = 0U; i < num_ips; i++) {
            size_t ent_end = 0U;
            if (ckd_add(&ent_end, cur, 8U) || ent_end > ip_end) {
                return MB_EINVAL;
            }
            uint16_t hw_id = rd_le16(data + cur + 0U);
            uint8_t inst = data[cur + 2U];
            uint8_t nbases = data[cur + 3U];
            uint8_t major = data[cur + 4U];
            uint8_t minor = data[cur + 5U];
            uint8_t rev = data[cur + 6U];
            cur = ent_end;

            size_t bases_bytes = 0U;
            size_t bases_end = 0U;
            if (nbases > 8U || ckd_mul(&bases_bytes, (size_t)nbases, 4U) ||
                ckd_add(&bases_end, cur, bases_bytes) || bases_end > ip_end) {
                return MB_EINVAL;
            }
            if (d == 0U && out->ip_count < MB_RAD_DISC_MAX_IPS) {
                mb_radeon_ip_block_t *blk = &out->ips[out->ip_count++];
                memset(blk, 0, sizeof(*blk));
                blk->hw_id = hw_id;
                blk->instance = inst;
                blk->major = major;
                blk->minor = minor;
                blk->revision = rev;
                blk->base_count = (nbases > 5U) ? 5U : nbases;
                for (uint8_t b = 0U; b < blk->base_count; b++) {
                    blk->bases[b] = (uint64_t)rd_le32(data + cur + (size_t)b * 4U);
                }
            }
            cur = bases_end;
        }
    }

    /* Optional GC info table (slot 1 at 0x18). */
    uint16_t gc_off = rd_le16(data + 0x18U);
    uint16_t gc_ck = rd_le16(data + 0x1aU);
    uint16_t gc_sz = rd_le16(data + 0x1cU);
    if (gc_off != 0U && gc_sz >= 0x30U) {
        size_t gc_end = 0U;
        if (ckd_add(&gc_end, (size_t)gc_off, (size_t)gc_sz) || gc_end > bin_size ||
            sum16(data + gc_off, gc_sz) != gc_ck) {
            return MB_EINVAL;
        }
        const uint8_t *gt = data + gc_off;
        if (rd_le32(gt + 0x00U) != DISC_GC_ID) {
            return MB_EINVAL;
        }
        out->gc.present = true;
        out->gc.shader_engines = rd_le32(gt + 0x08U);
        out->gc.wgp0_per_sa = rd_le32(gt + 0x0cU);
        out->gc.wgp1_per_sa = rd_le32(gt + 0x10U);
        out->gc.rbs_per_se = rd_le32(gt + 0x14U);
        out->gc.l2_channels = rd_le32(gt + 0x18U);
        out->gc.wave_size = rd_le32(gt + 0x20U);
        out->gc.shader_arrays_per_se = rd_le32(gt + 0x2cU);
    }

    /* Optional Harvest table (slot 2 at 0x20). */
    uint16_t hv_off = rd_le16(data + 0x20U);
    uint16_t hv_ck = rd_le16(data + 0x22U);
    uint16_t hv_sz = rd_le16(data + 0x24U);
    if (hv_off != 0U && hv_sz >= 12U) {
        size_t hv_end = 0U;
        if (ckd_add(&hv_end, (size_t)hv_off, (size_t)hv_sz) || hv_end > bin_size ||
            sum16(data + hv_off, hv_sz) != hv_ck) {
            return MB_EINVAL;
        }
        const uint8_t *ht = data + hv_off;
        if (rd_le32(ht + 0x00U) != DISC_HARV_SIG) {
            return MB_EINVAL;
        }
        size_t max_ent = (hv_sz - 8U) / 4U;
        for (size_t i = 0U; i < max_ent && out->harvest_count < MB_RAD_DISC_MAX_HARVEST; i++) {
            uint16_t id = rd_le16(ht + 8U + i * 4U);
            uint8_t inst = ht[8U + i * 4U + 2U];
            if (id == 0U) {
                break;
            }
            out->harvest[out->harvest_count++] =
                (mb_radeon_harvest_t){ .hw_id = id, .instance = inst };
        }
    }

    return MB_OK;
}

size_t mb_radeon_discovery_build_synth(enum mb_radeon_part part, uint8_t *MB_NONNULL out,
                                       size_t cap) {
    constexpr size_t total = 0x160U;
    if (cap < total) {
        return 0U;
    }
    memset(out, 0, total);
    wr_le32(out + 0x00U, MB_RAD_DISC_SIG);
    wr_le16(out + 0x04U, 1U);
    wr_le16(out + 0x06U, 0U);
    wr_le16(out + 0x0aU, (uint16_t)total);

    /* IP table at 0x40 (size 0xb0). */
    const uint16_t ip_off = 0x40U;
    const uint16_t ip_sz = 0xb0U;
    uint8_t *ip = out + ip_off;
    wr_le32(ip + 0x00U, DISC_IP_SIG);
    wr_le16(ip + 0x0aU, 1U); /* 1 die */
    wr_le16(ip + 0x10U, 0U); /* die 0 */
    wr_le16(ip + 0x12U, 7U); /* 7 IP blocks */

    const uint8_t gc_rev = (part == MB_RAD_PART_RAPHAEL) ? 6U : 2U;
    const uint8_t sdma_rev = (part == MB_RAD_PART_RAPHAEL) ? 6U : 2U;
    const uint8_t dmu_min = (part == MB_RAD_PART_RAPHAEL) ? 1U : 0U;
    const uint8_t dmu_rev = (part == MB_RAD_PART_RAPHAEL) ? 5U : 0U;
    const uint8_t psp_maj = (part == MB_RAD_PART_RAPHAEL) ? 13U : 11U;
    const uint8_t psp_rev = (part == MB_RAD_PART_RAPHAEL) ? 5U : 11U;

    const struct {
        uint16_t id;
        uint8_t maj, min, rev;
        uint32_t base;
    } blocks[7] = {
        { MB_RAD_HW_GC, 10U, 3U, gc_rev, 0x00001260U },
        { MB_RAD_HW_SDMA0, 5U, 2U, sdma_rev, 0x00001260U },
        { MB_RAD_HW_DMU, 3U, dmu_min, dmu_rev, 0x00000012U },
        { MB_RAD_HW_MP0, psp_maj, 0U, psp_rev, 0x00016000U },
        { MB_RAD_HW_MP1, psp_maj, 0U, psp_rev, 0x00016000U },
        { MB_RAD_HW_OSSSYS, 5U, 2U, 1U, 0x000010a0U },
        { MB_RAD_HW_NBIF, 7U, 3U, 0U, 0x00000000U },
    };
    size_t pos = 0x14U;
    for (size_t i = 0U; i < 7U; i++) {
        wr_le16(ip + pos + 0U, blocks[i].id);
        ip[pos + 2U] = 0U;
        ip[pos + 3U] = 1U;
        ip[pos + 4U] = blocks[i].maj;
        ip[pos + 5U] = blocks[i].min;
        ip[pos + 6U] = blocks[i].rev;
        wr_le32(ip + pos + 8U, blocks[i].base);
        pos += 12U;
    }

    /* GC info table at 0xf0 (size 0x40). */
    const uint16_t gc_off = 0xf0U;
    const uint16_t gc_sz = 0x40U;
    uint8_t *gt = out + gc_off;
    wr_le32(gt + 0x00U, DISC_GC_ID);
    wr_le32(gt + 0x08U, (part == MB_RAD_PART_RAPHAEL) ? 1U : 2U);
    wr_le32(gt + 0x0cU, (part == MB_RAD_PART_RAPHAEL) ? 1U : 5U);
    wr_le32(gt + 0x10U, 0U);
    wr_le32(gt + 0x14U, (part == MB_RAD_PART_RAPHAEL) ? 1U : 4U);
    wr_le32(gt + 0x18U, (part == MB_RAD_PART_RAPHAEL) ? 2U : 12U);
    wr_le32(gt + 0x20U, 32U);
    wr_le32(gt + 0x2cU, (part == MB_RAD_PART_RAPHAEL) ? 1U : 2U);

    /* Harvest table at 0x130 (size 0x20). */
    const uint16_t hv_off = 0x130U;
    const uint16_t hv_sz = 0x20U;
    wr_le32(out + hv_off, DISC_HARV_SIG);

    /* Slot directory + checksums. */
    wr_le16(out + 0x10U, ip_off);
    wr_le16(out + 0x12U, sum16(out + ip_off, ip_sz));
    wr_le16(out + 0x14U, ip_sz);

    wr_le16(out + 0x18U, gc_off);
    wr_le16(out + 0x1aU, sum16(out + gc_off, gc_sz));
    wr_le16(out + 0x1cU, gc_sz);

    wr_le16(out + 0x20U, hv_off);
    wr_le16(out + 0x22U, sum16(out + hv_off, hv_sz));
    wr_le16(out + 0x24U, hv_sz);

    uint32_t hck = (uint32_t)sum16(out, 0x08U) + (uint32_t)sum16(out + 0x0aU, 0x40U - 0x0aU);
    wr_le16(out + 0x08U, (uint16_t)(hck & 0xffffU));
    return total;
}

const mb_radeon_ip_block_t *MB_NULLABLE mb_radeon_discovery_find(
    const mb_radeon_discovery_t *MB_NONNULL disc, uint16_t hw_id, uint8_t instance) {
    for (size_t i = 0U; i < disc->ip_count; i++) {
        if (disc->ips[i].hw_id == hw_id && disc->ips[i].instance == instance) {
            return &disc->ips[i];
        }
    }
    return nullptr;
}

/* ---------------- ACPI VFCT & AtomBIOS VBIOS Parser ---------------- */

mb_errno_t mb_radeon_vfct_find(const uint8_t *MB_NONNULL vfct, size_t len,
                               mb_radeon_pci_bdf_t target,
                               mb_radeon_vfct_match_t *MB_NONNULL out) {
    memset(out, 0, sizeof(*out));
    if (len < 0x38U) {
        return MB_EINVAL;
    }
    uint32_t tbl_len = rd_le32(vfct + 4U);
    if (tbl_len < 0x38U || tbl_len > len) {
        return MB_EINVAL;
    }
    size_t at = (size_t)rd_le32(vfct + 0x34U);
    bool have_other = false;
    mb_radeon_vfct_match_t other = {};

    while (at <= tbl_len && (tbl_len - at) >= 28U) {
        uint32_t bus = rd_le32(vfct + at + 0x00U);
        uint32_t dev = rd_le32(vfct + at + 0x04U);
        uint32_t func = rd_le32(vfct + at + 0x08U);
        uint16_t ven = rd_le16(vfct + at + 0x0cU);
        uint16_t did = rd_le16(vfct + at + 0x0eU);
        uint32_t ilen = rd_le32(vfct + at + 0x18U);
        size_t img_off = 0U;
        size_t end = 0U;
        if (ckd_add(&img_off, at, 28U) || ckd_add(&end, img_off, (size_t)ilen) || end > tbl_len) {
            if (have_other) {
                *out = other;
                return MB_OK;
            }
            return MB_EINVAL;
        }
        if (ilen != 0U && ven == target.vendor && did == target.device && dev == target.dev &&
            func == target.func) {
            if (bus == target.bus) {
                out->image_off = img_off;
                out->image_len = (size_t)ilen;
                out->exact_bus_match = true;
                return MB_OK;
            }
            if (!have_other) {
                have_other = true;
                other.image_off = img_off;
                other.image_len = (size_t)ilen;
                other.exact_bus_match = false;
            }
        }
        at = end;
    }
    if (have_other) {
        *out = other;
        return MB_OK;
    }
    return MB_ENOENT;
}

mb_errno_t mb_radeon_vbios_parse(const uint8_t *MB_NONNULL rom, size_t len,
                                 mb_radeon_vbios_t *MB_NONNULL out) {
    memset(out, 0, sizeof(*out));
    if (len < 0x4aU || rom[0] != 0x55U || rom[1] != 0xaaU) {
        return MB_ENOEXEC;
    }
    size_t hdr = (size_t)rd_le16(rom + 0x48U);
    size_t hdr_end = 0U;
    if (ckd_add(&hdr_end, hdr, 0x22U) || hdr_end > len) {
        return MB_ENOEXEC;
    }
    if (memcmp(rom + hdr + 4U, "ATOM", 4U) != 0 && memcmp(rom + hdr + 4U, "MOTA", 4U) != 0) {
        return MB_ENOEXEC;
    }
    size_t clist = (size_t)rd_le16(rom + hdr + 0x1eU);
    size_t dlist = (size_t)rd_le16(rom + hdr + 0x20U);
    size_t cend = 0U;
    size_t dend = 0U;
    if (ckd_add(&cend, clist, 4U) || cend > len || ckd_add(&dend, dlist, 4U) || dend > len) {
        return MB_ENOEXEC;
    }
    uint16_t csz = rd_le16(rom + clist);
    uint16_t dsz = rd_le16(rom + dlist);
    if (csz < 4U || dsz < 4U || ckd_add(&cend, clist, (size_t)csz) || cend > len ||
        ckd_add(&dend, dlist, (size_t)dsz) || dend > len) {
        return MB_ENOEXEC;
    }
    out->cmd_list_off = clist;
    out->data_list_off = dlist;
    out->cmd_count = (uint16_t)((csz - 4U) / 2U);
    out->data_count = (uint16_t)((dsz - 4U) / 2U);

    /* Data table 4 = FirmwareInfo (boot clocks at +0x08 and +0x0c; rev 2.2 mem module at +0x58). */
    if (out->data_count > 4U) {
        size_t fw_off = (size_t)rd_le16(rom + dlist + 4U + 8U);
        size_t fw_end = 0U;
        if (fw_off != 0U && !ckd_add(&fw_end, fw_off, 0x10U) && fw_end <= len) {
            out->firmware_info_off = fw_off;
            out->firmware_info_major = rom[fw_off + 2U];
            out->firmware_info_minor = rom[fw_off + 3U];
            out->has_boot_clocks = true;
            out->boot_engine_10khz = rd_le32(rom + fw_off + 0x08U);
            out->boot_memory_10khz = rd_le32(rom + fw_off + 0x0cU);
        }
    }
    return MB_OK;
}

bool mb_radeon_vbios_patch_mem_module(uint8_t *MB_NONNULL rom, size_t len, uint8_t module_id) {
    mb_radeon_vbios_t vb = {};
    if (mb_is_err(mb_radeon_vbios_parse(rom, len, &vb)) || vb.firmware_info_off == 0U) {
        return false;
    }
    if (vb.firmware_info_major == 2U && vb.firmware_info_minor == 2U &&
        vb.firmware_info_off + 0x59U <= len) {
        rom[vb.firmware_info_off + 0x58U] = module_id;
        return true;
    }
    return false;
}

size_t mb_radeon_vbios_build_synth(enum mb_radeon_part part, uint8_t *MB_NONNULL out, size_t cap) {
    constexpr size_t total = 0x200U;
    if (cap < total) {
        return 0U;
    }
    memset(out, 0, total);
    out[0] = 0x55U;
    out[1] = 0xaaU;
    wr_le16(out + 0x48U, 0x60U); /* ATOM header at 0x60 */
    memcpy(out + 0x64U, "ATOM", 4U);
    wr_le16(out + 0x60U + 0x1eU, 0xa0U); /* cmd list at 0xa0 */
    wr_le16(out + 0x60U + 0x20U, 0xc0U); /* data list at 0xc0 */

    wr_le16(out + 0xa0U, 8U); /* 2 command tables */
    wr_le16(out + 0xc0U, 16U); /* 6 data tables */
    wr_le16(out + 0xc4U + 8U, 0x100U); /* data table 4 = FirmwareInfo at 0x100 */

    wr_le16(out + 0x100U, 0x60U);
    out[0x102U] = 2U;
    out[0x103U] = 2U;
    uint32_t eclk = (part == MB_RAD_PART_TAHITI) ? 45000U : 60000U;
    uint32_t mclk = (part == MB_RAD_PART_TAHITI) ? 15000U : 9600U;
    wr_le32(out + 0x108U, eclk);
    wr_le32(out + 0x10cU, mclk);
    out[0x158U] = 0U; /* module 0 before BIOS_SCRATCH_4 patch */
    return total;
}

/* ---------------- GPUVM: RDNA2 4-Level & SI 2-Level ---------------- */

uint64_t mb_radeon_vm4_make_pte(uint64_t addr, mb_radeon_vm_flags_t flags, uint32_t frag) {
    uint64_t d = (addr & MB_RAD_PTE_ADDR_MASK) | MB_RAD_PTE_VALID |
                 ((uint64_t)(frag & 0x1fU) << MB_RAD_PTE_FRAG_SHIFT) |
                 ((uint64_t)(flags.mtype & 3U) << MB_RAD_PTE_MTYPE_SHIFT);
    if (flags.readable) {
        d |= MB_RAD_PTE_READABLE;
    }
    if (flags.writeable) {
        d |= MB_RAD_PTE_WRITEABLE;
    }
    if (flags.executable) {
        d |= MB_RAD_PTE_EXECUTABLE;
    }
    if (flags.system) {
        d |= MB_RAD_PTE_SYSTEM;
    }
    if (flags.snooped) {
        d |= MB_RAD_PTE_SNOOPED;
    }
    return d;
}

uint64_t mb_radeon_vm4_make_pde(uint64_t table_addr, bool system) {
    return (table_addr & MB_RAD_PTE_ADDR_MASK) | MB_RAD_PTE_VALID |
           (system ? MB_RAD_PTE_SYSTEM : 0ULL);
}

static uint32_t vm_calc_frag(uint64_t va, const uint64_t *MB_NONNULL addrs, size_t count,
                             size_t idx, uint32_t max_frag) {
    uint64_t first = addrs[idx];
    for (uint32_t f = max_frag; f > 0U; f--) {
        size_t run = (size_t)1U << f;
        uint64_t bytes = (uint64_t)run * MB_RAD_PAGE;
        if (idx + run > count) {
            continue;
        }
        if (((va + (uint64_t)idx * MB_RAD_PAGE) % bytes) != 0ULL || (first % bytes) != 0ULL) {
            continue;
        }
        bool contig = true;
        for (size_t k = 1U; k < run; k++) {
            if (addrs[idx + k] != first + (uint64_t)k * MB_RAD_PAGE) {
                contig = false;
                break;
            }
        }
        if (contig) {
            return f;
        }
    }
    return 0U;
}

mb_errno_t mb_radeon_vm4_map_pages(const mb_radeon_tables_t *MB_NONNULL tbl, uint64_t root_addr,
                                   uint64_t va, const uint64_t *MB_NONNULL addrs, size_t page_count,
                                   mb_radeon_vm_flags_t flags, bool allow_large_pde,
                                   bool tables_in_system) {
    if (page_count == 0U || (va & 0xfffULL) != 0ULL) {
        return MB_EINVAL;
    }
    uint64_t va_masked = va & 0x0000ffffffffffffULL;
    uint64_t bytes = 0ULL;
    uint64_t end = 0ULL;
    if (ckd_mul(&bytes, (uint64_t)page_count, MB_RAD_PAGE) || ckd_add(&end, va_masked, bytes) ||
        end > (1ULL << 48)) {
        return MB_EINVAL;
    }

    size_t i = 0U;
    while (i < page_count) {
        uint64_t cur_va = va_masked + (uint64_t)i * MB_RAD_PAGE;
        uint32_t max_f = (allow_large_pde && !flags.system) ? MB_RAD_LARGEST_FRAG : 9U;
        uint32_t frag = vm_calc_frag(va_masked, addrs, page_count, i, max_f);
        size_t run = (size_t)1U << frag;

        /* 2 MiB+ contiguous aligned VRAM run -> single PDE_IS_PTE entry per 2 MiB block. */
        if (allow_large_pde && !flags.system && frag >= 9U) {
            for (size_t off = 0U; off < run; off += 512U) {
                uint64_t bva = cur_va + (uint64_t)off * MB_RAD_PAGE;
                uint64_t table = root_addr;
                for (uint32_t lvl = 3U; lvl >= 2U; lvl--) {
                    size_t idx = (size_t)((bva >> (12U + 9U * lvl)) & 0x1ffULL);
                    uint64_t d = tbl->read_desc(tbl->ctx, table, idx);
                    if ((d & MB_RAD_PTE_VALID) == 0ULL) {
                        uint64_t nt = 0ULL;
                        if (!tbl->alloc_table(tbl->ctx, 4096U, &nt)) {
                            return MB_ENOMEM;
                        }
                        d = mb_radeon_vm4_make_pde(nt, tables_in_system);
                        tbl->write_desc(tbl->ctx, table, idx, d);
                    }
                    table = d & MB_RAD_PTE_ADDR_MASK;
                }
                size_t l1_idx = (size_t)((bva >> 21) & 0x1ffULL);
                uint64_t pte =
                    mb_radeon_vm4_make_pte(addrs[i + off], flags, frag) | MB_RAD_PDE_IS_PTE;
                tbl->write_desc(tbl->ctx, table, l1_idx, pte);
            }
            i += run;
            continue;
        }

        uint32_t pte_frag = (frag > 9U) ? 9U : frag;
        for (size_t k = 0U; k < run; k++) {
            uint64_t pva = cur_va + (uint64_t)k * MB_RAD_PAGE;
            uint64_t table = root_addr;
            for (uint32_t lvl = 3U; lvl >= 1U; lvl--) {
                size_t idx = (size_t)((pva >> (12U + 9U * lvl)) & 0x1ffULL);
                uint64_t d = tbl->read_desc(tbl->ctx, table, idx);
                if ((d & MB_RAD_PTE_VALID) == 0ULL || (d & MB_RAD_PDE_IS_PTE) != 0ULL) {
                    uint64_t nt = 0ULL;
                    if (!tbl->alloc_table(tbl->ctx, 4096U, &nt)) {
                        return MB_ENOMEM;
                    }
                    d = mb_radeon_vm4_make_pde(nt, tables_in_system);
                    tbl->write_desc(tbl->ctx, table, idx, d);
                }
                table = d & MB_RAD_PTE_ADDR_MASK;
            }
            size_t l0_idx = (size_t)((pva >> 12) & 0x1ffULL);
            uint64_t pte = mb_radeon_vm4_make_pte(addrs[i + k], flags, pte_frag);
            tbl->write_desc(tbl->ctx, table, l0_idx, pte);
        }
        i += run;
    }
    return MB_OK;
}

mb_errno_t mb_radeon_vm4_unmap(const mb_radeon_tables_t *MB_NONNULL tbl, uint64_t root_addr,
                               uint64_t va, uint64_t bytes) {
    if (bytes == 0ULL || (va & 0xfffULL) != 0ULL || (bytes & 0xfffULL) != 0ULL) {
        return MB_EINVAL;
    }
    uint64_t va_masked = va & 0x0000ffffffffffffULL;
    uint64_t end = 0ULL;
    if (ckd_add(&end, va_masked, bytes) || end > (1ULL << 48)) {
        return MB_EINVAL;
    }
    uint64_t cur = va_masked;
    while (cur < end) {
        uint64_t table = root_addr;
        bool present = true;
        for (uint32_t lvl = 3U; lvl >= 1U; lvl--) {
            size_t idx = (size_t)((cur >> (12U + 9U * lvl)) & 0x1ffULL);
            uint64_t d = tbl->read_desc(tbl->ctx, table, idx);
            if ((d & MB_RAD_PTE_VALID) == 0ULL) {
                present = false;
                break;
            }
            if (lvl == 1U && (d & MB_RAD_PDE_IS_PTE) != 0ULL) {
                tbl->write_desc(tbl->ctx, table, idx, 0ULL);
                present = false;
                uint64_t step = (2ULL << 20) - (cur & ((2ULL << 20) - 1ULL));
                cur = (cur + step <= end) ? (cur + step) : end;
                goto next_va;
            }
            table = d & MB_RAD_PTE_ADDR_MASK;
        }
        if (present) {
            size_t l0_idx = (size_t)((cur >> 12) & 0x1ffULL);
            tbl->write_desc(tbl->ctx, table, l0_idx, 0ULL);
        }
        cur += MB_RAD_PAGE;
    next_va:;
    }
    return MB_OK;
}

bool mb_radeon_vm4_walk(const mb_radeon_tables_t *MB_NONNULL tbl, uint64_t root_addr, uint64_t va,
                        uint64_t *MB_NONNULL out_addr, uint64_t *MB_NULLABLE out_pte) {
    uint64_t va_masked = va & 0x0000ffffffffffffULL;
    uint64_t table = root_addr;
    for (uint32_t lvl = 3U; lvl >= 1U; lvl--) {
        size_t idx = (size_t)((va_masked >> (12U + 9U * lvl)) & 0x1ffULL);
        uint64_t d = tbl->read_desc(tbl->ctx, table, idx);
        if ((d & MB_RAD_PTE_VALID) == 0ULL) {
            return false;
        }
        if (lvl == 1U && (d & MB_RAD_PDE_IS_PTE) != 0ULL) {
            *out_addr = (d & MB_RAD_PTE_ADDR_MASK) + (va_masked & ((2ULL << 20) - 1ULL));
            if (out_pte != nullptr) {
                *out_pte = d;
            }
            return true;
        }
        table = d & MB_RAD_PTE_ADDR_MASK;
    }
    size_t l0_idx = (size_t)((va_masked >> 12) & 0x1ffULL);
    uint64_t pte = tbl->read_desc(tbl->ctx, table, l0_idx);
    if ((pte & MB_RAD_PTE_VALID) == 0ULL) {
        return false;
    }
    *out_addr = (pte & MB_RAD_PTE_ADDR_MASK) | (va_masked & 0xfffULL);
    if (out_pte != nullptr) {
        *out_pte = pte;
    }
    return true;
}

/* Southern Islands 2-level GPUVM */

uint64_t mb_radeon_vm2_make_pte(uint64_t addr, mb_radeon_vm_flags_t flags, uint32_t frag) {
    uint64_t d = (addr & 0x000000fffffff000ULL) | MB_RAD_PTE_VALID |
                 ((uint64_t)(frag & 0x1fU) << MB_RAD_PTE_FRAG_SHIFT);
    if (flags.system) {
        d |= MB_RAD_PTE_SYSTEM;
        if (flags.snooped) {
            d |= MB_RAD_PTE_SNOOPED;
        }
    }
    if (flags.readable) {
        d |= MB_RAD_PTE_READABLE;
    }
    if (flags.writeable) {
        d |= MB_RAD_PTE_WRITEABLE;
    }
    return d;
}

uint64_t mb_radeon_vm2_make_pde(uint64_t table_addr) {
    return (table_addr & 0x000000fffffff000ULL) | MB_RAD_PTE_VALID;
}

mb_errno_t mb_radeon_vm2_map_pages(const mb_radeon_tables_t *MB_NONNULL tbl, uint64_t dir_addr,
                                   uint64_t va, const uint64_t *MB_NONNULL addrs, size_t page_count,
                                   mb_radeon_vm_flags_t flags) {
    if (page_count == 0U || (va & 0xfffULL) != 0ULL) {
        return MB_EINVAL;
    }
    uint64_t bytes = 0ULL;
    uint64_t end = 0ULL;
    if (ckd_mul(&bytes, (uint64_t)page_count, MB_RAD_PAGE) || ckd_add(&end, va, bytes) ||
        end > (MB_RAD_SI_VM_SPACE_PAGES * MB_RAD_PAGE)) {
        return MB_EINVAL;
    }
    size_t i = 0U;
    while (i < page_count) {
        uint32_t frag = vm_calc_frag(va, addrs, page_count, i, MB_RAD_LARGEST_FRAG);
        size_t run = (size_t)1U << frag;
        for (size_t k = 0U; k < run; k++) {
            uint64_t page_num = (va / MB_RAD_PAGE) + (uint64_t)(i + k);
            size_t blk = (size_t)(page_num >> 10);
            size_t idx = (size_t)(page_num & 0x3ffULL);
            uint64_t pde = tbl->read_desc(tbl->ctx, dir_addr, blk);
            if ((pde & MB_RAD_PTE_VALID) == 0ULL) {
                uint64_t pt_addr = 0ULL;
                if (!tbl->alloc_table(tbl->ctx, (size_t)MB_RAD_SI_TBL_BYTES, &pt_addr)) {
                    return MB_ENOMEM;
                }
                pde = mb_radeon_vm2_make_pde(pt_addr);
                tbl->write_desc(tbl->ctx, dir_addr, blk, pde);
            }
            uint64_t pt_addr = pde & 0x000000fffffff000ULL;
            uint64_t pte = mb_radeon_vm2_make_pte(addrs[i + k], flags, frag);
            tbl->write_desc(tbl->ctx, pt_addr, idx, pte);
        }
        i += run;
    }
    return MB_OK;
}

mb_errno_t mb_radeon_vm2_unmap(const mb_radeon_tables_t *MB_NONNULL tbl, uint64_t dir_addr,
                               uint64_t va, uint64_t bytes) {
    if (bytes == 0ULL || (va & 0xfffULL) != 0ULL || (bytes & 0xfffULL) != 0ULL) {
        return MB_EINVAL;
    }
    uint64_t end = 0ULL;
    if (ckd_add(&end, va, bytes) || end > (MB_RAD_SI_VM_SPACE_PAGES * MB_RAD_PAGE)) {
        return MB_EINVAL;
    }
    for (uint64_t cur = va; cur < end; cur += MB_RAD_PAGE) {
        uint64_t page_num = cur / MB_RAD_PAGE;
        size_t blk = (size_t)(page_num >> 10);
        size_t idx = (size_t)(page_num & 0x3ffULL);
        uint64_t pde = tbl->read_desc(tbl->ctx, dir_addr, blk);
        if ((pde & MB_RAD_PTE_VALID) != 0ULL) {
            tbl->write_desc(tbl->ctx, pde & 0x000000fffffff000ULL, idx, 0ULL);
        }
    }
    return MB_OK;
}

bool mb_radeon_vm2_walk(const mb_radeon_tables_t *MB_NONNULL tbl, uint64_t dir_addr, uint64_t va,
                        uint64_t *MB_NONNULL out_addr, uint64_t *MB_NULLABLE out_pte) {
    if (va >= (MB_RAD_SI_VM_SPACE_PAGES * MB_RAD_PAGE)) {
        return false;
    }
    uint64_t page_num = va / MB_RAD_PAGE;
    size_t blk = (size_t)(page_num >> 10);
    size_t idx = (size_t)(page_num & 0x3ffULL);
    uint64_t pde = tbl->read_desc(tbl->ctx, dir_addr, blk);
    if ((pde & MB_RAD_PTE_VALID) == 0ULL) {
        return false;
    }
    uint64_t pte = tbl->read_desc(tbl->ctx, pde & 0x000000fffffff000ULL, idx);
    if ((pte & MB_RAD_PTE_VALID) == 0ULL) {
        return false;
    }
    *out_addr = (pte & 0x000000fffffff000ULL) | (va & 0xfffULL);
    if (out_pte != nullptr) {
        *out_pte = pte;
    }
    return true;
}

/* ---------------- Near/Far Contiguous VRAM Allocator ---------------- */

static void vram_pool_init(mb_radeon_vram_pool_t *MB_NONNULL p, uint64_t start, uint64_t end) {
    memset(p, 0, sizeof(*p));
    if (end > start) {
        uint64_t fp = (start + MB_RAD_PAGE - 1ULL) / MB_RAD_PAGE;
        uint64_t lp = end / MB_RAD_PAGE;
        if (lp > fp) {
            p->free_runs[0] = (mb_radeon_vram_run_t){ .first_page = fp, .pages = lp - fp };
            p->run_count = 1U;
            p->total_bytes = (lp - fp) * MB_RAD_PAGE;
        }
    }
}

void mb_radeon_vram_init(mb_radeon_vram_t *MB_NONNULL v, uint64_t near_start, uint64_t near_end,
                         uint64_t far_start, uint64_t far_end) {
    vram_pool_init(&v->near_pool, near_start, near_end);
    vram_pool_init(&v->far_pool, far_start, far_end);
}

static bool vram_pool_alloc(mb_radeon_vram_pool_t *MB_NONNULL p, uint64_t bytes, uint64_t align,
                            uint64_t *MB_NONNULL out_off, uint64_t *MB_NONNULL out_len) {
    if (bytes == 0U || p->total_bytes == 0U || bytes > (p->total_bytes / 4U)) {
        return false;
    }
    uint64_t pages = (bytes + MB_RAD_PAGE - 1ULL) / MB_RAD_PAGE;
    uint64_t step = (align <= MB_RAD_PAGE) ? 1ULL : ((align + MB_RAD_PAGE - 1ULL) / MB_RAD_PAGE);
    if (step == 0ULL) {
        step = 1ULL;
    }

    for (size_t i = 0U; i < p->run_count; i++) {
        uint64_t start = p->free_runs[i].first_page;
        uint64_t len = p->free_runs[i].pages;
        uint64_t rem = start % step;
        uint64_t skip = (rem == 0ULL) ? 0ULL : (step - rem);
        if (skip > len || (len - skip) < pages) {
            continue;
        }
        uint64_t first = start + skip;
        uint64_t after = len - skip - pages;
        if (skip == 0ULL && after == 0ULL) {
            for (size_t k = i + 1U; k < p->run_count; k++) {
                p->free_runs[k - 1U] = p->free_runs[k];
            }
            p->run_count--;
        } else if (skip == 0ULL) {
            p->free_runs[i] = (mb_radeon_vram_run_t){ .first_page = first + pages, .pages = after };
        } else if (after == 0ULL) {
            p->free_runs[i] = (mb_radeon_vram_run_t){ .first_page = start, .pages = skip };
        } else {
            if (p->run_count >= MB_RAD_VRAM_MAX_RUNS) {
                return false;
            }
            for (size_t k = p->run_count; k > i + 1U; k--) {
                p->free_runs[k] = p->free_runs[k - 1U];
            }
            p->free_runs[i] = (mb_radeon_vram_run_t){ .first_page = start, .pages = skip };
            p->free_runs[i + 1U] =
                (mb_radeon_vram_run_t){ .first_page = first + pages, .pages = after };
            p->run_count++;
        }
        *out_off = first * MB_RAD_PAGE;
        *out_len = pages * MB_RAD_PAGE;
        p->used_bytes += *out_len;
        return true;
    }
    return false;
}

static void vram_pool_free(mb_radeon_vram_pool_t *MB_NONNULL p, uint64_t offset, uint64_t bytes) {
    if (bytes == 0ULL || (offset & 0xfffULL) != 0ULL) {
        return;
    }
    uint64_t first = offset / MB_RAD_PAGE;
    uint64_t pages = (bytes + MB_RAD_PAGE - 1ULL) / MB_RAD_PAGE;
    uint64_t freed = pages * MB_RAD_PAGE;
    p->used_bytes = (p->used_bytes >= freed) ? (p->used_bytes - freed) : 0ULL;

    size_t at = 0U;
    while (at < p->run_count && p->free_runs[at].first_page < first) {
        at++;
    }
    /* Try direct coalesce before inserting. */
    if (at > 0U && p->free_runs[at - 1U].first_page + p->free_runs[at - 1U].pages == first) {
        p->free_runs[at - 1U].pages += pages;
        if (at < p->run_count &&
            p->free_runs[at - 1U].first_page + p->free_runs[at - 1U].pages ==
                p->free_runs[at].first_page) {
            p->free_runs[at - 1U].pages += p->free_runs[at].pages;
            for (size_t k = at + 1U; k < p->run_count; k++) {
                p->free_runs[k - 1U] = p->free_runs[k];
            }
            p->run_count--;
        }
        return;
    }
    if (at < p->run_count && first + pages == p->free_runs[at].first_page) {
        p->free_runs[at].first_page = first;
        p->free_runs[at].pages += pages;
        return;
    }
    if (p->run_count >= MB_RAD_VRAM_MAX_RUNS) {
        return;
    }
    for (size_t k = p->run_count; k > at; k--) {
        p->free_runs[k] = p->free_runs[k - 1U];
    }
    p->free_runs[at] = (mb_radeon_vram_run_t){ .first_page = first, .pages = pages };
    p->run_count++;
}

static uint64_t clamp_pow2_align(uint64_t bytes) {
    uint64_t max_run = 8ULL << 20;
    uint64_t v = (bytes > max_run) ? max_run : ((bytes < MB_RAD_PAGE) ? MB_RAD_PAGE : bytes);
    uint64_t p = MB_RAD_PAGE;
    while ((p << 1) <= v) {
        p <<= 1;
    }
    return p;
}

bool mb_radeon_vram_take(mb_radeon_vram_t *MB_NONNULL v, uint64_t bytes, uint64_t align,
                         enum mb_radeon_reach reach, mb_radeon_vram_alloc_t *MB_NONNULL out) {
    memset(out, 0, sizeof(*out));
    if (bytes == 0ULL) {
        return false;
    }
    bool large = (v->near_pool.total_bytes > 0ULL) && (bytes > (v->near_pool.total_bytes / 16ULL));
    bool try_far_first = (reach == MB_RAD_REACH_NEVER) ||
                         (reach == MB_RAD_REACH_UNSAID_MOVABLE && large);
    bool allow_far = (reach != MB_RAD_REACH_NEEDED) &&
                     !(reach == MB_RAD_REACH_UNSAID_SHARED && !large);

    uint64_t far_align = clamp_pow2_align(bytes);
    if (align > far_align) {
        far_align = align;
    }

    uint64_t off = 0ULL;
    uint64_t len = 0ULL;
    if (try_far_first) {
        if (vram_pool_alloc(&v->far_pool, bytes, far_align, &off, &len)) {
            *out = (mb_radeon_vram_alloc_t){ .offset = off, .bytes = len, .is_far = true };
            return true;
        }
        if (vram_pool_alloc(&v->near_pool, bytes, align, &off, &len)) {
            *out = (mb_radeon_vram_alloc_t){ .offset = off, .bytes = len, .is_far = false };
            return true;
        }
        return false;
    }
    if (vram_pool_alloc(&v->near_pool, bytes, align, &off, &len)) {
        *out = (mb_radeon_vram_alloc_t){ .offset = off, .bytes = len, .is_far = false };
        return true;
    }
    if (allow_far && vram_pool_alloc(&v->far_pool, bytes, far_align, &off, &len)) {
        *out = (mb_radeon_vram_alloc_t){ .offset = off, .bytes = len, .is_far = true };
        return true;
    }
    return false;
}

void mb_radeon_vram_give(mb_radeon_vram_t *MB_NONNULL v, const mb_radeon_vram_alloc_t *MB_NONNULL a) {
    if (a->bytes == 0ULL) {
        return;
    }
    if (a->is_far) {
        vram_pool_free(&v->far_pool, a->offset, a->bytes);
    } else {
        vram_pool_free(&v->near_pool, a->offset, a->bytes);
    }
}

/* ---------------- PM4 / SDMA5 / SI-DMA Builders & IH 5.2.1 Codec ---------------- */

size_t mb_radeon_pm4_write_data32(uint32_t *MB_NONNULL out, size_t cap, bool compute,
                                  uint64_t dst_va, uint32_t val) {
    if (cap < 5U) {
        return 0U;
    }
    out[0] = mb_rad_pm4_hdr(MB_RAD_PM4_WRITE_DATA, 4U, compute);
    out[1] = (5U << 8) | (1U << 20); /* dest=mem, wr_confirm */
    out[2] = (uint32_t)(dst_va & 0xffffffffULL);
    out[3] = (uint32_t)(dst_va >> 32);
    out[4] = val;
    return 5U;
}

size_t mb_radeon_pm4_wait_mem_eq(uint32_t *MB_NONNULL out, size_t cap, bool compute, uint64_t va,
                                 uint32_t ref, uint32_t mask, uint32_t interval) {
    if (cap < 7U) {
        return 0U;
    }
    out[0] = mb_rad_pm4_hdr(MB_RAD_PM4_WAIT_REG_MEM, 6U, compute);
    out[1] = 3U | (1U << 4); /* EQ, mem_space */
    out[2] = (uint32_t)(va & 0xffffffffULL);
    out[3] = (uint32_t)(va >> 32);
    out[4] = ref;
    out[5] = mask;
    out[6] = interval;
    return 7U;
}

size_t mb_radeon_sdma5_write32(uint32_t *MB_NONNULL out, size_t cap, uint64_t dst_va, uint32_t val) {
    if (cap < 5U) {
        return 0U;
    }
    out[0] = MB_RAD_SDMA5_OP_WRITE;
    out[1] = (uint32_t)(dst_va & 0xffffffffULL);
    out[2] = (uint32_t)(dst_va >> 32);
    out[3] = 0U; /* count - 1 = 0 (1 dword) */
    out[4] = val;
    return 5U;
}

size_t mb_radeon_sdma5_copy(uint32_t *MB_NONNULL out, size_t cap, uint64_t src_va, uint64_t dst_va,
                            uint32_t bytes) {
    if (cap < 7U || bytes == 0U) {
        return 0U;
    }
    out[0] = MB_RAD_SDMA5_OP_COPY;
    out[1] = (bytes - 1U) & 0x3fffffU;
    out[2] = 0U;
    out[3] = (uint32_t)(src_va & 0xffffffffULL);
    out[4] = (uint32_t)(src_va >> 32);
    out[5] = (uint32_t)(dst_va & 0xffffffffULL);
    out[6] = (uint32_t)(dst_va >> 32);
    return 7U;
}

size_t mb_radeon_sidma_write32(uint32_t *MB_NONNULL out, size_t cap, uint64_t dst_va, uint32_t val) {
    if (cap < 4U) {
        return 0U;
    }
    out[0] = (MB_RAD_SIDMA_OP_WRITE << 28) | 1U;
    out[1] = (uint32_t)(dst_va & 0xffffffffULL);
    out[2] = (uint32_t)((dst_va >> 32) & 0xffULL);
    out[3] = val;
    return 4U;
}

void mb_radeon_ih_decode(const uint32_t raw[MB_NONNULL static 8],
                         mb_radeon_ih_entry_t *MB_NONNULL out) {
    out->client_id = (uint8_t)(raw[0] & 0xffU);
    out->src_id = (uint8_t)((raw[0] >> 8) & 0xffU);
    out->ring_id = (uint8_t)((raw[0] >> 16) & 0xffU);
    out->vmid = (uint8_t)((raw[0] >> 24) & 0xfU);
    out->timestamp = (uint64_t)raw[1] | ((uint64_t)(raw[2] & 0xffffU) << 32);
    out->src_data[0] = raw[4];
    out->src_data[1] = raw[5];
    out->src_data[2] = raw[6];
    out->src_data[3] = raw[7];
}

void mb_radeon_ih_encode(const mb_radeon_ih_entry_t *MB_NONNULL ev,
                         uint32_t raw[MB_NONNULL static 8]) {
    memset(raw, 0, sizeof(uint32_t) * 8U);
    raw[0] = (uint32_t)ev->client_id | ((uint32_t)ev->src_id << 8) | ((uint32_t)ev->ring_id << 16) |
             (((uint32_t)ev->vmid & 0xfU) << 24);
    raw[1] = (uint32_t)(ev->timestamp & 0xffffffffULL);
    raw[2] = (uint32_t)((ev->timestamp >> 32) & 0xffffULL);
    raw[4] = ev->src_data[0];
    raw[5] = ev->src_data[1];
    raw[6] = ev->src_data[2];
    raw[7] = ev->src_data[3];
}

/* ---------------- Southern Islands PowerPlay DPM Policy ---------------- */

void mb_radeon_si_d700_default_pp(mb_radeon_si_pp_t *MB_NONNULL out) {
    memset(out, 0, sizeof(*out));
    /* Mac Pro 6,1 FirePro D700: 16 core voltage steps (800..1156 mV) and 3 states:
     * boot (450/150), battery (300/150 — thermal fallback since D700 has no thermal state),
     * performance (300/150, 450/1370, 650/1370, 850/1370 MHz). */
    static const uint16_t k_steps[16] = { 800, 825, 850, 875, 881, 900, 918, 950,
                                          975, 1000, 1025, 1043, 1062, 1100, 1125, 1156 };
    out->core_step_count = 16U;
    memcpy(out->core_steps_mv, k_steps, sizeof(k_steps));

    out->state_count = 2U;
    /* State 0: battery (300 MHz / 150 MHz @ 800 mV) — target when platform_limit or hot. */
    out->states[0].class_flags = MB_RAD_SI_CLASS_UI_BATTERY;
    out->states[0].level_count = 1U;
    out->states[0].levels[0] = (mb_radeon_si_level_t){
        .engine_10khz = 30000U, .memory_10khz = 15000U, .vddc_mv = 800U, .vddci_mv = 800U
    };

    /* State 1: performance (4 levels up to 850 / 1370 MHz). */
    out->states[1].class_flags = MB_RAD_SI_CLASS_UI_PERFORMANCE;
    out->states[1].level_count = 4U;
    out->states[1].levels[0] = (mb_radeon_si_level_t){
        .engine_10khz = 30000U, .memory_10khz = 15000U, .vddc_mv = 825U, .vddci_mv = 800U
    };
    out->states[1].levels[1] = (mb_radeon_si_level_t){
        .engine_10khz = 45000U, .memory_10khz = 137000U, .vddc_mv = 881U, .vddci_mv = 850U
    };
    out->states[1].levels[2] = (mb_radeon_si_level_t){
        .engine_10khz = 65000U, .memory_10khz = 137000U, .vddc_mv = 975U, .vddci_mv = 900U
    };
    out->states[1].levels[3] = (mb_radeon_si_level_t){
        .engine_10khz = 85000U, .memory_10khz = 137000U, .vddc_mv = 1062U, .vddci_mv = 900U
    };
}

static uint16_t si_disp_voltage_floor(uint32_t dispclk_10khz) {
    if (dispclk_10khz == 0U) {
        return 0U; /* Mac Pro fork 3aadfdfe05: no voltage floor when display clock is unused */
    }
    if (dispclk_10khz <= 36000U) {
        return 720U;
    }
    if (dispclk_10khz <= 54000U) {
        return 810U;
    }
    if (dispclk_10khz <= 72000U) {
        return 900U;
    }
    return 1156U;
}

static uint16_t si_snap_step(const mb_radeon_si_pp_t *MB_NONNULL pp, uint16_t mv) {
    if (pp->core_step_count == 0U) {
        return mv;
    }
    for (uint8_t i = 0U; i < pp->core_step_count; i++) {
        if (mv <= pp->core_steps_mv[i]) {
            return pp->core_steps_mv[i];
        }
    }
    return pp->core_steps_mv[pp->core_step_count - 1U];
}

mb_errno_t mb_radeon_si_dpm_plan(const mb_radeon_si_pp_t *MB_NONNULL pp,
                                 const mb_radeon_si_env_t *MB_NONNULL env,
                                 mb_radeon_si_plan_t *MB_NONNULL out) {
    memset(out, 0, sizeof(*out));
    if (pp->state_count == 0U || pp->state_count > MB_RAD_SI_MAX_STATES) {
        return MB_EINVAL;
    }

    /* Hysteresis: hot from >= 120 C until < 90 C (sensor failure / all-ones counts as hot). */
    bool gpu_hot = env->prev_gpu_too_hot;
    if (env->temp_mc >= MB_RAD_SI_HOT_MC || env->temp_mc < 0) {
        gpu_hot = true;
    } else if (env->temp_mc < MB_RAD_SI_COOL_MC) {
        gpu_hot = false;
    }
    bool hold_back = env->platform_limit || gpu_hot;

    bool mem_off = !env->displays_known ||
                   (env->display_count > 1U) ||
                   (env->display_count == 1U && env->blank_us < MB_RAD_SI_SHORTEST_BLANK_US);
    bool one_disp = env->displays_known && (env->display_count == 1U);

    /* Pick state: cool -> performance; hot/plimit -> thermal -> acpi -> battery -> perf. */
    uint8_t picked = 0xffU;
    static const uint8_t k_hot_order[4] = { 0U, 1U, 2U, 3U };
    size_t start_pass = hold_back ? 0U : 3U;
    for (size_t p = start_pass; p < 4U && picked == 0xffU; p++) {
        uint8_t want = k_hot_order[p];
        for (uint8_t i = 0U; i < pp->state_count; i++) {
            const mb_radeon_si_state_t *s = &pp->states[i];
            if (s->level_count == 0U || s->level_count > MB_RAD_SI_MAX_LEVELS) {
                continue;
            }
            if (s->single_display_only && !one_disp) {
                continue;
            }
            bool match = false;
            if (want == 0U) {
                match = (s->class_flags & MB_RAD_SI_CLASS_THERMAL) != 0U;
            } else if (want == 1U) {
                match = (s->class_flags & MB_RAD_SI_CLASS_ACPI) != 0U;
            } else if (want == 2U) {
                match = (s->class_flags & MB_RAD_SI_CLASS_UI_MASK) == MB_RAD_SI_CLASS_UI_BATTERY;
            } else {
                match = (s->class_flags & MB_RAD_SI_CLASS_UI_MASK) == MB_RAD_SI_CLASS_UI_PERFORMANCE;
            }
            if (match) {
                picked = i;
                break;
            }
        }
    }
    if (picked == 0xffU) {
        return MB_ENOENT;
    }

    const mb_radeon_si_state_t *st = &pp->states[picked];
    out->state_idx = picked;
    out->level_count = st->level_count;
    out->low_only = hold_back;
    out->mem_switching_off = mem_off;
    out->gpu_too_hot = gpu_hot;

    uint16_t disp_floor =
        (env->displays_known && env->display_count > 0U) ? si_disp_voltage_floor(env->dispclk_10khz)
                                                         : 0U;
    for (uint8_t i = 0U; i < st->level_count; i++) {
        mb_radeon_si_level_t lv = st->levels[i];
        if (lv.vddc_mv < disp_floor) {
            lv.vddc_mv = disp_floor;
        }
        /* Keep core and memory-interface voltage gap <= 200 mV. */
        if (lv.vddc_mv > lv.vddci_mv + 200U) {
            lv.vddci_mv = (uint16_t)(lv.vddc_mv - 200U);
        }
        lv.vddc_mv = si_snap_step(pp, lv.vddc_mv);
        out->levels[i] = lv;
    }
    /* Monotonicity across levels. */
    for (uint8_t i = st->level_count; i > 1U; i--) {
        if (out->levels[i - 2U].vddc_mv > out->levels[i - 1U].vddc_mv) {
            out->levels[i - 2U].vddc_mv = out->levels[i - 1U].vddc_mv;
        }
    }
    /* If memory clock switching is disabled while displays are active, hold top memory clock. */
    if (mem_off && st->level_count > 1U && !hold_back) {
        uint32_t top_mclk = out->levels[st->level_count - 1U].memory_10khz;
        for (uint8_t i = 0U; i < st->level_count; i++) {
            out->levels[i].memory_10khz = top_mclk;
        }
    }
    return MB_OK;
}

/* ---------------- Register-Faithful RDNA2 + SI Hardware Simulator ---------------- */

void mb_radeon_sim_init(mb_radeon_sim_t *MB_NONNULL sim, enum mb_radeon_part part,
                        mb_radeon_sim_mem_t mem, mb_radeon_tables_t vm_tbl) {
    memset(sim, 0, sizeof(*sim));
    sim->part = part;
    sim->is_rdna2 = mb_radeon_is_rdna2(part);
    sim->mem = mem;
    sim->vm_tbl = vm_tbl;
    sim->temp_mc = 54000;
    if (part == MB_RAD_PART_TAHITI) {
        mb_radeon_si_d700_default_pp(&sim->si_pp);
        mb_radeon_si_env_t env = {
            .displays_known = true,
            .display_count = 1U,
            .blank_us = 461U,
            .dispclk_10khz = 0U,
            .platform_limit = false,
            .temp_mc = sim->temp_mc,
            .prev_gpu_too_hot = false,
        };
        (void)mb_radeon_si_dpm_plan(&sim->si_pp, &env, &sim->si_plan);
    }
}

static bool sim_va_rw(const mb_radeon_sim_t *MB_NONNULL sim, uint64_t vm_root, uint64_t va,
                      void *MB_NULLABLE rd_dst, const void *MB_NULLABLE wr_src, size_t len) {
    uint8_t *out = (uint8_t *)rd_dst;
    const uint8_t *in = (const uint8_t *)wr_src;
    size_t done = 0U;
    while (done < len) {
        uint64_t cur = va + done;
        size_t chunk = (size_t)(MB_RAD_PAGE - (cur & 0xfffULL));
        if (chunk > len - done) {
            chunk = len - done;
        }
        uint64_t addr = 0ULL;
        uint64_t pte = 0ULL;
        bool ok = sim->is_rdna2 ? mb_radeon_vm4_walk(&sim->vm_tbl, vm_root, cur, &addr, &pte)
                                : mb_radeon_vm2_walk(&sim->vm_tbl, vm_root, cur, &addr, &pte);
        if (!ok) {
            return false;
        }
        if (wr_src != nullptr && (pte & MB_RAD_PTE_WRITEABLE) == 0ULL) {
            return false;
        }
        bool is_sys = (pte & MB_RAD_PTE_SYSTEM) != 0ULL;
        if (rd_dst != nullptr) {
            if (!sim->mem.read_mem(sim->mem.ctx, addr, is_sys, out + done, chunk)) {
                return false;
            }
        } else if (wr_src != nullptr) {
            if (!sim->mem.write_mem(sim->mem.ctx, addr, is_sys, in + done, chunk)) {
                return false;
            }
        }
        done += chunk;
    }
    return true;
}

static bool sim_rd_u32(const mb_radeon_sim_t *MB_NONNULL sim, uint64_t vm_root, uint64_t va,
                       uint32_t *MB_NONNULL out) {
    uint8_t b[4] = {};
    if (!sim_va_rw(sim, vm_root, va, b, nullptr, 4U)) {
        return false;
    }
    *out = rd_le32(b);
    return true;
}

static bool sim_wr_u32(const mb_radeon_sim_t *MB_NONNULL sim, uint64_t vm_root, uint64_t va,
                       uint32_t val) {
    uint8_t b[4];
    wr_le32(b, val);
    return sim_va_rw(sim, vm_root, va, nullptr, b, 4U);
}

static bool sim_check_cond(uint32_t fn, uint32_t got, uint32_t ref, uint32_t mask) {
    uint32_t v = got & mask;
    uint32_t r = ref & mask;
    switch (fn & 7U) {
    case 0U:
        return true;
    case 1U:
        return v < r;
    case 2U:
        return v <= r;
    case 3U:
        return v == r;
    case 4U:
        return v != r;
    case 5U:
        return v >= r;
    case 6U:
        return v > r;
    default:
        return true;
    }
}

enum mb_radeon_exec_status mb_radeon_sim_exec_ib(mb_radeon_sim_t *MB_NONNULL sim,
                                                 uint64_t vm_root_addr, uint32_t ip_type,
                                                 uint64_t ib_va, uint32_t ib_bytes,
                                                 uint32_t max_steps,
                                                 uint64_t *MB_NULLABLE out_fault_va) {
    if (ib_bytes == 0U) {
        return MB_RAD_EXEC_DONE;
    }
    uint32_t n_dw = ib_bytes / 4U;
    uint32_t pc = 0U;
    uint32_t steps = 0U;

    while (pc < n_dw && steps < max_steps) {
        steps++;
        sim->timestamp_ticks += 100ULL;
        uint32_t hdr = 0U;
        if (!sim_rd_u32(sim, vm_root_addr, ib_va + (uint64_t)pc * 4ULL, &hdr)) {
            if (out_fault_va != nullptr) {
                *out_fault_va = ib_va + (uint64_t)pc * 4ULL;
            }
            return MB_RAD_EXEC_FAULT;
        }

        if (ip_type == MB_AMDGPU_IP_DMA) {
            if (sim->is_rdna2) {
                /* SDMA 5.2 packet stream */
                uint32_t op = hdr & 0xffU;
                if (op == MB_RAD_SDMA5_OP_NOP) {
                    pc += 1U;
                    continue;
                }
                if (op == MB_RAD_SDMA5_OP_WRITE) {
                    if (pc + 4U > n_dw) {
                        break;
                    }
                    uint32_t lo = 0U, hi = 0U, cnt = 0U;
                    if (!sim_rd_u32(sim, vm_root_addr, ib_va + (uint64_t)(pc + 1U) * 4ULL, &lo) ||
                        !sim_rd_u32(sim, vm_root_addr, ib_va + (uint64_t)(pc + 2U) * 4ULL, &hi) ||
                        !sim_rd_u32(sim, vm_root_addr, ib_va + (uint64_t)(pc + 3U) * 4ULL, &cnt)) {
                        return MB_RAD_EXEC_FAULT;
                    }
                    uint32_t words = (cnt & 0xfffffU) + 1U;
                    if (words > 256U || pc + 4U + words > n_dw) {
                        break;
                    }
                    uint64_t dst = (uint64_t)lo | ((uint64_t)hi << 32);
                    for (uint32_t k = 0U; k < words; k++) {
                        uint32_t v = 0U;
                        if (!sim_rd_u32(sim, vm_root_addr, ib_va + (uint64_t)(pc + 4U + k) * 4ULL,
                                        &v) ||
                            !sim_wr_u32(sim, vm_root_addr, dst + (uint64_t)k * 4ULL, v)) {
                            if (out_fault_va != nullptr) {
                                *out_fault_va = dst + (uint64_t)k * 4ULL;
                            }
                            return MB_RAD_EXEC_FAULT;
                        }
                    }
                    pc += 4U + words;
                    continue;
                }
                if (op == MB_RAD_SDMA5_OP_COPY) {
                    if (pc + 7U > n_dw) {
                        break;
                    }
                    uint32_t w[6] = {};
                    for (uint32_t k = 0U; k < 6U; k++) {
                        if (!sim_rd_u32(sim, vm_root_addr, ib_va + (uint64_t)(pc + 1U + k) * 4ULL,
                                        &w[k])) {
                            return MB_RAD_EXEC_FAULT;
                        }
                    }
                    uint32_t bytes = (w[0] & 0x3fffffU) + 1U;
                    uint64_t src = (uint64_t)w[2] | ((uint64_t)w[3] << 32);
                    uint64_t dst = (uint64_t)w[4] | ((uint64_t)w[5] << 32);
                    uint8_t tmp[64];
                    uint32_t copied = 0U;
                    while (copied < bytes) {
                        size_t chunk = (bytes - copied > sizeof(tmp)) ? sizeof(tmp) : (bytes - copied);
                        if (!sim_va_rw(sim, vm_root_addr, src + copied, tmp, nullptr, chunk)) {
                            if (out_fault_va != nullptr) {
                                *out_fault_va = src + copied;
                            }
                            return MB_RAD_EXEC_FAULT;
                        }
                        if (!sim_va_rw(sim, vm_root_addr, dst + copied, nullptr, tmp, chunk)) {
                            if (out_fault_va != nullptr) {
                                *out_fault_va = dst + copied;
                            }
                            return MB_RAD_EXEC_FAULT;
                        }
                        copied += (uint32_t)chunk;
                    }
                    pc += 7U;
                    continue;
                }
                if (op == MB_RAD_SDMA5_OP_CONST_FILL) {
                    if (pc + 5U > n_dw) {
                        break;
                    }
                    uint32_t w[4] = {};
                    for (uint32_t k = 0U; k < 4U; k++) {
                        if (!sim_rd_u32(sim, vm_root_addr, ib_va + (uint64_t)(pc + 1U + k) * 4ULL,
                                        &w[k])) {
                            return MB_RAD_EXEC_FAULT;
                        }
                    }
                    uint64_t dst = (uint64_t)w[0] | ((uint64_t)w[1] << 32);
                    uint32_t fill = w[2];
                    uint32_t bytes = (w[3] & 0x3fffffU) + 1U;
                    for (uint32_t off = 0U; off + 4U <= bytes; off += 4U) {
                        if (!sim_wr_u32(sim, vm_root_addr, dst + off, fill)) {
                            if (out_fault_va != nullptr) {
                                *out_fault_va = dst + off;
                            }
                            return MB_RAD_EXEC_FAULT;
                        }
                    }
                    pc += 5U;
                    continue;
                }
                if (op == MB_RAD_SDMA5_OP_POLL_REGMEM) {
                    if (pc + 6U > n_dw) {
                        break;
                    }
                    uint32_t w[5] = {};
                    for (uint32_t k = 0U; k < 5U; k++) {
                        if (!sim_rd_u32(sim, vm_root_addr, ib_va + (uint64_t)(pc + 1U + k) * 4ULL,
                                        &w[k])) {
                            return MB_RAD_EXEC_FAULT;
                        }
                    }
                    uint64_t va = (uint64_t)w[0] | ((uint64_t)w[1] << 32);
                    uint32_t got = 0U;
                    if (!sim_rd_u32(sim, vm_root_addr, va, &got)) {
                        if (out_fault_va != nullptr) {
                            *out_fault_va = va;
                        }
                        return MB_RAD_EXEC_FAULT;
                    }
                    uint32_t fn = (hdr >> 28) & 7U;
                    if (!sim_check_cond(fn, got, w[2], w[3])) {
                        return MB_RAD_EXEC_STALLED;
                    }
                    pc += 6U;
                    continue;
                }
                pc += 1U;
                continue;
            }

            /* Southern Islands DMA 1.0 packet stream (opcode in bits 31:28). */
            uint32_t op = (hdr >> 28) & 0xfU;
            if (op == MB_RAD_SIDMA_OP_NOP) {
                pc += 1U;
                continue;
            }
            if (op == MB_RAD_SIDMA_OP_WRITE) {
                uint32_t words = hdr & 0xfffffU;
                if (words == 0U || words > 256U || pc + 3U + words > n_dw) {
                    break;
                }
                uint32_t lo = 0U, hi = 0U;
                if (!sim_rd_u32(sim, vm_root_addr, ib_va + (uint64_t)(pc + 1U) * 4ULL, &lo) ||
                    !sim_rd_u32(sim, vm_root_addr, ib_va + (uint64_t)(pc + 2U) * 4ULL, &hi)) {
                    return MB_RAD_EXEC_FAULT;
                }
                uint64_t dst = (uint64_t)lo | ((uint64_t)(hi & 0xffU) << 32);
                for (uint32_t k = 0U; k < words; k++) {
                    uint32_t v = 0U;
                    if (!sim_rd_u32(sim, vm_root_addr, ib_va + (uint64_t)(pc + 3U + k) * 4ULL, &v) ||
                        !sim_wr_u32(sim, vm_root_addr, dst + (uint64_t)k * 4ULL, v)) {
                        if (out_fault_va != nullptr) {
                            *out_fault_va = dst + (uint64_t)k * 4ULL;
                        }
                        return MB_RAD_EXEC_FAULT;
                    }
                }
                pc += 3U + words;
                continue;
            }
            if (op == 0U || op == 5U) { /* SI DMA poll/fence/trap */
                if (op == 5U) {
                    pc += 4U;
                    continue;
                }
                /* SI DMA poll (custom hang packet: op=0x8 in high nibble or 0x0 wait) */
                pc += 1U;
                continue;
            }
            if (op == 8U) { /* Poll mem in SI DMA hang test */
                if (pc + 5U > n_dw) {
                    break;
                }
                uint32_t lo = 0U, hi = 0U, ref = 0U, mask = 0U;
                if (!sim_rd_u32(sim, vm_root_addr, ib_va + (uint64_t)(pc + 1U) * 4ULL, &lo) ||
                    !sim_rd_u32(sim, vm_root_addr, ib_va + (uint64_t)(pc + 2U) * 4ULL, &hi) ||
                    !sim_rd_u32(sim, vm_root_addr, ib_va + (uint64_t)(pc + 3U) * 4ULL, &ref) ||
                    !sim_rd_u32(sim, vm_root_addr, ib_va + (uint64_t)(pc + 4U) * 4ULL, &mask)) {
                    return MB_RAD_EXEC_FAULT;
                }
                uint64_t va = (uint64_t)lo | ((uint64_t)(hi & 0xffU) << 32);
                uint32_t got = 0U;
                if (!sim_rd_u32(sim, vm_root_addr, va, &got)) {
                    if (out_fault_va != nullptr) {
                        *out_fault_va = va;
                    }
                    return MB_RAD_EXEC_FAULT;
                }
                if ((got & mask) != (ref & mask)) {
                    return MB_RAD_EXEC_STALLED;
                }
                pc += 5U;
                continue;
            }
            pc += 1U;
            continue;
        }

        /* PM4 Type-2 filler (0x80000000) or Type-3 packet (bits 31:30 == 3). */
        uint32_t ptype = (hdr >> 30) & 3U;
        if (ptype == 2U) {
            pc += 1U;
            continue;
        }
        if (ptype != 3U) {
            pc += 1U;
            continue;
        }
        uint32_t body_dw = ((hdr >> 16) & 0x3fffU) + 1U;
        uint8_t op = (uint8_t)((hdr >> 8) & 0xffU);
        if (pc + 1U + body_dw > n_dw) {
            break;
        }

        if (op == MB_RAD_PM4_WRITE_DATA && body_dw >= 4U) {
            uint32_t ctl = 0U, lo = 0U, hi = 0U;
            if (!sim_rd_u32(sim, vm_root_addr, ib_va + (uint64_t)(pc + 1U) * 4ULL, &ctl) ||
                !sim_rd_u32(sim, vm_root_addr, ib_va + (uint64_t)(pc + 2U) * 4ULL, &lo) ||
                !sim_rd_u32(sim, vm_root_addr, ib_va + (uint64_t)(pc + 3U) * 4ULL, &hi)) {
                return MB_RAD_EXEC_FAULT;
            }
            uint32_t dest = (ctl >> 8) & 0xfU;
            if (dest == 5U || dest == 1U || dest == 2U) { /* memory (RDNA2=5, SI=1/2) */
                uint64_t dst = (uint64_t)lo | ((uint64_t)hi << 32);
                uint32_t nwords = body_dw - 3U;
                for (uint32_t k = 0U; k < nwords; k++) {
                    uint32_t v = 0U;
                    if (!sim_rd_u32(sim, vm_root_addr, ib_va + (uint64_t)(pc + 4U + k) * 4ULL, &v) ||
                        !sim_wr_u32(sim, vm_root_addr, dst + (uint64_t)k * 4ULL, v)) {
                        if (out_fault_va != nullptr) {
                            *out_fault_va = dst + (uint64_t)k * 4ULL;
                        }
                        return MB_RAD_EXEC_FAULT;
                    }
                }
            }
        } else if (op == MB_RAD_PM4_WAIT_REG_MEM && body_dw >= 6U) {
            uint32_t w[6] = {};
            for (uint32_t k = 0U; k < 6U; k++) {
                if (!sim_rd_u32(sim, vm_root_addr, ib_va + (uint64_t)(pc + 1U + k) * 4ULL, &w[k])) {
                    return MB_RAD_EXEC_FAULT;
                }
            }
            if ((w[0] & (1U << 4)) != 0U) { /* memory space */
                uint64_t va = (uint64_t)w[1] | ((uint64_t)w[2] << 32);
                uint32_t got = 0U;
                if (!sim_rd_u32(sim, vm_root_addr, va, &got)) {
                    if (out_fault_va != nullptr) {
                        *out_fault_va = va;
                    }
                    return MB_RAD_EXEC_FAULT;
                }
                if (!sim_check_cond(w[0] & 7U, got, w[3], w[4])) {
                    return MB_RAD_EXEC_STALLED;
                }
            }
        }
        pc += 1U + body_dw;
    }

    sim->ih_count++;
    return MB_RAD_EXEC_DONE;
}
