/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026, James R Kane */
/*
 * Layer 2 Pure C23 NVIDIA Ada Lovelace (AD104) & Blackwell (GB203)
 * Clean-Room Hardware Engine implementation (docs/lld/nvidia.md, Track G7).
 * Zero raw-boundary lines, zero heap, zero floating-point.
 */

#include <lib/nova.h>
#include <mb/mem.h>

static uint16_t nv_u16(const uint8_t *MB_NONNULL p) {
    return (uint16_t)p[0] | (uint16_t)((uint16_t)p[1] << 8);
}

static uint32_t nv_u32(const uint8_t *MB_NONNULL p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) |
           ((uint32_t)p[3] << 24);
}

static void nv_put16(uint8_t *MB_NONNULL p, uint16_t v) {
    p[0] = (uint8_t)(v & 0xffU);
    p[1] = (uint8_t)((v >> 8) & 0xffU);
}

static void nv_put32(uint8_t *MB_NONNULL p, uint32_t v) {
    p[0] = (uint8_t)(v & 0xffU);
    p[1] = (uint8_t)((v >> 8) & 0xffU);
    p[2] = (uint8_t)((v >> 16) & 0xffU);
    p[3] = (uint8_t)((v >> 24) & 0xffU);
}

static void nv_put64(uint8_t *MB_NONNULL p, uint64_t v) {
    nv_put32(p, (uint32_t)(v & 0xffffffffULL));
    nv_put32(p + 4U, (uint32_t)(v >> 32));
}

static uint64_t align_down_u64(uint64_t v, uint64_t a) {
    return v & ~(a - 1ULL);
}

static uint64_t align_up_u64(uint64_t v, uint64_t a) {
    return (v + a - 1ULL) & ~(a - 1ULL);
}

/* ---------------- Identification, BARs, sysmembar, WPR2 ---------------- */

bool mb_nova_match_pci(uint16_t vendor_id, uint16_t device_id, uint32_t class_code,
                       enum mb_nova_chipid *MB_NULLABLE out_hint) {
    if (vendor_id != MB_NOVA_PCI_VENDOR) {
        return false;
    }
    uint32_t cc = (class_code >> 8) & 0xffffU;
    if (cc != 0x0300U && cc != 0x0302U) {
        return false;
    }
    if (out_hint != nullptr) {
        if (device_id == MB_NOVA_PCI_DEV_RTX5070TI) {
            *out_hint = MB_NOVA_CHIP_GB203;
        } else if (device_id == MB_NOVA_PCI_DEV_RTX4070) {
            *out_hint = MB_NOVA_CHIP_AD104;
        } else if ((device_id & 0xff00U) == 0x2c00U || (device_id & 0xff00U) == 0x2b00U) {
            *out_hint = MB_NOVA_CHIP_GB203;
        } else {
            *out_hint = MB_NOVA_CHIP_AD104;
        }
    }
    return true;
}

static bool chipid_is_supported(uint16_t cid) {
    switch (cid) {
    case MB_NOVA_CHIP_TU102:
    case MB_NOVA_CHIP_TU104:
    case MB_NOVA_CHIP_TU106:
    case MB_NOVA_CHIP_TU117:
    case MB_NOVA_CHIP_TU116:
    case MB_NOVA_CHIP_GA100:
    case MB_NOVA_CHIP_GA102:
    case MB_NOVA_CHIP_GA103:
    case MB_NOVA_CHIP_GA104:
    case MB_NOVA_CHIP_GA106:
    case MB_NOVA_CHIP_GA107:
    case MB_NOVA_CHIP_GH100:
    case MB_NOVA_CHIP_AD102:
    case MB_NOVA_CHIP_AD103:
    case MB_NOVA_CHIP_AD104:
    case MB_NOVA_CHIP_AD106:
    case MB_NOVA_CHIP_AD107:
    case MB_NOVA_CHIP_GB100:
    case MB_NOVA_CHIP_GB102:
    case MB_NOVA_CHIP_GB202:
    case MB_NOVA_CHIP_GB203:
    case MB_NOVA_CHIP_GB205:
    case MB_NOVA_CHIP_GB206:
    case MB_NOVA_CHIP_GB207:
        return true;
    default:
        return false;
    }
}

mb_errno_t mb_nova_identify(uint32_t pmc_boot0, uint32_t pmc_boot42,
                            mb_nova_chip_info_t *MB_NONNULL out) {
    memset(out, 0, sizeof(*out));
    if (pmc_boot0 == 0xffffffffU || pmc_boot42 == 0xffffffffU) {
        return MB_ENODEV;
    }
    /* Spec 01 §2.1: Reject pre-Fermi before relying on NV_PMC_BOOT_42. */
    uint32_t arch0 = (pmc_boot0 >> 24) & 0x1fU;
    uint32_t arch1 = (pmc_boot0 >> 8) & 0x1U;
    if (arch1 == 0U && arch0 < 0x0cU) {
        return MB_ENODEV;
    }
    uint8_t arch = (uint8_t)((pmc_boot42 >> 24) & 0x3fU);
    uint8_t impl = (uint8_t)((pmc_boot42 >> 20) & 0x0fU);
    uint16_t cid = (uint16_t)(((uint16_t)arch << 4) | (uint16_t)impl);
    if (!chipid_is_supported(cid)) {
        return MB_ENODEV;
    }
    out->arch = (enum mb_nova_arch)arch;
    out->chipid = (enum mb_nova_chipid)cid;
    out->major_rev = (uint8_t)((pmc_boot42 >> 16) & 0x0fU);
    out->minor_rev = (uint8_t)((pmc_boot42 >> 12) & 0x0fU);

    bool is_hopper_plus = (arch == MB_NOVA_ARCH_HOPPER || arch == MB_NOVA_ARCH_BLACKWELL_GB10X ||
                           arch == MB_NOVA_ARCH_BLACKWELL_GB20X);
    bool is_blackwell =
        (arch == MB_NOVA_ARCH_BLACKWELL_GB10X || arch == MB_NOVA_ARCH_BLACKWELL_GB20X);
    out->uses_fsp = is_hopper_plus;
    out->bar0_is_64bit = (is_hopper_plus || cid == MB_NOVA_CHIP_GA100);
    out->bar1_slot = mb_nova_bar1_slot(out->bar0_is_64bit);
    out->dma_bits = is_hopper_plus ? 52U : 47U;
    out->cfg_mirror_base = is_blackwell ? MB_NV_CFG_MIRROR_GB20X : MB_NV_CFG_MIRROR_ADA;
    out->pramin_win_reg = is_hopper_plus ? MB_NV_XAL_EP_BAR0_WINDOW : MB_NV_PBUS_BAR0_WINDOW;
    out->gin_leaves = is_hopper_plus ? 16U : 8U;
    out->gin_subtrees = is_hopper_plus ? 8U : 4U;
    out->gin_subtree_mask = is_hopper_plus ? 0x000000ffU : 0x0000000fU;
    out->mmu_ver = is_hopper_plus ? MB_NOVA_MMU_V3 : MB_NOVA_MMU_V2;
    return MB_OK;
}

uint8_t mb_nova_bar1_slot(bool bar0_is_64bit) {
    return bar0_is_64bit ? 2U : 1U;
}

mb_errno_t mb_nova_encode_sysmembar(enum mb_nova_arch arch, uint64_t pa,
                                    uint32_t *MB_NONNULL out_hi, uint32_t *MB_NONNULL out_lo) {
    if (pa == 0ULL || (pa & 0xfffULL) != 0ULL) {
        return MB_EINVAL;
    }
    if (arch == MB_NOVA_ARCH_HOPPER || arch == MB_NOVA_ARCH_BLACKWELL_GB10X ||
        arch == MB_NOVA_ARCH_BLACKWELL_GB20X) {
        if (pa >= (1ULL << 52)) {
            return MB_EINVAL;
        }
        *out_hi = (uint32_t)((pa >> 32) & 0x000fffffULL);
        *out_lo = (uint32_t)(pa & 0xffffffffULL);
        return MB_OK;
    }
    if (arch == MB_NOVA_ARCH_TURING) {
        if (pa >= (1ULL << 40)) {
            return MB_EINVAL;
        }
        *out_hi = 0U;
        *out_lo = (uint32_t)((pa >> 8) & 0xffffffffULL);
        return MB_OK;
    }
    /* Ampere / Ada (AD104): 47-bit DMA shifted right by 8. */
    if (pa >= (1ULL << 47)) {
        return MB_EINVAL;
    }
    *out_hi = (uint32_t)((pa >> 40) & 0x00ffffffULL);
    *out_lo = (uint32_t)((pa >> 8) & 0xffffffffULL);
    return MB_OK;
}

uint64_t mb_nova_decode_sysmembar(enum mb_nova_arch arch, uint32_t hi, uint32_t lo) {
    if (arch == MB_NOVA_ARCH_HOPPER || arch == MB_NOVA_ARCH_BLACKWELL_GB10X ||
        arch == MB_NOVA_ARCH_BLACKWELL_GB20X) {
        return (((uint64_t)(hi & 0x000fffffU)) << 32) | (uint64_t)lo;
    }
    return (((uint64_t)(hi & 0x00ffffffU)) << 40) | (((uint64_t)lo) << 8);
}

uint64_t mb_nova_calc_wpr2_heap_size(enum mb_nova_arch arch, uint64_t fb_size, bool vgpu_enabled) {
    if (vgpu_enabled) {
        return 0x24500000ULL; /* 581 MiB */
    }
    bool libos3 = (arch != MB_NOVA_ARCH_TURING);
    bool is_hopper_plus = (arch == MB_NOVA_ARCH_HOPPER || arch == MB_NOVA_ARCH_BLACKWELL_GB10X ||
                           arch == MB_NOVA_ARCH_BLACKWELL_GB20X);
    uint64_t carveout = libos3 ? 0x01600000ULL : 0ULL;             /* 22 MiB */
    uint64_t base_rm = is_hopper_plus ? 0x00e00000ULL : 0x00800000ULL; /* 14 MiB vs 8 MiB */
    uint64_t client_alloc = 0x06000000ULL;                         /* 96 MiB */
    uint64_t fb_gib = (fb_size + (1ULL << 30) - 1ULL) >> 30;
    uint64_t mgmt = align_up_u64(fb_gib * 98304ULL, 0x00100000ULL);
    uint64_t total = carveout + base_rm + client_alloc + mgmt;
    uint64_t lo = libos3 ? 0x05800000ULL : 0x04000000ULL;
    uint64_t hi = libos3 ? 0x117fffffULL : 0x0fffffffULL;
    if (total < lo) {
        total = lo;
    }
    if (total > hi) {
        total = hi;
    }
    return total;
}

mb_errno_t mb_nova_calc_fb_layout(const mb_nova_chip_info_t *MB_NONNULL chip, uint64_t fb_size,
                                  uint64_t fw_image_size, uint64_t bootloader_size,
                                  bool display_disabled, uint32_t vga_ws_reg,
                                  mb_nova_fb_layout_t *MB_NONNULL out) {
    memset(out, 0, sizeof(*out));
    if (fb_size < 0x10000000ULL) { /* require >= 256 MiB */
        return MB_EINVAL;
    }
    out->fb_size = fb_size;
    out->frts_size = (chip->chipid == MB_NOVA_CHIP_GA100) ? 0ULL : 0x00100000ULL; /* 1 MiB */
    out->wpr2_heap_size = mb_nova_calc_wpr2_heap_size(chip->arch, fb_size, false);
    out->fw_image_size = fw_image_size;
    out->boot_size = bootloader_size;

    if (chip->uses_fsp) {
        /* Spec 01 §5.5: Hopper/Blackwell populate region sizes only; FSP/GSP-FMC sets offsets. */
        out->offsets_computed = false;
        out->vga_size = 0x00020000ULL; /* 128 KiB */
        if (chip->arch == MB_NOVA_ARCH_BLACKWELL_GB20X) {
            out->non_wpr_heap_size = 0x00220000ULL; /* 2 MiB + 128 KiB */
            out->pmu_reserved_size = 0x01820000U;   /* 24.125 MiB */
        } else if (chip->arch == MB_NOVA_ARCH_BLACKWELL_GB10X) {
            out->non_wpr_heap_size = 0x00200000ULL;
            out->pmu_reserved_size = 0x01820000U;
        } else {
            out->non_wpr_heap_size = 0x00200000ULL;
            out->pmu_reserved_size = 0U;
        }
        return MB_OK;
    }

    /* Non-FSP (AD104 / RTX 4070): compute exact downward-growing VRAM regions. */
    out->offsets_computed = true;
    uint64_t vga_base = fb_size - 0x00100000ULL;
    if (!display_disabled && ((vga_ws_reg & (1U << 3)) != 0U)) {
        uint64_t hw_vga = ((uint64_t)(vga_ws_reg >> 8)) << 16;
        if (hw_vga < fb_size - 0x00100000ULL) {
            vga_base = fb_size - 0x00020000ULL;
        } else if (hw_vga < fb_size) {
            vga_base = hw_vga;
        }
    }
    out->vga_start = vga_base;
    out->vga_size = fb_size - vga_base;

    uint64_t frts_end = align_down_u64(out->vga_start, 0x20000ULL);
    if (frts_end < out->frts_size + bootloader_size + fw_image_size + out->wpr2_heap_size +
                       0x00400000ULL) {
        return MB_ENOSPC;
    }
    out->frts_start = frts_end - out->frts_size;
    out->boot_start = align_down_u64(out->frts_start - bootloader_size, 0x1000ULL);
    out->fw_image_start = align_down_u64(out->boot_start - fw_image_size, 0x10000ULL);
    uint64_t wpr2_heap_end = align_down_u64(out->fw_image_start, 0x100000ULL);
    out->wpr2_heap_start = align_down_u64(out->fw_image_start - out->wpr2_heap_size, 0x100000ULL);
    out->wpr2_heap_size = wpr2_heap_end - out->wpr2_heap_start;
    out->wpr2_start = align_down_u64(out->wpr2_heap_start - 256ULL, 0x100000ULL);
    out->wpr2_end = frts_end;
    out->non_wpr_heap_size = 0x00100000ULL; /* 1 MiB */
    out->non_wpr_heap_start = out->wpr2_start - out->non_wpr_heap_size;
    out->pmu_reserved_size = 0U;
    return MB_OK;
}

bool mb_nova_check_wpr2_bounds(uint32_t lo_reg, uint32_t hi_reg, uint64_t expected_frts_start,
                               uint64_t expected_frts_end) {
    uint64_t lo = ((uint64_t)(lo_reg >> 4)) << 12;
    uint64_t hi = ((uint64_t)(hi_reg >> 4)) << 12;
    if (hi == 0ULL || lo != expected_frts_start) {
        return false;
    }
    /* Spec 01 §5.3 measured on RTX 4070: hi_val<<12 is start of last 128 KiB granule. */
    if (expected_frts_end != 0ULL && (hi + 0x20000ULL) != expected_frts_end &&
        hi != expected_frts_end) {
        return false;
    }
    return true;
}

/* ---------------- Fuse Version, VBIOS/FWSEC, TLV, Radix-3, FSP ---------------- */

uint32_t mb_nova_fuse_version_from_mask(uint16_t fuse_bitmask) {
    if (fuse_bitmask == 0U) {
        return 0U;
    }
    return 16U - (uint32_t)(__builtin_clz((unsigned int)fuse_bitmask) - 16);
}

mb_errno_t mb_nova_parse_vbios_fwsec(const uint8_t *MB_NONNULL rom, size_t rom_len,
                                     mb_nova_vbios_info_t *MB_NONNULL out) {
    memset(out, 0, sizeof(*out));
    if (rom_len < 64U) {
        return MB_EINVAL;
    }
    size_t pos = 0U;
    /* Optional IFR header ("NVGI" = 0x4947564e) */
    if (nv_u32(rom) == 0x4947564eU) {
        uint32_t fixed1 = nv_u32(rom + 4U);
        uint32_t ver = (fixed1 >> 8) & 0xffU;
        uint32_t fsz = (fixed1 >> 16) & 0x7fffU;
        if (ver == 1U || ver == 2U) {
            if ((size_t)fsz + 8U > rom_len) {
                return MB_EINVAL;
            }
            pos = nv_u32(rom + fsz + 4U);
        } else if (ver == 3U) {
            uint32_t tsz = nv_u32(rom + 8U) & 0xfffffU;
            if ((size_t)tsz + 4U > rom_len) {
                return MB_EINVAL;
            }
            uint32_t dir_off = nv_u32(rom + tsz) + 0x1000U;
            if ((size_t)dir_off + 12U > rom_len || nv_u32(rom + dir_off) != 0x44524652U) {
                return MB_EINVAL;
            }
            pos = nv_u32(rom + dir_off + 8U);
        } else {
            return MB_EINVAL;
        }
    }
    if (pos >= rom_len) {
        return MB_EINVAL;
    }
    out->rom_start_off = (uint32_t)pos;

    size_t pci_at_off = SIZE_MAX;
    size_t pci_at_sz = 0U;
    size_t fwsec_off = SIZE_MAX;
    size_t fwsec_sz = 0U;

    for (uint32_t img = 0U; img < 16U && pos + 26U <= rom_len; img++) {
        uint16_t sig = nv_u16(rom + pos);
        if (sig != 0xaa55U && sig != 0x4e56U) {
            break;
        }
        uint16_t pcir_off = nv_u16(rom + pos + 0x18U);
        if (pcir_off < 26U || pos + pcir_off + 24U > rom_len) {
            return MB_EINVAL;
        }
        const uint8_t *pcir = rom + pos + pcir_off;
        uint32_t psig = nv_u32(pcir);
        if (psig != 0x52494350U && psig != 0x5344504eU) { /* "PCIR" or "NPDS" */
            return MB_EINVAL;
        }
        uint16_t pcir_len = nv_u16(pcir + 0x0aU);
        uint16_t img_blocks = nv_u16(pcir + 0x10U);
        uint8_t code_type = pcir[0x14U];
        bool last = ((pcir[0x15U] & 0x80U) != 0U) || (code_type == 0x70U);
        if (img_blocks == 0U) {
            return MB_EINVAL;
        }
        size_t img_sz = (size_t)img_blocks * 512U;

        /* Check optional NPDE extension at 16-byte aligned offset after PCIR. */
        if (code_type != 0x70U) {
            size_t npde_rel = ((size_t)pcir_off + (size_t)pcir_len + 15U) & ~15U;
            if (pos + npde_rel + 11U <= rom_len && nv_u32(rom + pos + npde_rel) == 0x4544504eU) {
                uint16_t sub_blks = nv_u16(rom + pos + npde_rel + 8U);
                if (sub_blks > 0U) {
                    img_sz = (size_t)sub_blks * 512U;
                    last = ((rom[pos + npde_rel + 10U] & 0x80U) != 0U);
                }
            }
        }
        if (img_sz == 0U || pos + img_sz > rom_len) {
            return MB_EINVAL;
        }
        if (code_type == 0x00U && pci_at_off == SIZE_MAX) {
            pci_at_off = pos;
            pci_at_sz = img_sz;
        } else if (code_type == 0xe0U) {
            if (fwsec_off == SIZE_MAX) {
                fwsec_off = pos;
                fwsec_sz = img_sz;
            } else if (fwsec_off + fwsec_sz == pos) {
                fwsec_sz += img_sz;
            }
        }
        pos = (pos + img_sz + 511U) & ~511U;
        if (last) {
            break;
        }
    }

    if (pci_at_off == SIZE_MAX || fwsec_off == SIZE_MAX || fwsec_sz < 64U) {
        return MB_ENOENT;
    }
    out->pci_at_size = (uint32_t)pci_at_sz;
    out->fwsec_off = (uint32_t)fwsec_off;
    out->fwsec_size = (uint32_t)fwsec_sz;

    /* Scan PC-AT image for BIT signature: 0xff, 0xb8, 'B', 'I', 'T', 0x00 */
    size_t bit_off = SIZE_MAX;
    for (size_t i = 0U; i + 12U <= pci_at_sz; i++) {
        const uint8_t *p = rom + pci_at_off + i;
        if (p[0] == 0xffU && p[1] == 0xb8U && p[2] == 'B' && p[3] == 'I' && p[4] == 'T' &&
            p[5] == 0x00U) {
            bit_off = i;
            break;
        }
    }
    if (bit_off == SIZE_MAX) {
        return MB_ENOENT;
    }
    uint8_t bit_hdr_sz = rom[pci_at_off + bit_off + 8U];
    uint8_t tok_sz = rom[pci_at_off + bit_off + 9U];
    uint8_t tok_cnt = rom[pci_at_off + bit_off + 10U];
    if (bit_hdr_sz < 12U || tok_sz < 6U) {
        return MB_EINVAL;
    }

    uint32_t logical_pmu_off = 0U;
    bool found_tok70 = false;
    for (uint8_t t = 0U; t < tok_cnt; t++) {
        size_t toff = bit_off + bit_hdr_sz + (size_t)t * tok_sz;
        if (toff + 6U > pci_at_sz) {
            return MB_EINVAL;
        }
        const uint8_t *te = rom + pci_at_off + toff;
        if (te[0] == 0x70U) {
            uint16_t doff = nv_u16(te + 4U);
            if ((size_t)doff + 4U > pci_at_sz) {
                return MB_EINVAL;
            }
            logical_pmu_off = nv_u32(rom + pci_at_off + doff);
            found_tok70 = true;
            break;
        }
    }
    if (!found_tok70 || logical_pmu_off < pci_at_sz) {
        return MB_ENOENT;
    }
    size_t pmu_rel = (size_t)(logical_pmu_off - pci_at_sz);
    if (pmu_rel + 6U > fwsec_sz) {
        return MB_EINVAL;
    }
    out->pmu_table_off = (uint32_t)(fwsec_off + pmu_rel);

    /* Parse PMU Lookup Table looking for App ID 0x85 (FWSEC). */
    const uint8_t *pmu = rom + fwsec_off + pmu_rel;
    uint8_t pmu_hdr_len = pmu[1];
    uint8_t pmu_ent_len = pmu[2];
    uint8_t pmu_ent_cnt = pmu[3];
    if (pmu_hdr_len < 4U || pmu_ent_len < 6U) {
        return MB_EINVAL;
    }
    uint32_t logical_ucode_off = 0U;
    bool found_app85 = false;
    for (uint8_t e = 0U; e < pmu_ent_cnt; e++) {
        size_t eo = pmu_rel + pmu_hdr_len + (size_t)e * pmu_ent_len;
        if (eo + 6U > fwsec_sz) {
            return MB_EINVAL;
        }
        if (rom[fwsec_off + eo] == 0x85U) {
            logical_ucode_off = nv_u32(rom + fwsec_off + eo + 2U);
            found_app85 = true;
            break;
        }
    }
    if (!found_app85 || logical_ucode_off < pci_at_sz) {
        return MB_ENOENT;
    }
    size_t ucode_rel = (size_t)(logical_ucode_off - pci_at_sz);
    if (ucode_rel + 44U > fwsec_sz) {
        return MB_EINVAL;
    }
    out->ucode_desc_off = (uint32_t)(fwsec_off + ucode_rel);

    const uint8_t *desc = rom + fwsec_off + ucode_rel;
    uint32_t dhdr = nv_u32(desc);
    uint8_t dver = (uint8_t)((dhdr >> 8) & 0xffU);
    uint32_t dtotal_hdr = (dhdr >> 16) & 0xffffU;
    if (dver != 3U || dtotal_hdr < 44U || ucode_rel + dtotal_hdr > fwsec_sz) {
        return MB_EINVAL;
    }
    out->desc_version = dver;
    out->pkc_data_offset = nv_u32(desc + 0x08U);
    out->interface_offset = nv_u32(desc + 0x0cU);
    out->imem_load_size = nv_u32(desc + 0x14U);
    out->dmem_load_size = nv_u32(desc + 0x20U);
    out->engine_id_mask = nv_u16(desc + 0x24U);
    out->ucode_id = desc[0x26U];
    out->sig_count = desc[0x27U];

    /* Locate FalconAppifHdrV1 -> DMEMMAPPER ("DMAP"). */
    size_t payload_off = fwsec_off + ucode_rel + dtotal_hdr;
    if (payload_off > rom_len || out->imem_load_size > rom_len - payload_off ||
        out->dmem_load_size > rom_len - payload_off - out->imem_load_size) {
        return MB_EINVAL;
    }
    size_t dmem_base = payload_off + out->imem_load_size;
    if (out->interface_offset + 4U > out->dmem_load_size) {
        return MB_EINVAL;
    }
    const uint8_t *appif = rom + dmem_base + out->interface_offset;
    if (appif[0] != 1U || appif[1] < 4U || appif[2] < 8U) {
        return MB_EINVAL;
    }
    uint8_t app_cnt = appif[3];
    for (uint8_t a = 0U; a < app_cnt; a++) {
        size_t ao = out->interface_offset + appif[1] + (size_t)a * appif[2];
        if (ao + 8U > out->dmem_load_size) {
            return MB_EINVAL;
        }
        uint32_t aid = nv_u32(rom + dmem_base + ao);
        uint32_t abase = nv_u32(rom + dmem_base + ao + 4U);
        if (aid == 4U) { /* NVFW_FALCON_APPIF_ID_DMEMMAPPER */
            if (abase + 64U > out->dmem_load_size) {
                return MB_EINVAL;
            }
            const uint8_t *dmap = rom + dmem_base + abase;
            if (nv_u32(dmap) != 0x50414d44U) { /* "DMAP" */
                return MB_EINVAL;
            }
            uint32_t cmd_in_off = nv_u32(dmap + 0x08U);
            if (cmd_in_off + 44U > out->dmem_load_size) {
                return MB_EINVAL;
            }
            out->dmap_off = (uint32_t)(dmem_base + abase);
            out->frts_cmd_off = (uint32_t)(dmem_base + cmd_in_off);
            return MB_OK;
        }
    }
    return MB_ENOENT;
}

mb_errno_t mb_nova_patch_fwsec_dmap(uint8_t *MB_NONNULL rom, size_t rom_len,
                                    const mb_nova_vbios_info_t *MB_NONNULL vb, uint32_t cmd,
                                    uint64_t frts_addr, uint64_t frts_size) {
    if ((cmd != MB_NOVA_FWSEC_CMD_FRTS && cmd != MB_NOVA_FWSEC_CMD_SB) ||
        (size_t)vb->dmap_off + 64U > rom_len || (size_t)vb->frts_cmd_off + 44U > rom_len) {
        return MB_EINVAL;
    }
    /* Patch DMEMMAPPER.init_cmd at +0x2c. */
    nv_put32(rom + vb->dmap_off + 0x2cU, cmd);
    /* Patch FrtsCmd.read_vbios (always). */
    uint8_t *fc = rom + vb->frts_cmd_off;
    nv_put32(fc + 0x00U, 1U);
    nv_put32(fc + 0x04U, 24U);
    nv_put64(fc + 0x08U, 0ULL);
    nv_put32(fc + 0x10U, 0U);
    nv_put32(fc + 0x14U, 2U);
    if (cmd == MB_NOVA_FWSEC_CMD_FRTS) {
        nv_put32(fc + 0x18U, 1U);
        nv_put32(fc + 0x1cU, 20U);
        nv_put32(fc + 0x20U, (uint32_t)(frts_addr >> 12));
        nv_put32(fc + 0x24U, (uint32_t)(frts_size >> 12));
        nv_put32(fc + 0x28U, 2U); /* NVFW_FRTS_CMD_REGION_TYPE_FB */
    }
    return MB_OK;
}

static bool is_printable_ascii_str(const uint8_t *MB_NONNULL p, size_t n) {
    if (n == 0U) {
        return false;
    }
    for (size_t i = 0U; i < n; i++) {
        if (p[i] < 0x20U || p[i] > 0x7eU) {
            return false;
        }
    }
    return true;
}

mb_errno_t mb_nova_parse_tlv(const uint8_t *MB_NONNULL buf, size_t len,
                             mb_nova_tlv_info_t *MB_NONNULL out) {
    memset(out, 0, sizeof(*out));
    if (len < 12U || nv_u32(buf) != MB_NOVA_TLV_MAGIC) {
        return MB_EINVAL;
    }
    size_t off = 4U;
    while (off < len) {
        if (len - off < 8U) {
            return MB_EINVAL;
        }
        for (size_t b = 0U; b < 4U; b++) {
            if (buf[off + b] > 0x7fU) {
                return MB_EINVAL;
            }
        }
        uint32_t tag = nv_u32(buf + off);
        uint32_t blen = nv_u32(buf + off + 4U);
        off += 8U;
        if (blen > len - off) {
            return MB_EINVAL;
        }
        uint32_t padded = (blen + 3U) & ~3U;
        if (padded < blen || padded > len - off) {
            return MB_EINVAL;
        }
        const uint8_t *val = buf + off;
        out->block_count++;

        switch (tag) {
        case 0x53524556U: /* "VERS" */
            if (!is_printable_ascii_str(val, blen) || blen >= sizeof(out->vers)) {
                return MB_EINVAL;
            }
            memcpy(out->vers, val, blen);
            out->vers[blen] = '\0';
            out->has_vers = true;
            break;
        case 0x424f4c42U: /* "BLOB" */
            out->has_blob = true;
            out->blob_off = (uint32_t)off;
            out->blob_len = blen;
            break;
        case 0x454c4946U: /* "FILE" */
            if (!is_printable_ascii_str(val, blen) || blen >= sizeof(out->file)) {
                return MB_EINVAL;
            }
            memcpy(out->file, val, blen);
            out->file[blen] = '\0';
            out->has_file = true;
            break;
        case 0x455a4953U: /* "SIZE" */
            if (blen != 4U) {
                return MB_EINVAL;
            }
            out->has_size = true;
            out->ext_size = nv_u32(val);
            break;
        case 0x4e474953U: /* "SIGN" */
            out->has_sign = true;
            out->sign_off = (uint32_t)off;
            out->sign_len = blen;
            break;
        case 0x48534148U: /* "HASH" */
            if (blen != 48U) {
                return MB_EINVAL;
            }
            out->has_hash = true;
            out->hash_off = (uint32_t)off;
            break;
        case 0x59454b50U: /* "PKEY" */
            if (blen == 0U || blen > 384U) {
                return MB_EINVAL;
            }
            out->has_pkey = true;
            out->pkey_off = (uint32_t)off;
            out->pkey_len = blen;
            break;
        case 0x464f4443U: /* "CDOF" */
            if (blen != 4U) {
                return MB_EINVAL;
            }
            out->code_off = nv_u32(val);
            break;
        case 0x5a534443U: /* "CDSZ" */
            if (blen != 4U) {
                return MB_EINVAL;
            }
            out->code_size = nv_u32(val);
            break;
        case 0x464f4144U: /* "DAOF" */
            if (blen != 4U) {
                return MB_EINVAL;
            }
            out->data_off = nv_u32(val);
            break;
        case 0x5a534144U: /* "DASZ" */
            if (blen != 4U) {
                return MB_EINVAL;
            }
            out->data_size = nv_u32(val);
            break;
        case 0x464f464dU: /* "MFOF" */
            if (blen != 4U) {
                return MB_EINVAL;
            }
            out->manifest_off = nv_u32(val);
            break;
        case 0x56505041U: /* "APPV" */
            if (blen != 4U) {
                return MB_EINVAL;
            }
            out->app_version = nv_u32(val);
            break;
        case 0x434f4c50U: /* "PLOC" */
            if (blen != 4U) {
                return MB_EINVAL;
            }
            out->patch_loc = nv_u32(val);
            break;
        case 0x45535546U: /* "FUSE" */
            if (blen != 4U) {
                return MB_EINVAL;
            }
            out->fuse_ver = nv_u32(val);
            break;
        case 0x44494e45U: /* "ENID" */
            if (blen != 4U || nv_u32(val) > 0xffffU) {
                return MB_EINVAL;
            }
            out->engine_id_mask = (uint16_t)nv_u32(val);
            break;
        case 0x44494355U: /* "UCID" */
            if (blen != 4U || nv_u32(val) == 0U || nv_u32(val) > 16U) {
                return MB_EINVAL;
            }
            out->ucode_id = (uint8_t)nv_u32(val);
            break;
        case 0x4749534eU: /* "NSIG" */
            if (blen != 4U || nv_u32(val) == 0U) {
                return MB_EINVAL;
            }
            out->num_sigs = nv_u32(val);
            break;
        default:
            break;
        }
        off += padded;
    }
    if (!out->has_vers || (out->has_blob && out->has_file)) {
        return MB_EINVAL;
    }
    return MB_OK;
}

mb_errno_t mb_nova_build_radix3_counts(size_t image_bytes, uint32_t *MB_NONNULL out_data_pages,
                                       uint32_t *MB_NONNULL out_l2_pages,
                                       uint32_t *MB_NONNULL out_l1_pages) {
    if (image_bytes == 0U || image_bytes > (1ULL << 30)) {
        return MB_EINVAL;
    }
    uint32_t dp = (uint32_t)((image_bytes + MB_NOVA_GSP_PAGE_SIZE - 1U) / MB_NOVA_GSP_PAGE_SIZE);
    uint32_t l2 = (dp + 511U) / 512U;
    uint32_t l1 = (l2 + 511U) / 512U;
    *out_data_pages = dp;
    *out_l2_pages = l2;
    *out_l1_pages = l1;
    return MB_OK;
}

mb_errno_t mb_nova_build_fsp_cot_v2(uint64_t fmc_dma, uint64_t frts_vidmem_off, uint32_t frts_size,
                                    const uint8_t hash384[MB_NONNULL 48],
                                    const uint8_t pkey[MB_NONNULL 384],
                                    const uint8_t sig[MB_NONNULL 384], uint64_t boot_params_dma,
                                    uint8_t out_pkt[MB_NONNULL MB_NOVA_COT_PACKET_SIZE]) {
    if (fmc_dma == 0ULL || boot_params_dma == 0ULL) {
        return MB_EINVAL;
    }
    memset(out_pkt, 0, MB_NOVA_COT_PACKET_SIZE);
    nv_put32(out_pkt + 0x000U, MB_NOVA_MCTP_SINGLE);
    nv_put32(out_pkt + 0x004U, MB_NOVA_NVDM_COT);
    nv_put16(out_pkt + 0x008U, 2U); /* COT version 2 on Blackwell */
    nv_put16(out_pkt + 0x00aU, MB_NOVA_COT_PAYLOAD_SIZE);
    nv_put64(out_pkt + 0x00cU, fmc_dma);
    nv_put64(out_pkt + 0x020U, frts_vidmem_off);
    nv_put32(out_pkt + 0x028U, frts_size);
    memcpy(out_pkt + 0x02cU, hash384, 48U);
    memcpy(out_pkt + 0x05cU, pkey, 384U);
    memcpy(out_pkt + 0x1dcU, sig, 384U);
    nv_put64(out_pkt + 0x35cU, boot_params_dma);
    return MB_OK;
}

mb_errno_t mb_nova_parse_fsp_response(const uint8_t *MB_NONNULL pkt, size_t len,
                                      uint8_t expected_nvdm_type,
                                      uint32_t *MB_NONNULL out_error_code) {
    if (len < 20U || (len & 3U) != 0U) {
        return MB_EINVAL;
    }
    uint32_t mctp = nv_u32(pkt + 0x00U);
    uint32_t nvdm = nv_u32(pkt + 0x04U);
    uint32_t cmd_type = nv_u32(pkt + 0x0cU);
    uint32_t err_code = nv_u32(pkt + 0x10U);
    /* Require SOM (bit 31) and EOM (bit 30), msg_type=0x7e, vendor=0x10de, nvdm_type=0x15. */
    if ((mctp & 0xc0000000U) != 0xc0000000U || nvdm != MB_NOVA_NVDM_FSP_RESP) {
        return MB_EIO;
    }
    if (cmd_type != (uint32_t)expected_nvdm_type) {
        return MB_EIO;
    }
    *out_error_code = err_code;
    return MB_OK;
}

mb_errno_t mb_nova_build_fsp_prc_vgpu(uint8_t out_pkt[MB_NONNULL 12]) {
    nv_put32(out_pkt + 0U, MB_NOVA_MCTP_SINGLE);
    nv_put32(out_pkt + 4U, MB_NOVA_NVDM_PRC);
    out_pkt[8] = 0x0cU;  /* Read */
    out_pkt[9] = 0x02U;  /* Active */
    out_pkt[10] = 0x29U; /* VgpuMode */
    out_pkt[11] = 0x00U;
    return MB_OK;
}

mb_errno_t mb_nova_parse_fsp_prc_vgpu(const uint8_t *MB_NONNULL pkt, size_t len,
                                      bool *MB_NONNULL out_enabled) {
    if (len < 24U) {
        return MB_EINVAL;
    }
    uint32_t err_code = 0U;
    mb_errno_t err = mb_nova_parse_fsp_response(pkt, len, 0x13U, &err_code);
    if (mb_is_err(err) || err_code != 0U) {
        return MB_EIO;
    }
    uint16_t val = nv_u16(pkt + 20U);
    if (val > 1U) {
        *out_enabled = false;
        return MB_EINVAL;
    }
    *out_enabled = (val == 1U);
    return MB_OK;
}

/* ---------------- GSP Circular Queue, XOR Checksum & CPU Sequencer ---------------- */

uint32_t mb_nova_gsp_checksum(const uint8_t *MB_NONNULL data, size_t len) {
    uint64_t acc = 0ULL;
    for (size_t i = 0U; i < len; i++) {
        uint32_t shift = (uint32_t)((i & 7U) * 8U);
        uint64_t v = (uint64_t)data[i];
        uint64_t rot = (shift == 0U) ? v : ((v << shift) | (v >> (64U - shift)));
        acc ^= rot;
    }
    return (uint32_t)(acc >> 32) ^ (uint32_t)(acc & 0xffffffffULL);
}

uint32_t mb_nova_gsp_writable_slots(uint32_t cpu_write_ptr, uint32_t gsp_read_ptr) {
    if (cpu_write_ptr >= MB_NOVA_GSP_RING_SLOTS || gsp_read_ptr >= MB_NOVA_GSP_RING_SLOTS) {
        return 0U;
    }
    return (gsp_read_ptr + (uint32_t)MB_NOVA_GSP_RING_SLOTS - cpu_write_ptr - 1U) %
           (uint32_t)MB_NOVA_GSP_RING_SLOTS;
}

uint32_t mb_nova_gsp_readable_slots(uint32_t cpu_read_ptr, uint32_t gsp_write_ptr) {
    if (cpu_read_ptr >= MB_NOVA_GSP_RING_SLOTS || gsp_write_ptr >= MB_NOVA_GSP_RING_SLOTS) {
        return 0U;
    }
    return (gsp_write_ptr + (uint32_t)MB_NOVA_GSP_RING_SLOTS - cpu_read_ptr) %
           (uint32_t)MB_NOVA_GSP_RING_SLOTS;
}

mb_errno_t mb_nova_gsp_pack_msg(uint32_t seq_num, uint32_t rpc_fn,
                                const uint8_t *MB_NULLABLE payload, size_t payload_len,
                                uint8_t *MB_NONNULL out_buf, size_t out_cap,
                                size_t *MB_NONNULL out_total, uint32_t *MB_NONNULL out_elem_count) {
    if (payload_len > MB_NOVA_GSP_MAX_CMD_BYTES) {
        return MB_EINVAL;
    }
    size_t total = MB_NOVA_GSP_HDR_BYTES + payload_len;
    if (total > out_cap) {
        return MB_ENOSPC;
    }
    uint32_t elems = (uint32_t)((total + MB_NOVA_GSP_PAGE_SIZE - 1U) / MB_NOVA_GSP_PAGE_SIZE);
    memset(out_buf, 0, MB_NOVA_GSP_HDR_BYTES);
    nv_put32(out_buf + 0x24U, seq_num);
    nv_put32(out_buf + 0x28U, elems);
    nv_put32(out_buf + 0x30U, MB_NOVA_RPC_HDR_VER);
    nv_put32(out_buf + 0x34U, MB_NOVA_RPC_SIG_VPRC);
    nv_put32(out_buf + 0x38U, (uint32_t)(32U + payload_len));
    nv_put32(out_buf + 0x3cU, rpc_fn);
    nv_put32(out_buf + 0x40U, 0xffffffffU);
    nv_put32(out_buf + 0x44U, 0xffffffffU);
    if (payload_len > 0U && payload != nullptr) {
        memcpy(out_buf + MB_NOVA_GSP_HDR_BYTES, payload, payload_len);
    }
    uint32_t csum = mb_nova_gsp_checksum(out_buf, total);
    nv_put32(out_buf + 0x20U, csum);
    *out_total = total;
    *out_elem_count = elems;
    return MB_OK;
}

mb_errno_t mb_nova_gsp_verify_msg(const uint8_t *MB_NONNULL msg, size_t msg_len,
                                  uint32_t *MB_NONNULL out_fn, uint32_t *MB_NONNULL out_rpc_len) {
    if (msg_len < MB_NOVA_GSP_HDR_BYTES || msg_len > MB_NOVA_GSP_ELEM_MAX) {
        return MB_EINVAL;
    }
    uint32_t hdr_ver = nv_u32(msg + 0x30U);
    uint32_t sig = nv_u32(msg + 0x34U);
    uint32_t rpc_len = nv_u32(msg + 0x38U);
    if (hdr_ver != MB_NOVA_RPC_HDR_VER || sig != MB_NOVA_RPC_SIG_VPRC || rpc_len < 32U ||
        (size_t)(48U + rpc_len) > msg_len) {
        return MB_EIO;
    }
    if (mb_nova_gsp_checksum(msg, 48U + (size_t)rpc_len) != 0U) {
        return MB_EIO;
    }
    *out_fn = nv_u32(msg + 0x3cU);
    *out_rpc_len = rpc_len;
    return MB_OK;
}

mb_errno_t mb_nova_exec_cpu_sequencer(const uint8_t *MB_NONNULL buf, size_t len, uint32_t cmd_count,
                                      mb_nova_seq_report_t *MB_NONNULL out) {
    memset(out, 0, sizeof(*out));
    size_t off = 0U;
    for (uint32_t i = 0U; i < cmd_count; i++) {
        if (len - off < 4U) {
            return MB_EINVAL;
        }
        uint32_t op = nv_u32(buf + off);
        size_t need = 0U;
        switch (op) {
        case MB_NOVA_SEQ_OP_REG_WRITE:
            need = 12U;
            if (len - off < need) {
                return MB_EINVAL;
            }
            out->reg_writes++;
            break;
        case MB_NOVA_SEQ_OP_REG_MODIFY:
            need = 16U;
            if (len - off < need) {
                return MB_EINVAL;
            }
            out->reg_modifies++;
            break;
        case MB_NOVA_SEQ_OP_REG_POLL:
            need = 24U;
            if (len - off < need) {
                return MB_EINVAL;
            }
            out->reg_polls++;
            break;
        case MB_NOVA_SEQ_OP_DELAY_US:
            need = 8U;
            if (len - off < need) {
                return MB_EINVAL;
            }
            out->delays_us += nv_u32(buf + off + 4U);
            break;
        case MB_NOVA_SEQ_OP_REG_STORE:
            need = 12U;
            if (len - off < need) {
                return MB_EINVAL;
            }
            break;
        case MB_NOVA_SEQ_OP_CORE_RESET:
            need = 4U;
            out->core_reset_seen = true;
            break;
        case MB_NOVA_SEQ_OP_CORE_START:
            need = 4U;
            out->core_start_seen = true;
            break;
        case MB_NOVA_SEQ_OP_CORE_WAIT_HALT:
            need = 4U;
            break;
        case MB_NOVA_SEQ_OP_CORE_RESUME:
            need = 4U;
            out->core_resume_seen = true;
            break;
        default:
            return MB_EINVAL;
        }
        off += need;
        out->ops_executed++;
    }
    return MB_OK;
}

/* ---------------- MMU v2/v3 Descriptors, PRAMIN, UTF-8 Validation ---------------- */

uint64_t mb_nova_mmu_v2_pde(uint64_t child_vram_pa, bool valid) {
    if (!valid) {
        return 0x0000000000000001ULL; /* valid_inverted=1, aperture=0 */
    }
    /* valid_inverted=0, aperture=1 (VideoMemory), frame in bits [32:8]. */
    return (1ULL << 1) | (((child_vram_pa >> 12) & 0x01ffffffULL) << 8);
}

uint64_t mb_nova_mmu_v2_pte(uint64_t vram_pa, bool writable, bool valid) {
    if (!valid) {
        return 0ULL;
    }
    /* valid=1, aperture=0 (VideoMemory), read_only=bit 6, frame in bits [32:8]. */
    uint64_t pte = 1ULL | (((vram_pa >> 12) & 0x01ffffffULL) << 8);
    if (!writable) {
        pte |= (1ULL << 6);
    }
    return pte;
}

uint64_t mb_nova_mmu_v3_pde(uint64_t child_vram_pa, bool valid) {
    if (!valid) {
        return 0ULL;
    }
    /* is_pte=0, aperture=1 (VideoMemory), pcf=0, table_frame in bits [51:12]. */
    return (1ULL << 1) | (((child_vram_pa >> 12) & 0x000ffffffffffULL) << 12);
}

uint64_t mb_nova_mmu_v3_pte(uint64_t phys_pa, bool sysmem_coherent, bool writable, bool valid) {
    if (!valid) {
        return 0ULL;
    }
    /* Spec 04 §4.3.4 standard PCF: VRAM RW=0x08, RO=0x0c; Coherent Sysmem RW=0x09, RO=0x0d. */
    uint64_t aperture = sysmem_coherent ? 2ULL : 0ULL;
    uint64_t pcf = sysmem_coherent ? (writable ? 0x09ULL : 0x0dULL)
                                   : (writable ? 0x08ULL : 0x0cULL);
    return 1ULL | (aperture << 1) | ((pcf & 0x1fULL) << 3) |
           (((phys_pa >> 12) & 0x000ffffffffffULL) << 12);
}

uint32_t mb_nova_pramin_window_val(enum mb_nova_arch arch, uint64_t vram_base) {
    uint64_t aligned = align_down_u64(vram_base, 0x10000ULL);
    if (arch == MB_NOVA_ARCH_HOPPER) {
        return (uint32_t)((aligned >> 16) & 0x003fffffULL);
    }
    if (arch == MB_NOVA_ARCH_BLACKWELL_GB10X || arch == MB_NOVA_ARCH_BLACKWELL_GB20X) {
        return (uint32_t)((aligned >> 16) & 0x007fffffULL);
    }
    return (uint32_t)((aligned >> 16) & 0x00ffffffULL); /* target=0 (VID_MEM) */
}

mb_errno_t mb_nova_validate_utf8_name(const uint8_t *MB_NONNULL buf, size_t cap) {
    size_t nul = cap;
    for (size_t i = 0U; i < cap; i++) {
        if (buf[i] == 0U) {
            nul = i;
            break;
        }
    }
    if (nul == cap) {
        return MB_ENAMETOOLONG;
    }
    for (size_t i = 0U; i < nul; i++) {
        if (buf[i] >= 0x80U) {
            return MB_EINVAL;
        }
    }
    return MB_OK;
}

/* ---------------- Register-Faithful AD104 & GB203 Simulator ---------------- */

void mb_nova_sim_init(mb_nova_sim_t *MB_NONNULL sim, enum mb_nova_chipid chipid) {
    memset(sim, 0, sizeof(*sim));
    uint32_t arch = ((uint32_t)chipid >> 4) & 0x3fU;
    uint32_t impl = (uint32_t)chipid & 0x0fU;
    uint32_t boot0 = (0x17U << 24) | (impl << 20) | 0xa1U;
    uint32_t boot42 = (arch << 24) | (impl << 20) | (0xaU << 16) | (0x1U << 12);
    (void)mb_nova_identify(boot0, boot42, &sim->chip);
    sim->boot_state = MB_NOVA_BOOT_UNINIT;
    sim->irq_mode = MB_NOVA_IRQ_MSIX;
    sim->bar1_size = 256ULL * 1024ULL * 1024ULL; /* 256 MiB BAR1 aperture */
    sim->falcon_irqmask = 0x000000ffU;
    sim->falcon_irqdest = 0x00000040U; /* SWGEN0 bit 6 routed to host CPU */

    if (chipid == MB_NOVA_CHIP_GB203) {
        (void)mb_nova_calc_fb_layout(&sim->chip, 16ULL * 1024ULL * 1024ULL * 1024ULL, 0x02000000ULL,
                                     0x00040000ULL, false, 0U, &sim->fb);
        memcpy(sim->gpu_name, "NVIDIA GeForce RTX 5070 Ti", 27U);
        memcpy(sim->gpu_short_name, "GB203-A", 8U);
        for (size_t i = 0U; i < 16U; i++) {
            sim->gpu_gid[i] = (uint8_t)(0x50U + i);
        }
        sim->usable_vram_start = 0x00000000ULL;
        sim->usable_vram_bytes = 16ULL * 1024ULL * 1024ULL * 1024ULL - 0x10000000ULL;
        sim->bar1_pde_base = 0x3f8000000ULL;
    } else {
        (void)mb_nova_calc_fb_layout(&sim->chip, 12ULL * 1024ULL * 1024ULL * 1024ULL, 0x02000000ULL,
                                     0x00040000ULL, false, 0U, &sim->fb);
        memcpy(sim->gpu_name, "NVIDIA GeForce RTX 4070", 24U);
        memcpy(sim->gpu_short_name, "AD104-A", 8U);
        for (size_t i = 0U; i < 16U; i++) {
            sim->gpu_gid[i] = (uint8_t)(0x40U + i);
        }
        sim->usable_vram_start = 0x00000000ULL;
        sim->usable_vram_bytes = sim->fb.non_wpr_heap_start;
        sim->bar1_pde_base = 0x2f8000000ULL;
    }
    sim->bar1_next_vfn = 1U;
}

static void gin_rearm_subtree(mb_nova_sim_t *MB_NONNULL sim, uint32_t subtree) {
    if (sim->irq_mode == MB_NOVA_IRQ_MSI && !sim->chip.uses_fsp) {
        /* Ada MSI rearm via NV_XVE_CYA_2. */
        sim->gin_rearms++;
    } else {
        uint32_t bit = 1U << subtree;
        sim->gin_top_en &= ~bit;
        sim->gin_top_en |= bit;
        sim->gin_rearms++;
    }
}

mb_errno_t mb_nova_sim_doorbell_selftest(mb_nova_sim_t *MB_NONNULL sim) {
    /* Spec 04 §4.1.6: drain tree, fire vector 129 twice to verify rearm, then disable. */
    for (uint8_t i = 0U; i < sim->chip.gin_leaves; i++) {
        sim->gin_leaf_en[i] = 0U;
        sim->gin_leaf[i] = 0U;
    }
    sim->gin_top_en = 0U;
    sim->gin_leaf_en[4] |= (1U << 1);
    sim->gin_top_en |= (1U << MB_NOVA_GIN_SUBTREE_GSP);

    for (uint32_t pass = 0U; pass < 2U; pass++) {
        sim->gin_leaf[4] |= (1U << 1);
        if ((sim->gin_leaf[4] & (1U << 1)) == 0U) {
            return MB_EIO;
        }
        sim->gin_leaf[4] &= ~(1U << 1);
        gin_rearm_subtree(sim, MB_NOVA_GIN_SUBTREE_GSP);
        sim->gin_doorbell_count++;
    }
    sim->gin_leaf_en[4] &= ~(1U << 1);
    sim->gin_top_en &= ~(1U << MB_NOVA_GIN_SUBTREE_GSP);
    return (sim->gin_leaf[4] == 0U) ? MB_OK : MB_EIO;
}

mb_errno_t mb_nova_sim_boot(mb_nova_sim_t *MB_NONNULL sim) {
    if (sim->boot_state == MB_NOVA_BOOT_ONLINE) {
        return MB_OK;
    }
    /* Step 1: Early readiness (GFW_BOOT on AD104 / FSP scratch on GB203). */
    sim->boot_state = MB_NOVA_BOOT_GFW_READY;

    /* Step 2: Register sysmembar flush page. */
    uint32_t s_hi = 0U;
    uint32_t s_lo = 0U;
    uint64_t flush_pa = 0x0000000123456000ULL;
    mb_errno_t err = mb_nova_encode_sysmembar(sim->chip.arch, flush_pa, &s_hi, &s_lo);
    if (mb_is_err(err)) {
        return err;
    }
    sim->sysmembar_pa = mb_nova_decode_sysmembar(sim->chip.arch, s_hi, s_lo);
    sim->boot_state = MB_NOVA_BOOT_SYSMEMBAR;

    /* Step 3: Doorbell vector 129 self-test before booting GSP-RM. */
    err = mb_nova_sim_doorbell_selftest(sim);
    if (mb_is_err(err)) {
        return err;
    }

    /* Step 4: Pre-populate GSP_SET_SYSTEM_INFO (72) & SET_REGISTRY (73). */
    sim->rpc_sent += 2U;
    sim->rpc_seq += 2U;

    /* Step 5: Architecture-specific GSP bootstrap. */
    if (sim->chip.uses_fsp) {
        /* GB203: FSP COT v2 + GSP-FMC lockdown release. */
        sim->fsp_cot_acked = true;
        sim->gsp_lockdown_released = true;
        sim->wpr2_lo_reg = (uint32_t)((0x3f0000000ULL >> 12) << 4);
        sim->wpr2_hi_reg = (uint32_t)((0x3ff000000ULL >> 12) << 4);
        sim->boot_state = MB_NOVA_BOOT_WPR2_LOCKED;
    } else {
        /* AD104: Verify WPR2 not already locked, run FWSEC-FRTS + SEC2 booter_load. */
        if (sim->wpr2_hi_reg != 0U) {
            return MB_EBUSY;
        }
        sim->wpr2_lo_reg = (uint32_t)((sim->fb.frts_start >> 12) << 4);
        sim->wpr2_hi_reg = (uint32_t)(((sim->fb.frts_start + sim->fb.frts_size - 0x20000ULL) >> 12)
                                      << 4);
        if (!mb_nova_check_wpr2_bounds(sim->wpr2_lo_reg, sim->wpr2_hi_reg, sim->fb.frts_start,
                                       sim->fb.frts_start + sim->fb.frts_size)) {
            return MB_EIO;
        }
        sim->boot_state = MB_NOVA_BOOT_WPR2_LOCKED;
        /* AD104 post-boot CPU Sequencer (4098) completes SEC2-RTOS & stage-3 handoff. */
        sim->rpc_recvd++;
    }

    sim->bootloader_app_ver = 0x57014400U;
    sim->gsp_riscv_active = true;
    sim->gsp_riscv_halted = false;
    sim->boot_state = MB_NOVA_BOOT_GSP_ACTIVE;

    /* Step 6: Receive GSP_INIT_DONE (4097), quiesce GIN tree -> IRQSCLR -> enable vec 155. */
    sim->rpc_recvd++;
    for (uint8_t i = 0U; i < sim->chip.gin_leaves; i++) {
        sim->gin_leaf_en[i] = 0U;
        sim->gin_leaf[i] = 0U;
    }
    sim->gin_top_en = 0U;
    sim->falcon_irqstat &= ~(1U << 6); /* Clear SWGEN0 AFTER draining GIN tree */
    sim->gin_leaf_en[4] |= (1U << 27); /* Vector 155 */
    sim->gin_top_en |= (1U << MB_NOVA_GIN_SUBTREE_GSP);

    /* Step 7: GET_GSP_STATIC_INFO (65) synchronous RPC. */
    sim->rpc_sent++;
    sim->rpc_recvd++;
    sim->rpc_seq++;
    sim->boot_state = MB_NOVA_BOOT_ONLINE;
    return MB_OK;
}

mb_errno_t mb_nova_sim_gsp_isr(mb_nova_sim_t *MB_NONNULL sim, bool persistent_fault) {
    /* Spec 04 §4.1.5: clear LEAF[4] bit 27 BEFORE reading Falcon causes. */
    sim->gin_leaf[4] |= (1U << 27);
    if (persistent_fault) {
        sim->falcon_irqstat |= (1U << 4) | (1U << 6);
        sim->falcon_irqdest |= (1U << 4);
    } else {
        sim->falcon_irqstat |= (1U << 6);
    }
    sim->gin_leaf[4] &= ~(1U << 27);

    uint32_t status = sim->falcon_irqstat & sim->falcon_irqmask & sim->falcon_irqdest;
    if ((status & (1U << 6)) != 0U) {
        sim->falcon_irqstat &= ~(1U << 6);
        sim->gin_gsp_irqs++;
    }
    uint32_t faults = status & ~(1U << 6);
    if (faults != 0U) {
        if (!persistent_fault) {
            sim->falcon_irqstat &= ~faults;
        }
        uint32_t rem = (sim->falcon_irqstat & sim->falcon_irqmask & sim->falcon_irqdest) &
                       ~(1U << 6);
        if (rem != 0U) {
            /* Persistent fault: disable vector 155 and do NOT retrigger. */
            sim->gin_leaf_en[4] &= ~(1U << 27);
            sim->gin_vec155_disabled_on_fault = true;
            gin_rearm_subtree(sim, MB_NOVA_GIN_SUBTREE_GSP);
            return MB_EIO;
        }
    }
    gin_rearm_subtree(sim, MB_NOVA_GIN_SUBTREE_GSP);
    return MB_OK;
}

mb_errno_t mb_nova_sim_unload(mb_nova_sim_t *MB_NONNULL sim) {
    if (sim->boot_state == MB_NOVA_BOOT_UNINIT || sim->boot_state == MB_NOVA_BOOT_UNLOADED) {
        return MB_OK;
    }
    /* Exact reverse teardown order (Spec 04 §4.1.5): LEAF_EN_CLEAR -> sync -> TOP_EN_CLEAR. */
    sim->gin_leaf_en[4] &= ~(1U << 27);
    sim->gin_top_en &= ~(1U << MB_NOVA_GIN_SUBTREE_GSP);

    /* UNLOADING_GUEST_DRIVER (47) + MAILBOX0[31] suspend poll. */
    sim->rpc_sent++;
    sim->rpc_recvd++;
    sim->rpc_seq++;
    sim->gsp_suspended_mbx = true;

    if (sim->chip.uses_fsp) {
        /* GB203: Poll GSP RISCV_CPUCTL.halted == 1. */
        sim->gsp_riscv_active = false;
        sim->gsp_riscv_halted = true;
    } else {
        /* AD104: FWSEC-SB (0x19) + SEC2 booter_unload clearing WPR2. */
        sim->wpr2_lo_reg = 0U;
        sim->wpr2_hi_reg = 0U;
        sim->gsp_riscv_active = false;
        sim->gsp_riscv_halted = true;
    }

    /* Clear sysmembar after GSP unload completes. */
    sim->sysmembar_pa = 0ULL;
    sim->boot_state = MB_NOVA_BOOT_UNLOADED;
    return MB_OK;
}

mb_errno_t mb_nova_sim_pramin_touch(mb_nova_sim_t *MB_NONNULL sim, uint64_t vram_addr, size_t len) {
    if (len == 0U || len > MB_NV_PRAMIN_SIZE || vram_addr + len > sim->fb.fb_size) {
        return MB_EINVAL;
    }
    uint64_t win_base = align_down_u64(vram_addr, 0x10000ULL);
    if (vram_addr + len > win_base + MB_NV_PRAMIN_SIZE) {
        return MB_EINVAL;
    }
    sim->pramin_win_base = win_base;
    /* Trailing read8 ordering barrier (Spec 04 §4.2.1). */
    sim->pramin_flushes++;
    return MB_OK;
}

mb_errno_t mb_nova_sim_bar1_map_vram(mb_nova_sim_t *MB_NONNULL sim, uint32_t num_pages,
                                     bool writable, uint64_t *MB_NONNULL out_va,
                                     uint64_t *MB_NONNULL out_pa) {
    if (sim->boot_state != MB_NOVA_BOOT_ONLINE || num_pages == 0U ||
        num_pages > MB_NOVA_SIM_MAP_SLOTS) {
        return MB_EINVAL;
    }
    /* Find contiguous free pages in VRAM buddy pool. */
    size_t pbase = MB_NOVA_SIM_VRAM_PAGES;
    for (size_t i = 0U; i + num_pages <= MB_NOVA_SIM_VRAM_PAGES; i++) {
        bool ok = true;
        for (size_t j = 0U; j < num_pages; j++) {
            if (sim->vram_page_used[i + j] != 0U) {
                ok = false;
                break;
            }
        }
        if (ok) {
            pbase = i;
            break;
        }
    }
    if (pbase == MB_NOVA_SIM_VRAM_PAGES) {
        return MB_ENOSPC;
    }

    /* Check free map slots. */
    uint32_t free_slots = 0U;
    for (size_t i = 0U; i < MB_NOVA_SIM_MAP_SLOTS; i++) {
        if (!sim->bar1_maps[i].valid) {
            free_slots++;
        }
    }
    if (free_slots < num_pages) {
        return MB_ENOSPC;
    }

    uint64_t va_base = (uint64_t)sim->bar1_next_vfn * MB_NOVA_GSP_PAGE_SIZE;
    if (va_base + (uint64_t)num_pages * MB_NOVA_GSP_PAGE_SIZE > sim->bar1_size) {
        return MB_ENOSPC;
    }
    sim->bar1_next_vfn += num_pages;

    uint64_t pa_base = sim->usable_vram_start + (uint64_t)pbase * MB_NOVA_GSP_PAGE_SIZE;
    for (uint32_t j = 0U; j < num_pages; j++) {
        sim->vram_page_used[pbase + j] = 1U;
        sim->vram_pages_allocated++;
        uint64_t va = va_base + (uint64_t)j * MB_NOVA_GSP_PAGE_SIZE;
        uint64_t pa = pa_base + (uint64_t)j * MB_NOVA_GSP_PAGE_SIZE;
        uint64_t pte = (sim->chip.mmu_ver == MB_NOVA_MMU_V3)
                           ? mb_nova_mmu_v3_pte(pa, false, writable, true)
                           : mb_nova_mmu_v2_pte(pa, writable, true);
        for (size_t s = 0U; s < MB_NOVA_SIM_MAP_SLOTS; s++) {
            if (!sim->bar1_maps[s].valid) {
                sim->bar1_maps[s] = (mb_nova_mmu_mapping_t){
                    .valid = true,
                    .va = va,
                    .pa = pa,
                    .pte_encoded = pte,
                    .writable = writable,
                };
                break;
            }
        }
    }
    /* PRAMIN write flush + serialized NV_TLB_FLUSH_CTRL invalidation. */
    (void)mb_nova_sim_pramin_touch(sim, sim->bar1_pde_base, 4096U);
    sim->tlb_flushes++;
    *out_va = va_base;
    *out_pa = pa_base;
    return MB_OK;
}

mb_errno_t mb_nova_sim_bar1_unmap(mb_nova_sim_t *MB_NONNULL sim, uint64_t va, uint32_t num_pages) {
    if (num_pages == 0U || (va & 0xfffULL) != 0ULL) {
        return MB_EINVAL;
    }
    uint32_t unmapped = 0U;
    for (uint32_t j = 0U; j < num_pages; j++) {
        uint64_t cur_va = va + (uint64_t)j * MB_NOVA_GSP_PAGE_SIZE;
        for (size_t s = 0U; s < MB_NOVA_SIM_MAP_SLOTS; s++) {
            if (sim->bar1_maps[s].valid && sim->bar1_maps[s].va == cur_va) {
                uint64_t pfn = (sim->bar1_maps[s].pa - sim->usable_vram_start) /
                               MB_NOVA_GSP_PAGE_SIZE;
                if (pfn < MB_NOVA_SIM_VRAM_PAGES && sim->vram_page_used[pfn] != 0U) {
                    sim->vram_page_used[pfn] = 0U;
                    sim->vram_pages_allocated--;
                }
                sim->bar1_maps[s].valid = false;
                unmapped++;
                break;
            }
        }
    }
    if (unmapped == 0U) {
        return MB_ENOENT;
    }
    (void)mb_nova_sim_pramin_touch(sim, sim->bar1_pde_base, 4096U);
    sim->tlb_flushes++;
    return MB_OK;
}
