/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026, James R Kane */
/*
 * Pure C23 EFI System Table locator and ACPI 2.0+ fixed table parser
 * (RSDP, XSDT, MADT, FADT, GTDT, HPET, MCFG, SPCR). Zero raw-boundary lines.
 */

#include <lib/aml.h>
#include <machine/graph.h>
#include <mb/mem.h>

constexpr size_t ACPI_MAX_TABLE_LEN = 1024U * 1024U;
static mb_aml_state_t g_acpi_aml_scratch;

static uint16_t read_le16(const uint8_t *MB_NONNULL p) {
    return (uint16_t)((uint16_t)p[0] | ((uint16_t)p[1] << 8));
}

static uint32_t read_le32(const uint8_t *MB_NONNULL p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) |
           ((uint32_t)p[3] << 24);
}

static uint64_t read_le64(const uint8_t *MB_NONNULL p) {
    return (uint64_t)read_le32(p) | ((uint64_t)read_le32(p + 4) << 32);
}

static bool acpi_checksum_ok(const uint8_t *MB_NONNULL p, size_t len) {
    uint8_t sum = 0U;
    for (size_t i = 0; i < len; i++) {
        sum = (uint8_t)(sum + p[i]);
    }
    return sum == 0U;
}

/* EFI_ACPI_20_TABLE_GUID: 8868e871-e4f1-11d3-bc22-0080c73c8881 */
static const uint8_t GUID_ACPI_20[16] = {
    0x71, 0xe8, 0x68, 0x88, 0xf1, 0xe4, 0xd3, 0x11,
    0xbc, 0x22, 0x00, 0x80, 0xc7, 0x3c, 0x88, 0x81,
};

/* EFI_DTB_TABLE_GUID: b1b621d5-f19c-41a5-830b-d9152c69aae0 */
static const uint8_t GUID_FDT[16] = {
    0xd5, 0x21, 0xb6, 0xb1, 0x9c, 0xf1, 0xa5, 0x41,
    0x83, 0x0b, 0xd9, 0x15, 0x2c, 0x69, 0xaa, 0xe0,
};

mb_errno_t mb_efi_find_tables(const mb_fw_reader_t *MB_NONNULL rd, mb_paddr_t efi_systab,
                              mb_paddr_t *MB_NONNULL out_rsdp, mb_paddr_t *MB_NONNULL out_dtb) {
    out_rsdp->raw = 0ULL;
    out_dtb->raw = 0ULL;
    if (efi_systab.raw == 0ULL) {
        return MB_ENOENT;
    }

    mb_span_t hdr = {};
    if (!rd->read_bytes(rd->ctx, efi_systab, 120U, &hdr) || hdr.len < 120U) {
        return MB_EINVAL;
    }
    const uint8_t *b = (const uint8_t *)hdr.ptr;
    /* EFI_SYSTEM_TABLE_SIGNATURE = "IBI SYST" (0x5453595320494249) */
    if (memcmp(b, "IBI SYST", 8U) != 0) {
        return MB_EINVAL;
    }
    uint64_t count = read_le64(b + 104U);
    uint64_t table_pa = read_le64(b + 112U);
    if (count == 0U || count > 256U || table_pa == 0ULL) {
        return MB_ENOENT;
    }
    mb_span_t cfg = {};
    if (!rd->read_bytes(rd->ctx, (mb_paddr_t){ table_pa }, (size_t)(count * 24U), &cfg) ||
        cfg.len < (size_t)(count * 24U)) {
        return MB_EINVAL;
    }
    const uint8_t *ent = (const uint8_t *)cfg.ptr;
    for (uint64_t i = 0; i < count; i++) {
        const uint8_t *e = ent + i * 24U;
        uint64_t ptr = read_le64(e + 16U);
        if (memcmp(e, GUID_ACPI_20, 16U) == 0 && out_rsdp->raw == 0ULL) {
            out_rsdp->raw = ptr;
        } else if (memcmp(e, GUID_FDT, 16U) == 0 && out_dtb->raw == 0ULL) {
            out_dtb->raw = ptr;
        }
    }
    return (out_rsdp->raw != 0ULL || out_dtb->raw != 0ULL) ? MB_OK : MB_ENOENT;
}

static enum mb_irq_trigger madt_flags_trigger(uint16_t flags) {
    uint16_t pol = flags & 3U;
    uint16_t trg = (flags >> 2) & 3U;
    if (trg == 3U) {
        return (pol == 3U) ? MB_IRQ_LEVEL_LOW : MB_IRQ_LEVEL_HIGH;
    }
    return (pol == 3U) ? MB_IRQ_EDGE_FALLING : MB_IRQ_EDGE_RISING;
}

static void parse_madt(mb_graph_t *MB_NONNULL g, const uint8_t *MB_NONNULL tbl, size_t len,
                       uint64_t boot_hw_cpu) {
    if (len < 44U) {
        return;
    }
    uint64_t lapic_addr = read_le32(tbl + 36U);
    uint32_t madt_flags = read_le32(tbl + 40U);
    g->has_legacy_8259 = (madt_flags & 1U) != 0U;

    bool saw_lapic_cpu = false;
    uint16_t lapic_blk = MB_BLOCK_NONE;

    size_t pos = 44U;
    while (pos + 2U <= len) {
        uint8_t type = tbl[pos];
        uint8_t elen = tbl[pos + 1U];
        if (elen < 2U || pos + elen > len) {
            break;
        }
        const uint8_t *e = tbl + pos;
        pos += elen;

        if (type == 0U && elen >= 8U) {
            /* Processor Local APIC */
            uint32_t uid = e[2];
            uint32_t apic_id = e[3];
            uint32_t flags = read_le32(e + 4U);
            if ((flags & 3U) != 0U) {
                saw_lapic_cpu = true;
                (void)mb_graph_add_cpu(g, (mb_cpu_desc_t){
                                              .hw_id = apic_id,
                                              .acpi_uid = uid,
                                              .can_start = true,
                                              .is_boot_cpu = (apic_id == boot_hw_cpu),
                                          });
            }
        } else if (type == 9U && elen >= 16U) {
            /* Processor Local x2APIC */
            uint32_t x2apic_id = read_le32(e + 4U);
            uint32_t flags = read_le32(e + 8U);
            uint32_t uid = read_le32(e + 12U);
            if ((flags & 3U) != 0U) {
                saw_lapic_cpu = true;
                (void)mb_graph_add_cpu(g, (mb_cpu_desc_t){
                                              .hw_id = x2apic_id,
                                              .acpi_uid = uid,
                                              .can_start = true,
                                              .is_boot_cpu = (x2apic_id == boot_hw_cpu),
                                          });
            }
        } else if (type == 5U && elen >= 12U) {
            /* Local APIC Address Override */
            lapic_addr = read_le64(e + 4U);
        } else if (type == 1U && elen >= 12U) {
            /* I/O APIC */
            uint32_t io_addr = read_le32(e + 4U);
            uint32_t gsi_base = read_le32(e + 8U);
            uint16_t bid = mb_graph_add_block(g, MB_BLK_INTC, MB_INTC_IOAPIC, "ioapic",
                                              "acpi,ioapic");
            if (bid != MB_BLOCK_NONE) {
                g->blocks[bid].gsi_base = gsi_base;
                (void)mb_graph_add_range(g, bid,
                                         (mb_reg_range_t){ .base = io_addr, .size = 0x1000ULL });
            }
        } else if (type == 2U && elen >= 10U) {
            /* Interrupt Source Override */
            if (g->iso_count < MB_GRAPH_MAX_ISOS) {
                g->isos[g->iso_count++] = (mb_irq_iso_t){
                    .source_irq = e[3],
                    .gsi = read_le32(e + 4U),
                    .trigger = madt_flags_trigger(read_le16(e + 8U)),
                };
            }
        } else if (type == 11U && elen >= 76U) {
            /* GICC (ARM64) */
            uint32_t uid = read_le32(e + 8U);
            uint32_t flags = read_le32(e + 12U);
            uint64_t mpidr = read_le64(e + 68U);
            if ((flags & 1U) != 0U) {
                (void)mb_graph_add_cpu(g, (mb_cpu_desc_t){
                                              .hw_id = mpidr & 0xffffffULL,
                                              .acpi_uid = uid,
                                              .can_start = true,
                                              .is_boot_cpu = ((mpidr & 0xffffffULL) == boot_hw_cpu),
                                          });
            }
        } else if (type == 12U && elen >= 24U) {
            /* GICD (ARM64) */
            uint64_t base = read_le64(e + 8U);
            uint16_t bid = mb_graph_add_block(g, MB_BLK_INTC, MB_INTC_GICV3_DIST, "gicd",
                                              "arm,gic-v3");
            if (bid != MB_BLOCK_NONE) {
                (void)mb_graph_add_range(g, bid,
                                         (mb_reg_range_t){ .base = base, .size = 0x10000ULL });
            }
        } else if (type == 14U && elen >= 16U) {
            /* GICR (ARM64) */
            uint64_t base = read_le64(e + 4U);
            uint32_t rlen = read_le32(e + 12U);
            uint16_t bid = mb_graph_add_block(g, MB_BLK_INTC, MB_INTC_GICV3_REDIST, "gicr",
                                              "arm,gic-v3-redist");
            if (bid != MB_BLOCK_NONE) {
                (void)mb_graph_add_range(g, bid, (mb_reg_range_t){ .base = base, .size = rlen });
            }
        } else if (type == 15U && elen >= 20U) {
            /* GIC ITS */
            uint64_t base = read_le64(e + 8U);
            uint16_t bid = mb_graph_add_block(g, MB_BLK_INTC, MB_INTC_GICV3_ITS, "gic-its",
                                              "arm,gic-v3-its");
            if (bid != MB_BLOCK_NONE) {
                (void)mb_graph_add_range(g, bid,
                                         (mb_reg_range_t){ .base = base, .size = 0x20000ULL });
            }
        }
    }

    if (saw_lapic_cpu && lapic_addr != 0ULL) {
        lapic_blk = mb_graph_add_block(g, MB_BLK_INTC, MB_INTC_LAPIC, "lapic", "acpi,lapic");
        if (lapic_blk != MB_BLOCK_NONE) {
            (void)mb_graph_add_range(g, lapic_blk,
                                     (mb_reg_range_t){ .base = lapic_addr, .size = 0x1000ULL });
        }
        uint16_t tmr = mb_graph_add_block(g, MB_BLK_TIMER, MB_TIMER_LAPIC, "lapic-timer",
                                          "acpi,lapic-timer");
        if (tmr != MB_BLOCK_NONE && lapic_blk != MB_BLOCK_NONE) {
            (void)mb_graph_add_edge(g, (mb_edge_t){
                                           .kind = MB_EDGE_INTERRUPT,
                                           .from_block = tmr,
                                           .to_block = lapic_blk,
                                           .resolved = true,
                                       });
        }
        (void)mb_graph_add_block(g, MB_BLK_PEER, MB_PEER_SIPI, "sipi", "acpi,sipi");
    }
}

static void parse_fadt(mb_graph_t *MB_NONNULL g, const uint8_t *MB_NONNULL tbl, size_t len) {
    /* DSDT (32-bit at offset 40) and X_DSDT (64-bit at offset 140). */
    if (len >= 148U) {
        uint64_t xdsdt = read_le64(tbl + 140U);
        if (xdsdt != 0ULL) {
            g->dsdt_pa = xdsdt;
        }
    }
    if (g->dsdt_pa == 0ULL && len >= 44U) {
        g->dsdt_pa = read_le32(tbl + 40U);
    }
    /* PM_TMR_BLK at offset 76 */
    if (len >= 80U) {
        uint32_t pm_tmr = read_le32(tbl + 76U);
        if (pm_tmr != 0U) {
            uint16_t bid = mb_graph_add_block(g, MB_BLK_TIMER, MB_TIMER_PMTIMER, "pm-timer",
                                              "acpi,pmtimer");
            if (bid != MB_BLOCK_NONE) {
                g->blocks[bid].freq_hz = 3579545ULL;
                (void)mb_graph_add_range(
                    g, bid, (mb_reg_range_t){ .base = pm_tmr, .size = 4ULL, .is_io_port = true });
            }
        }
    }
    /* ARM_BOOT_ARCH at offset 129 (2 bytes) */
    if (len >= 131U) {
        uint16_t arm_arch = read_le16(tbl + 129U);
        if ((arm_arch & 1U) != 0U) {
            uint8_t model = ((arm_arch & 2U) != 0U) ? MB_PEER_PSCI_HVC : MB_PEER_PSCI_SMC;
            (void)mb_graph_add_block(g, MB_BLK_PEER, model, "psci", "arm,psci-1.0");
        }
    }
}

static void parse_dmar(mb_graph_t *MB_NONNULL g, const uint8_t *MB_NONNULL tbl, size_t len) {
    /* Intel VT-d DMAR header is 48 bytes; DRHD entries have type 0, reg_base at +8. */
    size_t pos = 48U;
    uint32_t idx = 0U;
    while (pos + 4U <= len) {
        uint16_t etype = read_le16(tbl + pos);
        uint16_t elen = read_le16(tbl + pos + 2U);
        if (elen < 4U || pos + elen > len) {
            break;
        }
        if (etype == 0U && elen >= 16U) {
            uint64_t reg_base = read_le64(tbl + pos + 8U);
            if (reg_base != 0ULL) {
                char nm[16] = "vtd0";
                if (idx < 10U) {
                    nm[3] = (char)('0' + idx);
                }
                uint16_t bid =
                    mb_graph_add_block(g, MB_BLK_IOMMU, MB_IOMMU_MODEL_VTD, nm, "intel,vtd");
                if (bid != MB_BLOCK_NONE) {
                    (void)mb_graph_add_range(
                        g, bid, (mb_reg_range_t){ .base = reg_base, .size = 0x1000ULL });
                }
                idx++;
            }
        }
        pos += elen;
    }
}

static void parse_ivrs(mb_graph_t *MB_NONNULL g, const uint8_t *MB_NONNULL tbl, size_t len) {
    /* AMD-Vi IVRS header is 48 bytes; IVHD types 0x10/0x11/0x40 have base at +8. */
    size_t pos = 48U;
    uint32_t idx = 0U;
    uint64_t seen_bases[4] = {};
    size_t seen_count = 0U;
    while (pos + 4U <= len) {
        uint8_t etype = tbl[pos];
        uint16_t elen = read_le16(tbl + pos + 2U);
        if (elen < 4U || pos + elen > len) {
            break;
        }
        if ((etype == 0x10U || etype == 0x11U || etype == 0x40U) && elen >= 24U) {
            uint64_t reg_base = read_le64(tbl + pos + 8U);
            bool dup = false;
            for (size_t s = 0U; s < seen_count; s++) {
                if (seen_bases[s] == reg_base) {
                    dup = true;
                    break;
                }
            }
            if (reg_base != 0ULL && !dup) {
                if (seen_count < 4U) {
                    seen_bases[seen_count++] = reg_base;
                }
                char nm[16] = "amdvi0";
                if (idx < 10U) {
                    nm[5] = (char)('0' + idx);
                }
                uint16_t bid =
                    mb_graph_add_block(g, MB_BLK_IOMMU, MB_IOMMU_MODEL_AMDVI, nm, "amd,vi");
                if (bid != MB_BLOCK_NONE) {
                    (void)mb_graph_add_range(
                        g, bid, (mb_reg_range_t){ .base = reg_base, .size = 0x4000ULL });
                }
                idx++;
            }
        }
        pos += elen;
    }
}

static void parse_iort(mb_graph_t *MB_NONNULL g, const uint8_t *MB_NONNULL tbl, size_t len) {
    /* ARM IORT header is 48 bytes; node offset at +40, node count at +36. */
    if (len < 48U) {
        return;
    }
    uint32_t ncount = read_le32(tbl + 36U);
    uint32_t pos = read_le32(tbl + 40U);
    uint32_t idx = 0U;
    for (uint32_t i = 0U; i < ncount && pos + 4U <= len; i++) {
        uint8_t ntype = tbl[pos];
        uint16_t nlen = read_le16(tbl + pos + 1U);
        if (nlen < 16U || (size_t)pos + nlen > len) {
            break;
        }
        if (ntype == 4U /* SMMUv3 */ && nlen >= 24U) {
            uint64_t reg_base = read_le64(tbl + pos + 16U);
            if (reg_base != 0ULL) {
                char nm[16] = "smmu0";
                if (idx < 10U) {
                    nm[4] = (char)('0' + idx);
                }
                uint16_t bid = mb_graph_add_block(g, MB_BLK_IOMMU, MB_IOMMU_MODEL_SMMUV3, nm,
                                                  "arm,smmu-v3");
                if (bid != MB_BLOCK_NONE) {
                    (void)mb_graph_add_range(
                        g, bid, (mb_reg_range_t){ .base = reg_base, .size = 0x20000ULL });
                }
                idx++;
            }
        }
        pos += nlen;
    }
}

static void parse_pptt(mb_graph_t *MB_NONNULL g, const uint8_t *MB_NONNULL tbl, size_t len) {
    /* ACPI PPTT: assign cluster_id from Processor Hierarchy Node parent offsets. */
    size_t pos = 36U;
    while (pos + 20U <= len) {
        uint8_t ntype = tbl[pos];
        uint8_t nlen = tbl[pos + 1U];
        if (nlen < 4U || pos + nlen > len) {
            break;
        }
        if (ntype == 0U && nlen >= 20U) {
            uint32_t flags = read_le32(tbl + pos + 4U);
            uint32_t parent = read_le32(tbl + pos + 8U);
            uint32_t acpi_uid = read_le32(tbl + pos + 12U);
            if ((flags & 0x02U) != 0U /* ACPI Processor ID valid */) {
                for (uint16_t c = 0U; c < g->cpu_count; c++) {
                    if (g->cpus[c].acpi_uid == acpi_uid) {
                        g->cpus[c].cluster_id = (uint16_t)(parent & 0xffffU);
                    }
                }
            }
        }
        pos += nlen;
    }
}

static void parse_gtdt(mb_graph_t *MB_NONNULL g, const uint8_t *MB_NONNULL tbl, size_t len) {
    if (len < 80U) {
        return;
    }
    uint32_t nonsec_el1_gsiv = read_le32(tbl + 56U);
    uint32_t virt_gsiv = read_le32(tbl + 64U);
    uint32_t nonsec_el2_gsiv = read_le32(tbl + 72U);
    uint16_t bid =
        mb_graph_add_block(g, MB_BLK_TIMER, MB_TIMER_ARM_GENERIC, "arm-timer", "arm,armv8-timer");
    if (bid != MB_BLOCK_NONE) {
        g->blocks[bid].irq_nums[0] = nonsec_el1_gsiv;
        g->blocks[bid].irq_nums[1] = virt_gsiv;
        g->blocks[bid].irq_nums[2] = nonsec_el2_gsiv;
        g->blocks[bid].irq_count = 3U;
    }
}

static void parse_hpet(mb_graph_t *MB_NONNULL g, const uint8_t *MB_NONNULL tbl, size_t len) {
    if (len < 52U) {
        return;
    }
    uint8_t space = tbl[40];
    uint64_t addr = read_le64(tbl + 44U);
    if (space == 0U && addr != 0ULL) {
        uint16_t bid = mb_graph_add_block(g, MB_BLK_TIMER, MB_TIMER_HPET, "hpet", "acpi,hpet");
        if (bid != MB_BLOCK_NONE) {
            (void)mb_graph_add_range(g, bid,
                                     (mb_reg_range_t){ .base = addr, .size = 0x1000ULL });
        }
    }
}

static void parse_mcfg(mb_graph_t *MB_NONNULL g, const uint8_t *MB_NONNULL tbl, size_t len) {
    for (size_t off = 44U; off + 16U <= len; off += 16U) {
        uint64_t base = read_le64(tbl + off);
        uint8_t start_bus = tbl[off + 10U];
        uint8_t end_bus = tbl[off + 11U];
        if (base != 0ULL && end_bus >= start_bus) {
            uint64_t sz = (uint64_t)(end_bus - start_bus + 1U) * 1024ULL * 1024ULL;
            uint16_t bid =
                mb_graph_add_block(g, MB_BLK_PCI_HOST, 0U, "pci-ecam", "acpi,mcfg");
            if (bid != MB_BLOCK_NONE) {
                (void)mb_graph_add_range(g, bid, (mb_reg_range_t){ .base = base, .size = sz });
            }
        }
    }
}

static void parse_spcr(mb_graph_t *MB_NONNULL g, const uint8_t *MB_NONNULL tbl, size_t len) {
    if (len < 60U) {
        return;
    }
    uint8_t iface = tbl[36];
    uint8_t space = tbl[40];
    uint64_t addr = read_le64(tbl + 44U);
    uint32_t gsi = read_le32(tbl + 54U);
    if (addr == 0ULL) {
        return;
    }
    uint8_t model = MB_UART_NONE;
    bool is_io = (space == 1U);
    if (iface == 3U || iface == 14U) {
        model = MB_UART_PL011;
    } else if (iface == 0U || iface == 1U || iface == 2U || iface == 18U) {
        model = is_io ? MB_UART_16550_IO : MB_UART_16550_MMIO;
    }
    if (model == MB_UART_NONE) {
        return;
    }
    uint16_t bid = mb_graph_add_block(g, MB_BLK_UART, model, "spcr-uart", "acpi,spcr");
    if (bid != MB_BLOCK_NONE) {
        (void)mb_graph_add_range(
            g, bid,
            (mb_reg_range_t){ .base = addr, .size = is_io ? 8ULL : 0x1000ULL, .is_io_port = is_io });
        if (gsi != 0U) {
            g->blocks[bid].irq_nums[0] = gsi;
            g->blocks[bid].irq_count = 1U;
        }
        g->console_block = bid;
    }
}

static bool parse_hex_u64(const char *MB_NONNULL s, uint64_t *MB_NONNULL out) {
    if (s[0] == '0' && (s[1] == 'x' || s[1] == 'X')) {
        s += 2;
    }
    uint64_t v = 0ULL;
    size_t digits = 0U;
    while (*s != '\0' && *s != ',' && *s != ' ') {
        uint64_t d = 0ULL;
        if (*s >= '0' && *s <= '9') {
            d = (uint64_t)(*s - '0');
        } else if (*s >= 'a' && *s <= 'f') {
            d = (uint64_t)(10 + (*s - 'a'));
        } else if (*s >= 'A' && *s <= 'F') {
            d = (uint64_t)(10 + (*s - 'A'));
        } else {
            return false;
        }
        v = (v << 4) | d;
        digits++;
        s++;
    }
    if (digits == 0U) {
        return false;
    }
    *out = v;
    return true;
}

mb_errno_t mb_graph_from_acpi(const mb_fw_reader_t *MB_NONNULL rd, mb_paddr_t rsdp_pa,
                              uint64_t boot_hw_cpu, const char *MB_NULLABLE uart_hint,
                              mb_graph_t *MB_NONNULL out) {
    if (rsdp_pa.raw == 0ULL) {
        return MB_EINVAL;
    }
    mb_span_t rsdp = {};
    if (!rd->read_bytes(rd->ctx, rsdp_pa, 36U, &rsdp) || rsdp.len < 36U) {
        return MB_EINVAL;
    }
    const uint8_t *rb = (const uint8_t *)rsdp.ptr;
    if (memcmp(rb, "RSD PTR ", 8U) != 0 || rb[15] < 2U) {
        return MB_EINVAL;
    }
    uint32_t rlen = read_le32(rb + 20U);
    if (rlen < 36U || rlen > 128U || !acpi_checksum_ok(rb, 20U)) {
        return MB_EINVAL;
    }
    if (!rd->read_bytes(rd->ctx, rsdp_pa, rlen, &rsdp) || rsdp.len < rlen ||
        !acpi_checksum_ok((const uint8_t *)rsdp.ptr, rlen)) {
        return MB_EINVAL;
    }

    uint64_t xsdt_pa = read_le64((const uint8_t *)rsdp.ptr + 24U);
    if (xsdt_pa == 0ULL) {
        return MB_EINVAL;
    }

    mb_span_t xsdt_hdr = {};
    if (!rd->read_bytes(rd->ctx, (mb_paddr_t){ xsdt_pa }, 36U, &xsdt_hdr) || xsdt_hdr.len < 36U) {
        return MB_EINVAL;
    }
    const uint8_t *xb = (const uint8_t *)xsdt_hdr.ptr;
    if (memcmp(xb, "XSDT", 4U) != 0) {
        return MB_EINVAL;
    }
    uint32_t xlen = read_le32(xb + 4U);
    if (xlen < 36U || xlen > ACPI_MAX_TABLE_LEN || ((xlen - 36U) & 7U) != 0U) {
        return MB_EINVAL;
    }
    mb_span_t xsdt = {};
    if (!rd->read_bytes(rd->ctx, (mb_paddr_t){ xsdt_pa }, xlen, &xsdt) || xsdt.len < xlen ||
        !acpi_checksum_ok((const uint8_t *)xsdt.ptr, xlen)) {
        return MB_EINVAL;
    }

    mb_graph_init(out);
    out->from_acpi = true;
    out->boot_hw_cpu_id = boot_hw_cpu;

    /* Copy OEM ID (6 bytes at offset 10) + OEM Table ID (8 bytes at offset 16) as machine_id. */
    const uint8_t *xsdt_bytes = (const uint8_t *)xsdt.ptr;
    size_t mid_pos = 0U;
    for (size_t i = 0; i < 6U && xsdt_bytes[10U + i] != 0U; i++) {
        out->machine_id[mid_pos++] = (char)xsdt_bytes[10U + i];
    }
    while (mid_pos > 0U && out->machine_id[mid_pos - 1U] == ' ') {
        mid_pos--;
    }
    out->machine_id[mid_pos] = '\0';

    mb_aml_init(&g_acpi_aml_scratch, nullptr);

    size_t n_tables = (xlen - 36U) / 8U;
    for (size_t i = 0; i < n_tables; i++) {
        uint64_t tpa = read_le64(xsdt_bytes + 36U + i * 8U);
        if (tpa == 0ULL) {
            continue;
        }
        mb_span_t thdr = {};
        if (!rd->read_bytes(rd->ctx, (mb_paddr_t){ tpa }, 36U, &thdr) || thdr.len < 36U) {
            continue;
        }
        uint32_t tlen = read_le32((const uint8_t *)thdr.ptr + 4U);
        if (tlen < 36U || tlen > ACPI_MAX_TABLE_LEN) {
            continue;
        }
        mb_span_t tbl = {};
        if (!rd->read_bytes(rd->ctx, (mb_paddr_t){ tpa }, tlen, &tbl) || tbl.len < tlen ||
            !acpi_checksum_ok((const uint8_t *)tbl.ptr, tlen)) {
            continue;
        }
        const uint8_t *tb = (const uint8_t *)tbl.ptr;
        if (memcmp(tb, "APIC", 4U) == 0) {
            parse_madt(out, tb, tlen, boot_hw_cpu);
        } else if (memcmp(tb, "FACP", 4U) == 0) {
            parse_fadt(out, tb, tlen);
        } else if (memcmp(tb, "GTDT", 4U) == 0) {
            parse_gtdt(out, tb, tlen);
        } else if (memcmp(tb, "HPET", 4U) == 0) {
            parse_hpet(out, tb, tlen);
        } else if (memcmp(tb, "MCFG", 4U) == 0) {
            parse_mcfg(out, tb, tlen);
        } else if (memcmp(tb, "SPCR", 4U) == 0) {
            parse_spcr(out, tb, tlen);
        } else if (memcmp(tb, "DMAR", 4U) == 0) {
            parse_dmar(out, tb, tlen);
        } else if (memcmp(tb, "IVRS", 4U) == 0) {
            parse_ivrs(out, tb, tlen);
        } else if (memcmp(tb, "IORT", 4U) == 0) {
            parse_iort(out, tb, tlen);
        } else if (memcmp(tb, "PPTT", 4U) == 0) {
            parse_pptt(out, tb, tlen);
        } else if (memcmp(tb, "SSDT", 4U) == 0) {
            (void)mb_aml_load_table(&g_acpi_aml_scratch, tbl);
        }
    }

    /* Load DSDT referenced by FADT into native C23 AML namespace (Charter D7). */
    if (out->dsdt_pa != 0ULL) {
        mb_span_t dhdr = {};
        if (rd->read_bytes(rd->ctx, (mb_paddr_t){ out->dsdt_pa }, 36U, &dhdr) && dhdr.len >= 36U) {
            uint32_t dlen = read_le32((const uint8_t *)dhdr.ptr + 4U);
            if (dlen >= 36U && dlen <= ACPI_MAX_TABLE_LEN) {
                mb_span_t dtbl = {};
                if (rd->read_bytes(rd->ctx, (mb_paddr_t){ out->dsdt_pa }, dlen, &dtbl) &&
                    dtbl.len >= dlen) {
                    out->dsdt_len = dlen;
                    (void)mb_aml_load_table(&g_acpi_aml_scratch, dtbl);
                }
            }
        }
    }
    out->aml_nodes = g_acpi_aml_scratch.node_count;
    out->aml_tables = g_acpi_aml_scratch.tables_loaded;
    uint16_t aml_devs = 0U;
    for (uint16_t ni = 1U; ni < g_acpi_aml_scratch.node_count; ni++) {
        if (g_acpi_aml_scratch.nodes[ni].tag == MB_AML_DEVICE) {
            aml_devs++;
        }
    }
    out->aml_devices = aml_devs;

    /* Console UART priority: hw.uart.console tunable -> SPCR -> 0x3f8 on amd64. */
    if (uart_hint != nullptr && uart_hint[0] != '\0') {
        uint64_t addr = 0ULL;
        if (strncmp(uart_hint, "io:", 3U) == 0 && parse_hex_u64(uart_hint + 3U, &addr)) {
            uint16_t bid =
                mb_graph_add_block(out, MB_BLK_UART, MB_UART_16550_IO, "hint-uart", "hint,16550");
            if (bid != MB_BLOCK_NONE) {
                (void)mb_graph_add_range(
                    out, bid, (mb_reg_range_t){ .base = addr, .size = 8ULL, .is_io_port = true });
                out->console_block = bid;
            }
        } else if (strncmp(uart_hint, "mmio:", 5U) == 0 && parse_hex_u64(uart_hint + 5U, &addr)) {
            uint16_t bid = mb_graph_add_block(out, MB_BLK_UART, MB_UART_16550_MMIO, "hint-uart",
                                              "hint,16550");
            if (bid != MB_BLOCK_NONE) {
                (void)mb_graph_add_range(
                    out, bid, (mb_reg_range_t){ .base = addr, .size = 0x1000ULL });
                out->console_block = bid;
            }
        }
    }

    if (out->console_block == MB_BLOCK_NONE &&
        mb_graph_find_first(out, MB_BLK_INTC, MB_INTC_LAPIC) != nullptr) {
        uint16_t bid =
            mb_graph_add_block(out, MB_BLK_UART, MB_UART_16550_IO, "com1", "isa,ns16550");
        if (bid != MB_BLOCK_NONE) {
            (void)mb_graph_add_range(
                out, bid, (mb_reg_range_t){ .base = 0x3f8ULL, .size = 8ULL, .is_io_port = true });
            out->console_block = bid;
        }
    }

    mb_graph_apply_corrections(out);
    mb_graph_resolve(out);
    return MB_OK;
}
