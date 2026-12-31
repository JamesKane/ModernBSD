/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026, James R Kane */
/*
 * Layer 2 Pure Zero-Raw Milestone M11 Development Machine Support Engine
 * (ASRock B650E Taichi Lite + Ryzen 7 9700X + RTX 5070 Ti + Granite Ridge iGPU
 * + Killer E3000 2.5GbE + ITE IT8689E/IT87952E Super I/O + Separate Test Disk).
 * Zero dynamic allocation, zero floating-point, zero raw-boundary escapes.
 */

#include <lib/m11_dev.h>
#include <mb/mem.h>

/* =========================================================================
 * 1. NVIDIA Blackwell (GB203 RTX 5070 Ti) & Ada (AD104 RTX 4070) Probe
 * ========================================================================= */

bool mb_nv_match_pci(uint16_t vendor, uint16_t device, enum mb_nv_part *MB_NULLABLE out_part) {
    if (vendor != MB_NV_PCI_VENDOR) {
        return false;
    }
    enum mb_nv_part part = MB_NV_PART_UNKNOWN;
    switch (device) {
    case MB_NV_DEV_RTX_5070_TI:
    case MB_NV_DEV_RTX_5080:
        part = MB_NV_PART_GB203;
        break;
    case MB_NV_DEV_RTX_5090:
        part = MB_NV_PART_GB202;
        break;
    case MB_NV_DEV_RTX_4070:
    case MB_NV_DEV_RTX_4070_TI:
        part = MB_NV_PART_AD104;
        break;
    default:
        return false;
    }
    if (out_part != nullptr) {
        *out_part = part;
    }
    return true;
}

const char *MB_NONNULL mb_nv_part_name(enum mb_nv_part part) {
    switch (part) {
    case MB_NV_PART_AD104:
        return "NVIDIA Ada Lovelace AD104 (GeForce RTX 4070)";
    case MB_NV_PART_GB203:
        return "NVIDIA Blackwell GB203 (GeForce RTX 5070 Ti)";
    case MB_NV_PART_GB202:
        return "NVIDIA Blackwell GB202 (GeForce RTX 5090)";
    case MB_NV_PART_UNKNOWN:
        break;
    }
    return "NVIDIA GPU";
}

mb_errno_t mb_nv_decode_boot42(uint32_t boot42, mb_nv_chip_info_t *MB_NONNULL out) {
    memset(out, 0, sizeof(*out));
    if (boot42 == 0U || boot42 == 0xffffffffU) {
        return MB_ENODEV;
    }
    /* NV_PMC_BOOT_42: bits 28:24 = architecture, bits 23:20 = implementation,
     * bits 19:16 = major rev, bits 15:12 = minor rev. */
    uint8_t arch = (uint8_t)((boot42 >> 24) & 0x1fU);
    uint8_t impl = (uint8_t)((boot42 >> 20) & 0x0fU);
    uint16_t chip_id = (uint16_t)(((uint16_t)arch << 4) | impl);

    out->arch = arch;
    out->impl = impl;
    out->chip_id = chip_id;
    out->rev_major = (uint8_t)((boot42 >> 16) & 0x0fU);
    out->rev_minor = (uint8_t)((boot42 >> 12) & 0x0fU);

    if (arch == MB_NV_ARCH_ADA && impl == 0x4U) {
        out->part = MB_NV_PART_AD104;
        out->bar0_is_64bit = false;
        out->bar1_slot = 1U;
        out->dma_mask_bits = 47U;
        out->mmu_levels = 5U;
        out->va_bits = 49U;
        out->gin_vectors = 256U;
        out->cfg_mirror_off = MB_NV_REG_ADA_CFG_MIRROR;
        out->pramin_win_off = MB_NV_REG_ADA_PRAMIN_WIN;
        out->sysmembar_lo_off = MB_NV_REG_ADA_SYSMEMBAR_LO;
        out->sysmembar_hi_off = MB_NV_REG_ADA_SYSMEMBAR_HI;
        out->uses_fsp_cot = false;
        return MB_OK;
    }
    if (arch == MB_NV_ARCH_BLACKWELL_GB20X && (impl == 0x3U || impl == 0x2U)) {
        out->part = (impl == 0x3U) ? MB_NV_PART_GB203 : MB_NV_PART_GB202;
        out->bar0_is_64bit = true;
        out->bar1_slot = 2U;
        out->dma_mask_bits = 52U;
        out->mmu_levels = 6U;
        out->va_bits = 57U;
        out->gin_vectors = 512U;
        out->cfg_mirror_off = MB_NV_REG_GB20X_CFG_MIRROR;
        out->pramin_win_off = MB_NV_REG_GB20X_PRAMIN_WIN;
        out->sysmembar_lo_off = MB_NV_REG_GB20X_SYSMEMBAR_LO;
        out->sysmembar_hi_off = MB_NV_REG_GB20X_SYSMEMBAR_HI;
        out->uses_fsp_cot = true;
        return MB_OK;
    }
    return MB_ENOTSUP;
}

mb_errno_t mb_nv_validate_bars(const mb_nv_chip_info_t *MB_NONNULL chip,
                               const uint64_t bar_pa[MB_NONNULL static 6],
                               const uint64_t bar_size[MB_NONNULL static 6],
                               const bool bar_is_io[MB_NONNULL static 6]) {
    if (chip->part == MB_NV_PART_UNKNOWN || chip->bar1_slot >= 6U) {
        return MB_EINVAL;
    }
    /* BAR0 must be >= 16 MiB MMIO register aperture. */
    if (bar_is_io[0] || bar_pa[0] == 0ULL || bar_size[0] < (16ULL * 1024ULL * 1024ULL)) {
        return MB_EINVAL;
    }
    /* On Blackwell GB20x, BAR0 is 64-bit occupying slots 0..1 so slot 1 must be vacant. */
    if (chip->bar0_is_64bit && (bar_pa[1] != 0ULL || bar_size[1] != 0ULL)) {
        return MB_EINVAL;
    }
    /* BAR1 (slot 1 on Ada, slot 2 on Blackwell) must be an MMIO VRAM aperture >= 256 MiB. */
    uint8_t s1 = chip->bar1_slot;
    if (bar_is_io[s1] || bar_pa[s1] == 0ULL || bar_size[s1] < (256ULL * 1024ULL * 1024ULL)) {
        return MB_EINVAL;
    }
    return MB_OK;
}

bool mb_nv_fsp_boot_complete(uint32_t therm_i2cs_scratch) {
    return (therm_i2cs_scratch & 0xffU) == 0xffU && therm_i2cs_scratch != 0xffffffffU;
}

/* =========================================================================
 * 2. ITE IT8689E (0x8689) & IT87952E (0x8695) Super I/O EC Hardware Monitor
 * ========================================================================= */

void mb_it87_entry_key(uint16_t sio_port, uint8_t out_key[MB_NONNULL static 4]) {
    out_key[0] = 0x87U;
    out_key[1] = 0x01U;
    out_key[2] = 0x55U;
    out_key[3] = (sio_port == MB_IT87_PORT_SEC) ? 0xaaU : 0x55U;
}

mb_errno_t mb_it87_init_from_probe(uint16_t sio_port, uint16_t chip_id, uint8_t rev,
                                   bool entry_key_sent, uint16_t ec_base_raw, uint8_t ldn4_f3,
                                   bool acpi_overlap, mb_it87_state_t *MB_NONNULL out) {
    memset(out, 0, sizeof(*out));
    if (sio_port != MB_IT87_PORT_PRI && sio_port != MB_IT87_PORT_SEC) {
        return MB_EINVAL;
    }
    uint16_t ec_base = (uint16_t)(ec_base_raw & ~0x7U);
    if (ec_base == 0U) {
        return MB_ENODEV;
    }
    if (chip_id == MB_IT87_CHIP_8689E) {
        out->kind = MB_IT87_8689E;
        out->always_in_cfg = false;
        out->has_smbus_interlock = (ldn4_f3 & MB_IT87_SMBUS_INTERLOCK_MASK) != 0U;
        out->smbus_saved_f3 = ldn4_f3;
        out->adc_step_uv = 12000U;
        out->fan_mask = 0x3fU; /* 6 fans default before pinmux */
        out->pwm_mask = 0x3fU; /* 6 PWMs default before pinmux */
    } else if (chip_id == MB_IT87_CHIP_87952E) {
        out->kind = MB_IT87_87952E;
        out->always_in_cfg = true;
        out->has_smbus_interlock = false;
        out->adc_step_uv = 10900U;
        out->fan_mask = 0x07U; /* 3 fans default before pinmux */
        out->pwm_mask = 0x07U; /* 3 PWMs default before pinmux */
    } else {
        return MB_ENODEV;
    }

    out->chip_id = chip_id;
    out->revision = (uint8_t)(rev & 0x0fU);
    out->sio_port = sio_port;
    out->ec_base = ec_base;
    out->entry_key_sent = entry_key_sent;
    out->acpi_conflict = acpi_overlap;
    out->pwm_readonly = acpi_overlap;
    return MB_OK;
}

bool mb_it87_should_send_exit(const mb_it87_state_t *MB_NONNULL st) {
    /* [HW] NEVER send exit command to always-configured IT87952E (0x8695). */
    if (st->always_in_cfg && !st->bug_allow_exit_87952e) {
        return false;
    }
    return st->entry_key_sent;
}

bool mb_it87_smbus_enter(mb_it87_state_t *MB_NONNULL st, uint8_t *MB_NONNULL out_f3_write) {
    *out_f3_write = st->smbus_saved_f3;
    if (st->kind != MB_IT87_8689E || !st->has_smbus_interlock || st->bug_skip_smbus_interlock) {
        return false;
    }
    st->smbus_suspended = true;
    *out_f3_write = (uint8_t)(st->smbus_saved_f3 & ~MB_IT87_SMBUS_INTERLOCK_MASK);
    return true;
}

bool mb_it87_smbus_leave(mb_it87_state_t *MB_NONNULL st, uint8_t *MB_NONNULL out_f3_restore) {
    *out_f3_restore = st->smbus_saved_f3;
    if (!st->smbus_suspended) {
        return false;
    }
    st->smbus_suspended = false;
    return true;
}

void mb_it87_apply_pinmux(mb_it87_state_t *MB_NONNULL st,
                          const mb_it87_pinmux_regs_t *MB_NONNULL regs) {
    uint8_t fans = (st->kind == MB_IT87_8689E) ? 0x3fU : 0x07U;
    uint8_t pwms = (st->kind == MB_IT87_8689E) ? 0x3fU : 0x07U;

    /* Common LDN 7 pin-mux checks (fans/PWMs 2 & 3). */
    if ((regs->r29 & (1U << 1)) != 0U) {
        pwms &= (uint8_t)~(1U << 1);
    }
    if ((regs->r29 & (1U << 2)) != 0U) {
        fans &= (uint8_t)~(1U << 1);
    }
    if ((regs->r27 & (1U << 6)) != 0U) {
        pwms &= (uint8_t)~(1U << 2);
    }
    if ((regs->r27 & (1U << 7)) != 0U) {
        fans &= (uint8_t)~(1U << 2);
    }

    /* EC tachometer enable bits for fans 1..3 (reg 0x13 bits 6:4). */
    for (uint8_t i = 0U; i < 3U; i++) {
        if ((regs->ec_13 & (1U << (4U + i))) == 0U) {
            fans &= (uint8_t)~(1U << i);
        }
    }

    if (st->kind == MB_IT87_8689E) {
        if ((regs->r28 & (1U << 2)) != 0U) {
            pwms &= (uint8_t)~(1U << 3);
        }
        if ((regs->r26 & (1U << 5)) == 0U || (regs->ec_0c & (1U << 4)) == 0U) {
            fans &= (uint8_t)~(1U << 3);
        }
        if ((regs->r25 & (1U << 6)) != 0U || (regs->ec_0b & 0xc0U) == 0xc0U) {
            pwms &= (uint8_t)~(1U << 4);
        }
        if ((regs->r26 & (1U << 4)) == 0U || (regs->ec_0c & (1U << 5)) == 0U) {
            fans &= (uint8_t)~(1U << 4);
        }
        if ((regs->r29 & (1U << 7)) == 0U) {
            pwms &= (uint8_t)~(1U << 5);
            fans &= (uint8_t)~(1U << 5);
        } else {
            if ((regs->ec_0b & (1U << 3)) == 0U) {
                pwms &= (uint8_t)~(1U << 5);
            }
            if ((regs->ec_0c & (1U << 2)) == 0U) {
                fans &= (uint8_t)~(1U << 5);
            }
        }
    } else if (st->kind == MB_IT87_87952E) {
        st->in3_internal = (regs->r2c & 1U) != 0U;
    }

    st->beeper_present = (regs->rf6 & 0x3fU) != 0U;
    st->fan_mask = fans;
    st->pwm_mask = pwms;

    /* [HW] PWM polarity sanity check (03 §6): reg 0x14 bits 7 and 2:0 all clear -> RO. */
    if ((regs->ec_14 & 0x87U) == 0U) {
        st->pwm_readonly = true;
    }
}

uint32_t mb_it87_decode_voltage_mv(const mb_it87_state_t *MB_NONNULL st, uint8_t input_idx,
                                   uint8_t raw_val) {
    uint32_t mult = 1U;
    if (st->kind == MB_IT87_8689E) {
        if (input_idx == 7U || input_idx == 8U || input_idx == 9U) {
            mult = 2U;
        }
    } else if (st->kind == MB_IT87_87952E) {
        if (input_idx == 7U || input_idx == 8U || (input_idx == 3U && st->in3_internal)) {
            mult = 2U;
        }
    }
    /* Integer millivolts with round-to-nearest: (raw * adc_step_uv * mult + 500) / 1000. */
    uint64_t uv = (uint64_t)raw_val * (uint64_t)st->adc_step_uv * (uint64_t)mult;
    return (uint32_t)((uv + 500ULL) / 1000ULL);
}

int32_t mb_it87_decode_temp_mc(uint8_t raw_val) {
    int8_t s = (int8_t)raw_val;
    return (int32_t)s * 1000;
}

enum mb_it87_temp_src mb_it87_temp_source(const mb_it87_state_t *MB_NONNULL st, uint8_t temp_idx,
                                          uint8_t ec_51, uint8_t ec_55, uint8_t ec_0a,
                                          uint8_t ec_77) {
    if (temp_idx >= 1U && temp_idx <= 3U) {
        uint8_t digital_sel = (uint8_t)((ec_51 >> 6) & 0x3U);
        bool is_digital = (digital_sel == temp_idx) ||
                          (st->kind == MB_IT87_87952E && temp_idx == 2U && (ec_55 & 0x80U) != 0U);
        if (is_digital) {
            return (((ec_0a >> 4) & 0x7U) == 0x4U) ? MB_IT87_TSRC_AMD_SBTSI
                                                   : MB_IT87_TSRC_INTEL_PECI;
        }
        uint8_t bit = (uint8_t)(temp_idx - 1U);
        if ((ec_51 & (1U << bit)) != 0U) {
            return MB_IT87_TSRC_DIODE;
        }
        if ((ec_51 & (1U << (bit + 3U))) != 0U) {
            return MB_IT87_TSRC_THERMISTOR;
        }
        return MB_IT87_TSRC_DISABLED;
    }
    if (st->kind == MB_IT87_8689E && temp_idx >= 4U && temp_idx <= 6U) {
        uint8_t shift = (uint8_t)((temp_idx - 4U) * 2U);
        uint8_t mode = (uint8_t)((ec_77 >> shift) & 0x3U);
        if (mode == 2U) {
            return MB_IT87_TSRC_DIODE;
        }
        if (mode == 3U) {
            return MB_IT87_TSRC_THERMISTOR;
        }
    }
    return MB_IT87_TSRC_DISABLED;
}

mb_errno_t mb_it87_decode_fan_rpm(uint16_t raw_count, uint32_t *MB_NONNULL out_rpm) {
    if (raw_count == 0U) {
        *out_rpm = 0U;
        return MB_ERANGE;
    }
    if (raw_count == 0xffffU) {
        *out_rpm = 0U;
        return MB_OK;
    }
    *out_rpm = 1350000U / ((uint32_t)raw_count * 2U);
    return MB_OK;
}

mb_errno_t mb_it87_validate_auto_curve(int8_t off_c, int8_t start_c, int8_t full_c,
                                       uint8_t temp_src_field) {
    if (temp_src_field >= 3U) {
        return MB_EINVAL;
    }
    if (off_c > start_c || start_c > full_c) {
        return MB_EINVAL;
    }
    return MB_OK;
}

/* =========================================================================
 * 3. Realtek Killer E3000 (10ec:3000) / RTL8125 / RTL8126 / RTL8127 XID
 * ========================================================================= */

bool mb_rge_is_supported_pci(uint16_t vendor, uint16_t device) {
    if (vendor != 0x10ecU) {
        return false;
    }
    switch (device) {
    case 0x8125U:
    case 0x3000U: /* Killer E3000 2.5GbE (ASRock B650E Taichi Lite) */
    case 0x5000U:
    case 0x8126U:
    case 0x8127U:
    case 0x8168U:
        return true;
    default:
        return false;
    }
}

enum mb_rge_chip mb_rge_decode_xid(uint16_t device_id, uint32_t txcfg, uint32_t ext_reg_60b0) {
    if (device_id == 0x8168U) {
        return MB_RGE_CHIP_8168;
    }
    if (txcfg == 0xffffffffU) {
        return MB_RGE_CHIP_UNKNOWN;
    }
    uint32_t xid = (txcfg >> 20) & 0x7cfU;
    switch (xid) {
    case 0x609U:
        return MB_RGE_CHIP_8125A;
    case 0x641U:
        return MB_RGE_CHIP_8125B;
    case 0x688U:
        return MB_RGE_CHIP_8125D_R1;
    case 0x689U:
        return MB_RGE_CHIP_8125D_R2;
    case 0x681U:
        return MB_RGE_CHIP_8125BP;
    case 0x708U:
        return MB_RGE_CHIP_8125CP;
    case 0x649U:
    case 0x64aU:
        return MB_RGE_CHIP_8126A;
    case 0x6c9U:
        return MB_RGE_CHIP_8127A;
    case 0x7c8U:
        if ((ext_reg_60b0 & 0x7fffffffU) == 0U) {
            return MB_RGE_CHIP_9151AS;
        }
        return MB_RGE_CHIP_UNKNOWN;
    default:
        /* Fallback for QEMU/simulated NICs whose TXCFG hasn't been populated with Realtek XID. */
        if (device_id == 0x8126U) {
            return MB_RGE_CHIP_8126A;
        }
        if (device_id == 0x8127U) {
            return MB_RGE_CHIP_8127A;
        }
        if (device_id == 0x3000U) {
            return MB_RGE_CHIP_8125B;
        }
        if (device_id == 0x8125U || device_id == 0x5000U) {
            return MB_RGE_CHIP_8125D_R1;
        }
        return MB_RGE_CHIP_UNKNOWN;
    }
}

const char *MB_NONNULL mb_rge_chip_name(enum mb_rge_chip chip) {
    switch (chip) {
    case MB_RGE_CHIP_8168:
        return "Realtek RTL8111/8168 GbE";
    case MB_RGE_CHIP_8125A:
        return "Realtek RTL8125A 2.5GbE";
    case MB_RGE_CHIP_8125B:
        return "Realtek RTL8125B / Killer E3000 2.5GbE";
    case MB_RGE_CHIP_8125D_R1:
        return "Realtek RTL8125D rev1 2.5GbE";
    case MB_RGE_CHIP_8125D_R2:
        return "Realtek RTL8125D rev2 2.5GbE";
    case MB_RGE_CHIP_8125BP:
        return "Realtek RTL8125BP 2.5GbE";
    case MB_RGE_CHIP_8125CP:
        return "Realtek RTL8125CP 2.5GbE";
    case MB_RGE_CHIP_8126A:
        return "Realtek RTL8126A 5GbE";
    case MB_RGE_CHIP_8127A:
        return "Realtek RTL8127A 10GbE";
    case MB_RGE_CHIP_9151AS:
        return "Realtek RTL9151AS 2.5GbE";
    case MB_RGE_CHIP_UNKNOWN:
        break;
    }
    return "Realtek Ethernet";
}

/* =========================================================================
 * 4. Separate-Test-Disk Internal Host Protection Policy & Latch
 * ========================================================================= */

void mb_dev_extract_root_disk(const char *MB_NULLABLE root_from, char *MB_NONNULL out_disk,
                              size_t out_cap) {
    if (out_cap == 0U) {
        return;
    }
    out_disk[0] = '\0';
    if (root_from == nullptr) {
        return;
    }
    const char *p = root_from;
    if (strncmp(p, "ufs:", 4U) == 0) {
        p += 4;
    }
    if (strncmp(p, "/dev/", 5U) == 0) {
        p += 5;
    }
    /* Copy prefix like "nda1", "da0", "ada0", "vtbd0" stopping before 'p' or 's' partition suffix. */
    size_t i = 0U;
    bool saw_digit = false;
    while (p[i] != '\0' && i + 1U < out_cap) {
        char c = p[i];
        if (c >= '0' && c <= '9') {
            saw_digit = true;
        } else if (saw_digit && (c == 'p' || c == 's')) {
            break;
        }
        out_disk[i++] = c;
    }
    out_disk[i] = '\0';
}

bool mb_dev_disk_is_protected(bool protect_internal, const char *MB_NONNULL disk_name,
                              const char *MB_NULLABLE root_disk_name) {
    if (!protect_internal || disk_name[0] == '\0') {
        return false;
    }
    bool is_internal = (strncmp(disk_name, "nda", 3U) == 0) || (strncmp(disk_name, "ada", 3U) == 0);
    if (!is_internal) {
        return false;
    }
    if (root_disk_name != nullptr && root_disk_name[0] != '\0' &&
        strcmp(disk_name, root_disk_name) == 0) {
        return false;
    }
    return true;
}

void mb_dev_ro_latch_init(mb_dev_ro_latch_t *MB_NONNULL l, bool initial_ro) {
    atomic_init(&l->read_only, initial_ro);
    atomic_init(&l->protect_latched, false);
    atomic_init(&l->blocked_writes, 0ULL);
    atomic_init(&l->completed_writes, 0ULL);
    l->bug_drop_ro_on_retaste = false;
}

void mb_dev_ro_latch_protect(mb_dev_ro_latch_t *MB_NONNULL l) {
    atomic_store_explicit(&l->read_only, true, memory_order_release);
    atomic_store_explicit(&l->protect_latched, true, memory_order_release);
}

void mb_dev_ro_latch_retaste(mb_dev_ro_latch_t *MB_NONNULL l, bool *MB_NONNULL out_child_ro) {
    bool latched = atomic_load_explicit(&l->protect_latched, memory_order_acquire);
    if (l->bug_drop_ro_on_retaste) {
        atomic_store_explicit(&l->read_only, false, memory_order_release);
        *out_child_ro = false;
        return;
    }
    if (latched) {
        atomic_store_explicit(&l->read_only, true, memory_order_release);
    }
    *out_child_ro = atomic_load_explicit(&l->read_only, memory_order_acquire);
}

mb_errno_t mb_dev_ro_latch_try_write(mb_dev_ro_latch_t *MB_NONNULL l) {
    if (atomic_load_explicit(&l->protect_latched, memory_order_acquire) ||
        atomic_load_explicit(&l->read_only, memory_order_acquire)) {
        atomic_fetch_add_explicit(&l->blocked_writes, 1ULL, memory_order_relaxed);
        return MB_EROFS;
    }
    atomic_fetch_add_explicit(&l->completed_writes, 1ULL, memory_order_relaxed);
    return MB_OK;
}
