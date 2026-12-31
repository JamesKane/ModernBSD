/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026, James R Kane */
/*
 * Layer 2 Pure Hardware Engines for Milestone M10 Remaining Boards.
 * Zero raw-boundary lines; zero heap allocations; zero floating-point.
 */

#include <lib/m10_boards.h>
#include <mb/mem.h>

/* ==================== Apple SMC & Mac Pro 6,1 Thermal Core ==================== */

mb_errno_t mb_asmc_decode_sp78(const uint8_t b[MB_NONNULL static 2], int32_t *MB_NONNULL out_mc) {
    uint16_t raw = (uint16_t)(((uint16_t)b[0] << 8) | (uint16_t)b[1]);
    /* FreeBSD treats 0x8100 (-127 C) as absent; strict fail-safe also flags 0x0000 as suspect. */
    if (raw == 0x8100U || raw == 0x0000U || raw == 0xffffU) {
        return MB_EIO;
    }
    int16_t s = (int16_t)raw;
    int32_t mc = ((int32_t)s * 1000) / 256;
    if (mc < -40000 || mc > 140000) {
        return MB_ERANGE;
    }
    *out_mc = mc;
    return MB_OK;
}

uint16_t mb_asmc_decode_fpe2(const uint8_t b[MB_NONNULL static 2]) {
    uint16_t raw = (uint16_t)(((uint16_t)b[0] << 8) | (uint16_t)b[1]);
    return (uint16_t)(raw >> 2);
}

void mb_asmc_encode_fpe2(uint16_t rpm, uint8_t out[MB_NONNULL static 2]) {
    uint16_t clamped = (rpm > 16383U) ? 16383U : rpm;
    uint16_t raw = (uint16_t)(clamped << 2);
    out[0] = (uint8_t)(raw >> 8);
    out[1] = (uint8_t)(raw & 0xffU);
}

mb_errno_t mb_asmc_clamp_fan_rpm(int32_t req_rpm, uint16_t min_rpm, uint16_t max_rpm,
                                 uint16_t *MB_NONNULL out_rpm) {
    if (min_rpm == 0U || max_rpm < min_rpm || max_rpm > 16383U) {
        return MB_EINVAL;
    }
    if (req_rpm < 0 || req_rpm >= 16384) {
        return MB_ERANGE;
    }
    uint16_t r = (uint16_t)req_rpm;
    if (r < min_rpm) {
        r = min_rpm;
    }
    if (r > max_rpm) {
        r = max_rpm;
    }
    *out_rpm = r;
    return MB_OK;
}

void mb_asmc_state_init(mb_asmc_state_t *MB_NONNULL st, uint16_t fw_min_rpm, uint16_t max_rpm) {
    memset(st, 0, sizeof(*st));
    st->fw_min_rpm = (fw_min_rpm > 0U && fw_min_rpm < 16384U) ? fw_min_rpm
                                                              : MB_MACPRO61_FAN_DEFAULT_MIN;
    st->max_rpm =
        (max_rpm >= st->fw_min_rpm && max_rpm < 16384U) ? max_rpm : MB_MACPRO61_FAN_DEFAULT_MAX;
    st->target_rpm = st->fw_min_rpm;
}

mb_errno_t mb_asmc_set_fan_manual(mb_asmc_state_t *MB_NONNULL st, uint8_t fan_idx, bool manual,
                                  int32_t target_rpm, uint16_t *MB_NONNULL out_applied_rpm) {
    if (fan_idx >= 16U || st->jammed) {
        return st->jammed ? MB_EIO : MB_EINVAL;
    }
    uint16_t clamped = st->fw_min_rpm;
    if (manual) {
        mb_errno_t err = mb_asmc_clamp_fan_rpm(target_rpm, st->fw_min_rpm, st->max_rpm, &clamped);
        if (mb_is_err(err)) {
            return err;
        }
        if (st->failsafe_hot) {
            clamped = st->max_rpm; /* Fail-safe overrides low fan requests when sensor faulted */
        }
        st->manual_mask |= (uint16_t)(1U << fan_idx);
        st->target_rpm = clamped;
        st->auto_restored = false;
    } else {
        st->manual_mask &= (uint16_t)~(1U << fan_idx);
        st->target_rpm = st->fw_min_rpm;
    }
    *out_applied_rpm = clamped;
    return MB_OK;
}

void mb_asmc_note_sensor_result(mb_asmc_state_t *MB_NONNULL st, bool valid, int32_t temp_mc) {
    if (!valid || temp_mc <= 0) {
        st->sensor_fault_count++;
        if (st->sensor_fault_count >= 2U) {
            st->failsafe_hot = true;
            st->target_rpm = st->max_rpm;
        }
    } else {
        st->sensor_fault_count = 0U;
        st->failsafe_hot = false;
    }
}

void mb_asmc_restore_auto(mb_asmc_state_t *MB_NONNULL st) {
    st->manual_mask = 0U;
    st->target_rpm = st->fw_min_rpm;
    st->auto_restored = true;
}

void mb_macpro61_core_init(mb_macpro61_core_t *MB_NONNULL c) {
    memset(c, 0, sizeof(*c));
    c->cpu_temp_mc = 45000;
    c->gpu0_temp_mc = 42000;
    c->gpu1_temp_mc = 42000;
    c->passive_mc = 75000;
    c->hot_mc = 88000;
    c->critical_mc = 98000;
    c->sustainable_mw = 280000U; /* 280 W shared thermal core sustainable envelope */
    c->min_budget_mw = 90000U;   /* 90 W minimum survival floor across CPU + 2x D700 */
    c->max_budget_mw = 360000U;  /* 360 W short peak */
    c->fan_min_rpm = MB_MACPRO61_FAN_DEFAULT_MIN;
    c->fan_max_rpm = MB_MACPRO61_FAN_DEFAULT_MAX;
    c->group_budget_mw = c->sustainable_mw;
    c->fan_target_rpm = c->fan_min_rpm;
}

void mb_macpro61_core_step(mb_macpro61_core_t *MB_NONNULL c) {
    int32_t peak = c->cpu_temp_mc;
    if (c->gpu0_temp_mc > peak) {
        peak = c->gpu0_temp_mc;
    }
    if (c->gpu1_temp_mc > peak) {
        peak = c->gpu1_temp_mc;
    }
    /* Fail-safe: any invalid/faulted SMC sensor is treated conservatively as HOT! */
    if (c->sensor_fault && peak < c->hot_mc) {
        peak = c->hot_mc;
    }
    c->peak_temp_mc = peak;

    if (peak >= c->critical_mc) {
        c->emergency_trip = true;
        c->group_budget_mw = c->min_budget_mw;
        c->fan_pct = 100U;
        c->fan_target_rpm = c->fan_max_rpm;
    } else if (peak >= c->hot_mc) {
        c->group_budget_mw = c->min_budget_mw;
        c->fan_pct = 100U;
        c->fan_target_rpm = c->fan_max_rpm;
    } else if (peak >= c->passive_mc) {
        int32_t span = (c->hot_mc > c->passive_mc) ? (c->hot_mc - c->passive_mc) : 1000;
        int32_t over = peak - c->passive_mc;
        uint32_t drop = (uint32_t)(((uint64_t)(c->sustainable_mw - c->min_budget_mw) *
                                    (uint64_t)over) /
                                   (uint64_t)span);
        c->group_budget_mw =
            (c->sustainable_mw > drop) ? (c->sustainable_mw - drop) : c->min_budget_mw;
        if (c->group_budget_mw < c->min_budget_mw) {
            c->group_budget_mw = c->min_budget_mw;
        }
        uint32_t fp = 35U + (uint32_t)(((uint64_t)65U * (uint64_t)over) / (uint64_t)span);
        c->fan_pct = (fp > 100U) ? 100U : (uint8_t)fp;
        c->fan_target_rpm =
            (uint16_t)(c->fan_min_rpm +
                       ((uint32_t)(c->fan_max_rpm - c->fan_min_rpm) * c->fan_pct) / 100U);
    } else {
        c->group_budget_mw = c->sustainable_mw;
        if (peak <= 50000) {
            c->fan_pct = 0U;
        } else {
            int32_t span = (c->passive_mc > 50000) ? (c->passive_mc - 50000) : 1000;
            uint32_t fp = (uint32_t)(((uint64_t)35U * (uint64_t)(peak - 50000)) / (uint64_t)span);
            c->fan_pct = (fp > 35U) ? 35U : (uint8_t)fp;
        }
        c->fan_target_rpm =
            (uint16_t)(c->fan_min_rpm +
                       ((uint32_t)(c->fan_max_rpm - c->fan_min_rpm) * c->fan_pct) / 100U);
    }

    /* Requested power: Xeon E5 v2 up to 130 W (floor 30 W), each D700 up to 150 W (floor 25 W). */
    uint32_t req_cpu = 30000U + ((uint32_t)c->cpu_demand_pct * 1000U);
    uint32_t req_g0 = (c->gpu0_demand_pct == 0U) ? 15000U : (25000U + (uint32_t)c->gpu0_demand_pct * 1250U);
    uint32_t req_g1 = (c->gpu1_demand_pct == 0U) ? 15000U : (25000U + (uint32_t)c->gpu1_demand_pct * 1250U);
    uint32_t sum_req = req_cpu + req_g0 + req_g1;

    if (sum_req <= c->group_budget_mw) {
        c->cpu_budget_mw = req_cpu;
        c->gpu0_budget_mw = req_g0;
        c->gpu1_budget_mw = req_g1;
    } else {
        /* Proportional weighted split (CPU weight 5, each D700 weight 4) with strict sum <= budget. */
        uint64_t w_cpu = (uint64_t)req_cpu * 5ULL;
        uint64_t w_g0 = (uint64_t)req_g0 * 4ULL;
        uint64_t w_g1 = (uint64_t)req_g1 * 4ULL;
        uint64_t w_tot = w_cpu + w_g0 + w_g1;
        if (w_tot == 0ULL) {
            w_tot = 1ULL;
        }
        c->cpu_budget_mw = (uint32_t)(((uint64_t)c->group_budget_mw * w_cpu) / w_tot);
        c->gpu0_budget_mw = (uint32_t)(((uint64_t)c->group_budget_mw * w_g0) / w_tot);
        c->gpu1_budget_mw = (uint32_t)(((uint64_t)c->group_budget_mw * w_g1) / w_tot);
    }

    /* Drive persistent platform_limit on each D700 whenever thermally constrained or faulted. */
    c->gpu0_plimit =
        c->emergency_trip || c->sensor_fault || (peak >= c->hot_mc) || (c->gpu0_budget_mw < 60000U);
    c->gpu1_plimit =
        c->emergency_trip || c->sensor_fault || (peak >= c->hot_mc) || (c->gpu1_budget_mw < 60000U);
}

/* ==================== StarFive VisionFive 2 (JH7110) ==================== */

mb_errno_t mb_jh7110_uncached_alias(uint64_t pa, uint64_t *MB_NONNULL out_alias) {
    /* OpenSBI security note: only map documented 8 GiB DRAM [0x40000000..0x240000000). */
    if (pa < MB_JH7110_DRAM_BASE || pa >= MB_JH7110_DRAM_END) {
        return MB_EINVAL;
    }
    *out_alias = pa + MB_JH7110_UNCACHED_OFFSET;
    return MB_OK;
}

mb_errno_t mb_jh7110_pmu_plan(uint8_t domain_id, bool turn_on, uint32_t cur_mode,
                              mb_jh7110_pmu_seq_t *MB_NONNULL out) {
    memset(out, 0, sizeof(*out));
    if (domain_id > MB_JH7110_PMU_VENC) {
        return MB_EINVAL;
    }
    /* Hardware rule (spec 04): NEVER turn off domains 0 (SYSTOP) or 1 (CPU). */
    if (!turn_on && (domain_id == MB_JH7110_PMU_SYSTOP || domain_id == MB_JH7110_PMU_CPU)) {
        return MB_EPERM;
    }
    uint32_t bit = 1U << domain_id;
    bool already_on = (cur_mode & bit) != 0U;
    out->domain_bit = bit;
    out->want_on = turn_on;
    if (already_on == turn_on) {
        out->noop = true;
        return MB_OK;
    }
    out->sw_reg_off = turn_on ? 0x0cU : 0x10U;
    out->enc_seq[0] = 0xffU;
    out->enc_seq[1] = turn_on ? 0x05U : 0x0aU;
    out->enc_seq[2] = turn_on ? 0x50U : 0xa0U;
    return MB_OK;
}

mb_errno_t mb_jh7110_dvfs_select(uint32_t cur_khz, uint32_t req_khz, bool pmic_ready,
                                 uint32_t dcdc2_mv, uint32_t pll0_khz,
                                 mb_jh7110_dvfs_plan_t *MB_NONNULL out) {
    memset(out, 0, sizeof(*out));
    uint32_t pll = (pll0_khz >= 500000U && pll0_khz <= 2000000U) ? pll0_khz : 1500000U;
    uint32_t effective_req = req_khz;

    /* Hardware rule (spec 05): DO NOT allow 1500 MHz without confirmed 1.04 V on AXP15060 DCDC2! */
    if (effective_req > 750000U && (!pmic_ready || dcdc2_mv < 1040U)) {
        effective_req = 750000U;
        out->blocked_1500mhz = true;
    }

    uint8_t best_div = 4U;
    uint32_t best_khz = pll / 4U;
    for (uint8_t div = 4U; div >= 1U; div--) {
        uint32_t khz = pll / (uint32_t)div;
        if (khz <= effective_req && khz >= best_khz) {
            best_khz = khz;
            best_div = div;
        }
        if (div == 1U) {
            break;
        }
    }
    out->granted_khz = best_khz;
    out->cpu_divider = best_div;
    out->target_mv = (best_khz > 750000U) ? 1040U : 800U;
    out->voltage_first = (best_khz > cur_khz);
    return MB_OK;
}

int32_t mb_jh7110_temp_adc_to_mc(uint32_t adc_raw) {
    uint32_t code = adc_raw & 0xfffU;
    /* StarFive JH7110 TRM linear sensor transfer function: (code * 237500 / 4094) - 81100 mC. */
    return (int32_t)(((int64_t)code * 237500LL) / 4094LL - 81100LL);
}

/* ==================== OptiPlex 3060 AHCI-RAID & Z690 Hybrid ==================== */

bool mb_ahci_is_supported_pci(uint16_t vid, uint16_t did, uint8_t cls, uint8_t sub, uint8_t progif,
                              bool *MB_NULLABLE out_raid_mode) {
    if (out_raid_mode != nullptr) {
        *out_raid_mode = false;
    }
    /* Standard PCI AHCI 1.0+ class 01:06:01 */
    if (cls == 0x01U && sub == 0x06U && progif == 0x01U) {
        return true;
    }
    /* Intel PCH SATA controllers booted in RAID mode (e.g. Dell OptiPlex 3060 factory default). */
    if (vid == 0x8086U && cls == 0x01U && sub == 0x04U) {
        switch (did) {
        case 0x2822U: /* Intel ICH8R..Cannon Lake Desktop SATA RAID */
        case 0x282aU: /* Intel Mobile / Micro Desktop SATA RAID (OptiPlex 3060) */
        case 0xa102U: /* Sunrise Point-H */
        case 0xa282U: /* 200-Series */
        case 0xa352U: /* Cannon Lake-H / 300-Series (Q370/H370/B360) */
        case 0xa353U: /* Cannon Lake-LP */
        case 0x06d2U: /* Comet Lake */
        case 0x43d2U: /* Tiger Lake */
        case 0x7ae2U: /* Alder Lake-S (Z690) */
            if (out_raid_mode != nullptr) {
                *out_raid_mode = true;
            }
            return true;
        default:
            return false;
        }
    }
    return false;
}

void mb_ahci_identify_parse(const uint16_t words[MB_NONNULL static 256],
                            uint64_t *MB_NONNULL out_sectors, uint32_t *MB_NONNULL out_sec_sz,
                            char model[MB_NONNULL static 41]) {
    /* ATA IDENTIFY words 27..46 hold 40 ASCII chars in big-endian word pairs. */
    for (size_t i = 0U; i < 20U; i++) {
        uint16_t w = words[27U + i];
        model[i * 2U] = (char)(w >> 8);
        model[i * 2U + 1U] = (char)(w & 0xffU);
    }
    model[40] = '\0';
    for (size_t i = 40U; i > 0U && (model[i - 1U] == ' ' || model[i - 1U] == '\0'); i--) {
        model[i - 1U] = '\0';
    }

    uint64_t lba48 = (uint64_t)words[100] | ((uint64_t)words[101] << 16) |
                     ((uint64_t)words[102] << 32) | ((uint64_t)words[103] << 48);
    uint64_t lba28 = (uint64_t)words[60] | ((uint64_t)words[61] << 16);
    *out_sectors = ((words[83] & (1U << 10)) != 0U && lba48 > 0ULL) ? lba48 : lba28;

    uint32_t sec_sz = 512U;
    if ((words[106] & 0xc000U) == 0x4000U && (words[106] & (1U << 12)) != 0U) {
        uint32_t words_per_sec = (uint32_t)words[117] | ((uint32_t)words[118] << 16);
        if (words_per_sec >= 256U && words_per_sec <= 8192U) {
            sec_sz = words_per_sec * 2U;
        }
    }
    *out_sec_sz = sec_sz;
}

uint16_t mb_x86_hybrid_capacity(uint8_t core_type) {
    if (core_type == 0x20U) {
        return 560U; /* Intel Gracemont / Atom E-core */
    }
    return 1024U; /* Intel Golden Cove / Core P-core or symmetric CPU */
}
