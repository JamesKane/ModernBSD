/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026, James R Kane */
/*
 * M7 libFuzzer + ASan/UBSan harness for pure C23 Power Management:
 *   - SCMI v2.0 firmware response bounds checker & decoders
 *   - Power island hold/release/break-even/failure-rollback sequences
 *   - Unified thermal group PID controller & cross-engine budget allocator
 */

#include <lib/power.h>
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

typedef struct {
    uint8_t fail_mask;
    uint32_t step_seq;
} fuzz_step_ctx_t;

static mb_errno_t fuzz_step_up(void *ctx, const mb_power_step_t *st) {
    fuzz_step_ctx_t *fc = (fuzz_step_ctx_t *)ctx;
    (void)st;
    uint32_t s = fc->step_seq++;
    if (((fc->fail_mask >> (s & 7U)) & 1U) != 0U) {
        return MB_EIO;
    }
    return MB_OK;
}

static void fuzz_step_down(void *ctx, const mb_power_step_t *st) {
    (void)ctx;
    (void)st;
}

static const mb_opp_t k_fuzz_opps[4] = {
    { .freq_khz = 600000U, .voltage_mv = 700U, .power_mw = 500U, .capacity = 256U },
    { .freq_khz = 1200000U, .voltage_mv = 800U, .power_mw = 1200U, .capacity = 512U },
    { .freq_khz = 1800000U, .voltage_mv = 900U, .power_mw = 2500U, .capacity = 768U },
    { .freq_khz = 2400000U, .voltage_mv = 1000U, .power_mw = 4500U, .capacity = 1024U },
};

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size);
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 4U) {
        return 0;
    }
    uint8_t mode = data[0] % 3U;
    const uint8_t *pay = data + 1U;
    size_t plen = size - 1U;

    if (mode == 0U) {
        /* Mode 0: Fuzz SCMI v2.0 response validator & decoders. */
        uint32_t words[12] = {};
        size_t nbytes = (plen < sizeof(words)) ? plen : sizeof(words);
        memcpy(words, pay, nbytes);
        uint32_t exp_hdr = words[0];
        uint32_t rlen = (plen > 2U) ? ((uint32_t)pay[plen - 1U]) : 8U;
        mb_scmi_reply_t rep = {};
        if (mb_is_ok(mb_scmi_validate_reply(words, nbytes / 4U, exp_hdr, rlen, &rep))) {
            uint32_t u32 = 0U;
            uint64_t u64 = 0ULL;
            int32_t mc = 0;
            (void)mb_scmi_decode_u32(&rep, 0U, &u32);
            (void)mb_scmi_decode_u64(&rep, 0U, &u64);
            (void)mb_scmi_decode_sensor_mc(&rep, &mc);
        }
        return 0;
    }

    if (mode == 1U) {
        /* Mode 1: Fuzz power island hold/release/tick/fail/reset sequences. */
        fuzz_step_ctx_t fc = { .fail_mask = pay[0], .step_seq = 0U };
        mb_power_step_ops_t ops = { .step_up = fuzz_step_up, .step_down = fuzz_step_down };
        mb_island_mgr_t mgr;
        mb_island_mgr_init(&mgr, &ops, &fc);

        mb_island_desc_t root = {
            .name = "root",
            .parent_id = MB_ISLAND_NONE,
            .breakeven_us = 100ULL,
            .active_mw = 1000U,
            .idle_mw = 300U,
            .always_on = false,
            .boot_on = false,
            .step_count = 2U,
            .steps = {
                { .tag = MB_PSTEP_DOMAIN, .shared_key = 1U, .id = 0U },
                { .tag = MB_PSTEP_CLOCK, .shared_key = 2U, .id = 1U },
            },
        };
        uint16_t id0 = MB_ISLAND_NONE, id1 = MB_ISLAND_NONE, id2 = MB_ISLAND_NONE;
        (void)mb_island_register(&mgr, &root, &id0);

        mb_island_desc_t c1 = root;
        memcpy(c1.name, "child1", 7U);
        c1.parent_id = id0;
        c1.steps[1].shared_key = 3U;
        (void)mb_island_register(&mgr, &c1, &id1);

        mb_island_desc_t c2 = root;
        memcpy(c2.name, "child2", 7U);
        c2.parent_id = id0;
        c2.steps[1].shared_key = 3U;
        (void)mb_island_register(&mgr, &c2, &id2);

        uint64_t now = 0ULL;
        for (size_t i = 1U; i < plen; i++) {
            uint8_t cmd = pay[i];
            uint16_t target = (uint16_t)(cmd % 3U);
            now += (uint64_t)(cmd & 0x3fU) * 10ULL;
            switch ((cmd >> 5) & 3U) {
            case 0U:
                (void)mb_island_hold_sync(&mgr, target, now);
                break;
            case 1U:
                (void)mb_island_release_at(&mgr, target, now);
                break;
            case 2U:
                (void)mb_island_tick(&mgr, now);
                break;
            default:
                (void)mb_island_reset_failed(&mgr, target);
                break;
            }
        }
        (void)mb_island_power_down_all(&mgr, now + 10000ULL);
        mb_island_summary_t sum = {};
        mb_island_get_stats(&mgr, &sum);
        if (sum.on_count != 0U || sum.idle_wait_count != 0U) {
            abort();
        }
        return 0;
    }

    /* Mode 2: Fuzz thermal group PID + cross-engine budget allocator. */
    mb_thermal_group_t grp;
    int32_t pass_mc = 50000 + (int32_t)(pay[0] % 30U) * 1000;
    uint32_t sust_mw = 3000U + (uint32_t)pay[1] * 80U;
    mb_thermal_group_init(&grp, "fuzz-grp", pass_mc, pass_mc + 15000, pass_mc + 25000, sust_mw,
                          2000U, sust_mw + 4000U);
    (void)mb_thermal_group_add_sensor(&grp, "s0", 0U, 40000, nullptr);
    (void)mb_thermal_group_add_sensor(&grp, "s1", 1U, 40000, nullptr);
    for (uint8_t d = 0U; d < 4U; d++) {
        mb_perf_domain_t dom = {};
        mb_perf_domain_init(&dom, "eng", (enum mb_engine_kind)d, MB_ISLAND_NONE, d,
                            100U + (uint32_t)d * 50U, k_fuzz_opps, 4U);
        (void)mb_thermal_group_add_domain(&grp, &dom, nullptr);
    }

    for (size_t i = 2U; i + 2U < plen; i += 3U) {
        int32_t t_mc = -50000 + (int32_t)pay[i] * 900;
        bool ok = (pay[i + 1U] & 1U) != 0U;
        (void)mb_thermal_group_update_sensor(&grp, pay[i + 1U] & 1U, t_mc, ok);
        mb_thermal_group_set_demand(&grp, pay[i + 2U] & 3U, pay[i + 2U] % 101U);
        mb_thermal_group_step(&grp, nullptr);
        /* Hard budget invariant: unless min floors alone exceed min_budget_mw,
         * allocated_mw must stay bounded by max(group_budget_mw, sum_floors). */
        if (grp.state != MB_THERM_CRITICAL && grp.group_budget_mw >= 2000U &&
            grp.allocated_mw > grp.group_budget_mw) {
            abort();
        }
    }
    return 0;
}
