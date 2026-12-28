/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026, James R Kane */
/*
 * M6 libFuzzer + ASan/UBSan harness for L2 pure C23 ACPI AML bytecode
 * interpreter, _CRS resource decoder, and CPU-class scheduler placement engine.
 */

#include <lib/aml.h>
#include <lib/sched.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

static mb_aml_state_t g_fuzz_aml;

static bool fuzz_read_reg(void *ctx, enum mb_aml_region_space space, uint64_t addr,
                          uint8_t bit_width, uint64_t *out) {
    (void)ctx;
    (void)space;
    (void)bit_width;
    *out = addr ^ 0x55aaULL;
    return true;
}

static bool fuzz_write_reg(void *ctx, enum mb_aml_region_space space, uint64_t addr,
                           uint8_t bit_width, uint64_t val) {
    (void)ctx;
    (void)space;
    (void)addr;
    (void)bit_width;
    (void)val;
    return true;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size);
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 2U) {
        return 0;
    }
    uint8_t mode = data[0] & 3U;
    const uint8_t *pay = data + 1U;
    size_t plen = size - 1U;

    if (mode == 0U) {
        mb_aml_ops_t ops = { .read_region = fuzz_read_reg, .write_region = fuzz_write_reg };
        mb_aml_init(&g_fuzz_aml, &ops);
        (void)mb_aml_load_termlist(&g_fuzz_aml, 0U, (mb_span_t){ pay, plen });
        mb_aml_val_t v = {};
        (void)mb_aml_eval(&g_fuzz_aml, 0U, "_STA", nullptr, 0U, &v);
        uint16_t devs[4] = {};
        (void)mb_aml_find_devices(&g_fuzz_aml, "PNP0A08", devs, 4U);
    } else if (mode == 1U) {
        mb_aml_ops_t ops = { .read_region = fuzz_read_reg, .write_region = fuzz_write_reg };
        mb_aml_init(&g_fuzz_aml, &ops);
        (void)mb_aml_load_table(&g_fuzz_aml, (mb_span_t){ pay, plen });
    } else if (mode == 2U) {
        mb_aml_res_t res[16] = {};
        (void)mb_aml_decode_crs((mb_span_t){ pay, plen }, res, 16U);
        if (plen >= 4U) {
            uint32_t id = (uint32_t)pay[0] | ((uint32_t)pay[1] << 8) | ((uint32_t)pay[2] << 16) |
                          ((uint32_t)pay[3] << 24);
            char out[8] = {};
            mb_aml_decode_eisa_id(id, out);
        }
    } else {
        mb_sched_cpu_info_t cpus[4] = {};
        for (size_t i = 0U; i < 4U; i++) {
            cpus[i].cpu_id = (uint32_t)i;
            cpus[i].online = true;
            cpus[i].cls = (enum mb_cpu_class)((i < plen ? pay[i] : 0U) % 3U);
            cpus[i].base_capacity = (uint16_t)(128U + ((i + 4U < plen ? pay[i + 4U] : 0U) * 3U));
            cpus[i].thermal_ceiling = (uint16_t)(64U + ((i + 8U < plen ? pay[i + 8U] : 255U) * 3U));
            cpus[i].load_nr = (i + 12U < plen) ? (pay[i + 12U] & 7U) : 0U;
            cpus[i].isa_features = 0x3ULL;
        }
        mb_sched_task_info_t t = {
            .base_prio = (plen > 0U) ? pay[0] : 128U,
            .util_avg = (uint16_t)((plen > 1U ? pay[1] : 128U) * 4U),
            .sleep_ticks = (plen > 2U) ? pay[2] : 10U,
            .run_ticks = (plen > 3U) ? pay[3] : 10U,
            .last_cpu = (plen > 4U) ? (pay[4] & 3U) : 0U,
        };
        (void)mb_sched_pick_cpu(cpus, 4U, &t);
        (void)mb_sched_pick_steal_donor(cpus, 4U, t.last_cpu);
        (void)mb_sched_effective_prio(t.base_prio, t.sleep_ticks, t.run_ticks);
        (void)mb_sched_update_util(t.util_avg, (plen & 1U) != 0U);
    }
    return 0;
}
