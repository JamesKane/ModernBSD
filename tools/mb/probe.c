/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026, James R Kane */
/* Positive and negative ISO C23 compiler probes across all 3 ISAs. */

#include "mb.h"

#include <stdio.h>

int cmd_probe(void) {
    char res_inc[PATH_MAX];
    if (!get_clang_resource_include(res_inc, sizeof(res_inc))) {
        fprintf(stderr, "error: failed to locate clang resource include dir\n");
        return 1;
    }

    static const char *const k_pos_probes[] = {
        "tests/probes/probe_c23_features.c",
        "tests/probes/probe_capabilities.c",
        "tests/probes/probe_bounds_nullability.c",
        "tests/probes/probe_checked_math.c",
    };
    static const char *const k_neg_probes[] = {
        "tests/probes/probe_neg_lock_missing.c",
        "tests/probes/probe_neg_sleep_in_irq.c",
        "tests/probes/probe_neg_sleep_in_fence.c",
        "tests/probes/probe_neg_power_missing.c",
        "tests/probes/probe_neg_ro_write.c",
        "tests/probes/probe_neg_switch_missing.c",
        "tests/probes/probe_neg_addr_mix.c",
        "tests/probes/probe_neg_nullability.c",
        "tests/probes/probe_neg_float.c",
    };

    int failures = 0;
    for (size_t isa = 0; isa < 3; isa++) {
        for (size_t i = 0; i < sizeof(k_pos_probes) / sizeof(k_pos_probes[0]); i++) {
            char *argv[] = {
                "clang",
                "-std=c23",
                "-ffreestanding",
                "-nostdlibinc",
                "-isystem",
                res_inc,
                "-I",
                "foundation/include",
                "-I",
                "foundation/generated",
                "-target",
                (char *)k_all_triples[isa],
                "-Wall",
                "-Wextra",
                "-Werror",
                "-Wswitch-enum",
                "-Wthread-safety",
                "-Wthread-safety-negative",
                "-Wnullability-completeness",
                "-fstrict-flex-arrays=3",
                "-c",
                (char *)k_pos_probes[i],
                "-o",
                "/dev/null",
                nullptr,
            };
            if (run_argv(argv, false) != 0) {
                fprintf(stderr, "FAIL positive probe %s (%s)\n", k_pos_probes[i], k_all_isas[isa]);
                failures++;
            }
        }
    }

    for (size_t i = 0; i < sizeof(k_neg_probes) / sizeof(k_neg_probes[0]); i++) {
        /* Floating-point ABI rejection at compile time is verified on arm64 (-mgeneral-regs-only);
         * x86-64 soft-float rejection (__adddf3) is verified at link time in test_build_checks. */
        bool is_float_probe = ends_with(k_neg_probes[i], "probe_neg_float.c");
        const char *triple = is_float_probe ? k_all_triples[1] : k_all_triples[0];
        char *argv[] = {
            "clang",
            "-std=c23",
            "-ffreestanding",
            "-nostdlibinc",
            "-isystem",
            res_inc,
            "-I",
            "foundation/include",
            "-I",
            "foundation/generated",
            "-I",
            "tests/probes",
            "-target",
            (char *)triple,
            "-mgeneral-regs-only",
            "-Wall",
            "-Wextra",
            "-Werror",
            "-Wswitch-enum",
            "-Wthread-safety",
            "-Wthread-safety-negative",
            "-Wnullability-completeness",
            "-fstrict-flex-arrays=3",
            "-c",
            (char *)k_neg_probes[i],
            "-o",
            "/dev/null",
            nullptr,
        };
        if (run_argv(argv, true) == 0) {
            fprintf(stderr, "FAIL negative probe %s unexpectedly compiled!\n", k_neg_probes[i]);
            failures++;
        }
    }

    if (failures > 0) {
        fprintf(stderr, "probe failed: %d failure(s)\n", failures);
        return 1;
    }
    printf("probe: OK (%zu positive x 3 ISAs, %zu negative rejected)\n",
           sizeof(k_pos_probes) / sizeof(k_pos_probes[0]),
           sizeof(k_neg_probes) / sizeof(k_neg_probes[0]));
    return 0;
}
