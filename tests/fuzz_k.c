/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026, James R Kane */
/*
 * Track K libFuzzer + ASan/UBSan target: fuzzes pure C23 ELF64 ET_DYN .ko
 * parsing (file & preloaded), segment layout/copy, PT_DYNAMIC validation,
 * symbol table search, and 3-ISA relocation application (amd64/arm64/riscv64).
 */

#include <lib/kld.h>
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

static bool fuzz_resolve(void *MB_NULLABLE ctx, const char *MB_NONNULL name,
                         uint64_t *MB_NONNULL out_addr) {
    (void)ctx;
    if (name[0] == 'm') {
        *out_addr = 0xffffffff80200000ULL;
        return true;
    }
    return false;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 4U) {
        return 0;
    }
    static const uint16_t k_machs[3] = { MB_EM_X86_64, MB_EM_AARCH64, MB_EM_RISCV };
    uint16_t mach = k_machs[data[0] % 3U];
    bool preloaded = (data[1] & 1U) != 0U;
    const uint8_t *elf = data + 2U;
    size_t elen = size - 2U;

    mb_kld_image_plan_t plan = {};
    mb_errno_t err = preloaded
                         ? mb_kld_parse_preloaded((mb_span_t){ elf, elen }, mach, 0x100ULL, true,
                                                  &plan)
                         : mb_kld_parse_elf((mb_span_t){ elf, elen }, mach, &plan);
    if (mb_is_err(err)) {
        return 0;
    }
    if (plan.total_size == 0ULL || plan.total_size > 256U * 1024U) {
        return 0;
    }
    uint8_t *mapped = (uint8_t *)malloc((size_t)plan.total_size);
    if (mapped == nullptr) {
        return 0;
    }
    if (mb_is_ok(mb_kld_copy_segments((mb_span_t){ elf, elen }, &plan, mapped,
                                      (size_t)plan.total_size))) {
        mb_kld_dyn_info_t dyn = {};
        if (mb_is_ok(mb_kld_parse_dynamic((mb_span_t){ mapped, (size_t)plan.total_size }, &plan,
                                          &dyn))) {
            mb_kld_sym_info_t si = {};
            (void)mb_kld_find_sym((mb_span_t){ mapped, (size_t)plan.total_size }, &dyn,
                                  "mb_module_desc", &si);
            char unres[32] = {};
            (void)mb_kld_apply_relocs(mapped, (size_t)plan.total_size, 0xfffff00000100000ULL, mach,
                                      &dyn, fuzz_resolve, nullptr, unres, sizeof(unres));
        }
    }
    free(mapped);
    return 0;
}
