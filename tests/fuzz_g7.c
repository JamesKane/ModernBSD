/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026, James R Kane */
/*
 * libFuzzer + ASan/UBSan harness for Track G7 NVIDIA Nova (AD104 & GB203):
 * NV_PMC_BOOT_0/42, sysmembar, WPR2 layout, VBIOS/IFR/PCIR/NPDE/BIT/FWSEC
 * parser & DMAP patcher, NVFW .tlv parser, FSP MCTP/NVDM response & PRC
 * parser, GSP RPC XOR checksum & CPU Sequencer bytecode executor, MMU v2/v3.
 */

#include <lib/nova.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

static uint32_t f_u32(const uint8_t *p, size_t n, size_t off) {
    if (off + 4U > n) {
        return 0U;
    }
    return (uint32_t)p[off] | ((uint32_t)p[off + 1U] << 8) | ((uint32_t)p[off + 2U] << 16) |
           ((uint32_t)p[off + 3U] << 24);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 16U) {
        return 0;
    }

    /* 1. Chip identification, sysmembar & FB/WPR2 layout */
    mb_nova_chip_info_t ci = {};
    if (mb_is_ok(mb_nova_identify(f_u32(data, size, 0U), f_u32(data, size, 4U), &ci))) {
        uint32_t hi = 0U, lo = 0U;
        uint64_t pa = ((uint64_t)f_u32(data, size, 8U) << 12);
        if (mb_is_ok(mb_nova_encode_sysmembar(ci.arch, pa, &hi, &lo))) {
            uint64_t dec = mb_nova_decode_sysmembar(ci.arch, hi, lo);
            if (dec != pa) {
                __builtin_trap();
            }
        }
        mb_nova_fb_layout_t fbl = {};
        uint64_t fb_sz = ((uint64_t)(1U + (data[12] & 0x1fU))) << 30;
        (void)mb_nova_calc_fb_layout(&ci, fb_sz, 0x02000000ULL, 0x40000ULL, (data[13] & 1U) != 0U,
                                     f_u32(data, size, 12U), &fbl);
        (void)mb_nova_pramin_window_val(ci.arch, pa);
    }

    /* 2. VBIOS/IFR/PCIR/NPDE/BIT/PMU/FWSEC parser */
    mb_nova_vbios_info_t vb = {};
    if (mb_is_ok(mb_nova_parse_vbios_fwsec(data, size, &vb)) && size <= 8192U) {
        uint8_t mut[8192];
        memcpy(mut, data, size);
        (void)mb_nova_patch_fwsec_dmap(mut, size, &vb, MB_NOVA_FWSEC_CMD_FRTS, 0x2ff800000ULL,
                                       0x100000ULL);
    }

    /* 3. NVFW .tlv container parser */
    mb_nova_tlv_info_t ti = {};
    (void)mb_nova_parse_tlv(data, size, &ti);

    /* 4. FSP response & PRC parser */
    uint32_t fsp_err = 0U;
    (void)mb_nova_parse_fsp_response(data, size, data[0], &fsp_err);
    bool vgpu = false;
    (void)mb_nova_parse_fsp_prc_vgpu(data, size, &vgpu);

    /* 5. GSP RPC verification + CPU Sequencer bytecode executor */
    uint32_t fn = 0U, rlen = 0U;
    (void)mb_nova_gsp_verify_msg(data, size, &fn, &rlen);
    mb_nova_seq_report_t srep = {};
    (void)mb_nova_exec_cpu_sequencer(data, size, (uint32_t)(data[0] & 0x3fU), &srep);

    /* 6. MMU v2/v3 descriptors & UTF-8 validation */
    uint64_t pa = ((uint64_t)f_u32(data, size, 4U)) << 12;
    (void)mb_nova_mmu_v2_pde(pa, (data[0] & 1U) != 0U);
    (void)mb_nova_mmu_v2_pte(pa, (data[1] & 1U) != 0U, (data[2] & 1U) != 0U);
    (void)mb_nova_mmu_v3_pde(pa, (data[0] & 1U) != 0U);
    (void)mb_nova_mmu_v3_pte(pa, (data[1] & 1U) != 0U, (data[2] & 1U) != 0U, (data[3] & 1U) != 0U);
    (void)mb_nova_validate_utf8_name(data, size < 64U ? size : 64U);
    return 0;
}
