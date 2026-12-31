/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026, James R Kane */
/*
 * Track G8 libFuzzer + ASan/UBSan target: exercises untrusted Intel Gen 9.5
 * OpRegion/VBT parser, BCS Copy-Engine command checker & jump settler,
 * Skylake/Gen 9.5 watermark & HDMI WRPLL calculators, GGTT runs & 4-level
 * 48-bit PPGTT mapper, and Execlists 2-slot priority queue state machine.
 */

#include <lib/i915.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

typedef struct {
    uint64_t tables[16][512];
    size_t count;
} fz_i915_pt_t;

static mb_errno_t fz_alloc(void *MB_NULLABLE ctx, uint64_t *MB_NONNULL out_pa) {
    fz_i915_pt_t *p = (fz_i915_pt_t *)ctx;
    if (p == nullptr || p->count >= 16U) {
        return MB_ENOMEM;
    }
    size_t idx = p->count++;
    memset(p->tables[idx], 0, sizeof(p->tables[idx]));
    *out_pa = ((uint64_t)(idx + 1U)) * MB_I915_PAGE;
    return MB_OK;
}

static uint64_t fz_read(void *MB_NULLABLE ctx, uint64_t pa, uint32_t idx) {
    const fz_i915_pt_t *p = (const fz_i915_pt_t *)ctx;
    size_t t = (size_t)(pa / MB_I915_PAGE);
    if (p == nullptr || t == 0U || t > p->count || idx >= 512U) {
        return 0ULL;
    }
    return p->tables[t - 1U][idx];
}

static void fz_write(void *MB_NULLABLE ctx, uint64_t pa, uint32_t idx, uint64_t val) {
    fz_i915_pt_t *p = (fz_i915_pt_t *)ctx;
    size_t t = (size_t)(pa / MB_I915_PAGE);
    if (p == nullptr || t == 0U || t > p->count || idx >= 512U) {
        return;
    }
    p->tables[t - 1U][idx] = val;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size);
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 8U) {
        return 0;
    }

    /* 1. Untrusted OpRegion & VBT parsers */
    mb_i915_vbt_t vbt = {};
    (void)mb_i915_vbt_parse(data, size, &vbt);
    (void)mb_i915_vbt_from_opregion(data, size, &vbt);

    /* 2. Untrusted BCS Copy-Engine command checker */
    size_t nwords = size / 4U;
    if (nwords > 256U) {
        nwords = 256U;
    }
    uint32_t src_w[256];
    uint32_t dst_w[256];
    memcpy(src_w, data, nwords * 4U);
    mb_i915_bcs_checked_t chk = {};
    enum mb_i915_check_res cr = mb_i915_bcs_check(src_w, nwords, 0x10000ULL, dst_w, 256U, &chk);
    if (cr == MB_I915_CHECK_OK) {
        mb_i915_bcs_settle(dst_w, &chk, 0x7fff00000000ULL);
    }

    /* 3. HDMI WRPLL, DDB split, and Skylake/Gen 9.5 watermarks */
    uint32_t pclk = (uint32_t)data[0] * 1500U + 25000U;
    mb_i915_wrpll_t pll = {};
    if (mb_i915_wrpll_hdmi(pclk, &pll)) {
        (void)mb_i915_wrpll_freq_hz(pll);
    }
    uint32_t widths[3] = { (uint32_t)data[1] * 16U, (uint32_t)data[2] * 16U, (uint32_t)data[3] * 16U };
    uint32_t ds[3] = {}, de[3] = {};
    mb_i915_ddb_split(widths, 3U, ds, de);
    mb_i915_wm_timing_t tim = {
        .pixel_khz = pclk,
        .htotal = (uint32_t)data[4] * 16U + 800U,
        .vblank = (uint32_t)data[5] + 1U,
    };
    uint32_t lat[8] = { (uint32_t)(data[6] & 15U) + 1U, 10U, 15U, 20U, 30U, 40U, 0U, 0U };
    mb_i915_wm_load_t pl[2] = {
        { .active = true, .width = 1920U, .height = 1080U, .bytes_per_pixel = 4U,
          .tiling = (enum mb_i915_tiling)(data[7] & 3U) },
        { .active = (data[7] & 4U) != 0U, .width = 640U, .height = 480U, .bytes_per_pixel = 4U,
          .tiling = MB_I915_TILING_LINEAR },
    };
    mb_i915_wm_result_t wmr = {};
    (void)mb_i915_wm_share(0U, MB_I915_DDB_BLOCKS, true, &tim, lat, pl, 2U, nullptr, &wmr);

    /* 4. 4-level 48-bit PPGTT map / walk / unmap */
    static fz_i915_pt_t pt;
    pt.count = 0U;
    mb_i915_tbl_ops_t ops = {
        .ctx = &pt, .alloc_table = fz_alloc, .read_entry = fz_read, .write_entry = fz_write,
    };
    mb_i915_nowhere_t nowh = {};
    uint64_t root = 0ULL;
    if (mb_is_ok(mb_i915_ppgtt_init_nowhere(&ops, 0x10000ULL, &nowh)) &&
        mb_is_ok(mb_i915_ppgtt_create(&ops, &nowh, &root))) {
        uint64_t va = ((uint64_t)data[0] << 12) + 0x100000ULL;
        uint64_t pas[4] = { 0x20000ULL, 0x21000ULL, 0x22000ULL, 0x23000ULL };
        size_t np = (size_t)(data[1] & 3U) + 1U;
        mb_i915_ppgtt_access_t acc = { .writable = (data[2] & 1U) != 0U,
                                       .cached = (data[2] & 2U) != 0U };
        (void)mb_i915_ppgtt_map(&ops, &nowh, root, va, pas, np, acc);
        (void)mb_i915_ppgtt_walk(&ops, root, va);
        mb_i915_ppgtt_unmap(&ops, &nowh, root, va, np);
    }

    /* 5. Execlists 2-slot priority queue state machine */
    mb_i915_queue_t q = {};
    mb_i915_queue_init(&q);
    uint32_t sl[4] = {};
    for (uint32_t i = 0U; i < 4U; i++) {
        (void)mb_i915_queue_add(&q, i + 1U, (int32_t)(int8_t)data[i], &sl[i]);
    }
    for (size_t i = 4U; i < size && i < 64U; i++) {
        uint8_t cmd = data[i];
        uint32_t s = sl[cmd & 3U];
        mb_i915_told_t tl[2] = {};
        switch ((cmd >> 2) & 7U) {
        case 0U:
            mb_i915_queue_fill(&q, s, (uint32_t)i, (uint32_t)i * 16U, (uint32_t)i * 16U + 8U);
            break;
        case 1U:
            (void)mb_i915_queue_next_list(&q, tl);
            break;
        case 2U:
            (void)mb_i915_queue_event(&q, (cmd & 0x20U) ? MB_I915_CSB_WAS_IDLE : 0U);
            break;
        case 3U:
            mb_i915_queue_store_progress(&q, s, (uint32_t)i);
            break;
        case 4U:
            (void)mb_i915_queue_turn_over(&q);
            break;
        case 5U:
            (void)mb_i915_queue_raise(&q, s, (uint32_t)i, 500);
            break;
        case 6U:
            mb_i915_queue_bar(&q, s);
            break;
        default:
            mb_i915_queue_reset_running(&q);
            break;
        }
    }
    return 0;
}
