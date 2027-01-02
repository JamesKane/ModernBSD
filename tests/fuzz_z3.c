/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026, James R Kane */
/*
 * libFuzzer + ASan/UBSan harness for Track Z3 ZFS-Lite control plane codecs:
 * NV_ENCODE_NATIVE (LP64 LE) & NV_ENCODE_XDR recursive parser/iterator/lookups,
 * vdev label parser, FatZAP bytes/u64_array insert & lookup, and label/MOS XDR encoders.
 */

#include <lib/nvlist.h>
#include <lib/zfs.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size);

static void walk_nvl(const mb_nvl_view_t *view, uint32_t depth) {
    if (depth > MB_NVL_MAX_DEPTH) {
        return;
    }
    size_t cursor = 0U;
    mb_nvpair_view_t pair = {};
    uint32_t count = 0U;
    while (count++ < 64U && mb_nvl_next(view, &cursor, &pair)) {
        if (pair.type == MB_NVL_NVLIST) {
            mb_nvl_view_t sub = {};
            if (mb_is_ok(mb_nvl_get_nvlist(view, pair.name, &sub))) {
                walk_nvl(&sub, depth + 1U);
            }
        } else if (pair.type == MB_NVL_NVLIST_ARRAY) {
            for (uint32_t i = 0U; i < pair.nelem && i < 8U; i++) {
                mb_nvl_view_t elem = {};
                if (mb_is_ok(mb_nvl_array_elem(&pair, i, &elem))) {
                    walk_nvl(&elem, depth + 1U);
                }
            }
        } else if (pair.type == MB_NVL_UINT64_ARRAY) {
            for (uint32_t i = 0U; i < pair.nelem && i < 8U; i++) {
                uint64_t v = 0ULL;
                (void)mb_nvl_u64_array_elem(&pair, i, &v);
            }
        }
    }
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 2U) {
        return 0;
    }
    uint8_t mode = data[0] % 4U;
    mb_span_t in = { .ptr = data + 1U, .len = size - 1U };

    switch (mode) {
    case 0U: {
        /* Untrusted /dev/zfs NV_ENCODE_NATIVE or NV_ENCODE_XDR buffer parsing. */
        mb_nvl_view_t v = {};
        if (mb_is_ok(mb_nvl_open(in, &v))) {
            walk_nvl(&v, 0U);
            uint64_t u64 = 0ULL;
            int64_t i64 = 0;
            uint32_t u32 = 0U;
            int32_t i32 = 0;
            bool bv = false;
            char sbuf[64] = {};
            mb_span_t bspan = {};
            (void)mb_nvl_get_u64(&v, "version", &u64);
            (void)mb_nvl_get_i64(&v, "value", &i64);
            (void)mb_nvl_get_u32(&v, "type", &u32);
            (void)mb_nvl_get_i32(&v, "source", &i32);
            (void)mb_nvl_get_bool_val(&v, "bool", &bv);
            (void)mb_nvl_copy_string(&v, "name", sbuf, sizeof(sbuf));
            (void)mb_nvl_get_bytes(&v, "blob", &bspan);
        }
        break;
    }
    case 1U: {
        /* Force NV_ENCODE_NATIVE header prefix to maximize native parser coverage. */
        static uint8_t native_buf[4096];
        size_t n = in.len > (sizeof(native_buf) - 4U) ? (sizeof(native_buf) - 4U) : in.len;
        native_buf[0] = MB_NVL_ENCODE_NATIVE;
        native_buf[1] = 1U;
        native_buf[2] = 0U;
        native_buf[3] = 0U;
        memcpy(native_buf + 4U, in.ptr, n);
        mb_nvl_view_t v = {};
        if (mb_is_ok(mb_nvl_open((mb_span_t){ native_buf, n + 4U }, &v))) {
            walk_nvl(&v, 0U);
        }
        break;
    }
    case 2U: {
        /* Untrusted vdev label nvlist parsing. */
        mb_zfs_label_info_t linfo = {};
        (void)mb_zfs_parse_label_nvlist(in, &linfo);
        break;
    }
    default: {
        /* FatZAP bytes & u64_array insert + lookup on fuzzed payloads. */
        static uint8_t leaf[4096];
        mb_zfs_fzap_init_leaf((mb_mut_span_t){ leaf, sizeof(leaf) }, 0ULL, 0U);
        size_t blen = in.len > 64U ? 64U : in.len;
        uint64_t h1 = mb_zfs_zap_hash(0xabcdefULL, "prop_str");
        if (mb_is_ok(mb_zfs_fzap_leaf_insert_bytes((mb_mut_span_t){ leaf, sizeof(leaf) }, h1,
                                                   "prop_str", in.ptr, blen))) {
            uint8_t out_b[64] = {};
            size_t cnt = 0U;
            (void)mb_zfs_fzap_leaf_lookup((mb_span_t){ leaf, sizeof(leaf) }, h1, "prop_str", 1U,
                                          sizeof(out_b), out_b, &cnt);
        }
        if (in.len >= 16U) {
            uint64_t arr[2] = {};
            memcpy(arr, in.ptr, 16U);
            uint64_t h2 = mb_zfs_zap_hash(0xabcdefULL, "prop_u64");
            if (mb_is_ok(mb_zfs_fzap_leaf_insert_u64_array((mb_mut_span_t){ leaf, sizeof(leaf) },
                                                           h2, "prop_u64", arr, 2U))) {
                uint64_t out_a[2] = {};
                size_t cnt = 0U;
                (void)mb_zfs_fzap_leaf_lookup((mb_span_t){ leaf, sizeof(leaf) }, h2, "prop_u64", 8U,
                                              2U, out_a, &cnt);
            }
        }
        break;
    }
    }
    return 0;
}
