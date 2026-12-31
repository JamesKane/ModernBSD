/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026, James R Kane */
/*
 * libFuzzer + ASan/UBSan harness for Track Z1 ZFS-Lite Read-Only Import:
 * XDR nvlist, vdev label & features_for_read, uberblock, blkptr & embedded BP,
 * dnode/objset/DSL, MicroZAP/FatZAP, SA bundle extraction, zio_eck_t, and
 * LZ4/LZJB/ZLE/ZSTD decompressors.
 */

#include <lib/nvlist.h>
#include <lib/zfs.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

static mb_zfs_zstd_ws_t g_zstd_ws;

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    mb_span_t s = { .ptr = data, .len = size };

    /* 1. XDR nvlist parser & iteration */
    mb_nvl_view_t nvl = {};
    if (mb_is_ok(mb_nvl_open(s, &nvl))) {
        size_t cur = 8U;
        mb_nvpair_view_t pair = {};
        uint32_t limit = 0U;
        while (limit++ < 64U && mb_nvl_next(&nvl, &cur, &pair)) {
            if (pair.type == MB_NVL_NVLIST_ARRAY && pair.nelem > 0U) {
                mb_nvl_view_t elem = {};
                (void)mb_nvl_array_elem(&pair, 0U, &elem);
            } else if (pair.type == MB_NVL_UINT64_ARRAY && pair.nelem > 0U) {
                uint64_t uv = 0ULL;
                (void)mb_nvl_u64_array_elem(&pair, 0U, &uv);
            }
        }
        (void)mb_zfs_check_label_features(&nvl);
    }

    /* 2. Vdev label, uberblock, blkptr, dnode, objset, DSL */
    mb_zfs_label_info_t linfo = {};
    (void)mb_zfs_parse_label_nvlist(s, &linfo);

    mb_zfs_uberblock_t ub = {};
    (void)mb_zfs_parse_uberblock(s, &ub);

    mb_zfs_blkptr_t bp = {};
    if (mb_is_ok(mb_zfs_parse_blkptr(s, &bp))) {
        if (bp.embedded) {
            uint8_t eb[112];
            size_t elen = 0U;
            (void)mb_zfs_decode_embedded_bp(&bp, eb, &elen);
        }
        (void)mb_zfs_verify_bp_cksum(&bp, s, size >= 32U ? data : nullptr);
    }

    mb_zfs_dnode_t dn = {};
    (void)mb_zfs_parse_dnode(s, &dn);
    mb_zfs_objset_t os = {};
    (void)mb_zfs_parse_objset(s, &os);
    mb_zfs_dsl_dir_t dd = {};
    (void)mb_zfs_parse_dsl_dir(s, &dd);
    mb_zfs_dsl_dataset_t ds = {};
    (void)mb_zfs_parse_dsl_dataset(s, &ds);
    (void)mb_zfs_verify_eck_label(s, 0x4000ULL);

    /* 3. MicroZAP & FatZAP */
    uint64_t zval = 0ULL;
    (void)mb_zfs_mzap_lookup(s, "ROOT", &zval);
    char zname[64];
    bool zeof = false;
    (void)mb_zfs_mzap_iter(s, 0ULL, zname, sizeof(zname), &zval, &zeof);

    mb_zfs_fzap_hdr_t fhdr = {};
    (void)mb_zfs_fzap_parse_hdr(s, &fhdr);
    uint64_t h = mb_zfs_zap_hash(size >= 8U ? (uint64_t)data[0] : 0ULL, "hello");
    (void)mb_zfs_fzap_leaf_lookup(s, h, "hello", 8U, 1U, &zval, nullptr);
    (void)mb_zfs_fzap_leaf_entry_at(s, 0U, zname, sizeof(zname), &zval, &zeof);

    /* 4. System Attributes (SA) & legacy znode */
    uint16_t layout_num = 0U;
    size_t hdrsize = 0U;
    if (mb_is_ok(mb_zfs_sa_hdr_info(s, &layout_num, &hdrsize))) {
        uint64_t reg[MB_ZFS_SA_COUNT];
        for (size_t i = 0U; i < MB_ZFS_SA_COUNT; i++) {
            reg[i] = (uint64_t)i | (8ULL << 24);
        }
        reg[MB_ZFS_SA_SYMLINK] = (uint64_t)MB_ZFS_SA_SYMLINK; /* variable length */
        uint16_t attrs[4] = { MB_ZFS_SA_MODE, MB_ZFS_SA_SIZE, MB_ZFS_SA_SYMLINK, UINT16_MAX };
        uint8_t out_sa[64];
        size_t olen = sizeof(out_sa);
        (void)mb_zfs_sa_extract(s, attrs, 4U, reg, MB_ZFS_SA_SYMLINK, out_sa, &olen);
    }
    mb_zfs_stat_t st = {};
    (void)mb_zfs_parse_legacy_znode(s, &st);

    /* 5. Decompressors (LZ4, LZJB, ZLE, ZSTD) */
    uint8_t out_buf[4096];
    mb_mut_span_t dst = { .ptr = out_buf, .len = sizeof(out_buf) };
    (void)mb_zfs_decompress_lz4(s, dst);
    (void)mb_zfs_decompress_lzjb(s, dst);
    (void)mb_zfs_decompress_zle(s, dst);
    (void)mb_zfs_decompress_zstd(s, dst, &g_zstd_ws);

    /* 6. Checksum algorithms */
    mb_zfs_cksum_t ck = {};
    mb_zfs_fletcher2(s, false, &ck);
    mb_zfs_fletcher4(s, false, &ck);
    mb_zfs_sha256_cksum(s, &ck);
    mb_zfs_sha512_256_cksum(s, &ck);
    mb_zfs_blake3_cksum(s, size >= 32U ? data : nullptr, &ck);

    return 0;
}
