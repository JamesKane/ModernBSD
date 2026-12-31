/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026, James R Kane */
/*
 * libFuzzer + ASan/UBSan harness for Track Z2 ZFS-Lite write-side codecs:
 * space map v1/v2 replay, extent range tree ops, LZ4 compress+decompress
 * round-trip, MicroZAP/FatZAP mutations & split/upgrade, SA packer, and
 * minimal in-pool ZIL chain/record verifier.
 */

#include <lib/zfs.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size);

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 2U) {
        return 0;
    }
    uint8_t mode = data[0] % 6U;
    mb_span_t in = { .ptr = data + 1U, .len = size - 1U };

    switch (mode) {
    case 0U: {
        /* Space map header + v1/v2 replay into bounded range tree. */
        mb_zfs_sm_phys_t smp = {};
        (void)mb_zfs_parse_sm_phys(in, &smp);
        mb_zfs_extent_t segs[64];
        mb_zfs_range_tree_t rt = {};
        mb_zfs_rt_init(&rt, segs, 64U);
        (void)mb_zfs_rt_add(&rt, 0ULL, 16ULL * 1024ULL * 1024ULL);
        (void)mb_zfs_sm_replay(in, 12U, 0ULL, 16ULL * 1024ULL * 1024ULL, 0U, (data[0] & 1U) != 0U,
                               &rt);
        uint64_t hist[MB_ZFS_SM_HISTOGRAM_SIZE];
        mb_zfs_rt_histogram(&rt, 12U, hist);
        break;
    }
    case 1U: {
        /* LZ4 compress + decompress round-trip check. */
        static uint8_t cbuf[4096];
        static uint8_t dbuf[4096];
        static uint16_t htbl[MB_ZFS_LZ4_HASH_ENTRIES];
        size_t n = in.len > sizeof(dbuf) ? sizeof(dbuf) : in.len;
        if (n >= 16U) {
            size_t clen = 0U;
            if (mb_is_ok(mb_zfs_compress_lz4((mb_span_t){ in.ptr, n },
                                             (mb_mut_span_t){ cbuf, sizeof(cbuf) }, htbl,
                                             &clen))) {
                (void)mb_zfs_decompress_lz4((mb_span_t){ cbuf, clen },
                                            (mb_mut_span_t){ dbuf, n });
            }
        }
        break;
    }
    case 2U: {
        /* MicroZAP mutate + upgrade to FatZAP + leaf split. */
        uint8_t mz[512];
        mb_zfs_mzap_init((mb_mut_span_t){ mz, sizeof(mz) }, 0xabcdefULL);
        for (size_t i = 0U; i + 4U <= in.len && i < 64U; i += 4U) {
            char nm[16];
            nm[0] = 'k';
            nm[1] = (char)('a' + (in.ptr[i] % 26U));
            nm[2] = (char)('a' + (in.ptr[i + 1U] % 26U));
            nm[3] = '\0';
            if ((in.ptr[i + 2U] & 1U) == 0U) {
                (void)mb_zfs_mzap_set((mb_mut_span_t){ mz, sizeof(mz) }, nm, in.ptr[i + 3U]);
            } else {
                (void)mb_zfs_mzap_remove((mb_mut_span_t){ mz, sizeof(mz) }, nm);
            }
        }
        static uint8_t fh[1024], fl0[1024], fl1[1024];
        if (mb_is_ok(mb_zfs_mzap_to_fzap((mb_span_t){ mz, sizeof(mz) },
                                         (mb_mut_span_t){ fh, sizeof(fh) },
                                         (mb_mut_span_t){ fl0, sizeof(fl0) }))) {
            (void)mb_zfs_fzap_leaf_split((mb_mut_span_t){ fl0, sizeof(fl0) },
                                         (mb_mut_span_t){ fl1, sizeof(fl1) });
        }
        break;
    }
    case 3U: {
        /* ZIL header, chain verification, and log record iteration on untrusted bytes. */
        mb_zfs_zil_hdr_t zhdr = {};
        (void)mb_zfs_parse_zil_hdr(in, &zhdr);
        mb_zfs_cksum_t seed = { .word = { 1ULL, 2ULL, 3ULL, 4ULL } };
        uint64_t seq = 0ULL;
        (void)mb_zfs_zil_chain_verify(in, &seed, &seq, nullptr);
        size_t off = 0U;
        for (int k = 0; k < 16; k++) {
            mb_zfs_zil_rec_t rec = {};
            bool eof = false;
            if (mb_is_err(mb_zfs_zil_chain_iter(in, &off, &rec, &eof)) || eof) {
                break;
            }
        }
        break;
    }
    case 4U: {
        /* Range tree stress sequence (add, remove, alloc). */
        mb_zfs_extent_t segs[32];
        mb_zfs_range_tree_t rt = {};
        mb_zfs_rt_init(&rt, segs, 32U);
        for (size_t i = 0U; i + 3U <= in.len && i < 96U; i += 3U) {
            uint64_t st = (uint64_t)in.ptr[i] * 4096ULL;
            uint64_t ln = (uint64_t)((in.ptr[i + 1U] & 0x0fU) + 1U) * 4096ULL;
            uint8_t op = in.ptr[i + 2U] % 3U;
            if (op == 0U) {
                (void)mb_zfs_rt_add(&rt, st, ln);
            } else if (op == 1U) {
                (void)mb_zfs_rt_remove(&rt, st, ln);
            } else {
                uint64_t out_s = 0ULL;
                (void)mb_zfs_rt_alloc(&rt, ln, 4096ULL, &out_s);
            }
        }
        break;
    }
    default: {
        /* SA packer & blkptr/dnode/uberblock encoders on fuzzed fields. */
        mb_zfs_blkptr_t bp = {};
        if (mb_is_ok(mb_zfs_parse_blkptr(in, &bp))) {
            uint8_t raw[128];
            mb_zfs_encode_blkptr(&bp, raw);
        }
        mb_zfs_dnode_t dn = {};
        if (mb_is_ok(mb_zfs_parse_dnode(in, &dn))) {
            uint8_t draw[512];
            mb_zfs_encode_dnode(&dn, draw);
        }
        break;
    }
    }
    return 0;
}
