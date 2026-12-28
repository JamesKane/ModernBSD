/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026, James R Kane */
/*
 * libFuzzer harness exercising all M3 Layer 2 on-disk format parsers
 * (GPT/MBR, UFS2 superblock/CG/dinode/dir/SU+J, FAT12/16/32 BPB/dir)
 * under ASan + UBSan.
 */

#include <lib/geom.h>
#include <lib/msdos.h>
#include <lib/ufs.h>
#include <stddef.h>
#include <stdint.h>

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size);

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size == 0U) {
        return 0;
    }
    mb_span_t sp = { data, size };

    /* 1. GPT / MBR parser */
    mb_part_table_t pt = {};
    (void)mb_part_parse(sp, 512U, 1048576ULL, &pt);

    /* 2. UFS2 superblock, cylinder group, dinode, directory, SU+J */
    mb_ufs_sb_t sb = {};
    if (mb_is_ok(mb_ufs_sb_parse(sp, &sb))) {
        mb_ufs_cg_hdr_t cg = {};
        (void)mb_ufs_cg_parse(&sb, sp, &cg);
        mb_ufs2_dinode_t di = {};
        (void)mb_ufs2_dinode_parse(&sb, sp, &di);
    }
    size_t dir_off = 0U;
    mb_ufs_dirent_t de = {};
    while (mb_is_ok(mb_ufs_dir_next(sp, &dir_off, &de))) {
    }
    mb_ufs_jseg_t js = {};
    (void)mb_ufs_suj_parse_seg(sp, &js);
    mb_ufs_jrec_t jr = {};
    (void)mb_ufs_suj_parse_rec(sp, &jr);

    /* 3. FAT12/16/32 BPB & VFAT LFN directory parser */
    mb_msdos_bpb_t bpb = {};
    if (mb_is_ok(mb_msdos_parse_bpb(sp, &bpb))) {
        (void)mb_msdos_fat_get(&bpb, sp, 2U);
    }
    size_t moff = 0U;
    mb_msdos_dirent_t mde = {};
    while (mb_is_ok(mb_msdos_dir_next(sp, &moff, &mde))) {
    }
    return 0;
}
