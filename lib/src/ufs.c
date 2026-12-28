/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026, James R Kane */
/*
 * Pure C23 FreeBSD 16 UFS2 format, CRC32C check-hash, cylinder-group,
 * directory, and SU+J journal parser/mutator (docs/lld/ufs.md).
 * Zero raw-boundary lines; fuzzed on host with libFuzzer + ASan/UBSan.
 */

#include <lib/ufs.h>
#include <mb/mem.h>

static uint16_t rd16(const uint8_t *MB_NONNULL p) {
    return (uint16_t)((uint32_t)p[0] | ((uint32_t)p[1] << 8));
}
static uint32_t rd32(const uint8_t *MB_NONNULL p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}
static uint64_t rd64(const uint8_t *MB_NONNULL p) {
    return (uint64_t)rd32(p) | ((uint64_t)rd32(p + 4U) << 32);
}
static void wr16(uint8_t *MB_NONNULL p, uint16_t v) {
    p[0] = (uint8_t)(v & 0xffU);
    p[1] = (uint8_t)((v >> 8) & 0xffU);
}
static void wr32(uint8_t *MB_NONNULL p, uint32_t v) {
    p[0] = (uint8_t)(v & 0xffU);
    p[1] = (uint8_t)((v >> 8) & 0xffU);
    p[2] = (uint8_t)((v >> 16) & 0xffU);
    p[3] = (uint8_t)((v >> 24) & 0xffU);
}
static void wr64(uint8_t *MB_NONNULL p, uint64_t v) {
    wr32(p, (uint32_t)(v & 0xffffffffULL));
    wr32(p + 4U, (uint32_t)(v >> 32));
}

/* Castagnoli reflected CRC32C (0x82f63b78), matching FreeBSD calculate_crc32c(). */
uint32_t mb_crc32c_raw(uint32_t init, const uint8_t *MB_NONNULL data, size_t len) {
    uint32_t crc = init;
    for (size_t i = 0U; i < len; i++) {
        crc ^= data[i];
        for (uint32_t b = 0U; b < 8U; b++) {
            uint32_t mask = (crc & 1U) != 0U ? 0x82f63b78U : 0U;
            crc = (crc >> 1) ^ mask;
        }
    }
    return crc;
}

uint32_t mb_ufs_sb_calc_ckhash(const uint8_t *MB_NONNULL raw, size_t sbsize) {
    if (sbsize < MB_UFS_SBLOCK_STRUCT_SIZE || sbsize > MB_UFS_SBLOCK_SIZE) {
        return 0U;
    }
    /* Compute CRC32C over [0..sbsize) with fs_ckhash (bytes 1304..1307) treated as 0. */
    uint32_t crc = mb_crc32c_raw(0xffffffffU, raw, 1304U);
    static const uint8_t zeros[4] = { 0U, 0U, 0U, 0U };
    crc = mb_crc32c_raw(crc, zeros, 4U);
    crc = mb_crc32c_raw(crc, raw + 1308U, sbsize - 1308U);
    return crc;
}

mb_errno_t mb_ufs_sb_parse(mb_span_t raw, mb_ufs_sb_t *MB_NONNULL out) {
    memset(out, 0, sizeof(*out));
    if (raw.ptr == nullptr || raw.len < MB_UFS_SBLOCK_STRUCT_SIZE) {
        return MB_EINVAL;
    }
    uint32_t magic = rd32(raw.ptr + 1372U);
    if (magic != MB_UFS2_MAGIC) {
        return MB_ENOENT;
    }
    out->magic = magic;
    out->sblkno = (int32_t)rd32(raw.ptr + 8U);
    out->cblkno = (int32_t)rd32(raw.ptr + 12U);
    out->iblkno = (int32_t)rd32(raw.ptr + 16U);
    out->dblkno = (int32_t)rd32(raw.ptr + 20U);
    out->ncg = rd32(raw.ptr + 44U);
    out->bsize = (int32_t)rd32(raw.ptr + 48U);
    out->fsize = (int32_t)rd32(raw.ptr + 52U);
    out->frag = (int32_t)rd32(raw.ptr + 56U);
    out->bshift = (int32_t)rd32(raw.ptr + 80U);
    out->fshift = (int32_t)rd32(raw.ptr + 84U);
    out->fragshift = (int32_t)rd32(raw.ptr + 96U);
    out->fsbtodb = (int32_t)rd32(raw.ptr + 100U);
    out->sbsize = (int32_t)rd32(raw.ptr + 104U);
    out->nindir = (int32_t)rd32(raw.ptr + 116U);
    out->inopb = rd32(raw.ptr + 120U);
    out->cssize = (int32_t)rd32(raw.ptr + 156U);
    out->cgsize = (int32_t)rd32(raw.ptr + 160U);
    out->ipg = rd32(raw.ptr + 184U);
    out->fpg = (int32_t)rd32(raw.ptr + 188U);
    out->fmod = (int8_t)raw.ptr[208];
    out->clean = (int8_t)raw.ptr[209];
    out->ronly = (int8_t)raw.ptr[210];
    out->old_flags = raw.ptr[211];
    memcpy(out->volname, raw.ptr + 680U, 31U);
    out->volname[31] = '\0';
    out->unrefs = (int64_t)rd64(raw.ptr + 864U);
    out->metaspace = (int64_t)rd64(raw.ptr + 880U);
    out->sblockloc = (int64_t)rd64(raw.ptr + 1000U);
    out->cstotal.cs_ndir = (int64_t)rd64(raw.ptr + 1008U);
    out->cstotal.cs_nbfree = (int64_t)rd64(raw.ptr + 1016U);
    out->cstotal.cs_nifree = (int64_t)rd64(raw.ptr + 1024U);
    out->cstotal.cs_nffree = (int64_t)rd64(raw.ptr + 1032U);
    out->cstotal.cs_numclusters = (int64_t)rd64(raw.ptr + 1040U);
    out->time = (int64_t)rd64(raw.ptr + 1072U);
    out->size = (int64_t)rd64(raw.ptr + 1080U);
    out->dsize = (int64_t)rd64(raw.ptr + 1088U);
    out->csaddr = (int64_t)rd64(raw.ptr + 1096U);
    out->mtime = (int64_t)rd64(raw.ptr + 1208U);
    out->sujfree = (int32_t)rd32(raw.ptr + 1216U);
    out->ckhash = rd32(raw.ptr + 1304U);
    out->metackhash = rd32(raw.ptr + 1308U);
    out->flags = rd32(raw.ptr + 1312U);
    out->contigsumsize = (int32_t)rd32(raw.ptr + 1316U);
    out->maxsymlinklen = (int32_t)rd32(raw.ptr + 1320U);
    out->maxfilesize = rd64(raw.ptr + 1328U);
    out->state = (int32_t)rd32(raw.ptr + 1352U);

    if (out->bsize < 4096 || out->bsize > 65536 || (out->bsize & (out->bsize - 1)) != 0) {
        return MB_EINVAL;
    }
    if (out->fsize < 512 || out->fsize > out->bsize || (out->fsize & (out->fsize - 1)) != 0) {
        return MB_EINVAL;
    }
    if (out->frag < 1 || out->frag > 8 || out->fsize * out->frag != out->bsize) {
        return MB_EINVAL;
    }
    if (out->sbsize < (int32_t)MB_UFS_SBLOCK_STRUCT_SIZE ||
        out->sbsize > (int32_t)MB_UFS_SBLOCK_SIZE || (size_t)out->sbsize > raw.len) {
        return MB_EINVAL;
    }
    if (out->ncg == 0U || out->ipg == 0U || out->fpg <= 0 || out->inopb == 0U ||
        out->nindir <= 0 || out->cgsize <= 0 || out->cgsize > out->bsize) {
        return MB_EINVAL;
    }
    if (out->size <= 0 || out->dblkno <= out->iblkno || out->iblkno <= out->cblkno ||
        out->cblkno < 0 || out->dblkno >= out->fpg) {
        return MB_EINVAL;
    }
    if (out->inopb != (uint32_t)(out->bsize / (int32_t)MB_UFS2_DINODE_SIZE)) {
        return MB_EINVAL;
    }
    if (out->nindir != out->bsize / 8) {
        return MB_EINVAL;
    }
    if (out->csaddr < 0 || out->cssize < 0) {
        return MB_EINVAL;
    }
    if ((out->flags & MB_UFS_FLAG_METACKHASH) != 0U &&
        (out->metackhash & MB_UFS_CK_SUPERBLOCK) != 0U) {
        uint32_t calc = mb_ufs_sb_calc_ckhash(raw.ptr, (size_t)out->sbsize);
        if (calc != out->ckhash) {
            return MB_EINVAL;
        }
    }
    return MB_OK;
}

void mb_ufs_sb_encode(const mb_ufs_sb_t *MB_NONNULL sb, uint8_t *MB_NONNULL raw, size_t raw_len) {
    if (raw_len < (size_t)sb->sbsize || sb->sbsize < (int32_t)MB_UFS_SBLOCK_STRUCT_SIZE) {
        return;
    }
    /* Clear in-core pointer fields before writing (matches FreeBSD ffs_sbput). */
    wr64(raw + 848U, 0ULL);
    raw[208] = (uint8_t)sb->fmod;
    raw[209] = (uint8_t)sb->clean;
    raw[210] = (uint8_t)sb->ronly;
    wr64(raw + 864U, (uint64_t)sb->unrefs);
    wr64(raw + 1008U, (uint64_t)sb->cstotal.cs_ndir);
    wr64(raw + 1016U, (uint64_t)sb->cstotal.cs_nbfree);
    wr64(raw + 1024U, (uint64_t)sb->cstotal.cs_nifree);
    wr64(raw + 1032U, (uint64_t)sb->cstotal.cs_nffree);
    wr64(raw + 1040U, (uint64_t)sb->cstotal.cs_numclusters);
    wr64(raw + 1072U, (uint64_t)sb->time);
    wr64(raw + 1208U, (uint64_t)sb->mtime);
    wr32(raw + 1216U, (uint32_t)sb->sujfree);
    wr32(raw + 1308U, sb->metackhash);
    wr32(raw + 1312U, sb->flags);
    wr32(raw + 1352U, (uint32_t)sb->state);
    if ((sb->flags & MB_UFS_FLAG_METACKHASH) != 0U &&
        (sb->metackhash & MB_UFS_CK_SUPERBLOCK) != 0U) {
        uint32_t ck = mb_ufs_sb_calc_ckhash(raw, (size_t)sb->sbsize);
        wr32(raw + 1304U, ck);
    }
}

mb_errno_t mb_ufs_cg_parse(const mb_ufs_sb_t *MB_NONNULL sb, mb_span_t raw,
                           mb_ufs_cg_hdr_t *MB_NONNULL out) {
    memset(out, 0, sizeof(*out));
    if (raw.ptr == nullptr || raw.len < 168U || (size_t)sb->cgsize > raw.len) {
        return MB_EINVAL;
    }
    if (rd32(raw.ptr + 4U) != MB_UFS_CG_MAGIC) {
        return MB_EINVAL;
    }
    out->cgx = rd32(raw.ptr + 12U);
    out->ndblk = rd32(raw.ptr + 20U);
    out->cs.cs_ndir = (int32_t)rd32(raw.ptr + 24U);
    out->cs.cs_nbfree = (int32_t)rd32(raw.ptr + 28U);
    out->cs.cs_nifree = (int32_t)rd32(raw.ptr + 32U);
    out->cs.cs_nffree = (int32_t)rd32(raw.ptr + 36U);
    out->rotor = rd32(raw.ptr + 40U);
    out->frotor = rd32(raw.ptr + 44U);
    out->irotor = rd32(raw.ptr + 48U);
    for (size_t i = 0U; i < 8U; i++) {
        out->frsum[i] = rd32(raw.ptr + 52U + i * 4U);
    }
    out->iusedoff = rd32(raw.ptr + 92U);
    out->freeoff = rd32(raw.ptr + 96U);
    out->nextfreeoff = rd32(raw.ptr + 100U);
    out->clustersumoff = rd32(raw.ptr + 104U);
    out->clusteroff = rd32(raw.ptr + 108U);
    out->nclusterblks = rd32(raw.ptr + 112U);
    out->niblk = rd32(raw.ptr + 116U);
    out->initediblk = rd32(raw.ptr + 120U);
    out->unrefs = rd32(raw.ptr + 124U);
    out->ckhash = rd32(raw.ptr + 132U);
    out->time = (int64_t)rd64(raw.ptr + 136U);

    size_t iused_bytes = ((size_t)sb->ipg + 7U) / 8U;
    size_t free_bytes = ((size_t)sb->fpg + 7U) / 8U;
    if (out->cgx >= sb->ncg || out->iusedoff < 168U || out->freeoff < 168U ||
        out->iusedoff + iused_bytes > (size_t)sb->cgsize ||
        out->freeoff + free_bytes > (size_t)sb->cgsize) {
        return MB_EINVAL;
    }
    if ((sb->flags & MB_UFS_FLAG_METACKHASH) != 0U &&
        (sb->metackhash & MB_UFS_CK_CYLGRP) != 0U) {
        uint32_t crc = mb_crc32c_raw(0xffffffffU, raw.ptr, 132U);
        static const uint8_t z[4] = { 0U, 0U, 0U, 0U };
        crc = mb_crc32c_raw(crc, z, 4U);
        crc = mb_crc32c_raw(crc, raw.ptr + 136U, (size_t)sb->cgsize - 136U);
        if (crc != out->ckhash) {
            return MB_EINVAL;
        }
    }
    return MB_OK;
}

void mb_ufs_cg_encode_hdr(const mb_ufs_sb_t *MB_NONNULL sb, const mb_ufs_cg_hdr_t *MB_NONNULL hdr,
                          uint8_t *MB_NONNULL raw, size_t raw_len) {
    if (raw_len < (size_t)sb->cgsize || sb->cgsize < 168) {
        return;
    }
    wr32(raw + 24U, (uint32_t)hdr->cs.cs_ndir);
    wr32(raw + 28U, (uint32_t)hdr->cs.cs_nbfree);
    wr32(raw + 32U, (uint32_t)hdr->cs.cs_nifree);
    wr32(raw + 36U, (uint32_t)hdr->cs.cs_nffree);
    wr32(raw + 40U, hdr->rotor);
    wr32(raw + 44U, hdr->frotor);
    wr32(raw + 48U, hdr->irotor);
    for (size_t i = 0U; i < 8U; i++) {
        wr32(raw + 52U + i * 4U, hdr->frsum[i]);
    }
    wr32(raw + 120U, hdr->initediblk);
    wr32(raw + 124U, hdr->unrefs);
    wr64(raw + 136U, (uint64_t)hdr->time);
    mb_ufs_cg_update_ckhash(sb, raw, raw_len);
}

void mb_ufs_cg_update_ckhash(const mb_ufs_sb_t *MB_NONNULL sb, uint8_t *MB_NONNULL raw,
                             size_t raw_len) {
    if (raw_len < (size_t)sb->cgsize || sb->cgsize < 168) {
        return;
    }
    if ((sb->flags & MB_UFS_FLAG_METACKHASH) != 0U &&
        (sb->metackhash & MB_UFS_CK_CYLGRP) != 0U) {
        wr32(raw + 132U, 0U);
        uint32_t crc = mb_crc32c_raw(0xffffffffU, raw, (size_t)sb->cgsize);
        wr32(raw + 132U, crc);
    }
}

static void cg_recompute_block_summaries(const mb_ufs_sb_t *MB_NONNULL sb,
                                         mb_ufs_cg_hdr_t *MB_NONNULL hdr, uint8_t *MB_NONNULL raw,
                                         size_t raw_len) {
    uint8_t *blksfree = raw + hdr->freeoff;
    uint32_t frag = (uint32_t)sb->frag;
    uint32_t total_frags = hdr->ndblk;
    uint32_t total_blks = total_frags / frag;

    int32_t nbfree = 0;
    int32_t nffree = 0;
    for (size_t i = 0U; i < 8U; i++) {
        hdr->frsum[i] = 0U;
    }

    bool has_clusters = (sb->contigsumsize > 0 && hdr->clusteroff >= 168U &&
                         hdr->clustersumoff >= 168U && hdr->nclusterblks > 0U &&
                         hdr->clusteroff + ((size_t)hdr->nclusterblks + 7U) / 8U <= raw_len &&
                         hdr->clustersumoff + ((size_t)sb->contigsumsize + 1U) * 4U <= raw_len);
    uint8_t *clfree = has_clusters ? (raw + hdr->clusteroff) : nullptr;
    if (has_clusters) {
        memset(clfree, 0, ((size_t)hdr->nclusterblks + 7U) / 8U);
        /*
         * FreeBSD's cg_clustersum[] is 1-indexed (indices 1..fs_contigsumsize):
         * newfs/makefs intentionally sets cg_clustersumoff = end_of_blksfree - 4
         * so index 0 overlaps the last 4 bytes of cg_blksfree! Never zero +0..+3.
         */
        memset(raw + hdr->clustersumoff + 4U, 0, (size_t)sb->contigsumsize * 4U);
    }

    uint32_t run = 0U;
    for (uint32_t blk = 0U; blk < total_blks; blk++) {
        uint32_t base = blk * frag;
        bool all_free = true;
        for (uint32_t f = 0U; f < frag; f++) {
            uint32_t bit = base + f;
            if ((blksfree[bit / 8U] & (uint8_t)(1U << (bit % 8U))) == 0U) {
                all_free = false;
                break;
            }
        }
        if (all_free) {
            nbfree++;
            if (has_clusters && blk < hdr->nclusterblks) {
                clfree[blk / 8U] |= (uint8_t)(1U << (blk % 8U));
                run++;
            }
        } else {
            if (has_clusters && run > 0U) {
                uint32_t idx = run > (uint32_t)sb->contigsumsize ? (uint32_t)sb->contigsumsize : run;
                uint32_t cur = rd32(raw + hdr->clustersumoff + (size_t)idx * 4U);
                wr32(raw + hdr->clustersumoff + (size_t)idx * 4U, cur + 1U);
                run = 0U;
            }
            /* Count individual contiguous free-frag runs inside partial block. */
            uint32_t frun = 0U;
            for (uint32_t f = 0U; f < frag; f++) {
                uint32_t bit = base + f;
                bool is_f = (blksfree[bit / 8U] & (uint8_t)(1U << (bit % 8U))) != 0U;
                if (is_f) {
                    frun++;
                    nffree++;
                } else if (frun > 0U) {
                    hdr->frsum[frun]++;
                    frun = 0U;
                }
            }
            if (frun > 0U) {
                hdr->frsum[frun]++;
            }
        }
    }
    if (has_clusters && run > 0U) {
        uint32_t idx = run > (uint32_t)sb->contigsumsize ? (uint32_t)sb->contigsumsize : run;
        uint32_t cur = rd32(raw + hdr->clustersumoff + (size_t)idx * 4U);
        wr32(raw + hdr->clustersumoff + (size_t)idx * 4U, cur + 1U);
    }

    /* Count any leftover fragments in a trailing partial block at the end of the CG. */
    uint32_t rem_start = total_blks * frag;
    if (rem_start < total_frags) {
        uint32_t frun = 0U;
        for (uint32_t bit = rem_start; bit < total_frags; bit++) {
            bool is_f = (blksfree[bit / 8U] & (uint8_t)(1U << (bit % 8U))) != 0U;
            if (is_f) {
                frun++;
                nffree++;
            } else if (frun > 0U) {
                hdr->frsum[frun]++;
                frun = 0U;
            }
        }
        if (frun > 0U) {
            hdr->frsum[frun]++;
        }
    }

    hdr->cs.cs_nbfree = nbfree;
    hdr->cs.cs_nffree = nffree;
}

bool mb_ufs_cg_alloc_inode(const mb_ufs_sb_t *MB_NONNULL sb, mb_ufs_cg_hdr_t *MB_NONNULL hdr,
                           uint8_t *MB_NONNULL raw, size_t raw_len, bool is_dir,
                           uint32_t *MB_NONNULL out_ino, bool *MB_NONNULL out_needs_zero_iblk) {
    if (hdr->cs.cs_nifree <= 0 || raw_len < (size_t)sb->cgsize) {
        return false;
    }
    uint8_t *inosused = raw + hdr->iusedoff;
    uint32_t start = (hdr->cgx == 0U) ? 3U : 0U; /* inodes 0,1,2 reserved in cg 0 */
    for (uint32_t i = start; i < sb->ipg; i++) {
        uint8_t mask = (uint8_t)(1U << (i % 8U));
        if ((inosused[i / 8U] & mask) == 0U) {
            inosused[i / 8U] |= mask;
            hdr->cs.cs_nifree--;
            if (is_dir) {
                hdr->cs.cs_ndir++;
            }
            hdr->irotor = i;
            bool need_zero = false;
            if (i >= hdr->initediblk) {
                uint32_t next_init = ((i / sb->inopb) + 1U) * sb->inopb;
                if (next_init > sb->ipg) {
                    next_init = sb->ipg;
                }
                hdr->initediblk = next_init;
                need_zero = true;
            }
            *out_needs_zero_iblk = need_zero;
            *out_ino = hdr->cgx * sb->ipg + i;
            mb_ufs_cg_encode_hdr(sb, hdr, raw, raw_len);
            return true;
        }
    }
    return false;
}

bool mb_ufs_cg_free_inode(const mb_ufs_sb_t *MB_NONNULL sb, mb_ufs_cg_hdr_t *MB_NONNULL hdr,
                          uint8_t *MB_NONNULL raw, size_t raw_len, uint32_t ino, bool is_dir) {
    if (raw_len < (size_t)sb->cgsize || ino / sb->ipg != hdr->cgx) {
        return false;
    }
    uint32_t local = ino % sb->ipg;
    if (hdr->cgx == 0U && local < 3U) {
        return false;
    }
    uint8_t *inosused = raw + hdr->iusedoff;
    uint8_t mask = (uint8_t)(1U << (local % 8U));
    if ((inosused[local / 8U] & mask) == 0U) {
        return false;
    }
    inosused[local / 8U] &= (uint8_t)~mask;
    hdr->cs.cs_nifree++;
    if (is_dir && hdr->cs.cs_ndir > 0) {
        hdr->cs.cs_ndir--;
    }
    mb_ufs_cg_encode_hdr(sb, hdr, raw, raw_len);
    return true;
}

bool mb_ufs_cg_alloc_block(const mb_ufs_sb_t *MB_NONNULL sb, mb_ufs_cg_hdr_t *MB_NONNULL hdr,
                           uint8_t *MB_NONNULL raw, size_t raw_len, int64_t *MB_NONNULL out_fsb) {
    if (hdr->cs.cs_nbfree <= 0 || raw_len < (size_t)sb->cgsize) {
        return false;
    }
    uint8_t *blksfree = raw + hdr->freeoff;
    uint32_t frag = (uint32_t)sb->frag;
    uint32_t min_blk = (uint32_t)(sb->dblkno + (int32_t)frag - 1) / frag;
    uint32_t max_blk = hdr->ndblk / frag;
    for (uint32_t blk = min_blk; blk < max_blk; blk++) {
        uint32_t base = blk * frag;
        bool ok = true;
        for (uint32_t f = 0U; f < frag; f++) {
            uint32_t bit = base + f;
            if ((blksfree[bit / 8U] & (uint8_t)(1U << (bit % 8U))) == 0U) {
                ok = false;
                break;
            }
        }
        if (ok) {
            for (uint32_t f = 0U; f < frag; f++) {
                uint32_t bit = base + f;
                blksfree[bit / 8U] &= (uint8_t)~(1U << (bit % 8U));
            }
            hdr->rotor = base;
            cg_recompute_block_summaries(sb, hdr, raw, raw_len);
            mb_ufs_cg_encode_hdr(sb, hdr, raw, raw_len);
            *out_fsb = mb_ufs_cg_base(sb, hdr->cgx) + (int64_t)base;
            return true;
        }
    }
    return false;
}

bool mb_ufs_cg_alloc_frags(const mb_ufs_sb_t *MB_NONNULL sb, mb_ufs_cg_hdr_t *MB_NONNULL hdr,
                           uint8_t *MB_NONNULL raw, size_t raw_len, uint32_t nfrags,
                           int64_t *MB_NONNULL out_fsb) {
    uint32_t frag = (uint32_t)sb->frag;
    if (raw_len < (size_t)sb->cgsize || nfrags == 0U || nfrags > frag) {
        return false;
    }
    if (nfrags == frag) {
        return mb_ufs_cg_alloc_block(sb, hdr, raw, raw_len, out_fsb);
    }

    uint8_t *blksfree = raw + hdr->freeoff;
    uint32_t min_blk = (uint32_t)(sb->dblkno + (int32_t)frag - 1) / frag;
    uint32_t max_blk = hdr->ndblk / frag;

    /* Pass 1: reuse free fragments inside an already-partially-allocated block. */
    if (hdr->cs.cs_nffree >= (int32_t)nfrags) {
        for (uint32_t blk = min_blk; blk < max_blk; blk++) {
            uint32_t base = blk * frag;
            uint32_t free_in_blk = 0U;
            for (uint32_t f = 0U; f < frag; f++) {
                uint32_t bit = base + f;
                if ((blksfree[bit / 8U] & (uint8_t)(1U << (bit % 8U))) != 0U) {
                    free_in_blk++;
                }
            }
            if (free_in_blk == 0U || free_in_blk == frag || free_in_blk < nfrags) {
                continue;
            }
            uint32_t run = 0U;
            for (uint32_t f = 0U; f < frag; f++) {
                uint32_t bit = base + f;
                if ((blksfree[bit / 8U] & (uint8_t)(1U << (bit % 8U))) != 0U) {
                    run++;
                    if (run == nfrags) {
                        uint32_t start = base + f + 1U - nfrags;
                        for (uint32_t k = 0U; k < nfrags; k++) {
                            uint32_t b = start + k;
                            blksfree[b / 8U] &= (uint8_t)~(1U << (b % 8U));
                        }
                        hdr->rotor = start;
                        cg_recompute_block_summaries(sb, hdr, raw, raw_len);
                        mb_ufs_cg_encode_hdr(sb, hdr, raw, raw_len);
                        *out_fsb = mb_ufs_cg_base(sb, hdr->cgx) + (int64_t)start;
                        return true;
                    }
                } else {
                    run = 0U;
                }
            }
        }
    }

    /* Pass 2: split a free full block, keeping the remaining (frag - nfrags) tail frags free. */
    if (hdr->cs.cs_nbfree <= 0) {
        return false;
    }
    for (uint32_t blk = min_blk; blk < max_blk; blk++) {
        uint32_t base = blk * frag;
        bool all_free = true;
        for (uint32_t f = 0U; f < frag; f++) {
            uint32_t bit = base + f;
            if ((blksfree[bit / 8U] & (uint8_t)(1U << (bit % 8U))) == 0U) {
                all_free = false;
                break;
            }
        }
        if (all_free) {
            for (uint32_t f = 0U; f < nfrags; f++) {
                uint32_t bit = base + f;
                blksfree[bit / 8U] &= (uint8_t)~(1U << (bit % 8U));
            }
            hdr->rotor = base;
            cg_recompute_block_summaries(sb, hdr, raw, raw_len);
            mb_ufs_cg_encode_hdr(sb, hdr, raw, raw_len);
            *out_fsb = mb_ufs_cg_base(sb, hdr->cgx) + (int64_t)base;
            return true;
        }
    }
    return false;
}

bool mb_ufs_cg_free_frags(const mb_ufs_sb_t *MB_NONNULL sb, mb_ufs_cg_hdr_t *MB_NONNULL hdr,
                          uint8_t *MB_NONNULL raw, size_t raw_len, int64_t fsb, uint32_t nfrags) {
    if (raw_len < (size_t)sb->cgsize || fsb < 0 || nfrags == 0U || nfrags > (uint32_t)sb->frag) {
        return false;
    }
    uint32_t cg = (uint32_t)(fsb / sb->fpg);
    if (cg != hdr->cgx) {
        return false;
    }
    uint32_t local = (uint32_t)(fsb % sb->fpg);
    if (local < (uint32_t)sb->dblkno || local + nfrags > hdr->ndblk) {
        return false;
    }
    uint8_t *blksfree = raw + hdr->freeoff;
    for (uint32_t f = 0U; f < nfrags; f++) {
        uint32_t bit = local + f;
        blksfree[bit / 8U] |= (uint8_t)(1U << (bit % 8U));
    }
    cg_recompute_block_summaries(sb, hdr, raw, raw_len);
    mb_ufs_cg_encode_hdr(sb, hdr, raw, raw_len);
    return true;
}

mb_errno_t mb_ufs2_dinode_parse(const mb_ufs_sb_t *MB_NONNULL sb, mb_span_t raw,
                                mb_ufs2_dinode_t *MB_NONNULL out) {
    memset(out, 0, sizeof(*out));
    if (raw.ptr == nullptr || raw.len < MB_UFS2_DINODE_SIZE) {
        return MB_EINVAL;
    }
    out->mode = rd16(raw.ptr + 0U);
    out->nlink = rd16(raw.ptr + 2U);
    out->uid = rd32(raw.ptr + 4U);
    out->gid = rd32(raw.ptr + 8U);
    out->blksize = rd32(raw.ptr + 12U);
    out->size = rd64(raw.ptr + 16U);
    out->blocks = rd64(raw.ptr + 24U);
    out->atime = (int64_t)rd64(raw.ptr + 32U);
    out->mtime = (int64_t)rd64(raw.ptr + 40U);
    out->ctime = (int64_t)rd64(raw.ptr + 48U);
    out->birthtime = (int64_t)rd64(raw.ptr + 56U);
    out->mtimensec = (int32_t)rd32(raw.ptr + 64U);
    out->atimensec = (int32_t)rd32(raw.ptr + 68U);
    out->ctimensec = (int32_t)rd32(raw.ptr + 72U);
    out->birthnsec = (int32_t)rd32(raw.ptr + 76U);
    out->gen = rd32(raw.ptr + 80U);
    out->kernflags = rd32(raw.ptr + 84U);
    out->flags = rd32(raw.ptr + 88U);
    out->extsize = rd32(raw.ptr + 92U);
    out->extb[0] = (int64_t)rd64(raw.ptr + 96U);
    out->extb[1] = (int64_t)rd64(raw.ptr + 104U);
    for (size_t i = 0U; i < MB_UFS_NDADDR; i++) {
        out->db[i] = (int64_t)rd64(raw.ptr + 112U + i * 8U);
    }
    for (size_t i = 0U; i < MB_UFS_NIADDR; i++) {
        out->ib[i] = (int64_t)rd64(raw.ptr + 208U + i * 8U);
    }
    memcpy(out->shortlink, raw.ptr + 112U, sizeof(out->shortlink));
    out->modrev = rd64(raw.ptr + 232U);
    out->freelink = rd32(raw.ptr + 240U);
    out->ckhash = rd32(raw.ptr + 244U);

    if ((sb->flags & MB_UFS_FLAG_METACKHASH) != 0U &&
        (sb->metackhash & MB_UFS_CK_INODE) != 0U && out->mode != 0U) {
        uint32_t crc = mb_crc32c_raw(0xffffffffU, raw.ptr, 244U);
        static const uint8_t z[4] = { 0U, 0U, 0U, 0U };
        crc = mb_crc32c_raw(crc, z, 4U);
        crc = mb_crc32c_raw(crc, raw.ptr + 248U, 8U);
        if (crc != out->ckhash) {
            return MB_EINVAL;
        }
    }
    return MB_OK;
}

void mb_ufs2_dinode_encode(const mb_ufs_sb_t *MB_NONNULL sb,
                           const mb_ufs2_dinode_t *MB_NONNULL ino, uint8_t *MB_NONNULL raw,
                           size_t raw_len) {
    if (raw_len < MB_UFS2_DINODE_SIZE) {
        return;
    }
    memset(raw, 0, MB_UFS2_DINODE_SIZE);
    wr16(raw + 0U, ino->mode);
    wr16(raw + 2U, ino->nlink);
    wr32(raw + 4U, ino->uid);
    wr32(raw + 8U, ino->gid);
    wr32(raw + 12U, ino->blksize);
    wr64(raw + 16U, ino->size);
    wr64(raw + 24U, ino->blocks);
    wr64(raw + 32U, (uint64_t)ino->atime);
    wr64(raw + 40U, (uint64_t)ino->mtime);
    wr64(raw + 48U, (uint64_t)ino->ctime);
    wr64(raw + 56U, (uint64_t)ino->birthtime);
    wr32(raw + 64U, (uint32_t)ino->mtimensec);
    wr32(raw + 68U, (uint32_t)ino->atimensec);
    wr32(raw + 72U, (uint32_t)ino->ctimensec);
    wr32(raw + 76U, (uint32_t)ino->birthnsec);
    wr32(raw + 80U, ino->gen);
    wr32(raw + 84U, ino->kernflags);
    wr32(raw + 88U, ino->flags);
    wr32(raw + 92U, ino->extsize);
    wr64(raw + 96U, (uint64_t)ino->extb[0]);
    wr64(raw + 104U, (uint64_t)ino->extb[1]);
    if ((ino->mode & 0170000U) == 0120000U && ino->blocks == 0U &&
        ino->size <= (uint64_t)sb->maxsymlinklen && ino->size <= sizeof(ino->shortlink)) {
        memcpy(raw + 112U, ino->shortlink, (size_t)ino->size);
    } else {
        for (size_t i = 0U; i < MB_UFS_NDADDR; i++) {
            wr64(raw + 112U + i * 8U, (uint64_t)ino->db[i]);
        }
        for (size_t i = 0U; i < MB_UFS_NIADDR; i++) {
            wr64(raw + 208U + i * 8U, (uint64_t)ino->ib[i]);
        }
    }
    wr64(raw + 232U, ino->modrev);
    wr32(raw + 240U, ino->freelink);
    if ((sb->flags & MB_UFS_FLAG_METACKHASH) != 0U &&
        (sb->metackhash & MB_UFS_CK_INODE) != 0U) {
        wr32(raw + 244U, 0U);
        uint32_t ck = mb_crc32c_raw(0xffffffffU, raw, MB_UFS2_DINODE_SIZE);
        wr32(raw + 244U, ck);
    }
}

static size_t ufs_direct_min_size(size_t namlen) {
    return (8U + namlen + 1U + 3U) & ~(size_t)3U;
}

mb_errno_t mb_ufs_dir_next(mb_span_t dir_data, size_t *MB_NONNULL io_offset,
                           mb_ufs_dirent_t *MB_NONNULL out) {
    if (dir_data.ptr == nullptr) {
        return MB_EINVAL;
    }
    size_t off = *io_offset;
    while (off + 8U <= dir_data.len) {
        size_t chunk_end = ((off / MB_UFS_DIRBLKSIZ) + 1U) * MB_UFS_DIRBLKSIZ;
        if (chunk_end > dir_data.len) {
            chunk_end = dir_data.len;
        }
        const uint8_t *p = dir_data.ptr + off;
        uint32_t ino = rd32(p + 0U);
        uint16_t reclen = rd16(p + 4U);
        uint8_t dtype = p[6];
        uint8_t namlen = p[7];
        if (reclen < 8U || (reclen & 3U) != 0U || off + reclen > chunk_end) {
            return MB_EINVAL;
        }
        off += reclen;
        if (ino == 0U) {
            continue;
        }
        if (8U + (size_t)namlen > (size_t)reclen) {
            return MB_EINVAL;
        }
        out->ino = ino;
        out->reclen = reclen;
        out->type = dtype;
        out->namlen = namlen;
        memcpy(out->name, p + 8U, namlen);
        out->name[namlen] = '\0';
        *io_offset = off;
        return MB_OK;
    }
    *io_offset = dir_data.len;
    return MB_ENOENT;
}

mb_errno_t mb_ufs_dir_find(mb_span_t dir_data, const char *MB_NONNULL name, size_t name_len,
                           mb_ufs_dirent_t *MB_NONNULL out) {
    if (name_len == 0U || name_len > 255U) {
        return MB_EINVAL;
    }
    size_t off = 0U;
    for (;;) {
        mb_errno_t err = mb_ufs_dir_next(dir_data, &off, out);
        if (!mb_is_ok(err)) {
            return err;
        }
        if (out->namlen == name_len && memcmp(out->name, name, name_len) == 0) {
            return MB_OK;
        }
    }
}

void mb_ufs_dir_init_empty(uint8_t *MB_NONNULL block512, uint32_t self_ino, uint32_t parent_ino) {
    memset(block512, 0, MB_UFS_DIRBLKSIZ);
    /* "." entry (12 bytes) */
    wr32(block512 + 0U, self_ino);
    wr16(block512 + 4U, 12U);
    block512[6] = 4U; /* DT_DIR */
    block512[7] = 1U;
    block512[8] = '.';
    block512[9] = '\0';
    /* ".." entry (500 bytes) */
    wr32(block512 + 12U, parent_ino);
    wr16(block512 + 16U, (uint16_t)(MB_UFS_DIRBLKSIZ - 12U));
    block512[18] = 4U; /* DT_DIR */
    block512[19] = 2U;
    block512[20] = '.';
    block512[21] = '.';
    block512[22] = '\0';
}

void mb_ufs_dir_init_blank_chunk(uint8_t *MB_NONNULL chunk512) {
    memset(chunk512, 0, MB_UFS_DIRBLKSIZ);
    wr32(chunk512 + 0U, 0U);
    wr16(chunk512 + 4U, (uint16_t)MB_UFS_DIRBLKSIZ);
}

bool mb_ufs_dir_insert(uint8_t *MB_NONNULL dir_data, size_t dir_len, uint32_t ino, uint8_t dtype,
                       const char *MB_NONNULL name, size_t name_len) {
    if (name_len == 0U || name_len > 255U) {
        return false;
    }
    size_t need = ufs_direct_min_size(name_len);
    for (size_t chunk = 0U; chunk + MB_UFS_DIRBLKSIZ <= dir_len; chunk += MB_UFS_DIRBLKSIZ) {
        size_t off = chunk;
        size_t end = chunk + MB_UFS_DIRBLKSIZ;
        while (off + 8U <= end) {
            uint8_t *p = dir_data + off;
            uint32_t cur_ino = rd32(p + 0U);
            uint16_t reclen = rd16(p + 4U);
            uint8_t cur_namlen = p[7];
            if (reclen < 8U || (reclen & 3U) != 0U || off + reclen > end) {
                break;
            }
            if (cur_ino == 0U) {
                if (reclen >= need) {
                    wr32(p + 0U, ino);
                    wr16(p + 4U, reclen);
                    p[6] = dtype;
                    p[7] = (uint8_t)name_len;
                    memcpy(p + 8U, name, name_len);
                    memset(p + 8U + name_len, 0, (size_t)reclen - 8U - name_len);
                    return true;
                }
            } else {
                size_t used = ufs_direct_min_size(cur_namlen);
                if (reclen >= used + need) {
                    uint16_t rem = (uint16_t)((size_t)reclen - used);
                    wr16(p + 4U, (uint16_t)used);
                    uint8_t *np = p + used;
                    wr32(np + 0U, ino);
                    wr16(np + 4U, rem);
                    np[6] = dtype;
                    np[7] = (uint8_t)name_len;
                    memcpy(np + 8U, name, name_len);
                    memset(np + 8U + name_len, 0, (size_t)rem - 8U - name_len);
                    return true;
                }
            }
            off += reclen;
        }
    }
    return false;
}

bool mb_ufs_dir_remove(uint8_t *MB_NONNULL dir_data, size_t dir_len, const char *MB_NONNULL name,
                       size_t name_len, uint32_t *MB_NULLABLE out_ino) {
    if (name_len == 0U || name_len > 255U) {
        return false;
    }
    for (size_t chunk = 0U; chunk + MB_UFS_DIRBLKSIZ <= dir_len; chunk += MB_UFS_DIRBLKSIZ) {
        size_t off = chunk;
        size_t end = chunk + MB_UFS_DIRBLKSIZ;
        uint8_t *prev = nullptr;
        while (off + 8U <= end) {
            uint8_t *p = dir_data + off;
            uint32_t cur_ino = rd32(p + 0U);
            uint16_t reclen = rd16(p + 4U);
            uint8_t cur_namlen = p[7];
            if (reclen < 8U || (reclen & 3U) != 0U || off + reclen > end) {
                break;
            }
            if (cur_ino != 0U && cur_namlen == name_len && 8U + name_len <= (size_t)reclen &&
                memcmp(p + 8U, name, name_len) == 0) {
                if (out_ino != nullptr) {
                    *out_ino = cur_ino;
                }
                if (prev != nullptr) {
                    uint16_t prev_len = rd16(prev + 4U);
                    wr16(prev + 4U, (uint16_t)(prev_len + reclen));
                } else {
                    wr32(p + 0U, 0U);
                }
                return true;
            }
            prev = p;
            off += reclen;
        }
    }
    return false;
}

mb_errno_t mb_ufs_suj_parse_seg(mb_span_t seg_block, mb_ufs_jseg_t *MB_NONNULL out) {
    memset(out, 0, sizeof(*out));
    if (seg_block.ptr == nullptr || seg_block.len < MB_UFS_JREC_SIZE) {
        return MB_EINVAL;
    }
    out->seq = rd64(seg_block.ptr + 0U);
    out->oldest = rd64(seg_block.ptr + 8U);
    out->cnt = rd16(seg_block.ptr + 16U);
    out->blocks = rd16(seg_block.ptr + 18U);
    out->crc = rd32(seg_block.ptr + 20U);
    out->time = (int64_t)rd64(seg_block.ptr + 24U);
    if (out->seq == 0ULL || out->oldest == 0ULL || out->oldest > out->seq || out->blocks == 0U) {
        return MB_ENOENT;
    }
    size_t max_recs = (seg_block.len / MB_UFS_JREC_SIZE);
    if (max_recs == 0U || (size_t)out->cnt > max_recs - 1U) {
        return MB_EINVAL;
    }
    return MB_OK;
}

mb_errno_t mb_ufs_suj_parse_rec(mb_span_t rec32, mb_ufs_jrec_t *MB_NONNULL out) {
    memset(out, 0, sizeof(*out));
    if (rec32.ptr == nullptr || rec32.len < MB_UFS_JREC_SIZE) {
        return MB_EINVAL;
    }
    uint32_t op = rd32(rec32.ptr + 0U);
    if (op == 0U || op > (uint32_t)MB_UFS_JOP_SYNC) {
        return MB_EINVAL;
    }
    out->op = (enum mb_ufs_jop)op;
    out->ino = rd32(rec32.ptr + 4U);
    switch (out->op) {
    case MB_UFS_JOP_ADDREF:
    case MB_UFS_JOP_REMREF:
        out->parent = rd32(rec32.ptr + 8U);
        out->nlink = rd16(rec32.ptr + 12U);
        out->mode = rd16(rec32.ptr + 14U);
        out->diroff = (int64_t)rd64(rec32.ptr + 16U);
        break;
    case MB_UFS_JOP_MVREF:
        out->parent = rd32(rec32.ptr + 8U);
        out->diroff = (int64_t)rd64(rec32.ptr + 24U);
        break;
    case MB_UFS_JOP_NEWBLK:
    case MB_UFS_JOP_FREEBLK:
        out->blkno = (int64_t)rd64(rec32.ptr + 8U);
        out->lbn = (int64_t)rd64(rec32.ptr + 16U);
        out->frags = rd16(rec32.ptr + 24U);
        break;
    case MB_UFS_JOP_TRUNC:
    case MB_UFS_JOP_SYNC:
        out->trunc_size = (int64_t)rd64(rec32.ptr + 8U);
        break;
    case MB_UFS_JOP_UNKNOWN:
        return MB_EINVAL;
    }
    return MB_OK;
}
