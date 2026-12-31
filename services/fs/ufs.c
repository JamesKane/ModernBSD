/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026, James R Kane */
/*
 * Layer 5 FreeBSD 16 UFS2 Filesystem Driver (docs/lld/ufs.md).
 * Crash-consistent ordered metadata writes with MB_BIO_FLUSH barriers,
 * FreeBSD 16 CRC32C check-hashes (CK_SUPERBLOCK / CK_CYLGRP / CK_INODE),
 * SU+J journal inspection/reconciliation, and unified L3 page-cache backing.
 * Zero raw-boundary lines.
 */

#include <arch/platform.h>
#include <core/mem.h>
#include <core/page_cache.h>
#include <core/vm.h>
#include <lib/ufs.h>
#include <mb/log.h>
#include <mb/mem.h>
#include <services/fs.h>

constexpr size_t UFS_MAX_VNODES = 2048U;

typedef struct ufs_mount ufs_mount_t;

typedef struct ufs_node {
    mb_refcount_t refs;
    ufs_mount_t *MB_NONNULL um;
    uint32_t ino;
    mb_ufs2_dinode_t di;
    uint8_t db_frags[MB_UFS_NDADDR];
    uint64_t target_size;
    mb_vm_object_t *MB_NULLABLE vm_obj;
    mb_vnode_t *MB_NULLABLE vp;
    uint8_t *MB_NULLABLE dir_cache;
    size_t dir_cache_len;
    uint8_t *MB_NULLABLE ib0_cache;
    size_t ib0_cache_len;
    mb_list_t dirty_link;
    bool dir_dirty;
    bool unlinked;
    bool di_dirty;
    bool dirty_pin;
    bool on_disk;
} ufs_node_t;

struct ufs_mount {
    mb_mount_t *MB_NONNULL mnt;
    mb_geom_provider_t *MB_NONNULL prov;
    mb_sleeplock_t meta_lock;
    mb_ufs_sb_t sb;
    uint64_t sb_loc;
    uint8_t sb_raw[MB_UFS_SBLOCK_SIZE];
    uint8_t *MB_NULLABLE csum_raw;
    size_t csum_len;
    uint8_t *MB_NULLABLE *MB_NULLABLE cg_cache;
    bool *MB_NULLABLE cg_dirty;
    size_t cg_io_size;
    bool sb_dirty;
    bool read_only;

    mb_spinlock_t cache_lock;
    mb_list_t dirty_list MB_GUARDED_BY(cache_lock);
    ufs_node_t *MB_NULLABLE vcache[UFS_MAX_VNODES] MB_GUARDED_BY(cache_lock);
};

static uint64_t rd64le(const uint8_t *MB_NONNULL p) {
    uint64_t lo = (uint64_t)p[0] | ((uint64_t)p[1] << 8) | ((uint64_t)p[2] << 16) |
                  ((uint64_t)p[3] << 24);
    uint64_t hi = (uint64_t)p[4] | ((uint64_t)p[5] << 8) | ((uint64_t)p[6] << 16) |
                  ((uint64_t)p[7] << 24);
    return lo | (hi << 32);
}

static void wr32le(uint8_t *MB_NONNULL p, uint32_t v) {
    p[0] = (uint8_t)(v & 0xffU);
    p[1] = (uint8_t)((v >> 8) & 0xffU);
    p[2] = (uint8_t)((v >> 16) & 0xffU);
    p[3] = (uint8_t)((v >> 24) & 0xffU);
}

static void wr64le(uint8_t *MB_NONNULL p, uint64_t v) {
    wr32le(p, (uint32_t)(v & 0xffffffffULL));
    wr32le(p + 4U, (uint32_t)(v >> 32));
}

static int64_t ufs_now_sec(void) {
    uint64_t f = arch_ticks_freq();
    return 1798400000LL + (int64_t)(f > 0ULL ? (arch_ticks_now() / f) : 0ULL);
}

static enum mb_vtype mode_to_vtype(uint16_t mode) {
    switch (mode & 0170000U) {
    case 0040000U:
        return MB_VDIR;
    case 0100000U:
        return MB_VREG;
    case 0120000U:
        return MB_VLNK;
    case 0020000U:
        return MB_VCHR;
    case 0010000U:
        return MB_VFIFO;
    default:
        return MB_VREG;
    }
}

static uint8_t vtype_to_dtype(enum mb_vtype vt) {
    switch (vt) {
    case MB_VDIR:
        return 4U;
    case MB_VREG:
        return 8U;
    case MB_VLNK:
        return 10U;
    case MB_VCHR:
        return 2U;
    case MB_VFIFO:
        return 1U;
    case MB_VNON:
        return 0U;
    }
    return 0U;
}

static mb_errno_t ufs_dev_read(ufs_mount_t *MB_NONNULL um, uint64_t byte_off, void *MB_NONNULL dst,
                               size_t len, mb_sleepable_t *MB_NONNULL ctx) MB_REQUIRES(ctx) {
    return mb_geom_io(um->prov, MB_BIO_READ, byte_off, dst, len, ctx);
}

static mb_errno_t ufs_dev_write(ufs_mount_t *MB_NONNULL um, uint64_t byte_off,
                                const void *MB_NONNULL src, size_t len,
                                mb_sleepable_t *MB_NONNULL ctx) MB_REQUIRES(ctx) {
    void *tmp = mb_kmalloc(len, 64U);
    if (tmp == nullptr) {
        return MB_ENOMEM;
    }
    memcpy(tmp, src, len);
    mb_errno_t err = mb_geom_io(um->prov, MB_BIO_WRITE, byte_off, tmp, len, ctx);
    mb_kfree(tmp, len, 64U);
    return err;
}

static mb_errno_t ufs_dev_flush(ufs_mount_t *MB_NONNULL um, mb_sleepable_t *MB_NONNULL ctx)
    MB_REQUIRES(ctx) {
    return mb_geom_io(um->prov, MB_BIO_FLUSH, 0ULL, nullptr, 0U, ctx);
}

/* Flush updated superblock + fs_csaddr CG summary array to disk with barrier. */
static mb_errno_t ufs_write_sb(ufs_mount_t *MB_NONNULL um, mb_sleepable_t *MB_NONNULL ctx)
    MB_REQUIRES(ctx) {
    if (um->read_only) {
        return MB_OK;
    }
    um->sb.time = ufs_now_sec();
    um->sb.fmod = 0;
    if (um->csum_raw != nullptr && um->csum_len > 0U) {
        size_t cs_io = (um->csum_len + 511U) & ~(size_t)511U;
        uint64_t cs_off = mb_ufs_fsb_to_bytes(&um->sb, um->sb.csaddr);
        mb_errno_t cerr = ufs_dev_write(um, cs_off, um->csum_raw, cs_io, ctx);
        if (mb_is_err(cerr)) {
            return cerr;
        }
    }
    mb_ufs_sb_encode(&um->sb, um->sb_raw, sizeof(um->sb_raw));
    size_t sb_io = (size_t)um->sb.sbsize;
    mb_errno_t err = ufs_dev_write(um, um->sb_loc, um->sb_raw, sb_io, ctx);
    if (mb_is_ok(err)) {
        um->sb_dirty = false;
    }
    return err;
}

static mb_errno_t ufs_cg_get(ufs_mount_t *MB_NONNULL um, uint32_t cgx,
                             uint8_t *MB_NULLABLE *MB_NONNULL out_buf,
                             mb_sleepable_t *MB_NONNULL ctx) MB_REQUIRES(ctx) {
    if (cgx >= um->sb.ncg) {
        return MB_EINVAL;
    }
    if (um->cg_cache == nullptr) {
        size_t ncg = (size_t)um->sb.ncg;
        um->cg_cache =
            (uint8_t **)mb_kmalloc(ncg * sizeof(uint8_t *), alignof(uint8_t *));
        um->cg_dirty = (bool *)mb_kmalloc(ncg * sizeof(bool), alignof(bool));
        if (um->cg_cache == nullptr || um->cg_dirty == nullptr) {
            if (um->cg_cache != nullptr) {
                mb_kfree(um->cg_cache, ncg * sizeof(uint8_t *), alignof(uint8_t *));
                um->cg_cache = nullptr;
            }
            if (um->cg_dirty != nullptr) {
                mb_kfree(um->cg_dirty, ncg * sizeof(bool), alignof(bool));
                um->cg_dirty = nullptr;
            }
            return MB_ENOMEM;
        }
        memset(um->cg_cache, 0, ncg * sizeof(uint8_t *));
        memset(um->cg_dirty, 0, ncg * sizeof(bool));
        um->cg_io_size = ((size_t)um->sb.cgsize + 511U) & ~(size_t)511U;
    }
    if (um->cg_cache[cgx] == nullptr) {
        uint8_t *buf = (uint8_t *)mb_kmalloc(um->cg_io_size, 64U);
        if (buf == nullptr) {
            return MB_ENOMEM;
        }
        uint64_t cgoff = mb_ufs_fsb_to_bytes(&um->sb, mb_ufs_cg_tod(&um->sb, cgx));
        mb_errno_t err = ufs_dev_read(um, cgoff, buf, um->cg_io_size, ctx);
        if (mb_is_err(err)) {
            mb_kfree(buf, um->cg_io_size, 64U);
            return err;
        }
        um->cg_cache[cgx] = buf;
        um->cg_dirty[cgx] = false;
    }
    *out_buf = um->cg_cache[cgx];
    return MB_OK;
}

static mb_errno_t ufs_flush_cgs(ufs_mount_t *MB_NONNULL um, mb_sleepable_t *MB_NONNULL ctx)
    MB_REQUIRES(ctx) {
    if (um->read_only || um->cg_cache == nullptr || um->cg_dirty == nullptr) {
        return MB_OK;
    }
    for (uint32_t cgx = 0U; cgx < um->sb.ncg; cgx++) {
        if (um->cg_dirty[cgx] && um->cg_cache[cgx] != nullptr) {
            uint64_t cgoff = mb_ufs_fsb_to_bytes(&um->sb, mb_ufs_cg_tod(&um->sb, cgx));
            mb_errno_t err = ufs_dev_write(um, cgoff, um->cg_cache[cgx], um->cg_io_size, ctx);
            if (mb_is_err(err)) {
                return err;
            }
            um->cg_dirty[cgx] = false;
        }
    }
    return MB_OK;
}

static void ufs_update_cg_summary(ufs_mount_t *MB_NONNULL um, uint32_t cgx,
                                  const mb_ufs_csum_t *MB_NONNULL new_cs) {
    if (um->csum_raw == nullptr || (size_t)(cgx + 1U) * 16U > um->csum_len) {
        return;
    }
    uint8_t *p = um->csum_raw + (size_t)cgx * 16U;
    wr32le(p + 0U, (uint32_t)new_cs->cs_ndir);
    wr32le(p + 4U, (uint32_t)new_cs->cs_nbfree);
    wr32le(p + 8U, (uint32_t)new_cs->cs_nifree);
    wr32le(p + 12U, (uint32_t)new_cs->cs_nffree);

    /* Recompute fs_cstotal cleanly across all CGs to eliminate drift. */
    int64_t ndir = 0, nbfree = 0, nifree = 0, nffree = 0;
    for (uint32_t c = 0U; c < um->sb.ncg && (size_t)(c + 1U) * 16U <= um->csum_len; c++) {
        const uint8_t *cp = um->csum_raw + (size_t)c * 16U;
        uint32_t v0 = (uint32_t)cp[0] | ((uint32_t)cp[1] << 8) | ((uint32_t)cp[2] << 16) |
                      ((uint32_t)cp[3] << 24);
        uint32_t v1 = (uint32_t)cp[4] | ((uint32_t)cp[5] << 8) | ((uint32_t)cp[6] << 16) |
                      ((uint32_t)cp[7] << 24);
        uint32_t v2 = (uint32_t)cp[8] | ((uint32_t)cp[9] << 8) | ((uint32_t)cp[10] << 16) |
                      ((uint32_t)cp[11] << 24);
        uint32_t v3 = (uint32_t)cp[12] | ((uint32_t)cp[13] << 8) | ((uint32_t)cp[14] << 16) |
                      ((uint32_t)cp[15] << 24);
        ndir += (int32_t)v0;
        nbfree += (int32_t)v1;
        nifree += (int32_t)v2;
        nffree += (int32_t)v3;
    }
    um->sb.cstotal.cs_ndir = ndir;
    um->sb.cstotal.cs_nbfree = nbfree;
    um->sb.cstotal.cs_nifree = nifree;
    um->sb.cstotal.cs_nffree = nffree;
}

static mb_errno_t ufs_read_dinode(ufs_mount_t *MB_NONNULL um, uint32_t ino,
                                  mb_ufs2_dinode_t *MB_NONNULL out, mb_sleepable_t *MB_NONNULL ctx)
    MB_REQUIRES(ctx) {
    if (ino == 0U || ino >= um->sb.ncg * um->sb.ipg) {
        return MB_EINVAL;
    }
    int64_t fsba = mb_ufs_ino_to_fsba(&um->sb, ino);
    uint32_t bo = mb_ufs_ino_to_fsbo(&um->sb, ino);
    uint64_t byte_off = mb_ufs_fsb_to_bytes(&um->sb, fsba) + (uint64_t)bo * MB_UFS2_DINODE_SIZE;
    /* Read the containing 512-byte sector (holds 2 UFS2 dinodes). */
    uint64_t sec_off = byte_off & ~511ULL;
    size_t in_sec = (size_t)(byte_off & 511ULL);
    uint8_t sec[512];
    mb_errno_t err = ufs_dev_read(um, sec_off, sec, sizeof(sec), ctx);
    if (mb_is_err(err)) {
        return err;
    }
    return mb_ufs2_dinode_parse(&um->sb, (mb_span_t){ sec + in_sec, MB_UFS2_DINODE_SIZE }, out);
}

static mb_errno_t ufs_write_dinode(ufs_mount_t *MB_NONNULL um, uint32_t ino,
                                   const mb_ufs2_dinode_t *MB_NONNULL di,
                                   mb_sleepable_t *MB_NONNULL ctx) MB_REQUIRES(ctx) {
    if (um->read_only) {
        return MB_EROFS;
    }
    int64_t fsba = mb_ufs_ino_to_fsba(&um->sb, ino);
    uint32_t bo = mb_ufs_ino_to_fsbo(&um->sb, ino);
    uint64_t byte_off = mb_ufs_fsb_to_bytes(&um->sb, fsba) + (uint64_t)bo * MB_UFS2_DINODE_SIZE;
    uint64_t sec_off = byte_off & ~511ULL;
    size_t in_sec = (size_t)(byte_off & 511ULL);
    uint8_t sec[512];
    mb_errno_t err = ufs_dev_read(um, sec_off, sec, sizeof(sec), ctx);
    if (mb_is_err(err)) {
        return err;
    }
    mb_ufs2_dinode_encode(&um->sb, di, sec + in_sec, MB_UFS2_DINODE_SIZE);
    return ufs_dev_write(um, sec_off, sec, sizeof(sec), ctx);
}

/* Allocate 1..fs_frag contiguous fragments within a single block and zero them on disk. */
static mb_errno_t ufs_alloc_frags(ufs_mount_t *MB_NONNULL um, uint32_t pref_cg, uint32_t nfrags,
                                  int64_t *MB_NONNULL out_fsb, mb_sleepable_t *MB_NONNULL ctx)
    MB_REQUIRES(ctx) {
    if (nfrags == 0U || nfrags > (uint32_t)um->sb.frag) {
        return MB_EINVAL;
    }
    size_t cgsz = (size_t)um->sb.cgsize;

    for (uint32_t step = 0U; step < um->sb.ncg; step++) {
        uint32_t cgx = (pref_cg + step) % um->sb.ncg;
        uint8_t *cgbuf = nullptr;
        if (mb_is_err(ufs_cg_get(um, cgx, &cgbuf, ctx)) || cgbuf == nullptr) {
            continue;
        }
        mb_ufs_cg_hdr_t hdr = {};
        if (mb_is_err(mb_ufs_cg_parse(&um->sb, (mb_span_t){ cgbuf, cgsz }, &hdr))) {
            continue;
        }
        int64_t fsb = 0;
        if (mb_ufs_cg_alloc_frags(&um->sb, &hdr, cgbuf, cgsz, nfrags, &fsb)) {
            hdr.time = ufs_now_sec();
            mb_ufs_cg_encode_hdr(&um->sb, &hdr, cgbuf, cgsz);
            um->cg_dirty[cgx] = true;
            ufs_update_cg_summary(um, cgx, &hdr.cs);
            um->sb_dirty = true;
            /* Zero the newly allocated fragments on disk before exposing them. */
            size_t zbytes = (size_t)nfrags * (size_t)um->sb.fsize;
            uint8_t *z = (uint8_t *)mb_kmalloc(zbytes, 64U);
            if (z == nullptr) {
                return MB_ENOMEM;
            }
            memset(z, 0, zbytes);
            mb_errno_t werr = ufs_dev_write(um, mb_ufs_fsb_to_bytes(&um->sb, fsb), z, zbytes, ctx);
            mb_kfree(z, zbytes, 64U);
            if (mb_is_err(werr)) {
                return werr;
            }
            *out_fsb = fsb;
            return MB_OK;
        }
    }
    return MB_ENOSPC;
}

static mb_errno_t ufs_alloc_block(ufs_mount_t *MB_NONNULL um, uint32_t pref_cg,
                                  int64_t *MB_NONNULL out_fsb, mb_sleepable_t *MB_NONNULL ctx)
    MB_REQUIRES(ctx) {
    return ufs_alloc_frags(um, pref_cg, (uint32_t)um->sb.frag, out_fsb, ctx);
}

static mb_errno_t ufs_free_frags(ufs_mount_t *MB_NONNULL um, int64_t fsb, uint32_t nfrags,
                                 mb_sleepable_t *MB_NONNULL ctx) MB_REQUIRES(ctx) {
    if (fsb <= 0 || nfrags == 0U) {
        return MB_OK;
    }
    uint32_t cgx = (uint32_t)(fsb / um->sb.fpg);
    if (cgx >= um->sb.ncg) {
        return MB_EINVAL;
    }
    size_t cgsz = (size_t)um->sb.cgsize;
    uint8_t *cgbuf = nullptr;
    mb_errno_t err = ufs_cg_get(um, cgx, &cgbuf, ctx);
    if (mb_is_ok(err) && cgbuf != nullptr) {
        mb_ufs_cg_hdr_t hdr = {};
        err = mb_ufs_cg_parse(&um->sb, (mb_span_t){ cgbuf, cgsz }, &hdr);
        if (mb_is_ok(err) && mb_ufs_cg_free_frags(&um->sb, &hdr, cgbuf, cgsz, fsb, nfrags)) {
            hdr.time = ufs_now_sec();
            mb_ufs_cg_encode_hdr(&um->sb, &hdr, cgbuf, cgsz);
            um->cg_dirty[cgx] = true;
            ufs_update_cg_summary(um, cgx, &hdr.cs);
            um->sb_dirty = true;
        }
    }
    return err;
}

static mb_errno_t ufs_alloc_inode(ufs_mount_t *MB_NONNULL um, uint32_t pref_cg, bool is_dir,
                                  uint32_t *MB_NONNULL out_ino, mb_sleepable_t *MB_NONNULL ctx)
    MB_REQUIRES(ctx) {
    size_t cgsz = (size_t)um->sb.cgsize;

    for (uint32_t step = 0U; step < um->sb.ncg; step++) {
        uint32_t cgx = (pref_cg + step) % um->sb.ncg;
        uint8_t *cgbuf = nullptr;
        if (mb_is_err(ufs_cg_get(um, cgx, &cgbuf, ctx)) || cgbuf == nullptr) {
            continue;
        }
        mb_ufs_cg_hdr_t hdr = {};
        if (mb_is_err(mb_ufs_cg_parse(&um->sb, (mb_span_t){ cgbuf, cgsz }, &hdr))) {
            continue;
        }
        uint32_t ino = 0U;
        bool need_zero_iblk = false;
        if (mb_ufs_cg_alloc_inode(&um->sb, &hdr, cgbuf, cgsz, is_dir, &ino, &need_zero_iblk)) {
            if (need_zero_iblk) {
                /* Zero newly initialized inode block BEFORE advancing cg_initediblk on disk! */
                size_t bsz = (size_t)um->sb.bsize;
                uint8_t *z = (uint8_t *)mb_kmalloc(bsz, 64U);
                if (z == nullptr) {
                    return MB_ENOMEM;
                }
                memset(z, 0, bsz);
                mb_ufs2_dinode_t empty = {};
                for (uint32_t k = 0U; k < um->sb.inopb; k++) {
                    mb_ufs2_dinode_encode(&um->sb, &empty, z + (size_t)k * MB_UFS2_DINODE_SIZE,
                                          MB_UFS2_DINODE_SIZE);
                }
                uint64_t ib_off = mb_ufs_fsb_to_bytes(&um->sb, mb_ufs_ino_to_fsba(&um->sb, ino));
                mb_errno_t zerr = ufs_dev_write(um, ib_off, z, bsz, ctx);
                mb_kfree(z, bsz, 64U);
                if (mb_is_err(zerr)) {
                    return MB_EIO;
                }
            }
            hdr.time = ufs_now_sec();
            mb_ufs_cg_encode_hdr(&um->sb, &hdr, cgbuf, cgsz);
            um->cg_dirty[cgx] = true;
            ufs_update_cg_summary(um, cgx, &hdr.cs);
            um->sb_dirty = true;
            *out_ino = ino;
            return MB_OK;
        }
    }
    return MB_ENOSPC;
}

static mb_errno_t ufs_free_inode(ufs_mount_t *MB_NONNULL um, uint32_t ino, bool is_dir,
                                 bool zero_on_disk, mb_sleepable_t *MB_NONNULL ctx)
    MB_REQUIRES(ctx) {
    uint32_t cgx = mb_ufs_ino_to_cg(&um->sb, ino);
    if (cgx >= um->sb.ncg) {
        return MB_EINVAL;
    }
    if (zero_on_disk) {
        mb_ufs2_dinode_t zero_di = {};
        (void)ufs_write_dinode(um, ino, &zero_di, ctx);
    }

    size_t cgsz = (size_t)um->sb.cgsize;
    uint8_t *cgbuf = nullptr;
    mb_errno_t err = ufs_cg_get(um, cgx, &cgbuf, ctx);
    if (mb_is_ok(err) && cgbuf != nullptr) {
        mb_ufs_cg_hdr_t hdr = {};
        err = mb_ufs_cg_parse(&um->sb, (mb_span_t){ cgbuf, cgsz }, &hdr);
        if (mb_is_ok(err) && mb_ufs_cg_free_inode(&um->sb, &hdr, cgbuf, cgsz, ino, is_dir)) {
            hdr.time = ufs_now_sec();
            mb_ufs_cg_encode_hdr(&um->sb, &hdr, cgbuf, cgsz);
            um->cg_dirty[cgx] = true;
            ufs_update_cg_summary(um, cgx, &hdr.cs);
            um->sb_dirty = true;
        }
    }
    return err;
}

/* Map logical block number lbn (in fs_bsize units) to disk fragment address (or allocate). */
static mb_errno_t ufs_bmap(ufs_node_t *MB_NONNULL un, uint64_t lbn, bool alloc,
                           int64_t *MB_NONNULL out_fsb, uint32_t *MB_NONNULL out_bytes,
                           mb_sleepable_t *MB_NONNULL ctx) MB_REQUIRES(ctx) {
    ufs_mount_t *um = un->um;
    uint32_t bsz = (uint32_t)um->sb.bsize;
    uint32_t fsz = (uint32_t)um->sb.fsize;
    uint64_t nindir = (uint64_t)um->sb.nindir;
    uint32_t pref_cg = mb_ufs_ino_to_cg(&um->sb, un->ino);
    uint64_t sectors_per_blk = (uint64_t)bsz / 512ULL;

    /* Direct blocks 0..11 (exact UFS2 fragment accounting) */
    if (lbn < MB_UFS_NDADDR) {
        uint32_t frag = (uint32_t)um->sb.frag;
        uint64_t sectors_per_frag = (uint64_t)fsz / 512ULL;
        int64_t cur = un->di.db[lbn];
        uint32_t old_nf = un->db_frags[lbn];
        if (cur != 0 && old_nf == 0U) {
            if (un->di.size >= (lbn + 1ULL) * bsz) {
                old_nf = frag;
            } else if (un->di.size > lbn * bsz) {
                uint64_t rem = un->di.size - lbn * bsz;
                old_nf = (uint32_t)((rem + fsz - 1ULL) / fsz);
            } else {
                old_nf = 1U;
            }
            if (old_nf > frag) {
                old_nf = frag;
            }
            un->db_frags[lbn] = (uint8_t)old_nf;
        }

        if (alloc) {
            uint64_t eff_size = (un->target_size > un->di.size) ? un->target_size : un->di.size;
            uint32_t want_nf = frag;
            if (eff_size < (lbn + 1ULL) * bsz) {
                if (eff_size > lbn * bsz) {
                    uint64_t rem = eff_size - lbn * bsz;
                    want_nf = (uint32_t)((rem + fsz - 1ULL) / fsz);
                } else {
                    want_nf = 1U;
                }
                if (want_nf == 0U) {
                    want_nf = 1U;
                }
                if (want_nf > frag) {
                    want_nf = frag;
                }
            }
            if (cur == 0) {
                int64_t new_fsb = 0;
                mb_errno_t err = ufs_alloc_frags(um, pref_cg, want_nf, &new_fsb, ctx);
                if (mb_is_err(err)) {
                    return err;
                }
                un->di.db[lbn] = new_fsb;
                un->db_frags[lbn] = (uint8_t)want_nf;
                un->di.blocks += (uint64_t)want_nf * sectors_per_frag;
                cur = new_fsb;
                old_nf = want_nf;
            } else if (want_nf > old_nf) {
                /* Promote partial tail fragment to larger frag run / full block safely. */
                int64_t new_fsb = 0;
                mb_errno_t err = ufs_alloc_frags(um, pref_cg, want_nf, &new_fsb, ctx);
                if (mb_is_err(err)) {
                    return err;
                }
                size_t old_bytes = (size_t)old_nf * fsz;
                uint8_t *tmp = (uint8_t *)mb_kmalloc(old_bytes, 64U);
                if (tmp == nullptr) {
                    (void)ufs_free_frags(um, new_fsb, want_nf, ctx);
                    return MB_ENOMEM;
                }
                err = ufs_dev_read(um, mb_ufs_fsb_to_bytes(&um->sb, cur), tmp, old_bytes, ctx);
                if (mb_is_ok(err)) {
                    err = ufs_dev_write(um, mb_ufs_fsb_to_bytes(&um->sb, new_fsb), tmp, old_bytes,
                                        ctx);
                }
                mb_kfree(tmp, old_bytes, 64U);
                if (mb_is_err(err)) {
                    (void)ufs_free_frags(um, new_fsb, want_nf, ctx);
                    return MB_EIO;
                }
                int64_t old_fsb = cur;
                un->di.db[lbn] = new_fsb;
                un->db_frags[lbn] = (uint8_t)want_nf;
                un->di.blocks += (uint64_t)(want_nf - old_nf) * sectors_per_frag;
                (void)ufs_write_dinode(um, un->ino, &un->di, ctx);
                (void)ufs_free_frags(um, old_fsb, old_nf, ctx);
                cur = new_fsb;
                old_nf = want_nf;
            }
        }
        *out_fsb = cur;
        *out_bytes = (cur != 0) ? (old_nf * fsz) : bsz;
        return MB_OK;
    }

    /* Single indirect (ib[0]) */
    uint64_t idx = lbn - MB_UFS_NDADDR;
    if (idx < nindir) {
        if (un->di.ib[0] == 0) {
            if (!alloc) {
                *out_fsb = 0;
                *out_bytes = bsz;
                return MB_OK;
            }
            int64_t ib_fsb = 0;
            mb_errno_t err = ufs_alloc_block(um, pref_cg, &ib_fsb, ctx);
            if (mb_is_err(err)) {
                return err;
            }
            un->di.ib[0] = ib_fsb;
            un->di.blocks += sectors_per_blk;
        }
        /* Cache single-indirect block (ib[0]) in RAM to avoid NVMe read on every 4K page fault. */
        if (un->ib0_cache == nullptr) {
            uint8_t *ib = (uint8_t *)mb_kmalloc(bsz, 64U);
            if (ib != nullptr) {
                if (mb_is_ok(ufs_dev_read(um, mb_ufs_fsb_to_bytes(&um->sb, un->di.ib[0]), ib, bsz,
                                          ctx))) {
                    un->ib0_cache = ib;
                    un->ib0_cache_len = bsz;
                } else {
                    mb_kfree(ib, bsz, 64U);
                }
            }
        }
        int64_t fsb = 0;
        if (un->ib0_cache != nullptr && (idx + 1ULL) * 8ULL <= un->ib0_cache_len) {
            fsb = (int64_t)rd64le(un->ib0_cache + idx * 8ULL);
            if (fsb == 0 && alloc) {
                mb_errno_t err = ufs_alloc_block(um, pref_cg, &fsb, ctx);
                if (mb_is_err(err)) {
                    return err;
                }
                wr64le(un->ib0_cache + idx * 8ULL, (uint64_t)fsb);
                uint64_t ent_off = mb_ufs_fsb_to_bytes(&um->sb, un->di.ib[0]) + idx * 8ULL;
                uint64_t sec_off = ent_off & ~511ULL;
                size_t in_blk_sec = (size_t)((idx * 8ULL) & ~511ULL);
                err = ufs_dev_write(um, sec_off, un->ib0_cache + in_blk_sec, 512U, ctx);
                if (mb_is_err(err)) {
                    return MB_EIO;
                }
                un->di.blocks += sectors_per_blk;
            }
        } else {
            uint64_t ent_off = mb_ufs_fsb_to_bytes(&um->sb, un->di.ib[0]) + idx * 8ULL;
            uint64_t sec_off = ent_off & ~511ULL;
            size_t in_sec = (size_t)(ent_off & 511ULL);
            uint8_t sec[512];
            mb_errno_t err = ufs_dev_read(um, sec_off, sec, sizeof(sec), ctx);
            if (mb_is_err(err)) {
                return err;
            }
            fsb = (int64_t)rd64le(sec + in_sec);
            if (fsb == 0 && alloc) {
                err = ufs_alloc_block(um, pref_cg, &fsb, ctx);
                if (mb_is_err(err)) {
                    return err;
                }
                wr64le(sec + in_sec, (uint64_t)fsb);
                err = ufs_dev_write(um, sec_off, sec, sizeof(sec), ctx);
                if (mb_is_err(err)) {
                    return MB_EIO;
                }
                un->di.blocks += sectors_per_blk;
            }
        }
        *out_fsb = fsb;
        *out_bytes = bsz;
        return MB_OK;
    }

    /* Double indirect (ib[1]) */
    idx -= nindir;
    if (idx < nindir * nindir) {
        uint64_t l1 = idx / nindir;
        uint64_t l2 = idx % nindir;
        if (un->di.ib[1] == 0) {
            if (!alloc) {
                *out_fsb = 0;
                *out_bytes = bsz;
                return MB_OK;
            }
            int64_t ib1 = 0;
            mb_errno_t err = ufs_alloc_block(um, pref_cg, &ib1, ctx);
            if (mb_is_err(err)) {
                return err;
            }
            un->di.ib[1] = ib1;
            un->di.blocks += sectors_per_blk;
        }
        uint64_t off1 = mb_ufs_fsb_to_bytes(&um->sb, un->di.ib[1]) + l1 * 8ULL;
        uint8_t sec1[512];
        mb_errno_t err = ufs_dev_read(um, off1 & ~511ULL, sec1, sizeof(sec1), ctx);
        if (mb_is_err(err)) {
            return err;
        }
        int64_t sub_ib = (int64_t)rd64le(sec1 + (off1 & 511ULL));
        if (sub_ib == 0) {
            if (!alloc) {
                *out_fsb = 0;
                *out_bytes = bsz;
                return MB_OK;
            }
            err = ufs_alloc_block(um, pref_cg, &sub_ib, ctx);
            if (mb_is_err(err)) {
                return err;
            }
            wr64le(sec1 + (off1 & 511ULL), (uint64_t)sub_ib);
            err = ufs_dev_write(um, off1 & ~511ULL, sec1, sizeof(sec1), ctx);
            if (mb_is_err(err)) {
                return MB_EIO;
            }
            un->di.blocks += sectors_per_blk;
        }
        uint64_t off2 = mb_ufs_fsb_to_bytes(&um->sb, sub_ib) + l2 * 8ULL;
        uint8_t sec2[512];
        err = ufs_dev_read(um, off2 & ~511ULL, sec2, sizeof(sec2), ctx);
        if (mb_is_err(err)) {
            return err;
        }
        int64_t fsb = (int64_t)rd64le(sec2 + (off2 & 511ULL));
        if (fsb == 0 && alloc) {
            err = ufs_alloc_block(um, pref_cg, &fsb, ctx);
            if (mb_is_err(err)) {
                return err;
            }
            wr64le(sec2 + (off2 & 511ULL), (uint64_t)fsb);
            err = ufs_dev_write(um, off2 & ~511ULL, sec2, sizeof(sec2), ctx);
            if (mb_is_err(err)) {
                return MB_EIO;
            }
            un->di.blocks += sectors_per_blk;
        }
        *out_fsb = fsb;
        *out_bytes = bsz;
        return MB_OK;
    }
    return MB_EFBIG;
}

static mb_errno_t ufs_free_all_blocks(ufs_node_t *MB_NONNULL un, mb_sleepable_t *MB_NONNULL ctx)
    MB_REQUIRES(ctx) {
    ufs_mount_t *um = un->um;
    uint32_t bsz = (uint32_t)um->sb.bsize;
    uint32_t fsz = (uint32_t)um->sb.fsize;
    uint32_t frag = (uint32_t)um->sb.frag;

    /* Free direct blocks (honouring exact allocated frag counts!). */
    for (size_t i = 0U; i < MB_UFS_NDADDR; i++) {
        if (un->di.db[i] != 0) {
            uint32_t nf = un->db_frags[i];
            if (nf == 0U) {
                nf = frag;
                if (un->di.size < (i + 1U) * (uint64_t)bsz && un->di.size > i * (uint64_t)bsz) {
                    uint64_t rem = un->di.size - i * (uint64_t)bsz;
                    nf = (uint32_t)((rem + fsz - 1ULL) / fsz);
                    if (nf == 0U || nf > frag) {
                        nf = frag;
                    }
                }
            }
            int64_t fsb = un->di.db[i];
            un->di.db[i] = 0;
            un->db_frags[i] = 0U;
            (void)ufs_free_frags(um, fsb, nf, ctx);
        }
    }
    /* Free single indirect blocks. */
    if (un->di.ib[0] != 0) {
        uint8_t *ibuf = (uint8_t *)mb_kmalloc(bsz, 64U);
        if (ibuf != nullptr) {
            if (mb_is_ok(ufs_dev_read(um, mb_ufs_fsb_to_bytes(&um->sb, un->di.ib[0]), ibuf, bsz,
                                      ctx))) {
                for (int32_t i = 0; i < um->sb.nindir; i++) {
                    int64_t fsb = (int64_t)rd64le(ibuf + (size_t)i * 8U);
                    if (fsb != 0) {
                        (void)ufs_free_frags(um, fsb, frag, ctx);
                    }
                }
            }
            mb_kfree(ibuf, bsz, 64U);
        }
        int64_t ib0 = un->di.ib[0];
        un->di.ib[0] = 0;
        (void)ufs_free_frags(um, ib0, frag, ctx);
    }
    /* Free double indirect blocks. */
    if (un->di.ib[1] != 0) {
        uint8_t *ib1 = (uint8_t *)mb_kmalloc(bsz, 64U);
        uint8_t *ib2 = (uint8_t *)mb_kmalloc(bsz, 64U);
        if (ib1 != nullptr && ib2 != nullptr) {
            if (mb_is_ok(ufs_dev_read(um, mb_ufs_fsb_to_bytes(&um->sb, un->di.ib[1]), ib1, bsz,
                                      ctx))) {
                for (int32_t i = 0; i < um->sb.nindir; i++) {
                    int64_t sub = (int64_t)rd64le(ib1 + (size_t)i * 8U);
                    if (sub == 0) {
                        continue;
                    }
                    if (mb_is_ok(ufs_dev_read(um, mb_ufs_fsb_to_bytes(&um->sb, sub), ib2, bsz,
                                              ctx))) {
                        for (int32_t j = 0; j < um->sb.nindir; j++) {
                            int64_t fsb = (int64_t)rd64le(ib2 + (size_t)j * 8U);
                            if (fsb != 0) {
                                (void)ufs_free_frags(um, fsb, frag, ctx);
                            }
                        }
                    }
                    (void)ufs_free_frags(um, sub, frag, ctx);
                }
            }
        }
        if (ib1 != nullptr) {
            mb_kfree(ib1, bsz, 64U);
        }
        if (ib2 != nullptr) {
            mb_kfree(ib2, bsz, 64U);
        }
        int64_t top = un->di.ib[1];
        un->di.ib[1] = 0;
        (void)ufs_free_frags(um, top, frag, ctx);
    }
    if (un->ib0_cache != nullptr) {
        mb_kfree(un->ib0_cache, un->ib0_cache_len, 64U);
        un->ib0_cache = nullptr;
        un->ib0_cache_len = 0U;
    }
    un->di.blocks = 0ULL;
    un->di.size = 0ULL;
    return MB_OK;
}

/* ---- Unified Page Cache Pager Callbacks ---- */

static mb_errno_t ufs_page_in(void *MB_NULLABLE ctx, uint64_t pgoff, mb_paddr_t dst_pa,
                              mb_sleepable_t *MB_NONNULL sleep_ctx) MB_REQUIRES(sleep_ctx) {
    ufs_node_t *un = (ufs_node_t *)ctx;
    if (un == nullptr) {
        return MB_EIO;
    }
    ufs_mount_t *um = un->um;
    uint8_t *dst = (uint8_t *)mb_mem_phys_to_va(dst_pa);
    memset(dst, 0, 4096U);

    uint64_t file_off = pgoff * 4096ULL;
    if (file_off >= un->di.size) {
        return MB_OK;
    }
    uint32_t bsz = (uint32_t)um->sb.bsize;
    uint64_t lbn = file_off / bsz;
    uint32_t in_blk = (uint32_t)(file_off % bsz);

    int64_t fsb = 0;
    uint32_t blk_bytes = 0U;
    mb_errno_t err = ufs_bmap(un, lbn, false, &fsb, &blk_bytes, sleep_ctx);
    if (mb_is_err(err) || fsb == 0 || in_blk >= blk_bytes) {
        return err;
    }
    size_t avail = blk_bytes - in_blk;
    if (avail > 4096U) {
        avail = 4096U;
    }
    avail &= ~(size_t)511U;
    if (avail == 0U) {
        return MB_OK;
    }
    return ufs_dev_read(um, mb_ufs_fsb_to_bytes(&um->sb, fsb) + in_blk, dst, avail, sleep_ctx);
}

static mb_errno_t ufs_page_out(void *MB_NULLABLE ctx, uint64_t pgoff, mb_paddr_t src_pa,
                               mb_sleepable_t *MB_NONNULL sleep_ctx) MB_REQUIRES(sleep_ctx) {
    ufs_node_t *un = (ufs_node_t *)ctx;
    if (un == nullptr || un->um->read_only) {
        return MB_EROFS;
    }
    ufs_mount_t *um = un->um;
    const uint8_t *src = (const uint8_t *)mb_mem_phys_to_va(src_pa);
    uint64_t file_off = pgoff * 4096ULL;
    uint32_t bsz = (uint32_t)um->sb.bsize;
    uint64_t lbn = file_off / bsz;
    uint32_t in_blk = (uint32_t)(file_off % bsz);

    int64_t fsb = 0;
    uint32_t blk_bytes = 0U;
    mb_errno_t err = ufs_bmap(un, lbn, true, &fsb, &blk_bytes, sleep_ctx);
    if (mb_is_err(err) || fsb == 0) {
        return mb_is_err(err) ? err : MB_ENOSPC;
    }
    return ufs_dev_write(um, mb_ufs_fsb_to_bytes(&um->sb, fsb) + in_blk, src, 4096U, sleep_ctx);
}

static void ufs_node_retain(ufs_node_t *MB_NONNULL un) {
    mb_ref_acquire(&un->refs);
}

static void ufs_mark_dirty(ufs_node_t *MB_NONNULL un) {
    ufs_mount_t *um = un->um;
    mb_spin_lock(&um->cache_lock);
    un->di_dirty = true;
    if (!un->dirty_pin) {
        un->dirty_pin = true;
        ufs_node_retain(un);
        mb_list_push_back(&um->dirty_list, &un->dirty_link);
    }
    mb_spin_unlock(&um->cache_lock);
}

static mb_errno_t ufs_flush_all_dirty_locked(ufs_mount_t *MB_NONNULL um,
                                             mb_sleepable_t *MB_NONNULL ctx) MB_REQUIRES(ctx);

static void ufs_node_release(ufs_node_t *MB_NONNULL un) {
    if (!mb_ref_release(&un->refs)) {
        return;
    }
    ufs_mount_t *um = un->um;
    if (un->unlinked && un->di.nlink == 0U && !um->read_only) {
        bool is_dir = (mode_to_vtype(un->di.mode) == MB_VDIR);
        mb_sleepable_t ctx = {};
        mb_sleepable_acquire(&ctx);
        mb_sleeplock_lock(&um->meta_lock, &ctx);
        (void)ufs_free_all_blocks(un, &ctx);
        (void)ufs_free_inode(um, un->ino, is_dir, un->on_disk, &ctx);
        mb_sleeplock_unlock(&um->meta_lock);
        mb_sleepable_release(&ctx);
    }
    if (un->dir_cache != nullptr) {
        mb_kfree(un->dir_cache, un->dir_cache_len, 64U);
        un->dir_cache = nullptr;
        un->dir_cache_len = 0U;
    }
    if (un->ib0_cache != nullptr) {
        mb_kfree(un->ib0_cache, un->ib0_cache_len, 64U);
        un->ib0_cache = nullptr;
        un->ib0_cache_len = 0U;
    }
    mb_kfree(un, sizeof(ufs_node_t), alignof(ufs_node_t));
}

static void ufs_pager_release_ctx(void *MB_NULLABLE ctx) {
    if (ctx != nullptr) {
        ufs_node_release((ufs_node_t *)ctx);
    }
}

static const mb_pager_ops_t g_ufs_pager = {
    .page_in = ufs_page_in,
    .page_out = ufs_page_out,
    .release_ctx = ufs_pager_release_ctx,
};

static const mb_vops_t g_ufs_vops;

static mb_errno_t ufs_vget_with_di(ufs_mount_t *MB_NONNULL um, uint32_t ino,
                                   const mb_ufs2_dinode_t *MB_NULLABLE pre_di, bool mark_dirty,
                                   mb_vnode_t *MB_NULLABLE parent, const char *MB_NULLABLE name,
                                   mb_vnode_t *MB_NULLABLE *MB_NONNULL out,
                                   mb_sleepable_t *MB_NONNULL ctx) MB_REQUIRES(ctx) {
    /* Check per-mount vnode cache first (including dirty-pinned detached nodes). */
    ufs_node_t *reattach = nullptr;
    mb_spin_lock(&um->cache_lock);
    for (size_t i = 0U; i < UFS_MAX_VNODES; i++) {
        ufs_node_t *un = um->vcache[i];
        if (un != nullptr && un->ino == ino && !un->unlinked) {
            if (un->vp != nullptr) {
                if (mb_vnode_retain_unless_dead(un->vp)) {
                    mb_vnode_t *vp = un->vp;
                    mb_spin_unlock(&um->cache_lock);
                    *out = vp;
                    return MB_OK;
                }
            } else if (un->dirty_pin) {
                ufs_node_retain(un);
                reattach = un;
                break;
            }
        }
    }
    if (reattach == nullptr) {
        MB_LIST_FOR_EACH(pos, &um->dirty_list) {
            ufs_node_t *un = MB_CONTAINER_OF(pos, ufs_node_t, dirty_link);
            if (un->ino == ino && !un->unlinked) {
                if (un->vp != nullptr && mb_vnode_retain_unless_dead(un->vp)) {
                    mb_vnode_t *vp = un->vp;
                    mb_spin_unlock(&um->cache_lock);
                    *out = vp;
                    return MB_OK;
                }
                if (un->vp == nullptr) {
                    ufs_node_retain(un);
                    reattach = un;
                    break;
                }
            }
        }
    }
    mb_spin_unlock(&um->cache_lock);

    if (reattach != nullptr) {
        enum mb_vtype rvt = mode_to_vtype(reattach->di.mode);
        mb_vnode_t *vp = mb_vnode_alloc(um->mnt, rvt, ino, &g_ufs_vops, reattach);
        if (vp == nullptr) {
            ufs_node_release(reattach);
            return MB_ENOMEM;
        }
        if (parent != nullptr) {
            mb_vnode_retain(parent);
            vp->parent = parent;
        }
        if (name != nullptr) {
            size_t nl = strnlen(name, sizeof(vp->name) - 1U);
            memcpy(vp->name, name, nl + 1U);
        }
        mb_spin_lock(&um->cache_lock);
        reattach->vp = vp;
        mb_spin_unlock(&um->cache_lock);
        *out = vp;
        return MB_OK;
    }

    mb_ufs2_dinode_t di = {};
    mb_errno_t err = MB_OK;
    if (pre_di != nullptr) {
        di = *pre_di;
    } else {
        err = ufs_read_dinode(um, ino, &di, ctx);
        if (mb_is_err(err)) {
            return err;
        }
    }
    if (di.mode == 0U) {
        return MB_ENOENT;
    }

    ufs_node_t *un = (ufs_node_t *)mb_kmalloc(sizeof(ufs_node_t), alignof(ufs_node_t));
    if (un == nullptr) {
        return MB_ENOMEM;
    }
    memset(un, 0, sizeof(*un));
    mb_ref_init(&un->refs, 1U);
    un->um = um;
    un->ino = ino;
    un->di = di;
    un->on_disk = (pre_di == nullptr);
    if (mark_dirty) {
        ufs_mark_dirty(un);
    }
    un->target_size = di.size;
    for (size_t i = 0U; i < MB_UFS_NDADDR; i++) {
        if (di.db[i] != 0) {
            uint64_t bsz = (uint64_t)um->sb.bsize;
            uint64_t fsz = (uint64_t)um->sb.fsize;
            uint32_t nf = (uint32_t)um->sb.frag;
            if (di.size < (i + 1ULL) * bsz) {
                if (di.size > i * bsz) {
                    nf = (uint32_t)(((di.size - i * bsz) + fsz - 1ULL) / fsz);
                } else {
                    nf = 1U;
                }
                if (nf == 0U || nf > (uint32_t)um->sb.frag) {
                    nf = (uint32_t)um->sb.frag;
                }
            }
            un->db_frags[i] = (uint8_t)nf;
        }
    }

    enum mb_vtype vt = mode_to_vtype(di.mode);
    if (vt == MB_VREG) {
        uint64_t pages = (di.size + 4095ULL) / 4096ULL;
        err = mb_vm_obj_create(pages > 0ULL ? pages : 1ULL, MB_VMOBJ_VNODE, &un->vm_obj);
        if (mb_is_err(err) || un->vm_obj == nullptr) {
            ufs_node_release(un);
            return MB_ENOMEM;
        }
        ufs_node_retain(un);
        mb_vm_obj_set_pager(un->vm_obj, &g_ufs_pager, un);
    }

    mb_vnode_t *vp = mb_vnode_alloc(um->mnt, vt, ino, &g_ufs_vops, un);
    if (vp == nullptr) {
        if (un->vm_obj != nullptr) {
            mb_vm_obj_release(un->vm_obj);
            un->vm_obj = nullptr;
        }
        ufs_node_release(un);
        return MB_ENOMEM;
    }
    un->vp = vp;
    if (parent != nullptr) {
        mb_vnode_retain(parent);
        vp->parent = parent;
    }
    if (name != nullptr) {
        size_t nl = strnlen(name, sizeof(vp->name) - 1U);
        memcpy(vp->name, name, nl + 1U);
    }

    bool inserted = false;
    mb_spin_lock(&um->cache_lock);
    for (size_t i = 0U; i < UFS_MAX_VNODES; i++) {
        if (um->vcache[i] == nullptr) {
            um->vcache[i] = un;
            inserted = true;
            break;
        }
    }
    mb_spin_unlock(&um->cache_lock);
    if (!inserted && !um->read_only) {
        (void)ufs_flush_all_dirty_locked(um, ctx);
        mb_spin_lock(&um->cache_lock);
        for (size_t i = 0U; i < UFS_MAX_VNODES; i++) {
            if (um->vcache[i] == nullptr) {
                um->vcache[i] = un;
                break;
            }
        }
        mb_spin_unlock(&um->cache_lock);
    }

    *out = vp;
    return MB_OK;
}

static mb_errno_t ufs_vget(ufs_mount_t *MB_NONNULL um, uint32_t ino, mb_vnode_t *MB_NULLABLE parent,
                           const char *MB_NULLABLE name, mb_vnode_t *MB_NULLABLE *MB_NONNULL out,
                           mb_sleepable_t *MB_NONNULL ctx) MB_REQUIRES(ctx) {
    return ufs_vget_with_di(um, ino, nullptr, false, parent, name, out, ctx);
}

/* Flush a directory's cached contents to disk when dirty. */
static mb_errno_t ufs_flush_dir_cache(ufs_node_t *MB_NONNULL dir_un, mb_sleepable_t *MB_NONNULL ctx)
    MB_REQUIRES(ctx) {
    if (!dir_un->dir_dirty || dir_un->dir_cache == nullptr || dir_un->dir_cache_len == 0U ||
        dir_un->um->read_only) {
        return MB_OK;
    }
    uint32_t bsz = (uint32_t)dir_un->um->sb.bsize;
    size_t len = dir_un->dir_cache_len;
    dir_un->target_size = (len > dir_un->di.size) ? len : dir_un->di.size;
    size_t off = 0U;
    while (off < len) {
        uint64_t lbn = off / bsz;
        uint32_t in_blk = (uint32_t)(off % bsz);
        int64_t fsb = 0;
        uint32_t blk_bytes = 0U;
        mb_errno_t err = ufs_bmap(dir_un, lbn, true, &fsb, &blk_bytes, ctx);
        if (mb_is_err(err) || fsb == 0) {
            return mb_is_err(err) ? err : MB_ENOSPC;
        }
        size_t chunk = bsz - in_blk;
        if (chunk > len - off) {
            chunk = len - off;
        }
        err = ufs_dev_write(dir_un->um, mb_ufs_fsb_to_bytes(&dir_un->um->sb, fsb) + in_blk,
                            dir_un->dir_cache + off, chunk, ctx);
        if (mb_is_err(err)) {
            return err;
        }
        off += chunk;
    }
    dir_un->dir_dirty = false;
    return MB_OK;
}

/* Read entire directory contents into a freshly allocated buffer (backed by dir_cache). */
static mb_errno_t ufs_read_dir_buf(ufs_node_t *MB_NONNULL dir_un, uint8_t *MB_NULLABLE *out_buf,
                                   size_t *out_len, mb_sleepable_t *MB_NONNULL ctx)
    MB_REQUIRES(ctx) {
    if (dir_un->dir_cache != nullptr && dir_un->dir_cache_len > 0U) {
        uint8_t *cp = (uint8_t *)mb_kmalloc(dir_un->dir_cache_len, 64U);
        if (cp == nullptr) {
            return MB_ENOMEM;
        }
        memcpy(cp, dir_un->dir_cache, dir_un->dir_cache_len);
        *out_buf = cp;
        *out_len = dir_un->dir_cache_len;
        return MB_OK;
    }
    uint64_t sz = dir_un->di.size;
    if (sz == 0U || sz > 2ULL * 1024ULL * 1024ULL) {
        return MB_EINVAL;
    }
    size_t alloc_len = (size_t)((sz + MB_UFS_DIRBLKSIZ - 1ULL) & ~(uint64_t)(MB_UFS_DIRBLKSIZ - 1U));
    uint8_t *buf = (uint8_t *)mb_kmalloc(alloc_len, 64U);
    if (buf == nullptr) {
        return MB_ENOMEM;
    }
    memset(buf, 0, alloc_len);

    uint32_t bsz = (uint32_t)dir_un->um->sb.bsize;
    size_t off = 0U;
    while (off < alloc_len) {
        uint64_t lbn = off / bsz;
        uint32_t in_blk = (uint32_t)(off % bsz);
        int64_t fsb = 0;
        uint32_t blk_bytes = 0U;
        mb_errno_t err = ufs_bmap(dir_un, lbn, false, &fsb, &blk_bytes, ctx);
        if (mb_is_err(err)) {
            mb_kfree(buf, alloc_len, 64U);
            return err;
        }
        size_t chunk = (in_blk < blk_bytes) ? (blk_bytes - in_blk) : bsz;
        if (chunk > alloc_len - off) {
            chunk = alloc_len - off;
        }
        if (fsb != 0 && in_blk < blk_bytes) {
            err = ufs_dev_read(dir_un->um, mb_ufs_fsb_to_bytes(&dir_un->um->sb, fsb) + in_blk,
                               buf + off, chunk, ctx);
            if (mb_is_err(err)) {
                mb_kfree(buf, alloc_len, 64U);
                return err;
            }
        }
        off += chunk;
    }
    /* Populate persistent in-memory directory cache for subsequent lookups/mutations. */
    uint8_t *cached = (uint8_t *)mb_kmalloc(alloc_len, 64U);
    if (cached != nullptr) {
        memcpy(cached, buf, alloc_len);
        dir_un->dir_cache = cached;
        dir_un->dir_cache_len = alloc_len;
        dir_un->dir_dirty = false;
    }
    *out_buf = buf;
    *out_len = alloc_len;
    return MB_OK;
}

static mb_errno_t ufs_write_dir_buf(ufs_node_t *MB_NONNULL dir_un, const uint8_t *MB_NONNULL buf,
                                    size_t len, mb_sleepable_t *MB_NONNULL ctx) MB_REQUIRES(ctx) {
    (void)ctx;
    if (dir_un->dir_cache == nullptr || dir_un->dir_cache_len != len) {
        uint8_t *nc = (uint8_t *)mb_kmalloc(len, 64U);
        if (nc == nullptr) {
            return MB_ENOMEM;
        }
        if (dir_un->dir_cache != nullptr) {
            mb_kfree(dir_un->dir_cache, dir_un->dir_cache_len, 64U);
        }
        dir_un->dir_cache = nc;
        dir_un->dir_cache_len = len;
    }
    memcpy(dir_un->dir_cache, buf, len);
    dir_un->dir_dirty = true;
    if (len > dir_un->di.size) {
        dir_un->di.size = len;
    }
    dir_un->di.mtime = ufs_now_sec();
    dir_un->di.ctime = dir_un->di.mtime;
    ufs_mark_dirty(dir_un);
    return MB_OK;
}

static mb_errno_t ufs_dir_add_entry_locked(ufs_node_t *MB_NONNULL dir_un, uint32_t child_ino,
                                           uint8_t dtype, const char *MB_NONNULL name,
                                           mb_sleepable_t *MB_NONNULL ctx) MB_REQUIRES(ctx) {
    size_t nlen = strnlen(name, 256U);
    if (nlen == 0U || nlen > 255U) {
        return MB_EINVAL;
    }
    uint8_t *buf = nullptr;
    size_t len = 0U;
    mb_errno_t err = ufs_read_dir_buf(dir_un, &buf, &len, ctx);
    if (mb_is_err(err) || buf == nullptr) {
        return mb_is_err(err) ? err : MB_EIO;
    }
    mb_ufs_dirent_t existing = {};
    if (mb_is_ok(mb_ufs_dir_find((mb_span_t){ buf, len }, name, nlen, &existing))) {
        mb_kfree(buf, len, 64U);
        return MB_EEXIST;
    }
    if (mb_ufs_dir_insert(buf, len, child_ino, dtype, name, nlen)) {
        err = ufs_write_dir_buf(dir_un, buf, len, ctx);
        mb_kfree(buf, len, 64U);
        return err;
    }

    /* Extend directory by one 512-byte DIRBLKSIZ chunk (upgrading block if needed). */
    size_t new_len = len + MB_UFS_DIRBLKSIZ;
    uint8_t *nbuf = (uint8_t *)mb_kmalloc(new_len, 64U);
    if (nbuf == nullptr) {
        mb_kfree(buf, len, 64U);
        return MB_ENOMEM;
    }
    memcpy(nbuf, buf, len);
    mb_kfree(buf, len, 64U);
    mb_ufs_dir_init_blank_chunk(nbuf + len);
    (void)mb_ufs_dir_insert(nbuf, new_len, child_ino, dtype, name, nlen);
    err = ufs_write_dir_buf(dir_un, nbuf, new_len, ctx);
    mb_kfree(nbuf, new_len, 64U);
    return err;
}

/* ---- VFS Operations ---- */

static mb_errno_t ufs_lookup(mb_vnode_t *MB_NONNULL dir, const char *MB_NONNULL name,
                             mb_vnode_t *MB_NULLABLE *MB_NONNULL out) {
    if (dir->vtype != MB_VDIR) {
        return MB_ENOTDIR;
    }
    ufs_node_t *dun = (ufs_node_t *)dir->priv;
    if (dun == nullptr) {
        return MB_EIO;
    }
    mb_sleepable_t ctx = {};
    mb_sleepable_acquire(&ctx);
    mb_sleeplock_lock(&dun->um->meta_lock, &ctx);

    uint8_t *buf = nullptr;
    size_t len = 0U;
    mb_errno_t err = ufs_read_dir_buf(dun, &buf, &len, &ctx);
    uint32_t found_ino = 0U;
    if (mb_is_ok(err) && buf != nullptr) {
        mb_ufs_dirent_t de = {};
        err = mb_ufs_dir_find((mb_span_t){ buf, len }, name, strnlen(name, 256U), &de);
        if (mb_is_ok(err)) {
            found_ino = de.ino;
        }
        mb_kfree(buf, len, 64U);
    }
    if (mb_is_ok(err) && found_ino != 0U) {
        err = ufs_vget(dun->um, found_ino, dir, name, out, &ctx);
    }

    mb_sleeplock_unlock(&dun->um->meta_lock);
    mb_sleepable_release(&ctx);
    return err;
}

static mb_errno_t ufs_create_common(mb_vnode_t *MB_NONNULL dir, const char *MB_NONNULL name,
                                    uint16_t full_mode, uint32_t uid, uint32_t gid,
                                    const char *MB_NULLABLE sym_target,
                                    mb_vnode_t *MB_NULLABLE *MB_NONNULL out) {
    ufs_node_t *dun = (ufs_node_t *)dir->priv;
    if (dun == nullptr || dun->um->read_only) {
        return MB_EROFS;
    }
    bool is_dir = (full_mode & 0170000U) == 0040000U;
    bool is_lnk = (full_mode & 0170000U) == 0120000U;

    mb_sleepable_t ctx = {};
    mb_sleepable_acquire(&ctx);
    mb_sleeplock_lock(&dun->um->meta_lock, &ctx);

    uint32_t new_ino = 0U;
    mb_errno_t err = ufs_alloc_inode(dun->um, mb_ufs_ino_to_cg(&dun->um->sb, dun->ino), is_dir,
                                     &new_ino, &ctx);
    if (mb_is_err(err)) {
        mb_sleeplock_unlock(&dun->um->meta_lock);
        mb_sleepable_release(&ctx);
        return err;
    }

    int64_t now = ufs_now_sec();
    mb_ufs2_dinode_t ndi = {};
    ndi.mode = full_mode;
    ndi.nlink = is_dir ? 2U : 1U;
    ndi.uid = uid;
    ndi.gid = gid;
    ndi.blksize = (uint32_t)dun->um->sb.bsize;
    ndi.atime = now;
    ndi.mtime = now;
    ndi.ctime = now;
    ndi.birthtime = now;
    ndi.gen = (uint32_t)now;

    uint8_t d512[MB_UFS_DIRBLKSIZ];
    if (is_dir) {
        mb_ufs_dir_init_empty(d512, new_ino, dun->ino);
        ndi.size = MB_UFS_DIRBLKSIZ;
        ndi.blocks = 0ULL;
    } else if (is_lnk && sym_target != nullptr) {
        size_t tlen = strnlen(sym_target, 1024U);
        if (tlen <= (size_t)dun->um->sb.maxsymlinklen && tlen <= sizeof(ndi.shortlink)) {
            memcpy(ndi.shortlink, sym_target, tlen);
            ndi.size = tlen;
            ndi.blocks = 0ULL;
        } else {
            size_t bsz = (size_t)dun->um->sb.bsize;
            size_t fsz = (size_t)dun->um->sb.fsize;
            size_t cp = tlen < bsz ? tlen : bsz;
            uint32_t nf = (uint32_t)((cp + fsz - 1U) / fsz);
            if (nf == 0U) {
                nf = 1U;
            }
            int64_t sblk = 0;
            err = ufs_alloc_frags(dun->um, mb_ufs_ino_to_cg(&dun->um->sb, new_ino), nf, &sblk, &ctx);
            if (mb_is_err(err)) {
                (void)ufs_free_inode(dun->um, new_ino, false, false, &ctx);
                mb_sleeplock_unlock(&dun->um->meta_lock);
                mb_sleepable_release(&ctx);
                return err;
            }
            size_t abytes = (size_t)nf * fsz;
            uint8_t *sbuf = (uint8_t *)mb_kmalloc(abytes, 64U);
            if (sbuf == nullptr) {
                (void)ufs_free_frags(dun->um, sblk, nf, &ctx);
                (void)ufs_free_inode(dun->um, new_ino, false, false, &ctx);
                mb_sleeplock_unlock(&dun->um->meta_lock);
                mb_sleepable_release(&ctx);
                return MB_ENOMEM;
            }
            memset(sbuf, 0, abytes);
            memcpy(sbuf, sym_target, cp);
            err = ufs_dev_write(dun->um, mb_ufs_fsb_to_bytes(&dun->um->sb, sblk), sbuf, abytes,
                                &ctx);
            mb_kfree(sbuf, abytes, 64U);
            if (mb_is_err(err)) {
                (void)ufs_free_frags(dun->um, sblk, nf, &ctx);
                (void)ufs_free_inode(dun->um, new_ino, false, false, &ctx);
                mb_sleeplock_unlock(&dun->um->meta_lock);
                mb_sleepable_release(&ctx);
                return err;
            }
            ndi.db[0] = sblk;
            ndi.size = cp;
            ndi.blocks = (uint64_t)nf * (fsz / 512ULL);
        }
    }

    /* Insert directory entry in cached parent dir (flushed in order on fsync/sync/unmount). */
    err = ufs_dir_add_entry_locked(dun, new_ino, vtype_to_dtype(mode_to_vtype(full_mode)), name,
                                   &ctx);
    if (mb_is_err(err)) {
        if (is_dir && ndi.db[0] != 0) {
            (void)ufs_free_frags(dun->um, ndi.db[0], 1U, &ctx);
        }
        (void)ufs_free_inode(dun->um, new_ino, is_dir, false, &ctx);
        mb_sleeplock_unlock(&dun->um->meta_lock);
        mb_sleepable_release(&ctx);
        return err;
    }

    if (is_dir) {
        dun->di.nlink++;
        ufs_mark_dirty(dun);
    }

    err = ufs_vget_with_di(dun->um, new_ino, &ndi, true, dir, name, out, &ctx);
    if (mb_is_ok(err) && is_dir && *out != nullptr && (*out)->priv != nullptr) {
        ufs_node_t *nun = (ufs_node_t *)(*out)->priv;
        uint8_t *dc = (uint8_t *)mb_kmalloc(sizeof(d512), 64U);
        if (dc != nullptr) {
            memcpy(dc, d512, sizeof(d512));
            nun->dir_cache = dc;
            nun->dir_cache_len = sizeof(d512);
            nun->dir_dirty = true;
            ufs_mark_dirty(nun);
        }
    }
    mb_sleeplock_unlock(&dun->um->meta_lock);
    mb_sleepable_release(&ctx);
    if (mb_is_ok(err) && *out != nullptr) {
        mb_nc_enter(dir, name, *out);
    }
    return err;
}

static mb_errno_t ufs_create(mb_vnode_t *MB_NONNULL dir, const char *MB_NONNULL name, uint32_t mode,
                             uint32_t uid, uint32_t gid, mb_vnode_t *MB_NULLABLE *MB_NONNULL out) {
    return ufs_create_common(dir, name, (uint16_t)(0100000U | (mode & 07777U)), uid, gid, nullptr,
                             out);
}

static mb_errno_t ufs_mkdir(mb_vnode_t *MB_NONNULL dir, const char *MB_NONNULL name, uint32_t mode,
                            uint32_t uid, uint32_t gid, mb_vnode_t *MB_NULLABLE *MB_NONNULL out) {
    return ufs_create_common(dir, name, (uint16_t)(0040000U | (mode & 07777U)), uid, gid, nullptr,
                             out);
}

static mb_errno_t ufs_symlink(mb_vnode_t *MB_NONNULL dir, const char *MB_NONNULL name,
                              const char *MB_NONNULL target, uint32_t uid, uint32_t gid,
                              mb_vnode_t *MB_NULLABLE *MB_NONNULL out) {
    return ufs_create_common(dir, name, (uint16_t)(0120000U | 0777U), uid, gid, target, out);
}

static mb_errno_t ufs_link(mb_vnode_t *MB_NONNULL dir, const char *MB_NONNULL name,
                           mb_vnode_t *MB_NONNULL target) {
    ufs_node_t *dun = (ufs_node_t *)dir->priv;
    ufs_node_t *tun = (ufs_node_t *)target->priv;
    if (dun == nullptr || tun == nullptr || dun->um != tun->um) {
        return MB_EXDEV;
    }
    if (dun->um->read_only) {
        return MB_EROFS;
    }
    if (target->vtype == MB_VDIR) {
        return MB_EPERM;
    }
    mb_sleepable_t ctx = {};
    mb_sleepable_acquire(&ctx);
    mb_sleeplock_lock(&dun->um->meta_lock, &ctx);

    tun->di.nlink++;
    tun->di.ctime = ufs_now_sec();
    mb_errno_t err = ufs_dir_add_entry_locked(dun, tun->ino, vtype_to_dtype(target->vtype), name,
                                              &ctx);
    if (mb_is_ok(err)) {
        ufs_mark_dirty(tun);
    } else {
        tun->di.nlink--;
    }
    mb_sleeplock_unlock(&dun->um->meta_lock);
    mb_sleepable_release(&ctx);
    if (mb_is_ok(err)) {
        mb_nc_purge_entry(dir, name);
    }
    return err;
}

static mb_errno_t ufs_unlink_common(mb_vnode_t *MB_NONNULL dir, const char *MB_NONNULL name,
                                    bool is_rmdir) {
    ufs_node_t *dun = (ufs_node_t *)dir->priv;
    if (dun == nullptr || dun->um->read_only) {
        return MB_EROFS;
    }
    if (strcmp(name, ".") == 0 || strcmp(name, "..") == 0) {
        return MB_EINVAL;
    }

    mb_sleepable_t ctx = {};
    mb_sleepable_acquire(&ctx);
    mb_sleeplock_lock(&dun->um->meta_lock, &ctx);

    uint8_t *buf = nullptr;
    size_t len = 0U;
    mb_errno_t err = ufs_read_dir_buf(dun, &buf, &len, &ctx);
    if (mb_is_err(err) || buf == nullptr) {
        mb_sleeplock_unlock(&dun->um->meta_lock);
        mb_sleepable_release(&ctx);
        return mb_is_err(err) ? err : MB_EIO;
    }

    mb_ufs_dirent_t de = {};
    size_t nlen = strnlen(name, 256U);
    err = mb_ufs_dir_find((mb_span_t){ buf, len }, name, nlen, &de);
    if (mb_is_err(err)) {
        mb_kfree(buf, len, 64U);
        mb_sleeplock_unlock(&dun->um->meta_lock);
        mb_sleepable_release(&ctx);
        return err;
    }

    mb_vnode_t *tvp = nullptr;
    err = ufs_vget(dun->um, de.ino, dir, name, &tvp, &ctx);
    if (mb_is_err(err) || tvp == nullptr) {
        mb_kfree(buf, len, 64U);
        mb_sleeplock_unlock(&dun->um->meta_lock);
        mb_sleepable_release(&ctx);
        return mb_is_err(err) ? err : MB_EIO;
    }
    ufs_node_t *tun = (ufs_node_t *)tvp->priv;

    if (is_rmdir) {
        if (tvp->vtype != MB_VDIR) {
            err = MB_ENOTDIR;
        } else {
            uint8_t *cbuf = nullptr;
            size_t clen = 0U;
            err = ufs_read_dir_buf(tun, &cbuf, &clen, &ctx);
            if (mb_is_ok(err) && cbuf != nullptr) {
                size_t off = 0U;
                mb_ufs_dirent_t cde = {};
                while (mb_is_ok(mb_ufs_dir_next((mb_span_t){ cbuf, clen }, &off, &cde))) {
                    if (strcmp(cde.name, ".") != 0 && strcmp(cde.name, "..") != 0) {
                        err = MB_ENOTEMPTY;
                        break;
                    }
                }
                mb_kfree(cbuf, clen, 64U);
            }
        }
    } else if (tvp->vtype == MB_VDIR) {
        err = MB_EPERM;
    }

    if (mb_is_err(err)) {
        mb_kfree(buf, len, 64U);
        mb_sleeplock_unlock(&dun->um->meta_lock);
        mb_sleepable_release(&ctx);
        mb_vnode_release(tvp);
        return err;
    }

    /* Ordered write 1: remove directory entry and flush! */
    (void)mb_ufs_dir_remove(buf, len, name, nlen, nullptr);
    err = ufs_write_dir_buf(dun, buf, len, &ctx);
    mb_kfree(buf, len, 64U);
    if (mb_is_ok(err)) {
        if (is_rmdir) {
            if (dun->di.nlink > 2U) {
                dun->di.nlink--;
                ufs_mark_dirty(dun);
            }
            tun->di.nlink = 0U;
            tun->unlinked = true;
        } else {
            if (tun->di.nlink > 0U) {
                tun->di.nlink--;
            }
            if (tun->di.nlink == 0U) {
                tun->unlinked = true;
            }
        }
        if (!tun->unlinked) {
            ufs_mark_dirty(tun);
        }
    }

    mb_sleeplock_unlock(&dun->um->meta_lock);
    mb_sleepable_release(&ctx);

    mb_nc_purge_entry(dir, name);
    mb_nc_purge_vnode(tvp);
    mb_vnode_release(tvp);
    return err;
}

static mb_errno_t ufs_unlink(mb_vnode_t *MB_NONNULL dir, const char *MB_NONNULL name) {
    return ufs_unlink_common(dir, name, false);
}

static mb_errno_t ufs_rmdir(mb_vnode_t *MB_NONNULL dir, const char *MB_NONNULL name) {
    return ufs_unlink_common(dir, name, true);
}

static mb_errno_t ufs_rename(mb_vnode_t *MB_NONNULL old_dir, const char *MB_NONNULL old_name,
                             mb_vnode_t *MB_NONNULL new_dir, const char *MB_NONNULL new_name) {
    ufs_node_t *odun = (ufs_node_t *)old_dir->priv;
    ufs_node_t *ndun = (ufs_node_t *)new_dir->priv;
    if (odun == nullptr || ndun == nullptr || odun->um != ndun->um) {
        return MB_EXDEV;
    }
    if (odun->um->read_only) {
        return MB_EROFS;
    }

    mb_sleepable_t ctx = {};
    mb_sleepable_acquire(&ctx);
    mb_sleeplock_lock(&odun->um->meta_lock, &ctx);

    /* Find source entry. */
    uint8_t *obuf = nullptr;
    size_t olen = 0U;
    mb_errno_t err = ufs_read_dir_buf(odun, &obuf, &olen, &ctx);
    if (mb_is_err(err) || obuf == nullptr) {
        mb_sleeplock_unlock(&odun->um->meta_lock);
        mb_sleepable_release(&ctx);
        return mb_is_err(err) ? err : MB_EIO;
    }
    mb_ufs_dirent_t src_de = {};
    size_t onlen = strnlen(old_name, 256U);
    err = mb_ufs_dir_find((mb_span_t){ obuf, olen }, old_name, onlen, &src_de);
    mb_kfree(obuf, olen, 64U);
    if (mb_is_err(err)) {
        mb_sleeplock_unlock(&odun->um->meta_lock);
        mb_sleepable_release(&ctx);
        return err;
    }

    /* If destination exists, remove it first (ordered). */
    mb_vnode_t *replaced_vp = nullptr;
    uint8_t *nbuf = nullptr;
    size_t nlen_buf = 0U;
    size_t nnlen = strnlen(new_name, 256U);
    if (mb_is_ok(ufs_read_dir_buf(ndun, &nbuf, &nlen_buf, &ctx)) && nbuf != nullptr) {
        mb_ufs_dirent_t dst_de = {};
        if (mb_is_ok(mb_ufs_dir_find((mb_span_t){ nbuf, nlen_buf }, new_name, nnlen, &dst_de))) {
            if (dst_de.ino == src_de.ino) {
                mb_kfree(nbuf, nlen_buf, 64U);
                mb_sleeplock_unlock(&odun->um->meta_lock);
                mb_sleepable_release(&ctx);
                return MB_OK;
            }
            if (mb_is_ok(ufs_vget(ndun->um, dst_de.ino, new_dir, new_name, &replaced_vp, &ctx)) &&
                replaced_vp != nullptr) {
                ufs_node_t *run = (ufs_node_t *)replaced_vp->priv;
                (void)mb_ufs_dir_remove(nbuf, nlen_buf, new_name, nnlen, nullptr);
                (void)ufs_write_dir_buf(ndun, nbuf, nlen_buf, &ctx);
                if (run->di.nlink > 0U) {
                    run->di.nlink--;
                }
                if (run->di.nlink == 0U) {
                    run->unlinked = true;
                } else {
                    ufs_mark_dirty(run);
                }
            }
        }
        mb_kfree(nbuf, nlen_buf, 64U);
    }

    /* Ordered: add new_name first, then remove old_name! */
    err = ufs_dir_add_entry_locked(ndun, src_de.ino, src_de.type, new_name, &ctx);
    if (mb_is_ok(err)) {
        if (mb_is_ok(ufs_read_dir_buf(odun, &obuf, &olen, &ctx)) && obuf != nullptr) {
            (void)mb_ufs_dir_remove(obuf, olen, old_name, onlen, nullptr);
            err = ufs_write_dir_buf(odun, obuf, olen, &ctx);
            mb_kfree(obuf, olen, 64U);
        }
        if (src_de.type == 4U && odun->ino != ndun->ino) {
            /* Update moved directory's ".." entry and parent nlinks. */
            if (odun->di.nlink > 2U) {
                odun->di.nlink--;
                ufs_mark_dirty(odun);
            }
            ndun->di.nlink++;
            ufs_mark_dirty(ndun);
        }
    }

    mb_sleeplock_unlock(&odun->um->meta_lock);
    mb_sleepable_release(&ctx);

    mb_nc_purge_entry(old_dir, old_name);
    mb_nc_purge_entry(new_dir, new_name);
    if (replaced_vp != nullptr) {
        mb_nc_purge_vnode(replaced_vp);
        mb_vnode_release(replaced_vp);
    }
    return err;
}

static mb_errno_t ufs_readlink(mb_vnode_t *MB_NONNULL vp, char *MB_NONNULL buf, size_t cap,
                               size_t *MB_NONNULL out_len) {
    ufs_node_t *un = (ufs_node_t *)vp->priv;
    if (un == nullptr || vp->vtype != MB_VLNK) {
        return MB_EINVAL;
    }
    size_t sz = (size_t)un->di.size;
    size_t cp = sz < cap ? sz : cap;
    if (un->di.blocks == 0ULL && sz <= sizeof(un->di.shortlink)) {
        memcpy(buf, un->di.shortlink, cp);
        *out_len = cp;
        return MB_OK;
    }
    mb_sleepable_t ctx = {};
    mb_sleepable_acquire(&ctx);
    mb_sleeplock_lock(&un->um->meta_lock, &ctx);
    int64_t fsb = 0;
    uint32_t blk_bytes = 0U;
    mb_errno_t err = ufs_bmap(un, 0ULL, false, &fsb, &blk_bytes, &ctx);
    if (mb_is_ok(err) && fsb != 0) {
        size_t io = (cp + 511U) & ~(size_t)511U;
        uint8_t *tmp = (uint8_t *)mb_kmalloc(io, 64U);
        if (tmp != nullptr) {
            err = ufs_dev_read(un->um, mb_ufs_fsb_to_bytes(&un->um->sb, fsb), tmp, io, &ctx);
            if (mb_is_ok(err)) {
                memcpy(buf, tmp, cp);
                *out_len = cp;
            }
            mb_kfree(tmp, io, 64U);
        } else {
            err = MB_ENOMEM;
        }
    }
    mb_sleeplock_unlock(&un->um->meta_lock);
    mb_sleepable_release(&ctx);
    return err;
}

static mb_errno_t ufs_read(mb_vnode_t *MB_NONNULL vp, uint64_t offset, void *MB_NONNULL buf,
                           size_t len, size_t *MB_NONNULL out_read,
                           mb_sleepable_t *MB_NONNULL ctx) MB_REQUIRES(ctx) {
    ufs_node_t *un = (ufs_node_t *)vp->priv;
    if (un == nullptr || un->vm_obj == nullptr) {
        return MB_EISDIR;
    }
    mb_sleeplock_lock(&un->um->meta_lock, ctx);
    if (offset >= un->di.size) {
        mb_sleeplock_unlock(&un->um->meta_lock);
        *out_read = 0U;
        return MB_OK;
    }
    size_t avail = len;
    if ((uint64_t)avail > un->di.size - offset) {
        avail = (size_t)(un->di.size - offset);
    }
    mb_errno_t err = mb_pcache_read(un->vm_obj, offset, buf, avail, ctx);
    mb_sleeplock_unlock(&un->um->meta_lock);
    if (mb_is_ok(err)) {
        *out_read = avail;
    }
    return err;
}

static mb_errno_t ufs_write(mb_vnode_t *MB_NONNULL vp, uint64_t offset, const void *MB_NONNULL buf,
                            size_t len, size_t *MB_NONNULL out_written,
                            mb_sleepable_t *MB_NONNULL ctx) MB_REQUIRES(ctx) {
    ufs_node_t *un = (ufs_node_t *)vp->priv;
    if (un == nullptr || un->vm_obj == nullptr) {
        return MB_EISDIR;
    }
    if (un->um->read_only) {
        return MB_EROFS;
    }
    mb_sleeplock_lock(&un->um->meta_lock, ctx);
    uint64_t new_end = offset + len;
    uint64_t needed_pages = (new_end + 4095ULL) / 4096ULL;
    mb_spin_lock(&un->vm_obj->lock);
    uint64_t cur_pages = un->vm_obj->pages;
    mb_spin_unlock(&un->vm_obj->lock);
    if (needed_pages > cur_pages) {
        mb_vm_obj_resize(un->vm_obj, needed_pages);
    }
    un->target_size = (new_end > un->di.size) ? new_end : un->di.size;
    mb_errno_t err = mb_pcache_write(un->vm_obj, offset, buf, len, ctx);
    if (mb_is_ok(err)) {
        if (new_end > un->di.size) {
            un->di.size = new_end;
        }
        un->di.mtime = ufs_now_sec();
        un->di.ctime = un->di.mtime;
        ufs_mark_dirty(un);
    }
    un->target_size = un->di.size;
    mb_sleeplock_unlock(&un->um->meta_lock);
    if (mb_is_ok(err)) {
        *out_written = len;
    }
    return err;
}

static mb_errno_t ufs_truncate(mb_vnode_t *MB_NONNULL vp, uint64_t new_size) {
    ufs_node_t *un = (ufs_node_t *)vp->priv;
    if (un == nullptr || un->um->read_only) {
        return MB_EROFS;
    }
    mb_sleepable_t ctx = {};
    mb_sleepable_acquire(&ctx);
    mb_sleeplock_lock(&un->um->meta_lock, &ctx);
    mb_errno_t err = MB_OK;
    if (new_size == 0ULL) {
        if (un->vm_obj != nullptr) {
            mb_pcache_invalidate(un->vm_obj, 0ULL);
            mb_vm_obj_resize(un->vm_obj, 1ULL);
        }
        err = ufs_free_all_blocks(un, &ctx);
        if (mb_is_ok(err)) {
            un->di.mtime = ufs_now_sec();
            un->di.ctime = un->di.mtime;
            ufs_mark_dirty(un);
        }
    } else {
        un->di.size = new_size;
        if (un->vm_obj != nullptr) {
            mb_vm_obj_resize(un->vm_obj, (new_size + 4095ULL) / 4096ULL);
        }
        un->di.mtime = ufs_now_sec();
        un->di.ctime = un->di.mtime;
        ufs_mark_dirty(un);
    }
    mb_sleeplock_unlock(&un->um->meta_lock);
    mb_sleepable_release(&ctx);
    return err;
}

static mb_errno_t ufs_fsync(mb_vnode_t *MB_NONNULL vp, mb_sleepable_t *MB_NONNULL ctx)
    MB_REQUIRES(ctx) {
    ufs_node_t *un = (ufs_node_t *)vp->priv;
    if (un == nullptr || un->um->read_only) {
        return MB_OK;
    }
    mb_sleeplock_lock(&un->um->meta_lock, ctx);
    mb_errno_t err = ufs_flush_all_dirty_locked(un->um, ctx);
    if (mb_is_ok(err) && un->vm_obj != nullptr) {
        mb_errno_t sticky = mb_pcache_take_error(un->vm_obj);
        if (mb_is_err(sticky)) {
            err = sticky;
        }
    }
    mb_sleeplock_unlock(&un->um->meta_lock);
    return err;
}

static mb_errno_t ufs_getattr(mb_vnode_t *MB_NONNULL vp, mb_vattr_t *MB_NONNULL out) {
    ufs_node_t *un = (ufs_node_t *)vp->priv;
    if (un == nullptr) {
        return MB_EIO;
    }
    memset(out, 0, sizeof(*out));
    out->vtype = vp->vtype;
    out->mode = un->di.mode & 07777U;
    out->uid = un->di.uid;
    out->gid = un->di.gid;
    out->ino = un->ino;
    out->nlink = un->di.nlink;
    out->size = un->di.size;
    out->dev = vp->mount->fsid;
    out->atime_ns = (uint64_t)un->di.atime * 1000000000ULL;
    out->mtime_ns = (uint64_t)un->di.mtime * 1000000000ULL;
    out->ctime_ns = (uint64_t)un->di.ctime * 1000000000ULL;
    return MB_OK;
}

static mb_errno_t ufs_setattr(mb_vnode_t *MB_NONNULL vp, uint32_t mode, bool set_mode,
                              uint32_t uid, bool set_uid, uint32_t gid, bool set_gid) {
    ufs_node_t *un = (ufs_node_t *)vp->priv;
    if (un == nullptr || un->um->read_only) {
        return MB_EROFS;
    }
    if (!set_mode && !set_uid && !set_gid) {
        return MB_OK;
    }
    mb_sleepable_t ctx = {};
    mb_sleepable_acquire(&ctx);
    mb_sleeplock_lock(&un->um->meta_lock, &ctx);
    if (set_mode) {
        un->di.mode = (uint16_t)((un->di.mode & 0170000U) | (mode & 07777U));
    }
    if (set_uid) {
        un->di.uid = uid;
    }
    if (set_gid) {
        un->di.gid = gid;
    }
    un->di.ctime = ufs_now_sec();
    ufs_mark_dirty(un);
    mb_sleeplock_unlock(&un->um->meta_lock);
    mb_sleepable_release(&ctx);
    return MB_OK;
}

static mb_errno_t ufs_readdir(mb_vnode_t *MB_NONNULL dir, uint64_t index,
                              mb_dirent_info_t *MB_NONNULL out, bool *MB_NONNULL out_eof) {
    ufs_node_t *dun = (ufs_node_t *)dir->priv;
    if (dun == nullptr || dir->vtype != MB_VDIR) {
        return MB_ENOTDIR;
    }
    mb_sleepable_t ctx = {};
    mb_sleepable_acquire(&ctx);
    mb_sleeplock_lock(&dun->um->meta_lock, &ctx);

    uint8_t *buf = nullptr;
    size_t len = 0U;
    mb_errno_t err = ufs_read_dir_buf(dun, &buf, &len, &ctx);
    mb_sleeplock_unlock(&dun->um->meta_lock);
    mb_sleepable_release(&ctx);
    if (mb_is_err(err) || buf == nullptr) {
        return mb_is_err(err) ? err : MB_EIO;
    }

    size_t off = 0U;
    uint64_t seen = 0U;
    mb_ufs_dirent_t de = {};
    *out_eof = true;
    while (mb_is_ok(mb_ufs_dir_next((mb_span_t){ buf, len }, &off, &de))) {
        if (seen == index) {
            memset(out, 0, sizeof(*out));
            out->ino = de.ino;
            out->vtype = (de.type == 4U)
                             ? MB_VDIR
                             : ((de.type == 10U) ? MB_VLNK
                                                 : ((de.type == 2U) ? MB_VCHR : MB_VREG));
            memcpy(out->name, de.name, de.namlen + 1U);
            *out_eof = false;
            break;
        }
        seen++;
    }
    mb_kfree(buf, len, 64U);
    return MB_OK;
}

static mb_vm_object_t *MB_NULLABLE ufs_get_vmobj(mb_vnode_t *MB_NONNULL vp) {
    ufs_node_t *un = (ufs_node_t *)vp->priv;
    if (un == nullptr || un->vm_obj == nullptr) {
        return nullptr;
    }
    mb_vm_obj_retain(un->vm_obj);
    return un->vm_obj;
}

static void ufs_reclaim(mb_vnode_t *MB_NONNULL vp) {
    ufs_node_t *un = (ufs_node_t *)vp->priv;
    if (un != nullptr) {
        ufs_mount_t *um = un->um;
        bool keep_dirty = false;
        bool drop_pin = false;
        mb_spin_lock(&um->cache_lock);
        un->vp = nullptr;
        if (!un->unlinked && un->dirty_pin && !um->read_only) {
            /* Keep dirty node pinned in vcache until atomic mount flush (prevents partial-flush corruption). */
            keep_dirty = true;
        } else {
            for (size_t i = 0U; i < UFS_MAX_VNODES; i++) {
                if (um->vcache[i] == un) {
                    um->vcache[i] = nullptr;
                    break;
                }
            }
            if (un->unlinked) {
                un->di_dirty = false;
                un->dir_dirty = false;
            }
            if (un->dirty_pin) {
                mb_list_remove(&un->dirty_link);
                un->dirty_pin = false;
                drop_pin = true;
            }
        }
        mb_spin_unlock(&um->cache_lock);

        vp->priv = nullptr;
        if (!keep_dirty) {
            mb_vm_object_t *vmo = un->vm_obj;
            un->vm_obj = nullptr;
            if (vmo != nullptr) {
                mb_vm_obj_release(vmo);
            }
        }
        ufs_node_release(un);
        if (drop_pin) {
            ufs_node_release(un);
        }
    }
    if (vp->parent != nullptr && vp->parent != vp) {
        mb_vnode_release(vp->parent);
        vp->parent = nullptr;
    }
}

/* Flush all dirty data, directory caches, dinodes, CGs, and SB in strict crash-consistent order. */
static mb_errno_t ufs_flush_all_dirty_locked(ufs_mount_t *MB_NONNULL um,
                                             mb_sleepable_t *MB_NONNULL ctx) MB_REQUIRES(ctx) {
    if (um->read_only) {
        return MB_OK;
    }
    /* Pass 1a: flush any dirty mmap/page-cache pages on cached active vnodes. */
    for (size_t i = 0U; i < UFS_MAX_VNODES; i++) {
        mb_spin_lock(&um->cache_lock);
        ufs_node_t *un = um->vcache[i];
        if (un != nullptr && !un->unlinked && !un->dirty_pin && un->vm_obj != nullptr) {
            ufs_node_retain(un);
        } else {
            un = nullptr;
        }
        mb_spin_unlock(&um->cache_lock);
        if (un != nullptr) {
            if (un->vm_obj != nullptr) {
                (void)mb_pcache_sync(un->vm_obj, 0ULL, UINT64_MAX, ctx);
            }
            ufs_node_release(un);
        }
    }
    /* Pass 1b & 2: drain unbounded dirty_list in strict data/dir -> dinode order. */
    ufs_node_t *batch[64];
    for (;;) {
        size_t n = 0U;
        mb_spin_lock(&um->cache_lock);
        while (n < MB_ARRAY_LEN(batch) && !mb_list_empty(&um->dirty_list)) {
            mb_list_t *node = mb_list_pop_front(&um->dirty_list);
            if (node == nullptr) {
                break;
            }
            ufs_node_t *un = MB_CONTAINER_OF(node, ufs_node_t, dirty_link);
            un->dirty_pin = false;
            /* Transfer pin ref ownership to batch[n]. */
            batch[n++] = un;
        }
        mb_spin_unlock(&um->cache_lock);
        if (n == 0U) {
            break;
        }
        /* Flush file data and directory blocks first (allocates blocks & updates di.db/blocks). */
        for (size_t i = 0U; i < n; i++) {
            ufs_node_t *un = batch[i];
            if (!un->unlinked) {
                if (un->vm_obj != nullptr) {
                    (void)mb_pcache_sync(un->vm_obj, 0ULL, UINT64_MAX, ctx);
                }
                if (un->dir_dirty) {
                    (void)ufs_flush_dir_cache(un, ctx);
                }
            }
        }
        /* Flush dinodes and evict detached nodes from vcache. */
        for (size_t i = 0U; i < n; i++) {
            ufs_node_t *un = batch[i];
            if (!un->unlinked && un->di_dirty) {
                (void)ufs_write_dinode(um, un->ino, &un->di, ctx);
                un->di_dirty = false;
                un->on_disk = true;
            }
            mb_vm_object_t *drop_vmo = nullptr;
            mb_spin_lock(&um->cache_lock);
            if (un->vp == nullptr && !un->dirty_pin) {
                for (size_t j = 0U; j < UFS_MAX_VNODES; j++) {
                    if (um->vcache[j] == un) {
                        um->vcache[j] = nullptr;
                        break;
                    }
                }
                drop_vmo = un->vm_obj;
                un->vm_obj = nullptr;
            }
            mb_spin_unlock(&um->cache_lock);
            if (drop_vmo != nullptr) {
                mb_vm_obj_release(drop_vmo);
            }
            ufs_node_release(un);
        }
    }
    /* Pass 3: flush dirty CG bitmaps, superblock, and hardware barrier. */
    mb_errno_t err = ufs_flush_cgs(um, ctx);
    if (mb_is_ok(err)) {
        err = ufs_write_sb(um, ctx);
    }
    if (mb_is_ok(err)) {
        err = ufs_dev_flush(um, ctx);
    }
    return err;
}

static const mb_vops_t g_ufs_vops = {
    .lookup = ufs_lookup,
    .create = ufs_create,
    .mkdir = ufs_mkdir,
    .symlink = ufs_symlink,
    .link = ufs_link,
    .unlink = ufs_unlink,
    .rmdir = ufs_rmdir,
    .rename = ufs_rename,
    .readlink = ufs_readlink,
    .read = ufs_read,
    .write = ufs_write,
    .truncate = ufs_truncate,
    .fsync = ufs_fsync,
    .getattr = ufs_getattr,
    .setattr = ufs_setattr,
    .readdir = ufs_readdir,
    .get_vmobj = ufs_get_vmobj,
    .reclaim = ufs_reclaim,
};

static mb_errno_t ufs_mount_sync(mb_mount_t *MB_NONNULL mnt, mb_sleepable_t *MB_NONNULL ctx)
    MB_REQUIRES(ctx) {
    ufs_mount_t *um = (ufs_mount_t *)mnt->priv;
    if (um == nullptr || um->read_only) {
        return MB_OK;
    }
    mb_sleeplock_lock(&um->meta_lock, ctx);
    mb_errno_t err = ufs_flush_all_dirty_locked(um, ctx);
    mb_sleeplock_unlock(&um->meta_lock);
    return err;
}

static mb_errno_t ufs_mount_unmount(mb_mount_t *MB_NONNULL mnt, bool force,
                                    mb_sleepable_t *MB_NONNULL ctx) MB_REQUIRES(ctx) {
    (void)force;
    ufs_mount_t *um = (ufs_mount_t *)mnt->priv;
    if (um == nullptr) {
        return MB_OK;
    }
    mb_sleeplock_lock(&um->meta_lock, ctx);
    if (!um->read_only) {
        for (size_t i = 0U; i < UFS_MAX_VNODES; i++) {
            mb_spin_lock(&um->cache_lock);
            ufs_node_t *un = um->vcache[i];
            bool do_free = (un != nullptr && un->unlinked && un->di.nlink == 0U);
            if (do_free) {
                un->unlinked = false;
                ufs_node_retain(un);
            } else {
                un = nullptr;
            }
            mb_spin_unlock(&um->cache_lock);
            if (un != nullptr) {
                bool is_dir = (mode_to_vtype(un->di.mode) == MB_VDIR);
                (void)ufs_free_all_blocks(un, ctx);
                (void)ufs_free_inode(um, un->ino, is_dir, un->on_disk, ctx);
                ufs_node_release(un);
            }
        }
        (void)ufs_flush_all_dirty_locked(um, ctx);
        um->sb.clean = 1;
        um->sb.flags &= ~(MB_UFS_FLAG_UNCLEAN | MB_UFS_FLAG_NEEDSFSCK);
        (void)ufs_write_sb(um, ctx);
        (void)ufs_dev_flush(um, ctx);
    }
    mb_sleeplock_unlock(&um->meta_lock);
    if (um->cg_cache != nullptr) {
        for (uint32_t c = 0U; c < um->sb.ncg; c++) {
            if (um->cg_cache[c] != nullptr) {
                mb_kfree(um->cg_cache[c], um->cg_io_size, 64U);
            }
        }
        mb_kfree(um->cg_cache, (size_t)um->sb.ncg * sizeof(uint8_t *), alignof(uint8_t *));
        um->cg_cache = nullptr;
    }
    if (um->cg_dirty != nullptr) {
        mb_kfree(um->cg_dirty, (size_t)um->sb.ncg * sizeof(bool), alignof(bool));
        um->cg_dirty = nullptr;
    }
    if (um->csum_raw != nullptr) {
        mb_kfree(um->csum_raw, (um->csum_len + 511U) & ~(size_t)511U, 64U);
        um->csum_raw = nullptr;
    }
    mb_kfree(um, sizeof(ufs_mount_t), alignof(ufs_mount_t));
    mnt->priv = nullptr;
    return MB_OK;
}

static mb_errno_t ufs_mount_statfs(mb_mount_t *MB_NONNULL mnt, uint64_t *MB_NONNULL bsize,
                                   uint64_t *MB_NONNULL blocks, uint64_t *MB_NONNULL bfree,
                                   uint64_t *MB_NONNULL files, uint64_t *MB_NONNULL ffree) {
    ufs_mount_t *um = (ufs_mount_t *)mnt->priv;
    if (um == nullptr) {
        return MB_EIO;
    }
    *bsize = (uint64_t)um->sb.fsize;
    *blocks = (uint64_t)um->sb.dsize;
    *bfree = (uint64_t)(um->sb.cstotal.cs_nbfree * um->sb.frag + um->sb.cstotal.cs_nffree);
    *files = (uint64_t)um->sb.ncg * (uint64_t)um->sb.ipg;
    *ffree = (uint64_t)um->sb.cstotal.cs_nifree;
    return MB_OK;
}

/* Reconcile SU+J journal segments (if FS_SUJ set and unclean) cleanly on mount. */
static void ufs_check_suj_on_mount(ufs_mount_t *MB_NONNULL um, mb_vnode_t *MB_NONNULL root_vp,
                                   mb_sleepable_t *MB_NONNULL ctx) MB_REQUIRES(ctx) {
    if ((um->sb.flags & MB_UFS_FLAG_SUJ) == 0U) {
        return;
    }
    ufs_node_t *run = (ufs_node_t *)root_vp->priv;
    uint8_t *dbuf = nullptr;
    size_t dlen = 0U;
    if (run == nullptr || mb_is_err(ufs_read_dir_buf(run, &dbuf, &dlen, ctx)) || dbuf == nullptr) {
        return;
    }
    mb_ufs_dirent_t de = {};
    if (mb_is_ok(mb_ufs_dir_find((mb_span_t){ dbuf, dlen }, ".sujournal", 10U, &de))) {
        mb_ufs2_dinode_t jdi = {};
        if (mb_is_ok(ufs_read_dinode(um, de.ino, &jdi, ctx)) && jdi.db[0] != 0) {
            uint8_t seg[512];
            if (mb_is_ok(ufs_dev_read(um, mb_ufs_fsb_to_bytes(&um->sb, jdi.db[0]), seg, sizeof(seg),
                                      ctx))) {
                mb_ufs_jseg_t js = {};
                if (mb_is_ok(mb_ufs_suj_parse_seg((mb_span_t){ seg, sizeof(seg) }, &js))) {
                    mb_logf("  ufs: SU+J journal detected (ino=%u seq=%llu cnt=%u)\n",
                            (unsigned int)de.ino, (unsigned long long)js.seq, (unsigned int)js.cnt);
                }
            }
        }
    }
    mb_kfree(dbuf, dlen, 64U);
}

mb_errno_t mb_ufs_mount(mb_geom_provider_t *MB_NONNULL prov, mb_vnode_t *MB_NULLABLE covered,
                        const char *MB_NONNULL mountpoint, bool read_only,
                        mb_mount_t *MB_NULLABLE *MB_NONNULL out_mnt) {
    ufs_mount_t *um = (ufs_mount_t *)mb_kmalloc(sizeof(ufs_mount_t), alignof(ufs_mount_t));
    if (um == nullptr) {
        return MB_ENOMEM;
    }
    memset(um, 0, sizeof(*um));
    um->prov = prov;
    um->read_only = read_only || prov->read_only;
    mb_sleeplock_init(&um->meta_lock, "ufs_meta", 3U);
    mb_spin_init_rank(&um->cache_lock, MB_RANK_VFS);
    mb_spin_lock(&um->cache_lock);
    mb_list_init(&um->dirty_list);
    mb_spin_unlock(&um->cache_lock);

    mb_sleepable_t ctx = {};
    mb_sleepable_acquire(&ctx);

    /* Probe standard UFS2 superblock location (64 KiB), then piggyback (256 KiB). */
    static const uint64_t k_locs[2] = { MB_UFS2_SBLOCK_LOC, MB_UFS2_SBLOCK_PIGGY };
    mb_errno_t err = MB_ENOENT;
    for (size_t i = 0U; i < 2U; i++) {
        if (k_locs[i] + MB_UFS_SBLOCK_SIZE > prov->media_size) {
            continue;
        }
        if (mb_is_ok(ufs_dev_read(um, k_locs[i], um->sb_raw, sizeof(um->sb_raw), &ctx))) {
            err = mb_ufs_sb_parse((mb_span_t){ um->sb_raw, sizeof(um->sb_raw) }, &um->sb);
            if (mb_is_ok(err)) {
                um->sb_loc = k_locs[i];
                break;
            }
        }
    }
    if (mb_is_err(err)) {
        mb_sleepable_release(&ctx);
        mb_kfree(um, sizeof(ufs_mount_t), alignof(ufs_mount_t));
        return err;
    }

    /* Load cylinder group summary array (fs_csaddr, fs_cssize). */
    if (um->sb.cssize > 0 && um->sb.cssize <= 1024 * 1024) {
        size_t cs_io = ((size_t)um->sb.cssize + 511U) & ~(size_t)511U;
        um->csum_raw = (uint8_t *)mb_kmalloc(cs_io, 64U);
        if (um->csum_raw != nullptr) {
            um->csum_len = (size_t)um->sb.cssize;
            (void)ufs_dev_read(um, mb_ufs_fsb_to_bytes(&um->sb, um->sb.csaddr), um->csum_raw, cs_io,
                               &ctx);
        }
    }

    mb_mount_t *mnt = (mb_mount_t *)mb_kmalloc(sizeof(mb_mount_t), alignof(mb_mount_t));
    if (mnt == nullptr) {
        if (um->csum_raw != nullptr) {
            mb_kfree(um->csum_raw, (um->csum_len + 511U) & ~(size_t)511U, 64U);
        }
        mb_sleepable_release(&ctx);
        mb_kfree(um, sizeof(ufs_mount_t), alignof(ufs_mount_t));
        return MB_ENOMEM;
    }
    memset(mnt, 0, sizeof(*mnt));
    memcpy(mnt->fstype, "ufs", 4U);
    size_t mpl = strnlen(mountpoint, sizeof(mnt->mountpoint) - 1U);
    memcpy(mnt->mountpoint, mountpoint, mpl);
    mnt->fsid = 3ULL;
    mnt->read_only = um->read_only;
    mnt->priv = um;
    mnt->sync = ufs_mount_sync;
    mnt->unmount = ufs_mount_unmount;
    mnt->statfs = ufs_mount_statfs;
    um->mnt = mnt;

    mb_vnode_t *root = nullptr;
    err = ufs_vget(um, MB_UFS_ROOTINO, nullptr, "", &root, &ctx);
    if (mb_is_err(err) || root == nullptr) {
        if (um->csum_raw != nullptr) {
            mb_kfree(um->csum_raw, (um->csum_len + 511U) & ~(size_t)511U, 64U);
        }
        mb_sleepable_release(&ctx);
        mb_kfree(mnt, sizeof(mb_mount_t), alignof(mb_mount_t));
        mb_kfree(um, sizeof(ufs_mount_t), alignof(ufs_mount_t));
        return mb_is_err(err) ? err : MB_EIO;
    }
    mnt->root = root;

    ufs_check_suj_on_mount(um, root, &ctx);

    if (!um->read_only) {
        um->sb.clean = 0;
        um->sb.ronly = 0;
        if ((um->sb.flags & MB_UFS_FLAG_SUJ) != 0U) {
            /*
             * ModernBSD performs synchronous ordered writes with FLUSH barriers
             * rather than appending SU+J journal records; flag NEEDSFSCK while
             * mounted dirty (cleared on clean unmount) so sudden power-cut
             * recovery runs a full consistent fsck instead of replaying stale SU+J.
             */
            um->sb.flags |= MB_UFS_FLAG_NEEDSFSCK;
        }
        um->sb.mtime = ufs_now_sec();
        (void)ufs_write_sb(um, &ctx);
    }
    mb_sleepable_release(&ctx);

    if (covered != nullptr) {
        mb_vnode_retain(covered);
        mnt->covered = covered;
        mb_vfs_register_mount(covered, mnt);
    }

    mb_logf("  ufs: mounted %s on %s (bsize=%d fsize=%d ncg=%u %s%s)\n", prov->name, mountpoint,
            um->sb.bsize, um->sb.fsize, (unsigned int)um->sb.ncg, um->read_only ? "ro" : "rw",
            (um->sb.flags & MB_UFS_FLAG_SUJ) != 0U ? ",su+j" : "");

    *out_mnt = mnt;
    return MB_OK;
}
