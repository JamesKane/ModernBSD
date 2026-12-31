/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026, James R Kane */
/*
 * Layer 5 Native ZFS-Lite Read-Only Filesystem Driver (Track Z1,
 * docs/lld/zfs-read.md). Zero raw-boundary lines, zero SPL, zero CDDL.
 *
 * Supports SPA v5000 single-disk, simple stripe, and 2/3-way mirror vdevs
 * with end-to-end checksum verification (Fletcher2/4, SHA-256, SHA-512/256,
 * BLAKE3) and mirror self-healing failover, LZ4/ZSTD/LZJB/ZLE decompression,
 * MicroZAP/FatZAP, SA & legacy znodes, unified L3 page cache (mb_vm_object_t),
 * and virtual .zfs/snapshot/<name>/ directories.
 */

#include <core/mem.h>
#include <core/page_cache.h>
#include <core/sysctl.h>
#include <core/vm.h>
#include <lib/nvlist.h>
#include <lib/zfs.h>
#include <mb/log.h>
#include <mb/mem.h>
#include <services/fs.h>

constexpr size_t ZFS_MAX_TOPS = 8U;
constexpr size_t ZFS_MAX_LEAVES = 4U;
constexpr size_t ZFS_MAX_SNAPS = 16U;
constexpr size_t ZFS_MAX_SA_LAYOUTS = 32U;
constexpr size_t ZFS_SA_MAX_ATTRS = 64U;
constexpr size_t ZFS_MAX_VNODES = 512U;
constexpr uint64_t ZFS_INO_DOTZFS = 0x7ffffffffffffff0ULL;
constexpr uint64_t ZFS_INO_SNAPDIR = 0x7ffffffffffffff1ULL;

enum mb_zfs_pool_state : uint8_t {
    MB_ZFS_POOL_UNIMPORTED = 0,
    MB_ZFS_POOL_IMPORTING = 1,
    MB_ZFS_POOL_ONLINE = 2,
    MB_ZFS_POOL_DEGRADED = 3,
    MB_ZFS_POOL_EXPORTING = 4,
    MB_ZFS_POOL_FAULTED = 5,
};

enum mb_zfs_vdev_state : uint8_t {
    MB_ZFS_VDEV_CLOSED = 0,
    MB_ZFS_VDEV_HEALTHY = 1,
    MB_ZFS_VDEV_DEGRADED = 2,
    MB_ZFS_VDEV_FAULTED = 3,
    MB_ZFS_VDEV_REMOVED = 4,
};

enum zfs_node_kind : uint8_t {
    ZFS_NODE_REGULAR = 0,
    ZFS_NODE_DOTZFS = 1,
    ZFS_NODE_SNAPDIR = 2,
};

typedef struct {
    mb_geom_provider_t *MB_NULLABLE pp;
    uint64_t guid;
    uint64_t psize;
    enum mb_zfs_vdev_state state;
    uint64_t read_errors;
    uint64_t cksum_errors;
} zfs_leaf_t;

typedef struct {
    uint64_t top_id;
    uint64_t top_guid;
    uint64_t ashift;
    uint32_t kind; /* 1=disk, 2=mirror */
    uint32_t n_leaves;
    zfs_leaf_t leaves[ZFS_MAX_LEAVES];
} zfs_top_vdev_t;

typedef struct {
    enum mb_zfs_pool_state state;
    char name[64];
    uint64_t pool_guid;
    mb_zfs_uberblock_t ub;
    mb_zfs_objset_t mos;
    uint8_t salt[32];
    bool has_salt;
    uint32_t n_tops;
    zfs_top_vdev_t tops[ZFS_MAX_TOPS];
    uint64_t total_asize;
    uint64_t cksum_errors;
    mb_sleeplock_t zstd_lock;
    mb_zfs_zstd_ws_t *MB_NULLABLE zstd_ws;
} zfs_spa_t;

typedef struct {
    bool valid;
    uint16_t layout_num;
    size_t count;
    uint16_t attrs[ZFS_SA_MAX_ATTRS];
} zfs_sa_layout_cache_t;

typedef struct zfs_ds_ctx {
    zfs_spa_t *MB_NONNULL spa;
    uint64_t ds_objnum;
    mb_zfs_dsl_dataset_t ds_phys;
    mb_zfs_objset_t objset;
    uint64_t root_obj;
    bool sa_loaded;
    mb_zfs_dnode_t sa_layouts_dn;
    uint64_t sa_attrs[MB_ZFS_SA_COUNT];
    zfs_sa_layout_cache_t layout_cache[ZFS_MAX_SA_LAYOUTS];
    char snap_name[64];
} zfs_ds_ctx_t;

typedef struct zfs_mount zfs_mount_t;

typedef struct zfs_node {
    mb_refcount_t refs;
    zfs_mount_t *MB_NONNULL zm;
    zfs_ds_ctx_t *MB_NONNULL ds;
    enum zfs_node_kind kind;
    uint64_t objnum;
    uint64_t ino;
    mb_zfs_dnode_t dnode;
    mb_zfs_stat_t st;
    mb_vm_object_t *MB_NULLABLE vm_obj;
    mb_vnode_t *MB_NULLABLE vp;
} zfs_node_t;

struct zfs_mount {
    mb_refcount_t refs;
    mb_mount_t *MB_NONNULL mnt;
    zfs_spa_t *MB_NONNULL spa;
    zfs_ds_ctx_t main_ds;
    mb_sleeplock_t snap_lock;
    zfs_ds_ctx_t *MB_NULLABLE snaps[ZFS_MAX_SNAPS];
    uint32_t n_snaps;
    mb_spinlock_t vcache_lock;
    zfs_node_t *MB_NULLABLE vcache[ZFS_MAX_VNODES] MB_GUARDED_BY(vcache_lock);
};

/* Global telemetry counters for dynamic sysctls. */
static atomic_uint_least32_t g_zfs_active_mounts = 0U;
static atomic_uint_least32_t g_zfs_next_fsid = 100U;
static atomic_uint_least64_t g_zfs_cksum_errors = 0ULL;
static atomic_uint_least64_t g_zfs_failovers = 0ULL;
static bool g_zfs_sysctls_inited = false;

static void zfs_mount_release(zfs_mount_t *MB_NONNULL zm) {
    if (!mb_ref_release(&zm->refs)) {
        return;
    }
    for (uint32_t i = 0U; i < zm->n_snaps; i++) {
        if (zm->snaps[i] != nullptr) {
            mb_kfree(zm->snaps[i], sizeof(zfs_ds_ctx_t), alignof(zfs_ds_ctx_t));
            zm->snaps[i] = nullptr;
        }
    }
    if (zm->spa != nullptr) {
        if (zm->spa->zstd_ws != nullptr) {
            mb_kfree(zm->spa->zstd_ws, sizeof(mb_zfs_zstd_ws_t), alignof(mb_zfs_zstd_ws_t));
        }
        mb_kfree(zm->spa, sizeof(zfs_spa_t), alignof(zfs_spa_t));
    }
    mb_kfree(zm, sizeof(zfs_mount_t), alignof(zfs_mount_t));
}

static uint64_t rd64le(const uint8_t *MB_NONNULL p) {
    uint64_t lo = (uint64_t)p[0] | ((uint64_t)p[1] << 8) | ((uint64_t)p[2] << 16) |
                  ((uint64_t)p[3] << 24);
    uint64_t hi = (uint64_t)p[4] | ((uint64_t)p[5] << 8) | ((uint64_t)p[6] << 16) |
                  ((uint64_t)p[7] << 24);
    return lo | (hi << 32);
}

static enum mb_vtype zfs_mode_to_vtype(uint64_t mode) {
    switch (mode & 0170000ULL) {
    case 0040000ULL:
        return MB_VDIR;
    case 0100000ULL:
        return MB_VREG;
    case 0120000ULL:
        return MB_VLNK;
    case 0020000ULL:
        return MB_VCHR;
    case 0010000ULL:
        return MB_VFIFO;
    default:
        return MB_VREG;
    }
}

/* ---------------- Low-Level Physical & ZIO Block Reader ---------------- */

static mb_errno_t zfs_read_phys_aligned(mb_geom_provider_t *MB_NONNULL pp, uint64_t byte_off,
                                        void *MB_NONNULL dst, size_t len,
                                        mb_sleepable_t *MB_NONNULL ctx) MB_REQUIRES(ctx) {
    uint32_t ss = (pp->sector_size >= 512U) ? pp->sector_size : 512U;
    uint64_t mask = (uint64_t)ss - 1ULL;
    constexpr size_t ZFS_IO_CHUNK = 65536U;
    if ((byte_off & mask) == 0ULL && ((uint64_t)len & mask) == 0ULL) {
        uint8_t *outp = (uint8_t *)dst;
        size_t done = 0U;
        while (done < len) {
            size_t chunk = len - done;
            if (chunk > ZFS_IO_CHUNK) {
                chunk = ZFS_IO_CHUNK;
            }
            mb_errno_t err = mb_geom_io(pp, MB_BIO_READ, byte_off + done, outp + done, chunk, ctx);
            if (mb_is_err(err)) {
                return err;
            }
            done += chunk;
        }
        return MB_OK;
    }
    uint64_t aligned_off = byte_off & ~mask;
    size_t lead = (size_t)(byte_off - aligned_off);
    size_t aligned_len = (lead + len + (size_t)mask) & ~(size_t)mask;
    uint8_t *tmp = (uint8_t *)mb_kmalloc(aligned_len, 64U);
    if (tmp == nullptr) {
        return MB_ENOMEM;
    }
    mb_errno_t err = MB_OK;
    size_t done = 0U;
    while (done < aligned_len) {
        size_t chunk = aligned_len - done;
        if (chunk > ZFS_IO_CHUNK) {
            chunk = ZFS_IO_CHUNK;
        }
        err = mb_geom_io(pp, MB_BIO_READ, aligned_off + done, tmp + done, chunk, ctx);
        if (mb_is_err(err)) {
            break;
        }
        done += chunk;
    }
    if (mb_is_ok(err)) {
        memcpy(dst, tmp + lead, len);
    }
    mb_kfree(tmp, aligned_len, 64U);
    return err;
}

static zfs_top_vdev_t *MB_NULLABLE zfs_find_top(zfs_spa_t *MB_NONNULL spa, uint32_t vdev_id) {
    for (uint32_t i = 0U; i < spa->n_tops; i++) {
        if (spa->tops[i].top_id == vdev_id) {
            return &spa->tops[i];
        }
    }
    return nullptr;
}

static mb_errno_t zfs_read_dva_verified(zfs_spa_t *MB_NONNULL spa, const mb_zfs_blkptr_t *MB_NONNULL bp,
                                        const mb_zfs_dva_t *MB_NONNULL dva, void *MB_NONNULL pbuf,
                                        size_t psize, mb_sleepable_t *MB_NONNULL ctx)
    MB_REQUIRES(ctx) {
    zfs_top_vdev_t *top = zfs_find_top(spa, dva->vdev);
    if (top == nullptr) {
        return MB_ENOENT;
    }
    uint64_t phys_off = MB_ZFS_VDEV_LABEL_START_SIZE + dva->offset;
    const uint8_t *salt = spa->has_salt ? spa->salt : nullptr;
    mb_errno_t last_err = MB_EIO;
    bool saw_failure = false;

    for (uint32_t li = 0U; li < top->n_leaves; li++) {
        zfs_leaf_t *leaf = &top->leaves[li];
        if (leaf->pp == nullptr || leaf->state != MB_ZFS_VDEV_HEALTHY) {
            continue;
        }
        mb_errno_t err = zfs_read_phys_aligned(leaf->pp, phys_off, pbuf, psize, ctx);
        if (mb_is_err(err)) {
            leaf->read_errors++;
            if (err.code == MB_ENXIO.code) {
                leaf->state = MB_ZFS_VDEV_REMOVED;
                spa->state = MB_ZFS_POOL_DEGRADED;
            }
            saw_failure = true;
            last_err = err;
            continue;
        }
        if (mb_zfs_verify_bp_cksum(bp, (mb_span_t){ .ptr = (const uint8_t *)pbuf, .len = psize },
                                   salt)) {
            if (saw_failure) {
                atomic_fetch_add_explicit(&g_zfs_failovers, 1ULL, memory_order_relaxed);
            }
            return MB_OK;
        }
        leaf->cksum_errors++;
        spa->cksum_errors++;
        atomic_fetch_add_explicit(&g_zfs_cksum_errors, 1ULL, memory_order_relaxed);
        saw_failure = true;
        last_err = MB_EIO;
    }
    return last_err;
}

static mb_errno_t zfs_zio_read(zfs_spa_t *MB_NONNULL spa, const mb_zfs_blkptr_t *MB_NONNULL bp,
                               void *MB_NONNULL dst, size_t dst_len,
                               mb_sleepable_t *MB_NONNULL ctx) MB_REQUIRES(ctx);

static mb_errno_t zfs_zio_read_gang(zfs_spa_t *MB_NONNULL spa, const mb_zfs_blkptr_t *MB_NONNULL bp,
                                    const mb_zfs_dva_t *MB_NONNULL dva, uint8_t *MB_NONNULL pbuf,
                                    size_t psize, mb_sleepable_t *MB_NONNULL ctx) MB_REQUIRES(ctx) {
    zfs_top_vdev_t *top = zfs_find_top(spa, dva->vdev);
    if (top == nullptr) {
        return MB_ENOENT;
    }
    size_t gsize = (size_t)1U << (top->ashift >= 9ULL && top->ashift <= 16ULL ? top->ashift : 9ULL);
    if (gsize < 512U) {
        gsize = 512U;
    }
    uint8_t *ghdr = (uint8_t *)mb_kmalloc(gsize, 64U);
    if (ghdr == nullptr) {
        return MB_ENOMEM;
    }

    mb_zfs_blkptr_t gbp = *bp;
    gbp.lsize = (uint32_t)gsize;
    gbp.psize = (uint32_t)gsize;
    gbp.cksum_alg = MB_ZFS_CKSUM_GANG_HEADER;
    gbp.comp = MB_ZFS_COMP_OFF;
    gbp.dva[0] = *dva;
    gbp.dva[0].gang = false;

    mb_errno_t err = zfs_read_dva_verified(spa, &gbp, &gbp.dva[0], ghdr, gsize, ctx);
    if (mb_is_err(err) && gsize > 512U) {
        gsize = 512U;
        gbp.lsize = 512U;
        gbp.psize = 512U;
        err = zfs_read_dva_verified(spa, &gbp, &gbp.dva[0], ghdr, 512U, ctx);
    }
    if (mb_is_err(err)) {
        mb_kfree(ghdr, (size_t)1U << (top->ashift >= 9ULL && top->ashift <= 16ULL ? top->ashift : 9ULL), 64U);
        return err;
    }

    size_t nchild = (gsize - MB_ZFS_ZIO_ECK_SIZE) / MB_ZFS_BLKPTR_SIZE;
    size_t off = 0U;
    for (size_t i = 0U; i < nchild; i++) {
        mb_zfs_blkptr_t cbp = {};
        if (mb_is_err(mb_zfs_parse_blkptr(
                (mb_span_t){ .ptr = ghdr + i * MB_ZFS_BLKPTR_SIZE, .len = MB_ZFS_BLKPTR_SIZE },
                &cbp))) {
            err = MB_EIO;
            break;
        }
        if (cbp.is_hole) {
            continue;
        }
        if (cbp.psize > psize - off) {
            err = MB_EIO;
            break;
        }
        /* Gang children store raw physical segments of the outer block. */
        err = zfs_zio_read(spa, &cbp, pbuf + off, cbp.psize, ctx);
        if (mb_is_err(err)) {
            break;
        }
        off += cbp.psize;
    }
    mb_kfree(ghdr, (size_t)1U << (top->ashift >= 9ULL && top->ashift <= 16ULL ? top->ashift : 9ULL), 64U);
    if (mb_is_err(err)) {
        return err;
    }
    const uint8_t *salt = spa->has_salt ? spa->salt : nullptr;
    if (!mb_zfs_verify_bp_cksum(bp, (mb_span_t){ .ptr = pbuf, .len = psize }, salt)) {
        return MB_EIO;
    }
    return MB_OK;
}

static mb_errno_t zfs_decompress_with_spa(zfs_spa_t *MB_NONNULL spa, uint8_t comp, mb_span_t src,
                                          mb_mut_span_t dst, mb_sleepable_t *MB_NONNULL ctx)
    MB_REQUIRES(ctx) {
    if (comp != MB_ZFS_COMP_ZSTD) {
        return mb_zfs_decompress_block(comp, src, dst, nullptr);
    }
    mb_sleeplock_lock(&spa->zstd_lock, ctx);
    if (spa->zstd_ws == nullptr) {
        spa->zstd_ws =
            (mb_zfs_zstd_ws_t *)mb_kmalloc(sizeof(mb_zfs_zstd_ws_t), alignof(mb_zfs_zstd_ws_t));
    }
    mb_errno_t err = (spa->zstd_ws != nullptr)
                         ? mb_zfs_decompress_block(comp, src, dst, spa->zstd_ws)
                         : MB_ENOMEM;
    mb_sleeplock_unlock(&spa->zstd_lock);
    return err;
}

static mb_errno_t zfs_zio_read(zfs_spa_t *MB_NONNULL spa, const mb_zfs_blkptr_t *MB_NONNULL bp,
                               void *MB_NONNULL dst, size_t dst_len,
                               mb_sleepable_t *MB_NONNULL ctx) MB_REQUIRES(ctx) {
    if (bp->encrypted) {
        return MB_ENOTSUP;
    }
    if (bp->is_hole) {
        memset(dst, 0, dst_len);
        return MB_OK;
    }
    if (bp->embedded) {
        uint8_t eb[112];
        size_t elen = 0U;
        mb_errno_t err = mb_zfs_decode_embedded_bp(bp, eb, &elen);
        if (mb_is_err(err)) {
            return err;
        }
        size_t lsz = bp->lsize;
        if (lsz > dst_len) {
            lsz = dst_len;
        }
        if (bp->comp == MB_ZFS_COMP_OFF || bp->comp == MB_ZFS_COMP_INHERIT ||
            bp->comp == MB_ZFS_COMP_ON) {
            size_t cpy = (elen < lsz) ? elen : lsz;
            memcpy(dst, eb, cpy);
            if (cpy < dst_len) {
                memset((uint8_t *)dst + cpy, 0, dst_len - cpy);
            }
            return MB_OK;
        }
        err = zfs_decompress_with_spa(spa, bp->comp, (mb_span_t){ .ptr = eb, .len = elen },
                                      (mb_mut_span_t){ .ptr = (uint8_t *)dst, .len = lsz }, ctx);
        if (mb_is_ok(err) && lsz < dst_len) {
            memset((uint8_t *)dst + lsz, 0, dst_len - lsz);
        }
        return err;
    }

    if (bp->lsize == 0U || bp->lsize > MB_ZFS_MAX_BLOCK_SIZE || bp->psize == 0U ||
        bp->psize > MB_ZFS_MAX_BLOCK_SIZE) {
        return MB_EINVAL;
    }

    bool need_decomp = (bp->comp != MB_ZFS_COMP_OFF && bp->comp != MB_ZFS_COMP_INHERIT &&
                        bp->comp != MB_ZFS_COMP_ON);
    uint8_t *pbuf = nullptr;
    bool free_pbuf = false;
    if (need_decomp || bp->psize != dst_len) {
        pbuf = (uint8_t *)mb_kmalloc(bp->psize, 64U);
        if (pbuf == nullptr) {
            return MB_ENOMEM;
        }
        free_pbuf = true;
    } else {
        pbuf = (uint8_t *)dst;
    }

    mb_errno_t last_err = MB_EIO;
    for (size_t i = 0U; i < 3U; i++) {
        if (!bp->dva[i].valid) {
            continue;
        }
        if (bp->dva[i].gang) {
            last_err = zfs_zio_read_gang(spa, bp, &bp->dva[i], pbuf, bp->psize, ctx);
        } else {
            last_err = zfs_read_dva_verified(spa, bp, &bp->dva[i], pbuf, bp->psize, ctx);
        }
        if (mb_is_ok(last_err)) {
            break;
        }
    }

    if (mb_is_ok(last_err)) {
        if (need_decomp) {
            size_t out_n = (bp->lsize <= dst_len) ? bp->lsize : dst_len;
            if (bp->lsize <= dst_len) {
                last_err = zfs_decompress_with_spa(
                    spa, bp->comp, (mb_span_t){ .ptr = pbuf, .len = bp->psize },
                    (mb_mut_span_t){ .ptr = (uint8_t *)dst, .len = bp->lsize }, ctx);
                if (mb_is_ok(last_err) && bp->lsize < dst_len) {
                    memset((uint8_t *)dst + bp->lsize, 0, dst_len - bp->lsize);
                }
            } else {
                uint8_t *full = (uint8_t *)mb_kmalloc(bp->lsize, 64U);
                if (full == nullptr) {
                    last_err = MB_ENOMEM;
                } else {
                    last_err = zfs_decompress_with_spa(
                        spa, bp->comp, (mb_span_t){ .ptr = pbuf, .len = bp->psize },
                        (mb_mut_span_t){ .ptr = full, .len = bp->lsize }, ctx);
                    if (mb_is_ok(last_err)) {
                        memcpy(dst, full, out_n);
                    }
                    mb_kfree(full, bp->lsize, 64U);
                }
            }
        } else if (free_pbuf) {
            size_t cpy = (bp->psize < dst_len) ? bp->psize : dst_len;
            memcpy(dst, pbuf, cpy);
            if (cpy < dst_len) {
                memset((uint8_t *)dst + cpy, 0, dst_len - cpy);
            }
        }
    }

    if (free_pbuf) {
        mb_kfree(pbuf, bp->psize, 64U);
    }
    return last_err;
}

/* ---------------- Dnode & Indirect Block Tree Reader ---------------- */

static mb_errno_t zfs_dnode_read_block(zfs_spa_t *MB_NONNULL spa,
                                       const mb_zfs_dnode_t *MB_NONNULL dn, uint64_t blkid,
                                       uint8_t *MB_NONNULL dst, size_t bsize,
                                       mb_sleepable_t *MB_NONNULL ctx) MB_REQUIRES(ctx) {
    if (dn->nlevels == 0U || dn->nblkptr == 0U || blkid > dn->maxblkid) {
        memset(dst, 0, bsize);
        return MB_OK;
    }
    if (dn->nlevels == 1U) {
        if (blkid >= dn->nblkptr) {
            memset(dst, 0, bsize);
            return MB_OK;
        }
        return zfs_zio_read(spa, &dn->blkptr[blkid], dst, bsize, ctx);
    }

    if (dn->indblkshift < 7U || dn->indblkshift > 17U) {
        return MB_EINVAL;
    }
    uint32_t ibshift = (uint32_t)dn->indblkshift - 7U;
    size_t ind_size = (size_t)1U << dn->indblkshift;
    uint32_t top_shift = (uint32_t)(dn->nlevels - 1U) * ibshift;
    uint64_t top_idx = (top_shift < 64U) ? (blkid >> top_shift) : 0ULL;
    if (top_idx >= dn->nblkptr) {
        memset(dst, 0, bsize);
        return MB_OK;
    }

    uint8_t *ind_buf = (uint8_t *)mb_kmalloc(ind_size, 64U);
    if (ind_buf == nullptr) {
        return MB_ENOMEM;
    }

    mb_zfs_blkptr_t cur_bp = dn->blkptr[top_idx];
    mb_errno_t err = MB_OK;
    for (uint8_t lvl = dn->nlevels - 1U; lvl > 0U; lvl--) {
        if (cur_bp.is_hole) {
            mb_kfree(ind_buf, ind_size, 64U);
            memset(dst, 0, bsize);
            return MB_OK;
        }
        err = zfs_zio_read(spa, &cur_bp, ind_buf, ind_size, ctx);
        if (mb_is_err(err)) {
            mb_kfree(ind_buf, ind_size, 64U);
            return err;
        }
        uint32_t sh = (uint32_t)(lvl - 1U) * ibshift;
        uint64_t mask = (1ULL << ibshift) - 1ULL;
        uint64_t idx = (sh < 64U) ? ((blkid >> sh) & mask) : 0ULL;
        if ((idx + 1ULL) * MB_ZFS_BLKPTR_SIZE > ind_size) {
            mb_kfree(ind_buf, ind_size, 64U);
            return MB_EIO;
        }
        err = mb_zfs_parse_blkptr(
            (mb_span_t){ .ptr = ind_buf + idx * MB_ZFS_BLKPTR_SIZE, .len = MB_ZFS_BLKPTR_SIZE },
            &cur_bp);
        if (mb_is_err(err)) {
            mb_kfree(ind_buf, ind_size, 64U);
            return err;
        }
    }

    mb_kfree(ind_buf, ind_size, 64U);
    if (cur_bp.is_hole) {
        memset(dst, 0, bsize);
        return MB_OK;
    }
    return zfs_zio_read(spa, &cur_bp, dst, bsize, ctx);
}

static mb_errno_t zfs_dnode_read(zfs_spa_t *MB_NONNULL spa, const mb_zfs_dnode_t *MB_NONNULL dn,
                                 uint64_t offset, void *MB_NONNULL dst, size_t len,
                                 mb_sleepable_t *MB_NONNULL ctx) MB_REQUIRES(ctx) {
    if (len == 0U) {
        return MB_OK;
    }
    size_t bsize = (size_t)dn->datablkszsec << 9;
    if (bsize == 0U || bsize > MB_ZFS_MAX_BLOCK_SIZE) {
        return MB_EIO;
    }
    uint8_t *outp = (uint8_t *)dst;
    if (dn->maxblkid == 0ULL) {
        if (offset >= bsize) {
            memset(outp, 0, len);
            return MB_OK;
        }
        size_t avail = bsize - (size_t)offset;
        if (avail < len) {
            memset(outp + avail, 0, len - avail);
            len = avail;
        }
    }

    uint8_t *blk = (uint8_t *)mb_kmalloc(bsize, 64U);
    if (blk == nullptr) {
        return MB_ENOMEM;
    }

    mb_errno_t err = MB_OK;
    size_t done = 0U;
    while (done < len) {
        uint64_t cur_off = offset + done;
        uint64_t blkid = cur_off / bsize;
        size_t boff = (size_t)(cur_off % bsize);
        size_t take = bsize - boff;
        if (take > len - done) {
            take = len - done;
        }
        if (blkid > dn->maxblkid) {
            memset(outp + done, 0, take);
        } else {
            err = zfs_dnode_read_block(spa, dn, blkid, blk, bsize, ctx);
            if (mb_is_err(err)) {
                break;
            }
            memcpy(outp + done, blk + boff, take);
        }
        done += take;
    }
    mb_kfree(blk, bsize, 64U);
    return err;
}

static mb_errno_t zfs_objset_get_dnode(zfs_spa_t *MB_NONNULL spa,
                                       const mb_zfs_objset_t *MB_NONNULL os, uint64_t objnum,
                                       mb_zfs_dnode_t *MB_NONNULL out,
                                       mb_sleepable_t *MB_NONNULL ctx) MB_REQUIRES(ctx) {
    uint8_t raw[MB_ZFS_DNODE_SIZE];
    mb_errno_t err =
        zfs_dnode_read(spa, &os->meta_dnode, objnum * MB_ZFS_DNODE_SIZE, raw, sizeof(raw), ctx);
    if (mb_is_err(err)) {
        return err;
    }
    err = mb_zfs_parse_dnode((mb_span_t){ .ptr = raw, .len = sizeof(raw) }, out);
    if (mb_is_ok(err) && out->extra_slots > 0U &&
        (out->flags & MB_ZFS_DNODE_FLAG_SPILL_BLKPTR) != 0U) {
        /* For large_dnode, spill blkptr sits in the last 128 bytes of the multi-slot dnode. */
        uint8_t sraw[MB_ZFS_BLKPTR_SIZE];
        uint64_t spill_off =
            (objnum + 1ULL + (uint64_t)out->extra_slots) * MB_ZFS_DNODE_SIZE - MB_ZFS_BLKPTR_SIZE;
        if (mb_is_ok(zfs_dnode_read(spa, &os->meta_dnode, spill_off, sraw, sizeof(sraw), ctx))) {
            (void)mb_zfs_parse_blkptr((mb_span_t){ .ptr = sraw, .len = sizeof(sraw) },
                                      &out->spill_bp);
        }
    }
    return err;
}

/* ---------------- ZAP Operations (MicroZAP + FatZAP) ---------------- */

static mb_errno_t zfs_fzap_ptrtbl_get(zfs_spa_t *MB_NONNULL spa, const mb_zfs_dnode_t *MB_NONNULL dn,
                                      const uint8_t *MB_NONNULL blk0, size_t bsize,
                                      const mb_zfs_fzap_hdr_t *MB_NONNULL hdr, uint64_t idx,
                                      uint64_t *MB_NONNULL out_leaf_blk,
                                      mb_sleepable_t *MB_NONNULL ctx) MB_REQUIRES(ctx) {
    if (hdr->ptrtbl_numblks == 0ULL) {
        size_t off = (bsize / 2U) + (size_t)idx * 8U;
        if (off + 8U > bsize) {
            return MB_EIO;
        }
        *out_leaf_blk = rd64le(blk0 + off);
        return MB_OK;
    }
    size_t per_blk = bsize / 8U;
    uint64_t tbl_blk = hdr->ptrtbl_blk + (idx / per_blk);
    size_t ent_off = (size_t)(idx % per_blk) * 8U;
    uint8_t tmp[8];
    mb_errno_t err = zfs_dnode_read(spa, dn, tbl_blk * bsize + ent_off, tmp, 8U, ctx);
    if (mb_is_ok(err)) {
        *out_leaf_blk = rd64le(tmp);
    }
    return err;
}

static mb_errno_t zfs_zap_lookup(zfs_spa_t *MB_NONNULL spa, const mb_zfs_dnode_t *MB_NONNULL dn,
                                 const char *MB_NONNULL name, uint64_t int_size, uint64_t num_ints,
                                 void *MB_NONNULL out_val, size_t *MB_NULLABLE out_count,
                                 mb_sleepable_t *MB_NONNULL ctx) MB_REQUIRES(ctx) {
    size_t bsize = (size_t)dn->datablkszsec << 9;
    if (bsize < 128U || bsize > MB_ZFS_MAX_BLOCK_SIZE) {
        return MB_EIO;
    }
    uint8_t *blk0 = (uint8_t *)mb_kmalloc(bsize, 64U);
    if (blk0 == nullptr) {
        return MB_ENOMEM;
    }
    mb_errno_t err = zfs_dnode_read(spa, dn, 0ULL, blk0, bsize, ctx);
    if (mb_is_err(err)) {
        mb_kfree(blk0, bsize, 64U);
        return err;
    }

    uint64_t btype = rd64le(blk0);
    if (btype == MB_ZFS_ZBT_MICRO) {
        if (int_size != 8U || num_ints != 1U) {
            mb_kfree(blk0, bsize, 64U);
            return MB_EINVAL;
        }
        uint64_t v = 0ULL;
        err = mb_zfs_mzap_lookup((mb_span_t){ .ptr = blk0, .len = bsize }, name, &v);
        if (mb_is_ok(err)) {
            memcpy(out_val, &v, 8U);
            if (out_count != nullptr) {
                *out_count = 1U;
            }
        }
        mb_kfree(blk0, bsize, 64U);
        return err;
    }

    mb_zfs_fzap_hdr_t hdr = {};
    err = mb_zfs_fzap_parse_hdr((mb_span_t){ .ptr = blk0, .len = bsize }, &hdr);
    if (mb_is_err(err)) {
        mb_kfree(blk0, bsize, 64U);
        return err;
    }
    uint64_t h = mb_zfs_zap_hash(hdr.salt, name);
    if ((hdr.flags & 1ULL) == 0ULL) {
        h &= 0xfffffff000000000ULL;
    }
    uint64_t pidx = (hdr.ptrtbl_shift == 0ULL || hdr.ptrtbl_shift >= 64ULL)
                        ? 0ULL
                        : (h >> (64ULL - hdr.ptrtbl_shift));
    uint64_t leaf_blk_no = 0ULL;
    err = zfs_fzap_ptrtbl_get(spa, dn, blk0, bsize, &hdr, pidx, &leaf_blk_no, ctx);
    mb_kfree(blk0, bsize, 64U);
    if (mb_is_err(err)) {
        return err;
    }

    uint8_t *leaf = (uint8_t *)mb_kmalloc(bsize, 64U);
    if (leaf == nullptr) {
        return MB_ENOMEM;
    }
    err = zfs_dnode_read(spa, dn, leaf_blk_no * bsize, leaf, bsize, ctx);
    if (mb_is_ok(err)) {
        err = mb_zfs_fzap_leaf_lookup((mb_span_t){ .ptr = leaf, .len = bsize }, h, name, int_size,
                                      num_ints, out_val, out_count);
    }
    mb_kfree(leaf, bsize, 64U);
    return err;
}

static mb_errno_t zfs_zap_iter_at(zfs_spa_t *MB_NONNULL spa, const mb_zfs_dnode_t *MB_NONNULL dn,
                                  uint64_t index, char *MB_NONNULL out_name, size_t name_cap,
                                  uint64_t *MB_NONNULL out_val, bool *MB_NONNULL out_eof,
                                  mb_sleepable_t *MB_NONNULL ctx) MB_REQUIRES(ctx) {
    *out_eof = true;
    size_t bsize = (size_t)dn->datablkszsec << 9;
    if (bsize < 128U || bsize > MB_ZFS_MAX_BLOCK_SIZE) {
        return MB_EIO;
    }
    uint8_t *blk0 = (uint8_t *)mb_kmalloc(bsize, 64U);
    if (blk0 == nullptr) {
        return MB_ENOMEM;
    }
    mb_errno_t err = zfs_dnode_read(spa, dn, 0ULL, blk0, bsize, ctx);
    if (mb_is_err(err)) {
        mb_kfree(blk0, bsize, 64U);
        return err;
    }

    uint64_t btype = rd64le(blk0);
    if (btype == MB_ZFS_ZBT_MICRO) {
        err = mb_zfs_mzap_iter((mb_span_t){ .ptr = blk0, .len = bsize }, index, out_name, name_cap,
                               out_val, out_eof);
        mb_kfree(blk0, bsize, 64U);
        return err;
    }

    mb_zfs_fzap_hdr_t hdr = {};
    err = mb_zfs_fzap_parse_hdr((mb_span_t){ .ptr = blk0, .len = bsize }, &hdr);
    if (mb_is_err(err) || hdr.ptrtbl_shift > 20ULL) {
        mb_kfree(blk0, bsize, 64U);
        return MB_EIO;
    }
    uint8_t *leaf = (uint8_t *)mb_kmalloc(bsize, 64U);
    if (leaf == nullptr) {
        mb_kfree(blk0, bsize, 64U);
        return MB_ENOMEM;
    }

    /*
     * Walk pointer table entries, skipping adjacent duplicate leaf pointers
     * (in extendible hashing, a leaf occupies a contiguous power-of-2 range).
     */
    uint64_t nptrs = 1ULL << hdr.ptrtbl_shift;
    uint64_t prev_blk = UINT64_MAX;
    uint64_t seen = 0ULL;
    for (uint64_t p = 0ULL; p < nptrs; p++) {
        uint64_t lblk = 0ULL;
        err = zfs_fzap_ptrtbl_get(spa, dn, blk0, bsize, &hdr, p, &lblk, ctx);
        if (mb_is_err(err)) {
            break;
        }
        if (lblk == prev_blk || lblk == 0ULL) {
            continue;
        }
        prev_blk = lblk;

        err = zfs_dnode_read(spa, dn, lblk * bsize, leaf, bsize, ctx);
        if (mb_is_err(err)) {
            break;
        }
        uint16_t nents = (uint16_t)((uint32_t)leaf[30] | ((uint32_t)leaf[31] << 8));
        if (index < seen + (uint64_t)nents) {
            uint32_t local_idx = (uint32_t)(index - seen);
            err = mb_zfs_fzap_leaf_entry_at((mb_span_t){ .ptr = leaf, .len = bsize }, local_idx,
                                            out_name, name_cap, out_val, out_eof);
            if (mb_is_ok(err) && !(*out_eof)) {
                break;
            }
        }
        seen += (uint64_t)nents;
    }

    mb_kfree(leaf, bsize, 64U);
    mb_kfree(blk0, bsize, 64U);
    return err;
}

static mb_zfs_dnode_t *MB_NULLABLE zfs_alloc_dn(void) {
    return (mb_zfs_dnode_t *)mb_kmalloc(sizeof(mb_zfs_dnode_t), alignof(mb_zfs_dnode_t));
}

static void zfs_free_dn(mb_zfs_dnode_t *MB_NULLABLE dn) {
    if (dn != nullptr) {
        mb_kfree(dn, sizeof(mb_zfs_dnode_t), alignof(mb_zfs_dnode_t));
    }
}

/* ---------------- System Attributes (SA) & Stat ---------------- */

static mb_errno_t zfs_sa_ensure_loaded(zfs_ds_ctx_t *MB_NONNULL ds, mb_sleepable_t *MB_NONNULL ctx)
    MB_REQUIRES(ctx) {
    if (ds->sa_loaded) {
        return MB_OK;
    }
    mb_zfs_dnode_t *tmp = zfs_alloc_dn();
    if (tmp == nullptr) {
        return MB_ENOMEM;
    }
    mb_errno_t err = zfs_objset_get_dnode(ds->spa, &ds->objset, MB_ZFS_MASTER_NODE_OBJ, tmp, ctx);
    uint64_t sa_obj = 0ULL;
    if (mb_is_ok(err)) {
        err = zfs_zap_lookup(ds->spa, tmp, "SA_ATTRS", 8U, 1U, &sa_obj, nullptr, ctx);
    }
    if (mb_is_ok(err)) {
        err = zfs_objset_get_dnode(ds->spa, &ds->objset, sa_obj, tmp, ctx);
    }
    uint64_t reg_obj = 0ULL;
    uint64_t lay_obj = 0ULL;
    if (mb_is_ok(err)) {
        err = zfs_zap_lookup(ds->spa, tmp, "REGISTRY", 8U, 1U, &reg_obj, nullptr, ctx);
    }
    if (mb_is_ok(err)) {
        err = zfs_zap_lookup(ds->spa, tmp, "LAYOUTS", 8U, 1U, &lay_obj, nullptr, ctx);
    }
    if (mb_is_ok(err)) {
        err = zfs_objset_get_dnode(ds->spa, &ds->objset, lay_obj, &ds->sa_layouts_dn, ctx);
    }
    if (mb_is_ok(err)) {
        err = zfs_objset_get_dnode(ds->spa, &ds->objset, reg_obj, tmp, ctx);
    }
    if (mb_is_err(err)) {
        zfs_free_dn(tmp);
        return err;
    }

    for (uint8_t i = 0U; i < MB_ZFS_SA_COUNT; i++) {
        const char *aname = mb_zfs_sa_attr_name((enum mb_zfs_sa_attr)i);
        uint64_t val = UINT64_MAX;
        if (aname != nullptr &&
            mb_is_ok(zfs_zap_lookup(ds->spa, tmp, aname, 8U, 1U, &val, nullptr, ctx))) {
            ds->sa_attrs[i] = val;
        } else {
            ds->sa_attrs[i] = UINT64_MAX;
        }
    }
    zfs_free_dn(tmp);
    ds->sa_loaded = true;
    return MB_OK;
}

static mb_errno_t zfs_sa_get_layout(zfs_ds_ctx_t *MB_NONNULL ds, uint16_t layout_num,
                                    const uint16_t *MB_NULLABLE *MB_NONNULL out_attrs,
                                    size_t *MB_NONNULL out_count, mb_sleepable_t *MB_NONNULL ctx)
    MB_REQUIRES(ctx) {
    for (size_t i = 0U; i < ZFS_MAX_SA_LAYOUTS; i++) {
        if (ds->layout_cache[i].valid && ds->layout_cache[i].layout_num == layout_num) {
            *out_attrs = ds->layout_cache[i].attrs;
            *out_count = ds->layout_cache[i].count;
            return MB_OK;
        }
    }
    size_t slot = 0U;
    for (size_t i = 0U; i < ZFS_MAX_SA_LAYOUTS; i++) {
        if (!ds->layout_cache[i].valid) {
            slot = i;
            break;
        }
    }
    char lname[16];
    mb_snprintf(lname, sizeof(lname), "%u", (unsigned)layout_num);
    uint16_t tmp[ZFS_SA_MAX_ATTRS];
    for (size_t i = 0U; i < ZFS_SA_MAX_ATTRS; i++) {
        tmp[i] = UINT16_MAX;
    }
    size_t got = 0U;
    mb_errno_t err =
        zfs_zap_lookup(ds->spa, &ds->sa_layouts_dn, lname, 2U, ZFS_SA_MAX_ATTRS, tmp, &got, ctx);
    if (mb_is_err(err)) {
        return err;
    }
    ds->layout_cache[slot].valid = true;
    ds->layout_cache[slot].layout_num = layout_num;
    ds->layout_cache[slot].count = got;
    memcpy(ds->layout_cache[slot].attrs, tmp, sizeof(tmp));
    *out_attrs = ds->layout_cache[slot].attrs;
    *out_count = got;
    return MB_OK;
}

static mb_errno_t zfs_sa_lookup_bundle(zfs_ds_ctx_t *MB_NONNULL ds, mb_span_t bundle,
                                       enum mb_zfs_sa_attr attr, void *MB_NONNULL out_buf,
                                       size_t *MB_NONNULL inout_len, mb_sleepable_t *MB_NONNULL ctx)
    MB_REQUIRES(ctx) {
    uint16_t layout_num = 0U;
    size_t hdrsize = 0U;
    mb_errno_t err = mb_zfs_sa_hdr_info(bundle, &layout_num, &hdrsize);
    if (mb_is_err(err)) {
        return err;
    }
    (void)hdrsize;
    err = zfs_sa_ensure_loaded(ds, ctx);
    if (mb_is_err(err)) {
        return err;
    }
    const uint16_t *attrs = nullptr;
    size_t count = 0U;
    err = zfs_sa_get_layout(ds, layout_num, &attrs, &count, ctx);
    if (mb_is_err(err) || attrs == nullptr) {
        return mb_is_err(err) ? err : MB_EIO;
    }
    return mb_zfs_sa_extract(bundle, attrs, count, ds->sa_attrs, attr, out_buf, inout_len);
}

static mb_errno_t zfs_dnode_sa_lookup(zfs_ds_ctx_t *MB_NONNULL ds,
                                      const mb_zfs_dnode_t *MB_NONNULL dn,
                                      enum mb_zfs_sa_attr attr, void *MB_NONNULL out_buf,
                                      size_t *MB_NONNULL inout_len, mb_sleepable_t *MB_NONNULL ctx)
    MB_REQUIRES(ctx) {
    if (dn->bonuslen > 0U) {
        size_t blen = dn->bonuslen;
        if (blen > sizeof(dn->bonus)) {
            blen = sizeof(dn->bonus);
        }
        size_t try_len = *inout_len;
        mb_errno_t err = zfs_sa_lookup_bundle(
            ds, (mb_span_t){ .ptr = dn->bonus, .len = blen }, attr, out_buf, &try_len, ctx);
        if (mb_is_ok(err)) {
            *inout_len = try_len;
            return MB_OK;
        }
        if (err.code != MB_ENOENT.code) {
            return err;
        }
    }
    if (!dn->has_spill || dn->spill_bp.lsize == 0U || dn->spill_bp.lsize > 131072U) {
        return MB_ENOENT;
    }
    size_t slen = dn->spill_bp.lsize;
    uint8_t *sbuf = (uint8_t *)mb_kmalloc(slen, 64U);
    if (sbuf == nullptr) {
        return MB_ENOMEM;
    }
    mb_errno_t err = zfs_zio_read(ds->spa, &dn->spill_bp, sbuf, slen, ctx);
    if (mb_is_ok(err)) {
        err = zfs_sa_lookup_bundle(ds, (mb_span_t){ .ptr = sbuf, .len = slen }, attr, out_buf,
                                   inout_len, ctx);
    }
    mb_kfree(sbuf, slen, 64U);
    return err;
}

static mb_errno_t zfs_dnode_stat(zfs_ds_ctx_t *MB_NONNULL ds, const mb_zfs_dnode_t *MB_NONNULL dn,
                                 mb_zfs_stat_t *MB_NONNULL out, mb_sleepable_t *MB_NONNULL ctx)
    MB_REQUIRES(ctx) {
    memset(out, 0, sizeof(*out));
    if (dn->bonustype != MB_ZFS_DMU_OT_SA) {
        size_t blen = dn->bonuslen <= sizeof(dn->bonus) ? dn->bonuslen : sizeof(dn->bonus);
        return mb_zfs_parse_legacy_znode((mb_span_t){ .ptr = dn->bonus, .len = blen }, out);
    }

    uint64_t v = 0ULL;
    size_t sz = sizeof(v);
    if (mb_is_err(zfs_dnode_sa_lookup(ds, dn, MB_ZFS_SA_MODE, &v, &sz, ctx)) || sz != 8U) {
        return MB_EIO;
    }
    out->mode = v;

    sz = sizeof(v);
    if (mb_is_err(zfs_dnode_sa_lookup(ds, dn, MB_ZFS_SA_SIZE, &v, &sz, ctx)) || sz != 8U) {
        return MB_EIO;
    }
    out->size = v;

    sz = sizeof(v);
    if (mb_is_ok(zfs_dnode_sa_lookup(ds, dn, MB_ZFS_SA_UID, &v, &sz, ctx)) && sz == 8U) {
        out->uid = v;
    }
    sz = sizeof(v);
    if (mb_is_ok(zfs_dnode_sa_lookup(ds, dn, MB_ZFS_SA_GID, &v, &sz, ctx)) && sz == 8U) {
        out->gid = v;
    }
    sz = sizeof(v);
    if (mb_is_ok(zfs_dnode_sa_lookup(ds, dn, MB_ZFS_SA_LINKS, &v, &sz, ctx)) && sz == 8U) {
        out->links = v;
    } else {
        out->links = 1ULL;
    }
    uint64_t ts[2] = {};
    sz = sizeof(ts);
    if (mb_is_ok(zfs_dnode_sa_lookup(ds, dn, MB_ZFS_SA_ATIME, ts, &sz, ctx)) && sz == 16U) {
        out->atime_sec = ts[0];
        out->atime_nsec = ts[1];
    }
    sz = sizeof(ts);
    if (mb_is_ok(zfs_dnode_sa_lookup(ds, dn, MB_ZFS_SA_MTIME, ts, &sz, ctx)) && sz == 16U) {
        out->mtime_sec = ts[0];
        out->mtime_nsec = ts[1];
    }
    sz = sizeof(ts);
    if (mb_is_ok(zfs_dnode_sa_lookup(ds, dn, MB_ZFS_SA_CTIME, ts, &sz, ctx)) && sz == 16U) {
        out->ctime_sec = ts[0];
        out->ctime_nsec = ts[1];
    }
    return MB_OK;
}

/* ---------------- Unified L3 Page Cache Pager ---------------- */

static mb_errno_t zfs_page_in(void *MB_NULLABLE ctx, uint64_t pgoff, mb_paddr_t dst_pa,
                              mb_sleepable_t *MB_NONNULL sleep_ctx) MB_REQUIRES(sleep_ctx) {
    zfs_node_t *zn = (zfs_node_t *)ctx;
    if (zn == nullptr) {
        return MB_EIO;
    }
    uint8_t *dst = (uint8_t *)mb_mem_phys_to_va(dst_pa);
    memset(dst, 0, 4096U);

    uint64_t file_off = pgoff * 4096ULL;
    if (file_off >= zn->st.size) {
        return MB_OK;
    }
    size_t want = 4096U;
    if (zn->st.size - file_off < want) {
        want = (size_t)(zn->st.size - file_off);
    }
    return zfs_dnode_read(zn->ds->spa, &zn->dnode, file_off, dst, want, sleep_ctx);
}

static const mb_pager_ops_t g_zfs_pager_ops = {
    .page_in = zfs_page_in,
    .page_out = nullptr,
    .release_ctx = nullptr,
};

/* ---------------- Vnode Cache & VFS Operations ---------------- */

static const mb_vops_t g_zfs_vops;

static mb_errno_t zfs_ds_open_by_objnum(zfs_spa_t *MB_NONNULL spa, uint64_t ds_objnum,
                                        zfs_ds_ctx_t *MB_NONNULL out_ds,
                                        mb_sleepable_t *MB_NONNULL ctx) MB_REQUIRES(ctx) {
    memset(out_ds, 0, sizeof(*out_ds));
    out_ds->spa = spa;
    out_ds->ds_objnum = ds_objnum;

    mb_zfs_dnode_t *dn = zfs_alloc_dn();
    if (dn == nullptr) {
        return MB_ENOMEM;
    }
    mb_errno_t err = zfs_objset_get_dnode(spa, &spa->mos, ds_objnum, dn, ctx);
    if (mb_is_err(err)) {
        zfs_free_dn(dn);
        return err;
    }
    size_t blen = dn->bonuslen <= sizeof(dn->bonus) ? dn->bonuslen : sizeof(dn->bonus);
    err = mb_zfs_parse_dsl_dataset((mb_span_t){ .ptr = dn->bonus, .len = blen }, &out_ds->ds_phys);
    if (mb_is_err(err)) {
        zfs_free_dn(dn);
        return err;
    }

    uint8_t *os_buf = (uint8_t *)mb_kmalloc(MB_ZFS_OBJSET_SIZE, 64U);
    if (os_buf == nullptr) {
        zfs_free_dn(dn);
        return MB_ENOMEM;
    }
    err = zfs_zio_read(spa, &out_ds->ds_phys.bp, os_buf, MB_ZFS_OBJSET_SIZE, ctx);
    if (mb_is_ok(err)) {
        err = mb_zfs_parse_objset((mb_span_t){ .ptr = os_buf, .len = MB_ZFS_OBJSET_SIZE },
                                  &out_ds->objset);
    }
    mb_kfree(os_buf, MB_ZFS_OBJSET_SIZE, 64U);
    if (mb_is_err(err)) {
        zfs_free_dn(dn);
        return err;
    }
    if (out_ds->objset.os_type != MB_ZFS_DMU_OST_ZFS) {
        zfs_free_dn(dn);
        return MB_ENOTSUP;
    }

    err = zfs_objset_get_dnode(spa, &out_ds->objset, MB_ZFS_MASTER_NODE_OBJ, dn, ctx);
    if (mb_is_ok(err)) {
        err = zfs_zap_lookup(spa, dn, "ROOT", 8U, 1U, &out_ds->root_obj, nullptr, ctx);
    }
    zfs_free_dn(dn);
    return err;
}

static mb_errno_t zfs_vget(zfs_mount_t *MB_NONNULL zm, zfs_ds_ctx_t *MB_NONNULL ds,
                           enum zfs_node_kind kind, uint64_t objnum,
                           mb_vnode_t *MB_NULLABLE *MB_NONNULL out_vp,
                           mb_sleepable_t *MB_NONNULL ctx) MB_REQUIRES(ctx) {
    uint64_t ino = objnum;
    if (kind == ZFS_NODE_DOTZFS) {
        ino = ZFS_INO_DOTZFS;
    } else if (kind == ZFS_NODE_SNAPDIR) {
        ino = ZFS_INO_SNAPDIR;
    } else if (ds != &zm->main_ds) {
        ino = ((ds->ds_objnum & 0xffffULL) << 40) | (objnum & 0xffffffffffULL);
    }

    mb_spin_lock(&zm->vcache_lock);
    for (size_t i = 0U; i < ZFS_MAX_VNODES; i++) {
        zfs_node_t *zn = zm->vcache[i];
        if (zn != nullptr && zn->kind == kind && zn->ds == ds && zn->objnum == objnum &&
            zn->vp != nullptr && mb_vnode_retain_unless_dead(zn->vp)) {
            *out_vp = zn->vp;
            mb_spin_unlock(&zm->vcache_lock);
            return MB_OK;
        }
    }
    mb_spin_unlock(&zm->vcache_lock);

    zfs_node_t *zn = (zfs_node_t *)mb_kmalloc(sizeof(zfs_node_t), alignof(zfs_node_t));
    if (zn == nullptr) {
        return MB_ENOMEM;
    }
    memset(zn, 0, sizeof(*zn));
    mb_ref_init(&zn->refs, 1U);
    zn->zm = zm;
    zn->ds = ds;
    zn->kind = kind;
    zn->objnum = objnum;
    zn->ino = ino;

    enum mb_vtype vt = MB_VDIR;
    if (kind == ZFS_NODE_REGULAR) {
        mb_errno_t err = zfs_objset_get_dnode(ds->spa, &ds->objset, objnum, &zn->dnode, ctx);
        if (mb_is_err(err)) {
            mb_kfree(zn, sizeof(*zn), alignof(zfs_node_t));
            return err;
        }
        err = zfs_dnode_stat(ds, &zn->dnode, &zn->st, ctx);
        if (mb_is_err(err)) {
            mb_kfree(zn, sizeof(*zn), alignof(zfs_node_t));
            return err;
        }
        vt = zfs_mode_to_vtype(zn->st.mode);
        if (vt == MB_VREG) {
            uint64_t npages = (zn->st.size + 4095ULL) / 4096ULL;
            if (npages == 0ULL) {
                npages = 1ULL;
            }
            if (mb_is_ok(mb_vm_obj_create(npages, MB_VMOBJ_VNODE, &zn->vm_obj)) &&
                zn->vm_obj != nullptr) {
                mb_vm_obj_set_pager(zn->vm_obj, &g_zfs_pager_ops, zn);
            }
        }
    } else {
        zn->st.mode = 0040555ULL;
        zn->st.links = 2ULL;
        zn->st.size = 2ULL;
    }

    mb_vnode_t *vp = mb_vnode_alloc(zm->mnt, vt, ino, &g_zfs_vops, zn);
    if (vp == nullptr) {
        if (zn->vm_obj != nullptr) {
            mb_vm_obj_release(zn->vm_obj);
        }
        mb_kfree(zn, sizeof(*zn), alignof(zfs_node_t));
        return MB_ENOMEM;
    }
    zn->vp = vp;
    mb_ref_acquire(&zm->refs);

    mb_spin_lock(&zm->vcache_lock);
    for (size_t i = 0U; i < ZFS_MAX_VNODES; i++) {
        if (zm->vcache[i] == nullptr) {
            zm->vcache[i] = zn;
            break;
        }
    }
    mb_spin_unlock(&zm->vcache_lock);

    *out_vp = vp;
    return MB_OK;
}

static mb_errno_t zfs_get_or_open_snap(zfs_mount_t *MB_NONNULL zm, const char *MB_NONNULL snap_name,
                                       zfs_ds_ctx_t *MB_NULLABLE *MB_NONNULL out_ds,
                                       mb_sleepable_t *MB_NONNULL ctx) MB_REQUIRES(ctx) {
    if (zm->main_ds.ds_phys.snapnames_zapobj == 0ULL) {
        return MB_ENOENT;
    }
    mb_sleeplock_lock(&zm->snap_lock, ctx);
    for (uint32_t i = 0U; i < zm->n_snaps; i++) {
        if (zm->snaps[i] != nullptr && strcmp(zm->snaps[i]->snap_name, snap_name) == 0) {
            *out_ds = zm->snaps[i];
            mb_sleeplock_unlock(&zm->snap_lock);
            return MB_OK;
        }
    }

    mb_zfs_dnode_t *snap_zap = zfs_alloc_dn();
    if (snap_zap == nullptr) {
        mb_sleeplock_unlock(&zm->snap_lock);
        return MB_ENOMEM;
    }
    mb_errno_t err = zfs_objset_get_dnode(zm->spa, &zm->spa->mos,
                                          zm->main_ds.ds_phys.snapnames_zapobj, snap_zap, ctx);
    uint64_t snap_obj = 0ULL;
    if (mb_is_ok(err)) {
        err = zfs_zap_lookup(zm->spa, snap_zap, snap_name, 8U, 1U, &snap_obj, nullptr, ctx);
    }
    zfs_free_dn(snap_zap);
    if (mb_is_err(err)) {
        mb_sleeplock_unlock(&zm->snap_lock);
        return err;
    }
    if (zm->n_snaps >= ZFS_MAX_SNAPS) {
        mb_sleeplock_unlock(&zm->snap_lock);
        return MB_ENOMEM;
    }
    zfs_ds_ctx_t *sds = (zfs_ds_ctx_t *)mb_kmalloc(sizeof(zfs_ds_ctx_t), alignof(zfs_ds_ctx_t));
    if (sds == nullptr) {
        mb_sleeplock_unlock(&zm->snap_lock);
        return MB_ENOMEM;
    }
    err = zfs_ds_open_by_objnum(zm->spa, snap_obj, sds, ctx);
    if (mb_is_err(err)) {
        mb_kfree(sds, sizeof(*sds), alignof(zfs_ds_ctx_t));
        mb_sleeplock_unlock(&zm->snap_lock);
        return err;
    }
    size_t sl = strnlen(snap_name, sizeof(sds->snap_name) - 1U);
    memcpy(sds->snap_name, snap_name, sl);
    sds->snap_name[sl] = '\0';
    zm->snaps[zm->n_snaps++] = sds;
    *out_ds = sds;
    mb_sleeplock_unlock(&zm->snap_lock);
    return MB_OK;
}

static mb_errno_t zfs_lookup(mb_vnode_t *MB_NONNULL dir, const char *MB_NONNULL name,
                             mb_vnode_t *MB_NULLABLE *MB_NONNULL out) {
    zfs_node_t *dzn = (zfs_node_t *)dir->priv;
    if (dzn == nullptr || dir->vtype != MB_VDIR) {
        return MB_ENOTDIR;
    }
    mb_sleepable_t ctx = {};
    mb_sleepable_acquire(&ctx);
    mb_errno_t err = MB_ENOENT;

    if (dzn->kind == ZFS_NODE_DOTZFS) {
        if (strcmp(name, "snapshot") == 0) {
            err = zfs_vget(dzn->zm, &dzn->zm->main_ds, ZFS_NODE_SNAPDIR, 0ULL, out, &ctx);
        }
        mb_sleepable_release(&ctx);
        return err;
    }

    if (dzn->kind == ZFS_NODE_SNAPDIR) {
        zfs_ds_ctx_t *sds = nullptr;
        err = zfs_get_or_open_snap(dzn->zm, name, &sds, &ctx);
        if (mb_is_ok(err) && sds != nullptr) {
            err = zfs_vget(dzn->zm, sds, ZFS_NODE_REGULAR, sds->root_obj, out, &ctx);
        }
        mb_sleepable_release(&ctx);
        return err;
    }

    /* Regular dataset root supports synthetic .zfs virtual directory. */
    if (dzn->ds == &dzn->zm->main_ds && dzn->objnum == dzn->ds->root_obj &&
        strcmp(name, ".zfs") == 0) {
        err = zfs_vget(dzn->zm, &dzn->zm->main_ds, ZFS_NODE_DOTZFS, 0ULL, out, &ctx);
        mb_sleepable_release(&ctx);
        return err;
    }

    uint64_t val = 0ULL;
    err = zfs_zap_lookup(dzn->ds->spa, &dzn->dnode, name, 8U, 1U, &val, nullptr, &ctx);
    if (mb_is_ok(err)) {
        uint64_t child_obj = mb_zfs_dirent_obj(val);
        err = zfs_vget(dzn->zm, dzn->ds, ZFS_NODE_REGULAR, child_obj, out, &ctx);
    }
    mb_sleepable_release(&ctx);
    return err;
}

static mb_errno_t zfs_read(mb_vnode_t *MB_NONNULL vp, uint64_t offset, void *MB_NONNULL buf,
                           size_t len, size_t *MB_NONNULL out_read,
                           mb_sleepable_t *MB_NONNULL ctx) MB_REQUIRES(ctx) {
    zfs_node_t *zn = (zfs_node_t *)vp->priv;
    if (zn == nullptr || vp->vtype == MB_VDIR) {
        return MB_EISDIR;
    }
    *out_read = 0U;
    if (offset >= zn->st.size || len == 0U) {
        return MB_OK;
    }
    size_t want = len;
    if (zn->st.size - offset < want) {
        want = (size_t)(zn->st.size - offset);
    }
    mb_errno_t err = MB_OK;
    if (zn->vm_obj != nullptr) {
        err = mb_pcache_read(zn->vm_obj, offset, buf, want, ctx);
    } else {
        err = zfs_dnode_read(zn->ds->spa, &zn->dnode, offset, buf, want, ctx);
    }
    if (mb_is_ok(err)) {
        *out_read = want;
    }
    return err;
}

static mb_errno_t zfs_readlink(mb_vnode_t *MB_NONNULL vp, char *MB_NONNULL buf, size_t cap,
                               size_t *MB_NONNULL out_len) {
    zfs_node_t *zn = (zfs_node_t *)vp->priv;
    if (zn == nullptr || vp->vtype != MB_VLNK) {
        return MB_EINVAL;
    }
    mb_sleepable_t ctx = {};
    mb_sleepable_acquire(&ctx);
    size_t target_len = (size_t)zn->st.size;
    if (target_len > cap) {
        target_len = cap;
    }

    mb_errno_t err = MB_ENOENT;
    if (zn->dnode.bonustype == MB_ZFS_DMU_OT_SA) {
        size_t got = cap;
        err = zfs_dnode_sa_lookup(zn->ds, &zn->dnode, MB_ZFS_SA_SYMLINK, buf, &got, &ctx);
        if (mb_is_ok(err)) {
            *out_len = got;
            mb_sleepable_release(&ctx);
            return MB_OK;
        }
    } else if (zn->st.size + 168ULL <= zn->dnode.bonuslen &&
               zn->st.size + 168ULL <= sizeof(zn->dnode.bonus)) {
        memcpy(buf, zn->dnode.bonus + 168U, target_len);
        *out_len = target_len;
        mb_sleepable_release(&ctx);
        return MB_OK;
    }

    /* Fallback to data block 0 for long symlinks. */
    err = zfs_dnode_read(zn->ds->spa, &zn->dnode, 0ULL, buf, target_len, &ctx);
    if (mb_is_ok(err)) {
        *out_len = target_len;
    }
    mb_sleepable_release(&ctx);
    return err;
}

static mb_errno_t zfs_getattr(mb_vnode_t *MB_NONNULL vp, mb_vattr_t *MB_NONNULL out) {
    zfs_node_t *zn = (zfs_node_t *)vp->priv;
    if (zn == nullptr) {
        return MB_EIO;
    }
    memset(out, 0, sizeof(*out));
    out->vtype = vp->vtype;
    out->mode = (uint32_t)(zn->st.mode & 07777ULL);
    out->uid = (uint32_t)zn->st.uid;
    out->gid = (uint32_t)zn->st.gid;
    out->ino = zn->ino;
    out->nlink = zn->st.links != 0ULL ? zn->st.links : 1ULL;
    out->size = zn->st.size;
    out->dev = zn->ds->ds_phys.fsid_guid;
    out->rdev = zn->st.rdev;
    out->atime_ns = zn->st.atime_sec * 1000000000ULL + zn->st.atime_nsec;
    out->mtime_ns = zn->st.mtime_sec * 1000000000ULL + zn->st.mtime_nsec;
    out->ctime_ns = zn->st.ctime_sec * 1000000000ULL + zn->st.ctime_nsec;
    return MB_OK;
}

static mb_errno_t zfs_readdir(mb_vnode_t *MB_NONNULL dir, uint64_t index,
                              mb_dirent_info_t *MB_NONNULL out, bool *MB_NONNULL out_eof) {
    zfs_node_t *dzn = (zfs_node_t *)dir->priv;
    if (dzn == nullptr || dir->vtype != MB_VDIR) {
        return MB_ENOTDIR;
    }
    *out_eof = true;
    memset(out, 0, sizeof(*out));

    if (index == 0ULL) {
        out->ino = dzn->ino;
        out->vtype = MB_VDIR;
        out->name[0] = '.';
        out->name[1] = '\0';
        *out_eof = false;
        return MB_OK;
    }
    if (index == 1ULL) {
        out->ino = (dir->parent != nullptr) ? dir->parent->ino : dzn->ino;
        out->vtype = MB_VDIR;
        out->name[0] = '.';
        out->name[1] = '.';
        out->name[2] = '\0';
        *out_eof = false;
        return MB_OK;
    }

    uint64_t sub = index - 2ULL;
    if (dzn->kind == ZFS_NODE_DOTZFS) {
        if (sub == 0ULL) {
            out->ino = ZFS_INO_SNAPDIR;
            out->vtype = MB_VDIR;
            memcpy(out->name, "snapshot", 9U);
            *out_eof = false;
        }
        return MB_OK;
    }

    mb_sleepable_t ctx = {};
    mb_sleepable_acquire(&ctx);
    mb_errno_t err = MB_OK;

    if (dzn->kind == ZFS_NODE_SNAPDIR) {
        if (dzn->zm->main_ds.ds_phys.snapnames_zapobj != 0ULL) {
            mb_zfs_dnode_t *snap_zap = zfs_alloc_dn();
            if (snap_zap == nullptr) {
                mb_sleepable_release(&ctx);
                return MB_ENOMEM;
            }
            err = zfs_objset_get_dnode(dzn->zm->spa, &dzn->zm->spa->mos,
                                       dzn->zm->main_ds.ds_phys.snapnames_zapobj, snap_zap, &ctx);
            if (mb_is_ok(err)) {
                uint64_t val = 0ULL;
                err = zfs_zap_iter_at(dzn->zm->spa, snap_zap, sub, out->name, sizeof(out->name),
                                      &val, out_eof, &ctx);
                if (mb_is_ok(err) && !(*out_eof)) {
                    out->ino = val;
                    out->vtype = MB_VDIR;
                }
            }
            zfs_free_dn(snap_zap);
        }
        mb_sleepable_release(&ctx);
        return err;
    }

    uint64_t val = 0ULL;
    err = zfs_zap_iter_at(dzn->ds->spa, &dzn->dnode, sub, out->name, sizeof(out->name), &val,
                          out_eof, &ctx);
    if (mb_is_ok(err) && !(*out_eof)) {
        uint64_t obj = mb_zfs_dirent_obj(val);
        out->ino = (dzn->ds == &dzn->zm->main_ds)
                       ? obj
                       : (((dzn->ds->ds_objnum & 0xffffULL) << 40) | (obj & 0xffffffffffULL));
        uint8_t dt = mb_zfs_dirent_type(val);
        if (dt == 4U) {
            out->vtype = MB_VDIR;
        } else if (dt == 10U) {
            out->vtype = MB_VLNK;
        } else if (dt == 2U) {
            out->vtype = MB_VCHR;
        } else if (dt == 1U) {
            out->vtype = MB_VFIFO;
        } else {
            out->vtype = MB_VREG;
        }
    }
    mb_sleepable_release(&ctx);
    return err;
}

static mb_vm_object_t *MB_NULLABLE zfs_get_vmobj(mb_vnode_t *MB_NONNULL vp) {
    zfs_node_t *zn = (zfs_node_t *)vp->priv;
    if (zn == nullptr || zn->vm_obj == nullptr) {
        return nullptr;
    }
    mb_vm_obj_retain(zn->vm_obj);
    return zn->vm_obj;
}

static void zfs_reclaim(mb_vnode_t *MB_NONNULL vp) {
    zfs_node_t *zn = (zfs_node_t *)vp->priv;
    if (zn == nullptr) {
        return;
    }
    zfs_mount_t *zm = zn->zm;
    mb_spin_lock(&zm->vcache_lock);
    for (size_t i = 0U; i < ZFS_MAX_VNODES; i++) {
        if (zm->vcache[i] == zn) {
            zm->vcache[i] = nullptr;
            break;
        }
    }
    mb_spin_unlock(&zm->vcache_lock);
    if (zn->vm_obj != nullptr) {
        mb_vm_obj_set_pager(zn->vm_obj, nullptr, nullptr);
        mb_vm_obj_release(zn->vm_obj);
        zn->vm_obj = nullptr;
    }
    vp->priv = nullptr;
    mb_kfree(zn, sizeof(*zn), alignof(zfs_node_t));
    zfs_mount_release(zm);
}

static mb_errno_t zfs_ro_create(mb_vnode_t *MB_NONNULL dir, const char *MB_NONNULL name,
                                uint32_t mode, uint32_t uid, uint32_t gid,
                                mb_vnode_t *MB_NULLABLE *MB_NONNULL out) {
    (void)dir;
    (void)name;
    (void)mode;
    (void)uid;
    (void)gid;
    (void)out;
    return MB_EROFS;
}

static mb_errno_t zfs_ro_write(mb_vnode_t *MB_NONNULL vp, uint64_t offset,
                               const void *MB_NONNULL buf, size_t len,
                               size_t *MB_NONNULL out_written, mb_sleepable_t *MB_NONNULL ctx) {
    (void)vp;
    (void)offset;
    (void)buf;
    (void)len;
    (void)out_written;
    (void)ctx;
    return MB_EROFS;
}

static mb_errno_t zfs_ro_unlink(mb_vnode_t *MB_NONNULL dir, const char *MB_NONNULL name) {
    (void)dir;
    (void)name;
    return MB_EROFS;
}

static mb_errno_t zfs_ro_truncate(mb_vnode_t *MB_NONNULL vp, uint64_t new_size) {
    (void)vp;
    (void)new_size;
    return MB_EROFS;
}

static const mb_vops_t g_zfs_vops = {
    .lookup = zfs_lookup,
    .create = zfs_ro_create,
    .mkdir = zfs_ro_create,
    .unlink = zfs_ro_unlink,
    .rmdir = zfs_ro_unlink,
    .readlink = zfs_readlink,
    .read = zfs_read,
    .write = zfs_ro_write,
    .truncate = zfs_ro_truncate,
    .getattr = zfs_getattr,
    .readdir = zfs_readdir,
    .get_vmobj = zfs_get_vmobj,
    .reclaim = zfs_reclaim,
};

/* ---------------- Pool Probe, MOS Init & Mount/Unmount ---------------- */

static mb_errno_t zfs_probe_provider(mb_geom_provider_t *MB_NONNULL pp,
                                     mb_zfs_label_info_t *MB_NONNULL out_info,
                                     mb_zfs_uberblock_t *MB_NONNULL out_ub,
                                     mb_sleepable_t *MB_NONNULL ctx) MB_REQUIRES(ctx) {
    if (pp->media_size < 16ULL * 1024ULL * 1024ULL) {
        return MB_ENOENT;
    }
    uint64_t psize = pp->media_size & ~(MB_ZFS_VDEV_LABEL_SIZE - 1ULL);
    uint8_t *phys_buf = (uint8_t *)mb_kmalloc(MB_ZFS_VDEV_PHYS_SIZE, 64U);
    if (phys_buf == nullptr) {
        return MB_ENOMEM;
    }

    bool got_label = false;
    mb_zfs_label_info_t best_info = {};
    for (uint32_t l = 0U; l < MB_ZFS_VDEV_LABELS; l++) {
        uint64_t off = mb_zfs_label_offset(psize, l, MB_ZFS_VDEV_PHYS_OFF);
        if (off + MB_ZFS_VDEV_PHYS_SIZE > pp->media_size) {
            continue;
        }
        if (mb_is_err(zfs_read_phys_aligned(pp, off, phys_buf, MB_ZFS_VDEV_PHYS_SIZE, ctx))) {
            continue;
        }
        if (!mb_zfs_verify_eck_label(
                (mb_span_t){ .ptr = phys_buf, .len = MB_ZFS_VDEV_PHYS_SIZE }, off)) {
            continue;
        }
        mb_zfs_label_info_t info = {};
        if (mb_is_err(mb_zfs_parse_label_nvlist(
                (mb_span_t){ .ptr = phys_buf, .len = MB_ZFS_VDEV_PHYS_SIZE }, &info))) {
            continue;
        }
        if (!got_label || info.txg > best_info.txg) {
            best_info = info;
            got_label = true;
        }
    }
    mb_kfree(phys_buf, MB_ZFS_VDEV_PHYS_SIZE, 64U);
    if (!got_label) {
        return MB_ENOENT;
    }

    uint32_t ub_shift = mb_zfs_uberblock_shift(best_info.ashift);
    size_t ub_size = (size_t)1U << ub_shift;
    uint32_t ub_count = mb_zfs_uberblock_count(best_info.ashift);
    uint8_t *ring_buf = (uint8_t *)mb_kmalloc(MB_ZFS_VDEV_UBERBLOCK_RING, 64U);
    if (ring_buf == nullptr) {
        return MB_ENOMEM;
    }

    bool got_ub = false;
    mb_zfs_uberblock_t best_ub = {};
    for (uint32_t l = 0U; l < MB_ZFS_VDEV_LABELS; l++) {
        uint64_t ring_off = mb_zfs_label_offset(psize, l, MB_ZFS_VDEV_UBERBLOCK_OFF);
        if (ring_off + MB_ZFS_VDEV_UBERBLOCK_RING > pp->media_size) {
            continue;
        }
        if (mb_is_err(
                zfs_read_phys_aligned(pp, ring_off, ring_buf, MB_ZFS_VDEV_UBERBLOCK_RING, ctx))) {
            continue;
        }
        for (uint32_t n = 0U; n < ub_count; n++) {
            const uint8_t *slot = ring_buf + (size_t)n * ub_size;
            uint64_t slot_off = ring_off + (uint64_t)n * ub_size;
            if (!mb_zfs_verify_eck_label((mb_span_t){ .ptr = slot, .len = ub_size }, slot_off)) {
                continue;
            }
            mb_zfs_uberblock_t ub = {};
            if (mb_is_err(mb_zfs_parse_uberblock((mb_span_t){ .ptr = slot, .len = ub_size }, &ub))) {
                continue;
            }
            if (!got_ub || mb_zfs_uberblock_cmp(&ub, &best_ub) > 0) {
                best_ub = ub;
                got_ub = true;
            }
        }
    }
    mb_kfree(ring_buf, MB_ZFS_VDEV_UBERBLOCK_RING, 64U);
    if (!got_ub) {
        return MB_EIO;
    }

    *out_info = best_info;
    *out_ub = best_ub;
    return MB_OK;
}

static void zfs_spa_add_leaf(zfs_spa_t *MB_NONNULL spa, mb_geom_provider_t *MB_NONNULL pp,
                             const mb_zfs_label_info_t *MB_NONNULL info,
                             const mb_zfs_uberblock_t *MB_NONNULL ub) {
    /* Deduplicate leaf GUID (prevents GPT label / whole-disk aliasing). */
    for (uint32_t t = 0U; t < spa->n_tops; t++) {
        for (uint32_t l = 0U; l < spa->tops[t].n_leaves; l++) {
            if (spa->tops[t].leaves[l].guid == info->guid) {
                return;
            }
        }
    }

    zfs_top_vdev_t *top = nullptr;
    for (uint32_t t = 0U; t < spa->n_tops; t++) {
        if (spa->tops[t].top_guid == info->top_guid) {
            top = &spa->tops[t];
            break;
        }
    }
    if (top == nullptr) {
        if (spa->n_tops >= ZFS_MAX_TOPS) {
            return;
        }
        top = &spa->tops[spa->n_tops++];
        memset(top, 0, sizeof(*top));
        top->top_id = info->top_id;
        top->top_guid = info->top_guid;
        top->ashift = info->ashift >= 9ULL ? info->ashift : 12ULL;
        top->kind = info->top_kind != 0U ? info->top_kind : 1U;
        spa->total_asize += info->asize;
    }

    if (top->n_leaves < ZFS_MAX_LEAVES) {
        zfs_leaf_t *leaf = &top->leaves[top->n_leaves++];
        leaf->pp = pp;
        leaf->guid = info->guid;
        leaf->psize = pp->media_size & ~(MB_ZFS_VDEV_LABEL_SIZE - 1ULL);
        leaf->state = MB_ZFS_VDEV_HEALTHY;
    }

    if (spa->ub.magic == 0ULL || mb_zfs_uberblock_cmp(ub, &spa->ub) > 0) {
        spa->ub = *ub;
    }
}

static mb_errno_t zfs_spa_check_mos_features(zfs_spa_t *MB_NONNULL spa,
                                             const mb_zfs_dnode_t *MB_NONNULL mos_dir,
                                             mb_sleepable_t *MB_NONNULL ctx) MB_REQUIRES(ctx) {
    uint64_t fobj = 0ULL;
    mb_errno_t err = zfs_zap_lookup(spa, mos_dir, "features_for_read", 8U, 1U, &fobj, nullptr, ctx);
    if (err.code == MB_ENOENT.code) {
        return MB_OK;
    }
    if (mb_is_err(err)) {
        return err;
    }
    mb_zfs_dnode_t *fdn = zfs_alloc_dn();
    if (fdn == nullptr) {
        return MB_ENOMEM;
    }
    err = zfs_objset_get_dnode(spa, &spa->mos, fobj, fdn, ctx);
    if (mb_is_err(err)) {
        zfs_free_dn(fdn);
        return err;
    }
    for (uint64_t idx = 0ULL;; idx++) {
        char fname[128];
        uint64_t val = 0ULL;
        bool eof = false;
        err = zfs_zap_iter_at(spa, fdn, idx, fname, sizeof(fname), &val, &eof, ctx);
        if (mb_is_err(err)) {
            zfs_free_dn(fdn);
            return err;
        }
        if (eof) {
            break;
        }
        if (val != 0ULL && !mb_zfs_feature_read_supported(fname, strlen(fname))) {
            mb_logf("zfs-lite: unsupported active MOS read feature '%s'\n", fname);
            zfs_free_dn(fdn);
            return MB_ENOTSUP;
        }
    }
    zfs_free_dn(fdn);
    return MB_OK;
}

static mb_errno_t zfs_spa_init_mos(zfs_spa_t *MB_NONNULL spa, mb_sleepable_t *MB_NONNULL ctx)
    MB_REQUIRES(ctx) {
    uint8_t *os_buf = (uint8_t *)mb_kmalloc(MB_ZFS_OBJSET_SIZE, 64U);
    if (os_buf == nullptr) {
        return MB_ENOMEM;
    }
    mb_errno_t err = zfs_zio_read(spa, &spa->ub.rootbp, os_buf, MB_ZFS_OBJSET_SIZE, ctx);
    if (mb_is_ok(err)) {
        err = mb_zfs_parse_objset((mb_span_t){ .ptr = os_buf, .len = MB_ZFS_OBJSET_SIZE },
                                  &spa->mos);
    }
    mb_kfree(os_buf, MB_ZFS_OBJSET_SIZE, 64U);
    if (mb_is_err(err)) {
        return err;
    }
    if (spa->mos.os_type != MB_ZFS_DMU_OST_META) {
        return MB_EIO;
    }

    mb_zfs_dnode_t *mos_dir = zfs_alloc_dn();
    if (mos_dir == nullptr) {
        return MB_ENOMEM;
    }
    err = zfs_objset_get_dnode(spa, &spa->mos, MB_ZFS_DMU_POOL_DIRECTORY_OBJ, mos_dir, ctx);
    if (mb_is_err(err)) {
        zfs_free_dn(mos_dir);
        return err;
    }

    size_t salt_cnt = 0U;
    if ((mb_is_ok(zfs_zap_lookup(spa, mos_dir, "org.illumos:checksum_salt", 1U, 32U, spa->salt,
                                 &salt_cnt, ctx)) ||
         mb_is_ok(zfs_zap_lookup(spa, mos_dir, "checksum_salt", 1U, 32U, spa->salt, &salt_cnt,
                                 ctx))) &&
        salt_cnt == 32U) {
        spa->has_salt = true;
    }

    err = zfs_spa_check_mos_features(spa, mos_dir, ctx);
    zfs_free_dn(mos_dir);
    if (mb_is_err(err)) {
        return err;
    }
    spa->state = MB_ZFS_POOL_ONLINE;
    return MB_OK;
}

static mb_errno_t zfs_resolve_dataset_obj(zfs_spa_t *MB_NONNULL spa, const char *MB_NONNULL ds_subpath,
                                          uint64_t *MB_NONNULL out_obj,
                                          mb_sleepable_t *MB_NONNULL ctx) MB_REQUIRES(ctx) {
    mb_zfs_dnode_t *dn = zfs_alloc_dn();
    if (dn == nullptr) {
        return MB_ENOMEM;
    }
    mb_errno_t err =
        zfs_objset_get_dnode(spa, &spa->mos, MB_ZFS_DMU_POOL_DIRECTORY_OBJ, dn, ctx);
    uint64_t dir_obj = 0ULL;
    if (mb_is_ok(err)) {
        err = zfs_zap_lookup(spa, dn, "root_dataset", 8U, 1U, &dir_obj, nullptr, ctx);
    }
    if (mb_is_err(err)) {
        zfs_free_dn(dn);
        return err;
    }

    const char *p = ds_subpath;
    for (;;) {
        err = zfs_objset_get_dnode(spa, &spa->mos, dir_obj, dn, ctx);
        if (mb_is_err(err)) {
            zfs_free_dn(dn);
            return err;
        }
        mb_zfs_dsl_dir_t dd = {};
        size_t blen = dn->bonuslen <= sizeof(dn->bonus) ? dn->bonuslen : sizeof(dn->bonus);
        err = mb_zfs_parse_dsl_dir((mb_span_t){ .ptr = dn->bonus, .len = blen }, &dd);
        if (mb_is_err(err)) {
            zfs_free_dn(dn);
            return err;
        }

        while (*p == '/') {
            p++;
        }
        if (*p == '\0') {
            *out_obj = dd.head_dataset_obj;
            zfs_free_dn(dn);
            return MB_OK;
        }
        if (*p == '@') {
            const char *sname = p + 1;
            err = zfs_objset_get_dnode(spa, &spa->mos, dd.head_dataset_obj, dn, ctx);
            if (mb_is_err(err)) {
                zfs_free_dn(dn);
                return err;
            }
            mb_zfs_dsl_dataset_t hds = {};
            size_t hblen = dn->bonuslen <= sizeof(dn->bonus) ? dn->bonuslen : sizeof(dn->bonus);
            err = mb_zfs_parse_dsl_dataset((mb_span_t){ .ptr = dn->bonus, .len = hblen }, &hds);
            if (mb_is_err(err) || hds.snapnames_zapobj == 0ULL) {
                zfs_free_dn(dn);
                return MB_ENOENT;
            }
            err = zfs_objset_get_dnode(spa, &spa->mos, hds.snapnames_zapobj, dn, ctx);
            if (mb_is_ok(err)) {
                err = zfs_zap_lookup(spa, dn, sname, 8U, 1U, out_obj, nullptr, ctx);
            }
            zfs_free_dn(dn);
            return err;
        }

        char comp[128];
        size_t clen = 0U;
        while (*p != '\0' && *p != '/' && *p != '@' && clen + 1U < sizeof(comp)) {
            comp[clen++] = *p++;
        }
        comp[clen] = '\0';

        err = zfs_objset_get_dnode(spa, &spa->mos, dd.child_dir_zapobj, dn, ctx);
        if (mb_is_ok(err)) {
            err = zfs_zap_lookup(spa, dn, comp, 8U, 1U, &dir_obj, nullptr, ctx);
        }
        if (mb_is_err(err)) {
            zfs_free_dn(dn);
            return err;
        }
    }
}

static mb_errno_t zfs_statfs(mb_mount_t *MB_NONNULL mnt, uint64_t *MB_NONNULL bsize,
                             uint64_t *MB_NONNULL blocks, uint64_t *MB_NONNULL bfree,
                             uint64_t *MB_NONNULL files, uint64_t *MB_NONNULL ffree) {
    zfs_mount_t *zm = (zfs_mount_t *)mnt->priv;
    if (zm == nullptr) {
        return MB_EIO;
    }
    *bsize = 131072ULL;
    uint64_t total = zm->spa->total_asize / 131072ULL;
    uint64_t used = zm->main_ds.ds_phys.referenced_bytes / 131072ULL;
    *blocks = total > 0ULL ? total : 1ULL;
    *bfree = (total > used) ? (total - used) : 0ULL;
    *files = 65536ULL;
    *ffree = 65536ULL;
    return MB_OK;
}

static mb_errno_t zfs_unmount(mb_mount_t *MB_NONNULL mnt, bool force,
                              mb_sleepable_t *MB_NONNULL ctx) MB_REQUIRES(ctx) {
    (void)force;
    (void)ctx;
    zfs_mount_t *zm = (zfs_mount_t *)mnt->priv;
    if (zm == nullptr) {
        return MB_OK;
    }
    mnt->priv = nullptr;
    atomic_fetch_sub_explicit(&g_zfs_active_mounts, 1U, memory_order_relaxed);
    zfs_mount_release(zm);
    return MB_OK;
}

static mb_errno_t zfs_sysctl_handler(void *MB_NULLABLE opaque, uint32_t arg,
                                     mb_sysctl_req_t *MB_NONNULL req,
                                     mb_sleepable_t *MB_NONNULL ctx) {
    (void)opaque;
    (void)ctx;
    switch (arg) {
    case 0U: /* vfs.zfs.lite.mode */
        return mb_sysctl_out_i32(req, 1);
    case 1U: /* vfs.zfs.version.spa */
        return mb_sysctl_out_i32(req, 5000);
    case 2U: /* vfs.zfs.version.zpl */
        return mb_sysctl_out_i32(req, 5);
    case 3U: /* vfs.zfs.ro.pools */
        return mb_sysctl_out_u32(req, atomic_load_explicit(&g_zfs_active_mounts, memory_order_relaxed));
    case 4U: /* vfs.zfs.ro.cksum_errors */
        return mb_sysctl_out_u64(req, atomic_load_explicit(&g_zfs_cksum_errors, memory_order_relaxed));
    case 5U: /* vfs.zfs.ro.failovers */
        return mb_sysctl_out_u64(req, atomic_load_explicit(&g_zfs_failovers, memory_order_relaxed));
    default:
        return MB_ENOENT;
    }
}

void mb_zfs_init(void) {
    if (g_zfs_sysctls_inited) {
        return;
    }
    g_zfs_sysctls_inited = true;

    static const mb_sysctl_desc_t k_zfs_sysctls[] = {
        { .name = "vfs.zfs.lite.mode",
          .descr = "ZFS-Lite native BSD-2-Clause engine enabled",
          .type = MB_SYSCTL_INT,
          .flags = MB_SYSCTL_RD,
          .handler = zfs_sysctl_handler,
          .arg = 0U },
        { .name = "vfs.zfs.version.spa",
          .descr = "ZFS-Lite SPA version",
          .type = MB_SYSCTL_INT,
          .flags = MB_SYSCTL_RD,
          .handler = zfs_sysctl_handler,
          .arg = 1U },
        { .name = "vfs.zfs.version.zpl",
          .descr = "ZFS-Lite ZPL version",
          .type = MB_SYSCTL_INT,
          .flags = MB_SYSCTL_RD,
          .handler = zfs_sysctl_handler,
          .arg = 2U },
        { .name = "vfs.zfs.ro.pools",
          .descr = "Active ZFS-Lite read-only mounts",
          .type = MB_SYSCTL_UINT,
          .flags = MB_SYSCTL_RD,
          .handler = zfs_sysctl_handler,
          .arg = 3U },
        { .name = "vfs.zfs.ro.cksum_errors",
          .descr = "ZFS-Lite detected checksum errors",
          .type = MB_SYSCTL_U64,
          .flags = MB_SYSCTL_RD,
          .handler = zfs_sysctl_handler,
          .arg = 4U },
        { .name = "vfs.zfs.ro.failovers",
          .descr = "ZFS-Lite mirror checksum failovers",
          .type = MB_SYSCTL_U64,
          .flags = MB_SYSCTL_RD,
          .handler = zfs_sysctl_handler,
          .arg = 5U },
    };
    for (size_t i = 0U; i < sizeof(k_zfs_sysctls) / sizeof(k_zfs_sysctls[0]); i++) {
        (void)mb_sysctl_register(&k_zfs_sysctls[i], nullptr);
    }
}

mb_errno_t mb_zfs_mount_ro(const char *MB_NONNULL from, mb_vnode_t *MB_NULLABLE covered,
                           const char *MB_NONNULL mountpoint, bool read_only,
                           mb_mount_t *MB_NULLABLE *MB_NONNULL out_mnt) {
    (void)read_only; /* Z1 is strictly read-only. */
    mb_zfs_init();

    mb_sleepable_t ctx = {};
    mb_sleepable_acquire(&ctx);

    /* Parse `from`: either "/dev/<prov>" or "<pool>[/<dataset>][@<snap>]". */
    char want_pool[64] = {};
    const char *ds_subpath = "";
    mb_geom_provider_t *explicit_prov = nullptr;

    if (strncmp(from, "/dev/", 5U) == 0) {
        explicit_prov = mb_geom_find(from);
        if (explicit_prov == nullptr) {
            mb_sleepable_release(&ctx);
            return MB_ENOENT;
        }
    } else {
        size_t i = 0U;
        while (from[i] != '\0' && from[i] != '/' && from[i] != '@' && i + 1U < sizeof(want_pool)) {
            want_pool[i] = from[i];
            i++;
        }
        want_pool[i] = '\0';
        ds_subpath = from + i;
    }

    zfs_spa_t *spa = (zfs_spa_t *)mb_kmalloc(sizeof(zfs_spa_t), alignof(zfs_spa_t));
    if (spa == nullptr) {
        mb_sleepable_release(&ctx);
        return MB_ENOMEM;
    }
    memset(spa, 0, sizeof(*spa));
    spa->state = MB_ZFS_POOL_IMPORTING;
    mb_sleeplock_init(&spa->zstd_lock, "zfs_zstd", 5U);

    if (explicit_prov != nullptr) {
        mb_zfs_label_info_t info = {};
        mb_zfs_uberblock_t ub = {};
        mb_errno_t perr = zfs_probe_provider(explicit_prov, &info, &ub, &ctx);
        if (mb_is_err(perr)) {
            mb_kfree(spa, sizeof(*spa), alignof(zfs_spa_t));
            mb_sleepable_release(&ctx);
            return perr;
        }
        memcpy(spa->name, info.pool_name, sizeof(spa->name));
        spa->pool_guid = info.pool_guid;
        zfs_spa_add_leaf(spa, explicit_prov, &info, &ub);
    }

    /* Scan all active GEOM providers to assemble single, stripe, or mirror legs. */
    mb_geom_provider_t *provs[64] = {};
    size_t nprovs = mb_geom_list_providers(provs, 64U);
    for (size_t i = 0U; i < nprovs; i++) {
        mb_geom_provider_t *pp = provs[i];
        if (pp == nullptr || pp->cls == MB_GEOM_LABEL) {
            continue;
        }
        mb_zfs_label_info_t info = {};
        mb_zfs_uberblock_t ub = {};
        if (mb_is_err(zfs_probe_provider(pp, &info, &ub, &ctx))) {
            continue;
        }
        if (info.top_kind == 3U) {
            continue; /* Unsupported RAID-Z / dRAID topology */
        }
        if (spa->pool_guid != 0ULL) {
            if (info.pool_guid != spa->pool_guid) {
                continue;
            }
        } else {
            if (want_pool[0] != '\0' && strcmp(info.pool_name, want_pool) != 0) {
                continue;
            }
            memcpy(spa->name, info.pool_name, sizeof(spa->name));
            spa->pool_guid = info.pool_guid;
        }
        zfs_spa_add_leaf(spa, pp, &info, &ub);
    }

    if (spa->n_tops == 0U || spa->ub.magic != MB_ZFS_UBERBLOCK_MAGIC) {
        mb_kfree(spa, sizeof(*spa), alignof(zfs_spa_t));
        mb_sleepable_release(&ctx);
        return MB_ENOENT;
    }

    mb_errno_t err = zfs_spa_init_mos(spa, &ctx);
    if (mb_is_err(err)) {
        if (spa->zstd_ws != nullptr) {
            mb_kfree(spa->zstd_ws, sizeof(mb_zfs_zstd_ws_t), alignof(mb_zfs_zstd_ws_t));
        }
        mb_kfree(spa, sizeof(*spa), alignof(zfs_spa_t));
        mb_sleepable_release(&ctx);
        return err;
    }

    uint64_t ds_obj = 0ULL;
    err = zfs_resolve_dataset_obj(spa, ds_subpath, &ds_obj, &ctx);
    if (mb_is_err(err)) {
        if (spa->zstd_ws != nullptr) {
            mb_kfree(spa->zstd_ws, sizeof(mb_zfs_zstd_ws_t), alignof(mb_zfs_zstd_ws_t));
        }
        mb_kfree(spa, sizeof(*spa), alignof(zfs_spa_t));
        mb_sleepable_release(&ctx);
        return err;
    }

    zfs_mount_t *zm = (zfs_mount_t *)mb_kmalloc(sizeof(zfs_mount_t), alignof(zfs_mount_t));
    mb_mount_t *mnt = (mb_mount_t *)mb_kmalloc(sizeof(mb_mount_t), alignof(mb_mount_t));
    if (zm == nullptr || mnt == nullptr) {
        if (zm != nullptr) {
            mb_kfree(zm, sizeof(*zm), alignof(zfs_mount_t));
        }
        if (mnt != nullptr) {
            mb_kfree(mnt, sizeof(*mnt), alignof(mb_mount_t));
        }
        if (spa->zstd_ws != nullptr) {
            mb_kfree(spa->zstd_ws, sizeof(mb_zfs_zstd_ws_t), alignof(mb_zfs_zstd_ws_t));
        }
        mb_kfree(spa, sizeof(*spa), alignof(zfs_spa_t));
        mb_sleepable_release(&ctx);
        return MB_ENOMEM;
    }
    memset(zm, 0, sizeof(*zm));
    memset(mnt, 0, sizeof(*mnt));
    mnt->vnodes_tracked = true;
    mb_spin_init_rank(&mnt->vnode_lock, MB_RANK_VFS);
    mb_list_init(&mnt->vnodes);
    mb_ref_init(&zm->refs, 1U);
    zm->mnt = mnt;
    zm->spa = spa;
    mb_sleeplock_init(&zm->snap_lock, "zfs_snap", 4U);
    mb_spin_init_rank(&zm->vcache_lock, MB_RANK_VFS);

    err = zfs_ds_open_by_objnum(spa, ds_obj, &zm->main_ds, &ctx);
    if (mb_is_err(err)) {
        mb_kfree(zm, sizeof(*zm), alignof(zfs_mount_t));
        mb_kfree(mnt, sizeof(*mnt), alignof(mb_mount_t));
        if (spa->zstd_ws != nullptr) {
            mb_kfree(spa->zstd_ws, sizeof(mb_zfs_zstd_ws_t), alignof(mb_zfs_zstd_ws_t));
        }
        mb_kfree(spa, sizeof(*spa), alignof(zfs_spa_t));
        mb_sleepable_release(&ctx);
        return err;
    }

    memcpy(mnt->fstype, "zfs", 4U);
    size_t mpl = strnlen(mountpoint, sizeof(mnt->mountpoint) - 1U);
    memcpy(mnt->mountpoint, mountpoint, mpl);
    mnt->mountpoint[mpl] = '\0';
    mnt->fsid = (uint64_t)atomic_fetch_add_explicit(&g_zfs_next_fsid, 1U, memory_order_relaxed);
    mnt->read_only = true;
    mnt->priv = zm;
    mnt->unmount = zfs_unmount;
    mnt->statfs = zfs_statfs;

    mb_vnode_t *root_vp = nullptr;
    err = zfs_vget(zm, &zm->main_ds, ZFS_NODE_REGULAR, zm->main_ds.root_obj, &root_vp, &ctx);
    mb_sleepable_release(&ctx);
    if (mb_is_err(err) || root_vp == nullptr) {
        mb_kfree(zm, sizeof(*zm), alignof(zfs_mount_t));
        mb_kfree(mnt, sizeof(*mnt), alignof(mb_mount_t));
        if (spa->zstd_ws != nullptr) {
            mb_kfree(spa->zstd_ws, sizeof(mb_zfs_zstd_ws_t), alignof(mb_zfs_zstd_ws_t));
        }
        mb_kfree(spa, sizeof(*spa), alignof(zfs_spa_t));
        return mb_is_err(err) ? err : MB_EIO;
    }
    mnt->root = root_vp;

    if (covered != nullptr) {
        mb_vnode_retain(covered);
        mnt->covered = covered;
        mb_vfs_register_mount(covered, mnt);
    } else {
        mb_vfs_set_root(mnt);
    }
    atomic_fetch_add_explicit(&g_zfs_active_mounts, 1U, memory_order_relaxed);
    mb_logf("zfs-lite: mounted RO '%s' (pool=%s, txg=%llu, tops=%u, leaves0=%u) on %s\n", from,
            spa->name, (unsigned long long)spa->ub.txg, spa->n_tops, spa->tops[0].n_leaves,
            mountpoint);

    *out_mnt = mnt;
    return MB_OK;
}
