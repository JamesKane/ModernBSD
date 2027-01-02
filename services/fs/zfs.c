/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026, James R Kane */
/*
 * Layer 5 Native ZFS-Lite Read-Only & Read-Write Filesystem Driver (Track Z1/Z2,
 * docs/lld/zfs-read.md, docs/lld/zfs-write.md). Zero raw-boundary lines,
 * zero SPL, zero CDDL.
 */

#include "zfs_priv.h"

/* Global mount registry & FSID counter for sysctl admin triggers (Z2). */
static atomic_uint_least32_t g_zfs_next_fsid = 100U;
static bool g_zfs_sysctls_inited = false;
static mb_spinlock_t g_zfs_mounts_lock = MB_SPINLOCK_INIT_RANK(MB_RANK_VFS);
static zfs_mount_t *MB_NULLABLE g_zfs_mounts[ZFS_MAX_ACTIVE_MOUNTS]
    MB_GUARDED_BY(g_zfs_mounts_lock);

static void zfs_register_active_mount(zfs_mount_t *MB_NONNULL zm) MB_REQUIRES(!&g_zfs_mounts_lock) {
    mb_spin_lock(&g_zfs_mounts_lock);
    for (size_t i = 0U; i < ZFS_MAX_ACTIVE_MOUNTS; i++) {
        if (g_zfs_mounts[i] == nullptr) {
            g_zfs_mounts[i] = zm;
            break;
        }
    }
    mb_spin_unlock(&g_zfs_mounts_lock);
}

static void zfs_unregister_active_mount(zfs_mount_t *MB_NONNULL zm)
    MB_REQUIRES(!&g_zfs_mounts_lock) {
    mb_spin_lock(&g_zfs_mounts_lock);
    for (size_t i = 0U; i < ZFS_MAX_ACTIVE_MOUNTS; i++) {
        if (g_zfs_mounts[i] == zm) {
            g_zfs_mounts[i] = nullptr;
            break;
        }
    }
    mb_spin_unlock(&g_zfs_mounts_lock);
}

void zfs_spa_release(zfs_spa_t *MB_NONNULL spa) {
    if (!mb_ref_release(&spa->refs)) {
        return;
    }
    zfs_zbc_invalidate_pool(spa->pool_guid);
    zfs_spa_free_rw(spa);
    if (spa->zstd_ws != nullptr) {
        mb_kfree(spa->zstd_ws, sizeof(mb_zfs_zstd_ws_t), alignof(mb_zfs_zstd_ws_t));
    }
    mb_kfree(spa, sizeof(zfs_spa_t), alignof(zfs_spa_t));
}

bool zfs_has_active_mount_for_spa(const zfs_spa_t *MB_NONNULL spa)
    MB_REQUIRES(!&g_zfs_mounts_lock) {
    bool found = false;
    mb_spin_lock(&g_zfs_mounts_lock);
    for (size_t i = 0U; i < ZFS_MAX_ACTIVE_MOUNTS; i++) {
        if (g_zfs_mounts[i] != nullptr && g_zfs_mounts[i]->spa == spa) {
            found = true;
            break;
        }
    }
    mb_spin_unlock(&g_zfs_mounts_lock);
    return found;
}

bool zfs_has_active_mount_for_ds(const zfs_spa_t *MB_NONNULL spa, uint64_t ds_objnum)
    MB_REQUIRES(!&g_zfs_mounts_lock) {
    bool found = false;
    mb_spin_lock(&g_zfs_mounts_lock);
    for (size_t i = 0U; i < ZFS_MAX_ACTIVE_MOUNTS; i++) {
        if (g_zfs_mounts[i] != nullptr && g_zfs_mounts[i]->spa == spa &&
            g_zfs_mounts[i]->main_ds.ds_objnum == ds_objnum) {
            found = true;
            break;
        }
    }
    mb_spin_unlock(&g_zfs_mounts_lock);
    return found;
}

static void zfs_mount_release(zfs_mount_t *MB_NONNULL zm);

void zfs_sync_active_mounts_for_spa(zfs_spa_t *MB_NONNULL spa, mb_sleepable_t *MB_NONNULL ctx)
    MB_REQUIRES(ctx) MB_REQUIRES(!&g_zfs_mounts_lock) {
    zfs_mount_t *list[ZFS_MAX_ACTIVE_MOUNTS] = {};
    size_t cnt = 0U;
    mb_spin_lock(&g_zfs_mounts_lock);
    for (size_t i = 0U; i < ZFS_MAX_ACTIVE_MOUNTS; i++) {
        if (g_zfs_mounts[i] != nullptr && g_zfs_mounts[i]->spa == spa &&
            !g_zfs_mounts[i]->read_only) {
            mb_ref_acquire(&g_zfs_mounts[i]->refs);
            list[cnt++] = g_zfs_mounts[i];
        }
    }
    mb_spin_unlock(&g_zfs_mounts_lock);
    for (size_t i = 0U; i < cnt; i++) {
        (void)zfs_txg_sync(list[i], ctx);
        zfs_mount_release(list[i]);
    }
}

static void zfs_mount_release(zfs_mount_t *MB_NONNULL zm);

uint64_t zfs_active_vnode_count(void) MB_REQUIRES(!&g_zfs_mounts_lock) {
    zfs_mount_t *matched[ZFS_MAX_ACTIVE_MOUNTS] = {};
    size_t n = 0U;
    mb_spin_lock(&g_zfs_mounts_lock);
    for (size_t i = 0U; i < ZFS_MAX_ACTIVE_MOUNTS; i++) {
        if (g_zfs_mounts[i] != nullptr) {
            mb_ref_acquire(&g_zfs_mounts[i]->refs);
            matched[n++] = g_zfs_mounts[i];
        }
    }
    mb_spin_unlock(&g_zfs_mounts_lock);

    uint64_t total = 0ULL;
    for (size_t i = 0U; i < n; i++) {
        mb_spin_lock(&matched[i]->vcache_lock);
        for (size_t j = 0U; j < ZFS_MAX_VNODES; j++) {
            if (matched[i]->vcache[j] != nullptr) {
                total++;
            }
        }
        mb_spin_unlock(&matched[i]->vcache_lock);
        zfs_mount_release(matched[i]);
    }
    return total;
}

uint64_t zfs_active_pagecache_bytes(void) MB_REQUIRES(!&g_zfs_mounts_lock) {
    zfs_mount_t *matched[ZFS_MAX_ACTIVE_MOUNTS] = {};
    size_t n = 0U;
    mb_spin_lock(&g_zfs_mounts_lock);
    for (size_t i = 0U; i < ZFS_MAX_ACTIVE_MOUNTS; i++) {
        if (g_zfs_mounts[i] != nullptr) {
            mb_ref_acquire(&g_zfs_mounts[i]->refs);
            matched[n++] = g_zfs_mounts[i];
        }
    }
    mb_spin_unlock(&g_zfs_mounts_lock);

    uint64_t bytes = 0ULL;
    for (size_t i = 0U; i < n; i++) {
        mb_vm_object_t *objs[32] = {};
        size_t nobj = 0U;
        mb_spin_lock(&matched[i]->vcache_lock);
        for (size_t j = 0U; j < ZFS_MAX_VNODES && nobj < 32U; j++) {
            zfs_node_t *zn = matched[i]->vcache[j];
            if (zn != nullptr && zn->vm_obj != nullptr) {
                mb_vm_obj_retain(zn->vm_obj);
                objs[nobj++] = zn->vm_obj;
            }
        }
        mb_spin_unlock(&matched[i]->vcache_lock);
        for (size_t k = 0U; k < nobj; k++) {
            mb_spin_lock(&objs[k]->lock);
            bytes += objs[k]->pages * 4096ULL;
            mb_spin_unlock(&objs[k]->lock);
            mb_vm_obj_release(objs[k]);
        }
        zfs_mount_release(matched[i]);
    }
    return bytes;
}

static void zfs_mount_release(zfs_mount_t *MB_NONNULL zm) {
    if (!mb_ref_release(&zm->refs)) {
        return;
    }
    zfs_zil_destroy(zm);
    for (uint32_t i = 0U; i < zm->n_snaps; i++) {
        if (zm->snaps[i] != nullptr) {
            mb_kfree(zm->snaps[i], sizeof(zfs_ds_ctx_t), alignof(zfs_ds_ctx_t));
            zm->snaps[i] = nullptr;
        }
    }
    if (zm->spa != nullptr) {
        zfs_spa_t *spa = zm->spa;
        zm->spa = nullptr;
        zfs_spa_release(spa);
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

mb_errno_t zfs_read_phys_aligned(mb_geom_provider_t *MB_NONNULL pp, uint64_t byte_off,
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

mb_errno_t zfs_write_phys_aligned(mb_geom_provider_t *MB_NONNULL pp, uint64_t byte_off,
                                  const void *MB_NONNULL src, size_t len,
                                  mb_sleepable_t *MB_NONNULL ctx) MB_REQUIRES(ctx) {
    uint32_t ss = (pp->sector_size >= 512U) ? pp->sector_size : 512U;
    uint64_t mask = (uint64_t)ss - 1ULL;
    constexpr size_t ZFS_IO_CHUNK = 65536U;
    if ((byte_off & mask) == 0ULL && ((uint64_t)len & mask) == 0ULL) {
        const uint8_t *inp = (const uint8_t *)src;
        size_t done = 0U;
        while (done < len) {
            size_t chunk = len - done;
            if (chunk > ZFS_IO_CHUNK) {
                chunk = ZFS_IO_CHUNK;
            }
            /* Safe: mb_geom_io with MB_BIO_WRITE only reads from buf. */
            uint8_t *wbuf = (uint8_t *)mb_kmalloc(chunk, 64U);
            if (wbuf == nullptr) {
                return MB_ENOMEM;
            }
            memcpy(wbuf, inp + done, chunk);
            mb_errno_t err = mb_geom_io(pp, MB_BIO_WRITE, byte_off + done, wbuf, chunk, ctx);
            mb_kfree(wbuf, chunk, 64U);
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
    mb_errno_t err = zfs_read_phys_aligned(pp, aligned_off, tmp, aligned_len, ctx);
    if (mb_is_ok(err)) {
        memcpy(tmp + lead, src, len);
        err = zfs_write_phys_aligned(pp, aligned_off, tmp, aligned_len, ctx);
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
    /* Fast path: check ZBC metadata block cache for <= 16 KiB blocks. */
    if (psize <= 16384U && zfs_zbc_lookup(spa->pool_guid, dva->vdev, dva->offset, psize, pbuf)) {
        const uint8_t *salt = spa->has_salt ? spa->salt : nullptr;
        if (mb_zfs_verify_bp_cksum(bp, (mb_span_t){ .ptr = (const uint8_t *)pbuf, .len = psize },
                                   salt)) {
            return MB_OK;
        }
    }

    zfs_top_vdev_t *top = zfs_find_top(spa, dva->vdev);
    if (top == nullptr) {
        return MB_ENOENT;
    }
    uint64_t phys_off = MB_ZFS_VDEV_LABEL_START_SIZE + dva->offset;
    const uint8_t *salt = spa->has_salt ? spa->salt : nullptr;
    mb_errno_t last_err = MB_EIO;
    bool saw_failure = false;
    bool bad_cksum[ZFS_MAX_LEAVES] = {};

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
        leaf->read_ops++;
        leaf->read_bytes += psize;
        if (mb_zfs_verify_bp_cksum(bp, (mb_span_t){ .ptr = (const uint8_t *)pbuf, .len = psize },
                                   salt)) {
            if (saw_failure) {
                atomic_fetch_add_explicit(&g_zfs_failovers, 1ULL, memory_order_relaxed);
                /* Mirror self-healing read-repair on RW mounts! */
                if (!spa->read_only) {
                    for (uint32_t r = 0U; r < li; r++) {
                        if (bad_cksum[r] && top->leaves[r].pp != nullptr &&
                            top->leaves[r].state == MB_ZFS_VDEV_HEALTHY) {
                            if (mb_is_ok(zfs_write_phys_aligned(top->leaves[r].pp, phys_off, pbuf,
                                                                psize, ctx))) {
                                atomic_fetch_add_explicit(&g_zfs_repaired_blocks, 1ULL,
                                                          memory_order_relaxed);
                            }
                        }
                    }
                }
            }
            if (psize <= 16384U) {
                zfs_zbc_insert(spa->pool_guid, dva->vdev, dva->offset, pbuf, psize);
            }
            return MB_OK;
        }
        bad_cksum[li] = true;
        leaf->cksum_errors++;
        spa->cksum_errors++;
        atomic_fetch_add_explicit(&g_zfs_cksum_errors, 1ULL, memory_order_relaxed);
        saw_failure = true;
        last_err = MB_EIO;
    }
    return last_err;
}

mb_errno_t zfs_zio_read(zfs_spa_t *MB_NONNULL spa, const mb_zfs_blkptr_t *MB_NONNULL bp,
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

mb_errno_t zfs_zio_read(zfs_spa_t *MB_NONNULL spa, const mb_zfs_blkptr_t *MB_NONNULL bp,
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

mb_errno_t zfs_dnode_read_block(zfs_spa_t *MB_NONNULL spa, const mb_zfs_dnode_t *MB_NONNULL dn,
                                uint64_t blkid, void *MB_NONNULL dst, size_t bsize,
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

mb_errno_t zfs_objset_get_dnode(zfs_spa_t *MB_NONNULL spa, const mb_zfs_objset_t *MB_NONNULL os,
                                uint64_t objnum, mb_zfs_dnode_t *MB_NONNULL out,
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

mb_errno_t zfs_zap_lookup(zfs_spa_t *MB_NONNULL spa, const mb_zfs_dnode_t *MB_NONNULL dn,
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

mb_errno_t zfs_zap_iter_at(zfs_spa_t *MB_NONNULL spa, const mb_zfs_dnode_t *MB_NONNULL dn,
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

mb_zfs_dnode_t *MB_NULLABLE zfs_alloc_dn(void) {
    return (mb_zfs_dnode_t *)mb_kmalloc(sizeof(mb_zfs_dnode_t), alignof(mb_zfs_dnode_t));
}

void zfs_free_dn(mb_zfs_dnode_t *MB_NULLABLE dn) {
    if (dn != nullptr) {
        mb_kfree(dn, sizeof(mb_zfs_dnode_t), alignof(mb_zfs_dnode_t));
    }
}

/* ---------------- System Attributes (SA) & Stat ---------------- */

mb_errno_t zfs_ds_load_sa(zfs_ds_ctx_t *MB_NONNULL ds, mb_sleepable_t *MB_NONNULL ctx)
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
        ds->sa_layouts_obj = lay_obj;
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

mb_errno_t zfs_ds_get_sa_layout(zfs_ds_ctx_t *MB_NONNULL ds, uint16_t layout_num,
                                const zfs_sa_layout_cache_t *MB_NULLABLE *MB_NONNULL out,
                                mb_sleepable_t *MB_NONNULL ctx) MB_REQUIRES(ctx) {
    for (size_t i = 0U; i < ZFS_MAX_SA_LAYOUTS; i++) {
        if (ds->layout_cache[i].valid && ds->layout_cache[i].layout_num == layout_num) {
            *out = &ds->layout_cache[i];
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
    *out = &ds->layout_cache[slot];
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
    err = zfs_ds_load_sa(ds, ctx);
    if (mb_is_err(err)) {
        return err;
    }
    const zfs_sa_layout_cache_t *lay = nullptr;
    err = zfs_ds_get_sa_layout(ds, layout_num, &lay, ctx);
    if (mb_is_err(err) || lay == nullptr) {
        return mb_is_err(err) ? err : MB_EIO;
    }
    return mb_zfs_sa_extract(bundle, lay->attrs, lay->count, ds->sa_attrs, attr, out_buf,
                             inout_len);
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

static void zfs_mark_dirty(zfs_node_t *MB_NONNULL zn) {
    zn->dirty = true;
    zn->zm->dirty = true;
    if (!zn->dirty_pin && zn->vp != nullptr) {
        zn->dirty_pin = true;
        mb_vnode_retain(zn->vp);
    }
}

static mb_errno_t zfs_page_in(void *MB_NULLABLE ctx, uint64_t pgoff, mb_paddr_t dst_pa,
                              mb_sleepable_t *MB_NONNULL sleep_ctx) MB_REQUIRES(sleep_ctx) {
    zfs_node_t *zn = (zfs_node_t *)ctx;
    if (zn == nullptr) {
        return MB_EIO;
    }
    uint8_t *dst = (uint8_t *)mb_mem_phys_to_va(dst_pa);
    memset(dst, 0, 4096U);

    uint64_t file_off = pgoff * 4096ULL;
    uint64_t disk_sz = zn->synced_size;
    if (zn->is_new || file_off >= disk_sz) {
        return MB_OK;
    }
    size_t want = 4096U;
    if (disk_sz - file_off < want) {
        want = (size_t)(disk_sz - file_off);
    }
    return zfs_dnode_read(zn->ds->spa, &zn->dnode, file_off, dst, want, sleep_ctx);
}

static mb_errno_t zfs_page_out(void *MB_NULLABLE ctx, uint64_t pgoff, mb_paddr_t src_pa,
                               mb_sleepable_t *MB_NONNULL sleep_ctx) MB_REQUIRES(sleep_ctx) {
    (void)pgoff;
    (void)src_pa;
    (void)sleep_ctx;
    zfs_node_t *zn = (zfs_node_t *)ctx;
    if (zn == nullptr || zn->zm->read_only || zn->ds != &zn->zm->main_ds) {
        return MB_EROFS;
    }
    zn->data_dirty = true;
    zfs_mark_dirty(zn);
    return MB_OK;
}

static const mb_pager_ops_t g_zfs_pager_ops = {
    .page_in = zfs_page_in,
    .page_out = zfs_page_out,
    .release_ctx = nullptr,
};

/* ---------------- Vnode Cache & VFS Operations ---------------- */

static const mb_vops_t g_zfs_vops;

static void zfs_ds_discover_sa_layouts(zfs_ds_ctx_t *MB_NONNULL ds, mb_sleepable_t *MB_NONNULL ctx)
    MB_REQUIRES(ctx) {
    if (mb_is_err(zfs_ds_load_sa(ds, ctx))) {
        return;
    }
    mb_zfs_dnode_t *dn = zfs_alloc_dn();
    if (dn == nullptr) {
        return;
    }
    /* Inspect root dir to discover standard directory SA layout & dataset comp/cksum defaults. */
    if (mb_is_ok(zfs_objset_get_dnode(ds->spa, &ds->objset, ds->root_obj, dn, ctx))) {
        if (dn->bonustype == MB_ZFS_DMU_OT_SA && dn->bonuslen >= 8U) {
            uint16_t lnum = 0U;
            size_t hsz = 0U;
            if (mb_is_ok(mb_zfs_sa_hdr_info((mb_span_t){ .ptr = dn->bonus, .len = dn->bonuslen },
                                            &lnum, &hsz))) {
                ds->dir_sa_layout = lnum;
            }
        }
        if (dn->compress == MB_ZFS_COMP_LZ4 || dn->compress == MB_ZFS_COMP_OFF) {
            ds->default_comp = dn->compress;
        }
        if (dn->checksum == MB_ZFS_CKSUM_FLETCHER_4 || dn->checksum == MB_ZFS_CKSUM_SHA256 ||
            dn->checksum == MB_ZFS_CKSUM_BLAKE3) {
            ds->default_cksum = dn->checksum;
        }
    }
    /* Probe layouts 1..15 in SA_LAYOUTS to find standard file/dir/symlink layouts. */
    for (uint16_t l = 1U; l <= 15U; l++) {
        const zfs_sa_layout_cache_t *lay = nullptr;
        if (mb_is_err(zfs_ds_get_sa_layout(ds, l, &lay, ctx)) || lay == nullptr) {
            continue;
        }
        bool has_mode = false, has_size = false, has_sym = false, has_rdev = false;
        for (size_t i = 0U; i < lay->count; i++) {
            uint16_t id = lay->attrs[i];
            if (ds->sa_attrs[MB_ZFS_SA_MODE] != UINT64_MAX &&
                (ds->sa_attrs[MB_ZFS_SA_MODE] & 0xffffULL) == id) {
                has_mode = true;
            }
            if (ds->sa_attrs[MB_ZFS_SA_SIZE] != UINT64_MAX &&
                (ds->sa_attrs[MB_ZFS_SA_SIZE] & 0xffffULL) == id) {
                has_size = true;
            }
            if (ds->sa_attrs[MB_ZFS_SA_SYMLINK] != UINT64_MAX &&
                (ds->sa_attrs[MB_ZFS_SA_SYMLINK] & 0xffffULL) == id) {
                has_sym = true;
            }
            if (ds->sa_attrs[MB_ZFS_SA_RDEV] != UINT64_MAX &&
                (ds->sa_attrs[MB_ZFS_SA_RDEV] & 0xffffULL) == id) {
                has_rdev = true;
            }
        }
        if (has_mode && has_size && has_sym && !ds->has_sym_sa_layout) {
            ds->sym_sa_layout = l;
            ds->has_sym_sa_layout = true;
        } else if (has_mode && has_size && !has_sym && !has_rdev) {
            if (ds->dir_sa_layout == 0U) {
                ds->dir_sa_layout = l;
            }
            if (ds->file_sa_layout == 0U) {
                ds->file_sa_layout = l;
            }
        }
    }
    if (ds->file_sa_layout == 0U) {
        ds->file_sa_layout = ds->dir_sa_layout;
    }
    zfs_free_dn(dn);
}

mb_errno_t zfs_ds_open_by_objnum(zfs_spa_t *MB_NONNULL spa, uint64_t ds_objnum,
                                 zfs_ds_ctx_t *MB_NONNULL out_ds, mb_sleepable_t *MB_NONNULL ctx)
    MB_REQUIRES(ctx) {
    memset(out_ds, 0, sizeof(*out_ds));
    out_ds->spa = spa;
    out_ds->ds_objnum = ds_objnum;
    out_ds->default_comp = spa->has_lz4 ? MB_ZFS_COMP_LZ4 : MB_ZFS_COMP_OFF;
    out_ds->default_cksum = MB_ZFS_CKSUM_FLETCHER_4;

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
    memcpy(out_ds->ds_bonus_raw, dn->bonus,
           blen <= sizeof(out_ds->ds_bonus_raw) ? blen : sizeof(out_ds->ds_bonus_raw));
    err = mb_zfs_parse_dsl_dataset((mb_span_t){ .ptr = dn->bonus, .len = blen }, &out_ds->ds_phys);
    if (mb_is_err(err)) {
        zfs_free_dn(dn);
        return err;
    }

    out_ds->dir_objnum = out_ds->ds_phys.dir_obj;
    if (out_ds->dir_objnum != 0ULL &&
        mb_is_ok(zfs_objset_get_dnode(spa, &spa->mos, out_ds->dir_objnum, dn, ctx))) {
        size_t dblen = dn->bonuslen <= sizeof(dn->bonus) ? dn->bonuslen : sizeof(dn->bonus);
        memcpy(out_ds->dir_bonus_raw, dn->bonus,
               dblen <= sizeof(out_ds->dir_bonus_raw) ? dblen : sizeof(out_ds->dir_bonus_raw));
        (void)mb_zfs_parse_dsl_dir((mb_span_t){ .ptr = dn->bonus, .len = dblen }, &out_ds->dir_phys);
    }

    err = zfs_zio_read(spa, &out_ds->ds_phys.bp, out_ds->os_raw, MB_ZFS_OBJSET_SIZE, ctx);
    if (mb_is_ok(err)) {
        err = mb_zfs_parse_objset((mb_span_t){ .ptr = out_ds->os_raw, .len = MB_ZFS_OBJSET_SIZE },
                                  &out_ds->objset);
    }
    if (mb_is_ok(err)) {
        (void)mb_zfs_parse_zil_hdr((mb_span_t){ .ptr = out_ds->os_raw, .len = MB_ZFS_OBJSET_SIZE },
                                   &out_ds->zil_hdr);
    }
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
    if (mb_is_ok(err)) {
        zfs_ds_discover_sa_layouts(out_ds, ctx);
    }
    return err;
}

mb_errno_t zfs_vget(zfs_mount_t *MB_NONNULL zm, zfs_ds_ctx_t *MB_NONNULL ds,
                    enum zfs_node_kind kind, uint64_t objnum,
                    mb_vnode_t *MB_NULLABLE *MB_NONNULL out_vp, mb_sleepable_t *MB_NONNULL ctx)
    MB_REQUIRES(ctx) {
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
        zn->synced_size = zn->st.size;
        uint64_t pv = ds->root_obj;
        size_t psz = sizeof(pv);
        if (mb_is_ok(zfs_dnode_sa_lookup(ds, &zn->dnode, MB_ZFS_SA_PARENT, &pv, &psz, ctx)) &&
            psz == 8U) {
            zn->parent_obj = pv;
        }
        uint64_t gv = 1ULL;
        psz = sizeof(gv);
        if (mb_is_ok(zfs_dnode_sa_lookup(ds, &zn->dnode, MB_ZFS_SA_GEN, &gv, &psz, ctx)) &&
            psz == 8U) {
            zn->gen = gv;
        } else {
            zn->gen = 1ULL;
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
    if (dzn->zap_blk0 != nullptr) {
        err = zfs_dir_zap_lookup_mem(dzn, name, &val);
    } else {
        err = zfs_zap_lookup(dzn->ds->spa, &dzn->dnode, name, 8U, 1U, &val, nullptr, &ctx);
    }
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
    if (zn->symlink_len > 0U) {
        size_t cpy = (zn->symlink_len < cap) ? zn->symlink_len : cap;
        memcpy(buf, zn->symlink_target, cpy);
        *out_len = cpy;
        mb_sleepable_release(&ctx);
        return MB_OK;
    }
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
    if (dzn->zap_blk0 != nullptr) {
        err = zfs_dir_zap_iter_mem(dzn, sub, out->name, sizeof(out->name), &val, out_eof);
    } else {
        err = zfs_zap_iter_at(dzn->ds->spa, &dzn->dnode, sub, out->name, sizeof(out->name), &val,
                              out_eof, &ctx);
    }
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
    if (zn->zap_blk0 != nullptr) {
        mb_kfree(zn->zap_blk0, zn->zap_bsz, 64U);
        zn->zap_blk0 = nullptr;
    }
    for (uint32_t l = 0U; l < zn->zap_nleaves; l++) {
        if (zn->zap_leaves[l] != nullptr) {
            mb_kfree(zn->zap_leaves[l], zn->zap_bsz, 64U);
            zn->zap_leaves[l] = nullptr;
        }
    }
    zn->zap_nleaves = 0U;
    vp->priv = nullptr;
    mb_kfree(zn, sizeof(*zn), alignof(zfs_node_t));
    zfs_mount_release(zm);
}

static bool zfs_node_writable(const zfs_node_t *MB_NULLABLE zn) {
    return zn != nullptr && zn->zm != nullptr && !zn->zm->read_only &&
           zn->ds == &zn->zm->main_ds && zn->kind == ZFS_NODE_REGULAR && zn->zm->spa->rw_capable;
}

static uint64_t zfs_make_dirent(uint64_t obj, uint8_t dt) {
    return (obj & ((1ULL << 48) - 1ULL)) | ((uint64_t)dt << 60);
}

static mb_errno_t zfs_alloc_new_node(zfs_node_t *MB_NONNULL dzn, enum mb_vtype vtype,
                                     uint32_t mode_bits, uint32_t uid, uint32_t gid,
                                     const char *MB_NULLABLE sym_target,
                                     mb_vnode_t *MB_NULLABLE *MB_NONNULL out_vp,
                                     mb_sleepable_t *MB_NONNULL ctx) MB_REQUIRES(ctx) {
    zfs_mount_t *zm = dzn->zm;
    zfs_ds_ctx_t *ds = &zm->main_ds;
    uint64_t new_obj = 0ULL;
    mb_errno_t err = zfs_alloc_zpl_obj(zm, &new_obj, ctx);
    if (mb_is_err(err)) {
        return err;
    }

    zfs_node_t *zn = (zfs_node_t *)mb_kmalloc(sizeof(zfs_node_t), alignof(zfs_node_t));
    if (zn == nullptr) {
        return MB_ENOMEM;
    }
    memset(zn, 0, sizeof(*zn));
    mb_ref_init(&zn->refs, 1U);
    zn->zm = zm;
    zn->ds = ds;
    zn->kind = ZFS_NODE_REGULAR;
    zn->objnum = new_obj;
    zn->ino = new_obj;
    zn->parent_obj = dzn->objnum;
    zn->gen = zm->spa->open_txg;
    zn->is_new = true;
    zn->synced_size = 0ULL;

    zn->dnode.nlevels = 1U;
    zn->dnode.nblkptr = 1U;
    zn->dnode.indblkshift = 17U;
    zn->dnode.bonustype = MB_ZFS_DMU_OT_SA;
    zn->dnode.checksum = ds->default_cksum;
    zn->dnode.compress = ds->default_comp;
    zn->dnode.flags = MB_ZFS_DNODE_FLAG_USED_BYTES;
    zn->dnode.datablkszsec = 1U;
    for (size_t i = 0U; i < 3U; i++) {
        zn->dnode.blkptr[i].is_hole = true;
    }

    uint64_t now = zm->spa->ub.timestamp + 1ULL;
    zn->st.atime_sec = now;
    zn->st.mtime_sec = now;
    zn->st.ctime_sec = now;
    zn->st.uid = uid;
    zn->st.gid = gid;

    if (vtype == MB_VDIR) {
        zn->dnode.type = MB_ZFS_DMU_OT_DIRECTORY_CONTENTS;
        zn->dnode.datablkszsec = 8U; /* 4 KiB initial MicroZAP */
        zn->st.mode = 0040000ULL | (mode_bits & 07777ULL);
        zn->st.links = 2ULL;
        zn->st.size = 2ULL;
        zn->zap_bsz = 4096U;
        zn->zap_blk0 = (uint8_t *)mb_kmalloc(zn->zap_bsz, 64U);
        if (zn->zap_blk0 == nullptr) {
            mb_kfree(zn, sizeof(*zn), alignof(zfs_node_t));
            return MB_ENOMEM;
        }
        mb_zfs_mzap_init((mb_mut_span_t){ .ptr = zn->zap_blk0, .len = zn->zap_bsz },
                         0x2f52ab2abULL);
        zn->zap_is_fat = false;
        zn->zap_dirty = true;
    } else if (vtype == MB_VLNK) {
        zn->dnode.type = MB_ZFS_DMU_OT_PLAIN_FILE_CONTENTS;
        zn->st.mode = 0120777ULL;
        zn->st.links = 1ULL;
        size_t sl = (sym_target != nullptr) ? strnlen(sym_target, sizeof(zn->symlink_target) - 1U)
                                            : 0U;
        if (sym_target != nullptr && sl > 0U) {
            memcpy(zn->symlink_target, sym_target, sl);
        }
        zn->symlink_target[sl] = '\0';
        zn->symlink_len = sl;
        zn->st.size = sl;
        zn->data_dirty = true;
    } else {
        zn->dnode.type = MB_ZFS_DMU_OT_PLAIN_FILE_CONTENTS;
        zn->st.mode = 0100000ULL | (mode_bits & 07777ULL);
        zn->st.links = 1ULL;
        zn->st.size = 0ULL;
        if (mb_is_ok(mb_vm_obj_create(1ULL, MB_VMOBJ_VNODE, &zn->vm_obj)) &&
            zn->vm_obj != nullptr) {
            mb_vm_obj_set_pager(zn->vm_obj, &g_zfs_pager_ops, zn);
        }
    }

    mb_vnode_t *vp = mb_vnode_alloc(zm->mnt, vtype, new_obj, &g_zfs_vops, zn);
    if (vp == nullptr) {
        if (zn->zap_blk0 != nullptr) {
            mb_kfree(zn->zap_blk0, zn->zap_bsz, 64U);
        }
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

    zfs_mark_dirty(zn);
    *out_vp = vp;
    return MB_OK;
}

static mb_errno_t zfs_create(mb_vnode_t *MB_NONNULL dir, const char *MB_NONNULL name, uint32_t mode,
                             uint32_t uid, uint32_t gid,
                             mb_vnode_t *MB_NULLABLE *MB_NONNULL out) {
    zfs_node_t *dzn = (zfs_node_t *)dir->priv;
    if (!zfs_node_writable(dzn)) {
        return MB_EROFS;
    }
    if (dir->vtype != MB_VDIR || name[0] == '\0') {
        return MB_EINVAL;
    }
    mb_sleepable_t ctx = {};
    mb_sleepable_acquire(&ctx);
    zfs_txg_enter(dzn->zm->spa);

    uint64_t existing = 0ULL;
    mb_errno_t lerr = (dzn->zap_blk0 != nullptr)
                          ? zfs_dir_zap_lookup_mem(dzn, name, &existing)
                          : zfs_zap_lookup(dzn->ds->spa, &dzn->dnode, name, 8U, 1U, &existing,
                                           nullptr, &ctx);
    if (mb_is_ok(lerr)) {
        zfs_txg_leave(dzn->zm->spa);
        mb_sleepable_release(&ctx);
        return MB_EEXIST;
    }

    mb_vnode_t *vp = nullptr;
    mb_errno_t err = zfs_alloc_new_node(dzn, MB_VREG, mode, uid, gid, nullptr, &vp, &ctx);
    if (mb_is_ok(err) && vp != nullptr) {
        zfs_node_t *zn = (zfs_node_t *)vp->priv;
        err = zfs_dir_zap_set(dzn, name, zfs_make_dirent(zn->objnum, 8U), &ctx);
        if (mb_is_err(err)) {
            zn->unlinked = true;
            zn->st.links = 0ULL;
            mb_vnode_release(vp);
            vp = nullptr;
        } else {
            dzn->st.size++;
            zfs_mark_dirty(dzn);
            *out = vp;
        }
    }
    zfs_txg_leave(dzn->zm->spa);
    mb_sleepable_release(&ctx);
    return err;
}

static mb_errno_t zfs_mkdir(mb_vnode_t *MB_NONNULL dir, const char *MB_NONNULL name, uint32_t mode,
                            uint32_t uid, uint32_t gid, mb_vnode_t *MB_NULLABLE *MB_NONNULL out) {
    zfs_node_t *dzn = (zfs_node_t *)dir->priv;
    if (!zfs_node_writable(dzn)) {
        return MB_EROFS;
    }
    if (dir->vtype != MB_VDIR || name[0] == '\0') {
        return MB_EINVAL;
    }
    mb_sleepable_t ctx = {};
    mb_sleepable_acquire(&ctx);
    zfs_txg_enter(dzn->zm->spa);

    uint64_t existing = 0ULL;
    mb_errno_t lerr = (dzn->zap_blk0 != nullptr)
                          ? zfs_dir_zap_lookup_mem(dzn, name, &existing)
                          : zfs_zap_lookup(dzn->ds->spa, &dzn->dnode, name, 8U, 1U, &existing,
                                           nullptr, &ctx);
    if (mb_is_ok(lerr)) {
        zfs_txg_leave(dzn->zm->spa);
        mb_sleepable_release(&ctx);
        return MB_EEXIST;
    }

    mb_vnode_t *vp = nullptr;
    mb_errno_t err = zfs_alloc_new_node(dzn, MB_VDIR, mode, uid, gid, nullptr, &vp, &ctx);
    if (mb_is_ok(err) && vp != nullptr) {
        zfs_node_t *zn = (zfs_node_t *)vp->priv;
        err = zfs_dir_zap_set(dzn, name, zfs_make_dirent(zn->objnum, 4U), &ctx);
        if (mb_is_err(err)) {
            zn->unlinked = true;
            zn->st.links = 0ULL;
            mb_vnode_release(vp);
            vp = nullptr;
        } else {
            dzn->st.links++;
            dzn->st.size++;
            zfs_mark_dirty(dzn);
            *out = vp;
        }
    }
    zfs_txg_leave(dzn->zm->spa);
    mb_sleepable_release(&ctx);
    return err;
}

static mb_errno_t zfs_symlink(mb_vnode_t *MB_NONNULL dir, const char *MB_NONNULL name,
                              const char *MB_NONNULL target, uint32_t uid, uint32_t gid,
                              mb_vnode_t *MB_NULLABLE *MB_NONNULL out) {
    zfs_node_t *dzn = (zfs_node_t *)dir->priv;
    if (!zfs_node_writable(dzn)) {
        return MB_EROFS;
    }
    if (dir->vtype != MB_VDIR || name[0] == '\0' || target[0] == '\0') {
        return MB_EINVAL;
    }
    mb_sleepable_t ctx = {};
    mb_sleepable_acquire(&ctx);
    zfs_txg_enter(dzn->zm->spa);

    mb_vnode_t *vp = nullptr;
    mb_errno_t err = zfs_alloc_new_node(dzn, MB_VLNK, 0777U, uid, gid, target, &vp, &ctx);
    if (mb_is_ok(err) && vp != nullptr) {
        zfs_node_t *zn = (zfs_node_t *)vp->priv;
        err = zfs_dir_zap_set(dzn, name, zfs_make_dirent(zn->objnum, 10U), &ctx);
        if (mb_is_err(err)) {
            zn->unlinked = true;
            zn->st.links = 0ULL;
            mb_vnode_release(vp);
            vp = nullptr;
        } else {
            dzn->st.size++;
            zfs_mark_dirty(dzn);
            *out = vp;
        }
    }
    zfs_txg_leave(dzn->zm->spa);
    mb_sleepable_release(&ctx);
    return err;
}

static mb_errno_t zfs_link(mb_vnode_t *MB_NONNULL dir, const char *MB_NONNULL name,
                           mb_vnode_t *MB_NONNULL target) {
    zfs_node_t *dzn = (zfs_node_t *)dir->priv;
    zfs_node_t *tzn = (zfs_node_t *)target->priv;
    if (!zfs_node_writable(dzn) || !zfs_node_writable(tzn)) {
        return MB_EROFS;
    }
    if (dzn->zm != tzn->zm) {
        return MB_EXDEV;
    }
    if (target->vtype == MB_VDIR) {
        return MB_EPERM;
    }
    mb_sleepable_t ctx = {};
    mb_sleepable_acquire(&ctx);
    zfs_txg_enter(dzn->zm->spa);

    uint8_t dt = (target->vtype == MB_VLNK) ? 10U : 8U;
    mb_errno_t err = zfs_dir_zap_set(dzn, name, zfs_make_dirent(tzn->objnum, dt), &ctx);
    if (mb_is_ok(err)) {
        tzn->st.links++;
        dzn->st.size++;
        zfs_mark_dirty(tzn);
        zfs_mark_dirty(dzn);
    }
    zfs_txg_leave(dzn->zm->spa);
    mb_sleepable_release(&ctx);
    return err;
}

static mb_errno_t zfs_unlink(mb_vnode_t *MB_NONNULL dir, const char *MB_NONNULL name) {
    zfs_node_t *dzn = (zfs_node_t *)dir->priv;
    if (!zfs_node_writable(dzn)) {
        return MB_EROFS;
    }
    mb_sleepable_t ctx = {};
    mb_sleepable_acquire(&ctx);
    zfs_txg_enter(dzn->zm->spa);

    uint64_t val = 0ULL;
    mb_errno_t err = (dzn->zap_blk0 != nullptr)
                         ? zfs_dir_zap_lookup_mem(dzn, name, &val)
                         : zfs_zap_lookup(dzn->ds->spa, &dzn->dnode, name, 8U, 1U, &val, nullptr,
                                          &ctx);
    if (mb_is_ok(err)) {
        uint64_t child_obj = mb_zfs_dirent_obj(val);
        mb_vnode_t *cvp = nullptr;
        err = zfs_vget(dzn->zm, dzn->ds, ZFS_NODE_REGULAR, child_obj, &cvp, &ctx);
        if (mb_is_ok(err) && cvp != nullptr) {
            if (cvp->vtype == MB_VDIR) {
                mb_vnode_release(cvp);
                err = MB_EISDIR;
            } else {
                err = zfs_dir_zap_remove(dzn, name, &ctx);
                if (mb_is_ok(err)) {
                    zfs_node_t *czn = (zfs_node_t *)cvp->priv;
                    if (czn->st.links > 0ULL) {
                        czn->st.links--;
                    }
                    if (czn->st.links == 0ULL) {
                        czn->unlinked = true;
                    }
                    zfs_mark_dirty(czn);
                    if (dzn->st.size > 2ULL) {
                        dzn->st.size--;
                    }
                    zfs_mark_dirty(dzn);
                }
                mb_vnode_release(cvp);
            }
        }
    }
    zfs_txg_leave(dzn->zm->spa);
    mb_sleepable_release(&ctx);
    return err;
}

static mb_errno_t zfs_rmdir(mb_vnode_t *MB_NONNULL dir, const char *MB_NONNULL name) {
    zfs_node_t *dzn = (zfs_node_t *)dir->priv;
    if (!zfs_node_writable(dzn)) {
        return MB_EROFS;
    }
    mb_sleepable_t ctx = {};
    mb_sleepable_acquire(&ctx);
    zfs_txg_enter(dzn->zm->spa);

    uint64_t val = 0ULL;
    mb_errno_t err = (dzn->zap_blk0 != nullptr)
                         ? zfs_dir_zap_lookup_mem(dzn, name, &val)
                         : zfs_zap_lookup(dzn->ds->spa, &dzn->dnode, name, 8U, 1U, &val, nullptr,
                                          &ctx);
    if (mb_is_ok(err)) {
        uint64_t child_obj = mb_zfs_dirent_obj(val);
        mb_vnode_t *cvp = nullptr;
        err = zfs_vget(dzn->zm, dzn->ds, ZFS_NODE_REGULAR, child_obj, &cvp, &ctx);
        if (mb_is_ok(err) && cvp != nullptr) {
            if (cvp->vtype != MB_VDIR) {
                mb_vnode_release(cvp);
                err = MB_ENOTDIR;
            } else {
                zfs_node_t *czn = (zfs_node_t *)cvp->priv;
                char tmp_name[64];
                uint64_t tmp_val = 0ULL;
                bool eof = true;
                mb_errno_t ierr = (czn->zap_blk0 != nullptr)
                                      ? zfs_dir_zap_iter_mem(czn, 0ULL, tmp_name, sizeof(tmp_name),
                                                             &tmp_val, &eof)
                                      : zfs_zap_iter_at(czn->ds->spa, &czn->dnode, 0ULL, tmp_name,
                                                        sizeof(tmp_name), &tmp_val, &eof, &ctx);
                if (mb_is_ok(ierr) && !eof) {
                    err = MB_ENOTEMPTY;
                } else {
                    err = zfs_dir_zap_remove(dzn, name, &ctx);
                    if (mb_is_ok(err)) {
                        czn->st.links = 0ULL;
                        czn->unlinked = true;
                        zfs_mark_dirty(czn);
                        if (dzn->st.links > 2ULL) {
                            dzn->st.links--;
                        }
                        if (dzn->st.size > 2ULL) {
                            dzn->st.size--;
                        }
                        zfs_mark_dirty(dzn);
                    }
                }
                mb_vnode_release(cvp);
            }
        }
    }
    zfs_txg_leave(dzn->zm->spa);
    mb_sleepable_release(&ctx);
    return err;
}

static mb_errno_t zfs_rename(mb_vnode_t *MB_NONNULL old_dir, const char *MB_NONNULL old_name,
                             mb_vnode_t *MB_NONNULL new_dir, const char *MB_NONNULL new_name) {
    zfs_node_t *ozn = (zfs_node_t *)old_dir->priv;
    zfs_node_t *nzn = (zfs_node_t *)new_dir->priv;
    if (!zfs_node_writable(ozn) || !zfs_node_writable(nzn)) {
        return MB_EROFS;
    }
    if (ozn->zm != nzn->zm) {
        return MB_EXDEV;
    }
    mb_sleepable_t ctx = {};
    mb_sleepable_acquire(&ctx);
    zfs_txg_enter(ozn->zm->spa);

    uint64_t val = 0ULL;
    mb_errno_t err = (ozn->zap_blk0 != nullptr)
                         ? zfs_dir_zap_lookup_mem(ozn, old_name, &val)
                         : zfs_zap_lookup(ozn->ds->spa, &ozn->dnode, old_name, 8U, 1U, &val,
                                          nullptr, &ctx);
    if (mb_is_ok(err)) {
        /* If target already exists, unlink it first. */
        uint64_t dst_val = 0ULL;
        mb_errno_t derr = (nzn->zap_blk0 != nullptr)
                              ? zfs_dir_zap_lookup_mem(nzn, new_name, &dst_val)
                              : zfs_zap_lookup(nzn->ds->spa, &nzn->dnode, new_name, 8U, 1U,
                                               &dst_val, nullptr, &ctx);
        if (mb_is_ok(derr)) {
            uint64_t dobj = mb_zfs_dirent_obj(dst_val);
            mb_vnode_t *dvp = nullptr;
            if (mb_is_ok(zfs_vget(nzn->zm, nzn->ds, ZFS_NODE_REGULAR, dobj, &dvp, &ctx)) &&
                dvp != nullptr) {
                zfs_node_t *dnode = (zfs_node_t *)dvp->priv;
                if (dnode->st.links > 0ULL) {
                    dnode->st.links--;
                }
                if (dnode->st.links == 0ULL) {
                    dnode->unlinked = true;
                }
                zfs_mark_dirty(dnode);
                mb_vnode_release(dvp);
            }
        }
        err = zfs_dir_zap_set(nzn, new_name, val, &ctx);
        if (mb_is_ok(err)) {
            err = zfs_dir_zap_remove(ozn, old_name, &ctx);
        }
        if (mb_is_ok(err)) {
            uint64_t obj = mb_zfs_dirent_obj(val);
            mb_vnode_t *mvp = nullptr;
            if (mb_is_ok(zfs_vget(nzn->zm, nzn->ds, ZFS_NODE_REGULAR, obj, &mvp, &ctx)) &&
                mvp != nullptr) {
                zfs_node_t *mzn = (zfs_node_t *)mvp->priv;
                mzn->parent_obj = nzn->objnum;
                zfs_mark_dirty(mzn);
                mb_vnode_release(mvp);
            }
            zfs_mark_dirty(ozn);
            zfs_mark_dirty(nzn);
        }
    }
    zfs_txg_leave(ozn->zm->spa);
    mb_sleepable_release(&ctx);
    return err;
}

static mb_errno_t zfs_write(mb_vnode_t *MB_NONNULL vp, uint64_t offset, const void *MB_NONNULL buf,
                            size_t len, size_t *MB_NONNULL out_written,
                            mb_sleepable_t *MB_NONNULL ctx) MB_REQUIRES(ctx) {
    zfs_node_t *zn = (zfs_node_t *)vp->priv;
    if (!zfs_node_writable(zn)) {
        return MB_EROFS;
    }
    if (vp->vtype != MB_VREG) {
        return MB_EISDIR;
    }
    *out_written = 0U;
    if (len == 0U) {
        return MB_OK;
    }
    uint64_t end = offset + (uint64_t)len;
    if (end < offset || end > 128ULL * 1024ULL * 1024ULL) {
        return MB_EFBIG;
    }

    zfs_txg_enter(zn->zm->spa);
    if (zn->vm_obj == nullptr) {
        uint64_t npages = (end + 4095ULL) / 4096ULL;
        if (npages == 0ULL) {
            npages = 1ULL;
        }
        mb_errno_t cerr = mb_vm_obj_create(npages, MB_VMOBJ_VNODE, &zn->vm_obj);
        if (mb_is_err(cerr) || zn->vm_obj == nullptr) {
            zfs_txg_leave(zn->zm->spa);
            return mb_is_err(cerr) ? cerr : MB_ENOMEM;
        }
        mb_vm_obj_set_pager(zn->vm_obj, &g_zfs_pager_ops, zn);
    }
    if (end > zn->st.size) {
        uint64_t new_pgs = (end + 4095ULL) / 4096ULL;
        mb_vm_obj_resize(zn->vm_obj, new_pgs > 0ULL ? new_pgs : 1ULL);
        zn->st.size = end;
    }
    mb_errno_t err = mb_pcache_write(zn->vm_obj, offset, buf, len, ctx);
    if (mb_is_ok(err)) {
        zn->data_dirty = true;
        zfs_mark_dirty(zn);
        *out_written = len;
    }
    zfs_txg_leave(zn->zm->spa);
    return err;
}

static mb_errno_t zfs_truncate(mb_vnode_t *MB_NONNULL vp, uint64_t new_size) {
    zfs_node_t *zn = (zfs_node_t *)vp->priv;
    if (!zfs_node_writable(zn)) {
        return MB_EROFS;
    }
    if (vp->vtype != MB_VREG) {
        return MB_EISDIR;
    }
    mb_sleepable_t ctx = {};
    mb_sleepable_acquire(&ctx);
    zfs_txg_enter(zn->zm->spa);
    uint64_t old_size = zn->st.size;
    if (zn->vm_obj != nullptr && new_size < old_size) {
        uint64_t new_npgs = (new_size + 4095ULL) / 4096ULL;
        mb_pcache_invalidate(zn->vm_obj, new_npgs);
        if ((new_size & 4095ULL) != 0ULL) {
            static const uint8_t k_zeros[256] = {};
            uint64_t off = new_size;
            uint64_t page_end = new_npgs * 4096ULL;
            while (off < page_end) {
                size_t chunk = (size_t)((page_end - off) < sizeof(k_zeros) ? (page_end - off)
                                                                           : sizeof(k_zeros));
                (void)mb_pcache_write(zn->vm_obj, off, k_zeros, chunk, &ctx);
                off += chunk;
            }
        }
    }
    zn->st.size = new_size;
    if (zn->vm_obj != nullptr) {
        uint64_t npgs = (new_size + 4095ULL) / 4096ULL;
        mb_vm_obj_resize(zn->vm_obj, npgs > 0ULL ? npgs : 1ULL);
    }
    zn->data_dirty = true;
    zfs_mark_dirty(zn);
    zfs_txg_leave(zn->zm->spa);
    mb_sleepable_release(&ctx);
    return MB_OK;
}

static mb_errno_t zfs_setattr(mb_vnode_t *MB_NONNULL vp, uint32_t mode, bool set_mode, uint32_t uid,
                              bool set_uid, uint32_t gid, bool set_gid) {
    zfs_node_t *zn = (zfs_node_t *)vp->priv;
    if (!zfs_node_writable(zn)) {
        return MB_EROFS;
    }
    zfs_txg_enter(zn->zm->spa);
    if (set_mode) {
        zn->st.mode = (zn->st.mode & ~07777ULL) | (uint64_t)(mode & 07777U);
    }
    if (set_uid) {
        zn->st.uid = uid;
    }
    if (set_gid) {
        zn->st.gid = gid;
    }
    zfs_mark_dirty(zn);
    zfs_txg_leave(zn->zm->spa);
    return MB_OK;
}

static mb_errno_t zfs_fsync(mb_vnode_t *MB_NONNULL vp, mb_sleepable_t *MB_NONNULL ctx)
    MB_REQUIRES(ctx) {
    zfs_node_t *zn = (zfs_node_t *)vp->priv;
    if (zn == nullptr || zn->zm == nullptr) {
        return MB_EIO;
    }
    if (zn->zm->read_only) {
        return MB_OK;
    }
    /*
     * In Z2b ZIL mode, if this is a small dirty regular file that already exists
     * on disk (!is_new && size <= 8192), log a TX_WRITE record directly into the
     * in-pool ZIL chain + MB_BIO_FLUSH without stalling for a full TXG sync!
     * Otherwise (or in Z2a TXG-sync mode), commit a full CoW TXG sync.
     */
    if (atomic_load_explicit(&g_zfs_zil_mode, memory_order_relaxed) != 0U && vp->vtype == MB_VREG &&
        !zn->is_new && zn->data_dirty && zn->vm_obj != nullptr && zn->st.size > 0ULL &&
        zn->st.size <= 8192ULL) {
        size_t plen = 24U + (size_t)zn->st.size;
        uint8_t *pbuf = (uint8_t *)mb_kmalloc(plen, 64U);
        if (pbuf != nullptr) {
            for (size_t i = 0U; i < 8U; i++) {
                pbuf[i] = (uint8_t)((zn->objnum >> (i * 8U)) & 0xffULL);
                pbuf[8U + i] = 0U; /* offset = 0 */
                pbuf[16U + i] = (uint8_t)((zn->st.size >> (i * 8U)) & 0xffULL);
            }
            mb_errno_t rerr = mb_vm_obj_read(zn->vm_obj, 0ULL, pbuf + 24U, (size_t)zn->st.size,
                                             ctx);
            if (mb_is_ok(rerr)) {
                rerr = zfs_zil_log_and_commit(zn->zm, (uint64_t)MB_ZFS_TX_WRITE,
                                              (mb_span_t){ .ptr = pbuf, .len = plen }, ctx);
            }
            mb_kfree(pbuf, plen, 64U);
            if (mb_is_ok(rerr)) {
                return MB_OK;
            }
        }
    }
    return zfs_txg_sync(zn->zm, ctx);
}

static const mb_vops_t g_zfs_vops = {
    .lookup = zfs_lookup,
    .create = zfs_create,
    .mkdir = zfs_mkdir,
    .symlink = zfs_symlink,
    .link = zfs_link,
    .unlink = zfs_unlink,
    .rmdir = zfs_rmdir,
    .rename = zfs_rename,
    .readlink = zfs_readlink,
    .read = zfs_read,
    .write = zfs_write,
    .truncate = zfs_truncate,
    .fsync = zfs_fsync,
    .getattr = zfs_getattr,
    .setattr = zfs_setattr,
    .readdir = zfs_readdir,
    .get_vmobj = zfs_get_vmobj,
    .reclaim = zfs_reclaim,
};

/* ---------------- Pool Probe, MOS Init & Mount/Unmount ---------------- */

mb_errno_t zfs_probe_provider(mb_geom_provider_t *MB_NONNULL pp,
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

void zfs_spa_add_leaf(zfs_spa_t *MB_NONNULL spa, mb_geom_provider_t *MB_NONNULL pp,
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
        top->asize = info->asize;
        top->vdev_zap_top_obj = info->vdev_zap_top;
        top->kind = info->top_kind != 0U ? info->top_kind : 1U;
        spa->total_asize += info->asize;
    }

    if (top->n_leaves < ZFS_MAX_LEAVES) {
        zfs_leaf_t *leaf = &top->leaves[top->n_leaves++];
        memset(leaf, 0, sizeof(*leaf));
        leaf->pp = pp;
        leaf->guid = info->guid;
        leaf->psize = pp->media_size & ~(MB_ZFS_VDEV_LABEL_SIZE - 1ULL);
        leaf->vdev_zap_leaf = info->vdev_zap_leaf;
        leaf->dtl_obj = info->dtl_obj;
        leaf->state = MB_ZFS_VDEV_HEALTHY;
        mb_snprintf(leaf->path, sizeof(leaf->path), "/dev/%s", pp->name);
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

mb_errno_t zfs_spa_init_mos(zfs_spa_t *MB_NONNULL spa, mb_sleepable_t *MB_NONNULL ctx)
    MB_REQUIRES(ctx) {
    mb_errno_t err = zfs_zio_read(spa, &spa->ub.rootbp, spa->mos_raw, MB_ZFS_OBJSET_SIZE, ctx);
    if (mb_is_ok(err)) {
        err = mb_zfs_parse_objset((mb_span_t){ .ptr = spa->mos_raw, .len = MB_ZFS_OBJSET_SIZE },
                                  &spa->mos);
    }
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

    (void)zfs_zap_lookup(spa, mos_dir, "pool_props", 8U, 1U, &spa->pool_props_obj, nullptr, ctx);
    if (spa->pool_props_obj != 0ULL) {
        mb_zfs_dnode_t *ppdn = zfs_alloc_dn();
        if (ppdn != nullptr) {
            if (mb_is_ok(zfs_objset_get_dnode(spa, &spa->mos, spa->pool_props_obj, ppdn, ctx))) {
                (void)zfs_zap_lookup(spa, ppdn, "bootfs", 8U, 1U, &spa->bootfs_obj, nullptr, ctx);
                size_t clen = 0U;
                if (mb_is_ok(zfs_zap_lookup(spa, ppdn, "comment", 1U, sizeof(spa->comment) - 1U,
                                            spa->comment, &clen, ctx))) {
                    spa->comment[clen < sizeof(spa->comment) ? clen : sizeof(spa->comment) - 1U] =
                        '\0';
                }
                uint64_t at = 0ULL;
                if (mb_is_ok(zfs_zap_lookup(spa, ppdn, "autotrim", 8U, 1U, &at, nullptr, ctx))) {
                    spa->autotrim = (at != 0ULL);
                }
            }
            zfs_free_dn(ppdn);
        }
    }
    if (spa->load_guid == 0ULL) {
        spa->load_guid = spa->pool_guid ^ 0x5a46534c49544533ULL;
    }

    err = zfs_spa_check_mos_features(spa, mos_dir, ctx);
    zfs_free_dn(mos_dir);
    if (mb_is_err(err)) {
        return err;
    }
    spa->state = MB_ZFS_POOL_ONLINE;
    return MB_OK;
}

mb_errno_t zfs_resolve_dataset_obj(zfs_spa_t *MB_NONNULL spa, const char *MB_NONNULL ds_subpath,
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

static mb_errno_t zfs_mount_sync(mb_mount_t *MB_NONNULL mnt, mb_sleepable_t *MB_NONNULL ctx)
    MB_REQUIRES(ctx) {
    zfs_mount_t *zm = (zfs_mount_t *)mnt->priv;
    if (zm == nullptr || zm->read_only) {
        return MB_OK;
    }
    return zfs_txg_sync(zm, ctx);
}

static mb_errno_t zfs_unmount(mb_mount_t *MB_NONNULL mnt, bool force,
                              mb_sleepable_t *MB_NONNULL ctx) MB_REQUIRES(ctx)
    MB_REQUIRES(!&g_zfs_mounts_lock) {
    (void)force;
    zfs_mount_t *zm = (zfs_mount_t *)mnt->priv;
    if (zm == nullptr) {
        return MB_OK;
    }
    if (!zm->read_only && zm->spa != nullptr && zm->spa->rw_capable) {
        /* Release any pre-allocated ZIL block cleanly before final unmount TXG sync. */
        if (zm->zil.has_prealloc_blk) {
            zm->zil.has_prealloc_blk = false;
            zm->dirty = true;
        }
        (void)zfs_txg_sync(zm, ctx);
    }
    zfs_unregister_active_mount(zm);
    mnt->priv = nullptr;
    atomic_fetch_sub_explicit(&g_zfs_active_mounts, 1U, memory_order_relaxed);
    zfs_mount_release(zm);
    return MB_OK;
}

static zfs_mount_t *MB_NULLABLE zfs_find_mount_by_path(const char *MB_NONNULL mp)
    MB_REQUIRES(!&g_zfs_mounts_lock) {
    zfs_mount_t *found = nullptr;
    mb_spin_lock(&g_zfs_mounts_lock);
    for (size_t i = 0U; i < ZFS_MAX_ACTIVE_MOUNTS; i++) {
        if (g_zfs_mounts[i] != nullptr && strcmp(g_zfs_mounts[i]->mnt->mountpoint, mp) == 0) {
            mb_ref_acquire(&g_zfs_mounts[i]->refs);
            found = g_zfs_mounts[i];
            break;
        }
    }
    mb_spin_unlock(&g_zfs_mounts_lock);
    return found;
}

static bool zfs_sysctl_in_str(const mb_sysctl_req_t *MB_NONNULL req, char *MB_NONNULL dst,
                              size_t cap) {
    if (!req->has_write || req->in_buf == nullptr || req->in_len == 0U || cap == 0U) {
        return false;
    }
    size_t n = req->in_len;
    if (n >= cap) {
        n = cap - 1U;
    }
    memcpy(dst, req->in_buf, n);
    dst[n] = '\0';
    while (n > 0U && (dst[n - 1U] == '\0' || dst[n - 1U] == '\n' || dst[n - 1U] == '\r')) {
        dst[--n] = '\0';
    }
    return n > 0U;
}

static mb_errno_t zfs_sysctl_handler(void *MB_NULLABLE opaque, uint32_t arg,
                                     mb_sysctl_req_t *MB_NONNULL req,
                                     mb_sleepable_t *MB_NONNULL ctx) MB_REQUIRES(ctx)
    MB_REQUIRES(!&g_zfs_mounts_lock) {
    (void)opaque;
    switch (arg) {
    case 0U: /* vfs.zfs.lite.mode */
        return mb_sysctl_out_i32(req, 1);
    case 1U: /* vfs.zfs.version.spa */
        return mb_sysctl_out_i32(req, 5000);
    case 2U: /* vfs.zfs.version.zpl */
        return mb_sysctl_out_i32(req, 5);
    case 3U: /* vfs.zfs.ro.pools */
        return mb_sysctl_out_u32(req,
                                 atomic_load_explicit(&g_zfs_active_mounts, memory_order_relaxed));
    case 4U: /* vfs.zfs.ro.cksum_errors */
        return mb_sysctl_out_u64(req,
                                 atomic_load_explicit(&g_zfs_cksum_errors, memory_order_relaxed));
    case 5U: /* vfs.zfs.ro.failovers */
        return mb_sysctl_out_u64(req,
                                 atomic_load_explicit(&g_zfs_failovers, memory_order_relaxed));
    case 6U: /* vfs.zfs.zil.mode (RW int: 0=TXG-sync, 1=in-pool ZIL) */ {
        int32_t cur = (int32_t)atomic_load_explicit(&g_zfs_zil_mode, memory_order_relaxed);
        mb_errno_t err = mb_sysctl_out_i32(req, cur);
        if (mb_is_ok(err) && req->has_write) {
            int32_t nv = 0;
            if (!mb_sysctl_in_i32(req, &nv)) {
                return MB_EINVAL;
            }
            atomic_store_explicit(&g_zfs_zil_mode, nv != 0 ? 1U : 0U, memory_order_relaxed);
        }
        return err;
    }
    case 7U: /* vfs.zfs.txg.sync (write 1 to force immediate TXG sync on all RW mounts) */ {
        mb_errno_t err = mb_sysctl_out_i32(req, 0);
        if (mb_is_ok(err) && req->has_write) {
            int32_t nv = 0;
            if (!mb_sysctl_in_i32(req, &nv)) {
                return MB_EINVAL;
            }
            if (nv != 0) {
                zfs_mount_t *list[ZFS_MAX_ACTIVE_MOUNTS] = {};
                size_t cnt = 0U;
                mb_spin_lock(&g_zfs_mounts_lock);
                for (size_t i = 0U; i < ZFS_MAX_ACTIVE_MOUNTS; i++) {
                    if (g_zfs_mounts[i] != nullptr && !g_zfs_mounts[i]->read_only) {
                        mb_ref_acquire(&g_zfs_mounts[i]->refs);
                        list[cnt++] = g_zfs_mounts[i];
                    }
                }
                mb_spin_unlock(&g_zfs_mounts_lock);
                for (size_t i = 0U; i < cnt; i++) {
                    mb_errno_t serr = zfs_txg_sync(list[i], ctx);
                    if (mb_is_err(serr)) {
                        err = serr;
                    }
                    zfs_mount_release(list[i]);
                }
            }
        }
        return err;
    }
    case 8U: /* vfs.zfs.rw.scrub (write 1 to scrub & repair all active mounts) */ {
        mb_errno_t err = mb_sysctl_out_i32(req, 0);
        if (mb_is_ok(err) && req->has_write) {
            int32_t nv = 0;
            if (!mb_sysctl_in_i32(req, &nv)) {
                return MB_EINVAL;
            }
            if (nv != 0) {
                zfs_mount_t *list[ZFS_MAX_ACTIVE_MOUNTS] = {};
                size_t cnt = 0U;
                mb_spin_lock(&g_zfs_mounts_lock);
                for (size_t i = 0U; i < ZFS_MAX_ACTIVE_MOUNTS; i++) {
                    if (g_zfs_mounts[i] != nullptr) {
                        mb_ref_acquire(&g_zfs_mounts[i]->refs);
                        list[cnt++] = g_zfs_mounts[i];
                    }
                }
                mb_spin_unlock(&g_zfs_mounts_lock);
                for (size_t i = 0U; i < cnt; i++) {
                    bool dup = false;
                    for (size_t j = 0U; j < i; j++) {
                        if (list[j]->spa == list[i]->spa) {
                            dup = true;
                            break;
                        }
                    }
                    if (!dup) {
                        (void)zfs_scrub_pool(list[i], ctx);
                    }
                    zfs_mount_release(list[i]);
                }
            }
        }
        return err;
    }
    case 9U: /* vfs.zfs.rw.trim (write 1 to issue MB_BIO_DELETE pass on RW mounts) */ {
        mb_errno_t err = mb_sysctl_out_i32(req, 0);
        if (mb_is_ok(err) && req->has_write) {
            int32_t nv = 0;
            if (!mb_sysctl_in_i32(req, &nv)) {
                return MB_EINVAL;
            }
            if (nv != 0) {
                zfs_mount_t *list[ZFS_MAX_ACTIVE_MOUNTS] = {};
                size_t cnt = 0U;
                mb_spin_lock(&g_zfs_mounts_lock);
                for (size_t i = 0U; i < ZFS_MAX_ACTIVE_MOUNTS; i++) {
                    if (g_zfs_mounts[i] != nullptr && !g_zfs_mounts[i]->read_only) {
                        mb_ref_acquire(&g_zfs_mounts[i]->refs);
                        list[cnt++] = g_zfs_mounts[i];
                    }
                }
                mb_spin_unlock(&g_zfs_mounts_lock);
                for (size_t i = 0U; i < cnt; i++) {
                    bool dup = false;
                    for (size_t j = 0U; j < i; j++) {
                        if (list[j]->spa == list[i]->spa) {
                            dup = true;
                            break;
                        }
                    }
                    if (!dup) {
                        (void)zfs_trim_pool(list[i], ctx);
                    }
                    zfs_mount_release(list[i]);
                }
            }
        }
        return err;
    }
    case 10U: /* vfs.zfs.rw.snapshot ("<mountpoint>@<snapname>") */ {
        mb_errno_t err = mb_sysctl_out_str(req, "ready");
        if (mb_is_ok(err) && req->has_write) {
            char spec[192] = {};
            if (!zfs_sysctl_in_str(req, spec, sizeof(spec))) {
                return MB_EINVAL;
            }
            char *at = nullptr;
            for (size_t i = 0U; spec[i] != '\0'; i++) {
                if (spec[i] == '@') {
                    at = &spec[i];
                    break;
                }
            }
            if (at == nullptr || at[1] == '\0') {
                return MB_EINVAL;
            }
            *at = '\0';
            zfs_mount_t *zm = zfs_find_mount_by_path(spec);
            if (zm == nullptr) {
                return MB_ENOENT;
            }
            err = zfs_snapshot_create(zm, at + 1, ctx);
            zfs_mount_release(zm);
        }
        return err;
    }
    case 11U: /* vfs.zfs.rw.clone ("<mountpoint>@<snapname>:<clonename>") */ {
        mb_errno_t err = mb_sysctl_out_str(req, "ready");
        if (mb_is_ok(err) && req->has_write) {
            char spec[256] = {};
            if (!zfs_sysctl_in_str(req, spec, sizeof(spec))) {
                return MB_EINVAL;
            }
            char *at = nullptr;
            char *col = nullptr;
            for (size_t i = 0U; spec[i] != '\0'; i++) {
                if (spec[i] == '@' && at == nullptr) {
                    at = &spec[i];
                } else if (spec[i] == ':' && at != nullptr && col == nullptr) {
                    col = &spec[i];
                }
            }
            if (at == nullptr || col == nullptr || at + 1 == col || col[1] == '\0') {
                return MB_EINVAL;
            }
            *at = '\0';
            *col = '\0';
            zfs_mount_t *zm = zfs_find_mount_by_path(spec);
            if (zm == nullptr) {
                return MB_ENOENT;
            }
            err = zfs_clone_create(zm, at + 1, col + 1, ctx);
            zfs_mount_release(zm);
        }
        return err;
    }
    case 12U:
        return mb_sysctl_out_u64(req,
                                 atomic_load_explicit(&g_zfs_txg_commits, memory_order_relaxed));
    case 13U:
        return mb_sysctl_out_u64(req,
                                 atomic_load_explicit(&g_zfs_zil_commits, memory_order_relaxed));
    case 14U:
        return mb_sysctl_out_u64(req,
                                 atomic_load_explicit(&g_zfs_zil_replays, memory_order_relaxed));
    case 15U:
        return mb_sysctl_out_u64(
            req, atomic_load_explicit(&g_zfs_repaired_blocks, memory_order_relaxed));
    case 16U:
        return mb_sysctl_out_u64(req,
                                 atomic_load_explicit(&g_zfs_scrub_blocks, memory_order_relaxed));
    case 17U:
        return mb_sysctl_out_u64(req,
                                 atomic_load_explicit(&g_zfs_scrub_errors, memory_order_relaxed));
    case 18U:
        return mb_sysctl_out_u64(req,
                                 atomic_load_explicit(&g_zfs_trim_bytes, memory_order_relaxed));
    case 19U:
        return mb_sysctl_out_u64(req,
                                 atomic_load_explicit(&g_zfs_zbc_entries, memory_order_relaxed));
    case 20U:
        return mb_sysctl_out_u64(req,
                                 atomic_load_explicit(&g_zfs_zbc_evictions, memory_order_relaxed));
    default:
        return MB_ENOENT;
    }
}

void mb_zfs_init(void) {
    if (g_zfs_sysctls_inited) {
        return;
    }
    g_zfs_sysctls_inited = true;
    zfs_zbc_init();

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
          .descr = "Active ZFS-Lite mounts",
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
        { .name = "vfs.zfs.zil.mode",
          .descr = "ZFS-Lite fsync mode (0=TXG-sync Z2a, 1=in-pool ZIL Z2b)",
          .type = MB_SYSCTL_INT,
          .flags = MB_SYSCTL_RD | MB_SYSCTL_WR,
          .handler = zfs_sysctl_handler,
          .arg = 6U },
        { .name = "vfs.zfs.txg.sync",
          .descr = "Force immediate ZFS-Lite TXG sync on all RW mounts",
          .type = MB_SYSCTL_INT,
          .flags = MB_SYSCTL_RD | MB_SYSCTL_WR,
          .handler = zfs_sysctl_handler,
          .arg = 7U },
        { .name = "vfs.zfs.rw.scrub",
          .descr = "Trigger ZFS-Lite online scrub and mirror self-healing repair",
          .type = MB_SYSCTL_INT,
          .flags = MB_SYSCTL_RD | MB_SYSCTL_WR,
          .handler = zfs_sysctl_handler,
          .arg = 8U },
        { .name = "vfs.zfs.rw.trim",
          .descr = "Trigger ZFS-Lite MB_BIO_DELETE TRIM pass on RW mounts",
          .type = MB_SYSCTL_INT,
          .flags = MB_SYSCTL_RD | MB_SYSCTL_WR,
          .handler = zfs_sysctl_handler,
          .arg = 9U },
        { .name = "vfs.zfs.rw.snapshot",
          .descr = "Create ZFS-Lite snapshot (<mountpoint>@<snapname>)",
          .type = MB_SYSCTL_STRING,
          .flags = MB_SYSCTL_RD | MB_SYSCTL_WR,
          .handler = zfs_sysctl_handler,
          .arg = 10U },
        { .name = "vfs.zfs.rw.clone",
          .descr = "Create ZFS-Lite clone (<mountpoint>@<snapname>:<clonename>)",
          .type = MB_SYSCTL_STRING,
          .flags = MB_SYSCTL_RD | MB_SYSCTL_WR,
          .handler = zfs_sysctl_handler,
          .arg = 11U },
        { .name = "vfs.zfs.rw.txg_commits",
          .descr = "ZFS-Lite durable TXG commits",
          .type = MB_SYSCTL_U64,
          .flags = MB_SYSCTL_RD,
          .handler = zfs_sysctl_handler,
          .arg = 12U },
        { .name = "vfs.zfs.rw.zil_commits",
          .descr = "ZFS-Lite in-pool ZIL commits",
          .type = MB_SYSCTL_U64,
          .flags = MB_SYSCTL_RD,
          .handler = zfs_sysctl_handler,
          .arg = 13U },
        { .name = "vfs.zfs.rw.zil_replays",
          .descr = "ZFS-Lite crash-recovered ZIL records replayed",
          .type = MB_SYSCTL_U64,
          .flags = MB_SYSCTL_RD,
          .handler = zfs_sysctl_handler,
          .arg = 14U },
        { .name = "vfs.zfs.rw.repaired_blocks",
          .descr = "ZFS-Lite mirror blocks repaired via self-healing read/scrub",
          .type = MB_SYSCTL_U64,
          .flags = MB_SYSCTL_RD,
          .handler = zfs_sysctl_handler,
          .arg = 15U },
        { .name = "vfs.zfs.rw.scrub_blocks",
          .descr = "ZFS-Lite blocks checksum-verified by scrub",
          .type = MB_SYSCTL_U64,
          .flags = MB_SYSCTL_RD,
          .handler = zfs_sysctl_handler,
          .arg = 16U },
        { .name = "vfs.zfs.rw.scrub_errors",
          .descr = "ZFS-Lite unrecoverable scrub errors",
          .type = MB_SYSCTL_U64,
          .flags = MB_SYSCTL_RD,
          .handler = zfs_sysctl_handler,
          .arg = 17U },
        { .name = "vfs.zfs.rw.trim_bytes",
          .descr = "ZFS-Lite bytes discarded via MB_BIO_DELETE",
          .type = MB_SYSCTL_U64,
          .flags = MB_SYSCTL_RD,
          .handler = zfs_sysctl_handler,
          .arg = 18U },
        { .name = "vfs.zfs.rw.zbc_entries",
          .descr = "ZFS-Lite ZBC cached metadata blocks",
          .type = MB_SYSCTL_U64,
          .flags = MB_SYSCTL_RD,
          .handler = zfs_sysctl_handler,
          .arg = 19U },
        { .name = "vfs.zfs.rw.zbc_evictions",
          .descr = "ZFS-Lite ZBC blocks evicted by L3 page-daemon shrinker",
          .type = MB_SYSCTL_U64,
          .flags = MB_SYSCTL_RD,
          .handler = zfs_sysctl_handler,
          .arg = 20U },
    };
    for (size_t i = 0U; i < sizeof(k_zfs_sysctls) / sizeof(k_zfs_sysctls[0]); i++) {
        (void)mb_sysctl_register(&k_zfs_sysctls[i], nullptr);
    }
}

mb_errno_t mb_zfs_mount_ro(const char *MB_NONNULL from, mb_vnode_t *MB_NULLABLE covered,
                           const char *MB_NONNULL mountpoint, bool read_only,
                           mb_mount_t *MB_NULLABLE *MB_NONNULL out_mnt)
    MB_REQUIRES(!&g_zfs_mounts_lock) {
    (void)read_only;
    return mb_zfs_mount(from, covered, mountpoint, true, out_mnt);
}

void zfs_sync_active_mounts_for_ds(zfs_spa_t *MB_NONNULL spa, uint64_t ds_obj,
                                   mb_sleepable_t *MB_NONNULL ctx) MB_REQUIRES(ctx)
    MB_REQUIRES(!&g_zfs_mounts_lock) {
    zfs_mount_t *matched[ZFS_MAX_ACTIVE_MOUNTS] = {};
    size_t n = 0U;
    mb_spin_lock(&g_zfs_mounts_lock);
    for (size_t i = 0U; i < ZFS_MAX_ACTIVE_MOUNTS; i++) {
        zfs_mount_t *zm = g_zfs_mounts[i];
        if (zm != nullptr && zm->spa == spa &&
            (ds_obj == 0ULL || zm->main_ds.ds_objnum == ds_obj)) {
            mb_ref_acquire(&zm->refs);
            matched[n++] = zm;
        }
    }
    mb_spin_unlock(&g_zfs_mounts_lock);
    for (size_t i = 0U; i < n; i++) {
        if (!matched[i]->read_only && matched[i]->mnt != nullptr) {
            (void)zfs_mount_sync(matched[i]->mnt, ctx);
        }
        zfs_mount_release(matched[i]);
    }
}

void zfs_reload_active_mounts_for_ds(zfs_spa_t *MB_NONNULL spa, uint64_t ds_obj,
                                     bool invalidate_vnodes, mb_sleepable_t *MB_NONNULL ctx)
    MB_REQUIRES(ctx) MB_REQUIRES(!&g_zfs_mounts_lock) {
    zfs_mount_t *matched[ZFS_MAX_ACTIVE_MOUNTS] = {};
    size_t n = 0U;
    mb_spin_lock(&g_zfs_mounts_lock);
    for (size_t i = 0U; i < ZFS_MAX_ACTIVE_MOUNTS; i++) {
        zfs_mount_t *zm = g_zfs_mounts[i];
        if (zm != nullptr && zm->spa == spa && zm->main_ds.ds_objnum == ds_obj) {
            mb_ref_acquire(&zm->refs);
            matched[n++] = zm;
        }
    }
    mb_spin_unlock(&g_zfs_mounts_lock);

    zfs_node_t **nodes = invalidate_vnodes
                             ? (zfs_node_t **)mb_kmalloc(ZFS_MAX_VNODES * sizeof(zfs_node_t *), 64U)
                             : nullptr;
    for (size_t i = 0U; i < n; i++) {
        zfs_mount_t *zm = matched[i];
        if (mb_is_ok(zfs_ds_open_by_objnum(spa, ds_obj, &zm->main_ds, ctx)) &&
            invalidate_vnodes && nodes != nullptr) {
            size_t nn = 0U;
            mb_spin_lock(&zm->vcache_lock);
            for (size_t v = 0U; v < ZFS_MAX_VNODES; v++) {
                if (zm->vcache[v] != nullptr && zm->vcache[v]->ds == &zm->main_ds &&
                    zm->vcache[v]->kind == ZFS_NODE_REGULAR) {
                    mb_ref_acquire(&zm->vcache[v]->refs);
                    nodes[nn++] = zm->vcache[v];
                }
            }
            mb_spin_unlock(&zm->vcache_lock);

            for (size_t v = 0U; v < nn; v++) {
                zfs_node_t *zn = nodes[v];
                zn->data_dirty = false;
                zn->dirty = false;
                zn->zap_dirty = false;
                if (zn->zap_blk0 != nullptr) {
                    mb_kfree(zn->zap_blk0, zn->zap_bsz, 64U);
                    zn->zap_blk0 = nullptr;
                }
                for (uint32_t l = 0U; l < zn->zap_nleaves; l++) {
                    if (zn->zap_leaves[l] != nullptr) {
                        mb_kfree(zn->zap_leaves[l], zn->zap_bsz, 64U);
                        zn->zap_leaves[l] = nullptr;
                    }
                }
                zn->zap_nleaves = 0U;
                zn->zap_is_fat = false;
                if (mb_is_ok(zfs_objset_get_dnode(spa, &zm->main_ds.objset, zn->objnum, &zn->dnode,
                                                  ctx))) {
                    (void)zfs_dnode_stat(&zm->main_ds, &zn->dnode, &zn->st, ctx);
                    zn->synced_size = zn->st.size;
                }
                if (zn->vm_obj != nullptr) {
                    mb_vm_obj_set_pager(zn->vm_obj, nullptr, nullptr);
                    mb_vm_obj_release(zn->vm_obj);
                    zn->vm_obj = nullptr;
                    uint64_t npgs = (zn->st.size + 4095ULL) / 4096ULL;
                    if (npgs == 0ULL) {
                        npgs = 1ULL;
                    }
                    if (mb_is_ok(mb_vm_obj_create(npgs, MB_VMOBJ_VNODE, &zn->vm_obj)) &&
                        zn->vm_obj != nullptr) {
                        mb_vm_obj_set_pager(zn->vm_obj, &g_zfs_pager_ops, zn);
                    }
                }
                (void)mb_ref_release(&zn->refs);
            }
        }
        zfs_mount_release(zm);
    }
    if (nodes != nullptr) {
        mb_kfree(nodes, ZFS_MAX_VNODES * sizeof(zfs_node_t *), 64U);
    }
}

mb_errno_t mb_zfs_mount(const char *MB_NONNULL from, mb_vnode_t *MB_NULLABLE covered,
                        const char *MB_NONNULL mountpoint, bool read_only,
                        mb_mount_t *MB_NULLABLE *MB_NONNULL out_mnt)
    MB_REQUIRES(!&g_zfs_mounts_lock) {
    mb_zfs_init();

    mb_sleepable_t ctx = {};
    mb_sleepable_acquire(&ctx);

    /* Parse `from`: either "/dev/<prov>" or "<pool>[/<dataset>][@<snap>]". */
    char want_pool[64] = {};
    const char *ds_subpath = "";
    mb_geom_provider_t *explicit_prov = nullptr;
    bool is_snapshot_mount = false;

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
        for (const char *q = ds_subpath; *q != '\0'; q++) {
            if (*q == '@') {
                is_snapshot_mount = true;
                break;
            }
        }
    }
    if (is_snapshot_mount) {
        read_only = true;
    }

    /* First check the L5 imported pool registry by name (supports zpool create/import). */
    zfs_spa_t *shared_spa = nullptr;
    if (explicit_prov == nullptr && want_pool[0] != '\0') {
        zfs_spa_t *reg = zfs_pool_registry_find_by_name(want_pool);
        if (reg != nullptr) {
            if (!read_only && reg->read_only) {
                zfs_spa_release(reg);
            } else {
                shared_spa = reg;
            }
        }
    }

    zfs_spa_t *spa = nullptr;
    if (shared_spa != nullptr) {
        spa = shared_spa;
    } else {
        spa = (zfs_spa_t *)mb_kmalloc(sizeof(zfs_spa_t), alignof(zfs_spa_t));
        if (spa == nullptr) {
            mb_sleepable_release(&ctx);
            return MB_ENOMEM;
        }
        memset(spa, 0, sizeof(*spa));
        spa->state = MB_ZFS_POOL_IMPORTING;
        spa->read_only = read_only;
        mb_spin_init_rank(&spa->txg_spin, MB_RANK_ZFS_TXG);
        mb_spin_lock(&spa->txg_spin);
        mb_wait_list_init(&spa->txg_waiters);
        mb_spin_unlock(&spa->txg_spin);
        mb_sleeplock_init(&spa->config_lock, "zfs_cfg", 2U);
        mb_sleeplock_init(&spa->dsl_lock, "zfs_dsl", 3U);
        mb_sleeplock_init(&spa->txg_lock, "zfs_txg", 4U);
        mb_sleeplock_init(&spa->zstd_lock, "zfs_zstd", 5U);
        mb_sleeplock_init(&spa->alloc_lock, "zfs_alloc", 6U);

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

        /* Check pool registry & active mounts by pool_guid to avoid duplicate SPA instances. */
        shared_spa = zfs_pool_registry_find_by_guid(spa->pool_guid);
        if (shared_spa != nullptr && !read_only && shared_spa->read_only) {
            zfs_spa_release(shared_spa);
            shared_spa = nullptr;
        }
        if (shared_spa == nullptr) {
            mb_spin_lock(&g_zfs_mounts_lock);
            for (size_t i = 0U; i < ZFS_MAX_ACTIVE_MOUNTS; i++) {
                zfs_mount_t *ex = g_zfs_mounts[i];
                if (ex != nullptr && ex->spa != nullptr && ex->spa->pool_guid == spa->pool_guid) {
                    if (!read_only && ex->spa->read_only) {
                        continue;
                    }
                    mb_ref_acquire(&ex->spa->refs);
                    shared_spa = ex->spa;
                    break;
                }
            }
            mb_spin_unlock(&g_zfs_mounts_lock);
        }

        if (shared_spa != nullptr) {
            mb_kfree(spa, sizeof(*spa), alignof(zfs_spa_t));
            spa = shared_spa;
        } else {
            mb_ref_init(&spa->refs, 1U);
            mb_errno_t serr = zfs_spa_init_mos(spa, &ctx);
            if (mb_is_err(serr)) {
                zfs_spa_release(spa);
                mb_sleepable_release(&ctx);
                return serr;
            }
            if (!read_only) {
                serr = zfs_spa_init_rw(spa, &ctx);
                if (mb_is_err(serr)) {
                    zfs_spa_release(spa);
                    mb_sleepable_release(&ctx);
                    return serr;
                }
            }
            /* Register root-mounted or directly-mounted pool in L5 registry for zpool/zfs/bectl. */
            if (covered == nullptr) {
                zfs_pool_registry_register(spa);
            }
        }
    }

    mb_errno_t err = MB_OK;

    uint64_t ds_obj = 0ULL;
    err = zfs_resolve_dataset_obj(spa, ds_subpath, &ds_obj, &ctx);
    if (mb_is_err(err)) {
        if (mb_ref_release(&spa->refs)) {
            zfs_spa_free_rw(spa);
            if (spa->zstd_ws != nullptr) {
                mb_kfree(spa->zstd_ws, sizeof(mb_zfs_zstd_ws_t), alignof(mb_zfs_zstd_ws_t));
            }
            mb_kfree(spa, sizeof(*spa), alignof(zfs_spa_t));
        }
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
        if (mb_ref_release(&spa->refs)) {
            zfs_spa_free_rw(spa);
            if (spa->zstd_ws != nullptr) {
                mb_kfree(spa->zstd_ws, sizeof(mb_zfs_zstd_ws_t), alignof(mb_zfs_zstd_ws_t));
            }
            mb_kfree(spa, sizeof(*spa), alignof(zfs_spa_t));
        }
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
    zm->read_only = read_only;
    mb_sleeplock_init(&zm->snap_lock, "zfs_snap", 5U);
    mb_spin_init_rank(&zm->vcache_lock, MB_RANK_VFS);

    err = zfs_ds_open_by_objnum(spa, ds_obj, &zm->main_ds, &ctx);
    if (mb_is_err(err)) {
        mb_kfree(zm, sizeof(*zm), alignof(zfs_mount_t));
        mb_kfree(mnt, sizeof(*mnt), alignof(mb_mount_t));
        if (mb_ref_release(&spa->refs)) {
            zfs_spa_free_rw(spa);
            if (spa->zstd_ws != nullptr) {
                mb_kfree(spa->zstd_ws, sizeof(mb_zfs_zstd_ws_t), alignof(mb_zfs_zstd_ws_t));
            }
            mb_kfree(spa, sizeof(*spa), alignof(zfs_spa_t));
        }
        mb_sleepable_release(&ctx);
        return err;
    }

    memcpy(mnt->fstype, "zfs", 4U);
    size_t mpl = strnlen(mountpoint, sizeof(mnt->mountpoint) - 1U);
    memcpy(mnt->mountpoint, mountpoint, mpl);
    mnt->mountpoint[mpl] = '\0';
    size_t mfl = strnlen(from, sizeof(mnt->mntfromname) - 1U);
    memcpy(mnt->mntfromname, from, mfl);
    mnt->mntfromname[mfl] = '\0';
    mnt->fsid = (uint64_t)atomic_fetch_add_explicit(&g_zfs_next_fsid, 1U, memory_order_relaxed);
    mnt->read_only = read_only;
    mnt->priv = zm;
    mnt->sync = zfs_mount_sync;
    mnt->unmount = zfs_unmount;
    mnt->statfs = zfs_statfs;

    mb_vnode_t *root_vp = nullptr;
    err = zfs_vget(zm, &zm->main_ds, ZFS_NODE_REGULAR, zm->main_ds.root_obj, &root_vp, &ctx);
    if (mb_is_err(err) || root_vp == nullptr) {
        mb_sleepable_release(&ctx);
        mb_kfree(zm, sizeof(*zm), alignof(zfs_mount_t));
        mb_kfree(mnt, sizeof(*mnt), alignof(mb_mount_t));
        if (mb_ref_release(&spa->refs)) {
            zfs_spa_free_rw(spa);
            if (spa->zstd_ws != nullptr) {
                mb_kfree(spa->zstd_ws, sizeof(mb_zfs_zstd_ws_t), alignof(mb_zfs_zstd_ws_t));
            }
            mb_kfree(spa, sizeof(*spa), alignof(zfs_spa_t));
        }
        return mb_is_err(err) ? err : MB_EIO;
    }
    mnt->root = root_vp;

    /* Replay any uncommitted in-pool ZIL records on RW mount after a crash! */
    if (!read_only) {
        (void)zfs_zil_replay(zm, &ctx);
    }
    mb_sleepable_release(&ctx);

    if (covered != nullptr) {
        mb_vnode_retain(covered);
        mnt->covered = covered;
        mb_vfs_register_mount(covered, mnt);
    } else {
        mb_vfs_set_root(mnt);
    }
    zfs_register_active_mount(zm);
    atomic_fetch_add_explicit(&g_zfs_active_mounts, 1U, memory_order_relaxed);
    mb_logf("zfs-lite: mounted %s '%s' (pool=%s, txg=%llu, tops=%u, leaves0=%u, log_sm=%u) on %s\n",
            read_only ? "RO" : "RW", from, spa->name, (unsigned long long)spa->ub.txg, spa->n_tops,
            spa->tops[0].n_leaves, spa->has_log_spacemap ? 1U : 0U, mountpoint);

    *out_mnt = mnt;
    return MB_OK;
}
