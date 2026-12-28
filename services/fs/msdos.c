/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026, James R Kane */
/*
 * Layer 5 FAT12/16/32 (msdosfs) Driver for EFI System Partitions
 * (docs/lld/ufs.md). Supports read, write, create, lookup, readdir, fsync,
 * and VFAT LFN / 8.3 directory entries. Zero raw-boundary lines.
 */

#include <core/mem.h>
#include <lib/msdos.h>
#include <mb/log.h>
#include <mb/mem.h>
#include <services/fs.h>

typedef struct {
    mb_mount_t *MB_NONNULL mnt;
    mb_geom_provider_t *MB_NONNULL prov;
    mb_sleeplock_t lock;
    mb_msdos_bpb_t bpb;
    uint8_t *MB_NONNULL fat;
    size_t fat_bytes;
    bool fat_dirty;
    bool read_only;
} msdos_mount_t;

typedef struct {
    msdos_mount_t *MB_NONNULL mm;
    bool is_root_fixed;
    uint32_t first_clus;
    uint32_t file_size;
    uint8_t attr;
    uint32_t parent_clus;
    bool parent_is_root_fixed;
    size_t dir_entry_off;
} msdos_node_t;

static void wr16le(uint8_t *MB_NONNULL p, uint16_t v) {
    p[0] = (uint8_t)(v & 0xffU);
    p[1] = (uint8_t)((v >> 8) & 0xffU);
}
static void wr32le(uint8_t *MB_NONNULL p, uint32_t v) {
    p[0] = (uint8_t)(v & 0xffU);
    p[1] = (uint8_t)((v >> 8) & 0xffU);
    p[2] = (uint8_t)((v >> 16) & 0xffU);
    p[3] = (uint8_t)((v >> 24) & 0xffU);
}

static mb_errno_t msdos_flush_fat(msdos_mount_t *MB_NONNULL mm, mb_sleepable_t *MB_NONNULL ctx)
    MB_REQUIRES(ctx) {
    if (!mm->fat_dirty || mm->read_only) {
        return MB_OK;
    }
    for (uint8_t f = 0U; f < mm->bpb.num_fats; f++) {
        uint64_t off = ((uint64_t)mm->bpb.rsvd_sec_cnt + (uint64_t)f * mm->bpb.fat_sz_sec) *
                       mm->bpb.bytes_per_sec;
        mb_errno_t err = mb_geom_io(mm->prov, MB_BIO_WRITE, off, mm->fat, mm->fat_bytes, ctx);
        if (mb_is_err(err)) {
            return err;
        }
    }
    mm->fat_dirty = false;
    return mb_geom_io(mm->prov, MB_BIO_FLUSH, 0ULL, nullptr, 0U, ctx);
}

static uint32_t msdos_alloc_cluster(msdos_mount_t *MB_NONNULL mm, uint32_t prev_clus,
                                    mb_sleepable_t *MB_NONNULL ctx) MB_REQUIRES(ctx) {
    for (uint32_t c = 2U; c < mm->bpb.cluster_count + 2U; c++) {
        if (mb_msdos_fat_get(&mm->bpb, (mb_span_t){ mm->fat, mm->fat_bytes }, c) == 0U) {
            (void)mb_msdos_fat_set(&mm->bpb, mm->fat, mm->fat_bytes, c,
                                   mb_msdos_eoc_value(&mm->bpb));
            if (prev_clus >= 2U) {
                (void)mb_msdos_fat_set(&mm->bpb, mm->fat, mm->fat_bytes, prev_clus, c);
            }
            mm->fat_dirty = true;
            uint8_t *z = (uint8_t *)mb_kmalloc(mm->bpb.bytes_per_clus, 64U);
            if (z != nullptr) {
                memset(z, 0, mm->bpb.bytes_per_clus);
                (void)mb_geom_io(mm->prov, MB_BIO_WRITE, mb_msdos_clus_to_byte(&mm->bpb, c), z,
                                 mm->bpb.bytes_per_clus, ctx);
                mb_kfree(z, mm->bpb.bytes_per_clus, 64U);
            }
            return c;
        }
    }
    return 0U;
}

static mb_errno_t msdos_read_dir_stream(msdos_mount_t *MB_NONNULL mm, bool is_root_fixed,
                                        uint32_t first_clus, uint8_t *MB_NULLABLE *out_buf,
                                        size_t *out_len, mb_sleepable_t *MB_NONNULL ctx)
    MB_REQUIRES(ctx) {
    if (is_root_fixed) {
        size_t sz = (size_t)mm->bpb.root_dir_cnt * mm->bpb.bytes_per_sec;
        uint8_t *buf = (uint8_t *)mb_kmalloc(sz, 64U);
        if (buf == nullptr) {
            return MB_ENOMEM;
        }
        mb_errno_t err =
            mb_geom_io(mm->prov, MB_BIO_READ, (uint64_t)mm->bpb.root_dir_sec * mm->bpb.bytes_per_sec,
                       buf, sz, ctx);
        if (mb_is_err(err)) {
            mb_kfree(buf, sz, 64U);
            return err;
        }
        *out_buf = buf;
        *out_len = sz;
        return MB_OK;
    }

    /* Count clusters in directory chain (capped at 64 clusters). */
    uint32_t clus[64];
    size_t n = 0U;
    uint32_t c = first_clus;
    while (c >= 2U && !mb_msdos_is_eoc(&mm->bpb, c) && n < 64U) {
        clus[n++] = c;
        c = mb_msdos_fat_get(&mm->bpb, (mb_span_t){ mm->fat, mm->fat_bytes }, c);
    }
    if (n == 0U) {
        return MB_EIO;
    }
    size_t bpc = mm->bpb.bytes_per_clus;
    size_t sz = n * bpc;
    uint8_t *buf = (uint8_t *)mb_kmalloc(sz, 64U);
    if (buf == nullptr) {
        return MB_ENOMEM;
    }
    for (size_t i = 0U; i < n; i++) {
        mb_errno_t err = mb_geom_io(mm->prov, MB_BIO_READ, mb_msdos_clus_to_byte(&mm->bpb, clus[i]),
                                    buf + i * bpc, bpc, ctx);
        if (mb_is_err(err)) {
            mb_kfree(buf, sz, 64U);
            return err;
        }
    }
    *out_buf = buf;
    *out_len = sz;
    return MB_OK;
}

static mb_errno_t msdos_write_dir_entry(msdos_mount_t *MB_NONNULL mm, bool is_root_fixed,
                                        uint32_t first_clus, size_t entry_off,
                                        const uint8_t ent32[32], mb_sleepable_t *MB_NONNULL ctx)
    MB_REQUIRES(ctx) {
    uint64_t disk_off = 0ULL;
    if (is_root_fixed) {
        disk_off = (uint64_t)mm->bpb.root_dir_sec * mm->bpb.bytes_per_sec + entry_off;
    } else {
        size_t clus_idx = entry_off / mm->bpb.bytes_per_clus;
        size_t in_clus = entry_off % mm->bpb.bytes_per_clus;
        uint32_t c = first_clus;
        for (size_t i = 0U; i < clus_idx && c >= 2U && !mb_msdos_is_eoc(&mm->bpb, c); i++) {
            c = mb_msdos_fat_get(&mm->bpb, (mb_span_t){ mm->fat, mm->fat_bytes }, c);
        }
        if (c < 2U || mb_msdos_is_eoc(&mm->bpb, c)) {
            return MB_EIO;
        }
        disk_off = mb_msdos_clus_to_byte(&mm->bpb, c) + in_clus;
    }
    uint64_t sec_off = disk_off & ~511ULL;
    size_t in_sec = (size_t)(disk_off & 511ULL);
    uint8_t sec[512];
    mb_errno_t err = mb_geom_io(mm->prov, MB_BIO_READ, sec_off, sec, sizeof(sec), ctx);
    if (mb_is_err(err)) {
        return err;
    }
    memcpy(sec + in_sec, ent32, 32U);
    err = mb_geom_io(mm->prov, MB_BIO_WRITE, sec_off, sec, sizeof(sec), ctx);
    if (mb_is_ok(err)) {
        err = mb_geom_io(mm->prov, MB_BIO_FLUSH, 0ULL, nullptr, 0U, ctx);
    }
    return err;
}

static const mb_vops_t g_msdos_vops;

static mb_vnode_t *MB_NULLABLE make_msdos_vp(msdos_mount_t *MB_NONNULL mm,
                                             mb_vnode_t *MB_NULLABLE parent,
                                             const char *MB_NONNULL name, bool is_dir,
                                             bool is_root_fixed, uint32_t first_clus,
                                             uint32_t file_size, uint8_t attr,
                                             size_t entry_off) {
    msdos_node_t *mn = (msdos_node_t *)mb_kmalloc(sizeof(msdos_node_t), alignof(msdos_node_t));
    if (mn == nullptr) {
        return nullptr;
    }
    memset(mn, 0, sizeof(*mn));
    mn->mm = mm;
    mn->is_root_fixed = is_root_fixed;
    mn->first_clus = first_clus;
    mn->file_size = file_size;
    mn->attr = attr;
    mn->dir_entry_off = entry_off;
    if (parent != nullptr && parent->priv != nullptr) {
        msdos_node_t *pmn = (msdos_node_t *)parent->priv;
        mn->parent_clus = pmn->first_clus;
        mn->parent_is_root_fixed = pmn->is_root_fixed;
    }
    uint64_t ino = is_root_fixed ? 2ULL : (first_clus != 0U ? (uint64_t)first_clus : 100000ULL + entry_off);
    mb_vnode_t *vp = mb_vnode_alloc(mm->mnt, is_dir ? MB_VDIR : MB_VREG, ino, &g_msdos_vops, mn);
    if (vp == nullptr) {
        mb_kfree(mn, sizeof(msdos_node_t), alignof(msdos_node_t));
        return nullptr;
    }
    if (parent != nullptr) {
        mb_vnode_retain(parent);
        vp->parent = parent;
    }
    size_t nl = strnlen(name, sizeof(vp->name) - 1U);
    memcpy(vp->name, name, nl + 1U);
    return vp;
}

static mb_errno_t msdos_lookup(mb_vnode_t *MB_NONNULL dir, const char *MB_NONNULL name,
                               mb_vnode_t *MB_NULLABLE *MB_NONNULL out) {
    msdos_node_t *dmn = (msdos_node_t *)dir->priv;
    if (dmn == nullptr || dir->vtype != MB_VDIR) {
        return MB_ENOTDIR;
    }
    mb_sleepable_t ctx = {};
    mb_sleepable_acquire(&ctx);
    mb_sleeplock_lock(&dmn->mm->lock, &ctx);

    uint8_t *buf = nullptr;
    size_t len = 0U;
    mb_errno_t err = msdos_read_dir_stream(dmn->mm, dmn->is_root_fixed, dmn->first_clus, &buf, &len,
                                           &ctx);
    mb_sleeplock_unlock(&dmn->mm->lock);
    mb_sleepable_release(&ctx);
    if (mb_is_err(err) || buf == nullptr) {
        return mb_is_err(err) ? err : MB_EIO;
    }

    size_t off = 0U;
    mb_msdos_dirent_t de = {};
    err = MB_ENOENT;
    while (mb_is_ok(mb_msdos_dir_next((mb_span_t){ buf, len }, &off, &de))) {
        if (mb_msdos_name_eq_ci(de.name, name)) {
            bool is_dir = (de.attr & MB_FAT_ATTR_DIR) != 0U;
            mb_vnode_t *vp = make_msdos_vp(dmn->mm, dir, de.name, is_dir, false, de.first_clus,
                                           de.file_size, de.attr, de.entry_offset);
            err = (vp != nullptr) ? MB_OK : MB_ENOMEM;
            *out = vp;
            break;
        }
    }
    mb_kfree(buf, len, 64U);
    return err;
}

static mb_errno_t msdos_create(mb_vnode_t *MB_NONNULL dir, const char *MB_NONNULL name,
                               uint32_t mode, uint32_t uid, uint32_t gid,
                               mb_vnode_t *MB_NULLABLE *MB_NONNULL out) {
    (void)mode;
    (void)uid;
    (void)gid;
    msdos_node_t *dmn = (msdos_node_t *)dir->priv;
    if (dmn == nullptr || dmn->mm->read_only) {
        return MB_EROFS;
    }
    uint8_t sname[11];
    if (!mb_msdos_format_short_name(name, sname)) {
        return MB_EINVAL;
    }

    mb_sleepable_t ctx = {};
    mb_sleepable_acquire(&ctx);
    mb_sleeplock_lock(&dmn->mm->lock, &ctx);

    uint8_t *buf = nullptr;
    size_t len = 0U;
    mb_errno_t err = msdos_read_dir_stream(dmn->mm, dmn->is_root_fixed, dmn->first_clus, &buf, &len,
                                           &ctx);
    if (mb_is_err(err) || buf == nullptr) {
        mb_sleeplock_unlock(&dmn->mm->lock);
        mb_sleepable_release(&ctx);
        return mb_is_err(err) ? err : MB_EIO;
    }

    size_t free_off = SIZE_MAX;
    for (size_t off = 0U; off + 32U <= len; off += 32U) {
        if (buf[off] == 0x00U || buf[off] == 0xe5U) {
            free_off = off;
            break;
        }
    }
    mb_kfree(buf, len, 64U);
    if (free_off == SIZE_MAX) {
        mb_sleeplock_unlock(&dmn->mm->lock);
        mb_sleepable_release(&ctx);
        return MB_ENOSPC;
    }

    uint8_t ent[32];
    memset(ent, 0, sizeof(ent));
    memcpy(ent, sname, 11U);
    ent[11] = MB_FAT_ATTR_ARCHIVE;
    err = msdos_write_dir_entry(dmn->mm, dmn->is_root_fixed, dmn->first_clus, free_off, ent, &ctx);
    mb_sleeplock_unlock(&dmn->mm->lock);
    mb_sleepable_release(&ctx);
    if (mb_is_err(err)) {
        return err;
    }
    mb_nc_purge_entry(dir, name);
    mb_vnode_t *vp = make_msdos_vp(dmn->mm, dir, name, false, false, 0U, 0U, MB_FAT_ATTR_ARCHIVE,
                                   free_off);
    if (vp == nullptr) {
        return MB_ENOMEM;
    }
    *out = vp;
    return MB_OK;
}

static mb_errno_t msdos_read(mb_vnode_t *MB_NONNULL vp, uint64_t offset, void *MB_NONNULL buf,
                             size_t len, size_t *MB_NONNULL out_read,
                             mb_sleepable_t *MB_NONNULL ctx) MB_REQUIRES(ctx) {
    msdos_node_t *mn = (msdos_node_t *)vp->priv;
    if (mn == nullptr || vp->vtype != MB_VREG) {
        return MB_EISDIR;
    }
    mb_sleeplock_lock(&mn->mm->lock, ctx);
    if (offset >= mn->file_size) {
        mb_sleeplock_unlock(&mn->mm->lock);
        *out_read = 0U;
        return MB_OK;
    }
    size_t want = len;
    if ((uint64_t)want > mn->file_size - offset) {
        want = (size_t)(mn->file_size - offset);
    }
    uint32_t bpc = mn->mm->bpb.bytes_per_clus;
    uint8_t *cbuf = (uint8_t *)mb_kmalloc(bpc, 64U);
    if (cbuf == nullptr) {
        mb_sleeplock_unlock(&mn->mm->lock);
        return MB_ENOMEM;
    }

    uint32_t c = mn->first_clus;
    uint64_t skip = offset / bpc;
    for (uint64_t i = 0ULL; i < skip && c >= 2U && !mb_msdos_is_eoc(&mn->mm->bpb, c); i++) {
        c = mb_msdos_fat_get(&mn->mm->bpb, (mb_span_t){ mn->mm->fat, mn->mm->fat_bytes }, c);
    }

    size_t done = 0U;
    size_t in_c = (size_t)(offset % bpc);
    mb_errno_t err = MB_OK;
    while (done < want && c >= 2U && !mb_msdos_is_eoc(&mn->mm->bpb, c)) {
        err = mb_geom_io(mn->mm->prov, MB_BIO_READ, mb_msdos_clus_to_byte(&mn->mm->bpb, c), cbuf,
                         bpc, ctx);
        if (mb_is_err(err)) {
            break;
        }
        size_t chunk = bpc - in_c;
        if (chunk > want - done) {
            chunk = want - done;
        }
        memcpy((uint8_t *)buf + done, cbuf + in_c, chunk);
        done += chunk;
        in_c = 0U;
        c = mb_msdos_fat_get(&mn->mm->bpb, (mb_span_t){ mn->mm->fat, mn->mm->fat_bytes }, c);
    }
    mb_kfree(cbuf, bpc, 64U);
    mb_sleeplock_unlock(&mn->mm->lock);
    if (mb_is_ok(err)) {
        *out_read = done;
    }
    return err;
}

static mb_errno_t msdos_write(mb_vnode_t *MB_NONNULL vp, uint64_t offset, const void *MB_NONNULL buf,
                              size_t len, size_t *MB_NONNULL out_written,
                              mb_sleepable_t *MB_NONNULL ctx) MB_REQUIRES(ctx) {
    msdos_node_t *mn = (msdos_node_t *)vp->priv;
    if (mn == nullptr || vp->vtype != MB_VREG) {
        return MB_EISDIR;
    }
    if (mn->mm->read_only) {
        return MB_EROFS;
    }
    mb_sleeplock_lock(&mn->mm->lock, ctx);

    uint32_t bpc = mn->mm->bpb.bytes_per_clus;
    uint8_t *cbuf = (uint8_t *)mb_kmalloc(bpc, 64U);
    if (cbuf == nullptr) {
        mb_sleeplock_unlock(&mn->mm->lock);
        return MB_ENOMEM;
    }

    size_t done = 0U;
    mb_errno_t err = MB_OK;
    while (done < len) {
        uint64_t pos = offset + done;
        uint64_t target_idx = pos / bpc;
        size_t in_c = (size_t)(pos % bpc);
        size_t chunk = bpc - in_c;
        if (chunk > len - done) {
            chunk = len - done;
        }

        if (mn->first_clus < 2U) {
            uint32_t nc = msdos_alloc_cluster(mn->mm, 0U, ctx);
            if (nc == 0U) {
                err = MB_ENOSPC;
                break;
            }
            mn->first_clus = nc;
        }
        uint32_t c = mn->first_clus;
        for (uint64_t i = 0ULL; i < target_idx; i++) {
            uint32_t nxt =
                mb_msdos_fat_get(&mn->mm->bpb, (mb_span_t){ mn->mm->fat, mn->mm->fat_bytes }, c);
            if (nxt < 2U || mb_msdos_is_eoc(&mn->mm->bpb, nxt)) {
                nxt = msdos_alloc_cluster(mn->mm, c, ctx);
                if (nxt == 0U) {
                    err = MB_ENOSPC;
                    break;
                }
            }
            c = nxt;
        }
        if (mb_is_err(err)) {
            break;
        }
        uint64_t clus_off = mb_msdos_clus_to_byte(&mn->mm->bpb, c);
        if (chunk < bpc) {
            err = mb_geom_io(mn->mm->prov, MB_BIO_READ, clus_off, cbuf, bpc, ctx);
            if (mb_is_err(err)) {
                break;
            }
        }
        memcpy(cbuf + in_c, (const uint8_t *)buf + done, chunk);
        err = mb_geom_io(mn->mm->prov, MB_BIO_WRITE, clus_off, cbuf, bpc, ctx);
        if (mb_is_err(err)) {
            break;
        }
        done += chunk;
    }
    mb_kfree(cbuf, bpc, 64U);

    if (mb_is_ok(err)) {
        if (offset + done > mn->file_size) {
            mn->file_size = (uint32_t)(offset + done);
        }
        err = msdos_flush_fat(mn->mm, ctx);
        if (mb_is_ok(err)) {
            uint8_t sname[11];
            uint8_t ent[32];
            memset(ent, 0, sizeof(ent));
            if (mb_msdos_format_short_name(vp->name, sname)) {
                memcpy(ent, sname, 11U);
                ent[11] = mn->attr;
                wr16le(ent + 20U, (uint16_t)(mn->first_clus >> 16));
                wr16le(ent + 26U, (uint16_t)(mn->first_clus & 0xffffU));
                wr32le(ent + 28U, mn->file_size);
                err = msdos_write_dir_entry(mn->mm, mn->parent_is_root_fixed, mn->parent_clus,
                                            mn->dir_entry_off, ent, ctx);
            }
        }
    }
    mb_sleeplock_unlock(&mn->mm->lock);
    if (mb_is_ok(err)) {
        *out_written = done;
    }
    return err;
}

static mb_errno_t msdos_getattr(mb_vnode_t *MB_NONNULL vp, mb_vattr_t *MB_NONNULL out) {
    msdos_node_t *mn = (msdos_node_t *)vp->priv;
    memset(out, 0, sizeof(*out));
    out->vtype = vp->vtype;
    out->mode = (vp->vtype == MB_VDIR) ? 0755U : 0644U;
    out->ino = vp->ino;
    out->nlink = (vp->vtype == MB_VDIR) ? 2ULL : 1ULL;
    out->size = (mn != nullptr) ? mn->file_size : 0ULL;
    out->dev = vp->mount->fsid;
    return MB_OK;
}

static mb_errno_t msdos_readdir(mb_vnode_t *MB_NONNULL dir, uint64_t index,
                                mb_dirent_info_t *MB_NONNULL out, bool *MB_NONNULL out_eof) {
    msdos_node_t *dmn = (msdos_node_t *)dir->priv;
    if (dmn == nullptr || dir->vtype != MB_VDIR) {
        return MB_ENOTDIR;
    }
    mb_sleepable_t ctx = {};
    mb_sleepable_acquire(&ctx);
    mb_sleeplock_lock(&dmn->mm->lock, &ctx);
    uint8_t *buf = nullptr;
    size_t len = 0U;
    mb_errno_t err = msdos_read_dir_stream(dmn->mm, dmn->is_root_fixed, dmn->first_clus, &buf, &len,
                                           &ctx);
    mb_sleeplock_unlock(&dmn->mm->lock);
    mb_sleepable_release(&ctx);
    if (mb_is_err(err) || buf == nullptr) {
        return mb_is_err(err) ? err : MB_EIO;
    }

    size_t off = 0U;
    uint64_t seen = 0U;
    mb_msdos_dirent_t de = {};
    *out_eof = true;
    while (mb_is_ok(mb_msdos_dir_next((mb_span_t){ buf, len }, &off, &de))) {
        if (seen == index) {
            memset(out, 0, sizeof(*out));
            out->ino = de.first_clus != 0U ? de.first_clus : (100000ULL + de.entry_offset);
            out->vtype = (de.attr & MB_FAT_ATTR_DIR) != 0U ? MB_VDIR : MB_VREG;
            size_t nl = strnlen(de.name, sizeof(out->name) - 1U);
            memcpy(out->name, de.name, nl + 1U);
            *out_eof = false;
            break;
        }
        seen++;
    }
    mb_kfree(buf, len, 64U);
    return MB_OK;
}

static void msdos_reclaim(mb_vnode_t *MB_NONNULL vp) {
    if (vp->priv != nullptr) {
        mb_kfree(vp->priv, sizeof(msdos_node_t), alignof(msdos_node_t));
        vp->priv = nullptr;
    }
    if (vp->parent != nullptr && vp->parent != vp) {
        mb_vnode_release(vp->parent);
        vp->parent = nullptr;
    }
}

static const mb_vops_t g_msdos_vops = {
    .lookup = msdos_lookup,
    .create = msdos_create,
    .read = msdos_read,
    .write = msdos_write,
    .getattr = msdos_getattr,
    .readdir = msdos_readdir,
    .reclaim = msdos_reclaim,
};

static mb_errno_t msdos_sync_mnt(mb_mount_t *MB_NONNULL mnt, mb_sleepable_t *MB_NONNULL ctx)
    MB_REQUIRES(ctx) {
    msdos_mount_t *mm = (msdos_mount_t *)mnt->priv;
    if (mm == nullptr) {
        return MB_OK;
    }
    mb_sleeplock_lock(&mm->lock, ctx);
    mb_errno_t err = msdos_flush_fat(mm, ctx);
    mb_sleeplock_unlock(&mm->lock);
    return err;
}

static mb_errno_t msdos_unmount_mnt(mb_mount_t *MB_NONNULL mnt, bool force,
                                    mb_sleepable_t *MB_NONNULL ctx) MB_REQUIRES(ctx) {
    (void)force;
    msdos_mount_t *mm = (msdos_mount_t *)mnt->priv;
    if (mm == nullptr) {
        return MB_OK;
    }
    mb_sleeplock_lock(&mm->lock, ctx);
    (void)msdos_flush_fat(mm, ctx);
    mb_sleeplock_unlock(&mm->lock);
    mb_kfree(mm->fat, mm->fat_bytes, 64U);
    mb_kfree(mm, sizeof(msdos_mount_t), alignof(msdos_mount_t));
    mnt->priv = nullptr;
    return MB_OK;
}

mb_errno_t mb_msdos_mount(mb_geom_provider_t *MB_NONNULL prov, mb_vnode_t *MB_NULLABLE covered,
                          const char *MB_NONNULL mountpoint, bool read_only,
                          mb_mount_t *MB_NULLABLE *MB_NONNULL out_mnt) {
    mb_sleepable_t ctx = {};
    mb_sleepable_acquire(&ctx);

    uint8_t boot[512];
    mb_errno_t err = mb_geom_io(prov, MB_BIO_READ, 0ULL, boot, sizeof(boot), &ctx);
    if (mb_is_err(err)) {
        mb_sleepable_release(&ctx);
        return err;
    }

    mb_msdos_bpb_t bpb = {};
    err = mb_msdos_parse_bpb((mb_span_t){ boot, sizeof(boot) }, &bpb);
    if (mb_is_err(err)) {
        mb_sleepable_release(&ctx);
        return err;
    }

    size_t fat_bytes = (size_t)bpb.fat_sz_sec * bpb.bytes_per_sec;
    if (fat_bytes == 0U || fat_bytes > 16U * 1024U * 1024U) {
        mb_sleepable_release(&ctx);
        return MB_EINVAL;
    }
    uint8_t *fat = (uint8_t *)mb_kmalloc(fat_bytes, 64U);
    if (fat == nullptr) {
        mb_sleepable_release(&ctx);
        return MB_ENOMEM;
    }
    err = mb_geom_io(prov, MB_BIO_READ, (uint64_t)bpb.rsvd_sec_cnt * bpb.bytes_per_sec, fat,
                     fat_bytes, &ctx);
    mb_sleepable_release(&ctx);
    if (mb_is_err(err)) {
        mb_kfree(fat, fat_bytes, 64U);
        return err;
    }

    msdos_mount_t *mm = (msdos_mount_t *)mb_kmalloc(sizeof(msdos_mount_t), alignof(msdos_mount_t));
    mb_mount_t *mnt = (mb_mount_t *)mb_kmalloc(sizeof(mb_mount_t), alignof(mb_mount_t));
    if (mm == nullptr || mnt == nullptr) {
        if (mm != nullptr) {
            mb_kfree(mm, sizeof(msdos_mount_t), alignof(msdos_mount_t));
        }
        if (mnt != nullptr) {
            mb_kfree(mnt, sizeof(mb_mount_t), alignof(mb_mount_t));
        }
        mb_kfree(fat, fat_bytes, 64U);
        return MB_ENOMEM;
    }
    memset(mm, 0, sizeof(*mm));
    memset(mnt, 0, sizeof(*mnt));
    mm->mnt = mnt;
    mm->prov = prov;
    mm->bpb = bpb;
    mm->fat = fat;
    mm->fat_bytes = fat_bytes;
    mm->read_only = read_only || prov->read_only;
    mb_sleeplock_init(&mm->lock, "msdos_mnt", 3U);

    memcpy(mnt->fstype, "msdosfs", 8U);
    size_t mpl = strnlen(mountpoint, sizeof(mnt->mountpoint) - 1U);
    memcpy(mnt->mountpoint, mountpoint, mpl);
    mnt->fsid = 4ULL;
    mnt->read_only = mm->read_only;
    mnt->priv = mm;
    mnt->sync = msdos_sync_mnt;
    mnt->unmount = msdos_unmount_mnt;

    bool is_fixed = (bpb.type != MB_FAT_32);
    mb_vnode_t *root = make_msdos_vp(mm, nullptr, "", true, is_fixed, is_fixed ? 0U : bpb.root_clus,
                                     0U, MB_FAT_ATTR_DIR, 0U);
    if (root == nullptr) {
        mb_kfree(fat, fat_bytes, 64U);
        mb_kfree(mm, sizeof(msdos_mount_t), alignof(msdos_mount_t));
        mb_kfree(mnt, sizeof(mb_mount_t), alignof(mb_mount_t));
        return MB_ENOMEM;
    }
    mnt->root = root;

    if (covered != nullptr) {
        mb_vnode_retain(covered);
        mnt->covered = covered;
        mb_vfs_register_mount(covered, mnt);
    }
    mb_logf("  msdosfs: mounted %s on %s (FAT%u, %u clusters)\n", prov->name, mountpoint,
            (unsigned int)bpb.type, (unsigned int)bpb.cluster_count);
    *out_mnt = mnt;
    return MB_OK;
}
