/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026, James R Kane */
/*
 * Native C23 loadable filesystem module (mb_sample_fs.ko, fstype = "mbfs").
 * Implements an in-memory directory & regular-file filesystem mountable via
 * stock FreeBSD `mount -t mbfs mbfs <dir>`, rejecting normal kldunload while
 * mounted (EBUSY) and cleanly surviving forced `kldunload -f` under active
 * multi-threaded load via lease-gated vnode revocation. Zero raw-boundary lines.
 */

#include <core/kld.h>
#include <core/lease.h>
#include <core/mem.h>
#include <mb/log.h>
#include <mb/mem.h>
#include <mb/sync.h>
#include <mb_module_abi.h>
#include <services/vfs.h>

constexpr size_t MBFS_MAX_NODES = 64U;
constexpr size_t MBFS_MAX_FILE_BYTES = 4096U;

typedef struct {
    bool used;
    bool is_dir;
    uint64_t ino;
    uint64_t parent_ino;
    uint32_t mode;
    uint32_t uid;
    uint32_t gid;
    char name[48];
    size_t size;
    uint8_t *MB_NULLABLE data;
} mbfs_node_t;

typedef struct {
    mb_spinlock_t lock;
    uint64_t next_ino MB_GUARDED_BY(lock);
    uint64_t io_ops MB_GUARDED_BY(lock);
    mbfs_node_t nodes[MBFS_MAX_NODES] MB_GUARDED_BY(lock);
} mbfs_sb_t;

static const mb_vops_t g_mbfs_vops;

static int find_node_idx_locked(const mbfs_sb_t *MB_NONNULL sb, uint64_t ino)
    MB_REQUIRES(sb->lock) {
    for (size_t i = 0U; i < MBFS_MAX_NODES; i++) {
        if (sb->nodes[i].used && sb->nodes[i].ino == ino) {
            return (int)i;
        }
    }
    return -1;
}

static mb_errno_t mbfs_lookup(mb_vnode_t *MB_NONNULL dir, const char *MB_NONNULL name,
                              mb_vnode_t *MB_NULLABLE *MB_NONNULL out) {
    mbfs_sb_t *sb = (mbfs_sb_t *)dir->mount->priv;
    if (sb == nullptr || dir->vtype != MB_VDIR) {
        return MB_ENOTDIR;
    }
    uint64_t found_ino = 0ULL;
    enum mb_vtype found_vt = MB_VREG;
    mb_spin_lock(&sb->lock);
    for (size_t i = 0U; i < MBFS_MAX_NODES; i++) {
        if (sb->nodes[i].used && sb->nodes[i].parent_ino == dir->ino &&
            strcmp(sb->nodes[i].name, name) == 0) {
            found_ino = sb->nodes[i].ino;
            found_vt = sb->nodes[i].is_dir ? MB_VDIR : MB_VREG;
            break;
        }
    }
    mb_spin_unlock(&sb->lock);
    if (found_ino == 0ULL) {
        return MB_ENOENT;
    }
    mb_vnode_t *vp = mb_vnode_alloc(dir->mount, found_vt, found_ino, &g_mbfs_vops, nullptr);
    if (vp == nullptr) {
        return MB_ENOMEM;
    }
    mb_vnode_retain(dir);
    vp->parent = dir;
    size_t nl = strnlen(name, sizeof(vp->name) - 1U);
    memcpy(vp->name, name, nl + 1U);
    *out = vp;
    return MB_OK;
}

static mb_errno_t mbfs_create_common(mb_vnode_t *MB_NONNULL dir, const char *MB_NONNULL name,
                                     bool is_dir, uint32_t mode, uint32_t uid, uint32_t gid,
                                     mb_vnode_t *MB_NULLABLE *MB_NONNULL out) {
    mbfs_sb_t *sb = (mbfs_sb_t *)dir->mount->priv;
    if (sb == nullptr || dir->vtype != MB_VDIR) {
        return MB_ENOTDIR;
    }
    uint8_t *buf = is_dir ? nullptr : (uint8_t *)mb_kmalloc(MBFS_MAX_FILE_BYTES, 64U);
    if (!is_dir && buf == nullptr) {
        return MB_ENOMEM;
    }
    if (buf != nullptr) {
        memset(buf, 0, MBFS_MAX_FILE_BYTES);
    }

    uint64_t new_ino = 0ULL;
    mb_spin_lock(&sb->lock);
    for (size_t i = 0U; i < MBFS_MAX_NODES; i++) {
        if (sb->nodes[i].used && sb->nodes[i].parent_ino == dir->ino &&
            strcmp(sb->nodes[i].name, name) == 0) {
            mb_spin_unlock(&sb->lock);
            if (buf != nullptr) {
                mb_kfree(buf, MBFS_MAX_FILE_BYTES, 64U);
            }
            return MB_EEXIST;
        }
    }
    for (size_t i = 0U; i < MBFS_MAX_NODES; i++) {
        if (!sb->nodes[i].used) {
            new_ino = sb->next_ino++;
            sb->nodes[i].used = true;
            sb->nodes[i].is_dir = is_dir;
            sb->nodes[i].ino = new_ino;
            sb->nodes[i].parent_ino = dir->ino;
            sb->nodes[i].mode = mode & 07777U;
            sb->nodes[i].uid = uid;
            sb->nodes[i].gid = gid;
            size_t nl = strnlen(name, sizeof(sb->nodes[i].name) - 1U);
            memcpy(sb->nodes[i].name, name, nl);
            sb->nodes[i].name[nl] = '\0';
            sb->nodes[i].size = 0U;
            sb->nodes[i].data = buf;
            break;
        }
    }
    mb_spin_unlock(&sb->lock);

    if (new_ino == 0ULL) {
        if (buf != nullptr) {
            mb_kfree(buf, MBFS_MAX_FILE_BYTES, 64U);
        }
        return MB_ENOSPC;
    }
    mb_vnode_t *vp =
        mb_vnode_alloc(dir->mount, is_dir ? MB_VDIR : MB_VREG, new_ino, &g_mbfs_vops, nullptr);
    if (vp == nullptr) {
        return MB_ENOMEM;
    }
    mb_vnode_retain(dir);
    vp->parent = dir;
    size_t nl = strnlen(name, sizeof(vp->name) - 1U);
    memcpy(vp->name, name, nl + 1U);
    *out = vp;
    return MB_OK;
}

static mb_errno_t mbfs_create(mb_vnode_t *MB_NONNULL dir, const char *MB_NONNULL name,
                              uint32_t mode, uint32_t uid, uint32_t gid,
                              mb_vnode_t *MB_NULLABLE *MB_NONNULL out) {
    return mbfs_create_common(dir, name, false, mode, uid, gid, out);
}

static mb_errno_t mbfs_mkdir(mb_vnode_t *MB_NONNULL dir, const char *MB_NONNULL name, uint32_t mode,
                             uint32_t uid, uint32_t gid, mb_vnode_t *MB_NULLABLE *MB_NONNULL out) {
    return mbfs_create_common(dir, name, true, mode, uid, gid, out);
}

static mb_errno_t mbfs_unlink(mb_vnode_t *MB_NONNULL dir, const char *MB_NONNULL name) {
    mbfs_sb_t *sb = (mbfs_sb_t *)dir->mount->priv;
    if (sb == nullptr) {
        return MB_ENXIO;
    }
    uint8_t *to_free = nullptr;
    mb_errno_t err = MB_ENOENT;
    mb_spin_lock(&sb->lock);
    for (size_t i = 0U; i < MBFS_MAX_NODES; i++) {
        if (sb->nodes[i].used && sb->nodes[i].parent_ino == dir->ino &&
            strcmp(sb->nodes[i].name, name) == 0) {
            if (sb->nodes[i].is_dir) {
                err = MB_EISDIR;
                break;
            }
            to_free = sb->nodes[i].data;
            sb->nodes[i].data = nullptr;
            sb->nodes[i].used = false;
            err = MB_OK;
            break;
        }
    }
    mb_spin_unlock(&sb->lock);
    if (to_free != nullptr) {
        mb_kfree(to_free, MBFS_MAX_FILE_BYTES, 64U);
    }
    return err;
}

static mb_errno_t mbfs_rmdir(mb_vnode_t *MB_NONNULL dir, const char *MB_NONNULL name) {
    mbfs_sb_t *sb = (mbfs_sb_t *)dir->mount->priv;
    if (sb == nullptr) {
        return MB_ENXIO;
    }
    mb_errno_t err = MB_ENOENT;
    mb_spin_lock(&sb->lock);
    for (size_t i = 0U; i < MBFS_MAX_NODES; i++) {
        if (sb->nodes[i].used && sb->nodes[i].parent_ino == dir->ino &&
            strcmp(sb->nodes[i].name, name) == 0) {
            if (!sb->nodes[i].is_dir) {
                err = MB_ENOTDIR;
                break;
            }
            uint64_t target_ino = sb->nodes[i].ino;
            bool empty = true;
            for (size_t j = 0U; j < MBFS_MAX_NODES; j++) {
                if (sb->nodes[j].used && sb->nodes[j].parent_ino == target_ino) {
                    empty = false;
                    break;
                }
            }
            if (!empty) {
                err = MB_ENOTEMPTY;
                break;
            }
            sb->nodes[i].used = false;
            err = MB_OK;
            break;
        }
    }
    mb_spin_unlock(&sb->lock);
    return err;
}

static mb_errno_t mbfs_read(mb_vnode_t *MB_NONNULL vp, uint64_t offset, void *MB_NONNULL buf,
                            size_t len, size_t *MB_NONNULL out_read,
                            mb_sleepable_t *MB_NONNULL ctx) {
    (void)ctx;
    mbfs_sb_t *sb = (mbfs_sb_t *)vp->mount->priv;
    if (sb == nullptr) {
        return MB_ENXIO;
    }
    mb_spin_lock(&sb->lock);
    sb->io_ops++;
    int idx = find_node_idx_locked(sb, vp->ino);
    if (idx < 0 || sb->nodes[idx].is_dir || sb->nodes[idx].data == nullptr) {
        bool is_d = (idx >= 0 && sb->nodes[idx].is_dir);
        mb_spin_unlock(&sb->lock);
        return is_d ? MB_EISDIR : MB_ENOENT;
    }
    size_t fsz = sb->nodes[idx].size;
    size_t n = 0U;
    if (offset < fsz) {
        size_t avail = fsz - (size_t)offset;
        n = (avail < len) ? avail : len;
        if (n > 0U) {
            memcpy(buf, sb->nodes[idx].data + offset, n);
        }
    }
    mb_spin_unlock(&sb->lock);
    *out_read = n;
    return MB_OK;
}

static mb_errno_t mbfs_write(mb_vnode_t *MB_NONNULL vp, uint64_t offset, const void *MB_NONNULL buf,
                             size_t len, size_t *MB_NONNULL out_written,
                             mb_sleepable_t *MB_NONNULL ctx) {
    (void)ctx;
    mbfs_sb_t *sb = (mbfs_sb_t *)vp->mount->priv;
    if (sb == nullptr) {
        return MB_ENXIO;
    }
    if (offset >= MBFS_MAX_FILE_BYTES) {
        return MB_ENOSPC;
    }
    size_t avail = MBFS_MAX_FILE_BYTES - (size_t)offset;
    size_t n = (len < avail) ? len : avail;
    mb_spin_lock(&sb->lock);
    sb->io_ops++;
    int idx = find_node_idx_locked(sb, vp->ino);
    if (idx < 0 || sb->nodes[idx].is_dir || sb->nodes[idx].data == nullptr) {
        mb_spin_unlock(&sb->lock);
        return MB_ENOENT;
    }
    if (n > 0U) {
        memcpy(sb->nodes[idx].data + offset, buf, n);
        if (offset + n > sb->nodes[idx].size) {
            sb->nodes[idx].size = (size_t)offset + n;
        }
    }
    mb_spin_unlock(&sb->lock);
    *out_written = n;
    return MB_OK;
}

static mb_errno_t mbfs_truncate(mb_vnode_t *MB_NONNULL vp, uint64_t new_size) {
    mbfs_sb_t *sb = (mbfs_sb_t *)vp->mount->priv;
    if (sb == nullptr) {
        return MB_ENXIO;
    }
    if (new_size > MBFS_MAX_FILE_BYTES) {
        return MB_EFBIG;
    }
    mb_spin_lock(&sb->lock);
    int idx = find_node_idx_locked(sb, vp->ino);
    if (idx >= 0 && !sb->nodes[idx].is_dir) {
        sb->nodes[idx].size = (size_t)new_size;
    }
    mb_spin_unlock(&sb->lock);
    return MB_OK;
}

static mb_errno_t mbfs_getattr(mb_vnode_t *MB_NONNULL vp, mb_vattr_t *MB_NONNULL out) {
    memset(out, 0, sizeof(*out));
    mbfs_sb_t *sb = (mbfs_sb_t *)vp->mount->priv;
    if (sb == nullptr) {
        return MB_ENXIO;
    }
    mb_spin_lock(&sb->lock);
    int idx = find_node_idx_locked(sb, vp->ino);
    if (idx < 0) {
        mb_spin_unlock(&sb->lock);
        return MB_ENOENT;
    }
    out->vtype = sb->nodes[idx].is_dir ? MB_VDIR : MB_VREG;
    out->mode = sb->nodes[idx].mode;
    out->uid = sb->nodes[idx].uid;
    out->gid = sb->nodes[idx].gid;
    out->ino = sb->nodes[idx].ino;
    out->nlink = sb->nodes[idx].is_dir ? 2ULL : 1ULL;
    out->size = sb->nodes[idx].size;
    out->dev = vp->mount->fsid;
    mb_spin_unlock(&sb->lock);
    return MB_OK;
}

static mb_errno_t mbfs_readdir(mb_vnode_t *MB_NONNULL dir, uint64_t index,
                               mb_dirent_info_t *MB_NONNULL out, bool *MB_NONNULL out_eof) {
    memset(out, 0, sizeof(*out));
    *out_eof = false;
    if (index == 0ULL) {
        out->ino = dir->ino;
        out->vtype = MB_VDIR;
        memcpy(out->name, ".", 2U);
        return MB_OK;
    }
    if (index == 1ULL) {
        out->ino = (dir->parent != nullptr) ? dir->parent->ino : dir->ino;
        out->vtype = MB_VDIR;
        memcpy(out->name, "..", 3U);
        return MB_OK;
    }
    mbfs_sb_t *sb = (mbfs_sb_t *)dir->mount->priv;
    if (sb == nullptr) {
        *out_eof = true;
        return MB_ENXIO;
    }
    uint64_t target = index - 2ULL;
    uint64_t seen = 0ULL;
    mb_spin_lock(&sb->lock);
    for (size_t i = 0U; i < MBFS_MAX_NODES; i++) {
        if (!sb->nodes[i].used || sb->nodes[i].ino == dir->ino ||
            sb->nodes[i].parent_ino != dir->ino) {
            continue;
        }
        if (seen == target) {
            out->ino = sb->nodes[i].ino;
            out->vtype = sb->nodes[i].is_dir ? MB_VDIR : MB_VREG;
            size_t nl = strnlen(sb->nodes[i].name, sizeof(out->name) - 1U);
            memcpy(out->name, sb->nodes[i].name, nl + 1U);
            mb_spin_unlock(&sb->lock);
            return MB_OK;
        }
        seen++;
    }
    mb_spin_unlock(&sb->lock);
    *out_eof = true;
    return MB_OK;
}

static void mbfs_reclaim(mb_vnode_t *MB_NONNULL vp) {
    if (vp->parent != nullptr && vp->parent != vp) {
        mb_vnode_release(vp->parent);
        vp->parent = nullptr;
    }
}

static const mb_vops_t g_mbfs_vops = {
    .lookup = mbfs_lookup,
    .create = mbfs_create,
    .mkdir = mbfs_mkdir,
    .unlink = mbfs_unlink,
    .rmdir = mbfs_rmdir,
    .read = mbfs_read,
    .write = mbfs_write,
    .truncate = mbfs_truncate,
    .getattr = mbfs_getattr,
    .readdir = mbfs_readdir,
    .reclaim = mbfs_reclaim,
};

static mb_errno_t mbfs_unmount(mb_mount_t *MB_NONNULL mnt, bool force,
                               mb_sleepable_t *MB_NONNULL ctx) {
    (void)force;
    (void)ctx;
    mbfs_sb_t *sb = (mbfs_sb_t *)mnt->priv;
    mnt->priv = nullptr;
    if (sb != nullptr) {
        mb_spin_lock(&sb->lock);
        uint64_t ops = sb->io_ops;
        for (size_t i = 0U; i < MBFS_MAX_NODES; i++) {
            if (sb->nodes[i].data != nullptr) {
                uint8_t *d = sb->nodes[i].data;
                sb->nodes[i].data = nullptr;
                mb_kfree(d, MBFS_MAX_FILE_BYTES, 64U);
            }
            sb->nodes[i].used = false;
        }
        mb_spin_unlock(&sb->lock);
        mb_logf("  mbfs: unmounted '%s' (total_ops=%llu)\n", mnt->mountpoint,
                (unsigned long long)ops);
        mb_kfree(sb, sizeof(*sb), alignof(mbfs_sb_t));
    }
    return MB_OK;
}

static mb_errno_t mbfs_statfs(mb_mount_t *MB_NONNULL mnt, uint64_t *MB_NONNULL bsize,
                              uint64_t *MB_NONNULL blocks, uint64_t *MB_NONNULL bfree,
                              uint64_t *MB_NONNULL files, uint64_t *MB_NONNULL ffree) {
    mbfs_sb_t *sb = (mbfs_sb_t *)mnt->priv;
    uint64_t used = 0ULL;
    if (sb != nullptr) {
        mb_spin_lock(&sb->lock);
        for (size_t i = 0U; i < MBFS_MAX_NODES; i++) {
            if (sb->nodes[i].used) {
                used++;
            }
        }
        mb_spin_unlock(&sb->lock);
    }
    *bsize = 4096ULL;
    *blocks = MBFS_MAX_NODES;
    *bfree = (used < MBFS_MAX_NODES) ? (MBFS_MAX_NODES - used) : 0ULL;
    *files = MBFS_MAX_NODES;
    *ffree = *bfree;
    return MB_OK;
}

static atomic_uint_least64_t g_mbfs_fsid = 0x6d6266730001ULL;

static mb_errno_t mbfs_mount(const char *MB_NONNULL from, mb_vnode_t *MB_NONNULL covered,
                             const char *MB_NONNULL mountpoint, bool read_only,
                             mb_lease_t *MB_NONNULL mod_lease,
                             mb_mount_t *MB_NULLABLE *MB_NONNULL out_mnt) {
    (void)from;
    mb_mount_t *mnt = (mb_mount_t *)mb_kmalloc(sizeof(*mnt), alignof(mb_mount_t));
    mbfs_sb_t *sb = (mbfs_sb_t *)mb_kmalloc(sizeof(*sb), alignof(mbfs_sb_t));
    if (mnt == nullptr || sb == nullptr) {
        if (mnt != nullptr) {
            mb_kfree(mnt, sizeof(*mnt), alignof(mb_mount_t));
        }
        if (sb != nullptr) {
            mb_kfree(sb, sizeof(*sb), alignof(mbfs_sb_t));
        }
        return MB_ENOMEM;
    }
    memset(mnt, 0, sizeof(*mnt));
    memset(sb, 0, sizeof(*sb));
    mb_spin_init_rank(&sb->lock, MB_RANK_VFS);
    mb_spin_lock(&sb->lock);
    sb->next_ino = 2ULL;
    sb->nodes[0].used = true;
    sb->nodes[0].is_dir = true;
    sb->nodes[0].ino = 1ULL;
    sb->nodes[0].parent_ino = 1ULL;
    sb->nodes[0].mode = 0755U;
    sb->nodes[0].name[0] = '/';
    mb_spin_unlock(&sb->lock);

    memcpy(mnt->fstype, "mbfs", 5U);
    size_t mplen = strnlen(mountpoint, sizeof(mnt->mountpoint) - 1U);
    memcpy(mnt->mountpoint, mountpoint, mplen);
    mnt->fsid = atomic_fetch_add_explicit(&g_mbfs_fsid, 1ULL, memory_order_relaxed);
    mnt->read_only = read_only;
    mnt->priv = sb;
    mnt->unmount = mbfs_unmount;
    mnt->statfs = mbfs_statfs;
    mb_mount_init_dynamic(mnt, mod_lease);

    mb_vnode_retain(covered);
    mnt->covered = covered;
    mb_vnode_t *root = mb_vnode_alloc(mnt, MB_VDIR, 1ULL, &g_mbfs_vops, nullptr);
    if (root == nullptr) {
        mb_vnode_release(covered);
        mb_kfree(sb, sizeof(*sb), alignof(mbfs_sb_t));
        mb_kfree(mnt, sizeof(*mnt), alignof(mb_mount_t));
        return MB_ENOMEM;
    }
    mnt->root = root;
    mb_vfs_register_mount(covered, mnt);
    *out_mnt = mnt;
    mb_logf("  mbfs: mounted at '%s'\n", mountpoint);
    return MB_OK;
}

static const mb_fs_ops_t g_mbfs_fs_ops = {
    .fstype = "mbfs",
    .mount = mbfs_mount,
};

static mb_errno_t mbfs_mod_attach(mb_lease_t *MB_NONNULL lease,
                                  void *MB_NULLABLE *MB_NONNULL out_priv) {
    (void)lease;
    *out_priv = nullptr;
    mb_logf("  mb_sample_fs: registered filesystem 'mbfs'\n");
    return MB_OK;
}

static void mbfs_mod_detach(mb_lease_t *MB_NONNULL lease, void *MB_NULLABLE priv) {
    (void)lease;
    (void)priv;
    mb_logf("  mb_sample_fs: detached filesystem 'mbfs'\n");
}

static const mb_module_ops_t g_mbfs_mod_ops = {
    .attach = mbfs_mod_attach,
    .quiesce = nullptr,
    .detach = mbfs_mod_detach,
};

MB_MODULE_DEFINE("mb_sample_fs", 1U, MB_MOD_FS, &g_mbfs_mod_ops, &g_mbfs_fs_ops, .dep_count = 0U);
