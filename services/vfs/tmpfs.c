/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026, James R Kane */
/*
 * In-memory filesystem (tmpfs): regular files backed by mb_vm_object_t,
 * directories, hardlinks (shared inode), symlinks, and POSIX tar unpacking
 * via lib/archive (docs/lld/vnode-layer.md). Zero raw-boundary lines.
 */

#include <core/mem.h>
#include <core/vm.h>
#include <lib/archive.h>
#include <mb/list.h>
#include <mb/mem.h>
#include <services/vfs.h>

typedef struct tmpfs_node tmpfs_node_t;

typedef struct tmpfs_dirent {
    mb_list_t link;
    char name[128];
    tmpfs_node_t *MB_NONNULL node;
} tmpfs_dirent_t;

struct tmpfs_node {
    mb_refcount_t refs;
    enum mb_vtype vtype;
    uint64_t ino;
    uint32_t mode;
    uint32_t uid;
    uint32_t gid;
    uint64_t nlink;
    uint64_t size;
    mb_spinlock_t lock;
    mb_vm_object_t *MB_NULLABLE vmobj; /* for MB_VREG */
    mb_list_t children;                /* for MB_VDIR (tmpfs_dirent_t) */
    char *MB_NULLABLE sym_target;      /* for MB_VLNK */
    size_t sym_len;
};

typedef struct {
    atomic_uint_least64_t next_ino;
    mb_mount_t *MB_NONNULL mnt;
} tmpfs_mount_t;

static const mb_vops_t g_tmpfs_vops;

static tmpfs_node_t *MB_NULLABLE tmpfs_node_alloc(tmpfs_mount_t *MB_NONNULL tm, enum mb_vtype vt,
                                                  uint32_t mode, uint32_t uid, uint32_t gid) {
    tmpfs_node_t *n = (tmpfs_node_t *)mb_kmalloc(sizeof(*n), alignof(tmpfs_node_t));
    if (n == nullptr) {
        return nullptr;
    }
    memset(n, 0, sizeof(*n));
    mb_ref_init(&n->refs, 1U);
    n->vtype = vt;
    n->ino = atomic_fetch_add_explicit(&tm->next_ino, 1ULL, memory_order_relaxed);
    n->mode = mode & 07777U;
    n->uid = uid;
    n->gid = gid;
    n->nlink = (vt == MB_VDIR) ? 2ULL : 1ULL;
    mb_spin_init_rank(&n->lock, MB_RANK_VFS);
    mb_list_init(&n->children);
    if (vt == MB_VREG) {
        if (mb_is_err(mb_vm_obj_create(0ULL, MB_VMOBJ_VNODE, &n->vmobj))) {
            mb_kfree(n, sizeof(*n), alignof(tmpfs_node_t));
            return nullptr;
        }
    }
    return n;
}

static void tmpfs_node_retain(tmpfs_node_t *MB_NONNULL n) {
    mb_ref_acquire(&n->refs);
}

static void tmpfs_node_release(tmpfs_node_t *MB_NONNULL n) {
    if (!mb_ref_release(&n->refs)) {
        return;
    }
    if (n->vmobj != nullptr) {
        mb_vm_obj_release(n->vmobj);
        n->vmobj = nullptr;
    }
    if (n->sym_target != nullptr) {
        mb_kfree(n->sym_target, n->sym_len + 1U, 1U);
        n->sym_target = nullptr;
    }
    while (!mb_list_empty(&n->children)) {
        mb_list_t *it = mb_list_pop_front(&n->children);
        if (it != nullptr) {
            tmpfs_dirent_t *de = MB_CONTAINER_OF(it, tmpfs_dirent_t, link);
            tmpfs_node_release(de->node);
            mb_kfree(de, sizeof(*de), alignof(tmpfs_dirent_t));
        }
    }
    mb_kfree(n, sizeof(*n), alignof(tmpfs_node_t));
}

static mb_vnode_t *MB_NULLABLE tmpfs_make_vnode(mb_mount_t *MB_NONNULL mnt,
                                                tmpfs_node_t *MB_NONNULL n,
                                                mb_vnode_t *MB_NULLABLE parent,
                                                const char *MB_NULLABLE name) {
    mb_vnode_t *vp = mb_vnode_alloc(mnt, n->vtype, n->ino, &g_tmpfs_vops, n);
    if (vp == nullptr) {
        return nullptr;
    }
    tmpfs_node_retain(n);
    if (parent != nullptr) {
        mb_vnode_retain(parent);
        vp->parent = parent;
    }
    if (name != nullptr) {
        size_t nl = strnlen(name, sizeof(vp->name) - 1U);
        memcpy(vp->name, name, nl);
        vp->name[nl] = '\0';
    }
    return vp;
}

static void tmpfs_reclaim(mb_vnode_t *MB_NONNULL vp) {
    if (vp->parent != nullptr && vp->parent != vp) {
        mb_vnode_release(vp->parent);
        vp->parent = nullptr;
    }
    if (vp->priv != nullptr) {
        tmpfs_node_release((tmpfs_node_t *)vp->priv);
        vp->priv = nullptr;
    }
}

static tmpfs_dirent_t *MB_NULLABLE dir_find_locked(tmpfs_node_t *MB_NONNULL dn,
                                                   const char *MB_NONNULL name) {
    MB_LIST_FOR_EACH(pos, &dn->children) {
        tmpfs_dirent_t *de = MB_CONTAINER_OF(pos, tmpfs_dirent_t, link);
        if (strcmp(de->name, name) == 0) {
            return de;
        }
    }
    return nullptr;
}

static mb_errno_t tmpfs_lookup(mb_vnode_t *MB_NONNULL dir, const char *MB_NONNULL name,
                               mb_vnode_t *MB_NULLABLE *MB_NONNULL out) {
    tmpfs_node_t *dn = (tmpfs_node_t *)dir->priv;
    if (dn == nullptr || dn->vtype != MB_VDIR) {
        return MB_ENOTDIR;
    }
    mb_spin_lock(&dn->lock);
    tmpfs_dirent_t *de = dir_find_locked(dn, name);
    tmpfs_node_t *found = (de != nullptr) ? de->node : nullptr;
    if (found != nullptr) {
        tmpfs_node_retain(found);
    }
    mb_spin_unlock(&dn->lock);
    if (found == nullptr) {
        return MB_ENOENT;
    }
    mb_vnode_t *vp = tmpfs_make_vnode(dir->mount, found, dir, name);
    tmpfs_node_release(found);
    if (vp == nullptr) {
        return MB_ENOMEM;
    }
    *out = vp;
    return MB_OK;
}

static mb_errno_t dir_insert_node(mb_vnode_t *MB_NONNULL dir, const char *MB_NONNULL name,
                                  tmpfs_node_t *MB_NONNULL child) {
    size_t nlen = strnlen(name, 128U);
    if (nlen == 0U || nlen >= 128U) {
        return MB_ENAMETOOLONG;
    }
    tmpfs_dirent_t *de = (tmpfs_dirent_t *)mb_kmalloc(sizeof(*de), alignof(tmpfs_dirent_t));
    if (de == nullptr) {
        return MB_ENOMEM;
    }
    memset(de, 0, sizeof(*de));
    memcpy(de->name, name, nlen + 1U);
    tmpfs_node_retain(child);
    de->node = child;

    tmpfs_node_t *dn = (tmpfs_node_t *)dir->priv;
    mb_spin_lock(&dn->lock);
    if (dir_find_locked(dn, name) != nullptr) {
        mb_spin_unlock(&dn->lock);
        tmpfs_node_release(child);
        mb_kfree(de, sizeof(*de), alignof(tmpfs_dirent_t));
        return MB_EEXIST;
    }
    mb_list_push_back(&dn->children, &de->link);
    dn->size++;
    mb_spin_unlock(&dn->lock);
    return MB_OK;
}

static mb_errno_t tmpfs_create(mb_vnode_t *MB_NONNULL dir, const char *MB_NONNULL name,
                               uint32_t mode, uint32_t uid, uint32_t gid,
                               mb_vnode_t *MB_NULLABLE *MB_NONNULL out) {
    tmpfs_mount_t *tm = (tmpfs_mount_t *)dir->mount->priv;
    tmpfs_node_t *n = tmpfs_node_alloc(tm, MB_VREG, mode, uid, gid);
    if (n == nullptr) {
        return MB_ENOMEM;
    }
    mb_errno_t err = dir_insert_node(dir, name, n);
    if (mb_is_err(err)) {
        tmpfs_node_release(n);
        return err;
    }
    mb_vnode_t *vp = tmpfs_make_vnode(dir->mount, n, dir, name);
    tmpfs_node_release(n);
    if (vp == nullptr) {
        return MB_ENOMEM;
    }
    *out = vp;
    return MB_OK;
}

static mb_errno_t tmpfs_mkdir(mb_vnode_t *MB_NONNULL dir, const char *MB_NONNULL name, uint32_t mode,
                              uint32_t uid, uint32_t gid, mb_vnode_t *MB_NULLABLE *MB_NONNULL out) {
    tmpfs_mount_t *tm = (tmpfs_mount_t *)dir->mount->priv;
    tmpfs_node_t *n = tmpfs_node_alloc(tm, MB_VDIR, mode, uid, gid);
    if (n == nullptr) {
        return MB_ENOMEM;
    }
    mb_errno_t err = dir_insert_node(dir, name, n);
    if (mb_is_err(err)) {
        tmpfs_node_release(n);
        return err;
    }
    tmpfs_node_t *dn = (tmpfs_node_t *)dir->priv;
    mb_spin_lock(&dn->lock);
    dn->nlink++;
    mb_spin_unlock(&dn->lock);

    mb_vnode_t *vp = tmpfs_make_vnode(dir->mount, n, dir, name);
    tmpfs_node_release(n);
    if (vp == nullptr) {
        return MB_ENOMEM;
    }
    *out = vp;
    return MB_OK;
}

static mb_errno_t tmpfs_symlink(mb_vnode_t *MB_NONNULL dir, const char *MB_NONNULL name,
                                const char *MB_NONNULL target, uint32_t uid, uint32_t gid,
                                mb_vnode_t *MB_NULLABLE *MB_NONNULL out) {
    size_t tlen = strnlen(target, 256U);
    if (tlen == 0U || tlen >= 256U) {
        return MB_ENAMETOOLONG;
    }
    tmpfs_mount_t *tm = (tmpfs_mount_t *)dir->mount->priv;
    tmpfs_node_t *n = tmpfs_node_alloc(tm, MB_VLNK, 0777U, uid, gid);
    if (n == nullptr) {
        return MB_ENOMEM;
    }
    n->sym_target = (char *)mb_kmalloc(tlen + 1U, 1U);
    if (n->sym_target == nullptr) {
        tmpfs_node_release(n);
        return MB_ENOMEM;
    }
    memcpy(n->sym_target, target, tlen);
    n->sym_target[tlen] = '\0';
    n->sym_len = tlen;
    n->size = tlen;

    mb_errno_t err = dir_insert_node(dir, name, n);
    if (mb_is_err(err)) {
        tmpfs_node_release(n);
        return err;
    }
    mb_vnode_t *vp = tmpfs_make_vnode(dir->mount, n, dir, name);
    tmpfs_node_release(n);
    if (vp == nullptr) {
        return MB_ENOMEM;
    }
    *out = vp;
    return MB_OK;
}

static mb_errno_t tmpfs_link(mb_vnode_t *MB_NONNULL dir, const char *MB_NONNULL name,
                             mb_vnode_t *MB_NONNULL target) {
    if (target->mount != dir->mount) {
        return MB_EXDEV;
    }
    if (target->vtype == MB_VDIR) {
        return MB_EPERM;
    }
    tmpfs_node_t *tn = (tmpfs_node_t *)target->priv;
    mb_errno_t err = dir_insert_node(dir, name, tn);
    if (mb_is_err(err)) {
        return err;
    }
    mb_spin_lock(&tn->lock);
    tn->nlink++;
    mb_spin_unlock(&tn->lock);
    return MB_OK;
}

static mb_errno_t tmpfs_unlink(mb_vnode_t *MB_NONNULL dir, const char *MB_NONNULL name) {
    tmpfs_node_t *dn = (tmpfs_node_t *)dir->priv;
    mb_spin_lock(&dn->lock);
    tmpfs_dirent_t *de = dir_find_locked(dn, name);
    if (de == nullptr) {
        mb_spin_unlock(&dn->lock);
        return MB_ENOENT;
    }
    if (de->node->vtype == MB_VDIR) {
        mb_spin_unlock(&dn->lock);
        return MB_EPERM;
    }
    mb_list_remove(&de->link);
    dn->size--;
    mb_spin_unlock(&dn->lock);

    mb_spin_lock(&de->node->lock);
    if (de->node->nlink > 0ULL) {
        de->node->nlink--;
    }
    mb_spin_unlock(&de->node->lock);
    tmpfs_node_release(de->node);
    mb_kfree(de, sizeof(*de), alignof(tmpfs_dirent_t));
    return MB_OK;
}

static mb_errno_t tmpfs_rmdir(mb_vnode_t *MB_NONNULL dir, const char *MB_NONNULL name) {
    if (strcmp(name, ".") == 0 || strcmp(name, "..") == 0) {
        return MB_EINVAL;
    }
    tmpfs_node_t *dn = (tmpfs_node_t *)dir->priv;
    mb_spin_lock(&dn->lock);
    tmpfs_dirent_t *de = dir_find_locked(dn, name);
    if (de == nullptr) {
        mb_spin_unlock(&dn->lock);
        return MB_ENOENT;
    }
    if (de->node->vtype != MB_VDIR) {
        mb_spin_unlock(&dn->lock);
        return MB_ENOTDIR;
    }
    if (de->node->size > 0ULL) {
        mb_spin_unlock(&dn->lock);
        return MB_ENOTEMPTY;
    }
    mb_list_remove(&de->link);
    dn->size--;
    if (dn->nlink > 2ULL) {
        dn->nlink--;
    }
    mb_spin_unlock(&dn->lock);

    tmpfs_node_release(de->node);
    mb_kfree(de, sizeof(*de), alignof(tmpfs_dirent_t));
    return MB_OK;
}

static mb_errno_t tmpfs_rename(mb_vnode_t *MB_NONNULL old_dir, const char *MB_NONNULL old_name,
                               mb_vnode_t *MB_NONNULL new_dir, const char *MB_NONNULL new_name) {
    if (old_dir->mount != new_dir->mount) {
        return MB_EXDEV;
    }
    mb_vnode_t *vp = nullptr;
    mb_errno_t err = tmpfs_lookup(old_dir, old_name, &vp);
    if (mb_is_err(err) || vp == nullptr) {
        return mb_is_err(err) ? err : MB_ENOENT;
    }
    tmpfs_node_t *tn = (tmpfs_node_t *)vp->priv;
    tmpfs_node_retain(tn);
    mb_vnode_release(vp);

    /* Remove destination if it already exists. */
    (void)tmpfs_unlink(new_dir, new_name);
    err = dir_insert_node(new_dir, new_name, tn);
    if (!mb_is_err(err)) {
        tmpfs_node_t *odn = (tmpfs_node_t *)old_dir->priv;
        mb_spin_lock(&odn->lock);
        tmpfs_dirent_t *de = dir_find_locked(odn, old_name);
        if (de != nullptr) {
            mb_list_remove(&de->link);
            odn->size--;
            mb_spin_unlock(&odn->lock);
            tmpfs_node_release(de->node);
            mb_kfree(de, sizeof(*de), alignof(tmpfs_dirent_t));
        } else {
            mb_spin_unlock(&odn->lock);
        }
    }
    tmpfs_node_release(tn);
    return err;
}

static mb_errno_t tmpfs_readlink(mb_vnode_t *MB_NONNULL vp, char *MB_NONNULL buf, size_t cap,
                                 size_t *MB_NONNULL out_len) {
    tmpfs_node_t *n = (tmpfs_node_t *)vp->priv;
    if (n->vtype != MB_VLNK || n->sym_target == nullptr) {
        return MB_EINVAL;
    }
    size_t ncopy = (n->sym_len < cap) ? n->sym_len : cap;
    memcpy(buf, n->sym_target, ncopy);
    *out_len = ncopy;
    return MB_OK;
}

static mb_errno_t tmpfs_read(mb_vnode_t *MB_NONNULL vp, uint64_t offset, void *MB_NONNULL buf,
                             size_t len, size_t *MB_NONNULL out_read,
                             mb_sleepable_t *MB_NONNULL ctx) {
    (void)ctx;
    tmpfs_node_t *n = (tmpfs_node_t *)vp->priv;
    if (n->vtype != MB_VREG || n->vmobj == nullptr) {
        return MB_EISDIR;
    }
    mb_spin_lock(&n->lock);
    uint64_t sz = n->size;
    mb_spin_unlock(&n->lock);

    if (offset >= sz || len == 0U) {
        *out_read = 0U;
        return MB_OK;
    }
    uint64_t avail = sz - offset;
    size_t to_read = (avail < (uint64_t)len) ? (size_t)avail : len;
    mb_sleepable_t local_ctx = {};
    mb_sleepable_acquire(&local_ctx);
    mb_errno_t err = mb_vm_obj_read(n->vmobj, offset, buf, to_read, &local_ctx);
    mb_sleepable_release(&local_ctx);
    if (!mb_is_err(err)) {
        *out_read = to_read;
    }
    return err;
}

static mb_errno_t tmpfs_write(mb_vnode_t *MB_NONNULL vp, uint64_t offset,
                              const void *MB_NONNULL buf, size_t len,
                              size_t *MB_NONNULL out_written, mb_sleepable_t *MB_NONNULL ctx) {
    (void)ctx;
    tmpfs_node_t *n = (tmpfs_node_t *)vp->priv;
    if (n->vtype != MB_VREG || n->vmobj == nullptr) {
        return MB_EISDIR;
    }
    if (len == 0U) {
        *out_written = 0U;
        return MB_OK;
    }
    mb_sleepable_t local_ctx = {};
    mb_sleepable_acquire(&local_ctx);
    mb_errno_t err = mb_vm_obj_write(n->vmobj, offset, buf, len, &local_ctx);
    mb_sleepable_release(&local_ctx);
    if (!mb_is_err(err)) {
        mb_spin_lock(&n->lock);
        if (offset + len > n->size) {
            n->size = offset + len;
        }
        mb_spin_unlock(&n->lock);
        *out_written = len;
    }
    return err;
}

static mb_errno_t tmpfs_truncate(mb_vnode_t *MB_NONNULL vp, uint64_t new_size) {
    tmpfs_node_t *n = (tmpfs_node_t *)vp->priv;
    if (n->vtype != MB_VREG || n->vmobj == nullptr) {
        return MB_EISDIR;
    }
    mb_spin_lock(&n->lock);
    n->size = new_size;
    mb_spin_unlock(&n->lock);
    mb_vm_obj_resize(n->vmobj, (new_size + 4095ULL) >> 12);
    return MB_OK;
}

static mb_errno_t tmpfs_getattr(mb_vnode_t *MB_NONNULL vp, mb_vattr_t *MB_NONNULL out) {
    tmpfs_node_t *n = (tmpfs_node_t *)vp->priv;
    memset(out, 0, sizeof(*out));
    mb_spin_lock(&n->lock);
    out->vtype = n->vtype;
    out->mode = n->mode;
    out->uid = n->uid;
    out->gid = n->gid;
    out->ino = n->ino;
    out->nlink = n->nlink;
    out->size = n->size;
    out->dev = vp->mount->fsid;
    mb_spin_unlock(&n->lock);
    return MB_OK;
}

static mb_errno_t tmpfs_setattr(mb_vnode_t *MB_NONNULL vp, uint32_t mode, bool set_mode,
                                uint32_t uid, bool set_uid, uint32_t gid, bool set_gid) {
    tmpfs_node_t *n = (tmpfs_node_t *)vp->priv;
    if (set_mode || set_uid || set_gid) {
        mb_spin_lock(&n->lock);
        if (set_mode) {
            n->mode = mode & 07777U;
        }
        if (set_uid) {
            n->uid = uid;
        }
        if (set_gid) {
            n->gid = gid;
        }
        mb_spin_unlock(&n->lock);
    }
    return MB_OK;
}

static mb_errno_t tmpfs_readdir(mb_vnode_t *MB_NONNULL dir, uint64_t index,
                                mb_dirent_info_t *MB_NONNULL out, bool *MB_NONNULL out_eof) {
    tmpfs_node_t *dn = (tmpfs_node_t *)dir->priv;
    if (dn->vtype != MB_VDIR) {
        return MB_ENOTDIR;
    }
    memset(out, 0, sizeof(*out));
    *out_eof = false;
    if (index == 0ULL) {
        out->ino = dn->ino;
        out->vtype = MB_VDIR;
        memcpy(out->name, ".", 2U);
        return MB_OK;
    }
    if (index == 1ULL) {
        out->ino = (dir->parent != nullptr) ? dir->parent->ino : dn->ino;
        out->vtype = MB_VDIR;
        memcpy(out->name, "..", 3U);
        return MB_OK;
    }

    uint64_t want = index - 2ULL;
    uint64_t cur = 0ULL;
    mb_spin_lock(&dn->lock);
    MB_LIST_FOR_EACH(pos, &dn->children) {
        if (cur == want) {
            tmpfs_dirent_t *de = MB_CONTAINER_OF(pos, tmpfs_dirent_t, link);
            out->ino = de->node->ino;
            out->vtype = de->node->vtype;
            size_t nl = strnlen(de->name, sizeof(out->name) - 1U);
            memcpy(out->name, de->name, nl + 1U);
            mb_spin_unlock(&dn->lock);
            return MB_OK;
        }
        cur++;
    }
    mb_spin_unlock(&dn->lock);
    *out_eof = true;
    return MB_OK;
}

static mb_vm_object_t *MB_NULLABLE tmpfs_get_vmobj(mb_vnode_t *MB_NONNULL vp) {
    tmpfs_node_t *n = (tmpfs_node_t *)vp->priv;
    if (n->vtype != MB_VREG || n->vmobj == nullptr) {
        return nullptr;
    }
    mb_vm_obj_retain(n->vmobj);
    return n->vmobj;
}

static const mb_vops_t g_tmpfs_vops = {
    .lookup = tmpfs_lookup,
    .create = tmpfs_create,
    .mkdir = tmpfs_mkdir,
    .symlink = tmpfs_symlink,
    .link = tmpfs_link,
    .unlink = tmpfs_unlink,
    .rmdir = tmpfs_rmdir,
    .rename = tmpfs_rename,
    .readlink = tmpfs_readlink,
    .read = tmpfs_read,
    .write = tmpfs_write,
    .truncate = tmpfs_truncate,
    .getattr = tmpfs_getattr,
    .setattr = tmpfs_setattr,
    .readdir = tmpfs_readdir,
    .get_vmobj = tmpfs_get_vmobj,
    .reclaim = tmpfs_reclaim,
};

mb_errno_t mb_tmpfs_mount(mb_vnode_t *MB_NULLABLE covered, const char *MB_NONNULL mountpoint,
                          mb_mount_t *MB_NULLABLE *MB_NONNULL out_mnt) {
    mb_mount_t *mnt = (mb_mount_t *)mb_kmalloc(sizeof(*mnt), alignof(mb_mount_t));
    tmpfs_mount_t *tm = (tmpfs_mount_t *)mb_kmalloc(sizeof(*tm), alignof(tmpfs_mount_t));
    if (mnt == nullptr || tm == nullptr) {
        if (mnt != nullptr) {
            mb_kfree(mnt, sizeof(*mnt), alignof(mb_mount_t));
        }
        if (tm != nullptr) {
            mb_kfree(tm, sizeof(*tm), alignof(tmpfs_mount_t));
        }
        return MB_ENOMEM;
    }
    memset(mnt, 0, sizeof(*mnt));
    memset(tm, 0, sizeof(*tm));
    memcpy(mnt->fstype, "tmpfs", 6U);
    size_t mplen = strnlen(mountpoint, sizeof(mnt->mountpoint) - 1U);
    memcpy(mnt->mountpoint, mountpoint, mplen);
    mnt->fsid = 1ULL;
    mnt->covered = covered;
    mnt->priv = tm;
    atomic_init(&tm->next_ino, 2ULL);
    tm->mnt = mnt;

    tmpfs_node_t *root_node = tmpfs_node_alloc(tm, MB_VDIR, 0755U, 0U, 0U);
    if (root_node == nullptr) {
        mb_kfree(tm, sizeof(*tm), alignof(tmpfs_mount_t));
        mb_kfree(mnt, sizeof(*mnt), alignof(mb_mount_t));
        return MB_ENOMEM;
    }
    mb_vnode_t *root_vp = tmpfs_make_vnode(mnt, root_node, nullptr, "");
    tmpfs_node_release(root_node);
    if (root_vp == nullptr) {
        mb_kfree(tm, sizeof(*tm), alignof(tmpfs_mount_t));
        mb_kfree(mnt, sizeof(*mnt), alignof(mb_mount_t));
        return MB_ENOMEM;
    }
    mnt->root = root_vp;
    if (covered != nullptr) {
        mb_vnode_retain(covered);
        covered->mounted_here = mnt;
    }
    *out_mnt = mnt;
    return MB_OK;
}

/* ---------------- Unpack POSIX tar archive into tmpfs ---------------- */

static const char *MB_NONNULL strip_leading_dotslash(const char *MB_NONNULL p) {
    while ((p[0] == '.' && p[1] == '/') || p[0] == '/') {
        if (p[0] == '.' && p[1] == '/') {
            p += 2;
        } else {
            p++;
        }
    }
    return p;
}

static mb_errno_t ensure_parent_dirs(mb_vnode_t *MB_NONNULL root, const char *MB_NONNULL rel,
                                     mb_vnode_t *MB_NULLABLE *MB_NONNULL out_dir,
                                     char *MB_NONNULL out_leaf, size_t leaf_cap) {
    mb_vnode_retain(root);
    mb_vnode_t *cur = root;
    const char *p = rel;

    for (;;) {
        const char *slash = p;
        while (*slash != '\0' && *slash != '/') {
            slash++;
        }
        size_t clen = (size_t)(slash - p);
        const char *rest = slash;
        while (*rest == '/') {
            rest++;
        }
        if (*rest == '\0') {
            if (clen == 0U || clen + 1U > leaf_cap) {
                mb_vnode_release(cur);
                return MB_EINVAL;
            }
            memcpy(out_leaf, p, clen);
            out_leaf[clen] = '\0';
            *out_dir = cur;
            return MB_OK;
        }
        char comp[128];
        if (clen == 0U || clen >= sizeof(comp)) {
            mb_vnode_release(cur);
            return MB_ENAMETOOLONG;
        }
        memcpy(comp, p, clen);
        comp[clen] = '\0';

        mb_vnode_t *next = nullptr;
        mb_errno_t err = tmpfs_lookup(cur, comp, &next);
        if (mb_is_err(err)) {
            err = tmpfs_mkdir(cur, comp, 0755U, 0U, 0U, &next);
        }
        mb_vnode_release(cur);
        if (mb_is_err(err) || next == nullptr) {
            return mb_is_err(err) ? err : MB_EIO;
        }
        cur = next;
        p = rest;
    }
}

typedef struct {
    mb_vnode_t *MB_NONNULL root;
    mb_sleepable_t *MB_NONNULL ctx;
    size_t files_unpacked;
} tar_unpack_ctx_t;

static mb_errno_t unpack_tar_cb(const mb_tar_entry_t *MB_NONNULL e, void *MB_NULLABLE uctx) {
    tar_unpack_ctx_t *uc = (tar_unpack_ctx_t *)uctx;
    if (uc == nullptr) {
        return MB_EINVAL;
    }
    const char *rel = strip_leading_dotslash(e->path);
    if (rel[0] == '\0' || (rel[0] == '.' && rel[1] == '\0')) {
        return MB_OK;
    }

    mb_vnode_t *dir = nullptr;
    char leaf[128];
    mb_errno_t err = ensure_parent_dirs(uc->root, rel, &dir, leaf, sizeof(leaf));
    if (mb_is_err(err) || dir == nullptr) {
        return mb_is_err(err) ? err : MB_EIO;
    }

    if (e->kind == MB_TAR_DIR) {
        mb_vnode_t *dv = nullptr;
        err = tmpfs_mkdir(dir, leaf, e->mode != 0U ? e->mode : 0755U, e->uid, e->gid, &dv);
        if (err.code == MB_EEXIST.code) {
            err = MB_OK;
        }
        if (dv != nullptr) {
            mb_vnode_release(dv);
        }
    } else if (e->kind == MB_TAR_FILE) {
        (void)tmpfs_unlink(dir, leaf);
        mb_vnode_t *fv = nullptr;
        err = tmpfs_create(dir, leaf, e->mode != 0U ? e->mode : 0644U, e->uid, e->gid, &fv);
        if (!mb_is_err(err) && fv != nullptr) {
            if (e->data.ptr != nullptr && e->data.len > 0U) {
                size_t wrote = 0U;
                err = tmpfs_write(fv, 0ULL, e->data.ptr, e->data.len, &wrote, uc->ctx);
            }
            mb_vnode_release(fv);
            uc->files_unpacked++;
        }
    } else if (e->kind == MB_TAR_HARDLINK) {
        const char *lrel = strip_leading_dotslash(e->linkname);
        mb_vnode_t *target = nullptr;
        err = mb_vfs_lookup_at(uc->root, lrel, false, &target);
        if (!mb_is_err(err) && target != nullptr) {
            (void)tmpfs_unlink(dir, leaf);
            err = tmpfs_link(dir, leaf, target);
            mb_vnode_release(target);
            uc->files_unpacked++;
        }
    } else if (e->kind == MB_TAR_SYMLINK) {
        (void)tmpfs_unlink(dir, leaf);
        mb_vnode_t *sv = nullptr;
        err = tmpfs_symlink(dir, leaf, e->linkname, e->uid, e->gid, &sv);
        if (sv != nullptr) {
            mb_vnode_release(sv);
        }
        uc->files_unpacked++;
    }

    mb_vnode_release(dir);
    return err;
}

mb_errno_t mb_tmpfs_unpack_tar(mb_mount_t *MB_NONNULL mnt, mb_span_t tar,
                               mb_sleepable_t *MB_NONNULL ctx) MB_REQUIRES(ctx) {
    if (mnt->root == nullptr || tar.ptr == nullptr || tar.len == 0U) {
        return MB_EINVAL;
    }
    tar_unpack_ctx_t uc = { .root = mnt->root, .ctx = ctx, .files_unpacked = 0U };
    return mb_tar_walk(tar, unpack_tar_cb, &uc);
}
