/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026, James R Kane */
/*
 * Device filesystem (/dev): console, ttyu0, tty, null, zero, random (wired to
 * virtio-rng), urandom, plus dynamic GEOM disk/partition/label nodes
 * (/dev/vtbd0, /dev/vtbd0p1, /dev/gpt/rootfs, /dev/md0). Zero raw-boundary lines.
 */

#include <arch/platform.h>
#include <core/mem.h>
#include <drivers/rng.h>
#include <mb/log.h>
#include <mb/mem.h>
#include <services/geom.h>
#include <services/tty.h>
#include <services/vfs.h>

enum devfs_kind : uint8_t {
    DEV_DIR = 0,
    DEV_CONSOLE = 1,
    DEV_NULL = 2,
    DEV_ZERO = 3,
    DEV_RANDOM = 4,
    DEV_GPT_DIR = 5,
    DEV_GEOM = 6,
};

typedef struct {
    const char *MB_NONNULL name;
    enum devfs_kind kind;
    uint64_t ino;
    uint32_t mode;
} devfs_entry_t;

static const devfs_entry_t g_devfs_entries[] = {
    { "console", DEV_CONSOLE, 10ULL, 0620U }, { "ttyu0", DEV_CONSOLE, 11ULL, 0620U },
    { "tty", DEV_CONSOLE, 12ULL, 0666U },     { "null", DEV_NULL, 13ULL, 0666U },
    { "zero", DEV_ZERO, 14ULL, 0666U },       { "random", DEV_RANDOM, 15ULL, 0444U },
    { "urandom", DEV_RANDOM, 16ULL, 0444U },
};

constexpr size_t DEVFS_MAX_GEOM = 64U;
typedef struct {
    bool active;
    char name[48];
    void *MB_NULLABLE provider;
    uint64_t ino;
} devfs_geom_node_t;

static mb_spinlock_t g_devfs_lock = MB_SPINLOCK_INIT_RANK(MB_RANK_VFS);
static devfs_geom_node_t g_devfs_geom[DEVFS_MAX_GEOM] MB_GUARDED_BY(g_devfs_lock);
static uint64_t g_devfs_next_ino MB_GUARDED_BY(g_devfs_lock) = 100ULL;

void mb_devfs_register_geom(const char *MB_NONNULL name, void *MB_NONNULL geom_provider)
    MB_REQUIRES(!&g_devfs_lock) {
    mb_spin_lock(&g_devfs_lock);
    for (size_t i = 0U; i < DEVFS_MAX_GEOM; i++) {
        if (!g_devfs_geom[i].active) {
            g_devfs_geom[i].active = true;
            size_t nl = strnlen(name, sizeof(g_devfs_geom[i].name) - 1U);
            memcpy(g_devfs_geom[i].name, name, nl);
            g_devfs_geom[i].name[nl] = '\0';
            g_devfs_geom[i].provider = geom_provider;
            g_devfs_geom[i].ino = g_devfs_next_ino++;
            break;
        }
    }
    mb_spin_unlock(&g_devfs_lock);
}

void mb_devfs_unregister_geom(const char *MB_NONNULL name) MB_REQUIRES(!&g_devfs_lock) {
    mb_spin_lock(&g_devfs_lock);
    for (size_t i = 0U; i < DEVFS_MAX_GEOM; i++) {
        if (g_devfs_geom[i].active && strcmp(g_devfs_geom[i].name, name) == 0) {
            g_devfs_geom[i].active = false;
            g_devfs_geom[i].provider = nullptr;
            break;
        }
    }
    mb_spin_unlock(&g_devfs_lock);
}

static atomic_uint_least64_t g_rng_state = 0x243f6a8885a308d3ULL;

static uint64_t next_rand_u64(void) {
    uint64_t x = atomic_load_explicit(&g_rng_state, memory_order_relaxed) ^ arch_ticks_now();
    x ^= x >> 12;
    x ^= x << 25;
    x ^= x >> 27;
    atomic_store_explicit(&g_rng_state, x, memory_order_relaxed);
    return x * 0x2545f4914f6cdd1dULL;
}

typedef struct {
    enum devfs_kind kind;
    size_t static_idx;
    mb_geom_provider_t *MB_NULLABLE geom;
} devfs_priv_t;

static const mb_vops_t g_devfs_vops;

static mb_vnode_t *MB_NULLABLE make_dev_vnode(mb_vnode_t *MB_NONNULL dir, const char *MB_NONNULL name,
                                              enum mb_vtype vt, uint64_t ino, enum devfs_kind kind,
                                              size_t sidx, mb_geom_provider_t *MB_NULLABLE gp) {
    devfs_priv_t *pr = (devfs_priv_t *)mb_kmalloc(sizeof(devfs_priv_t), alignof(devfs_priv_t));
    if (pr == nullptr) {
        return nullptr;
    }
    pr->kind = kind;
    pr->static_idx = sidx;
    pr->geom = gp;
    mb_vnode_t *vp = mb_vnode_alloc(dir->mount, vt, ino, &g_devfs_vops, pr);
    if (vp == nullptr) {
        mb_kfree(pr, sizeof(devfs_priv_t), alignof(devfs_priv_t));
        return nullptr;
    }
    mb_vnode_retain(dir);
    vp->parent = dir;
    size_t nl = strnlen(name, sizeof(vp->name) - 1U);
    memcpy(vp->name, name, nl + 1U);
    return vp;
}

static mb_errno_t devfs_lookup(mb_vnode_t *MB_NONNULL dir, const char *MB_NONNULL name,
                               mb_vnode_t *MB_NULLABLE *MB_NONNULL out)
    MB_REQUIRES(!&g_devfs_lock) {
    if (dir->vtype != MB_VDIR) {
        return MB_ENOTDIR;
    }
    devfs_priv_t *dpr = (devfs_priv_t *)dir->priv;
    bool in_gpt_dir = (dpr != nullptr && dpr->kind == DEV_GPT_DIR);

    if (!in_gpt_dir) {
        if (strcmp(name, "gpt") == 0) {
            mb_vnode_t *vp = make_dev_vnode(dir, "gpt", MB_VDIR, 50ULL, DEV_GPT_DIR, 0U, nullptr);
            if (vp == nullptr) {
                return MB_ENOMEM;
            }
            *out = vp;
            return MB_OK;
        }
        for (size_t i = 0U; i < MB_ARRAY_LEN(g_devfs_entries); i++) {
            if (strcmp(g_devfs_entries[i].name, name) == 0) {
                mb_vnode_t *vp = make_dev_vnode(dir, name, MB_VCHR, g_devfs_entries[i].ino,
                                                g_devfs_entries[i].kind, i, nullptr);
                if (vp == nullptr) {
                    return MB_ENOMEM;
                }
                *out = vp;
                return MB_OK;
            }
        }
    }

    char full_name[64];
    if (in_gpt_dir) {
        mb_snprintf(full_name, sizeof(full_name), "gpt/%s", name);
    } else {
        size_t nl = strnlen(name, sizeof(full_name) - 1U);
        memcpy(full_name, name, nl);
        full_name[nl] = '\0';
    }

    mb_geom_provider_t *gp = nullptr;
    uint64_t gino = 0ULL;
    mb_spin_lock(&g_devfs_lock);
    for (size_t i = 0U; i < DEVFS_MAX_GEOM; i++) {
        if (g_devfs_geom[i].active && strcmp(g_devfs_geom[i].name, full_name) == 0) {
            gp = (mb_geom_provider_t *)g_devfs_geom[i].provider;
            gino = g_devfs_geom[i].ino;
            break;
        }
    }
    mb_spin_unlock(&g_devfs_lock);

    if (gp != nullptr) {
        mb_vnode_t *vp = make_dev_vnode(dir, name, MB_VCHR, gino, DEV_GEOM, 0U, gp);
        if (vp == nullptr) {
            return MB_ENOMEM;
        }
        *out = vp;
        return MB_OK;
    }
    return MB_ENOENT;
}

static mb_errno_t devfs_read(mb_vnode_t *MB_NONNULL vp, uint64_t offset, void *MB_NONNULL buf,
                             size_t len, size_t *MB_NONNULL out_read,
                             mb_sleepable_t *MB_NONNULL ctx) MB_REQUIRES(ctx) {
    if (vp->vtype != MB_VCHR) {
        return MB_EISDIR;
    }
    devfs_priv_t *pr = (devfs_priv_t *)vp->priv;
    if (pr == nullptr) {
        return MB_ENXIO;
    }
    if (pr->kind == DEV_NULL) {
        *out_read = 0U;
        return MB_OK;
    }
    if (pr->kind == DEV_ZERO) {
        memset(buf, 0, len);
        *out_read = len;
        return MB_OK;
    }
    if (pr->kind == DEV_RANDOM) {
        if (mb_rng_is_ready() && mb_is_ok(mb_rng_fill(buf, len, ctx))) {
            *out_read = len;
            return MB_OK;
        }
        uint8_t *dst = (uint8_t *)buf;
        size_t i = 0U;
        while (i < len) {
            uint64_t r = next_rand_u64();
            size_t chunk = (len - i < 8U) ? (len - i) : 8U;
            memcpy(dst + i, &r, chunk);
            i += chunk;
        }
        *out_read = len;
        return MB_OK;
    }
    if (pr->kind == DEV_GEOM && pr->geom != nullptr) {
        if (offset >= pr->geom->media_size) {
            *out_read = 0U;
            return MB_OK;
        }
        size_t avail = len;
        if ((uint64_t)avail > pr->geom->media_size - offset) {
            avail = (size_t)(pr->geom->media_size - offset);
        }
        mb_errno_t err = mb_geom_io(pr->geom, MB_BIO_READ, offset, buf, avail, ctx);
        if (mb_is_err(err)) {
            return err;
        }
        *out_read = avail;
        return MB_OK;
    }
    return MB_ENXIO;
}

static mb_errno_t devfs_write(mb_vnode_t *MB_NONNULL vp, uint64_t offset,
                              const void *MB_NONNULL buf, size_t len,
                              size_t *MB_NONNULL out_written, mb_sleepable_t *MB_NONNULL ctx)
    MB_REQUIRES(ctx) {
    if (vp->vtype != MB_VCHR) {
        return MB_EISDIR;
    }
    devfs_priv_t *pr = (devfs_priv_t *)vp->priv;
    if (pr == nullptr) {
        return MB_ENXIO;
    }
    if (pr->kind == DEV_NULL || pr->kind == DEV_ZERO || pr->kind == DEV_RANDOM) {
        *out_written = len;
        return MB_OK;
    }
    if (pr->kind == DEV_GEOM && pr->geom != nullptr) {
        void *tmp = mb_kmalloc(len, 64U);
        if (tmp == nullptr) {
            return MB_ENOMEM;
        }
        memcpy(tmp, buf, len);
        mb_errno_t err = mb_geom_io(pr->geom, MB_BIO_WRITE, offset, tmp, len, ctx);
        mb_kfree(tmp, len, 64U);
        if (mb_is_err(err)) {
            return err;
        }
        *out_written = len;
        return MB_OK;
    }
    return MB_ENXIO;
}

static mb_errno_t devfs_getattr(mb_vnode_t *MB_NONNULL vp, mb_vattr_t *MB_NONNULL out) {
    memset(out, 0, sizeof(*out));
    out->vtype = vp->vtype;
    out->ino = vp->ino;
    out->dev = vp->mount->fsid;
    if (vp->vtype == MB_VDIR) {
        out->mode = 0555U;
        out->nlink = 2ULL;
        return MB_OK;
    }
    devfs_priv_t *pr = (devfs_priv_t *)vp->priv;
    if (pr == nullptr) {
        return MB_OK;
    }
    if (pr->kind == DEV_GEOM && pr->geom != nullptr) {
        out->mode = 0640U;
        out->nlink = 1ULL;
        out->size = pr->geom->media_size;
        out->rdev = vp->ino;
    } else if (pr->static_idx < MB_ARRAY_LEN(g_devfs_entries)) {
        out->mode = g_devfs_entries[pr->static_idx].mode;
        out->nlink = 1ULL;
        out->rdev = g_devfs_entries[pr->static_idx].ino;
    }
    return MB_OK;
}

static mb_errno_t devfs_readdir(mb_vnode_t *MB_NONNULL dir, uint64_t index,
                                mb_dirent_info_t *MB_NONNULL out, bool *MB_NONNULL out_eof)
    MB_REQUIRES(!&g_devfs_lock) {
    if (dir->vtype != MB_VDIR) {
        return MB_ENOTDIR;
    }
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

    devfs_priv_t *dpr = (devfs_priv_t *)dir->priv;
    bool in_gpt_dir = (dpr != nullptr && dpr->kind == DEV_GPT_DIR);
    uint64_t pos = index - 2ULL;

    if (!in_gpt_dir) {
        if (pos == 0ULL) {
            out->ino = 50ULL;
            out->vtype = MB_VDIR;
            memcpy(out->name, "gpt", 4U);
            return MB_OK;
        }
        pos--;
        if (pos < MB_ARRAY_LEN(g_devfs_entries)) {
            out->ino = g_devfs_entries[pos].ino;
            out->vtype = MB_VCHR;
            size_t nl = strnlen(g_devfs_entries[pos].name, sizeof(out->name) - 1U);
            memcpy(out->name, g_devfs_entries[pos].name, nl + 1U);
            return MB_OK;
        }
        pos -= MB_ARRAY_LEN(g_devfs_entries);
    }

    mb_spin_lock(&g_devfs_lock);
    uint64_t seen = 0ULL;
    for (size_t i = 0U; i < DEVFS_MAX_GEOM; i++) {
        if (!g_devfs_geom[i].active) {
            continue;
        }
        bool is_gpt = (strncmp(g_devfs_geom[i].name, "gpt/", 4U) == 0);
        if (in_gpt_dir != is_gpt) {
            continue;
        }
        if (seen == pos) {
            const char *leaf = is_gpt ? (g_devfs_geom[i].name + 4) : g_devfs_geom[i].name;
            out->ino = g_devfs_geom[i].ino;
            out->vtype = MB_VCHR;
            size_t nl = strnlen(leaf, sizeof(out->name) - 1U);
            memcpy(out->name, leaf, nl + 1U);
            mb_spin_unlock(&g_devfs_lock);
            return MB_OK;
        }
        seen++;
    }
    mb_spin_unlock(&g_devfs_lock);
    *out_eof = true;
    return MB_OK;
}

static mb_tty_t *MB_NULLABLE devfs_get_tty(mb_vnode_t *MB_NONNULL vp) {
    if (vp->vtype != MB_VCHR) {
        return nullptr;
    }
    devfs_priv_t *pr = (devfs_priv_t *)vp->priv;
    if (pr != nullptr && pr->kind == DEV_CONSOLE) {
        return mb_tty_console();
    }
    return nullptr;
}

static void devfs_reclaim(mb_vnode_t *MB_NONNULL vp) {
    if (vp->parent != nullptr && vp->parent != vp) {
        mb_vnode_release(vp->parent);
        vp->parent = nullptr;
    }
    if (vp->priv != nullptr) {
        mb_kfree(vp->priv, sizeof(devfs_priv_t), alignof(devfs_priv_t));
        vp->priv = nullptr;
    }
}

static const mb_vops_t g_devfs_vops = {
    .lookup = devfs_lookup,
    .read = devfs_read,
    .write = devfs_write,
    .getattr = devfs_getattr,
    .readdir = devfs_readdir,
    .get_tty = devfs_get_tty,
    .reclaim = devfs_reclaim,
};

mb_errno_t mb_devfs_mount(mb_vnode_t *MB_NONNULL covered, const char *MB_NONNULL mountpoint,
                          mb_mount_t *MB_NULLABLE *MB_NONNULL out_mnt) {
    mb_mount_t *mnt = (mb_mount_t *)mb_kmalloc(sizeof(*mnt), alignof(mb_mount_t));
    if (mnt == nullptr) {
        return MB_ENOMEM;
    }
    memset(mnt, 0, sizeof(*mnt));
    memcpy(mnt->fstype, "devfs", 6U);
    size_t mplen = strnlen(mountpoint, sizeof(mnt->mountpoint) - 1U);
    memcpy(mnt->mountpoint, mountpoint, mplen);
    mnt->fsid = 2ULL;
    mb_vnode_retain(covered);
    mnt->covered = covered;

    mb_vnode_t *root = mb_vnode_alloc(mnt, MB_VDIR, 1ULL, &g_devfs_vops, nullptr);
    if (root == nullptr) {
        mb_vnode_release(covered);
        mb_kfree(mnt, sizeof(*mnt), alignof(mb_mount_t));
        return MB_ENOMEM;
    }
    mnt->root = root;
    mb_vfs_register_mount(covered, mnt);
    *out_mnt = mnt;
    return MB_OK;
}
