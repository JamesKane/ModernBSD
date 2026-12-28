/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026, James R Kane */
/*
 * Device filesystem (/dev): console, ttyu0, tty, null, zero, random, urandom.
 * Zero raw-boundary lines.
 */

#include <arch/platform.h>
#include <core/mem.h>
#include <mb/mem.h>
#include <services/tty.h>
#include <services/vfs.h>

enum devfs_kind : uint8_t {
    DEV_DIR = 0,
    DEV_CONSOLE = 1,
    DEV_NULL = 2,
    DEV_ZERO = 3,
    DEV_RANDOM = 4,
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

static atomic_uint_least64_t g_rng_state = 0x243f6a8885a308d3ULL;

static uint64_t next_rand_u64(void) {
    uint64_t x = atomic_load_explicit(&g_rng_state, memory_order_relaxed) ^ arch_ticks_now();
    x ^= x >> 12;
    x ^= x << 25;
    x ^= x >> 27;
    atomic_store_explicit(&g_rng_state, x, memory_order_relaxed);
    return x * 0x2545f4914f6cdd1dULL;
}

static const mb_vops_t g_devfs_vops;

static mb_errno_t devfs_lookup(mb_vnode_t *MB_NONNULL dir, const char *MB_NONNULL name,
                               mb_vnode_t *MB_NULLABLE *MB_NONNULL out) {
    if (dir->vtype != MB_VDIR) {
        return MB_ENOTDIR;
    }
    for (size_t i = 0U; i < MB_ARRAY_LEN(g_devfs_entries); i++) {
        if (strcmp(g_devfs_entries[i].name, name) == 0) {
            mb_vnode_t *vp = mb_vnode_alloc(dir->mount, MB_VCHR, g_devfs_entries[i].ino,
                                            &g_devfs_vops, (void *)(uintptr_t)i);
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
    }
    return MB_ENOENT;
}

static mb_errno_t devfs_read(mb_vnode_t *MB_NONNULL vp, uint64_t offset, void *MB_NONNULL buf,
                             size_t len, size_t *MB_NONNULL out_read,
                             mb_sleepable_t *MB_NONNULL ctx) {
    (void)offset;
    (void)ctx;
    if (vp->vtype != MB_VCHR) {
        return MB_EISDIR;
    }
    size_t idx = (size_t)(uintptr_t)vp->priv;
    if (idx >= MB_ARRAY_LEN(g_devfs_entries)) {
        return MB_ENXIO;
    }
    enum devfs_kind k = g_devfs_entries[idx].kind;
    if (k == DEV_NULL) {
        *out_read = 0U;
        return MB_OK;
    }
    if (k == DEV_ZERO) {
        memset(buf, 0, len);
        *out_read = len;
        return MB_OK;
    }
    if (k == DEV_RANDOM) {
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
    return MB_ENXIO;
}

static mb_errno_t devfs_write(mb_vnode_t *MB_NONNULL vp, uint64_t offset,
                              const void *MB_NONNULL buf, size_t len,
                              size_t *MB_NONNULL out_written, mb_sleepable_t *MB_NONNULL ctx) {
    (void)offset;
    (void)buf;
    (void)ctx;
    if (vp->vtype != MB_VCHR) {
        return MB_EISDIR;
    }
    size_t idx = (size_t)(uintptr_t)vp->priv;
    if (idx >= MB_ARRAY_LEN(g_devfs_entries)) {
        return MB_ENXIO;
    }
    enum devfs_kind k = g_devfs_entries[idx].kind;
    if (k == DEV_NULL || k == DEV_ZERO || k == DEV_RANDOM) {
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
    size_t idx = (size_t)(uintptr_t)vp->priv;
    if (idx < MB_ARRAY_LEN(g_devfs_entries)) {
        out->mode = g_devfs_entries[idx].mode;
        out->nlink = 1ULL;
        out->rdev = g_devfs_entries[idx].ino;
    }
    return MB_OK;
}

static mb_errno_t devfs_readdir(mb_vnode_t *MB_NONNULL dir, uint64_t index,
                                mb_dirent_info_t *MB_NONNULL out, bool *MB_NONNULL out_eof) {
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
    size_t idx = (size_t)(index - 2ULL);
    if (idx >= MB_ARRAY_LEN(g_devfs_entries)) {
        *out_eof = true;
        return MB_OK;
    }
    out->ino = g_devfs_entries[idx].ino;
    out->vtype = MB_VCHR;
    size_t nl = strnlen(g_devfs_entries[idx].name, sizeof(out->name) - 1U);
    memcpy(out->name, g_devfs_entries[idx].name, nl + 1U);
    return MB_OK;
}

static mb_tty_t *MB_NULLABLE devfs_get_tty(mb_vnode_t *MB_NONNULL vp) {
    if (vp->vtype != MB_VCHR) {
        return nullptr;
    }
    size_t idx = (size_t)(uintptr_t)vp->priv;
    if (idx < MB_ARRAY_LEN(g_devfs_entries) && g_devfs_entries[idx].kind == DEV_CONSOLE) {
        return mb_tty_console();
    }
    return nullptr;
}

static void devfs_reclaim(mb_vnode_t *MB_NONNULL vp) {
    if (vp->parent != nullptr && vp->parent != vp) {
        mb_vnode_release(vp->parent);
        vp->parent = nullptr;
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
