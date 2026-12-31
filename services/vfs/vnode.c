/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026, James R Kane */
/*
 * VFS core: vnode lifecycle (MAKING/ACTIVE/CACHED/RECLAIMING/DEAD), mount
 * traversal, symlink resolution, and path lookup (docs/lld/vnode-layer.md).
 */

#include <core/epoch.h>
#include <core/mem.h>
#include <mb/mem.h>
#include <services/accel.h>
#include <services/input.h>
#include <services/netstack.h>
#include <services/security.h>
#include <services/sound.h>
#include <services/tty.h>
#include <services/vfs.h>

static mb_zone_t *MB_NULLABLE g_vnode_zone = nullptr;
static mb_mount_t *MB_NULLABLE g_root_mount = nullptr;
static void (*MB_NULLABLE g_sigpipe_cb)(void) = nullptr;
static bool (*MB_NULLABLE g_pending_sig_cb)(void) = nullptr;
static mb_vnode_t *MB_NULLABLE (*MB_NULLABLE g_proc_root_cb)(void) = nullptr;
static mb_netstack_t *MB_NULLABLE (*MB_NULLABLE g_proc_netstack_cb)(void) = nullptr;

void mb_vfs_set_proc_root_cb(mb_vnode_t *MB_NULLABLE (*MB_NULLABLE cb)(void)) {
    g_proc_root_cb = cb;
}

void mb_vfs_set_proc_netstack_cb(mb_netstack_t *MB_NULLABLE (*MB_NULLABLE cb)(void)) {
    g_proc_netstack_cb = cb;
}

static bool vnode_same(const mb_vnode_t *MB_NONNULL a, const mb_vnode_t *MB_NONNULL b) {
    return a == b || (a->mount == b->mount && a->ino == b->ino);
}

typedef struct {
    mb_mount_t *MB_NULLABLE parent_mnt;
    uint64_t covered_ino;
    mb_mount_t *MB_NULLABLE child_mnt;
} vfs_mount_edge_t;

static vfs_mount_edge_t g_mount_edges[16];
static size_t g_mount_edge_count = 0U;

/* Dead vnode ops substituted when a dynamic filesystem module is force-unmounted. */
static mb_errno_t dead_lookup(mb_vnode_t *MB_NONNULL d, const char *MB_NONNULL n,
                              mb_vnode_t *MB_NULLABLE *MB_NONNULL o) {
    (void)d;
    (void)n;
    (void)o;
    return MB_ENXIO;
}

static mb_errno_t dead_read(mb_vnode_t *MB_NONNULL v, uint64_t off, void *MB_NONNULL b, size_t l,
                            size_t *MB_NONNULL o, mb_sleepable_t *MB_NONNULL c) {
    (void)v;
    (void)off;
    (void)b;
    (void)l;
    (void)o;
    (void)c;
    return MB_ENXIO;
}

static mb_errno_t dead_write(mb_vnode_t *MB_NONNULL v, uint64_t off, const void *MB_NONNULL b,
                             size_t l, size_t *MB_NONNULL o, mb_sleepable_t *MB_NONNULL c) {
    (void)v;
    (void)off;
    (void)b;
    (void)l;
    (void)o;
    (void)c;
    return MB_ENXIO;
}

static mb_errno_t dead_getattr(mb_vnode_t *MB_NONNULL v, mb_vattr_t *MB_NONNULL o) {
    (void)v;
    (void)o;
    return MB_ENXIO;
}

static mb_errno_t dead_readdir(mb_vnode_t *MB_NONNULL d, uint64_t i, mb_dirent_info_t *MB_NONNULL o,
                               bool *MB_NONNULL e) {
    (void)d;
    (void)i;
    (void)o;
    *e = true;
    return MB_ENXIO;
}

static const mb_vops_t g_dead_vops = {
    .lookup = dead_lookup,
    .read = dead_read,
    .write = dead_write,
    .getattr = dead_getattr,
    .readdir = dead_readdir,
};

constexpr size_t VFS_MAX_DYN_FS = 16U;

typedef struct {
    bool active;
    mb_fs_ops_t ops;
    mb_lease_t *MB_NULLABLE mod_lease;
} vfs_dyn_fs_t;

static mb_spinlock_t g_dyn_fs_lock = MB_SPINLOCK_INIT_RANK(MB_RANK_VFS);
static vfs_dyn_fs_t g_dyn_fs[VFS_MAX_DYN_FS] MB_GUARDED_BY(g_dyn_fs_lock);

void mb_mount_init_dynamic(mb_mount_t *MB_NONNULL mnt, mb_lease_t *MB_NONNULL mod_lease) {
    mnt->mod_lease = mod_lease;
    mnt->vnodes_tracked = true;
    mnt->unmounted = false;
    mb_spin_init_rank(&mnt->vnode_lock, MB_RANK_VFS);
    mb_list_init(&mnt->vnodes);
}

mb_errno_t mb_vfs_register_fs(const mb_fs_ops_t *MB_NONNULL ops, mb_lease_t *MB_NONNULL mod_lease)
    MB_REQUIRES(!&g_dyn_fs_lock) {
    if (ops->fstype[0] == '\0' || ops->mount == nullptr) {
        return MB_EINVAL;
    }
    mb_spin_lock(&g_dyn_fs_lock);
    for (size_t i = 0U; i < VFS_MAX_DYN_FS; i++) {
        if (g_dyn_fs[i].active && strcmp(g_dyn_fs[i].ops.fstype, ops->fstype) == 0) {
            mb_spin_unlock(&g_dyn_fs_lock);
            return MB_EEXIST;
        }
    }
    for (size_t i = 0U; i < VFS_MAX_DYN_FS; i++) {
        if (!g_dyn_fs[i].active) {
            g_dyn_fs[i].active = true;
            g_dyn_fs[i].ops = *ops;
            g_dyn_fs[i].mod_lease = mod_lease;
            mb_spin_unlock(&g_dyn_fs_lock);
            return MB_OK;
        }
    }
    mb_spin_unlock(&g_dyn_fs_lock);
    return MB_ENOMEM;
}

size_t mb_vfs_fs_active_mounts(const char *MB_NONNULL fstype) {
    size_t cnt = 0U;
    for (size_t i = 0U; i < g_mount_edge_count; i++) {
        mb_mount_t *m = g_mount_edges[i].child_mnt;
        if (m != nullptr && strcmp(m->fstype, fstype) == 0) {
            cnt++;
        }
    }
    return cnt;
}

static void revoke_dynamic_mount_vnodes(mb_mount_t *MB_NONNULL mnt) {
    if (!mnt->vnodes_tracked) {
        return;
    }
    mb_spin_lock(&mnt->vnode_lock);
    MB_LIST_FOR_EACH(pos, &mnt->vnodes) {
        mb_vnode_t *vp = MB_CONTAINER_OF(pos, mb_vnode_t, mnt_link);
        vp->ops = &g_dead_vops;
        vp->priv = nullptr;
        atomic_store_explicit(&vp->state, (uint8_t)MB_VSTATE_DEAD, memory_order_release);
    }
    mb_spin_unlock(&mnt->vnode_lock);
}

mb_errno_t mb_vfs_mount_dynamic(const char *MB_NONNULL fstype, const char *MB_NONNULL from,
                                mb_vnode_t *MB_NONNULL covered, const char *MB_NONNULL mountpoint,
                                bool read_only, mb_mount_t *MB_NULLABLE *MB_NONNULL out_mnt)
    MB_REQUIRES(!&g_dyn_fs_lock) {
    mb_fs_ops_t ops = {};
    mb_lease_t *ml = nullptr;
    mb_spin_lock(&g_dyn_fs_lock);
    for (size_t i = 0U; i < VFS_MAX_DYN_FS; i++) {
        if (g_dyn_fs[i].active && strcmp(g_dyn_fs[i].ops.fstype, fstype) == 0 &&
            g_dyn_fs[i].mod_lease != nullptr) {
            mb_errno_t gerr = mb_lease_enter(g_dyn_fs[i].mod_lease);
            if (mb_is_err(gerr)) {
                mb_spin_unlock(&g_dyn_fs_lock);
                return gerr;
            }
            ops = g_dyn_fs[i].ops;
            ml = g_dyn_fs[i].mod_lease;
            break;
        }
    }
    mb_spin_unlock(&g_dyn_fs_lock);
    if (ml == nullptr) {
        return MB_ENODEV;
    }
    mb_errno_t err = ops.mount(from, covered, mountpoint, read_only, ml, out_mnt);
    mb_lease_leave(ml);
    return err;
}

mb_errno_t mb_vfs_unregister_fs(const char *MB_NONNULL fstype, bool force,
                                mb_sleepable_t *MB_NONNULL ctx) MB_REQUIRES(ctx)
    MB_REQUIRES(!&g_dyn_fs_lock) {
    if (!force && mb_vfs_fs_active_mounts(fstype) > 0U) {
        return MB_EBUSY;
    }

    mb_lease_t *ml = nullptr;
    mb_spin_lock(&g_dyn_fs_lock);
    for (size_t i = 0U; i < VFS_MAX_DYN_FS; i++) {
        if (g_dyn_fs[i].active && strcmp(g_dyn_fs[i].ops.fstype, fstype) == 0) {
            ml = g_dyn_fs[i].mod_lease;
            g_dyn_fs[i].active = false;
            g_dyn_fs[i].mod_lease = nullptr;
            break;
        }
    }
    mb_spin_unlock(&g_dyn_fs_lock);

    /* Close & drain the module's lease gate so zero vnode calls remain inside the .ko. */
    if (ml != nullptr) {
        mb_gate_close(&ml->gate);
        (void)mb_gate_drain(&ml->gate, 100000ULL);
    }

    /* Force-unmount every active mount of this filesystem and revoke any open FDs' vnodes. */
    for (;;) {
        mb_mount_t *target = nullptr;
        for (size_t i = 0U; i < g_mount_edge_count; i++) {
            mb_mount_t *m = g_mount_edges[i].child_mnt;
            if (m != nullptr && strcmp(m->fstype, fstype) == 0) {
                target = m;
                break;
            }
        }
        if (target == nullptr) {
            break;
        }
        mb_vfs_unregister_mount(target);
        mb_vnode_t *root_vp = target->root;
        target->root = nullptr;
        mb_vnode_t *cov_vp = target->covered;
        target->covered = nullptr;
        if (target->unmount != nullptr) {
            (void)target->unmount(target, true, ctx);
        }
        revoke_dynamic_mount_vnodes(target);
        atomic_thread_fence(memory_order_seq_cst);
        target->mod_lease = nullptr;
        target->unmount = nullptr;
        target->sync = nullptr;
        target->statfs = nullptr;
        if (root_vp != nullptr) {
            mb_vnode_release(root_vp);
        }
        if (cov_vp != nullptr) {
            mb_vnode_release(cov_vp);
        }
        bool empty = true;
        if (target->vnodes_tracked) {
            mb_spin_lock(&target->vnode_lock);
            target->unmounted = true;
            empty = mb_list_empty(&target->vnodes);
            mb_spin_unlock(&target->vnode_lock);
        } else {
            target->unmounted = true;
        }
        if (empty) {
            mb_kfree(target, sizeof(mb_mount_t), alignof(mb_mount_t));
        }
    }
    return MB_OK;
}

void mb_vfs_register_mount(mb_vnode_t *MB_NONNULL covered, mb_mount_t *MB_NONNULL mnt) {
    covered->mounted_here = mnt;
    if (g_mount_edge_count < MB_ARRAY_LEN(g_mount_edges)) {
        g_mount_edges[g_mount_edge_count++] = (vfs_mount_edge_t){
            .parent_mnt = covered->mount,
            .covered_ino = covered->ino,
            .child_mnt = mnt,
        };
    }
    mb_nc_purge_vnode(covered);
}

void mb_vfs_unregister_mount(mb_mount_t *MB_NONNULL mnt) {
    if (mnt->covered != nullptr && mnt->covered->mounted_here == mnt) {
        mnt->covered->mounted_here = nullptr;
    }
    for (size_t i = 0U; i < g_mount_edge_count; i++) {
        if (g_mount_edges[i].child_mnt == mnt) {
            g_mount_edges[i] = g_mount_edges[g_mount_edge_count - 1U];
            g_mount_edge_count--;
            break;
        }
    }
    mb_nc_purge_mount(mnt);
}

void mb_vfs_sync_all(mb_sleepable_t *MB_NONNULL ctx) MB_REQUIRES(ctx) {
    if (g_root_mount != nullptr && g_root_mount->sync != nullptr) {
        (void)g_root_mount->sync(g_root_mount, ctx);
    }
    for (size_t i = 0U; i < g_mount_edge_count; i++) {
        mb_mount_t *m = g_mount_edges[i].child_mnt;
        if (m != nullptr && m->sync != nullptr) {
            (void)m->sync(m, ctx);
        }
    }
}

void mb_vfs_shutdown_clean(mb_sleepable_t *MB_NONNULL ctx) MB_REQUIRES(ctx) {
    for (size_t i = 0U; i < g_mount_edge_count; i++) {
        mb_mount_t *m = g_mount_edges[i].child_mnt;
        if (m != nullptr) {
            mb_nc_purge_mount(m);
        }
    }
    if (g_root_mount != nullptr) {
        mb_nc_purge_mount(g_root_mount);
    }
    (void)mb_kern_epoch_poll();
    (void)mb_kern_epoch_poll();
    mb_vfs_sync_all(ctx);
    for (size_t i = 0U; i < g_mount_edge_count; i++) {
        mb_mount_t *m = g_mount_edges[i].child_mnt;
        if (m != nullptr && m->unmount != nullptr) {
            (void)m->unmount(m, true, ctx);
        }
    }
    if (g_root_mount != nullptr && g_root_mount->unmount != nullptr) {
        (void)g_root_mount->unmount(g_root_mount, true, ctx);
    }
}

static bool parse_fsid_arg(const char *MB_NONNULL s, uint64_t *MB_NONNULL out_fsid) {
    if (strncmp(s, "FSID:", 5U) != 0) {
        return false;
    }
    const char *p = s + 5U;
    if (*p < '0' || *p > '9') {
        return false;
    }
    uint64_t val = 0ULL;
    while (*p >= '0' && *p <= '9') {
        val = val * 10ULL + (uint64_t)(*p - '0');
        p++;
    }
    *out_fsid = val;
    return true;
}

mb_errno_t mb_vfs_unmount(const char *MB_NONNULL mountpoint, bool force,
                          mb_sleepable_t *MB_NONNULL ctx) MB_REQUIRES(ctx) {
    uint64_t target_fsid = 0ULL;
    bool by_fsid = parse_fsid_arg(mountpoint, &target_fsid);

    for (size_t i = 0U; i < g_mount_edge_count; i++) {
        mb_mount_t *m = g_mount_edges[i].child_mnt;
        if (m == nullptr) {
            continue;
        }
        bool match = by_fsid ? (m->fsid == target_fsid) : (strcmp(m->mountpoint, mountpoint) == 0);
        if (match) {
            if (m->sync != nullptr) {
                (void)m->sync(m, ctx);
            }
            mb_vfs_unregister_mount(m);
            (void)mb_kern_epoch_poll();
            (void)mb_kern_epoch_poll();
            mb_vnode_t *root_vp = m->root;
            m->root = nullptr;
            mb_vnode_t *cov_vp = m->covered;
            m->covered = nullptr;
            mb_errno_t err = (m->unmount != nullptr) ? m->unmount(m, force, ctx) : MB_OK;
            if (m->mod_lease != nullptr && m->vnodes_tracked) {
                revoke_dynamic_mount_vnodes(m);
                atomic_thread_fence(memory_order_seq_cst);
                m->mod_lease = nullptr;
                m->unmount = nullptr;
                m->sync = nullptr;
                m->statfs = nullptr;
            }
            if (root_vp != nullptr) {
                mb_vnode_release(root_vp);
            }
            if (cov_vp != nullptr) {
                mb_vnode_release(cov_vp);
            }
            bool can_free = true;
            if (m->vnodes_tracked) {
                mb_spin_lock(&m->vnode_lock);
                m->unmounted = true;
                can_free = mb_list_empty(&m->vnodes);
                mb_spin_unlock(&m->vnode_lock);
            } else {
                m->unmounted = true;
            }
            if (can_free) {
                mb_kfree(m, sizeof(mb_mount_t), alignof(mb_mount_t));
            }
            return err;
        }
    }
    return MB_EINVAL;
}

size_t mb_vfs_list_mounts(mb_mount_t *MB_NULLABLE *MB_NONNULL out, size_t max_out) {
    size_t n = 0U;
    if (g_root_mount != nullptr) {
        if (n < max_out) {
            out[n] = g_root_mount;
        }
        n++;
    }
    for (size_t i = 0U; i < g_mount_edge_count; i++) {
        if (g_mount_edges[i].child_mnt != nullptr) {
            if (n < max_out) {
                out[n] = g_mount_edges[i].child_mnt;
            }
            n++;
        }
    }
    return n;
}

void mb_vfs_set_sigpipe_cb(void (*MB_NULLABLE cb)(void)) {
    g_sigpipe_cb = cb;
}

void mb_vfs_set_pending_sig_cb(bool (*MB_NULLABLE cb)(void)) {
    g_pending_sig_cb = cb;
}

bool mb_vfs_has_pending_signal(void) {
    return (g_pending_sig_cb != nullptr) && g_pending_sig_cb();
}

void mb_vfs_notify_sigpipe(void);
void mb_vfs_notify_sigpipe(void) {
    if (g_sigpipe_cb != nullptr) {
        g_sigpipe_cb();
    }
}

void mb_vfs_init(void) {
    if (g_vnode_zone == nullptr) {
        g_vnode_zone = mb_zone_create("vnode", sizeof(mb_vnode_t), alignof(mb_vnode_t));
    }
    mb_nc_init();
}

void mb_vfs_set_root(mb_mount_t *MB_NONNULL mnt) {
    g_root_mount = mnt;
}

mb_vnode_t *MB_NULLABLE mb_vfs_root(void) {
    if (g_root_mount == nullptr || g_root_mount->root == nullptr) {
        return nullptr;
    }
    mb_vnode_retain(g_root_mount->root);
    return g_root_mount->root;
}

mb_vnode_t *MB_NULLABLE mb_vnode_alloc(mb_mount_t *MB_NONNULL mnt, enum mb_vtype vtype,
                                       uint64_t ino, const mb_vops_t *MB_NONNULL ops,
                                       void *MB_NULLABLE priv) {
    if (g_vnode_zone == nullptr) {
        mb_vfs_init();
    }
    mb_vnode_t *vp = (mb_vnode_t *)mb_zone_alloc(g_vnode_zone);
    if (vp == nullptr) {
        return nullptr;
    }
    memset(vp, 0, sizeof(*vp));
    mb_ref_init(&vp->refs, 1U);
    atomic_init(&vp->state, (uint8_t)MB_VSTATE_ACTIVE);
    vp->vtype = vtype;
    vp->ino = ino;
    vp->mount = mnt;
    vp->ops = ops;
    vp->priv = priv;
    mb_spin_init_rank(&vp->lock, MB_RANK_VFS);
    mb_list_init(&vp->mnt_link);
    if (mnt->vnodes_tracked) {
        mb_spin_lock(&mnt->vnode_lock);
        mb_list_push_back(&mnt->vnodes, &vp->mnt_link);
        mb_spin_unlock(&mnt->vnode_lock);
    }
    return vp;
}

void mb_vnode_retain(mb_vnode_t *MB_NONNULL vp) {
    mb_ref_acquire(&vp->refs);
}

bool mb_vnode_retain_unless_dead(mb_vnode_t *MB_NONNULL vp) {
    enum mb_vstate st = (enum mb_vstate)atomic_load_explicit(&vp->state, memory_order_acquire);
    if (st == MB_VSTATE_RECLAIMING || st == MB_VSTATE_DEAD) {
        return false;
    }
    if (!mb_ref_acquire_unless_zero(&vp->refs)) {
        return false;
    }
    st = (enum mb_vstate)atomic_load_explicit(&vp->state, memory_order_acquire);
    if (st == MB_VSTATE_RECLAIMING || st == MB_VSTATE_DEAD) {
        mb_vnode_release(vp);
        return false;
    }
    return true;
}

void mb_vnode_release(mb_vnode_t *MB_NONNULL vp) {
    if (!mb_ref_release(&vp->refs)) {
        return;
    }
    mb_mount_t *mnt = vp->mount;
    atomic_store_explicit(&vp->state, (uint8_t)MB_VSTATE_RECLAIMING, memory_order_release);
    if (vp->ops->reclaim != nullptr) {
        mb_lease_t *ml = mnt->mod_lease;
        if (ml == nullptr) {
            vp->ops->reclaim(vp);
        } else if (mb_is_ok(mb_lease_enter(ml))) {
            vp->ops->reclaim(vp);
            mb_lease_leave(ml);
        }
    }
    atomic_store_explicit(&vp->state, (uint8_t)MB_VSTATE_DEAD, memory_order_release);
    bool free_mnt = false;
    if (mnt->vnodes_tracked) {
        mb_spin_lock(&mnt->vnode_lock);
        if (!mb_list_empty(&vp->mnt_link)) {
            mb_list_remove(&vp->mnt_link);
        }
        if (mnt->unmounted && mb_list_empty(&mnt->vnodes)) {
            free_mnt = true;
        }
        mb_spin_unlock(&mnt->vnode_lock);
    }
    mb_zone_free(g_vnode_zone, vp);
    if (free_mnt) {
        mb_kfree(mnt, sizeof(mb_mount_t), alignof(mb_mount_t));
    }
}

static mb_mount_t *MB_NULLABLE find_mounted_here(const mb_vnode_t *MB_NONNULL vp) {
    if (vp->mounted_here != nullptr) {
        return vp->mounted_here;
    }
    for (size_t i = 0U; i < g_mount_edge_count; i++) {
        if (g_mount_edges[i].parent_mnt == vp->mount && g_mount_edges[i].covered_ino == vp->ino) {
            return g_mount_edges[i].child_mnt;
        }
    }
    return nullptr;
}

static mb_vnode_t *MB_NONNULL cross_mounts_down(mb_vnode_t *MB_NONNULL vp) {
    for (;;) {
        mb_mount_t *m = find_mounted_here(vp);
        if (m == nullptr || m->root == nullptr) {
            break;
        }
        mb_vnode_t *next = m->root;
        mb_vnode_retain(next);
        mb_vnode_release(vp);
        vp = next;
    }
    return vp;
}

static mb_errno_t lookup_internal(mb_vnode_t *MB_NULLABLE start_dir,
                                  mb_vnode_t *MB_NULLABLE proc_root, const char *MB_NONNULL path,
                                  bool follow_last, bool cap_confined, uint32_t sym_depth,
                                  mb_vnode_t *MB_NULLABLE *MB_NONNULL out_vp) {
    if (path[0] == '\0') {
        return MB_ENOENT;
    }
    if (sym_depth > 8U) {
        return MB_ELOOP;
    }
    if (cap_confined) {
        if (path[0] == '/') {
            return (sym_depth == 0U) ? MB_ECAPMODE : MB_ENOTCAPABLE;
        }
        if (start_dir == nullptr) {
            return MB_ECAPMODE;
        }
    }

    mb_vnode_t *cur = nullptr;
    const char *p = path;
    int32_t cap_depth = 0;
    if (p[0] == '/') {
        if (proc_root != nullptr) {
            mb_vnode_retain(proc_root);
            cur = proc_root;
        } else {
            cur = mb_vfs_root();
        }
        while (*p == '/') {
            p++;
        }
    } else if (start_dir != nullptr) {
        mb_vnode_retain(start_dir);
        cur = start_dir;
    } else if (proc_root != nullptr) {
        mb_vnode_retain(proc_root);
        cur = proc_root;
    } else {
        cur = mb_vfs_root();
    }
    if (cur == nullptr) {
        return MB_ENOENT;
    }
    cur = cross_mounts_down(cur);

    while (*p != '\0') {
        if (cur->vtype != MB_VDIR) {
            mb_vnode_release(cur);
            return MB_ENOTDIR;
        }

        char comp[256];
        size_t clen = 0U;
        while (*p != '\0' && *p != '/') {
            if (clen + 1U >= sizeof(comp)) {
                mb_vnode_release(cur);
                return MB_ENAMETOOLONG;
            }
            comp[clen++] = *p++;
        }
        comp[clen] = '\0';
        bool trailing_slash = (*p == '/');
        while (*p == '/') {
            p++;
        }
        bool is_last = (*p == '\0');

        if (clen == 1U && comp[0] == '.') {
            continue;
        }
        if (clen == 2U && comp[0] == '.' && comp[1] == '.') {
            if (cap_confined && cap_depth <= 0) {
                mb_vnode_release(cur);
                return MB_ENOTCAPABLE;
            }
            if (cap_confined) {
                cap_depth--;
            }
            /* Clamp '..' at process chroot / jail root so jailed processes cannot escape. */
            if (proc_root != nullptr && vnode_same(cur, proc_root)) {
                continue;
            }
            /* Cross mount point upward if at a mount root. */
            if (cur == cur->mount->root && cur->mount->covered != nullptr) {
                mb_vnode_t *cov = cur->mount->covered;
                if (proc_root != nullptr && vnode_same(cov, proc_root)) {
                    mb_vnode_retain(cov);
                    mb_vnode_release(cur);
                    cur = cov;
                    continue;
                }
                mb_vnode_retain(cov);
                mb_vnode_release(cur);
                cur = cov;
            }
            if (cur->parent != nullptr) {
                mb_vnode_t *par = cur->parent;
                mb_vnode_retain(par);
                mb_vnode_release(cur);
                cur = par;
            }
            continue;
        }

        if (cur->ops->lookup == nullptr) {
            mb_vnode_release(cur);
            return MB_ENOTDIR;
        }
        mb_vnode_t *next = mb_nc_lookup(cur, comp);
        if (next == nullptr) {
            mb_lease_t *vml = nullptr;
            mb_errno_t err = mb_vnode_enter_lease(cur, &vml);
            if (mb_is_ok(err)) {
                err = cur->ops->lookup(cur, comp, &next);
                mb_vnode_leave_lease(vml);
            }
            if (mb_is_err(err) || next == nullptr) {
                mb_vnode_release(cur);
                return mb_is_err(err) ? err : MB_ENOENT;
            }
            if (next->vtype != MB_VLNK) {
                mb_nc_enter(cur, comp, next);
            }
        }
        next = cross_mounts_down(next);

        if (next->vtype == MB_VLNK && (!is_last || trailing_slash || follow_last)) {
            char target[256];
            size_t tlen = 0U;
            if (next->ops->readlink == nullptr) {
                mb_vnode_release(next);
                mb_vnode_release(cur);
                return MB_EINVAL;
            }
            mb_errno_t err = next->ops->readlink(next, target, sizeof(target) - 1U, &tlen);
            mb_vnode_release(next);
            if (mb_is_err(err)) {
                mb_vnode_release(cur);
                return err;
            }
            target[tlen] = '\0';
            mb_vnode_t *resolved = nullptr;
            err = lookup_internal(cur, proc_root, target, true, cap_confined, sym_depth + 1U,
                                  &resolved);
            mb_vnode_release(cur);
            if (mb_is_err(err) || resolved == nullptr) {
                return mb_is_err(err) ? err : MB_ENOENT;
            }
            cur = resolved;
            if (trailing_slash && cur->vtype != MB_VDIR) {
                mb_vnode_release(cur);
                return MB_ENOTDIR;
            }
            continue;
        }

        mb_vnode_release(cur);
        cur = next;
        if (cap_confined) {
            cap_depth++;
        }
        if (trailing_slash && cur->vtype != MB_VDIR) {
            mb_vnode_release(cur);
            return MB_ENOTDIR;
        }
    }

    *out_vp = cur;
    return MB_OK;
}

mb_errno_t mb_vfs_lookup_at(mb_vnode_t *MB_NULLABLE start_dir, const char *MB_NONNULL path,
                            bool follow_last, mb_vnode_t *MB_NULLABLE *MB_NONNULL out_vp) {
    mb_vnode_t *proc_root = (g_proc_root_cb != nullptr) ? g_proc_root_cb() : nullptr;
    mb_errno_t err = lookup_internal(start_dir, proc_root, path, follow_last, false, 0U, out_vp);
    if (proc_root != nullptr) {
        mb_vnode_release(proc_root);
    }
    return err;
}

mb_errno_t mb_vfs_lookup_at_cap(mb_vnode_t *MB_NULLABLE start_dir, const char *MB_NONNULL path,
                                bool follow_last, bool cap_confined,
                                mb_vnode_t *MB_NULLABLE *MB_NONNULL out_vp) {
    mb_vnode_t *proc_root = (g_proc_root_cb != nullptr) ? g_proc_root_cb() : nullptr;
    mb_errno_t err =
        lookup_internal(start_dir, proc_root, path, follow_last, cap_confined, 0U, out_vp);
    if (proc_root != nullptr) {
        mb_vnode_release(proc_root);
    }
    return err;
}

mb_errno_t mb_vfs_lookup_parent_at(mb_vnode_t *MB_NULLABLE start_dir, const char *MB_NONNULL path,
                                   mb_vnode_t *MB_NULLABLE *MB_NONNULL out_dir,
                                   char *MB_NONNULL out_leaf, size_t leaf_cap) {
    size_t len = strnlen(path, 512U);
    if (len == 0U || len >= 512U) {
        return len == 0U ? MB_ENOENT : MB_ENAMETOOLONG;
    }
    while (len > 1U && path[len - 1U] == '/') {
        len--;
    }
    size_t slash = len;
    while (slash > 0U && path[slash - 1U] != '/') {
        slash--;
    }

    size_t leaf_len = len - slash;
    if (leaf_len == 0U || leaf_len + 1U > leaf_cap) {
        return leaf_len == 0U ? MB_EINVAL : MB_ENAMETOOLONG;
    }
    memcpy(out_leaf, path + slash, leaf_len);
    out_leaf[leaf_len] = '\0';

    if (slash == 0U) {
        mb_vnode_t *dir = (start_dir != nullptr) ? start_dir : mb_vfs_root();
        if (dir == nullptr) {
            return MB_ENOENT;
        }
        if (start_dir != nullptr) {
            mb_vnode_retain(dir);
        }
        if (dir->vtype != MB_VDIR) {
            mb_vnode_release(dir);
            return MB_ENOTDIR;
        }
        *out_dir = dir;
        return MB_OK;
    }

    char parent_path[512];
    size_t plen = (slash == 1U && path[0] == '/') ? 1U : slash - 1U;
    memcpy(parent_path, path, plen);
    parent_path[plen] = '\0';

    mb_vnode_t *dir = nullptr;
    mb_errno_t err = mb_vfs_lookup_at(start_dir, parent_path, true, &dir);
    if (mb_is_err(err) || dir == nullptr) {
        return mb_is_err(err) ? err : MB_ENOENT;
    }
    if (dir->vtype != MB_VDIR) {
        mb_vnode_release(dir);
        return MB_ENOTDIR;
    }
    *out_dir = dir;
    return MB_OK;
}

mb_errno_t mb_vfs_open_at(mb_vnode_t *MB_NULLABLE start_dir, const char *MB_NONNULL path,
                          uint32_t flags, uint32_t mode, uint32_t uid, uint32_t gid,
                          mb_file_t *MB_NULLABLE *MB_NONNULL out_file) {
    bool follow = (flags & MB_O_NOFOLLOW) == 0U;
    mb_vnode_t *vp = nullptr;
    mb_errno_t err = mb_vfs_lookup_at(start_dir, path, follow, &vp);

    if (mb_is_err(err)) {
        if (err.code != MB_ENOENT.code || (flags & MB_O_CREAT) == 0U) {
            return err;
        }
        mb_vnode_t *dir = nullptr;
        char leaf[256];
        err = mb_vfs_lookup_parent_at(start_dir, path, &dir, leaf, sizeof(leaf));
        if (mb_is_err(err) || dir == nullptr) {
            return mb_is_err(err) ? err : MB_ENOENT;
        }
        if (dir->ops->create == nullptr) {
            mb_vnode_release(dir);
            return MB_EROFS;
        }
        mb_lease_t *vml = nullptr;
        err = mb_vnode_enter_lease(dir, &vml);
        if (mb_is_ok(err)) {
            err = dir->ops->create(dir, leaf, mode & 07777U, uid, gid, &vp);
            mb_vnode_leave_lease(vml);
        }
        mb_vnode_release(dir);
        if (mb_is_err(err) || vp == nullptr) {
            return mb_is_err(err) ? err : MB_EIO;
        }
    } else {
        if ((flags & (MB_O_CREAT | MB_O_EXCL)) == (MB_O_CREAT | MB_O_EXCL)) {
            mb_vnode_release(vp);
            return MB_EEXIST;
        }
        if ((flags & MB_O_NOFOLLOW) != 0U && vp->vtype == MB_VLNK) {
            mb_vnode_release(vp);
            return MB_EMLINK;
        }
        if ((flags & MB_O_DIRECTORY) != 0U && vp->vtype != MB_VDIR) {
            mb_vnode_release(vp);
            return MB_ENOTDIR;
        }
        uint32_t acc = flags & MB_O_ACCMODE;
        if (vp->vtype == MB_VDIR && (acc == MB_O_WRONLY || acc == MB_O_RDWR)) {
            mb_vnode_release(vp);
            return MB_EISDIR;
        }
        if ((flags & MB_O_TRUNC) != 0U && vp->vtype == MB_VREG && vp->ops->truncate != nullptr) {
            err = vp->ops->truncate(vp, 0ULL);
            if (mb_is_err(err)) {
                mb_vnode_release(vp);
                return err;
            }
        }
    }

    mb_file_t *f = nullptr;
    if (vp->vtype == MB_VCHR && vp->ops->is_bpf != nullptr && vp->ops->is_bpf(vp)) {
        mb_netstack_t *bns = (g_proc_netstack_cb != nullptr) ? g_proc_netstack_cb() : nullptr;
        mb_netstack_t *eff_ns = (bns != nullptr) ? bns : mb_netstack_default();
        mb_bpf_desc_t *bpf = nullptr;
        mb_errno_t berr = mb_bpf_open(eff_ns, &bpf);
        if (bns != nullptr) {
            mb_netstack_release(bns);
        }
        if (mb_is_err(berr) || bpf == nullptr) {
            mb_vnode_release(vp);
            return mb_is_err(berr) ? berr : MB_ENOMEM;
        }
        f = mb_file_alloc_bpf(bpf, vp, flags);
        mb_bpf_release(bpf);
    }
    if (f == nullptr && vp->vtype == MB_VCHR && vp->ops->is_auditpipe != nullptr &&
        vp->ops->is_auditpipe(vp)) {
        mb_auditpipe_t *ap = nullptr;
        mb_errno_t aerr = mb_auditpipe_open(&ap);
        if (mb_is_err(aerr) || ap == nullptr) {
            mb_vnode_release(vp);
            return mb_is_err(aerr) ? aerr : MB_ENOMEM;
        }
        f = mb_file_alloc_auditpipe(ap, vp, flags);
        mb_auditpipe_release(ap);
    }
    if (f == nullptr && vp->vtype == MB_VCHR && vp->ops->is_pf != nullptr &&
        vp->ops->is_pf(vp)) {
        mb_netstack_t *ns = (g_proc_netstack_cb != nullptr) ? g_proc_netstack_cb() : nullptr;
        if (ns == nullptr) {
            ns = mb_netstack_default();
        }
        f = mb_file_alloc_pf(ns, vp, flags);
    }
    if (f == nullptr && vp->vtype == MB_VCHR && vp->ops->get_tuntap_dev != nullptr) {
        bool is_tap = false;
        int unit = -1;
        if (vp->ops->get_tuntap_dev(vp, &is_tap, &unit)) {
            mb_netstack_t *ns = (g_proc_netstack_cb != nullptr) ? g_proc_netstack_cb() : nullptr;
            if (ns == nullptr) {
                ns = mb_netstack_default();
            }
            mb_tuntap_dev_t *tt = nullptr;
            mb_errno_t terr = mb_tuntap_open(ns, is_tap, unit, &tt);
            if (mb_is_err(terr) || tt == nullptr) {
                mb_vnode_release(vp);
                return mb_is_err(terr) ? terr : MB_ENOMEM;
            }
            f = mb_file_alloc_tuntap(tt, vp, flags);
            mb_tuntap_release(tt);
        }
    }
    if (f == nullptr && vp->vtype == MB_VCHR && vp->ops->get_accel_dev != nullptr) {
        uint8_t akind = 0U;
        uint32_t aminor = 0U;
        if (vp->ops->get_accel_dev(vp, &akind, &aminor)) {
            if (akind == 1U || akind == 2U) {
                mb_drm_client_t *cl = nullptr;
                mb_errno_t derr = mb_drm_client_open(akind == 2U, aminor, &cl);
                if (mb_is_err(derr) || cl == nullptr) {
                    mb_vnode_release(vp);
                    return mb_is_err(derr) ? derr : MB_ENXIO;
                }
                f = mb_file_alloc_drm(cl, vp, flags);
                mb_drm_client_release(cl);
            } else if (akind == 3U) {
                if (mb_accel_media_get(aminor) == nullptr) {
                    mb_vnode_release(vp);
                    return MB_ENXIO;
                }
                f = mb_file_alloc_media(aminor, vp, flags);
            } else if (akind == 4U) {
                if (mb_accel_npu_get(aminor) == nullptr) {
                    mb_vnode_release(vp);
                    return MB_ENXIO;
                }
                f = mb_file_alloc_npu(aminor, vp, flags);
            }
        }
    }
    if (f == nullptr && vp->vtype == MB_VCHR && vp->ops->get_av_dev != nullptr) {
        uint8_t avkind = 0U;
        uint32_t avunit = 0U;
        if (vp->ops->get_av_dev(vp, &avkind, &avunit)) {
            if (avkind == 1U) {
                mb_evdev_client_t *cl = nullptr;
                mb_errno_t eerr = mb_evdev_open(avunit, &cl);
                if (mb_is_err(eerr) || cl == nullptr) {
                    mb_vnode_release(vp);
                    return mb_is_err(eerr) ? eerr : MB_ENXIO;
                }
                f = mb_file_alloc_evdev(cl, vp, flags);
                mb_evdev_release(cl);
            } else if (avkind == 2U) {
                mb_dsp_client_t *cl = nullptr;
                mb_errno_t derr = mb_dsp_open(avunit, flags, &cl);
                if (mb_is_err(derr) || cl == nullptr) {
                    mb_vnode_release(vp);
                    return mb_is_err(derr) ? derr : MB_ENXIO;
                }
                f = mb_file_alloc_dsp(cl, vp, flags);
                mb_dsp_release(cl);
            } else if (avkind == 3U) {
                uint32_t mu = (avunit == UINT32_MAX) ? mb_sound_default_unit() : avunit;
                if (mb_sound_get(mu) == nullptr) {
                    mb_vnode_release(vp);
                    return MB_ENXIO;
                }
                f = mb_file_alloc_mixer(avunit, vp, flags);
            }
        }
    }
    if (f == nullptr && vp->vtype == MB_VCHR && vp->ops->get_tty != nullptr) {
        mb_tty_t *tty = vp->ops->get_tty(vp);
        if (tty != nullptr) {
            f = mb_file_alloc_tty(tty, vp, flags);
        }
    }
    if (f == nullptr) {
        f = mb_file_alloc_vnode(vp, flags);
    }
    mb_vnode_release(vp);
    if (f == nullptr) {
        return MB_ENOMEM;
    }
    *out_file = f;
    return MB_OK;
}

mb_errno_t mb_vfs_realpath(mb_vnode_t *MB_NONNULL vp, char *MB_NONNULL buf, size_t cap) {
    if (cap < 2U) {
        return MB_ERANGE;
    }
    mb_vnode_t *proc_root = (g_proc_root_cb != nullptr) ? g_proc_root_cb() : nullptr;
    const char *parts[32];
    size_t n = 0U;
    mb_vnode_t *cur = vp;
    while (cur != nullptr && n < 32U) {
        if (proc_root != nullptr && vnode_same(cur, proc_root)) {
            break;
        }
        if (cur == cur->mount->root && cur->mount->covered != nullptr) {
            cur = cur->mount->covered;
            continue;
        }
        if (cur->parent == nullptr || cur->parent == cur) {
            break;
        }
        parts[n++] = cur->name;
        cur = cur->parent;
    }
    if (proc_root != nullptr) {
        mb_vnode_release(proc_root);
    }
    if (n == 0U) {
        buf[0] = '/';
        buf[1] = '\0';
        return MB_OK;
    }
    size_t pos = 0U;
    for (size_t i = n; i > 0U; i--) {
        const char *s = parts[i - 1U];
        size_t slen = strnlen(s, 64U);
        if (pos + 1U + slen + 1U > cap) {
            return MB_ERANGE;
        }
        buf[pos++] = '/';
        memcpy(buf + pos, s, slen);
        pos += slen;
    }
    buf[pos] = '\0';
    return MB_OK;
}
