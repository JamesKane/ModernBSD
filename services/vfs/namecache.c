/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026, James R Kane */
/*
 * Layer 5 Lock-Free VFS Name Cache over L3 Epoch/SMR reclamation
 * (docs/lld/reclamation.md). Zero raw-boundary lines.
 */

#include <core/epoch.h>
#include <core/mem.h>
#include <core/page_cache.h>
#include <mb/mem.h>
#include <services/vfs.h>
#include <stdatomic.h>

constexpr size_t NC_BUCKETS = 256U;
constexpr size_t NC_MAX_ENTRIES = 1024U;

typedef struct mb_nc_entry {
    _Atomic(struct mb_nc_entry *MB_NULLABLE) next;
    struct mb_nc_entry *MB_NULLABLE retire_next;
    mb_mount_t *MB_NONNULL parent_mnt;
    uint64_t parent_ino;
    mb_vnode_t *MB_NONNULL target;
    uint32_t hash;
    uint16_t name_len;
    atomic_bool valid;
    char name[64];
    mb_epoch_node_t rcu;
} mb_nc_entry_t;

static _Atomic(mb_nc_entry_t *MB_NULLABLE) g_buckets[NC_BUCKETS];
static mb_spinlock_t g_nc_lock = MB_SPINLOCK_INIT_RANK(MB_RANK_NAMECACHE);
static size_t g_nc_count MB_GUARDED_BY(g_nc_lock) = 0U;
static bool g_nc_ready = false;

static uint32_t nc_hash(const mb_mount_t *MB_NONNULL mnt, uint64_t ino, const char *MB_NONNULL name,
                        size_t len) {
    uint32_t h = 2166136261U ^ (uint32_t)ino ^ (uint32_t)(ino >> 32) ^ (uint32_t)mnt->fsid;
    for (size_t i = 0U; i < len; i++) {
        h ^= (uint8_t)name[i];
        h *= 16777619U;
    }
    return h;
}

static void nc_free_entry_cb(mb_epoch_node_t *MB_NONNULL node) {
    mb_nc_entry_t *e = MB_CONTAINER_OF(node, mb_nc_entry_t, rcu);
    mb_vnode_release(e->target);
    mb_kfree(e, sizeof(mb_nc_entry_t), alignof(mb_nc_entry_t));
}

/* Retire a list of unlinked entries OUTSIDE g_nc_lock so callbacks may safely reclaim vnodes. */
static void nc_retire_list(mb_nc_entry_t *MB_NULLABLE dead, bool poll_now) {
    while (dead != nullptr) {
        mb_nc_entry_t *nxt = dead->retire_next;
        dead->retire_next = nullptr;
        mb_kern_epoch_retire(&dead->rcu, nc_free_entry_cb);
        dead = nxt;
    }
    if (poll_now) {
        (void)mb_kern_epoch_poll();
    }
}

static size_t nc_shrink_cb(void *MB_NULLABLE ctx, size_t target_pages) MB_REQUIRES(!&g_nc_lock) {
    (void)ctx;
    size_t want = target_pages * 4U;
    size_t evicted = 0U;
    mb_nc_entry_t *dead = nullptr;

    mb_spin_lock(&g_nc_lock);
    for (size_t b = 0U; b < NC_BUCKETS && evicted < want; b++) {
        mb_nc_entry_t *cur = atomic_load_explicit(&g_buckets[b], memory_order_relaxed);
        mb_nc_entry_t *prev = nullptr;
        while (cur != nullptr && evicted < want) {
            mb_nc_entry_t *nxt = atomic_load_explicit(&cur->next, memory_order_relaxed);
            if (prev == nullptr) {
                atomic_store_explicit(&g_buckets[b], nxt, memory_order_release);
            } else {
                atomic_store_explicit(&prev->next, nxt, memory_order_release);
            }
            atomic_store_explicit(&cur->valid, false, memory_order_release);
            if (g_nc_count > 0U) {
                g_nc_count--;
            }
            cur->retire_next = dead;
            dead = cur;
            evicted++;
            cur = nxt;
        }
    }
    mb_spin_unlock(&g_nc_lock);
    nc_retire_list(dead, true);
    return evicted / 4U;
}

void mb_nc_init(void) {
    if (g_nc_ready) {
        return;
    }
    for (size_t i = 0U; i < NC_BUCKETS; i++) {
        atomic_init(&g_buckets[i], nullptr);
    }
    g_nc_ready = true;
    static const mb_shrinker_t k_nc_shrinker = {
        .name = "vfs-namecache",
        .shrink = nc_shrink_cb,
        .ctx = nullptr,
    };
    mb_shrinker_register(&k_nc_shrinker);
}

mb_vnode_t *MB_NULLABLE mb_nc_lookup(mb_vnode_t *MB_NONNULL parent, const char *MB_NONNULL name) {
    if (!g_nc_ready) {
        return nullptr;
    }
    size_t len = strnlen(name, 64U);
    if (len == 0U || len >= 64U) {
        return nullptr;
    }
    uint32_t h = nc_hash(parent->mount, parent->ino, name, len);
    size_t b = (size_t)(h & (NC_BUCKETS - 1U));

    mb_vnode_t *found = nullptr;
    mb_kern_epoch_enter();
    mb_nc_entry_t *cur = atomic_load_explicit(&g_buckets[b], memory_order_acquire);
    while (cur != nullptr) {
        if (atomic_load_explicit(&cur->valid, memory_order_acquire) && cur->hash == h &&
            cur->name_len == (uint16_t)len && cur->parent_mnt == parent->mount &&
            cur->parent_ino == parent->ino && memcmp(cur->name, name, len) == 0) {
            if (mb_vnode_retain_unless_dead(cur->target)) {
                found = cur->target;
            }
            break;
        }
        cur = atomic_load_explicit(&cur->next, memory_order_acquire);
    }
    mb_kern_epoch_exit();
    return found;
}

void mb_nc_enter(mb_vnode_t *MB_NONNULL parent, const char *MB_NONNULL name,
                 mb_vnode_t *MB_NULLABLE target) MB_REQUIRES(!&g_nc_lock) {
    if (!g_nc_ready || target == nullptr) {
        return;
    }
    if (strcmp(parent->mount->fstype, "devfs") == 0) {
        return; /* Keep /dev dynamic devices uncached for immediate orphan visibility. */
    }
    size_t len = strnlen(name, 64U);
    if (len == 0U || len >= 64U) {
        return;
    }
    uint32_t h = nc_hash(parent->mount, parent->ino, name, len);
    size_t b = (size_t)(h & (NC_BUCKETS - 1U));

    mb_nc_entry_t *ne = (mb_nc_entry_t *)mb_kmalloc(sizeof(mb_nc_entry_t), alignof(mb_nc_entry_t));
    if (ne == nullptr) {
        return;
    }
    memset(ne, 0, sizeof(*ne));
    ne->parent_mnt = parent->mount;
    ne->parent_ino = parent->ino;
    mb_vnode_retain(target);
    ne->target = target;
    ne->hash = h;
    ne->name_len = (uint16_t)len;
    memcpy(ne->name, name, len);
    ne->name[len] = '\0';
    atomic_init(&ne->valid, true);

    mb_nc_entry_t *dead = nullptr;
    mb_spin_lock(&g_nc_lock);
    if (g_nc_count >= NC_MAX_ENTRIES) {
        mb_spin_unlock(&g_nc_lock);
        mb_vnode_release(target);
        mb_kfree(ne, sizeof(mb_nc_entry_t), alignof(mb_nc_entry_t));
        return;
    }
    /* Remove any existing duplicate for (parent, name) before inserting. */
    mb_nc_entry_t *cur = atomic_load_explicit(&g_buckets[b], memory_order_relaxed);
    mb_nc_entry_t *prev = nullptr;
    while (cur != nullptr) {
        mb_nc_entry_t *nxt = atomic_load_explicit(&cur->next, memory_order_relaxed);
        if (cur->hash == h && cur->name_len == (uint16_t)len &&
            cur->parent_mnt == parent->mount && cur->parent_ino == parent->ino &&
            memcmp(cur->name, name, len) == 0) {
            if (prev == nullptr) {
                atomic_store_explicit(&g_buckets[b], nxt, memory_order_release);
            } else {
                atomic_store_explicit(&prev->next, nxt, memory_order_release);
            }
            atomic_store_explicit(&cur->valid, false, memory_order_release);
            if (g_nc_count > 0U) {
                g_nc_count--;
            }
            cur->retire_next = dead;
            dead = cur;
            cur = nxt;
            continue;
        }
        prev = cur;
        cur = nxt;
    }
    mb_nc_entry_t *head = atomic_load_explicit(&g_buckets[b], memory_order_relaxed);
    atomic_init(&ne->next, head);
    atomic_store_explicit(&g_buckets[b], ne, memory_order_release);
    g_nc_count++;
    mb_spin_unlock(&g_nc_lock);
    nc_retire_list(dead, false);
}

void mb_nc_purge_entry(mb_vnode_t *MB_NONNULL parent, const char *MB_NONNULL name)
    MB_REQUIRES(!&g_nc_lock) {
    if (!g_nc_ready) {
        return;
    }
    size_t len = strnlen(name, 64U);
    if (len == 0U || len >= 64U) {
        return;
    }
    uint32_t h = nc_hash(parent->mount, parent->ino, name, len);
    size_t b = (size_t)(h & (NC_BUCKETS - 1U));

    mb_nc_entry_t *dead = nullptr;
    mb_spin_lock(&g_nc_lock);
    mb_nc_entry_t *cur = atomic_load_explicit(&g_buckets[b], memory_order_relaxed);
    mb_nc_entry_t *prev = nullptr;
    while (cur != nullptr) {
        mb_nc_entry_t *nxt = atomic_load_explicit(&cur->next, memory_order_relaxed);
        if (cur->hash == h && cur->name_len == (uint16_t)len &&
            cur->parent_mnt == parent->mount && cur->parent_ino == parent->ino &&
            memcmp(cur->name, name, len) == 0) {
            if (prev == nullptr) {
                atomic_store_explicit(&g_buckets[b], nxt, memory_order_release);
            } else {
                atomic_store_explicit(&prev->next, nxt, memory_order_release);
            }
            atomic_store_explicit(&cur->valid, false, memory_order_release);
            if (g_nc_count > 0U) {
                g_nc_count--;
            }
            cur->retire_next = dead;
            dead = cur;
            cur = nxt;
            continue;
        }
        prev = cur;
        cur = nxt;
    }
    mb_spin_unlock(&g_nc_lock);
    nc_retire_list(dead, true);
}

void mb_nc_purge_vnode(mb_vnode_t *MB_NONNULL vp) MB_REQUIRES(!&g_nc_lock) {
    if (!g_nc_ready) {
        return;
    }
    mb_nc_entry_t *dead = nullptr;
    mb_spin_lock(&g_nc_lock);
    for (size_t b = 0U; b < NC_BUCKETS; b++) {
        mb_nc_entry_t *cur = atomic_load_explicit(&g_buckets[b], memory_order_relaxed);
        mb_nc_entry_t *prev = nullptr;
        while (cur != nullptr) {
            mb_nc_entry_t *nxt = atomic_load_explicit(&cur->next, memory_order_relaxed);
            if (cur->target == vp ||
                (cur->parent_mnt == vp->mount && cur->parent_ino == vp->ino)) {
                if (prev == nullptr) {
                    atomic_store_explicit(&g_buckets[b], nxt, memory_order_release);
                } else {
                    atomic_store_explicit(&prev->next, nxt, memory_order_release);
                }
                atomic_store_explicit(&cur->valid, false, memory_order_release);
                if (g_nc_count > 0U) {
                    g_nc_count--;
                }
                cur->retire_next = dead;
                dead = cur;
                cur = nxt;
                continue;
            }
            prev = cur;
            cur = nxt;
        }
    }
    mb_spin_unlock(&g_nc_lock);
    nc_retire_list(dead, true);
}

void mb_nc_purge_mount(mb_mount_t *MB_NONNULL mnt) MB_REQUIRES(!&g_nc_lock) {
    if (!g_nc_ready) {
        return;
    }
    mb_nc_entry_t *dead = nullptr;
    mb_spin_lock(&g_nc_lock);
    for (size_t b = 0U; b < NC_BUCKETS; b++) {
        mb_nc_entry_t *cur = atomic_load_explicit(&g_buckets[b], memory_order_relaxed);
        mb_nc_entry_t *prev = nullptr;
        while (cur != nullptr) {
            mb_nc_entry_t *nxt = atomic_load_explicit(&cur->next, memory_order_relaxed);
            if (cur->parent_mnt == mnt || cur->target->mount == mnt) {
                if (prev == nullptr) {
                    atomic_store_explicit(&g_buckets[b], nxt, memory_order_release);
                } else {
                    atomic_store_explicit(&prev->next, nxt, memory_order_release);
                }
                atomic_store_explicit(&cur->valid, false, memory_order_release);
                if (g_nc_count > 0U) {
                    g_nc_count--;
                }
                cur->retire_next = dead;
                dead = cur;
                cur = nxt;
                continue;
            }
            prev = cur;
            cur = nxt;
        }
    }
    mb_spin_unlock(&g_nc_lock);
    nc_retire_list(dead, true);
}
