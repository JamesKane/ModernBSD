/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026, James R Kane */
/*
 * Layer 5 FreeBSD 16 inotify watch table and event delivery
 * (docs/lld/kqueue.md). Zero raw-boundary lines.
 */

#include <core/mem.h>
#include <mb/mem.h>
#include <services/event.h>

constexpr size_t INOTIFY_MAX_INSTANCES = 32U;
constexpr size_t INOTIFY_MAX_WATCHES = 64U;
constexpr size_t INOTIFY_BUF_CAP = 8192U;

typedef struct {
    bool active;
    int32_t wd;
    const mb_mount_t *MB_NULLABLE mnt;
    uint64_t ino;
    uint32_t mask;
} inotify_watch_t;

/* Matches FreeBSD struct inotify_event wire layout (16-byte header + padded name). */
typedef struct {
    int32_t wd;
    uint32_t mask;
    uint32_t cookie;
    uint32_t len;
} inotify_wire_hdr_t;

struct mb_inotify {
    mb_refcount_t refs;
    mb_spinlock_t lock;
    mb_wait_list_t waiters MB_GUARDED_BY(lock);
    int32_t next_wd MB_GUARDED_BY(lock);
    inotify_watch_t watches[INOTIFY_MAX_WATCHES] MB_GUARDED_BY(lock);
    uint8_t ring[INOTIFY_BUF_CAP] MB_GUARDED_BY(lock);
    size_t head MB_GUARDED_BY(lock);
    size_t tail MB_GUARDED_BY(lock);
    size_t len MB_GUARDED_BY(lock);
};

static mb_spinlock_t g_ino_tbl_lock = MB_SPINLOCK_INIT_RANK(MB_RANK_INOTIFY);
static mb_inotify_t *MB_NULLABLE g_ino_list[INOTIFY_MAX_INSTANCES] MB_GUARDED_BY(g_ino_tbl_lock);

static void inotify_push_locked(mb_inotify_t *MB_NONNULL ino, int32_t wd, uint32_t mask,
                                uint32_t cookie, const char *MB_NULLABLE name)
    MB_REQUIRES(ino->lock) {
    size_t nlen = 0U;
    size_t padded = 0U;
    if (name != nullptr && name[0] != '\0') {
        nlen = strnlen(name, 255U);
        padded = (nlen + 1U + 15U) & ~(size_t)15U;
    }
    size_t total = sizeof(inotify_wire_hdr_t) + padded;
    if (ino->len + total > INOTIFY_BUF_CAP) {
        return;
    }
    inotify_wire_hdr_t hdr = {
        .wd = wd,
        .mask = mask,
        .cookie = cookie,
        .len = (uint32_t)padded,
    };
    const uint8_t *hb = (const uint8_t *)&hdr;
    for (size_t i = 0U; i < sizeof(hdr); i++) {
        ino->ring[ino->tail] = hb[i];
        ino->tail = (ino->tail + 1U) % INOTIFY_BUF_CAP;
        ino->len++;
    }
    for (size_t i = 0U; i < padded; i++) {
        uint8_t b = (name != nullptr && i < nlen) ? (uint8_t)name[i] : 0U;
        ino->ring[ino->tail] = b;
        ino->tail = (ino->tail + 1U) % INOTIFY_BUF_CAP;
        ino->len++;
    }
    mb_wait_wake_all(&ino->waiters);
}

mb_inotify_t *MB_NULLABLE mb_inotify_create(void) MB_REQUIRES(!&g_ino_tbl_lock) {
    mb_inotify_t *ino = (mb_inotify_t *)mb_kmalloc(sizeof(mb_inotify_t), alignof(mb_inotify_t));
    if (ino == nullptr) {
        return nullptr;
    }
    memset(ino, 0, sizeof(*ino));
    mb_ref_init(&ino->refs, 1U);
    mb_spin_init_rank(&ino->lock, MB_RANK_INOTIFY);
    mb_spin_lock(&ino->lock);
    mb_wait_list_init(&ino->waiters);
    ino->next_wd = 1;
    mb_spin_unlock(&ino->lock);

    bool added = false;
    mb_spin_lock(&g_ino_tbl_lock);
    for (size_t i = 0U; i < INOTIFY_MAX_INSTANCES; i++) {
        if (g_ino_list[i] == nullptr) {
            g_ino_list[i] = ino;
            added = true;
            break;
        }
    }
    mb_spin_unlock(&g_ino_tbl_lock);
    if (!added) {
        mb_kfree(ino, sizeof(mb_inotify_t), alignof(mb_inotify_t));
        return nullptr;
    }
    return ino;
}

void mb_inotify_retain(mb_inotify_t *MB_NONNULL ino) {
    mb_ref_acquire(&ino->refs);
}

void mb_inotify_release(mb_inotify_t *MB_NONNULL ino) MB_REQUIRES(!&g_ino_tbl_lock) {
    if (!mb_ref_release(&ino->refs)) {
        return;
    }
    mb_spin_lock(&g_ino_tbl_lock);
    for (size_t i = 0U; i < INOTIFY_MAX_INSTANCES; i++) {
        if (g_ino_list[i] == ino) {
            g_ino_list[i] = nullptr;
            break;
        }
    }
    mb_spin_unlock(&g_ino_tbl_lock);
    mb_kfree(ino, sizeof(mb_inotify_t), alignof(mb_inotify_t));
}

mb_errno_t mb_inotify_add_watch(mb_inotify_t *MB_NONNULL ino, const mb_vnode_t *MB_NONNULL vp,
                                uint32_t mask, int32_t *MB_NONNULL out_wd) {
    if ((mask & 0x00000fffU) == 0U) {
        return MB_EINVAL;
    }
    mb_spin_lock(&ino->lock);
    /* Update existing watch for the same (mount, ino). */
    for (size_t i = 0U; i < INOTIFY_MAX_WATCHES; i++) {
        if (ino->watches[i].active && ino->watches[i].mnt == vp->mount &&
            ino->watches[i].ino == vp->ino) {
            if ((mask & MB_IN_MASK_ADD) != 0U) {
                ino->watches[i].mask |= (mask & ~MB_IN_MASK_ADD);
            } else {
                ino->watches[i].mask = mask;
            }
            *out_wd = ino->watches[i].wd;
            mb_spin_unlock(&ino->lock);
            return MB_OK;
        }
    }
    for (size_t i = 0U; i < INOTIFY_MAX_WATCHES; i++) {
        if (!ino->watches[i].active) {
            int32_t wd = ino->next_wd++;
            ino->watches[i] = (inotify_watch_t){
                .active = true,
                .wd = wd,
                .mnt = vp->mount,
                .ino = vp->ino,
                .mask = mask,
            };
            *out_wd = wd;
            mb_spin_unlock(&ino->lock);
            return MB_OK;
        }
    }
    mb_spin_unlock(&ino->lock);
    return MB_ENOSPC;
}

mb_errno_t mb_inotify_rm_watch(mb_inotify_t *MB_NONNULL ino, int32_t wd) {
    mb_spin_lock(&ino->lock);
    for (size_t i = 0U; i < INOTIFY_MAX_WATCHES; i++) {
        if (ino->watches[i].active && ino->watches[i].wd == wd) {
            ino->watches[i].active = false;
            inotify_push_locked(ino, wd, MB_IN_IGNORED, 0U, nullptr);
            mb_spin_unlock(&ino->lock);
            mb_kq_notify_io();
            return MB_OK;
        }
    }
    mb_spin_unlock(&ino->lock);
    return MB_EINVAL;
}

mb_errno_t mb_inotify_read(mb_inotify_t *MB_NONNULL ino, void *MB_NONNULL buf, size_t len,
                           bool nonblock, size_t *MB_NONNULL out_read,
                           mb_sleepable_t *MB_NONNULL ctx) MB_REQUIRES(ctx) {
    if (len < sizeof(inotify_wire_hdr_t)) {
        return MB_EINVAL;
    }
    uint8_t *dst = (uint8_t *)buf;
    for (;;) {
        mb_spin_lock(&ino->lock);
        if (ino->len >= sizeof(inotify_wire_hdr_t)) {
            size_t copied = 0U;
            while (ino->len >= sizeof(inotify_wire_hdr_t)) {
                /* Peek header to ensure whole event fits in caller buffer. */
                inotify_wire_hdr_t hdr = {};
                uint8_t *hb = (uint8_t *)&hdr;
                for (size_t i = 0U; i < sizeof(hdr); i++) {
                    hb[i] = ino->ring[(ino->head + i) % INOTIFY_BUF_CAP];
                }
                size_t ev_sz = sizeof(hdr) + hdr.len;
                if (ev_sz > ino->len) {
                    ino->len = 0U;
                    ino->head = ino->tail;
                    break;
                }
                if (copied + ev_sz > len) {
                    if (copied == 0U) {
                        mb_spin_unlock(&ino->lock);
                        return MB_EINVAL;
                    }
                    break;
                }
                for (size_t i = 0U; i < ev_sz; i++) {
                    dst[copied++] = ino->ring[ino->head];
                    ino->head = (ino->head + 1U) % INOTIFY_BUF_CAP;
                    ino->len--;
                }
            }
            mb_spin_unlock(&ino->lock);
            *out_read = copied;
            return MB_OK;
        }
        if (nonblock) {
            mb_spin_unlock(&ino->lock);
            return MB_EAGAIN;
        }
        if (mb_vfs_has_pending_signal()) {
            mb_spin_unlock(&ino->lock);
            return MB_EINTR;
        }
        mb_wait_sleep(&ino->lock, &ino->waiters, 0ULL, ctx);
        mb_spin_unlock(&ino->lock);
    }
}

uint16_t mb_inotify_poll(mb_inotify_t *MB_NONNULL ino, uint16_t events) {
    uint16_t rev = 0U;
    mb_spin_lock(&ino->lock);
    if ((events & MB_POLLIN) != 0U && ino->len >= sizeof(inotify_wire_hdr_t)) {
        rev |= MB_POLLIN;
    }
    mb_spin_unlock(&ino->lock);
    return rev;
}

void mb_inotify_emit(const mb_mount_t *MB_NONNULL mnt, uint64_t target_ino, uint64_t parent_ino,
                     uint32_t mask, const char *MB_NULLABLE name, uint32_t cookie, bool is_dir)
    MB_REQUIRES(!&g_ino_tbl_lock) {
    mb_inotify_t *snap[INOTIFY_MAX_INSTANCES];
    size_t n = 0U;
    mb_spin_lock(&g_ino_tbl_lock);
    for (size_t i = 0U; i < INOTIFY_MAX_INSTANCES; i++) {
        if (g_ino_list[i] != nullptr) {
            mb_inotify_retain(g_ino_list[i]);
            snap[n++] = g_ino_list[i];
        }
    }
    mb_spin_unlock(&g_ino_tbl_lock);

    bool any = false;
    uint32_t out_mask = mask | (is_dir ? MB_IN_ISDIR : 0U);
    for (size_t s = 0U; s < n; s++) {
        mb_inotify_t *ino = snap[s];
        mb_spin_lock(&ino->lock);
        for (size_t w = 0U; w < INOTIFY_MAX_WATCHES; w++) {
            if (!ino->watches[w].active || ino->watches[w].mnt != mnt) {
                continue;
            }
            bool match_parent =
                (parent_ino != 0ULL && ino->watches[w].ino == parent_ino && name != nullptr);
            bool match_self = (target_ino != 0ULL && ino->watches[w].ino == target_ino);
            if (!match_parent && !match_self) {
                continue;
            }
            if ((ino->watches[w].mask & mask) == 0U) {
                continue;
            }
            inotify_push_locked(ino, ino->watches[w].wd, out_mask, cookie,
                                match_parent ? name : nullptr);
            if ((ino->watches[w].mask & MB_IN_ONESHOT) != 0U) {
                ino->watches[w].active = false;
                inotify_push_locked(ino, ino->watches[w].wd, MB_IN_IGNORED, 0U, nullptr);
            }
            any = true;
        }
        mb_spin_unlock(&ino->lock);
        mb_inotify_release(ino);
    }
    if (any) {
        mb_kq_notify_io();
    }
}
