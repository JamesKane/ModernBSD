/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026, James R Kane */
/*
 * FreeBSD bidirectional pipe implementation: paired 16 KiB ring buffers,
 * blocking & O_NONBLOCK I/O, EOF on peer close, EPIPE + SIGPIPE on peer
 * close, and poll/kqueue readiness.
 */

#include <core/mem.h>
#include <mb/mem.h>
#include <services/event.h>
#include <services/vfs.h>

extern void mb_vfs_notify_sigpipe(void);

constexpr size_t MB_PIPE_CAP = 65536U;
constexpr size_t MB_PIPE_MASK = MB_PIPE_CAP - 1U;

typedef struct {
    uint8_t buf[MB_PIPE_CAP];
    size_t head;
    size_t tail;
    size_t count;
    mb_wait_list_t read_waiters;
    mb_wait_list_t write_waiters;
} mb_pipe_ring_t;

struct mb_pipe {
    mb_spinlock_t lock;
    mb_pipe_ring_t ring[2] MB_GUARDED_BY(lock);
    uint32_t open_ends[2] MB_GUARDED_BY(lock);
};

mb_errno_t mb_pipe_create(mb_file_t *MB_NULLABLE *MB_NONNULL out_r,
                          mb_file_t *MB_NULLABLE *MB_NONNULL out_w, uint32_t flags) {
    mb_pipe_t *p = (mb_pipe_t *)mb_kmalloc(sizeof(*p), alignof(mb_pipe_t));
    if (p == nullptr) {
        return MB_ENOMEM;
    }
    memset(p, 0, sizeof(*p));
    mb_spin_init_rank(&p->lock, MB_RANK_PIPE);
    mb_spin_lock(&p->lock);
    p->open_ends[0] = 1U;
    p->open_ends[1] = 1U;
    mb_wait_list_init(&p->ring[0].read_waiters);
    mb_wait_list_init(&p->ring[0].write_waiters);
    mb_wait_list_init(&p->ring[1].read_waiters);
    mb_wait_list_init(&p->ring[1].write_waiters);
    mb_spin_unlock(&p->lock);

    uint32_t oflags = MB_O_RDWR | (flags & MB_O_NONBLOCK);
    mb_file_t *rf = mb_file_alloc_vnode(mb_vfs_root(), oflags);
    mb_file_t *wf = mb_file_alloc_vnode(mb_vfs_root(), oflags);
    if (rf == nullptr || wf == nullptr) {
        if (rf != nullptr) {
            mb_file_release(rf);
        }
        if (wf != nullptr) {
            mb_file_release(wf);
        }
        mb_kfree(p, sizeof(*p), alignof(mb_pipe_t));
        return MB_ENOMEM;
    }

    /* Detach temporary root vnode ref and switch both files to MB_FILE_PIPE. */
    if (rf->vnode != nullptr) {
        mb_vnode_release(rf->vnode);
        rf->vnode = nullptr;
    }
    if (wf->vnode != nullptr) {
        mb_vnode_release(wf->vnode);
        wf->vnode = nullptr;
    }
    rf->kind = MB_FILE_PIPE;
    rf->pipe = p;
    rf->pipe_is_writer = false;

    wf->kind = MB_FILE_PIPE;
    wf->pipe = p;
    wf->pipe_is_writer = true;

    *out_r = rf;
    *out_w = wf;
    return MB_OK;
}

void mb_pipe_close_end(mb_pipe_t *MB_NONNULL p, bool is_writer) {
    size_t me = is_writer ? 1U : 0U;
    size_t peer = 1U - me;
    bool free_pipe = false;
    mb_spin_lock(&p->lock);
    if (p->open_ends[me] > 0U) {
        p->open_ends[me]--;
    }
    if (p->open_ends[me] == 0U) {
        mb_wait_wake_all(&p->ring[peer].read_waiters);
        mb_wait_wake_all(&p->ring[me].write_waiters);
    }
    free_pipe = (p->open_ends[0] == 0U && p->open_ends[1] == 0U);
    mb_spin_unlock(&p->lock);

    if (free_pipe) {
        mb_kfree(p, sizeof(*p), alignof(mb_pipe_t));
    }
    mb_kq_notify_io();
}

mb_errno_t mb_pipe_read(mb_pipe_t *MB_NONNULL p, bool is_writer, void *MB_NONNULL buf, size_t len,
                        bool nonblock, size_t *MB_NONNULL out_read, mb_sleepable_t *MB_NONNULL ctx)
    MB_REQUIRES(ctx) {
    if (len == 0U) {
        *out_read = 0U;
        return MB_OK;
    }
    size_t me = is_writer ? 1U : 0U;
    size_t peer = 1U - me;
    uint8_t *dst = (uint8_t *)buf;

    mb_spin_lock(&p->lock);
    mb_pipe_ring_t *r = &p->ring[me];
    while (r->count == 0U) {
        if (p->open_ends[peer] == 0U) {
            mb_spin_unlock(&p->lock);
            *out_read = 0U;
            return MB_OK; /* EOF */
        }
        if (nonblock) {
            mb_spin_unlock(&p->lock);
            return MB_EAGAIN;
        }
        if (mb_vfs_has_pending_signal()) {
            mb_spin_unlock(&p->lock);
            return MB_EINTR;
        }
        mb_wait_sleep(&p->lock, &r->read_waiters, 0ULL, ctx);
    }

    size_t got = (len < r->count) ? len : r->count;
    size_t first = MB_PIPE_CAP - r->head;
    if (first >= got) {
        memcpy(dst, r->buf + r->head, got);
    } else {
        memcpy(dst, r->buf + r->head, first);
        memcpy(dst + first, r->buf, got - first);
    }
    r->head = (r->head + got) & MB_PIPE_MASK;
    r->count -= got;
    mb_wait_wake_all(&r->write_waiters);
    mb_spin_unlock(&p->lock);
    mb_kq_notify_io();

    *out_read = got;
    return MB_OK;
}

mb_errno_t mb_pipe_write(mb_pipe_t *MB_NONNULL p, bool is_writer, const void *MB_NONNULL buf,
                         size_t len, bool nonblock, size_t *MB_NONNULL out_written,
                         mb_sleepable_t *MB_NONNULL ctx) MB_REQUIRES(ctx) {
    if (len == 0U) {
        *out_written = 0U;
        return MB_OK;
    }
    size_t me = is_writer ? 1U : 0U;
    size_t peer = 1U - me;
    const uint8_t *src = (const uint8_t *)buf;
    size_t total = 0U;

    mb_spin_lock(&p->lock);
    mb_pipe_ring_t *r = &p->ring[peer];
    while (total < len) {
        if (p->open_ends[peer] == 0U) {
            mb_spin_unlock(&p->lock);
            mb_vfs_notify_sigpipe();
            if (total > 0U) {
                *out_written = total;
                return MB_OK;
            }
            return MB_EPIPE;
        }
        if (r->count == MB_PIPE_CAP) {
            if (nonblock) {
                mb_spin_unlock(&p->lock);
                if (total > 0U) {
                    *out_written = total;
                    return MB_OK;
                }
                return MB_EAGAIN;
            }
            if (mb_vfs_has_pending_signal()) {
                mb_spin_unlock(&p->lock);
                if (total > 0U) {
                    *out_written = total;
                    return MB_OK;
                }
                return MB_EINTR;
            }
            mb_wait_sleep(&p->lock, &r->write_waiters, 0ULL, ctx);
            continue;
        }
        size_t space = MB_PIPE_CAP - r->count;
        size_t chunk = (len - total < space) ? (len - total) : space;
        size_t first = MB_PIPE_CAP - r->tail;
        if (first >= chunk) {
            memcpy(r->buf + r->tail, src + total, chunk);
        } else {
            memcpy(r->buf + r->tail, src + total, first);
            memcpy(r->buf, src + total + first, chunk - first);
        }
        r->tail = (r->tail + chunk) & MB_PIPE_MASK;
        r->count += chunk;
        total += chunk;
        mb_wait_wake_all(&r->read_waiters);
    }
    mb_spin_unlock(&p->lock);
    mb_kq_notify_io();

    *out_written = total;
    return MB_OK;
}

uint16_t mb_pipe_poll(mb_pipe_t *MB_NONNULL p, bool is_writer, uint16_t events) {
    size_t me = is_writer ? 1U : 0U;
    size_t peer = 1U - me;
    uint16_t rev = 0U;
    mb_spin_lock(&p->lock);
    if (p->ring[me].count > 0U && (events & MB_POLLIN) != 0U) {
        rev |= MB_POLLIN;
    }
    if (p->open_ends[peer] == 0U) {
        rev |= MB_POLLHUP;
        if ((events & MB_POLLIN) != 0U) {
            rev |= MB_POLLIN;
        }
        if ((events & MB_POLLOUT) != 0U) {
            rev |= MB_POLLERR;
        }
    } else if (p->ring[peer].count < MB_PIPE_CAP && (events & MB_POLLOUT) != 0U) {
        rev |= MB_POLLOUT;
    }
    mb_spin_unlock(&p->lock);
    return rev;
}
