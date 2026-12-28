/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026, James R Kane */
/*
 * POSIX/FreeBSD pipe implementation: 16 KiB ring buffer, blocking & O_NONBLOCK
 * I/O, EOF on writer close, EPIPE + SIGPIPE on reader close, and poll readiness.
 */

#include <core/mem.h>
#include <mb/mem.h>
#include <services/vfs.h>

extern void mb_vfs_notify_sigpipe(void);

constexpr size_t MB_PIPE_CAP = 16384U;

struct mb_pipe {
    mb_spinlock_t lock;
    uint8_t buf[MB_PIPE_CAP] MB_GUARDED_BY(lock);
    size_t head MB_GUARDED_BY(lock);
    size_t tail MB_GUARDED_BY(lock);
    size_t count MB_GUARDED_BY(lock);
    uint32_t readers MB_GUARDED_BY(lock);
    uint32_t writers MB_GUARDED_BY(lock);
    mb_wait_list_t read_waiters MB_GUARDED_BY(lock);
    mb_wait_list_t write_waiters MB_GUARDED_BY(lock);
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
    p->readers = 1U;
    p->writers = 1U;
    mb_wait_list_init(&p->read_waiters);
    mb_wait_list_init(&p->write_waiters);
    mb_spin_unlock(&p->lock);

    mb_file_t *rf = mb_file_alloc_vnode(mb_vfs_root(), MB_O_RDONLY | (flags & MB_O_NONBLOCK));
    mb_file_t *wf = mb_file_alloc_vnode(mb_vfs_root(), MB_O_WRONLY | (flags & MB_O_NONBLOCK));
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
    bool free_pipe = false;
    mb_spin_lock(&p->lock);
    if (is_writer) {
        if (p->writers > 0U) {
            p->writers--;
        }
        if (p->writers == 0U) {
            mb_wait_wake_all(&p->read_waiters);
        }
    } else {
        if (p->readers > 0U) {
            p->readers--;
        }
        if (p->readers == 0U) {
            mb_wait_wake_all(&p->write_waiters);
        }
    }
    free_pipe = (p->readers == 0U && p->writers == 0U);
    mb_spin_unlock(&p->lock);

    if (free_pipe) {
        mb_kfree(p, sizeof(*p), alignof(mb_pipe_t));
    }
}

mb_errno_t mb_pipe_read(mb_pipe_t *MB_NONNULL p, void *MB_NONNULL buf, size_t len, bool nonblock,
                        size_t *MB_NONNULL out_read, mb_sleepable_t *MB_NONNULL ctx)
    MB_REQUIRES(ctx) {
    if (len == 0U) {
        *out_read = 0U;
        return MB_OK;
    }
    uint8_t *dst = (uint8_t *)buf;

    mb_spin_lock(&p->lock);
    while (p->count == 0U) {
        if (p->writers == 0U) {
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
        mb_wait_sleep(&p->lock, &p->read_waiters, 0ULL, ctx);
    }

    size_t got = 0U;
    while (got < len && p->count > 0U) {
        dst[got++] = p->buf[p->head];
        p->head = (p->head + 1U) % MB_PIPE_CAP;
        p->count--;
    }
    mb_wait_wake_all(&p->write_waiters);
    mb_spin_unlock(&p->lock);

    *out_read = got;
    return MB_OK;
}

mb_errno_t mb_pipe_write(mb_pipe_t *MB_NONNULL p, const void *MB_NONNULL buf, size_t len,
                         bool nonblock, size_t *MB_NONNULL out_written,
                         mb_sleepable_t *MB_NONNULL ctx) MB_REQUIRES(ctx) {
    if (len == 0U) {
        *out_written = 0U;
        return MB_OK;
    }
    const uint8_t *src = (const uint8_t *)buf;
    size_t total = 0U;

    mb_spin_lock(&p->lock);
    while (total < len) {
        if (p->readers == 0U) {
            mb_spin_unlock(&p->lock);
            mb_vfs_notify_sigpipe();
            if (total > 0U) {
                *out_written = total;
                return MB_OK;
            }
            return MB_EPIPE;
        }
        if (p->count == MB_PIPE_CAP) {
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
            mb_wait_sleep(&p->lock, &p->write_waiters, 0ULL, ctx);
            continue;
        }
        while (total < len && p->count < MB_PIPE_CAP) {
            p->buf[p->tail] = src[total++];
            p->tail = (p->tail + 1U) % MB_PIPE_CAP;
            p->count++;
        }
        mb_wait_wake_all(&p->read_waiters);
    }
    mb_spin_unlock(&p->lock);

    *out_written = total;
    return MB_OK;
}

uint16_t mb_pipe_poll(mb_pipe_t *MB_NONNULL p, bool is_writer, uint16_t events) {
    uint16_t rev = 0U;
    mb_spin_lock(&p->lock);
    if (!is_writer) {
        if (p->count > 0U && (events & MB_POLLIN) != 0U) {
            rev |= MB_POLLIN;
        }
        if (p->writers == 0U) {
            rev |= MB_POLLHUP;
            if ((events & MB_POLLIN) != 0U) {
                rev |= MB_POLLIN;
            }
        }
    } else {
        if (p->readers == 0U) {
            rev |= MB_POLLERR;
        } else if (p->count < MB_PIPE_CAP && (events & MB_POLLOUT) != 0U) {
            rev |= MB_POLLOUT;
        }
    }
    mb_spin_unlock(&p->lock);
    return rev;
}
