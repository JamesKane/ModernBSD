/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026, James R Kane */
/*
 * Open file descriptions (mb_file_t) and Capsicum capability-checked per-process
 * file descriptor tables (mb_fdtable_t). Zero raw-boundary lines.
 */

#include <core/mem.h>
#include <mb/mem.h>
#include <services/tty.h>
#include <services/vfs.h>

static mb_zone_t *MB_NULLABLE g_file_zone = nullptr;

static mb_file_t *MB_NULLABLE file_alloc_common(enum mb_file_kind kind, uint32_t open_flags) {
    if (g_file_zone == nullptr) {
        g_file_zone = mb_zone_create("mb_file", sizeof(mb_file_t), alignof(mb_file_t));
    }
    mb_file_t *f = (mb_file_t *)mb_zone_alloc(g_file_zone);
    if (f == nullptr) {
        return nullptr;
    }
    memset(f, 0, sizeof(*f));
    mb_ref_init(&f->refs, 1U);
    f->kind = kind;
    f->open_flags = open_flags;
    mb_spin_init_rank(&f->lock, MB_RANK_FD);
    return f;
}

mb_file_t *MB_NULLABLE mb_file_alloc_vnode(mb_vnode_t *MB_NONNULL vp, uint32_t open_flags) {
    mb_file_t *f = file_alloc_common(MB_FILE_VNODE, open_flags);
    if (f == nullptr) {
        return nullptr;
    }
    mb_vnode_retain(vp);
    f->vnode = vp;
    return f;
}

mb_file_t *MB_NULLABLE mb_file_alloc_tty(mb_tty_t *MB_NONNULL tty, mb_vnode_t *MB_NULLABLE vp,
                                         uint32_t open_flags) {
    mb_file_t *f = file_alloc_common(MB_FILE_TTY, open_flags);
    if (f == nullptr) {
        return nullptr;
    }
    f->tty = tty;
    if (vp != nullptr) {
        mb_vnode_retain(vp);
        f->vnode = vp;
    }
    return f;
}

void mb_file_retain(mb_file_t *MB_NONNULL f) {
    mb_ref_acquire(&f->refs);
}

void mb_file_release(mb_file_t *MB_NONNULL f) {
    if (!mb_ref_release(&f->refs)) {
        return;
    }
    if (f->kind == MB_FILE_PIPE && f->pipe != nullptr) {
        mb_pipe_close_end(f->pipe, f->pipe_is_writer);
        f->pipe = nullptr;
    }
    if (f->vnode != nullptr) {
        mb_vnode_release(f->vnode);
        f->vnode = nullptr;
    }
    mb_zone_free(g_file_zone, f);
}

mb_errno_t mb_file_read(mb_file_t *MB_NONNULL f, void *MB_NONNULL buf, size_t len,
                        size_t *MB_NONNULL out_read, bool use_offset, uint64_t offset,
                        mb_sleepable_t *MB_NONNULL ctx) MB_REQUIRES(ctx) {
    if ((f->open_flags & MB_O_ACCMODE) == MB_O_WRONLY) {
        return MB_EBADF;
    }
    bool nonblock = (f->open_flags & MB_O_NONBLOCK) != 0U;

    if (f->kind == MB_FILE_TTY && f->tty != nullptr) {
        return mb_tty_read(f->tty, buf, len, nonblock, out_read, ctx);
    }
    if (f->kind == MB_FILE_PIPE && f->pipe != nullptr) {
        if (f->pipe_is_writer) {
            return MB_EBADF;
        }
        return mb_pipe_read(f->pipe, buf, len, nonblock, out_read, ctx);
    }
    if (f->vnode == nullptr) {
        return MB_EBADF;
    }
    if (f->vnode->vtype == MB_VDIR) {
        return MB_EISDIR;
    }
    if (f->vnode->ops->read == nullptr) {
        return MB_EINVAL;
    }

    uint64_t pos = offset;
    if (!use_offset) {
        mb_spin_lock(&f->lock);
        pos = f->offset;
        mb_spin_unlock(&f->lock);
    }

    size_t got = 0U;
    mb_errno_t err = f->vnode->ops->read(f->vnode, pos, buf, len, &got, ctx);
    if (!mb_is_err(err) && !use_offset) {
        mb_spin_lock(&f->lock);
        f->offset = pos + got;
        mb_spin_unlock(&f->lock);
    }
    *out_read = got;
    return err;
}

mb_errno_t mb_file_write(mb_file_t *MB_NONNULL f, const void *MB_NONNULL buf, size_t len,
                         size_t *MB_NONNULL out_written, bool use_offset, uint64_t offset,
                         mb_sleepable_t *MB_NONNULL ctx) MB_REQUIRES(ctx) {
    if ((f->open_flags & MB_O_ACCMODE) == MB_O_RDONLY) {
        return MB_EBADF;
    }
    bool nonblock = (f->open_flags & MB_O_NONBLOCK) != 0U;

    if (f->kind == MB_FILE_TTY && f->tty != nullptr) {
        return mb_tty_write(f->tty, buf, len, out_written);
    }
    if (f->kind == MB_FILE_PIPE && f->pipe != nullptr) {
        if (!f->pipe_is_writer) {
            return MB_EBADF;
        }
        return mb_pipe_write(f->pipe, buf, len, nonblock, out_written, ctx);
    }
    if (f->vnode == nullptr || f->vnode->ops->write == nullptr) {
        return MB_EBADF;
    }

    uint64_t pos = offset;
    if (!use_offset) {
        if ((f->open_flags & MB_O_APPEND) != 0U && f->vnode->ops->getattr != nullptr) {
            mb_vattr_t va = {};
            if (!mb_is_err(f->vnode->ops->getattr(f->vnode, &va))) {
                mb_spin_lock(&f->lock);
                f->offset = va.size;
                mb_spin_unlock(&f->lock);
            }
        }
        mb_spin_lock(&f->lock);
        pos = f->offset;
        mb_spin_unlock(&f->lock);
    }

    size_t wrote = 0U;
    mb_errno_t err = f->vnode->ops->write(f->vnode, pos, buf, len, &wrote, ctx);
    if (!mb_is_err(err) && !use_offset) {
        mb_spin_lock(&f->lock);
        f->offset = pos + wrote;
        mb_spin_unlock(&f->lock);
    }
    *out_written = wrote;
    return err;
}

mb_errno_t mb_file_lseek(mb_file_t *MB_NONNULL f, int64_t offset, enum mb_seek_whence whence,
                         uint64_t *MB_NONNULL out_pos) {
    if (f->kind == MB_FILE_PIPE || f->kind == MB_FILE_TTY) {
        return MB_ESPIPE;
    }
    uint64_t base = 0ULL;
    if (whence == MB_SEEK_SET) {
        base = 0ULL;
    } else if (whence == MB_SEEK_CUR) {
        mb_spin_lock(&f->lock);
        base = f->offset;
        mb_spin_unlock(&f->lock);
    } else if (whence == MB_SEEK_END) {
        mb_vattr_t va = {};
        if (f->vnode == nullptr || f->vnode->ops->getattr == nullptr) {
            return MB_EINVAL;
        }
        mb_errno_t err = f->vnode->ops->getattr(f->vnode, &va);
        if (mb_is_err(err)) {
            return err;
        }
        base = va.size;
    } else {
        return MB_EINVAL;
    }

    int64_t next = (int64_t)base + offset;
    if (next < 0) {
        return MB_EINVAL;
    }
    mb_spin_lock(&f->lock);
    f->offset = (uint64_t)next;
    mb_spin_unlock(&f->lock);
    *out_pos = (uint64_t)next;
    return MB_OK;
}

mb_errno_t mb_file_stat(mb_file_t *MB_NONNULL f, mb_vattr_t *MB_NONNULL out) {
    memset(out, 0, sizeof(*out));
    if (f->kind == MB_FILE_PIPE) {
        out->vtype = MB_VFIFO;
        out->mode = 0600U;
        out->nlink = 1U;
        out->ino = (uint64_t)(uintptr_t)f->pipe;
        return MB_OK;
    }
    if (f->vnode != nullptr && f->vnode->ops->getattr != nullptr) {
        return f->vnode->ops->getattr(f->vnode, out);
    }
    if (f->kind == MB_FILE_TTY) {
        out->vtype = MB_VCHR;
        out->mode = 0620U;
        out->nlink = 1U;
        out->ino = 1U;
        out->rdev = 1U;
        return MB_OK;
    }
    return MB_EBADF;
}

uint16_t mb_file_poll(mb_file_t *MB_NONNULL f, uint16_t events) {
    if (f->kind == MB_FILE_TTY && f->tty != nullptr) {
        return mb_tty_poll(f->tty, events);
    }
    if (f->kind == MB_FILE_PIPE && f->pipe != nullptr) {
        return mb_pipe_poll(f->pipe, f->pipe_is_writer, events);
    }
    if (f->vnode != nullptr && f->vnode->ops->poll != nullptr) {
        return f->vnode->ops->poll(f->vnode, events);
    }
    return (uint16_t)(events & (MB_POLLIN | MB_POLLOUT));
}

/* ---------------- Per-Process FD Table ---------------- */

mb_fdtable_t *MB_NULLABLE mb_fdtable_create(void) {
    mb_fdtable_t *fdt = (mb_fdtable_t *)mb_kmalloc(sizeof(*fdt), alignof(mb_fdtable_t));
    if (fdt == nullptr) {
        return nullptr;
    }
    memset(fdt, 0, sizeof(*fdt));
    mb_ref_init(&fdt->refs, 1U);
    mb_spin_init_rank(&fdt->lock, MB_RANK_FD);
    return fdt;
}

mb_fdtable_t *MB_NULLABLE mb_fdtable_clone(mb_fdtable_t *MB_NONNULL src) {
    mb_fdtable_t *dst = mb_fdtable_create();
    if (dst == nullptr) {
        return nullptr;
    }
    mb_fd_entry_t *tmp = (mb_fd_entry_t *)mb_kmalloc(sizeof(mb_fd_entry_t) * MB_MAX_FDS,
                                                     alignof(mb_fd_entry_t));
    if (tmp == nullptr) {
        mb_fdtable_release(dst);
        return nullptr;
    }
    mb_spin_lock(&src->lock);
    for (size_t i = 0U; i < MB_MAX_FDS; i++) {
        tmp[i] = src->entries[i];
        if (tmp[i].file != nullptr) {
            mb_file_retain(tmp[i].file);
        }
    }
    mb_spin_unlock(&src->lock);

    mb_spin_lock(&dst->lock);
    for (size_t i = 0U; i < MB_MAX_FDS; i++) {
        dst->entries[i] = tmp[i];
    }
    mb_spin_unlock(&dst->lock);
    mb_kfree(tmp, sizeof(mb_fd_entry_t) * MB_MAX_FDS, alignof(mb_fd_entry_t));
    return dst;
}

void mb_fdtable_release(mb_fdtable_t *MB_NONNULL fdt) {
    if (!mb_ref_release(&fdt->refs)) {
        return;
    }
    for (size_t i = 0U; i < MB_MAX_FDS; i++) {
        mb_spin_lock(&fdt->lock);
        mb_file_t *f = fdt->entries[i].file;
        fdt->entries[i].file = nullptr;
        mb_spin_unlock(&fdt->lock);
        if (f != nullptr) {
            mb_file_release(f);
        }
    }
    mb_kfree(fdt, sizeof(*fdt), alignof(mb_fdtable_t));
}

void mb_fdtable_close_cloexec(mb_fdtable_t *MB_NONNULL fdt) {
    for (size_t i = 0U; i < MB_MAX_FDS; i++) {
        mb_file_t *drop = nullptr;
        mb_spin_lock(&fdt->lock);
        if (fdt->entries[i].file != nullptr && (fdt->entries[i].fd_flags & MB_FD_CLOEXEC) != 0U) {
            drop = fdt->entries[i].file;
            fdt->entries[i].file = nullptr;
            fdt->entries[i].fd_flags = 0U;
            fdt->entries[i].rights = 0ULL;
        }
        mb_spin_unlock(&fdt->lock);
        if (drop != nullptr) {
            mb_file_release(drop);
        }
    }
}

mb_errno_t mb_fd_install(mb_fdtable_t *MB_NONNULL fdt, mb_file_t *MB_NONNULL f, uint32_t fd_flags,
                         mb_cap_rights_t rights, int min_fd, int *MB_NONNULL out_fd) {
    if (min_fd < 0 || (size_t)min_fd >= MB_MAX_FDS) {
        return MB_EMFILE;
    }
    mb_spin_lock(&fdt->lock);
    for (size_t i = (size_t)min_fd; i < MB_MAX_FDS; i++) {
        if (fdt->entries[i].file == nullptr) {
            mb_file_retain(f);
            fdt->entries[i].file = f;
            fdt->entries[i].fd_flags = fd_flags;
            fdt->entries[i].rights = rights;
            mb_spin_unlock(&fdt->lock);
            *out_fd = (int)i;
            return MB_OK;
        }
    }
    mb_spin_unlock(&fdt->lock);
    return MB_EMFILE;
}

mb_errno_t mb_fd_install_at(mb_fdtable_t *MB_NONNULL fdt, int target_fd, mb_file_t *MB_NONNULL f,
                            uint32_t fd_flags, mb_cap_rights_t rights) {
    if (target_fd < 0 || (size_t)target_fd >= MB_MAX_FDS) {
        return MB_EBADF;
    }
    mb_spin_lock(&fdt->lock);
    mb_file_t *old = fdt->entries[target_fd].file;
    mb_file_retain(f);
    fdt->entries[target_fd].file = f;
    fdt->entries[target_fd].fd_flags = fd_flags;
    fdt->entries[target_fd].rights = rights;
    mb_spin_unlock(&fdt->lock);
    if (old != nullptr) {
        mb_file_release(old);
    }
    return MB_OK;
}

mb_errno_t mb_fd_lookup(mb_fdtable_t *MB_NONNULL fdt, int fd, mb_cap_rights_t required,
                        mb_file_t *MB_NULLABLE *MB_NONNULL out_file) {
    if (fd < 0 || (size_t)fd >= MB_MAX_FDS) {
        return MB_EBADF;
    }
    mb_spin_lock(&fdt->lock);
    mb_fd_entry_t *e = &fdt->entries[fd];
    if (e->file == nullptr) {
        mb_spin_unlock(&fdt->lock);
        return MB_EBADF;
    }
    if ((e->rights & required) != required) {
        mb_spin_unlock(&fdt->lock);
        return MB_ENOTCAPABLE;
    }
    mb_file_t *f = e->file;
    mb_file_retain(f);
    mb_spin_unlock(&fdt->lock);
    *out_file = f;
    return MB_OK;
}

mb_errno_t mb_fd_close(mb_fdtable_t *MB_NONNULL fdt, int fd) {
    if (fd < 0 || (size_t)fd >= MB_MAX_FDS) {
        return MB_EBADF;
    }
    mb_spin_lock(&fdt->lock);
    mb_file_t *f = fdt->entries[fd].file;
    fdt->entries[fd].file = nullptr;
    fdt->entries[fd].fd_flags = 0U;
    fdt->entries[fd].rights = 0ULL;
    mb_spin_unlock(&fdt->lock);
    if (f == nullptr) {
        return MB_EBADF;
    }
    mb_file_release(f);
    return MB_OK;
}

mb_errno_t mb_fd_close_range(mb_fdtable_t *MB_NONNULL fdt, uint32_t low, uint32_t high,
                             bool cloexec_only) {
    if (low > high) {
        return MB_EINVAL;
    }
    if (low >= MB_MAX_FDS) {
        return MB_OK;
    }
    if (high >= MB_MAX_FDS) {
        high = (uint32_t)MB_MAX_FDS - 1U;
    }

    for (uint32_t i = low; i <= high; i++) {
        mb_file_t *drop = nullptr;
        mb_spin_lock(&fdt->lock);
        if (fdt->entries[i].file != nullptr) {
            if (cloexec_only) {
                fdt->entries[i].fd_flags |= MB_FD_CLOEXEC;
            } else {
                drop = fdt->entries[i].file;
                fdt->entries[i].file = nullptr;
                fdt->entries[i].fd_flags = 0U;
                fdt->entries[i].rights = 0ULL;
            }
        }
        mb_spin_unlock(&fdt->lock);
        if (drop != nullptr) {
            mb_file_release(drop);
        }
    }
    return MB_OK;
}

mb_errno_t mb_fd_dup(mb_fdtable_t *MB_NONNULL fdt, int oldfd, int min_fd, bool cloexec,
                     int *MB_NONNULL out_fd) {
    if (oldfd < 0 || (size_t)oldfd >= MB_MAX_FDS || min_fd < 0 || (size_t)min_fd >= MB_MAX_FDS) {
        return MB_EBADF;
    }
    mb_spin_lock(&fdt->lock);
    mb_file_t *f = fdt->entries[oldfd].file;
    mb_cap_rights_t rights = fdt->entries[oldfd].rights;
    if (f == nullptr) {
        mb_spin_unlock(&fdt->lock);
        return MB_EBADF;
    }
    for (size_t i = (size_t)min_fd; i < MB_MAX_FDS; i++) {
        if (fdt->entries[i].file == nullptr) {
            mb_file_retain(f);
            fdt->entries[i].file = f;
            fdt->entries[i].fd_flags = cloexec ? MB_FD_CLOEXEC : 0U;
            fdt->entries[i].rights = rights;
            mb_spin_unlock(&fdt->lock);
            *out_fd = (int)i;
            return MB_OK;
        }
    }
    mb_spin_unlock(&fdt->lock);
    return MB_EMFILE;
}

mb_errno_t mb_fd_dup2(mb_fdtable_t *MB_NONNULL fdt, int oldfd, int newfd, bool cloexec) {
    if (oldfd < 0 || (size_t)oldfd >= MB_MAX_FDS || newfd < 0 || (size_t)newfd >= MB_MAX_FDS) {
        return MB_EBADF;
    }
    mb_spin_lock(&fdt->lock);
    mb_file_t *f = fdt->entries[oldfd].file;
    mb_cap_rights_t rights = fdt->entries[oldfd].rights;
    if (f == nullptr) {
        mb_spin_unlock(&fdt->lock);
        return MB_EBADF;
    }
    if (oldfd == newfd) {
        if (cloexec) {
            fdt->entries[newfd].fd_flags |= MB_FD_CLOEXEC;
        }
        mb_spin_unlock(&fdt->lock);
        return MB_OK;
    }
    mb_file_t *replaced = fdt->entries[newfd].file;
    mb_file_retain(f);
    fdt->entries[newfd].file = f;
    fdt->entries[newfd].fd_flags = cloexec ? MB_FD_CLOEXEC : 0U;
    fdt->entries[newfd].rights = rights;
    mb_spin_unlock(&fdt->lock);
    if (replaced != nullptr) {
        mb_file_release(replaced);
    }
    return MB_OK;
}

mb_errno_t mb_fd_get_flags(mb_fdtable_t *MB_NONNULL fdt, int fd, uint32_t *MB_NONNULL out_flags) {
    if (fd < 0 || (size_t)fd >= MB_MAX_FDS) {
        return MB_EBADF;
    }
    mb_spin_lock(&fdt->lock);
    if (fdt->entries[fd].file == nullptr) {
        mb_spin_unlock(&fdt->lock);
        return MB_EBADF;
    }
    *out_flags = fdt->entries[fd].fd_flags;
    mb_spin_unlock(&fdt->lock);
    return MB_OK;
}

mb_errno_t mb_fd_set_flags(mb_fdtable_t *MB_NONNULL fdt, int fd, uint32_t fd_flags) {
    if (fd < 0 || (size_t)fd >= MB_MAX_FDS) {
        return MB_EBADF;
    }
    mb_spin_lock(&fdt->lock);
    if (fdt->entries[fd].file == nullptr) {
        mb_spin_unlock(&fdt->lock);
        return MB_EBADF;
    }
    fdt->entries[fd].fd_flags = fd_flags;
    mb_spin_unlock(&fdt->lock);
    return MB_OK;
}

mb_errno_t mb_fd_limit_rights(mb_fdtable_t *MB_NONNULL fdt, int fd, mb_cap_rights_t new_rights) {
    if (fd < 0 || (size_t)fd >= MB_MAX_FDS) {
        return MB_EBADF;
    }
    mb_spin_lock(&fdt->lock);
    if (fdt->entries[fd].file == nullptr) {
        mb_spin_unlock(&fdt->lock);
        return MB_EBADF;
    }
    if ((new_rights & ~fdt->entries[fd].rights) != 0ULL) {
        mb_spin_unlock(&fdt->lock);
        return MB_ENOTCAPABLE;
    }
    fdt->entries[fd].rights = new_rights;
    mb_spin_unlock(&fdt->lock);
    return MB_OK;
}
