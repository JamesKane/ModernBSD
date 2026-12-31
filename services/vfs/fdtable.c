/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026, James R Kane */
/*
 * Open file descriptions (mb_file_t) and Capsicum capability-checked per-process
 * file descriptor tables (mb_fdtable_t) supporting vnodes, pipes, TTYs, PTY
 * masters, kqueues, inotify, sockets, POSIX SHM, and procdescs.
 * Zero raw-boundary lines.
 */

#include <core/accel.h>
#include <core/mem.h>
#include <mb/mem.h>
#include <services/accel.h>
#include <services/event.h>
#include <services/input.h>
#include <services/ipc.h>
#include <services/net.h>
#include <services/netstack.h>
#include <services/security.h>
#include <services/sound.h>
#include <services/tty.h>
#include <services/vfs.h>

static mb_zone_t *MB_NULLABLE g_file_zone = nullptr;
static void (*MB_NULLABLE g_procdesc_close_cb)(int32_t child_pid) = nullptr;
static void (*MB_NULLABLE g_jail_close_cb)(uint32_t jid, bool owning) = nullptr;

void mb_vfs_set_procdesc_close_cb(void (*MB_NULLABLE cb)(int32_t child_pid)) {
    g_procdesc_close_cb = cb;
}

void mb_vfs_set_jail_close_cb(void (*MB_NULLABLE cb)(uint32_t jid, bool owning)) {
    g_jail_close_cb = cb;
}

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
    mb_pty_slave_open(tty);
    if (vp != nullptr) {
        mb_vnode_retain(vp);
        f->vnode = vp;
    }
    return f;
}

mb_file_t *MB_NULLABLE mb_file_alloc_pty_master(mb_pty_t *MB_NONNULL pty, uint32_t open_flags) {
    mb_file_t *f = file_alloc_common(MB_FILE_PTY_MASTER, open_flags);
    if (f == nullptr) {
        return nullptr;
    }
    mb_pty_retain(pty);
    f->pty = pty;
    return f;
}

mb_file_t *MB_NULLABLE mb_file_alloc_kqueue(mb_kqueue_t *MB_NONNULL kq, uint32_t open_flags) {
    mb_file_t *f = file_alloc_common(MB_FILE_KQUEUE, open_flags);
    if (f == nullptr) {
        return nullptr;
    }
    mb_kq_retain(kq);
    f->kqueue = kq;
    return f;
}

mb_file_t *MB_NULLABLE mb_file_alloc_inotify(mb_inotify_t *MB_NONNULL ino, uint32_t open_flags) {
    mb_file_t *f = file_alloc_common(MB_FILE_INOTIFY, open_flags);
    if (f == nullptr) {
        return nullptr;
    }
    mb_inotify_retain(ino);
    f->inotify = ino;
    return f;
}

mb_file_t *MB_NULLABLE mb_file_alloc_socket(mb_socket_t *MB_NONNULL so, uint32_t open_flags) {
    mb_file_t *f = file_alloc_common(MB_FILE_SOCKET, open_flags);
    if (f == nullptr) {
        return nullptr;
    }
    mb_sock_retain(so);
    f->socket = so;
    return f;
}

mb_file_t *MB_NULLABLE mb_file_alloc_shm(mb_shm_obj_t *MB_NONNULL shm, uint32_t open_flags) {
    mb_file_t *f = file_alloc_common(MB_FILE_SHM, open_flags);
    if (f == nullptr) {
        return nullptr;
    }
    mb_shm_retain(shm);
    f->shm = shm;
    return f;
}

mb_file_t *MB_NULLABLE mb_file_alloc_bpf(mb_bpf_desc_t *MB_NONNULL bpf, mb_vnode_t *MB_NULLABLE vp,
                                         uint32_t open_flags) {
    mb_file_t *f = file_alloc_common(MB_FILE_BPF, open_flags);
    if (f == nullptr) {
        return nullptr;
    }
    mb_bpf_retain(bpf);
    f->bpf = bpf;
    if (vp != nullptr) {
        mb_vnode_retain(vp);
        f->vnode = vp;
    }
    return f;
}

mb_file_t *MB_NULLABLE mb_file_alloc_drm(mb_drm_client_t *MB_NONNULL cl,
                                         mb_vnode_t *MB_NULLABLE vp, uint32_t open_flags) {
    mb_file_t *f = file_alloc_common(MB_FILE_DRM, open_flags);
    if (f == nullptr) {
        return nullptr;
    }
    mb_drm_client_retain(cl);
    f->drm_client = cl;
    if (vp != nullptr) {
        mb_vnode_retain(vp);
        f->vnode = vp;
    }
    return f;
}

mb_file_t *MB_NULLABLE mb_file_alloc_dmabuf(mb_buffer_t *MB_NONNULL buf, uint32_t open_flags) {
    mb_file_t *f = file_alloc_common(MB_FILE_DMABUF, open_flags);
    if (f == nullptr) {
        return nullptr;
    }
    mb_buffer_retain(buf);
    f->dmabuf = buf;
    return f;
}

mb_file_t *MB_NULLABLE mb_file_alloc_sync_file(mb_fence_t *MB_NONNULL fence, uint32_t open_flags) {
    mb_file_t *f = file_alloc_common(MB_FILE_SYNC_FILE, open_flags);
    if (f == nullptr) {
        return nullptr;
    }
    mb_fence_retain(fence);
    f->sync_fence = fence;
    return f;
}

mb_file_t *MB_NULLABLE mb_file_alloc_media(uint32_t unit, mb_vnode_t *MB_NULLABLE vp,
                                           uint32_t open_flags) {
    mb_file_t *f = file_alloc_common(MB_FILE_MEDIA, open_flags);
    if (f == nullptr) {
        return nullptr;
    }
    f->accel_unit = unit;
    if (vp != nullptr) {
        mb_vnode_retain(vp);
        f->vnode = vp;
    }
    return f;
}

mb_file_t *MB_NULLABLE mb_file_alloc_npu(uint32_t unit, mb_vnode_t *MB_NULLABLE vp,
                                         uint32_t open_flags) {
    mb_file_t *f = file_alloc_common(MB_FILE_NPU, open_flags);
    if (f == nullptr) {
        return nullptr;
    }
    f->accel_unit = unit;
    if (vp != nullptr) {
        mb_vnode_retain(vp);
        f->vnode = vp;
    }
    return f;
}

mb_file_t *MB_NULLABLE mb_file_alloc_evdev(mb_evdev_client_t *MB_NONNULL cl,
                                           mb_vnode_t *MB_NULLABLE vp, uint32_t open_flags) {
    mb_file_t *f = file_alloc_common(MB_FILE_EVDEV, open_flags);
    if (f == nullptr) {
        return nullptr;
    }
    mb_evdev_retain(cl);
    f->evdev = cl;
    if (vp != nullptr) {
        mb_vnode_retain(vp);
        f->vnode = vp;
    }
    return f;
}

mb_file_t *MB_NULLABLE mb_file_alloc_dsp(mb_dsp_client_t *MB_NONNULL cl,
                                         mb_vnode_t *MB_NULLABLE vp, uint32_t open_flags) {
    mb_file_t *f = file_alloc_common(MB_FILE_DSP, open_flags);
    if (f == nullptr) {
        return nullptr;
    }
    mb_dsp_retain(cl);
    f->dsp = cl;
    if (vp != nullptr) {
        mb_vnode_retain(vp);
        f->vnode = vp;
    }
    return f;
}

mb_file_t *MB_NULLABLE mb_file_alloc_mixer(uint32_t unit, mb_vnode_t *MB_NULLABLE vp,
                                           uint32_t open_flags) {
    mb_file_t *f = file_alloc_common(MB_FILE_MIXER, open_flags);
    if (f == nullptr) {
        return nullptr;
    }
    f->mixer_unit = unit;
    if (vp != nullptr) {
        mb_vnode_retain(vp);
        f->vnode = vp;
    }
    return f;
}

mb_file_t *MB_NULLABLE mb_file_alloc_procdesc(int32_t child_pid, bool is_daemon,
                                              uint32_t open_flags) {
    mb_file_t *f = file_alloc_common(MB_FILE_PROCDESC, open_flags);
    if (f == nullptr) {
        return nullptr;
    }
    f->procdesc_pid = child_pid;
    f->procdesc_daemon = is_daemon;
    return f;
}

mb_file_t *MB_NULLABLE mb_file_alloc_jail(uint32_t jid, bool owning) {
    mb_file_t *f = file_alloc_common(MB_FILE_JAIL, MB_O_RDONLY);
    if (f == nullptr) {
        return nullptr;
    }
    f->jail_desc_jid = jid;
    f->jail_desc_owning = owning;
    return f;
}

mb_file_t *MB_NULLABLE mb_file_alloc_auditpipe(mb_auditpipe_t *MB_NONNULL ap,
                                               mb_vnode_t *MB_NULLABLE vp, uint32_t open_flags) {
    mb_file_t *f = file_alloc_common(MB_FILE_AUDITPIPE, open_flags);
    if (f == nullptr) {
        return nullptr;
    }
    mb_auditpipe_retain(ap);
    f->auditpipe = ap;
    if (vp != nullptr) {
        mb_vnode_retain(vp);
        f->vnode = vp;
    }
    return f;
}

mb_file_t *MB_NULLABLE mb_file_alloc_pf(mb_netstack_t *MB_NONNULL ns, mb_vnode_t *MB_NULLABLE vp,
                                        uint32_t open_flags) {
    mb_file_t *f = file_alloc_common(MB_FILE_PF, open_flags);
    if (f == nullptr) {
        return nullptr;
    }
    mb_netstack_retain(ns);
    f->pf_ns = ns;
    if (vp != nullptr) {
        mb_vnode_retain(vp);
        f->vnode = vp;
    }
    return f;
}

mb_file_t *MB_NULLABLE mb_file_alloc_tuntap(mb_tuntap_dev_t *MB_NONNULL tt,
                                            mb_vnode_t *MB_NULLABLE vp, uint32_t open_flags) {
    mb_file_t *f = file_alloc_common(MB_FILE_TUNTAP, open_flags);
    if (f == nullptr) {
        return nullptr;
    }
    mb_tuntap_retain(tt);
    f->tuntap = tt;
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
    switch (f->kind) {
    case MB_FILE_PIPE:
        if (f->pipe != nullptr) {
            mb_pipe_close_end(f->pipe, f->pipe_is_writer);
            f->pipe = nullptr;
        }
        break;
    case MB_FILE_PTY_MASTER:
        if (f->pty != nullptr) {
            mb_pty_master_close(f->pty);
            mb_pty_release(f->pty);
            f->pty = nullptr;
        }
        break;
    case MB_FILE_KQUEUE:
        if (f->kqueue != nullptr) {
            mb_kq_close(f->kqueue);
            mb_kq_release(f->kqueue);
            f->kqueue = nullptr;
        }
        break;
    case MB_FILE_INOTIFY:
        if (f->inotify != nullptr) {
            mb_inotify_release(f->inotify);
            f->inotify = nullptr;
        }
        break;
    case MB_FILE_SOCKET:
        if (f->socket != nullptr) {
            mb_sock_close(f->socket);
            mb_sock_release(f->socket);
            f->socket = nullptr;
        }
        break;
    case MB_FILE_SHM:
        if (f->shm != nullptr) {
            mb_shm_release(f->shm);
            f->shm = nullptr;
        }
        break;
    case MB_FILE_BPF:
        if (f->bpf != nullptr) {
            mb_bpf_release(f->bpf);
            f->bpf = nullptr;
        }
        break;
    case MB_FILE_DRM:
        if (f->drm_client != nullptr) {
            mb_drm_client_release(f->drm_client);
            f->drm_client = nullptr;
        }
        break;
    case MB_FILE_DMABUF:
        if (f->dmabuf != nullptr) {
            mb_buffer_release(f->dmabuf);
            f->dmabuf = nullptr;
        }
        break;
    case MB_FILE_SYNC_FILE:
        if (f->sync_fence != nullptr) {
            mb_fence_release(f->sync_fence);
            f->sync_fence = nullptr;
        }
        break;
    case MB_FILE_MEDIA:
    case MB_FILE_NPU:
    case MB_FILE_MIXER:
        break;
    case MB_FILE_EVDEV:
        if (f->evdev != nullptr) {
            mb_evdev_release(f->evdev);
            f->evdev = nullptr;
        }
        break;
    case MB_FILE_DSP:
        if (f->dsp != nullptr) {
            mb_dsp_release(f->dsp);
            f->dsp = nullptr;
        }
        break;
    case MB_FILE_PROCDESC:
        if (!f->procdesc_daemon && f->procdesc_pid > 1 && g_procdesc_close_cb != nullptr) {
            g_procdesc_close_cb(f->procdesc_pid);
        }
        break;
    case MB_FILE_JAIL:
        if (f->jail_desc_jid != 0U && g_jail_close_cb != nullptr) {
            g_jail_close_cb(f->jail_desc_jid, f->jail_desc_owning);
        }
        break;
    case MB_FILE_AUDITPIPE:
        if (f->auditpipe != nullptr) {
            mb_auditpipe_release(f->auditpipe);
            f->auditpipe = nullptr;
        }
        break;
    case MB_FILE_PF:
        if (f->pf_ns != nullptr) {
            mb_netstack_release(f->pf_ns);
            f->pf_ns = nullptr;
        }
        break;
    case MB_FILE_TUNTAP:
        if (f->tuntap != nullptr) {
            mb_tuntap_close_fd(f->tuntap);
            mb_tuntap_release(f->tuntap);
            f->tuntap = nullptr;
        }
        break;
    case MB_FILE_TTY:
        if (f->tty != nullptr) {
            mb_pty_slave_close(f->tty);
        }
        break;
    case MB_FILE_VNODE:
        break;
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
    if (f->kind == MB_FILE_PTY_MASTER && f->pty != nullptr) {
        return mb_pty_master_read(f->pty, buf, len, nonblock, out_read, ctx);
    }
    if (f->kind == MB_FILE_INOTIFY && f->inotify != nullptr) {
        return mb_inotify_read(f->inotify, buf, len, nonblock, out_read, ctx);
    }
    if (f->kind == MB_FILE_SOCKET && f->socket != nullptr) {
        return mb_sock_recv(f->socket, buf, len, nullptr, nullptr, 0U, nullptr, nullptr, 0U,
                            nonblock, out_read, ctx);
    }
    if (f->kind == MB_FILE_BPF && f->bpf != nullptr) {
        return mb_bpf_read(f->bpf, buf, len, nonblock, out_read, ctx);
    }
    if (f->kind == MB_FILE_AUDITPIPE && f->auditpipe != nullptr) {
        return mb_auditpipe_read(f->auditpipe, buf, len, nonblock, out_read, ctx);
    }
    if (f->kind == MB_FILE_TUNTAP && f->tuntap != nullptr) {
        return mb_tuntap_read(f->tuntap, buf, len, nonblock, out_read, ctx);
    }
    if (f->kind == MB_FILE_DSP && f->dsp != nullptr) {
        return mb_dsp_read(f->dsp, buf, len, nonblock, out_read, ctx);
    }
    if (f->kind == MB_FILE_SHM && f->shm != nullptr) {
        uint64_t pos = offset;
        if (!use_offset) {
            mb_spin_lock(&f->lock);
            pos = f->offset;
            mb_spin_unlock(&f->lock);
        }
        size_t got = 0U;
        mb_errno_t err = mb_shm_read(f->shm, pos, buf, len, &got, ctx);
        if (mb_is_ok(err) && !use_offset) {
            mb_spin_lock(&f->lock);
            f->offset = pos + got;
            mb_spin_unlock(&f->lock);
        }
        *out_read = got;
        return err;
    }
    if (f->kind == MB_FILE_PIPE && f->pipe != nullptr) {
        return mb_pipe_read(f->pipe, f->pipe_is_writer, buf, len, nonblock, out_read, ctx);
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
    mb_lease_t *vml = nullptr;
    mb_errno_t err = mb_vnode_enter_lease(f->vnode, &vml);
    if (mb_is_ok(err)) {
        err = f->vnode->ops->read(f->vnode, pos, buf, len, &got, ctx);
        mb_vnode_leave_lease(vml);
    }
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
    if (f->kind == MB_FILE_PTY_MASTER && f->pty != nullptr) {
        return mb_pty_master_write(f->pty, buf, len, out_written);
    }
    if (f->kind == MB_FILE_SOCKET && f->socket != nullptr) {
        mb_sock_creds_t cr = { .valid = true };
        return mb_sock_send(f->socket, buf, len, nullptr, nullptr, 0U, &cr, 0U, nonblock,
                            out_written, ctx);
    }
    if (f->kind == MB_FILE_BPF && f->bpf != nullptr) {
        return mb_bpf_write(f->bpf, buf, len, out_written);
    }
    if (f->kind == MB_FILE_TUNTAP && f->tuntap != nullptr) {
        return mb_tuntap_write(f->tuntap, buf, len, out_written);
    }
    if (f->kind == MB_FILE_DSP && f->dsp != nullptr) {
        return mb_dsp_write(f->dsp, buf, len, nonblock, out_written, ctx);
    }
    if (f->kind == MB_FILE_SHM && f->shm != nullptr) {
        uint64_t pos = offset;
        if (!use_offset) {
            mb_spin_lock(&f->lock);
            pos = f->offset;
            mb_spin_unlock(&f->lock);
        }
        size_t wrote = 0U;
        mb_errno_t err = mb_shm_write(f->shm, pos, buf, len, &wrote, ctx);
        if (mb_is_ok(err) && !use_offset) {
            mb_spin_lock(&f->lock);
            f->offset = pos + wrote;
            mb_spin_unlock(&f->lock);
        }
        *out_written = wrote;
        return err;
    }
    if (f->kind == MB_FILE_PIPE && f->pipe != nullptr) {
        return mb_pipe_write(f->pipe, f->pipe_is_writer, buf, len, nonblock, out_written, ctx);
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
    mb_lease_t *vml = nullptr;
    mb_errno_t err = mb_vnode_enter_lease(f->vnode, &vml);
    if (mb_is_ok(err)) {
        err = f->vnode->ops->write(f->vnode, pos, buf, len, &wrote, ctx);
        mb_vnode_leave_lease(vml);
    }
    if (!mb_is_err(err)) {
        if (!use_offset) {
            mb_spin_lock(&f->lock);
            f->offset = pos + wrote;
            mb_spin_unlock(&f->lock);
        }
        if (wrote > 0U && f->vnode->vtype == MB_VREG) {
            mb_kq_notify_vnode(f->vnode->mount, f->vnode->ino, MB_NOTE_WRITE | MB_NOTE_EXTEND);
            mb_inotify_emit(f->vnode->mount, f->vnode->ino,
                            (f->vnode->parent != nullptr) ? f->vnode->parent->ino : 0ULL,
                            MB_IN_MODIFY, f->vnode->name[0] != '\0' ? f->vnode->name : nullptr, 0U,
                            false);
        }
    }
    *out_written = wrote;
    return err;
}

mb_errno_t mb_file_lseek(mb_file_t *MB_NONNULL f, int64_t offset, enum mb_seek_whence whence,
                         uint64_t *MB_NONNULL out_pos) {
    if (f->kind == MB_FILE_PIPE || f->kind == MB_FILE_TTY || f->kind == MB_FILE_PTY_MASTER ||
        f->kind == MB_FILE_SOCKET || f->kind == MB_FILE_KQUEUE || f->kind == MB_FILE_INOTIFY ||
        f->kind == MB_FILE_PROCDESC || f->kind == MB_FILE_JAIL || f->kind == MB_FILE_AUDITPIPE ||
        f->kind == MB_FILE_PF || f->kind == MB_FILE_TUNTAP ||
        f->kind == MB_FILE_BPF || f->kind == MB_FILE_DRM ||
        f->kind == MB_FILE_SYNC_FILE || f->kind == MB_FILE_MEDIA || f->kind == MB_FILE_NPU ||
        f->kind == MB_FILE_EVDEV || f->kind == MB_FILE_DSP || f->kind == MB_FILE_MIXER) {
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
        if (f->kind == MB_FILE_SHM && f->shm != nullptr) {
            base = mb_shm_size(f->shm);
        } else if (f->kind == MB_FILE_DMABUF && f->dmabuf != nullptr) {
            base = f->dmabuf->size;
        } else {
            mb_vattr_t va = {};
            if (f->vnode == nullptr || f->vnode->ops->getattr == nullptr) {
                return MB_EINVAL;
            }
            mb_errno_t err = f->vnode->ops->getattr(f->vnode, &va);
            if (mb_is_err(err)) {
                return err;
            }
            base = va.size;
        }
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
        out->dev = 0x50495045ULL;
        out->ino = ((uint64_t)(uintptr_t)f->pipe << 1) | (f->pipe_is_writer ? 1ULL : 0ULL);
        return MB_OK;
    }
    if (f->kind == MB_FILE_SOCKET && f->socket != nullptr) {
        out->vtype = MB_VFIFO;
        out->mode = 0666U;
        out->nlink = 1U;
        out->ino = mb_sock_serial(f->socket);
        return MB_OK;
    }
    if (f->kind == MB_FILE_PTY_MASTER && f->pty != nullptr) {
        out->vtype = MB_VCHR;
        out->mode = 0620U;
        out->nlink = 1U;
        out->ino = 500ULL + mb_pty_unit(f->pty);
        out->rdev = out->ino;
        return MB_OK;
    }
    if (f->kind == MB_FILE_SHM && f->shm != nullptr) {
        out->vtype = MB_VREG;
        out->mode = f->shm->mode;
        out->uid = f->shm->uid;
        out->gid = f->shm->gid;
        out->size = mb_shm_size(f->shm);
        out->nlink = 1U;
        out->ino = (uint64_t)(uintptr_t)f->shm;
        return MB_OK;
    }
    if (f->kind == MB_FILE_DMABUF && f->dmabuf != nullptr) {
        out->vtype = MB_VREG;
        out->mode = 0660U;
        out->size = f->dmabuf->size;
        out->nlink = 1U;
        out->ino = 0x444d41000000ULL | f->dmabuf->id;
        return MB_OK;
    }
    if (f->kind == MB_FILE_SYNC_FILE && f->sync_fence != nullptr) {
        out->vtype = MB_VCHR;
        out->mode = 0660U;
        out->nlink = 1U;
        out->ino = (uint64_t)(uintptr_t)f->sync_fence;
        return MB_OK;
    }
    if (f->kind == MB_FILE_KQUEUE || f->kind == MB_FILE_INOTIFY || f->kind == MB_FILE_PROCDESC ||
        f->kind == MB_FILE_JAIL || f->kind == MB_FILE_AUDITPIPE || f->kind == MB_FILE_PF ||
        f->kind == MB_FILE_TUNTAP || f->kind == MB_FILE_BPF ||
        f->kind == MB_FILE_DRM || f->kind == MB_FILE_MEDIA ||
        f->kind == MB_FILE_NPU || f->kind == MB_FILE_EVDEV || f->kind == MB_FILE_DSP ||
        f->kind == MB_FILE_MIXER) {
        out->vtype = MB_VCHR;
        out->mode = 0600U;
        out->nlink = 1U;
        out->ino = (uint64_t)(uintptr_t)f;
        return MB_OK;
    }
    if (f->vnode != nullptr && f->vnode->ops->getattr != nullptr) {
        mb_lease_t *vml = nullptr;
        mb_errno_t err = mb_vnode_enter_lease(f->vnode, &vml);
        if (mb_is_err(err)) {
            return err;
        }
        err = f->vnode->ops->getattr(f->vnode, out);
        mb_vnode_leave_lease(vml);
        return err;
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
    switch (f->kind) {
    case MB_FILE_TTY:
        return (f->tty != nullptr) ? mb_tty_poll(f->tty, events) : 0U;
    case MB_FILE_PTY_MASTER:
        return (f->pty != nullptr) ? mb_pty_master_poll(f->pty, events) : 0U;
    case MB_FILE_PIPE:
        return (f->pipe != nullptr) ? mb_pipe_poll(f->pipe, f->pipe_is_writer, events) : 0U;
    case MB_FILE_SOCKET:
        return (f->socket != nullptr) ? mb_sock_poll(f->socket, events) : 0U;
    case MB_FILE_BPF:
        return (f->bpf != nullptr) ? mb_bpf_poll(f->bpf, events) : 0U;
    case MB_FILE_INOTIFY:
        return (f->inotify != nullptr) ? mb_inotify_poll(f->inotify, events) : 0U;
    case MB_FILE_KQUEUE:
        return (f->kqueue != nullptr) ? mb_kq_poll(f->kqueue, nullptr, events) : 0U;
    case MB_FILE_PROCDESC:
        return f->procdesc_exited ? MB_POLLHUP : 0U;
    case MB_FILE_JAIL:
        return 0U;
    case MB_FILE_AUDITPIPE:
        return (f->auditpipe != nullptr) ? mb_auditpipe_poll(f->auditpipe, events) : 0U;
    case MB_FILE_PF:
        return (uint16_t)(events & (MB_POLLIN | MB_POLLOUT));
    case MB_FILE_TUNTAP:
        return (f->tuntap != nullptr) ? mb_tuntap_poll(f->tuntap, events) : MB_POLLHUP;
    case MB_FILE_SHM:
    case MB_FILE_DMABUF:
    case MB_FILE_DRM:
    case MB_FILE_MEDIA:
    case MB_FILE_NPU:
    case MB_FILE_MIXER:
        return (uint16_t)(events & (MB_POLLIN | MB_POLLOUT));
    case MB_FILE_EVDEV:
        return (f->evdev != nullptr) ? mb_evdev_poll(f->evdev, events) : MB_POLLHUP;
    case MB_FILE_DSP:
        return (f->dsp != nullptr) ? mb_dsp_poll(f->dsp, events) : MB_POLLHUP;
    case MB_FILE_SYNC_FILE:
        if (f->sync_fence != nullptr && mb_fence_is_done(f->sync_fence)) {
            enum mb_fence_state st = mb_fence_get_state(f->sync_fence);
            uint16_t rev = (uint16_t)(events & MB_POLLIN);
            if (st == MB_FENCE_FAILED) {
                rev |= MB_POLLERR;
            }
            return rev;
        }
        return 0U;
    case MB_FILE_VNODE:
        if (f->vnode != nullptr && f->vnode->ops->poll != nullptr) {
            return f->vnode->ops->poll(f->vnode, events);
        }
        return (uint16_t)(events & (MB_POLLIN | MB_POLLOUT));
    }
    return 0U;
}

mb_errno_t mb_vnode_flock(mb_vnode_t *MB_NONNULL vp, int32_t owner_pid, int op) {
    bool nb = (op & 0x04) != 0; /* LOCK_NB */
    int kind = op & ~0x04;
    mb_spin_lock(&vp->lock);
    if (kind == 0x08 /* LOCK_UN */) {
        if (vp->flock_mode == 2U && vp->flock_owner_pid == owner_pid) {
            vp->flock_mode = 0U;
            vp->flock_owner_pid = 0;
        } else if (vp->flock_mode == 1U && vp->flock_sh_count > 0U) {
            vp->flock_sh_count--;
            if (vp->flock_sh_count == 0U) {
                vp->flock_mode = 0U;
            }
        }
        mb_spin_unlock(&vp->lock);
        return MB_OK;
    }
    if (kind == 0x01 /* LOCK_SH */) {
        if (vp->flock_mode == 2U && vp->flock_owner_pid != owner_pid) {
            mb_spin_unlock(&vp->lock);
            return nb ? MB_EAGAIN : MB_EAGAIN;
        }
        vp->flock_mode = 1U;
        vp->flock_sh_count++;
        mb_spin_unlock(&vp->lock);
        return MB_OK;
    }
    if (kind == 0x02 /* LOCK_EX */) {
        if ((vp->flock_mode == 2U && vp->flock_owner_pid != owner_pid) ||
            (vp->flock_mode == 1U && vp->flock_sh_count > 1U)) {
            mb_spin_unlock(&vp->lock);
            return MB_EAGAIN;
        }
        vp->flock_mode = 2U;
        vp->flock_owner_pid = owner_pid;
        vp->flock_sh_count = 0U;
        mb_spin_unlock(&vp->lock);
        return MB_OK;
    }
    mb_spin_unlock(&vp->lock);
    return MB_EINVAL;
}

/* ---------------- Per-Process FD Table ---------------- */

static _Atomic(mb_fdtable_t *MB_NULLABLE) g_fdt_pool[16];

mb_fdtable_t *MB_NULLABLE mb_fdtable_create(void) {
    mb_fdtable_t *fdt = nullptr;
    for (size_t i = 0U; i < MB_ARRAY_LEN(g_fdt_pool); i++) {
        mb_fdtable_t *cand = atomic_load_explicit(&g_fdt_pool[i], memory_order_relaxed);
        if (cand != nullptr &&
            atomic_compare_exchange_strong_explicit(&g_fdt_pool[i], &cand, nullptr,
                                                    memory_order_acquire, memory_order_relaxed)) {
            fdt = cand;
            break;
        }
    }

    if (fdt == nullptr) {
        fdt = (mb_fdtable_t *)mb_kmalloc(sizeof(*fdt), alignof(mb_fdtable_t));
        if (fdt == nullptr) {
            return nullptr;
        }
        memset(fdt, 0, sizeof(*fdt));
    }
    mb_ref_init(&fdt->refs, 1U);
    mb_spin_init_rank(&fdt->lock, MB_RANK_FD);
    return fdt;
}

static void fdtable_clone_copy_unpublished(mb_fdtable_t *MB_NONNULL dst,
                                           const mb_fdtable_t *MB_NONNULL src)
    __attribute__((no_thread_safety_analysis)) {
    /* Sound: caller holds src->lock; dst is brand new and unpublished. */
    uint32_t hi = src->high_fd;
    if (hi > MB_MAX_FDS) {
        hi = MB_MAX_FDS;
    }
    dst->high_fd = hi;
    for (uint32_t i = 0U; i < hi; i++) {
        dst->entries[i] = src->entries[i];
        if (dst->entries[i].file != nullptr) {
            mb_file_retain(dst->entries[i].file);
        }
    }
}

static void fdtable_release_unshared(mb_fdtable_t *MB_NONNULL fdt)
    __attribute__((no_thread_safety_analysis)) {
    /* Sound: refs reached 0, so no other thread can access fdt. */
    uint32_t hi = fdt->high_fd;
    if (hi > MB_MAX_FDS) {
        hi = MB_MAX_FDS;
    }
    for (uint32_t i = 0U; i < hi; i++) {
        mb_file_t *f = fdt->entries[i].file;
        if (f != nullptr) {
            mb_file_release(f);
        }
        memset(&fdt->entries[i], 0, sizeof(fdt->entries[i]));
    }
    fdt->high_fd = 0U;
}

mb_fdtable_t *MB_NULLABLE mb_fdtable_clone(mb_fdtable_t *MB_NONNULL src) {
    mb_fdtable_t *dst = mb_fdtable_create();
    if (dst == nullptr) {
        return nullptr;
    }
    mb_spin_lock(&src->lock);
    fdtable_clone_copy_unpublished(dst, src);
    mb_spin_unlock(&src->lock);
    return dst;
}

void mb_fdtable_release(mb_fdtable_t *MB_NONNULL fdt) {
    if (!mb_ref_release(&fdt->refs)) {
        return;
    }
    fdtable_release_unshared(fdt);
    for (size_t i = 0U; i < MB_ARRAY_LEN(g_fdt_pool); i++) {
        mb_fdtable_t *exp = nullptr;
        if (atomic_load_explicit(&g_fdt_pool[i], memory_order_relaxed) == nullptr &&
            atomic_compare_exchange_strong_explicit(&g_fdt_pool[i], &exp, fdt,
                                                    memory_order_release, memory_order_relaxed)) {
            return;
        }
    }
    mb_kfree(fdt, sizeof(*fdt), alignof(mb_fdtable_t));
}

void mb_fdtable_close_cloexec(mb_fdtable_t *MB_NONNULL fdt) {
    mb_file_t *drops[32];
    for (;;) {
        size_t ndrop = 0U;
        mb_spin_lock(&fdt->lock);
        uint32_t hi = fdt->high_fd;
        if (hi > MB_MAX_FDS) {
            hi = MB_MAX_FDS;
        }
        for (uint32_t i = 0U; i < hi && ndrop < MB_ARRAY_LEN(drops); i++) {
            if (fdt->entries[i].file != nullptr &&
                (fdt->entries[i].fd_flags & MB_FD_CLOEXEC) != 0U) {
                drops[ndrop++] = fdt->entries[i].file;
                memset(&fdt->entries[i], 0, sizeof(fdt->entries[i]));
            }
        }
        mb_spin_unlock(&fdt->lock);
        for (size_t i = 0U; i < ndrop; i++) {
            mb_file_release(drops[i]);
        }
        if (ndrop < MB_ARRAY_LEN(drops)) {
            break;
        }
    }
}

static void init_entry_locked(mb_fd_entry_t *MB_NONNULL e, mb_file_t *MB_NONNULL f,
                              uint32_t fd_flags, mb_cap_rights_t rights) {
    memset(e, 0, sizeof(*e));
    e->file = f;
    e->fd_flags = fd_flags;
    e->rights = rights;
    e->fcntl_rights = MB_CAP_FCNTL_ALL;
    e->ioctl_limited = false;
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
            init_entry_locked(&fdt->entries[i], f, fd_flags, rights);
            if ((uint32_t)(i + 1U) > fdt->high_fd) {
                fdt->high_fd = (uint32_t)(i + 1U);
            }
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
    init_entry_locked(&fdt->entries[target_fd], f, fd_flags, rights);
    if ((uint32_t)(target_fd + 1) > fdt->high_fd) {
        fdt->high_fd = (uint32_t)(target_fd + 1);
    }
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
    memset(&fdt->entries[fd], 0, sizeof(fdt->entries[fd]));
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
                memset(&fdt->entries[i], 0, sizeof(fdt->entries[i]));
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
    mb_fd_entry_t src = fdt->entries[oldfd];
    if (src.file == nullptr) {
        mb_spin_unlock(&fdt->lock);
        return MB_EBADF;
    }
    for (size_t i = (size_t)min_fd; i < MB_MAX_FDS; i++) {
        if (fdt->entries[i].file == nullptr) {
            mb_file_retain(src.file);
            fdt->entries[i] = src;
            fdt->entries[i].fd_flags = cloexec ? MB_FD_CLOEXEC : 0U;
            if ((uint32_t)(i + 1U) > fdt->high_fd) {
                fdt->high_fd = (uint32_t)(i + 1U);
            }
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
    mb_fd_entry_t src = fdt->entries[oldfd];
    if (src.file == nullptr) {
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
    mb_file_retain(src.file);
    fdt->entries[newfd] = src;
    fdt->entries[newfd].fd_flags = cloexec ? MB_FD_CLOEXEC : 0U;
    if ((uint32_t)(newfd + 1) > fdt->high_fd) {
        fdt->high_fd = (uint32_t)(newfd + 1);
    }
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

mb_errno_t mb_fd_get_rights(mb_fdtable_t *MB_NONNULL fdt, int fd,
                            mb_cap_rights_t *MB_NONNULL out_rights) {
    if (fd < 0 || (size_t)fd >= MB_MAX_FDS) {
        return MB_EBADF;
    }
    mb_spin_lock(&fdt->lock);
    if (fdt->entries[fd].file == nullptr) {
        mb_spin_unlock(&fdt->lock);
        return MB_EBADF;
    }
    *out_rights = fdt->entries[fd].rights;
    mb_spin_unlock(&fdt->lock);
    return MB_OK;
}

mb_errno_t mb_fd_limit_fcntls(mb_fdtable_t *MB_NONNULL fdt, int fd, uint32_t fcntl_rights) {
    if (fd < 0 || (size_t)fd >= MB_MAX_FDS) {
        return MB_EBADF;
    }
    mb_spin_lock(&fdt->lock);
    if (fdt->entries[fd].file == nullptr) {
        mb_spin_unlock(&fdt->lock);
        return MB_EBADF;
    }
    if ((fcntl_rights & ~fdt->entries[fd].fcntl_rights) != 0U) {
        mb_spin_unlock(&fdt->lock);
        return MB_ENOTCAPABLE;
    }
    fdt->entries[fd].fcntl_rights = fcntl_rights;
    mb_spin_unlock(&fdt->lock);
    return MB_OK;
}

mb_errno_t mb_fd_check_fcntl(mb_fdtable_t *MB_NONNULL fdt, int fd, uint32_t req) {
    if (fd < 0 || (size_t)fd >= MB_MAX_FDS) {
        return MB_EBADF;
    }
    mb_spin_lock(&fdt->lock);
    if (fdt->entries[fd].file == nullptr) {
        mb_spin_unlock(&fdt->lock);
        return MB_EBADF;
    }
    bool ok = (fdt->entries[fd].fcntl_rights & req) == req;
    mb_spin_unlock(&fdt->lock);
    return ok ? MB_OK : MB_ENOTCAPABLE;
}

mb_errno_t mb_fd_limit_ioctls(mb_fdtable_t *MB_NONNULL fdt, int fd, const uint64_t *MB_NULLABLE cmds,
                              size_t ncmds) {
    if (fd < 0 || (size_t)fd >= MB_MAX_FDS) {
        return MB_EBADF;
    }
    if (ncmds > MB_CAP_MAX_IOCTLS) {
        return MB_EINVAL;
    }
    mb_spin_lock(&fdt->lock);
    mb_fd_entry_t *e = &fdt->entries[fd];
    if (e->file == nullptr) {
        mb_spin_unlock(&fdt->lock);
        return MB_EBADF;
    }
    if (e->ioctl_limited) {
        /* Monotonicity check: every new cmd must already be allowed. */
        for (size_t i = 0U; i < ncmds; i++) {
            bool found = false;
            for (size_t j = 0U; j < e->n_allowed_ioctls; j++) {
                if (e->allowed_ioctls[j] == cmds[i]) {
                    found = true;
                    break;
                }
            }
            if (!found) {
                mb_spin_unlock(&fdt->lock);
                return MB_ENOTCAPABLE;
            }
        }
    }
    e->ioctl_limited = true;
    e->n_allowed_ioctls = (uint32_t)ncmds;
    for (size_t i = 0U; i < ncmds; i++) {
        e->allowed_ioctls[i] = cmds[i];
    }
    mb_spin_unlock(&fdt->lock);
    return MB_OK;
}

mb_errno_t mb_fd_check_ioctl(mb_fdtable_t *MB_NONNULL fdt, int fd, uint64_t cmd) {
    if (fd < 0 || (size_t)fd >= MB_MAX_FDS) {
        return MB_EBADF;
    }
    mb_spin_lock(&fdt->lock);
    mb_fd_entry_t *e = &fdt->entries[fd];
    if (e->file == nullptr) {
        mb_spin_unlock(&fdt->lock);
        return MB_EBADF;
    }
    if ((e->rights & MB_CAP_IOCTL) == 0ULL) {
        mb_spin_unlock(&fdt->lock);
        return MB_ENOTCAPABLE;
    }
    if (!e->ioctl_limited) {
        mb_spin_unlock(&fdt->lock);
        return MB_OK;
    }
    for (size_t i = 0U; i < e->n_allowed_ioctls; i++) {
        if (e->allowed_ioctls[i] == cmd) {
            mb_spin_unlock(&fdt->lock);
            return MB_OK;
        }
    }
    mb_spin_unlock(&fdt->lock);
    return MB_ENOTCAPABLE;
}

bool mb_fd_snapshot(mb_fdtable_t *MB_NONNULL fdt, int fd, mb_file_t *MB_NULLABLE *MB_NONNULL out_f,
                    uint32_t *MB_NULLABLE out_flags, mb_cap_rights_t *MB_NULLABLE out_rights) {
    if (fd < 0 || (size_t)fd >= MB_MAX_FDS) {
        return false;
    }
    mb_spin_lock(&fdt->lock);
    mb_fd_entry_t *e = &fdt->entries[fd];
    if (e->file == nullptr) {
        mb_spin_unlock(&fdt->lock);
        return false;
    }
    mb_file_retain(e->file);
    *out_f = e->file;
    if (out_flags != nullptr) {
        *out_flags = e->fd_flags;
    }
    if (out_rights != nullptr) {
        *out_rights = e->rights;
    }
    mb_spin_unlock(&fdt->lock);
    return true;
}
