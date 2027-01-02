/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026, James R Kane */
/*
 * FreeBSD VFS, file descriptor, pipe, poll/select, fcntl, and TTY ioctl
 * syscalls. Every ABI struct is zeroed before arch_copyout. Zero raw lines.
 */

#include "syscall_priv.h"
#include <sys/aio.h>
#include <sys/disk.h>
#include <arch/platform.h>
#include <core/mem.h>
#include <core/power.h>
#include <drivers/pci.h>
#include <mb/log.h>
#include <mb/mem.h>
#include <services/accel.h>
#include <services/event.h>
#include <services/fs.h>
#include <services/geom.h>
#include <services/input.h>
#include <services/net.h>
#include <services/security.h>
#include <services/sound.h>

static mb_errno_t cap_check_relpath(bool cap_mode, const char *MB_NONNULL path) {
    if (!cap_mode) {
        return MB_OK;
    }
    if (path[0] == '/') {
        return MB_ECAPMODE;
    }
    int depth = 0;
    const char *s = path;
    while (*s != '\0') {
        while (*s == '/') {
            s++;
        }
        if (*s == '\0') {
            break;
        }
        const char *start = s;
        while (*s != '\0' && *s != '/') {
            s++;
        }
        size_t len = (size_t)(s - start);
        if (len == 2U && start[0] == '.' && start[1] == '.') {
            depth--;
            if (depth < 0) {
                return MB_ENOTCAPABLE;
            }
        } else if (!(len == 1U && start[0] == '.')) {
            depth++;
        }
    }
    return MB_OK;
}

static mb_errno_t resolve_dirfd(mb_proc_t *MB_NONNULL p, int dirfd, const char *MB_NONNULL path,
                                mb_vnode_t *MB_NULLABLE *MB_NONNULL out_dir) {
    if (path[0] == '/') {
        if (mb_proc_in_cap_mode(p)) {
            return MB_ECAPMODE;
        }
        *out_dir = mb_vfs_root();
        return (*out_dir != nullptr) ? MB_OK : MB_ENOENT;
    }
    if (dirfd == AT_FDCWD) {
        if (mb_proc_in_cap_mode(p)) {
            return MB_ECAPMODE;
        }
        *out_dir = mb_proc_get_cwd(p);
        return (*out_dir != nullptr) ? MB_OK : MB_ENOENT;
    }
    if (p->fds == nullptr) {
        return MB_EBADF;
    }
    mb_file_t *f = nullptr;
    mb_errno_t err = mb_fd_lookup(p->fds, dirfd, MB_CAP_LOOKUP, &f);
    if (mb_is_err(err) || f == nullptr) {
        return mb_is_err(err) ? err : MB_EBADF;
    }
    if (f->vnode == nullptr || f->vnode->vtype != MB_VDIR) {
        mb_file_release(f);
        return MB_ENOTDIR;
    }
    mb_vnode_retain(f->vnode);
    *out_dir = f->vnode;
    mb_file_release(f);
    return MB_OK;
}

static uint32_t translate_open_flags(int oflags) {
    uint32_t f = 0U;
    if ((oflags & O_ACCMODE) == O_WRONLY) {
        f |= MB_O_WRONLY;
    } else if ((oflags & O_ACCMODE) == O_RDWR) {
        f |= MB_O_RDWR;
    }
    if ((oflags & O_NONBLOCK) != 0) {
        f |= MB_O_NONBLOCK;
    }
    if ((oflags & O_APPEND) != 0) {
        f |= MB_O_APPEND;
    }
    if ((oflags & O_CREAT) != 0) {
        f |= MB_O_CREAT;
    }
    if ((oflags & O_TRUNC) != 0) {
        f |= MB_O_TRUNC;
    }
    if ((oflags & O_EXCL) != 0) {
        f |= MB_O_EXCL;
    }
    if ((oflags & O_NOFOLLOW) != 0) {
        f |= MB_O_NOFOLLOW;
    }
    if ((oflags & O_DIRECTORY) != 0) {
        f |= MB_O_DIRECTORY;
    }
    if ((oflags & O_CLOEXEC) != 0) {
        f |= MB_O_CLOEXEC;
    }
    return f;
}

static void vattr_to_freebsd_stat(const mb_vattr_t *MB_NONNULL va, struct stat *MB_NONNULL st) {
    memset(st, 0, sizeof(*st));
    st->st_dev = (dev_t)va->dev;
    st->st_ino = (ino_t)va->ino;
    st->st_nlink = (nlink_t)va->nlink;
    st->st_uid = (uid_t)va->uid;
    st->st_gid = (gid_t)va->gid;
    st->st_rdev = (dev_t)va->rdev;
    st->st_size = (off_t)va->size;
    st->st_blksize = 4096;
    st->st_blocks = (blkcnt_t)((va->size + 511ULL) / 512ULL);

    mode_t ft = 0;
    switch (va->vtype) {
    case MB_VREG:
        ft = S_IFREG;
        break;
    case MB_VDIR:
        ft = S_IFDIR;
        break;
    case MB_VCHR:
        ft = S_IFCHR;
        break;
    case MB_VLNK:
        ft = S_IFLNK;
        break;
    case MB_VFIFO:
        ft = S_IFIFO;
        break;
    case MB_VNON:
        ft = 0;
        break;
    }
    st->st_mode = (mode_t)(ft | (va->mode & 07777U));
}

static uint8_t vtype_to_dtype(enum mb_vtype vt) {
    switch (vt) {
    case MB_VREG:
        return DT_REG;
    case MB_VDIR:
        return DT_DIR;
    case MB_VCHR:
        return DT_CHR;
    case MB_VLNK:
        return DT_LNK;
    case MB_VFIFO:
        return DT_FIFO;
    case MB_VNON:
        return DT_UNKNOWN;
    }
    return DT_UNKNOWN;
}

static void fill_statfs(const mb_mount_t *MB_NULLABLE mnt, struct statfs *MB_NONNULL sf) {
    memset(sf, 0, sizeof(*sf));
    sf->f_version = STATFS_VERSION;
    sf->f_bsize = 4096U;
    sf->f_iosize = 4096U;
    sf->f_blocks = 65536U;
    sf->f_bfree = 32768U;
    sf->f_bavail = 32768;
    sf->f_files = 65536U;
    sf->f_ffree = 32768;
    sf->f_namemax = 255U;
    if (mnt != nullptr) {
        if (mnt->statfs != nullptr) {
            uint64_t bsz = 4096ULL, blks = 65536ULL, bfree = 32768ULL, files = 65536ULL,
                     ffree = 32768ULL;
            if (mb_is_ok(mnt->statfs((mb_mount_t *)mnt, &bsz, &blks, &bfree, &files, &ffree))) {
                sf->f_bsize = bsz;
                sf->f_iosize = bsz;
                sf->f_blocks = blks;
                sf->f_bfree = bfree;
                sf->f_bavail = (int64_t)bfree;
                sf->f_files = files;
                sf->f_ffree = (int64_t)ffree;
            }
        }
        sf->f_fsid.val[0] = (int32_t)mnt->fsid;
        size_t fl = strnlen(mnt->fstype, sizeof(sf->f_fstypename) - 1U);
        memcpy(sf->f_fstypename, mnt->fstype, fl);
        size_t ml = strnlen(mnt->mountpoint, sizeof(sf->f_mntonname) - 1U);
        memcpy(sf->f_mntonname, mnt->mountpoint, ml);
        const char *mfrom = (mnt->mntfromname[0] != '\0') ? mnt->mntfromname : mnt->fstype;
        size_t mfl = strnlen(mfrom, sizeof(sf->f_mntfromname) - 1U);
        memcpy(sf->f_mntfromname, mfrom, mfl);
    } else {
        memcpy(sf->f_fstypename, "tmpfs", 6U);
        memcpy(sf->f_mntonname, "/", 2U);
    }
}

static mb_errno_t do_open_common(mb_proc_t *MB_NONNULL p, int dirfd, uint64_t path_ua, int oflags,
                                 uint32_t mode, int *MB_NONNULL out_fd) {
    if (p->fds == nullptr) {
        return MB_EBADF;
    }
    char path[256];
    mb_errno_t err = arch_copyinstr(path_ua, path, sizeof(path), nullptr);
    if (mb_is_err(err)) {
        return err;
    }
    if (strcmp(path, "/dev/stdin") == 0 || strcmp(path, "/dev/fd/0") == 0) {
        return mb_fd_dup(p->fds, 0, 0, (oflags & O_CLOEXEC) != 0, out_fd);
    }
    if (strcmp(path, "/dev/stdout") == 0 || strcmp(path, "/dev/fd/1") == 0) {
        return mb_fd_dup(p->fds, 1, 0, (oflags & O_CLOEXEC) != 0, out_fd);
    }
    if (strcmp(path, "/dev/stderr") == 0 || strcmp(path, "/dev/fd/2") == 0) {
        return mb_fd_dup(p->fds, 2, 0, (oflags & O_CLOEXEC) != 0, out_fd);
    }
    mb_vnode_t *start = nullptr;
    err = resolve_dirfd(p, dirfd, path, &start);
    if (mb_is_err(err)) {
        return err;
    }
    err = cap_check_relpath(mb_proc_in_cap_mode(p), path);
    if (mb_is_err(err)) {
        if (start != nullptr) {
            mb_vnode_release(start);
        }
        return err;
    }

    mb_errno_t rerr = mb_rctl_enforce_proc(p, MB_RCTL_RES_OPENFILES, 1LL);
    if (mb_is_err(rerr)) {
        if (start != nullptr) {
            mb_vnode_release(start);
        }
        return rerr;
    }

    mb_spin_lock(&p->lock);
    uint32_t um = p->umask;
    uint32_t uid = p->cred->euid;
    uint32_t gid = p->cred->egid;
    mb_cred_t *open_cred = p->cred;
    mb_cred_retain(open_cred);
    mb_spin_unlock(&p->lock);

    uint32_t mflags = translate_open_flags(oflags);
    bool existed = false;
    if ((mflags & MB_O_CREAT) != 0U) {
        mb_vnode_t *chk = nullptr;
        if (mb_is_ok(mb_vfs_lookup_at(start, path, false, &chk)) && chk != nullptr) {
            existed = true;
            mb_vnode_release(chk);
        }
    }
    mb_file_t *f = nullptr;
    err = mb_vfs_open_at(start, path, mflags, (mode & ~um) & 07777U, uid, gid, &f);
    if (mb_is_ok(err) && f != nullptr && f->vnode != nullptr) {
        if ((mflags & MB_O_CREAT) != 0U && !existed) {
            mb_spin_lock(&f->vnode->lock);
            f->vnode->mac_biba = open_cred->mac.biba;
            mb_spin_unlock(&f->vnode->lock);
        } else {
            mb_errno_t merr = mb_mac_check_vnode_open(open_cred, f->vnode, mflags);
            if (mb_is_err(merr)) {
                mb_file_release(f);
                f = nullptr;
                err = merr;
            }
        }
    }
    mb_cred_release(open_cred);
    if (mb_is_ok(err) && f != nullptr && f->vnode != nullptr) {
        if ((mflags & MB_O_CREAT) != 0U && !existed && f->vnode->parent != nullptr) {
            mb_inotify_emit(f->vnode->mount, f->vnode->ino, f->vnode->parent->ino, MB_IN_CREATE,
                            f->vnode->name, 0U, false);
            mb_kq_notify_vnode(f->vnode->mount, f->vnode->parent->ino, MB_NOTE_WRITE);
        }
        mb_inotify_emit(f->vnode->mount, f->vnode->ino,
                        f->vnode->parent != nullptr ? f->vnode->parent->ino : 0ULL, MB_IN_OPEN,
                        f->vnode->name, 0U, f->vnode->vtype == MB_VDIR);
    }
    if (start != nullptr) {
        mb_vnode_release(start);
    }
    if (mb_is_err(err) || f == nullptr) {
        return mb_is_err(err) ? err : MB_EIO;
    }

    uint32_t fd_flags = ((oflags & O_CLOEXEC) != 0) ? MB_FD_CLOEXEC : 0U;
    err = mb_fd_install(p->fds, f, fd_flags, MB_CAP_ALL, 0, out_fd);
    mb_file_release(f);
    return err;
}

/* Reusable 64 KiB I/O bounce buffer pool (avoids 16-page buddy zeroing per read/write). */
constexpr size_t IO_POOL_SLOTS = 8U;
constexpr size_t IO_POOL_BUF_SZ = 65536U;
static alignas(64) uint8_t g_io_pool[IO_POOL_SLOTS][IO_POOL_BUF_SZ];
static atomic_uint_least32_t g_io_pool_mask = 0U;

static uint8_t *MB_NULLABLE io_buf_acquire(size_t bsz, int *MB_NONNULL out_slot) {
    if (bsz <= IO_POOL_BUF_SZ) {
        uint32_t cur = atomic_load_explicit(&g_io_pool_mask, memory_order_relaxed);
        while (cur != ((1U << IO_POOL_SLOTS) - 1U)) {
            uint32_t free_bits = ~cur & ((1U << IO_POOL_SLOTS) - 1U);
            uint32_t slot = (uint32_t)__builtin_ctz(free_bits);
            uint32_t next = cur | (1U << slot);
            if (atomic_compare_exchange_weak_explicit(&g_io_pool_mask, &cur, next,
                                                      memory_order_acquire, memory_order_relaxed)) {
                *out_slot = (int)slot;
                return g_io_pool[slot];
            }
        }
    }
    *out_slot = -1;
    return (uint8_t *)mb_kmalloc(bsz, 64U);
}

static void io_buf_release(uint8_t *MB_NONNULL buf, size_t bsz, int slot) {
    if (slot >= 0) {
        atomic_fetch_and_explicit(&g_io_pool_mask, ~(1U << (uint32_t)slot), memory_order_release);
    } else {
        mb_kfree(buf, bsz, 64U);
    }
}

static mb_errno_t do_read_buf(mb_file_t *MB_NONNULL f, uint64_t ubuf, size_t len, bool use_off,
                              uint64_t off, size_t *MB_NONNULL out_total,
                              mb_sleepable_t *MB_NONNULL ctx) MB_REQUIRES(ctx) {
    if (len == 0U) {
        *out_total = 0U;
        return MB_OK;
    }
    if (f->kind == MB_FILE_EVDEV && f->evdev != nullptr) {
        if (len < sizeof(struct input_event)) {
            return MB_EINVAL;
        }
        size_t max_ev = len / sizeof(struct input_event);
        if (max_ev > 32U) {
            max_ev = 32U;
        }
        mb_evdev_event_t kev[32];
        size_t got = 0U;
        bool nb = (f->open_flags & MB_O_NONBLOCK) != 0U;
        mb_errno_t err = mb_evdev_read_events(f->evdev, kev, max_ev, nb, &got, ctx);
        if (mb_is_err(err)) {
            return err;
        }
        struct input_event uev[32];
        for (size_t i = 0U; i < got; i++) {
            MB_ABI_ZERO(uev[i]);
            uev[i].time.tv_sec = (time_t)(kev[i].time_ns / 1000000000ULL);
            uev[i].time.tv_usec = (suseconds_t)((kev[i].time_ns % 1000000000ULL) / 1000ULL);
            uev[i].type = kev[i].type;
            uev[i].code = kev[i].code;
            uev[i].value = kev[i].value;
        }
        size_t bytes = got * sizeof(struct input_event);
        if (bytes > 0U) {
            err = arch_copyout(uev, ubuf, bytes);
            if (mb_is_err(err)) {
                return err;
            }
        }
        *out_total = bytes;
        return MB_OK;
    }
    size_t max_bsz = 65536U;
    size_t bsz = (len < max_bsz) ? len : max_bsz;
    int pool_slot = -1;
    uint8_t *kbuf = io_buf_acquire(bsz, &pool_slot);
    if (kbuf == nullptr) {
        return MB_ENOMEM;
    }
    size_t total = 0U;
    mb_errno_t err = MB_OK;
    while (total < len) {
        size_t chunk = (len - total < bsz) ? (len - total) : bsz;
        size_t got = 0U;
        err = mb_file_read(f, kbuf, chunk, &got, use_off, off + total, ctx);
        if (mb_is_err(err)) {
            if (total > 0U) {
                err = MB_OK;
            }
            break;
        }
        if (got == 0U) {
            break;
        }
        err = arch_copyout(kbuf, ubuf + total, got);
        if (mb_is_err(err)) {
            break;
        }
        total += got;
        if (f->kind == MB_FILE_TTY || f->kind == MB_FILE_PIPE || f->kind == MB_FILE_SOCKET ||
            f->kind == MB_FILE_BPF || f->kind == MB_FILE_TUNTAP || got < chunk) {
            break;
        }
    }
    io_buf_release(kbuf, bsz, pool_slot);
    *out_total = total;
    return err;
}

static mb_errno_t do_write_buf(mb_file_t *MB_NONNULL f, uint64_t ubuf, size_t len, bool use_off,
                               uint64_t off, size_t *MB_NONNULL out_total,
                               mb_sleepable_t *MB_NONNULL ctx) MB_REQUIRES(ctx) {
    if (len == 0U) {
        *out_total = 0U;
        return MB_OK;
    }
    if (f->kind == MB_FILE_EVDEV && f->evdev != nullptr) {
        if (len < sizeof(struct input_event)) {
            return MB_EINVAL;
        }
        size_t cnt = len / sizeof(struct input_event);
        if (cnt > 32U) {
            cnt = 32U;
        }
        struct input_event uev[32];
        mb_errno_t err = arch_copyin(ubuf, uev, cnt * sizeof(struct input_event));
        if (mb_is_err(err)) {
            return err;
        }
        for (size_t i = 0U; i < cnt; i++) {
            err = mb_evdev_write_event(f->evdev, uev[i].type, uev[i].code, uev[i].value);
            if (mb_is_err(err)) {
                return err;
            }
        }
        *out_total = cnt * sizeof(struct input_event);
        return MB_OK;
    }
    size_t max_bsz = 65536U;
    size_t bsz = (len < max_bsz) ? len : max_bsz;
    int pool_slot = -1;
    uint8_t *kbuf = io_buf_acquire(bsz, &pool_slot);
    if (kbuf == nullptr) {
        return MB_ENOMEM;
    }
    size_t total = 0U;
    mb_errno_t err = MB_OK;
    while (total < len) {
        size_t chunk = (len - total < bsz) ? (len - total) : bsz;
        err = arch_copyin(ubuf + total, kbuf, chunk);
        if (mb_is_err(err)) {
            break;
        }
        size_t wrote = 0U;
        err = mb_file_write(f, kbuf, chunk, &wrote, use_off, off + total, ctx);
        if (mb_is_err(err)) {
            if (total > 0U) {
                err = MB_OK;
            }
            break;
        }
        total += wrote;
        if (wrote < chunk) {
            break;
        }
    }
    io_buf_release(kbuf, bsz, pool_slot);
    *out_total = total;
    return err;
}

static mb_errno_t do_ioctl(mb_proc_t *MB_NONNULL p, int fd, mb_file_t *MB_NONNULL f, uint64_t req,
                           uint64_t arg_ua, mb_sleepable_t *MB_NONNULL ctx) MB_REQUIRES(ctx) {
    if (req == FIOCLEX || req == FIONCLEX) {
        if (p->fds != nullptr) {
            return mb_fd_set_flags(p->fds, fd, (req == FIOCLEX) ? MB_FD_CLOEXEC : 0U);
        }
        return MB_OK;
    }
    if (req == FIONBIO) {
        int val = 0;
        mb_errno_t err = arch_copyin(arg_ua, &val, sizeof(val));
        if (!mb_is_err(err)) {
            if (val != 0) {
                f->open_flags |= MB_O_NONBLOCK;
            } else {
                f->open_flags &= ~MB_O_NONBLOCK;
            }
        }
        return err;
    }
    if (req == FIOASYNC) {
        return MB_OK;
    }
    if (req == TIOCPTMASTER) {
        return (f->kind == MB_FILE_PTY_MASTER) ? MB_OK : MB_ENOTTY;
    }
    if (req == FIODGNAME) {
        struct fiodgname_arg fa = {};
        mb_errno_t err = arch_copyin(arg_ua, &fa, sizeof(fa));
        if (mb_is_err(err)) {
            return err;
        }
        if (fa.len <= 0 || fa.buf == nullptr) {
            return MB_EINVAL;
        }
        char dname[32] = {};
        if (f->kind == MB_FILE_PTY_MASTER && f->pty != nullptr) {
            mb_tty_t *st = mb_pty_slave_tty(f->pty);
            const char *dn = mb_tty_dev_name(st);
            size_t dl = strnlen(dn, sizeof(dname) - 1U);
            memcpy(dname, dn, dl);
            dname[dl] = '\0';
        } else if (f->kind == MB_FILE_TTY && f->tty != nullptr) {
            const char *dn = mb_tty_dev_name(f->tty);
            size_t dl = strnlen(dn, sizeof(dname) - 1U);
            memcpy(dname, dn, dl);
            dname[dl] = '\0';
        } else if (f->vnode != nullptr) {
            size_t dl = strnlen(f->vnode->name, sizeof(dname) - 1U);
            memcpy(dname, f->vnode->name, dl);
            dname[dl] = '\0';
        } else {
            return MB_ENOTTY;
        }
        size_t need = strnlen(dname, sizeof(dname) - 1U) + 1U;
        if ((size_t)fa.len < need) {
            return MB_EINVAL;
        }
        return arch_copyout(dname, (uint64_t)(uintptr_t)fa.buf, need);
    }

    if (f->kind == MB_FILE_SOCKET) {
        mb_errno_t serr = MB_OK;
        if (mb_sys_socket_ioctl(f, req, arg_ua, &serr)) {
            return serr;
        }
        return MB_ENOTTY;
    }

    if (f->kind == MB_FILE_BPF) {
        mb_errno_t berr = MB_OK;
        if (mb_sys_bpf_ioctl(f, req, arg_ua, &berr)) {
            return berr;
        }
        return MB_ENOTTY;
    }

    if (f->kind == MB_FILE_AUDITPIPE) {
        mb_errno_t aerr = MB_OK;
        if (mb_sys_auditpipe_ioctl(f, req, arg_ua, &aerr)) {
            return aerr;
        }
        return MB_ENOTTY;
    }

    if (f->kind == MB_FILE_PF) {
        mb_errno_t perr = MB_OK;
        if (mb_sys_pf_ioctl(f, req, arg_ua, &perr)) {
            return perr;
        }
        return MB_ENOTTY;
    }

    if (f->kind == MB_FILE_TUNTAP) {
        mb_errno_t terr = MB_OK;
        if (mb_sys_tuntap_ioctl(f, req, arg_ua, &terr)) {
            return terr;
        }
        return MB_ENOTTY;
    }

    if (f->kind == MB_FILE_DRM || f->kind == MB_FILE_DMABUF || f->kind == MB_FILE_SYNC_FILE ||
        f->kind == MB_FILE_MEDIA || f->kind == MB_FILE_NPU) {
        uint8_t grp = (uint8_t)((req >> 8) & 0xffU);
        uint8_t nr = (uint8_t)(req & 0xffU);
        size_t ulen = (size_t)((req >> 16) & 0x1fffU);
        bool dir_in = (req & 0x80000000ULL) != 0ULL;
        bool dir_out = (req & 0x40000000ULL) != 0ULL;
        uint8_t kbuf_stack[256] = {};
        if (ulen > 4096U) {
            return MB_EINVAL;
        }
        size_t kcap = (ulen > sizeof(kbuf_stack)) ? ulen : sizeof(kbuf_stack);
        uint8_t *kbuf = kbuf_stack;
        if (kcap > sizeof(kbuf_stack)) {
            kbuf = (uint8_t *)mb_kmalloc(kcap, 16U);
            if (kbuf == nullptr) {
                return MB_ENOMEM;
            }
            memset(kbuf, 0, kcap);
        }
        if (dir_in && ulen > 0U) {
            mb_errno_t cerr = arch_copyin(arg_ua, kbuf, ulen);
            if (mb_is_err(cerr)) {
                if (kbuf != kbuf_stack) {
                    mb_kfree(kbuf, kcap, 16U);
                }
                return cerr;
            }
        }
        mb_errno_t aerr = MB_ENOTTY;
        if (f->kind == MB_FILE_DRM && f->drm_client != nullptr && grp == MB_DRM_IOCTL_BASE) {
            mb_cred_t *cr = mb_proc_get_cred(p);
            bool is_priv = (cr != nullptr && cr->euid == 0U);
            if (cr != nullptr) {
                mb_cred_release(cr);
            }
            /* DRM struct versioning: pass full zero-padded kbuf capacity + user_len. */
            aerr = mb_drm_ioctl(f->drm_client, p->fds, nr, kbuf, kcap, ulen, is_priv, ctx);
        } else if (f->kind == MB_FILE_DMABUF && f->dmabuf != nullptr &&
                   grp == MB_DMABUF_IOCTL_BASE) {
            aerr = mb_dmabuf_ioctl(f->dmabuf, nr, kbuf, kcap);
        } else if (f->kind == MB_FILE_SYNC_FILE && f->sync_fence != nullptr &&
                   grp == MB_SYNC_IOCTL_BASE) {
            aerr = mb_sync_file_ioctl(f->sync_fence, p->fds, nr, kbuf, kcap);
        } else if (f->kind == MB_FILE_MEDIA && grp == MB_MEDIA_IOCTL_BASE) {
            aerr = mb_media_ioctl(f->accel_unit, p->fds, nr, kbuf, kcap, ctx);
        } else if (f->kind == MB_FILE_NPU && grp == MB_NPU_IOCTL_BASE) {
            aerr = mb_npu_ioctl(f->accel_unit, p->fds, nr, kbuf, kcap, ctx);
        }
        if (mb_is_ok(aerr) && dir_out && ulen > 0U) {
            aerr = arch_copyout(kbuf, arg_ua, ulen);
        }
        if (kbuf != kbuf_stack) {
            mb_kfree(kbuf, kcap, 16U);
        }
        return aerr;
    }

    if (f->kind == MB_FILE_EVDEV && f->evdev != nullptr) {
        uint8_t grp = (uint8_t)((req >> 8) & 0xffU);
        uint8_t nr = (uint8_t)(req & 0xffU);
        size_t ulen = (size_t)((req >> 16) & 0x1fffU);
        if (grp != (uint8_t)'E') {
            return MB_ENOTTY;
        }
        if (mb_evdev_is_revoked(f->evdev)) {
            return MB_ENXIO;
        }
        mb_input_dev_t *idev = mb_input_get(mb_evdev_unit(f->evdev));
        if (idev == nullptr) {
            return MB_ENXIO;
        }
        if (req == EVIOCGVERSION) {
            int ver = EV_VERSION;
            return arch_copyout(&ver, arg_ua, sizeof(ver));
        }
        if (req == EVIOCGID) {
            struct input_id iid;
            MB_ABI_ZERO(iid);
            iid.bustype = idev->bustype;
            iid.vendor = idev->vendor;
            iid.product = idev->product;
            iid.version = idev->version;
            return arch_copyout(&iid, arg_ua, sizeof(iid));
        }
        if (req == EVIOCGREP) {
            unsigned int rep[2] = { idev->repeat_delay_ms, idev->repeat_period_ms };
            return arch_copyout(rep, arg_ua, sizeof(rep));
        }
        if (req == EVIOCSREP) {
            unsigned int rep[2] = {};
            mb_errno_t cerr = arch_copyin(arg_ua, rep, sizeof(rep));
            if (mb_is_err(cerr)) {
                return cerr;
            }
            idev->repeat_delay_ms = rep[0];
            idev->repeat_period_ms = rep[1];
            return MB_OK;
        }
        if (req == EVIOCGRAB) {
            int grab_val = (int)(intptr_t)arg_ua;
            return mb_evdev_grab(f->evdev, grab_val != 0);
        }
        if (req == EVIOCREVOKE) {
            int rev_val = (int)(intptr_t)arg_ua;
            if (rev_val != 0) {
                return MB_EINVAL;
            }
            mb_evdev_revoke(f->evdev);
            return MB_OK;
        }
        if (req == EVIOCSCLOCKID) {
            int cid = 0;
            mb_errno_t cerr = arch_copyin(arg_ua, &cid, sizeof(cid));
            if (mb_is_err(cerr)) {
                return cerr;
            }
            mb_evdev_set_clockid(f->evdev, cid);
            return MB_OK;
        }
        if (req == EVIOCGEFFECTS) {
            int eff = 0;
            return arch_copyout(&eff, arg_ua, sizeof(eff));
        }
        if (nr == 0x06U || nr == 0x07U || nr == 0x08U) { /* GNAME / GPHYS / GUNIQ */
            const char *src = (nr == 0x06U) ? idev->name : ((nr == 0x07U) ? idev->phys : idev->uniq);
            size_t slen = strnlen(src, 63U) + 1U;
            size_t cpy = (ulen < slen) ? ulen : slen;
            if (cpy == 0U) {
                return MB_OK;
            }
            return arch_copyout(src, arg_ua, cpy);
        }
        if (nr == 0x09U || nr == 0x18U || nr == 0x19U || nr == 0x1aU || nr == 0x1bU) {
            uint8_t zbuf[96] = {};
            const uint8_t *src = zbuf;
            size_t slen = sizeof(zbuf);
            if (nr == 0x09U) {
                src = idev->prop_bits;
                slen = sizeof(idev->prop_bits);
            } else if (nr == 0x18U) {
                src = idev->key_state;
                slen = sizeof(idev->key_state);
            }
            size_t cpy = (ulen < slen) ? ulen : slen;
            if (cpy > 0U) {
                mb_errno_t cerr = arch_copyout(src, arg_ua, cpy);
                if (mb_is_err(cerr)) {
                    return cerr;
                }
            }
            if (ulen > cpy && ulen <= 128U) {
                uint8_t pad[128] = {};
                return arch_copyout(pad, arg_ua + cpy, ulen - cpy);
            }
            return MB_OK;
        }
        if (nr >= 0x20U && nr < 0x40U) { /* EVIOCGBIT(ev, len) */
            uint8_t ev = (uint8_t)(nr - 0x20U);
            uint8_t zero[96] = {};
            const uint8_t *src = zero;
            size_t slen = sizeof(zero);
            if (ev == 0U) {
                src = idev->ev_bits;
                slen = sizeof(idev->ev_bits);
            } else if (ev == (uint8_t)MB_EV_KEY) {
                src = idev->key_bits;
                slen = sizeof(idev->key_bits);
            } else if (ev == (uint8_t)MB_EV_REL) {
                src = idev->rel_bits;
                slen = sizeof(idev->rel_bits);
            } else if (ev == (uint8_t)MB_EV_ABS) {
                src = idev->abs_bits;
                slen = sizeof(idev->abs_bits);
            }
            size_t cpy = (ulen < slen) ? ulen : slen;
            if (cpy > 0U) {
                mb_errno_t cerr = arch_copyout(src, arg_ua, cpy);
                if (mb_is_err(cerr)) {
                    return cerr;
                }
            }
            if (ulen > cpy && ulen <= 128U) {
                uint8_t pad[128] = {};
                return arch_copyout(pad, arg_ua + cpy, ulen - cpy);
            }
            return MB_OK;
        }
        if (nr >= 0x40U && nr < 0x80U) { /* EVIOCGABS(abs) */
            uint8_t abs_code = (uint8_t)(nr - 0x40U);
            struct input_absinfo ai;
            MB_ABI_ZERO(ai);
            ai.value = idev->absinfo[abs_code].value;
            ai.minimum = idev->absinfo[abs_code].minimum;
            ai.maximum = idev->absinfo[abs_code].maximum;
            ai.fuzz = idev->absinfo[abs_code].fuzz;
            ai.flat = idev->absinfo[abs_code].flat;
            ai.resolution = idev->absinfo[abs_code].resolution;
            return arch_copyout(&ai, arg_ua, sizeof(ai));
        }
        if (nr >= 0xc0U) { /* EVIOCSABS(abs) */
            uint8_t abs_code = (uint8_t)(nr - 0xc0U);
            struct input_absinfo ai = {};
            mb_errno_t cerr = arch_copyin(arg_ua, &ai, sizeof(ai));
            if (mb_is_err(cerr)) {
                return cerr;
            }
            idev->absinfo[abs_code].value = ai.value;
            idev->absinfo[abs_code].minimum = ai.minimum;
            idev->absinfo[abs_code].maximum = ai.maximum;
            idev->absinfo[abs_code].fuzz = ai.fuzz;
            idev->absinfo[abs_code].flat = ai.flat;
            idev->absinfo[abs_code].resolution = ai.resolution;
            return MB_OK;
        }
        return MB_ENOTTY;
    }

    if ((f->kind == MB_FILE_DSP && f->dsp != nullptr) || f->kind == MB_FILE_MIXER) {
        uint8_t grp = (uint8_t)((req >> 8) & 0xffU);
        uint8_t nr = (uint8_t)(req & 0xffU);
        uint32_t unit = (f->kind == MB_FILE_DSP && f->dsp != nullptr) ? mb_dsp_unit(f->dsp)
                                                                      : f->mixer_unit;
        if (f->kind == MB_FILE_DSP && mb_dsp_is_dead(f->dsp)) {
            return MB_ENXIO;
        }
        uint32_t res_unit = (unit == UINT32_MAX) ? mb_sound_default_unit() : unit;
        if (mb_sound_get(res_unit) == nullptr) {
            return MB_ENXIO;
        }

        if (grp == (uint8_t)'M') {
            if (req == SOUND_MIXER_READ_DEVMASK) {
                int mask = (1 << SOUND_MIXER_VOLUME) | (1 << SOUND_MIXER_PCM) |
                           (1 << SOUND_MIXER_MIC) | (1 << SOUND_MIXER_RECLEV) |
                           (1 << SOUND_MIXER_IGAIN) | (1 << SOUND_MIXER_OGAIN);
                return arch_copyout(&mask, arg_ua, sizeof(mask));
            }
            if (req == SOUND_MIXER_READ_STEREODEVS) {
                int mask = (1 << SOUND_MIXER_VOLUME) | (1 << SOUND_MIXER_PCM) |
                           (1 << SOUND_MIXER_MIC) | (1 << SOUND_MIXER_RECLEV) |
                           (1 << SOUND_MIXER_IGAIN) | (1 << SOUND_MIXER_OGAIN);
                return arch_copyout(&mask, arg_ua, sizeof(mask));
            }
            if (req == SOUND_MIXER_READ_RECMASK) {
                int mask = (1 << SOUND_MIXER_MIC) | (1 << SOUND_MIXER_LINE);
                return arch_copyout(&mask, arg_ua, sizeof(mask));
            }
            if (req == SOUND_MIXER_READ_CAPS) {
                int caps = SOUND_CAP_EXCL_INPUT;
                return arch_copyout(&caps, arg_ua, sizeof(caps));
            }
            if (req == SOUND_MIXER_READ_RECSRC) {
                uint32_t mask = 0U;
                mb_errno_t err = mb_mixer_get_recsrc(res_unit, &mask);
                if (mb_is_err(err)) {
                    return err;
                }
                int v = (int)mask;
                return arch_copyout(&v, arg_ua, sizeof(v));
            }
            if (req == SOUND_MIXER_WRITE_RECSRC) {
                int v = 0;
                mb_errno_t err = arch_copyin(arg_ua, &v, sizeof(v));
                if (mb_is_err(err)) {
                    return err;
                }
                err = mb_mixer_set_recsrc(res_unit, (uint32_t)v);
                if (mb_is_err(err)) {
                    return err;
                }
                uint32_t cur = 0U;
                (void)mb_mixer_get_recsrc(res_unit, &cur);
                v = (int)cur;
                return arch_copyout(&v, arg_ua, sizeof(v));
            }
            if (req == SOUND_MIXER_INFO) {
                mixer_info mi;
                MB_ABI_ZERO(mi);
                mb_sound_dev_t *sd = mb_sound_get(res_unit);
                if (sd != nullptr) {
                    size_t il = strnlen(sd->name, sizeof(mi.id) - 1U);
                    memcpy(mi.id, sd->name, il);
                    size_t nl = strnlen(sd->desc, sizeof(mi.name) - 1U);
                    memcpy(mi.name, sd->desc, nl);
                }
                mi.modify_counter = (int)mb_mixer_modify_counter(res_unit);
                return arch_copyout(&mi, arg_ua, sizeof(mi));
            }
            if (nr < SOUND_MIXER_NRDEVICES) {
                bool is_wr = (req & 0x80000000ULL) != 0ULL;
                if (is_wr) {
                    int v = 0;
                    mb_errno_t err = arch_copyin(arg_ua, &v, sizeof(v));
                    if (mb_is_err(err)) {
                        return err;
                    }
                    uint32_t uv = (uint32_t)v;
                    err = mb_mixer_write(res_unit, nr, &uv);
                    if (mb_is_err(err)) {
                        return err;
                    }
                    v = (int)uv;
                    return arch_copyout(&v, arg_ua, sizeof(v));
                }
                uint32_t uv = 0U;
                mb_errno_t err = mb_mixer_read(res_unit, nr, &uv);
                if (mb_is_err(err)) {
                    return err;
                }
                int v = (int)uv;
                return arch_copyout(&v, arg_ua, sizeof(v));
            }
            return MB_ENOTTY;
        }

        if (grp == (uint8_t)'X') {
            if (req == SNDCTL_SYSINFO) {
                oss_sysinfo si;
                MB_ABI_ZERO(si);
                memcpy(si.product, "ModernBSD OSS", 14U);
                memcpy(si.version, "4.0", 4U);
                si.versionnum = SOUND_VERSION;
                memcpy(si.license, "BSD-2-Clause", 13U);
                int nd = (int)mb_sound_count();
                si.numaudios = nd;
                si.numaudioengines = nd;
                si.nummixers = nd;
                si.numcards = nd;
                return arch_copyout(&si, arg_ua, sizeof(si));
            }
            if (req == SNDCTL_AUDIOINFO || req == SNDCTL_AUDIOINFO_EX || req == SNDCTL_ENGINEINFO) {
                oss_audioinfo ai;
                MB_ABI_ZERO(ai);
                if (mb_is_err(arch_copyin(arg_ua, &ai, sizeof(ai)))) {
                    return MB_EFAULT;
                }
                uint32_t qdev = (ai.dev < 0) ? res_unit : (uint32_t)ai.dev;
                mb_sound_dev_t *sd = mb_sound_get(qdev);
                if (sd == nullptr) {
                    return MB_ENXIO;
                }
                MB_ABI_ZERO(ai);
                ai.dev = (int)qdev;
                size_t nl = strnlen(sd->desc, sizeof(ai.name) - 1U);
                memcpy(ai.name, sd->desc, nl);
                ai.caps = PCM_CAP_DUPLEX | PCM_CAP_TRIGGER | PCM_CAP_REALTIME | PCM_CAP_OUTPUT |
                          PCM_CAP_INPUT;
                ai.iformats = (int)sd->supported_fmts;
                ai.oformats = (int)sd->supported_fmts;
                ai.card_number = (int)qdev;
                ai.mixer_dev = (int)qdev;
                ai.enabled = 1;
                ai.min_rate = (int)sd->min_rate_hz;
                ai.max_rate = (int)sd->max_rate_hz;
                ai.min_channels = 1;
                ai.max_channels = (int)sd->max_channels;
                mb_snprintf(ai.devnode, sizeof(ai.devnode), "/dev/dsp%u", (unsigned int)qdev);
                return arch_copyout(&ai, arg_ua, sizeof(ai));
            }
            if (req == SNDCTL_MIXERINFO) {
                oss_mixerinfo mi;
                MB_ABI_ZERO(mi);
                if (mb_is_err(arch_copyin(arg_ua, &mi, sizeof(mi)))) {
                    return MB_EFAULT;
                }
                uint32_t qdev = (mi.dev < 0) ? res_unit : (uint32_t)mi.dev;
                mb_sound_dev_t *sd = mb_sound_get(qdev);
                if (sd == nullptr) {
                    return MB_ENXIO;
                }
                MB_ABI_ZERO(mi);
                mi.dev = (int)qdev;
                size_t il = strnlen(sd->name, sizeof(mi.id) - 1U);
                memcpy(mi.id, sd->name, il);
                size_t nl = strnlen(sd->desc, sizeof(mi.name) - 1U);
                memcpy(mi.name, sd->desc, nl);
                mi.modify_counter = (int)mb_mixer_modify_counter(qdev);
                mi.card_number = (int)qdev;
                mi.enabled = 1;
                mb_snprintf(mi.devnode, sizeof(mi.devnode), "/dev/mixer%u", (unsigned int)qdev);
                return arch_copyout(&mi, arg_ua, sizeof(mi));
            }
            if (req == SNDCTL_MIX_NRMIX) {
                int n = (int)mb_sound_count();
                return arch_copyout(&n, arg_ua, sizeof(n));
            }
            return MB_ENOTTY;
        }

        if (f->kind == MB_FILE_DSP && f->dsp != nullptr && grp == (uint8_t)'P') {
            if (req == SNDCTL_DSP_RESET) {
                return mb_dsp_reset(f->dsp, ctx);
            }
            if (req == SNDCTL_DSP_SYNC || req == SNDCTL_DSP_POST || req == SNDCTL_DSP_SETDUPLEX) {
                return mb_dsp_sync(f->dsp, ctx);
            }
            if (req == SNDCTL_DSP_NONBLOCK) {
                f->open_flags |= MB_O_NONBLOCK;
                return MB_OK;
            }
            if (req == SNDCTL_DSP_GETFMTS) {
                int fmts = (int)MB_AFMT_SUPPORTED;
                return arch_copyout(&fmts, arg_ua, sizeof(fmts));
            }
            if (req == SNDCTL_DSP_SETFMT) {
                int v = 0;
                mb_errno_t err = arch_copyin(arg_ua, &v, sizeof(v));
                if (mb_is_err(err)) {
                    return err;
                }
                uint32_t fmt = (uint32_t)v;
                err = mb_dsp_set_format(f->dsp, &fmt);
                if (mb_is_err(err)) {
                    return err;
                }
                v = (int)fmt;
                return arch_copyout(&v, arg_ua, sizeof(v));
            }
            if (req == SNDCTL_DSP_SPEED) {
                int v = 0;
                mb_errno_t err = arch_copyin(arg_ua, &v, sizeof(v));
                if (mb_is_err(err)) {
                    return err;
                }
                uint32_t hz = (v > 0) ? (uint32_t)v : 0U;
                err = mb_dsp_set_speed(f->dsp, &hz);
                if (mb_is_err(err)) {
                    return err;
                }
                v = (int)hz;
                return arch_copyout(&v, arg_ua, sizeof(v));
            }
            if (req == SNDCTL_DSP_CHANNELS) {
                int v = 0;
                mb_errno_t err = arch_copyin(arg_ua, &v, sizeof(v));
                if (mb_is_err(err)) {
                    return err;
                }
                uint32_t ch = (v > 0) ? (uint32_t)v : 0U;
                err = mb_dsp_set_channels(f->dsp, &ch);
                if (mb_is_err(err)) {
                    return err;
                }
                v = (int)ch;
                return arch_copyout(&v, arg_ua, sizeof(v));
            }
            if (req == SNDCTL_DSP_STEREO) {
                int v = 0;
                mb_errno_t err = arch_copyin(arg_ua, &v, sizeof(v));
                if (mb_is_err(err)) {
                    return err;
                }
                uint32_t ch = (v != 0) ? 2U : 1U;
                err = mb_dsp_set_channels(f->dsp, &ch);
                if (mb_is_err(err)) {
                    return err;
                }
                v = (ch == 2U) ? 1 : 0;
                return arch_copyout(&v, arg_ua, sizeof(v));
            }
            if (req == SNDCTL_DSP_GETBLKSIZE) {
                mb_pcm_params_t pm = {};
                mb_errno_t err = mb_dsp_get_params(f->dsp, &pm);
                if (mb_is_err(err)) {
                    return err;
                }
                int bsz = (int)pm.frag_size;
                return arch_copyout(&bsz, arg_ua, sizeof(bsz));
            }
            if (req == SNDCTL_DSP_SETFRAGMENT) {
                int v = 0;
                mb_errno_t err = arch_copyin(arg_ua, &v, sizeof(v));
                if (mb_is_err(err)) {
                    return err;
                }
                err = mb_dsp_set_fragment(f->dsp, (uint32_t)v);
                if (mb_is_err(err)) {
                    return err;
                }
                return arch_copyout(&v, arg_ua, sizeof(v));
            }
            if (req == SNDCTL_DSP_GETOSPACE || req == SNDCTL_DSP_GETISPACE) {
                mb_dsp_buf_info_t bi = {};
                mb_errno_t err = (req == SNDCTL_DSP_GETOSPACE) ? mb_dsp_get_ospace(f->dsp, &bi)
                                                               : mb_dsp_get_ispace(f->dsp, &bi);
                if (mb_is_err(err)) {
                    return err;
                }
                audio_buf_info abi;
                MB_ABI_ZERO(abi);
                abi.fragments = (int)bi.fragments;
                abi.fragstotal = (int)bi.fragstotal;
                abi.fragsize = (int)bi.fragsize;
                abi.bytes = (int)bi.bytes;
                return arch_copyout(&abi, arg_ua, sizeof(abi));
            }
            if (req == SNDCTL_DSP_GETCAPS) {
                int caps = DSP_CAP_DUPLEX | DSP_CAP_REALTIME | DSP_CAP_TRIGGER | DSP_CAP_MULTI;
                return arch_copyout(&caps, arg_ua, sizeof(caps));
            }
            if (req == SNDCTL_DSP_GETTRIGGER) {
                int32_t trig = 0;
                mb_errno_t err = mb_dsp_get_trigger(f->dsp, &trig);
                if (mb_is_err(err)) {
                    return err;
                }
                int v = trig;
                return arch_copyout(&v, arg_ua, sizeof(v));
            }
            if (req == SNDCTL_DSP_SETTRIGGER) {
                int v = 0;
                mb_errno_t err = arch_copyin(arg_ua, &v, sizeof(v));
                if (mb_is_err(err)) {
                    return err;
                }
                return mb_dsp_set_trigger(f->dsp, v);
            }
            if (req == SNDCTL_DSP_GETOPTR || req == SNDCTL_DSP_GETIPTR) {
                mb_dsp_count_info_t ci = {};
                mb_errno_t err = (req == SNDCTL_DSP_GETOPTR) ? mb_dsp_get_optr(f->dsp, &ci)
                                                             : mb_dsp_get_iptr(f->dsp, &ci);
                if (mb_is_err(err)) {
                    return err;
                }
                count_info uci;
                MB_ABI_ZERO(uci);
                uci.bytes = (int)ci.bytes;
                uci.blocks = (int)ci.blocks;
                uci.ptr = (int)ci.ptr;
                return arch_copyout(&uci, arg_ua, sizeof(uci));
            }
            if (req == SNDCTL_DSP_GETODELAY) {
                int delay = 0;
                return arch_copyout(&delay, arg_ua, sizeof(delay));
            }
            if (req == SNDCTL_DSP_GETPLAYVOL) {
                uint32_t vol = 0U;
                mb_errno_t err = mb_dsp_get_playvol(f->dsp, &vol);
                if (mb_is_err(err)) {
                    return err;
                }
                int v = (int)vol;
                return arch_copyout(&v, arg_ua, sizeof(v));
            }
            if (req == SNDCTL_DSP_SETPLAYVOL) {
                int v = 0;
                mb_errno_t err = arch_copyin(arg_ua, &v, sizeof(v));
                if (mb_is_err(err)) {
                    return err;
                }
                err = mb_dsp_set_playvol(f->dsp, (uint32_t)v);
                if (mb_is_err(err)) {
                    return err;
                }
                return arch_copyout(&v, arg_ua, sizeof(v));
            }
        }
        return MB_ENOTTY;
    }

    if (f->kind == MB_FILE_VNODE && f->vnode != nullptr) {
        if (req == FIODTYPE) {
            int dtype = 0;
            if (f->vnode->vtype == MB_VCHR) {
                if (mb_geom_find(f->vnode->name) != nullptr) {
                    dtype = 0x0002; /* D_DISK */
                } else {
                    dtype = 0x0008; /* D_MEM (zero/null/random/etc.) */
                }
            }
            return arch_copyout(&dtype, arg_ua, sizeof(dtype));
        }
        if (req == DIOCGSECTORSIZE || req == DIOCGMEDIASIZE) {
            mb_geom_provider_t *gp = mb_geom_find(f->vnode->name);
            if (gp == nullptr) {
                return MB_ENOTTY;
            }
            if (req == DIOCGSECTORSIZE) {
                unsigned int ssz = gp->sector_size != 0U ? gp->sector_size : 512U;
                return arch_copyout(&ssz, arg_ua, sizeof(ssz));
            }
            int64_t msz = (int64_t)gp->media_size;
            return arch_copyout(&msz, arg_ua, sizeof(msz));
        }
        if (req == FIONREAD) {
            mb_vattr_t va = {};
            int avail = 0;
            if (f->vnode->ops->getattr != nullptr && mb_is_ok(f->vnode->ops->getattr(f->vnode, &va))) {
                mb_spin_lock(&f->lock);
                uint64_t off = f->offset;
                mb_spin_unlock(&f->lock);
                if (va.size > off) {
                    avail = (int)((va.size - off > 0x7fffffffULL) ? 0x7fffffffULL : (va.size - off));
                }
            }
            return arch_copyout(&avail, arg_ua, sizeof(avail));
        }
        if (strcmp(f->vnode->name, "acpi") == 0) {
            /* FreeBSD dev/acpica/acpiio.h ioctl numbers used by powerd(8) and acpiconf(8). */
            constexpr uint64_t MB_ACPIIO_ACAD_GET_STATUS = 0x40045001ULL;
            constexpr uint64_t MB_ACPIIO_BATT_GET_UNITS = 0x40044201ULL;
            constexpr uint64_t MB_ACPIIO_REQSLPSTATE = 0x80045003ULL;
            if (req == MB_ACPIIO_ACAD_GET_STATUS) {
                mb_power_telemetry_t pt = {};
                mb_power_get_telemetry(&pt);
                int status = pt.ac_online ? 1 : 0;
                return arch_copyout(&status, arg_ua, sizeof(status));
            }
            if (req == MB_ACPIIO_BATT_GET_UNITS) {
                int units = 0;
                return arch_copyout(&units, arg_ua, sizeof(units));
            }
            if (req == MB_ACPIIO_REQSLPSTATE) {
                return MB_EOPNOTSUPP;
            }
            return MB_ENOTTY;
        }
        if (req == PCIOCGETCONF && strcmp(f->vnode->name, "pci") == 0) {
            struct pci_conf_io cio = {};
            mb_errno_t err = arch_copyin(arg_ua, &cio, sizeof(cio));
            if (mb_is_err(err)) {
                return err;
            }
            size_t total = mb_pci_dev_count();
            size_t max_out = (cio.matches != nullptr && cio.match_buf_len >= sizeof(struct pci_conf))
                                 ? (size_t)(cio.match_buf_len / sizeof(struct pci_conf))
                                 : 0U;
            size_t idx = cio.offset;
            uint32_t written = 0U;
            while (idx < total && written < max_out) {
                const mb_pci_dev_t *pd = mb_pci_dev_get(idx);
                if (pd != nullptr) {
                    struct pci_conf pc = {};
                    pc.pc_sel.pc_domain = 0U;
                    pc.pc_sel.pc_bus = pd->bus;
                    pc.pc_sel.pc_dev = pd->dev;
                    pc.pc_sel.pc_func = pd->func;
                    pc.pc_hdr = pd->hdr_type;
                    pc.pc_subvendor = pd->subvendor_id;
                    pc.pc_subdevice = pd->subdevice_id;
                    pc.pc_vendor = pd->vendor_id;
                    pc.pc_device = pd->device_id;
                    pc.pc_class = pd->class_code;
                    pc.pc_subclass = pd->subclass;
                    pc.pc_progif = pd->progif;
                    pc.pc_revid = pd->rev_id;
                    size_t nl = strnlen(pd->driver_name, PCI_MAXNAMELEN);
                    memcpy(pc.pd_name, pd->driver_name, nl);
                    pc.pd_name[nl] = '\0';
                    pc.pd_unit = pd->driver_unit;
                    pc.pd_numa_domain = 0;
                    pc.pc_reported_len = sizeof(struct pci_conf);
                    err = arch_copyout(&pc,
                                       (uint64_t)(uintptr_t)cio.matches +
                                           (uint64_t)written * sizeof(struct pci_conf),
                                       sizeof(pc));
                    if (mb_is_err(err)) {
                        return err;
                    }
                    written++;
                }
                idx++;
            }
            cio.num_matches = written;
            cio.offset = (uint32_t)idx;
            cio.generation = 1U;
            cio.status = (idx < total) ? PCI_GETCONF_MORE_DEVS : PCI_GETCONF_LAST_DEVICE;
            return arch_copyout(&cio, arg_ua, sizeof(cio));
        }
        if (req == GEOM_CTL && strcmp(f->vnode->name, "geom.ctl") == 0) {
            return MB_OK;
        }
        if (((req >> 8) & 0xffU) == (uint64_t)'D') { /* DEVFSIO_* on /dev */
            return (req == DEVFSIO_RGETNEXT) ? MB_ENOENT : MB_OK;
        }
        if (mb_devfs_is_cdev(f->vnode)) {
            size_t len = (size_t)IOCPARM_LEN(req);
            if (len > 512U) {
                return MB_EINVAL;
            }
            uint8_t kbuf[512] = {};
            if (len > 0U && (req & IOC_IN) != 0ULL) {
                mb_errno_t cerr = arch_copyin(arg_ua, kbuf, len);
                if (mb_is_err(cerr)) {
                    return cerr;
                }
            }
            mb_errno_t err = mb_devfs_cdev_ioctl(f->vnode, req, (len > 0U) ? kbuf : nullptr, len,
                                                 ctx);
            if (mb_is_ok(err) && len > 0U && (req & IOC_OUT) != 0ULL) {
                err = arch_copyout(kbuf, arg_ua, len);
            }
            return err;
        }
    }

    mb_tty_t *tty = nullptr;
    if (f->kind == MB_FILE_TTY && f->tty != nullptr) {
        tty = f->tty;
    } else if (f->kind == MB_FILE_PTY_MASTER && f->pty != nullptr) {
        tty = mb_pty_slave_tty(f->pty);
    } else {
        return MB_ENOTTY;
    }

    if (req == FIODTYPE) {
        int dtype = 0x0004; /* D_TTY */
        return arch_copyout(&dtype, arg_ua, sizeof(dtype));
    }
    if (req == TIOCGETA) {
        mb_termios_t mt = {};
        mb_tty_get_termios(tty, &mt);
        struct termios ft = {};
        ft.c_iflag = mt.c_iflag;
        ft.c_oflag = mt.c_oflag;
        ft.c_cflag = mt.c_cflag;
        ft.c_lflag = mt.c_lflag;
        memcpy(ft.c_cc, mt.c_cc, MB_NCCS);
        ft.c_ispeed = mt.c_ispeed;
        ft.c_ospeed = mt.c_ospeed;
        return arch_copyout(&ft, arg_ua, sizeof(ft));
    }
    if (req == TIOCSETA || req == TIOCSETAW || req == TIOCSETAF) {
        struct termios ft = {};
        mb_errno_t err = arch_copyin(arg_ua, &ft, sizeof(ft));
        if (mb_is_err(err)) {
            return err;
        }
        mb_termios_t mt = {};
        mt.c_iflag = ft.c_iflag;
        mt.c_oflag = ft.c_oflag;
        mt.c_cflag = ft.c_cflag;
        mt.c_lflag = ft.c_lflag;
        memcpy(mt.c_cc, ft.c_cc, MB_NCCS);
        mt.c_ispeed = ft.c_ispeed;
        mt.c_ospeed = ft.c_ospeed;
        mb_tty_set_termios(tty, &mt, req == TIOCSETAF);
        return MB_OK;
    }
    if (req == TIOCGWINSZ) {
        mb_winsize_t mw = {};
        mb_tty_get_winsize(tty, &mw);
        struct winsize fw = {};
        fw.ws_row = mw.ws_row;
        fw.ws_col = mw.ws_col;
        fw.ws_xpixel = mw.ws_xpixel;
        fw.ws_ypixel = mw.ws_ypixel;
        return arch_copyout(&fw, arg_ua, sizeof(fw));
    }
    if (req == TIOCSWINSZ) {
        struct winsize fw = {};
        mb_errno_t err = arch_copyin(arg_ua, &fw, sizeof(fw));
        if (mb_is_err(err)) {
            return err;
        }
        mb_winsize_t mw = {
            .ws_row = fw.ws_row,
            .ws_col = fw.ws_col,
            .ws_xpixel = fw.ws_xpixel,
            .ws_ypixel = fw.ws_ypixel,
        };
        mb_tty_set_winsize(tty, &mw);
        return MB_OK;
    }
    if (req == TIOCGPGRP) {
        int32_t pg = mb_tty_get_pgrp(tty);
        return arch_copyout(&pg, arg_ua, sizeof(pg));
    }
    if (req == TIOCSPGRP) {
        int32_t pg = 0;
        mb_errno_t err = arch_copyin(arg_ua, &pg, sizeof(pg));
        if (!mb_is_err(err)) {
            mb_tty_set_pgrp(tty, pg);
        }
        return err;
    }
    if (req == TIOCSCTTY) {
        mb_spin_lock(&p->lock);
        p->ctty = tty;
        mb_spin_unlock(&p->lock);
        mb_tty_set_session(tty, p->sid, p->pgrp);
        return MB_OK;
    }
    if (req == TIOCNOTTY) {
        mb_spin_lock(&p->lock);
        if (p->ctty == tty) {
            p->ctty = nullptr;
        }
        mb_spin_unlock(&p->lock);
        return MB_OK;
    }
    if (req == FIONREAD) {
        int avail = (int)mb_tty_bytes_available(tty);
        return arch_copyout(&avail, arg_ua, sizeof(avail));
    }
    return MB_ENOTTY;
}

[[gnu::noinline]] static mb_errno_t do_statfs_path(mb_proc_t *MB_NONNULL p, uint64_t path_ua,
                                                   uint64_t out_ua) {
    char path[256];
    mb_errno_t err = arch_copyinstr(path_ua, path, sizeof(path), nullptr);
    if (mb_is_err(err)) {
        return err;
    }
    mb_vnode_t *start = nullptr;
    err = resolve_dirfd(p, AT_FDCWD, path, &start);
    if (mb_is_err(err)) {
        return err;
    }
    mb_vnode_t *vp = nullptr;
    err = mb_vfs_lookup_at(start, path, true, &vp);
    if (start != nullptr) {
        mb_vnode_release(start);
    }
    if (mb_is_err(err) || vp == nullptr) {
        return mb_is_err(err) ? err : MB_ENOENT;
    }
    struct statfs *sf = (struct statfs *)mb_kmalloc(sizeof(*sf), alignof(struct statfs));
    if (sf == nullptr) {
        mb_vnode_release(vp);
        return MB_ENOMEM;
    }
    fill_statfs(vp->mount, sf);
    mb_vnode_release(vp);
    err = arch_copyout(sf, out_ua, sizeof(*sf));
    mb_kfree(sf, sizeof(*sf), alignof(struct statfs));
    return err;
}

[[gnu::noinline]] static mb_errno_t do_fstatfs_fd(mb_proc_t *MB_NONNULL p, int fd,
                                                  uint64_t out_ua) {
    mb_file_t *f = nullptr;
    mb_errno_t err = mb_fd_lookup(p->fds, fd, MB_CAP_FSTATFS, &f);
    if (mb_is_err(err) || f == nullptr) {
        return mb_is_err(err) ? err : MB_EBADF;
    }
    struct statfs *sf = (struct statfs *)mb_kmalloc(sizeof(*sf), alignof(struct statfs));
    if (sf == nullptr) {
        mb_file_release(f);
        return MB_ENOMEM;
    }
    fill_statfs(f->vnode != nullptr ? f->vnode->mount : nullptr, sf);
    mb_file_release(f);
    err = arch_copyout(sf, out_ua, sizeof(*sf));
    mb_kfree(sf, sizeof(*sf), alignof(struct statfs));
    return err;
}

[[gnu::noinline]] static mb_errno_t do_getdirentries(mb_proc_t *MB_NONNULL p, int fd,
                                                     uint64_t buf_ua, size_t count,
                                                     uint64_t basep_ua,
                                                     size_t *MB_NONNULL out_written) {
    mb_file_t *f = nullptr;
    mb_errno_t err = mb_fd_lookup(p->fds, fd, MB_CAP_READ, &f);
    if (mb_is_err(err) || f == nullptr) {
        return mb_is_err(err) ? err : MB_EBADF;
    }
    if (f->vnode == nullptr || f->vnode->vtype != MB_VDIR || f->vnode->ops->readdir == nullptr) {
        mb_file_release(f);
        return MB_ENOTDIR;
    }

    mb_spin_lock(&f->lock);
    uint64_t idx = f->offset;
    mb_spin_unlock(&f->lock);

    if (basep_ua != 0ULL) {
        off_t base = (off_t)idx;
        err = arch_copyout(&base, basep_ua, sizeof(base));
        if (mb_is_err(err)) {
            mb_file_release(f);
            return err;
        }
    }

    mb_dirent_info_t *info =
        (mb_dirent_info_t *)mb_kmalloc(sizeof(*info), alignof(mb_dirent_info_t));
    struct dirent *de = (struct dirent *)mb_kmalloc(sizeof(*de), alignof(struct dirent));
    if (info == nullptr || de == nullptr) {
        if (info != nullptr) {
            mb_kfree(info, sizeof(*info), alignof(mb_dirent_info_t));
        }
        if (de != nullptr) {
            mb_kfree(de, sizeof(*de), alignof(struct dirent));
        }
        mb_file_release(f);
        return MB_ENOMEM;
    }

    size_t written = 0U;
    for (;;) {
        bool eof = false;
        mb_lease_t *vml = nullptr;
        err = mb_vnode_enter_lease(f->vnode, &vml);
        if (mb_is_ok(err)) {
            err = f->vnode->ops->readdir(f->vnode, idx, info, &eof);
            mb_vnode_leave_lease(vml);
        }
        if (mb_is_err(err) || eof) {
            break;
        }
        memset(de, 0, sizeof(*de));
        size_t nlen = strnlen(info->name, sizeof(de->d_name) - 1U);
        de->d_fileno = (ino_t)info->ino;
        de->d_off = (off_t)(idx + 1ULL);
        de->d_type = vtype_to_dtype(info->vtype);
        de->d_namlen = (uint16_t)nlen;
        memcpy(de->d_name, info->name, nlen);
        de->d_name[nlen] = '\0';
        uint16_t reclen = (uint16_t)_GENERIC_DIRSIZ(de);
        de->d_reclen = reclen;

        if (written + reclen > count) {
            if (written == 0U) {
                err = MB_EINVAL;
            }
            break;
        }
        err = arch_copyout(de, buf_ua + written, reclen);
        if (mb_is_err(err)) {
            break;
        }
        written += reclen;
        idx++;
    }

    mb_kfree(info, sizeof(*info), alignof(mb_dirent_info_t));
    mb_kfree(de, sizeof(*de), alignof(struct dirent));

    mb_spin_lock(&f->lock);
    f->offset = idx;
    mb_spin_unlock(&f->lock);
    mb_file_release(f);
    *out_written = written;
    return err;
}

[[gnu::noinline]] static mb_errno_t do_poll(mb_proc_t *MB_NONNULL p, uint64_t fds_ua, uint32_t nfds,
                                            int timeout_ms, uint32_t *MB_NONNULL out_ready,
                                            mb_sleepable_t *MB_NONNULL ctx) MB_REQUIRES(ctx) {
    if (nfds > 64U) {
        return MB_EINVAL;
    }
    struct pollfd pfds[64] = {};
    if (nfds > 0U) {
        mb_errno_t err = arch_copyin(fds_ua, pfds, nfds * sizeof(struct pollfd));
        if (mb_is_err(err)) {
            return err;
        }
    }

    uint64_t freq = arch_ticks_freq();
    uint64_t deadline =
        (timeout_ms > 0) ? (arch_ticks_now() + ((uint64_t)timeout_ms * freq) / 1000ULL) : 0ULL;
    uint32_t ready = 0U;

    for (;;) {
        ready = 0U;
        for (uint32_t i = 0U; i < nfds; i++) {
            pfds[i].revents = 0;
            if (pfds[i].fd < 0) {
                continue;
            }
            mb_file_t *f = nullptr;
            mb_errno_t err = mb_fd_lookup(p->fds, pfds[i].fd, MB_CAP_EVENT, &f);
            if (mb_is_err(err) || f == nullptr) {
                pfds[i].revents = POLLNVAL;
                ready++;
                continue;
            }
            uint16_t ev = 0U;
            if ((pfds[i].events & (POLLIN | POLLRDNORM)) != 0) {
                ev |= MB_POLLIN;
            }
            if ((pfds[i].events & (POLLOUT | POLLWRNORM)) != 0) {
                ev |= MB_POLLOUT;
            }
            if ((pfds[i].events & POLLRDHUP) != 0) {
                ev |= MB_POLLRDHUP;
            }
            uint16_t rv = mb_file_poll(f, ev);
            mb_file_release(f);
            short frv = 0;
            if ((rv & MB_POLLIN) != 0U) {
                frv |= (short)(pfds[i].events & (POLLIN | POLLRDNORM));
                if (frv == 0) {
                    frv |= POLLIN;
                }
            }
            if ((rv & MB_POLLOUT) != 0U) {
                frv |= (short)(pfds[i].events & (POLLOUT | POLLWRNORM));
            }
            if ((rv & MB_POLLRDHUP) != 0U && (pfds[i].events & POLLRDHUP) != 0) {
                frv |= POLLRDHUP;
            }
            if ((rv & MB_POLLERR) != 0U) {
                frv |= POLLERR;
            }
            if ((rv & MB_POLLHUP) != 0U) {
                frv |= POLLHUP;
            }
            pfds[i].revents = frv;
            if (frv != 0) {
                ready++;
            }
        }
        if (ready > 0U || timeout_ms == 0) {
            break;
        }
        if (timeout_ms > 0 && arch_ticks_now() >= deadline) {
            break;
        }
        if (mb_vfs_has_pending_signal()) {
            return MB_EINTR;
        }
        mb_sleep_ms(5ULL, ctx);
    }

    mb_errno_t err = MB_OK;
    if (nfds > 0U) {
        err = arch_copyout(pfds, fds_ua, nfds * sizeof(struct pollfd));
    }
    *out_ready = ready;
    return err;
}

[[gnu::noinline]] static mb_errno_t do_rename(mb_proc_t *MB_NONNULL p, int odfd, uint64_t op_ua,
                                              int ndfd, uint64_t np_ua) {
    char opath[256];
    char npath[256];
    mb_errno_t err = arch_copyinstr(op_ua, opath, sizeof(opath), nullptr);
    if (!mb_is_err(err)) {
        err = arch_copyinstr(np_ua, npath, sizeof(npath), nullptr);
    }
    if (mb_is_err(err)) {
        return err;
    }
    mb_vnode_t *os = nullptr;
    mb_vnode_t *ns = nullptr;
    mb_vnode_t *odir = nullptr;
    mb_vnode_t *ndir = nullptr;
    char oleaf[256];
    char nleaf[256];

    err = resolve_dirfd(p, odfd, opath, &os);
    if (!mb_is_err(err)) {
        err = resolve_dirfd(p, ndfd, npath, &ns);
    }
    if (!mb_is_err(err)) {
        err = mb_vfs_lookup_parent_at(os, opath, &odir, oleaf, sizeof(oleaf));
    }
    if (!mb_is_err(err)) {
        err = mb_vfs_lookup_parent_at(ns, npath, &ndir, nleaf, sizeof(nleaf));
    }
    if (!mb_is_err(err) && odir != nullptr && ndir != nullptr) {
        err = (odir->ops->rename != nullptr) ? odir->ops->rename(odir, oleaf, ndir, nleaf)
                                             : MB_EROFS;
        if (mb_is_ok(err)) {
            mb_nc_purge_entry(odir, oleaf);
            mb_nc_purge_entry(ndir, nleaf);
            mb_inotify_emit(odir->mount, 0ULL, odir->ino, MB_IN_MOVED_FROM, oleaf, 1U, false);
            mb_inotify_emit(ndir->mount, 0ULL, ndir->ino, MB_IN_MOVED_TO, nleaf, 1U, false);
            mb_kq_notify_vnode(odir->mount, odir->ino, MB_NOTE_WRITE | MB_NOTE_RENAME);
            mb_kq_notify_vnode(ndir->mount, ndir->ino, MB_NOTE_WRITE);
        }
    }
    if (os != nullptr) {
        mb_vnode_release(os);
    }
    if (ns != nullptr) {
        mb_vnode_release(ns);
    }
    if (odir != nullptr) {
        mb_vnode_release(odir);
    }
    if (ndir != nullptr) {
        mb_vnode_release(ndir);
    }
    return err;
}

[[gnu::noinline]] static mb_errno_t do_link(mb_proc_t *MB_NONNULL p, int fd1, uint64_t p1_ua,
                                            int fd2, uint64_t p2_ua, int flags) {
    char p1[256];
    char p2[256];
    mb_errno_t err = arch_copyinstr(p1_ua, p1, sizeof(p1), nullptr);
    if (!mb_is_err(err)) {
        err = arch_copyinstr(p2_ua, p2, sizeof(p2), nullptr);
    }
    if (mb_is_err(err)) {
        return err;
    }
    mb_vnode_t *s1 = nullptr;
    mb_vnode_t *s2 = nullptr;
    mb_vnode_t *target = nullptr;
    mb_vnode_t *dir = nullptr;
    char leaf[256];

    err = resolve_dirfd(p, fd1, p1, &s1);
    if (!mb_is_err(err)) {
        err = resolve_dirfd(p, fd2, p2, &s2);
    }
    if (!mb_is_err(err)) {
        err = mb_vfs_lookup_at(s1, p1, (flags & AT_SYMLINK_FOLLOW) != 0, &target);
    }
    if (!mb_is_err(err)) {
        err = mb_vfs_lookup_parent_at(s2, p2, &dir, leaf, sizeof(leaf));
    }
    if (!mb_is_err(err) && dir != nullptr && target != nullptr) {
        err = (dir->ops->link != nullptr) ? dir->ops->link(dir, leaf, target) : MB_EROFS;
    }
    if (s1 != nullptr) {
        mb_vnode_release(s1);
    }
    if (s2 != nullptr) {
        mb_vnode_release(s2);
    }
    if (target != nullptr) {
        mb_vnode_release(target);
    }
    if (dir != nullptr) {
        mb_vnode_release(dir);
    }
    return err;
}

[[gnu::noinline]] static mb_errno_t do_nmount(uint64_t iovp, uint32_t iovcnt, uint32_t mflags) {
    if (iovcnt == 0U || (iovcnt & 1U) != 0U || iovcnt > 32U) {
        return MB_EINVAL;
    }
    char fstype[32] = {};
    char fspath[128] = {};
    char from[128] = {};
    bool is_update = (mflags & 0x00010000U) != 0U; /* MNT_UPDATE */
    bool is_ro = (mflags & 0x00000001U) != 0U;     /* MNT_RDONLY */
    for (uint32_t i = 0U; i < iovcnt; i += 2U) {
        struct iovec kv[2] = {};
        mb_errno_t err = arch_copyin(iovp + (uint64_t)i * sizeof(struct iovec), kv, sizeof(kv));
        if (mb_is_err(err)) {
            return err;
        }
        char key[32] = {};
        if (kv[0].iov_base == nullptr || kv[0].iov_len == 0U || kv[0].iov_len > sizeof(key)) {
            continue;
        }
        if (mb_is_err(arch_copyin((uint64_t)(uintptr_t)kv[0].iov_base, key, kv[0].iov_len))) {
            continue;
        }
        key[sizeof(key) - 1U] = '\0';
        if (strcmp(key, "update") == 0) {
            is_update = true;
        } else if (strcmp(key, "ro") == 0) {
            is_ro = true;
        } else if (strcmp(key, "fstype") == 0 && kv[1].iov_base != nullptr && kv[1].iov_len > 0U &&
                   kv[1].iov_len <= sizeof(fstype)) {
            (void)arch_copyin((uint64_t)(uintptr_t)kv[1].iov_base, fstype, kv[1].iov_len);
            fstype[sizeof(fstype) - 1U] = '\0';
        } else if (strcmp(key, "fspath") == 0 && kv[1].iov_base != nullptr && kv[1].iov_len > 0U &&
                   kv[1].iov_len <= sizeof(fspath)) {
            (void)arch_copyin((uint64_t)(uintptr_t)kv[1].iov_base, fspath, kv[1].iov_len);
            fspath[sizeof(fspath) - 1U] = '\0';
        } else if (strcmp(key, "from") == 0 && kv[1].iov_base != nullptr && kv[1].iov_len > 0U &&
                   kv[1].iov_len <= sizeof(from)) {
            (void)arch_copyin((uint64_t)(uintptr_t)kv[1].iov_base, from, kv[1].iov_len);
            from[sizeof(from) - 1U] = '\0';
        }
    }
    if (is_update && strcmp(fspath, "/") == 0) {
        return MB_OK;
    }
    mb_vnode_t *cov = nullptr;
    mb_errno_t err = mb_vfs_lookup_at(nullptr, fspath, true, &cov);
    if (mb_is_err(err) || cov == nullptr) {
        return mb_is_err(err) ? err : MB_ENOENT;
    }
    mb_mount_t *mnt = nullptr;
    if (strcmp(fstype, "ufs") == 0) {
        mb_geom_provider_t *gp = mb_geom_find(from);
        err = (gp != nullptr) ? mb_ufs_mount(gp, cov, fspath, is_ro, &mnt) : MB_ENOENT;
    } else if (strcmp(fstype, "msdosfs") == 0) {
        mb_geom_provider_t *gp = mb_geom_find(from);
        err = (gp != nullptr) ? mb_msdos_mount(gp, cov, fspath, is_ro, &mnt) : MB_ENOENT;
    } else if (strcmp(fstype, "zfs") == 0) {
        err = mb_zfs_mount(from, cov, fspath, is_ro, &mnt);
    } else if (strcmp(fstype, "tmpfs") == 0) {
        err = mb_tmpfs_mount(cov, fspath, &mnt);
    } else if (strcmp(fstype, "devfs") == 0) {
        err = mb_devfs_mount(cov, fspath, &mnt);
    } else {
        err = mb_vfs_mount_dynamic(fstype, from, cov, fspath, is_ro, &mnt);
    }
    mb_vnode_release(cov);
    return err;
}

[[gnu::noinline]] static mb_errno_t do_aio_exec_one(mb_proc_t *MB_NONNULL p, uint64_t cb_ua,
                                                    int forced_op, mb_sleepable_t *MB_NONNULL ctx)
    MB_REQUIRES(ctx) {
    struct aiocb cb;
    MB_ABI_ZERO(cb);
    mb_errno_t err = arch_copyin(cb_ua, &cb, sizeof(cb));
    if (mb_is_err(err)) {
        return err;
    }
    int op = (forced_op >= 0) ? forced_op : cb.aio_lio_opcode;
    if (op == LIO_NOP) {
        cb._aiocb_private.status = 0L;
        cb._aiocb_private.error = 0L;
        return arch_copyout(&cb._aiocb_private,
                            cb_ua + offsetof(struct aiocb, _aiocb_private),
                            sizeof(cb._aiocb_private));
    }
    if (op != LIO_READ && op != LIO_WRITE) {
        cb._aiocb_private.status = -1L;
        cb._aiocb_private.error = (long)MB_EINVAL.code;
        (void)arch_copyout(&cb._aiocb_private, cb_ua + offsetof(struct aiocb, _aiocb_private),
                           sizeof(cb._aiocb_private));
        return MB_EINVAL;
    }
    mb_file_t *f = nullptr;
    mb_cap_rights_t req = (op == LIO_READ) ? MB_CAP_READ : MB_CAP_WRITE;
    mb_errno_t io_err = mb_fd_lookup(p->fds, cb.aio_fildes, req, &f);
    size_t xfer = 0U;
    if (mb_is_ok(io_err) && f != nullptr) {
        uint64_t buf_ua = (uint64_t)(uintptr_t)(const void *)cb.aio_buf;
        if (op == LIO_READ) {
            io_err = do_read_buf(f, buf_ua, cb.aio_nbytes, true, (uint64_t)cb.aio_offset, &xfer,
                                 ctx);
        } else {
            io_err = do_write_buf(f, buf_ua, cb.aio_nbytes, true, (uint64_t)cb.aio_offset, &xfer,
                                  ctx);
        }
        mb_file_release(f);
    } else if (mb_is_ok(io_err)) {
        io_err = MB_EBADF;
    }
    cb._aiocb_private.status = mb_is_ok(io_err) ? (long)xfer : -1L;
    cb._aiocb_private.error = mb_is_ok(io_err) ? 0L : (long)io_err.code;
    mb_errno_t cerr = arch_copyout(&cb._aiocb_private,
                                   cb_ua + offsetof(struct aiocb, _aiocb_private),
                                   sizeof(cb._aiocb_private));
    return mb_is_err(cerr) ? cerr : io_err;
}

bool mb_sys_dispatch_vfs(mb_proc_t *MB_NONNULL p, uint32_t num,
                         const uint64_t args[MB_NONNULL static 8], mb_sysret_t *MB_NONNULL ret,
                         mb_errno_t *MB_NONNULL out_err, mb_sleepable_t *MB_NONNULL ctx)
    MB_REQUIRES(ctx) {
    if (p->fds == nullptr) {
        *out_err = MB_EBADF;
        return true;
    }

    switch (num) {
    case SYS_open: {
        int fd = -1;
        *out_err = do_open_common(p, AT_FDCWD, args[0], (int)args[1], (uint32_t)args[2], &fd);
        ret->r0 = (uint64_t)(uint32_t)fd;
        return true;
    }

    case SYS_openat: {
        int fd = -1;
        *out_err =
            do_open_common(p, (int)args[0], args[1], (int)args[2], (uint32_t)args[3], &fd);
        ret->r0 = (uint64_t)(uint32_t)fd;
        return true;
    }

    case SYS_close:
        *out_err = mb_fd_close(p->fds, (int)args[0]);
        ret->r0 = 0ULL;
        return true;

    case SYS_close_range:
        *out_err = mb_fd_close_range(p->fds, (uint32_t)args[0], (uint32_t)args[1],
                                     ((uint32_t)args[2] & CLOSE_RANGE_CLOEXEC) != 0U);
        ret->r0 = 0ULL;
        return true;

    case SYS_read:
    case SYS_pread: {
        mb_file_t *f = nullptr;
        mb_errno_t err = mb_fd_lookup(p->fds, (int)args[0], MB_CAP_READ, &f);
        if (mb_is_err(err) || f == nullptr) {
            *out_err = mb_is_err(err) ? err : MB_EBADF;
            return true;
        }
        size_t got = 0U;
        err = do_read_buf(f, args[1], (size_t)args[2], num == SYS_pread, args[3], &got, ctx);
        mb_file_release(f);
        *out_err = err;
        ret->r0 = got;
        return true;
    }

    case SYS_write:
    case SYS_pwrite: {
        mb_file_t *f = nullptr;
        mb_errno_t err = mb_fd_lookup(p->fds, (int)args[0], MB_CAP_WRITE, &f);
        if (mb_is_err(err) || f == nullptr) {
            *out_err = mb_is_err(err) ? err : MB_EBADF;
            return true;
        }
        size_t wrote = 0U;
        err = do_write_buf(f, args[1], (size_t)args[2], num == SYS_pwrite, args[3], &wrote, ctx);
        mb_file_release(f);
        *out_err = err;
        ret->r0 = wrote;
        return true;
    }

    case SYS_aio_read:
    case SYS_aio_write: {
        mb_errno_t err =
            do_aio_exec_one(p, args[0], (num == SYS_aio_read) ? LIO_READ : LIO_WRITE, ctx);
        *out_err = (err.code == MB_EFAULT.code) ? err : MB_OK;
        ret->r0 = 0ULL;
        return true;
    }

    case SYS_lio_listio: {
        int mode = (int)args[0];
        uint64_t list_ua = args[1];
        int nent = (int)args[2];
        if ((mode != LIO_WAIT && mode != LIO_NOWAIT) || nent < 0 || nent > 64) {
            *out_err = MB_EINVAL;
            return true;
        }
        bool any_err = false;
        for (int i = 0; i < nent; i++) {
            uint64_t cb_ua = 0ULL;
            mb_errno_t cerr = arch_copyin(list_ua + (uint64_t)i * sizeof(uint64_t), &cb_ua,
                                          sizeof(cb_ua));
            if (mb_is_err(cerr)) {
                *out_err = cerr;
                return true;
            }
            if (cb_ua == 0ULL) {
                continue;
            }
            mb_errno_t ierr = do_aio_exec_one(p, cb_ua, -1, ctx);
            if (mb_is_err(ierr)) {
                any_err = true;
            }
        }
        *out_err = (mode == LIO_WAIT && any_err) ? MB_EIO : MB_OK;
        ret->r0 = 0ULL;
        return true;
    }

    case SYS_aio_error: {
        struct aiocb cb;
        MB_ABI_ZERO(cb);
        mb_errno_t err = arch_copyin(args[0], &cb, sizeof(cb));
        *out_err = err;
        ret->r0 = mb_is_ok(err) ? (uint64_t)cb._aiocb_private.error : 0ULL;
        return true;
    }

    case SYS_aio_return: {
        struct aiocb cb;
        MB_ABI_ZERO(cb);
        mb_errno_t err = arch_copyin(args[0], &cb, sizeof(cb));
        if (mb_is_err(err)) {
            *out_err = err;
            return true;
        }
        if (cb._aiocb_private.error != 0L) {
            *out_err = (mb_errno_t){ .code = (int32_t)cb._aiocb_private.error };
            return true;
        }
        *out_err = MB_OK;
        ret->r0 = (uint64_t)cb._aiocb_private.status;
        return true;
    }

    case SYS_aio_suspend:
        *out_err = MB_OK;
        ret->r0 = 0ULL;
        return true;

    case SYS_readv:
    case SYS_writev: {
        int fd = (int)args[0];
        uint64_t iov_ua = args[1];
        int iovcnt = (int)args[2];
        if (iovcnt < 0 || iovcnt > 64) {
            *out_err = MB_EINVAL;
            return true;
        }
        mb_file_t *f = nullptr;
        mb_cap_rights_t req = (num == SYS_readv) ? MB_CAP_READ : MB_CAP_WRITE;
        mb_errno_t err = mb_fd_lookup(p->fds, fd, req, &f);
        if (mb_is_err(err) || f == nullptr) {
            *out_err = mb_is_err(err) ? err : MB_EBADF;
            return true;
        }
        size_t total = 0U;
        if (num == SYS_writev &&
            (f->kind == MB_FILE_BPF || f->kind == MB_FILE_TUNTAP || f->kind == MB_FILE_SOCKET)) {
            /* Packet-oriented descriptors (BPF, sockets) must write all iovecs as one frame! */
            struct iovec *iovs =
                (struct iovec *)mb_kmalloc((size_t)(iovcnt > 0 ? iovcnt : 1) * sizeof(struct iovec),
                                           alignof(struct iovec));
            if (iovs == nullptr) {
                mb_file_release(f);
                *out_err = MB_ENOMEM;
                return true;
            }
            size_t sum = 0U;
            if (iovcnt > 0) {
                err = arch_copyin(iov_ua, iovs, (size_t)iovcnt * sizeof(struct iovec));
                for (int i = 0; mb_is_ok(err) && i < iovcnt; i++) {
                    sum += iovs[i].iov_len;
                }
            }
            if (mb_is_ok(err) && sum > 0U) {
                if (sum > 65536U) {
                    err = MB_EMSGSIZE;
                } else {
                    uint8_t *gbuf = (uint8_t *)mb_kmalloc(sum, 64U);
                    if (gbuf == nullptr) {
                        err = MB_ENOMEM;
                    } else {
                        size_t pos = 0U;
                        for (int i = 0; mb_is_ok(err) && i < iovcnt; i++) {
                            if (iovs[i].iov_len > 0U) {
                                err = arch_copyin((uint64_t)(uintptr_t)iovs[i].iov_base, gbuf + pos,
                                                  iovs[i].iov_len);
                                pos += iovs[i].iov_len;
                            }
                        }
                        if (mb_is_ok(err)) {
                            err = mb_file_write(f, gbuf, sum, &total, false, 0ULL, ctx);
                        }
                        mb_kfree(gbuf, sum, 64U);
                    }
                }
            }
            mb_kfree(iovs, (size_t)(iovcnt > 0 ? iovcnt : 1) * sizeof(struct iovec),
                     alignof(struct iovec));
            mb_file_release(f);
            *out_err = err;
            ret->r0 = total;
            return true;
        }
        for (int i = 0; i < iovcnt; i++) {
            struct iovec iov = {};
            err = arch_copyin(iov_ua + (uint64_t)i * sizeof(iov), &iov, sizeof(iov));
            if (mb_is_err(err)) {
                break;
            }
            if (iov.iov_len == 0U) {
                continue;
            }
            size_t step = 0U;
            if (num == SYS_readv) {
                err = do_read_buf(f, (uint64_t)(uintptr_t)iov.iov_base, iov.iov_len, false, 0ULL,
                                  &step, ctx);
            } else {
                err = do_write_buf(f, (uint64_t)(uintptr_t)iov.iov_base, iov.iov_len, false, 0ULL,
                                   &step, ctx);
            }
            if (mb_is_err(err)) {
                if (total > 0U) {
                    err = MB_OK;
                }
                break;
            }
            total += step;
            if (step < iov.iov_len) {
                break;
            }
        }
        mb_file_release(f);
        *out_err = err;
        ret->r0 = total;
        return true;
    }

    case SYS_lseek: {
        mb_file_t *f = nullptr;
        mb_errno_t err = mb_fd_lookup(p->fds, (int)args[0], MB_CAP_SEEK, &f);
        if (mb_is_err(err) || f == nullptr) {
            *out_err = mb_is_err(err) ? err : MB_EBADF;
            return true;
        }
        enum mb_seek_whence w = MB_SEEK_SET;
        int raw_w = (int)args[2];
        if (raw_w == SEEK_CUR) {
            w = MB_SEEK_CUR;
        } else if (raw_w == SEEK_END) {
            w = MB_SEEK_END;
        } else if (raw_w == SEEK_DATA || raw_w == SEEK_HOLE) {
            mb_vattr_t st = {};
            err = mb_file_stat(f, &st);
            int64_t off_in = (int64_t)args[1];
            if (mb_is_err(err) || off_in < 0 || (uint64_t)off_in >= st.size) {
                mb_file_release(f);
                *out_err = mb_is_err(err) ? err : MB_ENXIO;
                return true;
            }
            uint64_t target = (raw_w == SEEK_DATA) ? (uint64_t)off_in : st.size;
            uint64_t pos = 0ULL;
            err = mb_file_lseek(f, (int64_t)target, MB_SEEK_SET, &pos);
            mb_file_release(f);
            *out_err = err;
            ret->r0 = pos;
            return true;
        } else if (raw_w != SEEK_SET) {
            mb_file_release(f);
            *out_err = MB_EINVAL;
            return true;
        }
        uint64_t pos = 0ULL;
        err = mb_file_lseek(f, (int64_t)args[1], w, &pos);
        mb_file_release(f);
        *out_err = err;
        ret->r0 = pos;
        return true;
    }

    case SYS_fstat: {
        mb_file_t *f = nullptr;
        mb_errno_t err = mb_fd_lookup(p->fds, (int)args[0], MB_CAP_FSTAT, &f);
        if (mb_is_err(err) || f == nullptr) {
            *out_err = mb_is_err(err) ? err : MB_EBADF;
            return true;
        }
        mb_vattr_t va = {};
        err = mb_file_stat(f, &va);
        mb_file_release(f);
        if (!mb_is_err(err)) {
            struct stat st = {};
            vattr_to_freebsd_stat(&va, &st);
            err = arch_copyout(&st, args[1], sizeof(st));
        }
        *out_err = err;
        ret->r0 = 0ULL;
        return true;
    }

    case SYS_fstatat: {
        int dirfd = (int)args[0];
        uint64_t path_ua = args[1];
        uint64_t st_ua = args[2];
        int flag = (int)args[3];

        char path[256];
        mb_errno_t err = arch_copyinstr(path_ua, path, sizeof(path), nullptr);
        if (mb_is_err(err)) {
            *out_err = err;
            return true;
        }
        mb_vnode_t *vp = nullptr;
        if ((flag & AT_EMPTY_PATH) != 0 && path[0] == '\0') {
            mb_file_t *f = nullptr;
            err = mb_fd_lookup(p->fds, dirfd, MB_CAP_FSTAT, &f);
            if (!mb_is_err(err) && f != nullptr) {
                mb_vattr_t va = {};
                err = mb_file_stat(f, &va);
                mb_file_release(f);
                if (!mb_is_err(err)) {
                    struct stat st = {};
                    vattr_to_freebsd_stat(&va, &st);
                    err = arch_copyout(&st, st_ua, sizeof(st));
                }
            }
            *out_err = err;
            ret->r0 = 0ULL;
            return true;
        }

        mb_vnode_t *start = nullptr;
        err = resolve_dirfd(p, dirfd, path, &start);
        if (mb_is_err(err)) {
            *out_err = err;
            return true;
        }
        err = mb_vfs_lookup_at_cap(start, path, (flag & AT_SYMLINK_NOFOLLOW) == 0,
                                   mb_proc_in_cap_mode(p), &vp);
        if (start != nullptr) {
            mb_vnode_release(start);
        }
        if (mb_is_err(err) || vp == nullptr) {
            *out_err = mb_is_err(err) ? err : MB_ENOENT;
            return true;
        }
        mb_vattr_t va = {};
        if (vp->ops->getattr != nullptr) {
            err = vp->ops->getattr(vp, &va);
        }
        mb_vnode_release(vp);
        if (!mb_is_err(err)) {
            struct stat st = {};
            vattr_to_freebsd_stat(&va, &st);
            err = arch_copyout(&st, st_ua, sizeof(st));
        }
        *out_err = err;
        ret->r0 = 0ULL;
        return true;
    }

    case SYS_statfs:
        *out_err = do_statfs_path(p, args[0], args[1]);
        ret->r0 = 0ULL;
        return true;

    case SYS_fstatfs:
        *out_err = do_fstatfs_fd(p, (int)args[0], args[1]);
        ret->r0 = 0ULL;
        return true;

    case SYS_getdirentries: {
        size_t written = 0U;
        *out_err = do_getdirentries(p, (int)args[0], args[1], (size_t)args[2], args[3], &written);
        ret->r0 = written;
        return true;
    }

    case SYS_access:
    case SYS_eaccess:
    case SYS_faccessat: {
        int dirfd = (num == SYS_faccessat) ? (int)args[0] : AT_FDCWD;
        uint64_t path_ua = (num == SYS_faccessat) ? args[1] : args[0];
        int amode = (num == SYS_faccessat) ? (int)args[2] : (int)args[1];

        char path[256];
        mb_errno_t err = arch_copyinstr(path_ua, path, sizeof(path), nullptr);
        if (mb_is_err(err)) {
            *out_err = err;
            return true;
        }
        mb_vnode_t *start = nullptr;
        err = resolve_dirfd(p, dirfd, path, &start);
        if (mb_is_err(err)) {
            *out_err = err;
            return true;
        }
        mb_vnode_t *vp = nullptr;
        err = mb_vfs_lookup_at(start, path, true, &vp);
        if (start != nullptr) {
            mb_vnode_release(start);
        }
        if (mb_is_err(err) || vp == nullptr) {
            *out_err = mb_is_err(err) ? err : MB_ENOENT;
            return true;
        }
        if ((amode & X_OK) != 0 && vp->vtype == MB_VREG && vp->ops->getattr != nullptr) {
            mb_vattr_t va = {};
            if (!mb_is_err(vp->ops->getattr(vp, &va)) && (va.mode & 0111U) == 0U) {
                err = MB_EACCES;
            }
        }
        mb_vnode_release(vp);
        *out_err = err;
        ret->r0 = 0ULL;
        return true;
    }

    case SYS_chdir: {
        char path[256];
        mb_errno_t err = arch_copyinstr(args[0], path, sizeof(path), nullptr);
        if (mb_is_err(err)) {
            *out_err = err;
            return true;
        }
        mb_vnode_t *start = nullptr;
        err = resolve_dirfd(p, AT_FDCWD, path, &start);
        if (mb_is_err(err)) {
            *out_err = err;
            return true;
        }
        mb_vnode_t *vp = nullptr;
        err = mb_vfs_lookup_at(start, path, true, &vp);
        if (start != nullptr) {
            mb_vnode_release(start);
        }
        if (mb_is_err(err) || vp == nullptr) {
            *out_err = mb_is_err(err) ? err : MB_ENOENT;
            return true;
        }
        if (vp->vtype != MB_VDIR) {
            mb_vnode_release(vp);
            *out_err = MB_ENOTDIR;
            return true;
        }
        mb_proc_set_cwd(p, vp);
        mb_vnode_release(vp);
        ret->r0 = 0ULL;
        return true;
    }

    case SYS_fchdir: {
        mb_file_t *f = nullptr;
        mb_errno_t err = mb_fd_lookup(p->fds, (int)args[0], MB_CAP_FCHDIR, &f);
        if (mb_is_err(err) || f == nullptr) {
            *out_err = mb_is_err(err) ? err : MB_EBADF;
            return true;
        }
        if (f->vnode == nullptr || f->vnode->vtype != MB_VDIR) {
            mb_file_release(f);
            *out_err = MB_ENOTDIR;
            return true;
        }
        mb_proc_set_cwd(p, f->vnode);
        mb_file_release(f);
        ret->r0 = 0ULL;
        return true;
    }

    case SYS___getcwd: {
        mb_vnode_t *cwd = mb_proc_get_cwd(p);
        if (cwd == nullptr) {
            *out_err = MB_ENOENT;
            return true;
        }
        char buf[256];
        mb_errno_t err = mb_vfs_realpath(cwd, buf, sizeof(buf));
        mb_vnode_release(cwd);
        if (!mb_is_err(err)) {
            size_t len = strnlen(buf, sizeof(buf) - 1U) + 1U;
            if (len > (size_t)args[1]) {
                err = MB_ERANGE;
            } else {
                err = arch_copyout(buf, args[0], len);
            }
        }
        *out_err = err;
        ret->r0 = 0ULL;
        return true;
    }

    case SYS___realpathat: {
        int dirfd = (int)args[0];
        uint64_t path_ua = args[1];
        uint64_t out_ua = args[2];
        size_t out_sz = (size_t)args[3];

        char path[256];
        mb_errno_t err = arch_copyinstr(path_ua, path, sizeof(path), nullptr);
        if (mb_is_err(err)) {
            *out_err = err;
            return true;
        }
        mb_vnode_t *start = nullptr;
        err = resolve_dirfd(p, dirfd, path, &start);
        if (mb_is_err(err)) {
            *out_err = err;
            return true;
        }
        mb_vnode_t *vp = nullptr;
        err = mb_vfs_lookup_at(start, path, true, &vp);
        if (start != nullptr) {
            mb_vnode_release(start);
        }
        if (mb_is_err(err) || vp == nullptr) {
            *out_err = mb_is_err(err) ? err : MB_ENOENT;
            return true;
        }
        char buf[256];
        err = mb_vfs_realpath(vp, buf, sizeof(buf));
        mb_vnode_release(vp);
        if (!mb_is_err(err)) {
            size_t len = strnlen(buf, sizeof(buf) - 1U) + 1U;
            if (len > out_sz) {
                err = MB_ERANGE;
            } else {
                err = arch_copyout(buf, out_ua, len);
            }
        }
        *out_err = err;
        ret->r0 = 0ULL;
        return true;
    }

    case SYS_dup: {
        int nfd = -1;
        *out_err = mb_fd_dup(p->fds, (int)args[0], 0, false, &nfd);
        ret->r0 = (uint64_t)(uint32_t)nfd;
        return true;
    }

    case SYS_dup2: {
        int oldfd = (int)args[0];
        int newfd = (int)args[1];
        *out_err = mb_fd_dup2(p->fds, oldfd, newfd, false);
        ret->r0 = (uint64_t)(uint32_t)newfd;
        return true;
    }

    case SYS_fcntl: {
        int fd = (int)args[0];
        int cmd = (int)args[1];
        uint64_t arg = args[2];
        if (cmd == F_DUPFD || cmd == F_DUPFD_CLOEXEC) {
            int nfd = -1;
            *out_err = mb_fd_dup(p->fds, fd, (int)arg, cmd == F_DUPFD_CLOEXEC, &nfd);
            ret->r0 = (uint64_t)(uint32_t)nfd;
            return true;
        }
        if (cmd == F_DUP2FD || cmd == F_DUP2FD_CLOEXEC) {
            *out_err = mb_fd_dup2(p->fds, fd, (int)arg, cmd == F_DUP2FD_CLOEXEC);
            ret->r0 = arg;
            return true;
        }
        if (cmd == F_GETFD) {
            uint32_t fl = 0U;
            *out_err = mb_fd_get_flags(p->fds, fd, &fl);
            ret->r0 = ((fl & MB_FD_CLOEXEC) != 0U) ? (uint64_t)FD_CLOEXEC : 0ULL;
            return true;
        }
        if (cmd == F_SETFD) {
            *out_err =
                mb_fd_set_flags(p->fds, fd, ((arg & (uint64_t)FD_CLOEXEC) != 0ULL) ? MB_FD_CLOEXEC : 0U);
            ret->r0 = 0ULL;
            return true;
        }
        if (cmd == F_GETFL) {
            mb_errno_t ferr = mb_fd_check_fcntl(p->fds, fd, MB_CAP_FCNTL_GETFL);
            if (mb_is_err(ferr)) {
                *out_err = ferr;
                return true;
            }
            mb_file_t *f = nullptr;
            mb_errno_t err = mb_fd_lookup(p->fds, fd, MB_CAP_FCNTL, &f);
            if (mb_is_err(err) || f == nullptr) {
                *out_err = mb_is_err(err) ? err : MB_EBADF;
                return true;
            }
            uint64_t fl = 0ULL;
            if ((f->open_flags & MB_O_ACCMODE) == MB_O_WRONLY) {
                fl |= O_WRONLY;
            } else if ((f->open_flags & MB_O_ACCMODE) == MB_O_RDWR) {
                fl |= O_RDWR;
            }
            if ((f->open_flags & MB_O_NONBLOCK) != 0U) {
                fl |= O_NONBLOCK;
            }
            if ((f->open_flags & MB_O_APPEND) != 0U) {
                fl |= O_APPEND;
            }
            mb_file_release(f);
            ret->r0 = fl;
            return true;
        }
        if (cmd == F_SETFL) {
            mb_errno_t ferr = mb_fd_check_fcntl(p->fds, fd, MB_CAP_FCNTL_SETFL);
            if (mb_is_err(ferr)) {
                *out_err = ferr;
                return true;
            }
            mb_file_t *f = nullptr;
            mb_errno_t err = mb_fd_lookup(p->fds, fd, MB_CAP_FCNTL, &f);
            if (mb_is_err(err) || f == nullptr) {
                *out_err = mb_is_err(err) ? err : MB_EBADF;
                return true;
            }
            if ((arg & (uint64_t)O_NONBLOCK) != 0ULL) {
                f->open_flags |= MB_O_NONBLOCK;
            } else {
                f->open_flags &= ~MB_O_NONBLOCK;
            }
            if ((arg & (uint64_t)O_APPEND) != 0ULL) {
                f->open_flags |= MB_O_APPEND;
            } else {
                f->open_flags &= ~MB_O_APPEND;
            }
            mb_file_release(f);
            ret->r0 = 0ULL;
            return true;
        }
        if (cmd == F_GETOWN) {
            mb_errno_t ferr = mb_fd_check_fcntl(p->fds, fd, MB_CAP_FCNTL_GETOWN);
            *out_err = ferr;
            ret->r0 = 0ULL;
            return true;
        }
        if (cmd == F_SETOWN) {
            mb_errno_t ferr = mb_fd_check_fcntl(p->fds, fd, MB_CAP_FCNTL_SETOWN);
            *out_err = ferr;
            ret->r0 = 0ULL;
            return true;
        }
        if (cmd == F_GETLK || cmd == F_SETLK || cmd == F_SETLKW) {
            *out_err = MB_OK;
            ret->r0 = 0ULL;
            return true;
        }
        *out_err = MB_EINVAL;
        return true;
    }

    case SYS_ioctl: {
        int fd = (int)args[0];
        mb_errno_t cerr = mb_fd_check_ioctl(p->fds, fd, args[1]);
        if (mb_is_err(cerr)) {
            *out_err = cerr;
            return true;
        }
        mb_file_t *f = nullptr;
        mb_errno_t err = mb_fd_lookup(p->fds, fd, MB_CAP_IOCTL, &f);
        if (mb_is_err(err) || f == nullptr) {
            *out_err = mb_is_err(err) ? err : MB_EBADF;
            return true;
        }
        err = do_ioctl(p, fd, f, args[1], args[2], ctx);
        mb_file_release(f);
        *out_err = err;
        ret->r0 = 0ULL;
        return true;
    }

    case SYS_pipe2: {
        uint64_t fds_ua = args[0];
        int flags = (int)args[1];
        mb_file_t *rf = nullptr;
        mb_file_t *wf = nullptr;
        mb_errno_t err = mb_pipe_create(&rf, &wf, (flags & O_NONBLOCK) != 0 ? MB_O_NONBLOCK : 0U);
        if (mb_is_err(err) || rf == nullptr || wf == nullptr) {
            *out_err = mb_is_err(err) ? err : MB_ENOMEM;
            return true;
        }
        uint32_t fdf = ((flags & O_CLOEXEC) != 0) ? MB_FD_CLOEXEC : 0U;
        int fdpair[2] = { -1, -1 };
        err = mb_fd_install(p->fds, rf, fdf, MB_CAP_ALL, 0, &fdpair[0]);
        if (!mb_is_err(err)) {
            err = mb_fd_install(p->fds, wf, fdf, MB_CAP_ALL, 0, &fdpair[1]);
        }
        mb_file_release(rf);
        mb_file_release(wf);
        if (!mb_is_err(err)) {
            err = arch_copyout(fdpair, fds_ua, sizeof(fdpair));
        }
        if (mb_is_err(err)) {
            if (fdpair[0] >= 0) {
                (void)mb_fd_close(p->fds, fdpair[0]);
            }
            if (fdpair[1] >= 0) {
                (void)mb_fd_close(p->fds, fdpair[1]);
            }
        }
        *out_err = err;
        ret->r0 = 0ULL;
        return true;
    }

    case SYS_mkdir:
    case SYS_mkdirat: {
        int dirfd = (num == SYS_mkdirat) ? (int)args[0] : AT_FDCWD;
        uint64_t path_ua = (num == SYS_mkdirat) ? args[1] : args[0];
        uint32_t mode = (uint32_t)((num == SYS_mkdirat) ? args[2] : args[1]);
        char path[256];
        mb_errno_t err = arch_copyinstr(path_ua, path, sizeof(path), nullptr);
        if (mb_is_err(err)) {
            *out_err = err;
            return true;
        }
        mb_vnode_t *start = nullptr;
        err = resolve_dirfd(p, dirfd, path, &start);
        if (mb_is_err(err)) {
            *out_err = err;
            return true;
        }
        mb_vnode_t *dir = nullptr;
        char leaf[256];
        err = mb_vfs_lookup_parent_at(start, path, &dir, leaf, sizeof(leaf));
        if (start != nullptr) {
            mb_vnode_release(start);
        }
        if (!mb_is_err(err) && dir != nullptr) {
            mb_spin_lock(&p->lock);
            uint32_t um = p->umask;
            uint32_t uid = p->cred->euid;
            uint32_t gid = p->cred->egid;
            mb_spin_unlock(&p->lock);
            mb_vnode_t *nv = nullptr;
            if (dir->ops->mkdir != nullptr) {
                mb_lease_t *vml = nullptr;
                err = mb_vnode_enter_lease(dir, &vml);
                if (mb_is_ok(err)) {
                    err = dir->ops->mkdir(dir, leaf, (mode & ~um) & 07777U, uid, gid, &nv);
                    mb_vnode_leave_lease(vml);
                }
                if (mb_is_ok(err)) {
                    mb_inotify_emit(dir->mount, nv != nullptr ? nv->ino : 0ULL, dir->ino,
                                    MB_IN_CREATE | MB_IN_ISDIR, leaf, 0U, true);
                    mb_kq_notify_vnode(dir->mount, dir->ino, MB_NOTE_WRITE);
                }
                if (nv != nullptr) {
                    mb_vnode_release(nv);
                }
            } else {
                err = MB_EROFS;
            }
            mb_vnode_release(dir);
        }
        *out_err = err;
        ret->r0 = 0ULL;
        return true;
    }

    case SYS_unlink:
    case SYS_unlinkat:
    case SYS_funlinkat:
    case SYS_rmdir: {
        int dirfd = (num == SYS_unlinkat || num == SYS_funlinkat) ? (int)args[0] : AT_FDCWD;
        uint64_t path_ua = (num == SYS_unlinkat || num == SYS_funlinkat) ? args[1] : args[0];
        int match_fd = (num == SYS_funlinkat) ? (int)args[2] : -1;
        int uflags = (num == SYS_funlinkat) ? (int)args[3]
                                            : ((num == SYS_unlinkat) ? (int)args[2] : 0);
        bool is_rmdir = (num == SYS_rmdir) || ((uflags & AT_REMOVEDIR) != 0);

        char path[256];
        mb_errno_t err = arch_copyinstr(path_ua, path, sizeof(path), nullptr);
        if (mb_is_err(err)) {
            *out_err = err;
            return true;
        }
        mb_file_t *match_file = nullptr;
        if (num == SYS_funlinkat && match_fd >= 0) {
            err = mb_fd_lookup(p->fds, match_fd, 0ULL, &match_file);
            if (mb_is_err(err)) {
                *out_err = err;
                return true;
            }
        }
        mb_vnode_t *start = nullptr;
        err = resolve_dirfd(p, dirfd, path, &start);
        if (mb_is_err(err)) {
            if (match_file != nullptr) {
                mb_file_release(match_file);
            }
            *out_err = err;
            return true;
        }
        mb_vnode_t *dir = nullptr;
        char leaf[256];
        err = mb_vfs_lookup_parent_at(start, path, &dir, leaf, sizeof(leaf));
        if (start != nullptr) {
            mb_vnode_release(start);
        }
        if (!mb_is_err(err) && dir != nullptr) {
            mb_vnode_t *victim = nullptr;
            if (dir->ops->lookup != nullptr) {
                (void)dir->ops->lookup(dir, leaf, &victim);
            }
            if (match_file != nullptr) {
                bool same = (victim != nullptr && match_file->vnode != nullptr &&
                             victim->mount == match_file->vnode->mount &&
                             victim->ino == match_file->vnode->ino);
                mb_file_release(match_file);
                match_file = nullptr;
                if (!same) {
                    if (victim != nullptr) {
                        mb_vnode_release(victim);
                    }
                    mb_vnode_release(dir);
                    *out_err = MB_EDEADLK;
                    return true;
                }
            }
            mb_lease_t *vml = nullptr;
            err = mb_vnode_enter_lease(dir, &vml);
            if (mb_is_ok(err)) {
                if (is_rmdir) {
                    err = (dir->ops->rmdir != nullptr) ? dir->ops->rmdir(dir, leaf) : MB_EROFS;
                } else {
                    err = (dir->ops->unlink != nullptr) ? dir->ops->unlink(dir, leaf) : MB_EROFS;
                }
                mb_vnode_leave_lease(vml);
            }
            if (mb_is_ok(err)) {
                mb_nc_purge_entry(dir, leaf);
                uint64_t vino = (victim != nullptr) ? victim->ino : 0ULL;
                mb_inotify_emit(dir->mount, vino, dir->ino,
                                MB_IN_DELETE | (is_rmdir ? MB_IN_ISDIR : 0U), leaf, 0U, is_rmdir);
                if (victim != nullptr) {
                    mb_kq_notify_vnode(victim->mount, victim->ino, MB_NOTE_DELETE);
                }
                mb_kq_notify_vnode(dir->mount, dir->ino, MB_NOTE_WRITE);
            }
            if (victim != nullptr) {
                mb_vnode_release(victim);
            }
            mb_vnode_release(dir);
        }
        if (match_file != nullptr) {
            mb_file_release(match_file);
        }
        *out_err = err;
        ret->r0 = 0ULL;
        return true;
    }

    case SYS_rename:
    case SYS_renameat: {
        int odfd = (num == SYS_renameat) ? (int)args[0] : AT_FDCWD;
        uint64_t op_ua = (num == SYS_renameat) ? args[1] : args[0];
        int ndfd = (num == SYS_renameat) ? (int)args[2] : AT_FDCWD;
        uint64_t np_ua = (num == SYS_renameat) ? args[3] : args[1];
        *out_err = do_rename(p, odfd, op_ua, ndfd, np_ua);
        ret->r0 = 0ULL;
        return true;
    }

    case SYS_link:
    case SYS_linkat: {
        int fd1 = (num == SYS_linkat) ? (int)args[0] : AT_FDCWD;
        uint64_t p1_ua = (num == SYS_linkat) ? args[1] : args[0];
        int fd2 = (num == SYS_linkat) ? (int)args[2] : AT_FDCWD;
        uint64_t p2_ua = (num == SYS_linkat) ? args[3] : args[1];
        int flags = (num == SYS_linkat) ? (int)args[4] : AT_SYMLINK_FOLLOW;
        *out_err = do_link(p, fd1, p1_ua, fd2, p2_ua, flags);
        ret->r0 = 0ULL;
        return true;
    }

    case SYS_symlink:
    case SYS_symlinkat: {
        uint64_t target_ua = args[0];
        int dirfd = (num == SYS_symlinkat) ? (int)args[1] : AT_FDCWD;
        uint64_t link_ua = (num == SYS_symlinkat) ? args[2] : args[1];

        char target[256];
        char linkp[256];
        mb_errno_t err = arch_copyinstr(target_ua, target, sizeof(target), nullptr);
        if (!mb_is_err(err)) {
            err = arch_copyinstr(link_ua, linkp, sizeof(linkp), nullptr);
        }
        if (mb_is_err(err)) {
            *out_err = err;
            return true;
        }
        mb_vnode_t *start = nullptr;
        err = resolve_dirfd(p, dirfd, linkp, &start);
        if (mb_is_err(err)) {
            *out_err = err;
            return true;
        }
        mb_vnode_t *dir = nullptr;
        char leaf[256];
        err = mb_vfs_lookup_parent_at(start, linkp, &dir, leaf, sizeof(leaf));
        if (start != nullptr) {
            mb_vnode_release(start);
        }
        if (!mb_is_err(err) && dir != nullptr) {
            mb_vnode_t *sv = nullptr;
            err = (dir->ops->symlink != nullptr)
                      ? dir->ops->symlink(dir, leaf, target, 0U, 0U, &sv)
                      : MB_EROFS;
            if (sv != nullptr) {
                mb_vnode_release(sv);
            }
            mb_vnode_release(dir);
        }
        *out_err = err;
        ret->r0 = 0ULL;
        return true;
    }

    case SYS_readlink:
    case SYS_readlinkat: {
        int dirfd = (num == SYS_readlinkat) ? (int)args[0] : AT_FDCWD;
        uint64_t path_ua = (num == SYS_readlinkat) ? args[1] : args[0];
        uint64_t buf_ua = (num == SYS_readlinkat) ? args[2] : args[1];
        size_t bufsz = (size_t)((num == SYS_readlinkat) ? args[3] : args[2]);

        char path[256];
        mb_errno_t err = arch_copyinstr(path_ua, path, sizeof(path), nullptr);
        if (mb_is_err(err)) {
            *out_err = err;
            return true;
        }
        mb_vnode_t *start = nullptr;
        err = resolve_dirfd(p, dirfd, path, &start);
        if (mb_is_err(err)) {
            *out_err = err;
            return true;
        }
        mb_vnode_t *vp = nullptr;
        err = mb_vfs_lookup_at(start, path, false, &vp);
        if (start != nullptr) {
            mb_vnode_release(start);
        }
        if (mb_is_err(err) || vp == nullptr) {
            *out_err = mb_is_err(err) ? err : MB_ENOENT;
            return true;
        }
        char out[256];
        size_t out_len = 0U;
        if (vp->vtype != MB_VLNK || vp->ops->readlink == nullptr) {
            err = MB_EINVAL;
        } else {
            size_t cap = (bufsz < sizeof(out)) ? bufsz : sizeof(out);
            err = vp->ops->readlink(vp, out, cap, &out_len);
            if (!mb_is_err(err)) {
                err = arch_copyout(out, buf_ua, out_len);
            }
        }
        mb_vnode_release(vp);
        *out_err = err;
        ret->r0 = out_len;
        return true;
    }

    case SYS_chmod:
    case SYS_fchmodat: {
        int dirfd = (num == SYS_fchmodat) ? (int)args[0] : AT_FDCWD;
        uint64_t path_ua = (num == SYS_fchmodat) ? args[1] : args[0];
        uint32_t mode = (uint32_t)((num == SYS_fchmodat) ? args[2] : args[1]);
        char path[256];
        mb_errno_t err = arch_copyinstr(path_ua, path, sizeof(path), nullptr);
        if (mb_is_err(err)) {
            *out_err = err;
            return true;
        }
        mb_vnode_t *start = nullptr;
        err = resolve_dirfd(p, dirfd, path, &start);
        if (mb_is_err(err)) {
            *out_err = err;
            return true;
        }
        mb_vnode_t *vp = nullptr;
        err = mb_vfs_lookup_at(start, path, true, &vp);
        if (start != nullptr) {
            mb_vnode_release(start);
        }
        if (!mb_is_err(err) && vp != nullptr) {
            if (vp->ops->setattr != nullptr) {
                err = vp->ops->setattr(vp, mode, true, 0U, false, 0U, false);
            }
            mb_vnode_release(vp);
        }
        *out_err = err;
        ret->r0 = 0ULL;
        return true;
    }

    case SYS_fchmod: {
        mb_file_t *f = nullptr;
        mb_errno_t err = mb_fd_lookup(p->fds, (int)args[0], MB_CAP_FCHMOD, &f);
        if (mb_is_err(err) || f == nullptr) {
            *out_err = mb_is_err(err) ? err : MB_EBADF;
            return true;
        }
        if (f->vnode != nullptr && f->vnode->ops->setattr != nullptr) {
            err = f->vnode->ops->setattr(f->vnode, (uint32_t)args[1], true, 0U, false, 0U, false);
        }
        mb_file_release(f);
        *out_err = err;
        ret->r0 = 0ULL;
        return true;
    }

    case SYS_ftruncate: {
        mb_file_t *f = nullptr;
        mb_errno_t err = mb_fd_lookup(p->fds, (int)args[0], MB_CAP_FTRUNCATE, &f);
        if (mb_is_err(err) || f == nullptr) {
            *out_err = mb_is_err(err) ? err : MB_EBADF;
            return true;
        }
        if (f->vnode != nullptr && f->vnode->ops->truncate != nullptr) {
            err = f->vnode->ops->truncate(f->vnode, args[1]);
        }
        mb_file_release(f);
        *out_err = err;
        ret->r0 = 0ULL;
        return true;
    }

    case SYS_copy_file_range: {
        int infd = (int)args[0];
        uint64_t inoff_ua = args[1];
        int outfd = (int)args[2];
        uint64_t outoff_ua = args[3];
        size_t len = (size_t)args[4];

        mb_file_t *inf = nullptr;
        mb_file_t *outf = nullptr;
        mb_errno_t err = mb_fd_lookup(p->fds, infd, MB_CAP_READ, &inf);
        if (mb_is_err(err) || inf == nullptr) {
            *out_err = mb_is_err(err) ? err : MB_EBADF;
            return true;
        }
        err = mb_fd_lookup(p->fds, outfd, MB_CAP_WRITE, &outf);
        if (mb_is_err(err) || outf == nullptr) {
            mb_file_release(inf);
            *out_err = mb_is_err(err) ? err : MB_EBADF;
            return true;
        }
        uint64_t in_off = 0ULL;
        uint64_t out_off = 0ULL;
        bool use_in_off = (inoff_ua != 0ULL);
        bool use_out_off = (outoff_ua != 0ULL);
        if (use_in_off) {
            err = arch_copyin(inoff_ua, &in_off, sizeof(in_off));
        }
        if (!mb_is_err(err) && use_out_off) {
            err = arch_copyin(outoff_ua, &out_off, sizeof(out_off));
        }
        uint8_t *buf = (uint8_t *)mb_kmalloc(4096U, 64U);
        size_t copied = 0U;
        if (!mb_is_err(err) && buf != nullptr) {
            while (copied < len) {
                size_t chunk = (len - copied < 4096U) ? (len - copied) : 4096U;
                size_t got = 0U;
                err = mb_file_read(inf, buf, chunk, &got, use_in_off, in_off + copied, ctx);
                if (mb_is_err(err) || got == 0U) {
                    break;
                }
                size_t wrote = 0U;
                err = mb_file_write(outf, buf, got, &wrote, use_out_off, out_off + copied, ctx);
                if (mb_is_err(err)) {
                    break;
                }
                copied += wrote;
                if (wrote < got) {
                    break;
                }
            }
        }
        if (buf != nullptr) {
            mb_kfree(buf, 4096U, 64U);
        }
        if (!mb_is_err(err) && use_in_off) {
            in_off += copied;
            (void)arch_copyout(&in_off, inoff_ua, sizeof(in_off));
        }
        if (!mb_is_err(err) && use_out_off) {
            out_off += copied;
            (void)arch_copyout(&out_off, outoff_ua, sizeof(out_off));
        }
        mb_file_release(inf);
        mb_file_release(outf);
        *out_err = err;
        ret->r0 = copied;
        return true;
    }

    case SYS_poll: {
        uint32_t ready = 0U;
        *out_err = do_poll(p, args[0], (uint32_t)args[1], (int)args[2], &ready, ctx);
        ret->r0 = ready;
        return true;
    }

    case SYS_pathconf:
    case SYS_fpathconf:
    case SYS_lpathconf: {
        int name = (int)args[1];
        switch (name) {
        case _PC_LINK_MAX:
            ret->r0 = 32767ULL;
            break;
        case _PC_NAME_MAX:
            ret->r0 = 255ULL;
            break;
        case _PC_PATH_MAX:
            ret->r0 = 1024ULL;
            break;
        case _PC_PIPE_BUF:
            ret->r0 = 4096ULL;
            break;
        case _PC_ALLOC_SIZE_MIN:
        case _PC_REC_INCR_XFER_SIZE:
        case _PC_REC_MIN_XFER_SIZE:
        case _PC_REC_XFER_ALIGN:
        case _PC_MIN_HOLE_SIZE:
            ret->r0 = 4096ULL;
            break;
        case _PC_REC_MAX_XFER_SIZE:
            ret->r0 = 65536ULL;
            break;
        case _PC_SYMLINK_MAX:
            ret->r0 = 1024ULL;
            break;
        default:
            ret->r0 = 1ULL;
            break;
        }
        return true;
    }

    case SYS_fsync:
    case SYS_fdatasync: {
        if (p->fds == nullptr) {
            *out_err = MB_EBADF;
            return true;
        }
        mb_file_t *f = nullptr;
        mb_errno_t err = mb_fd_lookup(p->fds, (int)args[0], MB_CAP_FSYNC, &f);
        if (mb_is_err(err) || f == nullptr) {
            *out_err = mb_is_err(err) ? err : MB_EBADF;
            return true;
        }
        if (f->vnode != nullptr && f->vnode->ops->fsync != nullptr) {
            err = f->vnode->ops->fsync(f->vnode, ctx);
        }
        mb_file_release(f);
        *out_err = err;
        ret->r0 = 0ULL;
        return true;
    }

    case SYS_sync:
        mb_vfs_sync_all(ctx);
        ret->r0 = 0ULL;
        return true;

    case SYS_nmount:
        *out_err = do_nmount(args[0], (uint32_t)args[1], (uint32_t)args[2]);
        ret->r0 = 0ULL;
        return true;

    case SYS_unmount: {
        char path[128] = {};
        mb_errno_t err = arch_copyinstr(args[0], path, sizeof(path), nullptr);
        if (mb_is_ok(err)) {
            bool force = ((uint32_t)args[1] & 0x00080000U) != 0U; /* MNT_FORCE */
            err = mb_vfs_unmount(path, force, ctx);
        }
        *out_err = err;
        ret->r0 = 0ULL;
        return true;
    }

    case SYS_getfsstat: {
        uint64_t buf_ua = args[0];
        int64_t bufsize = (int64_t)args[1];
        mb_mount_t *mounts[16] = {};
        size_t total = mb_vfs_list_mounts(mounts, MB_ARRAY_LEN(mounts));
        if (buf_ua == 0ULL) {
            ret->r0 = total;
            return true;
        }
        if (bufsize < 0) {
            *out_err = MB_EINVAL;
            return true;
        }
        size_t max_entries = (size_t)bufsize / sizeof(struct statfs);
        size_t ncopy = (total < max_entries) ? total : max_entries;
        struct statfs *sf = (struct statfs *)mb_kmalloc(sizeof(*sf), alignof(struct statfs));
        if (sf == nullptr) {
            *out_err = MB_ENOMEM;
            return true;
        }
        mb_errno_t err = MB_OK;
        for (size_t i = 0U; i < ncopy; i++) {
            fill_statfs(mounts[i], sf);
            err = arch_copyout(sf, buf_ua + i * sizeof(struct statfs), sizeof(*sf));
            if (mb_is_err(err)) {
                break;
            }
        }
        mb_kfree(sf, sizeof(*sf), alignof(struct statfs));
        *out_err = err;
        ret->r0 = mb_is_ok(err) ? ncopy : 0ULL;
        return true;
    }

    case SYS_flock: {
        mb_file_t *f = nullptr;
        mb_errno_t err = mb_fd_lookup(p->fds, (int)args[0], MB_CAP_FLOCK, &f);
        if (mb_is_err(err) || f == nullptr) {
            *out_err = mb_is_err(err) ? err : MB_EBADF;
            return true;
        }
        if (f->vnode != nullptr) {
            err = mb_vnode_flock(f->vnode, p->pid, (int)args[1]);
        } else {
            err = MB_EOPNOTSUPP;
        }
        mb_file_release(f);
        *out_err = err;
        ret->r0 = 0ULL;
        return true;
    }

    case SYS_truncate: {
        char path[256];
        mb_errno_t err = arch_copyinstr(args[0], path, sizeof(path), nullptr);
        if (mb_is_err(err)) {
            *out_err = err;
            return true;
        }
        mb_vnode_t *start = nullptr;
        err = resolve_dirfd(p, AT_FDCWD, path, &start);
        if (mb_is_err(err)) {
            *out_err = err;
            return true;
        }
        mb_vnode_t *vp = nullptr;
        err = mb_vfs_lookup_at(start, path, true, &vp);
        if (start != nullptr) {
            mb_vnode_release(start);
        }
        if (mb_is_ok(err) && vp != nullptr) {
            if (vp->ops->truncate != nullptr) {
                err = vp->ops->truncate(vp, args[1]);
                if (mb_is_ok(err)) {
                    mb_kq_notify_vnode(vp->mount, vp->ino, MB_NOTE_WRITE | MB_NOTE_ATTRIB);
                }
            }
            mb_vnode_release(vp);
        }
        *out_err = err;
        ret->r0 = 0ULL;
        return true;
    }

    case SYS_chroot: {
        mb_cred_t *c = mb_proc_get_cred(p);
        mb_auth_token_t tok = {};
        mb_errno_t err = mb_authorize(MB_PRIV_VFS_CHROOT, c, 0U, &tok);
        mb_cred_release(c);
        if (mb_is_err(err)) {
            *out_err = err;
            return true;
        }
        char path[256];
        err = arch_copyinstr(args[0], path, sizeof(path), nullptr);
        if (mb_is_err(err)) {
            *out_err = err;
            return true;
        }
        mb_vnode_t *start = nullptr;
        err = resolve_dirfd(p, AT_FDCWD, path, &start);
        if (mb_is_err(err)) {
            *out_err = err;
            return true;
        }
        mb_vnode_t *vp = nullptr;
        err = mb_vfs_lookup_at(start, path, true, &vp);
        if (start != nullptr) {
            mb_vnode_release(start);
        }
        if (mb_is_ok(err) && vp != nullptr) {
            err = mb_proc_chroot(p, vp, &tok);
            mb_vnode_release(vp);
        }
        *out_err = err;
        ret->r0 = 0ULL;
        return true;
    }

    case SYS_chflags:
    case SYS_chflagsat: {
        int dirfd = (num == SYS_chflagsat) ? (int)args[0] : AT_FDCWD;
        uint64_t path_ua = (num == SYS_chflagsat) ? args[1] : args[0];
        uint32_t flags = (uint32_t)((num == SYS_chflagsat) ? args[2] : args[1]);
        char path[256];
        mb_errno_t err = arch_copyinstr(path_ua, path, sizeof(path), nullptr);
        if (mb_is_err(err)) {
            *out_err = err;
            return true;
        }
        mb_vnode_t *start = nullptr;
        err = resolve_dirfd(p, dirfd, path, &start);
        if (mb_is_err(err)) {
            *out_err = err;
            return true;
        }
        mb_vnode_t *vp = nullptr;
        err = mb_vfs_lookup_at(start, path, true, &vp);
        if (start != nullptr) {
            mb_vnode_release(start);
        }
        if (mb_is_ok(err) && vp != nullptr) {
            mb_spin_lock(&vp->lock);
            vp->file_flags = flags;
            mb_spin_unlock(&vp->lock);
            mb_vnode_release(vp);
        }
        *out_err = err;
        ret->r0 = 0ULL;
        return true;
    }

    case SYS_fchflags: {
        mb_file_t *f = nullptr;
        mb_errno_t err = mb_fd_lookup(p->fds, (int)args[0], MB_CAP_FCHMOD, &f);
        if (mb_is_err(err) || f == nullptr) {
            *out_err = mb_is_err(err) ? err : MB_EBADF;
            return true;
        }
        if (f->vnode != nullptr) {
            mb_spin_lock(&f->vnode->lock);
            f->vnode->file_flags = (uint32_t)args[1];
            mb_spin_unlock(&f->vnode->lock);
        }
        mb_file_release(f);
        *out_err = MB_OK;
        ret->r0 = 0ULL;
        return true;
    }

    case SYS_revoke: {
        char path[256];
        mb_errno_t err = arch_copyinstr(args[0], path, sizeof(path), nullptr);
        if (mb_is_ok(err)) {
            mb_vnode_t *start = nullptr;
            err = resolve_dirfd(p, AT_FDCWD, path, &start);
            if (mb_is_ok(err)) {
                mb_vnode_t *vp = nullptr;
                err = mb_vfs_lookup_at(start, path, true, &vp);
                if (start != nullptr) {
                    mb_vnode_release(start);
                }
                if (mb_is_ok(err) && vp != nullptr) {
                    if (vp->ops->get_tty != nullptr) {
                        mb_tty_t *tty = vp->ops->get_tty(vp);
                        if (tty != nullptr) {
                            mb_tty_revoke(tty);
                        }
                    }
                    mb_vnode_release(vp);
                }
            }
        }
        *out_err = err;
        ret->r0 = 0ULL;
        return true;
    }

    case SYS_chown:
    case SYS_lchown:
    case SYS_fchownat: {
        int dirfd = (num == SYS_fchownat) ? (int)args[0] : AT_FDCWD;
        uint64_t path_ua = (num == SYS_fchownat) ? args[1] : args[0];
        uint32_t uid = (uint32_t)((num == SYS_fchownat) ? args[2] : args[1]);
        uint32_t gid = (uint32_t)((num == SYS_fchownat) ? args[3] : args[2]);
        int flag = (num == SYS_fchownat) ? (int)args[4] : 0;
        bool follow = (num != SYS_lchown) && ((flag & AT_SYMLINK_NOFOLLOW) == 0);
        bool set_uid = (uid != UINT32_MAX);
        bool set_gid = (gid != UINT32_MAX);
        if (set_uid || set_gid) {
            mb_cred_t *c = mb_proc_get_cred(p);
            uint32_t euid = (c != nullptr) ? c->euid : 0U;
            if (c != nullptr) {
                mb_cred_release(c);
            }
            if (euid != 0U) {
                *out_err = MB_EPERM;
                return true;
            }
        }
        char path[256];
        mb_errno_t err = arch_copyinstr(path_ua, path, sizeof(path), nullptr);
        if (mb_is_err(err)) {
            *out_err = err;
            return true;
        }
        mb_vnode_t *start = nullptr;
        err = resolve_dirfd(p, dirfd, path, &start);
        if (mb_is_err(err)) {
            *out_err = err;
            return true;
        }
        mb_vnode_t *vp = nullptr;
        err = mb_vfs_lookup_at(start, path, follow, &vp);
        if (start != nullptr) {
            mb_vnode_release(start);
        }
        if (!mb_is_err(err) && vp != nullptr) {
            if (vp->ops->setattr != nullptr) {
                err = vp->ops->setattr(vp, 0U, false, uid, set_uid, gid, set_gid);
            }
            mb_vnode_release(vp);
        }
        *out_err = err;
        ret->r0 = 0ULL;
        return true;
    }

    case SYS_fchown: {
        uint32_t uid = (uint32_t)args[1];
        uint32_t gid = (uint32_t)args[2];
        bool set_uid = (uid != UINT32_MAX);
        bool set_gid = (gid != UINT32_MAX);
        if (set_uid || set_gid) {
            mb_cred_t *c = mb_proc_get_cred(p);
            uint32_t euid = (c != nullptr) ? c->euid : 0U;
            if (c != nullptr) {
                mb_cred_release(c);
            }
            if (euid != 0U) {
                *out_err = MB_EPERM;
                return true;
            }
        }
        mb_file_t *f = nullptr;
        mb_errno_t err = mb_fd_lookup(p->fds, (int)args[0], MB_CAP_FCHMOD, &f);
        if (mb_is_err(err) || f == nullptr) {
            *out_err = mb_is_err(err) ? err : MB_EBADF;
            return true;
        }
        if (f->vnode != nullptr && f->vnode->ops->setattr != nullptr) {
            err = f->vnode->ops->setattr(f->vnode, 0U, false, uid, set_uid, gid, set_gid);
        }
        mb_file_release(f);
        *out_err = err;
        ret->r0 = 0ULL;
        return true;
    }

    case SYS_utimensat:
    case SYS_futimens:
        ret->r0 = 0ULL;
        return true;

    default:
        return false;
    }
}
