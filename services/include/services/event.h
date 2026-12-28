/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026, James R Kane */
/*
 * Layer 5 Event Notification: kqueue(2), FreeBSD 16 inotify, and /dev/devctl
 * kernel device event queue (docs/lld/kqueue.md). Zero raw-boundary lines.
 */

#ifndef MB_SERVICES_EVENT_H
#define MB_SERVICES_EVENT_H

#include <core/exec.h>
#include <mb/list.h>
#include <mb/sync.h>
#include <mb/types.h>
#include <services/vfs.h>

/* ---------------- Native kqueue Filter & Flag Constants (match FreeBSD sys/event.h) ---------------- */

constexpr int16_t MB_EVFILT_READ = -1;
constexpr int16_t MB_EVFILT_WRITE = -2;
constexpr int16_t MB_EVFILT_VNODE = -4;
constexpr int16_t MB_EVFILT_PROC = -5;
constexpr int16_t MB_EVFILT_SIGNAL = -6;
constexpr int16_t MB_EVFILT_TIMER = -7;
constexpr int16_t MB_EVFILT_USER = -11;

constexpr uint16_t MB_EV_ADD = 0x0001U;
constexpr uint16_t MB_EV_DELETE = 0x0002U;
constexpr uint16_t MB_EV_ENABLE = 0x0004U;
constexpr uint16_t MB_EV_DISABLE = 0x0008U;
constexpr uint16_t MB_EV_ONESHOT = 0x0010U;
constexpr uint16_t MB_EV_CLEAR = 0x0020U;
constexpr uint16_t MB_EV_RECEIPT = 0x0040U;
constexpr uint16_t MB_EV_DISPATCH = 0x0080U;
constexpr uint16_t MB_EV_EOF = 0x8000U;
constexpr uint16_t MB_EV_ERROR = 0x4000U;

/* EVFILT_VNODE fflags */
constexpr uint32_t MB_NOTE_DELETE = 0x0001U;
constexpr uint32_t MB_NOTE_WRITE = 0x0002U;
constexpr uint32_t MB_NOTE_EXTEND = 0x0004U;
constexpr uint32_t MB_NOTE_ATTRIB = 0x0008U;
constexpr uint32_t MB_NOTE_LINK = 0x0010U;
constexpr uint32_t MB_NOTE_RENAME = 0x0020U;
constexpr uint32_t MB_NOTE_REVOKE = 0x0040U;

/* EVFILT_PROC fflags */
constexpr uint32_t MB_NOTE_EXIT = 0x80000000U;
constexpr uint32_t MB_NOTE_FORK = 0x40000000U;
constexpr uint32_t MB_NOTE_EXEC = 0x20000000U;
constexpr uint32_t MB_NOTE_REAP = 0x04000000U;

/* EVFILT_TIMER fflags */
constexpr uint32_t MB_NOTE_SECONDS = 0x00000001U;
constexpr uint32_t MB_NOTE_MSECONDS = 0x00000002U;
constexpr uint32_t MB_NOTE_USECONDS = 0x00000004U;
constexpr uint32_t MB_NOTE_NSECONDS = 0x00000008U;
constexpr uint32_t MB_NOTE_ABSTIME = 0x00000010U;

/* EVFILT_USER fflags */
constexpr uint32_t MB_NOTE_FFNOP = 0x00000000U;
constexpr uint32_t MB_NOTE_FFAND = 0x40000000U;
constexpr uint32_t MB_NOTE_FFOR = 0x80000000U;
constexpr uint32_t MB_NOTE_FFCOPY = 0xc0000000U;
constexpr uint32_t MB_NOTE_FFCTRLMASK = 0xc0000000U;
constexpr uint32_t MB_NOTE_FFLAGSMASK = 0x00ffffffU;
constexpr uint32_t MB_NOTE_TRIGGER = 0x01000000U;

typedef struct mb_kevent {
    uint64_t ident;
    int16_t filter;
    uint16_t flags;
    uint32_t fflags;
    int64_t data;
    uint64_t udata;
    uint64_t ext[4];
} mb_kevent_t;

typedef struct mb_kqueue mb_kqueue_t;

mb_kqueue_t *MB_NULLABLE mb_kq_create(void);
void mb_kq_retain(mb_kqueue_t *MB_NONNULL kq);
void mb_kq_release(mb_kqueue_t *MB_NONNULL kq);
void mb_kq_close(mb_kqueue_t *MB_NONNULL kq);
uint16_t mb_kq_poll(mb_kqueue_t *MB_NONNULL kq, mb_fdtable_t *MB_NULLABLE fds, uint16_t events);

[[nodiscard]] mb_errno_t mb_kq_kevent(mb_kqueue_t *MB_NONNULL kq, mb_fdtable_t *MB_NONNULL fds,
                                      int32_t cur_pid, const mb_kevent_t *MB_NULLABLE changes,
                                      size_t nchanges, mb_kevent_t *MB_NULLABLE out_events,
                                      size_t max_events, bool has_timeout, uint64_t timeout_ns,
                                      size_t *MB_NONNULL out_count, mb_sleepable_t *MB_NONNULL ctx)
    MB_REQUIRES(ctx);

/* Global event notification hooks called from pipes/sockets/ttys/VFS/proc. */
void mb_kq_notify_io(void);
void mb_kq_notify_vnode(const mb_mount_t *MB_NONNULL mnt, uint64_t ino, uint32_t note_flags);
void mb_kq_notify_proc(int32_t pid, uint32_t note_flags, int64_t data);
void mb_kq_notify_signal(int32_t pid, int signo);

/* ---------------- FreeBSD 16 inotify ---------------- */

constexpr uint32_t MB_IN_ACCESS = 0x00000001U;
constexpr uint32_t MB_IN_MODIFY = 0x00000002U;
constexpr uint32_t MB_IN_ATTRIB = 0x00000004U;
constexpr uint32_t MB_IN_CLOSE_WRITE = 0x00000008U;
constexpr uint32_t MB_IN_CLOSE_NOWRITE = 0x00000010U;
constexpr uint32_t MB_IN_OPEN = 0x00000020U;
constexpr uint32_t MB_IN_MOVED_FROM = 0x00000040U;
constexpr uint32_t MB_IN_MOVED_TO = 0x00000080U;
constexpr uint32_t MB_IN_CREATE = 0x00000100U;
constexpr uint32_t MB_IN_DELETE = 0x00000200U;
constexpr uint32_t MB_IN_DELETE_SELF = 0x00000400U;
constexpr uint32_t MB_IN_MOVE_SELF = 0x00000800U;
constexpr uint32_t MB_IN_IGNORED = 0x00008000U;
constexpr uint32_t MB_IN_ISDIR = 0x40000000U;
constexpr uint32_t MB_IN_ONESHOT = 0x80000000U;
constexpr uint32_t MB_IN_MASK_ADD = 0x20000000U;

typedef struct mb_inotify mb_inotify_t;

mb_inotify_t *MB_NULLABLE mb_inotify_create(void);
void mb_inotify_retain(mb_inotify_t *MB_NONNULL ino);
void mb_inotify_release(mb_inotify_t *MB_NONNULL ino);
[[nodiscard]] mb_errno_t mb_inotify_add_watch(mb_inotify_t *MB_NONNULL ino,
                                              const mb_vnode_t *MB_NONNULL vp, uint32_t mask,
                                              int32_t *MB_NONNULL out_wd);
[[nodiscard]] mb_errno_t mb_inotify_rm_watch(mb_inotify_t *MB_NONNULL ino, int32_t wd);
[[nodiscard]] mb_errno_t mb_inotify_read(mb_inotify_t *MB_NONNULL ino, void *MB_NONNULL buf,
                                         size_t len, bool nonblock, size_t *MB_NONNULL out_read,
                                         mb_sleepable_t *MB_NONNULL ctx) MB_REQUIRES(ctx);
uint16_t mb_inotify_poll(mb_inotify_t *MB_NONNULL ino, uint16_t events);

void mb_inotify_emit(const mb_mount_t *MB_NONNULL mnt, uint64_t target_ino, uint64_t parent_ino,
                     uint32_t mask, const char *MB_NULLABLE name, uint32_t cookie, bool is_dir);

/* ---------------- /dev/devctl Device Event Queue ---------------- */

void mb_devctl_init(void);
void mb_devctl_notify(const char *MB_NONNULL msg);
[[nodiscard]] mb_errno_t mb_devctl_read(void *MB_NONNULL buf, size_t len, bool nonblock,
                                        size_t *MB_NONNULL out_read, mb_sleepable_t *MB_NONNULL ctx)
    MB_REQUIRES(ctx);
uint16_t mb_devctl_poll(uint16_t events);
uint32_t mb_devctl_queue_len(void);

#endif /* MB_SERVICES_EVENT_H */
