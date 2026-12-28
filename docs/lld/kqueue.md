# LLD: Event Notification (`kqueue`, `poll`, `select`, `inotify`) (`kqueue`)

- **Milestone:** M4 (Multi-user)
- **Triggers:** I (Shared interface), C (Concurrency)
- **Layers:** L2 (`lib/kqueue` or pure state helper), L5 (`services/event`), L6 (`contract/syscall`)
- **Status:** Accepted (2026-12-28)

## 1. Purpose

Provide FreeBSD's unified event queue (`kqueue`, `kqueuex`, `kevent`) alongside `poll`/`ppoll`, `select`/`pselect`, and FreeBSD 16's `inotify` (`specialfd(SPECIALFD_INOTIFY)`, `inotify_add_watch_at`, `inotify_rm_watch`), with race-free teardown when watched fds, processes, vnodes, or kqueues close concurrently across CPUs.

## 2. C23 Types & Tagged States

```c
enum mb_knote_state : uint8_t {
    MB_KNOTE_ACTIVE = 0,
    MB_KNOTE_DETACHING,
    MB_KNOTE_DEAD,
};

typedef struct mb_knote {
    int16_t filter;          /* EVFILT_READ/WRITE/VNODE/PROC/SIGNAL/TIMER/USER */
    uint64_t ident;
    uint16_t flags;          /* EV_ADD, EV_ENABLE, EV_DISABLE, EV_ONESHOT, EV_CLEAR, EV_DISPATCH, EV_EOF */
    uint32_t fflags;
    int64_t data;
    uint64_t udata;
    uint64_t ext[4];
    enum mb_knote_state state;
    bool pending;            /* currently queued for delivery */
    bool enabled;
    uint64_t timer_deadline_ns; /* for EVFILT_TIMER */
    struct mb_kqueue *MB_NONNULL kq;
    struct mb_file *MB_NULLABLE file; /* non-owning while attached; cleared under fd-close detach */
    mb_list_node_t kq_link;
    mb_list_node_t src_link; /* attached to pipe/socket/tty/vnode/proc knlist */
} mb_knote_t;

typedef struct mb_kqueue {
    mb_refcount_t refs;
    mb_spinlock_t lock;      /* MB_RANK_KQUEUE (19) */
    mb_wait_list_t waiters MB_GUARDED_BY(lock);
    bool closed MB_GUARDED_BY(lock);
    mb_list_t notes MB_GUARDED_BY(lock);
    uint32_t note_count MB_GUARDED_BY(lock);
} mb_kqueue_t;
```

### Supported `kevent` Filters
- **`EVFILT_READ` / `EVFILT_WRITE`**: Pipes, PTYs (master/slave), console TTY, sockets (`AF_UNIX`, `lo0`), `/dev/devctl`, `inotify` fds, and regular files (bytes remaining vs EOF).
- **`EVFILT_VNODE`**: `NOTE_DELETE`, `NOTE_WRITE`, `NOTE_EXTEND`, `NOTE_ATTRIB`, `NOTE_LINK`, `NOTE_RENAME`, `NOTE_REVOKE` fired directly from VFS mutation paths.
- **`EVFILT_PROC`**: `NOTE_EXIT`, `NOTE_FORK`, `NOTE_EXEC`, `NOTE_TRACK` fired from `services/proc` lifecycle transitions.
- **`EVFILT_SIGNAL`**: Counts signal deliveries matching `ident` alongside normal signal handling.
- **`EVFILT_TIMER`**: Supports `NOTE_SECONDS`, `NOTE_MSECONDS`, `NOTE_USECONDS`, `NOTE_NSECONDS`, `NOTE_ABSTIME`, periodic and `EV_ONESHOT` deadlines using `arch_ticks_now()`.
- **`EVFILT_USER`**: `NOTE_TRIGGER`, `NOTE_FFCOPY`/`FFAND`/`FFOR`, `NOTE_FFLAGSMASK` for user-driven wakeups.

### `inotify` (FreeBSD 16 ABI)
- Created via `SYS___specialfd(SPECIALFD_INOTIFY, &arg, sizeof(arg))` (returns an `MB_FILE_INOTIFY` fd).
- `SYS_inotify_add_watch_at(fd, dfd, path, mask)` binds watch descriptor `wd` to the resolved `(mount, ino)` key in a global watch table.
- VFS mutations (`create`, `unlink`, `mkdir`, `rmdir`, `rename`, `write`, `setattr`, `open`/`close`) call `mb_inotify_emit(mount, ino, parent_ino, mask, name, cookie)` which appends FreeBSD `struct inotify_event` records into matching `mb_inotify_t` rings and wakes readers / `poll` / `kqueue`.
- `SYS_inotify_rm_watch(fd, wd)` removes the watch and enqueues `IN_IGNORED`.

## 3. Concurrency & Lock-Rank Order

- `MB_RANK_KQUEUE` = 19 (ordered **below** `MB_RANK_FD` (16), `MB_RANK_TTY` (18), `MB_RANK_SOCKET` (18), `MB_RANK_VFS` (14)).
- Every event source (`mb_pipe_t`, `mb_tty_t`, `mb_pty_t`, `mb_socket_t`, `mb_devctl_t`, `mb_inotify_t`) notifies kqueues via `mb_knlist_wake(&src->knlist)` **only after** dropping its own lock OR by acquiring `kq->lock` (`MB_RANK_KQUEUE` > source rank). Because `MB_RANK_KQUEUE` is strictly higher than all source locks, `source_lock -> kq->lock` is always deadlock-free; conversely, `kevent` poll/close drops `kq->lock` before detaching from a source (using `MB_KNOTE_DETACHING` state + `mb_kqueue_retain`), preventing AB-BA deadlocks and use-after-free on concurrent fd close.

## 4. Verification

- **`check/` Model 13 (`kqueue-registration-close`)**: 3 actors (`kevent_poller`, `event_producer`, `fd_closer`) exercising concurrent `EV_ADD`/`kevent` sleep, producer wakeup, and fd/kqueue teardown — verifying zero lost wakeups, zero UAF, and catching planted race bugs.
- Cross-compiled FreeBSD `kqueue` and `inotify` tests verified against stock FreeBSD oracle on all 3 ISAs.

## 5. Non-Goals

- `EVFILT_AIO` (POSIX AIO deferred to Track C5).
