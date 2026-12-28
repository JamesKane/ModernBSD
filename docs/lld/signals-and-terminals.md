# LLD: Signals, Job Control, Sessions, Terminals, and PTYs (`signals-and-terminals`)

- **Milestone:** M4 (Multi-user)
- **Triggers:** C (Concurrency), P (Structural port)
- **Layers:** L2 (`lib/signals`), L5 (`services/proc`, `services/tty`, `services/vfs/devfs`), L6 (`contract/syscall`)
- **Status:** Accepted (2026-12-28)

## 1. Purpose

Extend M2's signal delivery and console TTY into complete FreeBSD multi-user job control, sessions, process groups, controlling terminals (`/dev/tty`), pseudo-terminals (`posix_openpt`, `/dev/pts/N`), `sigfastblock`, `sigaltstack`, `sigsuspend`/`sigtimedwait`, `setitimer`, and `getcontext`/`setcontext` — all with zero raw-boundary lines in L2/L5/L6.

## 2. Tagged States & C23 Types

```c
/* Process job-control state (guarded by g_proc_tree_lock, MB_RANK_PROC) */
enum mb_pgrp_state : uint8_t {
    MB_PGRP_ACTIVE = 0,
    MB_PGRP_ORPHANED,
    MB_PGRP_GONE,
};

typedef struct mb_session {
    mb_refcount_t refs;
    int32_t sid;
    mb_proc_t *MB_NULLABLE leader;
    struct mb_tty *MB_NULLABLE ctty;
    char login[32];
} mb_session_t;

typedef struct mb_pty {
    mb_refcount_t refs;
    uint32_t unit;            /* /dev/pts/<unit> */
    bool master_open;
    bool slave_open;
    mb_tty_t slave_tty;       /* canonical/raw line discipline + fg_pgrp + winsize */
    mb_spinlock_t mlock;      /* MB_RANK_TTY: guards master read buffer */
    mb_wait_list_t mread_waiters MB_GUARDED_BY(mlock);
    uint8_t m2s_unused;
    uint8_t outq[4096] MB_GUARDED_BY(mlock); /* slave writes -> master reads */
    size_t outq_head MB_GUARDED_BY(mlock);
    size_t outq_tail MB_GUARDED_BY(mlock);
    size_t outq_len MB_GUARDED_BY(mlock);
} mb_pty_t;
```

### Signal Delivery & Thread Targeting
- Signal **dispositions** (`mb_sigacts_t`) are shared process-wide under `proc->sig_lock` (`MB_RANK_PROC_SIG`).
- Signal **masks**, **per-thread pending sets**, **altstack**, and **`sigfastblock`** user VA belong to each `mb_proc_thread_t` (L5 thread view attached to each 1:1 `mb_thread_t`).
- Process-directed signals (`kill(pid, sig)`) check thread masks across the process's thread list and wake an unmasked thread; thread-directed signals (`thr_kill`, synchronous faults) target that specific thread.
- **Stop / Continue**: `SIGSTOP`, `SIGTSTP`, `SIGTTIN`, `SIGTTOU` transition the process to `MB_PROC_STOPPED` (reporting `WIFSTOPPED` via `wait4`/`wait6` + `SIGCHLD` to parent); `SIGCONT` clears pending stop signals, resumes all stopped threads, and posts `WIFCONTINUED` if requested.
- **`sigfastblock`**: stores user pointer per thread (`SIGFASTBLOCK_SETPTR` / `SIGFASTBLOCK_UNBLOCK` / `SIGFASTBLOCK_UNSETPTR`). Before delivering an asynchronous signal, L6 reads the user `uint32_t` block word; if `SIGFASTBLOCK_PEND` or block count > 0, sets `SIGFASTBLOCK_PEND` in user memory and defers delivery until `SIGFASTBLOCK_UNBLOCK`.

## 3. Terminals & PTYs

- **Console & virtual terminals**: `/dev/console`, `/dev/ttyu0`, and `/dev/ttyv0`..`/dev/ttyv7` attach cleanly so stock `/sbin/init`, `/etc/ttys`, and `/usr/libexec/getty` spawn login prompts without error (`/dev/ttyu0` and `/dev/console` share the serial console `mb_tty_t`; `/dev/ttyv*` are quiet headless VT stubs accepting `termios`/`TIOCSCTTY`/`revoke` so multi-VT `/etc/ttys` never spins or crashes).
- **Controlling terminal (`/dev/tty` and `/dev/ctty`)**: resolves dynamically through the calling process's `session->ctty`; returns `ENXIO` if the process has no controlling terminal.
- **PTYs (`posix_openpt` + `/dev/pts/N`)**:
  - `posix_openpt(flags)` allocates an `mb_pty_t` unit `N`, publishes `/dev/pts/N` dynamically in `devfs`, and returns a master fd (`MB_FILE_PTY_MASTER`).
  - `TIOCPTMASTER` succeeds on master fds and fails with `EINVAL` on non-masters (used by `ptsname(3)` / `grantpt(3)` / `unlockpt(3)`).
  - `FIODGNAME` on master returns `"pts/<N>"` (and on slave returns `"pts/<N>"`, on console returns `"ttyu0"`).
  - Slave writes push into `pty->outq` and wake `mread_waiters` + kqueue `EVFILT_READ` on master; master writes feed `mb_tty_input_byte(&pty->slave_tty, ch)` which handles `ICANON`/`ISIG`/`ECHO` (echoing back into `pty->outq`!).
  - Closing the last master fd sends `SIGHUP` to `slave_tty.fg_pgrp`, marks `master_open = false`, wakes slave readers with EOF, and removes `/dev/pts/N` once both ends close.
  - `revoke(path)` invalidates active TTY handles on the target node and sends `SIGHUP` to its session so `getty`/`init` recycle console sessions cleanly.

## 4. Lock-Rank Order

`MB_RANK_PROC` (15) → `MB_RANK_PROC_SIG` (16) → `MB_RANK_TTY` (18) → `MB_RANK_KQUEUE` (19) → `MB_RANK_WAITQ` (30).
Signal callbacks from `tty->lock` (`Ctrl-C` `SIGINT`, master close `SIGHUP`) always drop `tty->lock` first before acquiring `g_proc_tree_lock` or `proc->sig_lock`.

## 5. Verification

- Host unit tests in `tests/test_lib.c` covering `lib/signals` stop/continue, `SA_RESTART`, `sigfastblock`, and job-control rules.
- Cross-compiled real FreeBSD signal & job-control tests plus stock `/usr/bin/script` (exercises `posix_openpt`, `/dev/pts/0`, `TIOCPTMASTER`, `FIODGNAME`, `TIOCSCTTY`, `SIGWINCH`), `getty`, `login`, and `su` on all 3 ISAs.

## 6. Non-Goals

- Graphical `vt(4)` framebuffer rendering (Track G1).
- Hardware serial modem flow control beyond `termios` state storage.
