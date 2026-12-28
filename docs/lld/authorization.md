# LLD: Credentials, Structural Authorization, and Capsicum (`authorization`)

- **Milestone:** M4 (Multi-user)
- **Triggers:** I (Shared interface)
- **Layers:** L5 (`services/proc/cred.c`, `services/vfs/fdtable.c`), L6 (`contract/syscall`)
- **Status:** Accepted (2026-12-28)

## 1. Purpose

Enforce FreeBSD credentials (`uid`/`euid`/`svuid`, `gid`/`egid`/`svgid`, supplementary groups, `loginclass`, `rlimits`), structural authorization tokens (`mb_authorize`), full Capsicum sandboxing (`cap_enter`, `cap_getmode`, `cap_rights_limit`, `cap_ioctls_limit`, `cap_fcntls_limit`, `pdfork`), and credential-filtered visibility iterators across L5 and L6.

## 2. C23 Types

```c
enum mb_priv_action : uint16_t {
    MB_PRIV_NONE = 0,
    MB_PRIV_PROC_SETCRED,
    MB_PRIV_PROC_SIGNAL,
    MB_PRIV_PROC_DEBUG,
    MB_PRIV_PROC_LIMIT,
    MB_PRIV_PROC_PRIORITY,
    MB_PRIV_VFS_MOUNT,
    MB_PRIV_VFS_CHROOT,
    MB_PRIV_VFS_CHOWN,
    MB_PRIV_VFS_ADMIN,
    MB_PRIV_NET_ADMIN,
    MB_PRIV_SYSCTL_WRITE,
    MB_PRIV_REBOOT,
    MB_PRIV_KLD_LOAD,
};

/* Opaque value token produced ONLY by mb_authorize(). */
typedef struct mb_auth_token {
    uint32_t magic;
    enum mb_priv_action action;
    uint32_t actor_euid;
} mb_auth_token_t;

typedef struct mb_cred {
    mb_refcount_t refs;
    uint32_t uid, euid, svuid;
    uint32_t gid, egid, svgid;
    uint32_t ngroups;
    uint32_t groups[64];
    uint32_t jail_id;         /* 0 = host prison0 */
    bool issetugid;
    char loginclass[32];
} mb_cred_t;
```

### Immutable Copy-on-Write Credentials
- `mb_cred_t` is strictly immutable once published; `setuid`/`seteuid`/`setresuid`/`setgid`/`setegid`/`setresgid`/`setgroups`/`setloginclass` clone the current `mb_cred_t`, apply validated FreeBSD POSIX/BSD transitions (requiring `mb_authorize(MB_PRIV_PROC_SETCRED, ...)` for non-root privilege elevation), and swap the pointer under `proc->cred_lock`.
- `issetugid` is latched `true` on `execve` whenever `uid != euid || gid != egid` or setuid/setgid bits changed credentials.

### Structural Authorization
```c
[[nodiscard]] mb_errno_t mb_authorize(enum mb_priv_action action,
                                      const mb_cred_t *MB_NONNULL cred,
                                      uint32_t target_uid,
                                      mb_auth_token_t *MB_NONNULL out_tok);
```
- Evaluates in FreeBSD order: (1) root/owner privilege check → (2) jail scope check → (3) future MAC hook point → (4) emits verified `mb_auth_token_t`.
- Privileged L5 service entry points (`mb_proc_chroot`, `mb_vfs_mount`, `mb_proc_ptrace_attach`, `mb_proc_setrlimit_raise`) require `const mb_auth_token_t *MB_NONNULL auth`.

## 3. Capsicum Enforcement

- **Capability Mode (`CAP_ENTER`)**:
  - `proc->cap_mode` is monotonic (`false -> true`, inherited across `fork`/`vfork`/`pdfork`, preserved across `execve`, never cleared).
  - L6 syscall dispatch (`contract/syscall/src/dispatch.c`) checks the generated `g_syscall_table[num].cap_allowed` flag (from `../freebsd-src/sys/kern/syscalls.master` `SYF_CAPENABLED`!) **before** invoking any handler; disallowed syscalls return `MB_ECAPMODE` immediately.
  - Path lookup (`mb_vfs_lookup_at`): when `proc->cap_mode` is true, `AT_FDCWD`, leading `'/'`, and any `'..'` escaping above the starting `dirfd` return `MB_ECAPMODE` (`ENOTCAPABLE` for `..` escape above `dirfd`!).
- **Descriptor Rights (`mb_fd_entry_t`)**:
  - Each open descriptor slot carries `mb_cap_rights_t rights` (initialized to `MB_CAP_ALL`), `uint32_t fcntl_rights`, and an optional allowlist of up to 16 `ioctl` commands (`ioctl_limited` + `allowed_ioctls[16]`).
  - `cap_rights_limit`, `cap_fcntls_limit`, and `cap_ioctls_limit` are strictly **monotonic** (attempting to widen rights returns `MB_ENOTCAPABLE`).
  - `mb_fd_lookup(fds, fd, required_rights, &out_file)` enforces rights on every single fd access.
- **Process Descriptors (`pdfork`, `pdgetpid`, `pdkill`)**:
  - `pdfork(&fd, flags)` forks a child and returns an `MB_FILE_PROCDESC` fd (`CAP_PDGETPID`, `CAP_PDKILL`, `CAP_PDWAIT`). Closing a procdesc without `PD_DAEMON` delivers `SIGKILL` to the child; `kqueue` `EVFILT_READ` / `poll` signals `POLLHUP` when the child exits.

## 4. Credential-Filtered Visibility Iterators

```c
typedef bool (*mb_proc_iter_fn)(mb_proc_t *MB_NONNULL proc, void *MB_NULLABLE ctx);
void mb_proc_for_each_visible(const mb_cred_t *MB_NONNULL viewer,
                              mb_proc_iter_fn MB_NONNULL cb, void *MB_NULLABLE ctx);
```
L6 never iterates `g_procs[]` directly; all `kern.proc.*` projections use `mb_proc_for_each_visible`.

## 5. Verification

- Cross-compiled real FreeBSD Capsicum tests (`cap_enter`, `cap_rights_limit`, `cap_ioctls_limit`, `cap_fcntls_limit`, `openat` escape rejection, `pdfork`) verified against stock FreeBSD oracle on all 3 ISAs.
- Multi-user `login` -> `su` -> `id` -> `setuid`/`setgid`/`setgroups` verified on all 3 ISAs.

## 6. Non-Goals

- Full nested `jail(8)` VNET & MAC policy modules (Track C1–C2).
- BSM `/dev/auditpipe` binary record stream (Track C2; `auditon` returns `ENOSYS` cleanly as stock when audit is not running).
