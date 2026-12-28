# 10 Processes and security

**Purpose.** Provide processes, threads, signals, credentials, terminals, and FreeBSD's security subsystems (jails, Capsicum, MAC, audit, resource limits) with explicit state types and structural authorization checks.

## What it replaces

FreeBSD's `struct proc` and `struct thread` pack orthogonal states into flag bitmasks (`p_flag`, `p_flag2`, `td_flags`) guarded by multiple locks, while privilege, jail, Capsicum, MAC, and audit checks are invoked manually across hundreds of call sites. ModernBSD preserves every userland-observable semantic while making process/thread states tagged enums and authorization a typed token.

## Processes and threads

```c
/* [kernel] sketch */
enum mb_proc_stage : uint8_t {
    MB_PROC_MAKING = 0,   /* inside fork transaction */
    MB_PROC_ALIVE,
    MB_PROC_EXITING,      /* single final thread tearing down */
    MB_PROC_ZOMBIE,       /* exit status + rusage; no vmspace */
    MB_PROC_GONE,         /* reaped */
};

enum mb_thread_tag : uint8_t {
    MB_THR_RUNNABLE = 0,
    MB_THR_RUNNING,
    MB_THR_SLEEPING,      /* wait channel, wmesg, interruptible */
    MB_THR_BLOCKED,       /* lock wait with priority inheritance */
    MB_THR_SUSPENDED,
    MB_THR_EXITED,
};
```

- **Transactional `fork`:** `fork`, `vfork`, `rfork`, `pdfork`, and `thr_new` either commit completely or unwind cleanly on allocation failure.
- **Process tree:** protected by one ranked spinlock held briefly for pointer links (reapers, parents, process groups, sessions, debuggers can span unrelated subtrees).
- **Exit and wait:** exit follows the lease gate-and-drain order ([07](07-lifetimes.md)); `wait6`, `SIGCHLD`, process descriptors, and `procctl` reapers match stock.
- **`umtx` and `libthr`:** typed wait keys, edge-parsed robust mutex lists, and model-checked wakeup races.
- **ELF64 execution:** `lib/elf` (pure C23, host-fuzzed) loads binaries, interpreters, `#!` scripts, auxiliary vector, and FreeBSD's shared page.
- **Signals:** `lib/signals` implements FreeBSD's delivery state machine (masks, pending sets, `siginfo`, alternate stacks, `SA_RESTART`, `sigfastblock`, stop/continue) as pure host-testable C23 verified against a recorded oracle case table. Per-ISA signal frames match FreeBSD's headers byte-for-byte.

## Credentials and structural authorization

`mb_cred_t` is immutable and reference-counted (`mb_refcount_t`), carrying UIDs/GIDs, jail pointer, MAC label slots, login class, and audit identity.

Every privileged operation requires an explicit `mb_auth_token_t` produced by a single authorization entry point:

```c
/* [kernel] sketch */
[[nodiscard]] mb_errno_t mb_authorize(enum mb_priv_action action,
                                      const mb_cred_t *_Nonnull cred,
                                      const mb_obj_label_t *_Nullable obj,
                                      mb_auth_token_t *_Nonnull out_tok);
```

`mb_authorize` evaluates in FreeBSD's exact order: base privilege → jail policy → registered MAC policy tables → audit record emission. Internal service functions take `const mb_auth_token_t *_Nonnull auth` so forgetting to authorize fails to compile.

## Jails

- Nested jail tree with typed parameter tables (`jail_set`, `jail_get`, `jail(8)`, `jls`, `jexec`), per-jail root vnode, hostname, IP addresses or full VNET instance ([12](12-network.md)).
- Jail removal is a standard gate-and-drain ending ([07](07-lifetimes.md)).
- **Enforced visibility:** L6 projections (`ps`, `sysctl`, `netstat`, `mount`) can iterate processes, sockets, and mounts *only* through credential-filtered iterators; unfiltered iterators are never exported outside L5.

## Capsicum

- Descriptor table lookup (`mb_fd_lookup`) takes required `mb_cap_rights_t` (and optional `ioctl`/`fcntl` command) and returns a `mb_file_ref_t` only if the descriptor holds those rights; unchecked lookup does not exist.
- Capability mode (`CAP_ENTER`) is enforced in L6 dispatch using capability-allowed flags generated directly from FreeBSD's `syscalls.master` so the two cannot drift.

## MAC, audit, limits, and terminals

- **MAC:** policies register immutable `const struct mb_mac_ops *` tables into `mb_authorize` and claim fixed label slots on objects.
- **Audit:** BSM records emitted at L6 decode/encode using event IDs generated from `syscalls.master`, exposed via `auditon` and `/dev/auditpipe`.
- **Limits:** `setrlimit`, `rctl`/`racct`, and login classes are enforced directly at each resource grant point.
- **Terminals:** line discipline, PTYs, `termios`, sessions, and job control live here, tested character-for-character against stock FreeBSD.
