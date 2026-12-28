# LLD: `process-lifecycle`

*Accepted (2026-12-27). M2. High-level design: [10 Processes and security](../design/10-process-security.md).*

**Purpose.** Manage user processes, credentials, process groups/sessions, `fork`/`vfork`, `execve` (static ELF64 + `#!` scripts), signal delivery (`lib/signals`), `_exit`, and `wait4`/`wait6` cleanly on 4-CPU SMP.

## Process state machine (`services/proc/`)

```c
enum mb_proc_stage : uint8_t {
    MB_PROC_MAKING = 0,  /* inside transactional fork */
    MB_PROC_ALIVE,       /* running in process tree */
    MB_PROC_EXITING,     /* tearing down vmspace & fds */
    MB_PROC_ZOMBIE,      /* exit status saved; awaiting wait4/wait6 */
    MB_PROC_GONE,        /* reaped and removed from tree */
};
```

- **Global process tree lock (`g_proctree_lock`, rank 25):** protects PID lookup table, parent/child/sibling links, process groups, sessions, controlling terminal pgrp pointers, and zombie reaping. Held only for O(1) pointer updates and short group walks; never held across sleeping operations.
- **Per-process lock (`proc->lock`, rank 28):** protects process-local fields (credentials, signals, `vmspace` swap, `fdtable`, cwd/root vnodes, `vfork` completion).
- **Lock order:** `g_proctree_lock (25)` → `proc->lock (28)` → `MB_RANK_OBJECT (30)` → scheduler/memory locks (`40..100`).

## Transactional `fork` / `vfork`

1. Allocate new `mb_proc_t` (`MB_PROC_MAKING`), PID, cloned `mb_fdtable_t`, cloned `mb_vmspace_t` (COW via `mb_vmspace_fork`, or borrowed with parent sleep for `vfork`), cloned `mb_cred_t`, and child kernel thread prepared with exact copy of parent's user `mb_trapframe_t` (return value `0`, carry clear; `rdx = 1` on amd64/arm64/riscv64 per FreeBSD `fork` libc convention!).
2. If any allocation fails, unwind completely and return `MB_ENOMEM` without touching the process tree.
3. Under `g_proctree_lock`, insert child into parent's child list and parent's process group, set stage `MB_PROC_ALIVE`, and enqueue child thread!

## `execve` (`lib/elf` + `services/proc/exec.c`)

- Builds the **entire** new `mb_vmspace_t` before discarding the old one so any ELF/I/O/memory error returns `ENOEXEC`/`ENOMEM`/`ENOENT` cleanly while leaving the caller intact!
- Supports `#! interpreter [arg]` scripts (up to depth 4) and static ELF64 executables (`ET_EXEC` / `ET_DYN` PIE for `amd64`, `arm64`, `riscv64`).
- Maps `PT_LOAD` segments with strict W^X (`PF_R`/`PF_W`/`PF_X`), zero-fills `p_memsz > p_filesz` BSS tails, maps the 8 MiB user stack, maps the shared page (`sigcode` + `vdso_timehands`), and builds FreeBSD's exact initial user stack layout:
  - `argc`, `argv[0..argc-1]`, `NULL`, `envp[0..envc-1]`, `NULL`, `Elf64_Auxinfo[]` (`AT_PHDR`, `AT_PHENT`, `AT_PHNUM`, `AT_PAGESZ`, `AT_FLAGS`, `AT_ENTRY`, `AT_BASE`, `AT_EXECPATH`, `AT_CANARY`, `AT_CANARYLEN`, `AT_OSRELDATE`, `AT_NCPUS`, `AT_PAGESIZES`, `AT_PAGESIZESLEN`, `AT_TIMEKEEP`, `AT_PS_STRINGS`, `AT_NULL`), `ps_strings`, canary bytes, and string pool.
- Closes `O_CLOEXEC` descriptors, resets caught signal handlers to `SIG_DFL`, wakes `vfork` parent if borrowing, switches to the new `mb_vmspace_t`, and replaces the trapframe (`pc = entry`, `sp = initial_sp`, `arg0 = initial_sp` on amd64/arm64/riscv64 per FreeBSD `_start` ABI!).

## Signals (`lib/signals` + per-ISA `sigframe`)

- Pure C23 `lib/signals` implements POSIX/FreeBSD signal sets (`sigset_t`, 128 signals), masks (`SIG_BLOCK`/`SIG_UNBLOCK`/`SIG_SETMASK`), uncatchable `SIGKILL`/`SIGSTOP`, `SA_RESTART`/`SA_NODEFER`/`SA_RESETHAND`/`SA_NOCLDWAIT`, and default actions (`TERM`, `IGN`, `STOP`, `CONT`).
- On return to user mode (`mb_proc_before_user_return`), if an unmasked pending signal exists:
  - Default `TERM`: calls `mb_proc_exit(sig, true)`.
  - Caught handler: builds the exact FreeBSD `struct sigframe` / `ucontext_t` on the user stack (using `arch_copyout`), sets `pc = handler`, `arg0 = sig`, `arg1 = &sf->sf_si`, `arg2 = &sf->sf_uc`, return address = shared-page `sigcode` trampoline, and marks `full_return = true`!
  - `SYS_sigreturn` (417) copies `ucontext_t` back via `arch_copyin`, restores user registers + signal mask, and returns `MB_SYS_JUSTRETURN`.

## `_exit` and `wait4` / `wait6`

- `_exit(status)` transitions stage `ALIVE` → `EXITING`, closes all descriptors, drops `vmspace`, then under `g_proctree_lock` reparents any children to PID 1 (`/rescue/init`), sets stage `MB_PROC_ZOMBIE` + `exit_status`, posts `SIGCHLD` to parent, and wakes parent's `children_wait`.
- `wait4`/`wait6` under `g_proctree_lock` scans matching children (`pid > 0`, `pid == -1`, `pid == 0`, `pid < -1`), reaps the first `MB_PROC_ZOMBIE` atomically (moving it to `MB_PROC_GONE`), or sleeps interruptibly (`WNOHANG` returns 0 immediately).

## Verification

- Host ASan/UBSan tests for `lib/elf` and `lib/signals`.
- `check/` concurrency model for exit/reparent/wait race with planted bugs.
- Unmodified FreeBSD `/rescue/init` booting PID 1 and spawning `/rescue/sh` across 4 CPUs on all 3 ISAs.
