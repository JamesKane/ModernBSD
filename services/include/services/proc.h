/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026, James R Kane */
/*
 * Layer 5 Process Lifecycle, Credentials, fork/vfork, execve, wait, and Signal
 * Delivery (docs/lld/process-lifecycle.md). Zero raw-boundary lines.
 */

#ifndef MB_SERVICES_PROC_H
#define MB_SERVICES_PROC_H

#include <arch/trap.h>
#include <core/exec.h>
#include <core/vm.h>
#include <lib/signals.h>
#include <mb/list.h>
#include <mb/sync.h>
#include <mb/types.h>
#include <services/tty.h>
#include <services/vfs.h>

/* ---------------- Credentials ---------------- */

constexpr size_t MB_MAX_GROUPS = 16U;

typedef struct mb_cred {
    mb_refcount_t refs;
    uint32_t uid;
    uint32_t euid;
    uint32_t suid;
    uint32_t gid;
    uint32_t egid;
    uint32_t sgid;
    uint32_t groups[MB_MAX_GROUPS];
    size_t ngroups;
    bool cap_mode;
    char login[32];
} mb_cred_t;

mb_cred_t *MB_NULLABLE mb_cred_create_root(void);
mb_cred_t *MB_NULLABLE mb_cred_clone(const mb_cred_t *MB_NONNULL src);
void mb_cred_retain(mb_cred_t *MB_NONNULL c);
void mb_cred_release(mb_cred_t *MB_NONNULL c);

/* ---------------- Process State & Structure ---------------- */

enum mb_proc_state : uint8_t {
    MB_PROC_MAKING = 0,
    MB_PROC_ALIVE = 1,
    MB_PROC_EXITING = 2,
    MB_PROC_ZOMBIE = 3,
    MB_PROC_GONE = 4,
};

/* Wait options (matching FreeBSD sys/wait.h). */
constexpr uint32_t MB_WNOHANG = 1U;
constexpr uint32_t MB_WUNTRACED = 2U;
constexpr uint32_t MB_WEXITED = 16U;

enum mb_idtype : uint8_t {
    MB_ID_PID = 0,
    MB_ID_PGID = 1,
    MB_ID_ALL = 2,
};

typedef struct {
    uint64_t rlim_cur;
    uint64_t rlim_max;
} mb_rlimit_t;

constexpr size_t MB_RLIM_NLIMITS = 16U;

typedef struct mb_proc {
    mb_refcount_t refs;
    int32_t pid;
    int32_t ppid;
    int32_t pgrp;
    int32_t sid;
    char comm[32];

    mb_spinlock_t lock;
    enum mb_proc_state state MB_GUARDED_BY(lock);
    int32_t exit_status MB_GUARDED_BY(lock); /* POSIX wait status word */
    uint32_t umask MB_GUARDED_BY(lock);
    mb_sigstate_t sigs MB_GUARDED_BY(lock);
    mb_rlimit_t rlimits[MB_RLIM_NLIMITS] MB_GUARDED_BY(lock);
    mb_vnode_t *MB_NULLABLE cwd MB_GUARDED_BY(lock);
    mb_cred_t *MB_NONNULL cred MB_GUARDED_BY(lock);
    mb_tty_t *MB_NULLABLE ctty MB_GUARDED_BY(lock);
    uint64_t sigfastblock_ua MB_GUARDED_BY(lock);
    bool sigsuspend_active MB_GUARDED_BY(lock);
    mb_sigset_t sigsuspend_saved_mask MB_GUARDED_BY(lock);

    mb_vmspace_t *MB_NULLABLE vmspace;
    mb_fdtable_t *MB_NULLABLE fds;
    mb_thread_t *MB_NULLABLE main_thread;

    /* Process hierarchy links (guarded by global g_proctree_lock, rank 11). */
    struct mb_proc *MB_NULLABLE parent;
    mb_list_t all_link;
    mb_list_t sibling_link;
    mb_list_t children;
    mb_wait_list_t wait_children;

    /* Pending fork child startup trapframe (copied into child thread stack on boot). */
    mb_trapframe_t fork_tf;
    uint64_t fork_tls;
} mb_proc_t;

/* ABI signal-frame marshaler registered by Layer 6 (keeps Layer 5 ABI-free). */
typedef struct {
    mb_errno_t (*MB_NONNULL build_sigframe)(const mb_trapframe_t *MB_NONNULL tf, int signo,
                                            uint64_t handler, const mb_sigset_t *MB_NONNULL oldmask,
                                            uint64_t *MB_NONNULL out_new_sp,
                                            uint64_t *MB_NONNULL out_siginfo_ua,
                                            uint64_t *MB_NONNULL out_uctx_ua);
    mb_errno_t (*MB_NONNULL restore_sigframe)(uint64_t uctx_ua, mb_trapframe_t *MB_NONNULL tf,
                                              mb_sigset_t *MB_NONNULL out_mask);
} mb_sig_abi_ops_t;

/* ---------------- Process Subsystem API ---------------- */

void mb_proc_init(void);
void mb_proc_set_sig_abi(const mb_sig_abi_ops_t *MB_NONNULL ops);

mb_proc_t *MB_NULLABLE mb_current_proc(void);
void mb_proc_retain(mb_proc_t *MB_NONNULL p);
void mb_proc_release(mb_proc_t *MB_NONNULL p);

/* Spawn PID 1 running exec_path with argv[] and envp[]. */
[[nodiscard]] mb_errno_t mb_proc_spawn_init(const char *MB_NONNULL exec_path,
                                            const char *MB_NULLABLE const *MB_NONNULL argv,
                                            const char *MB_NULLABLE const *MB_NONNULL envp,
                                            mb_proc_t *MB_NULLABLE *MB_NULLABLE out_init);

/* Core process operations. */
[[nodiscard]] mb_errno_t mb_proc_fork(mb_proc_t *MB_NONNULL parent,
                                      const mb_trapframe_t *MB_NONNULL tf,
                                      int32_t *MB_NONNULL out_child_pid,
                                      mb_sleepable_t *MB_NONNULL ctx) MB_REQUIRES(ctx);

[[nodiscard]] mb_errno_t mb_proc_execve(mb_proc_t *MB_NONNULL p, const char *MB_NONNULL path,
                                        const char *MB_NULLABLE const *MB_NONNULL argv,
                                        const char *MB_NULLABLE const *MB_NONNULL envp,
                                        mb_trapframe_t *MB_NONNULL tf,
                                        mb_sleepable_t *MB_NONNULL ctx) MB_REQUIRES(ctx);

[[noreturn]] void mb_proc_exit(mb_proc_t *MB_NONNULL p, int exit_code, int term_sig);

[[nodiscard]] mb_errno_t mb_proc_wait(mb_proc_t *MB_NONNULL p, enum mb_idtype idtype, int32_t id,
                                      uint32_t options, int32_t *MB_NONNULL out_pid,
                                      int32_t *MB_NONNULL out_status,
                                      mb_sleepable_t *MB_NONNULL ctx) MB_REQUIRES(ctx);

/* Process groups, sessions, credentials, cwd. */
[[nodiscard]] mb_errno_t mb_proc_setpgid(mb_proc_t *MB_NONNULL cur, int32_t pid, int32_t pgid);
[[nodiscard]] mb_errno_t mb_proc_setsid(mb_proc_t *MB_NONNULL cur, int32_t *MB_NONNULL out_sid);
[[nodiscard]] mb_errno_t mb_proc_getsid(mb_proc_t *MB_NONNULL cur, int32_t pid,
                                        int32_t *MB_NONNULL out_sid);
[[nodiscard]] mb_errno_t mb_proc_getpgid(mb_proc_t *MB_NONNULL cur, int32_t pid,
                                         int32_t *MB_NONNULL out_pgid);
mb_vnode_t *MB_NULLABLE mb_proc_get_cwd(mb_proc_t *MB_NONNULL p);
void mb_proc_set_cwd(mb_proc_t *MB_NONNULL p, mb_vnode_t *MB_NONNULL dir);
mb_cred_t *MB_NONNULL mb_proc_get_cred(mb_proc_t *MB_NONNULL p);
void mb_proc_enter_cap_mode(mb_proc_t *MB_NONNULL p);
bool mb_proc_in_cap_mode(mb_proc_t *MB_NONNULL p);

/* Signals. */
[[nodiscard]] mb_errno_t mb_proc_kill(mb_proc_t *MB_NULLABLE sender, int32_t pid, int signo);
void mb_proc_kill_pgrp(int32_t pgrp, int signo);
void mb_proc_post_signal(mb_proc_t *MB_NONNULL p, int signo);
void mb_proc_before_user_return(mb_trapframe_t *MB_NONNULL tf);
void mb_proc_on_user_exception(const mb_trap_info_t *MB_NONNULL info,
                               mb_trapframe_t *MB_NONNULL tf);
[[nodiscard]] mb_errno_t mb_proc_sigreturn(mb_proc_t *MB_NONNULL p, uint64_t uctx_ua,
                                           mb_trapframe_t *MB_NONNULL tf);

#endif /* MB_SERVICES_PROC_H */
