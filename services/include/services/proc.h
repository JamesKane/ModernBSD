/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026, James R Kane */
/*
 * Layer 5 Process Lifecycle, 1:1 SMP Threads (libthr), umtx, Structural
 * Authorization, Credentials, Job Control, ptrace/ktrace, and Visibility
 * Iterators (docs/lld/{process-lifecycle,umtx,authorization,signals-and-terminals}.md).
 * Zero raw-boundary lines.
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
#include <services/security.h>
#include <services/tty.h>
#include <services/vfs.h>

/* ---------------- Structural Authorization & Credentials ---------------- */

enum mb_priv_action : uint16_t {
    MB_PRIV_NONE = 0,
    MB_PRIV_PROC_SETCRED = 1,
    MB_PRIV_PROC_SIGNAL = 2,
    MB_PRIV_PROC_DEBUG = 3,
    MB_PRIV_PROC_LIMIT = 4,
    MB_PRIV_PROC_PRIORITY = 5,
    MB_PRIV_VFS_MOUNT = 6,
    MB_PRIV_VFS_CHROOT = 7,
    MB_PRIV_VFS_CHOWN = 8,
    MB_PRIV_VFS_ADMIN = 9,
    MB_PRIV_NET_ADMIN = 10,
    MB_PRIV_SYSCTL_WRITE = 11,
    MB_PRIV_REBOOT = 12,
    MB_PRIV_KLD_LOAD = 13,
};

constexpr uint32_t MB_AUTH_MAGIC = 0x41555448U; /* "AUTH" */

typedef struct mb_auth_token {
    uint32_t magic;
    enum mb_priv_action action;
    uint32_t actor_euid;
} mb_auth_token_t;

constexpr size_t MB_MAX_GROUPS = 64U;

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
    uint32_t jail_id;
    bool cap_mode;
    bool issetugid;
    char login[32];
    char loginclass[32];
    mb_audit_info_t audit;
    mb_mac_label_t mac;
} mb_cred_t;

mb_cred_t *MB_NULLABLE mb_cred_create_root(void);
mb_cred_t *MB_NULLABLE mb_cred_clone(const mb_cred_t *MB_NONNULL src);
void mb_cred_retain(mb_cred_t *MB_NONNULL c);
void mb_cred_release(mb_cred_t *MB_NONNULL c);

[[nodiscard]] mb_errno_t mb_authorize(enum mb_priv_action action, const mb_cred_t *MB_NONNULL cred,
                                      uint32_t target_uid, mb_auth_token_t *MB_NONNULL out_tok);

/* ---------------- 1:1 Process Thread (libthr LWP) ---------------- */

typedef struct mb_proc mb_proc_t;

typedef struct mb_proc_thread {
    mb_refcount_t refs;
    int64_t lwpid;
    mb_proc_t *MB_NONNULL proc;
    mb_thread_t *MB_NULLABLE kthread;
    uint64_t tls_base;
    uint64_t sigfastblock_ua;
    uint64_t robust_list_ua;
    uint64_t robust_inact_ua;
    uint64_t child_tid_ua;
    mb_sigset_t sigmask;
    mb_sigset_t sigpending;
    uint64_t altstack_sp;
    uint64_t altstack_size;
    int32_t altstack_flags;
    bool thr_woken;
    bool thr_suspended;
    bool exiting;
    char name[32];
    mb_trapframe_t start_tf;
    mb_trapframe_t last_tf;
    mb_list_t proc_link;
} mb_proc_thread_t;

constexpr uint32_t MB_PFLAG_SIGPEND = 1U << 0;
constexpr uint32_t MB_PFLAG_KTRACE = 1U << 1;
constexpr uint32_t MB_PFLAG_CAPMODE = 1U << 2;

/* ---------------- Process State & Structure ---------------- */

enum mb_proc_state : uint8_t {
    MB_PROC_MAKING = 0,
    MB_PROC_ALIVE = 1,
    MB_PROC_STOPPED = 2,
    MB_PROC_EXITING = 3,
    MB_PROC_ZOMBIE = 4,
    MB_PROC_GONE = 5,
};

/* Wait options (matching FreeBSD sys/wait.h). */
constexpr uint32_t MB_WNOHANG = 1U;
constexpr uint32_t MB_WUNTRACED = 2U;
constexpr uint32_t MB_WCONTINUED = 4U;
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

constexpr size_t MB_RLIM_NLIMITS = 17U;
constexpr size_t MB_PROC_ARGS_CAP = 512U;

struct mb_proc {
    mb_refcount_t refs;
    int32_t pid;
    int32_t ppid;
    int32_t pgrp;
    int32_t sid;
    char comm[32];
    char exec_path[256];
    char args_flat[MB_PROC_ARGS_CAP];
    size_t args_flat_len;
    uint64_t start_ticks;

    mb_spinlock_t lock;
    enum mb_proc_state state MB_GUARDED_BY(lock);
    int32_t exit_status MB_GUARDED_BY(lock); /* POSIX wait status word */
    int32_t stop_sig MB_GUARDED_BY(lock);
    bool stop_reported MB_GUARDED_BY(lock);
    bool cont_reported MB_GUARDED_BY(lock);
    uint32_t umask MB_GUARDED_BY(lock);
    int32_t nice_val MB_GUARDED_BY(lock);
    bool is_reaper MB_GUARDED_BY(lock);
    bool protected_oom MB_GUARDED_BY(lock);
    int32_t tracer_pid MB_GUARDED_BY(lock);
    mb_sigstate_t sigs MB_GUARDED_BY(lock);
    mb_rlimit_t rlimits[MB_RLIM_NLIMITS] MB_GUARDED_BY(lock);
    mb_vnode_t *MB_NULLABLE cwd MB_GUARDED_BY(lock);
    mb_vnode_t *MB_NULLABLE root_dir MB_GUARDED_BY(lock);
    mb_cred_t *MB_NONNULL cred MB_GUARDED_BY(lock);
    mb_tty_t *MB_NULLABLE ctty MB_GUARDED_BY(lock);
    uint64_t sigfastblock_ua MB_GUARDED_BY(lock);
    bool sigsuspend_active MB_GUARDED_BY(lock);
    mb_sigset_t sigsuspend_saved_mask MB_GUARDED_BY(lock);
    uint64_t itimer_deadline_ns MB_GUARDED_BY(lock);
    uint64_t itimer_interval_ns MB_GUARDED_BY(lock);
    mb_wait_list_t stop_waiters MB_GUARDED_BY(lock);
    mb_list_t threads MB_GUARDED_BY(lock);
    uint32_t thread_count MB_GUARDED_BY(lock);
    mb_file_t *MB_NULLABLE ktrace_file MB_GUARDED_BY(lock);
    int32_t ktrace_facs MB_GUARDED_BY(lock);
    atomic_uint_least32_t fast_flags;

    mb_vmspace_t *MB_NULLABLE vmspace;
    mb_fdtable_t *MB_NULLABLE fds;
    mb_thread_t *MB_NULLABLE main_thread;
    mb_proc_thread_t *MB_NULLABLE main_pt;

    /* Process hierarchy links (guarded by global g_proctree_lock, rank 11). */
    struct mb_proc *MB_NULLABLE parent;
    mb_list_t all_link;
    mb_list_t sibling_link;
    mb_list_t children;
    mb_wait_list_t wait_children;

    /* Pending fork child startup trapframe and FPU state (copied into child thread on boot). */
    mb_trapframe_t fork_tf;
    uint64_t fork_tls;
    alignas(16) uint8_t fork_fpu[544];
};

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
mb_proc_thread_t *MB_NULLABLE mb_current_proc_thread(void);
bool mb_proc_is_alive_pid(int32_t pid, int32_t *MB_NULLABLE out_exit_status);
bool mb_proc_exists_pid(int32_t pid);
void mb_proc_itimer_tick(void);
void mb_proc_retain(mb_proc_t *MB_NONNULL p);
void mb_proc_release(mb_proc_t *MB_NONNULL p);
void mb_pt_retain(mb_proc_thread_t *MB_NONNULL pt);
void mb_pt_release(mb_proc_thread_t *MB_NONNULL pt);

/* Credential-filtered process visibility iterators (docs/lld/authorization.md). */
typedef bool (*mb_proc_iter_fn)(mb_proc_t *MB_NONNULL proc, void *MB_NULLABLE ctx);
void mb_proc_for_each_visible(const mb_cred_t *MB_NONNULL viewer, mb_proc_iter_fn MB_NONNULL cb,
                              void *MB_NULLABLE ctx);
mb_proc_t *MB_NULLABLE mb_proc_find_visible(const mb_cred_t *MB_NONNULL viewer, int32_t pid);
int32_t mb_proc_last_pid(void);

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

/* 1:1 libthr threading (services/proc/proc.c & services/proc/umtx.c). */
typedef struct mb_thr_new_args {
    uint64_t start_func;
    uint64_t arg;
    uint64_t stack_base;
    uint64_t stack_size;
    uint64_t tls_base;
    uint64_t child_tid_ua;
    uint64_t parent_tid_ua;
} mb_thr_new_args_t;

[[nodiscard]] mb_errno_t mb_proc_thr_new(mb_proc_t *MB_NONNULL p,
                                         const mb_thr_new_args_t *MB_NONNULL args,
                                         int64_t *MB_NONNULL out_lwpid);
[[noreturn]] void mb_proc_thr_exit(mb_proc_t *MB_NONNULL p, uint64_t state_ua);
int64_t mb_proc_thr_self(mb_proc_t *MB_NONNULL p);
[[nodiscard]] mb_errno_t mb_proc_thr_kill(mb_proc_t *MB_NONNULL p, int64_t lwpid, int signo);
[[nodiscard]] mb_errno_t mb_proc_thr_wake(mb_proc_t *MB_NONNULL p, int64_t lwpid);
[[nodiscard]] mb_errno_t mb_proc_thr_suspend(mb_proc_t *MB_NONNULL p, bool has_timeout,
                                             uint64_t timeout_ns, mb_sleepable_t *MB_NONNULL ctx)
    MB_REQUIRES(ctx);
void mb_proc_thr_set_name(mb_proc_t *MB_NONNULL p, int64_t lwpid, const char *MB_NONNULL name);

/* umtx synchronization (services/proc/umtx.c). */
[[nodiscard]] mb_errno_t mb_umtx_op(mb_proc_t *MB_NONNULL p, mb_proc_thread_t *MB_NULLABLE pt,
                                    uint64_t obj_ua, int op, uint64_t val, uint64_t uaddr1,
                                    uint64_t uaddr2, mb_sleepable_t *MB_NONNULL ctx)
    MB_REQUIRES(ctx);
void mb_umtx_cleanup_robust(mb_proc_t *MB_NONNULL p, mb_proc_thread_t *MB_NONNULL pt);
void mb_umtx_wake_addr(mb_proc_t *MB_NONNULL p, uint64_t addr_ua, uint32_t count);

/* Process groups, sessions, credentials, cwd, chroot, priority. */
[[nodiscard]] mb_errno_t mb_proc_setpgid(mb_proc_t *MB_NONNULL cur, int32_t pid, int32_t pgid);
[[nodiscard]] mb_errno_t mb_proc_setsid(mb_proc_t *MB_NONNULL cur, int32_t *MB_NONNULL out_sid);
[[nodiscard]] mb_errno_t mb_proc_getsid(mb_proc_t *MB_NONNULL cur, int32_t pid,
                                        int32_t *MB_NONNULL out_sid);
[[nodiscard]] mb_errno_t mb_proc_getpgid(mb_proc_t *MB_NONNULL cur, int32_t pid,
                                         int32_t *MB_NONNULL out_pgid);
mb_vnode_t *MB_NULLABLE mb_proc_get_cwd(mb_proc_t *MB_NONNULL p);
void mb_proc_set_cwd(mb_proc_t *MB_NONNULL p, mb_vnode_t *MB_NONNULL dir);
[[nodiscard]] mb_errno_t mb_proc_chroot(mb_proc_t *MB_NONNULL p, mb_vnode_t *MB_NONNULL new_root,
                                        const mb_auth_token_t *MB_NONNULL auth);
mb_cred_t *MB_NONNULL mb_proc_get_cred(mb_proc_t *MB_NONNULL p);
[[nodiscard]] mb_errno_t mb_proc_set_uids(mb_proc_t *MB_NONNULL p, int64_t ruid, int64_t euid,
                                          int64_t suid);
[[nodiscard]] mb_errno_t mb_proc_set_gids(mb_proc_t *MB_NONNULL p, int64_t rgid, int64_t egid,
                                          int64_t sgid);
[[nodiscard]] mb_errno_t mb_proc_set_groups(mb_proc_t *MB_NONNULL p, const uint32_t *MB_NULLABLE g,
                                            size_t ngroups);
[[nodiscard]] mb_errno_t mb_proc_set_login(mb_proc_t *MB_NONNULL p, const char *MB_NONNULL name);
[[nodiscard]] mb_errno_t mb_proc_set_loginclass(mb_proc_t *MB_NONNULL p,
                                                const char *MB_NONNULL name);
void mb_proc_enter_cap_mode(mb_proc_t *MB_NONNULL p);
bool mb_proc_in_cap_mode(mb_proc_t *MB_NONNULL p);

/* Signals, job control, ptrace, ktrace. */
[[nodiscard]] mb_errno_t mb_proc_kill(mb_proc_t *MB_NULLABLE sender, int32_t pid, int signo);
void mb_proc_kill_pgrp(int32_t pgrp, int signo);
void mb_proc_post_signal(mb_proc_t *MB_NONNULL p, int signo);
void mb_proc_before_user_return(mb_trapframe_t *MB_NONNULL tf);
void mb_proc_on_user_exception(const mb_trap_info_t *MB_NONNULL info,
                               mb_trapframe_t *MB_NONNULL tf);
[[nodiscard]] mb_errno_t mb_proc_sigreturn(mb_proc_t *MB_NONNULL p, uint64_t uctx_ua,
                                           mb_trapframe_t *MB_NONNULL tf);
[[nodiscard]] mb_errno_t mb_proc_ptrace(mb_proc_t *MB_NONNULL caller, int req, int32_t pid,
                                        uint64_t addr, int data, int *MB_NONNULL out_ret,
                                        mb_sleepable_t *MB_NONNULL ctx) MB_REQUIRES(ctx);
void mb_proc_ktrace_emit(mb_proc_t *MB_NONNULL p, uint16_t type, const void *MB_NULLABLE payload,
                         size_t len, mb_sleepable_t *MB_NONNULL ctx) MB_REQUIRES(ctx);

#endif /* MB_SERVICES_PROC_H */
