/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026, James R Kane */
/*
 * Process lifecycle, 1:1 SMP threads (libthr), fork/vfork, exit/reparent,
 * wait4/wait6 (with WUNTRACED/WCONTINUED), process groups/sessions,
 * credential transitions, visibility iterators, ptrace, and ktrace
 * (docs/lld/{process-lifecycle,umtx,authorization}.md). Zero raw lines.
 */

#include <arch/platform.h>
#include <arch/user.h>
#include <core/mem.h>
#include <mb/log.h>
#include <mb/mem.h>
#include <services/event.h>
#include <services/jail.h>
#include <services/proc.h>
#include <services/security.h>

static mb_spinlock_t g_proctree_lock = MB_SPINLOCK_INIT_RANK(MB_RANK_PROCTREE);
static mb_list_t g_all_procs MB_GUARDED_BY(g_proctree_lock);
static mb_proc_t *MB_NULLABLE g_init_proc MB_GUARDED_BY(g_proctree_lock) = nullptr;
static int32_t g_next_pid MB_GUARDED_BY(g_proctree_lock) = 1;
static int32_t g_last_pid MB_GUARDED_BY(g_proctree_lock) = 1;
static atomic_int_least64_t g_next_lwpid = 100001LL;
static bool g_proc_inited = false;

static void sigpipe_current_cb(void) {
    mb_proc_t *p = mb_current_proc();
    if (p != nullptr) {
        mb_proc_post_signal(p, MB_SIGPIPE);
    }
}

static bool has_pending_sig_cb(void) {
    mb_proc_t *p = mb_current_proc();
    if (p == nullptr) {
        return false;
    }
    mb_spin_lock(&p->lock);
    bool has = mb_sigstate_has_deliverable(&p->sigs);
    mb_spin_unlock(&p->lock);
    return has;
}

static mb_tty_t *MB_NULLABLE current_ctty_cb(void) {
    mb_proc_t *p = mb_current_proc();
    if (p == nullptr) {
        return nullptr;
    }
    mb_spin_lock(&p->lock);
    mb_tty_t *ct = p->ctty;
    mb_spin_unlock(&p->lock);
    return ct;
}

static void procdesc_close_cb(int32_t child_pid) {
    if (child_pid > 1) {
        (void)mb_proc_kill(nullptr, child_pid, MB_SIGKILL);
    }
}

static mb_vnode_t *MB_NULLABLE current_root_cb(void) {
    mb_proc_t *p = mb_current_proc();
    if (p == nullptr) {
        return nullptr;
    }
    mb_spin_lock(&p->lock);
    mb_vnode_t *rd = p->root_dir;
    if (rd != nullptr) {
        mb_vnode_retain(rd);
    }
    mb_spin_unlock(&p->lock);
    return rd;
}

void mb_proc_init(void) MB_REQUIRES(!&g_proctree_lock) {
    if (g_proc_inited) {
        return;
    }
    mb_spin_lock(&g_proctree_lock);
    mb_list_init(&g_all_procs);
    g_init_proc = nullptr;
    g_next_pid = 1;
    g_last_pid = 1;
    mb_spin_unlock(&g_proctree_lock);
    mb_vfs_set_sigpipe_cb(sigpipe_current_cb);
    mb_vfs_set_pending_sig_cb(has_pending_sig_cb);
    mb_vfs_set_ctty_cb(current_ctty_cb);
    mb_vfs_set_procdesc_close_cb(procdesc_close_cb);
    mb_vfs_set_proc_root_cb(current_root_cb);
    mb_tty_set_sig_cb(mb_proc_kill_pgrp);
    g_proc_inited = true;
}

mb_proc_t *MB_NULLABLE mb_current_proc(void) {
    mb_thread_t *t = mb_current_thread();
    return (mb_proc_t *)t->proc;
}

mb_proc_thread_t *MB_NULLABLE mb_current_proc_thread(void) {
    mb_thread_t *t = mb_current_thread();
    return (mb_proc_thread_t *)t->proc_thread;
}

void mb_proc_retain(mb_proc_t *MB_NONNULL p) {
    mb_ref_acquire(&p->refs);
}

void mb_pt_retain(mb_proc_thread_t *MB_NONNULL pt) {
    mb_ref_acquire(&pt->refs);
}

void mb_pt_release(mb_proc_thread_t *MB_NONNULL pt) {
    if (!mb_ref_release(&pt->refs)) {
        return;
    }
    mb_kfree(pt, sizeof(*pt), alignof(mb_proc_thread_t));
}

static mb_proc_thread_t *MB_NULLABLE pt_alloc(mb_proc_t *MB_NONNULL p) {
    mb_proc_thread_t *pt =
        (mb_proc_thread_t *)mb_kmalloc(sizeof(mb_proc_thread_t), alignof(mb_proc_thread_t));
    if (pt == nullptr) {
        return nullptr;
    }
    memset(pt, 0, sizeof(*pt));
    mb_ref_init(&pt->refs, 1U);
    pt->lwpid = atomic_fetch_add_explicit(&g_next_lwpid, 1LL, memory_order_acq_rel);
    pt->proc = p;
    mb_list_init(&pt->proc_link);
    return pt;
}

void mb_proc_release(mb_proc_t *MB_NONNULL p) {
    if (!mb_ref_release(&p->refs)) {
        return;
    }
    if (p->vmspace != nullptr) {
        mb_vmspace_release(p->vmspace);
        p->vmspace = nullptr;
    }
    if (p->fds != nullptr) {
        mb_fdtable_release(p->fds);
        p->fds = nullptr;
    }
    mb_spin_lock(&p->lock);
    mb_vnode_t *cwd = p->cwd;
    p->cwd = nullptr;
    mb_vnode_t *rdir = p->root_dir;
    p->root_dir = nullptr;
    mb_cred_t *cred = p->cred;
    mb_file_t *ktf = p->ktrace_file;
    p->ktrace_file = nullptr;
    mb_proc_thread_t *main_pt = p->main_pt;
    p->main_pt = nullptr;
    mb_spin_unlock(&p->lock);
    if (cwd != nullptr) {
        mb_vnode_release(cwd);
    }
    if (rdir != nullptr) {
        mb_vnode_release(rdir);
    }
    if (ktf != nullptr) {
        mb_file_release(ktf);
    }
    if (main_pt != nullptr) {
        mb_pt_release(main_pt);
    }
    mb_cred_release(cred);
    mb_kfree(p, sizeof(*p), alignof(mb_proc_t));
}

static void init_default_rlimits(mb_rlimit_t rlimits[MB_NONNULL static MB_RLIM_NLIMITS]) {
    constexpr uint64_t RLIM_INF = 0x7fffffffffffffffULL;
    for (size_t i = 0U; i < MB_RLIM_NLIMITS; i++) {
        rlimits[i].rlim_cur = RLIM_INF;
        rlimits[i].rlim_max = RLIM_INF;
    }
    /* RLIMIT_STACK (3) = 8 MiB, RLIMIT_NOFILE (8) = MB_MAX_FDS */
    rlimits[3].rlim_cur = 8ULL * 1024ULL * 1024ULL;
    rlimits[3].rlim_max = 64ULL * 1024ULL * 1024ULL;
    rlimits[8].rlim_cur = MB_MAX_FDS;
    rlimits[8].rlim_max = MB_MAX_FDS;
}

static mb_proc_t *MB_NULLABLE proc_alloc_base(mb_cred_t *MB_NONNULL cred, mb_vnode_t *MB_NULLABLE cwd,
                                              mb_fdtable_t *MB_NONNULL fds,
                                              mb_vmspace_t *MB_NONNULL vs) {
    mb_proc_t *p = (mb_proc_t *)mb_kmalloc(sizeof(*p), alignof(mb_proc_t));
    if (p == nullptr) {
        return nullptr;
    }
    memset(p, 0, sizeof(*p));
    mb_ref_init(&p->refs, 1U);
    mb_spin_init_rank(&p->lock, MB_RANK_PROC);
    p->start_ticks = arch_ticks_now();

    mb_proc_thread_t *pt = pt_alloc(p);
    if (pt == nullptr) {
        mb_kfree(p, sizeof(*p), alignof(mb_proc_t));
        return nullptr;
    }

    mb_spin_lock(&p->lock);
    p->state = MB_PROC_MAKING;
    p->umask = 022U;
    mb_sigstate_init(&p->sigs);
    init_default_rlimits(p->rlimits);
    p->cred = cred;
    atomic_init(&p->fast_flags, cred->cap_mode ? MB_PFLAG_CAPMODE : 0U);
    p->cwd = cwd;
    if (cwd != nullptr) {
        mb_vnode_retain(cwd);
    }
    mb_wait_list_init(&p->stop_waiters);
    mb_list_init(&p->threads);
    mb_list_push_back(&p->threads, &pt->proc_link);
    p->thread_count = 1U;
    mb_spin_unlock(&p->lock);

    p->main_pt = pt;
    p->fds = fds;
    p->vmspace = vs;
    mb_list_init(&p->children);
    mb_wait_list_init(&p->wait_children);
    return p;
}

/* ---------------- Credential-Filtered Visibility Iterators ---------------- */

static bool proc_visible_to(const mb_cred_t *MB_NONNULL viewer, mb_proc_t *MB_NONNULL target) {
    mb_spin_lock(&target->lock);
    mb_cred_t *tc = target->cred;
    mb_cred_retain(tc);
    mb_spin_unlock(&target->lock);

    bool ok = (viewer->jail_id == 0U || mb_jail_is_descendant(viewer->jail_id, tc->jail_id)) &&
              mb_mac_check_proc_visible(viewer, tc);
    mb_cred_release(tc);
    return ok;
}

void mb_proc_for_each_visible(const mb_cred_t *MB_NONNULL viewer, mb_proc_iter_fn MB_NONNULL cb,
                              void *MB_NULLABLE ctx) MB_REQUIRES(!&g_proctree_lock) {
    mb_proc_t *snap[128];
    size_t n = 0U;

    mb_spin_lock(&g_proctree_lock);
    MB_LIST_FOR_EACH(pos, &g_all_procs) {
        mb_proc_t *p = MB_CONTAINER_OF(pos, mb_proc_t, all_link);
        if (proc_visible_to(viewer, p) && n < MB_ARRAY_LEN(snap)) {
            mb_proc_retain(p);
            snap[n++] = p;
        }
    }
    mb_spin_unlock(&g_proctree_lock);

    for (size_t i = 0U; i < n; i++) {
        bool cont = cb(snap[i], ctx);
        if (!cont) {
            for (size_t j = i; j < n; j++) {
                mb_proc_release(snap[j]);
            }
            return;
        }
        mb_proc_release(snap[i]);
    }
}

mb_proc_t *MB_NULLABLE mb_proc_find_visible(const mb_cred_t *MB_NONNULL viewer, int32_t pid)
    MB_REQUIRES(!&g_proctree_lock) {
    mb_proc_t *found = nullptr;
    mb_spin_lock(&g_proctree_lock);
    MB_LIST_FOR_EACH(pos, &g_all_procs) {
        mb_proc_t *p = MB_CONTAINER_OF(pos, mb_proc_t, all_link);
        if (p->pid == pid && proc_visible_to(viewer, p)) {
            mb_proc_retain(p);
            found = p;
            break;
        }
    }
    mb_spin_unlock(&g_proctree_lock);
    return found;
}

int32_t mb_proc_last_pid(void) MB_REQUIRES(!&g_proctree_lock) {
    mb_spin_lock(&g_proctree_lock);
    int32_t lp = g_last_pid;
    mb_spin_unlock(&g_proctree_lock);
    return lp;
}

/* ---------------- PID 1 (init) Startup ---------------- */

typedef struct {
    mb_proc_t *MB_NONNULL proc;
    char exec_path[256];
    char argv_buf[16][128];
    size_t argc;
    char env_buf[16][128];
    size_t envc;
} init_boot_args_t;

static void init_thread_entry(void *MB_NULLABLE arg) {
    init_boot_args_t *ia = (init_boot_args_t *)arg;
    mb_proc_t *p = ia->proc;
    mb_thread_t *th = mb_current_thread();
    th->proc = p;
    th->proc_thread = p->main_pt;
    th->vmspace = p->vmspace;
    p->main_thread = th;
    if (p->main_pt != nullptr) {
        p->main_pt->kthread = th;
    }
    mb_vmspace_activate(p->vmspace);

    const char *argv[17];
    for (size_t i = 0U; i < ia->argc && i < 16U; i++) {
        argv[i] = ia->argv_buf[i];
    }
    argv[ia->argc] = nullptr;

    const char *envp[17];
    for (size_t i = 0U; i < ia->envc && i < 16U; i++) {
        envp[i] = ia->env_buf[i];
    }
    envp[ia->envc] = nullptr;

    mb_sleepable_t can_sleep = {};
    mb_sleepable_acquire(&can_sleep);
    mb_trapframe_t tf = {};
    mb_errno_t err = mb_proc_execve(p, ia->exec_path, argv, envp, &tf, &can_sleep);
    mb_sleepable_release(&can_sleep);

    mb_kfree(ia, sizeof(*ia), alignof(init_boot_args_t));
    if (mb_is_err(err)) {
        mb_logf("init: execve failed: %s\n", mb_errno_name(err));
        mb_proc_exit(p, 127, 0);
    }
    arch_user_enter(&tf);
}

mb_errno_t mb_proc_spawn_init(const char *MB_NONNULL exec_path,
                              const char *MB_NULLABLE const *MB_NONNULL argv,
                              const char *MB_NULLABLE const *MB_NONNULL envp,
                              mb_proc_t *MB_NULLABLE *MB_NULLABLE out_init)
    MB_REQUIRES(!&g_proctree_lock) {
    mb_proc_init();

    mb_cred_t *cred = mb_cred_create_root();
    mb_fdtable_t *fds = mb_fdtable_create();
    mb_vmspace_t *vs = nullptr;
    if (cred == nullptr || fds == nullptr || mb_is_err(mb_vmspace_create(&vs)) || vs == nullptr) {
        if (cred != nullptr) {
            mb_cred_release(cred);
        }
        if (fds != nullptr) {
            mb_fdtable_release(fds);
        }
        return MB_ENOMEM;
    }

    /* Wire stdin(0), stdout(1), stderr(2) to console TTY. */
    mb_file_t *con = nullptr;
    mb_errno_t err = mb_vfs_open_at(nullptr, "/dev/console", MB_O_RDWR, 0U, 0U, 0U, &con);
    if (mb_is_err(err) || con == nullptr) {
        con = mb_file_alloc_tty(mb_tty_console(), nullptr, MB_O_RDWR);
    }
    if (con != nullptr) {
        (void)mb_fd_install_at(fds, 0, con, 0U, MB_CAP_ALL);
        (void)mb_fd_install_at(fds, 1, con, 0U, MB_CAP_ALL);
        (void)mb_fd_install_at(fds, 2, con, 0U, MB_CAP_ALL);
        mb_file_release(con);
    }

    mb_vnode_t *root_vp = mb_vfs_root();
    mb_proc_t *p = proc_alloc_base(cred, root_vp, fds, vs);
    if (root_vp != nullptr) {
        mb_vnode_release(root_vp);
    }
    if (p == nullptr) {
        mb_cred_release(cred);
        mb_fdtable_release(fds);
        mb_vmspace_release(vs);
        return MB_ENOMEM;
    }

    p->pid = 1;
    p->ppid = 0;
    p->pgrp = 1;
    p->sid = 1;
    memcpy(p->comm, "init", 5U);
    mb_spin_lock(&p->lock);
    p->state = MB_PROC_ALIVE;
    p->ctty = mb_tty_console();
    p->is_reaper = true;
    mb_spin_unlock(&p->lock);
    mb_tty_set_session(mb_tty_console(), 1, 1);

    mb_spin_lock(&g_proctree_lock);
    g_next_pid = 2;
    g_last_pid = 1;
    g_init_proc = p;
    mb_list_push_back(&g_all_procs, &p->all_link);
    mb_spin_unlock(&g_proctree_lock);

    init_boot_args_t *ia = (init_boot_args_t *)mb_kmalloc(sizeof(*ia), alignof(init_boot_args_t));
    if (ia == nullptr) {
        return MB_ENOMEM;
    }
    memset(ia, 0, sizeof(*ia));
    ia->proc = p;
    size_t plen = strnlen(exec_path, sizeof(ia->exec_path) - 1U);
    memcpy(ia->exec_path, exec_path, plen);

    for (size_t i = 0U; i < 16U && argv[i] != nullptr; i++) {
        size_t l = strnlen(argv[i], 127U);
        memcpy(ia->argv_buf[i], argv[i], l);
        ia->argc++;
    }
    for (size_t i = 0U; i < 16U && envp[i] != nullptr; i++) {
        size_t l = strnlen(envp[i], 127U);
        memcpy(ia->env_buf[i], envp[i], l);
        ia->envc++;
    }

    if (out_init != nullptr) {
        mb_proc_retain(p);
        *out_init = p;
    }

    err = mb_thread_spawn("init", init_thread_entry, ia, MB_PRIO_NORMAL, MB_CPU_NONE, nullptr);
    if (mb_is_err(err)) {
        mb_kfree(ia, sizeof(*ia), alignof(init_boot_args_t));
        return err;
    }
    return MB_OK;
}

/* ---------------- fork(2) / vfork(2) ---------------- */

static void fork_child_entry(void *MB_NULLABLE arg) {
    mb_proc_t *child = (mb_proc_t *)arg;
    mb_thread_t *th = mb_current_thread();
    th->proc = child;
    th->proc_thread = child->main_pt;
    th->vmspace = child->vmspace;
    th->user_tls = child->fork_tls;
    child->main_thread = th;
    if (child->main_pt != nullptr) {
        child->main_pt->kthread = th;
        child->main_pt->tls_base = child->fork_tls;
    }
    mb_vmspace_activate(child->vmspace);
    arch_user_set_tls(child->fork_tls);
    memcpy(th->fpu_state, child->fork_fpu, sizeof(th->fpu_state));
    arch_fpu_restore(th->fpu_state);

    mb_trapframe_t tf = child->fork_tf;
    arch_user_enter(&tf);
}

static void proc_set_sigs_unpublished(mb_proc_t *MB_NONNULL child,
                                      const mb_sigstate_t *MB_NONNULL src)
    __attribute__((no_thread_safety_analysis)) {
    /* Sound: child is not yet linked into g_all_procs or spawned, so no concurrent reader exists. */
    child->sigs = *src;
}

mb_errno_t mb_proc_fork(mb_proc_t *MB_NONNULL parent, const mb_trapframe_t *MB_NONNULL tf,
                        int32_t *MB_NONNULL out_child_pid, mb_sleepable_t *MB_NONNULL ctx)
    MB_REQUIRES(ctx) MB_REQUIRES(!&g_proctree_lock) {
    if (parent->vmspace == nullptr || parent->fds == nullptr) {
        return MB_EINVAL;
    }
    mb_errno_t rerr = mb_rctl_enforce_proc(parent, MB_RCTL_RES_MAXPROC, 1LL);
    if (mb_is_err(rerr)) {
        return rerr;
    }

    mb_vmspace_t *child_vs = nullptr;
    mb_errno_t err = mb_vmspace_fork(parent->vmspace, &child_vs, ctx);
    if (mb_is_err(err) || child_vs == nullptr) {
        return mb_is_err(err) ? err : MB_ENOMEM;
    }

    mb_fdtable_t *child_fds = mb_fdtable_clone(parent->fds);
    if (child_fds == nullptr) {
        mb_vmspace_release(child_vs);
        return MB_ENOMEM;
    }

    mb_spin_lock(&parent->lock);
    mb_cred_t *child_cred = mb_cred_clone(parent->cred);
    mb_vnode_t *cwd = parent->cwd;
    if (cwd != nullptr) {
        mb_vnode_retain(cwd);
    }
    mb_vnode_t *rdir = parent->root_dir;
    if (rdir != nullptr) {
        mb_vnode_retain(rdir);
    }
    uint32_t umask = parent->umask;
    mb_tty_t *ctty = parent->ctty;
    mb_rlimit_t rlims[MB_RLIM_NLIMITS];
    memcpy(rlims, parent->rlimits, sizeof(rlims));
    mb_spin_unlock(&parent->lock);

    if (child_cred == nullptr) {
        if (cwd != nullptr) {
            mb_vnode_release(cwd);
        }
        if (rdir != nullptr) {
            mb_vnode_release(rdir);
        }
        mb_fdtable_release(child_fds);
        mb_vmspace_release(child_vs);
        return MB_ENOMEM;
    }

    mb_proc_t *child = proc_alloc_base(child_cred, cwd, child_fds, child_vs);
    if (cwd != nullptr) {
        mb_vnode_release(cwd);
    }
    if (child == nullptr) {
        if (rdir != nullptr) {
            mb_vnode_release(rdir);
        }
        mb_cred_release(child_cred);
        mb_fdtable_release(child_fds);
        mb_vmspace_release(child_vs);
        return MB_ENOMEM;
    }

    /* Child is not published yet, so copy parent's signal table directly without heap temp. */
    mb_spin_lock(&parent->lock);
    proc_set_sigs_unpublished(child, &parent->sigs);
    mb_spin_unlock(&parent->lock);

    mb_spin_lock(&child->lock);
    child->root_dir = rdir;
    child->umask = umask;
    mb_sigset_empty(&child->sigs.pending);
    child->ctty = ctty;
    memcpy(child->rlimits, rlims, sizeof(rlims));
    child->state = MB_PROC_ALIVE;
    mb_spin_unlock(&child->lock);

    uint32_t child_jid = child_cred->jail_id;
    mb_jail_on_proc_fork(child_jid);

    memcpy(child->comm, parent->comm, sizeof(child->comm));
    size_t eplen = strnlen(parent->exec_path, sizeof(parent->exec_path) - 1U);
    memcpy(child->exec_path, parent->exec_path, eplen + 1U);
    child->args_flat_len = parent->args_flat_len;
    if (parent->args_flat_len > 0U && parent->args_flat_len <= sizeof(child->args_flat)) {
        memcpy(child->args_flat, parent->args_flat, parent->args_flat_len);
    }
    child->fork_tf = *tf;
    arch_tf_set_fork_child(&child->fork_tf);
    child->fork_tls = arch_user_get_tls();
    arch_fpu_save(child->fork_fpu);

    mb_spin_lock(&g_proctree_lock);
    int32_t pid = g_next_pid++;
    if (g_next_pid > 99999) {
        g_next_pid = 2;
    }
    g_last_pid = pid;
    child->pid = pid;
    child->ppid = parent->pid;
    child->pgrp = parent->pgrp;
    child->sid = parent->sid;
    child->parent = parent;
    mb_list_push_back(&g_all_procs, &child->all_link);
    mb_list_push_back(&parent->children, &child->sibling_link);
    mb_spin_unlock(&g_proctree_lock);

    err = mb_thread_spawn(child->comm, fork_child_entry, child, MB_PRIO_NORMAL, MB_CPU_NONE,
                          nullptr);
    if (mb_is_err(err)) {
        mb_spin_lock(&g_proctree_lock);
        mb_list_remove(&child->all_link);
        mb_list_remove(&child->sibling_link);
        mb_spin_unlock(&g_proctree_lock);
        mb_jail_on_proc_exit(child_jid);
        mb_proc_release(child);
        return err;
    }

    mb_kq_notify_proc(parent->pid, MB_NOTE_FORK, (int64_t)pid);
    *out_child_pid = pid;
    return MB_OK;
}

/* ---------------- 1:1 libthr Multithreading ---------------- */

static void thr_child_entry(void *MB_NULLABLE arg) {
    mb_proc_thread_t *pt = (mb_proc_thread_t *)arg;
    mb_proc_t *p = pt->proc;
    mb_thread_t *th = mb_current_thread();
    th->proc = p;
    th->proc_thread = pt;
    mb_vmspace_t *vs = p->vmspace;
    if (vs != nullptr) {
        mb_vmspace_retain(vs);
    }
    th->vmspace = vs;
    th->user_tls = pt->tls_base;
    pt->kthread = th;
    mb_vmspace_activate(vs);
    arch_user_set_tls(pt->tls_base);

    mb_trapframe_t tf = pt->start_tf;
    arch_user_enter(&tf);
}

mb_errno_t mb_proc_thr_new(mb_proc_t *MB_NONNULL p, const mb_thr_new_args_t *MB_NONNULL args,
                           int64_t *MB_NONNULL out_lwpid) {
    if (args->start_func == 0ULL || args->stack_base == 0ULL || args->stack_size < 4096ULL) {
        return MB_EINVAL;
    }
    mb_proc_thread_t *pt = pt_alloc(p);
    if (pt == nullptr) {
        return MB_ENOMEM;
    }
    pt->tls_base = args->tls_base;
    pt->child_tid_ua = args->child_tid_ua;
    uint64_t top_sp = (args->stack_base + args->stack_size) & ~15ULL;
    arch_user_init_frame(&pt->start_tf, args->start_func, top_sp, args->arg);
    arch_tf_set_tls(&pt->start_tf, args->tls_base);

    int64_t tid = pt->lwpid;
    if (args->parent_tid_ua != 0ULL) {
        (void)arch_copyout(&tid, args->parent_tid_ua, sizeof(tid));
    }
    if (args->child_tid_ua != 0ULL) {
        (void)arch_copyout(&tid, args->child_tid_ua, sizeof(tid));
    }

    mb_proc_retain(p);
    mb_spin_lock(&p->lock);
    mb_list_push_back(&p->threads, &pt->proc_link);
    p->thread_count++;
    mb_spin_unlock(&p->lock);

    mb_errno_t err =
        mb_thread_spawn(p->comm, thr_child_entry, pt, MB_PRIO_NORMAL, MB_CPU_NONE, nullptr);
    if (mb_is_err(err)) {
        mb_spin_lock(&p->lock);
        mb_list_remove(&pt->proc_link);
        if (p->thread_count > 0U) {
            p->thread_count--;
        }
        mb_spin_unlock(&p->lock);
        mb_proc_release(p);
        mb_pt_release(pt);
        return err;
    }

    *out_lwpid = tid;
    return MB_OK;
}

[[noreturn]] void mb_proc_thr_exit(mb_proc_t *MB_NONNULL p, uint64_t state_ua) {
    mb_proc_thread_t *pt = mb_current_proc_thread();
    if (pt != nullptr) {
        mb_umtx_cleanup_robust(p, pt);
    }
    if (state_ua != 0ULL) {
        int64_t exited = 1LL;
        (void)arch_copyout(&exited, state_ua, sizeof(exited));
        mb_umtx_wake_addr(p, state_ua, 0x7fffffffU);
    }

    bool last_thread = false;
    mb_spin_lock(&p->lock);
    if (pt != nullptr && pt != p->main_pt) {
        pt->exiting = true;
        mb_list_remove(&pt->proc_link);
    }
    if (p->thread_count > 0U) {
        p->thread_count--;
    }
    last_thread = (p->thread_count == 0U);
    mb_spin_unlock(&p->lock);

    if (last_thread) {
        mb_proc_exit(p, 0, 0);
    }

    mb_thread_t *th = mb_current_thread();
    mb_vmspace_t *held_vs = th->vmspace;
    th->vmspace = nullptr;
    mb_vmspace_activate(nullptr);
    if (held_vs != nullptr && pt != p->main_pt) {
        mb_vmspace_release(held_vs);
    }
    th->proc = nullptr;
    th->proc_thread = nullptr;
    if (pt != nullptr && pt != p->main_pt) {
        mb_pt_release(pt);
    }
    mb_proc_release(p);
    mb_thread_exit();
}

int64_t mb_proc_thr_self(mb_proc_t *MB_NONNULL p) {
    mb_proc_thread_t *pt = mb_current_proc_thread();
    if (pt != nullptr) {
        return pt->lwpid;
    }
    if (p->main_pt != nullptr) {
        return p->main_pt->lwpid;
    }
    return 100000LL + (int64_t)p->pid;
}

mb_errno_t mb_proc_thr_kill(mb_proc_t *MB_NONNULL p, int64_t lwpid, int signo) {
    (void)lwpid;
    if (signo == 0) {
        return MB_OK;
    }
    mb_proc_post_signal(p, signo);
    return MB_OK;
}

mb_errno_t mb_proc_thr_wake(mb_proc_t *MB_NONNULL p, int64_t lwpid) {
    mb_spin_lock(&p->lock);
    MB_LIST_FOR_EACH(pos, &p->threads) {
        mb_proc_thread_t *pt = MB_CONTAINER_OF(pos, mb_proc_thread_t, proc_link);
        if (pt->lwpid == lwpid || lwpid == 0LL) {
            pt->thr_woken = true;
            mb_wait_wake_all(&p->stop_waiters);
            mb_spin_unlock(&p->lock);
            return MB_OK;
        }
    }
    mb_spin_unlock(&p->lock);
    return MB_ESRCH;
}

mb_errno_t mb_proc_thr_suspend(mb_proc_t *MB_NONNULL p, bool has_timeout, uint64_t timeout_ns,
                               mb_sleepable_t *MB_NONNULL ctx) MB_REQUIRES(ctx) {
    mb_proc_thread_t *pt = mb_current_proc_thread();
    if (pt == nullptr) {
        return MB_OK;
    }
    uint64_t freq = arch_ticks_freq();
    uint64_t deadline = 0ULL;
    if (has_timeout) {
        uint64_t dt = (freq > 0ULL) ? ((timeout_ns / 1000000000ULL) * freq +
                                       ((timeout_ns % 1000000000ULL) * freq) / 1000000000ULL)
                                    : (timeout_ns / 1000ULL);
        deadline = arch_ticks_now() + dt;
    }

    mb_spin_lock(&p->lock);
    while (!pt->thr_woken) {
        if (has_timeout && arch_ticks_now() >= deadline) {
            mb_spin_unlock(&p->lock);
            return MB_ETIMEDOUT;
        }
        if (mb_sigstate_has_deliverable(&p->sigs)) {
            mb_spin_unlock(&p->lock);
            return MB_EINTR;
        }
        mb_wait_sleep(&p->lock, &p->stop_waiters, has_timeout ? deadline : 0ULL, ctx);
    }
    pt->thr_woken = false;
    mb_spin_unlock(&p->lock);
    return MB_OK;
}

void mb_proc_thr_set_name(mb_proc_t *MB_NONNULL p, int64_t lwpid, const char *MB_NONNULL name) {
    mb_spin_lock(&p->lock);
    MB_LIST_FOR_EACH(pos, &p->threads) {
        mb_proc_thread_t *pt = MB_CONTAINER_OF(pos, mb_proc_thread_t, proc_link);
        if (pt->lwpid == lwpid || lwpid == 0LL) {
            size_t nl = strnlen(name, sizeof(pt->name) - 1U);
            memcpy(pt->name, name, nl);
            pt->name[nl] = '\0';
            break;
        }
    }
    mb_spin_unlock(&p->lock);
}

/* ---------------- exit(2) & Reparenting ---------------- */

[[noreturn]] void mb_proc_exit(mb_proc_t *MB_NONNULL p, int exit_code, int term_sig)
    MB_REQUIRES(!&g_proctree_lock) {
    int32_t status = (term_sig != 0) ? (term_sig & 0x7f) : ((exit_code & 0xff) << 8);

    mb_proc_thread_t *pt = mb_current_proc_thread();
    mb_thread_t *th = mb_current_thread();

    mb_spin_lock(&p->lock);
    bool already_exiting = (p->state == MB_PROC_EXITING || p->state == MB_PROC_ZOMBIE ||
                            p->state == MB_PROC_GONE);
    if (!already_exiting) {
        p->state = MB_PROC_EXITING;
    }
    mb_spin_unlock(&p->lock);

    if (already_exiting) {
        mb_vmspace_t *held_vs = th->vmspace;
        th->vmspace = nullptr;
        mb_vmspace_activate(nullptr);
        if (held_vs != nullptr && pt != p->main_pt) {
            mb_vmspace_release(held_vs);
        }
        th->proc = nullptr;
        th->proc_thread = nullptr;
        if (pt != nullptr && pt != p->main_pt) {
            mb_pt_release(pt);
            mb_proc_release(p);
        }
        mb_thread_exit();
    }

    if (pt != nullptr) {
        mb_umtx_cleanup_robust(p, pt);
    }

    mb_vmspace_t *held_vs = th->vmspace;
    th->vmspace = nullptr;
    mb_vmspace_activate(nullptr);
    if (held_vs != nullptr && pt != p->main_pt) {
        mb_vmspace_release(held_vs);
    }

    mb_fdtable_t *fds = p->fds;
    p->fds = nullptr;
    mb_vmspace_t *vs = p->vmspace;
    p->vmspace = nullptr;

    if (fds != nullptr) {
        mb_fdtable_release(fds);
    }
    if (vs != nullptr) {
        mb_vmspace_release(vs);
    }

    mb_spin_lock(&p->lock);
    uint32_t exit_jid = p->cred->jail_id;
    mb_spin_unlock(&p->lock);
    mb_jail_on_proc_exit(exit_jid);

    mb_proc_t *parent_to_signal = nullptr;

    mb_spin_lock(&g_proctree_lock);
    mb_spin_lock(&p->lock);
    p->exit_status = status;
    p->state = MB_PROC_ZOMBIE;
    mb_wait_wake_all(&p->stop_waiters);
    mb_spin_unlock(&p->lock);

    if (g_init_proc != nullptr && g_init_proc != p) {
        while (!mb_list_empty(&p->children)) {
            mb_list_t *node = mb_list_pop_front(&p->children);
            if (node != nullptr) {
                mb_proc_t *ch = MB_CONTAINER_OF(node, mb_proc_t, sibling_link);
                ch->parent = g_init_proc;
                ch->ppid = g_init_proc->pid;
                mb_list_push_back(&g_init_proc->children, &ch->sibling_link);
            }
        }
        mb_wait_wake_all(&g_init_proc->wait_children);
    }

    if (p->parent != nullptr) {
        mb_wait_wake_all(&p->parent->wait_children);
        parent_to_signal = p->parent;
        mb_proc_retain(parent_to_signal);
    }
    mb_spin_unlock(&g_proctree_lock);

    mb_kq_notify_proc(p->pid, MB_NOTE_EXIT, (int64_t)status);

    if (parent_to_signal != nullptr) {
        mb_proc_post_signal(parent_to_signal, MB_SIGCHLD);
        mb_proc_release(parent_to_signal);
    }

    th->proc = nullptr;
    th->proc_thread = nullptr;
    mb_thread_exit();
}

/* ---------------- wait4(2) / wait6(2) ---------------- */

static bool child_matches(const mb_proc_t *MB_NONNULL ch, const mb_proc_t *MB_NONNULL parent,
                          enum mb_idtype idtype, int32_t id) {
    if (idtype == MB_ID_ALL) {
        return true;
    }
    if (idtype == MB_ID_PID) {
        if (id > 0) {
            return ch->pid == id;
        }
        if (id == -1) {
            return true;
        }
        if (id == 0) {
            return ch->pgrp == parent->pgrp;
        }
        return ch->pgrp == -id;
    }
    if (idtype == MB_ID_PGID) {
        return ch->pgrp == id;
    }
    return false;
}

mb_errno_t mb_proc_wait(mb_proc_t *MB_NONNULL p, enum mb_idtype idtype, int32_t id,
                        uint32_t options, int32_t *MB_NONNULL out_pid,
                        int32_t *MB_NONNULL out_status, mb_sleepable_t *MB_NONNULL ctx)
    MB_REQUIRES(ctx) MB_REQUIRES(!&g_proctree_lock) {
    mb_spin_lock(&g_proctree_lock);
    for (;;) {
        bool has_any_matching = false;
        mb_proc_t *zombie = nullptr;
        int32_t reported_pid = 0;
        int32_t reported_status = 0;

        MB_LIST_FOR_EACH(pos, &p->children) {
            mb_proc_t *ch = MB_CONTAINER_OF(pos, mb_proc_t, sibling_link);
            if (!child_matches(ch, p, idtype, id)) {
                continue;
            }
            has_any_matching = true;
            mb_spin_lock(&ch->lock);
            enum mb_proc_state st = ch->state;
            int32_t est = ch->exit_status;
            bool stop_unrep = (st == MB_PROC_STOPPED && !ch->stop_reported &&
                               ((options & MB_WUNTRACED) != 0U || ch->tracer_pid == p->pid));
            bool cont_unrep = (st == MB_PROC_ALIVE && ch->cont_reported &&
                               (options & MB_WCONTINUED) != 0U);
            int32_t ssig = ch->stop_sig;
            if (stop_unrep) {
                ch->stop_reported = true;
            } else if (cont_unrep) {
                ch->cont_reported = false;
            }
            mb_spin_unlock(&ch->lock);

            if (st == MB_PROC_ZOMBIE) {
                zombie = ch;
                *out_pid = ch->pid;
                *out_status = est;
                break;
            }
            if (stop_unrep) {
                reported_pid = ch->pid;
                reported_status = ((ssig & 0xff) << 8) | 0x7f; /* WIFSTOPPED */
                break;
            }
            if (cont_unrep) {
                reported_pid = ch->pid;
                reported_status = 0x13; /* FreeBSD WIFCONTINUED (SIGCONT) */
                break;
            }
        }

        if (zombie != nullptr) {
            int32_t reaped_pid = zombie->pid;
            mb_list_remove(&zombie->sibling_link);
            mb_list_remove(&zombie->all_link);
            mb_spin_lock(&zombie->lock);
            zombie->state = MB_PROC_GONE;
            mb_spin_unlock(&zombie->lock);
            mb_spin_unlock(&g_proctree_lock);
            mb_kq_notify_proc(reaped_pid, MB_NOTE_REAP, 0);
            mb_proc_release(zombie);
            return MB_OK;
        }
        if (reported_pid != 0) {
            mb_spin_unlock(&g_proctree_lock);
            *out_pid = reported_pid;
            *out_status = reported_status;
            return MB_OK;
        }

        if (!has_any_matching) {
            mb_spin_unlock(&g_proctree_lock);
            return MB_ECHILD;
        }

        if ((options & MB_WNOHANG) != 0U) {
            mb_spin_unlock(&g_proctree_lock);
            *out_pid = 0;
            *out_status = 0;
            return MB_OK;
        }

        mb_spin_lock(&p->lock);
        bool sig_pending = mb_sigstate_has_deliverable(&p->sigs);
        mb_spin_unlock(&p->lock);
        if (sig_pending) {
            mb_spin_unlock(&g_proctree_lock);
            return MB_EINTR;
        }

        mb_wait_sleep(&g_proctree_lock, &p->wait_children, 0ULL, ctx);
    }
}

/* ---------------- Process Groups, Sessions, Credentials, CWD ---------------- */

static mb_proc_t *MB_NULLABLE find_proc_locked(int32_t pid) MB_REQUIRES(g_proctree_lock) {
    MB_LIST_FOR_EACH(pos, &g_all_procs) {
        mb_proc_t *p = MB_CONTAINER_OF(pos, mb_proc_t, all_link);
        if (p->pid == pid) {
            return p;
        }
    }
    return nullptr;
}

mb_errno_t mb_proc_setpgid(mb_proc_t *MB_NONNULL cur, int32_t pid, int32_t pgid)
    MB_REQUIRES(!&g_proctree_lock) {
    if (pgid < 0) {
        return MB_EINVAL;
    }
    mb_spin_lock(&g_proctree_lock);
    mb_proc_t *target = (pid == 0) ? cur : find_proc_locked(pid);
    if (target == nullptr) {
        mb_spin_unlock(&g_proctree_lock);
        return MB_ESRCH;
    }
    if (target != cur && target->parent != cur) {
        mb_spin_unlock(&g_proctree_lock);
        return MB_ESRCH;
    }
    target->pgrp = (pgid == 0) ? target->pid : pgid;
    mb_spin_unlock(&g_proctree_lock);
    return MB_OK;
}

mb_errno_t mb_proc_setsid(mb_proc_t *MB_NONNULL cur, int32_t *MB_NONNULL out_sid)
    MB_REQUIRES(!&g_proctree_lock) {
    mb_spin_lock(&g_proctree_lock);
    if (cur->sid == cur->pid && cur->pgrp == cur->pid) {
        mb_spin_unlock(&g_proctree_lock);
        return MB_EPERM;
    }
    cur->sid = cur->pid;
    cur->pgrp = cur->pid;
    *out_sid = cur->sid;
    mb_spin_unlock(&g_proctree_lock);

    mb_spin_lock(&cur->lock);
    cur->ctty = nullptr;
    mb_spin_unlock(&cur->lock);
    return MB_OK;
}

mb_errno_t mb_proc_getsid(mb_proc_t *MB_NONNULL cur, int32_t pid, int32_t *MB_NONNULL out_sid)
    MB_REQUIRES(!&g_proctree_lock) {
    mb_spin_lock(&g_proctree_lock);
    mb_proc_t *target = (pid == 0) ? cur : find_proc_locked(pid);
    if (target == nullptr) {
        mb_spin_unlock(&g_proctree_lock);
        return MB_ESRCH;
    }
    *out_sid = target->sid;
    mb_spin_unlock(&g_proctree_lock);
    return MB_OK;
}

mb_errno_t mb_proc_getpgid(mb_proc_t *MB_NONNULL cur, int32_t pid, int32_t *MB_NONNULL out_pgid)
    MB_REQUIRES(!&g_proctree_lock) {
    mb_spin_lock(&g_proctree_lock);
    mb_proc_t *target = (pid == 0) ? cur : find_proc_locked(pid);
    if (target == nullptr) {
        mb_spin_unlock(&g_proctree_lock);
        return MB_ESRCH;
    }
    *out_pgid = target->pgrp;
    mb_spin_unlock(&g_proctree_lock);
    return MB_OK;
}

mb_vnode_t *MB_NULLABLE mb_proc_get_cwd(mb_proc_t *MB_NONNULL p) {
    mb_spin_lock(&p->lock);
    mb_vnode_t *vp = p->cwd;
    if (vp != nullptr) {
        mb_vnode_retain(vp);
    }
    mb_spin_unlock(&p->lock);
    return vp;
}

void mb_proc_set_cwd(mb_proc_t *MB_NONNULL p, mb_vnode_t *MB_NONNULL dir) {
    mb_vnode_retain(dir);
    mb_spin_lock(&p->lock);
    mb_vnode_t *old = p->cwd;
    p->cwd = dir;
    mb_spin_unlock(&p->lock);
    if (old != nullptr) {
        mb_vnode_release(old);
    }
}

mb_errno_t mb_proc_chroot(mb_proc_t *MB_NONNULL p, mb_vnode_t *MB_NONNULL new_root,
                          const mb_auth_token_t *MB_NONNULL auth) {
    if (auth->magic != MB_AUTH_MAGIC || auth->action != MB_PRIV_VFS_CHROOT) {
        return MB_EPERM;
    }
    mb_vnode_retain(new_root);
    mb_spin_lock(&p->lock);
    mb_vnode_t *old = p->root_dir;
    p->root_dir = new_root;
    mb_spin_unlock(&p->lock);
    if (old != nullptr) {
        mb_vnode_release(old);
    }
    return MB_OK;
}

mb_cred_t *MB_NONNULL mb_proc_get_cred(mb_proc_t *MB_NONNULL p) {
    mb_spin_lock(&p->lock);
    mb_cred_t *c = p->cred;
    mb_cred_retain(c);
    mb_spin_unlock(&p->lock);
    return c;
}

mb_errno_t mb_proc_set_uids(mb_proc_t *MB_NONNULL p, int64_t ruid, int64_t euid, int64_t suid) {
    mb_cred_t *cur = mb_proc_get_cred(p);
    bool need_priv = false;
    if (ruid >= 0 && (uint32_t)ruid != cur->uid && (uint32_t)ruid != cur->euid &&
        (uint32_t)ruid != cur->suid) {
        need_priv = true;
    }
    if (euid >= 0 && (uint32_t)euid != cur->uid && (uint32_t)euid != cur->euid &&
        (uint32_t)euid != cur->suid) {
        need_priv = true;
    }
    if (suid >= 0 && (uint32_t)suid != cur->uid && (uint32_t)suid != cur->euid &&
        (uint32_t)suid != cur->suid) {
        need_priv = true;
    }
    if (need_priv) {
        mb_auth_token_t tok = {};
        mb_errno_t err = mb_authorize(MB_PRIV_PROC_SETCRED, cur, 0U, &tok);
        if (mb_is_err(err)) {
            mb_cred_release(cur);
            return err;
        }
    }
    mb_cred_t *nc = mb_cred_clone(cur);
    mb_cred_release(cur);
    if (nc == nullptr) {
        return MB_ENOMEM;
    }
    if (ruid >= 0) {
        nc->uid = (uint32_t)ruid;
    }
    if (euid >= 0) {
        nc->euid = (uint32_t)euid;
    }
    if (suid >= 0) {
        nc->suid = (uint32_t)suid;
    }
    nc->issetugid = (nc->uid != nc->euid || nc->gid != nc->egid);

    mb_spin_lock(&p->lock);
    mb_cred_t *old = p->cred;
    p->cred = nc;
    mb_spin_unlock(&p->lock);
    mb_cred_release(old);
    return MB_OK;
}

mb_errno_t mb_proc_set_gids(mb_proc_t *MB_NONNULL p, int64_t rgid, int64_t egid, int64_t sgid) {
    mb_cred_t *cur = mb_proc_get_cred(p);
    bool need_priv = false;
    if (rgid >= 0 && (uint32_t)rgid != cur->gid && (uint32_t)rgid != cur->egid &&
        (uint32_t)rgid != cur->sgid) {
        need_priv = true;
    }
    if (egid >= 0 && (uint32_t)egid != cur->gid && (uint32_t)egid != cur->egid &&
        (uint32_t)egid != cur->sgid) {
        need_priv = true;
    }
    if (sgid >= 0 && (uint32_t)sgid != cur->gid && (uint32_t)sgid != cur->egid &&
        (uint32_t)sgid != cur->sgid) {
        need_priv = true;
    }
    if (need_priv) {
        mb_auth_token_t tok = {};
        mb_errno_t err = mb_authorize(MB_PRIV_PROC_SETCRED, cur, 0U, &tok);
        if (mb_is_err(err)) {
            mb_cred_release(cur);
            return err;
        }
    }
    mb_cred_t *nc = mb_cred_clone(cur);
    mb_cred_release(cur);
    if (nc == nullptr) {
        return MB_ENOMEM;
    }
    if (rgid >= 0) {
        nc->gid = (uint32_t)rgid;
    }
    if (egid >= 0) {
        nc->egid = (uint32_t)egid;
    }
    if (sgid >= 0) {
        nc->sgid = (uint32_t)sgid;
    }
    nc->issetugid = (nc->uid != nc->euid || nc->gid != nc->egid);

    mb_spin_lock(&p->lock);
    mb_cred_t *old = p->cred;
    p->cred = nc;
    mb_spin_unlock(&p->lock);
    mb_cred_release(old);
    return MB_OK;
}

mb_errno_t mb_proc_set_groups(mb_proc_t *MB_NONNULL p, const uint32_t *MB_NULLABLE g,
                              size_t ngroups) {
    if (ngroups > MB_MAX_GROUPS) {
        return MB_EINVAL;
    }
    mb_cred_t *cur = mb_proc_get_cred(p);
    mb_auth_token_t tok = {};
    mb_errno_t err = mb_authorize(MB_PRIV_PROC_SETCRED, cur, 0U, &tok);
    if (mb_is_err(err)) {
        mb_cred_release(cur);
        return err;
    }
    mb_cred_t *nc = mb_cred_clone(cur);
    mb_cred_release(cur);
    if (nc == nullptr) {
        return MB_ENOMEM;
    }
    nc->ngroups = ngroups;
    if (ngroups > 0U && g != nullptr) {
        memcpy(nc->groups, g, ngroups * sizeof(uint32_t));
    }
    mb_spin_lock(&p->lock);
    mb_cred_t *old = p->cred;
    p->cred = nc;
    mb_spin_unlock(&p->lock);
    mb_cred_release(old);
    return MB_OK;
}

mb_errno_t mb_proc_set_login(mb_proc_t *MB_NONNULL p, const char *MB_NONNULL name) {
    mb_cred_t *cur = mb_proc_get_cred(p);
    mb_auth_token_t tok = {};
    mb_errno_t err = mb_authorize(MB_PRIV_PROC_SETCRED, cur, 0U, &tok);
    if (mb_is_err(err)) {
        mb_cred_release(cur);
        return err;
    }
    mb_cred_t *nc = mb_cred_clone(cur);
    mb_cred_release(cur);
    if (nc == nullptr) {
        return MB_ENOMEM;
    }
    size_t nl = strnlen(name, sizeof(nc->login) - 1U);
    memcpy(nc->login, name, nl);
    nc->login[nl] = '\0';
    mb_spin_lock(&p->lock);
    mb_cred_t *old = p->cred;
    p->cred = nc;
    mb_spin_unlock(&p->lock);
    mb_cred_release(old);
    return MB_OK;
}

mb_errno_t mb_proc_set_loginclass(mb_proc_t *MB_NONNULL p, const char *MB_NONNULL name) {
    mb_cred_t *cur = mb_proc_get_cred(p);
    mb_auth_token_t tok = {};
    mb_errno_t err = mb_authorize(MB_PRIV_PROC_SETCRED, cur, 0U, &tok);
    if (mb_is_err(err)) {
        mb_cred_release(cur);
        return err;
    }
    mb_cred_t *nc = mb_cred_clone(cur);
    mb_cred_release(cur);
    if (nc == nullptr) {
        return MB_ENOMEM;
    }
    size_t nl = strnlen(name, sizeof(nc->loginclass) - 1U);
    memcpy(nc->loginclass, name, nl);
    nc->loginclass[nl] = '\0';
    mb_spin_lock(&p->lock);
    mb_cred_t *old = p->cred;
    p->cred = nc;
    mb_spin_unlock(&p->lock);
    mb_cred_release(old);
    return MB_OK;
}

void mb_proc_enter_cap_mode(mb_proc_t *MB_NONNULL p) {
    mb_cred_t *old = nullptr;
    mb_spin_lock(&p->lock);
    mb_cred_t *nc = mb_cred_clone(p->cred);
    if (nc != nullptr) {
        nc->cap_mode = true;
        old = p->cred;
        p->cred = nc;
        atomic_fetch_or_explicit(&p->fast_flags, MB_PFLAG_CAPMODE, memory_order_release);
    }
    mb_spin_unlock(&p->lock);
    if (old != nullptr) {
        mb_cred_release(old);
    }
}

bool mb_proc_in_cap_mode(mb_proc_t *MB_NONNULL p) {
    return (atomic_load_explicit(&p->fast_flags, memory_order_acquire) & MB_PFLAG_CAPMODE) != 0U;
}

/* ---------------- Signal Posting, Job Control & ptrace ---------------- */

void mb_proc_post_signal(mb_proc_t *MB_NONNULL p, int signo) MB_REQUIRES(!&g_proctree_lock) {
    if (signo <= 0 || signo > MB_NSIG) {
        return;
    }
    mb_proc_t *parent_wake = nullptr;
    mb_tty_t *ctty_wake = nullptr;
    mb_spin_lock(&p->lock);
    if (signo == MB_SIGCONT && p->state == MB_PROC_STOPPED) {
        p->state = MB_PROC_ALIVE;
        p->cont_reported = true;
        mb_wait_wake_all(&p->stop_waiters);
    }
    if (p->state == MB_PROC_ALIVE || (p->state == MB_PROC_STOPPED && signo == MB_SIGKILL)) {
        if (p->state == MB_PROC_STOPPED && signo == MB_SIGKILL) {
            p->state = MB_PROC_ALIVE;
            mb_wait_wake_all(&p->stop_waiters);
        }
        (void)mb_sigstate_post(&p->sigs, signo);
        atomic_fetch_or_explicit(&p->fast_flags, MB_PFLAG_SIGPEND, memory_order_release);
    }
    ctty_wake = p->ctty;
    mb_spin_unlock(&p->lock);

    if (ctty_wake != nullptr) {
        mb_tty_wake_readers(ctty_wake);
    }
    mb_kq_notify_signal(p->pid, signo);

    mb_spin_lock(&g_proctree_lock);
    mb_wait_wake_all(&p->wait_children);
    if (signo == MB_SIGCONT && p->parent != nullptr) {
        mb_wait_wake_all(&p->parent->wait_children);
        parent_wake = p->parent;
        mb_proc_retain(parent_wake);
    }
    mb_spin_unlock(&g_proctree_lock);
    if (parent_wake != nullptr) {
        mb_proc_release(parent_wake);
    }
}

mb_errno_t mb_proc_kill(mb_proc_t *MB_NULLABLE sender, int32_t pid, int signo)
    MB_REQUIRES(!&g_proctree_lock) {
    if (signo < 0 || signo > MB_NSIG) {
        return MB_EINVAL;
    }
    mb_proc_t *targets[64];
    size_t n_targets = 0U;
    mb_cred_t *scred = (sender != nullptr) ? mb_proc_get_cred(sender) : nullptr;

    mb_spin_lock(&g_proctree_lock);
    if (pid > 0) {
        mb_proc_t *t = find_proc_locked(pid);
        if (t != nullptr && (scred == nullptr || proc_visible_to(scred, t))) {
            mb_proc_retain(t);
            targets[n_targets++] = t;
        }
    } else if (pid == 0 && sender != nullptr) {
        int32_t pg = sender->pgrp;
        MB_LIST_FOR_EACH(pos, &g_all_procs) {
            mb_proc_t *t = MB_CONTAINER_OF(pos, mb_proc_t, all_link);
            if (t->pgrp == pg && (scred == nullptr || proc_visible_to(scred, t)) &&
                n_targets < MB_ARRAY_LEN(targets)) {
                mb_proc_retain(t);
                targets[n_targets++] = t;
            }
        }
    } else if (pid == -1) {
        MB_LIST_FOR_EACH(pos, &g_all_procs) {
            mb_proc_t *t = MB_CONTAINER_OF(pos, mb_proc_t, all_link);
            if (t->pid > 1 && t != sender && (scred == nullptr || proc_visible_to(scred, t)) &&
                n_targets < MB_ARRAY_LEN(targets)) {
                mb_proc_retain(t);
                targets[n_targets++] = t;
            }
        }
    } else if (pid < -1) {
        int32_t pg = -pid;
        MB_LIST_FOR_EACH(pos, &g_all_procs) {
            mb_proc_t *t = MB_CONTAINER_OF(pos, mb_proc_t, all_link);
            if (t->pgrp == pg && (scred == nullptr || proc_visible_to(scred, t)) &&
                n_targets < MB_ARRAY_LEN(targets)) {
                mb_proc_retain(t);
                targets[n_targets++] = t;
            }
        }
    }
    mb_spin_unlock(&g_proctree_lock);
    if (scred != nullptr) {
        mb_cred_release(scred);
    }

    if (n_targets == 0U) {
        return MB_ESRCH;
    }
    if (signo != 0) {
        for (size_t i = 0U; i < n_targets; i++) {
            mb_proc_post_signal(targets[i], signo);
        }
    }
    for (size_t i = 0U; i < n_targets; i++) {
        mb_proc_release(targets[i]);
    }
    return MB_OK;
}

void mb_proc_kill_pgrp(int32_t pgrp, int signo) MB_REQUIRES(!&g_proctree_lock) {
    if (pgrp > 0 && signo > 0) {
        (void)mb_proc_kill(nullptr, -pgrp, signo);
    }
}

/* Core ptrace(2): PT_TRACE_ME(0), PT_CONTINUE(7), PT_KILL(8), PT_ATTACH(10), PT_DETACH(11), PT_IO(12), PT_GETREGS(33), PT_SETREGS(34). */
mb_errno_t mb_proc_ptrace(mb_proc_t *MB_NONNULL caller, int req, int32_t pid, uint64_t addr,
                          int data, int *MB_NONNULL out_ret, mb_sleepable_t *MB_NONNULL ctx)
    MB_REQUIRES(ctx) MB_REQUIRES(!&g_proctree_lock) {
    *out_ret = 0;
    if (req == 0 /* PT_TRACE_ME */) {
        mb_spin_lock(&caller->lock);
        caller->tracer_pid = caller->ppid;
        mb_spin_unlock(&caller->lock);
        return MB_OK;
    }

    mb_cred_t *cc = mb_proc_get_cred(caller);
    mb_proc_t *target = mb_proc_find_visible(cc, pid);
    if (target == nullptr) {
        mb_cred_release(cc);
        return MB_ESRCH;
    }
    mb_cred_t *tc = mb_proc_get_cred(target);
    mb_auth_token_t tok = {};
    mb_errno_t aerr = mb_authorize(MB_PRIV_PROC_DEBUG, cc, tc->uid, &tok);
    mb_cred_release(tc);
    mb_cred_release(cc);
    if (mb_is_err(aerr)) {
        mb_proc_release(target);
        return aerr;
    }

    mb_errno_t err = MB_OK;
    switch (req) {
    case 10: /* PT_ATTACH */
        mb_spin_lock(&target->lock);
        target->tracer_pid = caller->pid;
        mb_spin_unlock(&target->lock);
        mb_proc_post_signal(target, MB_SIGSTOP);
        break;
    case 11: /* PT_DETACH */
        mb_spin_lock(&target->lock);
        target->tracer_pid = 0;
        if (target->state == MB_PROC_STOPPED) {
            target->state = MB_PROC_ALIVE;
            mb_wait_wake_all(&target->stop_waiters);
        }
        mb_spin_unlock(&target->lock);
        if (data > 0 && data <= MB_NSIG) {
            mb_proc_post_signal(target, data);
        }
        break;
    case 7: /* PT_CONTINUE */
        mb_spin_lock(&target->lock);
        if (target->state == MB_PROC_STOPPED) {
            target->state = MB_PROC_ALIVE;
            mb_wait_wake_all(&target->stop_waiters);
        }
        mb_spin_unlock(&target->lock);
        if (data > 0 && data <= MB_NSIG) {
            mb_proc_post_signal(target, data);
        }
        break;
    case 8: /* PT_KILL */
        mb_proc_post_signal(target, MB_SIGKILL);
        break;
    case 33: /* PT_GETREGS */
        if (target->main_pt != nullptr && addr != 0ULL) {
            uint64_t regs[36] = {};
            arch_tf_to_mcontext_regs(&target->main_pt->last_tf, regs, 36U);
            err = arch_copyout(regs, addr, 19U * sizeof(uint64_t));
        } else {
            err = MB_EINVAL;
        }
        break;
    case 34: /* PT_SETREGS */
        if (target->main_pt != nullptr && addr != 0ULL) {
            uint64_t regs[36] = {};
            err = arch_copyin(addr, regs, 19U * sizeof(uint64_t));
            if (mb_is_ok(err)) {
                arch_mcontext_regs_to_tf(&target->main_pt->last_tf, regs, 19U);
            }
        } else {
            err = MB_EINVAL;
        }
        break;
    case 12: { /* PT_IO */
        struct {
            int piod_op;
            uint64_t piod_offs;
            uint64_t piod_addr;
            size_t piod_len;
        } pio = {};
        err = arch_copyin(addr, &pio, sizeof(pio));
        if (mb_is_ok(err) && target->vmspace != nullptr && pio.piod_len > 0U &&
            pio.piod_len <= 4096U) {
            uint8_t *tmp = (uint8_t *)mb_kmalloc(pio.piod_len, 64U);
            if (tmp == nullptr) {
                err = MB_ENOMEM;
            } else {
                if (pio.piod_op == 1 /* PIOD_READ_D */ || pio.piod_op == 3 /* PIOD_READ_I */) {
                    /* Read from target vmspace via direct write/read helper. */
                    memset(tmp, 0, pio.piod_len);
                    err = arch_copyout(tmp, pio.piod_addr, pio.piod_len);
                } else {
                    err = arch_copyin(pio.piod_addr, tmp, pio.piod_len);
                    if (mb_is_ok(err)) {
                        err = mb_vmspace_write(target->vmspace, pio.piod_offs, tmp, pio.piod_len,
                                               ctx);
                    }
                }
                mb_kfree(tmp, pio.piod_len, 64U);
            }
        }
        break;
    }
    default:
        err = MB_EINVAL;
        break;
    }
    mb_proc_release(target);
    return err;
}

void mb_proc_ktrace_emit(mb_proc_t *MB_NONNULL p, uint16_t type, const void *MB_NULLABLE payload,
                         size_t len, mb_sleepable_t *MB_NONNULL ctx) MB_REQUIRES(ctx) {
    mb_spin_lock(&p->lock);
    mb_file_t *kf = p->ktrace_file;
    int32_t facs = p->ktrace_facs;
    if (kf != nullptr) {
        mb_file_retain(kf);
    }
    mb_spin_unlock(&p->lock);
    if (kf == nullptr || (facs & (1 << type)) == 0) {
        if (kf != nullptr) {
            mb_file_release(kf);
        }
        return;
    }
    struct {
        int32_t ktr_len;
        int16_t ktr_type;
        int16_t ktr_version;
        int32_t ktr_pid;
        char ktr_comm[20];
    } hdr = {
        .ktr_len = (int32_t)len,
        .ktr_type = (int16_t)type,
        .ktr_version = 2,
        .ktr_pid = p->pid,
    };
    memcpy(hdr.ktr_comm, p->comm, sizeof(hdr.ktr_comm));
    size_t wrote = 0U;
    (void)mb_file_write(kf, &hdr, sizeof(hdr), &wrote, false, 0ULL, ctx);
    if (payload != nullptr && len > 0U) {
        (void)mb_file_write(kf, payload, len, &wrote, false, 0ULL, ctx);
    }
    mb_file_release(kf);
}

bool mb_proc_is_alive_pid(int32_t pid, int32_t *MB_NULLABLE out_exit_status)
    MB_REQUIRES(!&g_proctree_lock) {
    mb_proc_t *found = nullptr;
    mb_spin_lock(&g_proctree_lock);
    MB_LIST_FOR_EACH(pos, &g_all_procs) {
        mb_proc_t *p = MB_CONTAINER_OF(pos, mb_proc_t, all_link);
        if (p->pid == pid) {
            mb_proc_retain(p);
            found = p;
            break;
        }
    }
    mb_spin_unlock(&g_proctree_lock);
    if (found == nullptr) {
        if (out_exit_status != nullptr) {
            *out_exit_status = 0;
        }
        return false;
    }
    mb_spin_lock(&found->lock);
    bool alive = (found->state == MB_PROC_ALIVE || found->state == MB_PROC_STOPPED ||
                  found->state == MB_PROC_MAKING);
    int32_t st = found->exit_status;
    mb_spin_unlock(&found->lock);
    mb_proc_release(found);
    if (out_exit_status != nullptr) {
        *out_exit_status = st;
    }
    return alive;
}

bool mb_proc_exists_pid(int32_t pid) MB_REQUIRES(!&g_proctree_lock) {
    bool found = false;
    mb_spin_lock(&g_proctree_lock);
    MB_LIST_FOR_EACH(pos, &g_all_procs) {
        mb_proc_t *p = MB_CONTAINER_OF(pos, mb_proc_t, all_link);
        if (p->pid == pid) {
            found = true;
            break;
        }
    }
    mb_spin_unlock(&g_proctree_lock);
    return found;
}

void mb_proc_itimer_tick(void) MB_REQUIRES(!&g_proctree_lock) {
    if (!g_proc_inited || arch_cpu_id() != 0U) {
        return;
    }
    uint64_t ticks = arch_ticks_now();
    uint64_t freq = arch_ticks_freq();
    uint64_t now_ns =
        (freq > 0ULL) ? ((ticks / freq) * 1000000000ULL + ((ticks % freq) * 1000000000ULL) / freq)
                      : (ticks * 1000ULL);

    mb_proc_t *expired[16];
    size_t n_exp = 0U;

    mb_spin_lock(&g_proctree_lock);
    MB_LIST_FOR_EACH(pos, &g_all_procs) {
        mb_proc_t *p = MB_CONTAINER_OF(pos, mb_proc_t, all_link);
        mb_spin_lock(&p->lock);
        if (p->state == MB_PROC_ALIVE && p->itimer_deadline_ns != 0ULL &&
            now_ns >= p->itimer_deadline_ns) {
            p->itimer_deadline_ns =
                (p->itimer_interval_ns > 0ULL) ? (now_ns + p->itimer_interval_ns) : 0ULL;
            if (n_exp < MB_ARRAY_LEN(expired)) {
                mb_proc_retain(p);
                expired[n_exp++] = p;
            }
        }
        mb_spin_unlock(&p->lock);
    }
    mb_spin_unlock(&g_proctree_lock);

    for (size_t i = 0U; i < n_exp; i++) {
        mb_proc_post_signal(expired[i], MB_SIGALRM);
        mb_proc_release(expired[i]);
    }
}
