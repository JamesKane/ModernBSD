/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026, James R Kane */
/*
 * Process lifecycle: PID allocator, process table, parent/child tree, init
 * spawn, fork (with true COW vmspace), exit/reparent, wait4/wait6, and
 * process groups / sessions (docs/lld/process-lifecycle.md). Zero raw lines.
 */

#include <arch/user.h>
#include <core/mem.h>
#include <mb/log.h>
#include <mb/mem.h>
#include <services/proc.h>

static mb_spinlock_t g_proctree_lock = MB_SPINLOCK_INIT_RANK(MB_RANK_PROCTREE);
static mb_list_t g_all_procs MB_GUARDED_BY(g_proctree_lock);
static mb_proc_t *MB_NULLABLE g_init_proc MB_GUARDED_BY(g_proctree_lock) = nullptr;
static int32_t g_next_pid MB_GUARDED_BY(g_proctree_lock) = 1;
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

void mb_proc_init(void) MB_REQUIRES(!&g_proctree_lock) {
    if (g_proc_inited) {
        return;
    }
    mb_spin_lock(&g_proctree_lock);
    mb_list_init(&g_all_procs);
    g_init_proc = nullptr;
    g_next_pid = 1;
    mb_spin_unlock(&g_proctree_lock);
    mb_vfs_set_sigpipe_cb(sigpipe_current_cb);
    mb_vfs_set_pending_sig_cb(has_pending_sig_cb);
    mb_tty_set_sig_cb(mb_proc_kill_pgrp);
    g_proc_inited = true;
}

mb_proc_t *MB_NULLABLE mb_current_proc(void) {
    mb_thread_t *t = mb_current_thread();
    return (mb_proc_t *)t->proc;
}

void mb_proc_retain(mb_proc_t *MB_NONNULL p) {
    mb_ref_acquire(&p->refs);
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
    mb_cred_t *cred = p->cred;
    mb_spin_unlock(&p->lock);
    if (cwd != nullptr) {
        mb_vnode_release(cwd);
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

    mb_spin_lock(&p->lock);
    p->state = MB_PROC_MAKING;
    p->umask = 022U;
    mb_sigstate_init(&p->sigs);
    init_default_rlimits(p->rlimits);
    p->cred = cred;
    p->cwd = cwd;
    if (cwd != nullptr) {
        mb_vnode_retain(cwd);
    }
    mb_spin_unlock(&p->lock);

    p->fds = fds;
    p->vmspace = vs;
    mb_list_init(&p->children);
    mb_wait_list_init(&p->wait_children);
    return p;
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
    th->vmspace = p->vmspace;
    p->main_thread = th;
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
    mb_spin_unlock(&p->lock);
    mb_tty_set_session(mb_tty_console(), 1, 1);

    mb_spin_lock(&g_proctree_lock);
    g_next_pid = 2;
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
    th->vmspace = child->vmspace;
    th->user_tls = child->fork_tls;
    child->main_thread = th;
    mb_vmspace_activate(child->vmspace);
    arch_user_set_tls(child->fork_tls);

    mb_trapframe_t tf = child->fork_tf;
    arch_user_enter(&tf);
}

mb_errno_t mb_proc_fork(mb_proc_t *MB_NONNULL parent, const mb_trapframe_t *MB_NONNULL tf,
                        int32_t *MB_NONNULL out_child_pid, mb_sleepable_t *MB_NONNULL ctx)
    MB_REQUIRES(ctx) MB_REQUIRES(!&g_proctree_lock) {
    if (parent->vmspace == nullptr || parent->fds == nullptr) {
        return MB_EINVAL;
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
    uint32_t umask = parent->umask;
    mb_tty_t *ctty = parent->ctty;
    mb_rlimit_t rlims[MB_RLIM_NLIMITS];
    memcpy(rlims, parent->rlimits, sizeof(rlims));
    mb_spin_unlock(&parent->lock);

    if (child_cred == nullptr) {
        if (cwd != nullptr) {
            mb_vnode_release(cwd);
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
        mb_cred_release(child_cred);
        mb_fdtable_release(child_fds);
        mb_vmspace_release(child_vs);
        return MB_ENOMEM;
    }

    /* Copy signal dispositions directly from parent->sigs into freshly allocated child. */
    mb_sigstate_t *tmp_sigs =
        (mb_sigstate_t *)mb_kmalloc(sizeof(mb_sigstate_t), alignof(mb_sigstate_t));
    if (tmp_sigs == nullptr) {
        mb_proc_release(child);
        return MB_ENOMEM;
    }
    mb_spin_lock(&parent->lock);
    *tmp_sigs = parent->sigs;
    mb_spin_unlock(&parent->lock);

    mb_spin_lock(&child->lock);
    child->umask = umask;
    child->sigs = *tmp_sigs;
    mb_sigset_empty(&child->sigs.pending); /* POSIX: pending signals are NOT inherited */
    child->ctty = ctty;
    memcpy(child->rlimits, rlims, sizeof(rlims));
    child->state = MB_PROC_ALIVE;
    mb_spin_unlock(&child->lock);
    mb_kfree(tmp_sigs, sizeof(mb_sigstate_t), alignof(mb_sigstate_t));

    memcpy(child->comm, parent->comm, sizeof(child->comm));
    child->fork_tf = *tf;
    arch_tf_set_fork_child(&child->fork_tf);
    child->fork_tls = arch_user_get_tls();

    mb_spin_lock(&g_proctree_lock);
    int32_t pid = g_next_pid++;
    if (g_next_pid > 99999) {
        g_next_pid = 2;
    }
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
        mb_proc_release(child);
        return err;
    }

    *out_child_pid = pid;
    return MB_OK;
}

/* ---------------- exit(2) & Reparenting ---------------- */

[[noreturn]] void mb_proc_exit(mb_proc_t *MB_NONNULL p, int exit_code, int term_sig)
    MB_REQUIRES(!&g_proctree_lock) {
    /* FreeBSD/POSIX wait status encoding: (exit_code << 8) or (term_sig & 0x7f). */
    int32_t status = (term_sig != 0) ? (term_sig & 0x7f) : ((exit_code & 0xff) << 8);

    mb_thread_t *th = mb_current_thread();
    th->vmspace = nullptr;
    mb_vmspace_activate(nullptr);

    /* Release open files and user address space before becoming a zombie. */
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

    mb_proc_t *parent_to_signal = nullptr;

    mb_spin_lock(&g_proctree_lock);
    mb_spin_lock(&p->lock);
    p->exit_status = status;
    p->state = MB_PROC_ZOMBIE;
    mb_spin_unlock(&p->lock);

    /* Reparent any living or zombie children to PID 1 (init). */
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

    if (parent_to_signal != nullptr) {
        mb_proc_post_signal(parent_to_signal, MB_SIGCHLD);
        mb_proc_release(parent_to_signal);
    }

    th->proc = nullptr;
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

        MB_LIST_FOR_EACH(pos, &p->children) {
            mb_proc_t *ch = MB_CONTAINER_OF(pos, mb_proc_t, sibling_link);
            if (!child_matches(ch, p, idtype, id)) {
                continue;
            }
            has_any_matching = true;
            mb_spin_lock(&ch->lock);
            enum mb_proc_state st = ch->state;
            int32_t est = ch->exit_status;
            mb_spin_unlock(&ch->lock);
            if (st == MB_PROC_ZOMBIE) {
                zombie = ch;
                *out_pid = ch->pid;
                *out_status = est;
                break;
            }
        }

        if (zombie != nullptr) {
            mb_list_remove(&zombie->sibling_link);
            mb_list_remove(&zombie->all_link);
            mb_spin_lock(&zombie->lock);
            zombie->state = MB_PROC_GONE;
            mb_spin_unlock(&zombie->lock);
            mb_spin_unlock(&g_proctree_lock);
            mb_proc_release(zombie);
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
    /* If already a process group leader with other members or same sid, POSIX returns EPERM. */
    if (cur->sid == cur->pid && cur->pgrp == cur->pid) {
        mb_spin_unlock(&g_proctree_lock);
        return MB_EPERM;
    }
    cur->sid = cur->pid;
    cur->pgrp = cur->pid;
    *out_sid = cur->sid;
    mb_spin_unlock(&g_proctree_lock);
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

mb_cred_t *MB_NONNULL mb_proc_get_cred(mb_proc_t *MB_NONNULL p) {
    mb_spin_lock(&p->lock);
    mb_cred_t *c = p->cred;
    mb_cred_retain(c);
    mb_spin_unlock(&p->lock);
    return c;
}

void mb_proc_enter_cap_mode(mb_proc_t *MB_NONNULL p) {
    mb_cred_t *old = nullptr;
    mb_spin_lock(&p->lock);
    mb_cred_t *nc = mb_cred_clone(p->cred);
    if (nc != nullptr) {
        nc->cap_mode = true;
        old = p->cred;
        p->cred = nc;
    }
    mb_spin_unlock(&p->lock);
    if (old != nullptr) {
        mb_cred_release(old);
    }
}

bool mb_proc_in_cap_mode(mb_proc_t *MB_NONNULL p) {
    mb_spin_lock(&p->lock);
    bool m = p->cred->cap_mode;
    mb_spin_unlock(&p->lock);
    return m;
}

/* ---------------- Signal Posting & Process Targeting ---------------- */

void mb_proc_post_signal(mb_proc_t *MB_NONNULL p, int signo) MB_REQUIRES(!&g_proctree_lock) {
    if (signo <= 0 || signo > MB_NSIG) {
        return;
    }
    mb_spin_lock(&p->lock);
    if (p->state == MB_PROC_ALIVE) {
        (void)mb_sigstate_post(&p->sigs, signo);
    }
    mb_spin_unlock(&p->lock);

    /* Wake process if sleeping on wait_children (or console/pipe will notice on wakeup). */
    mb_spin_lock(&g_proctree_lock);
    mb_wait_wake_all(&p->wait_children);
    mb_spin_unlock(&g_proctree_lock);
}

mb_errno_t mb_proc_kill(mb_proc_t *MB_NULLABLE sender, int32_t pid, int signo)
    MB_REQUIRES(!&g_proctree_lock) {
    if (signo < 0 || signo > MB_NSIG) {
        return MB_EINVAL;
    }
    mb_proc_t *targets[64];
    size_t n_targets = 0U;

    mb_spin_lock(&g_proctree_lock);
    if (pid > 0) {
        mb_proc_t *t = find_proc_locked(pid);
        if (t != nullptr) {
            mb_proc_retain(t);
            targets[n_targets++] = t;
        }
    } else if (pid == 0 && sender != nullptr) {
        int32_t pg = sender->pgrp;
        MB_LIST_FOR_EACH(pos, &g_all_procs) {
            mb_proc_t *t = MB_CONTAINER_OF(pos, mb_proc_t, all_link);
            if (t->pgrp == pg && n_targets < MB_ARRAY_LEN(targets)) {
                mb_proc_retain(t);
                targets[n_targets++] = t;
            }
        }
    } else if (pid == -1) {
        MB_LIST_FOR_EACH(pos, &g_all_procs) {
            mb_proc_t *t = MB_CONTAINER_OF(pos, mb_proc_t, all_link);
            if (t->pid > 1 && t != sender && n_targets < MB_ARRAY_LEN(targets)) {
                mb_proc_retain(t);
                targets[n_targets++] = t;
            }
        }
    } else if (pid < -1) {
        int32_t pg = -pid;
        MB_LIST_FOR_EACH(pos, &g_all_procs) {
            mb_proc_t *t = MB_CONTAINER_OF(pos, mb_proc_t, all_link);
            if (t->pgrp == pg && n_targets < MB_ARRAY_LEN(targets)) {
                mb_proc_retain(t);
                targets[n_targets++] = t;
            }
        }
    }
    mb_spin_unlock(&g_proctree_lock);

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
