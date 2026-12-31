/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026, James R Kane */
/*
 * Layer 5 RCTL / RACCT Resource Accounting & Limits Service
 * (Track C2, docs/lld/security-controls.md).
 * Zero raw-boundary lines.
 */

#include <arch/platform.h>
#include <core/sysctl.h>
#include <lib/security.h>
#include <mb/log.h>
#include <mb/mem.h>
#include <mb/sync.h>
#include <services/event.h>
#include <services/jail.h>
#include <services/proc.h>
#include <services/security.h>
#include <services/vfs.h>

constexpr size_t RCTL_MAX_RULES = 128U;

static mb_spinlock_t g_rctl_lock = MB_SPINLOCK_INIT_RANK(MB_RANK_SECURITY);
static mb_rctl_rule_t g_rctl_rules[RCTL_MAX_RULES] MB_GUARDED_BY(g_rctl_lock) = {};
static bool g_rctl_ready = false;

static mb_errno_t racct_enable_sysctl(void *MB_NULLABLE opaque, uint32_t arg,
                                      mb_sysctl_req_t *MB_NONNULL req,
                                      mb_sleepable_t *MB_NONNULL ctx) {
    (void)opaque;
    (void)arg;
    (void)ctx;
    return mb_sysctl_out_i32(req, 1);
}

void mb_rctl_init(void) MB_REQUIRES(!&g_rctl_lock) {
    if (g_rctl_ready) {
        return;
    }
    mb_spin_lock(&g_rctl_lock);
    memset(g_rctl_rules, 0, sizeof(g_rctl_rules));
    g_rctl_ready = true;
    mb_spin_unlock(&g_rctl_lock);

    mb_sysctl_desc_t d = {
        .name = "kern.racct.enable",
        .descr = "Enable RACCT/RCTL resource accounting and limits",
        .type = MB_SYSCTL_INT,
        .flags = MB_SYSCTL_RD,
        .handler = racct_enable_sysctl,
        .fixed_oid = { 1 /* CTL_KERN */, 98, 0, 0 },
        .fixed_oid_len = 2U,
    };
    (void)mb_sysctl_register(&d, nullptr);
}

/* ---------------- Live Accounting Computation ---------------- */

static int64_t proc_open_fd_count(mb_proc_t *MB_NONNULL p) {
    if (p->fds == nullptr) {
        return 0LL;
    }
    int64_t cnt = 0LL;
    for (int fd = 0; fd < (int)MB_MAX_FDS; fd++) {
        mb_file_t *f = nullptr;
        if (mb_fd_snapshot(p->fds, fd, &f, nullptr, nullptr) && f != nullptr) {
            mb_file_release(f);
            cnt++;
        }
    }
    return cnt;
}

static void proc_compute_usage(mb_proc_t *MB_NONNULL p, int64_t usage[MB_NONNULL static MB_RCTL_RES_COUNT]) {
    usage[MB_RCTL_RES_MAXPROC] += 1LL;
    usage[MB_RCTL_RES_OPENFILES] += proc_open_fd_count(p);
    mb_spin_lock(&p->lock);
    uint32_t nthr = (p->thread_count > 0U) ? p->thread_count : 1U;
    uint64_t st = p->start_ticks;
    mb_spin_unlock(&p->lock);
    usage[MB_RCTL_RES_NTHR] += (int64_t)nthr;

    uint64_t freq = arch_ticks_freq();
    if (freq == 0ULL) {
        freq = 1000000ULL;
    }
    uint64_t now = arch_ticks_now();
    uint64_t secs = (now > st) ? ((now - st) / freq) : 0ULL;
    usage[MB_RCTL_RES_WALLCLOCK] += (int64_t)secs;

    if (p->vmspace != nullptr) {
        int64_t vm_bytes = (int64_t)p->vmspace->map.count * 65536LL;
        if (p->vmspace->brk_cur > p->vmspace->brk_base) {
            vm_bytes += (int64_t)(p->vmspace->brk_cur - p->vmspace->brk_base);
        }
        usage[MB_RCTL_RES_VMEMORYUSE] += vm_bytes;
        usage[MB_RCTL_RES_MEMORYUSE] += vm_bytes;
        usage[MB_RCTL_RES_DATASIZE] += vm_bytes;
    }
}

typedef struct {
    enum mb_rctl_subject subj;
    int64_t num_id;
    char str_id[64];
    int64_t usage[MB_RCTL_RES_COUNT];
    bool matched_any;
} racct_accum_t;

static bool proc_matches_subject(mb_proc_t *MB_NONNULL p, enum mb_rctl_subject subj, int64_t num_id,
                                 const char *MB_NONNULL str_id) {
    if (subj == MB_RCTL_SUBJ_PROCESS) {
        return (int64_t)p->pid == num_id;
    }
    mb_cred_t *cr = mb_proc_get_cred(p);
    bool match = false;
    if (subj == MB_RCTL_SUBJ_USER) {
        match = ((int64_t)cr->uid == num_id || (int64_t)cr->euid == num_id);
    } else if (subj == MB_RCTL_SUBJ_LOGINCLASS) {
        match = (strcmp(cr->loginclass, str_id) == 0);
    } else if (subj == MB_RCTL_SUBJ_JAIL) {
        /* Match by numeric JID or jail name via mb_jail_get_name (zero stack bloat). */
        if (str_id[0] >= '0' && str_id[0] <= '9') {
            match = ((int64_t)cr->jail_id == num_id);
        } else if (cr->jail_id != 0U) {
            char jn[64] = {};
            mb_jail_get_name(cr->jail_id, jn, sizeof(jn));
            match = (jn[0] != '\0' && strcmp(jn, str_id) == 0);
        }
    }
    mb_cred_release(cr);
    return match;
}

static bool racct_iter_cb(mb_proc_t *MB_NONNULL p, void *MB_NULLABLE raw) {
    racct_accum_t *acc = (racct_accum_t *)raw;
    if (acc == nullptr) {
        return false;
    }
    if (proc_matches_subject(p, acc->subj, acc->num_id, acc->str_id)) {
        proc_compute_usage(p, acc->usage);
        acc->matched_any = true;
    }
    return true;
}

/* ---------------- Rule Management Syscall Backends ---------------- */

mb_errno_t mb_rctl_add_rule(const mb_cred_t *MB_NONNULL cred, const char *MB_NONNULL rule_str)
    MB_REQUIRES(!&g_rctl_lock) {
    mb_auth_token_t tok = {};
    mb_errno_t aerr = mb_authorize(MB_PRIV_SYSCTL_WRITE, cred, 0U, &tok);
    if (mb_is_err(aerr)) {
        return aerr;
    }
    mb_rctl_rule_t r = {};
    mb_errno_t perr = mb_rctl_parse_rule(rule_str, false, &r);
    if (mb_is_err(perr)) {
        return perr;
    }

    mb_spin_lock(&g_rctl_lock);
    /* Replace existing rule with same subject+id+resource+action+per, or allocate a free slot. */
    size_t free_idx = RCTL_MAX_RULES;
    for (size_t i = 0U; i < RCTL_MAX_RULES; i++) {
        mb_rctl_rule_t *cur = &g_rctl_rules[i];
        if (!cur->active) {
            if (free_idx == RCTL_MAX_RULES) {
                free_idx = i;
            }
            continue;
        }
        if (cur->subject == r.subject && strcmp(cur->subject_str_id, r.subject_str_id) == 0 &&
            cur->resource == r.resource && cur->action == r.action && cur->per == r.per) {
            *cur = r;
            mb_spin_unlock(&g_rctl_lock);
            return MB_OK;
        }
    }
    if (free_idx >= RCTL_MAX_RULES) {
        mb_spin_unlock(&g_rctl_lock);
        return MB_ENOSPC;
    }
    g_rctl_rules[free_idx] = r;
    mb_spin_unlock(&g_rctl_lock);
    return MB_OK;
}

mb_errno_t mb_rctl_remove_rule(const mb_cred_t *MB_NONNULL cred, const char *MB_NONNULL filter_str)
    MB_REQUIRES(!&g_rctl_lock) {
    mb_auth_token_t tok = {};
    mb_errno_t aerr = mb_authorize(MB_PRIV_SYSCTL_WRITE, cred, 0U, &tok);
    if (mb_is_err(aerr)) {
        return aerr;
    }
    mb_rctl_rule_t f = {};
    mb_errno_t perr = mb_rctl_parse_rule(filter_str, true, &f);
    if (mb_is_err(perr)) {
        return perr;
    }

    size_t removed = 0U;
    mb_spin_lock(&g_rctl_lock);
    for (size_t i = 0U; i < RCTL_MAX_RULES; i++) {
        if (mb_rctl_rule_matches_filter(&g_rctl_rules[i], &f)) {
            memset(&g_rctl_rules[i], 0, sizeof(g_rctl_rules[i]));
            removed++;
        }
    }
    mb_spin_unlock(&g_rctl_lock);
    return (removed > 0U) ? MB_OK : MB_ESRCH;
}

static mb_errno_t append_rule_list(const mb_rctl_rule_t *MB_NONNULL r, char *MB_NONNULL out,
                                   size_t cap, size_t *MB_NONNULL pos) {
    char line[160] = {};
    mb_errno_t err = mb_rctl_format_rule(r, line, sizeof(line));
    if (mb_is_err(err)) {
        return err;
    }
    size_t ll = strnlen(line, sizeof(line));
    size_t need = (*pos > 0U ? 1U : 0U) + ll + 1U;
    if (*pos + need > cap) {
        return MB_ERANGE;
    }
    if (*pos > 0U) {
        out[(*pos)++] = ',';
    }
    memcpy(out + *pos, line, ll);
    *pos += ll;
    out[*pos] = '\0';
    return MB_OK;
}

mb_errno_t mb_rctl_get_rules(const mb_cred_t *MB_NONNULL cred, const char *MB_NULLABLE filter_str,
                             char *MB_NONNULL out, size_t cap) MB_REQUIRES(!&g_rctl_lock) {
    (void)cred;
    if (cap == 0U) {
        return MB_ERANGE;
    }
    out[0] = '\0';
    mb_rctl_rule_t f = {};
    if (filter_str != nullptr && filter_str[0] != '\0') {
        mb_errno_t perr = mb_rctl_parse_rule(filter_str, true, &f);
        if (mb_is_err(perr)) {
            return perr;
        }
    }

    size_t pos = 0U;
    mb_errno_t err = MB_OK;
    mb_spin_lock(&g_rctl_lock);
    for (size_t i = 0U; i < RCTL_MAX_RULES && mb_is_ok(err); i++) {
        if (mb_rctl_rule_matches_filter(&g_rctl_rules[i], &f)) {
            err = append_rule_list(&g_rctl_rules[i], out, cap, &pos);
        }
    }
    mb_spin_unlock(&g_rctl_lock);
    return err;
}

mb_errno_t mb_rctl_get_limits(mb_proc_t *MB_NONNULL caller, const char *MB_NONNULL filter_str,
                              char *MB_NONNULL out, size_t cap) MB_REQUIRES(!&g_rctl_lock) {
    if (cap == 0U) {
        return MB_ERANGE;
    }
    out[0] = '\0';
    mb_rctl_rule_t f = {};
    mb_errno_t perr = mb_rctl_parse_rule(filter_str, true, &f);
    if (mb_is_err(perr) || f.subject == MB_RCTL_SUBJ_ANY || !f.has_subject_id) {
        return MB_EINVAL;
    }

    /* For process:<pid>, collect all rules applying to that process (its process, user, class, jail). */
    mb_cred_t *caller_cred = mb_proc_get_cred(caller);
    uint32_t match_uid = 0U;
    uint32_t match_jid = 0U;
    char match_lc[32] = {};
    bool have_proc = false;
    if (f.subject == MB_RCTL_SUBJ_PROCESS) {
        mb_proc_t *found = mb_proc_find_visible(caller_cred, (int32_t)f.subject_num_id);
        if (found != nullptr) {
            mb_cred_t *tc = mb_proc_get_cred(found);
            match_uid = tc->uid;
            match_jid = tc->jail_id;
            memcpy(match_lc, tc->loginclass, sizeof(match_lc));
            mb_cred_release(tc);
            mb_proc_release(found);
            have_proc = true;
        }
    }
    mb_cred_release(caller_cred);

    size_t pos = 0U;
    mb_errno_t err = MB_OK;
    mb_spin_lock(&g_rctl_lock);
    for (size_t i = 0U; i < RCTL_MAX_RULES && mb_is_ok(err); i++) {
        const mb_rctl_rule_t *r = &g_rctl_rules[i];
        if (!r->active) {
            continue;
        }
        bool match = mb_rctl_rule_matches_filter(r, &f);
        if (!match && have_proc) {
            if (r->subject == MB_RCTL_SUBJ_USER && r->subject_num_id == (int64_t)match_uid) {
                match = true;
            } else if (r->subject == MB_RCTL_SUBJ_LOGINCLASS &&
                       strcmp(r->subject_str_id, match_lc) == 0) {
                match = true;
            } else if (r->subject == MB_RCTL_SUBJ_JAIL && r->subject_num_id == (int64_t)match_jid) {
                match = true;
            }
        }
        if (match) {
            err = append_rule_list(r, out, cap, &pos);
        }
    }
    mb_spin_unlock(&g_rctl_lock);
    return err;
}

mb_errno_t mb_rctl_get_racct(mb_proc_t *MB_NONNULL caller, const char *MB_NONNULL filter_str,
                             char *MB_NONNULL out, size_t cap) MB_REQUIRES(!&g_rctl_lock) {
    if (cap == 0U) {
        return MB_ERANGE;
    }
    mb_rctl_rule_t f = {};
    mb_errno_t perr = mb_rctl_parse_rule(filter_str, true, &f);
    if (mb_is_err(perr) || f.subject == MB_RCTL_SUBJ_ANY || !f.has_subject_id) {
        return MB_EINVAL;
    }

    racct_accum_t acc = {
        .subj = f.subject,
        .num_id = f.subject_num_id,
    };
    memcpy(acc.str_id, f.subject_str_id, sizeof(acc.str_id));

    mb_cred_t *cc = mb_proc_get_cred(caller);
    mb_proc_for_each_visible(cc, racct_iter_cb, &acc);
    mb_cred_release(cc);

    if (!acc.matched_any && f.subject == MB_RCTL_SUBJ_PROCESS) {
        return MB_ESRCH;
    }

    size_t pos = 0U;
    out[0] = '\0';
    for (size_t i = 1U; i < MB_RCTL_RES_COUNT; i++) {
        const char *rname = mb_rctl_resource_name((enum mb_rctl_resource)i);
        if (rname[0] == '\0') {
            continue;
        }
        char item[64] = {};
        size_t il = mb_snprintf(item, sizeof(item), "%s=%lld", rname, (long long)acc.usage[i]);
        if (il == 0U) {
            continue;
        }
        size_t need = (pos > 0U ? 1U : 0U) + il + 1U;
        if (pos + need > cap) {
            return MB_ERANGE;
        }
        if (pos > 0U) {
            out[pos++] = ',';
        }
        memcpy(out + pos, item, il);
        pos += il;
        out[pos] = '\0';
    }
    return MB_OK;
}

/* ---------------- Live Limit Enforcement ---------------- */

mb_errno_t mb_rctl_enforce_proc(mb_proc_t *MB_NONNULL p, enum mb_rctl_resource res, int64_t delta)
    MB_REQUIRES(!&g_rctl_lock) {
    if (!g_rctl_ready || delta <= 0LL) {
        return MB_OK;
    }

    /* Fast path: check if ANY rule exists for this resource before computing usage. */
    mb_rctl_rule_t matching[8] = {};
    size_t nm = 0U;
    mb_cred_t *cr = mb_proc_get_cred(p);
    char jail_name[64] = {};
    if (cr->jail_id != 0U) {
        mb_jail_get_name(cr->jail_id, jail_name, sizeof(jail_name));
    }

    mb_spin_lock(&g_rctl_lock);
    for (size_t i = 0U; i < RCTL_MAX_RULES && nm < MB_ARRAY_LEN(matching); i++) {
        const mb_rctl_rule_t *r = &g_rctl_rules[i];
        if (!r->active || r->resource != res) {
            continue;
        }
        bool applies = false;
        if (r->subject == MB_RCTL_SUBJ_PROCESS && r->subject_num_id == (int64_t)p->pid) {
            applies = true;
        } else if (r->subject == MB_RCTL_SUBJ_USER &&
                   (r->subject_num_id == (int64_t)cr->uid || r->subject_num_id == (int64_t)cr->euid)) {
            applies = true;
        } else if (r->subject == MB_RCTL_SUBJ_LOGINCLASS &&
                   strcmp(r->subject_str_id, cr->loginclass) == 0) {
            applies = true;
        } else if (r->subject == MB_RCTL_SUBJ_JAIL && cr->jail_id != 0U &&
                   (r->subject_num_id == (int64_t)cr->jail_id ||
                    (jail_name[0] != '\0' && strcmp(r->subject_str_id, jail_name) == 0))) {
            applies = true;
        }
        if (applies) {
            matching[nm++] = *r;
        }
    }
    mb_spin_unlock(&g_rctl_lock);

    if (nm == 0U) {
        mb_cred_release(cr);
        return MB_OK;
    }

    int64_t proc_u[MB_RCTL_RES_COUNT] = {};
    proc_compute_usage(p, proc_u);

    bool deny = false;
    for (size_t i = 0U; i < nm; i++) {
        const mb_rctl_rule_t *r = &matching[i];
        int64_t cur_val = proc_u[res];
        if (r->per != MB_RCTL_SUBJ_PROCESS && r->per != MB_RCTL_SUBJ_ANY) {
            racct_accum_t acc = { .subj = r->per, .num_id = r->subject_num_id };
            memcpy(acc.str_id, r->subject_str_id, sizeof(acc.str_id));
            if (r->per == MB_RCTL_SUBJ_USER) {
                acc.num_id = (int64_t)cr->uid;
            } else if (r->per == MB_RCTL_SUBJ_JAIL) {
                acc.num_id = (int64_t)cr->jail_id;
                memcpy(acc.str_id, jail_name, sizeof(acc.str_id));
            } else if (r->per == MB_RCTL_SUBJ_LOGINCLASS) {
                memcpy(acc.str_id, cr->loginclass, sizeof(cr->loginclass));
            }
            mb_proc_for_each_visible(cr, racct_iter_cb, &acc);
            cur_val = acc.usage[res];
        }
        if (cur_val + delta <= r->amount) {
            continue;
        }
        if (r->action == MB_RCTL_ACT_DENY) {
            deny = true;
        } else if (r->action == MB_RCTL_ACT_LOG) {
            mb_logf("rctl: %s limit exceeded for pid=%d (%lld > %lld)\n",
                    mb_rctl_resource_name(res), (int)p->pid, (long long)(cur_val + delta),
                    (long long)r->amount);
        } else if (r->action == MB_RCTL_ACT_DEVCTL) {
            char ev[128] = {};
            (void)mb_snprintf(ev, sizeof(ev), "!system=RCTL subsystem=rule type=matched pid=%d\n",
                              (int)p->pid);
            mb_devctl_notify(ev);
        } else {
            int sig = mb_rctl_action_signal(r->action);
            if (sig > 0) {
                mb_proc_post_signal(p, sig);
            }
        }
    }
    mb_cred_release(cr);

    if (!deny) {
        return MB_OK;
    }
    if (res == MB_RCTL_RES_OPENFILES) {
        return MB_EMFILE;
    }
    if (res == MB_RCTL_RES_VMEMORYUSE || res == MB_RCTL_RES_DATASIZE ||
        res == MB_RCTL_RES_MEMORYUSE) {
        return MB_ENOMEM;
    }
    return MB_EAGAIN;
}
