/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026, James R Kane */
/*
 * Layer 5 OpenBSM v11 Audit Service & Clonable /dev/auditpipe
 * (Track C2, docs/lld/security-controls.md).
 * Zero raw-boundary lines.
 */

#include <arch/platform.h>
#include <core/exec.h>
#include <core/mem.h>
#include <lib/security.h>
#include <mb/log.h>
#include <mb/mem.h>
#include <mb/sync.h>
#include <services/proc.h>
#include <services/security.h>
#include <services/vfs.h>

constexpr size_t AUDIT_MAX_PIPES = 16U;
constexpr size_t AUDIT_PIPE_MAX_Q = 128U;
constexpr size_t AUDIT_MAX_REC_SZ = 2048U;
constexpr size_t AUDIT_EVCLASS_SLOTS = 128U;

typedef struct {
    uint8_t data[AUDIT_MAX_REC_SZ];
    uint16_t len;
} audit_rec_slot_t;

struct mb_auditpipe {
    mb_refcount_t refs;
    mb_spinlock_t lock;
    mb_wait_list_t waiters MB_GUARDED_BY(lock);
    bool open MB_GUARDED_BY(lock);
    int32_t mode MB_GUARDED_BY(lock); /* 1=trail, 2=local */
    uint32_t qlimit MB_GUARDED_BY(lock);
    uint32_t am_succ MB_GUARDED_BY(lock);
    uint32_t am_fail MB_GUARDED_BY(lock);
    uint32_t na_succ MB_GUARDED_BY(lock);
    uint32_t na_fail MB_GUARDED_BY(lock);
    uint64_t inserts MB_GUARDED_BY(lock);
    uint64_t reads MB_GUARDED_BY(lock);
    uint64_t drops MB_GUARDED_BY(lock);
    uint64_t truncates MB_GUARDED_BY(lock);
    uint32_t head MB_GUARDED_BY(lock);
    uint32_t tail MB_GUARDED_BY(lock);
    uint32_t count MB_GUARDED_BY(lock);
    audit_rec_slot_t *MB_NULLABLE ring; /* AUDIT_PIPE_MAX_Q slots */
};

typedef struct {
    bool used;
    uint16_t event;
    uint32_t ev_class;
} evclass_entry_t;

static mb_spinlock_t g_audit_lock = MB_SPINLOCK_INIT_RANK(MB_RANK_SECURITY);
static int32_t g_audit_cond MB_GUARDED_BY(g_audit_lock) = MB_AUDIT_AUC_NOAUDIT;
static int64_t g_audit_policy MB_GUARDED_BY(g_audit_lock) = 1LL; /* AUDIT_CNT */
static uint32_t g_audit_kmask_succ MB_GUARDED_BY(g_audit_lock) = 0xffffffffU;
static uint32_t g_audit_kmask_fail MB_GUARDED_BY(g_audit_lock) = 0xffffffffU;
static mb_audit_qctrl_t g_audit_qctrl MB_GUARDED_BY(g_audit_lock) = {
    .hiwater = 100, .lowater = 10, .bufsz = 32767, .delay = 20, .minfree = 20,
};
static mb_audit_stat_t g_audit_stat MB_GUARDED_BY(g_audit_lock) = { .version = 1U };
static uint64_t g_audit_filesz_limit MB_GUARDED_BY(g_audit_lock) = 0ULL;
static uint64_t g_audit_currsz MB_GUARDED_BY(g_audit_lock) = 0ULL;
static mb_audit_info_t g_audit_kaudit MB_GUARDED_BY(g_audit_lock) = {};
static mb_file_t *MB_NULLABLE g_audit_trail_file MB_GUARDED_BY(g_audit_lock) = nullptr;
static mb_auditpipe_t *MB_NULLABLE g_audit_pipes[AUDIT_MAX_PIPES] MB_GUARDED_BY(g_audit_lock) = {};
static evclass_entry_t g_evclass[AUDIT_EVCLASS_SLOTS] MB_GUARDED_BY(g_audit_lock) = {};
static bool g_audit_ready = false;

static void set_evclass_locked(uint16_t ev, uint32_t cls) MB_REQUIRES(g_audit_lock) {
    for (size_t i = 0U; i < AUDIT_EVCLASS_SLOTS; i++) {
        if (g_evclass[i].used && g_evclass[i].event == ev) {
            g_evclass[i].ev_class = cls;
            return;
        }
    }
    for (size_t i = 0U; i < AUDIT_EVCLASS_SLOTS; i++) {
        if (!g_evclass[i].used) {
            g_evclass[i].used = true;
            g_evclass[i].event = ev;
            g_evclass[i].ev_class = cls;
            return;
        }
    }
}

void mb_audit_init_cred_default(mb_audit_info_t *MB_NONNULL ai) {
    memset(ai, 0, sizeof(*ai));
    ai->auid = MB_AUDIT_AU_DEFAUDITID;
    ai->am_success = 0xffffffffU;
    ai->am_failure = 0xffffffffU;
    ai->tid_type = 4U; /* AU_IPv4 */
    ai->asid = 0;
}

void mb_audit_init(void) MB_REQUIRES(!&g_audit_lock) {
    if (g_audit_ready) {
        return;
    }
    mb_spin_lock(&g_audit_lock);
    mb_audit_init_cred_default(&g_audit_kaudit);
    /* Seed standard FreeBSD OpenBSM event-to-class mappings (fr/fw/fa/pc/ad/lo/nt). */
    set_evclass_locked(72U /* AUE_OPEN_R */, 0x00000001U);
    set_evclass_locked(73U /* AUE_OPEN_RC */, 0x00000003U);
    set_evclass_locked(76U /* AUE_OPEN_W */, 0x00000002U);
    set_evclass_locked(77U /* AUE_OPEN_WC */, 0x00000002U);
    set_evclass_locked(80U /* AUE_OPEN_RW */, 0x00000003U);
    set_evclass_locked(81U /* AUE_OPEN_RWC */, 0x00000003U);
    set_evclass_locked(7U /* AUE_EXECVE */, 0x00000080U);
    set_evclass_locked(2U /* AUE_FORK */, 0x00000080U);
    set_evclass_locked(1U /* AUE_EXIT */, 0x00000080U);
    set_evclass_locked(10U /* AUE_CHMOD */, 0x00000008U);
    set_evclass_locked(11U /* AUE_CHOWN */, 0x00000008U);
    set_evclass_locked(6U /* AUE_UNLINK */, 0x00000004U);
    set_evclass_locked(200U /* AUE_SETUID */, 0x00000080U);
    set_evclass_locked(135U /* AUE_AUDITCTL */, 0x00000800U);
    set_evclass_locked(138U /* AUE_AUDITON */, 0x00000800U);
    set_evclass_locked(43001U /* AUE_JAIL */, 0x00000800U);
    set_evclass_locked(43025U /* AUE_JAIL_SET */, 0x00000800U);
    set_evclass_locked(43026U /* AUE_JAIL_REMOVE */, 0x00000800U);
    g_audit_ready = true;
    mb_spin_unlock(&g_audit_lock);
}

static uint32_t wall_sec_now(uint32_t *MB_NONNULL out_msec) {
    uint64_t ticks = arch_ticks_now();
    uint64_t freq = arch_ticks_freq();
    if (freq == 0ULL) {
        freq = 1000000ULL;
    }
    uint64_t sec = 1766800000ULL + ticks / freq;
    *out_msec = (uint32_t)(((ticks % freq) * 1000ULL) / freq);
    return (uint32_t)sec;
}

static void audit_broadcast_pipes(const uint8_t *MB_NONNULL rec, size_t len, uint32_t ev_class,
                                  bool is_success) MB_REQUIRES(!&g_audit_lock) {
    mb_auditpipe_t *snap[AUDIT_MAX_PIPES] = {};
    size_t n = 0U;

    mb_spin_lock(&g_audit_lock);
    for (size_t i = 0U; i < AUDIT_MAX_PIPES; i++) {
        if (g_audit_pipes[i] != nullptr && mb_ref_acquire_unless_zero(&g_audit_pipes[i]->refs)) {
            snap[n++] = g_audit_pipes[i];
        }
    }
    mb_spin_unlock(&g_audit_lock);

    for (size_t i = 0U; i < n; i++) {
        mb_auditpipe_t *ap = snap[i];
        mb_spin_lock(&ap->lock);
        if (ap->open && ap->ring != nullptr) {
            bool wanted = (ap->mode == 1) ||
                          mb_bsm_preselect(ev_class, ap->am_succ | ap->na_succ,
                                           ap->am_fail | ap->na_fail, is_success);
            if (wanted) {
                if (ap->count >= ap->qlimit || ap->count >= AUDIT_PIPE_MAX_Q) {
                    ap->drops++;
                } else {
                    size_t copy_n = (len <= AUDIT_MAX_REC_SZ) ? len : AUDIT_MAX_REC_SZ;
                    if (copy_n < len) {
                        ap->truncates++;
                    }
                    audit_rec_slot_t *sl = &ap->ring[ap->tail];
                    memcpy(sl->data, rec, copy_n);
                    sl->len = (uint16_t)copy_n;
                    ap->tail = (ap->tail + 1U) % AUDIT_PIPE_MAX_Q;
                    ap->count++;
                    ap->inserts++;
                    mb_wait_wake_all(&ap->waiters);
                }
            }
        }
        mb_spin_unlock(&ap->lock);
        mb_auditpipe_release(ap);
    }
}

static void audit_deliver_raw(const uint8_t *MB_NONNULL rec, size_t len, uint32_t ev_class,
                              bool is_success, bool from_user, mb_sleepable_t *MB_NONNULL ctx)
    MB_REQUIRES(ctx) MB_REQUIRES(!&g_audit_lock) {
    mb_file_t *trail = nullptr;
    mb_spin_lock(&g_audit_lock);
    g_audit_stat.generated++;
    if (from_user) {
        g_audit_stat.audit++;
    } else {
        g_audit_stat.kernel++;
    }
    g_audit_stat.enqueue++;
    if (g_audit_trail_file != nullptr && g_audit_cond == MB_AUDIT_AUC_AUDITING) {
        trail = g_audit_trail_file;
        mb_file_retain(trail);
    }
    mb_spin_unlock(&g_audit_lock);

    audit_broadcast_pipes(rec, len, ev_class, is_success);

    if (trail != nullptr) {
        size_t wrote = 0U;
        mb_errno_t werr = mb_file_write(trail, rec, len, &wrote, false, 0ULL, ctx);
        mb_file_release(trail);
        if (mb_is_ok(werr) && wrote > 0U) {
            mb_spin_lock(&g_audit_lock);
            g_audit_stat.written++;
            g_audit_stat.totalsize += (int32_t)wrote;
            g_audit_currsz += wrote;
            mb_spin_unlock(&g_audit_lock);
        }
    }
}

mb_errno_t mb_audit_set_trail(mb_proc_t *MB_NONNULL p, const char *MB_NULLABLE path)
    MB_REQUIRES(!&g_audit_lock) {
    mb_cred_t *cr = mb_proc_get_cred(p);
    mb_auth_token_t tok = {};
    mb_errno_t aerr = mb_authorize(MB_PRIV_SYSCTL_WRITE, cr, 0U, &tok);
    uint32_t uid = cr->euid, gid = cr->egid;
    mb_cred_release(cr);
    if (mb_is_err(aerr)) {
        return aerr;
    }

    mb_file_t *new_file = nullptr;
    if (path != nullptr && path[0] != '\0') {
        mb_vnode_t *cwd = mb_proc_get_cwd(p);
        mb_errno_t oerr = mb_vfs_open_at(cwd, path, MB_O_WRONLY | MB_O_CREAT | MB_O_APPEND, 0600U,
                                         uid, gid, &new_file);
        if (cwd != nullptr) {
            mb_vnode_release(cwd);
        }
        if (mb_is_err(oerr) || new_file == nullptr) {
            return mb_is_err(oerr) ? oerr : MB_ENOENT;
        }
    }

    mb_file_t *old_file = nullptr;
    mb_spin_lock(&g_audit_lock);
    old_file = g_audit_trail_file;
    g_audit_trail_file = new_file;
    g_audit_currsz = 0ULL;
    g_audit_stat.auditctl++;
    g_audit_cond = (new_file != nullptr) ? MB_AUDIT_AUC_AUDITING : MB_AUDIT_AUC_NOAUDIT;
    mb_spin_unlock(&g_audit_lock);

    if (old_file != nullptr) {
        mb_file_release(old_file);
    }
    return MB_OK;
}

mb_errno_t mb_audit_submit_user(mb_proc_t *MB_NONNULL p, const uint8_t *MB_NONNULL buf, size_t len,
                                mb_sleepable_t *MB_NONNULL ctx)
    MB_REQUIRES(ctx) MB_REQUIRES(!&g_audit_lock) {
    mb_cred_t *cr = mb_proc_get_cred(p);
    mb_auth_token_t tok = {};
    mb_errno_t aerr = mb_authorize(MB_PRIV_SYSCTL_WRITE, cr, 0U, &tok);
    mb_cred_release(cr);
    if (mb_is_err(aerr)) {
        return aerr;
    }
    if (len == 0U || len > 32767U) {
        return MB_EINVAL;
    }
    uint16_t ev = 0U;
    if (!mb_bsm_validate_record(buf, len, &ev)) {
        return MB_EINVAL;
    }
    uint32_t cls = mb_audit_get_evclass(ev);
    if (cls == 0U) {
        cls = 0xffffffffU;
    }
    audit_deliver_raw(buf, len, cls, true, true, ctx);
    return MB_OK;
}

void mb_audit_record_event(mb_proc_t *MB_NONNULL p, uint16_t event, uint32_t ev_class,
                           const char *MB_NULLABLE path, const char *MB_NULLABLE text,
                           mb_errno_t err, uint32_t retval, mb_sleepable_t *MB_NONNULL ctx)
    MB_REQUIRES(ctx) MB_REQUIRES(!&g_audit_lock) {
    if (!g_audit_ready) {
        return;
    }
    bool active = false;
    uint32_t km_s = 0U, km_f = 0U;
    uint32_t mapped_cls = ev_class;
    mb_spin_lock(&g_audit_lock);
    bool has_pipes = false;
    for (size_t i = 0U; i < AUDIT_MAX_PIPES; i++) {
        if (g_audit_pipes[i] != nullptr) {
            has_pipes = true;
            break;
        }
    }
    active = (g_audit_cond == MB_AUDIT_AUC_AUDITING && g_audit_trail_file != nullptr) || has_pipes;
    km_s = g_audit_kmask_succ;
    km_f = g_audit_kmask_fail;
    if (mapped_cls == 0U) {
        for (size_t i = 0U; i < AUDIT_EVCLASS_SLOTS; i++) {
            if (g_evclass[i].used && g_evclass[i].event == event) {
                mapped_cls = g_evclass[i].ev_class;
                break;
            }
        }
        if (mapped_cls == 0U) {
            mapped_cls = 0xffffffffU;
        }
    }
    mb_spin_unlock(&g_audit_lock);

    if (!active) {
        return;
    }

    mb_cred_t *cr = mb_proc_get_cred(p);
    bool is_ok = mb_is_ok(err);
    uint32_t mask_s = (cr->audit.auid == MB_AUDIT_AU_DEFAUDITID) ? km_s : cr->audit.am_success;
    uint32_t mask_f = (cr->audit.auid == MB_AUDIT_AU_DEFAUDITID) ? km_f : cr->audit.am_failure;
    if (!mb_bsm_preselect(mapped_cls, mask_s, mask_f, is_ok)) {
        mb_cred_release(cr);
        return;
    }

    uint32_t msec = 0U;
    mb_bsm_record_args_t args = {
        .event = event,
        .emod = 0U,
        .sec = wall_sec_now(&msec),
        .msec = msec,
        .auid = cr->audit.auid,
        .euid = cr->euid,
        .egid = cr->egid,
        .ruid = cr->uid,
        .rgid = cr->gid,
        .pid = (uint32_t)p->pid,
        .asid = (uint32_t)cr->audit.asid,
        .tid_port = cr->audit.tid_port,
        .tid_machine = cr->audit.tid_addr[0],
        .path = path,
        .text = text,
        .ret_status = is_ok ? 0U : (uint8_t)err.code,
        .ret_val = retval,
    };
    mb_cred_release(cr);

    uint8_t *buf = (uint8_t *)mb_kmalloc(1536U, 8U);
    if (buf == nullptr) {
        return;
    }
    size_t rec_len = 0U;
    if (mb_is_ok(mb_bsm_encode_record(&args, buf, 1536U, &rec_len))) {
        audit_deliver_raw(buf, rec_len, mapped_cls, is_ok, false, ctx);
    }
    mb_kfree(buf, 1536U, 8U);
}

/* ---------------- auditon(2) State Accessors ---------------- */

int32_t mb_audit_get_cond(void) MB_REQUIRES(!&g_audit_lock) {
    mb_spin_lock(&g_audit_lock);
    int32_t v = g_audit_cond;
    mb_spin_unlock(&g_audit_lock);
    return v;
}

void mb_audit_set_cond(int32_t cond) MB_REQUIRES(!&g_audit_lock) {
    mb_spin_lock(&g_audit_lock);
    g_audit_cond = cond;
    mb_spin_unlock(&g_audit_lock);
}

int64_t mb_audit_get_policy(void) MB_REQUIRES(!&g_audit_lock) {
    mb_spin_lock(&g_audit_lock);
    int64_t v = g_audit_policy;
    mb_spin_unlock(&g_audit_lock);
    return v;
}

void mb_audit_set_policy(int64_t pol) MB_REQUIRES(!&g_audit_lock) {
    mb_spin_lock(&g_audit_lock);
    g_audit_policy = pol;
    mb_spin_unlock(&g_audit_lock);
}

void mb_audit_get_kmask(uint32_t *MB_NONNULL out_succ, uint32_t *MB_NONNULL out_fail)
    MB_REQUIRES(!&g_audit_lock) {
    mb_spin_lock(&g_audit_lock);
    *out_succ = g_audit_kmask_succ;
    *out_fail = g_audit_kmask_fail;
    mb_spin_unlock(&g_audit_lock);
}

void mb_audit_set_kmask(uint32_t succ, uint32_t fail) MB_REQUIRES(!&g_audit_lock) {
    mb_spin_lock(&g_audit_lock);
    g_audit_kmask_succ = succ;
    g_audit_kmask_fail = fail;
    mb_spin_unlock(&g_audit_lock);
}

void mb_audit_get_qctrl(mb_audit_qctrl_t *MB_NONNULL out) MB_REQUIRES(!&g_audit_lock) {
    mb_spin_lock(&g_audit_lock);
    *out = g_audit_qctrl;
    mb_spin_unlock(&g_audit_lock);
}

void mb_audit_set_qctrl(const mb_audit_qctrl_t *MB_NONNULL qc) MB_REQUIRES(!&g_audit_lock) {
    mb_spin_lock(&g_audit_lock);
    g_audit_qctrl = *qc;
    mb_spin_unlock(&g_audit_lock);
}

void mb_audit_get_stat(mb_audit_stat_t *MB_NONNULL out) MB_REQUIRES(!&g_audit_lock) {
    mb_spin_lock(&g_audit_lock);
    *out = g_audit_stat;
    mb_spin_unlock(&g_audit_lock);
}

void mb_audit_get_fstat(uint64_t *MB_NONNULL out_filesz, uint64_t *MB_NONNULL out_currsz)
    MB_REQUIRES(!&g_audit_lock) {
    mb_spin_lock(&g_audit_lock);
    *out_filesz = g_audit_filesz_limit;
    *out_currsz = g_audit_currsz;
    mb_spin_unlock(&g_audit_lock);
}

void mb_audit_set_fsize(uint64_t filesz) MB_REQUIRES(!&g_audit_lock) {
    mb_spin_lock(&g_audit_lock);
    g_audit_filesz_limit = filesz;
    mb_spin_unlock(&g_audit_lock);
}

uint32_t mb_audit_get_evclass(uint16_t event) MB_REQUIRES(!&g_audit_lock) {
    uint32_t cls = 0U;
    mb_spin_lock(&g_audit_lock);
    for (size_t i = 0U; i < AUDIT_EVCLASS_SLOTS; i++) {
        if (g_evclass[i].used && g_evclass[i].event == event) {
            cls = g_evclass[i].ev_class;
            break;
        }
    }
    mb_spin_unlock(&g_audit_lock);
    return cls;
}

void mb_audit_set_evclass(uint16_t event, uint32_t ev_class) MB_REQUIRES(!&g_audit_lock) {
    mb_spin_lock(&g_audit_lock);
    set_evclass_locked(event, ev_class);
    mb_spin_unlock(&g_audit_lock);
}

void mb_audit_get_kaudit(mb_audit_info_t *MB_NONNULL out) MB_REQUIRES(!&g_audit_lock) {
    mb_spin_lock(&g_audit_lock);
    *out = g_audit_kaudit;
    mb_spin_unlock(&g_audit_lock);
}

void mb_audit_set_kaudit(const mb_audit_info_t *MB_NONNULL ai) MB_REQUIRES(!&g_audit_lock) {
    mb_spin_lock(&g_audit_lock);
    g_audit_kaudit = *ai;
    mb_spin_unlock(&g_audit_lock);
}

/* ---------------- Clonable /dev/auditpipe ---------------- */

mb_errno_t mb_auditpipe_open(mb_auditpipe_t *MB_NULLABLE *MB_NONNULL out)
    MB_REQUIRES(!&g_audit_lock) {
    mb_auditpipe_t *ap =
        (mb_auditpipe_t *)mb_kmalloc(sizeof(mb_auditpipe_t), alignof(mb_auditpipe_t));
    if (ap == nullptr) {
        return MB_ENOMEM;
    }
    audit_rec_slot_t *ring = (audit_rec_slot_t *)mb_kmalloc(
        AUDIT_PIPE_MAX_Q * sizeof(audit_rec_slot_t), alignof(audit_rec_slot_t));
    if (ring == nullptr) {
        mb_kfree(ap, sizeof(*ap), alignof(mb_auditpipe_t));
        return MB_ENOMEM;
    }
    memset(ap, 0, sizeof(*ap));
    mb_ref_init(&ap->refs, 1U);
    mb_spin_init_rank(&ap->lock, MB_RANK_SECURITY);
    mb_spin_lock(&ap->lock);
    mb_wait_list_init(&ap->waiters);
    ap->open = true;
    ap->mode = 1; /* AUDITPIPE_PRESELECT_MODE_TRAIL */
    ap->qlimit = 64U;
    ap->am_succ = 0xffffffffU;
    ap->am_fail = 0xffffffffU;
    ap->na_succ = 0xffffffffU;
    ap->na_fail = 0xffffffffU;
    mb_spin_unlock(&ap->lock);
    ap->ring = ring;

    bool inserted = false;
    mb_spin_lock(&g_audit_lock);
    for (size_t i = 0U; i < AUDIT_MAX_PIPES; i++) {
        if (g_audit_pipes[i] == nullptr) {
            g_audit_pipes[i] = ap;
            inserted = true;
            break;
        }
    }
    mb_spin_unlock(&g_audit_lock);

    if (!inserted) {
        mb_kfree(ring, AUDIT_PIPE_MAX_Q * sizeof(audit_rec_slot_t), alignof(audit_rec_slot_t));
        mb_kfree(ap, sizeof(*ap), alignof(mb_auditpipe_t));
        return MB_EMFILE;
    }
    *out = ap;
    return MB_OK;
}

void mb_auditpipe_retain(mb_auditpipe_t *MB_NONNULL ap) {
    mb_ref_acquire(&ap->refs);
}

void mb_auditpipe_release(mb_auditpipe_t *MB_NONNULL ap) MB_REQUIRES(!&g_audit_lock) {
    if (!mb_ref_release(&ap->refs)) {
        return;
    }
    /* Unlink from active broadcast array BEFORE freeing ring memory (Model 41). */
    mb_spin_lock(&g_audit_lock);
    for (size_t i = 0U; i < AUDIT_MAX_PIPES; i++) {
        if (g_audit_pipes[i] == ap) {
            g_audit_pipes[i] = nullptr;
            break;
        }
    }
    mb_spin_unlock(&g_audit_lock);

    mb_spin_lock(&ap->lock);
    ap->open = false;
    mb_wait_wake_all(&ap->waiters);
    mb_spin_unlock(&ap->lock);

    if (ap->ring != nullptr) {
        mb_kfree(ap->ring, AUDIT_PIPE_MAX_Q * sizeof(audit_rec_slot_t), alignof(audit_rec_slot_t));
        ap->ring = nullptr;
    }
    mb_kfree(ap, sizeof(*ap), alignof(mb_auditpipe_t));
}

mb_errno_t mb_auditpipe_read(mb_auditpipe_t *MB_NONNULL ap, void *MB_NONNULL buf, size_t len,
                             bool nonblock, size_t *MB_NONNULL out_read,
                             mb_sleepable_t *MB_NONNULL ctx) MB_REQUIRES(ctx) {
    mb_spin_lock(&ap->lock);
    while (ap->count == 0U) {
        if (!ap->open) {
            mb_spin_unlock(&ap->lock);
            *out_read = 0U;
            return MB_OK;
        }
        if (nonblock) {
            mb_spin_unlock(&ap->lock);
            return MB_EAGAIN;
        }
        if (mb_vfs_has_pending_signal()) {
            mb_spin_unlock(&ap->lock);
            return MB_EINTR;
        }
        mb_wait_sleep(&ap->lock, &ap->waiters, 0ULL, ctx);
    }
    audit_rec_slot_t *sl = &ap->ring[ap->head];
    size_t n = (sl->len < len) ? (size_t)sl->len : len;
    if (n > 0U) {
        memcpy(buf, sl->data, n);
    }
    ap->head = (ap->head + 1U) % AUDIT_PIPE_MAX_Q;
    ap->count--;
    ap->reads++;
    mb_spin_unlock(&ap->lock);
    *out_read = n;
    return MB_OK;
}

uint16_t mb_auditpipe_poll(mb_auditpipe_t *MB_NONNULL ap, uint16_t events) {
    mb_spin_lock(&ap->lock);
    uint16_t rev = (ap->count > 0U) ? (uint16_t)(events & MB_POLLIN) : 0U;
    mb_spin_unlock(&ap->lock);
    return rev;
}

void mb_auditpipe_flush(mb_auditpipe_t *MB_NONNULL ap) {
    mb_spin_lock(&ap->lock);
    ap->head = 0U;
    ap->tail = 0U;
    ap->count = 0U;
    mb_spin_unlock(&ap->lock);
}

uint32_t mb_auditpipe_get_qlen(mb_auditpipe_t *MB_NONNULL ap) {
    mb_spin_lock(&ap->lock);
    uint32_t v = ap->count;
    mb_spin_unlock(&ap->lock);
    return v;
}

uint32_t mb_auditpipe_get_qlimit(mb_auditpipe_t *MB_NONNULL ap) {
    mb_spin_lock(&ap->lock);
    uint32_t v = ap->qlimit;
    mb_spin_unlock(&ap->lock);
    return v;
}

mb_errno_t mb_auditpipe_set_qlimit(mb_auditpipe_t *MB_NONNULL ap, uint32_t lim) {
    if (lim == 0U || lim > AUDIT_PIPE_MAX_Q) {
        return MB_EINVAL;
    }
    mb_spin_lock(&ap->lock);
    ap->qlimit = lim;
    mb_spin_unlock(&ap->lock);
    return MB_OK;
}

int32_t mb_auditpipe_get_mode(mb_auditpipe_t *MB_NONNULL ap) {
    mb_spin_lock(&ap->lock);
    int32_t v = ap->mode;
    mb_spin_unlock(&ap->lock);
    return v;
}

mb_errno_t mb_auditpipe_set_mode(mb_auditpipe_t *MB_NONNULL ap, int32_t mode) {
    if (mode != 1 && mode != 2) {
        return MB_EINVAL;
    }
    mb_spin_lock(&ap->lock);
    ap->mode = mode;
    mb_spin_unlock(&ap->lock);
    return MB_OK;
}

void mb_auditpipe_get_flags(mb_auditpipe_t *MB_NONNULL ap, uint32_t *MB_NONNULL out_succ,
                            uint32_t *MB_NONNULL out_fail) {
    mb_spin_lock(&ap->lock);
    *out_succ = ap->am_succ;
    *out_fail = ap->am_fail;
    mb_spin_unlock(&ap->lock);
}

void mb_auditpipe_set_flags(mb_auditpipe_t *MB_NONNULL ap, uint32_t succ, uint32_t fail) {
    mb_spin_lock(&ap->lock);
    ap->am_succ = succ;
    ap->am_fail = fail;
    mb_spin_unlock(&ap->lock);
}

void mb_auditpipe_get_naflags(mb_auditpipe_t *MB_NONNULL ap, uint32_t *MB_NONNULL out_succ,
                              uint32_t *MB_NONNULL out_fail) {
    mb_spin_lock(&ap->lock);
    *out_succ = ap->na_succ;
    *out_fail = ap->na_fail;
    mb_spin_unlock(&ap->lock);
}

void mb_auditpipe_set_naflags(mb_auditpipe_t *MB_NONNULL ap, uint32_t succ, uint32_t fail) {
    mb_spin_lock(&ap->lock);
    ap->na_succ = succ;
    ap->na_fail = fail;
    mb_spin_unlock(&ap->lock);
}

void mb_auditpipe_get_stats(mb_auditpipe_t *MB_NONNULL ap, uint64_t *MB_NONNULL out_ins,
                            uint64_t *MB_NONNULL out_reads, uint64_t *MB_NONNULL out_drops,
                            uint64_t *MB_NONNULL out_trunc) {
    mb_spin_lock(&ap->lock);
    *out_ins = ap->inserts;
    *out_reads = ap->reads;
    *out_drops = ap->drops;
    *out_trunc = ap->truncates;
    mb_spin_unlock(&ap->lock);
}
