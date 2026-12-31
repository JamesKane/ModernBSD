/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026, James R Kane */
/*
 * Layer 6 FreeBSD 16.0 Track C2 Syscalls:
 *   - BSM Audit: 445 audit, 446 auditon, 447 getauid, 448 setauid,
 *                449 getaudit, 450 setaudit, 451 getaudit_addr,
 *                452 setaudit_addr, 453 auditctl, plus /dev/auditpipe ioctls
 *   - MAC Framework: 384 __mac_get_proc, 385 __mac_set_proc,
 *                    386 __mac_get_fd, 387 __mac_get_file, 388 __mac_set_fd,
 *                    389 __mac_set_file, 409 __mac_get_pid, 410 __mac_get_link,
 *                    411 __mac_set_link, 415 __mac_execve
 *   - RCTL/RACCT: 525 rctl_get_racct, 526 rctl_get_rules, 527 rctl_get_limits,
 *                 528 rctl_add_rule, 529 rctl_remove_rule
 * Zero raw-boundary lines.
 */

#include "syscall_priv.h"
#include <bsm/audit.h>
#include <bsm/audit_kevents.h>
#include <core/mem.h>
#include <mb/mem.h>
#include <security/audit/audit_ioctl.h>
#include <services/security.h>
#include <sys/mac.h>
#include <sys/rctl.h>

/* ---------------- Audit Helpers ---------------- */

static void audit_to_abi_info(const mb_audit_info_t *MB_NONNULL src,
                              struct auditinfo *MB_NONNULL dst) {
    memset(dst, 0, sizeof(*dst));
    dst->ai_auid = (au_id_t)src->auid;
    dst->ai_mask.am_success = src->am_success;
    dst->ai_mask.am_failure = src->am_failure;
    dst->ai_termid.port = src->tid_port;
    dst->ai_termid.machine = src->tid_addr[0];
    dst->ai_asid = (au_asid_t)src->asid;
}

static void audit_from_abi_info(const struct auditinfo *MB_NONNULL src,
                                mb_audit_info_t *MB_NONNULL dst) {
    memset(dst, 0, sizeof(*dst));
    dst->auid = (uint32_t)src->ai_auid;
    dst->am_success = src->ai_mask.am_success;
    dst->am_failure = src->ai_mask.am_failure;
    dst->tid_port = src->ai_termid.port;
    dst->tid_type = AU_IPv4;
    dst->tid_addr[0] = src->ai_termid.machine;
    dst->asid = (int32_t)src->ai_asid;
}

static void audit_to_abi_addr(const mb_audit_info_t *MB_NONNULL src,
                              struct auditinfo_addr *MB_NONNULL dst) {
    memset(dst, 0, sizeof(*dst));
    dst->ai_auid = (au_id_t)src->auid;
    dst->ai_mask.am_success = src->am_success;
    dst->ai_mask.am_failure = src->am_failure;
    dst->ai_termid.at_port = src->tid_port;
    dst->ai_termid.at_type = (src->tid_type != 0U) ? src->tid_type : AU_IPv4;
    memcpy(dst->ai_termid.at_addr, src->tid_addr, sizeof(dst->ai_termid.at_addr));
    dst->ai_asid = (au_asid_t)src->asid;
    dst->ai_flags = (au_asflgs_t)src->flags;
}

static void audit_from_abi_addr(const struct auditinfo_addr *MB_NONNULL src,
                                mb_audit_info_t *MB_NONNULL dst) {
    memset(dst, 0, sizeof(*dst));
    dst->auid = (uint32_t)src->ai_auid;
    dst->am_success = src->ai_mask.am_success;
    dst->am_failure = src->ai_mask.am_failure;
    dst->tid_port = src->ai_termid.at_port;
    dst->tid_type = (src->ai_termid.at_type != 0U) ? src->ai_termid.at_type : AU_IPv4;
    memcpy(dst->tid_addr, src->ai_termid.at_addr, sizeof(dst->tid_addr));
    dst->asid = (int32_t)src->ai_asid;
    dst->flags = (uint64_t)src->ai_flags;
}

static mb_errno_t proc_update_cred_audit(mb_proc_t *MB_NONNULL p,
                                         const mb_audit_info_t *MB_NONNULL ai) {
    mb_cred_t *cur = mb_proc_get_cred(p);
    mb_auth_token_t tok = {};
    mb_errno_t aerr = mb_authorize(MB_PRIV_SYSCTL_WRITE, cur, 0U, &tok);
    if (mb_is_err(aerr)) {
        mb_cred_release(cur);
        return aerr;
    }
    mb_cred_t *nc = mb_cred_clone(cur);
    mb_cred_release(cur);
    if (nc == nullptr) {
        return MB_ENOMEM;
    }
    nc->audit = *ai;
    mb_spin_lock(&p->lock);
    mb_cred_t *old = p->cred;
    p->cred = nc;
    mb_spin_unlock(&p->lock);
    mb_cred_release(old);
    return MB_OK;
}

bool mb_sys_auditpipe_ioctl(mb_file_t *MB_NONNULL f, uint64_t cmd, uint64_t arg_ua,
                            mb_errno_t *MB_NONNULL out_err) {
    if (f->kind != MB_FILE_AUDITPIPE || f->auditpipe == nullptr) {
        return false;
    }
    mb_auditpipe_t *ap = f->auditpipe;
    switch (cmd) {
    case AUDITPIPE_GET_QLEN: {
        u_int v = mb_auditpipe_get_qlen(ap);
        *out_err = arch_copyout(&v, arg_ua, sizeof(v));
        return true;
    }
    case AUDITPIPE_GET_QLIMIT: {
        u_int v = mb_auditpipe_get_qlimit(ap);
        *out_err = arch_copyout(&v, arg_ua, sizeof(v));
        return true;
    }
    case AUDITPIPE_SET_QLIMIT: {
        u_int v = 0U;
        mb_errno_t err = arch_copyin(arg_ua, &v, sizeof(v));
        if (mb_is_ok(err)) {
            err = mb_auditpipe_set_qlimit(ap, v);
        }
        *out_err = err;
        return true;
    }
    case AUDITPIPE_GET_QLIMIT_MIN: {
        u_int v = 1U;
        *out_err = arch_copyout(&v, arg_ua, sizeof(v));
        return true;
    }
    case AUDITPIPE_GET_QLIMIT_MAX: {
        u_int v = 128U;
        *out_err = arch_copyout(&v, arg_ua, sizeof(v));
        return true;
    }
    case AUDITPIPE_GET_PRESELECT_MODE: {
        int m = mb_auditpipe_get_mode(ap);
        *out_err = arch_copyout(&m, arg_ua, sizeof(m));
        return true;
    }
    case AUDITPIPE_SET_PRESELECT_MODE: {
        int m = 0;
        mb_errno_t err = arch_copyin(arg_ua, &m, sizeof(m));
        if (mb_is_ok(err)) {
            err = mb_auditpipe_set_mode(ap, m);
        }
        *out_err = err;
        return true;
    }
    case AUDITPIPE_GET_PRESELECT_FLAGS: {
        au_mask_t m = {};
        mb_auditpipe_get_flags(ap, &m.am_success, &m.am_failure);
        *out_err = arch_copyout(&m, arg_ua, sizeof(m));
        return true;
    }
    case AUDITPIPE_SET_PRESELECT_FLAGS: {
        au_mask_t m = {};
        mb_errno_t err = arch_copyin(arg_ua, &m, sizeof(m));
        if (mb_is_ok(err)) {
            mb_auditpipe_set_flags(ap, m.am_success, m.am_failure);
        }
        *out_err = err;
        return true;
    }
    case AUDITPIPE_GET_PRESELECT_NAFLAGS: {
        au_mask_t m = {};
        mb_auditpipe_get_naflags(ap, &m.am_success, &m.am_failure);
        *out_err = arch_copyout(&m, arg_ua, sizeof(m));
        return true;
    }
    case AUDITPIPE_SET_PRESELECT_NAFLAGS: {
        au_mask_t m = {};
        mb_errno_t err = arch_copyin(arg_ua, &m, sizeof(m));
        if (mb_is_ok(err)) {
            mb_auditpipe_set_naflags(ap, m.am_success, m.am_failure);
        }
        *out_err = err;
        return true;
    }
    case AUDITPIPE_FLUSH:
        mb_auditpipe_flush(ap);
        *out_err = MB_OK;
        return true;
    case AUDITPIPE_GET_MAXAUDITDATA: {
        u_int v = MAXAUDITDATA;
        *out_err = arch_copyout(&v, arg_ua, sizeof(v));
        return true;
    }
    case AUDITPIPE_GET_INSERTS:
    case AUDITPIPE_GET_READS:
    case AUDITPIPE_GET_DROPS:
    case AUDITPIPE_GET_TRUNCATES: {
        uint64_t ins = 0ULL, rds = 0ULL, drp = 0ULL, tr = 0ULL;
        mb_auditpipe_get_stats(ap, &ins, &rds, &drp, &tr);
        uint64_t v = (cmd == AUDITPIPE_GET_INSERTS)   ? ins
                     : (cmd == AUDITPIPE_GET_READS)   ? rds
                     : (cmd == AUDITPIPE_GET_DROPS)   ? drp
                                                      : tr;
        *out_err = arch_copyout(&v, arg_ua, sizeof(v));
        return true;
    }
    default:
        *out_err = MB_ENOTTY;
        return true;
    }
}

static mb_errno_t handle_auditon(mb_proc_t *MB_NONNULL p, int cmd, uint64_t data_ua, uint32_t len) {
    mb_cred_t *cr = mb_proc_get_cred(p);
    bool is_root = (cr->euid == 0U);

    switch (cmd) {
    case A_GETCOND:
    case A_OLDGETCOND: {
        int32_t v = mb_audit_get_cond();
        mb_cred_release(cr);
        if (len < sizeof(v)) {
            return MB_EINVAL;
        }
        return arch_copyout(&v, data_ua, sizeof(v));
    }
    case A_SETCOND:
    case A_OLDSETCOND: {
        mb_cred_release(cr);
        if (!is_root) {
            return MB_EPERM;
        }
        int32_t v = 0;
        if (len < sizeof(v)) {
            return MB_EINVAL;
        }
        mb_errno_t err = arch_copyin(data_ua, &v, sizeof(v));
        if (mb_is_ok(err)) {
            mb_audit_set_cond(v);
        }
        return err;
    }
    case A_GETPOLICY:
    case A_OLDGETPOLICY: {
        int64_t pol = mb_audit_get_policy();
        mb_cred_release(cr);
        if (len >= sizeof(int64_t)) {
            return arch_copyout(&pol, data_ua, sizeof(pol));
        }
        if (len >= sizeof(int32_t)) {
            int32_t p32 = (int32_t)pol;
            return arch_copyout(&p32, data_ua, sizeof(p32));
        }
        return MB_EINVAL;
    }
    case A_SETPOLICY:
    case A_OLDSETPOLICY: {
        mb_cred_release(cr);
        if (!is_root) {
            return MB_EPERM;
        }
        int64_t pol = 0LL;
        mb_errno_t err = MB_EINVAL;
        if (len >= sizeof(int64_t)) {
            err = arch_copyin(data_ua, &pol, sizeof(pol));
        } else if (len >= sizeof(int32_t)) {
            int32_t p32 = 0;
            err = arch_copyin(data_ua, &p32, sizeof(p32));
            pol = (int64_t)p32;
        }
        if (mb_is_ok(err)) {
            mb_audit_set_policy(pol);
        }
        return err;
    }
    case A_GETKMASK: {
        mb_cred_release(cr);
        au_mask_t m = {};
        if (len < sizeof(m)) {
            return MB_EINVAL;
        }
        mb_audit_get_kmask(&m.am_success, &m.am_failure);
        return arch_copyout(&m, data_ua, sizeof(m));
    }
    case A_SETKMASK: {
        mb_cred_release(cr);
        if (!is_root) {
            return MB_EPERM;
        }
        au_mask_t m = {};
        if (len < sizeof(m)) {
            return MB_EINVAL;
        }
        mb_errno_t err = arch_copyin(data_ua, &m, sizeof(m));
        if (mb_is_ok(err)) {
            mb_audit_set_kmask(m.am_success, m.am_failure);
        }
        return err;
    }
    case A_GETQCTRL:
    case A_OLDGETQCTRL: {
        mb_cred_release(cr);
        struct au_qctrl qc = {};
        if (len < sizeof(qc)) {
            return MB_EINVAL;
        }
        mb_audit_qctrl_t mqc = {};
        mb_audit_get_qctrl(&mqc);
        qc.aq_hiwater = mqc.hiwater;
        qc.aq_lowater = mqc.lowater;
        qc.aq_bufsz = mqc.bufsz;
        qc.aq_delay = mqc.delay;
        qc.aq_minfree = mqc.minfree;
        return arch_copyout(&qc, data_ua, sizeof(qc));
    }
    case A_SETQCTRL:
    case A_OLDSETQCTRL: {
        mb_cred_release(cr);
        if (!is_root) {
            return MB_EPERM;
        }
        struct au_qctrl qc = {};
        if (len < sizeof(qc)) {
            return MB_EINVAL;
        }
        mb_errno_t err = arch_copyin(data_ua, &qc, sizeof(qc));
        if (mb_is_ok(err)) {
            mb_audit_qctrl_t mqc = {
                .hiwater = qc.aq_hiwater,
                .lowater = qc.aq_lowater,
                .bufsz = qc.aq_bufsz,
                .delay = qc.aq_delay,
                .minfree = qc.aq_minfree,
            };
            mb_audit_set_qctrl(&mqc);
        }
        return err;
    }
    case A_GETSTAT: {
        mb_cred_release(cr);
        au_stat_t st = {};
        if (len < sizeof(st)) {
            return MB_EINVAL;
        }
        mb_audit_stat_t ms = {};
        mb_audit_get_stat(&ms);
        st.as_version = ms.version;
        st.as_numevent = ms.numevent;
        st.as_generated = ms.generated;
        st.as_nonattrib = ms.nonattrib;
        st.as_kernel = ms.kernel;
        st.as_audit = ms.audit;
        st.as_auditctl = ms.auditctl;
        st.as_enqueue = ms.enqueue;
        st.as_written = ms.written;
        st.as_wblocked = ms.wblocked;
        st.as_rblocked = ms.rblocked;
        st.as_dropped = ms.dropped;
        st.as_totalsize = ms.totalsize;
        st.as_memused = ms.memused;
        return arch_copyout(&st, data_ua, sizeof(st));
    }
    case A_GETFSIZE: {
        mb_cred_release(cr);
        au_fstat_t fs = {};
        if (len < sizeof(fs)) {
            return MB_EINVAL;
        }
        mb_audit_get_fstat(&fs.af_filesz, &fs.af_currsz);
        return arch_copyout(&fs, data_ua, sizeof(fs));
    }
    case A_SETFSIZE: {
        mb_cred_release(cr);
        if (!is_root) {
            return MB_EPERM;
        }
        au_fstat_t fs = {};
        if (len < sizeof(fs)) {
            return MB_EINVAL;
        }
        mb_errno_t err = arch_copyin(data_ua, &fs, sizeof(fs));
        if (mb_is_ok(err)) {
            mb_audit_set_fsize(fs.af_filesz);
        }
        return err;
    }
    case A_GETCLASS: {
        mb_cred_release(cr);
        au_evclass_map_t evc = {};
        if (len < sizeof(evc)) {
            return MB_EINVAL;
        }
        mb_errno_t err = arch_copyin(data_ua, &evc, sizeof(evc));
        if (mb_is_err(err)) {
            return err;
        }
        evc.ec_class = mb_audit_get_evclass(evc.ec_number);
        return arch_copyout(&evc, data_ua, sizeof(evc));
    }
    case A_SETCLASS: {
        mb_cred_release(cr);
        if (!is_root) {
            return MB_EPERM;
        }
        au_evclass_map_t evc = {};
        if (len < sizeof(evc)) {
            return MB_EINVAL;
        }
        mb_errno_t err = arch_copyin(data_ua, &evc, sizeof(evc));
        if (mb_is_ok(err)) {
            mb_audit_set_evclass(evc.ec_number, evc.ec_class);
        }
        return err;
    }
    case A_GETPINFO:
    case A_GETPINFO_ADDR: {
        if (cmd == A_GETPINFO) {
            struct auditpinfo api = {};
            if (len < sizeof(api)) {
                mb_cred_release(cr);
                return MB_EINVAL;
            }
            mb_errno_t err = arch_copyin(data_ua, &api, sizeof(api));
            if (mb_is_err(err)) {
                mb_cred_release(cr);
                return err;
            }
            mb_proc_t *tp = mb_proc_find_visible(cr, api.ap_pid);
            mb_cred_release(cr);
            if (tp == nullptr) {
                return MB_ESRCH;
            }
            mb_cred_t *tc = mb_proc_get_cred(tp);
            api.ap_auid = (au_id_t)tc->audit.auid;
            api.ap_mask.am_success = tc->audit.am_success;
            api.ap_mask.am_failure = tc->audit.am_failure;
            api.ap_termid.port = tc->audit.tid_port;
            api.ap_termid.machine = tc->audit.tid_addr[0];
            api.ap_asid = (au_asid_t)tc->audit.asid;
            mb_cred_release(tc);
            mb_proc_release(tp);
            return arch_copyout(&api, data_ua, sizeof(api));
        } else {
            struct auditpinfo_addr api = {};
            if (len < sizeof(api)) {
                mb_cred_release(cr);
                return MB_EINVAL;
            }
            mb_errno_t err = arch_copyin(data_ua, &api, sizeof(api));
            if (mb_is_err(err)) {
                mb_cred_release(cr);
                return err;
            }
            mb_proc_t *tp = mb_proc_find_visible(cr, api.ap_pid);
            mb_cred_release(cr);
            if (tp == nullptr) {
                return MB_ESRCH;
            }
            mb_cred_t *tc = mb_proc_get_cred(tp);
            api.ap_auid = (au_id_t)tc->audit.auid;
            api.ap_mask.am_success = tc->audit.am_success;
            api.ap_mask.am_failure = tc->audit.am_failure;
            api.ap_termid.at_port = tc->audit.tid_port;
            api.ap_termid.at_type = tc->audit.tid_type;
            memcpy(api.ap_termid.at_addr, tc->audit.tid_addr, sizeof(api.ap_termid.at_addr));
            api.ap_asid = (au_asid_t)tc->audit.asid;
            api.ap_flags = (au_asflgs_t)tc->audit.flags;
            mb_cred_release(tc);
            mb_proc_release(tp);
            return arch_copyout(&api, data_ua, sizeof(api));
        }
    }
    case A_SETPMASK: {
        if (!is_root) {
            mb_cred_release(cr);
            return MB_EPERM;
        }
        struct auditpinfo api = {};
        if (len < sizeof(api)) {
            mb_cred_release(cr);
            return MB_EINVAL;
        }
        mb_errno_t err = arch_copyin(data_ua, &api, sizeof(api));
        if (mb_is_err(err)) {
            mb_cred_release(cr);
            return err;
        }
        mb_proc_t *tp = mb_proc_find_visible(cr, api.ap_pid);
        mb_cred_release(cr);
        if (tp == nullptr) {
            return MB_ESRCH;
        }
        mb_cred_t *tc = mb_proc_get_cred(tp);
        mb_audit_info_t nai = tc->audit;
        mb_cred_release(tc);
        nai.am_success = api.ap_mask.am_success;
        nai.am_failure = api.ap_mask.am_failure;
        err = proc_update_cred_audit(tp, &nai);
        mb_proc_release(tp);
        return err;
    }
    case A_GETKAUDIT: {
        mb_cred_release(cr);
        struct auditinfo_addr aia = {};
        if (len < sizeof(aia)) {
            return MB_EINVAL;
        }
        mb_audit_info_t ai = {};
        mb_audit_get_kaudit(&ai);
        audit_to_abi_addr(&ai, &aia);
        return arch_copyout(&aia, data_ua, sizeof(aia));
    }
    case A_SETKAUDIT: {
        mb_cred_release(cr);
        if (!is_root) {
            return MB_EPERM;
        }
        struct auditinfo_addr aia = {};
        if (len < sizeof(aia)) {
            return MB_EINVAL;
        }
        mb_errno_t err = arch_copyin(data_ua, &aia, sizeof(aia));
        if (mb_is_ok(err)) {
            mb_audit_info_t ai = {};
            audit_from_abi_addr(&aia, &ai);
            mb_audit_set_kaudit(&ai);
        }
        return err;
    }
    case A_SENDTRIGGER:
    case A_SETSTAT:
    case A_SETUMASK:
    case A_SETSMASK:
        mb_cred_release(cr);
        return is_root ? MB_OK : MB_EPERM;
    default:
        mb_cred_release(cr);
        return MB_EINVAL;
    }
}

/* ---------------- MAC Helpers ---------------- */

static mb_errno_t mac_copyout_label(uint64_t mac_ua, const mb_mac_label_t *MB_NONNULL lbl) {
    struct mac um = {};
    mb_errno_t err = arch_copyin(mac_ua, &um, sizeof(um));
    if (mb_is_err(err)) {
        return err;
    }
    if (um.m_string == nullptr || um.m_buflen == 0U || um.m_buflen > MAC_MAX_LABEL_BUF_LEN) {
        return MB_EINVAL;
    }
    char req[256] = {};
    size_t req_cap = (um.m_buflen < sizeof(req)) ? um.m_buflen : sizeof(req);
    (void)arch_copyinstr((uint64_t)(uintptr_t)um.m_string, req, req_cap, nullptr);

    char out[256] = {};
    err = mb_mac_format_label(lbl, req, out, sizeof(out));
    if (mb_is_err(err)) {
        return err;
    }
    size_t olen = strnlen(out, sizeof(out) - 1U) + 1U;
    if (olen > um.m_buflen) {
        return MB_ERANGE;
    }
    return arch_copyout(out, (uint64_t)(uintptr_t)um.m_string, olen);
}

static mb_errno_t mac_copyin_text(uint64_t mac_ua, char *MB_NONNULL out, size_t cap) {
    struct mac um = {};
    mb_errno_t err = arch_copyin(mac_ua, &um, sizeof(um));
    if (mb_is_err(err)) {
        return err;
    }
    if (um.m_string == nullptr || um.m_buflen == 0U || um.m_buflen > MAC_MAX_LABEL_BUF_LEN) {
        return MB_EINVAL;
    }
    size_t lim = (um.m_buflen < cap) ? um.m_buflen : cap;
    return arch_copyinstr((uint64_t)(uintptr_t)um.m_string, out, lim, nullptr);
}

static mb_errno_t mac_apply_to_proc(mb_proc_t *MB_NONNULL p, const char *MB_NONNULL text) {
    mb_cred_t *cur = mb_proc_get_cred(p);
    mb_cred_t *nc = mb_cred_clone(cur);
    bool is_root = (cur->euid == 0U);
    mb_cred_release(cur);
    if (nc == nullptr) {
        return MB_ENOMEM;
    }
    mb_errno_t err = mb_mac_apply_text(&nc->mac, text, is_root);
    if (mb_is_err(err)) {
        mb_cred_release(nc);
        return err;
    }
    mb_spin_lock(&p->lock);
    mb_cred_t *old = p->cred;
    p->cred = nc;
    mb_spin_unlock(&p->lock);
    mb_cred_release(old);
    return MB_OK;
}

/* ---------------- Syscall Audit Hook ---------------- */

void mb_sys_audit_hook(mb_proc_t *MB_NONNULL p, uint32_t num,
                       const uint64_t args[MB_NONNULL static 8], mb_errno_t err, uint64_t retval,
                       mb_sleepable_t *MB_NONNULL ctx) MB_REQUIRES(ctx) {
    uint16_t ev = 0U;
    uint32_t cls = 0U;
    char path[128] = {};
    const char *p_arg = nullptr;

    switch (num) {
    case SYS_openat:
        ev = AUE_OPEN_R;
        cls = 0x00000001U;
        if (args[1] != 0ULL && mb_is_ok(arch_copyinstr(args[1], path, sizeof(path), nullptr))) {
            p_arg = path;
        }
        break;
    case SYS_execve:
        ev = AUE_EXECVE;
        cls = 0x00000080U;
        if (args[0] != 0ULL && mb_is_ok(arch_copyinstr(args[0], path, sizeof(path), nullptr))) {
            p_arg = path;
        }
        break;
    case SYS_unlinkat:
        ev = AUE_UNLINK;
        cls = 0x00000004U;
        if (args[1] != 0ULL && mb_is_ok(arch_copyinstr(args[1], path, sizeof(path), nullptr))) {
            p_arg = path;
        }
        break;
    case SYS_setuid:
        ev = AUE_SETUID;
        cls = 0x00000080U;
        break;
    case SYS_jail_set:
        ev = AUE_JAIL_SET;
        cls = 0x00000800U;
        break;
    case SYS_jail_remove:
        ev = AUE_JAIL_REMOVE;
        cls = 0x00000800U;
        break;
    case SYS_auditctl:
        ev = AUE_AUDITCTL;
        cls = 0x00000800U;
        break;
    default:
        return;
    }

    mb_audit_record_event(p, ev, cls, p_arg, nullptr, err, (uint32_t)retval, ctx);
}

/* ---------------- Main C2 Syscall Dispatcher ---------------- */

bool mb_sys_dispatch_security(mb_proc_t *MB_NONNULL p, uint32_t num,
                              const uint64_t args[MB_NONNULL static 8],
                              mb_trapframe_t *MB_NONNULL tf, mb_sysret_t *MB_NONNULL ret,
                              mb_errno_t *MB_NONNULL out_err, mb_sleepable_t *MB_NONNULL ctx)
    MB_REQUIRES(ctx) {
    switch (num) {
    /* ---- BSM Audit ---- */
    case SYS_audit: {
        uint64_t rec_ua = args[0];
        uint32_t rlen = (uint32_t)args[1];
        if (rec_ua == 0ULL || rlen == 0U || rlen > MAXAUDITDATA) {
            *out_err = MB_EINVAL;
            return true;
        }
        uint8_t *kbuf = (uint8_t *)mb_kmalloc(rlen, 8U);
        if (kbuf == nullptr) {
            *out_err = MB_ENOMEM;
            return true;
        }
        mb_errno_t err = arch_copyin(rec_ua, kbuf, rlen);
        if (mb_is_ok(err)) {
            err = mb_audit_submit_user(p, kbuf, rlen, ctx);
        }
        mb_kfree(kbuf, rlen, 8U);
        *out_err = err;
        ret->r0 = 0ULL;
        return true;
    }
    case SYS_auditon:
        *out_err = handle_auditon(p, (int)args[0], args[1], (uint32_t)args[2]);
        ret->r0 = 0ULL;
        return true;

    case SYS_getauid: {
        mb_cred_t *cr = mb_proc_get_cred(p);
        au_id_t auid = (au_id_t)cr->audit.auid;
        mb_cred_release(cr);
        *out_err = arch_copyout(&auid, args[0], sizeof(auid));
        ret->r0 = 0ULL;
        return true;
    }
    case SYS_setauid: {
        au_id_t auid = 0U;
        mb_errno_t err = arch_copyin(args[0], &auid, sizeof(auid));
        if (mb_is_ok(err)) {
            mb_cred_t *cr = mb_proc_get_cred(p);
            mb_audit_info_t ai = cr->audit;
            mb_cred_release(cr);
            ai.auid = (uint32_t)auid;
            err = proc_update_cred_audit(p, &ai);
        }
        *out_err = err;
        ret->r0 = 0ULL;
        return true;
    }
    case SYS_getaudit: {
        mb_cred_t *cr = mb_proc_get_cred(p);
        struct auditinfo ai = {};
        audit_to_abi_info(&cr->audit, &ai);
        mb_cred_release(cr);
        *out_err = arch_copyout(&ai, args[0], sizeof(ai));
        ret->r0 = 0ULL;
        return true;
    }
    case SYS_setaudit: {
        struct auditinfo ai = {};
        mb_errno_t err = arch_copyin(args[0], &ai, sizeof(ai));
        if (mb_is_ok(err)) {
            mb_audit_info_t mai = {};
            audit_from_abi_info(&ai, &mai);
            err = proc_update_cred_audit(p, &mai);
        }
        *out_err = err;
        ret->r0 = 0ULL;
        return true;
    }
    case SYS_getaudit_addr: {
        if ((size_t)args[1] < sizeof(struct auditinfo_addr)) {
            *out_err = MB_EINVAL;
            return true;
        }
        mb_cred_t *cr = mb_proc_get_cred(p);
        struct auditinfo_addr aia = {};
        audit_to_abi_addr(&cr->audit, &aia);
        mb_cred_release(cr);
        *out_err = arch_copyout(&aia, args[0], sizeof(aia));
        ret->r0 = 0ULL;
        return true;
    }
    case SYS_setaudit_addr: {
        if ((size_t)args[1] < sizeof(struct auditinfo_addr)) {
            *out_err = MB_EINVAL;
            return true;
        }
        struct auditinfo_addr aia = {};
        mb_errno_t err = arch_copyin(args[0], &aia, sizeof(aia));
        if (mb_is_ok(err)) {
            mb_audit_info_t mai = {};
            audit_from_abi_addr(&aia, &mai);
            err = proc_update_cred_audit(p, &mai);
        }
        *out_err = err;
        ret->r0 = 0ULL;
        return true;
    }
    case SYS_auditctl: {
        if (args[0] == 0ULL) {
            *out_err = mb_audit_set_trail(p, nullptr);
            ret->r0 = 0ULL;
            return true;
        }
        char path[256] = {};
        mb_errno_t err = arch_copyinstr(args[0], path, sizeof(path), nullptr);
        if (mb_is_ok(err)) {
            err = mb_audit_set_trail(p, path);
        }
        *out_err = err;
        ret->r0 = 0ULL;
        return true;
    }

    /* ---- MAC Framework ---- */
    case SYS___mac_get_proc: {
        mb_cred_t *cr = mb_proc_get_cred(p);
        mb_mac_label_t lbl = cr->mac;
        mb_cred_release(cr);
        *out_err = mac_copyout_label(args[0], &lbl);
        ret->r0 = 0ULL;
        return true;
    }
    case SYS___mac_set_proc: {
        char text[256] = {};
        mb_errno_t err = mac_copyin_text(args[0], text, sizeof(text));
        if (mb_is_ok(err)) {
            err = mac_apply_to_proc(p, text);
        }
        *out_err = err;
        ret->r0 = 0ULL;
        return true;
    }
    case SYS___mac_get_pid: {
        mb_cred_t *cr = mb_proc_get_cred(p);
        mb_proc_t *tp = mb_proc_find_visible(cr, (int32_t)args[0]);
        mb_cred_release(cr);
        if (tp == nullptr) {
            *out_err = MB_ESRCH;
            return true;
        }
        mb_cred_t *tc = mb_proc_get_cred(tp);
        mb_mac_label_t lbl = tc->mac;
        mb_cred_release(tc);
        mb_proc_release(tp);
        *out_err = mac_copyout_label(args[1], &lbl);
        ret->r0 = 0ULL;
        return true;
    }
    case SYS___mac_get_fd: {
        mb_file_t *f = nullptr;
        mb_errno_t err = mb_fd_lookup(p->fds, (int)args[0], 0ULL, &f);
        if (mb_is_err(err) || f == nullptr) {
            *out_err = mb_is_err(err) ? err : MB_EBADF;
            return true;
        }
        mb_mac_label_t lbl = {};
        mb_mac_label_init_default(&lbl);
        if (f->vnode != nullptr) {
            mb_spin_lock(&f->vnode->lock);
            lbl.biba = f->vnode->mac_biba;
            mb_spin_unlock(&f->vnode->lock);
        }
        mb_file_release(f);
        *out_err = mac_copyout_label(args[1], &lbl);
        ret->r0 = 0ULL;
        return true;
    }
    case SYS___mac_set_fd: {
        char text[256] = {};
        mb_errno_t err = mac_copyin_text(args[1], text, sizeof(text));
        if (mb_is_err(err)) {
            *out_err = err;
            return true;
        }
        mb_file_t *f = nullptr;
        err = mb_fd_lookup(p->fds, (int)args[0], 0ULL, &f);
        if (mb_is_err(err) || f == nullptr) {
            *out_err = mb_is_err(err) ? err : MB_EBADF;
            return true;
        }
        mb_cred_t *cr = mb_proc_get_cred(p);
        bool is_root = (cr->euid == 0U);
        mb_cred_release(cr);
        if (f->vnode != nullptr) {
            mb_spin_lock(&f->vnode->lock);
            mb_mac_label_t lbl = { .biba = f->vnode->mac_biba };
            err = mb_mac_apply_text(&lbl, text, is_root);
            if (mb_is_ok(err)) {
                f->vnode->mac_biba = lbl.biba;
            }
            mb_spin_unlock(&f->vnode->lock);
        }
        mb_file_release(f);
        *out_err = err;
        ret->r0 = 0ULL;
        return true;
    }
    case SYS___mac_get_file:
    case SYS___mac_get_link: {
        char path[256] = {};
        mb_errno_t err = arch_copyinstr(args[0], path, sizeof(path), nullptr);
        if (mb_is_err(err)) {
            *out_err = err;
            return true;
        }
        mb_vnode_t *cwd = mb_proc_get_cwd(p);
        mb_vnode_t *vp = nullptr;
        err = mb_vfs_lookup_at(cwd, path, num == SYS___mac_get_file, &vp);
        if (cwd != nullptr) {
            mb_vnode_release(cwd);
        }
        if (mb_is_err(err) || vp == nullptr) {
            *out_err = mb_is_err(err) ? err : MB_ENOENT;
            return true;
        }
        mb_mac_label_t lbl = {};
        mb_spin_lock(&vp->lock);
        lbl.biba = vp->mac_biba;
        mb_spin_unlock(&vp->lock);
        mb_vnode_release(vp);
        *out_err = mac_copyout_label(args[1], &lbl);
        ret->r0 = 0ULL;
        return true;
    }
    case SYS___mac_set_file:
    case SYS___mac_set_link: {
        char path[256] = {};
        char text[256] = {};
        mb_errno_t err = arch_copyinstr(args[0], path, sizeof(path), nullptr);
        if (mb_is_ok(err)) {
            err = mac_copyin_text(args[1], text, sizeof(text));
        }
        if (mb_is_err(err)) {
            *out_err = err;
            return true;
        }
        mb_vnode_t *cwd = mb_proc_get_cwd(p);
        mb_vnode_t *vp = nullptr;
        err = mb_vfs_lookup_at(cwd, path, num == SYS___mac_set_file, &vp);
        if (cwd != nullptr) {
            mb_vnode_release(cwd);
        }
        if (mb_is_err(err) || vp == nullptr) {
            *out_err = mb_is_err(err) ? err : MB_ENOENT;
            return true;
        }
        mb_cred_t *cr = mb_proc_get_cred(p);
        bool is_root = (cr->euid == 0U);
        mb_cred_release(cr);
        mb_spin_lock(&vp->lock);
        mb_mac_label_t lbl = { .biba = vp->mac_biba };
        err = mb_mac_apply_text(&lbl, text, is_root);
        if (mb_is_ok(err)) {
            vp->mac_biba = lbl.biba;
        }
        mb_spin_unlock(&vp->lock);
        mb_vnode_release(vp);
        *out_err = err;
        ret->r0 = 0ULL;
        return true;
    }
    case SYS___mac_execve: {
        if (args[3] != 0ULL) {
            char text[256] = {};
            mb_errno_t err = mac_copyin_text(args[3], text, sizeof(text));
            if (mb_is_err(err)) {
                *out_err = err;
                return true;
            }
            err = mac_apply_to_proc(p, text);
            if (mb_is_err(err)) {
                *out_err = err;
                return true;
            }
        }
        return mb_sys_dispatch_proc(p, SYS_execve, args, tf, ret, out_err, ctx);
    }

    /* ---- RCTL / RACCT ---- */
    case SYS_rctl_add_rule:
    case SYS_rctl_remove_rule: {
        uint64_t in_ua = args[0];
        size_t in_len = (size_t)args[1];
        if (in_ua == 0ULL || in_len == 0U || in_len > 256U) {
            *out_err = MB_EINVAL;
            return true;
        }
        char inbuf[257] = {};
        mb_errno_t err = arch_copyin(in_ua, inbuf, in_len);
        if (mb_is_err(err)) {
            *out_err = err;
            return true;
        }
        inbuf[in_len] = '\0';
        mb_cred_t *cr = mb_proc_get_cred(p);
        err = (num == SYS_rctl_add_rule) ? mb_rctl_add_rule(cr, inbuf)
                                         : mb_rctl_remove_rule(cr, inbuf);
        mb_cred_release(cr);
        *out_err = err;
        ret->r0 = 0ULL;
        return true;
    }
    case SYS_rctl_get_rules:
    case SYS_rctl_get_limits:
    case SYS_rctl_get_racct: {
        uint64_t in_ua = args[0];
        size_t in_len = (size_t)args[1];
        uint64_t out_ua = args[2];
        size_t out_len = (size_t)args[3];
        if (out_ua == 0ULL || out_len == 0U) {
            *out_err = MB_EINVAL;
            return true;
        }
        char inbuf[257] = {};
        if (in_ua != 0ULL && in_len > 0U) {
            if (in_len > 256U) {
                *out_err = MB_EINVAL;
                return true;
            }
            mb_errno_t cerr = arch_copyin(in_ua, inbuf, in_len);
            if (mb_is_err(cerr)) {
                *out_err = cerr;
                return true;
            }
            inbuf[in_len] = '\0';
        }
        size_t kcap = (out_len < 16384U) ? out_len : 16384U;
        char *kout = (char *)mb_kmalloc(kcap, 8U);
        if (kout == nullptr) {
            *out_err = MB_ENOMEM;
            return true;
        }
        kout[0] = '\0';
        mb_errno_t err = MB_OK;
        if (num == SYS_rctl_get_rules) {
            mb_cred_t *cr = mb_proc_get_cred(p);
            err = mb_rctl_get_rules(cr, (in_len > 0U) ? inbuf : nullptr, kout, kcap);
            mb_cred_release(cr);
        } else if (num == SYS_rctl_get_limits) {
            err = mb_rctl_get_limits(p, inbuf, kout, kcap);
        } else {
            err = mb_rctl_get_racct(p, inbuf, kout, kcap);
        }
        if (mb_is_ok(err)) {
            size_t sl = strnlen(kout, kcap - 1U) + 1U;
            err = arch_copyout(kout, out_ua, sl);
        }
        mb_kfree(kout, kcap, 8U);
        *out_err = err;
        ret->r0 = 0ULL;
        return true;
    }

    default:
        return false;
    }
}
