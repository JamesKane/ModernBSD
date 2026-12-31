/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026, James R Kane */
/*
 * Layer 5 Security Controls Service (Track C2, docs/lld/security-controls.md):
 *   - OpenBSM v11 Audit subsystem + clonable /dev/auditpipe
 *   - MAC Framework + base policies (biba, bsdextended/ugidfw, seeotheruids, portacl)
 *   - RCTL / RACCT live resource accounting and limit enforcement
 * Zero raw-boundary lines.
 */

#ifndef MB_SERVICES_SECURITY_H
#define MB_SERVICES_SECURITY_H

#include <core/exec.h>
#include <lib/security.h>
#include <mb/types.h>

typedef struct mb_proc mb_proc_t;
typedef struct mb_cred mb_cred_t;
typedef struct mb_vnode mb_vnode_t;
typedef struct mb_auditpipe mb_auditpipe_t;

/* ---------------- BSM Audit Types & API ---------------- */

constexpr uint32_t MB_AUDIT_AU_DEFAUDITID = 0xffffffffU;
constexpr int32_t MB_AUDIT_AUC_AUDITING = 1;
constexpr int32_t MB_AUDIT_AUC_NOAUDIT = 2;

typedef struct mb_audit_info {
    uint32_t auid;
    uint32_t am_success;
    uint32_t am_failure;
    uint32_t tid_port;
    uint32_t tid_type; /* 4=IPv4, 16=IPv6 */
    uint32_t tid_addr[4];
    int32_t asid;
    uint64_t flags;
} mb_audit_info_t;

typedef struct mb_audit_qctrl {
    int32_t hiwater;
    int32_t lowater;
    int32_t bufsz;
    int32_t delay;
    int32_t minfree;
} mb_audit_qctrl_t;

typedef struct mb_audit_stat {
    uint32_t version;
    uint32_t numevent;
    int32_t generated;
    int32_t nonattrib;
    int32_t kernel;
    int32_t audit;
    int32_t auditctl;
    int32_t enqueue;
    int32_t written;
    int32_t wblocked;
    int32_t rblocked;
    int32_t dropped;
    int32_t totalsize;
    uint32_t memused;
} mb_audit_stat_t;

void mb_audit_init(void);
void mb_audit_init_cred_default(mb_audit_info_t *MB_NONNULL ai);

[[nodiscard]] mb_errno_t mb_audit_set_trail(mb_proc_t *MB_NONNULL p, const char *MB_NULLABLE path);
[[nodiscard]] mb_errno_t mb_audit_submit_user(mb_proc_t *MB_NONNULL p, const uint8_t *MB_NONNULL buf,
                                              size_t len, mb_sleepable_t *MB_NONNULL ctx)
    MB_REQUIRES(ctx);

void mb_audit_record_event(mb_proc_t *MB_NONNULL p, uint16_t event, uint32_t ev_class,
                           const char *MB_NULLABLE path, const char *MB_NULLABLE text,
                           mb_errno_t err, uint32_t retval, mb_sleepable_t *MB_NONNULL ctx)
    MB_REQUIRES(ctx);

int32_t mb_audit_get_cond(void);
void mb_audit_set_cond(int32_t cond);
int64_t mb_audit_get_policy(void);
void mb_audit_set_policy(int64_t pol);
void mb_audit_get_kmask(uint32_t *MB_NONNULL out_succ, uint32_t *MB_NONNULL out_fail);
void mb_audit_set_kmask(uint32_t succ, uint32_t fail);
void mb_audit_get_qctrl(mb_audit_qctrl_t *MB_NONNULL out);
void mb_audit_set_qctrl(const mb_audit_qctrl_t *MB_NONNULL qc);
void mb_audit_get_stat(mb_audit_stat_t *MB_NONNULL out);
void mb_audit_get_fstat(uint64_t *MB_NONNULL out_filesz, uint64_t *MB_NONNULL out_currsz);
void mb_audit_set_fsize(uint64_t filesz);
uint32_t mb_audit_get_evclass(uint16_t event);
void mb_audit_set_evclass(uint16_t event, uint32_t ev_class);
void mb_audit_get_kaudit(mb_audit_info_t *MB_NONNULL out);
void mb_audit_set_kaudit(const mb_audit_info_t *MB_NONNULL ai);

/* Clonable /dev/auditpipe */
[[nodiscard]] mb_errno_t mb_auditpipe_open(mb_auditpipe_t *MB_NULLABLE *MB_NONNULL out);
void mb_auditpipe_retain(mb_auditpipe_t *MB_NONNULL ap);
void mb_auditpipe_release(mb_auditpipe_t *MB_NONNULL ap);
[[nodiscard]] mb_errno_t mb_auditpipe_read(mb_auditpipe_t *MB_NONNULL ap, void *MB_NONNULL buf,
                                           size_t len, bool nonblock, size_t *MB_NONNULL out_read,
                                           mb_sleepable_t *MB_NONNULL ctx) MB_REQUIRES(ctx);
uint16_t mb_auditpipe_poll(mb_auditpipe_t *MB_NONNULL ap, uint16_t events);
void mb_auditpipe_flush(mb_auditpipe_t *MB_NONNULL ap);
uint32_t mb_auditpipe_get_qlen(mb_auditpipe_t *MB_NONNULL ap);
uint32_t mb_auditpipe_get_qlimit(mb_auditpipe_t *MB_NONNULL ap);
mb_errno_t mb_auditpipe_set_qlimit(mb_auditpipe_t *MB_NONNULL ap, uint32_t lim);
int32_t mb_auditpipe_get_mode(mb_auditpipe_t *MB_NONNULL ap);
mb_errno_t mb_auditpipe_set_mode(mb_auditpipe_t *MB_NONNULL ap, int32_t mode);
void mb_auditpipe_get_flags(mb_auditpipe_t *MB_NONNULL ap, uint32_t *MB_NONNULL out_succ,
                            uint32_t *MB_NONNULL out_fail);
void mb_auditpipe_set_flags(mb_auditpipe_t *MB_NONNULL ap, uint32_t succ, uint32_t fail);
void mb_auditpipe_get_naflags(mb_auditpipe_t *MB_NONNULL ap, uint32_t *MB_NONNULL out_succ,
                              uint32_t *MB_NONNULL out_fail);
void mb_auditpipe_set_naflags(mb_auditpipe_t *MB_NONNULL ap, uint32_t succ, uint32_t fail);
void mb_auditpipe_get_stats(mb_auditpipe_t *MB_NONNULL ap, uint64_t *MB_NONNULL out_ins,
                            uint64_t *MB_NONNULL out_reads, uint64_t *MB_NONNULL out_drops,
                            uint64_t *MB_NONNULL out_trunc);

/* ---------------- MAC Framework & Base Policies API ---------------- */

constexpr int32_t MB_MAC_SYSCTL_ROOT = 900;
constexpr int32_t MB_MAC_SYSCTL_SUB = 20;
constexpr int32_t MB_MAC_UGIDFW_RULES_NODE = 21; /* { 900, 20, 21, <slot> } */
constexpr size_t MB_UGIDFW_MAX_RULES = 64U;

typedef struct mb_mac_label {
    mb_biba_label_t biba;
} mb_mac_label_t;

void mb_mac_init(void);
void mb_mac_label_init_default(mb_mac_label_t *MB_NONNULL lbl);

[[nodiscard]] mb_errno_t mb_mac_format_label(const mb_mac_label_t *MB_NONNULL lbl,
                                             const char *MB_NULLABLE elements,
                                             char *MB_NONNULL out, size_t cap);
[[nodiscard]] mb_errno_t mb_mac_apply_text(mb_mac_label_t *MB_NONNULL lbl,
                                           const char *MB_NONNULL text, bool is_root);

[[nodiscard]] mb_errno_t mb_mac_check_vnode_open(const mb_cred_t *MB_NONNULL cred,
                                                 mb_vnode_t *MB_NONNULL vp, uint32_t open_flags);
[[nodiscard]] bool mb_mac_check_proc_visible(const mb_cred_t *MB_NONNULL viewer,
                                             const mb_cred_t *MB_NONNULL target);
[[nodiscard]] mb_errno_t mb_mac_check_port_bind(const mb_cred_t *MB_NONNULL cred, bool is_tcp,
                                                uint16_t port);

[[nodiscard]] mb_errno_t mb_mac_ugidfw_get_rule(uint32_t slot, mb_ugidfw_rule_t *MB_NONNULL out);
[[nodiscard]] mb_errno_t mb_mac_ugidfw_set_rule(uint32_t slot,
                                                const mb_ugidfw_rule_t *MB_NONNULL rule);
[[nodiscard]] mb_errno_t mb_mac_ugidfw_del_rule(uint32_t slot);

/* ---------------- RCTL / RACCT API ---------------- */

void mb_rctl_init(void);

[[nodiscard]] mb_errno_t mb_rctl_add_rule(const mb_cred_t *MB_NONNULL cred,
                                          const char *MB_NONNULL rule_str);
[[nodiscard]] mb_errno_t mb_rctl_remove_rule(const mb_cred_t *MB_NONNULL cred,
                                             const char *MB_NONNULL filter_str);
[[nodiscard]] mb_errno_t mb_rctl_get_rules(const mb_cred_t *MB_NONNULL cred,
                                           const char *MB_NULLABLE filter_str,
                                           char *MB_NONNULL out, size_t cap);
[[nodiscard]] mb_errno_t mb_rctl_get_limits(mb_proc_t *MB_NONNULL caller,
                                            const char *MB_NONNULL filter_str,
                                            char *MB_NONNULL out, size_t cap);
[[nodiscard]] mb_errno_t mb_rctl_get_racct(mb_proc_t *MB_NONNULL caller,
                                           const char *MB_NONNULL filter_str,
                                           char *MB_NONNULL out, size_t cap);
[[nodiscard]] mb_errno_t mb_rctl_enforce_proc(mb_proc_t *MB_NONNULL p, enum mb_rctl_resource res,
                                              int64_t delta);

#endif /* MB_SERVICES_SECURITY_H */
