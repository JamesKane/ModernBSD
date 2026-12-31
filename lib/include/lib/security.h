/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026, James R Kane */
/*
 * Layer 2 pure security engine for Track C2 (docs/lld/security-controls.md):
 *   - OpenBSM v11 binary audit record encoder, validator, and preselection
 *   - MAC Biba integrity label parser/formatter/dominance engine
 *   - MAC bsdextended (ugidfw) rule evaluator
 *   - MAC portacl low-port rule parser/matcher
 *   - RCTL/RACCT text rule parser, canonical formatter, and filter matcher
 *
 * Pure C23: zero heap allocation, zero raw-boundary lines, host-testable and
 * fuzzable under ASan/UBSan.
 */

#ifndef MB_LIB_SECURITY_H
#define MB_LIB_SECURITY_H

#include <mb/types.h>

/* ---------------- OpenBSM v11 Binary Audit Records ---------------- */

constexpr uint8_t MB_AUT_TRAILER = 0x13U;
constexpr uint8_t MB_AUT_HEADER32 = 0x14U;
constexpr uint8_t MB_AUT_HEADER32_EX = 0x15U;
constexpr uint8_t MB_AUT_PATH = 0x23U;
constexpr uint8_t MB_AUT_SUBJECT32 = 0x24U;
constexpr uint8_t MB_AUT_RETURN32 = 0x27U;
constexpr uint8_t MB_AUT_TEXT = 0x28U;
constexpr uint8_t MB_AUT_HEADER64 = 0x74U;
constexpr uint8_t MB_AUT_HEADER64_EX = 0x79U;
constexpr uint8_t MB_BSM_HEADER_VER = 11U;
constexpr uint16_t MB_BSM_TRAILER_MAGIC = 0xb105U;

typedef struct mb_bsm_record_args {
    uint16_t event;
    uint16_t emod;
    uint32_t sec;
    uint32_t msec;
    uint32_t auid;
    uint32_t euid;
    uint32_t egid;
    uint32_t ruid;
    uint32_t rgid;
    uint32_t pid;
    uint32_t asid;
    uint32_t tid_port;
    uint32_t tid_machine;
    const char *MB_NULLABLE path;
    const char *MB_NULLABLE text;
    uint8_t ret_status; /* 0 = success, non-zero = FreeBSD errno */
    uint32_t ret_val;
} mb_bsm_record_args_t;

[[nodiscard]] mb_errno_t mb_bsm_encode_record(const mb_bsm_record_args_t *MB_NONNULL args,
                                              uint8_t *MB_NONNULL out, size_t cap,
                                              size_t *MB_NONNULL out_len);

[[nodiscard]] bool mb_bsm_validate_record(const uint8_t *MB_NONNULL buf, size_t len,
                                          uint16_t *MB_NULLABLE out_event);

[[nodiscard]] bool mb_bsm_preselect(uint32_t event_class, uint32_t am_success, uint32_t am_failure,
                                    bool is_success);

/* ---------------- MAC Biba Integrity Policy ---------------- */

enum mb_biba_type : uint8_t {
    MB_BIBA_EQUAL = 0,
    MB_BIBA_LOW = 1,
    MB_BIBA_HIGH = 2,
    MB_BIBA_GRADE = 3,
};

typedef struct mb_biba_label {
    enum mb_biba_type type;
    uint16_t grade;
} mb_biba_label_t;

[[nodiscard]] bool mb_biba_parse(const char *MB_NONNULL text, mb_biba_label_t *MB_NONNULL out);
[[nodiscard]] mb_errno_t mb_biba_format(const mb_biba_label_t *MB_NONNULL lbl, char *MB_NONNULL out,
                                        size_t cap);
[[nodiscard]] bool mb_biba_dominates(mb_biba_label_t a, mb_biba_label_t b);
[[nodiscard]] mb_errno_t mb_biba_check_vnode(mb_biba_label_t subj, mb_biba_label_t obj,
                                             bool want_read, bool want_write);

/* ---------------- MAC bsdextended (ugidfw) Policy ---------------- */

constexpr uint32_t MB_UGIDFW_EXEC = 000100U;
constexpr uint32_t MB_UGIDFW_WRITE = 000200U;
constexpr uint32_t MB_UGIDFW_READ = 000400U;
constexpr uint32_t MB_UGIDFW_ADMIN = 010000U;
constexpr uint32_t MB_UGIDFW_STAT = 020000U;
constexpr uint32_t MB_UGIDFW_APPEND = 040000U;

constexpr uint32_t MB_UGIDFW_S_UID = 0x01U;
constexpr uint32_t MB_UGIDFW_S_GID = 0x02U;
constexpr uint32_t MB_UGIDFW_S_PRISON = 0x04U;

constexpr uint32_t MB_UGIDFW_O_UID = 0x01U;
constexpr uint32_t MB_UGIDFW_O_GID = 0x02U;
constexpr uint32_t MB_UGIDFW_O_FSID = 0x04U;
constexpr uint32_t MB_UGIDFW_O_SUID = 0x08U;
constexpr uint32_t MB_UGIDFW_O_SGID = 0x10U;
constexpr uint32_t MB_UGIDFW_O_UID_SUBJ = 0x20U;
constexpr uint32_t MB_UGIDFW_O_GID_SUBJ = 0x40U;
constexpr uint32_t MB_UGIDFW_O_TYPE = 0x80U;

constexpr uint32_t MB_UGIDFW_TYPE_REG = 0x01U;
constexpr uint32_t MB_UGIDFW_TYPE_DIR = 0x02U;
constexpr uint32_t MB_UGIDFW_TYPE_BLK = 0x04U;
constexpr uint32_t MB_UGIDFW_TYPE_CHR = 0x08U;
constexpr uint32_t MB_UGIDFW_TYPE_LNK = 0x10U;
constexpr uint32_t MB_UGIDFW_TYPE_SOCK = 0x20U;
constexpr uint32_t MB_UGIDFW_TYPE_FIFO = 0x40U;

typedef struct mb_ugidfw_rule {
    bool active;
    uint32_t s_flags;
    uint32_t s_neg;
    uint32_t s_uid_min;
    uint32_t s_uid_max;
    uint32_t s_gid_min;
    uint32_t s_gid_max;
    int32_t s_prison;
    uint32_t o_flags;
    uint32_t o_neg;
    uint32_t o_uid_min;
    uint32_t o_uid_max;
    uint32_t o_gid_min;
    uint32_t o_gid_max;
    int32_t o_fsid[2];
    uint32_t o_type;
    uint32_t mode;
} mb_ugidfw_rule_t;

typedef struct mb_ugidfw_subj {
    uint32_t uid;
    uint32_t gid;
    uint32_t jail_id;
} mb_ugidfw_subj_t;

typedef struct mb_ugidfw_obj {
    uint32_t uid;
    uint32_t gid;
    uint32_t type_bit;
    bool is_suid;
    bool is_sgid;
    int32_t fsid[2];
} mb_ugidfw_obj_t;

[[nodiscard]] mb_errno_t mb_ugidfw_eval_rules(const mb_ugidfw_rule_t *MB_NULLABLE rules,
                                              size_t nrules,
                                              const mb_ugidfw_subj_t *MB_NONNULL subj,
                                              const mb_ugidfw_obj_t *MB_NONNULL obj,
                                              uint32_t req_mode, bool firstmatch);

/* ---------------- MAC portacl Policy ---------------- */

[[nodiscard]] bool mb_portacl_check(const char *MB_NONNULL rules, uint32_t uid, uint32_t gid,
                                    bool is_tcp, uint16_t port);

/* ---------------- RCTL / RACCT Rule Engine ---------------- */

enum mb_rctl_subject : uint8_t {
    MB_RCTL_SUBJ_ANY = 0,
    MB_RCTL_SUBJ_PROCESS = 1,
    MB_RCTL_SUBJ_USER = 2,
    MB_RCTL_SUBJ_LOGINCLASS = 3,
    MB_RCTL_SUBJ_JAIL = 4,
};

enum mb_rctl_resource : uint8_t {
    MB_RCTL_RES_ANY = 0,
    MB_RCTL_RES_CPUTIME = 1,
    MB_RCTL_RES_DATASIZE = 2,
    MB_RCTL_RES_STACKSIZE = 3,
    MB_RCTL_RES_COREDUMPSIZE = 4,
    MB_RCTL_RES_MEMORYUSE = 5,
    MB_RCTL_RES_MEMORYLOCKED = 6,
    MB_RCTL_RES_MAXPROC = 7,
    MB_RCTL_RES_OPENFILES = 8,
    MB_RCTL_RES_VMEMORYUSE = 9,
    MB_RCTL_RES_NPTS = 10,
    MB_RCTL_RES_SWAPUSE = 11,
    MB_RCTL_RES_NTHR = 12,
    MB_RCTL_RES_MSGQQUEUED = 13,
    MB_RCTL_RES_MSGQSIZE = 14,
    MB_RCTL_RES_NMSGQ = 15,
    MB_RCTL_RES_NSEM = 16,
    MB_RCTL_RES_NSEMOP = 17,
    MB_RCTL_RES_NSHM = 18,
    MB_RCTL_RES_SHMSIZE = 19,
    MB_RCTL_RES_WALLCLOCK = 20,
    MB_RCTL_RES_PCPU = 21,
    MB_RCTL_RES_READBPS = 22,
    MB_RCTL_RES_WRITEBPS = 23,
    MB_RCTL_RES_READIOPS = 24,
    MB_RCTL_RES_WRITEIOPS = 25,
    MB_RCTL_RES_COUNT = 26,
};

enum mb_rctl_action : uint8_t {
    MB_RCTL_ACT_ANY = 0,
    MB_RCTL_ACT_DENY = 1,
    MB_RCTL_ACT_LOG = 2,
    MB_RCTL_ACT_DEVCTL = 3,
    MB_RCTL_ACT_THROTTLE = 4,
    MB_RCTL_ACT_SIGHUP = 5,
    MB_RCTL_ACT_SIGINT = 6,
    MB_RCTL_ACT_SIGKILL = 7,
    MB_RCTL_ACT_SIGTERM = 8,
    MB_RCTL_ACT_SIGXCPU = 9,
    MB_RCTL_ACT_SIGXFSZ = 10,
    MB_RCTL_ACT_SIGUSR1 = 11,
    MB_RCTL_ACT_SIGUSR2 = 12,
};

typedef struct mb_rctl_rule {
    bool active;
    enum mb_rctl_subject subject;
    bool has_subject_id;
    int64_t subject_num_id;
    char subject_str_id[64];
    enum mb_rctl_resource resource;
    enum mb_rctl_action action;
    bool has_amount;
    int64_t amount;
    enum mb_rctl_subject per;
} mb_rctl_rule_t;

[[nodiscard]] mb_errno_t mb_rctl_parse_rule(const char *MB_NONNULL text, bool is_filter,
                                            mb_rctl_rule_t *MB_NONNULL out);
[[nodiscard]] mb_errno_t mb_rctl_format_rule(const mb_rctl_rule_t *MB_NONNULL r,
                                             char *MB_NONNULL out, size_t cap);
[[nodiscard]] bool mb_rctl_rule_matches_filter(const mb_rctl_rule_t *MB_NONNULL rule,
                                               const mb_rctl_rule_t *MB_NONNULL filter);
[[nodiscard]] const char *MB_NONNULL mb_rctl_resource_name(enum mb_rctl_resource res);
[[nodiscard]] int mb_rctl_action_signal(enum mb_rctl_action act);

#endif /* MB_LIB_SECURITY_H */
