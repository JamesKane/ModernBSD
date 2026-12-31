/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026, James R Kane */
/*
 * Layer 2 pure security engine for Track C2 (docs/lld/security-controls.md):
 * BSM v11 binary encoder/validator, MAC Biba/ugidfw/portacl engines, and
 * RCTL/RACCT text rule parser/formatter/matcher.
 * Zero heap allocation, zero raw-boundary lines.
 */

#include <lib/security.h>
#include <mb/mem.h>

/* ---------------- Big-Endian Encoding Helpers ---------------- */

static void put_be16(uint8_t *MB_NONNULL p, uint16_t v) {
    p[0] = (uint8_t)(v >> 8);
    p[1] = (uint8_t)(v & 0xffU);
}

static void put_be32(uint8_t *MB_NONNULL p, uint32_t v) {
    p[0] = (uint8_t)(v >> 24);
    p[1] = (uint8_t)((v >> 16) & 0xffU);
    p[2] = (uint8_t)((v >> 8) & 0xffU);
    p[3] = (uint8_t)(v & 0xffU);
}

static uint16_t get_be16(const uint8_t *MB_NONNULL p) {
    return (uint16_t)(((uint16_t)p[0] << 8) | (uint16_t)p[1]);
}

static uint32_t get_be32(const uint8_t *MB_NONNULL p) {
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8) | (uint32_t)p[3];
}

/* ---------------- OpenBSM v11 Binary Audit Records ---------------- */

mb_errno_t mb_bsm_encode_record(const mb_bsm_record_args_t *MB_NONNULL args, uint8_t *MB_NONNULL out,
                                size_t cap, size_t *MB_NONNULL out_len) {
    size_t path_tok = 0U;
    size_t path_n = 0U;
    if (args->path != nullptr && args->path[0] != '\0') {
        path_n = strnlen(args->path, 511U) + 1U;
        path_tok = 1U + 2U + path_n;
    }
    size_t text_tok = 0U;
    size_t text_n = 0U;
    if (args->text != nullptr && args->text[0] != '\0') {
        text_n = strnlen(args->text, 511U) + 1U;
        text_tok = 1U + 2U + text_n;
    }

    /* HEADER32(18) + SUBJECT32(37) + PATH + TEXT + RETURN32(6) + TRAILER(7) */
    size_t total = 18U + 37U + path_tok + text_tok + 6U + 7U;
    if (total > cap || total > 0x7fffU) {
        return MB_ENOSPC;
    }

    size_t off = 0U;
    /* 1. AUT_HEADER32 (18 bytes) */
    out[off++] = MB_AUT_HEADER32;
    put_be32(out + off, (uint32_t)total);
    off += 4U;
    out[off++] = MB_BSM_HEADER_VER;
    put_be16(out + off, args->event);
    off += 2U;
    put_be16(out + off, args->emod);
    off += 2U;
    put_be32(out + off, args->sec);
    off += 4U;
    put_be32(out + off, args->msec);
    off += 4U;

    /* 2. AUT_SUBJECT32 (37 bytes) */
    out[off++] = MB_AUT_SUBJECT32;
    put_be32(out + off, args->auid);
    off += 4U;
    put_be32(out + off, args->euid);
    off += 4U;
    put_be32(out + off, args->egid);
    off += 4U;
    put_be32(out + off, args->ruid);
    off += 4U;
    put_be32(out + off, args->rgid);
    off += 4U;
    put_be32(out + off, args->pid);
    off += 4U;
    put_be32(out + off, args->asid);
    off += 4U;
    put_be32(out + off, args->tid_port);
    off += 4U;
    memcpy(out + off, &args->tid_machine, 4U);
    off += 4U;

    /* 3. Optional AUT_PATH */
    if (path_tok > 0U) {
        out[off++] = MB_AUT_PATH;
        put_be16(out + off, (uint16_t)path_n);
        off += 2U;
        memcpy(out + off, args->path, path_n - 1U);
        out[off + path_n - 1U] = '\0';
        off += path_n;
    }

    /* 4. Optional AUT_TEXT */
    if (text_tok > 0U) {
        out[off++] = MB_AUT_TEXT;
        put_be16(out + off, (uint16_t)text_n);
        off += 2U;
        memcpy(out + off, args->text, text_n - 1U);
        out[off + text_n - 1U] = '\0';
        off += text_n;
    }

    /* 5. AUT_RETURN32 (6 bytes) */
    out[off++] = MB_AUT_RETURN32;
    out[off++] = args->ret_status;
    put_be32(out + off, args->ret_val);
    off += 4U;

    /* 6. AUT_TRAILER (7 bytes) */
    out[off++] = MB_AUT_TRAILER;
    put_be16(out + off, MB_BSM_TRAILER_MAGIC);
    off += 2U;
    put_be32(out + off, (uint32_t)total);
    off += 4U;

    *out_len = off;
    return MB_OK;
}

bool mb_bsm_validate_record(const uint8_t *MB_NONNULL buf, size_t len,
                            uint16_t *MB_NULLABLE out_event) {
    if (len < 25U || len > 0x7fffU) {
        return false;
    }
    uint8_t hdr = buf[0];
    if (hdr != MB_AUT_HEADER32 && hdr != MB_AUT_HEADER32_EX && hdr != MB_AUT_HEADER64 &&
        hdr != MB_AUT_HEADER64_EX) {
        return false;
    }
    uint32_t rec_len = get_be32(buf + 1);
    if (rec_len != (uint32_t)len) {
        return false;
    }
    uint8_t ver = buf[5];
    if (ver != MB_BSM_HEADER_VER && ver != 2U && ver != 10U) {
        return false;
    }
    uint16_t ev = get_be16(buf + 6);
    if (buf[len - 7U] != MB_AUT_TRAILER) {
        return false;
    }
    if (get_be16(buf + len - 6U) != MB_BSM_TRAILER_MAGIC) {
        return false;
    }
    if (get_be32(buf + len - 4U) != rec_len) {
        return false;
    }
    if (out_event != nullptr) {
        *out_event = ev;
    }
    return true;
}

bool mb_bsm_preselect(uint32_t event_class, uint32_t am_success, uint32_t am_failure,
                      bool is_success) {
    uint32_t mask = is_success ? am_success : am_failure;
    return (mask & event_class) != 0U;
}

/* ---------------- MAC Biba Integrity Policy ---------------- */

static bool parse_u64_dec(const char *MB_NONNULL s, size_t len, uint64_t *MB_NONNULL out) {
    if (len == 0U || len > 19U) {
        return false;
    }
    uint64_t v = 0ULL;
    for (size_t i = 0U; i < len; i++) {
        char c = s[i];
        if (c < '0' || c > '9') {
            return false;
        }
        v = v * 10ULL + (uint64_t)(c - '0');
    }
    *out = v;
    return true;
}

static size_t fmt_u64_dec(uint64_t v, char *MB_NONNULL dst, size_t cap) {
    char rev[24];
    size_t n = 0U;
    if (v == 0ULL) {
        rev[n++] = '0';
    } else {
        while (v > 0ULL && n < sizeof(rev)) {
            rev[n++] = (char)('0' + (v % 10ULL));
            v /= 10ULL;
        }
    }
    if (n + 1U > cap) {
        return 0U;
    }
    for (size_t i = 0U; i < n; i++) {
        dst[i] = rev[n - 1U - i];
    }
    dst[n] = '\0';
    return n;
}

bool mb_biba_parse(const char *MB_NONNULL text, mb_biba_label_t *MB_NONNULL out) {
    const char *p = text;
    if (strncmp(p, "biba/", 5U) == 0) {
        p += 5U;
    }
    /* Strip optional effective range suffix "(low-high)" or compartment ":c". */
    size_t len = 0U;
    while (p[len] != '\0' && p[len] != '(' && p[len] != ':') {
        len++;
    }
    if (len == 0U) {
        return false;
    }
    if (len == 5U && strncmp(p, "equal", 5U) == 0) {
        out->type = MB_BIBA_EQUAL;
        out->grade = 0U;
        return true;
    }
    if (len == 3U && strncmp(p, "low", 3U) == 0) {
        out->type = MB_BIBA_LOW;
        out->grade = 0U;
        return true;
    }
    if (len == 4U && strncmp(p, "high", 4U) == 0) {
        out->type = MB_BIBA_HIGH;
        out->grade = 65535U;
        return true;
    }
    uint64_t g = 0ULL;
    if (parse_u64_dec(p, len, &g) && g <= 65535ULL) {
        out->type = MB_BIBA_GRADE;
        out->grade = (uint16_t)g;
        return true;
    }
    return false;
}

mb_errno_t mb_biba_format(const mb_biba_label_t *MB_NONNULL lbl, char *MB_NONNULL out, size_t cap) {
    const char *s = nullptr;
    switch (lbl->type) {
    case MB_BIBA_EQUAL:
        s = "biba/equal";
        break;
    case MB_BIBA_LOW:
        s = "biba/low";
        break;
    case MB_BIBA_HIGH:
        s = "biba/high";
        break;
    case MB_BIBA_GRADE: {
        char num[16];
        size_t nl = fmt_u64_dec(lbl->grade, num, sizeof(num));
        if (nl == 0U || 5U + nl + 1U > cap) {
            return MB_ERANGE;
        }
        memcpy(out, "biba/", 5U);
        memcpy(out + 5U, num, nl + 1U);
        return MB_OK;
    }
    }
    size_t sl = strnlen(s, 32U);
    if (sl + 1U > cap) {
        return MB_ERANGE;
    }
    memcpy(out, s, sl + 1U);
    return MB_OK;
}

bool mb_biba_dominates(mb_biba_label_t a, mb_biba_label_t b) {
    if (a.type == MB_BIBA_EQUAL || b.type == MB_BIBA_EQUAL) {
        return true;
    }
    if (a.type == MB_BIBA_HIGH || b.type == MB_BIBA_LOW) {
        return true;
    }
    if (a.type == MB_BIBA_LOW || b.type == MB_BIBA_HIGH) {
        return false;
    }
    return a.grade >= b.grade;
}

mb_errno_t mb_biba_check_vnode(mb_biba_label_t subj, mb_biba_label_t obj, bool want_read,
                               bool want_write) {
    /* Strict Biba integrity:
     *   - No read-down: object integrity must dominate subject integrity.
     *   - No write-up: subject integrity must dominate object integrity. */
    if (want_read && !mb_biba_dominates(obj, subj)) {
        return MB_EACCES;
    }
    if (want_write && !mb_biba_dominates(subj, obj)) {
        return MB_EACCES;
    }
    return MB_OK;
}

/* ---------------- MAC bsdextended (ugidfw) Policy ---------------- */

static bool ugidfw_match_rule(const mb_ugidfw_rule_t *MB_NONNULL r,
                              const mb_ugidfw_subj_t *MB_NONNULL s,
                              const mb_ugidfw_obj_t *MB_NONNULL o) {
    /* Subject matching */
    if (r->s_flags != 0U) {
        bool smatch = true;
        if ((r->s_flags & MB_UGIDFW_S_UID) != 0U) {
            bool ok = (s->uid >= r->s_uid_min && s->uid <= r->s_uid_max);
            if ((r->s_neg & MB_UGIDFW_S_UID) != 0U) {
                ok = !ok;
            }
            if (!ok) {
                smatch = false;
            }
        }
        if (smatch && (r->s_flags & MB_UGIDFW_S_GID) != 0U) {
            bool ok = (s->gid >= r->s_gid_min && s->gid <= r->s_gid_max);
            if ((r->s_neg & MB_UGIDFW_S_GID) != 0U) {
                ok = !ok;
            }
            if (!ok) {
                smatch = false;
            }
        }
        if (smatch && (r->s_flags & MB_UGIDFW_S_PRISON) != 0U) {
            bool ok = ((int32_t)s->jail_id == r->s_prison);
            if ((r->s_neg & MB_UGIDFW_S_PRISON) != 0U) {
                ok = !ok;
            }
            if (!ok) {
                smatch = false;
            }
        }
        if (!smatch) {
            return false;
        }
    }

    /* Object matching */
    if (r->o_flags != 0U) {
        bool omatch = true;
        if ((r->o_flags & MB_UGIDFW_O_UID) != 0U) {
            bool ok = (o->uid >= r->o_uid_min && o->uid <= r->o_uid_max);
            if ((r->o_neg & MB_UGIDFW_O_UID) != 0U) {
                ok = !ok;
            }
            if (!ok) {
                omatch = false;
            }
        }
        if (omatch && (r->o_flags & MB_UGIDFW_O_GID) != 0U) {
            bool ok = (o->gid >= r->o_gid_min && o->gid <= r->o_gid_max);
            if ((r->o_neg & MB_UGIDFW_O_GID) != 0U) {
                ok = !ok;
            }
            if (!ok) {
                omatch = false;
            }
        }
        if (omatch && (r->o_flags & MB_UGIDFW_O_UID_SUBJ) != 0U) {
            bool ok = (o->uid == s->uid);
            if ((r->o_neg & MB_UGIDFW_O_UID_SUBJ) != 0U) {
                ok = !ok;
            }
            if (!ok) {
                omatch = false;
            }
        }
        if (omatch && (r->o_flags & MB_UGIDFW_O_GID_SUBJ) != 0U) {
            bool ok = (o->gid == s->gid);
            if ((r->o_neg & MB_UGIDFW_O_GID_SUBJ) != 0U) {
                ok = !ok;
            }
            if (!ok) {
                omatch = false;
            }
        }
        if (omatch && (r->o_flags & MB_UGIDFW_O_SUID) != 0U) {
            bool ok = o->is_suid;
            if ((r->o_neg & MB_UGIDFW_O_SUID) != 0U) {
                ok = !ok;
            }
            if (!ok) {
                omatch = false;
            }
        }
        if (omatch && (r->o_flags & MB_UGIDFW_O_SGID) != 0U) {
            bool ok = o->is_sgid;
            if ((r->o_neg & MB_UGIDFW_O_SGID) != 0U) {
                ok = !ok;
            }
            if (!ok) {
                omatch = false;
            }
        }
        if (omatch && (r->o_flags & MB_UGIDFW_O_TYPE) != 0U) {
            bool ok = (o->type_bit & r->o_type) != 0U;
            if ((r->o_neg & MB_UGIDFW_O_TYPE) != 0U) {
                ok = !ok;
            }
            if (!ok) {
                omatch = false;
            }
        }
        if (omatch && (r->o_flags & MB_UGIDFW_O_FSID) != 0U) {
            bool ok = (o->fsid[0] == r->o_fsid[0] && o->fsid[1] == r->o_fsid[1]);
            if ((r->o_neg & MB_UGIDFW_O_FSID) != 0U) {
                ok = !ok;
            }
            if (!ok) {
                omatch = false;
            }
        }
        if (!omatch) {
            return false;
        }
    }
    return true;
}

mb_errno_t mb_ugidfw_eval_rules(const mb_ugidfw_rule_t *MB_NULLABLE rules, size_t nrules,
                                const mb_ugidfw_subj_t *MB_NONNULL subj,
                                const mb_ugidfw_obj_t *MB_NONNULL obj, uint32_t req_mode,
                                bool firstmatch) {
    if (rules == nullptr || nrules == 0U || req_mode == 0U) {
        return MB_OK;
    }
    for (size_t i = 0U; i < nrules; i++) {
        if (!rules[i].active) {
            continue;
        }
        if (!ugidfw_match_rule(&rules[i], subj, obj)) {
            continue;
        }
        if ((req_mode & rules[i].mode) != req_mode) {
            return MB_EACCES;
        }
        if (firstmatch) {
            return MB_OK;
        }
    }
    return MB_OK;
}

/* ---------------- MAC portacl Policy ---------------- */

bool mb_portacl_check(const char *MB_NONNULL rules, uint32_t uid, uint32_t gid, bool is_tcp,
                      uint16_t port) {
    const char *p = rules;
    while (*p != '\0') {
        while (*p == ',' || *p == ' ' || *p == '\t') {
            p++;
        }
        if (*p == '\0') {
            break;
        }
        const char *entry_start = p;
        while (*p != '\0' && *p != ',') {
            p++;
        }
        size_t elen = (size_t)(p - entry_start);
        /* Format: uid:<num>:<tcp|udp>:<port> or gid:<num>:<tcp|udp>:<port> */
        size_t c1 = 0U;
        while (c1 < elen && entry_start[c1] != ':') {
            c1++;
        }
        size_t c2 = (c1 < elen) ? (c1 + 1U) : elen;
        while (c2 < elen && entry_start[c2] != ':') {
            c2++;
        }
        size_t c3 = (c2 < elen) ? (c2 + 1U) : elen;
        while (c3 < elen && entry_start[c3] != ':') {
            c3++;
        }
        if (c1 >= elen || c2 >= elen || c3 >= elen) {
            continue;
        }

        bool is_uid = (c1 == 3U && strncmp(entry_start, "uid", 3U) == 0);
        bool is_gid = (c1 == 3U && strncmp(entry_start, "gid", 3U) == 0);
        if (!is_uid && !is_gid) {
            continue;
        }
        uint64_t id_val = 0ULL;
        if (!parse_u64_dec(entry_start + c1 + 1U, c2 - c1 - 1U, &id_val)) {
            continue;
        }
        if (is_uid && id_val != uid) {
            continue;
        }
        if (is_gid && id_val != gid) {
            continue;
        }

        const char *proto_s = entry_start + c2 + 1U;
        size_t proto_l = c3 - c2 - 1U;
        bool proto_ok = (is_tcp && proto_l == 3U && strncmp(proto_s, "tcp", 3U) == 0) ||
                        (!is_tcp && proto_l == 3U && strncmp(proto_s, "udp", 3U) == 0);
        if (!proto_ok) {
            continue;
        }

        uint64_t rport = 0ULL;
        if (parse_u64_dec(entry_start + c3 + 1U, elen - c3 - 1U, &rport) &&
            (rport == 0ULL || rport == port)) {
            return true;
        }
    }
    return false;
}

/* ---------------- RCTL / RACCT Rule Engine ---------------- */

static const char *const k_rctl_subj_names[] = {
    [MB_RCTL_SUBJ_ANY] = "",
    [MB_RCTL_SUBJ_PROCESS] = "process",
    [MB_RCTL_SUBJ_USER] = "user",
    [MB_RCTL_SUBJ_LOGINCLASS] = "loginclass",
    [MB_RCTL_SUBJ_JAIL] = "jail",
};

static const char *const k_rctl_res_names[MB_RCTL_RES_COUNT] = {
    [MB_RCTL_RES_ANY] = "",
    [MB_RCTL_RES_CPUTIME] = "cputime",
    [MB_RCTL_RES_DATASIZE] = "datasize",
    [MB_RCTL_RES_STACKSIZE] = "stacksize",
    [MB_RCTL_RES_COREDUMPSIZE] = "coredumpsize",
    [MB_RCTL_RES_MEMORYUSE] = "memoryuse",
    [MB_RCTL_RES_MEMORYLOCKED] = "memorylocked",
    [MB_RCTL_RES_MAXPROC] = "maxproc",
    [MB_RCTL_RES_OPENFILES] = "openfiles",
    [MB_RCTL_RES_VMEMORYUSE] = "vmemoryuse",
    [MB_RCTL_RES_NPTS] = "pseudoterminals",
    [MB_RCTL_RES_SWAPUSE] = "swapuse",
    [MB_RCTL_RES_NTHR] = "nthr",
    [MB_RCTL_RES_MSGQQUEUED] = "msgqqueued",
    [MB_RCTL_RES_MSGQSIZE] = "msgqsize",
    [MB_RCTL_RES_NMSGQ] = "nmsgq",
    [MB_RCTL_RES_NSEM] = "nsem",
    [MB_RCTL_RES_NSEMOP] = "nsemop",
    [MB_RCTL_RES_NSHM] = "nshm",
    [MB_RCTL_RES_SHMSIZE] = "shmsize",
    [MB_RCTL_RES_WALLCLOCK] = "wallclock",
    [MB_RCTL_RES_PCPU] = "pcpu",
    [MB_RCTL_RES_READBPS] = "readbps",
    [MB_RCTL_RES_WRITEBPS] = "writebps",
    [MB_RCTL_RES_READIOPS] = "readiops",
    [MB_RCTL_RES_WRITEIOPS] = "writeiops",
};

static const struct {
    const char *name;
    enum mb_rctl_action act;
    int signo;
} k_rctl_actions[] = {
    { "deny", MB_RCTL_ACT_DENY, 0 },
    { "log", MB_RCTL_ACT_LOG, 0 },
    { "devctl", MB_RCTL_ACT_DEVCTL, 0 },
    { "throttle", MB_RCTL_ACT_THROTTLE, 0 },
    { "sighup", MB_RCTL_ACT_SIGHUP, 1 },
    { "sigint", MB_RCTL_ACT_SIGINT, 2 },
    { "sigkill", MB_RCTL_ACT_SIGKILL, 9 },
    { "sigterm", MB_RCTL_ACT_SIGTERM, 15 },
    { "sigxcpu", MB_RCTL_ACT_SIGXCPU, 24 },
    { "sigxfsz", MB_RCTL_ACT_SIGXFSZ, 25 },
    { "sigusr1", MB_RCTL_ACT_SIGUSR1, 30 },
    { "sigusr2", MB_RCTL_ACT_SIGUSR2, 31 },
};

static bool parse_subj_name(const char *MB_NONNULL s, size_t n,
                            enum mb_rctl_subject *MB_NONNULL out) {
    if (n == 0U) {
        *out = MB_RCTL_SUBJ_ANY;
        return true;
    }
    if ((n == 1U && s[0] == 'p') || (n == 7U && strncmp(s, "process", 7U) == 0)) {
        *out = MB_RCTL_SUBJ_PROCESS;
        return true;
    }
    if ((n == 1U && s[0] == 'u') || (n == 4U && strncmp(s, "user", 4U) == 0)) {
        *out = MB_RCTL_SUBJ_USER;
        return true;
    }
    if ((n == 1U && s[0] == 'l') || (n == 10U && strncmp(s, "loginclass", 10U) == 0)) {
        *out = MB_RCTL_SUBJ_LOGINCLASS;
        return true;
    }
    if ((n == 1U && s[0] == 'j') || (n == 4U && strncmp(s, "jail", 4U) == 0)) {
        *out = MB_RCTL_SUBJ_JAIL;
        return true;
    }
    return false;
}

static bool parse_res_name(const char *MB_NONNULL s, size_t n,
                           enum mb_rctl_resource *MB_NONNULL out) {
    if (n == 0U) {
        *out = MB_RCTL_RES_ANY;
        return true;
    }
    for (size_t i = 1U; i < MB_RCTL_RES_COUNT; i++) {
        size_t rl = strnlen(k_rctl_res_names[i], 32U);
        if (rl == n && strncmp(s, k_rctl_res_names[i], n) == 0) {
            *out = (enum mb_rctl_resource)i;
            return true;
        }
    }
    return false;
}

static bool parse_act_name(const char *MB_NONNULL s, size_t n,
                           enum mb_rctl_action *MB_NONNULL out) {
    if (n == 0U) {
        *out = MB_RCTL_ACT_ANY;
        return true;
    }
    for (size_t i = 0U; i < MB_ARRAY_LEN(k_rctl_actions); i++) {
        size_t al = strnlen(k_rctl_actions[i].name, 16U);
        if (al == n && strncmp(s, k_rctl_actions[i].name, n) == 0) {
            *out = k_rctl_actions[i].act;
            return true;
        }
    }
    return false;
}

const char *MB_NONNULL mb_rctl_resource_name(enum mb_rctl_resource res) {
    if ((size_t)res < MB_RCTL_RES_COUNT && k_rctl_res_names[res] != nullptr) {
        return k_rctl_res_names[res];
    }
    return "";
}

int mb_rctl_action_signal(enum mb_rctl_action act) {
    for (size_t i = 0U; i < MB_ARRAY_LEN(k_rctl_actions); i++) {
        if (k_rctl_actions[i].act == act) {
            return k_rctl_actions[i].signo;
        }
    }
    return 0;
}

mb_errno_t mb_rctl_parse_rule(const char *MB_NONNULL text, bool is_filter,
                              mb_rctl_rule_t *MB_NONNULL out) {
    memset(out, 0, sizeof(*out));
    size_t len = strnlen(text, 256U);
    if (len >= 256U) {
        return MB_EINVAL;
    }
    if (len == 0U) {
        return is_filter ? MB_OK : MB_EINVAL;
    }

    /* Split on ':' into up to 4 fields: subject : subject_id : resource : action[=amount][/per] */
    const char *f_ptr[4] = {};
    size_t f_len[4] = {};
    size_t nf = 0U;
    const char *cur = text;
    const char *end = text + len;
    while (nf < 4U) {
        f_ptr[nf] = cur;
        if (nf == 3U) {
            f_len[nf] = (size_t)(end - cur);
            nf++;
            break;
        }
        const char *col = cur;
        while (col < end && *col != ':') {
            col++;
        }
        f_len[nf] = (size_t)(col - cur);
        nf++;
        if (col >= end) {
            break;
        }
        cur = col + 1;
    }

    if (!parse_subj_name(f_ptr[0], f_len[0], &out->subject)) {
        return MB_EINVAL;
    }
    if (!is_filter && out->subject == MB_RCTL_SUBJ_ANY) {
        return MB_EINVAL;
    }

    if (nf >= 2U && f_len[1] > 0U) {
        if (f_len[1] >= sizeof(out->subject_str_id)) {
            return MB_EINVAL;
        }
        out->has_subject_id = true;
        memcpy(out->subject_str_id, f_ptr[1], f_len[1]);
        out->subject_str_id[f_len[1]] = '\0';
        uint64_t num = 0ULL;
        if (parse_u64_dec(f_ptr[1], f_len[1], &num)) {
            out->subject_num_id = (int64_t)num;
        } else if (out->subject == MB_RCTL_SUBJ_PROCESS || out->subject == MB_RCTL_SUBJ_USER) {
            return MB_EINVAL;
        }
    } else if (!is_filter) {
        return MB_EINVAL;
    }

    if (nf >= 3U) {
        if (!parse_res_name(f_ptr[2], f_len[2], &out->resource)) {
            return MB_EINVAL;
        }
    }
    if (!is_filter && out->resource == MB_RCTL_RES_ANY) {
        return MB_EINVAL;
    }

    if (nf >= 4U && f_len[3] > 0U) {
        const char *a_start = f_ptr[3];
        const char *a_end = a_start + f_len[3];
        const char *eq = a_start;
        while (eq < a_end && *eq != '=' && *eq != '/') {
            eq++;
        }
        if (!parse_act_name(a_start, (size_t)(eq - a_start), &out->action)) {
            return MB_EINVAL;
        }
        const char *rest = eq;
        if (rest < a_end && *rest == '=') {
            rest++;
            const char *sl = rest;
            while (sl < a_end && *sl != '/') {
                sl++;
            }
            uint64_t amt = 0ULL;
            if (!parse_u64_dec(rest, (size_t)(sl - rest), &amt)) {
                return MB_EINVAL;
            }
            out->has_amount = true;
            out->amount = (int64_t)amt;
            rest = sl;
        }
        if (rest < a_end && *rest == '/') {
            rest++;
            if (!parse_subj_name(rest, (size_t)(a_end - rest), &out->per)) {
                return MB_EINVAL;
            }
        }
    }

    if (!is_filter) {
        if (out->action == MB_RCTL_ACT_ANY || !out->has_amount) {
            return MB_EINVAL;
        }
        if (out->per == MB_RCTL_SUBJ_ANY) {
            out->per = out->subject;
        }
    }
    out->active = true;
    return MB_OK;
}

mb_errno_t mb_rctl_format_rule(const mb_rctl_rule_t *MB_NONNULL r, char *MB_NONNULL out,
                               size_t cap) {
    const char *sn = k_rctl_subj_names[r->subject];
    const char *rn = mb_rctl_resource_name(r->resource);
    const char *an = "";
    for (size_t i = 0U; i < MB_ARRAY_LEN(k_rctl_actions); i++) {
        if (k_rctl_actions[i].act == r->action) {
            an = k_rctl_actions[i].name;
            break;
        }
    }
    char amt_buf[24] = {};
    if (r->has_amount) {
        (void)fmt_u64_dec((uint64_t)r->amount, amt_buf, sizeof(amt_buf));
    }
    size_t pos = 0U;
    const char *parts[9] = {
        sn,
        ":",
        r->has_subject_id ? r->subject_str_id : "",
        ":",
        rn,
        ":",
        an,
        r->has_amount ? "=" : "",
        r->has_amount ? amt_buf : "",
    };
    for (size_t i = 0U; i < 9U; i++) {
        size_t pl = strnlen(parts[i], 64U);
        if (pos + pl + 1U > cap) {
            return MB_ERANGE;
        }
        memcpy(out + pos, parts[i], pl);
        pos += pl;
    }
    if (r->per != MB_RCTL_SUBJ_ANY && r->per != r->subject) {
        const char *pn = k_rctl_subj_names[r->per];
        size_t pnl = strnlen(pn, 16U);
        if (pos + 1U + pnl + 1U > cap) {
            return MB_ERANGE;
        }
        out[pos++] = '/';
        memcpy(out + pos, pn, pnl);
        pos += pnl;
    }
    out[pos] = '\0';
    return MB_OK;
}

bool mb_rctl_rule_matches_filter(const mb_rctl_rule_t *MB_NONNULL rule,
                                 const mb_rctl_rule_t *MB_NONNULL filter) {
    if (!rule->active) {
        return false;
    }
    if (filter->subject != MB_RCTL_SUBJ_ANY && rule->subject != filter->subject) {
        return false;
    }
    if (filter->has_subject_id) {
        if (!rule->has_subject_id || strcmp(rule->subject_str_id, filter->subject_str_id) != 0) {
            return false;
        }
    }
    if (filter->resource != MB_RCTL_RES_ANY && rule->resource != filter->resource) {
        return false;
    }
    if (filter->action != MB_RCTL_ACT_ANY && rule->action != filter->action) {
        return false;
    }
    if (filter->has_amount && (!rule->has_amount || rule->amount != filter->amount)) {
        return false;
    }
    if (filter->per != MB_RCTL_SUBJ_ANY && rule->per != filter->per) {
        return false;
    }
    return true;
}
