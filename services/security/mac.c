/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026, James R Kane */
/*
 * Layer 5 Mandatory Access Control (MAC) Framework & Base Policies
 * (Track C2, docs/lld/security-controls.md):
 *   - mac_biba (integrity labels on credentials & vnodes)
 *   - mac_bsdextended (ugidfw subject/object vnode firewall)
 *   - mac_seeotheruids (unprivileged process visibility filtering)
 *   - mac_portacl (low-port TCP/UDP bind ACLs)
 * Zero raw-boundary lines.
 */

#include <core/sysctl.h>
#include <lib/security.h>
#include <mb/mem.h>
#include <mb/sync.h>
#include <services/proc.h>
#include <services/security.h>
#include <services/vfs.h>

static mb_spinlock_t g_mac_lock = MB_SPINLOCK_INIT_RANK(MB_RANK_SECURITY);

/* Policy configuration state guarded by g_mac_lock. */
static int32_t g_biba_enabled MB_GUARDED_BY(g_mac_lock) = 1;

static int32_t g_ugidfw_enabled MB_GUARDED_BY(g_mac_lock) = 1;
static int32_t g_ugidfw_firstmatch MB_GUARDED_BY(g_mac_lock) = 1;
static int32_t g_ugidfw_logging MB_GUARDED_BY(g_mac_lock) = 0;
static mb_ugidfw_rule_t g_ugidfw_rules[MB_UGIDFW_MAX_RULES] MB_GUARDED_BY(g_mac_lock) = {};

static int32_t g_seeotheruids_enabled MB_GUARDED_BY(g_mac_lock) = 0;
static int32_t g_seeotheruids_specgid_en MB_GUARDED_BY(g_mac_lock) = 0;
static int32_t g_seeotheruids_specgid MB_GUARDED_BY(g_mac_lock) = 0;
static int32_t g_seeotheruids_primgroup_en MB_GUARDED_BY(g_mac_lock) = 0;

static int32_t g_portacl_enabled MB_GUARDED_BY(g_mac_lock) = 0;
static int32_t g_portacl_suser_exempt MB_GUARDED_BY(g_mac_lock) = 1;
static int32_t g_portacl_port_high MB_GUARDED_BY(g_mac_lock) = 1023;
static char g_portacl_rules[256] MB_GUARDED_BY(g_mac_lock) = "";

static bool g_mac_ready = false;

void mb_mac_label_init_default(mb_mac_label_t *MB_NONNULL lbl) {
    lbl->biba.type = MB_BIBA_EQUAL;
    lbl->biba.grade = 0U;
}

/* ---------------- Dynamic Sysctl Handlers for security.mac.* ---------------- */

enum mac_sysctl_arg : uint32_t {
    MAC_SC_BIBA_EN = 1,
    MAC_SC_UGIDFW_EN = 2,
    MAC_SC_UGIDFW_VER = 3,
    MAC_SC_UGIDFW_COUNT = 4,
    MAC_SC_UGIDFW_SLOTS = 5,
    MAC_SC_UGIDFW_FIRSTMATCH = 6,
    MAC_SC_UGIDFW_LOGGING = 7,
    MAC_SC_SEEOTHER_EN = 8,
    MAC_SC_SEEOTHER_SGID_EN = 9,
    MAC_SC_SEEOTHER_SGID = 10,
    MAC_SC_SEEOTHER_PG_EN = 11,
    MAC_SC_PORTACL_EN = 12,
    MAC_SC_PORTACL_SUSER = 13,
    MAC_SC_PORTACL_PORTHIGH = 14,
    MAC_SC_PORTACL_RULES = 15,
};

static mb_errno_t mac_int_sysctl_handler(void *MB_NULLABLE opaque, uint32_t arg,
                                         mb_sysctl_req_t *MB_NONNULL req,
                                         mb_sleepable_t *MB_NONNULL ctx)
    MB_REQUIRES(!&g_mac_lock) {
    (void)opaque;
    (void)ctx;
    int32_t val = 0;
    bool has_in = (req->in_buf != nullptr && req->in_len >= sizeof(int32_t));
    int32_t in_val = 0;
    if (has_in) {
        memcpy(&in_val, req->in_buf, sizeof(in_val));
    }

    mb_spin_lock(&g_mac_lock);
    switch ((enum mac_sysctl_arg)arg) {
    case MAC_SC_BIBA_EN:
        val = g_biba_enabled;
        if (has_in) {
            g_biba_enabled = (in_val != 0) ? 1 : 0;
        }
        break;
    case MAC_SC_UGIDFW_EN:
        val = g_ugidfw_enabled;
        if (has_in) {
            g_ugidfw_enabled = (in_val != 0) ? 1 : 0;
        }
        break;
    case MAC_SC_UGIDFW_VER:
        val = 2; /* MB_VERSION in mac_bsdextended.h */
        break;
    case MAC_SC_UGIDFW_COUNT:
        for (size_t i = 0U; i < MB_UGIDFW_MAX_RULES; i++) {
            if (g_ugidfw_rules[i].active) {
                val++;
            }
        }
        break;
    case MAC_SC_UGIDFW_SLOTS:
        for (size_t i = 0U; i < MB_UGIDFW_MAX_RULES; i++) {
            if (g_ugidfw_rules[i].active) {
                val = (int32_t)(i + 1U);
            }
        }
        break;
    case MAC_SC_UGIDFW_FIRSTMATCH:
        val = g_ugidfw_firstmatch;
        if (has_in) {
            g_ugidfw_firstmatch = (in_val != 0) ? 1 : 0;
        }
        break;
    case MAC_SC_UGIDFW_LOGGING:
        val = g_ugidfw_logging;
        if (has_in) {
            g_ugidfw_logging = (in_val != 0) ? 1 : 0;
        }
        break;
    case MAC_SC_SEEOTHER_EN:
        val = g_seeotheruids_enabled;
        if (has_in) {
            g_seeotheruids_enabled = (in_val != 0) ? 1 : 0;
        }
        break;
    case MAC_SC_SEEOTHER_SGID_EN:
        val = g_seeotheruids_specgid_en;
        if (has_in) {
            g_seeotheruids_specgid_en = (in_val != 0) ? 1 : 0;
        }
        break;
    case MAC_SC_SEEOTHER_SGID:
        val = g_seeotheruids_specgid;
        if (has_in) {
            g_seeotheruids_specgid = in_val;
        }
        break;
    case MAC_SC_SEEOTHER_PG_EN:
        val = g_seeotheruids_primgroup_en;
        if (has_in) {
            g_seeotheruids_primgroup_en = (in_val != 0) ? 1 : 0;
        }
        break;
    case MAC_SC_PORTACL_EN:
        val = g_portacl_enabled;
        if (has_in) {
            g_portacl_enabled = (in_val != 0) ? 1 : 0;
        }
        break;
    case MAC_SC_PORTACL_SUSER:
        val = g_portacl_suser_exempt;
        if (has_in) {
            g_portacl_suser_exempt = (in_val != 0) ? 1 : 0;
        }
        break;
    case MAC_SC_PORTACL_PORTHIGH:
        val = g_portacl_port_high;
        if (has_in && in_val >= 0 && in_val <= 65535) {
            g_portacl_port_high = in_val;
        }
        break;
    case MAC_SC_PORTACL_RULES:
        break;
    }
    mb_spin_unlock(&g_mac_lock);
    return mb_sysctl_out_i32(req, val);
}

static mb_errno_t mac_portacl_rules_handler(void *MB_NULLABLE opaque, uint32_t arg,
                                            mb_sysctl_req_t *MB_NONNULL req,
                                            mb_sleepable_t *MB_NONNULL ctx)
    MB_REQUIRES(!&g_mac_lock) {
    (void)opaque;
    (void)arg;
    (void)ctx;
    char snap[256] = {};
    mb_spin_lock(&g_mac_lock);
    memcpy(snap, g_portacl_rules, sizeof(snap));
    if (req->in_buf != nullptr && req->in_len < sizeof(g_portacl_rules)) {
        memcpy(g_portacl_rules, req->in_buf, req->in_len);
        g_portacl_rules[req->in_len] = '\0';
    }
    mb_spin_unlock(&g_mac_lock);
    return mb_sysctl_out_str(req, snap);
}

void mb_mac_init(void) MB_REQUIRES(!&g_mac_lock) {
    if (g_mac_ready) {
        return;
    }
    /* Interior node security.mac at { 900, 20 } for mac_is_present(NULL). */
    mb_sysctl_desc_t d_root = {
        .name = "security.mac",
        .descr = "TrustedBSD MAC framework",
        .type = MB_SYSCTL_NODE,
        .flags = MB_SYSCTL_RD,
        .handler = nullptr,
        .fixed_oid = { MB_MAC_SYSCTL_ROOT, MB_MAC_SYSCTL_SUB, 0, 0 },
        .fixed_oid_len = 2U,
    };
    (void)mb_sysctl_register(&d_root, nullptr);

    /* Interior node security.mac.bsdextended.rules at { 900, 20, 21 } for libugidfw. */
    mb_sysctl_desc_t d_rules = {
        .name = "security.mac.bsdextended.rules",
        .descr = "MAC bsdextended rules",
        .type = MB_SYSCTL_NODE,
        .flags = MB_SYSCTL_RD | MB_SYSCTL_WR,
        .handler = nullptr,
        .fixed_oid = { MB_MAC_SYSCTL_ROOT, MB_MAC_SYSCTL_SUB, MB_MAC_UGIDFW_RULES_NODE, 0 },
        .fixed_oid_len = 3U,
    };
    (void)mb_sysctl_register(&d_rules, nullptr);

    static const struct {
        const char *name;
        const char *descr;
        uint32_t rw;
        enum mac_sysctl_arg arg;
    } k_ints[] = {
        { "security.mac.biba.enabled", "Enforce MAC Biba integrity policy",
          MB_SYSCTL_RD | MB_SYSCTL_WR, MAC_SC_BIBA_EN },
        { "security.mac.bsdextended.enabled", "Enforce MAC bsdextended policy",
          MB_SYSCTL_RD | MB_SYSCTL_WR, MAC_SC_UGIDFW_EN },
        { "security.mac.bsdextended.rule_version", "Version of MAC bsdextended rules",
          MB_SYSCTL_RD, MAC_SC_UGIDFW_VER },
        { "security.mac.bsdextended.rule_count", "Active MAC bsdextended rules",
          MB_SYSCTL_RD, MAC_SC_UGIDFW_COUNT },
        { "security.mac.bsdextended.rule_slots", "Highest MAC bsdextended rule slot + 1",
          MB_SYSCTL_RD, MAC_SC_UGIDFW_SLOTS },
        { "security.mac.bsdextended.firstmatch_enabled", "Stop on first matching ugidfw rule",
          MB_SYSCTL_RD | MB_SYSCTL_WR, MAC_SC_UGIDFW_FIRSTMATCH },
        { "security.mac.bsdextended.logging", "Log ugidfw rule denials",
          MB_SYSCTL_RD | MB_SYSCTL_WR, MAC_SC_UGIDFW_LOGGING },
        { "security.mac.seeotheruids.enabled", "Enforce MAC seeotheruids policy",
          MB_SYSCTL_RD | MB_SYSCTL_WR, MAC_SC_SEEOTHER_EN },
        { "security.mac.seeotheruids.specificgid_enabled", "Exempt specific GID",
          MB_SYSCTL_RD | MB_SYSCTL_WR, MAC_SC_SEEOTHER_SGID_EN },
        { "security.mac.seeotheruids.specificgid", "Exempt GID value",
          MB_SYSCTL_RD | MB_SYSCTL_WR, MAC_SC_SEEOTHER_SGID },
        { "security.mac.seeotheruids.primarygroup_enabled", "Allow same primary GID visibility",
          MB_SYSCTL_RD | MB_SYSCTL_WR, MAC_SC_SEEOTHER_PG_EN },
        { "security.mac.portacl.enabled", "Enforce MAC portacl policy",
          MB_SYSCTL_RD | MB_SYSCTL_WR, MAC_SC_PORTACL_EN },
        { "security.mac.portacl.suser_exempt", "Exempt UID 0 from portacl",
          MB_SYSCTL_RD | MB_SYSCTL_WR, MAC_SC_PORTACL_SUSER },
        { "security.mac.portacl.port_high", "Highest port controlled by portacl",
          MB_SYSCTL_RD | MB_SYSCTL_WR, MAC_SC_PORTACL_PORTHIGH },
    };

    for (size_t i = 0U; i < MB_ARRAY_LEN(k_ints); i++) {
        mb_sysctl_desc_t d = {
            .name = k_ints[i].name,
            .descr = k_ints[i].descr,
            .type = MB_SYSCTL_INT,
            .flags = k_ints[i].rw,
            .handler = mac_int_sysctl_handler,
            .arg = (uint32_t)k_ints[i].arg,
            .fixed_oid = { MB_MAC_SYSCTL_ROOT, MB_MAC_SYSCTL_SUB, 0, 0 },
            .fixed_oid_len = 2U,
        };
        (void)mb_sysctl_register(&d, nullptr);
    }

    mb_sysctl_desc_t d_prules = {
        .name = "security.mac.portacl.rules",
        .descr = "MAC portacl rules",
        .type = MB_SYSCTL_STRING,
        .flags = MB_SYSCTL_RD | MB_SYSCTL_WR,
        .handler = mac_portacl_rules_handler,
        .arg = (uint32_t)MAC_SC_PORTACL_RULES,
        .fixed_oid = { MB_MAC_SYSCTL_ROOT, MB_MAC_SYSCTL_SUB, 0, 0 },
        .fixed_oid_len = 2U,
    };
    (void)mb_sysctl_register(&d_prules, nullptr);

    g_mac_ready = true;
}

/* ---------------- Label Formatting & Mutation ---------------- */

mb_errno_t mb_mac_format_label(const mb_mac_label_t *MB_NONNULL lbl,
                               const char *MB_NULLABLE elements, char *MB_NONNULL out, size_t cap) {
    if (cap == 0U) {
        return MB_ERANGE;
    }
    /* FreeBSD libmac passes comma-separated requested policy names (e.g. "biba" or "?biba")
     * or empty string for default. Format biba if requested or default. */
    bool want_biba = (elements == nullptr || elements[0] == '\0');
    if (!want_biba) {
        const char *p = elements;
        while (*p != '\0') {
            while (*p == ',' || *p == ' ' || *p == '?') {
                p++;
            }
            if (strncmp(p, "biba", 4U) == 0 && (p[4] == '\0' || p[4] == ',' || p[4] == '/')) {
                want_biba = true;
                break;
            }
            while (*p != '\0' && *p != ',') {
                p++;
            }
        }
    }
    if (!want_biba) {
        out[0] = '\0';
        return MB_OK;
    }
    return mb_biba_format(&lbl->biba, out, cap);
}

mb_errno_t mb_mac_apply_text(mb_mac_label_t *MB_NONNULL lbl, const char *MB_NONNULL text,
                             bool is_root) {
    const char *p = text;
    bool applied_any = false;
    while (*p != '\0') {
        while (*p == ',' || *p == ' ' || *p == '\t') {
            p++;
        }
        if (*p == '\0') {
            break;
        }
        const char *start = p;
        while (*p != '\0' && *p != ',') {
            p++;
        }
        size_t elen = (size_t)(p - start);
        char tok[128] = {};
        if (elen >= sizeof(tok)) {
            return MB_EINVAL;
        }
        memcpy(tok, start, elen);
        tok[elen] = '\0';
        if (strncmp(tok, "biba/", 5U) == 0) {
            mb_biba_label_t parsed = {};
            if (!mb_biba_parse(tok, &parsed)) {
                return MB_EINVAL;
            }
            /* Non-root cannot raise integrity above current level. */
            if (!is_root && !mb_biba_dominates(lbl->biba, parsed)) {
                return MB_EPERM;
            }
            lbl->biba = parsed;
            applied_any = true;
        } else {
            return MB_EINVAL;
        }
    }
    return applied_any ? MB_OK : MB_EINVAL;
}

/* ---------------- Policy Enforcement Hooks ---------------- */

static uint32_t vtype_to_ugidfw_bit(enum mb_vtype vt) {
    switch (vt) {
    case MB_VREG:
        return MB_UGIDFW_TYPE_REG;
    case MB_VDIR:
        return MB_UGIDFW_TYPE_DIR;
    case MB_VCHR:
        return MB_UGIDFW_TYPE_CHR;
    case MB_VLNK:
        return MB_UGIDFW_TYPE_LNK;
    case MB_VFIFO:
        return MB_UGIDFW_TYPE_FIFO;
    case MB_VNON:
        return 0U;
    }
    return 0U;
}

mb_errno_t mb_mac_check_vnode_open(const mb_cred_t *MB_NONNULL cred, mb_vnode_t *MB_NONNULL vp,
                                   uint32_t open_flags) MB_REQUIRES(!&g_mac_lock) {
    if (!g_mac_ready) {
        return MB_OK;
    }
    uint32_t acc = open_flags & MB_O_ACCMODE;
    bool want_r = (acc == MB_O_RDONLY || acc == MB_O_RDWR);
    bool want_w = (acc == MB_O_WRONLY || acc == MB_O_RDWR || (open_flags & MB_O_TRUNC) != 0U);

    mb_spin_lock(&g_mac_lock);
    bool biba_on = (g_biba_enabled != 0);
    bool ugidfw_on = (g_ugidfw_enabled != 0);
    bool firstmatch = (g_ugidfw_firstmatch != 0);
    bool has_ugidfw_rules = false;
    if (ugidfw_on) {
        for (size_t i = 0U; i < MB_UGIDFW_MAX_RULES; i++) {
            if (g_ugidfw_rules[i].active) {
                has_ugidfw_rules = true;
                break;
            }
        }
    }
    mb_spin_unlock(&g_mac_lock);

    /* 1. Biba integrity enforcement (applies to non-equal labels). */
    if (biba_on && (cred->mac.biba.type != MB_BIBA_EQUAL || vp->mac_biba.type != MB_BIBA_EQUAL)) {
        mb_errno_t berr = mb_biba_check_vnode(cred->mac.biba, vp->mac_biba, want_r, want_w);
        if (mb_is_err(berr)) {
            return berr;
        }
    }

    /* 2. MAC bsdextended (ugidfw) enforcement (UID 0 exempt per FreeBSD mac_bsdextended). */
    if (ugidfw_on && has_ugidfw_rules && cred->euid != 0U && vp->ops->getattr != nullptr) {
        mb_vattr_t va = {};
        if (mb_is_ok(vp->ops->getattr(vp, &va))) {
            mb_ugidfw_subj_t subj = {
                .uid = cred->euid,
                .gid = cred->egid,
                .jail_id = cred->jail_id,
            };
            mb_ugidfw_obj_t obj = {
                .uid = va.uid,
                .gid = va.gid,
                .type_bit = vtype_to_ugidfw_bit(vp->vtype),
                .is_suid = (va.mode & 04000U) != 0U,
                .is_sgid = (va.mode & 02000U) != 0U,
                .fsid = { (int32_t)(vp->mount->fsid & 0xffffffffU),
                          (int32_t)(vp->mount->fsid >> 32) },
            };
            uint32_t req_mode = 0U;
            if (want_r) {
                req_mode |= MB_UGIDFW_READ;
            }
            if (want_w) {
                req_mode |= MB_UGIDFW_WRITE;
            }
            mb_spin_lock(&g_mac_lock);
            mb_errno_t uerr = mb_ugidfw_eval_rules(g_ugidfw_rules, MB_UGIDFW_MAX_RULES, &subj, &obj,
                                                   req_mode, firstmatch);
            mb_spin_unlock(&g_mac_lock);
            if (mb_is_err(uerr)) {
                return uerr;
            }
        }
    }
    return MB_OK;
}

bool mb_mac_check_proc_visible(const mb_cred_t *MB_NONNULL viewer,
                               const mb_cred_t *MB_NONNULL target) MB_REQUIRES(!&g_mac_lock) {
    if (!g_mac_ready || viewer->euid == 0U) {
        return true;
    }
    mb_spin_lock(&g_mac_lock);
    bool en = (g_seeotheruids_enabled != 0);
    bool sg_en = (g_seeotheruids_specgid_en != 0);
    uint32_t sg = (uint32_t)g_seeotheruids_specgid;
    bool pg_en = (g_seeotheruids_primgroup_en != 0);
    mb_spin_unlock(&g_mac_lock);

    if (!en) {
        return true;
    }
    if (viewer->uid == target->uid || viewer->euid == target->uid) {
        return true;
    }
    if (pg_en && viewer->gid == target->gid) {
        return true;
    }
    if (sg_en) {
        if (viewer->gid == sg || viewer->egid == sg) {
            return true;
        }
        for (size_t i = 0U; i < viewer->ngroups; i++) {
            if (viewer->groups[i] == sg) {
                return true;
            }
        }
    }
    return false;
}

mb_errno_t mb_mac_check_port_bind(const mb_cred_t *MB_NONNULL cred, bool is_tcp, uint16_t port)
    MB_REQUIRES(!&g_mac_lock) {
    if (!g_mac_ready || port == 0U) {
        return MB_OK;
    }
    char rules_copy[256] = {};
    mb_spin_lock(&g_mac_lock);
    bool en = (g_portacl_enabled != 0);
    bool suser_ex = (g_portacl_suser_exempt != 0);
    int32_t phigh = g_portacl_port_high;
    if (en) {
        memcpy(rules_copy, g_portacl_rules, sizeof(rules_copy));
    }
    mb_spin_unlock(&g_mac_lock);

    if (!en || (int32_t)port > phigh) {
        return MB_OK;
    }
    if (suser_ex && cred->euid == 0U) {
        return MB_OK;
    }
    if (mb_portacl_check(rules_copy, cred->euid, cred->egid, is_tcp, port)) {
        return MB_OK;
    }
    return MB_EACCES;
}

/* ---------------- ugidfw Rule Slot CRUD ---------------- */

mb_errno_t mb_mac_ugidfw_get_rule(uint32_t slot, mb_ugidfw_rule_t *MB_NONNULL out)
    MB_REQUIRES(!&g_mac_lock) {
    if (slot >= MB_UGIDFW_MAX_RULES) {
        return MB_EINVAL;
    }
    mb_spin_lock(&g_mac_lock);
    if (!g_ugidfw_rules[slot].active) {
        mb_spin_unlock(&g_mac_lock);
        return MB_ENOENT;
    }
    *out = g_ugidfw_rules[slot];
    mb_spin_unlock(&g_mac_lock);
    return MB_OK;
}

mb_errno_t mb_mac_ugidfw_set_rule(uint32_t slot, const mb_ugidfw_rule_t *MB_NONNULL rule)
    MB_REQUIRES(!&g_mac_lock) {
    if (slot >= MB_UGIDFW_MAX_RULES) {
        return MB_EINVAL;
    }
    mb_spin_lock(&g_mac_lock);
    g_ugidfw_rules[slot] = *rule;
    g_ugidfw_rules[slot].active = true;
    mb_spin_unlock(&g_mac_lock);
    return MB_OK;
}

mb_errno_t mb_mac_ugidfw_del_rule(uint32_t slot) MB_REQUIRES(!&g_mac_lock) {
    if (slot >= MB_UGIDFW_MAX_RULES) {
        return MB_EINVAL;
    }
    mb_spin_lock(&g_mac_lock);
    if (!g_ugidfw_rules[slot].active) {
        mb_spin_unlock(&g_mac_lock);
        return MB_ENOENT;
    }
    memset(&g_ugidfw_rules[slot], 0, sizeof(g_ugidfw_rules[slot]));
    mb_spin_unlock(&g_mac_lock);
    return MB_OK;
}
