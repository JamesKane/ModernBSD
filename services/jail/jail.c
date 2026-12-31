/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026, James R Kane */
/*
 * Layer 5 Hierarchical Jail & Per-Jail VNET Service (docs/lld/jails.md,
 * Track C1).
 *
 * Implements prison0 + hierarchical child prisons, pr_ref/pr_uref lifecycle,
 * per-jail isolated mb_netstack_t VNETs with automatic interface return on
 * teardown, dynamic security.jail.param.* + kern.features.* sysctl discovery
 * for unmodified stock FreeBSD libjail / jail(8) / jls(8) / jexec(8), and
 * FreeBSD 15/16 jail descriptors (JAIL_GET_DESC / JAIL_OWN_DESC).
 * Zero raw-boundary lines.
 */

#include <core/exec.h>
#include <core/mem.h>
#include <core/sysctl.h>
#include <lib/jail.h>
#include <mb/log.h>
#include <mb/mem.h>
#include <mb/sync.h>
#include <services/jail.h>
#include <services/netstack.h>
#include <services/proc.h>
#include <services/vfs.h>

constexpr size_t JAIL_MAX_PRISONS = 64U;
constexpr int32_t JAIL_SYSCTL_SEC_ROOT = 900; /* matches sys_sysctl.c Security subtree */
constexpr int32_t JAIL_OSRELDATE_DEFAULT = 1600033;

typedef struct mb_prison {
    bool used;
    uint32_t jid;
    uint32_t parent_jid;
    enum mb_prison_state state;
    uint32_t pr_ref;
    uint32_t pr_uref;
    bool persist;

    uint32_t children_cur;
    uint32_t children_max;
    int32_t securelevel;
    int32_t devfs_ruleset;
    int32_t enforce_statfs;
    uint32_t cpuset_id;
    int32_t osreldate;
    char osrelease[64];

    char name[MB_JAIL_NAME_MAX]; /* full hierarchical name relative to prison0 */
    char path[MB_JAIL_PATH_MAX];
    char hostname[MB_JAIL_NAME_MAX];
    char domainname[MB_JAIL_NAME_MAX];
    char hostuuid[64];
    uint64_t hostid;

    uint64_t allow_flags;
    enum mb_jail_sys host_mode;
    enum mb_jail_sys vnet_mode;
    enum mb_jail_sys ip4_mode;
    enum mb_jail_sys ip6_mode;
    bool ip4_saddrsel;
    bool ip6_saddrsel;

    uint32_t ip4_count;
    uint32_t ip4_addrs[MB_JAIL_MAX_IP4];
    uint32_t ip6_count;
    uint8_t ip6_addrs[MB_JAIL_MAX_IP6][16];

    mb_vnode_t *MB_NULLABLE root_vnode;
    mb_netstack_t *MB_NULLABLE vnet; /* non-null: either own VNET or inherited parent's VNET */
    bool owns_vnet;
} mb_prison_t;

static mb_sleeplock_t g_jail_lock;
static mb_spinlock_t g_jail_spin = MB_SPINLOCK_INIT_RANK(MB_RANK_JAIL);
static mb_prison_t g_prisons[JAIL_MAX_PRISONS];
static uint32_t g_next_jid = 1U;
static bool g_jail_ready = false;

/* ---------------- Internal Lookup & Lifecycle Helpers ---------------- */

static mb_prison_t *MB_NULLABLE prison_find_by_jid_locked(uint32_t jid, bool allow_dying) {
    for (size_t i = 0U; i < JAIL_MAX_PRISONS; i++) {
        if (g_prisons[i].used && g_prisons[i].jid == jid) {
            if (g_prisons[i].state == MB_PRISON_ALIVE ||
                (allow_dying && g_prisons[i].state == MB_PRISON_DYING)) {
                return &g_prisons[i];
            }
        }
    }
    return nullptr;
}

static bool prison_is_descendant_locked(uint32_t ancestor_jid, uint32_t target_jid) {
    if (ancestor_jid == 0U || ancestor_jid == target_jid) {
        return true;
    }
    uint32_t cur = target_jid;
    for (size_t depth = 0U; depth < JAIL_MAX_PRISONS; depth++) {
        if (cur == ancestor_jid) {
            return true;
        }
        if (cur == 0U) {
            return false;
        }
        const mb_prison_t *pr = prison_find_by_jid_locked(cur, true);
        if (pr == nullptr) {
            return false;
        }
        cur = pr->parent_jid;
    }
    return false;
}

/* Strip ancestor prefix when presenting a jail's name relative to viewer_jid. */
static const char *MB_NONNULL prison_rel_name(const mb_prison_t *MB_NONNULL viewer,
                                              const mb_prison_t *MB_NONNULL target) {
    if (viewer->jid == 0U || viewer->name[0] == '\0' || strcmp(viewer->name, "0") == 0) {
        return target->name;
    }
    size_t plen = strnlen(viewer->name, MB_JAIL_NAME_MAX);
    if (strncmp(target->name, viewer->name, plen) == 0 && target->name[plen] == '.') {
        return target->name + plen + 1U;
    }
    return target->name;
}

static mb_prison_t *MB_NULLABLE prison_find_by_name_locked(uint32_t viewer_jid,
                                                           const char *MB_NONNULL name,
                                                           bool allow_dying) {
    const mb_prison_t *viewer = prison_find_by_jid_locked(viewer_jid, true);
    if (viewer == nullptr) {
        return nullptr;
    }
    char want[MB_JAIL_NAME_MAX];
    if (viewer->jid == 0U) {
        size_t nl = strnlen(name, sizeof(want) - 1U);
        memcpy(want, name, nl + 1U);
    } else if (mb_is_err(mb_jail_format_fullname(viewer->name, name, want, sizeof(want)))) {
        return nullptr;
    }
    for (size_t i = 0U; i < JAIL_MAX_PRISONS; i++) {
        if (!g_prisons[i].used || g_prisons[i].jid == 0U) {
            continue;
        }
        if (g_prisons[i].state != MB_PRISON_ALIVE &&
            (!allow_dying || g_prisons[i].state != MB_PRISON_DYING)) {
            continue;
        }
        if (strcmp(g_prisons[i].name, want) == 0 &&
            prison_is_descendant_locked(viewer_jid, g_prisons[i].jid)) {
            return &g_prisons[i];
        }
    }
    return nullptr;
}

typedef struct {
    mb_vnode_t *MB_NULLABLE drop_vnode;
    mb_netstack_t *MB_NULLABLE drop_vnet;
    bool return_vnet_ifaces;
} prison_cleanup_t;

static void prison_cleanup_finish(const prison_cleanup_t *MB_NONNULL cl) {
    if (cl->drop_vnet != nullptr) {
        if (cl->return_vnet_ifaces) {
            mb_netstack_return_ifaces(cl->drop_vnet);
        }
        mb_netstack_release(cl->drop_vnet);
    }
    if (cl->drop_vnode != nullptr) {
        mb_vnode_release(cl->drop_vnode);
    }
}

/* Must be called with g_jail_spin held; fills cleanup struct to run after unlock. */
static void prison_deref_locked(mb_prison_t *MB_NONNULL pr, bool drop_uref,
                                prison_cleanup_t *MB_NONNULL cl) {
    if (pr->jid == 0U) {
        return;
    }
    if (drop_uref && pr->pr_uref > 0U) {
        pr->pr_uref--;
        if (pr->pr_uref == 0U && pr->state == MB_PRISON_ALIVE) {
            pr->state = MB_PRISON_DYING;
        }
    }
    if (pr->pr_ref > 0U) {
        pr->pr_ref--;
    }
    if (pr->pr_ref == 0U && pr->pr_uref == 0U) {
        uint32_t pjid = pr->parent_jid;
        cl->drop_vnode = pr->root_vnode;
        cl->drop_vnet = pr->vnet;
        cl->return_vnet_ifaces = pr->owns_vnet;
        memset(pr, 0, sizeof(*pr));
        mb_prison_t *par = prison_find_by_jid_locked(pjid, true);
        if (par != nullptr && par->children_cur > 0U) {
            par->children_cur--;
        }
    }
}

/* ---------------- Dynamic Sysctl Registration for Stock libjail ---------------- */

static mb_errno_t jail_feature_handler(void *MB_NULLABLE opaque, uint32_t arg,
                                       mb_sysctl_req_t *MB_NONNULL req,
                                       mb_sleepable_t *MB_NONNULL ctx) {
    (void)opaque;
    (void)ctx;
    return mb_sysctl_out_i32(req, (int32_t)arg);
}

static mb_errno_t jail_param_handler(void *MB_NULLABLE opaque, uint32_t arg,
                                     mb_sysctl_req_t *MB_NONNULL req,
                                     mb_sleepable_t *MB_NONNULL ctx) {
    (void)opaque;
    (void)ctx;
    /* For STRING parameters, libjail reads the sysctl value as the max buffer length! */
    if (arg != 0U) {
        char buf[16];
        (void)mb_snprintf(buf, sizeof(buf), "%u", (unsigned int)arg);
        return mb_sysctl_out_str(req, buf);
    }
    return mb_sysctl_out_i32(req, 0);
}

static void jail_register_sysctls(void) {
    /* kern.features.{inet,inet6,vimage} used by feature_present() in stock jls/jail/ifconfig. */
    static const char *const k_features[] = {
        "kern.features.inet",
        "kern.features.inet6",
        "kern.features.vimage",
    };
    for (size_t i = 0U; i < MB_ARRAY_LEN(k_features); i++) {
        mb_sysctl_desc_t d = {
            .name = k_features[i],
            .descr = "Kernel feature present",
            .type = MB_SYSCTL_INT,
            .flags = MB_SYSCTL_RD,
            .handler = jail_feature_handler,
            .opaque = &g_prisons[0],
            .arg = 1U,
            .fixed_oid = { 1 /* CTL_KERN */, 99, 0, 0 },
            .fixed_oid_len = 2U,
        };
        (void)mb_sysctl_register(&d, nullptr);
    }

    /* security.jail.vnet = 1 */
    mb_sysctl_desc_t d_vnet = {
        .name = "security.jail.vnet",
        .descr = "Virtual network stacks enabled",
        .type = MB_SYSCTL_INT,
        .flags = MB_SYSCTL_RD,
        .handler = jail_feature_handler,
        .opaque = &g_prisons[0],
        .arg = 1U,
        .fixed_oid = { JAIL_SYSCTL_SEC_ROOT, 10, 2, 0 },
        .fixed_oid_len = 3U,
    };
    (void)mb_sysctl_register(&d_vnet, nullptr);

    /* security.jail.param interior node at { 900, 10, 1 }. */
    mb_sysctl_desc_t d_pnode = {
        .name = "security.jail.param",
        .descr = "Jail parameters",
        .type = MB_SYSCTL_NODE,
        .flags = MB_SYSCTL_RD,
        .handler = nullptr,
        .opaque = &g_prisons[0],
        .fixed_oid = { JAIL_SYSCTL_SEC_ROOT, 10, 1, 0 },
        .fixed_oid_len = 3U,
    };
    (void)mb_sysctl_register(&d_pnode, nullptr);

    /* Register every base FreeBSD jail parameter under { 900, 2, 1, <seq> } so
     * unmodified libjail's jailparam_all() and jailparam_type() discover them dynamically. */
    static const struct {
        const char *name;
        enum mb_sysctl_type type;
        const char *fmt;
        uint32_t rw;
        uint32_t str_max;
    } k_params[] = {
        { "security.jail.param.jid", MB_SYSCTL_INT, "I", MB_SYSCTL_RD | MB_SYSCTL_WR, 0U },
        { "security.jail.param.parent", MB_SYSCTL_INT, "I", MB_SYSCTL_RD, 0U },
        { "security.jail.param.name", MB_SYSCTL_STRING, "A", MB_SYSCTL_RD | MB_SYSCTL_WR, 256U },
        { "security.jail.param.path", MB_SYSCTL_STRING, "A", MB_SYSCTL_RD | MB_SYSCTL_WR, 256U },
        { "security.jail.param.persist", MB_SYSCTL_INT, "B", MB_SYSCTL_RD | MB_SYSCTL_WR, 0U },
        { "security.jail.param.dying", MB_SYSCTL_INT, "B", MB_SYSCTL_RD, 0U },
        { "security.jail.param.securelevel", MB_SYSCTL_INT, "I", MB_SYSCTL_RD | MB_SYSCTL_WR, 0U },
        { "security.jail.param.devfs_ruleset", MB_SYSCTL_INT, "I", MB_SYSCTL_RD | MB_SYSCTL_WR, 0U },
        { "security.jail.param.enforce_statfs", MB_SYSCTL_INT, "I", MB_SYSCTL_RD | MB_SYSCTL_WR, 0U },
        { "security.jail.param.children.cur", MB_SYSCTL_INT, "I", MB_SYSCTL_RD, 0U },
        { "security.jail.param.children.max", MB_SYSCTL_INT, "I", MB_SYSCTL_RD | MB_SYSCTL_WR, 0U },
        { "security.jail.param.cpuset.id", MB_SYSCTL_INT, "I", MB_SYSCTL_RD, 0U },
        { "security.jail.param.osreldate", MB_SYSCTL_INT, "I", MB_SYSCTL_RD | MB_SYSCTL_WR, 0U },
        { "security.jail.param.osrelease", MB_SYSCTL_STRING, "A", MB_SYSCTL_RD | MB_SYSCTL_WR, 64U },
        { "security.jail.param.host", MB_SYSCTL_INT, "E,jailsys", MB_SYSCTL_RD | MB_SYSCTL_WR, 0U },
        { "security.jail.param.host.hostname", MB_SYSCTL_STRING, "A", MB_SYSCTL_RD | MB_SYSCTL_WR, 256U },
        { "security.jail.param.host.domainname", MB_SYSCTL_STRING, "A", MB_SYSCTL_RD | MB_SYSCTL_WR, 256U },
        { "security.jail.param.host.hostuuid", MB_SYSCTL_STRING, "A", MB_SYSCTL_RD | MB_SYSCTL_WR, 64U },
        { "security.jail.param.host.hostid", MB_SYSCTL_ULONG, "LU", MB_SYSCTL_RD | MB_SYSCTL_WR, 0U },
        { "security.jail.param.vnet", MB_SYSCTL_INT, "E,jailsys", MB_SYSCTL_RD | MB_SYSCTL_WR, 0U },
        { "security.jail.param.ip4", MB_SYSCTL_INT, "E,jailsys", MB_SYSCTL_RD | MB_SYSCTL_WR, 0U },
        { "security.jail.param.ip4.addr", MB_SYSCTL_OPAQUE, "S,in_addr,a", MB_SYSCTL_RD | MB_SYSCTL_WR, 0U },
        { "security.jail.param.ip4.saddrsel", MB_SYSCTL_INT, "B", MB_SYSCTL_RD | MB_SYSCTL_WR, 0U },
        { "security.jail.param.ip6", MB_SYSCTL_INT, "E,jailsys", MB_SYSCTL_RD | MB_SYSCTL_WR, 0U },
        { "security.jail.param.ip6.addr", MB_SYSCTL_OPAQUE, "S,in6_addr,a", MB_SYSCTL_RD | MB_SYSCTL_WR, 0U },
        { "security.jail.param.ip6.saddrsel", MB_SYSCTL_INT, "B", MB_SYSCTL_RD | MB_SYSCTL_WR, 0U },
        { "security.jail.param.allow.set_hostname", MB_SYSCTL_INT, "B", MB_SYSCTL_RD | MB_SYSCTL_WR, 0U },
        { "security.jail.param.allow.sysvipc", MB_SYSCTL_INT, "B", MB_SYSCTL_RD | MB_SYSCTL_WR, 0U },
        { "security.jail.param.allow.raw_sockets", MB_SYSCTL_INT, "B", MB_SYSCTL_RD | MB_SYSCTL_WR, 0U },
        { "security.jail.param.allow.chflags", MB_SYSCTL_INT, "B", MB_SYSCTL_RD | MB_SYSCTL_WR, 0U },
        { "security.jail.param.allow.mount", MB_SYSCTL_INT, "B", MB_SYSCTL_RD | MB_SYSCTL_WR, 0U },
        { "security.jail.param.allow.quotas", MB_SYSCTL_INT, "B", MB_SYSCTL_RD | MB_SYSCTL_WR, 0U },
        { "security.jail.param.allow.socket_af", MB_SYSCTL_INT, "B", MB_SYSCTL_RD | MB_SYSCTL_WR, 0U },
        { "security.jail.param.allow.mlock", MB_SYSCTL_INT, "B", MB_SYSCTL_RD | MB_SYSCTL_WR, 0U },
        { "security.jail.param.allow.reserved_ports", MB_SYSCTL_INT, "B", MB_SYSCTL_RD | MB_SYSCTL_WR, 0U },
        { "security.jail.param.allow.read_msgbuf", MB_SYSCTL_INT, "B", MB_SYSCTL_RD | MB_SYSCTL_WR, 0U },
    };

    for (size_t i = 0U; i < MB_ARRAY_LEN(k_params); i++) {
        mb_sysctl_desc_t d = {
            .name = k_params[i].name,
            .descr = "Jail parameter",
            .type = k_params[i].type,
            .flags = k_params[i].rw | MB_SYSCTL_ANYBODY,
            .handler = jail_param_handler,
            .opaque = &g_prisons[0],
            .arg = k_params[i].str_max,
            .fmt = k_params[i].fmt,
            .fixed_oid = { JAIL_SYSCTL_SEC_ROOT, 10, 1, 0 },
            .fixed_oid_len = 3U,
        };
        (void)mb_sysctl_register(&d, nullptr);
    }
}

static mb_netstack_t *MB_NULLABLE jail_current_netstack_cb(void) MB_REQUIRES(!&g_jail_spin) {
    mb_proc_t *p = mb_current_proc();
    if (p == nullptr) {
        return nullptr;
    }
    mb_cred_t *c = mb_proc_get_cred(p);
    mb_netstack_t *ns = mb_jail_proc_netstack(c);
    mb_cred_release(c);
    return ns;
}

void mb_jail_init(void) {
    if (g_jail_ready) {
        return;
    }
    mb_sleeplock_init(&g_jail_lock, "jail", 3U);
    memset(g_prisons, 0, sizeof(g_prisons));

    mb_prison_t *p0 = &g_prisons[0];
    p0->used = true;
    p0->jid = 0U;
    p0->parent_jid = 0U;
    p0->state = MB_PRISON_ALIVE;
    p0->pr_ref = 1U;
    p0->pr_uref = 1U;
    p0->persist = true;
    p0->children_max = (uint32_t)(JAIL_MAX_PRISONS - 1U);
    p0->enforce_statfs = 0;
    p0->cpuset_id = 1U;
    p0->osreldate = JAIL_OSRELDATE_DEFAULT;
    memcpy(p0->osrelease, "16.0-CURRENT", 13U);
    memcpy(p0->name, "0", 2U);
    memcpy(p0->path, "/", 2U);
    memcpy(p0->hostname, "modernbsd", 10U);
    memcpy(p0->hostuuid, "00000000-0000-0000-0000-000000000000", 37U);
    p0->hostid = 1ULL;
    p0->allow_flags = UINT64_MAX;
    p0->host_mode = MB_JAIL_SYS_NEW;
    p0->vnet_mode = MB_JAIL_SYS_NEW;
    p0->ip4_mode = MB_JAIL_SYS_INHERIT;
    p0->ip6_mode = MB_JAIL_SYS_INHERIT;
    p0->ip4_saddrsel = true;
    p0->ip6_saddrsel = true;
    p0->vnet = mb_netstack_default();
    p0->owns_vnet = false;

    mb_vfs_set_jail_close_cb(mb_jail_desc_release);
    mb_vfs_set_proc_netstack_cb(jail_current_netstack_cb);
    jail_register_sysctls();
    g_jail_ready = true;
}

/* ---------------- Fast Lookups, Policy, VNET, & Process Hooks ---------------- */

bool mb_jail_is_descendant(uint32_t ancestor_jid, uint32_t target_jid) MB_REQUIRES(!&g_jail_spin) {
    if (ancestor_jid == 0U || ancestor_jid == target_jid) {
        return true;
    }
    if (!g_jail_ready) {
        return false;
    }
    mb_spin_lock(&g_jail_spin);
    bool res = prison_is_descendant_locked(ancestor_jid, target_jid);
    mb_spin_unlock(&g_jail_spin);
    return res;
}

bool mb_jail_check_priv(uint32_t jid, enum mb_priv_action action) MB_REQUIRES(!&g_jail_spin) {
    if (jid == 0U || !g_jail_ready) {
        return true;
    }
    mb_spin_lock(&g_jail_spin);
    const mb_prison_t *pr = prison_find_by_jid_locked(jid, true);
    bool ok = (pr != nullptr) &&
              mb_jail_priv_allowed((uint16_t)action, pr->allow_flags, pr->owns_vnet);
    mb_spin_unlock(&g_jail_spin);
    return ok;
}

bool mb_jail_allow_raw_sockets(uint32_t jid) MB_REQUIRES(!&g_jail_spin) {
    if (jid == 0U || !g_jail_ready) {
        return true;
    }
    mb_spin_lock(&g_jail_spin);
    const mb_prison_t *pr = prison_find_by_jid_locked(jid, true);
    bool ok = (pr != nullptr) &&
              (pr->owns_vnet || (pr->allow_flags & MB_JAIL_ALLOW_RAW_SOCKETS) != 0ULL);
    mb_spin_unlock(&g_jail_spin);
    return ok;
}

mb_errno_t mb_jail_check_ip4(uint32_t jid, uint32_t req_be, bool is_bind,
                             uint32_t *MB_NONNULL out_eff_be) MB_REQUIRES(!&g_jail_spin) {
    *out_eff_be = req_be;
    if (jid == 0U || !g_jail_ready) {
        return MB_OK;
    }
    mb_spin_lock(&g_jail_spin);
    const mb_prison_t *pr = prison_find_by_jid_locked(jid, true);
    if (pr == nullptr || pr->owns_vnet) {
        mb_spin_unlock(&g_jail_spin);
        return MB_OK;
    }
    mb_errno_t err =
        mb_jail_ip4_check(pr->ip4_mode, pr->ip4_addrs, pr->ip4_count, req_be, is_bind, out_eff_be);
    mb_spin_unlock(&g_jail_spin);
    return err;
}

mb_errno_t mb_jail_check_ip6(uint32_t jid, const uint8_t *MB_NONNULL req_addr, bool is_bind,
                             uint8_t *MB_NONNULL out_eff) MB_REQUIRES(!&g_jail_spin) {
    memcpy(out_eff, req_addr, 16U);
    if (jid == 0U || !g_jail_ready) {
        return MB_OK;
    }
    mb_spin_lock(&g_jail_spin);
    const mb_prison_t *pr = prison_find_by_jid_locked(jid, true);
    if (pr == nullptr || pr->owns_vnet) {
        mb_spin_unlock(&g_jail_spin);
        return MB_OK;
    }
    mb_errno_t err =
        mb_jail_ip6_check(pr->ip6_mode, pr->ip6_addrs, pr->ip6_count, req_addr, is_bind, out_eff);
    mb_spin_unlock(&g_jail_spin);
    return err;
}

mb_netstack_t *MB_NONNULL mb_jail_proc_netstack(const mb_cred_t *MB_NONNULL cred)
    MB_REQUIRES(!&g_jail_spin) {
    if (!g_jail_ready || cred->jail_id == 0U) {
        mb_netstack_t *def = mb_netstack_default();
        mb_netstack_retain(def);
        return def;
    }
    mb_netstack_t *ns = nullptr;
    mb_spin_lock(&g_jail_spin);
    const mb_prison_t *pr = prison_find_by_jid_locked(cred->jail_id, true);
    if (pr != nullptr && pr->vnet != nullptr) {
        ns = pr->vnet;
        mb_netstack_retain(ns);
    }
    mb_spin_unlock(&g_jail_spin);
    if (ns == nullptr) {
        ns = mb_netstack_default();
        mb_netstack_retain(ns);
    }
    return ns;
}

mb_errno_t mb_jail_get_vnet_by_jid(uint32_t viewer_jid, uint32_t target_jid,
                                   mb_netstack_t *MB_NULLABLE *MB_NONNULL out_ns)
    MB_REQUIRES(!&g_jail_spin) {
    *out_ns = nullptr;
    if (!g_jail_ready) {
        return MB_ENOENT;
    }
    mb_spin_lock(&g_jail_spin);
    if (!prison_is_descendant_locked(viewer_jid, target_jid)) {
        mb_spin_unlock(&g_jail_spin);
        return MB_ENOENT;
    }
    const mb_prison_t *pr = prison_find_by_jid_locked(target_jid, false);
    if (pr == nullptr || pr->vnet == nullptr) {
        mb_spin_unlock(&g_jail_spin);
        return MB_ENOENT;
    }
    mb_netstack_retain(pr->vnet);
    *out_ns = pr->vnet;
    mb_spin_unlock(&g_jail_spin);
    return MB_OK;
}

void mb_jail_on_proc_fork(uint32_t jid) MB_REQUIRES(!&g_jail_spin) {
    if (jid == 0U || !g_jail_ready) {
        return;
    }
    mb_spin_lock(&g_jail_spin);
    mb_prison_t *pr = prison_find_by_jid_locked(jid, true);
    if (pr != nullptr) {
        pr->pr_ref++;
        pr->pr_uref++;
    }
    mb_spin_unlock(&g_jail_spin);
}

void mb_jail_on_proc_exit(uint32_t jid) MB_REQUIRES(!&g_jail_spin) {
    if (jid == 0U || !g_jail_ready) {
        return;
    }
    prison_cleanup_t cl = {};
    mb_spin_lock(&g_jail_spin);
    mb_prison_t *pr = prison_find_by_jid_locked(jid, true);
    if (pr != nullptr) {
        prison_deref_locked(pr, true, &cl);
    }
    mb_spin_unlock(&g_jail_spin);
    prison_cleanup_finish(&cl);
}

void mb_jail_desc_release(uint32_t jid, bool owning) MB_REQUIRES(!&g_jail_spin) {
    if (jid == 0U || !g_jail_ready) {
        return;
    }
    prison_cleanup_t cl = {};
    mb_spin_lock(&g_jail_spin);
    mb_prison_t *pr = prison_find_by_jid_locked(jid, true);
    if (pr != nullptr) {
        prison_deref_locked(pr, owning, &cl);
    }
    mb_spin_unlock(&g_jail_spin);
    prison_cleanup_finish(&cl);
}

/* ---------------- Per-Jail Host Sysctl Accessors ---------------- */

static mb_prison_t *MB_NONNULL prison_host_owner_locked(uint32_t jid) {
    uint32_t cur = jid;
    for (size_t i = 0U; i < JAIL_MAX_PRISONS; i++) {
        mb_prison_t *pr = prison_find_by_jid_locked(cur, true);
        if (pr == nullptr) {
            return &g_prisons[0];
        }
        if (pr->jid == 0U || pr->host_mode == MB_JAIL_SYS_NEW) {
            return pr;
        }
        cur = pr->parent_jid;
    }
    return &g_prisons[0];
}

void mb_jail_get_host_str(uint32_t jid, enum mb_jail_host_param which, char *MB_NONNULL out,
                          size_t cap) MB_REQUIRES(!&g_jail_spin) {
    if (!g_jail_ready) {
        (void)mb_snprintf(out, cap, "modernbsd");
        return;
    }
    mb_spin_lock(&g_jail_spin);
    const mb_prison_t *pr = prison_host_owner_locked(jid);
    const char *src = pr->hostname;
    if (which == MB_JAIL_HOST_DOMAINNAME) {
        src = pr->domainname;
    } else if (which == MB_JAIL_HOST_HOSTUUID) {
        src = pr->hostuuid;
    }
    size_t len = strnlen(src, cap > 0U ? cap - 1U : 0U);
    if (cap > 0U) {
        memcpy(out, src, len);
        out[len] = '\0';
    }
    mb_spin_unlock(&g_jail_spin);
}

mb_errno_t mb_jail_set_host_str(const mb_cred_t *MB_NONNULL cred, enum mb_jail_host_param which,
                                const char *MB_NONNULL val) MB_REQUIRES(!&g_jail_spin) {
    mb_auth_token_t tok = {};
    mb_errno_t err = mb_authorize(MB_PRIV_SYSCTL_WRITE, cred, 0U, &tok);
    if (mb_is_err(err)) {
        return err;
    }
    if (!g_jail_ready) {
        return MB_OK;
    }
    mb_spin_lock(&g_jail_spin);
    mb_prison_t *pr = prison_host_owner_locked(cred->jail_id);
    if (which == MB_JAIL_HOST_HOSTNAME) {
        size_t len = strnlen(val, sizeof(pr->hostname) - 1U);
        memcpy(pr->hostname, val, len);
        pr->hostname[len] = '\0';
    } else if (which == MB_JAIL_HOST_DOMAINNAME) {
        size_t len = strnlen(val, sizeof(pr->domainname) - 1U);
        memcpy(pr->domainname, val, len);
        pr->domainname[len] = '\0';
    } else if (which == MB_JAIL_HOST_HOSTUUID) {
        size_t len = strnlen(val, sizeof(pr->hostuuid) - 1U);
        memcpy(pr->hostuuid, val, len);
        pr->hostuuid[len] = '\0';
    }
    mb_spin_unlock(&g_jail_spin);
    return MB_OK;
}

uint64_t mb_jail_get_hostid(uint32_t jid) MB_REQUIRES(!&g_jail_spin) {
    if (!g_jail_ready) {
        return 1ULL;
    }
    mb_spin_lock(&g_jail_spin);
    uint64_t hid = prison_host_owner_locked(jid)->hostid;
    mb_spin_unlock(&g_jail_spin);
    return hid;
}

mb_errno_t mb_jail_set_hostid(const mb_cred_t *MB_NONNULL cred, uint64_t hostid)
    MB_REQUIRES(!&g_jail_spin) {
    mb_auth_token_t tok = {};
    mb_errno_t err = mb_authorize(MB_PRIV_SYSCTL_WRITE, cred, 0U, &tok);
    if (mb_is_err(err)) {
        return err;
    }
    if (!g_jail_ready) {
        return MB_OK;
    }
    mb_spin_lock(&g_jail_spin);
    prison_host_owner_locked(cred->jail_id)->hostid = hostid;
    mb_spin_unlock(&g_jail_spin);
    return MB_OK;
}

void mb_jail_get_name(uint32_t jid, char *MB_NONNULL out, size_t cap) MB_REQUIRES(!&g_jail_spin) {
    if (cap == 0U) {
        return;
    }
    out[0] = '\0';
    if (!g_jail_ready) {
        return;
    }
    mb_spin_lock(&g_jail_spin);
    const mb_prison_t *pr = prison_find_by_jid_locked(jid, true);
    if (pr != nullptr) {
        size_t nl = strnlen(pr->name, cap - 1U);
        memcpy(out, pr->name, nl);
        out[nl] = '\0';
    }
    mb_spin_unlock(&g_jail_spin);
}

size_t mb_jail_list_visible(uint32_t viewer_jid, mb_jail_snapshot_t *MB_NONNULL out, size_t max_out)
    MB_REQUIRES(!&g_jail_spin) {
    if (!g_jail_ready || max_out == 0U) {
        return 0U;
    }
    size_t n = 0U;
    mb_spin_lock(&g_jail_spin);
    const mb_prison_t *viewer = prison_find_by_jid_locked(viewer_jid, true);
    for (size_t i = 1U; i < JAIL_MAX_PRISONS && n < max_out && viewer != nullptr; i++) {
        const mb_prison_t *pr = &g_prisons[i];
        if (!pr->used || pr->state != MB_PRISON_ALIVE ||
            !prison_is_descendant_locked(viewer_jid, pr->jid)) {
            continue;
        }
        mb_jail_snapshot_t *s = &out[n++];
        memset(s, 0, sizeof(*s));
        s->jid = (int32_t)pr->jid;
        s->state = (int32_t)pr->state;
        s->cpuset_id = pr->cpuset_id;
        memcpy(s->path, pr->path, sizeof(s->path));
        const mb_prison_t *ho = prison_host_owner_locked(pr->jid);
        memcpy(s->hostname, ho->hostname, sizeof(s->hostname));
        const char *rn = prison_rel_name(viewer, pr);
        size_t rnl = strnlen(rn, sizeof(s->name) - 1U);
        memcpy(s->name, rn, rnl + 1U);
        s->ip4_count = pr->ip4_count;
        memcpy(s->ip4_addrs, pr->ip4_addrs, sizeof(s->ip4_addrs));
        s->ip6_count = pr->ip6_count;
        memcpy(s->ip6_addrs, pr->ip6_addrs, sizeof(s->ip6_addrs));
    }
    mb_spin_unlock(&g_jail_spin);
    return n;
}

/* ---------------- Core Operations: jail_set / jail_get / jail_attach / jail_remove ---------------- */

static void set_errmsg(char *MB_NULLABLE dst, size_t cap, const char *MB_NONNULL msg) {
    if (dst != nullptr && cap > 0U) {
        (void)mb_snprintf(dst, cap, "%s", msg);
    }
}

static bool kv_get_int(const mb_jail_kv_t *MB_NONNULL kv, int32_t *MB_NONNULL out) {
    if (kv->val == nullptr || kv->len < sizeof(int32_t)) {
        return false;
    }
    memcpy(out, kv->val, sizeof(int32_t));
    return true;
}

static bool kv_get_bool(const mb_jail_kv_t *MB_NONNULL kv, bool *MB_NONNULL out) {
    if (kv->val == nullptr || kv->len == 0U) {
        *out = true; /* FreeBSD libjail passes len=0 for bare boolean flags like "persist" */
        return true;
    }
    if (kv->len >= sizeof(int32_t)) {
        int32_t v = 0;
        memcpy(&v, kv->val, sizeof(v));
        *out = (v != 0);
        return true;
    }
    *out = (*(const uint8_t *)kv->val != 0U);
    return true;
}

static bool kv_get_str(const mb_jail_kv_t *MB_NONNULL kv, char *MB_NONNULL out, size_t cap) {
    if (cap == 0U) {
        return false;
    }
    if (kv->val == nullptr || kv->len == 0U) {
        out[0] = '\0';
        return true;
    }
    size_t n = strnlen((const char *)kv->val, kv->len);
    if (n >= cap) {
        n = cap - 1U;
    }
    memcpy(out, kv->val, n);
    out[n] = '\0';
    return true;
}

static mb_errno_t jail_resolve_desc_fd(mb_proc_t *MB_NONNULL p, int fd, uint32_t *MB_NONNULL out_jid) {
    mb_file_t *f = nullptr;
    mb_errno_t err = mb_fd_lookup(p->fds, fd, 0ULL, &f);
    if (mb_is_err(err) || f == nullptr) {
        return mb_is_err(err) ? err : MB_EBADF;
    }
    if (f->kind != MB_FILE_JAIL) {
        mb_file_release(f);
        return MB_EBADF;
    }
    *out_jid = f->jail_desc_jid;
    mb_file_release(f);
    return MB_OK;
}

static mb_errno_t jail_install_desc_fd(mb_proc_t *MB_NONNULL p, uint32_t jid, bool owning,
                                       int *MB_NONNULL out_fd) MB_REQUIRES(!&g_jail_spin) {
    mb_file_t *jf = mb_file_alloc_jail(jid, owning);
    if (jf == nullptr) {
        return MB_ENOMEM;
    }
    int fd = -1;
    mb_errno_t err = mb_fd_install(p->fds, jf, MB_FD_CLOEXEC, MB_CAP_ALL, 0, &fd);
    mb_file_release(jf);
    if (mb_is_err(err)) {
        return err;
    }
    mb_spin_lock(&g_jail_spin);
    mb_prison_t *pr = prison_find_by_jid_locked(jid, true);
    if (pr != nullptr) {
        pr->pr_ref++;
        if (owning) {
            pr->pr_uref++;
        }
    }
    mb_spin_unlock(&g_jail_spin);
    *out_fd = fd;
    return MB_OK;
}

mb_errno_t mb_jail_attach(mb_proc_t *MB_NONNULL p, uint32_t target_jid,
                          mb_sleepable_t *MB_NONNULL ctx)
    MB_REQUIRES(ctx) MB_REQUIRES(!&g_jail_lock) MB_REQUIRES(!&g_jail_spin) {
    if (!g_jail_ready) {
        return MB_ENOSYS;
    }
    mb_cred_t *cur_cred = mb_proc_get_cred(p);
    if (cur_cred->euid != 0U) {
        mb_cred_release(cur_cred);
        return MB_EPERM;
    }
    uint32_t old_jid = cur_cred->jail_id;

    mb_sleeplock_lock(&g_jail_lock, ctx);
    mb_vnode_t *new_root = nullptr;
    mb_spin_lock(&g_jail_spin);
    if (!prison_is_descendant_locked(old_jid, target_jid)) {
        mb_spin_unlock(&g_jail_spin);
        mb_sleeplock_unlock(&g_jail_lock);
        mb_cred_release(cur_cred);
        return MB_ENOENT;
    }
    mb_prison_t *pr = prison_find_by_jid_locked(target_jid, false);
    if (pr == nullptr) {
        mb_spin_unlock(&g_jail_spin);
        mb_sleeplock_unlock(&g_jail_lock);
        mb_cred_release(cur_cred);
        return MB_ENOENT;
    }
    if (pr->root_vnode != nullptr) {
        new_root = pr->root_vnode;
        mb_vnode_retain(new_root);
    }
    if (target_jid != old_jid) {
        pr->pr_ref++;
        pr->pr_uref++;
    }
    mb_spin_unlock(&g_jail_spin);

    if (new_root == nullptr) {
        new_root = mb_vfs_root();
    }
    mb_cred_t *nc = mb_cred_clone(cur_cred);
    if (nc == nullptr) {
        if (target_jid != old_jid) {
            prison_cleanup_t cl = {};
            mb_spin_lock(&g_jail_spin);
            mb_prison_t *pr2 = prison_find_by_jid_locked(target_jid, true);
            if (pr2 != nullptr) {
                prison_deref_locked(pr2, true, &cl);
            }
            mb_spin_unlock(&g_jail_spin);
            prison_cleanup_finish(&cl);
        }
        if (new_root != nullptr) {
            mb_vnode_release(new_root);
        }
        mb_sleeplock_unlock(&g_jail_lock);
        mb_cred_release(cur_cred);
        return MB_ENOMEM;
    }
    nc->jail_id = target_jid;

    mb_vnode_t *old_root = nullptr;
    mb_vnode_t *old_cwd = nullptr;
    mb_cred_t *prev_cred = nullptr;
    mb_spin_lock(&p->lock);
    prev_cred = p->cred;
    p->cred = nc;
    if (new_root != nullptr) {
        old_root = p->root_dir;
        p->root_dir = new_root;
        old_cwd = p->cwd;
        mb_vnode_retain(new_root);
        p->cwd = new_root;
    }
    mb_spin_unlock(&p->lock);

    if (old_jid != 0U && old_jid != target_jid) {
        prison_cleanup_t cl = {};
        mb_spin_lock(&g_jail_spin);
        mb_prison_t *old_pr = prison_find_by_jid_locked(old_jid, true);
        if (old_pr != nullptr) {
            prison_deref_locked(old_pr, true, &cl);
        }
        mb_spin_unlock(&g_jail_spin);
        prison_cleanup_finish(&cl);
    }

    mb_sleeplock_unlock(&g_jail_lock);
    if (old_root != nullptr) {
        mb_vnode_release(old_root);
    }
    if (old_cwd != nullptr) {
        mb_vnode_release(old_cwd);
    }
    mb_cred_release(prev_cred);
    mb_cred_release(cur_cred);
    return MB_OK;
}

typedef struct {
    uint32_t target_jid;
    int32_t self_pid;
    mb_proc_t *MB_NULLABLE kill_list[64];
    size_t kill_count;
} jail_kill_ctx_t;

static bool jail_collect_kill_cb(mb_proc_t *MB_NONNULL proc, void *MB_NULLABLE arg)
    MB_REQUIRES(!&g_jail_spin) {
    jail_kill_ctx_t *kc = (jail_kill_ctx_t *)arg;
    if (kc == nullptr || proc->pid == kc->self_pid) {
        return true;
    }
    mb_cred_t *c = mb_proc_get_cred(proc);
    bool match = mb_jail_is_descendant(kc->target_jid, c->jail_id);
    mb_cred_release(c);
    if (match && kc->kill_count < MB_ARRAY_LEN(kc->kill_list)) {
        mb_proc_retain(proc);
        kc->kill_list[kc->kill_count++] = proc;
    }
    return true;
}

mb_errno_t mb_jail_remove(mb_proc_t *MB_NONNULL p, uint32_t target_jid,
                          mb_sleepable_t *MB_NONNULL ctx)
    MB_REQUIRES(ctx) MB_REQUIRES(!&g_jail_lock) MB_REQUIRES(!&g_jail_spin) {
    if (!g_jail_ready) {
        return MB_ENOSYS;
    }
    if (target_jid == 0U) {
        return MB_EINVAL;
    }
    mb_cred_t *cred = mb_proc_get_cred(p);
    if (cred->euid != 0U) {
        mb_cred_release(cred);
        return MB_EPERM;
    }

    mb_sleeplock_lock(&g_jail_lock, ctx);
    prison_cleanup_t cleanups[16] = {};
    size_t nclean = 0U;
    mb_spin_lock(&g_jail_spin);
    if (target_jid == cred->jail_id || !prison_is_descendant_locked(cred->jail_id, target_jid)) {
        mb_spin_unlock(&g_jail_spin);
        mb_sleeplock_unlock(&g_jail_lock);
        mb_cred_release(cred);
        return MB_ENOENT;
    }
    mb_prison_t *pr = prison_find_by_jid_locked(target_jid, true);
    if (pr == nullptr) {
        mb_spin_unlock(&g_jail_spin);
        mb_sleeplock_unlock(&g_jail_lock);
        mb_cred_release(cred);
        return MB_ENOENT;
    }

    /* Mark target and all child jails DYING, clear persist, return VNET ifaces immediately. */
    mb_netstack_t *ret_vnets[16] = {};
    size_t nret = 0U;
    for (size_t i = 1U; i < JAIL_MAX_PRISONS; i++) {
        mb_prison_t *c = &g_prisons[i];
        if (!c->used || !prison_is_descendant_locked(target_jid, c->jid)) {
            continue;
        }
        c->state = MB_PRISON_DYING;
        if (c->owns_vnet && c->vnet != nullptr && nret < MB_ARRAY_LEN(ret_vnets)) {
            mb_netstack_retain(c->vnet);
            ret_vnets[nret++] = c->vnet;
        }
        if (c->persist) {
            c->persist = false;
            prison_cleanup_t child_cl = {};
            prison_deref_locked(c, true, &child_cl);
            if ((child_cl.drop_vnet != nullptr || child_cl.drop_vnode != nullptr) &&
                nclean < MB_ARRAY_LEN(cleanups)) {
                cleanups[nclean++] = child_cl;
            }
        }
    }
    mb_spin_unlock(&g_jail_spin);

    for (size_t i = 0U; i < nret; i++) {
        mb_net_transport_abort_netstack(ret_vnets[i]);
        mb_netstack_return_ifaces(ret_vnets[i]);
        mb_netstack_release(ret_vnets[i]);
    }
    for (size_t i = 0U; i < nclean; i++) {
        prison_cleanup_finish(&cleanups[i]);
    }

    /* Kill any processes still running inside target_jid (or descendants). */
    jail_kill_ctx_t kc = { .target_jid = target_jid, .self_pid = p->pid };
    mb_proc_for_each_visible(cred, jail_collect_kill_cb, &kc);
    for (size_t i = 0U; i < kc.kill_count; i++) {
        mb_proc_post_signal(kc.kill_list[i], MB_SIGKILL);
        mb_proc_release(kc.kill_list[i]);
    }

    mb_sleeplock_unlock(&g_jail_lock);
    mb_cred_release(cred);
    return MB_OK;
}

mb_errno_t mb_jail_set(mb_proc_t *MB_NONNULL p, mb_jail_kv_t *MB_NULLABLE kvs, size_t nkv,
                       uint32_t flags, int32_t *MB_NONNULL out_jid, char *MB_NULLABLE errmsg,
                       size_t errmsg_cap, mb_sleepable_t *MB_NONNULL ctx)
    MB_REQUIRES(ctx) MB_REQUIRES(!&g_jail_lock) MB_REQUIRES(!&g_jail_spin) {
    if (!g_jail_ready) {
        return MB_ENOSYS;
    }
    if ((flags & (MB_JAIL_CREATE | MB_JAIL_UPDATE)) == 0U) {
        set_errmsg(errmsg, errmsg_cap, "jail_set: must specify JAIL_CREATE or JAIL_UPDATE");
        return MB_EINVAL;
    }
    mb_cred_t *cred = mb_proc_get_cred(p);
    if (cred->euid != 0U) {
        mb_cred_release(cred);
        return MB_EPERM;
    }

    /* Pre-scan selector parameters (jid, name, path, desc). */
    bool has_jid = false;
    int32_t req_jid = 0;
    bool has_name = false;
    char req_name[MB_JAIL_NAME_MAX] = {};
    bool has_path = false;
    char req_path[MB_JAIL_PATH_MAX] = {};
    bool has_desc_kv = false;
    size_t desc_kv_idx = 0U;
    int32_t req_desc_fd = -1;

    for (size_t i = 0U; i < nkv; i++) {
        if (strcmp(kvs[i].name, "jid") == 0) {
            if (!kv_get_int(&kvs[i], &req_jid) || req_jid < 0) {
                mb_cred_release(cred);
                return MB_EINVAL;
            }
            has_jid = (req_jid > 0);
        } else if (strcmp(kvs[i].name, "name") == 0) {
            (void)kv_get_str(&kvs[i], req_name, sizeof(req_name));
            has_name = (req_name[0] != '\0');
        } else if (strcmp(kvs[i].name, "path") == 0) {
            (void)kv_get_str(&kvs[i], req_path, sizeof(req_path));
            has_path = (req_path[0] != '\0');
        } else if (strcmp(kvs[i].name, "desc") == 0) {
            has_desc_kv = true;
            desc_kv_idx = i;
            (void)kv_get_int(&kvs[i], &req_desc_fd);
        }
    }

    uint32_t parent_jid = cred->jail_id;
    if ((flags & MB_JAIL_AT_DESC) != 0U) {
        if (!has_desc_kv || req_desc_fd < 0) {
            mb_cred_release(cred);
            return MB_EBADF;
        }
        mb_errno_t derr = jail_resolve_desc_fd(p, req_desc_fd, &parent_jid);
        if (mb_is_err(derr)) {
            mb_cred_release(cred);
            return derr;
        }
    }

    /* Resolve path vnode BEFORE taking g_jail_spin (VFS lookup may sleep). */
    mb_vnode_t *path_vp = nullptr;
    if (has_path) {
        mb_vnode_t *cwd = mb_proc_get_cwd(p);
        mb_errno_t lerr = mb_vfs_lookup_at(cwd, req_path, true, &path_vp);
        if (cwd != nullptr) {
            mb_vnode_release(cwd);
        }
        if (mb_is_err(lerr) || path_vp == nullptr) {
            set_errmsg(errmsg, errmsg_cap, "jail_set: path not found");
            mb_cred_release(cred);
            return mb_is_err(lerr) ? lerr : MB_ENOENT;
        }
        if (path_vp->vtype != MB_VDIR) {
            mb_vnode_release(path_vp);
            set_errmsg(errmsg, errmsg_cap, "jail_set: path is not a directory");
            mb_cred_release(cred);
            return MB_ENOTDIR;
        }
    }

    mb_sleeplock_lock(&g_jail_lock, ctx);
    mb_prison_t *target = nullptr;
    bool created = false;

    mb_spin_lock(&g_jail_spin);
    if ((flags & MB_JAIL_USE_DESC) != 0U) {
        mb_spin_unlock(&g_jail_spin);
        uint32_t djid = 0U;
        mb_errno_t derr =
            (has_desc_kv && req_desc_fd >= 0) ? jail_resolve_desc_fd(p, req_desc_fd, &djid) : MB_EBADF;
        if (mb_is_err(derr)) {
            mb_sleeplock_unlock(&g_jail_lock);
            if (path_vp != nullptr) {
                mb_vnode_release(path_vp);
            }
            mb_cred_release(cred);
            return derr;
        }
        mb_spin_lock(&g_jail_spin);
        target = prison_find_by_jid_locked(djid, (flags & MB_JAIL_DYING) != 0U);
    } else if (has_jid) {
        target = prison_find_by_jid_locked((uint32_t)req_jid, (flags & MB_JAIL_DYING) != 0U);
        if (target != nullptr && !prison_is_descendant_locked(parent_jid, target->jid)) {
            target = nullptr;
        }
    } else if (has_name) {
        target = prison_find_by_name_locked(parent_jid, req_name, (flags & MB_JAIL_DYING) != 0U);
    }

    if (target != nullptr) {
        if ((flags & MB_JAIL_UPDATE) == 0U) {
            mb_spin_unlock(&g_jail_spin);
            mb_sleeplock_unlock(&g_jail_lock);
            if (path_vp != nullptr) {
                mb_vnode_release(path_vp);
            }
            set_errmsg(errmsg, errmsg_cap, "jail already exists");
            mb_cred_release(cred);
            return MB_EEXIST;
        }
    } else {
        if ((flags & MB_JAIL_CREATE) == 0U) {
            mb_spin_unlock(&g_jail_spin);
            mb_sleeplock_unlock(&g_jail_lock);
            if (path_vp != nullptr) {
                mb_vnode_release(path_vp);
            }
            set_errmsg(errmsg, errmsg_cap, "jail not found");
            mb_cred_release(cred);
            return MB_ENOENT;
        }
        mb_prison_t *par = prison_find_by_jid_locked(parent_jid, false);
        if (par == nullptr || !mb_jail_can_create_child(par->children_cur, par->children_max)) {
            mb_spin_unlock(&g_jail_spin);
            mb_sleeplock_unlock(&g_jail_lock);
            if (path_vp != nullptr) {
                mb_vnode_release(path_vp);
            }
            set_errmsg(errmsg, errmsg_cap, "children.max limit reached");
            mb_cred_release(cred);
            return MB_EPERM;
        }
        for (size_t i = 1U; i < JAIL_MAX_PRISONS; i++) {
            if (!g_prisons[i].used) {
                target = &g_prisons[i];
                break;
            }
        }
        if (target == nullptr) {
            mb_spin_unlock(&g_jail_spin);
            mb_sleeplock_unlock(&g_jail_lock);
            if (path_vp != nullptr) {
                mb_vnode_release(path_vp);
            }
            mb_cred_release(cred);
            return MB_ENOSPC;
        }
        uint32_t jid = has_jid ? (uint32_t)req_jid : g_next_jid++;
        if (jid >= g_next_jid) {
            g_next_jid = jid + 1U;
        }
        char comp_name[MB_JAIL_NAME_MAX];
        if (has_name) {
            size_t nl = strnlen(req_name, sizeof(comp_name) - 1U);
            memcpy(comp_name, req_name, nl + 1U);
        } else {
            (void)mb_snprintf(comp_name, sizeof(comp_name), "%u", (unsigned int)jid);
        }
        if (!mb_jail_validate_component_name(comp_name, jid)) {
            mb_spin_unlock(&g_jail_spin);
            mb_sleeplock_unlock(&g_jail_lock);
            if (path_vp != nullptr) {
                mb_vnode_release(path_vp);
            }
            set_errmsg(errmsg, errmsg_cap, "invalid jail name");
            mb_cred_release(cred);
            return MB_EINVAL;
        }
        char full_name[MB_JAIL_NAME_MAX];
        if (mb_is_err(mb_jail_format_fullname(par->name, comp_name, full_name, sizeof(full_name)))) {
            mb_spin_unlock(&g_jail_spin);
            mb_sleeplock_unlock(&g_jail_lock);
            if (path_vp != nullptr) {
                mb_vnode_release(path_vp);
            }
            mb_cred_release(cred);
            return MB_ENAMETOOLONG;
        }

        memset(target, 0, sizeof(*target));
        target->used = true;
        target->jid = jid;
        target->parent_jid = par->jid;
        target->state = MB_PRISON_ALIVE;
        target->pr_ref = 1U; /* temporary hold until params + attach/persist settle */
        target->pr_uref = 0U;
        target->children_max = 0U;
        target->securelevel = par->securelevel;
        target->devfs_ruleset = par->devfs_ruleset;
        target->enforce_statfs = (par->enforce_statfs > 2) ? par->enforce_statfs : 2;
        target->cpuset_id = par->cpuset_id;
        target->osreldate = par->osreldate;
        memcpy(target->osrelease, par->osrelease, sizeof(target->osrelease));
        memcpy(target->name, full_name, sizeof(target->name));
        if (has_path) {
            memcpy(target->path, req_path, sizeof(target->path));
            target->root_vnode = path_vp;
            path_vp = nullptr;
        } else {
            memcpy(target->path, par->path, sizeof(target->path));
            if (par->root_vnode != nullptr) {
                mb_vnode_retain(par->root_vnode);
                target->root_vnode = par->root_vnode;
            }
        }
        memcpy(target->hostname, par->hostname, sizeof(target->hostname));
        memcpy(target->domainname, par->domainname, sizeof(target->domainname));
        memcpy(target->hostuuid, par->hostuuid, sizeof(target->hostuuid));
        target->hostid = par->hostid;
        target->allow_flags = MB_JAIL_ALLOW_DEFAULT & par->allow_flags;
        target->host_mode = MB_JAIL_SYS_NEW;
        target->vnet_mode = MB_JAIL_SYS_INHERIT;
        target->ip4_mode = MB_JAIL_SYS_INHERIT;
        target->ip6_mode = MB_JAIL_SYS_INHERIT;
        target->ip4_saddrsel = true;
        target->ip6_saddrsel = true;
        target->vnet = par->vnet;
        if (target->vnet != nullptr) {
            mb_netstack_retain(target->vnet);
        }
        target->owns_vnet = false;
        par->children_cur++;
        created = true;
    }

    /* Check if vnet=new was requested on create (allocate mb_netstack_t outside g_jail_spin). */
    bool want_new_vnet = false;
    for (size_t i = 0U; i < nkv; i++) {
        if (strcmp(kvs[i].name, "vnet") == 0) {
            int32_t v = 0;
            enum mb_jail_sys m = MB_JAIL_SYS_INHERIT;
            if (kvs[i].len == 0U) {
                want_new_vnet = true;
            } else if (kv_get_int(&kvs[i], &v) && mb_jail_parse_sys_mode(v, &m) &&
                       m == MB_JAIL_SYS_NEW) {
                want_new_vnet = true;
            }
        }
    }
    mb_spin_unlock(&g_jail_spin);

    mb_netstack_t *new_vnet = nullptr;
    if (created && want_new_vnet) {
        mb_errno_t verr = mb_netstack_create(&new_vnet);
        if (mb_is_err(verr) || new_vnet == nullptr) {
            prison_cleanup_t cl = {};
            mb_spin_lock(&g_jail_spin);
            prison_deref_locked(target, false, &cl);
            mb_spin_unlock(&g_jail_spin);
            prison_cleanup_finish(&cl);
            mb_sleeplock_unlock(&g_jail_lock);
            mb_cred_release(cred);
            return mb_is_err(verr) ? verr : MB_ENOMEM;
        }
    }

    /* Apply all key/value parameters atomically under g_jail_spin. */
    mb_netstack_t *drop_old_vnet = nullptr;
    mb_errno_t apply_err = MB_OK;
    mb_spin_lock(&g_jail_spin);
    if (new_vnet != nullptr) {
        drop_old_vnet = target->vnet;
        target->vnet = new_vnet;
        target->owns_vnet = true;
        target->vnet_mode = MB_JAIL_SYS_NEW;
        new_vnet = nullptr;
    }

    const mb_prison_t *par_for_cap = prison_find_by_jid_locked(target->parent_jid, true);
    uint64_t par_allow = (par_for_cap != nullptr) ? par_for_cap->allow_flags : UINT64_MAX;
    uint32_t par_max_ch = (par_for_cap != nullptr) ? par_for_cap->children_max : 64U;

    for (size_t i = 0U; i < nkv && mb_is_ok(apply_err); i++) {
        const char *k = kvs[i].name;
        if (strcmp(k, "jid") == 0 || strcmp(k, "name") == 0 || strcmp(k, "path") == 0 ||
            strcmp(k, "errmsg") == 0 || strcmp(k, "desc") == 0) {
            continue;
        }
        if (strcmp(k, "persist") == 0 || strcmp(k, "nopersist") == 0) {
            bool bv = true;
            (void)kv_get_bool(&kvs[i], &bv);
            if (strcmp(k, "nopersist") == 0) {
                bv = !bv;
            }
            if (bv && !target->persist) {
                target->persist = true;
                target->pr_ref++;
                target->pr_uref++;
            } else if (!bv && target->persist) {
                target->persist = false;
                if (target->pr_uref > 0U) {
                    target->pr_uref--;
                }
                if (target->pr_ref > 1U) {
                    target->pr_ref--;
                }
            }
        } else if (strcmp(k, "host.hostname") == 0) {
            (void)kv_get_str(&kvs[i], target->hostname, sizeof(target->hostname));
            target->host_mode = MB_JAIL_SYS_NEW;
        } else if (strcmp(k, "host.domainname") == 0) {
            (void)kv_get_str(&kvs[i], target->domainname, sizeof(target->domainname));
            target->host_mode = MB_JAIL_SYS_NEW;
        } else if (strcmp(k, "host.hostuuid") == 0) {
            (void)kv_get_str(&kvs[i], target->hostuuid, sizeof(target->hostuuid));
            target->host_mode = MB_JAIL_SYS_NEW;
        } else if (strcmp(k, "host.hostid") == 0) {
            if (kvs[i].val != nullptr && kvs[i].len >= sizeof(uint64_t)) {
                memcpy(&target->hostid, kvs[i].val, sizeof(uint64_t));
            } else if (kvs[i].val != nullptr && kvs[i].len >= sizeof(uint32_t)) {
                uint32_t h32 = 0U;
                memcpy(&h32, kvs[i].val, sizeof(h32));
                target->hostid = h32;
            }
            target->host_mode = MB_JAIL_SYS_NEW;
        } else if (strcmp(k, "host") == 0) {
            int32_t v = 1;
            enum mb_jail_sys m = MB_JAIL_SYS_NEW;
            if (kvs[i].len == 0U || (kv_get_int(&kvs[i], &v) && mb_jail_parse_sys_mode(v, &m))) {
                target->host_mode = m;
            } else {
                apply_err = MB_EINVAL;
            }
        } else if (strcmp(k, "vnet") == 0) {
            /* Already handled on create; updating vnet on an existing jail is ignored if same. */
        } else if (strcmp(k, "ip4") == 0) {
            int32_t v = 1;
            enum mb_jail_sys m = MB_JAIL_SYS_NEW;
            if (kvs[i].len == 0U || (kv_get_int(&kvs[i], &v) && mb_jail_parse_sys_mode(v, &m))) {
                target->ip4_mode = m;
                if (m == MB_JAIL_SYS_DISABLE) {
                    target->ip4_count = 0U;
                }
            } else {
                apply_err = MB_EINVAL;
            }
        } else if (strcmp(k, "ip4.addr") == 0) {
            if ((kvs[i].len % 4U) != 0U) {
                apply_err = MB_EINVAL;
            } else {
                size_t cnt = kvs[i].len / 4U;
                if (cnt > MB_JAIL_MAX_IP4) {
                    cnt = MB_JAIL_MAX_IP4;
                }
                target->ip4_count = (uint32_t)cnt;
                if (cnt > 0U && kvs[i].val != nullptr) {
                    memcpy(target->ip4_addrs, kvs[i].val, cnt * 4U);
                    target->ip4_mode = MB_JAIL_SYS_NEW;
                }
            }
        } else if (strcmp(k, "ip4.saddrsel") == 0 || strcmp(k, "ip4.nosaddrsel") == 0) {
            bool bv = true;
            (void)kv_get_bool(&kvs[i], &bv);
            target->ip4_saddrsel = (strcmp(k, "ip4.nosaddrsel") == 0) ? !bv : bv;
        } else if (strcmp(k, "ip6") == 0) {
            int32_t v = 1;
            enum mb_jail_sys m = MB_JAIL_SYS_NEW;
            if (kvs[i].len == 0U || (kv_get_int(&kvs[i], &v) && mb_jail_parse_sys_mode(v, &m))) {
                target->ip6_mode = m;
                if (m == MB_JAIL_SYS_DISABLE) {
                    target->ip6_count = 0U;
                }
            } else {
                apply_err = MB_EINVAL;
            }
        } else if (strcmp(k, "ip6.addr") == 0) {
            if ((kvs[i].len % 16U) != 0U) {
                apply_err = MB_EINVAL;
            } else {
                size_t cnt = kvs[i].len / 16U;
                if (cnt > MB_JAIL_MAX_IP6) {
                    cnt = MB_JAIL_MAX_IP6;
                }
                target->ip6_count = (uint32_t)cnt;
                if (cnt > 0U && kvs[i].val != nullptr) {
                    memcpy(target->ip6_addrs, kvs[i].val, cnt * 16U);
                    target->ip6_mode = MB_JAIL_SYS_NEW;
                }
            }
        } else if (strcmp(k, "ip6.saddrsel") == 0 || strcmp(k, "ip6.nosaddrsel") == 0) {
            bool bv = true;
            (void)kv_get_bool(&kvs[i], &bv);
            target->ip6_saddrsel = (strcmp(k, "ip6.nosaddrsel") == 0) ? !bv : bv;
        } else if (strcmp(k, "children.max") == 0) {
            int32_t v = 0;
            if (kv_get_int(&kvs[i], &v) && v >= 0) {
                uint32_t cap = (par_max_ch > 0U) ? (par_max_ch - 1U) : 0U;
                target->children_max = ((uint32_t)v <= cap) ? (uint32_t)v : cap;
            } else {
                apply_err = MB_EINVAL;
            }
        } else if (strcmp(k, "securelevel") == 0) {
            int32_t v = 0;
            if (kv_get_int(&kvs[i], &v)) {
                target->securelevel = v;
            }
        } else if (strcmp(k, "devfs_ruleset") == 0) {
            int32_t v = 0;
            if (kv_get_int(&kvs[i], &v)) {
                target->devfs_ruleset = v;
            }
        } else if (strcmp(k, "enforce_statfs") == 0) {
            int32_t v = 0;
            if (kv_get_int(&kvs[i], &v)) {
                target->enforce_statfs = v;
            }
        } else if (strcmp(k, "osreldate") == 0) {
            int32_t v = 0;
            if (kv_get_int(&kvs[i], &v) && v > 0) {
                target->osreldate = v;
            }
        } else if (strcmp(k, "osrelease") == 0) {
            (void)kv_get_str(&kvs[i], target->osrelease, sizeof(target->osrelease));
        } else {
            uint64_t bit = 0ULL;
            bool neg = false;
            if (mb_jail_parse_allow_name(k, &bit, &neg)) {
                bool bv = true;
                (void)kv_get_bool(&kvs[i], &bv);
                if (neg) {
                    bv = !bv;
                }
                if (bv) {
                    target->allow_flags |= (bit & par_allow);
                } else {
                    target->allow_flags &= ~bit;
                }
            }
        }
    }

    uint32_t final_jid = target->jid;
    /* Drop temporary creation hold once persist/attach/desc take ownership (or fail if none). */
    bool need_uref = created && !target->persist && ((flags & (MB_JAIL_ATTACH | MB_JAIL_OWN_DESC)) == 0U);
    prison_cleanup_t cl = {};
    if (mb_is_err(apply_err) || need_uref) {
        if (mb_is_ok(apply_err) && need_uref) {
            apply_err = MB_EINVAL;
            set_errmsg(errmsg, errmsg_cap, "jail must have persist, JAIL_ATTACH, or JAIL_OWN_DESC");
        }
        if (created) {
            target->persist = false;
            target->pr_uref = 0U;
            target->pr_ref = 1U;
            prison_deref_locked(target, false, &cl);
            created = false;
        }
    }
    mb_spin_unlock(&g_jail_spin);

    if (drop_old_vnet != nullptr) {
        mb_netstack_release(drop_old_vnet);
    }
    if (path_vp != nullptr) {
        mb_vnode_release(path_vp);
    }
    prison_cleanup_finish(&cl);
    mb_sleeplock_unlock(&g_jail_lock);
    mb_cred_release(cred);

    if (mb_is_err(apply_err)) {
        return apply_err;
    }

    mb_errno_t post_err = MB_OK;
    if ((flags & (MB_JAIL_GET_DESC | MB_JAIL_OWN_DESC)) != 0U && has_desc_kv &&
        kvs[desc_kv_idx].val != nullptr && kvs[desc_kv_idx].len >= sizeof(int32_t)) {
        int new_fd = -1;
        post_err = jail_install_desc_fd(p, final_jid, (flags & MB_JAIL_OWN_DESC) != 0U, &new_fd);
        if (mb_is_ok(post_err)) {
            int32_t fd32 = (int32_t)new_fd;
            memcpy(kvs[desc_kv_idx].val, &fd32, sizeof(fd32));
            kvs[desc_kv_idx].writable = true;
        }
    }

    if (mb_is_ok(post_err) && (flags & MB_JAIL_ATTACH) != 0U) {
        post_err = mb_jail_attach(p, final_jid, ctx);
    }

    /* Release the temporary creation pr_ref now that persist/desc/attach hold real refs. */
    if (created) {
        prison_cleanup_t drop_cl = {};
        mb_spin_lock(&g_jail_spin);
        mb_prison_t *pr_drop = prison_find_by_jid_locked(final_jid, true);
        if (pr_drop != nullptr) {
            prison_deref_locked(pr_drop, false, &drop_cl);
        }
        mb_spin_unlock(&g_jail_spin);
        prison_cleanup_finish(&drop_cl);
    }

    if (mb_is_err(post_err)) {
        return post_err;
    }

    *out_jid = (int32_t)final_jid;
    return MB_OK;
}

mb_errno_t mb_jail_get(mb_proc_t *MB_NONNULL p, mb_jail_kv_t *MB_NULLABLE kvs, size_t nkv,
                       uint32_t flags, int32_t *MB_NONNULL out_jid, char *MB_NULLABLE errmsg,
                       size_t errmsg_cap, mb_sleepable_t *MB_NONNULL ctx)
    MB_REQUIRES(ctx) MB_REQUIRES(!&g_jail_lock) MB_REQUIRES(!&g_jail_spin) {
    if (!g_jail_ready) {
        return MB_ENOSYS;
    }
    mb_cred_t *cred = mb_proc_get_cred(p);
    uint32_t viewer_jid = cred->jail_id;
    bool allow_dying = (flags & MB_JAIL_DYING) != 0U;

    bool has_jid = false, has_lastjid = false, has_name = false, has_desc = false;
    int32_t key_jid = 0, key_lastjid = -1, key_desc_fd = -1;
    size_t desc_idx = 0U;
    char key_name[MB_JAIL_NAME_MAX] = {};

    for (size_t i = 0U; i < nkv; i++) {
        if (strcmp(kvs[i].name, "jid") == 0 && kv_get_int(&kvs[i], &key_jid) && key_jid > 0) {
            has_jid = true;
        } else if (strcmp(kvs[i].name, "lastjid") == 0 && kv_get_int(&kvs[i], &key_lastjid)) {
            has_lastjid = true;
        } else if (strcmp(kvs[i].name, "name") == 0) {
            (void)kv_get_str(&kvs[i], key_name, sizeof(key_name));
            if (key_name[0] != '\0') {
                has_name = true;
            }
        } else if (strcmp(kvs[i].name, "desc") == 0) {
            has_desc = true;
            desc_idx = i;
            (void)kv_get_int(&kvs[i], &key_desc_fd);
        }
    }

    if ((flags & MB_JAIL_AT_DESC) != 0U && has_desc && key_desc_fd >= 0) {
        mb_errno_t derr = jail_resolve_desc_fd(p, key_desc_fd, &viewer_jid);
        if (mb_is_err(derr)) {
            mb_cred_release(cred);
            return derr;
        }
    }

    mb_sleeplock_lock(&g_jail_lock, ctx);
    mb_spin_lock(&g_jail_spin);
    const mb_prison_t *viewer = prison_find_by_jid_locked(viewer_jid, true);
    const mb_prison_t *found = nullptr;

    if ((flags & MB_JAIL_USE_DESC) != 0U && has_desc && key_desc_fd >= 0) {
        mb_spin_unlock(&g_jail_spin);
        uint32_t djid = 0U;
        mb_errno_t derr = jail_resolve_desc_fd(p, key_desc_fd, &djid);
        mb_spin_lock(&g_jail_spin);
        if (mb_is_ok(derr)) {
            found = prison_find_by_jid_locked(djid, allow_dying);
        }
    } else if (has_jid) {
        found = prison_find_by_jid_locked((uint32_t)key_jid, allow_dying);
        if (found != nullptr && !prison_is_descendant_locked(viewer_jid, found->jid)) {
            found = nullptr;
        }
    } else if (has_name) {
        found = prison_find_by_name_locked(viewer_jid, key_name, allow_dying);
    } else if (has_lastjid) {
        uint32_t best_jid = UINT32_MAX;
        for (size_t i = 1U; i < JAIL_MAX_PRISONS; i++) {
            const mb_prison_t *pr = &g_prisons[i];
            if (!pr->used) {
                continue;
            }
            if (pr->state != MB_PRISON_ALIVE && !(allow_dying && pr->state == MB_PRISON_DYING)) {
                continue;
            }
            if ((int32_t)pr->jid <= key_lastjid || pr->jid >= best_jid) {
                continue;
            }
            if (prison_is_descendant_locked(viewer_jid, pr->jid)) {
                best_jid = pr->jid;
                found = pr;
            }
        }
    }

    if (found == nullptr || viewer == nullptr) {
        mb_spin_unlock(&g_jail_spin);
        mb_sleeplock_unlock(&g_jail_lock);
        set_errmsg(errmsg, errmsg_cap, "jail not found");
        mb_cred_release(cred);
        return MB_ENOENT;
    }

    /* Populate every requested output parameter buffer. */
    const mb_prison_t *ho = prison_host_owner_locked(found->jid);
    uint32_t found_jid = found->jid;
    for (size_t i = 0U; i < nkv; i++) {
        const char *k = kvs[i].name;
        if (kvs[i].val == nullptr || kvs[i].len == 0U || strcmp(k, "lastjid") == 0 ||
            strcmp(k, "errmsg") == 0 || strcmp(k, "desc") == 0) {
            continue;
        }
        int32_t iv = 0;
        bool is_int = false;
        const char *sv = nullptr;

        if (strcmp(k, "jid") == 0) {
            iv = (int32_t)found->jid;
            is_int = true;
        } else if (strcmp(k, "parent") == 0) {
            iv = (int32_t)found->parent_jid;
            is_int = true;
        } else if (strcmp(k, "name") == 0) {
            sv = prison_rel_name(viewer, found);
        } else if (strcmp(k, "path") == 0) {
            sv = found->path;
        } else if (strcmp(k, "persist") == 0) {
            iv = found->persist ? 1 : 0;
            is_int = true;
        } else if (strcmp(k, "dying") == 0) {
            iv = (found->state == MB_PRISON_DYING) ? 1 : 0;
            is_int = true;
        } else if (strcmp(k, "securelevel") == 0) {
            iv = found->securelevel;
            is_int = true;
        } else if (strcmp(k, "devfs_ruleset") == 0) {
            iv = found->devfs_ruleset;
            is_int = true;
        } else if (strcmp(k, "enforce_statfs") == 0) {
            iv = found->enforce_statfs;
            is_int = true;
        } else if (strcmp(k, "children.cur") == 0) {
            iv = (int32_t)found->children_cur;
            is_int = true;
        } else if (strcmp(k, "children.max") == 0) {
            iv = (int32_t)found->children_max;
            is_int = true;
        } else if (strcmp(k, "cpuset.id") == 0) {
            iv = (int32_t)found->cpuset_id;
            is_int = true;
        } else if (strcmp(k, "osreldate") == 0) {
            iv = found->osreldate;
            is_int = true;
        } else if (strcmp(k, "osrelease") == 0) {
            sv = found->osrelease;
        } else if (strcmp(k, "host") == 0) {
            iv = (int32_t)found->host_mode;
            is_int = true;
        } else if (strcmp(k, "host.hostname") == 0) {
            sv = ho->hostname;
        } else if (strcmp(k, "host.domainname") == 0) {
            sv = ho->domainname;
        } else if (strcmp(k, "host.hostuuid") == 0) {
            sv = ho->hostuuid;
        } else if (strcmp(k, "host.hostid") == 0) {
            if (kvs[i].len >= sizeof(uint64_t)) {
                memcpy(kvs[i].val, &ho->hostid, sizeof(uint64_t));
                kvs[i].writable = true;
            }
        } else if (strcmp(k, "vnet") == 0) {
            iv = (int32_t)found->vnet_mode;
            is_int = true;
        } else if (strcmp(k, "ip4") == 0) {
            iv = (int32_t)found->ip4_mode;
            is_int = true;
        } else if (strcmp(k, "ip4.addr") == 0) {
            memset(kvs[i].val, 0, kvs[i].len);
            size_t avail = found->ip4_count * 4U;
            size_t n = (avail < kvs[i].len) ? avail : kvs[i].len;
            if (n > 0U) {
                memcpy(kvs[i].val, found->ip4_addrs, n);
            }
            kvs[i].writable = true;
        } else if (strcmp(k, "ip4.saddrsel") == 0) {
            iv = found->ip4_saddrsel ? 1 : 0;
            is_int = true;
        } else if (strcmp(k, "ip6") == 0) {
            iv = (int32_t)found->ip6_mode;
            is_int = true;
        } else if (strcmp(k, "ip6.addr") == 0) {
            memset(kvs[i].val, 0, kvs[i].len);
            size_t avail = found->ip6_count * 16U;
            size_t n = (avail < kvs[i].len) ? avail : kvs[i].len;
            if (n > 0U) {
                memcpy(kvs[i].val, found->ip6_addrs, n);
            }
            kvs[i].writable = true;
        } else if (strcmp(k, "ip6.saddrsel") == 0) {
            iv = found->ip6_saddrsel ? 1 : 0;
            is_int = true;
        } else {
            uint64_t bit = 0ULL;
            bool neg = false;
            if (mb_jail_parse_allow_name(k, &bit, &neg)) {
                bool set = (found->allow_flags & bit) != 0ULL;
                iv = (neg ? !set : set) ? 1 : 0;
                is_int = true;
            }
        }

        if (is_int && kvs[i].len >= sizeof(int32_t)) {
            memcpy(kvs[i].val, &iv, sizeof(int32_t));
            kvs[i].writable = true;
        } else if (sv != nullptr) {
            memset(kvs[i].val, 0, kvs[i].len);
            size_t sl = strnlen(sv, kvs[i].len - 1U);
            memcpy(kvs[i].val, sv, sl);
            ((char *)kvs[i].val)[sl] = '\0';
            kvs[i].writable = true;
        }
    }
    mb_spin_unlock(&g_jail_spin);
    mb_sleeplock_unlock(&g_jail_lock);
    mb_cred_release(cred);

    if ((flags & (MB_JAIL_GET_DESC | MB_JAIL_OWN_DESC)) != 0U && has_desc &&
        kvs[desc_idx].val != nullptr && kvs[desc_idx].len >= sizeof(int32_t)) {
        int new_fd = -1;
        mb_errno_t derr =
            jail_install_desc_fd(p, found_jid, (flags & MB_JAIL_OWN_DESC) != 0U, &new_fd);
        if (mb_is_err(derr)) {
            return derr;
        }
        int32_t fd32 = (int32_t)new_fd;
        memcpy(kvs[desc_idx].val, &fd32, sizeof(fd32));
        kvs[desc_idx].writable = true;
    }

    *out_jid = (int32_t)found_jid;
    return MB_OK;
}
