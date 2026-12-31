/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026, James R Kane */
/*
 * Layer 3 Dynamic, Lease-Backed Sysctl Node Registry.
 * Supports arbitrary OID prefixes (for subtrees such as security.jail.param.*
 * and kern.features.*), custom FreeBSD format strings, and lease-guarded
 * teardown for built-in services, drivers, and loadable .ko modules.
 * Zero raw-boundary lines.
 */

#include <core/sysctl.h>
#include <mb/sync.h>

constexpr size_t MB_SYSCTL_MAX_NODES = 384U;

typedef struct {
    bool used;
    bool removing;
    bool is_node;
    uint32_t id;
    int32_t oid[MB_SYSCTL_OID_MAX];
    uint32_t oid_len;
    uint32_t kind;
    uint32_t flags;
    uint32_t in_flight;
    char name[MB_SYSCTL_NAME_MAX];
    char descr[MB_SYSCTL_DESCR_MAX];
    char fmt[MB_SYSCTL_FMT_MAX];
    mb_sysctl_handler_t MB_NULLABLE handler;
    void *MB_NULLABLE opaque;
    uint32_t arg;
    mb_lease_t *MB_NULLABLE lease;
} sysctl_dyn_node_t;

/* Pure leaf spinlock (never held across handler callbacks or yields). */
static mb_spinlock_t g_sysctl_lock = MB_SPINLOCK_INIT_RANK(MB_RANK_POWER);
static sysctl_dyn_node_t g_dyn_nodes[MB_SYSCTL_MAX_NODES] MB_GUARDED_BY(g_sysctl_lock);
static uint32_t g_next_id MB_GUARDED_BY(g_sysctl_lock) = 1U;
static int32_t g_next_leaf MB_GUARDED_BY(g_sysctl_lock) = MB_SYSCTL_DYN_OID_BASE;
static int32_t g_next_sub_leaf MB_GUARDED_BY(g_sysctl_lock) = 1;

static const char *MB_NONNULL sysctl_fmt_for_type(enum mb_sysctl_type type) {
    switch (type) {
    case MB_SYSCTL_NODE:
        return "N";
    case MB_SYSCTL_INT:
        return "I";
    case MB_SYSCTL_STRING:
        return "A";
    case MB_SYSCTL_OPAQUE:
        return "S";
    case MB_SYSCTL_UINT:
        return "IU";
    case MB_SYSCTL_ULONG:
        return "LU";
    case MB_SYSCTL_U64:
        return "QU";
    }
    return "A";
}

static int dyn_oid_cmp(const int32_t *MB_NONNULL a, uint32_t alen, const int32_t *MB_NONNULL b,
                       uint32_t blen) {
    uint32_t n = (alen < blen) ? alen : blen;
    for (uint32_t i = 0U; i < n; i++) {
        if (a[i] < b[i]) {
            return -1;
        }
        if (a[i] > b[i]) {
            return 1;
        }
    }
    if (alen < blen) {
        return -1;
    }
    if (alen > blen) {
        return 1;
    }
    return 0;
}

static bool dyn_oid_eq(const int32_t *MB_NONNULL a, uint32_t alen, const int32_t *MB_NONNULL b,
                       uint32_t blen) {
    return (alen == blen) && (dyn_oid_cmp(a, alen, b, blen) == 0);
}

static void fill_info(const sysctl_dyn_node_t *MB_NONNULL n, mb_sysctl_info_t *MB_NONNULL out) {
    memset(out, 0, sizeof(*out));
    for (uint32_t i = 0U; i < n->oid_len && i < MB_SYSCTL_OID_MAX; i++) {
        out->oid[i] = n->oid[i];
    }
    out->oid_len = n->oid_len;
    out->kind = n->kind;
    memcpy(out->name, n->name, sizeof(out->name));
    memcpy(out->descr, n->descr, sizeof(out->descr));
    memcpy(out->fmt, n->fmt, sizeof(out->fmt));
}

mb_errno_t mb_sysctl_register(const mb_sysctl_desc_t *MB_NONNULL desc,
                              uint32_t *MB_NULLABLE out_id) MB_REQUIRES(!&g_sysctl_lock) {
    if (desc->name[0] == '\0') {
        return MB_EINVAL;
    }
    size_t nlen = strnlen(desc->name, MB_SYSCTL_NAME_MAX);
    if (nlen >= MB_SYSCTL_NAME_MAX) {
        return MB_ENAMETOOLONG;
    }
    if (desc->fixed_oid_len > MB_SYSCTL_OID_MAX) {
        return MB_EINVAL;
    }
    if (desc->type != MB_SYSCTL_NODE && desc->handler == nullptr) {
        return MB_EINVAL;
    }

    size_t dlen = strnlen(desc->descr, MB_SYSCTL_DESCR_MAX - 1U);
    const char *fmt =
        (desc->fmt != nullptr && desc->fmt[0] != '\0') ? desc->fmt : sysctl_fmt_for_type(desc->type);
    size_t flen = strnlen(fmt, MB_SYSCTL_FMT_MAX - 1U);

    mb_spin_lock(&g_sysctl_lock);
    size_t free_slot = MB_SYSCTL_MAX_NODES;
    for (size_t i = 0U; i < MB_SYSCTL_MAX_NODES; i++) {
        if (g_dyn_nodes[i].used) {
            if (!g_dyn_nodes[i].removing && strcmp(g_dyn_nodes[i].name, desc->name) == 0) {
                mb_spin_unlock(&g_sysctl_lock);
                return MB_EEXIST;
            }
        } else if (free_slot == MB_SYSCTL_MAX_NODES) {
            free_slot = i;
        }
    }
    if (free_slot == MB_SYSCTL_MAX_NODES) {
        mb_spin_unlock(&g_sysctl_lock);
        return MB_ENOSPC;
    }

    uint32_t id = g_next_id++;
    if (id == 0U) {
        id = g_next_id++;
    }

    sysctl_dyn_node_t *n = &g_dyn_nodes[free_slot];
    memset(n, 0, sizeof(*n));
    n->used = true;
    n->removing = false;
    n->is_node = (desc->type == MB_SYSCTL_NODE);
    n->id = id;
    if (desc->fixed_oid_len == 0U) {
        n->oid[0] = MB_SYSCTL_DYN_ROOT;
        n->oid[1] = g_next_leaf++;
        n->oid_len = 2U;
    } else if (n->is_node || desc->fixed_oid_len == MB_SYSCTL_OID_MAX) {
        for (uint32_t i = 0U; i < desc->fixed_oid_len; i++) {
            n->oid[i] = desc->fixed_oid[i];
        }
        n->oid_len = desc->fixed_oid_len;
    } else {
        for (uint32_t i = 0U; i < desc->fixed_oid_len; i++) {
            n->oid[i] = desc->fixed_oid[i];
        }
        n->oid[desc->fixed_oid_len] = g_next_sub_leaf++;
        n->oid_len = desc->fixed_oid_len + 1U;
    }
    n->flags = desc->flags;
    n->kind = (uint32_t)desc->type | desc->flags;
    n->handler = desc->handler;
    n->opaque = desc->opaque;
    n->arg = desc->arg;
    n->lease = desc->lease;
    memcpy(n->name, desc->name, nlen + 1U);
    memcpy(n->descr, desc->descr, dlen);
    n->descr[dlen] = '\0';
    memcpy(n->fmt, fmt, flen);
    n->fmt[flen] = '\0';
    mb_spin_unlock(&g_sysctl_lock);

    if (out_id != nullptr) {
        *out_id = id;
    }
    return MB_OK;
}

void mb_sysctl_unregister(uint32_t id) MB_REQUIRES(!&g_sysctl_lock) {
    if (id == 0U) {
        return;
    }
    for (;;) {
        bool waiting = false;
        mb_spin_lock(&g_sysctl_lock);
        for (size_t i = 0U; i < MB_SYSCTL_MAX_NODES; i++) {
            if (g_dyn_nodes[i].used && g_dyn_nodes[i].id == id) {
                g_dyn_nodes[i].removing = true;
                if (g_dyn_nodes[i].in_flight > 0U) {
                    waiting = true;
                } else {
                    memset(&g_dyn_nodes[i], 0, sizeof(g_dyn_nodes[i]));
                }
                break;
            }
        }
        mb_spin_unlock(&g_sysctl_lock);
        if (!waiting) {
            return;
        }
        mb_yield();
    }
}

void mb_sysctl_unregister_owner(const void *MB_NONNULL owner) MB_REQUIRES(!&g_sysctl_lock) {
    for (;;) {
        bool waiting = false;
        mb_spin_lock(&g_sysctl_lock);
        for (size_t i = 0U; i < MB_SYSCTL_MAX_NODES; i++) {
            if (g_dyn_nodes[i].used && g_dyn_nodes[i].opaque == owner) {
                g_dyn_nodes[i].removing = true;
                if (g_dyn_nodes[i].in_flight > 0U) {
                    waiting = true;
                } else {
                    memset(&g_dyn_nodes[i], 0, sizeof(g_dyn_nodes[i]));
                }
            }
        }
        mb_spin_unlock(&g_sysctl_lock);
        if (!waiting) {
            return;
        }
        mb_yield();
    }
}

bool mb_sysctl_find_by_name(const char *MB_NONNULL name, mb_sysctl_info_t *MB_NONNULL out)
    MB_REQUIRES(!&g_sysctl_lock) {
    bool found = false;
    mb_spin_lock(&g_sysctl_lock);
    for (size_t i = 0U; i < MB_SYSCTL_MAX_NODES; i++) {
        if (g_dyn_nodes[i].used && !g_dyn_nodes[i].removing &&
            strcmp(g_dyn_nodes[i].name, name) == 0) {
            fill_info(&g_dyn_nodes[i], out);
            found = true;
            break;
        }
    }
    mb_spin_unlock(&g_sysctl_lock);
    return found;
}

bool mb_sysctl_find_by_oid(const int32_t *MB_NONNULL oid, uint32_t oid_len,
                           mb_sysctl_info_t *MB_NONNULL out) MB_REQUIRES(!&g_sysctl_lock) {
    if (oid_len == 0U || oid_len > MB_SYSCTL_OID_MAX) {
        return false;
    }
    bool found = false;
    mb_spin_lock(&g_sysctl_lock);
    for (size_t i = 0U; i < MB_SYSCTL_MAX_NODES; i++) {
        if (g_dyn_nodes[i].used && !g_dyn_nodes[i].removing &&
            dyn_oid_eq(g_dyn_nodes[i].oid, g_dyn_nodes[i].oid_len, oid, oid_len)) {
            fill_info(&g_dyn_nodes[i], out);
            found = true;
            break;
        }
    }
    mb_spin_unlock(&g_sysctl_lock);
    return found;
}

bool mb_sysctl_find_next(const int32_t *MB_NULLABLE cur, uint32_t cur_len, bool noskip,
                         mb_sysctl_info_t *MB_NONNULL out) MB_REQUIRES(!&g_sysctl_lock) {
    bool found = false;
    int32_t best_oid[MB_SYSCTL_OID_MAX] = {};
    uint32_t best_len = 0U;
    size_t best_idx = MB_SYSCTL_MAX_NODES;

    mb_spin_lock(&g_sysctl_lock);
    for (size_t i = 0U; i < MB_SYSCTL_MAX_NODES; i++) {
        const sysctl_dyn_node_t *n = &g_dyn_nodes[i];
        if (!n->used || n->removing || n->is_node) {
            continue;
        }
        if (!noskip && (n->flags & MB_SYSCTL_SKIP) != 0U) {
            continue;
        }
        if (cur != nullptr && cur_len > 0U &&
            dyn_oid_cmp(n->oid, n->oid_len, cur, cur_len) <= 0) {
            continue;
        }
        if (!found || dyn_oid_cmp(n->oid, n->oid_len, best_oid, best_len) < 0) {
            found = true;
            for (uint32_t k = 0U; k < n->oid_len; k++) {
                best_oid[k] = n->oid[k];
            }
            best_len = n->oid_len;
            best_idx = i;
        }
    }
    if (found) {
        fill_info(&g_dyn_nodes[best_idx], out);
    }
    mb_spin_unlock(&g_sysctl_lock);
    return found;
}

mb_errno_t mb_sysctl_invoke_oid(const int32_t *MB_NONNULL oid, uint32_t oid_len,
                                mb_sysctl_req_t *MB_NONNULL req, mb_sleepable_t *MB_NONNULL ctx)
    MB_REQUIRES(!&g_sysctl_lock) MB_REQUIRES(ctx) {
    if (oid_len == 0U || oid_len > MB_SYSCTL_OID_MAX) {
        return MB_ENOENT;
    }

    mb_sysctl_handler_t handler = nullptr;
    void *opaque = nullptr;
    uint32_t arg = 0U;
    uint32_t flags = 0U;
    mb_lease_t *lease = nullptr;
    size_t slot = MB_SYSCTL_MAX_NODES;

    mb_spin_lock(&g_sysctl_lock);
    for (size_t i = 0U; i < MB_SYSCTL_MAX_NODES; i++) {
        if (g_dyn_nodes[i].used && !g_dyn_nodes[i].removing && !g_dyn_nodes[i].is_node &&
            dyn_oid_eq(g_dyn_nodes[i].oid, g_dyn_nodes[i].oid_len, oid, oid_len)) {
            g_dyn_nodes[i].in_flight++;
            handler = g_dyn_nodes[i].handler;
            opaque = g_dyn_nodes[i].opaque;
            arg = g_dyn_nodes[i].arg;
            flags = g_dyn_nodes[i].flags;
            lease = g_dyn_nodes[i].lease;
            slot = i;
            break;
        }
    }
    mb_spin_unlock(&g_sysctl_lock);

    if (slot == MB_SYSCTL_MAX_NODES || handler == nullptr) {
        return MB_ENOENT;
    }

    mb_errno_t err = MB_OK;
    if (req->has_write && (flags & MB_SYSCTL_WR) == 0U) {
        err = MB_EPERM;
    } else if (lease != nullptr) {
        err = mb_lease_enter(lease);
        if (mb_is_ok(err)) {
            err = handler(opaque, arg, req, ctx);
            mb_lease_leave(lease);
        }
    } else {
        err = handler(opaque, arg, req, ctx);
    }

    mb_spin_lock(&g_sysctl_lock);
    if (g_dyn_nodes[slot].in_flight > 0U) {
        g_dyn_nodes[slot].in_flight--;
    }
    mb_spin_unlock(&g_sysctl_lock);
    return err;
}
