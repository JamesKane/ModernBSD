/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026, James R Kane */
/*
 * Immutable refcounted process credentials (mb_cred_t) and single-entry
 * structural authorization (mb_authorize) (docs/lld/authorization.md).
 * Zero raw-boundary lines.
 */

#include <core/mem.h>
#include <mb/mem.h>
#include <services/jail.h>
#include <services/proc.h>

mb_cred_t *MB_NULLABLE mb_cred_create_root(void) {
    mb_cred_t *c = (mb_cred_t *)mb_kmalloc(sizeof(*c), alignof(mb_cred_t));
    if (c == nullptr) {
        return nullptr;
    }
    memset(c, 0, sizeof(*c));
    mb_ref_init(&c->refs, 1U);
    c->ngroups = 1U;
    c->groups[0] = 0U;
    c->jail_id = 0U;
    c->issetugid = false;
    memcpy(c->login, "root", 5U);
    memcpy(c->loginclass, "default", 8U);
    mb_audit_init_cred_default(&c->audit);
    mb_mac_label_init_default(&c->mac);
    return c;
}

mb_cred_t *MB_NULLABLE mb_cred_clone(const mb_cred_t *MB_NONNULL src) {
    mb_cred_t *c = (mb_cred_t *)mb_kmalloc(sizeof(*c), alignof(mb_cred_t));
    if (c == nullptr) {
        return nullptr;
    }
    memcpy(c, src, sizeof(*c));
    mb_ref_init(&c->refs, 1U);
    return c;
}

void mb_cred_retain(mb_cred_t *MB_NONNULL c) {
    mb_ref_acquire(&c->refs);
}

void mb_cred_release(mb_cred_t *MB_NONNULL c) {
    if (!mb_ref_release(&c->refs)) {
        return;
    }
    mb_kfree(c, sizeof(*c), alignof(mb_cred_t));
}

mb_errno_t mb_authorize(enum mb_priv_action action, const mb_cred_t *MB_NONNULL cred,
                        uint32_t target_uid, mb_auth_token_t *MB_NONNULL out_tok) {
    memset(out_tok, 0, sizeof(*out_tok));
    if (action == MB_PRIV_NONE) {
        out_tok->magic = MB_AUTH_MAGIC;
        out_tok->action = action;
        out_tok->actor_euid = cred->euid;
        return MB_OK;
    }

    bool allowed = false;
    if (cred->euid == 0U) {
        allowed = (cred->jail_id == 0U) || mb_jail_check_priv(cred->jail_id, action);
    } else if (action == MB_PRIV_PROC_SIGNAL || action == MB_PRIV_PROC_DEBUG) {
        allowed = (cred->uid == target_uid || cred->euid == target_uid);
    }

    if (!allowed) {
        return MB_EPERM;
    }
    out_tok->magic = MB_AUTH_MAGIC;
    out_tok->action = action;
    out_tok->actor_euid = cred->euid;
    return MB_OK;
}
