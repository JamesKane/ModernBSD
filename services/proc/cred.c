/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026, James R Kane */
/*
 * Immutable refcounted process credentials (mb_cred_t). Zero raw-boundary lines.
 */

#include <core/mem.h>
#include <mb/mem.h>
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
    memcpy(c->login, "root", 5U);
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
