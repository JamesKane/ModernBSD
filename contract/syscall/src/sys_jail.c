/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026, James R Kane */
/*
 * Layer 6 FreeBSD 16.0 Jail Syscalls:
 *   338 jail, 436 jail_attach, 506 jail_get, 507 jail_set, 508 jail_remove,
 *   597 jail_attach_jd, 598 jail_remove_jd.
 * Zero raw-boundary lines.
 */

#include "syscall_priv.h"
#include <core/mem.h>
#include <mb/mem.h>
#include <netinet/in.h>
#include <services/jail.h>
#include <sys/jail.h>

constexpr size_t JAIL_MAX_IOV_PAIRS = 64U;
constexpr size_t JAIL_MAX_VAL_LEN = 4096U;

typedef struct {
    mb_jail_kv_t kvs[JAIL_MAX_IOV_PAIRS];
    struct iovec u_iov[JAIL_MAX_IOV_PAIRS * 2U];
    char errmsg[256];
} jail_iov_work_t;

static void jail_iov_work_free(jail_iov_work_t *MB_NONNULL w, size_t npairs) {
    for (size_t i = 0U; i < npairs; i++) {
        if (w->kvs[i].val != nullptr && w->kvs[i].len > 0U) {
            mb_kfree(w->kvs[i].val, w->kvs[i].len, 8U);
            w->kvs[i].val = nullptr;
        }
    }
    mb_kfree(w, sizeof(*w), alignof(jail_iov_work_t));
}

static mb_errno_t jail_handle_iov(mb_proc_t *MB_NONNULL p, uint64_t iovp_ua, uint32_t iovcnt,
                                  uint32_t flags, bool is_set, int32_t *MB_NONNULL out_jid,
                                  mb_sleepable_t *MB_NONNULL ctx) MB_REQUIRES(ctx) {
    if ((iovcnt & 1U) != 0U || iovcnt > JAIL_MAX_IOV_PAIRS * 2U) {
        return MB_EINVAL;
    }
    size_t npairs = (size_t)(iovcnt / 2U);
    if (npairs == 0U && !is_set) {
        return MB_EINVAL;
    }

    jail_iov_work_t *w =
        (jail_iov_work_t *)mb_kmalloc(sizeof(jail_iov_work_t), alignof(jail_iov_work_t));
    if (w == nullptr) {
        return MB_ENOMEM;
    }
    memset(w, 0, sizeof(*w));

    mb_errno_t err = MB_OK;
    if (iovcnt > 0U) {
        if (iovp_ua == 0ULL) {
            mb_kfree(w, sizeof(*w), alignof(jail_iov_work_t));
            return MB_EFAULT;
        }
        err = arch_copyin(iovp_ua, w->u_iov, (size_t)iovcnt * sizeof(struct iovec));
        if (mb_is_err(err)) {
            mb_kfree(w, sizeof(*w), alignof(jail_iov_work_t));
            return err;
        }
    }

    int errmsg_idx = -1;
    for (size_t i = 0U; i < npairs; i++) {
        const struct iovec *niov = &w->u_iov[i * 2U];
        const struct iovec *viov = &w->u_iov[i * 2U + 1U];
        if (niov->iov_base == nullptr || niov->iov_len == 0U || niov->iov_len > 64U) {
            jail_iov_work_free(w, npairs);
            return MB_EINVAL;
        }
        size_t ncopy = (niov->iov_len < sizeof(w->kvs[i].name)) ? niov->iov_len
                                                                : (sizeof(w->kvs[i].name) - 1U);
        err = arch_copyin((uint64_t)(uintptr_t)niov->iov_base, w->kvs[i].name, ncopy);
        if (mb_is_err(err)) {
            jail_iov_work_free(w, npairs);
            return err;
        }
        w->kvs[i].name[ncopy] = '\0';

        if (strcmp(w->kvs[i].name, "errmsg") == 0) {
            errmsg_idx = (int)i;
            continue;
        }

        if (viov->iov_len > JAIL_MAX_VAL_LEN) {
            jail_iov_work_free(w, npairs);
            return MB_EINVAL;
        }
        if (viov->iov_len > 0U && viov->iov_base != nullptr) {
            void *kb = mb_kmalloc(viov->iov_len, 8U);
            if (kb == nullptr) {
                jail_iov_work_free(w, npairs);
                return MB_ENOMEM;
            }
            err = arch_copyin((uint64_t)(uintptr_t)viov->iov_base, kb, viov->iov_len);
            if (mb_is_err(err)) {
                mb_kfree(kb, viov->iov_len, 8U);
                jail_iov_work_free(w, npairs);
                return err;
            }
            w->kvs[i].val = kb;
            w->kvs[i].len = viov->iov_len;
        }
    }

    int32_t jid = 0;
    if (is_set) {
        err = mb_jail_set(p, w->kvs, npairs, flags, &jid, w->errmsg, sizeof(w->errmsg), ctx);
    } else {
        err = mb_jail_get(p, w->kvs, npairs, flags, &jid, w->errmsg, sizeof(w->errmsg), ctx);
    }

    /* Copy out errmsg buffer if requested (even on failure, per FreeBSD libjail contract). */
    if (errmsg_idx >= 0) {
        const struct iovec *eiov = &w->u_iov[(size_t)errmsg_idx * 2U + 1U];
        if (eiov->iov_base != nullptr && eiov->iov_len > 0U) {
            if (w->errmsg[0] != '\0') {
                size_t el = strnlen(w->errmsg, sizeof(w->errmsg) - 1U);
                size_t out_n = (el + 1U < eiov->iov_len) ? (el + 1U) : eiov->iov_len;
                char tmp[256] = {};
                memcpy(tmp, w->errmsg, (out_n > 0U) ? (out_n - 1U) : 0U);
                tmp[out_n - 1U] = '\0';
                (void)arch_copyout(tmp, (uint64_t)(uintptr_t)eiov->iov_base, out_n);
            } else {
                char nul = '\0';
                (void)arch_copyout(&nul, (uint64_t)(uintptr_t)eiov->iov_base, 1U);
            }
        }
    }

    if (mb_is_ok(err)) {
        for (size_t i = 0U; i < npairs; i++) {
            const struct iovec *viov = &w->u_iov[i * 2U + 1U];
            if (w->kvs[i].writable && w->kvs[i].val != nullptr && w->kvs[i].len > 0U &&
                viov->iov_base != nullptr) {
                mb_errno_t cerr =
                    arch_copyout(w->kvs[i].val, (uint64_t)(uintptr_t)viov->iov_base, w->kvs[i].len);
                if (mb_is_err(cerr)) {
                    err = cerr;
                    break;
                }
            }
        }
        *out_jid = jid;
    }

    jail_iov_work_free(w, npairs);
    return err;
}

static mb_errno_t jail_legacy(mb_proc_t *MB_NONNULL p, uint64_t jail_ua,
                              int32_t *MB_NONNULL out_jid, mb_sleepable_t *MB_NONNULL ctx)
    MB_REQUIRES(ctx) {
    struct jail j = {};
    mb_errno_t err = arch_copyin(jail_ua, &j, sizeof(j));
    if (mb_is_err(err)) {
        return err;
    }
    if (j.version != JAIL_API_VERSION) {
        return MB_EINVAL;
    }

    typedef struct {
        char path[MB_JAIL_PATH_MAX];
        char hostname[MB_JAIL_NAME_MAX];
        char jailname[MB_JAIL_NAME_MAX];
        uint32_t ip4[MB_JAIL_MAX_IP4];
        uint8_t ip6[MB_JAIL_MAX_IP6][16];
    } legacy_buf_t;

    legacy_buf_t *lb = (legacy_buf_t *)mb_kmalloc(sizeof(legacy_buf_t), alignof(legacy_buf_t));
    if (lb == nullptr) {
        return MB_ENOMEM;
    }
    memset(lb, 0, sizeof(*lb));

    mb_jail_kv_t kvs[6] = {};
    size_t nkv = 0U;

    if (j.path != nullptr) {
        err = arch_copyinstr((uint64_t)(uintptr_t)j.path, lb->path, sizeof(lb->path), nullptr);
        if (mb_is_err(err)) {
            mb_kfree(lb, sizeof(*lb), alignof(legacy_buf_t));
            return err;
        }
        memcpy(kvs[nkv].name, "path", 5U);
        kvs[nkv].val = lb->path;
        kvs[nkv].len = strnlen(lb->path, sizeof(lb->path) - 1U) + 1U;
        nkv++;
    }
    if (j.hostname != nullptr) {
        err = arch_copyinstr((uint64_t)(uintptr_t)j.hostname, lb->hostname, sizeof(lb->hostname),
                             nullptr);
        if (mb_is_err(err)) {
            mb_kfree(lb, sizeof(*lb), alignof(legacy_buf_t));
            return err;
        }
        memcpy(kvs[nkv].name, "host.hostname", 14U);
        kvs[nkv].val = lb->hostname;
        kvs[nkv].len = strnlen(lb->hostname, sizeof(lb->hostname) - 1U) + 1U;
        nkv++;
    }
    if (j.jailname != nullptr) {
        err = arch_copyinstr((uint64_t)(uintptr_t)j.jailname, lb->jailname, sizeof(lb->jailname),
                             nullptr);
        if (mb_is_err(err)) {
            mb_kfree(lb, sizeof(*lb), alignof(legacy_buf_t));
            return err;
        }
        if (lb->jailname[0] != '\0') {
            memcpy(kvs[nkv].name, "name", 5U);
            kvs[nkv].val = lb->jailname;
            kvs[nkv].len = strnlen(lb->jailname, sizeof(lb->jailname) - 1U) + 1U;
            nkv++;
        }
    }
    if (j.ip4s > 0U && j.ip4 != nullptr) {
        uint32_t n4 = (j.ip4s <= MB_JAIL_MAX_IP4) ? j.ip4s : MB_JAIL_MAX_IP4;
        err = arch_copyin((uint64_t)(uintptr_t)j.ip4, lb->ip4, (size_t)n4 * sizeof(uint32_t));
        if (mb_is_err(err)) {
            mb_kfree(lb, sizeof(*lb), alignof(legacy_buf_t));
            return err;
        }
        memcpy(kvs[nkv].name, "ip4.addr", 9U);
        kvs[nkv].val = lb->ip4;
        kvs[nkv].len = (size_t)n4 * sizeof(uint32_t);
        nkv++;
    }
    if (j.ip6s > 0U && j.ip6 != nullptr) {
        uint32_t n6 = (j.ip6s <= MB_JAIL_MAX_IP6) ? j.ip6s : MB_JAIL_MAX_IP6;
        err = arch_copyin((uint64_t)(uintptr_t)j.ip6, lb->ip6, (size_t)n6 * 16U);
        if (mb_is_err(err)) {
            mb_kfree(lb, sizeof(*lb), alignof(legacy_buf_t));
            return err;
        }
        memcpy(kvs[nkv].name, "ip6.addr", 9U);
        kvs[nkv].val = lb->ip6;
        kvs[nkv].len = (size_t)n6 * 16U;
        nkv++;
    }

    err = mb_jail_set(p, kvs, nkv, MB_JAIL_CREATE | MB_JAIL_ATTACH, out_jid, nullptr, 0U, ctx);
    mb_kfree(lb, sizeof(*lb), alignof(legacy_buf_t));
    return err;
}

static mb_errno_t jail_fd_to_jid(mb_proc_t *MB_NONNULL p, int fd, uint32_t *MB_NONNULL out_jid) {
    mb_file_t *f = nullptr;
    mb_errno_t err = mb_fd_lookup(p->fds, fd, 0ULL, &f);
    if (mb_is_err(err) || f == nullptr) {
        return mb_is_err(err) ? err : MB_EBADF;
    }
    if (f->kind != MB_FILE_JAIL || f->jail_desc_jid == 0U) {
        mb_file_release(f);
        return MB_EBADF;
    }
    *out_jid = f->jail_desc_jid;
    mb_file_release(f);
    return MB_OK;
}

bool mb_sys_dispatch_jail(mb_proc_t *MB_NONNULL p, uint32_t num,
                          const uint64_t args[MB_NONNULL static 8], mb_sysret_t *MB_NONNULL ret,
                          mb_errno_t *MB_NONNULL out_err, mb_sleepable_t *MB_NONNULL ctx)
    MB_REQUIRES(ctx) {
    switch (num) {
    case SYS_jail: {
        int32_t jid = 0;
        *out_err = jail_legacy(p, args[0], &jid, ctx);
        ret->r0 = (uint64_t)(uint32_t)jid;
        return true;
    }
    case SYS_jail_set: {
        int32_t jid = 0;
        *out_err = jail_handle_iov(p, args[0], (uint32_t)args[1], (uint32_t)args[2], true, &jid,
                                   ctx);
        ret->r0 = (uint64_t)(uint32_t)jid;
        return true;
    }
    case SYS_jail_get: {
        int32_t jid = 0;
        *out_err = jail_handle_iov(p, args[0], (uint32_t)args[1], (uint32_t)args[2], false, &jid,
                                   ctx);
        ret->r0 = (uint64_t)(uint32_t)jid;
        return true;
    }
    case SYS_jail_attach: {
        int32_t jid = (int32_t)args[0];
        if (jid <= 0) {
            *out_err = MB_EINVAL;
            return true;
        }
        *out_err = mb_jail_attach(p, (uint32_t)jid, ctx);
        ret->r0 = 0ULL;
        return true;
    }
    case SYS_jail_remove: {
        int32_t jid = (int32_t)args[0];
        if (jid <= 0) {
            *out_err = MB_EINVAL;
            return true;
        }
        *out_err = mb_jail_remove(p, (uint32_t)jid, ctx);
        ret->r0 = 0ULL;
        return true;
    }
    case SYS_jail_attach_jd: {
        uint32_t jid = 0U;
        mb_errno_t err = jail_fd_to_jid(p, (int)args[0], &jid);
        if (mb_is_ok(err)) {
            err = mb_jail_attach(p, jid, ctx);
        }
        *out_err = err;
        ret->r0 = 0ULL;
        return true;
    }
    case SYS_jail_remove_jd: {
        uint32_t jid = 0U;
        mb_errno_t err = jail_fd_to_jid(p, (int)args[0], &jid);
        if (mb_is_ok(err)) {
            err = mb_jail_remove(p, jid, ctx);
        }
        *out_err = err;
        ret->r0 = 0ULL;
        return true;
    }
    default:
        return false;
    }
}
