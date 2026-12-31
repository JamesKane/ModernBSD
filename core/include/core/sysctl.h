/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026, James R Kane */
/*
 * Layer 3 Dynamic, Lease-Backed Sysctl Node Registry.
 * Allows built-in services, drivers, and loadable .ko modules to register and
 * unregister sysctl nodes dynamically at attach/detach time without hardcoding
 * OIDs or driver internals in Layer 6 (contract/syscall/src/sys_sysctl.c).
 * Zero raw-boundary lines.
 */

#ifndef MB_CORE_SYSCTL_H
#define MB_CORE_SYSCTL_H

#include <core/exec.h>
#include <core/lease.h>
#include <mb/mem.h>
#include <mb/types.h>

/* Matches FreeBSD CTLTYPE_* & CTLFLAG_* wire encoding in sys/sysctl.h. */
enum mb_sysctl_type : uint8_t {
    MB_SYSCTL_NODE = 1,   /* interior tree node ("N") */
    MB_SYSCTL_INT = 2,    /* int32_t ("I") */
    MB_SYSCTL_STRING = 3, /* NUL-terminated string ("A") */
    MB_SYSCTL_OPAQUE = 5, /* opaque struct ("S,...") */
    MB_SYSCTL_UINT = 6,   /* uint32_t ("IU") */
    MB_SYSCTL_ULONG = 7,  /* uint64_t/ulong ("LU") */
    MB_SYSCTL_U64 = 9,    /* uint64_t ("QU") */
};

constexpr uint32_t MB_SYSCTL_RD = 0x80000000U;
constexpr uint32_t MB_SYSCTL_WR = 0x40000000U;
constexpr uint32_t MB_SYSCTL_ANYBODY = 0x10000000U;
constexpr uint32_t MB_SYSCTL_SKIP = 0x00080000U;

/* Dynamic OIDs default to { CTL_HW (6), MB_SYSCTL_DYN_OID_BASE + seq }. */
constexpr int32_t MB_SYSCTL_DYN_ROOT = 6; /* CTL_HW */
constexpr int32_t MB_SYSCTL_DYN_OID_BASE = 100000;

constexpr size_t MB_SYSCTL_NAME_MAX = 64U;
constexpr size_t MB_SYSCTL_DESCR_MAX = 96U;
constexpr size_t MB_SYSCTL_FMT_MAX = 16U;
constexpr size_t MB_SYSCTL_OID_MAX = 4U;

/* Pure-kernel sysctl request passed to handlers (L6 handles user copyin/copyout). */
typedef struct {
    void *MB_NONNULL out_buf;
    size_t out_cap;
    size_t out_len;
    const void *MB_NULLABLE in_buf;
    size_t in_len;
    bool has_write;
} mb_sysctl_req_t;

typedef mb_errno_t (*mb_sysctl_handler_t)(void *MB_NULLABLE opaque, uint32_t arg,
                                          mb_sysctl_req_t *MB_NONNULL req,
                                          mb_sleepable_t *MB_NONNULL ctx);

typedef struct {
    const char *MB_NONNULL name;
    const char *MB_NONNULL descr;
    enum mb_sysctl_type type;
    uint32_t flags; /* MB_SYSCTL_RD | optional MB_SYSCTL_WR / MB_SYSCTL_SKIP */
    mb_sysctl_handler_t MB_NULLABLE handler;
    void *MB_NULLABLE opaque; /* also used as owner tag for bulk unregister */
    uint32_t arg;             /* handler-defined sub-selector (e.g. attribute enum) */
    mb_lease_t *MB_NULLABLE lease;
    const char *MB_NULLABLE fmt; /* optional format override (e.g. "B", "E,jailsys", "S,in_addr,a") */
    int32_t fixed_oid[MB_SYSCTL_OID_MAX]; /* optional explicit OID prefix/exact OID */
    uint32_t fixed_oid_len;               /* 0 = auto {CTL_HW, 100000+seq}; >0 = prefix+auto or exact for NODE */
} mb_sysctl_desc_t;

/* Metadata snapshot returned to Layer 6 sysctl introspection. */
typedef struct {
    int32_t oid[MB_SYSCTL_OID_MAX];
    uint32_t oid_len;
    uint32_t kind;
    char name[MB_SYSCTL_NAME_MAX];
    char descr[MB_SYSCTL_DESCR_MAX];
    char fmt[MB_SYSCTL_FMT_MAX];
} mb_sysctl_info_t;

/* Dynamic registration API (for L3/L4/L5 and loadable .ko modules). */
[[nodiscard]] mb_errno_t mb_sysctl_register(const mb_sysctl_desc_t *MB_NONNULL desc,
                                            uint32_t *MB_NULLABLE out_id);
void mb_sysctl_unregister(uint32_t id);
void mb_sysctl_unregister_owner(const void *MB_NONNULL owner);

/* Layer 6 introspection & invocation API (called by contract/syscall/src/sys_sysctl.c). */
bool mb_sysctl_find_by_name(const char *MB_NONNULL name, mb_sysctl_info_t *MB_NONNULL out);
bool mb_sysctl_find_by_oid(const int32_t *MB_NONNULL oid, uint32_t oid_len,
                           mb_sysctl_info_t *MB_NONNULL out);
bool mb_sysctl_find_next(const int32_t *MB_NULLABLE cur, uint32_t cur_len, bool noskip,
                         mb_sysctl_info_t *MB_NONNULL out);
[[nodiscard]] mb_errno_t mb_sysctl_invoke_oid(const int32_t *MB_NONNULL oid, uint32_t oid_len,
                                              mb_sysctl_req_t *MB_NONNULL req,
                                              mb_sleepable_t *MB_NONNULL ctx) MB_REQUIRES(ctx);

/* Inline handler helpers for formatting typed values into mb_sysctl_req_t. */
static inline mb_errno_t mb_sysctl_out_str(mb_sysctl_req_t *MB_NONNULL req,
                                           const char *MB_NONNULL s) {
    size_t len = strnlen(s, req->out_cap > 0U ? req->out_cap - 1U : 0U) + 1U;
    if (len > req->out_cap) {
        return MB_ENOMEM;
    }
    memcpy(req->out_buf, s, len - 1U);
    ((char *)req->out_buf)[len - 1U] = '\0';
    req->out_len = len;
    return MB_OK;
}

static inline mb_errno_t mb_sysctl_out_i32(mb_sysctl_req_t *MB_NONNULL req, int32_t v) {
    if (req->out_cap < sizeof(v)) {
        return MB_ENOMEM;
    }
    memcpy(req->out_buf, &v, sizeof(v));
    req->out_len = sizeof(v);
    return MB_OK;
}

static inline mb_errno_t mb_sysctl_out_u32(mb_sysctl_req_t *MB_NONNULL req, uint32_t v) {
    if (req->out_cap < sizeof(v)) {
        return MB_ENOMEM;
    }
    memcpy(req->out_buf, &v, sizeof(v));
    req->out_len = sizeof(v);
    return MB_OK;
}

static inline mb_errno_t mb_sysctl_out_u64(mb_sysctl_req_t *MB_NONNULL req, uint64_t v) {
    if (req->out_cap < sizeof(v)) {
        return MB_ENOMEM;
    }
    memcpy(req->out_buf, &v, sizeof(v));
    req->out_len = sizeof(v);
    return MB_OK;
}

static inline bool mb_sysctl_in_i32(const mb_sysctl_req_t *MB_NONNULL req,
                                    int32_t *MB_NONNULL out) {
    if (!req->has_write || req->in_buf == nullptr || req->in_len < sizeof(int32_t)) {
        return false;
    }
    memcpy(out, req->in_buf, sizeof(int32_t));
    return true;
}

#endif /* MB_CORE_SYSCTL_H */
