/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026, James R Kane */
/*
 * Layer 5 Hierarchical Jail & Per-Jail VNET Service (docs/lld/jails.md,
 * Track C1). Zero raw-boundary lines.
 */

#ifndef MB_SERVICES_JAIL_H
#define MB_SERVICES_JAIL_H

#include <lib/jail.h>
#include <mb/types.h>
#include <services/netstack.h>
#include <services/proc.h>
#include <services/vfs.h>

/* FreeBSD jail_set / jail_get flag bits (matching sys/jail.h). */
constexpr uint32_t MB_JAIL_CREATE = 0x01U;
constexpr uint32_t MB_JAIL_UPDATE = 0x02U;
constexpr uint32_t MB_JAIL_ATTACH = 0x04U;
constexpr uint32_t MB_JAIL_DYING = 0x08U;
constexpr uint32_t MB_JAIL_USE_DESC = 0x10U;
constexpr uint32_t MB_JAIL_AT_DESC = 0x20U;
constexpr uint32_t MB_JAIL_GET_DESC = 0x40U;
constexpr uint32_t MB_JAIL_OWN_DESC = 0x80U;

/* Kernel-side key/value pair parsed from userland jail_set/jail_get iovecs. */
typedef struct {
    char name[64];
    void *MB_NULLABLE val;
    size_t len;
    bool writable; /* for jail_get output buffer */
} mb_jail_kv_t;

/* Host parameter selector for per-jail kern.{hostname,domainname,hostuuid,hostid}. */
enum mb_jail_host_param : uint8_t {
    MB_JAIL_HOST_HOSTNAME = 0,
    MB_JAIL_HOST_DOMAINNAME = 1,
    MB_JAIL_HOST_HOSTUUID = 2,
    MB_JAIL_HOST_HOSTID = 3,
};

/* Snapshot for legacy security.jail.list (struct xprison). */
typedef struct {
    int32_t jid;
    int32_t state;
    uint32_t cpuset_id;
    char path[MB_JAIL_PATH_MAX];
    char hostname[MB_JAIL_NAME_MAX];
    char name[MB_JAIL_NAME_MAX];
    uint32_t ip4_count;
    uint32_t ip4_addrs[MB_JAIL_MAX_IP4];
    uint32_t ip6_count;
    uint8_t ip6_addrs[MB_JAIL_MAX_IP6][16];
} mb_jail_snapshot_t;

void mb_jail_init(void);

/* Hierarchy, visibility, privilege, IP containment, and VNET hooks. */
[[nodiscard]] bool mb_jail_is_descendant(uint32_t ancestor_jid, uint32_t target_jid);
[[nodiscard]] bool mb_jail_check_priv(uint32_t jid, enum mb_priv_action action);
[[nodiscard]] bool mb_jail_allow_raw_sockets(uint32_t jid);
[[nodiscard]] mb_errno_t mb_jail_check_ip4(uint32_t jid, uint32_t req_be, bool is_bind,
                                           uint32_t *MB_NONNULL out_eff_be);
[[nodiscard]] mb_errno_t mb_jail_check_ip6(uint32_t jid, const uint8_t *MB_NONNULL req_addr,
                                           bool is_bind, uint8_t *MB_NONNULL out_eff);
mb_netstack_t *MB_NONNULL mb_jail_proc_netstack(const mb_cred_t *MB_NONNULL cred);
[[nodiscard]] mb_errno_t mb_jail_get_vnet_by_jid(uint32_t viewer_jid, uint32_t target_jid,
                                                 mb_netstack_t *MB_NULLABLE *MB_NONNULL out_ns);
void mb_jail_on_proc_fork(uint32_t jid);
void mb_jail_on_proc_exit(uint32_t jid);
void mb_jail_desc_release(uint32_t jid, bool owning);

/* Per-jail host sysctl accessors. */
void mb_jail_get_host_str(uint32_t jid, enum mb_jail_host_param which, char *MB_NONNULL out,
                          size_t cap);
[[nodiscard]] mb_errno_t mb_jail_set_host_str(const mb_cred_t *MB_NONNULL cred,
                                              enum mb_jail_host_param which,
                                              const char *MB_NONNULL val);
uint64_t mb_jail_get_hostid(uint32_t jid);
[[nodiscard]] mb_errno_t mb_jail_set_hostid(const mb_cred_t *MB_NONNULL cred, uint64_t hostid);
void mb_jail_get_name(uint32_t jid, char *MB_NONNULL out, size_t cap);
size_t mb_jail_list_visible(uint32_t viewer_jid, mb_jail_snapshot_t *MB_NONNULL out, size_t max_out);

/* Core jail operations (invoked by Layer 6 sys_jail.c). */
[[nodiscard]] mb_errno_t mb_jail_set(mb_proc_t *MB_NONNULL p, mb_jail_kv_t *MB_NULLABLE kvs,
                                     size_t nkv, uint32_t flags, int32_t *MB_NONNULL out_jid,
                                     char *MB_NULLABLE errmsg, size_t errmsg_cap,
                                     mb_sleepable_t *MB_NONNULL ctx) MB_REQUIRES(ctx);

[[nodiscard]] mb_errno_t mb_jail_get(mb_proc_t *MB_NONNULL p, mb_jail_kv_t *MB_NULLABLE kvs,
                                     size_t nkv, uint32_t flags, int32_t *MB_NONNULL out_jid,
                                     char *MB_NULLABLE errmsg, size_t errmsg_cap,
                                     mb_sleepable_t *MB_NONNULL ctx) MB_REQUIRES(ctx);

[[nodiscard]] mb_errno_t mb_jail_attach(mb_proc_t *MB_NONNULL p, uint32_t target_jid,
                                        mb_sleepable_t *MB_NONNULL ctx) MB_REQUIRES(ctx);

[[nodiscard]] mb_errno_t mb_jail_remove(mb_proc_t *MB_NONNULL p, uint32_t target_jid,
                                        mb_sleepable_t *MB_NONNULL ctx) MB_REQUIRES(ctx);

#endif /* MB_SERVICES_JAIL_H */
