/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026, James R Kane */
/*
 * Layer 2 Pure Jail Parameter, Hierarchy, IP Containment, and Privilege
 * Policy Engine (docs/lld/jails.md, Track C1).
 * Zero raw-boundary lines, zero dynamic allocation, zero floating-point.
 */

#ifndef MB_LIB_JAIL_H
#define MB_LIB_JAIL_H

#include <mb/types.h>

constexpr size_t MB_JAIL_NAME_MAX = 256U;
constexpr size_t MB_JAIL_PATH_MAX = 256U;
constexpr size_t MB_JAIL_MAX_IP4 = 16U;
constexpr size_t MB_JAIL_MAX_IP6 = 16U;

enum mb_prison_state : uint8_t {
    MB_PRISON_INVALID = 0,
    MB_PRISON_ALIVE = 1,
    MB_PRISON_DYING = 2,
};

enum mb_jail_sys : uint8_t {
    MB_JAIL_SYS_DISABLE = 0,
    MB_JAIL_SYS_NEW = 1,
    MB_JAIL_SYS_INHERIT = 2,
};

/* Allow permission flags matching FreeBSD jail allow.* parameters. */
constexpr uint64_t MB_JAIL_ALLOW_SET_HOSTNAME = 1ULL << 0;
constexpr uint64_t MB_JAIL_ALLOW_SYSVIPC = 1ULL << 1;
constexpr uint64_t MB_JAIL_ALLOW_RAW_SOCKETS = 1ULL << 2;
constexpr uint64_t MB_JAIL_ALLOW_CHFLAGS = 1ULL << 3;
constexpr uint64_t MB_JAIL_ALLOW_MOUNT = 1ULL << 4;
constexpr uint64_t MB_JAIL_ALLOW_QUOTAS = 1ULL << 5;
constexpr uint64_t MB_JAIL_ALLOW_SOCKET_AF = 1ULL << 6;
constexpr uint64_t MB_JAIL_ALLOW_MLOCK = 1ULL << 7;
constexpr uint64_t MB_JAIL_ALLOW_RESERVED_PORTS = 1ULL << 8;
constexpr uint64_t MB_JAIL_ALLOW_READ_MSGBUF = 1ULL << 9;
constexpr uint64_t MB_JAIL_ALLOW_DEFAULT =
    MB_JAIL_ALLOW_SET_HOSTNAME | MB_JAIL_ALLOW_RESERVED_PORTS;

/* Pure name & hierarchy validation. */
[[nodiscard]] bool mb_jail_validate_component_name(const char *MB_NONNULL name, uint32_t jid);
[[nodiscard]] mb_errno_t mb_jail_format_fullname(const char *MB_NONNULL parent_name,
                                                 const char *MB_NONNULL comp_name,
                                                 char *MB_NONNULL out_full, size_t cap);

/* Parameter parsing helpers. */
[[nodiscard]] bool mb_jail_parse_allow_name(const char *MB_NONNULL param,
                                            uint64_t *MB_NONNULL out_bit,
                                            bool *MB_NONNULL out_negated);
[[nodiscard]] bool mb_jail_parse_sys_mode(int32_t raw_val, enum mb_jail_sys *MB_NONNULL out_mode);

/* Non-VNET IPv4 / IPv6 containment checks (network byte order). */
[[nodiscard]] mb_errno_t mb_jail_ip4_check(enum mb_jail_sys ip4_mode,
                                           const uint32_t *MB_NULLABLE allowed, size_t count,
                                           uint32_t req_be, bool is_bind,
                                           uint32_t *MB_NONNULL out_effective_be);
[[nodiscard]] mb_errno_t mb_jail_ip6_check(enum mb_jail_sys ip6_mode,
                                           const uint8_t (*MB_NULLABLE allowed)[16], size_t count,
                                           const uint8_t *MB_NONNULL req_addr, bool is_bind,
                                           uint8_t *MB_NONNULL out_effective);

/* Privilege & child limit checks inside a non-zero jail. */
[[nodiscard]] bool mb_jail_priv_allowed(uint16_t priv_action, uint64_t allow_flags, bool has_vnet);
[[nodiscard]] bool mb_jail_can_create_child(uint32_t cur_children, uint32_t max_children);

#endif /* MB_LIB_JAIL_H */
