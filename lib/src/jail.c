/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026, James R Kane */
/*
 * Layer 2 Pure Jail Parameter, Hierarchy, IP Containment, and Privilege
 * Policy Engine (docs/lld/jails.md, Track C1).
 * Zero raw-boundary lines, zero dynamic allocation, zero floating-point.
 */

#include <lib/jail.h>
#include <mb/mem.h>

bool mb_jail_validate_component_name(const char *MB_NONNULL name, uint32_t jid) {
    size_t len = strnlen(name, MB_JAIL_NAME_MAX);
    if (len == 0U || len >= MB_JAIL_NAME_MAX) {
        return false;
    }
    bool all_digits = true;
    uint64_t num = 0ULL;
    for (size_t i = 0U; i < len; i++) {
        char c = name[i];
        if (c == '.' || c == '/' || c == '\n' || c == '\r' || c == '\t' || (unsigned char)c < 0x20U) {
            return false;
        }
        if (c < '0' || c > '9') {
            all_digits = false;
        } else if (all_digits) {
            if (i == 0U && c == '0' && len > 1U) {
                all_digits = false;
            } else {
                num = num * 10ULL + (uint64_t)(c - '0');
                if (num > 0x7fffffffULL) {
                    all_digits = false;
                }
            }
        }
    }
    /* FreeBSD rule: a purely numeric jail name must match its own JID. */
    if (all_digits && jid != 0U && num != (uint64_t)jid) {
        return false;
    }
    return true;
}

mb_errno_t mb_jail_format_fullname(const char *MB_NONNULL parent_name,
                                   const char *MB_NONNULL comp_name, char *MB_NONNULL out_full,
                                   size_t cap) {
    size_t clen = strnlen(comp_name, MB_JAIL_NAME_MAX);
    if (clen == 0U || clen >= MB_JAIL_NAME_MAX) {
        return MB_EINVAL;
    }
    if (parent_name[0] == '\0' || strcmp(parent_name, "0") == 0) {
        if (clen + 1U > cap) {
            return MB_ENAMETOOLONG;
        }
        memcpy(out_full, comp_name, clen + 1U);
        return MB_OK;
    }
    size_t plen = strnlen(parent_name, MB_JAIL_NAME_MAX);
    if (plen + 1U + clen + 1U > cap) {
        return MB_ENAMETOOLONG;
    }
    memcpy(out_full, parent_name, plen);
    out_full[plen] = '.';
    memcpy(out_full + plen + 1U, comp_name, clen + 1U);
    return MB_OK;
}

bool mb_jail_parse_allow_name(const char *MB_NONNULL param, uint64_t *MB_NONNULL out_bit,
                              bool *MB_NONNULL out_negated) {
    if (strncmp(param, "allow.", 6U) != 0) {
        return false;
    }
    const char *sub = param + 6U;
    bool neg = false;
    if (strncmp(sub, "no", 2U) == 0) {
        neg = true;
        sub += 2U;
    }
    static const struct {
        const char *name;
        uint64_t bit;
    } k_allows[] = {
        { "set_hostname", MB_JAIL_ALLOW_SET_HOSTNAME },
        { "sysvipc", MB_JAIL_ALLOW_SYSVIPC },
        { "raw_sockets", MB_JAIL_ALLOW_RAW_SOCKETS },
        { "chflags", MB_JAIL_ALLOW_CHFLAGS },
        { "mount", MB_JAIL_ALLOW_MOUNT },
        { "quotas", MB_JAIL_ALLOW_QUOTAS },
        { "socket_af", MB_JAIL_ALLOW_SOCKET_AF },
        { "mlock", MB_JAIL_ALLOW_MLOCK },
        { "reserved_ports", MB_JAIL_ALLOW_RESERVED_PORTS },
        { "read_msgbuf", MB_JAIL_ALLOW_READ_MSGBUF },
    };
    for (size_t i = 0U; i < MB_ARRAY_LEN(k_allows); i++) {
        if (strcmp(sub, k_allows[i].name) == 0) {
            *out_bit = k_allows[i].bit;
            *out_negated = neg;
            return true;
        }
    }
    return false;
}

bool mb_jail_parse_sys_mode(int32_t raw_val, enum mb_jail_sys *MB_NONNULL out_mode) {
    if (raw_val == 0) {
        *out_mode = MB_JAIL_SYS_DISABLE;
        return true;
    }
    if (raw_val == 1) {
        *out_mode = MB_JAIL_SYS_NEW;
        return true;
    }
    if (raw_val == 2) {
        *out_mode = MB_JAIL_SYS_INHERIT;
        return true;
    }
    return false;
}

static bool ipv4_is_loopback_be(uint32_t be) {
    return (be & 0x000000ffU) == 127U; /* 127.0.0.0/8 in network byte order */
}

mb_errno_t mb_jail_ip4_check(enum mb_jail_sys ip4_mode, const uint32_t *MB_NULLABLE allowed,
                             size_t count, uint32_t req_be, bool is_bind,
                             uint32_t *MB_NONNULL out_effective_be) {
    *out_effective_be = req_be;
    if (ip4_mode == MB_JAIL_SYS_INHERIT) {
        return MB_OK;
    }
    if (ip4_mode == MB_JAIL_SYS_DISABLE || allowed == nullptr || count == 0U) {
        return MB_EPROTONOSUPPORT;
    }
    if (req_be == 0U || ipv4_is_loopback_be(req_be)) {
        *out_effective_be = allowed[0];
        return MB_OK;
    }
    for (size_t i = 0U; i < count; i++) {
        if (allowed[i] == req_be) {
            return MB_OK;
        }
    }
    return is_bind ? MB_EADDRNOTAVAIL : MB_OK;
}

static bool ipv6_is_zero16(const uint8_t *MB_NONNULL a) {
    for (size_t i = 0U; i < 16U; i++) {
        if (a[i] != 0U) {
            return false;
        }
    }
    return true;
}

static bool ipv6_is_loopback16(const uint8_t *MB_NONNULL a) {
    for (size_t i = 0U; i < 15U; i++) {
        if (a[i] != 0U) {
            return false;
        }
    }
    return a[15] == 1U;
}

mb_errno_t mb_jail_ip6_check(enum mb_jail_sys ip6_mode, const uint8_t (*MB_NULLABLE allowed)[16],
                             size_t count, const uint8_t *MB_NONNULL req_addr, bool is_bind,
                             uint8_t *MB_NONNULL out_effective) {
    memcpy(out_effective, req_addr, 16U);
    if (ip6_mode == MB_JAIL_SYS_INHERIT) {
        return MB_OK;
    }
    if (ip6_mode == MB_JAIL_SYS_DISABLE || allowed == nullptr || count == 0U) {
        return MB_EPROTONOSUPPORT;
    }
    if (ipv6_is_zero16(req_addr) || ipv6_is_loopback16(req_addr)) {
        memcpy(out_effective, allowed[0], 16U);
        return MB_OK;
    }
    for (size_t i = 0U; i < count; i++) {
        if (memcmp(allowed[i], req_addr, 16U) == 0) {
            return MB_OK;
        }
    }
    return is_bind ? MB_EADDRNOTAVAIL : MB_OK;
}

bool mb_jail_priv_allowed(uint16_t priv_action, uint64_t allow_flags, bool has_vnet) {
    /* Values match enum mb_priv_action in services/include/services/proc.h. */
    switch (priv_action) {
    case 0U: /* MB_PRIV_NONE */
    case 1U: /* MB_PRIV_PROC_SETCRED */
    case 2U: /* MB_PRIV_PROC_SIGNAL */
    case 3U: /* MB_PRIV_PROC_DEBUG */
    case 4U: /* MB_PRIV_PROC_LIMIT */
    case 5U: /* MB_PRIV_PROC_PRIORITY */
    case 7U: /* MB_PRIV_VFS_CHROOT */
    case 8U: /* MB_PRIV_VFS_CHOWN */
    case 9U: /* MB_PRIV_VFS_ADMIN */
        return true;
    case 6U: /* MB_PRIV_VFS_MOUNT */
        return (allow_flags & MB_JAIL_ALLOW_MOUNT) != 0ULL;
    case 10U: /* MB_PRIV_NET_ADMIN */
        return has_vnet;
    case 11U: /* MB_PRIV_SYSCTL_WRITE */
        return (allow_flags & MB_JAIL_ALLOW_SET_HOSTNAME) != 0ULL;
    case 12U: /* MB_PRIV_REBOOT */
    case 13U: /* MB_PRIV_KLD_LOAD */
        return false;
    default:
        return false;
    }
}

bool mb_jail_can_create_child(uint32_t cur_children, uint32_t max_children) {
    return cur_children < max_children;
}
