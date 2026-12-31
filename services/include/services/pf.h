/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026, James R Kane */
/*
 * Layer 5 Packet Filter (pf) Service: Per-VNET Firewall, Stateful Inspection,
 * NAT/RDR, Tables, /dev/pf Device, and FreeBSD 16.0 Generic Netlink ("pfctl")
 * Control Plane (docs/lld/pf.md). Zero raw-boundary lines.
 */

#ifndef MB_SERVICES_PF_H
#define MB_SERVICES_PF_H

#include <lib/pf.h>
#include <mb/types.h>

typedef struct mb_netstack mb_netstack_t;
typedef struct mb_packet mb_packet_t;
typedef struct mb_pf_inst mb_pf_inst_t;

typedef void (*mb_pf_nl_reply_fn_t)(void *MB_NONNULL ctx, const void *MB_NONNULL data, size_t len);

/* Per-VNET lifecycle (owned by mb_netstack_t). */
[[nodiscard]] mb_pf_inst_t *MB_NULLABLE mb_pf_create(mb_netstack_t *MB_NONNULL ns);
void mb_pf_destroy(mb_pf_inst_t *MB_NULLABLE pf);
void mb_pf_timer_tick(mb_pf_inst_t *MB_NONNULL pf, uint64_t now_sec);

/*
 * Packet filter hooks called from netstack IPv4/IPv6 RX (MB_PF_IN) and TX (MB_PF_OUT).
 * May rewrite packet bytes in-place for NAT/RDR.
 * Returns true if packet is allowed to proceed, false if dropped.
 */
[[nodiscard]] bool mb_pf_hook_packet(mb_netstack_t *MB_NONNULL ns, uint8_t dir,
                                     const char *MB_NONNULL ifname, uint8_t *MB_NONNULL pkt,
                                     size_t len, bool *MB_NULLABLE out_translated);

/* Check if pf is currently running on this netstack (fast path skip when disabled). */
[[nodiscard]] bool mb_pf_is_running(mb_netstack_t *MB_NONNULL ns);

/* Generic Netlink ("pfctl") handler (dispatched from NETLINK_GENERIC). */
constexpr uint16_t MB_PFNL_FAMILY_ID = 0x0015U;

void mb_pf_nl_handle(mb_netstack_t *MB_NONNULL ns, const uint8_t *MB_NONNULL req, size_t len,
                     mb_pf_nl_reply_fn_t MB_NONNULL reply_fn, void *MB_NONNULL reply_ctx);

/* Auxiliary /dev/pf ioctl handler (DIOC* legacy/aux commands). */
[[nodiscard]] mb_errno_t mb_pf_dev_ioctl(mb_netstack_t *MB_NONNULL ns, uint64_t cmd,
                                         void *MB_NULLABLE data, size_t data_len);

typedef struct {
    char name[32];
    char anchor[64];
    uint32_t flags;
} mb_pf_table_info_t;

size_t mb_pf_list_tables(mb_netstack_t *MB_NONNULL ns, mb_pf_table_info_t *MB_NONNULL out,
                         size_t max_out);

#endif /* MB_SERVICES_PF_H */
