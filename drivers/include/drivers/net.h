/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026, James R Kane */
/*
 * Layer 4 Zero-Raw Network Interface Device Contract (virtio-net)
 * (docs/lld/interfaces-and-routes.md).
 */

#ifndef MB_DRIVERS_NET_H
#define MB_DRIVERS_NET_H

#include <core/lease.h>
#include <drivers/pci.h>
#include <mb/types.h>

typedef struct mb_nic_dev mb_nic_dev_t;

typedef void (*mb_nic_rx_cb_t)(void *MB_NULLABLE ctx, const uint8_t *MB_NONNULL frame, size_t len);
typedef void (*mb_nic_detach_cb_t)(void *MB_NULLABLE ctx);

[[nodiscard]] mb_errno_t mb_virtio_net_attach(const mb_pci_dev_t *MB_NONNULL d);

mb_nic_dev_t *MB_NULLABLE mb_nic_primary(void);
const char *MB_NONNULL mb_nic_name(const mb_nic_dev_t *MB_NONNULL nic);
void mb_nic_get_mac(const mb_nic_dev_t *MB_NONNULL nic, uint8_t out_mac[MB_NONNULL static 6]);
bool mb_nic_link_up(const mb_nic_dev_t *MB_NONNULL nic);
mb_lease_t *MB_NONNULL mb_nic_lease(mb_nic_dev_t *MB_NONNULL nic);

void mb_nic_set_callbacks(mb_nic_dev_t *MB_NONNULL nic, mb_nic_rx_cb_t MB_NULLABLE rx_cb,
                          mb_nic_detach_cb_t MB_NULLABLE detach_cb, void *MB_NULLABLE ctx);

[[nodiscard]] mb_errno_t mb_nic_tx_raw(mb_nic_dev_t *MB_NONNULL nic,
                                       const uint8_t *MB_NONNULL frame, size_t len);

/* Forced unbind (10-step lease ending) for hot-unplug & M5 unbind-under-load verification. */
[[nodiscard]] mb_errno_t mb_nic_force_unbind(mb_nic_dev_t *MB_NONNULL nic,
                                             uint32_t *MB_NULLABLE out_ledger_rem);

#endif /* MB_DRIVERS_NET_H */
