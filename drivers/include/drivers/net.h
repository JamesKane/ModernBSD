/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026, James R Kane */
/*
 * Layer 4 Zero-Raw Network Interface Device Contract & Multi-NIC Registry
 * (virtio-net, Intel e1000e/igb/igc, Realtek rge RTL8125/8126)
 * (docs/lld/interfaces-and-routes.md).
 */

#ifndef MB_DRIVERS_NET_H
#define MB_DRIVERS_NET_H

#include <core/lease.h>
#include <drivers/pci.h>
#include <mb/types.h>

constexpr size_t MB_NIC_MAX_DEVS = 8U;

typedef struct mb_nic_dev mb_nic_dev_t;

typedef void (*mb_nic_rx_cb_t)(void *MB_NULLABLE ctx, const uint8_t *MB_NONNULL frame, size_t len);
typedef void (*mb_nic_detach_cb_t)(void *MB_NULLABLE ctx);

typedef struct {
    [[nodiscard]] mb_errno_t (*MB_NONNULL tx_raw)(mb_nic_dev_t *MB_NONNULL nic,
                                                  const uint8_t *MB_NONNULL frame, size_t len);
    bool (*MB_NONNULL link_up)(const mb_nic_dev_t *MB_NONNULL nic);
    void (*MB_NONNULL set_callbacks)(mb_nic_dev_t *MB_NONNULL nic,
                                     mb_nic_rx_cb_t MB_NULLABLE rx_cb,
                                     mb_nic_detach_cb_t MB_NULLABLE detach_cb,
                                     void *MB_NULLABLE ctx);
} mb_nic_ops_t;

struct mb_nic_dev {
    char name[16];
    char desc[48];
    uint8_t mac[6];
    mb_lease_t *MB_NONNULL lease;
    const mb_nic_ops_t *MB_NONNULL ops;
    void *MB_NULLABLE priv;
};

/* PCI NIC driver attach hooks (called from drivers/src/pci.c). */
[[nodiscard]] mb_errno_t mb_virtio_net_attach(const mb_pci_dev_t *MB_NONNULL d);
[[nodiscard]] mb_errno_t mb_e1000_attach(const mb_pci_dev_t *MB_NONNULL d);
[[nodiscard]] mb_errno_t mb_rge_attach(const mb_pci_dev_t *MB_NONNULL d);
[[nodiscard]] mb_errno_t mb_bge_attach(const mb_pci_dev_t *MB_NONNULL d);

/* Multi-NIC registry used by L4 drivers and L5 netstack. */
void mb_nic_register(mb_nic_dev_t *MB_NONNULL nic);
void mb_nic_unregister(mb_nic_dev_t *MB_NONNULL nic);
size_t mb_nic_count(void);
mb_nic_dev_t *MB_NULLABLE mb_nic_get(size_t idx);
mb_nic_dev_t *MB_NULLABLE mb_nic_primary(void);

const char *MB_NONNULL mb_nic_name(const mb_nic_dev_t *MB_NONNULL nic);
const char *MB_NONNULL mb_nic_desc(const mb_nic_dev_t *MB_NONNULL nic);
void mb_nic_get_mac(const mb_nic_dev_t *MB_NONNULL nic, uint8_t out_mac[MB_NONNULL static 6]);
bool mb_nic_link_up(const mb_nic_dev_t *MB_NONNULL nic);
mb_lease_t *MB_NONNULL mb_nic_lease(mb_nic_dev_t *MB_NONNULL nic);

void mb_nic_set_callbacks(mb_nic_dev_t *MB_NONNULL nic, mb_nic_rx_cb_t MB_NULLABLE rx_cb,
                          mb_nic_detach_cb_t MB_NULLABLE detach_cb, void *MB_NULLABLE ctx);

[[nodiscard]] mb_errno_t mb_nic_tx_raw(mb_nic_dev_t *MB_NONNULL nic,
                                       const uint8_t *MB_NONNULL frame, size_t len);

/* Forced unbind (10-step lease ending) for hot-unplug & M5/M6 unbind-under-load verification. */
[[nodiscard]] mb_errno_t mb_nic_force_unbind(mb_nic_dev_t *MB_NONNULL nic,
                                             uint32_t *MB_NULLABLE out_ledger_rem);

#endif /* MB_DRIVERS_NET_H */
