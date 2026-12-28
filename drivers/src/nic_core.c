/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026, James R Kane */
/*
 * Layer 4 Zero-Raw Multi-NIC Registry & Dispatch Layer.
 * Supports virtio-net (vtnet), Intel e1000e/igb/igc (em/igb/igc), and Realtek
 * RTL8125/8126 (rge) under one uniform mb_nic_dev_t interface.
 */

#include <drivers/net.h>
#include <mb/mem.h>
#include <mb/sync.h>

static mb_spinlock_t g_nic_reg_lock = MB_SPINLOCK_INIT_RANK(MB_RANK_NET_NIC);
static mb_nic_dev_t *MB_NULLABLE g_nics[MB_NIC_MAX_DEVS] MB_GUARDED_BY(g_nic_reg_lock);

void mb_nic_register(mb_nic_dev_t *MB_NONNULL nic) MB_REQUIRES(!&g_nic_reg_lock) {
    mb_spin_lock(&g_nic_reg_lock);
    for (size_t i = 0U; i < MB_NIC_MAX_DEVS; i++) {
        if (g_nics[i] == nic) {
            mb_spin_unlock(&g_nic_reg_lock);
            return;
        }
    }
    for (size_t i = 0U; i < MB_NIC_MAX_DEVS; i++) {
        if (g_nics[i] == nullptr) {
            g_nics[i] = nic;
            break;
        }
    }
    mb_spin_unlock(&g_nic_reg_lock);
}

void mb_nic_unregister(mb_nic_dev_t *MB_NONNULL nic) MB_REQUIRES(!&g_nic_reg_lock) {
    mb_spin_lock(&g_nic_reg_lock);
    for (size_t i = 0U; i < MB_NIC_MAX_DEVS; i++) {
        if (g_nics[i] == nic) {
            g_nics[i] = nullptr;
            break;
        }
    }
    mb_spin_unlock(&g_nic_reg_lock);
}

size_t mb_nic_count(void) MB_REQUIRES(!&g_nic_reg_lock) {
    size_t n = 0U;
    mb_spin_lock(&g_nic_reg_lock);
    for (size_t i = 0U; i < MB_NIC_MAX_DEVS; i++) {
        if (g_nics[i] != nullptr) {
            n++;
        }
    }
    mb_spin_unlock(&g_nic_reg_lock);
    return n;
}

mb_nic_dev_t *MB_NULLABLE mb_nic_get(size_t idx) MB_REQUIRES(!&g_nic_reg_lock) {
    size_t seen = 0U;
    mb_nic_dev_t *found = nullptr;
    mb_spin_lock(&g_nic_reg_lock);
    for (size_t i = 0U; i < MB_NIC_MAX_DEVS; i++) {
        if (g_nics[i] != nullptr) {
            if (seen == idx) {
                found = g_nics[i];
                break;
            }
            seen++;
        }
    }
    mb_spin_unlock(&g_nic_reg_lock);
    return found;
}

mb_nic_dev_t *MB_NULLABLE mb_nic_primary(void) MB_REQUIRES(!&g_nic_reg_lock) {
    return mb_nic_get(0U);
}

const char *MB_NONNULL mb_nic_name(const mb_nic_dev_t *MB_NONNULL nic) {
    return nic->name;
}

const char *MB_NONNULL mb_nic_desc(const mb_nic_dev_t *MB_NONNULL nic) {
    return (nic->desc[0] != '\0') ? nic->desc : nic->name;
}

void mb_nic_get_mac(const mb_nic_dev_t *MB_NONNULL nic, uint8_t out_mac[MB_NONNULL static 6]) {
    memcpy(out_mac, nic->mac, 6U);
}

bool mb_nic_link_up(const mb_nic_dev_t *MB_NONNULL nic) {
    if (nic->lease->state != MB_LEASE_LIVE) {
        return false;
    }
    return nic->ops->link_up(nic);
}

mb_lease_t *MB_NONNULL mb_nic_lease(mb_nic_dev_t *MB_NONNULL nic) {
    return nic->lease;
}

void mb_nic_set_callbacks(mb_nic_dev_t *MB_NONNULL nic, mb_nic_rx_cb_t MB_NULLABLE rx_cb,
                          mb_nic_detach_cb_t MB_NULLABLE detach_cb, void *MB_NULLABLE ctx) {
    nic->ops->set_callbacks(nic, rx_cb, detach_cb, ctx);
}

mb_errno_t mb_nic_tx_raw(mb_nic_dev_t *MB_NONNULL nic, const uint8_t *MB_NONNULL frame,
                         size_t len) {
    return nic->ops->tx_raw(nic, frame, len);
}

mb_errno_t mb_nic_force_unbind(mb_nic_dev_t *MB_NONNULL nic, uint32_t *MB_NULLABLE out_ledger_rem) {
    mb_lease_t *lease = nic->lease;
    mb_lease_end(lease, MB_END_ASKED);
    if (out_ledger_rem != nullptr) {
        *out_ledger_rem = mb_lease_ledger_count(lease);
    }
    return MB_OK;
}
