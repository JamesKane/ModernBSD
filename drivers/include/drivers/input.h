/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026, James R Kane */
/*
 * Layer 4 Zero-Raw Input Device Registry & Driver Interface (docs/lld/input.md).
 */

#ifndef MB_DRIVERS_INPUT_H
#define MB_DRIVERS_INPUT_H

#include <core/lease.h>
#include <drivers/pci.h>
#include <lib/input.h>
#include <mb/types.h>
#include <stdatomic.h>

constexpr size_t MB_INPUT_MAX_DEVS = 16U;

typedef struct mb_input_dev mb_input_dev_t;

struct mb_input_dev {
    uint32_t unit; /* /dev/input/event<unit> */
    bool active;
    enum mb_input_dev_kind kind;
    uint16_t bustype;
    uint16_t vendor;
    uint16_t product;
    uint16_t version;
    char name[64];
    char phys[64];
    char uniq[32];

    uint8_t ev_bits[4];
    uint8_t key_bits[96]; /* covers 0..767 */
    uint8_t rel_bits[4];
    uint8_t abs_bits[8];
    uint8_t prop_bits[4];
    uint8_t key_state[96];
    mb_evdev_absinfo_t absinfo[64];
    uint32_t repeat_delay_ms;
    uint32_t repeat_period_ms;

    mb_lease_t *MB_NULLABLE lease;
    atomic_uint_least64_t events_rx;
    void *MB_NULLABLE drv_priv;
};

typedef void (*mb_input_event_cb_t)(uint32_t unit, const mb_evdev_event_t *MB_NONNULL ev);
typedef void (*mb_input_unbind_cb_t)(uint32_t unit);
typedef void (*mb_input_console_char_cb_t)(uint8_t ch);

typedef struct {
    uint32_t devices_active;
    uint32_t virtio_devices;
    uint32_t usb_hid_devices;
    uint64_t total_events;
    uint32_t unbinds;
} mb_input_stats_t;

[[nodiscard]] mb_errno_t mb_input_register(mb_input_dev_t *MB_NONNULL dev);
void mb_input_unregister(mb_input_dev_t *MB_NONNULL dev);
mb_input_dev_t *MB_NULLABLE mb_input_get(uint32_t unit);
size_t mb_input_count(void);

/* Push an input event from L4 driver IRQ/worker context to L5 evdev clients. */
void mb_input_push_event(mb_input_dev_t *MB_NONNULL dev, uint16_t type, uint16_t code,
                         int32_t value);

/* L5 service hook registration. */
void mb_input_set_callbacks(mb_input_event_cb_t MB_NULLABLE on_event,
                            mb_input_unbind_cb_t MB_NULLABLE on_unbind,
                            mb_input_console_char_cb_t MB_NULLABLE on_console_char);

/* Trigger 10-step lease unbind on input device unit (returns ledger remainder). */
[[nodiscard]] mb_errno_t mb_input_force_unbind(uint32_t unit,
                                               uint32_t *MB_NONNULL out_ledger_rem);

void mb_input_get_stats(mb_input_stats_t *MB_NONNULL out);

/* PCI VirtIO Input driver probe hook (called by pci.c). */
[[nodiscard]] mb_errno_t mb_virtio_input_attach(const mb_pci_dev_t *MB_NONNULL d);

#endif /* MB_DRIVERS_INPUT_H */
