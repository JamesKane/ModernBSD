/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026, James R Kane */
/*
 * Layer 4 Zero-Raw USB xHCI 1.1 Host Controller, HID Boot Keyboard (ukbd0),
 * Hub, and BOT/SCSI Mass Storage (da0) Interface (docs/lld/usb.md).
 */

#ifndef MB_DRIVERS_USB_H
#define MB_DRIVERS_USB_H

#include <drivers/pci.h>
#include <mb/types.h>

typedef void (*mb_usb_kbd_cb_t)(uint8_t ch);

typedef struct {
    uint32_t controllers;
    uint32_t devices_attached;
    uint32_t keyboards;
    uint32_t mice;
    uint32_t tablets;
    uint32_t gamepads;
    uint32_t audio_devs;
    uint32_t disks;
    uint32_t hubs;
    uint64_t kbd_keys_rx;
} mb_usb_stats_t;

[[nodiscard]] mb_errno_t mb_xhci_attach(const mb_pci_dev_t *MB_NONNULL d);
[[nodiscard]] mb_errno_t mb_xhci_force_unbind(uint32_t unit,
                                              uint32_t *MB_NONNULL out_ledger_rem);

/* Register callback invoked on decoded ASCII/control keystrokes from ukbd0. */
void mb_usb_set_kbd_callback(mb_usb_kbd_cb_t MB_NULLABLE cb);

/* Non-blocking read from /dev/ukbd0 decoded keystroke ring. */
size_t mb_usb_kbd_read(uint8_t *MB_NONNULL out, size_t max_len);
bool mb_usb_kbd_ready(void);

void mb_usb_get_stats(mb_usb_stats_t *MB_NONNULL out);

#endif /* MB_DRIVERS_USB_H */
