/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026, James R Kane */
/*
 * Layer 5 Evdev (/dev/input/eventN) Multi-Client Service Interface
 * (docs/lld/input.md). Zero raw-boundary lines.
 */

#ifndef MB_SERVICES_INPUT_H
#define MB_SERVICES_INPUT_H

#include <core/exec.h>
#include <drivers/input.h>
#include <lib/input.h>
#include <mb/types.h>

typedef struct mb_evdev_client mb_evdev_client_t;

void mb_input_service_init(void);

[[nodiscard]] mb_errno_t mb_evdev_open(uint32_t unit, mb_evdev_client_t *MB_NULLABLE *MB_NONNULL out);
void mb_evdev_retain(mb_evdev_client_t *MB_NONNULL cl);
void mb_evdev_release(mb_evdev_client_t *MB_NONNULL cl);

[[nodiscard]] uint32_t mb_evdev_unit(const mb_evdev_client_t *MB_NONNULL cl);
[[nodiscard]] bool mb_evdev_is_revoked(const mb_evdev_client_t *MB_NONNULL cl);
[[nodiscard]] int32_t mb_evdev_clockid(const mb_evdev_client_t *MB_NONNULL cl);
void mb_evdev_set_clockid(mb_evdev_client_t *MB_NONNULL cl, int32_t clockid);

[[nodiscard]] mb_errno_t mb_evdev_grab(mb_evdev_client_t *MB_NONNULL cl, bool grab);
void mb_evdev_revoke(mb_evdev_client_t *MB_NONNULL cl);

/*
 * Read up to `max_events` native evdev events (blocks unless nonblock=true).
 * Returns MB_ENXIO if device was unbound or client was revoked.
 */
[[nodiscard]] mb_errno_t mb_evdev_read_events(mb_evdev_client_t *MB_NONNULL cl,
                                              mb_evdev_event_t *MB_NONNULL out, size_t max_events,
                                              bool nonblock, size_t *MB_NONNULL out_count,
                                              mb_sleepable_t *MB_NONNULL ctx) MB_REQUIRES(ctx);

/*
 * Inject an event (used by write(2) on /dev/input/eventN for LED/event injection).
 */
[[nodiscard]] mb_errno_t mb_evdev_write_event(mb_evdev_client_t *MB_NONNULL cl, uint16_t type,
                                              uint16_t code, int32_t value);

[[nodiscard]] uint16_t mb_evdev_poll(mb_evdev_client_t *MB_NONNULL cl, uint16_t events);

#endif /* MB_SERVICES_INPUT_H */
