/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026, James R Kane */
/*
 * Layer 2 Pure C23 Input & USB HID Core (docs/lld/input.md).
 * Zero raw-boundary lines, zero floating-point, host ASan/UBSan & fuzzable.
 */

#ifndef MB_LIB_INPUT_H
#define MB_LIB_INPUT_H

#include <mb/types.h>

/* ---------------- Evdev Wire Constants (matching FreeBSD dev/evdev/input-event-codes.h) ---------------- */

constexpr uint16_t MB_EV_SYN = 0x00U;
constexpr uint16_t MB_EV_KEY = 0x01U;
constexpr uint16_t MB_EV_REL = 0x02U;
constexpr uint16_t MB_EV_ABS = 0x03U;
constexpr uint16_t MB_EV_MSC = 0x04U;
constexpr uint16_t MB_EV_SW = 0x05U;
constexpr uint16_t MB_EV_LED = 0x11U;
constexpr uint16_t MB_EV_REP = 0x14U;
constexpr uint16_t MB_EV_MAX = 0x1fU;

constexpr uint16_t MB_SYN_REPORT = 0x00U;
constexpr uint16_t MB_SYN_CONFIG = 0x01U;
constexpr uint16_t MB_SYN_MT_REPORT = 0x02U;
constexpr uint16_t MB_SYN_DROPPED = 0x03U;

constexpr uint16_t MB_REL_X = 0x00U;
constexpr uint16_t MB_REL_Y = 0x01U;
constexpr uint16_t MB_REL_Z = 0x02U;
constexpr uint16_t MB_REL_HWHEEL = 0x06U;
constexpr uint16_t MB_REL_WHEEL = 0x08U;
constexpr uint16_t MB_REL_MAX = 0x0fU;

constexpr uint16_t MB_ABS_X = 0x00U;
constexpr uint16_t MB_ABS_Y = 0x01U;
constexpr uint16_t MB_ABS_Z = 0x02U;
constexpr uint16_t MB_ABS_RX = 0x03U;
constexpr uint16_t MB_ABS_RY = 0x04U;
constexpr uint16_t MB_ABS_RZ = 0x05U;
constexpr uint16_t MB_ABS_HAT0X = 0x10U;
constexpr uint16_t MB_ABS_HAT0Y = 0x11U;
constexpr uint16_t MB_ABS_PRESSURE = 0x18U;
constexpr uint16_t MB_ABS_MT_SLOT = 0x2fU;
constexpr uint16_t MB_ABS_MT_TOUCH_MAJOR = 0x30U;
constexpr uint16_t MB_ABS_MT_POSITION_X = 0x35U;
constexpr uint16_t MB_ABS_MT_POSITION_Y = 0x36U;
constexpr uint16_t MB_ABS_MT_TRACKING_ID = 0x39U;
constexpr uint16_t MB_ABS_MAX = 0x3fU;

constexpr uint16_t MB_BTN_LEFT = 0x110U;
constexpr uint16_t MB_BTN_RIGHT = 0x111U;
constexpr uint16_t MB_BTN_MIDDLE = 0x112U;
constexpr uint16_t MB_BTN_SIDE = 0x113U;
constexpr uint16_t MB_BTN_EXTRA = 0x114U;
constexpr uint16_t MB_BTN_SOUTH = 0x130U;
constexpr uint16_t MB_BTN_EAST = 0x131U;
constexpr uint16_t MB_BTN_NORTH = 0x133U;
constexpr uint16_t MB_BTN_WEST = 0x134U;
constexpr uint16_t MB_BTN_TL = 0x136U;
constexpr uint16_t MB_BTN_TR = 0x137U;
constexpr uint16_t MB_BTN_TL2 = 0x138U;
constexpr uint16_t MB_BTN_TR2 = 0x139U;
constexpr uint16_t MB_BTN_SELECT = 0x13aU;
constexpr uint16_t MB_BTN_START = 0x13bU;
constexpr uint16_t MB_BTN_MODE = 0x13cU;
constexpr uint16_t MB_BTN_THUMBL = 0x13dU;
constexpr uint16_t MB_BTN_THUMBR = 0x13eU;
constexpr uint16_t MB_BTN_TOUCH = 0x14aU;
constexpr uint16_t MB_BTN_TOOL_FINGER = 0x145U;
constexpr uint16_t MB_KEY_MAX = 0x2ffU;

constexpr uint16_t MB_BUS_PCI = 0x01U;
constexpr uint16_t MB_BUS_USB = 0x03U;
constexpr uint16_t MB_BUS_VIRTUAL = 0x06U;

constexpr uint16_t MB_INPUT_PROP_POINTER = 0x00U;
constexpr uint16_t MB_INPUT_PROP_DIRECT = 0x01U;
constexpr uint16_t MB_INPUT_PROP_BUTTONPAD = 0x02U;

enum mb_input_dev_kind : uint8_t {
    MB_INPUT_KIND_KEYBOARD = 0,
    MB_INPUT_KIND_MOUSE = 1,
    MB_INPUT_KIND_TOUCHPAD = 2,
    MB_INPUT_KIND_TABLET = 3,
    MB_INPUT_KIND_GAMEPAD = 4,
};

typedef struct {
    uint64_t time_ns;
    uint16_t type;
    uint16_t code;
    int32_t value;
} mb_evdev_event_t;

typedef struct {
    int32_t value;
    int32_t minimum;
    int32_t maximum;
    int32_t fuzz;
    int32_t flat;
    int32_t resolution;
} mb_evdev_absinfo_t;

/* ---------------- Pure C23 Evdev Ring Buffer ---------------- */

constexpr size_t MB_EV_RING_CAP = 256U;

typedef struct {
    mb_evdev_event_t buf[MB_EV_RING_CAP];
    uint32_t head;
    uint32_t tail;
    uint32_t count;
    uint64_t dropped;
    bool overflowed;
} mb_ev_ring_t;

void mb_ev_ring_init(mb_ev_ring_t *MB_NONNULL r);
void mb_ev_ring_push(mb_ev_ring_t *MB_NONNULL r, const mb_evdev_event_t *MB_NONNULL ev);
[[nodiscard]] bool mb_ev_ring_pop(mb_ev_ring_t *MB_NONNULL r, mb_evdev_event_t *MB_NONNULL out);
[[nodiscard]] bool mb_ev_ring_empty(const mb_ev_ring_t *MB_NONNULL r);

/* Bitset helpers for evdev capability masks. */
void mb_ev_bit_set(uint8_t *MB_NONNULL bits, size_t byte_len, uint32_t bit);
void mb_ev_bit_clear(uint8_t *MB_NONNULL bits, size_t byte_len, uint32_t bit);
[[nodiscard]] bool mb_ev_bit_test(const uint8_t *MB_NONNULL bits, size_t byte_len, uint32_t bit);

/* ---------------- USB HID Keycode & ASCII Mapping ---------------- */

/* Translates USB HID Usage Page 0x07 keycode -> evdev KEY_* code (0 if unmapped). */
[[nodiscard]] uint16_t mb_hid_usage_to_evdev_key(uint8_t hid_code);

/* Translates evdev KEY_* + shift/ctrl modifiers -> ASCII byte (0 if non-printable). */
[[nodiscard]] uint8_t mb_evdev_key_to_ascii(uint16_t key_code, bool shift, bool ctrl);

/* ---------------- USB HID Report Descriptor Parser & Decoder ---------------- */

constexpr size_t MB_HID_MAX_FIELDS = 64U;
constexpr size_t MB_HID_MAX_USAGES = 16U;
constexpr size_t MB_HID_MAX_EVENTS_PER_REPORT = 32U;

enum mb_hid_item_flags : uint32_t {
    MB_HID_FLAG_CONSTANT = 1U << 0,
    MB_HID_FLAG_VARIABLE = 1U << 1,
    MB_HID_FLAG_RELATIVE = 1U << 2,
};

typedef struct {
    uint8_t report_id;
    uint16_t bit_offset; /* bit offset after optional report_id byte */
    uint8_t bit_size;    /* 1..32 */
    uint8_t report_count;
    uint16_t usage_page;
    uint16_t usage_min;
    uint16_t usage_max;
    uint16_t usages[MB_HID_MAX_USAGES];
    uint8_t usage_count;
    int32_t logical_min;
    int32_t logical_max;
    uint32_t flags;
} mb_hid_field_t;

typedef struct {
    enum mb_input_dev_kind kind;
    bool has_report_ids;
    uint16_t app_usage_page;
    uint16_t app_usage;
    size_t field_count;
    mb_hid_field_t fields[MB_HID_MAX_FIELDS];
} mb_hid_rdesc_t;

/*
 * Parse a raw USB HID report descriptor into a bounded, validated IR.
 * Rejects truncated/malformed/deeply-nested descriptors cleanly with MB_EINVAL.
 */
[[nodiscard]] mb_errno_t mb_hid_rdesc_parse(const uint8_t *MB_NONNULL data, size_t len,
                                            mb_hid_rdesc_t *MB_NONNULL out);

/*
 * Extract signed or unsigned bitfield from a raw HID report buffer (pure integer).
 */
[[nodiscard]] int32_t mb_hid_extract_bits(const uint8_t *MB_NONNULL report, size_t report_len,
                                          uint32_t bit_offset, uint8_t bit_size, bool is_signed);

/*
 * Decode a raw HID input report using a parsed descriptor into evdev events.
 * Emits up to max_events events (including trailing EV_SYN/SYN_REPORT when > 0).
 */
[[nodiscard]] size_t mb_hid_decode_report(const mb_hid_rdesc_t *MB_NONNULL rd,
                                          const uint8_t *MB_NONNULL report, size_t report_len,
                                          uint64_t time_ns, mb_evdev_event_t *MB_NONNULL out,
                                          size_t max_events);

/*
 * Standard USB Boot Keyboard (8-byte) and Boot Mouse (3..4-byte) report decoders.
 */
[[nodiscard]] size_t mb_hid_decode_boot_kbd(const uint8_t prev_report[static 8],
                                            const uint8_t report[static 8], uint64_t time_ns,
                                            mb_evdev_event_t *MB_NONNULL out, size_t max_events);

[[nodiscard]] size_t mb_hid_decode_boot_mouse(uint8_t prev_buttons,
                                              const uint8_t *MB_NONNULL report, size_t report_len,
                                              uint64_t time_ns, uint8_t *MB_NONNULL out_buttons,
                                              mb_evdev_event_t *MB_NONNULL out, size_t max_events);

#endif /* MB_LIB_INPUT_H */
