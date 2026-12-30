# LLD: Input Subsystem & USB HID (`input`)

*Milestone: Track H (H1 + H2). Triggers: **I** (shared `/dev/input` evdev driver/service interface), **C** (IRQ producer vs multi-client fan-out, grab/revoke, and lease unbind).*

## 1. Purpose

Provide a native, zero-raw C23 input subsystem implementing FreeBSD's `/dev/input/eventN` (`evdev`) userland contract, VirtIO PCI input devices (H1: `virtio-keyboard-pci`, `virtio-mouse-pci`, `virtio-tablet-pci`, `virtio-multitouch-pci`), and full USB HID class support under xHCI (H2: keyboards, mice, touchpads/tablets, and game controllers) with strict L3 lease lifetimes and zero raw-boundary escapes.

## 2. C23 Types & Tagged States

```c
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
```

- **HID Report Descriptor IR (`lib/input`):**
  - `mb_hid_field_t`: validated bit offset, bit size (1..32), count, usage page, usage min/max, logical min/max, flags (relative/absolute/variable/array), report ID.
  - `mb_hid_rdesc_t`: bounded parsed report descriptor (max 64 fields, max nesting depth 8) classifying the device as keyboard, mouse, touchpad/MT, tablet, or gamepad.
  - Strictly integer, zero floating-point, zero raw pointer casts, fuzz-tested against malformed descriptors.

## 3. Public Interface & Layering

- **L2 (`lib/include/lib/input.h`, `lib/src/input.c`):**
  - Pure C23 `mb_ev_ring_t` circular event queue with `SYN_DROPPED` overflow detection.
  - Full USB HID Usage Page `0x07` → FreeBSD `evdev` `KEY_*` table and ASCII/control translator.
  - `mb_hid_rdesc_parse()` and `mb_hid_decode_report()` covering keyboards, mice, multitouch touchpads (`ABS_MT_SLOT`, `ABS_MT_TRACKING_ID`, `ABS_MT_POSITION_X/Y`), tablets, and game controllers (`BTN_GAMEPAD` / `ABS_HAT0X/Y` / analog sticks).
  - VirtIO input wire event and config helper decoders.
- **L4 (`drivers/include/drivers/input.h`, `drivers/src/input_core.c`, `drivers/src/virtio_input.c`, `drivers/src/xhci.c`):**
  - `mb_input_dev_t`: device descriptor registered under its driver's `mb_lease_t` with `bustype`, `vendor`, `product`, `version`, `name`, `phys`, `uniq`, capability bitmaps (`ev_bits`, `key_bits`, `rel_bits`, `abs_bits`, `prop_bits`), and `absinfo[64]`.
  - `mb_input_register()` / `mb_input_unregister()` / `mb_input_push_event()` / `mb_input_force_unbind()`.
  - `drivers/src/virtio_input.c`: zero-raw VirtIO 1.0 modern PCI input driver (`0x1af4:0x1052`) supporting up to 8 concurrent devices (`virtio-keyboard`, `virtio-mouse`, `virtio-tablet`, `virtio-multitouch`) over `mb_live_regs_t` + IOMMU DMA `eventq` + MSI-X/INTx.
  - `drivers/src/xhci.c`: multi-device USB HID enumeration (up to 8 HID interfaces per controller), `GET_DESCRIPTOR(REPORT)` parsing via `lib/input`, boot-protocol fallback, and lease-owned interrupt-IN polling threads feeding `/dev/input/eventN` (plus console TTY for keyboards).
- **L5 (`services/include/services/input.h`, `services/input/input_svc.c`):**
  - Multi-client fan-out (`mb_evdev_client_t`) per registered `mb_input_dev_t`.
  - Exclusive `EVIOCGRAB` (routes events solely to the grabbing client while held; auto-released on close) and `EVIOCREVOKE` (permanently silences one client FD).
  - `read(2)` (blocking & `O_NONBLOCK`, returning exact multiples of `sizeof(struct input_event)`), `write(2)` (LED/event injection), `poll(2)`, and `kqueue(2)` (`EVFILT_READ`).
- **L6 (`contract/syscall/src/sys_vfs.c`, `sys_sysctl.c`, `services/vfs/devfs.c`):**
  - Imported verbatim FreeBSD 16 `dev/evdev/input.h` and `dev/evdev/input-event-codes.h`.
  - `/dev/input/eventN` nodes in `devfs`, `EVIOC*` ioctl dispatch (`'E'` group), `devd` notifications, and `kern.evdev.input.<N>.*` / `hw.mb.input.*` / `debug.mb.input.unbind` sysctls.

## 4. Ownership, Lifetimes, & Lock Ordering

- `MB_RANK_INPUT = 24` guards the L5 client fan-out registry and per-client event rings (strictly below `MB_RANK_KQUEUE = 25` and `MB_RANK_XHCI = 35` / `MB_RANK_VIRTIO_INPUT = 35`).
- Event delivery from L4 IRQ handlers never sleeps and never acquires a lower-ranked lock; IRQ handlers release their driver spinlock before invoking `mb_input_push_event()`.
- On device unbind (`mb_lease_end`), the driver stops hardware/DMA, unregisters `mb_input_dev_t` (marking all open clients revoked and waking blocked `read`/`poll`/`kqueue` waiters with `POLLHUP`/`MB_ENXIO`), and drains the lease ledger to `0`.

## 5. Failure Handling

- Ring overflow on a slow client drops oldest queued events and enqueues a single `(EV_SYN, SYN_DROPPED, 0)` marker per FreeBSD/Linux evdev semantics.
- Malformed HID report descriptors or out-of-range usages are rejected cleanly without out-of-bounds reads or infinite loops; boot-protocol HID keyboards/mice fall back to standard 8-byte / 4-byte boot report layouts.
- Unbind while clients hold open FDs returns `MB_ENXIO` on subsequent reads/ioctls and frees all DMA/IRQ/MMIO grants cleanly.

## 6. Verification Plan

- Host ASan/UBSan tests (`tests/test_lib.c`) for HID report descriptor parsing (keyboard, mouse, touchpad/MT, gamepad), bitfield extraction, USB→evdev keycode mapping, and `SYN_DROPPED` ring behavior.
- `check/` Model 29 (`evdev-grab-unbind`) verifying concurrent IRQ event push, exclusive `EVIOCGRAB`, non-grabbed client read, and lease unbind (with planted bug).
- 50,000-run `libFuzzer` + ASan/UBSan campaign (`tests/fuzz_h.c`) fuzzing HID report descriptor & report decoders.
- Live 3-ISA QEMU `./mb avtest` with `virtio-keyboard-pci`, `virtio-mouse-pci`, `virtio-tablet-pci`, `usb-kbd`, `usb-mouse`, `usb-tablet`, live HMP `sendkey`/`mouse_move`/`mouse_button` injection, `EVIOC*` + `kqueue` verification, and forced unbind (`ledger_rem == 0`).

## 7. Non-Goals

- `uinput` synthetic userspace device creation (may be added later in Track C).
- Force-feedback actuator waveforms beyond returning `EOPNOTSUPP` / `0` effects cleanly.
