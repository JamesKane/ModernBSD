# Track H Bring-Up & Verification Report: Input, USB HID, & Sound

*Completed: 2026-12-30 across `amd64`, `arm64`, and `riscv64`.*

## Summary

Track H delivers ModernBSD's complete native C23 input, USB HID, and OSS sound subsystems with zero raw-boundary escapes and zero kernel floating-point operations:

- **H1 (`/dev/input` + VirtIO Input):**
  - Verbatim FreeBSD 16 `dev/evdev/input.h` + `dev/evdev/input-event-codes.h` imported via `./mb abi` with layout `static_assert`s.
  - Pure Layer 2 `lib/input` (`lib/src/input.c`): evdev event ring with `SYN_DROPPED` overflow detection, bitset helpers, complete USB HID Usage Page `0x07` → `evdev` `KEY_*` + ASCII translation, bounded USB HID Report Descriptor parser (`mb_hid_rdesc_parse`), and report decoders for keyboards, mice, touchpads/tablets, and gamepads.
  - Zero-raw Layer 4 PCI `virtio-input` driver (`drivers/src/virtio_input.c`, `0x1af4:0x1052`) supporting up to 8 concurrent VirtIO 1.0 modern input devices (`virtio-keyboard-pci`, `virtio-mouse-pci`, `virtio-tablet-pci`, `virtio-multitouch-pci`) under `mb_lease_t` + IOMMU DMA + MSI-X/INTx.
  - Layer 5 multi-client `/dev/input/eventN` fan-out service (`services/input/input_svc.c`) implementing blocking & non-blocking `read(2)`, `write(2)`, `poll(2)`, `kqueue(2)` (`EVFILT_READ`), exclusive `EVIOCGRAB`, per-FD `EVIOCREVOKE`, and full FreeBSD `EVIOC*` ioctl dispatch.
- **H2 (USB HID under xHCI):**
  - Upgraded `drivers/src/xhci.c` to support up to 8 simultaneous USB HID devices per controller (`ukbd`, `ums`, `umt`, `ugame`), fetching and parsing HID report descriptors via `lib/input`, falling back cleanly to boot protocol for keyboards and mice, exposing `/dev/input/eventN` for every device while preserving M6 `/dev/ukbd0` + console TTY support.
- **H3 (`/dev/dsp`, `/dev/mixer`, `/dev/sndstat` + VirtIO Sound, Intel HDA, USB Audio):**
  - Verbatim FreeBSD 16 `sys/soundcard.h` imported via `./mb abi`.
  - Pure Layer 2 `lib/sound` (`lib/src/sound.c`): PCM format conversion (`AFMT_U8`, `AFMT_S16_LE`, `AFMT_S16_BE`, `AFMT_S24_LE`, `AFMT_S32_LE`), integer stereo volume scaling and saturating multi-stream `vchan` mixer (zero floating point), checked fragment geometry, Intel HDA stream format / CORB verb / pin-config parsers, and USB Audio Class (UAC 1.0/2.0) configuration descriptor parser.
  - Three zero-raw Layer 4 drivers under L3 leases and IOMMU DMA:
    1. PCI `virtio-sound` (`drivers/src/virtio_snd.c`, `0x1af4:0x1059`, `vtsnd0` → `pcm0`): `controlq` `PCM_INFO`/`SET_PARAMS`/`PREPARE`/`START`/`STOP`/`RELEASE` + `txq`/`rxq` streaming.
    2. PCI Intel HD Audio (`drivers/src/hda.c`, class `0x04/0x03`, `hdac0` → `pcm1`): `GCTL.CRST` reset, `STATESTS` codec discovery, CORB/RIRB verb enumeration (AFG/DAC/ADC/Pin configuration), and BDL DMA streaming.
    3. USB Audio Class (`drivers/src/xhci.c`, `uaudio0` → `pcm2`): UAC descriptor parsing, alternate interface selection, and PCM playback/capture.
  - Layer 5 OSS service (`services/sound/sound_svc.c`) exposing `/dev/dsp`, `/dev/dspN`, `/dev/mixer`, `/dev/mixerN`, and `/dev/sndstat`, with concurrent multi-client `vchan` mixing, full-duplex playback/capture, `poll(2)`/`kqueue(2)`, and FreeBSD `SNDCTL_DSP_*`, `SOUND_MIXER_*`, and OSSv4 `SNDCTL_SYSINFO`/`AUDIOINFO`/`MIXERINFO` ioctls.

## Verification Results (2026-12-30)

| Check | Result |
|---|---|
| `./mb check` | PASS (SPDX, layer includes, `.S` rules, `raw-boundary.tsv` — 0 raw lines in L2/L4/L5/non-ABI L6) |
| `./mb test` | PASS (`abi --check`, 4 positive × 3 ISAs + 9 negative probes, 8/8 host ASan/UBSan suites including `lib/input` + `lib/sound`, and **30 `check/` concurrency models catching 33/33 planted bugs**) |
| `fuzz_h` (`libFuzzer` + ASan/UBSan) | PASS (50,000 runs, 0 crashes/UB/leaks) |
| `./mb avtest` (`amd64`, `arm64`, `riscv64`) | PASS on all 3 ISAs: 6 `/dev/input/event*` devices (`virtio-keyboard/mouse/tablet` + `usb-kbd/mouse/tablet`), `EVIOC*` + `EVIOCGRAB` + `EVIOCREVOKE`, live HMP `sendkey`/`mouse_move`/`mouse_button` delivered via `kqueue`, `/dev/sndstat` listing `vtsnd0` + `hdac0` + `uaudio0`, full-duplex playback/capture + mixer + `poll` + concurrent `vchan` mixing, and live open-FD forced unbinds of `virtio-input`, `vtsnd0`, and `hdac0` returning `ENXIO` with `ledger_rem == 0` |
| Regressions (`./mb boot`, `./mb metaltest`, `./mb heterotest`) | PASS across `amd64`, `arm64`, and `riscv64` |
