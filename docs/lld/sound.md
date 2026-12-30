# LLD: Native OSS Sound Subsystem & Drivers (`sound`)

*Milestone: Track H (H3). Triggers: **I** (shared PCM/mixer driver interface), **C** (concurrent vchan writers vs DMA IRQ vs unbind), **P** (structural port of FreeBSD OSS `/dev/dsp` & `/dev/mixer` contract).*

## 1. Purpose

Provide a native, zero-raw, zero-floating-point C23 audio subsystem implementing FreeBSD's OSS `/dev/dsp`, `/dev/dspN`, `/dev/mixer`, `/dev/mixerN`, and `/dev/sndstat` contract, backed by three zero-raw Layer 4 drivers: PCI `virtio-sound`, PCI Intel HD Audio (`hdac`), and USB Audio Class (`uaudio` on xHCI).

## 2. C23 Types & Tagged States

```c
enum mb_snd_backend_kind : uint8_t {
    MB_SND_BACKEND_VIRTIO = 0,
    MB_SND_BACKEND_HDA = 1,
    MB_SND_BACKEND_USB = 2,
};

enum mb_snd_stream_state : uint8_t {
    MB_SND_IDLE = 0,
    MB_SND_PREPARED = 1,
    MB_SND_RUNNING = 2,
    MB_SND_DRAINING = 3,
    MB_SND_DEAD = 4,
};
```

- **PCM Format & Ring (`lib/sound`):**
  - Supports `AFMT_U8`, `AFMT_S16_LE`, `AFMT_S16_BE`, `AFMT_S24_LE`, `AFMT_S32_LE`, mono (1 ch) and stereo (2 ch), sample rates 8000–192000 Hz (default 48000 Hz, `AFMT_S16_LE`, 2 ch).
  - Integer-only Q15/percentage gain scaling (`0..100` per L/R channel packed as `(right << 8) | left`) and saturating `int32_t` accumulation into `int16_t` for multi-client virtual channel (`vchan`) software mixing — strictly zero floating point.
  - Checked fragment geometry (`frag_size` power of two in `[256, 16384]`, `frag_count` in `[2, 32]`).

## 3. Public Interface & Layering

- **L2 (`lib/include/lib/sound.h`, `lib/src/sound.c`):**
  - PCM format validation, checked frame-size math, fragment parameter calculation.
  - `mb_pcm_ring_t` circular byte ring with `bytes_transferred`, `blocks`, and `audio_buf_info` queries.
  - Pure integer `mb_pcm_convert_to_s16le()`, `mb_pcm_convert_from_s16le()`, `mb_pcm_apply_volume_s16le()`, and saturating `mb_pcm_mix_s16le()`.
  - Intel HDA pure encoders/parsers (`mb_hda_encode_fmt`, `mb_hda_make_verb`, `mb_hda_parse_pin_cfg`).
  - USB Audio Class (UAC 1.0/2.0) configuration descriptor parser (`mb_uac_parse_config`).
- **L4 (`drivers/include/drivers/sound.h`, `drivers/src/sound_core.c`, `virtio_snd.c`, `hda.c`, `xhci.c`):**
  - `mb_sound_dev_t` & `mb_sound_ops_t` (`configure`, `start`, `stop`, `submit_play`, `capture_rec`, `set_mixer`).
  - `drivers/src/virtio_snd.c`: VirtIO 1.0 modern PCI Sound (`0x1af4:0x1059`) with `controlq`, `eventq`, `txq`, `rxq`, querying `PCM_INFO` and executing `SET_PARAMS`/`PREPARE`/`START`/`STOP`/`RELEASE` over coherent IOMMU DMA.
  - `drivers/src/hda.c`: Intel HD Audio PCI (`0x04/0x03`, ICH6/ICH9/generic) performing `GCTL.CRST` reset, `STATESTS` codec discovery, CORB/RIRB verb execution (AFG/DAC/ADC/Pin configuration), BDL stream setup, and DMA playback/capture.
  - `drivers/src/xhci.c`: USB Audio Class (`0x01/0x01` + `0x01/0x02`) discovery via `mb_uac_parse_config()`, alternate interface selection, and PCM stream registration (`uaudio0`).
- **L5 (`services/include/services/sound.h`, `services/sound/sound_svc.c`):**
  - Per-device OSS audio engine with software vchan mixing (up to 8 simultaneous client streams per `pcmN`), full duplex playback + capture rings, mixer control state (`VOLUME`, `PCM`, `MIC`, `RECLEV`, `IGAIN`, `OGAIN`, `RECSRC`), and `/dev/sndstat` text generator matching FreeBSD's `cat /dev/sndstat` layout.
  - Blocking & non-blocking `read(2)`/`write(2)`, `poll(2)`, and `kqueue(2)` (`EVFILT_READ` / `EVFILT_WRITE`).
- **L6 (`contract/syscall/src/sys_vfs.c`, `sys_sysctl.c`, `services/vfs/devfs.c`):**
  - Imported verbatim FreeBSD 16 `sys/soundcard.h`.
  - `/dev/dsp`, `/dev/dspN`, `/dev/mixer`, `/dev/mixerN`, and `/dev/sndstat` in `devfs`.
  - OSS ioctl dispatch (`'P'`, `'M'`, `'X'` groups), `hw.snd.default_unit`, `hw.snd.verbose`, `hw.snd.maxautovchans`, `dev.pcm.<N>.*`, `hw.mb.sound.*`, and `debug.mb.sound.unbind`.

## 4. Ownership, Lifetimes, & Lock Ordering

- `MB_RANK_SOUND = 24` guards L5 DSP/mixer client state and software rings (strictly below `MB_RANK_KQUEUE = 25` and L4 driver locks `MB_RANK_HDA = 35`, `MB_RANK_VIRTIO_SND = 35`, `MB_RANK_XHCI = 35`).
- Hardware DMA rings, CORB/RIRB, BDL, and virtqueues are exclusively owned by each driver's `mb_lease_t` under IOMMU `mb_memview_t`.
- On unbind, the driver halts DMA streams, unregisters `mb_sound_dev_t` (waking blocked readers/writers with `MB_ENXIO`), frees all DMA/IRQ/MMIO grants, and leaves `ledger_rem == 0`.

## 5. Failure Handling

- Unsupported sample formats, invalid channel counts, or out-of-range rates are negotiated cleanly per OSS specification (`SNDCTL_DSP_SETFMT` / `SPEED` / `CHANNELS` return the closest supported hardware/vchan value or `MB_EINVAL` for invalid requests).
- Playback underruns emit silence rather than stale DMA memory; capture overruns drop oldest unread frames and increment `xruns`.
- Mid-stream device unbind fails in-flight operations cleanly with `MB_ENXIO` without hanging callers or leaking DMA buffers.

## 6. Verification Plan

- Host ASan/UBSan tests (`tests/test_lib.c`) for PCM conversions, saturating integer mixer, volume scaling, fragment geometry, HDA verb/format/pin-cfg helpers, and UAC descriptor parsing.
- `check/` Model 30 (`sound-vchan-dma-unbind`) verifying concurrent OSS playback writes, DMA completion IRQ, and forced device unbind (with planted bug).
- 50,000-run `libFuzzer` + ASan/UBSan campaign (`tests/fuzz_h.c`) fuzzing HDA/UAC parsers and PCM mixer routines.
- Live 3-ISA QEMU `./mb avtest` with `virtio-sound-pci`, `intel-hda` + `hda-duplex`, and `usb-audio` (on `-audiodev none,id=snd0`), verifying `/dev/sndstat`, `/dev/dsp*`, `/dev/mixer*`, concurrent vchan mixing, full-duplex playback/capture, OSS ioctls, `poll`/`kqueue`, and forced unbind (`ledger_rem == 0`).

## 7. Non-Goals

- Kernel-space floating-point DSP filters or arbitrary-ratio polyphase FIR resamplers (integer linear/fixed-point only).
- Raw MIDI sequencer (`/dev/midi*`) and legacy ISA SoundBlaster/AC97 hardware.
