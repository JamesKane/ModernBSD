#!/bin/sh
set -eu
echo "=== Track H: /dev/input & /dev/dsp inspection ==="
ls -la /dev/input
ls -la /dev/dsp* /dev/mixer* /dev/sndstat
sysctl hw.mb.input.devices hw.mb.input.virtio_devices hw.mb.input.usb_hid_devices \
       hw.mb.sound.devices hw.mb.sound.virtio_snd hw.mb.sound.hda hw.mb.sound.usb_audio \
       hw.snd.default_unit hw.snd.maxautovchans
/mb/h_av_test
echo "=== TRACK_H_INSPECT_OK ==="
