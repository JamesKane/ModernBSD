# SPDX-License-Identifier: BSD-2-Clause

mb_c_module(drivers
  LAYER 4
  PUBLIC_INCLUDE "${CMAKE_CURRENT_SOURCE_DIR}/include"
  SOURCES
    src/pci.c
    src/nic_core.c
    src/virtio_blk.c
    src/virtio_rng.c
    src/virtio_net.c
    src/nvme.c
    src/ahci.c
    src/e1000.c
    src/rge.c
    src/bge.c
    src/xhci.c
    src/sdhci.c
    src/platform_bus.c
    src/spacemit.c
    src/qcom.c
    src/jh7110.c
    src/asmc.c
    src/b650e.c
    src/accel_core.c
    src/fwfb.c
    src/virtio_gpu.c
    src/sky1_display.c
    src/panthor.c
    src/radeon.c
    src/i915.c
    src/adreno.c
    src/nova.c
    src/sky1_media.c
    src/input_core.c
    src/virtio_input.c
    src/sound_core.c
    src/virtio_snd.c
    src/hda.c
  DEPS foundation core lib_core machine
)
