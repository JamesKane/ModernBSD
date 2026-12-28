# SPDX-License-Identifier: BSD-2-Clause

mb_c_module(drivers
  LAYER 4
  PUBLIC_INCLUDE "${CMAKE_CURRENT_SOURCE_DIR}/include"
  SOURCES
    src/pci.c
    src/virtio_blk.c
    src/virtio_rng.c
    src/virtio_net.c
  DEPS foundation core lib_core
)
