# SPDX-License-Identifier: BSD-2-Clause

mb_c_module(lib_core
  LAYER 2
  PUBLIC_INCLUDE "${CMAKE_CURRENT_SOURCE_DIR}/include"
  SOURCES
    src/maps.c
    src/archive.c
    src/elf.c
    src/signals.c
    src/lease.c
    src/epoch.c
    src/geom.c
    src/ufs.c
    src/msdos.c
    src/nvlist.c
    src/zfs.c
    src/zfs_zstd.c
    src/zfs_write.c
    src/netparse.c
    src/tcp.c
    src/aml.c
    src/sched.c
    src/power.c
    src/accel.c
    src/input.c
    src/sound.c
    src/kld.c
    src/panthor.c
    src/radeon.c
    src/i915.c
    src/adreno.c
    src/nova.c
    src/jail.c
    src/security.c
    src/pf.c
    src/dma_safety.c
    src/qcom.c
    src/m10_boards.c
    src/m11_dev.c
  DEPS foundation
)
