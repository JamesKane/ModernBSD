# SPDX-License-Identifier: BSD-2-Clause

mb_c_module(zfs_contract
  LAYER 6
  PUBLIC_INCLUDE "${CMAKE_CURRENT_SOURCE_DIR}/include"
  SOURCES
    src/zfs_ioctl.c
    src/zfs_sysctl.c
  DEPS foundation arch lib_core core services
)
