# SPDX-License-Identifier: BSD-2-Clause
mb_c_module(arch
  LAYER 1
  SOURCES src/arch_stub.c src/boot_info.c
  PUBLIC_INCLUDE "${CMAKE_CURRENT_SOURCE_DIR}/include"
  DEPS foundation abi_loader
)
