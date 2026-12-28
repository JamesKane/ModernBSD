# SPDX-License-Identifier: BSD-2-Clause
mb_c_module(arch
  LAYER 1
  SOURCES
    src/arch_stub.c
    src/boot_info.c
    src/mmu_layouts.c
    src/mmu_ops.c
    src/percpu.c
    src/platform_hw.c
    src/trap.c
    src/user.c
  PUBLIC_INCLUDE "${CMAKE_CURRENT_SOURCE_DIR}/include"
  DEPS foundation abi_loader
)
