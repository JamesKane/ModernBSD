# SPDX-License-Identifier: BSD-2-Clause

mb_c_module(machine
  LAYER 2
  PUBLIC_INCLUDE "${CMAKE_CURRENT_SOURCE_DIR}/include"
  SOURCES
    src/fdt.c
    src/acpi.c
    src/corrections.c
    src/resolve.c
  DEPS foundation lib_core
)
