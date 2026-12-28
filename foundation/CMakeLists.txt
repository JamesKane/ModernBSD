# SPDX-License-Identifier: BSD-2-Clause
mb_c_module(foundation
  LAYER 0
  SOURCES src/foundation_stub.c src/mem.c src/sync.c src/log.c
  PUBLIC_INCLUDE "${CMAKE_CURRENT_SOURCE_DIR}/include" "${CMAKE_CURRENT_SOURCE_DIR}/generated"
)
