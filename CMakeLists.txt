# SPDX-License-Identifier: BSD-2-Clause
cmake_minimum_required(VERSION 3.29)

option(MB_HOST_BUILD "Build host-side C23 unit tests and compiler probes" OFF)

if(MB_HOST_BUILD)
  project(modernbsd-host LANGUAGES C)
  set(CMAKE_EXPORT_COMPILE_COMMANDS ON)
  enable_testing()
  add_subdirectory(tests)
  return()
endif()

if(NOT CMAKE_TOOLCHAIN_FILE)
  message(FATAL_ERROR "Configure with a preset (cmake --preset amd64 | arm64 | riscv64 | host) or use ./mb")
endif()

project(modernbsd LANGUAGES C ASM)
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)
list(APPEND CMAKE_MODULE_PATH "${CMAKE_CURRENT_SOURCE_DIR}/cmake")
include(ModernModule)

add_subdirectory(foundation)
add_subdirectory(contract/abi)
add_subdirectory(arch)
add_subdirectory(lib)
add_subdirectory(machine)
add_subdirectory(core)
add_subdirectory(drivers)
add_subdirectory(services)
add_subdirectory(contract/syscall)
add_subdirectory(image)
mb_write_modules()
