# SPDX-License-Identifier: BSD-2-Clause
# Cross-compilation toolchain for ModernBSD kernel targets (amd64, arm64, riscv64)
# using pinned Clang 23 and LLD 23 in ISO C23 freestanding mode.

set(MB_ISA "" CACHE STRING "Target ISA: amd64, arm64, or riscv64")
set(MB_LLVM_BINDIR "/usr/bin" CACHE PATH "Directory containing clang, ld.lld, llvm-ar, llvm-nm")
list(APPEND CMAKE_TRY_COMPILE_PLATFORM_VARIABLES MB_ISA MB_LLVM_BINDIR)

if(NOT MB_ISA MATCHES "^(amd64|arm64|riscv64)$")
  message(FATAL_ERROR "MB_ISA is '${MB_ISA}'. Configure with a preset (cmake --preset amd64) or ./mb build")
endif()

set(_clang "${MB_LLVM_BINDIR}/clang")
set(_lld "${MB_LLVM_BINDIR}/ld.lld")
if(NOT EXISTS "${_clang}" OR NOT EXISTS "${_lld}")
  message(FATAL_ERROR "Clang/LLD not found in ${MB_LLVM_BINDIR}. Set MB_LLVM_BINDIR.")
endif()

execute_process(COMMAND "${_clang}" --version OUTPUT_VARIABLE _clang_ver ERROR_QUIET)
if(NOT _clang_ver MATCHES "clang version 23\\.")
  message(FATAL_ERROR "ModernBSD requires Clang 23 (docs/design/01-c23.md). Found:\n${_clang_ver}")
endif()

execute_process(COMMAND "${_clang}" -print-resource-dir
  OUTPUT_VARIABLE MB_CLANG_RESOURCE_DIR OUTPUT_STRIP_TRAILING_WHITESPACE)
if(NOT EXISTS "${MB_CLANG_RESOURCE_DIR}/include/stdint.h")
  message(FATAL_ERROR "Clang freestanding resource headers not found at ${MB_CLANG_RESOURCE_DIR}/include")
endif()

set(CMAKE_SYSTEM_NAME Generic)
include("${CMAKE_CURRENT_LIST_DIR}/isa/${MB_ISA}.cmake")

set(CMAKE_C_COMPILER "${_clang}")
set(CMAKE_ASM_COMPILER "${_clang}")
set(CMAKE_LINKER "${_lld}")
set(CMAKE_AR "${MB_LLVM_BINDIR}/llvm-ar")
set(CMAKE_RANLIB "${MB_LLVM_BINDIR}/llvm-ranlib")
set(MB_LLVM_NM "${MB_LLVM_BINDIR}/llvm-nm" CACHE FILEPATH "" FORCE)
set(MB_LLVM_READELF "${MB_LLVM_BINDIR}/llvm-readelf" CACHE FILEPATH "" FORCE)

set(CMAKE_C_COMPILER_TARGET "${MB_C_TRIPLE}")
set(CMAKE_ASM_COMPILER_TARGET "${MB_C_TRIPLE}")
set(CMAKE_TRY_COMPILE_TARGET_TYPE STATIC_LIBRARY)

set(_common
  -nostdlibinc
  -isystem "${MB_CLANG_RESOURCE_DIR}/include"
  -fPIE
  -fvisibility=hidden
  -ffunction-sections
  -fdata-sections
  -fno-omit-frame-pointer
  -fdirect-access-external-data
)

set(_warnings
  -Wall
  -Wextra
  -Werror
  -Wswitch-enum
  -Wshadow
  -Wundef
  -Wconversion
  -Wsign-conversion
  -Wstrict-prototypes
  -Wmissing-prototypes
  -Wthread-safety
  -Wthread-safety-negative
  -Wnullability-completeness
  -Wvla
  -Wframe-larger-than=2048
)

set(_c_extra
  -std=c23
  -ffreestanding
  -fstack-protector-strong
  -ftrivial-auto-var-init=zero
  -fstrict-flex-arrays=3
  -DMB_KERNEL=1
  -DMB_DEBUG=1
)

list(JOIN _common " " _common_str)
list(JOIN _warnings " " _warnings_str)
list(JOIN _c_extra " " _c_extra_str)
list(JOIN MB_ISA_C_FLAGS " " _isa_c_str)
list(JOIN MB_ISA_ASM_FLAGS " " _isa_asm_str)

set(CMAKE_C_FLAGS "${_c_extra_str} ${_isa_c_str} ${_common_str} ${_warnings_str}")
set(CMAKE_ASM_FLAGS "${_isa_asm_str} ${_common_str}")
set(CMAKE_C_FLAGS_RELWITHDEBINFO "-O2 -g")

# Link kernel ELF directly via ld.lld with our linker script and no host CRT/driver.
set(CMAKE_C_LINK_EXECUTABLE "<CMAKE_LINKER> <LINK_FLAGS> <OBJECTS> -o <TARGET> <LINK_LIBRARIES>")
