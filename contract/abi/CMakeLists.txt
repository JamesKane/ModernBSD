# SPDX-License-Identifier: BSD-2-Clause
# FreeBSD verbatim ABI headers and generated layout static_asserts (docs/lld/abi-import.md).

if(MB_ISA STREQUAL "amd64")
  set(_fb_machine amd64)
elseif(MB_ISA STREQUAL "arm64")
  set(_fb_machine arm64)
elseif(MB_ISA STREQUAL "riscv64")
  set(_fb_machine riscv)
endif()

set(_abi_links "${CMAKE_BINARY_DIR}/abi/include")
file(MAKE_DIRECTORY "${_abi_links}")
file(CREATE_LINK "${CMAKE_CURRENT_SOURCE_DIR}/freebsd/sys/${_fb_machine}/include"
  "${_abi_links}/machine" SYMBOLIC)
file(CREATE_LINK "${CMAKE_CURRENT_SOURCE_DIR}/freebsd/sys/x86/include"
  "${_abi_links}/x86" SYMBOLIC)

set(_abi_sys_includes
  "${_abi_links}"
  "${CMAKE_CURRENT_SOURCE_DIR}/freebsd/sys"
  "${CMAKE_CURRENT_SOURCE_DIR}/freebsd/include"
)

# L1 loader metadata ABI (used by arch/src/boot_info.c).
mb_c_module(abi_loader
  LAYER 1
  SOURCES generated/layout-CLoader.c
  PUBLIC_INCLUDE "${CMAKE_CURRENT_SOURCE_DIR}/include"
  DEPS foundation
)
target_include_directories(abi_loader SYSTEM PUBLIC ${_abi_sys_includes})

# L6 FreeBSD userland ABI and syscall table.
mb_c_module(abi_freebsd
  LAYER 6
  SOURCES generated/layout-CFreeBSD.c generated/syscalls.c
  PUBLIC_INCLUDE "${CMAKE_CURRENT_SOURCE_DIR}/include" "${CMAKE_CURRENT_SOURCE_DIR}/generated"
  DEPS foundation
)
target_include_directories(abi_freebsd SYSTEM PUBLIC ${_abi_sys_includes})

# L6 Netlink ABI (separate umbrella to avoid RTM_* collisions with net/route.h).
mb_c_module(abi_netlink
  LAYER 6
  SOURCES generated/layout-CNetlink.c
  PUBLIC_INCLUDE "${CMAKE_CURRENT_SOURCE_DIR}/include"
  DEPS foundation
)
target_include_directories(abi_netlink SYSTEM PUBLIC ${_abi_sys_includes})
