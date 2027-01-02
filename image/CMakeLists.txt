# SPDX-License-Identifier: BSD-2-Clause

mb_c_module(kernel_image
  LAYER 7
  SOURCES src/main.c src/ksymtab.c
  DEPS foundation arch machine core drivers services zfs_contract syscall_contract abi_freebsd abi_netlink
)

# FreeBSD's loader.efi requires a non-empty PT_DYNAMIC segment; lld emits one for
# an ET_EXEC binary only when linked with a shared library (as stock FreeBSD's hack.pic).
set(_empty_so "${CMAKE_CURRENT_BINARY_DIR}/empty.so")
file(CONFIGURE OUTPUT "${CMAKE_CURRENT_BINARY_DIR}/empty.S" CONTENT "")
add_custom_command(OUTPUT "${_empty_so}"
  COMMAND ${CMAKE_ASM_COMPILER} -target ${MB_C_TRIPLE} ${MB_ISA_ASM_FLAGS} -c empty.S -o empty.o
  COMMAND ${CMAKE_LINKER} -shared empty.o -o "${_empty_so}"
  DEPENDS "${CMAKE_CURRENT_BINARY_DIR}/empty.S"
  WORKING_DIRECTORY "${CMAKE_CURRENT_BINARY_DIR}"
  VERBATIM
)
add_custom_target(empty-library DEPENDS "${_empty_so}")

file(GLOB _arch_asm CONFIGURE_DEPENDS "${PROJECT_SOURCE_DIR}/arch/${MB_ISA}/*.S")
add_executable(kernel ${_arch_asm})
target_include_directories(kernel PRIVATE
  "${PROJECT_SOURCE_DIR}/arch/include"
  "${PROJECT_SOURCE_DIR}/foundation/include"
  "${PROJECT_SOURCE_DIR}/foundation/generated"
)
target_link_libraries(kernel PRIVATE kernel_image zfs_contract syscall_contract services drivers core machine lib_core arch abi_loader abi_freebsd abi_netlink foundation --as-needed "${_empty_so}")

set(_ld_script "${CMAKE_CURRENT_SOURCE_DIR}/kernel.ld")
set(_extra_ld_flags)
if(MB_ISA STREQUAL "amd64")
  list(APPEND _extra_ld_flags --export-dynamic-symbol=kernphys)
endif()

target_link_options(kernel PRIVATE
  --gc-sections
  --orphan-handling=error
  --discard-locals
  -z max-page-size=0x1000
  --hash-style=sysv
  --build-id=sha1
  ${_extra_ld_flags}
  --defsym=kernel_base=${MB_KERNEL_BASE}
  -T "${_ld_script}"
)

set_target_properties(kernel PROPERTIES
  LINKER_LANGUAGE C
  LINK_DEPENDS "${_ld_script};${_empty_so}"
)
add_dependencies(kernel empty-library)

add_custom_command(TARGET kernel POST_BUILD
  COMMAND ${CMAKE_COMMAND}
    "-DNM=${MB_LLVM_NM}"
    "-DREADELF=${MB_LLVM_READELF}"
    "-DKERNEL=$<TARGET_FILE:kernel>"
    -P "${PROJECT_SOURCE_DIR}/cmake/CheckLinked.cmake"
  COMMENT "Verifying linked kernel ELF (${MB_ISA})"
  VERBATIM
)
set_property(TARGET kernel APPEND PROPERTY LINK_DEPENDS "${PROJECT_SOURCE_DIR}/cmake/CheckLinked.cmake")
