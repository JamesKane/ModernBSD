# SPDX-License-Identifier: BSD-2-Clause

mb_c_module(syscall_contract
  LAYER 6
  PUBLIC_INCLUDE "${CMAKE_CURRENT_SOURCE_DIR}/include"
  SOURCES
    src/dispatch.c
    src/sys_mem.c
    src/sys_proc.c
    src/sys_vfs.c
    src/sys_sysctl.c
    src/sys_event.c
    src/sys_net.c
    src/sys_ipc.c
    src/sys_jail.c
    src/sys_security.c
  DEPS foundation arch lib_core machine core drivers services abi_freebsd
)
