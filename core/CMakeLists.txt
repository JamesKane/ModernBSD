# SPDX-License-Identifier: BSD-2-Clause

mb_c_module(core
  LAYER 3
  PUBLIC_INCLUDE
    "${CMAKE_CURRENT_SOURCE_DIR}/include"
    "${PROJECT_BINARY_DIR}/generated"
  SOURCES
    debug/debug.c
    exec/epoch.c
    exec/fence.c
    exec/platform.c
    exec/rank.c
    exec/sched.c
    exec/sleeplock.c
    exec/sysctl.c
    exec/wait.c
    kld/kld.c
    lease/lease.c
    power/islands.c
    power/thermal.c
    power/cpupower.c
    mem/boot_memory.c
    mem/buffer.c
    mem/buddy.c
    mem/dma.c
    mem/iommu.c
    mem/walker.c
    mem/frames.c
    mem/page_cache.c
    mem/shootdown.c
    mem/zone.c
    mem/kspace.c
    mem/vm_object.c
    mem/vmspace.c
  DEPS foundation arch lib_core machine
)
