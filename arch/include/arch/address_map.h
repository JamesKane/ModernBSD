/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026, James R Kane */
/*
 * Kernel virtual address map constants per ISA (docs/lld/kernel-layout.md).
 */

#ifndef MB_ARCH_ADDRESS_MAP_H
#define MB_ARCH_ADDRESS_MAP_H

#include <mb/types.h>

constexpr uint64_t MB_PAGE_SIZE = 4096ULL;
constexpr uint64_t MB_PAGE_SHIFT = 12ULL;
constexpr uint64_t MB_STACK_SLOT_SIZE = 32768ULL;
constexpr uint64_t MB_STACK_SIZE = 16384ULL;

#if defined(__x86_64__)
constexpr uint64_t MB_USER_MIN_VA = 0x0000000000010000ULL;
constexpr uint64_t MB_USER_MAX_VA = 0x00007fffffffe000ULL;
constexpr uint64_t MB_SHARED_PAGE_VA = 0x00007fffffffd000ULL;
constexpr uint64_t MB_USER_STACK_TOP = 0x00007fffffff0000ULL;
constexpr uint64_t MB_DIRECT_MAP_BASE = 0xffff800000000000ULL;
constexpr uint64_t MB_DIRECT_MAP_SIZE = 64ULL * 1024ULL * 1024ULL * 1024ULL * 1024ULL;
constexpr uint64_t MB_FRAME_RECORDS_BASE = 0xffffe00000000000ULL;
constexpr uint64_t MB_FRAME_RECORDS_SIZE = 1ULL * 1024ULL * 1024ULL * 1024ULL * 1024ULL;
constexpr uint64_t MB_DYNAMIC_BASE = 0xfffff00000000000ULL;
constexpr uint64_t MB_DYNAMIC_SIZE = 1ULL * 1024ULL * 1024ULL * 1024ULL * 1024ULL;
constexpr uint64_t MB_IMAGE_BASE = 0xffffffff80200000ULL;
constexpr uint64_t MB_IMAGE_SIZE = 2ULL * 1024ULL * 1024ULL * 1024ULL;
#elif defined(__aarch64__)
constexpr uint64_t MB_USER_MIN_VA = 0x0000000000010000ULL;
constexpr uint64_t MB_USER_MAX_VA = 0x0000ffffffffe000ULL;
constexpr uint64_t MB_SHARED_PAGE_VA = 0x0000ffffffffd000ULL;
constexpr uint64_t MB_USER_STACK_TOP = 0x0000ffffffff0000ULL;
constexpr uint64_t MB_DIRECT_MAP_BASE = 0xffff800000000000ULL;
constexpr uint64_t MB_DIRECT_MAP_SIZE = 64ULL * 1024ULL * 1024ULL * 1024ULL * 1024ULL;
constexpr uint64_t MB_FRAME_RECORDS_BASE = 0xffffe00000000000ULL;
constexpr uint64_t MB_FRAME_RECORDS_SIZE = 1ULL * 1024ULL * 1024ULL * 1024ULL * 1024ULL;
constexpr uint64_t MB_DYNAMIC_BASE = 0xfffff00000000000ULL;
constexpr uint64_t MB_DYNAMIC_SIZE = 1ULL * 1024ULL * 1024ULL * 1024ULL * 1024ULL;
constexpr uint64_t MB_IMAGE_BASE = 0xffff000000000000ULL;
constexpr uint64_t MB_IMAGE_SIZE = 1ULL * 1024ULL * 1024ULL * 1024ULL;
#elif defined(__riscv)
constexpr uint64_t MB_USER_MIN_VA = 0x0000000000010000ULL;
constexpr uint64_t MB_USER_MAX_VA = 0x0000003ffffff000ULL;
constexpr uint64_t MB_SHARED_PAGE_VA = 0x0000003fffffe000ULL;
constexpr uint64_t MB_USER_STACK_TOP = 0x0000003fffff0000ULL;
constexpr uint64_t MB_DIRECT_MAP_BASE = 0xffffffd000000000ULL;
constexpr uint64_t MB_DIRECT_MAP_SIZE = 128ULL * 1024ULL * 1024ULL * 1024ULL;
constexpr uint64_t MB_FRAME_RECORDS_BASE = 0xffffffc800000000ULL;
constexpr uint64_t MB_FRAME_RECORDS_SIZE = 4ULL * 1024ULL * 1024ULL * 1024ULL;
constexpr uint64_t MB_DYNAMIC_BASE = 0xffffffc100000000ULL;
constexpr uint64_t MB_DYNAMIC_SIZE = 16ULL * 1024ULL * 1024ULL * 1024ULL;
constexpr uint64_t MB_IMAGE_BASE = 0xffffffc000000000ULL;
constexpr uint64_t MB_IMAGE_SIZE = 1ULL * 1024ULL * 1024ULL * 1024ULL;
#else
constexpr uint64_t MB_USER_MIN_VA = 0x0000000000010000ULL;
constexpr uint64_t MB_USER_MAX_VA = 0x00007fffffffe000ULL;
constexpr uint64_t MB_SHARED_PAGE_VA = 0x00007fffffffd000ULL;
constexpr uint64_t MB_USER_STACK_TOP = 0x00007fffffff0000ULL;
#endif

/* Physical address mapped at MB_DIRECT_MAP_BASE (lowest RAM rounded down to 1 GiB). */
extern uint64_t mb_direct_map_phys_base;

static inline mb_kvaddr_t arch_phys_to_direct(mb_paddr_t pa) {
    return (mb_kvaddr_t){ .raw = MB_DIRECT_MAP_BASE + (pa.raw - mb_direct_map_phys_base) };
}

static inline mb_paddr_t arch_direct_to_phys(mb_kvaddr_t va) {
    return (mb_paddr_t){ .raw = (va.raw - MB_DIRECT_MAP_BASE) + mb_direct_map_phys_base };
}

#endif /* MB_ARCH_ADDRESS_MAP_H */
