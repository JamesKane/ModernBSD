/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026, James R Kane */
/*
 * ModernBSD structured crash-dump binary format shared between kernel writer
 * (core/debug/debug.c) and host reader (./mb dump, charter D8).
 */

#ifndef MB_FOUNDATION_DUMP_FORMAT_H
#define MB_FOUNDATION_DUMP_FORMAT_H

#include <stdint.h>

#define MB_DUMP_MAGIC "MBDMP001"

constexpr uint32_t MB_DUMP_VERSION = 1U;
constexpr uint32_t MB_DUMP_MAX_BT = 16U;
constexpr uint32_t MB_DUMP_MAX_THREADS = 64U;

typedef struct {
    uint32_t tid;
    uint32_t cpu_id;
    uint8_t state;
    uint8_t priority;
    uint8_t base_priority;
    uint8_t pad;
    char name[20];
} mb_dump_thread_t;

static_assert(sizeof(mb_dump_thread_t) == 32U);

typedef struct {
    char magic[8];
    uint32_t version;
    uint32_t total_size;
    char isa[16];
    uint32_t panic_cpu;
    uint32_t online_cpus;
    uint64_t ticks;
    uint64_t pc;
    uint64_t sp;
    uint64_t fp;
    char reason[128];
    uint32_t bt_count;
    uint32_t thread_count;
    uint64_t bt[MB_DUMP_MAX_BT];
    mb_dump_thread_t threads[MB_DUMP_MAX_THREADS];
    uint32_t log_offset;
    uint32_t log_len;
} mb_dump_hdr_t;

#endif /* MB_FOUNDATION_DUMP_FORMAT_H */
