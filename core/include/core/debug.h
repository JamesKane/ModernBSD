/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026, James R Kane */
/*
 * Kernel debugging stack: serialized console log ring, safe .fixups backtrace,
 * interactive serial debugger (db>), and reserved-memory crash dump writer.
 */

#ifndef MB_CORE_DEBUG_H
#define MB_CORE_DEBUG_H

#include <arch/trap.h>
#include <mb/dump_format.h>
#include <mb/types.h>

typedef size_t (*mb_debug_ps_cb_t)(mb_dump_thread_t *MB_NONNULL out, size_t max_threads);
typedef void (*mb_debug_stop_cpus_cb_t)(void);

void mb_debug_init(void);
void mb_debug_set_hooks(mb_debug_ps_cb_t MB_NULLABLE ps_cb,
                        mb_debug_stop_cpus_cb_t MB_NULLABLE stop_cb);
void mb_debug_set_online_cpus(uint32_t count);

/* Safe frame-pointer backtrace using arch_probe_read64 (.fixups). */
size_t mb_backtrace_capture(uint64_t fp, uint64_t pc, uint64_t *MB_NONNULL out, size_t max_frames);
void mb_backtrace_print(uint64_t fp, uint64_t pc);

/* Structured crash dump into reserved physical buffer (charter D8). */
mb_paddr_t mb_crash_dump_addr(void);
size_t mb_crash_dump_write(const char *MB_NONNULL reason, const mb_trapframe_t *MB_NULLABLE tf);

/* Interactive serial debugger (db>). */
void mb_debugger_enter(const char *MB_NONNULL reason, mb_trapframe_t *MB_NULLABLE tf);

#endif /* MB_CORE_DEBUG_H */
