/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026, James R Kane */
/*
 * Layer 6 FreeBSD 16.0-CURRENT Syscall Contract (docs/lld/syscall-path.md).
 * Zero raw-boundary lines.
 */

#ifndef MB_CONTRACT_SYSCALL_H
#define MB_CONTRACT_SYSCALL_H

#include <arch/boot_info.h>
#include <arch/trap.h>
#include <machine/graph.h>
#include <mb/types.h>

void mb_syscall_init(const mb_boot_info_t *MB_NONNULL boot_info);
void mb_syscall_set_graph(const mb_graph_t *MB_NONNULL graph);
void mb_syscall_dispatch(mb_trapframe_t *MB_NONNULL tf);

#endif /* MB_CONTRACT_SYSCALL_H */
