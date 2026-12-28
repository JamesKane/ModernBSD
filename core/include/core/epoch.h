/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026, James R Kane */
/*
 * Layer 3 Kernel Epoch/SMR reclamation domain over lib/epoch
 * (docs/lld/reclamation.md). Zero raw-boundary lines.
 */

#ifndef MB_CORE_EPOCH_H
#define MB_CORE_EPOCH_H

#include <lib/epoch.h>

void mb_kern_epoch_init(void);
void mb_kern_epoch_enter(void);
void mb_kern_epoch_exit(void);
void mb_kern_epoch_retire(mb_epoch_node_t *MB_NONNULL node,
                          void (*MB_NONNULL free_fn)(mb_epoch_node_t *MB_NONNULL));
size_t mb_kern_epoch_poll(void);

#endif /* MB_CORE_EPOCH_H */
