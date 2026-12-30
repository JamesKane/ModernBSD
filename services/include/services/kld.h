/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026, James R Kane */
/*
 * Layer 5 Kernel Module Service Bridge: connects core/kld to VFS (.ko file
 * reading, dynamic filesystem registration), PCI driver registration, and
 * devctl notifications (docs/lld/module-linking.md). Zero raw-boundary lines.
 */

#ifndef MB_SERVICES_KLD_H
#define MB_SERVICES_KLD_H

void mb_kld_service_init(void);

#endif /* MB_SERVICES_KLD_H */
