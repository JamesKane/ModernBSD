/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026, James R Kane */
/*
 * Internal header shared across Layer 6 FreeBSD syscall domain handlers.
 */

#ifndef MB_CONTRACT_SYSCALL_PRIV_H
#define MB_CONTRACT_SYSCALL_PRIV_H

#include <CFreeBSD/abi.h>
/* FreeBSD <sys/stdint.h> (included by CFreeBSD/abi.h) provides all C23 stdint types;
 * suppress Clang's freestanding <stdint.h> redefinition when <stdatomic.h> loads. */
#ifndef __CLANG_STDINT_H
#define __CLANG_STDINT_H
#endif
#include <arch/boot_info.h>
#include <arch/trap.h>
#include <arch/user.h>
#include <core/exec.h>
#include <services/proc.h>
#include <services/tty.h>
#include <services/vfs.h>

typedef struct {
    uint64_t r0;
    uint64_t r1;
    bool has_r1;
    bool skip_ret; /* true after execve/sigreturn that replaced the full trapframe */
} mb_sysret_t;

extern const mb_boot_info_t *MB_NULLABLE g_syscall_boot_info;
extern const mb_graph_t *MB_NULLABLE g_syscall_machine_graph;

/* Signal frame ABI marshalers (sys_proc.c). */
extern const mb_sig_abi_ops_t g_freebsd_sig_abi;

/* Domain dispatchers: return true if syscall number was handled, false if unhandled. */
bool mb_sys_dispatch_proc(mb_proc_t *MB_NONNULL p, uint32_t num,
                          const uint64_t args[MB_NONNULL static 8], mb_trapframe_t *MB_NONNULL tf,
                          mb_sysret_t *MB_NONNULL ret, mb_errno_t *MB_NONNULL out_err,
                          mb_sleepable_t *MB_NONNULL ctx) MB_REQUIRES(ctx);

bool mb_sys_dispatch_mem(mb_proc_t *MB_NONNULL p, uint32_t num,
                         const uint64_t args[MB_NONNULL static 8], mb_sysret_t *MB_NONNULL ret,
                         mb_errno_t *MB_NONNULL out_err, mb_sleepable_t *MB_NONNULL ctx)
    MB_REQUIRES(ctx);

bool mb_sys_dispatch_vfs(mb_proc_t *MB_NONNULL p, uint32_t num,
                         const uint64_t args[MB_NONNULL static 8], mb_sysret_t *MB_NONNULL ret,
                         mb_errno_t *MB_NONNULL out_err, mb_sleepable_t *MB_NONNULL ctx)
    MB_REQUIRES(ctx);

bool mb_sys_dispatch_sysctl(mb_proc_t *MB_NONNULL p, uint32_t num,
                            const uint64_t args[MB_NONNULL static 8], mb_sysret_t *MB_NONNULL ret,
                            mb_errno_t *MB_NONNULL out_err, mb_sleepable_t *MB_NONNULL ctx)
    MB_REQUIRES(ctx);

bool mb_sys_dispatch_event(mb_proc_t *MB_NONNULL p, uint32_t num,
                           const uint64_t args[MB_NONNULL static 8], mb_sysret_t *MB_NONNULL ret,
                           mb_errno_t *MB_NONNULL out_err, mb_sleepable_t *MB_NONNULL ctx)
    MB_REQUIRES(ctx);

bool mb_sys_dispatch_net(mb_proc_t *MB_NONNULL p, uint32_t num,
                         const uint64_t args[MB_NONNULL static 8], mb_sysret_t *MB_NONNULL ret,
                         mb_errno_t *MB_NONNULL out_err, mb_sleepable_t *MB_NONNULL ctx)
    MB_REQUIRES(ctx);

bool mb_sys_dispatch_ipc(mb_proc_t *MB_NONNULL p, uint32_t num,
                         const uint64_t args[MB_NONNULL static 8], mb_sysret_t *MB_NONNULL ret,
                         mb_errno_t *MB_NONNULL out_err, mb_sleepable_t *MB_NONNULL ctx)
    MB_REQUIRES(ctx);

bool mb_sys_dispatch_jail(mb_proc_t *MB_NONNULL p, uint32_t num,
                          const uint64_t args[MB_NONNULL static 8], mb_sysret_t *MB_NONNULL ret,
                          mb_errno_t *MB_NONNULL out_err, mb_sleepable_t *MB_NONNULL ctx)
    MB_REQUIRES(ctx);

bool mb_sys_dispatch_security(mb_proc_t *MB_NONNULL p, uint32_t num,
                              const uint64_t args[MB_NONNULL static 8],
                              mb_trapframe_t *MB_NONNULL tf, mb_sysret_t *MB_NONNULL ret,
                              mb_errno_t *MB_NONNULL out_err, mb_sleepable_t *MB_NONNULL ctx)
    MB_REQUIRES(ctx);

void mb_sys_audit_hook(mb_proc_t *MB_NONNULL p, uint32_t num,
                       const uint64_t args[MB_NONNULL static 8], mb_errno_t err, uint64_t retval,
                       mb_sleepable_t *MB_NONNULL ctx) MB_REQUIRES(ctx);

bool mb_sys_socket_ioctl(mb_file_t *MB_NONNULL f, uint64_t cmd, uint64_t arg_ua,
                         mb_errno_t *MB_NONNULL out_err);
bool mb_sys_bpf_ioctl(mb_file_t *MB_NONNULL f, uint64_t cmd, uint64_t arg_ua,
                      mb_errno_t *MB_NONNULL out_err);
bool mb_sys_auditpipe_ioctl(mb_file_t *MB_NONNULL f, uint64_t cmd, uint64_t arg_ua,
                            mb_errno_t *MB_NONNULL out_err);
bool mb_sys_pf_ioctl(mb_file_t *MB_NONNULL f, uint64_t cmd, uint64_t arg_ua,
                     mb_errno_t *MB_NONNULL out_err);
bool mb_sys_tuntap_ioctl(mb_file_t *MB_NONNULL f, uint64_t cmd, uint64_t arg_ua,
                         mb_errno_t *MB_NONNULL out_err);

#endif /* MB_CONTRACT_SYSCALL_PRIV_H */
