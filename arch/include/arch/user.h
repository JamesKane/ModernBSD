/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026, James R Kane */
/*
 * L1 User-Mode Execution, Safe User Memory Copy (.fixups), FreeBSD Syscall
 * Register Codec, User Page-Table Switching, and Shared-Page sigcode.
 */

#ifndef MB_ARCH_USER_H
#define MB_ARCH_USER_H

#include <arch/trap.h>
#include <mb/types.h>

/* Switch the active user address space root (0 = kernel-only table). */
void arch_user_table_switch(uint64_t user_root_pa);

/* User TLS register (FS_BASE on amd64, TPIDR_EL0 on arm64). */
void arch_user_set_tls(uint64_t tls_base);
uint64_t arch_user_get_tls(void);

/* User FPU/SIMD register state (544-byte 16-byte-aligned buffer per thread). */
void arch_fpu_init_state(uint8_t state[MB_NONNULL static 544]);
void arch_fpu_save(uint8_t state[MB_NONNULL static 544]);
void arch_fpu_restore(const uint8_t state[MB_NONNULL static 544]);

/* Initialize a fresh user trapframe for entry_pc(arg0) with user_sp. */
void arch_user_init_frame(mb_trapframe_t *MB_NONNULL tf, uint64_t entry_pc, uint64_t user_sp,
                          uint64_t arg0);
void arch_tf_set_tls(mb_trapframe_t *MB_NONNULL tf, uint64_t tls_base);

/* Enter user mode restoring tf (never returns to caller). */
[[noreturn]] void arch_user_enter(const mb_trapframe_t *MB_NONNULL tf);

/* Safe user<->kernel memory copy and atomic user CAS backed by .fixups fault recovery. */
[[nodiscard]] mb_errno_t arch_copyin(uint64_t uaddr, void *MB_NONNULL kdst, size_t len);
[[nodiscard]] mb_errno_t arch_copyout(const void *MB_NONNULL ksrc, uint64_t uaddr, size_t len);
[[nodiscard]] mb_errno_t arch_copyinstr(uint64_t uaddr, char *MB_NONNULL kdst, size_t cap,
                                        size_t *MB_NULLABLE out_len);
[[nodiscard]] mb_errno_t arch_user_cas32(uint64_t uaddr, uint32_t *MB_NONNULL expected,
                                         uint32_t desired, bool *MB_NONNULL out_swapped);

/* FreeBSD per-ISA syscall register decoding & encoding (docs/lld/syscall-path.md). */
[[nodiscard]] mb_errno_t arch_tf_get_syscall(const mb_trapframe_t *MB_NONNULL tf,
                                             uint32_t *MB_NONNULL out_num,
                                             uint64_t out_args[MB_NONNULL static 8]);
void arch_tf_set_syscall_ok(mb_trapframe_t *MB_NONNULL tf, uint64_t r0, uint64_t r1, bool has_r1);
void arch_tf_set_syscall_err(mb_trapframe_t *MB_NONNULL tf, int err_code);
void arch_tf_set_syscall_restart(mb_trapframe_t *MB_NONNULL tf);
void arch_tf_set_fork_child(mb_trapframe_t *MB_NONNULL tf);

/* FreeBSD per-ISA signal frame build & sigreturn restore. */
void arch_tf_set_signal_call(mb_trapframe_t *MB_NONNULL tf, uint64_t handler, uint64_t sigcode_va,
                             uint64_t new_sp, int signo, uint64_t siginfo_ua, uint64_t uctx_ua);
void arch_tf_to_mcontext_regs(const mb_trapframe_t *MB_NONNULL tf, uint64_t *MB_NONNULL dst_regs,
                              size_t max_u64);
void arch_mcontext_regs_to_tf(mb_trapframe_t *MB_NONNULL tf, const uint64_t *MB_NONNULL src_regs,
                              size_t count_u64);

/* ELF e_machine for active ISA & per-ISA shared-page sigcode machine bytes. */
uint16_t arch_elf_machine(void);
mb_span_t arch_sigcode_bytes(void);
const char *MB_NONNULL arch_freebsd_machine(void);

#endif /* MB_ARCH_USER_H */
