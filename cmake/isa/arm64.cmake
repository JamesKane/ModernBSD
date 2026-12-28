# SPDX-License-Identifier: BSD-2-Clause
set(CMAKE_SYSTEM_PROCESSOR aarch64)
set(MB_C_TRIPLE aarch64-unknown-none-elf)
# Keep NEON/FP registers untouched in kernel code.
set(MB_ISA_C_FLAGS -mgeneral-regs-only)
set(MB_ISA_ASM_FLAGS "")
# Stock FreeBSD arm64 KERNBASE.
set(MB_KERNEL_BASE 0xffff000000000000)
