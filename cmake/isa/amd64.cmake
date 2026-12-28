# SPDX-License-Identifier: BSD-2-Clause
set(CMAKE_SYSTEM_PROCESSOR x86_64)
set(MB_C_TRIPLE x86_64-unknown-none-elf)
# Interrupts land on the active kernel stack, so red zone must be disabled.
# -mgeneral-regs-only keeps x87/SSE/AVX out of kernel code completely.
set(MB_ISA_C_FLAGS -mno-red-zone -mgeneral-regs-only)
set(MB_ISA_ASM_FLAGS -mno-red-zone)
# Stock FreeBSD KERNBASE + 2 MiB; loader.efi maps this at the physical base it picks.
set(MB_KERNEL_BASE 0xffffffff80200000)
