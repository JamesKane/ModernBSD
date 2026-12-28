# SPDX-License-Identifier: BSD-2-Clause
set(CMAKE_SYSTEM_PROCESSOR riscv64)
set(MB_C_TRIPLE riscv64-unknown-none-elf)
# RV64GC minus F and D: kernel never touches floating-point state.
set(MB_ISA_C_FLAGS -march=rv64imac_zicsr_zifencei -mabi=lp64 -mcmodel=medany)
set(MB_ISA_ASM_FLAGS -march=rv64imac_zicsr_zifencei -mabi=lp64 -mcmodel=medany)
# Stock FreeBSD riscv64 KERNBASE.
set(MB_KERNEL_BASE 0xffffffc000000000)
