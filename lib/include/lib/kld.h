/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026, James R Kane */
/*
 * Pure C23 ELF64 ET_DYN kernel module (.ko) parser, validator, symbol table
 * lookup, 3-ISA relocator (amd64/arm64/riscv64), and lifecycle state helpers
 * (docs/lld/module-linking.md). Zero raw-boundary lines, host-testable & fuzzable.
 */

#ifndef MB_LIB_KLD_H
#define MB_LIB_KLD_H

#include <lib/elf.h>
#include <mb/types.h>

constexpr size_t MB_KLD_MAX_SEGS = 8U;
constexpr size_t MB_KLD_MAX_IMAGE_BYTES = 32U * 1024U * 1024U;
constexpr size_t MB_KLD_MAX_SYMS = 8192U;
constexpr size_t MB_KLD_MAX_RELOCS = 32768U;

/* Relocation constants across all 3 ModernBSD ISAs. */
constexpr uint32_t MB_R_X86_64_NONE = 0U;
constexpr uint32_t MB_R_X86_64_64 = 1U;
constexpr uint32_t MB_R_X86_64_GLOB_DAT = 6U;
constexpr uint32_t MB_R_X86_64_JUMP_SLOT = 7U;
constexpr uint32_t MB_R_X86_64_RELATIVE = 8U;

constexpr uint32_t MB_R_AARCH64_NONE = 0U;
constexpr uint32_t MB_R_AARCH64_ABS64 = 257U;
constexpr uint32_t MB_R_AARCH64_GLOB_DAT = 1025U;
constexpr uint32_t MB_R_AARCH64_JUMP_SLOT = 1026U;
constexpr uint32_t MB_R_AARCH64_RELATIVE = 1027U;

constexpr uint32_t MB_R_RISCV_NONE = 0U;
constexpr uint32_t MB_R_RISCV_64 = 2U;
constexpr uint32_t MB_R_RISCV_RELATIVE = 3U;
constexpr uint32_t MB_R_RISCV_JUMP_SLOT = 5U;

typedef struct {
    uint64_t vaddr;   /* unrelocated p_vaddr */
    uint64_t offset;  /* file offset (or memory offset if preloaded) */
    uint64_t filesz;
    uint64_t memsz;
    uint32_t pf_flags; /* ELF PF_R(4) | PF_W(2) | PF_X(1) */
} mb_kld_seg_t;

typedef struct {
    uint16_t machine;
    bool is_preloaded;
    uint64_t min_vaddr;   /* page-aligned base vaddr of first PT_LOAD */
    uint64_t total_size;  /* page-aligned total mapped size in bytes */
    uint64_t dyn_vaddr;   /* PT_DYNAMIC p_vaddr */
    uint64_t dyn_size;    /* PT_DYNAMIC p_filesz */
    bool has_dynamic;
    mb_kld_seg_t segs[MB_KLD_MAX_SEGS];
    size_t seg_count;
} mb_kld_image_plan_t;

typedef struct {
    uint64_t min_vaddr;
    uint64_t symtab_off;
    uint64_t strtab_off;
    uint64_t strsz;
    uint32_t sym_count;
    uint64_t rela_off;
    uint64_t rela_size;
    uint64_t jmprel_off;
    uint64_t jmprel_size;
    bool has_rela;
    bool has_jmprel;
} mb_kld_dyn_info_t;

typedef struct {
    uint64_t offset; /* offset inside mapped image (st_value - min_vaddr) */
    uint64_t size;   /* st_size */
    uint8_t bind;
    uint8_t type;
} mb_kld_sym_info_t;

typedef bool (*mb_kld_sym_resolve_fn_t)(void *MB_NULLABLE ctx, const char *MB_NONNULL name,
                                        uint64_t *MB_NONNULL out_addr);

/* Parse an ELF64 ET_DYN .ko file read from storage/VFS. */
[[nodiscard]] mb_errno_t mb_kld_parse_elf(mb_span_t file_bytes, uint16_t expected_machine,
                                          mb_kld_image_plan_t *MB_NONNULL out);

/* Parse an ELF64 ET_DYN .ko image already loaded into memory by loader.efi. */
[[nodiscard]] mb_errno_t mb_kld_parse_preloaded(mb_span_t mem_bytes, uint16_t expected_machine,
                                                uint64_t dynamic_off, bool has_dynamic,
                                                mb_kld_image_plan_t *MB_NONNULL out);

/* Copy PT_LOAD segments from source bytes (file or preloaded) into zeroed destination buffer. */
[[nodiscard]] mb_errno_t mb_kld_copy_segments(mb_span_t src, const mb_kld_image_plan_t *MB_NONNULL plan,
                                              uint8_t *MB_NONNULL dst, size_t dst_len);

/* Parse and validate PT_DYNAMIC tables inside the mapped image buffer. */
[[nodiscard]] mb_errno_t mb_kld_parse_dynamic(mb_span_t mapped_image,
                                              const mb_kld_image_plan_t *MB_NONNULL plan,
                                              mb_kld_dyn_info_t *MB_NONNULL out);

/* Look up a defined exported symbol in the module's .dynsym table. */
[[nodiscard]] bool mb_kld_find_sym(mb_span_t mapped_image, const mb_kld_dyn_info_t *MB_NONNULL dyn,
                                   const char *MB_NONNULL name, mb_kld_sym_info_t *MB_NONNULL out);

/* Apply all DT_RELA and DT_JMPREL relocations in-place inside mapped_image. */
[[nodiscard]] mb_errno_t mb_kld_apply_relocs(uint8_t *MB_NONNULL image, size_t image_len,
                                             uint64_t load_base, uint16_t machine,
                                             const mb_kld_dyn_info_t *MB_NONNULL dyn,
                                             mb_kld_sym_resolve_fn_t MB_NONNULL resolve,
                                             void *MB_NULLABLE resolve_ctx,
                                             char *MB_NULLABLE unresolved_out,
                                             size_t unresolved_cap);

/* Return the active host/target ELF machine constant for compilation unit. */
uint16_t mb_kld_native_machine(void);

/* Check if a string is a valid canonical module name (alnum, '_', '-', '.', 1..47 chars). */
bool mb_kld_valid_name(const char *MB_NULLABLE name);

#endif /* MB_LIB_KLD_H */
