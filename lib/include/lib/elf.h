/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026, James R Kane */
/*
 * Pure C23 ELF64 static/PIE executable and #! shebang parser
 * (docs/lld/process-lifecycle.md). Zero raw-boundary lines, host-testable.
 */

#ifndef MB_LIB_ELF_H
#define MB_LIB_ELF_H

#include <mb/types.h>

constexpr uint16_t MB_EM_X86_64 = 62U;
constexpr uint16_t MB_EM_AARCH64 = 183U;
constexpr uint16_t MB_EM_RISCV = 243U;

constexpr size_t MB_ELF_MAX_SEGS = 16U;

typedef struct {
    uint64_t vaddr;
    uint64_t offset;
    uint64_t filesz;
    uint64_t memsz;
    uint64_t align;
    uint8_t prot; /* MB_VM_PROT_* */
} mb_elf_seg_t;

typedef struct {
    uint16_t machine;
    bool is_pie;
    uint64_t entry;
    uint64_t phoff;
    uint16_t phentsize;
    uint16_t phnum;
    uint64_t phdr_vaddr;
    bool has_interp;
    char interp[128];
    bool has_tls;
    uint64_t tls_vaddr;
    uint64_t tls_filesz;
    uint64_t tls_memsz;
    uint64_t tls_align;
    mb_elf_seg_t segs[MB_ELF_MAX_SEGS];
    size_t seg_count;
} mb_elf_info_t;

/* Parse and validate an ELF64 executable image for the given EM_* machine. */
[[nodiscard]] mb_errno_t mb_elf_parse(mb_span_t image, uint16_t expected_machine,
                                      mb_elf_info_t *MB_NONNULL out);

/* Parse an ELF64 header+phdrs prefix when the full file has total size file_size. */
[[nodiscard]] mb_errno_t mb_elf_parse_header(mb_span_t header, uint64_t file_size,
                                             uint16_t expected_machine,
                                             mb_elf_info_t *MB_NONNULL out);

/* Parse a `#! interpreter [optional-arg]` script header. Returns MB_ENOENT if not `#!`. */
[[nodiscard]] mb_errno_t mb_elf_parse_shebang(mb_span_t header, char *MB_NONNULL interp_out,
                                              size_t interp_cap, char *MB_NONNULL arg_out,
                                              size_t arg_cap, bool *MB_NONNULL has_arg);

#endif /* MB_LIB_ELF_H */
