/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026, James R Kane */
/*
 * Pure C23 ELF64 executable and #! shebang parser.
 * Zero raw-boundary lines, bounds-checked against input span.
 */

#include <lib/elf.h>
#include <lib/maps.h>
#include <mb/mem.h>

constexpr uint32_t ELF_PT_LOAD = 1U;
constexpr uint32_t ELF_PT_INTERP = 3U;
constexpr uint32_t ELF_PT_PHDR = 6U;
constexpr uint32_t ELF_PT_TLS = 7U;

static uint16_t rd16(const uint8_t *MB_NONNULL p) {
    return (uint16_t)((uint16_t)p[0] | ((uint16_t)p[1] << 8));
}

static uint32_t rd32(const uint8_t *MB_NONNULL p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) |
           ((uint32_t)p[3] << 24);
}

static uint64_t rd64(const uint8_t *MB_NONNULL p) {
    return (uint64_t)rd32(p) | ((uint64_t)rd32(p + 4U) << 32);
}

mb_errno_t mb_elf_parse_header(mb_span_t header, uint64_t file_size, uint16_t expected_machine,
                               mb_elf_info_t *MB_NONNULL out) {
    memset(out, 0, sizeof(*out));
    if (header.ptr == nullptr || header.len < 64U || file_size < header.len) {
        return MB_ENOEXEC;
    }
    const uint8_t *b = (const uint8_t *)header.ptr;

    /* Check ELF64 little-endian magic. */
    if (b[0] != 0x7fU || b[1] != 'E' || b[2] != 'L' || b[3] != 'F') {
        return MB_ENOEXEC;
    }
    if (b[4] != 2U /* ELFCLASS64 */ || b[5] != 1U /* ELFDATA2LSB */ || b[6] != 1U /* EV_CURRENT */) {
        return MB_ENOEXEC;
    }

    uint16_t e_type = rd16(b + 16U);
    uint16_t e_machine = rd16(b + 18U);
    uint64_t e_entry = rd64(b + 24U);
    uint64_t e_phoff = rd64(b + 32U);
    uint16_t e_phentsize = rd16(b + 54U);
    uint16_t e_phnum = rd16(b + 56U);

    if (e_type != 2U /* ET_EXEC */ && e_type != 3U /* ET_DYN */) {
        return MB_ENOEXEC;
    }
    if (e_machine != expected_machine) {
        return MB_ENOEXEC;
    }
    if (e_phentsize < 56U || e_phnum == 0U || e_phnum > 64U) {
        return MB_ENOEXEC;
    }
    uint64_t ph_bytes = (uint64_t)e_phentsize * (uint64_t)e_phnum;
    uint64_t ph_end = 0ULL;
    if (ckd_add(&ph_end, e_phoff, ph_bytes) || ph_end > header.len) {
        return MB_ENOEXEC;
    }

    out->machine = e_machine;
    out->is_pie = (e_type == 3U);
    out->entry = e_entry;
    out->phoff = e_phoff;
    out->phentsize = e_phentsize;
    out->phnum = e_phnum;

    for (uint16_t i = 0U; i < e_phnum; i++) {
        const uint8_t *ph = b + e_phoff + (size_t)i * (size_t)e_phentsize;
        uint32_t p_type = rd32(ph + 0U);
        uint32_t p_flags = rd32(ph + 4U);
        uint64_t p_offset = rd64(ph + 8U);
        uint64_t p_vaddr = rd64(ph + 16U);
        uint64_t p_filesz = rd64(ph + 32U);
        uint64_t p_memsz = rd64(ph + 40U);
        uint64_t p_align = rd64(ph + 48U);

        if (p_type == ELF_PT_LOAD) {
            if (p_memsz == 0ULL) {
                continue;
            }
            if (p_filesz > p_memsz || out->seg_count >= MB_ELF_MAX_SEGS) {
                return MB_ENOEXEC;
            }
            uint64_t fend = 0ULL;
            uint64_t vend = 0ULL;
            if (ckd_add(&fend, p_offset, p_filesz) || fend > file_size ||
                ckd_add(&vend, p_vaddr, p_memsz)) {
                return MB_ENOEXEC;
            }
            uint8_t prot = 0U;
            if ((p_flags & 4U) != 0U) {
                prot |= MB_VM_PROT_READ;
            }
            if ((p_flags & 2U) != 0U) {
                prot |= MB_VM_PROT_WRITE;
            }
            if ((p_flags & 1U) != 0U) {
                prot |= MB_VM_PROT_EXEC;
            }
            out->segs[out->seg_count++] = (mb_elf_seg_t){
                .vaddr = p_vaddr,
                .offset = p_offset,
                .filesz = p_filesz,
                .memsz = p_memsz,
                .align = p_align,
                .prot = prot,
            };
            if (out->phdr_vaddr == 0ULL && e_phoff >= p_offset &&
                e_phoff + ph_bytes <= p_offset + p_filesz) {
                out->phdr_vaddr = p_vaddr + (e_phoff - p_offset);
            }
        } else if (p_type == ELF_PT_PHDR) {
            out->phdr_vaddr = p_vaddr;
        } else if (p_type == ELF_PT_INTERP) {
            uint64_t fend = 0ULL;
            if (p_filesz == 0ULL || p_filesz >= sizeof(out->interp) ||
                ckd_add(&fend, p_offset, p_filesz) || fend > header.len) {
                return MB_ENOEXEC;
            }
            memcpy(out->interp, b + p_offset, (size_t)p_filesz);
            out->interp[p_filesz] = '\0';
            out->has_interp = true;
        } else if (p_type == ELF_PT_TLS) {
            out->has_tls = true;
            out->tls_vaddr = p_vaddr;
            out->tls_filesz = p_filesz;
            out->tls_memsz = p_memsz;
            out->tls_align = p_align;
        }
    }

    if (out->seg_count == 0U) {
        return MB_ENOEXEC;
    }
    return MB_OK;
}

mb_errno_t mb_elf_parse(mb_span_t image, uint16_t expected_machine, mb_elf_info_t *MB_NONNULL out) {
    return mb_elf_parse_header(image, image.len, expected_machine, out);
}

mb_errno_t mb_elf_parse_shebang(mb_span_t header, char *MB_NONNULL interp_out, size_t interp_cap,
                                char *MB_NONNULL arg_out, size_t arg_cap,
                                bool *MB_NONNULL has_arg) {
    *has_arg = false;
    if (interp_cap == 0U || arg_cap == 0U) {
        return MB_EINVAL;
    }
    interp_out[0] = '\0';
    arg_out[0] = '\0';
    if (header.ptr == nullptr || header.len < 2U) {
        return MB_ENOENT;
    }
    const char *s = (const char *)header.ptr;
    if (s[0] != '#' || s[1] != '!') {
        return MB_ENOENT;
    }

    size_t limit = header.len < 256U ? header.len : 256U;
    size_t pos = 2U;
    while (pos < limit && (s[pos] == ' ' || s[pos] == '\t')) {
        pos++;
    }
    size_t is = pos;
    while (pos < limit && s[pos] != ' ' && s[pos] != '\t' && s[pos] != '\n' && s[pos] != '\r' &&
           s[pos] != '\0') {
        pos++;
    }
    size_t ilen = pos - is;
    if (ilen == 0U || ilen >= interp_cap) {
        return MB_ENOEXEC;
    }
    memcpy(interp_out, s + is, ilen);
    interp_out[ilen] = '\0';

    while (pos < limit && (s[pos] == ' ' || s[pos] == '\t')) {
        pos++;
    }
    size_t as = pos;
    while (pos < limit && s[pos] != '\n' && s[pos] != '\r' && s[pos] != '\0') {
        pos++;
    }
    while (pos > as && (s[pos - 1U] == ' ' || s[pos - 1U] == '\t')) {
        pos--;
    }
    size_t alen = pos - as;
    if (alen > 0U) {
        if (alen >= arg_cap) {
            return MB_ENOEXEC;
        }
        memcpy(arg_out, s + as, alen);
        arg_out[alen] = '\0';
        *has_arg = true;
    }
    return MB_OK;
}
