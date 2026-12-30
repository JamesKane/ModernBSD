/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026, James R Kane */
/*
 * Pure C23 ELF64 ET_DYN kernel module (.ko) parser, validator, symbol lookup,
 * and 3-ISA relocator (docs/lld/module-linking.md). Zero raw-boundary lines.
 */

#include <lib/kld.h>
#include <mb/mem.h>

constexpr uint16_t KLD_ET_DYN = 3U;
constexpr uint32_t KLD_PT_LOAD = 1U;
constexpr uint32_t KLD_PT_DYNAMIC = 2U;

constexpr int64_t KLD_DT_NULL = 0;
constexpr int64_t KLD_DT_PLTRELSZ = 2;
constexpr int64_t KLD_DT_HASH = 4;
constexpr int64_t KLD_DT_STRTAB = 5;
constexpr int64_t KLD_DT_SYMTAB = 6;
constexpr int64_t KLD_DT_RELA = 7;
constexpr int64_t KLD_DT_RELASZ = 8;
constexpr int64_t KLD_DT_RELAENT = 9;
constexpr int64_t KLD_DT_STRSZ = 10;
constexpr int64_t KLD_DT_SYMENT = 11;
constexpr int64_t KLD_DT_PLTREL = 20;
constexpr int64_t KLD_DT_JMPREL = 23;

constexpr uint8_t KLD_STB_LOCAL = 0U;
constexpr uint8_t KLD_STB_WEAK = 2U;

static uint16_t kld_rd16(const uint8_t *MB_NONNULL p) {
    return (uint16_t)((uint16_t)p[0] | ((uint16_t)p[1] << 8));
}

static uint32_t kld_rd32(const uint8_t *MB_NONNULL p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) |
           ((uint32_t)p[3] << 24);
}

static uint64_t kld_rd64(const uint8_t *MB_NONNULL p) {
    return (uint64_t)kld_rd32(p) | ((uint64_t)kld_rd32(p + 4U) << 32);
}

static void kld_wr64(uint8_t *MB_NONNULL p, uint64_t v) {
    memcpy(p, &v, sizeof(v));
}

static uint64_t kld_align_down_4k(uint64_t v) {
    return v & ~4095ULL;
}

static uint64_t kld_align_up_4k(uint64_t v) {
    if (v > UINT64_MAX - 4095ULL) {
        return 0ULL;
    }
    return (v + 4095ULL) & ~4095ULL;
}

static mb_errno_t parse_common(mb_span_t bytes, uint16_t expected_machine, bool is_preloaded,
                               uint64_t override_dyn_off, bool has_override_dyn,
                               mb_kld_image_plan_t *MB_NONNULL out) {
    memset(out, 0, sizeof(*out));
    if (bytes.ptr == nullptr || bytes.len < 64U) {
        return MB_ENOEXEC;
    }
    const uint8_t *b = (const uint8_t *)bytes.ptr;
    if (b[0] != 0x7fU || b[1] != 'E' || b[2] != 'L' || b[3] != 'F') {
        return MB_ENOEXEC;
    }
    if (b[4] != 2U /* ELFCLASS64 */ || b[5] != 1U /* ELFDATA2LSB */ || b[6] != 1U /* EV_CURRENT */) {
        return MB_ENOEXEC;
    }

    uint16_t e_type = kld_rd16(b + 16U);
    uint16_t e_machine = kld_rd16(b + 18U);
    uint64_t e_phoff = kld_rd64(b + 32U);
    uint16_t e_phentsize = kld_rd16(b + 54U);
    uint16_t e_phnum = kld_rd16(b + 56U);

    if (e_type != KLD_ET_DYN || e_machine != expected_machine) {
        return MB_ENOEXEC;
    }
    if (e_phentsize < 56U || e_phnum == 0U || e_phnum > 32U) {
        return MB_ENOEXEC;
    }
    uint64_t ph_bytes = (uint64_t)e_phentsize * (uint64_t)e_phnum;
    uint64_t ph_end = 0ULL;
    if (ckd_add(&ph_end, e_phoff, ph_bytes) || ph_end > bytes.len) {
        return MB_ENOEXEC;
    }

    out->machine = e_machine;
    out->is_preloaded = is_preloaded;

    uint64_t min_va = UINT64_MAX;
    uint64_t max_va = 0ULL;

    for (uint16_t i = 0U; i < e_phnum; i++) {
        const uint8_t *ph = b + e_phoff + (size_t)i * (size_t)e_phentsize;
        uint32_t p_type = kld_rd32(ph + 0U);
        uint32_t p_flags = kld_rd32(ph + 4U);
        uint64_t p_offset = kld_rd64(ph + 8U);
        uint64_t p_vaddr = kld_rd64(ph + 16U);
        uint64_t p_filesz = kld_rd64(ph + 32U);
        uint64_t p_memsz = kld_rd64(ph + 40U);

        if (p_type == KLD_PT_LOAD) {
            if (p_memsz == 0ULL) {
                continue;
            }
            if (p_filesz > p_memsz || out->seg_count >= MB_KLD_MAX_SEGS) {
                return MB_ENOEXEC;
            }
            /* Enforce strict W^X: refuse segments marked both writable and executable. */
            if ((p_flags & 2U) != 0U && (p_flags & 1U) != 0U) {
                return MB_ENOEXEC;
            }
            uint64_t vend = 0ULL;
            if (ckd_add(&vend, p_vaddr, p_memsz)) {
                return MB_ENOEXEC;
            }
            if (!is_preloaded) {
                uint64_t fend = 0ULL;
                if (ckd_add(&fend, p_offset, p_filesz) || fend > bytes.len) {
                    return MB_ENOEXEC;
                }
            }
            if (p_vaddr < min_va) {
                min_va = p_vaddr;
            }
            if (vend > max_va) {
                max_va = vend;
            }
            out->segs[out->seg_count++] = (mb_kld_seg_t){
                .vaddr = p_vaddr,
                .offset = p_offset,
                .filesz = p_filesz,
                .memsz = p_memsz,
                .pf_flags = p_flags,
            };
        } else if (p_type == KLD_PT_DYNAMIC) {
            if (p_filesz < 16U || (p_filesz % 16U) != 0U) {
                return MB_ENOEXEC;
            }
            out->dyn_vaddr = p_vaddr;
            out->dyn_size = p_filesz;
            out->has_dynamic = true;
        }
    }

    if (out->seg_count == 0U || min_va == UINT64_MAX || max_va <= min_va) {
        return MB_ENOEXEC;
    }

    uint64_t aligned_min = kld_align_down_4k(min_va);
    uint64_t aligned_max = kld_align_up_4k(max_va);
    if (aligned_max == 0ULL || aligned_max <= aligned_min) {
        return MB_ENOEXEC;
    }
    uint64_t span = aligned_max - aligned_min;
    if (span == 0ULL || span > MB_KLD_MAX_IMAGE_BYTES) {
        return MB_ENOEXEC;
    }

    /* Verify non-overlapping page ranges for W^X segment protection. */
    for (size_t i = 0U; i < out->seg_count; i++) {
        uint64_t a0 = kld_align_down_4k(out->segs[i].vaddr);
        uint64_t a1 = kld_align_up_4k(out->segs[i].vaddr + out->segs[i].memsz);
        if (a1 == 0ULL) {
            return MB_ENOEXEC;
        }
        if (is_preloaded) {
            uint64_t rel_end = 0ULL;
            if (out->segs[i].vaddr < aligned_min ||
                ckd_add(&rel_end, out->segs[i].vaddr - aligned_min, out->segs[i].memsz) ||
                rel_end > bytes.len) {
                return MB_ENOEXEC;
            }
        }
        for (size_t j = i + 1U; j < out->seg_count; j++) {
            uint64_t b0 = kld_align_down_4k(out->segs[j].vaddr);
            uint64_t b1 = kld_align_up_4k(out->segs[j].vaddr + out->segs[j].memsz);
            if (a0 < b1 && b0 < a1) {
                return MB_ENOEXEC;
            }
        }
    }

    if (!out->has_dynamic && has_override_dyn) {
        out->dyn_vaddr = override_dyn_off;
        out->dyn_size = 4096U;
        out->has_dynamic = true;
    }
    if (!out->has_dynamic) {
        return MB_ENOEXEC;
    }

    out->min_vaddr = aligned_min;
    out->total_size = span;
    return MB_OK;
}

mb_errno_t mb_kld_parse_elf(mb_span_t file_bytes, uint16_t expected_machine,
                            mb_kld_image_plan_t *MB_NONNULL out) {
    return parse_common(file_bytes, expected_machine, false, 0ULL, false, out);
}

mb_errno_t mb_kld_parse_preloaded(mb_span_t mem_bytes, uint16_t expected_machine,
                                  uint64_t dynamic_off, bool has_dynamic,
                                  mb_kld_image_plan_t *MB_NONNULL out) {
    return parse_common(mem_bytes, expected_machine, true, dynamic_off, has_dynamic, out);
}

mb_errno_t mb_kld_copy_segments(mb_span_t src, const mb_kld_image_plan_t *MB_NONNULL plan,
                                uint8_t *MB_NONNULL dst, size_t dst_len) {
    if (src.ptr == nullptr || dst_len < plan->total_size) {
        return MB_EINVAL;
    }
    memset(dst, 0, dst_len);
    const uint8_t *sb = (const uint8_t *)src.ptr;
    for (size_t i = 0U; i < plan->seg_count; i++) {
        const mb_kld_seg_t *s = &plan->segs[i];
        if (s->vaddr < plan->min_vaddr) {
            return MB_ENOEXEC;
        }
        uint64_t dst_off = s->vaddr - plan->min_vaddr;
        uint64_t dst_end = 0ULL;
        if (ckd_add(&dst_end, dst_off, s->memsz) || dst_end > dst_len) {
            return MB_ENOEXEC;
        }
        if (plan->is_preloaded) {
            uint64_t src_end = 0ULL;
            if (ckd_add(&src_end, dst_off, s->memsz) || src_end > src.len) {
                return MB_ENOEXEC;
            }
            if (s->memsz > 0ULL) {
                memcpy(dst + dst_off, sb + dst_off, (size_t)s->memsz);
            }
        } else {
            uint64_t src_end = 0ULL;
            if (ckd_add(&src_end, s->offset, s->filesz) || src_end > src.len) {
                return MB_ENOEXEC;
            }
            if (s->filesz > 0ULL) {
                memcpy(dst + dst_off, sb + s->offset, (size_t)s->filesz);
            }
        }
    }
    return MB_OK;
}

static bool vaddr_to_off(uint64_t vaddr, uint64_t min_vaddr, size_t img_len,
                         uint64_t *MB_NONNULL out_off) {
    if (vaddr < min_vaddr) {
        return false;
    }
    uint64_t off = vaddr - min_vaddr;
    if (off >= img_len) {
        return false;
    }
    *out_off = off;
    return true;
}

mb_errno_t mb_kld_parse_dynamic(mb_span_t mapped_image, const mb_kld_image_plan_t *MB_NONNULL plan,
                                mb_kld_dyn_info_t *MB_NONNULL out) {
    memset(out, 0, sizeof(*out));
    if (mapped_image.ptr == nullptr || mapped_image.len < plan->total_size || !plan->has_dynamic) {
        return MB_ENOEXEC;
    }
    uint64_t dyn_off = 0ULL;
    if (!vaddr_to_off(plan->dyn_vaddr, plan->min_vaddr, mapped_image.len, &dyn_off)) {
        return MB_ENOEXEC;
    }
    uint64_t dyn_end = 0ULL;
    if (ckd_add(&dyn_end, dyn_off, plan->dyn_size) || dyn_end > mapped_image.len) {
        return MB_ENOEXEC;
    }

    const uint8_t *img = (const uint8_t *)mapped_image.ptr;
    bool has_hash = false, has_symtab = false, has_strtab = false, has_strsz = false;
    uint64_t hash_va = 0ULL, symtab_va = 0ULL, strtab_va = 0ULL, strsz = 0ULL;
    uint64_t syment = 24ULL, relaent = 24ULL, pltrel = (uint64_t)KLD_DT_RELA;
    uint64_t rela_va = 0ULL, relasz = 0ULL, jmprel_va = 0ULL, pltrelsz = 0ULL;

    size_t max_entries = (size_t)(plan->dyn_size / 16U);
    if (max_entries > 256U) {
        max_entries = 256U;
    }
    for (size_t i = 0U; i < max_entries; i++) {
        const uint8_t *d = img + dyn_off + i * 16U;
        int64_t tag = (int64_t)kld_rd64(d);
        uint64_t val = kld_rd64(d + 8U);
        if (tag == KLD_DT_NULL) {
            break;
        }
        switch (tag) {
        case KLD_DT_HASH:
            hash_va = val;
            has_hash = true;
            break;
        case KLD_DT_SYMTAB:
            symtab_va = val;
            has_symtab = true;
            break;
        case KLD_DT_SYMENT:
            syment = val;
            break;
        case KLD_DT_STRTAB:
            strtab_va = val;
            has_strtab = true;
            break;
        case KLD_DT_STRSZ:
            strsz = val;
            has_strsz = true;
            break;
        case KLD_DT_RELA:
            rela_va = val;
            out->has_rela = true;
            break;
        case KLD_DT_RELASZ:
            relasz = val;
            break;
        case KLD_DT_RELAENT:
            relaent = val;
            break;
        case KLD_DT_JMPREL:
            jmprel_va = val;
            out->has_jmprel = true;
            break;
        case KLD_DT_PLTRELSZ:
            pltrelsz = val;
            break;
        case KLD_DT_PLTREL:
            pltrel = val;
            break;
        default:
            break;
        }
    }

    if (!has_hash || !has_symtab || !has_strtab || !has_strsz || syment != 24ULL) {
        return MB_ENOEXEC;
    }

    uint64_t hash_off = 0ULL;
    if (!vaddr_to_off(hash_va, plan->min_vaddr, mapped_image.len, &hash_off) ||
        hash_off + 8ULL > mapped_image.len) {
        return MB_ENOEXEC;
    }
    uint32_t nchain = kld_rd32(img + hash_off + 4U);
    if (nchain == 0U || nchain > MB_KLD_MAX_SYMS) {
        return MB_ENOEXEC;
    }

    uint64_t sym_off = 0ULL, str_off = 0ULL;
    if (!vaddr_to_off(symtab_va, plan->min_vaddr, mapped_image.len, &sym_off) ||
        !vaddr_to_off(strtab_va, plan->min_vaddr, mapped_image.len, &str_off)) {
        return MB_ENOEXEC;
    }
    uint64_t sym_end = 0ULL, str_end = 0ULL;
    if (ckd_add(&sym_end, sym_off, (uint64_t)nchain * 24ULL) || sym_end > mapped_image.len ||
        strsz == 0ULL || ckd_add(&str_end, str_off, strsz) || str_end > mapped_image.len) {
        return MB_ENOEXEC;
    }

    out->min_vaddr = plan->min_vaddr;
    out->symtab_off = sym_off;
    out->strtab_off = str_off;
    out->strsz = strsz;
    out->sym_count = nchain;

    if (out->has_rela && relasz > 0ULL) {
        if (relaent != 24ULL || (relasz % 24ULL) != 0ULL ||
            (relasz / 24ULL) > MB_KLD_MAX_RELOCS) {
            return MB_ENOEXEC;
        }
        uint64_t roff = 0ULL, rend = 0ULL;
        if (!vaddr_to_off(rela_va, plan->min_vaddr, mapped_image.len, &roff) ||
            ckd_add(&rend, roff, relasz) || rend > mapped_image.len) {
            return MB_ENOEXEC;
        }
        out->rela_off = roff;
        out->rela_size = relasz;
    } else {
        out->has_rela = false;
    }

    if (out->has_jmprel && pltrelsz > 0ULL) {
        if (pltrel != (uint64_t)KLD_DT_RELA || (pltrelsz % 24ULL) != 0ULL ||
            (pltrelsz / 24ULL) > MB_KLD_MAX_RELOCS) {
            return MB_ENOEXEC;
        }
        uint64_t joff = 0ULL, jend = 0ULL;
        if (!vaddr_to_off(jmprel_va, plan->min_vaddr, mapped_image.len, &joff) ||
            ckd_add(&jend, joff, pltrelsz) || jend > mapped_image.len) {
            return MB_ENOEXEC;
        }
        out->jmprel_off = joff;
        out->jmprel_size = pltrelsz;
    } else {
        out->has_jmprel = false;
    }

    return MB_OK;
}

static const char *MB_NULLABLE dyn_str(const uint8_t *MB_NONNULL img,
                                       const mb_kld_dyn_info_t *MB_NONNULL dyn, uint32_t st_name) {
    if ((uint64_t)st_name >= dyn->strsz) {
        return nullptr;
    }
    const char *s = (const char *)(img + dyn->strtab_off + st_name);
    size_t max_len = (size_t)(dyn->strsz - (uint64_t)st_name);
    /* Ensure NUL termination inside .dynstr. */
    for (size_t i = 0U; i < max_len; i++) {
        if (s[i] == '\0') {
            return s;
        }
    }
    return nullptr;
}

bool mb_kld_find_sym(mb_span_t mapped_image, const mb_kld_dyn_info_t *MB_NONNULL dyn,
                     const char *MB_NONNULL name, mb_kld_sym_info_t *MB_NONNULL out) {
    memset(out, 0, sizeof(*out));
    if (mapped_image.ptr == nullptr || name[0] == '\0') {
        return false;
    }
    const uint8_t *img = (const uint8_t *)mapped_image.ptr;
    for (uint32_t i = 1U; i < dyn->sym_count; i++) {
        const uint8_t *sym = img + dyn->symtab_off + (size_t)i * 24U;
        uint32_t st_name = kld_rd32(sym + 0U);
        uint8_t st_info = sym[4U];
        uint16_t st_shndx = kld_rd16(sym + 6U);
        uint64_t st_value = kld_rd64(sym + 8U);
        uint64_t st_size = kld_rd64(sym + 16U);

        uint8_t bind = (uint8_t)(st_info >> 4);
        if (st_shndx == 0U || bind == KLD_STB_LOCAL) {
            continue;
        }
        const char *sname = dyn_str(img, dyn, st_name);
        if (sname == nullptr || strcmp(sname, name) != 0) {
            continue;
        }
        if (st_value < dyn->min_vaddr || (st_value - dyn->min_vaddr) >= mapped_image.len) {
            return false;
        }
        out->offset = st_value - dyn->min_vaddr;
        out->size = st_size;
        out->bind = bind;
        out->type = (uint8_t)(st_info & 0xfU);
        return true;
    }
    return false;
}

static void record_unresolved(char *MB_NULLABLE dst, size_t cap, const char *MB_NONNULL name) {
    if (dst == nullptr || cap == 0U) {
        return;
    }
    size_t n = strnlen(name, cap - 1U);
    memcpy(dst, name, n);
    dst[n] = '\0';
}

static mb_errno_t apply_rela_table(uint8_t *MB_NONNULL img, size_t img_len, uint64_t load_base,
                                   uint16_t machine, const mb_kld_dyn_info_t *MB_NONNULL dyn,
                                   uint64_t table_off, uint64_t table_size,
                                   mb_kld_sym_resolve_fn_t MB_NONNULL resolve,
                                   void *MB_NULLABLE resolve_ctx, char *MB_NULLABLE unresolved_out,
                                   size_t unresolved_cap) {
    size_t count = (size_t)(table_size / 24ULL);
    for (size_t i = 0U; i < count; i++) {
        const uint8_t *r = img + table_off + i * 24U;
        uint64_t r_offset = kld_rd64(r + 0U);
        uint64_t r_info = kld_rd64(r + 8U);
        int64_t r_addend = (int64_t)kld_rd64(r + 16U);

        uint32_t r_type = (uint32_t)(r_info & 0xffffffffULL);
        uint32_t r_sym = (uint32_t)(r_info >> 32);

        /* Handle NONE relocations before touching target offset. */
        if ((machine == MB_EM_X86_64 && r_type == MB_R_X86_64_NONE) ||
            (machine == MB_EM_AARCH64 && r_type == MB_R_AARCH64_NONE) ||
            (machine == MB_EM_RISCV && r_type == MB_R_RISCV_NONE)) {
            continue;
        }

        if (r_offset < dyn->min_vaddr) {
            return MB_ENOEXEC;
        }
        uint64_t dst_off = r_offset - dyn->min_vaddr;
        uint64_t dst_end = 0ULL;
        if (ckd_add(&dst_end, dst_off, 8ULL) || dst_end > img_len) {
            return MB_ENOEXEC;
        }

        bool is_relative = (machine == MB_EM_X86_64 && r_type == MB_R_X86_64_RELATIVE) ||
                           (machine == MB_EM_AARCH64 && r_type == MB_R_AARCH64_RELATIVE) ||
                           (machine == MB_EM_RISCV && r_type == MB_R_RISCV_RELATIVE);
        if (is_relative) {
            uint64_t val = (uint64_t)((int64_t)(load_base - dyn->min_vaddr) + r_addend);
            kld_wr64(img + dst_off, val);
            continue;
        }

        bool uses_addend = (machine == MB_EM_X86_64 && r_type == MB_R_X86_64_64) ||
                           (machine == MB_EM_AARCH64 &&
                            (r_type == MB_R_AARCH64_ABS64 || r_type == MB_R_AARCH64_GLOB_DAT ||
                             r_type == MB_R_AARCH64_JUMP_SLOT)) ||
                           (machine == MB_EM_RISCV && r_type == MB_R_RISCV_64);
        bool is_sym_only =
            (machine == MB_EM_X86_64 &&
             (r_type == MB_R_X86_64_GLOB_DAT || r_type == MB_R_X86_64_JUMP_SLOT)) ||
            (machine == MB_EM_RISCV && r_type == MB_R_RISCV_JUMP_SLOT);

        if (!uses_addend && !is_sym_only) {
            return MB_ENOEXEC;
        }

        if (r_sym >= dyn->sym_count) {
            return MB_ENOEXEC;
        }
        const uint8_t *sym = img + dyn->symtab_off + (size_t)r_sym * 24U;
        uint32_t st_name = kld_rd32(sym + 0U);
        uint8_t st_bind = (uint8_t)(sym[4U] >> 4);
        uint16_t st_shndx = kld_rd16(sym + 6U);
        uint64_t st_value = kld_rd64(sym + 8U);

        uint64_t sym_addr = 0ULL;
        if (r_sym == 0U) {
            sym_addr = 0ULL;
        } else if (st_shndx != 0U) {
            if (st_value < dyn->min_vaddr || (st_value - dyn->min_vaddr) >= img_len) {
                return MB_ENOEXEC;
            }
            sym_addr = load_base + (st_value - dyn->min_vaddr);
        } else {
            const char *sname = dyn_str(img, dyn, st_name);
            if (sname == nullptr || sname[0] == '\0') {
                return MB_ENOEXEC;
            }
            if (!resolve(resolve_ctx, sname, &sym_addr)) {
                if (st_bind == KLD_STB_WEAK) {
                    sym_addr = 0ULL;
                } else {
                    record_unresolved(unresolved_out, unresolved_cap, sname);
                    return MB_ENOENT;
                }
            }
        }

        uint64_t val = uses_addend ? (uint64_t)((int64_t)sym_addr + r_addend) : sym_addr;
        kld_wr64(img + dst_off, val);
    }
    return MB_OK;
}

mb_errno_t mb_kld_apply_relocs(uint8_t *MB_NONNULL image, size_t image_len, uint64_t load_base,
                               uint16_t machine, const mb_kld_dyn_info_t *MB_NONNULL dyn,
                               mb_kld_sym_resolve_fn_t MB_NONNULL resolve,
                               void *MB_NULLABLE resolve_ctx, char *MB_NULLABLE unresolved_out,
                               size_t unresolved_cap) {
    if (unresolved_out != nullptr && unresolved_cap > 0U) {
        unresolved_out[0] = '\0';
    }
    if (dyn->has_rela) {
        mb_errno_t err = apply_rela_table(image, image_len, load_base, machine, dyn, dyn->rela_off,
                                          dyn->rela_size, resolve, resolve_ctx, unresolved_out,
                                          unresolved_cap);
        if (mb_is_err(err)) {
            return err;
        }
    }
    if (dyn->has_jmprel) {
        mb_errno_t err = apply_rela_table(image, image_len, load_base, machine, dyn,
                                          dyn->jmprel_off, dyn->jmprel_size, resolve, resolve_ctx,
                                          unresolved_out, unresolved_cap);
        if (mb_is_err(err)) {
            return err;
        }
    }
    return MB_OK;
}

uint16_t mb_kld_native_machine(void) {
#if defined(__x86_64__)
    return MB_EM_X86_64;
#elif defined(__aarch64__)
    return MB_EM_AARCH64;
#elif defined(__riscv)
    return MB_EM_RISCV;
#else
    return MB_EM_X86_64;
#endif
}

bool mb_kld_valid_name(const char *MB_NULLABLE name) {
    if (name == nullptr || name[0] == '\0') {
        return false;
    }
    for (size_t i = 0U; i < 48U; i++) {
        char c = name[i];
        if (c == '\0') {
            return i > 0U;
        }
        bool ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') ||
                  c == '_' || c == '-' || c == '.';
        if (!ok) {
            return false;
        }
    }
    return false;
}
