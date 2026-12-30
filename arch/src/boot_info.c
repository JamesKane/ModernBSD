/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026, James R Kane */
/*
 * FreeBSD loader.efi metadata record parser (L1 edge).
 * Uses verbatim FreeBSD headers via <CLoader/abi.h> (docs/lld/abi-import.md).
 */

#include <CLoader/abi.h>
#include <arch/boot.h>
#include <arch/boot_info.h>

static inline uint32_t read_u32_unaligned(const uint8_t *MB_NONNULL p) {
    uint32_t v = 0;
    __builtin_memcpy(&v, p, sizeof(v));
    return v;
}

static inline uint64_t read_u64_unaligned(const uint8_t *MB_NONNULL p) {
    uint64_t v = 0;
    __builtin_memcpy(&v, p, sizeof(v));
    return v;
}

static inline size_t align8(size_t n) {
    return (n + 7U) & ~(size_t)7U;
}

static inline uint64_t normalize_loader_va(uint64_t addr) {
#if defined(__x86_64__)
    constexpr uint64_t k_amd64_kernbase = 0xffffffff80000000ULL;
    if (addr != 0ULL && addr < k_amd64_kernbase) {
        return addr + k_amd64_kernbase;
    }
#endif
    return addr;
}

mb_errno_t arch_parse_boot_info(uint64_t metadata_va, uint64_t kernend_va, uint64_t phys_base,
                                mb_boot_info_t *MB_NONNULL out) {
    *out = (mb_boot_info_t){
        .kernend = { .raw = kernend_va },
        .phys_base = { .raw = phys_base },
    };

    if (metadata_va == 0ULL || (metadata_va & 7ULL) != 0ULL) {
        return MB_EINVAL;
    }

    /* Sound: metadata_va is the mapped high-half preload table address passed by loader.efi. */
    const uint8_t *cursor = MB_RAW_PTR_FROM_ADDR(const uint8_t *, metadata_va);

    size_t consumed = 0;
    constexpr size_t k_max_bytes = 16U * 1024U * 1024U;
    constexpr uint32_t k_max_records = 4096U;
    bool in_kernel = false;
    bool in_mfs = false;
    int32_t cur_preload = -1;
    const char *cur_mod_name = nullptr;
    uint64_t cur_mod_addr = 0ULL;
    uint64_t cur_mod_size = 0ULL;

    for (uint32_t rec = 0; rec < k_max_records; rec++) {
        if (consumed + 8U > k_max_bytes) {
            return MB_EINVAL;
        }
        uint32_t type = read_u32_unaligned(cursor + consumed);
        uint32_t len = read_u32_unaligned(cursor + consumed + 4U);
        if (type == MODINFO_END && len == 0U) {
            return MB_OK;
        }
        size_t padded = align8((size_t)len);
        if (len > k_max_bytes || consumed + 8U + padded > k_max_bytes) {
            return MB_EINVAL;
        }

        const uint8_t *payload = cursor + consumed + 8U;
        out->record_count++;

        if (type == MODINFO_NAME) {
            out->module_count++;
            in_mfs = false;
            cur_preload = -1;
            cur_mod_name = (len > 0U && payload[len - 1U] == '\0') ? (const char *)payload : nullptr;
            cur_mod_addr = 0ULL;
            cur_mod_size = 0ULL;
            if (out->module_count == 1U && cur_mod_name != nullptr) {
                out->kernel_name = cur_mod_name;
                in_kernel = true;
            } else {
                in_kernel = false;
            }
        } else if (type == MODINFO_TYPE && len > 0U && payload[len - 1U] == '\0') {
            const char *mtype = (const char *)payload;
            if (in_kernel) {
                out->kernel_type = mtype;
            } else if (__builtin_strcmp(mtype, "mfs_root") == 0 ||
                       __builtin_strcmp(mtype, "md_image") == 0) {
                in_mfs = true;
                out->has_mfs_root = true;
                if (cur_mod_addr != 0ULL) {
                    out->mfs_root_addr.raw = cur_mod_addr;
                }
                if (cur_mod_size != 0ULL) {
                    out->mfs_root_size = cur_mod_size;
                }
            } else if ((__builtin_strcmp(mtype, "elf module") == 0 ||
                        __builtin_strcmp(mtype, "elf64 module") == 0) &&
                       out->preload_count < MB_MAX_PRELOAD_MODS) {
                uint32_t idx = out->preload_count++;
                cur_preload = (int32_t)idx;
                out->preloads[idx] = (mb_preload_mod_t){
                    .name = cur_mod_name,
                    .type = mtype,
                    .addr = { .raw = cur_mod_addr },
                    .size = cur_mod_size,
                };
            }
        } else if (type == MODINFO_ADDR && len == 8U) {
            uint64_t a = normalize_loader_va(read_u64_unaligned(payload));
            cur_mod_addr = a;
            if (in_kernel) {
                out->kernel_addr.raw = a;
            } else if (in_mfs) {
                out->mfs_root_addr.raw = a;
            } else if (cur_preload >= 0) {
                out->preloads[cur_preload].addr.raw = a;
            }
        } else if (type == MODINFO_SIZE && len == 8U) {
            uint64_t sz = read_u64_unaligned(payload);
            cur_mod_size = sz;
            if (in_kernel) {
                out->kernel_size = sz;
            } else if (in_mfs) {
                out->mfs_root_size = sz;
            } else if (cur_preload >= 0) {
                out->preloads[cur_preload].size = sz;
            }
        } else if ((type & MODINFO_METADATA) != 0U) {
            uint32_t md = type & ~(uint32_t)MODINFO_METADATA;
            if (cur_preload >= 0) {
                if (md == MODINFOMD_ELFHDR && len >= 64U) {
                    out->preloads[cur_preload].elfhdr = payload;
                } else if (md == MODINFOMD_DYNAMIC && len == 8U) {
                    out->preloads[cur_preload].dynamic_off = read_u64_unaligned(payload);
                    out->preloads[cur_preload].has_dynamic = true;
                } else if (md == MODINFOMD_SHDR && len > 0U) {
                    out->preloads[cur_preload].shdr = payload;
                    out->preloads[cur_preload].shdr_size = len;
                }
            } else if (md == MODINFOMD_ENVP && len == 8U) {
                out->envp.raw = normalize_loader_va(read_u64_unaligned(payload));
            } else if (md == MODINFOMD_HOWTO && len == 4U) {
                out->boothowto = read_u32_unaligned(payload);
            } else if (md == MODINFOMD_KERNEND && len == 8U) {
                out->kernend.raw = normalize_loader_va(read_u64_unaligned(payload));
            } else if (md == MODINFOMD_FW_HANDLE && len == 8U) {
                out->has_fw_handle = true;
                out->fw_handle = read_u64_unaligned(payload);
            } else if (md == MODINFOMD_EFI_MAP && len >= sizeof(struct efi_map_header)) {
                struct efi_map_header hdr = {};
                __builtin_memcpy(&hdr, payload, sizeof(hdr));
                size_t hdr_aligned = (sizeof(struct efi_map_header) + 15U) & ~(size_t)15U;
                if (len >= hdr_aligned && hdr.descriptor_size > 0ULL) {
                    uint64_t avail = len - hdr_aligned;
                    uint64_t map_bytes = hdr.memory_size < avail ? hdr.memory_size : avail;
                    out->has_efi_map = true;
                    out->efi_map_data = payload + hdr_aligned;
                    out->efi_map_bytes = map_bytes;
                    out->efi_desc_size = hdr.descriptor_size;
                    out->efi_desc_version = hdr.descriptor_version;
                    out->efi_desc_count = (uint32_t)(map_bytes / hdr.descriptor_size);
                }
            } else if (md == MODINFOMD_EFI_FB && len >= sizeof(struct efi_fb)) {
                struct efi_fb fb = {};
                __builtin_memcpy(&fb, payload, sizeof(fb));
                out->has_efi_fb = true;
                out->fb_addr = fb.fb_addr;
                out->fb_size = fb.fb_size;
                out->fb_width = fb.fb_width;
                out->fb_height = fb.fb_height;
                out->fb_stride = fb.fb_stride;
            } else if (md == MODINFOMD_DTBP && len >= 8U) {
                out->has_dtb = true;
                out->dtb_addr.raw = read_u64_unaligned(payload);
                out->dtb_size = len;
            }
#if defined(__riscv)
            else if (md == MODINFOMD_BOOT_HARTID && len == 8U) {
                out->has_boot_hartid = true;
                out->boot_hartid = read_u64_unaligned(payload);
            }
#endif
        }

        consumed += 8U + padded;
    }

    return MB_EINVAL;
}

void arch_print_boot_info(const mb_boot_info_t *MB_NONNULL info) {
    arch_early_puts("ModernBSD booting on ");
    arch_early_puts(arch_isa_name());
    arch_early_puts("\n");

    arch_early_puts("  kernel: ");
    arch_early_puts(info->kernel_name != nullptr ? info->kernel_name : "<unknown>");
    arch_early_puts(" type=");
    arch_early_puts(info->kernel_type != nullptr ? info->kernel_type : "<unknown>");
    arch_early_puts(" addr=");
    arch_early_put_hex(info->kernel_addr.raw);
    arch_early_puts(" size=");
    arch_early_put_hex(info->kernel_size);
    arch_early_puts("\n");

    arch_early_puts("  layout: phys_base=");
    arch_early_put_hex(info->phys_base.raw);
    arch_early_puts(" kernend=");
    arch_early_put_hex(info->kernend.raw);
    arch_early_puts(" envp=");
    arch_early_put_hex(info->envp.raw);
    arch_early_puts(" records=");
    arch_early_put_dec(info->record_count);
    arch_early_puts(" modules=");
    arch_early_put_dec(info->module_count);
    arch_early_puts("\n");

    if (info->has_efi_map) {
        arch_early_puts("  efi_map: descriptors=");
        arch_early_put_dec(info->efi_desc_count);
        arch_early_puts(" desc_size=");
        arch_early_put_dec(info->efi_desc_size);
        arch_early_puts(" version=");
        arch_early_put_dec(info->efi_desc_version);
        arch_early_puts("\n");
    }
    if (info->has_efi_fb) {
        arch_early_puts("  efi_fb: ");
        arch_early_put_dec(info->fb_width);
        arch_early_puts("x");
        arch_early_put_dec(info->fb_height);
        arch_early_puts(" stride=");
        arch_early_put_dec(info->fb_stride);
        arch_early_puts(" addr=");
        arch_early_put_hex(info->fb_addr);
        arch_early_puts("\n");
    }
    if (info->has_fw_handle) {
        arch_early_puts("  fw_handle: ");
        arch_early_put_hex(info->fw_handle);
        arch_early_puts("\n");
    }
    if (info->has_dtb) {
        arch_early_puts("  dtb: addr=");
        arch_early_put_hex(info->dtb_addr.raw);
        arch_early_puts("\n");
    }
    if (info->has_boot_hartid) {
        arch_early_puts("  boot_hartid: ");
        arch_early_put_dec(info->boot_hartid);
        arch_early_puts("\n");
    }
    if (info->has_mfs_root) {
        arch_early_puts("  mfs_root: addr=");
        arch_early_put_hex(info->mfs_root_addr.raw);
        arch_early_puts(" size=");
        arch_early_put_hex(info->mfs_root_size);
        arch_early_puts("\n");
    }
}

const char *MB_NULLABLE arch_boot_kenv_find(const mb_boot_info_t *MB_NONNULL info,
                                            const char *MB_NONNULL key) {
    if (info->envp.raw == 0ULL) {
        return nullptr;
    }
    size_t klen = __builtin_strlen(key);
    /* Sound: info->envp is the mapped NUL-terminated loader.efi environment block. */
    const char *p = MB_RAW_PTR_FROM_ADDR(const char *, info->envp.raw);
    for (size_t guard = 0U; guard < 1024U && *p != '\0'; guard++) {
        size_t slen = __builtin_strlen(p);
        if (slen > klen && __builtin_memcmp(p, key, klen) == 0 && p[klen] == '=') {
            return p + klen + 1U;
        }
        p += slen + 1U;
    }
    return nullptr;
}
