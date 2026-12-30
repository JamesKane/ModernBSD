/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026, James R Kane */
/*
 * Parsed FreeBSD loader.efi boot metadata (docs/design/02-arch-boot.md).
 * Raw loader records are validated once at the L1 edge into mb_boot_info_t.
 */

#ifndef MB_ARCH_BOOT_INFO_H
#define MB_ARCH_BOOT_INFO_H

#include <mb/types.h>

constexpr size_t MB_MAX_PRELOAD_MODS = 16U;

typedef struct {
    const char *MB_NULLABLE name;
    const char *MB_NULLABLE type;
    mb_kvaddr_t addr;
    uint64_t size;
    uint64_t dynamic_off;
    bool has_dynamic;
    const void *MB_NULLABLE elfhdr;
    const void *MB_NULLABLE shdr;
    uint64_t shdr_size;
} mb_preload_mod_t;

typedef struct {
    const char *MB_NULLABLE kernel_name;
    const char *MB_NULLABLE kernel_type;
    mb_kvaddr_t kernel_addr;
    uint64_t kernel_size;
    mb_kvaddr_t kernend;
    mb_paddr_t phys_base;
    mb_kvaddr_t envp;
    uint32_t boothowto;
    bool has_efi_map;
    const void *MB_NULLABLE efi_map_data;
    uint64_t efi_map_bytes;
    uint64_t efi_desc_size;
    uint32_t efi_desc_version;
    uint32_t efi_desc_count;
    bool has_efi_fb;
    uint64_t fb_addr;
    uint64_t fb_size;
    uint32_t fb_width;
    uint32_t fb_height;
    uint32_t fb_stride;
    bool has_dtb;
    mb_kvaddr_t dtb_addr;
    uint64_t dtb_size;
    bool has_fw_handle;
    uint64_t fw_handle;
    bool has_boot_hartid;
    uint64_t boot_hartid;
    bool has_mfs_root;
    mb_kvaddr_t mfs_root_addr;
    uint64_t mfs_root_size;
    mb_preload_mod_t preloads[MB_MAX_PRELOAD_MODS];
    uint32_t preload_count;
    uint32_t module_count;
    uint32_t record_count;
} mb_boot_info_t;

[[nodiscard]] mb_errno_t arch_parse_boot_info(uint64_t metadata_va, uint64_t kernend_va,
                                              uint64_t phys_base,
                                              mb_boot_info_t *MB_NONNULL out);

void arch_print_boot_info(const mb_boot_info_t *MB_NONNULL info);
const char *MB_NULLABLE arch_boot_kenv_find(const mb_boot_info_t *MB_NONNULL info,
                                            const char *MB_NONNULL key);

#endif /* MB_ARCH_BOOT_INFO_H */
