/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026, James R Kane */
/*
 * Layer 3 Native C23 Kernel Module Linker & Registry (docs/lld/module-linking.md).
 * Supports ELF64 ET_DYN .ko modules (preloaded by loader.efi or loaded via
 * kldload(2)), build-time ABI fingerprint verification, W^X segment protection,
 * cross-module symbol resolution & dependency tracking, and lease-based unload.
 * Zero raw-boundary lines.
 */

#ifndef MB_CORE_KLD_H
#define MB_CORE_KLD_H

#include <arch/boot_info.h>
#include <core/exec.h>
#include <core/lease.h>
#include <mb/types.h>

constexpr uint32_t MB_MODULE_MAGIC = 0x4d424b4dU; /* "MBKM" */
constexpr uint32_t MB_MODULE_DESC_VERSION = 1U;
constexpr size_t MB_MODULE_MAX_DEPS = 8U;
constexpr size_t MB_MODULE_NAME_MAX = 48U;
constexpr size_t MB_KLD_MAX_FILES = 64U;

enum mb_module_kind : uint8_t {
    MB_MOD_MISC = 0,
    MB_MOD_DRIVER = 1,
    MB_MOD_FS = 2,
    MB_MOD_GEOM = 3,
    MB_MOD_PROTO = 4,
    MB_MOD_MAC = 5,
    MB_MOD_KIND_COUNT = 6,
};

enum mb_kld_state : uint8_t {
    MB_KLD_EMPTY = 0,
    MB_KLD_LOADING = 1,
    MB_KLD_LIVE = 2,
    MB_KLD_UNLOADING = 3,
    MB_KLD_UNLOADED = 4,
};

typedef struct mb_module_ops {
    mb_errno_t (*MB_NONNULL attach)(mb_lease_t *MB_NONNULL lease,
                                    void *MB_NULLABLE *MB_NONNULL out_priv);
    mb_errno_t (*MB_NULLABLE quiesce)(mb_lease_t *MB_NONNULL lease, void *MB_NULLABLE priv,
                                      bool force);
    void (*MB_NONNULL detach)(mb_lease_t *MB_NONNULL lease, void *MB_NULLABLE priv);
} mb_module_ops_t;

typedef struct mb_module_desc {
    uint32_t magic;
    uint32_t desc_version;
    uint64_t abi_hash;
    uint32_t mod_version;
    enum mb_module_kind kind;
    uint8_t flags;
    uint16_t dep_count;
    const char *MB_NONNULL name;
    const char *MB_NULLABLE deps[MB_MODULE_MAX_DEPS];
    const mb_module_ops_t *MB_NULLABLE ops;
    const void *MB_NULLABLE subsys_ops;
} mb_module_desc_t;

/* Export a function or global from a loadable .ko module for kldsym / dependents. */
#define MB_MODULE_EXPORT __attribute__((visibility("default")))

/* Define the canonical .mb_module manifest symbol inside a native C23 .ko. */
#define MB_MODULE_DEFINE(name_str, ver, mod_kind, ops_ptr, subsys_ptr, ...)                        \
    extern const mb_module_desc_t mb_module_desc;                                                  \
    const mb_module_desc_t mb_module_desc                                                          \
        __attribute__((used, section(".mb_module"), visibility("default"))) = {                    \
            .magic = MB_MODULE_MAGIC,                                                              \
            .desc_version = MB_MODULE_DESC_VERSION,                                                \
            .abi_hash = MB_MODULE_ABI_HASH,                                                        \
            .mod_version = (ver),                                                                  \
            .kind = (mod_kind),                                                                    \
            .flags = 0U,                                                                           \
            .name = (name_str),                                                                    \
            .ops = (ops_ptr),                                                                      \
            .subsys_ops = (subsys_ptr),                                                            \
            __VA_ARGS__                                                                            \
        }

/* Exported kernel symbol entry placed in .mb_ksymtab (linked in image/src/ksymtab.c). */
typedef struct {
    const char *MB_NONNULL name;
    uint64_t addr;
    uint32_t size;
    uint32_t flags;
} mb_ksym_t;

#define MB_EXPORT_SYMBOL(sym)                                                                      \
    static const mb_ksym_t mb_ksym_##sym                                                           \
        __attribute__((used, aligned(8), section(".mb_ksymtab"))) = {                              \
            .name = #sym,                                                                          \
            .addr = (uint64_t)(uintptr_t)(&(sym)),                                                 \
            .size = 0U,                                                                            \
            .flags = 0U,                                                                           \
        }

#define MB_EXPORT_SYMBOL_NAMED(sym_name, sym_expr)                                                 \
    static const mb_ksym_t mb_ksym_named_##sym_name                                                \
        __attribute__((used, aligned(8), section(".mb_ksymtab"))) = {                              \
            .name = #sym_name,                                                                     \
            .addr = (uint64_t)(uintptr_t)(sym_expr),                                               \
            .size = 0U,                                                                            \
            .flags = 0U,                                                                           \
        }

/* Upward subsystem attach/quiesce/detach ops table registered by L4/L5. */
typedef struct {
    mb_errno_t (*MB_NONNULL attach)(const char *MB_NONNULL mod_name, mb_lease_t *MB_NONNULL lease,
                                    const void *MB_NONNULL subsys_ops,
                                    void *MB_NULLABLE *MB_NONNULL out_handle);
    mb_errno_t (*MB_NULLABLE quiesce)(const char *MB_NONNULL mod_name, mb_lease_t *MB_NONNULL lease,
                                      void *MB_NULLABLE handle, bool force,
                                      mb_sleepable_t *MB_NONNULL ctx);
    void (*MB_NONNULL detach)(const char *MB_NONNULL mod_name, mb_lease_t *MB_NONNULL lease,
                              void *MB_NULLABLE handle, bool force,
                              mb_sleepable_t *MB_NONNULL ctx);
} mb_kld_subsys_ops_t;

/* VFS file reader callback registered by L5 (allocates buffer via mb_kmalloc(len, 64)). */
typedef mb_errno_t (*mb_kld_file_reader_fn_t)(const char *MB_NONNULL path,
                                              uint8_t *MB_NULLABLE *MB_NONNULL out_buf,
                                              size_t *MB_NONNULL out_len,
                                              mb_sleepable_t *MB_NONNULL ctx);

/* Devctl / event notification hook registered by L5/L7. */
typedef void (*mb_kld_notify_fn_t)(const char *MB_NONNULL msg);

typedef struct {
    int id;
    int refs;
    uint64_t address;
    size_t size;
    char name[64];
    char pathname[256];
} mb_kld_file_info_t;

typedef struct {
    int id;
    int fileid;
    int refs;
    char name[64];
} mb_kld_mod_info_t;

typedef struct {
    uint64_t abi_hash;
    uint32_t loaded_count;
    uint32_t preloaded_count;
    uint64_t total_loads;
    uint64_t total_unloads;
    uint64_t abi_rejections;
    uint32_t last_unload_ledger_rem;
} mb_kld_stats_t;

/* Initialization and L4/L5 hook registration. */
void mb_kld_init(void);
void mb_kld_register_subsys(enum mb_module_kind kind, const mb_kld_subsys_ops_t *MB_NONNULL ops);
void mb_kld_set_file_reader(mb_kld_file_reader_fn_t MB_NULLABLE fn);
void mb_kld_set_notify_cb(mb_kld_notify_fn_t MB_NULLABLE fn);

/* Link any .ko modules preloaded by loader.efi during boot. */
void mb_kld_attach_preloaded(const mb_boot_info_t *MB_NONNULL info, mb_sleepable_t *MB_NONNULL ctx)
    MB_REQUIRES(ctx);

/* Load and unload operations. */
[[nodiscard]] mb_errno_t mb_kld_load_file(const char *MB_NONNULL name_or_path,
                                          int *MB_NONNULL out_fileid,
                                          mb_sleepable_t *MB_NONNULL ctx) MB_REQUIRES(ctx);
[[nodiscard]] mb_errno_t mb_kld_load_bytes(const char *MB_NONNULL pathname, mb_span_t bytes,
                                           bool is_preloaded, uint64_t dynamic_off,
                                           bool has_dynamic, int *MB_NONNULL out_fileid,
                                           mb_sleepable_t *MB_NONNULL ctx) MB_REQUIRES(ctx);
[[nodiscard]] mb_errno_t mb_kld_unload(int fileid, bool force, mb_sleepable_t *MB_NONNULL ctx)
    MB_REQUIRES(ctx);

/* Query operations backing kld* and mod* syscalls. */
int mb_kld_find(const char *MB_NONNULL name);
int mb_kld_next(int fileid);
[[nodiscard]] mb_errno_t mb_kld_stat(int fileid, mb_kld_file_info_t *MB_NONNULL out);
int mb_kld_firstmod(int fileid);
int mb_kld_mod_find(const char *MB_NONNULL name);
int mb_kld_mod_next(int modid);
int mb_kld_mod_fnext(int modid);
[[nodiscard]] mb_errno_t mb_kld_mod_stat(int modid, mb_kld_mod_info_t *MB_NONNULL out);
[[nodiscard]] mb_errno_t mb_kld_sym_lookup(int fileid, const char *MB_NONNULL symname,
                                           uint64_t *MB_NONNULL out_addr,
                                           size_t *MB_NONNULL out_size);

/* Module search path (kern.module_path) & telemetry. */
void mb_kld_module_path_get(char *MB_NONNULL buf, size_t cap);
[[nodiscard]] mb_errno_t mb_kld_module_path_set(const char *MB_NONNULL path);
void mb_kld_stats_get(mb_kld_stats_t *MB_NONNULL out);
uint64_t mb_kld_abi_hash(void);

#endif /* MB_CORE_KLD_H */
