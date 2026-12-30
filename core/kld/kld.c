/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026, James R Kane */
/*
 * Layer 3 Native C23 Kernel Module Linker & Registry (docs/lld/module-linking.md).
 * Zero raw-boundary lines.
 */

#include <arch/address_map.h>
#include <core/kld.h>
#include <core/mem.h>
#include <lib/kld.h>
#include <mb/log.h>
#include <mb/mem.h>
#include <mb/sync.h>
#include <mb_module_abi.h>

extern const mb_ksym_t mb_ksymtab_start[];
extern const mb_ksym_t mb_ksymtab_end[];

/* Built-in kernel modules reported under file id 1 ("kernel"). */
static const char *const k_builtin_mods[] = {
    "kernel",    "g_disk",     "g_part",     "g_part_gpt", "g_part_mbr",
    "g_label",   "g_md",       "ufs",        "msdosfs",    "tmpfs",
    "devfs",     "virtio_pci", "virtio_blk", "virtio_random",
};

constexpr int BUILTIN_FILE_ID = 1;
constexpr int BUILTIN_MOD_COUNT = (int)(sizeof(k_builtin_mods) / sizeof(k_builtin_mods[0]));

typedef struct {
    enum mb_kld_state state;
    int fileid;
    int modid;
    bool preloaded;
    char name[MB_MODULE_NAME_MAX];
    char filename[64];
    char pathname[256];
    mb_kvaddr_t base_va;
    size_t total_pages;
    size_t mapped_bytes;
    mb_kld_dyn_info_t dyn;
    const mb_module_desc_t *MB_NULLABLE desc;
    mb_lease_t *MB_NULLABLE lease;
    void *MB_NULLABLE drv_priv;
    void *MB_NULLABLE subsys_handle;
    enum mb_module_kind kind;
    int dep_fileids[MB_MODULE_MAX_DEPS];
    uint16_t dep_count;
    uint32_t dep_refs; /* number of live modules depending on this module */
} kld_slot_t;

static mb_sleeplock_t g_kld_op_lock;
static mb_spinlock_t g_kld_lock = MB_SPINLOCK_INIT_RANK(MB_RANK_KLD);
static kld_slot_t g_kld_slots[MB_KLD_MAX_FILES] MB_GUARDED_BY(g_kld_lock);
static int g_next_fileid MB_GUARDED_BY(g_kld_lock) = 2;
static int g_next_modid MB_GUARDED_BY(g_kld_lock) = BUILTIN_MOD_COUNT + 1;
static char g_module_path[256] MB_GUARDED_BY(g_kld_lock) = "/boot/kernel;/boot/modules";

static const mb_kld_subsys_ops_t *MB_NULLABLE g_subsys_ops[MB_MOD_KIND_COUNT];
static mb_kld_file_reader_fn_t MB_NULLABLE g_file_reader = nullptr;
static mb_kld_notify_fn_t MB_NULLABLE g_notify_cb = nullptr;

static atomic_uint_least32_t g_loaded_count = 0U;
static atomic_uint_least32_t g_preloaded_count = 0U;
static atomic_uint_least64_t g_total_loads = 0ULL;
static atomic_uint_least64_t g_total_unloads = 0ULL;
static atomic_uint_least64_t g_abi_rejections = 0ULL;
static atomic_uint_least32_t g_last_unload_ledger_rem = 0U;

static void copy_str(char *MB_NONNULL dst, size_t cap, const char *MB_NONNULL src) {
    size_t n = strnlen(src, cap - 1U);
    memcpy(dst, src, n);
    dst[n] = '\0';
}

static const char *MB_NONNULL path_basename(const char *MB_NONNULL path) {
    const char *slash = nullptr;
    for (const char *p = path; *p != '\0'; p++) {
        if (*p == '/') {
            slash = p;
        }
    }
    return (slash != nullptr && slash[1] != '\0') ? (slash + 1) : path;
}

static int find_builtin_mod_idx(const char *MB_NONNULL name) {
    for (int i = 0; i < BUILTIN_MOD_COUNT; i++) {
        if (strcmp(k_builtin_mods[i], name) == 0) {
            return i + 1;
        }
    }
    return -1;
}

static void strip_ko_suffix(const char *MB_NONNULL src, char *MB_NONNULL dst, size_t cap) {
    const char *base = path_basename(src);
    size_t n = strnlen(base, cap - 1U);
    if (n > 3U && base[n - 3U] == '.' && base[n - 2U] == 'k' && base[n - 1U] == 'o') {
        n -= 3U;
    }
    memcpy(dst, base, n);
    dst[n] = '\0';
}

static bool lookup_ksymtab(const char *MB_NONNULL name, uint64_t *MB_NONNULL out_addr,
                           size_t *MB_NULLABLE out_size) {
    for (const mb_ksym_t *s = mb_ksymtab_start; s < mb_ksymtab_end; s++) {
        if (s->name != nullptr && strcmp(s->name, name) == 0) {
            *out_addr = s->addr;
            if (out_size != nullptr) {
                *out_size = s->size;
            }
            return true;
        }
    }
    return false;
}

static bool lookup_live_mod_sym_locked(const char *MB_NONNULL name, int filter_fileid,
                                       uint64_t *MB_NONNULL out_addr,
                                       size_t *MB_NULLABLE out_size) MB_REQUIRES(g_kld_lock) {
    for (size_t i = 0U; i < MB_KLD_MAX_FILES; i++) {
        const kld_slot_t *sl = &g_kld_slots[i];
        if (sl->state != MB_KLD_LIVE) {
            continue;
        }
        if (filter_fileid > 0 && sl->fileid != filter_fileid) {
            continue;
        }
        mb_span_t img = {
            .ptr = mb_kmap_va_to_ptr(sl->base_va),
            .len = sl->mapped_bytes,
        };
        mb_kld_sym_info_t info = {};
        if (mb_kld_find_sym(img, &sl->dyn, name, &info)) {
            *out_addr = sl->base_va.raw + info.offset;
            if (out_size != nullptr) {
                *out_size = (size_t)info.size;
            }
            return true;
        }
    }
    return false;
}

static bool resolve_symbol_cb(void *MB_NULLABLE ctx, const char *MB_NONNULL name,
                              uint64_t *MB_NONNULL out_addr) MB_REQUIRES(!&g_kld_lock) {
    (void)ctx;
    if (lookup_ksymtab(name, out_addr, nullptr)) {
        return true;
    }
    mb_spin_lock(&g_kld_lock);
    bool ok = lookup_live_mod_sym_locked(name, 0, out_addr, nullptr);
    mb_spin_unlock(&g_kld_lock);
    return ok;
}

typedef struct {
    const mb_module_desc_t *MB_NONNULL desc;
    void *MB_NULLABLE priv;
    mb_lease_t *MB_NONNULL lease;
} kld_lease_ctx_t;

static void kld_lease_destroy(void *MB_NULLABLE drv_state) {
    kld_lease_ctx_t *lctx = (kld_lease_ctx_t *)drv_state;
    if (lctx == nullptr) {
        return;
    }
    if (lctx->desc->ops != nullptr && lctx->desc->ops->detach != nullptr) {
        lctx->desc->ops->detach(lctx->lease, lctx->priv);
    }
    mb_kfree(lctx, sizeof(*lctx), alignof(kld_lease_ctx_t));
}

static const mb_lease_ops_t g_kld_lease_ops = {
    .name = "kld-module",
    .stop = nullptr,
    .fail_inflight = nullptr,
    .destroy = kld_lease_destroy,
};

void mb_kld_init(void) MB_REQUIRES(!&g_kld_lock) {
    mb_sleeplock_init(&g_kld_op_lock, "kld-op", 2U);
    mb_spin_lock(&g_kld_lock);
    memset(g_kld_slots, 0, sizeof(g_kld_slots));
    g_next_fileid = 2;
    g_next_modid = BUILTIN_MOD_COUNT + 1;
    mb_spin_unlock(&g_kld_lock);
}

void mb_kld_register_subsys(enum mb_module_kind kind, const mb_kld_subsys_ops_t *MB_NONNULL ops) {
    if ((size_t)kind < (size_t)MB_MOD_KIND_COUNT) {
        g_subsys_ops[kind] = ops;
    }
}

void mb_kld_set_file_reader(mb_kld_file_reader_fn_t MB_NULLABLE fn) {
    g_file_reader = fn;
}

void mb_kld_set_notify_cb(mb_kld_notify_fn_t MB_NULLABLE fn) {
    g_notify_cb = fn;
}

uint64_t mb_kld_abi_hash(void) {
    return MB_MODULE_ABI_HASH;
}

static bool ptr_in_module(uint64_t addr, uint64_t base, size_t len) {
    return addr >= base && addr < base + len;
}

static int find_slot_by_name_locked(const char *MB_NONNULL name) MB_REQUIRES(g_kld_lock) {
    char bare[MB_MODULE_NAME_MAX] = {};
    strip_ko_suffix(name, bare, sizeof(bare));
    for (size_t i = 0U; i < MB_KLD_MAX_FILES; i++) {
        if (g_kld_slots[i].state == MB_KLD_LIVE) {
            if (strcmp(g_kld_slots[i].name, name) == 0 ||
                strcmp(g_kld_slots[i].filename, name) == 0 ||
                strcmp(g_kld_slots[i].name, bare) == 0) {
                return (int)i;
            }
        }
    }
    return -1;
}

static int find_slot_by_fileid_locked(int fileid) MB_REQUIRES(g_kld_lock) {
    for (size_t i = 0U; i < MB_KLD_MAX_FILES; i++) {
        if (g_kld_slots[i].state == MB_KLD_LIVE && g_kld_slots[i].fileid == fileid) {
            return (int)i;
        }
    }
    return -1;
}

static mb_errno_t load_bytes_locked(const char *MB_NONNULL pathname, mb_span_t bytes,
                                    bool is_preloaded, uint64_t dynamic_off, bool has_dynamic,
                                    int *MB_NONNULL out_fileid, mb_sleepable_t *MB_NONNULL ctx)
    MB_REQUIRES(&g_kld_op_lock) MB_REQUIRES(!&g_kld_lock) MB_REQUIRES(ctx) {
    (void)ctx;
    uint16_t mach = mb_kld_native_machine();
    mb_kld_image_plan_t plan = {};
    mb_errno_t err =
        is_preloaded ? mb_kld_parse_preloaded(bytes, mach, dynamic_off, has_dynamic, &plan)
                     : mb_kld_parse_elf(bytes, mach, &plan);
    if (mb_is_err(err)) {
        mb_logf("kld: '%s': invalid ELF64 ET_DYN module (%s)\n", pathname, mb_errno_name(err));
        return err;
    }

    size_t pages = (size_t)(plan.total_size / 4096ULL);
    mb_kvaddr_t base_va = {};
    err = mb_kmap_memory(pages, MB_PROT_RW, &base_va);
    if (mb_is_err(err)) {
        return err;
    }
    uint8_t *img = (uint8_t *)mb_kmap_va_to_ptr(base_va);
    size_t img_len = (size_t)plan.total_size;

    err = mb_kld_copy_segments(bytes, &plan, img, img_len);
    if (mb_is_err(err)) {
        mb_kmap_end(base_va, pages, true);
        return err;
    }

    mb_span_t mapped_span = { .ptr = img, .len = img_len };
    mb_kld_dyn_info_t dyn = {};
    err = mb_kld_parse_dynamic(mapped_span, &plan, &dyn);
    if (mb_is_err(err)) {
        mb_logf("kld: '%s': invalid PT_DYNAMIC tables (%s)\n", pathname, mb_errno_name(err));
        mb_kmap_end(base_va, pages, true);
        return err;
    }

    /* Locate mb_module_desc and strictly validate magic, version, & ABI hash BEFORE relocating. */
    mb_kld_sym_info_t desc_sym = {};
    if (!mb_kld_find_sym(mapped_span, &dyn, "mb_module_desc", &desc_sym) ||
        desc_sym.offset + sizeof(mb_module_desc_t) > img_len) {
        mb_logf("kld: '%s': missing valid mb_module_desc manifest\n", pathname);
        mb_kmap_end(base_va, pages, true);
        return MB_ENOEXEC;
    }

    mb_module_desc_t raw_desc = {};
    memcpy(&raw_desc, img + desc_sym.offset, sizeof(raw_desc));
    if (raw_desc.magic != MB_MODULE_MAGIC || raw_desc.desc_version != MB_MODULE_DESC_VERSION ||
        raw_desc.flags != 0U || raw_desc.dep_count > MB_MODULE_MAX_DEPS ||
        (size_t)raw_desc.kind >= (size_t)MB_MOD_KIND_COUNT) {
        mb_logf("kld: '%s': invalid mb_module_desc header (magic=0x%x ver=%u)\n", pathname,
                (unsigned int)raw_desc.magic, (unsigned int)raw_desc.desc_version);
        mb_kmap_end(base_va, pages, true);
        return MB_ENOEXEC;
    }
    if (raw_desc.abi_hash != MB_MODULE_ABI_HASH) {
        atomic_fetch_add_explicit(&g_abi_rejections, 1ULL, memory_order_relaxed);
        mb_logf("kld: '%s': ABI hash mismatch (module=0x%016llx kernel=0x%016llx) -> ENOEXEC\n",
                pathname, (unsigned long long)raw_desc.abi_hash,
                (unsigned long long)MB_MODULE_ABI_HASH);
        mb_kmap_end(base_va, pages, true);
        return MB_ENOEXEC;
    }

    /* Apply ELF64 relocations against kernel .mb_ksymtab + already-live .ko modules. */
    char unresolved[64] = {};
    err = mb_kld_apply_relocs(img, img_len, base_va.raw, mach, &dyn, resolve_symbol_cb, nullptr,
                              unresolved, sizeof(unresolved));
    if (mb_is_err(err)) {
        if (unresolved[0] != '\0') {
            mb_logf("kld: '%s': unresolved symbol '%s'\n", pathname, unresolved);
        } else {
            mb_logf("kld: '%s': relocation error (%s)\n", pathname, mb_errno_name(err));
        }
        mb_kmap_end(base_va, pages, true);
        return err;
    }

    /* Validate relocated manifest pointers lie inside this module's mapped image. */
    const mb_module_desc_t *desc =
        (const mb_module_desc_t *)mb_kmap_va_to_ptr((mb_kvaddr_t){ base_va.raw + desc_sym.offset });
    if (!ptr_in_module((uint64_t)(uintptr_t)desc->name, base_va.raw, img_len) ||
        !mb_kld_valid_name(desc->name)) {
        mb_logf("kld: '%s': invalid module name pointer\n", pathname);
        mb_kmap_end(base_va, pages, true);
        return MB_ENOEXEC;
    }
    if (desc->ops == nullptr ||
        !ptr_in_module((uint64_t)(uintptr_t)desc->ops, base_va.raw, img_len) ||
        desc->ops->attach == nullptr || desc->ops->detach == nullptr) {
        mb_logf("kld: '%s': missing required attach/detach ops\n", desc->name);
        mb_kmap_end(base_va, pages, true);
        return MB_ENOEXEC;
    }
    if (desc->subsys_ops != nullptr &&
        !ptr_in_module((uint64_t)(uintptr_t)desc->subsys_ops, base_va.raw, img_len)) {
        mb_logf("kld: '%s': invalid subsys_ops pointer\n", desc->name);
        mb_kmap_end(base_va, pages, true);
        return MB_ENOEXEC;
    }

    /* Check duplicate name and verify all declared dependencies are live (or built-in). */
    int dep_fileids[MB_MODULE_MAX_DEPS] = {};
    uint16_t dyn_dep_count = 0U;

    mb_spin_lock(&g_kld_lock);
    if (find_builtin_mod_idx(desc->name) > 0 || find_slot_by_name_locked(desc->name) >= 0) {
        mb_spin_unlock(&g_kld_lock);
        mb_kmap_end(base_va, pages, true);
        return MB_EEXIST;
    }
    for (uint16_t d = 0U; d < desc->dep_count; d++) {
        const char *dname = desc->deps[d];
        if (dname == nullptr || !ptr_in_module((uint64_t)(uintptr_t)dname, base_va.raw, img_len) ||
            !mb_kld_valid_name(dname)) {
            mb_spin_unlock(&g_kld_lock);
            mb_kmap_end(base_va, pages, true);
            return MB_ENOEXEC;
        }
        if (find_builtin_mod_idx(dname) > 0) {
            continue;
        }
        int dslot = find_slot_by_name_locked(dname);
        if (dslot < 0) {
            mb_spin_unlock(&g_kld_lock);
            mb_logf("kld: '%s': missing dependency '%s'\n", desc->name, dname);
            mb_kmap_end(base_va, pages, true);
            return MB_ENOENT;
        }
        dep_fileids[dyn_dep_count++] = g_kld_slots[dslot].fileid;
    }

    int free_slot = -1;
    for (size_t i = 0U; i < MB_KLD_MAX_FILES; i++) {
        if (g_kld_slots[i].state == MB_KLD_EMPTY) {
            free_slot = (int)i;
            g_kld_slots[i].state = MB_KLD_LOADING;
            break;
        }
    }
    mb_spin_unlock(&g_kld_lock);

    if (free_slot < 0) {
        mb_kmap_end(base_va, pages, true);
        return MB_ENOMEM;
    }

    /* Enforce strict W^X page protections per PT_LOAD segment (syncs I-cache for RX). */
    for (size_t i = 0U; i < plan.seg_count; i++) {
        uint64_t seg_start = (plan.segs[i].vaddr - plan.min_vaddr) & ~4095ULL;
        uint64_t seg_end =
            ((plan.segs[i].vaddr - plan.min_vaddr) + plan.segs[i].memsz + 4095ULL) & ~4095ULL;
        size_t seg_pages = (size_t)((seg_end - seg_start) / 4096ULL);
        enum mb_prot prot = MB_PROT_RO;
        if ((plan.segs[i].pf_flags & 1U) != 0U) {
            prot = MB_PROT_RX;
        } else if ((plan.segs[i].pf_flags & 2U) != 0U) {
            prot = MB_PROT_RW;
        }
        if (prot != MB_PROT_RW && seg_pages > 0U) {
            err = mb_kmap_protect((mb_kvaddr_t){ base_va.raw + seg_start }, seg_pages, prot);
            if (mb_is_err(err)) {
                mb_spin_lock(&g_kld_lock);
                g_kld_slots[free_slot].state = MB_KLD_EMPTY;
                mb_spin_unlock(&g_kld_lock);
                mb_kmap_end(base_va, pages, true);
                return err;
            }
        }
    }

    /* Create module lease and attach module + optional subsystem ops. */
    mb_lease_t *lease = nullptr;
    err = mb_lease_create(desc->name, nullptr, &g_kld_lease_ops, &lease);
    if (mb_is_err(err) || lease == nullptr) {
        mb_spin_lock(&g_kld_lock);
        g_kld_slots[free_slot].state = MB_KLD_EMPTY;
        mb_spin_unlock(&g_kld_lock);
        mb_kmap_end(base_va, pages, true);
        return mb_is_err(err) ? err : MB_ENOMEM;
    }

    kld_lease_ctx_t *lctx =
        (kld_lease_ctx_t *)mb_kmalloc(sizeof(*lctx), alignof(kld_lease_ctx_t));
    if (lctx == nullptr) {
        mb_lease_end(lease, MB_END_FAILED);
        mb_kfree(lease, sizeof(*lease), alignof(mb_lease_t));
        mb_spin_lock(&g_kld_lock);
        g_kld_slots[free_slot].state = MB_KLD_EMPTY;
        mb_spin_unlock(&g_kld_lock);
        mb_kmap_end(base_va, pages, true);
        return MB_ENOMEM;
    }
    lctx->desc = desc;
    lctx->priv = nullptr;
    lctx->lease = lease;
    mb_lease_set_state(lease, lctx);
    mb_lease_mark_live(lease);

    void *subsys_handle = nullptr;
    if (desc->subsys_ops != nullptr) {
        const mb_kld_subsys_ops_t *sops = g_subsys_ops[desc->kind];
        if (sops == nullptr) {
            mb_lease_set_state(lease, nullptr);
            mb_kfree(lctx, sizeof(*lctx), alignof(kld_lease_ctx_t));
            mb_lease_end(lease, MB_END_FAILED);
            mb_kfree(lease, sizeof(*lease), alignof(mb_lease_t));
            mb_spin_lock(&g_kld_lock);
            g_kld_slots[free_slot].state = MB_KLD_EMPTY;
            mb_spin_unlock(&g_kld_lock);
            mb_kmap_end(base_va, pages, true);
            return MB_EOPNOTSUPP;
        }
        err = sops->attach(desc->name, lease, desc->subsys_ops, &subsys_handle);
        if (mb_is_err(err)) {
            mb_lease_set_state(lease, nullptr);
            mb_kfree(lctx, sizeof(*lctx), alignof(kld_lease_ctx_t));
            mb_lease_end(lease, MB_END_FAILED);
            mb_kfree(lease, sizeof(*lease), alignof(mb_lease_t));
            mb_spin_lock(&g_kld_lock);
            g_kld_slots[free_slot].state = MB_KLD_EMPTY;
            mb_spin_unlock(&g_kld_lock);
            mb_kmap_end(base_va, pages, true);
            return err;
        }
    }

    void *drv_priv = nullptr;
    err = desc->ops->attach(lease, &drv_priv);
    if (mb_is_err(err)) {
        if (desc->subsys_ops != nullptr && g_subsys_ops[desc->kind] != nullptr) {
            g_subsys_ops[desc->kind]->detach(desc->name, lease, subsys_handle, true, ctx);
        }
        mb_lease_set_state(lease, nullptr);
        mb_kfree(lctx, sizeof(*lctx), alignof(kld_lease_ctx_t));
        mb_lease_end(lease, MB_END_FAILED);
        mb_kfree(lease, sizeof(*lease), alignof(mb_lease_t));
        mb_spin_lock(&g_kld_lock);
        g_kld_slots[free_slot].state = MB_KLD_EMPTY;
        mb_spin_unlock(&g_kld_lock);
        mb_kmap_end(base_va, pages, true);
        return err;
    }
    lctx->priv = drv_priv;

    /* Commit slot to LIVE and increment dependency refcounts. */
    int assigned_fid = 0;
    mb_spin_lock(&g_kld_lock);
    kld_slot_t *sl = &g_kld_slots[free_slot];
    assigned_fid = g_next_fileid++;
    sl->fileid = assigned_fid;
    sl->modid = g_next_modid++;
    sl->preloaded = is_preloaded;
    copy_str(sl->name, sizeof(sl->name), desc->name);
    const char *base_fn = path_basename(pathname);
    if (base_fn[0] != '\0') {
        copy_str(sl->filename, sizeof(sl->filename), base_fn);
    } else {
        mb_snprintf(sl->filename, sizeof(sl->filename), "%s.ko", desc->name);
    }
    copy_str(sl->pathname, sizeof(sl->pathname), pathname);
    sl->base_va = base_va;
    sl->total_pages = pages;
    sl->mapped_bytes = img_len;
    sl->dyn = dyn;
    sl->desc = desc;
    sl->lease = lease;
    sl->drv_priv = drv_priv;
    sl->subsys_handle = subsys_handle;
    sl->kind = desc->kind;
    sl->dep_count = dyn_dep_count;
    sl->dep_refs = 0U;
    for (uint16_t d = 0U; d < dyn_dep_count; d++) {
        sl->dep_fileids[d] = dep_fileids[d];
        int dslot = find_slot_by_fileid_locked(dep_fileids[d]);
        if (dslot >= 0) {
            g_kld_slots[dslot].dep_refs++;
        }
    }
    sl->state = MB_KLD_LIVE;
    mb_spin_unlock(&g_kld_lock);

    atomic_fetch_add_explicit(&g_loaded_count, 1U, memory_order_relaxed);
    atomic_fetch_add_explicit(&g_total_loads, 1ULL, memory_order_relaxed);
    if (is_preloaded) {
        atomic_fetch_add_explicit(&g_preloaded_count, 1U, memory_order_relaxed);
    }

    mb_logf("  kld: loaded '%s' (id=%d base=0x%llx size=%zu%s)\n", desc->name, assigned_fid,
            (unsigned long long)base_va.raw, img_len, is_preloaded ? " preloaded" : "");
    if (g_notify_cb != nullptr) {
        char ev[96];
        mb_snprintf(ev, sizeof(ev), "!system=KLD subsystem=module type=LOAD name=%s\n", desc->name);
        g_notify_cb(ev);
    }
    *out_fileid = assigned_fid;
    return MB_OK;
}

mb_errno_t mb_kld_load_bytes(const char *MB_NONNULL pathname, mb_span_t bytes, bool is_preloaded,
                             uint64_t dynamic_off, bool has_dynamic, int *MB_NONNULL out_fileid,
                             mb_sleepable_t *MB_NONNULL ctx) MB_REQUIRES(ctx)
    MB_REQUIRES(!&g_kld_op_lock) MB_REQUIRES(!&g_kld_lock) {
    mb_sleeplock_lock(&g_kld_op_lock, ctx);
    mb_errno_t err =
        load_bytes_locked(pathname, bytes, is_preloaded, dynamic_off, has_dynamic, out_fileid, ctx);
    mb_sleeplock_unlock(&g_kld_op_lock);
    return err;
}

static bool has_slash(const char *MB_NONNULL s) {
    for (const char *p = s; *p != '\0'; p++) {
        if (*p == '/') {
            return true;
        }
    }
    return false;
}

static mb_errno_t try_read_module_file(const char *MB_NONNULL name_or_path,
                                       char *MB_NONNULL resolved_path, size_t path_cap,
                                       uint8_t *MB_NULLABLE *MB_NONNULL out_buf,
                                       size_t *MB_NONNULL out_len, mb_sleepable_t *MB_NONNULL ctx)
    MB_REQUIRES(!&g_kld_lock) MB_REQUIRES(ctx) {
    if (g_file_reader == nullptr) {
        return MB_ENOENT;
    }
    if (name_or_path[0] == '/' || has_slash(name_or_path)) {
        copy_str(resolved_path, path_cap, name_or_path);
        return g_file_reader(resolved_path, out_buf, out_len, ctx);
    }

    char mpath[256] = {};
    mb_spin_lock(&g_kld_lock);
    copy_str(mpath, sizeof(mpath), g_module_path);
    mb_spin_unlock(&g_kld_lock);

    bool has_ko = false;
    size_t nlen = strlen(name_or_path);
    if (nlen > 3U && strcmp(name_or_path + nlen - 3U, ".ko") == 0) {
        has_ko = true;
    }

    const char *p = mpath;
    while (*p != '\0') {
        const char *semi = p;
        while (*semi != '\0' && *semi != ';') {
            semi++;
        }
        size_t dlen = (size_t)(semi - p);
        if (dlen > 0U && dlen < 180U) {
            char dir[184] = {};
            memcpy(dir, p, dlen);
            dir[dlen] = '\0';
            if (has_ko) {
                mb_snprintf(resolved_path, path_cap, "%s/%s", dir, name_or_path);
                if (mb_is_ok(g_file_reader(resolved_path, out_buf, out_len, ctx))) {
                    return MB_OK;
                }
            } else {
                mb_snprintf(resolved_path, path_cap, "%s/%s.ko", dir, name_or_path);
                if (mb_is_ok(g_file_reader(resolved_path, out_buf, out_len, ctx))) {
                    return MB_OK;
                }
                mb_snprintf(resolved_path, path_cap, "%s/%s", dir, name_or_path);
                if (mb_is_ok(g_file_reader(resolved_path, out_buf, out_len, ctx))) {
                    return MB_OK;
                }
            }
        }
        p = (*semi == ';') ? (semi + 1) : semi;
    }
    return MB_ENOENT;
}

mb_errno_t mb_kld_load_file(const char *MB_NONNULL name_or_path, int *MB_NONNULL out_fileid,
                            mb_sleepable_t *MB_NONNULL ctx) MB_REQUIRES(ctx)
    MB_REQUIRES(!&g_kld_op_lock) MB_REQUIRES(!&g_kld_lock) {
    if (name_or_path[0] == '\0') {
        return MB_EINVAL;
    }
    char bare[MB_MODULE_NAME_MAX] = {};
    strip_ko_suffix(name_or_path, bare, sizeof(bare));
    if (find_builtin_mod_idx(bare) > 0) {
        return MB_EEXIST;
    }

    mb_sleeplock_lock(&g_kld_op_lock, ctx);
    mb_spin_lock(&g_kld_lock);
    if (find_slot_by_name_locked(name_or_path) >= 0) {
        mb_spin_unlock(&g_kld_lock);
        mb_sleeplock_unlock(&g_kld_op_lock);
        return MB_EEXIST;
    }
    mb_spin_unlock(&g_kld_lock);

    char resolved_path[256] = {};
    uint8_t *buf = nullptr;
    size_t len = 0U;
    mb_errno_t err =
        try_read_module_file(name_or_path, resolved_path, sizeof(resolved_path), &buf, &len, ctx);
    if (mb_is_err(err) || buf == nullptr) {
        mb_sleeplock_unlock(&g_kld_op_lock);
        return mb_is_err(err) ? err : MB_ENOENT;
    }

    mb_span_t span = { .ptr = buf, .len = len };
    err = load_bytes_locked(resolved_path, span, false, 0ULL, false, out_fileid, ctx);
    mb_kfree(buf, len, 64U);
    mb_sleeplock_unlock(&g_kld_op_lock);
    return err;
}

void mb_kld_attach_preloaded(const mb_boot_info_t *MB_NONNULL info, mb_sleepable_t *MB_NONNULL ctx)
    MB_REQUIRES(ctx) MB_REQUIRES(!&g_kld_op_lock) MB_REQUIRES(!&g_kld_lock) {
    for (uint32_t i = 0U; i < info->preload_count && i < MB_MAX_PRELOAD_MODS; i++) {
        const mb_preload_mod_t *pm = &info->preloads[i];
        if (pm->addr.raw == 0ULL || pm->size < 64ULL) {
            continue;
        }
        const char *pname = (pm->name != nullptr) ? pm->name : "preload.ko";
        mb_span_t bytes = {
            .ptr = mb_kmap_va_to_ptr(pm->addr),
            .len = (size_t)pm->size,
        };
        int fid = 0;
        mb_errno_t err =
            mb_kld_load_bytes(pname, bytes, true, pm->dynamic_off, pm->has_dynamic, &fid, ctx);
        if (mb_is_err(err)) {
            mb_logf("  kld: preloaded '%s' skipped (%s)\n", pname, mb_errno_name(err));
        }
    }
}

mb_errno_t mb_kld_unload(int fileid, bool force, mb_sleepable_t *MB_NONNULL ctx) MB_REQUIRES(ctx)
    MB_REQUIRES(!&g_kld_op_lock) MB_REQUIRES(!&g_kld_lock) {
    if (fileid == BUILTIN_FILE_ID) {
        return MB_EBUSY;
    }

    mb_sleeplock_lock(&g_kld_op_lock, ctx);
    mb_spin_lock(&g_kld_lock);
    int idx = find_slot_by_fileid_locked(fileid);
    if (idx < 0) {
        mb_spin_unlock(&g_kld_lock);
        mb_sleeplock_unlock(&g_kld_op_lock);
        return MB_ENOENT;
    }
    if (g_kld_slots[idx].dep_refs > 0U) {
        mb_spin_unlock(&g_kld_lock);
        mb_sleeplock_unlock(&g_kld_op_lock);
        return MB_EBUSY;
    }

    /* Snapshot fields needed outside spinlock. */
    const mb_module_desc_t *desc = g_kld_slots[idx].desc;
    mb_lease_t *lease = g_kld_slots[idx].lease;
    void *drv_priv = g_kld_slots[idx].drv_priv;
    void *subsys_handle = g_kld_slots[idx].subsys_handle;
    enum mb_module_kind kind = g_kld_slots[idx].kind;
    char mod_name[MB_MODULE_NAME_MAX] = {};
    copy_str(mod_name, sizeof(mod_name), g_kld_slots[idx].name);
    mb_spin_unlock(&g_kld_lock);

    /* Phase 1: Quiesce subsystem (e.g. active VFS mounts) & module. */
    if (desc != nullptr && desc->subsys_ops != nullptr && g_subsys_ops[kind] != nullptr &&
        g_subsys_ops[kind]->quiesce != nullptr) {
        mb_errno_t qerr = g_subsys_ops[kind]->quiesce(mod_name, lease, subsys_handle, force, ctx);
        if (mb_is_err(qerr) && !force) {
            mb_sleeplock_unlock(&g_kld_op_lock);
            return qerr;
        }
    }
    if (desc != nullptr && desc->ops != nullptr && desc->ops->quiesce != nullptr &&
        lease != nullptr) {
        mb_errno_t qerr = desc->ops->quiesce(lease, drv_priv, force);
        if (mb_is_err(qerr) && !force) {
            mb_sleeplock_unlock(&g_kld_op_lock);
            return qerr;
        }
    }

    /* Phase 2: Transition to UNLOADING so no new lookups or dependents can bind. */
    mb_spin_lock(&g_kld_lock);
    g_kld_slots[idx].state = MB_KLD_UNLOADING;
    mb_kvaddr_t base_va = g_kld_slots[idx].base_va;
    size_t total_pages = g_kld_slots[idx].total_pages;
    bool was_preloaded = g_kld_slots[idx].preloaded;
    int dep_fids[MB_MODULE_MAX_DEPS] = {};
    uint16_t dep_cnt = g_kld_slots[idx].dep_count;
    for (uint16_t d = 0U; d < dep_cnt; d++) {
        dep_fids[d] = g_kld_slots[idx].dep_fileids[d];
    }
    mb_spin_unlock(&g_kld_lock);

    /* Phase 3: Detach subsystem registration (e.g. unregister fstype / PCI driver). */
    if (desc != nullptr && desc->subsys_ops != nullptr && g_subsys_ops[kind] != nullptr) {
        g_subsys_ops[kind]->detach(mod_name, lease, subsys_handle, force, ctx);
    }

    /* Phase 4: Run unified 10-step lease ending (close gate, drain users, detach, empty ledger). */
    uint32_t ledger_rem = 0U;
    if (lease != nullptr) {
        mb_lease_end(lease, MB_END_ASKED);
        ledger_rem = mb_lease_ledger_count(lease);
        atomic_store_explicit(&g_last_unload_ledger_rem, ledger_rem, memory_order_release);
        if (mb_lease_get_state(lease) != MB_LEASE_ENDED || ledger_rem != 0U) {
            mb_logf("kld: '%s': lease stuck/non-empty (rem=%u); keeping text/data pinned\n",
                    mod_name, (unsigned int)ledger_rem);
            mb_sleeplock_unlock(&g_kld_op_lock);
            return MB_EBUSY;
        }
        mb_kfree(lease, sizeof(*lease), alignof(mb_lease_t));
    }

    /* Phase 5: Ledger is empty & all callers drained — safe to unmap & free text/data! */
    mb_kmap_end(base_va, total_pages, true);

    /* Phase 6: Release dependency refcounts and clear slot. */
    mb_spin_lock(&g_kld_lock);
    for (uint16_t d = 0U; d < dep_cnt; d++) {
        int dslot = find_slot_by_fileid_locked(dep_fids[d]);
        if (dslot >= 0 && g_kld_slots[dslot].dep_refs > 0U) {
            g_kld_slots[dslot].dep_refs--;
        }
    }
    memset(&g_kld_slots[idx], 0, sizeof(g_kld_slots[idx]));
    g_kld_slots[idx].state = MB_KLD_EMPTY;
    mb_spin_unlock(&g_kld_lock);

    atomic_fetch_sub_explicit(&g_loaded_count, 1U, memory_order_relaxed);
    atomic_fetch_add_explicit(&g_total_unloads, 1ULL, memory_order_relaxed);
    if (was_preloaded) {
        atomic_fetch_sub_explicit(&g_preloaded_count, 1U, memory_order_relaxed);
    }

    mb_logf("  kld: unloaded '%s' (id=%d ledger_rem=%u)\n", mod_name, fileid,
            (unsigned int)ledger_rem);
    if (g_notify_cb != nullptr) {
        char ev[96];
        mb_snprintf(ev, sizeof(ev), "!system=KLD subsystem=module type=UNLOAD name=%s\n", mod_name);
        g_notify_cb(ev);
    }
    mb_sleeplock_unlock(&g_kld_op_lock);
    return MB_OK;
}

int mb_kld_find(const char *MB_NONNULL name) MB_REQUIRES(!&g_kld_lock) {
    if (strcmp(name, "kernel") == 0 || find_builtin_mod_idx(name) > 0) {
        return BUILTIN_FILE_ID;
    }
    mb_spin_lock(&g_kld_lock);
    int idx = find_slot_by_name_locked(name);
    int fid = (idx >= 0) ? g_kld_slots[idx].fileid : -1;
    mb_spin_unlock(&g_kld_lock);
    return fid;
}

int mb_kld_next(int fileid) MB_REQUIRES(!&g_kld_lock) {
    if (fileid == 0) {
        return BUILTIN_FILE_ID;
    }
    mb_spin_lock(&g_kld_lock);
    int best = 0;
    for (size_t i = 0U; i < MB_KLD_MAX_FILES; i++) {
        if (g_kld_slots[i].state == MB_KLD_LIVE && g_kld_slots[i].fileid > fileid) {
            if (best == 0 || g_kld_slots[i].fileid < best) {
                best = g_kld_slots[i].fileid;
            }
        }
    }
    mb_spin_unlock(&g_kld_lock);
    return best;
}

mb_errno_t mb_kld_stat(int fileid, mb_kld_file_info_t *MB_NONNULL out) MB_REQUIRES(!&g_kld_lock) {
    memset(out, 0, sizeof(*out));
    if (fileid == BUILTIN_FILE_ID) {
        out->id = BUILTIN_FILE_ID;
        out->refs = 1;
        out->address = MB_IMAGE_BASE;
        out->size = 4U * 1024U * 1024U;
        copy_str(out->name, sizeof(out->name), "kernel");
        copy_str(out->pathname, sizeof(out->pathname), "/boot/kernel/kernel");
        return MB_OK;
    }
    mb_spin_lock(&g_kld_lock);
    int idx = find_slot_by_fileid_locked(fileid);
    if (idx < 0) {
        mb_spin_unlock(&g_kld_lock);
        return MB_ENOENT;
    }
    const kld_slot_t *sl = &g_kld_slots[idx];
    out->id = sl->fileid;
    out->refs = 1 + (int)sl->dep_refs;
    out->address = sl->base_va.raw;
    out->size = sl->mapped_bytes;
    copy_str(out->name, sizeof(out->name), sl->filename);
    copy_str(out->pathname, sizeof(out->pathname), sl->pathname);
    mb_spin_unlock(&g_kld_lock);
    return MB_OK;
}

int mb_kld_firstmod(int fileid) MB_REQUIRES(!&g_kld_lock) {
    if (fileid == BUILTIN_FILE_ID) {
        return 1;
    }
    mb_spin_lock(&g_kld_lock);
    int idx = find_slot_by_fileid_locked(fileid);
    int mid = (idx >= 0) ? g_kld_slots[idx].modid : -1;
    mb_spin_unlock(&g_kld_lock);
    return mid;
}

int mb_kld_mod_find(const char *MB_NONNULL name) MB_REQUIRES(!&g_kld_lock) {
    int bi = find_builtin_mod_idx(name);
    if (bi > 0) {
        return bi;
    }
    mb_spin_lock(&g_kld_lock);
    int idx = find_slot_by_name_locked(name);
    int mid = (idx >= 0) ? g_kld_slots[idx].modid : -1;
    mb_spin_unlock(&g_kld_lock);
    return mid;
}

int mb_kld_mod_next(int modid) MB_REQUIRES(!&g_kld_lock) {
    if (modid >= 0 && modid < BUILTIN_MOD_COUNT) {
        return modid + 1;
    }
    mb_spin_lock(&g_kld_lock);
    int best = 0;
    for (size_t i = 0U; i < MB_KLD_MAX_FILES; i++) {
        if (g_kld_slots[i].state == MB_KLD_LIVE && g_kld_slots[i].modid > modid) {
            if (best == 0 || g_kld_slots[i].modid < best) {
                best = g_kld_slots[i].modid;
            }
        }
    }
    mb_spin_unlock(&g_kld_lock);
    return best;
}

int mb_kld_mod_fnext(int modid) {
    if (modid >= 1 && modid < BUILTIN_MOD_COUNT) {
        return modid + 1;
    }
    /* Each dynamic .ko currently carries one manifest module. */
    return 0;
}

mb_errno_t mb_kld_mod_stat(int modid, mb_kld_mod_info_t *MB_NONNULL out) MB_REQUIRES(!&g_kld_lock) {
    memset(out, 0, sizeof(*out));
    if (modid >= 1 && modid <= BUILTIN_MOD_COUNT) {
        out->id = modid;
        out->fileid = BUILTIN_FILE_ID;
        out->refs = 1;
        copy_str(out->name, sizeof(out->name), k_builtin_mods[modid - 1]);
        return MB_OK;
    }
    mb_spin_lock(&g_kld_lock);
    for (size_t i = 0U; i < MB_KLD_MAX_FILES; i++) {
        if (g_kld_slots[i].state == MB_KLD_LIVE && g_kld_slots[i].modid == modid) {
            out->id = g_kld_slots[i].modid;
            out->fileid = g_kld_slots[i].fileid;
            out->refs = 1 + (int)g_kld_slots[i].dep_refs;
            copy_str(out->name, sizeof(out->name), g_kld_slots[i].name);
            mb_spin_unlock(&g_kld_lock);
            return MB_OK;
        }
    }
    mb_spin_unlock(&g_kld_lock);
    return MB_ENOENT;
}

mb_errno_t mb_kld_sym_lookup(int fileid, const char *MB_NONNULL symname,
                             uint64_t *MB_NONNULL out_addr, size_t *MB_NONNULL out_size)
    MB_REQUIRES(!&g_kld_lock) {
    *out_addr = 0ULL;
    *out_size = 0U;
    if (fileid == 0 || fileid == BUILTIN_FILE_ID) {
        if (lookup_ksymtab(symname, out_addr, out_size)) {
            return MB_OK;
        }
        if (fileid == BUILTIN_FILE_ID) {
            return MB_ENOENT;
        }
    }
    mb_spin_lock(&g_kld_lock);
    bool ok = lookup_live_mod_sym_locked(symname, fileid, out_addr, out_size);
    mb_spin_unlock(&g_kld_lock);
    return ok ? MB_OK : MB_ENOENT;
}

void mb_kld_module_path_get(char *MB_NONNULL buf, size_t cap) MB_REQUIRES(!&g_kld_lock) {
    mb_spin_lock(&g_kld_lock);
    copy_str(buf, cap, g_module_path);
    mb_spin_unlock(&g_kld_lock);
}

mb_errno_t mb_kld_module_path_set(const char *MB_NONNULL path) MB_REQUIRES(!&g_kld_lock) {
    if (path[0] == '\0' || strlen(path) >= sizeof(g_module_path)) {
        return MB_EINVAL;
    }
    mb_spin_lock(&g_kld_lock);
    copy_str(g_module_path, sizeof(g_module_path), path);
    mb_spin_unlock(&g_kld_lock);
    return MB_OK;
}

void mb_kld_stats_get(mb_kld_stats_t *MB_NONNULL out) {
    out->abi_hash = MB_MODULE_ABI_HASH;
    out->loaded_count = atomic_load_explicit(&g_loaded_count, memory_order_relaxed);
    out->preloaded_count = atomic_load_explicit(&g_preloaded_count, memory_order_relaxed);
    out->total_loads = atomic_load_explicit(&g_total_loads, memory_order_relaxed);
    out->total_unloads = atomic_load_explicit(&g_total_unloads, memory_order_relaxed);
    out->abi_rejections = atomic_load_explicit(&g_abi_rejections, memory_order_relaxed);
    out->last_unload_ledger_rem =
        atomic_load_explicit(&g_last_unload_ledger_rem, memory_order_relaxed);
}
