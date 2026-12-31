/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026, James R Kane */
/*
 * Layer 3 Kernel Memory interface: boot memory map, buddy allocator, generic
 * page-table walker, 48-byte frame records, kernel mappings, TLB shootdown,
 * and Bonwick-Adams slab zones (docs/lld/kernel-memory.md).
 */

#ifndef MB_CORE_MEM_H
#define MB_CORE_MEM_H

#include <arch/boot_info.h>
#include <arch/mmu.h>
#include <machine/graph.h>
#include <mb/sync.h>
#include <mb/types.h>
#include <stdatomic.h>

/* ---------------- Boot memory map (host-testable) ---------------- */

constexpr size_t MB_MAX_MEM_RUNS = 64U;

typedef struct {
    uint64_t base;
    uint64_t len;
} mb_phys_run_t;

typedef struct {
    mb_phys_run_t ram_runs[MB_MAX_MEM_RUNS];
    size_t ram_count;
    mb_phys_run_t usable_runs[MB_MAX_MEM_RUNS];
    size_t usable_count;
    uint64_t min_ram;
    uint64_t max_ram;
    uint64_t direct_map_phys_base;
    uint64_t total_ram_bytes;
    uint64_t total_usable_bytes;
} mb_boot_mem_t;

typedef struct {
    uint32_t type;
    uint64_t phys_start;
    uint64_t num_pages;
} mb_efi_desc_view_t;

void mb_boot_mem_init(mb_boot_mem_t *MB_NONNULL bm);
void mb_boot_mem_add_ram(mb_boot_mem_t *MB_NONNULL bm, uint64_t base, uint64_t len);
void mb_boot_mem_add_usable(mb_boot_mem_t *MB_NONNULL bm, uint64_t base, uint64_t len);
void mb_boot_mem_subtract_usable(mb_boot_mem_t *MB_NONNULL bm, uint64_t base, uint64_t len);
void mb_boot_mem_finalize(mb_boot_mem_t *MB_NONNULL bm);
bool mb_boot_mem_carve(mb_boot_mem_t *MB_NONNULL bm, uint64_t bytes, uint64_t align,
                       uint64_t *MB_NONNULL out_base);
bool mb_boot_mem_overlaps_ram(const mb_boot_mem_t *MB_NONNULL bm, uint64_t base, uint64_t len);
[[nodiscard]] mb_errno_t mb_boot_mem_from_efi(const uint8_t *MB_NONNULL raw_descs,
                                              uint32_t desc_count, uint64_t desc_size,
                                              mb_boot_mem_t *MB_NONNULL out);

/* ---------------- Generic Buddy Allocator (host-testable) ---------------- */

constexpr uint32_t MB_BUDDY_MAX_ORDER = 12U;
constexpr uint32_t MB_BUDDY_NONE = 0xffffffffU;

typedef struct {
    uint32_t next;
    uint32_t prev;
    uint8_t order;
    uint8_t is_free;
} mb_buddy_node_t;

typedef struct {
    uint32_t heads[MB_BUDDY_MAX_ORDER + 1U];
    mb_buddy_node_t *MB_NULLABLE nodes;
    uint32_t capacity;
    uint32_t free_units;
    uint32_t total_units;
} mb_buddy_t;

void mb_buddy_init(mb_buddy_t *MB_NONNULL b, mb_buddy_node_t *MB_NONNULL nodes, uint32_t capacity);
void mb_buddy_add_range(mb_buddy_t *MB_NONNULL b, uint32_t start_idx, uint32_t count);
bool mb_buddy_alloc(mb_buddy_t *MB_NONNULL b, uint32_t order, uint32_t *MB_NONNULL out_idx);
void mb_buddy_free(mb_buddy_t *MB_NONNULL b, uint32_t idx, uint32_t order);

/* ---------------- Generic Page-Table Walker (host-testable) ---------------- */

typedef struct {
    void *MB_NULLABLE ctx;
    uint64_t *MB_NONNULL (*MB_NONNULL table_va)(void *MB_NULLABLE ctx, mb_paddr_t pa);
    bool (*MB_NONNULL alloc_table)(void *MB_NULLABLE ctx, mb_paddr_t *MB_NONNULL out_pa);
    void (*MB_NULLABLE free_table)(void *MB_NULLABLE ctx, mb_paddr_t pa);
} mb_pt_ops_t;

[[nodiscard]] mb_errno_t mb_pt_map(const mb_mmu_layout_t *MB_NONNULL lay,
                                   const mb_pt_ops_t *MB_NONNULL ops, mb_paddr_t root_pa,
                                   mb_kvaddr_t va, mb_paddr_t pa, uint64_t size, enum mb_prot prot,
                                   enum mb_memtype memtype, bool user, bool global);
[[nodiscard]] mb_errno_t mb_pt_map_page_tracked(const mb_mmu_layout_t *MB_NONNULL lay,
                                                const mb_pt_ops_t *MB_NONNULL ops,
                                                mb_paddr_t root_pa, mb_kvaddr_t va, mb_paddr_t pa,
                                                enum mb_prot prot, enum mb_memtype memtype,
                                                bool user, bool global,
                                                bool *MB_NULLABLE out_was_present);
void mb_pt_unmap(const mb_mmu_layout_t *MB_NONNULL lay, const mb_pt_ops_t *MB_NONNULL ops,
                 mb_paddr_t root_pa, mb_kvaddr_t va, uint64_t size);
bool mb_pt_lookup(const mb_mmu_layout_t *MB_NONNULL lay, const mb_pt_ops_t *MB_NONNULL ops,
                  mb_paddr_t root_pa, mb_kvaddr_t va, mb_pte_decoded_t *MB_NONNULL out_dec,
                  uint8_t *MB_NULLABLE out_level);

/* ---------------- Frame Records (48 bytes exact) ---------------- */

enum mb_frame_kind : uint8_t {
    MB_FRAME_ABSENT = 0,
    MB_FRAME_RESERVED = 1,
    MB_FRAME_FREE = 2,
    MB_FRAME_KERNEL = 3,
    MB_FRAME_SLAB = 4,
    MB_FRAME_OBJECT = 5,
    MB_FRAME_LENT = 6,
    MB_FRAME_QUARANTINED = 7,
};

enum mb_frame_use : uint8_t {
    MB_USE_NONE = 0,
    MB_USE_PAGETABLE = 1,
    MB_USE_KMAP = 2,
    MB_USE_STACK = 3,
    MB_USE_SLAB = 4,
    MB_USE_DUMP = 5,
    MB_USE_USER = 6,
    MB_USE_DMA = 7,
};

typedef struct {
    atomic_uint_least64_t state;
    uint32_t next;
    uint32_t prev;
    uint64_t owner;
    uint64_t page_index;
    uint64_t pv_first;
    uint64_t pv_last;
} mb_frame_t;

static_assert(sizeof(mb_frame_t) == 48U);

static inline uint64_t mb_frame_pack_state(enum mb_frame_kind kind, uint32_t sub) {
    return (uint64_t)kind | ((uint64_t)sub << 8);
}

static inline enum mb_frame_kind mb_frame_kind_of(uint64_t state) {
    return (enum mb_frame_kind)(state & 0xffULL);
}

[[nodiscard]] bool mb_frame_alloc(enum mb_frame_use use, mb_paddr_t *MB_NONNULL out_pa);
[[nodiscard]] bool mb_frame_alloc_order(uint32_t order, enum mb_frame_use use,
                                        mb_paddr_t *MB_NONNULL out_pa);
void mb_frame_free(mb_paddr_t pa, enum mb_frame_use expected_use);
void mb_frame_free_order(mb_paddr_t pa, uint32_t order, enum mb_frame_use expected_use);
[[nodiscard]] bool mb_frame_alloc_lent(uint32_t order, mb_paddr_t *MB_NONNULL out_pa);
[[nodiscard]] bool mb_frame_alloc_lent_below(uint32_t order, uint64_t max_pa,
                                             mb_paddr_t *MB_NONNULL out_pa);
void mb_frame_return_lent(mb_paddr_t pa, uint32_t order, bool isolated);
uint64_t mb_frame_quarantined_count(void);
uint64_t mb_frame_free_below_count(uint64_t max_pa);
mb_frame_t *MB_NULLABLE mb_frame_of(mb_paddr_t pa);
uint64_t mb_frame_free_count(void);

/* ---------------- TLB Shootdown (model-checked in check/) ---------------- */

typedef struct {
    uint32_t (*MB_NONNULL cpu_id)(void *MB_NULLABLE ctx);
    uint32_t (*MB_NONNULL cpu_count)(void *MB_NULLABLE ctx);
    void (*MB_NONNULL pin)(void *MB_NULLABLE ctx);
    void (*MB_NONNULL unpin)(void *MB_NULLABLE ctx);
    void (*MB_NONNULL send_ipi)(void *MB_NULLABLE ctx, uint32_t target_cpu);
    void (*MB_NONNULL invl_local)(void *MB_NULLABLE ctx, mb_kvaddr_t va, size_t pages);
    void (*MB_NONNULL enable_irq_and_relax)(void *MB_NULLABLE ctx);
} mb_shootdown_world_t;

typedef struct {
    atomic_uint_least64_t va;
    atomic_uint_least64_t pages;
    atomic_uint_least32_t remaining;
} mb_shootdown_req_t;

typedef struct {
    const mb_shootdown_world_t *MB_NONNULL world;
    void *MB_NULLABLE world_ctx;
    mb_shootdown_req_t reqs[MB_MAX_CPUS];
    atomic_uint_least64_t pending[MB_MAX_CPUS];
    /* Planted-bug flags used ONLY by check/ mutation tests (all false in kernel). */
    bool bug_skip_wait;
    bool bug_ack_before_invl;
    bool bug_no_pin;
} mb_shootdown_state_t;

void mb_shootdown_init(mb_shootdown_state_t *MB_NONNULL st,
                       const mb_shootdown_world_t *MB_NONNULL world, void *MB_NULLABLE ctx);
void mb_shootdown_run(mb_shootdown_state_t *MB_NONNULL st, mb_kvaddr_t va, size_t pages);
void mb_shootdown_handle_ipi(mb_shootdown_state_t *MB_NONNULL st);

/* Kernel-level shootdown entry & IPI handler. */
void mb_tlb_shootdown(mb_kvaddr_t va, size_t pages);
void mb_tlb_shootdown_ipi(void);
void mb_tlb_shootdown_set_ipi_fn(void (*MB_NONNULL fn)(uint32_t target_cpu));
void mb_tlb_shootdown_set_pin_fns(void (*MB_NONNULL pin_fn)(void),
                                  void (*MB_NONNULL unpin_fn)(void));
void mb_tlb_shootdown_set_cpus(uint32_t count);

/* ---------------- Slab Zones & Allocation (model-checked in check/) ---------------- */

constexpr size_t MB_MAX_ZONES = 256U;
constexpr size_t MB_MAG_CAP = 62U;

typedef struct mb_mag {
    struct mb_mag *MB_NULLABLE next;
    uint16_t count;
    uint16_t cap;
    void *MB_NULLABLE items[MB_MAG_CAP];
} mb_mag_t;

typedef struct {
    mb_mag_t *MB_NULLABLE loaded;
    mb_mag_t *MB_NULLABLE previous;
} mb_zone_cpu_t;

typedef struct mb_zone mb_zone_t;

typedef struct {
    uint32_t (*MB_NONNULL cpu_id)(void *MB_NULLABLE ctx);
    uint64_t (*MB_NONNULL irq_save)(void *MB_NULLABLE ctx);
    void (*MB_NONNULL irq_restore)(void *MB_NULLABLE ctx, uint64_t saved);
    void *MB_NULLABLE (*MB_NONNULL alloc_pages)(void *MB_NULLABLE ctx, size_t pages);
    void (*MB_NONNULL free_pages)(void *MB_NULLABLE ctx, void *MB_NONNULL ptr, size_t pages);
    void (*MB_NULLABLE yield_wait)(void *MB_NULLABLE ctx);
} mb_zone_world_t;

struct mb_zone {
    char name[32];
    size_t item_size;
    size_t item_align;
    size_t slab_pages;
    uint16_t mag_cap;
    bool use_magazines;
    const mb_zone_world_t *MB_NONNULL world;
    void *MB_NULLABLE world_ctx;
    mb_spinlock_t lock;
    mb_mag_t *MB_NULLABLE full_mags MB_GUARDED_BY(lock);
    mb_mag_t *MB_NULLABLE empty_mags MB_GUARDED_BY(lock);
    void *MB_NULLABLE slab_freelist MB_GUARDED_BY(lock);
    uint64_t alloc_count;
    uint64_t free_count;
    mb_zone_cpu_t cpus[MB_MAX_CPUS];
    /* Planted-bug flags used ONLY by check/ mutation tests (all false in kernel). */
    bool bug_unmasked_irq;
    bool bug_stale_cpu_after_slow;
};

/* Deterministic allocation failure injection (debug.mb.fail_allocation). */
enum mb_fail_mode : uint8_t {
    MB_FAIL_OFF = 0,
    MB_FAIL_AFTER = 1,
    MB_FAIL_EVERY = 2,
};

void mb_alloc_fail_set(enum mb_fail_mode mode, uint64_t count);
bool mb_alloc_should_fail(void);

mb_zone_t *MB_NULLABLE mb_zone_create(const char *MB_NONNULL name, size_t size, size_t align);
void mb_zone_init_custom(mb_zone_t *MB_NONNULL z, const char *MB_NONNULL name, size_t size,
                         size_t align, const mb_zone_world_t *MB_NONNULL world,
                         void *MB_NULLABLE world_ctx);
void *MB_NULLABLE mb_zone_alloc(mb_zone_t *MB_NONNULL z);
void *MB_NULLABLE mb_zone_alloc_wait(mb_zone_t *MB_NONNULL z, mb_sleepable_t *MB_NONNULL ctx)
    MB_REQUIRES(ctx);
void mb_zone_free(mb_zone_t *MB_NONNULL z, void *MB_NONNULL ptr);

void *MB_NULLABLE mb_kmalloc(size_t size, size_t align);
void mb_kfree(void *MB_NULLABLE ptr, size_t size, size_t align);

/* ---------------- Kernel Address Space & Dynamic Mappings ---------------- */

[[nodiscard]] mb_errno_t mb_mem_init(const mb_boot_info_t *MB_NONNULL info);
const mb_boot_mem_t *MB_NONNULL mb_mem_boot_info(void);
mb_paddr_t mb_mem_kernel_root(void);
const mb_mmu_layout_t *MB_NONNULL mb_mem_layout(void);
const mb_pt_ops_t *MB_NONNULL mb_mem_pt_ops(void);
void *MB_NONNULL mb_mem_phys_to_va(mb_paddr_t pa);
mb_fw_reader_t mb_mem_fw_reader(void);
mb_span_t mb_mem_dtb_span(const mb_boot_info_t *MB_NONNULL info);
mb_span_t mb_mem_mfs_root_span(const mb_boot_info_t *MB_NONNULL info);

[[nodiscard]] mb_errno_t mb_kmap_memory(size_t pages, enum mb_prot prot,
                                        mb_kvaddr_t *MB_NONNULL out_va);
[[nodiscard]] mb_errno_t mb_kmap_protect(mb_kvaddr_t va, size_t pages, enum mb_prot prot);
void *MB_NONNULL mb_kmap_va_to_ptr(mb_kvaddr_t va);
[[nodiscard]] mb_errno_t mb_kmap_device(mb_paddr_t pa, size_t size, enum mb_memtype memtype,
                                        mb_kvaddr_t *MB_NONNULL out_va);
void mb_kmap_end(mb_kvaddr_t va, size_t pages, bool free_frames);

[[nodiscard]] mb_errno_t mb_kstack_alloc(uint64_t *MB_NONNULL out_stack_top);
void mb_kstack_free(uint64_t stack_top);

/* Internal frame subsystem hooks used by kspace.c during bootstrap. */
void mb_frames_bootstrap(mb_frame_t *MB_NONNULL table, uint64_t min_ram, uint64_t frame_count,
                         const mb_boot_mem_t *MB_NONNULL bm);
void mb_frames_set_active_cpus(uint32_t count);

#endif /* MB_CORE_MEM_H */
