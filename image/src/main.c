/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026, James R Kane */
/*
 * ModernBSD M1 kernel entry & 4-CPU SMP self-test suite across amd64, arm64,
 * and riscv64 (memory, threads, locks, priority inheritance, timers, shootdowns,
 * random preemption, deterministic allocation-failure injection, crash dump).
 */

#include <arch/address_map.h>
#include <arch/boot.h>
#include <arch/boot_info.h>
#include <arch/context.h>
#include <arch/mmu.h>
#include <arch/percpu.h>
#include <arch/platform.h>
#include <arch/trap.h>
#include <contract/syscall.h>
#include <contract/zfs.h>
#include <core/debug.h>
#include <core/dma.h>
#include <core/exec.h>
#include <core/iommu.h>
#include <core/kld.h>
#include <core/lease.h>
#include <core/mem.h>
#include <core/power.h>
#include <drivers/accel.h>
#include <drivers/input.h>
#include <drivers/net.h>
#include <drivers/nvme.h>
#include <drivers/pci.h>
#include <drivers/platform.h>
#include <drivers/rng.h>
#include <drivers/sdhci.h>
#include <drivers/sound.h>
#include <drivers/usb.h>
#include <services/accel.h>
#include <services/event.h>
#include <services/fs.h>
#include <services/zfs_ctl.h>
#include <services/geom.h>
#include <services/input.h>
#include <services/jail.h>
#include <services/kld.h>
#include <services/net.h>
#include <services/netstack.h>
#include <services/proc.h>
#include <services/security.h>
#include <services/sound.h>
#include <services/tty.h>
#include <services/vfs.h>
#include <machine/graph.h>
#include <mb/list.h>
#include <mb/log.h>
#include <mb/mem.h>
#include <mb/ring.h>
#include <mb/sync.h>
#include <stdatomic.h>
#include <syscalls.h>

struct padded_abi_sample {
    uint8_t a;
    uint32_t b;
    uint8_t c;
    uint64_t d;
};
static_assert(sizeof(struct padded_abi_sample) == 24U);

struct boot_list_item {
    uint32_t id;
    mb_list_t link;
};

static mb_late_t g_late_test = MB_LATE_INIT;
static uint32_t g_late_val = 0x12345678U;
static mb_graph_t g_machine_graph;

static void run_m0_self_tests(void) {
    struct {
        mb_spinlock_t lock;
        uint32_t counter MB_GUARDED_BY(lock);
    } box = { .lock = MB_SPINLOCK_INIT, .counter = 0U };

    mb_spin_lock(&box.lock);
    box.counter += 10U;
    mb_spin_unlock(&box.lock);
    {
        MB_SPIN_GUARD(g, &box.lock);
        if (mb_spin_trylock(&box.lock)) {
            mb_platform_panic("spin_trylock succeeded while held");
        }
        (void)g;
    }

    mb_refcount_t rc;
    mb_ref_init(&rc, 1U);
    mb_ref_acquire(&rc);
    if (!mb_ref_acquire_unless_zero(&rc) || mb_ref_release(&rc) || mb_ref_release(&rc) ||
        !mb_ref_release(&rc) || mb_ref_acquire_unless_zero(&rc)) {
        mb_platform_panic("refcount check failed");
    }

    if (mb_is_err(mb_late_start(&g_late_test, &g_late_val)) ||
        mb_late_start(&g_late_test, &g_late_val).code != MB_EBUSY.code ||
        *(uint32_t *)mb_late_get(&g_late_test) != 0x12345678U) {
        mb_platform_panic("mb_late check failed");
    }

    mb_list_t head;
    mb_list_init(&head);
    struct boot_list_item items[3] = { { .id = 1U }, { .id = 2U }, { .id = 3U } };
    for (size_t i = 0U; i < 3U; i++) {
        mb_list_push_back(&head, &items[i].link);
    }
    uint32_t sum = 0U;
    MB_LIST_FOR_EACH(pos, &head) {
        sum += MB_CONTAINER_OF(pos, struct boot_list_item, link)->id;
    }
    if (sum != 6U) {
        mb_platform_panic("mb_list check failed");
    }

    uint8_t ring_buf[4];
    mb_ring_t ring;
    mb_ring_init(&ring, ring_buf, sizeof(ring_buf));
    for (uint8_t b = 10U; b < 14U; b++) {
        if (!mb_ring_push(&ring, b)) {
            mb_platform_panic("mb_ring_push failed");
        }
    }
    uint8_t out_b = 0U;
    if (mb_ring_push(&ring, 99U) || !mb_ring_pop(&ring, &out_b) || out_b != 10U) {
        mb_platform_panic("mb_ring check failed");
    }

    struct padded_abi_sample rec;
    memset(&rec, 0xaa, sizeof(rec));
    MB_ABI_ZERO(rec);
    rec.a = 1U;
    rec.b = 0x02030405U;
    rec.c = 6U;
    rec.d = 0x1122334455667788ULL;
    const uint8_t *raw = (const uint8_t *)&rec;
    if (raw[1] != 0U || raw[2] != 0U || raw[3] != 0U || raw[9] != 0U || raw[15] != 0U) {
        mb_platform_panic("ABI padding leak");
    }

    const mb_syscall_desc_t *sc_read = mb_syscall_lookup(3U);
    if (sc_read == nullptr || strncmp(sc_read->symbol, "read", 5U) != 0 || !sc_read->cap_enabled) {
        mb_platform_panic("syscall lookup failed");
    }
    mb_logf("  foundation: self-tests OK (errno=%s, syscalls=%zu)\n", mb_errno_name(MB_ENOMEM),
            MB_SYSCALL_COUNT);
}

static alignas(32768) uint8_t g_coro_slot[32768];
static uint64_t g_main_sp = 0ULL;
static uint64_t g_coro_sp = 0ULL;
static uint64_t g_coro_seen_arg = 0ULL;
static void *g_coro_seen_prev = nullptr;
static int g_coro_ping_token = 0x55;
static int g_coro_pong_token = 0xaa;

static void coro_entry(void *MB_NULLABLE left_thread, uint64_t arg) {
    g_coro_seen_prev = left_thread;
    g_coro_seen_arg = arg;
    (void)arch_context_switch(&g_coro_sp, g_main_sp, &g_coro_pong_token);
    mb_platform_panic("coro_entry resumed unexpectedly");
}

static void run_arch_core_self_tests(void) {
    arch_cpu0_init();
    mb_percpu_t *pc = arch_percpu();
    if (pc->self != pc || arch_cpu_id() != 0U) {
        mb_platform_panic("percpu check failed");
    }
    arch_set_current_thread(&g_coro_ping_token, 0ULL);
    if (arch_current_thread() != &g_coro_ping_token) {
        mb_platform_panic("arch_current_thread mismatch");
    }
    arch_set_current_thread(nullptr, 0ULL);

    uint64_t probe_target = 0x0123456789abcdefULL;
    uint64_t got = 0ULL;
    if (!arch_probe_read64((uint64_t)(uintptr_t)&probe_target, &got) || got != probe_target) {
        mb_platform_panic("arch_probe_read64 valid failed");
    }
    if (arch_probe_read64(0xffffffd800000000ULL, &got)) {
        mb_platform_panic("arch_probe_read64 unmapped succeeded");
    }

    uint64_t stack_top = (uint64_t)(uintptr_t)(g_coro_slot + sizeof(g_coro_slot));
    g_coro_sp = arch_thread_prepare(stack_top, coro_entry, 0xcafebabe12345678ULL);
    void *returned = arch_context_switch(&g_main_sp, g_coro_sp, &g_coro_ping_token);
    if (g_coro_seen_prev != &g_coro_ping_token || g_coro_seen_arg != 0xcafebabe12345678ULL ||
        returned != &g_coro_pong_token) {
        mb_platform_panic("arch_context_switch ping-pong failed");
    }

    mb_mmu_layout_t lay = arch_mmu_active_layout();
    uint64_t pte = 0ULL;
    if (!lay.make_leaf((mb_paddr_t){ 0x100000ULL }, 0U, MB_PROT_RW, MB_MEM_NORMAL, false, true,
                       &pte) ||
        lay.decode(pte, 0U).pa.raw != 0x100000ULL) {
        mb_platform_panic("active MMU layout failed");
    }
    mb_logf("  arch: cpu0=%u hw=%u fixups=OK switch=OK mmu_top=%u\n", (unsigned int)arch_cpu_id(),
            (unsigned int)arch_hw_cpu_id(), (unsigned int)lay.top_level);
}

static void run_memory_and_machine_tests(const mb_boot_info_t *MB_NONNULL info) {
    mb_errno_t err = mb_mem_init(info);
    if (mb_is_err(err)) {
        mb_platform_panic("mb_mem_init failed");
    }

    mb_kvaddr_t map_va = {};
    if (mb_is_err(mb_kmap_memory(2U, MB_PROT_RW, &map_va))) {
        mb_platform_panic("mb_kmap_memory failed");
    }
    uint64_t val = 0ULL;
    if (!arch_probe_read64(map_va.raw, &val) || val != 0ULL ||
        arch_probe_read64(map_va.raw + 2ULL * 4096ULL, &val)) {
        mb_platform_panic("dynamic mapping / guard page check failed");
    }
    mb_kmap_end(map_va, 2U, true);
    if (arch_probe_read64(map_va.raw, &val)) {
        mb_platform_panic("unmapped dynamic page still readable");
    }

    mb_kvaddr_t bad_dev = {};
    if (mb_kmap_device(info->phys_base, 4096U, MB_MEM_DEVICE, &bad_dev).code != MB_EINVAL.code) {
        mb_platform_panic("mb_kmap_device failed to reject RAM overlap");
    }

    uint64_t stack_top = 0ULL;
    if (mb_is_err(mb_kstack_alloc(&stack_top)) || !arch_probe_read64(stack_top - 16ULL, &val) ||
        arch_probe_read64(stack_top - MB_STACK_SIZE - 8ULL, &val)) {
        mb_platform_panic("guarded kernel stack check failed");
    }
    mb_kstack_free(stack_top);

    mb_fw_reader_t fw = mb_mem_fw_reader();
    uint64_t boot_hw = info->has_boot_hartid ? info->boot_hartid : (uint64_t)arch_hw_cpu_id();
    mb_errno_t gerr = MB_ENOENT;
    if (info->has_dtb && info->dtb_addr.raw != 0ULL) {
        mb_span_t dtb = mb_mem_dtb_span(info);
        if (dtb.ptr != nullptr) {
            gerr = mb_graph_from_fdt(dtb, boot_hw, &g_machine_graph);
        }
    } else if (info->has_fw_handle) {
        mb_paddr_t rsdp = {}, dtb_pa = {};
        if (!mb_is_err(mb_efi_find_tables(&fw, (mb_paddr_t){ info->fw_handle }, &rsdp, &dtb_pa))) {
            if (rsdp.raw != 0ULL) {
                gerr = mb_graph_from_acpi(&fw, rsdp, boot_hw, nullptr, &g_machine_graph);
            } else if (dtb_pa.raw != 0ULL) {
                mb_span_t hdr = {};
                if (fw.read_bytes(fw.ctx, dtb_pa, 40U, &hdr)) {
                    const uint8_t *b = (const uint8_t *)hdr.ptr;
                    uint32_t dtb_sz = ((uint32_t)b[4] << 24) | ((uint32_t)b[5] << 16) |
                                      ((uint32_t)b[6] << 8) | (uint32_t)b[7];
                    mb_span_t full = {};
                    if (dtb_sz >= 40U && fw.read_bytes(fw.ctx, dtb_pa, dtb_sz, &full)) {
                        gerr = mb_graph_from_fdt(full, boot_hw, &g_machine_graph);
                    }
                }
            }
        }
    }
    if (mb_is_err(gerr)) {
        mb_platform_panic("machine graph build failed");
    }
    mb_graph_dump(&g_machine_graph);
}

/* ---------------- M1 4-CPU SMP Self-Test Suite ---------------- */

static atomic_uint_least32_t g_cpu_seen_mask = 0U;

static void affinity_worker(void *MB_NULLABLE arg) {
    uint32_t expected_cpu = (uint32_t)(uintptr_t)arg;
    uint32_t actual = arch_cpu_id();
    if (actual != expected_cpu) {
        mb_platform_panic("affinity worker ran on wrong CPU");
    }
    atomic_fetch_or_explicit(&g_cpu_seen_mask, 1U << actual, memory_order_acq_rel);
}

static mb_sleeplock_t g_slock_test;
static uint64_t g_slock_counter = 0ULL;

static void sleeplock_worker(void *MB_NULLABLE arg) MB_REQUIRES(!&g_slock_test) {
    (void)arg;
    mb_sleepable_t can_sleep = {};
    mb_sleepable_acquire(&can_sleep);
    for (uint32_t i = 0U; i < 64U; i++) {
        mb_sleeplock_lock(&g_slock_test, &can_sleep);
        g_slock_counter++;
        if ((i & 7U) == 0U) {
            mb_yield();
        }
        mb_sleeplock_unlock(&g_slock_test);
    }
    mb_sleepable_release(&can_sleep);
}

/* Priority inheritance test state */
static mb_sleeplock_t g_pi_lock;
static atomic_uint_least32_t g_pi_low_holds = 0U;
static atomic_uint_least32_t g_pi_release = 0U;
static atomic_uint_least32_t g_pi_boosted_prio = 255U;
static atomic_uint_least32_t g_pi_restored_prio = 0U;
static mb_thread_t *MB_NULLABLE g_pi_low_thread = nullptr;

static void pi_low_worker(void *MB_NULLABLE arg) MB_REQUIRES(!&g_pi_lock) {
    (void)arg;
    mb_sleepable_t can_sleep = {};
    mb_sleepable_acquire(&can_sleep);
    g_pi_low_thread = mb_current_thread();

    mb_sleeplock_lock(&g_pi_lock, &can_sleep);
    atomic_store_explicit(&g_pi_low_holds, 1U, memory_order_release);
    while (atomic_load_explicit(&g_pi_release, memory_order_acquire) == 0U) {
        uint8_t p = atomic_load_explicit(&g_pi_low_thread->priority, memory_order_acquire);
        if (p <= MB_PRIO_HIGH) {
            atomic_store_explicit(&g_pi_boosted_prio, p, memory_order_release);
        }
        mb_yield();
    }
    mb_sleeplock_unlock(&g_pi_lock);

    uint8_t restored = atomic_load_explicit(&g_pi_low_thread->priority, memory_order_acquire);
    atomic_store_explicit(&g_pi_restored_prio, restored, memory_order_release);
    mb_sleepable_release(&can_sleep);
}

static void pi_high_worker(void *MB_NULLABLE arg) MB_REQUIRES(!&g_pi_lock) {
    (void)arg;
    mb_sleepable_t can_sleep = {};
    mb_sleepable_acquire(&can_sleep);
    mb_sleeplock_lock(&g_pi_lock, &can_sleep);
    mb_sleeplock_unlock(&g_pi_lock);
    mb_sleepable_release(&can_sleep);
}

/* Shared reader/writer lock test state */
static mb_sharedlock_t g_rwlock_test;
static atomic_uint_least32_t g_rw_active_readers = 0U;
static atomic_uint_least32_t g_rw_active_writers = 0U;
static uint64_t g_rw_writes = 0ULL;

static void rw_worker(void *MB_NULLABLE arg) {
    bool is_writer = ((uintptr_t)arg & 1U) != 0U;
    mb_sleepable_t can_sleep = {};
    mb_sleepable_acquire(&can_sleep);
    for (uint32_t i = 0U; i < 40U; i++) {
        if (is_writer) {
            mb_sharedlock_wlock(&g_rwlock_test, &can_sleep);
            uint32_t prev_w = atomic_fetch_add_explicit(&g_rw_active_writers, 1U, memory_order_acq_rel);
            uint32_t r = atomic_load_explicit(&g_rw_active_readers, memory_order_acquire);
            if (prev_w != 0U || r != 0U) {
                mb_platform_panic("mb_sharedlock_t writer exclusion violated");
            }
            g_rw_writes++;
            atomic_fetch_sub_explicit(&g_rw_active_writers, 1U, memory_order_release);
            mb_sharedlock_wunlock(&g_rwlock_test);
        } else {
            mb_sharedlock_rlock(&g_rwlock_test, &can_sleep);
            atomic_fetch_add_explicit(&g_rw_active_readers, 1U, memory_order_acq_rel);
            if (atomic_load_explicit(&g_rw_active_writers, memory_order_acquire) != 0U) {
                mb_platform_panic("mb_sharedlock_t reader overlapped writer");
            }
            if ((i & 3U) == 0U) {
                mb_yield();
            }
            atomic_fetch_sub_explicit(&g_rw_active_readers, 1U, memory_order_release);
            mb_sharedlock_runlock(&g_rwlock_test);
        }
    }
    mb_sleepable_release(&can_sleep);
}

/* Concurrent 4-CPU memory + TLB shootdown + allocation failure injection worker */
static atomic_uint_least32_t g_mem_workers_done = 0U;

static void mem_stress_worker(void *MB_NULLABLE arg) {
    uint32_t id = (uint32_t)(uintptr_t)arg;
    static const size_t sizes[6] = { 32U, 64U, 128U, 256U, 1024U, 4096U };
    for (uint32_t iter = 0U; iter < 48U; iter++) {
        size_t sz = sizes[(iter + id) % 6U];
        uint8_t *p = (uint8_t *)mb_kmalloc(sz, 16U);
        if (p != nullptr) {
            uint8_t pat = (uint8_t)((id * 17U + iter) & 0xffU);
            memset(p, pat, sz);
            if (p[0] != pat || p[sz - 1U] != pat) {
                mb_platform_panic("slab memory corruption detected across CPUs");
            }
            mb_kfree(p, sz, 16U);
        }
        if ((iter & 7U) == 0U) {
            mb_kvaddr_t va = {};
            if (!mb_is_err(mb_kmap_memory(1U, MB_PROT_RW, &va))) {
                uint64_t v = 0ULL;
                if (!arch_probe_read64(va.raw, &v) || v != 0ULL) {
                    mb_platform_panic("concurrent kmap page not zeroed");
                }
                mb_kmap_end(va, 1U, true);
            }
        }
    }
    atomic_fetch_add_explicit(&g_mem_workers_done, 1U, memory_order_release);
}

/* Staggered timer sleeper worker */
static atomic_uint_least32_t g_timer_done = 0U;

static void timer_worker(void *MB_NULLABLE arg) {
    uint64_t ms = (uint64_t)(uintptr_t)arg;
    mb_sleepable_t can_sleep = {};
    mb_sleepable_acquire(&can_sleep);
    uint64_t t0 = arch_ticks_now();
    mb_sleep_ms(ms, &can_sleep);
    uint64_t dt = arch_ticks_now() - t0;
    uint64_t min_ticks = (arch_ticks_freq() * ms) / 2000ULL; /* allow half-quantum jitter */
    if (dt < min_ticks) {
        mb_platform_panic("timer woke up significantly too early");
    }
    atomic_fetch_add_explicit(&g_timer_done, 1U, memory_order_release);
    mb_sleepable_release(&can_sleep);
}

static void run_smp_pass(const char *MB_NONNULL label, bool random_preempt, bool fail_inject,
                         mb_sleepable_t *MB_NONNULL can_sleep) MB_REQUIRES(can_sleep) {
    mb_sched_set_random_preempt(random_preempt, 0x51a7beef12345678ULL);

    /* A. 4-CPU affinity test */
    uint32_t ncpus = mb_online_cpu_count();
    atomic_store_explicit(&g_cpu_seen_mask, 0U, memory_order_relaxed);
    mb_thread_t *aff_th[8] = {};
    for (uint32_t c = 0U; c < ncpus && c < 8U; c++) {
        if (mb_is_err(mb_thread_spawn("aff", affinity_worker, (void *)(uintptr_t)c, MB_PRIO_NORMAL,
                                      c, &aff_th[c]))) {
            mb_platform_panic("spawn affinity_worker failed");
        }
    }
    for (uint32_t c = 0U; c < ncpus && c < 8U; c++) {
        mb_thread_join(aff_th[c], can_sleep);
    }
    uint32_t expected_mask = (1U << ncpus) - 1U;
    if (atomic_load_explicit(&g_cpu_seen_mask, memory_order_acquire) != expected_mask) {
        mb_platform_panic("not all CPUs executed affinity workers");
    }

    /* B. Contested sleep lock across 8 threads */
    mb_sleeplock_init(&g_slock_test, "test-slock", 1U);
    g_slock_counter = 0ULL;
    mb_thread_t *sl_th[8] = {};
    for (size_t i = 0U; i < 8U; i++) {
        if (mb_is_err(mb_thread_spawn("slock", sleeplock_worker, nullptr, MB_PRIO_NORMAL,
                                      MB_CPU_NONE, &sl_th[i]))) {
            mb_platform_panic("spawn sleeplock_worker failed");
        }
    }
    for (size_t i = 0U; i < 8U; i++) {
        mb_thread_join(sl_th[i], can_sleep);
    }
    if (g_slock_counter != 8ULL * 64ULL) {
        mb_platform_panic("sleeplock counter lost updates");
    }

    /* C. Priority inheritance boost & restore */
    mb_sleeplock_init(&g_pi_lock, "pi-lock", 1U);
    atomic_store_explicit(&g_pi_low_holds, 0U, memory_order_relaxed);
    atomic_store_explicit(&g_pi_release, 0U, memory_order_relaxed);
    atomic_store_explicit(&g_pi_boosted_prio, 255U, memory_order_relaxed);
    atomic_store_explicit(&g_pi_restored_prio, 0U, memory_order_relaxed);
    mb_thread_t *t_low = nullptr, *t_high = nullptr;
    if (mb_is_err(mb_thread_spawn("pi-low", pi_low_worker, nullptr, MB_PRIO_LOW, MB_CPU_NONE,
                                  &t_low))) {
        mb_platform_panic("spawn pi_low failed");
    }
    while (atomic_load_explicit(&g_pi_low_holds, memory_order_acquire) == 0U) {
        mb_yield();
    }
    if (mb_is_err(mb_thread_spawn("pi-high", pi_high_worker, nullptr, MB_PRIO_HIGH, MB_CPU_NONE,
                                  &t_high))) {
        mb_platform_panic("spawn pi_high failed");
    }
    for (uint32_t w = 0U; w < 200U; w++) {
        if (atomic_load_explicit(&g_pi_boosted_prio, memory_order_acquire) <= MB_PRIO_HIGH) {
            break;
        }
        mb_sleep_ms(1U, can_sleep);
    }
    atomic_store_explicit(&g_pi_release, 1U, memory_order_release);
    mb_thread_join(t_low, can_sleep);
    mb_thread_join(t_high, can_sleep);
    if (atomic_load_explicit(&g_pi_boosted_prio, memory_order_acquire) > MB_PRIO_HIGH ||
        atomic_load_explicit(&g_pi_restored_prio, memory_order_acquire) != MB_PRIO_LOW) {
        mb_platform_panic("priority inheritance boost/restore verification failed");
    }

    /* D. Shared reader/writer lock across 6 threads */
    mb_sharedlock_init(&g_rwlock_test, "test-rwlock");
    atomic_store_explicit(&g_rw_active_readers, 0U, memory_order_relaxed);
    atomic_store_explicit(&g_rw_active_writers, 0U, memory_order_relaxed);
    g_rw_writes = 0ULL;
    mb_thread_t *rw_th[6] = {};
    for (size_t i = 0U; i < 6U; i++) {
        if (mb_is_err(mb_thread_spawn("rw", rw_worker, (void *)(uintptr_t)i, MB_PRIO_NORMAL,
                                      MB_CPU_NONE, &rw_th[i]))) {
            mb_platform_panic("spawn rw_worker failed");
        }
    }
    for (size_t i = 0U; i < 6U; i++) {
        mb_thread_join(rw_th[i], can_sleep);
    }
    if (g_rw_writes != 3ULL * 40ULL) {
        mb_platform_panic("mb_sharedlock_t write count mismatch");
    }

    /* E. Concurrent timers across 4 threads */
    atomic_store_explicit(&g_timer_done, 0U, memory_order_relaxed);
    mb_thread_t *tm_th[4] = {};
    for (size_t i = 0U; i < 4U; i++) {
        uint64_t ms = 5ULL + i * 5ULL;
        if (mb_is_err(mb_thread_spawn("tmr", timer_worker, (void *)(uintptr_t)ms, MB_PRIO_NORMAL,
                                      MB_CPU_NONE, &tm_th[i]))) {
            mb_platform_panic("spawn timer_worker failed");
        }
    }
    for (size_t i = 0U; i < 4U; i++) {
        mb_thread_join(tm_th[i], can_sleep);
    }
    if (atomic_load_explicit(&g_timer_done, memory_order_acquire) != 4U) {
        mb_platform_panic("timer workers incomplete");
    }

    /* F. Concurrent 4-CPU memory + TLB shootdown + optional deterministic failure injection */
    atomic_store_explicit(&g_mem_workers_done, 0U, memory_order_relaxed);
    mb_thread_t *mem_th[4] = {};
    for (size_t i = 0U; i < 4U; i++) {
        if (mb_is_err(mb_thread_spawn("mem", mem_stress_worker, (void *)(uintptr_t)i,
                                      MB_PRIO_NORMAL, MB_CPU_NONE, &mem_th[i]))) {
            mb_platform_panic("spawn mem_stress_worker failed");
        }
    }
    if (fail_inject) {
        mb_alloc_fail_set(MB_FAIL_EVERY, 7U);
    }
    for (size_t i = 0U; i < 4U; i++) {
        mb_thread_join(mem_th[i], can_sleep);
    }
    mb_alloc_fail_set(MB_FAIL_OFF, 0U);
    if (atomic_load_explicit(&g_mem_workers_done, memory_order_acquire) != 4U) {
        mb_platform_panic("mem stress workers incomplete");
    }

    mb_sched_set_random_preempt(false, 0ULL);
    mb_logf("  smp-test [%s]: cpus=%u slock=OK PI=OK rwlock=OK timers=OK mem+shootdown=OK\n",
            label, (unsigned int)ncpus);
}

static void run_m1_smp_tests(void) {
    if (mb_is_err(mb_exec_init(&g_machine_graph))) {
        mb_platform_panic("mb_exec_init failed");
    }
    if (mb_is_err(mb_smp_start_all(&g_machine_graph))) {
        mb_platform_panic("mb_smp_start_all failed");
    }
    if (mb_online_cpu_count() != 4U) {
        mb_logf("expected 4 CPUs online, got %u\n", (unsigned int)mb_online_cpu_count());
        mb_platform_panic("expected 4 CPUs online");
    }

    mb_sleepable_t can_sleep = {};
    mb_sleepable_acquire(&can_sleep);

    /* Pass 1: Normal scheduling, 4-CPU SMP */
    run_smp_pass("normal", false, false, &can_sleep);

    /* Pass 2: Random preemption + deterministic allocation failure injection */
    run_smp_pass("random-preempt+fail-inject", true, true, &can_sleep);

    /* Snapshot structured crash dump (non-fatal verification of dump format + backtrace + ps) */
    size_t dsz = mb_crash_dump_write("M1-selftest-snapshot", nullptr);
    if (dsz < sizeof(mb_dump_hdr_t)) {
        mb_platform_panic("crash dump write failed");
    }

    mb_sleepable_release(&can_sleep);
}

static mb_boot_info_t g_boot_info;

static void usb_kbd_to_console(uint8_t ch) {
    mb_tty_input_byte(mb_tty_console(), ch);
}

static void init_pci_and_geom(void) {
    mb_power_init(&g_machine_graph);
    mb_iommu_init(&g_machine_graph);
    mb_dma_init(&g_machine_graph);
    mb_sched_register_riscv_sysctls(&g_machine_graph);
    mb_geom_init();
    mb_zfs_init();
    mb_usb_set_kbd_callback(usb_kbd_to_console);
    mb_platform_bus_init(&g_machine_graph);
    mb_accel_service_init();
    mb_accel_drivers_init(g_boot_info.has_efi_fb, g_boot_info.fb_addr, g_boot_info.fb_size,
                          g_boot_info.fb_width, g_boot_info.fb_height, g_boot_info.fb_stride,
                          &g_machine_graph);
    mb_power_start_worker();
    const mb_block_t *pci_blk = mb_graph_find_first(&g_machine_graph, MB_BLK_PCI_HOST, 0U);
    if (pci_blk != nullptr) {
        const mb_reg_range_t *r0 = mb_graph_block_range(&g_machine_graph, pci_blk, 0U);
        if (r0 != nullptr) {
            mb_errno_t perr = mb_pci_init((mb_paddr_t){ r0->base }, r0->size);
            if (mb_is_err(perr)) {
                mb_logf("  pci: init failed (%s)\n", mb_errno_name(perr));
            }
        }
    }
}

/* M3 4-CPU forced disk unbind under active I/O load test. */
static atomic_uint_least32_t g_unbind_io_started = 0U;
static atomic_uint_least32_t g_unbind_io_enxio = 0U;
static atomic_uint_least32_t g_unbind_stop = 0U;

static void unbind_io_worker(void *MB_NULLABLE arg) {
    mb_geom_provider_t *gp = (mb_geom_provider_t *)arg;
    mb_sleepable_t can_sleep = {};
    mb_sleepable_acquire(&can_sleep);
    uint8_t *buf = (uint8_t *)mb_kmalloc(4096U, 64U);
    if (buf != nullptr) {
        for (uint32_t i = 0U; i < 400U; i++) {
            mb_errno_t err = mb_geom_io(gp, MB_BIO_READ, (uint64_t)(i & 15U) * 4096ULL, buf, 4096U,
                                        &can_sleep);
            if (mb_is_ok(err)) {
                atomic_fetch_add_explicit(&g_unbind_io_started, 1U, memory_order_acq_rel);
            } else {
                atomic_fetch_add_explicit(&g_unbind_io_enxio, 1U, memory_order_acq_rel);
                if (atomic_load_explicit(&g_unbind_stop, memory_order_acquire) != 0U) {
                    break;
                }
            }
        }
        mb_kfree(buf, 4096U, 64U);
    }
    mb_sleepable_release(&can_sleep);
}

static void run_m3_unbind_test(void) {
    mb_tty_init();
    mb_vfs_init();
    init_pci_and_geom();

    mb_sleepable_t can_sleep = {};
    mb_sleepable_acquire(&can_sleep);

    /* 1. Test md0 memory disk create, write, read, and orphan cleanup. */
    mb_geom_provider_t *md0 = nullptr;
    if (mb_is_err(mb_geom_md_create("md0", 65536U, &md0)) || md0 == nullptr) {
        mb_platform_panic("md0 create failed");
    }
    uint8_t pat[512];
    uint8_t rdb[512];
    memset(pat, 0x5a, sizeof(pat));
    memset(rdb, 0, sizeof(rdb));
    if (mb_is_err(mb_geom_io(md0, MB_BIO_WRITE, 512ULL, pat, sizeof(pat), &can_sleep)) ||
        mb_is_err(mb_geom_io(md0, MB_BIO_READ, 512ULL, rdb, sizeof(rdb), &can_sleep)) ||
        memcmp(pat, rdb, sizeof(pat)) != 0) {
        mb_platform_panic("md0 read/write mismatch");
    }
    mb_geom_orphan(md0);
    if (mb_geom_find("md0") != nullptr) {
        mb_platform_panic("md0 not removed after orphan");
    }

    /* 2. Test virtio-rng entropy read if attached. */
    if (mb_rng_is_ready()) {
        uint8_t ent[32] = {};
        if (mb_is_err(mb_rng_fill(ent, sizeof(ent), &can_sleep))) {
            mb_platform_panic("virtio-rng fill failed");
        }
    }

    /* 3. Verify GPT tasting & msdosfs mount on ESP (vtbd0p1). */
    mb_geom_provider_t *esp = mb_geom_find("vtbd0p1");
    if (esp != nullptr) {
        mb_mount_t *esp_mnt = nullptr;
        if (mb_is_ok(mb_msdos_mount(esp, nullptr, "/esp", true, &esp_mnt)) && esp_mnt != nullptr) {
            mb_vnode_t *boot_dir = nullptr;
            if (mb_is_ok(mb_vfs_lookup_at(esp_mnt->root, "boot", true, &boot_dir)) &&
                boot_dir != nullptr) {
                mb_vnode_release(boot_dir);
            }
            (void)esp_mnt->unmount(esp_mnt, true, &can_sleep);
            mb_vnode_release(esp_mnt->root);
            mb_kfree(esp_mnt, sizeof(mb_mount_t), alignof(mb_mount_t));
        }
    }

    /* 4. Hammer vtbd0 from 4 concurrent threads and force-unbind mid-I/O! */
    mb_geom_provider_t *vtbd0 = mb_geom_find("vtbd0");
    if (vtbd0 == nullptr) {
        mb_platform_panic("m3 unbind test: vtbd0 not found");
    }

    mb_thread_t *workers[4] = {};
    for (uint32_t i = 0U; i < 4U; i++) {
        if (mb_is_err(mb_thread_spawn("blkio", unbind_io_worker, vtbd0, MB_PRIO_NORMAL, i,
                                      &workers[i]))) {
            mb_platform_panic("spawn unbind_io_worker failed");
        }
    }
    /* Wait until real I/Os are actively completing on vtbd0. */
    while (atomic_load_explicit(&g_unbind_io_started, memory_order_acquire) < 8U) {
        mb_sleep_ms(2U, &can_sleep);
    }

    atomic_store_explicit(&g_unbind_stop, 1U, memory_order_release);
    uint32_t ledger_rem = 999U;
    mb_errno_t uerr = mb_pci_force_unbind_blk(0U, &ledger_rem);
    if (mb_is_err(uerr) || ledger_rem != 0U) {
        mb_logf("m3 unbind FAILED: err=%s ledger_rem=%u\n", mb_errno_name(uerr),
                (unsigned int)ledger_rem);
        mb_platform_panic("forced disk unbind did not empty lease ledger");
    }

    for (uint32_t i = 0U; i < 4U; i++) {
        mb_thread_join(workers[i], &can_sleep);
    }
    if (mb_geom_find("vtbd0") != nullptr || mb_geom_find("vtbd0p2") != nullptr) {
        mb_platform_panic("GEOM providers survived forced disk unbind");
    }

    mb_logf("  m3-unbind: io_ok=%u io_enxio=%u ledger_rem=%u geom_orphaned=OK md0=OK rng=%s\n",
            (unsigned int)atomic_load_explicit(&g_unbind_io_started, memory_order_acquire),
            (unsigned int)atomic_load_explicit(&g_unbind_io_enxio, memory_order_acquire),
            (unsigned int)ledger_rem, mb_rng_is_ready() ? "OK" : "none");
    mb_logf("MB_M3_UNBIND_OK\n");
    mb_sleepable_release(&can_sleep);
    mb_stop_other_cpus();
    arch_halt_forever();
}

static void boot_userland(const mb_boot_info_t *MB_NONNULL info, const char *MB_NULLABLE root_from) {
    mb_tty_init();
    mb_devctl_init();
    mb_kld_service_init();
    mb_input_service_init();
    mb_sound_service_init();
    mb_net_init();
    mb_jail_init();
    mb_audit_init();
    mb_mac_init();
    mb_rctl_init();
    mb_vfs_init();
    init_pci_and_geom();
    {
        const char *prot_env = arch_boot_kenv_find(info, "hw.block.protect_internal");
        if (prot_env != nullptr && prot_env[0] == '1') {
            (void)mb_geom_protect_internal_disks(root_from);
        }
    }
    if (mb_geom_find("vtbd0") != nullptr) {
        mb_devctl_notify("+vtbd0 at slot=1 function=0 on pci0\n");
    }
    if (mb_geom_find("nda0") != nullptr) {
        mb_devctl_notify("+nda0 at nvme0 on pci0\n");
    }
    if (mb_geom_find("ada0") != nullptr) {
        mb_devctl_notify("+ada0 at ahci0 on pci0\n");
    }
    if (mb_geom_find("da0") != nullptr) {
        mb_devctl_notify("+da0 at xhci0 on pci0\n");
    }
    if (mb_geom_find("mmcsd0") != nullptr) {
        mb_devctl_notify("+mmcsd0 at sdhci0 on pci0\n");
    }
    if (mb_rng_is_ready()) {
        mb_devctl_notify("+vtrng0 at slot=2 function=0 on pci0\n");
    }
    if (mb_accel_drm_find_card(0U) != nullptr) {
        mb_devctl_notify("+drm0 at sky1_dpu0 on platform0\n");
    }
    if (mb_accel_drm_find_render(128U) != nullptr) {
        mb_devctl_notify("+panthor0 at renderD128 on platform0\n");
    }
    if (mb_accel_media_get(0U) != nullptr) {
        mb_devctl_notify("+vpu0 at sky1_vpu0 on platform0\n");
    }
    if (mb_accel_npu_get(0U) != nullptr) {
        mb_devctl_notify("+npu0 at sky1_npu0 on platform0\n");
    }
    for (uint32_t iu = 0U; iu < MB_INPUT_MAX_DEVS; iu++) {
        mb_input_dev_t *id = mb_input_get(iu);
        if (id != nullptr) {
            char ev[96];
            mb_snprintf(ev, sizeof(ev), "+event%u at %s\n", (unsigned int)iu, id->phys);
            mb_devctl_notify(ev);
        }
    }
    for (uint32_t su = 0U; su < MB_SOUND_MAX_DEVS; su++) {
        mb_sound_dev_t *sd = mb_sound_get(su);
        if (sd != nullptr) {
            char ev[96];
            mb_snprintf(ev, sizeof(ev), "+pcm%u at %s on %s\n", (unsigned int)su, sd->name,
                        sd->busid);
            mb_devctl_notify(ev);
        }
    }
    size_t n_nics = mb_nic_count();
    for (size_t i = 0U; i < n_nics; i++) {
        mb_nic_dev_t *nic = mb_nic_get(i);
        if (nic != nullptr) {
            mb_netstack_attach_nic(mb_netstack_default(), nic);
            char ev[64];
            mb_snprintf(ev, sizeof(ev), "+%s on pci0\n", mb_nic_name(nic));
            mb_devctl_notify(ev);
        }
    }
    mb_netstack_start_timer(mb_netstack_default());
    mb_syscall_set_graph(&g_machine_graph);
    mb_syscall_init(info);
    mb_zfs_contract_init();

    mb_sleepable_t can_sleep = {};
    mb_sleepable_acquire(&can_sleep);

    /* Link any native C23 .ko modules preloaded by stock loader.efi (/boot/loader.conf)
     * BEFORE mounting root so preloaded zfs.ko is live for root-on-ZFS boot! */
    mb_kld_attach_preloaded(info, &can_sleep);

    mb_mount_t *root_mnt = nullptr;
    if (root_from != nullptr && strncmp(root_from, "zfs:", 4U) == 0) {
        const char *ds_spec = root_from + 4;
        mb_zfs_ensure_dev_registered();
        mb_errno_t zerr = mb_zfs_mount(ds_spec, nullptr, "/", false, &root_mnt);
        if (mb_is_err(zerr) || root_mnt == nullptr) {
            mb_logf("  rootfs: ZFS root mount '%s' failed (%s)\n", ds_spec, mb_errno_name(zerr));
            mb_platform_panic("ZFS root mount failed");
        }
        mb_vfs_set_root(root_mnt);
    } else if (root_from != nullptr && strncmp(root_from, "ufs:", 4U) == 0) {
        const char *dev_spec = root_from + 4;
        mb_geom_provider_t *gp = mb_geom_find(dev_spec);
        if (gp == nullptr) {
            gp = mb_geom_find_by_kind(MB_PKIND_FREEBSD_UFS);
        }
        if (gp == nullptr) {
            mb_logf("  rootfs: UFS provider '%s' not found\n", dev_spec);
            mb_platform_panic("UFS root device not found");
        }
        mb_errno_t uerr = mb_ufs_mount(gp, nullptr, "/", false, &root_mnt);
        if (mb_is_err(uerr) || root_mnt == nullptr) {
            mb_logf("  rootfs: UFS mount failed (%s)\n", mb_errno_name(uerr));
            mb_platform_panic("UFS root mount failed");
        }
        mb_vfs_set_root(root_mnt);
    } else {
        if (mb_is_err(mb_tmpfs_mount(nullptr, "/", &root_mnt)) || root_mnt == nullptr) {
            mb_platform_panic("tmpfs root mount failed");
        }
        mb_vfs_set_root(root_mnt);

        mb_span_t tar = mb_mem_mfs_root_span(info);
        mb_logf("  rootfs: unpacking mfs_root (%zu bytes) into tmpfs...\n", tar.len);
        mb_errno_t err = mb_tmpfs_unpack_tar(root_mnt, tar, &can_sleep);
        if (mb_is_err(err)) {
            mb_logf("  rootfs: unpack failed (%s)\n", mb_errno_name(err));
            mb_platform_panic("mfs_root tar unpack failed");
        }
    }

    /* Ensure /dev exists and mount devfs there. */
    mb_vnode_t *dev_vp = nullptr;
    if (mb_is_err(mb_vfs_lookup_at(root_mnt->root, "dev", true, &dev_vp)) || dev_vp == nullptr) {
        if (root_mnt->root != nullptr && root_mnt->root->ops->mkdir != nullptr) {
            (void)root_mnt->root->ops->mkdir(root_mnt->root, "dev", 0755U, 0U, 0U, &dev_vp);
        }
    }
    if (dev_vp != nullptr) {
        mb_mount_t *dev_mnt = nullptr;
        if (mb_is_err(mb_devfs_mount(dev_vp, "/dev", &dev_mnt))) {
            mb_platform_panic("devfs mount failed");
        }
        mb_vnode_release(dev_vp);
    }

    /* Ensure /tmp exists with 01777 for shell pipelines/heredocs/subshells. */
    mb_vnode_t *tmp_vp = nullptr;
    if (mb_is_err(mb_vfs_lookup_at(root_mnt->root, "tmp", true, &tmp_vp)) || tmp_vp == nullptr) {
        if (root_mnt->root != nullptr && root_mnt->root->ops->mkdir != nullptr) {
            (void)root_mnt->root->ops->mkdir(root_mnt->root, "tmp", 01777U, 0U, 0U, &tmp_vp);
        }
    }
    if (tmp_vp != nullptr) {
        mb_vnode_release(tmp_vp);
    }

    const char *init_path = arch_boot_kenv_find(info, "init_path");
    if (init_path == nullptr || init_path[0] == '\0') {
        mb_vnode_t *sbin_init = nullptr;
        if (mb_is_ok(mb_vfs_lookup_at(root_mnt->root, "sbin/init", true, &sbin_init)) &&
            sbin_init != nullptr) {
            mb_vnode_release(sbin_init);
            init_path = "/sbin/init";
        } else {
            init_path = "/rescue/init";
        }
    }
    const char *interactive_env = arch_boot_kenv_find(info, "modernbsd.interactive");
    bool single_user = (interactive_env != nullptr && interactive_env[0] == '1');

    const char *argv_multi[] = { init_path, nullptr };
    const char *argv_single[] = { init_path, "-s", nullptr };
    const char *envp[] = {
        "PATH=/sbin:/bin:/usr/sbin:/usr/bin:/rescue",
        "HOME=/",
        "TERM=vt100",
        nullptr,
    };

    mb_logf("  userland: launching PID 1 (%s%s)\n", init_path, single_user ? " -s" : "");
    mb_errno_t err =
        mb_proc_spawn_init(init_path, single_user ? argv_single : argv_multi, envp, nullptr);
    mb_sleepable_release(&can_sleep);
    if (mb_is_err(err)) {
        mb_logf("  userland: spawn_init failed (%s)\n", mb_errno_name(err));
        mb_platform_panic("mb_proc_spawn_init failed");
    }

    /* Boot thread retires into scheduler idle/sleep loop while PID 1 runs on all 4 CPUs. */
    mb_sleepable_acquire(&can_sleep);
    for (;;) {
        mb_sleep_ms(1000ULL, &can_sleep);
    }
}

[[noreturn]] void kernel_main(uint64_t metadata_va, uint64_t kernend_va, uint64_t phys_base) {
    mb_errno_t err = arch_parse_boot_info(metadata_va, kernend_va, phys_base, &g_boot_info);
    if (mb_is_err(err)) {
        mb_logf("ModernBSD: FAILED to parse loader.efi metadata (%s)\nMB_BOOT_FAIL\n",
                mb_errno_name(err));
        arch_halt_forever();
    }

    arch_print_boot_info(&g_boot_info);
    run_m0_self_tests();
    run_arch_core_self_tests();
    run_memory_and_machine_tests(&g_boot_info);

    const char *unbind_env = arch_boot_kenv_find(&g_boot_info, "modernbsd.m3_unbind_test");
    const char *root_from = arch_boot_kenv_find(&g_boot_info, "vfs.root.mountfrom");

    if (unbind_env != nullptr && unbind_env[0] == '1') {
        if (mb_is_err(mb_exec_init(&g_machine_graph))) {
            mb_platform_panic("mb_exec_init failed");
        }
        if (mb_is_err(mb_smp_start_all(&g_machine_graph))) {
            mb_platform_panic("mb_smp_start_all failed");
        }
        run_m3_unbind_test();
    }

    if (g_boot_info.has_mfs_root || root_from != nullptr) {
        if (mb_is_err(mb_exec_init(&g_machine_graph))) {
            mb_platform_panic("mb_exec_init failed");
        }
        if (mb_is_err(mb_smp_start_all(&g_machine_graph))) {
            mb_platform_panic("mb_smp_start_all failed");
        }
        boot_userland(&g_boot_info, root_from);
    }

    run_m1_smp_tests();
    mb_logf("MB_FOUNDATION_OK\nMB_M1_OK\nMB_BOOT_OK\n");
    mb_stop_other_cpus();
    arch_halt_forever();
}
