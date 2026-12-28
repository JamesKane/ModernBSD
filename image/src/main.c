/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026, James R Kane */
/*
 * M0 kernel entry: parses FreeBSD loader.efi metadata, runs foundation & ABI
 * padding self-tests on all three ISAs, and emits MB_BOOT_OK.
 */

#include <arch/boot.h>
#include <arch/boot_info.h>
#include <mb/list.h>
#include <mb/log.h>
#include <mb/mem.h>
#include <mb/ring.h>
#include <mb/sync.h>
#include <syscalls.h>

struct padded_abi_sample {
    uint8_t a;
    /* 3 bytes padding */
    uint32_t b;
    uint8_t c;
    /* 7 bytes padding */
    uint64_t d;
};

static_assert(sizeof(struct padded_abi_sample) == 24U);

struct boot_list_item {
    uint32_t id;
    mb_list_t link;
};

static mb_late_t g_late_test = MB_LATE_INIT;
static uint32_t g_late_val = 0x12345678U;

static void run_m0_self_tests(void) {
    /* 1. Spinlock + MB_GUARDED_BY + scoped guard */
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

    mb_spin_lock(&box.lock);
    if (box.counter != 10U) {
        mb_platform_panic("spinlock counter mismatch");
    }
    mb_spin_unlock(&box.lock);

    /* 2. Saturating refcount */
    mb_refcount_t rc;
    mb_ref_init(&rc, 1U);
    mb_ref_acquire(&rc);
    if (!mb_ref_acquire_unless_zero(&rc)) {
        mb_platform_panic("ref_acquire_unless_zero failed on live count");
    }
    if (mb_ref_release(&rc) || mb_ref_release(&rc) || !mb_ref_release(&rc)) {
        mb_platform_panic("ref_release transition mismatch");
    }
    if (mb_ref_acquire_unless_zero(&rc)) {
        mb_platform_panic("ref_acquire_unless_zero succeeded on zero");
    }

    /* 3. Explicit boot-time global (mb_late_t) */
    if (mb_is_err(mb_late_start(&g_late_test, &g_late_val))) {
        mb_platform_panic("mb_late_start first call failed");
    }
    if (mb_late_start(&g_late_test, &g_late_val).code != MB_EBUSY.code) {
        mb_platform_panic("mb_late_start second call did not return EBUSY");
    }
    uint32_t *got = mb_late_get(&g_late_test);
    if (*got != 0x12345678U) {
        mb_platform_panic("mb_late_get value mismatch");
    }

    /* 4. Intrusive list & ring buffer */
    mb_list_t head;
    mb_list_init(&head);
    struct boot_list_item items[3] = { { .id = 1U }, { .id = 2U }, { .id = 3U } };
    for (size_t i = 0; i < 3U; i++) {
        mb_list_push_back(&head, &items[i].link);
    }
    uint32_t sum = 0U;
    MB_LIST_FOR_EACH(pos, &head) {
        struct boot_list_item *it = MB_CONTAINER_OF(pos, struct boot_list_item, link);
        sum += it->id;
    }
    if (sum != 6U) {
        mb_platform_panic("mb_list sum mismatch");
    }

    uint8_t ring_buf[4];
    mb_ring_t ring;
    mb_ring_init(&ring, ring_buf, sizeof(ring_buf));
    for (uint8_t b = 10U; b < 14U; b++) {
        if (!mb_ring_push(&ring, b)) {
            mb_platform_panic("mb_ring_push failed");
        }
    }
    if (mb_ring_push(&ring, 99U)) {
        mb_platform_panic("mb_ring_push overflowed");
    }
    uint8_t out_b = 0U;
    if (!mb_ring_pop(&ring, &out_b) || out_b != 10U) {
        mb_platform_panic("mb_ring_pop mismatch");
    }

    /* 5. Zero-padded ABI buffer test over 0xAA-poisoned stack memory */
    struct padded_abi_sample rec;
    memset(&rec, 0xaa, sizeof(rec));
    MB_ABI_ZERO(rec);
    rec.a = 1U;
    rec.b = 0x02030405U;
    rec.c = 6U;
    rec.d = 0x1122334455667788ULL;
    const uint8_t *raw = (const uint8_t *)&rec;
    if (raw[1] != 0U || raw[2] != 0U || raw[3] != 0U || raw[9] != 0U || raw[15] != 0U) {
        mb_platform_panic("ABI padding leak detected");
    }

    /* 6. Generated FreeBSD syscall table lookup */
    const mb_syscall_desc_t *sc_read = mb_syscall_lookup(3U);
    if (sc_read == nullptr || strncmp(sc_read->symbol, "read", 5U) != 0 || !sc_read->cap_enabled) {
        mb_platform_panic("syscall table lookup failed for read(3)");
    }

    mb_logf("  foundation: self-tests OK (errno=%s, syscalls=%zu, read=#%u cap=%u)\n",
            mb_errno_name(MB_ENOMEM), MB_SYSCALL_COUNT, (unsigned int)sc_read->number,
            (unsigned int)sc_read->cap_enabled);
}

[[noreturn]] void kernel_main(uint64_t metadata_va, uint64_t kernend_va, uint64_t phys_base) {
    mb_boot_info_t info = {};
    mb_errno_t err = arch_parse_boot_info(metadata_va, kernend_va, phys_base, &info);
    if (mb_is_err(err)) {
        mb_logf("ModernBSD M0: FAILED to parse loader.efi metadata (%s)\nMB_BOOT_FAIL\n",
                mb_errno_name(err));
        arch_halt_forever();
    }

    arch_print_boot_info(&info);
    run_m0_self_tests();
    mb_logf("MB_FOUNDATION_OK\nMB_BOOT_OK\n");
    arch_halt_forever();
}
