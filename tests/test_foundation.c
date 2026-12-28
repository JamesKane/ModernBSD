/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026, James R Kane */
/*
 * Comprehensive host unit tests for ModernBSD foundation & ABI primitives
 * (compiled with Clang 23 -std=c23 -fsanitize=address,undefined).
 */

#include <mb/list.h>
#include <mb/log.h>
#include <mb/mem.h>
#include <mb/ring.h>
#include <mb/sync.h>
#include <mb/types.h>
#include <syscalls.h>

#include <assert.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* Host platform hook implementations for foundation/ */
static char g_last_log[512];
static size_t g_last_log_len = 0U;

uint64_t mb_platform_irq_save(void) {
    return 0x200ULL;
}

void mb_platform_irq_restore(uint64_t saved) {
    assert(saved == 0x200ULL);
}

void mb_platform_cpu_relax(void) {
}

void mb_platform_log_write(const char *MB_NONNULL buf, size_t len) {
    size_t n = len < sizeof(g_last_log) - 1U ? len : sizeof(g_last_log) - 1U;
    memcpy(g_last_log, buf, n);
    g_last_log[n] = '\0';
    g_last_log_len = n;
}

[[noreturn]] void mb_platform_panic(const char *MB_NONNULL msg) {
    fprintf(stderr, "HOST TEST PANIC: %s\n", msg);
    abort();
}

void mb_platform_lock_check_acquire(uint8_t rank) {
    (void)rank;
}

void mb_platform_lock_check_release(uint8_t rank) {
    (void)rank;
}

void mb_platform_post_irq_enable(void) {
}

MB_DEFINE_FLAGS32(test_prot)
constexpr test_prot_t TEST_PROT_R = { .bits = 1U << 0 };
constexpr test_prot_t TEST_PROT_W = { .bits = 1U << 1 };

static void test_checked_addresses_and_flags(void) {
    mb_paddr_t base = { .raw = 0x1000ULL };
    mb_paddr_t next = {};
    assert(mb_paddr_add(base, 0x2000ULL, &next));
    assert(next.raw == 0x3000ULL);

    mb_paddr_t max_addr = { .raw = UINT64_MAX - 15ULL };
    assert(!mb_paddr_add(max_addr, 32ULL, &next));

    test_prot_t rw = test_prot_or(TEST_PROT_R, TEST_PROT_W);
    assert(test_prot_has(rw, TEST_PROT_R));
    assert(test_prot_has(rw, TEST_PROT_W));
    assert(!test_prot_has(TEST_PROT_R, TEST_PROT_W));
}

static void test_bit_helpers_and_move(void) {
    assert(mb_count_ones64(0ULL) == 0U);
    assert(mb_count_ones64(0x5555555555555555ULL) == 32U);
    assert(mb_has_single_bit64(4096ULL));
    assert(!mb_has_single_bit64(4097ULL));
    assert(mb_trailing_zeros64(4096ULL) == 12U);
    assert(mb_leading_zeros64(1ULL << 63) == 0U);

    int value = 99;
    int *owner = &value;
    int *moved = MB_TAKE(owner);
    assert(owner == nullptr);
    assert(moved == &value && *moved == 99);
}

static void test_errno_and_syscalls(void) {
    assert(mb_is_ok(MB_OK));
    assert(!mb_is_err(MB_OK));
    assert(mb_is_err(MB_ENOMEM));
    assert(MB_ENOMEM.code == 12);
    assert(strcmp(mb_errno_name(MB_ENOMEM), "ENOMEM") == 0);
    assert(strcmp(mb_errno_name(MB_OK), "OK") == 0);

    const mb_syscall_desc_t *s_exit = mb_syscall_lookup(1U);
    assert(s_exit != nullptr && strcmp(s_exit->symbol, "_exit") == 0 && s_exit->cap_enabled &&
           !s_exit->omitted_by_d4);
    const mb_syscall_desc_t *s_read = mb_syscall_lookup(3U);
    assert(s_read != nullptr && strcmp(s_read->symbol, "read") == 0 && s_read->cap_enabled);
    const mb_syscall_desc_t *s_open = mb_syscall_lookup(5U);
    assert(s_open != nullptr && strcmp(s_open->symbol, "open") == 0 && !s_open->cap_enabled);
    const mb_syscall_desc_t *s_compat11 = mb_syscall_lookup(14U);
    assert(s_compat11 != nullptr && s_compat11->omitted_by_d4);
    assert(mb_syscall_lookup(9999U) == nullptr);
}

struct spin_shared {
    mb_spinlock_t lock;
    uint64_t total MB_GUARDED_BY(lock);
};

static void *MB_NULLABLE spin_worker(void *MB_NULLABLE arg) {
    struct spin_shared *s = arg;
    assert(s != nullptr);
    for (int i = 0; i < 100000; i++) {
        mb_spin_lock(&s->lock);
        s->total += 1ULL;
        mb_spin_unlock(&s->lock);
    }
    return nullptr;
}

static void test_spinlock_multithreaded(void) {
    struct spin_shared s = { .lock = MB_SPINLOCK_INIT, .total = 0ULL };
    pthread_t threads[4];
    for (int i = 0; i < 4; i++) {
        assert(pthread_create(&threads[i], nullptr, spin_worker, &s) == 0);
    }
    for (int i = 0; i < 4; i++) {
        assert(pthread_join(threads[i], nullptr) == 0);
    }
    mb_spin_lock(&s.lock);
    assert(s.total == 400000ULL);
    mb_spin_unlock(&s.lock);

    {
        MB_SPIN_GUARD(guard, &s.lock);
        if (mb_spin_trylock(&s.lock)) {
            mb_spin_unlock(&s.lock);
            abort();
        }
        (void)guard;
    }
    if (!mb_spin_trylock(&s.lock)) {
        abort();
    }
    mb_spin_unlock(&s.lock);
}

static void test_refcount_and_late(void) {
    mb_refcount_t rc;
    mb_ref_init(&rc, 1U);
    mb_ref_acquire(&rc);
    assert(mb_ref_load(&rc) == 2U);
    assert(mb_ref_acquire_unless_zero(&rc));
    assert(!mb_ref_release(&rc));
    assert(!mb_ref_release(&rc));
    assert(mb_ref_release(&rc));
    assert(!mb_ref_acquire_unless_zero(&rc));

    /* Saturation must not wrap to zero or allow release to drop. */
    mb_ref_init(&rc, MB_REFCOUNT_SATURATED);
    mb_ref_acquire(&rc);
    assert(mb_ref_load(&rc) == MB_REFCOUNT_SATURATED);
    assert(!mb_ref_release(&rc));
    assert(mb_ref_load(&rc) == MB_REFCOUNT_SATURATED);

    mb_late_t slot = MB_LATE_INIT;
    assert(!mb_late_is_ready(&slot));
    int val = 42;
    assert(mb_is_ok(mb_late_start(&slot, &val)));
    assert(mb_late_is_ready(&slot));
    assert(mb_late_start(&slot, &val).code == MB_EBUSY.code);
    assert(*(int *)mb_late_get(&slot) == 42);
}

struct item_node {
    int id;
    mb_list_t link;
};

static void test_list_and_ring(void) {
    mb_list_t head;
    mb_list_init(&head);
    assert(mb_list_empty(&head));

    struct item_node nodes[3] = { { .id = 10 }, { .id = 20 }, { .id = 30 } };
    mb_list_push_back(&head, &nodes[0].link);
    mb_list_push_back(&head, &nodes[1].link);
    mb_list_push_front(&head, &nodes[2].link);

    int expected[3] = { 30, 10, 20 };
    int idx = 0;
    MB_LIST_FOR_EACH(p, &head) {
        struct item_node *it = MB_CONTAINER_OF(p, struct item_node, link);
        assert(it->id == expected[idx++]);
    }
    assert(idx == 3);

    mb_list_t *popped = mb_list_pop_front(&head);
    assert(popped != nullptr && MB_CONTAINER_OF(popped, struct item_node, link)->id == 30);

    uint8_t storage[3];
    mb_ring_t r;
    mb_ring_init(&r, storage, sizeof(storage));
    assert(mb_ring_empty(&r) && mb_ring_cap(&r) == 3U);
    assert(mb_ring_push(&r, 1U) && mb_ring_push(&r, 2U) && mb_ring_push(&r, 3U));
    assert(mb_ring_full(&r) && !mb_ring_push(&r, 4U));
    uint8_t b = 0U;
    assert(mb_ring_pop(&r, &b) && b == 1U);
    assert(mb_ring_push(&r, 4U));
    assert(mb_ring_pop(&r, &b) && b == 2U);
    assert(mb_ring_pop(&r, &b) && b == 3U);
    assert(mb_ring_pop(&r, &b) && b == 4U);
    assert(mb_ring_empty(&r));
}

static void test_log_and_abi_zero(void) {
    char buf[64];
    mb_snprintf(buf, sizeof(buf), "a=%d b=%04x s=%s", -42, 0x1aU, "ok");
    assert(strcmp(buf, "a=-42 b=001a s=ok") == 0);

    mb_logf("hello %u %s\n", 7U, "world");
    assert(strcmp(g_last_log, "hello 7 world\n") == 0);

    /* Truncation check on >160-byte line */
    char big[200];
    memset(big, 'x', sizeof(big) - 1U);
    big[sizeof(big) - 1U] = '\0';
    mb_logf("%s\n", big);
    assert(g_last_log_len == MB_LOG_LINE_CAP - 1U);
    assert(strcmp(g_last_log + g_last_log_len - 4U, "...\n") == 0);

    const uint8_t untrusted[] = { 'a', '\x07', '\x1b', 'Z' };
    char san[16];
    mb_sanitize_span(san, sizeof(san), (mb_span_t){ .ptr = untrusted, .len = sizeof(untrusted) });
    assert(strcmp(san, "a..Z") == 0);

    struct {
        uint8_t x;
        uint64_t y;
    } rec;
    memset(&rec, 0xaa, sizeof(rec));
    MB_ABI_ZERO(rec);
    rec.x = 1U;
    rec.y = 2ULL;
    const uint8_t *raw = (const uint8_t *)&rec;
    for (size_t i = 1U; i < 8U; i++) {
        assert(raw[i] == 0U);
    }
}

int main(void) {
    test_checked_addresses_and_flags();
    test_bit_helpers_and_move();
    test_errno_and_syscalls();
    test_spinlock_multithreaded();
    test_refcount_and_late();
    test_list_and_ring();
    test_log_and_abi_zero();
    printf("test_foundation: ALL OK\n");
    return 0;
}
