/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026, James R Kane */
/*
 * Layer 3 Engine Fences, Single-Use Completers, and Wound/Wait Multi-Buffer
 * Mutexes (docs/lld/drm-buffers.md). Zero raw-boundary lines.
 */

#include <arch/platform.h>
#include <core/accel.h>
#include <core/mem.h>
#include <mb/mem.h>
#include <stdatomic.h>

static atomic_uint_least64_t g_fence_next_seq = 1ULL;
static atomic_uint_least64_t g_ww_next_stamp = 1ULL;
static atomic_uint_least32_t g_active_fences = 0U;
static void (*MB_NULLABLE g_fence_io_notify)(void) = nullptr;

static uint64_t fence_now_ns(void) {
    uint64_t f = arch_ticks_freq();
    uint64_t t = arch_ticks_now();
    if (f == 0ULL) {
        return t * 1000ULL;
    }
    return (t / f) * 1000000000ULL + ((t % f) * 1000000000ULL) / f;
}

void mb_fence_set_io_notify_cb(void (*MB_NULLABLE cb)(void)) {
    g_fence_io_notify = cb;
}

uint32_t mb_fence_active_count(void) {
    return atomic_load_explicit(&g_active_fences, memory_order_acquire);
}

mb_errno_t mb_fence_create(const char *MB_NONNULL driver_name,
                           const char *MB_NONNULL timeline_name, uint32_t context_id,
                           mb_fence_t *MB_NULLABLE *MB_NONNULL out_fence,
                           mb_fence_completer_t *MB_NONNULL out_comp) {
    mb_fence_t *f = (mb_fence_t *)mb_kmalloc(sizeof(mb_fence_t), alignof(mb_fence_t));
    if (f == nullptr) {
        return MB_ENOMEM;
    }
    memset(f, 0, sizeof(*f));
    mb_ref_init(&f->refs, 2U); /* 1 for caller, 1 for completer */
    size_t dn = strnlen(driver_name, sizeof(f->driver_name) - 1U);
    memcpy(f->driver_name, driver_name, dn);
    size_t tn = strnlen(timeline_name, sizeof(f->timeline_name) - 1U);
    memcpy(f->timeline_name, timeline_name, tn);
    mb_spin_init_rank(&f->lock, MB_RANK_FENCE);
    mb_spin_lock(&f->lock);
    mb_wait_list_init(&f->waiters);
    mb_spin_unlock(&f->lock);

    uint64_t seq = atomic_fetch_add_explicit(&g_fence_next_seq, 1ULL, memory_order_relaxed);
    mb_fence_core_init(&f->core, context_id, seq, &out_comp->core_comp);
    out_comp->fence = f;
    atomic_fetch_add_explicit(&g_active_fences, 1U, memory_order_relaxed);
    *out_fence = f;
    return MB_OK;
}

mb_errno_t mb_fence_create_signalled(const char *MB_NONNULL driver_name,
                                     mb_fence_t *MB_NULLABLE *MB_NONNULL out_fence) {
    mb_fence_completer_t comp = {};
    mb_errno_t err = mb_fence_create(driver_name, "signalled", 0U, out_fence, &comp);
    if (mb_is_err(err)) {
        return err;
    }
    mb_fence_signal_ctx_t fctx = {};
    mb_fence_signal_enter(&fctx);
    mb_fence_signal(&comp, &fctx);
    mb_fence_signal_leave(&fctx);
    return MB_OK;
}

mb_errno_t mb_fence_merge(const char *MB_NONNULL name, mb_fence_t *MB_NONNULL a,
                          mb_fence_t *MB_NONNULL b,
                          mb_fence_t *MB_NULLABLE *MB_NONNULL out_fence) {
    mb_fence_t *f = (mb_fence_t *)mb_kmalloc(sizeof(mb_fence_t), alignof(mb_fence_t));
    if (f == nullptr) {
        return MB_ENOMEM;
    }
    memset(f, 0, sizeof(*f));
    mb_ref_init(&f->refs, 1U);
    size_t dn = strnlen(name, sizeof(f->driver_name) - 1U);
    memcpy(f->driver_name, name, dn);
    memcpy(f->timeline_name, "merged", 7U);
    mb_spin_init_rank(&f->lock, MB_RANK_FENCE);
    mb_spin_lock(&f->lock);
    mb_wait_list_init(&f->waiters);
    mb_spin_unlock(&f->lock);
    mb_fence_completer_core_t dummy = {};
    uint64_t seq = atomic_fetch_add_explicit(&g_fence_next_seq, 1ULL, memory_order_relaxed);
    mb_fence_core_init(&f->core, 0U, seq, &dummy);
    mb_fence_retain(a);
    mb_fence_retain(b);
    f->merge_a = a;
    f->merge_b = b;
    atomic_fetch_add_explicit(&g_active_fences, 1U, memory_order_relaxed);
    *out_fence = f;
    return MB_OK;
}

void mb_fence_retain(mb_fence_t *MB_NONNULL f) {
    mb_ref_acquire(&f->refs);
}

void mb_fence_release(mb_fence_t *MB_NONNULL f) {
    if (!mb_ref_release(&f->refs)) {
        return;
    }
    if (f->merge_a != nullptr) {
        mb_fence_release(f->merge_a);
        f->merge_a = nullptr;
    }
    if (f->merge_b != nullptr) {
        mb_fence_release(f->merge_b);
        f->merge_b = nullptr;
    }
    atomic_fetch_sub_explicit(&g_active_fences, 1U, memory_order_relaxed);
    mb_kfree(f, sizeof(mb_fence_t), alignof(mb_fence_t));
}

static void fence_notify_completed(mb_fence_t *MB_NONNULL f) {
    mb_fence_cb_fn_t cbs[MB_FENCE_MAX_CBS] = {};
    void *args[MB_FENCE_MAX_CBS] = {};
    mb_spin_lock(&f->lock);
    for (size_t i = 0U; i < MB_FENCE_MAX_CBS; i++) {
        cbs[i] = f->cb_fn[i];
        args[i] = f->cb_arg[i];
        f->cb_fn[i] = nullptr;
        f->cb_arg[i] = nullptr;
    }
    mb_wait_wake_all(&f->waiters);
    mb_spin_unlock(&f->lock);

    for (size_t i = 0U; i < MB_FENCE_MAX_CBS; i++) {
        if (cbs[i] != nullptr) {
            cbs[i](f, args[i]);
        }
    }
    if (g_fence_io_notify != nullptr) {
        g_fence_io_notify();
    }
}

void mb_fence_signal(mb_fence_completer_t *MB_NONNULL comp, mb_fence_signal_ctx_t *MB_NONNULL fctx)
    MB_REQUIRES(fctx) {
    (void)fctx;
    mb_fence_t *f = comp->fence;
    if (f == nullptr) {
        return;
    }
    comp->fence = nullptr;
    if (mb_fence_core_signal(&comp->core_comp, fence_now_ns())) {
        fence_notify_completed(f);
    }
    mb_fence_release(f);
}

void mb_fence_fail(mb_fence_completer_t *MB_NONNULL comp, mb_errno_t err,
                   mb_fence_signal_ctx_t *MB_NONNULL fctx) MB_REQUIRES(fctx) {
    (void)fctx;
    mb_fence_t *f = comp->fence;
    if (f == nullptr) {
        return;
    }
    comp->fence = nullptr;
    if (mb_fence_core_fail(&comp->core_comp, err, fence_now_ns())) {
        fence_notify_completed(f);
    }
    mb_fence_release(f);
}

void mb_fence_completer_cleanup(mb_fence_completer_t *MB_NONNULL comp) {
    if (comp->fence == nullptr) {
        return;
    }
    mb_fence_signal_ctx_t fctx = {};
    mb_fence_signal_enter(&fctx);
    mb_fence_fail(comp, MB_ECANCELED, &fctx);
    mb_fence_signal_leave(&fctx);
}

enum mb_fence_state mb_fence_get_state(mb_fence_t *MB_NONNULL f) {
    if (f->merge_a != nullptr && f->merge_b != nullptr) {
        enum mb_fence_state sa = mb_fence_get_state(f->merge_a);
        enum mb_fence_state sb = mb_fence_get_state(f->merge_b);
        if (sa == MB_FENCE_FAILED || sb == MB_FENCE_FAILED) {
            return MB_FENCE_FAILED;
        }
        if (sa == MB_FENCE_SIGNALLED && sb == MB_FENCE_SIGNALLED) {
            return MB_FENCE_SIGNALLED;
        }
        return MB_FENCE_PENDING;
    }
    return mb_fence_core_state(&f->core);
}

mb_errno_t mb_fence_get_error(mb_fence_t *MB_NONNULL f) {
    if (f->merge_a != nullptr && f->merge_b != nullptr) {
        mb_errno_t ea = mb_fence_get_error(f->merge_a);
        if (mb_is_err(ea)) {
            return ea;
        }
        return mb_fence_get_error(f->merge_b);
    }
    return mb_fence_core_error(&f->core);
}

uint64_t mb_fence_get_timestamp_ns(const mb_fence_t *MB_NONNULL f) {
    return atomic_load_explicit(&f->core.timestamp_ns, memory_order_acquire);
}

bool mb_fence_is_done(mb_fence_t *MB_NONNULL f) {
    return mb_fence_get_state(f) != MB_FENCE_PENDING;
}

mb_errno_t mb_fence_wait_ns(mb_fence_t *MB_NONNULL f, uint64_t timeout_ns,
                            mb_sleepable_t *MB_NONNULL ctx) MB_REQUIRES(ctx) {
    if (f->merge_a != nullptr && f->merge_b != nullptr) {
        mb_errno_t ea = mb_fence_wait_ns(f->merge_a, timeout_ns, ctx);
        if (mb_is_err(ea)) {
            return ea;
        }
        return mb_fence_wait_ns(f->merge_b, timeout_ns, ctx);
    }
    enum mb_fence_state st = mb_fence_core_state(&f->core);
    if (st == MB_FENCE_SIGNALLED) {
        return MB_OK;
    }
    if (st == MB_FENCE_FAILED) {
        mb_errno_t fe = mb_fence_core_error(&f->core);
        return mb_is_err(fe) ? fe : MB_EIO;
    }
    if (timeout_ns == 0ULL) {
        return MB_ETIMEDOUT;
    }
    uint64_t freq = arch_ticks_freq();
    uint64_t delta = 0ULL;
    if (freq > 0ULL) {
        uint64_t sec = timeout_ns / 1000000000ULL;
        uint64_t rem = timeout_ns % 1000000000ULL;
        delta = sec * freq + (rem * freq) / 1000000000ULL;
    } else {
        delta = timeout_ns / 1000ULL;
    }
    if (delta == 0ULL) {
        delta = 1ULL;
    }
    uint64_t deadline = arch_ticks_now() + delta;

    mb_spin_lock(&f->lock);
    while (mb_fence_core_state(&f->core) == MB_FENCE_PENDING) {
        if (arch_ticks_now() >= deadline) {
            mb_spin_unlock(&f->lock);
            return MB_ETIMEDOUT;
        }
        mb_wait_sleep(&f->lock, &f->waiters, deadline, ctx);
    }
    mb_spin_unlock(&f->lock);

    if (mb_fence_core_state(&f->core) == MB_FENCE_FAILED) {
        mb_errno_t fe = mb_fence_core_error(&f->core);
        return mb_is_err(fe) ? fe : MB_EIO;
    }
    return MB_OK;
}

mb_errno_t mb_fence_wait(mb_fence_t *MB_NONNULL f, uint64_t timeout_ms,
                         mb_sleepable_t *MB_NONNULL ctx) MB_REQUIRES(ctx) {
    uint64_t ns = 0ULL;
    if (ckd_mul(&ns, timeout_ms, 1000000ULL)) {
        ns = UINT64_MAX / 2ULL;
    }
    return mb_fence_wait_ns(f, ns, ctx);
}

/* ---------------- Wound/Wait Multi-Buffer Lock ---------------- */

void mb_ww_acquire_init(mb_ww_ctx_t *MB_NONNULL ctx) {
    uint64_t st = atomic_fetch_add_explicit(&g_ww_next_stamp, 1ULL, memory_order_relaxed);
    uint32_t tid = mb_current_thread()->tid;
    mb_ww_ctx_init(ctx, st, tid);
}

void mb_ww_mutex_init(mb_ww_mutex_t *MB_NONNULL lk) {
    mb_spin_init_rank(&lk->lock, MB_RANK_WW_MUTEX);
    mb_spin_lock(&lk->lock);
    mb_ww_lock_core_init(&lk->core);
    mb_wait_list_init(&lk->waiters);
    mb_spin_unlock(&lk->lock);
}

mb_errno_t mb_ww_mutex_lock(mb_ww_mutex_t *MB_NONNULL lk, mb_ww_ctx_t *MB_NONNULL ww_ctx,
                            mb_sleepable_t *MB_NONNULL sleep_ctx) MB_REQUIRES(sleep_ctx) {
    mb_spin_lock(&lk->lock);
    for (;;) {
        mb_errno_t err = mb_ww_lock_core_try(&lk->core, ww_ctx);
        if (err.code != MB_EBUSY.code) {
            mb_spin_unlock(&lk->lock);
            return err;
        }
        mb_wait_sleep(&lk->lock, &lk->waiters, 0ULL, sleep_ctx);
    }
}

void mb_ww_mutex_unlock(mb_ww_mutex_t *MB_NONNULL lk, mb_ww_ctx_t *MB_NONNULL ww_ctx) {
    mb_spin_lock(&lk->lock);
    mb_ww_lock_core_unlock(&lk->core, ww_ctx);
    mb_wait_wake_all(&lk->waiters);
    mb_spin_unlock(&lk->lock);
}
