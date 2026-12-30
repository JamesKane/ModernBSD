/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026, James R Kane */
/*
 * Layer 5 Single-Owner Packet Pool (mb_packet_t) with inline, external
 * counted, and unmapped storage plus lock-free allocation counters for
 * netstat -m (docs/lld/packets.md). Zero raw-boundary lines.
 */

#include <core/mem.h>
#include <mb/mem.h>
#include <services/netstack.h>
#include <stdatomic.h>

static mb_zone_t *MB_NULLABLE g_pkt_zone = nullptr;
static atomic_uint_least64_t g_pkt_allocs = 0ULL;
static atomic_uint_least64_t g_pkt_frees = 0ULL;
static atomic_uint_least64_t g_pkt_fails = 0ULL;
static atomic_uint_least64_t g_pkt_ext_allocs = 0ULL;

/* Lock-free pool of 18 KiB external buffers for fast 16 KiB loopback TCP segments. */
constexpr size_t PKT_BIG_SLOTS = 32U;
constexpr size_t PKT_BIG_CAP = 18432U;
static alignas(64) uint8_t g_pkt_big_bufs[PKT_BIG_SLOTS][PKT_BIG_CAP];
static mb_pkt_ext_t g_pkt_big_exts[PKT_BIG_SLOTS];
static atomic_uint_least32_t g_pkt_big_mask = 0U;

static void pkt_big_free(void *MB_NULLABLE ctx, uint8_t *MB_NONNULL base, size_t cap) {
    (void)base;
    (void)cap;
    uint32_t slot = (uint32_t)(uintptr_t)ctx;
    if (slot < PKT_BIG_SLOTS) {
        atomic_fetch_and_explicit(&g_pkt_big_mask, ~(1U << slot), memory_order_release);
    }
}

static void pkt_ensure_zone(void) {
    if (g_pkt_zone == nullptr) {
        g_pkt_zone = mb_zone_create("mb_packet", sizeof(mb_packet_t), alignof(mb_packet_t));
    }
}

mb_packet_t *MB_NULLABLE mb_pkt_alloc(size_t payload_hint) {
    pkt_ensure_zone();
    mb_packet_t *pkt = (mb_packet_t *)mb_zone_alloc(g_pkt_zone);
    if (pkt == nullptr) {
        atomic_fetch_add_explicit(&g_pkt_fails, 1ULL, memory_order_relaxed);
        return nullptr;
    }
    memset(pkt, 0, offsetof(mb_packet_t, inline_buf));
    if (payload_hint + MB_PKT_DEFAULT_HEADROOM <= MB_PKT_INLINE_CAP) {
        pkt->storage = MB_PKT_STOR_INLINE;
        pkt->head_off = MB_PKT_DEFAULT_HEADROOM;
        pkt->cap = (uint32_t)MB_PKT_INLINE_CAP;
        pkt->len = 0U;
    } else {
        size_t need = payload_hint + MB_PKT_DEFAULT_HEADROOM;
        mb_pkt_ext_t *ext = nullptr;
        if (need <= PKT_BIG_CAP) {
            uint32_t cur = atomic_load_explicit(&g_pkt_big_mask, memory_order_relaxed);
            while (cur != 0xffffffffU) {
                uint32_t slot = (uint32_t)__builtin_ctz(~cur);
                if (atomic_compare_exchange_weak_explicit(&g_pkt_big_mask, &cur,
                                                          cur | (1U << slot),
                                                          memory_order_acquire,
                                                          memory_order_relaxed)) {
                    ext = &g_pkt_big_exts[slot];
                    mb_ref_init(&ext->refs, 1U);
                    ext->base = g_pkt_big_bufs[slot];
                    ext->cap = PKT_BIG_CAP;
                    ext->free_fn = pkt_big_free;
                    ext->free_ctx = (void *)(uintptr_t)slot;
                    need = PKT_BIG_CAP;
                    break;
                }
            }
        }
        if (ext == nullptr) {
            ext = (mb_pkt_ext_t *)mb_kmalloc(sizeof(mb_pkt_ext_t), alignof(mb_pkt_ext_t));
            uint8_t *buf = (uint8_t *)mb_kmalloc(need, 64U);
            if (ext == nullptr || buf == nullptr) {
                if (ext != nullptr) {
                    mb_kfree(ext, sizeof(mb_pkt_ext_t), alignof(mb_pkt_ext_t));
                }
                if (buf != nullptr) {
                    mb_kfree(buf, need, 64U);
                }
                mb_zone_free(g_pkt_zone, pkt);
                atomic_fetch_add_explicit(&g_pkt_fails, 1ULL, memory_order_relaxed);
                return nullptr;
            }
            memset(ext, 0, sizeof(*ext));
            mb_ref_init(&ext->refs, 1U);
            ext->base = buf;
            ext->cap = need;
        }
        pkt->storage = MB_PKT_STOR_EXTERNAL;
        pkt->ext = ext;
        pkt->head_off = MB_PKT_DEFAULT_HEADROOM;
        pkt->cap = (uint32_t)need;
        pkt->len = 0U;
        atomic_fetch_add_explicit(&g_pkt_ext_allocs, 1ULL, memory_order_relaxed);
    }
    atomic_fetch_add_explicit(&g_pkt_allocs, 1ULL, memory_order_relaxed);
    return pkt;
}

mb_packet_t *MB_NULLABLE mb_pkt_alloc_copy(const void *MB_NONNULL data, size_t len) {
    mb_packet_t *pkt = mb_pkt_alloc(len);
    if (pkt == nullptr) {
        return nullptr;
    }
    if (!mb_pkt_append(pkt, data, len)) {
        mb_pkt_free(MB_TAKE(pkt));
        return nullptr;
    }
    return pkt;
}

mb_packet_t *MB_NULLABLE mb_pkt_clone(const mb_packet_t *MB_NONNULL src) {
    mb_packet_t *dst = mb_pkt_alloc_copy(mb_pkt_cdata(src), src->len);
    if (dst == nullptr) {
        return nullptr;
    }
    dst->flags = src->flags;
    dst->rx_ifindex = src->rx_ifindex;
    dst->rss_hash = src->rss_hash;
    dst->vlan_tci = src->vlan_tci;
    return dst;
}

void mb_pkt_free(mb_packet_t *MB_NULLABLE pkt) {
    if (pkt == nullptr) {
        return;
    }
    if (pkt->storage == MB_PKT_STOR_EXTERNAL && pkt->ext != nullptr) {
        mb_pkt_ext_t *ext = pkt->ext;
        pkt->ext = nullptr;
        if (mb_ref_release(&ext->refs)) {
            if (ext->free_fn != nullptr) {
                ext->free_fn(ext->free_ctx, ext->base, ext->cap);
            } else {
                mb_kfree(ext->base, ext->cap, 64U);
                mb_kfree(ext, sizeof(mb_pkt_ext_t), alignof(mb_pkt_ext_t));
            }
        }
    }
    atomic_fetch_add_explicit(&g_pkt_frees, 1ULL, memory_order_relaxed);
    mb_zone_free(g_pkt_zone, pkt);
}

static uint8_t *MB_NONNULL pkt_base(mb_packet_t *MB_NONNULL pkt) {
    if (pkt->storage == MB_PKT_STOR_EXTERNAL && pkt->ext != nullptr) {
        return pkt->ext->base;
    }
    return pkt->inline_buf;
}

static const uint8_t *MB_NONNULL pkt_cbase(const mb_packet_t *MB_NONNULL pkt) {
    if (pkt->storage == MB_PKT_STOR_EXTERNAL && pkt->ext != nullptr) {
        return pkt->ext->base;
    }
    return pkt->inline_buf;
}

uint8_t *MB_NONNULL mb_pkt_data(mb_packet_t *MB_NONNULL pkt) {
    return pkt_base(pkt) + pkt->head_off;
}

const uint8_t *MB_NONNULL mb_pkt_cdata(const mb_packet_t *MB_NONNULL pkt) {
    return pkt_cbase(pkt) + pkt->head_off;
}

mb_span_t mb_pkt_span(const mb_packet_t *MB_NONNULL pkt) {
    return (mb_span_t){ .ptr = mb_pkt_cdata(pkt), .len = pkt->len };
}

uint8_t *MB_NULLABLE mb_pkt_prepend(mb_packet_t *MB_NONNULL pkt, size_t n) {
    if (n > pkt->head_off) {
        return nullptr;
    }
    pkt->head_off = (uint16_t)(pkt->head_off - n);
    pkt->len += (uint32_t)n;
    return mb_pkt_data(pkt);
}

bool mb_pkt_pull(mb_packet_t *MB_NONNULL pkt, size_t n) {
    if (n > pkt->len) {
        return false;
    }
    pkt->head_off = (uint16_t)(pkt->head_off + n);
    pkt->len -= (uint32_t)n;
    return true;
}

bool mb_pkt_append(mb_packet_t *MB_NONNULL pkt, const void *MB_NONNULL src, size_t n) {
    if ((size_t)pkt->head_off + (size_t)pkt->len + n > (size_t)pkt->cap) {
        return false;
    }
    if (n > 0U) {
        memcpy(pkt_base(pkt) + pkt->head_off + pkt->len, src, n);
        pkt->len += (uint32_t)n;
    }
    return true;
}

void mb_pkt_get_stats(mb_pkt_stats_t *MB_NONNULL out) {
    uint64_t a = atomic_load_explicit(&g_pkt_allocs, memory_order_relaxed);
    uint64_t f = atomic_load_explicit(&g_pkt_frees, memory_order_relaxed);
    out->allocs = a;
    out->frees = f;
    out->in_use = (a >= f) ? (a - f) : 0ULL;
    out->failures = atomic_load_explicit(&g_pkt_fails, memory_order_relaxed);
    out->ext_allocs = atomic_load_explicit(&g_pkt_ext_allocs, memory_order_relaxed);
}
