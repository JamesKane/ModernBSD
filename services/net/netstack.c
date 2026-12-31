/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026, James R Kane */
/*
 * Layer 5 Instance-Based Network Stack (mb_netstack_t):
 *   - Explicit mb_netstack_t instance (zero global network tables)
 *   - Interfaces (lo0 + zero-raw vtnet0 via mb_nic_dev_t)
 *   - Epoch-protected IPv4 & IPv6 LPM routing tables (mb_kern_epoch_*)
 *   - ARP & NDP neighbour caches with pending TX queues
 *   - Ethernet, IPv4, IPv6, ICMPv4, ICMPv6 (Echo, RS/RA SLAAC, NS/NA)
 *   - Dedicated 10ms kernel timer thread for TCP & NDP RS retries
 * (docs/lld/interfaces-and-routes.md, docs/lld/packets.md).
 * Zero raw-boundary lines.
 */

#include <arch/platform.h>
#include <core/epoch.h>
#include <core/mem.h>
#include <mb/c23.h>
#include <mb/log.h>
#include <mb/mem.h>
#include <services/netstack.h>
#include <stdatomic.h>

/* FreeBSD interface & route flags (numeric constants matching sys/net/if.h & route.h). */
constexpr uint32_t NET_IFF_UP = 0x0001U;
constexpr uint32_t NET_IFF_BROADCAST = 0x0002U;
constexpr uint32_t NET_IFF_LOOPBACK = 0x0008U;
constexpr uint32_t NET_IFF_RUNNING = 0x0040U;
constexpr uint32_t NET_IFF_SIMPLEX = 0x0800U;
constexpr uint32_t NET_IFF_MULTICAST = 0x8000U;

constexpr uint32_t NET_RTF_UP = 0x0001U;
constexpr uint32_t NET_RTF_GATEWAY = 0x0002U;
constexpr uint32_t NET_RTF_HOST = 0x0004U;

static inline uint32_t net_bswap32(uint32_t v) {
    return ((v & 0x000000ffU) << 24) | ((v & 0x0000ff00U) << 8) | ((v & 0x00ff0000U) >> 8) |
           ((v & 0xff000000U) >> 24);
}

typedef struct {
    mb_epoch_node_t rcu;
    size_t n4;
    mb_route4_entry_t r4[MB_NET_MAX_ROUTES];
    size_t n6;
    mb_route6_entry_t r6[MB_NET_MAX_ROUTES];
} net_route_snap_t;

typedef struct {
    bool active;
    uint32_t ip; /* network byte order */
    uint8_t mac[6];
    uint32_t ifindex;
    bool reachable;
    uint64_t last_req_ms;
    mb_packet_t *MB_NULLABLE pending;
} net_neigh4_t;

typedef struct {
    bool active;
    uint8_t ip[16];
    uint8_t mac[6];
    uint32_t ifindex;
    bool reachable;
    uint64_t last_req_ms;
    mb_packet_t *MB_NULLABLE pending;
} net_neigh6_t;

typedef struct {
    mb_netstack_t *MB_NULLABLE ns;
    uint32_t ifindex;
} net_nic_cb_ctx_t;

typedef struct net_epair {
    mb_refcount_t refs;
    mb_spinlock_t lock; /* leaf lock, MB_RANK_NET_NIC (35) */
    bool alive;
    uint32_t unit;
    mb_netstack_t *MB_NULLABLE end_ns[2];
    uint32_t end_ifindex[2];
} net_epair_t;

typedef struct {
    bool active;
    mb_iface_info_t info;
    mb_nic_dev_t *MB_NULLABLE nic;
    net_nic_cb_ctx_t cb_ctx;
    mb_netstack_t *MB_NULLABLE home_ns;
    net_epair_t *MB_NULLABLE epair;
    uint8_t epair_side; /* 0 = epairNa, 1 = epairNb */
    uint8_t rs_sent;
    bool ra_received;
    uint64_t next_rs_ms;
} net_iface_t;

constexpr size_t NET_LO_Q_CAP = 256U;
constexpr size_t NET_VETH_Q_CAP = 128U;
constexpr size_t NET_MAX_VNETS = 32U;

typedef struct {
    mb_packet_t *MB_NULLABLE pkt;
    bool is_v6;
} net_lo_item_t;

typedef struct {
    mb_packet_t *MB_NULLABLE pkt;
    uint32_t rx_ifindex;
} net_veth_item_t;

struct mb_netstack {
    mb_refcount_t refs;
    uint32_t vnet_id;
    bool is_default;
    bool initialized;
    bool timer_started;
    atomic_bool dying;
    atomic_uint_least16_t ip4_id;

    mb_spinlock_t stack_lock; /* MB_RANK_NET_STACK (31) */
    net_iface_t ifaces[MB_NET_MAX_IFACES] MB_GUARDED_BY(stack_lock);
    char default_tcp_cc[16] MB_GUARDED_BY(stack_lock);

    mb_spinlock_t route_lock; /* MB_RANK_NET_ROUTE (32) */
    _Atomic(net_route_snap_t *MB_NULLABLE) route_snap;

    mb_spinlock_t neigh_lock; /* MB_RANK_NET_NEIGH (33) */
    net_neigh4_t neigh4[MB_NET_MAX_NEIGH] MB_GUARDED_BY(neigh_lock);
    net_neigh6_t neigh6[MB_NET_MAX_NEIGH] MB_GUARDED_BY(neigh_lock);

    mb_spinlock_t lo_lock; /* MB_RANK_NET_NIC (35) */
    net_lo_item_t lo_q[NET_LO_Q_CAP] MB_GUARDED_BY(lo_lock);
    size_t lo_head MB_GUARDED_BY(lo_lock);
    size_t lo_tail MB_GUARDED_BY(lo_lock);
    size_t lo_count MB_GUARDED_BY(lo_lock);
    bool lo_draining MB_GUARDED_BY(lo_lock);

    net_veth_item_t veth_q[NET_VETH_Q_CAP] MB_GUARDED_BY(lo_lock);
    size_t veth_head MB_GUARDED_BY(lo_lock);
    size_t veth_tail MB_GUARDED_BY(lo_lock);
    size_t veth_count MB_GUARDED_BY(lo_lock);
    bool veth_draining MB_GUARDED_BY(lo_lock);
};

static mb_netstack_t g_netstack0;
static mb_spinlock_t g_vnet_lock = MB_SPINLOCK_INIT_RANK(MB_RANK_POWER);
static mb_netstack_t *MB_NULLABLE g_vnets[NET_MAX_VNETS] MB_GUARDED_BY(g_vnet_lock);
static uint32_t g_next_vnet_id MB_GUARDED_BY(g_vnet_lock) = 1U;
static atomic_uint_least32_t g_next_epair_unit = 0U;

static void net_rx_from_nic(void *MB_NULLABLE ctx, const uint8_t *MB_NONNULL frame, size_t len);

static void net_epair_retain(net_epair_t *MB_NONNULL ep) {
    mb_ref_acquire(&ep->refs);
}

static void net_epair_release(net_epair_t *MB_NONNULL ep) {
    if (!mb_ref_release(&ep->refs)) {
        return;
    }
    mb_kfree(ep, sizeof(net_epair_t), alignof(net_epair_t));
}

static void net_drain_veth(mb_netstack_t *MB_NONNULL ns) MB_REQUIRES(!&ns->lo_lock) {
    for (;;) {
        net_veth_item_t item = {};
        mb_spin_lock(&ns->lo_lock);
        if (ns->veth_count == 0U) {
            ns->veth_draining = false;
            mb_spin_unlock(&ns->lo_lock);
            return;
        }
        item = ns->veth_q[ns->veth_head];
        ns->veth_q[ns->veth_head] = (net_veth_item_t){};
        ns->veth_head = (ns->veth_head + 1U) % NET_VETH_Q_CAP;
        ns->veth_count--;
        mb_spin_unlock(&ns->lo_lock);

        if (item.pkt != nullptr) {
            net_nic_cb_ctx_t tmp_ctx = { .ns = ns, .ifindex = item.rx_ifindex };
            net_rx_from_nic(&tmp_ctx, mb_pkt_cdata(item.pkt), item.pkt->len);
            mb_pkt_free(item.pkt);
        }
    }
}

static void net_enqueue_veth(mb_netstack_t *MB_NONNULL peer_ns, uint32_t peer_ifindex,
                             const uint8_t *MB_NONNULL frame, size_t len)
    MB_REQUIRES(!&peer_ns->lo_lock) {
    if (atomic_load_explicit(&peer_ns->dying, memory_order_acquire)) {
        return;
    }
    mb_packet_t *pkt = mb_pkt_alloc_copy(frame, len);
    if (pkt == nullptr) {
        return;
    }
    bool start_drain = false;
    mb_spin_lock(&peer_ns->lo_lock);
    if (peer_ns->veth_count < NET_VETH_Q_CAP) {
        peer_ns->veth_q[peer_ns->veth_tail] = (net_veth_item_t){
            .pkt = pkt,
            .rx_ifindex = peer_ifindex,
        };
        peer_ns->veth_tail = (peer_ns->veth_tail + 1U) % NET_VETH_Q_CAP;
        peer_ns->veth_count++;
        if (!peer_ns->veth_draining) {
            peer_ns->veth_draining = true;
            start_drain = true;
        }
        pkt = nullptr;
    }
    mb_spin_unlock(&peer_ns->lo_lock);
    if (pkt != nullptr) {
        mb_pkt_free(pkt);
    }
    if (start_drain) {
        net_drain_veth(peer_ns);
    }
}

/* ---------------- Time Helpers ---------------- */

uint64_t mb_net_now_us(void) {
    uint64_t f = arch_ticks_freq();
    if (f == 0ULL) {
        return 0ULL;
    }
    uint64_t t = arch_ticks_now();
    uint64_t sec = t / f;
    uint64_t rem = t % f;
    return sec * 1000000ULL + (rem * 1000000ULL) / f;
}

uint64_t mb_net_now_ms(void) {
    return mb_net_now_us() / 1000ULL;
}

/* ---------------- Address & Prefix Utilities ---------------- */

static uint32_t mask4_prefix_len(uint32_t mask_be) {
    uint32_t h = net_bswap32(mask_be);
    uint32_t bits = 0U;
    for (int i = 31; i >= 0; i--) {
        if ((h & (1U << i)) != 0U) {
            bits++;
        } else {
            break;
        }
    }
    return bits;
}

static bool ipv6_is_zero(const uint8_t a[static 16]) {
    for (size_t i = 0U; i < 16U; i++) {
        if (a[i] != 0U) {
            return false;
        }
    }
    return true;
}

static bool ipv6_is_loopback(const uint8_t a[static 16]) {
    for (size_t i = 0U; i < 15U; i++) {
        if (a[i] != 0U) {
            return false;
        }
    }
    return a[15] == 1U;
}

static bool ipv6_is_multicast(const uint8_t a[static 16]) {
    return a[0] == 0xffU;
}

static bool ipv6_is_link_local(const uint8_t a[static 16]) {
    return a[0] == 0xfeU && (a[1] & 0xc0U) == 0x80U;
}

static bool ipv6_prefix_match(const uint8_t a[static 16], const uint8_t b[static 16],
                              uint8_t prefix_len) {
    if (prefix_len > 128U) {
        prefix_len = 128U;
    }
    size_t full_bytes = prefix_len / 8U;
    uint8_t rem_bits = (uint8_t)(prefix_len % 8U);
    if (full_bytes > 0U && memcmp(a, b, full_bytes) != 0) {
        return false;
    }
    if (rem_bits > 0U) {
        uint8_t mask = (uint8_t)(0xffU << (8U - rem_bits));
        if ((a[full_bytes] & mask) != (b[full_bytes] & mask)) {
            return false;
        }
    }
    return true;
}

static void ipv6_mask_prefix(uint8_t dst[static 16], const uint8_t src[static 16],
                             uint8_t prefix_len) {
    memset(dst, 0, 16U);
    if (prefix_len > 128U) {
        prefix_len = 128U;
    }
    size_t full_bytes = prefix_len / 8U;
    uint8_t rem_bits = (uint8_t)(prefix_len % 8U);
    if (full_bytes > 0U) {
        memcpy(dst, src, full_bytes);
    }
    if (rem_bits > 0U && full_bytes < 16U) {
        uint8_t mask = (uint8_t)(0xffU << (8U - rem_bits));
        dst[full_bytes] = (uint8_t)(src[full_bytes] & mask);
    }
}

static void make_eui64_addr(uint8_t out[static 16], const uint8_t prefix[static 8],
                            const uint8_t mac[static 6]) {
    memcpy(out, prefix, 8U);
    out[8] = (uint8_t)(mac[0] ^ 0x02U);
    out[9] = mac[1];
    out[10] = mac[2];
    out[11] = 0xffU;
    out[12] = 0xfeU;
    out[13] = mac[3];
    out[14] = mac[4];
    out[15] = mac[5];
}

/* ---------------- Epoch-Protected Route Table ---------------- */

static void route_snap_free_cb(mb_epoch_node_t *MB_NONNULL node) {
    net_route_snap_t *s = MB_CONTAINER_OF(node, net_route_snap_t, rcu);
    mb_kfree(s, sizeof(*s), alignof(net_route_snap_t));
}

static net_route_snap_t *MB_NULLABLE route_snap_alloc_copy(const net_route_snap_t *MB_NULLABLE cur) {
    net_route_snap_t *n = (net_route_snap_t *)mb_kmalloc(sizeof(*n), alignof(net_route_snap_t));
    if (n == nullptr) {
        return nullptr;
    }
    if (cur != nullptr) {
        *n = *cur;
    } else {
        memset(n, 0, sizeof(*n));
    }
    memset(&n->rcu, 0, sizeof(n->rcu));
    return n;
}

mb_errno_t mb_net_route4_add(mb_netstack_t *MB_NONNULL ns, uint32_t dst, uint32_t mask, uint32_t gw,
                             uint32_t ifindex, uint32_t flags) MB_REQUIRES(!&ns->route_lock) {
    uint32_t net_dst = dst & mask;
    mb_spin_lock(&ns->route_lock);
    net_route_snap_t *old = atomic_load_explicit(&ns->route_snap, memory_order_relaxed);
    net_route_snap_t *next = route_snap_alloc_copy(old);
    if (next == nullptr) {
        mb_spin_unlock(&ns->route_lock);
        return MB_ENOMEM;
    }

    size_t slot = next->n4;
    for (size_t i = 0U; i < next->n4; i++) {
        if (next->r4[i].dst == net_dst && next->r4[i].mask == mask) {
            slot = i;
            break;
        }
    }
    if (slot >= MB_NET_MAX_ROUTES) {
        mb_spin_unlock(&ns->route_lock);
        mb_kfree(next, sizeof(*next), alignof(net_route_snap_t));
        return MB_ENOSPC;
    }
    next->r4[slot] = (mb_route4_entry_t){
        .dst = net_dst,
        .mask = mask,
        .gateway = gw,
        .ifindex = ifindex,
        .flags = flags | NET_RTF_UP,
    };
    if (slot == next->n4) {
        next->n4++;
    }
    net_route_snap_t *prev = atomic_exchange_explicit(&ns->route_snap, next, memory_order_acq_rel);
    mb_spin_unlock(&ns->route_lock);

    if (prev != nullptr) {
        mb_kern_epoch_retire(&prev->rcu, route_snap_free_cb);
    }
    return MB_OK;
}

mb_errno_t mb_net_route4_del(mb_netstack_t *MB_NONNULL ns, uint32_t dst, uint32_t mask)
    MB_REQUIRES(!&ns->route_lock) {
    uint32_t net_dst = dst & mask;
    mb_spin_lock(&ns->route_lock);
    net_route_snap_t *old = atomic_load_explicit(&ns->route_snap, memory_order_relaxed);
    if (old == nullptr) {
        mb_spin_unlock(&ns->route_lock);
        return MB_ENOENT;
    }
    size_t found = old->n4;
    for (size_t i = 0U; i < old->n4; i++) {
        if (old->r4[i].dst == net_dst && old->r4[i].mask == mask) {
            found = i;
            break;
        }
    }
    if (found == old->n4) {
        mb_spin_unlock(&ns->route_lock);
        return MB_ENOENT;
    }
    net_route_snap_t *next = route_snap_alloc_copy(old);
    if (next == nullptr) {
        mb_spin_unlock(&ns->route_lock);
        return MB_ENOMEM;
    }
    for (size_t i = found; i + 1U < next->n4; i++) {
        next->r4[i] = next->r4[i + 1U];
    }
    next->n4--;
    net_route_snap_t *prev = atomic_exchange_explicit(&ns->route_snap, next, memory_order_acq_rel);
    mb_spin_unlock(&ns->route_lock);

    if (prev != nullptr) {
        mb_kern_epoch_retire(&prev->rcu, route_snap_free_cb);
    }
    return MB_OK;
}

static bool net_iface_pick_src4(mb_netstack_t *MB_NONNULL ns, uint32_t ifindex,
                                uint32_t *MB_NONNULL out_src) MB_REQUIRES(!&ns->stack_lock) {
    mb_spin_lock(&ns->stack_lock);
    for (size_t i = 0U; i < MB_NET_MAX_IFACES; i++) {
        if (ns->ifaces[i].active && ns->ifaces[i].info.index == ifindex &&
            ns->ifaces[i].info.n_addr4 > 0U) {
            *out_src = ns->ifaces[i].info.addr4[0].addr;
            mb_spin_unlock(&ns->stack_lock);
            return true;
        }
    }
    mb_spin_unlock(&ns->stack_lock);
    return false;
}

static bool net_iface_pick_src6(mb_netstack_t *MB_NONNULL ns, uint32_t ifindex,
                                const uint8_t dst[static 16], uint8_t out_src[static 16])
    MB_REQUIRES(!&ns->stack_lock) {
    bool dst_ll = ipv6_is_link_local(dst) || (dst[0] == 0xffU && (dst[1] & 0x0fU) == 0x02U);
    mb_spin_lock(&ns->stack_lock);
    for (size_t i = 0U; i < MB_NET_MAX_IFACES; i++) {
        if (!ns->ifaces[i].active || ns->ifaces[i].info.index != ifindex ||
            ns->ifaces[i].info.n_addr6 == 0U) {
            continue;
        }
        for (size_t a = 0U; a < ns->ifaces[i].info.n_addr6; a++) {
            bool is_ll = ipv6_is_link_local(ns->ifaces[i].info.addr6[a].addr);
            if (is_ll == dst_ll) {
                memcpy(out_src, ns->ifaces[i].info.addr6[a].addr, 16U);
                mb_spin_unlock(&ns->stack_lock);
                return true;
            }
        }
        memcpy(out_src, ns->ifaces[i].info.addr6[0].addr, 16U);
        mb_spin_unlock(&ns->stack_lock);
        return true;
    }
    mb_spin_unlock(&ns->stack_lock);
    return false;
}

bool mb_net_route4_lookup(mb_netstack_t *MB_NONNULL ns, uint32_t dst,
                          mb_route4_entry_t *MB_NONNULL out, uint32_t *MB_NULLABLE out_src_ip) {
    mb_kern_epoch_enter();
    const net_route_snap_t *s = atomic_load_explicit(&ns->route_snap, memory_order_acquire);
    bool found = false;
    int best_plen = -1;
    mb_route4_entry_t best = {};
    if (s != nullptr) {
        for (size_t i = 0U; i < s->n4; i++) {
            const mb_route4_entry_t *e = &s->r4[i];
            if ((dst & e->mask) == e->dst) {
                int plen = (int)mask4_prefix_len(e->mask);
                if (plen > best_plen) {
                    best_plen = plen;
                    best = *e;
                    found = true;
                }
            }
        }
    }
    mb_kern_epoch_exit();

    if (!found) {
        return false;
    }
    *out = best;
    if (out_src_ip != nullptr) {
        uint32_t src = 0U;
        if (net_iface_pick_src4(ns, best.ifindex, &src)) {
            *out_src_ip = src;
        } else {
            *out_src_ip = 0U;
        }
    }
    return true;
}

size_t mb_net_route4_list(mb_netstack_t *MB_NONNULL ns, mb_route4_entry_t *MB_NONNULL out,
                          size_t max_out) {
    mb_kern_epoch_enter();
    const net_route_snap_t *s = atomic_load_explicit(&ns->route_snap, memory_order_acquire);
    size_t n = 0U;
    if (s != nullptr) {
        n = (s->n4 < max_out) ? s->n4 : max_out;
        if (n > 0U) {
            memcpy(out, s->r4, n * sizeof(mb_route4_entry_t));
        }
    }
    mb_kern_epoch_exit();
    return n;
}

mb_errno_t mb_net_route6_add(mb_netstack_t *MB_NONNULL ns, const uint8_t dst[MB_NONNULL static 16],
                             uint8_t prefix_len, const uint8_t *MB_NULLABLE gw, uint32_t ifindex,
                             uint32_t flags) MB_REQUIRES(!&ns->route_lock) {
    uint8_t masked[16];
    ipv6_mask_prefix(masked, dst, prefix_len);

    mb_spin_lock(&ns->route_lock);
    net_route_snap_t *old = atomic_load_explicit(&ns->route_snap, memory_order_relaxed);
    net_route_snap_t *next = route_snap_alloc_copy(old);
    if (next == nullptr) {
        mb_spin_unlock(&ns->route_lock);
        return MB_ENOMEM;
    }

    size_t slot = next->n6;
    for (size_t i = 0U; i < next->n6; i++) {
        if (next->r6[i].prefix_len == prefix_len && memcmp(next->r6[i].dst, masked, 16U) == 0 &&
            next->r6[i].ifindex == ifindex) {
            slot = i;
            break;
        }
    }
    if (slot >= MB_NET_MAX_ROUTES) {
        mb_spin_unlock(&ns->route_lock);
        mb_kfree(next, sizeof(*next), alignof(net_route_snap_t));
        return MB_ENOSPC;
    }
    memset(&next->r6[slot], 0, sizeof(next->r6[slot]));
    memcpy(next->r6[slot].dst, masked, 16U);
    next->r6[slot].prefix_len = prefix_len;
    if (gw != nullptr && !ipv6_is_zero(gw)) {
        memcpy(next->r6[slot].gateway, gw, 16U);
        next->r6[slot].has_gateway = true;
    }
    next->r6[slot].ifindex = ifindex;
    next->r6[slot].flags = flags | NET_RTF_UP;
    if (slot == next->n6) {
        next->n6++;
    }
    net_route_snap_t *prev = atomic_exchange_explicit(&ns->route_snap, next, memory_order_acq_rel);
    mb_spin_unlock(&ns->route_lock);

    if (prev != nullptr) {
        mb_kern_epoch_retire(&prev->rcu, route_snap_free_cb);
    }
    return MB_OK;
}

mb_errno_t mb_net_route6_del(mb_netstack_t *MB_NONNULL ns, const uint8_t dst[MB_NONNULL static 16],
                             uint8_t prefix_len) MB_REQUIRES(!&ns->route_lock) {
    uint8_t masked[16];
    ipv6_mask_prefix(masked, dst, prefix_len);

    mb_spin_lock(&ns->route_lock);
    net_route_snap_t *old = atomic_load_explicit(&ns->route_snap, memory_order_relaxed);
    if (old == nullptr) {
        mb_spin_unlock(&ns->route_lock);
        return MB_ENOENT;
    }
    size_t found = old->n6;
    for (size_t i = 0U; i < old->n6; i++) {
        if (old->r6[i].prefix_len == prefix_len && memcmp(old->r6[i].dst, masked, 16U) == 0) {
            found = i;
            break;
        }
    }
    if (found == old->n6) {
        mb_spin_unlock(&ns->route_lock);
        return MB_ENOENT;
    }
    net_route_snap_t *next = route_snap_alloc_copy(old);
    if (next == nullptr) {
        mb_spin_unlock(&ns->route_lock);
        return MB_ENOMEM;
    }
    for (size_t i = found; i + 1U < next->n6; i++) {
        next->r6[i] = next->r6[i + 1U];
    }
    next->n6--;
    net_route_snap_t *prev = atomic_exchange_explicit(&ns->route_snap, next, memory_order_acq_rel);
    mb_spin_unlock(&ns->route_lock);

    if (prev != nullptr) {
        mb_kern_epoch_retire(&prev->rcu, route_snap_free_cb);
    }
    return MB_OK;
}

bool mb_net_route6_lookup(mb_netstack_t *MB_NONNULL ns, const uint8_t dst[MB_NONNULL static 16],
                          mb_route6_entry_t *MB_NONNULL out, uint8_t *MB_NULLABLE out_src_ip) {
    mb_kern_epoch_enter();
    const net_route_snap_t *s = atomic_load_explicit(&ns->route_snap, memory_order_acquire);
    bool found = false;
    int best_plen = -1;
    mb_route6_entry_t best = {};
    if (s != nullptr) {
        for (size_t i = 0U; i < s->n6; i++) {
            const mb_route6_entry_t *e = &s->r6[i];
            if (ipv6_prefix_match(dst, e->dst, e->prefix_len)) {
                int plen = (int)e->prefix_len;
                if (plen > best_plen || (plen == best_plen && e->ifindex > best.ifindex)) {
                    best_plen = plen;
                    best = *e;
                    found = true;
                }
            }
        }
    }
    mb_kern_epoch_exit();

    if (!found) {
        return false;
    }
    *out = best;
    if (out_src_ip != nullptr) {
        if (!net_iface_pick_src6(ns, best.ifindex, dst, out_src_ip)) {
            memset(out_src_ip, 0, 16U);
        }
    }
    return true;
}

size_t mb_net_route6_list(mb_netstack_t *MB_NONNULL ns, mb_route6_entry_t *MB_NONNULL out,
                          size_t max_out) {
    mb_kern_epoch_enter();
    const net_route_snap_t *s = atomic_load_explicit(&ns->route_snap, memory_order_acquire);
    size_t n = 0U;
    if (s != nullptr) {
        n = (s->n6 < max_out) ? s->n6 : max_out;
        if (n > 0U) {
            memcpy(out, s->r6, n * sizeof(mb_route6_entry_t));
        }
    }
    mb_kern_epoch_exit();
    return n;
}

/* ---------------- Interface Queries & Configuration ---------------- */

size_t mb_net_list_ifaces(mb_netstack_t *MB_NONNULL ns, mb_iface_info_t *MB_NONNULL out,
                          size_t max_out) MB_REQUIRES(!&ns->stack_lock) {
    mb_spin_lock(&ns->stack_lock);
    size_t n = 0U;
    for (size_t i = 0U; i < MB_NET_MAX_IFACES && n < max_out; i++) {
        if (ns->ifaces[i].active) {
            out[n++] = ns->ifaces[i].info;
        }
    }
    mb_spin_unlock(&ns->stack_lock);
    return n;
}

bool mb_net_get_iface_by_name(mb_netstack_t *MB_NONNULL ns, const char *MB_NONNULL name,
                              mb_iface_info_t *MB_NONNULL out) MB_REQUIRES(!&ns->stack_lock) {
    mb_spin_lock(&ns->stack_lock);
    for (size_t i = 0U; i < MB_NET_MAX_IFACES; i++) {
        if (ns->ifaces[i].active && strcmp(ns->ifaces[i].info.name, name) == 0) {
            *out = ns->ifaces[i].info;
            mb_spin_unlock(&ns->stack_lock);
            return true;
        }
    }
    mb_spin_unlock(&ns->stack_lock);
    return false;
}

bool mb_net_get_iface_by_index(mb_netstack_t *MB_NONNULL ns, uint32_t ifindex,
                               mb_iface_info_t *MB_NONNULL out) MB_REQUIRES(!&ns->stack_lock) {
    mb_spin_lock(&ns->stack_lock);
    for (size_t i = 0U; i < MB_NET_MAX_IFACES; i++) {
        if (ns->ifaces[i].active && ns->ifaces[i].info.index == ifindex) {
            *out = ns->ifaces[i].info;
            mb_spin_unlock(&ns->stack_lock);
            return true;
        }
    }
    mb_spin_unlock(&ns->stack_lock);
    return false;
}

mb_errno_t mb_net_iface_set_flags(mb_netstack_t *MB_NONNULL ns, const char *MB_NONNULL name,
                                  uint32_t flags) MB_REQUIRES(!&ns->stack_lock) {
    mb_spin_lock(&ns->stack_lock);
    for (size_t i = 0U; i < MB_NET_MAX_IFACES; i++) {
        if (ns->ifaces[i].active && strcmp(ns->ifaces[i].info.name, name) == 0) {
            uint32_t keep = ns->ifaces[i].info.flags &
                            (NET_IFF_LOOPBACK | NET_IFF_BROADCAST | NET_IFF_SIMPLEX |
                             NET_IFF_MULTICAST | NET_IFF_RUNNING);
            ns->ifaces[i].info.flags = flags | keep;
            mb_spin_unlock(&ns->stack_lock);
            return MB_OK;
        }
    }
    mb_spin_unlock(&ns->stack_lock);
    return MB_ENXIO;
}

mb_errno_t mb_net_iface_set_mtu(mb_netstack_t *MB_NONNULL ns, const char *MB_NONNULL name,
                                uint32_t mtu) MB_REQUIRES(!&ns->stack_lock) {
    if (mtu < 68U || mtu > 65535U) {
        return MB_EINVAL;
    }
    mb_spin_lock(&ns->stack_lock);
    for (size_t i = 0U; i < MB_NET_MAX_IFACES; i++) {
        if (ns->ifaces[i].active && strcmp(ns->ifaces[i].info.name, name) == 0) {
            ns->ifaces[i].info.mtu = mtu;
            mb_spin_unlock(&ns->stack_lock);
            return MB_OK;
        }
    }
    mb_spin_unlock(&ns->stack_lock);
    return MB_ENXIO;
}

mb_errno_t mb_net_iface_add_addr4(mb_netstack_t *MB_NONNULL ns, const char *MB_NONNULL name,
                                  uint32_t addr, uint32_t mask, uint32_t bcast)
    MB_REQUIRES(!&ns->stack_lock) {
    if (mask == 0U) {
        mask = 0x00ffffffU;
    }
    if (bcast == 0U) {
        bcast = (addr & mask) | ~mask;
    }
    uint32_t ifindex = 0U;
    mb_spin_lock(&ns->stack_lock);
    for (size_t i = 0U; i < MB_NET_MAX_IFACES; i++) {
        if (!ns->ifaces[i].active || strcmp(ns->ifaces[i].info.name, name) != 0) {
            continue;
        }
        mb_iface_info_t *inf = &ns->ifaces[i].info;
        ifindex = inf->index;
        size_t slot = inf->n_addr4;
        for (size_t a = 0U; a < inf->n_addr4; a++) {
            if (inf->addr4[a].addr == addr) {
                slot = a;
                break;
            }
        }
        if (slot >= MB_NET_MAX_ADDRS) {
            slot = 0U;
        }
        inf->addr4[slot] = (mb_ifaddr4_t){ .addr = addr, .mask = mask, .broadcast = bcast };
        if (slot == inf->n_addr4 && inf->n_addr4 < MB_NET_MAX_ADDRS) {
            inf->n_addr4++;
        }
        inf->flags |= NET_IFF_UP;
        break;
    }
    mb_spin_unlock(&ns->stack_lock);

    if (ifindex == 0U) {
        return MB_ENXIO;
    }
    (void)mb_net_route4_add(ns, addr & mask, mask, 0U, ifindex, NET_RTF_UP);
    return MB_OK;
}

mb_errno_t mb_net_iface_del_addr4(mb_netstack_t *MB_NONNULL ns, const char *MB_NONNULL name,
                                  uint32_t addr) MB_REQUIRES(!&ns->stack_lock) {
    uint32_t old_mask = 0U;
    bool removed = false;
    mb_spin_lock(&ns->stack_lock);
    for (size_t i = 0U; i < MB_NET_MAX_IFACES; i++) {
        if (!ns->ifaces[i].active || strcmp(ns->ifaces[i].info.name, name) != 0) {
            continue;
        }
        mb_iface_info_t *inf = &ns->ifaces[i].info;
        for (size_t a = 0U; a < inf->n_addr4; a++) {
            if (inf->addr4[a].addr == addr) {
                old_mask = inf->addr4[a].mask;
                for (size_t j = a; j + 1U < inf->n_addr4; j++) {
                    inf->addr4[j] = inf->addr4[j + 1U];
                }
                inf->n_addr4--;
                removed = true;
                break;
            }
        }
        break;
    }
    mb_spin_unlock(&ns->stack_lock);

    if (!removed) {
        return MB_EADDRNOTAVAIL;
    }
    if (old_mask != 0U) {
        (void)mb_net_route4_del(ns, addr & old_mask, old_mask);
    }
    return MB_OK;
}

mb_errno_t mb_net_iface_add_addr6(mb_netstack_t *MB_NONNULL ns, const char *MB_NONNULL name,
                                  const uint8_t addr[MB_NONNULL static 16], uint8_t prefix_len)
    MB_REQUIRES(!&ns->stack_lock) {
    if (prefix_len == 0U || prefix_len > 128U) {
        prefix_len = 64U;
    }
    uint32_t ifindex = 0U;
    mb_spin_lock(&ns->stack_lock);
    for (size_t i = 0U; i < MB_NET_MAX_IFACES; i++) {
        if (!ns->ifaces[i].active || strcmp(ns->ifaces[i].info.name, name) != 0) {
            continue;
        }
        mb_iface_info_t *inf = &ns->ifaces[i].info;
        ifindex = inf->index;
        size_t slot = inf->n_addr6;
        for (size_t a = 0U; a < inf->n_addr6; a++) {
            if (memcmp(inf->addr6[a].addr, addr, 16U) == 0) {
                slot = a;
                break;
            }
        }
        if (slot >= MB_NET_MAX_ADDRS) {
            slot = inf->n_addr6 - 1U;
        }
        memcpy(inf->addr6[slot].addr, addr, 16U);
        inf->addr6[slot].prefix_len = prefix_len;
        inf->addr6[slot].flags = 0U;
        if (slot == inf->n_addr6 && inf->n_addr6 < MB_NET_MAX_ADDRS) {
            inf->n_addr6++;
        }
        break;
    }
    mb_spin_unlock(&ns->stack_lock);

    if (ifindex == 0U) {
        return MB_ENXIO;
    }
    uint32_t rflags = (prefix_len == 128U) ? (NET_RTF_UP | NET_RTF_HOST) : NET_RTF_UP;
    (void)mb_net_route6_add(ns, addr, prefix_len, nullptr, ifindex, rflags);
    return MB_OK;
}

mb_errno_t mb_net_iface_del_addr6(mb_netstack_t *MB_NONNULL ns, const char *MB_NONNULL name,
                                  const uint8_t addr[MB_NONNULL static 16])
    MB_REQUIRES(!&ns->stack_lock) {
    bool removed = false;
    mb_spin_lock(&ns->stack_lock);
    for (size_t i = 0U; i < MB_NET_MAX_IFACES; i++) {
        if (!ns->ifaces[i].active || strcmp(ns->ifaces[i].info.name, name) != 0) {
            continue;
        }
        mb_iface_info_t *inf = &ns->ifaces[i].info;
        for (size_t a = 0U; a < inf->n_addr6; a++) {
            if (memcmp(inf->addr6[a].addr, addr, 16U) == 0) {
                for (size_t j = a; j + 1U < inf->n_addr6; j++) {
                    inf->addr6[j] = inf->addr6[j + 1U];
                }
                inf->n_addr6--;
                removed = true;
                break;
            }
        }
        break;
    }
    mb_spin_unlock(&ns->stack_lock);
    return removed ? MB_OK : MB_EADDRNOTAVAIL;
}

const char *MB_NONNULL mb_net_get_default_tcp_cc(mb_netstack_t *MB_NONNULL ns)
    MB_REQUIRES(!&ns->stack_lock) {
    mb_spin_lock(&ns->stack_lock);
    bool is_nr = (strcmp(ns->default_tcp_cc, "newreno") == 0);
    mb_spin_unlock(&ns->stack_lock);
    return is_nr ? "newreno" : "cubic";
}

mb_errno_t mb_net_set_default_tcp_cc(mb_netstack_t *MB_NONNULL ns, const char *MB_NONNULL name)
    MB_REQUIRES(!&ns->stack_lock) {
    if (strcmp(name, "cubic") != 0 && strcmp(name, "newreno") != 0) {
        return MB_ENOENT;
    }
    mb_spin_lock(&ns->stack_lock);
    size_t nl = strnlen(name, sizeof(ns->default_tcp_cc) - 1U);
    memcpy(ns->default_tcp_cc, name, nl + 1U);
    mb_spin_unlock(&ns->stack_lock);
    return MB_OK;
}

/* ---------------- Low-Level Ethernet TX ---------------- */

static mb_errno_t net_send_eth_frame(mb_netstack_t *MB_NONNULL ns, uint32_t ifindex,
                                     const uint8_t *MB_NONNULL frame, size_t len)
    MB_REQUIRES(!&ns->stack_lock) {
    mb_nic_dev_t *nic = nullptr;
    net_epair_t *ep = nullptr;
    uint8_t ep_side = 0U;
    mb_spin_lock(&ns->stack_lock);
    for (size_t i = 0U; i < MB_NET_MAX_IFACES; i++) {
        if (ns->ifaces[i].active && ns->ifaces[i].info.index == ifindex) {
            if ((ns->ifaces[i].info.flags & NET_IFF_UP) == 0U) {
                mb_spin_unlock(&ns->stack_lock);
                return MB_ENETDOWN;
            }
            nic = ns->ifaces[i].nic;
            ep = ns->ifaces[i].epair;
            ep_side = ns->ifaces[i].epair_side;
            if (ep != nullptr) {
                net_epair_retain(ep);
            }
            ns->ifaces[i].info.opackets++;
            ns->ifaces[i].info.obytes += len;
            break;
        }
    }
    mb_spin_unlock(&ns->stack_lock);

    mb_bpf_tap(ns, ifindex, frame, len, true);
    if (ep != nullptr) {
        mb_netstack_t *peer_ns = nullptr;
        uint32_t peer_ifindex = 0U;
        uint8_t peer_side = (ep_side == 0U) ? 1U : 0U;
        mb_spin_lock(&ep->lock);
        if (ep->alive && ep->end_ns[peer_side] != nullptr) {
            peer_ns = ep->end_ns[peer_side];
            peer_ifindex = ep->end_ifindex[peer_side];
            mb_netstack_retain(peer_ns);
        }
        mb_spin_unlock(&ep->lock);
        net_epair_release(ep);
        if (peer_ns != nullptr) {
            net_enqueue_veth(peer_ns, peer_ifindex, frame, len);
            mb_netstack_release(peer_ns);
            return MB_OK;
        }
        return MB_ENETDOWN;
    }
    if (nic == nullptr) {
        return MB_ENXIO;
    }
    return mb_nic_tx_raw(nic, frame, len);
}

mb_errno_t mb_net_tx_raw_eth(mb_netstack_t *MB_NONNULL ns, uint32_t ifindex,
                             const uint8_t *MB_NONNULL frame, size_t len, bool hdr_complete)
    MB_REQUIRES(!&ns->stack_lock) {
    if (len < MB_ETH_HDR_LEN || len > 1522U) {
        return MB_EINVAL;
    }
    if (hdr_complete) {
        return net_send_eth_frame(ns, ifindex, frame, len);
    }
    mb_iface_info_t info = {};
    if (!mb_net_get_iface_by_index(ns, ifindex, &info)) {
        return MB_ENXIO;
    }
    uint8_t *copy = (uint8_t *)mb_kmalloc(len, 16U);
    if (copy == nullptr) {
        return MB_ENOMEM;
    }
    memcpy(copy, frame, len);
    memcpy(copy + 6, info.mac, 6U);
    mb_errno_t err = net_send_eth_frame(ns, ifindex, copy, len);
    mb_kfree(copy, len, 16U);
    return err;
}

static mb_errno_t net_send_eth_pkt(mb_netstack_t *MB_NONNULL ns, uint32_t ifindex,
                                   const uint8_t dst_mac[static 6], uint16_t ethertype,
                                   mb_packet_t *MB_NONNULL pkt) {
    mb_iface_info_t info = {};
    if (!mb_net_get_iface_by_index(ns, ifindex, &info)) {
        mb_pkt_free(pkt);
        return MB_ENXIO;
    }
    uint8_t *eth = mb_pkt_prepend(pkt, MB_ETH_HDR_LEN);
    if (eth == nullptr) {
        mb_pkt_free(pkt);
        return MB_ENOMEM;
    }
    mb_eth_hdr_t eh = { .ethertype = ethertype };
    memcpy(eh.dst, dst_mac, 6U);
    memcpy(eh.src, info.mac, 6U);
    size_t elen = 0U;
    (void)mb_write_eth(eth, MB_ETH_HDR_LEN, &eh, &elen);
    mb_errno_t err = net_send_eth_frame(ns, ifindex, mb_pkt_cdata(pkt), pkt->len);
    mb_pkt_free(pkt);
    return err;
}

/* ---------------- ARP & NDP Neighbour Tables ---------------- */

static void net_send_arp(mb_netstack_t *MB_NONNULL ns, uint32_t ifindex, uint16_t op,
                         const uint8_t dst_mac[static 6], uint32_t src_ip_be,
                         const uint8_t tha[static 6], uint32_t target_ip_be) {
    mb_iface_info_t info = {};
    if (!mb_net_get_iface_by_index(ns, ifindex, &info)) {
        return;
    }
    uint8_t frame[MB_ETH_HDR_LEN + MB_ARP_HDR_LEN];
    mb_eth_hdr_t eh = { .ethertype = MB_ETHERTYPE_ARP };
    memcpy(eh.dst, dst_mac, 6U);
    memcpy(eh.src, info.mac, 6U);
    size_t elen = 0U;
    (void)mb_write_eth(frame, MB_ETH_HDR_LEN, &eh, &elen);

    mb_arp_pkt_t arp = {
        .htype = 1U,
        .ptype = MB_ETHERTYPE_IPV4,
        .hlen = 6U,
        .plen = 4U,
        .oper = op,
        .spa = src_ip_be,
        .tpa = target_ip_be,
    };
    memcpy(arp.sha, info.mac, 6U);
    memcpy(arp.tha, tha, 6U);
    size_t alen = 0U;
    (void)mb_write_arp(frame + MB_ETH_HDR_LEN, MB_ARP_HDR_LEN, &arp, &alen);
    (void)net_send_eth_frame(ns, ifindex, frame, sizeof(frame));
}

static void net_neigh4_update(mb_netstack_t *MB_NONNULL ns, uint32_t ifindex, uint32_t ip_be,
                              const uint8_t mac[static 6]) MB_REQUIRES(!&ns->neigh_lock) {
    mb_packet_t *flush_pkt = nullptr;
    mb_spin_lock(&ns->neigh_lock);
    size_t slot = MB_NET_MAX_NEIGH;
    for (size_t i = 0U; i < MB_NET_MAX_NEIGH; i++) {
        if (ns->neigh4[i].active && ns->neigh4[i].ip == ip_be && ns->neigh4[i].ifindex == ifindex) {
            slot = i;
            break;
        }
        if (!ns->neigh4[i].active && slot == MB_NET_MAX_NEIGH) {
            slot = i;
        }
    }
    if (slot == MB_NET_MAX_NEIGH) {
        slot = 0U;
    }
    ns->neigh4[slot].active = true;
    ns->neigh4[slot].ip = ip_be;
    ns->neigh4[slot].ifindex = ifindex;
    memcpy(ns->neigh4[slot].mac, mac, 6U);
    ns->neigh4[slot].reachable = true;
    flush_pkt = MB_TAKE(ns->neigh4[slot].pending);
    mb_spin_unlock(&ns->neigh_lock);

    if (flush_pkt != nullptr) {
        (void)net_send_eth_pkt(ns, ifindex, mac, MB_ETHERTYPE_IPV4, flush_pkt);
    }
}

static void net_send_ndp_ns(mb_netstack_t *MB_NONNULL ns, uint32_t ifindex,
                            const uint8_t src_ip[static 16], const uint8_t target_ip[static 16]) {
    mb_iface_info_t info = {};
    if (!mb_net_get_iface_by_index(ns, ifindex, &info)) {
        return;
    }
    uint8_t dst_ip[16] = { 0xffU, 0x02U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0x01U, 0xffU,
                           target_ip[13], target_ip[14], target_ip[15] };
    uint8_t dst_mac[6] = { 0x33U, 0x33U, 0xffU, target_ip[13], target_ip[14], target_ip[15] };

    uint8_t icmp[32];
    memset(icmp, 0, sizeof(icmp));
    icmp[0] = MB_ICMP6_NEIGH_SOLICIT;
    memcpy(icmp + 8, target_ip, 16U);
    icmp[24] = MB_ND_OPT_SRC_LLADDR;
    icmp[25] = 1U;
    memcpy(icmp + 26, info.mac, 6U);
    uint16_t csum = mb_inet_pseudo6_cksum(src_ip, dst_ip, MB_IPPROTO_ICMPV6, icmp, sizeof(icmp));
    mb_be16_write(icmp + 2, csum);

    uint8_t frame[MB_ETH_HDR_LEN + MB_IPV6_HDR_LEN + 32U];
    mb_eth_hdr_t eh = { .ethertype = MB_ETHERTYPE_IPV6 };
    memcpy(eh.dst, dst_mac, 6U);
    memcpy(eh.src, info.mac, 6U);
    size_t elen = 0U, i6len = 0U;
    (void)mb_write_eth(frame, MB_ETH_HDR_LEN, &eh, &elen);

    mb_ipv6_hdr_t ip6 = {
        .ver_tc_flow = 0x60000000U,
        .payload_len = 32U,
        .next_hdr = MB_IPPROTO_ICMPV6,
        .hop_limit = 255U,
    };
    memcpy(ip6.src, src_ip, 16U);
    memcpy(ip6.dst, dst_ip, 16U);
    (void)mb_write_ipv6(frame + MB_ETH_HDR_LEN, MB_IPV6_HDR_LEN, &ip6, &i6len);
    memcpy(frame + MB_ETH_HDR_LEN + MB_IPV6_HDR_LEN, icmp, sizeof(icmp));
    (void)net_send_eth_frame(ns, ifindex, frame, sizeof(frame));
}

static void net_send_ndp_rs(mb_netstack_t *MB_NONNULL ns, uint32_t ifindex) {
    mb_iface_info_t info = {};
    if (!mb_net_get_iface_by_index(ns, ifindex, &info) || info.n_addr6 == 0U) {
        return;
    }
    uint8_t dst_ip[16] = { 0xffU, 0x02U, 0U, 0U, 0U, 0U, 0U, 0U,
                           0U,    0U,    0U, 0U, 0U, 0U, 0U, 0x02U };
    uint8_t src_ip[16] = {};
    if (!net_iface_pick_src6(ns, ifindex, dst_ip, src_ip)) {
        return;
    }
    uint8_t dst_mac[6] = { 0x33U, 0x33U, 0x00U, 0x00U, 0x00U, 0x02U };

    uint8_t icmp[16];
    memset(icmp, 0, sizeof(icmp));
    icmp[0] = MB_ICMP6_ROUTER_SOLICIT;
    icmp[8] = MB_ND_OPT_SRC_LLADDR;
    icmp[9] = 1U;
    memcpy(icmp + 10, info.mac, 6U);
    uint16_t csum = mb_inet_pseudo6_cksum(src_ip, dst_ip, MB_IPPROTO_ICMPV6, icmp, sizeof(icmp));
    mb_be16_write(icmp + 2, csum);

    uint8_t frame[MB_ETH_HDR_LEN + MB_IPV6_HDR_LEN + 16U];
    mb_eth_hdr_t eh = { .ethertype = MB_ETHERTYPE_IPV6 };
    memcpy(eh.dst, dst_mac, 6U);
    memcpy(eh.src, info.mac, 6U);
    size_t elen = 0U, i6len = 0U;
    (void)mb_write_eth(frame, MB_ETH_HDR_LEN, &eh, &elen);

    mb_ipv6_hdr_t ip6 = {
        .ver_tc_flow = 0x60000000U,
        .payload_len = 16U,
        .next_hdr = MB_IPPROTO_ICMPV6,
        .hop_limit = 255U,
    };
    memcpy(ip6.src, src_ip, 16U);
    memcpy(ip6.dst, dst_ip, 16U);
    (void)mb_write_ipv6(frame + MB_ETH_HDR_LEN, MB_IPV6_HDR_LEN, &ip6, &i6len);
    memcpy(frame + MB_ETH_HDR_LEN + MB_IPV6_HDR_LEN, icmp, sizeof(icmp));
    (void)net_send_eth_frame(ns, ifindex, frame, sizeof(frame));
}

static void net_neigh6_update(mb_netstack_t *MB_NONNULL ns, uint32_t ifindex,
                              const uint8_t ip6[static 16], const uint8_t mac[static 6])
    MB_REQUIRES(!&ns->neigh_lock) {
    mb_packet_t *flush_pkt = nullptr;
    mb_spin_lock(&ns->neigh_lock);
    size_t slot = MB_NET_MAX_NEIGH;
    for (size_t i = 0U; i < MB_NET_MAX_NEIGH; i++) {
        if (ns->neigh6[i].active && ns->neigh6[i].ifindex == ifindex &&
            memcmp(ns->neigh6[i].ip, ip6, 16U) == 0) {
            slot = i;
            break;
        }
        if (!ns->neigh6[i].active && slot == MB_NET_MAX_NEIGH) {
            slot = i;
        }
    }
    if (slot == MB_NET_MAX_NEIGH) {
        slot = 0U;
    }
    ns->neigh6[slot].active = true;
    memcpy(ns->neigh6[slot].ip, ip6, 16U);
    ns->neigh6[slot].ifindex = ifindex;
    memcpy(ns->neigh6[slot].mac, mac, 6U);
    ns->neigh6[slot].reachable = true;
    flush_pkt = MB_TAKE(ns->neigh6[slot].pending);
    mb_spin_unlock(&ns->neigh_lock);

    if (flush_pkt != nullptr) {
        (void)net_send_eth_pkt(ns, ifindex, mac, MB_ETHERTYPE_IPV6, flush_pkt);
    }
}

size_t mb_net_neigh4_list(mb_netstack_t *MB_NONNULL ns, mb_neigh4_info_t *MB_NONNULL out,
                          size_t max_out) MB_REQUIRES(!&ns->neigh_lock) {
    mb_spin_lock(&ns->neigh_lock);
    size_t n = 0U;
    for (size_t i = 0U; i < MB_NET_MAX_NEIGH && n < max_out; i++) {
        if (ns->neigh4[i].active && ns->neigh4[i].reachable) {
            out[n].ip = ns->neigh4[i].ip;
            memcpy(out[n].mac, ns->neigh4[i].mac, 6U);
            out[n].ifindex = ns->neigh4[i].ifindex;
            out[n].reachable = true;
            n++;
        }
    }
    mb_spin_unlock(&ns->neigh_lock);
    return n;
}

size_t mb_net_neigh6_list(mb_netstack_t *MB_NONNULL ns, mb_neigh6_info_t *MB_NONNULL out,
                          size_t max_out) MB_REQUIRES(!&ns->neigh_lock) {
    mb_spin_lock(&ns->neigh_lock);
    size_t n = 0U;
    for (size_t i = 0U; i < MB_NET_MAX_NEIGH && n < max_out; i++) {
        if (ns->neigh6[i].active && ns->neigh6[i].reachable) {
            memcpy(out[n].ip, ns->neigh6[i].ip, 16U);
            memcpy(out[n].mac, ns->neigh6[i].mac, 6U);
            out[n].ifindex = ns->neigh6[i].ifindex;
            out[n].reachable = true;
            n++;
        }
    }
    mb_spin_unlock(&ns->neigh_lock);
    return n;
}

/* ---------------- Local Address Checks ---------------- */

static bool net_is_local_ip4(mb_netstack_t *MB_NONNULL ns, uint32_t ip_be,
                             uint32_t *MB_NULLABLE out_ifindex) MB_REQUIRES(!&ns->stack_lock) {
    mb_spin_lock(&ns->stack_lock);
    for (size_t i = 0U; i < MB_NET_MAX_IFACES; i++) {
        if (!ns->ifaces[i].active) {
            continue;
        }
        for (size_t a = 0U; a < ns->ifaces[i].info.n_addr4; a++) {
            if (ns->ifaces[i].info.addr4[a].addr == ip_be) {
                if (out_ifindex != nullptr) {
                    *out_ifindex = ns->ifaces[i].info.index;
                }
                mb_spin_unlock(&ns->stack_lock);
                return true;
            }
        }
    }
    mb_spin_unlock(&ns->stack_lock);
    return false;
}

static bool net_is_local_ip6(mb_netstack_t *MB_NONNULL ns, const uint8_t ip6[static 16],
                             uint32_t *MB_NULLABLE out_ifindex) MB_REQUIRES(!&ns->stack_lock) {
    mb_spin_lock(&ns->stack_lock);
    for (size_t i = 0U; i < MB_NET_MAX_IFACES; i++) {
        if (!ns->ifaces[i].active) {
            continue;
        }
        for (size_t a = 0U; a < ns->ifaces[i].info.n_addr6; a++) {
            if (memcmp(ns->ifaces[i].info.addr6[a].addr, ip6, 16U) == 0) {
                if (out_ifindex != nullptr) {
                    *out_ifindex = ns->ifaces[i].info.index;
                }
                mb_spin_unlock(&ns->stack_lock);
                return true;
            }
        }
    }
    mb_spin_unlock(&ns->stack_lock);
    return false;
}

/* ---------------- IPv4 & IPv6 Input ---------------- */

static void net_ipv4_input(mb_netstack_t *MB_NONNULL ns, mb_span_t ip_span) {
    mb_ipv4_hdr_t ih = {};
    mb_span_t payload = {};
    if (mb_is_err(mb_parse_ipv4(ip_span, true, &ih, &payload))) {
        return;
    }

    mb_net_rx_raw4(ns, ih.proto, ih.src, ih.dst, ip_span);

    switch (ih.proto) {
    case MB_IPPROTO_ICMP: {
        mb_icmp_hdr_t ic = {};
        mb_span_t ic_data = {};
        if (mb_is_err(mb_parse_icmp(payload, &ic, &ic_data))) {
            return;
        }
        if (ic.type == MB_ICMP_ECHO_REQUEST && ic.code == 0U) {
            mb_packet_t *rep = mb_pkt_alloc_copy(payload.ptr, payload.len);
            if (rep == nullptr) {
                return;
            }
            uint8_t *buf = mb_pkt_data(rep);
            buf[0] = MB_ICMP_ECHO_REPLY;
            buf[1] = 0U;
            buf[2] = 0U;
            buf[3] = 0U;
            uint16_t csum = mb_inet_cksum(buf, rep->len);
            mb_be16_write(buf + 2, csum);
            uint32_t reply_src = net_is_local_ip4(ns, ih.dst, nullptr) ? ih.dst : 0U;
            (void)mb_net_tx_ipv4(ns, reply_src, ih.src, MB_IPPROTO_ICMP, 64U, rep);
        }
        break;
    }
    case MB_IPPROTO_UDP: {
        mb_udp_hdr_t uh = {};
        mb_span_t udp_data = {};
        if (mb_is_err(mb_parse_udp(payload, &uh, &udp_data))) {
            return;
        }
        mb_net_rx_udp4(ns, ih.src, ih.dst, &uh, udp_data);
        break;
    }
    case MB_IPPROTO_TCP: {
        bool is_lo =
            ((net_bswap32(ih.dst) >> 24) == 127U) && ((net_bswap32(ih.src) >> 24) == 127U);
        if (!is_lo &&
            mb_inet_pseudo4_cksum(ih.src, ih.dst, MB_IPPROTO_TCP, payload.ptr, payload.len) != 0U) {
            return;
        }
        mb_tcp_hdr_t th = {};
        mb_span_t tcp_data = {};
        if (mb_is_err(mb_parse_tcp(payload, &th, &tcp_data))) {
            return;
        }
        mb_net_rx_tcp4(ns, ih.src, ih.dst, &th, tcp_data);
        break;
    }
    default:
        break;
    }
}

static void net_icmp6_input(mb_netstack_t *MB_NONNULL ns, uint32_t rx_ifindex,
                            const mb_ipv6_hdr_t *MB_NONNULL ip6, mb_span_t payload) {
    if (mb_inet_pseudo6_cksum(ip6->src, ip6->dst, MB_IPPROTO_ICMPV6, payload.ptr, payload.len) !=
        0U) {
        return;
    }
    mb_icmp_hdr_t ic = {};
    mb_span_t ic_data = {};
    if (mb_is_err(mb_parse_icmp(payload, &ic, &ic_data))) {
        return;
    }

    switch (ic.type) {
    case MB_ICMP6_ECHO_REQUEST: {
        mb_packet_t *rep = mb_pkt_alloc_copy(payload.ptr, payload.len);
        if (rep == nullptr) {
            return;
        }
        uint8_t *buf = mb_pkt_data(rep);
        buf[0] = MB_ICMP6_ECHO_REPLY;
        buf[1] = 0U;
        buf[2] = 0U;
        buf[3] = 0U;
        uint8_t reply_src[16] = {};
        if (net_is_local_ip6(ns, ip6->dst, nullptr)) {
            memcpy(reply_src, ip6->dst, 16U);
        } else {
            (void)net_iface_pick_src6(ns, rx_ifindex, ip6->src, reply_src);
        }
        uint16_t csum =
            mb_inet_pseudo6_cksum(reply_src, ip6->src, MB_IPPROTO_ICMPV6, buf, rep->len);
        mb_be16_write(buf + 2, csum);
        (void)mb_net_tx_ipv6(ns, reply_src, ip6->src, MB_IPPROTO_ICMPV6, 64U, rep);
        break;
    }
    case MB_ICMP6_NEIGH_SOLICIT: {
        if (payload.len < 24U) {
            return;
        }
        const uint8_t *target = payload.ptr + 8;
        if (!net_is_local_ip6(ns, target, nullptr)) {
            return;
        }
        if (payload.len > 24U && !ipv6_is_zero(ip6->src)) {
            mb_ndp_opts_t opts = {};
            mb_parse_ndp_opts((mb_span_t){ payload.ptr + 24, payload.len - 24U }, &opts);
            if (opts.has_src_lladdr) {
                net_neigh6_update(ns, rx_ifindex, ip6->src, opts.src_lladdr);
            }
        }
        mb_iface_info_t info = {};
        if (!mb_net_get_iface_by_index(ns, rx_ifindex, &info)) {
            return;
        }
        uint8_t na[32];
        memset(na, 0, sizeof(na));
        na[0] = MB_ICMP6_NEIGH_ADVERT;
        na[4] = 0x60U; /* S=1, O=1 */
        memcpy(na + 8, target, 16U);
        na[24] = MB_ND_OPT_TGT_LLADDR;
        na[25] = 1U;
        memcpy(na + 26, info.mac, 6U);

        uint8_t dst_ip[16];
        if (ipv6_is_zero(ip6->src)) {
            static const uint8_t all_nodes[16] = { 0xffU, 0x02U, 0, 0, 0, 0, 0, 0,
                                                   0,     0,     0, 0, 0, 0, 0, 1U };
            memcpy(dst_ip, all_nodes, 16U);
        } else {
            memcpy(dst_ip, ip6->src, 16U);
        }
        uint16_t csum = mb_inet_pseudo6_cksum(target, dst_ip, MB_IPPROTO_ICMPV6, na, sizeof(na));
        mb_be16_write(na + 2, csum);

        mb_packet_t *pkt = mb_pkt_alloc_copy(na, sizeof(na));
        if (pkt != nullptr) {
            (void)mb_net_tx_ipv6(ns, target, dst_ip, MB_IPPROTO_ICMPV6, 255U, pkt);
        }
        break;
    }
    case MB_ICMP6_NEIGH_ADVERT: {
        if (payload.len < 24U) {
            return;
        }
        const uint8_t *target = payload.ptr + 8;
        if (payload.len > 24U) {
            mb_ndp_opts_t opts = {};
            mb_parse_ndp_opts((mb_span_t){ payload.ptr + 24, payload.len - 24U }, &opts);
            if (opts.has_tgt_lladdr) {
                net_neigh6_update(ns, rx_ifindex, target, opts.tgt_lladdr);
            }
        }
        break;
    }
    case MB_ICMP6_ROUTER_ADVERT: {
        if (payload.len < 16U || rx_ifindex == 0U) {
            return;
        }
        mb_iface_info_t info = {};
        if (!mb_net_get_iface_by_index(ns, rx_ifindex, &info)) {
            return;
        }
        mb_spin_lock(&ns->stack_lock);
        for (size_t i = 0U; i < MB_NET_MAX_IFACES; i++) {
            if (ns->ifaces[i].active && ns->ifaces[i].info.index == rx_ifindex) {
                ns->ifaces[i].ra_received = true;
                break;
            }
        }
        mb_spin_unlock(&ns->stack_lock);

        uint8_t zero6[16] = {};
        (void)mb_net_route6_add(ns, zero6, 0U, ip6->src, rx_ifindex, NET_RTF_UP | NET_RTF_GATEWAY);

        if (payload.len > 16U) {
            mb_ndp_opts_t opts = {};
            mb_parse_ndp_opts((mb_span_t){ payload.ptr + 16, payload.len - 16U }, &opts);
            if (opts.has_src_lladdr) {
                net_neigh6_update(ns, rx_ifindex, ip6->src, opts.src_lladdr);
            }
            if (opts.has_prefix && opts.prefix_len == 64U && (opts.prefix_flags & 0x40U) != 0U) {
                uint8_t slaac[16];
                make_eui64_addr(slaac, opts.prefix, info.mac);
                (void)mb_net_iface_add_addr6(ns, info.name, slaac, 64U);
            }
        }
        break;
    }
    default:
        break;
    }
}

static void net_ipv6_input(mb_netstack_t *MB_NONNULL ns, uint32_t rx_ifindex, mb_span_t ip6_span) {
    mb_ipv6_hdr_t ih = {};
    uint8_t upper_proto = 0U;
    mb_span_t payload = {};
    if (mb_is_err(mb_parse_ipv6(ip6_span, &ih, &upper_proto, &payload))) {
        return;
    }

    mb_net_rx_raw6(ns, upper_proto, ih.src, ih.dst, payload);

    switch (upper_proto) {
    case MB_IPPROTO_ICMPV6:
        net_icmp6_input(ns, rx_ifindex, &ih, payload);
        break;
    case MB_IPPROTO_UDP: {
        if (mb_inet_pseudo6_cksum(ih.src, ih.dst, MB_IPPROTO_UDP, payload.ptr, payload.len) != 0U) {
            return;
        }
        mb_udp_hdr_t uh = {};
        mb_span_t udp_data = {};
        if (mb_is_err(mb_parse_udp(payload, &uh, &udp_data))) {
            return;
        }
        mb_net_rx_udp6(ns, ih.src, ih.dst, &uh, udp_data);
        break;
    }
    case MB_IPPROTO_TCP: {
        if (mb_inet_pseudo6_cksum(ih.src, ih.dst, MB_IPPROTO_TCP, payload.ptr, payload.len) != 0U) {
            return;
        }
        mb_tcp_hdr_t th = {};
        mb_span_t tcp_data = {};
        if (mb_is_err(mb_parse_tcp(payload, &th, &tcp_data))) {
            return;
        }
        mb_net_rx_tcp6(ns, ih.src, ih.dst, &th, tcp_data);
        break;
    }
    default:
        break;
    }
}

/* ---------------- Ethernet RX Entrypoint (from NIC worker thread) ---------------- */

static void net_rx_from_nic(void *MB_NULLABLE ctx, const uint8_t *MB_NONNULL frame, size_t len) {
    net_nic_cb_ctx_t *nc = (net_nic_cb_ctx_t *)ctx;
    if (nc == nullptr || nc->ns == nullptr || len < MB_ETH_HDR_LEN) {
        return;
    }
    mb_netstack_t *ns = nc->ns;
    uint32_t rx_ifindex = 0U;
    mb_spin_lock(&ns->stack_lock);
    for (size_t i = 0U; i < MB_NET_MAX_IFACES; i++) {
        if (ns->ifaces[i].active && ns->ifaces[i].info.index == nc->ifindex) {
            rx_ifindex = ns->ifaces[i].info.index;
            ns->ifaces[i].info.ipackets++;
            ns->ifaces[i].info.ibytes += len;
            break;
        }
    }
    mb_spin_unlock(&ns->stack_lock);
    if (rx_ifindex == 0U) {
        return;
    }

    mb_bpf_tap(ns, rx_ifindex, frame, len, false);

    mb_eth_hdr_t eh = {};
    mb_span_t payload = {};
    if (mb_is_err(mb_parse_eth((mb_span_t){ frame, len }, &eh, &payload))) {
        return;
    }

    if (eh.ethertype == MB_ETHERTYPE_ARP) {
        mb_arp_pkt_t arp = {};
        if (mb_is_err(mb_parse_arp(payload, &arp))) {
            return;
        }
        if (arp.spa != 0U) {
            net_neigh4_update(ns, rx_ifindex, arp.spa, arp.sha);
        }
        if (arp.oper == MB_ARP_OP_REQUEST && net_is_local_ip4(ns, arp.tpa, nullptr)) {
            net_send_arp(ns, rx_ifindex, MB_ARP_OP_REPLY, arp.sha, arp.tpa, arp.sha, arp.spa);
        }
    } else if (eh.ethertype == MB_ETHERTYPE_IPV4) {
        net_ipv4_input(ns, payload);
    } else if (eh.ethertype == MB_ETHERTYPE_IPV6) {
        net_ipv6_input(ns, rx_ifindex, payload);
    }
}

static void net_loopback_deliver(mb_netstack_t *MB_NONNULL ns, mb_packet_t *MB_NONNULL pkt,
                                 bool is_v6) MB_REQUIRES(!&ns->lo_lock) {
    bool should_drain = false;
    bool dropped = false;
    mb_spin_lock(&ns->lo_lock);
    if (ns->lo_count < NET_LO_Q_CAP) {
        ns->lo_q[ns->lo_tail] = (net_lo_item_t){ .pkt = pkt, .is_v6 = is_v6 };
        ns->lo_tail = (ns->lo_tail + 1U) % NET_LO_Q_CAP;
        ns->lo_count++;
        if (!ns->lo_draining) {
            ns->lo_draining = true;
            should_drain = true;
        }
    } else {
        dropped = true;
    }
    mb_spin_unlock(&ns->lo_lock);

    if (dropped) {
        mb_pkt_free(pkt);
        return;
    }
    if (!should_drain) {
        return;
    }

    for (;;) {
        net_lo_item_t item = {};
        mb_spin_lock(&ns->lo_lock);
        if (ns->lo_count == 0U) {
            ns->lo_draining = false;
            mb_spin_unlock(&ns->lo_lock);
            break;
        }
        item = ns->lo_q[ns->lo_head];
        ns->lo_q[ns->lo_head] = (net_lo_item_t){};
        ns->lo_head = (ns->lo_head + 1U) % NET_LO_Q_CAP;
        ns->lo_count--;
        mb_spin_unlock(&ns->lo_lock);

        if (item.pkt != nullptr) {
            if (item.is_v6) {
                net_ipv6_input(ns, 1U, mb_pkt_span(item.pkt));
            } else {
                net_ipv4_input(ns, mb_pkt_span(item.pkt));
            }
            mb_pkt_free(item.pkt);
        }
    }
}

/* ---------------- IPv4 & IPv6 Output ---------------- */

mb_errno_t mb_net_tx_ipv4(mb_netstack_t *MB_NONNULL ns, uint32_t src_be, uint32_t dst_be,
                          uint8_t proto, uint8_t ttl, mb_packet_t *MB_NONNULL pkt) {
    if (ttl == 0U) {
        ttl = 64U;
    }
    bool is_bcast = (dst_be == 0xffffffffU);
    bool is_local = (!is_bcast) && (((net_bswap32(dst_be) >> 24) == 127U) ||
                                    net_is_local_ip4(ns, dst_be, nullptr));

    uint32_t ifindex = 1U;
    uint32_t next_hop = dst_be;
    if (is_local) {
        if (src_be == 0U) {
            src_be = dst_be;
        }
        ifindex = 1U;
    } else if (is_bcast) {
        mb_spin_lock(&ns->stack_lock);
        for (size_t i = 0U; i < MB_NET_MAX_IFACES; i++) {
            if (ns->ifaces[i].active && ns->ifaces[i].info.kind == MB_IF_ETHERNET) {
                ifindex = ns->ifaces[i].info.index;
                if (src_be == 0U && ns->ifaces[i].info.n_addr4 > 0U) {
                    src_be = ns->ifaces[i].info.addr4[0].addr;
                }
                break;
            }
        }
        mb_spin_unlock(&ns->stack_lock);
    } else {
        mb_route4_entry_t rt = {};
        uint32_t route_src = 0U;
        if (!mb_net_route4_lookup(ns, dst_be, &rt, &route_src)) {
            mb_pkt_free(pkt);
            return MB_ENETUNREACH;
        }
        ifindex = rt.ifindex;
        if (src_be == 0U) {
            src_be = route_src;
        }
        if (rt.gateway != 0U) {
            next_hop = rt.gateway;
        }
    }

    size_t l4_len = pkt->len;
    if (l4_len + MB_IPV4_MIN_HDR_LEN > 65535U) {
        mb_pkt_free(pkt);
        return MB_EMSGSIZE;
    }
    uint8_t *iph = mb_pkt_prepend(pkt, MB_IPV4_MIN_HDR_LEN);
    if (iph == nullptr) {
        mb_pkt_free(pkt);
        return MB_ENOMEM;
    }
    uint16_t id = atomic_fetch_add_explicit(&ns->ip4_id, 1U, memory_order_relaxed);
    mb_ipv4_hdr_t ih = {
        .ihl_bytes = (uint8_t)MB_IPV4_MIN_HDR_LEN,
        .tos = 0U,
        .total_len = (uint16_t)(MB_IPV4_MIN_HDR_LEN + l4_len),
        .id = id,
        .frag_off = 0x4000U, /* DF */
        .ttl = ttl,
        .proto = proto,
        .src = src_be,
        .dst = dst_be,
    };
    size_t i4len = 0U;
    (void)mb_write_ipv4(iph, MB_IPV4_MIN_HDR_LEN, &ih, &i4len);

    mb_iface_info_t ifinfo = {};
    if (!mb_net_get_iface_by_index(ns, ifindex, &ifinfo)) {
        mb_pkt_free(pkt);
        return MB_ENETUNREACH;
    }

    if (ifinfo.kind == MB_IF_LOOPBACK || is_local) {
        mb_spin_lock(&ns->stack_lock);
        for (size_t i = 0U; i < MB_NET_MAX_IFACES; i++) {
            if (ns->ifaces[i].active && ns->ifaces[i].info.index == 1U) {
                ns->ifaces[i].info.opackets++;
                ns->ifaces[i].info.obytes += pkt->len;
                ns->ifaces[i].info.ipackets++;
                ns->ifaces[i].info.ibytes += pkt->len;
                break;
            }
        }
        mb_spin_unlock(&ns->stack_lock);

        net_loopback_deliver(ns, pkt, false);
        return MB_OK;
    }

    uint8_t dst_mac[6];
    bool have_mac = false;
    if (is_bcast) {
        memset(dst_mac, 0xff, 6U);
        have_mac = true;
    } else if ((net_bswap32(next_hop) & 0xf0000000U) == 0xe0000000U) {
        uint32_t h = net_bswap32(next_hop);
        dst_mac[0] = 0x01U;
        dst_mac[1] = 0x00U;
        dst_mac[2] = 0x5eU;
        dst_mac[3] = (uint8_t)((h >> 16) & 0x7fU);
        dst_mac[4] = (uint8_t)((h >> 8) & 0xffU);
        dst_mac[5] = (uint8_t)(h & 0xffU);
        have_mac = true;
    } else {
        for (size_t a = 0U; a < ifinfo.n_addr4; a++) {
            if (ifinfo.addr4[a].broadcast == next_hop) {
                memset(dst_mac, 0xff, 6U);
                have_mac = true;
                break;
            }
        }
    }

    if (have_mac) {
        return net_send_eth_pkt(ns, ifindex, dst_mac, MB_ETHERTYPE_IPV4, pkt);
    }

    bool need_arp = false;
    mb_packet_t *old_pending = nullptr;
    uint64_t now_ms = mb_net_now_ms();

    mb_spin_lock(&ns->neigh_lock);
    size_t slot = MB_NET_MAX_NEIGH;
    for (size_t i = 0U; i < MB_NET_MAX_NEIGH; i++) {
        if (ns->neigh4[i].active && ns->neigh4[i].ifindex == ifindex &&
            ns->neigh4[i].ip == next_hop) {
            if (ns->neigh4[i].reachable) {
                memcpy(dst_mac, ns->neigh4[i].mac, 6U);
                have_mac = true;
            }
            slot = i;
            break;
        }
        if (!ns->neigh4[i].active && slot == MB_NET_MAX_NEIGH) {
            slot = i;
        }
    }
    if (!have_mac) {
        if (slot == MB_NET_MAX_NEIGH) {
            slot = 0U;
        }
        ns->neigh4[slot].active = true;
        ns->neigh4[slot].ip = next_hop;
        ns->neigh4[slot].ifindex = ifindex;
        ns->neigh4[slot].reachable = false;
        old_pending = MB_TAKE(ns->neigh4[slot].pending);
        ns->neigh4[slot].pending = MB_TAKE(pkt);
        if (ns->neigh4[slot].last_req_ms == 0ULL || now_ms >= ns->neigh4[slot].last_req_ms + 200U) {
            ns->neigh4[slot].last_req_ms = now_ms;
            need_arp = true;
        }
    }
    mb_spin_unlock(&ns->neigh_lock);

    if (old_pending != nullptr) {
        mb_pkt_free(old_pending);
    }
    if (have_mac) {
        return net_send_eth_pkt(ns, ifindex, dst_mac, MB_ETHERTYPE_IPV4, pkt);
    }
    if (need_arp) {
        uint8_t bcast_mac[6] = { 0xffU, 0xffU, 0xffU, 0xffU, 0xffU, 0xffU };
        uint8_t zero_mac[6] = {};
        net_send_arp(ns, ifindex, MB_ARP_OP_REQUEST, bcast_mac, src_be, zero_mac, next_hop);
    }
    return MB_OK;
}

mb_errno_t mb_net_tx_ipv6(mb_netstack_t *MB_NONNULL ns, const uint8_t src[MB_NONNULL static 16],
                          const uint8_t dst[MB_NONNULL static 16], uint8_t proto, uint8_t hop_limit,
                          mb_packet_t *MB_NONNULL pkt) {
    if (hop_limit == 0U) {
        hop_limit = 64U;
    }
    uint8_t src_ip[16];
    memcpy(src_ip, src, 16U);
    bool is_mcast = ipv6_is_multicast(dst);
    bool is_local = (!is_mcast) && (ipv6_is_loopback(dst) || net_is_local_ip6(ns, dst, nullptr));

    uint32_t ifindex = 1U;
    uint8_t next_hop[16];
    memcpy(next_hop, dst, 16U);

    if (is_local) {
        if (ipv6_is_zero(src_ip)) {
            memcpy(src_ip, dst, 16U);
        }
        ifindex = 1U;
    } else if (is_mcast) {
        mb_spin_lock(&ns->stack_lock);
        for (size_t i = 0U; i < MB_NET_MAX_IFACES; i++) {
            if (ns->ifaces[i].active && ns->ifaces[i].info.kind == MB_IF_ETHERNET) {
                ifindex = ns->ifaces[i].info.index;
                break;
            }
        }
        mb_spin_unlock(&ns->stack_lock);
        if (ipv6_is_zero(src_ip)) {
            (void)net_iface_pick_src6(ns, ifindex, dst, src_ip);
        }
    } else {
        mb_route6_entry_t rt = {};
        uint8_t route_src[16] = {};
        if (!mb_net_route6_lookup(ns, dst, &rt, route_src)) {
            mb_pkt_free(pkt);
            return MB_ENETUNREACH;
        }
        ifindex = rt.ifindex;
        if (ipv6_is_zero(src_ip)) {
            memcpy(src_ip, route_src, 16U);
        }
        if (rt.has_gateway) {
            memcpy(next_hop, rt.gateway, 16U);
        }
    }

    size_t l4_len = pkt->len;
    if (l4_len > 65535U) {
        mb_pkt_free(pkt);
        return MB_EMSGSIZE;
    }
    uint8_t *ip6h = mb_pkt_prepend(pkt, MB_IPV6_HDR_LEN);
    if (ip6h == nullptr) {
        mb_pkt_free(pkt);
        return MB_ENOMEM;
    }
    mb_ipv6_hdr_t ih6 = {
        .ver_tc_flow = 0x60000000U,
        .payload_len = (uint16_t)l4_len,
        .next_hdr = proto,
        .hop_limit = hop_limit,
    };
    memcpy(ih6.src, src_ip, 16U);
    memcpy(ih6.dst, dst, 16U);
    size_t i6len = 0U;
    (void)mb_write_ipv6(ip6h, MB_IPV6_HDR_LEN, &ih6, &i6len);

    mb_iface_info_t ifinfo = {};
    if (!mb_net_get_iface_by_index(ns, ifindex, &ifinfo)) {
        mb_pkt_free(pkt);
        return MB_ENETUNREACH;
    }

    if (ifinfo.kind == MB_IF_LOOPBACK || is_local) {
        net_loopback_deliver(ns, pkt, true);
        return MB_OK;
    }

    uint8_t dst_mac[6];
    bool have_mac = false;
    if (is_mcast) {
        dst_mac[0] = 0x33U;
        dst_mac[1] = 0x33U;
        dst_mac[2] = dst[12];
        dst_mac[3] = dst[13];
        dst_mac[4] = dst[14];
        dst_mac[5] = dst[15];
        have_mac = true;
    }
    if (have_mac) {
        return net_send_eth_pkt(ns, ifindex, dst_mac, MB_ETHERTYPE_IPV6, pkt);
    }

    bool need_ns = false;
    mb_packet_t *old_pending = nullptr;
    uint64_t now_ms = mb_net_now_ms();

    mb_spin_lock(&ns->neigh_lock);
    size_t slot = MB_NET_MAX_NEIGH;
    for (size_t i = 0U; i < MB_NET_MAX_NEIGH; i++) {
        if (ns->neigh6[i].active && ns->neigh6[i].ifindex == ifindex &&
            memcmp(ns->neigh6[i].ip, next_hop, 16U) == 0) {
            if (ns->neigh6[i].reachable) {
                memcpy(dst_mac, ns->neigh6[i].mac, 6U);
                have_mac = true;
            }
            slot = i;
            break;
        }
        if (!ns->neigh6[i].active && slot == MB_NET_MAX_NEIGH) {
            slot = i;
        }
    }
    if (!have_mac) {
        if (slot == MB_NET_MAX_NEIGH) {
            slot = 0U;
        }
        ns->neigh6[slot].active = true;
        memcpy(ns->neigh6[slot].ip, next_hop, 16U);
        ns->neigh6[slot].ifindex = ifindex;
        ns->neigh6[slot].reachable = false;
        old_pending = MB_TAKE(ns->neigh6[slot].pending);
        ns->neigh6[slot].pending = MB_TAKE(pkt);
        if (ns->neigh6[slot].last_req_ms == 0ULL || now_ms >= ns->neigh6[slot].last_req_ms + 200U) {
            ns->neigh6[slot].last_req_ms = now_ms;
            need_ns = true;
        }
    }
    mb_spin_unlock(&ns->neigh_lock);

    if (old_pending != nullptr) {
        mb_pkt_free(old_pending);
    }
    if (have_mac) {
        return net_send_eth_pkt(ns, ifindex, dst_mac, MB_ETHERTYPE_IPV6, pkt);
    }
    if (need_ns) {
        net_send_ndp_ns(ns, ifindex, src_ip, next_hop);
    }
    return MB_OK;
}

/* ---------------- NIC Attachment, Forced Unbind, & Timer ---------------- */

static void net_on_nic_detach(void *MB_NULLABLE ctx) {
    net_nic_cb_ctx_t *nc = (net_nic_cb_ctx_t *)ctx;
    if (nc == nullptr || nc->ns == nullptr) {
        return;
    }
    mb_netstack_t *ns = nc->ns;
    uint32_t downed_ifindex = 0U;
    mb_spin_lock(&ns->stack_lock);
    for (size_t i = 0U; i < MB_NET_MAX_IFACES; i++) {
        if (ns->ifaces[i].active && ns->ifaces[i].info.index == nc->ifindex) {
            downed_ifindex = ns->ifaces[i].info.index;
            ns->ifaces[i].nic = nullptr;
            ns->ifaces[i].info.link_up = false;
            ns->ifaces[i].info.flags &= ~(NET_IFF_UP | NET_IFF_RUNNING);
            break;
        }
    }
    mb_spin_unlock(&ns->stack_lock);

    if (downed_ifindex != 0U) {
        mb_net_transport_on_iface_down(ns, downed_ifindex);
    }
}

void mb_netstack_attach_nic(mb_netstack_t *MB_NONNULL ns, mb_nic_dev_t *MB_NONNULL nic)
    MB_REQUIRES(!&ns->stack_lock) {
    uint8_t mac[6] = {};
    mb_nic_get_mac(nic, mac);
    const char *ifname = mb_nic_name(nic);
    uint32_t ifindex = 0U;
    net_nic_cb_ctx_t *cb_ctx = nullptr;

    mb_spin_lock(&ns->stack_lock);
    for (size_t i = 0U; i < MB_NET_MAX_IFACES; i++) {
        if (!ns->ifaces[i].active) {
            net_iface_t *ifc = &ns->ifaces[i];
            memset(ifc, 0, sizeof(*ifc));
            ifc->active = true;
            ifc->nic = nic;
            ifc->home_ns = ns;
            ifc->info.index = (uint32_t)(i + 1U);
            ifindex = ifc->info.index;
            ifc->cb_ctx = (net_nic_cb_ctx_t){ .ns = ns, .ifindex = ifindex };
            cb_ctx = &ifc->cb_ctx;
            ifc->info.kind = MB_IF_ETHERNET;
            size_t nl = strnlen(ifname, sizeof(ifc->info.name) - 1U);
            memcpy(ifc->info.name, ifname, nl + 1U);
            memcpy(ifc->info.mac, mac, 6U);
            ifc->info.flags = NET_IFF_UP | NET_IFF_BROADCAST | NET_IFF_RUNNING | NET_IFF_SIMPLEX |
                              NET_IFF_MULTICAST;
            ifc->info.mtu = 1500U;
            ifc->info.link_up = mb_nic_link_up(nic);
            ifc->next_rs_ms = mb_net_now_ms() + 100U;
            break;
        }
    }
    mb_spin_unlock(&ns->stack_lock);

    if (ifindex == 0U || cb_ctx == nullptr) {
        return;
    }

    uint8_t ll_prefix[8] = { 0xfeU, 0x80U, 0U, 0U, 0U, 0U, 0U, 0U };
    uint8_t ll6[16];
    make_eui64_addr(ll6, ll_prefix, mac);
    (void)mb_net_iface_add_addr6(ns, ifname, ll6, 64U);

    mb_nic_set_callbacks(nic, net_rx_from_nic, net_on_nic_detach, cb_ctx);
    mb_logf("netstack: attached %s (ifindex=%u mac=%02x:%02x:%02x:%02x:%02x:%02x)\n", ifname,
            (unsigned int)ifindex, mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]);
}

mb_errno_t mb_net_force_unbind_nic(mb_netstack_t *MB_NONNULL ns,
                                   uint32_t *MB_NULLABLE out_remaining_grants)
    MB_REQUIRES(!&ns->stack_lock) {
    mb_nic_dev_t *nic = nullptr;
    mb_spin_lock(&ns->stack_lock);
    for (size_t i = 0U; i < MB_NET_MAX_IFACES; i++) {
        if (ns->ifaces[i].active && ns->ifaces[i].nic != nullptr) {
            nic = ns->ifaces[i].nic;
            break;
        }
    }
    mb_spin_unlock(&ns->stack_lock);
    if (nic == nullptr) {
        return MB_ENXIO;
    }
    return mb_nic_force_unbind(nic, out_remaining_grants);
}

static void net_tick_one_stack(mb_netstack_t *MB_NONNULL ns, uint64_t now_ms)
    MB_REQUIRES(!&ns->stack_lock) {
    if (!ns->initialized || atomic_load_explicit(&ns->dying, memory_order_acquire)) {
        return;
    }
    uint32_t rs_ifindex = 0U;
    mb_spin_lock(&ns->stack_lock);
    for (size_t i = 0U; i < MB_NET_MAX_IFACES; i++) {
        net_iface_t *ifc = &ns->ifaces[i];
        if (ifc->active && ifc->info.kind == MB_IF_ETHERNET && ifc->nic != nullptr &&
            !ifc->ra_received && ifc->rs_sent < 3U && now_ms >= ifc->next_rs_ms) {
            rs_ifindex = ifc->info.index;
            ifc->rs_sent++;
            ifc->next_rs_ms = now_ms + 800U;
            break;
        }
    }
    mb_spin_unlock(&ns->stack_lock);

    if (rs_ifindex != 0U) {
        net_send_ndp_rs(ns, rs_ifindex);
    }

    mb_net_transport_timer_tick(ns, now_ms);
}

void mb_netstack_timer_tick(void) MB_REQUIRES(!&g_vnet_lock) {
    uint64_t now_ms = mb_net_now_ms();
    net_tick_one_stack(&g_netstack0, now_ms);

    mb_netstack_t *snap[NET_MAX_VNETS] = {};
    size_t n = 0U;
    mb_spin_lock(&g_vnet_lock);
    for (size_t i = 0U; i < NET_MAX_VNETS; i++) {
        if (g_vnets[i] != nullptr && !g_vnets[i]->is_default &&
            !atomic_load_explicit(&g_vnets[i]->dying, memory_order_acquire)) {
            if (mb_ref_acquire_unless_zero(&g_vnets[i]->refs)) {
                snap[n++] = g_vnets[i];
            }
        }
    }
    mb_spin_unlock(&g_vnet_lock);

    for (size_t i = 0U; i < n; i++) {
        net_tick_one_stack(snap[i], now_ms);
        mb_netstack_release(snap[i]);
    }
}

static void net_timer_thread(void *MB_NULLABLE arg) MB_REQUIRES(!&g_vnet_lock) {
    (void)arg;
    mb_sleepable_t can_sleep = {};
    mb_sleepable_acquire(&can_sleep);
    for (;;) {
        mb_sleep_ms(10ULL, &can_sleep);
        mb_netstack_timer_tick();
    }
}

void mb_netstack_start_timer(mb_netstack_t *MB_NONNULL ns) {
    if (ns->timer_started) {
        return;
    }
    ns->timer_started = true;
    (void)mb_thread_spawn("net-timer", net_timer_thread, ns, MB_PRIO_NORMAL, 0U, nullptr);
}

static void netstack_init_common(mb_netstack_t *MB_NONNULL ns, uint32_t vnet_id, bool is_default) {
    memset(ns, 0, sizeof(*ns));
    mb_ref_init(&ns->refs, 1U);
    ns->vnet_id = vnet_id;
    ns->is_default = is_default;
    atomic_init(&ns->dying, false);
    atomic_init(&ns->ip4_id, 1U);
    mb_spin_init_rank(&ns->stack_lock, MB_RANK_NET_STACK);
    mb_spin_init_rank(&ns->route_lock, MB_RANK_NET_ROUTE);
    mb_spin_init_rank(&ns->neigh_lock, MB_RANK_NET_NEIGH);
    mb_spin_init_rank(&ns->lo_lock, MB_RANK_NET_NIC);
    atomic_init(&ns->route_snap, nullptr);

    mb_spin_lock(&ns->stack_lock);
    memcpy(ns->default_tcp_cc, "cubic", 6U);
    net_iface_t *lo = &ns->ifaces[0];
    lo->active = true;
    lo->home_ns = ns;
    lo->info.index = 1U;
    lo->info.kind = MB_IF_LOOPBACK;
    memcpy(lo->info.name, "lo0", 4U);
    lo->info.flags = NET_IFF_UP | NET_IFF_LOOPBACK | NET_IFF_RUNNING | NET_IFF_MULTICAST;
    lo->info.mtu = 16384U;
    lo->info.link_up = true;
    mb_spin_unlock(&ns->stack_lock);

    (void)mb_net_iface_add_addr4(ns, "lo0", 0x0100007fU, 0x000000ffU, 0U);
    uint8_t lo6[16] = { 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1U };
    (void)mb_net_iface_add_addr6(ns, "lo0", lo6, 128U);
    uint8_t lo_ll6[16] = { 0xfeU, 0x80U, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1U };
    (void)mb_net_iface_add_addr6(ns, "lo0", lo_ll6, 64U);

    ns->initialized = true;
}

void mb_netstack_init_default(void) MB_REQUIRES(!&g_vnet_lock) {
    if (g_netstack0.initialized) {
        return;
    }
    netstack_init_common(&g_netstack0, 0U, true);
    mb_spin_lock(&g_vnet_lock);
    g_vnets[0] = &g_netstack0;
    mb_spin_unlock(&g_vnet_lock);
}

mb_netstack_t *MB_NONNULL mb_netstack_default(void) MB_REQUIRES(!&g_vnet_lock) {
    if (!g_netstack0.initialized) {
        mb_netstack_init_default();
    }
    return &g_netstack0;
}

mb_errno_t mb_netstack_create(mb_netstack_t *MB_NULLABLE *MB_NONNULL out)
    MB_REQUIRES(!&g_vnet_lock) {
    if (!g_netstack0.initialized) {
        mb_netstack_init_default();
    }
    mb_netstack_t *ns = (mb_netstack_t *)mb_kmalloc(sizeof(mb_netstack_t), alignof(mb_netstack_t));
    if (ns == nullptr) {
        return MB_ENOMEM;
    }
    uint32_t vid = 0U;
    size_t slot = NET_MAX_VNETS;
    mb_spin_lock(&g_vnet_lock);
    for (size_t i = 1U; i < NET_MAX_VNETS; i++) {
        if (g_vnets[i] == nullptr) {
            slot = i;
            vid = g_next_vnet_id++;
            g_vnets[i] = ns;
            break;
        }
    }
    mb_spin_unlock(&g_vnet_lock);
    if (slot == NET_MAX_VNETS) {
        mb_kfree(ns, sizeof(mb_netstack_t), alignof(mb_netstack_t));
        return MB_ENOSPC;
    }
    netstack_init_common(ns, vid, false);
    *out = ns;
    return MB_OK;
}

void mb_netstack_retain(mb_netstack_t *MB_NONNULL ns) {
    if (ns->is_default) {
        return;
    }
    mb_ref_acquire(&ns->refs);
}

void mb_netstack_release(mb_netstack_t *MB_NONNULL ns) MB_REQUIRES(!&g_vnet_lock) {
    if (ns->is_default) {
        return;
    }
    if (!mb_ref_release(&ns->refs)) {
        return;
    }
    atomic_store_explicit(&ns->dying, true, memory_order_release);
    mb_spin_lock(&g_vnet_lock);
    for (size_t i = 1U; i < NET_MAX_VNETS; i++) {
        if (g_vnets[i] == ns) {
            g_vnets[i] = nullptr;
            break;
        }
    }
    mb_spin_unlock(&g_vnet_lock);

    mb_net_transport_abort_netstack(ns);
    mb_netstack_return_ifaces(ns);

    /* Free queued loopback/veth packets & epoch route snapshot. */
    mb_spin_lock(&ns->lo_lock);
    while (ns->lo_count > 0U) {
        mb_packet_t *p = ns->lo_q[ns->lo_head].pkt;
        ns->lo_q[ns->lo_head].pkt = nullptr;
        ns->lo_head = (ns->lo_head + 1U) % NET_LO_Q_CAP;
        ns->lo_count--;
        if (p != nullptr) {
            mb_pkt_free(p);
        }
    }
    while (ns->veth_count > 0U) {
        mb_packet_t *p = ns->veth_q[ns->veth_head].pkt;
        ns->veth_q[ns->veth_head].pkt = nullptr;
        ns->veth_head = (ns->veth_head + 1U) % NET_VETH_Q_CAP;
        ns->veth_count--;
        if (p != nullptr) {
            mb_pkt_free(p);
        }
    }
    mb_spin_unlock(&ns->lo_lock);

    /* Free any epair endpoints still owned exclusively by this dying VNET. */
    net_epair_t *drop_eps[MB_NET_MAX_IFACES] = {};
    size_t ndrop = 0U;
    mb_spin_lock(&ns->stack_lock);
    for (size_t i = 0U; i < MB_NET_MAX_IFACES; i++) {
        if (ns->ifaces[i].active && ns->ifaces[i].epair != nullptr) {
            drop_eps[ndrop++] = ns->ifaces[i].epair;
            ns->ifaces[i].epair = nullptr;
            ns->ifaces[i].active = false;
        }
    }
    mb_spin_unlock(&ns->stack_lock);
    for (size_t i = 0U; i < ndrop; i++) {
        mb_spin_lock(&drop_eps[i]->lock);
        drop_eps[i]->alive = false;
        drop_eps[i]->end_ns[0] = nullptr;
        drop_eps[i]->end_ns[1] = nullptr;
        mb_spin_unlock(&drop_eps[i]->lock);
        net_epair_release(drop_eps[i]);
    }

    net_route_snap_t *rs = atomic_exchange_explicit(&ns->route_snap, nullptr, memory_order_acq_rel);
    if (rs != nullptr) {
        mb_kern_epoch_retire(&rs->rcu, route_snap_free_cb);
    }
    mb_kfree(ns, sizeof(mb_netstack_t), alignof(mb_netstack_t));
}

uint32_t mb_netstack_id(const mb_netstack_t *MB_NONNULL ns) {
    return ns->vnet_id;
}

static void net_clear_iface_routes_and_neigh(mb_netstack_t *MB_NONNULL ns, uint32_t ifindex)
    MB_REQUIRES(!&ns->route_lock) MB_REQUIRES(!&ns->neigh_lock) {
    mb_spin_lock(&ns->route_lock);
    net_route_snap_t *old = atomic_load_explicit(&ns->route_snap, memory_order_relaxed);
    if (old != nullptr) {
        net_route_snap_t *nsnap =
            (net_route_snap_t *)mb_kmalloc(sizeof(net_route_snap_t), alignof(net_route_snap_t));
        if (nsnap != nullptr) {
            memset(nsnap, 0, sizeof(*nsnap));
            for (size_t i = 0U; i < old->n4; i++) {
                if (old->r4[i].ifindex != ifindex) {
                    nsnap->r4[nsnap->n4++] = old->r4[i];
                }
            }
            for (size_t i = 0U; i < old->n6; i++) {
                if (old->r6[i].ifindex != ifindex) {
                    nsnap->r6[nsnap->n6++] = old->r6[i];
                }
            }
            atomic_store_explicit(&ns->route_snap, nsnap, memory_order_release);
            mb_kern_epoch_retire(&old->rcu, route_snap_free_cb);
        }
    }
    mb_spin_unlock(&ns->route_lock);

    mb_spin_lock(&ns->neigh_lock);
    for (size_t i = 0U; i < MB_NET_MAX_NEIGH; i++) {
        if (ns->neigh4[i].active && ns->neigh4[i].ifindex == ifindex) {
            ns->neigh4[i].active = false;
            if (ns->neigh4[i].pending != nullptr) {
                mb_pkt_free(ns->neigh4[i].pending);
                ns->neigh4[i].pending = nullptr;
            }
        }
        if (ns->neigh6[i].active && ns->neigh6[i].ifindex == ifindex) {
            ns->neigh6[i].active = false;
            if (ns->neigh6[i].pending != nullptr) {
                mb_pkt_free(ns->neigh6[i].pending);
                ns->neigh6[i].pending = nullptr;
            }
        }
    }
    mb_spin_unlock(&ns->neigh_lock);
}

mb_errno_t mb_netstack_create_epair(mb_netstack_t *MB_NONNULL ns, char *MB_NONNULL out_a_name,
                                    size_t a_cap, char *MB_NULLABLE out_b_name, size_t b_cap)
    MB_REQUIRES(!&ns->stack_lock) {
    net_epair_t *ep = (net_epair_t *)mb_kmalloc(sizeof(net_epair_t), alignof(net_epair_t));
    if (ep == nullptr) {
        return MB_ENOMEM;
    }
    memset(ep, 0, sizeof(*ep));
    mb_ref_init(&ep->refs, 2U); /* one ref per endpoint interface */
    mb_spin_init_rank(&ep->lock, MB_RANK_NET_NIC);
    ep->alive = true;
    ep->unit = atomic_fetch_add_explicit(&g_next_epair_unit, 1U, memory_order_relaxed);

    char name_a[16];
    char name_b[16];
    (void)mb_snprintf(name_a, sizeof(name_a), "epair%ua", (unsigned int)ep->unit);
    (void)mb_snprintf(name_b, sizeof(name_b), "epair%ub", (unsigned int)ep->unit);
    uint8_t mac_a[6] = { 0x02U, 0x6dU, 0x62U, (uint8_t)(ep->unit >> 8), (uint8_t)ep->unit, 0x0aU };
    uint8_t mac_b[6] = { 0x02U, 0x6dU, 0x62U, (uint8_t)(ep->unit >> 8), (uint8_t)ep->unit, 0x0bU };

    size_t sa = MB_NET_MAX_IFACES;
    size_t sb = MB_NET_MAX_IFACES;
    mb_spin_lock(&ns->stack_lock);
    for (size_t i = 0U; i < MB_NET_MAX_IFACES; i++) {
        if (!ns->ifaces[i].active) {
            if (sa == MB_NET_MAX_IFACES) {
                sa = i;
            } else {
                sb = i;
                break;
            }
        }
    }
    if (sa == MB_NET_MAX_IFACES || sb == MB_NET_MAX_IFACES) {
        mb_spin_unlock(&ns->stack_lock);
        mb_kfree(ep, sizeof(net_epair_t), alignof(net_epair_t));
        return MB_ENOSPC;
    }

    for (size_t side = 0U; side < 2U; side++) {
        size_t slot = (side == 0U) ? sa : sb;
        const char *nm = (side == 0U) ? name_a : name_b;
        const uint8_t *mac = (side == 0U) ? mac_a : mac_b;
        net_iface_t *ifc = &ns->ifaces[slot];
        memset(ifc, 0, sizeof(*ifc));
        ifc->active = true;
        ifc->home_ns = ns;
        ifc->epair = ep;
        ifc->epair_side = (uint8_t)side;
        ifc->info.index = (uint32_t)(slot + 1U);
        ifc->info.kind = MB_IF_ETHERNET;
        memcpy(ifc->info.name, nm, strnlen(nm, sizeof(ifc->info.name) - 1U) + 1U);
        memcpy(ifc->info.mac, mac, 6U);
        ifc->info.flags = NET_IFF_UP | NET_IFF_BROADCAST | NET_IFF_RUNNING | NET_IFF_SIMPLEX |
                          NET_IFF_MULTICAST;
        ifc->info.mtu = 1500U;
        ifc->info.link_up = true;
        ep->end_ns[side] = ns;
        ep->end_ifindex[side] = ifc->info.index;
    }
    mb_spin_unlock(&ns->stack_lock);

    uint8_t ll_prefix[8] = { 0xfeU, 0x80U, 0U, 0U, 0U, 0U, 0U, 0U };
    uint8_t ll6[16];
    make_eui64_addr(ll6, ll_prefix, mac_a);
    (void)mb_net_iface_add_addr6(ns, name_a, ll6, 64U);
    make_eui64_addr(ll6, ll_prefix, mac_b);
    (void)mb_net_iface_add_addr6(ns, name_b, ll6, 64U);

    (void)mb_snprintf(out_a_name, a_cap, "%s", name_a);
    if (out_b_name != nullptr && b_cap > 0U) {
        (void)mb_snprintf(out_b_name, b_cap, "%s", name_b);
    }
    return MB_OK;
}

mb_errno_t mb_netstack_destroy_iface(mb_netstack_t *MB_NONNULL ns, const char *MB_NONNULL name)
    MB_REQUIRES(!&ns->stack_lock) MB_REQUIRES(!&g_vnet_lock) {
    net_epair_t *ep = nullptr;
    uint32_t removed_idx = 0U;
    mb_spin_lock(&ns->stack_lock);
    for (size_t i = 0U; i < MB_NET_MAX_IFACES; i++) {
        if (ns->ifaces[i].active && strcmp(ns->ifaces[i].info.name, name) == 0) {
            if (ns->ifaces[i].epair == nullptr) {
                mb_spin_unlock(&ns->stack_lock);
                return MB_EINVAL; /* only cloned virtual interfaces can be destroyed */
            }
            ep = ns->ifaces[i].epair;
            removed_idx = ns->ifaces[i].info.index;
            ns->ifaces[i].epair = nullptr;
            ns->ifaces[i].active = false;
            break;
        }
    }
    mb_spin_unlock(&ns->stack_lock);
    if (ep == nullptr) {
        return MB_ENXIO;
    }
    net_clear_iface_routes_and_neigh(ns, removed_idx);

    /* Tear down peer endpoint as well (matching FreeBSD ifconfig epair0a destroy). */
    mb_netstack_t *peer_ns = nullptr;
    uint32_t peer_idx = 0U;
    mb_spin_lock(&ep->lock);
    ep->alive = false;
    for (size_t s = 0U; s < 2U; s++) {
        if (ep->end_ns[s] != nullptr && !(ep->end_ns[s] == ns && ep->end_ifindex[s] == removed_idx)) {
            peer_ns = ep->end_ns[s];
            peer_idx = ep->end_ifindex[s];
            mb_netstack_retain(peer_ns);
        }
        ep->end_ns[s] = nullptr;
        ep->end_ifindex[s] = 0U;
    }
    mb_spin_unlock(&ep->lock);
    net_epair_release(ep);

    if (peer_ns != nullptr) {
        bool detached_peer = false;
        mb_spin_lock(&peer_ns->stack_lock);
        for (size_t i = 0U; i < MB_NET_MAX_IFACES; i++) {
            if (peer_ns->ifaces[i].active && peer_ns->ifaces[i].epair == ep &&
                peer_ns->ifaces[i].info.index == peer_idx) {
                peer_ns->ifaces[i].epair = nullptr;
                peer_ns->ifaces[i].active = false;
                detached_peer = true;
                break;
            }
        }
        mb_spin_unlock(&peer_ns->stack_lock);
        if (detached_peer) {
            net_clear_iface_routes_and_neigh(peer_ns, peer_idx);
            net_epair_release(ep);
        }
        mb_netstack_release(peer_ns);
    }
    return MB_OK;
}

mb_errno_t mb_netstack_move_iface(mb_netstack_t *MB_NONNULL src_ns, const char *MB_NONNULL name,
                                  mb_netstack_t *MB_NONNULL dst_ns) {
    if (src_ns == dst_ns) {
        return MB_OK;
    }
    if (atomic_load_explicit(&dst_ns->dying, memory_order_acquire)) {
        return MB_EINVAL;
    }
    net_iface_t moved = {};
    bool found = false;
    uint32_t old_idx = 0U;

    mb_spin_lock(&src_ns->stack_lock);
    for (size_t i = 0U; i < MB_NET_MAX_IFACES; i++) {
        if (src_ns->ifaces[i].active && strcmp(src_ns->ifaces[i].info.name, name) == 0) {
            if (src_ns->ifaces[i].info.kind == MB_IF_LOOPBACK) {
                mb_spin_unlock(&src_ns->stack_lock);
                return MB_EINVAL;
            }
            moved = src_ns->ifaces[i];
            old_idx = moved.info.index;
            memset(&src_ns->ifaces[i], 0, sizeof(src_ns->ifaces[i]));
            found = true;
            break;
        }
    }
    mb_spin_unlock(&src_ns->stack_lock);
    if (!found) {
        return MB_ENXIO;
    }
    net_clear_iface_routes_and_neigh(src_ns, old_idx);

    /* Clear addresses when moving across VNETs (matching FreeBSD if_vmove), keeping link-local. */
    moved.info.n_addr4 = 0U;
    moved.info.n_addr6 = 0U;
    moved.info.flags &= ~NET_IFF_UP;

    uint32_t new_idx = 0U;
    net_nic_cb_ctx_t *new_cb = nullptr;
    mb_spin_lock(&dst_ns->stack_lock);
    bool dst_dying = atomic_load_explicit(&dst_ns->dying, memory_order_acquire);
    for (size_t i = 0U; !dst_dying && i < MB_NET_MAX_IFACES; i++) {
        if (!dst_ns->ifaces[i].active) {
            net_iface_t *dst = &dst_ns->ifaces[i];
            *dst = moved;
            dst->active = true;
            dst->info.index = (uint32_t)(i + 1U);
            new_idx = dst->info.index;
            dst->cb_ctx = (net_nic_cb_ctx_t){ .ns = dst_ns, .ifindex = new_idx };
            new_cb = &dst->cb_ctx;
            break;
        }
    }
    mb_spin_unlock(&dst_ns->stack_lock);

    if (new_idx == 0U) {
        /* Roll back into src_ns. */
        mb_spin_lock(&src_ns->stack_lock);
        for (size_t i = 0U; i < MB_NET_MAX_IFACES; i++) {
            if (!src_ns->ifaces[i].active) {
                src_ns->ifaces[i] = moved;
                src_ns->ifaces[i].active = true;
                src_ns->ifaces[i].info.index = (uint32_t)(i + 1U);
                break;
            }
        }
        mb_spin_unlock(&src_ns->stack_lock);
        return MB_ENOSPC;
    }

    if (moved.epair != nullptr) {
        mb_spin_lock(&moved.epair->lock);
        moved.epair->end_ns[moved.epair_side] = dst_ns;
        moved.epair->end_ifindex[moved.epair_side] = new_idx;
        mb_spin_unlock(&moved.epair->lock);
    }
    if (moved.nic != nullptr && new_cb != nullptr) {
        mb_nic_set_callbacks(moved.nic, net_rx_from_nic, net_on_nic_detach, new_cb);
    }

    uint8_t ll_prefix[8] = { 0xfeU, 0x80U, 0U, 0U, 0U, 0U, 0U, 0U };
    uint8_t ll6[16];
    make_eui64_addr(ll6, ll_prefix, moved.info.mac);
    (void)mb_net_iface_add_addr6(dst_ns, moved.info.name, ll6, 64U);
    return MB_OK;
}

void mb_netstack_return_ifaces(mb_netstack_t *MB_NONNULL ns) MB_REQUIRES(!&g_vnet_lock) {
    mb_spin_lock(&ns->stack_lock);
    atomic_store_explicit(&ns->dying, true, memory_order_release);
    mb_spin_unlock(&ns->stack_lock);
    for (;;) {
        char move_name[16] = {};
        mb_netstack_t *target = nullptr;
        mb_spin_lock(&ns->stack_lock);
        for (size_t i = 0U; i < MB_NET_MAX_IFACES; i++) {
            if (ns->ifaces[i].active && ns->ifaces[i].info.kind != MB_IF_LOOPBACK &&
                ns->ifaces[i].home_ns != nullptr && ns->ifaces[i].home_ns != ns) {
                memcpy(move_name, ns->ifaces[i].info.name, sizeof(move_name));
                target = ns->ifaces[i].home_ns;
                if (target->is_default) {
                    mb_netstack_retain(target);
                } else if (!mb_ref_acquire_unless_zero(&target->refs)) {
                    target = mb_netstack_default();
                    mb_netstack_retain(target);
                }
                break;
            }
        }
        mb_spin_unlock(&ns->stack_lock);
        if (target == nullptr) {
            break;
        }
        mb_errno_t err = mb_netstack_move_iface(ns, move_name, target);
        mb_netstack_release(target);
        if (mb_is_err(err)) {
            break;
        }
    }
}
