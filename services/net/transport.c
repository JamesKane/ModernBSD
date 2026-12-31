/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026, James R Kane */
/*
 * Layer 5 Transport Layer (TCP via lib/tcp NewReno+CUBIC, UDPv4/v6, RAW
 * ICMPv4/v6) plus AF_ROUTE and NETLINK_ROUTE control-plane handlers over
 * explicit mb_netstack_t (docs/lld/tcp.md, docs/lld/interfaces-and-routes.md).
 *
 * Lock discipline: g_pcb_lock (MB_RANK_NET_PCB = 21) is NEVER held across
 * mb_net_tx_ipv4()/mb_net_tx_ipv6() or mb_kq_notify_io() — outgoing segments
 * emitted via lib/tcp's callback are batched into local mb_packet_t arrays and
 * flushed after unlock so loopback delivery and WITNESS ordering are always
 * deadlock-free. Zero raw-boundary lines.
 */

#include "sock_priv.h"
#include <arch/platform.h>
#include <core/mem.h>
#include <mb/c23.h>
#include <mb/mem.h>
#include <services/event.h>
#include <services/pf.h>
#include <stdatomic.h>

constexpr size_t INET_MAX_PCBS = 128U;
constexpr size_t INET_TX_BATCH = 32U;
constexpr size_t INET_MAX_DGRAM_Q = 64U;

static inline uint32_t tr_bswap32(uint32_t v) {
    return ((v & 0x000000ffU) << 24) | ((v & 0x0000ff00U) << 8) | ((v & 0x00ff0000U) >> 8) |
           ((v & 0xff000000U) >> 24);
}

typedef struct dgram_node {
    uint8_t *MB_NULLABLE data;
    size_t len;
    mb_sockaddr_t src;
    struct dgram_node *MB_NULLABLE next;
} dgram_node_t;

typedef struct {
    bool is_v6;
    uint32_t src4;
    uint32_t dst4;
    uint8_t src6[16];
    uint8_t dst6[16];
    uint8_t proto;
    uint8_t ttl;
    mb_packet_t *MB_NONNULL pkt;
} tx_item_t;

typedef struct {
    bool is_v6;
    uint32_t src4;
    uint32_t dst4;
    uint8_t src6[16];
    uint8_t dst6[16];
    uint8_t ttl;
    tx_item_t items[INET_TX_BATCH];
    size_t count;
} tx_batch_t;

struct mb_inet_pcb {
    mb_refcount_t refs;
    bool in_table;
    bool closed;
    mb_netstack_t *MB_NONNULL ns;
    uint64_t serial;
    int domain; /* MB_AF_INET or MB_AF_INET6 */
    int type;   /* STREAM, DGRAM, RAW */
    int proto;  /* TCP, UDP, ICMP, ICMPV6, RAW */

    bool bound;
    bool listening;
    bool connected;
    bool connecting;
    bool shut_rd;
    bool shut_wr;
    int so_error;
    mb_sock_opts_t opts;

    uint32_t laddr4; /* network byte order */
    uint32_t faddr4;
    uint8_t laddr6[16];
    uint8_t faddr6[16];
    uint16_t lport; /* host byte order */
    uint16_t fport;
    uint16_t lo_peer_slot;

    mb_tcp_conn_t *MB_NULLABLE tcp;
    uint32_t accept_backlog;
    mb_inet_pcb_t *MB_NULLABLE parent_listener;
    mb_inet_pcb_t *MB_NULLABLE accept_head;
    mb_inet_pcb_t *MB_NULLABLE accept_tail;
    mb_inet_pcb_t *MB_NULLABLE accept_next;
    uint32_t accept_count;
    bool queued_for_accept;

    dgram_node_t *MB_NULLABLE dq_head;
    dgram_node_t *MB_NULLABLE dq_tail;
    size_t dq_count;
    size_t dq_bytes;

    mb_wait_list_t rx_waiters;
    mb_wait_list_t tx_waiters;
    mb_wait_list_t conn_waiters;
};

static mb_spinlock_t g_pcb_lock = MB_SPINLOCK_INIT_RANK(MB_RANK_NET_PCB);
static mb_inet_pcb_t *MB_NULLABLE g_pcbs[INET_MAX_PCBS] MB_GUARDED_BY(g_pcb_lock);
static uint16_t g_next_ephemeral MB_GUARDED_BY(g_pcb_lock) = 49152U;
static atomic_uint_least32_t g_isn_seed = 0x13579bdfU;

/* Lock-free 16-slot pool for tx_batch_t (avoids kmalloc+poison on every send/recv/rx). */
constexpr size_t TXB_POOL_SLOTS = 16U;
static tx_batch_t g_txb_pool[TXB_POOL_SLOTS];
static atomic_uint_least32_t g_txb_mask = 0U;

static tx_batch_t *MB_NULLABLE txb_alloc(void) {
    uint32_t cur = atomic_load_explicit(&g_txb_mask, memory_order_relaxed);
    while (cur != ((1U << TXB_POOL_SLOTS) - 1U)) {
        uint32_t slot = (uint32_t)__builtin_ctz(~cur & ((1U << TXB_POOL_SLOTS) - 1U));
        if (atomic_compare_exchange_weak_explicit(&g_txb_mask, &cur, cur | (1U << slot),
                                                  memory_order_acquire, memory_order_relaxed)) {
            return &g_txb_pool[slot];
        }
    }
    return (tx_batch_t *)mb_kmalloc(sizeof(tx_batch_t), alignof(tx_batch_t));
}

static void txb_free(tx_batch_t *MB_NULLABLE tx) {
    if (tx == nullptr) {
        return;
    }
    if (tx >= &g_txb_pool[0] && tx < &g_txb_pool[TXB_POOL_SLOTS]) {
        uint32_t slot = (uint32_t)(tx - &g_txb_pool[0]);
        atomic_fetch_and_explicit(&g_txb_mask, ~(1U << slot), memory_order_release);
        return;
    }
    txb_free(tx);
}

/* ---------------- Helpers ---------------- */

static bool ip6_is_zero(const uint8_t a[static 16]) {
    for (size_t i = 0U; i < 16U; i++) {
        if (a[i] != 0U) {
            return false;
        }
    }
    return true;
}

static bool ip6_is_v4mapped(const uint8_t a[static 16], uint32_t *MB_NULLABLE out_v4) {
    for (size_t i = 0U; i < 10U; i++) {
        if (a[i] != 0U) {
            return false;
        }
    }
    if (a[10] != 0xffU || a[11] != 0xffU) {
        return false;
    }
    if (out_v4 != nullptr) {
        memcpy(out_v4, a + 12, 4U);
    }
    return true;
}

static void make_v4mapped(uint8_t dst6[static 16], uint32_t ip4_be) {
    memset(dst6, 0, 10U);
    dst6[10] = 0xffU;
    dst6[11] = 0xffU;
    memcpy(dst6 + 12, &ip4_be, 4U);
}

static const mb_tcp_cc_ops_t *MB_NONNULL resolve_cc_ops(const char *MB_NONNULL name) {
    const mb_tcp_cc_ops_t *ops = mb_tcp_cc_by_name(name);
    return (ops != nullptr) ? ops : &mb_tcp_cc_cubic;
}

static uint32_t next_isn(void) {
    uint32_t x = atomic_fetch_add_explicit(&g_isn_seed, 64001U, memory_order_relaxed);
    return x ^ (uint32_t)(arch_ticks_now() & 0xffffffffU);
}

static uint16_t alloc_ephemeral_port_locked(const mb_netstack_t *MB_NONNULL ns, int domain,
                                            int proto) MB_REQUIRES(g_pcb_lock) {
    for (uint32_t tries = 0U; tries < 10000U; tries++) {
        uint16_t p = g_next_ephemeral++;
        if (g_next_ephemeral > 60999U || g_next_ephemeral < 49152U) {
            g_next_ephemeral = 49152U;
        }
        bool used = false;
        for (size_t i = 0U; i < INET_MAX_PCBS; i++) {
            mb_inet_pcb_t *o = g_pcbs[i];
            if (o != nullptr && o->ns == ns && o->domain == domain && o->proto == proto &&
                o->lport == p && !o->closed) {
                used = true;
                break;
            }
        }
        if (!used) {
            return p;
        }
    }
    return 49152U;
}

static void tx_batch_init_for_pcb(tx_batch_t *MB_NONNULL b, const mb_inet_pcb_t *MB_NONNULL pcb) {
    b->count = 0U;
    bool use_v6 = (pcb->domain == MB_AF_INET6) && !ip6_is_v4mapped(pcb->faddr6, nullptr);
    b->is_v6 = use_v6;
    if (use_v6) {
        memcpy(b->src6, pcb->laddr6, 16U);
        memcpy(b->dst6, pcb->faddr6, 16U);
    } else if (pcb->domain == MB_AF_INET6) {
        (void)ip6_is_v4mapped(pcb->laddr6, &b->src4);
        (void)ip6_is_v4mapped(pcb->faddr6, &b->dst4);
    } else {
        b->src4 = pcb->laddr4;
        b->dst4 = pcb->faddr4;
    }
    b->ttl = pcb->opts.ttl;
}

static void tcp_emit_cb(void *MB_NULLABLE ctx, const mb_tcp_hdr_t *MB_NONNULL hdr,
                        const uint8_t *MB_NULLABLE payload, size_t len) {
    tx_batch_t *b = (tx_batch_t *)ctx;
    if (b == nullptr || b->count >= INET_TX_BATCH) {
        return;
    }
    mb_packet_t *pkt = mb_pkt_alloc(64U + len);
    if (pkt == nullptr) {
        return;
    }
    uint8_t *buf = mb_pkt_data(pkt);
    size_t hlen = 0U;
    if (mb_is_err(mb_write_tcp_hdr(buf, 64U, hdr, &hlen))) {
        mb_pkt_free(pkt);
        return;
    }
    if (len > 0U && payload != nullptr) {
        memcpy(buf + hlen, payload, len);
    }
    size_t seg_len = hlen + len;
    uint16_t csum = 0U;
    bool is_lo4 = (!b->is_v6 && (tr_bswap32(b->dst4) >> 24) == 127U);
    if (!is_lo4) {
        if (b->is_v6) {
            csum = mb_inet_pseudo6_cksum(b->src6, b->dst6, MB_IPPROTO_TCP, buf, seg_len);
        } else {
            csum = mb_inet_pseudo4_cksum(b->src4, b->dst4, MB_IPPROTO_TCP, buf, seg_len);
        }
    }
    mb_be16_write(buf + 16, csum);
    pkt->len = (uint32_t)seg_len;

    tx_item_t *it = &b->items[b->count++];
    memset(it, 0, sizeof(*it));
    it->is_v6 = b->is_v6;
    it->src4 = b->src4;
    it->dst4 = b->dst4;
    memcpy(it->src6, b->src6, 16U);
    memcpy(it->dst6, b->dst6, 16U);
    it->proto = MB_IPPROTO_TCP;
    it->ttl = b->ttl;
    it->pkt = pkt;
}

static void tx_batch_flush(mb_netstack_t *MB_NONNULL ns, tx_batch_t *MB_NONNULL b) {
    for (size_t i = 0U; i < b->count; i++) {
        if (b->items[i].is_v6) {
            (void)mb_net_tx_ipv6(ns, b->items[i].src6, b->items[i].dst6, b->items[i].proto,
                                 b->items[i].ttl, b->items[i].pkt);
        } else {
            (void)mb_net_tx_ipv4(ns, b->items[i].src4, b->items[i].dst4, b->items[i].proto,
                                 b->items[i].ttl, b->items[i].pkt);
        }
    }
    b->count = 0U;
}

static void pcb_free_dgrams(dgram_node_t *MB_NULLABLE head) {
    while (head != nullptr) {
        dgram_node_t *nxt = head->next;
        if (head->data != nullptr && head->len > 0U) {
            mb_kfree(head->data, head->len, 64U);
        }
        mb_kfree(head, sizeof(*head), alignof(dgram_node_t));
        head = nxt;
    }
}

static void pcb_build_rst(tx_batch_t *MB_NONNULL b, bool is_v6, uint32_t s4, uint32_t d4,
                          const uint8_t *MB_NULLABLE s6, const uint8_t *MB_NULLABLE d6,
                          const mb_tcp_hdr_t *MB_NONNULL in_th, size_t payload_len) {
    if ((in_th->flags & MB_TCP_RST) != 0U) {
        return;
    }
    memset(b, 0, sizeof(*b));
    b->is_v6 = is_v6;
    b->src4 = s4;
    b->dst4 = d4;
    if (s6 != nullptr) {
        memcpy(b->src6, s6, 16U);
    }
    if (d6 != nullptr) {
        memcpy(b->dst6, d6, 16U);
    }
    b->ttl = 64U;

    mb_tcp_hdr_t rh = {
        .src_port = in_th->dst_port,
        .dst_port = in_th->src_port,
        .flags = MB_TCP_RST,
        .window = 0U,
    };
    if ((in_th->flags & MB_TCP_ACK) != 0U) {
        rh.seq = in_th->ack;
    } else {
        uint32_t seg_len = (uint32_t)payload_len + (((in_th->flags & MB_TCP_SYN) != 0U) ? 1U : 0U) +
                           (((in_th->flags & MB_TCP_FIN) != 0U) ? 1U : 0U);
        rh.ack = in_th->seq + seg_len;
        rh.flags = (uint8_t)(MB_TCP_RST | MB_TCP_ACK);
    }
    tcp_emit_cb(b, &rh, nullptr, 0U);
}

/* ---------------- PCB Lifecycle ---------------- */

/* Lock-free pool of 4 mb_tcp_conn_t buffers (avoids 310 KiB kmap+TLB shootdown per socket). */
constexpr size_t TCP_CONN_POOL_SZ = 4U;
static mb_tcp_conn_t g_tcp_conn_pool[TCP_CONN_POOL_SZ];
static atomic_uint_least32_t g_tcp_conn_mask = 0U;

static mb_tcp_conn_t *MB_NULLABLE tcp_conn_alloc(void) {
    uint32_t cur = atomic_load_explicit(&g_tcp_conn_mask, memory_order_relaxed);
    while (cur != ((1U << TCP_CONN_POOL_SZ) - 1U)) {
        uint32_t free_bits = ~cur & ((1U << TCP_CONN_POOL_SZ) - 1U);
        uint32_t slot = (uint32_t)__builtin_ctz(free_bits);
        uint32_t next = cur | (1U << slot);
        if (atomic_compare_exchange_weak_explicit(&g_tcp_conn_mask, &cur, next,
                                                  memory_order_acquire, memory_order_relaxed)) {
            return &g_tcp_conn_pool[slot];
        }
    }
    return (mb_tcp_conn_t *)mb_kmalloc(sizeof(mb_tcp_conn_t), alignof(mb_tcp_conn_t));
}

static void tcp_conn_free(mb_tcp_conn_t *MB_NONNULL c) {
    for (size_t i = 0U; i < TCP_CONN_POOL_SZ; i++) {
        if (c == &g_tcp_conn_pool[i]) {
            atomic_fetch_and_explicit(&g_tcp_conn_mask, ~(1U << (uint32_t)i),
                                      memory_order_release);
            return;
        }
    }
    mb_kfree(c, sizeof(mb_tcp_conn_t), alignof(mb_tcp_conn_t));
}

mb_errno_t mb_inet_pcb_create(mb_netstack_t *MB_NONNULL ns, int domain, int type, int protocol,
                              uint64_t serial, mb_inet_pcb_t *MB_NULLABLE *MB_NONNULL out)
    MB_REQUIRES(!&g_pcb_lock) {
    int proto = protocol;
    if (type == MB_SOCK_STREAM) {
        if (proto != 0 && proto != MB_IPPROTO_TCP) {
            return MB_EPROTONOSUPPORT;
        }
        proto = MB_IPPROTO_TCP;
    } else if (type == MB_SOCK_DGRAM) {
        if (proto != 0 && proto != MB_IPPROTO_UDP) {
            return MB_EPROTONOSUPPORT;
        }
        proto = MB_IPPROTO_UDP;
    } else if (type == MB_SOCK_RAW) {
        if (proto == 0) {
            proto = (domain == MB_AF_INET6) ? MB_IPPROTO_ICMPV6 : MB_IPPROTO_ICMP;
        }
    } else {
        return MB_EPROTOTYPE;
    }

    mb_inet_pcb_t *pcb = (mb_inet_pcb_t *)mb_kmalloc(sizeof(*pcb), alignof(mb_inet_pcb_t));
    if (pcb == nullptr) {
        return MB_ENOMEM;
    }
    memset(pcb, 0, sizeof(*pcb));
    mb_ref_init(&pcb->refs, 1U);
    pcb->ns = ns;
    pcb->serial = serial;
    pcb->domain = domain;
    pcb->type = type;
    pcb->proto = proto;
    pcb->opts.ttl = 64U;
    pcb->opts.v6only = (domain == MB_AF_INET6);
    pcb->opts.maxseg = (domain == MB_AF_INET6) ? 1440U : 1460U;
    pcb->opts.hdrincl = (type == MB_SOCK_RAW && proto == 255 /* IPPROTO_RAW */);
    const char *def_cc = mb_net_get_default_tcp_cc(ns);
    size_t cclen = strnlen(def_cc, sizeof(pcb->opts.tcp_cc) - 1U);
    memcpy(pcb->opts.tcp_cc, def_cc, cclen + 1U);

    mb_wait_list_init(&pcb->rx_waiters);
    mb_wait_list_init(&pcb->tx_waiters);
    mb_wait_list_init(&pcb->conn_waiters);

    if (type == MB_SOCK_STREAM) {
        pcb->tcp = tcp_conn_alloc();
        if (pcb->tcp == nullptr) {
            mb_kfree(pcb, sizeof(*pcb), alignof(mb_inet_pcb_t));
            return MB_ENOMEM;
        }
        memset(pcb->tcp, 0, offsetof(mb_tcp_conn_t, snd_buf));
        pcb->tcp->snd_head = 0U;
        pcb->tcp->snd_len = 0U;
        pcb->tcp->rcv_head = 0U;
        pcb->tcp->rcv_len = 0U;
        for (size_t i = 0U; i < MB_TCP_OOO_SLOTS; i++) {
            pcb->tcp->ooo[i].used = false;
        }
    }

    mb_spin_lock(&g_pcb_lock);
    bool placed = false;
    for (size_t i = 0U; i < INET_MAX_PCBS; i++) {
        if (g_pcbs[i] == nullptr) {
            g_pcbs[i] = pcb;
            pcb->in_table = true;
            placed = true;
            break;
        }
    }
    mb_spin_unlock(&g_pcb_lock);

    if (!placed) {
        if (pcb->tcp != nullptr) {
            tcp_conn_free(pcb->tcp);
        }
        mb_kfree(pcb, sizeof(*pcb), alignof(mb_inet_pcb_t));
        return MB_ENFILE;
    }
    *out = pcb;
    return MB_OK;
}

void mb_inet_pcb_release(mb_inet_pcb_t *MB_NONNULL pcb) MB_REQUIRES(!&g_pcb_lock) {
    if (!mb_ref_release(&pcb->refs)) {
        return;
    }
    dgram_node_t *drop_q = nullptr;
    mb_spin_lock(&g_pcb_lock);
    if (pcb->in_table) {
        for (size_t i = 0U; i < INET_MAX_PCBS; i++) {
            if (g_pcbs[i] == pcb) {
                g_pcbs[i] = nullptr;
                break;
            }
        }
        pcb->in_table = false;
    }
    drop_q = pcb->dq_head;
    pcb->dq_head = nullptr;
    pcb->dq_tail = nullptr;
    mb_spin_unlock(&g_pcb_lock);

    pcb_free_dgrams(drop_q);
    if (pcb->tcp != nullptr) {
        tcp_conn_free(pcb->tcp);
        pcb->tcp = nullptr;
    }
    mb_kfree(pcb, sizeof(*pcb), alignof(mb_inet_pcb_t));
}

void mb_inet_pcb_close(mb_inet_pcb_t *MB_NONNULL pcb) MB_REQUIRES(!&g_pcb_lock) {
    tx_batch_t *tx = txb_alloc();
    if (tx != nullptr) {
        memset(tx, 0, sizeof(*tx));
    }
    dgram_node_t *drop_q = nullptr;
    mb_inet_pcb_t *drop_acc[16] = {};
    size_t ndrop_acc = 0U;
    mb_netstack_t *ns = pcb->ns;
    uint64_t now_ms = mb_net_now_ms();

    mb_spin_lock(&g_pcb_lock);
    pcb->closed = true;
    pcb->shut_rd = true;
    pcb->shut_wr = true;
    pcb->listening = false;
    drop_q = pcb->dq_head;
    pcb->dq_head = nullptr;
    pcb->dq_tail = nullptr;
    pcb->dq_count = 0U;
    pcb->dq_bytes = 0U;

    while (pcb->accept_head != nullptr && ndrop_acc < MB_ARRAY_LEN(drop_acc)) {
        mb_inet_pcb_t *ch = pcb->accept_head;
        pcb->accept_head = ch->accept_next;
        ch->accept_next = nullptr;
        ch->parent_listener = nullptr;
        drop_acc[ndrop_acc++] = ch;
    }
    pcb->accept_tail = nullptr;
    pcb->accept_count = 0U;

    if (pcb->tcp != nullptr && pcb->tcp->state != MB_TCP_CLOSED &&
        pcb->tcp->state != MB_TCP_LISTEN) {
        if (tx != nullptr) {
            tx_batch_init_for_pcb(tx, pcb);
            mb_tcp_shutdown_wr(pcb->tcp, now_ms, tcp_emit_cb, tx);
        }
        if (pcb->tcp->state != MB_TCP_CLOSED) {
            mb_ref_acquire(&pcb->refs);
        }
    } else if (pcb->in_table) {
        for (size_t i = 0U; i < INET_MAX_PCBS; i++) {
            if (g_pcbs[i] == pcb) {
                g_pcbs[i] = nullptr;
                break;
            }
        }
        pcb->in_table = false;
    }

    mb_wait_wake_all(&pcb->rx_waiters);
    mb_wait_wake_all(&pcb->tx_waiters);
    mb_wait_wake_all(&pcb->conn_waiters);
    mb_spin_unlock(&g_pcb_lock);

    if (tx != nullptr) {
        tx_batch_flush(ns, tx);
        txb_free(tx);
    }
    pcb_free_dgrams(drop_q);
    for (size_t i = 0U; i < ndrop_acc; i++) {
        mb_inet_pcb_close(drop_acc[i]);
        mb_inet_pcb_release(drop_acc[i]);
    }
    mb_kq_notify_io();
}

/* ---------------- Bind / Listen / Accept / Connect / Shutdown ---------------- */

mb_errno_t mb_inet_pcb_bind(mb_inet_pcb_t *MB_NONNULL pcb, const mb_sockaddr_t *MB_NONNULL addr)
    MB_REQUIRES(!&g_pcb_lock) {
    if (addr->family != (uint8_t)pcb->domain &&
        !(pcb->domain == MB_AF_INET && addr->family == 0U)) {
        return MB_EAFNOSUPPORT;
    }
    mb_spin_lock(&g_pcb_lock);
    uint16_t port = addr->port;
    if (port == 0U && pcb->type != MB_SOCK_RAW) {
        port = alloc_ephemeral_port_locked(pcb->ns, pcb->domain, pcb->proto);
    } else if (port != 0U && pcb->type != MB_SOCK_RAW) {
        for (size_t i = 0U; i < INET_MAX_PCBS; i++) {
            mb_inet_pcb_t *o = g_pcbs[i];
            if (o == nullptr || o == pcb || o->closed || o->ns != pcb->ns ||
                o->proto != pcb->proto || o->lport != port || !o->bound ||
                o->domain != pcb->domain) {
                continue;
            }
            bool same_addr = (pcb->domain == MB_AF_INET)
                                 ? (o->laddr4 == addr->addr4 || o->laddr4 == 0U ||
                                    addr->addr4 == 0U)
                                 : (memcmp(o->laddr6, addr->addr6, 16U) == 0 ||
                                    ip6_is_zero(o->laddr6) || ip6_is_zero(addr->addr6));
            if (same_addr) {
                bool allow = (pcb->opts.reuseport && o->opts.reuseport) ||
                             (pcb->opts.reuseaddr && o->opts.reuseaddr &&
                              (o->tcp == nullptr || o->tcp->state == MB_TCP_TIME_WAIT ||
                               (pcb->domain == MB_AF_INET && o->laddr4 != addr->addr4)));
                if (!allow) {
                    mb_spin_unlock(&g_pcb_lock);
                    return MB_EADDRINUSE;
                }
            }
        }
    }
    pcb->lport = port;
    if (pcb->domain == MB_AF_INET) {
        pcb->laddr4 = addr->addr4;
    } else {
        memcpy(pcb->laddr6, addr->addr6, 16U);
    }
    pcb->bound = true;
    mb_spin_unlock(&g_pcb_lock);
    return MB_OK;
}

mb_errno_t mb_inet_pcb_listen(mb_inet_pcb_t *MB_NONNULL pcb, int backlog)
    MB_REQUIRES(!&g_pcb_lock) {
    if (pcb->type != MB_SOCK_STREAM || pcb->tcp == nullptr) {
        return MB_EOPNOTSUPP;
    }
    mb_spin_lock(&g_pcb_lock);
    if (!pcb->bound) {
        pcb->lport = alloc_ephemeral_port_locked(pcb->ns, pcb->domain, pcb->proto);
        pcb->bound = true;
    }
    pcb->listening = true;
    pcb->accept_backlog = (backlog > 0) ? (uint32_t)backlog : 16U;
    pcb->tcp->state = MB_TCP_LISTEN;
    pcb->tcp->local_port = pcb->lport;
    mb_spin_unlock(&g_pcb_lock);
    return MB_OK;
}

mb_errno_t mb_inet_pcb_accept(mb_inet_pcb_t *MB_NONNULL pcb, bool nonblock,
                              mb_inet_pcb_t *MB_NULLABLE *MB_NONNULL out_child,
                              mb_sockaddr_t *MB_NULLABLE out_peer, mb_sleepable_t *MB_NONNULL ctx)
    MB_REQUIRES(ctx) MB_REQUIRES(!&g_pcb_lock) {
    for (;;) {
        bool sig_pending = mb_vfs_has_pending_signal();
        mb_spin_lock(&g_pcb_lock);
        if (!pcb->listening) {
            mb_spin_unlock(&g_pcb_lock);
            return MB_EINVAL;
        }
        if (pcb->accept_head != nullptr) {
            mb_inet_pcb_t *ch = pcb->accept_head;
            pcb->accept_head = ch->accept_next;
            if (pcb->accept_head == nullptr) {
                pcb->accept_tail = nullptr;
            }
            ch->accept_next = nullptr;
            ch->parent_listener = nullptr;
            if (pcb->accept_count > 0U) {
                pcb->accept_count--;
            }
            if (out_peer != nullptr) {
                memset(out_peer, 0, sizeof(*out_peer));
                out_peer->family = (uint8_t)ch->domain;
                out_peer->port = ch->fport;
                out_peer->addr4 = ch->faddr4;
                memcpy(out_peer->addr6, ch->faddr6, 16U);
            }
            mb_spin_unlock(&g_pcb_lock);
            *out_child = ch;
            return MB_OK;
        }
        if (pcb->closed) {
            mb_spin_unlock(&g_pcb_lock);
            return MB_EINVAL;
        }
        if (nonblock) {
            mb_spin_unlock(&g_pcb_lock);
            return MB_EAGAIN;
        }
        if (sig_pending) {
            mb_spin_unlock(&g_pcb_lock);
            return MB_EINTR;
        }
        mb_wait_sleep(&g_pcb_lock, &pcb->rx_waiters, 0ULL, ctx);
        mb_spin_unlock(&g_pcb_lock);
    }
}

mb_errno_t mb_inet_pcb_connect(mb_inet_pcb_t *MB_NONNULL pcb, const mb_sockaddr_t *MB_NONNULL addr,
                               bool nonblock, mb_sleepable_t *MB_NONNULL ctx)
    MB_REQUIRES(ctx) MB_REQUIRES(!&g_pcb_lock) {
    if (addr->family != (uint8_t)pcb->domain) {
        return MB_EAFNOSUPPORT;
    }

    bool dst_v4mapped = (pcb->domain == MB_AF_INET6) && ip6_is_v4mapped(addr->addr6, nullptr);
    uint32_t mapped_d4 = 0U;
    if (dst_v4mapped) {
        if (pcb->opts.v6only) {
            return MB_EHOSTUNREACH;
        }
        (void)ip6_is_v4mapped(addr->addr6, &mapped_d4);
    }

    uint32_t picked_src4 = 0U;
    uint8_t picked_src6[16] = {};
    if (pcb->domain == MB_AF_INET || dst_v4mapped) {
        uint32_t d4 = dst_v4mapped ? mapped_d4 : addr->addr4;
        if ((tr_bswap32(d4) >> 24) == 127U || d4 == 0U) {
            picked_src4 = 0x0100007fU;
        } else {
            mb_route4_entry_t rt = {};
            if (!mb_net_route4_lookup(pcb->ns, d4, &rt, &picked_src4)) {
                return MB_ENETUNREACH;
            }
        }
    } else {
        if (addr->addr6[15] == 1U && memcmp(addr->addr6, (const uint8_t[15]){ 0 }, 15U) == 0) {
            picked_src6[15] = 1U;
        } else {
            mb_route6_entry_t rt6 = {};
            if (!mb_net_route6_lookup(pcb->ns, addr->addr6, &rt6, picked_src6)) {
                return MB_ENETUNREACH;
            }
        }
    }

    if (pcb->type == MB_SOCK_DGRAM || pcb->type == MB_SOCK_RAW) {
        mb_spin_lock(&g_pcb_lock);
        if (!pcb->bound && pcb->type == MB_SOCK_DGRAM) {
            pcb->lport = alloc_ephemeral_port_locked(pcb->ns, pcb->domain, pcb->proto);
            pcb->bound = true;
        }
        if (pcb->domain == MB_AF_INET) {
            pcb->faddr4 = (addr->addr4 == 0U) ? 0x0100007fU : addr->addr4;
            if (pcb->laddr4 == 0U) {
                pcb->laddr4 = picked_src4;
            }
        } else {
            memcpy(pcb->faddr6, addr->addr6, 16U);
            if (ip6_is_zero(pcb->laddr6)) {
                if (dst_v4mapped) {
                    make_v4mapped(pcb->laddr6, picked_src4);
                } else {
                    memcpy(pcb->laddr6, picked_src6, 16U);
                }
            }
        }
        pcb->fport = addr->port;
        pcb->connected = true;
        mb_spin_unlock(&g_pcb_lock);
        return MB_OK;
    }

    if (pcb->tcp == nullptr || addr->port == 0U) {
        return MB_EADDRNOTAVAIL;
    }
    tx_batch_t *tx = txb_alloc();
    if (tx == nullptr) {
        return MB_ENOMEM;
    }
    uint64_t now_ms = mb_net_now_ms();

    mb_spin_lock(&g_pcb_lock);
    if (pcb->connected || pcb->shut_rd || pcb->shut_wr || pcb->tcp->state != MB_TCP_CLOSED) {
        mb_spin_unlock(&g_pcb_lock);
        txb_free(tx);
        return MB_EISCONN;
    }
    if (pcb->connecting) {
        mb_spin_unlock(&g_pcb_lock);
        txb_free(tx);
        return MB_EALREADY;
    }
    if (!pcb->bound) {
        pcb->lport = alloc_ephemeral_port_locked(pcb->ns, pcb->domain, pcb->proto);
        pcb->bound = true;
    }
    if (pcb->domain == MB_AF_INET) {
        pcb->faddr4 = (addr->addr4 == 0U) ? 0x0100007fU : addr->addr4;
        if (pcb->laddr4 == 0U) {
            pcb->laddr4 = picked_src4;
        }
    } else {
        memcpy(pcb->faddr6, addr->addr6, 16U);
        if (ip6_is_zero(pcb->laddr6)) {
            if (dst_v4mapped) {
                make_v4mapped(pcb->laddr6, picked_src4);
            } else {
                memcpy(pcb->laddr6, picked_src6, 16U);
            }
        }
    }
    pcb->fport = addr->port;
    pcb->so_error = 0;
    pcb->connecting = true;

    uint16_t conn_mss = pcb->opts.maxseg;
    if ((pcb->domain == MB_AF_INET && (tr_bswap32(pcb->faddr4) >> 24) == 127U) ||
        (pcb->domain == MB_AF_INET6 && pcb->faddr6[15] == 1U &&
         memcmp(pcb->faddr6, (const uint8_t[15]){ 0 }, 15U) == 0)) {
        conn_mss = 16320U; /* Match FreeBSD lo0 MTU 16384 */
    }
    mb_tcp_init(pcb->tcp, pcb->lport, pcb->fport, next_isn(), conn_mss,
                resolve_cc_ops(pcb->opts.tcp_cc));
    pcb->tcp->nodelay = pcb->opts.nodelay;
    tx_batch_init_for_pcb(tx, pcb);
    mb_tcp_connect(pcb->tcp, now_ms, tcp_emit_cb, tx);
    mb_spin_unlock(&g_pcb_lock);

    tx_batch_flush(pcb->ns, tx);
    txb_free(tx);

    if (nonblock) {
        mb_spin_lock(&g_pcb_lock);
        bool done = pcb->connected;
        int serr = pcb->so_error;
        if (serr != 0) {
            pcb->so_error = 0;
        }
        mb_spin_unlock(&g_pcb_lock);
        if (done) {
            return MB_OK;
        }
        if (serr != 0) {
            return (mb_errno_t){ serr };
        }
        return MB_EINPROGRESS;
    }

    uint64_t freq = arch_ticks_freq();
    uint64_t deadline = arch_ticks_now() + (freq * 15ULL);
    for (;;) {
        bool sig_pending = mb_vfs_has_pending_signal();
        mb_spin_lock(&g_pcb_lock);
        if (pcb->connected) {
            mb_spin_unlock(&g_pcb_lock);
            return MB_OK;
        }
        if (pcb->so_error != 0) {
            int e = pcb->so_error;
            pcb->so_error = 0;
            pcb->connecting = false;
            mb_spin_unlock(&g_pcb_lock);
            return (mb_errno_t){ e };
        }
        if (pcb->closed || pcb->tcp->state == MB_TCP_CLOSED) {
            pcb->connecting = false;
            mb_spin_unlock(&g_pcb_lock);
            return MB_ECONNREFUSED;
        }
        if (arch_ticks_now() >= deadline) {
            pcb->connecting = false;
            pcb->tcp->state = MB_TCP_CLOSED;
            mb_spin_unlock(&g_pcb_lock);
            return MB_ETIMEDOUT;
        }
        if (sig_pending) {
            mb_spin_unlock(&g_pcb_lock);
            return MB_EINTR;
        }
        mb_wait_sleep(&g_pcb_lock, &pcb->conn_waiters, deadline, ctx);
        mb_spin_unlock(&g_pcb_lock);
    }
}

mb_errno_t mb_inet_pcb_shutdown(mb_inet_pcb_t *MB_NONNULL pcb, int how)
    MB_REQUIRES(!&g_pcb_lock) {
    tx_batch_t *tx = txb_alloc();
    if (tx != nullptr) {
        memset(tx, 0, sizeof(*tx));
    }
    uint64_t now_ms = mb_net_now_ms();

    mb_spin_lock(&g_pcb_lock);
    if (how == MB_SHUT_RD || how == MB_SHUT_RDWR) {
        pcb->shut_rd = true;
        mb_wait_wake_all(&pcb->rx_waiters);
    }
    if (how == MB_SHUT_WR || how == MB_SHUT_RDWR) {
        pcb->shut_wr = true;
        if (pcb->tcp != nullptr && tx != nullptr &&
            (pcb->tcp->state == MB_TCP_ESTABLISHED || pcb->tcp->state == MB_TCP_CLOSE_WAIT)) {
            tx_batch_init_for_pcb(tx, pcb);
            mb_tcp_shutdown_wr(pcb->tcp, now_ms, tcp_emit_cb, tx);
        }
        mb_wait_wake_all(&pcb->tx_waiters);
    }
    mb_spin_unlock(&g_pcb_lock);

    if (tx != nullptr) {
        tx_batch_flush(pcb->ns, tx);
        txb_free(tx);
    }
    mb_kq_notify_io();
    return MB_OK;
}

mb_errno_t mb_inet_pcb_getsockname(mb_inet_pcb_t *MB_NONNULL pcb, mb_sockaddr_t *MB_NONNULL out)
    MB_REQUIRES(!&g_pcb_lock) {
    memset(out, 0, sizeof(*out));
    mb_spin_lock(&g_pcb_lock);
    out->family = (uint8_t)pcb->domain;
    out->port = pcb->lport;
    out->addr4 = pcb->laddr4;
    memcpy(out->addr6, pcb->laddr6, 16U);
    mb_spin_unlock(&g_pcb_lock);
    return MB_OK;
}

mb_errno_t mb_inet_pcb_getpeername(mb_inet_pcb_t *MB_NONNULL pcb, mb_sockaddr_t *MB_NONNULL out)
    MB_REQUIRES(!&g_pcb_lock) {
    memset(out, 0, sizeof(*out));
    mb_spin_lock(&g_pcb_lock);
    if (!pcb->connected) {
        mb_spin_unlock(&g_pcb_lock);
        return MB_ENOTCONN;
    }
    out->family = (uint8_t)pcb->domain;
    out->port = pcb->fport;
    out->addr4 = pcb->faddr4;
    memcpy(out->addr6, pcb->faddr6, 16U);
    mb_spin_unlock(&g_pcb_lock);
    return MB_OK;
}

/* ---------------- Send / Recv ---------------- */

static mb_inet_pcb_t *MB_NULLABLE find_loopback_tcp_peer_locked(mb_inet_pcb_t *MB_NONNULL pcb)
    MB_REQUIRES(g_pcb_lock) {
    if (pcb->domain != MB_AF_INET || pcb->proto != MB_IPPROTO_TCP || !pcb->connected ||
        pcb->tcp == nullptr || (tr_bswap32(pcb->faddr4) >> 24) != 127U ||
        (tr_bswap32(pcb->laddr4) >> 24) != 127U) {
        return nullptr;
    }
    if (pcb->lo_peer_slot < INET_MAX_PCBS) {
        mb_inet_pcb_t *p = g_pcbs[pcb->lo_peer_slot];
        if (p != nullptr && p != pcb && !p->closed && !p->listening && p->domain == MB_AF_INET &&
            p->proto == MB_IPPROTO_TCP && p->tcp != nullptr && p->laddr4 == pcb->faddr4 &&
            p->faddr4 == pcb->laddr4 && p->lport == pcb->fport && p->fport == pcb->lport) {
            return p;
        }
    }
    for (size_t i = 0U; i < INET_MAX_PCBS; i++) {
        mb_inet_pcb_t *p = g_pcbs[i];
        if (p != nullptr && p != pcb && !p->closed && !p->listening && p->domain == MB_AF_INET &&
            p->proto == MB_IPPROTO_TCP && p->tcp != nullptr && p->laddr4 == pcb->faddr4 &&
            p->faddr4 == pcb->laddr4 && p->lport == pcb->fport && p->fport == pcb->lport) {
            pcb->lo_peer_slot = (uint16_t)i;
            return p;
        }
    }
    return nullptr;
}

mb_errno_t mb_inet_pcb_send(mb_inet_pcb_t *MB_NONNULL pcb, const void *MB_NULLABLE data, size_t len,
                            const mb_sockaddr_t *MB_NULLABLE dst, uint32_t flags, bool nonblock,
                            size_t *MB_NONNULL out_sent, mb_sleepable_t *MB_NONNULL ctx)
    MB_REQUIRES(ctx) MB_REQUIRES(!&g_pcb_lock) {
    *out_sent = 0U;
    bool nb = nonblock || ((flags & MB_MSG_DONTWAIT) != 0U);

    if (pcb->type == MB_SOCK_STREAM) {
        if (pcb->tcp == nullptr) {
            return MB_EINVAL;
        }
        tx_batch_t *tx = nullptr;
        const uint8_t *src = (const uint8_t *)data;
        size_t sent = 0U;
        uint64_t deadline = 0ULL;
        if (pcb->opts.sndtimeo_ms > 0U) {
            deadline = arch_ticks_now() + (pcb->opts.sndtimeo_ms * arch_ticks_freq()) / 1000ULL;
        }
        mb_errno_t ret_err = MB_OK;

        while (sent < len || (len == 0U && sent == 0U)) {
            bool sig_pending = mb_vfs_has_pending_signal();

            mb_spin_lock(&g_pcb_lock);
            if (pcb->so_error != 0) {
                int e = pcb->so_error;
                pcb->so_error = 0;
                mb_spin_unlock(&g_pcb_lock);
                ret_err = (sent > 0U) ? MB_OK : (mb_errno_t){ e };
                break;
            }
            if (pcb->shut_wr || pcb->closed ||
                (pcb->tcp->state != MB_TCP_ESTABLISHED && pcb->tcp->state != MB_TCP_CLOSE_WAIT)) {
                bool notconn = !pcb->connected && !pcb->shut_wr;
                mb_spin_unlock(&g_pcb_lock);
                ret_err = (sent > 0U) ? MB_OK : (notconn ? MB_ENOTCONN : MB_EPIPE);
                break;
            }
            if (len == 0U) {
                mb_spin_unlock(&g_pcb_lock);
                break;
            }

            /* Fast-path direct loopback stream copy keeping both TCP states RFC-synchronized. */
            if (pcb->tcp->state == MB_TCP_ESTABLISHED && pcb->tcp->snd_len == 0U &&
                !pcb->tcp->fin_queued) {
                mb_inet_pcb_t *peer = find_loopback_tcp_peer_locked(pcb);
                if (peer != nullptr && peer->tcp->state == MB_TCP_ESTABLISHED && !peer->shut_rd &&
                    !peer->tcp->peer_fin_rcvd && peer->tcp->ooo_count == 0U) {
                    size_t avail = MB_TCP_RCV_CAP - peer->tcp->rcv_len;
                    if (avail > 0U) {
                        size_t chunk = (len - sent < avail) ? (len - sent) : avail;
                        size_t tail = (peer->tcp->rcv_head + peer->tcp->rcv_len) % MB_TCP_RCV_CAP;
                        size_t first = MB_TCP_RCV_CAP - tail;
                        if (first > chunk) {
                            first = chunk;
                        }
                        memcpy(peer->tcp->rcv_buf + tail, src + sent, first);
                        if (chunk > first) {
                            memcpy(peer->tcp->rcv_buf, src + sent + first, chunk - first);
                        }
                        peer->tcp->rcv_len += chunk;
                        peer->tcp->rcv_nxt += (uint32_t)chunk;
                        peer->tcp->rx_segs++;
                        pcb->tcp->snd_nxt += (uint32_t)chunk;
                        pcb->tcp->snd_una += (uint32_t)chunk;
                        pcb->tcp->snd_max = pcb->tcp->snd_nxt;
                        pcb->tcp->tx_segs++;
                        mb_wait_wake_all(&peer->rx_waiters);
                        sent += chunk;
                        mb_spin_unlock(&g_pcb_lock);
                        mb_kq_notify_io();
                        if (nb || sent >= len) {
                            break;
                        }
                        continue;
                    }
                    if (sent > 0U || nb) {
                        mb_spin_unlock(&g_pcb_lock);
                        ret_err = (sent > 0U) ? MB_OK : MB_EAGAIN;
                        break;
                    }
                    if (deadline != 0ULL && arch_ticks_now() >= deadline) {
                        mb_spin_unlock(&g_pcb_lock);
                        ret_err = MB_EAGAIN;
                        break;
                    }
                    if (sig_pending) {
                        mb_spin_unlock(&g_pcb_lock);
                        ret_err = MB_EINTR;
                        break;
                    }
                    mb_wait_sleep(&g_pcb_lock, &pcb->tx_waiters, deadline, ctx);
                    mb_spin_unlock(&g_pcb_lock);
                    continue;
                }
            }

            if (tx == nullptr) {
                tx = txb_alloc();
                if (tx == nullptr) {
                    mb_spin_unlock(&g_pcb_lock);
                    ret_err = (sent > 0U) ? MB_OK : MB_ENOMEM;
                    break;
                }
            }
            uint64_t now_ms = mb_net_now_ms();
            tx_batch_init_for_pcb(tx, pcb);
            size_t q = mb_tcp_send(pcb->tcp, src + sent, len - sent, now_ms, tcp_emit_cb, tx);
            if (q > 0U) {
                sent += q;
                mb_spin_unlock(&g_pcb_lock);
                tx_batch_flush(pcb->ns, tx);
                if (nb || sent >= len) {
                    break;
                }
                continue;
            }

            if (sent > 0U || nb) {
                mb_spin_unlock(&g_pcb_lock);
                ret_err = (sent > 0U) ? MB_OK : MB_EAGAIN;
                break;
            }
            if (deadline != 0ULL && arch_ticks_now() >= deadline) {
                mb_spin_unlock(&g_pcb_lock);
                ret_err = MB_EAGAIN;
                break;
            }
            if (sig_pending) {
                mb_spin_unlock(&g_pcb_lock);
                ret_err = MB_EINTR;
                break;
            }
            mb_wait_sleep(&g_pcb_lock, &pcb->tx_waiters, deadline, ctx);
            mb_spin_unlock(&g_pcb_lock);
        }
        if (tx != nullptr) {
            txb_free(tx);
        }
        *out_sent = sent;
        return ret_err;
    }

    /* UDP or RAW transmit. */
    mb_sockaddr_t to = {};
    uint32_t laddr4 = 0U;
    uint8_t laddr6[16] = {};
    uint16_t lport = 0U;
    uint8_t ttl = 64U;
    bool hdrincl = false;
    bool v6only = false;

    mb_spin_lock(&g_pcb_lock);
    if (pcb->shut_wr || pcb->closed) {
        mb_spin_unlock(&g_pcb_lock);
        return MB_EPIPE;
    }
    if (dst != nullptr) {
        to = *dst;
    } else if (pcb->connected) {
        to.family = (uint8_t)pcb->domain;
        to.port = pcb->fport;
        to.addr4 = pcb->faddr4;
        memcpy(to.addr6, pcb->faddr6, 16U);
    } else {
        mb_spin_unlock(&g_pcb_lock);
        return MB_EDESTADDRREQ;
    }
    if (!pcb->bound && pcb->type == MB_SOCK_DGRAM) {
        pcb->lport = alloc_ephemeral_port_locked(pcb->ns, pcb->domain, pcb->proto);
        pcb->bound = true;
    }
    laddr4 = pcb->laddr4;
    memcpy(laddr6, pcb->laddr6, 16U);
    lport = pcb->lport;
    ttl = pcb->opts.ttl;
    hdrincl = pcb->opts.hdrincl;
    v6only = pcb->opts.v6only;
    mb_spin_unlock(&g_pcb_lock);

    if (pcb->type == MB_SOCK_DGRAM) {
        if (to.port == 0U || len > 65000U) {
            return (len > 65000U) ? MB_EMSGSIZE : MB_EADDRNOTAVAIL;
        }
        bool dst_v4mapped = (pcb->domain == MB_AF_INET6) && ip6_is_v4mapped(to.addr6, nullptr);
        if (dst_v4mapped && v6only) {
            return MB_EHOSTUNREACH;
        }
        bool use_v4 = (pcb->domain == MB_AF_INET) || dst_v4mapped;
        mb_packet_t *pkt = mb_pkt_alloc(MB_UDP_HDR_LEN + len);
        if (pkt == nullptr) {
            return MB_ENOMEM;
        }
        uint8_t *buf = mb_pkt_data(pkt);
        size_t ulen = 0U;
        mb_errno_t err = MB_OK;
        if (use_v4) {
            uint32_t d4 = to.addr4;
            if (dst_v4mapped) {
                (void)ip6_is_v4mapped(to.addr6, &d4);
            }
            uint32_t s4 = laddr4;
            if (dst_v4mapped) {
                (void)ip6_is_v4mapped(laddr6, &s4);
            }
            if (s4 == 0U) {
                if ((tr_bswap32(d4) >> 24) == 127U) {
                    s4 = 0x0100007fU;
                } else if (d4 != 0xffffffffU) {
                    mb_route4_entry_t rt = {};
                    (void)mb_net_route4_lookup(pcb->ns, d4, &rt, &s4);
                }
            }
            err = mb_write_udp4(buf, pkt->cap - pkt->head_off, s4, d4, lport, to.port, data, len,
                                &ulen);
            if (mb_is_err(err)) {
                mb_pkt_free(pkt);
                return err;
            }
            pkt->len = (uint32_t)ulen;
            err = mb_net_tx_ipv4(pcb->ns, s4, d4, MB_IPPROTO_UDP, ttl, pkt);
        } else {
            uint8_t s6[16];
            memcpy(s6, laddr6, 16U);
            if (ip6_is_zero(s6)) {
                if (to.addr6[15] == 1U && memcmp(to.addr6, (const uint8_t[15]){ 0 }, 15U) == 0) {
                    s6[15] = 1U;
                } else {
                    mb_route6_entry_t rt6 = {};
                    (void)mb_net_route6_lookup(pcb->ns, to.addr6, &rt6, s6);
                }
            }
            err = mb_write_udp6(buf, pkt->cap - pkt->head_off, s6, to.addr6, lport, to.port, data,
                                len, &ulen);
            if (mb_is_err(err)) {
                mb_pkt_free(pkt);
                return err;
            }
            pkt->len = (uint32_t)ulen;
            err = mb_net_tx_ipv6(pcb->ns, s6, to.addr6, MB_IPPROTO_UDP, ttl, pkt);
        }
        if (mb_is_ok(err)) {
            *out_sent = len;
        }
        return err;
    }

    /* SOCK_RAW transmit (ping / ping6 / IP_HDRINCL). */
    if (len == 0U || len > 65000U || data == nullptr) {
        return MB_EINVAL;
    }
    if (pcb->domain == MB_AF_INET) {
        if (hdrincl) {
            mb_ipv4_hdr_t ih = {};
            mb_span_t pay = {};
            if (mb_is_err(mb_parse_ipv4((mb_span_t){ (const uint8_t *)data, len }, false, &ih,
                                        &pay))) {
                return MB_EINVAL;
            }
            mb_packet_t *pkt = mb_pkt_alloc_copy(pay.ptr, pay.len);
            if (pkt == nullptr) {
                return MB_ENOMEM;
            }
            mb_errno_t err = mb_net_tx_ipv4(pcb->ns, ih.src, ih.dst, ih.proto, ih.ttl, pkt);
            if (mb_is_ok(err)) {
                *out_sent = len;
            }
            return err;
        }
        mb_packet_t *pkt = mb_pkt_alloc_copy(data, len);
        if (pkt == nullptr) {
            return MB_ENOMEM;
        }
        mb_errno_t err =
            mb_net_tx_ipv4(pcb->ns, laddr4, to.addr4, (uint8_t)pcb->proto, ttl, pkt);
        if (mb_is_ok(err)) {
            *out_sent = len;
        }
        return err;
    }

    mb_packet_t *pkt = mb_pkt_alloc_copy(data, len);
    if (pkt == nullptr) {
        return MB_ENOMEM;
    }
    uint8_t s6[16];
    memcpy(s6, laddr6, 16U);
    if (ip6_is_zero(s6)) {
        if (to.addr6[15] == 1U && memcmp(to.addr6, (const uint8_t[15]){ 0 }, 15U) == 0) {
            s6[15] = 1U;
        } else {
            mb_route6_entry_t rt6 = {};
            (void)mb_net_route6_lookup(pcb->ns, to.addr6, &rt6, s6);
        }
    }
    if (pcb->proto == MB_IPPROTO_ICMPV6 && len >= 4U) {
        uint8_t *b = mb_pkt_data(pkt);
        b[2] = 0U;
        b[3] = 0U;
        uint16_t csum = mb_inet_pseudo6_cksum(s6, to.addr6, MB_IPPROTO_ICMPV6, b, len);
        mb_be16_write(b + 2, csum);
    }
    mb_errno_t err = mb_net_tx_ipv6(pcb->ns, s6, to.addr6, (uint8_t)pcb->proto, ttl, pkt);
    if (mb_is_ok(err)) {
        *out_sent = len;
    }
    return err;
}

mb_errno_t mb_inet_pcb_recv(mb_inet_pcb_t *MB_NONNULL pcb, void *MB_NULLABLE buf, size_t len,
                            mb_sockaddr_t *MB_NULLABLE out_src, uint32_t flags, bool nonblock,
                            size_t *MB_NONNULL out_got, mb_sleepable_t *MB_NONNULL ctx)
    MB_REQUIRES(ctx) MB_REQUIRES(!&g_pcb_lock) {
    *out_got = 0U;
    bool nb = nonblock || ((flags & MB_MSG_DONTWAIT) != 0U);
    bool peek = (flags & MB_MSG_PEEK) != 0U;
    uint64_t deadline = 0ULL;
    if (pcb->opts.rcvtimeo_ms > 0U) {
        deadline = arch_ticks_now() + (pcb->opts.rcvtimeo_ms * arch_ticks_freq()) / 1000ULL;
    }

    if (pcb->type == MB_SOCK_STREAM) {
        if (pcb->tcp == nullptr) {
            return MB_EINVAL;
        }
        tx_batch_t *tx = nullptr;
        mb_errno_t ret_err = MB_OK;
        for (;;) {
            bool sig_pending = mb_vfs_has_pending_signal();
            mb_spin_lock(&g_pcb_lock);
            size_t avail = mb_tcp_rcv_avail(pcb->tcp);
            if (avail > 0U) {
                mb_inet_pcb_t *peer = find_loopback_tcp_peer_locked(pcb);
                if (peer != nullptr && peer->tcp->state == MB_TCP_ESTABLISHED &&
                    peer->tcp->snd_len == 0U && pcb->tcp->ooo_count == 0U) {
                    size_t got = (buf != nullptr && len > 0U)
                                     ? ((avail < len) ? avail : len)
                                     : 0U;
                    if (got > 0U) {
                        size_t first = MB_TCP_RCV_CAP - pcb->tcp->rcv_head;
                        if (first > got) {
                            first = got;
                        }
                        memcpy((uint8_t *)buf, pcb->tcp->rcv_buf + pcb->tcp->rcv_head, first);
                        if (got > first) {
                            memcpy((uint8_t *)buf + first, pcb->tcp->rcv_buf, got - first);
                        }
                        if (!peek) {
                            pcb->tcp->rcv_head = (pcb->tcp->rcv_head + got) % MB_TCP_RCV_CAP;
                            pcb->tcp->rcv_len -= got;
                            mb_wait_wake_all(&peer->tx_waiters);
                        }
                    }
                    if (out_src != nullptr) {
                        memset(out_src, 0, sizeof(*out_src));
                        out_src->family = (uint8_t)pcb->domain;
                        out_src->port = pcb->fport;
                        out_src->addr4 = pcb->faddr4;
                        memcpy(out_src->addr6, pcb->faddr6, 16U);
                    }
                    mb_spin_unlock(&g_pcb_lock);
                    if (got > 0U && !peek) {
                        mb_kq_notify_io();
                    }
                    *out_got = got;
                    ret_err = MB_OK;
                    break;
                }
                if (tx == nullptr) {
                    tx = txb_alloc();
                    if (tx == nullptr) {
                        mb_spin_unlock(&g_pcb_lock);
                        ret_err = MB_ENOMEM;
                        break;
                    }
                }
                uint64_t now_ms = mb_net_now_ms();
                tx_batch_init_for_pcb(tx, pcb);
                size_t got = (buf != nullptr && len > 0U)
                                 ? mb_tcp_recv(pcb->tcp, (uint8_t *)buf, len, peek, now_ms,
                                               tcp_emit_cb, tx)
                                 : 0U;
                if (out_src != nullptr) {
                    memset(out_src, 0, sizeof(*out_src));
                    out_src->family = (uint8_t)pcb->domain;
                    out_src->port = pcb->fport;
                    out_src->addr4 = pcb->faddr4;
                    memcpy(out_src->addr6, pcb->faddr6, 16U);
                }
                mb_spin_unlock(&g_pcb_lock);
                tx_batch_flush(pcb->ns, tx);
                *out_got = got;
                ret_err = MB_OK;
                break;
            }
            if (pcb->so_error != 0) {
                int e = pcb->so_error;
                pcb->so_error = 0;
                mb_spin_unlock(&g_pcb_lock);
                ret_err = (mb_errno_t){ e };
                break;
            }
            if (pcb->shut_rd || pcb->closed || mb_tcp_can_recv_eof(pcb->tcp)) {
                mb_spin_unlock(&g_pcb_lock);
                *out_got = 0U;
                ret_err = MB_OK;
                break;
            }
            if (nb) {
                mb_spin_unlock(&g_pcb_lock);
                ret_err = MB_EAGAIN;
                break;
            }
            if (deadline != 0ULL && arch_ticks_now() >= deadline) {
                mb_spin_unlock(&g_pcb_lock);
                ret_err = MB_EAGAIN;
                break;
            }
            if (sig_pending) {
                mb_spin_unlock(&g_pcb_lock);
                ret_err = MB_EINTR;
                break;
            }
            mb_wait_sleep(&g_pcb_lock, &pcb->rx_waiters, deadline, ctx);
            mb_spin_unlock(&g_pcb_lock);
        }
        if (tx != nullptr) {
            txb_free(tx);
        }
        return ret_err;
    }

    /* UDP / RAW receive. */
    for (;;) {
        bool sig_pending = mb_vfs_has_pending_signal();
        mb_spin_lock(&g_pcb_lock);
        if (pcb->dq_head != nullptr) {
            dgram_node_t *n = pcb->dq_head;
            size_t take = (n->len < len) ? n->len : len;
            if (take > 0U && buf != nullptr && n->data != nullptr) {
                memcpy(buf, n->data, take);
            }
            if (out_src != nullptr) {
                *out_src = n->src;
            }
            dgram_node_t *to_free = nullptr;
            if (!peek) {
                pcb->dq_head = n->next;
                if (pcb->dq_head == nullptr) {
                    pcb->dq_tail = nullptr;
                }
                if (pcb->dq_count > 0U) {
                    pcb->dq_count--;
                }
                if (pcb->dq_bytes >= n->len) {
                    pcb->dq_bytes -= n->len;
                } else {
                    pcb->dq_bytes = 0U;
                }
                to_free = n;
            }
            mb_spin_unlock(&g_pcb_lock);
            if (to_free != nullptr) {
                if (to_free->data != nullptr && to_free->len > 0U) {
                    mb_kfree(to_free->data, to_free->len, 64U);
                }
                mb_kfree(to_free, sizeof(*to_free), alignof(dgram_node_t));
            }
            *out_got = take;
            return MB_OK;
        }
        if (pcb->shut_rd || pcb->closed) {
            mb_spin_unlock(&g_pcb_lock);
            *out_got = 0U;
            return MB_OK;
        }
        if (nb) {
            mb_spin_unlock(&g_pcb_lock);
            return MB_EAGAIN;
        }
        if (deadline != 0ULL && arch_ticks_now() >= deadline) {
            mb_spin_unlock(&g_pcb_lock);
            return MB_EAGAIN;
        }
        if (sig_pending) {
            mb_spin_unlock(&g_pcb_lock);
            return MB_EINTR;
        }
        mb_wait_sleep(&g_pcb_lock, &pcb->rx_waiters, deadline, ctx);
        mb_spin_unlock(&g_pcb_lock);
    }
}

uint16_t mb_inet_pcb_poll(mb_inet_pcb_t *MB_NONNULL pcb, uint16_t events)
    MB_REQUIRES(!&g_pcb_lock) {
    uint16_t rev = 0U;
    mb_spin_lock(&g_pcb_lock);
    if (pcb->type == MB_SOCK_STREAM && pcb->tcp != nullptr) {
        if ((events & MB_POLLIN) != 0U) {
            if (pcb->accept_head != nullptr || mb_tcp_rcv_avail(pcb->tcp) > 0U ||
                mb_tcp_can_recv_eof(pcb->tcp) || pcb->shut_rd || pcb->closed) {
                rev |= MB_POLLIN;
            }
        }
        if ((events & MB_POLLOUT) != 0U) {
            if (pcb->connected && !pcb->shut_wr && mb_tcp_snd_space(pcb->tcp) > 0U) {
                rev |= MB_POLLOUT;
            } else if (pcb->so_error != 0) {
                rev |= MB_POLLOUT | MB_POLLERR;
            }
        }
        if ((events & MB_POLLRDHUP) != 0U) {
            if (pcb->tcp->peer_fin_rcvd || pcb->shut_rd || pcb->closed ||
                mb_tcp_is_closed(pcb->tcp)) {
                rev |= MB_POLLRDHUP;
            }
        }
        if (mb_tcp_is_closed(pcb->tcp) || pcb->closed) {
            rev |= MB_POLLHUP;
        }
    } else {
        if ((events & MB_POLLIN) != 0U && (pcb->dq_head != nullptr || pcb->shut_rd)) {
            rev |= MB_POLLIN;
        }
        if ((events & MB_POLLOUT) != 0U && !pcb->shut_wr && !pcb->closed) {
            rev |= MB_POLLOUT;
        }
    }
    mb_spin_unlock(&g_pcb_lock);
    return rev;
}

size_t mb_inet_pcb_bytes_available(mb_inet_pcb_t *MB_NONNULL pcb) MB_REQUIRES(!&g_pcb_lock) {
    mb_spin_lock(&g_pcb_lock);
    size_t n = (pcb->type == MB_SOCK_STREAM && pcb->tcp != nullptr) ? mb_tcp_rcv_avail(pcb->tcp)
                                                                    : pcb->dq_bytes;
    mb_spin_unlock(&g_pcb_lock);
    return n;
}

int mb_inet_pcb_take_error(mb_inet_pcb_t *MB_NONNULL pcb) MB_REQUIRES(!&g_pcb_lock) {
    mb_spin_lock(&g_pcb_lock);
    int e = pcb->so_error;
    pcb->so_error = 0;
    mb_spin_unlock(&g_pcb_lock);
    return e;
}

void mb_inet_pcb_get_opts(mb_inet_pcb_t *MB_NONNULL pcb, mb_sock_opts_t *MB_NONNULL out)
    MB_REQUIRES(!&g_pcb_lock) {
    mb_spin_lock(&g_pcb_lock);
    *out = pcb->opts;
    mb_spin_unlock(&g_pcb_lock);
}

mb_errno_t mb_inet_pcb_set_opts(mb_inet_pcb_t *MB_NONNULL pcb,
                                const mb_sock_opts_t *MB_NONNULL opts) MB_REQUIRES(!&g_pcb_lock) {
    if (mb_tcp_cc_by_name(opts->tcp_cc) == nullptr) {
        return MB_ENOENT;
    }
    mb_spin_lock(&g_pcb_lock);
    pcb->opts = *opts;
    if (pcb->tcp != nullptr) {
        pcb->tcp->nodelay = opts->nodelay;
        pcb->tcp->cc_ops = resolve_cc_ops(opts->tcp_cc);
    }
    mb_spin_unlock(&g_pcb_lock);
    return MB_OK;
}

bool mb_inet_pcb_is_listening(mb_inet_pcb_t *MB_NONNULL pcb) MB_REQUIRES(!&g_pcb_lock) {
    mb_spin_lock(&g_pcb_lock);
    bool l = pcb->listening;
    mb_spin_unlock(&g_pcb_lock);
    return l;
}

/* ---------------- Transport RX Demultiplexers ---------------- */

static void deliver_dgram_locked(mb_inet_pcb_t *MB_NONNULL pcb, const mb_sockaddr_t *MB_NONNULL src,
                                 mb_span_t data) MB_REQUIRES(g_pcb_lock) {
    if (pcb->shut_rd || pcb->closed || pcb->dq_count >= INET_MAX_DGRAM_Q) {
        return;
    }
    dgram_node_t *n = (dgram_node_t *)mb_kmalloc(sizeof(*n), alignof(dgram_node_t));
    if (n == nullptr) {
        return;
    }
    memset(n, 0, sizeof(*n));
    if (data.len > 0U) {
        n->data = (uint8_t *)mb_kmalloc(data.len, 64U);
        if (n->data == nullptr) {
            mb_kfree(n, sizeof(*n), alignof(dgram_node_t));
            return;
        }
        memcpy(n->data, data.ptr, data.len);
        n->len = data.len;
    }
    n->src = *src;
    if (pcb->dq_tail != nullptr) {
        pcb->dq_tail->next = n;
    } else {
        pcb->dq_head = n;
    }
    pcb->dq_tail = n;
    pcb->dq_count++;
    pcb->dq_bytes += data.len;
    mb_wait_wake_all(&pcb->rx_waiters);
}

void mb_net_rx_udp4(mb_netstack_t *MB_NONNULL ns, uint32_t src_be, uint32_t dst_be,
                    const mb_udp_hdr_t *MB_NONNULL uh, mb_span_t payload)
    MB_REQUIRES(!&g_pcb_lock) {
    bool is_bcast = (dst_be == 0xffffffffU) || ((tr_bswap32(dst_be) & 0xffU) == 0xffU);
    bool woke = false;

    mb_spin_lock(&g_pcb_lock);
    mb_inet_pcb_t *best = nullptr;
    int best_score = -1;
    for (size_t i = 0U; i < INET_MAX_PCBS; i++) {
        mb_inet_pcb_t *p = g_pcbs[i];
        if (p == nullptr || p->ns != ns || p->closed || p->type != MB_SOCK_DGRAM || !p->bound ||
            p->lport != uh->dst_port) {
            continue;
        }
        bool is_v6_dual = (p->domain == MB_AF_INET6 && !p->opts.v6only);
        if (p->domain != MB_AF_INET && !is_v6_dual) {
            continue;
        }
        int score = 0;
        if (p->domain == MB_AF_INET) {
            if (p->laddr4 != 0U && p->laddr4 != dst_be && !is_bcast) {
                continue;
            }
            if (p->laddr4 == dst_be) {
                score += 2;
            }
            if (p->connected) {
                if (p->faddr4 != src_be || p->fport != uh->src_port) {
                    continue;
                }
                score += 4;
            }
        } else {
            uint32_t l4 = 0U;
            if (!ip6_is_zero(p->laddr6) &&
                (!ip6_is_v4mapped(p->laddr6, &l4) || (l4 != dst_be && !is_bcast))) {
                continue;
            }
            if (p->connected) {
                uint32_t f4 = 0U;
                if (!ip6_is_v4mapped(p->faddr6, &f4) || f4 != src_be || p->fport != uh->src_port) {
                    continue;
                }
                score += 4;
            }
        }
        if (is_bcast) {
            mb_sockaddr_t sa = { .family = (uint8_t)p->domain, .port = uh->src_port, .addr4 = src_be };
            if (p->domain == MB_AF_INET6) {
                make_v4mapped(sa.addr6, src_be);
            }
            deliver_dgram_locked(p, &sa, payload);
            woke = true;
        } else if (score > best_score) {
            best_score = score;
            best = p;
        }
    }
    if (!is_bcast && best != nullptr) {
        mb_sockaddr_t sa = { .family = (uint8_t)best->domain, .port = uh->src_port, .addr4 = src_be };
        if (best->domain == MB_AF_INET6) {
            make_v4mapped(sa.addr6, src_be);
        }
        deliver_dgram_locked(best, &sa, payload);
        woke = true;
    } else if (!is_bcast && best == nullptr) {
        for (size_t i = 0U; i < INET_MAX_PCBS; i++) {
            mb_inet_pcb_t *p = g_pcbs[i];
            if (p == nullptr || p->ns != ns || p->closed || p->domain != MB_AF_INET ||
                p->type != MB_SOCK_DGRAM || !p->connected) {
                continue;
            }
            if (p->lport == uh->src_port && p->fport == uh->dst_port && p->faddr4 == dst_be) {
                p->so_error = MB_ECONNREFUSED.code;
                mb_wait_wake_all(&p->rx_waiters);
                woke = true;
                break;
            }
        }
    }
    mb_spin_unlock(&g_pcb_lock);

    if (woke) {
        mb_kq_notify_io();
    }
}

void mb_net_rx_udp6(mb_netstack_t *MB_NONNULL ns, const uint8_t src[MB_NONNULL static 16],
                    const uint8_t dst[MB_NONNULL static 16], const mb_udp_hdr_t *MB_NONNULL uh,
                    mb_span_t payload) MB_REQUIRES(!&g_pcb_lock) {
    bool woke = false;
    mb_spin_lock(&g_pcb_lock);
    mb_inet_pcb_t *best = nullptr;
    int best_score = -1;
    for (size_t i = 0U; i < INET_MAX_PCBS; i++) {
        mb_inet_pcb_t *p = g_pcbs[i];
        if (p == nullptr || p->ns != ns || p->closed || p->domain != MB_AF_INET6 ||
            p->type != MB_SOCK_DGRAM || !p->bound || p->lport != uh->dst_port) {
            continue;
        }
        int score = 0;
        if (!ip6_is_zero(p->laddr6) && memcmp(p->laddr6, dst, 16U) != 0) {
            continue;
        }
        if (!ip6_is_zero(p->laddr6)) {
            score += 2;
        }
        if (p->connected) {
            if (memcmp(p->faddr6, src, 16U) != 0 || p->fport != uh->src_port) {
                continue;
            }
            score += 4;
        }
        if (score > best_score) {
            best_score = score;
            best = p;
        }
    }
    if (best != nullptr) {
        mb_sockaddr_t sa = { .family = (uint8_t)MB_AF_INET6, .port = uh->src_port };
        memcpy(sa.addr6, src, 16U);
        deliver_dgram_locked(best, &sa, payload);
        woke = true;
    } else {
        for (size_t i = 0U; i < INET_MAX_PCBS; i++) {
            mb_inet_pcb_t *p = g_pcbs[i];
            if (p == nullptr || p->ns != ns || p->closed || p->domain != MB_AF_INET6 ||
                p->type != MB_SOCK_DGRAM || !p->connected) {
                continue;
            }
            if (p->lport == uh->src_port && p->fport == uh->dst_port &&
                memcmp(p->faddr6, dst, 16U) == 0) {
                p->so_error = MB_ECONNREFUSED.code;
                mb_wait_wake_all(&p->rx_waiters);
                woke = true;
                break;
            }
        }
    }
    mb_spin_unlock(&g_pcb_lock);
    if (woke) {
        mb_kq_notify_io();
    }
}

void mb_net_rx_raw4(mb_netstack_t *MB_NONNULL ns, uint8_t proto, uint32_t src_be, uint32_t dst_be,
                    mb_span_t full_ipv4_pkt) MB_REQUIRES(!&g_pcb_lock) {
    (void)dst_be;
    bool woke = false;
    mb_sockaddr_t sa = { .family = (uint8_t)MB_AF_INET, .addr4 = src_be };

    mb_spin_lock(&g_pcb_lock);
    for (size_t i = 0U; i < INET_MAX_PCBS; i++) {
        mb_inet_pcb_t *p = g_pcbs[i];
        if (p == nullptr || p->ns != ns || p->closed || p->domain != MB_AF_INET ||
            p->type != MB_SOCK_RAW) {
            continue;
        }
        if (p->proto != 0 && p->proto != (int)proto) {
            continue;
        }
        deliver_dgram_locked(p, &sa, full_ipv4_pkt);
        woke = true;
    }
    mb_spin_unlock(&g_pcb_lock);
    if (woke) {
        mb_kq_notify_io();
    }
}

void mb_net_rx_raw6(mb_netstack_t *MB_NONNULL ns, uint8_t proto,
                    const uint8_t src[MB_NONNULL static 16],
                    const uint8_t dst[MB_NONNULL static 16], mb_span_t l4_pkt)
    MB_REQUIRES(!&g_pcb_lock) {
    (void)dst;
    bool woke = false;
    mb_sockaddr_t sa = { .family = (uint8_t)MB_AF_INET6 };
    memcpy(sa.addr6, src, 16U);

    mb_spin_lock(&g_pcb_lock);
    for (size_t i = 0U; i < INET_MAX_PCBS; i++) {
        mb_inet_pcb_t *p = g_pcbs[i];
        if (p == nullptr || p->ns != ns || p->closed || p->domain != MB_AF_INET6 ||
            p->type != MB_SOCK_RAW) {
            continue;
        }
        if (p->proto != 0 && p->proto != (int)proto) {
            continue;
        }
        deliver_dgram_locked(p, &sa, l4_pkt);
        woke = true;
    }
    mb_spin_unlock(&g_pcb_lock);
    if (woke) {
        mb_kq_notify_io();
    }
}

static void net_rx_tcp_common(mb_netstack_t *MB_NONNULL ns, bool is_v6, uint32_t src4, uint32_t dst4,
                              const uint8_t *MB_NULLABLE src6, const uint8_t *MB_NULLABLE dst6,
                              const mb_tcp_hdr_t *MB_NONNULL th, mb_span_t payload)
    MB_REQUIRES(!&g_pcb_lock) {
    tx_batch_t *tx = txb_alloc();
    if (tx == nullptr) {
        return;
    }
    memset(tx, 0, sizeof(*tx));
    bool woke = false;
    uint64_t now_ms = mb_net_now_ms();

    mb_spin_lock(&g_pcb_lock);

    mb_inet_pcb_t *match = nullptr;
    mb_inet_pcb_t *listener = nullptr;
    for (size_t i = 0U; i < INET_MAX_PCBS; i++) {
        mb_inet_pcb_t *p = g_pcbs[i];
        if (p == nullptr || p->ns != ns || p->type != MB_SOCK_STREAM || p->tcp == nullptr) {
            continue;
        }
        if (p->lport != th->dst_port) {
            continue;
        }
        if (p->listening && !p->closed) {
            if (!is_v6) {
                if (p->domain == MB_AF_INET && (p->laddr4 == 0U || p->laddr4 == dst4)) {
                    listener = p;
                } else if (p->domain == MB_AF_INET6 && !p->opts.v6only &&
                           (ip6_is_zero(p->laddr6) ||
                            (ip6_is_v4mapped(p->laddr6, nullptr) &&
                             memcmp(p->laddr6 + 12, &dst4, 4U) == 0))) {
                    if (listener == nullptr) {
                        listener = p;
                    }
                }
            } else if (p->domain == MB_AF_INET6 && dst6 != nullptr &&
                       (ip6_is_zero(p->laddr6) || memcmp(p->laddr6, dst6, 16U) == 0)) {
                listener = p;
            }
            continue;
        }
        if (p->tcp->state == MB_TCP_CLOSED || p->fport != th->src_port) {
            continue;
        }
        if (!is_v6) {
            if (p->domain == MB_AF_INET && p->laddr4 == dst4 && p->faddr4 == src4) {
                match = p;
                break;
            }
            if (p->domain == MB_AF_INET6 && !p->opts.v6only) {
                uint32_t l4 = 0U, f4 = 0U;
                if (ip6_is_v4mapped(p->laddr6, &l4) && ip6_is_v4mapped(p->faddr6, &f4) &&
                    l4 == dst4 && f4 == src4) {
                    match = p;
                    break;
                }
            }
        } else if (p->domain == MB_AF_INET6 && src6 != nullptr && dst6 != nullptr &&
                   memcmp(p->laddr6, dst6, 16U) == 0 && memcmp(p->faddr6, src6, 16U) == 0) {
            match = p;
            break;
        }
    }

    if (match == nullptr && listener != nullptr && (th->flags & MB_TCP_SYN) != 0U &&
        (th->flags & MB_TCP_ACK) == 0U && listener->accept_count < listener->accept_backlog) {
        size_t free_slot = INET_MAX_PCBS;
        for (size_t i = 0U; i < INET_MAX_PCBS; i++) {
            if (g_pcbs[i] == nullptr) {
                free_slot = i;
                break;
            }
        }
        if (free_slot < INET_MAX_PCBS) {
            mb_inet_pcb_t *ch = (mb_inet_pcb_t *)mb_kmalloc(sizeof(*ch), alignof(mb_inet_pcb_t));
            mb_tcp_conn_t *ctcp = tcp_conn_alloc();
            if (ch != nullptr && ctcp != nullptr) {
                memset(ch, 0, sizeof(*ch));
                mb_ref_init(&ch->refs, 1U);
                ch->in_table = true;
                ch->ns = ns;
                ch->serial = listener->serial + 100000ULL + (uint64_t)free_slot;
                ch->domain = listener->domain;
                ch->type = MB_SOCK_STREAM;
                ch->proto = MB_IPPROTO_TCP;
                ch->bound = true;
                ch->opts = listener->opts;
                ch->lport = th->dst_port;
                ch->fport = th->src_port;
                if (!is_v6) {
                    if (ch->domain == MB_AF_INET) {
                        ch->laddr4 = dst4;
                        ch->faddr4 = src4;
                    } else {
                        make_v4mapped(ch->laddr6, dst4);
                        make_v4mapped(ch->faddr6, src4);
                    }
                } else if (src6 != nullptr && dst6 != nullptr) {
                    memcpy(ch->laddr6, dst6, 16U);
                    memcpy(ch->faddr6, src6, 16U);
                }
                ch->tcp = ctcp;
                ch->parent_listener = listener;
                mb_wait_list_init(&ch->rx_waiters);
                mb_wait_list_init(&ch->tx_waiters);
                mb_wait_list_init(&ch->conn_waiters);
                uint16_t ch_mss = ch->opts.maxseg;
                if ((ch->domain == MB_AF_INET && (tr_bswap32(ch->faddr4) >> 24) == 127U) ||
                    (ch->domain == MB_AF_INET6 && ch->faddr6[15] == 1U &&
                     memcmp(ch->faddr6, (const uint8_t[15]){ 0 }, 15U) == 0)) {
                    ch_mss = 16320U;
                }
                mb_tcp_init(ch->tcp, ch->lport, ch->fport, next_isn(), ch_mss,
                            resolve_cc_ops(ch->opts.tcp_cc));
                tx_batch_init_for_pcb(tx, ch);
                mb_tcp_accept_syn(ch->tcp, th, now_ms, tcp_emit_cb, tx);
                g_pcbs[free_slot] = ch;
                mb_spin_unlock(&g_pcb_lock);
                tx_batch_flush(ns, tx);
                txb_free(tx);
                return;
            }
            if (ch != nullptr) {
                mb_kfree(ch, sizeof(*ch), alignof(mb_inet_pcb_t));
            }
            if (ctcp != nullptr) {
                tcp_conn_free(ctcp);
            }
        }
    }

    if (match == nullptr) {
        pcb_build_rst(tx, is_v6, dst4, src4, dst6, src6, th, payload.len);
        mb_spin_unlock(&g_pcb_lock);
        tx_batch_flush(ns, tx);
        txb_free(tx);
        return;
    }

    enum mb_tcp_state prev_st = match->tcp->state;
    size_t prev_rcv = mb_tcp_rcv_avail(match->tcp);
    size_t prev_snd_sp = mb_tcp_snd_space(match->tcp);

    tx_batch_init_for_pcb(tx, match);
    mb_tcp_input(match->tcp, th, payload, now_ms, tcp_emit_cb, tx);

    enum mb_tcp_state cur_st = match->tcp->state;
    if (prev_st != MB_TCP_ESTABLISHED && cur_st == MB_TCP_ESTABLISHED) {
        match->connected = true;
        match->connecting = false;
        mb_wait_wake_all(&match->conn_waiters);
        mb_wait_wake_all(&match->tx_waiters);
        woke = true;
        if (match->parent_listener != nullptr && !match->queued_for_accept) {
            mb_inet_pcb_t *ls = match->parent_listener;
            if (ls->listening && !ls->closed) {
                match->queued_for_accept = true;
                match->accept_next = nullptr;
                if (ls->accept_tail != nullptr) {
                    ls->accept_tail->accept_next = match;
                } else {
                    ls->accept_head = match;
                }
                ls->accept_tail = match;
                ls->accept_count++;
                mb_wait_wake_all(&ls->rx_waiters);
            }
        }
    }
    if (match->tcp->rst_rcvd) {
        match->so_error = (prev_st == MB_TCP_SYN_SENT) ? MB_ECONNREFUSED.code : MB_ECONNRESET.code;
        match->connected = false;
        match->connecting = false;
        mb_wait_wake_all(&match->conn_waiters);
        mb_wait_wake_all(&match->rx_waiters);
        mb_wait_wake_all(&match->tx_waiters);
        woke = true;
    }
    if (mb_tcp_rcv_avail(match->tcp) > prev_rcv || mb_tcp_can_recv_eof(match->tcp) ||
        cur_st == MB_TCP_CLOSED) {
        mb_wait_wake_all(&match->rx_waiters);
        woke = true;
    }
    if (mb_tcp_snd_space(match->tcp) > prev_snd_sp) {
        mb_wait_wake_all(&match->tx_waiters);
        woke = true;
    }
    mb_spin_unlock(&g_pcb_lock);

    tx_batch_flush(ns, tx);
    txb_free(tx);
    if (woke) {
        mb_kq_notify_io();
    }
}

void mb_net_rx_tcp4(mb_netstack_t *MB_NONNULL ns, uint32_t src_be, uint32_t dst_be,
                    const mb_tcp_hdr_t *MB_NONNULL th, mb_span_t payload)
    MB_REQUIRES(!&g_pcb_lock) {
    net_rx_tcp_common(ns, false, src_be, dst_be, nullptr, nullptr, th, payload);
}

void mb_net_rx_tcp6(mb_netstack_t *MB_NONNULL ns, const uint8_t src[MB_NONNULL static 16],
                    const uint8_t dst[MB_NONNULL static 16], const mb_tcp_hdr_t *MB_NONNULL th,
                    mb_span_t payload) MB_REQUIRES(!&g_pcb_lock) {
    net_rx_tcp_common(ns, true, 0U, 0U, src, dst, th, payload);
}

/* ---------------- Timer Tick & Interface-Down Teardown ---------------- */

void mb_net_transport_timer_tick(mb_netstack_t *MB_NONNULL ns, uint64_t now_ms)
    MB_REQUIRES(!&g_pcb_lock) {
    tx_batch_t *tx = txb_alloc();
    if (tx == nullptr) {
        return;
    }
    memset(tx, 0, sizeof(*tx));
    mb_inet_pcb_t *reap[16] = {};
    size_t nreap = 0U;
    bool woke = false;

    mb_spin_lock(&g_pcb_lock);
    for (size_t i = 0U; i < INET_MAX_PCBS; i++) {
        mb_inet_pcb_t *p = g_pcbs[i];
        if (p == nullptr || p->ns != ns || p->type != MB_SOCK_STREAM || p->tcp == nullptr ||
            p->listening) {
            continue;
        }
        if (p->tcp->state == MB_TCP_TIME_WAIT && p->tcp->timewait_deadline_ms > now_ms + 200U) {
            p->tcp->timewait_deadline_ms = now_ms + 200U;
        }
        bool was_to = p->tcp->timed_out;
        enum mb_tcp_state prev_st = p->tcp->state;

        /* Temporarily set current PCB addressing on batch for emitted retransmits. */
        bool use_v6 = (p->domain == MB_AF_INET6) && !ip6_is_v4mapped(p->faddr6, nullptr);
        tx->is_v6 = use_v6;
        if (use_v6) {
            memcpy(tx->src6, p->laddr6, 16U);
            memcpy(tx->dst6, p->faddr6, 16U);
        } else if (p->domain == MB_AF_INET6) {
            (void)ip6_is_v4mapped(p->laddr6, &tx->src4);
            (void)ip6_is_v4mapped(p->faddr6, &tx->dst4);
        } else {
            tx->src4 = p->laddr4;
            tx->dst4 = p->faddr4;
        }
        tx->ttl = p->opts.ttl;

        mb_tcp_tick(p->tcp, now_ms, tcp_emit_cb, tx);

        if (!was_to && p->tcp->timed_out) {
            p->so_error = MB_ETIMEDOUT.code;
            p->connected = false;
            p->connecting = false;
            mb_wait_wake_all(&p->conn_waiters);
            mb_wait_wake_all(&p->rx_waiters);
            mb_wait_wake_all(&p->tx_waiters);
            woke = true;
        } else if (prev_st != MB_TCP_CLOSED && p->tcp->state == MB_TCP_CLOSED) {
            mb_wait_wake_all(&p->rx_waiters);
            mb_wait_wake_all(&p->tx_waiters);
            woke = true;
        }
        if (p->closed && p->tcp->state == MB_TCP_CLOSED && nreap < MB_ARRAY_LEN(reap)) {
            g_pcbs[i] = nullptr;
            p->in_table = false;
            reap[nreap++] = p;
        }
    }
    mb_spin_unlock(&g_pcb_lock);

    tx_batch_flush(ns, tx);
    txb_free(tx);
    for (size_t i = 0U; i < nreap; i++) {
        mb_inet_pcb_release(reap[i]);
    }
    if (woke) {
        mb_kq_notify_io();
    }
}

void mb_net_transport_on_iface_down(mb_netstack_t *MB_NONNULL ns, uint32_t ifindex)
    MB_REQUIRES(!&g_pcb_lock) {
    (void)ifindex;
    bool woke = false;
    mb_spin_lock(&g_pcb_lock);
    for (size_t i = 0U; i < INET_MAX_PCBS; i++) {
        mb_inet_pcb_t *p = g_pcbs[i];
        if (p == nullptr || p->ns != ns || p->type != MB_SOCK_STREAM || p->tcp == nullptr ||
            p->listening) {
            continue;
        }
        bool is_lo = (p->domain == MB_AF_INET && ((tr_bswap32(p->faddr4) >> 24) == 127U));
        if (!is_lo && p->tcp->state != MB_TCP_CLOSED) {
            p->so_error = MB_ECONNRESET.code;
            p->connected = false;
            p->connecting = false;
            p->tcp->state = MB_TCP_CLOSED;
            mb_wait_wake_all(&p->conn_waiters);
            mb_wait_wake_all(&p->rx_waiters);
            mb_wait_wake_all(&p->tx_waiters);
            woke = true;
        }
    }
    mb_spin_unlock(&g_pcb_lock);
    if (woke) {
        mb_kq_notify_io();
    }
}

void mb_net_transport_abort_netstack(mb_netstack_t *MB_NONNULL ns) MB_REQUIRES(!&g_pcb_lock) {
    bool woke = false;
    mb_spin_lock(&g_pcb_lock);
    for (size_t i = 0U; i < INET_MAX_PCBS; i++) {
        mb_inet_pcb_t *p = g_pcbs[i];
        if (p == nullptr || p->ns != ns) {
            continue;
        }
        p->so_error = MB_ENETDOWN.code;
        p->connected = false;
        p->connecting = false;
        p->listening = false;
        if (p->tcp != nullptr) {
            p->tcp->state = MB_TCP_CLOSED;
        }
        mb_wait_wake_all(&p->conn_waiters);
        mb_wait_wake_all(&p->rx_waiters);
        mb_wait_wake_all(&p->tx_waiters);
        woke = true;
    }
    mb_spin_unlock(&g_pcb_lock);
    if (woke) {
        mb_kq_notify_io();
    }
}

/* ---------------- PCB Projections (netstat / sockstat) ---------------- */

size_t mb_inet_list_pcbs(int proto, mb_inet_pcb_info_t *MB_NONNULL out, size_t max_out)
    MB_REQUIRES(!&g_pcb_lock) {
    size_t n = 0U;
    mb_spin_lock(&g_pcb_lock);
    for (size_t i = 0U; i < INET_MAX_PCBS && n < max_out; i++) {
        mb_inet_pcb_t *p = g_pcbs[i];
        if (p == nullptr || p->closed || p->proto != proto) {
            continue;
        }
        memset(&out[n], 0, sizeof(out[n]));
        out[n].serial = p->serial;
        out[n].domain = p->domain;
        out[n].proto = p->proto;
        out[n].laddr4 = p->laddr4;
        out[n].faddr4 = p->faddr4;
        memcpy(out[n].laddr6, p->laddr6, 16U);
        memcpy(out[n].faddr6, p->faddr6, 16U);
        out[n].lport = p->lport;
        out[n].fport = p->fport;
        out[n].tcp_state = (p->tcp != nullptr) ? (uint8_t)p->tcp->state : 0U;
        out[n].rcv_cc = (p->tcp != nullptr) ? p->tcp->rcv_len : p->dq_bytes;
        out[n].snd_cc = (p->tcp != nullptr) ? p->tcp->snd_len : 0U;
        n++;
    }
    mb_spin_unlock(&g_pcb_lock);
    return n;
}

/* ---------------- AF_ROUTE Control-Plane Handler ---------------- */

static size_t sa_roundup(size_t l) {
    return (l == 0U) ? 8U : ((l + 7U) & ~7U);
}

static uint8_t mask6_to_plen(const uint8_t m[static 16]) {
    uint8_t bits = 0U;
    for (size_t i = 0U; i < 16U; i++) {
        for (int b = 7; b >= 0; b--) {
            if ((m[i] & (1U << b)) != 0U) {
                bits++;
            } else {
                return bits;
            }
        }
    }
    return bits;
}

void mb_net_handle_route_msg(mb_netstack_t *MB_NONNULL ns, const uint8_t *MB_NONNULL req,
                             size_t len, mb_ctrl_reply_fn_t MB_NONNULL reply_fn,
                             void *MB_NONNULL reply_ctx) {
    if (len < 32U) {
        return;
    }
    uint8_t rtm_type = req[3];
    uint32_t rtm_flags = 0U;
    uint32_t rtm_addrs = 0U;
    memcpy(&rtm_flags, req + 8, 4U);
    memcpy(&rtm_addrs, req + 12, 4U);

    size_t hdr_len = 152U;
    mb_errno_t err = MB_OK;

    uint16_t out_ifidx = 0U;
    if (len >= hdr_len &&
        (rtm_type == 1U /* RTM_ADD */ || rtm_type == 2U /* RTM_DELETE */ ||
         rtm_type == 3U /* RTM_CHANGE */ || rtm_type == 4U /* RTM_GET */)) {
        size_t off = hdr_len;
        bool has_dst = false;
        bool has_gw = false;
        bool has_mask = false;
        uint8_t dst_fam = 0U;
        uint32_t dst4 = 0U, gw4 = 0U, mask4 = 0xffffffffU;
        uint8_t dst6[16] = {}, gw6[16] = {}, mask6[16] = {};
        uint8_t plen6 = 128U;
        uint32_t explicit_ifidx = 0U;

        for (uint32_t bit = 0U; bit < 8U && off + 2U <= len; bit++) {
            uint32_t m = 1U << bit;
            if ((rtm_addrs & m) == 0U) {
                continue;
            }
            uint8_t sa_len = req[off];
            uint8_t sa_fam = req[off + 1U];
            size_t step = sa_roundup(sa_len);
            if (off + step > len) {
                break;
            }
            if (m == 0x01U /* RTA_DST */) {
                has_dst = true;
                dst_fam = sa_fam;
                if (sa_fam == (uint8_t)MB_AF_INET && sa_len >= 8U) {
                    memcpy(&dst4, req + off + 4U, 4U);
                } else if (sa_fam == (uint8_t)MB_AF_INET6 && sa_len >= 24U) {
                    memcpy(dst6, req + off + 8U, 16U);
                }
            } else if (m == 0x02U /* RTA_GATEWAY */) {
                has_gw = true;
                if (sa_fam == (uint8_t)MB_AF_INET && sa_len >= 8U) {
                    memcpy(&gw4, req + off + 4U, 4U);
                } else if (sa_fam == (uint8_t)MB_AF_INET6 && sa_len >= 24U) {
                    memcpy(gw6, req + off + 8U, 16U);
                } else if (sa_fam == 18U /* AF_LINK */ && sa_len >= 6U) {
                    uint16_t idx = 0U;
                    memcpy(&idx, req + off + 2U, 2U);
                    explicit_ifidx = idx;
                }
            } else if (m == 0x04U /* RTA_NETMASK */) {
                has_mask = true;
                if (sa_len == 0U) {
                    mask4 = 0U;
                    plen6 = 0U;
                } else if (dst_fam == (uint8_t)MB_AF_INET) {
                    uint8_t tmp[16] = {};
                    size_t cp = (sa_len <= 16U) ? sa_len : 16U;
                    memcpy(tmp, req + off, cp);
                    memcpy(&mask4, tmp + 4U, 4U);
                } else if (dst_fam == (uint8_t)MB_AF_INET6) {
                    uint8_t tmp[28] = {};
                    size_t cp = (sa_len <= 28U) ? sa_len : 28U;
                    memcpy(tmp, req + off, cp);
                    memcpy(mask6, tmp + 8U, 16U);
                    plen6 = mask6_to_plen(mask6);
                }
            } else if (m == 0x10U /* RTA_IFP */ && sa_fam == 18U && sa_len >= 6U) {
                uint16_t idx = 0U;
                memcpy(&idx, req + off + 2U, 2U);
                explicit_ifidx = idx;
            }
            off += step;
        }

        if (has_dst && dst_fam == (uint8_t)MB_AF_INET) {
            if (!has_mask && dst4 == 0U) {
                mask4 = 0U;
            }
            if (rtm_type == 4U /* RTM_GET */) {
                mb_route4_entry_t gr = {};
                if (mb_net_route4_lookup(ns, dst4, &gr, nullptr)) {
                    out_ifidx = (uint16_t)gr.ifindex;
                } else {
                    err = MB_ESRCH;
                }
            } else if (rtm_type == 2U /* RTM_DELETE */) {
                err = mb_net_route4_del(ns, dst4, mask4);
            } else {
                uint32_t ifidx = explicit_ifidx;
                if (ifidx == 0U && has_gw && gw4 != 0U) {
                    mb_route4_entry_t gwr = {};
                    if (mb_net_route4_lookup(ns, gw4, &gwr, nullptr)) {
                        ifidx = gwr.ifindex;
                    }
                }
                if (ifidx == 0U) {
                    mb_iface_info_t *ifc =
                        (mb_iface_info_t *)mb_kmalloc(MB_NET_MAX_IFACES * sizeof(*ifc),
                                                      alignof(mb_iface_info_t));
                    if (ifc != nullptr) {
                        size_t ni = mb_net_list_ifaces(ns, ifc, MB_NET_MAX_IFACES);
                        ifidx = (ni > 1U) ? ifc[1].index : 1U;
                        mb_kfree(ifc, MB_NET_MAX_IFACES * sizeof(*ifc), alignof(mb_iface_info_t));
                    } else {
                        ifidx = 1U;
                    }
                }
                err = mb_net_route4_add(ns, dst4, mask4, gw4, ifidx, rtm_flags);
            }
        } else if (has_dst && dst_fam == (uint8_t)MB_AF_INET6) {
            if (!has_mask && ip6_is_zero(dst6)) {
                plen6 = 0U;
            }
            if (rtm_type == 4U /* RTM_GET */) {
                mb_route6_entry_t gr6 = {};
                if (mb_net_route6_lookup(ns, dst6, &gr6, nullptr)) {
                    out_ifidx = (uint16_t)gr6.ifindex;
                } else {
                    err = MB_ESRCH;
                }
            } else if (rtm_type == 2U) {
                err = mb_net_route6_del(ns, dst6, plen6);
            } else {
                uint32_t ifidx = explicit_ifidx;
                if (ifidx == 0U && has_gw && !ip6_is_zero(gw6)) {
                    mb_route6_entry_t gwr = {};
                    if (mb_net_route6_lookup(ns, gw6, &gwr, nullptr)) {
                        ifidx = gwr.ifindex;
                    }
                }
                if (ifidx == 0U) {
                    mb_iface_info_t *ifc =
                        (mb_iface_info_t *)mb_kmalloc(MB_NET_MAX_IFACES * sizeof(*ifc),
                                                      alignof(mb_iface_info_t));
                    if (ifc != nullptr) {
                        size_t ni = mb_net_list_ifaces(ns, ifc, MB_NET_MAX_IFACES);
                        ifidx = (ni > 1U) ? ifc[1].index : 1U;
                        mb_kfree(ifc, MB_NET_MAX_IFACES * sizeof(*ifc), alignof(mb_iface_info_t));
                    } else {
                        ifidx = 1U;
                    }
                }
                err = mb_net_route6_add(ns, dst6, plen6, has_gw ? gw6 : nullptr, ifidx, rtm_flags);
            }
        }
    }

    uint8_t *rep = (uint8_t *)mb_kmalloc(len, 16U);
    if (rep == nullptr) {
        return;
    }
    memcpy(rep, req, len);
    int32_t rerr = mb_is_err(err) ? err.code : 0;
    uint32_t rfl = rtm_flags | 0x40U; /* RTF_DONE */
    if (out_ifidx != 0U) {
        memcpy(rep + 4U, &out_ifidx, 2U);
    }
    memcpy(rep + 8U, &rfl, 4U);
    memcpy(rep + 24U, &rerr, 4U);
    reply_fn(reply_ctx, rep, len);
    mb_kfree(rep, len, 16U);
}

/* ---------------- AF_NETLINK (NETLINK_ROUTE) Control-Plane Handler ---------------- */

static size_t nl_put_nla(uint8_t *MB_NONNULL dst, size_t off, uint16_t type,
                         const void *MB_NONNULL val, size_t vlen) {
    uint16_t nla_len = (uint16_t)(4U + vlen);
    memcpy(dst + off, &nla_len, 2U);
    memcpy(dst + off + 2U, &type, 2U);
    memcpy(dst + off + 4U, val, vlen);
    return off + ((nla_len + 3U) & ~3U);
}

static void nl_send_done(uint32_t seq, uint32_t pid, mb_ctrl_reply_fn_t MB_NONNULL reply_fn,
                         void *MB_NONNULL reply_ctx) {
    uint8_t done[20] = {};
    uint32_t dlen = 20U;
    uint16_t dtype = 3U; /* NLMSG_DONE */
    uint16_t dflags = 2U;
    memcpy(done + 0U, &dlen, 4U);
    memcpy(done + 4U, &dtype, 2U);
    memcpy(done + 6U, &dflags, 2U);
    memcpy(done + 8U, &seq, 4U);
    memcpy(done + 12U, &pid, 4U);
    reply_fn(reply_ctx, done, sizeof(done));
}

static uint8_t mask4_to_plen(uint32_t mask_be) {
    uint32_t h = tr_bswap32(mask_be);
    uint8_t bits = 0U;
    for (int i = 31; i >= 0; i--) {
        if ((h & (1U << i)) != 0U) {
            bits++;
        } else {
            break;
        }
    }
    return bits;
}

static uint32_t plen_to_mask4(uint8_t plen) {
    if (plen == 0U) {
        return 0U;
    }
    if (plen >= 32U) {
        return 0xffffffffU;
    }
    return tr_bswap32(~0U << (32U - plen));
}

typedef struct {
    mb_ctrl_reply_fn_t MB_NONNULL fn;
    void *MB_NONNULL ctx;
} pf_nl_bridge_t;

static void pf_nl_bridge_cb(void *MB_NONNULL vctx, const void *MB_NONNULL data, size_t len) {
    pf_nl_bridge_t *b = (pf_nl_bridge_t *)vctx;
    b->fn(b->ctx, (const uint8_t *)data, len);
}

static void netlink_handle_generic(mb_netstack_t *MB_NONNULL ns, const uint8_t *MB_NONNULL req,
                                   size_t len, mb_ctrl_reply_fn_t MB_NONNULL reply_fn,
                                   void *MB_NONNULL reply_ctx) {
    if (len < 20U) {
        return;
    }
    uint16_t nlmsg_type = 0U;
    uint32_t nlmsg_seq = 0U;
    uint32_t nlmsg_pid = 0U;
    memcpy(&nlmsg_type, req + 4U, 2U);
    memcpy(&nlmsg_seq, req + 8U, 4U);
    memcpy(&nlmsg_pid, req + 12U, 4U);

    if (nlmsg_type == 16U /* GENL_ID_CTRL */) {
        uint8_t cmd = req[16];
        if (cmd == 3U /* CTRL_CMD_GETFAMILY */) {
            char fam_name[32] = {};
            size_t roff = 20U;
            while (roff + 4U <= len) {
                uint16_t alen = 0U, atype = 0U;
                memcpy(&alen, req + roff, 2U);
                memcpy(&atype, req + roff + 2U, 2U);
                if (alen < 4U || roff + alen > len) {
                    break;
                }
                if ((atype & 0x3FFFU) == 2U /* CTRL_ATTR_FAMILY_NAME */ && alen > 4U) {
                    size_t sl = (size_t)alen - 4U;
                    if (sl >= sizeof(fam_name)) {
                        sl = sizeof(fam_name) - 1U;
                    }
                    memcpy(fam_name, req + roff + 4U, sl);
                    fam_name[sl] = '\0';
                }
                roff += ((size_t)alen + 3U) & ~3U;
            }
            if (strcmp(fam_name, "pfctl") == 0) {
                uint8_t rep[128] = {};
                uint16_t rtype = 16U; /* GENL_ID_CTRL */
                uint16_t rflags = 0U;
                memcpy(rep + 4U, &rtype, 2U);
                memcpy(rep + 6U, &rflags, 2U);
                memcpy(rep + 8U, &nlmsg_seq, 4U);
                memcpy(rep + 12U, &nlmsg_pid, 4U);
                rep[16] = 1U; /* CTRL_CMD_NEWFAMILY */
                rep[17] = 2U; /* version */
                size_t off = 20U;
                uint16_t fid = MB_PFNL_FAMILY_ID;
                uint32_t fver = 1U;
                uint32_t fhdr = 0U;
                uint32_t fmax = 90U;
                off = nl_put_nla(rep, off, 1U /* CTRL_ATTR_FAMILY_ID */, &fid, sizeof(fid));
                off = nl_put_nla(rep, off, 2U /* CTRL_ATTR_FAMILY_NAME */, "pfctl", 6U);
                off = nl_put_nla(rep, off, 3U /* CTRL_ATTR_VERSION */, &fver, sizeof(fver));
                off = nl_put_nla(rep, off, 4U /* CTRL_ATTR_HDRSIZE */, &fhdr, sizeof(fhdr));
                off = nl_put_nla(rep, off, 5U /* CTRL_ATTR_MAXATTR */, &fmax, sizeof(fmax));
                uint32_t tot = (uint32_t)off;
                memcpy(rep, &tot, 4U);
                reply_fn(reply_ctx, rep, off);
                return;
            }
        }
        uint8_t ack[36] = {};
        uint32_t alen = 36U;
        uint16_t atype = 2U; /* NLMSG_ERROR */
        int32_t err = -(int32_t)MB_ENOENT.code;
        memcpy(ack + 0U, &alen, 4U);
        memcpy(ack + 4U, &atype, 2U);
        memcpy(ack + 8U, &nlmsg_seq, 4U);
        memcpy(ack + 12U, &nlmsg_pid, 4U);
        memcpy(ack + 16U, &err, 4U);
        memcpy(ack + 20U, req, 16U);
        reply_fn(reply_ctx, ack, sizeof(ack));
        return;
    }

    if (nlmsg_type == MB_PFNL_FAMILY_ID) {
        pf_nl_bridge_t br = { .fn = reply_fn, .ctx = reply_ctx };
        mb_pf_nl_handle(ns, req, len, pf_nl_bridge_cb, &br);
        return;
    }

    uint8_t ack[36] = {};
    uint32_t alen = 36U;
    uint16_t atype = 2U; /* NLMSG_ERROR */
    int32_t err = -(int32_t)MB_ENOENT.code;
    memcpy(ack + 0U, &alen, 4U);
    memcpy(ack + 4U, &atype, 2U);
    memcpy(ack + 8U, &nlmsg_seq, 4U);
    memcpy(ack + 12U, &nlmsg_pid, 4U);
    memcpy(ack + 16U, &err, 4U);
    memcpy(ack + 20U, req, 16U);
    reply_fn(reply_ctx, ack, sizeof(ack));
}

void mb_net_handle_netlink_msg(mb_netstack_t *MB_NONNULL ns, int protocol,
                               const uint8_t *MB_NONNULL req, size_t len,
                               mb_ctrl_reply_fn_t MB_NONNULL reply_fn,
                               void *MB_NONNULL reply_ctx) {
    if (len < 16U) {
        return;
    }
    if (protocol == 16 /* NETLINK_GENERIC */) {
        netlink_handle_generic(ns, req, len, reply_fn, reply_ctx);
        return;
    }
    uint16_t nlmsg_type = 0U;
    uint16_t nlmsg_flags = 0U;
    uint32_t nlmsg_seq = 0U;
    uint32_t nlmsg_pid = 0U;
    memcpy(&nlmsg_type, req + 4U, 2U);
    memcpy(&nlmsg_flags, req + 6U, 2U);
    memcpy(&nlmsg_seq, req + 8U, 4U);
    memcpy(&nlmsg_pid, req + 12U, 4U);
    bool is_dump = (nlmsg_flags & 0x0300U) != 0U;

    if (nlmsg_type == 18U /* RTM_GETLINK */) {
        int32_t want_ifidx = 0;
        char want_name[16] = {};
        if (!is_dump && len >= 32U) {
            memcpy(&want_ifidx, req + 20U, 4U);
            size_t roff = 32U;
            while (roff + 4U <= len) {
                uint16_t alen = 0U, atype = 0U;
                memcpy(&alen, req + roff, 2U);
                memcpy(&atype, req + roff + 2U, 2U);
                if (alen < 4U || roff + alen > len) {
                    break;
                }
                if (atype == 3U /* IFLA_IFNAME */ && alen > 4U) {
                    size_t sl = (size_t)alen - 4U;
                    if (sl >= sizeof(want_name)) {
                        sl = sizeof(want_name) - 1U;
                    }
                    memcpy(want_name, req + roff + 4U, sl);
                    want_name[sl] = '\0';
                }
                roff += ((size_t)alen + 3U) & ~3U;
            }
        }
        mb_iface_info_t *ifs =
            (mb_iface_info_t *)mb_kmalloc(MB_NET_MAX_IFACES * sizeof(*ifs),
                                          alignof(mb_iface_info_t));
        if (ifs == nullptr) {
            return;
        }
        size_t n = mb_net_list_ifaces(ns, ifs, MB_NET_MAX_IFACES);
        bool matched = false;
        for (size_t i = 0U; i < n; i++) {
            if (!is_dump) {
                if (want_name[0] != '\0' && strcmp(ifs[i].name, want_name) != 0) {
                    continue;
                }
                if (want_ifidx > 0 && (int32_t)ifs[i].index != want_ifidx) {
                    continue;
                }
            }
            matched = true;
            uint8_t msg[160] = {};
            uint16_t rtype = 16U; /* RTM_NEWLINK */
            uint16_t rflags = is_dump ? 2U : 0U;
            uint16_t iftype = (ifs[i].kind == MB_IF_LOOPBACK) ? 24U : 6U;
            int32_t ifidx = (int32_t)ifs[i].index;
            uint32_t ifflags = ifs[i].flags;
            memcpy(msg + 4U, &rtype, 2U);
            memcpy(msg + 6U, &rflags, 2U);
            memcpy(msg + 8U, &nlmsg_seq, 4U);
            memcpy(msg + 12U, &nlmsg_pid, 4U);
            memcpy(msg + 18U, &iftype, 2U);
            memcpy(msg + 20U, &ifidx, 4U);
            memcpy(msg + 24U, &ifflags, 4U);
            size_t off = 32U;
            size_t nlen = strnlen(ifs[i].name, 15U) + 1U;
            off = nl_put_nla(msg, off, 3U, ifs[i].name, nlen);
            uint32_t mtu = ifs[i].mtu;
            off = nl_put_nla(msg, off, 4U, &mtu, sizeof(mtu));
            if (ifs[i].kind == MB_IF_ETHERNET) {
                off = nl_put_nla(msg, off, 1U, ifs[i].mac, 6U);
            }
            uint8_t oper = ifs[i].link_up ? 6U : 2U;
            off = nl_put_nla(msg, off, 16U, &oper, 1U);
            uint32_t mlen = (uint32_t)off;
            memcpy(msg + 0U, &mlen, 4U);
            reply_fn(reply_ctx, msg, off);
        }
        mb_kfree(ifs, MB_NET_MAX_IFACES * sizeof(*ifs), alignof(mb_iface_info_t));
        if (is_dump) {
            nl_send_done(nlmsg_seq, nlmsg_pid, reply_fn, reply_ctx);
        } else if (!matched) {
            uint8_t ack[36] = {};
            uint32_t nlen = 36U;
            uint16_t rtype = 2U; /* NLMSG_ERROR */
            int32_t ecode = -MB_ENXIO.code;
            memcpy(ack + 0U, &nlen, 4U);
            memcpy(ack + 4U, &rtype, 2U);
            memcpy(ack + 8U, &nlmsg_seq, 4U);
            memcpy(ack + 12U, &nlmsg_pid, 4U);
            memcpy(ack + 16U, &ecode, 4U);
            memcpy(ack + 20U, req, 16U);
            reply_fn(reply_ctx, ack, sizeof(ack));
        }
        return;
    }

    if (nlmsg_type == 16U /* RTM_NEWLINK */ && len >= 32U) {
        int32_t ifidx = 0;
        uint32_t ifflags = 0U, ifchange = 0U;
        memcpy(&ifidx, req + 20U, 4U);
        memcpy(&ifflags, req + 24U, 4U);
        memcpy(&ifchange, req + 28U, 4U);
        char ifname[16] = {};
        uint32_t new_mtu = 0U;
        size_t roff = 32U;
        while (roff + 4U <= len) {
            uint16_t alen = 0U, atype = 0U;
            memcpy(&alen, req + roff, 2U);
            memcpy(&atype, req + roff + 2U, 2U);
            if (alen < 4U || roff + alen > len) {
                break;
            }
            size_t vlen = (size_t)alen - 4U;
            if (atype == 3U && vlen > 0U) {
                size_t sl = (vlen >= sizeof(ifname)) ? (sizeof(ifname) - 1U) : vlen;
                memcpy(ifname, req + roff + 4U, sl);
                ifname[sl] = '\0';
            } else if (atype == 4U && vlen >= 4U) {
                memcpy(&new_mtu, req + roff + 4U, 4U);
            }
            roff += ((size_t)alen + 3U) & ~3U;
        }
        mb_iface_info_t inf = {};
        bool ok = false;
        if (ifidx > 0) {
            ok = mb_net_get_iface_by_index(ns, (uint32_t)ifidx, &inf);
        } else if (ifname[0] != '\0') {
            ok = mb_net_get_iface_by_name(ns, ifname, &inf);
        }
        mb_errno_t rerr = MB_ENXIO;
        if (ok) {
            rerr = MB_OK;
            if (ifchange != 0U) {
                uint32_t merged = (inf.flags & ~ifchange) | (ifflags & ifchange);
                rerr = mb_net_iface_set_flags(ns, inf.name, merged);
            }
            if (mb_is_ok(rerr) && new_mtu >= 68U) {
                rerr = mb_net_iface_set_mtu(ns, inf.name, new_mtu);
            }
        }
        uint8_t ack[36] = {};
        uint32_t nlen = 36U;
        uint16_t rtype = 2U;
        int32_t ecode = mb_is_err(rerr) ? -rerr.code : 0;
        memcpy(ack + 0U, &nlen, 4U);
        memcpy(ack + 4U, &rtype, 2U);
        memcpy(ack + 8U, &nlmsg_seq, 4U);
        memcpy(ack + 12U, &nlmsg_pid, 4U);
        memcpy(ack + 16U, &ecode, 4U);
        memcpy(ack + 20U, req, 16U);
        reply_fn(reply_ctx, ack, sizeof(ack));
        return;
    }

    if ((nlmsg_type == 20U /* RTM_NEWADDR */ || nlmsg_type == 21U /* RTM_DELADDR */) &&
        len >= 24U) {
        uint8_t fam = req[16];
        uint8_t plen = req[17];
        uint32_t ifidx = 0U;
        memcpy(&ifidx, req + 20U, 4U);
        uint32_t local4 = 0U, addr4 = 0U, bcast4 = 0U;
        bool has_local4 = false, has_addr4 = false;
        uint8_t local6[16] = {}, addr6[16] = {};
        bool has_local6 = false, has_addr6 = false;
        size_t roff = 24U;
        while (roff + 4U <= len) {
            uint16_t alen = 0U, atype = 0U;
            memcpy(&alen, req + roff, 2U);
            memcpy(&atype, req + roff + 2U, 2U);
            if (alen < 4U || roff + alen > len) {
                break;
            }
            size_t vlen = (size_t)alen - 4U;
            if (atype == 1U /* IFA_ADDRESS */) {
                if (fam == (uint8_t)MB_AF_INET && vlen >= 4U) {
                    memcpy(&addr4, req + roff + 4U, 4U);
                    has_addr4 = true;
                } else if (fam == (uint8_t)MB_AF_INET6 && vlen >= 16U) {
                    memcpy(addr6, req + roff + 4U, 16U);
                    has_addr6 = true;
                }
            } else if (atype == 2U /* IFA_LOCAL */) {
                if (fam == (uint8_t)MB_AF_INET && vlen >= 4U) {
                    memcpy(&local4, req + roff + 4U, 4U);
                    has_local4 = true;
                } else if (fam == (uint8_t)MB_AF_INET6 && vlen >= 16U) {
                    memcpy(local6, req + roff + 4U, 16U);
                    has_local6 = true;
                }
            } else if (atype == 4U /* IFA_BROADCAST */ && fam == (uint8_t)MB_AF_INET &&
                       vlen >= 4U) {
                memcpy(&bcast4, req + roff + 4U, 4U);
            }
            roff += ((size_t)alen + 3U) & ~3U;
        }
        mb_iface_info_t inf = {};
        mb_errno_t rerr = MB_ENXIO;
        if (mb_net_get_iface_by_index(ns, ifidx, &inf)) {
            if (fam == (uint8_t)MB_AF_INET && (has_local4 || has_addr4)) {
                uint32_t ip = has_local4 ? local4 : addr4;
                if (nlmsg_type == 21U) {
                    rerr = mb_net_iface_del_addr4(ns, inf.name, ip);
                } else {
                    uint32_t mask = (plen > 0U) ? plen_to_mask4(plen) : 0x00ffffffU;
                    rerr = mb_net_iface_add_addr4(ns, inf.name, ip, mask, bcast4);
                }
            } else if (fam == (uint8_t)MB_AF_INET6 && (has_local6 || has_addr6)) {
                const uint8_t *ip6 = has_local6 ? local6 : addr6;
                if (nlmsg_type == 21U) {
                    rerr = mb_net_iface_del_addr6(ns, inf.name, ip6);
                } else {
                    rerr = mb_net_iface_add_addr6(ns, inf.name, ip6, (plen > 0U) ? plen : 64U);
                }
            } else {
                rerr = MB_EINVAL;
            }
        }
        uint8_t ack[36] = {};
        uint32_t nlen = 36U;
        uint16_t rtype = 2U; /* NLMSG_ERROR */
        int32_t ecode = mb_is_err(rerr) ? -rerr.code : 0;
        memcpy(ack + 0U, &nlen, 4U);
        memcpy(ack + 4U, &rtype, 2U);
        memcpy(ack + 8U, &nlmsg_seq, 4U);
        memcpy(ack + 12U, &nlmsg_pid, 4U);
        memcpy(ack + 16U, &ecode, 4U);
        memcpy(ack + 20U, req, 16U);
        reply_fn(reply_ctx, ack, sizeof(ack));
        return;
    }

    if (nlmsg_type == 22U /* RTM_GETADDR */) {
        uint8_t want_fam = (len >= 17U) ? req[16] : 0U;
        uint32_t want_ifidx = 0U;
        if (len >= 24U) {
            memcpy(&want_ifidx, req + 20U, 4U);
        }
        mb_iface_info_t *ifs =
            (mb_iface_info_t *)mb_kmalloc(MB_NET_MAX_IFACES * sizeof(*ifs),
                                          alignof(mb_iface_info_t));
        if (ifs == nullptr) {
            return;
        }
        size_t n = mb_net_list_ifaces(ns, ifs, MB_NET_MAX_IFACES);
        for (size_t i = 0U; i < n; i++) {
            if (want_ifidx != 0U && ifs[i].index != want_ifidx) {
                continue;
            }
            size_t nlen = strnlen(ifs[i].name, 15U) + 1U;
            if (want_fam == 0U || want_fam == (uint8_t)MB_AF_INET) {
                for (size_t a = 0U; a < ifs[i].n_addr4; a++) {
                    uint8_t msg[128] = {};
                    uint16_t rtype = 20U;
                    uint16_t rflags = is_dump ? 2U : 0U;
                    memcpy(msg + 4U, &rtype, 2U);
                    memcpy(msg + 6U, &rflags, 2U);
                    memcpy(msg + 8U, &nlmsg_seq, 4U);
                    memcpy(msg + 12U, &nlmsg_pid, 4U);
                    msg[16] = (uint8_t)MB_AF_INET;
                    msg[17] = mask4_to_plen(ifs[i].addr4[a].mask);
                    msg[18] = 0x80U;
                    msg[19] = (ifs[i].kind == MB_IF_LOOPBACK) ? 254U : 0U;
                    uint32_t ifidx = ifs[i].index;
                    memcpy(msg + 20U, &ifidx, 4U);
                    size_t off = 24U;
                    off = nl_put_nla(msg, off, 1U, &ifs[i].addr4[a].addr, 4U);
                    off = nl_put_nla(msg, off, 2U, &ifs[i].addr4[a].addr, 4U);
                    off = nl_put_nla(msg, off, 3U, ifs[i].name, nlen);
                    if (ifs[i].addr4[a].broadcast != 0U) {
                        off = nl_put_nla(msg, off, 4U, &ifs[i].addr4[a].broadcast, 4U);
                    }
                    uint32_t mlen = (uint32_t)off;
                    memcpy(msg + 0U, &mlen, 4U);
                    reply_fn(reply_ctx, msg, off);
                }
            }
            if (want_fam == 0U || want_fam == (uint8_t)MB_AF_INET6) {
                for (size_t a = 0U; a < ifs[i].n_addr6; a++) {
                    uint8_t msg[128] = {};
                    uint16_t rtype = 20U;
                    uint16_t rflags = is_dump ? 2U : 0U;
                    memcpy(msg + 4U, &rtype, 2U);
                    memcpy(msg + 6U, &rflags, 2U);
                    memcpy(msg + 8U, &nlmsg_seq, 4U);
                    memcpy(msg + 12U, &nlmsg_pid, 4U);
                    msg[16] = (uint8_t)MB_AF_INET6;
                    msg[17] = ifs[i].addr6[a].prefix_len;
                    msg[18] = 0x80U;
                    msg[19] = 0U;
                    uint32_t ifidx = ifs[i].index;
                    memcpy(msg + 20U, &ifidx, 4U);
                    size_t off = 24U;
                    off = nl_put_nla(msg, off, 1U, ifs[i].addr6[a].addr, 16U);
                    uint32_t mlen = (uint32_t)off;
                    memcpy(msg + 0U, &mlen, 4U);
                    reply_fn(reply_ctx, msg, off);
                }
            }
        }
        mb_kfree(ifs, MB_NET_MAX_IFACES * sizeof(*ifs), alignof(mb_iface_info_t));
        if (is_dump) {
            nl_send_done(nlmsg_seq, nlmsg_pid, reply_fn, reply_ctx);
        }
        return;
    }

    if (nlmsg_type == 26U /* RTM_GETROUTE */) {
        uint8_t want_fam = (len >= 17U) ? req[16] : 0U;
        if (!is_dump && len >= 28U) {
            uint8_t dst_len = req[17];
            uint32_t dst4 = 0U;
            uint8_t dst6[16] = {};
            size_t roff = 28U;
            while (roff + 4U <= len) {
                uint16_t alen = 0U, atype = 0U;
                memcpy(&alen, req + roff, 2U);
                memcpy(&atype, req + roff + 2U, 2U);
                if (alen < 4U || roff + alen > len) {
                    break;
                }
                size_t vlen = (size_t)alen - 4U;
                if (atype == 1U /* RTA_DST */) {
                    if (want_fam == (uint8_t)MB_AF_INET && vlen >= 4U) {
                        memcpy(&dst4, req + roff + 4U, 4U);
                    } else if (want_fam == (uint8_t)MB_AF_INET6 && vlen >= 16U) {
                        memcpy(dst6, req + roff + 4U, 16U);
                    }
                }
                roff += ((size_t)alen + 3U) & ~3U;
            }
            if (want_fam == (uint8_t)MB_AF_INET) {
                mb_route4_entry_t found = {};
                bool ok = mb_net_route4_lookup(ns, dst4, &found, nullptr);
                if (ok && dst_len == 0U && found.mask != 0U) {
                    ok = false;
                }
                if (ok) {
                    uint8_t msg[128] = {};
                    uint16_t rtype = 24U;
                    memcpy(msg + 4U, &rtype, 2U);
                    memcpy(msg + 8U, &nlmsg_seq, 4U);
                    memcpy(msg + 12U, &nlmsg_pid, 4U);
                    msg[16] = (uint8_t)MB_AF_INET;
                    msg[17] = mask4_to_plen(found.mask);
                    msg[20] = 254U;
                    msg[21] = 2U;
                    msg[23] = 1U;
                    size_t off = 28U;
                    off = nl_put_nla(msg, off, 1U, &found.dst, 4U);
                    if (found.gateway != 0U) {
                        off = nl_put_nla(msg, off, 5U, &found.gateway, 4U);
                    }
                    off = nl_put_nla(msg, off, 4U, &found.ifindex, 4U);
                    off = nl_put_nla(msg, off, 14U, &found.flags, 4U);
                    uint32_t mlen = (uint32_t)off;
                    memcpy(msg + 0U, &mlen, 4U);
                    reply_fn(reply_ctx, msg, off);
                    return;
                }
            } else if (want_fam == (uint8_t)MB_AF_INET6) {
                mb_route6_entry_t found6 = {};
                bool ok = mb_net_route6_lookup(ns, dst6, &found6, nullptr);
                if (ok && dst_len == 0U && found6.prefix_len != 0U) {
                    ok = false;
                }
                if (ok) {
                    uint8_t msg[160] = {};
                    uint16_t rtype = 24U;
                    memcpy(msg + 4U, &rtype, 2U);
                    memcpy(msg + 8U, &nlmsg_seq, 4U);
                    memcpy(msg + 12U, &nlmsg_pid, 4U);
                    msg[16] = (uint8_t)MB_AF_INET6;
                    msg[17] = found6.prefix_len;
                    msg[20] = 254U;
                    msg[21] = 2U;
                    msg[23] = 1U;
                    size_t off = 28U;
                    off = nl_put_nla(msg, off, 1U, found6.dst, 16U);
                    if (found6.has_gateway) {
                        off = nl_put_nla(msg, off, 5U, found6.gateway, 16U);
                    }
                    off = nl_put_nla(msg, off, 4U, &found6.ifindex, 4U);
                    off = nl_put_nla(msg, off, 14U, &found6.flags, 4U);
                    uint32_t mlen = (uint32_t)off;
                    memcpy(msg + 0U, &mlen, 4U);
                    reply_fn(reply_ctx, msg, off);
                    return;
                }
            }
            uint8_t ack[36] = {};
            uint32_t nlen = 36U;
            uint16_t rtype = 2U; /* NLMSG_ERROR */
            int32_t ecode = -MB_ESRCH.code;
            memcpy(ack + 0U, &nlen, 4U);
            memcpy(ack + 4U, &rtype, 2U);
            memcpy(ack + 8U, &nlmsg_seq, 4U);
            memcpy(ack + 12U, &nlmsg_pid, 4U);
            memcpy(ack + 16U, &ecode, 4U);
            memcpy(ack + 20U, req, 16U);
            reply_fn(reply_ctx, ack, sizeof(ack));
            return;
        }
        if (want_fam == 0U || want_fam == (uint8_t)MB_AF_INET) {
            mb_route4_entry_t *r4 =
                (mb_route4_entry_t *)mb_kmalloc(MB_NET_MAX_ROUTES * sizeof(*r4),
                                                alignof(mb_route4_entry_t));
            if (r4 != nullptr) {
                size_t n4 = mb_net_route4_list(ns, r4, MB_NET_MAX_ROUTES);
                for (size_t i = 0U; i < n4; i++) {
                    uint8_t msg[128] = {};
                    uint16_t rtype = 24U;
                    uint16_t rflags = 2U;
                    memcpy(msg + 4U, &rtype, 2U);
                    memcpy(msg + 6U, &rflags, 2U);
                    memcpy(msg + 8U, &nlmsg_seq, 4U);
                    memcpy(msg + 12U, &nlmsg_pid, 4U);
                    msg[16] = (uint8_t)MB_AF_INET;
                    msg[17] = mask4_to_plen(r4[i].mask);
                    msg[20] = 254U;
                    msg[21] = 2U;
                    msg[23] = 1U;
                    size_t off = 28U;
                    off = nl_put_nla(msg, off, 1U, &r4[i].dst, 4U);
                    if (r4[i].gateway != 0U) {
                        off = nl_put_nla(msg, off, 5U, &r4[i].gateway, 4U);
                    }
                    off = nl_put_nla(msg, off, 4U, &r4[i].ifindex, 4U);
                    off = nl_put_nla(msg, off, 14U, &r4[i].flags, 4U);
                    uint32_t mlen = (uint32_t)off;
                    memcpy(msg + 0U, &mlen, 4U);
                    reply_fn(reply_ctx, msg, off);
                }
                mb_kfree(r4, MB_NET_MAX_ROUTES * sizeof(*r4), alignof(mb_route4_entry_t));
            }
        }
        if (want_fam == 0U || want_fam == (uint8_t)MB_AF_INET6) {
            mb_route6_entry_t *r6 =
                (mb_route6_entry_t *)mb_kmalloc(MB_NET_MAX_ROUTES * sizeof(*r6),
                                                alignof(mb_route6_entry_t));
            if (r6 != nullptr) {
                size_t n6 = mb_net_route6_list(ns, r6, MB_NET_MAX_ROUTES);
                for (size_t i = 0U; i < n6; i++) {
                    uint8_t msg[160] = {};
                    uint16_t rtype = 24U;
                    uint16_t rflags = 2U;
                    memcpy(msg + 4U, &rtype, 2U);
                    memcpy(msg + 6U, &rflags, 2U);
                    memcpy(msg + 8U, &nlmsg_seq, 4U);
                    memcpy(msg + 12U, &nlmsg_pid, 4U);
                    msg[16] = (uint8_t)MB_AF_INET6;
                    msg[17] = r6[i].prefix_len;
                    msg[20] = 254U;
                    msg[21] = 2U;
                    msg[23] = 1U;
                    size_t off = 28U;
                    off = nl_put_nla(msg, off, 1U, r6[i].dst, 16U);
                    if (r6[i].has_gateway) {
                        off = nl_put_nla(msg, off, 5U, r6[i].gateway, 16U);
                    }
                    off = nl_put_nla(msg, off, 4U, &r6[i].ifindex, 4U);
                    off = nl_put_nla(msg, off, 14U, &r6[i].flags, 4U);
                    uint32_t mlen = (uint32_t)off;
                    memcpy(msg + 0U, &mlen, 4U);
                    reply_fn(reply_ctx, msg, off);
                }
                mb_kfree(r6, MB_NET_MAX_ROUTES * sizeof(*r6), alignof(mb_route6_entry_t));
            }
        }
        nl_send_done(nlmsg_seq, nlmsg_pid, reply_fn, reply_ctx);
        return;
    }

    if ((nlmsg_type == 24U /* RTM_NEWROUTE */ || nlmsg_type == 25U /* RTM_DELROUTE */) &&
        len >= 28U) {
        uint8_t fam = req[16];
        uint8_t dst_len = req[17];
        uint32_t dst4 = 0U, gw4 = 0U, oif = 0U;
        uint8_t dst6[16] = {}, gw6[16] = {};
        bool has_gw6 = false;
        size_t off = 28U;
        while (off + 4U <= len) {
            uint16_t alen = 0U, atype = 0U;
            memcpy(&alen, req + off, 2U);
            memcpy(&atype, req + off + 2U, 2U);
            if (alen < 4U || off + alen > len) {
                break;
            }
            size_t vlen = (size_t)alen - 4U;
            if (atype == 1U) {
                if (fam == (uint8_t)MB_AF_INET && vlen >= 4U) {
                    memcpy(&dst4, req + off + 4U, 4U);
                } else if (fam == (uint8_t)MB_AF_INET6 && vlen >= 16U) {
                    memcpy(dst6, req + off + 4U, 16U);
                }
            } else if (atype == 5U) {
                if (fam == (uint8_t)MB_AF_INET && vlen >= 4U) {
                    memcpy(&gw4, req + off + 4U, 4U);
                } else if (fam == (uint8_t)MB_AF_INET6 && vlen >= 16U) {
                    memcpy(gw6, req + off + 4U, 16U);
                    has_gw6 = true;
                }
            } else if (atype == 4U && vlen >= 4U) {
                memcpy(&oif, req + off + 4U, 4U);
            }
            off += ((size_t)alen + 3U) & ~3U;
        }
        mb_errno_t rerr = MB_OK;
        if (fam == (uint8_t)MB_AF_INET) {
            uint32_t mask = plen_to_mask4(dst_len);
            if (nlmsg_type == 25U) {
                rerr = mb_net_route4_del(ns, dst4, mask);
            } else {
                if (oif == 0U && gw4 != 0U) {
                    mb_route4_entry_t gr = {};
                    if (mb_net_route4_lookup(ns, gw4, &gr, nullptr)) {
                        oif = gr.ifindex;
                    }
                }
                if (oif == 0U) {
                    oif = 2U;
                }
                rerr = mb_net_route4_add(ns, dst4, mask, gw4, oif,
                                         0x0001U | (gw4 != 0U ? 0x0002U : 0U));
            }
        } else if (fam == (uint8_t)MB_AF_INET6) {
            if (nlmsg_type == 25U) {
                rerr = mb_net_route6_del(ns, dst6, dst_len);
            } else {
                if (oif == 0U) {
                    oif = 2U;
                }
                rerr = mb_net_route6_add(ns, dst6, dst_len, has_gw6 ? gw6 : nullptr, oif,
                                         0x0001U | (has_gw6 ? 0x0002U : 0U));
            }
        }
        uint8_t ack[36] = {};
        uint32_t nlen = 36U;
        uint16_t rtype = 2U;
        int32_t ecode = mb_is_err(rerr) ? -rerr.code : 0;
        memcpy(ack + 0U, &nlen, 4U);
        memcpy(ack + 4U, &rtype, 2U);
        memcpy(ack + 8U, &nlmsg_seq, 4U);
        memcpy(ack + 12U, &nlmsg_pid, 4U);
        memcpy(ack + 16U, &ecode, 4U);
        memcpy(ack + 20U, req, 16U);
        reply_fn(reply_ctx, ack, sizeof(ack));
        return;
    }

    if (nlmsg_type == 30U /* RTM_GETNEIGH */) {
        uint8_t want_fam = (len >= 17U) ? req[16] : 0U;
        int32_t want_ifidx = 0;
        if (len >= 24U) {
            memcpy(&want_ifidx, req + 20U, 4U);
        }
        if (want_fam == 0U || want_fam == (uint8_t)MB_AF_INET) {
            mb_neigh4_info_t *n4 =
                (mb_neigh4_info_t *)mb_kmalloc(MB_NET_MAX_NEIGH * sizeof(*n4),
                                               alignof(mb_neigh4_info_t));
            if (n4 != nullptr) {
                size_t cnt = mb_net_neigh4_list(ns, n4, MB_NET_MAX_NEIGH);
                for (size_t i = 0U; i < cnt; i++) {
                    if (want_ifidx > 0 && (int32_t)n4[i].ifindex != want_ifidx) {
                        continue;
                    }
                    uint8_t msg[128] = {};
                    uint16_t rtype = 28U; /* RTM_NEWNEIGH */
                    uint16_t rflags = is_dump ? 2U : 0U;
                    int32_t ifidx = (int32_t)n4[i].ifindex;
                    uint16_t state = 0x02U; /* NUD_REACHABLE */
                    memcpy(msg + 4U, &rtype, 2U);
                    memcpy(msg + 6U, &rflags, 2U);
                    memcpy(msg + 8U, &nlmsg_seq, 4U);
                    memcpy(msg + 12U, &nlmsg_pid, 4U);
                    msg[16] = (uint8_t)MB_AF_INET;
                    memcpy(msg + 20U, &ifidx, 4U);
                    memcpy(msg + 24U, &state, 2U);
                    msg[27] = 1U;
                    size_t off = 28U;
                    off = nl_put_nla(msg, off, 1U /* NDA_DST */, &n4[i].ip, 4U);
                    off = nl_put_nla(msg, off, 2U /* NDA_LLADDR */, n4[i].mac, 6U);
                    off = nl_put_nla(msg, off, 8U /* NDA_IFINDEX */, &n4[i].ifindex, 4U);
                    uint32_t mlen = (uint32_t)off;
                    memcpy(msg + 0U, &mlen, 4U);
                    reply_fn(reply_ctx, msg, off);
                }
                mb_kfree(n4, MB_NET_MAX_NEIGH * sizeof(*n4), alignof(mb_neigh4_info_t));
            }
        }
        if (want_fam == 0U || want_fam == (uint8_t)MB_AF_INET6) {
            mb_neigh6_info_t *n6 =
                (mb_neigh6_info_t *)mb_kmalloc(MB_NET_MAX_NEIGH * sizeof(*n6),
                                               alignof(mb_neigh6_info_t));
            if (n6 != nullptr) {
                size_t cnt = mb_net_neigh6_list(ns, n6, MB_NET_MAX_NEIGH);
                for (size_t i = 0U; i < cnt; i++) {
                    if (want_ifidx > 0 && (int32_t)n6[i].ifindex != want_ifidx) {
                        continue;
                    }
                    uint8_t msg[128] = {};
                    uint16_t rtype = 28U; /* RTM_NEWNEIGH */
                    uint16_t rflags = is_dump ? 2U : 0U;
                    int32_t ifidx = (int32_t)n6[i].ifindex;
                    uint16_t state = 0x02U; /* NUD_REACHABLE */
                    memcpy(msg + 4U, &rtype, 2U);
                    memcpy(msg + 6U, &rflags, 2U);
                    memcpy(msg + 8U, &nlmsg_seq, 4U);
                    memcpy(msg + 12U, &nlmsg_pid, 4U);
                    msg[16] = (uint8_t)MB_AF_INET6;
                    memcpy(msg + 20U, &ifidx, 4U);
                    memcpy(msg + 24U, &state, 2U);
                    msg[27] = 1U;
                    size_t off = 28U;
                    off = nl_put_nla(msg, off, 1U /* NDA_DST */, n6[i].ip, 16U);
                    off = nl_put_nla(msg, off, 2U /* NDA_LLADDR */, n6[i].mac, 6U);
                    off = nl_put_nla(msg, off, 8U /* NDA_IFINDEX */, &n6[i].ifindex, 4U);
                    uint32_t mlen = (uint32_t)off;
                    memcpy(msg + 0U, &mlen, 4U);
                    reply_fn(reply_ctx, msg, off);
                }
                mb_kfree(n6, MB_NET_MAX_NEIGH * sizeof(*n6), alignof(mb_neigh6_info_t));
            }
        }
        nl_send_done(nlmsg_seq, nlmsg_pid, reply_fn, reply_ctx);
        return;
    }

    if (is_dump) {
        nl_send_done(nlmsg_seq, nlmsg_pid, reply_fn, reply_ctx);
        return;
    }
    uint8_t ack[36] = {};
    uint32_t nlen = 36U;
    uint16_t rtype = 2U;
    memcpy(ack + 0U, &nlen, 4U);
    memcpy(ack + 4U, &rtype, 2U);
    memcpy(ack + 8U, &nlmsg_seq, 4U);
    memcpy(ack + 12U, &nlmsg_pid, 4U);
    memcpy(ack + 20U, req, 16U);
    reply_fn(reply_ctx, ack, sizeof(ack));
}
