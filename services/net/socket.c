/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026, James R Kane */
/*
 * Layer 5 Socket Layer: full AF_UNIX (STREAM/DGRAM/SEQPACKET, SCM_RIGHTS with
 * mark-and-sweep cycle GC, SCM_CREDS/LOCAL_PEERCRED) plus minimal lo0 loopback,
 * AF_INET/AF_INET6 DGRAM, AF_ROUTE, and AF_NETLINK (docs/lld/sockets.md).
 * Zero raw-boundary lines.
 */

#include "sock_priv.h"
#include <core/mem.h>
#include <mb/mem.h>
#include <services/event.h>
#include <services/net.h>
#include <services/netstack.h>

constexpr size_t SOCK_MAX_ALL = 128U;
constexpr size_t SOCK_DEFAULT_BUF = 65536U;

enum sock_state : uint8_t {
    SS_UNBOUND = 0,
    SS_BOUND = 1,
    SS_LISTENING = 2,
    SS_CONNECTED = 3,
    SS_CLOSED = 4,
};

typedef struct sock_msg {
    uint8_t *MB_NULLABLE data;
    size_t len;
    size_t off;
    mb_sockaddr_t src;
    bool has_src;
    mb_sock_creds_t creds;
    size_t nrights;
    mb_file_t *MB_NULLABLE rights[MB_SOCK_MAX_RIGHTS];
    struct sock_msg *MB_NULLABLE next;
} sock_msg_t;

typedef struct accept_node {
    mb_socket_t *MB_NONNULL child;
    struct accept_node *MB_NULLABLE next;
} accept_node_t;

struct mb_socket {
    mb_refcount_t refs;
    uint64_t serial;
    int domain;
    int type;
    int protocol;

    mb_spinlock_t lock;
    enum sock_state state MB_GUARDED_BY(lock);
    bool shut_rd MB_GUARDED_BY(lock);
    bool shut_wr MB_GUARDED_BY(lock);
    bool want_creds MB_GUARDED_BY(lock);
    uint32_t rcvbuf MB_GUARDED_BY(lock);
    uint32_t sndbuf MB_GUARDED_BY(lock);
    mb_sockaddr_t local_addr MB_GUARDED_BY(lock);
    mb_sockaddr_t peer_addr MB_GUARDED_BY(lock);
    mb_sock_creds_t peer_creds MB_GUARDED_BY(lock);

    mb_socket_t *MB_NULLABLE peer MB_GUARDED_BY(lock);
    accept_node_t *MB_NULLABLE accept_head MB_GUARDED_BY(lock);
    accept_node_t *MB_NULLABLE accept_tail MB_GUARDED_BY(lock);
    uint32_t accept_count MB_GUARDED_BY(lock);
    uint32_t accept_backlog MB_GUARDED_BY(lock);

    sock_msg_t *MB_NULLABLE rq_head MB_GUARDED_BY(lock);
    sock_msg_t *MB_NULLABLE rq_tail MB_GUARDED_BY(lock);
    size_t rq_bytes MB_GUARDED_BY(lock);

    mb_wait_list_t read_waiters MB_GUARDED_BY(lock);
    mb_wait_list_t write_waiters MB_GUARDED_BY(lock);

    /* GC metadata guarded by g_sock_tbl_lock (MB_RANK_UNIX_GC < MB_RANK_SOCKET). */
    uint32_t gc_inflight;
    bool gc_marked;
    atomic_uint_least32_t ext_fd_refs;

    /* Owning VNET network stack instance (retained for socket lifetime). */
    mb_netstack_t *MB_NONNULL ns;

    /* Layer 5 INET/INET6 transport PCB (TCP/UDP/RAW over mb_netstack_t). */
    mb_inet_pcb_t *MB_NULLABLE inet;
};

static mb_spinlock_t g_sock_tbl_lock = MB_SPINLOCK_INIT_RANK(MB_RANK_UNIX_GC);
static mb_socket_t *MB_NULLABLE g_all_socks[SOCK_MAX_ALL] MB_GUARDED_BY(g_sock_tbl_lock);
static atomic_uint_least64_t g_sock_serial = 1ULL;
static atomic_uint_least32_t g_inflight_rights = 0U;

static mb_spinlock_t g_lo0_lock = MB_SPINLOCK_INIT_RANK(MB_RANK_SOCKET);
static mb_lo0_info_t g_lo0 MB_GUARDED_BY(g_lo0_lock);
static bool g_net_ready = false;

void mb_net_init(void) MB_REQUIRES(!&g_lo0_lock) {
    mb_netstack_init_default();
    if (g_net_ready) {
        return;
    }
    mb_spin_lock(&g_lo0_lock);
    memset(&g_lo0, 0, sizeof(g_lo0));
    memcpy(g_lo0.name, "lo0", 4U);
    g_lo0.index = 1U;
    g_lo0.flags = 0x8049U; /* IFF_UP | IFF_LOOPBACK | IFF_RUNNING | IFF_MULTICAST */
    g_lo0.mtu = 16384U;
    g_lo0.addr4 = 0x0100007fU; /* 127.0.0.1 in network byte order */
    g_lo0.mask4 = 0x000000ffU; /* 255.0.0.0 in network byte order */
    g_lo0.addr6[15] = 1U;      /* ::1 */
    g_lo0.lladdr6[0] = 0xfeU;
    g_lo0.lladdr6[1] = 0x80U;
    g_lo0.lladdr6[15] = 1U;
    mb_spin_unlock(&g_lo0_lock);
    g_net_ready = true;
}

void mb_lo0_get_info(mb_lo0_info_t *MB_NONNULL out) MB_REQUIRES(!&g_lo0_lock) {
    if (!g_net_ready) {
        mb_net_init();
    }
    mb_iface_info_t info = {};
    if (mb_net_get_iface_by_name(mb_netstack_default(), "lo0", &info)) {
        memset(out, 0, sizeof(*out));
        memcpy(out->name, "lo0", 4U);
        out->index = info.index;
        out->flags = info.flags;
        out->mtu = info.mtu;
        if (info.n_addr4 > 0U) {
            out->addr4 = info.addr4[0].addr;
            out->mask4 = info.addr4[0].mask;
        }
        if (info.n_addr6 > 0U) {
            memcpy(out->addr6, info.addr6[0].addr, 16U);
        }
        if (info.n_addr6 > 1U) {
            memcpy(out->lladdr6, info.addr6[1].addr, 16U);
        }
        return;
    }
    mb_spin_lock(&g_lo0_lock);
    *out = g_lo0;
    mb_spin_unlock(&g_lo0_lock);
}

void mb_lo0_set_flags(uint32_t flags) MB_REQUIRES(!&g_lo0_lock) {
    if (!g_net_ready) {
        mb_net_init();
    }
    (void)mb_net_iface_set_flags(mb_netstack_default(), "lo0", flags);
    mb_spin_lock(&g_lo0_lock);
    g_lo0.flags = flags | 0x0008U; /* preserve IFF_LOOPBACK */
    mb_spin_unlock(&g_lo0_lock);
}

void mb_lo0_set_mtu(uint32_t mtu) MB_REQUIRES(!&g_lo0_lock) {
    if (!g_net_ready) {
        mb_net_init();
    }
    (void)mb_net_iface_set_mtu(mb_netstack_default(), "lo0", mtu);
    if (mtu >= 576U && mtu <= 65536U) {
        mb_spin_lock(&g_lo0_lock);
        g_lo0.mtu = mtu;
        mb_spin_unlock(&g_lo0_lock);
    }
}

void mb_lo0_set_addr4(uint32_t addr4, uint32_t mask4) MB_REQUIRES(!&g_lo0_lock) {
    if (!g_net_ready) {
        mb_net_init();
    }
    (void)mb_net_iface_add_addr4(mb_netstack_default(), "lo0", addr4, mask4, 0U);
    mb_spin_lock(&g_lo0_lock);
    g_lo0.addr4 = addr4;
    if (mask4 != 0U) {
        g_lo0.mask4 = mask4;
    }
    mb_spin_unlock(&g_lo0_lock);
}

void mb_lo0_set_addr6(const uint8_t addr6[MB_NONNULL static 16]) MB_REQUIRES(!&g_lo0_lock) {
    if (!g_net_ready) {
        mb_net_init();
    }
    (void)mb_net_iface_add_addr6(mb_netstack_default(), "lo0", addr6, 128U);
    mb_spin_lock(&g_lo0_lock);
    memcpy(g_lo0.addr6, addr6, 16U);
    mb_spin_unlock(&g_lo0_lock);
}

static void free_sock_msg(sock_msg_t *MB_NONNULL m) {
    if (m->data != nullptr && m->len > 0U) {
        mb_kfree(m->data, m->len, 64U);
        m->data = nullptr;
    }
    for (size_t i = 0U; i < m->nrights; i++) {
        if (m->rights[i] != nullptr) {
            atomic_fetch_sub_explicit(&g_inflight_rights, 1U, memory_order_acq_rel);
            mb_file_release(m->rights[i]);
            m->rights[i] = nullptr;
        }
    }
    mb_kfree(m, sizeof(sock_msg_t), alignof(sock_msg_t));
}

static void enqueue_msg_locked(mb_socket_t *MB_NONNULL so, sock_msg_t *MB_NONNULL m)
    MB_REQUIRES(so->lock) {
    m->next = nullptr;
    if (so->rq_tail != nullptr) {
        so->rq_tail->next = m;
    } else {
        so->rq_head = m;
    }
    so->rq_tail = m;
    so->rq_bytes += m->len;
    mb_wait_wake_all(&so->read_waiters);
}

mb_errno_t mb_sock_create_in(mb_netstack_t *MB_NONNULL ns, int domain, int type, int protocol,
                             mb_socket_t *MB_NULLABLE *MB_NONNULL out)
    MB_REQUIRES(!&g_sock_tbl_lock) MB_REQUIRES(!&g_lo0_lock) {
    if (!g_net_ready) {
        mb_net_init();
    }
    if (domain != MB_AF_UNIX && domain != MB_AF_INET && domain != MB_AF_INET6 &&
        domain != MB_AF_ROUTE && domain != MB_AF_NETLINK) {
        return MB_EAFNOSUPPORT;
    }
    if (type != MB_SOCK_STREAM && type != MB_SOCK_DGRAM && type != MB_SOCK_RAW &&
        type != MB_SOCK_SEQPACKET) {
        return MB_EPROTOTYPE;
    }
    mb_socket_t *so = (mb_socket_t *)mb_kmalloc(sizeof(mb_socket_t), alignof(mb_socket_t));
    if (so == nullptr) {
        return MB_ENOMEM;
    }
    memset(so, 0, sizeof(*so));
    mb_ref_init(&so->refs, 1U);
    atomic_init(&so->ext_fd_refs, 1U);
    so->serial = atomic_fetch_add_explicit(&g_sock_serial, 1ULL, memory_order_acq_rel);
    so->domain = domain;
    so->type = type;
    so->protocol = protocol;
    mb_netstack_retain(ns);
    so->ns = ns;
    mb_spin_init_rank(&so->lock, MB_RANK_SOCKET);

    mb_spin_lock(&so->lock);
    so->state = SS_UNBOUND;
    so->rcvbuf = SOCK_DEFAULT_BUF;
    so->sndbuf = SOCK_DEFAULT_BUF;
    so->local_addr.family = (uint8_t)domain;
    mb_wait_list_init(&so->read_waiters);
    mb_wait_list_init(&so->write_waiters);
    mb_spin_unlock(&so->lock);

    if (domain == MB_AF_INET || domain == MB_AF_INET6) {
        mb_errno_t ierr = mb_inet_pcb_create(ns, domain, type, protocol, so->serial, &so->inet);
        if (mb_is_err(ierr) || so->inet == nullptr) {
            mb_netstack_release(ns);
            mb_kfree(so, sizeof(mb_socket_t), alignof(mb_socket_t));
            return mb_is_err(ierr) ? ierr : MB_ENOMEM;
        }
    }

    bool added = false;
    mb_spin_lock(&g_sock_tbl_lock);
    for (size_t i = 0U; i < SOCK_MAX_ALL; i++) {
        if (g_all_socks[i] == nullptr) {
            g_all_socks[i] = so;
            added = true;
            break;
        }
    }
    mb_spin_unlock(&g_sock_tbl_lock);
    if (!added) {
        if (so->inet != nullptr) {
            mb_inet_pcb_close(so->inet);
            mb_inet_pcb_release(so->inet);
        }
        mb_netstack_release(ns);
        mb_kfree(so, sizeof(mb_socket_t), alignof(mb_socket_t));
        return MB_ENFILE;
    }
    *out = so;
    return MB_OK;
}

mb_errno_t mb_sock_create(int domain, int type, int protocol,
                          mb_socket_t *MB_NULLABLE *MB_NONNULL out)
    MB_REQUIRES(!&g_sock_tbl_lock) MB_REQUIRES(!&g_lo0_lock) {
    return mb_sock_create_in(mb_netstack_default(), domain, type, protocol, out);
}

mb_netstack_t *MB_NONNULL mb_sock_netstack(const mb_socket_t *MB_NONNULL so) {
    return so->ns;
}

mb_errno_t mb_sock_pair(int domain, int type, int protocol,
                        mb_socket_t *MB_NULLABLE *MB_NONNULL out0,
                        mb_socket_t *MB_NULLABLE *MB_NONNULL out1)
    MB_REQUIRES(!&g_sock_tbl_lock) MB_REQUIRES(!&g_lo0_lock) {
    if (domain != MB_AF_UNIX) {
        return MB_EOPNOTSUPP;
    }
    mb_socket_t *s0 = nullptr;
    mb_socket_t *s1 = nullptr;
    mb_errno_t err = mb_sock_create(domain, type, protocol, &s0);
    if (mb_is_err(err) || s0 == nullptr) {
        return mb_is_err(err) ? err : MB_ENOMEM;
    }
    err = mb_sock_create(domain, type, protocol, &s1);
    if (mb_is_err(err) || s1 == nullptr) {
        mb_sock_close(s0);
        mb_sock_release(s0);
        return mb_is_err(err) ? err : MB_ENOMEM;
    }
    mb_sock_retain(s1);
    mb_sock_retain(s0);
    mb_spin_lock(&s0->lock);
    s0->peer = s1;
    s0->state = SS_CONNECTED;
    mb_spin_unlock(&s0->lock);

    mb_spin_lock(&s1->lock);
    s1->peer = s0;
    s1->state = SS_CONNECTED;
    mb_spin_unlock(&s1->lock);

    *out0 = s0;
    *out1 = s1;
    return MB_OK;
}

void mb_sock_retain(mb_socket_t *MB_NONNULL so) {
    mb_ref_acquire(&so->refs);
}

void mb_sock_close(mb_socket_t *MB_NONNULL so) MB_REQUIRES(!&g_sock_tbl_lock) {
    atomic_fetch_sub_explicit(&so->ext_fd_refs, 1U, memory_order_acq_rel);
    if (so->inet != nullptr) {
        mb_inet_pcb_close(so->inet);
    }
    mb_socket_t *peer = nullptr;
    sock_msg_t *drop_msgs = nullptr;
    accept_node_t *drop_acc = nullptr;

    mb_spin_lock(&so->lock);
    so->state = SS_CLOSED;
    so->shut_rd = true;
    so->shut_wr = true;
    peer = so->peer;
    so->peer = nullptr;
    drop_msgs = so->rq_head;
    so->rq_head = nullptr;
    so->rq_tail = nullptr;
    so->rq_bytes = 0U;
    drop_acc = so->accept_head;
    so->accept_head = nullptr;
    so->accept_tail = nullptr;
    so->accept_count = 0U;
    mb_wait_wake_all(&so->read_waiters);
    mb_wait_wake_all(&so->write_waiters);
    mb_spin_unlock(&so->lock);

    if (peer != nullptr) {
        mb_spin_lock(&peer->lock);
        if (peer->peer == so) {
            peer->shut_rd = true;
            peer->peer = nullptr;
            mb_wait_wake_all(&peer->read_waiters);
            mb_wait_wake_all(&peer->write_waiters);
        }
        mb_spin_unlock(&peer->lock);
        mb_sock_release(peer);
    }

    while (drop_msgs != nullptr) {
        sock_msg_t *nxt = drop_msgs->next;
        free_sock_msg(drop_msgs);
        drop_msgs = nxt;
    }
    while (drop_acc != nullptr) {
        accept_node_t *nxt = drop_acc->next;
        mb_sock_close(drop_acc->child);
        mb_sock_release(drop_acc->child);
        mb_kfree(drop_acc, sizeof(accept_node_t), alignof(accept_node_t));
        drop_acc = nxt;
    }
    mb_kq_notify_io();

    if (atomic_load_explicit(&g_inflight_rights, memory_order_acquire) > 0U) {
        mb_unix_gc();
    }
}

void mb_sock_release(mb_socket_t *MB_NONNULL so) MB_REQUIRES(!&g_sock_tbl_lock) {
    if (!mb_ref_release(&so->refs)) {
        return;
    }
    mb_spin_lock(&g_sock_tbl_lock);
    for (size_t i = 0U; i < SOCK_MAX_ALL; i++) {
        if (g_all_socks[i] == so) {
            g_all_socks[i] = nullptr;
            break;
        }
    }
    mb_spin_unlock(&g_sock_tbl_lock);
    if (so->inet != nullptr) {
        mb_inet_pcb_release(so->inet);
        so->inet = nullptr;
    }
    mb_netstack_release(so->ns);
    mb_kfree(so, sizeof(mb_socket_t), alignof(mb_socket_t));
}

/* Mark-and-sweep GC for cyclic AF_UNIX SCM_RIGHTS file-descriptor graphs. */
void mb_unix_gc(void) MB_REQUIRES(!&g_sock_tbl_lock) {
    mb_file_t *discard[64];
    size_t ndiscard = 0U;

    mb_spin_lock(&g_sock_tbl_lock);
    /* 1. Reset marks & count in-flight references held by AF_UNIX recv queues. */
    for (size_t i = 0U; i < SOCK_MAX_ALL; i++) {
        mb_socket_t *s = g_all_socks[i];
        if (s != nullptr) {
            s->gc_inflight = 0U;
            s->gc_marked = false;
        }
    }
    for (size_t i = 0U; i < SOCK_MAX_ALL; i++) {
        mb_socket_t *s = g_all_socks[i];
        if (s == nullptr || s->domain != MB_AF_UNIX) {
            continue;
        }
        mb_spin_lock(&s->lock);
        for (sock_msg_t *m = s->rq_head; m != nullptr; m = m->next) {
            for (size_t r = 0U; r < m->nrights; r++) {
                mb_file_t *rf = m->rights[r];
                if (rf != nullptr && rf->kind == MB_FILE_SOCKET && rf->socket != nullptr) {
                    rf->socket->gc_inflight++;
                }
            }
        }
        mb_spin_unlock(&s->lock);
    }

    /* 2. Mark sockets externally reachable from open fd tables (ext_fd_refs > 0). */
    for (size_t i = 0U; i < SOCK_MAX_ALL; i++) {
        mb_socket_t *s = g_all_socks[i];
        if (s != nullptr &&
            atomic_load_explicit(&s->ext_fd_refs, memory_order_acquire) > 0U) {
            s->gc_marked = true;
        }
    }

    /* 3. Fixed-point reachability propagation across queued SCM_RIGHTS edges. */
    bool changed = true;
    while (changed) {
        changed = false;
        for (size_t i = 0U; i < SOCK_MAX_ALL; i++) {
            mb_socket_t *s = g_all_socks[i];
            if (s == nullptr || !s->gc_marked || s->domain != MB_AF_UNIX) {
                continue;
            }
            mb_spin_lock(&s->lock);
            for (sock_msg_t *m = s->rq_head; m != nullptr; m = m->next) {
                for (size_t r = 0U; r < m->nrights; r++) {
                    mb_file_t *rf = m->rights[r];
                    if (rf != nullptr && rf->kind == MB_FILE_SOCKET && rf->socket != nullptr &&
                        !rf->socket->gc_marked) {
                        rf->socket->gc_marked = true;
                        changed = true;
                    }
                }
            }
            mb_spin_unlock(&s->lock);
        }
    }

    /* 4. Detach rights from any unreachable cyclic sockets to break cycles safely. */
    for (size_t i = 0U; i < SOCK_MAX_ALL; i++) {
        mb_socket_t *s = g_all_socks[i];
        if (s == nullptr || s->gc_marked || s->gc_inflight == 0U || s->domain != MB_AF_UNIX) {
            continue;
        }
        mb_spin_lock(&s->lock);
        for (sock_msg_t *m = s->rq_head; m != nullptr; m = m->next) {
            for (size_t r = 0U; r < m->nrights; r++) {
                if (m->rights[r] != nullptr && ndiscard < MB_ARRAY_LEN(discard)) {
                    discard[ndiscard++] = m->rights[r];
                    m->rights[r] = nullptr;
                }
            }
            m->nrights = 0U;
        }
        mb_spin_unlock(&s->lock);
    }
    mb_spin_unlock(&g_sock_tbl_lock);

    for (size_t i = 0U; i < ndiscard; i++) {
        atomic_fetch_sub_explicit(&g_inflight_rights, 1U, memory_order_acq_rel);
        mb_file_release(discard[i]);
    }
}

int mb_sock_domain(const mb_socket_t *MB_NONNULL so) {
    return so->domain;
}
int mb_sock_type(const mb_socket_t *MB_NONNULL so) {
    return so->type;
}
uint64_t mb_sock_serial(const mb_socket_t *MB_NONNULL so) {
    return so->serial;
}

static mb_socket_t *MB_NULLABLE find_unix_bound(const char *MB_NONNULL path)
    MB_REQUIRES(!&g_sock_tbl_lock) {
    mb_socket_t *found = nullptr;
    mb_spin_lock(&g_sock_tbl_lock);
    for (size_t i = 0U; i < SOCK_MAX_ALL; i++) {
        mb_socket_t *s = g_all_socks[i];
        if (s == nullptr || s->domain != MB_AF_UNIX) {
            continue;
        }
        mb_spin_lock(&s->lock);
        bool match = (s->state == SS_BOUND || s->state == SS_LISTENING) &&
                     s->local_addr.unix_path[0] != '\0' &&
                     strcmp(s->local_addr.unix_path, path) == 0;
        mb_spin_unlock(&s->lock);
        if (match) {
            mb_sock_retain(s);
            found = s;
            break;
        }
    }
    mb_spin_unlock(&g_sock_tbl_lock);
    return found;
}

mb_errno_t mb_sock_bind(mb_socket_t *MB_NONNULL so, const mb_sockaddr_t *MB_NONNULL addr)
    MB_REQUIRES(!&g_sock_tbl_lock) {
    if (so->inet != nullptr) {
        return mb_inet_pcb_bind(so->inet, addr);
    }
    if (so->domain == MB_AF_UNIX) {
        if (addr->unix_path[0] == '\0') {
            return MB_EINVAL;
        }
        mb_socket_t *dup = find_unix_bound(addr->unix_path);
        if (dup != nullptr) {
            mb_sock_release(dup);
            return MB_EADDRINUSE;
        }
        mb_spin_lock(&so->lock);
        so->local_addr = *addr;
        so->local_addr.family = (uint8_t)MB_AF_UNIX;
        so->state = SS_BOUND;
        mb_spin_unlock(&so->lock);
        return MB_OK;
    }
    if (so->domain == MB_AF_INET || so->domain == MB_AF_INET6 || so->domain == MB_AF_NETLINK) {
        mb_spin_lock(&so->lock);
        so->local_addr = *addr;
        so->local_addr.family = (uint8_t)so->domain;
        if ((so->domain == MB_AF_INET || so->domain == MB_AF_INET6) && so->local_addr.port == 0U) {
            so->local_addr.port = (uint16_t)(49152U + (so->serial & 0x3fffU));
        }
        so->state = SS_BOUND;
        mb_spin_unlock(&so->lock);
        return MB_OK;
    }
    return MB_OK;
}

mb_errno_t mb_sock_listen(mb_socket_t *MB_NONNULL so, int backlog) {
    if (so->inet != nullptr) {
        return mb_inet_pcb_listen(so->inet, backlog);
    }
    if (so->type != MB_SOCK_STREAM && so->type != MB_SOCK_SEQPACKET) {
        return MB_EOPNOTSUPP;
    }
    mb_spin_lock(&so->lock);
    if (so->state != SS_BOUND && so->state != SS_LISTENING) {
        mb_spin_unlock(&so->lock);
        return MB_EINVAL;
    }
    so->state = SS_LISTENING;
    so->accept_backlog = (backlog > 0) ? (uint32_t)backlog : 16U;
    mb_spin_unlock(&so->lock);
    return MB_OK;
}

mb_errno_t mb_sock_accept(mb_socket_t *MB_NONNULL so, bool nonblock,
                          mb_socket_t *MB_NULLABLE *MB_NONNULL out_peer,
                          mb_sockaddr_t *MB_NULLABLE out_addr, mb_sleepable_t *MB_NONNULL ctx)
    MB_REQUIRES(ctx) {
    if (so->inet != nullptr) {
        mb_inet_pcb_t *child_pcb = nullptr;
        mb_errno_t err = mb_inet_pcb_accept(so->inet, nonblock, &child_pcb, out_addr, ctx);
        if (mb_is_err(err) || child_pcb == nullptr) {
            return mb_is_err(err) ? err : MB_EIO;
        }
        mb_socket_t *cso = (mb_socket_t *)mb_kmalloc(sizeof(mb_socket_t), alignof(mb_socket_t));
        if (cso == nullptr) {
            mb_inet_pcb_close(child_pcb);
            mb_inet_pcb_release(child_pcb);
            return MB_ENOMEM;
        }
        memset(cso, 0, sizeof(*cso));
        mb_ref_init(&cso->refs, 1U);
        mb_netstack_retain(so->ns);
        cso->ns = so->ns;
        atomic_init(&cso->ext_fd_refs, 1U);
        cso->serial = atomic_fetch_add_explicit(&g_sock_serial, 1ULL, memory_order_acq_rel);
        cso->domain = so->domain;
        cso->type = so->type;
        cso->protocol = so->protocol;
        cso->inet = child_pcb;
        mb_spin_init_rank(&cso->lock, MB_RANK_SOCKET);
        mb_spin_lock(&cso->lock);
        cso->state = SS_CONNECTED;
        cso->rcvbuf = SOCK_DEFAULT_BUF;
        cso->sndbuf = SOCK_DEFAULT_BUF;
        mb_wait_list_init(&cso->read_waiters);
        mb_wait_list_init(&cso->write_waiters);
        mb_spin_unlock(&cso->lock);
        *out_peer = cso;
        return MB_OK;
    }
    for (;;) {
        bool sig_pending = mb_vfs_has_pending_signal();
        mb_spin_lock(&so->lock);
        if (so->state != SS_LISTENING) {
            mb_spin_unlock(&so->lock);
            return MB_EINVAL;
        }
        if (so->accept_head != nullptr) {
            accept_node_t *n = so->accept_head;
            so->accept_head = n->next;
            if (so->accept_head == nullptr) {
                so->accept_tail = nullptr;
            }
            if (so->accept_count > 0U) {
                so->accept_count--;
            }
            mb_socket_t *child = n->child;
            mb_spin_unlock(&so->lock);
            mb_kfree(n, sizeof(accept_node_t), alignof(accept_node_t));
            if (out_addr != nullptr) {
                mb_spin_lock(&child->lock);
                *out_addr = child->peer_addr;
                mb_spin_unlock(&child->lock);
            }
            *out_peer = child;
            return MB_OK;
        }
        if (nonblock) {
            mb_spin_unlock(&so->lock);
            return MB_EAGAIN;
        }
        if (sig_pending) {
            mb_spin_unlock(&so->lock);
            return MB_EINTR;
        }
        mb_wait_sleep(&so->lock, &so->read_waiters, 0ULL, ctx);
        mb_spin_unlock(&so->lock);
    }
}

mb_errno_t mb_sock_connect(mb_socket_t *MB_NONNULL so, const mb_sockaddr_t *MB_NONNULL addr,
                           const mb_sock_creds_t *MB_NONNULL creds, bool nonblock,
                           mb_sleepable_t *MB_NONNULL ctx)
    MB_REQUIRES(ctx) MB_REQUIRES(!&g_sock_tbl_lock) MB_REQUIRES(!&g_lo0_lock) {
    if (so->inet != nullptr) {
        return mb_inet_pcb_connect(so->inet, addr, nonblock, ctx);
    }
    (void)nonblock;
    (void)ctx;
    if (so->domain == MB_AF_UNIX) {
        if (addr->unix_path[0] == '\0') {
            return MB_ENOENT;
        }
        mb_socket_t *srv = find_unix_bound(addr->unix_path);
        if (srv == nullptr) {
            return MB_ENOENT;
        }
        if (so->type == MB_SOCK_DGRAM) {
            mb_spin_lock(&so->lock);
            so->peer_addr = *addr;
            so->peer_addr.family = (uint8_t)MB_AF_UNIX;
            so->state = SS_CONNECTED;
            mb_spin_unlock(&so->lock);
            mb_sock_release(srv);
            return MB_OK;
        }
        mb_spin_lock(&srv->lock);
        if (srv->state != SS_LISTENING) {
            mb_spin_unlock(&srv->lock);
            mb_sock_release(srv);
            return MB_ECONNREFUSED;
        }
        if (srv->accept_count >= srv->accept_backlog) {
            mb_spin_unlock(&srv->lock);
            mb_sock_release(srv);
            return MB_ECONNREFUSED;
        }
        mb_spin_unlock(&srv->lock);

        mb_socket_t *srv_child = nullptr;
        mb_errno_t err = mb_sock_create(MB_AF_UNIX, so->type, so->protocol, &srv_child);
        if (mb_is_err(err) || srv_child == nullptr) {
            mb_sock_release(srv);
            return mb_is_err(err) ? err : MB_ENOMEM;
        }
        accept_node_t *node = (accept_node_t *)mb_kmalloc(sizeof(*node), alignof(accept_node_t));
        if (node == nullptr) {
            mb_sock_close(srv_child);
            mb_sock_release(srv_child);
            mb_sock_release(srv);
            return MB_ENOMEM;
        }

        mb_sock_retain(srv_child);
        mb_sock_retain(so);

        mb_spin_lock(&so->lock);
        so->peer = srv_child;
        so->peer_addr = *addr;
        so->peer_creds = *creds;
        so->state = SS_CONNECTED;
        mb_sockaddr_t cli_local = so->local_addr;
        mb_spin_unlock(&so->lock);

        mb_spin_lock(&srv_child->lock);
        srv_child->peer = so;
        srv_child->local_addr = *addr;
        srv_child->peer_addr = cli_local;
        srv_child->peer_creds = *creds;
        srv_child->state = SS_CONNECTED;
        mb_spin_unlock(&srv_child->lock);

        node->child = srv_child;
        node->next = nullptr;
        mb_spin_lock(&srv->lock);
        if (srv->accept_tail != nullptr) {
            srv->accept_tail->next = node;
        } else {
            srv->accept_head = node;
        }
        srv->accept_tail = node;
        srv->accept_count++;
        mb_wait_wake_all(&srv->read_waiters);
        mb_spin_unlock(&srv->lock);

        mb_sock_release(srv);
        mb_kq_notify_io();
        return MB_OK;
    }

    if (so->domain == MB_AF_INET || so->domain == MB_AF_INET6) {
        if (so->type == MB_SOCK_DGRAM) {
            mb_spin_lock(&so->lock);
            so->peer_addr = *addr;
            so->state = SS_CONNECTED;
            mb_spin_unlock(&so->lock);
            return MB_OK;
        }
        return MB_ENETUNREACH;
    }
    return MB_EOPNOTSUPP;
}

mb_errno_t mb_sock_shutdown(mb_socket_t *MB_NONNULL so, int how) MB_REQUIRES(!&g_sock_tbl_lock) {
    if (so->inet != nullptr) {
        return mb_inet_pcb_shutdown(so->inet, how);
    }
    mb_socket_t *peer = nullptr;
    mb_spin_lock(&so->lock);
    if (how == MB_SHUT_RD || how == MB_SHUT_RDWR) {
        so->shut_rd = true;
        mb_wait_wake_all(&so->read_waiters);
    }
    if (how == MB_SHUT_WR || how == MB_SHUT_RDWR) {
        so->shut_wr = true;
        peer = so->peer;
        if (peer != nullptr) {
            mb_sock_retain(peer);
        }
        mb_wait_wake_all(&so->write_waiters);
    }
    mb_spin_unlock(&so->lock);
    if (peer != nullptr) {
        mb_spin_lock(&peer->lock);
        peer->shut_rd = true;
        mb_wait_wake_all(&peer->read_waiters);
        mb_spin_unlock(&peer->lock);
        mb_sock_release(peer);
    }
    mb_kq_notify_io();
    return MB_OK;
}

mb_errno_t mb_sock_getsockname(mb_socket_t *MB_NONNULL so, mb_sockaddr_t *MB_NONNULL out) {
    if (so->inet != nullptr) {
        return mb_inet_pcb_getsockname(so->inet, out);
    }
    mb_spin_lock(&so->lock);
    *out = so->local_addr;
    mb_spin_unlock(&so->lock);
    return MB_OK;
}

mb_errno_t mb_sock_getpeername(mb_socket_t *MB_NONNULL so, mb_sockaddr_t *MB_NONNULL out) {
    if (so->inet != nullptr) {
        return mb_inet_pcb_getpeername(so->inet, out);
    }
    mb_spin_lock(&so->lock);
    if (so->state != SS_CONNECTED) {
        mb_spin_unlock(&so->lock);
        return MB_ENOTCONN;
    }
    *out = so->peer_addr;
    mb_spin_unlock(&so->lock);
    return MB_OK;
}

mb_errno_t mb_sock_get_peercred(mb_socket_t *MB_NONNULL so, mb_sock_creds_t *MB_NONNULL out) {
    mb_spin_lock(&so->lock);
    if (so->domain != MB_AF_UNIX || so->state != SS_CONNECTED) {
        mb_spin_unlock(&so->lock);
        return MB_ENOTCONN;
    }
    *out = so->peer_creds;
    mb_spin_unlock(&so->lock);
    return MB_OK;
}

static void netlink_enqueue(mb_socket_t *MB_NONNULL so, const uint8_t *MB_NONNULL payload,
                            size_t len) {
    uint8_t *buf = (uint8_t *)mb_kmalloc(len, 64U);
    sock_msg_t *m = (sock_msg_t *)mb_kmalloc(sizeof(sock_msg_t), alignof(sock_msg_t));
    if (buf == nullptr || m == nullptr) {
        if (buf != nullptr) {
            mb_kfree(buf, len, 64U);
        }
        if (m != nullptr) {
            mb_kfree(m, sizeof(sock_msg_t), alignof(sock_msg_t));
        }
        return;
    }
    memset(m, 0, sizeof(*m));
    memcpy(buf, payload, len);
    m->data = buf;
    m->len = len;
    m->src.family = (uint8_t)MB_AF_NETLINK;
    m->has_src = true;

    mb_spin_lock(&so->lock);
    enqueue_msg_locked(so, m);
    mb_spin_unlock(&so->lock);
}

static void ctrl_reply_cb(void *MB_NONNULL ctx, const uint8_t *MB_NONNULL buf, size_t len) {
    mb_socket_t *so = (mb_socket_t *)ctx;
    netlink_enqueue(so, buf, len);
}

mb_errno_t mb_sock_send(mb_socket_t *MB_NONNULL so, const void *MB_NULLABLE data, size_t len,
                        const mb_sockaddr_t *MB_NULLABLE dst,
                        mb_file_t *MB_NULLABLE const *MB_NULLABLE rights, size_t nrights,
                        const mb_sock_creds_t *MB_NONNULL creds, uint32_t flags, bool nonblock,
                        size_t *MB_NONNULL out_sent, mb_sleepable_t *MB_NONNULL ctx)
    MB_REQUIRES(ctx) MB_REQUIRES(!&g_sock_tbl_lock) MB_REQUIRES(!&g_lo0_lock) {
    if (nrights > MB_SOCK_MAX_RIGHTS) {
        return MB_EMFILE;
    }

    if (so->inet != nullptr) {
        return mb_inet_pcb_send(so->inet, data, len, dst, flags, nonblock, out_sent, ctx);
    }
    if (so->domain == MB_AF_NETLINK) {
        if (data != nullptr && len > 0U) {
            mb_net_handle_netlink_msg(so->ns, so->protocol, (const uint8_t *)data, len,
                                      ctrl_reply_cb, so);
            mb_kq_notify_io();
        }
        *out_sent = len;
        return MB_OK;
    }
    if (so->domain == MB_AF_ROUTE) {
        if (data != nullptr && len > 0U) {
            mb_net_handle_route_msg(so->ns, (const uint8_t *)data, len, ctrl_reply_cb, so);
            mb_kq_notify_io();
        }
        *out_sent = len;
        return MB_OK;
    }

    mb_socket_t *target = nullptr;
    mb_sockaddr_t src_addr = {};

    if (so->domain == MB_AF_UNIX) {
        mb_spin_lock(&so->lock);
        if (so->shut_wr) {
            mb_spin_unlock(&so->lock);
            return MB_EPIPE;
        }
        src_addr = so->local_addr;
        if (so->type == MB_SOCK_STREAM || so->type == MB_SOCK_SEQPACKET) {
            target = so->peer;
            if (target != nullptr) {
                mb_sock_retain(target);
            }
        }
        mb_sockaddr_t saved_peer = so->peer_addr;
        bool is_conn = (so->state == SS_CONNECTED);
        mb_spin_unlock(&so->lock);

        if (so->type == MB_SOCK_DGRAM) {
            const mb_sockaddr_t *to = (dst != nullptr && dst->unix_path[0] != '\0')
                                          ? dst
                                          : (is_conn ? &saved_peer : nullptr);
            if (to == nullptr || to->unix_path[0] == '\0') {
                return MB_EDESTADDRREQ;
            }
            target = find_unix_bound(to->unix_path);
            if (target == nullptr) {
                return MB_ENOENT;
            }
        } else if (target == nullptr) {
            if ((flags & MB_MSG_NOSIGNAL) == 0U) {
                /* Caller (L6) delivers SIGPIPE on MB_EPIPE if !MSG_NOSIGNAL. */
            }
            return MB_EPIPE;
        }
    } else {
        return MB_ENETUNREACH;
    }

    sock_msg_t *m = (sock_msg_t *)mb_kmalloc(sizeof(sock_msg_t), alignof(sock_msg_t));
    if (m == nullptr) {
        mb_sock_release(target);
        return MB_ENOMEM;
    }
    memset(m, 0, sizeof(*m));
    if (len > 0U && data != nullptr) {
        m->data = (uint8_t *)mb_kmalloc(len, 64U);
        if (m->data == nullptr) {
            mb_kfree(m, sizeof(sock_msg_t), alignof(sock_msg_t));
            mb_sock_release(target);
            return MB_ENOMEM;
        }
        memcpy(m->data, data, len);
        m->len = len;
    }
    m->src = src_addr;
    m->has_src = (src_addr.unix_path[0] != '\0' || src_addr.port != 0U);
    m->creds = *creds;
    m->nrights = nrights;
    for (size_t i = 0U; i < nrights; i++) {
        if (rights != nullptr && rights[i] != nullptr) {
            mb_file_retain(rights[i]);
            m->rights[i] = rights[i];
            atomic_fetch_add_explicit(&g_inflight_rights, 1U, memory_order_acq_rel);
        }
    }

    mb_spin_lock(&target->lock);
    if (target->state == SS_CLOSED || target->shut_rd) {
        mb_spin_unlock(&target->lock);
        free_sock_msg(m);
        mb_sock_release(target);
        return MB_EPIPE;
    }
    enqueue_msg_locked(target, m);
    mb_spin_unlock(&target->lock);

    mb_sock_release(target);
    mb_kq_notify_io();
    *out_sent = len;
    return MB_OK;
}

mb_errno_t mb_sock_recv(mb_socket_t *MB_NONNULL so, void *MB_NULLABLE buf, size_t len,
                        mb_sockaddr_t *MB_NULLABLE out_src,
                        mb_file_t *MB_NULLABLE *MB_NULLABLE out_rights, size_t max_rights,
                        size_t *MB_NULLABLE out_nrights, mb_sock_creds_t *MB_NULLABLE out_creds,
                        uint32_t flags, bool nonblock, size_t *MB_NONNULL out_got,
                        mb_sleepable_t *MB_NONNULL ctx) MB_REQUIRES(ctx) {
    if (out_nrights != nullptr) {
        *out_nrights = 0U;
    }
    if (out_creds != nullptr) {
        memset(out_creds, 0, sizeof(*out_creds));
    }
    if (so->inet != nullptr) {
        return mb_inet_pcb_recv(so->inet, buf, len, out_src, flags, nonblock, out_got, ctx);
    }
    bool peek = (flags & MB_MSG_PEEK) != 0U;
    bool nb = nonblock || ((flags & MB_MSG_DONTWAIT) != 0U);

    for (;;) {
        bool sig_pending = mb_vfs_has_pending_signal();
        mb_spin_lock(&so->lock);
        if (so->rq_head != nullptr) {
            if (so->type == MB_SOCK_STREAM && !peek && out_rights == nullptr) {
                size_t total = 0U;
                sock_msg_t *free_list = nullptr;
                while (total < len && so->rq_head != nullptr) {
                    sock_msg_t *m = so->rq_head;
                    if (m->nrights > 0U && total > 0U) {
                        break;
                    }
                    if (total == 0U && out_src != nullptr && m->has_src) {
                        *out_src = m->src;
                    }
                    if (total == 0U && out_creds != nullptr && so->want_creds && m->creds.valid) {
                        *out_creds = m->creds;
                    }
                    size_t avail = m->len - m->off;
                    size_t take = (avail < (len - total)) ? avail : (len - total);
                    if (take > 0U && buf != nullptr && m->data != nullptr) {
                        memcpy((uint8_t *)buf + total, m->data + m->off, take);
                    }
                    total += take;
                    if (take < avail) {
                        m->off += take;
                        so->rq_bytes -= take;
                        break;
                    }
                    so->rq_head = m->next;
                    if (so->rq_head == nullptr) {
                        so->rq_tail = nullptr;
                    }
                    so->rq_bytes -= avail;
                    m->next = free_list;
                    free_list = m;
                }
                mb_spin_unlock(&so->lock);
                while (free_list != nullptr) {
                    sock_msg_t *nxt = free_list->next;
                    free_sock_msg(free_list);
                    free_list = nxt;
                }
                *out_got = total;
                return MB_OK;
            }
            sock_msg_t *m = so->rq_head;
            size_t avail = m->len - m->off;
            size_t take = (avail < len) ? avail : len;
            if (take > 0U && buf != nullptr && m->data != nullptr) {
                memcpy(buf, m->data + m->off, take);
            }
            if (out_src != nullptr && m->has_src) {
                *out_src = m->src;
            }
            if (out_creds != nullptr && so->want_creds && m->creds.valid) {
                *out_creds = m->creds;
            }
            bool pop_msg = false;
            if (!peek) {
                if (out_rights != nullptr && out_nrights != nullptr && m->nrights > 0U) {
                    size_t nr = (m->nrights < max_rights) ? m->nrights : max_rights;
                    for (size_t i = 0U; i < nr; i++) {
                        out_rights[i] = m->rights[i];
                        m->rights[i] = nullptr;
                        atomic_fetch_sub_explicit(&g_inflight_rights, 1U, memory_order_acq_rel);
                    }
                    *out_nrights = nr;
                }
                if (so->type == MB_SOCK_STREAM && take < avail) {
                    m->off += take;
                    so->rq_bytes -= take;
                } else {
                    so->rq_head = m->next;
                    if (so->rq_head == nullptr) {
                        so->rq_tail = nullptr;
                    }
                    so->rq_bytes -= avail;
                    pop_msg = true;
                }
            }
            mb_spin_unlock(&so->lock);
            if (pop_msg) {
                free_sock_msg(m);
            }
            *out_got = take;
            return MB_OK;
        }
        if (so->shut_rd || so->state == SS_CLOSED) {
            mb_spin_unlock(&so->lock);
            *out_got = 0U;
            return MB_OK;
        }
        if (nb) {
            mb_spin_unlock(&so->lock);
            return MB_EAGAIN;
        }
        if (sig_pending) {
            mb_spin_unlock(&so->lock);
            return MB_EINTR;
        }
        mb_wait_sleep(&so->lock, &so->read_waiters, 0ULL, ctx);
        mb_spin_unlock(&so->lock);
    }
}

uint16_t mb_sock_poll(mb_socket_t *MB_NONNULL so, uint16_t events) {
    if (so->inet != nullptr) {
        return mb_inet_pcb_poll(so->inet, events);
    }
    uint16_t rev = 0U;
    mb_spin_lock(&so->lock);
    if ((events & MB_POLLIN) != 0U) {
        if (so->rq_head != nullptr || so->accept_head != nullptr || so->shut_rd ||
            so->state == SS_CLOSED) {
            rev |= MB_POLLIN;
        }
    }
    if (so->shut_rd || so->state == SS_CLOSED) {
        rev |= MB_POLLHUP;
    }
    if ((events & MB_POLLOUT) != 0U && !so->shut_wr && so->state != SS_CLOSED) {
        rev |= MB_POLLOUT;
    }
    mb_spin_unlock(&so->lock);
    return rev;
}

void mb_sock_set_want_creds(mb_socket_t *MB_NONNULL so, bool enable) {
    mb_spin_lock(&so->lock);
    so->want_creds = enable;
    mb_spin_unlock(&so->lock);
}

bool mb_sock_get_want_creds(mb_socket_t *MB_NONNULL so) {
    mb_spin_lock(&so->lock);
    bool v = so->want_creds;
    mb_spin_unlock(&so->lock);
    return v;
}

void mb_sock_set_bufsizes(mb_socket_t *MB_NONNULL so, uint32_t rcvbuf, uint32_t sndbuf) {
    mb_spin_lock(&so->lock);
    if (rcvbuf >= 4096U && rcvbuf <= 1024U * 1024U) {
        so->rcvbuf = rcvbuf;
    }
    if (sndbuf >= 4096U && sndbuf <= 1024U * 1024U) {
        so->sndbuf = sndbuf;
    }
    mb_spin_unlock(&so->lock);
}

void mb_sock_get_bufsizes(mb_socket_t *MB_NONNULL so, uint32_t *MB_NONNULL out_rcv,
                          uint32_t *MB_NONNULL out_snd) {
    mb_spin_lock(&so->lock);
    *out_rcv = so->rcvbuf;
    *out_snd = so->sndbuf;
    mb_spin_unlock(&so->lock);
}

size_t mb_sock_bytes_available(mb_socket_t *MB_NONNULL so) {
    if (so->inet != nullptr) {
        return mb_inet_pcb_bytes_available(so->inet);
    }
    mb_spin_lock(&so->lock);
    size_t n = so->rq_bytes;
    mb_spin_unlock(&so->lock);
    return n;
}

int mb_sock_take_error(mb_socket_t *MB_NONNULL so) {
    if (so->inet != nullptr) {
        return mb_inet_pcb_take_error(so->inet);
    }
    return 0;
}

void mb_sock_get_opts(mb_socket_t *MB_NONNULL so, mb_sock_opts_t *MB_NONNULL out) {
    if (so->inet != nullptr) {
        mb_inet_pcb_get_opts(so->inet, out);
        return;
    }
    memset(out, 0, sizeof(*out));
    out->ttl = 64U;
    memcpy(out->tcp_cc, "cubic", 6U);
}

mb_errno_t mb_sock_set_opts(mb_socket_t *MB_NONNULL so, const mb_sock_opts_t *MB_NONNULL opts) {
    if (so->inet != nullptr) {
        return mb_inet_pcb_set_opts(so->inet, opts);
    }
    return MB_OK;
}

bool mb_sock_is_listening(mb_socket_t *MB_NONNULL so) {
    if (so->inet != nullptr) {
        return mb_inet_pcb_is_listening(so->inet);
    }
    mb_spin_lock(&so->lock);
    bool l = (so->state == SS_LISTENING);
    mb_spin_unlock(&so->lock);
    return l;
}

size_t mb_unix_list_pcbs(int sock_type, mb_unix_pcb_info_t *MB_NONNULL out, size_t max_out)
    MB_REQUIRES(!&g_sock_tbl_lock) {
    size_t n = 0U;
    mb_spin_lock(&g_sock_tbl_lock);
    for (size_t i = 0U; i < SOCK_MAX_ALL && n < max_out; i++) {
        mb_socket_t *s = g_all_socks[i];
        if (s == nullptr || s->domain != MB_AF_UNIX || s->type != sock_type) {
            continue;
        }
        mb_spin_lock(&s->lock);
        if (s->state != SS_CLOSED) {
            memset(&out[n], 0, sizeof(out[n]));
            out[n].serial = s->serial;
            out[n].peer_serial = (s->peer != nullptr) ? s->peer->serial : 0ULL;
            out[n].sock_type = s->type;
            memcpy(out[n].path, s->local_addr.unix_path, sizeof(out[n].path));
            out[n].rcv_cc = s->rq_bytes;
            n++;
        }
        mb_spin_unlock(&s->lock);
    }
    mb_spin_unlock(&g_sock_tbl_lock);
    return n;
}
