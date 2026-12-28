/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026, James R Kane */
/*
 * Layer 5 Clonable /dev/bpf Packet Capture & Raw Injection Engine
 * (docs/lld/interfaces-and-routes.md). Supports classic BPF filter validation
 * and execution (lib/netparse), FreeBSD 64-bit struct bpf_hdr framing,
 * BIOC* configuration, poll/kqueue readiness, read timeouts, and raw L2 TX
 * for unmodified dhclient(8) and tcpdump(1).
 * Zero raw-boundary lines.
 */

#include <arch/platform.h>
#include <core/mem.h>
#include <mb/mem.h>
#include <services/event.h>
#include <services/netstack.h>

constexpr size_t BPF_MAX_DESCS = 32U;
constexpr size_t BPF_DEFAULT_BLEN = 32768U;
constexpr size_t BPF_MIN_BLEN = 2048U;
constexpr size_t BPF_MAX_BLEN = 262144U;
constexpr size_t BPF_HDR_WIRE_LEN = 32U; /* sizeof(struct bpf_hdr) on LP64 */

/* ABI-exact 64-bit FreeBSD struct bpf_hdr layout (32 bytes). */
typedef struct {
    int64_t tv_sec;
    int64_t tv_usec;
    uint32_t bh_caplen;
    uint32_t bh_datalen;
    uint16_t bh_hdrlen;
    uint16_t pad0;
    uint32_t pad1;
} bpf_wire_hdr_t;
static_assert(sizeof(bpf_wire_hdr_t) == BPF_HDR_WIRE_LEN);

static inline size_t bpf_wordalign(size_t n) {
    return (n + 7U) & ~7U;
}

struct mb_bpf_desc {
    mb_refcount_t refs;
    mb_netstack_t *MB_NONNULL ns;
    bool registered;
    uint32_t ifindex;
    char ifname[16];
    bool immediate;
    bool hdrcmplt;
    bool sees_sent;
    uint64_t timeout_ms;
    uint32_t stat_recv;
    uint32_t stat_drop;

    mb_bpf_insn_t filter[MB_BPF_MAX_INSNS];
    size_t filter_len;

    uint8_t *MB_NULLABLE buf;
    size_t blen;
    size_t used;

    mb_wait_list_t read_waiters;
};

static mb_spinlock_t g_bpf_lock = MB_SPINLOCK_INIT_RANK(MB_RANK_NET_BPF);
static mb_bpf_desc_t *MB_NULLABLE g_bpf_descs[BPF_MAX_DESCS] MB_GUARDED_BY(g_bpf_lock);

mb_errno_t mb_bpf_open(mb_netstack_t *MB_NONNULL ns, mb_bpf_desc_t *MB_NULLABLE *MB_NONNULL out)
    MB_REQUIRES(!&g_bpf_lock) {
    mb_bpf_desc_t *b = (mb_bpf_desc_t *)mb_kmalloc(sizeof(*b), alignof(mb_bpf_desc_t));
    if (b == nullptr) {
        return MB_ENOMEM;
    }
    memset(b, 0, sizeof(*b));
    mb_ref_init(&b->refs, 1U);
    b->ns = ns;
    b->immediate = true;
    b->sees_sent = true;
    b->blen = BPF_DEFAULT_BLEN;
    b->buf = (uint8_t *)mb_kmalloc(b->blen, 16U);
    if (b->buf == nullptr) {
        mb_kfree(b, sizeof(*b), alignof(mb_bpf_desc_t));
        return MB_ENOMEM;
    }
    mb_wait_list_init(&b->read_waiters);

    mb_spin_lock(&g_bpf_lock);
    bool placed = false;
    for (size_t i = 0U; i < BPF_MAX_DESCS; i++) {
        if (g_bpf_descs[i] == nullptr) {
            g_bpf_descs[i] = b;
            b->registered = true;
            placed = true;
            break;
        }
    }
    mb_spin_unlock(&g_bpf_lock);

    if (!placed) {
        mb_kfree(b->buf, b->blen, 16U);
        mb_kfree(b, sizeof(*b), alignof(mb_bpf_desc_t));
        return MB_EBUSY;
    }
    *out = b;
    return MB_OK;
}

void mb_bpf_retain(mb_bpf_desc_t *MB_NONNULL b) {
    mb_ref_acquire(&b->refs);
}

void mb_bpf_release(mb_bpf_desc_t *MB_NONNULL b) MB_REQUIRES(!&g_bpf_lock) {
    if (!mb_ref_release(&b->refs)) {
        return;
    }
    uint8_t *buf = nullptr;
    size_t blen = 0U;
    mb_spin_lock(&g_bpf_lock);
    for (size_t i = 0U; i < BPF_MAX_DESCS; i++) {
        if (g_bpf_descs[i] == b) {
            g_bpf_descs[i] = nullptr;
            break;
        }
    }
    b->registered = false;
    mb_wait_wake_all(&b->read_waiters);
    buf = b->buf;
    blen = b->blen;
    b->buf = nullptr;
    mb_spin_unlock(&g_bpf_lock);

    if (buf != nullptr) {
        mb_kfree(buf, blen, 16U);
    }
    mb_kfree(b, sizeof(*b), alignof(mb_bpf_desc_t));
}

void mb_bpf_tap(mb_netstack_t *MB_NONNULL ns, uint32_t ifindex, const uint8_t *MB_NONNULL frame,
                size_t len, bool is_tx) MB_REQUIRES(!&g_bpf_lock) {
    if (len == 0U || ifindex == 0U) {
        return;
    }
    uint64_t now_us = mb_net_now_us();
    bool any_woke = false;

    mb_spin_lock(&g_bpf_lock);
    for (size_t i = 0U; i < BPF_MAX_DESCS; i++) {
        mb_bpf_desc_t *b = g_bpf_descs[i];
        if (b == nullptr || b->ns != ns || b->ifindex != ifindex || b->buf == nullptr) {
            continue;
        }
        if (is_tx && !b->sees_sent) {
            continue;
        }

        size_t caplen = len;
        if (b->filter_len > 0U) {
            uint32_t res = mb_bpf_eval(b->filter, b->filter_len,
                                       (mb_span_t){ .ptr = frame, .len = len }, (uint32_t)len);
            if (res == 0U) {
                continue;
            }
            if ((size_t)res < caplen) {
                caplen = (size_t)res;
            }
        }
        b->stat_recv++;

        size_t rec_len = bpf_wordalign(BPF_HDR_WIRE_LEN + caplen);
        if (b->used + rec_len > b->blen) {
            b->stat_drop++;
            continue;
        }

        bpf_wire_hdr_t hdr = {
            .tv_sec = (int64_t)(now_us / 1000000ULL),
            .tv_usec = (int64_t)(now_us % 1000000ULL),
            .bh_caplen = (uint32_t)caplen,
            .bh_datalen = (uint32_t)len,
            .bh_hdrlen = (uint16_t)BPF_HDR_WIRE_LEN,
            .pad0 = 0U,
            .pad1 = 0U,
        };
        memcpy(b->buf + b->used, &hdr, BPF_HDR_WIRE_LEN);
        memcpy(b->buf + b->used + BPF_HDR_WIRE_LEN, frame, caplen);
        if (rec_len > BPF_HDR_WIRE_LEN + caplen) {
            memset(b->buf + b->used + BPF_HDR_WIRE_LEN + caplen, 0,
                   rec_len - (BPF_HDR_WIRE_LEN + caplen));
        }
        b->used += rec_len;
        mb_wait_wake_all(&b->read_waiters);
        any_woke = true;
    }
    mb_spin_unlock(&g_bpf_lock);

    if (any_woke) {
        mb_kq_notify_io();
    }
}

mb_errno_t mb_bpf_read(mb_bpf_desc_t *MB_NONNULL b, void *MB_NONNULL dst, size_t len, bool nonblock,
                       size_t *MB_NONNULL out_read, mb_sleepable_t *MB_NONNULL ctx)
    MB_REQUIRES(ctx) MB_REQUIRES(!&g_bpf_lock) {
    *out_read = 0U;
    if (len < BPF_HDR_WIRE_LEN) {
        return MB_EINVAL;
    }

    uint64_t deadline = 0ULL;
    bool sig_pending = mb_vfs_has_pending_signal();
    mb_spin_lock(&g_bpf_lock);
    if (b->ifindex == 0U) {
        mb_spin_unlock(&g_bpf_lock);
        return MB_EINVAL;
    }
    if (!nonblock && b->used == 0U && b->timeout_ms > 0U) {
        uint64_t freq = arch_ticks_freq();
        uint64_t dticks = (freq > 0ULL) ? ((b->timeout_ms * freq) / 1000ULL) : 0ULL;
        deadline = arch_ticks_now() + ((dticks > 0ULL) ? dticks : 1ULL);
    }

    while (b->used == 0U) {
        if (nonblock) {
            mb_spin_unlock(&g_bpf_lock);
            return MB_EAGAIN;
        }
        if (sig_pending) {
            mb_spin_unlock(&g_bpf_lock);
            return MB_EINTR;
        }
        if (deadline != 0ULL && arch_ticks_now() >= deadline) {
            mb_spin_unlock(&g_bpf_lock);
            *out_read = 0U;
            return MB_OK;
        }
        mb_wait_sleep(&g_bpf_lock, &b->read_waiters, deadline, ctx);
        mb_spin_unlock(&g_bpf_lock);
        sig_pending = mb_vfs_has_pending_signal();
        mb_spin_lock(&g_bpf_lock);
    }

    /* Copy as many complete BPF records as fit in dst[0..len). */
    size_t copy_bytes = 0U;
    if (b->used <= len) {
        copy_bytes = b->used;
    } else {
        size_t pos = 0U;
        while (pos + BPF_HDR_WIRE_LEN <= b->used) {
            bpf_wire_hdr_t hdr = {};
            memcpy(&hdr, b->buf + pos, BPF_HDR_WIRE_LEN);
            size_t rec_len = bpf_wordalign((size_t)hdr.bh_hdrlen + (size_t)hdr.bh_caplen);
            if (rec_len == 0U || pos + rec_len > b->used) {
                break;
            }
            if (pos + rec_len > len) {
                break;
            }
            pos += rec_len;
        }
        copy_bytes = pos;
    }

    if (copy_bytes == 0U) {
        mb_spin_unlock(&g_bpf_lock);
        return MB_EINVAL;
    }
    memcpy(dst, b->buf, copy_bytes);
    if (copy_bytes < b->used) {
        memmove(b->buf, b->buf + copy_bytes, b->used - copy_bytes);
        b->used -= copy_bytes;
    } else {
        b->used = 0U;
    }
    mb_spin_unlock(&g_bpf_lock);

    *out_read = copy_bytes;
    return MB_OK;
}

mb_errno_t mb_bpf_write(mb_bpf_desc_t *MB_NONNULL b, const void *MB_NONNULL frame, size_t len,
                        size_t *MB_NONNULL out_written) MB_REQUIRES(!&g_bpf_lock) {
    *out_written = 0U;
    mb_spin_lock(&g_bpf_lock);
    uint32_t ifidx = b->ifindex;
    bool hc = b->hdrcmplt;
    mb_netstack_t *ns = b->ns;
    mb_spin_unlock(&g_bpf_lock);

    if (ifidx == 0U) {
        return MB_ENXIO;
    }
    mb_errno_t err = mb_net_tx_raw_eth(ns, ifidx, (const uint8_t *)frame, len, hc);
    if (mb_is_ok(err)) {
        *out_written = len;
    }
    return err;
}

uint16_t mb_bpf_poll(mb_bpf_desc_t *MB_NONNULL b, uint16_t events) MB_REQUIRES(!&g_bpf_lock) {
    uint16_t revents = 0U;
    mb_spin_lock(&g_bpf_lock);
    if ((events & MB_POLLIN) != 0U && b->used > 0U) {
        revents |= MB_POLLIN;
    }
    if ((events & MB_POLLOUT) != 0U && b->ifindex != 0U) {
        revents |= MB_POLLOUT;
    }
    mb_spin_unlock(&g_bpf_lock);
    return revents;
}

mb_errno_t mb_bpf_set_if(mb_bpf_desc_t *MB_NONNULL b, const char *MB_NONNULL ifname)
    MB_REQUIRES(!&g_bpf_lock) {
    mb_iface_info_t info = {};
    if (!mb_net_get_iface_by_name(b->ns, ifname, &info)) {
        return MB_ENXIO;
    }
    mb_spin_lock(&g_bpf_lock);
    b->ifindex = info.index;
    memcpy(b->ifname, info.name, sizeof(b->ifname));
    b->used = 0U;
    mb_spin_unlock(&g_bpf_lock);
    return MB_OK;
}

mb_errno_t mb_bpf_get_if(mb_bpf_desc_t *MB_NONNULL b, char *MB_NONNULL out_name, size_t cap)
    MB_REQUIRES(!&g_bpf_lock) {
    if (cap == 0U) {
        return MB_EINVAL;
    }
    mb_spin_lock(&g_bpf_lock);
    if (b->ifindex == 0U) {
        mb_spin_unlock(&g_bpf_lock);
        return MB_ENXIO;
    }
    size_t nl = strnlen(b->ifname, sizeof(b->ifname) - 1U);
    if (nl >= cap) {
        nl = cap - 1U;
    }
    memcpy(out_name, b->ifname, nl);
    out_name[nl] = '\0';
    mb_spin_unlock(&g_bpf_lock);
    return MB_OK;
}

mb_errno_t mb_bpf_set_filter(mb_bpf_desc_t *MB_NONNULL b, const mb_bpf_insn_t *MB_NULLABLE insns,
                             size_t count, bool flush) MB_REQUIRES(!&g_bpf_lock) {
    if (count > MB_BPF_MAX_INSNS) {
        return MB_EINVAL;
    }
    if (count > 0U && (insns == nullptr || !mb_bpf_validate(insns, count))) {
        return MB_EINVAL;
    }
    mb_spin_lock(&g_bpf_lock);
    if (count > 0U) {
        memcpy(b->filter, insns, count * sizeof(mb_bpf_insn_t));
    }
    b->filter_len = count;
    if (flush) {
        b->used = 0U;
        b->stat_recv = 0U;
        b->stat_drop = 0U;
    }
    mb_spin_unlock(&g_bpf_lock);
    return MB_OK;
}

void mb_bpf_set_immediate(mb_bpf_desc_t *MB_NONNULL b, bool imm) MB_REQUIRES(!&g_bpf_lock) {
    mb_spin_lock(&g_bpf_lock);
    b->immediate = imm;
    mb_spin_unlock(&g_bpf_lock);
}

void mb_bpf_set_hdrcmplt(mb_bpf_desc_t *MB_NONNULL b, bool hc) MB_REQUIRES(!&g_bpf_lock) {
    mb_spin_lock(&g_bpf_lock);
    b->hdrcmplt = hc;
    mb_spin_unlock(&g_bpf_lock);
}

bool mb_bpf_get_hdrcmplt(mb_bpf_desc_t *MB_NONNULL b) MB_REQUIRES(!&g_bpf_lock) {
    mb_spin_lock(&g_bpf_lock);
    bool hc = b->hdrcmplt;
    mb_spin_unlock(&g_bpf_lock);
    return hc;
}

void mb_bpf_set_sees_sent(mb_bpf_desc_t *MB_NONNULL b, bool sees) MB_REQUIRES(!&g_bpf_lock) {
    mb_spin_lock(&g_bpf_lock);
    b->sees_sent = sees;
    mb_spin_unlock(&g_bpf_lock);
}

bool mb_bpf_get_sees_sent(mb_bpf_desc_t *MB_NONNULL b) MB_REQUIRES(!&g_bpf_lock) {
    mb_spin_lock(&g_bpf_lock);
    bool s = b->sees_sent;
    mb_spin_unlock(&g_bpf_lock);
    return s;
}

void mb_bpf_set_timeout_ms(mb_bpf_desc_t *MB_NONNULL b, uint64_t ms) MB_REQUIRES(!&g_bpf_lock) {
    mb_spin_lock(&g_bpf_lock);
    b->timeout_ms = ms;
    mb_spin_unlock(&g_bpf_lock);
}

uint64_t mb_bpf_get_timeout_ms(mb_bpf_desc_t *MB_NONNULL b) MB_REQUIRES(!&g_bpf_lock) {
    mb_spin_lock(&g_bpf_lock);
    uint64_t ms = b->timeout_ms;
    mb_spin_unlock(&g_bpf_lock);
    return ms;
}

size_t mb_bpf_get_blen(mb_bpf_desc_t *MB_NONNULL b) MB_REQUIRES(!&g_bpf_lock) {
    mb_spin_lock(&g_bpf_lock);
    size_t bl = b->blen;
    mb_spin_unlock(&g_bpf_lock);
    return bl;
}

size_t mb_bpf_set_blen(mb_bpf_desc_t *MB_NONNULL b, size_t req) MB_REQUIRES(!&g_bpf_lock) {
    if (req < BPF_MIN_BLEN) {
        req = BPF_MIN_BLEN;
    }
    if (req > BPF_MAX_BLEN) {
        req = BPF_MAX_BLEN;
    }
    uint8_t *new_buf = (uint8_t *)mb_kmalloc(req, 16U);
    mb_spin_lock(&g_bpf_lock);
    uint8_t *old_buf = nullptr;
    size_t old_len = 0U;
    if (new_buf != nullptr) {
        old_buf = b->buf;
        old_len = b->blen;
        b->buf = new_buf;
        b->blen = req;
        b->used = 0U;
    }
    size_t cur = b->blen;
    mb_spin_unlock(&g_bpf_lock);

    if (old_buf != nullptr) {
        mb_kfree(old_buf, old_len, 16U);
    }
    return cur;
}

void mb_bpf_flush(mb_bpf_desc_t *MB_NONNULL b) MB_REQUIRES(!&g_bpf_lock) {
    mb_spin_lock(&g_bpf_lock);
    b->used = 0U;
    mb_spin_unlock(&g_bpf_lock);
}

void mb_bpf_get_stats(mb_bpf_desc_t *MB_NONNULL b, uint32_t *MB_NONNULL out_recv,
                      uint32_t *MB_NONNULL out_drop) MB_REQUIRES(!&g_bpf_lock) {
    mb_spin_lock(&g_bpf_lock);
    *out_recv = b->stat_recv;
    *out_drop = b->stat_drop;
    mb_spin_unlock(&g_bpf_lock);
}

size_t mb_bpf_bytes_available(mb_bpf_desc_t *MB_NONNULL b) MB_REQUIRES(!&g_bpf_lock) {
    mb_spin_lock(&g_bpf_lock);
    size_t u = b->used;
    mb_spin_unlock(&g_bpf_lock);
    return u;
}
