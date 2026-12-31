/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026, James R Kane */
/*
 * Layer 5 Clonable /dev/tun & /dev/tap Virtual Network Character Endpoints
 * (docs/lld/pf.md). Zero raw-boundary lines.
 */

#include <core/mem.h>
#include <mb/mem.h>
#include <services/event.h>
#include <services/netstack.h>
#include <services/vfs.h>

constexpr size_t TUNTAP_Q_CAP = 64U;

struct mb_tuntap_dev {
    mb_refcount_t refs;
    mb_spinlock_t lock; /* MB_RANK_NET_NIC (35) */
    mb_netstack_t *MB_NULLABLE ns;
    uint32_t ifindex;
    bool is_tap;
    bool is_open MB_GUARDED_BY(lock);
    bool ifhead MB_GUARDED_BY(lock);
    int debug MB_GUARDED_BY(lock);
    char ifname[16];

    mb_packet_t *MB_NULLABLE q[TUNTAP_Q_CAP] MB_GUARDED_BY(lock);
    size_t head MB_GUARDED_BY(lock);
    size_t tail MB_GUARDED_BY(lock);
    size_t count MB_GUARDED_BY(lock);

    mb_wait_list_t read_waiters;
};

mb_tuntap_dev_t *MB_NULLABLE mb_tuntap_alloc_internal(mb_netstack_t *MB_NONNULL ns, bool is_tap,
                                                      uint32_t ifindex,
                                                      const char *MB_NONNULL ifname);
void mb_tuntap_detach_iface_internal(mb_tuntap_dev_t *MB_NONNULL dev);

mb_tuntap_dev_t *MB_NULLABLE mb_tuntap_alloc_internal(mb_netstack_t *MB_NONNULL ns, bool is_tap,
                                                      uint32_t ifindex,
                                                      const char *MB_NONNULL ifname) {
    mb_tuntap_dev_t *dev = (mb_tuntap_dev_t *)mb_kmalloc(sizeof(*dev), alignof(mb_tuntap_dev_t));
    if (dev == nullptr) {
        return nullptr;
    }
    memset(dev, 0, sizeof(*dev));
    mb_ref_init(&dev->refs, 1U);
    mb_spin_init_rank(&dev->lock, MB_RANK_NET_NIC);
    dev->ns = ns;
    dev->ifindex = ifindex;
    dev->is_tap = is_tap;
    size_t nlen = strnlen(ifname, sizeof(dev->ifname) - 1U);
    memcpy(dev->ifname, ifname, nlen + 1U);
    mb_wait_list_init(&dev->read_waiters);
    return dev;
}

void mb_tuntap_detach_iface_internal(mb_tuntap_dev_t *MB_NONNULL dev) MB_REQUIRES(!&dev->lock) {
    mb_spin_lock(&dev->lock);
    dev->ns = nullptr;
    dev->ifindex = 0U;
    while (dev->count > 0U) {
        mb_packet_t *p = dev->q[dev->head];
        dev->q[dev->head] = nullptr;
        dev->head = (dev->head + 1U) % TUNTAP_Q_CAP;
        dev->count--;
        if (p != nullptr) {
            mb_pkt_free(p);
        }
    }
    mb_spin_unlock(&dev->lock);
    mb_wait_wake_all(&dev->read_waiters);
    mb_kq_notify_io();
}

void mb_tuntap_retain(mb_tuntap_dev_t *MB_NONNULL dev) {
    mb_ref_acquire(&dev->refs);
}

void mb_tuntap_release(mb_tuntap_dev_t *MB_NONNULL dev) {
    if (!mb_ref_release(&dev->refs)) {
        return;
    }
    mb_spin_lock(&dev->lock);
    while (dev->count > 0U) {
        mb_packet_t *p = dev->q[dev->head];
        dev->q[dev->head] = nullptr;
        dev->head = (dev->head + 1U) % TUNTAP_Q_CAP;
        dev->count--;
        if (p != nullptr) {
            mb_pkt_free(p);
        }
    }
    mb_spin_unlock(&dev->lock);
    mb_kfree(dev, sizeof(*dev), alignof(mb_tuntap_dev_t));
}

mb_errno_t mb_tuntap_open(mb_netstack_t *MB_NONNULL ns, bool is_tap, int unit,
                          mb_tuntap_dev_t *MB_NULLABLE *MB_NONNULL out) {
    mb_tuntap_dev_t *dev = nullptr;
    mb_errno_t err = mb_netstack_bind_tuntap(ns, is_tap, unit, &dev);
    if (mb_is_err(err) || dev == nullptr) {
        return mb_is_err(err) ? err : MB_ENXIO;
    }
    mb_spin_lock(&dev->lock);
    if (dev->is_open) {
        mb_spin_unlock(&dev->lock);
        mb_tuntap_release(dev);
        return MB_EBUSY;
    }
    dev->is_open = true;
    dev->ifhead = false;
    mb_spin_unlock(&dev->lock);
    *out = dev;
    return MB_OK;
}

void mb_tuntap_close_fd(mb_tuntap_dev_t *MB_NONNULL dev) MB_REQUIRES(!&dev->lock) {
    mb_spin_lock(&dev->lock);
    dev->is_open = false;
    dev->ifhead = false;
    while (dev->count > 0U) {
        mb_packet_t *p = dev->q[dev->head];
        dev->q[dev->head] = nullptr;
        dev->head = (dev->head + 1U) % TUNTAP_Q_CAP;
        dev->count--;
        if (p != nullptr) {
            mb_pkt_free(p);
        }
    }
    mb_spin_unlock(&dev->lock);
    mb_wait_wake_all(&dev->read_waiters);
    mb_kq_notify_io();
}

void mb_tuntap_enqueue_rx(mb_tuntap_dev_t *MB_NONNULL dev, const uint8_t *MB_NONNULL data,
                          size_t len, bool is_v6) MB_REQUIRES(!&dev->lock) {
    if (len == 0U || len > 16384U) {
        return;
    }
    bool add_head = false;
    mb_spin_lock(&dev->lock);
    if (!dev->is_open || dev->count >= TUNTAP_Q_CAP) {
        mb_spin_unlock(&dev->lock);
        return;
    }
    add_head = (!dev->is_tap) && dev->ifhead;
    mb_spin_unlock(&dev->lock);

    mb_packet_t *pkt = mb_pkt_alloc(len + (add_head ? 4U : 0U));
    if (pkt == nullptr) {
        return;
    }
    if (add_head) {
        uint8_t af_be[4] = { 0U, 0U, 0U, is_v6 ? 28U : 2U };
        if (!mb_pkt_append(pkt, af_be, 4U)) {
            mb_pkt_free(pkt);
            return;
        }
    }
    if (!mb_pkt_append(pkt, data, len)) {
        mb_pkt_free(pkt);
        return;
    }

    bool wake = false;
    mb_spin_lock(&dev->lock);
    if (dev->is_open && dev->count < TUNTAP_Q_CAP) {
        dev->q[dev->tail] = pkt;
        dev->tail = (dev->tail + 1U) % TUNTAP_Q_CAP;
        dev->count++;
        pkt = nullptr;
        wake = true;
    }
    mb_spin_unlock(&dev->lock);

    if (pkt != nullptr) {
        mb_pkt_free(pkt);
    }
    if (wake) {
        mb_wait_wake_all(&dev->read_waiters);
        mb_kq_notify_io();
    }
}

mb_errno_t mb_tuntap_read(mb_tuntap_dev_t *MB_NONNULL dev, void *MB_NONNULL dst, size_t len,
                          bool nonblock, size_t *MB_NONNULL out_read,
                          mb_sleepable_t *MB_NONNULL ctx) MB_REQUIRES(ctx) MB_REQUIRES(!&dev->lock) {
    mb_spin_lock(&dev->lock);
    for (;;) {
        if (dev->count > 0U) {
            mb_packet_t *pkt = dev->q[dev->head];
            dev->q[dev->head] = nullptr;
            dev->head = (dev->head + 1U) % TUNTAP_Q_CAP;
            dev->count--;
            mb_spin_unlock(&dev->lock);
            if (pkt != nullptr) {
                size_t take = (pkt->len < len) ? pkt->len : len;
                memcpy(dst, mb_pkt_cdata(pkt), take);
                mb_pkt_free(pkt);
                *out_read = take;
                return MB_OK;
            }
            *out_read = 0U;
            return MB_OK;
        }
        if (dev->ns == nullptr) {
            mb_spin_unlock(&dev->lock);
            *out_read = 0U;
            return MB_OK;
        }
        if (nonblock) {
            mb_spin_unlock(&dev->lock);
            return MB_EAGAIN;
        }
        mb_wait_sleep(&dev->lock, &dev->read_waiters, 0ULL, ctx);
    }
}

mb_errno_t mb_tuntap_write(mb_tuntap_dev_t *MB_NONNULL dev, const void *MB_NONNULL src, size_t len,
                           size_t *MB_NONNULL out_written) MB_REQUIRES(!&dev->lock) {
    if (len == 0U || len > 16384U) {
        return MB_EINVAL;
    }
    mb_netstack_t *ns = nullptr;
    uint32_t ifindex = 0U;
    bool ifhead = false;
    bool is_tap = dev->is_tap;
    mb_spin_lock(&dev->lock);
    ns = dev->ns;
    ifindex = dev->ifindex;
    ifhead = dev->ifhead;
    if (ns != nullptr) {
        mb_netstack_retain(ns);
    }
    mb_spin_unlock(&dev->lock);

    if (ns == nullptr || ifindex == 0U) {
        return MB_ENXIO;
    }

    const uint8_t *bytes = (const uint8_t *)src;
    size_t plen = len;
    bool is_v6 = false;
    if (!is_tap) {
        if (ifhead) {
            if (plen < 4U) {
                mb_netstack_release(ns);
                return MB_EINVAL;
            }
            uint32_t af = ((uint32_t)bytes[0] << 24) | ((uint32_t)bytes[1] << 16) |
                          ((uint32_t)bytes[2] << 8) | (uint32_t)bytes[3];
            if (af == 28U) {
                is_v6 = true;
            } else if (af != 2U) {
                mb_netstack_release(ns);
                return MB_EAFNOSUPPORT;
            }
            bytes += 4U;
            plen -= 4U;
        }
        if (plen < 20U) {
            mb_netstack_release(ns);
            return MB_EINVAL;
        }
        uint8_t ver = (uint8_t)(bytes[0] >> 4);
        if (ver == 6U) {
            is_v6 = true;
        } else if (ver != 4U) {
            mb_netstack_release(ns);
            return MB_EAFNOSUPPORT;
        }
    } else if (plen < MB_ETH_HDR_LEN) {
        mb_netstack_release(ns);
        return MB_EINVAL;
    }

    mb_net_rx_from_tuntap(ns, ifindex, is_tap, bytes, plen, is_v6);
    mb_netstack_release(ns);
    *out_written = len;
    return MB_OK;
}

uint16_t mb_tuntap_poll(mb_tuntap_dev_t *MB_NONNULL dev, uint16_t events) MB_REQUIRES(!&dev->lock) {
    uint16_t revents = 0U;
    mb_spin_lock(&dev->lock);
    if ((events & MB_POLLIN) != 0U && (dev->count > 0U || dev->ns == nullptr)) {
        revents |= MB_POLLIN;
    }
    if ((events & MB_POLLOUT) != 0U && dev->ns != nullptr) {
        revents |= MB_POLLOUT;
    }
    if (dev->ns == nullptr) {
        revents |= MB_POLLHUP;
    }
    mb_spin_unlock(&dev->lock);
    return revents;
}

size_t mb_tuntap_bytes_available(mb_tuntap_dev_t *MB_NONNULL dev) MB_REQUIRES(!&dev->lock) {
    size_t avail = 0U;
    mb_spin_lock(&dev->lock);
    if (dev->count > 0U && dev->q[dev->head] != nullptr) {
        avail = dev->q[dev->head]->len;
    }
    mb_spin_unlock(&dev->lock);
    return avail;
}

void mb_tuntap_get_ifname(mb_tuntap_dev_t *MB_NONNULL dev, char *MB_NONNULL out, size_t cap) {
    if (cap == 0U) {
        return;
    }
    size_t n = strnlen(dev->ifname, cap - 1U);
    memcpy(out, dev->ifname, n);
    out[n] = '\0';
}

void mb_tuntap_set_ifhead(mb_tuntap_dev_t *MB_NONNULL dev, bool enable) MB_REQUIRES(!&dev->lock) {
    mb_spin_lock(&dev->lock);
    dev->ifhead = enable;
    mb_spin_unlock(&dev->lock);
}

bool mb_tuntap_get_ifhead(mb_tuntap_dev_t *MB_NONNULL dev) MB_REQUIRES(!&dev->lock) {
    mb_spin_lock(&dev->lock);
    bool v = dev->ifhead;
    mb_spin_unlock(&dev->lock);
    return v;
}

void mb_tuntap_set_debug(mb_tuntap_dev_t *MB_NONNULL dev, int dbg) MB_REQUIRES(!&dev->lock) {
    mb_spin_lock(&dev->lock);
    dev->debug = dbg;
    mb_spin_unlock(&dev->lock);
}

int mb_tuntap_get_debug(mb_tuntap_dev_t *MB_NONNULL dev) MB_REQUIRES(!&dev->lock) {
    mb_spin_lock(&dev->lock);
    int v = dev->debug;
    mb_spin_unlock(&dev->lock);
    return v;
}

void mb_tuntap_get_info(mb_tuntap_dev_t *MB_NONNULL dev, uint32_t *MB_NONNULL out_mtu,
                        uint8_t *MB_NONNULL out_type) {
    *out_mtu = 1500U;
    *out_type = dev->is_tap ? 6U /* IFT_ETHER */ : 23U /* IFT_PPP/TUN */;
}
