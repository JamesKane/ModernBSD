/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026, James R Kane */
/*
 * Track H1: Zero-Raw VirtIO 1.0 Modern PCI Input Driver (0x1af4:0x1052).
 * Supports virtio-keyboard-pci, virtio-mouse-pci, virtio-tablet-pci, and
 * virtio-multitouch-pci simultaneously under L3 leases and IOMMU DMA views
 * (docs/lld/input.md). Zero raw-boundary lines.
 */

#include <core/dma.h>
#include <core/exec.h>
#include <core/lease.h>
#include <core/mem.h>
#include <drivers/input.h>
#include <drivers/pci.h>
#include <mb/log.h>
#include <mb/mem.h>
#include <mb/mmio.h>
#include <stdatomic.h>

constexpr uint16_t VINP_VQ_SIZE = 32U;
constexpr uint16_t VINP_DESC_F_WRITE = 2U;
constexpr size_t VINP_MAX_UNITS = 8U;

/* VirtIO Input config selectors (VirtIO 1.2 §5.8.2). */
constexpr uint8_t VINP_CFG_UNSET = 0x00U;
constexpr uint8_t VINP_CFG_ID_NAME = 0x01U;
constexpr uint8_t VINP_CFG_ID_SERIAL = 0x02U;
constexpr uint8_t VINP_CFG_ID_DEVIDS = 0x03U;
constexpr uint8_t VINP_CFG_PROP_BITS = 0x10U;
constexpr uint8_t VINP_CFG_EV_BITS = 0x11U;
constexpr uint8_t VINP_CFG_ABS_INFO = 0x12U;

typedef struct {
    atomic_uint_least64_t addr;
    atomic_uint_least32_t len;
    atomic_uint_least16_t flags;
    atomic_uint_least16_t next;
} vinp_desc_t;

typedef struct {
    atomic_uint_least16_t flags;
    atomic_uint_least16_t idx;
    atomic_uint_least16_t ring[VINP_VQ_SIZE];
    atomic_uint_least16_t used_event;
} vinp_avail_t;

typedef struct {
    atomic_uint_least32_t id;
    atomic_uint_least32_t len;
} vinp_used_elem_t;

typedef struct {
    atomic_uint_least16_t flags;
    atomic_uint_least16_t idx;
    vinp_used_elem_t ring[VINP_VQ_SIZE];
    atomic_uint_least16_t avail_event;
} vinp_used_t;

typedef struct {
    uint16_t type;
    uint16_t code;
    uint32_t value;
} vinp_wire_event_t;

static_assert(sizeof(vinp_wire_event_t) == 8U);

typedef struct {
    vinp_desc_t desc[VINP_VQ_SIZE];
    vinp_avail_t avail;
    uint8_t pad[2048U - sizeof(vinp_desc_t) * VINP_VQ_SIZE - sizeof(vinp_avail_t)];
    vinp_used_t used;
    uint8_t pad2[1024U - sizeof(vinp_used_t)];
    vinp_wire_event_t events[VINP_VQ_SIZE];
} vinp_vq_mem_t;

static_assert(sizeof(vinp_vq_mem_t) <= 4096U);

typedef struct {
    uint32_t idx;
    mb_pci_dev_t pci;
    mb_lease_t *MB_NONNULL lease;
    mb_memview_t view;
    mb_live_regs_t common_cfg;
    mb_live_regs_t notify_cfg;
    mb_live_regs_t isr_cfg;
    mb_live_regs_t dev_cfg;
    uint32_t notify_off_mult;
    uint16_t queue_notify_off;
    uint16_t qsz;
    bool is_msix;
    atomic_bool stopped;

    mb_dma_map_t vq_dma;
    mb_spinlock_t lock;
    uint16_t avail_idx MB_GUARDED_BY(lock);
    uint16_t last_used_idx MB_GUARDED_BY(lock);

    mb_input_dev_t idev;
} virtio_input_t;

static virtio_input_t *MB_NULLABLE g_vinp_units[VINP_MAX_UNITS];
static uint32_t g_vinp_count = 0U;

static void vinp_notify(const virtio_input_t *MB_NONNULL vi) {
    uint32_t off = (uint32_t)vi->queue_notify_off * vi->notify_off_mult;
    mb_live_regs_acquire(&vi->notify_cfg);
    mb_reg_write16(&vi->notify_cfg, ((mb_reg_rw16_t){ .offset = off }), 0U);
    mb_live_regs_release(&vi->notify_cfg);
}

static void vinp_stop(mb_lease_t *MB_NONNULL lease, void *MB_NULLABLE drv_state,
                      enum mb_end_cause cause) {
    (void)lease;
    (void)cause;
    virtio_input_t *vi = (virtio_input_t *)drv_state;
    if (vi != nullptr) {
        atomic_store_explicit(&vi->stopped, true, memory_order_release);
        mb_live_regs_acquire(&vi->common_cfg);
        mb_reg_write8(&vi->common_cfg, ((mb_reg_rw8_t){ .offset = 0x14U }), 0U);
        mb_live_regs_release(&vi->common_cfg);
        mb_input_unregister(&vi->idev);
    }
}

static void vinp_destroy(void *MB_NULLABLE drv_state) {
    virtio_input_t *vi = (virtio_input_t *)drv_state;
    if (vi != nullptr) {
        if (vi->idx < VINP_MAX_UNITS && g_vinp_units[vi->idx] == vi) {
            g_vinp_units[vi->idx] = nullptr;
        }
        mb_kfree(vi, sizeof(virtio_input_t), alignof(virtio_input_t));
    }
}

static const mb_lease_ops_t g_vinp_lease_ops = {
    .name = "virtio-input",
    .stop = vinp_stop,
    .destroy = vinp_destroy,
};

static bool vinp_irq_handler(void *MB_NULLABLE ctx) {
    virtio_input_t *vi = (virtio_input_t *)ctx;
    if (vi == nullptr || atomic_load_explicit(&vi->stopped, memory_order_acquire)) {
        return false;
    }
    if (!vi->is_msix) {
        mb_live_regs_acquire(&vi->isr_cfg);
        uint8_t isr = mb_reg_read8(&vi->isr_cfg, ((mb_reg_ro8_t){ .offset = 0U }));
        mb_live_regs_release(&vi->isr_cfg);
        if ((isr & 1U) == 0U) {
            return false;
        }
    }

    vinp_vq_mem_t *vq = (vinp_vq_mem_t *)vi->vq_dma.cpu_va;
    if (vq == nullptr) {
        return true;
    }

    vinp_wire_event_t batch[VINP_VQ_SIZE];
    size_t nbatch = 0U;

    mb_spin_lock(&vi->lock);
    uint16_t uidx = atomic_load_explicit(&vq->used.idx, memory_order_acquire);
    bool reposted = false;
    while (vi->last_used_idx != uidx && nbatch < VINP_VQ_SIZE) {
        uint16_t slot = vi->last_used_idx % vi->qsz;
        uint32_t did = atomic_load_explicit(&vq->used.ring[slot].id, memory_order_acquire);
        if (did < vi->qsz) {
            batch[nbatch++] = vq->events[did];
            /* Repost descriptor immediately for subsequent events. */
            uint16_t aslot = vi->avail_idx % vi->qsz;
            atomic_store_explicit(&vq->avail.ring[aslot], (uint16_t)did, memory_order_release);
            vi->avail_idx++;
            reposted = true;
        }
        vi->last_used_idx++;
    }
    if (reposted) {
        atomic_store_explicit(&vq->avail.idx, vi->avail_idx, memory_order_release);
        atomic_thread_fence(memory_order_seq_cst);
        vinp_notify(vi);
    }
    mb_spin_unlock(&vi->lock);

    /* Push events outside driver spinlock to honor MB_RANK_INPUT < MB_RANK_VIRTIO_INPUT. */
    for (size_t i = 0U; i < nbatch; i++) {
        mb_input_push_event(&vi->idev, batch[i].type, batch[i].code, (int32_t)batch[i].value);
    }
    return nbatch > 0U || vi->is_msix;
}

static bool find_vinp_cap(const mb_pci_dev_t *MB_NONNULL d, uint8_t cfg_type, uint8_t *out_bar,
                          uint32_t *out_off, uint32_t *out_len, uint32_t *MB_NULLABLE out_mult) {
    uint16_t status = mb_pci_cfg_read16(d, 0x06U);
    if ((status & (1U << 4)) == 0U) {
        return false;
    }
    uint8_t ptr = (uint8_t)(mb_pci_cfg_read8(d, 0x34U) & 0xfcU);
    for (uint32_t hops = 0U; hops < 48U && ptr >= 0x40U; hops++) {
        uint8_t id = mb_pci_cfg_read8(d, ptr);
        uint8_t next = (uint8_t)(mb_pci_cfg_read8(d, (uint16_t)(ptr + 1U)) & 0xfcU);
        if (id == 0x09U) {
            uint8_t ctype = mb_pci_cfg_read8(d, (uint16_t)(ptr + 3U));
            uint8_t bar = mb_pci_cfg_read8(d, (uint16_t)(ptr + 4U));
            if (ctype == cfg_type && bar < 6U && !d->bar_is_io[bar] && d->bar_pa[bar] != 0ULL) {
                *out_bar = bar;
                *out_off = mb_pci_cfg_read32(d, (uint16_t)(ptr + 8U));
                *out_len = mb_pci_cfg_read32(d, (uint16_t)(ptr + 12U));
                if (out_mult != nullptr) {
                    *out_mult = mb_pci_cfg_read32(d, (uint16_t)(ptr + 16U));
                }
                return true;
            }
        }
        ptr = next;
    }
    return false;
}

static uint8_t vinp_cfg_query(const virtio_input_t *MB_NONNULL vi, uint8_t sel, uint8_t subsel,
                              uint8_t *MB_NONNULL out_buf, size_t max_len) {
    mb_live_regs_acquire(&vi->dev_cfg);
    mb_reg_write8(&vi->dev_cfg, ((mb_reg_rw8_t){ .offset = 0x00U }), sel);
    mb_reg_write8(&vi->dev_cfg, ((mb_reg_rw8_t){ .offset = 0x01U }), subsel);
    uint8_t sz = mb_reg_read8(&vi->dev_cfg, ((mb_reg_ro8_t){ .offset = 0x02U }));
    if (sz > max_len) {
        sz = (uint8_t)max_len;
    }
    for (uint8_t i = 0U; i < sz; i++) {
        out_buf[i] = mb_reg_read8(&vi->dev_cfg, ((mb_reg_ro8_t){ .offset = 0x08U + i }));
    }
    mb_reg_write8(&vi->dev_cfg, ((mb_reg_rw8_t){ .offset = 0x00U }), VINP_CFG_UNSET);
    mb_live_regs_release(&vi->dev_cfg);
    return sz;
}

static uint32_t read_le32_bytes(const uint8_t *MB_NONNULL p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) |
           ((uint32_t)p[3] << 24);
}

mb_errno_t mb_virtio_input_attach(const mb_pci_dev_t *MB_NONNULL d) {
    if (g_vinp_count >= VINP_MAX_UNITS) {
        return MB_ENOSPC;
    }
    uint8_t cbar = 0U, nbar = 0U, ibar = 0U, dbar = 0U;
    uint32_t coff = 0U, clen = 0U, noff = 0U, nlen = 0U, nmult = 0U, ioff = 0U, ilen = 0U,
             doff = 0U, dlen = 0U;
    if (!find_vinp_cap(d, 1U, &cbar, &coff, &clen, nullptr) ||
        !find_vinp_cap(d, 2U, &nbar, &noff, &nlen, &nmult) ||
        !find_vinp_cap(d, 3U, &ibar, &ioff, &ilen, nullptr) ||
        !find_vinp_cap(d, 4U, &dbar, &doff, &dlen, nullptr)) {
        return MB_ENOENT;
    }

    uint32_t idx = g_vinp_count;
    char lname[20];
    mb_snprintf(lname, sizeof(lname), "vtinput%u", (unsigned int)idx);

    mb_lease_t *lease = nullptr;
    mb_errno_t err = mb_lease_create(lname, d->bus_lease, &g_vinp_lease_ops, &lease);
    if (mb_is_err(err)) {
        return err;
    }
    virtio_input_t *vi = (virtio_input_t *)mb_kmalloc(sizeof(virtio_input_t), alignof(virtio_input_t));
    if (vi == nullptr) {
        mb_lease_end(lease, MB_END_FAILED);
        return MB_ENOMEM;
    }
    memset(vi, 0, sizeof(*vi));
    vi->idx = idx;
    vi->pci = *d;
    vi->lease = lease;
    vi->view = mb_memview_coherent64();
    vi->notify_off_mult = nmult;
    atomic_init(&vi->stopped, false);
    mb_spin_init_rank(&vi->lock, MB_RANK_VIRTIO_INPUT);

    mb_lease_set_state(lease, vi);
    mb_lease_set_bus_isolate(lease, mb_pci_isolate_dev, &vi->pci);

    if (mb_is_err(mb_lease_grant_regs(lease, "common", (mb_paddr_t){ d->bar_pa[cbar] + coff },
                                      clen < 64U ? 64U : clen, MB_MEM_DEVICE, &vi->common_cfg)) ||
        mb_is_err(mb_lease_grant_regs(lease, "notify", (mb_paddr_t){ d->bar_pa[nbar] + noff },
                                      nlen < 64U ? 64U : nlen, MB_MEM_DEVICE, &vi->notify_cfg)) ||
        mb_is_err(mb_lease_grant_regs(lease, "isr", (mb_paddr_t){ d->bar_pa[ibar] + ioff },
                                      ilen < 4U ? 4U : ilen, MB_MEM_DEVICE, &vi->isr_cfg)) ||
        mb_is_err(mb_lease_grant_regs(lease, "devcfg", (mb_paddr_t){ d->bar_pa[dbar] + doff },
                                      dlen < 256U ? 256U : dlen, MB_MEM_DEVICE, &vi->dev_cfg))) {
        mb_lease_end(lease, MB_END_FAILED);
        return MB_EIO;
    }

    /* Reset & negotiate VirtIO 1.0 modern features. */
    mb_live_regs_acquire(&vi->common_cfg);
    mb_reg_write8(&vi->common_cfg, ((mb_reg_rw8_t){ .offset = 0x14U }), 0U);
    mb_reg_write8(&vi->common_cfg, ((mb_reg_rw8_t){ .offset = 0x14U }), 3U);
    mb_reg_write32(&vi->common_cfg, ((mb_reg_rw32_t){ .offset = 0x00U }), 1U);
    uint32_t f_hi = mb_reg_read32(&vi->common_cfg, ((mb_reg_ro32_t){ .offset = 0x04U }));
    uint32_t drv_hi = f_hi & 3U; /* VERSION_1 | ACCESS_PLATFORM */
    mb_reg_write32(&vi->common_cfg, ((mb_reg_rw32_t){ .offset = 0x08U }), 0U);
    mb_reg_write32(&vi->common_cfg, ((mb_reg_rw32_t){ .offset = 0x0cU }), 0U);
    mb_reg_write32(&vi->common_cfg, ((mb_reg_rw32_t){ .offset = 0x08U }), 1U);
    mb_reg_write32(&vi->common_cfg, ((mb_reg_rw32_t){ .offset = 0x0cU }), drv_hi);
    mb_reg_write8(&vi->common_cfg, ((mb_reg_rw8_t){ .offset = 0x14U }), 11U);
    mb_live_regs_release(&vi->common_cfg);
    if ((drv_hi & 2U) != 0U) {
        vi->view = mb_memview_for_pci(d->bus, d->dev, d->func);
    }

    /* Query VirtIO input device identity & capability bitmaps from dev_cfg. */
    mb_input_dev_t *id = &vi->idev;
    uint8_t name_buf[64] = {};
    uint8_t nlen_b = vinp_cfg_query(vi, VINP_CFG_ID_NAME, 0U, name_buf, sizeof(name_buf) - 1U);
    if (nlen_b > 0U) {
        memcpy(id->name, name_buf, nlen_b);
        id->name[nlen_b] = '\0';
    } else {
        mb_snprintf(id->name, sizeof(id->name), "VirtIO Input %u", (unsigned int)idx);
    }
    mb_snprintf(id->phys, sizeof(id->phys), "pci:0000:%02x:%02x.%u/input0", (unsigned int)d->bus,
                (unsigned int)d->dev, (unsigned int)d->func);
    uint8_t ser_buf[32] = {};
    uint8_t slen = vinp_cfg_query(vi, VINP_CFG_ID_SERIAL, 0U, ser_buf, sizeof(ser_buf) - 1U);
    if (slen > 0U) {
        memcpy(id->uniq, ser_buf, slen);
        id->uniq[slen] = '\0';
    }

    uint8_t devids[8] = {};
    if (vinp_cfg_query(vi, VINP_CFG_ID_DEVIDS, 0U, devids, sizeof(devids)) >= 8U) {
        id->bustype = (uint16_t)((uint32_t)devids[0] | ((uint32_t)devids[1] << 8));
        id->vendor = (uint16_t)((uint32_t)devids[2] | ((uint32_t)devids[3] << 8));
        id->product = (uint16_t)((uint32_t)devids[4] | ((uint32_t)devids[5] << 8));
        id->version = (uint16_t)((uint32_t)devids[6] | ((uint32_t)devids[7] << 8));
    } else {
        id->bustype = MB_BUS_VIRTUAL;
        id->vendor = d->vendor_id;
        id->product = d->device_id;
        id->version = 1U;
    }

    (void)vinp_cfg_query(vi, VINP_CFG_PROP_BITS, 0U, id->prop_bits, sizeof(id->prop_bits));
    if (vinp_cfg_query(vi, VINP_CFG_EV_BITS, (uint8_t)MB_EV_KEY, id->key_bits,
                       sizeof(id->key_bits)) > 0U) {
        mb_ev_bit_set(id->ev_bits, sizeof(id->ev_bits), MB_EV_KEY);
    }
    if (vinp_cfg_query(vi, VINP_CFG_EV_BITS, (uint8_t)MB_EV_REL, id->rel_bits,
                       sizeof(id->rel_bits)) > 0U) {
        mb_ev_bit_set(id->ev_bits, sizeof(id->ev_bits), MB_EV_REL);
    }
    if (vinp_cfg_query(vi, VINP_CFG_EV_BITS, (uint8_t)MB_EV_ABS, id->abs_bits,
                       sizeof(id->abs_bits)) > 0U) {
        mb_ev_bit_set(id->ev_bits, sizeof(id->ev_bits), MB_EV_ABS);
        for (uint8_t a = 0U; a < 64U; a++) {
            if (mb_ev_bit_test(id->abs_bits, sizeof(id->abs_bits), a)) {
                uint8_t ab[20] = {};
                if (vinp_cfg_query(vi, VINP_CFG_ABS_INFO, a, ab, sizeof(ab)) >= 20U) {
                    id->absinfo[a].minimum = (int32_t)read_le32_bytes(ab + 0U);
                    id->absinfo[a].maximum = (int32_t)read_le32_bytes(ab + 4U);
                    id->absinfo[a].fuzz = (int32_t)read_le32_bytes(ab + 8U);
                    id->absinfo[a].flat = (int32_t)read_le32_bytes(ab + 12U);
                    id->absinfo[a].resolution = (int32_t)read_le32_bytes(ab + 16U);
                }
            }
        }
    }

    if (mb_ev_bit_test(id->ev_bits, sizeof(id->ev_bits), MB_EV_ABS)) {
        id->kind = mb_ev_bit_test(id->abs_bits, sizeof(id->abs_bits), MB_ABS_MT_POSITION_X)
                       ? MB_INPUT_KIND_TOUCHPAD
                       : MB_INPUT_KIND_TABLET;
    } else if (mb_ev_bit_test(id->ev_bits, sizeof(id->ev_bits), MB_EV_REL)) {
        id->kind = MB_INPUT_KIND_MOUSE;
    } else {
        id->kind = MB_INPUT_KIND_KEYBOARD;
    }

    if (mb_is_err(mb_dma_alloc_coherent(lease, &vi->view, 4096U, &vi->vq_dma)) ||
        mb_is_err(mb_pci_setup_irq(&vi->pci, lease, lname, vinp_irq_handler, vi, &vi->is_msix))) {
        mb_lease_end(lease, MB_END_FAILED);
        return MB_EIO;
    }

    /* Configure eventq (VQ 0) and pre-post all descriptors for incoming events. */
    mb_live_regs_acquire(&vi->common_cfg);
    mb_reg_write16(&vi->common_cfg, ((mb_reg_rw16_t){ .offset = 0x16U }), 0U);
    uint16_t dev_qsz = mb_reg_read16(&vi->common_cfg, ((mb_reg_ro16_t){ .offset = 0x18U }));
    vi->qsz = (dev_qsz > 0U && dev_qsz < VINP_VQ_SIZE) ? dev_qsz : VINP_VQ_SIZE;
    mb_reg_write16(&vi->common_cfg, ((mb_reg_rw16_t){ .offset = 0x18U }), vi->qsz);
    mb_reg_write16(&vi->common_cfg, ((mb_reg_rw16_t){ .offset = 0x1aU }),
                   vi->is_msix ? 0U : 0xffffU);
    vi->queue_notify_off = mb_reg_read16(&vi->common_cfg, ((mb_reg_ro16_t){ .offset = 0x1eU }));

    uint64_t desc_pa = vi->vq_dma.bus_addr.raw;
    uint64_t avail_pa = desc_pa + offsetof(vinp_vq_mem_t, avail);
    uint64_t used_pa = desc_pa + offsetof(vinp_vq_mem_t, used);
    mb_reg_write32(&vi->common_cfg, ((mb_reg_rw32_t){ .offset = 0x20U }), (uint32_t)desc_pa);
    mb_reg_write32(&vi->common_cfg, ((mb_reg_rw32_t){ .offset = 0x24U }),
                   (uint32_t)(desc_pa >> 32));
    mb_reg_write32(&vi->common_cfg, ((mb_reg_rw32_t){ .offset = 0x28U }), (uint32_t)avail_pa);
    mb_reg_write32(&vi->common_cfg, ((mb_reg_rw32_t){ .offset = 0x2cU }),
                   (uint32_t)(avail_pa >> 32));
    mb_reg_write32(&vi->common_cfg, ((mb_reg_rw32_t){ .offset = 0x30U }), (uint32_t)used_pa);
    mb_reg_write32(&vi->common_cfg, ((mb_reg_rw32_t){ .offset = 0x34U }),
                   (uint32_t)(used_pa >> 32));
    mb_reg_write16(&vi->common_cfg, ((mb_reg_rw16_t){ .offset = 0x1cU }), 1U);
    mb_reg_write8(&vi->common_cfg, ((mb_reg_rw8_t){ .offset = 0x14U }), 15U /* DRIVER_OK */);
    mb_live_regs_release(&vi->common_cfg);

    /* Populate eventq descriptors with device-writable 8-byte event slots. */
    vinp_vq_mem_t *vq = (vinp_vq_mem_t *)vi->vq_dma.cpu_va;
    uint64_t ev_base_pa = desc_pa + offsetof(vinp_vq_mem_t, events);
    mb_spin_lock(&vi->lock);
    for (uint16_t i = 0U; i < vi->qsz; i++) {
        atomic_store_explicit(&vq->desc[i].addr,
                              ev_base_pa + (uint64_t)i * sizeof(vinp_wire_event_t),
                              memory_order_relaxed);
        atomic_store_explicit(&vq->desc[i].len, (uint32_t)sizeof(vinp_wire_event_t),
                              memory_order_relaxed);
        atomic_store_explicit(&vq->desc[i].flags, VINP_DESC_F_WRITE, memory_order_relaxed);
        atomic_store_explicit(&vq->desc[i].next, 0U, memory_order_relaxed);
        atomic_store_explicit(&vq->avail.ring[i], i, memory_order_relaxed);
    }
    vi->avail_idx = vi->qsz;
    atomic_store_explicit(&vq->avail.idx, vi->avail_idx, memory_order_release);
    atomic_thread_fence(memory_order_seq_cst);
    vinp_notify(vi);
    mb_spin_unlock(&vi->lock);

    id->lease = lease;
    id->drv_priv = vi;
    err = mb_input_register(id);
    if (mb_is_err(err)) {
        mb_lease_end(lease, MB_END_FAILED);
        return err;
    }

    mb_lease_mark_live(lease);
    g_vinp_units[idx] = vi;
    g_vinp_count++;

    mb_logf("  input: /dev/input/event%u '%s' (%s, %s%s)\n", (unsigned int)id->unit, id->name,
            id->phys, vi->is_msix ? "MSI-X" : "INTx", vi->view.has_iommu ? ", IOMMU" : "");
    return MB_OK;
}
