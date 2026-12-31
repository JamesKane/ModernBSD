/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026, James R Kane */
/*
 * Layer 4 Zero-Raw Virtio 1.0 Modern PCI Block Driver (virtio-blk).
 * Uses L3 leases (10-step ending), mb_live_regs_t, mb_dma_map_t bounce buffers,
 * MSI-X / INTx IRQs, and VIRTIO_BLK_T_FLUSH barriers. Zero raw-boundary lines.
 */

#include <core/dma.h>
#include <core/exec.h>
#include <core/lease.h>
#include <drivers/block.h>
#include <drivers/pci.h>
#include <mb/log.h>
#include <mb/mem.h>
#include <mb/mmio.h>
#include <stdatomic.h>

constexpr uint16_t VQ_SIZE = 64U;
constexpr uint16_t VIRTQ_DESC_F_NEXT = 1U;
constexpr uint16_t VIRTQ_DESC_F_WRITE = 2U;

constexpr uint32_t VIRTIO_BLK_T_IN = 0U;
constexpr uint32_t VIRTIO_BLK_T_OUT = 1U;
constexpr uint32_t VIRTIO_BLK_T_FLUSH = 4U;
constexpr uint32_t VIRTIO_BLK_T_DISCARD = 11U;

constexpr uint8_t VIRTIO_STATUS_ACK = 1U;
constexpr uint8_t VIRTIO_STATUS_DRIVER = 2U;
constexpr uint8_t VIRTIO_STATUS_DRIVER_OK = 4U;
constexpr uint8_t VIRTIO_STATUS_FEATURES_OK = 8U;

typedef struct {
    atomic_uint_least64_t addr;
    atomic_uint_least32_t len;
    atomic_uint_least16_t flags;
    atomic_uint_least16_t next;
} vq_desc_t;

typedef struct {
    atomic_uint_least16_t flags;
    atomic_uint_least16_t idx;
    atomic_uint_least16_t ring[VQ_SIZE];
    atomic_uint_least16_t used_event;
} vq_avail_t;

typedef struct {
    atomic_uint_least32_t id;
    atomic_uint_least32_t len;
} vq_used_elem_t;

typedef struct {
    atomic_uint_least16_t flags;
    atomic_uint_least16_t idx;
    vq_used_elem_t ring[VQ_SIZE];
    atomic_uint_least16_t avail_event;
} vq_used_t;

/* Packed inside one 4 KiB coherent DMA page (0..1024 desc, 1024..2048 avail, 2048..4096 used). */
typedef struct {
    vq_desc_t desc[VQ_SIZE];
    vq_avail_t avail;
    uint8_t pad[2048U - sizeof(vq_desc_t) * VQ_SIZE - sizeof(vq_avail_t)];
    vq_used_t used;
} vq_mem_t;

static_assert(sizeof(vq_mem_t) <= 4096U);

typedef struct {
    uint32_t type;
    uint32_t reserved;
    uint64_t sector;
    atomic_uint_least8_t status;
    uint8_t pad[15];
    uint64_t discard_sector;
    uint32_t discard_num_sectors;
    uint32_t discard_flags;
    uint8_t pad2[16];
} blk_req_meta_t;

static_assert(sizeof(blk_req_meta_t) == 64U);

typedef struct {
    bool in_use;
    bool done;
    mb_errno_t err;
    uint16_t head_desc;
} blk_slot_t;

constexpr size_t BLK_MAX_SLOTS = 16U;

typedef struct {
    uint32_t unit;
    mb_pci_dev_t pci;
    mb_lease_t *MB_NONNULL lease;
    mb_memview_t view;

    mb_live_regs_t common_cfg;
    mb_live_regs_t notify_cfg;
    mb_live_regs_t isr_cfg;
    mb_live_regs_t device_cfg;
    uint32_t notify_off_mult;
    uint16_t queue_notify_off;
    bool is_msix;
    bool has_flush;
    bool has_discard;

    mb_dma_map_t vq_dma;
    mb_dma_map_t meta_dma;
    uint16_t qsz;

    mb_spinlock_t io_lock;
    mb_wait_list_t io_waiters MB_GUARDED_BY(io_lock);
    uint16_t avail_idx MB_GUARDED_BY(io_lock);
    uint16_t last_used_idx MB_GUARDED_BY(io_lock);
    blk_slot_t slots[BLK_MAX_SLOTS] MB_GUARDED_BY(io_lock);
    bool stopped MB_GUARDED_BY(io_lock);

    mb_block_dev_t bdev;
} virtio_blk_t;

static virtio_blk_t *MB_NULLABLE g_blk_units[8];
static uint32_t g_blk_count = 0U;

static void vblk_pub_revoke(void *MB_NULLABLE ctx) {
    virtio_blk_t *v = (virtio_blk_t *)ctx;
    if (v != nullptr) {
        mb_block_notify_detach(&v->bdev);
    }
}

static void vblk_stop(mb_lease_t *MB_NONNULL lease, void *MB_NULLABLE drv_state,
                      enum mb_end_cause cause) {
    (void)lease;
    (void)cause;
    virtio_blk_t *v = (virtio_blk_t *)drv_state;
    if (v == nullptr) {
        return;
    }
    /* Reset device so hardware stops processing virtqueues. */
    mb_live_regs_acquire(&v->common_cfg);
    mb_reg_write8(&v->common_cfg, ((mb_reg_rw8_t){ .offset = 0x14U }), 0U);
    mb_live_regs_release(&v->common_cfg);
}

static void vblk_fail_inflight(mb_lease_t *MB_NONNULL lease, void *MB_NULLABLE drv_state,
                               mb_errno_t err) {
    (void)lease;
    virtio_blk_t *v = (virtio_blk_t *)drv_state;
    if (v == nullptr) {
        return;
    }
    mb_spin_lock(&v->io_lock);
    v->stopped = true;
    for (size_t i = 0U; i < BLK_MAX_SLOTS; i++) {
        if (v->slots[i].in_use && !v->slots[i].done) {
            v->slots[i].err = err;
            v->slots[i].done = true;
        }
    }
    mb_wait_wake_all(&v->io_waiters);
    mb_spin_unlock(&v->io_lock);
}

static void vblk_destroy(void *MB_NULLABLE drv_state) {
    virtio_blk_t *v = (virtio_blk_t *)drv_state;
    if (v == nullptr) {
        return;
    }
    if (v->unit < 8U && g_blk_units[v->unit] == v) {
        g_blk_units[v->unit] = nullptr;
    }
    mb_kfree(v, sizeof(virtio_blk_t), alignof(virtio_blk_t));
}

static const mb_lease_ops_t g_vblk_lease_ops = {
    .name = "virtio-blk",
    .stop = vblk_stop,
    .fail_inflight = vblk_fail_inflight,
    .destroy = vblk_destroy,
};

static bool vblk_irq_handler(void *MB_NULLABLE ctx) {
    virtio_blk_t *v = (virtio_blk_t *)ctx;
    if (v == nullptr) {
        return false;
    }
    if (!v->is_msix) {
        mb_live_regs_acquire(&v->isr_cfg);
        uint8_t isr = mb_reg_read8(&v->isr_cfg, ((mb_reg_ro8_t){ .offset = 0U }));
        mb_live_regs_release(&v->isr_cfg);
        if ((isr & 1U) == 0U) {
            return false;
        }
    }
    vq_mem_t *vq = (vq_mem_t *)v->vq_dma.cpu_va;
    blk_req_meta_t *metas = (blk_req_meta_t *)v->meta_dma.cpu_va;
    if (vq == nullptr || metas == nullptr) {
        return true;
    }

    mb_spin_lock(&v->io_lock);
    uint16_t used_idx = atomic_load_explicit(&vq->used.idx, memory_order_acquire);
    bool woke = false;
    while (v->last_used_idx != used_idx) {
        uint16_t ring_i = (uint16_t)(v->last_used_idx % v->qsz);
        uint32_t head = atomic_load_explicit(&vq->used.ring[ring_i].id, memory_order_acquire);
        v->last_used_idx++;
        for (size_t s = 0U; s < BLK_MAX_SLOTS; s++) {
            if (v->slots[s].in_use && !v->slots[s].done && v->slots[s].head_desc == head) {
                uint8_t st = atomic_load_explicit(&metas[s].status, memory_order_acquire);
                v->slots[s].err = (st == 0U) ? MB_OK : MB_EIO;
                v->slots[s].done = true;
                woke = true;
                break;
            }
        }
    }
    if (woke) {
        mb_wait_wake_all(&v->io_waiters);
    }
    mb_spin_unlock(&v->io_lock);
    return true;
}

static mb_errno_t vblk_io(mb_block_dev_t *MB_NONNULL dev, enum mb_blk_op op, uint64_t byte_off,
                          void *MB_NULLABLE buf, size_t len, mb_sleepable_t *MB_NONNULL ctx)
    MB_REQUIRES(ctx) {
    virtio_blk_t *v = (virtio_blk_t *)dev->priv;
    if (v == nullptr) {
        return MB_ENXIO;
    }
    if (op == MB_BLK_DISCARD) {
        if (!v->has_discard) {
            return MB_ENOTSUP;
        }
        if (len == 0U || (byte_off & 511ULL) != 0U || (len & 511U) != 0U ||
            byte_off + len > dev->media_size) {
            return MB_EINVAL;
        }
    }
    if (op == MB_BLK_FLUSH && !v->has_flush) {
        return MB_OK;
    }
    if (op != MB_BLK_FLUSH && op != MB_BLK_DISCARD) {
        if (buf == nullptr || len == 0U || (byte_off & 511ULL) != 0U || (len & 511U) != 0U ||
            byte_off + len > dev->media_size) {
            return MB_EINVAL;
        }
    }

    mb_errno_t gerr = mb_lease_enter(v->lease);
    if (mb_is_err(gerr)) {
        return gerr;
    }

    mb_dma_map_t data_map = {};
    bool has_data = (op == MB_BLK_READ || op == MB_BLK_WRITE);
    bool is_discard = (op == MB_BLK_DISCARD);
    if (has_data) {
        enum mb_dma_dir dir = (op == MB_BLK_WRITE) ? MB_DMA_TO_DEVICE : MB_DMA_FROM_DEVICE;
        mb_errno_t derr = mb_dma_map_buffer(v->lease, &v->view, buf, len, dir, &data_map);
        if (mb_is_err(derr)) {
            mb_lease_leave(v->lease);
            return derr;
        }
    }

    /* Acquire a request slot (3 descriptors per slot: [s*3, s*3+1, s*3+2]). */
    size_t slot = BLK_MAX_SLOTS;
    mb_spin_lock(&v->io_lock);
    for (;;) {
        if (v->stopped) {
            mb_spin_unlock(&v->io_lock);
            if (has_data) {
                mb_dma_unmap_buffer(v->lease, &data_map, true);
            }
            mb_lease_leave(v->lease);
            return MB_ENXIO;
        }
        for (size_t i = 0U; i < BLK_MAX_SLOTS; i++) {
            if (!v->slots[i].in_use) {
                v->slots[i].in_use = true;
                v->slots[i].done = false;
                v->slots[i].err = MB_OK;
                v->slots[i].head_desc = (uint16_t)(i * 3U);
                slot = i;
                break;
            }
        }
        if (slot < BLK_MAX_SLOTS) {
            break;
        }
        mb_wait_sleep(&v->io_lock, &v->io_waiters, 0ULL, ctx);
    }

    vq_mem_t *vq = (vq_mem_t *)v->vq_dma.cpu_va;
    blk_req_meta_t *metas = (blk_req_meta_t *)v->meta_dma.cpu_va;
    uint16_t d0 = (uint16_t)(slot * 3U);
    uint16_t d1 = (uint16_t)(d0 + 1U);
    uint16_t d2 = (uint16_t)(d0 + 2U);

    metas[slot].type = (op == MB_BLK_READ)
                           ? VIRTIO_BLK_T_IN
                           : ((op == MB_BLK_WRITE)
                                  ? VIRTIO_BLK_T_OUT
                                  : ((op == MB_BLK_DISCARD) ? VIRTIO_BLK_T_DISCARD
                                                            : VIRTIO_BLK_T_FLUSH));
    metas[slot].reserved = 0U;
    metas[slot].sector = (op == MB_BLK_FLUSH || is_discard) ? 0ULL : (byte_off >> 9);
    metas[slot].discard_sector = is_discard ? (byte_off >> 9) : 0ULL;
    metas[slot].discard_num_sectors = is_discard ? (uint32_t)(len >> 9) : 0U;
    metas[slot].discard_flags = 0U;
    atomic_store_explicit(&metas[slot].status, 0xffU, memory_order_release);

    uint64_t hdr_bus = v->meta_dma.bus_addr.raw + (uint64_t)slot * sizeof(blk_req_meta_t);
    uint64_t st_bus = hdr_bus + 16ULL;
    uint64_t disc_bus = hdr_bus + 32ULL;

    atomic_store_explicit(&vq->desc[d0].addr, hdr_bus, memory_order_relaxed);
    atomic_store_explicit(&vq->desc[d0].len, 16U, memory_order_relaxed);
    atomic_store_explicit(&vq->desc[d0].flags, VIRTQ_DESC_F_NEXT, memory_order_relaxed);
    atomic_store_explicit(&vq->desc[d0].next, (has_data || is_discard) ? d1 : d2,
                          memory_order_relaxed);

    if (has_data) {
        atomic_store_explicit(&vq->desc[d1].addr, data_map.bus_addr.raw, memory_order_relaxed);
        atomic_store_explicit(&vq->desc[d1].len, (uint32_t)len, memory_order_relaxed);
        atomic_store_explicit(&vq->desc[d1].flags,
                              (uint16_t)(VIRTQ_DESC_F_NEXT |
                                         ((op == MB_BLK_READ) ? VIRTQ_DESC_F_WRITE : 0U)),
                              memory_order_relaxed);
        atomic_store_explicit(&vq->desc[d1].next, d2, memory_order_relaxed);
    } else if (is_discard) {
        atomic_store_explicit(&vq->desc[d1].addr, disc_bus, memory_order_relaxed);
        atomic_store_explicit(&vq->desc[d1].len, 16U, memory_order_relaxed);
        atomic_store_explicit(&vq->desc[d1].flags, VIRTQ_DESC_F_NEXT, memory_order_relaxed);
        atomic_store_explicit(&vq->desc[d1].next, d2, memory_order_relaxed);
    }

    atomic_store_explicit(&vq->desc[d2].addr, st_bus, memory_order_relaxed);
    atomic_store_explicit(&vq->desc[d2].len, 1U, memory_order_relaxed);
    atomic_store_explicit(&vq->desc[d2].flags, VIRTQ_DESC_F_WRITE, memory_order_relaxed);
    atomic_store_explicit(&vq->desc[d2].next, 0U, memory_order_relaxed);

    uint16_t aidx = v->avail_idx++;
    atomic_store_explicit(&vq->avail.ring[aidx % v->qsz], d0, memory_order_relaxed);
    atomic_thread_fence(memory_order_seq_cst);
    atomic_store_explicit(&vq->avail.idx, v->avail_idx, memory_order_release);
    atomic_thread_fence(memory_order_seq_cst);

    /* Ring queue 0 doorbell! */
    uint32_t notify_off = (uint32_t)v->queue_notify_off * v->notify_off_mult;
    mb_live_regs_acquire(&v->notify_cfg);
    mb_reg_write16(&v->notify_cfg, ((mb_reg_wo16_t){ .offset = notify_off }), 0U);
    mb_live_regs_release(&v->notify_cfg);

    while (!v->slots[slot].done) {
        mb_wait_sleep(&v->io_lock, &v->io_waiters, 0ULL, ctx);
    }
    mb_errno_t io_err = v->slots[slot].err;
    v->slots[slot].in_use = false;
    mb_wait_wake_all(&v->io_waiters);
    mb_spin_unlock(&v->io_lock);

    if (has_data) {
        bool isolated = mb_is_ok(io_err) || v->lease->hw_isolated;
        mb_dma_unmap_buffer(v->lease, &data_map, isolated);
    }
    mb_lease_leave(v->lease);
    return io_err;
}

static const mb_block_ops_t g_vblk_ops = {
    .io = vblk_io,
};

static bool find_virtio_cap(const mb_pci_dev_t *MB_NONNULL d, uint8_t cfg_type, uint8_t *out_bar,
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

mb_errno_t mb_virtio_blk_attach(const mb_pci_dev_t *MB_NONNULL d) {
    if (g_blk_count >= 8U) {
        return MB_ENOMEM;
    }
    uint8_t cbar = 0U, nbar = 0U, ibar = 0U, dbar = 0U;
    uint32_t coff = 0U, clen = 0U, noff = 0U, nlen = 0U, nmult = 0U;
    uint32_t ioff = 0U, ilen = 0U, doff = 0U, dlen = 0U;
    if (!find_virtio_cap(d, 1U, &cbar, &coff, &clen, nullptr) ||
        !find_virtio_cap(d, 2U, &nbar, &noff, &nlen, &nmult) ||
        !find_virtio_cap(d, 3U, &ibar, &ioff, &ilen, nullptr) ||
        !find_virtio_cap(d, 4U, &dbar, &doff, &dlen, nullptr)) {
        return MB_ENOENT;
    }

    uint32_t unit = g_blk_count;
    char lname[16];
    mb_snprintf(lname, sizeof(lname), "vtbd%u", (unsigned int)unit);

    mb_lease_t *lease = nullptr;
    mb_errno_t err = mb_lease_create(lname, d->bus_lease, &g_vblk_lease_ops, &lease);
    if (mb_is_err(err)) {
        return err;
    }

    virtio_blk_t *v = (virtio_blk_t *)mb_kmalloc(sizeof(virtio_blk_t), alignof(virtio_blk_t));
    if (v == nullptr) {
        mb_lease_end(lease, MB_END_FAILED);
        return MB_ENOMEM;
    }
    memset(v, 0, sizeof(*v));
    v->unit = unit;
    v->pci = *d;
    v->lease = lease;
    v->view = mb_memview_coherent64();
    v->notify_off_mult = nmult;
    mb_spin_init_rank(&v->io_lock, MB_RANK_LEASE);
    mb_spin_lock(&v->io_lock);
    mb_wait_list_init(&v->io_waiters);
    mb_spin_unlock(&v->io_lock);

    mb_lease_set_state(lease, v);
    mb_lease_set_bus_isolate(lease, mb_pci_isolate_dev, &v->pci);

    if (mb_is_err(mb_lease_grant_regs(lease, "common", (mb_paddr_t){ d->bar_pa[cbar] + coff },
                                      clen < 64U ? 64U : clen, MB_MEM_DEVICE, &v->common_cfg)) ||
        mb_is_err(mb_lease_grant_regs(lease, "notify", (mb_paddr_t){ d->bar_pa[nbar] + noff },
                                      nlen < 64U ? 64U : nlen, MB_MEM_DEVICE, &v->notify_cfg)) ||
        mb_is_err(mb_lease_grant_regs(lease, "isr", (mb_paddr_t){ d->bar_pa[ibar] + ioff },
                                      ilen < 4U ? 4U : ilen, MB_MEM_DEVICE, &v->isr_cfg)) ||
        mb_is_err(mb_lease_grant_regs(lease, "devcfg", (mb_paddr_t){ d->bar_pa[dbar] + doff },
                                      dlen < 32U ? 32U : dlen, MB_MEM_DEVICE, &v->device_cfg))) {
        mb_lease_end(lease, MB_END_FAILED);
        return MB_EIO;
    }

    /* Virtio 1.0 init sequence. */
    mb_live_regs_acquire(&v->common_cfg);
    mb_reg_write8(&v->common_cfg, ((mb_reg_rw8_t){ .offset = 0x14U }), 0U);
    mb_reg_write8(&v->common_cfg, ((mb_reg_rw8_t){ .offset = 0x14U }),
                  VIRTIO_STATUS_ACK | VIRTIO_STATUS_DRIVER);

    mb_reg_write32(&v->common_cfg, ((mb_reg_rw32_t){ .offset = 0x00U }), 0U);
    uint32_t f_lo = mb_reg_read32(&v->common_cfg, ((mb_reg_ro32_t){ .offset = 0x04U }));
    mb_reg_write32(&v->common_cfg, ((mb_reg_rw32_t){ .offset = 0x00U }), 1U);
    uint32_t f_hi = mb_reg_read32(&v->common_cfg, ((mb_reg_ro32_t){ .offset = 0x04U }));

    v->has_flush = (f_lo & (1U << 9)) != 0U;
    v->has_discard = (f_lo & (1U << 13)) != 0U;
    uint32_t drv_lo = (v->has_flush ? (1U << 9) : 0U) | (v->has_discard ? (1U << 13) : 0U);
    uint32_t drv_hi = (f_hi & 3U); /* VIRTIO_F_VERSION_1 | VIRTIO_F_ACCESS_PLATFORM */
    mb_reg_write32(&v->common_cfg, ((mb_reg_rw32_t){ .offset = 0x08U }), 0U);
    mb_reg_write32(&v->common_cfg, ((mb_reg_rw32_t){ .offset = 0x0cU }), drv_lo);
    mb_reg_write32(&v->common_cfg, ((mb_reg_rw32_t){ .offset = 0x08U }), 1U);
    mb_reg_write32(&v->common_cfg, ((mb_reg_rw32_t){ .offset = 0x0cU }), drv_hi);

    mb_reg_write8(&v->common_cfg, ((mb_reg_rw8_t){ .offset = 0x14U }),
                  VIRTIO_STATUS_ACK | VIRTIO_STATUS_DRIVER | VIRTIO_STATUS_FEATURES_OK);
    uint8_t st = mb_reg_read8(&v->common_cfg, ((mb_reg_ro8_t){ .offset = 0x14U }));
    mb_live_regs_release(&v->common_cfg);
    if ((st & VIRTIO_STATUS_FEATURES_OK) == 0U) {
        mb_lease_end(lease, MB_END_FAILED);
        return MB_EIO;
    }
    if ((drv_hi & 2U) != 0U) {
        v->view = mb_memview_for_pci(d->bus, d->dev, d->func);
    }

    if (mb_is_err(mb_dma_alloc_coherent(lease, &v->view, 4096U, &v->vq_dma)) ||
        mb_is_err(mb_dma_alloc_coherent(lease, &v->view, 4096U, &v->meta_dma))) {
        mb_lease_end(lease, MB_END_FAILED);
        return MB_ENOMEM;
    }

    err = mb_pci_setup_irq(&v->pci, lease, lname, vblk_irq_handler, v, &v->is_msix);
    if (mb_is_err(err)) {
        mb_lease_end(lease, MB_END_FAILED);
        return err;
    }

    mb_live_regs_acquire(&v->common_cfg);
    mb_reg_write16(&v->common_cfg, ((mb_reg_rw16_t){ .offset = 0x16U }), 0U); /* queue 0 */
    uint16_t dev_qsz = mb_reg_read16(&v->common_cfg, ((mb_reg_ro16_t){ .offset = 0x18U }));
    v->qsz = (dev_qsz < VQ_SIZE) ? dev_qsz : VQ_SIZE;
    mb_reg_write16(&v->common_cfg, ((mb_reg_rw16_t){ .offset = 0x18U }), v->qsz);
    mb_reg_write16(&v->common_cfg, ((mb_reg_rw16_t){ .offset = 0x1aU }),
                   v->is_msix ? 0U : 0xffffU);
    v->queue_notify_off = mb_reg_read16(&v->common_cfg, ((mb_reg_ro16_t){ .offset = 0x1eU }));

    uint64_t desc_pa = v->vq_dma.bus_addr.raw;
    uint64_t avail_pa = desc_pa + (uint64_t)(sizeof(vq_desc_t) * VQ_SIZE);
    uint64_t used_pa = desc_pa + 2048ULL;
    mb_reg_write32(&v->common_cfg, ((mb_reg_rw32_t){ .offset = 0x20U }),
                   (uint32_t)(desc_pa & 0xffffffffULL));
    mb_reg_write32(&v->common_cfg, ((mb_reg_rw32_t){ .offset = 0x24U }), (uint32_t)(desc_pa >> 32));
    mb_reg_write32(&v->common_cfg, ((mb_reg_rw32_t){ .offset = 0x28U }),
                   (uint32_t)(avail_pa & 0xffffffffULL));
    mb_reg_write32(&v->common_cfg, ((mb_reg_rw32_t){ .offset = 0x2cU }),
                   (uint32_t)(avail_pa >> 32));
    mb_reg_write32(&v->common_cfg, ((mb_reg_rw32_t){ .offset = 0x30U }),
                   (uint32_t)(used_pa & 0xffffffffULL));
    mb_reg_write32(&v->common_cfg, ((mb_reg_rw32_t){ .offset = 0x34U }), (uint32_t)(used_pa >> 32));
    mb_reg_write16(&v->common_cfg, ((mb_reg_rw16_t){ .offset = 0x1cU }), 1U); /* queue_enable */
    mb_reg_write8(&v->common_cfg, ((mb_reg_rw8_t){ .offset = 0x14U }),
                  VIRTIO_STATUS_ACK | VIRTIO_STATUS_DRIVER | VIRTIO_STATUS_FEATURES_OK |
                      VIRTIO_STATUS_DRIVER_OK);
    mb_live_regs_release(&v->common_cfg);

    mb_live_regs_acquire(&v->device_cfg);
    uint32_t cap_lo = mb_reg_read32(&v->device_cfg, ((mb_reg_ro32_t){ .offset = 0x00U }));
    uint32_t cap_hi = mb_reg_read32(&v->device_cfg, ((mb_reg_ro32_t){ .offset = 0x04U }));
    mb_live_regs_release(&v->device_cfg);
    uint64_t sectors = ((uint64_t)cap_hi << 32) | (uint64_t)cap_lo;

    memcpy(v->bdev.name, lname, sizeof(lname));
    v->bdev.media_size = sectors * 512ULL;
    v->bdev.sector_size = 512U;
    v->bdev.read_only = (f_lo & (1U << 5)) != 0U;
    v->bdev.has_flush = v->has_flush;
    v->bdev.lease = lease;
    v->bdev.ops = &g_vblk_ops;
    v->bdev.priv = v;

    if (mb_is_err(mb_lease_grant_pub(lease, lname, vblk_pub_revoke, v, nullptr))) {
        mb_lease_end(lease, MB_END_FAILED);
        return MB_ENOMEM;
    }

    mb_lease_mark_live(lease);
    g_blk_units[unit] = v;
    g_blk_count++;

    mb_logf("  virtio-blk: %s %llu MiB (%s, %s)\n", lname,
            (unsigned long long)(v->bdev.media_size / (1024ULL * 1024ULL)),
            v->is_msix ? "MSI-X" : "INTx", v->has_flush ? "FLUSH" : "no-flush");

    mb_block_notify_attach(&v->bdev);
    return MB_OK;
}

mb_errno_t mb_pci_force_unbind_blk(uint32_t unit, uint32_t *MB_NONNULL out_ledger_rem) {
    if (unit >= 8U || g_blk_units[unit] == nullptr) {
        return MB_ENOENT;
    }
    mb_lease_t *lease = g_blk_units[unit]->lease;
    mb_lease_end(lease, MB_END_ASKED);
    *out_ledger_rem = mb_lease_ledger_count(lease);
    return MB_OK;
}
