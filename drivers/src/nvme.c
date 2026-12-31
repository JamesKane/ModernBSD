/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026, James R Kane */
/*
 * Layer 4 Zero-Raw NVMe 1.4 PCIe Storage Driver (nda0..nda7).
 * Operates strictly inside L3 leases and L3 IOMMU-backed DMA views with
 * Admin + I/O SQ/CQ rings, multi-page PRP lists, MSI-X/INTx completion,
 * and 10-step lease ending on forced unbind. Zero raw-boundary lines.
 */

#include <arch/platform.h>
#include <core/dma.h>
#include <core/exec.h>
#include <core/lease.h>
#include <core/mem.h>
#include <drivers/block.h>
#include <drivers/nvme.h>
#include <drivers/pci.h>
#include <mb/log.h>
#include <mb/mem.h>
#include <mb/mmio.h>
#include <stdatomic.h>

constexpr uint16_t NVME_ADMIN_QSIZE = 32U;
constexpr uint16_t NVME_IO_QSIZE = 64U;
constexpr size_t NVME_MAX_UNITS = 8U;
constexpr size_t NVME_MAX_SLOTS = 16U;
constexpr size_t NVME_MAX_CHUNK = 65536U; /* 16 x 4 KiB pages per command */

/* NVMe Controller Register Offsets (BAR0). */
constexpr uint32_t NVME_REG_CAP = 0x0000U;
constexpr uint32_t NVME_REG_VS = 0x0008U;
constexpr uint32_t NVME_REG_INTMS = 0x000cU;
constexpr uint32_t NVME_REG_INTMC = 0x0010U;
constexpr uint32_t NVME_REG_CC = 0x0014U;
constexpr uint32_t NVME_REG_CSTS = 0x001cU;
constexpr uint32_t NVME_REG_AQA = 0x0024U;
constexpr uint32_t NVME_REG_ASQ = 0x0028U;
constexpr uint32_t NVME_REG_ACQ = 0x0030U;

typedef struct {
    uint32_t cdw0;
    uint32_t nsid;
    uint32_t rsvd2;
    uint32_t rsvd3;
    uint64_t mptr;
    uint64_t prp1;
    uint64_t prp2;
    uint32_t cdw10;
    uint32_t cdw11;
    uint32_t cdw12;
    uint32_t cdw13;
    uint32_t cdw14;
    uint32_t cdw15;
} nvme_sqe_t;

static_assert(sizeof(nvme_sqe_t) == 64U);

typedef struct {
    uint32_t dw0;
    uint32_t dw1;
    uint16_t sq_head;
    uint16_t sq_id;
    uint16_t cid;
    atomic_uint_least16_t status; /* bit 0 = phase tag, bits 15..1 = status field */
} nvme_cqe_t;

static_assert(sizeof(nvme_cqe_t) == 16U);

typedef struct {
    bool in_use;
    bool done;
    mb_errno_t err;
    uint16_t cid;
} nvme_slot_t;

typedef struct {
    uint32_t unit;
    mb_pci_dev_t pci;
    mb_lease_t *MB_NONNULL lease;
    mb_memview_t view;
    mb_live_regs_t regs;
    uint32_t dstrd_bytes;
    uint32_t nsid;
    uint32_t sector_size;
    uint64_t media_size;
    char model[44];
    bool is_msix;

    mb_dma_map_t asq_dma;
    mb_dma_map_t acq_dma;
    mb_dma_map_t iosq_dma;
    mb_dma_map_t iocq_dma;
    mb_dma_map_t prp_dma;     /* NVME_MAX_SLOTS x 4 KiB PRP list pages */
    mb_dma_map_t io_fast_dma; /* NVME_MAX_SLOTS x 4 KiB pre-mapped fast bounce buffers */

    uint16_t asq_tail;
    uint16_t acq_head;
    uint16_t acq_phase;
    uint16_t admin_cid;

    mb_spinlock_t io_lock;
    mb_wait_list_t io_waiters MB_GUARDED_BY(io_lock);
    uint16_t iosq_tail MB_GUARDED_BY(io_lock);
    uint16_t iocq_head MB_GUARDED_BY(io_lock);
    uint16_t iocq_phase MB_GUARDED_BY(io_lock);
    uint16_t next_cid MB_GUARDED_BY(io_lock);
    nvme_slot_t slots[NVME_MAX_SLOTS] MB_GUARDED_BY(io_lock);
    bool stopped MB_GUARDED_BY(io_lock);

    mb_block_dev_t bdev;
} nvme_ctrl_t;

static nvme_ctrl_t *MB_NULLABLE g_nvme_units[NVME_MAX_UNITS];
static uint32_t g_nvme_count = 0U;

static inline uint32_t nvme_sq_db_off(const nvme_ctrl_t *MB_NONNULL nv, uint16_t qid) {
    return 0x1000U + (uint32_t)(2U * qid) * nv->dstrd_bytes;
}

static inline uint32_t nvme_cq_db_off(const nvme_ctrl_t *MB_NONNULL nv, uint16_t qid) {
    return 0x1000U + (uint32_t)(2U * qid + 1U) * nv->dstrd_bytes;
}

static void nvme_write_db(const nvme_ctrl_t *MB_NONNULL nv, uint32_t off, uint16_t val) {
    mb_live_regs_acquire(&nv->regs);
    mb_reg_write32(&nv->regs, ((mb_reg_wo32_t){ .offset = off }), val);
    mb_live_regs_release(&nv->regs);
}

static uint64_t nvme_read_reg64(const nvme_ctrl_t *MB_NONNULL nv, uint32_t off) {
    mb_live_regs_acquire(&nv->regs);
    uint32_t lo = mb_reg_read32(&nv->regs, ((mb_reg_ro32_t){ .offset = off }));
    uint32_t hi = mb_reg_read32(&nv->regs, ((mb_reg_ro32_t){ .offset = off + 4U }));
    mb_live_regs_release(&nv->regs);
    return ((uint64_t)hi << 32) | (uint64_t)lo;
}

static void nvme_write_reg64(const nvme_ctrl_t *MB_NONNULL nv, uint32_t off, uint64_t val) {
    mb_live_regs_acquire(&nv->regs);
    mb_reg_write32(&nv->regs, ((mb_reg_rw32_t){ .offset = off }), (uint32_t)(val & 0xffffffffULL));
    mb_reg_write32(&nv->regs, ((mb_reg_rw32_t){ .offset = off + 4U }), (uint32_t)(val >> 32));
    mb_live_regs_release(&nv->regs);
}

static void nvme_pub_revoke(void *MB_NULLABLE ctx) {
    nvme_ctrl_t *nv = (nvme_ctrl_t *)ctx;
    if (nv != nullptr) {
        mb_block_notify_detach(&nv->bdev);
    }
}

static void nvme_stop(mb_lease_t *MB_NONNULL lease, void *MB_NULLABLE drv_state,
                      enum mb_end_cause cause) {
    (void)lease;
    (void)cause;
    nvme_ctrl_t *nv = (nvme_ctrl_t *)drv_state;
    if (nv != nullptr) {
        mb_live_regs_acquire(&nv->regs);
        if (!nv->is_msix) {
            mb_reg_write32(&nv->regs, ((mb_reg_rw32_t){ .offset = NVME_REG_INTMS }), 0xffffffffU);
        }
        mb_reg_write32(&nv->regs, ((mb_reg_rw32_t){ .offset = NVME_REG_CC }), 0U);
        mb_live_regs_release(&nv->regs);
    }
}

static void nvme_fail(mb_lease_t *MB_NONNULL lease, void *MB_NULLABLE drv_state, mb_errno_t err) {
    (void)lease;
    nvme_ctrl_t *nv = (nvme_ctrl_t *)drv_state;
    if (nv == nullptr) {
        return;
    }
    mb_spin_lock(&nv->io_lock);
    nv->stopped = true;
    for (size_t i = 0U; i < NVME_MAX_SLOTS; i++) {
        if (nv->slots[i].in_use && !nv->slots[i].done) {
            nv->slots[i].err = err;
            nv->slots[i].done = true;
        }
    }
    mb_wait_wake_all(&nv->io_waiters);
    mb_spin_unlock(&nv->io_lock);
}

static void nvme_destroy(void *MB_NULLABLE drv_state) {
    nvme_ctrl_t *nv = (nvme_ctrl_t *)drv_state;
    if (nv != nullptr) {
        if (nv->unit < NVME_MAX_UNITS && g_nvme_units[nv->unit] == nv) {
            g_nvme_units[nv->unit] = nullptr;
        }
        mb_kfree(nv, sizeof(nvme_ctrl_t), alignof(nvme_ctrl_t));
    }
}

static const mb_lease_ops_t g_nvme_lease_ops = {
    .name = "nvme",
    .stop = nvme_stop,
    .fail_inflight = nvme_fail,
    .destroy = nvme_destroy,
};

static bool nvme_poll_iocq_locked(nvme_ctrl_t *MB_NONNULL nv) MB_REQUIRES(nv->io_lock) {
    nvme_cqe_t *cq = (nvme_cqe_t *)nv->iocq_dma.cpu_va;
    if (cq == nullptr) {
        return false;
    }
    bool woke = false;
    bool moved = false;
    for (uint32_t iter = 0U; iter < NVME_IO_QSIZE; iter++) {
        uint16_t st = atomic_load_explicit(&cq[nv->iocq_head].status, memory_order_acquire);
        if ((st & 1U) != nv->iocq_phase) {
            break;
        }
        uint16_t cid = cq[nv->iocq_head].cid;
        uint16_t sc = (uint16_t)(st >> 1);
        nv->iocq_head++;
        if (nv->iocq_head >= NVME_IO_QSIZE) {
            nv->iocq_head = 0U;
            nv->iocq_phase ^= 1U;
        }
        moved = true;
        for (size_t s = 0U; s < NVME_MAX_SLOTS; s++) {
            if (nv->slots[s].in_use && !nv->slots[s].done && nv->slots[s].cid == cid) {
                nv->slots[s].err = (sc == 0U) ? MB_OK : MB_EIO;
                nv->slots[s].done = true;
                woke = true;
                break;
            }
        }
    }
    if (moved) {
        nvme_write_db(nv, nvme_cq_db_off(nv, 1U), nv->iocq_head);
    }
    if (woke) {
        mb_wait_wake_all(&nv->io_waiters);
    }
    return moved;
}

static bool nvme_irq_handler(void *MB_NULLABLE ctx) {
    nvme_ctrl_t *nv = (nvme_ctrl_t *)ctx;
    if (nv == nullptr) {
        return false;
    }
    mb_spin_lock(&nv->io_lock);
    bool handled = nvme_poll_iocq_locked(nv);
    mb_spin_unlock(&nv->io_lock);
    return handled || nv->is_msix;
}

static mb_errno_t nvme_admin_cmd_sync(nvme_ctrl_t *MB_NONNULL nv, const nvme_sqe_t *MB_NONNULL in) {
    nvme_sqe_t *sq = (nvme_sqe_t *)nv->asq_dma.cpu_va;
    nvme_cqe_t *cq = (nvme_cqe_t *)nv->acq_dma.cpu_va;
    if (sq == nullptr || cq == nullptr) {
        return MB_EIO;
    }
    uint16_t cid = ++nv->admin_cid;
    nvme_sqe_t cmd = *in;
    cmd.cdw0 = (cmd.cdw0 & 0x0000ffffU) | ((uint32_t)cid << 16);
    sq[nv->asq_tail] = cmd;
    atomic_thread_fence(memory_order_seq_cst);

    nv->asq_tail = (uint16_t)((nv->asq_tail + 1U) % NVME_ADMIN_QSIZE);
    nvme_write_db(nv, nvme_sq_db_off(nv, 0U), nv->asq_tail);

    for (uint32_t spins = 0U; spins < 2000000U; spins++) {
        uint16_t st = atomic_load_explicit(&cq[nv->acq_head].status, memory_order_acquire);
        if ((st & 1U) == nv->acq_phase) {
            uint16_t sc = (uint16_t)(st >> 1);
            nv->acq_head++;
            if (nv->acq_head >= NVME_ADMIN_QSIZE) {
                nv->acq_head = 0U;
                nv->acq_phase ^= 1U;
            }
            nvme_write_db(nv, nvme_cq_db_off(nv, 0U), nv->acq_head);
            return (sc == 0U) ? MB_OK : MB_EIO;
        }
        mb_platform_cpu_relax();
    }
    return MB_ETIMEDOUT;
}

static mb_errno_t nvme_io_chunk(nvme_ctrl_t *MB_NONNULL nv, enum mb_blk_op op, uint64_t byte_off,
                                void *MB_NULLABLE buf, size_t len, mb_sleepable_t *MB_NONNULL ctx)
    MB_REQUIRES(ctx) {
    mb_errno_t gerr = mb_lease_enter(nv->lease);
    if (mb_is_err(gerr)) {
        return gerr;
    }

    mb_dma_map_t data_map = {};
    bool has_data = (op != MB_BLK_FLUSH);
    bool use_fast = has_data && len <= 4096U && nv->io_fast_dma.cpu_va != nullptr;
    if (has_data && !use_fast) {
        enum mb_dma_dir dir = (op == MB_BLK_WRITE) ? MB_DMA_TO_DEVICE : MB_DMA_FROM_DEVICE;
        mb_errno_t derr = mb_dma_map_buffer(nv->lease, &nv->view, buf, len, dir, &data_map);
        if (mb_is_err(derr)) {
            mb_lease_leave(nv->lease);
            return derr;
        }
    }

    size_t slot = NVME_MAX_SLOTS;
    mb_spin_lock(&nv->io_lock);
    for (;;) {
        if (nv->stopped) {
            mb_spin_unlock(&nv->io_lock);
            if (has_data && !use_fast) {
                mb_dma_unmap_buffer(nv->lease, &data_map, true);
            }
            mb_lease_leave(nv->lease);
            return MB_ENXIO;
        }
        for (size_t i = 0U; i < NVME_MAX_SLOTS; i++) {
            if (!nv->slots[i].in_use) {
                slot = i;
                nv->slots[i].in_use = true;
                nv->slots[i].done = false;
                nv->slots[i].err = MB_OK;
                nv->next_cid++;
                if (nv->next_cid == 0U) {
                    nv->next_cid = 1U;
                }
                nv->slots[i].cid = nv->next_cid;
                break;
            }
        }
        if (slot < NVME_MAX_SLOTS) {
            break;
        }
        mb_wait_sleep(&nv->io_lock, &nv->io_waiters, 0ULL, ctx);
    }

    nvme_sqe_t *sq = (nvme_sqe_t *)nv->iosq_dma.cpu_va;
    nvme_sqe_t cmd = {};
    uint8_t opcode = (op == MB_BLK_WRITE) ? 0x01U : ((op == MB_BLK_FLUSH) ? 0x00U : 0x02U);
    cmd.cdw0 = (uint32_t)opcode | ((uint32_t)nv->slots[slot].cid << 16);
    cmd.nsid = nv->nsid;

    if (has_data) {
        uint64_t lba = byte_off / (uint64_t)nv->sector_size;
        uint32_t nlb = (uint32_t)(len / (size_t)nv->sector_size);
        cmd.cdw10 = (uint32_t)(lba & 0xffffffffULL);
        cmd.cdw11 = (uint32_t)(lba >> 32);
        cmd.cdw12 = (nlb > 0U) ? (nlb - 1U) : 0U;

        if (use_fast) {
            uint8_t *fbuf = (uint8_t *)nv->io_fast_dma.cpu_va + slot * 4096U;
            if (op == MB_BLK_WRITE) {
                memcpy(fbuf, buf, len);
            }
            cmd.prp1 = nv->io_fast_dma.bus_addr.raw + (uint64_t)slot * 4096ULL;
        } else {
            uint64_t iova = data_map.bus_addr.raw;
            uint64_t pg_off = iova & 0xfffULL;
            size_t first_bytes = (size_t)(4096ULL - pg_off);
            cmd.prp1 = iova;
            if (len > first_bytes) {
                size_t rem = len - first_bytes;
                uint64_t next_pg = (iova & ~0xfffULL) + 4096ULL;
                if (rem <= 4096U) {
                    cmd.prp2 = next_pg;
                } else {
                    uint64_t *prp_list = (uint64_t *)((uint8_t *)nv->prp_dma.cpu_va + slot * 4096U);
                    size_t extra_pages = (rem + 4095U) / 4096U;
                    if (extra_pages > 512U) {
                        extra_pages = 512U;
                    }
                    for (size_t p = 0U; p < extra_pages; p++) {
                        prp_list[p] = next_pg + (uint64_t)p * 4096ULL;
                    }
                    cmd.prp2 = nv->prp_dma.bus_addr.raw + (uint64_t)slot * 4096ULL;
                }
            }
        }
    }

    sq[nv->iosq_tail] = cmd;
    atomic_thread_fence(memory_order_seq_cst);
    nv->iosq_tail = (uint16_t)((nv->iosq_tail + 1U) % NVME_IO_QSIZE);
    nvme_write_db(nv, nvme_sq_db_off(nv, 1U), nv->iosq_tail);

    /* Adaptive short spin-poll before sleeping avoids context-switch latency on fast NVMe! */
    for (uint32_t sp = 0U; sp < 400U && !nv->slots[slot].done && !nv->stopped; sp++) {
        if (nvme_poll_iocq_locked(nv) && nv->slots[slot].done) {
            break;
        }
        mb_platform_cpu_relax();
    }

    uint64_t poll_step = arch_ticks_freq() / 200ULL;
    if (poll_step == 0ULL) {
        poll_step = 1000ULL;
    }
    while (!nv->slots[slot].done && !nv->stopped) {
        if (nvme_poll_iocq_locked(nv) && nv->slots[slot].done) {
            break;
        }
        mb_wait_sleep(&nv->io_lock, &nv->io_waiters, arch_ticks_now() + poll_step, ctx);
    }

    mb_errno_t io_err = nv->slots[slot].done ? nv->slots[slot].err : MB_ENXIO;
    bool stopped = nv->stopped;
    if (use_fast && op == MB_BLK_READ && mb_is_ok(io_err)) {
        memcpy(buf, (const uint8_t *)nv->io_fast_dma.cpu_va + slot * 4096U, len);
    }
    nv->slots[slot].in_use = false;
    nv->slots[slot].done = false;
    mb_wait_wake_all(&nv->io_waiters);
    mb_spin_unlock(&nv->io_lock);

    if (has_data && !use_fast) {
        mb_dma_unmap_buffer(nv->lease, &data_map, !stopped || nv->lease->hw_isolated);
    }
    mb_lease_leave(nv->lease);
    return io_err;
}

static mb_errno_t nvme_io(mb_block_dev_t *MB_NONNULL dev, enum mb_blk_op op, uint64_t byte_off,
                          void *MB_NULLABLE buf, size_t len, mb_sleepable_t *MB_NONNULL ctx)
    MB_REQUIRES(ctx) {
    nvme_ctrl_t *nv = (nvme_ctrl_t *)dev->priv;
    if (nv == nullptr) {
        return MB_ENXIO;
    }
    if (op == MB_BLK_FLUSH) {
        return nvme_io_chunk(nv, MB_BLK_FLUSH, 0ULL, nullptr, 0U, ctx);
    }
    if (op == MB_BLK_DISCARD) {
        uint64_t smask = (uint64_t)nv->sector_size - 1ULL;
        if (len == 0U || (byte_off & smask) != 0ULL || ((uint64_t)len & smask) != 0ULL ||
            byte_off + len > dev->media_size || nv->io_fast_dma.cpu_va == nullptr) {
            return MB_ENOTSUP;
        }
        /* Dataset Management Deallocate (NVMe opcode 0x09) single-range descriptor. */
        uint8_t dsm[16] = {};
        uint32_t nlb = (uint32_t)(len / (size_t)nv->sector_size);
        uint64_t slba = byte_off / (uint64_t)nv->sector_size;
        dsm[4] = (uint8_t)(nlb & 0xffU);
        dsm[5] = (uint8_t)((nlb >> 8) & 0xffU);
        dsm[6] = (uint8_t)((nlb >> 16) & 0xffU);
        dsm[7] = (uint8_t)((nlb >> 24) & 0xffU);
        for (size_t i = 0U; i < 8U; i++) {
            dsm[8U + i] = (uint8_t)((slba >> (i * 8U)) & 0xffU);
        }
        mb_errno_t gerr = mb_lease_enter(nv->lease);
        if (mb_is_err(gerr)) {
            return gerr;
        }
        size_t slot = NVME_MAX_SLOTS;
        mb_spin_lock(&nv->io_lock);
        for (;;) {
            if (nv->stopped) {
                mb_spin_unlock(&nv->io_lock);
                mb_lease_leave(nv->lease);
                return MB_ENXIO;
            }
            for (size_t i = 0U; i < NVME_MAX_SLOTS; i++) {
                if (!nv->slots[i].in_use) {
                    slot = i;
                    nv->slots[i].in_use = true;
                    nv->slots[i].done = false;
                    nv->slots[i].err = MB_OK;
                    nv->next_cid++;
                    if (nv->next_cid == 0U) {
                        nv->next_cid = 1U;
                    }
                    nv->slots[i].cid = nv->next_cid;
                    break;
                }
            }
            if (slot < NVME_MAX_SLOTS) {
                break;
            }
            mb_wait_sleep(&nv->io_lock, &nv->io_waiters, 0ULL, ctx);
        }
        uint8_t *fbuf = (uint8_t *)nv->io_fast_dma.cpu_va + slot * 4096U;
        memcpy(fbuf, dsm, sizeof(dsm));
        nvme_sqe_t *sq = (nvme_sqe_t *)nv->iosq_dma.cpu_va;
        nvme_sqe_t cmd = {};
        cmd.cdw0 = 0x09U | ((uint32_t)nv->slots[slot].cid << 16);
        cmd.nsid = nv->nsid;
        cmd.prp1 = nv->io_fast_dma.bus_addr.raw + (uint64_t)slot * 4096ULL;
        cmd.cdw10 = 0U;        /* NR = 1 range (0-based) */
        cmd.cdw11 = 1U << 2;   /* AD = Deallocate */
        sq[nv->iosq_tail] = cmd;
        atomic_thread_fence(memory_order_seq_cst);
        nv->iosq_tail = (uint16_t)((nv->iosq_tail + 1U) % NVME_IO_QSIZE);
        nvme_write_db(nv, nvme_sq_db_off(nv, 1U), nv->iosq_tail);
        for (uint32_t sp = 0U; sp < 400U && !nv->slots[slot].done && !nv->stopped; sp++) {
            if (nvme_poll_iocq_locked(nv) && nv->slots[slot].done) {
                break;
            }
            mb_platform_cpu_relax();
        }
        while (!nv->slots[slot].done && !nv->stopped) {
            if (nvme_poll_iocq_locked(nv) && nv->slots[slot].done) {
                break;
            }
            mb_wait_sleep(&nv->io_lock, &nv->io_waiters, arch_ticks_now() + 10000ULL, ctx);
        }
        mb_errno_t io_err = nv->slots[slot].done ? nv->slots[slot].err : MB_ENXIO;
        nv->slots[slot].in_use = false;
        nv->slots[slot].done = false;
        mb_wait_wake_all(&nv->io_waiters);
        mb_spin_unlock(&nv->io_lock);
        mb_lease_leave(nv->lease);
        return io_err;
    }
    uint64_t smask = (uint64_t)nv->sector_size - 1ULL;
    if (buf == nullptr || len == 0U || (byte_off & smask) != 0ULL ||
        ((uint64_t)len & smask) != 0ULL || byte_off + len > dev->media_size) {
        return MB_EINVAL;
    }

    uint8_t *ptr = (uint8_t *)buf;
    size_t done = 0U;
    while (done < len) {
        size_t chunk = len - done;
        if (chunk > NVME_MAX_CHUNK) {
            chunk = NVME_MAX_CHUNK;
        }
        mb_errno_t err = nvme_io_chunk(nv, op, byte_off + done, ptr + done, chunk, ctx);
        if (mb_is_err(err)) {
            return err;
        }
        done += chunk;
    }
    return MB_OK;
}

static const mb_block_ops_t g_nvme_block_ops = {
    .io = nvme_io,
};

static uint32_t le32_at(const uint8_t *MB_NONNULL p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) |
           ((uint32_t)p[3] << 24);
}

static uint64_t le64_at(const uint8_t *MB_NONNULL p) {
    return (uint64_t)le32_at(p) | ((uint64_t)le32_at(p + 4U) << 32);
}

mb_errno_t mb_nvme_attach(const mb_pci_dev_t *MB_NONNULL d) {
    if (g_nvme_count >= NVME_MAX_UNITS || d->bar_is_io[0] || d->bar_pa[0] == 0ULL) {
        return MB_ENOENT;
    }

    uint32_t unit = g_nvme_count;
    char devname[16];
    mb_snprintf(devname, sizeof(devname), "nda%u", (unsigned int)unit);

    mb_lease_t *lease = nullptr;
    mb_errno_t err = mb_lease_create(devname, d->bus_lease, &g_nvme_lease_ops, &lease);
    if (mb_is_err(err)) {
        return err;
    }
    nvme_ctrl_t *nv = (nvme_ctrl_t *)mb_kmalloc(sizeof(nvme_ctrl_t), alignof(nvme_ctrl_t));
    if (nv == nullptr) {
        mb_lease_end(lease, MB_END_FAILED);
        return MB_ENOMEM;
    }
    memset(nv, 0, sizeof(*nv));
    nv->unit = unit;
    nv->pci = *d;
    nv->lease = lease;
    nv->view = mb_memview_for_pci(d->bus, d->dev, d->func);
    nv->nsid = 1U;
    nv->acq_phase = 1U;
    mb_spin_init_rank(&nv->io_lock, MB_RANK_NVME);
    mb_spin_lock(&nv->io_lock);
    nv->iocq_phase = 1U;
    mb_wait_list_init(&nv->io_waiters);
    mb_spin_unlock(&nv->io_lock);

    mb_lease_set_state(lease, nv);
    mb_lease_set_bus_isolate(lease, mb_pci_isolate_dev, &nv->pci);

    size_t bar_sz = (d->bar_size[0] >= 16384ULL) ? 16384U : 8192U;
    if (mb_is_err(mb_lease_grant_regs(lease, "nvme-bar0", (mb_paddr_t){ d->bar_pa[0] }, bar_sz,
                                      MB_MEM_DEVICE, &nv->regs))) {
        mb_lease_end(lease, MB_END_FAILED);
        return MB_EIO;
    }

    uint64_t cap = nvme_read_reg64(nv, NVME_REG_CAP);
    uint32_t dstrd = (uint32_t)((cap >> 32) & 0xfULL);
    nv->dstrd_bytes = 4U << dstrd;

    /* 1. Reset controller (CC.EN = 0) and wait for CSTS.RDY == 0. */
    mb_live_regs_acquire(&nv->regs);
    mb_reg_write32(&nv->regs, ((mb_reg_rw32_t){ .offset = NVME_REG_CC }), 0U);
    bool rdy_cleared = false;
    for (uint32_t i = 0U; i < 500000U; i++) {
        uint32_t csts = mb_reg_read32(&nv->regs, ((mb_reg_ro32_t){ .offset = NVME_REG_CSTS }));
        if ((csts & 1U) == 0U) {
            rdy_cleared = true;
            break;
        }
        mb_platform_cpu_relax();
    }
    mb_live_regs_release(&nv->regs);
    if (!rdy_cleared) {
        mb_lease_end(lease, MB_END_FAILED);
        return MB_ETIMEDOUT;
    }

    /* 2. Allocate coherent Admin & I/O SQ/CQ rings + PRP list pages + Identify page. */
    mb_dma_map_t id_dma = {};
    if (mb_is_err(mb_dma_alloc_coherent(lease, &nv->view, 4096U, &nv->asq_dma)) ||
        mb_is_err(mb_dma_alloc_coherent(lease, &nv->view, 4096U, &nv->acq_dma)) ||
        mb_is_err(mb_dma_alloc_coherent(lease, &nv->view, 4096U, &nv->iosq_dma)) ||
        mb_is_err(mb_dma_alloc_coherent(lease, &nv->view, 4096U, &nv->iocq_dma)) ||
        mb_is_err(mb_dma_alloc_coherent(lease, &nv->view, NVME_MAX_SLOTS * 4096U, &nv->prp_dma)) ||
        mb_is_err(
            mb_dma_alloc_coherent(lease, &nv->view, NVME_MAX_SLOTS * 4096U, &nv->io_fast_dma)) ||
        mb_is_err(mb_dma_alloc_coherent(lease, &nv->view, 4096U, &id_dma))) {
        mb_lease_end(lease, MB_END_FAILED);
        return MB_ENOMEM;
    }

    /* 3. Program AQA, ASQ, ACQ and enable controller (IOSQES=6, IOCQES=4, EN=1). */
    uint32_t aqa = ((uint32_t)(NVME_ADMIN_QSIZE - 1U)) |
                   (((uint32_t)(NVME_ADMIN_QSIZE - 1U)) << 16);
    mb_live_regs_acquire(&nv->regs);
    mb_reg_write32(&nv->regs, ((mb_reg_rw32_t){ .offset = NVME_REG_AQA }), aqa);
    mb_live_regs_release(&nv->regs);
    nvme_write_reg64(nv, NVME_REG_ASQ, nv->asq_dma.bus_addr.raw);
    nvme_write_reg64(nv, NVME_REG_ACQ, nv->acq_dma.bus_addr.raw);

    uint32_t cc = (6U << 16) | (4U << 20) | 1U;
    mb_live_regs_acquire(&nv->regs);
    mb_reg_write32(&nv->regs, ((mb_reg_rw32_t){ .offset = NVME_REG_CC }), cc);
    bool rdy_set = false;
    for (uint32_t i = 0U; i < 500000U; i++) {
        uint32_t csts = mb_reg_read32(&nv->regs, ((mb_reg_ro32_t){ .offset = NVME_REG_CSTS }));
        if ((csts & 2U) != 0U) {
            break; /* Controller Fatal Status */
        }
        if ((csts & 1U) != 0U) {
            rdy_set = true;
            break;
        }
        mb_platform_cpu_relax();
    }
    mb_live_regs_release(&nv->regs);
    if (!rdy_set) {
        mb_lease_end(lease, MB_END_FAILED);
        return MB_EIO;
    }

    /* 4. Install MSI-X or INTx IRQ handler. */
    if (mb_is_err(mb_pci_setup_irq(&nv->pci, lease, devname, nvme_irq_handler, nv, &nv->is_msix))) {
        mb_lease_end(lease, MB_END_FAILED);
        return MB_EIO;
    }
    if (!nv->is_msix) {
        /* Keep INTx masked during polled Admin setup to avoid level-IRQ storms
         * before Admin CQ head is advanced; unmask once I/O queues are live. */
        mb_live_regs_acquire(&nv->regs);
        mb_reg_write32(&nv->regs, ((mb_reg_rw32_t){ .offset = NVME_REG_INTMS }), 0xffffffffU);
        mb_live_regs_release(&nv->regs);
    }

    /* 5. Identify Controller (CNS=1). */
    nvme_sqe_t id_ctrl = {
        .cdw0 = 0x06U,
        .prp1 = id_dma.bus_addr.raw,
        .cdw10 = 1U,
    };
    if (mb_is_err(nvme_admin_cmd_sync(nv, &id_ctrl))) {
        mb_lease_end(lease, MB_END_FAILED);
        return MB_EIO;
    }
    const uint8_t *id_bytes = (const uint8_t *)id_dma.cpu_va;
    size_t mlen = 40U;
    while (mlen > 0U && (id_bytes[24U + mlen - 1U] == ' ' || id_bytes[24U + mlen - 1U] == 0U)) {
        mlen--;
    }
    if (mlen > sizeof(nv->model) - 1U) {
        mlen = sizeof(nv->model) - 1U;
    }
    memcpy(nv->model, id_bytes + 24U, mlen);
    nv->model[mlen] = '\0';

    /* 6. Identify Namespace 1 (CNS=0, NSID=1). */
    memset(id_dma.cpu_va, 0, 4096U);
    nvme_sqe_t id_ns = {
        .cdw0 = 0x06U,
        .nsid = 1U,
        .prp1 = id_dma.bus_addr.raw,
        .cdw10 = 0U,
    };
    if (mb_is_err(nvme_admin_cmd_sync(nv, &id_ns))) {
        mb_lease_end(lease, MB_END_FAILED);
        return MB_EIO;
    }
    uint64_t nsze = le64_at(id_bytes);
    uint8_t flbas = id_bytes[26] & 0x0fU;
    uint32_t lbaf = le32_at(id_bytes + 128U + (size_t)flbas * 4U);
    uint8_t lbads = (uint8_t)((lbaf >> 16) & 0xffU);
    if (lbads < 9U || lbads > 12U) {
        lbads = 9U;
    }
    nv->sector_size = 1U << lbads;
    nv->media_size = nsze * (uint64_t)nv->sector_size;
    if (nv->media_size == 0ULL) {
        mb_lease_end(lease, MB_END_FAILED);
        return MB_ENOENT;
    }

    /* 7. Create I/O CQ (QID=1) and I/O SQ (QID=1). */
    nvme_sqe_t mk_cq = {
        .cdw0 = 0x05U,
        .prp1 = nv->iocq_dma.bus_addr.raw,
        .cdw10 = 1U | ((uint32_t)(NVME_IO_QSIZE - 1U) << 16),
        .cdw11 = 0x03U, /* PC=1, IEN=1, IV=0 */
    };
    nvme_sqe_t mk_sq = {
        .cdw0 = 0x01U,
        .prp1 = nv->iosq_dma.bus_addr.raw,
        .cdw10 = 1U | ((uint32_t)(NVME_IO_QSIZE - 1U) << 16),
        .cdw11 = (1U << 16) | 1U, /* CQID=1, PC=1 */
    };
    if (mb_is_err(nvme_admin_cmd_sync(nv, &mk_cq)) || mb_is_err(nvme_admin_cmd_sync(nv, &mk_sq))) {
        mb_lease_end(lease, MB_END_FAILED);
        return MB_EIO;
    }
    if (!nv->is_msix) {
        mb_live_regs_acquire(&nv->regs);
        mb_reg_write32(&nv->regs, ((mb_reg_rw32_t){ .offset = NVME_REG_INTMC }), 0xffffffffU);
        mb_live_regs_release(&nv->regs);
    }

    /* 8. Publish block device (nda<unit>) into GEOM. */
    memcpy(nv->bdev.name, devname, sizeof(nv->bdev.name));
    nv->bdev.media_size = nv->media_size;
    nv->bdev.sector_size = nv->sector_size;
    nv->bdev.read_only = false;
    nv->bdev.has_flush = true;
    nv->bdev.lease = lease;
    nv->bdev.ops = &g_nvme_block_ops;
    nv->bdev.priv = nv;

    (void)mb_lease_grant_pub(lease, devname, nvme_pub_revoke, nv, nullptr);
    mb_lease_mark_live(lease);
    g_nvme_units[unit] = nv;
    g_nvme_count++;

    uint32_t vs = 0U;
    mb_live_regs_acquire(&nv->regs);
    vs = mb_reg_read32(&nv->regs, ((mb_reg_ro32_t){ .offset = NVME_REG_VS }));
    mb_live_regs_release(&nv->regs);

    mb_logf("  nvme: %s \"%s\" v%u.%u (%llu MiB, %uB sectors, %s%s)\n", devname,
            nv->model[0] != '\0' ? nv->model : "NVMe", (unsigned int)(vs >> 16),
            (unsigned int)((vs >> 8) & 0xffU), (unsigned long long)(nv->media_size >> 20),
            (unsigned int)nv->sector_size, nv->is_msix ? "MSI-X" : "INTx",
            nv->view.has_iommu ? ", IOMMU" : "");

    mb_block_notify_attach(&nv->bdev);
    return MB_OK;
}

size_t mb_nvme_count(void) {
    size_t n = 0U;
    for (size_t i = 0U; i < NVME_MAX_UNITS; i++) {
        if (g_nvme_units[i] != nullptr) {
            n++;
        }
    }
    return n;
}

const char *MB_NULLABLE mb_nvme_model(size_t unit) {
    if (unit >= NVME_MAX_UNITS || g_nvme_units[unit] == nullptr) {
        return nullptr;
    }
    return g_nvme_units[unit]->model;
}

mb_errno_t mb_nvme_force_unbind(uint32_t unit, uint32_t *MB_NONNULL out_ledger_rem) {
    if (unit >= NVME_MAX_UNITS || g_nvme_units[unit] == nullptr) {
        return MB_ENOENT;
    }
    nvme_ctrl_t *nv = g_nvme_units[unit];
    mb_lease_t *lease = nv->lease;
    mb_lease_end(lease, MB_END_ASKED);
    *out_ledger_rem = mb_lease_ledger_count(lease);
    return MB_OK;
}
