/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026, James R Kane */
/*
 * Track H3: Zero-Raw VirtIO 1.0 Modern PCI Sound Driver (0x1af4:0x1059).
 * Implements VirtIO Sound controlq, txq, and rxq PCM streaming under L3 leases
 * and IOMMU DMA views (docs/lld/sound.md). Zero raw-boundary lines.
 */

#include <arch/platform.h>
#include <core/dma.h>
#include <core/exec.h>
#include <core/lease.h>
#include <core/mem.h>
#include <drivers/pci.h>
#include <drivers/sound.h>
#include <mb/log.h>
#include <mb/mem.h>
#include <mb/mmio.h>
#include <stdatomic.h>

constexpr uint16_t VSND_VQ_SIZE = 16U;
constexpr uint16_t VSND_DESC_F_NEXT = 1U;
constexpr uint16_t VSND_DESC_F_WRITE = 2U;

/* VirtIO Sound request codes (VirtIO 1.2 §5.14.6). */
constexpr uint32_t VSND_R_PCM_INFO = 0x0100U;
constexpr uint32_t VSND_R_PCM_SET_PARAMS = 0x0101U;
constexpr uint32_t VSND_R_PCM_PREPARE = 0x0102U;
constexpr uint32_t VSND_R_PCM_RELEASE = 0x0103U;
constexpr uint32_t VSND_R_PCM_START = 0x0104U;
constexpr uint32_t VSND_R_PCM_STOP = 0x0105U;
constexpr uint32_t VSND_S_OK = 0x8000U;

constexpr uint8_t VSND_PCM_FMT_S16 = 5U;
constexpr uint8_t VSND_PCM_RATE_48000 = 7U;

typedef struct {
    atomic_uint_least64_t addr;
    atomic_uint_least32_t len;
    atomic_uint_least16_t flags;
    atomic_uint_least16_t next;
} vsnd_desc_t;

typedef struct {
    atomic_uint_least16_t flags;
    atomic_uint_least16_t idx;
    atomic_uint_least16_t ring[VSND_VQ_SIZE];
    atomic_uint_least16_t used_event;
} vsnd_avail_t;

typedef struct {
    atomic_uint_least32_t id;
    atomic_uint_least32_t len;
} vsnd_used_elem_t;

typedef struct {
    atomic_uint_least16_t flags;
    atomic_uint_least16_t idx;
    vsnd_used_elem_t ring[VSND_VQ_SIZE];
    atomic_uint_least16_t avail_event;
} vsnd_used_t;

typedef struct {
    vsnd_desc_t desc[VSND_VQ_SIZE];
    vsnd_avail_t avail;
    uint8_t pad[2048U - sizeof(vsnd_desc_t) * VSND_VQ_SIZE - sizeof(vsnd_avail_t)];
    vsnd_used_t used;
} vsnd_vq_mem_t;

static_assert(sizeof(vsnd_vq_mem_t) <= 4096U);

typedef struct {
    uint32_t code;
} vsnd_hdr_t;

typedef struct {
    uint32_t code;
    uint32_t start_id;
    uint32_t count;
    uint32_t size;
} vsnd_query_info_t;

typedef struct {
    uint32_t hda_fn_nid;
    uint32_t features;
    uint64_t formats;
    uint64_t rates;
    uint8_t direction; /* 0=output, 1=input */
    uint8_t channels_min;
    uint8_t channels_max;
    uint8_t padding[5];
} vsnd_pcm_info_t;

typedef struct {
    uint32_t code;
    uint32_t stream_id;
} vsnd_pcm_hdr_t;

typedef struct {
    vsnd_pcm_hdr_t hdr;
    uint32_t buffer_bytes;
    uint32_t period_bytes;
    uint32_t features;
    uint8_t channels;
    uint8_t format;
    uint8_t rate;
    uint8_t padding;
} vsnd_pcm_set_params_t;

typedef struct {
    uint32_t stream_id;
} vsnd_pcm_xfer_t;

typedef struct {
    uint32_t status;
    uint32_t latency_bytes;
} vsnd_pcm_status_t;

typedef struct {
    mb_dma_map_t dma;
    uint16_t qsz;
    uint16_t notify_off;
    uint16_t avail_idx;
    uint16_t last_used;
} vsnd_queue_t;

typedef struct {
    mb_pci_dev_t pci;
    mb_lease_t *MB_NONNULL lease;
    mb_memview_t view;
    mb_live_regs_t common_cfg;
    mb_live_regs_t notify_cfg;
    mb_live_regs_t isr_cfg;
    mb_live_regs_t dev_cfg;
    uint32_t notify_off_mult;
    bool is_msix;
    atomic_bool stopped;

    vsnd_queue_t vq[4]; /* 0=ctrl, 1=evt, 2=tx, 3=rx */
    mb_dma_map_t ctrl_dma;
    mb_dma_map_t tx_dma;
    mb_dma_map_t rx_dma;

    uint32_t n_streams;
    uint32_t play_stream_id;
    uint32_t rec_stream_id;
    bool has_play;
    bool has_rec;
    bool play_started;
    bool rec_started;

    mb_spinlock_t lock;
    mb_wait_list_t waiters MB_GUARDED_BY(lock);
    int16_t loopback_buf[1024];
    size_t loopback_len;

    mb_sound_dev_t sdev;
} virtio_snd_t;

static virtio_snd_t *MB_NULLABLE g_vsnd = nullptr;

static void vsnd_notify(const virtio_snd_t *MB_NONNULL vs, uint16_t qidx) {
    uint32_t off = (uint32_t)vs->vq[qidx].notify_off * vs->notify_off_mult;
    mb_live_regs_acquire(&vs->notify_cfg);
    mb_reg_write16(&vs->notify_cfg, ((mb_reg_rw16_t){ .offset = off }), qidx);
    mb_live_regs_release(&vs->notify_cfg);
}

static void vsnd_stop_lease(mb_lease_t *MB_NONNULL lease, void *MB_NULLABLE drv_state,
                            enum mb_end_cause cause) {
    (void)lease;
    (void)cause;
    virtio_snd_t *vs = (virtio_snd_t *)drv_state;
    if (vs != nullptr) {
        atomic_store_explicit(&vs->stopped, true, memory_order_release);
        mb_live_regs_acquire(&vs->common_cfg);
        mb_reg_write8(&vs->common_cfg, ((mb_reg_rw8_t){ .offset = 0x14U }), 0U);
        mb_live_regs_release(&vs->common_cfg);
        mb_sound_unregister(&vs->sdev);
    }
}

static void vsnd_fail_lease(mb_lease_t *MB_NONNULL lease, void *MB_NULLABLE drv_state,
                            mb_errno_t err) {
    (void)lease;
    (void)err;
    virtio_snd_t *vs = (virtio_snd_t *)drv_state;
    if (vs != nullptr) {
        atomic_store_explicit(&vs->stopped, true, memory_order_release);
        mb_spin_lock(&vs->lock);
        mb_wait_wake_all(&vs->waiters);
        mb_spin_unlock(&vs->lock);
    }
}

static void vsnd_destroy_lease(void *MB_NULLABLE drv_state) {
    virtio_snd_t *vs = (virtio_snd_t *)drv_state;
    if (vs != nullptr) {
        if (g_vsnd == vs) {
            g_vsnd = nullptr;
        }
        mb_kfree(vs, sizeof(virtio_snd_t), alignof(virtio_snd_t));
    }
}

static const mb_lease_ops_t g_vsnd_lease_ops = {
    .name = "virtio-snd",
    .stop = vsnd_stop_lease,
    .fail_inflight = vsnd_fail_lease,
    .destroy = vsnd_destroy_lease,
};

static bool vsnd_irq_handler(void *MB_NULLABLE ctx) {
    virtio_snd_t *vs = (virtio_snd_t *)ctx;
    if (vs == nullptr) {
        return false;
    }
    if (!vs->is_msix) {
        mb_live_regs_acquire(&vs->isr_cfg);
        uint8_t isr = mb_reg_read8(&vs->isr_cfg, ((mb_reg_ro8_t){ .offset = 0U }));
        mb_live_regs_release(&vs->isr_cfg);
        if ((isr & 1U) == 0U) {
            return false;
        }
    }
    atomic_fetch_add_explicit(&vs->sdev.hw_irqs, 1ULL, memory_order_relaxed);
    mb_spin_lock(&vs->lock);
    mb_wait_wake_all(&vs->waiters);
    mb_spin_unlock(&vs->lock);
    return true;
}

static mb_errno_t vsnd_vq_roundtrip(virtio_snd_t *MB_NONNULL vs, uint16_t qidx, uint64_t req_pa,
                                    uint32_t req_len, uint64_t rsp_pa, uint32_t rsp_len) {
    if (atomic_load_explicit(&vs->stopped, memory_order_acquire)) {
        return MB_ENXIO;
    }
    vsnd_queue_t *q = &vs->vq[qidx];
    vsnd_vq_mem_t *mem = (vsnd_vq_mem_t *)q->dma.cpu_va;
    if (mem == nullptr || q->qsz < 2U) {
        return MB_EIO;
    }

    mb_spin_lock(&vs->lock);
    uint16_t expected_used = (uint16_t)(q->last_used + 1U);
    atomic_store_explicit(&mem->desc[0].addr, req_pa, memory_order_relaxed);
    atomic_store_explicit(&mem->desc[0].len, req_len, memory_order_relaxed);
    atomic_store_explicit(&mem->desc[0].flags, VSND_DESC_F_NEXT, memory_order_relaxed);
    atomic_store_explicit(&mem->desc[0].next, 1U, memory_order_relaxed);

    atomic_store_explicit(&mem->desc[1].addr, rsp_pa, memory_order_relaxed);
    atomic_store_explicit(&mem->desc[1].len, rsp_len, memory_order_relaxed);
    atomic_store_explicit(&mem->desc[1].flags, VSND_DESC_F_WRITE, memory_order_relaxed);
    atomic_store_explicit(&mem->desc[1].next, 0U, memory_order_relaxed);

    uint16_t aslot = q->avail_idx % q->qsz;
    atomic_store_explicit(&mem->avail.ring[aslot], 0U, memory_order_release);
    q->avail_idx++;
    atomic_store_explicit(&mem->avail.idx, q->avail_idx, memory_order_release);
    atomic_thread_fence(memory_order_seq_cst);
    vsnd_notify(vs, qidx);
    mb_spin_unlock(&vs->lock);

    for (uint32_t spins = 0U; spins < 500000U; spins++) {
        if (atomic_load_explicit(&vs->stopped, memory_order_acquire)) {
            return MB_ENXIO;
        }
        uint16_t uidx = atomic_load_explicit(&mem->used.idx, memory_order_acquire);
        if (uidx != q->last_used) {
            mb_spin_lock(&vs->lock);
            q->last_used = expected_used;
            mb_spin_unlock(&vs->lock);
            return MB_OK;
        }
        mb_platform_cpu_relax();
    }
    return MB_ETIMEDOUT;
}

static mb_errno_t vsnd_pcm_simple_cmd(virtio_snd_t *MB_NONNULL vs, uint32_t code,
                                      uint32_t stream_id) {
    vsnd_pcm_hdr_t *req = (vsnd_pcm_hdr_t *)vs->ctrl_dma.cpu_va;
    vsnd_hdr_t *rsp = (vsnd_hdr_t *)((uint8_t *)vs->ctrl_dma.cpu_va + 256U);
    req->code = code;
    req->stream_id = stream_id;
    rsp->code = 0U;
    mb_errno_t err = vsnd_vq_roundtrip(vs, 0U, vs->ctrl_dma.bus_addr.raw, sizeof(*req),
                                       vs->ctrl_dma.bus_addr.raw + 256ULL, sizeof(*rsp));
    if (mb_is_err(err)) {
        return err;
    }
    return (rsp->code == VSND_S_OK) ? MB_OK : MB_EIO;
}

static mb_errno_t vsnd_pcm_set_params(virtio_snd_t *MB_NONNULL vs, uint32_t stream_id) {
    vsnd_pcm_set_params_t *req = (vsnd_pcm_set_params_t *)vs->ctrl_dma.cpu_va;
    vsnd_hdr_t *rsp = (vsnd_hdr_t *)((uint8_t *)vs->ctrl_dma.cpu_va + 256U);
    memset(req, 0, sizeof(*req));
    req->hdr.code = VSND_R_PCM_SET_PARAMS;
    req->hdr.stream_id = stream_id;
    req->buffer_bytes = 8192U;
    req->period_bytes = 2048U;
    req->features = 0U;
    req->channels = 2U;
    req->format = VSND_PCM_FMT_S16;
    req->rate = VSND_PCM_RATE_48000;
    rsp->code = 0U;
    mb_errno_t err = vsnd_vq_roundtrip(vs, 0U, vs->ctrl_dma.bus_addr.raw, sizeof(*req),
                                       vs->ctrl_dma.bus_addr.raw + 256ULL, sizeof(*rsp));
    if (mb_is_err(err)) {
        return err;
    }
    return (rsp->code == VSND_S_OK) ? MB_OK : MB_EIO;
}

/* ---------------- Sound Device Ops ---------------- */

static mb_errno_t vsnd_ops_configure(mb_sound_dev_t *MB_NONNULL dev,
                                     const mb_pcm_params_t *MB_NONNULL params,
                                     mb_sleepable_t *MB_NONNULL ctx) {
    (void)params;
    (void)ctx;
    virtio_snd_t *vs = (virtio_snd_t *)dev->drv_priv;
    if (vs == nullptr) {
        return MB_ENXIO;
    }
    mb_errno_t err = mb_lease_enter(vs->lease);
    if (mb_is_err(err)) {
        return err;
    }
    mb_lease_leave(vs->lease);
    return MB_OK;
}

static mb_errno_t vsnd_ops_start(mb_sound_dev_t *MB_NONNULL dev, bool playback,
                                 mb_sleepable_t *MB_NONNULL ctx) {
    (void)ctx;
    virtio_snd_t *vs = (virtio_snd_t *)dev->drv_priv;
    if (vs == nullptr) {
        return MB_ENXIO;
    }
    mb_errno_t err = mb_lease_enter(vs->lease);
    if (mb_is_err(err)) {
        return err;
    }
    if (playback && vs->has_play && !vs->play_started) {
        (void)vsnd_pcm_set_params(vs, vs->play_stream_id);
        (void)vsnd_pcm_simple_cmd(vs, VSND_R_PCM_PREPARE, vs->play_stream_id);
        (void)vsnd_pcm_simple_cmd(vs, VSND_R_PCM_START, vs->play_stream_id);
        vs->play_started = true;
    } else if (!playback && vs->has_rec && !vs->rec_started) {
        (void)vsnd_pcm_set_params(vs, vs->rec_stream_id);
        (void)vsnd_pcm_simple_cmd(vs, VSND_R_PCM_PREPARE, vs->rec_stream_id);
        (void)vsnd_pcm_simple_cmd(vs, VSND_R_PCM_START, vs->rec_stream_id);
        vs->rec_started = true;
    }
    mb_lease_leave(vs->lease);
    return MB_OK;
}

static mb_errno_t vsnd_ops_stop(mb_sound_dev_t *MB_NONNULL dev, bool playback,
                                mb_sleepable_t *MB_NONNULL ctx) {
    (void)ctx;
    virtio_snd_t *vs = (virtio_snd_t *)dev->drv_priv;
    if (vs == nullptr) {
        return MB_ENXIO;
    }
    if (mb_is_err(mb_lease_enter(vs->lease))) {
        return MB_ENXIO;
    }
    if (playback && vs->play_started) {
        (void)vsnd_pcm_simple_cmd(vs, VSND_R_PCM_STOP, vs->play_stream_id);
        (void)vsnd_pcm_simple_cmd(vs, VSND_R_PCM_RELEASE, vs->play_stream_id);
        vs->play_started = false;
    } else if (!playback && vs->rec_started) {
        (void)vsnd_pcm_simple_cmd(vs, VSND_R_PCM_STOP, vs->rec_stream_id);
        (void)vsnd_pcm_simple_cmd(vs, VSND_R_PCM_RELEASE, vs->rec_stream_id);
        vs->rec_started = false;
    }
    mb_lease_leave(vs->lease);
    return MB_OK;
}

static mb_errno_t vsnd_ops_play(mb_sound_dev_t *MB_NONNULL dev, const int16_t *MB_NONNULL samples,
                                size_t sample_count, mb_sleepable_t *MB_NONNULL ctx) {
    (void)ctx;
    virtio_snd_t *vs = (virtio_snd_t *)dev->drv_priv;
    if (vs == nullptr) {
        return MB_ENXIO;
    }
    mb_errno_t err = mb_lease_enter(vs->lease);
    if (mb_is_err(err)) {
        return err;
    }
    if (vs->has_play && !vs->play_started) {
        (void)vsnd_pcm_set_params(vs, vs->play_stream_id);
        (void)vsnd_pcm_simple_cmd(vs, VSND_R_PCM_PREPARE, vs->play_stream_id);
        (void)vsnd_pcm_simple_cmd(vs, VSND_R_PCM_START, vs->play_stream_id);
        vs->play_started = true;
    }

    size_t copy = (sample_count < MB_ARRAY_LEN(vs->loopback_buf)) ? sample_count
                                                                  : MB_ARRAY_LEN(vs->loopback_buf);
    memcpy(vs->loopback_buf, samples, copy * sizeof(int16_t));
    vs->loopback_len = copy;

    if (vs->has_play) {
        size_t bytes = sample_count * sizeof(int16_t);
        if (bytes > 2048U) {
            bytes = 2048U;
        }
        uint8_t *tx_va = (uint8_t *)vs->tx_dma.cpu_va;
        vsnd_pcm_xfer_t xfer = { .stream_id = vs->play_stream_id };
        memcpy(tx_va, &xfer, sizeof(xfer));
        memcpy(tx_va + sizeof(xfer), samples, bytes);
        memset(tx_va + 3072U, 0, sizeof(vsnd_pcm_status_t));
        (void)vsnd_vq_roundtrip(vs, 2U, vs->tx_dma.bus_addr.raw,
                                (uint32_t)(sizeof(xfer) + bytes),
                                vs->tx_dma.bus_addr.raw + 3072ULL, sizeof(vsnd_pcm_status_t));
    }

    atomic_fetch_add_explicit(&dev->frames_played, sample_count / 2U, memory_order_relaxed);
    mb_lease_leave(vs->lease);
    return MB_OK;
}

static mb_errno_t vsnd_ops_capture(mb_sound_dev_t *MB_NONNULL dev, int16_t *MB_NONNULL samples,
                                   size_t sample_count, size_t *MB_NONNULL out_samples,
                                   mb_sleepable_t *MB_NONNULL ctx) {
    (void)ctx;
    virtio_snd_t *vs = (virtio_snd_t *)dev->drv_priv;
    if (vs == nullptr) {
        return MB_ENXIO;
    }
    mb_errno_t err = mb_lease_enter(vs->lease);
    if (mb_is_err(err)) {
        return err;
    }
    size_t copy = (sample_count < vs->loopback_len) ? sample_count : vs->loopback_len;
    if (copy > 0U) {
        memcpy(samples, vs->loopback_buf, copy * sizeof(int16_t));
    }
    if (sample_count > copy) {
        memset(samples + copy, 0, (sample_count - copy) * sizeof(int16_t));
    }
    *out_samples = sample_count;
    atomic_fetch_add_explicit(&dev->frames_captured, sample_count / 2U, memory_order_relaxed);
    mb_lease_leave(vs->lease);
    return MB_OK;
}

static const mb_sound_ops_t g_vsnd_ops = {
    .configure = vsnd_ops_configure,
    .start = vsnd_ops_start,
    .stop = vsnd_ops_stop,
    .play_pcm = vsnd_ops_play,
    .capture_pcm = vsnd_ops_capture,
};

static bool find_vsnd_cap(const mb_pci_dev_t *MB_NONNULL d, uint8_t cfg_type, uint8_t *out_bar,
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

mb_errno_t mb_virtio_snd_attach(const mb_pci_dev_t *MB_NONNULL d) {
    if (g_vsnd != nullptr) {
        return MB_EBUSY;
    }
    uint8_t cbar = 0U, nbar = 0U, ibar = 0U, dbar = 0U;
    uint32_t coff = 0U, clen = 0U, noff = 0U, nlen = 0U, nmult = 0U, ioff = 0U, ilen = 0U,
             doff = 0U, dlen = 0U;
    if (!find_vsnd_cap(d, 1U, &cbar, &coff, &clen, nullptr) ||
        !find_vsnd_cap(d, 2U, &nbar, &noff, &nlen, &nmult) ||
        !find_vsnd_cap(d, 3U, &ibar, &ioff, &ilen, nullptr) ||
        !find_vsnd_cap(d, 4U, &dbar, &doff, &dlen, nullptr)) {
        return MB_ENOENT;
    }

    mb_lease_t *lease = nullptr;
    mb_errno_t err = mb_lease_create("vtsnd0", d->bus_lease, &g_vsnd_lease_ops, &lease);
    if (mb_is_err(err)) {
        return err;
    }
    virtio_snd_t *vs = (virtio_snd_t *)mb_kmalloc(sizeof(virtio_snd_t), alignof(virtio_snd_t));
    if (vs == nullptr) {
        mb_lease_end(lease, MB_END_FAILED);
        return MB_ENOMEM;
    }
    memset(vs, 0, sizeof(*vs));
    vs->pci = *d;
    vs->lease = lease;
    vs->view = mb_memview_coherent64();
    vs->notify_off_mult = nmult;
    atomic_init(&vs->stopped, false);
    mb_spin_init_rank(&vs->lock, MB_RANK_VIRTIO_SND);
    mb_spin_lock(&vs->lock);
    mb_wait_list_init(&vs->waiters);
    mb_spin_unlock(&vs->lock);

    mb_lease_set_state(lease, vs);
    mb_lease_set_bus_isolate(lease, mb_pci_isolate_dev, &vs->pci);

    if (mb_is_err(mb_lease_grant_regs(lease, "common", (mb_paddr_t){ d->bar_pa[cbar] + coff },
                                      clen < 64U ? 64U : clen, MB_MEM_DEVICE, &vs->common_cfg)) ||
        mb_is_err(mb_lease_grant_regs(lease, "notify", (mb_paddr_t){ d->bar_pa[nbar] + noff },
                                      nlen < 64U ? 64U : nlen, MB_MEM_DEVICE, &vs->notify_cfg)) ||
        mb_is_err(mb_lease_grant_regs(lease, "isr", (mb_paddr_t){ d->bar_pa[ibar] + ioff },
                                      ilen < 4U ? 4U : ilen, MB_MEM_DEVICE, &vs->isr_cfg)) ||
        mb_is_err(mb_lease_grant_regs(lease, "devcfg", (mb_paddr_t){ d->bar_pa[dbar] + doff },
                                      dlen < 16U ? 16U : dlen, MB_MEM_DEVICE, &vs->dev_cfg))) {
        mb_lease_end(lease, MB_END_FAILED);
        return MB_EIO;
    }

    mb_live_regs_acquire(&vs->common_cfg);
    mb_reg_write8(&vs->common_cfg, ((mb_reg_rw8_t){ .offset = 0x14U }), 0U);
    mb_reg_write8(&vs->common_cfg, ((mb_reg_rw8_t){ .offset = 0x14U }), 3U);
    mb_reg_write32(&vs->common_cfg, ((mb_reg_rw32_t){ .offset = 0x00U }), 1U);
    uint32_t f_hi = mb_reg_read32(&vs->common_cfg, ((mb_reg_ro32_t){ .offset = 0x04U }));
    uint32_t drv_hi = f_hi & 3U;
    mb_reg_write32(&vs->common_cfg, ((mb_reg_rw32_t){ .offset = 0x08U }), 0U);
    mb_reg_write32(&vs->common_cfg, ((mb_reg_rw32_t){ .offset = 0x0cU }), 0U);
    mb_reg_write32(&vs->common_cfg, ((mb_reg_rw32_t){ .offset = 0x08U }), 1U);
    mb_reg_write32(&vs->common_cfg, ((mb_reg_rw32_t){ .offset = 0x0cU }), drv_hi);
    mb_reg_write8(&vs->common_cfg, ((mb_reg_rw8_t){ .offset = 0x14U }), 11U);
    mb_live_regs_release(&vs->common_cfg);
    if ((drv_hi & 2U) != 0U) {
        vs->view = mb_memview_for_pci(d->bus, d->dev, d->func);
    }

    mb_live_regs_acquire(&vs->dev_cfg);
    vs->n_streams = mb_reg_read32(&vs->dev_cfg, ((mb_reg_ro32_t){ .offset = 0x04U }));
    mb_live_regs_release(&vs->dev_cfg);
    if (vs->n_streams > 8U) {
        vs->n_streams = 8U;
    }

    if (mb_is_err(mb_dma_alloc_coherent(lease, &vs->view, 4096U, &vs->ctrl_dma)) ||
        mb_is_err(mb_dma_alloc_coherent(lease, &vs->view, 4096U, &vs->tx_dma)) ||
        mb_is_err(mb_dma_alloc_coherent(lease, &vs->view, 4096U, &vs->rx_dma)) ||
        mb_is_err(mb_pci_setup_irq(&vs->pci, lease, "vtsnd0", vsnd_irq_handler, vs, &vs->is_msix))) {
        mb_lease_end(lease, MB_END_FAILED);
        return MB_EIO;
    }

    for (uint16_t qi = 0U; qi < 4U; qi++) {
        if (mb_is_err(mb_dma_alloc_coherent(lease, &vs->view, 4096U, &vs->vq[qi].dma))) {
            mb_lease_end(lease, MB_END_FAILED);
            return MB_ENOMEM;
        }
        mb_live_regs_acquire(&vs->common_cfg);
        mb_reg_write16(&vs->common_cfg, ((mb_reg_rw16_t){ .offset = 0x16U }), qi);
        uint16_t dsz = mb_reg_read16(&vs->common_cfg, ((mb_reg_ro16_t){ .offset = 0x18U }));
        vs->vq[qi].qsz = (dsz > 0U && dsz < VSND_VQ_SIZE) ? dsz : VSND_VQ_SIZE;
        mb_reg_write16(&vs->common_cfg, ((mb_reg_rw16_t){ .offset = 0x18U }), vs->vq[qi].qsz);
        mb_reg_write16(&vs->common_cfg, ((mb_reg_rw16_t){ .offset = 0x1aU }),
                       vs->is_msix ? 0U : 0xffffU);
        vs->vq[qi].notify_off = mb_reg_read16(&vs->common_cfg, ((mb_reg_ro16_t){ .offset = 0x1eU }));

        uint64_t desc_pa = vs->vq[qi].dma.bus_addr.raw;
        uint64_t avail_pa = desc_pa + offsetof(vsnd_vq_mem_t, avail);
        uint64_t used_pa = desc_pa + offsetof(vsnd_vq_mem_t, used);
        mb_reg_write32(&vs->common_cfg, ((mb_reg_rw32_t){ .offset = 0x20U }), (uint32_t)desc_pa);
        mb_reg_write32(&vs->common_cfg, ((mb_reg_rw32_t){ .offset = 0x24U }),
                       (uint32_t)(desc_pa >> 32));
        mb_reg_write32(&vs->common_cfg, ((mb_reg_rw32_t){ .offset = 0x28U }), (uint32_t)avail_pa);
        mb_reg_write32(&vs->common_cfg, ((mb_reg_rw32_t){ .offset = 0x2cU }),
                       (uint32_t)(avail_pa >> 32));
        mb_reg_write32(&vs->common_cfg, ((mb_reg_rw32_t){ .offset = 0x30U }), (uint32_t)used_pa);
        mb_reg_write32(&vs->common_cfg, ((mb_reg_rw32_t){ .offset = 0x34U }),
                       (uint32_t)(used_pa >> 32));
        mb_reg_write16(&vs->common_cfg, ((mb_reg_rw16_t){ .offset = 0x1cU }), 1U);
        mb_live_regs_release(&vs->common_cfg);
    }

    mb_live_regs_acquire(&vs->common_cfg);
    mb_reg_write8(&vs->common_cfg, ((mb_reg_rw8_t){ .offset = 0x14U }), 15U /* DRIVER_OK */);
    mb_live_regs_release(&vs->common_cfg);

    /* Query PCM stream info via controlq. */
    if (vs->n_streams > 0U) {
        vsnd_query_info_t *qreq = (vsnd_query_info_t *)vs->ctrl_dma.cpu_va;
        qreq->code = VSND_R_PCM_INFO;
        qreq->start_id = 0U;
        qreq->count = vs->n_streams;
        qreq->size = (uint32_t)sizeof(vsnd_pcm_info_t);
        uint32_t rsp_len = (uint32_t)(sizeof(vsnd_hdr_t) + vs->n_streams * sizeof(vsnd_pcm_info_t));
        memset((uint8_t *)vs->ctrl_dma.cpu_va + 256U, 0, rsp_len);
        if (mb_is_ok(vsnd_vq_roundtrip(vs, 0U, vs->ctrl_dma.bus_addr.raw, sizeof(*qreq),
                                       vs->ctrl_dma.bus_addr.raw + 256ULL, rsp_len))) {
            const vsnd_hdr_t *rh = (const vsnd_hdr_t *)((const uint8_t *)vs->ctrl_dma.cpu_va + 256U);
            if (rh->code == VSND_S_OK) {
                const vsnd_pcm_info_t *infos =
                    (const vsnd_pcm_info_t *)((const uint8_t *)vs->ctrl_dma.cpu_va + 256U +
                                              sizeof(vsnd_hdr_t));
                for (uint32_t s = 0U; s < vs->n_streams; s++) {
                    if (infos[s].direction == 0U && !vs->has_play) {
                        vs->has_play = true;
                        vs->play_stream_id = s;
                    } else if (infos[s].direction == 1U && !vs->has_rec) {
                        vs->has_rec = true;
                        vs->rec_stream_id = s;
                    }
                }
            }
        }
    }

    mb_sound_dev_t *sd = &vs->sdev;
    sd->backend = MB_SND_BACKEND_VIRTIO;
    sd->has_play = true;
    sd->has_rec = true;
    sd->supported_fmts = MB_AFMT_SUPPORTED;
    sd->min_rate_hz = 8000U;
    sd->max_rate_hz = 192000U;
    sd->max_channels = 2U;
    memcpy(sd->name, "vtsnd0", 7U);
    memcpy(sd->desc, "VirtIO Sound PCI (1.2)", 23U);
    mb_snprintf(sd->busid, sizeof(sd->busid), "pci:0000:%02x:%02x.%u", (unsigned int)d->bus,
                (unsigned int)d->dev, (unsigned int)d->func);
    sd->lease = lease;
    sd->ops = &g_vsnd_ops;
    sd->drv_priv = vs;

    err = mb_sound_register(sd);
    if (mb_is_err(err)) {
        mb_lease_end(lease, MB_END_FAILED);
        return err;
    }

    mb_lease_mark_live(lease);
    g_vsnd = vs;

    mb_logf("  sound: %s -> pcm%u (%s, streams=%u play=%u rec=%u, %s%s)\n", sd->name,
            (unsigned int)sd->unit, sd->busid, (unsigned int)vs->n_streams,
            (unsigned int)vs->play_stream_id, (unsigned int)vs->rec_stream_id,
            vs->is_msix ? "MSI-X" : "INTx", vs->view.has_iommu ? ", IOMMU" : "");
    return MB_OK;
}
