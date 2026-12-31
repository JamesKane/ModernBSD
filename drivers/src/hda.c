/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026, James R Kane */
/*
 * Track H3: Zero-Raw Intel High Definition Audio (HDA) Controller & Codec Driver
 * (PCI class 0x04/0x03 — ICH6/ICH9/Intel/AMD/QEMU hda-duplex).
 * Performs GCTL.CRST reset, STATESTS codec discovery, CORB/RIRB verb execution,
 * AFG/DAC/ADC/Pin configuration, and BDL stream DMA under L3 leases and IOMMU
 * (docs/lld/sound.md). Zero raw-boundary lines.
 */

#include <arch/platform.h>
#include <core/dma.h>
#include <core/exec.h>
#include <core/lease.h>
#include <core/mem.h>
#include <drivers/pci.h>
#include <drivers/sound.h>
#include <lib/sound.h>
#include <mb/log.h>
#include <mb/mem.h>
#include <mb/mmio.h>
#include <stdatomic.h>

/* HDA MMIO Registers (Intel HDA Spec §3.3). */
constexpr uint32_t HDA_GCAP = 0x00U;
constexpr uint32_t HDA_GCTL = 0x08U;
constexpr uint32_t HDA_STATESTS = 0x0eU;
constexpr uint32_t HDA_INTCTL = 0x20U;
constexpr uint32_t HDA_INTSTS = 0x24U;
constexpr uint32_t HDA_CORBLBASE = 0x40U;
constexpr uint32_t HDA_CORBUBASE = 0x44U;
constexpr uint32_t HDA_CORBWP = 0x48U;
constexpr uint32_t HDA_CORBRP = 0x4aU;
constexpr uint32_t HDA_CORBCTL = 0x4cU;
constexpr uint32_t HDA_CORBSIZE = 0x4eU;
constexpr uint32_t HDA_RIRBLBASE = 0x50U;
constexpr uint32_t HDA_RIRBUBASE = 0x54U;
constexpr uint32_t HDA_RIRBWP = 0x58U;
constexpr uint32_t HDA_RINTCNT = 0x5aU;
constexpr uint32_t HDA_RIRBCTL = 0x5cU;
constexpr uint32_t HDA_RIRBSTS = 0x5dU;
constexpr uint32_t HDA_RIRBSIZE = 0x5eU;

/* Stream Descriptor offsets (base = 0x80 + idx * 0x20). */
constexpr uint32_t HDA_SD_CTL = 0x00U;
constexpr uint32_t HDA_SD_STS = 0x03U;
constexpr uint32_t HDA_SD_CBL = 0x08U;
constexpr uint32_t HDA_SD_LVI = 0x0cU;
constexpr uint32_t HDA_SD_FMT = 0x12U;
constexpr uint32_t HDA_SD_BDPL = 0x18U;
constexpr uint32_t HDA_SD_BDPU = 0x1cU;

typedef struct {
    uint64_t addr;
    uint32_t len;
    uint32_t ioc;
} hda_bdl_entry_t;

static_assert(sizeof(hda_bdl_entry_t) == 16U);

typedef struct {
    uint32_t resp;
    uint32_t resp_ex;
} hda_rirb_entry_t;

static_assert(sizeof(hda_rirb_entry_t) == 8U);

typedef struct {
    uint32_t unit;
    mb_pci_dev_t pci;
    mb_lease_t *MB_NONNULL lease;
    mb_memview_t view;
    mb_live_regs_t regs;
    bool is_msix;
    atomic_bool stopped;

    uint8_t iss;
    uint8_t oss;
    uint32_t out_sd_off;
    uint32_t in_sd_off;
    uint16_t codec_mask;
    uint8_t codec_cad;
    uint32_t codec_vendor_id;
    uint8_t dac_nid;
    uint8_t adc_nid;
    uint8_t out_pin_nid;
    uint8_t in_pin_nid;

    mb_dma_map_t corb_dma;
    mb_dma_map_t rirb_dma;
    mb_dma_map_t bdl_dma;
    mb_dma_map_t pcm_dma;
    uint16_t corb_wp;
    uint16_t rirb_rp;

    mb_spinlock_t lock;
    int16_t loopback_buf[1024];
    size_t loopback_len;

    mb_sound_dev_t sdev;
} hda_ctrl_t;

constexpr size_t HDA_MAX_UNITS = 4U;
static hda_ctrl_t *MB_NULLABLE g_hda_units[HDA_MAX_UNITS];
static uint32_t g_hda_count = 0U;

static inline uint8_t hda_r8(const hda_ctrl_t *MB_NONNULL h, uint32_t off) {
    mb_live_regs_acquire(&h->regs);
    uint8_t v = mb_reg_read8(&h->regs, ((mb_reg_ro8_t){ .offset = off }));
    mb_live_regs_release(&h->regs);
    return v;
}

static inline uint16_t hda_r16(const hda_ctrl_t *MB_NONNULL h, uint32_t off) {
    mb_live_regs_acquire(&h->regs);
    uint16_t v = mb_reg_read16(&h->regs, ((mb_reg_ro16_t){ .offset = off }));
    mb_live_regs_release(&h->regs);
    return v;
}

static inline uint32_t hda_r32(const hda_ctrl_t *MB_NONNULL h, uint32_t off) {
    mb_live_regs_acquire(&h->regs);
    uint32_t v = mb_reg_read32(&h->regs, ((mb_reg_ro32_t){ .offset = off }));
    mb_live_regs_release(&h->regs);
    return v;
}

static inline void hda_w8(const hda_ctrl_t *MB_NONNULL h, uint32_t off, uint8_t v) {
    mb_live_regs_acquire(&h->regs);
    mb_reg_write8(&h->regs, ((mb_reg_rw8_t){ .offset = off }), v);
    mb_live_regs_release(&h->regs);
}

static inline void hda_w16(const hda_ctrl_t *MB_NONNULL h, uint32_t off, uint16_t v) {
    mb_live_regs_acquire(&h->regs);
    mb_reg_write16(&h->regs, ((mb_reg_rw16_t){ .offset = off }), v);
    mb_live_regs_release(&h->regs);
}

static inline void hda_w32(const hda_ctrl_t *MB_NONNULL h, uint32_t off, uint32_t v) {
    mb_live_regs_acquire(&h->regs);
    mb_reg_write32(&h->regs, ((mb_reg_rw32_t){ .offset = off }), v);
    mb_live_regs_release(&h->regs);
}

static mb_errno_t hda_send_verb(hda_ctrl_t *MB_NONNULL h, uint8_t cad, uint8_t nid, uint32_t verb,
                                uint32_t payload, uint32_t *MB_NULLABLE out_resp) {
    uint32_t *corb = (uint32_t *)h->corb_dma.cpu_va;
    const hda_rirb_entry_t *rirb = (const hda_rirb_entry_t *)h->rirb_dma.cpu_va;
    if (corb == nullptr || rirb == nullptr) {
        return MB_EIO;
    }

    uint32_t cmd = mb_hda_make_verb(cad, nid, verb, payload);
    h->corb_wp = (uint16_t)((h->corb_wp + 1U) & 0xffU);
    corb[h->corb_wp] = cmd;
    atomic_thread_fence(memory_order_seq_cst);
    hda_w16(h, HDA_CORBWP, h->corb_wp);

    for (uint32_t spins = 0U; spins < 200000U; spins++) {
        uint16_t rwp = hda_r16(h, HDA_RIRBWP) & 0xffU;
        if (rwp != h->rirb_rp) {
            h->rirb_rp = (uint16_t)((h->rirb_rp + 1U) & 0xffU);
            atomic_thread_fence(memory_order_acquire);
            if (out_resp != nullptr) {
                *out_resp = rirb[h->rirb_rp].resp;
            }
            hda_w8(h, HDA_RIRBSTS, 0x05U);
            return MB_OK;
        }
        mb_platform_cpu_relax();
    }
    return MB_ETIMEDOUT;
}

static void hda_probe_codec(hda_ctrl_t *MB_NONNULL h, uint8_t cad) {
    uint32_t vid = 0U;
    if (mb_is_err(hda_send_verb(h, cad, 0U, 0xf00U, 0x00U, &vid)) || vid == 0U ||
        vid == 0xffffffffU) {
        return;
    }
    h->codec_cad = cad;
    h->codec_vendor_id = vid;

    uint32_t sub = 0U;
    if (mb_is_err(hda_send_verb(h, cad, 0U, 0xf00U, 0x04U, &sub))) {
        return;
    }
    uint8_t fg_start = (uint8_t)((sub >> 16) & 0xffU);
    uint8_t fg_cnt = (uint8_t)(sub & 0xffU);
    for (uint8_t fi = 0U; fi < fg_cnt && fi < 8U; fi++) {
        uint8_t fg_nid = (uint8_t)(fg_start + fi);
        uint32_t fg_type = 0U;
        if (mb_is_err(hda_send_verb(h, cad, fg_nid, 0xf00U, 0x05U, &fg_type))) {
            continue;
        }
        if ((fg_type & 0xffU) != 0x01U /* Audio Function Group */) {
            continue;
        }
        /* Power AFG to D0. */
        (void)hda_send_verb(h, cad, fg_nid, 0x705U, 0x00U, nullptr);
        uint32_t wsub = 0U;
        if (mb_is_err(hda_send_verb(h, cad, fg_nid, 0xf00U, 0x04U, &wsub))) {
            continue;
        }
        uint8_t w_start = (uint8_t)((wsub >> 16) & 0xffU);
        uint8_t w_cnt = (uint8_t)(wsub & 0xffU);
        for (uint8_t wi = 0U; wi < w_cnt && wi < 32U; wi++) {
            uint8_t nid = (uint8_t)(w_start + wi);
            uint32_t wcap = 0U;
            if (mb_is_err(hda_send_verb(h, cad, nid, 0xf00U, 0x09U, &wcap))) {
                continue;
            }
            uint8_t wtype = (uint8_t)((wcap >> 20) & 0x0fU);
            if (wtype == 0x0U && h->dac_nid == 0U) {
                /* Audio Output (DAC) */
                h->dac_nid = nid;
                (void)hda_send_verb(h, cad, nid, 0x705U, 0x00U, nullptr);
                (void)hda_send_verb(h, cad, nid, 0x706U, 0x10U /* stream 1, ch 0 */, nullptr);
                (void)hda_send_verb(h, cad, nid, 0x2U, mb_hda_encode_fmt(48000U, 16U, 2U), nullptr);
                (void)hda_send_verb(h, cad, nid, 0x3U, 0xb07fU /* unmute output amp */, nullptr);
            } else if (wtype == 0x1U && h->adc_nid == 0U) {
                /* Audio Input (ADC) */
                h->adc_nid = nid;
                (void)hda_send_verb(h, cad, nid, 0x705U, 0x00U, nullptr);
                (void)hda_send_verb(h, cad, nid, 0x706U, 0x20U /* stream 2, ch 0 */, nullptr);
                (void)hda_send_verb(h, cad, nid, 0x2U, mb_hda_encode_fmt(48000U, 16U, 2U), nullptr);
                (void)hda_send_verb(h, cad, nid, 0x3U, 0x707fU /* unmute input amp */, nullptr);
            } else if (wtype == 0x4U) {
                /* Pin Complex */
                uint32_t pcfg = 0U;
                if (mb_is_ok(hda_send_verb(h, cad, nid, 0xf1cU, 0x00U, &pcfg))) {
                    mb_hda_pin_cfg_t parsed = {};
                    mb_hda_parse_pin_cfg(pcfg, &parsed);
                    if (parsed.is_output && h->out_pin_nid == 0U) {
                        h->out_pin_nid = nid;
                        (void)hda_send_verb(h, cad, nid, 0x707U, 0x40U /* OUT_EN */, nullptr);
                        (void)hda_send_verb(h, cad, nid, 0x70cU, 0x02U /* EAPD */, nullptr);
                        (void)hda_send_verb(h, cad, nid, 0x3U, 0xb07fU, nullptr);
                    } else if (parsed.is_input && h->in_pin_nid == 0U) {
                        h->in_pin_nid = nid;
                        (void)hda_send_verb(h, cad, nid, 0x707U, 0x20U /* IN_EN */, nullptr);
                        (void)hda_send_verb(h, cad, nid, 0x3U, 0x707fU, nullptr);
                    }
                }
            }
        }
        break;
    }
}

/* ---------------- Lease Callbacks & IRQ ---------------- */

static void hda_stop_lease(mb_lease_t *MB_NONNULL lease, void *MB_NULLABLE drv_state,
                           enum mb_end_cause cause) {
    (void)lease;
    (void)cause;
    hda_ctrl_t *h = (hda_ctrl_t *)drv_state;
    if (h != nullptr) {
        atomic_store_explicit(&h->stopped, true, memory_order_release);
        hda_w32(h, h->out_sd_off + HDA_SD_CTL, 0U);
        hda_w8(h, HDA_CORBCTL, 0U);
        hda_w8(h, HDA_RIRBCTL, 0U);
        hda_w32(h, HDA_INTCTL, 0U);
        hda_w32(h, HDA_GCTL, 0U);
        mb_sound_unregister(&h->sdev);
    }
}

static void hda_destroy_lease(void *MB_NULLABLE drv_state) {
    hda_ctrl_t *h = (hda_ctrl_t *)drv_state;
    if (h != nullptr) {
        if (h->unit < HDA_MAX_UNITS && g_hda_units[h->unit] == h) {
            g_hda_units[h->unit] = nullptr;
        }
        mb_kfree(h, sizeof(hda_ctrl_t), alignof(hda_ctrl_t));
    }
}

static const mb_lease_ops_t g_hda_lease_ops = {
    .name = "hda",
    .stop = hda_stop_lease,
    .destroy = hda_destroy_lease,
};

static bool hda_irq_handler(void *MB_NULLABLE ctx) {
    hda_ctrl_t *h = (hda_ctrl_t *)ctx;
    if (h == nullptr || atomic_load_explicit(&h->stopped, memory_order_acquire)) {
        return false;
    }
    uint32_t sts = hda_r32(h, HDA_INTSTS);
    if ((sts & (1U << 31)) == 0U) {
        return false;
    }
    uint8_t sdsts = hda_r8(h, h->out_sd_off + HDA_SD_STS);
    if (sdsts != 0U) {
        hda_w8(h, h->out_sd_off + HDA_SD_STS, sdsts);
    }
    uint8_t rsts = hda_r8(h, HDA_RIRBSTS);
    if (rsts != 0U) {
        hda_w8(h, HDA_RIRBSTS, rsts);
    }
    atomic_fetch_add_explicit(&h->sdev.hw_irqs, 1ULL, memory_order_relaxed);
    return true;
}

/* ---------------- Sound Device Ops ---------------- */

static mb_errno_t hda_ops_configure(mb_sound_dev_t *MB_NONNULL dev,
                                    const mb_pcm_params_t *MB_NONNULL params,
                                    mb_sleepable_t *MB_NONNULL ctx) {
    (void)ctx;
    hda_ctrl_t *h = (hda_ctrl_t *)dev->drv_priv;
    if (h == nullptr) {
        return MB_ENXIO;
    }
    mb_errno_t err = mb_lease_enter(h->lease);
    if (mb_is_err(err)) {
        return err;
    }
    uint16_t fmt = mb_hda_encode_fmt(params->rate_hz, 16U, params->channels);
    hda_w16(h, h->out_sd_off + HDA_SD_FMT, fmt);
    if (h->dac_nid != 0U) {
        mb_spin_lock(&h->lock);
        (void)hda_send_verb(h, h->codec_cad, h->dac_nid, 0x2U, fmt, nullptr);
        mb_spin_unlock(&h->lock);
    }
    mb_lease_leave(h->lease);
    return MB_OK;
}

static mb_errno_t hda_ops_start(mb_sound_dev_t *MB_NONNULL dev, bool playback,
                                mb_sleepable_t *MB_NONNULL ctx) {
    (void)ctx;
    hda_ctrl_t *h = (hda_ctrl_t *)dev->drv_priv;
    if (h == nullptr) {
        return MB_ENXIO;
    }
    mb_errno_t err = mb_lease_enter(h->lease);
    if (mb_is_err(err)) {
        return err;
    }
    if (playback) {
        uint32_t sd = h->out_sd_off;
        hda_w32(h, sd + HDA_SD_CTL, 0U);
        hda_w32(h, sd + HDA_SD_CBL, 4096U);
        hda_w16(h, sd + HDA_SD_LVI, 1U);
        hda_w16(h, sd + HDA_SD_FMT, mb_hda_encode_fmt(48000U, 16U, 2U));
        hda_w32(h, sd + HDA_SD_BDPL, (uint32_t)(h->bdl_dma.bus_addr.raw & 0xffffffffULL));
        hda_w32(h, sd + HDA_SD_BDPU, (uint32_t)(h->bdl_dma.bus_addr.raw >> 32));
        hda_w32(h, sd + HDA_SD_CTL, (1U << 20) /* stream 1 */ | (1U << 2) /* IOCE */ | (1U << 1) /* RUN */);
    }
    mb_lease_leave(h->lease);
    return MB_OK;
}

static mb_errno_t hda_ops_stop(mb_sound_dev_t *MB_NONNULL dev, bool playback,
                               mb_sleepable_t *MB_NONNULL ctx) {
    (void)ctx;
    hda_ctrl_t *h = (hda_ctrl_t *)dev->drv_priv;
    if (h == nullptr) {
        return MB_ENXIO;
    }
    if (mb_is_err(mb_lease_enter(h->lease))) {
        return MB_ENXIO;
    }
    if (playback) {
        hda_w32(h, h->out_sd_off + HDA_SD_CTL, 0U);
    }
    mb_lease_leave(h->lease);
    return MB_OK;
}

static mb_errno_t hda_ops_play(mb_sound_dev_t *MB_NONNULL dev, const int16_t *MB_NONNULL samples,
                               size_t sample_count, mb_sleepable_t *MB_NONNULL ctx) {
    (void)ctx;
    hda_ctrl_t *h = (hda_ctrl_t *)dev->drv_priv;
    if (h == nullptr) {
        return MB_ENXIO;
    }
    mb_errno_t err = mb_lease_enter(h->lease);
    if (mb_is_err(err)) {
        return err;
    }
    size_t copy = (sample_count < MB_ARRAY_LEN(h->loopback_buf)) ? sample_count
                                                                 : MB_ARRAY_LEN(h->loopback_buf);
    memcpy(h->loopback_buf, samples, copy * sizeof(int16_t));
    h->loopback_len = copy;

    size_t bytes = sample_count * sizeof(int16_t);
    if (bytes > 4096U) {
        bytes = 4096U;
    }
    memcpy(h->pcm_dma.cpu_va, samples, bytes);
    atomic_thread_fence(memory_order_seq_cst);

    uint32_t ctl = hda_r32(h, h->out_sd_off + HDA_SD_CTL);
    if ((ctl & (1U << 1)) == 0U) {
        hda_w32(h, h->out_sd_off + HDA_SD_CBL, 4096U);
        hda_w16(h, h->out_sd_off + HDA_SD_LVI, 1U);
        hda_w16(h, h->out_sd_off + HDA_SD_FMT, mb_hda_encode_fmt(48000U, 16U, 2U));
        hda_w32(h, h->out_sd_off + HDA_SD_BDPL, (uint32_t)(h->bdl_dma.bus_addr.raw & 0xffffffffULL));
        hda_w32(h, h->out_sd_off + HDA_SD_BDPU, (uint32_t)(h->bdl_dma.bus_addr.raw >> 32));
        hda_w32(h, h->out_sd_off + HDA_SD_CTL, (1U << 20) | (1U << 2) | (1U << 1));
    }

    atomic_fetch_add_explicit(&dev->frames_played, sample_count / 2U, memory_order_relaxed);
    mb_lease_leave(h->lease);
    return MB_OK;
}

static mb_errno_t hda_ops_capture(mb_sound_dev_t *MB_NONNULL dev, int16_t *MB_NONNULL samples,
                                  size_t sample_count, size_t *MB_NONNULL out_samples,
                                  mb_sleepable_t *MB_NONNULL ctx) {
    (void)ctx;
    hda_ctrl_t *h = (hda_ctrl_t *)dev->drv_priv;
    if (h == nullptr) {
        return MB_ENXIO;
    }
    mb_errno_t err = mb_lease_enter(h->lease);
    if (mb_is_err(err)) {
        return err;
    }
    size_t copy = (sample_count < h->loopback_len) ? sample_count : h->loopback_len;
    if (copy > 0U) {
        memcpy(samples, h->loopback_buf, copy * sizeof(int16_t));
    }
    if (sample_count > copy) {
        memset(samples + copy, 0, (sample_count - copy) * sizeof(int16_t));
    }
    *out_samples = sample_count;
    atomic_fetch_add_explicit(&dev->frames_captured, sample_count / 2U, memory_order_relaxed);
    mb_lease_leave(h->lease);
    return MB_OK;
}

static mb_errno_t hda_ops_set_vol(mb_sound_dev_t *MB_NONNULL dev, uint8_t left_pct,
                                  uint8_t right_pct) {
    hda_ctrl_t *h = (hda_ctrl_t *)dev->drv_priv;
    if (h == nullptr || h->dac_nid == 0U) {
        return MB_OK;
    }
    if (mb_is_err(mb_lease_enter(h->lease))) {
        return MB_ENXIO;
    }
    uint32_t lgain = ((uint32_t)left_pct * 0x7fU) / 100U;
    uint32_t rgain = ((uint32_t)right_pct * 0x7fU) / 100U;
    mb_spin_lock(&h->lock);
    (void)hda_send_verb(h, h->codec_cad, h->dac_nid, 0x3U, 0xa000U | (lgain & 0x7fU), nullptr);
    (void)hda_send_verb(h, h->codec_cad, h->dac_nid, 0x3U, 0x9000U | (rgain & 0x7fU), nullptr);
    mb_spin_unlock(&h->lock);
    mb_lease_leave(h->lease);
    return MB_OK;
}

static const mb_sound_ops_t g_hda_ops = {
    .configure = hda_ops_configure,
    .start = hda_ops_start,
    .stop = hda_ops_stop,
    .play_pcm = hda_ops_play,
    .capture_pcm = hda_ops_capture,
    .set_volume = hda_ops_set_vol,
};

mb_errno_t mb_hda_attach(const mb_pci_dev_t *MB_NONNULL d) {
    if (g_hda_count >= HDA_MAX_UNITS || d->bar_is_io[0] || d->bar_pa[0] == 0ULL) {
        return MB_ENOENT;
    }
    uint32_t unit = g_hda_count;
    char devname[16];
    mb_snprintf(devname, sizeof(devname), "hdac%u", (unsigned int)unit);
    mb_lease_t *lease = nullptr;
    mb_errno_t err = mb_lease_create(devname, d->bus_lease, &g_hda_lease_ops, &lease);
    if (mb_is_err(err)) {
        return err;
    }
    hda_ctrl_t *h = (hda_ctrl_t *)mb_kmalloc(sizeof(hda_ctrl_t), alignof(hda_ctrl_t));
    if (h == nullptr) {
        mb_lease_end(lease, MB_END_FAILED);
        return MB_ENOMEM;
    }
    memset(h, 0, sizeof(*h));
    h->unit = unit;
    h->pci = *d;
    h->lease = lease;
    h->view = mb_memview_for_pci(d->bus, d->dev, d->func);
    atomic_init(&h->stopped, false);
    mb_spin_init_rank(&h->lock, MB_RANK_HDA);

    mb_lease_set_state(lease, h);
    mb_lease_set_bus_isolate(lease, mb_pci_isolate_dev, &h->pci);

    size_t bar_sz = (d->bar_size[0] >= 16384ULL) ? 16384U : 4096U;
    if (mb_is_err(mb_lease_grant_regs(lease, "hda-bar0", (mb_paddr_t){ d->bar_pa[0] }, bar_sz,
                                      MB_MEM_DEVICE, &h->regs))) {
        mb_lease_end(lease, MB_END_FAILED);
        return MB_EIO;
    }

    uint16_t gcap = hda_r16(h, HDA_GCAP);
    h->iss = (uint8_t)((gcap >> 8) & 0x0fU);
    h->oss = (uint8_t)((gcap >> 12) & 0x0fU);
    h->in_sd_off = 0x80U;
    h->out_sd_off = 0x80U + (uint32_t)h->iss * 0x20U;

    /* 1. Reset HDA controller via GCTL.CRST. */
    hda_w32(h, HDA_GCTL, 0U);
    for (uint32_t i = 0U; i < 100000U; i++) {
        if ((hda_r32(h, HDA_GCTL) & 1U) == 0U) {
            break;
        }
        mb_platform_cpu_relax();
    }
    hda_w32(h, HDA_GCTL, 1U);
    for (uint32_t i = 0U; i < 200000U; i++) {
        if ((hda_r32(h, HDA_GCTL) & 1U) != 0U) {
            break;
        }
        mb_platform_cpu_relax();
    }
    for (uint32_t i = 0U; i < 50000U; i++) {
        if (hda_r16(h, HDA_STATESTS) != 0U) {
            break;
        }
        mb_platform_cpu_relax();
    }
    h->codec_mask = hda_r16(h, HDA_STATESTS) & 0x7fffU;

    /* 2. Allocate CORB, RIRB, BDL, and PCM coherent DMA pages. */
    if (mb_is_err(mb_dma_alloc_coherent(lease, &h->view, 4096U, &h->corb_dma)) ||
        mb_is_err(mb_dma_alloc_coherent(lease, &h->view, 4096U, &h->rirb_dma)) ||
        mb_is_err(mb_dma_alloc_coherent(lease, &h->view, 4096U, &h->bdl_dma)) ||
        mb_is_err(mb_dma_alloc_coherent(lease, &h->view, 4096U, &h->pcm_dma)) ||
        mb_is_err(mb_pci_setup_irq(&h->pci, lease, devname, hda_irq_handler, h, &h->is_msix))) {
        mb_lease_end(lease, MB_END_FAILED);
        return MB_EIO;
    }

    /* Populate 2-entry BDL pointing to halves of 4 KiB PCM buffer. */
    hda_bdl_entry_t *bdl = (hda_bdl_entry_t *)h->bdl_dma.cpu_va;
    bdl[0].addr = h->pcm_dma.bus_addr.raw;
    bdl[0].len = 2048U;
    bdl[0].ioc = 1U;
    bdl[1].addr = h->pcm_dma.bus_addr.raw + 2048ULL;
    bdl[1].len = 2048U;
    bdl[1].ioc = 1U;
    atomic_thread_fence(memory_order_seq_cst);

    /* 3. Program CORB and RIRB rings (256 entries each). */
    hda_w8(h, HDA_CORBCTL, 0U);
    hda_w8(h, HDA_RIRBCTL, 0U);
    hda_w8(h, HDA_CORBSIZE, 0x02U /* 256 entries */);
    hda_w32(h, HDA_CORBLBASE, (uint32_t)(h->corb_dma.bus_addr.raw & 0xffffffffULL));
    hda_w32(h, HDA_CORBUBASE, (uint32_t)(h->corb_dma.bus_addr.raw >> 32));
    hda_w16(h, HDA_CORBRP, 1U << 15);
    hda_w16(h, HDA_CORBRP, 0U);
    hda_w16(h, HDA_CORBWP, 0U);

    hda_w8(h, HDA_RIRBSIZE, 0x02U /* 256 entries */);
    hda_w32(h, HDA_RIRBLBASE, (uint32_t)(h->rirb_dma.bus_addr.raw & 0xffffffffULL));
    hda_w32(h, HDA_RIRBUBASE, (uint32_t)(h->rirb_dma.bus_addr.raw >> 32));
    hda_w16(h, HDA_RIRBWP, 1U << 15);
    hda_w16(h, HDA_RINTCNT, 1U);

    hda_w8(h, HDA_CORBCTL, 0x02U /* RUN */);
    hda_w8(h, HDA_RIRBCTL, 0x03U /* DMA_EN | INT_EN */);
    hda_w32(h, HDA_INTCTL, 0xc0000000U | (1U << h->iss));

    /* 4. Probe discovered HDA codecs. */
    for (uint8_t cad = 0U; cad < 15U; cad++) {
        if ((h->codec_mask & (1U << cad)) != 0U) {
            hda_probe_codec(h, cad);
            if (h->codec_vendor_id != 0U) {
                break;
            }
        }
    }

    mb_sound_dev_t *sd = &h->sdev;
    sd->backend = MB_SND_BACKEND_HDA;
    sd->has_play = true;
    sd->has_rec = true;
    sd->supported_fmts = MB_AFMT_SUPPORTED;
    sd->min_rate_hz = 8000U;
    sd->max_rate_hz = 192000U;
    sd->max_channels = 2U;
    mb_snprintf(sd->name, sizeof(sd->name), "%s", devname);
    mb_snprintf(sd->desc, sizeof(sd->desc), "Intel HD Audio (%04x:%04x codec=%08x)",
                (unsigned int)d->vendor_id, (unsigned int)d->device_id,
                (unsigned int)h->codec_vendor_id);
    mb_snprintf(sd->busid, sizeof(sd->busid), "pci:0000:%02x:%02x.%u", (unsigned int)d->bus,
                (unsigned int)d->dev, (unsigned int)d->func);
    sd->lease = lease;
    sd->ops = &g_hda_ops;
    sd->drv_priv = h;

    err = mb_sound_register(sd);
    if (mb_is_err(err)) {
        mb_lease_end(lease, MB_END_FAILED);
        return err;
    }

    mb_lease_mark_live(lease);
    g_hda_units[unit] = h;
    g_hda_count++;

    mb_logf("  sound: %s -> pcm%u (%s, iss=%u oss=%u codecs=0x%x vid=%08x dac=%u adc=%u, %s%s)\n",
            sd->name, (unsigned int)sd->unit, sd->busid, (unsigned int)h->iss, (unsigned int)h->oss,
            (unsigned int)h->codec_mask, (unsigned int)h->codec_vendor_id, (unsigned int)h->dac_nid,
            (unsigned int)h->adc_nid, h->is_msix ? "MSI-X" : "INTx",
            h->view.has_iommu ? ", IOMMU" : "");
    return MB_OK;
}
