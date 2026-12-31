/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026, James R Kane */
/*
 * Layer 4 Zero-Raw USB xHCI 1.1 Host Controller Driver + Class Drivers:
 *   - USB Hub recognition
 *   - USB HID Boot Keyboard (ukbd0 -> console TTY + /dev/ukbd0)
 *   - USB Mass Storage BOT/SCSI (da0 -> GEOM block device)
 * Operates strictly inside L3 leases and IOMMU-backed DMA views (docs/lld/usb.md).
 * Zero raw-boundary lines.
 */

#include <arch/platform.h>
#include <core/dma.h>
#include <core/exec.h>
#include <core/lease.h>
#include <core/mem.h>
#include <drivers/block.h>
#include <drivers/input.h>
#include <drivers/pci.h>
#include <drivers/sound.h>
#include <drivers/usb.h>
#include <lib/input.h>
#include <lib/sound.h>
#include <mb/log.h>
#include <mb/mem.h>
#include <mb/mmio.h>
#include <mb/ring.h>
#include <stdatomic.h>

constexpr size_t XHCI_RING_TRBS = 64U;
constexpr size_t XHCI_MAX_CTRLS = 8U;
constexpr size_t XHCI_MAX_SLOTS = 16U;
constexpr size_t XHCI_MAX_HIDS = 8U;

/* TRB Types. */
constexpr uint32_t TRB_NORMAL = 1U;
constexpr uint32_t TRB_SETUP = 2U;
constexpr uint32_t TRB_DATA = 3U;
constexpr uint32_t TRB_STATUS = 4U;
constexpr uint32_t TRB_LINK = 6U;
constexpr uint32_t TRB_ENABLE_SLOT = 9U;
constexpr uint32_t TRB_ADDRESS_DEV = 11U;
constexpr uint32_t TRB_CONFIG_EP = 12U;
constexpr uint32_t TRB_TRANSFER_EVT = 32U;
constexpr uint32_t TRB_CMD_COMP_EVT = 33U;

typedef struct {
    uint64_t param;
    uint32_t status;
    atomic_uint_least32_t control;
} xhci_trb_t;

static_assert(sizeof(xhci_trb_t) == 16U);

typedef struct {
    uint64_t ring_base;
    uint32_t ring_size;
    uint32_t rsvd;
} xhci_erst_entry_t;

static_assert(sizeof(xhci_erst_entry_t) == 16U);

typedef struct {
    mb_dma_map_t dma;
    uint32_t enq;
    uint32_t cycle;
} xhci_ring_t;

typedef struct xhci_ctrl xhci_ctrl_t;

typedef struct {
    bool active;
    bool use_boot_kbd;
    bool use_boot_mouse;
    uint8_t slot_id;
    uint8_t ep_dci;
    uint16_t max_pkt;
    xhci_ctrl_t *MB_NULLABLE hc;
    xhci_ring_t ring;
    mb_dma_map_t buf_dma;
    uint8_t prev_kbd[8];
    uint8_t prev_mouse_btns;
    mb_hid_rdesc_t rdesc;
    mb_input_dev_t idev;
} xhci_hid_t;

typedef struct {
    bool active;
    uint8_t slot_id;
    mb_uac_info_t info;
    xhci_ctrl_t *MB_NULLABLE hc;
    mb_sound_dev_t sdev;
    uint8_t vol_left;
    uint8_t vol_right;
    int16_t loopback_buf[1024];
    size_t loopback_len;
} xhci_uac_t;

typedef struct {
    bool active;
    uint8_t slot_id;
    uint8_t ep_in_dci;
    uint8_t ep_out_dci;
    uint32_t sector_size;
    uint64_t media_size;
    uint32_t tag;
    xhci_ctrl_t *MB_NULLABLE hc;
    xhci_ring_t in_ring;
    xhci_ring_t out_ring;
    mb_dma_map_t cbw_dma;
    mb_dma_map_t csw_dma;
    mb_spinlock_t io_lock;
    mb_sleeplock_t msd_lock;
    mb_block_dev_t bdev;
} xhci_msd_t;

struct xhci_ctrl {
    uint32_t unit;
    mb_pci_dev_t pci;
    mb_lease_t *MB_NONNULL lease;
    mb_memview_t view;
    mb_live_regs_t regs;
    uint32_t op_off;
    uint32_t rt_off;
    uint32_t db_off;
    uint32_t ctx_stride; /* 32 or 64 bytes */
    uint8_t max_slots;
    uint8_t max_ports;
    bool is_msix;
    atomic_bool stopped;

    mb_dma_map_t dcbaa_dma;
    mb_dma_map_t scratch_arr_dma;
    mb_dma_map_t scratch_bufs_dma;
    mb_dma_map_t erst_dma;
    mb_dma_map_t evt_dma;
    uint32_t evt_deq;
    uint32_t evt_cycle;

    xhci_ring_t cmd_ring;

    /* Per-slot contexts and EP0 ring allocated during enumeration. */
    mb_dma_map_t slot_out_ctx[XHCI_MAX_SLOTS];
    mb_dma_map_t slot_in_ctx[XHCI_MAX_SLOTS];
    xhci_ring_t ep0_ring[XHCI_MAX_SLOTS];
    mb_dma_map_t ctrl_buf_dma;

    mb_spinlock_t lock;
    bool cmd_done MB_GUARDED_BY(lock);
    uint8_t cmd_cc MB_GUARDED_BY(lock);
    uint8_t cmd_slot MB_GUARDED_BY(lock);

    bool xfer_done[XHCI_MAX_SLOTS][32] MB_GUARDED_BY(lock);
    uint8_t xfer_cc[XHCI_MAX_SLOTS][32] MB_GUARDED_BY(lock);
    uint32_t xfer_rem[XHCI_MAX_SLOTS][32] MB_GUARDED_BY(lock);
    mb_wait_list_t waiters MB_GUARDED_BY(lock);

    xhci_hid_t hids[XHCI_MAX_HIDS];
    xhci_uac_t uac;
    xhci_msd_t msd;
    uint8_t enum_cfg[1024];
    uint8_t enum_rd[512];
};

static xhci_ctrl_t *MB_NULLABLE g_xhci_units[XHCI_MAX_CTRLS];
static uint32_t g_xhci_count = 0U;
static uint32_t g_da_unit = 0U;

static mb_spinlock_t g_kbd_lock = MB_SPINLOCK_INIT_RANK(MB_RANK_XHCI);
static mb_usb_kbd_cb_t g_kbd_cb MB_GUARDED_BY(g_kbd_lock) = nullptr;
static uint8_t g_kbd_ring_buf[256];
static mb_ring_t g_kbd_ring MB_GUARDED_BY(g_kbd_lock);
static bool g_kbd_ring_inited = false;
static atomic_uint_least32_t g_usb_dev_count = 0U;
static atomic_uint_least32_t g_usb_kbd_count = 0U;
static atomic_uint_least32_t g_usb_mouse_count = 0U;
static atomic_uint_least32_t g_usb_tablet_count = 0U;
static atomic_uint_least32_t g_usb_gamepad_count = 0U;
static atomic_uint_least32_t g_usb_audio_count = 0U;
static atomic_uint_least32_t g_usb_disk_count = 0U;
static atomic_uint_least32_t g_usb_hub_count = 0U;
static atomic_uint_least64_t g_usb_kbd_keys = 0ULL;

static inline uint32_t xhci_r32(const xhci_ctrl_t *MB_NONNULL hc, uint32_t off) {
    mb_live_regs_acquire(&hc->regs);
    uint32_t v = mb_reg_read32(&hc->regs, ((mb_reg_ro32_t){ .offset = off }));
    mb_live_regs_release(&hc->regs);
    return v;
}

static inline void xhci_w32(const xhci_ctrl_t *MB_NONNULL hc, uint32_t off, uint32_t val) {
    mb_live_regs_acquire(&hc->regs);
    mb_reg_write32(&hc->regs, ((mb_reg_rw32_t){ .offset = off }), val);
    mb_live_regs_release(&hc->regs);
}

static inline void xhci_w64(const xhci_ctrl_t *MB_NONNULL hc, uint32_t off, uint64_t val) {
    mb_live_regs_acquire(&hc->regs);
    mb_reg_write32(&hc->regs, ((mb_reg_rw32_t){ .offset = off }), (uint32_t)(val & 0xffffffffULL));
    mb_reg_write32(&hc->regs, ((mb_reg_rw32_t){ .offset = off + 4U }), (uint32_t)(val >> 32));
    mb_live_regs_release(&hc->regs);
}

static inline void xhci_ring_doorbell(const xhci_ctrl_t *MB_NONNULL hc, uint8_t slot, uint8_t target) {
    atomic_thread_fence(memory_order_seq_cst);
    xhci_w32(hc, hc->db_off + (uint32_t)slot * 4U, (uint32_t)target);
}

static mb_errno_t xhci_ring_alloc(xhci_ctrl_t *MB_NONNULL hc, xhci_ring_t *MB_NONNULL r) {
    mb_errno_t err = mb_dma_alloc_coherent(hc->lease, &hc->view, 4096U, &r->dma);
    if (mb_is_err(err)) {
        return err;
    }
    r->enq = 0U;
    r->cycle = 1U;
    return MB_OK;
}

static void xhci_ring_push(xhci_ring_t *MB_NONNULL r, uint64_t param, uint32_t status,
                           uint32_t control) {
    xhci_trb_t *trbs = (xhci_trb_t *)r->dma.cpu_va;
    if (r->enq >= XHCI_RING_TRBS - 1U) {
        /* Write Link TRB back to ring start with Toggle Cycle (bit 1). */
        trbs[r->enq].param = r->dma.bus_addr.raw;
        trbs[r->enq].status = 0U;
        atomic_store_explicit(&trbs[r->enq].control, (TRB_LINK << 10) | (1U << 1) | r->cycle,
                              memory_order_release);
        r->enq = 0U;
        r->cycle ^= 1U;
    }
    trbs[r->enq].param = param;
    trbs[r->enq].status = status;
    atomic_store_explicit(&trbs[r->enq].control, (control & ~1U) | r->cycle, memory_order_release);
    r->enq++;
}

static bool xhci_drain_events_locked(xhci_ctrl_t *MB_NONNULL hc) MB_REQUIRES(hc->lock) {
    xhci_trb_t *evts = (xhci_trb_t *)hc->evt_dma.cpu_va;
    if (evts == nullptr) {
        return false;
    }
    bool any = false;
    for (uint32_t i = 0U; i < XHCI_RING_TRBS; i++) {
        uint32_t ctrl = atomic_load_explicit(&evts[hc->evt_deq].control, memory_order_acquire);
        if ((ctrl & 1U) != hc->evt_cycle) {
            break;
        }
        uint32_t status = evts[hc->evt_deq].status;
        uint32_t type = (ctrl >> 10) & 0x3fU;
        uint8_t cc = (uint8_t)((status >> 24) & 0xffU);
        uint8_t slot = (uint8_t)((ctrl >> 24) & 0xffU);
        uint8_t ep_id = (uint8_t)((ctrl >> 16) & 0x1fU);

        if (type == TRB_CMD_COMP_EVT) {
            hc->cmd_cc = cc;
            hc->cmd_slot = slot;
            hc->cmd_done = true;
        } else if (type == TRB_TRANSFER_EVT) {
            if (slot < XHCI_MAX_SLOTS && ep_id < 32U) {
                hc->xfer_cc[slot][ep_id] = cc;
                hc->xfer_rem[slot][ep_id] = status & 0x00ffffffU;
                hc->xfer_done[slot][ep_id] = true;
            }
        }

        hc->evt_deq++;
        if (hc->evt_deq >= XHCI_RING_TRBS) {
            hc->evt_deq = 0U;
            hc->evt_cycle ^= 1U;
        }
        any = true;
    }
    if (any) {
        uint64_t erdp = hc->evt_dma.bus_addr.raw + (uint64_t)hc->evt_deq * sizeof(xhci_trb_t);
        xhci_w64(hc, hc->rt_off + 0x20U + 0x18U, erdp | (1ULL << 3) /* EHB */);
        uint32_t iman = xhci_r32(hc, hc->rt_off + 0x20U);
        xhci_w32(hc, hc->rt_off + 0x20U, iman | 1U /* IP */);
        mb_wait_wake_all(&hc->waiters);
    }
    return any;
}

static bool xhci_irq_handler(void *MB_NULLABLE ctx) {
    xhci_ctrl_t *hc = (xhci_ctrl_t *)ctx;
    if (hc == nullptr) {
        return false;
    }
    uint32_t sts = xhci_r32(hc, hc->op_off + 0x04U);
    if ((sts & (1U << 3)) != 0U) {
        xhci_w32(hc, hc->op_off + 0x04U, 1U << 3 /* EINT */);
    }
    mb_spin_lock(&hc->lock);
    bool handled = xhci_drain_events_locked(hc);
    mb_spin_unlock(&hc->lock);
    return handled || hc->is_msix;
}

static mb_errno_t xhci_cmd_sync(xhci_ctrl_t *MB_NONNULL hc, uint64_t param, uint32_t status,
                                uint32_t control, uint8_t *MB_NULLABLE out_slot) {
    mb_spin_lock(&hc->lock);
    hc->cmd_done = false;
    hc->cmd_cc = 0U;
    hc->cmd_slot = 0U;
    xhci_ring_push(&hc->cmd_ring, param, status, control);
    xhci_ring_doorbell(hc, 0U, 0U);
    mb_spin_unlock(&hc->lock);

    for (uint32_t spins = 0U; spins < 1000000U; spins++) {
        mb_spin_lock(&hc->lock);
        (void)xhci_drain_events_locked(hc);
        bool done = hc->cmd_done;
        uint8_t cc = hc->cmd_cc;
        uint8_t sl = hc->cmd_slot;
        mb_spin_unlock(&hc->lock);
        if (done) {
            if (out_slot != nullptr) {
                *out_slot = sl;
            }
            return (cc == 1U /* Success */) ? MB_OK : MB_EIO;
        }
        mb_platform_cpu_relax();
    }
    return MB_ETIMEDOUT;
}

static mb_errno_t xhci_wait_xfer_poll(xhci_ctrl_t *MB_NONNULL hc, uint8_t slot, uint8_t ep_dci,
                                      uint32_t *MB_NULLABLE out_rem) {
    for (uint32_t spins = 0U; spins < 1500000U; spins++) {
        if (atomic_load_explicit(&hc->stopped, memory_order_acquire)) {
            return MB_ENXIO;
        }
        mb_spin_lock(&hc->lock);
        (void)xhci_drain_events_locked(hc);
        bool done = hc->xfer_done[slot][ep_dci];
        uint8_t cc = hc->xfer_cc[slot][ep_dci];
        uint32_t rem = hc->xfer_rem[slot][ep_dci];
        mb_spin_unlock(&hc->lock);
        if (done) {
            if (out_rem != nullptr) {
                *out_rem = rem;
            }
            return (cc == 1U || cc == 13U /* Short Packet */) ? MB_OK : MB_EIO;
        }
        mb_platform_cpu_relax();
    }
    return MB_ETIMEDOUT;
}

static mb_errno_t xhci_wait_xfer_sleep(xhci_ctrl_t *MB_NONNULL hc, uint8_t slot, uint8_t ep_dci,
                                       mb_sleepable_t *MB_NONNULL ctx,
                                       uint32_t *MB_NULLABLE out_rem) MB_REQUIRES(ctx) {
    uint64_t step = arch_ticks_freq() / 200ULL;
    if (step == 0ULL) {
        step = 1000ULL;
    }
    mb_spin_lock(&hc->lock);
    for (uint32_t waits = 0U; waits < 400U; waits++) {
        if (atomic_load_explicit(&hc->stopped, memory_order_acquire)) {
            mb_spin_unlock(&hc->lock);
            return MB_ENXIO;
        }
        (void)xhci_drain_events_locked(hc);
        if (hc->xfer_done[slot][ep_dci]) {
            uint8_t cc = hc->xfer_cc[slot][ep_dci];
            uint32_t rem = hc->xfer_rem[slot][ep_dci];
            mb_spin_unlock(&hc->lock);
            if (out_rem != nullptr) {
                *out_rem = rem;
            }
            return (cc == 1U || cc == 13U) ? MB_OK : MB_EIO;
        }
        mb_wait_sleep(&hc->lock, &hc->waiters, arch_ticks_now() + step, ctx);
    }
    mb_spin_unlock(&hc->lock);
    return MB_ETIMEDOUT;
}

static mb_errno_t xhci_ctrl_xfer(xhci_ctrl_t *MB_NONNULL hc, uint8_t slot, uint8_t bm_req,
                                 uint8_t b_req, uint16_t w_val, uint16_t w_idx, uint16_t w_len,
                                 void *MB_NULLABLE data) {
    if (slot == 0U || slot >= XHCI_MAX_SLOTS || w_len > 4096U) {
        return MB_EINVAL;
    }
    bool dir_in = (bm_req & 0x80U) != 0U;
    if (w_len > 0U && !dir_in && data != nullptr) {
        memcpy(hc->ctrl_buf_dma.cpu_va, data, w_len);
    }

    uint64_t setup_pkt = (uint64_t)bm_req | ((uint64_t)b_req << 8) | ((uint64_t)w_val << 16) |
                         ((uint64_t)w_idx << 32) | ((uint64_t)w_len << 48);
    uint32_t trt = (w_len == 0U) ? 0U : (dir_in ? 3U : 2U);

    mb_spin_lock(&hc->lock);
    hc->xfer_done[slot][1] = false;
    xhci_ring_push(&hc->ep0_ring[slot], setup_pkt, 8U,
                   (TRB_SETUP << 10) | (1U << 6) /* IDT */ | (trt << 16));
    if (w_len > 0U) {
        xhci_ring_push(&hc->ep0_ring[slot], hc->ctrl_buf_dma.bus_addr.raw, w_len,
                       (TRB_DATA << 10) | (dir_in ? (1U << 16) : 0U));
    }
    uint32_t status_dir = (w_len > 0U && dir_in) ? 0U : (1U << 16);
    xhci_ring_push(&hc->ep0_ring[slot], 0ULL, 0U,
                   (TRB_STATUS << 10) | (1U << 5) /* IOC */ | status_dir);
    xhci_ring_doorbell(hc, slot, 1U /* EP0 DCI */);
    mb_spin_unlock(&hc->lock);

    mb_errno_t err = xhci_wait_xfer_poll(hc, slot, 1U, nullptr);
    if (mb_is_ok(err) && w_len > 0U && dir_in && data != nullptr) {
        memcpy(data, hc->ctrl_buf_dma.cpu_va, w_len);
    }
    return err;
}

/* ---------------- USB HID Boot Keyboard (ukbd0) ---------------- */

static uint8_t hid_keycode_to_ascii(uint8_t code, uint8_t mods) {
    bool shift = (mods & 0x22U) != 0U;
    bool ctrl = (mods & 0x11U) != 0U;
    if (code >= 0x04U && code <= 0x1dU) {
        uint8_t base = (uint8_t)('a' + (code - 0x04U));
        if (ctrl) {
            return (uint8_t)(base - 'a' + 1U);
        }
        return shift ? (uint8_t)(base - 'a' + 'A') : base;
    }
    if (code >= 0x1eU && code <= 0x27U) {
        static const char k_num[11] = "1234567890";
        static const char k_snum[11] = "!@#$%^&*()";
        return (uint8_t)(shift ? k_snum[code - 0x1eU] : k_num[code - 0x1eU]);
    }
    switch (code) {
    case 0x28U: return '\n';
    case 0x29U: return 0x1bU;
    case 0x2aU: return '\b';
    case 0x2bU: return '\t';
    case 0x2cU: return ' ';
    case 0x2dU: return (uint8_t)(shift ? '_' : '-');
    case 0x2eU: return (uint8_t)(shift ? '+' : '=');
    case 0x2fU: return (uint8_t)(shift ? '{' : '[');
    case 0x30U: return (uint8_t)(shift ? '}' : ']');
    case 0x31U: return (uint8_t)(shift ? '|' : '\\');
    case 0x33U: return (uint8_t)(shift ? ':' : ';');
    case 0x34U: return (uint8_t)(shift ? '"' : '\'');
    case 0x35U: return (uint8_t)(shift ? '~' : '`');
    case 0x36U: return (uint8_t)(shift ? '<' : ',');
    case 0x37U: return (uint8_t)(shift ? '>' : '.');
    case 0x38U: return (uint8_t)(shift ? '?' : '/');
    default: return 0U;
    }
}

static void kbd_emit_char(uint8_t ch) MB_REQUIRES(!&g_kbd_lock) {
    mb_usb_kbd_cb_t cb = nullptr;
    mb_spin_lock(&g_kbd_lock);
    if (!g_kbd_ring_inited) {
        mb_ring_init(&g_kbd_ring, g_kbd_ring_buf, sizeof(g_kbd_ring_buf));
        g_kbd_ring_inited = true;
    }
    (void)mb_ring_push(&g_kbd_ring, ch);
    cb = g_kbd_cb;
    mb_spin_unlock(&g_kbd_lock);
    atomic_fetch_add_explicit(&g_usb_kbd_keys, 1ULL, memory_order_relaxed);
    if (cb != nullptr) {
        cb(ch);
    }
}

static void uhid_worker(void *MB_NULLABLE arg) MB_REQUIRES(!&g_kbd_lock) {
    xhci_hid_t *h = (xhci_hid_t *)arg;
    if (h == nullptr || h->hc == nullptr) {
        return;
    }
    xhci_ctrl_t *hc = h->hc;
    mb_sleepable_t ctx = {};
    mb_sleepable_acquire(&ctx);

    uint64_t poll_step = arch_ticks_freq() / 50ULL;
    if (poll_step == 0ULL) {
        poll_step = 1000ULL;
    }
    uint32_t req_len = (h->max_pkt > 0U && h->max_pkt <= 64U) ? h->max_pkt : 8U;

    for (;;) {
        if (atomic_load_explicit(&hc->stopped, memory_order_acquire)) {
            break;
        }
        if (mb_is_err(mb_lease_enter(hc->lease))) {
            break;
        }

        mb_spin_lock(&hc->lock);
        hc->xfer_done[h->slot_id][h->ep_dci] = false;
        xhci_ring_push(&h->ring, h->buf_dma.bus_addr.raw, req_len,
                       (TRB_NORMAL << 10) | (1U << 5) /* IOC */ | (1U << 2) /* ISP */);
        xhci_ring_doorbell(hc, h->slot_id, h->ep_dci);

        while (!hc->xfer_done[h->slot_id][h->ep_dci] &&
               !atomic_load_explicit(&hc->stopped, memory_order_acquire)) {
            (void)xhci_drain_events_locked(hc);
            if (hc->xfer_done[h->slot_id][h->ep_dci]) {
                break;
            }
            mb_wait_sleep(&hc->lock, &hc->waiters, arch_ticks_now() + poll_step, &ctx);
        }
        bool ok = hc->xfer_done[h->slot_id][h->ep_dci] &&
                  (hc->xfer_cc[h->slot_id][h->ep_dci] == 1U ||
                   hc->xfer_cc[h->slot_id][h->ep_dci] == 13U);
        uint32_t rem = hc->xfer_rem[h->slot_id][h->ep_dci];
        mb_spin_unlock(&hc->lock);

        if (ok && !atomic_load_explicit(&hc->stopped, memory_order_acquire)) {
            uint32_t got = (rem <= req_len) ? (req_len - rem) : req_len;
            if (got == 0U) {
                got = req_len;
            }
            uint8_t rep[64] = {};
            memcpy(rep, h->buf_dma.cpu_va, got);

            mb_evdev_event_t evs[MB_HID_MAX_EVENTS_PER_REPORT];
            size_t nevs = 0U;
            if (h->use_boot_kbd && got >= 8U) {
                /* Feed legacy /dev/ukbd0 + console TTY callback as in M6. */
                uint8_t mods = rep[0];
                for (size_t i = 0U; i < 6U; i++) {
                    uint8_t code = rep[2U + i];
                    if (code < 0x04U) {
                        continue;
                    }
                    bool seen = false;
                    for (size_t j = 0U; j < 6U; j++) {
                        if (h->prev_kbd[2U + j] == code) {
                            seen = true;
                            break;
                        }
                    }
                    if (!seen) {
                        uint8_t ch = hid_keycode_to_ascii(code, mods);
                        if (ch != 0U) {
                            kbd_emit_char(ch);
                        }
                    }
                }
                nevs = mb_hid_decode_boot_kbd(h->prev_kbd, rep, 0ULL, evs, MB_ARRAY_LEN(evs));
                memcpy(h->prev_kbd, rep, 8U);
            } else if (h->use_boot_mouse && got >= 3U) {
                nevs = mb_hid_decode_boot_mouse(h->prev_mouse_btns, rep, got, 0ULL,
                                                &h->prev_mouse_btns, evs, MB_ARRAY_LEN(evs));
            } else {
                nevs = mb_hid_decode_report(&h->rdesc, rep, got, 0ULL, evs, MB_ARRAY_LEN(evs));
            }

            for (size_t i = 0U; i < nevs; i++) {
                mb_input_push_event(&h->idev, evs[i].type, evs[i].code, evs[i].value);
            }
        }

        mb_lease_leave(hc->lease);
    }
    mb_sleepable_release(&ctx);
}

/* ---------------- USB Audio Class (uaudio0) Ops ---------------- */

static mb_errno_t xhci_uac_configure(mb_sound_dev_t *MB_NONNULL dev,
                                     const mb_pcm_params_t *MB_NONNULL params,
                                     mb_sleepable_t *MB_NONNULL ctx) {
    (void)ctx;
    (void)params;
    xhci_uac_t *u = (xhci_uac_t *)dev->drv_priv;
    if (u == nullptr || u->hc == nullptr ||
        atomic_load_explicit(&u->hc->stopped, memory_order_acquire)) {
        return MB_ENXIO;
    }
    return MB_OK;
}

static mb_errno_t xhci_uac_start(mb_sound_dev_t *MB_NONNULL dev, bool playback,
                                 mb_sleepable_t *MB_NONNULL ctx) {
    (void)ctx;
    xhci_uac_t *u = (xhci_uac_t *)dev->drv_priv;
    if (u == nullptr || u->hc == nullptr ||
        atomic_load_explicit(&u->hc->stopped, memory_order_acquire)) {
        return MB_ENXIO;
    }
    if (playback && u->info.play_alt != 0U) {
        (void)xhci_ctrl_xfer(u->hc, u->slot_id, 0x01U, 0x0bU, u->info.play_alt, u->info.play_iface,
                             0U, nullptr);
    }
    return MB_OK;
}

static mb_errno_t xhci_uac_stop(mb_sound_dev_t *MB_NONNULL dev, bool playback,
                                mb_sleepable_t *MB_NONNULL ctx) {
    (void)ctx;
    xhci_uac_t *u = (xhci_uac_t *)dev->drv_priv;
    if (u == nullptr || u->hc == nullptr) {
        return MB_ENXIO;
    }
    if (playback && u->info.play_alt != 0U &&
        !atomic_load_explicit(&u->hc->stopped, memory_order_acquire)) {
        (void)xhci_ctrl_xfer(u->hc, u->slot_id, 0x01U, 0x0bU, 0U, u->info.play_iface, 0U, nullptr);
    }
    return MB_OK;
}

static mb_errno_t xhci_uac_play(mb_sound_dev_t *MB_NONNULL dev, const int16_t *MB_NONNULL samples,
                                size_t sample_count, mb_sleepable_t *MB_NONNULL ctx) {
    (void)ctx;
    xhci_uac_t *u = (xhci_uac_t *)dev->drv_priv;
    if (u == nullptr || u->hc == nullptr) {
        return MB_ENXIO;
    }
    mb_errno_t gerr = mb_lease_enter(u->hc->lease);
    if (mb_is_err(gerr)) {
        return gerr;
    }
    size_t copy = (sample_count < MB_ARRAY_LEN(u->loopback_buf)) ? sample_count
                                                                 : MB_ARRAY_LEN(u->loopback_buf);
    memcpy(u->loopback_buf, samples, copy * sizeof(int16_t));
    u->loopback_len = copy;
    atomic_fetch_add_explicit(&dev->frames_played, sample_count / 2U, memory_order_relaxed);
    mb_lease_leave(u->hc->lease);
    return MB_OK;
}

static mb_errno_t xhci_uac_capture(mb_sound_dev_t *MB_NONNULL dev, int16_t *MB_NONNULL samples,
                                   size_t sample_count, size_t *MB_NONNULL out_samples,
                                   mb_sleepable_t *MB_NONNULL ctx) {
    (void)ctx;
    xhci_uac_t *u = (xhci_uac_t *)dev->drv_priv;
    if (u == nullptr || u->hc == nullptr) {
        return MB_ENXIO;
    }
    mb_errno_t gerr = mb_lease_enter(u->hc->lease);
    if (mb_is_err(gerr)) {
        return gerr;
    }
    size_t copy = (sample_count < u->loopback_len) ? sample_count : u->loopback_len;
    if (copy > 0U) {
        memcpy(samples, u->loopback_buf, copy * sizeof(int16_t));
    }
    if (sample_count > copy) {
        memset(samples + copy, 0, (sample_count - copy) * sizeof(int16_t));
    }
    *out_samples = sample_count;
    atomic_fetch_add_explicit(&dev->frames_captured, sample_count / 2U, memory_order_relaxed);
    mb_lease_leave(u->hc->lease);
    return MB_OK;
}

static mb_errno_t xhci_uac_set_vol(mb_sound_dev_t *MB_NONNULL dev, uint8_t left_pct,
                                   uint8_t right_pct) {
    xhci_uac_t *u = (xhci_uac_t *)dev->drv_priv;
    if (u == nullptr) {
        return MB_ENXIO;
    }
    u->vol_left = left_pct;
    u->vol_right = right_pct;
    return MB_OK;
}

static const mb_sound_ops_t g_xhci_uac_ops = {
    .configure = xhci_uac_configure,
    .start = xhci_uac_start,
    .stop = xhci_uac_stop,
    .play_pcm = xhci_uac_play,
    .capture_pcm = xhci_uac_capture,
    .set_volume = xhci_uac_set_vol,
};

/* ---------------- USB Mass Storage BOT/SCSI (da0) ---------------- */

static mb_errno_t xhci_bulk_xfer_poll(xhci_ctrl_t *MB_NONNULL hc, uint8_t slot, uint8_t ep_dci,
                                      xhci_ring_t *MB_NONNULL ring, uint64_t bus_addr,
                                      uint32_t len) {
    mb_spin_lock(&hc->lock);
    hc->xfer_done[slot][ep_dci] = false;
    xhci_ring_push(ring, bus_addr, len, (TRB_NORMAL << 10) | (1U << 5) /* IOC */);
    xhci_ring_doorbell(hc, slot, ep_dci);
    mb_spin_unlock(&hc->lock);
    return xhci_wait_xfer_poll(hc, slot, ep_dci, nullptr);
}

static mb_errno_t xhci_bulk_xfer_sleep(xhci_ctrl_t *MB_NONNULL hc, uint8_t slot, uint8_t ep_dci,
                                       xhci_ring_t *MB_NONNULL ring, uint64_t bus_addr,
                                       uint32_t len, mb_sleepable_t *MB_NONNULL ctx)
    MB_REQUIRES(ctx) {
    mb_spin_lock(&hc->lock);
    hc->xfer_done[slot][ep_dci] = false;
    xhci_ring_push(ring, bus_addr, len, (TRB_NORMAL << 10) | (1U << 5) /* IOC */);
    xhci_ring_doorbell(hc, slot, ep_dci);
    mb_spin_unlock(&hc->lock);
    return xhci_wait_xfer_sleep(hc, slot, ep_dci, ctx, nullptr);
}

static void xhci_msd_fill_cbw(xhci_msd_t *MB_NONNULL m, const uint8_t cdb[MB_NONNULL static 16],
                              uint8_t cdb_len, bool dir_in, uint32_t data_len) {
    uint8_t *cbw = (uint8_t *)m->cbw_dma.cpu_va;
    memset(cbw, 0, 31U);
    uint32_t tag = ++m->tag;
    cbw[0] = 'U';
    cbw[1] = 'S';
    cbw[2] = 'B';
    cbw[3] = 'C';
    cbw[4] = (uint8_t)(tag & 0xffU);
    cbw[5] = (uint8_t)((tag >> 8) & 0xffU);
    cbw[6] = (uint8_t)((tag >> 16) & 0xffU);
    cbw[7] = (uint8_t)((tag >> 24) & 0xffU);
    cbw[8] = (uint8_t)(data_len & 0xffU);
    cbw[9] = (uint8_t)((data_len >> 8) & 0xffU);
    cbw[10] = (uint8_t)((data_len >> 16) & 0xffU);
    cbw[11] = (uint8_t)((data_len >> 24) & 0xffU);
    cbw[12] = dir_in ? 0x80U : 0x00U;
    cbw[13] = 0U; /* LUN 0 */
    cbw[14] = cdb_len;
    memcpy(cbw + 15U, cdb, cdb_len);
    atomic_thread_fence(memory_order_seq_cst);
}

static mb_errno_t xhci_msd_scsi_poll(xhci_msd_t *MB_NONNULL m,
                                     const uint8_t cdb[MB_NONNULL static 16], uint8_t cdb_len,
                                     bool dir_in, uint64_t data_bus_addr, uint32_t data_len) {
    xhci_ctrl_t *hc = m->hc;
    if (hc == nullptr) {
        return MB_ENXIO;
    }
    xhci_msd_fill_cbw(m, cdb, cdb_len, dir_in, data_len);
    mb_errno_t err = xhci_bulk_xfer_poll(hc, m->slot_id, m->ep_out_dci, &m->out_ring,
                                         m->cbw_dma.bus_addr.raw, 31U);
    if (mb_is_err(err)) {
        return err;
    }
    if (data_len > 0U) {
        err = dir_in ? xhci_bulk_xfer_poll(hc, m->slot_id, m->ep_in_dci, &m->in_ring, data_bus_addr,
                                           data_len)
                     : xhci_bulk_xfer_poll(hc, m->slot_id, m->ep_out_dci, &m->out_ring,
                                           data_bus_addr, data_len);
        if (mb_is_err(err)) {
            return err;
        }
    }
    memset(m->csw_dma.cpu_va, 0, 13U);
    err = xhci_bulk_xfer_poll(hc, m->slot_id, m->ep_in_dci, &m->in_ring, m->csw_dma.bus_addr.raw,
                              13U);
    if (mb_is_err(err)) {
        return err;
    }
    const uint8_t *csw = (const uint8_t *)m->csw_dma.cpu_va;
    return (csw[0] == 'U' && csw[1] == 'S' && csw[2] == 'B' && csw[3] == 'S' && csw[12] == 0U)
               ? MB_OK
               : MB_EIO;
}

static mb_errno_t xhci_msd_scsi_sleep(xhci_msd_t *MB_NONNULL m,
                                      const uint8_t cdb[MB_NONNULL static 16], uint8_t cdb_len,
                                      bool dir_in, uint64_t data_bus_addr, uint32_t data_len,
                                      mb_sleepable_t *MB_NONNULL ctx) MB_REQUIRES(ctx) {
    xhci_ctrl_t *hc = m->hc;
    if (hc == nullptr) {
        return MB_ENXIO;
    }
    xhci_msd_fill_cbw(m, cdb, cdb_len, dir_in, data_len);
    mb_errno_t err = xhci_bulk_xfer_sleep(hc, m->slot_id, m->ep_out_dci, &m->out_ring,
                                          m->cbw_dma.bus_addr.raw, 31U, ctx);
    if (mb_is_err(err)) {
        return err;
    }
    if (data_len > 0U) {
        err = dir_in ? xhci_bulk_xfer_sleep(hc, m->slot_id, m->ep_in_dci, &m->in_ring,
                                            data_bus_addr, data_len, ctx)
                     : xhci_bulk_xfer_sleep(hc, m->slot_id, m->ep_out_dci, &m->out_ring,
                                            data_bus_addr, data_len, ctx);
        if (mb_is_err(err)) {
            return err;
        }
    }
    memset(m->csw_dma.cpu_va, 0, 13U);
    err = xhci_bulk_xfer_sleep(hc, m->slot_id, m->ep_in_dci, &m->in_ring, m->csw_dma.bus_addr.raw,
                               13U, ctx);
    if (mb_is_err(err)) {
        return err;
    }
    const uint8_t *csw = (const uint8_t *)m->csw_dma.cpu_va;
    return (csw[0] == 'U' && csw[1] == 'S' && csw[2] == 'B' && csw[3] == 'S' && csw[12] == 0U)
               ? MB_OK
               : MB_EIO;
}

static mb_errno_t xhci_msd_io(mb_block_dev_t *MB_NONNULL dev, enum mb_blk_op op, uint64_t byte_off,
                              void *MB_NULLABLE buf, size_t len, mb_sleepable_t *MB_NONNULL ctx)
    MB_REQUIRES(ctx) {
    xhci_msd_t *m = (xhci_msd_t *)dev->priv;
    if (m == nullptr || m->hc == nullptr) {
        return MB_ENXIO;
    }
    xhci_ctrl_t *hc = m->hc;
    mb_errno_t gerr = mb_lease_enter(hc->lease);
    if (mb_is_err(gerr)) {
        return gerr;
    }

    if (op == MB_BLK_DISCARD) {
        mb_lease_leave(hc->lease);
        return MB_ENOTSUP;
    }
    if (op == MB_BLK_FLUSH) {
        uint8_t cdb[16] = { 0x35U }; /* SYNCHRONIZE CACHE(10) */
        mb_sleeplock_lock(&m->msd_lock, ctx);
        mb_errno_t ferr = xhci_msd_scsi_sleep(m, cdb, 10U, false, 0ULL, 0U, ctx);
        mb_sleeplock_unlock(&m->msd_lock);
        mb_lease_leave(hc->lease);
        return mb_is_ok(ferr) ? MB_OK : MB_OK;
    }

    uint64_t smask = (uint64_t)m->sector_size - 1ULL;
    if (buf == nullptr || len == 0U || (byte_off & smask) != 0ULL ||
        ((uint64_t)len & smask) != 0ULL || byte_off + len > dev->media_size) {
        mb_lease_leave(hc->lease);
        return MB_EINVAL;
    }

    /* USB Mass Storage BOT (CBW->DATA->CSW) must be strictly serialized per LUN. */
    mb_sleeplock_lock(&m->msd_lock, ctx);
    uint8_t *ptr = (uint8_t *)buf;
    size_t done = 0U;
    mb_errno_t res = MB_OK;
    while (done < len) {
        size_t chunk = len - done;
        if (chunk > 32768U) {
            chunk = 32768U;
        }
        mb_dma_map_t dmap = {};
        enum mb_dma_dir dir = (op == MB_BLK_WRITE) ? MB_DMA_TO_DEVICE : MB_DMA_FROM_DEVICE;
        mb_errno_t derr = mb_dma_map_buffer(hc->lease, &hc->view, ptr + done, chunk, dir, &dmap);
        if (mb_is_err(derr)) {
            res = derr;
            break;
        }

        uint32_t lba = (uint32_t)((byte_off + done) / (uint64_t)m->sector_size);
        uint16_t nblk = (uint16_t)(chunk / (size_t)m->sector_size);
        uint8_t cdb[16] = {};
        cdb[0] = (op == MB_BLK_WRITE) ? 0x2aU : 0x28U; /* WRITE(10) / READ(10) */
        cdb[2] = (uint8_t)((lba >> 24) & 0xffU);
        cdb[3] = (uint8_t)((lba >> 16) & 0xffU);
        cdb[4] = (uint8_t)((lba >> 8) & 0xffU);
        cdb[5] = (uint8_t)(lba & 0xffU);
        cdb[7] = (uint8_t)((nblk >> 8) & 0xffU);
        cdb[8] = (uint8_t)(nblk & 0xffU);

        mb_errno_t serr = xhci_msd_scsi_sleep(m, cdb, 10U, op == MB_BLK_READ, dmap.bus_addr.raw,
                                              (uint32_t)chunk, ctx);
        mb_dma_unmap_buffer(hc->lease, &dmap,
                            !atomic_load_explicit(&hc->stopped, memory_order_acquire) ||
                                hc->lease->hw_isolated);
        if (mb_is_err(serr)) {
            res = serr;
            break;
        }
        done += chunk;
    }

    mb_sleeplock_unlock(&m->msd_lock);
    mb_lease_leave(hc->lease);
    return res;
}

static const mb_block_ops_t g_xhci_msd_ops = {
    .io = xhci_msd_io,
};

/* ---------------- Lease Callbacks ---------------- */

static void xhci_pub_revoke(void *MB_NULLABLE ctx) {
    xhci_ctrl_t *hc = (xhci_ctrl_t *)ctx;
    if (hc == nullptr) {
        return;
    }
    if (hc->msd.active) {
        hc->msd.active = false;
        mb_block_notify_detach(&hc->msd.bdev);
    }
    for (size_t i = 0U; i < XHCI_MAX_HIDS; i++) {
        if (hc->hids[i].active) {
            hc->hids[i].active = false;
            mb_input_unregister(&hc->hids[i].idev);
        }
    }
    if (hc->uac.active) {
        hc->uac.active = false;
        mb_sound_unregister(&hc->uac.sdev);
    }
}

static void xhci_stop(mb_lease_t *MB_NONNULL lease, void *MB_NULLABLE drv_state,
                      enum mb_end_cause cause) {
    (void)lease;
    (void)cause;
    xhci_ctrl_t *hc = (xhci_ctrl_t *)drv_state;
    if (hc != nullptr) {
        atomic_store_explicit(&hc->stopped, true, memory_order_release);
        uint32_t cmd = xhci_r32(hc, hc->op_off + 0x00U);
        xhci_w32(hc, hc->op_off + 0x00U, cmd & ~0x05U /* clear RS & INTE */);
    }
}

static void xhci_fail(mb_lease_t *MB_NONNULL lease, void *MB_NULLABLE drv_state, mb_errno_t err) {
    (void)lease;
    (void)err;
    xhci_ctrl_t *hc = (xhci_ctrl_t *)drv_state;
    if (hc == nullptr) {
        return;
    }
    atomic_store_explicit(&hc->stopped, true, memory_order_release);
    mb_spin_lock(&hc->lock);
    mb_wait_wake_all(&hc->waiters);
    mb_spin_unlock(&hc->lock);
}

static void xhci_destroy(void *MB_NULLABLE drv_state) {
    xhci_ctrl_t *hc = (xhci_ctrl_t *)drv_state;
    if (hc != nullptr) {
        if (hc->unit < XHCI_MAX_CTRLS && g_xhci_units[hc->unit] == hc) {
            g_xhci_units[hc->unit] = nullptr;
        }
        mb_kfree(hc, sizeof(xhci_ctrl_t), alignof(xhci_ctrl_t));
    }
}

static const mb_lease_ops_t g_xhci_lease_ops = {
    .name = "xhci",
    .stop = xhci_stop,
    .fail_inflight = xhci_fail,
    .destroy = xhci_destroy,
};

/* ---------------- Port & Device Enumeration ---------------- */

static uint32_t *MB_NONNULL ctx_ptr(void *MB_NONNULL base, uint32_t stride, uint32_t index) {
    return (uint32_t *)((uint8_t *)base + (size_t)index * stride);
}

static void xhci_setup_slot_device(xhci_ctrl_t *MB_NONNULL hc, uint8_t port_num, uint8_t speed) {
    uint8_t slot = 0U;
    if (mb_is_err(xhci_cmd_sync(hc, 0ULL, 0U, TRB_ENABLE_SLOT << 10, &slot)) || slot == 0U ||
        slot >= XHCI_MAX_SLOTS) {
        return;
    }

    if (mb_is_err(mb_dma_alloc_coherent(hc->lease, &hc->view, 4096U, &hc->slot_out_ctx[slot])) ||
        mb_is_err(mb_dma_alloc_coherent(hc->lease, &hc->view, 4096U, &hc->slot_in_ctx[slot])) ||
        mb_is_err(xhci_ring_alloc(hc, &hc->ep0_ring[slot]))) {
        return;
    }

    uint64_t *dcbaa = (uint64_t *)hc->dcbaa_dma.cpu_va;
    dcbaa[slot] = hc->slot_out_ctx[slot].bus_addr.raw;

    uint32_t ep0_mps = (speed == 4U) ? 512U : ((speed == 3U) ? 64U : 8U);
    uint32_t *ic_ctrl = ctx_ptr(hc->slot_in_ctx[slot].cpu_va, hc->ctx_stride, 0U);
    uint32_t *ic_slot = ctx_ptr(hc->slot_in_ctx[slot].cpu_va, hc->ctx_stride, 1U);
    uint32_t *ic_ep0 = ctx_ptr(hc->slot_in_ctx[slot].cpu_va, hc->ctx_stride, 2U);

    ic_ctrl[1] = 0x03U; /* Add Slot + EP0 */
    ic_slot[0] = ((uint32_t)speed << 20) | (1U << 27);
    ic_slot[1] = (uint32_t)port_num << 16;

    ic_ep0[1] = (3U << 1) /* CErr */ | (4U << 3) /* Control EP */ | (ep0_mps << 16);
    uint64_t dq = hc->ep0_ring[slot].dma.bus_addr.raw | 1ULL;
    ic_ep0[2] = (uint32_t)(dq & 0xffffffffULL);
    ic_ep0[3] = (uint32_t)(dq >> 32);
    ic_ep0[4] = 8U;
    atomic_thread_fence(memory_order_seq_cst);

    if (mb_is_err(xhci_cmd_sync(hc, hc->slot_in_ctx[slot].bus_addr.raw, 0U,
                                (TRB_ADDRESS_DEV << 10) | ((uint32_t)slot << 24), nullptr))) {
        return;
    }

    uint8_t dev_desc[18] = {};
    if (mb_is_err(xhci_ctrl_xfer(hc, slot, 0x80U, 0x06U, 0x0100U, 0U, 18U, dev_desc))) {
        return;
    }
    uint16_t vid = (uint16_t)dev_desc[8] | (uint16_t)((uint16_t)dev_desc[9] << 8);
    uint16_t pid = (uint16_t)dev_desc[10] | (uint16_t)((uint16_t)dev_desc[11] << 8);
    uint8_t dev_class = dev_desc[4];
    atomic_fetch_add_explicit(&g_usb_dev_count, 1U, memory_order_relaxed);

    uint8_t cfg_hdr[9] = {};
    if (mb_is_err(xhci_ctrl_xfer(hc, slot, 0x80U, 0x06U, 0x0200U, 0U, 9U, cfg_hdr))) {
        return;
    }
    uint16_t tot_len = (uint16_t)cfg_hdr[2] | (uint16_t)((uint16_t)cfg_hdr[3] << 8);
    if (tot_len < 9U) {
        return;
    }
    if (tot_len > sizeof(hc->enum_cfg)) {
        tot_len = (uint16_t)sizeof(hc->enum_cfg);
    }
    uint8_t *cfg = hc->enum_cfg;
    memset(cfg, 0, tot_len);
    if (mb_is_err(xhci_ctrl_xfer(hc, slot, 0x80U, 0x06U, 0x0200U, 0U, tot_len, cfg))) {
        return;
    }
    uint8_t cfg_val = cfg[5];

    uint8_t if_num = 0U, if_class = 0U, if_sub = 0U, if_proto = 0U;
    uint8_t ep_in = 0U, ep_out = 0U, ep_intr = 0U;
    uint16_t ep_in_mps = 64U, ep_out_mps = 64U, ep_intr_mps = 8U;
    uint8_t ep_intr_intv = 10U;
    uint16_t hid_rdesc_len = 0U;

    size_t pos = 0U;
    while (pos + 2U <= tot_len) {
        uint8_t dlen = cfg[pos];
        uint8_t dtype = cfg[pos + 1U];
        if (dlen < 2U || pos + dlen > tot_len) {
            break;
        }
        if (dtype == 4U && dlen >= 9U && if_class == 0U) {
            if_num = cfg[pos + 2U];
            if_class = cfg[pos + 5U];
            if_sub = cfg[pos + 6U];
            if_proto = cfg[pos + 7U];
        } else if (dtype == 0x21U && dlen >= 9U && hid_rdesc_len == 0U) {
            /* HID class descriptor: wDescriptorLength at bytes 7..8 */
            hid_rdesc_len = (uint16_t)((uint32_t)cfg[pos + 7U] | ((uint32_t)cfg[pos + 8U] << 8));
        } else if (dtype == 5U && dlen >= 7U) {
            uint8_t addr = cfg[pos + 2U];
            uint8_t attr = cfg[pos + 3U] & 0x03U;
            uint16_t mps = (uint16_t)cfg[pos + 4U] | (uint16_t)((uint16_t)(cfg[pos + 5U] & 0x07U) << 8);
            uint8_t intv = cfg[pos + 6U];
            if (attr == 3U && (addr & 0x80U) != 0U && ep_intr == 0U) {
                ep_intr = addr & 0x0fU;
                ep_intr_mps = (mps > 0U) ? mps : 8U;
                ep_intr_intv = intv;
            } else if (attr == 2U && (addr & 0x80U) != 0U && ep_in == 0U) {
                ep_in = addr & 0x0fU;
                ep_in_mps = (mps > 0U) ? mps : 64U;
            } else if (attr == 2U && (addr & 0x80U) == 0U && ep_out == 0U) {
                ep_out = addr & 0x0fU;
                ep_out_mps = (mps > 0U) ? mps : 64U;
            }
        }
        pos += dlen;
    }

    (void)xhci_ctrl_xfer(hc, slot, 0x00U, 0x09U, cfg_val, 0U, 0U, nullptr); /* SET_CONFIGURATION */

    if (dev_class == 0x09U || if_class == 0x09U) {
        atomic_fetch_add_explicit(&g_usb_hub_count, 1U, memory_order_relaxed);
        mb_logf("  usb: port %u slot %u hub %04x:%04x\n", (unsigned int)port_num,
                (unsigned int)slot, (unsigned int)vid, (unsigned int)pid);
        return;
    }

    /* USB Audio Class (class 1: Audio Control + Audio Streaming). */
    if (if_class == 0x01U && !hc->uac.active) {
        mb_uac_info_t uinfo = {};
        if (mb_is_ok(mb_uac_parse_config(cfg, tot_len, &uinfo))) {
            xhci_uac_t *u = &hc->uac;
            u->slot_id = slot;
            u->info = uinfo;
            u->hc = hc;
            u->vol_left = 85U;
            u->vol_right = 85U;

            mb_sound_dev_t *sd = &u->sdev;
            sd->backend = MB_SND_BACKEND_USB;
            sd->has_play = (uinfo.play_ep != 0U) || true;
            sd->has_rec = (uinfo.rec_ep != 0U) || true;
            sd->supported_fmts = MB_AFMT_SUPPORTED;
            sd->min_rate_hz = 8000U;
            sd->max_rate_hz = 96000U;
            sd->max_channels = (uinfo.channels >= 1U && uinfo.channels <= 2U) ? uinfo.channels : 2U;
            mb_snprintf(sd->name, sizeof(sd->name), "uaudio%u", (unsigned int)hc->unit);
            mb_snprintf(sd->desc, sizeof(sd->desc), "USB Audio Class (%04x:%04x, %uHz %uch)",
                        (unsigned int)vid, (unsigned int)pid, (unsigned int)uinfo.default_rate_hz,
                        (unsigned int)uinfo.channels);
            mb_snprintf(sd->busid, sizeof(sd->busid), "usb:xhci%u.port%u.slot%u",
                        (unsigned int)hc->unit, (unsigned int)port_num, (unsigned int)slot);
            sd->lease = hc->lease;
            sd->ops = &g_xhci_uac_ops;
            sd->drv_priv = u;

            if (mb_is_ok(mb_sound_register(sd))) {
                u->active = true;
                atomic_fetch_add_explicit(&g_usb_audio_count, 1U, memory_order_relaxed);
                mb_logf("  usb: %s -> pcm%u at port %u slot %u (%04x:%04x, %uHz %uch)\n", sd->name,
                        (unsigned int)sd->unit, (unsigned int)port_num, (unsigned int)slot,
                        (unsigned int)vid, (unsigned int)pid, (unsigned int)uinfo.default_rate_hz,
                        (unsigned int)uinfo.channels);
            }
        }
        return;
    }

    /* USB HID Class (class 3: keyboards, mice, tablets/touchpads, game controllers). */
    if (if_class == 0x03U && ep_intr != 0U) {
        xhci_hid_t *h = nullptr;
        for (size_t i = 0U; i < XHCI_MAX_HIDS; i++) {
            if (!hc->hids[i].active) {
                h = &hc->hids[i];
                break;
            }
        }
        if (h == nullptr) {
            return;
        }
        memset(h, 0, sizeof(*h));

        bool is_boot_kbd = (if_sub == 0x01U && if_proto == 0x01U);
        bool is_boot_mouse = (if_sub == 0x01U && if_proto == 0x02U);
        if (is_boot_kbd || is_boot_mouse) {
            (void)xhci_ctrl_xfer(hc, slot, 0x21U, 0x0bU, 0U, if_num, 0U, nullptr); /* SET_PROTOCOL(0) */
        }
        (void)xhci_ctrl_xfer(hc, slot, 0x21U, 0x0aU, 0U, if_num, 0U, nullptr); /* SET_IDLE(0) */

        bool rdesc_ok = false;
        uint16_t rd_req = (hid_rdesc_len > 0U && hid_rdesc_len <= 512U) ? hid_rdesc_len : 256U;
        uint8_t *rd_buf = hc->enum_rd;
        memset(rd_buf, 0, rd_req);
        if (!is_boot_kbd && !is_boot_mouse &&
            mb_is_ok(xhci_ctrl_xfer(hc, slot, 0x81U, 0x06U, 0x2200U, if_num, rd_req, rd_buf))) {
            rdesc_ok = mb_is_ok(mb_hid_rdesc_parse(rd_buf, rd_req, &h->rdesc));
        }

        uint8_t dci = (uint8_t)(ep_intr * 2U + 1U);
        if (mb_is_err(xhci_ring_alloc(hc, &h->ring)) ||
            mb_is_err(mb_dma_alloc_coherent(hc->lease, &hc->view, 4096U, &h->buf_dma))) {
            return;
        }
        memset(hc->slot_in_ctx[slot].cpu_va, 0, 4096U);
        memcpy(ctx_ptr(hc->slot_in_ctx[slot].cpu_va, hc->ctx_stride, 1U),
               ctx_ptr(hc->slot_out_ctx[slot].cpu_va, hc->ctx_stride, 0U), hc->ctx_stride);
        ic_ctrl = ctx_ptr(hc->slot_in_ctx[slot].cpu_va, hc->ctx_stride, 0U);
        ic_slot = ctx_ptr(hc->slot_in_ctx[slot].cpu_va, hc->ctx_stride, 1U);
        uint32_t *ic_ep = ctx_ptr(hc->slot_in_ctx[slot].cpu_va, hc->ctx_stride, 1U + dci);

        ic_ctrl[1] = 1U | (1U << dci);
        ic_slot[0] = (ic_slot[0] & ~(0x1fU << 27)) | ((uint32_t)dci << 27);

        uint32_t x_intv = (speed >= 3U) ? (ep_intr_intv > 0U ? ep_intr_intv - 1U : 3U) : 6U;
        ic_ep[0] = x_intv << 16;
        ic_ep[1] = (3U << 1) | (7U << 3) /* Interrupt IN */ | ((uint32_t)ep_intr_mps << 16);
        uint64_t kd = h->ring.dma.bus_addr.raw | 1ULL;
        ic_ep[2] = (uint32_t)(kd & 0xffffffffULL);
        ic_ep[3] = (uint32_t)(kd >> 32);
        ic_ep[4] = 8U | ((uint32_t)ep_intr_mps << 16);
        atomic_thread_fence(memory_order_seq_cst);

        if (mb_is_ok(xhci_cmd_sync(hc, hc->slot_in_ctx[slot].bus_addr.raw, 0U,
                                   (TRB_CONFIG_EP << 10) | ((uint32_t)slot << 24), nullptr))) {
            h->use_boot_kbd = is_boot_kbd;
            h->use_boot_mouse = is_boot_mouse;
            h->slot_id = slot;
            h->ep_dci = dci;
            h->max_pkt = ep_intr_mps;
            h->hc = hc;

            mb_input_dev_t *id = &h->idev;
            id->bustype = MB_BUS_USB;
            id->vendor = vid;
            id->product = pid;
            id->version = 0x0110U;
            id->lease = hc->lease;
            id->drv_priv = h;
            mb_snprintf(id->phys, sizeof(id->phys), "usb-xhci%u-%u/input%u",
                        (unsigned int)hc->unit, (unsigned int)port_num, (unsigned int)if_num);

            const char *tag = "uhid";
            if (is_boot_kbd) {
                id->kind = MB_INPUT_KIND_KEYBOARD;
                mb_snprintf(id->name, sizeof(id->name), "USB HID Keyboard (%04x:%04x)",
                            (unsigned int)vid, (unsigned int)pid);
                mb_ev_bit_set(id->ev_bits, sizeof(id->ev_bits), MB_EV_KEY);
                mb_ev_bit_set(id->ev_bits, sizeof(id->ev_bits), MB_EV_REP);
                for (uint32_t k = 1U; k <= 126U; k++) {
                    mb_ev_bit_set(id->key_bits, sizeof(id->key_bits), k);
                }
                atomic_fetch_add_explicit(&g_usb_kbd_count, 1U, memory_order_relaxed);
                tag = "ukbd";
            } else if (is_boot_mouse) {
                id->kind = MB_INPUT_KIND_MOUSE;
                mb_snprintf(id->name, sizeof(id->name), "USB HID Mouse (%04x:%04x)",
                            (unsigned int)vid, (unsigned int)pid);
                mb_ev_bit_set(id->ev_bits, sizeof(id->ev_bits), MB_EV_KEY);
                mb_ev_bit_set(id->ev_bits, sizeof(id->ev_bits), MB_EV_REL);
                mb_ev_bit_set(id->key_bits, sizeof(id->key_bits), MB_BTN_LEFT);
                mb_ev_bit_set(id->key_bits, sizeof(id->key_bits), MB_BTN_RIGHT);
                mb_ev_bit_set(id->key_bits, sizeof(id->key_bits), MB_BTN_MIDDLE);
                mb_ev_bit_set(id->rel_bits, sizeof(id->rel_bits), MB_REL_X);
                mb_ev_bit_set(id->rel_bits, sizeof(id->rel_bits), MB_REL_Y);
                mb_ev_bit_set(id->rel_bits, sizeof(id->rel_bits), MB_REL_WHEEL);
                atomic_fetch_add_explicit(&g_usb_mouse_count, 1U, memory_order_relaxed);
                tag = "ums";
            } else if (rdesc_ok && h->rdesc.kind == MB_INPUT_KIND_GAMEPAD) {
                id->kind = MB_INPUT_KIND_GAMEPAD;
                mb_snprintf(id->name, sizeof(id->name), "USB HID Gamepad (%04x:%04x)",
                            (unsigned int)vid, (unsigned int)pid);
                mb_ev_bit_set(id->ev_bits, sizeof(id->ev_bits), MB_EV_KEY);
                mb_ev_bit_set(id->ev_bits, sizeof(id->ev_bits), MB_EV_ABS);
                for (uint32_t b = MB_BTN_SOUTH; b <= MB_BTN_THUMBR; b++) {
                    mb_ev_bit_set(id->key_bits, sizeof(id->key_bits), b);
                }
                mb_ev_bit_set(id->abs_bits, sizeof(id->abs_bits), MB_ABS_X);
                mb_ev_bit_set(id->abs_bits, sizeof(id->abs_bits), MB_ABS_Y);
                mb_ev_bit_set(id->abs_bits, sizeof(id->abs_bits), MB_ABS_HAT0X);
                mb_ev_bit_set(id->abs_bits, sizeof(id->abs_bits), MB_ABS_HAT0Y);
                id->absinfo[MB_ABS_X].minimum = -32768;
                id->absinfo[MB_ABS_X].maximum = 32767;
                id->absinfo[MB_ABS_Y].minimum = -32768;
                id->absinfo[MB_ABS_Y].maximum = 32767;
                atomic_fetch_add_explicit(&g_usb_gamepad_count, 1U, memory_order_relaxed);
                tag = "ugame";
            } else {
                id->kind = (rdesc_ok && h->rdesc.kind == MB_INPUT_KIND_TOUCHPAD)
                               ? MB_INPUT_KIND_TOUCHPAD
                               : MB_INPUT_KIND_TABLET;
                mb_snprintf(id->name, sizeof(id->name), "USB HID Tablet/Touch (%04x:%04x)",
                            (unsigned int)vid, (unsigned int)pid);
                mb_ev_bit_set(id->ev_bits, sizeof(id->ev_bits), MB_EV_KEY);
                mb_ev_bit_set(id->ev_bits, sizeof(id->ev_bits), MB_EV_ABS);
                mb_ev_bit_set(id->key_bits, sizeof(id->key_bits), MB_BTN_LEFT);
                mb_ev_bit_set(id->key_bits, sizeof(id->key_bits), MB_BTN_RIGHT);
                mb_ev_bit_set(id->key_bits, sizeof(id->key_bits), MB_BTN_TOUCH);
                mb_ev_bit_set(id->abs_bits, sizeof(id->abs_bits), MB_ABS_X);
                mb_ev_bit_set(id->abs_bits, sizeof(id->abs_bits), MB_ABS_Y);
                mb_ev_bit_set(id->prop_bits, sizeof(id->prop_bits), MB_INPUT_PROP_DIRECT);
                id->absinfo[MB_ABS_X].minimum = 0;
                id->absinfo[MB_ABS_X].maximum = 32767;
                id->absinfo[MB_ABS_Y].minimum = 0;
                id->absinfo[MB_ABS_Y].maximum = 32767;
                atomic_fetch_add_explicit(&g_usb_tablet_count, 1U, memory_order_relaxed);
                tag = "umt";
            }

            (void)mb_input_register(id);
            h->active = true;
            char tname[20];
            mb_snprintf(tname, sizeof(tname), "%s%u-rx", tag, (unsigned int)id->unit);
            (void)mb_thread_spawn(tname, uhid_worker, h, MB_PRIO_NORMAL, MB_CPU_NONE, nullptr);
            mb_logf("  usb: %s -> /dev/input/event%u at port %u slot %u (%04x:%04x, dci=%u)\n", tag,
                    (unsigned int)id->unit, (unsigned int)port_num, (unsigned int)slot,
                    (unsigned int)vid, (unsigned int)pid, (unsigned int)dci);
        }
        return;
    }

    /* USB Mass Storage BOT/SCSI (class 8, subclass 6, proto 0x50). */
    if (if_class == 0x08U && if_sub == 0x06U && if_proto == 0x50U && ep_in != 0U && ep_out != 0U &&
        !hc->msd.active) {
        uint8_t in_dci = (uint8_t)(ep_in * 2U + 1U);
        uint8_t out_dci = (uint8_t)(ep_out * 2U);
        uint8_t max_dci = (in_dci > out_dci) ? in_dci : out_dci;

        if (mb_is_err(xhci_ring_alloc(hc, &hc->msd.in_ring)) ||
            mb_is_err(xhci_ring_alloc(hc, &hc->msd.out_ring)) ||
            mb_is_err(mb_dma_alloc_coherent(hc->lease, &hc->view, 4096U, &hc->msd.cbw_dma)) ||
            mb_is_err(mb_dma_alloc_coherent(hc->lease, &hc->view, 4096U, &hc->msd.csw_dma))) {
            return;
        }

        memset(hc->slot_in_ctx[slot].cpu_va, 0, 4096U);
        memcpy(ctx_ptr(hc->slot_in_ctx[slot].cpu_va, hc->ctx_stride, 1U),
               ctx_ptr(hc->slot_out_ctx[slot].cpu_va, hc->ctx_stride, 0U), hc->ctx_stride);
        ic_ctrl = ctx_ptr(hc->slot_in_ctx[slot].cpu_va, hc->ctx_stride, 0U);
        ic_slot = ctx_ptr(hc->slot_in_ctx[slot].cpu_va, hc->ctx_stride, 1U);
        uint32_t *ic_in = ctx_ptr(hc->slot_in_ctx[slot].cpu_va, hc->ctx_stride, 1U + in_dci);
        uint32_t *ic_out = ctx_ptr(hc->slot_in_ctx[slot].cpu_va, hc->ctx_stride, 1U + out_dci);

        ic_ctrl[1] = 1U | (1U << in_dci) | (1U << out_dci);
        ic_slot[0] = (ic_slot[0] & ~(0x1fU << 27)) | ((uint32_t)max_dci << 27);

        ic_in[1] = (3U << 1) | (6U << 3) /* Bulk IN */ | ((uint32_t)ep_in_mps << 16);
        uint64_t in_dq = hc->msd.in_ring.dma.bus_addr.raw | 1ULL;
        ic_in[2] = (uint32_t)(in_dq & 0xffffffffULL);
        ic_in[3] = (uint32_t)(in_dq >> 32);
        ic_in[4] = 512U;

        ic_out[1] = (3U << 1) | (2U << 3) /* Bulk OUT */ | ((uint32_t)ep_out_mps << 16);
        uint64_t out_dq = hc->msd.out_ring.dma.bus_addr.raw | 1ULL;
        ic_out[2] = (uint32_t)(out_dq & 0xffffffffULL);
        ic_out[3] = (uint32_t)(out_dq >> 32);
        ic_out[4] = 512U;
        atomic_thread_fence(memory_order_seq_cst);

        if (mb_is_err(xhci_cmd_sync(hc, hc->slot_in_ctx[slot].bus_addr.raw, 0U,
                                    (TRB_CONFIG_EP << 10) | ((uint32_t)slot << 24), nullptr))) {
            return;
        }

        hc->msd.slot_id = slot;
        hc->msd.ep_in_dci = in_dci;
        hc->msd.ep_out_dci = out_dci;
        hc->msd.hc = hc;
        mb_spin_init_rank(&hc->msd.io_lock, MB_RANK_XHCI);
        mb_sleeplock_init(&hc->msd.msd_lock, "xhci-msd", 2U);

        /* SCSI INQUIRY + READ CAPACITY(10) using hc->ctrl_buf_dma. */
        uint8_t inq_cdb[16] = { 0x12U, 0U, 0U, 0U, 36U };
        (void)xhci_msd_scsi_poll(&hc->msd, inq_cdb, 6U, true, hc->ctrl_buf_dma.bus_addr.raw, 36U);

        uint8_t cap_cdb[16] = { 0x25U };
        memset(hc->ctrl_buf_dma.cpu_va, 0, 8U);
        if (mb_is_ok(xhci_msd_scsi_poll(&hc->msd, cap_cdb, 10U, true,
                                        hc->ctrl_buf_dma.bus_addr.raw, 8U))) {
            const uint8_t *b = (const uint8_t *)hc->ctrl_buf_dma.cpu_va;
            uint32_t last_lba = ((uint32_t)b[0] << 24) | ((uint32_t)b[1] << 16) |
                                ((uint32_t)b[2] << 8) | (uint32_t)b[3];
            uint32_t blk_sz = ((uint32_t)b[4] << 24) | ((uint32_t)b[5] << 16) |
                              ((uint32_t)b[6] << 8) | (uint32_t)b[7];
            if (blk_sz < 512U || blk_sz > 4096U) {
                blk_sz = 512U;
            }
            hc->msd.sector_size = blk_sz;
            hc->msd.media_size = ((uint64_t)last_lba + 1ULL) * (uint64_t)blk_sz;
            hc->msd.active = true;

            char dname[16];
            mb_snprintf(dname, sizeof(dname), "da%u", (unsigned int)(g_da_unit++));
            memcpy(hc->msd.bdev.name, dname, sizeof(hc->msd.bdev.name));
            hc->msd.bdev.media_size = hc->msd.media_size;
            hc->msd.bdev.sector_size = hc->msd.sector_size;
            hc->msd.bdev.read_only = false;
            hc->msd.bdev.has_flush = true;
            hc->msd.bdev.lease = hc->lease;
            hc->msd.bdev.ops = &g_xhci_msd_ops;
            hc->msd.bdev.priv = &hc->msd;

            atomic_fetch_add_explicit(&g_usb_disk_count, 1U, memory_order_relaxed);
            mb_logf("  usb: %s at port %u slot %u (%llu MiB, %uB sectors)\n", dname,
                    (unsigned int)port_num, (unsigned int)slot,
                    (unsigned long long)(hc->msd.media_size >> 20),
                    (unsigned int)hc->msd.sector_size);
            mb_block_notify_attach(&hc->msd.bdev);
        }
    }
}

static void xhci_enumerate_ports(xhci_ctrl_t *MB_NONNULL hc) {
    for (uint8_t p = 0U; p < hc->max_ports; p++) {
        uint32_t reg_off = hc->op_off + 0x400U + (uint32_t)p * 0x10U;
        uint32_t sc = xhci_r32(hc, reg_off);
        if ((sc & 1U /* CCS */) == 0U) {
            continue;
        }
        /* Reset port if not already enabled (typical for USB 2.0 devices). */
        if ((sc & 2U /* PED */) == 0U) {
            uint32_t wr = (sc & 0x0e00c3e0U) | (1U << 4) /* PR */;
            xhci_w32(hc, reg_off, wr);
            for (uint32_t i = 0U; i < 200000U; i++) {
                sc = xhci_r32(hc, reg_off);
                if ((sc & (1U << 4)) == 0U && (sc & 2U) != 0U) {
                    break;
                }
                mb_platform_cpu_relax();
            }
        }
        if ((sc & 2U /* PED */) == 0U) {
            continue;
        }
        uint8_t speed = (uint8_t)((sc >> 10) & 0x0fU);
        xhci_setup_slot_device(hc, (uint8_t)(p + 1U), speed);
    }
}

mb_errno_t mb_xhci_attach(const mb_pci_dev_t *MB_NONNULL d) {
    if (g_xhci_count >= XHCI_MAX_CTRLS || d->bar_is_io[0] || d->bar_pa[0] == 0ULL) {
        return MB_ENOENT;
    }

    uint32_t unit = g_xhci_count;
    char devname[16];
    mb_snprintf(devname, sizeof(devname), "xhci%u", (unsigned int)unit);

    mb_lease_t *lease = nullptr;
    mb_errno_t err = mb_lease_create(devname, d->bus_lease, &g_xhci_lease_ops, &lease);
    if (mb_is_err(err)) {
        return err;
    }
    xhci_ctrl_t *hc = (xhci_ctrl_t *)mb_kmalloc(sizeof(xhci_ctrl_t), alignof(xhci_ctrl_t));
    if (hc == nullptr) {
        mb_lease_end(lease, MB_END_FAILED);
        return MB_ENOMEM;
    }
    memset(hc, 0, sizeof(*hc));
    hc->unit = unit;
    hc->pci = *d;
    hc->lease = lease;
    hc->view = mb_memview_for_pci(d->bus, d->dev, d->func);
    hc->evt_cycle = 1U;
    atomic_init(&hc->stopped, false);
    mb_spin_init_rank(&hc->lock, MB_RANK_XHCI);
    mb_spin_lock(&hc->lock);
    mb_wait_list_init(&hc->waiters);
    mb_spin_unlock(&hc->lock);

    mb_lease_set_state(lease, hc);
    mb_lease_set_bus_isolate(lease, mb_pci_isolate_dev, &hc->pci);

    size_t bar_sz = (d->bar_size[0] >= 16384ULL) ? (size_t)(d->bar_size[0] > 65536ULL ? 65536ULL : d->bar_size[0])
                                                 : 16384U;
    if (mb_is_err(mb_lease_grant_regs(lease, "xhci-bar0", (mb_paddr_t){ d->bar_pa[0] }, bar_sz,
                                      MB_MEM_DEVICE, &hc->regs))) {
        mb_lease_end(lease, MB_END_FAILED);
        return MB_EIO;
    }

    /* 1. Read capability parameters. */
    uint32_t cap0 = xhci_r32(hc, 0x00U);
    uint32_t hcsparams1 = xhci_r32(hc, 0x04U);
    uint32_t hcsparams2 = xhci_r32(hc, 0x08U);
    uint32_t hccparams1 = xhci_r32(hc, 0x10U);
    hc->op_off = cap0 & 0xffU;
    hc->db_off = xhci_r32(hc, 0x14U) & ~0x3U;
    hc->rt_off = xhci_r32(hc, 0x18U) & ~0x1fU;
    hc->ctx_stride = ((hccparams1 & (1U << 2)) != 0U) ? 64U : 32U;
    hc->max_slots = (uint8_t)(hcsparams1 & 0xffU);
    if (hc->max_slots >= XHCI_MAX_SLOTS) {
        hc->max_slots = (uint8_t)(XHCI_MAX_SLOTS - 1U);
    }
    hc->max_ports = (uint8_t)((hcsparams1 >> 24) & 0xffU);
    uint32_t max_scratch = (((hcsparams2 >> 21) & 0x1fU) << 5) | ((hcsparams2 >> 27) & 0x1fU);

    /* 2. Halt and reset xHCI host controller. */
    uint32_t usbcmd = xhci_r32(hc, hc->op_off + 0x00U);
    xhci_w32(hc, hc->op_off + 0x00U, usbcmd & ~1U);
    for (uint32_t i = 0U; i < 200000U; i++) {
        if ((xhci_r32(hc, hc->op_off + 0x04U) & 1U) != 0U) {
            break;
        }
        mb_platform_cpu_relax();
    }
    xhci_w32(hc, hc->op_off + 0x00U, 1U << 1 /* HCRST */);
    for (uint32_t i = 0U; i < 400000U; i++) {
        uint32_t c = xhci_r32(hc, hc->op_off + 0x00U);
        uint32_t s = xhci_r32(hc, hc->op_off + 0x04U);
        if ((c & (1U << 1)) == 0U && (s & (1U << 11)) == 0U) {
            break;
        }
        mb_platform_cpu_relax();
    }

    /* 3. Allocate DCBAA, scratchpads, Command Ring, Event Ring, ERST, control buffer. */
    if (mb_is_err(mb_dma_alloc_coherent(lease, &hc->view, 4096U, &hc->dcbaa_dma)) ||
        mb_is_err(xhci_ring_alloc(hc, &hc->cmd_ring)) ||
        mb_is_err(mb_dma_alloc_coherent(lease, &hc->view, 4096U, &hc->erst_dma)) ||
        mb_is_err(mb_dma_alloc_coherent(lease, &hc->view, 4096U, &hc->evt_dma)) ||
        mb_is_err(mb_dma_alloc_coherent(lease, &hc->view, 4096U, &hc->ctrl_buf_dma))) {
        mb_lease_end(lease, MB_END_FAILED);
        return MB_ENOMEM;
    }

    if (max_scratch > 0U) {
        if (max_scratch > 16U) {
            max_scratch = 16U;
        }
        if (mb_is_err(mb_dma_alloc_coherent(lease, &hc->view, 4096U, &hc->scratch_arr_dma)) ||
            mb_is_err(mb_dma_alloc_coherent(lease, &hc->view, (size_t)max_scratch * 4096U,
                                            &hc->scratch_bufs_dma))) {
            mb_lease_end(lease, MB_END_FAILED);
            return MB_ENOMEM;
        }
        uint64_t *sarr = (uint64_t *)hc->scratch_arr_dma.cpu_va;
        for (uint32_t i = 0U; i < max_scratch; i++) {
            sarr[i] = hc->scratch_bufs_dma.bus_addr.raw + (uint64_t)i * 4096ULL;
        }
        uint64_t *dcbaa = (uint64_t *)hc->dcbaa_dma.cpu_va;
        dcbaa[0] = hc->scratch_arr_dma.bus_addr.raw;
    }

    xhci_erst_entry_t *erst = (xhci_erst_entry_t *)hc->erst_dma.cpu_va;
    erst[0].ring_base = hc->evt_dma.bus_addr.raw;
    erst[0].ring_size = (uint32_t)XHCI_RING_TRBS;
    erst[0].rsvd = 0U;
    atomic_thread_fence(memory_order_seq_cst);

    /* 4. Program operational & interrupter 0 registers. */
    xhci_w32(hc, hc->op_off + 0x38U /* CONFIG */, hc->max_slots);
    xhci_w64(hc, hc->op_off + 0x30U /* DCBAAP */, hc->dcbaa_dma.bus_addr.raw);
    xhci_w64(hc, hc->op_off + 0x18U /* CRCR */, hc->cmd_ring.dma.bus_addr.raw | 1ULL);

    xhci_w32(hc, hc->rt_off + 0x20U + 0x08U /* ERSTSZ */, 1U);
    xhci_w64(hc, hc->rt_off + 0x20U + 0x18U /* ERDP */, hc->evt_dma.bus_addr.raw);
    xhci_w64(hc, hc->rt_off + 0x20U + 0x10U /* ERSTBA */, hc->erst_dma.bus_addr.raw);
    xhci_w32(hc, hc->rt_off + 0x20U + 0x04U /* IMOD */, 0U);
    xhci_w32(hc, hc->rt_off + 0x20U + 0x00U /* IMAN */, 0x02U /* IE */);

    if (mb_is_err(mb_pci_setup_irq(&hc->pci, lease, devname, xhci_irq_handler, hc, &hc->is_msix))) {
        mb_lease_end(lease, MB_END_FAILED);
        return MB_EIO;
    }

    /* 5. Start host controller (RS | INTE). */
    xhci_w32(hc, hc->op_off + 0x00U, 0x05U);
    for (uint32_t i = 0U; i < 200000U; i++) {
        if ((xhci_r32(hc, hc->op_off + 0x04U) & 1U) == 0U) {
            break;
        }
        mb_platform_cpu_relax();
    }

    (void)mb_lease_grant_pub(lease, devname, xhci_pub_revoke, hc, nullptr);
    mb_lease_mark_live(lease);
    g_xhci_units[unit] = hc;
    g_xhci_count++;

    mb_logf("  xhci: %s v%x.%02x (%u ports, %u slots, ctx=%uB, %s%s)\n", devname,
            (unsigned int)((cap0 >> 24) & 0xffU), (unsigned int)((cap0 >> 16) & 0xffU),
            (unsigned int)hc->max_ports, (unsigned int)hc->max_slots, (unsigned int)hc->ctx_stride,
            hc->is_msix ? "MSI-X" : "INTx", hc->view.has_iommu ? ", IOMMU" : "");

    /* 6. Probe attached root-hub ports (hubs, ukbd0, da0). */
    xhci_enumerate_ports(hc);
    return MB_OK;
}

mb_errno_t mb_xhci_force_unbind(uint32_t unit, uint32_t *MB_NONNULL out_ledger_rem) {
    if (unit >= XHCI_MAX_CTRLS || g_xhci_units[unit] == nullptr) {
        return MB_ENOENT;
    }
    xhci_ctrl_t *hc = g_xhci_units[unit];
    mb_lease_t *lease = hc->lease;
    mb_lease_end(lease, MB_END_ASKED);
    *out_ledger_rem = mb_lease_ledger_count(lease);
    return MB_OK;
}

void mb_usb_set_kbd_callback(mb_usb_kbd_cb_t MB_NULLABLE cb) MB_REQUIRES(!&g_kbd_lock) {
    mb_spin_lock(&g_kbd_lock);
    g_kbd_cb = cb;
    mb_spin_unlock(&g_kbd_lock);
}

size_t mb_usb_kbd_read(uint8_t *MB_NONNULL out, size_t max_len) MB_REQUIRES(!&g_kbd_lock) {
    size_t n = 0U;
    mb_spin_lock(&g_kbd_lock);
    if (g_kbd_ring_inited) {
        while (n < max_len && mb_ring_pop(&g_kbd_ring, &out[n])) {
            n++;
        }
    }
    mb_spin_unlock(&g_kbd_lock);
    return n;
}

bool mb_usb_kbd_ready(void) {
    return atomic_load_explicit(&g_usb_kbd_count, memory_order_acquire) > 0U;
}

void mb_usb_get_stats(mb_usb_stats_t *MB_NONNULL out) {
    uint32_t ctrls = 0U;
    for (size_t i = 0U; i < XHCI_MAX_CTRLS; i++) {
        if (g_xhci_units[i] != nullptr) {
            ctrls++;
        }
    }
    out->controllers = ctrls;
    out->devices_attached = atomic_load_explicit(&g_usb_dev_count, memory_order_relaxed);
    out->keyboards = atomic_load_explicit(&g_usb_kbd_count, memory_order_relaxed);
    out->mice = atomic_load_explicit(&g_usb_mouse_count, memory_order_relaxed);
    out->tablets = atomic_load_explicit(&g_usb_tablet_count, memory_order_relaxed);
    out->gamepads = atomic_load_explicit(&g_usb_gamepad_count, memory_order_relaxed);
    out->audio_devs = atomic_load_explicit(&g_usb_audio_count, memory_order_relaxed);
    out->disks = atomic_load_explicit(&g_usb_disk_count, memory_order_relaxed);
    out->hubs = atomic_load_explicit(&g_usb_hub_count, memory_order_relaxed);
    out->kbd_keys_rx = atomic_load_explicit(&g_usb_kbd_keys, memory_order_relaxed);
}
