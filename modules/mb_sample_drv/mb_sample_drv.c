/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026, James R Kane */
/*
 * Native C23 loadable driver module (mb_sample_drv.ko).
 * Publishes lease-gated /dev/mb_kmod0 (concurrent read/write/ioctl/poll under
 * multi-threaded load), registers a dynamic PCI driver hook, and exports
 * mb_sample_drv_ping() for dependent .ko modules & kldsym(2).
 * Zero raw-boundary lines.
 */

#include <core/kld.h>
#include <core/lease.h>
#include <core/mem.h>
#include <drivers/pci.h>
#include <mb/log.h>
#include <mb/mem.h>
#include <mb/sync.h>
#include <mb_module_abi.h>
#include <services/vfs.h>

/* Sample ioctl command matching FreeBSD _IOWR('K', 1, uint32_t) = 0xc0044b01. */
constexpr uint64_t MB_KMOD_IOC_PING = 0xc0044b01ULL;

typedef struct {
    mb_spinlock_t lock;
    uint32_t io_ops MB_GUARDED_BY(lock);
    uint32_t last_len MB_GUARDED_BY(lock);
    uint8_t data[256] MB_GUARDED_BY(lock);
} sample_drv_state_t;

static atomic_uint_least32_t g_ping_calls = 0U;

MB_MODULE_EXPORT uint32_t mb_sample_drv_ping(uint32_t input);
MB_MODULE_EXPORT uint32_t mb_sample_drv_ping(uint32_t input) {
    uint32_t n = atomic_fetch_add_explicit(&g_ping_calls, 1U, memory_order_acq_rel) + 1U;
    return (input ^ 0x5a5a0000U) + n;
}

static mb_errno_t kmod_read(void *MB_NULLABLE priv, uint64_t offset, void *MB_NONNULL buf,
                            size_t len, size_t *MB_NONNULL out_read,
                            mb_sleepable_t *MB_NONNULL ctx) {
    (void)offset;
    (void)ctx;
    sample_drv_state_t *st = (sample_drv_state_t *)priv;
    if (st == nullptr) {
        return MB_ENXIO;
    }
    mb_spin_lock(&st->lock);
    st->io_ops++;
    size_t avail = st->last_len;
    size_t n = (avail < len) ? avail : len;
    if (n > 0U) {
        memcpy(buf, st->data, n);
    }
    mb_spin_unlock(&st->lock);
    *out_read = n;
    return MB_OK;
}

static mb_errno_t kmod_write(void *MB_NULLABLE priv, uint64_t offset, const void *MB_NONNULL buf,
                             size_t len, size_t *MB_NONNULL out_written,
                             mb_sleepable_t *MB_NONNULL ctx) {
    (void)offset;
    (void)ctx;
    sample_drv_state_t *st = (sample_drv_state_t *)priv;
    if (st == nullptr) {
        return MB_ENXIO;
    }
    size_t n = (len < sizeof(st->data)) ? len : sizeof(st->data);
    mb_spin_lock(&st->lock);
    st->io_ops++;
    if (n > 0U) {
        memcpy(st->data, buf, n);
    }
    st->last_len = (uint32_t)n;
    mb_spin_unlock(&st->lock);
    *out_written = len;
    return MB_OK;
}

static mb_errno_t kmod_ioctl(void *MB_NULLABLE priv, uint64_t cmd, void *MB_NULLABLE arg,
                             size_t arg_len, mb_sleepable_t *MB_NONNULL ctx) {
    (void)ctx;
    sample_drv_state_t *st = (sample_drv_state_t *)priv;
    if (st == nullptr) {
        return MB_ENXIO;
    }
    if (cmd == MB_KMOD_IOC_PING && arg != nullptr && arg_len == sizeof(uint32_t)) {
        uint32_t val = 0U;
        memcpy(&val, arg, sizeof(val));
        mb_spin_lock(&st->lock);
        st->io_ops++;
        uint32_t ops = st->io_ops;
        mb_spin_unlock(&st->lock);
        uint32_t resp = (val + 1U) ^ (ops & 0xffU);
        memcpy(arg, &resp, sizeof(resp));
        return MB_OK;
    }
    return MB_ENOTTY;
}

static uint16_t kmod_poll(void *MB_NULLABLE priv, uint16_t events) {
    (void)priv;
    return (uint16_t)(events & (MB_POLLIN | MB_POLLOUT));
}

static const mb_cdev_ops_t g_kmod_cdev_ops = {
    .read = kmod_read,
    .write = kmod_write,
    .ioctl = kmod_ioctl,
    .poll = kmod_poll,
};

/* Dynamic PCI driver matcher (matches synthetic vendor 0x1b36:0xdead, proving PCI hook path). */
static bool sample_pci_match(const mb_pci_dev_t *MB_NONNULL dev) {
    return dev->vendor_id == 0x1b36U && dev->device_id == 0xdeadU;
}

static mb_errno_t sample_pci_attach(const mb_pci_dev_t *MB_NONNULL dev,
                                    mb_lease_t *MB_NONNULL parent_lease,
                                    mb_lease_t *MB_NULLABLE *MB_NULLABLE out_dev_lease) {
    (void)dev;
    (void)parent_lease;
    if (out_dev_lease != nullptr) {
        *out_dev_lease = nullptr;
    }
    return MB_ENODEV;
}

static const mb_pci_driver_ops_t g_sample_pci_ops = {
    .name = "mb_sample_pci",
    .match = sample_pci_match,
    .attach = sample_pci_attach,
};

static mb_errno_t sample_attach(mb_lease_t *MB_NONNULL lease,
                                void *MB_NULLABLE *MB_NONNULL out_priv) {
    sample_drv_state_t *st =
        (sample_drv_state_t *)mb_kmalloc(sizeof(*st), alignof(sample_drv_state_t));
    if (st == nullptr) {
        return MB_ENOMEM;
    }
    memset(st, 0, sizeof(*st));
    mb_spin_init_rank(&st->lock, MB_RANK_DEVCTL);
    static const char k_init[] = "mb_sample_drv ready\n";
    mb_spin_lock(&st->lock);
    memcpy(st->data, k_init, sizeof(k_init) - 1U);
    st->last_len = (uint32_t)(sizeof(k_init) - 1U);
    mb_spin_unlock(&st->lock);

    mb_errno_t err = mb_devfs_register_cdev("mb_kmod0", 0666U, &g_kmod_cdev_ops, st, lease);
    if (mb_is_err(err)) {
        mb_kfree(st, sizeof(*st), alignof(sample_drv_state_t));
        return err;
    }
    *out_priv = st;
    mb_logf("  mb_sample_drv: attached /dev/mb_kmod0\n");
    return MB_OK;
}

static void sample_detach(mb_lease_t *MB_NONNULL lease, void *MB_NULLABLE priv) {
    (void)lease;
    sample_drv_state_t *st = (sample_drv_state_t *)priv;
    if (st != nullptr) {
        mb_spin_lock(&st->lock);
        uint32_t ops = st->io_ops;
        mb_spin_unlock(&st->lock);
        mb_logf("  mb_sample_drv: detached /dev/mb_kmod0 (total_ops=%u)\n", (unsigned int)ops);
        mb_kfree(st, sizeof(*st), alignof(sample_drv_state_t));
    }
}

static const mb_module_ops_t g_sample_ops = {
    .attach = sample_attach,
    .quiesce = nullptr,
    .detach = sample_detach,
};

MB_MODULE_DEFINE("mb_sample_drv", 1U, MB_MOD_DRIVER, &g_sample_ops, &g_sample_pci_ops,
                 .dep_count = 0U);
