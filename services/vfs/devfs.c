/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026, James R Kane */
/*
 * Device filesystem (/dev): console, ttyu0, tty/ctty, ttyv0..7, pts/N, fd/N,
 * null, zero, random (wired to virtio-rng), urandom, klog, devctl, devctl2,
 * pci, geom.ctl, plus dynamic GEOM disk/partition/label nodes.
 * Zero raw-boundary lines.
 */

#include <arch/platform.h>
#include <core/mem.h>
#include <drivers/accel.h>
#include <drivers/input.h>
#include <drivers/rng.h>
#include <drivers/sound.h>
#include <drivers/usb.h>
#include <mb/log.h>
#include <mb/mem.h>
#include <services/event.h>
#include <services/geom.h>
#include <services/sound.h>
#include <services/tty.h>
#include <services/vfs.h>

enum devfs_kind : uint8_t {
    DEV_DIR = 0,
    DEV_CONSOLE = 1,
    DEV_CTTY = 2,
    DEV_VT = 3,
    DEV_NULL = 4,
    DEV_ZERO = 5,
    DEV_RANDOM = 6,
    DEV_KLOG = 7,
    DEV_DEVCTL = 8,
    DEV_DEVCTL2 = 9,
    DEV_PCI = 10,
    DEV_GEOM_CTL = 11,
    DEV_GPT_DIR = 12,
    DEV_PTS_DIR = 13,
    DEV_PTS_SLAVE = 14,
    DEV_GEOM = 15,
    DEV_BPF = 16,
    DEV_UKBD = 17,
    DEV_ACPI = 18,
    DEV_DRI_DIR = 19,
    DEV_DRI_CARD = 20,
    DEV_DRI_RENDER = 21,
    DEV_MEDIA_DIR = 22,
    DEV_MEDIA_VPU = 23,
    DEV_ACCEL_DIR = 24,
    DEV_ACCEL_NPU = 25,
    DEV_INPUT_DIR = 26,
    DEV_INPUT_EVENT = 27,
    DEV_DSP = 28,
    DEV_MIXER = 29,
    DEV_SNDSTAT = 30,
    DEV_CDEV = 31,
    DEV_AUDITPIPE = 32,
    DEV_PF = 33,
    DEV_TUN = 34,
    DEV_TAP = 35,
};

typedef struct {
    const char *MB_NONNULL name;
    enum devfs_kind kind;
    uint64_t ino;
    uint32_t mode;
    uint32_t unit;
} devfs_entry_t;

static const devfs_entry_t g_devfs_entries[] = {
    { "console", DEV_CONSOLE, 10ULL, 0620U, 0U },
    { "ttyu0", DEV_CONSOLE, 11ULL, 0620U, 0U },
    { "tty", DEV_CTTY, 12ULL, 0666U, 0U },
    { "ctty", DEV_CTTY, 12ULL, 0666U, 0U },
    { "null", DEV_NULL, 13ULL, 0666U, 0U },
    { "zero", DEV_ZERO, 14ULL, 0666U, 0U },
    { "random", DEV_RANDOM, 15ULL, 0444U, 0U },
    { "urandom", DEV_RANDOM, 16ULL, 0444U, 0U },
    { "klog", DEV_KLOG, 17ULL, 0400U, 0U },
    { "devctl", DEV_DEVCTL, 18ULL, 0600U, 0U },
    { "devctl2", DEV_DEVCTL2, 19ULL, 0600U, 0U },
    { "pci", DEV_PCI, 20ULL, 0644U, 0U },
    { "geom.ctl", DEV_GEOM_CTL, 21ULL, 0640U, 0U },
    { "bpf", DEV_BPF, 22ULL, 0600U, 0U },
    { "bpf0", DEV_BPF, 23ULL, 0600U, 0U },
    { "auditpipe", DEV_AUDITPIPE, 29ULL, 0600U, 0U },
    { "pf", DEV_PF, 40ULL, 0600U, 0U },
    { "tun", DEV_TUN, 41ULL, 0600U, UINT32_MAX },
    { "tun0", DEV_TUN, 42ULL, 0600U, 0U },
    { "tun1", DEV_TUN, 43ULL, 0600U, 1U },
    { "tun2", DEV_TUN, 44ULL, 0600U, 2U },
    { "tun3", DEV_TUN, 45ULL, 0600U, 3U },
    { "tap", DEV_TAP, 46ULL, 0600U, UINT32_MAX },
    { "tap0", DEV_TAP, 47ULL, 0600U, 0U },
    { "tap1", DEV_TAP, 48ULL, 0600U, 1U },
    { "tap2", DEV_TAP, 49ULL, 0600U, 2U },
    { "tap3", DEV_TAP, 50ULL, 0600U, 3U },
    { "ukbd0", DEV_UKBD, 24ULL, 0444U, 0U },
    { "acpi", DEV_ACPI, 25ULL, 0644U, 0U },
    { "sndstat", DEV_SNDSTAT, 26ULL, 0444U, 0U },
    { "dsp", DEV_DSP, 27ULL, 0666U, UINT32_MAX },
    { "mixer", DEV_MIXER, 28ULL, 0666U, UINT32_MAX },
    { "ttyv0", DEV_VT, 30ULL, 0620U, 0U },
    { "ttyv1", DEV_VT, 31ULL, 0620U, 1U },
    { "ttyv2", DEV_VT, 32ULL, 0620U, 2U },
    { "ttyv3", DEV_VT, 33ULL, 0620U, 3U },
    { "ttyv4", DEV_VT, 34ULL, 0620U, 4U },
    { "ttyv5", DEV_VT, 35ULL, 0620U, 5U },
    { "ttyv6", DEV_VT, 36ULL, 0620U, 6U },
    { "ttyv7", DEV_VT, 37ULL, 0620U, 7U },
};

static mb_tty_t *MB_NULLABLE (*MB_NULLABLE g_ctty_cb)(void) = nullptr;

void mb_vfs_set_ctty_cb(mb_tty_t *MB_NULLABLE (*MB_NULLABLE cb)(void)) {
    g_ctty_cb = cb;
}

constexpr size_t DEVFS_MAX_GEOM = 64U;
constexpr size_t DEVFS_MAX_CDEVS = 32U;

typedef struct {
    bool active;
    char name[48];
    void *MB_NULLABLE provider;
    uint64_t ino;
} devfs_geom_node_t;

typedef struct {
    bool active;
    char name[48];
    uint32_t mode;
    uint64_t ino;
    uint64_t gen;
    const mb_cdev_ops_t *MB_NULLABLE ops;
    void *MB_NULLABLE priv;
    mb_lease_t *MB_NULLABLE lease;
} devfs_cdev_node_t;

static mb_spinlock_t g_devfs_lock = MB_SPINLOCK_INIT_RANK(MB_RANK_VFS);
static devfs_geom_node_t g_devfs_geom[DEVFS_MAX_GEOM] MB_GUARDED_BY(g_devfs_lock);
static devfs_cdev_node_t g_devfs_cdevs[DEVFS_MAX_CDEVS] MB_GUARDED_BY(g_devfs_lock);
static uint64_t g_devfs_next_ino MB_GUARDED_BY(g_devfs_lock) = 100ULL;
static uint64_t g_devfs_cdev_gen MB_GUARDED_BY(g_devfs_lock) = 1ULL;

static void devfs_cdev_revoke_cb(void *MB_NULLABLE ctx) MB_REQUIRES(!&g_devfs_lock) {
    uint64_t target_gen = (uint64_t)(uintptr_t)ctx;
    mb_spin_lock(&g_devfs_lock);
    for (size_t i = 0U; i < DEVFS_MAX_CDEVS; i++) {
        if (g_devfs_cdevs[i].active && g_devfs_cdevs[i].gen == target_gen) {
            g_devfs_cdevs[i].active = false;
            g_devfs_cdevs[i].ops = nullptr;
            g_devfs_cdevs[i].priv = nullptr;
            g_devfs_cdevs[i].lease = nullptr;
            break;
        }
    }
    mb_spin_unlock(&g_devfs_lock);
}

mb_errno_t mb_devfs_register_cdev(const char *MB_NONNULL name, uint32_t mode,
                                  const mb_cdev_ops_t *MB_NONNULL ops, void *MB_NULLABLE priv,
                                  mb_lease_t *MB_NONNULL lease) MB_REQUIRES(!&g_devfs_lock) {
    if (name[0] == '\0') {
        return MB_EINVAL;
    }
    uint64_t gen = 0ULL;
    int slot = -1;
    mb_spin_lock(&g_devfs_lock);
    for (size_t i = 0U; i < DEVFS_MAX_CDEVS; i++) {
        if (g_devfs_cdevs[i].active && strcmp(g_devfs_cdevs[i].name, name) == 0) {
            mb_spin_unlock(&g_devfs_lock);
            return MB_EEXIST;
        }
    }
    for (size_t i = 0U; i < DEVFS_MAX_CDEVS; i++) {
        if (!g_devfs_cdevs[i].active) {
            slot = (int)i;
            gen = g_devfs_cdev_gen++;
            g_devfs_cdevs[i].active = true;
            size_t nl = strnlen(name, sizeof(g_devfs_cdevs[i].name) - 1U);
            memcpy(g_devfs_cdevs[i].name, name, nl);
            g_devfs_cdevs[i].name[nl] = '\0';
            g_devfs_cdevs[i].mode = (mode != 0U) ? mode : 0666U;
            g_devfs_cdevs[i].ino = g_devfs_next_ino++;
            g_devfs_cdevs[i].gen = gen;
            g_devfs_cdevs[i].ops = ops;
            g_devfs_cdevs[i].priv = priv;
            g_devfs_cdevs[i].lease = lease;
            break;
        }
    }
    mb_spin_unlock(&g_devfs_lock);
    if (slot < 0) {
        return MB_ENOMEM;
    }
    mb_errno_t err =
        mb_lease_grant_pub(lease, name, devfs_cdev_revoke_cb, (void *)(uintptr_t)gen, nullptr);
    if (mb_is_err(err)) {
        devfs_cdev_revoke_cb((void *)(uintptr_t)gen);
        return err;
    }
    return MB_OK;
}

void mb_devfs_unregister_cdev(const char *MB_NONNULL name) MB_REQUIRES(!&g_devfs_lock) {
    mb_spin_lock(&g_devfs_lock);
    for (size_t i = 0U; i < DEVFS_MAX_CDEVS; i++) {
        if (g_devfs_cdevs[i].active && strcmp(g_devfs_cdevs[i].name, name) == 0) {
            g_devfs_cdevs[i].active = false;
            g_devfs_cdevs[i].ops = nullptr;
            g_devfs_cdevs[i].priv = nullptr;
            g_devfs_cdevs[i].lease = nullptr;
            break;
        }
    }
    mb_spin_unlock(&g_devfs_lock);
}

void mb_devfs_register_geom(const char *MB_NONNULL name, void *MB_NONNULL geom_provider)
    MB_REQUIRES(!&g_devfs_lock) {
    mb_spin_lock(&g_devfs_lock);
    for (size_t i = 0U; i < DEVFS_MAX_GEOM; i++) {
        if (!g_devfs_geom[i].active) {
            g_devfs_geom[i].active = true;
            size_t nl = strnlen(name, sizeof(g_devfs_geom[i].name) - 1U);
            memcpy(g_devfs_geom[i].name, name, nl);
            g_devfs_geom[i].name[nl] = '\0';
            g_devfs_geom[i].provider = geom_provider;
            g_devfs_geom[i].ino = g_devfs_next_ino++;
            break;
        }
    }
    mb_spin_unlock(&g_devfs_lock);
}

void mb_devfs_unregister_geom(const char *MB_NONNULL name) MB_REQUIRES(!&g_devfs_lock) {
    mb_spin_lock(&g_devfs_lock);
    for (size_t i = 0U; i < DEVFS_MAX_GEOM; i++) {
        if (g_devfs_geom[i].active && strcmp(g_devfs_geom[i].name, name) == 0) {
            g_devfs_geom[i].active = false;
            g_devfs_geom[i].provider = nullptr;
            break;
        }
    }
    mb_spin_unlock(&g_devfs_lock);
}

static atomic_uint_least64_t g_rng_state = 0x243f6a8885a308d3ULL;

static uint64_t next_rand_u64(void) {
    uint64_t x = atomic_load_explicit(&g_rng_state, memory_order_relaxed) ^ arch_ticks_now();
    x ^= x >> 12;
    x ^= x << 25;
    x ^= x >> 27;
    atomic_store_explicit(&g_rng_state, x, memory_order_relaxed);
    return x * 0x2545f4914f6cdd1dULL;
}

typedef struct {
    enum devfs_kind kind;
    size_t static_idx;
    uint32_t unit;
    uint64_t cdev_gen;
    uint32_t cdev_mode;
    mb_geom_provider_t *MB_NULLABLE geom;
    mb_pty_t *MB_NULLABLE pty;
} devfs_priv_t;

static const mb_vops_t g_devfs_vops;

static mb_vnode_t *MB_NULLABLE make_dev_vnode(mb_vnode_t *MB_NONNULL dir, const char *MB_NONNULL name,
                                              enum mb_vtype vt, uint64_t ino, enum devfs_kind kind,
                                              size_t sidx, uint32_t unit,
                                              mb_geom_provider_t *MB_NULLABLE gp,
                                              mb_pty_t *MB_NULLABLE pty) {
    devfs_priv_t *pr = (devfs_priv_t *)mb_kmalloc(sizeof(devfs_priv_t), alignof(devfs_priv_t));
    if (pr == nullptr) {
        return nullptr;
    }
    pr->kind = kind;
    pr->static_idx = sidx;
    pr->unit = unit;
    pr->cdev_gen = 0ULL;
    pr->cdev_mode = 0666U;
    pr->geom = gp;
    pr->pty = pty;
    mb_vnode_t *vp = mb_vnode_alloc(dir->mount, vt, ino, &g_devfs_vops, pr);
    if (vp == nullptr) {
        mb_kfree(pr, sizeof(devfs_priv_t), alignof(devfs_priv_t));
        return nullptr;
    }
    mb_vnode_retain(dir);
    vp->parent = dir;
    size_t nl = strnlen(name, sizeof(vp->name) - 1U);
    memcpy(vp->name, name, nl + 1U);
    return vp;
}

static bool parse_uint_name(const char *MB_NONNULL s, uint32_t *MB_NONNULL out) {
    if (s[0] < '0' || s[0] > '9') {
        return false;
    }
    uint32_t v = 0U;
    for (size_t i = 0U; s[i] != '\0'; i++) {
        if (s[i] < '0' || s[i] > '9' || i > 4U) {
            return false;
        }
        v = v * 10U + (uint32_t)(s[i] - '0');
    }
    *out = v;
    return true;
}

static mb_errno_t devfs_lookup(mb_vnode_t *MB_NONNULL dir, const char *MB_NONNULL name,
                               mb_vnode_t *MB_NULLABLE *MB_NONNULL out)
    MB_REQUIRES(!&g_devfs_lock) {
    if (dir->vtype != MB_VDIR) {
        return MB_ENOTDIR;
    }
    devfs_priv_t *dpr = (devfs_priv_t *)dir->priv;
    bool in_gpt_dir = (dpr != nullptr && dpr->kind == DEV_GPT_DIR);
    bool in_pts_dir = (dpr != nullptr && dpr->kind == DEV_PTS_DIR);
    bool in_dri_dir = (dpr != nullptr && dpr->kind == DEV_DRI_DIR);
    bool in_media_dir = (dpr != nullptr && dpr->kind == DEV_MEDIA_DIR);
    bool in_accel_dir = (dpr != nullptr && dpr->kind == DEV_ACCEL_DIR);
    bool in_input_dir = (dpr != nullptr && dpr->kind == DEV_INPUT_DIR);

    if (in_input_dir) {
        if (strncmp(name, "event", 5U) == 0) {
            uint32_t unit = 0U;
            if (!parse_uint_name(name + 5, &unit) || mb_input_get(unit) == nullptr) {
                return MB_ENOENT;
            }
            mb_vnode_t *vp = make_dev_vnode(dir, name, MB_VCHR, 900ULL + unit, DEV_INPUT_EVENT, 0U,
                                            unit, nullptr, nullptr);
            if (vp == nullptr) {
                return MB_ENOMEM;
            }
            *out = vp;
            return MB_OK;
        }
        return MB_ENOENT;
    }

    if (in_dri_dir) {
        if (strncmp(name, "card", 4U) == 0) {
            uint32_t minor = 0U;
            if (!parse_uint_name(name + 4, &minor) || mb_accel_drm_find_card(minor) == nullptr) {
                return MB_ENOENT;
            }
            mb_vnode_t *vp = make_dev_vnode(dir, name, MB_VCHR, 600ULL + minor, DEV_DRI_CARD, 0U,
                                            minor, nullptr, nullptr);
            if (vp == nullptr) {
                return MB_ENOMEM;
            }
            *out = vp;
            return MB_OK;
        }
        if (strncmp(name, "renderD", 7U) == 0) {
            uint32_t minor = 0U;
            if (!parse_uint_name(name + 7, &minor) || mb_accel_drm_find_render(minor) == nullptr) {
                return MB_ENOENT;
            }
            mb_vnode_t *vp = make_dev_vnode(dir, name, MB_VCHR, 600ULL + minor, DEV_DRI_RENDER, 0U,
                                            minor, nullptr, nullptr);
            if (vp == nullptr) {
                return MB_ENOMEM;
            }
            *out = vp;
            return MB_OK;
        }
        return MB_ENOENT;
    }
    if (in_media_dir) {
        if (strncmp(name, "vpu", 3U) == 0) {
            uint32_t unit = 0U;
            if (!parse_uint_name(name + 3, &unit) || mb_accel_media_get(unit) == nullptr) {
                return MB_ENOENT;
            }
            mb_vnode_t *vp = make_dev_vnode(dir, name, MB_VCHR, 800ULL + unit, DEV_MEDIA_VPU, 0U,
                                            unit, nullptr, nullptr);
            if (vp == nullptr) {
                return MB_ENOMEM;
            }
            *out = vp;
            return MB_OK;
        }
        return MB_ENOENT;
    }
    if (in_accel_dir) {
        if (strncmp(name, "npu", 3U) == 0) {
            uint32_t unit = 0U;
            if (!parse_uint_name(name + 3, &unit) || mb_accel_npu_get(unit) == nullptr) {
                return MB_ENOENT;
            }
            mb_vnode_t *vp = make_dev_vnode(dir, name, MB_VCHR, 850ULL + unit, DEV_ACCEL_NPU, 0U,
                                            unit, nullptr, nullptr);
            if (vp == nullptr) {
                return MB_ENOMEM;
            }
            *out = vp;
            return MB_OK;
        }
        return MB_ENOENT;
    }

    if (in_pts_dir) {
        uint32_t unit = 0U;
        if (!parse_uint_name(name, &unit)) {
            return MB_ENOENT;
        }
        mb_pty_t *pty = mb_pty_lookup(unit);
        if (pty == nullptr) {
            return MB_ENOENT;
        }
        mb_vnode_t *vp = make_dev_vnode(dir, name, MB_VCHR, 500ULL + unit, DEV_PTS_SLAVE, 0U, unit,
                                        nullptr, pty);
        if (vp == nullptr) {
            mb_pty_release(pty);
            return MB_ENOMEM;
        }
        *out = vp;
        return MB_OK;
    }

    if (!in_gpt_dir) {
        if (strcmp(name, "gpt") == 0) {
            mb_vnode_t *vp =
                make_dev_vnode(dir, "gpt", MB_VDIR, 50ULL, DEV_GPT_DIR, 0U, 0U, nullptr, nullptr);
            if (vp == nullptr) {
                return MB_ENOMEM;
            }
            *out = vp;
            return MB_OK;
        }
        if (strcmp(name, "pts") == 0) {
            mb_vnode_t *vp =
                make_dev_vnode(dir, "pts", MB_VDIR, 51ULL, DEV_PTS_DIR, 0U, 0U, nullptr, nullptr);
            if (vp == nullptr) {
                return MB_ENOMEM;
            }
            *out = vp;
            return MB_OK;
        }
        if (strcmp(name, "dri") == 0) {
            mb_vnode_t *vp =
                make_dev_vnode(dir, "dri", MB_VDIR, 52ULL, DEV_DRI_DIR, 0U, 0U, nullptr, nullptr);
            if (vp == nullptr) {
                return MB_ENOMEM;
            }
            *out = vp;
            return MB_OK;
        }
        if (strcmp(name, "media") == 0) {
            mb_vnode_t *vp = make_dev_vnode(dir, "media", MB_VDIR, 53ULL, DEV_MEDIA_DIR, 0U, 0U,
                                            nullptr, nullptr);
            if (vp == nullptr) {
                return MB_ENOMEM;
            }
            *out = vp;
            return MB_OK;
        }
        if (strcmp(name, "accel") == 0) {
            mb_vnode_t *vp = make_dev_vnode(dir, "accel", MB_VDIR, 54ULL, DEV_ACCEL_DIR, 0U, 0U,
                                            nullptr, nullptr);
            if (vp == nullptr) {
                return MB_ENOMEM;
            }
            *out = vp;
            return MB_OK;
        }
        if (strcmp(name, "input") == 0) {
            mb_vnode_t *vp = make_dev_vnode(dir, "input", MB_VDIR, 55ULL, DEV_INPUT_DIR, 0U, 0U,
                                            nullptr, nullptr);
            if (vp == nullptr) {
                return MB_ENOMEM;
            }
            *out = vp;
            return MB_OK;
        }
        if (strncmp(name, "dsp", 3U) == 0 && name[3] >= '0' && name[3] <= '9') {
            uint32_t unit = 0U;
            if (parse_uint_name(name + 3, &unit) && mb_sound_get(unit) != nullptr) {
                mb_vnode_t *vp = make_dev_vnode(dir, name, MB_VCHR, 950ULL + unit, DEV_DSP, 0U,
                                                unit, nullptr, nullptr);
                if (vp == nullptr) {
                    return MB_ENOMEM;
                }
                *out = vp;
                return MB_OK;
            }
        }
        if (strncmp(name, "mixer", 5U) == 0 && name[5] >= '0' && name[5] <= '9') {
            uint32_t unit = 0U;
            if (parse_uint_name(name + 5, &unit) && mb_sound_get(unit) != nullptr) {
                mb_vnode_t *vp = make_dev_vnode(dir, name, MB_VCHR, 970ULL + unit, DEV_MIXER, 0U,
                                                unit, nullptr, nullptr);
                if (vp == nullptr) {
                    return MB_ENOMEM;
                }
                *out = vp;
                return MB_OK;
            }
        }
        for (size_t i = 0U; i < MB_ARRAY_LEN(g_devfs_entries); i++) {
            if (strcmp(g_devfs_entries[i].name, name) == 0) {
                mb_vnode_t *vp =
                    make_dev_vnode(dir, name, MB_VCHR, g_devfs_entries[i].ino,
                                   g_devfs_entries[i].kind, i, g_devfs_entries[i].unit, nullptr,
                                   nullptr);
                if (vp == nullptr) {
                    return MB_ENOMEM;
                }
                *out = vp;
                return MB_OK;
            }
        }
    }

    char full_name[64];
    if (in_gpt_dir) {
        mb_snprintf(full_name, sizeof(full_name), "gpt/%s", name);
    } else {
        size_t nl = strnlen(name, sizeof(full_name) - 1U);
        memcpy(full_name, name, nl);
        full_name[nl] = '\0';
    }

    mb_geom_provider_t *gp = nullptr;
    uint64_t gino = 0ULL;
    mb_spin_lock(&g_devfs_lock);
    for (size_t i = 0U; i < DEVFS_MAX_GEOM; i++) {
        if (g_devfs_geom[i].active && strcmp(g_devfs_geom[i].name, full_name) == 0) {
            gp = (mb_geom_provider_t *)g_devfs_geom[i].provider;
            gino = g_devfs_geom[i].ino;
            break;
        }
    }
    mb_spin_unlock(&g_devfs_lock);

    if (gp != nullptr) {
        mb_vnode_t *vp = make_dev_vnode(dir, name, MB_VCHR, gino, DEV_GEOM, 0U, 0U, gp, nullptr);
        if (vp == nullptr) {
            return MB_ENOMEM;
        }
        *out = vp;
        return MB_OK;
    }

    if (!in_gpt_dir) {
        uint64_t cino = 0ULL;
        uint64_t cgen = 0ULL;
        uint32_t cmode = 0666U;
        uint32_t cidx = 0U;
        bool found = false;
        mb_spin_lock(&g_devfs_lock);
        for (size_t i = 0U; i < DEVFS_MAX_CDEVS; i++) {
            if (g_devfs_cdevs[i].active && strcmp(g_devfs_cdevs[i].name, name) == 0) {
                cino = g_devfs_cdevs[i].ino;
                cgen = g_devfs_cdevs[i].gen;
                cmode = g_devfs_cdevs[i].mode;
                cidx = (uint32_t)i;
                found = true;
                break;
            }
        }
        mb_spin_unlock(&g_devfs_lock);
        if (found) {
            mb_vnode_t *vp =
                make_dev_vnode(dir, name, MB_VCHR, cino, DEV_CDEV, 0U, cidx, nullptr, nullptr);
            if (vp == nullptr) {
                return MB_ENOMEM;
            }
            devfs_priv_t *cpr = (devfs_priv_t *)vp->priv;
            cpr->cdev_gen = cgen;
            cpr->cdev_mode = cmode;
            *out = vp;
            return MB_OK;
        }
    }
    return MB_ENOENT;
}

bool mb_devfs_is_cdev(const mb_vnode_t *MB_NONNULL vp) {
    if (vp->vtype != MB_VCHR || vp->priv == nullptr) {
        return false;
    }
    const devfs_priv_t *pr = (const devfs_priv_t *)vp->priv;
    return pr->kind == DEV_CDEV;
}

static mb_errno_t devfs_cdev_enter(const devfs_priv_t *MB_NONNULL pr,
                                   const mb_cdev_ops_t *MB_NULLABLE *MB_NONNULL out_ops,
                                   void *MB_NULLABLE *MB_NONNULL out_priv,
                                   mb_lease_t *MB_NULLABLE *MB_NONNULL out_lease)
    MB_REQUIRES(!&g_devfs_lock) {
    if (pr->unit >= DEVFS_MAX_CDEVS) {
        return MB_ENXIO;
    }
    mb_spin_lock(&g_devfs_lock);
    const devfs_cdev_node_t *n = &g_devfs_cdevs[pr->unit];
    if (!n->active || n->gen != pr->cdev_gen || n->ops == nullptr || n->lease == nullptr) {
        mb_spin_unlock(&g_devfs_lock);
        return MB_ENXIO;
    }
    mb_errno_t gerr = mb_lease_enter(n->lease);
    if (mb_is_err(gerr)) {
        mb_spin_unlock(&g_devfs_lock);
        return gerr;
    }
    *out_ops = n->ops;
    *out_priv = n->priv;
    *out_lease = n->lease;
    mb_spin_unlock(&g_devfs_lock);
    return MB_OK;
}

mb_errno_t mb_devfs_cdev_ioctl(mb_vnode_t *MB_NONNULL vp, uint64_t cmd, void *MB_NULLABLE arg,
                               size_t arg_len, mb_sleepable_t *MB_NONNULL ctx) MB_REQUIRES(ctx)
    MB_REQUIRES(!&g_devfs_lock) {
    if (!mb_devfs_is_cdev(vp)) {
        return MB_ENOTTY;
    }
    const devfs_priv_t *pr = (const devfs_priv_t *)vp->priv;
    const mb_cdev_ops_t *ops = nullptr;
    void *priv = nullptr;
    mb_lease_t *lease = nullptr;
    mb_errno_t err = devfs_cdev_enter(pr, &ops, &priv, &lease);
    if (mb_is_err(err)) {
        return err;
    }
    err = (ops->ioctl != nullptr) ? ops->ioctl(priv, cmd, arg, arg_len, ctx) : MB_ENOTTY;
    mb_lease_leave(lease);
    return err;
}

static mb_errno_t devfs_read(mb_vnode_t *MB_NONNULL vp, uint64_t offset, void *MB_NONNULL buf,
                             size_t len, size_t *MB_NONNULL out_read,
                             mb_sleepable_t *MB_NONNULL ctx) MB_REQUIRES(ctx)
    MB_REQUIRES(!&g_devfs_lock) {
    if (vp->vtype != MB_VCHR) {
        return MB_EISDIR;
    }
    devfs_priv_t *pr = (devfs_priv_t *)vp->priv;
    if (pr == nullptr) {
        return MB_ENXIO;
    }
    if (pr->kind == DEV_NULL || pr->kind == DEV_DEVCTL2 || pr->kind == DEV_PCI ||
        pr->kind == DEV_GEOM_CTL || pr->kind == DEV_ACPI) {
        *out_read = 0U;
        return MB_OK;
    }
    if (pr->kind == DEV_ZERO) {
        memset(buf, 0, len);
        *out_read = len;
        return MB_OK;
    }
    if (pr->kind == DEV_KLOG) {
        size_t total = mb_log_msgbuf_len();
        if (offset >= total) {
            *out_read = 0U;
            return MB_OK;
        }
        char *tmp = (char *)mb_kmalloc(total, 64U);
        if (tmp == nullptr) {
            return MB_ENOMEM;
        }
        size_t got = mb_log_msgbuf_copy(tmp, total);
        size_t avail = (offset < got) ? (got - (size_t)offset) : 0U;
        size_t n = (avail < len) ? avail : len;
        if (n > 0U) {
            memcpy(buf, tmp + offset, n);
        }
        mb_kfree(tmp, total, 64U);
        *out_read = n;
        return MB_OK;
    }
    if (pr->kind == DEV_DEVCTL) {
        return mb_devctl_read(buf, len, false, out_read, ctx);
    }
    if (pr->kind == DEV_UKBD) {
        *out_read = mb_usb_kbd_read((uint8_t *)buf, len);
        return MB_OK;
    }
    if (pr->kind == DEV_SNDSTAT) {
        char tmp[1024];
        size_t total = mb_sound_format_sndstat(tmp, sizeof(tmp));
        if (offset >= total) {
            *out_read = 0U;
            return MB_OK;
        }
        size_t avail = total - (size_t)offset;
        size_t n = (avail < len) ? avail : len;
        memcpy(buf, tmp + offset, n);
        *out_read = n;
        return MB_OK;
    }
    if (pr->kind == DEV_RANDOM) {
        if (mb_rng_is_ready() && mb_is_ok(mb_rng_fill(buf, len, ctx))) {
            *out_read = len;
            return MB_OK;
        }
        uint8_t *dst = (uint8_t *)buf;
        size_t i = 0U;
        while (i < len) {
            uint64_t r = next_rand_u64();
            size_t chunk = (len - i < 8U) ? (len - i) : 8U;
            memcpy(dst + i, &r, chunk);
            i += chunk;
        }
        *out_read = len;
        return MB_OK;
    }
    if (pr->kind == DEV_GEOM && pr->geom != nullptr) {
        if (offset >= pr->geom->media_size) {
            *out_read = 0U;
            return MB_OK;
        }
        size_t avail = len;
        if ((uint64_t)avail > pr->geom->media_size - offset) {
            avail = (size_t)(pr->geom->media_size - offset);
        }
        mb_errno_t err = mb_geom_io(pr->geom, MB_BIO_READ, offset, buf, avail, ctx);
        if (mb_is_err(err)) {
            return err;
        }
        *out_read = avail;
        return MB_OK;
    }
    if (pr->kind == DEV_CDEV) {
        const mb_cdev_ops_t *ops = nullptr;
        void *priv = nullptr;
        mb_lease_t *lease = nullptr;
        mb_errno_t err = devfs_cdev_enter(pr, &ops, &priv, &lease);
        if (mb_is_err(err)) {
            return err;
        }
        err = (ops->read != nullptr) ? ops->read(priv, offset, buf, len, out_read, ctx) : MB_ENXIO;
        mb_lease_leave(lease);
        return err;
    }
    return MB_ENXIO;
}

static mb_errno_t devfs_write(mb_vnode_t *MB_NONNULL vp, uint64_t offset,
                              const void *MB_NONNULL buf, size_t len,
                              size_t *MB_NONNULL out_written, mb_sleepable_t *MB_NONNULL ctx)
    MB_REQUIRES(ctx) MB_REQUIRES(!&g_devfs_lock) {
    if (vp->vtype != MB_VCHR) {
        return MB_EISDIR;
    }
    devfs_priv_t *pr = (devfs_priv_t *)vp->priv;
    if (pr == nullptr) {
        return MB_ENXIO;
    }
    if (pr->kind == DEV_NULL || pr->kind == DEV_ZERO || pr->kind == DEV_RANDOM ||
        pr->kind == DEV_DEVCTL || pr->kind == DEV_DEVCTL2) {
        *out_written = len;
        return MB_OK;
    }
    if (pr->kind == DEV_GEOM && pr->geom != nullptr) {
        void *tmp = mb_kmalloc(len, 64U);
        if (tmp == nullptr) {
            return MB_ENOMEM;
        }
        memcpy(tmp, buf, len);
        mb_errno_t err = mb_geom_io(pr->geom, MB_BIO_WRITE, offset, tmp, len, ctx);
        mb_kfree(tmp, len, 64U);
        if (mb_is_err(err)) {
            return err;
        }
        *out_written = len;
        return MB_OK;
    }
    if (pr->kind == DEV_CDEV) {
        const mb_cdev_ops_t *ops = nullptr;
        void *priv = nullptr;
        mb_lease_t *lease = nullptr;
        mb_errno_t err = devfs_cdev_enter(pr, &ops, &priv, &lease);
        if (mb_is_err(err)) {
            return err;
        }
        err = (ops->write != nullptr) ? ops->write(priv, offset, buf, len, out_written, ctx)
                                      : MB_ENXIO;
        mb_lease_leave(lease);
        return err;
    }
    return MB_ENXIO;
}

static uint16_t devfs_poll(mb_vnode_t *MB_NONNULL vp, uint16_t events)
    MB_REQUIRES(!&g_devfs_lock) {
    devfs_priv_t *pr = (devfs_priv_t *)vp->priv;
    if (pr != nullptr && pr->kind == DEV_CDEV) {
        const mb_cdev_ops_t *ops = nullptr;
        void *priv = nullptr;
        mb_lease_t *lease = nullptr;
        if (mb_is_err(devfs_cdev_enter(pr, &ops, &priv, &lease))) {
            return MB_POLLHUP;
        }
        uint16_t rev = (ops->poll != nullptr) ? ops->poll(priv, events)
                                              : (uint16_t)(events & (MB_POLLIN | MB_POLLOUT));
        mb_lease_leave(lease);
        return rev;
    }
    if (pr != nullptr && pr->kind == DEV_DEVCTL) {
        return mb_devctl_poll(events);
    }
    if (pr != nullptr && pr->kind == DEV_KLOG) {
        return (uint16_t)((events & MB_POLLIN) != 0U && mb_log_msgbuf_len() > 0U ? MB_POLLIN : 0U);
    }
    if (pr != nullptr && pr->kind == DEV_UKBD) {
        return (uint16_t)((events & MB_POLLIN) != 0U && mb_usb_kbd_ready() ? MB_POLLIN : 0U);
    }
    return (uint16_t)(events & (MB_POLLIN | MB_POLLOUT));
}

static mb_errno_t devfs_getattr(mb_vnode_t *MB_NONNULL vp, mb_vattr_t *MB_NONNULL out) {
    memset(out, 0, sizeof(*out));
    out->vtype = vp->vtype;
    out->ino = vp->ino;
    out->dev = vp->mount->fsid;
    if (vp->vtype == MB_VDIR) {
        out->mode = 0555U;
        out->nlink = 2ULL;
        return MB_OK;
    }
    devfs_priv_t *pr = (devfs_priv_t *)vp->priv;
    if (pr == nullptr) {
        return MB_OK;
    }
    if (pr->kind == DEV_GEOM && pr->geom != nullptr) {
        out->mode = 0640U;
        out->nlink = 1ULL;
        out->size = pr->geom->media_size;
        out->rdev = vp->ino;
    } else if (pr->kind == DEV_PTS_SLAVE) {
        out->mode = 0620U;
        out->nlink = 1ULL;
        out->rdev = vp->ino;
    } else if (pr->kind == DEV_DRI_CARD || pr->kind == DEV_DRI_RENDER ||
               pr->kind == DEV_MEDIA_VPU || pr->kind == DEV_ACCEL_NPU ||
               pr->kind == DEV_INPUT_EVENT || pr->kind == DEV_DSP || pr->kind == DEV_MIXER) {
        out->mode = 0666U;
        out->nlink = 1ULL;
        out->rdev = vp->ino;
    } else if (pr->kind == DEV_CDEV) {
        out->mode = pr->cdev_mode;
        out->nlink = 1ULL;
        out->rdev = vp->ino;
    } else if (pr->static_idx < MB_ARRAY_LEN(g_devfs_entries)) {
        out->mode = g_devfs_entries[pr->static_idx].mode;
        out->nlink = 1ULL;
        out->rdev = g_devfs_entries[pr->static_idx].ino;
    }
    return MB_OK;
}

static mb_errno_t devfs_readdir(mb_vnode_t *MB_NONNULL dir, uint64_t index,
                                mb_dirent_info_t *MB_NONNULL out, bool *MB_NONNULL out_eof)
    MB_REQUIRES(!&g_devfs_lock) {
    if (dir->vtype != MB_VDIR) {
        return MB_ENOTDIR;
    }
    memset(out, 0, sizeof(*out));
    *out_eof = false;
    if (index == 0ULL) {
        out->ino = dir->ino;
        out->vtype = MB_VDIR;
        memcpy(out->name, ".", 2U);
        return MB_OK;
    }
    if (index == 1ULL) {
        out->ino = (dir->parent != nullptr) ? dir->parent->ino : dir->ino;
        out->vtype = MB_VDIR;
        memcpy(out->name, "..", 3U);
        return MB_OK;
    }

    devfs_priv_t *dpr = (devfs_priv_t *)dir->priv;
    bool in_gpt_dir = (dpr != nullptr && dpr->kind == DEV_GPT_DIR);
    bool in_pts_dir = (dpr != nullptr && dpr->kind == DEV_PTS_DIR);
    bool in_dri_dir = (dpr != nullptr && dpr->kind == DEV_DRI_DIR);
    bool in_media_dir = (dpr != nullptr && dpr->kind == DEV_MEDIA_DIR);
    bool in_accel_dir = (dpr != nullptr && dpr->kind == DEV_ACCEL_DIR);
    bool in_input_dir = (dpr != nullptr && dpr->kind == DEV_INPUT_DIR);
    uint64_t pos = index - 2ULL;

    if (in_input_dir) {
        uint64_t seen = 0ULL;
        for (uint32_t u = 0U; u < MB_INPUT_MAX_DEVS; u++) {
            if (mb_input_get(u) == nullptr) {
                continue;
            }
            if (seen == pos) {
                out->ino = 900ULL + u;
                out->vtype = MB_VCHR;
                mb_snprintf(out->name, sizeof(out->name), "event%u", (unsigned int)u);
                return MB_OK;
            }
            seen++;
        }
        *out_eof = true;
        return MB_OK;
    }

    if (in_dri_dir) {
        uint64_t seen = 0ULL;
        size_t nd = mb_accel_drm_count();
        for (size_t i = 0U; i < nd; i++) {
            mb_drm_dev_t *d = mb_accel_drm_get(i);
            if (d == nullptr) {
                continue;
            }
            if (d->has_card) {
                if (seen == pos) {
                    out->ino = 600ULL + d->card_minor;
                    out->vtype = MB_VCHR;
                    mb_snprintf(out->name, sizeof(out->name), "card%u", (unsigned int)d->card_minor);
                    return MB_OK;
                }
                seen++;
            }
            if (d->has_render) {
                if (seen == pos) {
                    out->ino = 600ULL + d->render_minor;
                    out->vtype = MB_VCHR;
                    mb_snprintf(out->name, sizeof(out->name), "renderD%u",
                                (unsigned int)d->render_minor);
                    return MB_OK;
                }
                seen++;
            }
        }
        *out_eof = true;
        return MB_OK;
    }
    if (in_media_dir) {
        uint64_t seen = 0ULL;
        for (uint32_t u = 0U; u < 4U; u++) {
            if (mb_accel_media_get(u) == nullptr) {
                continue;
            }
            if (seen == pos) {
                out->ino = 800ULL + u;
                out->vtype = MB_VCHR;
                mb_snprintf(out->name, sizeof(out->name), "vpu%u", (unsigned int)u);
                return MB_OK;
            }
            seen++;
        }
        *out_eof = true;
        return MB_OK;
    }
    if (in_accel_dir) {
        uint64_t seen = 0ULL;
        for (uint32_t u = 0U; u < 4U; u++) {
            if (mb_accel_npu_get(u) == nullptr) {
                continue;
            }
            if (seen == pos) {
                out->ino = 850ULL + u;
                out->vtype = MB_VCHR;
                mb_snprintf(out->name, sizeof(out->name), "npu%u", (unsigned int)u);
                return MB_OK;
            }
            seen++;
        }
        *out_eof = true;
        return MB_OK;
    }

    if (in_pts_dir) {
        uint64_t seen = 0ULL;
        for (uint32_t u = 0U; u < 32U; u++) {
            if (!mb_pty_is_active(u)) {
                continue;
            }
            if (seen == pos) {
                out->ino = 500ULL + u;
                out->vtype = MB_VCHR;
                mb_snprintf(out->name, sizeof(out->name), "%u", (unsigned int)u);
                return MB_OK;
            }
            seen++;
        }
        *out_eof = true;
        return MB_OK;
    }

    if (!in_gpt_dir) {
        if (pos == 0ULL) {
            out->ino = 50ULL;
            out->vtype = MB_VDIR;
            memcpy(out->name, "gpt", 4U);
            return MB_OK;
        }
        if (pos == 1ULL) {
            out->ino = 51ULL;
            out->vtype = MB_VDIR;
            memcpy(out->name, "pts", 4U);
            return MB_OK;
        }
        if (pos == 2ULL) {
            out->ino = 52ULL;
            out->vtype = MB_VDIR;
            memcpy(out->name, "dri", 4U);
            return MB_OK;
        }
        if (pos == 3ULL) {
            out->ino = 53ULL;
            out->vtype = MB_VDIR;
            memcpy(out->name, "media", 6U);
            return MB_OK;
        }
        if (pos == 4ULL) {
            out->ino = 54ULL;
            out->vtype = MB_VDIR;
            memcpy(out->name, "accel", 6U);
            return MB_OK;
        }
        if (pos == 5ULL) {
            out->ino = 55ULL;
            out->vtype = MB_VDIR;
            memcpy(out->name, "input", 6U);
            return MB_OK;
        }
        pos -= 6ULL;
        if (pos < MB_ARRAY_LEN(g_devfs_entries)) {
            out->ino = g_devfs_entries[pos].ino;
            out->vtype = MB_VCHR;
            size_t nl = strnlen(g_devfs_entries[pos].name, sizeof(out->name) - 1U);
            memcpy(out->name, g_devfs_entries[pos].name, nl + 1U);
            return MB_OK;
        }
        pos -= MB_ARRAY_LEN(g_devfs_entries);
        uint64_t snd_seen = 0ULL;
        for (uint32_t u = 0U; u < MB_SOUND_MAX_DEVS; u++) {
            if (mb_sound_get(u) == nullptr) {
                continue;
            }
            if (snd_seen == pos) {
                out->ino = 950ULL + u;
                out->vtype = MB_VCHR;
                mb_snprintf(out->name, sizeof(out->name), "dsp%u", (unsigned int)u);
                return MB_OK;
            }
            snd_seen++;
            if (snd_seen == pos) {
                out->ino = 970ULL + u;
                out->vtype = MB_VCHR;
                mb_snprintf(out->name, sizeof(out->name), "mixer%u", (unsigned int)u);
                return MB_OK;
            }
            snd_seen++;
        }
        pos -= snd_seen;
    }

    mb_spin_lock(&g_devfs_lock);
    uint64_t seen = 0ULL;
    for (size_t i = 0U; i < DEVFS_MAX_GEOM; i++) {
        if (!g_devfs_geom[i].active) {
            continue;
        }
        bool is_gpt = (strncmp(g_devfs_geom[i].name, "gpt/", 4U) == 0);
        if (in_gpt_dir != is_gpt) {
            continue;
        }
        if (seen == pos) {
            const char *leaf = is_gpt ? (g_devfs_geom[i].name + 4) : g_devfs_geom[i].name;
            out->ino = g_devfs_geom[i].ino;
            out->vtype = MB_VCHR;
            size_t nl = strnlen(leaf, sizeof(out->name) - 1U);
            memcpy(out->name, leaf, nl + 1U);
            mb_spin_unlock(&g_devfs_lock);
            return MB_OK;
        }
        seen++;
    }
    if (!in_gpt_dir) {
        for (size_t i = 0U; i < DEVFS_MAX_CDEVS; i++) {
            if (!g_devfs_cdevs[i].active) {
                continue;
            }
            if (seen == pos) {
                out->ino = g_devfs_cdevs[i].ino;
                out->vtype = MB_VCHR;
                size_t nl = strnlen(g_devfs_cdevs[i].name, sizeof(out->name) - 1U);
                memcpy(out->name, g_devfs_cdevs[i].name, nl + 1U);
                mb_spin_unlock(&g_devfs_lock);
                return MB_OK;
            }
            seen++;
        }
    }
    mb_spin_unlock(&g_devfs_lock);
    *out_eof = true;
    return MB_OK;
}

static mb_tty_t *MB_NULLABLE devfs_get_tty(mb_vnode_t *MB_NONNULL vp) {
    if (vp->vtype != MB_VCHR) {
        return nullptr;
    }
    devfs_priv_t *pr = (devfs_priv_t *)vp->priv;
    if (pr == nullptr) {
        return nullptr;
    }
    if (pr->kind == DEV_CONSOLE) {
        return mb_tty_console();
    }
    if (pr->kind == DEV_CTTY) {
        if (g_ctty_cb != nullptr) {
            mb_tty_t *ct = g_ctty_cb();
            if (ct != nullptr) {
                return ct;
            }
        }
        return mb_tty_console();
    }
    if (pr->kind == DEV_VT) {
        return mb_tty_vt(pr->unit);
    }
    if (pr->kind == DEV_PTS_SLAVE && pr->pty != nullptr) {
        return mb_pty_slave_tty(pr->pty);
    }
    return nullptr;
}

static bool devfs_is_bpf(mb_vnode_t *MB_NONNULL vp) {
    if (vp->vtype != MB_VCHR || vp->priv == nullptr) {
        return false;
    }
    const devfs_priv_t *pr = (const devfs_priv_t *)vp->priv;
    return pr->kind == DEV_BPF;
}

static bool devfs_is_auditpipe(mb_vnode_t *MB_NONNULL vp) {
    if (vp->vtype != MB_VCHR || vp->priv == nullptr) {
        return false;
    }
    const devfs_priv_t *pr = (const devfs_priv_t *)vp->priv;
    return pr->kind == DEV_AUDITPIPE;
}

static bool devfs_is_pf(mb_vnode_t *MB_NONNULL vp) {
    if (vp->vtype != MB_VCHR || vp->priv == nullptr) {
        return false;
    }
    const devfs_priv_t *pr = (const devfs_priv_t *)vp->priv;
    return pr->kind == DEV_PF;
}

static bool devfs_get_tuntap_dev(mb_vnode_t *MB_NONNULL vp, bool *MB_NONNULL out_is_tap,
                                 int *MB_NONNULL out_unit) {
    if (vp->vtype != MB_VCHR || vp->priv == nullptr) {
        return false;
    }
    const devfs_priv_t *pr = (const devfs_priv_t *)vp->priv;
    if (pr->kind == DEV_TUN) {
        *out_is_tap = false;
        *out_unit = (pr->unit == UINT32_MAX) ? -1 : (int)pr->unit;
        return true;
    }
    if (pr->kind == DEV_TAP) {
        *out_is_tap = true;
        *out_unit = (pr->unit == UINT32_MAX) ? -1 : (int)pr->unit;
        return true;
    }
    return false;
}

static bool devfs_get_accel_dev(mb_vnode_t *MB_NONNULL vp, uint8_t *MB_NONNULL out_kind,
                                uint32_t *MB_NONNULL out_minor) {
    if (vp->vtype != MB_VCHR || vp->priv == nullptr) {
        return false;
    }
    const devfs_priv_t *pr = (const devfs_priv_t *)vp->priv;
    if (pr->kind == DEV_DRI_CARD) {
        *out_kind = 1U;
        *out_minor = pr->unit;
        return true;
    }
    if (pr->kind == DEV_DRI_RENDER) {
        *out_kind = 2U;
        *out_minor = pr->unit;
        return true;
    }
    if (pr->kind == DEV_MEDIA_VPU) {
        *out_kind = 3U;
        *out_minor = pr->unit;
        return true;
    }
    if (pr->kind == DEV_ACCEL_NPU) {
        *out_kind = 4U;
        *out_minor = pr->unit;
        return true;
    }
    return false;
}

static bool devfs_get_av_dev(mb_vnode_t *MB_NONNULL vp, uint8_t *MB_NONNULL out_kind,
                             uint32_t *MB_NONNULL out_unit) {
    if (vp->vtype != MB_VCHR || vp->priv == nullptr) {
        return false;
    }
    const devfs_priv_t *pr = (const devfs_priv_t *)vp->priv;
    if (pr->kind == DEV_INPUT_EVENT) {
        *out_kind = 1U;
        *out_unit = pr->unit;
        return true;
    }
    if (pr->kind == DEV_DSP) {
        *out_kind = 2U;
        *out_unit = pr->unit;
        return true;
    }
    if (pr->kind == DEV_MIXER) {
        *out_kind = 3U;
        *out_unit = pr->unit;
        return true;
    }
    return false;
}

static void devfs_reclaim(mb_vnode_t *MB_NONNULL vp) {
    if (vp->parent != nullptr && vp->parent != vp) {
        mb_vnode_release(vp->parent);
        vp->parent = nullptr;
    }
    if (vp->priv != nullptr) {
        devfs_priv_t *pr = (devfs_priv_t *)vp->priv;
        if (pr->pty != nullptr) {
            mb_pty_release(pr->pty);
            pr->pty = nullptr;
        }
        mb_kfree(pr, sizeof(devfs_priv_t), alignof(devfs_priv_t));
        vp->priv = nullptr;
    }
}

static const mb_vops_t g_devfs_vops = {
    .lookup = devfs_lookup,
    .read = devfs_read,
    .write = devfs_write,
    .getattr = devfs_getattr,
    .readdir = devfs_readdir,
    .get_tty = devfs_get_tty,
    .is_bpf = devfs_is_bpf,
    .is_auditpipe = devfs_is_auditpipe,
    .is_pf = devfs_is_pf,
    .get_tuntap_dev = devfs_get_tuntap_dev,
    .get_accel_dev = devfs_get_accel_dev,
    .get_av_dev = devfs_get_av_dev,
    .poll = devfs_poll,
    .reclaim = devfs_reclaim,
};

mb_errno_t mb_devfs_mount(mb_vnode_t *MB_NONNULL covered, const char *MB_NONNULL mountpoint,
                          mb_mount_t *MB_NULLABLE *MB_NONNULL out_mnt) {
    mb_mount_t *mnt = (mb_mount_t *)mb_kmalloc(sizeof(*mnt), alignof(mb_mount_t));
    if (mnt == nullptr) {
        return MB_ENOMEM;
    }
    memset(mnt, 0, sizeof(*mnt));
    memcpy(mnt->fstype, "devfs", 6U);
    size_t mplen = strnlen(mountpoint, sizeof(mnt->mountpoint) - 1U);
    memcpy(mnt->mountpoint, mountpoint, mplen);
    mnt->fsid = 2ULL;
    mb_vnode_retain(covered);
    mnt->covered = covered;

    mb_vnode_t *root = mb_vnode_alloc(mnt, MB_VDIR, 1ULL, &g_devfs_vops, nullptr);
    if (root == nullptr) {
        mb_vnode_release(covered);
        mb_kfree(mnt, sizeof(*mnt), alignof(mb_mount_t));
        return MB_ENOMEM;
    }
    mnt->root = root;
    mb_vfs_register_mount(covered, mnt);
    *out_mnt = mnt;
    return MB_OK;
}
