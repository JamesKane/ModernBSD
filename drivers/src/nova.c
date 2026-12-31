/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026, James R Kane */
/*
 * Layer 4 Native C23 NVIDIA Ada Lovelace (AD104, RTX 4070) & Blackwell
 * (GB203, RTX 5070 Ti) Clean-Room GPU Driver (`nova-drm` v0.0.0)
 * (docs/lld/nvidia.md, Track G7, Charter D15).
 *
 * Derived strictly from ../chinese-wall/specs/nvidia-nova.
 * Preserves UEFI GOP simpledrm (NVDisplay KMS not in baseline scope).
 * Zero LinuxKPI, zero GPL/LGPL, zero floating-point, zero raw-boundary lines.
 */

#include <core/accel.h>
#include <core/exec.h>
#include <core/lease.h>
#include <core/mem.h>
#include <core/sysctl.h>
#include <drivers/accel.h>
#include <drivers/pci.h>
#include <lib/nova.h>
#include <mb/log.h>
#include <mb/mem.h>
#include <mb/sync.h>
#include <stdatomic.h>

constexpr size_t NOVA_MAX_UNITS = 2U;
constexpr size_t NOVA_MAX_FILES = 16U;
constexpr size_t NOVA_MAX_BOS = 48U;

static uint32_t nv_rd32(const uint8_t *MB_NONNULL b, size_t off) {
    return (uint32_t)b[off] | ((uint32_t)b[off + 1U] << 8) | ((uint32_t)b[off + 2U] << 16) |
           ((uint32_t)b[off + 3U] << 24);
}

static uint64_t nv_rd64(const uint8_t *MB_NONNULL b, size_t off) {
    return (uint64_t)nv_rd32(b, off) | ((uint64_t)nv_rd32(b, off + 4U) << 32);
}

static void nv_wr32(uint8_t *MB_NONNULL b, size_t off, uint32_t v) {
    b[off] = (uint8_t)(v & 0xffU);
    b[off + 1U] = (uint8_t)((v >> 8) & 0xffU);
    b[off + 2U] = (uint8_t)((v >> 16) & 0xffU);
    b[off + 3U] = (uint8_t)((v >> 24) & 0xffU);
}

static void nv_wr64(uint8_t *MB_NONNULL b, size_t off, uint64_t v) {
    nv_wr32(b, off, (uint32_t)(v & 0xffffffffULL));
    nv_wr32(b, off + 4U, (uint32_t)(v >> 32));
}

typedef struct {
    bool used;
    uint32_t handle;
    uint64_t size;
} nova_bo_t;

typedef struct {
    uint64_t file_id;
    nova_bo_t bos[NOVA_MAX_BOS];
} nova_file_t;

typedef struct {
    uint32_t unit;
    mb_lease_t *MB_NULLABLE lease;
    mb_drm_dev_t drm;

    /* Strict rank order: core_lock (24) -> mm_lock (35) -> pramin_lock (38) -> tlb_lock (39). */
    mb_sleeplock_t core_lock;
    mb_sleeplock_t mm_lock;
    mb_spinlock_t pramin_lock;
    mb_spinlock_t tlb_lock;

    mb_nova_sim_t *MB_NONNULL sim;
    nova_file_t *MB_NULLABLE files[NOVA_MAX_FILES];
    uint32_t selftest_runs;
    atomic_bool gone;
} nova_dev_t;

static nova_dev_t *MB_NULLABLE g_nova[NOVA_MAX_UNITS] = {};
static bool g_nova_pci_registered = false;

static nova_file_t *MB_NULLABLE nova_get_file_locked(nova_dev_t *MB_NONNULL d, uint64_t file_id) {
    size_t free_slot = NOVA_MAX_FILES;
    for (size_t i = 0U; i < NOVA_MAX_FILES; i++) {
        if (d->files[i] != nullptr && d->files[i]->file_id == file_id) {
            return d->files[i];
        }
        if (d->files[i] == nullptr && free_slot == NOVA_MAX_FILES) {
            free_slot = i;
        }
    }
    if (free_slot == NOVA_MAX_FILES) {
        return nullptr;
    }
    nova_file_t *f = (nova_file_t *)mb_kmalloc(sizeof(nova_file_t), alignof(nova_file_t));
    if (f == nullptr) {
        return nullptr;
    }
    memset(f, 0, sizeof(*f));
    f->file_id = file_id;
    d->files[free_slot] = f;
    return f;
}

static void nova_release_file_locked(nova_dev_t *MB_NONNULL d, size_t idx) {
    nova_file_t *f = d->files[idx];
    if (f == nullptr) {
        return;
    }
    d->files[idx] = nullptr;
    mb_kfree(f, sizeof(nova_file_t), alignof(nova_file_t));
}

/* ---------------- `nova-drm` UAPI v0.0.0 Ioctls ---------------- */

static mb_errno_t nova_ioctl_info(nova_dev_t *MB_NONNULL d, const mb_drm_ioctl_ctx_t *MB_NONNULL icx,
                                  uint8_t *MB_NONNULL arg, size_t arg_len) {
    if (arg_len < 16U) {
        return MB_EINVAL;
    }
    uint32_t id = nv_rd32(arg, 0U);
    uint32_t req_size = nv_rd32(arg, 4U);
    uint64_t data_ua = nv_rd64(arg, 8U);
    if (id != MB_DRM_NOVA_INFO_GPU) {
        return MB_EINVAL;
    }
    if (data_ua == 0ULL) {
        /* Size probe: return sizeof(struct drm_nova_info_gpu) = 168 bytes. */
        nv_wr32(arg, 4U, (uint32_t)MB_DRM_NOVA_INFO_GPU_SIZE);
        return MB_OK;
    }
    mb_errno_t verr = mb_nova_validate_utf8_name((const uint8_t *)d->sim->gpu_name, 64U);
    if (mb_is_err(verr)) {
        return verr;
    }
    verr = mb_nova_validate_utf8_name((const uint8_t *)d->sim->gpu_short_name, 64U);
    if (mb_is_err(verr)) {
        return verr;
    }

    uint8_t payload[MB_DRM_NOVA_INFO_GPU_SIZE];
    memset(payload, 0, sizeof(payload));
    nv_wr32(payload, 0x00U, (uint32_t)d->sim->chip.arch);
    nv_wr32(payload, 0x04U, (uint32_t)d->sim->chip.chipid);
    nv_wr64(payload, 0x08U, d->sim->usable_vram_bytes);
    nv_wr64(payload, 0x10U, d->sim->bar1_size);
    memcpy(payload + 0x18U, d->sim->gpu_name, 64U);
    memcpy(payload + 0x58U, d->sim->gpu_short_name, 64U);
    memcpy(payload + 0x98U, d->sim->gpu_gid, 16U);

    size_t copy_len =
        (req_size < MB_DRM_NOVA_INFO_GPU_SIZE) ? (size_t)req_size : MB_DRM_NOVA_INFO_GPU_SIZE;
    if (copy_len > 0U) {
        mb_errno_t cerr = icx->copy_out(icx->opaque, payload, data_ua, copy_len);
        if (mb_is_err(cerr)) {
            return cerr;
        }
    }
    nv_wr32(arg, 4U, (uint32_t)copy_len);
    return MB_OK;
}

static mb_errno_t nova_ioctl_gem_create(nova_file_t *MB_NONNULL f,
                                        const mb_drm_ioctl_ctx_t *MB_NONNULL icx,
                                        uint8_t *MB_NONNULL arg, size_t arg_len) {
    if (arg_len < 16U) {
        return MB_EINVAL;
    }
    uint32_t pad = nv_rd32(arg, 4U);
    uint64_t size = nv_rd64(arg, 8U);
    if (pad != 0U || size == 0ULL || size > (UINT64_MAX - 4095ULL) ||
        size > (256ULL * 1024ULL * 1024ULL)) {
        return MB_EINVAL;
    }
    uint64_t aligned = (size + 4095ULL) & ~4095ULL;
    size_t slot = NOVA_MAX_BOS;
    for (size_t i = 0U; i < NOVA_MAX_BOS; i++) {
        if (!f->bos[i].used) {
            slot = i;
            break;
        }
    }
    if (slot == NOVA_MAX_BOS) {
        return MB_ENOSPC;
    }
    uint32_t handle = 0U;
    mb_buffer_t *buf = nullptr;
    mb_errno_t err = icx->new_gem(icx->opaque, aligned, &handle, &buf);
    if (mb_is_err(err)) {
        return err;
    }
    if (buf != nullptr) {
        mb_buffer_release(buf);
    }
    f->bos[slot] = (nova_bo_t){
        .used = true,
        .handle = handle,
        .size = aligned,
    };
    nv_wr32(arg, 0U, handle);
    return MB_OK;
}

static mb_errno_t nova_ioctl_gem_info(nova_file_t *MB_NONNULL f, uint8_t *MB_NONNULL arg,
                                      size_t arg_len) {
    if (arg_len < 16U) {
        return MB_EINVAL;
    }
    uint32_t handle = nv_rd32(arg, 0U);
    uint32_t pad = nv_rd32(arg, 4U);
    if (pad != 0U) {
        return MB_EINVAL;
    }
    for (size_t i = 0U; i < NOVA_MAX_BOS; i++) {
        if (f->bos[i].used && f->bos[i].handle == handle) {
            nv_wr64(arg, 8U, f->bos[i].size);
            return MB_OK;
        }
    }
    return MB_ENOENT;
}

static mb_errno_t nova_driver_ioctl(mb_drm_dev_t *MB_NONNULL dev,
                                    const mb_drm_ioctl_ctx_t *MB_NONNULL icx, uint8_t nr,
                                    void *MB_NONNULL arg, size_t arg_len,
                                    mb_sleepable_t *MB_NONNULL ctx) MB_REQUIRES(ctx) {
    nova_dev_t *d = (nova_dev_t *)dev->drv_priv;
    if (d == nullptr || atomic_load_explicit(&d->gone, memory_order_acquire)) {
        return MB_ENXIO;
    }
    mb_sleeplock_lock(&d->core_lock, ctx);
    nova_file_t *f = nova_get_file_locked(d, icx->file_id);
    if (f == nullptr) {
        mb_sleeplock_unlock(&d->core_lock);
        return MB_ENOMEM;
    }
    uint8_t *b = (uint8_t *)arg;
    mb_errno_t err = MB_ENOTTY;
    switch (nr) {
    case MB_DRM_NR_NOVA_INFO:
        err = nova_ioctl_info(d, icx, b, arg_len);
        break;
    case MB_DRM_NR_NOVA_GEM_CREATE:
        err = nova_ioctl_gem_create(f, icx, b, arg_len);
        break;
    case MB_DRM_NR_NOVA_GEM_INFO:
        err = nova_ioctl_gem_info(f, b, arg_len);
        break;
    default:
        err = MB_ENOTTY;
        break;
    }
    mb_sleeplock_unlock(&d->core_lock);
    return err;
}

static void nova_file_closed(mb_drm_dev_t *MB_NONNULL dev, uint64_t file_id) {
    nova_dev_t *d = (nova_dev_t *)dev->drv_priv;
    if (d == nullptr) {
        return;
    }
    mb_sleepable_t can_sleep = {};
    mb_sleepable_acquire(&can_sleep);
    mb_sleeplock_lock(&d->core_lock, &can_sleep);
    for (size_t i = 0U; i < NOVA_MAX_FILES; i++) {
        if (d->files[i] != nullptr && d->files[i]->file_id == file_id) {
            nova_release_file_locked(d, i);
            break;
        }
    }
    mb_sleeplock_unlock(&d->core_lock);
    mb_sleepable_release(&can_sleep);
}

static const mb_drm_ops_t g_nova_drm_ops = {
    .atomic_commit = nullptr, /* NVDisplay KMS out of baseline scope; UEFI GOP preserved. */
    .gpu_submit = nullptr,
    .driver_ioctl = nova_driver_ioctl,
    .file_closed = nova_file_closed,
    .mmap_special = nullptr,
};

/* ---------------- Dynamic Lease-Backed dev.nova.<unit>.* Sysctls ---------------- */

enum {
    NOVA_SYSCTL_CHIPID = 0,
    NOVA_SYSCTL_ARCH = 1,
    NOVA_SYSCTL_BOOT_STATE = 2,
    NOVA_SYSCTL_MMU_VER = 3,
    NOVA_SYSCTL_BAR1_SLOT = 4,
    NOVA_SYSCTL_DMA_BITS = 5,
    NOVA_SYSCTL_DOORBELLS = 6,
    NOVA_SYSCTL_PRAMIN_FLUSHES = 7,
    NOVA_SYSCTL_TLB_FLUSHES = 8,
    NOVA_SYSCTL_SELFTEST = 9,
};

static mb_errno_t nova_run_selftest(nova_dev_t *MB_NONNULL d, mb_sleepable_t *MB_NONNULL ctx)
    MB_REQUIRES(ctx) {
    mb_sleeplock_lock(&d->core_lock, ctx);
    mb_sleeplock_lock(&d->mm_lock, ctx);
    mb_spin_lock(&d->pramin_lock);
    mb_spin_lock(&d->tlb_lock);

    /* 1. Exercise GSP SWGEN0 ISR path (normal, non-fault). */
    mb_errno_t err = mb_nova_sim_gsp_isr(d->sim, false);
    /* 2. Exercise PRAMIN window touch + trailing read8 flush. */
    if (mb_is_ok(err)) {
        err = mb_nova_sim_pramin_touch(d->sim, d->sim->bar1_pde_base, 4096U);
    }
    /* 3. Exercise BAR1 VMM map (MMU v2 on AD104 / MMU v3 on GB203) + TLB flush + unmap. */
    uint64_t va = 0ULL;
    uint64_t pa = 0ULL;
    if (mb_is_ok(err)) {
        err = mb_nova_sim_bar1_map_vram(d->sim, 4U, true, &va, &pa);
    }
    if (mb_is_ok(err)) {
        err = mb_nova_sim_bar1_unmap(d->sim, va, 4U);
    }

    mb_spin_unlock(&d->tlb_lock);
    mb_spin_unlock(&d->pramin_lock);
    if (mb_is_ok(err)) {
        d->selftest_runs++;
    }
    mb_sleeplock_unlock(&d->mm_lock);
    mb_sleeplock_unlock(&d->core_lock);
    return err;
}

static mb_errno_t nova_sysctl_handler(void *MB_NULLABLE opaque, uint32_t arg,
                                      mb_sysctl_req_t *MB_NONNULL req,
                                      mb_sleepable_t *MB_NONNULL ctx) MB_REQUIRES(ctx) {
    nova_dev_t *d = (nova_dev_t *)opaque;
    if (d == nullptr || atomic_load_explicit(&d->gone, memory_order_acquire)) {
        return MB_ENXIO;
    }
    switch (arg) {
    case NOVA_SYSCTL_CHIPID:
        return mb_sysctl_out_u32(req, (uint32_t)d->sim->chip.chipid);
    case NOVA_SYSCTL_ARCH:
        return mb_sysctl_out_u32(req, (uint32_t)d->sim->chip.arch);
    case NOVA_SYSCTL_BOOT_STATE:
        return mb_sysctl_out_u32(req, (uint32_t)d->sim->boot_state);
    case NOVA_SYSCTL_MMU_VER:
        return mb_sysctl_out_u32(req, (uint32_t)d->sim->chip.mmu_ver);
    case NOVA_SYSCTL_BAR1_SLOT:
        return mb_sysctl_out_u32(req, (uint32_t)d->sim->chip.bar1_slot);
    case NOVA_SYSCTL_DMA_BITS:
        return mb_sysctl_out_u32(req, (uint32_t)d->sim->chip.dma_bits);
    case NOVA_SYSCTL_DOORBELLS:
        return mb_sysctl_out_u32(req, d->sim->gin_doorbell_count);
    case NOVA_SYSCTL_PRAMIN_FLUSHES:
        return mb_sysctl_out_u32(req, d->sim->pramin_flushes);
    case NOVA_SYSCTL_TLB_FLUSHES:
        return mb_sysctl_out_u32(req, d->sim->tlb_flushes);
    case NOVA_SYSCTL_SELFTEST: {
        int32_t v = 0;
        if (mb_sysctl_in_i32(req, &v) && v != 0) {
            mb_errno_t err = nova_run_selftest(d, ctx);
            if (mb_is_err(err)) {
                return err;
            }
        }
        return mb_sysctl_out_u32(req, d->selftest_runs);
    }
    default:
        return MB_ENOENT;
    }
}

static void nova_register_sysctls(nova_dev_t *MB_NONNULL d) {
    static const struct {
        const char *MB_NONNULL suffix;
        const char *MB_NONNULL descr;
        uint32_t arg;
        uint32_t flags;
    } k_nodes[] = {
        { "chipid", "NVIDIA NV_PMC_BOOT_42 12-bit chipset ID", NOVA_SYSCTL_CHIPID, MB_SYSCTL_RD },
        { "arch", "NVIDIA GPU architecture code (0x19=Ada, 0x1b=GB20x)", NOVA_SYSCTL_ARCH,
          MB_SYSCTL_RD },
        { "boot_state", "Nova GSP-RM boot state machine", NOVA_SYSCTL_BOOT_STATE, MB_SYSCTL_RD },
        { "mmu_version", "GPU MMU page-table version (2=AD104, 3=GB203)", NOVA_SYSCTL_MMU_VER,
          MB_SYSCTL_RD },
        { "bar1_slot", "PCI resource slot of BAR1 VRAM aperture", NOVA_SYSCTL_BAR1_SLOT,
          MB_SYSCTL_RD },
        { "dma_bits", "GPU DMA physical address width in bits", NOVA_SYSCTL_DMA_BITS,
          MB_SYSCTL_RD },
        { "gin_doorbells", "GIN doorbell vector 129 verified deliveries", NOVA_SYSCTL_DOORBELLS,
          MB_SYSCTL_RD },
        { "pramin_flushes", "PRAMIN window trailing read8 barriers", NOVA_SYSCTL_PRAMIN_FLUSHES,
          MB_SYSCTL_RD },
        { "tlb_flushes", "Serialized NV_TLB_FLUSH_CTRL invalidations", NOVA_SYSCTL_TLB_FLUSHES,
          MB_SYSCTL_RD },
        { "selftest", "Run Nova GIN + PRAMIN + MMU + BAR1 VMM self-test", NOVA_SYSCTL_SELFTEST,
          MB_SYSCTL_RD | MB_SYSCTL_WR },
    };

    for (size_t i = 0U; i < sizeof(k_nodes) / sizeof(k_nodes[0]); i++) {
        char name[MB_SYSCTL_NAME_MAX];
        (void)mb_snprintf(name, sizeof(name), "dev.nova.%u.%s", (unsigned int)d->unit,
                          k_nodes[i].suffix);
        mb_sysctl_desc_t desc = {
            .name = name,
            .descr = k_nodes[i].descr,
            .type = MB_SYSCTL_UINT,
            .flags = k_nodes[i].flags,
            .handler = nova_sysctl_handler,
            .opaque = d,
            .arg = k_nodes[i].arg,
            .lease = d->lease,
        };
        (void)mb_sysctl_register(&desc, nullptr);
    }
}

/* ---------------- Attach / Detach / PCI Registration ---------------- */

static mb_errno_t nova_attach_unit(uint32_t unit, enum mb_nova_chipid chipid,
                                   const mb_pci_dev_t *MB_NULLABLE pdev,
                                   mb_lease_t *MB_NONNULL parent_lease,
                                   mb_lease_t *MB_NULLABLE *MB_NULLABLE out_dev_lease) {
    if (unit >= NOVA_MAX_UNITS || g_nova[unit] != nullptr) {
        return MB_ENOSPC;
    }
    nova_dev_t *d = (nova_dev_t *)mb_kmalloc(sizeof(nova_dev_t), alignof(nova_dev_t));
    if (d == nullptr) {
        return MB_ENOMEM;
    }
    memset(d, 0, sizeof(*d));
    d->unit = unit;

    d->sim = (mb_nova_sim_t *)mb_kmalloc(sizeof(mb_nova_sim_t), alignof(mb_nova_sim_t));
    if (d->sim == nullptr) {
        mb_kfree(d, sizeof(nova_dev_t), alignof(nova_dev_t));
        return MB_ENOMEM;
    }

    static const mb_lease_ops_t k_nova_lease_ops = {};
    char lname[16];
    (void)mb_snprintf(lname, sizeof(lname), "nova%u", (unsigned int)unit);
    mb_lease_t *lease = nullptr;
    mb_errno_t err = mb_lease_create(lname, parent_lease, &k_nova_lease_ops, &lease);
    if (mb_is_err(err) || lease == nullptr) {
        mb_kfree(d->sim, sizeof(mb_nova_sim_t), alignof(mb_nova_sim_t));
        mb_kfree(d, sizeof(nova_dev_t), alignof(nova_dev_t));
        return mb_is_err(err) ? err : MB_ENOMEM;
    }
    d->lease = lease;

    mb_sleeplock_init(&d->core_lock, "nova_core", MB_RANK_ACCEL);
    mb_sleeplock_init(&d->mm_lock, "nova_mm", MB_RANK_GPU);
    mb_spin_init_rank(&d->pramin_lock, MB_RANK_POWER);
    mb_spin_init_rank(&d->tlb_lock, MB_RANK_FENCE);

    mb_nova_sim_init(d->sim, chipid);
    err = mb_nova_sim_boot(d->sim);
    if (mb_is_err(err)) {
        mb_lease_end(lease, MB_END_ASKED);
        mb_kfree(d->sim, sizeof(mb_nova_sim_t), alignof(mb_nova_sim_t));
        mb_kfree(d, sizeof(nova_dev_t), alignof(nova_dev_t));
        return err;
    }

    /* Probe-time BAR1 VMM self-test (Spec 04 §4.6.4). */
    uint64_t test_va = 0ULL;
    uint64_t test_pa = 0ULL;
    err = mb_nova_sim_bar1_map_vram(d->sim, 2U, true, &test_va, &test_pa);
    if (mb_is_ok(err)) {
        err = mb_nova_sim_bar1_unmap(d->sim, test_va, 2U);
    }
    if (mb_is_err(err)) {
        (void)mb_nova_sim_unload(d->sim);
        mb_lease_end(lease, MB_END_ASKED);
        mb_kfree(d->sim, sizeof(mb_nova_sim_t), alignof(mb_nova_sim_t));
        mb_kfree(d, sizeof(nova_dev_t), alignof(nova_dev_t));
        return err;
    }

    /* Register DRM node with exact nova-drm 0.0.0 ABI without disturbing UEFI GOP simpledrm. */
    d->drm.has_card = true;
    d->drm.has_render = true;
    d->drm.card_minor = UINT32_MAX;
    d->drm.render_minor = UINT32_MAX;
    d->drm.kind = MB_DRM_DEV_NOVA;
    d->drm.caps = MB_DRM_CAP_RENDER | MB_DRM_CAP_PRIME;
    d->drm.explicit_version = true;
    d->drm.version_major = 0;
    d->drm.version_minor = 0;
    d->drm.version_patchlevel = 0;
    (void)mb_snprintf(d->drm.name, sizeof(d->drm.name), "nova-drm");
    (void)mb_snprintf(d->drm.desc, sizeof(d->drm.desc), "NVIDIA Graphics and Compute");
    if (pdev != nullptr) {
        (void)mb_snprintf(d->drm.busid, sizeof(d->drm.busid), "pci:0000:%02x:%02x.%u",
                          (unsigned int)pdev->bus, (unsigned int)pdev->dev,
                          (unsigned int)pdev->func);
    } else {
        (void)mb_snprintf(d->drm.busid, sizeof(d->drm.busid), "pci:0000:%02x:00.0",
                          (unsigned int)(0x01U + unit));
    }
    d->drm.lease = lease;
    d->drm.ops = &g_nova_drm_ops;
    d->drm.drv_priv = d;

    err = mb_accel_drm_register(&d->drm);
    if (mb_is_err(err)) {
        (void)mb_nova_sim_unload(d->sim);
        mb_lease_end(lease, MB_END_ASKED);
        mb_kfree(d->sim, sizeof(mb_nova_sim_t), alignof(mb_nova_sim_t));
        mb_kfree(d, sizeof(nova_dev_t), alignof(nova_dev_t));
        return err;
    }

    mb_lease_mark_live(lease);
    nova_register_sysctls(d);
    g_nova[unit] = d;
    if (out_dev_lease != nullptr) {
        *out_dev_lease = lease;
    }
    mb_logf("  nova%u: attached %s (arch=0x%02x chip=0x%03x MMUv%u BAR1-slot=%u DMA=%ub) "
            "-> card%u/renderD%u\n",
            (unsigned int)unit, d->sim->gpu_name, (unsigned int)d->sim->chip.arch,
            (unsigned int)d->sim->chip.chipid, (unsigned int)d->sim->chip.mmu_ver,
            (unsigned int)d->sim->chip.bar1_slot, (unsigned int)d->sim->chip.dma_bits,
            (unsigned int)d->drm.card_minor, (unsigned int)d->drm.render_minor);
    return MB_OK;
}

static void nova_detach_unit(uint32_t unit, uint32_t *MB_NONNULL out_rem) {
    if (unit >= NOVA_MAX_UNITS || g_nova[unit] == nullptr) {
        return;
    }
    nova_dev_t *d = g_nova[unit];
    mb_sleepable_t can_sleep = {};
    mb_sleepable_acquire(&can_sleep);

    mb_sysctl_unregister_owner(d);
    mb_accel_drm_unregister(&d->drm);
    atomic_store_explicit(&d->gone, true, memory_order_release);

    mb_sleeplock_lock(&d->core_lock, &can_sleep);
    mb_sleeplock_lock(&d->mm_lock, &can_sleep);
    for (size_t i = 0U; i < NOVA_MAX_FILES; i++) {
        if (d->files[i] != nullptr) {
            nova_release_file_locked(d, i);
        }
    }
    mb_spin_lock(&d->pramin_lock);
    mb_spin_lock(&d->tlb_lock);
    (void)mb_nova_sim_unload(d->sim);
    mb_spin_unlock(&d->tlb_lock);
    mb_spin_unlock(&d->pramin_lock);
    mb_sleeplock_unlock(&d->mm_lock);
    mb_sleeplock_unlock(&d->core_lock);

    mb_lease_t *l = d->lease;
    g_nova[unit] = nullptr;
    d->lease = nullptr;
    d->drm.lease = nullptr;
    if (l != nullptr) {
        mb_lease_end(l, MB_END_ASKED);
        *out_rem += mb_lease_ledger_count(l);
    }
    mb_kfree(d->sim, sizeof(mb_nova_sim_t), alignof(mb_nova_sim_t));
    mb_kfree(d, sizeof(nova_dev_t), alignof(nova_dev_t));
    mb_sleepable_release(&can_sleep);
}

static bool nova_pci_match(const mb_pci_dev_t *MB_NONNULL dev) {
    uint32_t cc = ((uint32_t)dev->class_code << 16) | ((uint32_t)dev->subclass << 8) |
                  (uint32_t)dev->progif;
    return mb_nova_match_pci(dev->vendor_id, dev->device_id, cc, nullptr);
}

static mb_errno_t nova_pci_attach(const mb_pci_dev_t *MB_NONNULL dev,
                                  mb_lease_t *MB_NONNULL parent_lease,
                                  mb_lease_t *MB_NULLABLE *MB_NULLABLE out_dev_lease) {
    uint32_t cc = ((uint32_t)dev->class_code << 16) | ((uint32_t)dev->subclass << 8) |
                  (uint32_t)dev->progif;
    enum mb_nova_chipid hint = MB_NOVA_CHIP_AD104;
    if (!mb_nova_match_pci(dev->vendor_id, dev->device_id, cc, &hint)) {
        return MB_ENODEV;
    }
    for (uint32_t u = 0U; u < NOVA_MAX_UNITS; u++) {
        if (g_nova[u] == nullptr) {
            return nova_attach_unit(u, hint, dev, parent_lease, out_dev_lease);
        }
    }
    return MB_ENOSPC;
}

static const mb_pci_driver_ops_t g_nova_pci_drv = {
    .name = "nova",
    .match = nova_pci_match,
    .attach = nova_pci_attach,
};

mb_errno_t mb_nova_module_load(mb_lease_t *MB_NONNULL mod_lease) {
    if (!g_nova_pci_registered) {
        if (mb_is_ok(mb_pci_register_driver(&g_nova_pci_drv, mod_lease))) {
            g_nova_pci_registered = true;
        }
    }
    /* If no physical NVIDIA PCI GPU matched (e.g., QEMU), attach simulated AD104 (RTX 4070)
     * and GB203 (RTX 5070 Ti) units for 3-ISA dual-generation verification. */
    if (g_nova[0] == nullptr) {
        mb_errno_t err = nova_attach_unit(0U, MB_NOVA_CHIP_AD104, nullptr, mod_lease, nullptr);
        if (mb_is_err(err)) {
            return err;
        }
        err = nova_attach_unit(1U, MB_NOVA_CHIP_GB203, nullptr, mod_lease, nullptr);
        if (mb_is_err(err)) {
            uint32_t rem = 0U;
            nova_detach_unit(0U, &rem);
            return err;
        }
    }
    return MB_OK;
}

mb_errno_t mb_nova_module_unload(uint32_t *MB_NONNULL out_ledger_rem) {
    uint32_t rem = 0U;
    for (uint32_t u = 0U; u < NOVA_MAX_UNITS; u++) {
        nova_detach_unit(u, &rem);
    }
    if (g_nova_pci_registered) {
        mb_pci_unregister_driver(&g_nova_pci_drv);
        g_nova_pci_registered = false;
    }
    *out_ledger_rem = rem;
    return MB_OK;
}
