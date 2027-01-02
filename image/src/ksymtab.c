/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026, James R Kane */
/*
 * Layer 7 Curated Kernel Symbol Export Table (.mb_ksymtab) for native C23
 * loadable kernel modules (.ko) (docs/lld/module-linking.md).
 * Exports only vetted L0/L3/L4/L5 interfaces — zero raw L1 primitives exposed.
 * Zero raw-boundary lines.
 */

#include <core/accel.h>
#include <core/dma.h>
#include <core/exec.h>
#include <core/iommu.h>
#include <core/kld.h>
#include <core/lease.h>
#include <core/mem.h>
#include <core/power.h>
#include <core/sysctl.h>
#include <drivers/accel.h>
#include <drivers/block.h>
#include <drivers/input.h>
#include <drivers/pci.h>
#include <drivers/sound.h>
#include <mb/log.h>
#include <mb/mem.h>
#include <mb/sync.h>
#include <services/event.h>
#include <services/fs.h>
#include <services/geom.h>
#include <services/vfs.h>
#include <services/zfs_ctl.h>

extern uintptr_t __stack_chk_guard;
extern void __stack_chk_fail(void);

/* Compiler freestanding & stack-protector runtime helpers */
MB_EXPORT_SYMBOL(memcpy);
MB_EXPORT_SYMBOL(memmove);
MB_EXPORT_SYMBOL(memset);
MB_EXPORT_SYMBOL(memcmp);
MB_EXPORT_SYMBOL(strlen);
MB_EXPORT_SYMBOL(strnlen);
MB_EXPORT_SYMBOL(strcmp);
MB_EXPORT_SYMBOL(strncmp);
MB_EXPORT_SYMBOL(__stack_chk_guard);
MB_EXPORT_SYMBOL(__stack_chk_fail);

/* L0 Foundation: logging, synchronization, reference counting */
MB_EXPORT_SYMBOL(mb_logf);
MB_EXPORT_SYMBOL(mb_snprintf);
MB_EXPORT_SYMBOL(mb_errno_name);
MB_EXPORT_SYMBOL(mb_spin_lock);
MB_EXPORT_SYMBOL(mb_spin_trylock);
MB_EXPORT_SYMBOL(mb_spin_unlock);
MB_EXPORT_SYMBOL(mb_ref_acquire);
MB_EXPORT_SYMBOL(mb_ref_acquire_unless_zero);
MB_EXPORT_SYMBOL(mb_ref_release);
MB_EXPORT_SYMBOL(mb_platform_panic);

/* L3 Core Memory, Execution, Leases, DMA, Power, IOMMU, Accel (GPU-ready) */
MB_EXPORT_SYMBOL(mb_kmalloc);
MB_EXPORT_SYMBOL(mb_kfree);
MB_EXPORT_SYMBOL(mb_zone_create);
MB_EXPORT_SYMBOL(mb_zone_alloc);
MB_EXPORT_SYMBOL(mb_zone_free);
MB_EXPORT_SYMBOL(mb_kmap_memory);
MB_EXPORT_SYMBOL(mb_kmap_device);
MB_EXPORT_SYMBOL(mb_kmap_end);
MB_EXPORT_SYMBOL(mb_kmap_va_to_ptr);
MB_EXPORT_SYMBOL(mb_thread_spawn);
MB_EXPORT_SYMBOL(mb_thread_join);
MB_EXPORT_SYMBOL(mb_yield);
MB_EXPORT_SYMBOL(mb_sleep_ms);
MB_EXPORT_SYMBOL(mb_now_ns);
MB_EXPORT_SYMBOL(mb_delay_us);
MB_EXPORT_SYMBOL(mb_sleeplock_init);
MB_EXPORT_SYMBOL(mb_sleeplock_lock);
MB_EXPORT_SYMBOL(mb_sleeplock_unlock);
MB_EXPORT_SYMBOL(mb_lease_create);
MB_EXPORT_SYMBOL(mb_lease_set_state);
MB_EXPORT_SYMBOL(mb_lease_set_bus_isolate);
MB_EXPORT_SYMBOL(mb_lease_mark_live);
MB_EXPORT_SYMBOL(mb_lease_end);
MB_EXPORT_SYMBOL(mb_lease_enter);
MB_EXPORT_SYMBOL(mb_lease_leave);
MB_EXPORT_SYMBOL(mb_lease_grant_regs);
MB_EXPORT_SYMBOL(mb_lease_grant_irq);
MB_EXPORT_SYMBOL(mb_lease_grant_pub);
MB_EXPORT_SYMBOL(mb_lease_track_dma);
MB_EXPORT_SYMBOL(mb_lease_untrack_dma);
MB_EXPORT_SYMBOL(mb_lease_ledger_count);
MB_EXPORT_SYMBOL(mb_sysctl_register);
MB_EXPORT_SYMBOL(mb_sysctl_unregister);
MB_EXPORT_SYMBOL(mb_sysctl_unregister_owner);
MB_EXPORT_SYMBOL(mb_memview_for_pci);
MB_EXPORT_SYMBOL(mb_dma_alloc_coherent);
MB_EXPORT_SYMBOL(mb_dma_free_coherent);
MB_EXPORT_SYMBOL(mb_dma_map_buffer);
MB_EXPORT_SYMBOL(mb_dma_unmap_buffer);
MB_EXPORT_SYMBOL(mb_dma_sync);
MB_EXPORT_SYMBOL(mb_power_island_find);
MB_EXPORT_SYMBOL(mb_power_island_hold);
MB_EXPORT_SYMBOL(mb_power_island_release);
MB_EXPORT_SYMBOL(mb_fence_create);
MB_EXPORT_SYMBOL(mb_fence_create_signalled);
MB_EXPORT_SYMBOL(mb_fence_signal);
MB_EXPORT_SYMBOL(mb_fence_fail);
MB_EXPORT_SYMBOL(mb_fence_wait);
MB_EXPORT_SYMBOL(mb_fence_wait_ns);
MB_EXPORT_SYMBOL(mb_fence_retain);
MB_EXPORT_SYMBOL(mb_fence_release);
MB_EXPORT_SYMBOL(mb_ww_acquire_init);
MB_EXPORT_SYMBOL(mb_ww_mutex_init);
MB_EXPORT_SYMBOL(mb_ww_mutex_lock);
MB_EXPORT_SYMBOL(mb_ww_mutex_unlock);
MB_EXPORT_SYMBOL(mb_buffer_create);
MB_EXPORT_SYMBOL(mb_buffer_retain);
MB_EXPORT_SYMBOL(mb_buffer_release);
MB_EXPORT_SYMBOL(mb_buffer_engine_read);
MB_EXPORT_SYMBOL(mb_buffer_engine_write);
MB_EXPORT_SYMBOL(mb_buffer_get_phys_pages);

/* L4 Drivers: PCI, DRM/Accel, Panthor, Block, Input, Sound */
MB_EXPORT_SYMBOL(mb_pci_cfg_read8);
MB_EXPORT_SYMBOL(mb_pci_cfg_read16);
MB_EXPORT_SYMBOL(mb_pci_cfg_read32);
MB_EXPORT_SYMBOL(mb_pci_cfg_write16);
MB_EXPORT_SYMBOL(mb_pci_cfg_write32);
MB_EXPORT_SYMBOL(mb_pci_setup_irq);
MB_EXPORT_SYMBOL(mb_pci_isolate_dev);
MB_EXPORT_SYMBOL(mb_pci_register_driver);
MB_EXPORT_SYMBOL(mb_pci_unregister_driver);
MB_EXPORT_SYMBOL(mb_accel_drm_register);
MB_EXPORT_SYMBOL(mb_accel_drm_unregister);
MB_EXPORT_SYMBOL(mb_panthor_rebind);
MB_EXPORT_SYMBOL(mb_panthor_unbind);
MB_EXPORT_SYMBOL(mb_radeon_module_load);
MB_EXPORT_SYMBOL(mb_radeon_module_unload);
MB_EXPORT_SYMBOL(mb_i915_module_load);
MB_EXPORT_SYMBOL(mb_i915_module_unload);
MB_EXPORT_SYMBOL(mb_adreno_module_load);
MB_EXPORT_SYMBOL(mb_adreno_module_unload);
MB_EXPORT_SYMBOL(mb_nova_module_load);
MB_EXPORT_SYMBOL(mb_nova_module_unload);
MB_EXPORT_SYMBOL(mb_input_register);
MB_EXPORT_SYMBOL(mb_input_unregister);
MB_EXPORT_SYMBOL(mb_input_push_event);
MB_EXPORT_SYMBOL(mb_sound_register);
MB_EXPORT_SYMBOL(mb_sound_unregister);

/* L5 Services: VFS, devfs, devctl */
MB_EXPORT_SYMBOL(mb_vnode_alloc);
MB_EXPORT_SYMBOL(mb_vnode_retain);
MB_EXPORT_SYMBOL(mb_vnode_release);
MB_EXPORT_SYMBOL(mb_vfs_register_mount);
MB_EXPORT_SYMBOL(mb_vfs_unregister_mount);
MB_EXPORT_SYMBOL(mb_mount_init_dynamic);
MB_EXPORT_SYMBOL(mb_vfs_register_fs);
MB_EXPORT_SYMBOL(mb_vfs_unregister_fs);
MB_EXPORT_SYMBOL(mb_devfs_register_cdev);
MB_EXPORT_SYMBOL(mb_devfs_unregister_cdev);
MB_EXPORT_SYMBOL(mb_devctl_notify);
MB_EXPORT_SYMBOL(mb_zfs_mount);
MB_EXPORT_SYMBOL(mb_zfs_module_load);
MB_EXPORT_SYMBOL(mb_zfs_module_quiesce);
MB_EXPORT_SYMBOL(mb_zfs_module_unload);
