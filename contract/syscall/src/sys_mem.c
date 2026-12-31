/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026, James R Kane */
/*
 * FreeBSD virtual memory syscalls: mmap, munmap, mprotect, madvise, minherit,
 * msync, mlock, munlock. Supports MAP_ALIGNED(n) for jemalloc.
 */

#include "syscall_priv.h"
#include <core/accel.h>
#include <services/accel.h>
#include <services/ipc.h>

static uint8_t freebsd_prot_to_vm(int prot) {
    uint8_t out = 0U;
    if ((prot & PROT_READ) != 0) {
        out |= MB_VM_PROT_READ;
    }
    if ((prot & PROT_WRITE) != 0) {
        out |= MB_VM_PROT_WRITE;
    }
    if ((prot & PROT_EXEC) != 0) {
        out |= MB_VM_PROT_EXEC;
    }
    return out;
}

bool mb_sys_dispatch_mem(mb_proc_t *MB_NONNULL p, uint32_t num,
                         const uint64_t args[MB_NONNULL static 8], mb_sysret_t *MB_NONNULL ret,
                         mb_errno_t *MB_NONNULL out_err, mb_sleepable_t *MB_NONNULL ctx)
    MB_REQUIRES(ctx) {
    if (p->vmspace == nullptr) {
        *out_err = MB_EINVAL;
        return true;
    }

    switch (num) {
    case SYS_mmap: {
        uint64_t addr = args[0];
        uint64_t len = args[1];
        int prot = (int)args[2];
        int flags = (int)args[3];
        int fd = (int)(int32_t)args[4];
        uint64_t offset = args[5];

        if (len == 0ULL) {
            *out_err = MB_EINVAL;
            return true;
        }
        bool is_guard = (flags & MAP_GUARD) != 0;
        bool is_stack = (flags & MAP_STACK) != 0;
        bool is_anon = ((flags & MAP_ANON) != 0) || is_guard || is_stack;
        bool is_fixed = (flags & MAP_FIXED) != 0;
        bool is_shared = (flags & MAP_SHARED) != 0;
        bool is_private = ((flags & MAP_PRIVATE) != 0) || (!is_shared && is_anon);
        if (!is_shared && !is_private) {
            *out_err = MB_EINVAL;
            return true;
        }
        if ((offset & 4095ULL) != 0ULL) {
            *out_err = MB_EINVAL;
            return true;
        }

        uint64_t align = 4096ULL;
        uint32_t align_bits = ((uint32_t)flags >> MAP_ALIGNMENT_SHIFT) & 0xffU;
        if (align_bits >= 12U && align_bits <= 30U) {
            align = 1ULL << align_bits;
        }

        uint8_t vm_prot = freebsd_prot_to_vm(prot);
        uint32_t vm_flags = (is_shared ? MB_VM_MAP_SHARED : MB_VM_MAP_PRIVATE) |
                            (is_fixed ? MB_VM_MAP_FIXED : 0U) |
                            (is_anon ? MB_VM_MAP_ANON : 0U) |
                            ((flags & MAP_STACK) != 0 ? MB_VM_MAP_STACK : 0U);

        mb_vm_object_t *obj = nullptr;
        if (!is_anon) {
            if (p->fds == nullptr) {
                *out_err = MB_EBADF;
                return true;
            }
            mb_cap_rights_t req = MB_CAP_MMAP_R;
            if ((prot & PROT_WRITE) != 0 && is_shared) {
                req |= MB_CAP_MMAP_W;
            }
            mb_file_t *f = nullptr;
            mb_errno_t err = mb_fd_lookup(p->fds, fd, req, &f);
            if (mb_is_err(err) || f == nullptr) {
                *out_err = mb_is_err(err) ? err : MB_EBADF;
                return true;
            }
            if (f->kind == MB_FILE_SHM && f->shm != nullptr) {
                obj = mb_shm_get_vmobj(f->shm);
                mb_file_release(f);
            } else if (f->kind == MB_FILE_DMABUF && f->dmabuf != nullptr) {
                obj = mb_buffer_get_vmobj(f->dmabuf);
                mb_file_release(f);
            } else if (f->kind == MB_FILE_DRM && f->drm_client != nullptr) {
                obj = mb_drm_client_mmap_vmobj(f->drm_client, offset, len, ctx);
                mb_file_release(f);
                offset = 0ULL; /* DRM dumb/GEM/MMIO mmap offset identifies the BO or special page */
            } else if (f->vnode != nullptr && f->vnode->ops->get_vmobj != nullptr) {
                obj = f->vnode->ops->get_vmobj(f->vnode);
                mb_file_release(f);
            } else {
                mb_file_release(f);
                *out_err = MB_ENODEV;
                return true;
            }
            if (obj == nullptr) {
                *out_err = MB_ENODEV;
                return true;
            }
        }

        uint64_t out_va = 0ULL;
        mb_errno_t err = mb_vmspace_map_aligned(p->vmspace, addr, len, align, vm_prot,
                                                vm_prot | MB_VM_PROT_READ, vm_flags, obj, offset,
                                                &out_va, ctx);
        if (obj != nullptr) {
            mb_vm_obj_release(obj);
        }
        *out_err = err;
        ret->r0 = out_va;
        return true;
    }

    case SYS_munmap: {
        *out_err = mb_vmspace_unmap(p->vmspace, args[0], args[1], ctx);
        ret->r0 = 0ULL;
        return true;
    }

    case SYS_mprotect: {
        uint8_t vm_prot = freebsd_prot_to_vm((int)args[2]);
        *out_err = mb_vmspace_protect(p->vmspace, args[0], args[1], vm_prot, ctx);
        ret->r0 = 0ULL;
        return true;
    }

    case SYS_madvise:
    case SYS_msync:
    case SYS_mlock:
    case SYS_munlock:
    case SYS_minherit: {
        *out_err = MB_OK;
        ret->r0 = 0ULL;
        return true;
    }

    default:
        return false;
    }
}
