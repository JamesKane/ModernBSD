/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026, James R Kane */
/*
 * Layer 6 POSIX/SysV IPC Syscalls (shm_open2, shm_unlink, shmget/shmat/shmdt/
 * shmctl, semget/semop/__semctl, msgget/msgsnd/msgrcv/msgctl) and Built-in
 * Kernel Linker Reporting (kldstat, kldfind, kldnext, kldfirstmod, kldload,
 * modfind, modfnext, modstat). Zero raw-boundary lines.
 */

#include "syscall_priv.h"
#include <core/mem.h>
#include <mb/mem.h>
#include <services/ipc.h>

/* Built-in kernel modules reported cleanly to kldstat(8), geom(8), gpart(8), ifconfig(8). */
static const char *const k_builtin_mods[] = {
    "kernel",    "g_disk",     "g_part",     "g_part_gpt", "g_part_mbr",
    "g_label",   "g_md",       "ufs",        "msdosfs",    "tmpfs",
    "devfs",     "virtio_pci", "virtio_blk", "virtio_random",
};

static int find_builtin_mod(const char *MB_NONNULL name) {
    for (size_t i = 0U; i < MB_ARRAY_LEN(k_builtin_mods); i++) {
        if (strcmp(k_builtin_mods[i], name) == 0) {
            return (int)(i + 1U);
        }
    }
    return -1;
}

bool mb_sys_dispatch_ipc(mb_proc_t *MB_NONNULL p, uint32_t num,
                         const uint64_t args[MB_NONNULL static 8], mb_sysret_t *MB_NONNULL ret,
                         mb_errno_t *MB_NONNULL out_err, mb_sleepable_t *MB_NONNULL ctx)
    MB_REQUIRES(ctx) {
    switch (num) {
    /* ---------------- POSIX Shared Memory ---------------- */
    case SYS_shm_open2: {
        uint64_t path_ua = args[0];
        int flags = (int)args[1];
        uint32_t mode = (uint32_t)args[2];
        char path_buf[128] = {};
        const char *path_ptr = nullptr;
        if (path_ua != (uint64_t)(uintptr_t)SHM_ANON && path_ua != 0ULL) {
            mb_errno_t cerr = arch_copyinstr(path_ua, path_buf, sizeof(path_buf), nullptr);
            if (mb_is_err(cerr)) {
                *out_err = cerr;
                return true;
            }
            path_ptr = path_buf;
        }
        uint32_t oflags = 0U;
        if ((flags & O_ACCMODE) == O_WRONLY) {
            oflags |= MB_O_WRONLY;
        } else if ((flags & O_ACCMODE) == O_RDWR) {
            oflags |= MB_O_RDWR;
        }
        if ((flags & O_CREAT) != 0) {
            oflags |= MB_O_CREAT;
        }
        if ((flags & O_EXCL) != 0) {
            oflags |= MB_O_EXCL;
        }
        if ((flags & O_TRUNC) != 0) {
            oflags |= MB_O_TRUNC;
        }
        uint32_t fflags = ((flags & O_CLOEXEC) != 0) ? MB_FD_CLOEXEC : 0U;

        mb_cred_t *cr = mb_proc_get_cred(p);
        mb_shm_obj_t *shm = nullptr;
        mb_errno_t err = mb_posix_shm_open(path_ptr, oflags, mode, cr->euid, cr->egid, &shm);
        mb_cred_release(cr);
        if (mb_is_err(err) || shm == nullptr) {
            *out_err = mb_is_err(err) ? err : MB_ENOMEM;
            return true;
        }
        mb_file_t *f = mb_file_alloc_shm(shm, oflags);
        mb_shm_release(shm);
        if (f == nullptr) {
            *out_err = MB_ENOMEM;
            return true;
        }
        int fd = -1;
        err = mb_fd_install(p->fds, f, fflags, MB_CAP_ALL, 0, &fd);
        mb_file_release(f);
        *out_err = err;
        ret->r0 = (uint64_t)(uint32_t)fd;
        return true;
    }

    case SYS_shm_unlink: {
        char path[128] = {};
        mb_errno_t err = arch_copyinstr(args[0], path, sizeof(path), nullptr);
        if (mb_is_ok(err)) {
            err = mb_posix_shm_unlink(path);
        }
        *out_err = err;
        ret->r0 = 0ULL;
        return true;
    }

    /* ---------------- SysV SHM ---------------- */
    case SYS_shmget: {
        mb_cred_t *cr = mb_proc_get_cred(p);
        int32_t id = -1;
        mb_errno_t err = mb_sysv_shmget((int32_t)args[0], (size_t)args[1], (int32_t)args[2],
                                        cr->euid, cr->egid, p->pid, &id);
        mb_cred_release(cr);
        *out_err = err;
        ret->r0 = (uint64_t)(uint32_t)id;
        return true;
    }

    case SYS_shmat: {
        int32_t shmid = (int32_t)args[0];
        uint64_t hint = args[1];
        int flags = (int)args[2];
        mb_vm_object_t *vmo = nullptr;
        size_t sz = 0U;
        mb_errno_t err = mb_sysv_shm_lookup_vmobj(shmid, p->pid, &vmo, &sz);
        if (mb_is_err(err) || vmo == nullptr) {
            *out_err = mb_is_err(err) ? err : MB_EINVAL;
            return true;
        }
        uint8_t prot = MB_VM_PROT_READ | (((flags & SHM_RDONLY) == 0) ? MB_VM_PROT_WRITE : 0U);
        uint64_t out_va = 0ULL;
        err = mb_vmspace_map(p->vmspace, hint, sz, prot, prot,
                             MB_VM_MAP_SHARED | (hint != 0ULL ? MB_VM_MAP_FIXED : 0U), vmo, 0ULL,
                             &out_va, ctx);
        mb_vm_obj_release(vmo);
        *out_err = err;
        ret->r0 = out_va;
        return true;
    }

    case SYS_shmdt: {
        *out_err = mb_vmspace_unmap(p->vmspace, args[0], 4096ULL, ctx);
        ret->r0 = 0ULL;
        return true;
    }

    case SYS_shmctl: {
        int32_t shmid = (int32_t)args[0];
        int32_t cmd = (int32_t)args[1];
        mb_sysv_shm_stat_t st = {};
        mb_errno_t err = mb_sysv_shmctl(shmid, cmd, &st);
        if (mb_is_ok(err) && cmd == IPC_STAT && args[2] != 0ULL) {
            struct shmid_ds ds = {};
            ds.shm_perm.key = st.key;
            ds.shm_perm.uid = st.uid;
            ds.shm_perm.gid = st.gid;
            ds.shm_perm.cuid = st.uid;
            ds.shm_perm.cgid = st.gid;
            ds.shm_perm.mode = (mode_t)st.mode;
            ds.shm_segsz = st.segsz;
            ds.shm_cpid = st.cpid;
            ds.shm_lpid = st.lpid;
            ds.shm_nattch = st.nattch;
            err = arch_copyout(&ds, args[2], sizeof(ds));
        }
        *out_err = err;
        ret->r0 = 0ULL;
        return true;
    }

    /* ---------------- SysV SEM ---------------- */
    case SYS_semget: {
        mb_cred_t *cr = mb_proc_get_cred(p);
        int32_t id = -1;
        mb_errno_t err =
            mb_sysv_semget((int32_t)args[0], (int32_t)args[1], (int32_t)args[2], cr->euid, cr->egid,
                           &id);
        mb_cred_release(cr);
        *out_err = err;
        ret->r0 = (uint64_t)(uint32_t)id;
        return true;
    }

    case SYS_semop: {
        int32_t semid = (int32_t)args[0];
        size_t nsops = (size_t)args[2];
        if (nsops == 0U || nsops > 16U) {
            *out_err = MB_EINVAL;
            return true;
        }
        mb_errno_t err = MB_OK;
        for (size_t i = 0U; i < nsops; i++) {
            struct sembuf sb = {};
            err = arch_copyin(args[1] + i * sizeof(sb), &sb, sizeof(sb));
            if (mb_is_err(err)) {
                break;
            }
            err = mb_sysv_semop(semid, sb.sem_num, sb.sem_op, sb.sem_flg, p->pid, ctx);
            if (mb_is_err(err)) {
                break;
            }
        }
        *out_err = err;
        ret->r0 = 0ULL;
        return true;
    }

    case SYS___semctl: {
        int32_t semid = (int32_t)args[0];
        int32_t semnum = (int32_t)args[1];
        int32_t cmd = (int32_t)args[2];
        int32_t val = 0;
        if (args[3] != 0ULL && cmd == SETVAL) {
            (void)arch_copyin(args[3], &val, sizeof(val));
        }
        int32_t out_r = 0;
        *out_err = mb_sysv_semctl(semid, semnum, cmd, val, &out_r);
        ret->r0 = (uint64_t)(uint32_t)out_r;
        return true;
    }

    /* ---------------- SysV MSG ---------------- */
    case SYS_msgget: {
        mb_cred_t *cr = mb_proc_get_cred(p);
        int32_t id = -1;
        mb_errno_t err = mb_sysv_msgget((int32_t)args[0], (int32_t)args[1], cr->euid, cr->egid, &id);
        mb_cred_release(cr);
        *out_err = err;
        ret->r0 = (uint64_t)(uint32_t)id;
        return true;
    }

    case SYS_msgsnd: {
        int32_t msqid = (int32_t)args[0];
        size_t msz = (size_t)args[2];
        int32_t flags = (int32_t)args[3];
        if (msz > 16384U) {
            *out_err = MB_EINVAL;
            return true;
        }
        long mtype = 0;
        mb_errno_t err = arch_copyin(args[1], &mtype, sizeof(mtype));
        uint8_t *buf = nullptr;
        if (mb_is_ok(err) && msz > 0U) {
            buf = (uint8_t *)mb_kmalloc(msz, 64U);
            if (buf == nullptr) {
                err = MB_ENOMEM;
            } else {
                err = arch_copyin(args[1] + sizeof(long), buf, msz);
            }
        }
        if (mb_is_ok(err)) {
            err = mb_sysv_msgsnd(msqid, (int64_t)mtype, buf, msz, flags, ctx);
        }
        if (buf != nullptr) {
            mb_kfree(buf, msz, 64U);
        }
        *out_err = err;
        ret->r0 = 0ULL;
        return true;
    }

    case SYS_msgrcv: {
        int32_t msqid = (int32_t)args[0];
        size_t msz = (size_t)args[2];
        long msgtyp = (long)args[3];
        int32_t flags = (int32_t)args[4];
        if (msz > 16384U) {
            msz = 16384U;
        }
        uint8_t *buf = (msz > 0U) ? (uint8_t *)mb_kmalloc(msz, 64U) : nullptr;
        if (msz > 0U && buf == nullptr) {
            *out_err = MB_ENOMEM;
            return true;
        }
        int64_t out_mt = 0;
        size_t out_len = 0U;
        mb_errno_t err = mb_sysv_msgrcv(msqid, (int64_t)msgtyp, buf, msz, flags, &out_mt, &out_len,
                                        ctx);
        if (mb_is_ok(err)) {
            long mt = (long)out_mt;
            err = arch_copyout(&mt, args[1], sizeof(mt));
            if (mb_is_ok(err) && out_len > 0U && buf != nullptr) {
                err = arch_copyout(buf, args[1] + sizeof(long), out_len);
            }
        }
        if (buf != nullptr) {
            mb_kfree(buf, msz, 64U);
        }
        *out_err = err;
        ret->r0 = out_len;
        return true;
    }

    case SYS_msgctl: {
        *out_err = mb_sysv_msgctl((int32_t)args[0], (int32_t)args[1]);
        ret->r0 = 0ULL;
        return true;
    }

    /* ---------------- Built-in Kernel Linker (kld* / mod*) ---------------- */
    case SYS_kldnext: {
        int cur = (int)args[0];
        ret->r0 = (cur == 0) ? 1ULL : 0ULL; /* single built-in file id=1 ("kernel") */
        return true;
    }

    case SYS_kldfind: {
        char name[64] = {};
        mb_errno_t err = arch_copyinstr(args[0], name, sizeof(name), nullptr);
        if (mb_is_err(err)) {
            *out_err = err;
            return true;
        }
        if (strcmp(name, "kernel") == 0 || find_builtin_mod(name) > 0) {
            ret->r0 = 1ULL;
        } else {
            *out_err = MB_ENOENT;
        }
        return true;
    }

    case SYS_kldstat: {
        int fileid = (int)args[0];
        if (fileid != 1) {
            *out_err = MB_ENOENT;
            return true;
        }
        struct kld_file_stat *st =
            (struct kld_file_stat *)mb_kmalloc(sizeof(*st), alignof(struct kld_file_stat));
        if (st == nullptr) {
            *out_err = MB_ENOMEM;
            return true;
        }
        memset(st, 0, sizeof(*st));
        st->version = sizeof(*st);
        memcpy(st->name, "kernel", 7U);
        st->refs = 1;
        st->id = 1;
        st->address = (caddr_t)(uintptr_t)0xffffffff80200000ULL;
        st->size = 4U * 1024U * 1024U;
        memcpy(st->pathname, "/boot/kernel/kernel", 20U);
        *out_err = arch_copyout(st, args[1], sizeof(*st));
        mb_kfree(st, sizeof(*st), alignof(struct kld_file_stat));
        ret->r0 = 0ULL;
        return true;
    }

    case SYS_kldfirstmod: {
        int fileid = (int)args[0];
        if (fileid != 1) {
            *out_err = MB_ENOENT;
            return true;
        }
        ret->r0 = 1ULL;
        return true;
    }

    case SYS_modfind: {
        char name[64] = {};
        mb_errno_t err = arch_copyinstr(args[0], name, sizeof(name), nullptr);
        if (mb_is_err(err)) {
            *out_err = err;
            return true;
        }
        int id = find_builtin_mod(name);
        if (id < 0) {
            *out_err = MB_ENOENT;
        } else {
            ret->r0 = (uint64_t)(uint32_t)id;
        }
        return true;
    }

    case SYS_modfnext: {
        int cur = (int)args[0];
        if (cur >= 0 && (size_t)cur < MB_ARRAY_LEN(k_builtin_mods)) {
            ret->r0 = (uint64_t)(uint32_t)(cur + 1);
        } else {
            ret->r0 = 0ULL;
        }
        return true;
    }

    case SYS_modstat: {
        int modid = (int)args[0];
        if (modid <= 0 || (size_t)modid > MB_ARRAY_LEN(k_builtin_mods)) {
            *out_err = MB_ENOENT;
            return true;
        }
        struct module_stat ms = {};
        ms.version = sizeof(ms);
        const char *nm = k_builtin_mods[modid - 1];
        size_t nl = strnlen(nm, sizeof(ms.name) - 1U);
        memcpy(ms.name, nm, nl);
        ms.refs = 1;
        ms.id = modid;
        *out_err = arch_copyout(&ms, args[1], sizeof(ms));
        ret->r0 = 0ULL;
        return true;
    }

    case SYS_kldload: {
        char name[64] = {};
        mb_errno_t err = arch_copyinstr(args[0], name, sizeof(name), nullptr);
        if (mb_is_err(err)) {
            *out_err = err;
            return true;
        }
        if (find_builtin_mod(name) > 0) {
            *out_err = MB_EEXIST;
        } else {
            /* Dynamic .ko loading is Track K1; report ENOENT cleanly as stock does for missing modules. */
            *out_err = MB_ENOENT;
        }
        return true;
    }

    case SYS_kldunload:
    case SYS_kldunloadf:
        *out_err = MB_EBUSY;
        return true;

    default:
        return false;
    }
}
