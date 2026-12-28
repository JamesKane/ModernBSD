/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026, James R Kane */
/*
 * Layer 5 POSIX Shared Memory (shm_open2 / SHM_ANON) and Core SysV IPC
 * (SHM, SEM, MSG). Zero raw-boundary lines.
 */

#include <core/mem.h>
#include <mb/mem.h>
#include <services/ipc.h>

constexpr size_t POSIX_SHM_MAX = 32U;
constexpr size_t SYSV_MAX_OBJS = 32U;
constexpr size_t SYSV_MAX_SEMS = 16U;
constexpr size_t SYSV_MAX_MSGS = 32U;

static mb_spinlock_t g_ipc_lock = MB_SPINLOCK_INIT_RANK(MB_RANK_IPC);
static mb_shm_obj_t *MB_NULLABLE g_posix_shms[POSIX_SHM_MAX] MB_GUARDED_BY(g_ipc_lock);

mb_errno_t mb_posix_shm_open(const char *MB_NULLABLE path, uint32_t open_flags, uint32_t mode,
                             uint32_t uid, uint32_t gid,
                             mb_shm_obj_t *MB_NULLABLE *MB_NONNULL out) MB_REQUIRES(!&g_ipc_lock) {
    bool is_anon = (path == nullptr);
    if (!is_anon && (path[0] == '\0' || strnlen(path, 128U) >= 127U)) {
        return MB_EINVAL;
    }

    if (!is_anon) {
        mb_spin_lock(&g_ipc_lock);
        for (size_t i = 0U; i < POSIX_SHM_MAX; i++) {
            if (g_posix_shms[i] != nullptr && strcmp(g_posix_shms[i]->name, path) == 0) {
                if ((open_flags & (MB_O_CREAT | MB_O_EXCL)) == (MB_O_CREAT | MB_O_EXCL)) {
                    mb_spin_unlock(&g_ipc_lock);
                    return MB_EEXIST;
                }
                mb_shm_obj_t *found = g_posix_shms[i];
                mb_shm_retain(found);
                mb_spin_unlock(&g_ipc_lock);
                if ((open_flags & MB_O_TRUNC) != 0U) {
                    (void)mb_shm_truncate(found, 0ULL);
                }
                *out = found;
                return MB_OK;
            }
        }
        mb_spin_unlock(&g_ipc_lock);
        if ((open_flags & MB_O_CREAT) == 0U) {
            return MB_ENOENT;
        }
    }

    mb_vm_object_t *vmo = nullptr;
    mb_errno_t err = mb_vm_obj_create(1ULL, MB_VMOBJ_ANON, &vmo);
    if (mb_is_err(err) || vmo == nullptr) {
        return MB_ENOMEM;
    }
    mb_shm_obj_t *s = (mb_shm_obj_t *)mb_kmalloc(sizeof(mb_shm_obj_t), alignof(mb_shm_obj_t));
    if (s == nullptr) {
        mb_vm_obj_release(vmo);
        return MB_ENOMEM;
    }
    memset(s, 0, sizeof(*s));
    mb_ref_init(&s->refs, 1U);
    mb_spin_init_rank(&s->lock, MB_RANK_IPC);
    s->anon = is_anon;
    s->mode = mode & 0777U;
    s->uid = uid;
    s->gid = gid;
    s->vmobj = vmo;
    if (!is_anon) {
        size_t nl = strnlen(path, sizeof(s->name) - 1U);
        memcpy(s->name, path, nl + 1U);
        bool inserted = false;
        mb_spin_lock(&g_ipc_lock);
        for (size_t i = 0U; i < POSIX_SHM_MAX; i++) {
            if (g_posix_shms[i] == nullptr) {
                mb_shm_retain(s); /* namespace ref */
                g_posix_shms[i] = s;
                inserted = true;
                break;
            }
        }
        mb_spin_unlock(&g_ipc_lock);
        if (!inserted) {
            mb_shm_release(s);
            return MB_ENOSPC;
        }
    }
    *out = s;
    return MB_OK;
}

mb_errno_t mb_posix_shm_unlink(const char *MB_NONNULL path) MB_REQUIRES(!&g_ipc_lock) {
    mb_shm_obj_t *victim = nullptr;
    mb_spin_lock(&g_ipc_lock);
    for (size_t i = 0U; i < POSIX_SHM_MAX; i++) {
        if (g_posix_shms[i] != nullptr && strcmp(g_posix_shms[i]->name, path) == 0) {
            victim = g_posix_shms[i];
            g_posix_shms[i] = nullptr;
            break;
        }
    }
    mb_spin_unlock(&g_ipc_lock);
    if (victim == nullptr) {
        return MB_ENOENT;
    }
    mb_shm_release(victim);
    return MB_OK;
}

void mb_shm_retain(mb_shm_obj_t *MB_NONNULL s) {
    mb_ref_acquire(&s->refs);
}

void mb_shm_release(mb_shm_obj_t *MB_NONNULL s) {
    if (!mb_ref_release(&s->refs)) {
        return;
    }
    mb_vm_obj_release(s->vmobj);
    mb_kfree(s, sizeof(mb_shm_obj_t), alignof(mb_shm_obj_t));
}

mb_errno_t mb_shm_truncate(mb_shm_obj_t *MB_NONNULL s, uint64_t new_size) {
    mb_spin_lock(&s->lock);
    s->size = new_size;
    mb_spin_unlock(&s->lock);
    uint64_t pages = (new_size + 4095ULL) >> 12;
    mb_vm_obj_resize(s->vmobj, pages > 0ULL ? pages : 1ULL);
    return MB_OK;
}

mb_errno_t mb_shm_read(mb_shm_obj_t *MB_NONNULL s, uint64_t off, void *MB_NONNULL dst, size_t len,
                       size_t *MB_NONNULL out_got, mb_sleepable_t *MB_NONNULL ctx) MB_REQUIRES(ctx) {
    mb_spin_lock(&s->lock);
    uint64_t sz = s->size;
    mb_spin_unlock(&s->lock);
    if (off >= sz) {
        *out_got = 0U;
        return MB_OK;
    }
    size_t n = ((uint64_t)len > sz - off) ? (size_t)(sz - off) : len;
    mb_errno_t err = mb_vm_obj_read(s->vmobj, off, dst, n, ctx);
    if (mb_is_ok(err)) {
        *out_got = n;
    }
    return err;
}

mb_errno_t mb_shm_write(mb_shm_obj_t *MB_NONNULL s, uint64_t off, const void *MB_NONNULL src,
                        size_t len, size_t *MB_NONNULL out_wrote, mb_sleepable_t *MB_NONNULL ctx)
    MB_REQUIRES(ctx) {
    uint64_t end = off + len;
    uint64_t pages = (end + 4095ULL) >> 12;
    mb_spin_lock(&s->lock);
    if (end > s->size) {
        s->size = end;
    }
    mb_spin_unlock(&s->lock);
    mb_vm_obj_resize(s->vmobj, pages > 0ULL ? pages : 1ULL);
    mb_errno_t err = mb_vm_obj_write(s->vmobj, off, src, len, ctx);
    if (mb_is_ok(err)) {
        *out_wrote = len;
    }
    return err;
}

mb_vm_object_t *MB_NONNULL mb_shm_get_vmobj(mb_shm_obj_t *MB_NONNULL s) {
    mb_vm_obj_retain(s->vmobj);
    return s->vmobj;
}

uint64_t mb_shm_size(mb_shm_obj_t *MB_NONNULL s) {
    mb_spin_lock(&s->lock);
    uint64_t sz = s->size;
    mb_spin_unlock(&s->lock);
    return sz;
}

/* ---------------- SysV SHM ---------------- */

typedef struct {
    bool active;
    int32_t id;
    int32_t key;
    uint32_t uid, gid, mode;
    size_t segsz;
    int32_t cpid, lpid;
    uint32_t nattch;
    mb_vm_object_t *MB_NULLABLE vmobj;
} sysv_shm_t;

static sysv_shm_t g_sysv_shm[SYSV_MAX_OBJS] MB_GUARDED_BY(g_ipc_lock);
static int32_t g_next_ipc_id MB_GUARDED_BY(g_ipc_lock) = 65536;

mb_errno_t mb_sysv_shmget(int32_t key, size_t size, int32_t flags, uint32_t uid, uint32_t gid,
                          int32_t pid, int32_t *MB_NONNULL out_id) MB_REQUIRES(!&g_ipc_lock) {
    mb_spin_lock(&g_ipc_lock);
    if (key != MB_IPC_PRIVATE) {
        for (size_t i = 0U; i < SYSV_MAX_OBJS; i++) {
            if (g_sysv_shm[i].active && g_sysv_shm[i].key == key) {
                if ((flags & (MB_IPC_CREAT | MB_IPC_EXCL)) == (MB_IPC_CREAT | MB_IPC_EXCL)) {
                    mb_spin_unlock(&g_ipc_lock);
                    return MB_EEXIST;
                }
                *out_id = g_sysv_shm[i].id;
                mb_spin_unlock(&g_ipc_lock);
                return MB_OK;
            }
        }
        if ((flags & MB_IPC_CREAT) == 0) {
            mb_spin_unlock(&g_ipc_lock);
            return MB_ENOENT;
        }
    }
    mb_spin_unlock(&g_ipc_lock);

    if (size == 0U || size > 64U * 1024U * 1024U) {
        return MB_EINVAL;
    }
    mb_vm_object_t *vmo = nullptr;
    if (mb_is_err(mb_vm_obj_create((size + 4095U) >> 12, MB_VMOBJ_ANON, &vmo)) || vmo == nullptr) {
        return MB_ENOMEM;
    }

    mb_spin_lock(&g_ipc_lock);
    for (size_t i = 0U; i < SYSV_MAX_OBJS; i++) {
        if (!g_sysv_shm[i].active) {
            int32_t id = g_next_ipc_id++;
            g_sysv_shm[i] = (sysv_shm_t){
                .active = true,
                .id = id,
                .key = key,
                .uid = uid,
                .gid = gid,
                .mode = (uint32_t)(flags & 0777),
                .segsz = size,
                .cpid = pid,
                .lpid = pid,
                .nattch = 0U,
                .vmobj = vmo,
            };
            *out_id = id;
            mb_spin_unlock(&g_ipc_lock);
            return MB_OK;
        }
    }
    mb_spin_unlock(&g_ipc_lock);
    mb_vm_obj_release(vmo);
    return MB_ENOSPC;
}

mb_errno_t mb_sysv_shm_lookup_vmobj(int32_t shmid, int32_t pid,
                                    mb_vm_object_t *MB_NULLABLE *MB_NONNULL out_obj,
                                    size_t *MB_NONNULL out_size) MB_REQUIRES(!&g_ipc_lock) {
    mb_spin_lock(&g_ipc_lock);
    for (size_t i = 0U; i < SYSV_MAX_OBJS; i++) {
        if (g_sysv_shm[i].active && g_sysv_shm[i].id == shmid && g_sysv_shm[i].vmobj != nullptr) {
            mb_vm_obj_retain(g_sysv_shm[i].vmobj);
            g_sysv_shm[i].lpid = pid;
            g_sysv_shm[i].nattch++;
            *out_obj = g_sysv_shm[i].vmobj;
            *out_size = g_sysv_shm[i].segsz;
            mb_spin_unlock(&g_ipc_lock);
            return MB_OK;
        }
    }
    mb_spin_unlock(&g_ipc_lock);
    return MB_EINVAL;
}

mb_errno_t mb_sysv_shmctl(int32_t shmid, int32_t cmd, mb_sysv_shm_stat_t *MB_NULLABLE stat_io)
    MB_REQUIRES(!&g_ipc_lock) {
    mb_vm_object_t *drop = nullptr;
    mb_spin_lock(&g_ipc_lock);
    for (size_t i = 0U; i < SYSV_MAX_OBJS; i++) {
        if (!g_sysv_shm[i].active || g_sysv_shm[i].id != shmid) {
            continue;
        }
        if (cmd == MB_IPC_RMID) {
            drop = g_sysv_shm[i].vmobj;
            g_sysv_shm[i].vmobj = nullptr;
            g_sysv_shm[i].active = false;
            mb_spin_unlock(&g_ipc_lock);
            if (drop != nullptr) {
                mb_vm_obj_release(drop);
            }
            return MB_OK;
        }
        if (cmd == MB_IPC_STAT && stat_io != nullptr) {
            *stat_io = (mb_sysv_shm_stat_t){
                .key = g_sysv_shm[i].key,
                .uid = g_sysv_shm[i].uid,
                .gid = g_sysv_shm[i].gid,
                .mode = g_sysv_shm[i].mode,
                .segsz = g_sysv_shm[i].segsz,
                .cpid = g_sysv_shm[i].cpid,
                .lpid = g_sysv_shm[i].lpid,
                .nattch = g_sysv_shm[i].nattch,
            };
            mb_spin_unlock(&g_ipc_lock);
            return MB_OK;
        }
        mb_spin_unlock(&g_ipc_lock);
        return MB_OK;
    }
    mb_spin_unlock(&g_ipc_lock);
    return MB_EINVAL;
}

/* ---------------- SysV SEM ---------------- */

typedef struct {
    bool active;
    int32_t id;
    int32_t key;
    int32_t nsems;
    int32_t vals[SYSV_MAX_SEMS];
    mb_wait_list_t waiters;
} sysv_sem_t;

static sysv_sem_t g_sysv_sem[SYSV_MAX_OBJS] MB_GUARDED_BY(g_ipc_lock);

mb_errno_t mb_sysv_semget(int32_t key, int32_t nsems, int32_t flags, uint32_t uid, uint32_t gid,
                          int32_t *MB_NONNULL out_id) MB_REQUIRES(!&g_ipc_lock) {
    (void)uid;
    (void)gid;
    mb_spin_lock(&g_ipc_lock);
    if (key != MB_IPC_PRIVATE) {
        for (size_t i = 0U; i < SYSV_MAX_OBJS; i++) {
            if (g_sysv_sem[i].active && g_sysv_sem[i].key == key) {
                if ((flags & (MB_IPC_CREAT | MB_IPC_EXCL)) == (MB_IPC_CREAT | MB_IPC_EXCL)) {
                    mb_spin_unlock(&g_ipc_lock);
                    return MB_EEXIST;
                }
                *out_id = g_sysv_sem[i].id;
                mb_spin_unlock(&g_ipc_lock);
                return MB_OK;
            }
        }
        if ((flags & MB_IPC_CREAT) == 0) {
            mb_spin_unlock(&g_ipc_lock);
            return MB_ENOENT;
        }
    }
    if (nsems <= 0 || nsems > (int32_t)SYSV_MAX_SEMS) {
        mb_spin_unlock(&g_ipc_lock);
        return MB_EINVAL;
    }
    for (size_t i = 0U; i < SYSV_MAX_OBJS; i++) {
        if (!g_sysv_sem[i].active) {
            memset(&g_sysv_sem[i], 0, sizeof(g_sysv_sem[i]));
            g_sysv_sem[i].active = true;
            g_sysv_sem[i].id = g_next_ipc_id++;
            g_sysv_sem[i].key = key;
            g_sysv_sem[i].nsems = nsems;
            mb_wait_list_init(&g_sysv_sem[i].waiters);
            *out_id = g_sysv_sem[i].id;
            mb_spin_unlock(&g_ipc_lock);
            return MB_OK;
        }
    }
    mb_spin_unlock(&g_ipc_lock);
    return MB_ENOSPC;
}

mb_errno_t mb_sysv_semop(int32_t semid, uint16_t sem_num, int16_t sem_op, int16_t sem_flg,
                         int32_t pid, mb_sleepable_t *MB_NONNULL ctx)
    MB_REQUIRES(ctx) MB_REQUIRES(!&g_ipc_lock) {
    (void)pid;
    for (;;) {
        mb_spin_lock(&g_ipc_lock);
        sysv_sem_t *s = nullptr;
        for (size_t i = 0U; i < SYSV_MAX_OBJS; i++) {
            if (g_sysv_sem[i].active && g_sysv_sem[i].id == semid) {
                s = &g_sysv_sem[i];
                break;
            }
        }
        if (s == nullptr || (int32_t)sem_num >= s->nsems) {
            mb_spin_unlock(&g_ipc_lock);
            return MB_EINVAL;
        }
        if (sem_op > 0) {
            s->vals[sem_num] += sem_op;
            mb_wait_wake_all(&s->waiters);
            mb_spin_unlock(&g_ipc_lock);
            return MB_OK;
        }
        if (sem_op == 0 && s->vals[sem_num] == 0) {
            mb_spin_unlock(&g_ipc_lock);
            return MB_OK;
        }
        if (sem_op < 0 && s->vals[sem_num] + sem_op >= 0) {
            s->vals[sem_num] += sem_op;
            if (s->vals[sem_num] == 0) {
                mb_wait_wake_all(&s->waiters);
            }
            mb_spin_unlock(&g_ipc_lock);
            return MB_OK;
        }
        if ((sem_flg & MB_IPC_NOWAIT) != 0) {
            mb_spin_unlock(&g_ipc_lock);
            return MB_EAGAIN;
        }
        if (mb_vfs_has_pending_signal()) {
            mb_spin_unlock(&g_ipc_lock);
            return MB_EINTR;
        }
        mb_wait_sleep(&g_ipc_lock, &s->waiters, 0ULL, ctx);
        mb_spin_unlock(&g_ipc_lock);
    }
}

mb_errno_t mb_sysv_semctl(int32_t semid, int32_t semnum, int32_t cmd, int32_t arg_val,
                          int32_t *MB_NONNULL out_ret) MB_REQUIRES(!&g_ipc_lock) {
    *out_ret = 0;
    mb_spin_lock(&g_ipc_lock);
    for (size_t i = 0U; i < SYSV_MAX_OBJS; i++) {
        if (!g_sysv_sem[i].active || g_sysv_sem[i].id != semid) {
            continue;
        }
        if (cmd == MB_IPC_RMID) {
            g_sysv_sem[i].active = false;
            mb_wait_wake_all(&g_sysv_sem[i].waiters);
            mb_spin_unlock(&g_ipc_lock);
            return MB_OK;
        }
        if (cmd == 5 /* GETVAL */ && semnum >= 0 && semnum < g_sysv_sem[i].nsems) {
            *out_ret = g_sysv_sem[i].vals[semnum];
            mb_spin_unlock(&g_ipc_lock);
            return MB_OK;
        }
        if (cmd == 8 /* SETVAL */ && semnum >= 0 && semnum < g_sysv_sem[i].nsems) {
            g_sysv_sem[i].vals[semnum] = arg_val;
            mb_wait_wake_all(&g_sysv_sem[i].waiters);
            mb_spin_unlock(&g_ipc_lock);
            return MB_OK;
        }
        mb_spin_unlock(&g_ipc_lock);
        return MB_OK;
    }
    mb_spin_unlock(&g_ipc_lock);
    return MB_EINVAL;
}

/* ---------------- SysV MSG ---------------- */

typedef struct {
    bool used;
    int64_t mtype;
    size_t len;
    uint8_t *MB_NULLABLE data;
} sysv_msg_entry_t;

typedef struct {
    bool active;
    int32_t id;
    int32_t key;
    sysv_msg_entry_t msgs[SYSV_MAX_MSGS];
    mb_wait_list_t waiters;
} sysv_msq_t;

static sysv_msq_t g_sysv_msq[SYSV_MAX_OBJS] MB_GUARDED_BY(g_ipc_lock);

mb_errno_t mb_sysv_msgget(int32_t key, int32_t flags, uint32_t uid, uint32_t gid,
                          int32_t *MB_NONNULL out_id) MB_REQUIRES(!&g_ipc_lock) {
    (void)uid;
    (void)gid;
    mb_spin_lock(&g_ipc_lock);
    if (key != MB_IPC_PRIVATE) {
        for (size_t i = 0U; i < SYSV_MAX_OBJS; i++) {
            if (g_sysv_msq[i].active && g_sysv_msq[i].key == key) {
                if ((flags & (MB_IPC_CREAT | MB_IPC_EXCL)) == (MB_IPC_CREAT | MB_IPC_EXCL)) {
                    mb_spin_unlock(&g_ipc_lock);
                    return MB_EEXIST;
                }
                *out_id = g_sysv_msq[i].id;
                mb_spin_unlock(&g_ipc_lock);
                return MB_OK;
            }
        }
        if ((flags & MB_IPC_CREAT) == 0) {
            mb_spin_unlock(&g_ipc_lock);
            return MB_ENOENT;
        }
    }
    for (size_t i = 0U; i < SYSV_MAX_OBJS; i++) {
        if (!g_sysv_msq[i].active) {
            memset(&g_sysv_msq[i], 0, sizeof(g_sysv_msq[i]));
            g_sysv_msq[i].active = true;
            g_sysv_msq[i].id = g_next_ipc_id++;
            g_sysv_msq[i].key = key;
            mb_wait_list_init(&g_sysv_msq[i].waiters);
            *out_id = g_sysv_msq[i].id;
            mb_spin_unlock(&g_ipc_lock);
            return MB_OK;
        }
    }
    mb_spin_unlock(&g_ipc_lock);
    return MB_ENOSPC;
}

mb_errno_t mb_sysv_msgsnd(int32_t msqid, int64_t mtype, const void *MB_NULLABLE data, size_t len,
                          int32_t flags, mb_sleepable_t *MB_NONNULL ctx)
    MB_REQUIRES(ctx) MB_REQUIRES(!&g_ipc_lock) {
    (void)ctx;
    if (mtype <= 0 || len > 16384U) {
        return MB_EINVAL;
    }
    uint8_t *copy = nullptr;
    if (len > 0U && data != nullptr) {
        copy = (uint8_t *)mb_kmalloc(len, 64U);
        if (copy == nullptr) {
            return MB_ENOMEM;
        }
        memcpy(copy, data, len);
    }
    mb_spin_lock(&g_ipc_lock);
    for (size_t i = 0U; i < SYSV_MAX_OBJS; i++) {
        if (!g_sysv_msq[i].active || g_sysv_msq[i].id != msqid) {
            continue;
        }
        for (size_t m = 0U; m < SYSV_MAX_MSGS; m++) {
            if (!g_sysv_msq[i].msgs[m].used) {
                g_sysv_msq[i].msgs[m] = (sysv_msg_entry_t){
                    .used = true,
                    .mtype = mtype,
                    .len = len,
                    .data = copy,
                };
                mb_wait_wake_all(&g_sysv_msq[i].waiters);
                mb_spin_unlock(&g_ipc_lock);
                return MB_OK;
            }
        }
        mb_spin_unlock(&g_ipc_lock);
        if (copy != nullptr) {
            mb_kfree(copy, len, 64U);
        }
        return ((flags & MB_IPC_NOWAIT) != 0) ? MB_EAGAIN : MB_ENOMEM;
    }
    mb_spin_unlock(&g_ipc_lock);
    if (copy != nullptr) {
        mb_kfree(copy, len, 64U);
    }
    return MB_EINVAL;
}

mb_errno_t mb_sysv_msgrcv(int32_t msqid, int64_t msgtyp, void *MB_NULLABLE buf, size_t maxlen,
                          int32_t flags, int64_t *MB_NONNULL out_mtype, size_t *MB_NONNULL out_len,
                          mb_sleepable_t *MB_NONNULL ctx)
    MB_REQUIRES(ctx) MB_REQUIRES(!&g_ipc_lock) {
    for (;;) {
        mb_spin_lock(&g_ipc_lock);
        sysv_msq_t *q = nullptr;
        for (size_t i = 0U; i < SYSV_MAX_OBJS; i++) {
            if (g_sysv_msq[i].active && g_sysv_msq[i].id == msqid) {
                q = &g_sysv_msq[i];
                break;
            }
        }
        if (q == nullptr) {
            mb_spin_unlock(&g_ipc_lock);
            return MB_EINVAL;
        }
        for (size_t m = 0U; m < SYSV_MAX_MSGS; m++) {
            if (!q->msgs[m].used) {
                continue;
            }
            bool match = (msgtyp == 0) || (msgtyp > 0 && q->msgs[m].mtype == msgtyp) ||
                         (msgtyp < 0 && q->msgs[m].mtype <= -msgtyp);
            if (!match) {
                continue;
            }
            if (q->msgs[m].len > maxlen) {
                mb_spin_unlock(&g_ipc_lock);
                return (mb_errno_t){ .code = 7 }; /* E2BIG */
            }
            int64_t mt = q->msgs[m].mtype;
            size_t ml = q->msgs[m].len;
            uint8_t *md = q->msgs[m].data;
            q->msgs[m].used = false;
            q->msgs[m].data = nullptr;
            mb_spin_unlock(&g_ipc_lock);
            if (ml > 0U && buf != nullptr && md != nullptr) {
                memcpy(buf, md, ml);
            }
            if (md != nullptr && ml > 0U) {
                mb_kfree(md, ml, 64U);
            }
            *out_mtype = mt;
            *out_len = ml;
            return MB_OK;
        }
        if ((flags & MB_IPC_NOWAIT) != 0) {
            mb_spin_unlock(&g_ipc_lock);
            return MB_ENOMSG;
        }
        if (mb_vfs_has_pending_signal()) {
            mb_spin_unlock(&g_ipc_lock);
            return MB_EINTR;
        }
        mb_wait_sleep(&g_ipc_lock, &q->waiters, 0ULL, ctx);
        mb_spin_unlock(&g_ipc_lock);
    }
}

mb_errno_t mb_sysv_msgctl(int32_t msqid, int32_t cmd) MB_REQUIRES(!&g_ipc_lock) {
    mb_spin_lock(&g_ipc_lock);
    for (size_t i = 0U; i < SYSV_MAX_OBJS; i++) {
        if (g_sysv_msq[i].active && g_sysv_msq[i].id == msqid) {
            if (cmd == MB_IPC_RMID) {
                for (size_t m = 0U; m < SYSV_MAX_MSGS; m++) {
                    if (g_sysv_msq[i].msgs[m].used && g_sysv_msq[i].msgs[m].data != nullptr &&
                        g_sysv_msq[i].msgs[m].len > 0U) {
                        mb_kfree(g_sysv_msq[i].msgs[m].data, g_sysv_msq[i].msgs[m].len, 64U);
                    }
                    g_sysv_msq[i].msgs[m].used = false;
                }
                g_sysv_msq[i].active = false;
                mb_wait_wake_all(&g_sysv_msq[i].waiters);
            }
            mb_spin_unlock(&g_ipc_lock);
            return MB_OK;
        }
    }
    mb_spin_unlock(&g_ipc_lock);
    return MB_EINVAL;
}
