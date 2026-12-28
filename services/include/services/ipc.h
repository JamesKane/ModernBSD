/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026, James R Kane */
/*
 * Layer 5 POSIX Shared Memory (shm_open2 / SHM_ANON) and Core SysV IPC
 * (SHM, SEM, MSG). Zero raw-boundary lines.
 */

#ifndef MB_SERVICES_IPC_H
#define MB_SERVICES_IPC_H

#include <core/exec.h>
#include <core/vm.h>
#include <mb/sync.h>
#include <mb/types.h>
#include <services/vfs.h>

/* ---------------- POSIX Shared Memory (shm_open2 / memfd) ---------------- */

typedef struct mb_shm_obj {
    mb_refcount_t refs;
    mb_spinlock_t lock;
    char name[128];
    bool anon;
    uint32_t mode;
    uint32_t uid;
    uint32_t gid;
    uint64_t size MB_GUARDED_BY(lock);
    mb_vm_object_t *MB_NONNULL vmobj;
} mb_shm_obj_t;

[[nodiscard]] mb_errno_t mb_posix_shm_open(const char *MB_NULLABLE path, uint32_t open_flags,
                                           uint32_t mode, uint32_t uid, uint32_t gid,
                                           mb_shm_obj_t *MB_NULLABLE *MB_NONNULL out);
[[nodiscard]] mb_errno_t mb_posix_shm_unlink(const char *MB_NONNULL path);
void mb_shm_retain(mb_shm_obj_t *MB_NONNULL s);
void mb_shm_release(mb_shm_obj_t *MB_NONNULL s);
[[nodiscard]] mb_errno_t mb_shm_truncate(mb_shm_obj_t *MB_NONNULL s, uint64_t new_size);
[[nodiscard]] mb_errno_t mb_shm_read(mb_shm_obj_t *MB_NONNULL s, uint64_t off, void *MB_NONNULL dst,
                                     size_t len, size_t *MB_NONNULL out_got,
                                     mb_sleepable_t *MB_NONNULL ctx) MB_REQUIRES(ctx);
[[nodiscard]] mb_errno_t mb_shm_write(mb_shm_obj_t *MB_NONNULL s, uint64_t off,
                                      const void *MB_NONNULL src, size_t len,
                                      size_t *MB_NONNULL out_wrote, mb_sleepable_t *MB_NONNULL ctx)
    MB_REQUIRES(ctx);
mb_vm_object_t *MB_NONNULL mb_shm_get_vmobj(mb_shm_obj_t *MB_NONNULL s);
uint64_t mb_shm_size(mb_shm_obj_t *MB_NONNULL s);

/* ---------------- SysV SHM / SEM / MSG ---------------- */

constexpr int32_t MB_IPC_PRIVATE = 0;
constexpr int32_t MB_IPC_CREAT = 01000;
constexpr int32_t MB_IPC_EXCL = 02000;
constexpr int32_t MB_IPC_NOWAIT = 04000;
constexpr int32_t MB_IPC_RMID = 0;
constexpr int32_t MB_IPC_SET = 1;
constexpr int32_t MB_IPC_STAT = 2;

typedef struct mb_sysv_shm_stat {
    int32_t key;
    uint32_t uid, gid, mode;
    size_t segsz;
    int32_t cpid, lpid;
    uint32_t nattch;
} mb_sysv_shm_stat_t;

[[nodiscard]] mb_errno_t mb_sysv_shmget(int32_t key, size_t size, int32_t flags, uint32_t uid,
                                        uint32_t gid, int32_t pid, int32_t *MB_NONNULL out_id);
[[nodiscard]] mb_errno_t mb_sysv_shm_lookup_vmobj(int32_t shmid, int32_t pid,
                                                  mb_vm_object_t *MB_NULLABLE *MB_NONNULL out_obj,
                                                  size_t *MB_NONNULL out_size);
[[nodiscard]] mb_errno_t mb_sysv_shmctl(int32_t shmid, int32_t cmd,
                                        mb_sysv_shm_stat_t *MB_NULLABLE stat_io);

[[nodiscard]] mb_errno_t mb_sysv_semget(int32_t key, int32_t nsems, int32_t flags, uint32_t uid,
                                        uint32_t gid, int32_t *MB_NONNULL out_id);
[[nodiscard]] mb_errno_t mb_sysv_semop(int32_t semid, uint16_t sem_num, int16_t sem_op,
                                       int16_t sem_flg, int32_t pid, mb_sleepable_t *MB_NONNULL ctx)
    MB_REQUIRES(ctx);
[[nodiscard]] mb_errno_t mb_sysv_semctl(int32_t semid, int32_t semnum, int32_t cmd, int32_t arg_val,
                                        int32_t *MB_NONNULL out_ret);

[[nodiscard]] mb_errno_t mb_sysv_msgget(int32_t key, int32_t flags, uint32_t uid, uint32_t gid,
                                        int32_t *MB_NONNULL out_id);
[[nodiscard]] mb_errno_t mb_sysv_msgsnd(int32_t msqid, int64_t mtype, const void *MB_NULLABLE data,
                                        size_t len, int32_t flags, mb_sleepable_t *MB_NONNULL ctx)
    MB_REQUIRES(ctx);
[[nodiscard]] mb_errno_t mb_sysv_msgrcv(int32_t msqid, int64_t msgtyp, void *MB_NULLABLE buf,
                                        size_t maxlen, int32_t flags, int64_t *MB_NONNULL out_mtype,
                                        size_t *MB_NONNULL out_len, mb_sleepable_t *MB_NONNULL ctx)
    MB_REQUIRES(ctx);
[[nodiscard]] mb_errno_t mb_sysv_msgctl(int32_t msqid, int32_t cmd);

#endif /* MB_SERVICES_IPC_H */
