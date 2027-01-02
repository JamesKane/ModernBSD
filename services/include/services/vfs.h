/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026, James R Kane */
/*
 * Layer 5 Virtual Filesystem, Capability-Checked File Descriptors, tmpfs,
 * devfs, and Pipes (docs/lld/vnode-layer.md). Zero raw-boundary lines.
 */

#ifndef MB_SERVICES_VFS_H
#define MB_SERVICES_VFS_H

#include <core/exec.h>
#include <core/lease.h>
#include <core/vm.h>
#include <lib/security.h>
#include <mb/list.h>
#include <mb/sync.h>
#include <mb/types.h>
#include <stdatomic.h>

/* ---------------- Vnode Types & Attributes ---------------- */

enum mb_vtype : uint8_t {
    MB_VNON = 0,
    MB_VREG = 1,
    MB_VDIR = 2,
    MB_VCHR = 3,
    MB_VLNK = 4,
    MB_VFIFO = 5,
};

enum mb_vstate : uint8_t {
    MB_VSTATE_MAKING = 0,
    MB_VSTATE_ACTIVE = 1,
    MB_VSTATE_CACHED = 2,
    MB_VSTATE_RECLAIMING = 3,
    MB_VSTATE_DEAD = 4,
};

typedef struct {
    enum mb_vtype vtype;
    uint32_t mode; /* permission bits 07777 */
    uint32_t uid;
    uint32_t gid;
    uint64_t ino;
    uint64_t nlink;
    uint64_t size;
    uint64_t dev;
    uint64_t rdev;
    uint64_t atime_ns;
    uint64_t mtime_ns;
    uint64_t ctime_ns;
} mb_vattr_t;

typedef struct {
    uint64_t ino;
    enum mb_vtype vtype;
    char name[256];
} mb_dirent_info_t;

/* Native open/lookup flags (translated from FreeBSD O_* in Layer 6). */
constexpr uint32_t MB_O_RDONLY = 0x0000U;
constexpr uint32_t MB_O_WRONLY = 0x0001U;
constexpr uint32_t MB_O_RDWR = 0x0002U;
constexpr uint32_t MB_O_ACCMODE = 0x0003U;
constexpr uint32_t MB_O_NONBLOCK = 0x0004U;
constexpr uint32_t MB_O_APPEND = 0x0008U;
constexpr uint32_t MB_O_CREAT = 0x0200U;
constexpr uint32_t MB_O_TRUNC = 0x0400U;
constexpr uint32_t MB_O_EXCL = 0x0800U;
constexpr uint32_t MB_O_NOFOLLOW = 0x0100U;
constexpr uint32_t MB_O_DIRECTORY = 0x20000U;
constexpr uint32_t MB_O_CLOEXEC = 0x100000U;
constexpr uint32_t MB_O_EXEC = 0x40000U;

constexpr uint32_t MB_FD_CLOEXEC = 1U;

/* Poll readiness bitmask (native). */
constexpr uint16_t MB_POLLIN = 0x0001U;
constexpr uint16_t MB_POLLOUT = 0x0004U;
constexpr uint16_t MB_POLLERR = 0x0008U;
constexpr uint16_t MB_POLLHUP = 0x0010U;
constexpr uint16_t MB_POLLNVAL = 0x0020U;
constexpr uint16_t MB_POLLRDHUP = 0x4000U;

/* Seek whence (native). */
enum mb_seek_whence : uint8_t {
    MB_SEEK_SET = 0,
    MB_SEEK_CUR = 1,
    MB_SEEK_END = 2,
};

/* ---------------- Capsicum Capability Rights ---------------- */

typedef uint64_t mb_cap_rights_t;

constexpr mb_cap_rights_t MB_CAP_READ = 1ULL << 0;
constexpr mb_cap_rights_t MB_CAP_WRITE = 1ULL << 1;
constexpr mb_cap_rights_t MB_CAP_SEEK = 1ULL << 2;
constexpr mb_cap_rights_t MB_CAP_FSTAT = 1ULL << 3;
constexpr mb_cap_rights_t MB_CAP_IOCTL = 1ULL << 4;
constexpr mb_cap_rights_t MB_CAP_FCNTL = 1ULL << 5;
constexpr mb_cap_rights_t MB_CAP_MMAP_R = 1ULL << 6;
constexpr mb_cap_rights_t MB_CAP_MMAP_W = 1ULL << 7;
constexpr mb_cap_rights_t MB_CAP_MMAP_X = 1ULL << 8;
constexpr mb_cap_rights_t MB_CAP_LOOKUP = 1ULL << 9;
constexpr mb_cap_rights_t MB_CAP_CREATE = 1ULL << 10;
constexpr mb_cap_rights_t MB_CAP_UNLINKAT = 1ULL << 11;
constexpr mb_cap_rights_t MB_CAP_MKDIRAT = 1ULL << 12;
constexpr mb_cap_rights_t MB_CAP_RENAMEAT = 1ULL << 13;
constexpr mb_cap_rights_t MB_CAP_SYMLINKAT = 1ULL << 14;
constexpr mb_cap_rights_t MB_CAP_FCHDIR = 1ULL << 15;
constexpr mb_cap_rights_t MB_CAP_FCHMOD = 1ULL << 16;
constexpr mb_cap_rights_t MB_CAP_FTRUNCATE = 1ULL << 17;
constexpr mb_cap_rights_t MB_CAP_EVENT = 1ULL << 18;
constexpr mb_cap_rights_t MB_CAP_FSYNC = 1ULL << 19;
constexpr mb_cap_rights_t MB_CAP_FSTATFS = 1ULL << 20;
constexpr mb_cap_rights_t MB_CAP_CONNECT = 1ULL << 21;
constexpr mb_cap_rights_t MB_CAP_ACCEPT = 1ULL << 22;
constexpr mb_cap_rights_t MB_CAP_BIND = 1ULL << 23;
constexpr mb_cap_rights_t MB_CAP_LISTEN = 1ULL << 24;
constexpr mb_cap_rights_t MB_CAP_PDGETPID = 1ULL << 25;
constexpr mb_cap_rights_t MB_CAP_PDKILL = 1ULL << 26;
constexpr mb_cap_rights_t MB_CAP_FLOCK = 1ULL << 27;
constexpr mb_cap_rights_t MB_CAP_GETPEERNAME = 1ULL << 28;
constexpr mb_cap_rights_t MB_CAP_GETSOCKNAME = 1ULL << 29;
constexpr mb_cap_rights_t MB_CAP_GETSOCKOPT = 1ULL << 30;
constexpr mb_cap_rights_t MB_CAP_SETSOCKOPT = 1ULL << 31;
constexpr mb_cap_rights_t MB_CAP_SHUTDOWN = 1ULL << 32;
constexpr mb_cap_rights_t MB_CAP_ALL = 0x1ffffffffULL;

constexpr uint32_t MB_CAP_FCNTL_GETFL = 1U << 3;
constexpr uint32_t MB_CAP_FCNTL_SETFL = 1U << 4;
constexpr uint32_t MB_CAP_FCNTL_GETOWN = 1U << 5;
constexpr uint32_t MB_CAP_FCNTL_SETOWN = 1U << 6;
constexpr uint32_t MB_CAP_FCNTL_ALL =
    MB_CAP_FCNTL_GETFL | MB_CAP_FCNTL_SETFL | MB_CAP_FCNTL_GETOWN | MB_CAP_FCNTL_SETOWN;

/* ---------------- Vnode & Mount Structures ---------------- */

typedef struct mb_vnode mb_vnode_t;
typedef struct mb_mount mb_mount_t;
typedef struct mb_pipe mb_pipe_t;
typedef struct mb_tty mb_tty_t;
typedef struct mb_pty mb_pty_t;
typedef struct mb_kqueue mb_kqueue_t;
typedef struct mb_inotify mb_inotify_t;
typedef struct mb_socket mb_socket_t;
typedef struct mb_shm_obj mb_shm_obj_t;
typedef struct mb_bpf_desc mb_bpf_desc_t;
typedef struct mb_drm_client mb_drm_client_t;
typedef struct mb_buffer mb_buffer_t;
typedef struct mb_fence mb_fence_t;
typedef struct mb_evdev_client mb_evdev_client_t;
typedef struct mb_dsp_client mb_dsp_client_t;
typedef struct mb_netstack mb_netstack_t;
typedef struct mb_auditpipe mb_auditpipe_t;
typedef struct mb_tuntap_dev mb_tuntap_dev_t;

typedef struct mb_vops {
    mb_errno_t (*MB_NULLABLE lookup)(mb_vnode_t *MB_NONNULL dir, const char *MB_NONNULL name,
                                     mb_vnode_t *MB_NULLABLE *MB_NONNULL out);
    mb_errno_t (*MB_NULLABLE create)(mb_vnode_t *MB_NONNULL dir, const char *MB_NONNULL name,
                                     uint32_t mode, uint32_t uid, uint32_t gid,
                                     mb_vnode_t *MB_NULLABLE *MB_NONNULL out);
    mb_errno_t (*MB_NULLABLE mkdir)(mb_vnode_t *MB_NONNULL dir, const char *MB_NONNULL name,
                                    uint32_t mode, uint32_t uid, uint32_t gid,
                                    mb_vnode_t *MB_NULLABLE *MB_NONNULL out);
    mb_errno_t (*MB_NULLABLE symlink)(mb_vnode_t *MB_NONNULL dir, const char *MB_NONNULL name,
                                      const char *MB_NONNULL target, uint32_t uid, uint32_t gid,
                                      mb_vnode_t *MB_NULLABLE *MB_NONNULL out);
    mb_errno_t (*MB_NULLABLE link)(mb_vnode_t *MB_NONNULL dir, const char *MB_NONNULL name,
                                   mb_vnode_t *MB_NONNULL target);
    mb_errno_t (*MB_NULLABLE unlink)(mb_vnode_t *MB_NONNULL dir, const char *MB_NONNULL name);
    mb_errno_t (*MB_NULLABLE rmdir)(mb_vnode_t *MB_NONNULL dir, const char *MB_NONNULL name);
    mb_errno_t (*MB_NULLABLE rename)(mb_vnode_t *MB_NONNULL old_dir,
                                     const char *MB_NONNULL old_name,
                                     mb_vnode_t *MB_NONNULL new_dir,
                                     const char *MB_NONNULL new_name);
    mb_errno_t (*MB_NULLABLE readlink)(mb_vnode_t *MB_NONNULL vp, char *MB_NONNULL buf, size_t cap,
                                       size_t *MB_NONNULL out_len);
    mb_errno_t (*MB_NULLABLE read)(mb_vnode_t *MB_NONNULL vp, uint64_t offset, void *MB_NONNULL buf,
                                   size_t len, size_t *MB_NONNULL out_read,
                                   mb_sleepable_t *MB_NONNULL ctx);
    mb_errno_t (*MB_NULLABLE write)(mb_vnode_t *MB_NONNULL vp, uint64_t offset,
                                    const void *MB_NONNULL buf, size_t len,
                                    size_t *MB_NONNULL out_written,
                                    mb_sleepable_t *MB_NONNULL ctx);
    mb_errno_t (*MB_NULLABLE truncate)(mb_vnode_t *MB_NONNULL vp, uint64_t new_size);
    mb_errno_t (*MB_NULLABLE fsync)(mb_vnode_t *MB_NONNULL vp, mb_sleepable_t *MB_NONNULL ctx);
    mb_errno_t (*MB_NULLABLE getattr)(mb_vnode_t *MB_NONNULL vp, mb_vattr_t *MB_NONNULL out);
    mb_errno_t (*MB_NULLABLE setattr)(mb_vnode_t *MB_NONNULL vp, uint32_t mode, bool set_mode,
                                      uint32_t uid, bool set_uid, uint32_t gid, bool set_gid);
    mb_errno_t (*MB_NULLABLE readdir)(mb_vnode_t *MB_NONNULL dir, uint64_t index,
                                      mb_dirent_info_t *MB_NONNULL out, bool *MB_NONNULL out_eof);
    mb_vm_object_t *MB_NULLABLE (*MB_NULLABLE get_vmobj)(mb_vnode_t *MB_NONNULL vp);
    mb_tty_t *MB_NULLABLE (*MB_NULLABLE get_tty)(mb_vnode_t *MB_NONNULL vp);
    bool (*MB_NULLABLE is_bpf)(mb_vnode_t *MB_NONNULL vp);
    bool (*MB_NULLABLE is_auditpipe)(mb_vnode_t *MB_NONNULL vp);
    bool (*MB_NULLABLE is_pf)(mb_vnode_t *MB_NONNULL vp);
    bool (*MB_NULLABLE get_tuntap_dev)(mb_vnode_t *MB_NONNULL vp, bool *MB_NONNULL out_is_tap,
                                       int *MB_NONNULL out_unit);
    bool (*MB_NULLABLE get_accel_dev)(mb_vnode_t *MB_NONNULL vp, uint8_t *MB_NONNULL out_kind,
                                      uint32_t *MB_NONNULL out_minor);
    bool (*MB_NULLABLE get_av_dev)(mb_vnode_t *MB_NONNULL vp, uint8_t *MB_NONNULL out_kind,
                                   uint32_t *MB_NONNULL out_unit);
    uint16_t (*MB_NULLABLE poll)(mb_vnode_t *MB_NONNULL vp, uint16_t events);
    void (*MB_NULLABLE reclaim)(mb_vnode_t *MB_NONNULL vp);
} mb_vops_t;

struct mb_vnode {
    mb_refcount_t refs;
    atomic_uint_least8_t state;
    enum mb_vtype vtype;
    uint64_t ino;
    mb_mount_t *MB_NONNULL mount;
    mb_mount_t *MB_NULLABLE mounted_here;
    mb_vnode_t *MB_NULLABLE parent; /* directory parent for '..' and realpath */
    char name[64];                  /* hint component name for realpath */
    const mb_vops_t *MB_NONNULL ops;
    void *MB_NULLABLE priv;
    mb_spinlock_t lock;
    mb_list_t mnt_link;
    uint32_t file_flags;       /* BSD chflags(2) */
    int32_t flock_owner_pid;   /* advisory flock(2) */
    uint8_t flock_mode;        /* 0=none, 1=SH, 2=EX */
    uint32_t flock_sh_count;
    mb_biba_label_t mac_biba;  /* MAC Biba integrity label (Track C2) */
};

struct mb_mount {
    char fstype[16];
    char mountpoint[128];
    char mntfromname[128];
    uint64_t fsid;
    bool read_only;
    mb_vnode_t *MB_NULLABLE root;
    mb_vnode_t *MB_NULLABLE covered;
    void *MB_NULLABLE priv;
    mb_errno_t (*MB_NULLABLE sync)(mb_mount_t *MB_NONNULL mnt, mb_sleepable_t *MB_NONNULL ctx);
    mb_errno_t (*MB_NULLABLE unmount)(mb_mount_t *MB_NONNULL mnt, bool force,
                                      mb_sleepable_t *MB_NONNULL ctx);
    mb_errno_t (*MB_NULLABLE statfs)(mb_mount_t *MB_NONNULL mnt, uint64_t *MB_NONNULL bsize,
                                     uint64_t *MB_NONNULL blocks, uint64_t *MB_NONNULL bfree,
                                     uint64_t *MB_NONNULL files, uint64_t *MB_NONNULL ffree);
    /* Dynamic loadable filesystem tracking (Track K1). */
    mb_lease_t *MB_NULLABLE mod_lease;
    bool vnodes_tracked;
    bool unmounted;
    mb_spinlock_t vnode_lock;
    mb_list_t vnodes;
};

/* Dynamic loadable filesystem ops table (Track K1). */
typedef struct mb_fs_ops {
    char fstype[16];
    mb_errno_t (*MB_NONNULL mount)(const char *MB_NONNULL from, mb_vnode_t *MB_NONNULL covered,
                                   const char *MB_NONNULL mountpoint, bool read_only,
                                   mb_lease_t *MB_NONNULL mod_lease,
                                   mb_mount_t *MB_NULLABLE *MB_NONNULL out_mnt);
} mb_fs_ops_t;

/* Dynamic loadable character device ops table (Track K1). */
typedef struct mb_cdev_ops {
    mb_errno_t (*MB_NULLABLE read)(void *MB_NULLABLE priv, uint64_t offset, void *MB_NONNULL buf,
                                   size_t len, size_t *MB_NONNULL out_read,
                                   mb_sleepable_t *MB_NONNULL ctx);
    mb_errno_t (*MB_NULLABLE write)(void *MB_NULLABLE priv, uint64_t offset,
                                    const void *MB_NONNULL buf, size_t len,
                                    size_t *MB_NONNULL out_written,
                                    mb_sleepable_t *MB_NONNULL ctx);
    mb_errno_t (*MB_NULLABLE ioctl)(void *MB_NULLABLE priv, uint64_t cmd, void *MB_NULLABLE arg,
                                    size_t arg_len, mb_sleepable_t *MB_NONNULL ctx);
    uint16_t (*MB_NULLABLE poll)(void *MB_NULLABLE priv, uint16_t events);
} mb_cdev_ops_t;

/* ---------------- Open File Descriptions & FD Table ---------------- */

enum mb_file_kind : uint8_t {
    MB_FILE_VNODE = 0,
    MB_FILE_PIPE = 1,
    MB_FILE_TTY = 2,
    MB_FILE_PTY_MASTER = 3,
    MB_FILE_KQUEUE = 4,
    MB_FILE_INOTIFY = 5,
    MB_FILE_SOCKET = 6,
    MB_FILE_PROCDESC = 7,
    MB_FILE_SHM = 8,
    MB_FILE_BPF = 9,
    MB_FILE_DRM = 10,
    MB_FILE_DMABUF = 11,
    MB_FILE_SYNC_FILE = 12,
    MB_FILE_MEDIA = 13,
    MB_FILE_NPU = 14,
    MB_FILE_EVDEV = 15,
    MB_FILE_DSP = 16,
    MB_FILE_MIXER = 17,
    MB_FILE_JAIL = 18,
    MB_FILE_AUDITPIPE = 19,
    MB_FILE_PF = 20,
    MB_FILE_TUNTAP = 21,
};

typedef struct mb_file {
    mb_refcount_t refs;
    enum mb_file_kind kind;
    uint32_t open_flags;
    mb_spinlock_t lock;
    uint64_t offset MB_GUARDED_BY(lock);
    mb_vnode_t *MB_NULLABLE vnode;
    mb_pipe_t *MB_NULLABLE pipe;
    bool pipe_is_writer;
    mb_tty_t *MB_NULLABLE tty;
    mb_pty_t *MB_NULLABLE pty;
    mb_kqueue_t *MB_NULLABLE kqueue;
    mb_inotify_t *MB_NULLABLE inotify;
    mb_socket_t *MB_NULLABLE socket;
    mb_shm_obj_t *MB_NULLABLE shm;
    mb_bpf_desc_t *MB_NULLABLE bpf;
    mb_drm_client_t *MB_NULLABLE drm_client;
    mb_buffer_t *MB_NULLABLE dmabuf;
    mb_fence_t *MB_NULLABLE sync_fence;
    mb_evdev_client_t *MB_NULLABLE evdev;
    mb_dsp_client_t *MB_NULLABLE dsp;
    uint32_t accel_unit;
    uint32_t mixer_unit;
    int32_t procdesc_pid;
    bool procdesc_daemon;
    bool procdesc_exited;
    uint32_t jail_desc_jid;
    bool jail_desc_owning;
    mb_auditpipe_t *MB_NULLABLE auditpipe;
    mb_netstack_t *MB_NULLABLE pf_ns;
    mb_tuntap_dev_t *MB_NULLABLE tuntap;
} mb_file_t;

constexpr size_t MB_MAX_FDS = 256U;
constexpr size_t MB_CAP_MAX_IOCTLS = 16U;

typedef struct {
    mb_file_t *MB_NULLABLE file;
    uint32_t fd_flags;
    mb_cap_rights_t rights;
    uint32_t fcntl_rights;
    bool ioctl_limited;
    uint32_t n_allowed_ioctls;
    uint64_t allowed_ioctls[MB_CAP_MAX_IOCTLS];
} mb_fd_entry_t;

typedef struct mb_fdtable {
    mb_refcount_t refs;
    mb_spinlock_t lock;
    uint32_t high_fd MB_GUARDED_BY(lock);
    mb_fd_entry_t entries[MB_MAX_FDS] MB_GUARDED_BY(lock);
} mb_fdtable_t;

/* ---------------- VFS Core API ---------------- */

void mb_vfs_init(void);
mb_vnode_t *MB_NULLABLE mb_vfs_root(void);
void mb_vfs_set_root(mb_mount_t *MB_NONNULL mnt);
void mb_vfs_register_mount(mb_vnode_t *MB_NONNULL covered, mb_mount_t *MB_NONNULL mnt);
void mb_vfs_unregister_mount(mb_mount_t *MB_NONNULL mnt);
void mb_vfs_sync_all(mb_sleepable_t *MB_NONNULL ctx) MB_REQUIRES(ctx);
void mb_vfs_shutdown_clean(mb_sleepable_t *MB_NONNULL ctx) MB_REQUIRES(ctx);
[[nodiscard]] mb_errno_t mb_vfs_unmount(const char *MB_NONNULL mountpoint, bool force,
                                        mb_sleepable_t *MB_NONNULL ctx) MB_REQUIRES(ctx);
size_t mb_vfs_list_mounts(mb_mount_t *MB_NULLABLE *MB_NONNULL out, size_t max_out);

/* Dynamic devfs GEOM device registration (called by services/geom). */
void mb_devfs_register_geom(const char *MB_NONNULL name, void *MB_NONNULL geom_provider);
void mb_devfs_unregister_geom(const char *MB_NONNULL name);

/* Dynamic lease-gated devfs character device registration (Track K1). */
[[nodiscard]] mb_errno_t mb_devfs_register_cdev(const char *MB_NONNULL name, uint32_t mode,
                                                const mb_cdev_ops_t *MB_NONNULL ops,
                                                void *MB_NULLABLE priv,
                                                mb_lease_t *MB_NONNULL lease);
void mb_devfs_unregister_cdev(const char *MB_NONNULL name);
bool mb_devfs_is_cdev(const mb_vnode_t *MB_NONNULL vp);
[[nodiscard]] mb_errno_t mb_devfs_cdev_ioctl(mb_vnode_t *MB_NONNULL vp, uint64_t cmd,
                                             void *MB_NULLABLE arg, size_t arg_len,
                                             mb_sleepable_t *MB_NONNULL ctx) MB_REQUIRES(ctx);

/* Dynamic loadable filesystem registration & lease helpers (Track K1). */
void mb_mount_init_dynamic(mb_mount_t *MB_NONNULL mnt, mb_lease_t *MB_NONNULL mod_lease);
[[nodiscard]] mb_errno_t mb_vfs_register_fs(const mb_fs_ops_t *MB_NONNULL ops,
                                            mb_lease_t *MB_NONNULL mod_lease);
size_t mb_vfs_fs_active_mounts(const char *MB_NONNULL fstype);
[[nodiscard]] mb_errno_t mb_vfs_unregister_fs(const char *MB_NONNULL fstype, bool force,
                                              mb_sleepable_t *MB_NONNULL ctx) MB_REQUIRES(ctx);
[[nodiscard]] mb_errno_t mb_vfs_mount_dynamic(const char *MB_NONNULL fstype,
                                              const char *MB_NONNULL from,
                                              mb_vnode_t *MB_NONNULL covered,
                                              const char *MB_NONNULL mountpoint, bool read_only,
                                              mb_mount_t *MB_NULLABLE *MB_NONNULL out_mnt);

static inline mb_errno_t mb_vnode_enter_lease(mb_vnode_t *MB_NONNULL vp,
                                              mb_lease_t *MB_NULLABLE *MB_NONNULL out_lease) {
    mb_lease_t *ml = vp->mount->mod_lease;
    if (ml == nullptr) {
        *out_lease = nullptr;
        enum mb_vstate st = (enum mb_vstate)atomic_load_explicit(&vp->state, memory_order_acquire);
        return (st == MB_VSTATE_DEAD) ? MB_ENXIO : MB_OK;
    }
    mb_errno_t err = mb_lease_enter(ml);
    if (mb_is_err(err)) {
        *out_lease = nullptr;
        return err;
    }
    *out_lease = ml;
    return MB_OK;
}

static inline void mb_vnode_leave_lease(mb_lease_t *MB_NULLABLE ml) {
    if (ml != nullptr) {
        mb_lease_leave(ml);
    }
}

/* Lock-free epoch-reclaimed VFS name cache (services/vfs/namecache.c). */
void mb_nc_init(void);
mb_vnode_t *MB_NULLABLE mb_nc_lookup(mb_vnode_t *MB_NONNULL parent, const char *MB_NONNULL name);
void mb_nc_enter(mb_vnode_t *MB_NONNULL parent, const char *MB_NONNULL name,
                 mb_vnode_t *MB_NULLABLE target);
void mb_nc_purge_entry(mb_vnode_t *MB_NONNULL parent, const char *MB_NONNULL name);
void mb_nc_purge_vnode(mb_vnode_t *MB_NONNULL vp);
void mb_nc_purge_mount(mb_mount_t *MB_NONNULL mnt);

mb_vnode_t *MB_NULLABLE mb_vnode_alloc(mb_mount_t *MB_NONNULL mnt, enum mb_vtype vtype,
                                       uint64_t ino, const mb_vops_t *MB_NONNULL ops,
                                       void *MB_NULLABLE priv);
void mb_vnode_retain(mb_vnode_t *MB_NONNULL vp);
[[nodiscard]] bool mb_vnode_retain_unless_dead(mb_vnode_t *MB_NONNULL vp);
void mb_vnode_release(mb_vnode_t *MB_NONNULL vp);

/* Path lookup: follows mount points and up to 8 symlinks. */
[[nodiscard]] mb_errno_t mb_vfs_lookup_at(mb_vnode_t *MB_NULLABLE start_dir,
                                          const char *MB_NONNULL path, bool follow_last,
                                          mb_vnode_t *MB_NULLABLE *MB_NONNULL out_vp);
[[nodiscard]] mb_errno_t mb_vfs_lookup_at_cap(mb_vnode_t *MB_NULLABLE start_dir,
                                              const char *MB_NONNULL path, bool follow_last,
                                              bool cap_confined,
                                              mb_vnode_t *MB_NULLABLE *MB_NONNULL out_vp);

[[nodiscard]] mb_errno_t mb_vfs_lookup_parent_at(mb_vnode_t *MB_NULLABLE start_dir,
                                                 const char *MB_NONNULL path,
                                                 mb_vnode_t *MB_NULLABLE *MB_NONNULL out_dir,
                                                 char *MB_NONNULL out_leaf, size_t leaf_cap);

[[nodiscard]] mb_errno_t mb_vfs_open_at(mb_vnode_t *MB_NULLABLE start_dir,
                                        const char *MB_NONNULL path, uint32_t flags, uint32_t mode,
                                        uint32_t uid, uint32_t gid,
                                        mb_file_t *MB_NULLABLE *MB_NONNULL out_file);

[[nodiscard]] mb_errno_t mb_vfs_realpath(mb_vnode_t *MB_NONNULL vp, char *MB_NONNULL buf,
                                         size_t cap);

/* ---------------- Open File & FD Table API ---------------- */

mb_file_t *MB_NULLABLE mb_file_alloc_vnode(mb_vnode_t *MB_NONNULL vp, uint32_t open_flags);
mb_file_t *MB_NULLABLE mb_file_alloc_tty(mb_tty_t *MB_NONNULL tty, mb_vnode_t *MB_NULLABLE vp,
                                         uint32_t open_flags);
mb_file_t *MB_NULLABLE mb_file_alloc_pty_master(mb_pty_t *MB_NONNULL pty, uint32_t open_flags);
mb_file_t *MB_NULLABLE mb_file_alloc_kqueue(mb_kqueue_t *MB_NONNULL kq, uint32_t open_flags);
mb_file_t *MB_NULLABLE mb_file_alloc_inotify(mb_inotify_t *MB_NONNULL ino, uint32_t open_flags);
mb_file_t *MB_NULLABLE mb_file_alloc_socket(mb_socket_t *MB_NONNULL so, uint32_t open_flags);
mb_file_t *MB_NULLABLE mb_file_alloc_shm(mb_shm_obj_t *MB_NONNULL shm, uint32_t open_flags);
mb_file_t *MB_NULLABLE mb_file_alloc_bpf(mb_bpf_desc_t *MB_NONNULL bpf, mb_vnode_t *MB_NULLABLE vp,
                                         uint32_t open_flags);
mb_file_t *MB_NULLABLE mb_file_alloc_drm(mb_drm_client_t *MB_NONNULL cl,
                                         mb_vnode_t *MB_NULLABLE vp, uint32_t open_flags);
mb_file_t *MB_NULLABLE mb_file_alloc_dmabuf(mb_buffer_t *MB_NONNULL buf, uint32_t open_flags);
mb_file_t *MB_NULLABLE mb_file_alloc_sync_file(mb_fence_t *MB_NONNULL f, uint32_t open_flags);
mb_file_t *MB_NULLABLE mb_file_alloc_media(uint32_t unit, mb_vnode_t *MB_NULLABLE vp,
                                           uint32_t open_flags);
mb_file_t *MB_NULLABLE mb_file_alloc_npu(uint32_t unit, mb_vnode_t *MB_NULLABLE vp,
                                         uint32_t open_flags);
mb_file_t *MB_NULLABLE mb_file_alloc_evdev(mb_evdev_client_t *MB_NONNULL cl,
                                           mb_vnode_t *MB_NULLABLE vp, uint32_t open_flags);
mb_file_t *MB_NULLABLE mb_file_alloc_dsp(mb_dsp_client_t *MB_NONNULL cl,
                                         mb_vnode_t *MB_NULLABLE vp, uint32_t open_flags);
mb_file_t *MB_NULLABLE mb_file_alloc_mixer(uint32_t unit, mb_vnode_t *MB_NULLABLE vp,
                                           uint32_t open_flags);
mb_file_t *MB_NULLABLE mb_file_alloc_procdesc(int32_t child_pid, bool is_daemon,
                                              uint32_t open_flags);
mb_file_t *MB_NULLABLE mb_file_alloc_jail(uint32_t jid, bool owning);
mb_file_t *MB_NULLABLE mb_file_alloc_auditpipe(mb_auditpipe_t *MB_NONNULL ap,
                                               mb_vnode_t *MB_NULLABLE vp, uint32_t open_flags);
mb_file_t *MB_NULLABLE mb_file_alloc_pf(mb_netstack_t *MB_NONNULL ns, mb_vnode_t *MB_NULLABLE vp,
                                        uint32_t open_flags);
mb_file_t *MB_NULLABLE mb_file_alloc_tuntap(mb_tuntap_dev_t *MB_NONNULL tt,
                                            mb_vnode_t *MB_NULLABLE vp, uint32_t open_flags);
void mb_file_retain(mb_file_t *MB_NONNULL f);
void mb_file_release(mb_file_t *MB_NONNULL f);

[[nodiscard]] mb_errno_t mb_file_read(mb_file_t *MB_NONNULL f, void *MB_NONNULL buf, size_t len,
                                      size_t *MB_NONNULL out_read, bool use_offset, uint64_t offset,
                                      mb_sleepable_t *MB_NONNULL ctx) MB_REQUIRES(ctx);
[[nodiscard]] mb_errno_t mb_file_write(mb_file_t *MB_NONNULL f, const void *MB_NONNULL buf,
                                       size_t len, size_t *MB_NONNULL out_written, bool use_offset,
                                       uint64_t offset, mb_sleepable_t *MB_NONNULL ctx)
    MB_REQUIRES(ctx);
[[nodiscard]] mb_errno_t mb_file_lseek(mb_file_t *MB_NONNULL f, int64_t offset,
                                       enum mb_seek_whence whence, uint64_t *MB_NONNULL out_pos);
[[nodiscard]] mb_errno_t mb_file_stat(mb_file_t *MB_NONNULL f, mb_vattr_t *MB_NONNULL out);
uint16_t mb_file_poll(mb_file_t *MB_NONNULL f, uint16_t events);

mb_fdtable_t *MB_NULLABLE mb_fdtable_create(void);
mb_fdtable_t *MB_NULLABLE mb_fdtable_clone(mb_fdtable_t *MB_NONNULL src);
void mb_fdtable_release(mb_fdtable_t *MB_NONNULL fdt);
void mb_fdtable_close_cloexec(mb_fdtable_t *MB_NONNULL fdt);

[[nodiscard]] mb_errno_t mb_fd_install(mb_fdtable_t *MB_NONNULL fdt, mb_file_t *MB_NONNULL f,
                                       uint32_t fd_flags, mb_cap_rights_t rights, int min_fd,
                                       int *MB_NONNULL out_fd);
[[nodiscard]] mb_errno_t mb_fd_install_at(mb_fdtable_t *MB_NONNULL fdt, int target_fd,
                                          mb_file_t *MB_NONNULL f, uint32_t fd_flags,
                                          mb_cap_rights_t rights);
[[nodiscard]] mb_errno_t mb_fd_lookup(mb_fdtable_t *MB_NONNULL fdt, int fd,
                                      mb_cap_rights_t required,
                                      mb_file_t *MB_NULLABLE *MB_NONNULL out_file);
[[nodiscard]] mb_errno_t mb_fd_close(mb_fdtable_t *MB_NONNULL fdt, int fd);
[[nodiscard]] mb_errno_t mb_fd_close_range(mb_fdtable_t *MB_NONNULL fdt, uint32_t low,
                                           uint32_t high, bool cloexec_only);
[[nodiscard]] mb_errno_t mb_fd_dup(mb_fdtable_t *MB_NONNULL fdt, int oldfd, int min_fd,
                                   bool cloexec, int *MB_NONNULL out_fd);
[[nodiscard]] mb_errno_t mb_fd_dup2(mb_fdtable_t *MB_NONNULL fdt, int oldfd, int newfd,
                                    bool cloexec);
[[nodiscard]] mb_errno_t mb_fd_get_flags(mb_fdtable_t *MB_NONNULL fdt, int fd,
                                         uint32_t *MB_NONNULL out_flags);
[[nodiscard]] mb_errno_t mb_fd_set_flags(mb_fdtable_t *MB_NONNULL fdt, int fd, uint32_t fd_flags);
[[nodiscard]] mb_errno_t mb_fd_limit_rights(mb_fdtable_t *MB_NONNULL fdt, int fd,
                                            mb_cap_rights_t new_rights);
[[nodiscard]] mb_errno_t mb_fd_get_rights(mb_fdtable_t *MB_NONNULL fdt, int fd,
                                          mb_cap_rights_t *MB_NONNULL out_rights);
[[nodiscard]] mb_errno_t mb_fd_limit_fcntls(mb_fdtable_t *MB_NONNULL fdt, int fd,
                                            uint32_t fcntl_rights);
[[nodiscard]] mb_errno_t mb_fd_check_fcntl(mb_fdtable_t *MB_NONNULL fdt, int fd, uint32_t req);
[[nodiscard]] mb_errno_t mb_fd_limit_ioctls(mb_fdtable_t *MB_NONNULL fdt, int fd,
                                            const uint64_t *MB_NULLABLE cmds, size_t ncmds);
[[nodiscard]] mb_errno_t mb_fd_check_ioctl(mb_fdtable_t *MB_NONNULL fdt, int fd, uint64_t cmd);
bool mb_fd_snapshot(mb_fdtable_t *MB_NONNULL fdt, int fd, mb_file_t *MB_NULLABLE *MB_NONNULL out_f,
                    uint32_t *MB_NULLABLE out_flags, mb_cap_rights_t *MB_NULLABLE out_rights);

/* Advisory file locking (flock). */
[[nodiscard]] mb_errno_t mb_vnode_flock(mb_vnode_t *MB_NONNULL vp, int32_t owner_pid, int op);

/* Callbacks set by services/proc & services/jail for SIGPIPE, signals, ctty, root, jail, netstack. */
void mb_vfs_set_sigpipe_cb(void (*MB_NULLABLE cb)(void));
void mb_vfs_set_pending_sig_cb(bool (*MB_NULLABLE cb)(void));
void mb_vfs_set_ctty_cb(mb_tty_t *MB_NULLABLE (*MB_NULLABLE cb)(void));
void mb_vfs_set_procdesc_close_cb(void (*MB_NULLABLE cb)(int32_t child_pid));
void mb_vfs_set_proc_root_cb(mb_vnode_t *MB_NULLABLE (*MB_NULLABLE cb)(void));
void mb_vfs_set_jail_close_cb(void (*MB_NULLABLE cb)(uint32_t jid, bool owning));
void mb_vfs_set_proc_netstack_cb(mb_netstack_t *MB_NULLABLE (*MB_NULLABLE cb)(void));
bool mb_vfs_has_pending_signal(void);

/* ---------------- Filesystems & Pipes ---------------- */

[[nodiscard]] mb_errno_t mb_tmpfs_mount(mb_vnode_t *MB_NULLABLE covered,
                                        const char *MB_NONNULL mountpoint,
                                        mb_mount_t *MB_NULLABLE *MB_NONNULL out_mnt);
[[nodiscard]] mb_errno_t mb_tmpfs_unpack_tar(mb_mount_t *MB_NONNULL mnt, mb_span_t tar,
                                             mb_sleepable_t *MB_NONNULL ctx) MB_REQUIRES(ctx);

[[nodiscard]] mb_errno_t mb_devfs_mount(mb_vnode_t *MB_NONNULL covered,
                                        const char *MB_NONNULL mountpoint,
                                        mb_mount_t *MB_NULLABLE *MB_NONNULL out_mnt);

[[nodiscard]] mb_errno_t mb_pipe_create(mb_file_t *MB_NULLABLE *MB_NONNULL out_r,
                                        mb_file_t *MB_NULLABLE *MB_NONNULL out_w,
                                        uint32_t flags);
void mb_pipe_close_end(mb_pipe_t *MB_NONNULL p, bool is_writer);
[[nodiscard]] mb_errno_t mb_pipe_read(mb_pipe_t *MB_NONNULL p, bool is_writer, void *MB_NONNULL buf,
                                      size_t len, bool nonblock, size_t *MB_NONNULL out_read,
                                      mb_sleepable_t *MB_NONNULL ctx) MB_REQUIRES(ctx);
[[nodiscard]] mb_errno_t mb_pipe_write(mb_pipe_t *MB_NONNULL p, bool is_writer,
                                       const void *MB_NONNULL buf, size_t len, bool nonblock,
                                       size_t *MB_NONNULL out_written,
                                       mb_sleepable_t *MB_NONNULL ctx) MB_REQUIRES(ctx);
uint16_t mb_pipe_poll(mb_pipe_t *MB_NONNULL p, bool is_writer, uint16_t events);

#endif /* MB_SERVICES_VFS_H */
