/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026, James R Kane */
/*
 * FreeBSD sysctl (__sysctl / __sysctlbyname), clocks, nanosleep, getrandom,
 * and kenv syscalls. Values match stock FreeBSD 16.0-CURRENT oracle.
 */

#include "syscall_priv.h"
#include <arch/address_map.h>
#include <arch/boot.h>
#include <arch/boot_info.h>
#include <arch/platform.h>
#include <arch/user.h>
#include <core/mem.h>
#include <mb/mem.h>

/* ---------------- Sysctl Tree & Name-to-OID ---------------- */

static mb_errno_t sysctl_out_bytes(uint64_t oldp, uint64_t oldlenp, const void *MB_NONNULL data,
                                   size_t len) {
    if (oldlenp == 0ULL) {
        return MB_OK;
    }
    size_t cap = 0U;
    mb_errno_t err = arch_copyin(oldlenp, &cap, sizeof(cap));
    if (mb_is_err(err)) {
        return err;
    }
    if (oldp == 0ULL) {
        return arch_copyout(&len, oldlenp, sizeof(len));
    }
    size_t ncopy = (cap < len) ? cap : len;
    err = arch_copyout(data, oldp, ncopy);
    if (mb_is_err(err)) {
        return err;
    }
    mb_errno_t err2 = arch_copyout(&ncopy, oldlenp, sizeof(ncopy));
    if (mb_is_err(err2)) {
        return err2;
    }
    return (cap < len) ? MB_ENOMEM : MB_OK;
}

static mb_errno_t sysctl_out_str(uint64_t oldp, uint64_t oldlenp, const char *MB_NONNULL s) {
    return sysctl_out_bytes(oldp, oldlenp, s, strnlen(s, 255U) + 1U);
}

static mb_errno_t sysctl_out_i32(uint64_t oldp, uint64_t oldlenp, int32_t v) {
    return sysctl_out_bytes(oldp, oldlenp, &v, sizeof(v));
}

static mb_errno_t sysctl_out_u64(uint64_t oldp, uint64_t oldlenp, uint64_t v) {
    return sysctl_out_bytes(oldp, oldlenp, &v, sizeof(v));
}

typedef struct {
    const char *MB_NONNULL name;
    int32_t oid[4];
    uint32_t len;
} sysctl_name_entry_t;

static const sysctl_name_entry_t g_sysctl_names[] = {
    { "kern.ostype", { CTL_KERN, KERN_OSTYPE }, 2U },
    { "kern.osrelease", { CTL_KERN, KERN_OSRELEASE }, 2U },
    { "kern.osrev", { CTL_KERN, KERN_OSREV }, 2U },
    { "kern.version", { CTL_KERN, KERN_VERSION }, 2U },
    { "kern.hostname", { CTL_KERN, KERN_HOSTNAME }, 2U },
    { "kern.argmax", { CTL_KERN, KERN_ARGMAX }, 2U },
    { "kern.ngroups", { CTL_KERN, KERN_NGROUPS }, 2U },
    { "kern.osreldate", { CTL_KERN, KERN_OSRELDATE }, 2U },
    { "kern.securelevel", { CTL_KERN, KERN_SECURELVL }, 2U },
    { "kern.usrstack", { CTL_KERN, KERN_USRSTACK }, 2U },
    { "kern.arnd", { CTL_KERN, KERN_ARND }, 2U },
    { "kern.console", { CTL_KERN, 9001 }, 2U },
    { "kern.init_path", { CTL_KERN, 9002 }, 2U },
    { "hw.machine", { CTL_HW, HW_MACHINE }, 2U },
    { "hw.model", { CTL_HW, HW_MODEL }, 2U },
    { "hw.ncpu", { CTL_HW, HW_NCPU }, 2U },
    { "hw.pagesize", { CTL_HW, HW_PAGESIZE }, 2U },
    { "hw.physmem", { CTL_HW, HW_PHYSMEM }, 2U },
    { "hw.usermem", { CTL_HW, HW_USERMEM }, 2U },
    { "hw.machine_arch", { CTL_HW, HW_MACHINE_ARCH }, 2U },
    { "hw.availpages", { CTL_HW, 9003 }, 2U },
    { "hw.pagesizes", { CTL_HW, 9004 }, 2U },
    { "vm.overcommit", { CTL_VM, 9005 }, 2U },
    { "user.cs_path", { CTL_USER, USER_CS_PATH }, 2U },
};

static char g_hostname[64] = "modernbsd";
static atomic_uint_least64_t g_rand_seed = 0x9e3779b97f4a7c15ULL;

static void fill_random_bytes(uint8_t *MB_NONNULL dst, size_t len) {
    size_t i = 0U;
    while (i < len) {
        uint64_t x = atomic_load_explicit(&g_rand_seed, memory_order_relaxed) ^ arch_ticks_now();
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        atomic_store_explicit(&g_rand_seed, x, memory_order_relaxed);
        uint64_t val = x * 0x2545f4914f6cdd1dULL;
        size_t chunk = (len - i < 8U) ? (len - i) : 8U;
        memcpy(dst + i, &val, chunk);
        i += chunk;
    }
}

static mb_errno_t sysctl_eval_oid(const int32_t *MB_NONNULL oid, uint32_t oidlen, uint64_t oldp,
                                  uint64_t oldlenp, uint64_t newp, size_t newlen) {
    if (oidlen < 2U) {
        return MB_ENOENT;
    }

    /* CTL_SYSCTL (0) -> name2oid (3) */
    if (oid[0] == CTL_SYSCTL && oid[1] == CTL_SYSCTL_NAME2OID) {
        if (newp == 0ULL || newlen == 0U || newlen >= 128U) {
            return MB_EINVAL;
        }
        char name[128] = {};
        mb_errno_t err = arch_copyin(newp, name, newlen);
        if (mb_is_err(err)) {
            return err;
        }
        name[newlen] = '\0';
        for (size_t i = 0U; i < MB_ARRAY_LEN(g_sysctl_names); i++) {
            if (strcmp(g_sysctl_names[i].name, name) == 0) {
                return sysctl_out_bytes(oldp, oldlenp, g_sysctl_names[i].oid,
                                        g_sysctl_names[i].len * sizeof(int32_t));
            }
        }
        return MB_ENOENT;
    }

    if (oid[0] == CTL_KERN) {
        switch (oid[1]) {
        case KERN_OSTYPE:
            return sysctl_out_str(oldp, oldlenp, "FreeBSD");
        case KERN_OSRELEASE:
            return sysctl_out_str(oldp, oldlenp, "16.0-CURRENT");
        case KERN_OSREV:
            return sysctl_out_i32(oldp, oldlenp, 199506);
        case KERN_VERSION:
            return sysctl_out_str(oldp, oldlenp, "FreeBSD 16.0-CURRENT ModernBSD");
        case KERN_HOSTNAME:
            if (newp != 0ULL && newlen > 0U && newlen < sizeof(g_hostname)) {
                (void)arch_copyin(newp, g_hostname, newlen);
                g_hostname[newlen] = '\0';
            }
            return sysctl_out_str(oldp, oldlenp, g_hostname);
        case KERN_ARGMAX:
            return sysctl_out_i32(oldp, oldlenp, 524288);
        case KERN_NGROUPS:
            return sysctl_out_i32(oldp, oldlenp, 1023);
        case KERN_OSRELDATE:
            return sysctl_out_i32(oldp, oldlenp, 1600000);
        case KERN_SECURELVL:
            return sysctl_out_i32(oldp, oldlenp, -1);
        case KERN_USRSTACK:
            return sysctl_out_u64(oldp, oldlenp, MB_USER_STACK_TOP);
        case KERN_ARND: {
            size_t cap = 0U;
            if (oldlenp != 0ULL && !mb_is_err(arch_copyin(oldlenp, &cap, sizeof(cap)))) {
                if (cap > 256U) {
                    cap = 256U;
                }
                uint8_t buf[256];
                fill_random_bytes(buf, cap);
                return sysctl_out_bytes(oldp, oldlenp, buf, cap);
            }
            return MB_EINVAL;
        }
        case 9001: /* kern.console */
            return sysctl_out_str(oldp, oldlenp, "ttyu0,/");
        case 9002: /* kern.init_path */
            return sysctl_out_str(oldp, oldlenp, "/rescue/init:/sbin/init");
        default:
            return MB_ENOENT;
        }
    }

    if (oid[0] == CTL_HW) {
        switch (oid[1]) {
        case HW_MACHINE:
            return sysctl_out_str(oldp, oldlenp, arch_freebsd_machine());
        case HW_MACHINE_ARCH:
            return sysctl_out_str(oldp, oldlenp, arch_isa_name());
        case HW_MODEL:
            return sysctl_out_str(oldp, oldlenp, "ModernBSD Virtual CPU");
        case HW_NCPU:
            return sysctl_out_i32(oldp, oldlenp, (int32_t)mb_online_cpu_count());
        case HW_PAGESIZE:
            return sysctl_out_i32(oldp, oldlenp, 4096);
        case HW_PHYSMEM:
        case HW_USERMEM:
            return sysctl_out_u64(oldp, oldlenp, mb_mem_boot_info()->total_ram_bytes);
        case 9003: /* hw.availpages */
            return sysctl_out_u64(oldp, oldlenp, mb_frame_free_count());
        case 9004: { /* hw.pagesizes */
            uint64_t ps[2] = { 4096ULL, 2ULL * 1024ULL * 1024ULL };
            return sysctl_out_bytes(oldp, oldlenp, ps, sizeof(ps));
        }
        default:
            return MB_ENOENT;
        }
    }

    if (oid[0] == CTL_VM && oid[1] == 9005) {
        return sysctl_out_i32(oldp, oldlenp, 0);
    }

    if (oid[0] == CTL_USER && oid[1] == USER_CS_PATH) {
        return sysctl_out_str(oldp, oldlenp, "/rescue:/sbin:/bin:/usr/sbin:/usr/bin");
    }

    return MB_ENOENT;
}

static void monotonic_timespec(struct timespec *MB_NONNULL ts) {
    uint64_t ticks = arch_ticks_now();
    uint64_t freq = arch_ticks_freq();
    if (freq == 0ULL) {
        freq = 1000000ULL;
    }
    ts->tv_sec = (time_t)(ticks / freq);
    ts->tv_nsec = (long)(((ticks % freq) * 1000000000ULL) / freq);
}

bool mb_sys_dispatch_sysctl(mb_proc_t *MB_NONNULL p, uint32_t num,
                            const uint64_t args[MB_NONNULL static 8], mb_sysret_t *MB_NONNULL ret,
                            mb_errno_t *MB_NONNULL out_err, mb_sleepable_t *MB_NONNULL ctx)
    MB_REQUIRES(ctx) {
    (void)p;

    switch (num) {
    case SYS___sysctl: {
        uint64_t name_ua = args[0];
        uint32_t namelen = (uint32_t)args[1];
        if (namelen == 0U || namelen > 16U) {
            *out_err = MB_EINVAL;
            return true;
        }
        int32_t oid[16] = {};
        mb_errno_t err = arch_copyin(name_ua, oid, namelen * sizeof(int32_t));
        if (!mb_is_err(err)) {
            err = sysctl_eval_oid(oid, namelen, args[2], args[3], args[4], (size_t)args[5]);
        }
        *out_err = err;
        ret->r0 = 0ULL;
        return true;
    }

    case SYS___sysctlbyname: {
        uint64_t name_ua = args[0];
        size_t namelen = (size_t)args[1];
        if (namelen == 0U || namelen >= 128U) {
            *out_err = MB_EINVAL;
            return true;
        }
        char name[128] = {};
        mb_errno_t err = arch_copyin(name_ua, name, namelen);
        if (mb_is_err(err)) {
            *out_err = err;
            return true;
        }
        name[namelen] = '\0';
        for (size_t i = 0U; i < MB_ARRAY_LEN(g_sysctl_names); i++) {
            if (strcmp(g_sysctl_names[i].name, name) == 0) {
                *out_err = sysctl_eval_oid(g_sysctl_names[i].oid, g_sysctl_names[i].len, args[2],
                                           args[3], args[4], (size_t)args[5]);
                ret->r0 = 0ULL;
                return true;
            }
        }
        *out_err = MB_ENOENT;
        return true;
    }

    case SYS_clock_gettime: {
        struct timespec ts = {};
        monotonic_timespec(&ts);
        if ((clockid_t)args[0] == CLOCK_REALTIME || (clockid_t)args[0] == CLOCK_REALTIME_FAST ||
            (clockid_t)args[0] == CLOCK_REALTIME_PRECISE) {
            ts.tv_sec += 1766800000LL; /* 2025-12-27 epoch offset */
        }
        *out_err = arch_copyout(&ts, args[1], sizeof(ts));
        ret->r0 = 0ULL;
        return true;
    }

    case SYS_clock_getres: {
        struct timespec ts = { .tv_sec = 0, .tv_nsec = 1000 };
        if (args[1] != 0ULL) {
            *out_err = arch_copyout(&ts, args[1], sizeof(ts));
        }
        ret->r0 = 0ULL;
        return true;
    }

    case SYS_gettimeofday: {
        struct timespec ts = {};
        monotonic_timespec(&ts);
        if (args[0] != 0ULL) {
            struct timeval tv = {
                .tv_sec = ts.tv_sec + 1766800000LL,
                .tv_usec = ts.tv_nsec / 1000L,
            };
            *out_err = arch_copyout(&tv, args[0], sizeof(tv));
        }
        if (!mb_is_err(*out_err) && args[1] != 0ULL) {
            struct timezone tz = {};
            *out_err = arch_copyout(&tz, args[1], sizeof(tz));
        }
        ret->r0 = 0ULL;
        return true;
    }

    case SYS_nanosleep:
    case SYS_clock_nanosleep: {
        uint64_t rqtp_ua = (num == SYS_clock_nanosleep) ? args[2] : args[0];
        uint64_t rmtp_ua = (num == SYS_clock_nanosleep) ? args[3] : args[1];
        struct timespec req = {};
        mb_errno_t err = arch_copyin(rqtp_ua, &req, sizeof(req));
        if (mb_is_err(err)) {
            *out_err = err;
            return true;
        }
        if (req.tv_sec < 0 || req.tv_nsec < 0 || req.tv_nsec >= 1000000000L) {
            *out_err = MB_EINVAL;
            return true;
        }
        uint64_t total_ms = (uint64_t)req.tv_sec * 1000ULL + (uint64_t)req.tv_nsec / 1000000ULL;
        uint64_t waited = 0ULL;
        while (waited < total_ms) {
            if (mb_vfs_has_pending_signal()) {
                if (rmtp_ua != 0ULL) {
                    uint64_t rem_ms = total_ms - waited;
                    struct timespec rem = {
                        .tv_sec = (time_t)(rem_ms / 1000ULL),
                        .tv_nsec = (long)((rem_ms % 1000ULL) * 1000000ULL),
                    };
                    (void)arch_copyout(&rem, rmtp_ua, sizeof(rem));
                }
                *out_err = MB_EINTR;
                return true;
            }
            uint64_t step = (total_ms - waited > 20ULL) ? 20ULL : (total_ms - waited);
            mb_sleep_ms(step, ctx);
            waited += step;
        }
        ret->r0 = 0ULL;
        return true;
    }

    case SYS_getrandom: {
        uint64_t buf_ua = args[0];
        size_t len = (size_t)args[1];
        if (len > 256U) {
            len = 256U;
        }
        uint8_t buf[256];
        fill_random_bytes(buf, len);
        *out_err = arch_copyout(buf, buf_ua, len);
        ret->r0 = len;
        return true;
    }

    case SYS_kenv: {
        int what = (int)args[0];
        if (what == KENV_GET && g_syscall_boot_info != nullptr) {
            char key[128];
            mb_errno_t err = arch_copyinstr(args[1], key, sizeof(key), nullptr);
            if (mb_is_err(err)) {
                *out_err = err;
                return true;
            }
            const char *val = arch_boot_kenv_find(g_syscall_boot_info, key);
            if (val == nullptr) {
                *out_err = MB_ENOENT;
                return true;
            }
            size_t vlen = strnlen(val, 255U) + 1U;
            size_t cap = (size_t)args[3];
            size_t ncopy = (cap < vlen) ? cap : vlen;
            err = arch_copyout(val, args[2], ncopy);
            *out_err = err;
            ret->r0 = ncopy;
            return true;
        }
        *out_err = MB_ENOENT;
        return true;
    }

    default:
        return false;
    }
}
