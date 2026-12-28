/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026, James R Kane */
/*
 * Layer 6 Socket Syscalls (AF_UNIX with SCM_RIGHTS + SCM_CREDS, lo0 loopback,
 * AF_INET/AF_INET6 DGRAM, AF_ROUTE, AF_NETLINK) and lo0 SIOC* ioctls
 * (docs/lld/sockets.md). Zero raw-boundary lines.
 */

#include "syscall_priv.h"
#include <core/mem.h>
#include <mb/mem.h>
#include <net/if.h>
#include <netinet/in.h>
#include <services/net.h>
#include <sys/un.h>

static uint16_t bswap16(uint16_t v) {
    return (uint16_t)((v >> 8) | (v << 8));
}

static mb_sock_creds_t proc_sock_creds(mb_proc_t *MB_NONNULL p) {
    mb_cred_t *c = mb_proc_get_cred(p);
    mb_sock_creds_t sc = {
        .valid = true,
        .pid = p->pid,
        .uid = c->uid,
        .euid = c->euid,
        .gid = c->gid,
        .egid = c->egid,
    };
    mb_cred_release(c);
    return sc;
}

static mb_errno_t copyin_sockaddr(uint64_t ua, uint32_t ulen, mb_sockaddr_t *MB_NONNULL out) {
    memset(out, 0, sizeof(*out));
    if (ua == 0ULL || ulen < 2U || ulen > 256U) {
        return MB_EINVAL;
    }
    uint8_t raw[256] = {};
    mb_errno_t err = arch_copyin(ua, raw, ulen);
    if (mb_is_err(err)) {
        return err;
    }
    uint8_t fam = raw[1]; /* FreeBSD sockaddr: sa_len at 0, sa_family at 1 */
    out->family = fam;
    if (fam == AF_UNIX) {
        size_t plen = (ulen > 2U) ? (size_t)(ulen - 2U) : 0U;
        if (plen >= sizeof(out->unix_path)) {
            plen = sizeof(out->unix_path) - 1U;
        }
        memcpy(out->unix_path, raw + 2U, plen);
        out->unix_path[plen] = '\0';
        return MB_OK;
    }
    if (fam == AF_INET && ulen >= sizeof(struct sockaddr_in)) {
        struct sockaddr_in sin = {};
        memcpy(&sin, raw, sizeof(sin));
        out->port = bswap16(sin.sin_port);
        out->addr4 = sin.sin_addr.s_addr;
        return MB_OK;
    }
    if (fam == AF_INET6 && ulen >= sizeof(struct sockaddr_in6)) {
        struct sockaddr_in6 sin6 = {};
        memcpy(&sin6, raw, sizeof(sin6));
        out->port = bswap16(sin6.sin6_port);
        memcpy(out->addr6, &sin6.sin6_addr, 16U);
        return MB_OK;
    }
    return MB_OK;
}

static mb_errno_t copyout_sockaddr(const mb_sockaddr_t *MB_NONNULL addr, uint64_t ua,
                                   uint64_t lenp_ua) {
    if (ua == 0ULL || lenp_ua == 0ULL) {
        return MB_OK;
    }
    socklen_t cap = 0U;
    mb_errno_t err = arch_copyin(lenp_ua, &cap, sizeof(cap));
    if (mb_is_err(err)) {
        return err;
    }
    uint8_t raw[128] = {};
    socklen_t total = 0U;
    if (addr->family == AF_UNIX) {
        struct sockaddr_un sun = {};
        sun.sun_family = AF_UNIX;
        size_t pl = strnlen(addr->unix_path, sizeof(sun.sun_path) - 1U);
        memcpy(sun.sun_path, addr->unix_path, pl);
        sun.sun_path[pl] = '\0';
        total = (socklen_t)(2U + pl + 1U);
        sun.sun_len = (uint8_t)total;
        memcpy(raw, &sun, total);
    } else if (addr->family == AF_INET) {
        struct sockaddr_in sin = {};
        sin.sin_len = sizeof(sin);
        sin.sin_family = AF_INET;
        sin.sin_port = bswap16(addr->port);
        sin.sin_addr.s_addr = addr->addr4;
        total = sizeof(sin);
        memcpy(raw, &sin, total);
    } else if (addr->family == AF_INET6) {
        struct sockaddr_in6 sin6 = {};
        sin6.sin6_len = sizeof(sin6);
        sin6.sin6_family = AF_INET6;
        sin6.sin6_port = bswap16(addr->port);
        memcpy(&sin6.sin6_addr, addr->addr6, 16U);
        total = sizeof(sin6);
        memcpy(raw, &sin6, total);
    } else {
        raw[0] = 2U;
        raw[1] = addr->family;
        total = 2U;
    }
    socklen_t ncopy = (cap < total) ? cap : total;
    if (ncopy > 0U) {
        err = arch_copyout(raw, ua, ncopy);
        if (mb_is_err(err)) {
            return err;
        }
    }
    return arch_copyout(&total, lenp_ua, sizeof(total));
}

static size_t cmsg_align_up(size_t n) {
    return (n + sizeof(uintptr_t) - 1U) & ~(sizeof(uintptr_t) - 1U);
}

bool mb_sys_socket_ioctl(mb_file_t *MB_NONNULL f, uint64_t cmd, uint64_t arg_ua,
                         mb_errno_t *MB_NONNULL out_err) {
    if (f->kind != MB_FILE_SOCKET || f->socket == nullptr) {
        return false;
    }
    mb_lo0_info_t lo = {};
    mb_lo0_get_info(&lo);

    switch (cmd) {
    case FIONREAD: {
        int avail = (int)mb_sock_bytes_available(f->socket);
        *out_err = arch_copyout(&avail, arg_ua, sizeof(avail));
        return true;
    }
    case SIOCGIFFLAGS: {
        struct ifreq ifr = {};
        mb_errno_t err = arch_copyin(arg_ua, &ifr, sizeof(ifr));
        if (mb_is_err(err)) {
            *out_err = err;
            return true;
        }
        if (strncmp(ifr.ifr_name, "lo0", 4U) != 0) {
            *out_err = MB_ENXIO;
            return true;
        }
        ifr.ifr_flags = (short)(lo.flags & 0xffffU);
        ifr.ifr_flagshigh = (short)((lo.flags >> 16) & 0xffffU);
        *out_err = arch_copyout(&ifr, arg_ua, sizeof(ifr));
        return true;
    }
    case SIOCSIFFLAGS: {
        struct ifreq ifr = {};
        mb_errno_t err = arch_copyin(arg_ua, &ifr, sizeof(ifr));
        if (mb_is_err(err)) {
            *out_err = err;
            return true;
        }
        if (strncmp(ifr.ifr_name, "lo0", 4U) != 0) {
            *out_err = MB_ENXIO;
            return true;
        }
        uint32_t fl = (uint32_t)(uint16_t)ifr.ifr_flags |
                      ((uint32_t)(uint16_t)ifr.ifr_flagshigh << 16);
        mb_lo0_set_flags(fl);
        *out_err = MB_OK;
        return true;
    }
    case SIOCGIFMTU: {
        struct ifreq ifr = {};
        mb_errno_t err = arch_copyin(arg_ua, &ifr, sizeof(ifr));
        if (mb_is_err(err)) {
            *out_err = err;
            return true;
        }
        if (strncmp(ifr.ifr_name, "lo0", 4U) != 0) {
            *out_err = MB_ENXIO;
            return true;
        }
        ifr.ifr_mtu = (int)lo.mtu;
        *out_err = arch_copyout(&ifr, arg_ua, sizeof(ifr));
        return true;
    }
    case SIOCSIFMTU: {
        struct ifreq ifr = {};
        mb_errno_t err = arch_copyin(arg_ua, &ifr, sizeof(ifr));
        if (mb_is_err(err)) {
            *out_err = err;
            return true;
        }
        if (strncmp(ifr.ifr_name, "lo0", 4U) != 0) {
            *out_err = MB_ENXIO;
            return true;
        }
        mb_lo0_set_mtu((uint32_t)ifr.ifr_mtu);
        *out_err = MB_OK;
        return true;
    }
    case SIOCGIFMETRIC: {
        struct ifreq ifr = {};
        mb_errno_t err = arch_copyin(arg_ua, &ifr, sizeof(ifr));
        if (mb_is_err(err)) {
            *out_err = err;
            return true;
        }
        if (strncmp(ifr.ifr_name, "lo0", 4U) != 0) {
            *out_err = MB_ENXIO;
            return true;
        }
        ifr.ifr_metric = 0;
        *out_err = arch_copyout(&ifr, arg_ua, sizeof(ifr));
        return true;
    }
    case SIOCGIFADDR:
    case SIOCGIFNETMASK: {
        struct ifreq ifr = {};
        mb_errno_t err = arch_copyin(arg_ua, &ifr, sizeof(ifr));
        if (mb_is_err(err)) {
            *out_err = err;
            return true;
        }
        if (strncmp(ifr.ifr_name, "lo0", 4U) != 0) {
            *out_err = MB_ENXIO;
            return true;
        }
        struct sockaddr_in sin = {};
        sin.sin_len = sizeof(sin);
        sin.sin_family = AF_INET;
        sin.sin_addr.s_addr = (cmd == SIOCGIFADDR) ? lo.addr4 : lo.mask4;
        memcpy(&ifr.ifr_addr, &sin, sizeof(sin));
        *out_err = arch_copyout(&ifr, arg_ua, sizeof(ifr));
        return true;
    }
    case SIOCGIFINDEX: {
        struct ifreq ifr = {};
        mb_errno_t err = arch_copyin(arg_ua, &ifr, sizeof(ifr));
        if (mb_is_err(err)) {
            *out_err = err;
            return true;
        }
        if (strncmp(ifr.ifr_name, "lo0", 4U) != 0) {
            *out_err = MB_ENXIO;
            return true;
        }
        ifr.ifr_index = (short)lo.index;
        *out_err = arch_copyout(&ifr, arg_ua, sizeof(ifr));
        return true;
    }
    case SIOCGIFINFO_IN6: {
        struct in6_ndireq nd = {};
        mb_errno_t err = arch_copyin(arg_ua, &nd, sizeof(nd));
        if (mb_is_err(err)) {
            *out_err = err;
            return true;
        }
        if (strncmp(nd.ifname, "lo0", 4U) != 0) {
            *out_err = MB_ENXIO;
            return true;
        }
        nd.ndi.flags = ND6_IFF_PERFORMNUD | ND6_IFF_AUTO_LINKLOCAL;
        *out_err = arch_copyout(&nd, arg_ua, sizeof(nd));
        return true;
    }
    case SIOCGDEFIFACE_IN6: {
        struct in6_ndifreq nd = {};
        mb_errno_t err = arch_copyin(arg_ua, &nd, sizeof(nd));
        if (mb_is_err(err)) {
            *out_err = err;
            return true;
        }
        nd.ifindex = lo.index;
        *out_err = arch_copyout(&nd, arg_ua, sizeof(nd));
        return true;
    }
    case SIOCSIFADDR:
    case SIOCSIFNETMASK:
    case SIOCAIFADDR:
    case SIOCDIFADDR:
    case SIOCAIFADDR_IN6:
    case SIOCDIFADDR_IN6: {
        *out_err = MB_OK;
        return true;
    }
    default:
        *out_err = MB_ENOTTY;
        return true;
    }
}

bool mb_sys_dispatch_net(mb_proc_t *MB_NONNULL p, uint32_t num,
                         const uint64_t args[MB_NONNULL static 8], mb_sysret_t *MB_NONNULL ret,
                         mb_errno_t *MB_NONNULL out_err, mb_sleepable_t *MB_NONNULL ctx)
    MB_REQUIRES(ctx) {
    switch (num) {
    case SYS_socket: {
        int domain = (int)args[0];
        int raw_type = (int)args[1];
        int protocol = (int)args[2];
        int base_type = raw_type & ~(SOCK_CLOEXEC | SOCK_NONBLOCK | SOCK_CLOFORK);
        uint32_t oflags = MB_O_RDWR | ((raw_type & SOCK_NONBLOCK) != 0 ? MB_O_NONBLOCK : 0U);
        uint32_t fflags = ((raw_type & SOCK_CLOEXEC) != 0) ? MB_FD_CLOEXEC : 0U;

        mb_socket_t *so = nullptr;
        mb_errno_t err = mb_sock_create(domain, base_type, protocol, &so);
        if (mb_is_err(err) || so == nullptr) {
            *out_err = mb_is_err(err) ? err : MB_ENOMEM;
            return true;
        }
        mb_file_t *f = mb_file_alloc_socket(so, oflags);
        mb_sock_release(so);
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

    case SYS_socketpair: {
        int domain = (int)args[0];
        int raw_type = (int)args[1];
        int protocol = (int)args[2];
        uint64_t sv_ua = args[3];
        int base_type = raw_type & ~(SOCK_CLOEXEC | SOCK_NONBLOCK | SOCK_CLOFORK);
        uint32_t oflags = MB_O_RDWR | ((raw_type & SOCK_NONBLOCK) != 0 ? MB_O_NONBLOCK : 0U);
        uint32_t fflags = ((raw_type & SOCK_CLOEXEC) != 0) ? MB_FD_CLOEXEC : 0U;

        mb_socket_t *s0 = nullptr;
        mb_socket_t *s1 = nullptr;
        mb_errno_t err = mb_sock_pair(domain, base_type, protocol, &s0, &s1);
        if (mb_is_err(err) || s0 == nullptr || s1 == nullptr) {
            *out_err = mb_is_err(err) ? err : MB_ENOMEM;
            return true;
        }
        mb_file_t *f0 = mb_file_alloc_socket(s0, oflags);
        mb_file_t *f1 = mb_file_alloc_socket(s1, oflags);
        mb_sock_release(s0);
        mb_sock_release(s1);
        if (f0 == nullptr || f1 == nullptr) {
            if (f0 != nullptr) {
                mb_file_release(f0);
            }
            if (f1 != nullptr) {
                mb_file_release(f1);
            }
            *out_err = MB_ENOMEM;
            return true;
        }
        int sv[2] = { -1, -1 };
        err = mb_fd_install(p->fds, f0, fflags, MB_CAP_ALL, 0, &sv[0]);
        if (mb_is_ok(err)) {
            err = mb_fd_install(p->fds, f1, fflags, MB_CAP_ALL, 0, &sv[1]);
            if (mb_is_err(err)) {
                (void)mb_fd_close(p->fds, sv[0]);
            }
        }
        mb_file_release(f0);
        mb_file_release(f1);
        if (mb_is_ok(err)) {
            err = arch_copyout(sv, sv_ua, sizeof(sv));
            if (mb_is_err(err)) {
                (void)mb_fd_close(p->fds, sv[0]);
                (void)mb_fd_close(p->fds, sv[1]);
            }
        }
        *out_err = err;
        ret->r0 = 0ULL;
        return true;
    }

    case SYS_bind: {
        mb_file_t *f = nullptr;
        mb_errno_t err = mb_fd_lookup(p->fds, (int)args[0], MB_CAP_BIND, &f);
        if (mb_is_err(err) || f == nullptr) {
            *out_err = mb_is_err(err) ? err : MB_EBADF;
            return true;
        }
        if (f->kind != MB_FILE_SOCKET || f->socket == nullptr) {
            mb_file_release(f);
            *out_err = MB_ENOTSOCK;
            return true;
        }
        mb_sockaddr_t addr = {};
        err = copyin_sockaddr(args[1], (uint32_t)args[2], &addr);
        if (mb_is_ok(err)) {
            err = mb_sock_bind(f->socket, &addr);
            /* For AF_UNIX, also materialize a VFS placeholder file so stat/unlink see it. */
            if (mb_is_ok(err) && addr.family == AF_UNIX && addr.unix_path[0] != '\0') {
                mb_vnode_t *cwd = mb_proc_get_cwd(p);
                mb_file_t *ph = nullptr;
                mb_cred_t *cr = mb_proc_get_cred(p);
                (void)mb_vfs_open_at(cwd, addr.unix_path, MB_O_CREAT | MB_O_RDWR, 0777U, cr->euid,
                                     cr->egid, &ph);
                if (ph != nullptr) {
                    mb_file_release(ph);
                }
                mb_cred_release(cr);
                if (cwd != nullptr) {
                    mb_vnode_release(cwd);
                }
            }
        }
        mb_file_release(f);
        *out_err = err;
        ret->r0 = 0ULL;
        return true;
    }

    case SYS_listen: {
        mb_file_t *f = nullptr;
        mb_errno_t err = mb_fd_lookup(p->fds, (int)args[0], MB_CAP_LISTEN, &f);
        if (mb_is_err(err) || f == nullptr) {
            *out_err = mb_is_err(err) ? err : MB_EBADF;
            return true;
        }
        if (f->kind != MB_FILE_SOCKET || f->socket == nullptr) {
            mb_file_release(f);
            *out_err = MB_ENOTSOCK;
            return true;
        }
        err = mb_sock_listen(f->socket, (int)args[1]);
        mb_file_release(f);
        *out_err = err;
        ret->r0 = 0ULL;
        return true;
    }

    case SYS_accept:
    case SYS_accept4: {
        int aflags = (num == SYS_accept4) ? (int)args[3] : 0;
        mb_file_t *f = nullptr;
        mb_errno_t err = mb_fd_lookup(p->fds, (int)args[0], MB_CAP_ACCEPT, &f);
        if (mb_is_err(err) || f == nullptr) {
            *out_err = mb_is_err(err) ? err : MB_EBADF;
            return true;
        }
        if (f->kind != MB_FILE_SOCKET || f->socket == nullptr) {
            mb_file_release(f);
            *out_err = MB_ENOTSOCK;
            return true;
        }
        mb_socket_t *child = nullptr;
        mb_sockaddr_t peer_addr = {};
        bool nb = (f->open_flags & MB_O_NONBLOCK) != 0U;
        err = mb_sock_accept(f->socket, nb, &child, &peer_addr, ctx);
        mb_file_release(f);
        if (mb_is_err(err) || child == nullptr) {
            *out_err = mb_is_err(err) ? err : MB_EIO;
            return true;
        }
        uint32_t oflags = MB_O_RDWR | ((aflags & SOCK_NONBLOCK) != 0 ? MB_O_NONBLOCK : 0U);
        uint32_t fflags = ((aflags & SOCK_CLOEXEC) != 0) ? MB_FD_CLOEXEC : 0U;
        mb_file_t *cf = mb_file_alloc_socket(child, oflags);
        mb_sock_release(child);
        if (cf == nullptr) {
            *out_err = MB_ENOMEM;
            return true;
        }
        int newfd = -1;
        err = mb_fd_install(p->fds, cf, fflags, MB_CAP_ALL, 0, &newfd);
        mb_file_release(cf);
        if (mb_is_ok(err) && args[1] != 0ULL && args[2] != 0ULL) {
            (void)copyout_sockaddr(&peer_addr, args[1], args[2]);
        }
        *out_err = err;
        ret->r0 = (uint64_t)(uint32_t)newfd;
        return true;
    }

    case SYS_connect: {
        mb_file_t *f = nullptr;
        mb_errno_t err = mb_fd_lookup(p->fds, (int)args[0], MB_CAP_CONNECT, &f);
        if (mb_is_err(err) || f == nullptr) {
            *out_err = mb_is_err(err) ? err : MB_EBADF;
            return true;
        }
        if (f->kind != MB_FILE_SOCKET || f->socket == nullptr) {
            mb_file_release(f);
            *out_err = MB_ENOTSOCK;
            return true;
        }
        mb_sockaddr_t addr = {};
        err = copyin_sockaddr(args[1], (uint32_t)args[2], &addr);
        if (mb_is_ok(err)) {
            mb_sock_creds_t cr = proc_sock_creds(p);
            err = mb_sock_connect(f->socket, &addr, &cr, ctx);
        }
        mb_file_release(f);
        *out_err = err;
        ret->r0 = 0ULL;
        return true;
    }

    case SYS_shutdown: {
        mb_file_t *f = nullptr;
        mb_errno_t err = mb_fd_lookup(p->fds, (int)args[0], MB_CAP_WRITE, &f);
        if (mb_is_err(err) || f == nullptr) {
            *out_err = mb_is_err(err) ? err : MB_EBADF;
            return true;
        }
        if (f->kind != MB_FILE_SOCKET || f->socket == nullptr) {
            mb_file_release(f);
            *out_err = MB_ENOTSOCK;
            return true;
        }
        err = mb_sock_shutdown(f->socket, (int)args[1]);
        mb_file_release(f);
        *out_err = err;
        ret->r0 = 0ULL;
        return true;
    }

    case SYS_getsockname:
    case SYS_getpeername: {
        mb_file_t *f = nullptr;
        mb_errno_t err = mb_fd_lookup(p->fds, (int)args[0], MB_CAP_FSTAT, &f);
        if (mb_is_err(err) || f == nullptr) {
            *out_err = mb_is_err(err) ? err : MB_EBADF;
            return true;
        }
        if (f->kind != MB_FILE_SOCKET || f->socket == nullptr) {
            mb_file_release(f);
            *out_err = MB_ENOTSOCK;
            return true;
        }
        mb_sockaddr_t addr = {};
        err = (num == SYS_getsockname) ? mb_sock_getsockname(f->socket, &addr)
                                       : mb_sock_getpeername(f->socket, &addr);
        mb_file_release(f);
        if (mb_is_ok(err)) {
            err = copyout_sockaddr(&addr, args[1], args[2]);
        }
        *out_err = err;
        ret->r0 = 0ULL;
        return true;
    }

    case SYS_sendto: {
        mb_file_t *f = nullptr;
        mb_errno_t err = mb_fd_lookup(p->fds, (int)args[0], MB_CAP_WRITE, &f);
        if (mb_is_err(err) || f == nullptr) {
            *out_err = mb_is_err(err) ? err : MB_EBADF;
            return true;
        }
        if (f->kind != MB_FILE_SOCKET || f->socket == nullptr) {
            mb_file_release(f);
            *out_err = MB_ENOTSOCK;
            return true;
        }
        size_t len = (size_t)args[2];
        if (len > 65536U) {
            len = 65536U;
        }
        uint8_t *kbuf = nullptr;
        if (len > 0U) {
            kbuf = (uint8_t *)mb_kmalloc(len, 64U);
            if (kbuf == nullptr) {
                mb_file_release(f);
                *out_err = MB_ENOMEM;
                return true;
            }
            err = arch_copyin(args[1], kbuf, len);
        }
        mb_sockaddr_t dst = {};
        bool has_dst = false;
        if (mb_is_ok(err) && args[4] != 0ULL && args[5] >= 2ULL) {
            err = copyin_sockaddr(args[4], (uint32_t)args[5], &dst);
            has_dst = true;
        }
        size_t sent = 0U;
        if (mb_is_ok(err)) {
            mb_sock_creds_t cr = proc_sock_creds(p);
            uint32_t flags = (uint32_t)args[3];
            bool nb = (f->open_flags & MB_O_NONBLOCK) != 0U;
            err = mb_sock_send(f->socket, kbuf, len, has_dst ? &dst : nullptr, nullptr, 0U, &cr,
                               flags, nb, &sent, ctx);
            if (err.code == MB_EPIPE.code && (flags & MB_MSG_NOSIGNAL) == 0U) {
                mb_proc_post_signal(p, MB_SIGPIPE);
            }
        }
        if (kbuf != nullptr) {
            mb_kfree(kbuf, len, 64U);
        }
        mb_file_release(f);
        *out_err = err;
        ret->r0 = sent;
        return true;
    }

    case SYS_recvfrom: {
        mb_file_t *f = nullptr;
        mb_errno_t err = mb_fd_lookup(p->fds, (int)args[0], MB_CAP_READ, &f);
        if (mb_is_err(err) || f == nullptr) {
            *out_err = mb_is_err(err) ? err : MB_EBADF;
            return true;
        }
        if (f->kind != MB_FILE_SOCKET || f->socket == nullptr) {
            mb_file_release(f);
            *out_err = MB_ENOTSOCK;
            return true;
        }
        size_t len = (size_t)args[2];
        if (len > 65536U) {
            len = 65536U;
        }
        uint8_t *kbuf = (len > 0U) ? (uint8_t *)mb_kmalloc(len, 64U) : nullptr;
        if (len > 0U && kbuf == nullptr) {
            mb_file_release(f);
            *out_err = MB_ENOMEM;
            return true;
        }
        mb_sockaddr_t src = {};
        size_t got = 0U;
        bool nb = (f->open_flags & MB_O_NONBLOCK) != 0U;
        err = mb_sock_recv(f->socket, kbuf, len, &src, nullptr, 0U, nullptr, nullptr,
                           (uint32_t)args[3], nb, &got, ctx);
        if (mb_is_ok(err) && got > 0U && kbuf != nullptr) {
            err = arch_copyout(kbuf, args[1], got);
        }
        if (mb_is_ok(err) && args[4] != 0ULL && args[5] != 0ULL) {
            (void)copyout_sockaddr(&src, args[4], args[5]);
        }
        if (kbuf != nullptr) {
            mb_kfree(kbuf, len, 64U);
        }
        mb_file_release(f);
        *out_err = err;
        ret->r0 = got;
        return true;
    }

    case SYS_sendmsg: {
        mb_file_t *f = nullptr;
        mb_errno_t err = mb_fd_lookup(p->fds, (int)args[0], MB_CAP_WRITE, &f);
        if (mb_is_err(err) || f == nullptr) {
            *out_err = mb_is_err(err) ? err : MB_EBADF;
            return true;
        }
        if (f->kind != MB_FILE_SOCKET || f->socket == nullptr) {
            mb_file_release(f);
            *out_err = MB_ENOTSOCK;
            return true;
        }
        struct msghdr msg = {};
        err = arch_copyin(args[1], &msg, sizeof(msg));
        if (mb_is_err(err)) {
            mb_file_release(f);
            *out_err = err;
            return true;
        }

        /* Gather iovecs into a contiguous kernel buffer. */
        size_t total_len = 0U;
        struct iovec iovs[16] = {};
        int iovcnt = msg.msg_iovlen;
        if (iovcnt < 0 || iovcnt > 16) {
            mb_file_release(f);
            *out_err = MB_EINVAL;
            return true;
        }
        if (iovcnt > 0 && msg.msg_iov != nullptr) {
            err = arch_copyin((uint64_t)(uintptr_t)msg.msg_iov, iovs,
                              (size_t)iovcnt * sizeof(struct iovec));
            for (int i = 0; mb_is_ok(err) && i < iovcnt; i++) {
                total_len += iovs[i].iov_len;
            }
        }
        if (total_len > 65536U) {
            total_len = 65536U;
        }
        uint8_t *kbuf = (total_len > 0U) ? (uint8_t *)mb_kmalloc(total_len, 64U) : nullptr;
        if (total_len > 0U && kbuf == nullptr) {
            mb_file_release(f);
            *out_err = MB_ENOMEM;
            return true;
        }
        size_t pos = 0U;
        for (int i = 0; mb_is_ok(err) && i < iovcnt && pos < total_len; i++) {
            size_t ch = iovs[i].iov_len;
            if (ch > total_len - pos) {
                ch = total_len - pos;
            }
            if (ch > 0U) {
                err = arch_copyin((uint64_t)(uintptr_t)iovs[i].iov_base, kbuf + pos, ch);
                pos += ch;
            }
        }

        /* Parse ancillary control messages (SCM_RIGHTS). */
        mb_file_t *rights[MB_SOCK_MAX_RIGHTS] = {};
        size_t nrights = 0U;
        if (mb_is_ok(err) && msg.msg_control != nullptr && msg.msg_controllen >= sizeof(struct cmsghdr) &&
            msg.msg_controllen <= 1024U) {
            uint8_t *cbuf = (uint8_t *)mb_kmalloc(msg.msg_controllen, 64U);
            if (cbuf != nullptr) {
                if (mb_is_ok(arch_copyin((uint64_t)(uintptr_t)msg.msg_control, cbuf,
                                         msg.msg_controllen))) {
                    size_t off = 0U;
                    while (off + sizeof(struct cmsghdr) <= msg.msg_controllen) {
                        struct cmsghdr chdr = {};
                        memcpy(&chdr, cbuf + off, sizeof(chdr));
                        if (chdr.cmsg_len < sizeof(chdr) || off + chdr.cmsg_len > msg.msg_controllen) {
                            break;
                        }
                        if (chdr.cmsg_level == SOL_SOCKET && chdr.cmsg_type == SCM_RIGHTS) {
                            size_t doff = off + cmsg_align_up(sizeof(chdr));
                            size_t dlen = (off + chdr.cmsg_len > doff) ? (off + chdr.cmsg_len - doff) : 0U;
                            size_t nfds = dlen / sizeof(int);
                            for (size_t k = 0U; k < nfds && nrights < MB_SOCK_MAX_RIGHTS; k++) {
                                int pass_fd = -1;
                                memcpy(&pass_fd, cbuf + doff + k * sizeof(int), sizeof(int));
                                mb_file_t *pf = nullptr;
                                mb_errno_t ferr = mb_fd_lookup(p->fds, pass_fd, 0ULL, &pf);
                                if (mb_is_err(ferr) || pf == nullptr) {
                                    err = MB_EBADF;
                                    break;
                                }
                                rights[nrights++] = pf;
                            }
                        }
                        off += cmsg_align_up(chdr.cmsg_len);
                    }
                }
                mb_kfree(cbuf, msg.msg_controllen, 64U);
            }
        }

        mb_sockaddr_t dst = {};
        bool has_dst = false;
        if (mb_is_ok(err) && msg.msg_name != nullptr && msg.msg_namelen >= 2U) {
            err = copyin_sockaddr((uint64_t)(uintptr_t)msg.msg_name, msg.msg_namelen, &dst);
            has_dst = true;
        }

        size_t sent = 0U;
        if (mb_is_ok(err)) {
            mb_sock_creds_t cr = proc_sock_creds(p);
            uint32_t flags = (uint32_t)args[2];
            bool nb = (f->open_flags & MB_O_NONBLOCK) != 0U;
            err = mb_sock_send(f->socket, kbuf, total_len, has_dst ? &dst : nullptr, rights,
                               nrights, &cr, flags, nb, &sent, ctx);
            if (err.code == MB_EPIPE.code && (flags & MB_MSG_NOSIGNAL) == 0U) {
                mb_proc_post_signal(p, MB_SIGPIPE);
            }
        }
        for (size_t i = 0U; i < nrights; i++) {
            if (rights[i] != nullptr) {
                mb_file_release(rights[i]);
            }
        }
        if (kbuf != nullptr) {
            mb_kfree(kbuf, total_len, 64U);
        }
        mb_file_release(f);
        *out_err = err;
        ret->r0 = sent;
        return true;
    }

    case SYS_recvmsg: {
        mb_file_t *f = nullptr;
        mb_errno_t err = mb_fd_lookup(p->fds, (int)args[0], MB_CAP_READ, &f);
        if (mb_is_err(err) || f == nullptr) {
            *out_err = mb_is_err(err) ? err : MB_EBADF;
            return true;
        }
        if (f->kind != MB_FILE_SOCKET || f->socket == nullptr) {
            mb_file_release(f);
            *out_err = MB_ENOTSOCK;
            return true;
        }
        struct msghdr msg = {};
        err = arch_copyin(args[1], &msg, sizeof(msg));
        if (mb_is_err(err)) {
            mb_file_release(f);
            *out_err = err;
            return true;
        }

        struct iovec iovs[16] = {};
        int iovcnt = msg.msg_iovlen;
        if (iovcnt < 0 || iovcnt > 16) {
            mb_file_release(f);
            *out_err = MB_EINVAL;
            return true;
        }
        size_t total_cap = 0U;
        if (iovcnt > 0 && msg.msg_iov != nullptr) {
            err = arch_copyin((uint64_t)(uintptr_t)msg.msg_iov, iovs,
                              (size_t)iovcnt * sizeof(struct iovec));
            for (int i = 0; mb_is_ok(err) && i < iovcnt; i++) {
                total_cap += iovs[i].iov_len;
            }
        }
        if (total_cap > 65536U) {
            total_cap = 65536U;
        }
        uint8_t *kbuf = (total_cap > 0U) ? (uint8_t *)mb_kmalloc(total_cap, 64U) : nullptr;
        if (total_cap > 0U && kbuf == nullptr) {
            mb_file_release(f);
            *out_err = MB_ENOMEM;
            return true;
        }

        mb_sockaddr_t src = {};
        mb_file_t *got_rights[MB_SOCK_MAX_RIGHTS] = {};
        size_t nrights = 0U;
        mb_sock_creds_t got_creds = {};
        size_t got = 0U;
        bool nb = (f->open_flags & MB_O_NONBLOCK) != 0U;
        if (mb_is_ok(err)) {
            err = mb_sock_recv(f->socket, kbuf, total_cap, &src, got_rights, MB_SOCK_MAX_RIGHTS,
                               &nrights, &got_creds, (uint32_t)args[2], nb, &got, ctx);
        }

        /* Scatter received bytes into user iovecs. */
        size_t pos = 0U;
        for (int i = 0; mb_is_ok(err) && i < iovcnt && pos < got; i++) {
            size_t ch = iovs[i].iov_len;
            if (ch > got - pos) {
                ch = got - pos;
            }
            if (ch > 0U) {
                err = arch_copyout(kbuf + pos, (uint64_t)(uintptr_t)iovs[i].iov_base, ch);
                pos += ch;
            }
        }

        /* Emit SCM_RIGHTS control message if rights were received. */
        size_t cused = 0U;
        if (mb_is_ok(err) && nrights > 0U && msg.msg_control != nullptr && msg.msg_controllen > 0U) {
            int new_fds[MB_SOCK_MAX_RIGHTS];
            size_t installed = 0U;
            uint32_t cloexec = ((args[2] & MSG_CMSG_CLOEXEC) != 0ULL) ? MB_FD_CLOEXEC : 0U;
            for (size_t i = 0U; i < nrights; i++) {
                if (got_rights[i] != nullptr) {
                    int nfd = -1;
                    if (mb_is_ok(mb_fd_install(p->fds, got_rights[i], cloexec, MB_CAP_ALL, 0,
                                               &nfd))) {
                        new_fds[installed++] = nfd;
                    }
                    mb_file_release(got_rights[i]);
                    got_rights[i] = nullptr;
                }
            }
            size_t hdr_al = cmsg_align_up(sizeof(struct cmsghdr));
            size_t need = hdr_al + installed * sizeof(int);
            if (installed > 0U && need <= msg.msg_controllen) {
                uint8_t cbuf[256] = {};
                struct cmsghdr chdr = {
                    .cmsg_len = (socklen_t)need,
                    .cmsg_level = SOL_SOCKET,
                    .cmsg_type = SCM_RIGHTS,
                };
                memcpy(cbuf, &chdr, sizeof(chdr));
                memcpy(cbuf + hdr_al, new_fds, installed * sizeof(int));
                (void)arch_copyout(cbuf, (uint64_t)(uintptr_t)msg.msg_control, need);
                cused = need;
            }
        }
        for (size_t i = 0U; i < nrights; i++) {
            if (got_rights[i] != nullptr) {
                mb_file_release(got_rights[i]);
            }
        }

        if (mb_is_ok(err)) {
            msg.msg_controllen = (socklen_t)cused;
            msg.msg_flags = 0;
            (void)arch_copyout(&msg, args[1], sizeof(msg));
        }

        if (kbuf != nullptr) {
            mb_kfree(kbuf, total_cap, 64U);
        }
        mb_file_release(f);
        *out_err = err;
        ret->r0 = got;
        return true;
    }

    case SYS_setsockopt: {
        mb_file_t *f = nullptr;
        mb_errno_t err = mb_fd_lookup(p->fds, (int)args[0], MB_CAP_WRITE, &f);
        if (mb_is_err(err) || f == nullptr) {
            *out_err = mb_is_err(err) ? err : MB_EBADF;
            return true;
        }
        if (f->kind != MB_FILE_SOCKET || f->socket == nullptr) {
            mb_file_release(f);
            *out_err = MB_ENOTSOCK;
            return true;
        }
        int level = (int)args[1];
        int opt = (int)args[2];
        int val = 0;
        if (args[3] != 0ULL && args[4] >= sizeof(int)) {
            (void)arch_copyin(args[3], &val, sizeof(val));
        }
        if (level == SOL_SOCKET) {
            if (opt == SO_RCVBUF) {
                mb_sock_set_bufsizes(f->socket, (uint32_t)val, 0U);
            } else if (opt == SO_SNDBUF) {
                mb_sock_set_bufsizes(f->socket, 0U, (uint32_t)val);
            }
        } else if (level == 0 /* SOL_LOCAL */ && (opt == LOCAL_CREDS || opt == LOCAL_CREDS_PERSISTENT)) {
            mb_sock_set_want_creds(f->socket, val != 0);
        }
        mb_file_release(f);
        *out_err = MB_OK;
        ret->r0 = 0ULL;
        return true;
    }

    case SYS_getsockopt: {
        mb_file_t *f = nullptr;
        mb_errno_t err = mb_fd_lookup(p->fds, (int)args[0], MB_CAP_READ, &f);
        if (mb_is_err(err) || f == nullptr) {
            *out_err = mb_is_err(err) ? err : MB_EBADF;
            return true;
        }
        if (f->kind != MB_FILE_SOCKET || f->socket == nullptr) {
            mb_file_release(f);
            *out_err = MB_ENOTSOCK;
            return true;
        }
        int level = (int)args[1];
        int opt = (int)args[2];
        socklen_t olen = 0U;
        if (args[4] != 0ULL) {
            err = arch_copyin(args[4], &olen, sizeof(olen));
        }
        if (mb_is_ok(err) && level == 0 /* SOL_LOCAL */ && opt == LOCAL_PEERCRED) {
            mb_sock_creds_t cr = {};
            err = mb_sock_get_peercred(f->socket, &cr);
            if (mb_is_ok(err) && args[3] != 0ULL && olen >= sizeof(struct xucred)) {
                struct xucred xc = {};
                xc.cr_version = XUCRED_VERSION;
                xc.cr_uid = cr.euid;
                xc.cr_ngroups = 1;
                xc.cr_groups[0] = cr.egid;
                xc.cr_pid = cr.pid;
                socklen_t sz = sizeof(xc);
                err = arch_copyout(&xc, args[3], sz);
                if (mb_is_ok(err)) {
                    err = arch_copyout(&sz, args[4], sizeof(sz));
                }
            }
        } else if (mb_is_ok(err) && args[3] != 0ULL && olen >= sizeof(int)) {
            int val = 0;
            uint32_t rcv = 0U, snd = 0U;
            mb_sock_get_bufsizes(f->socket, &rcv, &snd);
            if (level == SOL_SOCKET && opt == SO_TYPE) {
                val = mb_sock_type(f->socket);
            } else if (level == SOL_SOCKET && opt == SO_RCVBUF) {
                val = (int)rcv;
            } else if (level == SOL_SOCKET && opt == SO_SNDBUF) {
                val = (int)snd;
            } else if (level == SOL_SOCKET && opt == SO_ERROR) {
                val = 0;
            }
            socklen_t sz = sizeof(val);
            err = arch_copyout(&val, args[3], sz);
            if (mb_is_ok(err)) {
                err = arch_copyout(&sz, args[4], sizeof(sz));
            }
        }
        mb_file_release(f);
        *out_err = err;
        ret->r0 = 0ULL;
        return true;
    }

    default:
        return false;
    }
}
