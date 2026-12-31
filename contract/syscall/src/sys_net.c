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
#include <net/bpf.h>
#include <net/if.h>
#include <net/if_bridgevar.h>
#include <net/if_lagg.h>
#include <net/if_media.h>
#include <net/if_tap.h>
#include <net/if_tun.h>
#include <net/if_vlan_var.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <services/jail.h>
#include <services/net.h>
#include <services/netstack.h>
#include <services/pf.h>
#include <services/security.h>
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

static socklen_t encode_sockaddr_raw(const mb_sockaddr_t *MB_NONNULL addr,
                                     uint8_t raw[MB_NONNULL static 128]) {
    memset(raw, 0, 128U);
    if (addr->family == AF_UNIX) {
        struct sockaddr_un sun = {};
        sun.sun_family = AF_UNIX;
        size_t pl = strnlen(addr->unix_path, sizeof(sun.sun_path) - 1U);
        memcpy(sun.sun_path, addr->unix_path, pl);
        sun.sun_path[pl] = '\0';
        socklen_t total = (socklen_t)(2U + pl + 1U);
        sun.sun_len = (uint8_t)total;
        memcpy(raw, &sun, total);
        return total;
    }
    if (addr->family == AF_INET) {
        struct sockaddr_in sin = {};
        sin.sin_len = sizeof(sin);
        sin.sin_family = AF_INET;
        sin.sin_port = bswap16(addr->port);
        sin.sin_addr.s_addr = addr->addr4;
        memcpy(raw, &sin, sizeof(sin));
        return sizeof(sin);
    }
    if (addr->family == AF_INET6) {
        struct sockaddr_in6 sin6 = {};
        sin6.sin6_len = sizeof(sin6);
        sin6.sin6_family = AF_INET6;
        sin6.sin6_port = bswap16(addr->port);
        memcpy(&sin6.sin6_addr, addr->addr6, 16U);
        memcpy(raw, &sin6, sizeof(sin6));
        return sizeof(sin6);
    }
    raw[0] = 2U;
    raw[1] = addr->family;
    return 2U;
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
    socklen_t total = encode_sockaddr_raw(addr, raw);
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

static uint8_t ipv6_mask_plen(const uint8_t m[static 16]) {
    uint8_t bits = 0U;
    for (size_t i = 0U; i < 16U; i++) {
        for (int b = 7; b >= 0; b--) {
            if ((m[i] & (1U << b)) != 0U) {
                bits++;
            } else {
                return bits;
            }
        }
    }
    return bits;
}

static void plen_to_ipv6_mask(uint8_t plen, uint8_t out[static 16]) {
    memset(out, 0, 16U);
    if (plen > 128U) {
        plen = 128U;
    }
    size_t fb = plen / 8U;
    uint8_t rb = (uint8_t)(plen % 8U);
    if (fb > 0U) {
        memset(out, 0xff, fb);
    }
    if (rb > 0U && fb < 16U) {
        out[fb] = (uint8_t)(0xffU << (8U - rb));
    }
}

bool mb_sys_bpf_ioctl(mb_file_t *MB_NONNULL f, uint64_t cmd, uint64_t arg_ua,
                      mb_errno_t *MB_NONNULL out_err) {
    if (f->kind != MB_FILE_BPF || f->bpf == nullptr) {
        return false;
    }
    mb_bpf_desc_t *b = f->bpf;
    switch (cmd) {
    case FIONREAD: {
        int avail = (int)mb_bpf_bytes_available(b);
        *out_err = arch_copyout(&avail, arg_ua, sizeof(avail));
        return true;
    }
    case BIOCGBLEN: {
        u_int bl = (u_int)mb_bpf_get_blen(b);
        *out_err = arch_copyout(&bl, arg_ua, sizeof(bl));
        return true;
    }
    case BIOCSBLEN: {
        u_int req = 0U;
        mb_errno_t err = arch_copyin(arg_ua, &req, sizeof(req));
        if (mb_is_ok(err)) {
            u_int actual = (u_int)mb_bpf_set_blen(b, req);
            err = arch_copyout(&actual, arg_ua, sizeof(actual));
        }
        *out_err = err;
        return true;
    }
    case BIOCSETF:
    case BIOCSETFNR: {
        struct bpf_program prog = {};
        mb_errno_t err = arch_copyin(arg_ua, &prog, sizeof(prog));
        if (mb_is_err(err)) {
            *out_err = err;
            return true;
        }
        if (prog.bf_len == 0U || prog.bf_insns == nullptr) {
            *out_err = mb_bpf_set_filter(b, nullptr, 0U, cmd == BIOCSETF);
            return true;
        }
        if (prog.bf_len > MB_BPF_MAX_INSNS) {
            *out_err = MB_EINVAL;
            return true;
        }
        size_t bytes = (size_t)prog.bf_len * sizeof(mb_bpf_insn_t);
        mb_bpf_insn_t *insns = (mb_bpf_insn_t *)mb_kmalloc(bytes, alignof(mb_bpf_insn_t));
        if (insns == nullptr) {
            *out_err = MB_ENOMEM;
            return true;
        }
        err = arch_copyin((uint64_t)(uintptr_t)prog.bf_insns, insns, bytes);
        if (mb_is_ok(err)) {
            err = mb_bpf_set_filter(b, insns, prog.bf_len, cmd == BIOCSETF);
        }
        mb_kfree(insns, bytes, alignof(mb_bpf_insn_t));
        *out_err = err;
        return true;
    }
    case BIOCFLUSH:
        mb_bpf_flush(b);
        *out_err = MB_OK;
        return true;
    case BIOCPROMISC:
    case BIOCLOCK:
    case BIOCFEEDBACK:
    case BIOCSETWF:
        *out_err = MB_OK;
        return true;
    case BIOCGDLT: {
        u_int dlt = DLT_EN10MB;
        *out_err = arch_copyout(&dlt, arg_ua, sizeof(dlt));
        return true;
    }
    case BIOCSDLT: {
        u_int dlt = 0U;
        mb_errno_t err = arch_copyin(arg_ua, &dlt, sizeof(dlt));
        *out_err = (mb_is_ok(err) && dlt == DLT_EN10MB) ? MB_OK : MB_EINVAL;
        return true;
    }
    case BIOCGDLTLIST: {
        struct bpf_dltlist dl = {};
        mb_errno_t err = arch_copyin(arg_ua, &dl, sizeof(dl));
        if (mb_is_ok(err)) {
            u_int dlt = DLT_EN10MB;
            if (dl.bfl_list != nullptr && dl.bfl_len >= 1U) {
                err = arch_copyout(&dlt, (uint64_t)(uintptr_t)dl.bfl_list, sizeof(dlt));
            }
            dl.bfl_len = 1U;
            if (mb_is_ok(err)) {
                err = arch_copyout(&dl, arg_ua, sizeof(dl));
            }
        }
        *out_err = err;
        return true;
    }
    case BIOCGETIF: {
        struct ifreq ifr = {};
        mb_errno_t err = mb_bpf_get_if(b, ifr.ifr_name, sizeof(ifr.ifr_name));
        if (mb_is_ok(err)) {
            err = arch_copyout(&ifr, arg_ua, sizeof(ifr));
        }
        *out_err = err;
        return true;
    }
    case BIOCSETIF: {
        struct ifreq ifr = {};
        mb_errno_t err = arch_copyin(arg_ua, &ifr, sizeof(ifr));
        if (mb_is_ok(err)) {
            ifr.ifr_name[sizeof(ifr.ifr_name) - 1U] = '\0';
            err = mb_bpf_set_if(b, ifr.ifr_name);
        }
        *out_err = err;
        return true;
    }
    case BIOCSRTIMEOUT: {
        struct timeval tv = {};
        mb_errno_t err = arch_copyin(arg_ua, &tv, sizeof(tv));
        if (mb_is_ok(err)) {
            uint64_t ms = 0ULL;
            if (tv.tv_sec > 0) {
                ms += (uint64_t)tv.tv_sec * 1000ULL;
            }
            if (tv.tv_usec > 0) {
                ms += (uint64_t)(tv.tv_usec + 999) / 1000ULL;
            }
            mb_bpf_set_timeout_ms(b, ms);
        }
        *out_err = err;
        return true;
    }
    case BIOCGRTIMEOUT: {
        uint64_t ms = mb_bpf_get_timeout_ms(b);
        struct timeval tv = {
            .tv_sec = (time_t)(ms / 1000ULL),
            .tv_usec = (suseconds_t)((ms % 1000ULL) * 1000ULL),
        };
        *out_err = arch_copyout(&tv, arg_ua, sizeof(tv));
        return true;
    }
    case BIOCGSTATS: {
        struct bpf_stat st = {};
        mb_bpf_get_stats(b, &st.bs_recv, &st.bs_drop);
        *out_err = arch_copyout(&st, arg_ua, sizeof(st));
        return true;
    }
    case BIOCIMMEDIATE: {
        u_int imm = 0U;
        mb_errno_t err = arch_copyin(arg_ua, &imm, sizeof(imm));
        if (mb_is_ok(err)) {
            mb_bpf_set_immediate(b, imm != 0U);
        }
        *out_err = err;
        return true;
    }
    case BIOCVERSION: {
        struct bpf_version bv = {
            .bv_major = BPF_MAJOR_VERSION,
            .bv_minor = BPF_MINOR_VERSION,
        };
        *out_err = arch_copyout(&bv, arg_ua, sizeof(bv));
        return true;
    }
    case BIOCGHDRCMPLT: {
        u_int hc = mb_bpf_get_hdrcmplt(b) ? 1U : 0U;
        *out_err = arch_copyout(&hc, arg_ua, sizeof(hc));
        return true;
    }
    case BIOCSHDRCMPLT: {
        u_int hc = 0U;
        mb_errno_t err = arch_copyin(arg_ua, &hc, sizeof(hc));
        if (mb_is_ok(err)) {
            mb_bpf_set_hdrcmplt(b, hc != 0U);
        }
        *out_err = err;
        return true;
    }
    case BIOCGDIRECTION: {
        u_int dir = mb_bpf_get_sees_sent(b) ? BPF_D_INOUT : BPF_D_IN;
        *out_err = arch_copyout(&dir, arg_ua, sizeof(dir));
        return true;
    }
    case BIOCSDIRECTION: {
        u_int dir = 0U;
        mb_errno_t err = arch_copyin(arg_ua, &dir, sizeof(dir));
        if (mb_is_ok(err)) {
            mb_bpf_set_sees_sent(b, dir != BPF_D_IN);
        }
        *out_err = err;
        return true;
    }
    case BIOCGETBUFMODE: {
        u_int mode = BPF_BUFMODE_BUFFER;
        *out_err = arch_copyout(&mode, arg_ua, sizeof(mode));
        return true;
    }
    case BIOCSETBUFMODE: {
        u_int mode = 0U;
        mb_errno_t err = arch_copyin(arg_ua, &mode, sizeof(mode));
        *out_err = (mb_is_ok(err) && mode == BPF_BUFMODE_BUFFER) ? MB_OK : MB_EINVAL;
        return true;
    }
    case BIOCGTSTAMP: {
        u_int ts = BPF_T_MICROTIME;
        *out_err = arch_copyout(&ts, arg_ua, sizeof(ts));
        return true;
    }
    case BIOCSTSTAMP:
        *out_err = MB_OK;
        return true;
    default:
        *out_err = MB_ENOTTY;
        return true;
    }
}

bool mb_sys_socket_ioctl(mb_file_t *MB_NONNULL f, uint64_t cmd, uint64_t arg_ua,
                         mb_errno_t *MB_NONNULL out_err) {
    if (f->kind != MB_FILE_SOCKET || f->socket == nullptr) {
        return false;
    }
    mb_netstack_t *ns = mb_sock_netstack(f->socket);
    mb_proc_t *curp = mb_current_proc();

    switch (cmd) {
    case FIONREAD: {
        int avail = (int)mb_sock_bytes_available(f->socket);
        *out_err = arch_copyout(&avail, arg_ua, sizeof(avail));
        return true;
    }
    case SIOCGIFCONF: {
        struct ifconf ifc = {};
        mb_errno_t err = arch_copyin(arg_ua, &ifc, sizeof(ifc));
        if (mb_is_err(err)) {
            *out_err = err;
            return true;
        }
        mb_iface_info_t *ifs =
            (mb_iface_info_t *)mb_kmalloc(MB_NET_MAX_IFACES * sizeof(*ifs),
                                          alignof(mb_iface_info_t));
        if (ifs == nullptr) {
            *out_err = MB_ENOMEM;
            return true;
        }
        size_t n = mb_net_list_ifaces(ns, ifs, MB_NET_MAX_IFACES);
        int cap = ifc.ifc_len;
        int written = 0;
        for (size_t i = 0U; i < n && mb_is_ok(err); i++) {
            for (size_t a = 0U; a < ifs[i].n_addr4 && mb_is_ok(err); a++) {
                if (ifc.ifc_buf != nullptr && written + (int)sizeof(struct ifreq) <= cap) {
                    struct ifreq ifr = {};
                    memcpy(ifr.ifr_name, ifs[i].name, sizeof(ifr.ifr_name));
                    struct sockaddr_in sin = {};
                    sin.sin_len = sizeof(sin);
                    sin.sin_family = AF_INET;
                    sin.sin_addr.s_addr = ifs[i].addr4[a].addr;
                    memcpy(&ifr.ifr_addr, &sin, sizeof(sin));
                    err = arch_copyout(&ifr, (uint64_t)(uintptr_t)ifc.ifc_buf + (uint64_t)written,
                                       sizeof(ifr));
                }
                written += (int)sizeof(struct ifreq);
            }
        }
        mb_kfree(ifs, MB_NET_MAX_IFACES * sizeof(*ifs), alignof(mb_iface_info_t));
        if (mb_is_ok(err)) {
            ifc.ifc_len = (ifc.ifc_buf != nullptr && written > cap) ? cap : written;
            err = arch_copyout(&ifc, arg_ua, sizeof(ifc));
        }
        *out_err = err;
        return true;
    }
    case SIOCGIFFLAGS: {
        struct ifreq ifr = {};
        mb_errno_t err = arch_copyin(arg_ua, &ifr, sizeof(ifr));
        if (mb_is_err(err)) {
            *out_err = err;
            return true;
        }
        ifr.ifr_name[sizeof(ifr.ifr_name) - 1U] = '\0';
        mb_iface_info_t info = {};
        if (!mb_net_get_iface_by_name(ns, ifr.ifr_name, &info)) {
            *out_err = MB_ENXIO;
            return true;
        }
        ifr.ifr_flags = (short)(info.flags & 0xffffU);
        ifr.ifr_flagshigh = (short)((info.flags >> 16) & 0xffffU);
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
        ifr.ifr_name[sizeof(ifr.ifr_name) - 1U] = '\0';
        uint32_t fl = (uint32_t)(uint16_t)ifr.ifr_flags |
                      ((uint32_t)(uint16_t)ifr.ifr_flagshigh << 16);
        *out_err = mb_net_iface_set_flags(ns, ifr.ifr_name, fl);
        return true;
    }
    case SIOCGIFMTU: {
        struct ifreq ifr = {};
        mb_errno_t err = arch_copyin(arg_ua, &ifr, sizeof(ifr));
        if (mb_is_err(err)) {
            *out_err = err;
            return true;
        }
        ifr.ifr_name[sizeof(ifr.ifr_name) - 1U] = '\0';
        mb_iface_info_t info = {};
        if (!mb_net_get_iface_by_name(ns, ifr.ifr_name, &info)) {
            *out_err = MB_ENXIO;
            return true;
        }
        ifr.ifr_mtu = (int)info.mtu;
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
        ifr.ifr_name[sizeof(ifr.ifr_name) - 1U] = '\0';
        *out_err = mb_net_iface_set_mtu(ns, ifr.ifr_name, (uint32_t)ifr.ifr_mtu);
        return true;
    }
    case SIOCGIFMETRIC:
    case SIOCGIFCAP:
    case SIOCGIFPHYS: {
        struct ifreq ifr = {};
        mb_errno_t err = arch_copyin(arg_ua, &ifr, sizeof(ifr));
        if (mb_is_err(err)) {
            *out_err = err;
            return true;
        }
        ifr.ifr_name[sizeof(ifr.ifr_name) - 1U] = '\0';
        mb_iface_info_t info = {};
        if (!mb_net_get_iface_by_name(ns, ifr.ifr_name, &info)) {
            *out_err = MB_ENXIO;
            return true;
        }
        if (cmd == SIOCGIFMETRIC) {
            ifr.ifr_metric = 0;
        } else if (cmd == SIOCGIFCAP) {
            ifr.ifr_reqcap = 0;
            ifr.ifr_curcap = 0;
        } else {
            ifr.ifr_phys = 0;
        }
        *out_err = arch_copyout(&ifr, arg_ua, sizeof(ifr));
        return true;
    }
    case SIOCGIFMEDIA: {
        struct ifmediareq ifm = {};
        mb_errno_t err = arch_copyin(arg_ua, &ifm, sizeof(ifm));
        if (mb_is_err(err)) {
            *out_err = err;
            return true;
        }
        ifm.ifm_name[sizeof(ifm.ifm_name) - 1U] = '\0';
        mb_iface_info_t info = {};
        if (!mb_net_get_iface_by_name(ns, ifm.ifm_name, &info)) {
            *out_err = MB_ENXIO;
            return true;
        }
        if (info.kind == MB_IF_LOOPBACK) {
            *out_err = MB_EINVAL;
            return true;
        }
        int media = IFM_ETHER | IFM_10G_T | IFM_FDX;
        ifm.ifm_current = media;
        ifm.ifm_active = media;
        ifm.ifm_status = IFM_AVALID | (info.link_up ? IFM_ACTIVE : 0);
        if (ifm.ifm_count > 0 && ifm.ifm_ulist != nullptr) {
            (void)arch_copyout(&media, (uint64_t)(uintptr_t)ifm.ifm_ulist, sizeof(media));
        }
        ifm.ifm_count = 1;
        *out_err = arch_copyout(&ifm, arg_ua, sizeof(ifm));
        return true;
    }
    case SIOCGIFSTATUS: {
        struct ifstat *ifs = (struct ifstat *)mb_kmalloc(sizeof(*ifs), alignof(struct ifstat));
        if (ifs == nullptr) {
            *out_err = MB_ENOMEM;
            return true;
        }
        mb_errno_t err = arch_copyin(arg_ua, ifs, sizeof(*ifs));
        if (mb_is_ok(err)) {
            ifs->ifs_name[sizeof(ifs->ifs_name) - 1U] = '\0';
            mb_iface_info_t info = {};
            if (!mb_net_get_iface_by_name(ns, ifs->ifs_name, &info)) {
                err = MB_ENXIO;
            } else {
                ifs->ascii[0] = '\0';
                err = arch_copyout(ifs, arg_ua, sizeof(*ifs));
            }
        }
        mb_kfree(ifs, sizeof(*ifs), alignof(struct ifstat));
        *out_err = err;
        return true;
    }
    case SIOCGIFADDR:
    case SIOCGIFNETMASK:
    case SIOCGIFBRDADDR: {
        struct ifreq ifr = {};
        mb_errno_t err = arch_copyin(arg_ua, &ifr, sizeof(ifr));
        if (mb_is_err(err)) {
            *out_err = err;
            return true;
        }
        ifr.ifr_name[sizeof(ifr.ifr_name) - 1U] = '\0';
        mb_iface_info_t info = {};
        if (!mb_net_get_iface_by_name(ns, ifr.ifr_name, &info)) {
            *out_err = MB_ENXIO;
            return true;
        }
        if (info.n_addr4 == 0U) {
            *out_err = MB_EADDRNOTAVAIL;
            return true;
        }
        struct sockaddr_in sin = {};
        sin.sin_len = sizeof(sin);
        sin.sin_family = AF_INET;
        if (cmd == SIOCGIFADDR) {
            sin.sin_addr.s_addr = info.addr4[0].addr;
        } else if (cmd == SIOCGIFNETMASK) {
            sin.sin_addr.s_addr = info.addr4[0].mask;
        } else {
            sin.sin_addr.s_addr = info.addr4[0].broadcast;
        }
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
        ifr.ifr_name[sizeof(ifr.ifr_name) - 1U] = '\0';
        mb_iface_info_t info = {};
        if (!mb_net_get_iface_by_name(ns, ifr.ifr_name, &info)) {
            *out_err = MB_ENXIO;
            return true;
        }
        ifr.ifr_index = (short)info.index;
        *out_err = arch_copyout(&ifr, arg_ua, sizeof(ifr));
        return true;
    }
    case SIOCSIFADDR: {
        struct ifreq ifr = {};
        mb_errno_t err = arch_copyin(arg_ua, &ifr, sizeof(ifr));
        if (mb_is_err(err)) {
            *out_err = err;
            return true;
        }
        ifr.ifr_name[sizeof(ifr.ifr_name) - 1U] = '\0';
        struct sockaddr_in sin = {};
        memcpy(&sin, &ifr.ifr_addr, sizeof(sin));
        *out_err = mb_net_iface_add_addr4(ns, ifr.ifr_name, sin.sin_addr.s_addr, 0x00ffffffU, 0U);
        return true;
    }
    case SIOCSIFNETMASK: {
        *out_err = MB_OK;
        return true;
    }
    case SIOCAIFADDR: {
        struct ifaliasreq ifra = {};
        mb_errno_t err = arch_copyin(arg_ua, &ifra, sizeof(ifra));
        if (mb_is_err(err)) {
            *out_err = err;
            return true;
        }
        ifra.ifra_name[sizeof(ifra.ifra_name) - 1U] = '\0';
        struct sockaddr_in addr = {}, mask = {}, bcast = {};
        memcpy(&addr, &ifra.ifra_addr, sizeof(addr));
        memcpy(&mask, &ifra.ifra_mask, sizeof(mask));
        memcpy(&bcast, &ifra.ifra_broadaddr, sizeof(bcast));
        *out_err = mb_net_iface_add_addr4(ns, ifra.ifra_name, addr.sin_addr.s_addr,
                                          mask.sin_addr.s_addr, bcast.sin_addr.s_addr);
        return true;
    }
    case SIOCDIFADDR: {
        struct ifreq ifr = {};
        mb_errno_t err = arch_copyin(arg_ua, &ifr, sizeof(ifr));
        if (mb_is_err(err)) {
            *out_err = err;
            return true;
        }
        ifr.ifr_name[sizeof(ifr.ifr_name) - 1U] = '\0';
        struct sockaddr_in sin = {};
        memcpy(&sin, &ifr.ifr_addr, sizeof(sin));
        *out_err = mb_net_iface_del_addr4(ns, ifr.ifr_name, sin.sin_addr.s_addr);
        return true;
    }
    case SIOCAIFADDR_IN6: {
        struct in6_aliasreq ifra = {};
        mb_errno_t err = arch_copyin(arg_ua, &ifra, sizeof(ifra));
        if (mb_is_err(err)) {
            *out_err = err;
            return true;
        }
        ifra.ifra_name[sizeof(ifra.ifra_name) - 1U] = '\0';
        uint8_t addr6[16], mask6[16];
        memcpy(addr6, &ifra.ifra_addr.sin6_addr, 16U);
        memcpy(mask6, &ifra.ifra_prefixmask.sin6_addr, 16U);
        uint8_t plen = ipv6_mask_plen(mask6);
        *out_err = mb_net_iface_add_addr6(ns, ifra.ifra_name, addr6, plen);
        return true;
    }
    case SIOCDIFADDR_IN6: {
        struct in6_ifreq ifr6 = {};
        mb_errno_t err = arch_copyin(arg_ua, &ifr6, sizeof(ifr6));
        if (mb_is_err(err)) {
            *out_err = err;
            return true;
        }
        ifr6.ifr_name[sizeof(ifr6.ifr_name) - 1U] = '\0';
        uint8_t addr6[16];
        memcpy(addr6, &ifr6.ifr_ifru.ifru_addr.sin6_addr, 16U);
        *out_err = mb_net_iface_del_addr6(ns, ifr6.ifr_name, addr6);
        return true;
    }
    case SIOCGIFNETMASK_IN6:
    case SIOCGIFAFLAG_IN6:
    case SIOCGIFALIFETIME_IN6: {
        struct in6_ifreq ifr6 = {};
        mb_errno_t err = arch_copyin(arg_ua, &ifr6, sizeof(ifr6));
        if (mb_is_err(err)) {
            *out_err = err;
            return true;
        }
        ifr6.ifr_name[sizeof(ifr6.ifr_name) - 1U] = '\0';
        mb_iface_info_t info = {};
        if (!mb_net_get_iface_by_name(ns, ifr6.ifr_name, &info)) {
            *out_err = MB_ENXIO;
            return true;
        }
        if (cmd == SIOCGIFNETMASK_IN6) {
            uint8_t plen = 64U;
            for (size_t a = 0U; a < info.n_addr6; a++) {
                if (memcmp(info.addr6[a].addr, &ifr6.ifr_ifru.ifru_addr.sin6_addr, 16U) == 0) {
                    plen = info.addr6[a].prefix_len;
                    break;
                }
            }
            uint8_t m6[16];
            plen_to_ipv6_mask(plen, m6);
            memset(&ifr6.ifr_ifru.ifru_addr, 0, sizeof(ifr6.ifr_ifru.ifru_addr));
            ifr6.ifr_ifru.ifru_addr.sin6_len = sizeof(struct sockaddr_in6);
            ifr6.ifr_ifru.ifru_addr.sin6_family = AF_INET6;
            memcpy(&ifr6.ifr_ifru.ifru_addr.sin6_addr, m6, 16U);
        } else if (cmd == SIOCGIFAFLAG_IN6) {
            ifr6.ifr_ifru.ifru_flags6 = 0;
        } else {
            ifr6.ifr_ifru.ifru_lifetime.ia6t_vltime = 0xffffffffU;
            ifr6.ifr_ifru.ifru_lifetime.ia6t_pltime = 0xffffffffU;
        }
        *out_err = arch_copyout(&ifr6, arg_ua, sizeof(ifr6));
        return true;
    }
    case SIOCGIFINFO_IN6: {
        struct in6_ndireq nd = {};
        mb_errno_t err = arch_copyin(arg_ua, &nd, sizeof(nd));
        if (mb_is_err(err)) {
            *out_err = err;
            return true;
        }
        nd.ifname[sizeof(nd.ifname) - 1U] = '\0';
        mb_iface_info_t info = {};
        if (!mb_net_get_iface_by_name(ns, nd.ifname, &info)) {
            *out_err = MB_ENXIO;
            return true;
        }
        nd.ndi.flags = ND6_IFF_PERFORMNUD | ND6_IFF_AUTO_LINKLOCAL;
        nd.ndi.linkmtu = info.mtu;
        nd.ndi.maxmtu = info.mtu;
        nd.ndi.chlim = 64;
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
        mb_iface_info_t *ifs =
            (mb_iface_info_t *)mb_kmalloc(MB_NET_MAX_IFACES * sizeof(*ifs),
                                          alignof(mb_iface_info_t));
        if (ifs == nullptr) {
            *out_err = MB_ENOMEM;
            return true;
        }
        size_t n = mb_net_list_ifaces(ns, ifs, MB_NET_MAX_IFACES);
        nd.ifindex = (n > 1U) ? ifs[1].index : 1U;
        mb_kfree(ifs, MB_NET_MAX_IFACES * sizeof(*ifs), alignof(mb_iface_info_t));
        *out_err = arch_copyout(&nd, arg_ua, sizeof(nd));
        return true;
    }
    case SIOCIFGCLONERS: {
        static const char *const cloners[] = { "epair", "bridge", "vlan", "lagg", "tun", "tap" };
        struct if_clonereq cr = {};
        mb_errno_t err = arch_copyin(arg_ua, &cr, sizeof(cr));
        if (mb_is_ok(err)) {
            cr.ifcr_total = (int)MB_ARRAY_LEN(cloners);
            if (cr.ifcr_count > 0 && cr.ifcr_buffer != nullptr) {
                int to_copy = cr.ifcr_count;
                if (to_copy > cr.ifcr_total) {
                    to_copy = cr.ifcr_total;
                }
                for (int i = 0; i < to_copy && mb_is_ok(err); i++) {
                    char name[IFNAMSIZ] = {};
                    size_t nl = strlen(cloners[i]);
                    memcpy(name, cloners[i], nl + 1U);
                    err = arch_copyout(name,
                                       (uint64_t)(uintptr_t)cr.ifcr_buffer +
                                           (uint64_t)i * (uint64_t)IFNAMSIZ,
                                       IFNAMSIZ);
                }
            }
            if (mb_is_ok(err)) {
                err = arch_copyout(&cr, arg_ua, sizeof(cr));
            }
        }
        *out_err = err;
        return true;
    }
    case SIOCIFCREATE:
    case SIOCIFCREATE2: {
        if (curp != nullptr) {
            mb_cred_t *cr = mb_proc_get_cred(curp);
            mb_auth_token_t tok = {};
            mb_errno_t aerr = mb_authorize(MB_PRIV_NET_ADMIN, cr, 0U, &tok);
            mb_cred_release(cr);
            if (mb_is_err(aerr)) {
                *out_err = aerr;
                return true;
            }
        }
        struct ifreq ifr = {};
        mb_errno_t err = arch_copyin(arg_ua, &ifr, sizeof(ifr));
        if (mb_is_err(err)) {
            *out_err = err;
            return true;
        }
        ifr.ifr_name[sizeof(ifr.ifr_name) - 1U] = '\0';
        char out_name[IFNAMSIZ] = {};
        err = mb_netstack_create_cloned_iface(ns, ifr.ifr_name, out_name, sizeof(out_name));
        if (mb_is_ok(err)) {
            if (cmd == SIOCIFCREATE2 && ifr.ifr_data != nullptr &&
                strncmp(out_name, "vlan", 4U) == 0) {
                struct vlanreq vlr = {};
                if (mb_is_ok(arch_copyin((uint64_t)(uintptr_t)ifr.ifr_data, &vlr, sizeof(vlr))) &&
                    vlr.vlr_parent[0] != '\0' && vlr.vlr_tag != 0U) {
                    vlr.vlr_parent[sizeof(vlr.vlr_parent) - 1U] = '\0';
                    err = mb_net_vlan_set(ns, out_name, vlr.vlr_parent, vlr.vlr_tag,
                                          vlr.vlr_proto);
                }
            }
            if (mb_is_ok(err)) {
                memcpy(ifr.ifr_name, out_name, sizeof(ifr.ifr_name));
                err = arch_copyout(&ifr, arg_ua, sizeof(ifr));
            }
        }
        *out_err = err;
        return true;
    }
    case SIOCGIFGROUP: {
        struct ifgroupreq ifgr = {};
        mb_errno_t err = arch_copyin(arg_ua, &ifgr, sizeof(ifgr));
        if (mb_is_ok(err)) {
            ifgr.ifgr_name[sizeof(ifgr.ifgr_name) - 1U] = '\0';
            mb_iface_info_t info = {};
            if (!mb_net_get_iface_by_name(ns, ifgr.ifgr_name, &info)) {
                err = MB_ENXIO;
            } else {
                ifgr.ifgr_len = 0U;
                err = arch_copyout(&ifgr, arg_ua, sizeof(ifgr));
            }
        }
        *out_err = err;
        return true;
    }
    case SIOCGIFGMEMB: {
        struct ifgroupreq ifgr = {};
        mb_errno_t err = arch_copyin(arg_ua, &ifgr, sizeof(ifgr));
        *out_err = mb_is_err(err) ? err : MB_ENOENT;
        return true;
    }
    case SIOCIFDESTROY: {
        if (curp != nullptr) {
            mb_cred_t *cr = mb_proc_get_cred(curp);
            mb_auth_token_t tok = {};
            mb_errno_t aerr = mb_authorize(MB_PRIV_NET_ADMIN, cr, 0U, &tok);
            mb_cred_release(cr);
            if (mb_is_err(aerr)) {
                *out_err = aerr;
                return true;
            }
        }
        struct ifreq ifr = {};
        mb_errno_t err = arch_copyin(arg_ua, &ifr, sizeof(ifr));
        if (mb_is_ok(err)) {
            ifr.ifr_name[sizeof(ifr.ifr_name) - 1U] = '\0';
            err = mb_netstack_destroy_iface(ns, ifr.ifr_name);
        }
        *out_err = err;
        return true;
    }
    case SIOCSIFVNET:
    case SIOCSIFRVNET: {
        if (curp == nullptr) {
            *out_err = MB_EPERM;
            return true;
        }
        mb_cred_t *cr = mb_proc_get_cred(curp);
        mb_auth_token_t tok = {};
        mb_errno_t aerr = mb_authorize(MB_PRIV_NET_ADMIN, cr, 0U, &tok);
        uint32_t viewer_jid = cr->jail_id;
        mb_cred_release(cr);
        if (mb_is_err(aerr)) {
            *out_err = aerr;
            return true;
        }
        struct ifreq ifr = {};
        mb_errno_t err = arch_copyin(arg_ua, &ifr, sizeof(ifr));
        if (mb_is_err(err)) {
            *out_err = err;
            return true;
        }
        ifr.ifr_name[sizeof(ifr.ifr_name) - 1U] = '\0';
        if (ifr.ifr_jid <= 0) {
            *out_err = MB_ENOENT;
            return true;
        }
        mb_netstack_t *other_ns = nullptr;
        err = mb_jail_get_vnet_by_jid(viewer_jid, (uint32_t)ifr.ifr_jid, &other_ns);
        if (mb_is_err(err) || other_ns == nullptr) {
            *out_err = mb_is_err(err) ? err : MB_ENOENT;
            return true;
        }
        if (cmd == SIOCSIFVNET) {
            err = mb_netstack_move_iface(ns, ifr.ifr_name, other_ns);
        } else {
            err = mb_netstack_move_iface(other_ns, ifr.ifr_name, ns);
        }
        mb_netstack_release(other_ns);
        if (mb_is_ok(err)) {
            err = arch_copyout(&ifr, arg_ua, sizeof(ifr));
        }
        *out_err = err;
        return true;
    }
    case SIOCSETVLAN:
    case SIOCGETVLAN: {
        struct ifreq ifr = {};
        mb_errno_t err = arch_copyin(arg_ua, &ifr, sizeof(ifr));
        if (mb_is_err(err) || ifr.ifr_data == nullptr) {
            *out_err = mb_is_err(err) ? err : MB_EINVAL;
            return true;
        }
        ifr.ifr_name[sizeof(ifr.ifr_name) - 1U] = '\0';
        struct vlanreq vlr = {};
        if (cmd == SIOCSETVLAN) {
            err = arch_copyin((uint64_t)(uintptr_t)ifr.ifr_data, &vlr, sizeof(vlr));
            if (mb_is_ok(err)) {
                vlr.vlr_parent[sizeof(vlr.vlr_parent) - 1U] = '\0';
                err = mb_net_vlan_set(ns, ifr.ifr_name, vlr.vlr_parent, vlr.vlr_tag,
                                      vlr.vlr_proto);
            }
        } else {
            uint16_t tag = 0U, proto = 0U;
            err = mb_net_vlan_get(ns, ifr.ifr_name, vlr.vlr_parent, sizeof(vlr.vlr_parent), &tag,
                                  &proto);
            if (mb_is_ok(err)) {
                vlr.vlr_tag = tag;
                vlr.vlr_proto = proto;
                err = arch_copyout(&vlr, (uint64_t)(uintptr_t)ifr.ifr_data, sizeof(vlr));
            }
        }
        *out_err = err;
        return true;
    }
    case SIOCSVLANPCP:
    case SIOCGVLANPCP: {
        struct ifreq ifr = {};
        mb_errno_t err = arch_copyin(arg_ua, &ifr, sizeof(ifr));
        if (mb_is_ok(err)) {
            ifr.ifr_name[sizeof(ifr.ifr_name) - 1U] = '\0';
            if (cmd == SIOCSVLANPCP) {
                err = mb_net_vlan_set_pcp(ns, ifr.ifr_name, (uint8_t)ifr.ifr_lan_pcp);
            } else {
                uint8_t pcp = 0U;
                err = mb_net_vlan_get_pcp(ns, ifr.ifr_name, &pcp);
                if (mb_is_ok(err)) {
                    ifr.ifr_lan_pcp = pcp;
                    err = arch_copyout(&ifr, arg_ua, sizeof(ifr));
                }
            }
        }
        *out_err = err;
        return true;
    }
    case SIOCSLAGG:
    case SIOCGLAGG: {
        struct lagg_reqall ra = {};
        mb_errno_t err = arch_copyin(arg_ua, &ra, sizeof(ra));
        if (mb_is_err(err)) {
            *out_err = err;
            return true;
        }
        ra.ra_ifname[sizeof(ra.ra_ifname) - 1U] = '\0';
        if (cmd == SIOCSLAGG) {
            err = mb_net_lagg_set_proto(ns, ra.ra_ifname, ra.ra_proto);
        } else {
            mb_lagg_port_info_t ports[8] = {};
            uint32_t proto = 0U;
            size_t count = 0U;
            err = mb_net_lagg_get_all(ns, ra.ra_ifname, &proto, ports, 8U, &count);
            if (mb_is_ok(err)) {
                ra.ra_proto = proto;
                ra.ra_ports = (int)count;
                size_t max_u = (ra.ra_port != nullptr) ? (ra.ra_size / sizeof(struct lagg_reqport))
                                                       : 0U;
                size_t to_copy = (count < max_u) ? count : max_u;
                for (size_t i = 0U; i < to_copy && mb_is_ok(err); i++) {
                    struct lagg_reqport rp = {};
                    memcpy(rp.rp_ifname, ra.ra_ifname, sizeof(rp.rp_ifname));
                    memcpy(rp.rp_portname, ports[i].portname, sizeof(rp.rp_portname));
                    rp.rp_prio = ports[i].prio;
                    rp.rp_flags = ports[i].flags;
                    err = arch_copyout(&rp,
                                       (uint64_t)(uintptr_t)ra.ra_port +
                                           i * sizeof(struct lagg_reqport),
                                       sizeof(rp));
                }
                if (mb_is_ok(err)) {
                    err = arch_copyout(&ra, arg_ua, sizeof(ra));
                }
            }
        }
        *out_err = err;
        return true;
    }
    case SIOCSLAGGPORT:
    case SIOCSLAGGDELPORT:
    case SIOCGLAGGPORT: {
        struct lagg_reqport rp = {};
        mb_errno_t err = arch_copyin(arg_ua, &rp, sizeof(rp));
        if (mb_is_err(err)) {
            *out_err = err;
            return true;
        }
        rp.rp_ifname[sizeof(rp.rp_ifname) - 1U] = '\0';
        rp.rp_portname[sizeof(rp.rp_portname) - 1U] = '\0';
        if (cmd == SIOCSLAGGPORT) {
            err = mb_net_lagg_add_port(ns, rp.rp_ifname, rp.rp_portname);
        } else if (cmd == SIOCSLAGGDELPORT) {
            err = mb_net_lagg_del_port(ns, rp.rp_ifname, rp.rp_portname);
        } else {
            mb_lagg_port_info_t info = {};
            const char *qport = (rp.rp_portname[0] != '\0') ? rp.rp_portname : rp.rp_ifname;
            err = mb_net_lagg_get_port(ns, qport, rp.rp_ifname, sizeof(rp.rp_ifname), &info);
            if (mb_is_ok(err)) {
                memcpy(rp.rp_portname, info.portname, sizeof(rp.rp_portname));
                rp.rp_prio = info.prio;
                rp.rp_flags = info.flags;
                err = arch_copyout(&rp, arg_ua, sizeof(rp));
            }
        }
        *out_err = err;
        return true;
    }
    case SIOCSLAGGHASH:
    case SIOCGLAGGFLAGS: {
        struct lagg_reqflags rf = {};
        mb_errno_t err = arch_copyin(arg_ua, &rf, sizeof(rf));
        if (mb_is_ok(err)) {
            rf.rf_ifname[sizeof(rf.rf_ifname) - 1U] = '\0';
            if (cmd == SIOCSLAGGHASH) {
                err = mb_net_lagg_set_hash(ns, rf.rf_ifname, rf.rf_flags);
            } else {
                uint32_t fl = 0U;
                err = mb_net_lagg_get_flags(ns, rf.rf_ifname, &fl);
                if (mb_is_ok(err)) {
                    rf.rf_flags = fl;
                    err = arch_copyout(&rf, arg_ua, sizeof(rf));
                }
            }
        }
        *out_err = err;
        return true;
    }
    case SIOCSLAGGOPTS:
    case SIOCGLAGGOPTS: {
        struct lagg_reqopts ro = {};
        mb_errno_t err = arch_copyin(arg_ua, &ro, sizeof(ro));
        if (mb_is_ok(err)) {
            ro.ro_ifname[sizeof(ro.ro_ifname) - 1U] = '\0';
            if (cmd == SIOCSLAGGOPTS) {
                err = mb_net_lagg_set_opts(ns, ro.ro_ifname, ro.ro_opts);
            } else {
                int opts = 0;
                uint32_t cnt = 0U, act = 0U;
                err = mb_net_lagg_get_opts(ns, ro.ro_ifname, &opts, &cnt, &act);
                if (mb_is_ok(err)) {
                    ro.ro_opts = opts;
                    ro.ro_count = cnt;
                    ro.ro_active = act;
                    ro.ro_bkt = 1U;
                    err = arch_copyout(&ro, arg_ua, sizeof(ro));
                }
            }
        }
        *out_err = err;
        return true;
    }
    case SIOCSDRVSPEC:
    case SIOCGDRVSPEC: {
        struct ifdrv ifd = {};
        mb_errno_t err = arch_copyin(arg_ua, &ifd, sizeof(ifd));
        if (mb_is_err(err)) {
            *out_err = err;
            return true;
        }
        ifd.ifd_name[sizeof(ifd.ifd_name) - 1U] = '\0';
        mb_iface_info_t binfo = {};
        if (!mb_net_get_iface_by_name(ns, ifd.ifd_name, &binfo) ||
            binfo.vif_type != MB_VIF_BRIDGE) {
            *out_err = MB_EINVAL;
            return true;
        }
        uint64_t data_ua = (uint64_t)(uintptr_t)ifd.ifd_data;
        switch (ifd.ifd_cmd) {
        case BRDGADD:
        case BRDGDEL: {
            struct ifbreq req = {};
            err = arch_copyin(data_ua, &req, sizeof(req));
            if (mb_is_ok(err)) {
                req.ifbr_ifsname[sizeof(req.ifbr_ifsname) - 1U] = '\0';
                err = (ifd.ifd_cmd == BRDGADD)
                          ? mb_net_bridge_addm(ns, ifd.ifd_name, req.ifbr_ifsname)
                          : mb_net_bridge_delm(ns, ifd.ifd_name, req.ifbr_ifsname);
            }
            break;
        }
        case BRDGGIFS: {
            struct ifbifconf conf = {};
            err = arch_copyin(data_ua, &conf, sizeof(conf));
            if (mb_is_ok(err)) {
                mb_bridge_member_info_t mems[16] = {};
                size_t cnt = 0U;
                err = mb_net_bridge_list_members(ns, ifd.ifd_name, mems, 16U, &cnt);
                if (mb_is_ok(err)) {
                    size_t needed = cnt * sizeof(struct ifbreq);
                    if (conf.ifbic_len == 0U || conf.ifbic_req == nullptr) {
                        conf.ifbic_len = (uint32_t)needed;
                    } else {
                        size_t max_u = conf.ifbic_len / sizeof(struct ifbreq);
                        size_t tc = (cnt < max_u) ? cnt : max_u;
                        for (size_t i = 0U; i < tc && mb_is_ok(err); i++) {
                            struct ifbreq brq = {};
                            memcpy(brq.ifbr_ifsname, mems[i].name, sizeof(brq.ifbr_ifsname));
                            brq.ifbr_ifsflags = mems[i].flags;
                            brq.ifbr_portno = mems[i].portno;
                            brq.ifbr_pvid = 1U;
                            err = arch_copyout(&brq,
                                               (uint64_t)(uintptr_t)conf.ifbic_req +
                                                   i * sizeof(struct ifbreq),
                                               sizeof(brq));
                        }
                        conf.ifbic_len = (uint32_t)(tc * sizeof(struct ifbreq));
                    }
                    if (mb_is_ok(err)) {
                        err = arch_copyout(&conf, data_ua, sizeof(conf));
                    }
                }
            }
            break;
        }
        case BRDGRTS: {
            struct ifbaconf conf = {};
            err = arch_copyin(data_ua, &conf, sizeof(conf));
            if (mb_is_ok(err)) {
                mb_bridge_fdb_info_t *fdbs = (mb_bridge_fdb_info_t *)mb_kmalloc(
                    64U * sizeof(mb_bridge_fdb_info_t), alignof(mb_bridge_fdb_info_t));
                if (fdbs == nullptr) {
                    err = MB_ENOMEM;
                } else {
                    size_t cnt = 0U;
                    err = mb_net_bridge_list_fdb(ns, ifd.ifd_name, fdbs, 64U, &cnt);
                    if (mb_is_ok(err)) {
                        size_t needed = cnt * sizeof(struct ifbareq);
                        if (conf.ifbac_len == 0U || conf.ifbac_req == nullptr) {
                            conf.ifbac_len = (uint32_t)needed;
                        } else {
                            size_t max_u = conf.ifbac_len / sizeof(struct ifbareq);
                            size_t tc = (cnt < max_u) ? cnt : max_u;
                            for (size_t i = 0U; i < tc && mb_is_ok(err); i++) {
                                struct ifbareq ba = {};
                                memcpy(ba.ifba_ifsname, fdbs[i].ifname, sizeof(ba.ifba_ifsname));
                                memcpy(ba.ifba_dst, fdbs[i].mac, 6U);
                                ba.ifba_expire = (unsigned long)fdbs[i].expire_sec;
                                ba.ifba_flags = fdbs[i].is_static ? IFBAF_STATIC : IFBAF_DYNAMIC;
                                ba.ifba_vlan = 1U;
                                err = arch_copyout(&ba,
                                                   (uint64_t)(uintptr_t)conf.ifbac_req +
                                                       i * sizeof(struct ifbareq),
                                                   sizeof(ba));
                            }
                            conf.ifbac_len = (uint32_t)(tc * sizeof(struct ifbareq));
                        }
                        if (mb_is_ok(err)) {
                            err = arch_copyout(&conf, data_ua, sizeof(conf));
                        }
                    }
                    mb_kfree(fdbs, 64U * sizeof(mb_bridge_fdb_info_t),
                             alignof(mb_bridge_fdb_info_t));
                }
            }
            break;
        }
        case BRDGFLUSH: {
            struct ifbreq req = {};
            err = arch_copyin(data_ua, &req, sizeof(req));
            if (mb_is_ok(err)) {
                err = mb_net_bridge_flush(ns, ifd.ifd_name, req.ifbr_ifsflags == IFBF_FLUSHALL);
            }
            break;
        }
        case BRDGSADDR:
        case BRDGDADDR: {
            struct ifbareq ba = {};
            err = arch_copyin(data_ua, &ba, sizeof(ba));
            if (mb_is_ok(err)) {
                ba.ifba_ifsname[sizeof(ba.ifba_ifsname) - 1U] = '\0';
                err = (ifd.ifd_cmd == BRDGSADDR)
                          ? mb_net_bridge_set_addr(ns, ifd.ifd_name, ba.ifba_ifsname, ba.ifba_dst)
                          : mb_net_bridge_del_addr(ns, ifd.ifd_name, ba.ifba_dst);
            }
            break;
        }
        case BRDGGCACHE:
        case BRDGGTO:
        case BRDGGFLAGS:
        case BRDGGDEFPVID: {
            uint32_t csz = 0U, cto = 0U, fl = 0U;
            uint16_t dpvid = 1U;
            err = mb_net_bridge_get_params(ns, ifd.ifd_name, &csz, &cto, &fl, &dpvid);
            if (mb_is_ok(err)) {
                struct ifbrparam bp = {};
                if (ifd.ifd_cmd == BRDGGCACHE) {
                    bp.ifbrp_csize = csz;
                } else if (ifd.ifd_cmd == BRDGGTO) {
                    bp.ifbrp_ctime = cto;
                } else if (ifd.ifd_cmd == BRDGGFLAGS) {
                    bp.ifbrp_flags = fl;
                } else {
                    bp.ifbrp_defpvid = dpvid;
                }
                err = arch_copyout(&bp, data_ua, sizeof(bp));
            }
            break;
        }
        case BRDGSCACHE:
        case BRDGSTO:
        case BRDGSFLAGS:
        case BRDGSDEFPVID: {
            struct ifbrparam bp = {};
            err = arch_copyin(data_ua, &bp, sizeof(bp));
            if (mb_is_ok(err)) {
                err = mb_net_bridge_set_params(
                    ns, ifd.ifd_name, bp.ifbrp_csize, ifd.ifd_cmd == BRDGSCACHE, bp.ifbrp_ctime,
                    ifd.ifd_cmd == BRDGSTO, bp.ifbrp_flags, ifd.ifd_cmd == BRDGSFLAGS,
                    bp.ifbrp_defpvid, ifd.ifd_cmd == BRDGSDEFPVID);
            }
            break;
        }
        case BRDGPARAM: {
            struct ifbropreq op = {};
            op.ifbop_maxage = 20U;
            op.ifbop_hellotime = 2U;
            op.ifbop_fwddelay = 15U;
            op.ifbop_priority = 32768U;
            op.ifbop_protocol = 2U;
            err = arch_copyout(&op, data_ua, sizeof(op));
            break;
        }
        case BRDGGIFVLANSET: {
            if (ifd.ifd_len >= sizeof(struct ifbif_vlan_req)) {
                struct ifbif_vlan_req *vr = (struct ifbif_vlan_req *)mb_kmalloc(
                    sizeof(struct ifbif_vlan_req), alignof(struct ifbif_vlan_req));
                if (vr == nullptr) {
                    err = MB_ENOMEM;
                } else {
                    memset(vr, 0, sizeof(*vr));
                    err = arch_copyin(data_ua, vr, sizeof(*vr));
                    if (mb_is_ok(err)) {
                        err = arch_copyout(vr, data_ua, sizeof(*vr));
                    }
                    mb_kfree(vr, sizeof(struct ifbif_vlan_req), alignof(struct ifbif_vlan_req));
                }
            }
            break;
        }
        case BRDGSIFFLGS:
            err = MB_OK;
            break;
        default:
            err = MB_EOPNOTSUPP;
            break;
        }
        *out_err = err;
        return true;
    }
    default:
        *out_err = MB_ENOTTY;
        return true;
    }
}

static size_t pf_nv_put_pair(uint8_t *MB_NONNULL dst, size_t off, uint8_t type,
                             const char *MB_NONNULL name, const void *MB_NONNULL val,
                             size_t vlen) {
    uint16_t nsz = (uint16_t)(strlen(name) + 1U);
    uint64_t dsz = (uint64_t)vlen;
    uint64_t nitems = 0ULL;
    dst[off] = type;
    memcpy(dst + off + 1U, &nsz, 2U);
    memcpy(dst + off + 3U, &dsz, 8U);
    memcpy(dst + off + 11U, &nitems, 8U);
    off += 19U;
    memcpy(dst + off, name, nsz);
    off += nsz;
    memcpy(dst + off, val, vlen);
    off += vlen;
    return off;
}

bool mb_sys_pf_ioctl(mb_file_t *MB_NONNULL f, uint64_t cmd, uint64_t arg_ua,
                     mb_errno_t *MB_NONNULL out_err) {
    if (f->kind != MB_FILE_PF || f->pf_ns == nullptr) {
        return false;
    }
    uint8_t grp = (uint8_t)((cmd >> 8) & 0xFFU);
    uint8_t nr = (uint8_t)(cmd & 0xFFU);
    if (grp == (uint8_t)'D' && nr == 63U /* DIOCRGETTABLES (struct pfioc_table) */) {
        typedef struct {
            char pfrt_anchor[1024];
            char pfrt_name[32];
            uint32_t pfrt_flags;
            uint8_t pfrt_fback;
            uint8_t pad[3];
        } pfr_tbl_wire_t;
        typedef struct {
            pfr_tbl_wire_t pfrio_table;
            void *MB_NULLABLE pfrio_buffer;
            int pfrio_esize;
            int pfrio_size;
            int pfrio_size2;
            int pfrio_nadd;
            int pfrio_ndel;
            int pfrio_nchange;
            int pfrio_flags;
            uint32_t pfrio_ticket;
        } pfioc_tbl_wire_t;

        pfioc_tbl_wire_t *pio =
            (pfioc_tbl_wire_t *)mb_kmalloc(sizeof(pfioc_tbl_wire_t), alignof(pfioc_tbl_wire_t));
        pfr_tbl_wire_t *elem =
            (pfr_tbl_wire_t *)mb_kmalloc(sizeof(pfr_tbl_wire_t), alignof(pfr_tbl_wire_t));
        mb_pf_table_info_t *tbls =
            (mb_pf_table_info_t *)mb_kmalloc(16U * sizeof(mb_pf_table_info_t),
                                             alignof(mb_pf_table_info_t));
        if (pio == nullptr || elem == nullptr || tbls == nullptr) {
            if (pio != nullptr) {
                mb_kfree(pio, sizeof(pfioc_tbl_wire_t), alignof(pfioc_tbl_wire_t));
            }
            if (elem != nullptr) {
                mb_kfree(elem, sizeof(pfr_tbl_wire_t), alignof(pfr_tbl_wire_t));
            }
            if (tbls != nullptr) {
                mb_kfree(tbls, 16U * sizeof(mb_pf_table_info_t), alignof(mb_pf_table_info_t));
            }
            *out_err = MB_ENOMEM;
            return true;
        }
        mb_errno_t err = arch_copyin(arg_ua, pio, sizeof(*pio));
        if (mb_is_ok(err)) {
            size_t nt = mb_pf_list_tables(f->pf_ns, tbls, 16U);
            int esz = (pio->pfrio_esize > 0) ? pio->pfrio_esize : (int)sizeof(*elem);
            for (size_t i = 0U; i < nt && mb_is_ok(err); i++) {
                if ((int)i < pio->pfrio_size && pio->pfrio_buffer != nullptr) {
                    memset(elem, 0, sizeof(*elem));
                    memcpy(elem->pfrt_anchor, tbls[i].anchor, sizeof(tbls[i].anchor));
                    memcpy(elem->pfrt_name, tbls[i].name, sizeof(tbls[i].name));
                    elem->pfrt_flags = tbls[i].flags;
                    size_t cp = ((size_t)esz < sizeof(*elem)) ? (size_t)esz : sizeof(*elem);
                    err = arch_copyout(elem,
                                       (uint64_t)(uintptr_t)pio->pfrio_buffer +
                                           (uint64_t)i * (uint64_t)esz,
                                       cp);
                }
            }
            if (mb_is_ok(err)) {
                pio->pfrio_size = (int)nt;
                err = arch_copyout(pio, arg_ua, sizeof(*pio));
            }
        }
        mb_kfree(tbls, 16U * sizeof(mb_pf_table_info_t), alignof(mb_pf_table_info_t));
        mb_kfree(elem, sizeof(pfr_tbl_wire_t), alignof(pfr_tbl_wire_t));
        mb_kfree(pio, sizeof(pfioc_tbl_wire_t), alignof(pfioc_tbl_wire_t));
        *out_err = err;
        return true;
    }
    if (grp == (uint8_t)'D' && nr == 87U /* DIOCIGETIFACES (struct pfioc_iface) */) {
        struct {
            char pfiio_name[IFNAMSIZ];
            void *MB_NULLABLE pfiio_buffer;
            int pfiio_esize;
            int pfiio_size;
            int pfiio_nzero;
            int pfiio_flags;
        } pif = {};
        mb_errno_t err = arch_copyin(arg_ua, &pif, sizeof(pif));
        if (mb_is_err(err)) {
            *out_err = err;
            return true;
        }
        pif.pfiio_name[IFNAMSIZ - 1U] = '\0';
        if (pif.pfiio_esize < (int)IFNAMSIZ || pif.pfiio_esize > 4096) {
            *out_err = MB_EINVAL;
            return true;
        }
        mb_iface_info_t *ifs = (mb_iface_info_t *)mb_kmalloc(
            MB_NET_MAX_IFACES * sizeof(*ifs), alignof(mb_iface_info_t));
        uint8_t *ebuf = (uint8_t *)mb_kmalloc((size_t)pif.pfiio_esize, 16U);
        if (ifs == nullptr || ebuf == nullptr) {
            if (ifs != nullptr) {
                mb_kfree(ifs, MB_NET_MAX_IFACES * sizeof(*ifs), alignof(mb_iface_info_t));
            }
            if (ebuf != nullptr) {
                mb_kfree(ebuf, (size_t)pif.pfiio_esize, 16U);
            }
            *out_err = MB_ENOMEM;
            return true;
        }
        size_t n = mb_net_list_ifaces(f->pf_ns, ifs, MB_NET_MAX_IFACES);
        int matched = 0;
        for (size_t i = 0U; i < n && mb_is_ok(err); i++) {
            if (pif.pfiio_name[0] != '\0' && strcmp(pif.pfiio_name, ifs[i].name) != 0) {
                continue;
            }
            if (matched < pif.pfiio_size && pif.pfiio_buffer != nullptr) {
                memset(ebuf, 0, (size_t)pif.pfiio_esize);
                memcpy(ebuf, ifs[i].name, IFNAMSIZ);
                err = arch_copyout(ebuf,
                                   (uint64_t)(uintptr_t)pif.pfiio_buffer +
                                       (uint64_t)matched * (uint64_t)pif.pfiio_esize,
                                   (size_t)pif.pfiio_esize);
            }
            matched++;
        }
        mb_kfree(ebuf, (size_t)pif.pfiio_esize, 16U);
        mb_kfree(ifs, MB_NET_MAX_IFACES * sizeof(*ifs), alignof(mb_iface_info_t));
        if (mb_is_ok(err)) {
            pif.pfiio_size = matched;
            err = arch_copyout(&pif, arg_ua, sizeof(pif));
        }
        *out_err = err;
        return true;
    }
    if (grp == (uint8_t)'D' && nr == 94U /* DIOCGETSYNCOOKIES (struct pfioc_nv) */) {
        struct {
            void *MB_NULLABLE data;
            size_t len;
            size_t size;
        } pnv = {};
        mb_errno_t cerr = arch_copyin(arg_ua, &pnv, sizeof(pnv));
        if (mb_is_err(cerr)) {
            *out_err = cerr;
            return true;
        }
        uint8_t nvbuf[256] = {};
        size_t off = 19U;
        uint8_t b0 = 0U;
        uint64_t z64 = 0ULL;
        off = pf_nv_put_pair(nvbuf, off, 2U /* NV_TYPE_BOOL */, "enabled", &b0, 1U);
        off = pf_nv_put_pair(nvbuf, off, 2U /* NV_TYPE_BOOL */, "adaptive", &b0, 1U);
        off = pf_nv_put_pair(nvbuf, off, 3U /* NV_TYPE_NUMBER */, "highwater", &z64, 8U);
        off = pf_nv_put_pair(nvbuf, off, 3U /* NV_TYPE_NUMBER */, "lowwater", &z64, 8U);
        off = pf_nv_put_pair(nvbuf, off, 3U /* NV_TYPE_NUMBER */, "halfopen_states", &z64, 8U);
        uint64_t payload_sz = (uint64_t)(off - 19U);
        uint64_t ndesc = 0ULL;
        nvbuf[0] = 0x6cU; /* NVLIST_HEADER_MAGIC */
        nvbuf[1] = 0x00U; /* NVLIST_HEADER_VERSION */
        nvbuf[2] = 0x00U; /* little-endian */
        memcpy(nvbuf + 3U, &ndesc, 8U);
        memcpy(nvbuf + 11U, &payload_sz, 8U);
        if (pnv.size < off) {
            pnv.size = off;
            (void)arch_copyout(&pnv, arg_ua, sizeof(pnv));
            *out_err = MB_ENOSPC;
            return true;
        }
        mb_errno_t err = MB_OK;
        if (pnv.data != nullptr) {
            err = arch_copyout(nvbuf, (uint64_t)(uintptr_t)pnv.data, off);
        }
        if (mb_is_ok(err)) {
            pnv.len = off;
            err = arch_copyout(&pnv, arg_ua, sizeof(pnv));
        }
        *out_err = err;
        return true;
    }

    size_t ulen = (size_t)((cmd >> 16) & 0x1FFFU);
    bool dir_in = (cmd & 0x80000000ULL) != 0ULL;
    bool dir_out = (cmd & 0x40000000ULL) != 0ULL;
    if (ulen > 4096U) {
        *out_err = MB_EINVAL;
        return true;
    }
    uint8_t kbuf_stack[256] = {};
    uint8_t *kbuf = kbuf_stack;
    if (ulen > sizeof(kbuf_stack)) {
        kbuf = (uint8_t *)mb_kmalloc(ulen, 16U);
        if (kbuf == nullptr) {
            *out_err = MB_ENOMEM;
            return true;
        }
        memset(kbuf, 0, ulen);
    }
    mb_errno_t err = MB_OK;
    if (dir_in && ulen > 0U && arg_ua != 0ULL) {
        err = arch_copyin(arg_ua, kbuf, ulen);
    }
    if (mb_is_ok(err)) {
        err = mb_pf_dev_ioctl(f->pf_ns, cmd, (ulen > 0U) ? kbuf : nullptr, ulen);
    }
    if (mb_is_ok(err) && dir_out && ulen > 0U && arg_ua != 0ULL) {
        err = arch_copyout(kbuf, arg_ua, ulen);
    }
    if (kbuf != kbuf_stack) {
        mb_kfree(kbuf, ulen, 16U);
    }
    *out_err = err;
    return true;
}

bool mb_sys_tuntap_ioctl(mb_file_t *MB_NONNULL f, uint64_t cmd, uint64_t arg_ua,
                         mb_errno_t *MB_NONNULL out_err) {
    if (f->kind != MB_FILE_TUNTAP || f->tuntap == nullptr) {
        return false;
    }
    mb_tuntap_dev_t *tt = f->tuntap;
    switch (cmd) {
    case FIONBIO: {
        int val = 0;
        mb_errno_t err = arch_copyin(arg_ua, &val, sizeof(val));
        if (mb_is_ok(err)) {
            if (val != 0) {
                f->open_flags |= MB_O_NONBLOCK;
            } else {
                f->open_flags &= ~MB_O_NONBLOCK;
            }
        }
        *out_err = err;
        return true;
    }
    case FIONREAD: {
        int avail = (int)mb_tuntap_bytes_available(tt);
        *out_err = arch_copyout(&avail, arg_ua, sizeof(avail));
        return true;
    }
    case TUNSIFHEAD: {
        int val = 0;
        mb_errno_t err = arch_copyin(arg_ua, &val, sizeof(val));
        if (mb_is_ok(err)) {
            mb_tuntap_set_ifhead(tt, val != 0);
        }
        *out_err = err;
        return true;
    }
    case TUNGIFHEAD: {
        int val = mb_tuntap_get_ifhead(tt) ? 1 : 0;
        *out_err = arch_copyout(&val, arg_ua, sizeof(val));
        return true;
    }
    case TUNGIFNAME: {
        struct ifreq ifr = {};
        mb_tuntap_get_ifname(tt, ifr.ifr_name, sizeof(ifr.ifr_name));
        *out_err = arch_copyout(&ifr, arg_ua, sizeof(ifr));
        return true;
    }
    case TUNSDEBUG: {
        int val = 0;
        mb_errno_t err = arch_copyin(arg_ua, &val, sizeof(val));
        if (mb_is_ok(err)) {
            mb_tuntap_set_debug(tt, val);
        }
        *out_err = err;
        return true;
    }
    case TUNGDEBUG: {
        int val = mb_tuntap_get_debug(tt);
        *out_err = arch_copyout(&val, arg_ua, sizeof(val));
        return true;
    }
    case TUNGIFINFO: {
        struct tuninfo ti = {};
        uint32_t mtu = 1500U;
        uint8_t type = 6U;
        mb_tuntap_get_info(tt, &mtu, &type);
        ti.mtu = (unsigned short)mtu;
        ti.type = type;
        ti.baudrate = 10000000;
        *out_err = arch_copyout(&ti, arg_ua, sizeof(ti));
        return true;
    }
    case TUNSIFINFO:
    case TUNSIFMODE:
    case TUNSLMODE:
    case TUNSIFPID:
    case TUNSTRANSIENT:
        *out_err = MB_OK;
        return true;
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

        mb_cred_t *cr = mb_proc_get_cred(p);
        if (base_type == SOCK_RAW && (domain == AF_INET || domain == AF_INET6) &&
            !mb_jail_allow_raw_sockets(cr->jail_id)) {
            mb_cred_release(cr);
            *out_err = MB_EPERM;
            return true;
        }
        mb_netstack_t *ns = mb_jail_proc_netstack(cr);
        mb_cred_release(cr);

        mb_socket_t *so = nullptr;
        mb_errno_t err = mb_sock_create_in(ns, domain, base_type, protocol, &so);
        mb_netstack_release(ns);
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
            mb_cred_t *jcr = mb_proc_get_cred(p);
            if (addr.family == AF_INET) {
                err = mb_jail_check_ip4(jcr->jail_id, addr.addr4, true, &addr.addr4);
            } else if (addr.family == AF_INET6) {
                err = mb_jail_check_ip6(jcr->jail_id, addr.addr6, true, addr.addr6);
            }
            if (mb_is_ok(err) && (addr.family == AF_INET || addr.family == AF_INET6) &&
                addr.port > 0U) {
                err = mb_mac_check_port_bind(jcr, mb_sock_type(f->socket) == MB_SOCK_STREAM,
                                             addr.port);
            }
            mb_cred_release(jcr);
        }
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
            mb_cred_t *jcr = mb_proc_get_cred(p);
            if (addr.family == AF_INET) {
                err = mb_jail_check_ip4(jcr->jail_id, addr.addr4, false, &addr.addr4);
            } else if (addr.family == AF_INET6) {
                err = mb_jail_check_ip6(jcr->jail_id, addr.addr6, false, addr.addr6);
            }
            mb_cred_release(jcr);
        }
        if (mb_is_ok(err)) {
            mb_sock_creds_t cr = proc_sock_creds(p);
            bool nb = (f->open_flags & MB_O_NONBLOCK) != 0U;
            err = mb_sock_connect(f->socket, &addr, &cr, nb, ctx);
        }
        mb_file_release(f);
        *out_err = err;
        ret->r0 = 0ULL;
        return true;
    }

    case SYS_shutdown: {
        mb_file_t *f = nullptr;
        mb_errno_t err = mb_fd_lookup(p->fds, (int)args[0], MB_CAP_SHUTDOWN, &f);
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
        mb_cap_rights_t req = (num == SYS_getsockname) ? MB_CAP_GETSOCKNAME : MB_CAP_GETPEERNAME;
        mb_errno_t err = mb_fd_lookup(p->fds, (int)args[0], req, &f);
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
            if (mb_is_ok(err)) {
                mb_cred_t *jcr = mb_proc_get_cred(p);
                if (dst.family == AF_INET) {
                    err = mb_jail_check_ip4(jcr->jail_id, dst.addr4, false, &dst.addr4);
                } else if (dst.family == AF_INET6) {
                    err = mb_jail_check_ip6(jcr->jail_id, dst.addr6, false, dst.addr6);
                }
                mb_cred_release(jcr);
            }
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
            if (mb_is_ok(err)) {
                mb_cred_t *jcr = mb_proc_get_cred(p);
                if (dst.family == AF_INET) {
                    err = mb_jail_check_ip4(jcr->jail_id, dst.addr4, false, &dst.addr4);
                } else if (dst.family == AF_INET6) {
                    err = mb_jail_check_ip6(jcr->jail_id, dst.addr6, false, dst.addr6);
                }
                mb_cred_release(jcr);
            }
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

        /* Copy out peer source address if requested. */
        if (mb_is_ok(err) && msg.msg_name != nullptr && msg.msg_namelen > 0U && src.family != 0U) {
            uint8_t raw[128] = {};
            socklen_t total = encode_sockaddr_raw(&src, raw);
            socklen_t ncopy = (msg.msg_namelen < total) ? msg.msg_namelen : total;
            if (ncopy > 0U) {
                (void)arch_copyout(raw, (uint64_t)(uintptr_t)msg.msg_name, ncopy);
            }
            msg.msg_namelen = total;
        }

        /* Emit ancillary control messages (SCM_RIGHTS / IPV6_HOPLIMIT / IPV6_PKTINFO). */
        uint8_t cbuf[256] = {};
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
            size_t space = cmsg_align_up(need);
            if (installed > 0U && cused + space <= sizeof(cbuf) &&
                cused + need <= msg.msg_controllen) {
                struct cmsghdr chdr = {
                    .cmsg_len = (socklen_t)need,
                    .cmsg_level = SOL_SOCKET,
                    .cmsg_type = SCM_RIGHTS,
                };
                memcpy(cbuf + cused, &chdr, sizeof(chdr));
                memcpy(cbuf + cused + hdr_al, new_fds, installed * sizeof(int));
                cused += space;
            }
        }
        for (size_t i = 0U; i < nrights; i++) {
            if (got_rights[i] != nullptr) {
                mb_file_release(got_rights[i]);
            }
        }

        if (mb_is_ok(err) && mb_sock_domain(f->socket) == MB_AF_INET6 &&
            msg.msg_control != nullptr && msg.msg_controllen > 0U) {
            mb_sock_opts_t sopts = {};
            mb_sock_get_opts(f->socket, &sopts);
            size_t hdr_al = cmsg_align_up(sizeof(struct cmsghdr));
            if (sopts.recvhoplimit) {
                size_t need = hdr_al + sizeof(int);
                size_t space = cmsg_align_up(need);
                if (cused + space <= sizeof(cbuf) && cused + space <= msg.msg_controllen) {
                    struct cmsghdr chdr = {
                        .cmsg_len = (socklen_t)need,
                        .cmsg_level = IPPROTO_IPV6,
                        .cmsg_type = IPV6_HOPLIMIT,
                    };
                    int hoplim = 64;
                    memcpy(cbuf + cused, &chdr, sizeof(chdr));
                    memcpy(cbuf + cused + hdr_al, &hoplim, sizeof(hoplim));
                    cused += space;
                }
            }
            if (sopts.recvpktinfo) {
                size_t need = hdr_al + sizeof(struct in6_pktinfo);
                size_t space = cmsg_align_up(need);
                if (cused + space <= sizeof(cbuf) && cused + space <= msg.msg_controllen) {
                    struct cmsghdr chdr = {
                        .cmsg_len = (socklen_t)need,
                        .cmsg_level = IPPROTO_IPV6,
                        .cmsg_type = IPV6_PKTINFO,
                    };
                    struct in6_pktinfo pi = {};
                    mb_route6_entry_t rt6 = {};
                    uint8_t dst6[16] = {};
                    if (mb_net_route6_lookup(mb_netstack_default(), src.addr6, &rt6, dst6)) {
                        memcpy(&pi.ipi6_addr, dst6, 16U);
                        pi.ipi6_ifindex = rt6.ifindex;
                    } else {
                        pi.ipi6_ifindex = 2U;
                    }
                    memcpy(cbuf + cused, &chdr, sizeof(chdr));
                    memcpy(cbuf + cused + hdr_al, &pi, sizeof(pi));
                    cused += space;
                }
            }
        }

        if (mb_is_ok(err) && cused > 0U && msg.msg_control != nullptr) {
            (void)arch_copyout(cbuf, (uint64_t)(uintptr_t)msg.msg_control, cused);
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
        mb_errno_t err = mb_fd_lookup(p->fds, (int)args[0], MB_CAP_SETSOCKOPT, &f);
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
        size_t optlen = (size_t)args[4];
        int val = 0;
        if (args[3] != 0ULL && optlen >= sizeof(int)) {
            (void)arch_copyin(args[3], &val, sizeof(val));
        }
        mb_sock_opts_t sopts = {};
        mb_sock_get_opts(f->socket, &sopts);
        mb_errno_t serr = MB_OK;

        if (level == SOL_SOCKET) {
            if (opt == SO_RCVBUF) {
                mb_sock_set_bufsizes(f->socket, (uint32_t)val, 0U);
            } else if (opt == SO_SNDBUF) {
                mb_sock_set_bufsizes(f->socket, 0U, (uint32_t)val);
            } else if (opt == SO_REUSEADDR) {
                sopts.reuseaddr = (val != 0);
                serr = mb_sock_set_opts(f->socket, &sopts);
            } else if (opt == SO_REUSEPORT) {
                sopts.reuseport = (val != 0);
                serr = mb_sock_set_opts(f->socket, &sopts);
            } else if (opt == SO_BROADCAST) {
                sopts.broadcast = (val != 0);
                serr = mb_sock_set_opts(f->socket, &sopts);
            } else if (opt == SO_KEEPALIVE) {
                sopts.keepalive = (val != 0);
                serr = mb_sock_set_opts(f->socket, &sopts);
            } else if ((opt == SO_RCVTIMEO || opt == SO_SNDTIMEO) && args[3] != 0ULL &&
                       optlen >= sizeof(struct timeval)) {
                struct timeval tv = {};
                if (mb_is_ok(arch_copyin(args[3], &tv, sizeof(tv)))) {
                    uint64_t ms = (tv.tv_sec > 0 ? (uint64_t)tv.tv_sec * 1000ULL : 0ULL) +
                                  (tv.tv_usec > 0 ? (uint64_t)(tv.tv_usec + 999) / 1000ULL : 0ULL);
                    if (opt == SO_RCVTIMEO) {
                        sopts.rcvtimeo_ms = ms;
                    } else {
                        sopts.sndtimeo_ms = ms;
                    }
                    serr = mb_sock_set_opts(f->socket, &sopts);
                }
            }
        } else if (level == 0 /* SOL_LOCAL / IPPROTO_IP */) {
            if (mb_sock_domain(f->socket) == MB_AF_UNIX &&
                (opt == LOCAL_CREDS || opt == LOCAL_CREDS_PERSISTENT)) {
                mb_sock_set_want_creds(f->socket, val != 0);
            } else if (opt == IP_TTL && val > 0 && val <= 255) {
                sopts.ttl = (uint8_t)val;
                serr = mb_sock_set_opts(f->socket, &sopts);
            } else if (opt == IP_HDRINCL) {
                sopts.hdrincl = (val != 0);
                serr = mb_sock_set_opts(f->socket, &sopts);
            }
        } else if (level == IPPROTO_IPV6) {
            if (opt == IPV6_V6ONLY) {
                sopts.v6only = (val != 0);
                serr = mb_sock_set_opts(f->socket, &sopts);
            } else if (opt == IPV6_UNICAST_HOPS && val > 0 && val <= 255) {
                sopts.ttl = (uint8_t)val;
                serr = mb_sock_set_opts(f->socket, &sopts);
            } else if (opt == IPV6_RECVHOPLIMIT) {
                sopts.recvhoplimit = (val != 0);
                serr = mb_sock_set_opts(f->socket, &sopts);
            } else if (opt == IPV6_RECVPKTINFO) {
                sopts.recvpktinfo = (val != 0);
                serr = mb_sock_set_opts(f->socket, &sopts);
            }
        } else if (level == IPPROTO_TCP) {
            if (opt == TCP_NODELAY) {
                sopts.nodelay = (val != 0);
                serr = mb_sock_set_opts(f->socket, &sopts);
            } else if (opt == TCP_MAXSEG && val >= 216 && val <= 1460) {
                sopts.maxseg = (uint16_t)val;
                serr = mb_sock_set_opts(f->socket, &sopts);
            } else if (opt == TCP_CONGESTION && args[3] != 0ULL && optlen > 0U) {
                char alg[16] = {};
                size_t cl = (optlen < sizeof(alg) - 1U) ? optlen : (sizeof(alg) - 1U);
                if (mb_is_ok(arch_copyin(args[3], alg, cl))) {
                    alg[cl] = '\0';
                    memcpy(sopts.tcp_cc, alg, sizeof(sopts.tcp_cc));
                    serr = mb_sock_set_opts(f->socket, &sopts);
                } else {
                    serr = MB_EFAULT;
                }
            }
        }
        mb_file_release(f);
        *out_err = serr;
        ret->r0 = 0ULL;
        return true;
    }

    case SYS_getsockopt: {
        mb_file_t *f = nullptr;
        mb_errno_t err = mb_fd_lookup(p->fds, (int)args[0], MB_CAP_GETSOCKOPT, &f);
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
        } else if (mb_is_ok(err) && level == IPPROTO_TCP && opt == TCP_CONGESTION &&
                   args[3] != 0ULL) {
            mb_sock_opts_t sopts = {};
            mb_sock_get_opts(f->socket, &sopts);
            size_t sl = strnlen(sopts.tcp_cc, sizeof(sopts.tcp_cc) - 1U) + 1U;
            socklen_t sz = (olen < sl) ? olen : (socklen_t)sl;
            err = arch_copyout(sopts.tcp_cc, args[3], sz);
            if (mb_is_ok(err)) {
                err = arch_copyout(&sz, args[4], sizeof(sz));
            }
        } else if (mb_is_ok(err) && level == IPPROTO_TCP && opt == TCP_INFO && args[3] != 0ULL) {
            struct tcp_info ti = {};
            ti.tcpi_snd_mss = 1460U;
            ti.tcpi_rcv_mss = 1460U;
            ti.tcpi_options = TCPI_OPT_TIMESTAMPS | TCPI_OPT_SACK | TCPI_OPT_WSCALE;
            socklen_t sz = (olen < sizeof(ti)) ? olen : (socklen_t)sizeof(ti);
            err = arch_copyout(&ti, args[3], sz);
            if (mb_is_ok(err)) {
                err = arch_copyout(&sz, args[4], sizeof(sz));
            }
        } else if (mb_is_ok(err) && args[3] != 0ULL && olen >= sizeof(int)) {
            int val = 0;
            uint32_t rcv = 0U, snd = 0U;
            mb_sock_get_bufsizes(f->socket, &rcv, &snd);
            mb_sock_opts_t sopts = {};
            mb_sock_get_opts(f->socket, &sopts);
            if (level == SOL_SOCKET) {
                if (opt == SO_TYPE) {
                    val = mb_sock_type(f->socket);
                } else if (opt == SO_RCVBUF) {
                    val = (int)rcv;
                } else if (opt == SO_SNDBUF) {
                    val = (int)snd;
                } else if (opt == SO_ERROR) {
                    val = mb_sock_take_error(f->socket);
                } else if (opt == SO_REUSEADDR) {
                    val = sopts.reuseaddr ? 1 : 0;
                } else if (opt == SO_REUSEPORT) {
                    val = sopts.reuseport ? 1 : 0;
                } else if (opt == SO_BROADCAST) {
                    val = sopts.broadcast ? 1 : 0;
                } else if (opt == SO_KEEPALIVE) {
                    val = sopts.keepalive ? 1 : 0;
                } else if (opt == SO_ACCEPTCONN) {
                    val = mb_sock_is_listening(f->socket) ? 1 : 0;
                }
            } else if (level == IPPROTO_IP) {
                if (opt == IP_TTL) {
                    val = sopts.ttl;
                } else if (opt == IP_HDRINCL) {
                    val = sopts.hdrincl ? 1 : 0;
                }
            } else if (level == IPPROTO_IPV6) {
                if (opt == IPV6_V6ONLY) {
                    val = sopts.v6only ? 1 : 0;
                } else if (opt == IPV6_UNICAST_HOPS) {
                    val = sopts.ttl;
                }
            } else if (level == IPPROTO_TCP) {
                if (opt == TCP_NODELAY) {
                    val = sopts.nodelay ? 1 : 0;
                } else if (opt == TCP_MAXSEG) {
                    val = sopts.maxseg;
                }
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
