/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026, James R Kane */
/*
 * Layer 5 Socket Layer: full AF_UNIX (STREAM/DGRAM/SEQPACKET, SCM_RIGHTS with
 * mark-and-sweep cycle GC, SCM_CREDS/LOCAL_PEERCRED) plus minimal lo0 loopback,
 * AF_INET/AF_INET6 DGRAM, AF_ROUTE, and AF_NETLINK (docs/lld/sockets.md).
 * Zero raw-boundary lines.
 */

#ifndef MB_SERVICES_NET_H
#define MB_SERVICES_NET_H

#include <core/exec.h>
#include <mb/list.h>
#include <mb/sync.h>
#include <mb/types.h>
#include <services/vfs.h>

constexpr int MB_AF_UNIX = 1;
constexpr int MB_AF_INET = 2;
constexpr int MB_AF_ROUTE = 17;
constexpr int MB_AF_INET6 = 28;
constexpr int MB_AF_NETLINK = 38;

constexpr int MB_SOCK_STREAM = 1;
constexpr int MB_SOCK_DGRAM = 2;
constexpr int MB_SOCK_RAW = 3;
constexpr int MB_SOCK_SEQPACKET = 5;

constexpr int MB_SHUT_RD = 0;
constexpr int MB_SHUT_WR = 1;
constexpr int MB_SHUT_RDWR = 2;

constexpr uint32_t MB_MSG_PEEK = 0x0002U;
constexpr uint32_t MB_MSG_DONTWAIT = 0x0080U;
constexpr uint32_t MB_MSG_NOSIGNAL = 0x20000U;

constexpr size_t MB_SOCK_MAX_RIGHTS = 16U;

typedef struct mb_sockaddr {
    uint8_t family;
    uint16_t port; /* host byte order */
    uint32_t addr4; /* network byte order */
    uint8_t addr6[16];
    char unix_path[104];
} mb_sockaddr_t;

typedef struct mb_sock_creds {
    bool valid;
    int32_t pid;
    uint32_t uid;
    uint32_t euid;
    uint32_t gid;
    uint32_t egid;
} mb_sock_creds_t;

typedef struct mb_socket mb_socket_t;
typedef struct mb_netstack mb_netstack_t;

typedef struct mb_unix_pcb_info {
    uint64_t serial;
    uint64_t peer_serial;
    int sock_type;
    char path[104];
    size_t rcv_cc;
    size_t snd_cc;
} mb_unix_pcb_info_t;

typedef struct mb_inet_pcb_info {
    uint64_t serial;
    int domain; /* MB_AF_INET or MB_AF_INET6 */
    int proto;  /* 6=TCP, 17=UDP */
    uint32_t laddr4;
    uint32_t faddr4;
    uint8_t laddr6[16];
    uint8_t faddr6[16];
    uint16_t lport; /* host byte order */
    uint16_t fport; /* host byte order */
    uint8_t tcp_state;
    size_t rcv_cc;
    size_t snd_cc;
} mb_inet_pcb_info_t;

typedef struct mb_sock_opts {
    bool reuseaddr;
    bool reuseport;
    bool broadcast;
    bool keepalive;
    bool nodelay;
    bool v6only;
    bool hdrincl;
    bool recvhoplimit;
    bool recvpktinfo;
    uint8_t ttl;
    uint16_t maxseg;
    uint64_t rcvtimeo_ms;
    uint64_t sndtimeo_ms;
    char tcp_cc[16];
} mb_sock_opts_t;

typedef struct mb_lo0_info {
    char name[16];
    uint32_t index;
    uint32_t flags;
    uint32_t mtu;
    uint32_t addr4;      /* network byte order, default 127.0.0.1 */
    uint32_t mask4;      /* network byte order, default 255.0.0.0 */
    uint8_t addr6[16];   /* default ::1 */
    uint8_t lladdr6[16]; /* default fe80::1 */
} mb_lo0_info_t;

void mb_net_init(void);

[[nodiscard]] mb_errno_t mb_sock_create(int domain, int type, int protocol,
                                        mb_socket_t *MB_NULLABLE *MB_NONNULL out);
[[nodiscard]] mb_errno_t mb_sock_create_in(mb_netstack_t *MB_NONNULL ns, int domain, int type,
                                           int protocol,
                                           mb_socket_t *MB_NULLABLE *MB_NONNULL out);
mb_netstack_t *MB_NONNULL mb_sock_netstack(const mb_socket_t *MB_NONNULL so);
[[nodiscard]] mb_errno_t mb_sock_pair(int domain, int type, int protocol,
                                      mb_socket_t *MB_NULLABLE *MB_NONNULL out0,
                                      mb_socket_t *MB_NULLABLE *MB_NONNULL out1);
void mb_sock_retain(mb_socket_t *MB_NONNULL so);
void mb_sock_close(mb_socket_t *MB_NONNULL so);
void mb_sock_release(mb_socket_t *MB_NONNULL so);

int mb_sock_domain(const mb_socket_t *MB_NONNULL so);
int mb_sock_type(const mb_socket_t *MB_NONNULL so);
uint64_t mb_sock_serial(const mb_socket_t *MB_NONNULL so);

[[nodiscard]] mb_errno_t mb_sock_bind(mb_socket_t *MB_NONNULL so,
                                      const mb_sockaddr_t *MB_NONNULL addr);
[[nodiscard]] mb_errno_t mb_sock_listen(mb_socket_t *MB_NONNULL so, int backlog);
[[nodiscard]] mb_errno_t mb_sock_accept(mb_socket_t *MB_NONNULL so, bool nonblock,
                                        mb_socket_t *MB_NULLABLE *MB_NONNULL out_peer,
                                        mb_sockaddr_t *MB_NULLABLE out_addr,
                                        mb_sleepable_t *MB_NONNULL ctx) MB_REQUIRES(ctx);
[[nodiscard]] mb_errno_t mb_sock_connect(mb_socket_t *MB_NONNULL so,
                                         const mb_sockaddr_t *MB_NONNULL addr,
                                         const mb_sock_creds_t *MB_NONNULL creds, bool nonblock,
                                         mb_sleepable_t *MB_NONNULL ctx) MB_REQUIRES(ctx);
[[nodiscard]] mb_errno_t mb_sock_shutdown(mb_socket_t *MB_NONNULL so, int how);
[[nodiscard]] mb_errno_t mb_sock_getsockname(mb_socket_t *MB_NONNULL so,
                                             mb_sockaddr_t *MB_NONNULL out);
[[nodiscard]] mb_errno_t mb_sock_getpeername(mb_socket_t *MB_NONNULL so,
                                             mb_sockaddr_t *MB_NONNULL out);
[[nodiscard]] mb_errno_t mb_sock_get_peercred(mb_socket_t *MB_NONNULL so,
                                              mb_sock_creds_t *MB_NONNULL out);

[[nodiscard]] mb_errno_t mb_sock_send(mb_socket_t *MB_NONNULL so, const void *MB_NULLABLE data,
                                      size_t len, const mb_sockaddr_t *MB_NULLABLE dst,
                                      mb_file_t *MB_NULLABLE const *MB_NULLABLE rights,
                                      size_t nrights, const mb_sock_creds_t *MB_NONNULL creds,
                                      uint32_t flags, bool nonblock, size_t *MB_NONNULL out_sent,
                                      mb_sleepable_t *MB_NONNULL ctx) MB_REQUIRES(ctx);

[[nodiscard]] mb_errno_t mb_sock_recv(mb_socket_t *MB_NONNULL so, void *MB_NULLABLE buf, size_t len,
                                      mb_sockaddr_t *MB_NULLABLE out_src,
                                      mb_file_t *MB_NULLABLE *MB_NULLABLE out_rights,
                                      size_t max_rights, size_t *MB_NULLABLE out_nrights,
                                      mb_sock_creds_t *MB_NULLABLE out_creds, uint32_t flags,
                                      bool nonblock, size_t *MB_NONNULL out_got,
                                      mb_sleepable_t *MB_NONNULL ctx) MB_REQUIRES(ctx);

uint16_t mb_sock_poll(mb_socket_t *MB_NONNULL so, uint16_t events);
void mb_sock_set_want_creds(mb_socket_t *MB_NONNULL so, bool enable);
bool mb_sock_get_want_creds(mb_socket_t *MB_NONNULL so);
void mb_sock_set_bufsizes(mb_socket_t *MB_NONNULL so, uint32_t rcvbuf, uint32_t sndbuf);
void mb_sock_get_bufsizes(mb_socket_t *MB_NONNULL so, uint32_t *MB_NONNULL out_rcv,
                          uint32_t *MB_NONNULL out_snd);
size_t mb_sock_bytes_available(mb_socket_t *MB_NONNULL so);
int mb_sock_take_error(mb_socket_t *MB_NONNULL so);
void mb_sock_get_opts(mb_socket_t *MB_NONNULL so, mb_sock_opts_t *MB_NONNULL out);
[[nodiscard]] mb_errno_t mb_sock_set_opts(mb_socket_t *MB_NONNULL so,
                                          const mb_sock_opts_t *MB_NONNULL opts);
bool mb_sock_is_listening(mb_socket_t *MB_NONNULL so);

/* AF_UNIX SCM_RIGHTS cycle GC (called on socket close). */
void mb_unix_gc(void);

/* Projections for sockstat / netstat / sysctl / ifconfig. */
size_t mb_unix_list_pcbs(int sock_type, mb_unix_pcb_info_t *MB_NONNULL out, size_t max_out);
size_t mb_inet_list_pcbs(int proto, mb_inet_pcb_info_t *MB_NONNULL out, size_t max_out);
void mb_lo0_get_info(mb_lo0_info_t *MB_NONNULL out);
void mb_lo0_set_flags(uint32_t flags);
void mb_lo0_set_mtu(uint32_t mtu);
void mb_lo0_set_addr4(uint32_t addr4, uint32_t mask4);
void mb_lo0_set_addr6(const uint8_t addr6[MB_NONNULL static 16]);

#endif /* MB_SERVICES_NET_H */
