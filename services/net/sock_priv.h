/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026, James R Kane */
/*
 * Internal interface between services/net/socket.c (AF_UNIX & socket shell)
 * and services/net/transport.c (TCP/UDP/RAW over mb_netstack_t, AF_ROUTE,
 * AF_NETLINK). Zero raw-boundary lines.
 */

#ifndef MB_SERVICES_NET_SOCK_PRIV_H
#define MB_SERVICES_NET_SOCK_PRIV_H

#include <services/net.h>
#include <services/netstack.h>

typedef struct mb_inet_pcb mb_inet_pcb_t;

[[nodiscard]] mb_errno_t mb_inet_pcb_create(mb_netstack_t *MB_NONNULL ns, int domain, int type,
                                            int protocol, uint64_t serial,
                                            mb_inet_pcb_t *MB_NULLABLE *MB_NONNULL out);
void mb_inet_pcb_close(mb_inet_pcb_t *MB_NONNULL pcb);
void mb_inet_pcb_release(mb_inet_pcb_t *MB_NONNULL pcb);
[[nodiscard]] mb_errno_t mb_inet_pcb_bind(mb_inet_pcb_t *MB_NONNULL pcb,
                                          const mb_sockaddr_t *MB_NONNULL addr);
[[nodiscard]] mb_errno_t mb_inet_pcb_listen(mb_inet_pcb_t *MB_NONNULL pcb, int backlog);
[[nodiscard]] mb_errno_t mb_inet_pcb_accept(mb_inet_pcb_t *MB_NONNULL pcb, bool nonblock,
                                            mb_inet_pcb_t *MB_NULLABLE *MB_NONNULL out_child,
                                            mb_sockaddr_t *MB_NULLABLE out_peer,
                                            mb_sleepable_t *MB_NONNULL ctx) MB_REQUIRES(ctx);
[[nodiscard]] mb_errno_t mb_inet_pcb_connect(mb_inet_pcb_t *MB_NONNULL pcb,
                                             const mb_sockaddr_t *MB_NONNULL addr, bool nonblock,
                                             mb_sleepable_t *MB_NONNULL ctx) MB_REQUIRES(ctx);
[[nodiscard]] mb_errno_t mb_inet_pcb_shutdown(mb_inet_pcb_t *MB_NONNULL pcb, int how);
[[nodiscard]] mb_errno_t mb_inet_pcb_getsockname(mb_inet_pcb_t *MB_NONNULL pcb,
                                                 mb_sockaddr_t *MB_NONNULL out);
[[nodiscard]] mb_errno_t mb_inet_pcb_getpeername(mb_inet_pcb_t *MB_NONNULL pcb,
                                                 mb_sockaddr_t *MB_NONNULL out);
[[nodiscard]] mb_errno_t mb_inet_pcb_send(mb_inet_pcb_t *MB_NONNULL pcb,
                                          const void *MB_NULLABLE data, size_t len,
                                          const mb_sockaddr_t *MB_NULLABLE dst, uint32_t flags,
                                          bool nonblock, size_t *MB_NONNULL out_sent,
                                          mb_sleepable_t *MB_NONNULL ctx) MB_REQUIRES(ctx);
[[nodiscard]] mb_errno_t mb_inet_pcb_recv(mb_inet_pcb_t *MB_NONNULL pcb, void *MB_NULLABLE buf,
                                          size_t len, mb_sockaddr_t *MB_NULLABLE out_src,
                                          uint32_t flags, bool nonblock, size_t *MB_NONNULL out_got,
                                          mb_sleepable_t *MB_NONNULL ctx) MB_REQUIRES(ctx);
uint16_t mb_inet_pcb_poll(mb_inet_pcb_t *MB_NONNULL pcb, uint16_t events);
size_t mb_inet_pcb_bytes_available(mb_inet_pcb_t *MB_NONNULL pcb);
int mb_inet_pcb_take_error(mb_inet_pcb_t *MB_NONNULL pcb);
void mb_inet_pcb_get_opts(mb_inet_pcb_t *MB_NONNULL pcb, mb_sock_opts_t *MB_NONNULL out);
[[nodiscard]] mb_errno_t mb_inet_pcb_set_opts(mb_inet_pcb_t *MB_NONNULL pcb,
                                              const mb_sock_opts_t *MB_NONNULL opts);
bool mb_inet_pcb_is_listening(mb_inet_pcb_t *MB_NONNULL pcb);

/* Control-plane handlers for AF_ROUTE and AF_NETLINK sockets. */
typedef void (*mb_ctrl_reply_fn_t)(void *MB_NONNULL ctx, const uint8_t *MB_NONNULL buf, size_t len);
void mb_net_handle_route_msg(mb_netstack_t *MB_NONNULL ns, const uint8_t *MB_NONNULL req,
                             size_t len, mb_ctrl_reply_fn_t MB_NONNULL reply_fn,
                             void *MB_NONNULL reply_ctx);
void mb_net_handle_netlink_msg(mb_netstack_t *MB_NONNULL ns, int protocol,
                               const uint8_t *MB_NONNULL req, size_t len,
                               mb_ctrl_reply_fn_t MB_NONNULL reply_fn,
                               void *MB_NONNULL reply_ctx);

#endif /* MB_SERVICES_NET_SOCK_PRIV_H */
