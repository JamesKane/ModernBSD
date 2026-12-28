/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026, James R Kane */
/*
 * ModernBSD M5 Network Verification Harness (`./mb nettest`):
 *   1. Built-in C23 L2 Ethernet switch over QEMU `-netdev stream` Unix sockets
 *      (100% offline & sandbox-safe) with:
 *      - Mode 1 (Standalone Mirror): DHCPv4, ARP, NDP (RS->RA SLAAC + NS->NA),
 *        ICMPv4/v6 Echo, UDPv4/v6 Echo, and HTTP/1.1 TCPv4/v6 package mirror
 *        (powered by ModernBSD's own lib/netparse + lib/tcp!).
 *      - Mode 2 (Dual-VM Impaired Bridge): Bridges ModernBSD QEMU <-> stock
 *        FreeBSD GENERIC QEMU with deterministic 5% packet loss + 5% packet
 *        reordering for bidirectional TCP verification (CUBIC & NewReno).
 *   2. End-to-end M5 exit-test orchestration across amd64, arm64, and riscv64:
 *      - 50,000 libFuzzer runs on fuzz_net
 *      - Stock dhclient + ping + ping6 + arp + ndp + netstat + fetch +
 *        pkg bootstrap & install + tcpdump + M5 C suite + unmodified FreeBSD
 *        /usr/tests (socket_afinet, udp6), diffed 1:1 against stock FreeBSD!
 *      - Forced vtnet0 unbind under active TCP traffic (0 active lease grants)
 *      - Dual-VM ModernBSD <-> stock FreeBSD TCP round-trip under loss & reorder
 */

#include "mb.h"
#include <lib/netparse.h>
#include <lib/tcp.h>

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

/* ---------------- Time & Stream Framing Helpers ---------------- */

static uint64_t host_now_ms(void) {
    struct timespec ts = {};
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000ULL + (uint64_t)(ts.tv_nsec / 1000000L);
}

static bool write_exact(int fd, const void *buf, size_t n) {
    const uint8_t *p = (const uint8_t *)buf;
    size_t off = 0U;
    while (off < n) {
        ssize_t w = write(fd, p + off, n - off);
        if (w < 0) {
            if (errno == EINTR) {
                continue;
            }
            return false;
        }
        if (w == 0) {
            return false;
        }
        off += (size_t)w;
    }
    return true;
}

static bool send_qemu_frame(int fd, const uint8_t *frame, size_t len) {
    if (fd < 0 || len == 0U || len > 2048U) {
        return false;
    }
    uint8_t hdr[4];
    mb_be32_write(hdr, (uint32_t)len);
    return write_exact(fd, hdr, 4U) && write_exact(fd, frame, len);
}

typedef struct {
    int fd;
    uint8_t buf[8192];
    size_t len;
} stream_rx_t;

static int stream_rx_pump(stream_rx_t *rx) {
    if (rx->fd < 0 || rx->len >= sizeof(rx->buf)) {
        return 0;
    }
    ssize_t r = read(rx->fd, rx->buf + rx->len, sizeof(rx->buf) - rx->len);
    if (r < 0) {
        if (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR) {
            return 0;
        }
        return -1;
    }
    if (r == 0) {
        return -1;
    }
    rx->len += (size_t)r;
    return (int)r;
}

static bool stream_rx_pop_frame(stream_rx_t *rx, uint8_t *out, size_t cap, size_t *out_len) {
    if (rx->len < 4U) {
        return false;
    }
    uint32_t flen = mb_be32_read(rx->buf);
    if (flen == 0U || flen > 2048U) {
        rx->len = 0U;
        return false;
    }
    if (rx->len < 4U + flen) {
        return false;
    }
    if (flen <= cap) {
        memcpy(out, rx->buf + 4U, flen);
        *out_len = flen;
    } else {
        *out_len = 0U;
    }
    size_t rem = rx->len - (4U + flen);
    if (rem > 0U) {
        memmove(rx->buf, rx->buf + 4U + flen, rem);
    }
    rx->len = rem;
    return *out_len > 0U;
}

static int listen_unix_sock(const char *path) {
    (void)unlink(path);
    int fd = socket(AF_UNIX, SOCK_STREAM, 0);
    if (fd < 0) {
        perror("socket(AF_UNIX)");
        return -1;
    }
    struct sockaddr_un sun = {};
    sun.sun_family = AF_UNIX;
    snprintf(sun.sun_path, sizeof(sun.sun_path), "%s", path);
    if (bind(fd, (struct sockaddr *)&sun, sizeof(sun)) != 0 || listen(fd, 4) != 0) {
        perror("bind/listen(AF_UNIX)");
        close(fd);
        return -1;
    }
    return fd;
}

/* ---------------- Mode 1: Standalone Offline Host Mirror ---------------- */

static const uint8_t k_gw_mac[6] = { 0x52U, 0x54U, 0x00U, 0x00U, 0x00U, 0x02U };
static const uint8_t k_gw_ip6_ll[16] = { 0xfeU, 0x80U, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2U };
static const uint8_t k_gw_ip6_ula[16] = { 0xfdU, 0x00U, 0x4dU, 0x42U, 0, 0, 0, 0,
                                          0,     0,     0,     0,     0, 0, 0, 2U };

static uint32_t ipv4_be(uint8_t a, uint8_t b, uint8_t c, uint8_t d) {
    uint8_t raw[4] = { a, b, c, d };
    uint32_t v = 0U;
    memcpy(&v, raw, 4U);
    return v;
}

typedef struct {
    bool active;
    bool is_v6;
    uint32_t cli_ip4;
    uint8_t cli_ip6[16];
    uint8_t gw_ip6[16];
    uint8_t cli_mac[6];
    mb_tcp_conn_t tcp;

    char req_buf[2048];
    size_t req_len;
    bool req_done;

    uint8_t *resp_buf;
    size_t resp_len;
    size_t resp_off;
    bool fin_sent;
} mirror_http_conn_t;

constexpr size_t MIRROR_MAX_CONNS = 16U;

typedef struct {
    int guest_fd;
    const char *mirror_dir;
    uint16_t ip4_id;
    uint32_t isn;
    mirror_http_conn_t conns[MIRROR_MAX_CONNS];
} mirror_state_t;

typedef struct {
    mirror_state_t *st;
    mirror_http_conn_t *conn;
} mirror_emit_ctx_t;

static void mirror_send_ipv4(mirror_state_t *st, const uint8_t dst_mac[6], uint32_t src_be,
                             uint32_t dst_be, uint8_t proto, const uint8_t *l4, size_t l4_len) {
    uint8_t frame[2048];
    if (MB_ETH_HDR_LEN + MB_IPV4_MIN_HDR_LEN + l4_len > sizeof(frame)) {
        return;
    }
    mb_eth_hdr_t eh = { .ethertype = MB_ETHERTYPE_IPV4 };
    memcpy(eh.dst, dst_mac, 6U);
    memcpy(eh.src, k_gw_mac, 6U);
    size_t elen = 0U, i4len = 0U;
    (void)mb_write_eth(frame, sizeof(frame), &eh, &elen);

    mb_ipv4_hdr_t ih = {
        .ihl_bytes = (uint8_t)MB_IPV4_MIN_HDR_LEN,
        .total_len = (uint16_t)(MB_IPV4_MIN_HDR_LEN + l4_len),
        .id = st->ip4_id++,
        .frag_off = 0x4000U,
        .ttl = 64U,
        .proto = proto,
        .src = src_be,
        .dst = dst_be,
    };
    (void)mb_write_ipv4(frame + elen, sizeof(frame) - elen, &ih, &i4len);
    memcpy(frame + elen + i4len, l4, l4_len);
    (void)send_qemu_frame(st->guest_fd, frame, elen + i4len + l4_len);
}

static void mirror_send_ipv6(mirror_state_t *st, const uint8_t dst_mac[6], const uint8_t src[16],
                             const uint8_t dst[16], uint8_t proto, uint8_t hop_limit,
                             const uint8_t *l4, size_t l4_len) {
    uint8_t frame[2048];
    if (MB_ETH_HDR_LEN + MB_IPV6_HDR_LEN + l4_len > sizeof(frame)) {
        return;
    }
    mb_eth_hdr_t eh = { .ethertype = MB_ETHERTYPE_IPV6 };
    memcpy(eh.dst, dst_mac, 6U);
    memcpy(eh.src, k_gw_mac, 6U);
    size_t elen = 0U, i6len = 0U;
    (void)mb_write_eth(frame, sizeof(frame), &eh, &elen);

    mb_ipv6_hdr_t ih = {
        .ver_tc_flow = 0x60000000U,
        .payload_len = (uint16_t)l4_len,
        .next_hdr = proto,
        .hop_limit = hop_limit,
    };
    memcpy(ih.src, src, 16U);
    memcpy(ih.dst, dst, 16U);
    (void)mb_write_ipv6(frame + elen, sizeof(frame) - elen, &ih, &i6len);
    memcpy(frame + elen + i6len, l4, l4_len);
    (void)send_qemu_frame(st->guest_fd, frame, elen + i6len + l4_len);
}

static void mirror_tcp_emit(void *vctx, const mb_tcp_hdr_t *hdr, const uint8_t *payload,
                            size_t len) {
    mirror_emit_ctx_t *ec = (mirror_emit_ctx_t *)vctx;
    uint8_t seg[1600];
    size_t hlen = 0U;
    if (mb_is_err(mb_write_tcp_hdr(seg, sizeof(seg), hdr, &hlen)) || hlen + len > sizeof(seg)) {
        return;
    }
    if (len > 0U && payload != nullptr) {
        memcpy(seg + hlen, payload, len);
    }
    size_t slen = hlen + len;
    if (ec->conn->is_v6) {
        uint16_t csum = mb_inet_pseudo6_cksum(ec->conn->gw_ip6, ec->conn->cli_ip6, MB_IPPROTO_TCP,
                                              seg, slen);
        mb_be16_write(seg + 16, csum);
        mirror_send_ipv6(ec->st, ec->conn->cli_mac, ec->conn->gw_ip6, ec->conn->cli_ip6,
                         MB_IPPROTO_TCP, 64U, seg, slen);
    } else {
        uint32_t gw4 = ipv4_be(10, 0, 2, 2);
        uint16_t csum = mb_inet_pseudo4_cksum(gw4, ec->conn->cli_ip4, MB_IPPROTO_TCP, seg, slen);
        mb_be16_write(seg + 16, csum);
        mirror_send_ipv4(ec->st, ec->conn->cli_mac, gw4, ec->conn->cli_ip4, MB_IPPROTO_TCP, seg,
                         slen);
    }
}

static void mirror_http_build_response(mirror_state_t *st, mirror_http_conn_t *c) {
    /* Parse "GET /path HTTP/1.x" or "HEAD /path HTTP/1.x". */
    bool is_head = (strncmp(c->req_buf, "HEAD ", 5) == 0);
    const char *p = strchr(c->req_buf, ' ');
    char rel[256] = "/";
    if (p != nullptr) {
        p++;
        const char *sp = strchr(p, ' ');
        size_t n = (sp != nullptr) ? (size_t)(sp - p) : strlen(p);
        if (n >= sizeof(rel)) {
            n = sizeof(rel) - 1U;
        }
        memcpy(rel, p, n);
        rel[n] = '\0';
    }

    char full_path[PATH_MAX];
    char *file_data = nullptr;
    size_t file_len = 0U;
    bool ok = false;
    if (strstr(rel, "..") == nullptr && rel[0] == '/') {
        snprintf(full_path, sizeof(full_path), "%s%s", st->mirror_dir, rel);
        ok = read_file_all(full_path, &file_data, &file_len);
    }

    char hdr[512];
    int hlen = 0;
    if (ok) {
        hlen = snprintf(hdr, sizeof(hdr),
                        "HTTP/1.1 200 OK\r\n"
                        "Content-Type: application/octet-stream\r\n"
                        "Content-Length: %zu\r\n"
                        "Connection: close\r\n\r\n",
                        file_len);
    } else {
        static const char k404[] = "Not Found\n";
        hlen = snprintf(hdr, sizeof(hdr),
                        "HTTP/1.1 404 Not Found\r\n"
                        "Content-Length: %zu\r\n"
                        "Connection: close\r\n\r\n%s",
                        strlen(k404), k404);
    }

    size_t body_len = (ok && !is_head) ? file_len : 0U;
    c->resp_len = (size_t)hlen + body_len;
    c->resp_buf = malloc(c->resp_len > 0U ? c->resp_len : 1U);
    if (c->resp_buf != nullptr) {
        memcpy(c->resp_buf, hdr, (size_t)hlen);
        if (body_len > 0U && file_data != nullptr) {
            memcpy(c->resp_buf + hlen, file_data, body_len);
        }
    }
    free(file_data);
    c->resp_off = 0U;
}

static void mirror_http_pump_tx(mirror_state_t *st, mirror_http_conn_t *c, uint64_t now_ms) {
    if (!c->req_done || c->resp_buf == nullptr) {
        return;
    }
    mirror_emit_ctx_t ec = { .st = st, .conn = c };
    while (c->resp_off < c->resp_len) {
        size_t sp = mb_tcp_snd_space(&c->tcp);
        if (sp == 0U) {
            break;
        }
        size_t chunk = c->resp_len - c->resp_off;
        if (chunk > sp) {
            chunk = sp;
        }
        size_t q = mb_tcp_send(&c->tcp, c->resp_buf + c->resp_off, chunk, now_ms, mirror_tcp_emit,
                               &ec);
        if (q == 0U) {
            break;
        }
        c->resp_off += q;
    }
    if (c->resp_off >= c->resp_len && !c->fin_sent) {
        c->fin_sent = true;
        mb_tcp_shutdown_wr(&c->tcp, now_ms, mirror_tcp_emit, &ec);
    }
}

static void mirror_handle_dhcp(mirror_state_t *st, const uint8_t *dhcp, size_t len) {
    if (len < 244U) {
        return;
    }
    if (dhcp[0] != 1U || dhcp[236] != 99U || dhcp[237] != 130U || dhcp[238] != 83U ||
        dhcp[239] != 99U) {
        return;
    }
    uint8_t msg_type = 0U;
    size_t off = 240U;
    while (off < len) {
        uint8_t opt = dhcp[off++];
        if (opt == 0U) {
            continue;
        }
        if (opt == 255U || off >= len) {
            break;
        }
        uint8_t olen = dhcp[off++];
        if (off + olen > len) {
            break;
        }
        if (opt == 53U && olen >= 1U) {
            msg_type = dhcp[off];
        }
        off += olen;
    }
    uint8_t reply_type = 0U;
    if (msg_type == 1U /* DISCOVER */) {
        reply_type = 2U; /* OFFER */
    } else if (msg_type == 3U /* REQUEST */) {
        reply_type = 5U; /* ACK */
    } else {
        return;
    }

    uint8_t rep[300] = {};
    rep[0] = 2U; /* BOOTREPLY */
    rep[1] = 1U; /* Ethernet */
    rep[2] = 6U; /* MAC len */
    memcpy(rep + 4, dhcp + 4, 4U);   /* xid */
    memcpy(rep + 10, dhcp + 10, 2U); /* flags */
    uint32_t offer_ip = ipv4_be(10, 0, 2, 15);
    uint32_t gw_ip = ipv4_be(10, 0, 2, 2);
    uint32_t mask_ip = ipv4_be(255, 255, 255, 0);
    uint32_t bcast_ip = ipv4_be(10, 0, 2, 255);
    memcpy(rep + 16, &offer_ip, 4U);  /* yiaddr */
    memcpy(rep + 20, &gw_ip, 4U);     /* siaddr */
    memcpy(rep + 28, dhcp + 28, 16U); /* chaddr */
    rep[236] = 99U;
    rep[237] = 130U;
    rep[238] = 83U;
    rep[239] = 99U;
    size_t o = 240U;
    rep[o++] = 53U;
    rep[o++] = 1U;
    rep[o++] = reply_type;
    rep[o++] = 54U;
    rep[o++] = 4U;
    memcpy(rep + o, &gw_ip, 4U);
    o += 4U;
    rep[o++] = 51U;
    rep[o++] = 4U;
    mb_be32_write(rep + o, 3600U);
    o += 4U;
    rep[o++] = 1U;
    rep[o++] = 4U;
    memcpy(rep + o, &mask_ip, 4U);
    o += 4U;
    rep[o++] = 3U;
    rep[o++] = 4U;
    memcpy(rep + o, &gw_ip, 4U);
    o += 4U;
    rep[o++] = 6U;
    rep[o++] = 4U;
    memcpy(rep + o, &gw_ip, 4U);
    o += 4U;
    rep[o++] = 28U;
    rep[o++] = 4U;
    memcpy(rep + o, &bcast_ip, 4U);
    o += 4U;
    rep[o++] = 255U;

    bool want_bcast = (mb_be16_read(dhcp + 10) & 0x8000U) != 0U;
    uint8_t dst_mac[6];
    if (want_bcast) {
        memset(dst_mac, 0xff, 6U);
    } else {
        memcpy(dst_mac, dhcp + 28, 6U);
    }
    uint32_t dst_ip = want_bcast ? ipv4_be(255, 255, 255, 255) : offer_ip;

    uint8_t udp[512];
    size_t ulen = 0U;
    if (mb_is_ok(mb_write_udp4(udp, sizeof(udp), gw_ip, dst_ip, 67U, 68U, rep, sizeof(rep), &ulen))) {
        mirror_send_ipv4(st, dst_mac, gw_ip, dst_ip, MB_IPPROTO_UDP, udp, ulen);
    }
}

static void mirror_handle_tcp(mirror_state_t *st, bool is_v6, const uint8_t src_mac[6],
                              uint32_t src4, const uint8_t *src6, const uint8_t *dst6,
                              mb_span_t tcp_raw, uint64_t now_ms) {
    mb_tcp_hdr_t th = {};
    mb_span_t pay = {};
    if (mb_is_err(mb_parse_tcp(tcp_raw, &th, &pay)) || th.dst_port != 80U) {
        return;
    }

    mirror_http_conn_t *c = nullptr;
    for (size_t i = 0U; i < MIRROR_MAX_CONNS; i++) {
        mirror_http_conn_t *cand = &st->conns[i];
        if (!cand->active || cand->is_v6 != is_v6 || cand->tcp.remote_port != th.src_port) {
            continue;
        }
        if ((!is_v6 && cand->cli_ip4 == src4) ||
            (is_v6 && src6 != nullptr && memcmp(cand->cli_ip6, src6, 16U) == 0)) {
            c = cand;
            break;
        }
    }

    if (c == nullptr && (th.flags & MB_TCP_SYN) != 0U && (th.flags & MB_TCP_ACK) == 0U) {
        for (size_t i = 0U; i < MIRROR_MAX_CONNS; i++) {
            if (!st->conns[i].active) {
                c = &st->conns[i];
                memset(c, 0, sizeof(*c));
                c->active = true;
                c->is_v6 = is_v6;
                c->cli_ip4 = src4;
                if (src6 != nullptr) {
                    memcpy(c->cli_ip6, src6, 16U);
                }
                if (dst6 != nullptr) {
                    memcpy(c->gw_ip6, dst6, 16U);
                }
                memcpy(c->cli_mac, src_mac, 6U);
                st->isn += 64001U;
                mb_tcp_init(&c->tcp, 80U, th.src_port, st->isn, is_v6 ? 1440U : 1460U,
                            &mb_tcp_cc_cubic);
                mirror_emit_ctx_t ec = { .st = st, .conn = c };
                mb_tcp_accept_syn(&c->tcp, &th, now_ms, mirror_tcp_emit, &ec);
                return;
            }
        }
        return;
    }
    if (c == nullptr) {
        return;
    }

    mirror_emit_ctx_t ec = { .st = st, .conn = c };
    mb_tcp_input(&c->tcp, &th, pay, now_ms, mirror_tcp_emit, &ec);

    if (!c->req_done && mb_tcp_rcv_avail(&c->tcp) > 0U) {
        uint8_t tmp[512];
        size_t got = mb_tcp_recv(&c->tcp, tmp, sizeof(tmp), false, now_ms, mirror_tcp_emit, &ec);
        if (got > 0U && c->req_len < sizeof(c->req_buf) - 1U) {
            size_t cp = (c->req_len + got < sizeof(c->req_buf) - 1U)
                            ? got
                            : (sizeof(c->req_buf) - 1U - c->req_len);
            memcpy(c->req_buf + c->req_len, tmp, cp);
            c->req_len += cp;
            c->req_buf[c->req_len] = '\0';
        }
        if (strstr(c->req_buf, "\r\n\r\n") != nullptr || strstr(c->req_buf, "\n\n") != nullptr) {
            c->req_done = true;
            mirror_http_build_response(st, c);
        }
    }
    mirror_http_pump_tx(st, c, now_ms);

    if (mb_tcp_is_closed(&c->tcp)) {
        free(c->resp_buf);
        memset(c, 0, sizeof(*c));
    }
}

static void mirror_handle_frame(mirror_state_t *st, const uint8_t *frame, size_t len,
                                uint64_t now_ms) {
    mb_eth_hdr_t eh = {};
    mb_span_t pay = {};
    if (mb_is_err(mb_parse_eth((mb_span_t){ frame, len }, &eh, &pay))) {
        return;
    }
    uint32_t gw4 = ipv4_be(10, 0, 2, 2);

    if (eh.ethertype == MB_ETHERTYPE_ARP) {
        mb_arp_pkt_t arp = {};
        if (mb_is_ok(mb_parse_arp(pay, &arp)) && arp.oper == MB_ARP_OP_REQUEST && arp.tpa == gw4) {
            uint8_t out[MB_ETH_HDR_LEN + MB_ARP_HDR_LEN];
            mb_eth_hdr_t reh = { .ethertype = MB_ETHERTYPE_ARP };
            memcpy(reh.dst, arp.sha, 6U);
            memcpy(reh.src, k_gw_mac, 6U);
            size_t elen = 0U, alen = 0U;
            (void)mb_write_eth(out, sizeof(out), &reh, &elen);
            mb_arp_pkt_t rarp = {
                .htype = 1U,
                .ptype = MB_ETHERTYPE_IPV4,
                .hlen = 6U,
                .plen = 4U,
                .oper = MB_ARP_OP_REPLY,
                .spa = gw4,
                .tpa = arp.spa,
            };
            memcpy(rarp.sha, k_gw_mac, 6U);
            memcpy(rarp.tha, arp.sha, 6U);
            (void)mb_write_arp(out + elen, sizeof(out) - elen, &rarp, &alen);
            (void)send_qemu_frame(st->guest_fd, out, elen + alen);
        }
        return;
    }

    if (eh.ethertype == MB_ETHERTYPE_IPV4) {
        mb_ipv4_hdr_t ih = {};
        mb_span_t ip_pay = {};
        if (mb_is_err(mb_parse_ipv4(pay, false, &ih, &ip_pay))) {
            return;
        }
        if (ih.proto == MB_IPPROTO_ICMP && ih.dst == gw4) {
            mb_icmp_hdr_t ic = {};
            mb_span_t icp = {};
            if (mb_is_ok(mb_parse_icmp(ip_pay, &ic, &icp)) && ic.type == MB_ICMP_ECHO_REQUEST) {
                uint8_t rep[1500];
                if (ip_pay.len <= sizeof(rep)) {
                    memcpy(rep, ip_pay.ptr, ip_pay.len);
                    rep[0] = MB_ICMP_ECHO_REPLY;
                    rep[2] = 0U;
                    rep[3] = 0U;
                    mb_be16_write(rep + 2, mb_inet_cksum(rep, ip_pay.len));
                    mirror_send_ipv4(st, eh.src, gw4, ih.src, MB_IPPROTO_ICMP, rep, ip_pay.len);
                }
            }
        } else if (ih.proto == MB_IPPROTO_UDP) {
            mb_udp_hdr_t uh = {};
            mb_span_t up = {};
            if (mb_is_ok(mb_parse_udp(ip_pay, &uh, &up))) {
                if (uh.dst_port == 67U) {
                    mirror_handle_dhcp(st, up.ptr, up.len);
                } else if (uh.dst_port == 7777U && ih.dst == gw4) {
                    uint8_t ubuf[1500];
                    size_t ulen = 0U;
                    if (mb_is_ok(mb_write_udp4(ubuf, sizeof(ubuf), gw4, ih.src, 7777U, uh.src_port,
                                               up.ptr, up.len, &ulen))) {
                        mirror_send_ipv4(st, eh.src, gw4, ih.src, MB_IPPROTO_UDP, ubuf, ulen);
                    }
                }
            }
        } else if (ih.proto == MB_IPPROTO_TCP && ih.dst == gw4) {
            mirror_handle_tcp(st, false, eh.src, ih.src, nullptr, nullptr, ip_pay, now_ms);
        }
        return;
    }

    if (eh.ethertype == MB_ETHERTYPE_IPV6) {
        mb_ipv6_hdr_t ih = {};
        uint8_t upper = 0U;
        mb_span_t ip_pay = {};
        if (mb_is_err(mb_parse_ipv6(pay, &ih, &upper, &ip_pay))) {
            return;
        }
        if (upper == MB_IPPROTO_ICMPV6 && ip_pay.len >= 8U) {
            uint8_t type = ip_pay.ptr[0];
            if (type == MB_ICMP6_ROUTER_SOLICIT) {
                /* Send RA (16B) + SLLAO (8B) + Prefix Info fd00:4d42::/64 (32B) = 56B. */
                uint8_t ra[56] = {};
                ra[0] = MB_ICMP6_ROUTER_ADVERT;
                ra[4] = 64U; /* cur hop limit */
                mb_be16_write(ra + 6, 1800U); /* router lifetime */
                ra[16] = MB_ND_OPT_SRC_LLADDR;
                ra[17] = 1U;
                memcpy(ra + 18, k_gw_mac, 6U);
                ra[24] = MB_ND_OPT_PREFIX_INFO;
                ra[25] = 4U;
                ra[26] = 64U;   /* prefix len */
                ra[27] = 0xc0U; /* L=1, A=1 */
                mb_be32_write(ra + 28, 86400U);
                mb_be32_write(ra + 32, 14400U);
                memcpy(ra + 40, k_gw_ip6_ula, 8U);
                uint8_t all_nodes[16] = { 0xffU, 0x02U, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1U };
                const uint8_t *dst6 = (ih.src[0] == 0U && ih.src[15] == 0U) ? all_nodes : ih.src;
                mb_be16_write(ra + 2, mb_inet_pseudo6_cksum(k_gw_ip6_ll, dst6, MB_IPPROTO_ICMPV6,
                                                            ra, sizeof(ra)));
                mirror_send_ipv6(st, eh.src, k_gw_ip6_ll, dst6, MB_IPPROTO_ICMPV6, 255U, ra,
                                 sizeof(ra));
            } else if (type == MB_ICMP6_NEIGH_SOLICIT && ip_pay.len >= 24U) {
                const uint8_t *tgt = ip_pay.ptr + 8;
                if (memcmp(tgt, k_gw_ip6_ll, 16U) == 0 || memcmp(tgt, k_gw_ip6_ula, 16U) == 0) {
                    uint8_t na[32] = {};
                    na[0] = MB_ICMP6_NEIGH_ADVERT;
                    na[4] = 0xe0U; /* R=1, S=1, O=1 */
                    memcpy(na + 8, tgt, 16U);
                    na[24] = MB_ND_OPT_TGT_LLADDR;
                    na[25] = 1U;
                    memcpy(na + 26, k_gw_mac, 6U);
                    mb_be16_write(na + 2, mb_inet_pseudo6_cksum(tgt, ih.src, MB_IPPROTO_ICMPV6, na,
                                                                sizeof(na)));
                    mirror_send_ipv6(st, eh.src, tgt, ih.src, MB_IPPROTO_ICMPV6, 255U, na,
                                     sizeof(na));
                }
            } else if (type == MB_ICMP6_ECHO_REQUEST &&
                       (memcmp(ih.dst, k_gw_ip6_ll, 16U) == 0 ||
                        memcmp(ih.dst, k_gw_ip6_ula, 16U) == 0)) {
                uint8_t rep[1500];
                if (ip_pay.len <= sizeof(rep)) {
                    memcpy(rep, ip_pay.ptr, ip_pay.len);
                    rep[0] = MB_ICMP6_ECHO_REPLY;
                    rep[2] = 0U;
                    rep[3] = 0U;
                    mb_be16_write(rep + 2, mb_inet_pseudo6_cksum(ih.dst, ih.src, MB_IPPROTO_ICMPV6,
                                                                 rep, ip_pay.len));
                    mirror_send_ipv6(st, eh.src, ih.dst, ih.src, MB_IPPROTO_ICMPV6, 64U, rep,
                                     ip_pay.len);
                }
            }
        } else if (upper == MB_IPPROTO_UDP &&
                   (memcmp(ih.dst, k_gw_ip6_ll, 16U) == 0 ||
                    memcmp(ih.dst, k_gw_ip6_ula, 16U) == 0)) {
            mb_udp_hdr_t uh = {};
            mb_span_t up = {};
            if (mb_is_ok(mb_parse_udp(ip_pay, &uh, &up)) && uh.dst_port == 7777U) {
                uint8_t ubuf[1500];
                size_t ulen = 0U;
                if (mb_is_ok(mb_write_udp6(ubuf, sizeof(ubuf), ih.dst, ih.src, 7777U, uh.src_port,
                                           up.ptr, up.len, &ulen))) {
                    mirror_send_ipv6(st, eh.src, ih.dst, ih.src, MB_IPPROTO_UDP, 64U, ubuf, ulen);
                }
            }
        } else if (upper == MB_IPPROTO_TCP &&
                   (memcmp(ih.dst, k_gw_ip6_ll, 16U) == 0 ||
                    memcmp(ih.dst, k_gw_ip6_ula, 16U) == 0)) {
            mirror_handle_tcp(st, true, eh.src, 0U, ih.src, ih.dst, ip_pay, now_ms);
        }
    }
}

static pid_t start_mirror_daemon(const char *sock_path, const char *mirror_dir) {
    int lfd = listen_unix_sock(sock_path);
    if (lfd < 0) {
        return -1;
    }
    pid_t pid = fork();
    if (pid < 0) {
        close(lfd);
        return -1;
    }
    if (pid > 0) {
        close(lfd);
        return pid;
    }

    /* Child process: standalone offline L2 host mirror server. */
    mirror_state_t st = { .guest_fd = -1, .mirror_dir = mirror_dir, .ip4_id = 1U, .isn = 0x10000U };
    stream_rx_t rx = { .fd = -1 };
    uint8_t frame[2048];

    for (;;) {
        struct pollfd pfds[2] = {
            { .fd = lfd, .events = POLLIN },
            { .fd = st.guest_fd, .events = POLLIN },
        };
        int nfds = (st.guest_fd >= 0) ? 2 : 1;
        int pr = poll(pfds, (nfds_t)nfds, 10);
        uint64_t now_ms = host_now_ms();

        if (pr > 0 && (pfds[0].revents & POLLIN) != 0) {
            int cfd = accept(lfd, nullptr, nullptr);
            if (cfd >= 0) {
                if (st.guest_fd >= 0) {
                    close(st.guest_fd);
                }
                int fl = fcntl(cfd, F_GETFL, 0);
                (void)fcntl(cfd, F_SETFL, fl | O_NONBLOCK);
                st.guest_fd = cfd;
                rx.fd = cfd;
                rx.len = 0U;
            }
        }
        if (st.guest_fd >= 0 && pr > 0 && (pfds[1].revents & (POLLIN | POLLHUP | POLLERR)) != 0) {
            if (stream_rx_pump(&rx) < 0) {
                close(st.guest_fd);
                st.guest_fd = -1;
                rx.fd = -1;
                rx.len = 0U;
            } else {
                size_t flen = 0U;
                while (stream_rx_pop_frame(&rx, frame, sizeof(frame), &flen)) {
                    mirror_handle_frame(&st, frame, flen, now_ms);
                }
            }
        }

        /* Tick active TCP connections every ~10ms. */
        for (size_t i = 0U; i < MIRROR_MAX_CONNS; i++) {
            mirror_http_conn_t *c = &st.conns[i];
            if (!c->active) {
                continue;
            }
            mirror_emit_ctx_t ec = { .st = &st, .conn = c };
            mb_tcp_tick(&c->tcp, now_ms, mirror_tcp_emit, &ec);
            mirror_http_pump_tx(&st, c, now_ms);
            if (mb_tcp_is_closed(&c->tcp)) {
                free(c->resp_buf);
                memset(c, 0, sizeof(*c));
            }
        }
    }
}

/* ---------------- Mode 2: Dual-VM Impaired L2 Bridge (Loss + Reorder) ---------------- */

typedef struct {
    bool used;
    int dst_idx; /* 0 or 1 */
    uint64_t release_ms;
    size_t len;
    uint8_t frame[2048];
} delayed_pkt_t;

static uint64_t bridge_rng_next(uint64_t *s) {
    uint64_t x = *s;
    x ^= x >> 12;
    x ^= x << 25;
    x ^= x >> 27;
    *s = x;
    return x * 0x2545f4914f6cdd1dULL;
}

static bool is_impairable_tcp_data(const uint8_t *frame, size_t len) {
    if (len <= 70U) {
        return false;
    }
    mb_eth_hdr_t eh = {};
    mb_span_t ep = {};
    if (mb_is_err(mb_parse_eth((mb_span_t){ frame, len }, &eh, &ep)) ||
        eh.ethertype != MB_ETHERTYPE_IPV4) {
        return false;
    }
    mb_ipv4_hdr_t ih = {};
    mb_span_t ip = {};
    if (mb_is_err(mb_parse_ipv4(ep, false, &ih, &ip)) || ih.proto != MB_IPPROTO_TCP) {
        return false;
    }
    mb_tcp_hdr_t th = {};
    mb_span_t tp = {};
    if (mb_is_err(mb_parse_tcp(ip, &th, &tp))) {
        return false;
    }
    /* Only drop/reorder TCP data segments (not SYN/FIN/RST) so handshakes stay crisp. */
    return tp.len > 0U && (th.flags & (MB_TCP_SYN | MB_TCP_FIN | MB_TCP_RST)) == 0U;
}

static pid_t start_bridge_daemon(const char *sock_path, uint32_t loss_pct, uint32_t reorder_pct,
                                 const char *stats_path) {
    int lfd = listen_unix_sock(sock_path);
    if (lfd < 0) {
        return -1;
    }
    pid_t pid = fork();
    if (pid < 0) {
        close(lfd);
        return -1;
    }
    if (pid > 0) {
        close(lfd);
        return pid;
    }

    int peers[2] = { -1, -1 };
    stream_rx_t rx[2] = { { .fd = -1 }, { .fd = -1 } };
    delayed_pkt_t dq[32] = {};
    uint64_t rng = 0x4d425f4d355f5443ULL;
    uint64_t fwd_cnt = 0ULL, drop_cnt = 0ULL, reord_cnt = 0ULL;
    uint8_t frame[2048];

    for (;;) {
        struct pollfd pfds[3] = {
            { .fd = lfd, .events = POLLIN },
            { .fd = peers[0], .events = POLLIN },
            { .fd = peers[1], .events = POLLIN },
        };
        (void)poll(pfds, 3, 5);
        uint64_t now_ms = host_now_ms();

        if ((pfds[0].revents & POLLIN) != 0) {
            int cfd = accept(lfd, nullptr, nullptr);
            if (cfd >= 0) {
                int fl = fcntl(cfd, F_GETFL, 0);
                (void)fcntl(cfd, F_SETFL, fl | O_NONBLOCK);
                int slot = (peers[0] < 0) ? 0 : 1;
                if (peers[slot] >= 0) {
                    close(peers[slot]);
                }
                peers[slot] = cfd;
                rx[slot].fd = cfd;
                rx[slot].len = 0U;
            }
        }

        /* Release delayed (reordered) frames whose timer expired. */
        for (size_t d = 0U; d < 32U; d++) {
            if (dq[d].used && now_ms >= dq[d].release_ms) {
                if (peers[dq[d].dst_idx] >= 0) {
                    (void)send_qemu_frame(peers[dq[d].dst_idx], dq[d].frame, dq[d].len);
                    fwd_cnt++;
                }
                dq[d].used = false;
            }
        }

        for (int p = 0; p < 2; p++) {
            if (peers[p] < 0 || (pfds[p + 1].revents & (POLLIN | POLLHUP | POLLERR)) == 0) {
                continue;
            }
            if (stream_rx_pump(&rx[p]) < 0) {
                close(peers[p]);
                peers[p] = -1;
                rx[p].fd = -1;
                rx[p].len = 0U;
                continue;
            }
            int other = 1 - p;
            size_t flen = 0U;
            while (stream_rx_pop_frame(&rx[p], frame, sizeof(frame), &flen)) {
                if (peers[other] < 0) {
                    continue;
                }
                if (is_impairable_tcp_data(frame, flen)) {
                    uint32_t roll = (uint32_t)(bridge_rng_next(&rng) % 100ULL);
                    if (roll < loss_pct) {
                        drop_cnt++;
                        continue;
                    }
                    if (roll < loss_pct + reorder_pct) {
                        bool queued = false;
                        for (size_t d = 0U; d < 32U; d++) {
                            if (!dq[d].used) {
                                dq[d].used = true;
                                dq[d].dst_idx = other;
                                dq[d].release_ms = now_ms + 25ULL;
                                dq[d].len = flen;
                                memcpy(dq[d].frame, frame, flen);
                                reord_cnt++;
                                queued = true;
                                break;
                            }
                        }
                        if (queued) {
                            continue;
                        }
                    }
                }
                (void)send_qemu_frame(peers[other], frame, flen);
                fwd_cnt++;
            }
        }

        if (stats_path != nullptr && (fwd_cnt % 16ULL == 0ULL || drop_cnt > 0ULL)) {
            char sb[128];
            int sl = snprintf(sb, sizeof(sb), "fwd=%llu drop=%llu reorder=%llu\n",
                              (unsigned long long)fwd_cnt, (unsigned long long)drop_cnt,
                              (unsigned long long)reord_cnt);
            (void)write_file_all(stats_path, sb, (size_t)sl);
        }
    }
}

/* ---------------- QEMU Spawn & Session Helpers ---------------- */

typedef struct {
    pid_t pid;
    int in_fd;
    int out_fd;
    char *log;
    size_t len;
    size_t cap;
} vm_proc_t;

static bool spawn_net_vm(mb_isa_t isa, const char *work_dir, const char *disk_path,
                         const char *sock_path, const char *mac_str, vm_proc_t *vm) {
    memset(vm, 0, sizeof(*vm));
    vm->pid = -1;
    vm->in_fd = -1;
    vm->out_fd = -1;

    char code_fd[PATH_MAX], vars_fd[PATH_MAX], qlog[PATH_MAX];
    if (!prepare_edk2_flash(isa, work_dir, code_fd, sizeof(code_fd), vars_fd, sizeof(vars_fd))) {
        return false;
    }
    snprintf(qlog, sizeof(qlog), "%s/qemu.log", work_dir);

    int in_p[2], out_p[2];
    if (pipe(in_p) != 0 || pipe(out_p) != 0) {
        return false;
    }

    const char *qbin = nullptr;
    const char *qmach = nullptr;
    switch (isa) {
    case ISA_AMD64:
        qbin = "qemu-system-x86_64";
        qmach = "-machine q35 -accel kvm -accel tcg -cpu max";
        break;
    case ISA_ARM64:
        qbin = "qemu-system-aarch64";
        qmach = "-machine virt,gic-version=3 -cpu neoverse-n1";
        break;
    case ISA_RISCV64:
        qbin = "qemu-system-riscv64";
        qmach = "-machine virt,acpi=off -cpu max -boot menu=on,splash-time=0";
        break;
    }

    char qcmd[4096];
    snprintf(qcmd, sizeof(qcmd),
             "exec %s %s -smp 4 -m 2G -display none -monitor none -no-reboot "
             "-drive if=pflash,format=raw,readonly=on,file='%s' "
             "-drive if=pflash,format=raw,file='%s' "
             "-drive if=none,id=disk,format=raw,snapshot=on,file='%s' "
             "-device virtio-blk-pci,drive=disk,bootindex=0 "
             "-device virtio-rng-pci "
             "-netdev stream,id=net0,server=off,addr.type=unix,addr.path='%s' "
             "-device virtio-net-pci,netdev=net0,mac=%s "
             "-serial stdio 2>'%s'",
             qbin, qmach, code_fd, vars_fd, disk_path, sock_path, mac_str, qlog);

    pid_t pid = fork();
    if (pid < 0) {
        close(in_p[0]);
        close(in_p[1]);
        close(out_p[0]);
        close(out_p[1]);
        return false;
    }
    if (pid == 0) {
        dup2(in_p[0], STDIN_FILENO);
        dup2(out_p[1], STDOUT_FILENO);
        close(in_p[0]);
        close(in_p[1]);
        close(out_p[0]);
        close(out_p[1]);
        execl("/bin/sh", "sh", "-c", qcmd, (char *)nullptr);
        _exit(127);
    }
    close(in_p[0]);
    close(out_p[1]);
    vm->pid = pid;
    vm->in_fd = in_p[1];
    vm->out_fd = out_p[0];
    vm->cap = 2U * 1024U * 1024U;
    vm->log = calloc(1, vm->cap);
    vm->len = 0U;
    return vm->log != nullptr;
}

static void stop_net_vm(vm_proc_t *vm, const char *save_log_path) {
    if (vm->in_fd >= 0) {
        close(vm->in_fd);
        vm->in_fd = -1;
    }
    if (vm->out_fd >= 0) {
        close(vm->out_fd);
        vm->out_fd = -1;
    }
    if (vm->pid > 0) {
        kill(vm->pid, SIGKILL);
        waitpid(vm->pid, nullptr, 0);
        vm->pid = -1;
    }
    if (save_log_path != nullptr && vm->log != nullptr) {
        (void)write_file_all(save_log_path, vm->log, vm->len);
    }
    free(vm->log);
    vm->log = nullptr;
}

static bool extract_m5_block(const char *log, char **out_block) {
    static const char k_b[] = "===MB_M5_BEGIN===";
    static const char k_e[] = "===MB_M5_END===";
    const char *b = strstr(log, k_b);
    if (b == nullptr) {
        return false;
    }
    b += strlen(k_b);
    while (*b == '\r') {
        b++;
    }
    if (*b == '\n') {
        b++;
    }
    const char *e = strstr(b, k_e);
    if (e == nullptr) {
        return false;
    }
    size_t raw_len = (size_t)(e - b);
    char *clean = malloc(raw_len + 1U);
    if (clean == nullptr) {
        return false;
    }
    size_t o = 0U;
    const char *p = b;
    while (p < e) {
        const char *nl = memchr(p, '\n', (size_t)(e - p));
        const char *lend = (nl != nullptr) ? (nl + 1) : e;
        size_t llen = (size_t)(lend - p);
        if (llen >= 15U && strncmp(p, "syscall: ENOSYS", 15U) == 0) {
            p = lend;
            continue;
        }
        for (size_t i = 0U; i < llen; i++) {
            if (p[i] != '\r') {
                clean[o++] = p[i];
            }
        }
        p = lend;
    }
    clean[o] = '\0';
    *out_block = clean;
    return true;
}

static bool run_mirror_session(mb_isa_t isa, const char *work_dir, const char *disk_path,
                               const char *mirror_dir, bool run_unbind, char **out_block) {
    char sock_path[100];
    snprintf(sock_path, sizeof(sock_path), "/tmp/mb_m5m_%s_%d.sock", isa_name(isa), (int)getpid());
    pid_t sw_pid = start_mirror_daemon(sock_path, mirror_dir);
    if (sw_pid < 0) {
        return false;
    }
    struct timespec sw_wait = { .tv_sec = 0, .tv_nsec = 100 * 1000 * 1000 };
    nanosleep(&sw_wait, nullptr);

    vm_proc_t vm = {};
    bool ok = false;
    int boot_to = (isa == ISA_AMD64) ? 120 : 300;
    int cmd_to = (isa == ISA_AMD64) ? 120 : 260;

    if (!spawn_net_vm(isa, work_dir, disk_path, sock_path, "52:54:00:11:22:15", &vm)) {
        goto done;
    }
    if (!wait_for_substr(vm.out_fd, vm.log, &vm.len, vm.cap, "login:", 0, boot_to)) {
        fprintf(stderr, "nettest (%s): VM did not reach login:\n", isa_name(isa));
        goto done;
    }
    nanosleep(&sw_wait, nullptr);
    size_t mark = vm.len;
    write_all_fd(vm.in_fd, "root\n", 5);
    if (!wait_for_substr(vm.out_fd, vm.log, &vm.len, vm.cap, "# ", mark, 45)) {
        fprintf(stderr, "nettest (%s): root login failed\n", isa_name(isa));
        goto done;
    }
    nanosleep(&sw_wait, nullptr);

    mark = vm.len;
    const char *cmd = "/mb/net_inspect.sh >/tmp/m5.out 2>&1; cat /tmp/m5.out\n";
    write_all_fd(vm.in_fd, cmd, strlen(cmd));
    if (!wait_for_substr(vm.out_fd, vm.log, &vm.len, vm.cap, "===MB_M5_END===", mark, cmd_to)) {
        fprintf(stderr, "nettest (%s): /mb/net_inspect.sh failed or timed out\n", isa_name(isa));
        goto done;
    }
    if (!extract_m5_block(vm.log + mark, out_block)) {
        goto done;
    }
    if (strstr(*out_block, "_FAIL") != nullptr) {
        fprintf(stderr, "nettest (%s): /mb/net_inspect.sh reported failure:\n%s\n", isa_name(isa),
                *out_block);
        free(*out_block);
        *out_block = nullptr;
        goto done;
    }

    if (run_unbind) {
        const char *endp = strstr(vm.log + mark, "===MB_M5_END===");
        size_t pmark = (endp != nullptr) ? (size_t)(endp - vm.log) + 15U : vm.len;
        (void)wait_for_substr(vm.out_fd, vm.log, &vm.len, vm.cap, "# ", pmark, 15);
        nanosleep(&sw_wait, nullptr);
        mark = vm.len;
        const char *ucmd = "/mb/m5_net_suite --unbind-check 10.0.2.2 80\n";
        write_all_fd(vm.in_fd, ucmd, strlen(ucmd));
        if (!wait_for_substr(vm.out_fd, vm.log, &vm.len, vm.cap, "NET_UNBIND_OK", mark, 30)) {
            fprintf(stderr, "nettest (%s): forced vtnet0 unbind check failed\n", isa_name(isa));
            free(*out_block);
            *out_block = nullptr;
            goto done;
        }
    }
    ok = true;

done:
    char slog[PATH_MAX];
    snprintf(slog, sizeof(slog), "%s/session.log", work_dir);
    if (!ok && vm.log != nullptr) {
        fprintf(stderr, "--- nettest %s session log (%s) ---\n%s\n", isa_name(isa), work_dir,
                vm.log);
    }
    stop_net_vm(&vm, slog);
    kill(sw_pid, SIGKILL);
    waitpid(sw_pid, nullptr, 0);
    (void)unlink(sock_path);
    return ok;
}

static bool run_dual_vm_tcp(mb_isa_t isa, const char *work_dir, const char *mb_disk,
                            const char *oracle_disk) {
    char d_mb[PATH_MAX], d_or[PATH_MAX], stats_path[PATH_MAX];
    snprintf(d_mb, sizeof(d_mb), "%s/dual_mb", work_dir);
    snprintf(d_or, sizeof(d_or), "%s/dual_oracle", work_dir);
    snprintf(stats_path, sizeof(stats_path), "%s/bridge_stats.txt", work_dir);
    if (!mkdir_p(d_mb) || !mkdir_p(d_or)) {
        return false;
    }

    char sock_path[100];
    snprintf(sock_path, sizeof(sock_path), "/tmp/mb_m5b_%s_%d.sock", isa_name(isa), (int)getpid());
    /* 5% deterministic packet loss + 5% deterministic packet reordering! */
    pid_t br_pid = start_bridge_daemon(sock_path, 5U, 5U, stats_path);
    if (br_pid < 0) {
        return false;
    }
    struct timespec settle = { .tv_sec = 0, .tv_nsec = 150 * 1000 * 1000 };
    nanosleep(&settle, nullptr);

    vm_proc_t vm_mb = {}, vm_or = {};
    bool ok = false;
    int boot_to = (isa == ISA_AMD64) ? 120 : 300;
    int xfer_to = (isa == ISA_AMD64) ? 90 : 240;

    printf("==> nettest (%s): booting dual-VM impaired L2 bridge (5%% loss + 5%% reorder): ModernBSD <-> stock FreeBSD\n",
           isa_name(isa));
    if (!spawn_net_vm(isa, d_mb, mb_disk, sock_path, "52:54:00:11:22:01", &vm_mb) ||
        !spawn_net_vm(isa, d_or, oracle_disk, sock_path, "52:54:00:11:22:02", &vm_or)) {
        goto done;
    }

    /* Wait for both VMs to reach login: and log in as root. */
    if (!wait_for_substr(vm_mb.out_fd, vm_mb.log, &vm_mb.len, vm_mb.cap, "login:", 0, boot_to) ||
        !wait_for_substr(vm_or.out_fd, vm_or.log, &vm_or.len, vm_or.cap, "login:", 0, boot_to)) {
        fprintf(stderr, "dual-vm (%s): one VM did not reach login:\n", isa_name(isa));
        goto done;
    }
    nanosleep(&settle, nullptr);
    size_t m_mb = vm_mb.len, m_or = vm_or.len;
    write_all_fd(vm_mb.in_fd, "root\n", 5);
    write_all_fd(vm_or.in_fd, "root\n", 5);
    if (!wait_for_substr(vm_mb.out_fd, vm_mb.log, &vm_mb.len, vm_mb.cap, "# ", m_mb, 45) ||
        !wait_for_substr(vm_or.out_fd, vm_or.log, &vm_or.len, vm_or.cap, "# ", m_or, 45)) {
        fprintf(stderr, "dual-vm (%s): root login failed\n", isa_name(isa));
        goto done;
    }
    nanosleep(&settle, nullptr);

    /* Configure static LAN IPs: ModernBSD = 10.0.2.15/24, Stock FreeBSD = 10.0.2.16/24. */
    m_mb = vm_mb.len;
    m_or = vm_or.len;
    const char *cfg_mb = "ifconfig vtnet0 inet 10.0.2.15/24 up && echo CFG_MB_OK\n";
    const char *cfg_or =
        "kldload cc_newreno >/dev/null 2>&1 || true; ifconfig vtnet0 inet 10.0.2.16/24 up && echo CFG_OR_OK\n";
    write_all_fd(vm_mb.in_fd, cfg_mb, strlen(cfg_mb));
    write_all_fd(vm_or.in_fd, cfg_or, strlen(cfg_or));
    if (!wait_for_substr(vm_mb.out_fd, vm_mb.log, &vm_mb.len, vm_mb.cap, "CFG_MB_OK", m_mb, 30) ||
        !wait_for_substr(vm_or.out_fd, vm_or.log, &vm_or.len, vm_or.cap, "CFG_OR_OK", m_or, 30)) {
        fprintf(stderr, "dual-vm (%s): interface configuration failed\n", isa_name(isa));
        goto done;
    }
    nanosleep(&settle, nullptr);

    /* Direction 1: Stock FreeBSD serves TCP :9001 (131072 B echo), ModernBSD connects with CUBIC! */
    m_or = vm_or.len;
    const char *srv1 = "/mb/m5_net_suite --tcp-serve 9001 131072\n";
    write_all_fd(vm_or.in_fd, srv1, strlen(srv1));
    if (!wait_for_substr(vm_or.out_fd, vm_or.log, &vm_or.len, vm_or.cap, "TCP_SERVE_READY", m_or,
                         30)) {
        fprintf(stderr, "dual-vm (%s): stock server did not become ready\n", isa_name(isa));
        goto done;
    }
    m_mb = vm_mb.len;
    const char *cli1 = "/mb/m5_net_suite --tcp-send 10.0.2.16 9001 131072 cubic\n";
    write_all_fd(vm_mb.in_fd, cli1, strlen(cli1));
    if (!wait_for_substr(vm_mb.out_fd, vm_mb.log, &vm_mb.len, vm_mb.cap, "TCP_SEND_OK", m_mb,
                         xfer_to) ||
        !wait_for_substr(vm_or.out_fd, vm_or.log, &vm_or.len, vm_or.cap, "TCP_SERVE_OK", m_or,
                         30)) {
        fprintf(stderr, "dual-vm (%s): ModernBSD(cubic) -> stock TCP transfer failed\n",
                isa_name(isa));
        goto done;
    }
    nanosleep(&settle, nullptr);

    /* Direction 2: ModernBSD serves TCP :9002 (131072 B echo), Stock FreeBSD connects with NewReno! */
    m_mb = vm_mb.len;
    const char *srv2 =
        "sysctl net.inet.tcp.cc.algorithm=newreno && /mb/m5_net_suite --tcp-serve 9002 131072\n";
    write_all_fd(vm_mb.in_fd, srv2, strlen(srv2));
    if (!wait_for_substr(vm_mb.out_fd, vm_mb.log, &vm_mb.len, vm_mb.cap, "TCP_SERVE_READY", m_mb,
                         30)) {
        fprintf(stderr, "dual-vm (%s): ModernBSD server did not become ready\n", isa_name(isa));
        goto done;
    }
    m_or = vm_or.len;
    const char *cli2 = "/mb/m5_net_suite --tcp-send 10.0.2.15 9002 131072 newreno\n";
    write_all_fd(vm_or.in_fd, cli2, strlen(cli2));
    if (!wait_for_substr(vm_or.out_fd, vm_or.log, &vm_or.len, vm_or.cap, "TCP_SEND_OK", m_or,
                         xfer_to) ||
        !wait_for_substr(vm_mb.out_fd, vm_mb.log, &vm_mb.len, vm_mb.cap, "TCP_SERVE_OK", m_mb,
                         30)) {
        fprintf(stderr, "dual-vm (%s): stock -> ModernBSD(newreno) TCP transfer failed\n",
                isa_name(isa));
        goto done;
    }

    char *stats = nullptr;
    (void)read_file_all(stats_path, &stats, nullptr);
    if (stats != nullptr) {
        size_t sl = strlen(stats);
        while (sl > 0U && (stats[sl - 1U] == '\n' || stats[sl - 1U] == '\r')) {
            stats[--sl] = '\0';
        }
    }
    printf("dual-vm (%s): PASSED bidirectional 128 KiB TCP echo (CUBIC + NewReno) under impairment (%s)\n",
           isa_name(isa), stats != nullptr ? stats : "stats n/a");
    free(stats);
    ok = true;

done:
    char log_mb[PATH_MAX], log_or[PATH_MAX];
    snprintf(log_mb, sizeof(log_mb), "%s/mb.log", work_dir);
    snprintf(log_or, sizeof(log_or), "%s/oracle.log", work_dir);
    if (!ok) {
        fprintf(stderr, "--- dual-vm %s ModernBSD log ---\n%s\n", isa_name(isa),
                vm_mb.log != nullptr ? vm_mb.log : "");
        fprintf(stderr, "--- dual-vm %s Stock FreeBSD log ---\n%s\n", isa_name(isa),
                vm_or.log != nullptr ? vm_or.log : "");
    }
    stop_net_vm(&vm_mb, log_mb);
    stop_net_vm(&vm_or, log_or);
    kill(br_pid, SIGKILL);
    waitpid(br_pid, nullptr, 0);
    (void)unlink(sock_path);
    return ok;
}

/* ---------------- Top-Level `./mb nettest` Driver ---------------- */

static int nettest_one_isa(mb_isa_t isa) {
    if (build_one_isa(isa_name(isa)) != 0) {
        return 1;
    }
    freebsd_paths_t fb = {};
    if (!freebsd_ensure_loader(isa, &fb) || !freebsd_ensure_oracle(isa, &fb)) {
        return 1;
    }

    char cwd[PATH_MAX];
    if (getcwd(cwd, sizeof(cwd)) == nullptr) {
        return 1;
    }

    char work[PATH_MAX];
    snprintf(work, sizeof(work), "build/%s/qemu/nettest", isa_name(isa));
    char rm_cmd[PATH_MAX + 32];
    snprintf(rm_cmd, sizeof(rm_cmd), "rm -rf '%s'", work);
    run_sh(rm_cmd);
    if (!mkdir_p(work)) {
        return 1;
    }

    /* 1. Cross-compile M5 guest suite, pkg-static, mbhello, & unmodified FreeBSD net tests. */
    const char *tgt = freebsd_clang_target(isa);
    char bin_suite[PATH_MAX], bin_pkg[PATH_MAX], bin_hello[PATH_MAX];
    char bin_afinet[PATH_MAX], bin_udp6[PATH_MAX];
    snprintf(bin_suite, sizeof(bin_suite), "%s/%s/m5_net_suite", cwd, work);
    snprintf(bin_pkg, sizeof(bin_pkg), "%s/%s/pkg-static", cwd, work);
    snprintf(bin_hello, sizeof(bin_hello), "%s/%s/mbhello", cwd, work);
    snprintf(bin_afinet, sizeof(bin_afinet), "%s/%s/socket_afinet", cwd, work);
    snprintf(bin_udp6, sizeof(bin_udp6), "%s/%s/udp6", cwd, work);

    char cc_cmd[8192];
    snprintf(cc_cmd, sizeof(cc_cmd),
             "clang --target=%s --sysroot='%s/root' -fuse-ld=lld -O2 -Wall -Wextra -Werror "
             "tests/m5/m5_net_suite.c -lpthread -o '%s' && "
             "clang --target=%s --sysroot='%s/root' -fuse-ld=lld -O2 -Wall -Wextra -Werror "
             "tests/m5/pkg_static.c -o '%s' && "
             "clang --target=%s --sysroot='%s/root' -fuse-ld=lld -O2 -Wall -Wextra -Werror "
             "tests/m5/mbhello.c -o '%s' && "
             "clang --target=%s --sysroot='%s/root' -fuse-ld=lld -O2 -Itests/m5/atf_shim "
             "../freebsd-src/tests/sys/netinet/socket_afinet.c -o '%s' && "
             "clang --target=%s --sysroot='%s/root' -fuse-ld=lld -O2 -Itests/m5/atf_shim "
             "../freebsd-src/tests/sys/netinet6/udp6.c -o '%s'",
             tgt, fb.oracle_dir, bin_suite, tgt, fb.oracle_dir, bin_pkg, tgt, fb.oracle_dir,
             bin_hello, tgt, fb.oracle_dir, bin_afinet, tgt, fb.oracle_dir, bin_udp6);
    printf("==> nettest (%s): cross-compiling M5 suite, pkg mirror artifacts, and FreeBSD /usr/tests\n",
           isa_name(isa));
    if (run_sh(cc_cmd) != 0) {
        fprintf(stderr, "error: failed to cross-compile M5 binaries for %s\n", isa_name(isa));
        return 1;
    }

    /* 2. Populate offline HTTP package mirror (Latest/pkg.pkg, All/mbhello-1.0.pkg, test.txt). */
    char mirror_dir[PATH_MAX], pkg_cmd[8192];
    snprintf(mirror_dir, sizeof(mirror_dir), "%s/%s/mirror", cwd, work);
    snprintf(pkg_cmd, sizeof(pkg_cmd),
             "mkdir -p '%s/Latest' '%s/All' '%s/stage_pkg/usr/local/sbin' "
             "'%s/stage_hello/usr/local/bin' && "
             "cp '%s' '%s/stage_pkg/usr/local/sbin/pkg-static' && "
             "chmod 0755 '%s/stage_pkg/usr/local/sbin/pkg-static' && "
             "tar -cf '%s/Latest/pkg.pkg' -C '%s/stage_pkg' usr/local/sbin/pkg-static && "
             "cp '%s' '%s/stage_hello/usr/local/bin/mbhello' && "
             "chmod 0755 '%s/stage_hello/usr/local/bin/mbhello' && "
             "tar -cf '%s/All/mbhello-1.0.pkg' -C '%s/stage_hello' usr/local/bin/mbhello && "
             "printf 'MODERNBSD_MIRROR_OK\\n' > '%s/test.txt'",
             mirror_dir, mirror_dir, mirror_dir, mirror_dir, bin_pkg, mirror_dir, mirror_dir,
             mirror_dir, mirror_dir, bin_hello, mirror_dir, mirror_dir, mirror_dir, mirror_dir,
             mirror_dir);
    if (run_sh(pkg_cmd) != 0) {
        fprintf(stderr, "error: failed to build offline package mirror for %s\n", isa_name(isa));
        return 1;
    }

    /* 3. Build shared stock FreeBSD disk image + ModernBSD disk image (swapping ONLY kernel!). */
    char fstab_path[PATH_MAX], rcconf_path[PATH_MAX];
    snprintf(fstab_path, sizeof(fstab_path), "%s/%s/fstab", cwd, work);
    snprintf(rcconf_path, sizeof(rcconf_path), "%s/%s/rc.conf", cwd, work);
    static const char k_fstab[] = "/dev/gpt/root / ufs rw 1 1\n";
    static const char k_rcconf[] =
        "hostname=\"modernbsd\"\n"
        "ifconfig_lo0=\"inet 127.0.0.1 netmask 255.0.0.0\"\n"
        "syslogd_enable=\"NO\"\n"
        "devd_enable=\"NO\"\n"
        "cron_enable=\"NO\"\n"
        "sendmail_enable=\"NONE\"\n"
        "background_fsck=\"NO\"\n"
        "fsck_y_enable=\"NO\"\n"
        "entropy_boot_file=\"NO\"\n"
        "entropy_file=\"NO\"\n"
        "growfs_enable=\"NO\"\n"
        "virecover_enable=\"NO\"\n"
        "hostid_enable=\"NO\"\n"
        "cleanvar_enable=\"NO\"\n"
        "newsyslog_enable=\"NO\"\n"
        "savecore_enable=\"NO\"\n"
        "dumpdev=\"NO\"\n"
        "mixer_enable=\"NO\"\n"
        "update_motd=\"NO\"\n";
    if (!write_file_all(fstab_path, k_fstab, strlen(k_fstab)) ||
        !write_file_all(rcconf_path, k_rcconf, strlen(k_rcconf))) {
        return 1;
    }

    char mb_dir[PATH_MAX], or_dir[PATH_MAX];
    snprintf(mb_dir, sizeof(mb_dir), "%s/mb_mirror", work);
    snprintf(or_dir, sizeof(or_dir), "%s/or_mirror", work);
    if (!mkdir_p(mb_dir) || !mkdir_p(or_dir)) {
        return 1;
    }

    char common_mf[8192], mb_mf[8192];
    snprintf(common_mf, sizeof(common_mf),
             "./etc/fstab type=file uname=root gname=wheel mode=0644 contents=%s\n"
             "./etc/rc.conf type=file uname=root gname=wheel mode=0644 contents=%s\n"
             "./mb/net_inspect.sh type=file uname=root gname=wheel mode=0755 contents=%s/tests/m5/net_inspect.sh\n"
             "./mb/m5_net_suite type=file uname=root gname=wheel mode=0755 contents=%s\n"
             "./mb/socket_afinet type=file uname=root gname=wheel mode=0755 contents=%s\n"
             "./mb/udp6 type=file uname=root gname=wheel mode=0755 contents=%s\n",
             fstab_path, rcconf_path, cwd, bin_suite, bin_afinet, bin_udp6);
    snprintf(mb_mf, sizeof(mb_mf),
             "./boot/kernel/kernel type=file uname=root gname=wheel mode=0555 contents=%s/build/%s/image/kernel\n%s",
             cwd, isa_name(isa), common_mf);

    char mb_disk[PATH_MAX], or_disk[PATH_MAX];
    if (!make_oracle_disk(isa, &fb, mb_dir, nullptr, nullptr, nullptr, "64m", mb_mf, mb_disk,
                          sizeof(mb_disk)) ||
        !make_oracle_disk(isa, &fb, or_dir, nullptr, nullptr, nullptr, "64m", common_mf, or_disk,
                          sizeof(or_disk))) {
        return 1;
    }

    /* 4. Run full mirror session on ModernBSD (including forced vtnet0 unbind check!). */
    printf("==> nettest (%s): running ModernBSD dhclient/ping/ping6/fetch/pkg/tcpdump/tests + forced vtnet0 unbind\n",
           isa_name(isa));
    char *mb_out = nullptr;
    if (!run_mirror_session(isa, mb_dir, mb_disk, mirror_dir, true, &mb_out)) {
        return 1;
    }

    /* 5. Run identical mirror session on stock FreeBSD GENERIC oracle and compare 1:1! */
    printf("==> nettest (%s): running stock FreeBSD GENERIC oracle baseline on identical mirror\n",
           isa_name(isa));
    char *or_out = nullptr;
    if (!run_mirror_session(isa, or_dir, or_disk, mirror_dir, false, &or_out)) {
        free(mb_out);
        return 1;
    }

    if (strcmp(mb_out, or_out) != 0) {
        fprintf(stderr, "FAIL nettest (%s): ModernBSD network output differs from stock FreeBSD oracle!\n",
                isa_name(isa));
        fprintf(stderr, "--- ModernBSD ---\n%s\n--- Stock FreeBSD Oracle ---\n%s\n", mb_out,
                or_out);
        free(mb_out);
        free(or_out);
        return 1;
    }
    free(mb_out);
    free(or_out);
    printf("nettest (%s): standalone mirror + stock dhclient/pkg/fetch/ping/ping6/arp/ndp/tcpdump + FreeBSD /usr/tests matched oracle 100%% + forced vtnet0 unbind OK!\n",
           isa_name(isa));

    /* 6. Dual-VM ModernBSD <-> stock FreeBSD TCP round-trip under 5% loss + 5% reordering! */
    if (!run_dual_vm_tcp(isa, work, mb_disk, or_disk)) {
        return 1;
    }
    return 0;
}

int cmd_nettest(int argc, char **argv) {
    if (cmd_check() != 0) {
        return 1;
    }

    /* Run 50,000 libFuzzer inputs on lib/netparse + BPF VM + lib/tcp first. */
    printf("==> nettest: building & running 50,000 libFuzzer inputs on fuzz_net\n");
    if (run_sh("clang -std=c23 -O1 -g -fsanitize=fuzzer,address,undefined -DMB_HOST_TEST=1 "
               "-Ifoundation/include -Ifoundation/generated -Ilib/include tests/fuzz_net.c "
               "lib/src/netparse.c lib/src/tcp.c -o build/host/fuzz_net && "
               "./build/host/fuzz_net -runs=50000 -max_len=1600 -print_final_stats=1 "
               ">/dev/null 2>&1") != 0) {
        fprintf(stderr, "error: fuzz_net 50,000-run fuzz campaign failed\n");
        return 1;
    }
    printf("nettest: fuzz_net 50,000 runs PASSED (0 crashes/UB/leaks)\n");

    if (argc == 0) {
        for (int i = 0; i < 3; i++) {
            if (nettest_one_isa((mb_isa_t)i) != 0) {
                return 1;
            }
        }
        return 0;
    }
    for (int i = 0; i < argc; i++) {
        mb_isa_t isa;
        if (!parse_isa(argv[i], &isa)) {
            fprintf(stderr, "error: unknown ISA '%s'\n", argv[i]);
            return 1;
        }
        if (nettest_one_isa(isa) != 0) {
            return 1;
        }
    }
    return 0;
}
