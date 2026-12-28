/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026, James R Kane */
/*
 * libFuzzer + ASan/UBSan target exercising lib/netparse (Ethernet, ARP, IPv4,
 * IPv6, ICMP, NDP, UDP, TCP, BPF validator/evaluator) and lib/tcp input
 * parsing on untrusted wire bytes (docs/lld/packets.md, docs/lld/tcp.md).
 */

#include <lib/netparse.h>
#include <lib/tcp.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

static void fuzz_tcp_emit(void *ctx, const mb_tcp_hdr_t *hdr, const uint8_t *payload, size_t len) {
    (void)ctx;
    (void)hdr;
    (void)payload;
    (void)len;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size);

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 2U) {
        return 0;
    }
    uint8_t mode = data[0] % 7U;
    mb_span_t s = { .ptr = data + 1U, .len = size - 1U };

    if (mode == 0U) {
        mb_eth_hdr_t eh = {};
        mb_span_t pay = {};
        if (mb_is_ok(mb_parse_eth(s, &eh, &pay))) {
            if (eh.ethertype == MB_ETHERTYPE_ARP) {
                mb_arp_pkt_t a = {};
                (void)mb_parse_arp(pay, &a);
            } else if (eh.ethertype == MB_ETHERTYPE_IPV4) {
                mb_ipv4_hdr_t ip4 = {};
                mb_span_t p4 = {};
                if (mb_is_ok(mb_parse_ipv4(pay, false, &ip4, &p4))) {
                    mb_tcp_hdr_t th = {};
                    mb_udp_hdr_t uh = {};
                    mb_icmp_hdr_t ih = {};
                    mb_span_t l4p = {};
                    (void)mb_parse_tcp(p4, &th, &l4p);
                    (void)mb_parse_udp(p4, &uh, &l4p);
                    (void)mb_parse_icmp(p4, &ih, &l4p);
                }
            } else if (eh.ethertype == MB_ETHERTYPE_IPV6) {
                mb_ipv6_hdr_t ip6 = {};
                uint8_t proto = 0U;
                mb_span_t p6 = {};
                if (mb_is_ok(mb_parse_ipv6(pay, &ip6, &proto, &p6))) {
                    mb_ndp_opts_t nd = {};
                    mb_parse_ndp_opts(p6, &nd);
                }
            }
        }
    } else if (mode == 1U) {
        mb_ipv4_hdr_t ip4 = {};
        mb_span_t p4 = {};
        (void)mb_parse_ipv4(s, true, &ip4, &p4);
    } else if (mode == 2U) {
        mb_ipv6_hdr_t ip6 = {};
        uint8_t proto = 0U;
        mb_span_t p6 = {};
        (void)mb_parse_ipv6(s, &ip6, &proto, &p6);
    } else if (mode == 3U) {
        mb_tcp_hdr_t th = {};
        mb_span_t tp = {};
        if (mb_is_ok(mb_parse_tcp(s, &th, &tp))) {
            uint8_t out[64];
            size_t olen = 0U;
            (void)mb_write_tcp_hdr(out, sizeof(out), &th, &olen);
        }
    } else if (mode == 4U) {
        size_t n = s.len / sizeof(mb_bpf_insn_t);
        if (n > 0U && n <= MB_BPF_MAX_INSNS) {
            mb_bpf_insn_t prog[MB_BPF_MAX_INSNS];
            memcpy(prog, s.ptr, n * sizeof(mb_bpf_insn_t));
            if (mb_bpf_validate(prog, n)) {
                (void)mb_bpf_eval(prog, n, s, (uint32_t)s.len);
            }
        }
    } else if (mode == 5U) {
        static mb_tcp_conn_t conn;
        mb_tcp_init(&conn, 80U, 40000U, 0x1000U, 1460U, &mb_tcp_cc_cubic);
        conn.state = MB_TCP_ESTABLISHED;
        conn.rcv_nxt = 0x2000U;
        conn.snd_una = 0x1000U;
        conn.snd_nxt = 0x1000U;
        conn.snd_max = 0x1000U;
        mb_tcp_hdr_t th = {};
        mb_span_t tp = {};
        if (mb_is_ok(mb_parse_tcp(s, &th, &tp))) {
            mb_tcp_input(&conn, &th, tp, 100ULL, fuzz_tcp_emit, nullptr);
            mb_tcp_tick(&conn, 200ULL, fuzz_tcp_emit, nullptr);
        }
    } else {
        mb_ndp_opts_t nd = {};
        mb_parse_ndp_opts(s, &nd);
        (void)mb_inet_cksum(s.ptr, s.len);
    }
    return 0;
}
