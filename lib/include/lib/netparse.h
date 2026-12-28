/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026, James R Kane */
/*
 * Layer 2 Pure C23 Network Header Parsers, Serializers, Checksums, and Classic
 * BPF Filter Verifier/VM (docs/lld/packets.md). Zero raw-boundary lines, zero
 * dynamic allocation, host-testable and fuzzable.
 */

#ifndef MB_LIB_NETPARSE_H
#define MB_LIB_NETPARSE_H

#include <mb/types.h>

/* ---------------- Big-Endian Network Byte-Order Helpers ---------------- */

static inline uint16_t mb_be16_read(const uint8_t *MB_NONNULL p) {
    return (uint16_t)(((uint16_t)p[0] << 8) | (uint16_t)p[1]);
}

static inline uint32_t mb_be32_read(const uint8_t *MB_NONNULL p) {
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8) |
           (uint32_t)p[3];
}

static inline void mb_be16_write(uint8_t *MB_NONNULL p, uint16_t v) {
    p[0] = (uint8_t)(v >> 8);
    p[1] = (uint8_t)(v & 0xffU);
}

static inline void mb_be32_write(uint8_t *MB_NONNULL p, uint32_t v) {
    p[0] = (uint8_t)((v >> 24) & 0xffU);
    p[1] = (uint8_t)((v >> 16) & 0xffU);
    p[2] = (uint8_t)((v >> 8) & 0xffU);
    p[3] = (uint8_t)(v & 0xffU);
}

/* ---------------- Constants ---------------- */

constexpr uint16_t MB_ETHERTYPE_IPV4 = 0x0800U;
constexpr uint16_t MB_ETHERTYPE_ARP = 0x0806U;
constexpr uint16_t MB_ETHERTYPE_VLAN = 0x8100U;
constexpr uint16_t MB_ETHERTYPE_IPV6 = 0x86ddU;

constexpr uint8_t MB_IPPROTO_ICMP = 1U;
constexpr uint8_t MB_IPPROTO_TCP = 6U;
constexpr uint8_t MB_IPPROTO_UDP = 17U;
constexpr uint8_t MB_IPPROTO_IPV6_HOPOPTS = 0U;
constexpr uint8_t MB_IPPROTO_IPV6_ROUTING = 43U;
constexpr uint8_t MB_IPPROTO_IPV6_FRAG = 44U;
constexpr uint8_t MB_IPPROTO_ICMPV6 = 58U;
constexpr uint8_t MB_IPPROTO_IPV6_NONE = 59U;
constexpr uint8_t MB_IPPROTO_IPV6_DSTOPTS = 60U;

constexpr uint16_t MB_ARP_OP_REQUEST = 1U;
constexpr uint16_t MB_ARP_OP_REPLY = 2U;

constexpr uint8_t MB_ICMP_ECHO_REPLY = 0U;
constexpr uint8_t MB_ICMP_DEST_UNREACH = 3U;
constexpr uint8_t MB_ICMP_ECHO_REQUEST = 8U;
constexpr uint8_t MB_ICMP_TIME_EXCEEDED = 11U;

constexpr uint8_t MB_ICMP6_DEST_UNREACH = 1U;
constexpr uint8_t MB_ICMP6_TIME_EXCEEDED = 3U;
constexpr uint8_t MB_ICMP6_ECHO_REQUEST = 128U;
constexpr uint8_t MB_ICMP6_ECHO_REPLY = 129U;
constexpr uint8_t MB_ICMP6_ROUTER_SOLICIT = 133U;
constexpr uint8_t MB_ICMP6_ROUTER_ADVERT = 134U;
constexpr uint8_t MB_ICMP6_NEIGH_SOLICIT = 135U;
constexpr uint8_t MB_ICMP6_NEIGH_ADVERT = 136U;

constexpr uint8_t MB_ND_OPT_SRC_LLADDR = 1U;
constexpr uint8_t MB_ND_OPT_TGT_LLADDR = 2U;
constexpr uint8_t MB_ND_OPT_PREFIX_INFO = 3U;
constexpr uint8_t MB_ND_OPT_MTU = 5U;

constexpr uint8_t MB_TCP_FIN = 0x01U;
constexpr uint8_t MB_TCP_SYN = 0x02U;
constexpr uint8_t MB_TCP_RST = 0x04U;
constexpr uint8_t MB_TCP_PSH = 0x08U;
constexpr uint8_t MB_TCP_ACK = 0x10U;
constexpr uint8_t MB_TCP_URG = 0x20U;

constexpr size_t MB_ETH_HDR_LEN = 14U;
constexpr size_t MB_ARP_HDR_LEN = 28U;
constexpr size_t MB_IPV4_MIN_HDR_LEN = 20U;
constexpr size_t MB_IPV6_HDR_LEN = 40U;
constexpr size_t MB_UDP_HDR_LEN = 8U;
constexpr size_t MB_TCP_MIN_HDR_LEN = 20U;
constexpr size_t MB_ICMP_MIN_HDR_LEN = 8U;

/* ---------------- Parsed Header Structs ---------------- */

typedef struct {
    uint8_t dst[6];
    uint8_t src[6];
    uint16_t ethertype;
    bool has_vlan;
    uint16_t vlan_tci;
} mb_eth_hdr_t;

typedef struct {
    uint16_t htype;
    uint16_t ptype;
    uint8_t hlen;
    uint8_t plen;
    uint16_t oper;
    uint8_t sha[6];
    uint32_t spa; /* network byte order */
    uint8_t tha[6];
    uint32_t tpa; /* network byte order */
} mb_arp_pkt_t;

typedef struct {
    uint8_t ihl_bytes;
    uint8_t tos;
    uint16_t total_len;
    uint16_t id;
    uint16_t frag_off; /* flags + offset in host byte order */
    uint8_t ttl;
    uint8_t proto;
    uint16_t checksum;
    uint32_t src; /* network byte order */
    uint32_t dst; /* network byte order */
} mb_ipv4_hdr_t;

typedef struct {
    uint32_t ver_tc_flow;
    uint16_t payload_len;
    uint8_t next_hdr;
    uint8_t hop_limit;
    uint8_t src[16];
    uint8_t dst[16];
} mb_ipv6_hdr_t;

typedef struct {
    uint8_t type;
    uint8_t code;
    uint16_t checksum;
    uint16_t id;
    uint16_t seq;
    uint32_t rest32;
} mb_icmp_hdr_t;

typedef struct {
    bool has_src_lladdr;
    uint8_t src_lladdr[6];
    bool has_tgt_lladdr;
    uint8_t tgt_lladdr[6];
    bool has_prefix;
    uint8_t prefix[16];
    uint8_t prefix_len;
    uint8_t prefix_flags;
    uint32_t prefix_valid_life;
    uint32_t prefix_pref_life;
    bool has_mtu;
    uint32_t mtu;
} mb_ndp_opts_t;

typedef struct {
    uint16_t src_port; /* host byte order */
    uint16_t dst_port; /* host byte order */
    uint16_t length;
    uint16_t checksum;
} mb_udp_hdr_t;

typedef struct {
    uint32_t left;
    uint32_t right;
} mb_tcp_sack_block_t;

constexpr size_t MB_TCP_MAX_SACK_BLOCKS = 4U;

typedef struct {
    uint16_t src_port; /* host byte order */
    uint16_t dst_port; /* host byte order */
    uint32_t seq;      /* host byte order */
    uint32_t ack;      /* host byte order */
    uint8_t data_off;  /* bytes (>= 20) */
    uint8_t flags;
    uint16_t window;   /* host byte order */
    uint16_t checksum;
    uint16_t urg_ptr;
    bool has_mss;
    uint16_t mss;
    bool has_wscale;
    uint8_t wscale;
    bool sack_permitted;
    bool has_ts;
    uint32_t ts_val;
    uint32_t ts_ecr;
    uint8_t nsack;
    mb_tcp_sack_block_t sack[MB_TCP_MAX_SACK_BLOCKS];
} mb_tcp_hdr_t;

/* ---------------- Checksums ---------------- */

uint32_t mb_inet_cksum_partial(const void *MB_NULLABLE data, size_t len, uint32_t acc);
uint16_t mb_inet_cksum_finish(uint32_t acc);
uint16_t mb_inet_cksum(const void *MB_NULLABLE data, size_t len);
uint16_t mb_inet_pseudo4_cksum(uint32_t src_be, uint32_t dst_be, uint8_t proto,
                               const void *MB_NULLABLE seg, size_t seg_len);
uint16_t mb_inet_pseudo6_cksum(const uint8_t src[MB_NONNULL static 16],
                               const uint8_t dst[MB_NONNULL static 16], uint8_t proto,
                               const void *MB_NULLABLE seg, size_t seg_len);

/* ---------------- Parsers & Serializers ---------------- */

[[nodiscard]] mb_errno_t mb_parse_eth(mb_span_t frame, mb_eth_hdr_t *MB_NONNULL out,
                                      mb_span_t *MB_NONNULL out_payload);
[[nodiscard]] mb_errno_t mb_write_eth(uint8_t *MB_NONNULL dst, size_t cap,
                                      const mb_eth_hdr_t *MB_NONNULL hdr,
                                      size_t *MB_NONNULL out_len);

[[nodiscard]] mb_errno_t mb_parse_arp(mb_span_t raw, mb_arp_pkt_t *MB_NONNULL out);
[[nodiscard]] mb_errno_t mb_write_arp(uint8_t *MB_NONNULL dst, size_t cap,
                                      const mb_arp_pkt_t *MB_NONNULL arp,
                                      size_t *MB_NONNULL out_len);

[[nodiscard]] mb_errno_t mb_parse_ipv4(mb_span_t raw, bool verify_cksum,
                                       mb_ipv4_hdr_t *MB_NONNULL out,
                                       mb_span_t *MB_NONNULL out_payload);
[[nodiscard]] mb_errno_t mb_write_ipv4(uint8_t *MB_NONNULL dst, size_t cap,
                                       const mb_ipv4_hdr_t *MB_NONNULL hdr,
                                       size_t *MB_NONNULL out_len);

[[nodiscard]] mb_errno_t mb_parse_ipv6(mb_span_t raw, mb_ipv6_hdr_t *MB_NONNULL out,
                                       uint8_t *MB_NONNULL out_upper_proto,
                                       mb_span_t *MB_NONNULL out_payload);
[[nodiscard]] mb_errno_t mb_write_ipv6(uint8_t *MB_NONNULL dst, size_t cap,
                                       const mb_ipv6_hdr_t *MB_NONNULL hdr,
                                       size_t *MB_NONNULL out_len);

[[nodiscard]] mb_errno_t mb_parse_icmp(mb_span_t raw, mb_icmp_hdr_t *MB_NONNULL out,
                                       mb_span_t *MB_NONNULL out_payload);
void mb_parse_ndp_opts(mb_span_t raw, mb_ndp_opts_t *MB_NONNULL out);

[[nodiscard]] mb_errno_t mb_parse_udp(mb_span_t raw, mb_udp_hdr_t *MB_NONNULL out,
                                      mb_span_t *MB_NONNULL out_payload);
[[nodiscard]] mb_errno_t mb_write_udp4(uint8_t *MB_NONNULL dst, size_t cap, uint32_t src_be,
                                       uint32_t dst_be, uint16_t sport, uint16_t dport,
                                       const void *MB_NULLABLE payload, size_t plen,
                                       size_t *MB_NONNULL out_len);
[[nodiscard]] mb_errno_t mb_write_udp6(uint8_t *MB_NONNULL dst, size_t cap,
                                       const uint8_t src[MB_NONNULL static 16],
                                       const uint8_t dst6[MB_NONNULL static 16], uint16_t sport,
                                       uint16_t dport, const void *MB_NULLABLE payload, size_t plen,
                                       size_t *MB_NONNULL out_len);

[[nodiscard]] mb_errno_t mb_parse_tcp(mb_span_t raw, mb_tcp_hdr_t *MB_NONNULL out,
                                      mb_span_t *MB_NONNULL out_payload);
[[nodiscard]] mb_errno_t mb_write_tcp_hdr(uint8_t *MB_NONNULL dst, size_t cap,
                                          const mb_tcp_hdr_t *MB_NONNULL hdr,
                                          size_t *MB_NONNULL out_len);

/* ---------------- Classic BPF Verifier & Evaluator ---------------- */

typedef struct {
    uint16_t code;
    uint8_t jt;
    uint8_t jf;
    uint32_t k;
} mb_bpf_insn_t;

constexpr size_t MB_BPF_MAX_INSNS = 512U;

[[nodiscard]] bool mb_bpf_validate(const mb_bpf_insn_t *MB_NULLABLE insns, size_t count);
uint32_t mb_bpf_eval(const mb_bpf_insn_t *MB_NULLABLE insns, size_t count, mb_span_t pkt,
                     uint32_t wire_len);

#endif /* MB_LIB_NETPARSE_H */
