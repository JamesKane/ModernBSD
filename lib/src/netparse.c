/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026, James R Kane */
/*
 * Layer 2 Pure C23 Network Header Parsers, Serializers, Checksums, and Classic
 * BPF Filter Verifier/VM (docs/lld/packets.md). Zero raw-boundary lines.
 */

#include <lib/netparse.h>
#include <mb/mem.h>

/* ---------------- Internet Checksum ---------------- */

uint32_t mb_inet_cksum_partial(const void *MB_NULLABLE data, size_t len, uint32_t acc) {
    if (data == nullptr || len == 0U) {
        return acc;
    }
    const uint8_t *p = (const uint8_t *)data;
    size_t i = 0U;
    while (i + 1U < len) {
        acc += (uint32_t)mb_be16_read(p + i);
        i += 2U;
    }
    if (i < len) {
        acc += (uint32_t)p[i] << 8;
    }
    while ((acc >> 16) != 0U) {
        acc = (acc & 0xffffU) + (acc >> 16);
    }
    return acc;
}

uint16_t mb_inet_cksum_finish(uint32_t acc) {
    while ((acc >> 16) != 0U) {
        acc = (acc & 0xffffU) + (acc >> 16);
    }
    return (uint16_t)(~acc & 0xffffU);
}

uint16_t mb_inet_cksum(const void *MB_NULLABLE data, size_t len) {
    return mb_inet_cksum_finish(mb_inet_cksum_partial(data, len, 0U));
}

uint16_t mb_inet_pseudo4_cksum(uint32_t src_be, uint32_t dst_be, uint8_t proto,
                               const void *MB_NULLABLE seg, size_t seg_len) {
    uint8_t pseudo[12];
    memcpy(pseudo, &src_be, 4U);
    memcpy(pseudo + 4U, &dst_be, 4U);
    pseudo[8] = 0U;
    pseudo[9] = proto;
    mb_be16_write(pseudo + 10U, (uint16_t)seg_len);
    uint32_t acc = mb_inet_cksum_partial(pseudo, sizeof(pseudo), 0U);
    acc = mb_inet_cksum_partial(seg, seg_len, acc);
    return mb_inet_cksum_finish(acc);
}

uint16_t mb_inet_pseudo6_cksum(const uint8_t src[MB_NONNULL static 16],
                               const uint8_t dst[MB_NONNULL static 16], uint8_t proto,
                               const void *MB_NULLABLE seg, size_t seg_len) {
    uint8_t pseudo[40];
    memcpy(pseudo, src, 16U);
    memcpy(pseudo + 16U, dst, 16U);
    mb_be32_write(pseudo + 32U, (uint32_t)seg_len);
    pseudo[36] = 0U;
    pseudo[37] = 0U;
    pseudo[38] = 0U;
    pseudo[39] = proto;
    uint32_t acc = mb_inet_cksum_partial(pseudo, sizeof(pseudo), 0U);
    acc = mb_inet_cksum_partial(seg, seg_len, acc);
    return mb_inet_cksum_finish(acc);
}

/* ---------------- Ethernet II (+ optional 802.1Q VLAN) ---------------- */

mb_errno_t mb_parse_eth(mb_span_t frame, mb_eth_hdr_t *MB_NONNULL out,
                        mb_span_t *MB_NONNULL out_payload) {
    memset(out, 0, sizeof(*out));
    if (frame.ptr == nullptr || frame.len < MB_ETH_HDR_LEN) {
        return MB_EINVAL;
    }
    const uint8_t *p = (const uint8_t *)frame.ptr;
    memcpy(out->dst, p, 6U);
    memcpy(out->src, p + 6U, 6U);
    uint16_t et = mb_be16_read(p + 12U);
    size_t off = MB_ETH_HDR_LEN;
    if (et == MB_ETHERTYPE_VLAN) {
        if (frame.len < MB_ETH_HDR_LEN + 4U) {
            return MB_EINVAL;
        }
        out->has_vlan = true;
        out->vlan_tci = mb_be16_read(p + 14U);
        et = mb_be16_read(p + 16U);
        off += 4U;
    }
    out->ethertype = et;
    out_payload->ptr = p + off;
    out_payload->len = frame.len - off;
    return MB_OK;
}

mb_errno_t mb_write_eth(uint8_t *MB_NONNULL dst, size_t cap, const mb_eth_hdr_t *MB_NONNULL hdr,
                        size_t *MB_NONNULL out_len) {
    size_t need = hdr->has_vlan ? (MB_ETH_HDR_LEN + 4U) : MB_ETH_HDR_LEN;
    if (cap < need) {
        return MB_ENOBUFS;
    }
    memcpy(dst, hdr->dst, 6U);
    memcpy(dst + 6U, hdr->src, 6U);
    if (hdr->has_vlan) {
        mb_be16_write(dst + 12U, MB_ETHERTYPE_VLAN);
        mb_be16_write(dst + 14U, hdr->vlan_tci);
        mb_be16_write(dst + 16U, hdr->ethertype);
    } else {
        mb_be16_write(dst + 12U, hdr->ethertype);
    }
    *out_len = need;
    return MB_OK;
}

/* ---------------- ARP ---------------- */

mb_errno_t mb_parse_arp(mb_span_t raw, mb_arp_pkt_t *MB_NONNULL out) {
    memset(out, 0, sizeof(*out));
    if (raw.ptr == nullptr || raw.len < MB_ARP_HDR_LEN) {
        return MB_EINVAL;
    }
    const uint8_t *p = (const uint8_t *)raw.ptr;
    out->htype = mb_be16_read(p + 0U);
    out->ptype = mb_be16_read(p + 2U);
    out->hlen = p[4];
    out->plen = p[5];
    out->oper = mb_be16_read(p + 6U);
    if (out->htype != 1U || out->ptype != MB_ETHERTYPE_IPV4 || out->hlen != 6U || out->plen != 4U) {
        return MB_EINVAL;
    }
    memcpy(out->sha, p + 8U, 6U);
    memcpy(&out->spa, p + 14U, 4U);
    memcpy(out->tha, p + 18U, 6U);
    memcpy(&out->tpa, p + 24U, 4U);
    return MB_OK;
}

mb_errno_t mb_write_arp(uint8_t *MB_NONNULL dst, size_t cap, const mb_arp_pkt_t *MB_NONNULL arp,
                        size_t *MB_NONNULL out_len) {
    if (cap < MB_ARP_HDR_LEN) {
        return MB_ENOBUFS;
    }
    mb_be16_write(dst + 0U, 1U);
    mb_be16_write(dst + 2U, MB_ETHERTYPE_IPV4);
    dst[4] = 6U;
    dst[5] = 4U;
    mb_be16_write(dst + 6U, arp->oper);
    memcpy(dst + 8U, arp->sha, 6U);
    memcpy(dst + 14U, &arp->spa, 4U);
    memcpy(dst + 18U, arp->tha, 6U);
    memcpy(dst + 24U, &arp->tpa, 4U);
    *out_len = MB_ARP_HDR_LEN;
    return MB_OK;
}

/* ---------------- IPv4 ---------------- */

mb_errno_t mb_parse_ipv4(mb_span_t raw, bool verify_cksum, mb_ipv4_hdr_t *MB_NONNULL out,
                         mb_span_t *MB_NONNULL out_payload) {
    memset(out, 0, sizeof(*out));
    if (raw.ptr == nullptr || raw.len < MB_IPV4_MIN_HDR_LEN) {
        return MB_EINVAL;
    }
    const uint8_t *p = (const uint8_t *)raw.ptr;
    uint8_t ver = (uint8_t)(p[0] >> 4);
    uint8_t ihl = (uint8_t)((p[0] & 0x0fU) * 4U);
    if (ver != 4U || ihl < MB_IPV4_MIN_HDR_LEN || ihl > raw.len) {
        return MB_EINVAL;
    }
    uint16_t tot = mb_be16_read(p + 2U);
    if (tot < ihl || tot > raw.len) {
        return MB_EINVAL;
    }
    if (verify_cksum && mb_inet_cksum(p, ihl) != 0U) {
        return MB_EINVAL;
    }
    out->ihl_bytes = ihl;
    out->tos = p[1];
    out->total_len = tot;
    out->id = mb_be16_read(p + 4U);
    out->frag_off = mb_be16_read(p + 6U);
    out->ttl = p[8];
    out->proto = p[9];
    out->checksum = mb_be16_read(p + 10U);
    memcpy(&out->src, p + 12U, 4U);
    memcpy(&out->dst, p + 16U, 4U);
    out_payload->ptr = p + ihl;
    out_payload->len = (size_t)(tot - ihl);
    return MB_OK;
}

mb_errno_t mb_write_ipv4(uint8_t *MB_NONNULL dst, size_t cap, const mb_ipv4_hdr_t *MB_NONNULL hdr,
                         size_t *MB_NONNULL out_len) {
    if (cap < MB_IPV4_MIN_HDR_LEN) {
        return MB_ENOBUFS;
    }
    dst[0] = 0x45U;
    dst[1] = hdr->tos;
    mb_be16_write(dst + 2U, hdr->total_len);
    mb_be16_write(dst + 4U, hdr->id);
    mb_be16_write(dst + 6U, hdr->frag_off);
    dst[8] = (hdr->ttl != 0U) ? hdr->ttl : 64U;
    dst[9] = hdr->proto;
    dst[10] = 0U;
    dst[11] = 0U;
    memcpy(dst + 12U, &hdr->src, 4U);
    memcpy(dst + 16U, &hdr->dst, 4U);
    uint16_t cksum = mb_inet_cksum(dst, MB_IPV4_MIN_HDR_LEN);
    mb_be16_write(dst + 10U, cksum);
    *out_len = MB_IPV4_MIN_HDR_LEN;
    return MB_OK;
}

/* ---------------- IPv6 ---------------- */

mb_errno_t mb_parse_ipv6(mb_span_t raw, mb_ipv6_hdr_t *MB_NONNULL out,
                         uint8_t *MB_NONNULL out_upper_proto, mb_span_t *MB_NONNULL out_payload) {
    memset(out, 0, sizeof(*out));
    if (raw.ptr == nullptr || raw.len < MB_IPV6_HDR_LEN) {
        return MB_EINVAL;
    }
    const uint8_t *p = (const uint8_t *)raw.ptr;
    if ((p[0] >> 4) != 6U) {
        return MB_EINVAL;
    }
    out->ver_tc_flow = mb_be32_read(p);
    out->payload_len = mb_be16_read(p + 4U);
    out->next_hdr = p[6];
    out->hop_limit = p[7];
    memcpy(out->src, p + 8U, 16U);
    memcpy(out->dst, p + 24U, 16U);
    if ((size_t)out->payload_len + MB_IPV6_HDR_LEN > raw.len) {
        return MB_EINVAL;
    }
    size_t off = MB_IPV6_HDR_LEN;
    size_t end = MB_IPV6_HDR_LEN + (size_t)out->payload_len;
    uint8_t nh = out->next_hdr;
    /* Safely walk up to 8 IPv6 extension headers without looping. */
    for (uint32_t steps = 0U; steps < 8U; steps++) {
        if (nh == MB_IPPROTO_IPV6_HOPOPTS || nh == MB_IPPROTO_IPV6_ROUTING ||
            nh == MB_IPPROTO_IPV6_DSTOPTS) {
            if (off + 8U > end) {
                return MB_EINVAL;
            }
            uint8_t next = p[off];
            size_t ext_len = ((size_t)p[off + 1U] + 1U) * 8U;
            if (off + ext_len > end) {
                return MB_EINVAL;
            }
            off += ext_len;
            nh = next;
        } else if (nh == MB_IPPROTO_IPV6_FRAG) {
            if (off + 8U > end) {
                return MB_EINVAL;
            }
            uint16_t frag_field = mb_be16_read(p + off + 2U);
            if ((frag_field & 0xfff9U) != 0U) {
                return MB_EINVAL; /* Non-atomic fragment not yet reassembled */
            }
            nh = p[off];
            off += 8U;
        } else {
            break;
        }
    }
    *out_upper_proto = nh;
    out_payload->ptr = p + off;
    out_payload->len = end - off;
    return MB_OK;
}

mb_errno_t mb_write_ipv6(uint8_t *MB_NONNULL dst, size_t cap, const mb_ipv6_hdr_t *MB_NONNULL hdr,
                         size_t *MB_NONNULL out_len) {
    if (cap < MB_IPV6_HDR_LEN) {
        return MB_ENOBUFS;
    }
    uint32_t vtf = (hdr->ver_tc_flow & 0x0fffffffU) | 0x60000000U;
    mb_be32_write(dst, vtf);
    mb_be16_write(dst + 4U, hdr->payload_len);
    dst[6] = hdr->next_hdr;
    dst[7] = (hdr->hop_limit != 0U) ? hdr->hop_limit : 64U;
    memcpy(dst + 8U, hdr->src, 16U);
    memcpy(dst + 24U, hdr->dst, 16U);
    *out_len = MB_IPV6_HDR_LEN;
    return MB_OK;
}

/* ---------------- ICMPv4 / ICMPv6 / NDP Options ---------------- */

mb_errno_t mb_parse_icmp(mb_span_t raw, mb_icmp_hdr_t *MB_NONNULL out,
                         mb_span_t *MB_NONNULL out_payload) {
    memset(out, 0, sizeof(*out));
    if (raw.ptr == nullptr || raw.len < MB_ICMP_MIN_HDR_LEN) {
        return MB_EINVAL;
    }
    const uint8_t *p = (const uint8_t *)raw.ptr;
    out->type = p[0];
    out->code = p[1];
    out->checksum = mb_be16_read(p + 2U);
    out->id = mb_be16_read(p + 4U);
    out->seq = mb_be16_read(p + 6U);
    out->rest32 = mb_be32_read(p + 4U);
    out_payload->ptr = p + MB_ICMP_MIN_HDR_LEN;
    out_payload->len = raw.len - MB_ICMP_MIN_HDR_LEN;
    return MB_OK;
}

void mb_parse_ndp_opts(mb_span_t raw, mb_ndp_opts_t *MB_NONNULL out) {
    memset(out, 0, sizeof(*out));
    if (raw.ptr == nullptr) {
        return;
    }
    const uint8_t *p = (const uint8_t *)raw.ptr;
    size_t off = 0U;
    while (off + 2U <= raw.len) {
        uint8_t otype = p[off];
        size_t olen = (size_t)p[off + 1U] * 8U;
        if (olen == 0U || off + olen > raw.len) {
            break;
        }
        if (otype == MB_ND_OPT_SRC_LLADDR && olen >= 8U) {
            out->has_src_lladdr = true;
            memcpy(out->src_lladdr, p + off + 2U, 6U);
        } else if (otype == MB_ND_OPT_TGT_LLADDR && olen >= 8U) {
            out->has_tgt_lladdr = true;
            memcpy(out->tgt_lladdr, p + off + 2U, 6U);
        } else if (otype == MB_ND_OPT_PREFIX_INFO && olen >= 32U && !out->has_prefix) {
            out->has_prefix = true;
            out->prefix_len = p[off + 2U];
            out->prefix_flags = p[off + 3U];
            out->prefix_valid_life = mb_be32_read(p + off + 4U);
            out->prefix_pref_life = mb_be32_read(p + off + 8U);
            memcpy(out->prefix, p + off + 16U, 16U);
        } else if (otype == MB_ND_OPT_MTU && olen >= 8U) {
            out->has_mtu = true;
            out->mtu = mb_be32_read(p + off + 4U);
        }
        off += olen;
    }
}

/* ---------------- UDP ---------------- */

mb_errno_t mb_parse_udp(mb_span_t raw, mb_udp_hdr_t *MB_NONNULL out,
                        mb_span_t *MB_NONNULL out_payload) {
    memset(out, 0, sizeof(*out));
    if (raw.ptr == nullptr || raw.len < MB_UDP_HDR_LEN) {
        return MB_EINVAL;
    }
    const uint8_t *p = (const uint8_t *)raw.ptr;
    out->src_port = mb_be16_read(p + 0U);
    out->dst_port = mb_be16_read(p + 2U);
    out->length = mb_be16_read(p + 4U);
    out->checksum = mb_be16_read(p + 6U);
    if (out->length < MB_UDP_HDR_LEN || out->length > raw.len) {
        return MB_EINVAL;
    }
    out_payload->ptr = p + MB_UDP_HDR_LEN;
    out_payload->len = (size_t)(out->length - MB_UDP_HDR_LEN);
    return MB_OK;
}

mb_errno_t mb_write_udp4(uint8_t *MB_NONNULL dst, size_t cap, uint32_t src_be, uint32_t dst_be,
                         uint16_t sport, uint16_t dport, const void *MB_NULLABLE payload,
                         size_t plen, size_t *MB_NONNULL out_len) {
    size_t tot = MB_UDP_HDR_LEN + plen;
    if (tot > 65535U || cap < tot) {
        return MB_ENOBUFS;
    }
    mb_be16_write(dst + 0U, sport);
    mb_be16_write(dst + 2U, dport);
    mb_be16_write(dst + 4U, (uint16_t)tot);
    mb_be16_write(dst + 6U, 0U);
    if (payload != nullptr && plen > 0U) {
        memcpy(dst + MB_UDP_HDR_LEN, payload, plen);
    }
    uint16_t cksum = mb_inet_pseudo4_cksum(src_be, dst_be, MB_IPPROTO_UDP, dst, tot);
    mb_be16_write(dst + 6U, (cksum == 0U) ? 0xffffU : cksum);
    *out_len = tot;
    return MB_OK;
}

mb_errno_t mb_write_udp6(uint8_t *MB_NONNULL dst, size_t cap,
                         const uint8_t src[MB_NONNULL static 16],
                         const uint8_t dst6[MB_NONNULL static 16], uint16_t sport, uint16_t dport,
                         const void *MB_NULLABLE payload, size_t plen,
                         size_t *MB_NONNULL out_len) {
    size_t tot = MB_UDP_HDR_LEN + plen;
    if (tot > 65535U || cap < tot) {
        return MB_ENOBUFS;
    }
    mb_be16_write(dst + 0U, sport);
    mb_be16_write(dst + 2U, dport);
    mb_be16_write(dst + 4U, (uint16_t)tot);
    mb_be16_write(dst + 6U, 0U);
    if (payload != nullptr && plen > 0U) {
        memcpy(dst + MB_UDP_HDR_LEN, payload, plen);
    }
    uint16_t cksum = mb_inet_pseudo6_cksum(src, dst6, MB_IPPROTO_UDP, dst, tot);
    mb_be16_write(dst + 6U, (cksum == 0U) ? 0xffffU : cksum);
    *out_len = tot;
    return MB_OK;
}

/* ---------------- TCP ---------------- */

mb_errno_t mb_parse_tcp(mb_span_t raw, mb_tcp_hdr_t *MB_NONNULL out,
                        mb_span_t *MB_NONNULL out_payload) {
    memset(out, 0, sizeof(*out));
    if (raw.ptr == nullptr || raw.len < MB_TCP_MIN_HDR_LEN) {
        return MB_EINVAL;
    }
    const uint8_t *p = (const uint8_t *)raw.ptr;
    uint8_t doff = (uint8_t)((p[12] >> 4) * 4U);
    if (doff < MB_TCP_MIN_HDR_LEN || doff > raw.len) {
        return MB_EINVAL;
    }
    out->src_port = mb_be16_read(p + 0U);
    out->dst_port = mb_be16_read(p + 2U);
    out->seq = mb_be32_read(p + 4U);
    out->ack = mb_be32_read(p + 8U);
    out->data_off = doff;
    out->flags = p[13];
    out->window = mb_be16_read(p + 14U);
    out->checksum = mb_be16_read(p + 16U);
    out->urg_ptr = mb_be16_read(p + 18U);

    size_t off = MB_TCP_MIN_HDR_LEN;
    while (off < doff) {
        uint8_t kind = p[off];
        if (kind == 0U) { /* EOL */
            break;
        }
        if (kind == 1U) { /* NOP */
            off++;
            continue;
        }
        if (off + 1U >= doff) {
            break;
        }
        uint8_t olen = p[off + 1U];
        if (olen < 2U || off + olen > doff) {
            break;
        }
        if (kind == 2U && olen == 4U) { /* MSS */
            out->has_mss = true;
            out->mss = mb_be16_read(p + off + 2U);
        } else if (kind == 3U && olen == 3U) { /* Window Scale */
            out->has_wscale = true;
            out->wscale = (p[off + 2U] > 14U) ? 14U : p[off + 2U];
        } else if (kind == 4U && olen == 2U) { /* SACK Permitted */
            out->sack_permitted = true;
        } else if (kind == 5U && olen >= 10U && ((olen - 2U) % 8U) == 0U) { /* SACK */
            size_t n = (size_t)(olen - 2U) / 8U;
            for (size_t i = 0U; i < n && out->nsack < MB_TCP_MAX_SACK_BLOCKS; i++) {
                out->sack[out->nsack].left = mb_be32_read(p + off + 2U + i * 8U);
                out->sack[out->nsack].right = mb_be32_read(p + off + 6U + i * 8U);
                out->nsack++;
            }
        } else if (kind == 8U && olen == 10U) { /* Timestamps */
            out->has_ts = true;
            out->ts_val = mb_be32_read(p + off + 2U);
            out->ts_ecr = mb_be32_read(p + off + 6U);
        }
        off += olen;
    }

    out_payload->ptr = p + doff;
    out_payload->len = raw.len - doff;
    return MB_OK;
}

mb_errno_t mb_write_tcp_hdr(uint8_t *MB_NONNULL dst, size_t cap, const mb_tcp_hdr_t *MB_NONNULL hdr,
                            size_t *MB_NONNULL out_len) {
    uint8_t opts[40];
    size_t olen = 0U;
    if (hdr->has_mss && olen + 4U <= sizeof(opts)) {
        opts[olen++] = 2U;
        opts[olen++] = 4U;
        mb_be16_write(opts + olen, hdr->mss);
        olen += 2U;
    }
    if (hdr->sack_permitted && olen + 2U <= sizeof(opts)) {
        opts[olen++] = 4U;
        opts[olen++] = 2U;
    }
    if (hdr->has_ts && olen + 10U <= sizeof(opts)) {
        opts[olen++] = 8U;
        opts[olen++] = 10U;
        mb_be32_write(opts + olen, hdr->ts_val);
        olen += 4U;
        mb_be32_write(opts + olen, hdr->ts_ecr);
        olen += 4U;
    }
    if (hdr->has_wscale && olen + 3U <= sizeof(opts)) {
        opts[olen++] = 1U;
        opts[olen++] = 3U;
        opts[olen++] = 3U;
        opts[olen++] = (hdr->wscale > 14U) ? 14U : hdr->wscale;
    }
    if (hdr->nsack > 0U) {
        uint8_t max_b = (uint8_t)((sizeof(opts) - olen >= 10U) ? ((sizeof(opts) - olen - 2U) / 8U) : 0U);
        uint8_t nb = (hdr->nsack < max_b) ? hdr->nsack : max_b;
        if (nb > MB_TCP_MAX_SACK_BLOCKS) {
            nb = (uint8_t)MB_TCP_MAX_SACK_BLOCKS;
        }
        if (nb > 0U) {
            opts[olen++] = 5U;
            opts[olen++] = (uint8_t)(2U + nb * 8U);
            for (uint8_t i = 0U; i < nb; i++) {
                mb_be32_write(opts + olen, hdr->sack[i].left);
                olen += 4U;
                mb_be32_write(opts + olen, hdr->sack[i].right);
                olen += 4U;
            }
        }
    }
    while ((olen & 3U) != 0U) {
        opts[olen++] = 1U; /* NOP pad to 32-bit boundary */
    }
    size_t hlen = MB_TCP_MIN_HDR_LEN + olen;
    if (cap < hlen) {
        return MB_ENOBUFS;
    }
    mb_be16_write(dst + 0U, hdr->src_port);
    mb_be16_write(dst + 2U, hdr->dst_port);
    mb_be32_write(dst + 4U, hdr->seq);
    mb_be32_write(dst + 8U, hdr->ack);
    dst[12] = (uint8_t)((hlen / 4U) << 4);
    dst[13] = hdr->flags;
    mb_be16_write(dst + 14U, hdr->window);
    mb_be16_write(dst + 16U, 0U); /* checksum computed by caller over full segment */
    mb_be16_write(dst + 18U, hdr->urg_ptr);
    if (olen > 0U) {
        memcpy(dst + MB_TCP_MIN_HDR_LEN, opts, olen);
    }
    *out_len = hlen;
    return MB_OK;
}

/* ---------------- Classic BPF Verifier & Evaluator ---------------- */

/* Standard FreeBSD <net/bpf.h> instruction encoding constants. */
constexpr uint16_t BPF_CLS_LD = 0x00U;
constexpr uint16_t BPF_CLS_LDX = 0x01U;
constexpr uint16_t BPF_CLS_ST = 0x02U;
constexpr uint16_t BPF_CLS_STX = 0x03U;
constexpr uint16_t BPF_CLS_ALU = 0x04U;
constexpr uint16_t BPF_CLS_JMP = 0x05U;
constexpr uint16_t BPF_CLS_RET = 0x06U;
constexpr uint16_t BPF_CLS_MISC = 0x07U;

bool mb_bpf_validate(const mb_bpf_insn_t *MB_NULLABLE insns, size_t count) {
    if (count == 0U || count > MB_BPF_MAX_INSNS || insns == nullptr) {
        return false;
    }
    for (size_t i = 0U; i < count; i++) {
        uint16_t code = insns[i].code;
        uint16_t cls = code & 0x07U;
        switch (cls) {
        case BPF_CLS_LD:
        case BPF_CLS_LDX: {
            uint16_t mode = code & 0xe0U;
            if (mode == 0x60U /* BPF_MEM */ && insns[i].k >= 16U) {
                return false;
            }
            break;
        }
        case BPF_CLS_ST:
        case BPF_CLS_STX:
            if (insns[i].k >= 16U) {
                return false;
            }
            break;
        case BPF_CLS_ALU: {
            uint16_t op = code & 0xf0U;
            uint16_t src = code & 0x08U;
            if ((op == 0x30U /* DIV */ || op == 0x90U /* MOD */) && src == 0U && insns[i].k == 0U) {
                return false;
            }
            break;
        }
        case BPF_CLS_JMP: {
            uint16_t op = code & 0xf0U;
            if (op == 0x00U /* JA */) {
                if (insns[i].k >= count - i - 1U) {
                    return false;
                }
            } else {
                if (i + 1U + insns[i].jt >= count || i + 1U + insns[i].jf >= count) {
                    return false;
                }
            }
            break;
        }
        case BPF_CLS_RET:
        case BPF_CLS_MISC:
            break;
        default:
            return false;
        }
    }
    return (insns[count - 1U].code & 0x07U) == BPF_CLS_RET;
}

uint32_t mb_bpf_eval(const mb_bpf_insn_t *MB_NULLABLE insns, size_t count, mb_span_t pkt,
                     uint32_t wire_len) {
    if (insns == nullptr || count == 0U) {
        return wire_len; /* No filter attached -> accept full packet */
    }
    const uint8_t *p = (const uint8_t *)pkt.ptr;
    size_t buflen = pkt.len;
    uint32_t A = 0U;
    uint32_t X = 0U;
    uint32_t mem[16] = {};

    for (size_t pc = 0U; pc < count;) {
        const mb_bpf_insn_t *in = &insns[pc];
        uint16_t code = in->code;
        uint16_t cls = code & 0x07U;
        uint16_t sz = code & 0x18U;
        uint16_t mode = code & 0xe0U;
        uint16_t op = code & 0xf0U;
        uint16_t src = code & 0x08U;

        if (cls == BPF_CLS_RET) {
            if ((code & 0x18U) == 0x10U /* BPF_A */) {
                return A;
            }
            return in->k;
        } else if (cls == BPF_CLS_LD) {
            if (mode == 0x00U /* IMM */) {
                A = in->k;
            } else if (mode == 0x60U /* MEM */) {
                A = (in->k < 16U) ? mem[in->k] : 0U;
            } else if (mode == 0x80U /* LEN */) {
                A = wire_len;
            } else if (mode == 0x20U /* ABS */ || mode == 0x40U /* IND */) {
                uint64_t off = (mode == 0x40U) ? ((uint64_t)X + (uint64_t)in->k) : (uint64_t)in->k;
                if (sz == 0x00U /* W */) {
                    if (p == nullptr || off + 4U > buflen) {
                        return 0U;
                    }
                    A = mb_be32_read(p + off);
                } else if (sz == 0x08U /* H */) {
                    if (p == nullptr || off + 2U > buflen) {
                        return 0U;
                    }
                    A = mb_be16_read(p + off);
                } else if (sz == 0x10U /* B */) {
                    if (p == nullptr || off + 1U > buflen) {
                        return 0U;
                    }
                    A = p[off];
                } else {
                    return 0U;
                }
            } else {
                return 0U;
            }
            pc++;
        } else if (cls == BPF_CLS_LDX) {
            if (mode == 0x00U /* IMM */) {
                X = in->k;
            } else if (mode == 0x60U /* MEM */) {
                X = (in->k < 16U) ? mem[in->k] : 0U;
            } else if (mode == 0x80U /* LEN */) {
                X = wire_len;
            } else if (mode == 0xa0U /* MSH */) {
                if (p == nullptr || (size_t)in->k >= buflen) {
                    return 0U;
                }
                X = (uint32_t)(p[in->k] & 0x0fU) << 2;
            } else {
                return 0U;
            }
            pc++;
        } else if (cls == BPF_CLS_ST) {
            if (in->k < 16U) {
                mem[in->k] = A;
            }
            pc++;
        } else if (cls == BPF_CLS_STX) {
            if (in->k < 16U) {
                mem[in->k] = X;
            }
            pc++;
        } else if (cls == BPF_CLS_ALU) {
            uint32_t rhs = (src != 0U) ? X : in->k;
            switch (op) {
            case 0x00U: /* ADD */
                A += rhs;
                break;
            case 0x10U: /* SUB */
                A -= rhs;
                break;
            case 0x20U: /* MUL */
                A *= rhs;
                break;
            case 0x30U: /* DIV */
                if (rhs == 0U) {
                    return 0U;
                }
                A /= rhs;
                break;
            case 0x40U: /* OR */
                A |= rhs;
                break;
            case 0x50U: /* AND */
                A &= rhs;
                break;
            case 0x60U: /* LSH */
                A <<= (rhs & 31U);
                break;
            case 0x70U: /* RSH */
                A >>= (rhs & 31U);
                break;
            case 0x80U: /* NEG */
                A = (uint32_t)(-(int32_t)A);
                break;
            case 0x90U: /* MOD */
                if (rhs == 0U) {
                    return 0U;
                }
                A %= rhs;
                break;
            case 0xa0U: /* XOR */
                A ^= rhs;
                break;
            default:
                return 0U;
            }
            pc++;
        } else if (cls == BPF_CLS_JMP) {
            if (op == 0x00U /* JA */) {
                pc += 1U + (size_t)in->k;
            } else {
                uint32_t rhs = (src != 0U) ? X : in->k;
                bool cond = false;
                switch (op) {
                case 0x10U: /* JEQ */
                    cond = (A == rhs);
                    break;
                case 0x20U: /* JGT */
                    cond = (A > rhs);
                    break;
                case 0x30U: /* JGE */
                    cond = (A >= rhs);
                    break;
                case 0x40U: /* JSET */
                    cond = ((A & rhs) != 0U);
                    break;
                default:
                    return 0U;
                }
                pc += 1U + (size_t)(cond ? in->jt : in->jf);
            }
        } else if (cls == BPF_CLS_MISC) {
            if ((code & 0xf8U) == 0x00U /* TAX */) {
                X = A;
            } else if ((code & 0xf8U) == 0x80U /* TXA */) {
                A = X;
            }
            pc++;
        } else {
            return 0U;
        }
    }
    return 0U;
}
