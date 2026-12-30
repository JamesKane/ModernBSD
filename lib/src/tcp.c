/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026, James R Kane */
/*
 * Layer 2 Pure C23 RFC 9293 TCP State Machine with pluggable NewReno & integer
 * CUBIC congestion control, Window Scaling, SACK, Timestamps, Karn/Jacobson RTO,
 * and OOO Reassembly (docs/lld/tcp.md). Zero raw-boundary lines, zero FP.
 */

#include <lib/tcp.h>
#include <mb/mem.h>

constexpr uint8_t TCP_OUR_WSCALE = 6U;
constexpr uint32_t TCP_RTO_MIN_MS = 200U;
constexpr uint32_t TCP_RTO_MAX_MS = 30000U;
constexpr uint32_t TCP_RTO_INIT_MS = 500U;
constexpr uint32_t TCP_DELACK_MS = 40U;
constexpr uint32_t TCP_TIMEWAIT_MS = 2000U; /* 2s MSL for fast port reuse */
constexpr uint8_t TCP_MAX_RETRIES = 12U;

static inline bool seq_lt(uint32_t a, uint32_t b) {
    return (int32_t)(a - b) < 0;
}
static inline bool seq_leq(uint32_t a, uint32_t b) {
    return (int32_t)(a - b) <= 0;
}
static inline bool seq_gt(uint32_t a, uint32_t b) {
    return (int32_t)(a - b) > 0;
}
static inline bool seq_geq(uint32_t a, uint32_t b) {
    return (int32_t)(a - b) >= 0;
}

static inline uint32_t u32_min(uint32_t a, uint32_t b) {
    return (a < b) ? a : b;
}
static inline uint32_t u32_max(uint32_t a, uint32_t b) {
    return (a > b) ? a : b;
}

/* Integer floor cube root (zero floating-point, exact for 64-bit inputs). */
static uint32_t u64_icbrt(uint64_t x) {
    if (x == 0ULL) {
        return 0U;
    }
    uint64_t lo = 1ULL;
    uint64_t hi = 2642245ULL; /* floor(cbrt(UINT64_MAX)) */
    while (lo < hi) {
        uint64_t mid = lo + (hi - lo + 1ULL) / 2ULL;
        uint64_t m3 = mid * mid * mid;
        if (m3 <= x) {
            lo = mid;
        } else {
            hi = mid - 1ULL;
        }
    }
    return (uint32_t)lo;
}

/* ---------------- Pluggable Congestion Control: NewReno ---------------- */

static void newreno_init(mb_tcp_cc_state_t *MB_NONNULL cc, uint32_t mss) {
    memset(cc, 0, sizeof(*cc));
    cc->cwnd = u32_max(10U * mss, 14600U); /* RFC 6928 IW10 */
    cc->ssthresh = MB_TCP_SND_CAP * 4U;
}

static void newreno_on_ack(mb_tcp_cc_state_t *MB_NONNULL cc, uint32_t acked_bytes, uint32_t rtt_ms,
                           uint64_t now_ms, uint32_t mss) {
    (void)rtt_ms;
    (void)now_ms;
    if (acked_bytes == 0U || mss == 0U) {
        return;
    }
    if (cc->cwnd < cc->ssthresh) {
        cc->cwnd += u32_min(acked_bytes, 2U * mss);
    } else {
        uint32_t inc = (uint32_t)(((uint64_t)mss * (uint64_t)acked_bytes) / u32_max(cc->cwnd, mss));
        cc->cwnd += u32_max(inc, 1U);
    }
    if (cc->cwnd > MB_TCP_SND_CAP * 4U) {
        cc->cwnd = MB_TCP_SND_CAP * 4U;
    }
}

static void newreno_on_congestion(mb_tcp_cc_state_t *MB_NONNULL cc, uint32_t flight_size,
                                  uint64_t now_ms, uint32_t mss) {
    (void)now_ms;
    cc->ssthresh = u32_max(flight_size / 2U, 2U * mss);
    cc->cwnd = cc->ssthresh;
}

static void newreno_on_timeout(mb_tcp_cc_state_t *MB_NONNULL cc, uint32_t mss) {
    cc->ssthresh = u32_max(cc->cwnd / 2U, 2U * mss);
    cc->cwnd = u32_max(mss, 536U);
}

const mb_tcp_cc_ops_t mb_tcp_cc_newreno = {
    .name = "newreno",
    .init = newreno_init,
    .on_ack = newreno_on_ack,
    .on_congestion = newreno_on_congestion,
    .on_timeout = newreno_on_timeout,
};

/* ---------------- Pluggable Congestion Control: RFC 9438 CUBIC (integer) ---------------- */

static void cubic_init(mb_tcp_cc_state_t *MB_NONNULL cc, uint32_t mss) {
    memset(cc, 0, sizeof(*cc));
    cc->cwnd = u32_max(10U * mss, 14600U);
    cc->ssthresh = MB_TCP_SND_CAP * 4U;
    cc->tcp_est_cwnd = cc->cwnd;
}

static void cubic_on_ack(mb_tcp_cc_state_t *MB_NONNULL cc, uint32_t acked_bytes, uint32_t rtt_ms,
                         uint64_t now_ms, uint32_t mss) {
    if (acked_bytes == 0U || mss == 0U) {
        return;
    }
    if (cc->cwnd < cc->ssthresh) {
        cc->cwnd += u32_min(acked_bytes, 2U * mss);
        cc->tcp_est_cwnd = cc->cwnd;
        return;
    }
    if (cc->epoch_start == 0ULL) {
        cc->epoch_start = now_ms;
        uint32_t cwnd_pkts = u32_max(cc->cwnd / mss, 1U);
        if (cc->w_max <= (cwnd_pkts << 10)) {
            cc->k_ms = 0U;
            cc->w_max = cwnd_pkts << 10;
        } else {
            /* K = cbrt((W_max - cwnd) / C), C = 0.4 => * 2.5 => * 5 / 2, K in ms (* 1000). */
            uint64_t diff_pkts = (uint64_t)((cc->w_max - (cwnd_pkts << 10)) >> 10);
            uint64_t scaled = (diff_pkts * 5ULL * 1000000000ULL) / 2ULL;
            cc->k_ms = u64_icbrt(scaled);
        }
        cc->tcp_est_cwnd = cc->cwnd;
    }

    uint64_t t_ms = (now_ms >= cc->epoch_start) ? (now_ms - cc->epoch_start) : 0ULL;
    uint64_t t_rtt_ms = t_ms + (uint64_t)u32_max(rtt_ms, 10U);
    uint64_t delta_ms = (t_rtt_ms > (uint64_t)cc->k_ms) ? (t_rtt_ms - (uint64_t)cc->k_ms)
                                                        : ((uint64_t)cc->k_ms - t_rtt_ms);
    if (delta_ms > 20000ULL) {
        delta_ms = 20000ULL;
    }
    /* C * delta^3 in MSS units: C = 4/10, delta in seconds = delta_ms / 1000 */
    uint64_t d3_pkts = (4ULL * delta_ms * delta_ms * delta_ms) / 10000000000ULL;
    uint64_t w_max_bytes = ((uint64_t)(cc->w_max >> 10)) * (uint64_t)mss;
    uint64_t d3_bytes = d3_pkts * (uint64_t)mss;
    uint64_t w_cubic = (t_rtt_ms >= (uint64_t)cc->k_ms)
                           ? (w_max_bytes + d3_bytes)
                           : ((w_max_bytes > d3_bytes) ? (w_max_bytes - d3_bytes) : (uint64_t)mss);

    /* RFC 9438 TCP-friendly estimator */
    uint32_t est_inc = (uint32_t)(((uint64_t)mss * (uint64_t)acked_bytes) /
                                  u32_max(cc->tcp_est_cwnd, mss));
    cc->tcp_est_cwnd += u32_max(est_inc, 1U);

    uint64_t target = (w_cubic > (uint64_t)cc->tcp_est_cwnd) ? w_cubic : (uint64_t)cc->tcp_est_cwnd;
    if (target > (uint64_t)cc->cwnd) {
        uint64_t diff = target - (uint64_t)cc->cwnd;
        uint32_t inc = (uint32_t)((diff * (uint64_t)mss) / u32_max(cc->cwnd, mss));
        cc->cwnd += u32_max(inc, 1U);
    } else {
        cc->cwnd += u32_max(mss / 100U, 1U);
    }
    if (cc->cwnd > MB_TCP_SND_CAP * 4U) {
        cc->cwnd = MB_TCP_SND_CAP * 4U;
    }
}

static void cubic_on_congestion(mb_tcp_cc_state_t *MB_NONNULL cc, uint32_t flight_size,
                                uint64_t now_ms, uint32_t mss) {
    (void)now_ms;
    cc->epoch_start = 0ULL;
    uint32_t cur_pkts = u32_max(flight_size / u32_max(mss, 1U), 2U);
    uint32_t w_cur = cur_pkts << 10;
    if (w_cur < cc->w_last_max) {
        /* Fast convergence: W_max = W_cur * (1 + beta) / 2 = W_cur * 0.85 */
        cc->w_last_max = w_cur;
        cc->w_max = (uint32_t)(((uint64_t)w_cur * 85ULL) / 100ULL);
    } else {
        cc->w_last_max = w_cur;
        cc->w_max = w_cur;
    }
    /* beta = 0.7 */
    cc->ssthresh = u32_max((uint32_t)(((uint64_t)flight_size * 7ULL) / 10ULL), 2U * mss);
    cc->cwnd = cc->ssthresh;
    cc->tcp_est_cwnd = cc->cwnd;
}

static void cubic_on_timeout(mb_tcp_cc_state_t *MB_NONNULL cc, uint32_t mss) {
    cc->epoch_start = 0ULL;
    cc->w_max = u32_max(cc->cwnd / u32_max(mss, 1U), 2U) << 10;
    cc->ssthresh = u32_max((uint32_t)(((uint64_t)cc->cwnd * 7ULL) / 10ULL), 2U * mss);
    cc->cwnd = u32_max(mss, 536U);
    cc->tcp_est_cwnd = cc->cwnd;
}

const mb_tcp_cc_ops_t mb_tcp_cc_cubic = {
    .name = "cubic",
    .init = cubic_init,
    .on_ack = cubic_on_ack,
    .on_congestion = cubic_on_congestion,
    .on_timeout = cubic_on_timeout,
};

const mb_tcp_cc_ops_t *MB_NULLABLE mb_tcp_cc_by_name(const char *MB_NONNULL name) {
    if (strcmp(name, "cubic") == 0) {
        return &mb_tcp_cc_cubic;
    }
    if (strcmp(name, "newreno") == 0) {
        return &mb_tcp_cc_newreno;
    }
    return nullptr;
}

/* ---------------- Internal Helpers ---------------- */

static uint16_t tcp_advertised_window(const mb_tcp_conn_t *MB_NONNULL c) {
    uint32_t avail = (c->rcv_len < MB_TCP_RCV_CAP) ? (uint32_t)(MB_TCP_RCV_CAP - c->rcv_len) : 0U;
    uint32_t scaled = c->wscale_enabled ? (avail >> c->rcv_wscale) : avail;
    if (scaled > 65535U) {
        scaled = 65535U;
    }
    return (uint16_t)scaled;
}

static void tcp_build_sack_blocks(const mb_tcp_conn_t *MB_NONNULL c, mb_tcp_hdr_t *MB_NONNULL hdr) {
    if (!c->sack_enabled || c->ooo_count == 0U) {
        return;
    }
    /* Collect up to 4 contiguous OOO runs as SACK blocks. */
    uint32_t lefts[MB_TCP_OOO_SLOTS];
    uint32_t rights[MB_TCP_OOO_SLOTS];
    size_t n = 0U;
    for (size_t i = 0U; i < MB_TCP_OOO_SLOTS; i++) {
        if (c->ooo[i].used && c->ooo[i].len > 0U) {
            lefts[n] = c->ooo[i].seq;
            rights[n] = c->ooo[i].seq + c->ooo[i].len;
            n++;
        }
    }
    if (n == 0U) {
        return;
    }
    /* Insertion sort by sequence number. */
    for (size_t i = 1U; i < n; i++) {
        uint32_t l = lefts[i];
        uint32_t r = rights[i];
        size_t j = i;
        while (j > 0U && seq_gt(lefts[j - 1U], l)) {
            lefts[j] = lefts[j - 1U];
            rights[j] = rights[j - 1U];
            j--;
        }
        lefts[j] = l;
        rights[j] = r;
    }
    /* Coalesce overlapping/adjacent intervals. */
    hdr->nsack = 0U;
    uint32_t cur_l = lefts[0];
    uint32_t cur_r = rights[0];
    for (size_t i = 1U; i < n; i++) {
        if (seq_leq(lefts[i], cur_r)) {
            if (seq_gt(rights[i], cur_r)) {
                cur_r = rights[i];
            }
        } else {
            if (hdr->nsack < MB_TCP_MAX_SACK_BLOCKS) {
                hdr->sack[hdr->nsack].left = cur_l;
                hdr->sack[hdr->nsack].right = cur_r;
                hdr->nsack++;
            }
            cur_l = lefts[i];
            cur_r = rights[i];
        }
    }
    if (hdr->nsack < MB_TCP_MAX_SACK_BLOCKS) {
        hdr->sack[hdr->nsack].left = cur_l;
        hdr->sack[hdr->nsack].right = cur_r;
        hdr->nsack++;
    }
}

static void tcp_emit_ctrl(mb_tcp_conn_t *MB_NONNULL c, uint8_t flags, uint32_t seq, uint32_t ack,
                          bool include_syn_opts, uint64_t now_ms, mb_tcp_emit_fn MB_NONNULL emit,
                          void *MB_NULLABLE ctx) {
    mb_tcp_hdr_t h = {};
    h.src_port = c->local_port;
    h.dst_port = c->remote_port;
    h.seq = seq;
    h.ack = ack;
    h.flags = flags;
    if (include_syn_opts) {
        /* RFC 7323: SYN window field is unscaled! */
        uint32_t raw_win = (c->rcv_len < MB_TCP_RCV_CAP) ? (uint32_t)(MB_TCP_RCV_CAP - c->rcv_len)
                                                         : 0U;
        h.window = (raw_win > 65535U) ? 65535U : (uint16_t)raw_win;
        h.has_mss = true;
        h.mss = c->mss;
        h.has_wscale = true;
        h.wscale = c->rcv_wscale;
        h.sack_permitted = true;
        h.has_ts = true;
        h.ts_val = (uint32_t)now_ms;
        h.ts_ecr = c->ts_recent;
    } else {
        h.window = tcp_advertised_window(c);
        if (c->ts_enabled) {
            h.has_ts = true;
            h.ts_val = (uint32_t)now_ms;
            h.ts_ecr = c->ts_recent;
        }
        if ((flags & MB_TCP_ACK) != 0U) {
            tcp_build_sack_blocks(c, &h);
        }
    }
    c->tx_segs++;
    if ((flags & MB_TCP_ACK) != 0U) {
        c->delack_deadline_ms = 0ULL;
        c->unacked_segs = 0U;
    }
    emit(ctx, &h, nullptr, 0U);
}

static void tcp_update_rtt(mb_tcp_conn_t *MB_NONNULL c, uint32_t sample_ms) {
    if (sample_ms == 0U) {
        sample_ms = 1U;
    }
    if (!c->rtt_valid) {
        c->srtt_ms = sample_ms << 3;
        c->rttvar_ms = sample_ms << 1;
        c->rtt_valid = true;
    } else {
        uint32_t srtt = c->srtt_ms >> 3;
        uint32_t diff = (sample_ms > srtt) ? (sample_ms - srtt) : (srtt - sample_ms);
        c->rttvar_ms = c->rttvar_ms - (c->rttvar_ms >> 2) + diff;
        c->srtt_ms = c->srtt_ms - (c->srtt_ms >> 3) + sample_ms;
    }
    uint32_t rto = (c->srtt_ms >> 3) + u32_max(c->rttvar_ms, 50U);
    if (rto < TCP_RTO_MIN_MS) {
        rto = TCP_RTO_MIN_MS;
    }
    if (rto > TCP_RTO_MAX_MS) {
        rto = TCP_RTO_MAX_MS;
    }
    c->rto_ms = rto;
}

static void tcp_snd_drop(mb_tcp_conn_t *MB_NONNULL c, size_t n) {
    if (n > c->snd_len) {
        n = c->snd_len;
    }
    c->snd_head = (c->snd_head + n) % MB_TCP_SND_CAP;
    c->snd_len -= n;
}

static size_t tcp_rcv_push(mb_tcp_conn_t *MB_NONNULL c, const uint8_t *MB_NONNULL src, size_t len) {
    size_t avail = MB_TCP_RCV_CAP - c->rcv_len;
    size_t take = (len < avail) ? len : avail;
    if (take == 0U) {
        return 0U;
    }
    size_t tail = (c->rcv_head + c->rcv_len) % MB_TCP_RCV_CAP;
    size_t first = MB_TCP_RCV_CAP - tail;
    if (first >= take) {
        memcpy(c->rcv_buf + tail, src, take);
    } else {
        memcpy(c->rcv_buf + tail, src, first);
        memcpy(c->rcv_buf, src + first, take - first);
    }
    c->rcv_len += take;
    c->rcv_nxt += (uint32_t)take;
    return take;
}

static void tcp_drain_ooo(mb_tcp_conn_t *MB_NONNULL c) {
    if (c->ooo_count == 0U) {
        return;
    }
    bool progressed = true;
    while (progressed) {
        progressed = false;
        for (size_t i = 0U; i < MB_TCP_OOO_SLOTS; i++) {
            mb_tcp_ooo_seg_t *s = &c->ooo[i];
            if (!s->used) {
                continue;
            }
            uint32_t seg_end = s->seq + s->len;
            if (seq_leq(seg_end, c->rcv_nxt)) {
                s->used = false;
                if (c->ooo_count > 0U) {
                    c->ooo_count--;
                }
                continue;
            }
            if (seq_leq(s->seq, c->rcv_nxt)) {
                uint32_t trim = c->rcv_nxt - s->seq;
                uint32_t rem = (uint32_t)s->len - trim;
                size_t pushed = tcp_rcv_push(c, s->data + trim, rem);
                if (pushed == rem) {
                    s->used = false;
                    if (c->ooo_count > 0U) {
                        c->ooo_count--;
                    }
                    progressed = true;
                } else if (pushed > 0U) {
                    uint32_t new_trim = trim + (uint32_t)pushed;
                    memmove(s->data, s->data + new_trim, s->len - new_trim);
                    s->seq = c->rcv_nxt;
                    s->len = (uint16_t)(s->len - new_trim);
                    progressed = true;
                }
            }
        }
    }
}

static void tcp_store_ooo(mb_tcp_conn_t *MB_NONNULL c, uint32_t seq, const uint8_t *MB_NONNULL data,
                          size_t len) {
    if (len == 0U || len > MB_TCP_OOO_SEG_CAP) {
        return;
    }
    /* Ignore duplicates already stored. */
    for (size_t i = 0U; i < MB_TCP_OOO_SLOTS; i++) {
        if (c->ooo[i].used && c->ooo[i].seq == seq && c->ooo[i].len >= len) {
            return;
        }
    }
    for (size_t i = 0U; i < MB_TCP_OOO_SLOTS; i++) {
        if (!c->ooo[i].used) {
            c->ooo[i].used = true;
            c->ooo_count++;
            c->ooo[i].seq = seq;
            c->ooo[i].len = (uint16_t)len;
            memcpy(c->ooo[i].data, data, len);
            return;
        }
    }
}

/* Transmit new data and/or FIN within min(snd_wnd, cwnd). */
static void tcp_output(mb_tcp_conn_t *MB_NONNULL c, uint64_t now_ms,
                       mb_tcp_emit_fn MB_NONNULL emit, void *MB_NULLABLE ctx) {
    if (c->state != MB_TCP_ESTABLISHED && c->state != MB_TCP_CLOSE_WAIT &&
        c->state != MB_TCP_FIN_WAIT_1) {
        return;
    }

    uint32_t eff_mss = c->mss;
    if (c->ts_enabled && eff_mss > 12U) {
        eff_mss -= 12U;
    }
    if (eff_mss < 64U) {
        eff_mss = 64U;
    }

    uint32_t win = u32_min(c->snd_wnd, c->cc.cwnd);

    for (uint32_t burst = 0U; burst < 32U; burst++) {
        uint32_t in_flight = c->snd_nxt - c->snd_una;
        if (in_flight >= c->snd_len) {
            break;
        }
        uint32_t unsent = (uint32_t)c->snd_len - in_flight;
        if (c->snd_wnd == 0U) {
            if (c->persist_deadline_ms == 0ULL) {
                c->persist_deadline_ms = now_ms + u32_max(c->rto_ms, 250U);
            }
            break;
        }
        c->persist_deadline_ms = 0ULL;
        if (in_flight >= win) {
            break;
        }
        uint32_t can_send = win - in_flight;
        uint32_t chunk = u32_min(unsent, u32_min(can_send, eff_mss));
        /* Zero-copy slice directly from snd_buf ring (supports 16 KiB loopback MSS). */
        size_t pos = (c->snd_head + in_flight) % MB_TCP_SND_CAP;
        size_t contig = MB_TCP_SND_CAP - pos;
        if (chunk > contig) {
            chunk = (uint32_t)contig;
        }
        /* Nagle: hold tiny sub-MSS write if unacked data is in flight and !nodelay. */
        if (!c->nodelay && chunk < eff_mss && chunk < contig && in_flight > 0U && !c->fin_queued) {
            break;
        }

        const uint8_t *seg_ptr = c->snd_buf + pos;
        bool send_fin = (c->fin_queued && !c->fin_sent && (in_flight + chunk == c->snd_len));

        mb_tcp_hdr_t h = {};
        h.src_port = c->local_port;
        h.dst_port = c->remote_port;
        h.seq = c->snd_nxt;
        h.ack = c->rcv_nxt;
        h.flags = MB_TCP_ACK | ((in_flight + chunk == c->snd_len) ? MB_TCP_PSH : 0U) |
                  (send_fin ? MB_TCP_FIN : 0U);
        h.window = tcp_advertised_window(c);
        if (c->ts_enabled) {
            h.has_ts = true;
            h.ts_val = (uint32_t)now_ms;
            h.ts_ecr = c->ts_recent;
        }
        tcp_build_sack_blocks(c, &h);

        c->snd_nxt += chunk;
        if (send_fin) {
            c->fin_sent = true;
            c->fin_seq = c->snd_nxt;
            c->snd_nxt += 1U;
            if (c->state == MB_TCP_ESTABLISHED) {
                c->state = MB_TCP_FIN_WAIT_1;
            } else if (c->state == MB_TCP_CLOSE_WAIT) {
                c->state = MB_TCP_LAST_ACK;
            }
        }
        if (seq_gt(c->snd_nxt, c->snd_max)) {
            c->snd_max = c->snd_nxt;
        }
        if (c->rtx_deadline_ms == 0ULL) {
            c->rtx_deadline_ms = now_ms + c->rto_ms;
        }
        c->delack_deadline_ms = 0ULL;
        c->unacked_segs = 0U;
        c->tx_segs++;
        emit(ctx, &h, seg_ptr, chunk);
    }

    /* Standalone FIN if send buffer is completely empty. */
    if (c->fin_queued && !c->fin_sent && c->snd_len == 0U) {
        c->fin_sent = true;
        c->fin_seq = c->snd_nxt;
        uint32_t seq = c->snd_nxt;
        c->snd_nxt += 1U;
        if (seq_gt(c->snd_nxt, c->snd_max)) {
            c->snd_max = c->snd_nxt;
        }
        if (c->state == MB_TCP_ESTABLISHED) {
            c->state = MB_TCP_FIN_WAIT_1;
        } else if (c->state == MB_TCP_CLOSE_WAIT) {
            c->state = MB_TCP_LAST_ACK;
        }
        if (c->rtx_deadline_ms == 0ULL) {
            c->rtx_deadline_ms = now_ms + c->rto_ms;
        }
        tcp_emit_ctrl(c, MB_TCP_FIN | MB_TCP_ACK, seq, c->rcv_nxt, false, now_ms, emit, ctx);
    }
}

static void tcp_retransmit_one(mb_tcp_conn_t *MB_NONNULL c, uint64_t now_ms,
                               mb_tcp_emit_fn MB_NONNULL emit, void *MB_NULLABLE ctx) {
    if (c->state == MB_TCP_SYN_SENT) {
        c->rtx_segs++;
        tcp_emit_ctrl(c, MB_TCP_SYN, c->iss, 0U, true, now_ms, emit, ctx);
        return;
    }
    if (c->state == MB_TCP_SYN_RECEIVED) {
        c->rtx_segs++;
        tcp_emit_ctrl(c, MB_TCP_SYN | MB_TCP_ACK, c->iss, c->rcv_nxt, true, now_ms, emit, ctx);
        return;
    }
    if (c->snd_len > 0U) {
        uint32_t eff_mss = c->mss;
        if (c->ts_enabled && eff_mss > 12U) {
            eff_mss -= 12U;
        }
        size_t pos = c->snd_head;
        size_t contig = MB_TCP_SND_CAP - pos;
        uint32_t chunk = u32_min((uint32_t)c->snd_len, u32_min(eff_mss, (uint32_t)contig));
        const uint8_t *seg_ptr = c->snd_buf + pos;
        mb_tcp_hdr_t h = {};
        h.src_port = c->local_port;
        h.dst_port = c->remote_port;
        h.seq = c->snd_una;
        h.ack = c->rcv_nxt;
        h.flags = MB_TCP_ACK | MB_TCP_PSH;
        if (c->fin_sent && chunk == c->snd_len) {
            h.flags |= MB_TCP_FIN;
        }
        h.window = tcp_advertised_window(c);
        if (c->ts_enabled) {
            h.has_ts = true;
            h.ts_val = (uint32_t)now_ms;
            h.ts_ecr = c->ts_recent;
        }
        tcp_build_sack_blocks(c, &h);
        c->tx_segs++;
        c->rtx_segs++;
        emit(ctx, &h, seg_ptr, chunk);
        return;
    }
    if (c->fin_sent && seq_leq(c->snd_una, c->fin_seq)) {
        c->rtx_segs++;
        tcp_emit_ctrl(c, MB_TCP_FIN | MB_TCP_ACK, c->fin_seq, c->rcv_nxt, false, now_ms, emit, ctx);
    }
}

/* ---------------- Public API ---------------- */

void mb_tcp_init(mb_tcp_conn_t *MB_NONNULL c, uint16_t local_port, uint16_t remote_port,
                 uint32_t iss, uint16_t mss, const mb_tcp_cc_ops_t *MB_NULLABLE cc_ops) {
    /* Zero control metadata only; avoid zeroing 256+ KiB of ring/OOO payload buffers. */
    memset(c, 0, offsetof(mb_tcp_conn_t, snd_buf));
    c->snd_head = 0U;
    c->snd_len = 0U;
    c->rcv_head = 0U;
    c->rcv_len = 0U;
    c->ooo_count = 0U;
    for (size_t i = 0U; i < MB_TCP_OOO_SLOTS; i++) {
        c->ooo[i].used = false;
    }
    c->tx_segs = 0ULL;
    c->rx_segs = 0ULL;
    c->rtx_segs = 0ULL;
    c->state = MB_TCP_CLOSED;
    c->local_port = local_port;
    c->remote_port = remote_port;
    c->iss = iss;
    c->snd_una = iss;
    c->snd_nxt = iss;
    c->snd_max = iss;
    c->snd_wnd = 65535U;
    c->mss = (mss >= 536U && mss <= 16384U) ? mss : 1460U;
    c->rcv_wscale = TCP_OUR_WSCALE;
    c->rto_ms = TCP_RTO_INIT_MS;
    c->cc_ops = (cc_ops != nullptr) ? cc_ops : &mb_tcp_cc_cubic;
    c->cc_ops->init(&c->cc, c->mss);
}

void mb_tcp_connect(mb_tcp_conn_t *MB_NONNULL c, uint64_t now_ms, mb_tcp_emit_fn MB_NONNULL emit,
                    void *MB_NULLABLE ctx) {
    c->state = MB_TCP_SYN_SENT;
    c->snd_una = c->iss;
    c->snd_nxt = c->iss + 1U;
    c->snd_max = c->snd_nxt;
    c->rtx_retries = 0U;
    c->rtx_deadline_ms = now_ms + c->rto_ms;
    c->last_rx_ms = now_ms;
    tcp_emit_ctrl(c, MB_TCP_SYN, c->iss, 0U, true, now_ms, emit, ctx);
}

void mb_tcp_accept_syn(mb_tcp_conn_t *MB_NONNULL c, const mb_tcp_hdr_t *MB_NONNULL syn_hdr,
                       uint64_t now_ms, mb_tcp_emit_fn MB_NONNULL emit, void *MB_NULLABLE ctx) {
    c->irs = syn_hdr->seq;
    c->rcv_nxt = syn_hdr->seq + 1U;
    c->snd_wnd = syn_hdr->window;
    if (syn_hdr->has_mss && syn_hdr->mss >= 536U && syn_hdr->mss < c->mss) {
        c->mss = syn_hdr->mss;
    }
    if (syn_hdr->has_wscale) {
        c->wscale_enabled = true;
        c->snd_wscale = syn_hdr->wscale;
    }
    if (syn_hdr->sack_permitted) {
        c->sack_enabled = true;
    }
    if (syn_hdr->has_ts) {
        c->ts_enabled = true;
        c->ts_recent = syn_hdr->ts_val;
    }
    c->cc_ops->init(&c->cc, c->mss);
    c->state = MB_TCP_SYN_RECEIVED;
    c->snd_una = c->iss;
    c->snd_nxt = c->iss + 1U;
    c->snd_max = c->snd_nxt;
    c->rtx_retries = 0U;
    c->rtx_deadline_ms = now_ms + c->rto_ms;
    c->last_rx_ms = now_ms;
    tcp_emit_ctrl(c, MB_TCP_SYN | MB_TCP_ACK, c->iss, c->rcv_nxt, true, now_ms, emit, ctx);
}

void mb_tcp_input(mb_tcp_conn_t *MB_NONNULL c, const mb_tcp_hdr_t *MB_NONNULL hdr,
                  mb_span_t payload, uint64_t now_ms, mb_tcp_emit_fn MB_NONNULL emit,
                  void *MB_NULLABLE ctx) {
    c->rx_segs++;
    c->last_rx_ms = now_ms;

    if (c->state == MB_TCP_CLOSED) {
        if ((hdr->flags & MB_TCP_RST) == 0U) {
            if ((hdr->flags & MB_TCP_ACK) != 0U) {
                tcp_emit_ctrl(c, MB_TCP_RST, hdr->ack, 0U, false, now_ms, emit, ctx);
            } else {
                uint32_t slen = (uint32_t)payload.len + (((hdr->flags & MB_TCP_SYN) != 0U) ? 1U : 0U) +
                                (((hdr->flags & MB_TCP_FIN) != 0U) ? 1U : 0U);
                tcp_emit_ctrl(c, MB_TCP_RST | MB_TCP_ACK, 0U, hdr->seq + slen, false, now_ms, emit,
                              ctx);
            }
        }
        return;
    }

    /* Handle SYN_SENT state (active open). */
    if (c->state == MB_TCP_SYN_SENT) {
        if ((hdr->flags & MB_TCP_RST) != 0U) {
            if ((hdr->flags & MB_TCP_ACK) != 0U && hdr->ack == c->snd_nxt) {
                c->rst_rcvd = true;
                c->state = MB_TCP_CLOSED;
                c->rtx_deadline_ms = 0ULL;
            }
            return;
        }
        if ((hdr->flags & (MB_TCP_SYN | MB_TCP_ACK)) == (MB_TCP_SYN | MB_TCP_ACK) &&
            hdr->ack == c->snd_nxt) {
            c->irs = hdr->seq;
            c->rcv_nxt = hdr->seq + 1U;
            c->snd_una = hdr->ack;
            c->snd_wnd = hdr->window;
            if (hdr->has_mss && hdr->mss >= 536U && hdr->mss < c->mss) {
                c->mss = hdr->mss;
            }
            if (hdr->has_wscale) {
                c->wscale_enabled = true;
                c->snd_wscale = hdr->wscale;
            }
            if (hdr->sack_permitted) {
                c->sack_enabled = true;
            }
            if (hdr->has_ts) {
                c->ts_enabled = true;
                c->ts_recent = hdr->ts_val;
                if (hdr->ts_ecr != 0U && (uint32_t)now_ms >= hdr->ts_ecr) {
                    tcp_update_rtt(c, (uint32_t)now_ms - hdr->ts_ecr);
                }
            }
            c->cc_ops->init(&c->cc, c->mss);
            c->state = MB_TCP_ESTABLISHED;
            c->rtx_deadline_ms = 0ULL;
            c->rtx_retries = 0U;
            tcp_emit_ctrl(c, MB_TCP_ACK, c->snd_nxt, c->rcv_nxt, false, now_ms, emit, ctx);
            tcp_output(c, now_ms, emit, ctx);
        }
        return;
    }

    /* RST validation for synchronized states. */
    if ((hdr->flags & MB_TCP_RST) != 0U) {
        if (seq_geq(hdr->seq, c->rcv_nxt) && seq_lt(hdr->seq, c->rcv_nxt + MB_TCP_RCV_CAP + 1U)) {
            c->rst_rcvd = true;
            c->state = MB_TCP_CLOSED;
            c->rtx_deadline_ms = 0ULL;
            c->delack_deadline_ms = 0ULL;
        }
        return;
    }

    if (c->ts_enabled && hdr->has_ts && seq_leq(hdr->seq, c->rcv_nxt)) {
        c->ts_recent = hdr->ts_val;
    }

    /* Process ACK field. */
    bool need_ack = false;
    if ((hdr->flags & MB_TCP_ACK) != 0U) {
        uint32_t scaled_wnd = c->wscale_enabled ? ((uint32_t)hdr->window << c->snd_wscale)
                                                : (uint32_t)hdr->window;
        if (c->state == MB_TCP_SYN_RECEIVED) {
            if (hdr->ack == c->snd_nxt) {
                c->snd_una = hdr->ack;
                c->snd_wnd = scaled_wnd;
                c->state = MB_TCP_ESTABLISHED;
                c->rtx_deadline_ms = 0ULL;
                c->rtx_retries = 0U;
                if (c->ts_enabled && hdr->has_ts && hdr->ts_ecr != 0U &&
                    (uint32_t)now_ms >= hdr->ts_ecr) {
                    tcp_update_rtt(c, (uint32_t)now_ms - hdr->ts_ecr);
                }
            } else {
                tcp_emit_ctrl(c, MB_TCP_RST, hdr->ack, 0U, false, now_ms, emit, ctx);
                return;
            }
        } else if (seq_gt(hdr->ack, c->snd_una) && seq_leq(hdr->ack, c->snd_max)) {
            uint32_t acked = hdr->ack - c->snd_una;
            uint32_t data_acked = acked;
            if (c->fin_sent && seq_gt(hdr->ack, c->fin_seq)) {
                data_acked = (c->fin_seq >= c->snd_una) ? (c->fin_seq - c->snd_una) : 0U;
            }
            if (data_acked > 0U) {
                tcp_snd_drop(c, data_acked);
            }
            c->snd_una = hdr->ack;
            if (seq_gt(c->snd_una, c->snd_nxt)) {
                c->snd_nxt = c->snd_una;
            }
            c->snd_wnd = scaled_wnd;
            c->dup_acks = 0U;
            c->rtx_retries = 0U;

            if (c->ts_enabled && hdr->has_ts && hdr->ts_ecr != 0U &&
                (uint32_t)now_ms >= hdr->ts_ecr) {
                tcp_update_rtt(c, (uint32_t)now_ms - hdr->ts_ecr);
            }
            if (c->in_recovery && seq_geq(c->snd_una, c->recover_seq)) {
                c->in_recovery = false;
            }
            uint32_t cur_rtt = c->rtt_valid ? (c->srtt_ms >> 3) : 50U;
            c->cc_ops->on_ack(&c->cc, data_acked, cur_rtt, now_ms, c->mss);

            if (c->snd_una == c->snd_max) {
                c->rtx_deadline_ms = 0ULL;
            } else {
                c->rtx_deadline_ms = now_ms + c->rto_ms;
            }

            /* Check FIN acknowledgement state transitions. */
            if (c->fin_sent && seq_gt(c->snd_una, c->fin_seq)) {
                if (c->state == MB_TCP_FIN_WAIT_1) {
                    c->state = MB_TCP_FIN_WAIT_2;
                } else if (c->state == MB_TCP_CLOSING) {
                    c->state = MB_TCP_TIME_WAIT;
                    c->timewait_deadline_ms = now_ms + TCP_TIMEWAIT_MS;
                } else if (c->state == MB_TCP_LAST_ACK) {
                    c->state = MB_TCP_CLOSED;
                    c->rtx_deadline_ms = 0ULL;
                    return;
                }
            }
        } else if (hdr->ack == c->snd_una) {
            bool wnd_changed = (scaled_wnd != c->snd_wnd);
            c->snd_wnd = scaled_wnd;
            if (payload.len == 0U && (hdr->flags & MB_TCP_FIN) == 0U && !wnd_changed &&
                seq_lt(c->snd_una, c->snd_max)) {
                c->dup_acks++;
                if (c->dup_acks == 3U) {
                    uint32_t flight = c->snd_max - c->snd_una;
                    if (!c->in_recovery) {
                        c->in_recovery = true;
                        c->recover_seq = c->snd_max;
                        c->cc_ops->on_congestion(&c->cc, flight, now_ms, c->mss);
                    }
                    tcp_retransmit_one(c, now_ms, emit, ctx);
                    c->rtx_deadline_ms = now_ms + c->rto_ms;
                } else if (c->dup_acks > 3U && c->in_recovery) {
                    c->cc.cwnd += c->mss;
                }
            }
        }
    }

    /* Duplicate SYN-ACK in ESTABLISHED: resend ACK. */
    if ((hdr->flags & MB_TCP_SYN) != 0U) {
        need_ack = true;
    }

    /* Process payload bytes (in-order or out-of-order). */
    if (payload.len > 0U && payload.ptr != nullptr &&
        (c->state == MB_TCP_ESTABLISHED || c->state == MB_TCP_FIN_WAIT_1 ||
         c->state == MB_TCP_FIN_WAIT_2)) {
        const uint8_t *pdata = (const uint8_t *)payload.ptr;
        uint32_t seg_seq = hdr->seq;
        uint32_t seg_end = seg_seq + (uint32_t)payload.len;

        if (seq_leq(seg_end, c->rcv_nxt)) {
            /* Pure duplicate segment: immediately ACK so sender advances. */
            need_ack = true;
        } else if (seq_leq(seg_seq, c->rcv_nxt)) {
            uint32_t trim = c->rcv_nxt - seg_seq;
            size_t rem = payload.len - trim;
            (void)tcp_rcv_push(c, pdata + trim, rem);
            tcp_drain_ooo(c);
            c->unacked_segs++;
            if (c->unacked_segs >= 2U || (hdr->flags & MB_TCP_PSH) != 0U) {
                need_ack = true;
            } else if (c->delack_deadline_ms == 0ULL) {
                c->delack_deadline_ms = now_ms + TCP_DELACK_MS;
            }
        } else if (seq_lt(seg_seq, c->rcv_nxt + MB_TCP_RCV_CAP)) {
            /* Out-of-order segment within receive window: queue & send immediate dup ACK + SACK! */
            tcp_store_ooo(c, seg_seq, pdata, payload.len);
            need_ack = true;
        } else {
            need_ack = true;
        }
    }

    /* Process FIN if it falls at rcv_nxt. */
    if ((hdr->flags & MB_TCP_FIN) != 0U) {
        uint32_t fin_pos = hdr->seq + (uint32_t)payload.len;
        if (fin_pos == c->rcv_nxt) {
            c->rcv_nxt += 1U;
            c->peer_fin_rcvd = true;
            need_ack = true;
            if (c->state == MB_TCP_ESTABLISHED || c->state == MB_TCP_SYN_RECEIVED) {
                c->state = MB_TCP_CLOSE_WAIT;
            } else if (c->state == MB_TCP_FIN_WAIT_1) {
                c->state = MB_TCP_CLOSING;
            } else if (c->state == MB_TCP_FIN_WAIT_2) {
                c->state = MB_TCP_TIME_WAIT;
                c->timewait_deadline_ms = now_ms + TCP_TIMEWAIT_MS;
            } else if (c->state == MB_TCP_TIME_WAIT) {
                c->timewait_deadline_ms = now_ms + TCP_TIMEWAIT_MS;
            }
        } else {
            need_ack = true;
        }
    }

    /* Try to transmit queued data (piggybacks ACK if any segment goes out). */
    uint64_t tx_before = c->tx_segs;
    tcp_output(c, now_ms, emit, ctx);
    if (need_ack && c->tx_segs == tx_before) {
        tcp_emit_ctrl(c, MB_TCP_ACK, c->snd_nxt, c->rcv_nxt, false, now_ms, emit, ctx);
    }
}

size_t mb_tcp_send(mb_tcp_conn_t *MB_NONNULL c, const uint8_t *MB_NONNULL data, size_t len,
                   uint64_t now_ms, mb_tcp_emit_fn MB_NONNULL emit, void *MB_NULLABLE ctx) {
    if (c->fin_queued || (c->state != MB_TCP_ESTABLISHED && c->state != MB_TCP_CLOSE_WAIT &&
                          c->state != MB_TCP_SYN_SENT && c->state != MB_TCP_SYN_RECEIVED)) {
        return 0U;
    }
    size_t avail = MB_TCP_SND_CAP - c->snd_len;
    size_t take = (len < avail) ? len : avail;
    if (take > 0U) {
        size_t tail = (c->snd_head + c->snd_len) % MB_TCP_SND_CAP;
        size_t first = MB_TCP_SND_CAP - tail;
        if (first >= take) {
            memcpy(c->snd_buf + tail, data, take);
        } else {
            memcpy(c->snd_buf + tail, data, first);
            memcpy(c->snd_buf, data + first, take - first);
        }
        c->snd_len += take;
    }
    tcp_output(c, now_ms, emit, ctx);
    return take;
}

size_t mb_tcp_recv(mb_tcp_conn_t *MB_NONNULL c, uint8_t *MB_NONNULL buf, size_t cap, bool peek,
                   uint64_t now_ms, mb_tcp_emit_fn MB_NONNULL emit, void *MB_NULLABLE ctx) {
    size_t avail = c->rcv_len;
    size_t take = (cap < avail) ? cap : avail;
    if (take == 0U) {
        return 0U;
    }
    uint16_t old_win = tcp_advertised_window(c);
    size_t first = MB_TCP_RCV_CAP - c->rcv_head;
    if (first >= take) {
        memcpy(buf, c->rcv_buf + c->rcv_head, take);
    } else {
        memcpy(buf, c->rcv_buf + c->rcv_head, first);
        memcpy(buf + first, c->rcv_buf, take - first);
    }
    if (!peek) {
        size_t old_avail = (c->rcv_len < MB_TCP_RCV_CAP) ? (MB_TCP_RCV_CAP - c->rcv_len) : 0U;
        c->rcv_head = (c->rcv_head + take) % MB_TCP_RCV_CAP;
        c->rcv_len -= take;
        tcp_drain_ooo(c);
        size_t new_avail = (c->rcv_len < MB_TCP_RCV_CAP) ? (MB_TCP_RCV_CAP - c->rcv_len) : 0U;
        uint16_t new_win = tcp_advertised_window(c);
        /* Send immediate window update ACK whenever receive window opens substantially
         * or crosses above 2*MSS from a constrained state (eliminates loopback stalls). */
        bool big_open = (old_avail < (size_t)c->mss * 2U) ||
                        (new_avail > old_avail && (new_avail - old_avail) >= (MB_TCP_RCV_CAP / 4U));
        if (big_open && new_win > old_win &&
            (c->state == MB_TCP_ESTABLISHED || c->state == MB_TCP_FIN_WAIT_1 ||
             c->state == MB_TCP_FIN_WAIT_2)) {
            tcp_emit_ctrl(c, MB_TCP_ACK, c->snd_nxt, c->rcv_nxt, false, now_ms, emit, ctx);
        }
    }
    return take;
}

void mb_tcp_shutdown_wr(mb_tcp_conn_t *MB_NONNULL c, uint64_t now_ms,
                        mb_tcp_emit_fn MB_NONNULL emit, void *MB_NULLABLE ctx) {
    if (c->state == MB_TCP_CLOSED || c->state == MB_TCP_TIME_WAIT) {
        return;
    }
    if (c->state == MB_TCP_SYN_SENT || c->state == MB_TCP_LISTEN) {
        c->state = MB_TCP_CLOSED;
        c->rtx_deadline_ms = 0ULL;
        return;
    }
    c->fin_queued = true;
    tcp_output(c, now_ms, emit, ctx);
}

void mb_tcp_abort(mb_tcp_conn_t *MB_NONNULL c, uint64_t now_ms, mb_tcp_emit_fn MB_NONNULL emit,
                  void *MB_NULLABLE ctx) {
    if (c->state != MB_TCP_CLOSED && c->state != MB_TCP_LISTEN) {
        tcp_emit_ctrl(c, MB_TCP_RST | MB_TCP_ACK, c->snd_nxt, c->rcv_nxt, false, now_ms, emit, ctx);
    }
    c->state = MB_TCP_CLOSED;
    c->rtx_deadline_ms = 0ULL;
    c->delack_deadline_ms = 0ULL;
    c->persist_deadline_ms = 0ULL;
}

void mb_tcp_tick(mb_tcp_conn_t *MB_NONNULL c, uint64_t now_ms, mb_tcp_emit_fn MB_NONNULL emit,
                 void *MB_NULLABLE ctx) {
    if (c->state == MB_TCP_CLOSED || c->state == MB_TCP_LISTEN) {
        return;
    }
    if (c->state == MB_TCP_TIME_WAIT) {
        if (c->timewait_deadline_ms != 0ULL && now_ms >= c->timewait_deadline_ms) {
            c->state = MB_TCP_CLOSED;
        }
        return;
    }
    if (c->delack_deadline_ms != 0ULL && now_ms >= c->delack_deadline_ms) {
        tcp_emit_ctrl(c, MB_TCP_ACK, c->snd_nxt, c->rcv_nxt, false, now_ms, emit, ctx);
    }
    if (c->persist_deadline_ms != 0ULL && now_ms >= c->persist_deadline_ms) {
        if (c->snd_wnd == 0U && c->snd_len > 0U) {
            /* Zero-window probe (1 byte at snd_una - 1 or snd_nxt). */
            tcp_emit_ctrl(c, MB_TCP_ACK, c->snd_una - 1U, c->rcv_nxt, false, now_ms, emit, ctx);
            c->persist_deadline_ms = now_ms + 500U;
        } else {
            c->persist_deadline_ms = 0ULL;
        }
    }
    if (c->rtx_deadline_ms != 0ULL && now_ms >= c->rtx_deadline_ms) {
        if (c->rtx_retries >= TCP_MAX_RETRIES) {
            c->timed_out = true;
            c->state = MB_TCP_CLOSED;
            c->rtx_deadline_ms = 0ULL;
            return;
        }
        c->rtx_retries++;
        c->cc_ops->on_timeout(&c->cc, c->mss);
        c->in_recovery = false;
        c->dup_acks = 0U;
        /* Reset snd_nxt to snd_una on RTO? Keep snd_max, retransmit oldest unacked segment! */
        tcp_retransmit_one(c, now_ms, emit, ctx);
        c->rto_ms = u32_min(c->rto_ms * 2U, TCP_RTO_MAX_MS);
        c->rtx_deadline_ms = now_ms + c->rto_ms;
    }
}

size_t mb_tcp_snd_space(const mb_tcp_conn_t *MB_NONNULL c) {
    if (c->fin_queued || c->state == MB_TCP_CLOSED || c->state == MB_TCP_TIME_WAIT) {
        return 0U;
    }
    return (c->snd_len < MB_TCP_SND_CAP) ? (MB_TCP_SND_CAP - c->snd_len) : 0U;
}

size_t mb_tcp_rcv_avail(const mb_tcp_conn_t *MB_NONNULL c) {
    return c->rcv_len;
}

bool mb_tcp_can_recv_eof(const mb_tcp_conn_t *MB_NONNULL c) {
    return (c->rcv_len == 0U) &&
           (c->peer_fin_rcvd || c->rst_rcvd || c->timed_out || c->state == MB_TCP_CLOSED ||
            c->state == MB_TCP_CLOSE_WAIT || c->state == MB_TCP_TIME_WAIT);
}

bool mb_tcp_is_closed(const mb_tcp_conn_t *MB_NONNULL c) {
    return c->state == MB_TCP_CLOSED;
}
