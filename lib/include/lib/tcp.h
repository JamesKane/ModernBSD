/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026, James R Kane */
/*
 * Layer 2 Pure C23 RFC 9293 TCP State Machine with pluggable Congestion Control
 * (NewReno & fixed-point CUBIC), Window Scaling, SACK, Timestamps, Karn/Jacobson
 * RTO, and Out-of-Order Reassembly (docs/lld/tcp.md). Zero raw-boundary lines,
 * zero floating-point operations, host-testable and fuzzable.
 */

#ifndef MB_LIB_TCP_H
#define MB_LIB_TCP_H

#include <lib/netparse.h>
#include <mb/types.h>

enum mb_tcp_state : uint8_t {
    MB_TCP_CLOSED = 0,
    MB_TCP_LISTEN = 1,
    MB_TCP_SYN_SENT = 2,
    MB_TCP_SYN_RECEIVED = 3,
    MB_TCP_ESTABLISHED = 4,
    MB_TCP_FIN_WAIT_1 = 5,
    MB_TCP_FIN_WAIT_2 = 6,
    MB_TCP_CLOSE_WAIT = 7,
    MB_TCP_CLOSING = 8,
    MB_TCP_LAST_ACK = 9,
    MB_TCP_TIME_WAIT = 10,
};

constexpr size_t MB_TCP_SND_CAP = 131072U;
constexpr size_t MB_TCP_RCV_CAP = 131072U;
constexpr size_t MB_TCP_OOO_SLOTS = 32U;
constexpr size_t MB_TCP_OOO_SEG_CAP = 1500U;

typedef struct mb_tcp_cc_state {
    uint32_t cwnd;         /* bytes */
    uint32_t ssthresh;     /* bytes */
    uint32_t w_max;        /* CUBIC W_max in MSS units (scaled << 10) */
    uint32_t w_last_max;   /* CUBIC fast convergence */
    uint32_t k_ms;         /* CUBIC K in milliseconds */
    uint64_t epoch_start;  /* CUBIC epoch start time (ms) */
    uint32_t ack_cnt;      /* byte accumulator for congestion avoidance */
    uint32_t tcp_est_cwnd; /* CUBIC TCP-friendly window estimate (bytes) */
} mb_tcp_cc_state_t;

typedef struct mb_tcp_cc_ops {
    const char *MB_NONNULL name;
    void (*MB_NONNULL init)(mb_tcp_cc_state_t *MB_NONNULL cc, uint32_t mss);
    void (*MB_NONNULL on_ack)(mb_tcp_cc_state_t *MB_NONNULL cc, uint32_t acked_bytes,
                              uint32_t rtt_ms, uint64_t now_ms, uint32_t mss);
    void (*MB_NONNULL on_congestion)(mb_tcp_cc_state_t *MB_NONNULL cc, uint32_t flight_size,
                                     uint64_t now_ms, uint32_t mss);
    void (*MB_NONNULL on_timeout)(mb_tcp_cc_state_t *MB_NONNULL cc, uint32_t mss);
} mb_tcp_cc_ops_t;

extern const mb_tcp_cc_ops_t mb_tcp_cc_newreno;
extern const mb_tcp_cc_ops_t mb_tcp_cc_cubic;

typedef struct {
    bool used;
    uint32_t seq;
    uint16_t len;
    uint8_t data[MB_TCP_OOO_SEG_CAP];
} mb_tcp_ooo_seg_t;

typedef void (*mb_tcp_emit_fn)(void *MB_NULLABLE ctx, const mb_tcp_hdr_t *MB_NONNULL hdr,
                               const uint8_t *MB_NULLABLE payload, size_t len);

typedef struct mb_tcp_conn {
    enum mb_tcp_state state;
    uint16_t local_port;
    uint16_t remote_port;

    /* Sequence numbers */
    uint32_t iss;
    uint32_t snd_una;
    uint32_t snd_nxt;
    uint32_t snd_max;
    uint32_t snd_wnd; /* scaled bytes */
    uint32_t irs;
    uint32_t rcv_nxt;

    /* Negotiated options */
    uint16_t mss;
    uint8_t snd_wscale;
    uint8_t rcv_wscale;
    bool wscale_enabled;
    bool sack_enabled;
    bool ts_enabled;
    uint32_t ts_recent;
    bool nodelay;

    /* Congestion control */
    const mb_tcp_cc_ops_t *MB_NONNULL cc_ops;
    mb_tcp_cc_state_t cc;
    uint8_t dup_acks;
    bool in_recovery;
    uint32_t recover_seq;

    /* RTO & Timers (all in ms) */
    uint32_t srtt_ms;    /* scaled << 3 */
    uint32_t rttvar_ms;  /* scaled << 2 */
    uint32_t rto_ms;
    bool rtt_valid;
    uint64_t rtx_deadline_ms;
    uint8_t rtx_retries;
    uint64_t delack_deadline_ms;
    uint8_t unacked_segs;
    uint64_t timewait_deadline_ms;
    uint64_t persist_deadline_ms;
    uint64_t last_rx_ms;

    /* Shutdown & error flags */
    bool fin_queued; /* User called shutdown(SHUT_WR) / close() */
    bool fin_sent;
    uint32_t fin_seq;
    bool peer_fin_rcvd;
    bool rst_rcvd;
    bool timed_out;

    /* Send ring buffer (bytes starting at snd_una, length snd_len) */
    uint8_t snd_buf[MB_TCP_SND_CAP];
    size_t snd_head;
    size_t snd_len;

    /* Receive ring buffer (in-order unread bytes) */
    uint8_t rcv_buf[MB_TCP_RCV_CAP];
    size_t rcv_head;
    size_t rcv_len;

    /* Out-of-order reassembly queue */
    uint8_t ooo_count;
    mb_tcp_ooo_seg_t ooo[MB_TCP_OOO_SLOTS];

    /* Diagnostics / stats */
    uint64_t tx_segs;
    uint64_t rx_segs;
    uint64_t rtx_segs;
} mb_tcp_conn_t;

const mb_tcp_cc_ops_t *MB_NULLABLE mb_tcp_cc_by_name(const char *MB_NONNULL name);

void mb_tcp_init(mb_tcp_conn_t *MB_NONNULL c, uint16_t local_port, uint16_t remote_port,
                 uint32_t iss, uint16_t mss, const mb_tcp_cc_ops_t *MB_NULLABLE cc_ops);

void mb_tcp_connect(mb_tcp_conn_t *MB_NONNULL c, uint64_t now_ms, mb_tcp_emit_fn MB_NONNULL emit,
                    void *MB_NULLABLE ctx);

void mb_tcp_accept_syn(mb_tcp_conn_t *MB_NONNULL c, const mb_tcp_hdr_t *MB_NONNULL syn_hdr,
                       uint64_t now_ms, mb_tcp_emit_fn MB_NONNULL emit, void *MB_NULLABLE ctx);

void mb_tcp_input(mb_tcp_conn_t *MB_NONNULL c, const mb_tcp_hdr_t *MB_NONNULL hdr,
                  mb_span_t payload, uint64_t now_ms, mb_tcp_emit_fn MB_NONNULL emit,
                  void *MB_NULLABLE ctx);

size_t mb_tcp_send(mb_tcp_conn_t *MB_NONNULL c, const uint8_t *MB_NONNULL data, size_t len,
                   uint64_t now_ms, mb_tcp_emit_fn MB_NONNULL emit, void *MB_NULLABLE ctx);

size_t mb_tcp_recv(mb_tcp_conn_t *MB_NONNULL c, uint8_t *MB_NONNULL buf, size_t cap, bool peek,
                   uint64_t now_ms, mb_tcp_emit_fn MB_NONNULL emit, void *MB_NULLABLE ctx);

void mb_tcp_shutdown_wr(mb_tcp_conn_t *MB_NONNULL c, uint64_t now_ms,
                        mb_tcp_emit_fn MB_NONNULL emit, void *MB_NULLABLE ctx);

void mb_tcp_abort(mb_tcp_conn_t *MB_NONNULL c, uint64_t now_ms, mb_tcp_emit_fn MB_NONNULL emit,
                  void *MB_NULLABLE ctx);

void mb_tcp_tick(mb_tcp_conn_t *MB_NONNULL c, uint64_t now_ms, mb_tcp_emit_fn MB_NONNULL emit,
                 void *MB_NULLABLE ctx);

/* Query helpers for poll/kqueue/SO_ERROR/TCP_INFO. */
size_t mb_tcp_snd_space(const mb_tcp_conn_t *MB_NONNULL c);
size_t mb_tcp_rcv_avail(const mb_tcp_conn_t *MB_NONNULL c);
bool mb_tcp_can_recv_eof(const mb_tcp_conn_t *MB_NONNULL c);
bool mb_tcp_is_closed(const mb_tcp_conn_t *MB_NONNULL c);

#endif /* MB_LIB_TCP_H */
