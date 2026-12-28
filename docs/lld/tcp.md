# LLD: `tcp` — Pure C23 RFC 9293 TCP State Machine (`lib/tcp`) and Socket Integration

*Status: Accepted (2026-12-28). Milestone M5 (`docs/roadmap.md`, `docs/design/12-network.md`).*

## 1. Purpose

Implements a clean, host-testable RFC 9293 TCP protocol engine (`lib/include/lib/tcp.h`, `lib/src/tcp.c`) with explicit tagged connection states, pluggable congestion control (`NewReno` and `CUBIC`), out-of-order reassembly, SACK, Window Scaling, Timestamps, Karn/Jacobson RTO, and gate-and-drain socket teardown in Layer 5 (`services/net/transport.c`).

## 2. Tagged State & Pluggable Congestion Control

```c
enum mb_tcp_state : uint8_t {
    MB_TCP_CLOSED       = 0,
    MB_TCP_LISTEN       = 1,
    MB_TCP_SYN_SENT     = 2,
    MB_TCP_SYN_RECEIVED = 3,
    MB_TCP_ESTABLISHED  = 4,
    MB_TCP_FIN_WAIT_1   = 5,
    MB_TCP_FIN_WAIT_2   = 6,
    MB_TCP_CLOSE_WAIT   = 7,
    MB_TCP_CLOSING      = 8,
    MB_TCP_LAST_ACK     = 9,
    MB_TCP_TIME_WAIT    = 10,
};

typedef struct mb_tcp_cc_ops {
    const char *MB_NONNULL name;
    void (*MB_NONNULL init)(mb_tcp_cc_state_t *MB_NONNULL cc, uint32_t mss);
    void (*MB_NONNULL on_ack)(mb_tcp_cc_state_t *MB_NONNULL cc, uint32_t acked_bytes,
                              uint32_t rtt_ms, uint64_t now_ms, uint32_t mss);
    void (*MB_NONNULL on_congestion)(mb_tcp_cc_state_t *MB_NONNULL cc, uint32_t flight_size,
                                     uint64_t now_ms, uint32_t mss);
    void (*MB_NONNULL on_timeout)(mb_tcp_cc_state_t *MB_NONNULL cc, uint32_t mss);
} mb_tcp_cc_ops_t;
```

- **`newreno` (`mb_tcp_cc_newreno`)**: RFC 6582 slow start (`cwnd += min(acked, mss)`), congestion avoidance (`cwnd += mss*mss/cwnd`), fast recovery (`ssthresh = max(flight/2, 2*mss)`, `cwnd = ssthresh`), timeout (`ssthresh = max(cwnd/2, 2*mss)`, `cwnd = mss`).
- **`cubic` (`mb_tcp_cc_cubic`)**: RFC 9438 fixed-point integer CUBIC (`beta = 0.7`, `C = 0.4`, integer cube-root `K = cbrt(W_max * (1 - beta) / C)`, TCP-friendly region `W_est`, concave/convex window growth, zero floating-point instructions — satisfies `-mgeneral-regs-only`).
- Selectable globally via `net.inet.tcp.cc.algorithm` (`sysctl`) and per-socket via `setsockopt(IPPROTO_TCP, TCP_CONGESTION, ...)`. Default: `cubic` (matching FreeBSD 14+/16).

## 3. Wire Features & Buffers

- **Options:** MSS negotiation (default 1460 IPv4 / 1440 IPv6), RFC 7323 Window Scaling (default shift 6 -> 4 MiB max window) and Timestamps (`TSval`/`TSecr` for RTT measurement and PAWS), RFC 2018 SACK-Permitted + up to 4 SACK blocks on out-of-order receipt.
- **Send buffer & Retransmit:** 256 KiB ring buffer (`snd_una`, `snd_nxt`, `snd_max`, `snd_wnd`) supporting Nagle + `TCP_NODELAY`, delayed ACK (40 ms or every 2nd full segment), 3-dup-ACK fast retransmit & fast recovery, Karn/Jacobson SRTT/RTTVAR RTO (`min 200 ms`, `max 60 s`, exponential backoff, max 12 retries), and zero-window probing.
- **Receive buffer & Out-of-Order Reassembly:** 256 KiB ring buffer + 32-segment OOO reassembly queue sorted by sequence number, automatically coalescing contiguous runs and emitting exact SACK blocks for gaps.
- **Teardown:** Clean half-close (`SHUT_WR` sends `FIN` after draining send buffer), `RST` on closed/aborted peer, `TIME_WAIT` (shortened cleanly on peer reuse with newer timestamp or 2*MSL expiry), and gate-and-drain removal from the PCB hash table so timers/RX never UAF a closing socket.

## 4. Pure-C23 Callback Interface (`lib/tcp`)

`lib/tcp` has zero kernel dependencies (`services/`, `core/`, `arch/`). All outputs flow through a caller-provided emit callback (`emit_seg(ctx, hdr, payload, len)`) and explicit `now_ms` timestamps:
- `mb_tcp_connect(conn, now_ms, ...)`
- `mb_tcp_listen_accept(listener, syn_hdr, now_ms, child, ...)`
- `mb_tcp_input(conn, seg_hdr, payload, now_ms, ...)`
- `mb_tcp_send(conn, data, len, now_ms, ...)`
- `mb_tcp_recv(conn, buf, cap, ...)`
- `mb_tcp_shutdown_wr(conn, now_ms, ...)`
- `mb_tcp_abort(conn, ...)`
- `mb_tcp_tick(conn, now_ms, ...)` (10 ms periodic timer driving RTO, delayed ACK, persist probe, and `TIME_WAIT`).

This lets the exact same `lib/tcp` code run:
1. Inside the ModernBSD kernel (`services/net/transport.c`),
2. Inside host ASan/UBSan + `libFuzzer` tests (`tests/test_lib.c`, `tests/fuzz_net.c`), and
3. Inside the host-side `./mb nettest` HTTP package mirror over the virtual L2 switch!

## 5. Lock Ordering & Concurrency

- Each TCP PCB is protected by `so->lock` (`MB_RANK_SOCKET = 22`).
- Outgoing segments emitted by `lib/tcp` during `input`/`send`/`tick` are queued onto a small stack-local `mb_packet_t *tx_batch[16]` list while holding `so->lock`, then **flushed to `mb_net_tx()` AFTER unlocking `so->lock`** — maintaining strict lock order `MB_RANK_SOCKET (22) -> MB_RANK_NET_* (31..36)` and eliminating any RX-to-TX lock inversion!
- Connection lookup table is protected by `ns->tcp_lock` (`MB_RANK_NET_STACK = 31`? No — acquired BEFORE `so->lock`, so `MB_RANK_NET_PCB = 20` or wait: `MB_RANK_KPT = 20`, `MB_RANK_UNIX_GC = 21`, `MB_RANK_SOCKET = 22`! Giving PCB tables `MB_RANK_UNIX_GC` / `MB_RANK_NET_PCB = 21` guarantees `NET_PCB (21) -> SOCKET (22)` cleanly, and timer ticks snapshot retained `mb_socket_t *` pointers under `NET_PCB (21)`, drop `NET_PCB`, then lock each `so->lock (22)`!).

## 6. Verification Plan

- Host ASan/UBSan tests (`tests/test_lib.c`): full RFC 9293 state transitions, 3-way handshake, simultaneous close, half-close, RST, 5% random packet loss + 5% packet reordering multi-MB transfer on both NewReno and CUBIC, zero-window probe, SACK recovery.
- `check/` Model 18 (`net-tcp-teardown-gate`): verifies concurrent socket `close()` vs RX segment delivery + timer tick using gate-and-drain (catches planted UAF bug).
- Dual-VM differential test (`./mb nettest` on `amd64`, `arm64`, `riscv64`): ModernBSD <-> stock FreeBSD GENERIC over L2 switch with 5% packet loss + 5% reordering in both directions verifying exact payload SHA-256 parity.

## 7. Non-Goals (M5)

- TCP MD5 signature option (RFC 2385), MPTCP, BBR/RACK pluggable stacks, and kTLS offload (deferred to Track C).
