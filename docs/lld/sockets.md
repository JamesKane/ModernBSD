# LLD: Socket Layer, `AF_UNIX` with `SCM_RIGHTS` GC, and `lo0` Loopback (`sockets`)

- **Milestone:** M4 (Multi-user)
- **Triggers:** I (Shared interface), C (Concurrency)
- **Layers:** L5 (`services/net`), L6 (`contract/syscall/src/sys_net.c`)
- **Status:** Accepted (2026-12-28)

## 1. Purpose

Provide the L5 socket layer (`mb_socket_t`) backing:
1. **Complete `AF_UNIX` (`PF_LOCAL`)**: `SOCK_STREAM`, `SOCK_DGRAM`, `SOCK_SEQPACKET`, `socketpair`, `bind`, `listen`, `accept`/`accept4`, `connect`, `sendto`/`recvfrom`, `sendmsg`/`recvmsg`, `shutdown`, `getsockname`/`getpeername`, `setsockopt`/`getsockopt`, `SCM_CREDS`/`LOCAL_PEERCRED`, and `SCM_RIGHTS` file-descriptor passing with cycle-safe garbage collection.
2. **Minimal `lo0` loopback + boot `AF_ROUTE`/`AF_NETLINK`**: so unmodified FreeBSD `/etc/rc`, `ifconfig lo0`, `route`, `syslogd`, `devd`, and `sockstat` bring up `lo0` (`127.0.0.1` / `::1`) cleanly ahead of M5's full TCP/IP & `virtio-net` stack.

## 2. Tagged States & C23 Types

```c
enum mb_sock_domain : uint8_t {
    MB_DOM_UNIX = 1,
    MB_DOM_INET = 2,
    MB_DOM_ROUTE = 17,
    MB_DOM_INET6 = 28,
    MB_DOM_NETLINK = 38,
};

enum mb_sock_state : uint8_t {
    MB_SOCK_UNBOUND = 0,
    MB_SOCK_BOUND,
    MB_SOCK_LISTENING,
    MB_SOCK_CONNECTED,
    MB_SOCK_CLOSED,
};

typedef struct mb_sock_msg {
    uint8_t *MB_NULLABLE data;
    size_t len;
    size_t off;                      /* consumed offset for STREAM partial reads */
    char sender_path[104];           /* AF_UNIX DGRAM sender address */
    uint32_t sender_addr4;           /* lo0 INET DGRAM sender */
    uint16_t sender_port;
    bool has_creds;
    uint32_t cred_pid, cred_uid, cred_gid;
    uint32_t nrights;
    struct mb_file *MB_NULLABLE rights[16]; /* in-flight SCM_RIGHTS retained refs */
    mb_list_node_t link;
} mb_sock_msg_t;

typedef struct mb_socket {
    mb_refcount_t refs;
    uint64_t serial;                 /* opaque ID for sockstat / pcblist */
    enum mb_sock_domain domain;
    uint8_t sock_type;               /* SOCK_STREAM / SOCK_DGRAM / SOCK_SEQPACKET / SOCK_RAW */
    uint8_t protocol;
    mb_spinlock_t lock;              /* MB_RANK_SOCKET (18) */
    enum mb_sock_state state MB_GUARDED_BY(lock);
    bool shut_rd MB_GUARDED_BY(lock);
    bool shut_wr MB_GUARDED_BY(lock);
    bool want_creds MB_GUARDED_BY(lock); /* LOCAL_CREDS / LOCAL_CREDS_PERSISTENT */
    uint32_t peer_pid, peer_uid, peer_gid;
    char bound_path[104];            /* AF_UNIX filesystem path */
    uint32_t bound_addr4;            /* lo0 IPv4 */
    uint16_t bound_port;             /* lo0 UDP port */
    struct mb_socket *MB_NULLABLE peer MB_GUARDED_BY(lock);
    mb_list_t accept_q MB_GUARDED_BY(lock);
    uint32_t accept_backlog MB_GUARDED_BY(lock);
    mb_list_t recv_q MB_GUARDED_BY(lock);
    size_t recv_bytes MB_GUARDED_BY(lock);
    mb_wait_list_t read_waiters MB_GUARDED_BY(lock);
    mb_wait_list_t write_waiters MB_GUARDED_BY(lock);
    uint32_t gc_inflight_refs;       /* count of refs held ONLY by other AF_UNIX recv_qs */
    bool gc_mark;
    mb_list_node_t global_link;      /* linked into g_unix_sockets under g_unix_lock */
} mb_socket_t;
```

## 3. `SCM_RIGHTS` Cycle Detection & Garbage Collection

Passing a Unix socket `A` inside a message queued on `B` while `B` is queued on `A` (and both fds are closed by userland) forms a reference cycle (`A.refs == 1` from `B.recv_q`, `B.refs == 1` from `A.recv_q`).

**Mark-and-sweep GC (`mb_unix_gc`)** runs whenever a socket fd carrying `SCM_RIGHTS` closes (or `g_inflight_count > 0` on close):
1. Under `g_unix_lock` (`MB_RANK_UNIX_GC` = 17), for every `AF_UNIX` socket `s` on `g_unix_sockets`, compute `s->gc_inflight_refs` = number of `mb_file_t` references to `s` currently sitting inside any `AF_UNIX` socket's `recv_q` (and `accept_q`).
2. Every socket `s` with `s->file_refs > s->gc_inflight_refs` (i.e. externally reachable from an open process fd table or bound path!) is marked `gc_mark = true` and pushed onto a BFS worklist.
3. BFS propagates `gc_mark = true` to every socket reachable via `recv_q` / `accept_q` `rights[]` of a marked socket.
4. Any unmarked socket with `gc_inflight_refs > 0` is part of an unreachable cycle: detach its queued `rights[]` into a local discard list, drop `g_unix_lock`, and release every discarded `mb_file_t` cleanly — breaking the cycle with zero leaks and zero lock-order violations!

## 4. `lo0` Loopback & Boot Netlink / `AF_ROUTE`

- Maintains a clean `mb_lo0_state_t` (`name = "lo0"`, `if_index = 1`, `mtu = 16384`, `flags = IFF_UP | IFF_LOOPBACK | IFF_RUNNING | IFF_MULTICAST`, IPv4 addresses e.g. `127.0.0.1/8`, IPv6 addresses e.g. `::1/128`, `fe80::1/64`).
- `SIOCGIFFLAGS`/`SIOCSIFFLAGS`, `SIOCGIFMETRIC`, `SIOCGIFMTU`, `SIOCGIFADDR`, `SIOCAIFADDR`/`SIOCDIFADDR`, `SIOCAIFADDR_IN6`, `SIOCGIFCONF`, `SIOCGIFSTATUS`, `SIOCGIFCAP`, `SIOCGIFDESCR`, `SIOCGIFGROUP` operate directly on `lo0`.
- `AF_NETLINK` (`NETLINK_ROUTE`): answers `RTM_GETLINK`, `RTM_GETADDR`, `RTM_GETROUTE`, `RTM_NEWADDR`/`RTM_NEWLINK`/`RTM_NEWROUTE` with properly aligned `struct nlmsghdr` + `ifinfomsg`/`ifaddrmsg`/`rtmsg` + `NLMSG_DONE` so FreeBSD 16 `ifconfig` and `route` (which use netlink by default!) succeed cleanly.
- `AF_INET` / `AF_INET6` `SOCK_DGRAM` bound/sent to `127.0.0.1` or `::1` delivers datagrams locally between `lo0` sockets so `syslogd` and local tests work seamlessly.

## 5. Lock-Rank Order

`MB_RANK_UNIX_GC` (17) → `MB_RANK_SOCKET` (18) → `MB_RANK_KQUEUE` (19) → `MB_RANK_WAITQ` (30).
When locking two peer sockets (e.g. `socketpair` or `connect`), order by pointer address (`a < b ? (a, b) : (b, a)`).

## 6. Verification

- **`check/` Model 15 (`unix-scm-rights-gc`)**: exercises concurrent `SCM_RIGHTS` enqueue, peer close, and cycle GC — proving zero leaks and zero use-after-free, and catching a planted bug that drops the external-root check.
- Cross-compiled real FreeBSD `AF_UNIX` tests (`unix_passfd`, `unix_seqpacket`, `unix_stream`) + stock `syslogd`, `devd`, `ifconfig lo0`, `route`, and `sockstat` on all 3 ISAs.

## 7. Non-Goals

- External Ethernet NIC (`virtio-net`), full TCP/IP stack, DHCP, and `BPF` (Milestone M5).
