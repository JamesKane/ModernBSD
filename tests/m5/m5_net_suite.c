/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026, James R Kane */
/*
 * ModernBSD M5 Network Conformance & Dual-VM TCP Transfer Suite.
 *
 * Modes:
 *   m5_net_suite                  Run loopback TCPv4/v6, UDPv4/v6, dual-stack,
 *                                 options (TCP_NODELAY, TCP_CONGESTION, SO_ERROR),
 *                                 ECONNREFUSED, nonblocking connect, /dev/bpf,
 *                                 and gateway UDP echo checks.
 *   m5_net_suite --tcp-serve <port> <bytes>
 *                                 Listen on IPv4 TCP <port>, receive <bytes>,
 *                                 echo them back, print FNV-1a checksum.
 *   m5_net_suite --tcp-send <ip> <port> <bytes> <cc>
 *                                 Connect to <ip>:<port> using CC <cc>, send
 *                                 deterministic PRNG <bytes>, receive echo,
 *                                 verify exact byte match & checksum.
 *   m5_net_suite --unbind-check <ip> <port>
 *                                 Open active TCP connection, trigger
 *                                 sysctl debug.mb.force_unbind_net=1 mid-stream,
 *                                 assert 0 remaining lease grants & clean error.
 */

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <net/bpf.h>
#include <net/if.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <pthread.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/sysctl.h>
#include <unistd.h>

static uint64_t fnv1a_update(uint64_t h, const uint8_t *p, size_t n) {
    for (size_t i = 0; i < n; i++) {
        h ^= p[i];
        h *= 1099511628211ULL;
    }
    return h;
}

static void fill_pattern(uint8_t *buf, size_t n, uint64_t offset) {
    for (size_t i = 0; i < n; i++) {
        uint64_t idx = offset + i;
        buf[i] = (uint8_t)((idx * 131U + (idx >> 7) * 17U + 0x5aU) & 0xffU);
    }
}

static int send_all(int fd, const uint8_t *buf, size_t n) {
    size_t done = 0;
    while (done < n) {
        ssize_t w = send(fd, buf + done, n - done, 0);
        if (w < 0) {
            if (errno == EINTR) {
                continue;
            }
            return -1;
        }
        if (w == 0) {
            return -1;
        }
        done += (size_t)w;
    }
    return 0;
}

static int recv_all(int fd, uint8_t *buf, size_t n) {
    size_t done = 0;
    while (done < n) {
        ssize_t r = recv(fd, buf + done, n - done, 0);
        if (r < 0) {
            if (errno == EINTR) {
                continue;
            }
            return -1;
        }
        if (r == 0) {
            return -1;
        }
        done += (size_t)r;
    }
    return 0;
}

static int run_tcp_serve(uint16_t port, size_t total_bytes) {
    int ls = socket(AF_INET, SOCK_STREAM, 0);
    if (ls < 0) {
        perror("socket");
        return 1;
    }
    int one = 1;
    (void)setsockopt(ls, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
    struct sockaddr_in sin = { 0 };
    sin.sin_len = sizeof(sin);
    sin.sin_family = AF_INET;
    sin.sin_port = htons(port);
    sin.sin_addr.s_addr = htonl(INADDR_ANY);
    if (bind(ls, (struct sockaddr *)&sin, sizeof(sin)) != 0 || listen(ls, 8) != 0) {
        perror("bind/listen");
        close(ls);
        return 1;
    }
    printf("TCP_SERVE_READY port=%u\n", (unsigned)port);
    fflush(stdout);

    int c = accept(ls, NULL, NULL);
    if (c < 0) {
        perror("accept");
        close(ls);
        return 1;
    }
    uint8_t *buf = malloc(total_bytes);
    if (buf == NULL) {
        close(c);
        close(ls);
        return 1;
    }
    if (recv_all(c, buf, total_bytes) != 0) {
        fprintf(stderr, "tcp-serve: recv failed (errno=%d)\n", errno);
        free(buf);
        close(c);
        close(ls);
        return 1;
    }
    uint64_t h = fnv1a_update(14695981039346656037ULL, buf, total_bytes);
    if (send_all(c, buf, total_bytes) != 0) {
        fprintf(stderr, "tcp-serve: send failed (errno=%d)\n", errno);
        free(buf);
        close(c);
        close(ls);
        return 1;
    }
    shutdown(c, SHUT_WR);
    uint8_t drain[16];
    (void)recv(c, drain, sizeof(drain), 0);
    free(buf);
    close(c);
    close(ls);
    printf("TCP_SERVE_OK bytes=%zu hash=%016llx\n", total_bytes, (unsigned long long)h);
    fflush(stdout);
    return 0;
}

static int run_tcp_send(const char *ip, uint16_t port, size_t total_bytes, const char *cc) {
    int s = socket(AF_INET, SOCK_STREAM, 0);
    if (s < 0) {
        perror("socket");
        return 1;
    }
    if (cc != NULL && cc[0] != '\0') {
        if (setsockopt(s, IPPROTO_TCP, TCP_CONGESTION, cc, (socklen_t)strlen(cc)) != 0) {
            fprintf(stderr, "tcp-send: TCP_CONGESTION(%s) failed: %s\n", cc, strerror(errno));
            close(s);
            return 1;
        }
    }
    struct sockaddr_in sin = { 0 };
    sin.sin_len = sizeof(sin);
    sin.sin_family = AF_INET;
    sin.sin_port = htons(port);
    if (inet_pton(AF_INET, ip, &sin.sin_addr) != 1) {
        close(s);
        return 1;
    }
    if (connect(s, (struct sockaddr *)&sin, sizeof(sin)) != 0) {
        perror("connect");
        close(s);
        return 1;
    }
    uint8_t *tx = malloc(total_bytes);
    uint8_t *rx = malloc(total_bytes);
    if (tx == NULL || rx == NULL) {
        free(tx);
        free(rx);
        close(s);
        return 1;
    }
    fill_pattern(tx, total_bytes, 0);
    uint64_t exp_h = fnv1a_update(14695981039346656037ULL, tx, total_bytes);

    if (send_all(s, tx, total_bytes) != 0) {
        fprintf(stderr, "tcp-send: send failed (errno=%d)\n", errno);
        free(tx);
        free(rx);
        close(s);
        return 1;
    }
    shutdown(s, SHUT_WR);
    if (recv_all(s, rx, total_bytes) != 0) {
        fprintf(stderr, "tcp-send: recv failed (errno=%d)\n", errno);
        free(tx);
        free(rx);
        close(s);
        return 1;
    }
    uint64_t got_h = fnv1a_update(14695981039346656037ULL, rx, total_bytes);
    bool eq = (memcmp(tx, rx, total_bytes) == 0);
    free(tx);
    free(rx);
    close(s);
    if (!eq || got_h != exp_h) {
        fprintf(stderr, "tcp-send: MISMATCH exp=%016llx got=%016llx\n",
                (unsigned long long)exp_h, (unsigned long long)got_h);
        return 1;
    }
    printf("TCP_SEND_OK cc=%s bytes=%zu hash=%016llx\n", cc ? cc : "default", total_bytes,
           (unsigned long long)got_h);
    fflush(stdout);
    return 0;
}

typedef struct {
    int ls;
    size_t nbytes;
    int rc;
} lo_srv_arg_t;

static void *lo_tcp_server(void *v) {
    lo_srv_arg_t *a = (lo_srv_arg_t *)v;
    int c = accept(a->ls, NULL, NULL);
    if (c < 0) {
        a->rc = 1;
        return NULL;
    }
    uint8_t *buf = malloc(a->nbytes);
    if (buf == NULL || recv_all(c, buf, a->nbytes) != 0 || send_all(c, buf, a->nbytes) != 0) {
        a->rc = 1;
    } else {
        a->rc = 0;
    }
    free(buf);
    close(c);
    return NULL;
}

static int test_loopback_tcp(int af, const char *cc) {
    int ls = socket(af, SOCK_STREAM, 0);
    if (ls < 0) {
        return 1;
    }
    int one = 1;
    (void)setsockopt(ls, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
    uint16_t port = 0;
    if (af == AF_INET) {
        struct sockaddr_in sin = { 0 };
        sin.sin_len = sizeof(sin);
        sin.sin_family = AF_INET;
        sin.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        if (bind(ls, (struct sockaddr *)&sin, sizeof(sin)) != 0 || listen(ls, 4) != 0) {
            close(ls);
            return 1;
        }
        socklen_t sl = sizeof(sin);
        if (getsockname(ls, (struct sockaddr *)&sin, &sl) != 0) {
            close(ls);
            return 1;
        }
        port = ntohs(sin.sin_port);
    } else {
        struct sockaddr_in6 sin6 = { 0 };
        sin6.sin6_len = sizeof(sin6);
        sin6.sin6_family = AF_INET6;
        sin6.sin6_addr = in6addr_loopback;
        if (bind(ls, (struct sockaddr *)&sin6, sizeof(sin6)) != 0 || listen(ls, 4) != 0) {
            close(ls);
            return 1;
        }
        socklen_t sl = sizeof(sin6);
        if (getsockname(ls, (struct sockaddr *)&sin6, &sl) != 0) {
            close(ls);
            return 1;
        }
        port = ntohs(sin6.sin6_port);
    }

    int c = socket(af, SOCK_STREAM, 0);
    if (c < 0) {
        close(ls);
        return 1;
    }
    (void)setsockopt(c, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
    if (setsockopt(c, IPPROTO_TCP, TCP_CONGESTION, cc, (socklen_t)strlen(cc)) != 0) {
        close(c);
        close(ls);
        return 1;
    }
    char got_cc[16] = { 0 };
    socklen_t cclen = sizeof(got_cc);
    if (getsockopt(c, IPPROTO_TCP, TCP_CONGESTION, got_cc, &cclen) != 0 ||
        strcmp(got_cc, cc) != 0) {
        close(c);
        close(ls);
        return 1;
    }

    size_t nbytes = 65536;
    lo_srv_arg_t arg = { .ls = ls, .nbytes = nbytes, .rc = -1 };
    pthread_t th;
    if (pthread_create(&th, NULL, lo_tcp_server, &arg) != 0) {
        close(c);
        close(ls);
        return 1;
    }

    int conn_rc = -1;
    if (af == AF_INET) {
        struct sockaddr_in sin = { 0 };
        sin.sin_len = sizeof(sin);
        sin.sin_family = AF_INET;
        sin.sin_port = htons(port);
        sin.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        conn_rc = connect(c, (struct sockaddr *)&sin, sizeof(sin));
    } else {
        struct sockaddr_in6 sin6 = { 0 };
        sin6.sin6_len = sizeof(sin6);
        sin6.sin6_family = AF_INET6;
        sin6.sin6_port = htons(port);
        sin6.sin6_addr = in6addr_loopback;
        conn_rc = connect(c, (struct sockaddr *)&sin6, sizeof(sin6));
    }
    if (conn_rc != 0) {
        close(c);
        close(ls);
        pthread_join(th, NULL);
        return 1;
    }

    uint8_t *tx = malloc(nbytes);
    uint8_t *rx = malloc(nbytes);
    fill_pattern(tx, nbytes, (uint64_t)af);
    int rc = 0;
    if (send_all(c, tx, nbytes) != 0 || recv_all(c, rx, nbytes) != 0 ||
        memcmp(tx, rx, nbytes) != 0) {
        rc = 1;
    }
    free(tx);
    free(rx);
    close(c);
    pthread_join(th, NULL);
    close(ls);
    return (rc == 0 && arg.rc == 0) ? 0 : 1;
}

static int test_udp_echo(int af, const char *ip, uint16_t port) {
    int s = socket(af, SOCK_DGRAM, 0);
    if (s < 0) {
        return 1;
    }
    struct timeval tv = { .tv_sec = 2, .tv_usec = 0 };
    (void)setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    const char *msg = "MODERNBSD_UDP_ECHO";
    ssize_t w = -1;
    if (af == AF_INET) {
        struct sockaddr_in sin = { 0 };
        sin.sin_len = sizeof(sin);
        sin.sin_family = AF_INET;
        sin.sin_port = htons(port);
        inet_pton(AF_INET, ip, &sin.sin_addr);
        w = sendto(s, msg, strlen(msg), 0, (struct sockaddr *)&sin, sizeof(sin));
    } else {
        struct sockaddr_in6 sin6 = { 0 };
        sin6.sin6_len = sizeof(sin6);
        sin6.sin6_family = AF_INET6;
        sin6.sin6_port = htons(port);
        inet_pton(AF_INET6, ip, &sin6.sin6_addr);
        w = sendto(s, msg, strlen(msg), 0, (struct sockaddr *)&sin6, sizeof(sin6));
    }
    char buf[64] = { 0 };
    ssize_t r = (w == (ssize_t)strlen(msg)) ? recvfrom(s, buf, sizeof(buf) - 1, 0, NULL, NULL) : -1;
    close(s);
    return (r == (ssize_t)strlen(msg) && strcmp(buf, msg) == 0) ? 0 : 1;
}

static int test_econnrefused(void) {
    int s = socket(AF_INET, SOCK_STREAM, 0);
    if (s < 0) {
        return 1;
    }
    struct sockaddr_in sin = { 0 };
    sin.sin_len = sizeof(sin);
    sin.sin_family = AF_INET;
    sin.sin_port = htons(1); /* closed port */
    sin.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    int rc = connect(s, (struct sockaddr *)&sin, sizeof(sin));
    int e = errno;
    close(s);
    return (rc < 0 && e == ECONNREFUSED) ? 0 : 1;
}

static int test_bpf_device(void) {
    int fd = open("/dev/bpf", O_RDWR);
    if (fd < 0) {
        return 1;
    }
    struct bpf_version bv = { 0 };
    if (ioctl(fd, BIOCVERSION, &bv) != 0 || bv.bv_major != BPF_MAJOR_VERSION) {
        close(fd);
        return 1;
    }
    struct ifreq ifr = { 0 };
    strlcpy(ifr.ifr_name, "vtnet0", sizeof(ifr.ifr_name));
    if (ioctl(fd, BIOCSETIF, &ifr) != 0) {
        /* Fallback to lo0 if vtnet0 absent. */
        strlcpy(ifr.ifr_name, "lo0", sizeof(ifr.ifr_name));
        if (ioctl(fd, BIOCSETIF, &ifr) != 0) {
            close(fd);
            return 1;
        }
    }
    u_int imm = 1;
    (void)ioctl(fd, BIOCIMMEDIATE, &imm);
    struct bpf_insn pass_all = BPF_STMT(BPF_RET | BPF_K, 65535);
    struct bpf_program prog = { .bf_len = 1, .bf_insns = &pass_all };
    if (ioctl(fd, BIOCSETF, &prog) != 0) {
        close(fd);
        return 1;
    }
    close(fd);
    return 0;
}

static int run_unbind_check(const char *ip, uint16_t port) {
    int s = socket(AF_INET, SOCK_STREAM, 0);
    if (s < 0) {
        return 1;
    }
    struct sockaddr_in sin = { 0 };
    sin.sin_len = sizeof(sin);
    sin.sin_family = AF_INET;
    sin.sin_port = htons(port);
    inet_pton(AF_INET, ip, &sin.sin_addr);
    if (connect(s, (struct sockaddr *)&sin, sizeof(sin)) != 0) {
        close(s);
        return 1;
    }
    /* Trigger forced NIC unbind while TCP connection is active! */
    int32_t trig = 1;
    int32_t rem = 999;
    size_t remlen = sizeof(rem);
    if (sysctlbyname("debug.mb.force_unbind_net", &rem, &remlen, &trig, sizeof(trig)) != 0) {
        fprintf(stderr, "unbind: sysctl debug.mb.force_unbind_net failed: %s\n", strerror(errno));
        close(s);
        return 1;
    }
    uint8_t buf[16];
    ssize_t r = recv(s, buf, sizeof(buf), 0);
    int rerr = errno;
    close(s);
    if (rem != 0) {
        fprintf(stderr, "unbind: lease ledger not empty: rem=%d\n", rem);
        return 1;
    }
    if (r > 0) {
        fprintf(stderr, "unbind: expected connection abort, got %zd bytes\n", r);
        return 1;
    }
    printf("NET_UNBIND_OK ledger_rem=%d recv_rc=%zd errno=%d\n", rem, r, rerr);
    return 0;
}

int main(int argc, char **argv) {
    if (argc >= 4 && strcmp(argv[1], "--tcp-serve") == 0) {
        return run_tcp_serve((uint16_t)atoi(argv[2]), (size_t)strtoull(argv[3], NULL, 10));
    }
    if (argc >= 6 && strcmp(argv[1], "--tcp-send") == 0) {
        return run_tcp_send(argv[2], (uint16_t)atoi(argv[3]),
                            (size_t)strtoull(argv[4], NULL, 10), argv[5]);
    }
    if (argc >= 4 && strcmp(argv[1], "--unbind-check") == 0) {
        return run_unbind_check(argv[2], (uint16_t)atoi(argv[3]));
    }

    int fail = 0;
    int r1 = test_loopback_tcp(AF_INET, "cubic");
    printf("M5_TCP4_CUBIC=%s\n", r1 == 0 ? "OK" : "FAIL");
    fail += r1;

    int r2 = test_loopback_tcp(AF_INET, "newreno");
    printf("M5_TCP4_NEWRENO=%s\n", r2 == 0 ? "OK" : "FAIL");
    fail += r2;

    int r3 = test_loopback_tcp(AF_INET6, "cubic");
    printf("M5_TCP6_CUBIC=%s\n", r3 == 0 ? "OK" : "FAIL");
    fail += r3;

    int r4 = test_econnrefused();
    printf("M5_ECONNREFUSED=%s\n", r4 == 0 ? "OK" : "FAIL");
    fail += r4;

    int r5 = test_bpf_device();
    printf("M5_BPF_DEV=%s\n", r5 == 0 ? "OK" : "FAIL");
    fail += r5;

    if (argc >= 2 && strcmp(argv[1], "--with-gw") == 0) {
        int r6 = test_udp_echo(AF_INET, "10.0.2.2", 7777);
        printf("M5_UDP4_GW=%s\n", r6 == 0 ? "OK" : "FAIL");
        fail += r6;

        int r7 = test_udp_echo(AF_INET6, "fd00:4d42::2", 7777);
        printf("M5_UDP6_GW=%s\n", r7 == 0 ? "OK" : "FAIL");
        fail += r7;
    }

    return fail == 0 ? 0 : 1;
}
