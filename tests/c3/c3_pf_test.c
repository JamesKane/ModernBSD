/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026, James R Kane */
/*
 * Track C3 Userspace API & Dataplane Test (cross-compiled against FreeBSD 16.0):
 *   1. /dev/tun auto-clone, TUNGIFNAME, TUNSIFHEAD, L3 IPv4 packet TX/RX echo
 *   2. /dev/tap auto-clone, TUNGIFNAME, L2 Ethernet frame RX injection & TX capture
 *   3. /dev/pf open + DIOCSTART / DIOCSTOP semantics
 */

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <net/if.h>
#include <net/if_tap.h>
#include <net/if_tun.h>
#include <netinet/in.h>
#include <poll.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <unistd.h>

#define DIOCSTART _IO('D', 1)
#define DIOCSTOP  _IO('D', 2)

static void fail(const char *msg) {
    fprintf(stderr, "c3_pf_test FAIL: %s (errno=%d: %s)\n", msg, errno, strerror(errno));
    exit(1);
}

static uint16_t inet_cksum(const uint8_t *buf, size_t len) {
    uint32_t sum = 0U;
    for (size_t i = 0U; i + 1U < len; i += 2U) {
        sum += ((uint32_t)buf[i] << 8) | (uint32_t)buf[i + 1U];
    }
    if ((len & 1U) != 0U) {
        sum += (uint32_t)buf[len - 1U] << 8;
    }
    while ((sum >> 16) != 0U) {
        sum = (sum & 0xFFFFU) + (sum >> 16);
    }
    return (uint16_t)(~sum & 0xFFFFU);
}

static void cfg_iface_p2p(const char *ifname, const char *local_ip, const char *peer_ip) {
    char cmd[256];
    snprintf(cmd, sizeof(cmd), "ifconfig %s %s %s up", ifname, local_ip, peer_ip);
    if (system(cmd) != 0) {
        fail("ifconfig tun p2p failed");
    }
}

static void cfg_iface_eth(const char *ifname, const char *cidr) {
    char cmd[256];
    snprintf(cmd, sizeof(cmd), "ifconfig %s inet %s up", ifname, cidr);
    if (system(cmd) != 0) {
        fail("ifconfig tap failed");
    }
}

static void destroy_iface(const char *ifname) {
    char cmd[256];
    snprintf(cmd, sizeof(cmd), "ifconfig %s destroy", ifname);
    (void)system(cmd);
}

static void test_tun_l3(void) {
    int fd = open("/dev/tun", O_RDWR);
    if (fd < 0) {
        fail("open /dev/tun");
    }
    struct ifreq ifr = {};
    if (ioctl(fd, TUNGIFNAME, &ifr) != 0 || strncmp(ifr.ifr_name, "tun", 3) != 0) {
        fail("TUNGIFNAME on /dev/tun");
    }
    int one = 1, got_head = 0;
    if (ioctl(fd, TUNSIFHEAD, &one) != 0 || ioctl(fd, TUNGIFHEAD, &got_head) != 0 || got_head != 1) {
        fail("TUNSIFHEAD / TUNGIFHEAD");
    }

    cfg_iface_p2p(ifr.ifr_name, "10.77.0.1", "10.77.0.2");

    int s = socket(AF_INET, SOCK_DGRAM, 0);
    if (s < 0) {
        fail("udp socket for tun");
    }
    struct sockaddr_in loc = {};
    loc.sin_family = AF_INET;
    loc.sin_port = htons(7701);
    inet_pton(AF_INET, "10.77.0.1", &loc.sin_addr);
    if (bind(s, (struct sockaddr *)&loc, sizeof(loc)) != 0) {
        fail("bind 10.77.0.1:7701");
    }

    struct sockaddr_in dst = {};
    dst.sin_family = AF_INET;
    dst.sin_port = htons(7702);
    inet_pton(AF_INET, "10.77.0.2", &dst.sin_addr);
    const char *msg = "TUN-L3-PING";
    if (sendto(s, msg, strlen(msg), 0, (struct sockaddr *)&dst, sizeof(dst)) != (ssize_t)strlen(msg)) {
        fail("sendto 10.77.0.2 over tun");
    }

    struct pollfd pfd = { .fd = fd, .events = POLLIN };
    if (poll(&pfd, 1, 2000) != 1 || (pfd.revents & POLLIN) == 0) {
        fail("poll /dev/tun readable");
    }

    uint8_t pkt[256] = {};
    ssize_t n = read(fd, pkt, sizeof(pkt));
    if (n < 4 + 20 + 8) {
        fail("read /dev/tun packet too short");
    }
    uint32_t af = ((uint32_t)pkt[0] << 24) | ((uint32_t)pkt[1] << 16) |
                  ((uint32_t)pkt[2] << 8) | (uint32_t)pkt[3];
    if (af != AF_INET || (pkt[4] >> 4) != 4 || pkt[4 + 9] != IPPROTO_UDP) {
        fail("unexpected AF_INET/IPv4/UDP header from /dev/tun");
    }

    /* Reflect packet back to 10.77.0.1:7701 from 10.77.0.2:7702 */
    uint8_t tmp4[4];
    memcpy(tmp4, pkt + 4 + 12, 4);
    memcpy(pkt + 4 + 12, pkt + 4 + 16, 4);
    memcpy(pkt + 4 + 16, tmp4, 4);
    pkt[4 + 10] = 0;
    pkt[4 + 11] = 0;
    uint16_t csum = inet_cksum(pkt + 4, 20);
    pkt[4 + 10] = (uint8_t)(csum >> 8);
    pkt[4 + 11] = (uint8_t)(csum & 0xFF);
    /* Swap UDP src/dst ports and clear UDP checksum (valid in IPv4) */
    uint8_t tmp2[2];
    memcpy(tmp2, pkt + 4 + 20, 2);
    memcpy(pkt + 4 + 20, pkt + 4 + 22, 2);
    memcpy(pkt + 4 + 22, tmp2, 2);
    pkt[4 + 26] = 0;
    pkt[4 + 27] = 0;

    if (write(fd, pkt, (size_t)n) != n) {
        fail("write reflected packet to /dev/tun");
    }

    char rbuf[64] = {};
    struct sockaddr_in from = {};
    socklen_t flen = sizeof(from);
    struct pollfd spfd = { .fd = s, .events = POLLIN };
    if (poll(&spfd, 1, 2000) != 1) {
        fail("udp socket did not receive reflected /dev/tun packet");
    }
    ssize_t rn = recvfrom(s, rbuf, sizeof(rbuf) - 1, 0, (struct sockaddr *)&from, &flen);
    if (rn != (ssize_t)strlen(msg) || strcmp(rbuf, msg) != 0) {
        fail("reflected /dev/tun payload mismatch");
    }

    close(s);
    close(fd);
    destroy_iface(ifr.ifr_name);
    printf("c3: /dev/tun (%s) L3 TUNSIFHEAD TX/RX loopback OK\n", ifr.ifr_name);
}

static void test_tap_l2(void) {
    int fd = open("/dev/tap", O_RDWR);
    if (fd < 0) {
        fail("open /dev/tap");
    }
    struct ifreq ifr = {};
    if (ioctl(fd, TAPGIFNAME, &ifr) != 0 || strncmp(ifr.ifr_name, "tap", 3) != 0) {
        fail("TAPGIFNAME on /dev/tap");
    }
    cfg_iface_eth(ifr.ifr_name, "10.78.0.1/24");

    int s = socket(AF_INET, SOCK_DGRAM, 0);
    if (s < 0) {
        fail("udp socket for tap");
    }
    struct sockaddr_in loc = {};
    loc.sin_family = AF_INET;
    loc.sin_port = htons(7801);
    inet_pton(AF_INET, "10.78.0.1", &loc.sin_addr);
    if (bind(s, (struct sockaddr *)&loc, sizeof(loc)) != 0) {
        fail("bind 10.78.0.1:7801");
    }

    /* Inject raw L2 Ethernet + IPv4 + UDP frame into /dev/tap */
    const char *payload = "TAP-L2-OK";
    size_t plen = strlen(payload);
    uint8_t frame[128] = {};
    /* Broadcast dst MAC, synthetic src MAC, EtherType IPv4 */
    memset(frame, 0xFF, 6);
    frame[6] = 0x02; frame[7] = 0x78; frame[8] = 0x00; frame[9] = 0x00; frame[10] = 0x00; frame[11] = 0x02;
    frame[12] = 0x08; frame[13] = 0x00;
    /* IPv4 header */
    uint8_t *ip = frame + 14;
    uint16_t tot = (uint16_t)(20 + 8 + plen);
    ip[0] = 0x45;
    ip[2] = (uint8_t)(tot >> 8); ip[3] = (uint8_t)(tot & 0xFF);
    ip[8] = 64; ip[9] = IPPROTO_UDP;
    ip[12] = 10; ip[13] = 78; ip[14] = 0; ip[15] = 2;
    ip[16] = 10; ip[17] = 78; ip[18] = 0; ip[19] = 1;
    uint16_t ics = inet_cksum(ip, 20);
    ip[10] = (uint8_t)(ics >> 8); ip[11] = (uint8_t)(ics & 0xFF);
    /* UDP header */
    uint8_t *udp = ip + 20;
    uint16_t ulen = (uint16_t)(8 + plen);
    udp[0] = (uint8_t)(7802 >> 8); udp[1] = (uint8_t)(7802 & 0xFF);
    udp[2] = (uint8_t)(7801 >> 8); udp[3] = (uint8_t)(7801 & 0xFF);
    udp[4] = (uint8_t)(ulen >> 8); udp[5] = (uint8_t)(ulen & 0xFF);
    memcpy(udp + 8, payload, plen);

    size_t flen = 14 + tot;
    if (write(fd, frame, flen) != (ssize_t)flen) {
        fail("write L2 frame to /dev/tap");
    }

    char rbuf[64] = {};
    struct pollfd spfd = { .fd = s, .events = POLLIN };
    if (poll(&spfd, 1, 2000) != 1) {
        fail("udp socket did not receive /dev/tap injected frame");
    }
    ssize_t rn = recv(s, rbuf, sizeof(rbuf) - 1, 0);
    if (rn != (ssize_t)plen || strcmp(rbuf, payload) != 0) {
        fail("/dev/tap injected UDP payload mismatch");
    }

    /* Send broadcast UDP out tap0 and capture raw Ethernet frame from /dev/tap */
    int one = 1;
    setsockopt(s, SOL_SOCKET, SO_BROADCAST, &one, sizeof(one));
    struct sockaddr_in bcast = {};
    bcast.sin_family = AF_INET;
    bcast.sin_port = htons(7803);
    inet_pton(AF_INET, "10.78.0.255", &bcast.sin_addr);
    if (sendto(s, "TAP-TX", 6, 0, (struct sockaddr *)&bcast, sizeof(bcast)) != 6) {
        fail("sendto broadcast over tap");
    }
    struct pollfd tpfd = { .fd = fd, .events = POLLIN };
    if (poll(&tpfd, 1, 2000) != 1) {
        fail("poll /dev/tap TX frame");
    }
    uint8_t cap[256] = {};
    ssize_t cn = read(fd, cap, sizeof(cap));
    if (cn < 14 + 20 + 8 || cap[12] != 0x08 || cap[13] != 0x00) {
        fail("read /dev/tap TX Ethernet frame invalid");
    }

    close(s);
    close(fd);
    destroy_iface(ifr.ifr_name);
    printf("c3: /dev/tap (%s) L2 Ethernet injection & capture OK\n", ifr.ifr_name);
}

static void test_dev_pf(void) {
    int fd = open("/dev/pf", O_RDWR);
    if (fd < 0) {
        fail("open /dev/pf");
    }
    if (ioctl(fd, DIOCSTART) != 0) {
        fail("DIOCSTART");
    }
    if (ioctl(fd, DIOCSTART) == 0 || errno != EEXIST) {
        fail("second DIOCSTART should fail with EEXIST");
    }
    if (ioctl(fd, DIOCSTOP) != 0) {
        fail("DIOCSTOP");
    }
    if (ioctl(fd, DIOCSTOP) == 0 || errno != ENOENT) {
        fail("second DIOCSTOP should fail with ENOENT");
    }
    close(fd);
    printf("c3: /dev/pf DIOCSTART/DIOCSTOP semantics OK\n");
}

int main(void) {
    test_tun_l3();
    test_tap_l2();
    test_dev_pf();
    printf("=== TRACK_C3_API_OK ===\n");
    return 0;
}
