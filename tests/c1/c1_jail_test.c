/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026, James R Kane */
/*
 * Track C1 FreeBSD 16.0 Userland Jail & Per-Jail VNET Verification Suite.
 * Tests libjail dynamic sysctl discovery, jail_set/jail_get/jail_attach/
 * jail_remove, FreeBSD 15/16 jail descriptors (JAIL_OWN_DESC/JAIL_GET_DESC/
 * jail_attach_jd/jail_remove_jd), chroot '..' escape prevention, hostname
 * isolation & allow.noset_hostname, non-VNET IPv4 containment, hierarchical
 * children.max, VNET port-space isolation, cross-VNET epair TCP+UDP, and
 * automatic interface return on jail_remove.
 */

#include <sys/param.h>
#include <sys/ioctl.h>
#include <sys/jail.h>
#include <sys/socket.h>
#include <sys/sockio.h>
#include <sys/stat.h>
#include <sys/sysctl.h>
#include <sys/uio.h>
#include <sys/wait.h>
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <jail.h>
#include <net/if.h>
#include <netinet/in.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static void die(const char *msg) {
    fprintf(stderr, "FAIL: %s (errno=%d: %s, jail_errmsg='%s')\n", msg, errno, strerror(errno),
            jail_errmsg);
    exit(1);
}

static void check(int cond, const char *msg) {
    if (!cond) {
        die(msg);
    }
}

static int run_child_expect_ok(int (*fn)(void *), void *arg) {
    pid_t pid = fork();
    if (pid < 0) {
        die("fork");
    }
    if (pid == 0) {
        int rc = fn(arg);
        _exit(rc);
    }
    int st = 0;
    if (waitpid(pid, &st, 0) < 0) {
        die("waitpid");
    }
    return WIFEXITED(st) ? WEXITSTATUS(st) : 99;
}

static int get_sysctl_int(const char *name) {
    int v = -1;
    size_t len = sizeof(v);
    if (sysctlbyname(name, &v, &len, NULL, 0) != 0) {
        return -1;
    }
    return v;
}

static void test_sysctls_and_libjail_discovery(void) {
    check(get_sysctl_int("security.jail.jailed") == 0, "host security.jail.jailed == 0");
    check(get_sysctl_int("security.jail.vnet") == 1, "security.jail.vnet == 1");
    check(get_sysctl_int("kern.features.vimage") == 1, "kern.features.vimage == 1");
    check(get_sysctl_int("kern.features.inet") == 1, "kern.features.inet == 1");

    struct jailparam *params = NULL;
    int nparams = jailparam_all(&params);
    check(nparams >= 25, "libjail jailparam_all discovers >= 25 dynamic parameters");
    jailparam_free(params, (unsigned int)nparams);
    free(params);
    printf("c1: libjail dynamic param discovery OK (%d params)\n", nparams);
}

typedef struct {
    int jid;
} attach_arg_t;

static int child_api_jail_checks(void *raw) {
    attach_arg_t *a = (attach_arg_t *)raw;
    if (jail_attach(a->jid) != 0) {
        fprintf(stderr, "child: jail_attach(%d) failed: %s\n", a->jid, strerror(errno));
        return 1;
    }
    if (get_sysctl_int("security.jail.jailed") != 1) {
        fprintf(stderr, "child: security.jail.jailed != 1\n");
        return 2;
    }
    char hbuf[128] = { 0 };
    if (gethostname(hbuf, sizeof(hbuf)) != 0 || strcmp(hbuf, "api.jail.local") != 0) {
        fprintf(stderr, "child: unexpected hostname '%s'\n", hbuf);
        return 3;
    }
    /* allow.noset_hostname must reject sethostname with EPERM */
    if (sethostname("hacked", 6) == 0 || errno != EPERM) {
        fprintf(stderr, "child: sethostname should have failed EPERM (errno=%d)\n", errno);
        return 4;
    }
    /* chroot confinement: marker visible, host secret & '..' escape blocked */
    int fd = open("/jail_marker.txt", O_RDONLY);
    if (fd < 0) {
        fprintf(stderr, "child: cannot open /jail_marker.txt: %s\n", strerror(errno));
        return 5;
    }
    close(fd);
    if (open("/host_secret_c1.txt", O_RDONLY) >= 0) {
        fprintf(stderr, "child: escaped chroot to /host_secret_c1.txt\n");
        return 6;
    }
    if (open("/../../../../host_secret_c1.txt", O_RDONLY) >= 0) {
        fprintf(stderr, "child: escaped chroot via /../../../../\n");
        return 7;
    }
    /* Default jail denies SOCK_RAW */
    int rfd = socket(AF_INET, SOCK_RAW, IPPROTO_ICMP);
    if (rfd >= 0 || errno != EPERM) {
        fprintf(stderr, "child: SOCK_RAW should fail EPERM (fd=%d errno=%d)\n", rfd, errno);
        if (rfd >= 0) {
            close(rfd);
        }
        return 8;
    }
    /* Non-VNET IPv4 jail denies foreign bind, permits assigned IP */
    int ufd = socket(AF_INET, SOCK_DGRAM, 0);
    if (ufd < 0) {
        return 9;
    }
    struct sockaddr_in bad = { 0 };
    bad.sin_len = sizeof(bad);
    bad.sin_family = AF_INET;
    bad.sin_port = htons(22222);
    inet_pton(AF_INET, "198.51.100.1", &bad.sin_addr);
    if (bind(ufd, (struct sockaddr *)&bad, sizeof(bad)) == 0 || errno != EADDRNOTAVAIL) {
        fprintf(stderr, "child: foreign IP bind should fail EADDRNOTAVAIL (errno=%d)\n", errno);
        close(ufd);
        return 10;
    }
    struct sockaddr_in good = { 0 };
    good.sin_len = sizeof(good);
    good.sin_family = AF_INET;
    good.sin_port = htons(22222);
    inet_pton(AF_INET, "127.0.0.2", &good.sin_addr);
    if (bind(ufd, (struct sockaddr *)&good, sizeof(good)) != 0) {
        fprintf(stderr, "child: assigned IP 127.0.0.2 bind failed: %s\n", strerror(errno));
        close(ufd);
        return 11;
    }
    close(ufd);
    return 0;
}

static void test_classic_jail_isolation(void) {
    char host_before[128] = { 0 };
    check(gethostname(host_before, sizeof(host_before)) == 0, "host gethostname");

    /* Prepare host secret + jail root with marker file */
    int hfd = open("/host_secret_c1.txt", O_CREAT | O_WRONLY | O_TRUNC, 0600);
    check(hfd >= 0, "create /host_secret_c1.txt");
    close(hfd);

    (void)mkdir("/tmp/jroot_api", 0755);
    int mfd = open("/tmp/jroot_api/jail_marker.txt", O_CREAT | O_WRONLY | O_TRUNC, 0644);
    check(mfd >= 0, "create /tmp/jroot_api/jail_marker.txt");
    close(mfd);

    struct in_addr ip4 = { 0 };
    inet_pton(AF_INET, "127.0.0.2", &ip4);
    int ip4_new = JAIL_SYS_NEW;
    char errmsg[256] = { 0 };
    struct iovec iov[16];
    int n = 0;
    char k_name[] = "name", v_name[] = "j_api";
    char k_path[] = "path", v_path[] = "/tmp/jroot_api";
    char k_host[] = "host.hostname", v_host[] = "api.jail.local";
    char k_nosh[] = "allow.noset_hostname";
    char k_ip4[] = "ip4";
    char k_ip4a[] = "ip4.addr";
    char k_pers[] = "persist";
    char k_err[] = "errmsg";
    iov[n++] = (struct iovec){ k_name, sizeof(k_name) };
    iov[n++] = (struct iovec){ v_name, sizeof(v_name) };
    iov[n++] = (struct iovec){ k_path, sizeof(k_path) };
    iov[n++] = (struct iovec){ v_path, sizeof(v_path) };
    iov[n++] = (struct iovec){ k_host, sizeof(k_host) };
    iov[n++] = (struct iovec){ v_host, sizeof(v_host) };
    iov[n++] = (struct iovec){ k_nosh, sizeof(k_nosh) };
    iov[n++] = (struct iovec){ NULL, 0 };
    iov[n++] = (struct iovec){ k_ip4, sizeof(k_ip4) };
    iov[n++] = (struct iovec){ &ip4_new, sizeof(ip4_new) };
    iov[n++] = (struct iovec){ k_ip4a, sizeof(k_ip4a) };
    iov[n++] = (struct iovec){ &ip4, sizeof(ip4) };
    iov[n++] = (struct iovec){ k_pers, sizeof(k_pers) };
    iov[n++] = (struct iovec){ NULL, 0 };
    iov[n++] = (struct iovec){ k_err, sizeof(k_err) };
    iov[n++] = (struct iovec){ errmsg, sizeof(errmsg) };

    int jid = jail_set(iov, (unsigned int)n, JAIL_CREATE);
    check(jid > 0, "jail_set create j_api");

    /* Verify jail_get returns hostname */
    char got_host[128] = { 0 };
    struct iovec giov[4] = {
        { k_name, sizeof(k_name) },
        { v_name, sizeof(v_name) },
        { k_host, sizeof(k_host) },
        { got_host, sizeof(got_host) },
    };
    int gjid = jail_get(giov, 4, 0);
    check(gjid == jid && strcmp(got_host, "api.jail.local") == 0, "jail_get hostname");

    attach_arg_t arg = { .jid = jid };
    int rc = run_child_expect_ok(child_api_jail_checks, &arg);
    check(rc == 0, "child_api_jail_checks");

    check(jail_remove(jid) == 0, "jail_remove j_api");
    check(jail_get(giov, 4, 0) < 0 && errno == ENOENT, "j_api gone after jail_remove");

    char host_after[128] = { 0 };
    check(gethostname(host_after, sizeof(host_after)) == 0 &&
              strcmp(host_before, host_after) == 0,
          "host hostname untouched");
    (void)unlink("/host_secret_c1.txt");
    printf("c1: classic jail isolation (chroot, hostname, IPv4, privs) OK\n");
}

static int child_attach_jd_check(void *raw) {
    int jfd = *(int *)raw;
    if (jail_attach_jd(jfd) != 0) {
        fprintf(stderr, "child: jail_attach_jd(%d) failed: %s\n", jfd, strerror(errno));
        return 1;
    }
    return (get_sysctl_int("security.jail.jailed") == 1) ? 0 : 2;
}

static void test_jail_descriptors(void) {
    /* 1. Owning descriptor keeps non-persistent jail alive until close(jfd) */
    int jfd = -1;
    char k_name[] = "name", v_name[] = "j_desc_own";
    char k_path[] = "path", v_path[] = "/";
    char k_desc[] = "desc";
    struct iovec iov[6] = {
        { k_name, sizeof(k_name) }, { v_name, sizeof(v_name) },
        { k_path, sizeof(k_path) }, { v_path, sizeof(v_path) },
        { k_desc, sizeof(k_desc) }, { &jfd, sizeof(jfd) },
    };
    int jid = jail_set(iov, 6, JAIL_CREATE | JAIL_OWN_DESC);
    check(jid > 0 && jfd >= 0, "jail_set JAIL_OWN_DESC");

    int rc = run_child_expect_ok(child_attach_jd_check, &jfd);
    check(rc == 0, "jail_attach_jd on owning descriptor");

    struct iovec giov[2] = { { k_name, sizeof(k_name) }, { v_name, sizeof(v_name) } };
    check(jail_get(giov, 2, 0) == jid, "jail alive while owning desc open");
    close(jfd);
    check(jail_get(giov, 2, 0) < 0 && errno == ENOENT, "jail auto-removed when owning desc closed");

    /* 2. Non-owning descriptor + jail_remove_jd */
    jfd = -1;
    char v_name2[] = "j_desc_rm";
    char k_pers[] = "persist";
    struct iovec iov2[8] = {
        { k_name, sizeof(k_name) }, { v_name2, sizeof(v_name2) },
        { k_path, sizeof(k_path) }, { v_path, sizeof(v_path) },
        { k_pers, sizeof(k_pers) }, { NULL, 0 },
        { k_desc, sizeof(k_desc) }, { &jfd, sizeof(jfd) },
    };
    int jid2 = jail_set(iov2, 8, JAIL_CREATE | JAIL_GET_DESC);
    check(jid2 > 0 && jfd >= 0, "jail_set JAIL_GET_DESC");
    check(jail_remove_jd(jfd) == 0, "jail_remove_jd");
    close(jfd);
    struct iovec giov2[2] = { { k_name, sizeof(k_name) }, { v_name2, sizeof(v_name2) } };
    check(jail_get(giov2, 2, 0) < 0 && errno == ENOENT, "jail removed by jail_remove_jd");
    printf("c1: jail descriptors (JAIL_OWN_DESC, JAIL_GET_DESC, attach_jd, remove_jd) OK\n");
}

static int child_hierarchical_check(void *raw) {
    int pjid = *(int *)raw;
    if (jail_attach(pjid) != 0) {
        return 1;
    }
    char k_name[] = "name", v_c1[] = "c1", v_c2[] = "c2";
    char k_path[] = "path", v_path[] = "/";
    char k_pers[] = "persist";
    struct iovec iov1[6] = {
        { k_name, sizeof(k_name) }, { v_c1, sizeof(v_c1) },
        { k_path, sizeof(k_path) }, { v_path, sizeof(v_path) },
        { k_pers, sizeof(k_pers) }, { NULL, 0 },
    };
    int c1 = jail_set(iov1, 6, JAIL_CREATE);
    if (c1 <= 0) {
        fprintf(stderr, "child: failed creating child1: %s\n", strerror(errno));
        return 2;
    }
    /* Verify relative name seen from parent jail is "c1" */
    char got_name[64] = { 0 };
    char k_jid[] = "jid";
    struct iovec giov[4] = {
        { k_jid, sizeof(k_jid) },   { &c1, sizeof(c1) },
        { k_name, sizeof(k_name) }, { got_name, sizeof(got_name) },
    };
    if (jail_get(giov, 4, 0) != c1 || strcmp(got_name, "c1") != 0) {
        fprintf(stderr, "child: expected relative name 'c1', got '%s'\n", got_name);
        (void)jail_remove(c1);
        return 3;
    }
    /* children.max == 1: second child must fail EPERM */
    struct iovec iov2[6] = {
        { k_name, sizeof(k_name) }, { v_c2, sizeof(v_c2) },
        { k_path, sizeof(k_path) }, { v_path, sizeof(v_path) },
        { k_pers, sizeof(k_pers) }, { NULL, 0 },
    };
    if (jail_set(iov2, 6, JAIL_CREATE) > 0 || errno != EPERM) {
        fprintf(stderr, "child: second child should fail EPERM (errno=%d)\n", errno);
        (void)jail_remove(c1);
        return 4;
    }
    (void)jail_remove(c1);
    return 0;
}

static void test_hierarchical_jails(void) {
    int cmax = 1;
    char k_name[] = "name", v_name[] = "j_parent";
    char k_path[] = "path", v_path[] = "/";
    char k_cmax[] = "children.max";
    char k_pers[] = "persist";
    struct iovec iov[8] = {
        { k_name, sizeof(k_name) }, { v_name, sizeof(v_name) },
        { k_path, sizeof(k_path) }, { v_path, sizeof(v_path) },
        { k_cmax, sizeof(k_cmax) }, { &cmax, sizeof(cmax) },
        { k_pers, sizeof(k_pers) }, { NULL, 0 },
    };
    int pjid = jail_set(iov, 8, JAIL_CREATE);
    check(pjid > 0, "jail_set j_parent");
    int rc = run_child_expect_ok(child_hierarchical_check, &pjid);
    check(rc == 0, "hierarchical child + children.max check");
    check(jail_remove(pjid) == 0, "jail_remove j_parent");
    printf("c1: hierarchical jails & children.max OK\n");
}

static void iface_set_ipv4_up(const char *ifname, const char *ip_str) {
    int s = socket(AF_INET, SOCK_DGRAM, 0);
    check(s >= 0, "ioctl sock");
    struct ifaliasreq ifra = { 0 };
    snprintf(ifra.ifra_name, sizeof(ifra.ifra_name), "%s", ifname);
    struct sockaddr_in addr = { 0 }, mask = { 0 }, bcast = { 0 };
    addr.sin_len = sizeof(addr);
    addr.sin_family = AF_INET;
    inet_pton(AF_INET, ip_str, &addr.sin_addr);
    mask.sin_len = sizeof(mask);
    mask.sin_family = AF_INET;
    inet_pton(AF_INET, "255.255.255.0", &mask.sin_addr);
    bcast.sin_len = sizeof(bcast);
    bcast.sin_family = AF_INET;
    bcast.sin_addr.s_addr = (addr.sin_addr.s_addr & mask.sin_addr.s_addr) | ~mask.sin_addr.s_addr;
    memcpy(&ifra.ifra_addr, &addr, sizeof(addr));
    memcpy(&ifra.ifra_mask, &mask, sizeof(mask));
    memcpy(&ifra.ifra_broadaddr, &bcast, sizeof(bcast));
    check(ioctl(s, SIOCAIFADDR, &ifra) == 0, "SIOCAIFADDR");

    struct ifreq ifr = { 0 };
    snprintf(ifr.ifr_name, sizeof(ifr.ifr_name), "%s", ifname);
    check(ioctl(s, SIOCGIFFLAGS, &ifr) == 0, "SIOCGIFFLAGS");
    ifr.ifr_flags |= IFF_UP;
    check(ioctl(s, SIOCSIFFLAGS, &ifr) == 0, "SIOCSIFFLAGS UP");
    close(s);
}

typedef struct {
    int jid;
    char ep_b[IFNAMSIZ];
    int ready_pipe_w;
} vnet_srv_arg_t;

static int vnet_server_child(void *raw) {
    vnet_srv_arg_t *a = (vnet_srv_arg_t *)raw;
    if (jail_attach(a->jid) != 0) {
        return 1;
    }
    /* 1. Port-space isolation: host already bound TCP :18080, we bind :18080 too! */
    int iso = socket(AF_INET, SOCK_STREAM, 0);
    if (iso < 0) {
        return 2;
    }
    struct sockaddr_in sa_iso = { 0 };
    sa_iso.sin_len = sizeof(sa_iso);
    sa_iso.sin_family = AF_INET;
    sa_iso.sin_port = htons(18080);
    sa_iso.sin_addr.s_addr = htonl(INADDR_ANY);
    if (bind(iso, (struct sockaddr *)&sa_iso, sizeof(sa_iso)) != 0) {
        fprintf(stderr, "vnet child: TCP :18080 bind failed (port space leaked!): %s\n",
                strerror(errno));
        return 3;
    }
    close(iso);

    /* 2. Configure epairNb inside the VNET jail */
    iface_set_ipv4_up(a->ep_b, "10.99.0.2");

    int ufd = socket(AF_INET, SOCK_DGRAM, 0);
    int tfd = socket(AF_INET, SOCK_STREAM, 0);
    if (ufd < 0 || tfd < 0) {
        return 4;
    }
    struct sockaddr_in su = { 0 }, st = { 0 };
    su.sin_len = sizeof(su);
    su.sin_family = AF_INET;
    su.sin_port = htons(19091);
    inet_pton(AF_INET, "10.99.0.2", &su.sin_addr);
    if (bind(ufd, (struct sockaddr *)&su, sizeof(su)) != 0) {
        return 5;
    }
    st.sin_len = sizeof(st);
    st.sin_family = AF_INET;
    st.sin_port = htons(19090);
    inet_pton(AF_INET, "10.99.0.2", &st.sin_addr);
    if (bind(tfd, (struct sockaddr *)&st, sizeof(st)) != 0 || listen(tfd, 4) != 0) {
        return 6;
    }

    char go = 'G';
    (void)write(a->ready_pipe_w, &go, 1);
    close(a->ready_pipe_w);

    /* Echo 1 UDP datagram */
    char buf[128] = { 0 };
    struct sockaddr_in peer = { 0 };
    socklen_t plen = sizeof(peer);
    ssize_t n = recvfrom(ufd, buf, sizeof(buf), 0, (struct sockaddr *)&peer, &plen);
    if (n <= 0) {
        return 7;
    }
    (void)sendto(ufd, buf, (size_t)n, 0, (struct sockaddr *)&peer, plen);
    close(ufd);

    /* Echo 1 TCP stream payload */
    int cfd = accept(tfd, NULL, NULL);
    if (cfd < 0) {
        return 8;
    }
    n = recv(cfd, buf, sizeof(buf), 0);
    if (n <= 0) {
        return 9;
    }
    (void)send(cfd, buf, (size_t)n, 0);
    close(cfd);
    close(tfd);
    return 0;
}

static void test_vnet_epair_and_teardown(void) {
    int vnet_new = JAIL_SYS_NEW;
    char k_name[] = "name", v_name[] = "j_vnet";
    char k_path[] = "path", v_path[] = "/";
    char k_vnet[] = "vnet";
    char k_pers[] = "persist";
    struct iovec iov[8] = {
        { k_name, sizeof(k_name) }, { v_name, sizeof(v_name) },
        { k_path, sizeof(k_path) }, { v_path, sizeof(v_path) },
        { k_vnet, sizeof(k_vnet) }, { &vnet_new, sizeof(vnet_new) },
        { k_pers, sizeof(k_pers) }, { NULL, 0 },
    };
    int vjid = jail_set(iov, 8, JAIL_CREATE);
    check(vjid > 0, "jail_set j_vnet");

    /* Bind TCP :18080 on host to prove child VNET has independent port space */
    int host_iso = socket(AF_INET, SOCK_STREAM, 0);
    check(host_iso >= 0, "host iso socket");
    struct sockaddr_in sa_iso = { 0 };
    sa_iso.sin_len = sizeof(sa_iso);
    sa_iso.sin_family = AF_INET;
    sa_iso.sin_port = htons(18080);
    sa_iso.sin_addr.s_addr = htonl(INADDR_ANY);
    check(bind(host_iso, (struct sockaddr *)&sa_iso, sizeof(sa_iso)) == 0, "host bind :18080");

    /* Create epair pair via SIOCIFCREATE2 */
    int s = socket(AF_INET, SOCK_DGRAM, 0);
    check(s >= 0, "epair ioctl sock");
    struct ifreq ifr = { 0 };
    snprintf(ifr.ifr_name, sizeof(ifr.ifr_name), "epair");
    check(ioctl(s, SIOCIFCREATE2, &ifr) == 0, "SIOCIFCREATE2 epair");
    char ep_a[IFNAMSIZ] = { 0 }, ep_b[IFNAMSIZ] = { 0 };
    snprintf(ep_a, sizeof(ep_a), "%s", ifr.ifr_name);
    size_t alen = strlen(ep_a);
    check(alen >= 7 && ep_a[alen - 1] == 'a', "epairNa name format");
    snprintf(ep_b, sizeof(ep_b), "%.*sb", (int)(alen - 1), ep_a);

    /* Move epairNb into j_vnet via SIOCSIFVNET */
    memset(&ifr, 0, sizeof(ifr));
    snprintf(ifr.ifr_name, sizeof(ifr.ifr_name), "%s", ep_b);
    ifr.ifr_jid = vjid;
    check(ioctl(s, SIOCSIFVNET, &ifr) == 0, "SIOCSIFVNET epairNb -> j_vnet");
    check(if_nametoindex(ep_b) == 0, "epairNb disappeared from host VNET");

    /* Configure epairNa on host */
    iface_set_ipv4_up(ep_a, "10.99.0.1");

    int pfd[2] = { -1, -1 };
    check(pipe(pfd) == 0, "pipe");
    vnet_srv_arg_t arg = { .jid = vjid, .ready_pipe_w = pfd[1] };
    snprintf(arg.ep_b, sizeof(arg.ep_b), "%s", ep_b);

    pid_t pid = fork();
    check(pid >= 0, "fork vnet server");
    if (pid == 0) {
        close(pfd[0]);
        close(host_iso);
        close(s);
        _exit(vnet_server_child(&arg));
    }
    close(pfd[1]);
    char go = 0;
    check(read(pfd[0], &go, 1) == 1 && go == 'G', "vnet server ready");
    close(pfd[0]);

    /* 1. Cross-VNET UDP echo */
    int ucli = socket(AF_INET, SOCK_DGRAM, 0);
    check(ucli >= 0, "udp cli");
    struct sockaddr_in dst_u = { 0 };
    dst_u.sin_len = sizeof(dst_u);
    dst_u.sin_family = AF_INET;
    dst_u.sin_port = htons(19091);
    inet_pton(AF_INET, "10.99.0.2", &dst_u.sin_addr);
    const char *umsg = "MODERNBSD_VNET_UDP";
    check(sendto(ucli, umsg, strlen(umsg), 0, (struct sockaddr *)&dst_u, sizeof(dst_u)) ==
              (ssize_t)strlen(umsg),
          "cross-VNET UDP sendto");
    char rbuf[128] = { 0 };
    ssize_t rn = recv(ucli, rbuf, sizeof(rbuf) - 1, 0);
    check(rn == (ssize_t)strlen(umsg) && strcmp(rbuf, umsg) == 0, "cross-VNET UDP echo");
    close(ucli);

    /* 2. Cross-VNET TCP echo */
    int tcli = socket(AF_INET, SOCK_STREAM, 0);
    check(tcli >= 0, "tcp cli");
    struct sockaddr_in dst_t = { 0 };
    dst_t.sin_len = sizeof(dst_t);
    dst_t.sin_family = AF_INET;
    dst_t.sin_port = htons(19090);
    inet_pton(AF_INET, "10.99.0.2", &dst_t.sin_addr);
    check(connect(tcli, (struct sockaddr *)&dst_t, sizeof(dst_t)) == 0, "cross-VNET TCP connect");
    const char *tmsg = "MODERNBSD_VNET_TCP";
    check(send(tcli, tmsg, strlen(tmsg), 0) == (ssize_t)strlen(tmsg), "cross-VNET TCP send");
    memset(rbuf, 0, sizeof(rbuf));
    rn = recv(tcli, rbuf, sizeof(rbuf) - 1, 0);
    check(rn == (ssize_t)strlen(tmsg) && strcmp(rbuf, tmsg) == 0, "cross-VNET TCP echo");
    close(tcli);

    int st = 0;
    check(waitpid(pid, &st, 0) == pid && WIFEXITED(st) && WEXITSTATUS(st) == 0,
          "vnet server child exit 0");
    close(host_iso);

    /* Remove VNET jail -> epairNb MUST automatically return to host VNET! */
    check(jail_remove(vjid) == 0, "jail_remove j_vnet");
    check(if_nametoindex(ep_b) != 0, "epairNb returned to host after jail_remove");

    /* Destroy epair pair cleanly */
    memset(&ifr, 0, sizeof(ifr));
    snprintf(ifr.ifr_name, sizeof(ifr.ifr_name), "%s", ep_a);
    check(ioctl(s, SIOCIFDESTROY, &ifr) == 0, "SIOCIFDESTROY epairNa");
    check(if_nametoindex(ep_a) == 0 && if_nametoindex(ep_b) == 0, "both epair ends destroyed");
    close(s);
    printf("c1: VNET port isolation + cross-VNET epair UDP/TCP + auto-return OK\n");
}

int main(void) {
    test_sysctls_and_libjail_discovery();
    test_classic_jail_isolation();
    test_jail_descriptors();
    test_hierarchical_jails();
    test_vnet_epair_and_teardown();
    printf("=== TRACK_C1_JAIL_API_OK ===\n");
    return 0;
}
