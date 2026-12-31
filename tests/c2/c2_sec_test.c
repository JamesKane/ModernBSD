/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026, James R Kane */
/*
 * Track C2 FreeBSD 16.0 Userland Security Controls Verification Suite:
 *   - OpenBSM v11 Audit syscalls (audit/auditon/auditctl/getauid/setauid/
 *     getaudit_addr/setaudit_addr) + /dev/auditpipe live binary records
 *   - MAC Framework (mac_is_present, Biba no-write-up/no-read-down, portacl)
 *   - RCTL/RACCT (rctl_add_rule/get_rules/get_limits/get_racct/remove_rule +
 *     live openfiles EMFILE & maxproc EAGAIN enforcement)
 */

#include <sys/param.h>
#include <sys/ioctl.h>
#include <sys/mac.h>
#include <sys/rctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/sysctl.h>
#include <sys/wait.h>
#include <arpa/inet.h>
#include <bsm/audit.h>
#include <bsm/audit_record.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <security/audit/audit_ioctl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static void die(const char *msg) {
    fprintf(stderr, "FAIL: %s (errno=%d: %s)\n", msg, errno, strerror(errno));
    exit(1);
}

static void check(int cond, const char *msg) {
    if (!cond) {
        die(msg);
    }
}

static int run_child(int (*fn)(void *), void *arg) {
    pid_t pid = fork();
    if (pid < 0) {
        die("fork");
    }
    if (pid == 0) {
        _exit(fn(arg));
    }
    int st = 0;
    if (waitpid(pid, &st, 0) < 0) {
        die("waitpid");
    }
    return WIFEXITED(st) ? WEXITSTATUS(st) : 99;
}

static void test_bsm_audit(void) {
    /* 1. setauid / getauid & setaudit_addr / getaudit_addr */
    au_id_t auid = 1001;
    check(setauid(&auid) == 0, "setauid(1001)");
    au_id_t got_auid = 0;
    check(getauid(&got_auid) == 0 && got_auid == 1001, "getauid == 1001");

    struct auditinfo_addr aia = { 0 };
    check(getaudit_addr(&aia, sizeof(aia)) == 0, "getaudit_addr");
    check(aia.ai_auid == 1001, "auditinfo_addr auid == 1001");
    aia.ai_asid = 777;
    aia.ai_mask.am_success = 0xffffffffU;
    aia.ai_mask.am_failure = 0xffffffffU;
    check(setaudit_addr(&aia, sizeof(aia)) == 0, "setaudit_addr");
    memset(&aia, 0, sizeof(aia));
    check(getaudit_addr(&aia, sizeof(aia)) == 0 && aia.ai_asid == 777, "auditinfo_addr asid == 777");

    /* 2. auditon(A_GETCOND, A_GETPOLICY, A_GETQCTRL, A_GETPINFO_ADDR) */
    int cond = 0;
    check(auditon(A_GETCOND, &cond, sizeof(cond)) == 0, "auditon A_GETCOND");
    struct au_qctrl qc = { 0 };
    check(auditon(A_GETQCTRL, &qc, sizeof(qc)) == 0 && qc.aq_hiwater > 0, "auditon A_GETQCTRL");
    struct auditpinfo_addr api = { 0 };
    api.ap_pid = getpid();
    check(auditon(A_GETPINFO_ADDR, &api, sizeof(api)) == 0 && api.ap_asid == 777,
          "auditon A_GETPINFO_ADDR");

    /* 3. Open /dev/auditpipe & test AUDITPIPE_* ioctls */
    int apfd = open("/dev/auditpipe", O_RDONLY | O_NONBLOCK);
    check(apfd >= 0, "open /dev/auditpipe");
    unsigned int qlim = 0, maxsz = 0;
    check(ioctl(apfd, AUDITPIPE_GET_QLIMIT, &qlim) == 0 && qlim > 0, "AUDITPIPE_GET_QLIMIT");
    check(ioctl(apfd, AUDITPIPE_GET_MAXAUDITDATA, &maxsz) == 0 && maxsz > 0,
          "AUDITPIPE_GET_MAXAUDITDATA");
    check(ioctl(apfd, AUDITPIPE_FLUSH, NULL) == 0, "AUDITPIPE_FLUSH");

    /* 4. Start BSM trail file via auditctl, perform audited open, read /dev/auditpipe */
    (void)unlink("/tmp/c2.trail");
    check(auditctl("/tmp/c2.trail") == 0, "auditctl /tmp/c2.trail");
    check(auditon(A_GETCOND, &cond, sizeof(cond)) == 0 && cond == AUC_AUDITING,
          "auditon cond == AUC_AUDITING");

    int tfd = open("/tmp/c2_audit_target", O_CREAT | O_RDWR | O_TRUNC, 0644);
    check(tfd >= 0, "audited open /tmp/c2_audit_target");
    close(tfd);

    unsigned char pbuf[2048] = { 0 };
    ssize_t rn = read(apfd, pbuf, sizeof(pbuf));
    check(rn >= 25, "read live BSM record from /dev/auditpipe");
    check(pbuf[0] == AUT_HEADER32 && pbuf[5] == 11, "BSM header32 v11 on auditpipe");
    check(pbuf[rn - 7] == AUT_TRAILER && pbuf[rn - 6] == 0xb1 && pbuf[rn - 5] == 0x05,
          "BSM trailer magic 0xb105 on auditpipe");

    /* 5. Submit valid BSM record from userland via audit(2) */
    check(audit(pbuf, (int)rn) == 0, "audit(2) user record submit");
    close(apfd);

    /* Stop trail & verify trail file has BSM bytes for stock praudit */
    check(auditctl(NULL) == 0, "auditctl(NULL) stop");
    struct stat st = { 0 };
    check(stat("/tmp/c2.trail", &st) == 0 && st.st_size >= rn, "/tmp/c2.trail non-empty");
    printf("c2: BSM audit syscalls + /dev/auditpipe + trail (%lld bytes) OK\n",
           (long long)st.st_size);
}

static int child_biba_low(void *arg) {
    (void)arg;
    mac_t lbl = NULL;
    if (mac_from_text(&lbl, "biba/low") != 0 || mac_set_proc(lbl) != 0) {
        return 1;
    }
    mac_free(lbl);

    /* Low subject CAN read high object, CANNOT write high object (no write-up). */
    int rfd = open("/tmp/c2_biba_hi", O_RDONLY);
    if (rfd < 0) {
        fprintf(stderr, "biba/low read high failed: %s\n", strerror(errno));
        return 2;
    }
    close(rfd);
    int wfd = open("/tmp/c2_biba_hi", O_WRONLY);
    if (wfd >= 0 || errno != EACCES) {
        fprintf(stderr, "biba/low write high should fail EACCES (fd=%d errno=%d)\n", wfd, errno);
        if (wfd >= 0) {
            close(wfd);
        }
        return 3;
    }
    return 0;
}

static int child_biba_high(void *arg) {
    (void)arg;
    mac_t lbl = NULL;
    if (mac_from_text(&lbl, "biba/high") != 0 || mac_set_proc(lbl) != 0) {
        return 1;
    }
    mac_free(lbl);

    /* High subject CANNOT read low object (no read-down), CAN write low object. */
    int rfd = open("/tmp/c2_biba_lo", O_RDONLY);
    if (rfd >= 0 || errno != EACCES) {
        fprintf(stderr, "biba/high read low should fail EACCES (fd=%d errno=%d)\n", rfd, errno);
        if (rfd >= 0) {
            close(rfd);
        }
        return 2;
    }
    int wfd = open("/tmp/c2_biba_lo", O_WRONLY);
    if (wfd < 0) {
        fprintf(stderr, "biba/high write low failed: %s\n", strerror(errno));
        return 3;
    }
    close(wfd);
    return 0;
}

static int child_portacl(void *arg) {
    (void)arg;
    if (setuid(1001) != 0) {
        return 1;
    }
    int s1 = socket(AF_INET, SOCK_STREAM, 0);
    int s2 = socket(AF_INET, SOCK_STREAM, 0);
    if (s1 < 0 || s2 < 0) {
        return 2;
    }
    struct sockaddr_in a80 = { 0 }, a81 = { 0 };
    a80.sin_len = sizeof(a80);
    a80.sin_family = AF_INET;
    a80.sin_port = htons(80);
    a80.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    if (bind(s1, (struct sockaddr *)&a80, sizeof(a80)) != 0) {
        fprintf(stderr, "portacl uid 1001 bind :80 failed: %s\n", strerror(errno));
        return 3;
    }
    a81.sin_len = sizeof(a81);
    a81.sin_family = AF_INET;
    a81.sin_port = htons(81);
    a81.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    if (bind(s2, (struct sockaddr *)&a81, sizeof(a81)) == 0 || errno != EACCES) {
        fprintf(stderr, "portacl uid 1001 bind :81 should fail EACCES (errno=%d)\n", errno);
        return 4;
    }
    close(s1);
    close(s2);
    return 0;
}

static void test_mac_policies(void) {
    check(mac_is_present(NULL) == 1, "mac_is_present(NULL) == 1");
    check(mac_is_present("biba") == 1, "mac_is_present(biba) == 1");
    check(mac_is_present("bsdextended") == 1, "mac_is_present(bsdextended) == 1");
    check(mac_is_present("seeotheruids") == 1, "mac_is_present(seeotheruids) == 1");
    check(mac_is_present("portacl") == 1, "mac_is_present(portacl) == 1");

    int f1 = open("/tmp/c2_biba_hi", O_CREAT | O_RDWR | O_TRUNC, 0666);
    int f2 = open("/tmp/c2_biba_lo", O_CREAT | O_RDWR | O_TRUNC, 0666);
    check(f1 >= 0 && f2 >= 0, "create biba test files");
    close(f1);
    close(f2);

    mac_t lhi = NULL, llo = NULL, lget = NULL;
    char *txt = NULL;
    check(mac_from_text(&lhi, "biba/high") == 0, "mac_from_text biba/high");
    check(mac_from_text(&llo, "biba/low") == 0, "mac_from_text biba/low");
    check(mac_set_file("/tmp/c2_biba_hi", lhi) == 0, "mac_set_file biba/high");
    check(mac_set_file("/tmp/c2_biba_lo", llo) == 0, "mac_set_file biba/low");
    check(mac_prepare(&lget, "biba") == 0 && mac_get_file("/tmp/c2_biba_hi", lget) == 0 &&
              mac_to_text(lget, &txt) == 0 && strcmp(txt, "biba/high") == 0,
          "mac_get_file readback biba/high");
    free(txt);
    mac_free(lget);
    mac_free(lhi);
    mac_free(llo);

    check(run_child(child_biba_low, NULL) == 0, "biba/low no-write-up");
    check(run_child(child_biba_high, NULL) == 0, "biba/high no-read-down");

    /* portacl enforcement */
    int one = 1, zero = 0;
    const char *pr = "uid:1001:tcp:80";
    check(sysctlbyname("security.mac.portacl.rules", NULL, NULL, pr, strlen(pr)) == 0,
          "set portacl rules");
    check(sysctlbyname("security.mac.portacl.suser_exempt", NULL, NULL, &zero, sizeof(zero)) == 0,
          "portacl suser_exempt=0");
    check(sysctlbyname("security.mac.portacl.enabled", NULL, NULL, &one, sizeof(one)) == 0,
          "portacl enabled=1");
    check(run_child(child_portacl, NULL) == 0, "portacl uid 1001 :80 ok / :81 EACCES");
    check(sysctlbyname("security.mac.portacl.enabled", NULL, NULL, &zero, sizeof(zero)) == 0,
          "portacl enabled=0");
    check(sysctlbyname("security.mac.portacl.suser_exempt", NULL, NULL, &one, sizeof(one)) == 0,
          "portacl suser_exempt=1");
    printf("c2: MAC framework (biba integrity + portacl + 4 base policies) OK\n");
}

static int child_rctl_openfiles(void *arg) {
    int rpipe = *(int *)arg;
    char go = 0;
    if (read(rpipe, &go, 1) != 1) {
        return 1;
    }
    int fds[16];
    int opened = 0;
    int hit_emfile = 0;
    for (int i = 0; i < 16; i++) {
        fds[i] = open("/dev/null", O_RDONLY);
        if (fds[i] < 0) {
            if (errno == EMFILE) {
                hit_emfile = 1;
            }
            break;
        }
        opened++;
    }
    for (int i = 0; i < opened; i++) {
        close(fds[i]);
    }
    if (!hit_emfile) {
        fprintf(stderr, "rctl child did not hit EMFILE (opened=%d)\n", opened);
        return 2;
    }
    /* Now verify maxproc:deny=1 blocks fork with EAGAIN */
    pid_t sub = fork();
    if (sub == 0) {
        _exit(0);
    }
    if (sub > 0 || errno != EAGAIN) {
        fprintf(stderr, "rctl child fork should fail EAGAIN (sub=%d errno=%d)\n", (int)sub, errno);
        return 3;
    }
    return 0;
}

static void test_rctl_racct(void) {
    int en = 0;
    size_t elen = sizeof(en);
    check(sysctlbyname("kern.racct.enable", &en, &elen, NULL, 0) == 0 && en == 1,
          "kern.racct.enable == 1");

    char filt[64] = { 0 };
    snprintf(filt, sizeof(filt), "process:%d", (int)getpid());
    char out[4096] = { 0 };
    check(rctl_get_racct(filt, strlen(filt) + 1, out, sizeof(out)) == 0, "rctl_get_racct");
    check(strstr(out, "openfiles=") != NULL && strstr(out, "maxproc=1") != NULL,
          "rctl_get_racct reports live openfiles & maxproc");

    int pfd[2] = { -1, -1 };
    check(pipe(pfd) == 0, "pipe");
    pid_t cpid = fork();
    check(cpid >= 0, "fork rctl child");
    if (cpid == 0) {
        close(pfd[1]);
        _exit(child_rctl_openfiles(&pfd[0]));
    }
    close(pfd[0]);

    char r_of[128], r_mp[128], r_filt[64];
    snprintf(r_of, sizeof(r_of), "process:%d:openfiles:deny=6", (int)cpid);
    snprintf(r_mp, sizeof(r_mp), "process:%d:maxproc:deny=1", (int)cpid);
    snprintf(r_filt, sizeof(r_filt), "process:%d:", (int)cpid);
    check(rctl_add_rule(r_of, strlen(r_of) + 1, NULL, 0) == 0, "rctl_add_rule openfiles");
    check(rctl_add_rule(r_mp, strlen(r_mp) + 1, NULL, 0) == 0, "rctl_add_rule maxproc");

    memset(out, 0, sizeof(out));
    check(rctl_get_rules(r_filt, strlen(r_filt) + 1, out, sizeof(out)) == 0 &&
              strstr(out, "openfiles:deny=6") != NULL && strstr(out, "maxproc:deny=1") != NULL,
          "rctl_get_rules readback");

    char go = 'G';
    check(write(pfd[1], &go, 1) == 1, "signal rctl child");
    close(pfd[1]);

    int st = 0;
    check(waitpid(cpid, &st, 0) == cpid && WIFEXITED(st) && WEXITSTATUS(st) == 0,
          "rctl child enforced openfiles EMFILE + maxproc EAGAIN");
    check(rctl_remove_rule(r_filt, strlen(r_filt) + 1, NULL, 0) == 0, "rctl_remove_rule");
    printf("c2: RCTL/RACCT live accounting + openfiles/maxproc enforcement OK\n");
}

int main(void) {
    test_bsm_audit();
    test_mac_policies();
    test_rctl_racct();
    printf("=== TRACK_C2_SEC_API_OK ===\n");
    return 0;
}
