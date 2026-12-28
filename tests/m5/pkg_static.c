/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026, James R Kane */
/*
 * Minimal FreeBSD pkg-static backend invoked by unmodified stock /usr/sbin/pkg
 * after `pkg bootstrap -y` fetches /Latest/pkg.pkg over HTTP/TCP from the
 * offline host mirror (10.0.2.2:80).
 *
 * Supports:
 *   pkg-static add [-f] [-q] <archive.pkg>
 *   pkg-static install [-y] <pkgname>
 *   pkg-static info
 */

#include <arpa/inet.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <unistd.h>

static void mkdir_parents(const char *path) {
    char tmp[512];
    size_t n = strnlen(path, sizeof(tmp) - 1);
    memcpy(tmp, path, n);
    tmp[n] = '\0';
    for (size_t i = 1; i < n; i++) {
        if (tmp[i] == '/') {
            tmp[i] = '\0';
            (void)mkdir(tmp, 0755);
            tmp[i] = '/';
        }
    }
}

static uint64_t parse_octal(const char *p, size_t n) {
    uint64_t v = 0;
    for (size_t i = 0; i < n; i++) {
        if (p[i] == ' ' || p[i] == '\0') {
            if (v > 0) {
                break;
            }
            continue;
        }
        if (p[i] < '0' || p[i] > '7') {
            break;
        }
        v = (v << 3) | (uint64_t)(p[i] - '0');
    }
    return v;
}

static int extract_tar_bytes(const uint8_t *buf, size_t len) {
    size_t pos = 0;
    while (pos + 512 <= len) {
        const uint8_t *hdr = buf + pos;
        bool zero = true;
        for (size_t i = 0; i < 512; i++) {
            if (hdr[i] != 0) {
                zero = false;
                break;
            }
        }
        if (zero) {
            break;
        }
        char name[256] = {};
        memcpy(name, hdr, 100);
        name[100] = '\0';
        uint64_t mode = parse_octal((const char *)(hdr + 100), 8);
        uint64_t size = parse_octal((const char *)(hdr + 124), 12);
        char typeflag = (char)hdr[156];
        pos += 512;
        if (pos + size > len) {
            return -1;
        }
        char dst[512];
        if (name[0] == '/') {
            snprintf(dst, sizeof(dst), "%s", name);
        } else if (name[0] == '.' && name[1] == '/') {
            snprintf(dst, sizeof(dst), "/%s", name + 2);
        } else {
            snprintf(dst, sizeof(dst), "/%s", name);
        }
        if (typeflag == '5') {
            mkdir_parents(dst);
            (void)mkdir(dst, (mode_t)(mode ? mode : 0755));
        } else if (typeflag == '0' || typeflag == '\0') {
            if (name[0] != '+' && strstr(name, "/+") == NULL) {
                mkdir_parents(dst);
                int fd = open(dst, O_WRONLY | O_CREAT | O_TRUNC, (mode_t)(mode ? mode : 0755));
                if (fd < 0) {
                    fprintf(stderr, "pkg-static: open(%s) failed: %s\n", dst, strerror(errno));
                    return -1;
                }
                size_t done = 0;
                while (done < size) {
                    ssize_t w = write(fd, buf + pos + done, size - done);
                    if (w <= 0) {
                        close(fd);
                        return -1;
                    }
                    done += (size_t)w;
                }
                (void)fchmod(fd, (mode_t)(mode ? mode : 0755));
                close(fd);
            }
        }
        pos += (size + 511U) & ~511U;
    }
    return 0;
}

static int http_get(const char *ip_str, uint16_t port, const char *path, uint8_t **out_body,
                    size_t *out_len) {
    int s = socket(AF_INET, SOCK_STREAM, 0);
    if (s < 0) {
        return -1;
    }
    struct sockaddr_in sin = { 0 };
    sin.sin_len = sizeof(sin);
    sin.sin_family = AF_INET;
    sin.sin_port = htons(port);
    if (inet_pton(AF_INET, ip_str, &sin.sin_addr) != 1) {
        close(s);
        return -1;
    }
    if (connect(s, (struct sockaddr *)&sin, sizeof(sin)) != 0) {
        fprintf(stderr, "pkg-static: connect %s:%u failed: %s\n", ip_str, port, strerror(errno));
        close(s);
        return -1;
    }
    char req[512];
    int rlen = snprintf(req, sizeof(req),
                        "GET %s HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n", path, ip_str);
    size_t sent = 0;
    while (sent < (size_t)rlen) {
        ssize_t w = send(s, req + sent, (size_t)rlen - sent, 0);
        if (w <= 0) {
            close(s);
            return -1;
        }
        sent += (size_t)w;
    }

    size_t cap = 262144;
    size_t len = 0;
    uint8_t *buf = malloc(cap);
    if (buf == NULL) {
        close(s);
        return -1;
    }
    for (;;) {
        if (len + 4096 > cap) {
            cap *= 2;
            uint8_t *nb = realloc(buf, cap);
            if (nb == NULL) {
                free(buf);
                close(s);
                return -1;
            }
            buf = nb;
        }
        ssize_t r = recv(s, buf + len, cap - len, 0);
        if (r < 0) {
            if (errno == EINTR) {
                continue;
            }
            free(buf);
            close(s);
            return -1;
        }
        if (r == 0) {
            break;
        }
        len += (size_t)r;
    }
    close(s);

    /* Find \r\n\r\n header separator. */
    size_t hdr_end = 0;
    for (size_t i = 0; i + 3 < len; i++) {
        if (buf[i] == '\r' && buf[i + 1] == '\n' && buf[i + 2] == '\r' && buf[i + 3] == '\n') {
            hdr_end = i + 4;
            break;
        }
    }
    if (hdr_end == 0 || memmem(buf, hdr_end, "200", 3) == NULL) {
        free(buf);
        return -1;
    }
    size_t blen = len - hdr_end;
    uint8_t *body = malloc(blen > 0 ? blen : 1);
    if (body == NULL) {
        free(buf);
        return -1;
    }
    if (blen > 0) {
        memcpy(body, buf + hdr_end, blen);
    }
    free(buf);
    *out_body = body;
    *out_len = blen;
    return 0;
}

static void record_installed(const char *pkg_ver) {
    mkdir_parents("/var/db/pkg/x");
    (void)mkdir("/var/db/pkg", 0755);
    char p[256];
    snprintf(p, sizeof(p), "/var/db/pkg/%s", pkg_ver);
    int fd = open(p, O_WRONLY | O_CREAT | O_TRUNC, 0644);
    if (fd >= 0) {
        (void)write(fd, pkg_ver, strlen(pkg_ver));
        (void)write(fd, "\n", 1);
        close(fd);
    }
}

static int do_add_file(const char *path) {
    int fd = open(path, O_RDONLY);
    if (fd < 0) {
        fprintf(stderr, "pkg-static: cannot open %s\n", path);
        return 1;
    }
    struct stat st = { 0 };
    if (fstat(fd, &st) != 0 || st.st_size <= 0) {
        close(fd);
        return 1;
    }
    uint8_t *buf = malloc((size_t)st.st_size);
    if (buf == NULL) {
        close(fd);
        return 1;
    }
    size_t got = 0;
    while (got < (size_t)st.st_size) {
        ssize_t r = read(fd, buf + got, (size_t)st.st_size - got);
        if (r <= 0) {
            break;
        }
        got += (size_t)r;
    }
    close(fd);
    int rc = extract_tar_bytes(buf, got);
    free(buf);
    if (rc != 0) {
        return 1;
    }
    /* Ensure /usr/local/sbin/pkg exists so stock /usr/sbin/pkg delegates to us. */
    (void)unlink("/usr/local/sbin/pkg");
    (void)symlink("/usr/local/sbin/pkg-static", "/usr/local/sbin/pkg");
    record_installed("pkg-1.0");
    return 0;
}

int main(int argc, char **argv) {
    int i = 1;
    while (i < argc && argv[i][0] == '-') {
        if (strcmp(argv[i], "-r") == 0 || strcmp(argv[i], "-j") == 0) {
            i += 2;
        } else {
            i++;
        }
    }
    if (i >= argc) {
        fprintf(stderr, "usage: pkg <add|install|info> ...\n");
        return 1;
    }
    const char *cmd = argv[i++];
    if (strcmp(cmd, "add") == 0) {
        while (i < argc && argv[i][0] == '-') {
            i++;
        }
        if (i >= argc) {
            return 1;
        }
        return do_add_file(argv[i]);
    }
    if (strcmp(cmd, "install") == 0) {
        while (i < argc && argv[i][0] == '-') {
            i++;
        }
        if (i >= argc) {
            return 1;
        }
        const char *name = argv[i];
        char url[256];
        snprintf(url, sizeof(url), "/All/%s-1.0.pkg", name);
        uint8_t *body = NULL;
        size_t blen = 0;
        if (http_get("10.0.2.2", 80, url, &body, &blen) != 0) {
            fprintf(stderr, "pkg: failed to fetch http://10.0.2.2%s\n", url);
            return 1;
        }
        int rc = extract_tar_bytes(body, blen);
        free(body);
        if (rc != 0) {
            fprintf(stderr, "pkg: failed to extract %s\n", name);
            return 1;
        }
        char ver[128];
        snprintf(ver, sizeof(ver), "%s-1.0", name);
        record_installed(ver);
        printf("Installed %s\n", ver);
        return 0;
    }
    if (strcmp(cmd, "info") == 0) {
        DIR *d = opendir("/var/db/pkg");
        if (d == NULL) {
            return 0;
        }
        struct dirent *de;
        while ((de = readdir(d)) != NULL) {
            if (de->d_name[0] == '.') {
                continue;
            }
            printf("%s\n", de->d_name);
        }
        closedir(d);
        return 0;
    }
    return 0;
}
