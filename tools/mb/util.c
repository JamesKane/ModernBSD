/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026, James R Kane */
/* Process and filesystem helpers for `./mb`. */

#include "mb.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

const char *const k_all_isas[3] = { "amd64", "arm64", "riscv64" };
const char *const k_all_triples[3] = {
    "x86_64-unknown-none-elf",
    "aarch64-unknown-none-elf",
    "riscv64-unknown-none-elf",
};
const char *const k_freebsd_triples[3] = {
    "x86_64-unknown-freebsd16.0",
    "aarch64-unknown-freebsd16.0",
    "riscv64-unknown-freebsd16.0",
};

bool parse_isa(const char *name, mb_isa_t *out) {
    for (int i = 0; i < 3; i++) {
        if (strcmp(name, k_all_isas[i]) == 0) {
            *out = (mb_isa_t)i;
            return true;
        }
    }
    return false;
}

const char *isa_name(mb_isa_t isa) {
    return k_all_isas[(int)isa];
}

int run_argv(char *const argv[], bool quiet) {
    pid_t pid = fork();
    if (pid < 0) {
        perror("fork");
        return 1;
    }
    if (pid == 0) {
        if (quiet) {
            if (freopen("/dev/null", "w", stdout) == nullptr ||
                freopen("/dev/null", "w", stderr) == nullptr) {
                _exit(127);
            }
        }
        execvp(argv[0], argv);
        perror(argv[0]);
        _exit(127);
    }
    int status = 0;
    if (waitpid(pid, &status, 0) < 0) {
        perror("waitpid");
        return 1;
    }
    if (WIFEXITED(status)) {
        return WEXITSTATUS(status);
    }
    return 1;
}

int run_sh(const char *cmd) {
    char *argv[] = { "sh", "-c", (char *)cmd, nullptr };
    return run_argv(argv, false);
}

bool capture_sh(const char *cmd, char **out_buf, size_t *out_len) {
    FILE *p = popen(cmd, "r");
    if (p == nullptr) {
        return false;
    }
    size_t cap = 4096;
    size_t len = 0;
    char *buf = malloc(cap);
    if (buf == nullptr) {
        pclose(p);
        return false;
    }
    for (;;) {
        if (len + 4096 >= cap) {
            cap *= 2;
            char *next = realloc(buf, cap);
            if (next == nullptr) {
                free(buf);
                pclose(p);
                return false;
            }
            buf = next;
        }
        size_t got = fread(buf + len, 1, 4096, p);
        len += got;
        if (got < 4096) {
            break;
        }
    }
    int rc = pclose(p);
    buf[len] = '\0';
    if (rc != 0) {
        free(buf);
        return false;
    }
    *out_buf = buf;
    if (out_len != nullptr) {
        *out_len = len;
    }
    return true;
}

bool starts_with(const char *s, const char *prefix) {
    return strncmp(s, prefix, strlen(prefix)) == 0;
}

bool ends_with(const char *s, const char *suffix) {
    size_t slen = strlen(s);
    size_t suflen = strlen(suffix);
    return slen >= suflen && strcmp(s + slen - suflen, suffix) == 0;
}

bool file_exists(const char *path) {
    struct stat st;
    return stat(path, &st) == 0 && S_ISREG(st.st_mode);
}

bool dir_exists(const char *path) {
    struct stat st;
    return stat(path, &st) == 0 && S_ISDIR(st.st_mode);
}

bool mkdir_p(const char *path) {
    char tmp[PATH_MAX];
    size_t n = strlen(path);
    if (n == 0 || n >= sizeof(tmp)) {
        return false;
    }
    memcpy(tmp, path, n + 1);
    for (char *p = tmp + 1; *p != '\0'; p++) {
        if (*p == '/') {
            *p = '\0';
            if (mkdir(tmp, 0755) != 0 && errno != EEXIST) {
                return false;
            }
            *p = '/';
        }
    }
    if (mkdir(tmp, 0755) != 0 && errno != EEXIST) {
        return false;
    }
    return true;
}

bool copy_file(const char *src, const char *dst, mode_t mode) {
    int in_fd = open(src, O_RDONLY);
    if (in_fd < 0) {
        return false;
    }
    int out_fd = open(dst, O_WRONLY | O_CREAT | O_TRUNC, mode);
    if (out_fd < 0) {
        close(in_fd);
        return false;
    }
    char buf[65536];
    for (;;) {
        ssize_t r = read(in_fd, buf, sizeof(buf));
        if (r < 0) {
            close(in_fd);
            close(out_fd);
            return false;
        }
        if (r == 0) {
            break;
        }
        ssize_t off = 0;
        while (off < r) {
            ssize_t w = write(out_fd, buf + off, (size_t)(r - off));
            if (w <= 0) {
                close(in_fd);
                close(out_fd);
                return false;
            }
            off += w;
        }
    }
    fchmod(out_fd, mode);
    close(in_fd);
    close(out_fd);
    return true;
}

bool copy_tree(const char *src, const char *dst) {
    if (!mkdir_p(dst)) {
        return false;
    }
    DIR *d = opendir(src);
    if (d == nullptr) {
        return false;
    }
    struct dirent *ent = nullptr;
    while ((ent = readdir(d)) != nullptr) {
        if (strcmp(ent->d_name, ".") == 0 || strcmp(ent->d_name, "..") == 0) {
            continue;
        }
        char sp[PATH_MAX];
        char dp[PATH_MAX];
        snprintf(sp, sizeof(sp), "%s/%s", src, ent->d_name);
        snprintf(dp, sizeof(dp), "%s/%s", dst, ent->d_name);
        struct stat st;
        if (stat(sp, &st) != 0) {
            closedir(d);
            return false;
        }
        if (S_ISDIR(st.st_mode)) {
            if (!copy_tree(sp, dp)) {
                closedir(d);
                return false;
            }
        } else if (S_ISREG(st.st_mode)) {
            if (!copy_file(sp, dp, st.st_mode & 0777)) {
                closedir(d);
                return false;
            }
        }
    }
    closedir(d);
    return true;
}

bool read_file_all(const char *path, char **out_buf, size_t *out_len) {
    FILE *f = fopen(path, "rb");
    if (f == nullptr) {
        return false;
    }
    if (fseek(f, 0, SEEK_END) != 0) {
        fclose(f);
        return false;
    }
    long sz = ftell(f);
    if (sz < 0) {
        fclose(f);
        return false;
    }
    rewind(f);
    char *buf = malloc((size_t)sz + 1);
    if (buf == nullptr) {
        fclose(f);
        return false;
    }
    if (sz > 0 && fread(buf, 1, (size_t)sz, f) != (size_t)sz) {
        free(buf);
        fclose(f);
        return false;
    }
    buf[sz] = '\0';
    fclose(f);
    *out_buf = buf;
    if (out_len != nullptr) {
        *out_len = (size_t)sz;
    }
    return true;
}

bool write_file_all(const char *path, const void *data, size_t len) {
    FILE *f = fopen(path, "wb");
    if (f == nullptr) {
        return false;
    }
    if (len > 0 && fwrite(data, 1, len, f) != len) {
        fclose(f);
        return false;
    }
    return fclose(f) == 0;
}

bool get_clang_resource_include(char *buf, size_t buf_sz) {
    char *out = nullptr;
    if (!capture_sh("clang -print-resource-dir", &out, nullptr)) {
        return false;
    }
    size_t n = strlen(out);
    while (n > 0 && (out[n - 1] == '\n' || out[n - 1] == '\r')) {
        out[--n] = '\0';
    }
    int w = snprintf(buf, buf_sz, "%s/include", out);
    free(out);
    return w > 0 && (size_t)w < buf_sz;
}
