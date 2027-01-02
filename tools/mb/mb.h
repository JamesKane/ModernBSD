/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026, James R Kane */
/* Internal header for the ModernBSD C23 front-door CLI (`./mb`). */

#ifndef MB_TOOLS_MB_H
#define MB_TOOLS_MB_H

#define _XOPEN_SOURCE 700

#include <limits.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <sys/stat.h>
#include <sys/types.h>

typedef enum {
    ISA_AMD64 = 0,
    ISA_ARM64 = 1,
    ISA_RISCV64 = 2,
} mb_isa_t;

extern const char *const k_all_isas[3];
extern const char *const k_all_triples[3];
extern const char *const k_freebsd_triples[3];

bool parse_isa(const char *name, mb_isa_t *out);
const char *isa_name(mb_isa_t isa);

/* util.c */
int run_argv(char *const argv[], bool quiet);
int run_sh(const char *cmd);
bool capture_sh(const char *cmd, char **out_buf, size_t *out_len);
bool starts_with(const char *s, const char *prefix);
bool ends_with(const char *s, const char *suffix);
bool file_exists(const char *path);
bool dir_exists(const char *path);
bool mkdir_p(const char *path);
bool copy_file(const char *src, const char *dst, mode_t mode);
bool copy_tree(const char *src, const char *dst);
bool read_file_all(const char *path, char **out_buf, size_t *out_len);
bool write_file_all(const char *path, const void *data, size_t len);
bool get_clang_resource_include(char *buf, size_t buf_sz);

/* check.c */
int cmd_check(void);

/* probe.c */
int cmd_probe(void);

/* freebsd.c */
typedef struct {
    char base_dir[PATH_MAX];
    char loader_dir[PATH_MAX];
    char oracle_dir[PATH_MAX];
    char host_tools_dir[PATH_MAX];
    char revision[64];
    bool is_shared_cache;
} freebsd_paths_t;

bool freebsd_resolve_paths(mb_isa_t isa, freebsd_paths_t *out);
bool freebsd_ensure_loader(mb_isa_t isa, freebsd_paths_t *out);
bool freebsd_ensure_oracle(mb_isa_t isa, freebsd_paths_t *out);
bool freebsd_check_source(char *rev_out, size_t rev_sz);

/* qemu.c */
bool prepare_edk2_flash(mb_isa_t isa, const char *work_dir, char *code_out, size_t code_sz,
                        char *vars_out, size_t vars_sz);
bool make_oracle_disk(mb_isa_t isa, const freebsd_paths_t *fb, const char *work_dir,
                      const char *runner_path, const char *script_path,
                      const char *extra_loader_conf, const char *free_space,
                      const char *extra_manifest_lines, char *disk_out, size_t disk_sz);
bool wait_for_substr(int fd, char *buf, size_t *len, size_t cap, const char *needle,
                     size_t search_from, int timeout_sec);
void write_all_fd(int fd, const char *s, size_t n);
const char *freebsd_clang_target(mb_isa_t isa);
int cmd_boot(int argc, char **argv);
int cmd_oracle(int argc, char **argv);
int cmd_compare(int argc, char **argv);
int cmd_interactive(int argc, char **argv);
int cmd_disktest(int argc, char **argv);
int cmd_multiuser(int argc, char **argv);
int cmd_measure(int argc, char **argv);

/* net_harness.c */
pid_t mb_start_mirror_daemon(const char *sock_path, const char *mirror_dir);
int cmd_nettest(int argc, char **argv);

/* metal_harness.c */
int cmd_metaltest(int argc, char **argv);
int cmd_powertest(int argc, char **argv);
int cmd_heterotest(int argc, char **argv);
int cmd_avtest(int argc, char **argv);
int cmd_modtest(int argc, char **argv);
int cmd_panthtest(int argc, char **argv);
int cmd_radtest(int argc, char **argv);
int cmd_i915test(int argc, char **argv);
int cmd_adrentest(int argc, char **argv);
int cmd_novatest(int argc, char **argv);
int cmd_jailtest(int argc, char **argv);
int cmd_sectest(int argc, char **argv);
int cmd_pftest(int argc, char **argv);
int cmd_rvmetaltest(int argc, char **argv);
int cmd_m10test(int argc, char **argv);
int cmd_devtest(int argc, char **argv);
int cmd_zfstest(int argc, char **argv);
int cmd_zfswritetest(int argc, char **argv);
int cmd_zfsctltest(int argc, char **argv);
int cmd_bench(int argc, char **argv);
int cmd_metalimg(int argc, char **argv);

/* abi.c */
int cmd_abi(int argc, char **argv);

/* dump.c */
int cmd_dump(int argc, char **argv);

/* main.c */
int build_one_isa(const char *isa);

#endif /* MB_TOOLS_MB_H */
