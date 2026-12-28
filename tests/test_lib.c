/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026, James R Kane */
/*
 * Host ASan/UBSan unit tests for pure C23 Layer 2 libraries:
 * lib/maps (AVL range map), lib/archive (POSIX ustar/PAX tar),
 * lib/elf (ELF64 + #! shebang), and lib/signals (FreeBSD signal state machine).
 */

#include <lib/archive.h>
#include <lib/elf.h>
#include <lib/maps.h>
#include <lib/signals.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void check(bool cond, const char *msg) {
    if (!cond) {
        fprintf(stderr, "FAIL: %s\n", msg);
        exit(1);
    }
}

/* ---- 1. lib/maps AVL range map tests ---- */

static mb_map_node_t *hm_alloc(void *ctx) {
    (void)ctx;
    return calloc(1U, sizeof(mb_map_node_t));
}

static void hm_free(void *ctx, mb_map_node_t *node) {
    (void)ctx;
    free(node);
}

static void test_maps(void) {
    mb_map_ops_t ops = { .alloc_node = hm_alloc, .free_node = hm_free };
    mb_map_t m;
    mb_map_init(&m, &ops);

    /* Insert 3 ranges, verify overlap rejected */
    mb_map_entry_t e1 = { .start = 0x10000ULL, .end = 0x20000ULL, .prot = MB_VM_PROT_READ | MB_VM_PROT_WRITE, .max_prot = 7U };
    mb_map_entry_t e2 = { .start = 0x40000ULL, .end = 0x50000ULL, .prot = MB_VM_PROT_READ | MB_VM_PROT_EXEC, .max_prot = 7U };
    mb_map_entry_t e3 = { .start = 0x20000ULL, .end = 0x30000ULL, .prot = MB_VM_PROT_READ, .max_prot = 7U };
    check(!mb_is_err(mb_map_insert(&m, &e1)), "insert e1");
    check(!mb_is_err(mb_map_insert(&m, &e2)), "insert e2");
    check(!mb_is_err(mb_map_insert(&m, &e3)), "insert e3");
    mb_map_entry_t bad = { .start = 0x18000ULL, .end = 0x24000ULL, .prot = 1U, .max_prot = 7U };
    check(mb_map_insert(&m, &bad).code == MB_EEXIST.code, "overlap must fail with EEXIST");

    /* Find gap between 0x30000 and 0x40000 */
    uint64_t gap = 0ULL;
    check(mb_map_find_space(&m, 0x10000ULL, 0x100000ULL, 0x10000ULL, 4096ULL, 0ULL, &gap),
          "find_space gap");
    check(gap == 0x30000ULL, "expected gap at 0x30000");

    /* Hole punch split in middle of [0x10000, 0x20000) */
    check(!mb_is_err(mb_map_remove_range(&m, 0x14000ULL, 0x18000ULL, nullptr, nullptr)),
          "split remove");
    check(mb_map_find(&m, 0x12000ULL) != nullptr, "left piece intact");
    check(mb_map_find(&m, 0x15000ULL) == nullptr, "middle hole removed");
    check(mb_map_find(&m, 0x19000ULL) != nullptr, "right piece intact");
    check(m.count == 4U, "count after split");

    /* Partial mprotect split */
    check(!mb_is_err(mb_map_protect_range(&m, 0x44000ULL, 0x48000ULL, MB_VM_PROT_READ)),
          "protect split");
    mb_map_entry_t *mid = mb_map_find(&m, 0x45000ULL);
    mb_map_entry_t *lft = mb_map_find(&m, 0x41000ULL);
    check(mid != nullptr && mid->prot == MB_VM_PROT_READ, "middle prot updated");
    check(lft != nullptr && lft->prot == (MB_VM_PROT_READ | MB_VM_PROT_EXEC), "left prot unchanged");

    mb_map_clear(&m);
    check(m.count == 0U, "map cleared");
}

/* ---- 2. lib/archive POSIX ustar tar tests ---- */

static void tar_put_octal(uint8_t *dst, size_t len, uint64_t val) {
    snprintf((char *)dst, len, "%0*llo", (int)(len - 1U), (unsigned long long)val);
}

static void tar_finish_hdr(uint8_t *hdr) {
    memcpy(hdr + 257U, "ustar", 6U);
    memcpy(hdr + 263U, "00", 2U);
    memset(hdr + 148U, ' ', 8U);
    uint64_t sum = 0ULL;
    for (size_t i = 0U; i < 512U; i++) {
        sum += hdr[i];
    }
    tar_put_octal(hdr + 148U, 8U, sum);
}

typedef struct {
    size_t files;
    size_t dirs;
    size_t hardlinks;
    size_t symlinks;
    bool saw_hello;
} tar_counts_t;

static mb_errno_t on_tar_ent(const mb_tar_entry_t *e, void *ctx) {
    tar_counts_t *c = (tar_counts_t *)ctx;
    if (e->kind == MB_TAR_DIR) {
        c->dirs++;
    } else if (e->kind == MB_TAR_FILE) {
        c->files++;
        if (strcmp(e->path, "etc/shells") == 0 && e->size == 10U &&
            memcmp(e->data.ptr, "/rescue/sh", 10U) == 0) {
            c->saw_hello = true;
        }
    } else if (e->kind == MB_TAR_HARDLINK) {
        c->hardlinks++;
        check(strcmp(e->linkname, "rescue/sh") == 0, "hardlink target");
    } else if (e->kind == MB_TAR_SYMLINK) {
        c->symlinks++;
    }
    return MB_OK;
}

static void test_archive(void) {
    uint8_t buf[512U * 7U];
    memset(buf, 0, sizeof(buf));

    /* Entry 0: dir ./etc/ */
    uint8_t *h0 = buf + 0U;
    memcpy(h0, "./etc/", 6U);
    tar_put_octal(h0 + 100U, 8U, 0755U);
    tar_put_octal(h0 + 124U, 12U, 0U);
    h0[156] = '5';
    tar_finish_hdr(h0);

    /* Entry 1: file ./etc/shells (10 bytes) */
    uint8_t *h1 = buf + 512U;
    memcpy(h1, "./etc/shells", 12U);
    tar_put_octal(h1 + 100U, 8U, 0644U);
    tar_put_octal(h1 + 124U, 12U, 10U);
    h1[156] = '0';
    tar_finish_hdr(h1);
    memcpy(buf + 1024U, "/rescue/sh", 10U);

    /* Entry 2: hardlink rescue/ls -> ./rescue/sh */
    uint8_t *h2 = buf + 1536U;
    memcpy(h2, "rescue/ls", 9U);
    tar_put_octal(h2 + 100U, 8U, 0755U);
    tar_put_octal(h2 + 124U, 12U, 0U);
    h2[156] = '1';
    memcpy(h2 + 157U, "./rescue/sh", 11U);
    tar_finish_hdr(h2);

    /* Entry 3: symlink bin/sh -> /rescue/sh */
    uint8_t *h3 = buf + 2048U;
    memcpy(h3, "bin/sh", 6U);
    tar_put_octal(h3 + 100U, 8U, 0777U);
    tar_put_octal(h3 + 124U, 12U, 0U);
    h3[156] = '2';
    memcpy(h3 + 157U, "/rescue/sh", 10U);
    tar_finish_hdr(h3);

    tar_counts_t cnt = {};
    check(!mb_is_err(mb_tar_walk((mb_span_t){ buf, sizeof(buf) }, on_tar_ent, &cnt)),
          "tar walk failed");
    check(cnt.dirs == 1U && cnt.files == 1U && cnt.hardlinks == 1U && cnt.symlinks == 1U &&
              cnt.saw_hello,
          "tar counts mismatch");

    /* Bad checksum must fail */
    buf[10] ^= 0xffU;
    check(mb_tar_walk((mb_span_t){ buf, sizeof(buf) }, on_tar_ent, &cnt).code == MB_EINVAL.code,
          "corrupt tar must fail");
}

/* ---- 3. lib/elf & shebang tests ---- */

static void test_elf(void) {
    uint8_t img[256];
    memset(img, 0, sizeof(img));
    img[0] = 0x7fU;
    img[1] = 'E';
    img[2] = 'L';
    img[3] = 'F';
    img[4] = 2U;
    img[5] = 1U;
    img[6] = 1U;
    img[16] = 2U; /* ET_EXEC */
    img[18] = (uint8_t)MB_EM_X86_64;
    /* e_entry = 0x401000 */
    img[24] = 0x00U;
    img[25] = 0x10U;
    img[26] = 0x40U;
    /* e_phoff = 64, e_phentsize = 56, e_phnum = 1 */
    img[32] = 64U;
    img[54] = 56U;
    img[56] = 1U;
    /* PT_LOAD at offset 64: flags=RX (5), offset=0, vaddr=0x400000, filesz=128, memsz=256 */
    uint8_t *ph = img + 64U;
    ph[0] = 1U;
    ph[4] = 5U;
    ph[18] = 0x40U;
    ph[32] = 128U;
    ph[40] = 0U;
    ph[41] = 1U;

    mb_elf_info_t info = {};
    check(!mb_is_err(mb_elf_parse((mb_span_t){ img, sizeof(img) }, MB_EM_X86_64, &info)),
          "elf parse valid");
    check(info.entry == 0x401000ULL && info.seg_count == 1U &&
              info.segs[0].prot == (MB_VM_PROT_READ | MB_VM_PROT_EXEC),
          "elf segment mismatch");
    check(mb_elf_parse((mb_span_t){ img, sizeof(img) }, MB_EM_AARCH64, &info).code ==
              MB_ENOEXEC.code,
          "wrong machine must fail");

    const char *shb = "#! /rescue/sh -e \necho hi\n";
    char interp[64] = {}, arg[64] = {};
    bool has_arg = false;
    check(!mb_is_err(mb_elf_parse_shebang((mb_span_t){ (const uint8_t *)shb, strlen(shb) }, interp,
                                          sizeof(interp), arg, sizeof(arg), &has_arg)),
          "shebang parse");
    check(strcmp(interp, "/rescue/sh") == 0 && has_arg && strcmp(arg, "-e") == 0,
          "shebang values");
}

/* ---- 4. lib/signals state machine tests ---- */

static void test_signals(void) {
    mb_sigstate_t st;
    mb_sigstate_init(&st);

    /* Uncatchable SIGKILL */
    mb_sigact_t act = { .handler = 0x401234ULL, .flags = MB_SA_RESTART };
    check(mb_sigstate_set_action(&st, MB_SIGKILL, &act, nullptr).code == MB_EINVAL.code,
          "catching SIGKILL must fail");

    /* Catch SIGINT with SA_RESETHAND */
    act.flags = MB_SA_RESETHAND;
    check(!mb_is_err(mb_sigstate_set_action(&st, MB_SIGINT, &act, nullptr)), "set SIGINT");

    /* Block SIGINT, post it -> pending but not deliverable */
    mb_sigset_t blk;
    mb_sigset_empty(&blk);
    mb_sigset_add(&blk, MB_SIGINT);
    check(!mb_is_err(mb_sigstate_procmask(&st, MB_SIG_BLOCK, &blk, nullptr)), "block SIGINT");
    check(!mb_sigstate_post(&st, MB_SIGINT), "blocked SIGINT not immediately deliverable");
    check(!mb_sigstate_has_deliverable(&st), "no deliverable while blocked");

    /* Unblock -> deliverable, SA_RESETHAND resets handler to SIG_DFL */
    check(!mb_is_err(mb_sigstate_procmask(&st, MB_SIG_UNBLOCK, &blk, nullptr)), "unblock SIGINT");
    mb_sig_delivery_t del = {};
    check(mb_sigstate_dequeue(&st, &del) && del.signo == MB_SIGINT &&
              del.disp == MB_SIGDISP_CATCH && del.handler == 0x401234ULL,
          "dequeue caught SIGINT");
    check(st.actions[MB_SIGINT - 1].handler == MB_SIG_DFL, "SA_RESETHAND must reset to DFL");
}

int main(void) {
    test_maps();
    test_archive();
    test_elf();
    test_signals();
    printf("test_lib: maps, archive, elf, signals all passed under ASan/UBSan\n");
    return 0;
}
