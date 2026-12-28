/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026, James R Kane */
/*
 * Host crash-dump reader (`./mb dump <file>`, charter D8).
 */

#include "mb.h"

#include <mb/dump_format.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

int cmd_dump(int argc, char **argv) {
    if (argc < 1) {
        fprintf(stderr, "usage: ./mb dump <dump-file>\n");
        return 1;
    }
    char *buf = nullptr;
    size_t len = 0U;
    if (!read_file_all(argv[0], &buf, &len)) {
        fprintf(stderr, "error: cannot read '%s'\n", argv[0]);
        return 1;
    }
    if (len < sizeof(mb_dump_hdr_t)) {
        fprintf(stderr, "error: '%s' too small (%zu bytes < %zu)\n", argv[0], len,
                sizeof(mb_dump_hdr_t));
        free(buf);
        return 1;
    }
    mb_dump_hdr_t hdr = {};
    memcpy(&hdr, buf, sizeof(hdr));
    if (memcmp(hdr.magic, MB_DUMP_MAGIC, 8U) != 0 || hdr.version != MB_DUMP_VERSION) {
        fprintf(stderr, "error: invalid crash dump magic/version\n");
        free(buf);
        return 1;
    }

    printf("ModernBSD Crash Dump v%u (%s)\n", hdr.version, hdr.isa);
    printf("  reason:      %.*s\n", (int)sizeof(hdr.reason), hdr.reason);
    printf("  panic_cpu:   %u (online=%u, ticks=%llu)\n", hdr.panic_cpu, hdr.online_cpus,
           (unsigned long long)hdr.ticks);
    printf("  registers:   pc=0x%016llx sp=0x%016llx fp=0x%016llx\n", (unsigned long long)hdr.pc,
           (unsigned long long)hdr.sp, (unsigned long long)hdr.fp);
    printf("  backtrace (%u frames):\n", hdr.bt_count);
    for (uint32_t i = 0U; i < hdr.bt_count && i < MB_DUMP_MAX_BT; i++) {
        printf("    #%u 0x%016llx\n", i, (unsigned long long)hdr.bt[i]);
    }
    printf("  threads (%u):\n", hdr.thread_count);
    for (uint32_t i = 0U; i < hdr.thread_count && i < MB_DUMP_MAX_THREADS; i++) {
        const mb_dump_thread_t *t = &hdr.threads[i];
        printf("    tid=%-3u cpu=%-2u st=%u prio=%u/%u %.*s\n", t->tid, t->cpu_id, t->state,
               t->priority, t->base_priority, (int)sizeof(t->name), t->name);
    }
    if (hdr.log_offset < len && hdr.log_len > 0U) {
        size_t avail = len - hdr.log_offset;
        size_t n = hdr.log_len < avail ? hdr.log_len : avail;
        printf("  log tail (%zu bytes):\n", n);
        fwrite(buf + hdr.log_offset, 1U, n, stdout);
        if (n > 0U && buf[hdr.log_offset + n - 1U] != '\n') {
            putchar('\n');
        }
    }

    free(buf);
    return 0;
}
