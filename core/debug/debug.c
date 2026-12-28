/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026, James R Kane */
/*
 * Serialized kernel log ring, .fixups-safe backtrace, crash dump writer,
 * panic handler, and interactive serial debugger (db>).
 */

#include <arch/address_map.h>
#include <arch/boot.h>
#include <arch/percpu.h>
#include <arch/platform.h>
#include <core/debug.h>
#include <core/mem.h>
#include <mb/log.h>
#include <mb/mem.h>
#include <mb/sync.h>
#include <stdatomic.h>

constexpr size_t LOG_RING_SIZE = 32768U;
constexpr size_t DUMP_BUF_ORDER = 6U; /* 64 pages = 256 KiB */
constexpr size_t DUMP_BUF_BYTES = (1U << DUMP_BUF_ORDER) * 4096U;

static mb_spinlock_t g_log_lock = MB_SPINLOCK_INIT_RANK(MB_RANK_CONSOLE);
static char g_log_ring[LOG_RING_SIZE] MB_GUARDED_BY(g_log_lock);
static size_t g_log_head MB_GUARDED_BY(g_log_lock) = 0U;
static size_t g_log_used MB_GUARDED_BY(g_log_lock) = 0U;

static mb_paddr_t g_dump_pa = { 0ULL };
static uint8_t *MB_NULLABLE g_dump_va = nullptr;
static atomic_uint_least32_t g_panicking = 0U;
static uint32_t g_online_cpus = 1U;
static mb_debug_ps_cb_t MB_NULLABLE g_ps_cb = nullptr;
static mb_debug_stop_cpus_cb_t MB_NULLABLE g_stop_cb = nullptr;

static inline uint8_t *MB_NONNULL dump_va_from_pa(mb_paddr_t pa) {
    /* Sound: direct map maps the reserved crash-dump frames read-write. */
    return MB_RAW_PTR_FROM_ADDR(uint8_t *, arch_phys_to_direct(pa).raw);
}

void mb_debug_init(void) {
    if (g_dump_va != nullptr) {
        return;
    }
    mb_paddr_t pa = {};
    if (mb_frame_alloc_order(DUMP_BUF_ORDER, MB_USE_DUMP, &pa)) {
        g_dump_pa = pa;
        g_dump_va = dump_va_from_pa(pa);
        memset(g_dump_va, 0, DUMP_BUF_BYTES);
    }
}

void mb_debug_set_hooks(mb_debug_ps_cb_t MB_NULLABLE ps_cb,
                        mb_debug_stop_cpus_cb_t MB_NULLABLE stop_cb) {
    g_ps_cb = ps_cb;
    g_stop_cb = stop_cb;
}

void mb_debug_set_online_cpus(uint32_t count) {
    g_online_cpus = count;
}

mb_paddr_t mb_crash_dump_addr(void) {
    return g_dump_pa;
}

/* Override arch_stub's weak mb_platform_log_write with atomic multi-CPU log + ring capture. */
void mb_platform_log_write(const char *MB_NONNULL buf, size_t len) MB_REQUIRES(!&g_log_lock) {
    bool in_panic = atomic_load_explicit(&g_panicking, memory_order_relaxed) != 0U;
    if (!in_panic) {
        mb_spin_lock(&g_log_lock);
        for (size_t i = 0U; i < len; i++) {
            if (buf[i] == '\n') {
                arch_early_putc('\r');
            }
            arch_early_putc((uint8_t)buf[i]);
            g_log_ring[g_log_head] = buf[i];
            g_log_head = (g_log_head + 1U) % LOG_RING_SIZE;
            if (g_log_used < LOG_RING_SIZE) {
                g_log_used++;
            }
        }
        mb_spin_unlock(&g_log_lock);
        return;
    }
    for (size_t i = 0U; i < len; i++) {
        if (buf[i] == '\n') {
            arch_early_putc('\r');
        }
        arch_early_putc((uint8_t)buf[i]);
    }
}

size_t mb_backtrace_capture(uint64_t fp, uint64_t pc, uint64_t *MB_NONNULL out, size_t max_frames) {
    size_t n = 0U;
    if (pc != 0ULL && n < max_frames) {
        out[n++] = pc;
    }
    uint64_t cur = fp;
    while (cur != 0ULL && (cur & 7ULL) == 0ULL && n < max_frames) {
        uint64_t next_fp = 0ULL;
        uint64_t ret_pc = 0ULL;
#if defined(__riscv)
        /* RISC-V frame pointer points past saved (fp, ra) at [fp-16], [fp-8]. */
        if (cur < 16ULL || !arch_probe_read64(cur - 16ULL, &next_fp) ||
            !arch_probe_read64(cur - 8ULL, &ret_pc)) {
            break;
        }
#else
        /* x86-64 and ARM64 store [fp]=prev_fp, [fp+8]=ret_pc. */
        if (!arch_probe_read64(cur, &next_fp) || !arch_probe_read64(cur + 8ULL, &ret_pc)) {
            break;
        }
#endif
        if (ret_pc == 0ULL) {
            break;
        }
        out[n++] = ret_pc;
        if (next_fp <= cur) {
            break;
        }
        cur = next_fp;
    }
    return n;
}

void mb_backtrace_print(uint64_t fp, uint64_t pc) {
    uint64_t addrs[MB_DUMP_MAX_BT];
    size_t n = mb_backtrace_capture(fp, pc, addrs, MB_DUMP_MAX_BT);
    mb_logf("  backtrace (%zu frames):\n", n);
    for (size_t i = 0U; i < n; i++) {
        mb_logf("    #%zu 0x%016llx\n", i, (unsigned long long)addrs[i]);
    }
}

static size_t copy_log_ring_body(char *MB_NONNULL dst, size_t cap) MB_REQUIRES(g_log_lock) {
    size_t used = g_log_used;
    size_t start = (g_log_head + LOG_RING_SIZE - used) % LOG_RING_SIZE;
    if (used > cap) {
        start = (start + (used - cap)) % LOG_RING_SIZE;
        used = cap;
    }
    for (size_t i = 0U; i < used; i++) {
        dst[i] = g_log_ring[(start + i) % LOG_RING_SIZE];
    }
    return used;
}

static size_t copy_log_ring(char *MB_NONNULL dst, size_t cap) MB_REQUIRES(!&g_log_lock) {
    mb_spin_lock(&g_log_lock);
    size_t out_len = copy_log_ring_body(dst, cap);
    mb_spin_unlock(&g_log_lock);
    return out_len;
}

size_t mb_crash_dump_write(const char *MB_NONNULL reason, const mb_trapframe_t *MB_NULLABLE tf)
    MB_REQUIRES(!&g_log_lock) {
    if (g_dump_va == nullptr) {
        return 0U;
    }
    mb_dump_hdr_t *hdr = (mb_dump_hdr_t *)g_dump_va;
    memset(hdr, 0, sizeof(*hdr));
    memcpy(hdr->magic, MB_DUMP_MAGIC, 8U);
    hdr->version = MB_DUMP_VERSION;
    const char *isa = arch_isa_name();
    size_t ilen = strnlen(isa, sizeof(hdr->isa) - 1U);
    memcpy(hdr->isa, isa, ilen);

    hdr->panic_cpu = arch_cpu_id();
    hdr->online_cpus = g_online_cpus;
    hdr->ticks = arch_ticks_now();

    uint64_t pc = 0ULL;
    uint64_t sp = 0ULL;
    uint64_t fp = 0ULL;
    if (tf != nullptr) {
        pc = arch_tf_pc(tf);
        sp = arch_tf_sp(tf);
        fp = arch_tf_fp(tf);
    } else {
        fp = (uint64_t)(uintptr_t)__builtin_frame_address(0);
        pc = (uint64_t)(uintptr_t)__builtin_return_address(0);
    }
    hdr->pc = pc;
    hdr->sp = sp;
    hdr->fp = fp;

    size_t rlen = strnlen(reason, sizeof(hdr->reason) - 1U);
    memcpy(hdr->reason, reason, rlen);
    hdr->bt_count = (uint32_t)mb_backtrace_capture(fp, pc, hdr->bt, MB_DUMP_MAX_BT);
    if (g_ps_cb != nullptr) {
        hdr->thread_count = (uint32_t)g_ps_cb(hdr->threads, MB_DUMP_MAX_THREADS);
    }

    uint32_t log_off = (uint32_t)((sizeof(*hdr) + 63U) & ~63U);
    size_t log_cap = DUMP_BUF_BYTES - log_off;
    size_t log_len = copy_log_ring((char *)(g_dump_va + log_off), log_cap);
    hdr->log_offset = log_off;
    hdr->log_len = (uint32_t)log_len;
    hdr->total_size = log_off + (uint32_t)log_len;

    atomic_thread_fence(memory_order_seq_cst);
    mb_logf("MB_DUMP_ADDR=0x%llx SIZE=%u\n", (unsigned long long)g_dump_pa.raw,
            (unsigned int)hdr->total_size);
    return hdr->total_size;
}

static bool parse_hex(const char *MB_NONNULL s, uint64_t *MB_NONNULL out) {
    while (*s == ' ') {
        s++;
    }
    if (s[0] == '0' && (s[1] == 'x' || s[1] == 'X')) {
        s += 2;
    }
    uint64_t v = 0ULL;
    size_t d = 0U;
    while (*s != '\0' && *s != ' ') {
        uint64_t n = 0ULL;
        if (*s >= '0' && *s <= '9') {
            n = (uint64_t)(*s - '0');
        } else if (*s >= 'a' && *s <= 'f') {
            n = (uint64_t)(10 + (*s - 'a'));
        } else if (*s >= 'A' && *s <= 'F') {
            n = (uint64_t)(10 + (*s - 'A'));
        } else {
            return false;
        }
        v = (v << 4) | n;
        d++;
        s++;
    }
    if (d == 0U) {
        return false;
    }
    *out = v;
    return true;
}

void mb_debugger_enter(const char *MB_NONNULL reason, mb_trapframe_t *MB_NULLABLE tf)
    MB_REQUIRES(!&g_log_lock) {
    uint64_t irq = arch_irq_save_disable();
    mb_logf("\n[db] entered: %s (cpu=%u)\n", reason, (unsigned int)arch_cpu_id());

    char line[64];
    for (;;) {
        mb_logf("db> ");
        size_t pos = 0U;
        for (;;) {
            int ch = arch_console_getc_nonblock();
            if (ch < 0) {
                arch_cpu_relax();
                continue;
            }
            if (ch == '\r' || ch == '\n') {
                arch_early_puts("\n");
                break;
            }
            if ((ch == '\b' || ch == 127) && pos > 0U) {
                pos--;
                arch_early_puts("\b \b");
                continue;
            }
            if (ch >= 32 && ch < 127 && pos + 1U < sizeof(line)) {
                line[pos++] = (char)ch;
                arch_early_putc((uint8_t)ch);
            }
        }
        line[pos] = '\0';
        if (strcmp(line, "help") == 0) {
            mb_logf("commands: help regs bt ps mem <addr> dump cont halt\n");
        } else if (strcmp(line, "regs") == 0) {
            uint64_t pc = tf != nullptr ? arch_tf_pc(tf) : 0ULL;
            uint64_t sp = tf != nullptr ? arch_tf_sp(tf) : 0ULL;
            uint64_t fp = tf != nullptr ? arch_tf_fp(tf) : 0ULL;
            mb_logf("  cpu=%u pc=0x%llx sp=0x%llx fp=0x%llx\n", (unsigned int)arch_cpu_id(),
                    (unsigned long long)pc, (unsigned long long)sp, (unsigned long long)fp);
        } else if (strcmp(line, "bt") == 0) {
            uint64_t fp = tf != nullptr ? arch_tf_fp(tf)
                                        : (uint64_t)(uintptr_t)__builtin_frame_address(0);
            uint64_t pc = tf != nullptr ? arch_tf_pc(tf)
                                        : (uint64_t)(uintptr_t)__builtin_return_address(0);
            mb_backtrace_print(fp, pc);
        } else if (strcmp(line, "ps") == 0) {
            if (g_ps_cb != nullptr) {
                mb_dump_thread_t ths[16];
                size_t n = g_ps_cb(ths, 16U);
                for (size_t i = 0U; i < n; i++) {
                    mb_logf("  tid=%u cpu=%u st=%u prio=%u/%u %s\n", (unsigned int)ths[i].tid,
                            (unsigned int)ths[i].cpu_id, (unsigned int)ths[i].state,
                            (unsigned int)ths[i].priority, (unsigned int)ths[i].base_priority,
                            ths[i].name);
                }
            } else {
                mb_logf("  (no thread table registered)\n");
            }
        } else if (strncmp(line, "mem ", 4U) == 0) {
            uint64_t addr = 0ULL;
            uint64_t val = 0ULL;
            if (!parse_hex(line + 4U, &addr)) {
                mb_logf("  usage: mem <hex_va>\n");
            } else if (!arch_probe_read64(addr, &val)) {
                mb_logf("  <unmapped 0x%llx>\n", (unsigned long long)addr);
            } else {
                mb_logf("  [0x%llx] = 0x%016llx\n", (unsigned long long)addr,
                        (unsigned long long)val);
            }
        } else if (strcmp(line, "dump") == 0) {
            (void)mb_crash_dump_write(reason, tf);
        } else if (strcmp(line, "cont") == 0 || strcmp(line, "c") == 0) {
            break;
        } else if (strcmp(line, "halt") == 0) {
            arch_halt_forever();
        } else if (pos > 0U) {
            mb_logf("  unknown command '%s' (try 'help')\n", line);
        }
    }
    arch_irq_restore(irq);
}

/* Override arch_stub's weak mb_platform_panic with backtrace + CPU stop + crash dump. */
[[noreturn]] void mb_platform_panic(const char *MB_NONNULL msg) MB_REQUIRES(!&g_log_lock) {
    arch_irq_disable();
    if (atomic_exchange_explicit(&g_panicking, 1U, memory_order_acq_rel) != 0U) {
        arch_halt_forever();
    }
    if (g_stop_cb != nullptr) {
        g_stop_cb();
    }
    mb_logf("\nPANIC (cpu %u): %s\n", (unsigned int)arch_cpu_id(), msg);
    mb_backtrace_print((uint64_t)(uintptr_t)__builtin_frame_address(0),
                       (uint64_t)(uintptr_t)__builtin_return_address(0));
    (void)mb_crash_dump_write(msg, nullptr);
    mb_logf("MB_BOOT_FAIL\n");
    arch_halt_forever();
}
