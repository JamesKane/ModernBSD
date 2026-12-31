/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026, James R Kane */
/*
 * Platform bridge: maps hardware controllers from Layer 2 machine graph in
 * topological start_order[], installs trap/IRQ handlers, wires TLB shootdown
 * IPIs, and brings up all secondary CPUs (docs/lld/machine-graph.md & threads.md).
 */

#include <arch/address_map.h>
#include <arch/boot.h>
#include <arch/context.h>
#include <arch/percpu.h>
#include <arch/platform.h>
#include <arch/trap.h>
#include <core/debug.h>
#include <core/epoch.h>
#include <core/exec.h>
#include <core/lease.h>
#include <core/mem.h>
#include <core/vm.h>
#include <mb/log.h>
#include <mb/mem.h>

extern void mb_rank_enable(void);
extern void mb_sched_global_init(void);
extern void mb_sched_register_thread(mb_thread_t *MB_NONNULL t);
extern size_t mb_sched_ps_snapshot(mb_dump_thread_t *MB_NONNULL out, size_t max_threads);
extern void mb_reaper_thread_fn(void *MB_NULLABLE arg);

static mb_thread_t g_boot_thread;
static mb_thread_t g_idle_threads[MB_MAX_CPUS];
static uint32_t g_cpu_hw_ids[MB_MAX_CPUS];
static uint64_t g_ap_estacks[MB_MAX_CPUS];
static atomic_uint_least32_t g_cpu_online[MB_MAX_CPUS];
static atomic_uint_least32_t g_online_count = 1U;
static uint8_t g_peer_model = 0U;
static mb_user_hooks_t g_user_hooks = {};

constexpr size_t MB_MAX_EXT_IRQS = 64U;
typedef struct {
    bool active;
    uint32_t irq_num;
    mb_irq_handler_fn_t MB_NULLABLE fn;
    void *MB_NULLABLE ctx;
} mb_ext_irq_slot_t;

static mb_spinlock_t g_ext_irq_lock = MB_SPINLOCK_INIT_RANK(MB_RANK_TIMERS);
static mb_ext_irq_slot_t g_ext_irqs[MB_MAX_EXT_IRQS] MB_GUARDED_BY(g_ext_irq_lock);

mb_errno_t mb_ext_irq_register(uint32_t irq_num, mb_irq_handler_fn_t MB_NONNULL fn,
                               void *MB_NULLABLE ctx) MB_REQUIRES(!&g_ext_irq_lock) {
    mb_spin_lock(&g_ext_irq_lock);
    for (size_t i = 0U; i < MB_MAX_EXT_IRQS; i++) {
        if (!g_ext_irqs[i].active) {
            g_ext_irqs[i].active = true;
            g_ext_irqs[i].irq_num = irq_num;
            g_ext_irqs[i].fn = fn;
            g_ext_irqs[i].ctx = ctx;
            mb_spin_unlock(&g_ext_irq_lock);
            arch_intc_enable_irq(irq_num);
            return MB_OK;
        }
    }
    mb_spin_unlock(&g_ext_irq_lock);
    return MB_ENOMEM;
}

void mb_ext_irq_unregister(uint32_t irq_num, mb_irq_handler_fn_t MB_NONNULL fn,
                           void *MB_NULLABLE ctx) MB_REQUIRES(!&g_ext_irq_lock) {
    bool any_left = false;
    mb_spin_lock(&g_ext_irq_lock);
    for (size_t i = 0U; i < MB_MAX_EXT_IRQS; i++) {
        if (g_ext_irqs[i].active && g_ext_irqs[i].irq_num == irq_num) {
            if (g_ext_irqs[i].fn == fn && g_ext_irqs[i].ctx == ctx) {
                g_ext_irqs[i].active = false;
                g_ext_irqs[i].fn = nullptr;
                g_ext_irqs[i].ctx = nullptr;
            } else {
                any_left = true;
            }
        }
    }
    mb_spin_unlock(&g_ext_irq_lock);
    if (!any_left) {
        arch_intc_disable_irq(irq_num);
    }
}

bool mb_ext_irq_dispatch(uint32_t irq_num) MB_REQUIRES(!&g_ext_irq_lock) {
    mb_irq_handler_fn_t fns[8];
    void *ctxs[8];
    size_t n = 0U;
    mb_spin_lock(&g_ext_irq_lock);
    for (size_t i = 0U; i < MB_MAX_EXT_IRQS && n < 8U; i++) {
        if (g_ext_irqs[i].active && g_ext_irqs[i].irq_num == irq_num &&
            g_ext_irqs[i].fn != nullptr) {
            fns[n] = g_ext_irqs[i].fn;
            ctxs[n] = g_ext_irqs[i].ctx;
            n++;
        }
    }
    mb_spin_unlock(&g_ext_irq_lock);
    bool handled = false;
    for (size_t i = 0U; i < n; i++) {
        if (fns[i](ctxs[i])) {
            handled = true;
        }
    }
    return handled;
}

bool mb_bus_msi_alloc(uint32_t pci_dev_id, uint64_t *MB_NONNULL out_msg_addr,
                      uint32_t *MB_NONNULL out_msg_data, uint32_t *MB_NONNULL out_irq_token) {
    return arch_msi_alloc(pci_dev_id, out_msg_addr, out_msg_data, out_irq_token);
}

uint32_t mb_bus_pci_intx_irq(uint8_t dev, uint8_t pin) {
    return arch_pci_intx_irq(dev, pin);
}

void mb_exec_set_user_hooks(const mb_user_hooks_t *MB_NONNULL hooks) {
    g_user_hooks = *hooks;
}

uint32_t mb_online_cpu_count(void) {
    return atomic_load_explicit(&g_online_count, memory_order_acquire);
}

uint32_t mb_cpu_hw_id(uint32_t cpu_id) {
    return (cpu_id < MB_MAX_CPUS) ? g_cpu_hw_ids[cpu_id] : 0U;
}

void mb_send_ipi_to(uint32_t target_cpu, uint8_t ipi_kind) {
    uint32_t online = mb_online_cpu_count();
    if (target_cpu >= online || target_cpu >= MB_MAX_CPUS) {
        return;
    }
    arch_ipi_send(target_cpu, g_cpu_hw_ids[target_cpu], (enum mb_ipi_kind)ipi_kind);
}

static void shootdown_ipi_bridge(uint32_t target_cpu) {
    mb_send_ipi_to(target_cpu, (uint8_t)MB_IPI_SHOOTDOWN);
}

void mb_stop_other_cpus(void) {
    uint32_t me = arch_cpu_id();
    uint32_t online = mb_online_cpu_count();
    for (uint32_t c = 0U; c < online; c++) {
        if (c != me) {
            mb_send_ipi_to(c, (uint8_t)MB_IPI_STOP);
        }
    }
}

static void handle_irq(uint32_t vector, mb_trapframe_t *MB_NONNULL tf)
    MB_REQUIRES(!&g_ext_irq_lock) {
    (void)tf;
    uint32_t tok = arch_intc_ack(vector);
    if (tok == MB_IRQ_SPURIOUS) {
        return;
    }
    if (tok == MB_IRQ_TIMER) {
        arch_intc_eoi(tok);
        mb_timers_irq();
        if (g_user_hooks.on_timer_tick != nullptr) {
            g_user_hooks.on_timer_tick();
        }
        return;
    }
    if (tok == MB_IRQ_IPI_STOP) {
        arch_intc_eoi(tok);
        arch_halt_forever();
    }
    if (tok == MB_IRQ_IPI_SHOOTDOWN) {
        arch_intc_eoi(tok);
        mb_tlb_shootdown_ipi();
        return;
    }
    if (tok == MB_IRQ_IPI_RESCHED) {
        arch_intc_eoi(tok);
        uint32_t cid = arch_cpu_id();
        /* On riscv64, software IPI multiplexes RESCHED, SHOOTDOWN, and STOP bits. */
        uint32_t bits = arch_ipi_take_pending(cid);
        if ((bits & (1U << MB_IPI_STOP)) != 0U) {
            arch_halt_forever();
        }
        if ((bits & (1U << MB_IPI_SHOOTDOWN)) != 0U) {
            mb_tlb_shootdown_ipi();
        }
        mb_sched_request_resched(cid);
        return;
    }
    (void)mb_ext_irq_dispatch(tok);
    arch_intc_eoi(tok);
}

static enum mb_trap_disp handle_trap(const mb_trap_info_t *MB_NONNULL info,
                                     mb_trapframe_t *MB_NONNULL tf) {
    if (info->kind == MB_TRAP_BREAKPOINT && !info->from_user) {
        mb_debugger_enter("breakpoint", tf);
        return MB_TRAP_HANDLED;
    }

    mb_thread_t *ct = (mb_thread_t *)arch_current_thread();

    /* Demand paging & COW fault resolution for user virtual addresses. */
    if (info->kind == MB_TRAP_PAGE_FAULT && info->fault_addr < MB_USER_MAX_VA && ct != nullptr &&
        ct->vmspace != nullptr && mb_rank_depth() == 0U) {
        arch_irq_enable();
        mb_sleepable_t can_sleep = {};
        mb_sleepable_acquire(&can_sleep);
        mb_errno_t ferr =
            mb_vmspace_fault(ct->vmspace, info->fault_addr, info->is_write, info->is_exec,
                             &can_sleep);
        mb_sleepable_release(&can_sleep);
        arch_irq_disable();
        if (!mb_is_err(ferr)) {
            return MB_TRAP_HANDLED;
        }
        if (!info->from_user) {
            /* Let .fixups handle bad user address in copyin/copyout -> EFAULT. */
            return MB_TRAP_UNHANDLED;
        }
    }

    if (info->from_user && g_user_hooks.on_user_exception != nullptr) {
        arch_irq_enable();
        g_user_hooks.on_user_exception(info, tf);
        arch_irq_disable();
        return MB_TRAP_HANDLED;
    }

    mb_logf("FATAL TRAP kind=%u cpu=%u cause=0x%llx pc=0x%llx addr=0x%llx sp=0x%llx th=%s(%u) "
            "stop=0x%llx\n",
            (unsigned int)info->kind, (unsigned int)arch_cpu_id(),
            (unsigned long long)info->raw_cause, (unsigned long long)info->pc,
            (unsigned long long)info->fault_addr, (unsigned long long)arch_tf_sp(tf),
            ct != nullptr ? ct->name : "<null>", ct != nullptr ? (unsigned int)ct->tid : 0U,
            ct != nullptr ? (unsigned long long)ct->stack_top : 0ULL);
    mb_backtrace_print(arch_tf_fp(tf), arch_tf_pc(tf));
    (void)mb_crash_dump_write("fatal kernel trap", tf);
    return MB_TRAP_UNHANDLED;
}

static void handle_syscall(mb_trapframe_t *MB_NONNULL tf) {
    if (g_user_hooks.on_syscall != nullptr) {
        g_user_hooks.on_syscall(tf);
    }
}

static void handle_before_user_return(mb_trapframe_t *MB_NONNULL tf) {
    if (g_user_hooks.before_user_return != nullptr) {
        g_user_hooks.before_user_return(tf);
    }
}

static void handle_before_return(mb_trapframe_t *MB_NONNULL tf) {
    (void)tf;
    if (arch_current_thread() == nullptr || mb_rank_depth() != 0U) {
        return;
    }
    uint32_t cid = arch_cpu_id();
    if (mb_sched_needs_resched(cid)) {
        mb_sched_reschedule(MB_SCHED_PREEMPT);
    }
}

static void init_idle_thread_struct(mb_thread_t *MB_NONNULL t, uint32_t cpu_id, uint64_t stack_top) {
    memset(t, 0, sizeof(*t));
    mb_ref_init(&t->refs, 1U);
    t->tid = cpu_id;
    mb_snprintf(t->name, sizeof(t->name), "idle%u", (unsigned int)cpu_id);
    t->stack_top = stack_top;
    t->base_priority = MB_PRIO_IDLE;
    atomic_init(&t->priority, MB_PRIO_IDLE);
    atomic_init(&t->on_cpu, MB_CPU_NONE);
    atomic_init(&t->wait_state, MB_WAIT_NONE);
    atomic_init(&t->queued_on, MB_CPU_NONE);
    t->state = MB_TH_RUNNABLE;
    t->is_idle = true;
    t->cpu_binding = cpu_id;
    mb_list_init(&t->owned_locks);
    mb_list_init(&t->join_waiters);
}

static void idle_thread_trampoline(void *MB_NULLABLE left_thread, uint64_t arg) {
    (void)arg;
    mb_sched_finish_switch((mb_thread_t *)left_thread);
    mb_sched_idle_loop();
}

static void ap_secondary_entry(uint32_t cpu_id) {
    arch_cpu_ap_init(cpu_id, g_cpu_hw_ids[cpu_id], g_ap_estacks[cpu_id]);
    arch_intc_init_ap(cpu_id);
    arch_timer_init_ap();

    mb_thread_t *idle = &g_idle_threads[cpu_id];
    idle->state = MB_TH_RUNNING;
    atomic_store_explicit(&idle->on_cpu, cpu_id, memory_order_release);
    arch_set_current_thread(idle, idle->stack_top);

    arch_tlb_invl_all_local();

    /* Arm periodic timer heartbeat on this AP and publish online status. */
    uint64_t quantum = arch_ticks_freq() / 200ULL;
    if (quantum == 0ULL) {
        quantum = 1000ULL;
    }
    arch_timer_arm_oneshot(quantum);

    atomic_store_explicit(&g_cpu_online[cpu_id], 1U, memory_order_release);
    arch_fence_after_seq_cst();
    mb_sched_idle_loop();
}

mb_errno_t mb_exec_init(const mb_graph_t *MB_NONNULL g) {
    /* 1. Initialize crash dump buffer + debug hooks. */
    mb_debug_init();
    mb_debug_set_hooks(mb_sched_ps_snapshot, mb_stop_other_cpus);

    /* 2. Walk machine graph in start_order[] to map hardware MMIO windows. */
    mb_intc_cfg_t icfg = {
        .bsp_hw_id = (uint32_t)g->boot_hw_cpu_id,
        .has_legacy_8259 = g->has_legacy_8259,
    };
    mb_timer_cfg_t tcfg = {};

    for (uint16_t s = 0U; s < g->start_count; s++) {
        const mb_block_t *b = &g->blocks[g->start_order[s]];
        if (b->kind == MB_BLK_PEER) {
            g_peer_model = b->sub_model;
        } else if (b->kind == MB_BLK_INTC) {
            const mb_reg_range_t *r0 = mb_graph_block_range(g, b, 0U);
            if (b->sub_model == MB_INTC_LAPIC && r0 != nullptr) {
                mb_kvaddr_t va = {};
                if (!mb_is_err(mb_kmap_device((mb_paddr_t){ r0->base }, r0->size, MB_MEM_DEVICE,
                                              &va))) {
                    icfg.lapic_va = va.raw;
                }
            } else if (b->sub_model == MB_INTC_IOAPIC && r0 != nullptr) {
                mb_kvaddr_t va = {};
                if (!mb_is_err(mb_kmap_device((mb_paddr_t){ r0->base }, r0->size, MB_MEM_DEVICE,
                                              &va))) {
                    icfg.ioapic_va = va.raw;
                }
            } else if (b->sub_model == MB_INTC_PLIC && r0 != nullptr) {
                uint64_t map_sz = r0->size > 0x400000ULL ? 0x400000ULL : r0->size;
                mb_kvaddr_t va = {};
                if (!mb_is_err(mb_kmap_device((mb_paddr_t){ r0->base }, map_sz, MB_MEM_DEVICE,
                                              &va))) {
                    icfg.plic_va = va.raw;
                }
            } else if (b->sub_model == MB_INTC_APLIC && r0 != nullptr) {
                uint64_t map_sz = r0->size > 0x10000ULL ? 0x10000ULL : r0->size;
                if (map_sz < 0x8000ULL) {
                    map_sz = 0x8000ULL;
                }
                mb_kvaddr_t va = {};
                if (!mb_is_err(mb_kmap_device((mb_paddr_t){ r0->base }, map_sz, MB_MEM_DEVICE,
                                              &va))) {
                    icfg.aplic_va = va.raw;
                    icfg.has_aia = true;
                }
            } else if (b->sub_model == MB_INTC_IMSIC && r0 != nullptr) {
                uint64_t map_sz = r0->size < 0x1000ULL ? 0x1000ULL : r0->size;
                if (map_sz > 0x10000ULL) {
                    map_sz = 0x10000ULL;
                }
                mb_kvaddr_t va = {};
                if (!mb_is_err(mb_kmap_device((mb_paddr_t){ r0->base }, map_sz, MB_MEM_DEVICE,
                                              &va))) {
                    icfg.imsic_va = va.raw;
                }
            } else if (b->sub_model == MB_INTC_GICV3_DIST && r0 != nullptr) {
                mb_kvaddr_t va = {};
                if (!mb_is_err(mb_kmap_device((mb_paddr_t){ r0->base }, r0->size, MB_MEM_DEVICE,
                                              &va))) {
                    icfg.gicd_va = va.raw;
                }
                const mb_reg_range_t *r1 = mb_graph_block_range(g, b, 1U);
                if (r1 != nullptr && icfg.gicr_va == 0ULL) {
                    mb_kvaddr_t rva = {};
                    if (!mb_is_err(mb_kmap_device((mb_paddr_t){ r1->base }, r1->size, MB_MEM_DEVICE,
                                                  &rva))) {
                        icfg.gicr_va = rva.raw;
                        icfg.gicr_size = r1->size;
                    }
                }
            } else if (b->sub_model == MB_INTC_GICV3_REDIST && r0 != nullptr &&
                       icfg.gicr_va == 0ULL) {
                /* Cap map size at 4 MiB (supports up to 32 CPUs at 128 KiB/CPU). */
                uint64_t map_sz = r0->size > 4ULL * 1024ULL * 1024ULL ? 4ULL * 1024ULL * 1024ULL
                                                                      : r0->size;
                mb_kvaddr_t rva = {};
                if (!mb_is_err(mb_kmap_device((mb_paddr_t){ r0->base }, map_sz, MB_MEM_DEVICE,
                                              &rva))) {
                    icfg.gicr_va = rva.raw;
                    icfg.gicr_size = map_sz;
                }
            }
        } else if (b->kind == MB_BLK_TIMER) {
            if (b->sub_model == MB_TIMER_HPET) {
                const mb_reg_range_t *r0 = mb_graph_block_range(g, b, 0U);
                if (r0 != nullptr) {
                    mb_kvaddr_t va = {};
                    if (!mb_is_err(mb_kmap_device((mb_paddr_t){ r0->base }, r0->size, MB_MEM_DEVICE,
                                                  &va))) {
                        tcfg.hpet_va = va.raw;
                    }
                }
            } else if (b->sub_model == MB_TIMER_ARM_GENERIC) {
                if (b->irq_count >= 2U && b->irq_nums[1] != 0U) {
                    icfg.timer_irq = b->irq_nums[1]; /* Virtual timer PPI (27) */
                }
            } else if (b->sub_model == MB_TIMER_RISCV_SBI) {
                tcfg.freq_hz = b->freq_hz;
            }
        } else if (b->kind == MB_BLK_UART && b->id == g->console_block) {
            const mb_reg_range_t *r0 = mb_graph_block_range(g, b, 0U);
            if (r0 != nullptr && !r0->is_io_port) {
                mb_kvaddr_t va = {};
                if (!mb_is_err(mb_kmap_device((mb_paddr_t){ r0->base },
                                              r0->size < 4096ULL ? 4096ULL : r0->size,
                                              MB_MEM_DEVICE, &va))) {
                    arch_console_set_mmio(va.raw, b->sub_model);
                }
            }
        }
    }

    /* 3. Record CPU hardware IDs (slot 0 = boot CPU). */
    for (size_t i = 0U; i < MB_MAX_CPUS; i++) {
        atomic_init(&g_cpu_online[i], 0U);
    }
    uint32_t boot_hw = (uint32_t)g->boot_hw_cpu_id;
    g_cpu_hw_ids[0] = boot_hw;
    uint32_t next_cid = 1U;
    for (uint16_t i = 0U; i < g->cpu_count && next_cid < MB_MAX_CPUS; i++) {
        if ((uint32_t)g->cpus[i].hw_id == boot_hw) {
            continue;
        }
        g_cpu_hw_ids[next_cid++] = (uint32_t)g->cpus[i].hw_id;
    }

    /* 3b. Configure RISC-V common extensions (Zicbom / Sstc) from per-hart FDT descriptors. */
    if (g->cpu_count > 0U) {
        uint64_t common_isa = g->cpus[0].isa_features;
        for (uint16_t i = 1U; i < g->cpu_count; i++) {
            common_isa &= g->cpus[i].isa_features;
        }
        arch_riscv_configure_extensions(common_isa, g->cbo_block_size);
        tcfg.has_sstc = arch_riscv_has_sstc();
    }

    /* 4. Initialize scheduler, CPU 0 boot & idle threads, timers, trap handlers, WITNESS. */
    mb_sched_global_init();
    mb_sched_init_topology(g);
    mb_timers_init_cpu(0U);

    uint64_t idle0_stack = 0ULL;
    mb_errno_t err = mb_kstack_alloc(&idle0_stack);
    if (mb_is_err(err)) {
        return err;
    }
    init_idle_thread_struct(&g_idle_threads[0], 0U, idle0_stack);
    g_idle_threads[0].saved_sp = arch_thread_prepare(idle0_stack, idle_thread_trampoline, 0ULL);
    mb_sched_init_cpu(0U, &g_idle_threads[0]);

    memset(&g_boot_thread, 0, sizeof(g_boot_thread));
    mb_ref_init(&g_boot_thread.refs, 1U);
    g_boot_thread.tid = 100000U;
    memcpy(g_boot_thread.name, "boot", 5U);
    g_boot_thread.base_priority = MB_PRIO_NORMAL;
    atomic_init(&g_boot_thread.priority, MB_PRIO_NORMAL);
    atomic_init(&g_boot_thread.on_cpu, 0U);
    atomic_init(&g_boot_thread.wait_state, MB_WAIT_NONE);
    atomic_init(&g_boot_thread.queued_on, MB_CPU_NONE);
    g_boot_thread.state = MB_TH_RUNNING;
    g_boot_thread.cpu_binding = MB_CPU_NONE;
    mb_list_init(&g_boot_thread.owned_locks);
    mb_list_init(&g_boot_thread.join_waiters);
    arch_set_current_thread(&g_boot_thread, 0ULL);
    mb_sched_register_thread(&g_boot_thread);

    mb_trap_handlers_t th = {
        .on_irq = handle_irq,
        .on_trap = handle_trap,
        .on_nmi = nullptr,
        .on_syscall = handle_syscall,
        .before_return = handle_before_return,
        .before_user_return = handle_before_user_return,
    };
    arch_set_trap_handlers(&th);
    mb_vm_init();
    mb_kern_epoch_init();

    arch_intc_init_bsp(&icfg);
    arch_timer_init_bsp(&tcfg);
    mb_tlb_shootdown_set_ipi_fn(shootdown_ipi_bridge);
    mb_tlb_shootdown_set_pin_fns(mb_pin, mb_unpin);
    atomic_store_explicit(&g_cpu_online[0], 1U, memory_order_release);

    mb_rank_enable();

    /* Start kernel thread reaper & enable CPU 0 periodic timer + interrupts. */
    err = mb_thread_spawn("reaper", mb_reaper_thread_fn, nullptr, MB_PRIO_HIGH, MB_CPU_NONE,
                          nullptr);
    if (mb_is_err(err)) {
        return err;
    }

    uint64_t quantum = arch_ticks_freq() / 200ULL;
    if (quantum == 0ULL) {
        quantum = 1000ULL;
    }
    arch_timer_arm_oneshot(quantum);
    arch_irq_enable();

    mb_logf("  platform: intc+timer+witness OK (freq=%llu Hz)\n",
            (unsigned long long)arch_ticks_freq());
    return MB_OK;
}

mb_errno_t mb_smp_start_all(const mb_graph_t *MB_NONNULL g) {
    uint32_t total = g->cpu_count;
    if (total > MB_MAX_CPUS) {
        total = MB_MAX_CPUS;
    }
    if (total <= 1U) {
        return MB_OK;
    }

    uint64_t root_pa = mb_mem_kernel_root().raw;
    uint32_t started = 1U;

    for (uint32_t cid = 1U; cid < total; cid++) {
        uint64_t stack_top = 0ULL;
        uint64_t estack_top = 0ULL;
        if (mb_is_err(mb_kstack_alloc(&stack_top)) || mb_is_err(mb_kstack_alloc(&estack_top))) {
            return MB_ENOMEM;
        }
        g_ap_estacks[cid] = estack_top - 16ULL;
        init_idle_thread_struct(&g_idle_threads[cid], cid, stack_top);
        mb_sched_init_cpu(cid, &g_idle_threads[cid]);
        mb_timers_init_cpu(cid);

        mb_errno_t err = arch_smp_start_cpu(cid, g_cpu_hw_ids[cid], stack_top, root_pa,
                                            ap_secondary_entry, g_peer_model);
        if (mb_is_err(err)) {
            mb_logf("  smp: failed to start cpu %u (hw=%u): %s\n", (unsigned int)cid,
                    (unsigned int)g_cpu_hw_ids[cid], mb_errno_name(err));
            return err;
        }

        /* Wait up to 2 seconds for AP to publish online flag. */
        uint64_t t0 = arch_ticks_now();
        uint64_t limit = arch_ticks_freq() * 2ULL;
        while (atomic_load_explicit(&g_cpu_online[cid], memory_order_acquire) == 0U) {
            if (arch_ticks_now() - t0 > limit) {
                mb_logf("  smp: TIMEOUT waiting for cpu %u (hw=%u)\n", (unsigned int)cid,
                        (unsigned int)g_cpu_hw_ids[cid]);
                return MB_ETIMEDOUT;
            }
            arch_cpu_relax();
        }
        started++;
        atomic_store_explicit(&g_online_count, started, memory_order_release);
        mb_tlb_shootdown_set_cpus(started);
        mb_debug_set_online_cpus(started);
    }

    mb_logf("  smp: %u/%u CPUs online\n", (unsigned int)started, (unsigned int)total);
    return MB_OK;
}
