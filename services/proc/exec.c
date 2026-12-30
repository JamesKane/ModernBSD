/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026, James R Kane */
/*
 * execve(2) image loader: #! shebang scripts + ELF64 static/PIE executables
 * (lib/elf), fresh vmspace construction, FreeBSD initial user stack (argc,
 * argv, envp, Elf64_Auxinfo[], ps_strings, canary), FD_CLOEXEC, signal reset.
 */

#include <arch/address_map.h>
#include <arch/platform.h>
#include <arch/user.h>
#include <core/mem.h>
#include <core/vm.h>
#include <lib/elf.h>
#include <mb/mem.h>
#include <services/event.h>
#include <services/proc.h>

/* FreeBSD ELF64 auxv types (sys/elf_common.h). */
constexpr uint64_t MB_AT_NULL = 0ULL;
constexpr uint64_t MB_AT_PHDR = 3ULL;
constexpr uint64_t MB_AT_PHENT = 4ULL;
constexpr uint64_t MB_AT_PHNUM = 5ULL;
constexpr uint64_t MB_AT_PAGESZ = 6ULL;
constexpr uint64_t MB_AT_BASE = 7ULL;
constexpr uint64_t MB_AT_ENTRY = 9ULL;
constexpr uint64_t MB_AT_EXECPATH = 15ULL;
constexpr uint64_t MB_AT_CANARY = 16ULL;
constexpr uint64_t MB_AT_CANARYLEN = 17ULL;
constexpr uint64_t MB_AT_OSRELDATE = 18ULL;
constexpr uint64_t MB_AT_NCPUS = 19ULL;
constexpr uint64_t MB_AT_PAGESIZES = 20ULL;
constexpr uint64_t MB_AT_PAGESIZESLEN = 21ULL;
constexpr uint64_t MB_AT_TIMEKEEP = 22ULL;
constexpr uint64_t MB_AT_STACKPROT = 23ULL;
constexpr uint64_t MB_AT_PS_STRINGS = 32ULL;

constexpr uint64_t EXEC_STACK_SIZE = 8ULL * 1024ULL * 1024ULL;
constexpr uint64_t EXEC_PIE_BASE = 0x0000000000400000ULL;
constexpr uint64_t EXEC_INTERP_BASE = 0x0000000800000000ULL;
constexpr size_t EXEC_MAX_ARGS = 64U;

static uint64_t align_down_pg(uint64_t v) {
    return v & ~4095ULL;
}

static uint64_t align_up_pg(uint64_t v) {
    return (v + 4095ULL) & ~4095ULL;
}

/* Read entire small header (or file segment) from vnode into buffer. */
static mb_errno_t read_vnode_exact(mb_vnode_t *MB_NONNULL vp, uint64_t off, void *MB_NONNULL dst,
                                   size_t len, size_t *MB_NONNULL out_got,
                                   mb_sleepable_t *MB_NONNULL ctx) MB_REQUIRES(ctx) {
    if (vp->ops->read == nullptr) {
        return MB_EACCES;
    }
    uint8_t *out = (uint8_t *)dst;
    size_t done = 0U;
    while (done < len) {
        size_t chunk = 0U;
        mb_errno_t err = vp->ops->read(vp, off + done, out + done, len - done, &chunk, ctx);
        if (mb_is_err(err)) {
            return err;
        }
        if (chunk == 0U) {
            break;
        }
        done += chunk;
    }
    *out_got = done;
    return MB_OK;
}

/* Copy a contiguous file slice from vnode into vs at target_va using caller's 4 KiB scratch buf. */
static mb_errno_t load_segment_data(mb_vmspace_t *MB_NONNULL vs, mb_vnode_t *MB_NONNULL vp,
                                    uint64_t file_off, uint64_t target_va, uint64_t filesz,
                                    uint8_t buf[MB_NONNULL static 4096],
                                    mb_sleepable_t *MB_NONNULL ctx) MB_REQUIRES(ctx) {
    uint64_t done = 0ULL;
    mb_errno_t err = MB_OK;
    while (done < filesz) {
        size_t chunk = (filesz - done < 4096ULL) ? (size_t)(filesz - done) : 4096U;
        size_t got = 0U;
        err = read_vnode_exact(vp, file_off + done, buf, chunk, &got, ctx);
        if (mb_is_err(err) || got != chunk) {
            err = mb_is_err(err) ? err : MB_ENOEXEC;
            break;
        }
        err = mb_vmspace_write(vs, target_va + done, buf, chunk, ctx);
        if (mb_is_err(err)) {
            break;
        }
        done += chunk;
    }
    return err;
}

typedef struct {
    uint64_t a_type;
    uint64_t a_val;
} elf64_auxv_t;

/* FreeBSD struct ps_strings layout (4 x 8 bytes = 32 bytes at top of stack). */
typedef struct {
    uint64_t ps_argvstr;
    uint32_t ps_nargvstr;
    uint32_t pad0;
    uint64_t ps_envstr;
    uint32_t ps_nenvstr;
    uint32_t pad1;
} mb_ps_strings_t;

static mb_errno_t build_initial_stack(mb_vmspace_t *MB_NONNULL vs, const mb_elf_info_t *MB_NONNULL ei,
                                      uint64_t load_bias, uint64_t interp_base,
                                      const char *MB_NONNULL exec_path,
                                      const char *MB_NONNULL const *MB_NONNULL argv, size_t argc,
                                      const char *MB_NONNULL const *MB_NONNULL envp, size_t envc,
                                      uint64_t *MB_NONNULL out_sp, mb_sleepable_t *MB_NONNULL ctx)
    MB_REQUIRES(ctx) {
    uint64_t stack_top = MB_USER_STACK_TOP;
    uint64_t stack_base = stack_top - EXEC_STACK_SIZE;
    uint64_t mapped_va = 0ULL;
    mb_errno_t err = mb_vmspace_map(vs, stack_base, EXEC_STACK_SIZE, MB_VM_PROT_READ | MB_VM_PROT_WRITE,
                                    MB_VM_PROT_READ | MB_VM_PROT_WRITE,
                                    MB_VM_MAP_PRIVATE | MB_VM_MAP_FIXED | MB_VM_MAP_STACK, nullptr,
                                    0ULL, &mapped_va, ctx);
    if (mb_is_err(err)) {
        return err;
    }

    uint64_t sp = stack_top;

    /* Reserve ps_strings at very top of user stack. */
    sp -= sizeof(mb_ps_strings_t);
    uint64_t ps_strings_va = sp;

    /* Push 64-byte stack-protector canary. */
    uint64_t canary[8];
    uint64_t seed = arch_ticks_now() ^ 0x517cc1b727220a95ULL;
    for (size_t i = 0U; i < 8U; i++) {
        seed ^= seed >> 12;
        seed ^= seed << 25;
        seed ^= seed >> 27;
        canary[i] = seed * 0x2545f4914f6cdd1dULL;
    }
    sp -= sizeof(canary);
    uint64_t canary_va = sp;
    err = mb_vmspace_write(vs, canary_va, canary, sizeof(canary), ctx);
    if (mb_is_err(err)) {
        return err;
    }

    /* Push pagesizes array ([4096, 2 MiB]). */
    uint64_t pagesizes[2] = { 4096ULL, 2ULL * 1024ULL * 1024ULL };
    sp -= sizeof(pagesizes);
    uint64_t pagesizes_va = sp;
    err = mb_vmspace_write(vs, pagesizes_va, pagesizes, sizeof(pagesizes), ctx);
    if (mb_is_err(err)) {
        return err;
    }

    /* Push exec_path string. */
    size_t eplen = strnlen(exec_path, 255U) + 1U;
    sp -= eplen;
    uint64_t execpath_va = sp;
    err = mb_vmspace_write(vs, execpath_va, exec_path, eplen, ctx);
    if (mb_is_err(err)) {
        return err;
    }

    /* Push env strings and record user pointers. */
    uint64_t env_vas[EXEC_MAX_ARGS + 1U];
    for (size_t i = envc; i > 0U; i--) {
        size_t len = strnlen(envp[i - 1U], 511U) + 1U;
        sp -= len;
        env_vas[i - 1U] = sp;
        err = mb_vmspace_write(vs, sp, envp[i - 1U], len, ctx);
        if (mb_is_err(err)) {
            return err;
        }
    }
    env_vas[envc] = 0ULL;

    /* Push argv strings and record user pointers. */
    uint64_t arg_vas[EXEC_MAX_ARGS + 1U];
    for (size_t i = argc; i > 0U; i--) {
        size_t len = strnlen(argv[i - 1U], 511U) + 1U;
        sp -= len;
        arg_vas[i - 1U] = sp;
        err = mb_vmspace_write(vs, sp, argv[i - 1U], len, ctx);
        if (mb_is_err(err)) {
            return err;
        }
    }
    arg_vas[argc] = 0ULL;

    /* Build auxv vector (FreeBSD 16.0-CURRENT ABI). */
    elf64_auxv_t auxv[20];
    size_t n_aux = 0U;
    auxv[n_aux++] = (elf64_auxv_t){ MB_AT_PHDR, ei->phdr_vaddr + load_bias };
    auxv[n_aux++] = (elf64_auxv_t){ MB_AT_PHENT, ei->phentsize };
    auxv[n_aux++] = (elf64_auxv_t){ MB_AT_PHNUM, ei->phnum };
    auxv[n_aux++] = (elf64_auxv_t){ MB_AT_PAGESZ, 4096ULL };
    if (interp_base != 0ULL) {
        auxv[n_aux++] = (elf64_auxv_t){ MB_AT_BASE, interp_base };
    }
    auxv[n_aux++] = (elf64_auxv_t){ MB_AT_ENTRY, ei->entry + load_bias };
    auxv[n_aux++] = (elf64_auxv_t){ MB_AT_EXECPATH, execpath_va };
    auxv[n_aux++] = (elf64_auxv_t){ MB_AT_CANARY, canary_va };
    auxv[n_aux++] = (elf64_auxv_t){ MB_AT_CANARYLEN, sizeof(canary) };
    auxv[n_aux++] = (elf64_auxv_t){ MB_AT_OSRELDATE, 1600000ULL };
    auxv[n_aux++] = (elf64_auxv_t){ MB_AT_NCPUS, mb_online_cpu_count() };
    auxv[n_aux++] = (elf64_auxv_t){ MB_AT_PAGESIZES, pagesizes_va };
    auxv[n_aux++] = (elf64_auxv_t){ MB_AT_PAGESIZESLEN, sizeof(pagesizes) };
    auxv[n_aux++] = (elf64_auxv_t){ MB_AT_TIMEKEEP, MB_SHARED_PAGE_VA + 256ULL };
    auxv[n_aux++] = (elf64_auxv_t){ MB_AT_STACKPROT, MB_VM_PROT_READ | MB_VM_PROT_WRITE };
    auxv[n_aux++] = (elf64_auxv_t){ MB_AT_PS_STRINGS, ps_strings_va };
    auxv[n_aux++] = (elf64_auxv_t){ MB_AT_NULL, 0ULL };

    /* Compute exact size of pointer frame so final sp is 16-byte aligned. */
    size_t ptr_words = 1U + (argc + 1U) + (envc + 1U) + (n_aux * 2U);
    size_t frame_bytes = ptr_words * sizeof(uint64_t);
    sp = (sp - frame_bytes) & ~15ULL;

    uint64_t cursor = sp;
    uint64_t argc64 = (uint64_t)argc;
    err = mb_vmspace_write(vs, cursor, &argc64, sizeof(argc64), ctx);
    if (mb_is_err(err)) {
        return err;
    }
    cursor += 8ULL;

    uint64_t argv_table_va = cursor;
    err = mb_vmspace_write(vs, cursor, arg_vas, (argc + 1U) * sizeof(uint64_t), ctx);
    if (mb_is_err(err)) {
        return err;
    }
    cursor += (argc + 1U) * sizeof(uint64_t);

    uint64_t envp_table_va = cursor;
    err = mb_vmspace_write(vs, cursor, env_vas, (envc + 1U) * sizeof(uint64_t), ctx);
    if (mb_is_err(err)) {
        return err;
    }
    cursor += (envc + 1U) * sizeof(uint64_t);

    err = mb_vmspace_write(vs, cursor, auxv, n_aux * sizeof(elf64_auxv_t), ctx);
    if (mb_is_err(err)) {
        return err;
    }

    mb_ps_strings_t ps = {
        .ps_argvstr = argv_table_va,
        .ps_nargvstr = (uint32_t)argc,
        .ps_envstr = envp_table_va,
        .ps_nenvstr = (uint32_t)envc,
    };
    err = mb_vmspace_write(vs, ps_strings_va, &ps, sizeof(ps), ctx);
    if (mb_is_err(err)) {
        return err;
    }

    *out_sp = sp;
    return MB_OK;
}

typedef struct {
    char cur_path[256];
    const char *MB_NULLABLE cur_argv[EXEC_MAX_ARGS];
    const char *MB_NULLABLE cur_envp[EXEC_MAX_ARGS];
    const char *MB_NULLABLE new_argv[EXEC_MAX_ARGS];
    char interp_storage[4][128];
    char optarg_storage[4][128];
    char script_path_storage[4][256];
    uint8_t hdr_buf[4096];
    mb_elf_info_t ei;
    mb_elf_info_t interp_ei;
} exec_scratch_t;

constexpr size_t EXEC_SCRATCH_POOL = 4U;
static exec_scratch_t g_exec_pool[EXEC_SCRATCH_POOL];
static atomic_uint_least8_t g_exec_pool_used[EXEC_SCRATCH_POOL];

static exec_scratch_t *MB_NULLABLE exec_scratch_alloc(void) {
    for (size_t i = 0U; i < EXEC_SCRATCH_POOL; i++) {
        uint8_t exp = 0U;
        if (atomic_compare_exchange_strong_explicit(&g_exec_pool_used[i], &exp, 1U,
                                                    memory_order_acquire, memory_order_relaxed)) {
            return &g_exec_pool[i];
        }
    }
    return (exec_scratch_t *)mb_kmalloc(sizeof(exec_scratch_t), alignof(exec_scratch_t));
}

static void exec_scratch_free(exec_scratch_t *MB_NONNULL sc) {
    for (size_t i = 0U; i < EXEC_SCRATCH_POOL; i++) {
        if (sc == &g_exec_pool[i]) {
            atomic_store_explicit(&g_exec_pool_used[i], 0U, memory_order_release);
            return;
        }
    }
    mb_kfree(sc, sizeof(*sc), alignof(exec_scratch_t));
}

static mb_errno_t map_elf_segments(mb_vmspace_t *MB_NONNULL vs, mb_vnode_t *MB_NONNULL vp,
                                   const mb_elf_info_t *MB_NONNULL ei, uint64_t load_bias,
                                   uint8_t io_buf[MB_NONNULL static 4096],
                                   uint64_t *MB_NULLABLE out_highest_va,
                                   mb_sleepable_t *MB_NONNULL ctx) MB_REQUIRES(ctx) {
    mb_vm_object_t *file_vmobj =
        (vp->ops->get_vmobj != nullptr) ? vp->ops->get_vmobj(vp) : nullptr;
    uint64_t highest = 0ULL;
    mb_errno_t err = MB_OK;

    for (size_t i = 0U; i < ei->seg_count; i++) {
        const mb_elf_seg_t *s = &ei->segs[i];
        uint64_t seg_start = align_down_pg(s->vaddr + load_bias);
        uint64_t seg_end = align_up_pg(s->vaddr + load_bias + s->memsz);
        if (seg_end > highest) {
            highest = seg_end;
        }
        uint64_t out_va = 0ULL;

        bool page_aligned = (((s->vaddr + load_bias) & 4095ULL) == (s->offset & 4095ULL));
        bool can_zero_copy = (file_vmobj != nullptr) && (s->filesz == s->memsz) && page_aligned &&
                             ((s->prot & MB_VM_PROT_WRITE) == 0U || (s->vaddr & 4095ULL) == 0ULL);
        if (can_zero_copy) {
            uint64_t obj_off = align_down_pg(s->offset);
            err = mb_vmspace_map(vs, seg_start, seg_end - seg_start, s->prot,
                                 s->prot | MB_VM_PROT_READ, MB_VM_MAP_PRIVATE | MB_VM_MAP_FIXED,
                                 file_vmobj, obj_off, &out_va, ctx);
            if (mb_is_err(err)) {
                break;
            }
            continue;
        }

        err = mb_vmspace_map(vs, seg_start, seg_end - seg_start, s->prot,
                             s->prot | MB_VM_PROT_READ, MB_VM_MAP_PRIVATE | MB_VM_MAP_FIXED,
                             nullptr, 0ULL, &out_va, ctx);
        if (mb_is_err(err)) {
            break;
        }
        if (s->filesz > 0ULL) {
            err = load_segment_data(vs, vp, s->offset, s->vaddr + load_bias, s->filesz, io_buf, ctx);
            if (mb_is_err(err)) {
                break;
            }
        }
    }

    if (file_vmobj != nullptr) {
        mb_vm_obj_release(file_vmobj);
    }
    if (!mb_is_err(err) && out_highest_va != nullptr) {
        *out_highest_va = highest;
    }
    return err;
}

mb_errno_t mb_proc_execve(mb_proc_t *MB_NONNULL p, const char *MB_NONNULL path,
                          const char *MB_NULLABLE const *MB_NONNULL argv,
                          const char *MB_NULLABLE const *MB_NONNULL envp,
                          mb_trapframe_t *MB_NONNULL tf, mb_sleepable_t *MB_NONNULL ctx)
    MB_REQUIRES(ctx) {
    exec_scratch_t *sc = exec_scratch_alloc();
    if (sc == nullptr) {
        return MB_ENOMEM;
    }
    sc->ei = (mb_elf_info_t){};
    sc->interp_ei = (mb_elf_info_t){};

    size_t plen = strnlen(path, sizeof(sc->cur_path) - 1U);
    memcpy(sc->cur_path, path, plen);
    sc->cur_path[plen] = '\0';

    size_t argc = 0U;
    while (argc < EXEC_MAX_ARGS && argv[argc] != nullptr) {
        sc->cur_argv[argc] = argv[argc];
        argc++;
    }
    size_t envc = 0U;
    while (envc < EXEC_MAX_ARGS && envp[envc] != nullptr) {
        sc->cur_envp[envc] = envp[envc];
        envc++;
    }

    /* Resolve up to 4 levels of `#!` shebang interpreters. */
    mb_vnode_t *vp = nullptr;
    size_t hdr_len = 0U;
    mb_errno_t err = MB_OK;

    for (size_t depth = 0U; depth < 4U; depth++) {
        mb_vnode_t *cwd = mb_proc_get_cwd(p);
        err = mb_vfs_lookup_at(cwd, sc->cur_path, true, &vp);
        if (cwd != nullptr) {
            mb_vnode_release(cwd);
        }
        if (mb_is_err(err) || vp == nullptr) {
            err = mb_is_err(err) ? err : MB_ENOENT;
            goto fail;
        }
        if (vp->vtype != MB_VREG) {
            err = MB_EACCES;
            goto fail;
        }

        mb_vattr_t va = {};
        if (vp->ops->getattr != nullptr && !mb_is_err(vp->ops->getattr(vp, &va))) {
            if ((va.mode & 0111U) == 0U) {
                err = MB_EACCES;
                goto fail;
            }
        }

        err = read_vnode_exact(vp, 0ULL, sc->hdr_buf, sizeof(sc->hdr_buf), &hdr_len, ctx);
        if (mb_is_err(err)) {
            goto fail;
        }

        bool has_opt = false;
        mb_errno_t sb_err = mb_elf_parse_shebang((mb_span_t){ sc->hdr_buf, hdr_len },
                                                 sc->interp_storage[depth], 128U,
                                                 sc->optarg_storage[depth], 128U, &has_opt);
        if (mb_is_err(sb_err)) {
            break; /* Not a shebang script -> proceed as ELF64 */
        }

        mb_vnode_release(vp);
        vp = nullptr;

        size_t slen = strnlen(sc->cur_path, 255U);
        memcpy(sc->script_path_storage[depth], sc->cur_path, slen + 1U);

        /* Rebuild argv: [interp, (optarg), script_path, old_argv[1..]] */
        size_t n_new = 0U;
        sc->new_argv[n_new++] = sc->interp_storage[depth];
        if (has_opt && n_new < EXEC_MAX_ARGS) {
            sc->new_argv[n_new++] = sc->optarg_storage[depth];
        }
        if (n_new < EXEC_MAX_ARGS) {
            sc->new_argv[n_new++] = sc->script_path_storage[depth];
        }
        for (size_t i = 1U; i < argc && n_new < EXEC_MAX_ARGS; i++) {
            sc->new_argv[n_new++] = sc->cur_argv[i];
        }
        argc = n_new;
        for (size_t i = 0U; i < argc; i++) {
            sc->cur_argv[i] = sc->new_argv[i];
        }
        size_t ilen = strnlen(sc->interp_storage[depth], sizeof(sc->cur_path) - 1U);
        memcpy(sc->cur_path, sc->interp_storage[depth], ilen + 1U);
    }

    if (vp == nullptr) {
        err = MB_ELOOP;
        goto fail;
    }

    /* Parse ELF64 header + program headers using full file size for PT_LOAD bounds check. */
    mb_vattr_t file_attr = {};
    uint64_t file_size = hdr_len;
    if (vp->ops->getattr != nullptr && !mb_is_err(vp->ops->getattr(vp, &file_attr))) {
        file_size = file_attr.size;
    }
    err = mb_elf_parse_header((mb_span_t){ sc->hdr_buf, hdr_len }, file_size, arch_elf_machine(),
                              &sc->ei);
    if (mb_is_err(err)) {
        goto fail;
    }

    /* Create brand-new address space so any failure leaves the caller intact. */
    mb_vmspace_t *new_vs = nullptr;
    err = mb_vmspace_create(&new_vs);
    if (mb_is_err(err) || new_vs == nullptr) {
        err = mb_is_err(err) ? err : MB_ENOMEM;
        goto fail;
    }

    uint64_t load_bias = sc->ei.is_pie ? EXEC_PIE_BASE : 0ULL;
    uint64_t highest_va = 0ULL;
    err = map_elf_segments(new_vs, vp, &sc->ei, load_bias, sc->hdr_buf, &highest_va, ctx);
    mb_vnode_release(vp);
    vp = nullptr;
    if (mb_is_err(err)) {
        mb_vmspace_release(new_vs);
        goto fail;
    }

    /* If dynamically linked (PT_INTERP, e.g. /libexec/ld-elf.so.1), load interpreter too! */
    uint64_t interp_base = 0ULL;
    uint64_t entry_pc = sc->ei.entry + load_bias;
    if (sc->ei.has_interp) {
        mb_vnode_t *ivp = nullptr;
        err = mb_vfs_lookup_at(nullptr, sc->ei.interp, true, &ivp);
        if (mb_is_err(err) || ivp == nullptr) {
            mb_vmspace_release(new_vs);
            err = mb_is_err(err) ? err : MB_ENOENT;
            goto fail;
        }
        size_t ihdr_len = 0U;
        err = read_vnode_exact(ivp, 0ULL, sc->hdr_buf, sizeof(sc->hdr_buf), &ihdr_len, ctx);
        if (!mb_is_err(err)) {
            mb_vattr_t ia = {};
            uint64_t isize = ihdr_len;
            if (ivp->ops->getattr != nullptr && !mb_is_err(ivp->ops->getattr(ivp, &ia))) {
                isize = ia.size;
            }
            err = mb_elf_parse_header((mb_span_t){ sc->hdr_buf, ihdr_len }, isize,
                                      arch_elf_machine(), &sc->interp_ei);
        }
        if (!mb_is_err(err)) {
            interp_base = EXEC_INTERP_BASE;
            err = map_elf_segments(new_vs, ivp, &sc->interp_ei, interp_base, sc->hdr_buf, nullptr,
                                   ctx);
            entry_pc = sc->interp_ei.entry + interp_base;
        }
        mb_vnode_release(ivp);
        if (mb_is_err(err)) {
            mb_vmspace_release(new_vs);
            goto fail;
        }
    }

    new_vs->brk_base = highest_va;
    new_vs->brk_cur = highest_va;

    uint64_t init_sp = 0ULL;
    err = build_initial_stack(new_vs, &sc->ei, load_bias, interp_base, sc->cur_path,
                              sc->cur_argv, argc, sc->cur_envp, envc, &init_sp, ctx);
    if (mb_is_err(err)) {
        mb_vmspace_release(new_vs);
        goto fail;
    }

    /* Point of no return: swap address space, close FD_CLOEXEC, reset signals & comm. */
    mb_vmspace_t *old_vs = p->vmspace;
    p->vmspace = new_vs;
    mb_thread_t *th = mb_current_thread();
    th->vmspace = new_vs;
    th->user_tls = 0ULL;
    mb_vmspace_activate(new_vs);
    arch_user_set_tls(0ULL);
    if (old_vs != nullptr) {
        mb_vmspace_release(old_vs);
    }

    if (p->fds != nullptr) {
        mb_fdtable_close_cloexec(p->fds);
    }

    /* Update comm, exec_path, and saved flat argv (for ps/top/procstat/w). */
    const char *base = sc->cur_path;
    for (const char *c = sc->cur_path; *c != '\0'; c++) {
        if (*c == '/') {
            base = c + 1;
        }
    }
    size_t blen = strnlen(base, sizeof(p->comm) - 1U);
    memcpy(p->comm, base, blen);
    p->comm[blen] = '\0';

    size_t ep_len = strnlen(sc->cur_path, sizeof(p->exec_path) - 1U);
    memcpy(p->exec_path, sc->cur_path, ep_len);
    p->exec_path[ep_len] = '\0';

    size_t ap = 0U;
    for (size_t i = 0U; i < argc && ap + 2U < MB_PROC_ARGS_CAP; i++) {
        if (sc->cur_argv[i] == nullptr) {
            continue;
        }
        size_t al = strnlen(sc->cur_argv[i], MB_PROC_ARGS_CAP - ap - 1U);
        memcpy(p->args_flat + ap, sc->cur_argv[i], al);
        ap += al;
        p->args_flat[ap++] = '\0';
    }
    p->args_flat_len = ap;

    /* Handle setuid/setgid bits on executable vnode. */
    if ((file_attr.mode & (04000U | 02000U)) != 0U) {
        mb_cred_t *old_c = nullptr;
        mb_spin_lock(&p->lock);
        mb_cred_t *nc = mb_cred_clone(p->cred);
        if (nc != nullptr) {
            if ((file_attr.mode & 04000U) != 0U) {
                nc->euid = file_attr.uid;
                nc->suid = file_attr.uid;
            }
            if ((file_attr.mode & 02000U) != 0U) {
                nc->egid = file_attr.gid;
                nc->sgid = file_attr.gid;
            }
            nc->issetugid = true;
            old_c = p->cred;
            p->cred = nc;
        }
        mb_spin_unlock(&p->lock);
        if (old_c != nullptr) {
            mb_cred_release(old_c);
        }
    }

    mb_spin_lock(&p->lock);
    mb_sigstate_on_exec(&p->sigs);
    p->sigfastblock_ua = 0ULL;
    mb_spin_unlock(&p->lock);
    mb_kq_notify_proc(p->pid, MB_NOTE_EXEC, 0);

    arch_user_init_frame(tf, entry_pc, init_sp, init_sp);
    exec_scratch_free(sc);
    return MB_OK;

fail:
    if (vp != nullptr) {
        mb_vnode_release(vp);
    }
    exec_scratch_free(sc);
    return err;
}
