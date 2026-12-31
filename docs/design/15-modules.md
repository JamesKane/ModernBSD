# 15 Kernel modules and foreign C code

**Purpose.** Define ModernBSD's native loadable kernel modules, how FreeBSD's module commands (`kldload`, `kldstat`, `loader.conf`) work for userland, and the strict rules for accepting any foreign C module.

## Userland vs kernel boundary

- **Contract (kept):** `kldload(2)`, `kldunload`, `kldfind`, `kldnext`, `kldstat`, `kldsym`, `modfind`, `modstat`, `loader.conf` preloading (`<name>_load="YES"`), and FreeBSD's canonical module names (`pf`, `if_bridge`, `ufs`, `zfs`, etc.).
- **Not contract (replaced):** stock FreeBSD `.ko` binaries and FreeBSD's legacy in-kernel KPI. `/boot/kernel/` ships our kernel and our own modules under FreeBSD's names.

## Native C23 modules

Writing the kernel in standard C23 makes native loadable modules dramatically cleaner than in Embedded Swift: there is no generic monomorphization across modules, no duplicated runtime globals, and no cross-language thunk generator.

| Aspect | Design |
|---|---|
| Format | Standard relocatable/shared ELF64 object (`.ko`), preloaded by `loader.efi` or loaded at runtime by `kldload(2)` |
| Manifest | One typed `mb_module_desc_t` placed in a dedicated `.mb_module` ELF section declaring name, version, dependencies, and ops tables to register (driver, filesystem, GEOM class, protocol, MAC policy) |
| Interface hash | Build-time interface fingerprint checked strictly at load — no hidden cross-build ABI promises |
| Registration | Validated ops tables ([01](01-c23.md)); missing required function pointers refuse load cleanly |
| Unloading | Lease-based ending ([07](07-lifetimes.md)): every registration is a grant in the module's ledger; unload closes gates, drains users, and refuses to free text/data until the ledger is empty |
| Safety checks | Identical to built-in modules: L4 driver modules still have a **zero** ceiling in `raw-boundary.tsv` and pass all `-Wthread-safety`, `-Wnullability-completeness`, and `-Wswitch-enum` checks |

## Foreign C modules (`ckpi`)

Foreign upstream C code (code not written to ModernBSD's C23 rules, or carrying a different licence such as CDDL) may run **only** if explicitly approved by a charter decision and isolated behind `ckpi`:

**`ckpi` does not exist and is not built unless a foreign module is approved.**

Rules if one is ever accepted:
1. **Published shortlist:** each entry states why it is not native and what replaces it.
2. **Built from source:** never a binary blob; compiled against `ckpi`'s headers with its own upstream tree untouched and patches listed.
3. **One-way boundary:** the foreign module calls `ckpi`; ModernBSD reaches it exclusively through standard registered ops tables (VFS, GEOM, cdev). No other kernel module may depend on `ckpi`.
4. **Licence separation:** CDDL or other upstream files never mix into BSD-2-Clause files. `ckpi` itself is BSD-2-Clause.
5. **Visibility:** `kldstat` and `kern.mb.foreign_modules` explicitly report loaded foreign modules.
6. **Removable:** deleting the foreign module deletes every `ckpi` entry only it required.

### Status of candidates

- **OpenZFS (CDDL):** declined (charter D6 settled 2026-12-31 on native clean-room C23 **ZFS-Lite**; `ckpi` remains unbuilt).
- **ACPICA:** fallback only if native C23 AML in L2 proves insufficient (charter D7).
- **DTrace (CDDL):** deferred until after real-hardware contract parity (charter D9).
- **LinuxKPI / `drm-kmod`:** explicitly refused (charter D14).
- **Stock FreeBSD unported drivers:** refused; would recreate the legacy KPI we are replacing.
