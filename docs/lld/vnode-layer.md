# LLD: `vnode-layer`

*Accepted (2026-12-27). M2. High-level design: [11 Files and storage](../design/11-storage.md).*

**Purpose.** Provide the VFS interface (`mb_vnode_t`, `mb_mount_t`, `mb_fs_ops_t`), path lookup, Capsicum-checked file descriptor tables (`mb_fdtable_t`), `tmpfs` (populated from preloaded `mfs_root` `rootfs.tar` via `lib/archive`), `devfs`, pipes, and the line-disciplined kernel console TTY — designed so M3's UFS2 plugs in cleanly without changing VFS interfaces.

## Vnode lifecycle (`services/vfs/`)

```c
enum mb_vnode_stage : uint8_t {
    MB_VN_MAKING = 0,
    MB_VN_ACTIVE,
    MB_VN_CACHED,
    MB_VN_RECLAIMING,
    MB_VN_DEAD,
};

enum mb_vnode_kind : uint8_t {
    MB_VREG = 1,
    MB_VDIR = 2,
    MB_VLNK = 3,
    MB_VCHR = 4,
    MB_VFIFO = 5,
};
```

- Every vnode carries: `use_count` (active users), `hold_count` (`mb_refcount_t` keeping memory), `stage`, `kind`, `ino`, `mount`, `const mb_vnode_ops_t *ops`, `void *fs_data`, `mb_sharedlock_t vlock` (sleeping shared/exclusive vnode lock), and an optional `mb_vm_object_t *vm_obj` for unified page-cache `read`/`write`/`mmap`!
- Stage transitions (`MAKING` → `ACTIVE` ↔ `CACHED` → `RECLAIMING` → `DEAD`) are guarded by `mount->table_lock` (rank `MB_RANK_OBJECT` = 30) and model-checked in `check/`.
- **Non-nesting vnode locking:** multi-vnode operations (`rename`) acquire locks in canonical order (mount rename mutex → parent → child, or lower inode first).

## Path resolution (`mb_vfs_lookup`)

- Handles `/` root, relative `cwd` / `dirfd` (`AT_FDCWD`), `.` and `..` (stopping at root and enforcing `O_RESOLVE_BENEATH` / Capsicum sandbox), mountpoint crossings (`mnt_covered` → `mnt_root`), and symlink expansion (up to 32 levels, `ELOOP`).
- Returns `MB_ENOENT`, `MB_ENOTDIR`, `MB_EISDIR`, `MB_ELOOP`, `MB_ENAMETOOLONG` matching FreeBSD's exact error precedence.

## Descriptors & Capsicum rights (`mb_fdtable_t`)

- Every open descriptor slot holds a reference-counted `mb_file_t` (`MB_FILE_VNODE`, `MB_FILE_PIPE`, `MB_FILE_TTY`), `fd_flags` (`FD_CLOEXEC`), and `mb_cap_rights_t rights` (all rights granted by default, narrowed monotonically by `cap_rights_limit` / `cap_ioctls_limit` / `cap_fcntls_limit`).
- `mb_fd_lookup(fdt, fd, required_rights, &out_file)` is the **sole** lookup entry point; lacking a required right returns `MB_ENOTCAPABLE` cleanly.

## M2 filesystems & IPC

- **`tmpfs` + `lib/archive` (settled M2 decision A1):**
  - Pure C23 `lib/archive` (zero raw lines, host-tested) parses POSIX ustar/pax tar headers, directories, regular files, hardlinks (linking multiple directory entries to the same `tmpfs` inode — critical for FreeBSD `/rescue`!), and symlinks from the `loader.efi`-preloaded `mfs_root` buffer directly into root `tmpfs`.
  - Regular `tmpfs` files store their contents in a `mb_vm_object_t` so `read`, `write`, `pread`, `ftruncate`, and `mmap` share one coherent copy!
- **`devfs` (mounted at `/dev`):**
  - Exposes `/dev/console`, `/dev/ttyu0`, `/dev/tty` (controlling terminal alias), `/dev/null`, `/dev/zero`, `/dev/random`, `/dev/urandom`, and `/dev/fd/{0..63}`.
- **Pipes (`pipe2`):**
  - 16 KiB ring buffer guarded by `MB_RANK_OBJECT` spinlock + reader/writer wait lists; blocking read/write, `O_NONBLOCK`, `EOF` on writer close, `SIGPIPE` + `EPIPE` on reader close, `poll`/`select` readiness.
- **Console TTY (`services/tty/`, settled M2 decision A4):**
  - Full `struct termios` line discipline (`ICANON`, `ECHO`, `ECHOE`, `ISIG`, `ICRNL`, `OPOST`, `ONLCR`), canonical input buffer with backspace editing, `Ctrl-C` (`0x03`) posting `SIGINT` to foreground pgrp, `Ctrl-D` (`0x04`) flushing line / signaling `EOF`, `winsize` (80×24 default), and `TIOCGETA`/`TIOCSETA`/`TIOCSETAW`/`TIOCSETAF`/`TIOCGWINSZ`/`TIOCSWINSZ`/`TIOCGPGRP`/`TIOCSPGRP`/`TIOCSCTTY` ioctls!
  - Driven by UART RX polling/interrupt wakeup on all 3 ISAs (COM1 on `amd64`, PL011 on `arm64`, 16550 MMIO on `riscv64`).

## Verification

- Host ASan/UBSan unit tests for `lib/archive` (regular files, dirs, hardlinks, symlinks, malformed/truncated tars).
- `check/` concurrency model for vnode stage transitions (`ACTIVE`↔`CACHED`↔`RECLAIMING`) with planted bugs.
- Live FreeBSD `/rescue/sh` pipeline/redirection/TTY tests on 4 CPUs across all 3 ISAs (`./mb compare` + interactive typed session).
