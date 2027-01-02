# SPDX-License-Identifier: BSD-2-Clause

mb_c_module(services
  LAYER 5
  PUBLIC_INCLUDE "${CMAKE_CURRENT_SOURCE_DIR}/include"
  SOURCES
    fs/ufs.c
    fs/msdos.c
    fs/zfs.c
    fs/zfs_txg.c
    fs/zfs_ctl.c
    accel/accel_svc.c
    input/input_svc.c
    kld/kld_svc.c
    sound/sound_svc.c
    geom/geom.c
    event/kqueue.c
    event/inotify.c
    event/devctl.c
    net/packet.c
    net/netstack.c
    net/tuntap.c
    net/pf.c
    net/bpf.c
    net/transport.c
    net/socket.c
    ipc/ipc.c
    vfs/vnode.c
    vfs/namecache.c
    vfs/fdtable.c
    vfs/tmpfs.c
    vfs/devfs.c
    vfs/pipe.c
    tty/tty.c
    tty/pty.c
    proc/cred.c
    proc/proc.c
    proc/umtx.c
    proc/exec.c
    proc/signal.c
    jail/jail.c
    security/audit.c
    security/mac.c
    security/rctl.c
  DEPS foundation arch lib_core machine core drivers
)
