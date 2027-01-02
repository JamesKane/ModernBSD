# SPDX-License-Identifier: BSD-2-Clause
# Native C23 loadable kernel modules (.ko) built with strict C23, zero raw-boundary
# lines, W^X layout, and build-time ABI fingerprint enforcement (Track K1).

mb_c_kmodule(mb_preload_drv
  LAYER 5
  SOURCES mb_preload_drv/mb_preload_drv.c
  DEPS foundation core services
)

mb_c_kmodule(mb_sample_drv
  LAYER 5
  SOURCES mb_sample_drv/mb_sample_drv.c
  DEPS foundation core drivers services
)

mb_c_kmodule(mb_dep_drv
  LAYER 5
  SOURCES mb_dep_drv/mb_dep_drv.c
  DEPS foundation core services
)

mb_c_kmodule(mb_sample_fs
  LAYER 5
  SOURCES mb_sample_fs/mb_sample_fs.c
  DEPS foundation core services
)

mb_c_kmodule(mb_bad_abi
  LAYER 5
  SOURCES mb_bad_abi/mb_bad_abi.c
  DEPS foundation core
)

mb_c_kmodule(panthor
  LAYER 4
  SOURCES panthor/panthor.c
  DEPS foundation core drivers
)

mb_c_kmodule(amdgpu
  LAYER 4
  SOURCES amdgpu/amdgpu.c
  DEPS foundation core drivers
)

mb_c_kmodule(i915kms
  LAYER 4
  SOURCES i915kms/i915kms.c
  DEPS foundation core drivers
)

mb_c_kmodule(msm
  LAYER 4
  SOURCES msm/msm.c
  DEPS foundation core drivers
)

mb_c_kmodule(nova
  LAYER 4
  SOURCES nova/nova.c
  DEPS foundation core drivers
)

mb_c_kmodule(zfs
  LAYER 5
  SOURCES zfs/zfs.c
  DEPS foundation core services
)
