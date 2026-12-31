# SPDX-License-Identifier: BSD-2-Clause

add_executable(test_foundation
  test_foundation.c
  "${PROJECT_SOURCE_DIR}/foundation/src/mem.c"
  "${PROJECT_SOURCE_DIR}/foundation/src/sync.c"
  "${PROJECT_SOURCE_DIR}/foundation/src/log.c"
  "${PROJECT_SOURCE_DIR}/contract/abi/generated/syscalls.c"
)
target_include_directories(test_foundation PRIVATE
  "${PROJECT_SOURCE_DIR}/foundation/include"
  "${PROJECT_SOURCE_DIR}/foundation/generated"
  "${PROJECT_SOURCE_DIR}/contract/abi/generated"
)
target_compile_options(test_foundation PRIVATE
  -std=c23
  -Wall -Wextra -Werror
  -Wswitch-enum -Wshadow -Wundef -Wconversion -Wsign-conversion
  -Wstrict-prototypes -Wmissing-prototypes
  -Wthread-safety -Wthread-safety-negative -Wnullability-completeness
  -fstrict-flex-arrays=3
  -fsanitize=address,undefined
  -fno-omit-frame-pointer
)
target_link_options(test_foundation PRIVATE -fsanitize=address,undefined -pthread)
add_test(NAME foundation_unit COMMAND test_foundation)

add_executable(test_build_checks test_build_checks.c)
target_include_directories(test_build_checks PRIVATE "${PROJECT_SOURCE_DIR}/foundation/include")
target_compile_definitions(test_build_checks PRIVATE MB_REPO_ROOT="${PROJECT_SOURCE_DIR}")
target_compile_options(test_build_checks PRIVATE
  -std=c23 -Wall -Wextra -Werror -Wswitch-enum -Wshadow -Wundef
  -Wstrict-prototypes -Wmissing-prototypes
)
add_test(NAME negative_build_checks COMMAND test_build_checks)

add_library(mb_check STATIC "${PROJECT_SOURCE_DIR}/check/src/checker.c")
target_include_directories(mb_check PUBLIC "${PROJECT_SOURCE_DIR}/check/include")
target_compile_options(mb_check PRIVATE
  -std=c23 -Wall -Wextra -Werror -Wswitch-enum -Wshadow -Wundef
  -Wstrict-prototypes -Wmissing-prototypes
)

add_executable(test_checker test_checker.c)
target_link_libraries(test_checker PRIVATE mb_check)
target_compile_options(test_checker PRIVATE
  -std=c23 -Wall -Wextra -Werror -Wswitch-enum -Wshadow -Wundef
  -Wstrict-prototypes -Wmissing-prototypes
)
add_test(NAME model_checker_self_test COMMAND test_checker)

add_executable(test_mmu
  test_mmu.c
  "${PROJECT_SOURCE_DIR}/arch/src/mmu_layouts.c"
)
target_include_directories(test_mmu PRIVATE
  "${PROJECT_SOURCE_DIR}/foundation/include"
  "${PROJECT_SOURCE_DIR}/foundation/generated"
  "${PROJECT_SOURCE_DIR}/arch/include"
)
target_compile_options(test_mmu PRIVATE
  -std=c23 -Wall -Wextra -Werror -Wswitch-enum -Wshadow -Wundef
  -Wconversion -Wsign-conversion -Wstrict-prototypes -Wmissing-prototypes
  -Wnullability-completeness -fsanitize=address,undefined
)
target_link_options(test_mmu PRIVATE -fsanitize=address,undefined)
add_test(NAME mmu_layouts_unit COMMAND test_mmu)

add_executable(test_machine
  test_machine.c
  "${PROJECT_SOURCE_DIR}/machine/src/fdt.c"
  "${PROJECT_SOURCE_DIR}/machine/src/acpi.c"
  "${PROJECT_SOURCE_DIR}/machine/src/corrections.c"
  "${PROJECT_SOURCE_DIR}/machine/src/resolve.c"
  "${PROJECT_SOURCE_DIR}/lib/src/aml.c"
  "${PROJECT_SOURCE_DIR}/lib/src/dma_safety.c"
  "${PROJECT_SOURCE_DIR}/foundation/src/log.c"
)
target_include_directories(test_machine PRIVATE
  "${PROJECT_SOURCE_DIR}/foundation/include"
  "${PROJECT_SOURCE_DIR}/foundation/generated"
  "${PROJECT_SOURCE_DIR}/lib/include"
  "${PROJECT_SOURCE_DIR}/machine/include"
)
target_compile_options(test_machine PRIVATE
  -std=c23 -Wall -Wextra -Werror -Wswitch-enum -Wshadow -Wundef
  -Wconversion -Wsign-conversion -Wstrict-prototypes -Wmissing-prototypes
  -Wnullability-completeness -fsanitize=address,undefined
)
target_link_options(test_machine PRIVATE -fsanitize=address,undefined)
add_test(NAME machine_graph_unit COMMAND test_machine)

add_executable(test_memory
  test_memory.c
  "${PROJECT_SOURCE_DIR}/arch/src/mmu_layouts.c"
  "${PROJECT_SOURCE_DIR}/core/mem/boot_memory.c"
  "${PROJECT_SOURCE_DIR}/core/mem/buddy.c"
  "${PROJECT_SOURCE_DIR}/core/mem/walker.c"
  "${PROJECT_SOURCE_DIR}/core/mem/zone.c"
  "${PROJECT_SOURCE_DIR}/foundation/src/sync.c"
  "${PROJECT_SOURCE_DIR}/foundation/src/log.c"
)
target_include_directories(test_memory PRIVATE
  "${PROJECT_SOURCE_DIR}/foundation/include"
  "${PROJECT_SOURCE_DIR}/foundation/generated"
  "${PROJECT_SOURCE_DIR}/arch/include"
  "${PROJECT_SOURCE_DIR}/machine/include"
  "${PROJECT_SOURCE_DIR}/core/include"
)
target_compile_definitions(test_memory PRIVATE MB_DEBUG=1)
target_compile_options(test_memory PRIVATE
  -std=c23 -Wall -Wextra -Werror -Wswitch-enum -Wshadow -Wundef
  -Wconversion -Wsign-conversion -Wstrict-prototypes -Wmissing-prototypes
  -Wthread-safety -Wthread-safety-negative -Wnullability-completeness
  -fsanitize=address,undefined
)
target_link_options(test_memory PRIVATE -fsanitize=address,undefined)
add_test(NAME kernel_memory_unit COMMAND test_memory)

add_executable(test_models
  test_models.c
  "${PROJECT_SOURCE_DIR}/core/mem/shootdown.c"
  "${PROJECT_SOURCE_DIR}/core/mem/zone.c"
  "${PROJECT_SOURCE_DIR}/lib/src/lease.c"
  "${PROJECT_SOURCE_DIR}/lib/src/epoch.c"
  "${PROJECT_SOURCE_DIR}/lib/src/power.c"
  "${PROJECT_SOURCE_DIR}/lib/src/accel.c"
  "${PROJECT_SOURCE_DIR}/lib/src/input.c"
  "${PROJECT_SOURCE_DIR}/lib/src/sound.c"
  "${PROJECT_SOURCE_DIR}/lib/src/kld.c"
  "${PROJECT_SOURCE_DIR}/lib/src/panthor.c"
  "${PROJECT_SOURCE_DIR}/lib/src/radeon.c"
  "${PROJECT_SOURCE_DIR}/lib/src/i915.c"
  "${PROJECT_SOURCE_DIR}/lib/src/adreno.c"
  "${PROJECT_SOURCE_DIR}/lib/src/nova.c"
  "${PROJECT_SOURCE_DIR}/lib/src/jail.c"
  "${PROJECT_SOURCE_DIR}/lib/src/security.c"
  "${PROJECT_SOURCE_DIR}/lib/src/pf.c"
  "${PROJECT_SOURCE_DIR}/lib/src/dma_safety.c"
  "${PROJECT_SOURCE_DIR}/lib/src/qcom.c"
  "${PROJECT_SOURCE_DIR}/lib/src/m10_boards.c"
  "${PROJECT_SOURCE_DIR}/lib/src/m11_dev.c"
  "${PROJECT_SOURCE_DIR}/lib/src/sched.c"
  "${PROJECT_SOURCE_DIR}/foundation/src/sync.c"
  "${PROJECT_SOURCE_DIR}/foundation/src/log.c"
)
target_link_libraries(test_models PRIVATE mb_check)
target_include_directories(test_models PRIVATE
  "${PROJECT_SOURCE_DIR}/foundation/include"
  "${PROJECT_SOURCE_DIR}/foundation/generated"
  "${PROJECT_SOURCE_DIR}/arch/include"
  "${PROJECT_SOURCE_DIR}/machine/include"
  "${PROJECT_SOURCE_DIR}/core/include"
  "${PROJECT_SOURCE_DIR}/lib/include"
  "${PROJECT_SOURCE_DIR}/check/include"
)
target_compile_definitions(test_models PRIVATE MB_DEBUG=1)
target_compile_options(test_models PRIVATE
  -std=c23 -Wall -Wextra -Werror -Wswitch-enum -Wshadow -Wundef
  -Wconversion -Wsign-conversion -Wstrict-prototypes -Wmissing-prototypes
  -Wthread-safety -Wthread-safety-negative -Wnullability-completeness
)
add_test(NAME kernel_concurrency_models COMMAND test_models)

add_executable(test_lib
  test_lib.c
  "${PROJECT_SOURCE_DIR}/lib/src/maps.c"
  "${PROJECT_SOURCE_DIR}/lib/src/archive.c"
  "${PROJECT_SOURCE_DIR}/lib/src/elf.c"
  "${PROJECT_SOURCE_DIR}/lib/src/signals.c"
  "${PROJECT_SOURCE_DIR}/lib/src/lease.c"
  "${PROJECT_SOURCE_DIR}/lib/src/epoch.c"
  "${PROJECT_SOURCE_DIR}/lib/src/geom.c"
  "${PROJECT_SOURCE_DIR}/lib/src/ufs.c"
  "${PROJECT_SOURCE_DIR}/lib/src/msdos.c"
  "${PROJECT_SOURCE_DIR}/lib/src/nvlist.c"
  "${PROJECT_SOURCE_DIR}/lib/src/zfs.c"
  "${PROJECT_SOURCE_DIR}/lib/src/zfs_zstd.c"
  "${PROJECT_SOURCE_DIR}/lib/src/zfs_write.c"
  "${PROJECT_SOURCE_DIR}/lib/src/netparse.c"
  "${PROJECT_SOURCE_DIR}/lib/src/tcp.c"
  "${PROJECT_SOURCE_DIR}/lib/src/aml.c"
  "${PROJECT_SOURCE_DIR}/lib/src/sched.c"
  "${PROJECT_SOURCE_DIR}/lib/src/power.c"
  "${PROJECT_SOURCE_DIR}/lib/src/accel.c"
  "${PROJECT_SOURCE_DIR}/lib/src/input.c"
  "${PROJECT_SOURCE_DIR}/lib/src/sound.c"
  "${PROJECT_SOURCE_DIR}/lib/src/kld.c"
  "${PROJECT_SOURCE_DIR}/lib/src/panthor.c"
  "${PROJECT_SOURCE_DIR}/lib/src/radeon.c"
  "${PROJECT_SOURCE_DIR}/lib/src/i915.c"
  "${PROJECT_SOURCE_DIR}/lib/src/adreno.c"
  "${PROJECT_SOURCE_DIR}/lib/src/nova.c"
  "${PROJECT_SOURCE_DIR}/lib/src/jail.c"
  "${PROJECT_SOURCE_DIR}/lib/src/security.c"
  "${PROJECT_SOURCE_DIR}/lib/src/pf.c"
  "${PROJECT_SOURCE_DIR}/lib/src/dma_safety.c"
  "${PROJECT_SOURCE_DIR}/lib/src/qcom.c"
  "${PROJECT_SOURCE_DIR}/lib/src/m10_boards.c"
  "${PROJECT_SOURCE_DIR}/lib/src/m11_dev.c"
  "${PROJECT_SOURCE_DIR}/foundation/src/sync.c"
)
target_include_directories(test_lib PRIVATE
  "${PROJECT_SOURCE_DIR}/foundation/include"
  "${PROJECT_SOURCE_DIR}/foundation/generated"
  "${PROJECT_SOURCE_DIR}/lib/include"
)
target_compile_options(test_lib PRIVATE
  -std=c23 -Wall -Wextra -Werror -Wswitch-enum -Wshadow -Wundef
  -Wconversion -Wsign-conversion -Wstrict-prototypes -Wmissing-prototypes
  -Wthread-safety -Wthread-safety-negative
  -Wnullability-completeness -fsanitize=address,undefined
)
target_link_options(test_lib PRIVATE -fsanitize=address,undefined)
add_test(NAME lib_core_unit COMMAND test_lib)
