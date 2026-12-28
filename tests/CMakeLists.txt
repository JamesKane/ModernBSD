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
target_compile_definitions(test_build_checks PRIVATE MB_REPO_ROOT="${PROJECT_SOURCE_DIR}")
target_compile_options(test_build_checks PRIVATE
  -std=c23 -Wall -Wextra -Werror -Wswitch-enum -Wshadow -Wundef
  -Wstrict-prototypes -Wmissing-prototypes
)
add_test(NAME negative_build_checks COMMAND test_build_checks)
