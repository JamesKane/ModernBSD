# SPDX-License-Identifier: BSD-2-Clause

add_executable(test_foundation test_foundation.c)
target_include_directories(test_foundation PRIVATE "${PROJECT_SOURCE_DIR}/foundation/include")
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
target_link_options(test_foundation PRIVATE -fsanitize=address,undefined)
add_test(NAME foundation_unit COMMAND test_foundation)
