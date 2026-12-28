# SPDX-License-Identifier: BSD-2-Clause
#
# Post-link verification of the ModernBSD kernel ELF image.
# Enforces:
#   1. Expected entry symbols (_start, kernel_main) exist.
#   2. No floating-point soft-float helpers (__adddf3, __mulsf3, etc.) were pulled in.
#   3. No host libc symbols (printf, malloc, free, abort, puts) exist.
#   4. No C++ / constructor sections (.init_array, .ctors) exist.
#   5. PT_DYNAMIC and DT_HASH (--hash-style=sysv) exist for FreeBSD loader.efi.

execute_process(COMMAND "${NM}" --just-symbol-name "${KERNEL}"
  OUTPUT_VARIABLE _syms RESULT_VARIABLE _nm_res)
if(NOT _nm_res EQUAL 0)
  message(FATAL_ERROR "llvm-nm failed on ${KERNEL}")
endif()

if(NOT _syms MATCHES "(^|\n)_start\n" OR NOT _syms MATCHES "(^|\n)kernel_main\n")
  message(FATAL_ERROR "Kernel ${KERNEL} is missing _start or kernel_main")
endif()

set(_forbidden_regex "(^|\n)(__(add|sub|mul|div|fix|float|extend|trunc)[sdx]f[a-z0-9_]*|printf|fprintf|sprintf|malloc|calloc|realloc|free|abort|exit|puts)\n")
string(REGEX MATCHALL "${_forbidden_regex}" _bad_syms "${_syms}")
if(_bad_syms)
  list(TRANSFORM _bad_syms STRIP)
  list(REMOVE_DUPLICATES _bad_syms)
  list(JOIN _bad_syms "\n  " _bad_str)
  message(FATAL_ERROR "Kernel ${KERNEL} contains forbidden symbols:\n  ${_bad_str}")
endif()

execute_process(COMMAND "${READELF}" -l -S -d "${KERNEL}"
  OUTPUT_VARIABLE _elfinfo RESULT_VARIABLE _re_res)
if(NOT _re_res EQUAL 0)
  message(FATAL_ERROR "llvm-readelf failed on ${KERNEL}")
endif()

if(_elfinfo MATCHES "\\.init_array|\\.ctors")
  message(FATAL_ERROR "Kernel ${KERNEL} contains forbidden constructor section (.init_array/.ctors)")
endif()
if(NOT _elfinfo MATCHES "DYNAMIC")
  message(FATAL_ERROR "Kernel ${KERNEL} lacks PT_DYNAMIC required by FreeBSD loader.efi")
endif()
if(NOT _elfinfo MATCHES "\\(HASH\\)")
  message(FATAL_ERROR "Kernel ${KERNEL} lacks DT_HASH (--hash-style=sysv) required by FreeBSD loader.efi")
endif()
