# SPDX-License-Identifier: BSD-2-Clause
#
# Post-link verification of a native ModernBSD C23 loadable kernel module (.ko).
# Enforces:
#   1. ET_DYN ELF64 with PT_DYNAMIC and DT_HASH (--hash-style=sysv) for loader.efi.
#   2. Exported mb_module_desc manifest symbol and .mb_module section exist.
#   3. Strict W^X: zero PT_LOAD segments marked both writable (W) and executable (E).
#   4. Zero soft-float helpers (__adddf3, __mulsf3, etc.) and zero host libc symbols.
#   5. Zero constructor sections (.init_array, .ctors).

execute_process(COMMAND "${NM}" --defined-only --just-symbol-name "${MODULE}"
  OUTPUT_VARIABLE _def_syms RESULT_VARIABLE _nm_res)
if(NOT _nm_res EQUAL 0)
  message(FATAL_ERROR "llvm-nm failed on ${MODULE}")
endif()

if(NOT _def_syms MATCHES "(^|\n)mb_module_desc\n")
  message(FATAL_ERROR "Module ${MODULE} is missing required mb_module_desc manifest symbol")
endif()

execute_process(COMMAND "${NM}" --just-symbol-name "${MODULE}"
  OUTPUT_VARIABLE _all_syms RESULT_VARIABLE _nm_all_res)
if(NOT _nm_all_res EQUAL 0)
  message(FATAL_ERROR "llvm-nm failed on ${MODULE}")
endif()

set(_forbidden_regex "(^|\n)(__(add|sub|mul|div|fix|float|extend|trunc)[sdx]f[a-z0-9_]*|printf|fprintf|sprintf|malloc|calloc|realloc|free|abort|exit|puts)\n")
string(REGEX MATCHALL "${_forbidden_regex}" _bad_syms "${_all_syms}")
if(_bad_syms)
  list(TRANSFORM _bad_syms STRIP)
  list(REMOVE_DUPLICATES _bad_syms)
  list(JOIN _bad_syms "\n  " _bad_str)
  message(FATAL_ERROR "Module ${MODULE} references forbidden symbols:\n  ${_bad_str}")
endif()

execute_process(COMMAND "${READELF}" -h -l -S -d "${MODULE}"
  OUTPUT_VARIABLE _elfinfo RESULT_VARIABLE _re_res)
if(NOT _re_res EQUAL 0)
  message(FATAL_ERROR "llvm-readelf failed on ${MODULE}")
endif()

if(NOT _elfinfo MATCHES "Type:[ \t]+DYN")
  message(FATAL_ERROR "Module ${MODULE} must be ELF64 ET_DYN")
endif()
if(_elfinfo MATCHES "\\.init_array|\\.ctors")
  message(FATAL_ERROR "Module ${MODULE} contains forbidden constructor section (.init_array/.ctors)")
endif()
if(NOT _elfinfo MATCHES "\\.mb_module")
  message(FATAL_ERROR "Module ${MODULE} is missing .mb_module section")
endif()
if(NOT _elfinfo MATCHES "DYNAMIC")
  message(FATAL_ERROR "Module ${MODULE} lacks PT_DYNAMIC required by loader.efi")
endif()
if(NOT _elfinfo MATCHES "\\(HASH\\)")
  message(FATAL_ERROR "Module ${MODULE} lacks DT_HASH (--hash-style=sysv) required by loader.efi")
endif()
if(_elfinfo MATCHES "LOAD[^\n]*RWE")
  message(FATAL_ERROR "Module ${MODULE} violates W^X (found RWE PT_LOAD segment)")
endif()
