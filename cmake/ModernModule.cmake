# SPDX-License-Identifier: BSD-2-Clause
#
# mb_c_module(<target> LAYER <0-7> SOURCES <file>...
#             [PUBLIC_INCLUDE <dir>...] [PRIVATE_INCLUDE <dir>...] [DEPS <target>...])
#
# Declares a kernel C23 object library and enforces architecture layer boundaries
# (docs/architecture.md):
#   0 = foundation, 1 = arch, 2 = machine, 3 = core, 4 = drivers,
#   5 = services, 6 = contract, 7 = image.
# A module may depend ONLY on modules in its own layer or below, and receives ONLY
# the PUBLIC_INCLUDE directories of those declared dependencies.
function(mb_c_module target)
  cmake_parse_arguments(PARSE_ARGV 1 arg "" "LAYER" "SOURCES;PUBLIC_INCLUDE;PRIVATE_INCLUDE;DEPS")
  if(NOT arg_LAYER MATCHES "^[0-7]$")
    message(FATAL_ERROR "${target}: LAYER must be 0..7 (docs/architecture.md)")
  endif()
  if(NOT arg_SOURCES)
    message(FATAL_ERROR "${target}: SOURCES must not be empty")
  endif()

  add_library(${target} OBJECT ${arg_SOURCES})
  set_target_properties(${target} PROPERTIES MB_LAYER "${arg_LAYER}")

  if(arg_PUBLIC_INCLUDE)
    target_include_directories(${target} PUBLIC ${arg_PUBLIC_INCLUDE})
  endif()
  if(arg_PRIVATE_INCLUDE)
    target_include_directories(${target} PRIVATE ${arg_PRIVATE_INCLUDE})
  endif()

  set(_dep_names)
  foreach(dep IN LISTS arg_DEPS)
    if(NOT TARGET ${dep})
      message(FATAL_ERROR "${target} depends on '${dep}', which is not a declared module")
    endif()
    get_target_property(_dep_layer ${dep} MB_LAYER)
    if(_dep_layer STREQUAL "_dep_layer-NOTFOUND")
      message(FATAL_ERROR "${target} depends on '${dep}', which was not declared with mb_c_module")
    endif()
    if(_dep_layer GREATER arg_LAYER)
      message(FATAL_ERROR
        "${target} (layer ${arg_LAYER}) cannot depend on ${dep} (layer ${_dep_layer}): "
        "calls must go down (docs/architecture.md)")
    endif()
    target_link_libraries(${target} PUBLIC ${dep})
    list(APPEND _dep_names "${dep}")
  endforeach()

  set(_abs_sources)
  foreach(src IN LISTS arg_SOURCES)
    if(IS_ABSOLUTE "${src}")
      list(APPEND _abs_sources "${src}")
    else()
      list(APPEND _abs_sources "${CMAKE_CURRENT_SOURCE_DIR}/${src}")
    endif()
  endforeach()
  list(JOIN _abs_sources " " _src_line)
  list(JOIN _dep_names " " _dep_line)
  set_property(GLOBAL APPEND_STRING PROPERTY MB_MODULES
    "${target}\t${arg_LAYER}\t${_dep_line}\t${_src_line}\n")
endfunction()

function(mb_write_modules)
  get_property(_mods GLOBAL PROPERTY MB_MODULES)
  file(WRITE "${PROJECT_BINARY_DIR}/modules.tsv" "${_mods}")
endfunction()
