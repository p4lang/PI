# SPDX-FileCopyrightText: 2026 The P4 Language Consortium
#
# SPDX-License-Identifier: Apache-2.0

add_executable(example_1 example_1.c)
target_compile_definitions(example_1 PRIVATE TESTDATADIR="${CMAKE_CURRENT_SOURCE_DIR}/testdata")
target_link_libraries(example_1 PRIVATE pi pifegeneric pip4info pi_dummy pitoolkit)
pi_enable_warnings(example_1)

set(_fe_defines_router "${CMAKE_CURRENT_BINARY_DIR}/pi_fe_defines_router.h")
add_custom_command(
  OUTPUT "${_fe_defines_router}"
  COMMAND $<TARGET_FILE:pi_gen_fe_defines>
    -c "${CMAKE_CURRENT_SOURCE_DIR}/testdata/simple_router.json"
    -d "${CMAKE_CURRENT_BINARY_DIR}"
    -n router
  DEPENDS pi_gen_fe_defines "${CMAKE_CURRENT_SOURCE_DIR}/testdata/simple_router.json"
  COMMENT "Generating pi_fe_defines_router.h"
  VERBATIM
)

add_executable(example_2 example_2.c "${_fe_defines_router}")
target_include_directories(example_2 PRIVATE "${CMAKE_CURRENT_BINARY_DIR}")
target_compile_definitions(example_2 PRIVATE TESTDATADIR="${CMAKE_CURRENT_SOURCE_DIR}/testdata")
target_link_libraries(example_2 PRIVATE pi pifegeneric pip4info pi_dummy pitoolkit)
pi_enable_warnings(example_2)
