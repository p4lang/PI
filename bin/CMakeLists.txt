# SPDX-FileCopyrightText: 2026 The P4 Language Consortium
#
# SPDX-License-Identifier: Apache-2.0

add_executable(pi_gen_native_json gen_pi_json.c)
target_link_libraries(pi_gen_native_json PRIVATE pip4info)
target_compile_definitions(pi_gen_native_json PRIVATE PI_LOG_ON)
pi_enable_warnings(pi_gen_native_json)

install(TARGETS pi_gen_native_json
  RUNTIME DESTINATION "${CMAKE_INSTALL_BINDIR}"
)
