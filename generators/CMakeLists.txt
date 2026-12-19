# SPDX-FileCopyrightText: 2026 The P4 Language Consortium
#
# SPDX-License-Identifier: Apache-2.0

add_executable(pi_gen_fe_defines fe_defines.c)
target_link_libraries(pi_gen_fe_defines PRIVATE pip4info piutils pitoolkit)
pi_enable_warnings(pi_gen_fe_defines)

install(TARGETS pi_gen_fe_defines
  RUNTIME DESTINATION "${CMAKE_INSTALL_BINDIR}"
)
