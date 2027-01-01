# SPDX-FileCopyrightText: 2026 The P4 Language Consortium
#
# SPDX-License-Identifier: Apache-2.0

add_library(pi_dummy
  pi_imp.c
  pi_tables_imp.c
  pi_act_prof_imp.c
  pi_counter_imp.c
  pi_meter_imp.c
  pi_register_imp.c
  pi_learn_imp.c
  pi_mc_imp.c
  pi_clone_imp.c
  func_counter.c
)
target_link_libraries(pi_dummy
  PUBLIC pi_headers
  PRIVATE pitoolkit $<BUILD_INTERFACE:pi_uthash>
)
pi_enable_warnings(pi_dummy)

pi_configure_library(pi_dummy)

install(TARGETS pi_dummy
  EXPORT PITargets
  LIBRARY DESTINATION "${CMAKE_INSTALL_LIBDIR}"
  ARCHIVE DESTINATION "${CMAKE_INSTALL_LIBDIR}"
)
