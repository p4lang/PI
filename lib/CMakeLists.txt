# SPDX-FileCopyrightText: 2026 The P4 Language Consortium
#
# SPDX-License-Identifier: Apache-2.0

add_library(pitoolkit STATIC
  _assert.c
  vector.c
  read_file.c
)
target_include_directories(pitoolkit PUBLIC $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}>)
target_link_libraries(pitoolkit PRIVATE pi_headers)
pi_enable_warnings(pitoolkit)
pi_export_private_static(pitoolkit)
