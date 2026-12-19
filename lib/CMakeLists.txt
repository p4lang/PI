# SPDX-FileCopyrightText: 2026 The P4 Language Consortium
#
# SPDX-License-Identifier: Apache-2.0

add_library(pitoolkit STATIC
  _assert.c
  vector.c
  read_file.c
)
target_include_directories(pitoolkit
  PUBLIC "${CMAKE_CURRENT_SOURCE_DIR}"
  PRIVATE "${PROJECT_SOURCE_DIR}/include"
)
target_compile_definitions(pitoolkit PRIVATE PI_LOG_ON)
pi_enable_warnings(pitoolkit)
