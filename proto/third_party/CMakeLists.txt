# SPDX-FileCopyrightText: 2026 The P4 Language Consortium
#
# SPDX-License-Identifier: Apache-2.0

add_library(pifmt STATIC
  fmt/format.cc
  fmt/ostream.cc
  fmt/posix.cc
  fmt/printf.cc
  fmt/_assert.cc
)
target_include_directories(pifmt SYSTEM PUBLIC $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}>)
pi_export_private_static(pifmt)
