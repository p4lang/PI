# SPDX-FileCopyrightText: 2026 The P4 Language Consortium
#
# SPDX-License-Identifier: Apache-2.0

add_subdirectory(dummy)

if(PI_WITH_BMV2)
  add_subdirectory(bmv2)
endif()
