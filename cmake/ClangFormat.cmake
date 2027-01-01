# SPDX-FileCopyrightText: 2026 The P4 Language Consortium
#
# SPDX-License-Identifier: Apache-2.0

find_program(CLANG_FORMAT_EXECUTABLE NAMES clang-format-18 clang-format)

if(CLANG_FORMAT_EXECUTABLE)
  if(NOT TARGET check-format)
    add_custom_target(check-format
      COMMAND sh -c "git ls-files -z '*.c' '*.h' '*.cc' '*.cpp' '*.hpp' ':!third_party/**' ':!**/third_party/**' | xargs -0 '${CLANG_FORMAT_EXECUTABLE}' --dry-run --Werror"
      WORKING_DIRECTORY "${PROJECT_SOURCE_DIR}"
      COMMENT "Checking C/C++ formatting with ${CLANG_FORMAT_EXECUTABLE}"
      VERBATIM
    )
  endif()

  if(NOT TARGET format)
    add_custom_target(format
      COMMAND sh -c "git ls-files -z '*.c' '*.h' '*.cc' '*.cpp' '*.hpp' ':!third_party/**' ':!**/third_party/**' | xargs -0 '${CLANG_FORMAT_EXECUTABLE}' -i"
      WORKING_DIRECTORY "${PROJECT_SOURCE_DIR}"
      COMMENT "Reformatting C/C++ sources with ${CLANG_FORMAT_EXECUTABLE}"
      VERBATIM
    )
  endif()
endif()
