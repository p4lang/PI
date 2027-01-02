# SPDX-FileCopyrightText: 2026 The P4 Language Consortium
#
# SPDX-License-Identifier: Apache-2.0

add_library(pifecpp src/tables.cpp)
pi_configure_library(pifecpp)
target_include_directories(pifecpp PUBLIC
  $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}>
  $<INSTALL_INTERFACE:${CMAKE_INSTALL_INCLUDEDIR}>
)
target_link_libraries(pifecpp
  PUBLIC pi pi_headers
  PRIVATE Threads::Threads
)
pi_enable_warnings(pifecpp)

install(TARGETS pifecpp
  EXPORT PITargets
  LIBRARY DESTINATION "${CMAKE_INSTALL_LIBDIR}"
  ARCHIVE DESTINATION "${CMAKE_INSTALL_LIBDIR}"
)
install(FILES PI/frontends/cpp/tables.h
  DESTINATION "${CMAKE_INSTALL_INCLUDEDIR}/PI/frontends/cpp"
)

if(PI_ENABLE_EXAMPLES)
  set(_fe_defines_p4 "${CMAKE_CURRENT_BINARY_DIR}/example/pi_fe_defines_p4.h")
  file(MAKE_DIRECTORY "${CMAKE_CURRENT_BINARY_DIR}/example")
  add_custom_command(
    OUTPUT "${_fe_defines_p4}"
    COMMAND $<TARGET_FILE:pi_gen_fe_defines>
      -c "${PROJECT_SOURCE_DIR}/examples/testdata/simple_router.json"
      -d "${CMAKE_CURRENT_BINARY_DIR}/example"
      -n p4
    DEPENDS pi_gen_fe_defines "${PROJECT_SOURCE_DIR}/examples/testdata/simple_router.json"
    COMMENT "Generating pi_fe_defines_p4.h"
    VERBATIM
  )

  add_executable(fe_cpp_example example/example.cpp "${_fe_defines_p4}")
  set_target_properties(fe_cpp_example PROPERTIES
    OUTPUT_NAME example
    RUNTIME_OUTPUT_DIRECTORY "${CMAKE_CURRENT_BINARY_DIR}/example"
  )
  target_include_directories(fe_cpp_example PRIVATE "${CMAKE_CURRENT_BINARY_DIR}/example")
  target_compile_definitions(fe_cpp_example PRIVATE
    TESTDATADIR="${PROJECT_SOURCE_DIR}/examples/testdata"
  )
  target_link_libraries(fe_cpp_example PRIVATE pifecpp pi pip4info pitoolkit)
  if(PI_WITH_BMV2)
    find_library(THRIFT_LIBRARY thrift REQUIRED)
    find_library(RUNTIMESTUBS_LIBRARY runtimestubs REQUIRED)
    find_library(SIMPLESWITCH_THRIFT_LIBRARY simpleswitch_thrift REQUIRED)
    target_link_libraries(fe_cpp_example PRIVATE
      pi_bmv2
      "${THRIFT_LIBRARY}"
      "${RUNTIMESTUBS_LIBRARY}"
      "${SIMPLESWITCH_THRIFT_LIBRARY}"
    )
  else()
    target_link_libraries(fe_cpp_example PRIVATE pi_dummy)
  endif()
  pi_enable_warnings(fe_cpp_example)
endif()
