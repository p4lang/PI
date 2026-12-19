# SPDX-FileCopyrightText: 2026 The P4 Language Consortium
#
# SPDX-License-Identifier: Apache-2.0

set(PI_PROTO_TEST_DEFS
  TESTDATADIR="${PROJECT_SOURCE_DIR}/tests/testdata"
)
if(PI_WITH_SYSREPO)
  list(APPEND PI_PROTO_TEST_DEFS WITH_SYSREPO)
endif()

function(pi_configure_proto_test_target target)
  target_include_directories(${target} PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}")
  target_compile_definitions(${target} PRIVATE ${PI_PROTO_TEST_DEFS})
  pi_enable_warnings(${target})
  target_compile_options(${target} PRIVATE
    -Wno-error=deprecated-declarations
    -Wno-error=unused-function
  )
endfunction()

# Shared test helpers compiled once and reused across targets
add_library(proto_fe_test_common OBJECT
  mock_switch.cpp
  matchers.cpp
  test_proto_fe_base.cpp
)
target_link_libraries(proto_fe_test_common PRIVATE
  piconvertproto
  pifeproto
  pifecpp
  piall
  pip4info
  piprotobuf
  pifmt
  pi_gmock
  pi_gtest
)
pi_configure_proto_test_target(proto_fe_test_common)

add_library(proto_server_test_common OBJECT server/utils.cpp)
target_link_libraries(proto_server_test_common PRIVATE
  pigrpcserver
  piconvertproto
  pifeproto
  pifecpp
  piall
  pip4info
  piprotogrpc
  piprotobuf
  pifmt
  pi_gmock
  pi_gtest
)
pi_configure_proto_test_target(proto_server_test_common)

# p4info conversion test
add_executable(test_p4info_convert main.cpp test_p4info_convert.cpp)
target_link_libraries(test_p4info_convert PRIVATE
  piconvertproto
  piprotobuf
  pip4info
  pi_gmock
  pi_gtest
)
pi_configure_proto_test_target(test_p4info_convert)
add_test(NAME test_p4info_convert COMMAND test_p4info_convert)

# Proto frontend unit tests
set(PI_PROTO_FE_TESTS
  test_proto_fe
  test_proto_fe_action_prof
  test_proto_fe_counters
  test_proto_fe_indirect_table
  test_proto_fe_match_table
  test_proto_fe_meters
  test_proto_fe_pre
  test_proto_fe_registers
  test_proto_fe_bytestrings
  test_proto_fe_digest
  test_proto_fe_packet_io
  test_proto_fe_set_pipeline_config
  test_proto_fe_access_arbitration
  test_proto_fe_watch_port_enforcer
  test_task_queue
)

foreach(_t IN LISTS PI_PROTO_FE_TESTS)
  add_executable(${_t}
    main.cpp
    "${_t}.cpp"
    $<TARGET_OBJECTS:proto_fe_test_common>
  )
  target_link_libraries(${_t} PRIVATE
    piconvertproto
    pifeproto
    pifecpp
    piall
    pip4info
    piprotobuf
    pifmt
    pi_gmock
    pi_gtest
  )
  pi_configure_proto_test_target(${_t})
  add_test(NAME ${_t} COMMAND ${_t})
endforeach()

# gRPC server tests
set(PI_PROTO_SERVER_TESTS
  "test_server_no_pipeline_config:server/test_no_pipeline_config.cpp:ON"
  "test_server_gnmi:server/test_gnmi.cpp:ON"
  "test_server_arbitration:server/test_arbitration.cpp:ON"
  "test_pi_server:server/test_pi_server.cpp:ON"
  "test_server_config:server/test_server_config.cpp:OFF"
)

foreach(_spec IN LISTS PI_PROTO_SERVER_TESTS)
  string(REPLACE ":" ";" _parts "${_spec}")
  list(GET _parts 0 _t)
  list(GET _parts 1 _src)
  list(GET _parts 2 _register)

  add_executable(${_t}
    main.cpp
    "${_src}"
    $<TARGET_OBJECTS:proto_fe_test_common>
    $<TARGET_OBJECTS:proto_server_test_common>
  )
  target_link_libraries(${_t} PRIVATE
    pigrpcserver
    piconvertproto
    pifeproto
    pifecpp
    piall
    pip4info
    piprotogrpc
    piprotobuf
    pifmt
    pi_gmock
    pi_gtest
  )
  pi_configure_proto_test_target(${_t})
  if(_register)
    add_test(NAME ${_t} COMMAND ${_t})
  endif()
endforeach()
