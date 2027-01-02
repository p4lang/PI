# SPDX-FileCopyrightText: 2026 The P4 Language Consortium
#
# SPDX-License-Identifier: Apache-2.0

function(pi_add_c_test name src_file define_name)
  add_executable(${name} main.c utils.c "${src_file}")
  target_include_directories(${name} PRIVATE "${PROJECT_SOURCE_DIR}/src")
  target_compile_definitions(${name} PRIVATE
    PI_LOG_ON
    TESTDATADIR="${CMAKE_CURRENT_SOURCE_DIR}/testdata"
    ${define_name}
  )
  target_link_libraries(${name} PRIVATE
    pi
    pifegeneric
    pi_dummy
    pip4info
    pi_unity
    picjson
    pitoolkit
    $<BUILD_INTERFACE:pi_uthash>
  )
  pi_enable_warnings(${name})
  add_test(NAME ${name} COMMAND ${name})
endfunction()

pi_add_c_test(test_bmv2_json_reader test_bmv2_json_reader.c TEST_BMV2_JSON_READER)
pi_add_c_test(test_read_file test_read_file.c TEST_READ_FILE)
pi_add_c_test(test_getnetv test_getnetv.c TEST_GETNETV)
pi_add_c_test(test_p4info test_p4info.c TEST_P4INFO)
pi_add_c_test(test_frontends_generic frontends/generic/test.c TEST_FRONTENDS_GENERIC)

add_executable(pi_test_all
  main.c
  utils.c
  test_bmv2_json_reader.c
  test_read_file.c
  test_getnetv.c
  test_p4info.c
  frontends/generic/test.c
)
target_include_directories(pi_test_all PRIVATE "${PROJECT_SOURCE_DIR}/src")
target_compile_definitions(pi_test_all PRIVATE
  PI_LOG_ON
  TESTDATADIR="${CMAKE_CURRENT_SOURCE_DIR}/testdata"
  TEST_BMV2_JSON_READER
  TEST_READ_FILE
  TEST_GETNETV
  TEST_P4INFO
  TEST_FRONTENDS_GENERIC
)
target_link_libraries(pi_test_all PRIVATE
  pi
  pifegeneric
  pi_dummy
  pip4info
  pi_unity
  picjson
  pitoolkit
  $<BUILD_INTERFACE:pi_uthash>
)
pi_enable_warnings(pi_test_all)
