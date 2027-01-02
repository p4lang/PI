# SPDX-FileCopyrightText: 2026 The P4 Language Consortium
#
# SPDX-License-Identifier: Apache-2.0

add_library(picjson STATIC cJSON/src/cJSON.c)
target_include_directories(picjson SYSTEM PUBLIC $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/cJSON/include>)
target_include_directories(picjson PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}/cJSON/include/cJSON")
target_link_libraries(picjson PUBLIC m)
pi_export_private_static(picjson)

add_library(pi_uthash INTERFACE)
target_include_directories(pi_uthash SYSTEM INTERFACE $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/uthash/src>)

if(PI_ENABLE_TESTS)
  add_library(pi_unity STATIC
    unity/src/unity.c
    unity/src/unity_fixture.c
  )
  target_include_directories(pi_unity SYSTEM PUBLIC "${CMAKE_CURRENT_SOURCE_DIR}/unity/include")
  target_include_directories(pi_unity PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}/unity/include/unity")
endif()

if(PI_ENABLE_TESTS AND PI_WITH_PROTO)
  set(_gtest_src "${CMAKE_CURRENT_SOURCE_DIR}/googletest/googletest/src/gtest-all.cc")
  if(NOT EXISTS "${_gtest_src}")
    message(FATAL_ERROR "Missing ${_gtest_src}; did you run 'git submodule update --init'?")
  endif()

  add_library(pi_gtest STATIC "${_gtest_src}")
  target_include_directories(pi_gtest SYSTEM PUBLIC "${CMAKE_CURRENT_SOURCE_DIR}/googletest/googletest/include")
  target_include_directories(pi_gtest PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}/googletest/googletest")
  target_link_libraries(pi_gtest PUBLIC Threads::Threads)

  add_library(pi_gmock STATIC "${CMAKE_CURRENT_SOURCE_DIR}/googletest/googlemock/src/gmock-all.cc")
  target_include_directories(pi_gmock SYSTEM PUBLIC "${CMAKE_CURRENT_SOURCE_DIR}/googletest/googlemock/include")
  target_include_directories(pi_gmock PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}/googletest/googlemock")
  target_link_libraries(pi_gmock PUBLIC pi_gtest)
endif()
