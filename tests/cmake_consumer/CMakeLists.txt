# SPDX-FileCopyrightText: 2026 The P4 Language Consortium
#
# SPDX-License-Identifier: Apache-2.0

cmake_minimum_required(VERSION 3.16)
project(pi_consumer_test LANGUAGES C CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

set(PI_CONSUME_MODE "find_package" CACHE STRING "find_package, add_subdirectory, or fetchcontent")
set(PI_SOURCE_DIR "" CACHE PATH "Path to PI source tree for add_subdirectory/fetchcontent")

# Verify parent format target does not collide with PI when embedded.
add_custom_target(format COMMAND ${CMAKE_COMMAND} -E echo "parent format")

if(PI_CONSUME_MODE STREQUAL "find_package")
  find_package(PI CONFIG REQUIRED)
elseif(PI_CONSUME_MODE STREQUAL "add_subdirectory")
  add_subdirectory("${PI_SOURCE_DIR}" "${CMAKE_CURRENT_BINARY_DIR}/pi_build" EXCLUDE_FROM_ALL)
elseif(PI_CONSUME_MODE STREQUAL "fetchcontent")
  include(FetchContent)
  FetchContent_Declare(PI SOURCE_DIR "${PI_SOURCE_DIR}")
  FetchContent_MakeAvailable(PI)
else()
  message(FATAL_ERROR "Unknown PI_CONSUME_MODE: ${PI_CONSUME_MODE}")
endif()

add_executable(pi_consumer main.cpp)
target_link_libraries(pi_consumer PRIVATE PI::pip4info)
if(TARGET PI::piconvertproto)
  target_link_libraries(pi_consumer PRIVATE PI::piconvertproto)
  target_compile_definitions(pi_consumer PRIVATE PI_TEST_WITH_PROTO=1)
endif()
