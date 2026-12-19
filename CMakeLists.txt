# SPDX-FileCopyrightText: 2026 The P4 Language Consortium
#
# SPDX-License-Identifier: Apache-2.0

cmake_minimum_required(VERSION 3.16)

if(POLICY CMP0167)
  cmake_policy(SET CMP0167 NEW)
endif()

file(STRINGS "${CMAKE_CURRENT_SOURCE_DIR}/VERSION" PI_VERSION LIMIT_COUNT 1)
string(STRIP "${PI_VERSION}" PI_VERSION)

project(PI VERSION ${PI_VERSION} LANGUAGES C CXX)

include(GNUInstallDirs)

set(CMAKE_C_STANDARD 99)
set(CMAKE_C_STANDARD_REQUIRED ON)
set(CMAKE_C_EXTENSIONS ON)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

set(CMAKE_POSITION_INDEPENDENT_CODE ON)

# Match autotools (-g -O2): keep assert() enabled in RelWithDebInfo builds.
foreach(_lang C CXX)
  string(REPLACE "-DNDEBUG" "" CMAKE_${_lang}_FLAGS_RELWITHDEBINFO "${CMAKE_${_lang}_FLAGS_RELWITHDEBINFO}")
endforeach()

option(BUILD_SHARED_LIBS "Build shared libraries" ON)
option(PI_WITH_FE_CPP "Build C++ frontend" ON)
option(PI_WITH_PROTO "Build P4Runtime protobuf/gRPC frontend and server" ON)
option(PI_WITH_BMV2 "Build BMv2 Thrift target" OFF)
option(PI_WITH_SYSREPO "Enable sysrepo gNMI service implementation" OFF)
option(PI_ENABLE_WERROR "Make all compiler warnings fatal" OFF)
option(PI_ENABLE_TESTS "Build and register unit tests" ON)
option(PI_ENABLE_EXAMPLES "Build example programs" ON)
set(PI_PYTHON_INSTALL_DIR "" CACHE PATH "Install directory for generated Python protobuf/gRPC modules")

if(PI_WITH_PROTO AND NOT PI_WITH_FE_CPP)
  message(STATUS "C++ frontend is required for PI_WITH_PROTO; enabling PI_WITH_FE_CPP")
  set(PI_WITH_FE_CPP ON CACHE BOOL "Build C++ frontend" FORCE)
endif()

find_package(Threads REQUIRED)

function(pi_enable_warnings target)
  target_compile_options(${target} PRIVATE
    -Wall -Wextra
    $<$<BOOL:${PI_ENABLE_WERROR}>:-Werror>
    $<$<AND:$<COMPILE_LANGUAGE:C>,$<C_COMPILER_ID:Clang>>:-Wno-tautological-constant-out-of-range-compare>
    $<$<AND:$<COMPILE_LANGUAGE:C>,$<C_COMPILER_ID:Clang>>:-Wno-typedef-redefinition>
  )
endfunction()

if(PI_ENABLE_TESTS)
  enable_testing()
endif()

add_subdirectory(third_party)
add_subdirectory(include)
add_subdirectory(lib)
add_subdirectory(src)
add_subdirectory(targets)
add_subdirectory(generators)
add_subdirectory(bin)

if(PI_ENABLE_EXAMPLES)
  add_subdirectory(examples)
endif()

if(PI_ENABLE_TESTS)
  add_subdirectory(tests)
endif()

if(PI_WITH_FE_CPP)
  add_subdirectory(frontends_extra/cpp)
endif()

if(PI_WITH_PROTO)
  add_subdirectory(proto)
endif()

include(cmake/ClangFormat.cmake)

message(STATUS "")
message(STATUS "PI ${PROJECT_VERSION} configuration summary:")
message(STATUS "  C++ frontend (PI_WITH_FE_CPP) ...... : ${PI_WITH_FE_CPP}")
message(STATUS "  P4Runtime proto (PI_WITH_PROTO) .... : ${PI_WITH_PROTO}")
message(STATUS "  BMv2 target (PI_WITH_BMV2) ......... : ${PI_WITH_BMV2}")
message(STATUS "  Sysrepo gNMI (PI_WITH_SYSREPO) ..... : ${PI_WITH_SYSREPO}")
message(STATUS "  Warnings as errors (PI_ENABLE_WERROR): ${PI_ENABLE_WERROR}")
message(STATUS "  Unit tests (PI_ENABLE_TESTS) ....... : ${PI_ENABLE_TESTS}")
message(STATUS "  Examples (PI_ENABLE_EXAMPLES) ...... : ${PI_ENABLE_EXAMPLES}")
message(STATUS "")
