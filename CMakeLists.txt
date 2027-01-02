# SPDX-FileCopyrightText: 2026 The P4 Language Consortium
#
# SPDX-License-Identifier: Apache-2.0

cmake_minimum_required(VERSION 3.16)

if(POLICY CMP0167)
  cmake_policy(SET CMP0167 NEW)
endif()
if(POLICY CMP0116)
  cmake_policy(SET CMP0116 NEW)
endif()

file(STRINGS "${CMAKE_CURRENT_SOURCE_DIR}/VERSION" PI_VERSION LIMIT_COUNT 1)
string(STRIP "${PI_VERSION}" PI_VERSION)

project(PI VERSION ${PI_VERSION} LANGUAGES C CXX)

include(GNUInstallDirs)
include(CMakePackageConfigHelpers)

if(CMAKE_SOURCE_DIR STREQUAL PROJECT_SOURCE_DIR)
  set(PI_IS_TOP_LEVEL ON)
else()
  set(PI_IS_TOP_LEVEL OFF)
endif()

# Respect parent BUILD_SHARED_LIBS when embedded; default to ON when standalone.
if(PI_IS_TOP_LEVEL AND NOT DEFINED BUILD_SHARED_LIBS)
  option(BUILD_SHARED_LIBS "Build shared libraries" ON)
endif()

set(CMAKE_C_STANDARD 99)
set(CMAKE_C_STANDARD_REQUIRED ON)
set(CMAKE_C_EXTENSIONS ON)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

set(CMAKE_POSITION_INDEPENDENT_CODE ON)

set(_pi_default_tests ${PI_IS_TOP_LEVEL})
if(DEFINED BUILD_TESTING AND NOT BUILD_TESTING)
  set(_pi_default_tests OFF)
endif()

option(PI_WITH_FE_CPP "Build C++ frontend" ON)
option(PI_WITH_PROTO "Build P4Runtime protobuf/gRPC frontend and server" ON)
option(PI_WITH_BMV2 "Build BMv2 Thrift target" OFF)
option(PI_WITH_SYSREPO "Enable sysrepo gNMI service implementation" OFF)
option(PI_ENABLE_WERROR "Make all compiler warnings fatal" OFF)
option(PI_ENABLE_TESTS "Build and register unit tests" ${_pi_default_tests})
option(PI_ENABLE_EXAMPLES "Build example programs" ${PI_IS_TOP_LEVEL})
option(PI_ENABLE_FORMAT_TARGETS "Define clang-format helper targets" ${PI_IS_TOP_LEVEL})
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

function(pi_configure_library target)
  set_target_properties(${target} PROPERTIES
    VERSION 0.0.0
    SOVERSION 0
  )
  add_library(PI::${target} ALIAS ${target})
endfunction()

function(pi_export_private_static target)
  if(NOT BUILD_SHARED_LIBS)
    install(TARGETS ${target}
      EXPORT PITargets
      ARCHIVE DESTINATION "${CMAKE_INSTALL_LIBDIR}"
    )
  endif()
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

if(PI_ENABLE_FORMAT_TARGETS)
  include(cmake/ClangFormat.cmake)
endif()

set(PI_INSTALL_CMAKEDIR "${CMAKE_INSTALL_LIBDIR}/cmake/PI")

configure_package_config_file(
  "${CMAKE_CURRENT_SOURCE_DIR}/cmake/PIConfig.cmake.in"
  "${CMAKE_CURRENT_BINARY_DIR}/PIConfig.cmake"
  INSTALL_DESTINATION "${PI_INSTALL_CMAKEDIR}"
)
write_basic_package_version_file(
  "${CMAKE_CURRENT_BINARY_DIR}/PIConfigVersion.cmake"
  VERSION "${PROJECT_VERSION}"
  COMPATIBILITY SameMajorVersion
)
install(EXPORT PITargets
  FILE PITargets.cmake
  NAMESPACE PI::
  DESTINATION "${PI_INSTALL_CMAKEDIR}"
)
install(FILES
  "${CMAKE_CURRENT_BINARY_DIR}/PIConfig.cmake"
  "${CMAKE_CURRENT_BINARY_DIR}/PIConfigVersion.cmake"
  DESTINATION "${PI_INSTALL_CMAKEDIR}"
)

if(PI_IS_TOP_LEVEL)
  message(STATUS "")
  message(STATUS "PI ${PROJECT_VERSION} configuration summary:")
  message(STATUS "  Shared libraries (BUILD_SHARED_LIBS) : ${BUILD_SHARED_LIBS}")
  message(STATUS "  C++ frontend (PI_WITH_FE_CPP) ...... : ${PI_WITH_FE_CPP}")
  message(STATUS "  P4Runtime proto (PI_WITH_PROTO) .... : ${PI_WITH_PROTO}")
  message(STATUS "  BMv2 target (PI_WITH_BMV2) ......... : ${PI_WITH_BMV2}")
  message(STATUS "  Sysrepo gNMI (PI_WITH_SYSREPO) ..... : ${PI_WITH_SYSREPO}")
  message(STATUS "  Warnings as errors (PI_ENABLE_WERROR): ${PI_ENABLE_WERROR}")
  message(STATUS "  Unit tests (PI_ENABLE_TESTS) ....... : ${PI_ENABLE_TESTS}")
  message(STATUS "  Examples (PI_ENABLE_EXAMPLES) ...... : ${PI_ENABLE_EXAMPLES}")
  message(STATUS "")
endif()
