# SPDX-FileCopyrightText: 2026 The P4 Language Consortium
#
# SPDX-License-Identifier: Apache-2.0

if(NOT EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/p4/v1/p4runtime.proto")
  message(FATAL_ERROR "Cannot find p4/v1/p4runtime.proto; did you run 'git submodule update --init'?")
endif()

find_package(PkgConfig REQUIRED)
pkg_check_modules(PROTOBUF REQUIRED IMPORTED_TARGET "protobuf>=3.12.0")
pkg_check_modules(GRPC REQUIRED IMPORTED_TARGET "grpc++>=1.3.0" "grpc>=3.0.0")

find_package(Boost 1.54.0 REQUIRED)
find_library(BOOST_SYSTEM_LIBRARY boost_system)

find_program(PROTOC_EXECUTABLE protoc REQUIRED)
find_program(GRPC_CPP_PLUGIN grpc_cpp_plugin REQUIRED)
find_program(GRPC_PYTHON_PLUGIN grpc_python_plugin)

execute_process(
  COMMAND "${PROTOC_EXECUTABLE}" --version
  OUTPUT_VARIABLE _protoc_ver_out
  OUTPUT_STRIP_TRAILING_WHITESPACE
)
string(REGEX MATCH "[0-9]+\\.[0-9]+(\\.[0-9]+)?" PROTOC_VERSION "${_protoc_ver_out}")
set(PI_PROTOFLAGS "")
if(PROTOC_VERSION VERSION_LESS "3.12")
  message(FATAL_ERROR "Unsupported protoc version ${PROTOC_VERSION}; need >= 3.12")
elseif(PROTOC_VERSION VERSION_LESS "3.15")
  list(APPEND PI_PROTOFLAGS "--experimental_allow_proto3_optional")
endif()

set(PI_PROTO_CPP_OUT "${CMAKE_CURRENT_BINARY_DIR}/cpp_out")
set(PI_PROTO_GRPC_OUT "${CMAKE_CURRENT_BINARY_DIR}/grpc_out")
set(PI_PROTO_PY_OUT "${CMAKE_CURRENT_BINARY_DIR}/py_out")
set(PI_PROTO_DEP_OUT "${CMAKE_CURRENT_BINARY_DIR}/dep_out")
file(MAKE_DIRECTORY "${PI_PROTO_CPP_OUT}" "${PI_PROTO_GRPC_OUT}" "${PI_PROTO_DEP_OUT}")

set(PI_PROTO_REL_FILES
  p4/v1/p4data.proto
  p4/v1/p4runtime.proto
  p4/config/v1/p4info.proto
  p4/config/v1/p4types.proto
  google/rpc/status.proto
  google/rpc/code.proto
  p4/tmp/p4config.proto
  gnmi/gnmi.proto
  p4/server/v1/config.proto
)

set(PI_PROTO_CPP_SRCS "")
set(PI_PROTO_CPP_HDRS "")
set(PI_PROTO_GRPC_SRCS "")
set(PI_PROTO_GRPC_HDRS "")
set(PI_PROTO_PY_FILES "")

foreach(_rel IN LISTS PI_PROTO_REL_FILES)
  get_filename_component(_dir "${_rel}" DIRECTORY)
  get_filename_component(_stem "${_rel}" NAME_WE)
  set(_src "${CMAKE_CURRENT_SOURCE_DIR}/${_rel}")
  file(MAKE_DIRECTORY "${PI_PROTO_DEP_OUT}/${_dir}")

  set(_pb_cc "${PI_PROTO_CPP_OUT}/${_dir}/${_stem}.pb.cc")
  set(_pb_h "${PI_PROTO_CPP_OUT}/${_dir}/${_stem}.pb.h")
  set(_grpc_cc "${PI_PROTO_GRPC_OUT}/${_dir}/${_stem}.grpc.pb.cc")
  set(_grpc_h "${PI_PROTO_GRPC_OUT}/${_dir}/${_stem}.grpc.pb.h")
  set(_cpp_dep "${PI_PROTO_DEP_OUT}/${_dir}/${_stem}.cpp.d")

  add_custom_command(
    OUTPUT "${_grpc_cc}" "${_grpc_h}" "${_pb_cc}" "${_pb_h}"
    COMMAND "${PROTOC_EXECUTABLE}"
      "${_src}"
      ${PI_PROTOFLAGS}
      -I "${CMAKE_CURRENT_SOURCE_DIR}"
      -I "${CMAKE_CURRENT_BINARY_DIR}"
      --dependency_out "${_cpp_dep}"
      --cpp_out "${PI_PROTO_CPP_OUT}"
      --grpc_out "${PI_PROTO_GRPC_OUT}"
      "--plugin=protoc-gen-grpc=${GRPC_CPP_PLUGIN}"
    DEPENDS "${_src}"
    DEPFILE "${_cpp_dep}"
    COMMENT "Generating C++ protobuf/gRPC sources for ${_rel}"
    VERBATIM
  )

  list(APPEND PI_PROTO_CPP_SRCS "${_pb_cc}")
  list(APPEND PI_PROTO_CPP_HDRS "${_pb_h}")
  list(APPEND PI_PROTO_GRPC_SRCS "${_grpc_cc}")
  list(APPEND PI_PROTO_GRPC_HDRS "${_grpc_h}")

  install(FILES "${_pb_h}" "${_grpc_h}"
    DESTINATION "${CMAKE_INSTALL_INCLUDEDIR}/${_dir}"
  )

  if(GRPC_PYTHON_PLUGIN)
    file(MAKE_DIRECTORY "${PI_PROTO_PY_OUT}")
    set(_py_pb "${PI_PROTO_PY_OUT}/${_dir}/${_stem}_pb2.py")
    set(_py_grpc "${PI_PROTO_PY_OUT}/${_dir}/${_stem}_pb2_grpc.py")
    set(_py_dep "${PI_PROTO_DEP_OUT}/${_dir}/${_stem}.py.d")
    add_custom_command(
      OUTPUT "${_py_pb}" "${_py_grpc}"
      COMMAND "${PROTOC_EXECUTABLE}"
        "${_src}"
        ${PI_PROTOFLAGS}
        -I "${CMAKE_CURRENT_SOURCE_DIR}"
        -I "${CMAKE_CURRENT_BINARY_DIR}"
        --dependency_out "${_py_dep}"
        --python_out "${PI_PROTO_PY_OUT}"
        --grpc_out "${PI_PROTO_PY_OUT}"
        "--plugin=protoc-gen-grpc=${GRPC_PYTHON_PLUGIN}"
      DEPENDS "${_src}"
      DEPFILE "${_py_dep}"
      COMMENT "Generating Python protobuf/gRPC modules for ${_rel}"
      VERBATIM
    )
    list(APPEND PI_PROTO_PY_FILES "${_py_pb}" "${_py_grpc}")
  endif()
endforeach()

if(GRPC_PYTHON_PLUGIN)
  set(_py_init_dirs
    p4 p4/v1 p4/config p4/config/v1 p4/tmp
    google google/rpc gnmi p4/server p4/server/v1
  )
  set(_py_inits "")
  foreach(_d IN LISTS _py_init_dirs)
    set(_init "${PI_PROTO_PY_OUT}/${_d}/__init__.py")
    add_custom_command(
      OUTPUT "${_init}"
      COMMAND "${CMAKE_COMMAND}" -E make_directory "${PI_PROTO_PY_OUT}/${_d}"
      COMMAND "${CMAKE_COMMAND}" -E touch "${_init}"
      VERBATIM
    )
    list(APPEND _py_inits "${_init}")
  endforeach()
  add_custom_target(pi_proto_python ALL DEPENDS ${PI_PROTO_PY_FILES} ${_py_inits})

  if(PI_PYTHON_INSTALL_DIR)
    install(DIRECTORY "${PI_PROTO_PY_OUT}/"
      DESTINATION "${PI_PYTHON_INSTALL_DIR}"
      FILES_MATCHING PATTERN "*.py"
    )
  else()
    find_package(Python3 COMPONENTS Interpreter)
    if(Python3_FOUND)
      if(Python3_SITEARCH MATCHES "dist-packages" OR Python3_SITELIB MATCHES "dist-packages")
        set(_pi_py_pkgdir "dist-packages")
      else()
        set(_pi_py_pkgdir "site-packages")
      endif()
      if(_pi_py_pkgdir STREQUAL "dist-packages" AND CMAKE_INSTALL_PREFIX STREQUAL "/usr")
        set(_pi_py_dest "lib/python3/dist-packages")
      else()
        set(_pi_py_dest "lib/python${Python3_VERSION_MAJOR}.${Python3_VERSION_MINOR}/${_pi_py_pkgdir}")
      endif()
      install(DIRECTORY "${PI_PROTO_PY_OUT}/"
        DESTINATION "${_pi_py_dest}"
        FILES_MATCHING PATTERN "*.py"
      )
    endif()
  endif()
endif()

add_library(piprotobuf
  ${PI_PROTO_CPP_SRCS}
  src/util.cpp
)
pi_configure_library(piprotobuf)
target_include_directories(piprotobuf PUBLIC
  $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}>
  $<INSTALL_INTERFACE:${CMAKE_INSTALL_INCLUDEDIR}>
)
target_include_directories(piprotobuf SYSTEM PUBLIC
  $<BUILD_INTERFACE:${PI_PROTO_CPP_OUT}>
)
target_link_libraries(piprotobuf
  PUBLIC PkgConfig::PROTOBUF
  PRIVATE pi_headers
)

add_library(piprotogrpc ${PI_PROTO_GRPC_SRCS})
pi_configure_library(piprotogrpc)
target_include_directories(piprotogrpc SYSTEM PUBLIC
  $<BUILD_INTERFACE:${PI_PROTO_GRPC_OUT}>
)
target_link_libraries(piprotogrpc
  PUBLIC piprotobuf PkgConfig::GRPC
)

add_library(pi_serverconfig STATIC server_config/server_config.cpp)
target_include_directories(pi_serverconfig PUBLIC $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}>)
target_link_libraries(pi_serverconfig PUBLIC piprotobuf)
pi_enable_warnings(pi_serverconfig)
pi_export_private_static(pi_serverconfig)

install(TARGETS piprotobuf piprotogrpc
  EXPORT PITargets
  LIBRARY DESTINATION "${CMAKE_INSTALL_LIBDIR}"
  ARCHIVE DESTINATION "${CMAKE_INSTALL_LIBDIR}"
)
install(FILES PI/proto/util.h
  DESTINATION "${CMAKE_INSTALL_INCLUDEDIR}/PI/proto"
)

add_subdirectory(third_party)
add_subdirectory(p4info)
add_subdirectory(frontend)
add_subdirectory(server)

if(PI_WITH_SYSREPO)
  find_program(SED sed REQUIRED)
  set(abs_top_srcdir "${CMAKE_CURRENT_SOURCE_DIR}")
  set(abs_builddir "${CMAKE_CURRENT_BINARY_DIR}/sysrepo")
  file(MAKE_DIRECTORY "${abs_builddir}")
  configure_file(
    "${CMAKE_CURRENT_SOURCE_DIR}/sysrepo/install_yangs.sh.in"
    "${CMAKE_CURRENT_BINARY_DIR}/sysrepo/install_yangs.sh"
    @ONLY
  )
endif()

if(PI_ENABLE_TESTS)
  add_subdirectory(tests)
endif()
