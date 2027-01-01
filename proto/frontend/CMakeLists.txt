# SPDX-FileCopyrightText: 2026 The P4 Language Consortium
#
# SPDX-License-Identifier: Apache-2.0

add_library(pifeproto
  src/device_mgr.cpp
  src/access_arbitration.cpp
  src/action_prof_mgr.cpp
  src/table_info_store.cpp
  src/action_helpers.cpp
  src/match_key_helpers.cpp
  src/packet_io_mgr.cpp
  src/common.cpp
  src/logging.cpp
  src/pre_mc_mgr.cpp
  src/pre_clone_mgr.cpp
  src/digest_mgr.cpp
  src/idle_timeout_buffer.cpp
  src/watch_port_enforcer.cpp
)
target_include_directories(pifeproto
  PUBLIC
    $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}>
    $<INSTALL_INTERFACE:${CMAKE_INSTALL_INCLUDEDIR}>
  PRIVATE
    "${CMAKE_CURRENT_SOURCE_DIR}/src"
)
target_link_libraries(pifeproto
  PUBLIC pifecpp piconvertproto piprotobuf pip4info
  PRIVATE $<IF:$<BOOL:${BUILD_SHARED_LIBS}>,$<BUILD_INTERFACE:pi_serverconfig>,pi_serverconfig> $<IF:$<BOOL:${BUILD_SHARED_LIBS}>,$<BUILD_INTERFACE:pifmt>,pifmt> Threads::Threads
)
pi_enable_warnings(pifeproto)
target_compile_options(pifeproto PRIVATE -Wno-error=deprecated-declarations)

pi_configure_library(pifeproto)

install(TARGETS pifeproto
  EXPORT PITargets
  LIBRARY DESTINATION "${CMAKE_INSTALL_LIBDIR}"
  ARCHIVE DESTINATION "${CMAKE_INSTALL_LIBDIR}"
)
install(FILES
  PI/frontends/proto/device_mgr.h
  PI/frontends/proto/logging.h
  DESTINATION "${CMAKE_INSTALL_INCLUDEDIR}/PI/frontends/proto"
)
