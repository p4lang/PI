# SPDX-FileCopyrightText: 2026 The P4 Language Consortium
#
# SPDX-License-Identifier: Apache-2.0

set(PI_SERVER_SOURCES
  gnmi_dummy.cpp
  pi_server.cpp
  uint128.cpp
)

if(PI_WITH_SYSREPO)
  find_path(SYSREPO_INCLUDE_DIR sysrepo.h REQUIRED)
  find_path(LIBYANG_INCLUDE_DIR libyang/libyang.h REQUIRED)
  find_library(YANG_LIBRARY yang REQUIRED)
  find_library(SYSREPO_LIBRARY sysrepo REQUIRED)
  list(APPEND PI_SERVER_SOURCES gnmi_sysrepo.cpp)
endif()

add_library(pigrpcserver ${PI_SERVER_SOURCES})
target_include_directories(pigrpcserver
  PUBLIC
    $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}>
    $<INSTALL_INTERFACE:${CMAKE_INSTALL_INCLUDEDIR}>
)
target_link_libraries(pigrpcserver
  PUBLIC pifeproto piprotogrpc piprotobuf
  PRIVATE $<IF:$<BOOL:${BUILD_SHARED_LIBS}>,$<BUILD_INTERFACE:pi_serverconfig>,pi_serverconfig> Boost::headers Threads::Threads
)
if(BOOST_SYSTEM_LIBRARY)
  target_link_libraries(pigrpcserver PRIVATE "${BOOST_SYSTEM_LIBRARY}")
endif()
if(PI_WITH_SYSREPO)
  target_include_directories(pigrpcserver SYSTEM PUBLIC
    "${SYSREPO_INCLUDE_DIR}"
    "${LIBYANG_INCLUDE_DIR}"
  )
  target_compile_definitions(pigrpcserver PRIVATE WITH_SYSREPO)
  target_link_libraries(pigrpcserver PUBLIC "${SYSREPO_LIBRARY}" "${YANG_LIBRARY}")
endif()
pi_enable_warnings(pigrpcserver)
target_compile_options(pigrpcserver PRIVATE -Wno-error=deprecated-declarations -Wno-unused-parameter)

pi_configure_library(pigrpcserver)

install(TARGETS pigrpcserver
  EXPORT PITargets
  LIBRARY DESTINATION "${CMAKE_INSTALL_LIBDIR}"
  ARCHIVE DESTINATION "${CMAKE_INSTALL_LIBDIR}"
)
install(FILES PI/proto/pi_server.h
  DESTINATION "${CMAKE_INSTALL_INCLUDEDIR}/PI/proto"
)
