# SPDX-FileCopyrightText: 2026 The P4 Language Consortium
#
# SPDX-License-Identifier: Apache-2.0

add_library(piconvertproto p4info_to_and_from_proto.cpp)
pi_configure_library(piconvertproto)
target_include_directories(piconvertproto
  PUBLIC
    $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}>
    $<INSTALL_INTERFACE:${CMAKE_INSTALL_INCLUDEDIR}>
  PRIVATE
    "${PROJECT_SOURCE_DIR}/src"
)
target_link_libraries(piconvertproto
  PUBLIC piprotobuf pip4info pi_headers
)
pi_enable_warnings(piconvertproto)
target_compile_options(piconvertproto PRIVATE -Wno-error=deprecated-declarations)

add_executable(pi_convert_p4info convert_p4info.cpp)
target_link_libraries(pi_convert_p4info PRIVATE piconvertproto piprotobuf pip4info)
pi_enable_warnings(pi_convert_p4info)
target_compile_options(pi_convert_p4info PRIVATE -Wno-error=deprecated-declarations)

install(TARGETS piconvertproto
  EXPORT PITargets
  LIBRARY DESTINATION "${CMAKE_INSTALL_LIBDIR}"
  ARCHIVE DESTINATION "${CMAKE_INSTALL_LIBDIR}"
)
install(TARGETS pi_convert_p4info
  RUNTIME DESTINATION "${CMAKE_INSTALL_BINDIR}"
)
install(FILES PI/proto/p4info_to_and_from_proto.h
  DESTINATION "${CMAKE_INSTALL_INCLUDEDIR}/PI/proto"
)
