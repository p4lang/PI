# SPDX-FileCopyrightText: 2026 The P4 Language Consortium
#
# SPDX-License-Identifier: Apache-2.0

add_library(piutils STATIC
  utils/logging.c
  utils/serialize.c
)
target_include_directories(piutils PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}")
target_link_libraries(piutils PRIVATE pi_headers pitoolkit)
target_compile_definitions(piutils PRIVATE PI_LOG_ON)
pi_enable_warnings(piutils)
pi_export_private_static(piutils)

set(PI_P4INFO_SOURCES
  p4info/actions.c
  p4info/p4info_struct.c
  p4info/tables.c
  p4info/act_profs.c
  p4info/counters.c
  p4info/meters.c
  p4info/registers.c
  p4info/digests.c
  config_readers/bmv2_json_reader.c
  config_readers/native_json_reader.c
  p4info/p4info.c
  p4info/p4info_name_map.c
  p4info/p4info_common.c
  p4info/fast_id_vector.c
)

set(PI_CORE_SOURCES
  pi.c
  pi_tables.c
  pi_act_prof.c
  pi_counter.c
  pi_meter.c
  pi_register.c
  pi_learn.c
  pi_value.c
  pi_mc.c
  pi_clone.c
  device_map.c
  cb_mgr.c
)

set(PI_FE_GENERIC_SOURCES
  frontends/generic/pi.c
)

add_library(pip4info ${PI_P4INFO_SOURCES})
pi_configure_library(pip4info)
target_include_directories(pip4info PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}")
target_link_libraries(pip4info
  PUBLIC pi_headers
  PRIVATE
    $<IF:$<BOOL:${BUILD_SHARED_LIBS}>,$<BUILD_INTERFACE:picjson>,picjson>
    $<IF:$<BOOL:${BUILD_SHARED_LIBS}>,$<BUILD_INTERFACE:pitoolkit>,pitoolkit>
    $<IF:$<BOOL:${BUILD_SHARED_LIBS}>,$<BUILD_INTERFACE:piutils>,piutils>
    $<BUILD_INTERFACE:pi_uthash>
    m
)
target_compile_definitions(pip4info PRIVATE PI_LOG_ON)
pi_enable_warnings(pip4info)

add_library(pi ${PI_CORE_SOURCES})
pi_configure_library(pi)
target_include_directories(pi PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}")
target_link_libraries(pi
  PUBLIC pip4info
  PRIVATE
    $<IF:$<BOOL:${BUILD_SHARED_LIBS}>,$<BUILD_INTERFACE:piutils>,piutils>
    $<IF:$<BOOL:${BUILD_SHARED_LIBS}>,$<BUILD_INTERFACE:pitoolkit>,pitoolkit>
    $<BUILD_INTERFACE:pi_uthash>
    Threads::Threads
)
target_compile_definitions(pi PRIVATE PI_LOG_ON)
pi_enable_warnings(pi)

add_library(pifegeneric ${PI_FE_GENERIC_SOURCES})
pi_configure_library(pifegeneric)
target_include_directories(pifegeneric PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}")
target_link_libraries(pifegeneric
  PUBLIC pi_headers
  PRIVATE $<IF:$<BOOL:${BUILD_SHARED_LIBS}>,$<BUILD_INTERFACE:pitoolkit>,pitoolkit>
)
target_compile_definitions(pifegeneric PRIVATE PI_LOG_ON)
pi_enable_warnings(pifegeneric)

add_library(piall
  ${PI_P4INFO_SOURCES}
  ${PI_CORE_SOURCES}
  ${PI_FE_GENERIC_SOURCES}
)
pi_configure_library(piall)
target_include_directories(piall PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}")
target_link_libraries(piall
  PUBLIC pi_headers
  PRIVATE
    $<IF:$<BOOL:${BUILD_SHARED_LIBS}>,$<BUILD_INTERFACE:picjson>,picjson>
    $<IF:$<BOOL:${BUILD_SHARED_LIBS}>,$<BUILD_INTERFACE:piutils>,piutils>
    $<IF:$<BOOL:${BUILD_SHARED_LIBS}>,$<BUILD_INTERFACE:pitoolkit>,pitoolkit>
    $<BUILD_INTERFACE:pi_uthash>
    m
    Threads::Threads
)
target_compile_definitions(piall PRIVATE PI_LOG_ON)
pi_enable_warnings(piall)

if(APPLE)
  target_link_options(pi PRIVATE -Wl,-undefined,dynamic_lookup)
  target_link_options(piall PRIVATE -Wl,-undefined,dynamic_lookup)
endif()

install(TARGETS pip4info pi pifegeneric piall
  EXPORT PITargets
  LIBRARY DESTINATION "${CMAKE_INSTALL_LIBDIR}"
  ARCHIVE DESTINATION "${CMAKE_INSTALL_LIBDIR}"
)
