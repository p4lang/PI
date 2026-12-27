/* Copyright 2013-present Barefoot Networks, Inc.
 * SPDX-License-Identifier: Apache-2.0
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *   http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

#include "CLI/commands.h"
#include "CLI/error_codes.h"

#include "PI/pi.h"
#include "PI/pi_counter.h"
#include "unity/unity_fixture.h"

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

const pi_p4info_t *p4info_curr = NULL;
pi_dev_tgt_t dev_tgt = {0, 0};
pi_session_handle_t sess = 0;

static pi_p4_id_t stub_direct_table_id = PI_INVALID_ID;
static size_t write_calls = 0;
static size_t write_direct_calls = 0;
static pi_counter_data_t last_written_data;

void store_direct_resource_config(pi_p4_id_t res_id, void *config) {
  (void)res_id;
  free(config);
}

pi_p4_id_t pi_p4info_counter_id_from_name(const pi_p4info_t *p4info,
                                          const char *name) {
  (void)p4info;
  (void)name;
  return 1;
}

pi_p4_id_t pi_p4info_counter_get_direct(const pi_p4info_t *p4info,
                                        pi_p4_id_t counter_id) {
  (void)p4info;
  (void)counter_id;
  return stub_direct_table_id;
}

pi_status_t pi_counter_write(pi_session_handle_t session_handle,
                             pi_dev_tgt_t dt, pi_p4_id_t counter_id,
                             size_t index,
                             const pi_counter_data_t *counter_data) {
  (void)session_handle;
  (void)dt;
  (void)counter_id;
  (void)index;
  write_calls++;
  last_written_data = *counter_data;
  return PI_STATUS_SUCCESS;
}

pi_status_t pi_counter_write_direct(pi_session_handle_t session_handle,
                                    pi_dev_tgt_t dt, pi_p4_id_t counter_id,
                                    pi_entry_handle_t entry_handle,
                                    const pi_counter_data_t *counter_data) {
  (void)session_handle;
  (void)dt;
  (void)counter_id;
  (void)entry_handle;
  write_direct_calls++;
  last_written_data = *counter_data;
  return PI_STATUS_SUCCESS;
}

pi_status_t pi_counter_read(pi_session_handle_t session_handle,
                            pi_dev_tgt_t dt, pi_p4_id_t counter_id,
                            size_t index, int flags,
                            pi_counter_data_t *counter_data) {
  (void)session_handle;
  (void)dt;
  (void)counter_id;
  (void)index;
  (void)flags;
  (void)counter_data;
  return PI_STATUS_SUCCESS;
}

pi_status_t pi_counter_read_direct(pi_session_handle_t session_handle,
                                   pi_dev_tgt_t dt, pi_p4_id_t counter_id,
                                   pi_entry_handle_t entry_handle, int flags,
                                   pi_counter_data_t *counter_data) {
  (void)session_handle;
  (void)dt;
  (void)counter_id;
  (void)entry_handle;
  (void)flags;
  (void)counter_data;
  return PI_STATUS_SUCCESS;
}

pi_p4_id_t pi_p4info_any_begin(const pi_p4info_t *p4info,
                               pi_res_type_id_t type) {
  (void)p4info;
  (void)type;
  return PI_INVALID_ID;
}

pi_p4_id_t pi_p4info_any_next(const pi_p4info_t *p4info, pi_p4_id_t id) {
  (void)p4info;
  (void)id;
  return PI_INVALID_ID;
}

pi_p4_id_t pi_p4info_any_end(const pi_p4info_t *p4info,
                             pi_res_type_id_t type) {
  (void)p4info;
  (void)type;
  return PI_INVALID_ID;
}

const char *pi_p4info_any_name_from_id(const pi_p4info_t *p4info,
                                       pi_p4_id_t id) {
  (void)p4info;
  (void)id;
  return "";
}

pi_p4_id_t pi_p4info_table_begin(const pi_p4info_t *p4info) {
  (void)p4info;
  return PI_INVALID_ID;
}

pi_p4_id_t pi_p4info_table_next(const pi_p4info_t *p4info, pi_p4_id_t id) {
  (void)p4info;
  (void)id;
  return PI_INVALID_ID;
}

pi_p4_id_t pi_p4info_table_end(const pi_p4info_t *p4info) {
  (void)p4info;
  return PI_INVALID_ID;
}

const char *pi_p4info_table_name_from_id(const pi_p4info_t *p4info,
                                         pi_p4_id_t id) {
  (void)p4info;
  (void)id;
  return "";
}

pi_p4_id_t pi_p4info_table_id_from_name(const pi_p4info_t *p4info,
                                        const char *name) {
  (void)p4info;
  (void)name;
  return PI_INVALID_ID;
}

const pi_p4_id_t *pi_p4info_table_get_actions(const pi_p4info_t *p4info,
                                              pi_p4_id_t id, size_t *n) {
  (void)p4info;
  (void)id;
  *n = 0;
  return NULL;
}

const char *pi_p4info_action_name_from_id(const pi_p4info_t *p4info,
                                          pi_p4_id_t id) {
  (void)p4info;
  (void)id;
  return "";
}

static pi_cli_status_t run_counter_write(const char *args) {
  char buf[256];
  int n = snprintf(buf, sizeof(buf), "%s", args);
  TEST_ASSERT_TRUE(n >= 0 && (size_t)n < sizeof(buf));
  write_calls = 0;
  write_direct_calls = 0;
  memset(&last_written_data, 0, sizeof(last_written_data));
  return do_counter_write(buf);
}

TEST_GROUP(CounterCommands);

TEST_SETUP(CounterCommands) { stub_direct_table_id = PI_INVALID_ID; }

TEST_TEAR_DOWN(CounterCommands) {}

TEST(CounterCommands, WriteZeroAndSmallValues) {
  TEST_ASSERT_EQUAL_INT(PI_CLI_STATUS_SUCCESS,
                        run_counter_write("c 0 packets=0 bytes=0"));
  TEST_ASSERT_EQUAL_UINT(1, write_calls);
  TEST_ASSERT_EQUAL_INT(PI_COUNTER_UNIT_PACKETS | PI_COUNTER_UNIT_BYTES,
                        last_written_data.valid);
  TEST_ASSERT_EQUAL_UINT64(0ULL, last_written_data.packets);
  TEST_ASSERT_EQUAL_UINT64(0ULL, last_written_data.bytes);

  TEST_ASSERT_EQUAL_INT(PI_CLI_STATUS_SUCCESS,
                        run_counter_write("c 0 packets=+42"));
  TEST_ASSERT_EQUAL_UINT(1, write_calls);
  TEST_ASSERT_EQUAL_INT(PI_COUNTER_UNIT_PACKETS, last_written_data.valid);
  TEST_ASSERT_EQUAL_UINT64(42ULL, last_written_data.packets);

  TEST_ASSERT_EQUAL_INT(PI_CLI_STATUS_SUCCESS,
                        run_counter_write("c 0 bytes=077"));
  TEST_ASSERT_EQUAL_UINT(1, write_calls);
  TEST_ASSERT_EQUAL_INT(PI_COUNTER_UNIT_BYTES, last_written_data.valid);
  TEST_ASSERT_EQUAL_UINT64(63ULL, last_written_data.bytes);
}

TEST(CounterCommands, WriteFullUnsigned64Range) {
  TEST_ASSERT_EQUAL_INT(
      PI_CLI_STATUS_SUCCESS,
      run_counter_write(
          "c 0 packets=9223372036854775807 bytes=9223372036854775807"));
  TEST_ASSERT_EQUAL_UINT(1, write_calls);
  TEST_ASSERT_EQUAL_UINT64(9223372036854775807ULL, last_written_data.packets);
  TEST_ASSERT_EQUAL_UINT64(9223372036854775807ULL, last_written_data.bytes);

  TEST_ASSERT_EQUAL_INT(
      PI_CLI_STATUS_SUCCESS,
      run_counter_write(
          "c 0 packets=9223372036854775808 bytes=9223372036854775809"));
  TEST_ASSERT_EQUAL_UINT(1, write_calls);
  TEST_ASSERT_EQUAL_UINT64(9223372036854775808ULL, last_written_data.packets);
  TEST_ASSERT_EQUAL_UINT64(9223372036854775809ULL, last_written_data.bytes);

  TEST_ASSERT_EQUAL_INT(
      PI_CLI_STATUS_SUCCESS,
      run_counter_write(
          "c 0 packets=18446744073709551615 bytes=18446744073709551615"));
  TEST_ASSERT_EQUAL_UINT(1, write_calls);
  TEST_ASSERT_EQUAL_UINT64(UINT64_MAX, last_written_data.packets);
  TEST_ASSERT_EQUAL_UINT64(UINT64_MAX, last_written_data.bytes);

  TEST_ASSERT_EQUAL_INT(
      PI_CLI_STATUS_SUCCESS,
      run_counter_write(
          "c 0 packets=0xffffffffffffffff bytes=0x8000000000000000"));
  TEST_ASSERT_EQUAL_UINT(1, write_calls);
  TEST_ASSERT_EQUAL_UINT64(UINT64_MAX, last_written_data.packets);
  TEST_ASSERT_EQUAL_UINT64(0x8000000000000000ULL, last_written_data.bytes);
}

TEST(CounterCommands, WriteDirectFullUnsigned64Range) {
  stub_direct_table_id = 42;
  TEST_ASSERT_EQUAL_INT(
      PI_CLI_STATUS_SUCCESS,
      run_counter_write(
          "c 10 packets=18446744073709551615 bytes=9223372036854775808"));
  TEST_ASSERT_EQUAL_UINT(0, write_calls);
  TEST_ASSERT_EQUAL_UINT(1, write_direct_calls);
  TEST_ASSERT_EQUAL_UINT64(UINT64_MAX, last_written_data.packets);
  TEST_ASSERT_EQUAL_UINT64(9223372036854775808ULL, last_written_data.bytes);
}

TEST(CounterCommands, RejectsNegativeValues) {
  const char *cases[] = {
      "c 0 packets=-1",
      "c 0 bytes=-1",
      "c 0 packets=-0",
      "c 0 bytes=-9223372036854775808",
      "c 0 packets=10 bytes=-5",
      "c 0 bytes=10 packets=\t-1",
  };
  for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
    TEST_ASSERT_EQUAL_INT(PI_CLI_STATUS_INVALID_COMMAND_FORMAT,
                          run_counter_write(cases[i]));
    TEST_ASSERT_EQUAL_UINT(0, write_calls);
  }
}

TEST(CounterCommands, RejectsOverflowAndMalformedValues) {
  const char *cases[] = {
      "c 0 packets=18446744073709551616",
      "c 0 bytes=18446744073709551616",
      "c 0 packets=0x10000000000000000",
      "c 0 bytes=99999999999999999999",
      "c 0 packets=",
      "c 0 bytes=",
      "c 0 packets",
      "c 0 packets=0x",
      "c 0 packets=12abc",
      "c 0 bytes=abc",
      "c 0 packets=5 bytes=bad",
  };
  for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
    TEST_ASSERT_EQUAL_INT(PI_CLI_STATUS_INVALID_COMMAND_FORMAT,
                          run_counter_write(cases[i]));
    TEST_ASSERT_EQUAL_UINT(0, write_calls);
  }
}

TEST_GROUP_RUNNER(CounterCommands) {
  RUN_TEST_CASE(CounterCommands, WriteZeroAndSmallValues);
  RUN_TEST_CASE(CounterCommands, WriteFullUnsigned64Range);
  RUN_TEST_CASE(CounterCommands, WriteDirectFullUnsigned64Range);
  RUN_TEST_CASE(CounterCommands, RejectsNegativeValues);
  RUN_TEST_CASE(CounterCommands, RejectsOverflowAndMalformedValues);
}

void test_counter_commands() { RUN_TEST_GROUP(CounterCommands); }
