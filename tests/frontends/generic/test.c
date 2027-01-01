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

/*
 * Antonin Bas (antonin@barefootnetworks.com)
 *
 */

#include <stdlib.h>
#include <string.h>

#include "PI/frontends/generic/pi.h"
#include "PI/int//serialize.h"
#include "PI/int/pi_int.h"
#include "PI/p4info.h"
#include "PI/pi.h"
#include "p4info/actions_int.h"
#include "p4info/counters_int.h"
#include "p4info/meters_int.h"
#include "p4info/p4info_struct.h"
#include "p4info/tables_int.h"
#include "unity/unity_fixture.h"

#define DEFAULT_TABLE_SIZE 1024
#define DEFAULT_TABLE_IS_CONST false
#define DEFAULT_TABLE_IDLE_TIMEOUT false

static pi_p4info_t *p4info;
static size_t num_fields;
static size_t num_actions;
static size_t num_tables;
static pi_match_key_t *mkey;
static pi_action_data_t *adata;
static pi_p4_id_t fid, aid, tid, pid;

TEST_GROUP(FrontendGeneric_OneExact);

TEST_SETUP(FrontendGeneric_OneExact) {
    num_fields = 1;
    num_actions = 1;
    num_tables = 1;
}

TEST_TEAR_DOWN(FrontendGeneric_OneExact) {}

static void p4info_init(size_t bitwidth, pi_p4info_match_type_t match_type) {
    pi_add_config(NULL, PI_CONFIG_TYPE_NONE, &p4info);

    pi_p4info_action_init(p4info, num_actions);
    pi_p4info_table_init(p4info, num_tables);

    aid = pi_make_action_id(0);
    pi_p4info_action_add(p4info, aid, "a0", 1);
    pid = 0;
    pi_p4info_action_add_param(p4info, aid, pid, "p0_0", bitwidth);
    tid = pi_make_table_id(0);
    pi_p4info_table_add(p4info, tid, "t0", 1, 1, DEFAULT_TABLE_SIZE, DEFAULT_TABLE_IS_CONST,
                        DEFAULT_TABLE_IDLE_TIMEOUT);
    pi_p4info_table_add_match_field(p4info, tid, 0, "f0", match_type, bitwidth);
    pi_p4info_table_add_action(p4info, tid, aid, PI_P4INFO_ACTION_SCOPE_TABLE_AND_DEFAULT);

    pi_match_key_allocate(p4info, tid, &mkey);

    pi_action_data_allocate(p4info, aid, &adata);
}

static void p4info_destroy() {
    pi_match_key_destroy(mkey);
    pi_action_data_destroy(adata);

    pi_destroy_config(p4info);
}

TEST(FrontendGeneric_OneExact, U8) {
    pi_status_t rc;
    for (size_t bitwidth = 1; bitwidth <= 8; bitwidth++) {
        p4info_init(bitwidth, PI_P4INFO_MATCH_TYPE_EXACT);
        for (uint32_t v = 0; v < (uint32_t)(1 << bitwidth); v++) {
            uint8_t test_v = v;
            pi_netv_t fv;
            pi_match_key_init(mkey);
            rc = pi_getnetv_u8(p4info, tid, fid, test_v, &fv);
            TEST_ASSERT_EQUAL_INT(PI_STATUS_SUCCESS, rc);
            rc = pi_match_key_exact_set(mkey, &fv);
            TEST_ASSERT_EQUAL_INT(PI_STATUS_SUCCESS, rc);
            char expected_data[1];
            expected_data[0] = test_v;
            TEST_ASSERT_EQUAL_MEMORY(&expected_data, mkey->data, sizeof(expected_data));
        }
        p4info_destroy();
    }
}

TEST(FrontendGeneric_OneExact, U128) {
    pi_status_t rc;
    char test_v[16];
    size_t bitwidth = 8 * sizeof(test_v);
    for (size_t i = 0; i < sizeof(test_v); i++) test_v[i] = rand() % 256;
    pi_netv_t fv;
    p4info_init(bitwidth, PI_P4INFO_MATCH_TYPE_EXACT);
    pi_match_key_init(mkey);
    rc = pi_getnetv_ptr(p4info, tid, fid, test_v, sizeof(test_v), &fv);
    TEST_ASSERT_EQUAL_INT(PI_STATUS_SUCCESS, rc);
    rc = pi_match_key_exact_set(mkey, &fv);
    TEST_ASSERT_EQUAL_INT(PI_STATUS_SUCCESS, rc);
    TEST_ASSERT_EQUAL_MEMORY(test_v, mkey->data, sizeof(test_v));
    p4info_destroy();
}

TEST_GROUP_RUNNER(FrontendGeneric_OneExact) {
    RUN_TEST_CASE(FrontendGeneric_OneExact, U8);
    RUN_TEST_CASE(FrontendGeneric_OneExact, U128);
}

TEST_GROUP(FrontendGeneric_OneLPM);

TEST_SETUP(FrontendGeneric_OneLPM) {
    num_fields = 1;
    num_actions = 1;
    num_tables = 1;
}

TEST_TEAR_DOWN(FrontendGeneric_OneLPM) {}

TEST(FrontendGeneric_OneLPM, U8) {
    pi_status_t rc;
    size_t bitwidth = 7;
    pi_prefix_length_t prefix_length = 5;
    p4info_init(bitwidth, PI_P4INFO_MATCH_TYPE_LPM);
    uint8_t test_v = 0x5b;
    pi_netv_t fv;
    pi_match_key_init(mkey);
    rc = pi_getnetv_u8(p4info, tid, fid, test_v, &fv);
    TEST_ASSERT_EQUAL_INT(PI_STATUS_SUCCESS, rc);
    rc = pi_match_key_lpm_set(mkey, &fv, prefix_length);
    TEST_ASSERT_EQUAL_INT(PI_STATUS_SUCCESS, rc);
    char expected_data[1];
    expected_data[0] = test_v;
    TEST_ASSERT_EQUAL_MEMORY(&expected_data, mkey->data, sizeof(expected_data));
    uint32_t v;
    retrieve_uint32(mkey->data + sizeof(expected_data), &v);
    TEST_ASSERT_EQUAL_UINT32(prefix_length, v);
    p4info_destroy();
}

TEST_GROUP_RUNNER(FrontendGeneric_OneLPM) { RUN_TEST_CASE(FrontendGeneric_OneLPM, U8); }

TEST_GROUP(FrontendGeneric_OneTernary);

TEST_SETUP(FrontendGeneric_OneTernary) {
    num_fields = 1;
    num_actions = 1;
    num_tables = 1;
}

TEST_TEAR_DOWN(FrontendGeneric_OneTernary) {}

TEST(FrontendGeneric_OneTernary, U8) {
    pi_status_t rc;
    size_t bitwidth = 7;
    p4info_init(bitwidth, PI_P4INFO_MATCH_TYPE_TERNARY);
    uint8_t test_v = 0x5b;
    uint8_t test_mask = 0x72;
    pi_netv_t fv, mask;
    pi_match_key_init(mkey);
    rc = pi_getnetv_u8(p4info, tid, fid, test_v, &fv);
    TEST_ASSERT_EQUAL_INT(PI_STATUS_SUCCESS, rc);
    rc = pi_getnetv_u8(p4info, tid, fid, test_mask, &mask);
    TEST_ASSERT_EQUAL_INT(PI_STATUS_SUCCESS, rc);
    rc = pi_match_key_ternary_set(mkey, &fv, &mask);
    TEST_ASSERT_EQUAL_INT(PI_STATUS_SUCCESS, rc);
    char expected_data[1];
    expected_data[0] = test_v;
    TEST_ASSERT_EQUAL_MEMORY(&expected_data, mkey->data, sizeof(expected_data));
    expected_data[0] = test_mask;
    TEST_ASSERT_EQUAL_MEMORY(&expected_data, mkey->data + sizeof(expected_data),
                             sizeof(expected_data));
    p4info_destroy();
}

TEST_GROUP_RUNNER(FrontendGeneric_OneTernary) { RUN_TEST_CASE(FrontendGeneric_OneTernary, U8); }

TEST_GROUP(FrontendGeneric_OneOptional);

TEST_SETUP(FrontendGeneric_OneOptional) {
    num_fields = 1;
    num_actions = 1;
    num_tables = 1;
}

TEST_TEAR_DOWN(FrontendGeneric_OneOptional) {}

TEST(FrontendGeneric_OneOptional, U8) {
    pi_status_t rc;
    size_t bitwidth = 7;
    p4info_init(bitwidth, PI_P4INFO_MATCH_TYPE_OPTIONAL);
    uint8_t test_v = 0x5b;
    pi_netv_t fv;
    pi_match_key_init(mkey);

    rc = pi_getnetv_u8(p4info, tid, fid, test_v, &fv);
    TEST_ASSERT_EQUAL_INT(PI_STATUS_SUCCESS, rc);

    char expected_data[1];

    // wildcard
    rc = pi_match_key_optional_set(mkey, &fv, true /* is_wildcard */);
    TEST_ASSERT_EQUAL_INT(PI_STATUS_SUCCESS, rc);
    expected_data[0] = test_v;
    TEST_ASSERT_EQUAL_MEMORY(&expected_data, mkey->data, sizeof(expected_data));
    expected_data[0] = '\x00';
    TEST_ASSERT_EQUAL_MEMORY(&expected_data, mkey->data + sizeof(expected_data),
                             sizeof(expected_data));

    // non-wildcard
    rc = pi_match_key_optional_set(mkey, &fv, false /* is_wildcard */);
    TEST_ASSERT_EQUAL_INT(PI_STATUS_SUCCESS, rc);
    expected_data[0] = test_v;
    TEST_ASSERT_EQUAL_MEMORY(&expected_data, mkey->data, sizeof(expected_data));
    expected_data[0] = '\x7f';
    TEST_ASSERT_EQUAL_MEMORY(&expected_data, mkey->data + sizeof(expected_data),
                             sizeof(expected_data));

    p4info_destroy();
}

TEST_GROUP_RUNNER(FrontendGeneric_OneOptional) { RUN_TEST_CASE(FrontendGeneric_OneOptional, U8); }

TEST_GROUP(FrontendGeneric_Adata);

TEST_SETUP(FrontendGeneric_Adata) {
    num_fields = 1;
    num_actions = 1;
    num_tables = 1;
}

TEST_TEAR_DOWN(FrontendGeneric_Adata) {}

TEST(FrontendGeneric_Adata, U8) {
    pi_status_t rc;
    for (size_t bitwidth = 1; bitwidth <= 8; bitwidth++) {
        p4info_init(bitwidth, PI_P4INFO_MATCH_TYPE_EXACT);
        for (uint32_t v = 0; v < (uint32_t)(1 << bitwidth); v++) {
            uint8_t test_v = v;
            pi_netv_t argv;
            pi_action_data_init(adata);
            rc = pi_getnetv_u8(p4info, aid, pid, test_v, &argv);
            TEST_ASSERT_EQUAL_INT(PI_STATUS_SUCCESS, rc);
            rc = pi_action_data_arg_set(adata, &argv);
            TEST_ASSERT_EQUAL_INT(PI_STATUS_SUCCESS, rc);
            char expected_data[1];
            expected_data[0] = test_v;
            TEST_ASSERT_EQUAL_MEMORY(&expected_data, adata->data, sizeof(expected_data));
        }
        p4info_destroy();
    }
}

TEST(FrontendGeneric_Adata, U128) {
    pi_status_t rc;
    char test_v[16];
    size_t bitwidth = 8 * sizeof(test_v);
    for (size_t i = 0; i < sizeof(test_v); i++) test_v[i] = rand() % 256;
    pi_netv_t argv;
    p4info_init(bitwidth, PI_P4INFO_MATCH_TYPE_EXACT);
    pi_action_data_init(adata);
    rc = pi_getnetv_ptr(p4info, aid, pid, test_v, sizeof(test_v), &argv);
    TEST_ASSERT_EQUAL_INT(PI_STATUS_SUCCESS, rc);
    rc = pi_action_data_arg_set(adata, &argv);
    TEST_ASSERT_EQUAL_INT(PI_STATUS_SUCCESS, rc);
    TEST_ASSERT_EQUAL_MEMORY(test_v, adata->data, sizeof(test_v));
    p4info_destroy();
}

TEST_GROUP_RUNNER(FrontendGeneric_Adata) {
    RUN_TEST_CASE(FrontendGeneric_Adata, U8);
    RUN_TEST_CASE(FrontendGeneric_Adata, U128);
}

TEST_GROUP(FrontendGeneric_DirectResourceValidation);

TEST_SETUP(FrontendGeneric_DirectResourceValidation) {}

TEST_TEAR_DOWN(FrontendGeneric_DirectResourceValidation) {}

TEST(FrontendGeneric_DirectResourceValidation, Validation) {
    // Regression test for array indexing bug in check_direct_res_config
    // Bug: loop used configs[0] instead of configs[i]
    pi_p4info_t *p4info;
    pi_add_config(NULL, PI_CONFIG_TYPE_NONE, &p4info);

    pi_p4info_action_init(p4info, 1);
    pi_p4info_table_init(p4info, 1);
    pi_p4info_direct_counter_init(p4info, 1);
    pi_p4info_direct_meter_init(p4info, 1);

    pi_p4_id_t aid = pi_make_action_id(0);
    pi_p4info_action_add(p4info, aid, "action0", 0);

    pi_p4_id_t tid = pi_make_table_id(0);
    pi_p4info_table_add(p4info, tid, "table0", 0, 1, 128, DEFAULT_TABLE_IS_CONST,
                        DEFAULT_TABLE_IDLE_TIMEOUT);
    pi_p4info_table_add_action(p4info, tid, aid, PI_P4INFO_ACTION_SCOPE_TABLE_AND_DEFAULT);

    pi_p4_id_t ctr0 = pi_make_direct_counter_id(0);
    pi_p4_id_t mtr0 = pi_make_direct_meter_id(0);
    pi_p4info_direct_counter_add(p4info, ctr0, "counter0", PI_P4INFO_COUNTER_UNIT_BOTH, 0, tid);
    pi_p4info_direct_meter_add(p4info, mtr0, "meter0", PI_P4INFO_METER_UNIT_PACKETS,
                               PI_P4INFO_METER_TYPE_COLOR_UNAWARE, 0, tid);
    pi_p4info_table_add_direct_resource(p4info, tid, ctr0);
    pi_p4info_table_add_direct_resource(p4info, tid, mtr0);

    pi_status_t rc = pi_init(256, NULL);
    TEST_ASSERT_EQUAL(PI_STATUS_SUCCESS, rc);

    pi_dev_id_t dev_id = 0;
    rc = pi_assign_device(dev_id, p4info, NULL);
    TEST_ASSERT_EQUAL(PI_STATUS_SUCCESS, rc);

    pi_match_key_t *mkey;
    pi_match_key_allocate(p4info, tid, &mkey);

    pi_table_entry_t entry;
    memset(&entry, 0, sizeof(entry));
    entry.entry_type = PI_ACTION_ENTRY_TYPE_DATA;
    pi_action_data_t *adata;
    pi_action_data_allocate(p4info, aid, &adata);
    entry.entry.action_data = adata;
    entry.entry_properties = NULL;

    // Test case: first config valid, second config invalid
    pi_direct_res_config_one_t configs[2];
    configs[0].res_id = ctr0;  // valid
    configs[0].config = NULL;
    configs[1].res_id = pi_make_direct_meter_id(99);  // invalid meter ID
    configs[1].config = NULL;

    pi_direct_res_config_t direct_config;
    direct_config.num_configs = 2;
    direct_config.configs = configs;
    entry.direct_res_config = &direct_config;

    pi_dev_tgt_t dev_tgt = {dev_id, 0xFFFF};
    pi_entry_handle_t handle;

    // Should reject because second config has invalid resource ID
    rc = pi_table_entry_add(0, dev_tgt, tid, mkey, &entry, 0, &handle);
    TEST_ASSERT_EQUAL(PI_STATUS_NOT_A_DIRECT_RES_OF_TABLE, rc);

    pi_action_data_destroy(adata);
    pi_match_key_destroy(mkey);
    pi_remove_device(dev_id);
    pi_destroy_config(p4info);
    pi_destroy();
}

TEST_GROUP_RUNNER(FrontendGeneric_DirectResourceValidation) {
    RUN_TEST_CASE(FrontendGeneric_DirectResourceValidation, Validation);
}

TEST_GROUP(FrontendGeneric_UpdateDeviceUnassigned);

TEST_SETUP(FrontendGeneric_UpdateDeviceUnassigned) {}

TEST_TEAR_DOWN(FrontendGeneric_UpdateDeviceUnassigned) {}

TEST(FrontendGeneric_UpdateDeviceUnassigned, Start) {
    // Starting an update for an unassigned device must fail cleanly instead of
    // corrupting the device info in pi_update_device_config
    pi_status_t rc = pi_init(256, NULL);
    TEST_ASSERT_EQUAL(PI_STATUS_SUCCESS, rc);

    pi_p4info_t *p4info;
    pi_add_config(NULL, PI_CONFIG_TYPE_NONE, &p4info);

    rc = pi_update_device_start(0, p4info, NULL, 0);
    TEST_ASSERT_EQUAL(PI_STATUS_DEV_NOT_ASSIGNED, rc);

    pi_destroy_config(p4info);
    pi_destroy();
}

TEST(FrontendGeneric_UpdateDeviceUnassigned, End) {
    pi_status_t rc = pi_init(256, NULL);
    TEST_ASSERT_EQUAL(PI_STATUS_SUCCESS, rc);

    rc = pi_update_device_end(0);
    TEST_ASSERT_EQUAL(PI_STATUS_DEV_NOT_ASSIGNED, rc);

    pi_destroy();
}

TEST_GROUP_RUNNER(FrontendGeneric_UpdateDeviceUnassigned) {
    RUN_TEST_CASE(FrontendGeneric_UpdateDeviceUnassigned, Start);
    RUN_TEST_CASE(FrontendGeneric_UpdateDeviceUnassigned, End);
}

void test_frontends_generic() {
    RUN_TEST_GROUP(FrontendGeneric_OneExact);
    RUN_TEST_GROUP(FrontendGeneric_OneLPM);
    RUN_TEST_GROUP(FrontendGeneric_OneTernary);
    RUN_TEST_GROUP(FrontendGeneric_OneOptional);
    RUN_TEST_GROUP(FrontendGeneric_Adata);
    RUN_TEST_GROUP(FrontendGeneric_DirectResourceValidation);
    RUN_TEST_GROUP(FrontendGeneric_UpdateDeviceUnassigned);
}
