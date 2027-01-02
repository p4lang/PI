/* Copyright 2013-present Barefoot Networks, Inc.
 * Copyright 2020 VMware, Inc.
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
 * Antonin Bas
 *
 */


#include "test_proto_fe_common.h"

namespace pi {
namespace proto {
namespace testing {
namespace {

using ::testing::_;
using ::testing::Return;

class DirectMeterTest : public ExactOneTest {
 protected:
  DirectMeterTest()
      : ExactOneTest("ExactOne", "header_test.field32") {
    m_id = pi_p4info_meter_id_from_name(p4info, "ExactOne_meter");
  }

  DeviceMgr::Status set_meter(p4v1::DirectMeterEntry *direct_meter_entry) {
    p4v1::WriteRequest request;
    auto update = request.add_updates();
    update->set_type(p4v1::Update::MODIFY);
    auto entity = update->mutable_entity();
    entity->unsafe_arena_set_allocated_direct_meter_entry(direct_meter_entry);
    auto status = mgr.write(request);
    entity->unsafe_arena_release_direct_meter_entry();
    return status;
  }

  p4v1::DirectMeterEntry make_meter_entry(const p4v1::TableEntry &entry,
                                          const p4v1::MeterConfig &config) {
    p4v1::DirectMeterEntry direct_meter_entry;
    direct_meter_entry.mutable_table_entry()->CopyFrom(entry);
    direct_meter_entry.mutable_config()->CopyFrom(config);
    return direct_meter_entry;
  }

  p4v1::MeterConfig make_meter_config() const {
    p4v1::MeterConfig config;
    config.set_cir(10);
    config.set_cburst(5);
    config.set_pir(100);
    config.set_pburst(250);
    return config;
  }

  DeviceMgr::Status read_meter(p4v1::DirectMeterEntry *direct_meter_entry,
                               p4v1::ReadResponse *response) {
    p4v1::ReadRequest request;
    auto entity = request.add_entities();
    entity->unsafe_arena_set_allocated_direct_meter_entry(direct_meter_entry);
    auto status = mgr.read(request, response);
    entity->unsafe_arena_release_direct_meter_entry();
    return status;
  }

  pi_p4_id_t m_id;
};

TEST_F(DirectMeterTest, WriteAndRead) {
  std::string mf("\xaa\xbb\xcc\xdd", 4);
  std::string adata(6, '\xcd');
  auto entry = make_entry(mf, adata);
  auto mk_matcher = CorrectMatchKey(t_id, mf);
  auto entry_matcher = CorrectTableEntryDirect(a_id, adata);
  EXPECT_CALL(*mock, table_entry_add(t_id, mk_matcher, entry_matcher, _));
  ASSERT_OK(add_entry(&entry));
  auto entry_h = mock->get_table_entry_handle();

  auto config = make_meter_config();
  auto meter_entry = make_meter_entry(entry, config);
  // as per the P4 program
  auto meter_spec_matcher = CorrectMeterSpec(
      config, PI_METER_UNIT_BYTES, PI_METER_TYPE_COLOR_UNAWARE);
  EXPECT_CALL(*mock, meter_set_direct(m_id, entry_h, meter_spec_matcher));
  ASSERT_OK(set_meter(&meter_entry));

  // read with DirectMeterEntry
  EXPECT_CALL(*mock, meter_read_direct(m_id, entry_h, _));
  {
    p4v1::ReadResponse response;
    auto status = read_meter(&meter_entry, &response);
    ASSERT_EQ(status.code(), Code::OK);
    const auto &entities = response.entities();
    ASSERT_EQ(1, entities.size());
    const auto &read_entry = entities.Get(0).direct_meter_entry();
    EXPECT_PROTO_EQ(read_entry, meter_entry);
  }

  // read with TableEntry
  EXPECT_CALL(*mock, table_entries_fetch(t_id, _));
  {
    p4v1::ReadResponse response;
    p4v1::Entity entity;
    auto table_entry = entity.mutable_table_entry();
    table_entry->set_table_id(t_id);
    table_entry->mutable_meter_config();
    auto status = mgr.read_one(entity, &response);

    ASSERT_EQ(status.code(), Code::OK);
    const auto &entities = response.entities();
    ASSERT_EQ(1, entities.size());
    const auto &read_entry = entities.Get(0).table_entry();
    EXPECT_PROTO_EQ(read_entry.meter_config(), config);
  }
}

TEST_F(DirectMeterTest, WriteInTableEntry) {
  std::string mf("\xaa\xbb\xcc\xdd", 4);
  std::string adata(6, '\xcd');
  auto entry = make_entry(mf, adata);
  auto *meter_config = entry.mutable_meter_config();
  *meter_config = make_meter_config();

  auto mk_matcher = CorrectMatchKey(t_id, mf);
  auto *entry_matcher_ = new TableEntryMatcher_Direct(a_id, adata);
  // expected meter spec as per the P4 program
  entry_matcher_->add_direct_meter(
      m_id, *meter_config, PI_METER_UNIT_BYTES, PI_METER_TYPE_COLOR_UNAWARE);
  auto entry_matcher = ::testing::MakeMatcher(entry_matcher_);

  EXPECT_CALL(*mock, table_entry_add(t_id, mk_matcher, entry_matcher, _));
  auto status = add_entry(&entry);
  EXPECT_EQ(status.code(), Code::OK);
}

TEST_F(DirectMeterTest, InvalidTableEntry) {
  std::string adata(6, '\xcd');
  std::string mf_1("\xaa\xbb\xcc\xdd", 4);
  auto entry_1 = make_entry(mf_1, adata);
  EXPECT_CALL(*mock, table_entry_add(t_id, _, _, _));
  ASSERT_OK(add_entry(&entry_1));

  std::string mf_2("\xaa\xbb\xcc\xee", 4);
  auto entry_2 = make_entry(mf_2, adata);
  auto config = make_meter_config();
  auto meter_entry = make_meter_entry(entry_2, config);
  {
    auto status = set_meter(&meter_entry);
    EXPECT_EQ(status, OneExpectedError(Code::INVALID_ARGUMENT));
  }
}

TEST_F(DirectMeterTest, MissingTableEntry) {
  p4v1::DirectMeterEntry meter_entry;
  auto status = set_meter(&meter_entry);
  EXPECT_EQ(status, OneExpectedError(Code::INVALID_ARGUMENT));
}

TEST_F(DirectMeterTest, ReadAllFromTable) {
  std::string mf("\xaa\xbb\xcc\xdd", 4);
  std::string adata(6, '\xcd');
  auto entry = make_entry(mf, adata);
  auto *meter_config = entry.mutable_meter_config();
  *meter_config = make_meter_config();

  auto mk_matcher = CorrectMatchKey(t_id, mf);
  auto *entry_matcher_ = new TableEntryMatcher_Direct(a_id, adata);
  // expected meter spec as per the P4 program
  entry_matcher_->add_direct_meter(
      m_id, *meter_config, PI_METER_UNIT_BYTES, PI_METER_TYPE_COLOR_UNAWARE);
  auto entry_matcher = ::testing::MakeMatcher(entry_matcher_);

  EXPECT_CALL(*mock, table_entry_add(t_id, mk_matcher, entry_matcher, _));
  EXPECT_OK(add_entry(&entry));

  EXPECT_CALL(*mock, table_entries_fetch(t_id, _));
  {
    p4v1::ReadResponse response;
    p4v1::DirectMeterEntry meter_entry;
    meter_entry.mutable_table_entry()->set_table_id(entry.table_id());
    EXPECT_OK(read_meter(&meter_entry, &response));

    const auto &entities = response.entities();
    ASSERT_EQ(1, entities.size());
    const auto &read_entry = entities.Get(0).direct_meter_entry();
    EXPECT_PROTO_EQ(read_entry.config(), *meter_config);
  }
}

// default entry direct meter access with DirectMeterEntry message
TEST_F(DirectMeterTest, DefaultEntry) {
  std::string adata(6, '\xcd');
  auto entry = make_entry(std::nullopt, adata);
  entry.set_is_default_action(true);
  auto config = make_meter_config();
  auto meter_entry = make_meter_entry(entry, config);

  auto meter_spec_matcher = CorrectMeterSpec(
      config, PI_METER_UNIT_BYTES, PI_METER_TYPE_COLOR_UNAWARE);
  EXPECT_CALL(*mock, meter_set_direct(
      m_id, DummySwitchMock::defaultEntryHandle, meter_spec_matcher));
  ASSERT_OK(set_meter(&meter_entry));

  EXPECT_CALL(*mock, meter_read_direct(
      m_id, DummySwitchMock::defaultEntryHandle, _));
  p4v1::ReadResponse response;
  ASSERT_OK(read_meter(&meter_entry, &response));
  const auto &entities = response.entities();
  const auto &read_entry = entities.Get(0).direct_meter_entry();
  EXPECT_PROTO_EQ(read_entry, meter_entry);
}

// default entry direct meter access with TableEntry message
TEST_F(DirectMeterTest, WriteInTableEntryDefault) {
  std::string adata(6, '\xcd');
  auto entry = make_entry(std::nullopt, adata);
  entry.set_is_default_action(true);
  auto *meter_config = entry.mutable_meter_config();
  *meter_config = make_meter_config();

  auto *entry_matcher_ = new TableEntryMatcher_Direct(a_id, adata);
  entry_matcher_->add_direct_meter(
      m_id, *meter_config, PI_METER_UNIT_BYTES, PI_METER_TYPE_COLOR_UNAWARE);
  auto entry_matcher = ::testing::MakeMatcher(entry_matcher_);

  EXPECT_CALL(*mock, table_default_action_set(t_id, entry_matcher));
  auto status = modify_entry(&entry);
  EXPECT_EQ(status.code(), Code::OK);

  EXPECT_CALL(*mock, table_default_action_get(t_id, _));
  p4v1::ReadResponse response;
  ASSERT_OK(read_table_entry(&entry, &response));
  const auto &entities = response.entities();
  const auto &read_entry =  entities.Get(0).table_entry();
  EXPECT_PROTO_EQ(read_entry, entry);
}


class IndirectMeterTest : public DeviceMgrTest  {
 protected:
  IndirectMeterTest() {
    m_id = pi_p4info_meter_id_from_name(p4info, "MeterA");
    m_size = pi_p4info_meter_get_size(p4info, m_id);
  }

  DeviceMgr::Status read_meter(p4v1::MeterEntry *meter_entry,
                               p4v1::ReadResponse *response) {
    p4v1::ReadRequest request;
    auto entity = request.add_entities();
    entity->unsafe_arena_set_allocated_meter_entry(meter_entry);
    auto status = mgr.read(request, response);
    entity->unsafe_arena_release_meter_entry();
    return status;
  }

  DeviceMgr::Status write_meter(p4v1::MeterEntry *meter_entry) {
    p4v1::WriteRequest request;
    auto update = request.add_updates();
    update->set_type(p4v1::Update::MODIFY);
    auto entity = update->mutable_entity();
    entity->unsafe_arena_set_allocated_meter_entry(meter_entry);
    auto status = mgr.write(request);
    entity->unsafe_arena_release_meter_entry();
    return status;
  }

  p4v1::MeterConfig make_meter_config() const {
    p4v1::MeterConfig config;
    config.set_cir(10);
    config.set_cburst(5);
    config.set_pir(100);
    config.set_pburst(250);
    return config;
  }

  void set_index(p4v1::MeterEntry *meter_entry, int index) const {
    auto *index_msg = meter_entry->mutable_index();
    index_msg->set_index(index);
  }

  pi_p4_id_t m_id{0};
  size_t m_size{0};
};

TEST_F(IndirectMeterTest, WriteAndRead) {
  int index = 66;
  p4v1::ReadResponse response;
  p4v1::MeterEntry meter_entry;
  meter_entry.set_meter_id(m_id);
  set_index(&meter_entry, index);
  auto meter_config = make_meter_config();
  meter_entry.mutable_config()->CopyFrom(meter_config);
  // meter type & unit as per the P4 program
  auto meter_matcher = CorrectMeterSpec(
      meter_config, PI_METER_UNIT_PACKETS, PI_METER_TYPE_COLOR_UNAWARE);
  EXPECT_CALL(*mock, meter_set(m_id, index, meter_matcher));
  {
    auto status = write_meter(&meter_entry);
    ASSERT_EQ(status.code(), Code::OK);
  }

  EXPECT_CALL(*mock, meter_read(m_id, index, _));
  {
    auto status = read_meter(&meter_entry, &response);
    ASSERT_EQ(status.code(), Code::OK);
  }
  const auto &entities = response.entities();
  ASSERT_EQ(1, entities.size());
  const auto &read_meter_entry = entities.Get(0).meter_entry();
  EXPECT_PROTO_EQ(read_meter_entry, meter_entry);
}

TEST_F(IndirectMeterTest, WriteAndReadDefault) {
  int index = 66;
  p4v1::ReadResponse response;
  p4v1::MeterEntry meter_entry;
  meter_entry.set_meter_id(m_id);
  set_index(&meter_entry, index);
  // meter type & unit as per the P4 program
  // default rates when no config provided (always "green")
  pi_meter_spec_t pi_meter_spec = {
    static_cast<uint64_t>(-1),
    static_cast<uint32_t>(-1),
    static_cast<uint64_t>(-1),
    static_cast<uint32_t>(-1),
    PI_METER_UNIT_PACKETS,
    PI_METER_TYPE_COLOR_UNAWARE
  };
  auto meter_matcher = CorrectMeterSpec(pi_meter_spec);
  EXPECT_CALL(*mock, meter_set(m_id, index, meter_matcher));
  {
    auto status = write_meter(&meter_entry);
    ASSERT_EQ(status.code(), Code::OK);
  }

  EXPECT_CALL(*mock, meter_read(m_id, index, _));
  {
    auto status = read_meter(&meter_entry, &response);
    ASSERT_EQ(status.code(), Code::OK);
  }
  const auto &entities = response.entities();
  ASSERT_EQ(1, entities.size());
  const auto &read_meter_entry = entities.Get(0).meter_entry();
  EXPECT_FALSE(read_meter_entry.has_config());
}

// when there is no index, all the meters in the array are set
TEST_F(IndirectMeterTest, WildcardWrite) {
  p4v1::MeterEntry meter_entry;
  meter_entry.set_meter_id(m_id);

  auto check_all = [this, &meter_entry]() {
    p4v1::ReadResponse response;
    p4v1::MeterEntry read_entry;
    read_entry.set_meter_id(m_id);
    EXPECT_CALL(*mock, meter_read(m_id, _, _)).Times(m_size);
    EXPECT_OK(read_meter(&read_entry, &response));
    const auto &entities = response.entities();
    ASSERT_EQ(m_size, static_cast<size_t>(entities.size()));
    for (size_t i = 0; i < m_size; i++) {
      auto expected_entry = meter_entry;
      set_index(&expected_entry, i);
      EXPECT_PROTO_EQ(entities.Get(i).meter_entry(), expected_entry);
    }
  };

  EXPECT_CALL(*mock, meter_set(m_id, _, _)).Times(2 * m_size);
  meter_entry.mutable_config()->CopyFrom(make_meter_config());
  EXPECT_OK(write_meter(&meter_entry));
  check_all();

  // no config: all the meters are reset to the default
  meter_entry.clear_config();
  EXPECT_OK(write_meter(&meter_entry));
  check_all();
}

TEST_F(IndirectMeterTest, WildcardWriteError) {
  p4v1::MeterEntry meter_entry;
  meter_entry.set_meter_id(m_id);
  meter_entry.mutable_config()->CopyFrom(make_meter_config());

  // the write stops at the first error
  EXPECT_CALL(*mock, meter_set(m_id, 0, _));
  EXPECT_CALL(*mock, meter_set(m_id, 1, _))
      .WillOnce(Return(PI_STATUS_TARGET_ERROR));
  EXPECT_EQ(write_meter(&meter_entry), OneExpectedError(Code::UNKNOWN));

  // direct meters can only be accessed with DirectMeterEntry
  meter_entry.set_meter_id(
      pi_p4info_meter_id_from_name(p4info, "ExactOne_meter"));
  EXPECT_EQ(write_meter(&meter_entry),
            OneExpectedError(Code::INVALID_ARGUMENT));
}

}  // namespace
}  // namespace testing
}  // namespace proto
}  // namespace pi
