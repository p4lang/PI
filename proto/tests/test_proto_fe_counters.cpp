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

class DirectCounterTest : public ExactOneTest {
 protected:
    DirectCounterTest() : ExactOneTest("ExactOne", "header_test.field32") {
        c_id = pi_p4info_counter_id_from_name(p4info, "ExactOne_counter");
    }

    // sends a read request for a DirectCounterEntry; returns the RPC status
    DeviceMgr::Status read_counter(p4v1::DirectCounterEntry *direct_counter_entry,
                                   p4v1::ReadResponse *response) {
        p4v1::ReadRequest request;
        auto entity = request.add_entities();
        entity->unsafe_arena_set_allocated_direct_counter_entry(direct_counter_entry);
        auto status = mgr.read(request, response);
        entity->unsafe_arena_release_direct_counter_entry();
        return status;
    }

    DeviceMgr::Status write_counter(p4v1::DirectCounterEntry *direct_counter_entry) {
        p4v1::WriteRequest request;
        auto update = request.add_updates();
        update->set_type(p4v1::Update::MODIFY);
        auto entity = update->mutable_entity();
        entity->unsafe_arena_set_allocated_direct_counter_entry(direct_counter_entry);
        auto status = mgr.write(request);
        entity->unsafe_arena_release_direct_counter_entry();
        return status;
    }

    p4v1::DirectCounterEntry make_counter_entry(const p4v1::TableEntry *entry) {
        p4v1::DirectCounterEntry direct_counter_entry;
        if (entry) direct_counter_entry.mutable_table_entry()->CopyFrom(*entry);
        return direct_counter_entry;
    }

    pi_p4_id_t c_id;
};

TEST_F(DirectCounterTest, WriteAndRead) {
    std::string mf("\xaa\xbb\xcc\xdd", 4);
    std::string adata(6, '\xcd');
    auto entry = make_entry(mf, adata);
    auto mk_matcher = CorrectMatchKey(t_id, mf);
    auto entry_matcher = CorrectTableEntryDirect(a_id, adata);
    EXPECT_CALL(*mock, table_entry_add(t_id, mk_matcher, entry_matcher, _));
    ASSERT_OK(add_entry(&entry));
    auto entry_h = mock->get_table_entry_handle();

    auto counter_entry = make_counter_entry(&entry);
    auto *counter_data = counter_entry.mutable_data();
    counter_data->set_packet_count(3);
    // check packets, but not bytes, as per P4 program (packet-only counter)
    auto counter_matcher = CorrectCounterData(*counter_data, false, true);
    EXPECT_CALL(*mock, counter_write_direct(c_id, entry_h, counter_matcher));
    ASSERT_OK(write_counter(&counter_entry));

    // read with DirectCounterEntry
    EXPECT_CALL(*mock, counter_read_direct(c_id, entry_h, _, _));
    {
        p4v1::ReadResponse response;
        auto status = read_counter(&counter_entry, &response);
        ASSERT_EQ(status.code(), Code::OK);
        const auto &entities = response.entities();
        ASSERT_EQ(1, entities.size());
        const auto &read_entry = entities.Get(0).direct_counter_entry();
        EXPECT_PROTO_EQ(read_entry.table_entry(), entry);
        EXPECT_EQ(read_entry.data().byte_count(), 0);
        EXPECT_EQ(read_entry.data().packet_count(), 3);
    }

    // read with TableEntry
    EXPECT_CALL(*mock, table_entries_fetch(t_id, _));
    {
        p4v1::ReadResponse response;
        p4v1::Entity entity;
        auto table_entry = entity.mutable_table_entry();
        table_entry->set_table_id(t_id);
        table_entry->mutable_counter_data();
        auto status = mgr.read_one(entity, &response);

        ASSERT_EQ(status.code(), Code::OK);
        const auto &entities = response.entities();
        ASSERT_EQ(1, entities.size());
        const auto &read_entry = entities.Get(0).table_entry();
        EXPECT_EQ(read_entry.counter_data().byte_count(), 0);
        EXPECT_EQ(read_entry.counter_data().packet_count(), 3);
    }
}

TEST_F(DirectCounterTest, InvalidTableEntry) {
    std::string mf("\xaa\xbb\xcc\xdd", 4);
    std::string adata(6, '\xcd');
    auto entry = make_entry(mf, adata);
    auto mk_matcher = CorrectMatchKey(t_id, mf);
    auto entry_matcher = CorrectTableEntryDirect(a_id, adata);
    EXPECT_CALL(*mock, table_entry_add(t_id, mk_matcher, entry_matcher, _));
    ASSERT_OK(add_entry(&entry));

    std::string mf_1("\xaa\xbb\xcc\xee", 4);
    auto entry_1 = make_entry(mf_1, adata);
    auto counter_entry = make_counter_entry(&entry_1);
    {
        p4v1::ReadResponse response;
        auto status = read_counter(&counter_entry, &response);
        EXPECT_EQ(status.code(), Code::INVALID_ARGUMENT);
    }
}

TEST_F(DirectCounterTest, ReadAllFromTable) {
    std::string mf("\xaa\xbb\xcc\xdd", 4);
    std::string adata(6, '\xcd');
    auto entry = make_entry(mf, adata);
    auto counter_data = entry.mutable_counter_data();
    counter_data->set_packet_count(3);

    auto mk_matcher = CorrectMatchKey(t_id, mf);
    auto *entry_matcher_ = new TableEntryMatcher_Direct(a_id, adata);
    // check packets, but not bytes, as per P4 program (packet-only counter)
    entry_matcher_->add_direct_counter(c_id, *counter_data, false, true);
    auto entry_matcher = ::testing::MakeMatcher(entry_matcher_);
    EXPECT_CALL(*mock, table_entry_add(t_id, mk_matcher, entry_matcher, _));
    ASSERT_OK(add_entry(&entry));

    EXPECT_CALL(*mock, table_entries_fetch(t_id, _));
    {
        p4v1::ReadResponse response;
        p4v1::DirectCounterEntry counter_entry;
        counter_entry.mutable_table_entry()->set_table_id(entry.table_id());
        EXPECT_OK(read_counter(&counter_entry, &response));

        const auto &entities = response.entities();
        ASSERT_EQ(1, entities.size());
        const auto &read_entry = entities.Get(0).direct_counter_entry();
        EXPECT_EQ(read_entry.data().byte_count(), 0);
        EXPECT_EQ(read_entry.data().packet_count(), 3);
    }
}

TEST_F(DirectCounterTest, MissingTableEntry) {
    p4v1::ReadResponse response;
    p4v1::DirectCounterEntry counter_entry;
    auto status = read_counter(&counter_entry, &response);
    EXPECT_EQ(status.code(), Code::INVALID_ARGUMENT);
}

// TODO(antonin)
TEST_F(DirectCounterTest, ReadAll) {
    p4v1::ReadResponse response;
    p4v1::DirectCounterEntry counter_entry;
    counter_entry.mutable_table_entry();
    auto status = read_counter(&counter_entry, &response);
    EXPECT_EQ(status.code(), Code::UNIMPLEMENTED);
}

TEST_F(DirectCounterTest, WriteInTableEntry) {
    std::string mf("\xaa\xbb\xcc\xdd", 4);
    std::string adata(6, '\xcd');
    auto entry = make_entry(mf, adata);
    auto counter_data = entry.mutable_counter_data();
    counter_data->set_packet_count(3);

    auto mk_matcher = CorrectMatchKey(t_id, mf);
    auto *entry_matcher_ = new TableEntryMatcher_Direct(a_id, adata);
    // check packets, but not bytes, as per P4 program (packet-only counter)
    entry_matcher_->add_direct_counter(c_id, *counter_data, false, true);
    auto entry_matcher = ::testing::MakeMatcher(entry_matcher_);

    EXPECT_CALL(*mock, table_entry_add(t_id, mk_matcher, entry_matcher, _));
    auto status = add_entry(&entry);
    EXPECT_EQ(status.code(), Code::OK);
}

// default entry direct counter access with DirectCounterEntry message
TEST_F(DirectCounterTest, DefaultEntry) {
    std::string adata(6, '\xcd');
    auto entry = make_entry(std::nullopt, adata);
    entry.set_is_default_action(true);
    auto counter_entry = make_counter_entry(&entry);
    auto *counter_data = counter_entry.mutable_data();
    counter_data->set_packet_count(3);

    auto counter_matcher = CorrectCounterData(*counter_data, false, true);
    EXPECT_CALL(*mock,
                counter_write_direct(c_id, DummySwitchMock::defaultEntryHandle, counter_matcher));
    ASSERT_OK(write_counter(&counter_entry));

    EXPECT_CALL(*mock, counter_read_direct(c_id, DummySwitchMock::defaultEntryHandle, _, _));
    p4v1::ReadResponse response;
    ASSERT_OK(read_counter(&counter_entry, &response));
    const auto &entities = response.entities();
    const auto &read_entry = entities.Get(0).direct_counter_entry();
    EXPECT_PROTO_EQ(read_entry, counter_entry);
}

// default entry direct counter access with TableEntry message
TEST_F(DirectCounterTest, WriteInTableEntryDefault) {
    std::string adata(6, '\xcd');
    auto entry = make_entry(std::nullopt, adata);
    entry.set_is_default_action(true);
    auto counter_data = entry.mutable_counter_data();
    counter_data->set_packet_count(3);

    auto *entry_matcher_ = new TableEntryMatcher_Direct(a_id, adata);
    entry_matcher_->add_direct_counter(c_id, *counter_data, false, true);
    auto entry_matcher = ::testing::MakeMatcher(entry_matcher_);

    EXPECT_CALL(*mock, table_default_action_set(t_id, entry_matcher));
    auto status = modify_entry(&entry);
    EXPECT_EQ(status.code(), Code::OK);

    EXPECT_CALL(*mock, table_default_action_get(t_id, _));
    p4v1::ReadResponse response;
    ASSERT_OK(read_table_entry(&entry, &response));
    const auto &entities = response.entities();
    const auto &read_entry = entities.Get(0).table_entry();
    EXPECT_PROTO_EQ(read_entry, entry);
}

class IndirectCounterTest : public DeviceMgrTest {
 protected:
    IndirectCounterTest() {
        c_id = pi_p4info_counter_id_from_name(p4info, "CounterA");
        c_size = pi_p4info_counter_get_size(p4info, c_id);
    }

    // sends a read request for a CounterEntry; returns the RPC status
    DeviceMgr::Status read_counter(p4v1::CounterEntry *counter_entry,
                                   p4v1::ReadResponse *response) {
        p4v1::ReadRequest request;
        auto entity = request.add_entities();
        entity->unsafe_arena_set_allocated_counter_entry(counter_entry);
        auto status = mgr.read(request, response);
        entity->unsafe_arena_release_counter_entry();
        return status;
    }

    DeviceMgr::Status write_counter(p4v1::CounterEntry *counter_entry) {
        p4v1::WriteRequest request;
        auto update = request.add_updates();
        update->set_type(p4v1::Update::MODIFY);
        auto entity = update->mutable_entity();
        entity->unsafe_arena_set_allocated_counter_entry(counter_entry);
        auto status = mgr.write(request);
        entity->unsafe_arena_release_counter_entry();
        return status;
    }

    void set_index(p4v1::CounterEntry *counter_entry, int index) const {
        auto *index_msg = counter_entry->mutable_index();
        index_msg->set_index(index);
    }

    pi_p4_id_t c_id{0};
    size_t c_size{0};
};

TEST_F(IndirectCounterTest, WriteAndRead) {
    int index = 66;
    p4v1::ReadResponse response;
    p4v1::CounterEntry counter_entry;
    counter_entry.set_counter_id(c_id);
    set_index(&counter_entry, index);
    auto *counter_data = counter_entry.mutable_data();
    counter_data->set_packet_count(3);
    // check packets, but not bytes, as per P4 program (packet-only counter)
    auto counter_matcher = CorrectCounterData(*counter_data, false, true);
    EXPECT_CALL(*mock, counter_write(c_id, index, counter_matcher));
    {
        auto status = write_counter(&counter_entry);
        ASSERT_EQ(status.code(), Code::OK);
    }

    EXPECT_CALL(*mock, counter_read(c_id, index, _, _));
    {
        auto status = read_counter(&counter_entry, &response);
        ASSERT_EQ(status.code(), Code::OK);
    }
    const auto &entities = response.entities();
    ASSERT_EQ(1, entities.size());
    const auto &read_counter_entry = entities.Get(0).counter_entry();
    EXPECT_EQ(read_counter_entry.counter_id(), c_id);
    EXPECT_EQ(read_counter_entry.data().byte_count(), 0);
    EXPECT_EQ(read_counter_entry.data().packet_count(), 3);
}

TEST_F(IndirectCounterTest, ReadAll) {
    p4v1::ReadResponse response;
    p4v1::CounterEntry counter_entry;
    counter_entry.set_counter_id(c_id);

    // TODO(antonin): match index?
    EXPECT_CALL(*mock, counter_read(c_id, _, _, _)).Times(c_size);
    auto status = read_counter(&counter_entry, &response);
    ASSERT_EQ(status.code(), Code::OK);
    const auto &entities = response.entities();
    ASSERT_EQ(c_size, static_cast<size_t>(entities.size()));
    auto counter_data = counter_entry.mutable_data();
    counter_data->set_byte_count(0);
    counter_data->set_packet_count(0);
    for (size_t i = 0; i < c_size; i++) {
        const auto &entry = entities.Get(i).counter_entry();
        set_index(&counter_entry, i);
        EXPECT_PROTO_EQ(entry, counter_entry);
    }
}

}  // namespace
}  // namespace testing
}  // namespace proto
}  // namespace pi
