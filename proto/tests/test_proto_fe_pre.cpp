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

#include <algorithm>
#include <iterator>
#include <vector>

#include "test_proto_fe_common.h"

namespace pi {
namespace proto {
namespace testing {
namespace {

using ::testing::_;
using ::testing::AnyNumber;
using ::testing::DoDefault;
using ::testing::ElementsAre;
using ::testing::Return;

template <typename Entry, Entry *(::p4v1::PacketReplicationEngineEntry::*Accessor)(),
          // NOLINTNEXTLINE(runtime/casting)
          const Entry &(::p4v1::PacketReplicationEngineEntry::*ConstAccessor)() const>
class PRETestBase : public DeviceMgrTest {
 protected:
    DeviceMgr::Status create_entry(const Entry &entry) {
        return write_entry(entry, p4v1::Update::INSERT);
    }

    DeviceMgr::Status modify_entry(const Entry &entry) {
        return write_entry(entry, p4v1::Update::MODIFY);
    }

    DeviceMgr::Status delete_entry(const Entry &entry) {
        return write_entry(entry, p4v1::Update::DELETE);
    }

    struct ReplicaMgr {
        explicit ReplicaMgr(Entry *entry) : entry(entry) {}

        ReplicaMgr &push_back(int32_t port, int32_t rid) {
            auto r = entry->add_replicas();
            r->set_egress_port(port);
            r->set_instance(rid);
            return *this;
        }

        ReplicaMgr &push_back(std::string port, int32_t rid) {
            auto r = entry->add_replicas();
            r->set_port(port);
            r->set_instance(rid);
            return *this;
        }

        void pop_back() { entry->mutable_replicas()->RemoveLast(); }

        Entry *entry;
    };

    DeviceMgr::Status read_entry(const Entry &entry, Entry *read_entry) {
        p4v1::ReadRequest request;
        p4v1::ReadResponse response;
        auto *entity = request.add_entities();
        auto *pre_entry = entity->mutable_packet_replication_engine_entry();
        (pre_entry->*Accessor)()->CopyFrom(entry);
        auto status = mgr.read(request, &response);
        if (status.code() == Code::OK) {
            const auto &entities = response.entities();
            assert(entities.size() == 1);
            const auto &read_pre_entity = entities.Get(0).packet_replication_engine_entry();
            read_entry->CopyFrom((read_pre_entity.*ConstAccessor)());
        }
        return status;
    }

    template <typename Fn, typename OutputIt>
    DeviceMgr::Status read_and_sort_entries(Fn fn, OutputIt out_begin, OutputIt out_end,
                                            int *num_entries) {
        p4v1::ReadRequest request;
        p4v1::ReadResponse response;
        auto *entity = request.add_entities();
        auto *pre_entry = entity->mutable_packet_replication_engine_entry();
        // initialize oneof, default value corresponds to wildcard read
        (pre_entry->*Accessor)();
        auto status = mgr.read(request, &response);
        if (status.code() == Code::OK) {
            const auto &entities = response.entities();
            assert(std::distance(out_begin, out_end) >= entities.size());
            std::transform(entities.begin(), entities.end(), out_begin, [](const p4v1::Entity &e) {
                return (e.packet_replication_engine_entry().*ConstAccessor)();
            });
            std::sort(out_begin, out_begin + entities.size(), fn);
            *num_entries = entities.size();
        }
        return status;
    }

 private:
    DeviceMgr::Status write_entry(const Entry &entry, p4v1::Update::Type type) {
        p4v1::WriteRequest request;
        auto *update = request.add_updates();
        update->set_type(type);
        auto *entity = update->mutable_entity();
        auto *pre_entry = entity->mutable_packet_replication_engine_entry();
        (pre_entry->*Accessor)()->CopyFrom(entry);
        return mgr.write(request);
    }
};

class PREMulticastTest
    : public PRETestBase<::p4v1::MulticastGroupEntry,
                         &::p4v1::PacketReplicationEngineEntry::mutable_multicast_group_entry,
                         &::p4v1::PacketReplicationEngineEntry::multicast_group_entry> {
 protected:
    using GroupEntry = ::p4v1::MulticastGroupEntry;

    DeviceMgr::Status create_group(const GroupEntry &group) { return create_entry(group); }

    DeviceMgr::Status modify_group(const GroupEntry &group) { return modify_entry(group); }

    DeviceMgr::Status delete_group(const GroupEntry &group) { return delete_entry(group); }
};

TEST_F(PREMulticastTest, Write) {
    int32_t group_id = 66;
    GroupEntry group;
    group.set_multicast_group_id(group_id);
    int32_t port1 = 1, rid1 = 1, port2 = 2, rid2 = 2;
    ReplicaMgr replicas(&group);
    replicas.push_back(port1, rid1).push_back(port2, rid2);
    EXPECT_CALL(*mock, mc_grp_create(group_id, _));
    EXPECT_CALL(*mock, mc_node_create(rid1, ElementsAre(port1), _));
    EXPECT_CALL(*mock, mc_node_create(rid2, ElementsAre(port2), _));
    EXPECT_CALL(*mock, mc_grp_attach_node(_, _)).Times(2);
    ASSERT_OK(create_group(group));
    auto grp_h = mock->get_mc_grp_handle();

    int32_t port3 = 3, rid3 = rid1, port4 = 4, rid4 = 4;
    replicas.push_back(port3, rid3).push_back(port4, rid4);
    EXPECT_CALL(*mock, mc_node_modify(_, ElementsAre(port1, port3)));
    EXPECT_CALL(*mock, mc_node_create(rid4, ElementsAre(port4), _));
    EXPECT_CALL(*mock, mc_grp_attach_node(grp_h, _));
    ASSERT_OK(modify_group(group));
    auto node_h = mock->get_mc_node_handle();  // rid4

    replicas.pop_back();
    EXPECT_CALL(*mock, mc_grp_detach_node(grp_h, node_h));
    EXPECT_CALL(*mock, mc_node_delete(node_h));
    ASSERT_OK(modify_group(group));

    EXPECT_CALL(*mock, mc_grp_detach_node(grp_h, _)).Times(2);
    EXPECT_CALL(*mock, mc_node_delete(_)).Times(2);
    EXPECT_CALL(*mock, mc_grp_delete(grp_h));
    ASSERT_OK(delete_group(group));
}

TEST_F(PREMulticastTest, WriteStringPorts) {
    int32_t group_id = 66;
    GroupEntry group;
    group.set_multicast_group_id(group_id);
    int32_t port1 = 1, rid1 = 1, port2 = 2, rid2 = 2;
    std::string port1string = "\1", port2string = "\2";
    ReplicaMgr replicas(&group);
    replicas.push_back(port1string, rid1).push_back(port2string, rid2);
    EXPECT_CALL(*mock, mc_grp_create(group_id, _));
    EXPECT_CALL(*mock, mc_node_create(rid1, ElementsAre(port1), _));
    EXPECT_CALL(*mock, mc_node_create(rid2, ElementsAre(port2), _));
    EXPECT_CALL(*mock, mc_grp_attach_node(_, _)).Times(2);
    ASSERT_OK(create_group(group));
    auto grp_h = mock->get_mc_grp_handle();

    int32_t port3 = 3, rid3 = rid1, port4 = 4, rid4 = 4;
    std::string port3string = "\3", port4string = "\4";
    replicas.push_back(port3string, rid3).push_back(port4string, rid4);
    EXPECT_CALL(*mock, mc_node_modify(_, ElementsAre(port1, port3)));
    EXPECT_CALL(*mock, mc_node_create(rid4, ElementsAre(port4), _));
    EXPECT_CALL(*mock, mc_grp_attach_node(grp_h, _));
    ASSERT_OK(modify_group(group));
    auto node_h = mock->get_mc_node_handle();  // rid4

    replicas.pop_back();
    EXPECT_CALL(*mock, mc_grp_detach_node(grp_h, node_h));
    EXPECT_CALL(*mock, mc_node_delete(node_h));
    ASSERT_OK(modify_group(group));

    EXPECT_CALL(*mock, mc_grp_detach_node(grp_h, _)).Times(2);
    EXPECT_CALL(*mock, mc_node_delete(_)).Times(2);
    EXPECT_CALL(*mock, mc_grp_delete(grp_h));
    ASSERT_OK(delete_group(group));
}

TEST_F(PREMulticastTest, Duplicates) {
    int32_t group_id = 66;
    GroupEntry group;
    group.set_multicast_group_id(group_id);
    int32_t port1 = 1, rid1 = 1, port2 = port1, rid2 = rid1;
    ReplicaMgr replicas(&group);
    ;
    replicas.push_back(port1, rid1).push_back(port2, rid2);
    auto status = create_group(group);
    EXPECT_EQ(status, OneExpectedError(Code::INVALID_ARGUMENT));
}

TEST_F(PREMulticastTest, InvalidId) {
    int32_t group_id = 0;
    GroupEntry group;
    group.set_multicast_group_id(group_id);
    int32_t port1 = 1, rid1 = 1;
    ReplicaMgr replicas(&group);
    ;
    replicas.push_back(port1, rid1);
    auto status = create_group(group);
    EXPECT_EQ(status, OneExpectedError(Code::INVALID_ARGUMENT));
}

TEST_F(PREMulticastTest, Read) {
    int32_t group_id1 = 66, group_id2 = 7;
    GroupEntry group1, group2;
    group1.set_multicast_group_id(group_id1);
    group2.set_multicast_group_id(group_id2);
    int32_t port1 = 1, rid1 = 1, port2 = 1, rid2 = 2, port3 = 2, rid3 = 2;
    {
        ReplicaMgr replicas(&group1);
        replicas.push_back(port1, rid1).push_back(port2, rid2).push_back(port3, rid3);
    }
    {
        ReplicaMgr replicas(&group2);
        replicas.push_back(port1, rid1);
    }
    EXPECT_CALL(*mock, mc_grp_create(_, _)).Times(2);
    EXPECT_CALL(*mock, mc_node_create(_, _, _)).Times(3);
    EXPECT_CALL(*mock, mc_grp_attach_node(_, _)).Times(3);
    ASSERT_OK(create_group(group1));
    ASSERT_OK(create_group(group2));

    {  // read one
        GroupEntry entry;
        ASSERT_OK(read_entry(group1, &entry));
        EXPECT_PROTO_EQ_AS_SET(entry, group1);
    }
    {  // wildcard read
        std::vector<GroupEntry> entries(2);
        int num_read;
        ASSERT_OK(read_and_sort_entries(
            [](const GroupEntry &e1, const GroupEntry &e2) {
                return e1.multicast_group_id() < e2.multicast_group_id();
            },
            entries.begin(), entries.end(), &num_read));
        EXPECT_EQ(num_read, 2);
    }
}

// The DeviceMgr implementation of P4Runtime creates multicast groups to
// implement clone sessions. These groups created "internally" should not be
// included in wildcard reads.
TEST_F(PREMulticastTest, ReadExcludeGroupsFromCloneSessions) {
    int32_t group_id = 66;
    GroupEntry group;
    group.set_multicast_group_id(group_id);
    int32_t port1 = 1, rid1 = 1;
    {
        ReplicaMgr replicas(&group);
        replicas.push_back(port1, rid1);
    }

    int32_t session_id = 7;
    ::p4v1::CloneSessionEntry session;
    session.set_session_id(session_id);
    int32_t port2 = 2, rid2 = 2;
    // ReplicaMgr is defined for MulticastGroupEntry but not CloneSessionEntry in
    // this scope.
    {
        auto r = session.add_replicas();
        r->set_egress_port(port2);
        r->set_instance(rid2);
    }

    EXPECT_CALL(*mock, mc_grp_create(_, _)).Times(AnyNumber());
    EXPECT_CALL(*mock, mc_node_create(_, _, _)).Times(AnyNumber());
    EXPECT_CALL(*mock, mc_grp_attach_node(_, _)).Times(AnyNumber());
    EXPECT_CALL(*mock, clone_session_set(session_id, CorrectCloneSessionConfig(session)));

    ASSERT_OK(create_group(group));
    // create_session not available in this scope.
    // TODO(antonin): refactor test code to make this test case simpler to write
    // if possible.
    {
        p4v1::WriteRequest request;
        auto *update = request.add_updates();
        update->set_type(p4v1::Update::INSERT);
        auto *entity = update->mutable_entity();
        auto *pre_entry = entity->mutable_packet_replication_engine_entry();
        pre_entry->mutable_clone_session_entry()->CopyFrom(session);
        ASSERT_OK(mgr.write(request));
    }

    {  // wildcard read for multicast groups
        std::vector<GroupEntry> entries(2);
        int num_read;
        ASSERT_OK(read_and_sort_entries(
            [](const GroupEntry &e1, const GroupEntry &e2) {
                return e1.multicast_group_id() < e2.multicast_group_id();
            },
            entries.begin(), entries.end(), &num_read));
        // the multicast group created to implement the clone session should not be
        // included.
        EXPECT_EQ(num_read, 1);
    }
}

TEST_F(PREMulticastTest, GroupCreateError) {
    int32_t group_id = 66;
    GroupEntry group;
    group.set_multicast_group_id(group_id);
    int32_t port1 = 1, rid1 = 1, port2 = 2, rid2 = 2;
    ReplicaMgr replicas(&group);
    replicas.push_back(port1, rid1).push_back(port2, rid2);

    EXPECT_CALL(*mock, mc_grp_create(group_id, _));
    // simulate error on second call to mc_node_create
    EXPECT_CALL(*mock, mc_node_create(_, _, _))
        .WillOnce(DoDefault())
        .WillOnce(Return(PI_STATUS_TARGET_ERROR));
    EXPECT_CALL(*mock, mc_grp_attach_node(_, _));

    // we expect the following calls for cleanup:
    EXPECT_CALL(*mock, mc_grp_detach_node(_, _));
    EXPECT_CALL(*mock, mc_node_delete(_));
    EXPECT_CALL(*mock, mc_grp_delete(_));

    EXPECT_EQ(create_group(group), OneExpectedError(Code::UNKNOWN));

    // we should be able to create the same group without issue
    EXPECT_CALL(*mock, mc_grp_create(group_id, _));
    EXPECT_CALL(*mock, mc_node_create(_, _, _)).Times(2);
    EXPECT_CALL(*mock, mc_grp_attach_node(_, _)).Times(2);
    EXPECT_OK(create_group(group));
}

class PRECloningTest
    : public PRETestBase<::p4v1::CloneSessionEntry,
                         &::p4v1::PacketReplicationEngineEntry::mutable_clone_session_entry,
                         &::p4v1::PacketReplicationEngineEntry::clone_session_entry> {
 protected:
    using SessionEntry = ::p4v1::CloneSessionEntry;

    DeviceMgr::Status create_session(const SessionEntry &session) { return create_entry(session); }

    DeviceMgr::Status modify_session(const SessionEntry &session) { return modify_entry(session); }

    DeviceMgr::Status delete_session(const SessionEntry &session) { return delete_entry(session); }
};

TEST_F(PRECloningTest, Write) {
    int32_t session_id = 66;
    SessionEntry session;
    session.set_session_id(session_id);
    int32_t port1 = 1, port2 = 2, rid = 1;
    ReplicaMgr replicas(&session);
    replicas.push_back(port1, rid).push_back(port2, rid);
    EXPECT_CALL(*mock, mc_grp_create(_, _));
    EXPECT_CALL(*mock, mc_node_create(rid, ElementsAre(port1, port2), _));
    EXPECT_CALL(*mock, mc_grp_attach_node(_, _));
    EXPECT_CALL(*mock, clone_session_set(session_id, CorrectCloneSessionConfig(session)));
    ASSERT_OK(create_session(session));
    auto grp_h = mock->get_mc_grp_handle();

    replicas.pop_back();
    EXPECT_CALL(*mock, mc_node_modify(_, ElementsAre(port1)));
    ASSERT_OK(modify_session(session));

    EXPECT_CALL(*mock, mc_grp_detach_node(grp_h, _));
    EXPECT_CALL(*mock, mc_node_delete(_));
    EXPECT_CALL(*mock, mc_grp_delete(grp_h));
    EXPECT_CALL(*mock, clone_session_reset(session_id));
    ASSERT_OK(delete_session(session));
}

TEST_F(PRECloningTest, ModifyConfig) {
    int32_t session_id = 66;
    SessionEntry session;
    session.set_session_id(session_id);
    int32_t port1 = 1, port2 = 2, rid = 1;
    ReplicaMgr replicas(&session);
    replicas.push_back(port1, rid).push_back(port2, rid);
    session.set_packet_length_bytes(1000);
    EXPECT_CALL(*mock, mc_grp_create(_, _));
    EXPECT_CALL(*mock, mc_node_create(rid, ElementsAre(port1, port2), _));
    EXPECT_CALL(*mock, mc_grp_attach_node(_, _));
    EXPECT_CALL(*mock, clone_session_set(session_id, CorrectCloneSessionConfig(session)));
    ASSERT_OK(create_session(session));

    session.set_packet_length_bytes(2000);
    // no mc_* calls because the set of replicas did not change, only the
    // packet_length_bytes field.
    EXPECT_CALL(*mock, clone_session_set(session_id, CorrectCloneSessionConfig(session)));
    ASSERT_OK(modify_session(session));
}

TEST_F(PRECloningTest, InvalidId) {
    int32_t session_id = 0;
    SessionEntry session;
    session.set_session_id(session_id);
    int32_t port1 = 1, rid1 = 1;
    ReplicaMgr replicas(&session);
    ;
    replicas.push_back(port1, rid1);
    auto status = create_session(session);
    EXPECT_EQ(status, OneExpectedError(Code::INVALID_ARGUMENT));
}

TEST_F(PRECloningTest, Read) {
    int32_t session_id1 = 66, session_id2 = 7;
    SessionEntry session1, session2;
    session1.set_session_id(session_id1);
    session2.set_session_id(session_id2);
    int32_t port1 = 1, rid1 = 1, port2 = 1, rid2 = 2, port3 = 2, rid3 = 2;
    {
        ReplicaMgr replicas(&session1);
        replicas.push_back(port1, rid1).push_back(port2, rid2).push_back(port3, rid3);
    }
    {
        ReplicaMgr replicas(&session2);
        replicas.push_back(port1, rid1);
    }
    EXPECT_CALL(*mock, mc_grp_create(_, _)).Times(2);
    EXPECT_CALL(*mock, mc_node_create(_, _, _)).Times(3);
    EXPECT_CALL(*mock, mc_grp_attach_node(_, _)).Times(3);
    EXPECT_CALL(*mock, clone_session_set(_, _)).Times(2);
    ASSERT_OK(create_session(session1));
    ASSERT_OK(create_session(session2));

    {  // read one
        SessionEntry entry;
        ASSERT_OK(read_entry(session1, &entry));
        EXPECT_PROTO_EQ_AS_SET(entry, session1);
    }
    {  // wildcard read
        std::vector<SessionEntry> entries(2);
        int num_read;
        ASSERT_OK(read_and_sort_entries(
            [](const SessionEntry &e1, const SessionEntry &e2) {
                return e1.session_id() < e2.session_id();
            },
            entries.begin(), entries.end(), &num_read));
        EXPECT_EQ(num_read, 2);
    }
}

}  // namespace
}  // namespace testing
}  // namespace proto
}  // namespace pi
