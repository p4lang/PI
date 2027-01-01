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
#include <functional>
#include <vector>

#include "PI/int/pi_int.h"
#include "test_proto_fe_common.h"

namespace pi {
namespace proto {
namespace testing {
namespace {

using ::testing::_;
using ::testing::AtLeast;
using ::testing::AtMost;
using ::testing::ElementsAre;
using ::testing::InvokeWithoutArgs;
using ::testing::IsEmpty;
using ::testing::SizeIs;
using ::testing::Values;
using ::testing::WithParamInterface;

class ActionProfTest : public DeviceMgrTest, public WithParamInterface<PiActProfApiSupport> {
 protected:
    ActionProfTest() {
        action_prof_api_choice = GetParam();
        act_prof_id = pi_p4info_act_prof_id_from_name(p4info, "ActProfWS");
        max_group_size_p4info = pi_p4info_act_prof_max_grp_size(p4info, act_prof_id);
    }

    void set_action(p4v1::Action *action, const std::string &param_v) {
        auto a_id = pi_p4info_action_id_from_name(p4info, "actionA");
        action->set_action_id(a_id);
        auto param = action->add_params();
        param->set_param_id(pi_p4info_action_param_id_from_name(p4info, a_id, "param"));
        param->set_value(param_v);
    }

    p4v1::ActionProfileMember make_member(uint32_t member_id, const std::string &param_v = "") {
        p4v1::ActionProfileMember member;
        member.set_action_profile_id(act_prof_id);
        member.set_member_id(member_id);
        set_action(member.mutable_action(), param_v);
        return member;
    }

    DeviceMgr::Status write_member(p4v1::Update::Type type, p4v1::ActionProfileMember *member) {
        p4v1::WriteRequest request;
        auto update = request.add_updates();
        update->set_type(type);
        auto entity = update->mutable_entity();
        entity->unsafe_arena_set_allocated_action_profile_member(member);
        auto status = mgr.write(request);
        entity->unsafe_arena_release_action_profile_member();
        return status;
    }

    DeviceMgr::Status create_member(p4v1::ActionProfileMember *member) {
        return write_member(p4v1::Update::INSERT, member);
    }

    DeviceMgr::Status modify_member(p4v1::ActionProfileMember *member) {
        return write_member(p4v1::Update::MODIFY, member);
    }

    DeviceMgr::Status delete_member(p4v1::ActionProfileMember *member) {
        return write_member(p4v1::Update::DELETE, member);
    }

    void add_member_to_group(p4v1::ActionProfileGroup *group, uint32_t member_id, int weight = 1,
                             int watch_port = 0) {
        auto member = group->add_members();
        member->set_member_id(member_id);
        member->set_weight(weight);
        member->set_watch(watch_port);
    }

    void add_member_to_group_new(p4v1::ActionProfileGroup *group, uint32_t member_id, int weight,
                                 const std::optional<std::string> &watch_port) {
        auto member = group->add_members();
        member->set_member_id(member_id);
        member->set_weight(weight);
        if (watch_port) member->set_watch_port(*watch_port);
    }

    template <typename It>
    p4v1::ActionProfileGroup make_group(uint32_t group_id, It members_begin, It members_end) {
        p4v1::ActionProfileGroup group;
        group.set_action_profile_id(act_prof_id);
        group.set_group_id(group_id);
        for (auto it = members_begin; it != members_end; ++it) {
            auto member = group.add_members();
            member->set_member_id(*it);
            member->set_weight(1);
        }
        return group;
    }

    p4v1::ActionProfileGroup make_group(uint32_t group_id) {
        std::vector<uint32_t> members;
        return make_group(group_id, members.begin(), members.end());
    }

    DeviceMgr::Status write_group(p4v1::Update::Type type, p4v1::ActionProfileGroup *group) {
        p4v1::WriteRequest request;
        auto update = request.add_updates();
        update->set_type(type);
        auto entity = update->mutable_entity();
        entity->unsafe_arena_set_allocated_action_profile_group(group);
        auto status = mgr.write(request);
        entity->unsafe_arena_release_action_profile_group();
        return status;
    }

    DeviceMgr::Status create_group(p4v1::ActionProfileGroup *group) {
        return write_group(p4v1::Update::INSERT, group);
    }

    DeviceMgr::Status modify_group(p4v1::ActionProfileGroup *group) {
        return write_group(p4v1::Update::MODIFY, group);
    }

    DeviceMgr::Status delete_group(p4v1::ActionProfileGroup *group) {
        return write_group(p4v1::Update::DELETE, group);
    }

    pi_p4_id_t act_prof_id{0};
    size_t max_group_size_p4info{0};
};

TEST_P(ActionProfTest, Member) {
    auto a_id = pi_p4info_action_id_from_name(p4info, "actionA");
    uint32_t member_id_1 = 123, member_id_2 = 234;  // can be arbitrary
    std::string adata_1(6, '\x00');
    std::string adata_2(6, '\x11');
    auto ad_matcher_1 = CorrectActionData(a_id, adata_1);
    auto ad_matcher_2 = CorrectActionData(a_id, adata_2);

    // add one member
    auto member_1 = make_member(member_id_1, adata_1);
    EXPECT_CALL(*mock, action_prof_member_create(act_prof_id, ad_matcher_1, _));
    EXPECT_OK(create_member(&member_1));
    auto mbr_h_1 = mock->get_action_prof_handle();

    // modify member
    member_1 = make_member(member_id_1, adata_2);
    EXPECT_CALL(*mock, action_prof_member_modify(act_prof_id, mbr_h_1, ad_matcher_2));
    EXPECT_OK(modify_member(&member_1));

    // add another member
    auto member_2 = make_member(member_id_2, adata_2);
    EXPECT_CALL(*mock, action_prof_member_create(act_prof_id, ad_matcher_2, _));
    EXPECT_OK(create_member(&member_2));
    auto mbr_h_2 = mock->get_action_prof_handle();
    ASSERT_NE(mbr_h_1, mbr_h_2);

    // delete both members
    EXPECT_CALL(*mock, action_prof_member_delete(act_prof_id, mbr_h_1));
    EXPECT_OK(delete_member(&member_1));
    EXPECT_CALL(*mock, action_prof_member_delete(act_prof_id, mbr_h_2));
    EXPECT_OK(delete_member(&member_2));
}

TEST_P(ActionProfTest, CreateDupMemberId) {
    DeviceMgr::Status status;
    uint32_t member_id = 123;
    std::string adata(6, '\xcd');
    EXPECT_CALL(*mock, action_prof_member_create(act_prof_id, _, _)).Times(AtLeast(1));
    auto member = make_member(member_id, adata);
    EXPECT_OK(create_member(&member));
    EXPECT_EQ(create_member(&member), OneExpectedError(Code::ALREADY_EXISTS));
}

TEST_P(ActionProfTest, BadMemberId) {
    DeviceMgr::Status status;
    uint32_t member_id = 123;
    std::string adata(6, '\xcd');
    // in this test we do not expect any call to a mock method
    auto member = make_member(member_id, adata);
    // try to modify a member id which does not exist
    EXPECT_EQ(modify_member(&member), OneExpectedError(Code::NOT_FOUND));
    // try to delete a member id which does not exist
    EXPECT_EQ(delete_member(&member), OneExpectedError(Code::NOT_FOUND));
}

TEST_P(ActionProfTest, Group) {
    DeviceMgr::Status status;
    uint32_t group_id = 1000;
    uint32_t member_id_1 = 1, member_id_2 = 2;

    // create 2 members
    std::string adata(6, '\xcd');
    EXPECT_CALL(*mock, action_prof_member_create(act_prof_id, _, _)).Times(2);
    auto member_1 = make_member(member_id_1, adata);
    EXPECT_OK(create_member(&member_1));
    auto mbr_h_1 = mock->get_action_prof_handle();
    auto member_2 = make_member(member_id_2, adata);
    EXPECT_OK(create_member(&member_2));
    auto mbr_h_2 = mock->get_action_prof_handle();

    // create group with one member
    auto group = make_group(group_id);
    add_member_to_group(&group, member_id_1);
    EXPECT_CALL(*mock, action_prof_group_create(act_prof_id, _, _));
    if (GetParam() == PiActProfApiSupport_ADD_AND_REMOVE_MBR) {
        EXPECT_CALL_GROUP_ADD_MEMBER(*mock, act_prof_id, _, mbr_h_1);
    } else {
        EXPECT_CALL_GROUP_SET_MEMBERS(*mock, act_prof_id, _, ElementsAre(mbr_h_1),
                                      ElementsAre(true));
    }
    ASSERT_OK(create_group(&group));
    auto grp_h = mock->get_action_prof_handle();

    // add the same member
    //   * expect no call when using individual add / remove
    //   * expect same call when using set membership
    EXPECT_NO_CALL_GROUP_ADD_MEMBER(*mock);
    if (GetParam() != PiActProfApiSupport_ADD_AND_REMOVE_MBR) {
        EXPECT_CALL_GROUP_SET_MEMBERS(*mock, act_prof_id, _, ElementsAre(mbr_h_1),
                                      ElementsAre(true));
    }
    ASSERT_OK(modify_group(&group));

    // add a second member
    add_member_to_group(&group, member_id_2);
    if (GetParam() == PiActProfApiSupport_ADD_AND_REMOVE_MBR) {
        EXPECT_CALL_GROUP_ADD_MEMBER(*mock, act_prof_id, grp_h, mbr_h_2);
    } else {
        EXPECT_CALL_GROUP_SET_MEMBERS(*mock, act_prof_id, _, ElementsAre(mbr_h_1, mbr_h_2),
                                      ElementsAre(true, true));
    }
    ASSERT_OK(modify_group(&group));

    // remove one member
    group.clear_members();
    add_member_to_group(&group, member_id_2);
    if (GetParam() == PiActProfApiSupport_ADD_AND_REMOVE_MBR) {
        EXPECT_CALL_GROUP_REMOVE_MEMBER(*mock, act_prof_id, grp_h, mbr_h_1);
    } else {
        EXPECT_CALL_GROUP_SET_MEMBERS(*mock, act_prof_id, _, ElementsAre(mbr_h_2),
                                      ElementsAre(true));
    }
    ASSERT_OK(modify_group(&group));

    // delete group, which has one remaining member
    group.clear_members();  // not needed
    EXPECT_CALL(*mock, action_prof_group_delete(act_prof_id, grp_h));
    // we do not expect a call to remove_member or set_members, the target is
    // supposed to be able to handle removing non-empty groups
    EXPECT_NO_CALL_GROUP_REMOVE_MEMBER(*mock);
    EXPECT_NO_CALL_GROUP_SET_MEMBERS(*mock);
    ASSERT_OK(delete_group(&group));
}

TEST_P(ActionProfTest, Read) {
    uint32_t group_id = 1000;
    uint32_t member_id_1 = 1;

    // create 1 member
    std::string adata(6, '\xcd');
    EXPECT_CALL(*mock, action_prof_member_create(act_prof_id, _, _));
    auto member_1 = make_member(member_id_1, adata);
    EXPECT_OK(create_member(&member_1));

    auto mbr_h_1 = mock->get_action_prof_handle();

    // create group with one member
    auto group = make_group(group_id);
    add_member_to_group(&group, member_id_1);
    EXPECT_CALL(*mock, action_prof_group_create(act_prof_id, _, _));
    if (GetParam() == PiActProfApiSupport_ADD_AND_REMOVE_MBR) {
        EXPECT_CALL_GROUP_ADD_MEMBER(*mock, act_prof_id, _, mbr_h_1);
    } else {
        EXPECT_CALL_GROUP_SET_MEMBERS(*mock, act_prof_id, _, ElementsAre(mbr_h_1),
                                      ElementsAre(true));
    }
    ASSERT_OK(create_group(&group));

    EXPECT_CALL(*mock, action_prof_entries_fetch(act_prof_id, _)).Times(2);
    p4v1::ReadResponse response;
    p4v1::ReadRequest request;
    {
        auto entity = request.add_entities();
        auto member = entity->mutable_action_profile_member();
        member->set_action_profile_id(act_prof_id);
    }
    {
        auto entity = request.add_entities();
        auto group = entity->mutable_action_profile_group();
        group->set_action_profile_id(act_prof_id);
    }
    ASSERT_OK(mgr.read(request, &response));
    const auto &entities = response.entities();
    ASSERT_EQ(2, entities.size());
    EXPECT_PROTO_EQ(entities.Get(0).action_profile_member(), member_1);
}

TEST_P(ActionProfTest, ReadOne) {
    uint32_t group_id = 1000;
    uint32_t member_id_1 = 1;

    // create 1 member
    std::string adata(6, '\xcd');
    EXPECT_CALL(*mock, action_prof_member_create(act_prof_id, _, _));
    auto member_1 = make_member(member_id_1, adata);
    EXPECT_OK(create_member(&member_1));
    auto mbr_h_1 = mock->get_action_prof_handle();

    // create group with one member
    auto group = make_group(group_id);
    add_member_to_group(&group, member_id_1);
    EXPECT_CALL(*mock, action_prof_group_create(act_prof_id, _, _));
    if (GetParam() == PiActProfApiSupport_ADD_AND_REMOVE_MBR) {
        EXPECT_CALL_GROUP_ADD_MEMBER(*mock, act_prof_id, _, mbr_h_1);
    } else {
        EXPECT_CALL_GROUP_SET_MEMBERS(*mock, act_prof_id, _, ElementsAre(mbr_h_1),
                                      ElementsAre(true));
    }
    EXPECT_OK(create_group(&group));
    auto grp_h = mock->get_action_prof_handle();

    EXPECT_CALL(*mock, action_prof_member_fetch(act_prof_id, mbr_h_1, _));
    EXPECT_CALL(*mock, action_prof_group_fetch(act_prof_id, grp_h, _));
    p4v1::ReadResponse response;
    p4v1::ReadRequest request;
    {
        auto entity = request.add_entities();
        auto member = entity->mutable_action_profile_member();
        member->set_action_profile_id(act_prof_id);
        member->set_member_id(member_id_1);
    }
    {
        auto entity = request.add_entities();
        auto group = entity->mutable_action_profile_group();
        group->set_action_profile_id(act_prof_id);
        group->set_group_id(group_id);
    }
    ASSERT_OK(mgr.read(request, &response));
    const auto &entities = response.entities();
    ASSERT_EQ(2, entities.size());
    EXPECT_PROTO_EQ(entities.Get(0).action_profile_member(), member_1);
    EXPECT_PROTO_EQ(entities.Get(1).action_profile_group(), group);
}

TEST_P(ActionProfTest, CreateDupGroupId) {
    DeviceMgr::Status status;
    uint32_t group_id = 1000;
    auto group = make_group(group_id);
    EXPECT_CALL(*mock, action_prof_group_create(act_prof_id, _, _)).Times(AtLeast(1));
    if (GetParam() != PiActProfApiSupport_ADD_AND_REMOVE_MBR) {
        EXPECT_CALL_GROUP_SET_MEMBERS(*mock, act_prof_id, _, IsEmpty(), IsEmpty());
    }
    EXPECT_OK(create_group(&group));
    EXPECT_EQ(create_group(&group), OneExpectedError(Code::ALREADY_EXISTS));
}

TEST_P(ActionProfTest, BadGroupId) {
    DeviceMgr::Status status;
    uint32_t group_id = 1000;
    auto group = make_group(group_id);
    // in this test we do not expect any call to a mock method
    // try to modify a group id which does not exist
    EXPECT_EQ(modify_group(&group), OneExpectedError(Code::NOT_FOUND));
    // try to delete a group id which does not exist
    EXPECT_EQ(delete_group(&group), OneExpectedError(Code::NOT_FOUND));
}

TEST_P(ActionProfTest, AddBadMemberIdToGroup) {
    DeviceMgr::Status status;
    uint32_t group_id = 1000;
    uint32_t bad_member_id = 123;
    auto group = make_group(group_id);
    add_member_to_group(&group, bad_member_id);
    EXPECT_CALL(*mock, action_prof_group_create(_, _, _));
    EXPECT_NO_CALL_GROUP_ADD_MEMBER(*mock);
    EXPECT_NO_CALL_GROUP_SET_MEMBERS(*mock);
    EXPECT_EQ(create_group(&group), OneExpectedError(Code::NOT_FOUND));
}

TEST_P(ActionProfTest, InvalidMemberWeight) {
    DeviceMgr::Status status;
    uint32_t group_id = 1000;
    uint32_t member_id = 1;

    // create 1 member
    std::string adata(6, '\xcd');
    EXPECT_CALL(*mock, action_prof_member_create(_, _, _));
    auto member = make_member(member_id, adata);
    EXPECT_OK(create_member(&member));

    EXPECT_CALL(*mock, action_prof_group_create(_, _, _));
    EXPECT_NO_CALL_GROUP_ADD_MEMBER(*mock);
    EXPECT_NO_CALL_GROUP_SET_MEMBERS(*mock);
    auto group = make_group(group_id);
    add_member_to_group(&group, member_id, 0);
    EXPECT_EQ(create_group(&group),
              OneExpectedError(Code::INVALID_ARGUMENT, "weight must be a positive integer value"));
}

TEST_P(ActionProfTest, MemberWeights) {
    DeviceMgr::Status status;
    uint32_t group_id = 1000;
    uint32_t member_id = 1;

    // create 1 member
    std::string adata(6, '\xcd');
    EXPECT_CALL(*mock, action_prof_member_create(_, _, _));
    auto member = make_member(member_id, adata);
    EXPECT_OK(create_member(&member));

    // we are creating a group with a single member with weight 3
    // this will cause 2 new copies of the member to be created and both members
    // will be added to the group
    EXPECT_CALL(*mock, action_prof_member_create(_, _, _)).Times(2);
    EXPECT_CALL(*mock, action_prof_group_create(_, _, _));
    if (GetParam() == PiActProfApiSupport_ADD_AND_REMOVE_MBR) {
        EXPECT_CALL_GROUP_ADD_MEMBER(*mock, act_prof_id, _, _).Times(3);
    } else {
        EXPECT_CALL_GROUP_SET_MEMBERS(*mock, act_prof_id, _, SizeIs(3), SizeIs(3));
    }
    auto group = make_group(group_id);
    add_member_to_group(&group, member_id, 3);
    EXPECT_OK(create_group(&group));

    // read group and check contents
    EXPECT_CALL(*mock, action_prof_entries_fetch(act_prof_id, _));
    p4v1::ReadResponse response;
    p4v1::ReadRequest request;
    {
        auto entity = request.add_entities();
        auto group = entity->mutable_action_profile_group();
        group->set_action_profile_id(act_prof_id);
    }
    ASSERT_OK(mgr.read(request, &response));
    const auto &entities = response.entities();
    ASSERT_EQ(1, entities.size());
    EXPECT_PROTO_EQ(entities.Get(0).action_profile_group(), group);

    // change the weight to 2, this should cause one of the member copies to be
    // removed from the group and the member copy should also be deleted, since it
    // is not used anymore
    if (GetParam() == PiActProfApiSupport_ADD_AND_REMOVE_MBR) {
        EXPECT_CALL_GROUP_REMOVE_MEMBER(*mock, act_prof_id, _, _);
    } else {
        EXPECT_CALL_GROUP_SET_MEMBERS(*mock, act_prof_id, _, SizeIs(2), SizeIs(2));
    }
    EXPECT_CALL(*mock, action_prof_member_delete(_, _));
    group.clear_members();
    add_member_to_group(&group, member_id, 2);
    EXPECT_OK(modify_group(&group));

    // delete group, this should cause another member copy to be deleted
    // we do not expect a call to remove_member or set_members, the target is
    // supposed to be able to handle removing non-empty groups
    EXPECT_NO_CALL_GROUP_REMOVE_MEMBER(*mock);
    EXPECT_NO_CALL_GROUP_SET_MEMBERS(*mock);
    EXPECT_CALL(*mock, action_prof_member_delete(_, _));
    EXPECT_CALL(*mock, action_prof_group_delete(act_prof_id, _));
    EXPECT_OK(delete_group(&group));
}

TEST_P(ActionProfTest, MemberWatchPort) {
    DeviceMgr::Status status;
    uint32_t group_id = 1000;
    uint32_t member_id = 1;

    // create 1 member
    std::string adata(6, '\xcd');
    EXPECT_CALL(*mock, action_prof_member_create(_, _, _));
    auto member = make_member(member_id, adata);
    EXPECT_OK(create_member(&member));

    int weight = 2;
    int watch_port = 7;
    EXPECT_CALL(*mock, action_prof_member_create(_, _, _)).Times(weight - 1);
    EXPECT_CALL(*mock, action_prof_group_create(_, _, _));
    if (GetParam() == PiActProfApiSupport_ADD_AND_REMOVE_MBR) {
        EXPECT_CALL_GROUP_ADD_MEMBER(*mock, act_prof_id, _, _).Times(weight);
    } else {
        EXPECT_CALL_GROUP_SET_MEMBERS(*mock, act_prof_id, _, _, ElementsAre(true, true));
    }
    auto group = make_group(group_id);
    add_member_to_group(&group, member_id, weight, watch_port);
    EXPECT_OK(create_group(&group));

    // read group and check contents
    EXPECT_CALL(*mock, action_prof_entries_fetch(act_prof_id, _));
    p4v1::ReadResponse response;
    p4v1::ReadRequest request;
    {
        auto entity = request.add_entities();
        auto group = entity->mutable_action_profile_group();
        group->set_action_profile_id(act_prof_id);
    }
    ASSERT_OK(mgr.read(request, &response));
    const auto &entities = response.entities();
    ASSERT_EQ(1, entities.size());
    EXPECT_PROTO_EQ(entities.Get(0).action_profile_group(), group);

    std::chrono::milliseconds timeout(200);
    CallCountTracker tracker_deactivate;
    CallCountTracker tracker_activate;

    // std::ref is required otherwise gmock tries to make a copy of the object,
    // which is not possible because of the mutex member.
    EXPECT_CALL(*mock, action_prof_group_deactivate_member(act_prof_id, _, _))
        .WillRepeatedly(InvokeWithoutArgs(std::ref(tracker_deactivate)));
    EXPECT_CALL(*mock, action_prof_group_activate_member(act_prof_id, _, _))
        .WillRepeatedly(InvokeWithoutArgs(std::ref(tracker_activate)));

    // bring port down
    EXPECT_EQ(mock->port_status_set(watch_port, PI_PORT_STATUS_DOWN), PI_STATUS_SUCCESS);
    EXPECT_TRUE(tracker_deactivate.wait_for(weight, timeout))
        << "Missing calls to deactivate member";

    // bring port back up
    EXPECT_EQ(mock->port_status_set(watch_port, PI_PORT_STATUS_UP), PI_STATUS_SUCCESS);
    EXPECT_TRUE(tracker_activate.wait_for(weight, timeout)) << "Missing calls to activate member";

    // change watch port and bring it down
    watch_port = 4;
    EXPECT_EQ(mock->port_status_set(watch_port, PI_PORT_STATUS_DOWN), PI_STATUS_SUCCESS);
    ASSERT_TRUE(tracker_activate.check_none(timeout)) << "Expected no call to activate member";
    ASSERT_TRUE(tracker_deactivate.check_none(timeout)) << "Expected no call to deactivate member";

    if (GetParam() != PiActProfApiSupport_ADD_AND_REMOVE_MBR) {
        EXPECT_CALL_GROUP_SET_MEMBERS(*mock, act_prof_id, _, _, ElementsAre(false, false));
    }
    group.clear_members();
    add_member_to_group(&group, member_id, weight, watch_port);
    EXPECT_OK(modify_group(&group));

    if (GetParam() == PiActProfApiSupport_ADD_AND_REMOVE_MBR) {
        EXPECT_TRUE(tracker_deactivate.wait_for(weight, timeout))
            << "Missing calls to deactivate member";
    }
    ASSERT_TRUE(tracker_activate.check_none(timeout)) << "Expected no call to activate member";
    ASSERT_TRUE(tracker_deactivate.check_none(timeout)) << "Expected no call to deactivate member";
}

// exact copy of MemberWatchPort above, but uses the "watch_port" field (bytes)
// instead of the deprecated "watch" file (int32)
// TODO(antonin): avoid duplication
TEST_P(ActionProfTest, MemberWatchPortBytes) {
    DeviceMgr::Status status;
    uint32_t group_id = 1000;
    uint32_t member_id = 1;

    // create 1 member
    std::string adata(6, '\xcd');
    EXPECT_CALL(*mock, action_prof_member_create(_, _, _));
    auto member = make_member(member_id, adata);
    EXPECT_OK(create_member(&member));

    int weight = 2;
    int watch_port = 7;
    std::string watch_port_str("\x07");
    EXPECT_CALL(*mock, action_prof_member_create(_, _, _)).Times(weight - 1);
    EXPECT_CALL(*mock, action_prof_group_create(_, _, _));
    if (GetParam() == PiActProfApiSupport_ADD_AND_REMOVE_MBR) {
        EXPECT_CALL_GROUP_ADD_MEMBER(*mock, act_prof_id, _, _).Times(weight);
    } else {
        EXPECT_CALL_GROUP_SET_MEMBERS(*mock, act_prof_id, _, _, ElementsAre(true, true));
    }
    auto group = make_group(group_id);
    add_member_to_group_new(&group, member_id, weight, watch_port_str);
    EXPECT_OK(create_group(&group));

    // read group and check contents
    EXPECT_CALL(*mock, action_prof_entries_fetch(act_prof_id, _));
    p4v1::ReadResponse response;
    p4v1::ReadRequest request;
    {
        auto entity = request.add_entities();
        auto group = entity->mutable_action_profile_group();
        group->set_action_profile_id(act_prof_id);
    }
    ASSERT_OK(mgr.read(request, &response));
    const auto &entities = response.entities();
    ASSERT_EQ(1, entities.size());
    EXPECT_PROTO_EQ(entities.Get(0).action_profile_group(), group);

    std::chrono::milliseconds timeout(200);
    CallCountTracker tracker_deactivate;
    CallCountTracker tracker_activate;

    // std::ref is required otherwise gmock tries to make a copy of the object,
    // which is not possible because of the mutex member.
    EXPECT_CALL(*mock, action_prof_group_deactivate_member(act_prof_id, _, _))
        .WillRepeatedly(InvokeWithoutArgs(std::ref(tracker_deactivate)));
    EXPECT_CALL(*mock, action_prof_group_activate_member(act_prof_id, _, _))
        .WillRepeatedly(InvokeWithoutArgs(std::ref(tracker_activate)));

    // bring port down
    EXPECT_EQ(mock->port_status_set(watch_port, PI_PORT_STATUS_DOWN), PI_STATUS_SUCCESS);
    EXPECT_TRUE(tracker_deactivate.wait_for(weight, timeout))
        << "Missing calls to deactivate member";

    // bring port back up
    EXPECT_EQ(mock->port_status_set(watch_port, PI_PORT_STATUS_UP), PI_STATUS_SUCCESS);
    EXPECT_TRUE(tracker_activate.wait_for(weight, timeout)) << "Missing calls to activate member";

    // change watch port and bring it down
    watch_port = 4;
    watch_port_str = "\x04";
    EXPECT_EQ(mock->port_status_set(watch_port, PI_PORT_STATUS_DOWN), PI_STATUS_SUCCESS);
    ASSERT_TRUE(tracker_activate.check_none(timeout)) << "Expected no call to activate member";
    ASSERT_TRUE(tracker_deactivate.check_none(timeout)) << "Expected no call to deactivate member";

    if (GetParam() != PiActProfApiSupport_ADD_AND_REMOVE_MBR) {
        EXPECT_CALL_GROUP_SET_MEMBERS(*mock, act_prof_id, _, _, ElementsAre(false, false));
    }
    group.clear_members();
    add_member_to_group_new(&group, member_id, weight, watch_port_str);
    EXPECT_OK(modify_group(&group));

    if (GetParam() == PiActProfApiSupport_ADD_AND_REMOVE_MBR) {
        EXPECT_TRUE(tracker_deactivate.wait_for(weight, timeout))
            << "Missing calls to deactivate member";
    }
    ASSERT_TRUE(tracker_activate.check_none(timeout)) << "Expected no call to activate member";
    ASSERT_TRUE(tracker_deactivate.check_none(timeout)) << "Expected no call to deactivate member";
}

TEST_P(ActionProfTest, InvalidActionProfId) {
    DeviceMgr::Status status;
    uint32_t member_id = 123;
    std::string adata(6, '\xcd');
    auto member = make_member(member_id, adata);
    auto check_bad_status_write = [this, &member](pi_p4_id_t bad_id) {
        member.set_action_profile_id(bad_id);
        auto status = create_member(&member);
        EXPECT_EQ(status, OneExpectedError(Code::INVALID_ARGUMENT, invalid_p4_id_error_str));
    };
    auto check_bad_status_read = [this](pi_p4_id_t bad_id) {
        p4v1::ReadResponse response;
        p4v1::Entity entity;
        auto member = entity.mutable_action_profile_member();
        member->set_action_profile_id(bad_id);
        auto status = mgr.read_one(entity, &response);
        ASSERT_EQ(status.code(), Code::INVALID_ARGUMENT);
        EXPECT_EQ(status.message(), invalid_p4_id_error_str);
    };
    // 0, aka missing id
    check_bad_status_write(0);
    // correct resource type id, bad index
    {
        auto bad_id = pi_make_act_prof_id(0);
        while (pi_p4info_is_valid_id(p4info, bad_id)) bad_id++;
        check_bad_status_write(bad_id);
        check_bad_status_read(bad_id);
    }
    // invalid resource type id
    {
        auto bad_id = static_cast<pi_p4_id_t>(0xff << 24);
        check_bad_status_write(bad_id);
        check_bad_status_read(bad_id);
    }
}

TEST_P(ActionProfTest, InvalidActionId) {
    DeviceMgr::Status status;
    uint32_t member_id = 123;
    std::string adata(6, '\xcd');
    auto member = make_member(member_id, adata);
    auto check_bad_status_write = [this, &member](pi_p4_id_t bad_id,
                                                  const char *msg = invalid_p4_id_error_str) {
        auto action = member.mutable_action();
        action->set_action_id(bad_id);
        auto status = create_member(&member);
        EXPECT_EQ(status, OneExpectedError(Code::INVALID_ARGUMENT, msg));
    };
    check_bad_status_write(0);
    // correct resource type id, bad index
    {
        auto bad_id = pi_make_action_id(0);
        while (pi_p4info_is_valid_id(p4info, bad_id)) bad_id++;
        check_bad_status_write(bad_id);
    }
    // invalid resource type id
    {
        auto bad_id = static_cast<pi_p4_id_t>(0xff << 24);
        check_bad_status_write(bad_id);
    }
    {
        auto bad_id = pi_p4info_action_id_from_name(p4info, "actionC");
        check_bad_status_write(bad_id, "Invalid action for action profile");
    }
}

TEST_P(ActionProfTest, InvalidMaxSize) {
    {
        uint32_t group_id = 1000;
        auto group = make_group(group_id);
        group.set_max_size(max_group_size_p4info);
        EXPECT_CALL(*mock, action_prof_group_create(_, _, _));
        if (GetParam() != PiActProfApiSupport_ADD_AND_REMOVE_MBR) {
            // empty member set
            EXPECT_CALL_GROUP_SET_MEMBERS(*mock, act_prof_id, _, IsEmpty(), IsEmpty());
        }
        EXPECT_OK(create_group(&group));
    }
    {
        uint32_t group_id = 1001;
        auto group = make_group(group_id);
        group.set_max_size(max_group_size_p4info + 1);
        EXPECT_EQ(create_group(&group), OneExpectedError(Code::INVALID_ARGUMENT));
    }
}

TEST_P(ActionProfTest, MaxSizeExceeded) {
    uint32_t group_id = 1000;
    std::string adata(6, '\xcd');
    std::vector<uint32_t> members(max_group_size_p4info + 1);
    int n = 1;
    std::generate(members.begin(), members.end(), [&n]() { return n++; });

    EXPECT_CALL(*mock, action_prof_member_create(act_prof_id, _, _)).Times(members.size());
    for (auto member_id : members) {
        auto member = make_member(member_id, adata);
        EXPECT_OK(create_member(&member));
    }

    auto group = make_group(group_id, members.begin(), members.end());
    EXPECT_CALL(*mock, action_prof_group_create(_, _, _));
    EXPECT_EQ(create_group(&group), OneExpectedError(Code::RESOURCE_EXHAUSTED));
}

TEST_P(ActionProfTest, DuplicateMemberIds) {
    uint32_t group_id = 1000, member_id = 1;
    std::string adata(6, '\xcd');

    EXPECT_CALL(*mock, action_prof_member_create(act_prof_id, _, _));
    auto member = make_member(member_id, adata);
    EXPECT_OK(create_member(&member));

    auto group = make_group(group_id);
    add_member_to_group(&group, member_id);
    add_member_to_group(&group, member_id);
    EXPECT_CALL(*mock, action_prof_group_create(_, _, _)).Times(AtMost(1));
    EXPECT_EQ(create_group(&group), OneExpectedError(Code::INVALID_ARGUMENT));
}

TEST_P(ActionProfTest, MaxSizeModify) {
    DeviceMgr::Status status;
    auto act_prof_id = pi_p4info_act_prof_id_from_name(p4info, "ActProfWS");
    uint32_t group_id = 1000;
    uint32_t member_id_1 = 1, member_id_2 = 2;

    // create 2 members
    std::string adata(6, '\xcd');
    EXPECT_CALL(*mock, action_prof_member_create(act_prof_id, _, _)).Times(2);
    auto member_1 = make_member(member_id_1, adata);
    EXPECT_OK(create_member(&member_1));
    auto member_2 = make_member(member_id_2, adata);
    EXPECT_OK(create_member(&member_2));

    // create group with one member
    auto group = make_group(group_id);
    group.set_max_size(10);
    add_member_to_group(&group, member_id_1);

    EXPECT_CALL(*mock, action_prof_group_create(act_prof_id, _, _));
    if (GetParam() == PiActProfApiSupport_ADD_AND_REMOVE_MBR) {
        EXPECT_CALL_GROUP_ADD_MEMBER(*mock, act_prof_id, _, _);
    } else {
        EXPECT_CALL_GROUP_SET_MEMBERS(*mock, act_prof_id, _, _, _);
    }
    EXPECT_OK(create_group(&group));

    // try to modify size
    group.set_max_size(20);
    add_member_to_group(&group, member_id_2);
    EXPECT_EQ(modify_group(&group),
              OneExpectedError(Code::INVALID_ARGUMENT, "Cannot change group max_size"));
}

INSTANTIATE_TEST_SUITE_P(ActionProfPiApis, ActionProfTest,
                         Values(PiActProfApiSupport_SET_MBRS,
                                PiActProfApiSupport_ADD_AND_REMOVE_MBR, PiActProfApiSupport_BOTH));

}  // namespace
}  // namespace testing
}  // namespace proto
}  // namespace pi
