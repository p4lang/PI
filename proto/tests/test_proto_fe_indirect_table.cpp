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

#include <atomic>
#include <functional>
#include <iterator>
#include <thread>
#include <vector>

#include "src/report_error.h"
#include "test_proto_fe_common.h"

namespace pi {
namespace proto {
namespace testing {
namespace {

using ::testing::_;
using ::testing::AtLeast;
using ::testing::InvokeWithoutArgs;
using ::testing::Return;
using ::testing::SizeIs;
using ::testing::Values;
using ::testing::WithParamInterface;

class MatchTableIndirectTest : public DeviceMgrTest,
                               public WithParamInterface<PiActProfApiSupport> {
 protected:
    // a constructor that doesn't use GetParam()
    // This is meant as a convenience for subclasses that do no want to be
    // value-parameterized (and use TEST_F instead of TEST_P).
    explicit MatchTableIndirectTest(PiActProfApiSupport choice) {
        action_prof_api_choice = choice;
        t_id = pi_p4info_table_id_from_name(p4info, "IndirectWS");
        act_prof_id = pi_p4info_act_prof_id_from_name(p4info, "ActProfWS");
        a_id = pi_p4info_action_id_from_name(p4info, "actionA");
    }

    MatchTableIndirectTest() : MatchTableIndirectTest(GetParam()) {}

    void set_action(p4v1::Action *action, const std::string &param_v) {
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

    void create_member(uint32_t member_id, const std::string &param_v) {
        EXPECT_CALL(*mock, action_prof_member_create(act_prof_id, _, _));
        auto member = make_member(member_id, param_v);
        p4v1::WriteRequest request;
        auto update = request.add_updates();
        update->set_type(p4v1::Update::INSERT);
        auto entity = update->mutable_entity();
        entity->unsafe_arena_set_allocated_action_profile_member(&member);
        auto status = mgr.write(request);
        entity->unsafe_arena_release_action_profile_member();
        EXPECT_EQ(status.code(), Code::OK);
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

    // create a group which includes the provided members
    template <typename It>
    void create_group(uint32_t group_id, It members_begin, It members_end) {
        auto num_members = std::distance(members_begin, members_end);
        EXPECT_CALL(*mock, action_prof_group_create(act_prof_id, _, _));
        if (GetParam() == PiActProfApiSupport_ADD_AND_REMOVE_MBR) {
            EXPECT_CALL_GROUP_ADD_MEMBER(*mock, act_prof_id, _, _).Times(num_members);
        } else {
            EXPECT_CALL_GROUP_SET_MEMBERS(*mock, act_prof_id, _, SizeIs(num_members),
                                          SizeIs(num_members));
        }
        auto group = make_group(group_id, members_begin, members_end);
        p4v1::WriteRequest request;
        auto update = request.add_updates();
        update->set_type(p4v1::Update::INSERT);
        auto entity = update->mutable_entity();
        entity->unsafe_arena_set_allocated_action_profile_group(&group);
        auto status = mgr.write(request);
        entity->unsafe_arena_release_action_profile_group();
        EXPECT_OK(status);
    }

    void create_group(uint32_t group_id, uint32_t member_id) {
        create_group(group_id, &member_id, (&member_id) + 1);
    }

    p4v1::TableEntry make_indirect_entry_to_member(const std::string &mf_v, uint32_t member_id) {
        return make_indirect_entry_common(mf_v, member_id, false);
    }

    p4v1::TableEntry make_indirect_entry_to_group(const std::string &mf_v, uint32_t group_id) {
        return make_indirect_entry_common(mf_v, group_id, true);
    }

    template <typename It>
    p4v1::TableEntry make_indirect_entry_one_shot(const std::optional<std::string> &mf_v,
                                                  It params_begin, It params_end, int weight = 1,
                                                  int watch_port = 0) {
        p4v1::TableEntry table_entry;
        auto t_id = pi_p4info_table_id_from_name(p4info, "IndirectWS");
        table_entry.set_table_id(t_id);
        if (mf_v) {
            auto mf = table_entry.add_match();
            mf->set_field_id(
                pi_p4info_table_match_field_id_from_name(p4info, t_id, "header_test.field32"));
            auto mf_exact = mf->mutable_exact();
            mf_exact->set_value(*mf_v);
        }
        auto entry = table_entry.mutable_action();
        auto ap_action_set = entry->mutable_action_profile_action_set();
        for (auto param_it = params_begin; param_it != params_end; param_it++) {
            auto ap_action = ap_action_set->add_action_profile_actions();
            set_action(ap_action->mutable_action(), *param_it);
            ap_action->set_weight(weight);
            ap_action->set_watch(watch_port);
        }
        return table_entry;
    }

    template <typename It>
    p4v1::TableEntry make_indirect_entry_one_shot_new(
        const std::optional<std::string> &mf_v, It params_begin, It params_end, int weight,
        const std::optional<std::string> &watch_port) {
        p4v1::TableEntry table_entry;
        auto t_id = pi_p4info_table_id_from_name(p4info, "IndirectWS");
        table_entry.set_table_id(t_id);
        if (mf_v) {
            auto mf = table_entry.add_match();
            mf->set_field_id(
                pi_p4info_table_match_field_id_from_name(p4info, t_id, "header_test.field32"));
            auto mf_exact = mf->mutable_exact();
            mf_exact->set_value(*mf_v);
        }
        auto entry = table_entry.mutable_action();
        auto ap_action_set = entry->mutable_action_profile_action_set();
        for (auto param_it = params_begin; param_it != params_end; param_it++) {
            auto ap_action = ap_action_set->add_action_profile_actions();
            set_action(ap_action->mutable_action(), *param_it);
            ap_action->set_weight(weight);
            if (watch_port) ap_action->set_watch_port(*watch_port);
        }
        return table_entry;
    }

    template <typename It>
    DeviceMgr::Status add_indirect_entry_one_shot(p4v1::TableEntry *entry, It params_begin,
                                                  It params_end, int weight = 1,
                                                  bool activate = true) {
        std::chrono::milliseconds timeout(200);
        CallCountTracker tracker_deactivate;
        CallCountTracker tracker_activate;

        // std::ref is required otherwise gmock tries to make a copy of the object,
        // which is not possible because of the mutex member.
        EXPECT_CALL(*mock, action_prof_group_deactivate_member(act_prof_id, _, _))
            .WillRepeatedly(InvokeWithoutArgs(std::ref(tracker_deactivate)));
        EXPECT_CALL(*mock, action_prof_group_activate_member(act_prof_id, _, _))
            .WillRepeatedly(InvokeWithoutArgs(std::ref(tracker_activate)));

        for (auto param_it = params_begin; param_it != params_end; param_it++) {
            auto ad_matcher = CorrectActionData(a_id, *param_it);
            EXPECT_CALL(*mock, action_prof_member_create(act_prof_id, ad_matcher, _)).Times(weight);
        }
        auto params_size = static_cast<size_t>(std::distance(params_begin, params_end));
        EXPECT_CALL(*mock, action_prof_group_create(act_prof_id, params_size, _));
        if (GetParam() == PiActProfApiSupport_ADD_AND_REMOVE_MBR) {
            EXPECT_CALL_GROUP_ADD_MEMBER(*mock, act_prof_id, _, _).Times(params_size * weight);
        } else {
            std::vector<bool> activate_(params_size * weight, activate);
            EXPECT_CALL_GROUP_SET_MEMBERS(*mock, act_prof_id, _, _, activate_);
        }
        EXPECT_CALL(*mock, table_entry_add(t_id, _, _, _));
        RETURN_IF_ERROR(add_entry(entry));

        if (GetParam() == PiActProfApiSupport_ADD_AND_REMOVE_MBR && !activate) {
            EXPECT_TRUE(tracker_deactivate.wait_for(params_size * weight, timeout))
                << "Missing calls to deactivate member";
        }

        RETURN_OK_STATUS();
    }

    pi_p4_id_t t_id;
    pi_p4_id_t act_prof_id;
    pi_p4_id_t a_id;

 private:
    p4v1::TableEntry make_indirect_entry_common(const std::string &mf_v, uint32_t indirect_id,
                                                bool is_group) {
        p4v1::TableEntry table_entry;
        auto t_id = pi_p4info_table_id_from_name(p4info, "IndirectWS");
        table_entry.set_table_id(t_id);
        auto mf = table_entry.add_match();
        mf->set_field_id(
            pi_p4info_table_match_field_id_from_name(p4info, t_id, "header_test.field32"));
        auto mf_exact = mf->mutable_exact();
        mf_exact->set_value(mf_v);
        auto entry = table_entry.mutable_action();
        if (is_group)
            entry->set_action_profile_group_id(indirect_id);
        else
            entry->set_action_profile_member_id(indirect_id);
        return table_entry;
    }
};

TEST_P(MatchTableIndirectTest, Member) {
    uint32_t member_id = 123;
    std::string mf("\xaa\xbb\xcc\xdd", 4);
    std::string adata(6, '\xcd');
    create_member(member_id, adata);
    auto mbr_h = mock->get_action_prof_handle();
    auto mk_matcher = CorrectMatchKey(t_id, mf);
    auto entry_matcher = CorrectTableEntryIndirect(mbr_h);
    EXPECT_CALL(*mock, table_entry_add(t_id, mk_matcher, entry_matcher, _));
    auto entry = make_indirect_entry_to_member(mf, member_id);
    auto status = add_entry(&entry);
    ASSERT_EQ(status.code(), Code::OK);

    EXPECT_CALL(*mock, table_entries_fetch(t_id, _));
    p4v1::ReadResponse response;
    p4v1::Entity entity;
    auto table_entry = entity.mutable_table_entry();
    table_entry->set_table_id(t_id);
    status = mgr.read_one(entity, &response);
    ASSERT_EQ(status.code(), Code::OK);
    const auto &entities = response.entities();
    ASSERT_EQ(1, entities.size());
    EXPECT_PROTO_EQ(entities.Get(0).table_entry(), entry);
}

TEST_P(MatchTableIndirectTest, Group) {
    uint32_t member_id = 123;
    uint32_t group_id = 1000;
    std::string mf("\xaa\xbb\xcc\xdd", 4);
    std::string adata(6, '\xcd');
    create_member(member_id, adata);
    create_group(group_id, member_id);
    auto grp_h = mock->get_action_prof_handle();
    auto mk_matcher = CorrectMatchKey(t_id, mf);
    auto entry_matcher = CorrectTableEntryIndirect(grp_h);
    EXPECT_CALL(*mock, table_entry_add(t_id, mk_matcher, entry_matcher, _));
    auto entry = make_indirect_entry_to_group(mf, group_id);
    auto status = add_entry(&entry);
    ASSERT_EQ(status.code(), Code::OK);

    EXPECT_CALL(*mock, table_entries_fetch(t_id, _));
    p4v1::ReadResponse response;
    p4v1::Entity entity;
    auto table_entry = entity.mutable_table_entry();
    table_entry->set_table_id(t_id);
    status = mgr.read_one(entity, &response);
    ASSERT_EQ(status.code(), Code::OK);
    const auto &entities = response.entities();
    ASSERT_EQ(1, entities.size());
    EXPECT_PROTO_EQ(entities.Get(0).table_entry(), entry);
}

TEST_P(MatchTableIndirectTest, OneShotInsertAndRead) {
    std::string mf("\xaa\xbb\xcc\xdd", 4);
    std::vector<std::string> params;
    params.emplace_back(6, '\x01');
    params.emplace_back(6, '\x02');
    auto entry = make_indirect_entry_one_shot(mf, params.begin(), params.end());
    ASSERT_OK(add_indirect_entry_one_shot(&entry, params.begin(), params.end()));

    EXPECT_CALL(*mock, table_entries_fetch(t_id, _));
    EXPECT_CALL(*mock, action_prof_entries_fetch(act_prof_id, _));

    p4v1::ReadResponse response;
    ASSERT_OK(read_table_entries(t_id, &response));
    const auto &entities = response.entities();
    ASSERT_EQ(1, entities.size());
    EXPECT_PROTO_EQ(entities.Get(0).table_entry(), entry);
}

TEST_P(MatchTableIndirectTest, OneShotInsertAndModify) {
    std::string mf("\xaa\xbb\xcc\xdd", 4);
    std::vector<std::string> params;
    params.emplace_back(6, '\x01');
    params.emplace_back(6, '\x02');
    auto entry_1 = make_indirect_entry_one_shot(mf, params.begin(), params.end());
    ASSERT_OK(add_indirect_entry_one_shot(&entry_1, params.begin(), params.end()));

    EXPECT_CALL(*mock, action_prof_group_delete(act_prof_id, _));
    EXPECT_CALL(*mock, action_prof_member_delete(act_prof_id, _)).Times(params.size());

    params.pop_back();
    EXPECT_CALL(*mock, action_prof_member_create(act_prof_id, _, _)).Times(params.size());
    EXPECT_CALL(*mock, action_prof_group_create(act_prof_id, params.size(), _));
    if (GetParam() == PiActProfApiSupport_ADD_AND_REMOVE_MBR) {
        EXPECT_CALL_GROUP_ADD_MEMBER(*mock, act_prof_id, _, _).Times(params.size());
    } else {
        EXPECT_CALL_GROUP_SET_MEMBERS(*mock, act_prof_id, _, SizeIs(params.size()),
                                      SizeIs(params.size()));
    }
    EXPECT_CALL(*mock, table_entry_modify_wkey(t_id, _, _));

    auto entry_2 = make_indirect_entry_one_shot(mf, params.begin(), params.end());
    EXPECT_OK(modify_entry(&entry_2));
}

TEST_P(MatchTableIndirectTest, OneShotInsertAndDelete) {
    std::string mf("\xaa\xbb\xcc\xdd", 4);
    std::vector<std::string> params;
    params.emplace_back(6, '\x01');
    params.emplace_back(6, '\x02');
    auto entry = make_indirect_entry_one_shot(mf, params.begin(), params.end());
    ASSERT_OK(add_indirect_entry_one_shot(&entry, params.begin(), params.end()));

    EXPECT_CALL(*mock, action_prof_group_delete(act_prof_id, _));
    EXPECT_CALL(*mock, action_prof_member_delete(act_prof_id, _)).Times(params.size());
    EXPECT_CALL(*mock, table_entry_delete_wkey(t_id, _));

    EXPECT_OK(remove_entry(&entry));
}

TEST_P(MatchTableIndirectTest, OneShotInvalidActionWeight) {
    std::string mf("\xaa\xbb\xcc\xdd", 4);
    std::vector<std::string> params;
    params.emplace_back(6, '\x01');
    params.emplace_back(6, '\x02');
    auto entry = make_indirect_entry_one_shot(mf, params.begin(), params.end(), 0);
    EXPECT_EQ(add_entry(&entry),
              OneExpectedError(Code::INVALID_ARGUMENT, "weight must be a positive integer value"));
}

TEST_P(MatchTableIndirectTest, OneShotWeights) {
    std::string mf("\xaa\xbb\xcc\xdd", 4);
    std::vector<std::string> params;
    params.emplace_back(6, '\x01');
    params.emplace_back(6, '\x02');
    auto entry = make_indirect_entry_one_shot(mf, params.begin(), params.end(), 2);
    ASSERT_OK(add_indirect_entry_one_shot(&entry, params.begin(), params.end(), 2));

    EXPECT_CALL(*mock, table_entries_fetch(t_id, _));
    EXPECT_CALL(*mock, action_prof_entries_fetch(act_prof_id, _));

    p4v1::ReadResponse response;
    ASSERT_OK(read_table_entries(t_id, &response));
    const auto &entities = response.entities();
    ASSERT_EQ(1, entities.size());
    EXPECT_PROTO_EQ(entities.Get(0).table_entry(), entry);
}

TEST_P(MatchTableIndirectTest, OneShotWatchPort) {
    std::string mf("\xaa\xbb\xcc\xdd", 4);
    std::vector<std::string> params;
    params.emplace_back(6, '\x01');
    params.emplace_back(6, '\x02');
    int weight = 2;
    int watch_port = 7;

    auto entry = make_indirect_entry_one_shot(mf, params.begin(), params.end(), weight, watch_port);
    ASSERT_OK(add_indirect_entry_one_shot(&entry, params.begin(), params.end(), weight,
                                          true /* activate */));

    EXPECT_CALL(*mock, table_entries_fetch(t_id, _));
    EXPECT_CALL(*mock, action_prof_entries_fetch(act_prof_id, _));

    p4v1::ReadResponse response;
    ASSERT_OK(read_table_entries(t_id, &response));
    const auto &entities = response.entities();
    ASSERT_EQ(1, entities.size());
    EXPECT_PROTO_EQ(entities.Get(0).table_entry(), entry);

    std::chrono::milliseconds timeout(200);
    CallCountTracker tracker_activate;
    CallCountTracker tracker_deactivate;

    EXPECT_CALL(*mock, action_prof_group_deactivate_member(act_prof_id, _, _))
        .WillRepeatedly(InvokeWithoutArgs(std::ref(tracker_deactivate)));
    EXPECT_CALL(*mock, action_prof_group_activate_member(act_prof_id, _, _))
        .WillRepeatedly(InvokeWithoutArgs(std::ref(tracker_activate)));

    EXPECT_EQ(mock->port_status_set(watch_port, PI_PORT_STATUS_DOWN), PI_STATUS_SUCCESS);
    EXPECT_TRUE(tracker_deactivate.wait_for(weight * params.size(), timeout))
        << "Missing calls to deactivate member";
    EXPECT_EQ(mock->port_status_set(watch_port, PI_PORT_STATUS_UP), PI_STATUS_SUCCESS);
    EXPECT_TRUE(tracker_activate.wait_for(weight * params.size(), timeout))
        << "Missing calls to activate member";

    ASSERT_TRUE(tracker_activate.check_none(timeout)) << "Expected no call to activate member";
    ASSERT_TRUE(tracker_deactivate.check_none(timeout)) << "Expected no call to deactivate member";
}

// exact copy of OneShotWatchPort above, but uses the "watch_port" field (bytes)
// instead of the deprecated "watch" file (int32)
// TODO(antonin): avoid duplication
TEST_P(MatchTableIndirectTest, OneShotWatchPortBytes) {
    std::string mf("\xaa\xbb\xcc\xdd", 4);
    std::vector<std::string> params;
    params.emplace_back(6, '\x01');
    params.emplace_back(6, '\x02');
    int weight = 2;
    int watch_port = 7;
    std::string watch_port_str("\x07");

    auto entry =
        make_indirect_entry_one_shot_new(mf, params.begin(), params.end(), weight, watch_port_str);
    ASSERT_OK(add_indirect_entry_one_shot(&entry, params.begin(), params.end(), weight,
                                          true /* activate */));

    EXPECT_CALL(*mock, table_entries_fetch(t_id, _));
    EXPECT_CALL(*mock, action_prof_entries_fetch(act_prof_id, _));

    p4v1::ReadResponse response;
    ASSERT_OK(read_table_entries(t_id, &response));
    const auto &entities = response.entities();
    ASSERT_EQ(1, entities.size());
    EXPECT_PROTO_EQ(entities.Get(0).table_entry(), entry);

    std::chrono::milliseconds timeout(200);
    CallCountTracker tracker_activate;
    CallCountTracker tracker_deactivate;

    EXPECT_CALL(*mock, action_prof_group_deactivate_member(act_prof_id, _, _))
        .WillRepeatedly(InvokeWithoutArgs(std::ref(tracker_deactivate)));
    EXPECT_CALL(*mock, action_prof_group_activate_member(act_prof_id, _, _))
        .WillRepeatedly(InvokeWithoutArgs(std::ref(tracker_activate)));

    EXPECT_EQ(mock->port_status_set(watch_port, PI_PORT_STATUS_DOWN), PI_STATUS_SUCCESS);
    EXPECT_TRUE(tracker_deactivate.wait_for(weight * params.size(), timeout))
        << "Missing calls to deactivate member";
    EXPECT_EQ(mock->port_status_set(watch_port, PI_PORT_STATUS_UP), PI_STATUS_SUCCESS);
    EXPECT_TRUE(tracker_activate.wait_for(weight * params.size(), timeout))
        << "Missing calls to activate member";

    ASSERT_TRUE(tracker_activate.check_none(timeout)) << "Expected no call to activate member";
    ASSERT_TRUE(tracker_deactivate.check_none(timeout)) << "Expected no call to deactivate member";
}

TEST_P(MatchTableIndirectTest, OneShotMaxSizeExceeded) {
    auto max_group_size_p4info = pi_p4info_act_prof_max_grp_size(p4info, act_prof_id);
    std::string mf("\xaa\xbb\xcc\xdd", 4);
    std::vector<std::string> params(max_group_size_p4info + 1, std::string(6, '\x01'));
    auto entry = make_indirect_entry_one_shot(mf, params.begin(), params.end(), 1);
    EXPECT_CALL(*mock, action_prof_group_create(act_prof_id, _, _)).Times(0);
    EXPECT_EQ(add_entry(&entry), OneExpectedError(Code::RESOURCE_EXHAUSTED));
}

class OneShotCleanupTest : public MatchTableIndirectTest {
 protected:
    DeviceMgr::Status make_and_add_entry() {
        std::string mf("\xaa\xbb\xcc\xdd", 4);
        std::vector<std::string> params;
        for (size_t i = 0; i < num_actions; i++) {
            auto c = static_cast<char>(i);
            params.emplace_back(6, c);
        }
        auto entry = make_indirect_entry_one_shot(mf, params.begin(), params.end());
        return add_entry(&entry);
    }
    size_t num_actions{2};
};

TEST_P(OneShotCleanupTest, MemberCreateError) {
    {
        ::testing::InSequence s;
        // one member created successfully, the other one fails
        EXPECT_CALL(*mock, action_prof_member_create(act_prof_id, _, _)).Times(num_actions - 1);
        EXPECT_CALL(*mock, action_prof_member_create(act_prof_id, _, _))
            .WillOnce(Return(PI_STATUS_TARGET_ERROR));
    }
    // as a result we expect no calls to add_member / set_members
    EXPECT_NO_CALL_GROUP_ADD_MEMBER(*mock);
    EXPECT_NO_CALL_GROUP_SET_MEMBERS(*mock);
    // and no call to group_create
    EXPECT_CALL(*mock, action_prof_group_create(_, _, _)).Times(0);
    // and we expect the first member to be deleted
    EXPECT_CALL(*mock, action_prof_member_delete(act_prof_id, _)).Times(num_actions - 1);

    EXPECT_EQ(make_and_add_entry(), OneExpectedError(Code::UNKNOWN));
}

TEST_P(OneShotCleanupTest, MemberCreateErrorCritical) {
    {
        ::testing::InSequence s;
        // one member created successfully, the other one fails
        EXPECT_CALL(*mock, action_prof_member_create(act_prof_id, _, _)).Times(num_actions - 1);
        EXPECT_CALL(*mock, action_prof_member_create(act_prof_id, _, _))
            .WillOnce(Return(PI_STATUS_TARGET_ERROR));
    }
    // we simulate errors during the cleanup
    EXPECT_CALL(*mock, action_prof_member_delete(act_prof_id, _))
        .WillRepeatedly(Return(PI_STATUS_TARGET_ERROR));

    EXPECT_EQ(make_and_add_entry(), OneExpectedError(Code::INTERNAL, "serious error"));
}

TEST_P(OneShotCleanupTest, GroupCreateError) {
    // we expect 2 members to be created
    EXPECT_CALL(*mock, action_prof_member_create(act_prof_id, _, _)).Times(num_actions);
    // we return an error when the group is created
    EXPECT_CALL(*mock, action_prof_group_create(act_prof_id, num_actions, _))
        .WillOnce(Return(PI_STATUS_TARGET_ERROR));
    // as a result we expect no calls to add_member / set_members
    EXPECT_NO_CALL_GROUP_ADD_MEMBER(*mock);
    EXPECT_NO_CALL_GROUP_SET_MEMBERS(*mock);
    // and we expect the members to be deleted
    EXPECT_CALL(*mock, action_prof_member_delete(act_prof_id, _)).Times(num_actions);

    EXPECT_EQ(make_and_add_entry(), OneExpectedError(Code::UNKNOWN));
}

TEST_P(OneShotCleanupTest, GroupCreateErrorCritical) {
    // we expect 2 members to be created
    EXPECT_CALL(*mock, action_prof_member_create(act_prof_id, _, _)).Times(num_actions);
    // we return an error when the group is created
    EXPECT_CALL(*mock, action_prof_group_create(act_prof_id, num_actions, _))
        .WillOnce(Return(PI_STATUS_TARGET_ERROR));
    // we simulate errors during the cleanup
    EXPECT_CALL(*mock, action_prof_member_delete(act_prof_id, _))
        .WillRepeatedly(Return(PI_STATUS_TARGET_ERROR));

    EXPECT_EQ(make_and_add_entry(), OneExpectedError(Code::INTERNAL, "serious errors"));
}

TEST_P(OneShotCleanupTest, MemberAddError) {
    EXPECT_CALL(*mock, action_prof_member_create(act_prof_id, _, _)).Times(num_actions);
    EXPECT_CALL(*mock, action_prof_group_create(act_prof_id, _, _));
    // we return an error when updating group membership
    if (GetParam() == PiActProfApiSupport_ADD_AND_REMOVE_MBR) {
        EXPECT_CALL_GROUP_ADD_MEMBER(*mock, act_prof_id, _, _)
            .WillOnce(Return(PI_STATUS_TARGET_ERROR));
    } else {
        EXPECT_CALL_GROUP_SET_MEMBERS(*mock, act_prof_id, _, SizeIs(num_actions),
                                      SizeIs(num_actions))
            .WillOnce(Return(PI_STATUS_TARGET_ERROR));
    }
    // we expect the following calls for cleanup:
    EXPECT_CALL(*mock, action_prof_group_delete(act_prof_id, _));
    EXPECT_CALL(*mock, action_prof_member_delete(act_prof_id, _)).Times(num_actions);

    EXPECT_EQ(make_and_add_entry(), OneExpectedError(Code::UNKNOWN));
}

TEST_P(MatchTableIndirectTest, MixedSelectorModes) {
    std::string mf("\xaa\xbb\xcc\xdd", 4);
    std::string adata(6, '\xcd');
    std::vector<std::string> params({adata});
    auto entry = make_indirect_entry_one_shot(mf, params.begin(), params.end());
    ASSERT_OK(add_indirect_entry_one_shot(&entry, params.begin(), params.end()));

    uint32_t member_id = 123;
    auto member = make_member(member_id, adata);
    p4v1::WriteRequest request;
    {
        auto update = request.add_updates();
        update->set_type(p4v1::Update::INSERT);
        update->mutable_entity()->mutable_action_profile_member()->CopyFrom(member);
    }

    // the selector is now in ONESHOT mode, trying to use it in MANUAL mode should
    // trigger an error
    ASSERT_EQ(mgr.write(request), OneExpectedError(Code::INVALID_ARGUMENT));

    // if we empty the selector we should be able to use MANUAL mode
    EXPECT_CALL(*mock, action_prof_group_delete(act_prof_id, _));
    EXPECT_CALL(*mock, action_prof_member_delete(act_prof_id, _)).Times(params.size());
    EXPECT_CALL(*mock, table_entry_delete_wkey(t_id, _));
    ASSERT_OK(remove_entry(&entry));
    EXPECT_CALL(*mock, action_prof_member_create(act_prof_id, _, _));
    ASSERT_OK(mgr.write(request));

    // the selector is now in MANUAL mode, trying to use it in ONESHOT mode should
    // trigger an error
    ASSERT_EQ(add_entry(&entry), OneExpectedError(Code::INVALID_ARGUMENT));
}

TEST_P(MatchTableIndirectTest, SetDefault) {
    std::vector<std::string> params;
    params.emplace_back(6, '\x00');
    params.emplace_back(6, '\x01');
    auto entry =
        make_indirect_entry_one_shot(std::nullopt /* no match */, params.begin(), params.end());
    entry.set_is_default_action(true);
    // Cannot set default entry for indirect table
    EXPECT_EQ(modify_entry(&entry),
              OneExpectedError(Code::INVALID_ARGUMENT,
                               "Cannot set / reset default action for indirect table"));
}

INSTANTIATE_TEST_SUITE_P(ActionProfPiApis, MatchTableIndirectTest,
                         Values(PiActProfApiSupport_SET_MBRS,
                                PiActProfApiSupport_ADD_AND_REMOVE_MBR, PiActProfApiSupport_BOTH));

INSTANTIATE_TEST_SUITE_P(ActionProfPiApis, OneShotCleanupTest,
                         Values(PiActProfApiSupport_SET_MBRS,
                                PiActProfApiSupport_ADD_AND_REMOVE_MBR, PiActProfApiSupport_BOTH));
// TODO(antonin): remove this test now that we are using AccessArbitration?

// This test verifies that the ReadRequest gets a unique lock (no concurrent
// writes).
// We inherit from MatchTableIndirectTest as a convenience (to access all table
// / action profile modifiers).
class ReadExclusiveAccess : public MatchTableIndirectTest {
 public:
    ReadExclusiveAccess() : MatchTableIndirectTest(PiActProfApiSupport_ADD_AND_REMOVE_MBR) {
        t_id = pi_p4info_table_id_from_name(p4info, "IndirectWS");
        act_prof_id = pi_p4info_act_prof_id_from_name(p4info, "ActProfWS");
    }

 protected:
    pi_p4_id_t t_id;
    pi_p4_id_t act_prof_id;
};

TEST_F(ReadExclusiveAccess, ConcurrentReadAndWrites) {
    // one thread 1) adds action profile member, 2) adds table entry pointing to
    // this member, 3) deletes table entry and 4) deletes member
    // another thread reads action profile and table entry
    // the test ensures that in the read response, we either have a) an empty
    // table and an empty action profile, b) both the member and the table
    // entry, or c) just the member. Based on read semantics, we cannot have just
    // the table entry!!!
    auto do_write = [this](size_t iters) {
        EXPECT_CALL(*mock, action_prof_member_create(act_prof_id, _, _)).Times(iters);
        EXPECT_CALL(*mock, table_entry_add(t_id, _, _, _)).Times(iters);
        EXPECT_CALL(*mock, table_entry_delete_wkey(t_id, _)).Times(iters);
        EXPECT_CALL(*mock, action_prof_member_delete(act_prof_id, _)).Times(iters);

        uint32_t member_id = 123;
        std::string mf("\xaa\xbb\xcc\xdd", 4);
        std::string adata(6, '\xcd');
        auto member = make_member(member_id, adata);
        auto entry = make_indirect_entry_to_member(mf, member_id);

        std::vector<p4v1::WriteRequest> requests(4);
        {
            auto &request = requests.at(0);
            auto *update = request.add_updates();
            update->set_type(p4v1::Update::INSERT);
            auto *entity = update->mutable_entity();
            entity->mutable_action_profile_member()->CopyFrom(member);
        }
        {
            auto &request = requests.at(1);
            auto *update = request.add_updates();
            update->set_type(p4v1::Update::INSERT);
            auto *entity = update->mutable_entity();
            entity->mutable_table_entry()->CopyFrom(entry);
        }
        {
            auto &request = requests.at(2);
            auto *update = request.add_updates();
            update->set_type(p4v1::Update::DELETE);
            auto *entity = update->mutable_entity();
            entity->mutable_table_entry()->CopyFrom(entry);
        }
        {
            auto &request = requests.at(3);
            auto *update = request.add_updates();
            update->set_type(p4v1::Update::DELETE);
            auto *entity = update->mutable_entity();
            entity->mutable_action_profile_member()->CopyFrom(member);
        }

        for (size_t i = 0; i < iters; i++) {
            for (const auto &request : requests) {
                auto status = mgr.write(request);
                EXPECT_EQ(status.code(), Code::OK);
            }
        }
    };

    std::atomic<bool> stop{false};

    auto do_read = [this, &stop]() {
        EXPECT_CALL(*mock, table_entries_fetch(t_id, _)).Times(AtLeast(1));
        EXPECT_CALL(*mock, action_prof_entries_fetch(act_prof_id, _)).Times(AtLeast(1));
        p4v1::ReadRequest request;
        {
            auto *entity = request.add_entities();
            auto *entry = entity->mutable_table_entry();
            entry->set_table_id(t_id);
        }
        {
            auto *entity = request.add_entities();
            auto *member = entity->mutable_action_profile_member();
            member->set_action_profile_id(act_prof_id);
        }
        while (!stop) {
            p4v1::ReadResponse response;
            auto status = mgr.read(request, &response);
            ASSERT_EQ(status.code(), Code::OK);
            const auto num_objects = response.entities_size();
            ASSERT_TRUE(
                num_objects == 0 || num_objects == 2 ||
                (num_objects == 1 && response.mutable_entities(0)->has_action_profile_member()));
        }
    };

    // 10,000 iterations
    size_t iterations = 10000u;

    std::thread t2(do_read);  // make sure we start reading before writing
    std::thread t1(do_write, iterations);

    t1.join();
    stop = true;
    t2.join();
}

}  // namespace
}  // namespace testing
}  // namespace proto
}  // namespace pi
