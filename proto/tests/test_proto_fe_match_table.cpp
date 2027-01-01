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

#include <google/protobuf/text_format.h>

#include <fstream>
#include <thread>
#include <tuple>

#include "PI/frontends/cpp/tables.h"
#include "PI/int/pi_int.h"
#include "src/report_error.h"
#include "src/statusor.h"
#include "stream_receiver.h"
#include "test_proto_fe_common.h"

namespace pi {
namespace proto {
namespace testing {
namespace {

using pi::fe::proto::StatusOr;
using ::testing::_;
using ::testing::AnyNumber;
using ::testing::AtLeast;
using ::testing::Exactly;
using ::testing::Values;
using ::testing::WithParamInterface;

class MatchKeyInput {
 public:
    enum class Type { EXACT, LPM, TERNARY, OPTIONAL, RANGE };

    static MatchKeyInput make_exact(const std::string &mf_v) {
        return MatchKeyInput(Type::EXACT, mf_v, "", 0, 0);
    }

    static MatchKeyInput make_lpm(const std::string &mf_v, unsigned int pLen) {
        return MatchKeyInput(Type::LPM, mf_v, "", pLen, 0);
    }

    static MatchKeyInput make_ternary(const std::string &mf_v, const std::string &mask_v,
                                      int priority) {
        return MatchKeyInput(Type::TERNARY, mf_v, mask_v, 0, priority);
    }

    static MatchKeyInput make_optional(const std::string &mf_v, const std::string &mask_v,
                                       int priority) {
        return MatchKeyInput(Type::OPTIONAL, mf_v, mask_v, 0, priority);
    }

    static MatchKeyInput make_range(const std::string &start_v, const std::string &end_v,
                                    int priority) {
        return MatchKeyInput(Type::RANGE, start_v, end_v, 0, priority);
    }

    Type get_type() const { return type; }

    std::string get_match_key() const {
        std::string mk(mf);
        mk += mask;
        if (type == Type::LPM) {
            std::string pLen_str(4, '\x00');
            pLen_str[0] = static_cast<char>(pLen);
            mk += pLen_str;
        }
        return mk;
    }

    p4v1::FieldMatch get_proto(pi_p4_id_t f_id) const {
        p4v1::FieldMatch fm;
        fm.set_field_id(f_id);
        switch (type) {
            case Type::EXACT: {
                auto exact = fm.mutable_exact();
                exact->set_value(mf);
                break;
            }
            case Type::LPM: {
                auto lpm = fm.mutable_lpm();
                lpm->set_value(mf);
                lpm->set_prefix_len(pLen);
                break;
            }
            case Type::TERNARY: {
                auto ternary = fm.mutable_ternary();
                ternary->set_value(mf);
                ternary->set_mask(mask);
                break;
            }
            case Type::OPTIONAL: {
                auto optional = fm.mutable_optional();
                optional->set_value(mf);
                break;
            }
            case Type::RANGE: {
                auto range = fm.mutable_range();
                range->set_low(mf);
                range->set_high(mask);
                break;
            }
        }
        return fm;
    }

    int get_priority() const { return priority; }

    // The MatchKeyInput object is used to parametrize the MatchTableTest test
    // below. If I do not define this operator, valgrind reports some memory
    // errors regarding "uninitialised values" because of the compiler padding
    // MatchKeyInput and gtest trying to print the binary data of the object using
    // sizeof.
    friend std::ostream &operator<<(std::ostream &out, const MatchKeyInput &mki) {
        (void)mki;
        return out;
    }

 private:
    MatchKeyInput(Type type, const std::string &mf_v, const std::string &mask_v, unsigned int pLen,
                  int pri)
        : type(type), mf(mf_v), mask(mask_v), pLen(pLen), priority(pri) {}

    Type type;
    std::string mf;
    std::string mask;
    unsigned int pLen;
    int priority;
};

#define PRIORITY 77

class MatchTableTest : public DeviceMgrTest,
                       public WithParamInterface<std::tuple<const char *, MatchKeyInput>> {
 protected:
    MatchTableTest() {
        t_id = pi_p4info_table_id_from_name(p4info, std::get<0>(GetParam()));
        mf_id = pi_p4info_table_match_field_id_from_name(p4info, t_id, "header_test.field32");
        a_id = pi_p4info_action_id_from_name(p4info, "actionA");
    }

    p4v1::TableEntry generic_make(pi_p4_id_t t_id, std::optional<p4v1::FieldMatch> mf,
                                  const std::string &param_v, int priority = 0,
                                  uint64_t controller_metadata = 0);

    std::optional<MatchKeyInput> default_mf() const;

    pi_p4_id_t t_id;
    pi_p4_id_t mf_id;
    pi_p4_id_t a_id;
};

p4v1::TableEntry MatchTableTest::generic_make(pi_p4_id_t t_id, std::optional<p4v1::FieldMatch> mf,
                                              const std::string &param_v, int priority,
                                              uint64_t controller_metadata) {
    p4v1::TableEntry table_entry;
    table_entry.set_table_id(t_id);
    table_entry.set_controller_metadata(controller_metadata);
    table_entry.set_metadata(std::to_string(controller_metadata));
    table_entry.set_priority(priority);
    if (mf) {
        auto mf_ptr = table_entry.add_match();
        *mf_ptr = mf.value();
    }
    auto entry = table_entry.mutable_action();
    auto action = entry->mutable_action();
    auto a_id = pi_p4info_action_id_from_name(p4info, "actionA");
    action->set_action_id(a_id);
    auto param = action->add_params();
    param->set_param_id(pi_p4info_action_param_id_from_name(p4info, a_id, "param"));
    param->set_value(param_v);
    return table_entry;
}

std::optional<MatchKeyInput> MatchTableTest::default_mf() const {
    auto mk_input = std::get<1>(GetParam());
    switch (mk_input.get_type()) {
        case MatchKeyInput::Type::EXACT:
            return std::nullopt;
        case MatchKeyInput::Type::LPM:
            return MatchKeyInput::make_lpm(std::string(4, '\x00'), 0);
        case MatchKeyInput::Type::TERNARY:
            return MatchKeyInput::make_ternary(std::string(4, '\x00'), std::string(4, '\x00'),
                                               PRIORITY);
        case MatchKeyInput::Type::OPTIONAL:
            return MatchKeyInput::make_optional(std::string(4, '\x00'), std::string(4, '\x00'),
                                                PRIORITY);
        case MatchKeyInput::Type::RANGE:
            return MatchKeyInput::make_range(std::string(4, '\x00'), std::string(4, '\xff'),
                                             PRIORITY);
    }
    return std::nullopt;  // unreachable
}

TEST_P(MatchTableTest, AddAndRead) {
    std::string adata(6, '\xcd');
    auto mk_input = std::get<1>(GetParam());
    auto mk_matcher = CorrectMatchKey(t_id, mk_input.get_match_key());
    auto entry_matcher = CorrectTableEntryDirect(a_id, adata);
    EXPECT_CALL(*mock, table_entry_add(t_id, mk_matcher, entry_matcher, _)).Times(AtLeast(1));
    uint64_t controller_metadata(0xab);
    auto entry = generic_make(t_id, mk_input.get_proto(mf_id), adata, mk_input.get_priority(),
                              controller_metadata);
    {
        auto status = add_entry(&entry);
        EXPECT_EQ(status.code(), Code::OK);
    }
    // second is error because duplicate match key
    {
        auto status = add_entry(&entry);
        EXPECT_EQ(status, OneExpectedError(Code::ALREADY_EXISTS));
    }

    // 2 different reads: first one is wildcard read on the table, other filters
    // on the match key.
    EXPECT_CALL(*mock, table_entries_fetch(t_id, _));
    {
        p4v1::ReadResponse response;
        auto status = read_table_entries(t_id, &response);
        ASSERT_EQ(status.code(), Code::OK);
        const auto &entities = response.entities();
        ASSERT_EQ(1, entities.size());
        EXPECT_PROTO_EQ(entities.Get(0).table_entry(), entry);
    }
    EXPECT_CALL(*mock, table_entries_fetch_wkey(t_id, mk_matcher, _));
    {
        p4v1::ReadResponse response;
        auto status = read_table_entry(&entry, &response);
        ASSERT_EQ(status.code(), Code::OK);
        const auto &entities = response.entities();
        ASSERT_EQ(1, entities.size());
        EXPECT_PROTO_EQ(entities.Get(0).table_entry(), entry);
    }
}

TEST_P(MatchTableTest, AddAndDelete) {
    std::string adata(6, '\xcd');
    auto mk_input = std::get<1>(GetParam());
    auto mk_matcher = CorrectMatchKey(t_id, mk_input.get_match_key());
    auto entry_matcher = CorrectTableEntryDirect(a_id, adata);
    EXPECT_CALL(*mock, table_entry_add(t_id, mk_matcher, entry_matcher, _));
    DeviceMgr::Status status;
    auto entry = generic_make(t_id, mk_input.get_proto(mf_id), adata, mk_input.get_priority());
    status = add_entry(&entry);
    ASSERT_EQ(status.code(), Code::OK);

    EXPECT_CALL(*mock, table_entry_delete_wkey(t_id, mk_matcher)).Times(AtLeast(1));
    status = remove_entry(&entry);
    EXPECT_EQ(status.code(), Code::OK);
    // second call is error because match key has been removed already
    status = remove_entry(&entry);
    EXPECT_EQ(status, OneExpectedError(Code::NOT_FOUND));
}

TEST_P(MatchTableTest, AddAndModify) {
    std::string adata(6, '\xcd');
    auto mk_input = std::get<1>(GetParam());
    auto mk_matcher = CorrectMatchKey(t_id, mk_input.get_match_key());
    auto entry_matcher = CorrectTableEntryDirect(a_id, adata);
    EXPECT_CALL(*mock, table_entry_add(t_id, mk_matcher, entry_matcher, _));
    DeviceMgr::Status status;
    auto entry = generic_make(t_id, mk_input.get_proto(mf_id), adata, mk_input.get_priority());
    status = add_entry(&entry);
    ASSERT_EQ(status.code(), Code::OK);

    std::string new_adata(6, '\xaa');
    auto new_entry_matcher = CorrectTableEntryDirect(a_id, new_adata);
    auto new_entry = generic_make(t_id, mk_input.get_proto(mf_id), adata, mk_input.get_priority());
    EXPECT_CALL(*mock, table_entry_modify_wkey(t_id, mk_matcher, entry_matcher));
    status = modify_entry(&new_entry);
    EXPECT_EQ(status.code(), Code::OK);
}

TEST_P(MatchTableTest, SetDefault) {
    std::string adata(6, '\xcd');
    auto entry_matcher = CorrectTableEntryDirect(a_id, adata);
    EXPECT_CALL(*mock, table_default_action_set(t_id, entry_matcher)).Times(2);
    auto entry = generic_make(t_id, std::nullopt, adata);
    entry.set_is_default_action(true);
    {
        auto status = add_entry(&entry);
        // cannot INSERT default entries
        EXPECT_EQ(status, OneExpectedError(Code::INVALID_ARGUMENT));
    }
    EXPECT_OK(modify_entry(&entry));
    EXPECT_OK(modify_entry(&entry));
    EXPECT_CALL(*mock, table_default_action_reset(t_id));
    entry.clear_action();
    EXPECT_OK(modify_entry(&entry));
    {
        auto status = remove_entry(&entry);
        // cannot DELETE default entries
        EXPECT_EQ(status, OneExpectedError(Code::INVALID_ARGUMENT));
    }
}

TEST_P(MatchTableTest, GetDefault) {
    auto read_entry = [this]() -> StatusOr<p4v1::TableEntry> {
        p4v1::TableEntry entry;
        entry.set_table_id(t_id);
        entry.set_is_default_action(true);
        p4v1::ReadResponse response;
        RETURN_IF_ERROR(read_table_entry(&entry, &response));
        const auto &entities = response.entities();
        return entities.Get(0).table_entry();
    };

    EXPECT_CALL(*mock, table_default_action_get(t_id, _)).Times(3);

    // we should be able to read the "P4" default entry without doing any set
    // operation
    auto entry_r1 = read_entry();
    ASSERT_OK(entry_r1.status());

    std::string adata(6, '\xcd');
    auto entry_matcher = CorrectTableEntryDirect(a_id, adata);
    auto entry = generic_make(t_id, std::nullopt, adata);
    entry.set_is_default_action(true);
    EXPECT_CALL(*mock, table_default_action_set(t_id, entry_matcher));
    EXPECT_OK(modify_entry(&entry));

    auto entry_r2 = read_entry();
    ASSERT_OK(entry_r2.status());
    EXPECT_PROTO_EQ(entry_r2.ValueOrDie(), entry);

    EXPECT_CALL(*mock, table_default_action_reset(t_id));
    entry.clear_action();
    EXPECT_OK(modify_entry(&entry));

    auto entry_r3 = read_entry();
    ASSERT_OK(entry_r3.status());
    EXPECT_PROTO_EQ(entry_r3.ValueOrDie(), entry_r1.ValueOrDie());
}

TEST_P(MatchTableTest, InvalidSetDefault) {
    // Invalid to set is_default_action flag to true with a non-empty match key
    std::string adata(6, '\xcd');
    auto mk_input = std::get<1>(GetParam());
    auto entry = generic_make(t_id, mk_input.get_proto(mf_id), adata);
    entry.set_is_default_action(true);
    auto status = add_entry(&entry);
    EXPECT_EQ(status, OneExpectedError(Code::INVALID_ARGUMENT));
}

TEST_P(MatchTableTest, ResetDefault) {
    p4v1::TableEntry entry;
    entry.set_table_id(t_id);
    entry.set_is_default_action(true);
    EXPECT_CALL(*mock, table_default_action_reset(t_id));
    auto status = modify_entry(&entry);
    EXPECT_EQ(status.code(), Code::OK);
}

TEST_P(MatchTableTest, InvalidTableId) {
    // build valid table entry, then modify the table id
    std::string adata(6, '\xcd');
    auto mk_input = std::get<1>(GetParam());
    auto entry = generic_make(t_id, mk_input.get_proto(mf_id), adata);
    auto check_bad_status_write = [this, &entry](pi_p4_id_t bad_id) {
        entry.set_table_id(bad_id);
        auto status = add_entry(&entry);
        EXPECT_EQ(status, OneExpectedError(Code::INVALID_ARGUMENT, invalid_p4_id_error_str));
    };
    auto check_bad_status_read = [this](pi_p4_id_t bad_id) {
        p4v1::ReadResponse response;
        p4v1::Entity entity;
        auto table_entry = entity.mutable_table_entry();
        table_entry->set_table_id(bad_id);
        auto status = mgr.read_one(entity, &response);
        ASSERT_EQ(status.code(), Code::INVALID_ARGUMENT);
        EXPECT_EQ(status.message(), invalid_p4_id_error_str);
    };
    // 0, aka missing id
    check_bad_status_write(0);
    // correct resource type id, bad index
    {
        auto bad_id = pi_make_table_id(0);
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

TEST_P(MatchTableTest, InvalidActionId) {
    // build valid table entry, then modify the action id
    std::string adata(6, '\xcd');
    auto mk_input = std::get<1>(GetParam());
    auto entry = generic_make(t_id, mk_input.get_proto(mf_id), adata, mk_input.get_priority());
    auto check_bad_status_write = [this, &entry](pi_p4_id_t bad_id,
                                                 const char *msg = invalid_p4_id_error_str) {
        auto action = entry.mutable_action()->mutable_action();
        action->set_action_id(bad_id);
        auto status = add_entry(&entry);
        EXPECT_EQ(status, OneExpectedError(Code::INVALID_ARGUMENT, msg));
    };
    // 0, aka missing id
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
        check_bad_status_write(bad_id, "Invalid action for table");
    }
}

TEST_P(MatchTableTest, MissingMatchField) {
    std::string adata(6, '\xcd');
    auto mk_input = default_mf();
    if (mk_input) {  // omitting field supported for match type
        auto mk_matcher = CorrectMatchKey(t_id, mk_input.value().get_match_key());
        auto entry_matcher = CorrectTableEntryDirect(a_id, adata);
        EXPECT_CALL(*mock, table_entry_add(t_id, mk_matcher, entry_matcher, _));
        auto entry = generic_make(t_id, std::nullopt, adata, mk_input->get_priority());
        auto status = add_entry(&entry);
        ASSERT_EQ(status.code(), Code::OK);
    } else {  // omitting field not supported for match type
        auto entry = generic_make(t_id, std::nullopt, adata, 0);
        auto status = add_entry(&entry);
        EXPECT_EQ(status, OneExpectedError(Code::INVALID_ARGUMENT));
    }
}

TEST_P(MatchTableTest, WriteBatchWithError) {
    std::string adata(6, '\xcd');
    auto mk_input = std::get<1>(GetParam());
    auto mk_matcher = CorrectMatchKey(t_id, mk_input.get_match_key());
    auto entry_matcher = CorrectTableEntryDirect(a_id, adata);
    EXPECT_CALL(*mock, table_entry_delete_wkey(t_id, mk_matcher)).Times(AnyNumber());
    EXPECT_CALL(*mock, table_entry_add(t_id, mk_matcher, entry_matcher, _)).Times(AtLeast(1));
    auto entry = generic_make(t_id, mk_input.get_proto(mf_id), adata, mk_input.get_priority());

    ExpectedErrors expected_errors;
    p4v1::WriteRequest request;
    {
        auto update = request.add_updates();
        update->set_type(p4v1::Update::DELETE);
        update->mutable_entity()->mutable_table_entry()->CopyFrom(entry);
        expected_errors.push_back(Code::NOT_FOUND);
    }
    {
        auto update = request.add_updates();
        update->set_type(p4v1::Update::INSERT);
        update->mutable_entity()->mutable_table_entry()->CopyFrom(entry);
        expected_errors.push_back(Code::OK);
    }
    {
        auto update = request.add_updates();
        update->set_type(p4v1::Update::INSERT);
        update->mutable_entity()->mutable_table_entry()->CopyFrom(entry);
        expected_errors.push_back(Code::ALREADY_EXISTS);
    }
    {
        auto update = request.add_updates();
        update->set_type(p4v1::Update::DELETE);
        update->mutable_entity()->mutable_table_entry()->CopyFrom(entry);
        expected_errors.push_back(Code::OK);
    }
    auto status = mgr.write(request);
    EXPECT_EQ(status, expected_errors);
}

#define MK std::string("\xaa\xbb\xcc\xdd", 4)
#define MASK std::string("\xff\x01\xf0\x0f", 4)
// for ternary, we need to ensure that mk == mk & mask
#define TERNARY_MK std::string("\xaa\x01\xc0\x0d", 4)
#define PREF_LEN 12
// for LPM, we need to ensure that mk ends with the appropriate number of
// trailing zeros
#define LPM_MK std::string("\xaa\xf0\x00\x00", 4)
#define OPTIONAL_MASK std::string(4, '\xff')

INSTANTIATE_TEST_SUITE_P(
    MatchTableTypes, MatchTableTest,
    Values(std::make_tuple("ExactOne", MatchKeyInput::make_exact(MK)),
           std::make_tuple("LpmOne", MatchKeyInput::make_lpm(LPM_MK, PREF_LEN)),
           std::make_tuple("TernaryOne", MatchKeyInput::make_ternary(TERNARY_MK, MASK, PRIORITY)),
           std::make_tuple("OptionalOne",
                           MatchKeyInput::make_optional(MK, OPTIONAL_MASK, PRIORITY)),
           std::make_tuple("RangeOne", MatchKeyInput::make_range(MK, MASK, PRIORITY))));

#undef MK
#undef MASK
#undef TERNARY_MK
#undef PREF_LEN
#undef LPM_MK
TEST_F(ExactOneTest, PriorityForNonTernaryMatch) {
    std::string mf("\xaa\xbb\xcc\xdd", 4);
    std::string adata(6, '\xcd');
    int priority(789);
    auto entry = make_entry(mf, adata);
    entry.set_priority(priority);
    auto status = add_entry(&entry);
    EXPECT_EQ(status, OneExpectedError(Code::INVALID_ARGUMENT));
}

// There used to be an issue where the MatchKey instance for the default entry
// and the MatchKey instance for an entry whose match key was zero'd-out were
// equal (DeviceMgr handles all match entries uniformly in the table
// store). This means that this test was failing with an ALREADY_EXISTS error
// code.
TEST_F(ExactOneTest, ZeroKeyAndDefaultEntry) {
    std::string mf(4, '\x00');
    std::string adata(6, '\xcd');
    EXPECT_CALL(*mock, table_entry_add(t_id, _, _, _));
    EXPECT_CALL(*mock, table_default_action_set(t_id, _)).Times(2);
    {
        auto entry = make_entry(std::nullopt, adata);
        entry.set_is_default_action(true);
        auto status = modify_entry(&entry);
        EXPECT_EQ(status.code(), Code::OK);
    }
    {
        auto entry = make_entry(mf, adata);
        auto status = add_entry(&entry);
        EXPECT_EQ(status.code(), Code::OK);
    }
    {
        auto entry = make_entry(std::nullopt, adata);
        entry.set_is_default_action(true);
        auto status = modify_entry(&entry);
        EXPECT_EQ(status.code(), Code::OK);
    }
}
// Only testing for exact match tables for now, there is not much code variation
// between different table types.
// I added some tests specific to Ternary, Range and LPM below (TernaryOneTest,
// RangeOneTest and LpmOneTest).
class MatchKeyFormatTest : public ExactOneTest {
 protected:
    MatchKeyFormatTest() : ExactOneTest("ExactOneNonAligned", "header_test.field12") {}

    p4v1::TableEntry make_entry_no_mk() {
        p4v1::TableEntry table_entry;
        table_entry.set_table_id(t_id);
        auto entry = table_entry.mutable_action();
        auto action = entry->mutable_action();

        action->set_action_id(a_id);
        auto param = action->add_params();
        param->set_param_id(pi_p4info_action_param_id_from_name(p4info, a_id, "param"));
        std::string adata(6, '\xcd');
        param->set_value(adata);
        return table_entry;
    }

    void add_one_mf(p4v1::TableEntry *entry, const std::string &mf_v) {
        auto mf = entry->add_match();
        mf->set_field_id(
            pi_p4info_table_match_field_id_from_name(p4info, t_id, "header_test.field12"));
        auto mf_exact = mf->mutable_exact();
        mf_exact->set_value(mf_v);
    }
};

TEST_F(MatchKeyFormatTest, Good1) {
    EXPECT_CALL(*mock, table_entry_add(t_id, _, _, _));
    auto entry = make_entry_no_mk();
    std::string mf_v("\x0f\xbb", 2);
    add_one_mf(&entry, mf_v);
    EXPECT_OK(add_entry(&entry));
}

TEST_F(MatchKeyFormatTest, Good2) {
    EXPECT_CALL(*mock, table_entry_add(t_id, _, _, _));
    auto entry = make_entry_no_mk();
    std::string mf_v("\x00\x00", 2);
    add_one_mf(&entry, mf_v);
    EXPECT_OK(add_entry(&entry));
}

TEST_F(MatchKeyFormatTest, MkMissingField) {
    auto entry = make_entry_no_mk();
    auto status = add_entry(&entry);
    EXPECT_EQ(status, OneExpectedError(Code::INVALID_ARGUMENT));
}

TEST_F(MatchKeyFormatTest, MkTooLong) {
    auto entry = make_entry_no_mk();
    std::string mf_v("\x0a\xbb", 2);
    add_one_mf(&entry, mf_v);
    add_one_mf(&entry, mf_v);
    auto status = add_entry(&entry);
    EXPECT_EQ(status, OneExpectedError(Code::INVALID_ARGUMENT));
}

TEST_F(MatchKeyFormatTest, FieldTooShort) {
    EXPECT_CALL(*mock, table_entry_add(t_id, _, _, _));
    auto entry = make_entry_no_mk();
    std::string mf_v("\x0a", 1);
    add_one_mf(&entry, mf_v);
    EXPECT_OK(add_entry(&entry));
}

TEST_F(MatchKeyFormatTest, FieldTooLong) {
    auto entry = make_entry_no_mk();
    std::string mf_v("\xaa\xbb\xcc", 3);
    add_one_mf(&entry, mf_v);
    auto status = add_entry(&entry);
    EXPECT_EQ(status, OneExpectedError(Code::INVALID_ARGUMENT));
}

TEST_F(MatchKeyFormatTest, BadLeadingZeros) {
    auto entry = make_entry_no_mk();
    std::string mf_v("\x10\xbb", 2);
    add_one_mf(&entry, mf_v);
    auto status = add_entry(&entry);
    EXPECT_EQ(status, OneExpectedError(Code::INVALID_ARGUMENT));
}

#define EXPECT_ONE_TABLE_ENTRY(response, expected_entry)                \
    do {                                                                \
        const auto &entities = response.entities();                     \
        ASSERT_EQ(1, entities.size());                                  \
        EXPECT_PROTO_EQ(entities.Get(0).table_entry(), expected_entry); \
    } while (false)

class TernaryOneTest : public DeviceMgrTest {
 protected:
    TernaryOneTest(const std::string &t_name, const std::string &f_name) : f_name(f_name) {
        t_id = pi_p4info_table_id_from_name(p4info, t_name.c_str());
        a_id = pi_p4info_action_id_from_name(p4info, "actionA");
    }

    TernaryOneTest() : TernaryOneTest("TernaryOne", "header_test.field32") {}

    p4v1::TableEntry make_entry(const std::optional<std::string> &mf_v,
                                const std::optional<std::string> &mask_v,
                                const std::string &param_v, int priority = PRIORITY) {
        p4v1::TableEntry table_entry;
        table_entry.set_table_id(t_id);
        table_entry.set_priority(priority);
        if (mf_v) {
            auto mf = table_entry.add_match();
            mf->set_field_id(
                pi_p4info_table_match_field_id_from_name(p4info, t_id, f_name.c_str()));
            auto mf_ternary = mf->mutable_ternary();
            mf_ternary->set_value(*mf_v);
            mf_ternary->set_mask(*mask_v);
        }
        auto entry = table_entry.mutable_action();
        auto action = entry->mutable_action();

        action->set_action_id(a_id);
        auto param = action->add_params();
        param->set_param_id(pi_p4info_action_param_id_from_name(p4info, a_id, "param"));
        param->set_value(param_v);
        return table_entry;
    }

    const std::string f_name;
    pi_p4_id_t t_id;
    pi_p4_id_t a_id;
};

TEST_F(TernaryOneTest, ValueEqValueAndMask) {
    std::string adata(6, '\xcd');
    {  // value == value & mask
        std::string mf("\x11\x01\x01\x00", 4);
        std::string mask("\xff\xff\xff\xff", 4);
        auto entry = make_entry(mf, mask, adata);
        EXPECT_CALL(*mock, table_entry_add(t_id, _, _, _));
        auto status = add_entry(&entry);
        ASSERT_EQ(status.code(), Code::OK);
    }
    {  // value != value & mask
        std::string mf("\x11\x01\x01\x00", 4);
        std::string mask("\xff\x00\xff\xff", 4);
        auto entry = make_entry(mf, mask, adata);
        EXPECT_CALL(*mock, table_entry_add(t_id, _, _, _)).Times(0);
        auto status = add_entry(&entry);
        EXPECT_EQ(status, OneExpectedError(Code::INVALID_ARGUMENT));
    }
}

TEST_F(TernaryOneTest, DontCare) {
    std::string adata(6, '\xcd');
    {  // omitting match field: valid
        auto entry = make_entry(std::nullopt, std::nullopt, adata);
        EXPECT_CALL(*mock, table_entry_add(t_id, _, _, _));
        auto status = add_entry(&entry);
        ASSERT_EQ(status.code(), Code::OK);

        p4v1::ReadResponse response;
        {
            EXPECT_CALL(*mock, table_entries_fetch(t_id, _));
            auto status = read_table_entries(t_id, &response);
            ASSERT_EQ(status.code(), Code::OK);
        }
        EXPECT_ONE_TABLE_ENTRY(response, entry);
    }
    {  // zero mask: invalid
        std::string mf("\x11\x01\x01\x00", 4);
        std::string mask(4, '\x00');
        auto entry = make_entry(mf, mask, adata);
        EXPECT_CALL(*mock, table_entry_add(t_id, _, _, _)).Times(0);
        auto status = add_entry(&entry);
        EXPECT_EQ(status, OneExpectedError(Code::INVALID_ARGUMENT));
    }
}

TEST_F(TernaryOneTest, ZeroPriority) {
    std::string adata(6, '\xcd');
    auto entry = make_entry(std::nullopt, std::nullopt, adata, 0);
    EXPECT_CALL(*mock, table_entry_add(t_id, _, _, _)).Times(0);
    auto status = add_entry(&entry);
    EXPECT_EQ(status, OneExpectedError(Code::INVALID_ARGUMENT));
}

class RangeOneTest : public DeviceMgrTest {
 protected:
    RangeOneTest(const std::string &t_name, const std::string &f_name) : f_name(f_name) {
        t_id = pi_p4info_table_id_from_name(p4info, t_name.c_str());
        a_id = pi_p4info_action_id_from_name(p4info, "actionA");
    }

    RangeOneTest() : RangeOneTest("RangeOne", "header_test.field32") {}

    p4v1::TableEntry make_entry(const std::optional<std::string> &low_v,
                                const std::optional<std::string> &high_v,
                                const std::string &param_v) {
        p4v1::TableEntry table_entry;
        table_entry.set_table_id(t_id);
        table_entry.set_priority(PRIORITY);
        if (low_v) {
            auto mf = table_entry.add_match();
            mf->set_field_id(
                pi_p4info_table_match_field_id_from_name(p4info, t_id, f_name.c_str()));
            auto mf_range = mf->mutable_range();
            mf_range->set_low(*low_v);
            mf_range->set_high(*high_v);
        }
        auto entry = table_entry.mutable_action();
        auto action = entry->mutable_action();

        action->set_action_id(a_id);
        auto param = action->add_params();
        param->set_param_id(pi_p4info_action_param_id_from_name(p4info, a_id, "param"));
        param->set_value(param_v);
        return table_entry;
    }

    const std::string f_name;
    pi_p4_id_t t_id;
    pi_p4_id_t a_id;
};

TEST_F(RangeOneTest, LowLeHigh) {
    std::string adata(6, '\xcd');
    {  // low < high
        std::string low("\x11\x00\x11\x11", 4);
        std::string high("\x11\x00\x12\x11", 4);
        auto entry = make_entry(low, high, adata);
        EXPECT_CALL(*mock, table_entry_add(t_id, _, _, _));
        auto status = add_entry(&entry);
        ASSERT_EQ(status.code(), Code::OK);
    }
    {  // low == high
        std::string low("\x11\x00\x11\x11", 4);
        std::string high(low);
        auto entry = make_entry(low, high, adata);
        EXPECT_CALL(*mock, table_entry_add(t_id, _, _, _));
        auto status = add_entry(&entry);
        ASSERT_EQ(status.code(), Code::OK);
    }
    {  // low > high
        std::string low("\x11\x00\x12\x11", 4);
        std::string high("\x11\x00\x11\x11", 4);
        auto entry = make_entry(low, high, adata);
        EXPECT_CALL(*mock, table_entry_add(t_id, _, _, _)).Times(0);
        auto status = add_entry(&entry);
        EXPECT_EQ(status, OneExpectedError(Code::INVALID_ARGUMENT));
    }
}

TEST_F(RangeOneTest, DontCare) {
    std::string adata(6, '\xcd');
    {  // omitting match field: valid
        auto entry = make_entry(std::nullopt, std::nullopt, adata);
        EXPECT_CALL(*mock, table_entry_add(t_id, _, _, _));
        auto status = add_entry(&entry);
        ASSERT_EQ(status.code(), Code::OK);

        p4v1::ReadResponse response;
        {
            EXPECT_CALL(*mock, table_entries_fetch(t_id, _));
            auto status = read_table_entries(t_id, &response);
            ASSERT_EQ(status.code(), Code::OK);
        }
        EXPECT_ONE_TABLE_ENTRY(response, entry);
    }
    {  // low=0, high=2**bitwidth-1: invalid
        std::string low(4, '\x00');
        std::string high(4, '\xff');
        auto entry = make_entry(low, high, adata);
        EXPECT_CALL(*mock, table_entry_add(t_id, _, _, _)).Times(0);
        auto status = add_entry(&entry);
        EXPECT_EQ(status, OneExpectedError(Code::INVALID_ARGUMENT));
    }
}

class LpmOneTest : public DeviceMgrTest {
 protected:
    LpmOneTest(const std::string &t_name, const std::string &f_name) : f_name(f_name) {
        t_id = pi_p4info_table_id_from_name(p4info, t_name.c_str());
        a_id = pi_p4info_action_id_from_name(p4info, "actionA");
    }

    LpmOneTest() : LpmOneTest("LpmOne", "header_test.field32") {}

    p4v1::TableEntry make_entry(const std::optional<std::string> &mf_v, int pLen,
                                const std::string &param_v) {
        p4v1::TableEntry table_entry;
        table_entry.set_table_id(t_id);
        if (mf_v) {
            auto mf = table_entry.add_match();
            mf->set_field_id(
                pi_p4info_table_match_field_id_from_name(p4info, t_id, f_name.c_str()));
            auto mf_lpm = mf->mutable_lpm();
            mf_lpm->set_value(*mf_v);
            mf_lpm->set_prefix_len(pLen);
        }
        auto entry = table_entry.mutable_action();
        auto action = entry->mutable_action();

        action->set_action_id(a_id);
        auto param = action->add_params();
        param->set_param_id(pi_p4info_action_param_id_from_name(p4info, a_id, "param"));
        param->set_value(param_v);
        return table_entry;
    }

    const std::string f_name;
    pi_p4_id_t t_id;
    pi_p4_id_t a_id;
};

TEST_F(LpmOneTest, TrailingZeros) {
    std::string adata(6, '\xcd');
    int pLen(12);
    {
        std::string mf("\xff\xf0\x00\x00", 4);
        auto entry = make_entry(mf, pLen, adata);
        EXPECT_CALL(*mock, table_entry_add(t_id, _, _, _));
        auto status = add_entry(&entry);
        ASSERT_EQ(status.code(), Code::OK);
    }
    {
        std::string mf("\xff\x80\x00\x00", 4);
        auto entry = make_entry(mf, pLen, adata);
        EXPECT_CALL(*mock, table_entry_add(t_id, _, _, _));
        auto status = add_entry(&entry);
        ASSERT_EQ(status.code(), Code::OK);
    }
    {
        std::string mf("\xff\xff\x00\x00", 4);
        auto entry = make_entry(mf, pLen, adata);
        EXPECT_CALL(*mock, table_entry_add(t_id, _, _, _)).Times(0);
        auto status = add_entry(&entry);
        EXPECT_EQ(status, OneExpectedError(Code::INVALID_ARGUMENT));
    }
    {
        std::string mf("\xff\xff\x0f\x00", 4);
        auto entry = make_entry(mf, pLen, adata);
        EXPECT_CALL(*mock, table_entry_add(t_id, _, _, _)).Times(0);
        auto status = add_entry(&entry);
        EXPECT_EQ(status, OneExpectedError(Code::INVALID_ARGUMENT));
    }
}

TEST_F(LpmOneTest, DontCare) {
    std::string adata(6, '\xcd');
    int pLen(0);
    {  // omitting match field: valid
        auto entry = make_entry(std::nullopt, pLen, adata);
        EXPECT_CALL(*mock, table_entry_add(t_id, _, _, _));
        auto status = add_entry(&entry);
        ASSERT_EQ(status.code(), Code::OK);

        p4v1::ReadResponse response;
        {
            EXPECT_CALL(*mock, table_entries_fetch(t_id, _));
            auto status = read_table_entries(t_id, &response);
            ASSERT_EQ(status.code(), Code::OK);
        }
        EXPECT_ONE_TABLE_ENTRY(response, entry);
    }
    {  // pLen=0: invalid
        std::string mf("\xff\xf0\x00\x00", 4);
        auto entry = make_entry(mf, pLen, adata);
        EXPECT_CALL(*mock, table_entry_add(t_id, _, _, _)).Times(0);
        auto status = add_entry(&entry);
        EXPECT_EQ(status, OneExpectedError(Code::INVALID_ARGUMENT));
    }
}

#undef EXPECT_ONE_TABLE_ENTRY

class TernaryTwoTest : public DeviceMgrTest {
 protected:
    TernaryTwoTest() {
        t_id = pi_p4info_table_id_from_name(p4info, "TernaryTwo");
        a_id = pi_p4info_action_id_from_name(p4info, "actionA");
    }

    p4v1::TableEntry make_entry(const std::string &mf1_v, const std::string &mask1_v,
                                const std::string &mf2_v, const std::string &mask2_v,
                                const std::string &param_v) {
        p4v1::TableEntry table_entry;
        table_entry.set_table_id(t_id);
        table_entry.set_priority(PRIORITY);
        if (!mf1_v.empty()) {
            auto mf = table_entry.add_match();
            mf->set_field_id(
                pi_p4info_table_match_field_id_from_name(p4info, t_id, "header_test.field32"));
            auto mf_ternary = mf->mutable_ternary();
            mf_ternary->set_value(mf1_v);
            mf_ternary->set_mask(mask1_v);
        }
        if (!mf2_v.empty()) {
            auto mf = table_entry.add_match();
            mf->set_field_id(
                pi_p4info_table_match_field_id_from_name(p4info, t_id, "header_test.field16"));
            auto mf_ternary = mf->mutable_ternary();
            mf_ternary->set_value(mf2_v);
            mf_ternary->set_mask(mask2_v);
        }
        auto entry = table_entry.mutable_action();
        auto action = entry->mutable_action();

        action->set_action_id(a_id);
        auto param = action->add_params();
        param->set_param_id(pi_p4info_action_param_id_from_name(p4info, a_id, "param"));
        param->set_value(param_v);
        return table_entry;
    }

    std::string make_match_key(const std::string &mf1_v, const std::string &mask1_v,
                               const std::string &mf2_v, const std::string &mask2_v) {
        return mf1_v + mask1_v + mf2_v + mask2_v;
    }

    const std::string f_name;
    pi_p4_id_t t_id;
    pi_p4_id_t a_id;
};

// THIS IS NOT TRUE ANYMORE NOW THAT WE HAVE THE IS_DEFAULT_ACTION FLAG
// TODO(antonin): remove the test?
// This test is the reason why we need 2 match fields in the table. If the match
// key is empty, the semantics of P4Runtime are different: it means "set the
// default entry".
TEST_F(TernaryTwoTest, MissingMatchField) {
    const std::string mf1_v;
    const std::string mask1_v;
    const std::string mf2_v("\xaa\xbb", 2);
    const std::string mask2_v("\xff\xff", 2);
    const std::string param_v(6, '\x00');
    auto entry = make_entry(mf1_v, mask1_v, mf2_v, mask2_v, param_v);
    const std::string zeros(4, '\x00');
    auto mk = make_match_key(zeros, zeros, mf2_v, mask2_v);
    auto mk_matcher = CorrectMatchKey(t_id, mk);
    EXPECT_CALL(*mock, table_entry_add(t_id, mk_matcher, _, _));
    auto status = add_entry(&entry);
    ASSERT_EQ(status.code(), Code::OK);
}
class ReadConstTableTest : public DeviceMgrTest {
 protected:
    ReadConstTableTest() {
        t_id = pi_p4info_table_id_from_name(p4info, "ConstTable");
        a_id = pi_p4info_action_id_from_name(p4info, "actionB");
    }

    void SetUp() override {
        DeviceMgrTest::SetUp();
        std::ifstream istream(entries_path);
        google::protobuf::io::IstreamInputStream istream_(&istream);
        google::protobuf::TextFormat::Parse(&istream_, &const_entries_request);
    }

    static constexpr const char *entries_path = TESTDATADIR
        "/"
        "unittest.entries.txt";

    pi_p4_id_t t_id;
    pi_p4_id_t a_id;
    p4v1::WriteRequest const_entries_request;
};

// This test is not representative of what bmv2 does. In bmv2 const entries are
// read from the bmv2 JSON and not added through the P4Runtime service /
// DeviceMgr. Here we use the p4runtime entries file generated by the p4c
// compiler to install the entries so this test is actually not very different
// from reading from a "normal" table.
TEST_F(ReadConstTableTest, P4RuntimeEntries) {
    EXPECT_CALL(*mock, table_entry_add(t_id, _, _, _)).Times(AnyNumber());
    {
        auto status = mgr.write(const_entries_request);
        ASSERT_EQ(status.code(), Code::OK);
    }

    EXPECT_CALL(*mock, table_entries_fetch(t_id, _)).Times(AnyNumber());
    p4v1::ReadResponse response;
    auto status = read_table_entries(t_id, &response);
    EXPECT_EQ(status.code(), Code::OK);
}

// This test on the other hand is representative of what bmv2 does. We by-pass
// DeviceMgr by using the C++ PI frontend directly.
TEST_F(ReadConstTableTest, OutOfBandEntries) {
    struct SessionTemp {
        SessionTemp() { pi_session_init(&sess); }
        ~SessionTemp() { pi_session_cleanup(sess); }
        pi_session_handle_t operator*() const { return sess; }
        pi_session_handle_t sess;
    };

    EXPECT_CALL(*mock, table_entry_add(t_id, _, _, _)).Times(AnyNumber());
    SessionTemp session;
    pi::MatchTable mt(*session, {device_id, 0}, p4info, t_id);
    for (const auto &update : const_entries_request.updates()) {
        pi::MatchKey mk(p4info, t_id);
        const auto &table_entry = update.entity().table_entry();
        const auto &mf = table_entry.match(0);
        const auto &mf_v = mf.exact().value();
        mk.set_exact(mf.field_id(), mf_v.data(), mf_v.size());
        pi::ActionEntry action_entry;
        action_entry.init_action_data(p4info, a_id);
        auto *action_data = action_entry.mutable_action_data();
        const auto &action = table_entry.action().action();
        const auto &param = action.params(0);
        const auto &param_v = param.value();
        action_data->set_arg(param.param_id(), param_v.data(), param_v.size());

        pi_entry_handle_t entry_h;
        EXPECT_EQ(mt.entry_add(mk, action_entry, false, &entry_h), PI_STATUS_SUCCESS);
    }

    EXPECT_CALL(*mock, table_entries_fetch(t_id, _)).Times(AnyNumber());
    p4v1::ReadResponse response;
    auto status = read_table_entries(t_id, &response);
    EXPECT_EQ(status.code(), Code::OK);
}
class MatchTableConstDefaultActionTest : public DeviceMgrTest {
 protected:
    MatchTableConstDefaultActionTest() {
        t_id = pi_p4info_table_id_from_name(p4info, "ConstDefaultActionTable");
        aB_id = pi_p4info_action_id_from_name(p4info, "actionB");
        aC_id = pi_p4info_action_id_from_name(p4info, "actionC");
    }

    p4v1::TableEntry make_entry(pi_p4_id_t a_id, const std::optional<std::string> &param_v) {
        p4v1::TableEntry table_entry;
        table_entry.set_table_id(t_id);
        table_entry.set_is_default_action(true);
        auto entry = table_entry.mutable_action();
        auto action = entry->mutable_action();
        action->set_action_id(a_id);
        if (param_v) {
            auto param = action->add_params();
            param->set_param_id(pi_p4info_action_param_id_from_name(p4info, a_id, "param"));
            param->set_value(*param_v);
        }
        return table_entry;
    }

    DeviceMgr::Status set_default(pi_p4_id_t a_id, const std::optional<std::string> &param_v) {
        auto table_entry = make_entry(a_id, param_v);
        return modify_entry(&table_entry);
    }

    pi_p4_id_t t_id;
    pi_p4_id_t aB_id;  // DEFAULT_ONLY scope, const default action
    pi_p4_id_t aC_id;  // TABLE_AND_DEFAULT scope
};

TEST_F(MatchTableConstDefaultActionTest, MutateParam) {
    EXPECT_EQ(set_default(aB_id, std::string("\xaa")),
              OneExpectedError(Code::PERMISSION_DENIED, "const default action"));
}

TEST_F(MatchTableConstDefaultActionTest, MutateAction) {
    EXPECT_EQ(set_default(aC_id, std::nullopt),
              OneExpectedError(Code::PERMISSION_DENIED, "const default action"));
}

TEST_F(MatchTableConstDefaultActionTest, GetBeforeSet) {
    p4v1::TableEntry entry;
    entry.set_table_id(t_id);
    entry.set_is_default_action(true);
    EXPECT_CALL(*mock, table_default_action_get(t_id, _));
    p4v1::ReadResponse response;
    auto status = read_table_entry(&entry, &response);
    ASSERT_OK(status);
    const auto &entities = response.entities();
    const auto &read_entry = entities.Get(0).table_entry();
    // It should be "\x01" as per the P4 program, but the P4Info does not include
    // that kind of information so the mock switch will set all the action
    // parameters to 0.
    // auto expected_entry = make_entry(aB_id, std::string("\x01"));
    auto expected_entry = make_entry(aB_id, std::string("\x00", 1));
    EXPECT_PROTO_EQ(read_entry, expected_entry);
}

class MatchTableActionAnnotationsTest : public DeviceMgrTest {
 protected:
    MatchTableActionAnnotationsTest() {
        t_id = pi_p4info_table_id_from_name(p4info, "ActionsAnnotationsTable");
        mf_id = pi_p4info_table_match_field_id_from_name(p4info, t_id, "header_test.field16");
        aA_id = pi_p4info_action_id_from_name(p4info, "actionA");
        aB_id = pi_p4info_action_id_from_name(p4info, "actionB");
        aC_id = pi_p4info_action_id_from_name(p4info, "actionC");
    }

    DeviceMgr::Status set_default(pi_p4_id_t a_id, const std::optional<std::string> &param_v) {
        p4v1::TableEntry table_entry;
        table_entry.set_table_id(t_id);
        table_entry.set_is_default_action(true);
        set_action(&table_entry, a_id, param_v);
        return modify_entry(&table_entry);
    }

    DeviceMgr::Status insert_entry(const std::string &mf_v, pi_p4_id_t a_id,
                                   const std::optional<std::string> &param_v) {
        p4v1::TableEntry table_entry;
        table_entry.set_table_id(t_id);
        auto mf = table_entry.add_match();
        mf->set_field_id(mf_id);
        auto mf_exact = mf->mutable_exact();
        mf_exact->set_value(mf_v);
        set_action(&table_entry, a_id, param_v);
        return add_entry(&table_entry);
    }

    pi_p4_id_t t_id;
    pi_p4_id_t mf_id;
    pi_p4_id_t aA_id;  // TABLE_AND_DEFAULT scope
    pi_p4_id_t aB_id;  // TABLE_ONLY scope
    pi_p4_id_t aC_id;  // DEFAULT_ONLY scope

 private:
    void set_action(p4v1::TableEntry *table_entry, pi_p4_id_t a_id,
                    const std::optional<std::string> &param_v) const {
        auto entry = table_entry->mutable_action();
        auto action = entry->mutable_action();
        action->set_action_id(a_id);
        if (param_v) {
            auto param = action->add_params();
            param->set_param_id(pi_p4info_action_param_id_from_name(p4info, a_id, "param"));
            param->set_value(*param_v);
        }
    }
};

TEST_F(MatchTableActionAnnotationsTest, TableAndDefault) {
    EXPECT_CALL(*mock, table_default_action_set(t_id, _));
    EXPECT_OK(set_default(aA_id, std::string(6, '\xaa')));
    EXPECT_CALL(*mock, table_entry_add(t_id, _, _, _));
    EXPECT_OK(insert_entry(std::string("\x01\x02"), aA_id, std::string(6, '\xaa')));
}

TEST_F(MatchTableActionAnnotationsTest, TableOnly) {
    EXPECT_CALL(*mock, table_default_action_set(t_id, _)).Times(Exactly(0));
    EXPECT_EQ(set_default(aB_id, std::string("\xaa")),
              OneExpectedError(Code::PERMISSION_DENIED,
                               "Cannot use TABLE_ONLY action as default action"));
    EXPECT_CALL(*mock, table_entry_add(t_id, _, _, _));
    EXPECT_OK(insert_entry(std::string("\x01\x02"), aB_id, std::string("\xaa")));
}

TEST_F(MatchTableActionAnnotationsTest, DefaultOnly) {
    EXPECT_CALL(*mock, table_default_action_set(t_id, _));
    EXPECT_OK(set_default(aC_id, std::nullopt));
    EXPECT_CALL(*mock, table_entry_add(t_id, _, _, _)).Times(Exactly(0));
    EXPECT_EQ(
        insert_entry(std::string("\x01\x02"), aC_id, std::nullopt),
        OneExpectedError(Code::PERMISSION_DENIED, "Cannot use DEFAULT_ONLY action in table entry"));
}

class IdleTimeoutTest : public ExactOneTest {
 protected:
    IdleTimeoutTest()
        : ExactOneTest("IdleTimeoutTable", "header_test.field16"), stream_receiver(&mgr) {}

    void SetUp() override { ExactOneTest::SetUp(); }

    // prevent name hiding
    using ExactOneTest::make_entry;

    template <typename Rep, typename Period>
    p4v1::TableEntry make_entry(const std::optional<std::string> &mf_v, const std::string &param_v,
                                const std::chrono::duration<Rep, Period> &timeout) {
        auto table_entry = make_entry(mf_v, param_v);
        table_entry.set_idle_timeout_ns(
            std::chrono::duration_cast<std::chrono::nanoseconds>(timeout).count());
        return table_entry;
    }

    template <typename Rep, typename Period>
    std::optional<p4v1::IdleTimeoutNotification> notification_receive(
        const std::chrono::duration<Rep, Period> &timeout) {
        return stream_receiver.get(timeout);
    }

    std::optional<p4v1::IdleTimeoutNotification> notification_receive() {
        return notification_receive(defaultTimeout);
    }

    static constexpr std::chrono::seconds defaultIdleTimeout{1};
    static constexpr std::chrono::milliseconds defaultTimeout{500};
    static constexpr std::chrono::milliseconds negativeTimeout{100};
    // DeviceMgr will not delay notifications (for batching) by more than 100ms
    static constexpr std::chrono::milliseconds notificationMaxDelay{100};

    StreamReceiver<p4v1::IdleTimeoutNotification> stream_receiver;
};

/* static */ constexpr std::chrono::seconds IdleTimeoutTest::defaultIdleTimeout;
/* static */
constexpr std::chrono::milliseconds IdleTimeoutTest::defaultTimeout;
/* static */
constexpr std::chrono::milliseconds IdleTimeoutTest::negativeTimeout;
/* static */
constexpr std::chrono::milliseconds IdleTimeoutTest::notificationMaxDelay;

TEST_F(IdleTimeoutTest, EntryAgeing) {
    std::string mf(2, '\xab');
    std::string adata(6, '\xcd');
    auto entry = make_entry(mf, adata, defaultIdleTimeout);

    auto *entry_matcher_ = new TableEntryMatcher_Direct(a_id, adata);
    entry_matcher_->set_ttl(entry.idle_timeout_ns());
    auto entry_matcher = ::testing::MakeMatcher(entry_matcher_);

    EXPECT_CALL(*mock, table_entry_add(t_id, _, entry_matcher, _));
    EXPECT_OK(add_entry(&entry));
    auto entry_handle = mock->get_table_entry_handle();
    EXPECT_EQ(mock->age_entry(t_id, entry_handle), PI_STATUS_SUCCESS);
    auto notification = notification_receive();
    ASSERT_NE(notification, std::nullopt);
    ASSERT_EQ(notification->table_entry_size(), 1);
    const auto &table_entry = notification->table_entry(0);
    entry.clear_action();
    EXPECT_PROTO_EQ(table_entry, entry);
    EXPECT_EQ(notification_receive(negativeTimeout), std::nullopt);
}

// Checks that idle notifications which are close to each other in time are
// batched together in the P4Runtime notification messages (to reduce client
// load). By default the DeviceMgr implementation delays notifications by at
// most 100ms.
TEST_F(IdleTimeoutTest, Buffering) {
    std::string adata(6, '\xcd');
    constexpr size_t num_entries = 3;
    EXPECT_CALL(*mock, table_entry_add(t_id, _, _, _)).Times(num_entries);
    for (size_t i = 0; i < num_entries; i++) {
        std::string mf(2, static_cast<char>(i));
        auto entry = make_entry(mf, adata, defaultIdleTimeout);
        EXPECT_OK(add_entry(&entry));
        auto entry_handle = mock->get_table_entry_handle();
        EXPECT_EQ(mock->age_entry(t_id, entry_handle), PI_STATUS_SUCCESS);
        std::this_thread::sleep_for(std::chrono::milliseconds(10));
    }
    auto notification = notification_receive();
    ASSERT_NE(notification, std::nullopt);
    EXPECT_EQ(notification->table_entry_size(), static_cast<int>(num_entries));
    EXPECT_EQ(notification_receive(negativeTimeout), std::nullopt);
}

// Checks that notifications are not buffered for too long.
TEST_F(IdleTimeoutTest, MaxBuffering) {
    std::string adata(6, '\xcd');
    constexpr size_t num_entries = 3;
    EXPECT_CALL(*mock, table_entry_add(t_id, _, _, _)).Times(num_entries);
    for (size_t i = 0; i < num_entries; i++) {
        std::string mf(2, static_cast<char>(i));
        auto entry = make_entry(mf, adata, defaultIdleTimeout);
        EXPECT_OK(add_entry(&entry));
        auto entry_handle = mock->get_table_entry_handle();
        EXPECT_EQ(mock->age_entry(t_id, entry_handle), PI_STATUS_SUCCESS);
        std::this_thread::sleep_for(notificationMaxDelay);
    }
    int num_notifications = 0;
    while (notification_receive() != std::nullopt) num_notifications++;
    EXPECT_GT(num_notifications, 1);
}

TEST_F(IdleTimeoutTest, ModifyTTL) {
    std::string mf(2, '\x00');
    std::string adata(6, '\xcd');
    auto entry = make_entry(mf, adata, defaultIdleTimeout);

    auto *entry_matcher_ = new TableEntryMatcher_Direct(a_id, adata);
    entry_matcher_->set_ttl(entry.idle_timeout_ns());
    auto entry_matcher = ::testing::MakeMatcher(entry_matcher_);

    EXPECT_CALL(*mock, table_entry_add(t_id, _, entry_matcher, _));
    EXPECT_OK(add_entry(&entry));

    entry.set_idle_timeout_ns(
        std::chrono::duration_cast<std::chrono::nanoseconds>(2 * defaultIdleTimeout).count());
    entry_matcher_->set_ttl(entry.idle_timeout_ns());

    EXPECT_CALL(*mock, table_entry_modify_wkey(t_id, _, entry_matcher));
    EXPECT_OK(modify_entry(&entry));

    entry_matcher_->set_ttl(std::nullopt);

    EXPECT_CALL(*mock, table_entry_modify_wkey(t_id, _, entry_matcher));
    EXPECT_OK(modify_entry(&entry));
}

TEST_F(IdleTimeoutTest, ReadEntry) {
    std::string mf(2, '\xab');
    std::string adata(6, '\xcd');
    auto entry = make_entry(mf, adata, defaultIdleTimeout);

    EXPECT_CALL(*mock, table_entry_add(t_id, _, _, _));
    EXPECT_OK(add_entry(&entry));

    EXPECT_CALL(*mock, table_entries_fetch_wkey(t_id, _, _)).Times(2);

    {
        p4v1::ReadResponse response;
        auto status = read_table_entry(&entry, &response);
        ASSERT_EQ(status.code(), Code::OK);
        const auto &entities = response.entities();
        ASSERT_EQ(1, entities.size());
        EXPECT_PROTO_EQ(entities.Get(0).table_entry(), entry);
    }

    entry.mutable_time_since_last_hit();

    {
        EXPECT_CALL(*mock, table_entry_get_remaining_ttl(t_id, _, _));
        p4v1::ReadResponse response;
        auto status = read_table_entry(&entry, &response);
        ASSERT_EQ(status.code(), Code::OK);
        const auto &entities = response.entities();
        ASSERT_EQ(1, entities.size());
        EXPECT_TRUE(entities.Get(0).table_entry().has_time_since_last_hit());
    }
}

}  // namespace
}  // namespace testing
}  // namespace proto
}  // namespace pi
