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

#ifndef PROTO_TESTS_MATCHERS_H_
#define PROTO_TESTS_MATCHERS_H_

#include <gmock/gmock.h>

#include <iosfwd>
#include <optional>
#include <string>
#include <unordered_map>

#include "PI/pi.h"
#include "PI/pi_clone.h"
#include "p4/v1/p4runtime.pb.h"

namespace pi {
namespace proto {
namespace testing {

using ::testing::MakeMatcher;
using ::testing::Matcher;
using ::testing::MatcherInterface;
using ::testing::MatchResultListener;

class IsOkMatcher : public MatcherInterface<::google::rpc::Status> {
    bool MatchAndExplain(::google::rpc::Status status,
                         MatchResultListener *listener) const override;

    void DescribeTo(std::ostream *os) const override;

    void DescribeNegationTo(std::ostream *os) const override;
};

inline Matcher<::google::rpc::Status> IsOk() { return MakeMatcher(new IsOkMatcher()); }

// Recent versions of Protobuf may provide EXPECT_OK
#undef ASSERT_OK
#define ASSERT_OK(status) ASSERT_THAT(status, IsOk())
#undef EXPECT_OK
#define EXPECT_OK(status) EXPECT_THAT(status, IsOk())

// Very poor man's version of EqualsProto, which is not available in gmock yet
// See https://github.com/google/googletest/issues/1761

class ProtoEqMatcher : public MatcherInterface<const ::google::protobuf::Message &> {
 public:
    explicit ProtoEqMatcher(const ::google::protobuf::Message &expected);

 private:
    bool MatchAndExplain(const ::google::protobuf::Message &actual,
                         MatchResultListener *listener) const override;

    void DescribeTo(std::ostream *os) const override;

    void DescribeNegationTo(std::ostream *os) const override;

    const ::google::protobuf::Message &expected;
};

inline Matcher<const ::google::protobuf::Message &> ProtoEq(
    const ::google::protobuf::Message &expected) {
    return MakeMatcher(new ProtoEqMatcher(expected));
}

#define EXPECT_PROTO_EQ(actual, expected) EXPECT_THAT(actual, ProtoEq(expected));

class ProtoEqAsSetMatcher : public MatcherInterface<const ::google::protobuf::Message &> {
 public:
    explicit ProtoEqAsSetMatcher(const ::google::protobuf::Message &expected);

 private:
    bool MatchAndExplain(const ::google::protobuf::Message &actual,
                         MatchResultListener *listener) const override;

    void DescribeTo(std::ostream *os) const override;

    void DescribeNegationTo(std::ostream *os) const override;

    const ::google::protobuf::Message &expected;
};

inline Matcher<const ::google::protobuf::Message &> ProtoEqAsSet(
    const ::google::protobuf::Message &expected) {
    return MakeMatcher(new ProtoEqAsSetMatcher(expected));
}

#define EXPECT_PROTO_EQ_AS_SET(actual, expected) EXPECT_THAT(actual, ProtoEqAsSet(expected));

// This is a very verbose matcher but it has the advantage to print convenient
// error messages. Not sure I could achieve such a nice result by only using
// googlemock base matchers (e.g. Field...)
class MatchKeyMatcher : public MatcherInterface<const pi_match_key_t *> {
 public:
    MatchKeyMatcher(pi_p4_id_t t_id, const std::string &v);

    bool MatchAndExplain(const pi_match_key_t *mk, MatchResultListener *listener) const override;

    void DescribeTo(std::ostream *os) const override;

    void DescribeNegationTo(std::ostream *os) const override;

 private:
    pi_p4_id_t t_id;
    std::string v;
};

inline Matcher<const pi_match_key_t *> CorrectMatchKey(pi_p4_id_t t_id, const std::string &v) {
    return MakeMatcher(new MatchKeyMatcher(t_id, v));
}

class ActionDataMatcher : public MatcherInterface<const pi_action_data_t *> {
 public:
    ActionDataMatcher(pi_p4_id_t a_id, const std::string &v);

    bool MatchAndExplain(const pi_action_data_t *action_data,
                         MatchResultListener *listener) const override;

    void DescribeTo(std::ostream *os) const override;

    void DescribeNegationTo(std::ostream *os) const override;

 private:
    pi_p4_id_t a_id;
    std::string v;
};

inline Matcher<const pi_action_data_t *> CorrectActionData(pi_p4_id_t a_id, const std::string &v) {
    return MakeMatcher(new ActionDataMatcher(a_id, v));
}

class MeterSpecMatcher : public MatcherInterface<const pi_meter_spec_t *> {
 public:
    MeterSpecMatcher(const p4::v1::MeterConfig &config, pi_meter_unit_t meter_unit,
                     pi_meter_type_t meter_type);

    explicit MeterSpecMatcher(const pi_meter_spec_t &spec);

    bool MatchAndExplain(const pi_meter_spec_t *spec, MatchResultListener *listener) const override;

    void DescribeTo(std::ostream *os) const override;

    void DescribeNegationTo(std::ostream *os) const override;

 private:
    pi_meter_spec_t expected_spec;
};

inline Matcher<const pi_meter_spec_t *> CorrectMeterSpec(const p4::v1::MeterConfig &config,
                                                         pi_meter_unit_t meter_unit,
                                                         pi_meter_type_t meter_type) {
    return MakeMatcher(new MeterSpecMatcher(config, meter_unit, meter_type));
}

inline Matcher<const pi_meter_spec_t *> CorrectMeterSpec(const pi_meter_spec_t &spec) {
    return MakeMatcher(new MeterSpecMatcher(spec));
}

class CounterDataMatcher : public MatcherInterface<const pi_counter_data_t *> {
 public:
    CounterDataMatcher(const p4::v1::CounterData &data, bool check_bytes, bool check_packets);

    bool MatchAndExplain(const pi_counter_data_t *pi_data,
                         MatchResultListener *listener) const override;

    void DescribeTo(std::ostream *os) const override;

    void DescribeNegationTo(std::ostream *os) const override;

 private:
    p4::v1::CounterData data;
    bool check_bytes;
    bool check_packets;
};

inline Matcher<const pi_counter_data_t *> CorrectCounterData(const p4::v1::CounterData &data,
                                                             bool check_bytes, bool check_packets) {
    return MakeMatcher(new CounterDataMatcher(data, check_bytes, check_packets));
}

class TableEntryMatcher_Base {
 public:
    void add_direct_meter(pi_p4_id_t meter_id, const p4::v1::MeterConfig &config,
                          pi_meter_unit_t meter_unit, pi_meter_type_t meter_type);

    void add_direct_counter(pi_p4_id_t counter_id, const p4::v1::CounterData &data,
                            bool check_bytes, bool check_packets);

    // std::nullopt means to TTL expected in the entry properties
    void set_ttl(std::optional<int64_t> ttl_ns);

 protected:
    TableEntryMatcher_Base();

    bool match_direct(const pi_table_entry_t *t_entry, MatchResultListener *listener) const;

    std::unordered_map<pi_p4_id_t, MeterSpecMatcher> meters;
    std::unordered_map<pi_p4_id_t, CounterDataMatcher> counters;
    std::optional<int64_t> ttl;
};

class TableEntryMatcher_Direct : public TableEntryMatcher_Base,
                                 public MatcherInterface<const pi_table_entry_t *> {
 public:
    TableEntryMatcher_Direct(pi_p4_id_t a_id, const std::string &v);

    bool MatchAndExplain(const pi_table_entry_t *t_entry,
                         MatchResultListener *listener) const override;

    void DescribeTo(std::ostream *os) const override;

    void DescribeNegationTo(std::ostream *os) const override;

 private:
    ActionDataMatcher action_data_matcher;
};

inline Matcher<const pi_table_entry_t *> CorrectTableEntryDirect(pi_p4_id_t a_id,
                                                                 const std::string &v) {
    return MakeMatcher(new TableEntryMatcher_Direct(a_id, v));
}

class TableEntryMatcher_Indirect : public TableEntryMatcher_Base,
                                   public MatcherInterface<const pi_table_entry_t *> {
 public:
    explicit TableEntryMatcher_Indirect(pi_indirect_handle_t h);

    bool MatchAndExplain(const pi_table_entry_t *t_entry,
                         MatchResultListener *listener) const override;

    void DescribeTo(std::ostream *os) const override;

    void DescribeNegationTo(std::ostream *os) const override;

 private:
    pi_indirect_handle_t h;
};

inline Matcher<const pi_table_entry_t *> CorrectTableEntryIndirect(pi_indirect_handle_t h) {
    return MakeMatcher(new TableEntryMatcher_Indirect(h));
}

class CloneSessionConfigMatcher : public MatcherInterface<const pi_clone_session_config_t *> {
 public:
    explicit CloneSessionConfigMatcher(const p4::v1::CloneSessionEntry &session_entry);

    bool MatchAndExplain(const pi_clone_session_config_t *session_config,
                         MatchResultListener *listener) const override;

    void DescribeTo(std::ostream *os) const override;

    void DescribeNegationTo(std::ostream *os) const override;

 private:
    p4::v1::CloneSessionEntry session_entry;
};

inline Matcher<const pi_clone_session_config_t *> CorrectCloneSessionConfig(
    const p4::v1::CloneSessionEntry &session_entry) {
    return MakeMatcher(new CloneSessionConfigMatcher(session_entry));
}

MATCHER_P(EqDigestConfig, config, "") {
    return (arg->max_size == config.max_list_size()) &&
           (arg->max_timeout_ns == config.max_timeout_ns());
}

}  // namespace testing
}  // namespace proto
}  // namespace pi

#endif  // PROTO_TESTS_MATCHERS_H_
