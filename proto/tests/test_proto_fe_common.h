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

#ifndef PROTO_TESTS_TEST_PROTO_FE_COMMON_H_
#define PROTO_TESTS_TEST_PROTO_FE_COMMON_H_

#include <gmock/gmock.h>

#include <chrono>
#include <condition_variable>
#include <mutex>
#include <optional>
#include <ostream>
#include <regex>
#include <string>
#include <vector>

#include "PI/frontends/proto/device_mgr.h"
#include "PI/p4info.h"
#include "PI/pi.h"
#include "google/rpc/code.pb.h"
#include "test_proto_fe_base.h"

// Needs to be in same namespace as google::rpc::Status for ADL
namespace google {
namespace rpc {
inline std::ostream &operator<<(std::ostream &out, const Status &status) {
    out << "Status(code=" << status.code() << ", message='" << status.message() << "', details=";
    for (const auto &error_any : status.details()) {
        p4v1::Error error;
        if (!error_any.UnpackTo(&error)) {
            out << "INVALID + ";
        } else {
            out << "Error(code=" << error.canonical_code() << ", message='" << error.message()
                << "') + ";
        }
    }
    out << ")";
    return out;
}
}  // namespace rpc
}  // namespace google

namespace pi {
namespace proto {
namespace testing {

// Used to make sure that a google::rpc::Status object has the correct format
// and contains a single p4v1::Error message with a matching canonical error
// code and message. The test writer can simply write the following:
// EXPECT_EQ(returned_status, OneExpectedError(expected_code [, expected_msg]));
struct OneExpectedError {
    OneExpectedError(Code code, const char *msg) : code(code), msg(msg) {}
    explicit OneExpectedError(Code code, const std::string msg = "") : code(code), msg(msg) {}

    friend std::ostream &operator<<(std::ostream &out, const OneExpectedError &error);

    Code code;
    std::string msg;
};

inline bool operator==(const DeviceMgr::Status &status, const OneExpectedError &expected) {
    if (status.code() != Code::UNKNOWN) return false;
    if (status.details().size() != 1) return false;
    const auto &error_any = status.details().Get(0);
    p4v1::Error error;
    if (!error_any.UnpackTo(&error)) return false;
    if (error.canonical_code() != expected.code) return false;
    if (!expected.msg.empty() && !std::regex_search(error.message(), std::regex(expected.msg))) {
        return false;
    }
    return true;
}

// TODO(antonin): uncommenting this triggers an unused warning due to the
// anonymous namespace, since we have only been using the operator above
// bool operator==(const OneExpectedError &expected,
//                 const DeviceMgr::Status &status) {
//   return operator ==(status, expected);
// }

inline std::ostream &operator<<(std::ostream &out, const OneExpectedError &error) {
    out << "code=" << error.code;
    if (!error.msg.empty()) out << ", message regex='" << error.msg << "'";
    return out;
}

// Used to make sure that a google::rpc::Status object has the correct format
// and contains the correct error codes in the details field, which is a
// repeated field of p4v1::Error messages (as Any messages).
struct ExpectedErrors {
    void push_back(Code code) { expected_codes.push_back(code); }

    Code at(size_t i) const { return expected_codes.at(i); }

    size_t size() const { return expected_codes.size(); }

    friend std::ostream &operator<<(std::ostream &out, const ExpectedErrors &error);

    std::vector<Code> expected_codes;
};

inline bool operator==(const DeviceMgr::Status &status, const ExpectedErrors &expected_errors) {
    if (status.code() != Code::UNKNOWN) return false;
    if (static_cast<size_t>(status.details().size()) != expected_errors.size()) return false;
    for (size_t i = 0; i < expected_errors.size(); i++) {
        const auto &error_any = status.details().Get(i);
        p4v1::Error error;
        if (!error_any.UnpackTo(&error)) return false;
        if (error.canonical_code() != expected_errors.at(i)) return false;
    }
    return true;
}

inline std::ostream &operator<<(std::ostream &out, const ExpectedErrors &errors) {
    out << "[";
    for (auto code : errors.expected_codes) out << "code=" << code << " + ";
    out << "]";
    return out;
}

// Can be used as a functor with InvokeWithoutArgs to keep track of asynchronous
// calls. You can then verify the number of calls or verify that no calls are
// performed.
struct CallCountTracker {
    pi_status_t operator()() {
        std::unique_lock<std::mutex> lock(m);
        cnt++;
        cv.notify_one();
        return PI_STATUS_SUCCESS;
    }

    template <typename Rep, typename Period>
    bool wait_for(int v, const std::chrono::duration<Rep, Period> &d) {
        std::unique_lock<std::mutex> lock(m);
        auto r = cv.wait_for(lock, d, [this, &v] { return cnt == v; });
        cnt = 0;
        return r;
    }

    template <typename Rep, typename Period>
    bool check_none(const std::chrono::duration<Rep, Period> &d) {
        std::unique_lock<std::mutex> lock(m);
        return !cv.wait_for(lock, d, [this] { return cnt != 0; });
    }

    int reset() {
        std::unique_lock<std::mutex> lock(m);
        int c = cnt;
        cnt = 0;
        return c;
    }

    int cnt{0};
    mutable std::mutex m;
    mutable std::condition_variable cv;
};

// Google Test fixture for Protobuf Frontend tests
class DeviceMgrTest : public DeviceMgrUnittestBaseTest {
 public:
    void SetUp() override {
        for (pi_port_t port = 1; port < numPorts; port++) {
            EXPECT_EQ(mock->port_status_set(port, PI_PORT_STATUS_UP), PI_STATUS_SUCCESS);
        }
        DeviceMgrUnittestBaseTest::SetUp();
    }

    static constexpr pi_port_t numPorts = 16;
};

// some helper macros to make the tests below a bit easier to read (maybe?)
#define EXPECT_CALL_GROUP_SET_MEMBERS(mock, ...) \
    EXPECT_CALL(mock, action_prof_group_set_members(__VA_ARGS__))
#define EXPECT_CALL_GROUP_ADD_MEMBER(mock, ...) \
    EXPECT_CALL(mock, action_prof_group_add_member(__VA_ARGS__))
#define EXPECT_CALL_GROUP_REMOVE_MEMBER(mock, ...) \
    EXPECT_CALL(mock, action_prof_group_remove_member(__VA_ARGS__))

#define EXPECT_NO_CALL_GROUP_ADD_MEMBER(mock)                                                 \
    EXPECT_CALL(mock, action_prof_group_add_member(::testing::_, ::testing::_, ::testing::_)) \
        .Times(0)
#define EXPECT_NO_CALL_GROUP_REMOVE_MEMBER(mock)                                                 \
    EXPECT_CALL(mock, action_prof_group_remove_member(::testing::_, ::testing::_, ::testing::_)) \
        .Times(0)
#define EXPECT_NO_CALL_GROUP_SET_MEMBERS(mock)                                                \
    EXPECT_CALL(mock, action_prof_group_set_members(::testing::_, ::testing::_, ::testing::_, \
                                                    ::testing::_))                            \
        .Times(0)

class ExactOneTest : public DeviceMgrTest {
 protected:
    ExactOneTest(const std::string &t_name, const std::string &f_name) : f_name(f_name) {
        t_id = pi_p4info_table_id_from_name(p4info, t_name.c_str());
        a_id = pi_p4info_action_id_from_name(p4info, "actionA");
    }

    ExactOneTest() : ExactOneTest("ExactOne", "header_test.field32") {}

    p4v1::TableEntry make_entry(const std::optional<std::string> &mf_v,
                                const std::string &param_v) {
        p4v1::TableEntry table_entry;
        table_entry.set_table_id(t_id);
        if (mf_v) {
            auto mf = table_entry.add_match();
            mf->set_field_id(
                pi_p4info_table_match_field_id_from_name(p4info, t_id, f_name.c_str()));
            auto mf_exact = mf->mutable_exact();
            mf_exact->set_value(*mf_v);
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

}  // namespace testing
}  // namespace proto
}  // namespace pi

#endif  // PROTO_TESTS_TEST_PROTO_FE_COMMON_H_
