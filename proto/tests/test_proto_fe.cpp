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
#include <google/protobuf/util/message_differencer.h>

#include "PI/proto/util.h"
#include "stream_receiver.h"
#include "test_proto_fe_common.h"

namespace pi {
namespace proto {
namespace testing {
namespace {

using google::protobuf::util::MessageDifferencer;
using ::testing::_;
using ::testing::IsNull;
using ::testing::Return;

TEST_F(DeviceMgrTest, ResourceTypeFromId) {
    using Type = p4configv1::P4Ids;
    using pi::proto::util::resource_type_from_id;
    auto a_id = pi_p4info_action_id_from_name(p4info, "actionA");
    ASSERT_EQ(Type::ACTION, resource_type_from_id(a_id));
    auto t_id = pi_p4info_table_id_from_name(p4info, "ExactOne");
    ASSERT_EQ(Type::TABLE, resource_type_from_id(t_id));
    auto act_prof_id = pi_p4info_act_prof_id_from_name(p4info, "ActProfWS");
    ASSERT_EQ(Type::ACTION_PROFILE, resource_type_from_id(act_prof_id));
    auto dc_id = pi_p4info_counter_id_from_name(p4info, "ExactOne_counter");
    ASSERT_EQ(Type::DIRECT_COUNTER, resource_type_from_id(dc_id));
    auto dm_id = pi_p4info_meter_id_from_name(p4info, "ExactOne_meter");
    ASSERT_EQ(Type::DIRECT_METER, resource_type_from_id(dm_id));
    auto c_id = pi_p4info_counter_id_from_name(p4info, "CounterA");
    ASSERT_EQ(Type::COUNTER, resource_type_from_id(c_id));
    auto m_id = pi_p4info_meter_id_from_name(p4info, "MeterA");
    ASSERT_EQ(Type::METER, resource_type_from_id(m_id));
    ASSERT_EQ(Type::UNSPECIFIED, resource_type_from_id(pi::proto::util::invalid_id()));
}

TEST_F(DeviceMgrTest, PipelineConfigGet) {
    using GetConfigRequest = p4v1::GetForwardingPipelineConfigRequest;
    {
        p4v1::ForwardingPipelineConfig config;
        auto status = mgr.pipeline_config_get(GetConfigRequest::ALL, &config);
        ASSERT_OK(status);
        EXPECT_TRUE(MessageDifferencer::Equals(config.p4info(), p4info_proto));
        EXPECT_EQ(config.cookie().cookie(), cookie);
        EXPECT_EQ(config.p4_device_config(), dummy_device_config);
    }
    {
        p4v1::ForwardingPipelineConfig config;
        auto status = mgr.pipeline_config_get(GetConfigRequest::COOKIE_ONLY, &config);
        ASSERT_OK(status);
        EXPECT_FALSE(config.has_p4info());
        EXPECT_EQ(config.cookie().cookie(), cookie);
        EXPECT_EQ(config.p4_device_config(), "");
    }
    {
        p4v1::ForwardingPipelineConfig config;
        auto status = mgr.pipeline_config_get(GetConfigRequest::P4INFO_AND_COOKIE, &config);
        ASSERT_OK(status);
        EXPECT_TRUE(MessageDifferencer::Equals(config.p4info(), p4info_proto));
        EXPECT_EQ(config.cookie().cookie(), cookie);
        EXPECT_EQ(config.p4_device_config(), "");
    }
    {
        p4v1::ForwardingPipelineConfig config;
        auto status = mgr.pipeline_config_get(GetConfigRequest::DEVICE_CONFIG_AND_COOKIE, &config);
        ASSERT_OK(status);
        EXPECT_FALSE(config.has_p4info());
        EXPECT_EQ(config.cookie().cookie(), cookie);
        EXPECT_EQ(config.p4_device_config(), dummy_device_config);
    }
}

TEST_F(DeviceMgrTest, PipelineConfigGetLarge) {
    std::string large_device_config(32768, 'a');
    {
        p4v1::ForwardingPipelineConfig config;
        config.mutable_p4info()->CopyFrom(p4info_proto);
        config.set_p4_device_config(large_device_config);
        EXPECT_CALL(*mock, table_idle_timeout_config_set(
                               pi_p4info_table_id_from_name(p4info, "IdleTimeoutTable"), _));
        ASSERT_OK(mgr.pipeline_config_set(
            p4v1::SetForwardingPipelineConfigRequest_Action_VERIFY_AND_COMMIT, config));
    }
    using GetConfigRequest = p4v1::GetForwardingPipelineConfigRequest;
    {
        p4v1::ForwardingPipelineConfig config;
        ASSERT_OK(mgr.pipeline_config_get(GetConfigRequest::ALL, &config));
        EXPECT_TRUE(MessageDifferencer::Equals(config.p4info(), p4info_proto));
        EXPECT_FALSE(config.has_cookie());
        // avoid printing the large strings in case of failure
        EXPECT_TRUE(config.p4_device_config() == large_device_config)
            << "Large device config does not match.";
    }
}
// Placeholder for PVS (Parser Value Set) tests: for now there is no support in
// DeviceMgr
class PVSTest : public DeviceMgrTest {};

TEST_F(PVSTest, Write) {
    p4v1::WriteRequest request;
    auto *update = request.add_updates();
    update->set_type(p4v1::Update::MODIFY);
    auto *entity = update->mutable_entity();
    auto *pvs_entry = entity->mutable_value_set_entry();
    (void)pvs_entry;
    auto status = mgr.write(request);
    EXPECT_EQ(status, OneExpectedError(Code::UNIMPLEMENTED));
}

TEST_F(PVSTest, Read) {
    p4v1::ReadRequest request;
    p4v1::ReadResponse response;
    auto *entity = request.add_entities();
    // set oneof to PVS
    auto *pvs_entry = entity->mutable_value_set_entry();
    (void)pvs_entry;
    auto status = mgr.read(request, &response);
    EXPECT_EQ(status.code(), Code::UNIMPLEMENTED);
}
// for digest tests, see test_proto_fe_digest.cpp
class DigestTest : public DeviceMgrTest {};

TEST_F(DigestTest, WriteAndRead) {
    auto digest_id = pi_p4info_digest_id_from_name(p4info, "test_digest_t");
    ASSERT_NE(digest_id, 0u);
    p4v1::WriteRequest request;
    auto *update = request.add_updates();
    update->set_type(p4v1::Update::INSERT);
    auto *entity = update->mutable_entity();
    auto *digest_entry = entity->mutable_digest_entry();
    digest_entry->set_digest_id(digest_id);
    digest_entry->mutable_config()->set_max_list_size(100);
    EXPECT_CALL(*mock, learn_config_set(digest_id, EqDigestConfig(digest_entry->config())));
    EXPECT_OK(mgr.write(request));
    p4v1::ReadResponse response;
    EXPECT_OK(mgr.read_one(*entity, &response));
    const auto &read_entities = response.entities();
    ASSERT_EQ(read_entities.size(), 1);
    EXPECT_PROTO_EQ(read_entities.Get(0).digest_entry(), *digest_entry);
    update->set_type(p4v1::Update::DELETE);
    EXPECT_CALL(*mock, learn_config_set(digest_id, IsNull()));
    EXPECT_OK(mgr.write(request));
}
class StreamErrorTest : public DeviceMgrTest {
 protected:
    StreamErrorTest() : stream_receiver(&mgr) {}

    DeviceMgr::Status send_packet() {
        p4v1::StreamMessageRequest request;
        auto *packet = request.mutable_packet();
        packet->set_payload(std::string(10, '\xab'));
        return mgr.stream_message_request_handle(request);
    }

    template <typename Rep, typename Period>
    std::optional<p4v1::StreamError> error_receive(
        const std::chrono::duration<Rep, Period> &timeout) {
        return stream_receiver.get(timeout);
    }

    static constexpr std::chrono::milliseconds defaultTimeout{500};
    static constexpr std::chrono::milliseconds negativeTimeout{200};

    StreamReceiver<p4v1::StreamError> stream_receiver;
};

/* static */
constexpr std::chrono::milliseconds StreamErrorTest::defaultTimeout;
/* static */
constexpr std::chrono::milliseconds StreamErrorTest::negativeTimeout;

TEST_F(StreamErrorTest, StreamErrorDisabled) {
    EXPECT_CALL(*mock, packetout_send(_, _)).WillOnce(Return(PI_STATUS_TARGET_ERROR));
    auto status = send_packet();
    EXPECT_NE(status.code(), Code::OK);
    EXPECT_EQ(error_receive(negativeTimeout), std::nullopt);
}

TEST_F(StreamErrorTest, StreamErrorEnabled) {
    // enable stream error-reporting
    p4::server::v1::Config config;
    config.mutable_stream()->set_error_reporting(p4::server::v1::StreamConfig::ENABLED);
    EXPECT_OK(mgr.server_config_set(config));

    EXPECT_CALL(*mock, packetout_send(_, _)).WillOnce(Return(PI_STATUS_TARGET_ERROR));
    auto status = send_packet();
    EXPECT_NE(status.code(), Code::OK);
    auto stream_error = error_receive(defaultTimeout);
    EXPECT_NE(stream_error, std::nullopt);
    EXPECT_TRUE(stream_error->has_packet_out());
}

// This test cannot be part of the StreamErrorTest suite since we need to call
// DeviceMgr::init which can only be called once.
TEST(DefaultServerConfig, Parse) {
    p4::server::v1::Config config;
    config.mutable_stream()->set_error_reporting(p4::server::v1::StreamConfig::ENABLED);
    std::string config_text;
    google::protobuf::TextFormat::PrintToString(config, &config_text);

    {
        auto status = DeviceMgr::init(config_text, "v1");
        EXPECT_OK(status);
    }

    DeviceMgr::device_id_t device_id(1);
    DeviceMgr device(device_id);
    {
        p4::server::v1::Config config_read;
        auto status = device.server_config_get(&config_read);
        EXPECT_OK(status);
        EXPECT_PROTO_EQ(config_read, config);
    }

    DeviceMgr::destroy();
}

}  // namespace
}  // namespace testing
}  // namespace proto
}  // namespace pi
