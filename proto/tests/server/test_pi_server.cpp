// Copyright (c) 2017, Google Inc.
// SPDX-License-Identifier: Apache-2.0
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

#include <PI/proto/pi_server.h>
#include <gtest/gtest.h>

#include <string>
#include <vector>

#include "src/logger.h"

namespace pi {
namespace proto {
namespace testing {
namespace {

const char grpc_server_addr[] = "0.0.0.0";

void StartGrpcServer(int port) {
    std::string bind_addr = std::string(grpc_server_addr) + ":" + std::to_string(port);
    PIGrpcServerRunAddr(bind_addr.c_str());
}

void ShutdownGrpcServer() { PIGrpcServerShutdown(); }

TEST(TestPIGrpcServer, DefaultPort) {
    // maybe we should just get rid of the tests in this file now that we let the
    // OS bind to any port and use PIGrpcServerGetPort() in other tests
    int port = 1024;
    for (; port < 4096; port++) {
        StartGrpcServer(port);
        if (PIGrpcServerGetPort() == port) break;
    }
    ASSERT_EQ(PIGrpcServerGetPort(), port);
    ShutdownGrpcServer();
}

TEST(TestPIGrpcServer, RandomPort) {
    StartGrpcServer(0);
    EXPECT_NE(PIGrpcServerGetPort(), 0);
    ShutdownGrpcServer();
}

struct CapturedLog {
    PILogSeverity_t severity;
    std::string msg;
    void *cookie;
};

void CaptureLog(PILogSeverity_t severity, const char *msg, void *cookie) {
    auto *logs = static_cast<std::vector<CapturedLog> *>(cookie);
    logs->push_back({severity, msg, cookie});
}

// Exercise the C logger callback through Logger::get() directly, without
// starting a server: delivery, severity filtering, message and cookie,
// and that resetting the logger stops delivery.
TEST(TestPIGrpcServer, SetLogger) {
    std::vector<CapturedLog> logs;
    auto *logger = pi::fe::proto::Logger::get();
    PIGrpcServerSetLogger(&CaptureLog, &logs);

    // Out-of-range severities are clamped as ints, before any enum
    // conversion: -1 clamps to TRACE, so an INFO message is delivered.
    PIGrpcServerSetLogMinSeverity(-1);
    logger->info(std::string("hello"));
    ASSERT_EQ(logs.size(), 1u);
    EXPECT_EQ(logs[0].severity, PI_LOG_INFO);
    EXPECT_EQ(logs[0].msg, "hello");
    EXPECT_EQ(logs[0].cookie, static_cast<void *>(&logs));

    // Severity filtering: below WARN is dropped, WARN and above delivered.
    PIGrpcServerSetLogMinSeverity(PI_LOG_WARN);
    logger->info(std::string("dropped"));
    logger->warn(std::string("kept"));
    ASSERT_EQ(logs.size(), 2u);
    EXPECT_EQ(logs[1].severity, PI_LOG_WARN);
    EXPECT_EQ(logs[1].msg, "kept");

    // 99 clamps to CRITICAL: WARN is now dropped, CRITICAL delivered.
    PIGrpcServerSetLogMinSeverity(99);
    logger->warn(std::string("dropped too"));
    logger->critical(std::string("critical kept"));
    ASSERT_EQ(logs.size(), 3u);
    EXPECT_EQ(logs[2].severity, PI_LOG_CRITICAL);
    EXPECT_EQ(logs[2].msg, "critical kept");

    // Resetting the logger stops delivery to the callback.
    PIGrpcServerSetLogger(nullptr, nullptr);
    PIGrpcServerSetLogMinSeverity(PI_LOG_TRACE);
    logger->error(std::string("not delivered"));
    EXPECT_EQ(logs.size(), 3u);
}

}  // namespace
}  // namespace testing
}  // namespace proto
}  // namespace pi
