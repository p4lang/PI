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

#include <gtest/gtest.h>
#include <PI/proto/pi_server.h>
#include <string>
#include <vector>

namespace pi {
namespace proto {
namespace testing {
namespace {

const char grpc_server_addr[] = "0.0.0.0";

void StartGrpcServer(int port) {
  std::string bind_addr =
      std::string(grpc_server_addr) + ":" + std::to_string(port);
  PIGrpcServerRunAddr(bind_addr.c_str());
}

void ShutdownGrpcServer() {
  PIGrpcServerShutdown();
}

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
};

void CaptureLog(PILogSeverity_t severity, const char *msg, void *cookie) {
  auto *logs = static_cast<std::vector<CapturedLog> *>(cookie);
  logs->push_back({severity, msg});
}

// The C logger registration should accept a callback (and NULL to restore
// the default) without needing a running server. This only covers
// registration: end-to-end delivery of DeviceMgr messages through the
// callback requires a device operation.
TEST(TestPIGrpcServer, SetLogger) {
  std::vector<CapturedLog> logs;
  PIGrpcServerSetLogger(&CaptureLog, &logs);
  PIGrpcServerSetLogMinSeverity(PI_LOG_WARN);
  // Out-of-range severities are clamped, not stored as-is.
  PIGrpcServerSetLogMinSeverity(static_cast<PILogSeverity_t>(-1));
  PIGrpcServerSetLogMinSeverity(static_cast<PILogSeverity_t>(99));
  PIGrpcServerSetLogger(nullptr, nullptr);
  PIGrpcServerSetLogMinSeverity(PI_LOG_TRACE);
  EXPECT_TRUE(logs.empty());
}

}  // namespace
}  // namespace testing
}  // namespace proto
}  // namespace pi
