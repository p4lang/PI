/* Copyright 2013-present Barefoot Networks, Inc.
 * Copyright 2022 VMware, Inc.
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

#include <PI/frontends/proto/device_mgr.h>
#include <PI/frontends/proto/logging.h>

#include <grpcpp/grpcpp.h>
// #include <grpcpp/support/error_details.h>

#include <memory>
#include <mutex>
#include <set>
#include <shared_mutex>
#include <string>
#include <thread>
#include <unordered_map>

#include "PI/proto/pi_server.h"
#include "gnmi.h"
#include "gnmi/gnmi.grpc.pb.h"
#include "google/rpc/code.pb.h"
#include "log.h"
#include "p4/server/v1/config.grpc.pb.h"
#include "p4/v1/p4runtime.grpc.pb.h"
#include "pi_server_testing.h"
#include "server_config/server_config.h"
#include "uint128.h"

using grpc::Server;
using grpc::ServerBuilder;
using grpc::ServerContext;
using grpc::ServerWriter;
using grpc::ServerReaderWriter;
using grpc::Status;
using grpc::StatusCode;

using pi::fe::proto::DeviceMgr;

namespace p4v1 = ::p4::v1;
namespace p4serverv1 = ::p4::server::v1;

namespace pi {

namespace server {

namespace {

constexpr char p4runtime_api_version[] = "1.3.0";

// Copied from
// https://github.com/grpc/grpc/blob/master/src/cpp/util/error_details.cc
// Cannot use libgrpc++_error_details, as the library includes
// generated code for google.rpc.Status which clashes with libpiproto
// TODO(unknown): find a solution
Status SetErrorDetails(const ::google::rpc::Status& from, grpc::Status* to) {
  using grpc::Status;
  using grpc::StatusCode;
  if (to == nullptr) {
    return Status(StatusCode::FAILED_PRECONDITION, "");
  }
  StatusCode code = StatusCode::UNKNOWN;
  if (from.code() >= StatusCode::OK && from.code() <= StatusCode::DATA_LOSS) {
    code = static_cast<StatusCode>(from.code());
  }
  *to = Status(code, from.message(), from.SerializeAsString());
  return Status::OK;
}

// DeviceMgr::Status == google::rpc::Status
grpc::Status to_grpc_status(const DeviceMgr::Status &from) {
  grpc::Status to;
  // auto conversion_status = grpc::SetErrorDetails(from, &to);
  auto conversion_status = SetErrorDetails(from, &to);
  // This can only fail if the second argument to SetErrorDetails is a nullptr,
  // which cannot be the case here
  assert(conversion_status.ok());
  return to;
}

grpc::Status no_pipeline_config_status() {
  return grpc::Status(grpc::StatusCode::FAILED_PRECONDITION,
                      "No forwarding pipeline config set for this device");
}

grpc::Status not_primary_status() {
  return grpc::Status(grpc::StatusCode::PERMISSION_DENIED, "Not primary");
}

using StreamChannelReaderWriter = grpc::ServerReaderWriter<
  p4v1::StreamMessageResponse, p4v1::StreamMessageRequest>;

class ConnectionId {
 public:
  using Id = Uint128;

  static Id get() {
    auto &instance_ = instance();
    return instance_.current_id++;
  }

 private:
  ConnectionId()
      : current_id(0, 1) { }

  static ConnectionId &instance() {
    static ConnectionId instance;
    return instance;
  }

  Id current_id;
};

class Connection {
 public:
  static std::unique_ptr<Connection> make(const std::string &role,
                                          const Uint128 &election_id,
                                          StreamChannelReaderWriter *stream,
                                          ServerContext *context) {
    (void) context;
    return std::unique_ptr<Connection>(
        new Connection(ConnectionId::get(), role, election_id, stream));
  }

  const ConnectionId::Id &connection_id() const { return connection_id_; }
  // empty for the default role
  const std::string &role() const { return role_; }
  const Uint128 &election_id() const { return election_id_; }
  StreamChannelReaderWriter *stream() const { return stream_; }

  void set_election_id(const Uint128 &election_id) {
    election_id_ = election_id;
  }

 private:
  Connection(ConnectionId::Id connection_id, const std::string &role,
             const Uint128 &election_id, StreamChannelReaderWriter *stream)
      : connection_id_(connection_id), role_(role), election_id_(election_id),
        stream_(stream) { }

  ConnectionId::Id connection_id_{0};
  std::string role_;
  Uint128 election_id_{0};
  StreamChannelReaderWriter *stream_{nullptr};
};

class DeviceState {
 public:
  // Connections are grouped by role, and the first one for each role is the
  // primary for that role.
  struct CompareConnections {
    bool operator()(const Connection *c1, const Connection *c2) const {
      if (c1->role() != c2->role()) return c1->role() < c2->role();
      return c1->election_id() > c2->election_id();
    }
  };
  using Connections = std::set<Connection *, CompareConnections>;

  static constexpr size_t max_connections = 16;

  explicit DeviceState(DeviceMgr::device_id_t device_id)
      : device_id(device_id), server_config(default_server_config) { }

  DeviceMgr *get_p4_mgr() {
    auto lock = shared_lock();
    return device_mgr.get();
  }

  DeviceMgr *get_or_add_p4_mgr() {
    auto lock = unique_lock();
    if (device_mgr == nullptr) {
      device_mgr.reset(new DeviceMgr(device_id));
      auto status = device_mgr->server_config_set(
          server_config.get_config());
      // Should not fail here since we accepted the config previously
      // TODO(antonin): return something like StatusOr<DeviceMgr *> to handle
      // potential error cases nonetheless?
      assert(status.code() == ::google::rpc::Code::OK);
    }
    return device_mgr.get();
  }

  Status set_server_config(const p4serverv1::Config &config) {
    server_config.set_config(config);
    auto lock = unique_lock();
    if (device_mgr != nullptr) {
      return to_grpc_status(device_mgr->server_config_set(config));
    }
    return Status::OK;
  }

  p4serverv1::Config get_server_config() {
    return server_config.get_config();
  }

  // Role configs are not supported, which means that every role has full
  // pipeline access and that its primary receives all the messages. An error is
  // only sent to the client whose request caused it.
  void send_stream_message(p4v1::StreamMessageResponse *msg) {
    auto lock = shared_lock();
    std::lock_guard<std::mutex> packetin_lock(packetin_mutex);
    auto success = false;
    for (auto connection : connections) {
      auto is_recipient = msg->has_error() ?
          (connection == stream_request_sender) : is_primary(connection);
      if (is_recipient && connection->stream()->Write(*msg)) success = true;
    }
    if (msg->has_packet() && success) {
      SIMPLELOG << "PACKET IN\n";
      pkt_in_count++;
    }
  }

  uint64_t get_pkt_in_count() {
    std::lock_guard<std::mutex> packetin_lock(packetin_mutex);
    return pkt_in_count;
  }

  Status add_connection(Connection *connection) {
    auto lock = unique_lock();
    if (connections.size() >= max_connections)
      return Status(StatusCode::RESOURCE_EXHAUSTED, "Too many connections");
    auto p = connections.insert(connection);
    if (!p.second) {
      return Status(StatusCode::INVALID_ARGUMENT,
                    "Election id already exists");
    }
    SIMPLELOG << "New connection\n";
    if (is_primary(connection))
      notify_all(connection->role());
    else
      notify_one(connection);
    return Status::OK;
  }

  Status update_connection(Connection *connection,
                           const Uint128 &new_election_id) {
    auto lock = unique_lock();
    const auto old_election_id = connection->election_id();
    if (old_election_id == new_election_id) return Status::OK;
    auto connection_it = connections.find(connection);
    assert(connection_it != connections.end());
    auto was_primary = is_primary(connection);
    connections.erase(connection_it);
    connection->set_election_id(new_election_id);
    auto p = connections.insert(connection);
    if (!p.second) {
      connection->set_election_id(old_election_id);
      auto restored = connections.insert(connection);
      assert(restored.second);
      (void)restored;
      return Status(StatusCode::INVALID_ARGUMENT,
                    "New election id already exists");
    }
    auto primary_changed = (is_primary(connection) != was_primary);
    if (primary_changed)
      notify_all(connection->role());
    else
      notify_one(connection);
    return Status::OK;
  }

  void cleanup_connection(Connection *connection) {
    auto lock = unique_lock();
    auto connection_it = connections.find(connection);
    assert(connection_it != connections.end());
    auto was_primary = is_primary(connection);
    connections.erase(connection_it);
    SIMPLELOG << "Connection removed\n";
    if (was_primary) notify_all(connection->role());
  }

  void process_stream_message_request(
      Connection *connection, const p4v1::StreamMessageRequest &request) {
    // these are handled directly by StreamChannel
    assert(request.update_case() != p4v1::StreamMessageRequest::kArbitration);
    auto lock = shared_lock();
    if (!is_primary(connection)) return;
    if (device_mgr == nullptr) return;
    std::lock_guard<std::mutex> packetout_lock(packetout_mutex);
    stream_request_sender = connection;
    device_mgr->stream_message_request_handle(request);
    stream_request_sender = nullptr;
    if (request.update_case() == p4v1::StreamMessageRequest::kPacket) {
      SIMPLELOG << "PACKET OUT\n";
      pkt_out_count++;
    }
  }

  uint64_t get_pkt_out_count() {
    std::lock_guard<std::mutex> packetout_lock(packetout_mutex);
    return pkt_out_count;
  }

  bool is_primary(const std::string &role, const Uint128 &election_id) const {
    auto lock = shared_lock();
    auto primary = get_primary(role);
    return (primary == nullptr) ?
        false : (primary->election_id() == election_id);
  }

  size_t connections_size() const {
    auto lock = shared_lock();
    return connections.size();
  }

 private:
  std::shared_lock<std::shared_mutex> shared_lock() const {
    return std::shared_lock<std::shared_mutex>(m);
  }

  std::unique_lock<std::shared_mutex> unique_lock() const {
    return std::unique_lock<std::shared_mutex>(m);
  }

  Connection *get_primary(const std::string &role) const {
    for (auto connection : connections)
      if (connection->role() == role) return connection;
    return nullptr;
  }

  bool is_primary(const Connection *connection) const {
    return connection == get_primary(connection->role());
  }

  void notify_one(const Connection *connection) const {
    auto primary_connection = get_primary(connection->role());
    auto stream = connection->stream();
    p4v1::StreamMessageResponse response;
    auto arbitration = response.mutable_arbitration();
    arbitration->set_device_id(device_id);
    if (!connection->role().empty())
      arbitration->mutable_role()->set_name(connection->role());
    auto convert_u128 = [](const Uint128 &from, p4v1::Uint128 *to) {
      to->set_high(from.high());
      to->set_low(from.low());
    };
    convert_u128(primary_connection->election_id(),
                 arbitration->mutable_election_id());
    auto status = arbitration->mutable_status();
    if (connection == primary_connection) {
      status->set_code(::google::rpc::Code::OK);
      status->set_message("Is primary");
    } else {
      status->set_code(::google::rpc::Code::ALREADY_EXISTS);
      status->set_message("Is backup");
    }
    stream->Write(response);
  }

  void notify_all(const std::string &role) const {
    for (auto connection : connections)
      if (connection->role() == role) notify_one(connection);
  }

  static p4serverv1::Config default_server_config;

  // protects DeviceMgr, connections, ...
  mutable std::shared_mutex m{};
  // protects pkt_in_count and ensures sequential writes on the stream
  mutable std::mutex packetin_mutex;
  // protects pkt_out_count and stream_request_sender
  mutable std::mutex packetout_mutex;
  uint64_t pkt_in_count{0};
  uint64_t pkt_out_count{0};
  // Stream errors are reported while the request is being handled, by the same
  // thread.
  const Connection *stream_request_sender{nullptr};
  std::unique_ptr<DeviceMgr> device_mgr{nullptr};
  std::set<Connection *, CompareConnections> connections{};
  DeviceMgr::device_id_t device_id;
  pi::fe::proto::ServerConfigAccessor server_config;
};

/* static */
p4serverv1::Config DeviceState::default_server_config;

class Devices {
 public:
  static DeviceState *get(DeviceMgr::device_id_t device_id) {
    auto &instance = get_instance();
    std::lock_guard<std::mutex> lock(instance.m);
    auto &map = instance.device_map;
    auto it = map.find(device_id);
    if (it != map.end()) return it->second.get();
    auto device = new DeviceState(device_id);
    map.emplace(device_id, std::unique_ptr<DeviceState>(device));
    return device;
  }

  static bool has_device(DeviceMgr::device_id_t device_id) {
    auto &instance = get_instance();
    std::lock_guard<std::mutex> lock(instance.m);
    auto &map = instance.device_map;
    return (map.find(device_id) != map.end());
  }

 private:
  static Devices &get_instance() {
    static Devices devices;
    return devices;
  }

  mutable std::mutex m{};
  std::unordered_map<DeviceMgr::device_id_t,
                     std::unique_ptr<DeviceState> > device_map{};
};

void stream_message_response_cb(DeviceMgr::device_id_t device_id,
                                p4v1::StreamMessageResponse *msg,
                                void *cookie);

class P4RuntimeServiceImpl : public p4v1::P4Runtime::Service {
 private:
  Status Write(ServerContext *context,
               const p4v1::WriteRequest *request,
               p4v1::WriteResponse *rep) override {
    SIMPLELOG << "P4Runtime Write\n";
    SIMPLELOG << request->DebugString();
    (void) rep;
    auto device = Devices::get(request->device_id());
    // TODO(antonin): if there are no connections, we accept all Write requests
    // with no election_id. This is very convenient for debugging, testing and
    // using grpc_cli, but may need to be changed in production.
    auto num_connections = device->connections_size();
    if (num_connections == 0 && request->has_election_id())
      return not_primary_status();
    auto election_id = convert_u128(request->election_id());
    if (num_connections > 0 &&
        !device->is_primary(request->role(), election_id))
      return not_primary_status();
    auto device_mgr = device->get_p4_mgr();
    if (device_mgr == nullptr) return no_pipeline_config_status();
    auto status = device_mgr->write(*request);
    return to_grpc_status(status);
  }

  Status Read(ServerContext *context,
              const p4v1::ReadRequest *request,
              ServerWriter<p4v1::ReadResponse> *writer) override {
    SIMPLELOG << "P4Runtime Read\n";
    SIMPLELOG << request->DebugString();
    p4v1::ReadResponse response;
    auto device_mgr = Devices::get(request->device_id())->get_p4_mgr();
    if (device_mgr == nullptr) return no_pipeline_config_status();
    auto status = device_mgr->read(*request, &response);
    writer->Write(response);
    return to_grpc_status(status);
  }

  Status SetForwardingPipelineConfig(
      ServerContext *context,
      const p4v1::SetForwardingPipelineConfigRequest *request,
      p4v1::SetForwardingPipelineConfigResponse *rep) override {
    SIMPLELOG << "P4Runtime SetForwardingPipelineConfig\n";
    (void) rep;
    auto device = Devices::get(request->device_id());
    // TODO(antonin): if there are no connections, we accept all requests with
    // no election_id. This is very convenient for debugging, testing and
    // using grpc_cli, but may need to be changed in production.
    auto num_connections = device->connections_size();
    if (num_connections == 0 && request->has_election_id())
      return not_primary_status();
    auto election_id = convert_u128(request->election_id());
    if (num_connections > 0 &&
        !device->is_primary(request->role(), election_id))
      return not_primary_status();
    auto device_mgr = device->get_or_add_p4_mgr();
    auto status = device_mgr->pipeline_config_set(
        request->action(), request->config());
    device_mgr->stream_message_response_register_cb(
        stream_message_response_cb, NULL);
    return to_grpc_status(status);
  }

  Status GetForwardingPipelineConfig(
      ServerContext *context,
      const p4v1::GetForwardingPipelineConfigRequest *request,
      p4v1::GetForwardingPipelineConfigResponse *rep) override {
    SIMPLELOG << "P4Runtime GetForwardingPipelineConfig\n";
    auto device_mgr = Devices::get(request->device_id())->get_p4_mgr();
    if (device_mgr == nullptr) return no_pipeline_config_status();
    auto status = device_mgr->pipeline_config_get(
        request->response_type(), rep->mutable_config());
    return to_grpc_status(status);
  }

  Status StreamChannel(ServerContext *context,
                       StreamChannelReaderWriter *stream) override {
    struct ConnectionStatus {
      explicit ConnectionStatus(ServerContext *context)
          : context(context)  { }
      ~ConnectionStatus() {
        if (connection != nullptr)
          Devices::get(device_id)->cleanup_connection(connection.get());
      }

      ServerContext *context;
      std::unique_ptr<Connection> connection{nullptr};
      DeviceMgr::device_id_t device_id{0};
    };
    ConnectionStatus connection_status(context);

    p4v1::StreamMessageRequest request;
    while (stream->Read(&request)) {
      switch (request.update_case()) {
        case p4v1::StreamMessageRequest::kArbitration:
          {
            auto device_id = request.arbitration().device_id();
            const auto &role = request.arbitration().role();
            auto election_id = convert_u128(
                request.arbitration().election_id());
            // TODO(antonin): a lot of existing code will break if 0 is not
            // valid anymore
            // if (election_id == 0) {
            //   return Status(StatusCode::INVALID_ARGUMENT,
            //                 "Invalid election id value");
            // }
            auto connection = connection_status.connection.get();
            if (connection != nullptr &&
                connection_status.device_id != device_id) {
              return Status(StatusCode::FAILED_PRECONDITION,
                            "Invalid device id");
            }
            if (connection != nullptr && connection->role() != role.name()) {
              return Status(StatusCode::FAILED_PRECONDITION,
                            "Role cannot be changed");
            }
            if (role.has_config()) {
              return Status(StatusCode::INVALID_ARGUMENT,
                            "Role config is not supported");
            }
            if (connection == nullptr) {
              connection_status.connection = Connection::make(
                  role.name(), election_id, stream, context);
              auto status = Devices::get(device_id)->add_connection(
                  connection_status.connection.get());
              if (!status.ok()) {
                connection_status.connection.release();
                return status;
              }
              connection_status.device_id = device_id;
            } else {
              auto status = Devices::get(device_id)->update_connection(
                  connection_status.connection.get(), election_id);
              if (!status.ok()) return status;
            }
          }
          break;
        case p4v1::StreamMessageRequest::kPacket:
        case p4v1::StreamMessageRequest::kDigestAck:
          {
            if (connection_status.connection == nullptr) break;
            auto device_id = connection_status.device_id;
            Devices::get(device_id)->process_stream_message_request(
                connection_status.connection.get(), request);
          }
          break;
        default:
          break;
      }
    }
    return Status::OK;
  }

  Status Capabilities(ServerContext* context,
                      const p4v1::CapabilitiesRequest *request,
                      p4v1::CapabilitiesResponse *rep) override {
    (void) request;
    rep->set_p4runtime_api_version(p4runtime_api_version);
    return Status::OK;
  }

  static Uint128 convert_u128(const p4v1::Uint128 &from) {
    return Uint128(from.high(), from.low());
  }
};

void stream_message_response_cb(DeviceMgr::device_id_t device_id,
                                p4v1::StreamMessageResponse *msg,
                                void *cookie) {
  (void) cookie;
  Devices::get(device_id)->send_stream_message(msg);
}

class ServerConfigServiceImpl : public p4serverv1::ServerConfig::Service {
 private:
  Status Set(ServerContext *context,
             const p4serverv1::SetRequest *request,
             p4serverv1::SetResponse *response) override {
    (void) response;
    auto device = Devices::get(request->device_id());
    return device->set_server_config(request->config());
  }

  Status Get(ServerContext *context,
             const p4serverv1::GetRequest *request,
             p4serverv1::GetResponse *response) override {
    auto device = Devices::get(request->device_id());
    response->mutable_config()->CopyFrom(device->get_server_config());
    return Status::OK;
  }
};

struct ServerData {
  std::string server_address;
  int server_port;
  P4RuntimeServiceImpl pi_service;
  std::unique_ptr<gnmi::gNMI::Service> gnmi_service;
  ServerConfigServiceImpl server_config_service;
  ServerBuilder builder;
  std::unique_ptr<Server> server;
};

}  // namespace

namespace testing {

void send_packet_in(DeviceMgr::device_id_t device_id, p4v1::PacketIn *packet) {
  p4v1::StreamMessageResponse msg;
  msg.unsafe_arena_set_allocated_packet(packet);
  Devices::get(device_id)->send_stream_message(&msg);
  msg.unsafe_arena_release_packet();
}

size_t max_connections() { return DeviceState::max_connections; }

}  // namespace testing

}  // namespace server

}  // namespace pi

namespace {

pi::server::ServerData *server_data;

}  // namespace

namespace {

// Bridges the C logger callback registered through PIGrpcServerSetLogger
// to the C++ LogWriterIface used by DeviceMgr.
class CLogWriter : public pi::fe::proto::LogWriterIface {
 public:
  CLogWriter(PILogCallback_t callback, void *cookie)
      : callback_(callback), cookie_(cookie) { }

  void write(Severity severity, const char *msg) override {
    callback_(static_cast<PILogSeverity_t>(severity), msg, cookie_);
  }

 private:
  PILogCallback_t callback_;
  void *cookie_;
};

}  // namespace

extern "C" {

void PIGrpcServerSetLogger(PILogCallback_t callback, void *cookie) {
  if (callback == nullptr) {
    // Logger dereferences its writer unconditionally, so restore the
    // default no-op writer instead of installing a null one.
    pi::fe::proto::LoggerConfig::set_writer(
        std::make_shared<pi::fe::proto::LogWriterIface>());
  } else {
    pi::fe::proto::LoggerConfig::set_writer(
        std::make_shared<CLogWriter>(callback, cookie));
  }
}

void PIGrpcServerSetLogMinSeverity(int min_severity) {
  // Clamp as an int before converting to the severity enum, so no
  // invalid enum value is ever materialised (UBSan).
  if (min_severity < PI_LOG_TRACE) min_severity = PI_LOG_TRACE;
  if (min_severity > PI_LOG_CRITICAL) min_severity = PI_LOG_CRITICAL;
  pi::fe::proto::LoggerConfig::set_min_severity(
      static_cast<pi::fe::proto::LoggerConfig::Severity>(min_severity));
}

void PIGrpcServerInit() {
  auto status = DeviceMgr::init();
  (void) status;
  assert(status.code() == ::google::rpc::Code::OK);
}

void PIGrpcServerInitWithConfig(const char *config_text, const char *version) {
  auto status = DeviceMgr::init(config_text, version);
  (void) status;
  assert(status.code() == ::google::rpc::Code::OK);
}

void PIGrpcServerRunV2(const char *server_address,
                       void *gnmi_service,
                       PIGrpcServerSSLOptions_t *ssl_options) {
  server_data = new ::pi::server::ServerData();
  server_data->server_address = std::string(server_address);
  auto &builder = server_data->builder;
  std::shared_ptr<grpc::ServerCredentials> creds;
  if (ssl_options == nullptr) {
    creds = grpc::InsecureServerCredentials();
  } else {
    grpc::SslServerCredentialsOptions::PemKeyCertPair pkcp;
    pkcp.private_key = (ssl_options->pem_private_key == NULL) ?
        "" : ssl_options->pem_private_key;
    pkcp.cert_chain = (ssl_options->pem_cert_chain == NULL) ?
        "" : ssl_options->pem_cert_chain;
    grpc::SslServerCredentialsOptions ssl_opts;
    ssl_opts.pem_root_certs = (ssl_options->pem_root_certs == NULL) ?
        "" : ssl_options->pem_root_certs;
    ssl_opts.pem_key_cert_pairs.push_back(pkcp);
    switch (ssl_options->client_auth) {
      case PI_GRPC_SSL_DONT_REQUEST_CLIENT_CERTIFICATE:
        ssl_opts.client_certificate_request =
            GRPC_SSL_DONT_REQUEST_CLIENT_CERTIFICATE;
        break;
      case PI_GRPC_SSL_REQUEST_CLIENT_CERTIFICATE_BUT_DONT_VERIFY:
        ssl_opts.client_certificate_request =
            GRPC_SSL_REQUEST_CLIENT_CERTIFICATE_BUT_DONT_VERIFY;
        break;
      case PI_GRPC_SSL_REQUEST_CLIENT_CERTIFICATE_AND_VERIFY:
        ssl_opts.client_certificate_request =
            GRPC_SSL_REQUEST_CLIENT_CERTIFICATE_AND_VERIFY;
        break;
      case PI_GRPC_SSL_REQUEST_AND_REQUIRE_CLIENT_CERTIFICATE_BUT_DONT_VERIFY:
        ssl_opts.client_certificate_request =
            GRPC_SSL_REQUEST_AND_REQUIRE_CLIENT_CERTIFICATE_BUT_DONT_VERIFY;
        break;
      case PI_GRPC_SSL_REQUEST_AND_REQUIRE_CLIENT_CERTIFICATE_AND_VERIFY:
        ssl_opts.client_certificate_request =
            GRPC_SSL_REQUEST_AND_REQUIRE_CLIENT_CERTIFICATE_AND_VERIFY;
        break;
      default:
        ssl_opts.client_certificate_request =
            GRPC_SSL_DONT_REQUEST_CLIENT_CERTIFICATE;
        break;
    }
    creds = grpc::SslServerCredentials(ssl_opts);
  }
  builder.AddListeningPort(
      server_data->server_address, creds, &server_data->server_port);
  builder.RegisterService(&server_data->pi_service);
  if (gnmi_service != nullptr) {
    server_data->gnmi_service = std::unique_ptr<gnmi::gNMI::Service>(
            static_cast<gnmi::gNMI::Service *>(gnmi_service));
  } else {
#ifdef WITH_SYSREPO
    server_data->gnmi_service = ::pi::server::make_gnmi_service_sysrepo();
#else
    server_data->gnmi_service = ::pi::server::make_gnmi_service_dummy();
#endif  // WITH_SYSREPO
  }
  builder.RegisterService(server_data->gnmi_service.get());
  builder.RegisterService(&server_data->server_config_service);
  builder.SetMaxReceiveMessageSize(256*1024*1024);  // 256MB

  server_data->server = builder.BuildAndStart();
  std::cout << "Server listening on " << server_data->server_address << "\n";
}

void PIGrpcServerRunAddrGnmi(const char *server_address, void *gnmi_service) {
  PIGrpcServerRunV2(server_address, gnmi_service, nullptr);
}

void PIGrpcServerRunAddr(const char *server_address) {
  PIGrpcServerRunV2(server_address, nullptr, nullptr);
}

void PIGrpcServerRun() {
  PIGrpcServerRunV2("0.0.0.0:9559", nullptr, nullptr);
}

int PIGrpcServerGetPort() {
  return server_data->server_port;
}

uint64_t PIGrpcServerGetPacketInCount(uint64_t device_id) {
  if (::pi::server::Devices::has_device(device_id)) {
    return ::pi::server::Devices::get(device_id)->get_pkt_in_count();
  }
  return 0;
}

uint64_t PIGrpcServerGetPacketOutCount(uint64_t device_id) {
  if (::pi::server::Devices::has_device(device_id)) {
    return ::pi::server::Devices::get(device_id)->get_pkt_out_count();
  }
  return 0;
}

void PIGrpcServerWait() {
  server_data->server->Wait();
}

void PIGrpcServerShutdown() {
  server_data->server->Shutdown();
}

void PIGrpcServerForceShutdown(int deadline_seconds) {
  using clock = std::chrono::system_clock;
  auto deadline = clock::now() + std::chrono::seconds(deadline_seconds);
  server_data->server->Shutdown(deadline);
}

void PIGrpcServerCleanup() {
  delete server_data;
  DeviceMgr::destroy();
}

}
