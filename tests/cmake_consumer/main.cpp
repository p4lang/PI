// SPDX-FileCopyrightText: 2026 The P4 Language Consortium
//
// SPDX-License-Identifier: Apache-2.0

#include <PI/p4info.h>
#ifdef PI_TEST_WITH_PROTO
#include <PI/proto/p4info_to_and_from_proto.h>
#include <p4/config/v1/p4info.pb.h>
#endif

int main() {
  pi_p4info_t *p4info = nullptr;
  pi_empty_config(&p4info);
  if (p4info != nullptr) {
    pi_destroy_config(p4info);
  }
#ifdef PI_TEST_WITH_PROTO
  p4::config::v1::P4Info proto_p4info;
  pi_p4info_t *converted = nullptr;
  if (pi::p4info::p4info_proto_reader(proto_p4info, &converted)) {
    pi_destroy_config(converted);
  }
#endif
  return 0;
}
