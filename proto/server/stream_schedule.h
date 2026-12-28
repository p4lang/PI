/* Copyright 2026 The P4 Language Consortium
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

#ifndef PROTO_SERVER_STREAM_SCHEDULE_H_
#define PROTO_SERVER_STREAM_SCHEDULE_H_

#include <algorithm>
#include <chrono>
#include <cstdint>

namespace pi {

namespace server {

// Decides when the leaves of one gNMI STREAM subscription are sent. It never
// reads the clock, so that it can be tested without waiting.
//
// The leaves are sampled at a fixed interval. If suppress_redundant is set, a
// sample is only sent if the value has changed, or if it was last sent one
// heartbeat interval ago. ON_CHANGE subscriptions work the same way, with an
// interval chosen by the server.
class StreamSchedule {
 public:
  // changes to the system time must not delay updates
  using Clock = std::chrono::steady_clock;
  using TimePoint = Clock::time_point;
  using nanoseconds = std::chrono::nanoseconds;

  // Supported values for the intervals requested by clients. The lower limit
  // ensures that we don't hog the CPU. The upper limit (1 year) ensures that
  // adding an interval to a time point does not overflow.
  static constexpr nanoseconds min_interval = std::chrono::milliseconds(10);
  static constexpr nanoseconds max_interval = std::chrono::hours(24 * 365);

  static constexpr bool is_supported(uint64_t interval) {
    return interval >= static_cast<uint64_t>(min_interval.count()) &&
        interval <= static_cast<uint64_t>(max_interval.count());
  }

  // state for one leaf of the subscription
  class Leaf {
    friend class StreamSchedule;
    // a leaf is always sent with a sample first
    TimePoint next_heartbeat{TimePoint::max()};
  };

  // Use 0 for no heartbeat. Heartbeats only matter with suppress_redundant.
  StreamSchedule(nanoseconds sample_interval, bool suppress_redundant,
                 nanoseconds heartbeat_interval)
      : sample_interval(sample_interval),
        suppress_redundant(suppress_redundant),
        heartbeat_interval(
            suppress_redundant ? heartbeat_interval : nanoseconds(0)) { }

  // The time at which the leaves need to be read again.
  TimePoint next() const { return std::min(next_sample, next_heartbeat); }

  // Call this for each read of the leaves, then needs_update() for each one.
  void start_read(TimePoint read_time) {
    now = read_time;
    sample_due = (now >= next_sample);
    // Each interval starts when the previous one was due to end and not when we
    // got to it, otherwise the delays would add up.
    if (sample_due) {
      sample_time = next_sample;
      next_sample = add_interval(sample_time, sample_interval);
    }
    next_heartbeat = TimePoint::max();
  }

  // Returns true if the leaf has to be sent now. has_changed must be true if
  // the leaf was never sent.
  bool needs_update(Leaf *leaf, bool has_changed) {
    const bool has_heartbeat = heartbeat_interval > nanoseconds(0);
    const bool heartbeat_due = has_heartbeat && now >= leaf->next_heartbeat;
    const bool send = heartbeat_due ||
        (sample_due && (has_changed || !suppress_redundant));
    if (has_heartbeat) {
      if (send) {
        leaf->next_heartbeat = add_interval(
            heartbeat_due ? leaf->next_heartbeat : sample_time,
            heartbeat_interval);
      }
      next_heartbeat = std::min(next_heartbeat, leaf->next_heartbeat);
    }
    return send;
  }

 private:
  // If we are late by more than one interval, start over from the current time
  // instead of catching up.
  TimePoint add_interval(TimePoint from, nanoseconds interval) const {
    const auto next = from + interval;
    return (next > now) ? next : now + interval;
  }

  nanoseconds sample_interval;
  bool suppress_redundant;
  nanoseconds heartbeat_interval;

  // the first read is always due
  TimePoint next_sample{TimePoint::min()};
  // earliest heartbeat of all the leaves
  TimePoint next_heartbeat{TimePoint::max()};

  // for the current read
  TimePoint now{};
  bool sample_due{false};
  TimePoint sample_time{};  // when the sample was due
};

}  // namespace server

}  // namespace pi

#endif  // PROTO_SERVER_STREAM_SCHEDULE_H_
