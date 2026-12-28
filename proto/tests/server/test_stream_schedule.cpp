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

#include <gtest/gtest.h>

#include <algorithm>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <limits>
#include <vector>

#include "stream_schedule.h"

namespace pi {
namespace proto {
namespace testing {
namespace {

using pi::server::StreamSchedule;
using std::chrono::milliseconds;

// No test in this file reads the clock or sleeps. All times are in milliseconds
// since the start of the stream.
class TestStreamSchedule : public ::testing::Test {
 protected:
  using Times = std::vector<int>;

  static StreamSchedule make_schedule(int sample_interval,
                                      bool suppress_redundant = false,
                                      int heartbeat_interval = 0) {
    return StreamSchedule(milliseconds(sample_interval), suppress_redundant,
                          milliseconds(heartbeat_interval));
  }

  static StreamSchedule::TimePoint at(int time) {
    // any start time will do
    return StreamSchedule::TimePoint(std::chrono::hours(1)) +
        milliseconds(time);
  }

  static int next(const StreamSchedule &schedule) {
    return std::chrono::duration_cast<milliseconds>(
        schedule.next() - at(0)).count();
  }

  // A leaf whose value changes at the given times. Returns true if the leaf is
  // sent.
  struct Leaf {
    explicit Leaf(const Times &changes = {}) : changes(changes) { }

    bool read(StreamSchedule *schedule, int time) {
      auto version = std::count_if(changes.begin(), changes.end(),
                                   [time](int t) { return t <= time; });
      if (!schedule->needs_update(&state, version != sent_version))
        return false;
      sent_version = version;
      return true;
    }

    Times changes;
    std::ptrdiff_t sent_version{-1};
    StreamSchedule::Leaf state{};
  };

  // Reads the leaf whenever it is due, plus an optional delay. Returns the
  // times at which it is sent.
  static Times run(StreamSchedule schedule, int end, Leaf leaf = Leaf(),
                   const std::function<int(int)> &delay = nullptr) {
    Times sent;
    int time = 0;  // the first read happens right away
    while (time <= end) {
      schedule.start_read(at(time));
      if (leaf.read(&schedule, time)) sent.push_back(time);
      const int due = next(schedule);
      if (due <= time) {
        ADD_FAILURE() << "Next read at " << due << " is not after " << time;
        break;
      }
      time = due + (delay ? delay(due) : 0);
    }
    return sent;
  }
};

TEST_F(TestStreamSchedule, SupportedIntervals) {
  const uint64_t min = StreamSchedule::min_interval.count();
  const uint64_t max = StreamSchedule::max_interval.count();
  EXPECT_FALSE(StreamSchedule::is_supported(0));
  EXPECT_FALSE(StreamSchedule::is_supported(min - 1));
  EXPECT_TRUE(StreamSchedule::is_supported(min));
  EXPECT_TRUE(StreamSchedule::is_supported(max));
  EXPECT_FALSE(StreamSchedule::is_supported(max + 1));
  EXPECT_FALSE(
      StreamSchedule::is_supported(std::numeric_limits<uint64_t>::max()));
}

TEST_F(TestStreamSchedule, Sample) {
  EXPECT_EQ(run(make_schedule(75), 300), Times({0, 75, 150, 225, 300}));
  EXPECT_EQ(run(make_schedule(200), 600), Times({0, 200, 400, 600}));
}

TEST_F(TestStreamSchedule, DelaysDoNotAddUp) {
  auto delay = [](int) { return 7; };
  EXPECT_EQ(run(make_schedule(75), 310, Leaf(), delay),
            Times({0, 82, 157, 232, 307}));
  EXPECT_EQ(run(make_schedule(200, true, 75), 310, Leaf(), delay),
            Times({0, 82, 157, 232, 307}));
}

TEST_F(TestStreamSchedule, MissedSamplesAreSkipped) {
  // the second sample is late by more than 2 intervals
  auto delay = [](int due) { return due == 75 ? 200 : 0; };
  EXPECT_EQ(run(make_schedule(75), 425, Leaf(), delay),
            Times({0, 275, 350, 425}));
}

TEST_F(TestStreamSchedule, SuppressRedundant) {
  EXPECT_EQ(run(make_schedule(75, true), 1000), Times({0}));
  // changes are sent at the next sample
  EXPECT_EQ(run(make_schedule(75, true), 1000, Leaf({160, 170, 300})),
            Times({0, 225, 300}));
}

TEST_F(TestStreamSchedule, Heartbeat) {
  // multiple of the sample interval
  EXPECT_EQ(run(make_schedule(200, true, 400), 1200),
            Times({0, 400, 800, 1200}));
  // not a multiple of the sample interval
  EXPECT_EQ(run(make_schedule(200, true, 300), 900), Times({0, 300, 600, 900}));
  // shorter than the sample interval
  EXPECT_EQ(run(make_schedule(200, true, 75), 300),
            Times({0, 75, 150, 225, 300}));
  EXPECT_EQ(run(make_schedule(50, true, 10), 50),
            Times({0, 10, 20, 30, 40, 50}));
}

// A late read can be due for both a sample and a heartbeat.
TEST_F(TestStreamSchedule, LateHeartbeat) {
  auto delay = [](int due) { return due == 50 ? 30 : 0; };
  EXPECT_EQ(run(make_schedule(50, true, 75), 300, Leaf(), delay),
            Times({0, 80, 150, 225, 300}));
}

TEST_F(TestStreamSchedule, HeartbeatAfterChange) {
  // the heartbeat interval starts when the value was last sent, but the sample
  // times stay the same
  EXPECT_EQ(run(make_schedule(200, true, 300), 1100, Leaf({350, 750})),
            Times({0, 300, 400, 700, 800, 1100}));
}

TEST_F(TestStreamSchedule, HeartbeatWithoutSuppressRedundant) {
  EXPECT_EQ(run(make_schedule(200, false, 75), 400), Times({0, 200, 400}));
}

TEST_F(TestStreamSchedule, SeveralLeaves) {
  auto schedule = make_schedule(100, true, 250);
  Leaf leaf_1({50}), leaf_2;
  Times sent_1, sent_2;
  for (int time = 0; time <= 600; time = next(schedule)) {
    schedule.start_read(at(time));
    if (leaf_1.read(&schedule, time)) sent_1.push_back(time);
    if (leaf_2.read(&schedule, time)) sent_2.push_back(time);
  }
  EXPECT_EQ(sent_1, Times({0, 100, 350, 600}));
  EXPECT_EQ(sent_2, Times({0, 250, 500}));
}

// A leaf which shows up between 2 samples is sent at the next one, even if it
// was already read before.
TEST_F(TestStreamSchedule, NewLeaf) {
  auto schedule = make_schedule(100, true);
  Leaf leaf_1, leaf_2;
  schedule.start_read(at(0));
  EXPECT_TRUE(leaf_1.read(&schedule, 0));
  EXPECT_EQ(next(schedule), 100);
  schedule.start_read(at(50));
  EXPECT_FALSE(leaf_1.read(&schedule, 50));
  EXPECT_FALSE(leaf_2.read(&schedule, 50));
  EXPECT_EQ(next(schedule), 100);
  schedule.start_read(at(100));
  EXPECT_FALSE(leaf_1.read(&schedule, 100));
  EXPECT_TRUE(leaf_2.read(&schedule, 100));
}

// The heartbeat of one leaf does not send a new leaf before the next sample.
TEST_F(TestStreamSchedule, NewLeafWithHeartbeat) {
  auto schedule = make_schedule(100, true, 75);
  Leaf leaf_1, leaf_2;
  Times sent_1, sent_2;
  for (int time = 0; time <= 300; time = next(schedule)) {
    schedule.start_read(at(time));
    if (leaf_1.read(&schedule, time)) sent_1.push_back(time);
    if (time >= 50 && leaf_2.read(&schedule, time)) sent_2.push_back(time);
  }
  EXPECT_EQ(sent_1, Times({0, 75, 150, 225, 300}));
  EXPECT_EQ(sent_2, Times({100, 175, 250}));
}

TEST_F(TestStreamSchedule, NoLeaves) {
  auto schedule = make_schedule(75, true, 20);
  schedule.start_read(at(0));
  EXPECT_EQ(next(schedule), 75);
}

// The server reads the subscriptions of a stream when the first one is due, and
// skips the other ones.
TEST_F(TestStreamSchedule, SeveralSubscriptions) {
  auto schedule_1 = make_schedule(75);
  auto schedule_2 = make_schedule(200);
  Leaf leaf_1, leaf_2;
  Times wakeups, sent_1, sent_2;
  int time = 0;
  while (time <= 400) {
    wakeups.push_back(time);
    if (schedule_1.next() <= at(time)) {
      schedule_1.start_read(at(time));
      if (leaf_1.read(&schedule_1, time)) sent_1.push_back(time);
    }
    if (schedule_2.next() <= at(time)) {
      schedule_2.start_read(at(time));
      if (leaf_2.read(&schedule_2, time)) sent_2.push_back(time);
    }
    time = std::min(next(schedule_1), next(schedule_2));
  }
  EXPECT_EQ(wakeups, Times({0, 75, 150, 200, 225, 300, 375, 400}));
  EXPECT_EQ(sent_1, Times({0, 75, 150, 225, 300, 375}));
  EXPECT_EQ(sent_2, Times({0, 200, 400}));
}

TEST_F(TestStreamSchedule, LongestIntervals) {
  const auto max = StreamSchedule::max_interval;
  StreamSchedule schedule(max, true, max);
  StreamSchedule::Leaf leaf;
  schedule.start_read(at(0));
  EXPECT_TRUE(schedule.needs_update(&leaf, true));
  EXPECT_EQ(schedule.next(), at(0) + max);
}

}  // namespace
}  // namespace testing
}  // namespace proto
}  // namespace pi
