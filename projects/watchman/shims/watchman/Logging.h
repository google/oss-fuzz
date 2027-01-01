/*
 * Copyright 2026 Google LLC
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *      http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

// Shadows watchman/Logging.h, whose real version needs folly::Synchronized
// and watchman/PubSub.h. Only watchman/bser.cpp includes it.
//
// Behavior matches the real header for the paths bser.cpp uses:
//   - logf()/log() at FATAL or ABORT abort; quieter levels are dropped.
//   - w_check() aborts when its condition fails.
//   - w_assert() compiles out, which is what the real header does under
//     NDEBUG; this build passes -DNDEBUG.

#pragma once

#include <cstdlib>
#include <fmt/core.h>

namespace watchman {
enum LogLevel { ABORT = -2, FATAL = -1, OFF = 0, ERR = 1, DBG = 2 };

template <typename... Args>
void log(LogLevel level, Args&&...) {
  if (level <= FATAL) {
    std::abort();
  }
}

template <typename... Args>
void logf(LogLevel level, fmt::string_view, Args&&...) {
  if (level <= FATAL) {
    std::abort();
  }
}

template <typename... Args>
void logf_stderr(fmt::string_view, Args&&...) {}
} // namespace watchman

#define w_check(e, ...) \
  do {                  \
    if (!(e)) {         \
      std::abort();     \
    }                   \
  } while (0)

#define w_assert(e, ...) ((void)0)
