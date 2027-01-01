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

// watchman/watchman_string.h includes this for a single w_string_piece
// constructor overload taking a folly::fbstring. The harnesses never
// construct one, so a std::string alias is enough to compile the header.

#pragma once

#include <string>

namespace folly {
class fbstring : public std::string {
 public:
  using std::string::string;
};
} // namespace folly
