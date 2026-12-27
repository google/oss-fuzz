/*
# Copyright 2019 Google LLC
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#      http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.
#
################################################################################
*/
#include "xerces_fuzz_common.h"

#include "xercesc/framework/MemBufInputSource.hpp"
#include "xercesc/parsers/SAXParser.hpp"
#include "xercesc/util/OutOfMemoryException.hpp"

using namespace XERCES_CPP_NAMESPACE;

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *Data, size_t Size) {
    parseInMemory(Data, Size);
    return 0;
}
