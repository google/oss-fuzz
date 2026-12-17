// Copyright 2026 Google LLC
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//      http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.
//
////////////////////////////////////////////////////////////////////////////////

// Uninstrumented --wrap=LLVMFuzzerInitialize trampoline for MemorySanitizer.
//
// Uninstrumented libFuzzer FuzzerMain spills &argc and &argv onto stack slots
// previously poisoned by MSan-instrumented global constructors, and
// FuzzerDriver invokes LLVMFuzzerInitialize without unpoisoning those pointers
// or the parameter TLS shadow. This wrapper clears the MSan shadow for argc,
// argv, and the argument strings before tail-calling the real initializer.

#include <stddef.h>

extern void __msan_unpoison(const volatile void *addr, size_t size)
    __attribute__((weak));
extern void __msan_unpoison_param(size_t n) __attribute__((weak));
extern int __real_LLVMFuzzerInitialize(int *argc, char ***argv)
    __attribute__((weak));

static size_t unintercepted_cstr_size(const char *str) {
  const volatile char *cursor = str;
  size_t length = 0;
  while (cursor[length] != '\0') {
    ++length;
  }
  return length + 1;
}

static void unpoison_arguments(int *argc, char ***argv) {
  if (!__msan_unpoison) {
    return;
  }
  if (argc) {
    __msan_unpoison(argc, sizeof(*argc));
  }
  if (!argv) {
    return;
  }
  __msan_unpoison(argv, sizeof(*argv));
  if (!*argv || !argc || *argc < 0) {
    return;
  }
  __msan_unpoison(*argv, ((size_t)(*argc) + 1) * sizeof(char *));
  for (int i = 0; i < *argc; ++i) {
    if ((*argv)[i]) {
      __msan_unpoison((*argv)[i], unintercepted_cstr_size((*argv)[i]));
    }
  }
}

enum { kFuzzerInitParamCount = 2 };

__attribute__((visibility("default")))
int __wrap_LLVMFuzzerInitialize(int *argc, char ***argv) {
  if (!__real_LLVMFuzzerInitialize) {
    return 0;
  }
  unpoison_arguments(argc, argv);
  if (__msan_unpoison_param) {
    __msan_unpoison_param(kFuzzerInitParamCount);
  }
  return __real_LLVMFuzzerInitialize(argc, argv);
}
