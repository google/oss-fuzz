/* Copyright 2026 Google LLC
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

#define _GNU_SOURCE
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include "stringzilla/find/serial.h"
#include "stringzilla/hash/serial.h"
#include "stringzilla/compare/serial.h"

/* Input: byte 0 = needle length, rest = needle then haystack (arbitrary bytes). */
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 2 || size > 4096) return 0;
    size_t nlen = data[0];
    data++, size--;
    if (nlen > size) nlen = size;
    const char *needle = (const char *)data;
    const char *hay = (const char *)data + nlen;
    size_t hlen = size - nlen;

    sz_cptr_t m = sz_find_serial_(hay, hlen, needle, nlen);
    if (nlen && hlen >= nlen) {
        if ((const void *)m != memmem(hay, hlen, needle, nlen)) abort();
    }
    (void)sz_rfind_serial_(hay, hlen, needle, nlen);
    if (nlen) {
        (void)sz_find_byte_serial_(hay, hlen, needle);
        (void)sz_rfind_byte_serial_(hay, hlen, needle);
    }

    sz_u64_t ref_sum = 0;
    for (size_t i = 0; i < size; i++) ref_sum += data[i];
    if (sz_bytesum_serial_((sz_cptr_t)data, size) != ref_sum) abort();
    if (sz_hash_serial_((sz_cptr_t)data, size, 42) != sz_hash_serial_((sz_cptr_t)data, size, 42)) abort();

    (void)sz_order_serial_(needle, nlen, hay, hlen);
    return 0;
}
