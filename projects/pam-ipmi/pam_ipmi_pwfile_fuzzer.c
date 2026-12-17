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

/*
 * High-speed pure in-memory fuzzer for openbmc/pam-ipmi's pwfile.c:
 *   - parse_pwfile(): metadata header validation and bounds checking across
 *     hash/iv/data/pad/mac fields.
 *   - pwfile_err_str(): error-code string mapping.
 *   - merge_user_entry(): line parsing, embedded-NUL handling, duplicate-user
 *     replacement, exact output sizing, and heap buffer construction.
 *
 * Rationale: Decoupling pwfile.c from OpenSSL HMAC/AES and filesystem I/O
 * enables >100k exec/s fuzzing of the exact parsing and credential-merging
 * primitives that handle /etc/ipmi_pass contents.
 */

#include "pwfile.h"

#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

static void fuzz_parse_pwfile(const uint8_t *data, size_t size) {
    if (size < 1) {
        return;
    }
    uint8_t mode = data[0];
    data++;
    size--;

    struct pwfile_layout layout;
    memset(&layout, 0, sizeof(layout));

    /* Copy into a malloc'd buffer to match read_whole_file() alignment and
     * give ASan tight end-of-buffer redzones. */
    unsigned char *buf = malloc(size > 0 ? size : 1);
    if (buf == NULL) {
        return;
    }
    if (size > 0) {
        memcpy(buf, data, size);
    }

    if ((mode & 0x03) == 1 && size >= sizeof(metapassstruct)) {
        /* Force valid signature so fuzzing reaches all field-bounds checks. */
        memcpy(buf, META_PASSWD_SIG, sizeof(META_PASSWD_SIG));
    }

    enum pwfile_err err = parse_pwfile(buf, size, &layout);
    const char *msg = pwfile_err_str(err);
    (void)msg;

    if (err == PWF_OK) {
        /* Verify returned pointers lie strictly inside [buf, buf + size]. */
        if (layout.hashsize > 0) {
            volatile uint8_t b = layout.hash[layout.hashsize - 1];
            (void)b;
        }
        if (layout.ivsize > 0) {
            volatile uint8_t b = layout.iv[layout.ivsize - 1];
            (void)b;
        }
        if (layout.datasize + layout.padsize > 0) {
            volatile uint8_t b =
                layout.data[layout.datasize + layout.padsize - 1];
            (void)b;
        }
        if (layout.macsize > 0) {
            volatile uint8_t b = layout.mac[layout.macsize - 1];
            (void)b;
        }
    }

    if (mode & 0x04) {
        /* Exercise NULL / PWFILE_MAX_SIZE+1 / unknown error string branches. */
        (void)pwfile_err_str(parse_pwfile(NULL, size, &layout));
        (void)pwfile_err_str(parse_pwfile(buf, size, NULL));
        (void)pwfile_err_str(parse_pwfile(buf, PWFILE_MAX_SIZE + 1, &layout));
        (void)pwfile_err_str(PWF_NOMEM);
        (void)pwfile_err_str((enum pwfile_err)99);
    }

    free(buf);
}

static void fuzz_merge_user_entry(const uint8_t *data, size_t size) {
    if (size < 3) {
        return;
    }
    uint8_t flags = data[0];
    size_t user_len = data[1] % 64;
    size_t pass_len = data[2] % 64;
    data += 3;
    size -= 3;

    if (user_len > size) {
        user_len = size;
    }
    char user[65];
    memcpy(user, data, user_len);
    user[user_len] = '\0';
    data += user_len;
    size -= user_len;

    if (pass_len > size) {
        pass_len = size;
    }
    char pass[65];
    memcpy(pass, data, pass_len);
    pass[pass_len] = '\0';
    data += pass_len;
    size -= pass_len;

    const char *old = NULL;
    char *old_copy = NULL;
    size_t oldlen = 0;

    if ((flags & 0x01) == 0) {
        /* Pass an exact-sized heap copy (without extra trailing NUL) to catch
         * any out-of-bounds read past oldlen in line_iter / strnlen. */
        old_copy = malloc(size > 0 ? size : 1);
        if (old_copy == NULL) {
            return;
        }
        if (size > 0) {
            memcpy(old_copy, data, size);
        }
        old = old_copy;
        oldlen = size;
    }

    unsigned char *np = NULL;
    size_t nplen = 0;
    enum pwfile_err err =
        merge_user_entry(old, oldlen, user, pass, &np, &nplen);
    if (err == PWF_OK && np != NULL) {
        /* Touch the NUL terminator to confirm exact allocation sizing. */
        volatile unsigned char z = np[nplen];
        (void)z;

        /* Optionally chain a second merge using the output of the first. */
        if (flags & 0x02) {
            unsigned char *np2 = NULL;
            size_t nplen2 = 0;
            if (merge_user_entry((const char *)np, nplen, user, "updated",
                                 &np2, &nplen2) == PWF_OK) {
                free(np2);
            }
        }
        free(np);
    }

    if (flags & 0x04) {
        (void)merge_user_entry(old, oldlen, user, pass, NULL, &nplen);
        (void)merge_user_entry(old, oldlen, user, pass, &np, NULL);
    }

    free(old_copy);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 2) {
        return 0;
    }
    if (data[0] & 0x01) {
        fuzz_merge_user_entry(data + 1, size - 1);
    } else {
        fuzz_parse_pwfile(data + 1, size - 1);
    }
    return 0;
}
