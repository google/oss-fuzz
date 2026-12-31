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
 * Fuzzes openbmc/pam-ipmi's pam_ipmisave PAM module:
 *   - Mode 0: update_pass_special_file() with raw fuzzer key/password files,
 *             missing/empty files, and invalid-argument error paths.
 *   - Mode 1: update_pass_special_file() with validly encrypted & HMAC'd
 *             ipmi_pass images (plus optional header/body tampering) followed
 *             by a second roundtrip update to exercise decrypt -> merge ->
 *             encrypt -> atomic rename -> re-decrypt.
 *   - Mode 2: pam_sm_chauthtok() option parsing, PAM item/user/group checks,
 *             IPMI credential length limits, lock retries, and file updates.
 *   - Mode 3: encrypt_decrypt_data() direct encryption, decryption, MAC
 *             verification, padding, and argument validation paths.
 *
 * Rationale: pam_ipmisave runs as root inside PAM password-change stacks on
 * OpenBMC BMCs, parsing and rewriting the encrypted /etc/ipmi_pass store.
 * Combining raw malformed-file fuzzing with authenticated-image construction
 * reaches both pre-HMAC parser bounds checks and post-HMAC decryption,
 * user-entry merging, and atomic file replacement logic.
 */

#define _GNU_SOURCE

#include "pwfile.h"

#include <grp.h>
#include <limits.h>
#include <stdarg.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <security/pam_ext.h>
#include <security/pam_modules.h>
#include <security/pam_modutil.h>

/* Upstream entry points in src/pam_ipmisave/pam_ipmisave.c */
int update_pass_special_file(const pam_handle_t *pamh, const char *keyfilename,
                             const char *filename, const char *forwho,
                             const char *towhat);
int encrypt_decrypt_data(const pam_handle_t *pamh, int isencrypt,
                         const EVP_CIPHER *cipher, const unsigned char *key,
                         int keylen, const unsigned char *iv, int ivlen,
                         const unsigned char *inbytes, size_t inbyteslen,
                         unsigned char *outbytes, size_t *outbyteslen,
                         unsigned char *mac, unsigned int *maclen);
int pam_sm_chauthtok(pam_handle_t *pamh, int flags, int argc,
                     const char **argv);

/* ---------------- Hermetic libc / PAM mocks ---------------- */

static int g_lock_fail = 0;
static int g_pam_user_rc = PAM_SUCCESS;
static int g_pam_item_rc = PAM_SUCCESS;
static const char *g_pam_user = NULL;
static const char *g_pam_authtok = NULL;
static int g_has_group = 0;
static struct group g_group;
static char *g_group_members[9];
static char g_group_name_buf[64];

int lckpwdf(void) { return g_lock_fail ? -1 : 0; }
int ulckpwdf(void) { return 0; }
int usleep(useconds_t usec) {
    (void)usec;
    return 0;
}

void pam_syslog(const pam_handle_t *pamh, int priority, const char *fmt, ...) {
    (void)pamh;
    (void)priority;
    (void)fmt;
}

int pam_get_user(pam_handle_t *pamh, const char **user, const char *prompt) {
    (void)pamh;
    (void)prompt;
    if (g_pam_user_rc != PAM_SUCCESS) {
        return g_pam_user_rc;
    }
    *user = g_pam_user;
    return PAM_SUCCESS;
}

int pam_get_item(const pam_handle_t *pamh, int item_type, const void **item) {
    (void)pamh;
    (void)item_type;
    if (g_pam_item_rc != PAM_SUCCESS) {
        return g_pam_item_rc;
    }
    *item = g_pam_authtok;
    return PAM_SUCCESS;
}

struct group *pam_modutil_getgrnam(pam_handle_t *pamh, const char *group) {
    (void)pamh;
    (void)group;
    if (!g_has_group) {
        return NULL;
    }
    /* Reset gr_mem every call because pam_sm_chauthtok increments it in place. */
    g_group.gr_mem = g_group_members;
    return &g_group;
}

/* ---------------- Per-process scratch directory ---------------- */

static char g_scratch_dir[128] = {0};
static char g_key_path[256] = {0};
static char g_pass_path[256] = {0};
static int g_dummy_handle = 0;

static void cleanup_scratch_dir(void) {
    if (g_scratch_dir[0] != '\0') {
        unlink(g_key_path);
        unlink(g_pass_path);
        rmdir(g_scratch_dir);
    }
}

static int ensure_scratch_dir(void) {
    if (g_scratch_dir[0] != '\0') {
        return 0;
    }
    snprintf(g_scratch_dir, sizeof(g_scratch_dir),
             "/dev/shm/pam_ipmi_fuzz_XXXXXX");
    if (mkdtemp(g_scratch_dir) == NULL) {
        snprintf(g_scratch_dir, sizeof(g_scratch_dir),
                 "/tmp/pam_ipmi_fuzz_XXXXXX");
        if (mkdtemp(g_scratch_dir) == NULL) {
            g_scratch_dir[0] = '\0';
            return -1;
        }
    }
    snprintf(g_key_path, sizeof(g_key_path), "%s/key_file", g_scratch_dir);
    snprintf(g_pass_path, sizeof(g_pass_path), "%s/ipmi_pass", g_scratch_dir);
    atexit(cleanup_scratch_dir);
    return 0;
}

static int write_exact_file(const char *path, const uint8_t *buf, size_t len) {
    FILE *f = fopen(path, "wb");
    if (f == NULL) {
        return -1;
    }
    if (len > 0 && fwrite(buf, 1, len, f) != len) {
        fclose(f);
        unlink(path);
        return -1;
    }
    fclose(f);
    return 0;
}

/* ---------------- Byte cursor helpers ---------------- */

typedef struct {
    const uint8_t *p;
    size_t rem;
} cursor_t;

static uint8_t take_u8(cursor_t *c) {
    if (c->rem == 0) {
        return 0;
    }
    uint8_t v = *c->p++;
    c->rem--;
    return v;
}

static size_t take_bytes(cursor_t *c, uint8_t *dst, size_t max_len) {
    size_t n = c->rem < max_len ? c->rem : max_len;
    if (n > 0) {
        memcpy(dst, c->p, n);
        c->p += n;
        c->rem -= n;
    }
    return n;
}

static void take_cstr(cursor_t *c, char *dst, size_t dst_cap, size_t max_len) {
    if (dst_cap == 0) {
        return;
    }
    size_t limit = max_len < (dst_cap - 1) ? max_len : (dst_cap - 1);
    size_t n = take_bytes(c, (uint8_t *)dst, limit);
    dst[n] = '\0';
}

/* ---------------- Mode 0: Raw file update_pass_special_file ---------------- */

static void fuzz_raw_update(cursor_t *c) {
    uint8_t flags = take_u8(c);
    size_t key_len = (flags & 0x03) == 0 ? 0
                   : (flags & 0x03) == 1 ? (take_u8(c) % 12)
                                         : 8;
    uint8_t key_buf[16] = {0};
    size_t actual_key_len = take_bytes(c, key_buf, key_len);

    if (flags & 0x04) {
        /* Exercise missing key file path. */
        unlink(g_key_path);
    } else {
        if (write_exact_file(g_key_path, key_buf, actual_key_len) != 0) {
            return;
        }
    }

    size_t user_len = take_u8(c) % 32;
    size_t pass_len = take_u8(c) % 40;
    char user[33];
    char pass[41];
    take_cstr(c, user, sizeof(user), user_len);
    take_cstr(c, pass, sizeof(pass), pass_len);

    if (flags & 0x08) {
        /* Exercise missing password file (first-boot creation). */
        unlink(g_pass_path);
    } else {
        size_t file_len = c->rem;
        if (write_exact_file(g_pass_path, c->p, file_len) != 0) {
            unlink(g_key_path);
            return;
        }
    }

    const char *kpath = (flags & 0x10) ? NULL : g_key_path;
    const char *ppath = g_pass_path;
    char long_path[1100];
    if (flags & 0x20) {
        /* Exercise overlong tempfilename guard in write_file_atomic(). */
        memset(long_path, 'a', sizeof(long_path) - 1);
        long_path[0] = '/';
        long_path[sizeof(long_path) - 1] = '\0';
        ppath = long_path;
    } else if (flags & 0x40) {
        /* Exercise mkstemp failure in non-existent parent directory. */
        snprintf(long_path, sizeof(long_path), "%s/no_such_dir/ipmi_pass",
                 g_scratch_dir);
        ppath = long_path;
    }

    (void)update_pass_special_file((pam_handle_t *)&g_dummy_handle, kpath,
                                   ppath, (flags & 0x80) ? NULL : user, pass);

    unlink(g_key_path);
    unlink(g_pass_path);
}

/* -------- Mode 1: Authenticated encrypted file + roundtrip update -------- */

static void fuzz_authenticated_roundtrip(cursor_t *c) {
    uint8_t opts = take_u8(c);
    uint8_t key_seed[8] = {0};
    take_bytes(c, key_seed, sizeof(key_seed));
    if (write_exact_file(g_key_path, key_seed, sizeof(key_seed)) != 0) {
        return;
    }

    uint8_t hash_buf[64] = {0};
    uint8_t iv_buf[16] = {0};
    size_t hash_len = (opts & 0x01) ? (size_t)(1 + (take_u8(c) % 64)) : 64;
    take_bytes(c, hash_buf, hash_len);
    take_bytes(c, iv_buf, sizeof(iv_buf));

    char user1[32], pass1[32], user2[32], pass2[32];
    take_cstr(c, user1, sizeof(user1), take_u8(c) % 24);
    take_cstr(c, pass1, sizeof(pass1), take_u8(c) % 28);
    take_cstr(c, user2, sizeof(user2), take_u8(c) % 24);
    take_cstr(c, pass2, sizeof(pass2), take_u8(c) % 28);

    size_t pt_len = c->rem;
    if (pt_len > 8192) {
        pt_len = 8192;
    }

    const EVP_CIPHER *cipher = EVP_aes_128_cbc();
    const EVP_MD *digest = EVP_sha256();
    unsigned char derived_key[EVP_MAX_KEY_LENGTH];
    unsigned int derived_keylen = 0;

    if (HMAC(digest, key_seed, (int)sizeof(key_seed), hash_buf, hash_len,
             derived_key, &derived_keylen) == NULL) {
        unlink(g_key_path);
        return;
    }

    size_t ctext_cap = pt_len + (size_t)EVP_CIPHER_block_size(cipher) + 16;
    unsigned char *ctext = malloc(ctext_cap);
    if (ctext == NULL) {
        unlink(g_key_path);
        return;
    }

    unsigned char mac[EVP_MAX_MD_SIZE];
    unsigned int maclen = 0;
    size_t ctext_len = 0;
    int build_ok = 0;

    if (pt_len == 0) {
        /* Exercise zero-datasize valid header path in decrypt_pwfile(). */
        ctext_len = 0;
        maclen = 32;
        memset(mac, 0, maclen);
        build_ok = 1;
    } else if (encrypt_decrypt_data(NULL, 1, cipher, derived_key,
                                    (int)derived_keylen, iv_buf,
                                    (int)sizeof(iv_buf), c->p, pt_len, ctext,
                                    &ctext_len, mac, &maclen) == 0) {
        build_ok = 1;
    }

    if (build_ok) {
        size_t total =
            sizeof(metapassstruct) + hash_len + sizeof(iv_buf) + ctext_len +
            maclen;
        unsigned char *img = malloc(total);
        if (img != NULL) {
            metapassstruct mp;
            memset(&mp, 0, sizeof(mp));
            memcpy(mp.signature, META_PASSWD_SIG, sizeof(META_PASSWD_SIG));
            mp.hashsize = hash_len;
            mp.ivsize = sizeof(iv_buf);
            mp.datasize = pt_len;
            mp.padsize = ctext_len >= pt_len ? (ctext_len - pt_len) : 0;
            mp.macsize = maclen;

            /* Occasionally perturb unauthenticated metadata or body bytes. */
            if ((opts & 0x06) == 0x02 && ctext_len > 0) {
                /* Flip ciphertext byte -> tests HMAC mismatch rejection. */
                ctext[0] ^= 0x55;
            } else if ((opts & 0x06) == 0x04 && mp.datasize > 1) {
                /* Shift datasize/padsize split while keeping sum identical. */
                mp.datasize -= 1;
                mp.padsize += 1;
            } else if ((opts & 0x06) == 0x06) {
                /* Exercise oversized macsize check in decrypt_pwfile(). */
                mp.macsize = EVP_MAX_MD_SIZE + 1;
            }

            size_t off = 0;
            memcpy(img + off, &mp, sizeof(mp));
            off += sizeof(mp);
            memcpy(img + off, hash_buf, hash_len);
            off += hash_len;
            memcpy(img + off, iv_buf, sizeof(iv_buf));
            off += sizeof(iv_buf);
            if (ctext_len > 0) {
                memcpy(img + off, ctext, ctext_len);
                off += ctext_len;
            }
            if (maclen > 0) {
                memcpy(img + off, mac, maclen);
                off += maclen;
            }

            /* If macsize was enlarged above, pad file so parse_pwfile passes. */
            if ((opts & 0x06) == 0x06) {
                size_t extra = (EVP_MAX_MD_SIZE + 1) - maclen;
                unsigned char *big = calloc(1, total + extra);
                if (big != NULL) {
                    memcpy(big, img, total);
                    write_exact_file(g_pass_path, big, total + extra);
                    free(big);
                }
            } else {
                write_exact_file(g_pass_path, img, total);
            }
            free(img);

            int rc = update_pass_special_file(
                (pam_handle_t *)&g_dummy_handle, g_key_path, g_pass_path,
                user1, pass1);
            if (rc == PAM_SUCCESS && (opts & 0x08)) {
                /* Roundtrip: re-read & update the file we just wrote. */
                (void)update_pass_special_file(
                    (pam_handle_t *)&g_dummy_handle, g_key_path, g_pass_path,
                    user2, pass2);
            }
        }
    }

    OPENSSL_cleanse(derived_key, sizeof(derived_key));
    free(ctext);
    unlink(g_key_path);
    unlink(g_pass_path);
}

/* ------------ Mode 2: pam_sm_chauthtok() in pam_ipmisave.c ------------ */

static void fuzz_pam_sm_chauthtok(cursor_t *c) {
    uint8_t ctrl = take_u8(c);
    int flags = (ctrl & 0x01) ? PAM_PRELIM_CHECK : PAM_UPDATE_AUTHTOK;
    pam_handle_t *pamh = (ctrl & 0x02) ? NULL : (pam_handle_t *)&g_dummy_handle;

    uint8_t key_seed[8] = {0};
    take_bytes(c, key_seed, sizeof(key_seed));
    write_exact_file(g_key_path, key_seed, sizeof(key_seed));
    /* Start with an empty pass file (or missing when ctrl & 0x04). */
    if (ctrl & 0x04) {
        unlink(g_pass_path);
    } else {
        write_exact_file(g_pass_path, NULL, 0);
    }

    char user_buf[32], pass_buf[40];
    take_cstr(c, user_buf, sizeof(user_buf), take_u8(c) % 28);
    take_cstr(c, pass_buf, sizeof(pass_buf), take_u8(c) % 36);

    g_pam_user_rc = (ctrl & 0x08) ? PAM_USER_UNKNOWN : PAM_SUCCESS;
    g_pam_item_rc = (ctrl & 0x10) ? PAM_AUTHTOK_ERR : PAM_SUCCESS;
    g_pam_user = user_buf;
    g_pam_authtok = (ctrl & 0x20) ? NULL : pass_buf;

    /* Populate mock special group membership. */
    uint8_t grp_ctrl = take_u8(c);
    g_has_group = (grp_ctrl & 0x01) ? 1 : 0;
    size_t n_members = (grp_ctrl >> 1) & 0x07;
    char member_bufs[8][32];
    for (size_t i = 0; i < n_members; i++) {
        if (i == n_members - 1 && (grp_ctrl & 0x10)) {
            snprintf(member_bufs[i], sizeof(member_bufs[i]), "%s", user_buf);
        } else {
            take_cstr(c, member_bufs[i], sizeof(member_bufs[i]),
                      take_u8(c) % 24);
        }
        g_group_members[i] = member_bufs[i];
    }
    g_group_members[n_members] = NULL;
    snprintf(g_group_name_buf, sizeof(g_group_name_buf), "ipmi");
    g_group.gr_name = g_group_name_buf;
    g_group.gr_mem = g_group_members;

    char opt_grp[96], opt_pass[300], opt_key[300], opt_extra[64];
    const char *argv[6];
    int argc = 0;

    if ((ctrl & 0x40) == 0) {
        snprintf(opt_grp, sizeof(opt_grp), "spec_grp_name=%s",
                 g_group_name_buf);
        argv[argc++] = opt_grp;
    } else {
        /* Test option prefix without '=' in get_option(). */
        argv[argc++] = "spec_grp_name_invalid";
    }

    if ((ctrl & 0x80) == 0) {
        snprintf(opt_key, sizeof(opt_key), "key_file=%s", g_key_path);
        argv[argc++] = opt_key;
    }

    /*
     * When testing omitted spec_pass_file (which falls back to /etc/ipmi_pass),
     * force lckpwdf() to fail so the fuzzer covers the default-path logging
     * branch without ever writing outside its scratch directory.
     */
    if (grp_ctrl & 0x20) {
        g_lock_fail = 1;
    } else {
        snprintf(opt_pass, sizeof(opt_pass), "spec_pass_file=%s", g_pass_path);
        argv[argc++] = opt_pass;
        g_lock_fail = (grp_ctrl & 0x40) ? 1 : 0;
    }

    take_cstr(c, opt_extra, sizeof(opt_extra), take_u8(c) % 48);
    argv[argc++] = opt_extra;

    (void)pam_sm_chauthtok(pamh, flags, argc, argv);

    g_lock_fail = 0;
    unlink(g_key_path);
    unlink(g_pass_path);
}

/* ------------ Mode 3: Direct encrypt_decrypt_data() fuzzing ------------ */

static void fuzz_encrypt_decrypt_direct(cursor_t *c) {
    uint8_t ctrl = take_u8(c);
    const EVP_CIPHER *cipher = (ctrl & 0x01) ? EVP_aes_256_cbc()
                                             : EVP_aes_128_cbc();
    uint8_t key[32] = {0};
    uint8_t iv[16] = {0};
    int keylen = (ctrl & 0x02) ? (int)(take_u8(c) % 33)
                               : EVP_CIPHER_key_length(cipher);
    int ivlen = (ctrl & 0x04) ? (int)(take_u8(c) % 17)
                              : EVP_CIPHER_iv_length(cipher);
    take_bytes(c, key, (size_t)keylen);
    take_bytes(c, iv, (size_t)ivlen);

    size_t in_len = c->rem;
    if (in_len > 4096) {
        in_len = 4096;
    }

    size_t out_cap = in_len + (size_t)EVP_CIPHER_block_size(cipher) + 32;
    unsigned char *ctext = calloc(1, out_cap);
    unsigned char *ptext = calloc(1, out_cap);
    if (ctext == NULL || ptext == NULL) {
        free(ctext);
        free(ptext);
        return;
    }

    unsigned char mac[EVP_MAX_MD_SIZE] = {0};
    unsigned int maclen = 0;
    size_t ctext_len = 0;
    size_t ptext_len = 0;

    if (ctrl & 0x08) {
        /* Exercise invalid input checks (NULL pointers / zero length). */
        (void)encrypt_decrypt_data(NULL, 1, NULL, key, keylen, iv, ivlen,
                                   c->p, in_len, ctext, &ctext_len, mac,
                                   &maclen);
        (void)encrypt_decrypt_data(NULL, 1, cipher, key, keylen, iv, ivlen,
                                   c->p, 0, ctext, &ctext_len, mac, &maclen);
    }

    if (in_len > 0 &&
        encrypt_decrypt_data(NULL, 1, cipher, key, keylen, iv, ivlen, c->p,
                             in_len, ctext, &ctext_len, mac, &maclen) == 0) {
        if ((ctrl & 0x30) == 0x10 && ctext_len > 0) {
            /* Corrupt ciphertext and recompute MAC to exercise bad-padding
             * EVP_CipherFinal failure path! */
            ctext[ctext_len - 1] ^= 0xFF;
            unsigned int new_maclen = 0;
            HMAC(EVP_sha256(), key, keylen, ctext, ctext_len, mac,
                 &new_maclen);
            maclen = new_maclen;
        } else if ((ctrl & 0x30) == 0x20 && maclen > 0) {
            /* Corrupt MAC byte to exercise MAC mismatch path. */
            mac[0] ^= 0x01;
        } else if ((ctrl & 0x30) == 0x30) {
            /* Truncate MAC length. */
            maclen = maclen > 0 ? maclen - 1 : 0;
        }

        (void)encrypt_decrypt_data(NULL, 0, cipher, key, keylen, iv, ivlen,
                                   ctext, ctext_len, ptext, &ptext_len, mac,
                                   &maclen);
    }

    free(ctext);
    free(ptext);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 2) {
        return 0;
    }
    if (ensure_scratch_dir() != 0) {
        return 0;
    }

    cursor_t c = {data, size};
    uint8_t mode = take_u8(&c) % 4;
    switch (mode) {
    case 0:
        fuzz_raw_update(&c);
        break;
    case 1:
        fuzz_authenticated_roundtrip(&c);
        break;
    case 2:
        fuzz_pam_sm_chauthtok(&c);
        break;
    case 3:
        fuzz_encrypt_decrypt_direct(&c);
        break;
    }
    return 0;
}
