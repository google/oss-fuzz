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
 * Fuzzes openbmc/pam-ipmi's pam_ipmicheck PAM policy module
 * (src/pam_ipmicheck/pam_ipmicheck.c::pam_sm_chauthtok):
 *   - Module option parsing (get_option("spec_grp_name", ...))
 *   - PAM_PRELIM_CHECK vs PAM_UPDATE_AUTHTOK paths
 *   - pam_get_authtok() and pam_get_user() success/error handling
 *   - Special-group membership matching via pam_modutil_getgrnam()
 *   - IPMI 16-byte username and 20-byte password length enforcement
 *
 * Rationale: pam_ipmicheck validates untrusted user-supplied passwords and
 * usernames during PAM password changes on OpenBMC BMCs and had 0% fuzzing
 * coverage previously.
 */

#include <grp.h>
#include <stdarg.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <security/pam_ext.h>
#include <security/pam_modules.h>
#include <security/pam_modutil.h>

int pam_sm_chauthtok(pam_handle_t *pamh, int flags, int argc,
                     const char **argv);

static int g_authtok_rc = PAM_SUCCESS;
static int g_user_rc = PAM_SUCCESS;
static const char *g_authtok = NULL;
static const char *g_user = NULL;
static int g_has_group = 0;
static struct group g_group;
static char *g_members[9];
static char g_grp_name[64];
static int g_dummy_handle = 0;

void pam_syslog(const pam_handle_t *pamh, int priority, const char *fmt, ...) {
    (void)pamh;
    (void)priority;
    (void)fmt;
}

int pam_prompt(pam_handle_t *pamh, int style, char **response, const char *fmt,
               ...) {
    (void)pamh;
    (void)style;
    (void)response;
    (void)fmt;
    return PAM_SUCCESS;
}

int pam_get_authtok(pam_handle_t *pamh, int item, const char **authtok,
                    const char *prompt) {
    (void)pamh;
    (void)item;
    (void)prompt;
    if (g_authtok_rc != PAM_SUCCESS) {
        return g_authtok_rc;
    }
    *authtok = g_authtok;
    return PAM_SUCCESS;
}

int pam_get_user(pam_handle_t *pamh, const char **user, const char *prompt) {
    (void)pamh;
    (void)prompt;
    if (g_user_rc != PAM_SUCCESS) {
        return g_user_rc;
    }
    *user = g_user;
    return PAM_SUCCESS;
}

struct group *pam_modutil_getgrnam(pam_handle_t *pamh, const char *group) {
    (void)pamh;
    (void)group;
    if (!g_has_group) {
        return NULL;
    }
    g_group.gr_mem = g_members;
    return &g_group;
}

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

static void take_cstr(cursor_t *c, char *dst, size_t cap, size_t max_len) {
    size_t limit = max_len < (cap - 1) ? max_len : (cap - 1);
    size_t n = c->rem < limit ? c->rem : limit;
    if (n > 0) {
        memcpy(dst, c->p, n);
        c->p += n;
        c->rem -= n;
    }
    dst[n] = '\0';
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 4) {
        return 0;
    }
    cursor_t c = {data, size};
    uint8_t ctrl = take_u8(&c);
    uint8_t grp_ctrl = take_u8(&c);
    int flags = (ctrl & 0x01) ? PAM_PRELIM_CHECK : PAM_UPDATE_AUTHTOK;

    char user_buf[64];
    char pass_buf[64];
    take_cstr(&c, user_buf, sizeof(user_buf), take_u8(&c) % 48);
    take_cstr(&c, pass_buf, sizeof(pass_buf), take_u8(&c) % 48);

    g_authtok_rc = (ctrl & 0x02) ? PAM_AUTHTOK_ERR : PAM_SUCCESS;
    g_user_rc = (ctrl & 0x04) ? PAM_USER_UNKNOWN : PAM_SUCCESS;
    g_user = user_buf;
    g_authtok = pass_buf;

    g_has_group = (grp_ctrl & 0x01) ? 1 : 0;
    size_t n_members = (grp_ctrl >> 1) & 0x07;
    char member_bufs[8][64];
    for (size_t i = 0; i < n_members; i++) {
        if (i == n_members - 1 && (grp_ctrl & 0x10)) {
            snprintf(member_bufs[i], sizeof(member_bufs[i]), "%s", user_buf);
        } else {
            take_cstr(&c, member_bufs[i], sizeof(member_bufs[i]),
                      take_u8(&c) % 32);
        }
        g_members[i] = member_bufs[i];
    }
    g_members[n_members] = NULL;
    snprintf(g_grp_name, sizeof(g_grp_name), "ipmi");
    g_group.gr_name = g_grp_name;
    g_group.gr_mem = g_members;

    /* Build fuzzed argv array. */
    char arg_bufs[6][64];
    const char *argv[6];
    int argc = 0;
    size_t extra_args = (ctrl >> 3) & 0x03;
    for (size_t i = 0; i < extra_args; i++) {
        take_cstr(&c, arg_bufs[argc], sizeof(arg_bufs[argc]),
                  take_u8(&c) % 48);
        argv[argc] = arg_bufs[argc];
        argc++;
    }
    if ((ctrl & 0x20) == 0) {
        char grp_opt[64];
        take_cstr(&c, grp_opt, sizeof(grp_opt), take_u8(&c) % 32);
        snprintf(arg_bufs[argc], sizeof(arg_bufs[argc]), "spec_grp_name=%s",
                 grp_opt[0] ? grp_opt : "ipmi");
        argv[argc] = arg_bufs[argc];
        argc++;
    } else if (ctrl & 0x40) {
        /* Prefix match without '=' separator. */
        snprintf(arg_bufs[argc], sizeof(arg_bufs[argc]), "spec_grp_name_extra");
        argv[argc] = arg_bufs[argc];
        argc++;
    }

    (void)pam_sm_chauthtok((pam_handle_t *)&g_dummy_handle, flags, argc, argv);
    return 0;
}
