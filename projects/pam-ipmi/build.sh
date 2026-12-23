#!/bin/bash -eu
# Copyright 2026 Google LLC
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

IPMISAVE_DIR=$SRC/pam-ipmi/src/pam_ipmisave
IPMICHECK_DIR=$SRC/pam-ipmi/src/pam_ipmicheck

# Compile upstream C sources with sanitizer/coverage instrumentation.
$CC $CFLAGS -I"$IPMISAVE_DIR" -c "$IPMISAVE_DIR/pwfile.c" -o "$WORK/pwfile.o"
$CC $CFLAGS -I"$IPMISAVE_DIR" -c "$IPMISAVE_DIR/pam_ipmisave.c" -o "$WORK/pam_ipmisave.o"
$CC $CFLAGS -I"$IPMICHECK_DIR" -c "$IPMICHECK_DIR/pam_ipmicheck.c" -o "$WORK/pam_ipmicheck.o"

# 1. Main pam_ipmisave fuzzer (update_pass_special_file, pam_sm_chauthtok,
#    encrypt_decrypt_data, and full authenticated roundtrip file updates).
$CC $CFLAGS -I"$IPMISAVE_DIR" \
    "$SRC/pam_ipmi_fuzzer.c" "$WORK/pam_ipmisave.o" "$WORK/pwfile.o" \
    $LIB_FUZZING_ENGINE -lcrypto \
    -o "$OUT/pam_ipmi_fuzzer"

# 2. Pure in-memory pwfile parser & entry merger fuzzer.
$CC $CFLAGS -I"$IPMISAVE_DIR" \
    "$SRC/pam_ipmi_pwfile_fuzzer.c" "$WORK/pwfile.o" \
    $LIB_FUZZING_ENGINE \
    -o "$OUT/pam_ipmi_pwfile_fuzzer"

# 3. pam_ipmicheck PAM policy module fuzzer.
$CC $CFLAGS -I"$IPMICHECK_DIR" \
    "$SRC/pam_ipmicheck_fuzzer.c" "$WORK/pam_ipmicheck.o" \
    $LIB_FUZZING_ENGINE \
    -o "$OUT/pam_ipmicheck_fuzzer"

# Generate structured seed corpora and copy dictionaries.
python3 "$SRC/generate_seeds.py" "$SRC/pam-ipmi" "$SRC/corpus" "$OUT"
cp "$SRC/pam_ipmi_fuzzer.dict" "$OUT/"
cp "$SRC/pam_ipmi_pwfile_fuzzer.dict" "$OUT/"
cp "$SRC/pam_ipmicheck_fuzzer.dict" "$OUT/"
