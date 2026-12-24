#!/bin/bash -eu
# Copyright 2023 Google LLC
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
pushd $SRC/open5gs

CFLAGS="$CFLAGS -Wno-compound-token-split-by-macro -Wno-format"
CXXFLAGS="$CFLAGS"
LDFLAGS="$CFLAGS"

sed -i "s|link_args: lib_fuzzing_engine|link_args: [lib_fuzzing_engine, '-ltalloc', '-Wl,-rpath,\$ORIGIN/lib']|" tests/fuzzing/meson.build

meson setup builddir --default-library=static -Dfuzzing=true -Dlib_fuzzing_engine="$LIB_FUZZING_ENGINE"

# Fixes that move the static to @Response to avoid overlength arguments
sed -i '/^rule STATIC_LINKER$/,/^$/{
  s/\( *command = .*\)\$in/\1@$out.rsp/
  /^ *description = Linking static target/a\ rspfile = $out.rsp\n rspfile_content = $in
}' builddir/build.ninja

ninja -C builddir -k 0 \
    tests/fuzzing/gtp_message_fuzz \
    tests/fuzzing/gtpu_header_fuzz \
    tests/fuzzing/ipfw_rule_fuzz \
    tests/fuzzing/nas_message_fuzz \
    tests/fuzzing/ngap_message_fuzz \
    tests/fuzzing/s1ap_message_fuzz \
    tests/fuzzing/pfcp_message_fuzz \
    tests/fuzzing/pfcp_packet_match_fuzz \
    tests/fuzzing/nas_5gs_message_fuzz \
    tests/fuzzing/sbi_nf_profile_fuzz \
    tests/fuzzing/sbi_sm_context_fuzz \
    tests/fuzzing/sbi_openapi_model_fuzz \
    tests/fuzzing/sbi_request_fuzz \
    tests/fuzzing/gtp_xact_fuzz \
    tests/fuzzing/nnrf_handler_fuzz \
    tests/fuzzing/pfcp_session_fuzz \
    tests/fuzzing/sbi_openapi_extra_fuzz \
    tests/fuzzing/crypt_kdf_fuzz \
    tests/fuzzing/diameter_message_fuzz

cp builddir/tests/fuzzing/gtp_message_fuzz $OUT/gtp_message_fuzz
cp builddir/tests/fuzzing/gtpu_header_fuzz $OUT/gtpu_header_fuzz
cp builddir/tests/fuzzing/nas_message_fuzz $OUT/nas_message_fuzz
cp builddir/tests/fuzzing/ngap_message_fuzz $OUT/ngap_message_fuzz
cp builddir/tests/fuzzing/s1ap_message_fuzz $OUT/s1ap_message_fuzz
cp builddir/tests/fuzzing/pfcp_message_fuzz $OUT/pfcp_message_fuzz
cp builddir/tests/fuzzing/pfcp_packet_match_fuzz $OUT/pfcp_packet_match_fuzz
cp builddir/tests/fuzzing/nas_5gs_message_fuzz $OUT/nas_5gs_message_fuzz
cp builddir/tests/fuzzing/crypt_kdf_fuzz $OUT/crypt_kdf_fuzz
cp builddir/tests/fuzzing/gtp_xact_fuzz $OUT/gtp_xact_fuzz
cp builddir/tests/fuzzing/pfcp_session_fuzz $OUT/pfcp_session_fuzz
cp tests/fuzzing/pfcp_message_fuzz_seed_corpus.zip $OUT/pfcp_session_fuzz_seed_corpus.zip
cp tests/fuzzing/gtp_message_fuzz_seed_corpus.zip $OUT/gtp_xact_fuzz_seed_corpus.zip
cp tests/fuzzing/crypt_kdf_fuzz_seed_corpus.zip $OUT/

mkdir -p $OUT/lib/
cp /lib/x86_64-linux-gnu/libtalloc.so* $OUT/lib/

cp tests/fuzzing/*_seed_corpus.zip $OUT/

# Disable sbi/ipfw/diameter related fuzzers for memory sanitizer because they
# depend on system libraries (libtalloc, and for diameter libidn and gnutls),
# which are not MSAN-instrumented and cause false positives.
if [ "$SANITIZER" != "memory" ]; then
    cp builddir/tests/fuzzing/ipfw_rule_fuzz $OUT/ipfw_rule_fuzz

    cp builddir/tests/fuzzing/sbi_nf_profile_fuzz $OUT/sbi_nf_profile_fuzz
    cp builddir/tests/fuzzing/sbi_sm_context_fuzz $OUT/sbi_sm_context_fuzz
    cp builddir/tests/fuzzing/sbi_openapi_model_fuzz $OUT/sbi_openapi_model_fuzz
    cp builddir/tests/fuzzing/sbi_request_fuzz $OUT/sbi_request_fuzz
    cp builddir/tests/fuzzing/sbi_openapi_extra_fuzz $OUT/sbi_openapi_extra_fuzz
    cp tests/fuzzing/sbi_openapi_extra_fuzz_seed_corpus.zip $OUT/
    cp tests/fuzzing/sbi_openapi_extra_fuzz.dict $OUT/
    cp builddir/tests/fuzzing/nnrf_handler_fuzz $OUT/nnrf_handler_fuzz
    cp tests/fuzzing/nnrf_handler_fuzz_seed_corpus.zip $OUT/
    cp tests/fuzzing/nnrf_handler_fuzz.dict $OUT/
    cp builddir/tests/fuzzing/diameter_message_fuzz $OUT/diameter_message_fuzz
    cp tests/fuzzing/diameter_message_fuzz.dict $OUT/
    for fuzzer in sbi_nf_profile_fuzz sbi_sm_context_fuzz sbi_openapi_model_fuzz \
     sbi_request_fuzz sbi_openapi_extra_fuzz nnrf_handler_fuzz \
     diameter_message_fuzz ; do
        ldd "$OUT/$fuzzer" 2>/dev/null | awk '/=> \//{print $3}'
    done | grep -Ev '/(ld-linux|libc|libm|libdl|libpthread|librt|libstdc\+\+|libgcc_s)\.' \
     | grep -v "$OUT/" | sort -u \
     | while read -r so; do cp -L "$so" $OUT/lib/; done
fi

popd
