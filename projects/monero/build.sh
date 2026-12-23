#!/bin/bash -eu
# Copyright 2020 The Monero Project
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


cd monero
git submodule init
git submodule update
mkdir -p build
cd build
# Upstream monero (commit 65c15857, "cmake: use boost provided module") switched
# to find_package(Boost ... CONFIG) and dropped its internal
# `set(Boost_USE_STATIC_RUNTIME ON)`. The OSS-Fuzz image builds Boost with
# `runtime-link=static`, so config-mode find_package rejects that variant unless
# Boost_USE_STATIC_RUNTIME is ON. Re-supply it here to match the image's Boost.
cmake -D OSSFUZZ=ON -D STATIC=ON -D BUILD_TESTS=ON -D USE_LTO=OFF \
      -D USE_DEVICE_TREZOR=OFF -D ARCH="default" \
      -D Boost_USE_STATIC_RUNTIME=ON -D USE_COMPILER_CACHE=OFF ..

TARGETS="\
  gen_corpus \
  base58_fuzz_tests \
  block_fuzz_tests \
  transaction_fuzz_tests \
  load-from-binary_fuzz_tests \
  load-from-json_fuzz_tests \
  parse-url_fuzz_tests \
  http-client_fuzz_tests \
  levin_fuzz_tests \
  bulletproof_fuzz_tests \
  bulletproof-plus_fuzz_tests \
  tx-extra_fuzz_tests \
  fcmp-pp-curve-trees_fuzz_tests \
  fcmp-pp-point_fuzz_tests \
  network-address_fuzz_tests \
  utf8_fuzz_tests \
  clsag_fuzz_tests \
  clsag_cout_fuzz_tests \
  clsag_message_fuzz_tests \
  clsag_pubs_fuzz_tests \
  multisig-kex_fuzz_tests \
  multisig-tx_fuzz_tests \
  multisig-info_fuzz_tests \
  fuzz_rpc \
  fuzz_rpc_full \
  fuzz_rpc_full_no_exceptions \
  fuzz_zmq \
  p2p-peerlist_fuzz_tests \
  p2p-commands_fuzz_tests \
  pending-tx-sanity_fuzz_tests \
"

# only libfuzzer can run the slow to start ones
if test "x$FUZZING_ENGINE" == 'xlibfuzzer'
then
  TARGETS="$TARGETS \
    signature_fuzz_tests \
    cold-outputs_fuzz_tests \
    cold-transaction_fuzz_tests \
    wallet-cache_fuzz_tests \
    wallet-scan_fuzz_tests \
    wallet-proof-uri_fuzz_tests \
    wallet-refresh_fuzz_tests \
  "
fi

make -j$(nproc) $TARGETS

cd /src/monero/monero/build/tests/fuzz
./gen_corpus/gen_corpus --force
for fuzzer in *fuzz*
do
  cp "$fuzzer" "$OUT"
  base=$(echo $fuzzer | sed -e s/_fuzz_tests//)
  basedir="/src/monero/monero/build/tests/data/fuzz/$base"
  if [ -d "$basedir" ]; then
    pushd $basedir
    rm -f "${OUT}/${fuzzer}_seed_corpus.zip"
    for f in *
    do
      h=$(sha1sum "$f" | awk '{print $1}')
      cp "$f" "$h"
      zip "${OUT}/${fuzzer}_seed_corpus.zip" "$h"
      rm -f "$h"
    done
    popd
  fi
done

# The wallet cache format changes with the source, so the harness dumps its
# own seed.  Fail the build with a clear error if seed generation fails or
# leaves a missing or empty baseline: the cache loader is only reached with a
# valid archive, so an empty seed would give the fuzzer no usable input.
if [ -x "$OUT/wallet-cache_fuzz_tests" ]; then
  seed_dir=$(mktemp -d)
  touch "$seed_dir/empty"
  if ! WALLET_CACHE_FUZZ_WRITE_SEED="$seed_dir/baseline" \
      "$OUT/wallet-cache_fuzz_tests" "$seed_dir/empty"; then
    echo "ERROR: wallet-cache harness failed to generate a seed archive" >&2
    exit 1
  fi
  if [ ! -s "$seed_dir/baseline" ]; then
    echo "ERROR: wallet-cache seed generation left a missing or empty baseline" >&2
    exit 1
  fi
  rm -f "$OUT/wallet-cache_fuzz_tests_seed_corpus.zip"
  zip -j "$OUT/wallet-cache_fuzz_tests_seed_corpus.zip" "$seed_dir/baseline"
  rm -rf "$seed_dir"
fi

cp $SRC/*.options $OUT/
