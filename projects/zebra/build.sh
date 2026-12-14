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

#
# OSS-Fuzz build script for the Zebra fuzz target suite.
# Runs inside the base-builder-rust container; $OUT / $SRC / $CC / $CXX /
# $LIB_FUZZING_ENGINE are provided by the build environment.

# Zebra is cloned to $SRC/zebra and the seed archives to $SRC/corpora by the
# Dockerfile.
# Non-standard layout: the cargo-fuzz harnesses live at zebra-fuzz/fuzz/, NOT at
# the workspace root. cargo-fuzz must run from the workspace root WITH
# --fuzz-dir; otherwise it resolves the manifest to the (non-existent)
# workspace-root fuzz/ and dies with "could not read manifest .../fuzz/Cargo.toml".
cd "$SRC/zebra"

# The OSS-Fuzz coverage build's cargo wrapper hard-codes `cd fuzz` (verified by
# reading /usr/local/bin/cargo in the image: `cd fuzz || true; cargo build --bins`),
# ignoring --fuzz-dir. Symlink fuzz -> zebra-fuzz/fuzz BEFORE the build so the
# wrapper's `cd fuzz` resolves to the bin targets instead of editing nothing at
# the workspace root. The address/default build uses --fuzz-dir, unaffected.
ln -sfn zebra-fuzz/fuzz fuzz

# Explicit white-list — only these 13 enrolled targets are built (for sanitizer
# runs) and copied to $OUT. We do NOT glob fuzz/fuzz_targets/*.rs, so no
# held-back / out-of-scope target can leak into the published fuzzer set.
#
# script_flag_matrix_fuzz was retired in ZcashFoundation/zebra#12789 when
# zcash_script 0.7 removed the legacy C++ script interpreter.
# block_deep_fuzz (tracked in ZcashFoundation/zebra#11261) and
# block_parallel_decode remain local to Zebra.
WHITELIST=(
    rpc_handler_fuzz
    jsonrpsee_envelope_fuzz
    script_verify_fuzz
    address_fuzz
    note_commitment_tree_fuzz
    equihash_fuzz
    block_deserialize
    p2p_message_parse
    p2p_deep_fuzz
    addr_message_fuzz
    v6_transaction_fuzz
    v6_transaction_semantic_fuzz
    ironwood_value_balance_codec_fuzz
)

# Override ThinLTO from Zebra's workspace [profile.release] so neither
# sanitizer nor coverage builds hit SIGKILL (exit 137) under concurrent
# ThinLTO linking on 16 GB CI runners.
export CARGO_PROFILE_RELEASE_LTO=off

# -O builds the fuzzers in release mode (the OSS-Fuzz Rust convention).
if [[ "${SANITIZER:-}" == "coverage" ]]; then
    # The OSS-Fuzz coverage cargo wrapper invokes plain `cargo build --bins`
    # across all binaries in one invocation, so cap default parallelism lower
    # than single-target sanitizer builds to stay within CI memory limits.
    export CARGO_BUILD_JOBS="${CARGO_BUILD_JOBS:-4}"
    # The Ubuntu 24.04 runner merges profiles with LLVM 22. Pin Rust 1.97.0
    # (LLVM 22) here because rolling nightly emits newer profraw versions.
    export RUSTUP_TOOLCHAIN=1.97.0
    cargo fuzz build -O --fuzz-dir zebra-fuzz/fuzz
else
    # Cap default Cargo parallelism to stay within CI and Cloud Build memory
    # limits while still respecting any caller-supplied override.
    export CARGO_BUILD_JOBS="${CARGO_BUILD_JOBS:-8}"
    # Zebra pins rust-toolchain.toml to a stable channel, but cargo-fuzz needs
    # nightly for -Zsanitizer. Force nightly so the build is robust.
    export RUSTUP_TOOLCHAIN=nightly
    for t in "${WHITELIST[@]}"; do
        cargo fuzz build -O --fuzz-dir zebra-fuzz/fuzz "$t"
    done
fi

# Support both a standalone fuzz crate and membership in Zebra's root workspace.
FUZZ_TARGET_DIR=$(cargo metadata --manifest-path zebra-fuzz/fuzz/Cargo.toml \
    --no-deps --format-version 1 | jq -er '.target_directory')
FUZZ_OUT="$FUZZ_TARGET_DIR/x86_64-unknown-linux-gnu/release"

for t in "${WHITELIST[@]}"; do
    cp "$FUZZ_OUT/$t" "$OUT/"
    # Ship the target's seed corpus, from ZcashFoundation/zebra-fuzz-corpora
    # (mainnet-derived public bytes; safe to publish). Deliberately unguarded: a
    # missing archive must fail the build under `set -e` rather than silently
    # producing a seedless target, which is how a target can run for months
    # without seeds and without anyone noticing.
    cp "$SRC/corpora/seeds/${t}_seed_corpus.zip" "$OUT/${t}_seed_corpus.zip"
    # Ship a dictionary if one exists under zebra-fuzz/fuzz/dicts/<target>.dict.
    if [ -f "zebra-fuzz/fuzz/dicts/${t}.dict" ]; then
        cp "zebra-fuzz/fuzz/dicts/${t}.dict" "$OUT/${t}.dict"
    fi
done
