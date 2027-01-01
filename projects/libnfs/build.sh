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

# Build libnfs as a static library with the fuzzing compilers and flags.
cd $SRC/libnfs
rm -rf build
cmake -S . -B build \
    -DCMAKE_BUILD_TYPE=Release \
    -DBUILD_SHARED_LIBS=OFF \
    -DENABLE_TESTS=OFF \
    -DENABLE_UTILS=OFF \
    -DENABLE_EXAMPLES=OFF \
    -DENABLE_DOCUMENTATION=OFF
cmake --build build -j$(nproc)

# Compile the fuzz target as C and link with the CXX driver, since the
# fuzzing engine archive pulls in C++ symbols on some engines.
$CC $CFLAGS -std=c11 \
    -I $SRC/libnfs/include \
    -I $SRC/libnfs/include/nfsc \
    -I $SRC/libnfs/nfs \
    -I $SRC/libnfs/mount \
    -I $SRC/libnfs/nlm \
    -I $SRC/libnfs/rquota \
    -I $SRC/libnfs/portmap \
    -I $SRC/libnfs/nfs4 \
    -I $SRC/libnfs/build \
    -c $SRC/libnfs/fuzzing/libnfs_reply_fuzzer.c \
    -o $WORK/libnfs_reply_fuzzer.o
$CXX $CXXFLAGS \
    $WORK/libnfs_reply_fuzzer.o \
    $SRC/libnfs/build/lib/libnfs.a \
    $LIB_FUZZING_ENGINE -lpthread \
    -o $OUT/libnfs_reply_fuzzer

# Seed corpus spanning the decoder table.
zip -j -q $OUT/libnfs_reply_fuzzer_seed_corpus.zip $SRC/libnfs/fuzzing/seeds/*

# nfs:// URL parser fuzzer: pulls libnfs.c (the core) into the link and
# fuzzes the hand-rolled URL scanner through all three exported variants.
$CC $CFLAGS -std=c11 \
    -I $SRC/libnfs/include \
    -I $SRC/libnfs/include/nfsc \
    -I $SRC/libnfs/build \
    -c $SRC/libnfs/fuzzing/libnfs_url_fuzzer.c \
    -o $WORK/libnfs_url_fuzzer.o
$CXX $CXXFLAGS \
    $WORK/libnfs_url_fuzzer.o \
    $SRC/libnfs/build/lib/libnfs.a \
    $LIB_FUZZING_ENGINE -lpthread \
    -o $OUT/libnfs_url_fuzzer
zip -j -q $OUT/libnfs_url_fuzzer_seed_corpus.zip $SRC/libnfs/fuzzing/seeds_url/*
# The first entry has no quotes, which libFuzzer rejects.
sed 's|^nfs://$|"&"|' $SRC/libnfs/fuzzing/libnfs_url.dict \
    > $OUT/libnfs_url_fuzzer.dict

# ZDR round-trip fuzzer: decode -> encode -> decode over the same decoder
# table, driving the encode half of the ZDR engine and the raw marshallers.
$CC $CFLAGS -std=c11 \
    -I $SRC/libnfs/include \
    -I $SRC/libnfs/include/nfsc \
    -I $SRC/libnfs/nfs \
    -I $SRC/libnfs/mount \
    -I $SRC/libnfs/nlm \
    -I $SRC/libnfs/rquota \
    -I $SRC/libnfs/portmap \
    -I $SRC/libnfs/nfs4 \
    -I $SRC/libnfs/build \
    -I $SRC/libnfs/fuzzing \
    -c $SRC/libnfs/fuzzing/libnfs_zdr_roundtrip_fuzzer.c \
    -o $WORK/libnfs_zdr_roundtrip_fuzzer.o
$CXX $CXXFLAGS \
    $WORK/libnfs_zdr_roundtrip_fuzzer.o \
    $SRC/libnfs/build/lib/libnfs.a \
    $LIB_FUZZING_ENGINE -lpthread \
    -o $OUT/libnfs_zdr_roundtrip_fuzzer

# The reply seeds decode fine and their decoded objects encode, so the same
# corpus seeds the round trip.
cp $OUT/libnfs_reply_fuzzer_seed_corpus.zip \
   $OUT/libnfs_zdr_roundtrip_fuzzer_seed_corpus.zip

# build_fuzzer <source name> <target name> [compiler flags] [linker flags]
build_fuzzer() {
    local source=$1 target=$2 cflags=${3:-} ldflags=${4:-}
    $CC $CFLAGS -std=gnu11 $cflags \
        -I $SRC/libnfs/include \
        -I $SRC/libnfs/include/nfsc \
        -I $SRC/libnfs/nfs \
        -I $SRC/libnfs/mount \
        -I $SRC/libnfs/nlm \
        -I $SRC/libnfs/nsm \
        -I $SRC/libnfs/rquota \
        -I $SRC/libnfs/portmap \
        -I $SRC/libnfs/nfs4 \
        -I $SRC/libnfs/build \
        -c $SRC/libnfs/fuzzing/$source.c \
        -o $WORK/$target.o
    $CXX $CXXFLAGS $ldflags \
        $WORK/$target.o \
        $SRC/libnfs/build/lib/libnfs.a \
        $LIB_FUZZING_ENGINE -lpthread \
        -o $OUT/$target
    cp $SRC/libnfs/fuzzing/$source.dict $OUT/$target.dict
}

# Socket-level fuzzers: the input goes through rpc_service(), record marking
# and XID matching, as it would from a real peer.
for name in rpc_reply_stream rpc_server_call nfs3_read_zero_copy; do
    build_fuzzer libnfs_${name}_fuzzer libnfs_${name}_fuzzer
    zip -j -q $OUT/libnfs_${name}_fuzzer_seed_corpus.zip \
        $SRC/libnfs/fuzzing/seeds_${name}/*
done

# High-level client fuzzer, built once per NFS version. It plays the server,
# so the socket calls libnfs makes are wrapped at link time.
python3 $SRC/libnfs/fuzzing/gen_client_ops_seeds.py $WORK
wrap_flags="-Wl,--wrap=socket -Wl,--wrap=connect -Wl,--wrap=bind \
    -Wl,--wrap=setsockopt -Wl,--wrap=dup2 -Wl,--wrap=getservbyport"
for version in 3 40 41 42; do
    target=libnfs_nfs${version}_client_ops_fuzzer
    build_fuzzer libnfs_client_ops_fuzzer $target \
        "-DFUZZ_NFS_VERSION=$version" "$wrap_flags"
    zip -j -q $OUT/${target}_seed_corpus.zip \
        $WORK/seeds_nfs${version}_client_ops/*
done
