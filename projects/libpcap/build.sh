#!/bin/bash -eu
# Copyright 2018 Google Inc.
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

cd libpcap
# build project
mkdir build
cd build
# MSan doesn't intercept glibc's strlcpy/strlcat, so use libpcap's own
CMAKE_EXTRA=""
if [ "$SANITIZER" = "memory" ]; then
    CMAKE_EXTRA="-DHAVE_STRLCPY=OFF -DHAVE_STRLCAT=OFF"
fi
cmake -DENABLE_REMOTE=ON -DCMAKE_DISABLE_FIND_PACKAGE_OpenSSL=TRUE $CMAKE_EXTRA ..
make


# build fuzz targets
for target in pcap filter both rclient
do
    $CC $CFLAGS -I. -I.. -c ../testprogs/fuzz/fuzz_$target.c -o fuzz_$target.o
    $CXX $CXXFLAGS fuzz_$target.o -o $OUT/fuzz_$target libpcap.a $LIB_FUZZING_ENGINE
done

# rpcapd fuzzer, built with the daemon sources
$CC $CFLAGS -I. -I.. -c ../testprogs/fuzz/fuzz_rserver.c -o fuzz_rserver.o
$CC $CFLAGS -I. -I.. -c ../rpcapd/daemon.c -o daemon.o
$CXX $CXXFLAGS fuzz_rserver.o daemon.o -o $OUT/fuzz_rserver libpcap.a -Wl,-Bstatic -lcrypt -Wl,-Bdynamic $LIB_FUZZING_ENGINE

# export other associated stuff
cd ..
cp testprogs/fuzz/fuzz_*.options $OUT/
# builds corpus
cd $SRC/tcpdump/
zip -r fuzz_pcap_seed_corpus.zip tests/
cp fuzz_pcap_seed_corpus.zip $OUT/
cd $SRC/libpcap/testprogs/BPF
mkdir corpus
ls *.txt | while read i; do tail -1 $i > corpus/$i; done
zip -r fuzz_filter_seed_corpus.zip corpus/
cp fuzz_filter_seed_corpus.zip $OUT/
