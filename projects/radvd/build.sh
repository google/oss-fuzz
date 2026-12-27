#!/bin/bash -eux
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

./autogen.sh
./configure
make -j$(nproc)

# Compile harnesses
$CC $CFLAGS -I. -c $SRC/fuzz_config.c -o fuzz_config.o
$CC $CFLAGS -I. -c $SRC/fuzz_process.c -o fuzz_process.o
$CC $CFLAGS -I. -DHAVE_CONFIG_H -c $SRC/fuzz_send_ra.c -o fuzz_send_ra.o

# Objects to link against
# We exclude radvd.o (main), radvdump.o (main), log.o (mocked)
OBJS="util.o interface.o device-common.o device-linux.o privsep-linux.o recv.o socket.o send.o timer.o"
# netlink.o only exists when configure detects netlink
if [ -f netlink.o ]; then OBJS="$OBJS netlink.o"; fi

# fuzz_config
$CXX $CXXFLAGS $LIB_FUZZING_ENGINE fuzz_config.o libradvd-parser.a $OBJS -l:libbsd.a -o $OUT/fuzz_config

# fuzz_process
$CXX $CXXFLAGS $LIB_FUZZING_ENGINE fuzz_process.o process.o $OBJS -l:libbsd.a -o $OUT/fuzz_process

# fuzz_send_ra (includes send.c, so send.o is not linked)
$CXX $CXXFLAGS $LIB_FUZZING_ENGINE fuzz_send_ra.o libradvd-parser.a process.o ${OBJS/send.o/} -l:libbsd.a -o $OUT/fuzz_send_ra

# Dictionaries and seed corpora
cp $SRC/radvd_conf.dict $OUT/fuzz_config.dict
cp $SRC/radvd_conf.dict $OUT/fuzz_send_ra.dict
zip -j $OUT/fuzz_config_seed_corpus.zip radvd.conf.example test/*.conf
mkdir -p /tmp/send_seeds
for f in radvd.conf.example test/*.conf; do
  for c in 00 25 2c 6c ec; do (printf "\\x$c"; cat "$f") > /tmp/send_seeds/$(basename "$f").$c; done
done
zip -j $OUT/fuzz_send_ra_seed_corpus.zip /tmp/send_seeds/*
