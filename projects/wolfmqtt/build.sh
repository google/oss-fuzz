#!/bin/bash -eu
# Copyright 2021 Google LLC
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

# Build wolfSSL (dependency of wolfMQTT)
cd $SRC/wolfssl/
autoreconf -ivf
if [[ $CFLAGS = *sanitize=memory* ]]
then
    ./configure --enable-static --disable-crypttests --disable-examples --disable-asm
elif [[ $CFLAGS = *-m32* ]]
then
    ./configure --enable-static --disable-crypttests --disable-examples --disable-fastmath
else
    ./configure --enable-static --disable-crypttests --disable-examples
fi
make -j$(nproc)
export CFLAGS="$CFLAGS -I $(realpath .)"
export LDFLAGS="-L$(realpath src/.libs/)"

# Build wolfMQTT
cd $SRC/wolfmqtt/
./autogen.sh
./configure --enable-static --disable-examples --enable-mqtt5
make -j$(nproc)

$CXX $CXXFLAGS \
    -std=c++17 \
    -I $SRC/fuzzing-headers/include/ \
    -I $SRC/wolfssl/ \
    -I $SRC/wolfmqtt/ \
    $SRC/wolfmqtt-fuzzers/fuzzer.cpp \
    $SRC/wolfmqtt/src/.libs/libwolfmqtt.a \
    $SRC/wolfssl/src/.libs/libwolfssl.a \
    $LIB_FUZZING_ENGINE \
    -o $OUT/wolfmqtt-fuzzer

# Broker fuzzer: the upstream libFuzzer harness tests/fuzz/broker_fuzz.c
BROKER_FUZZ_CFLAGS="-DWOLFMQTT_BROKER -DWOLFMQTT_BROKER_CUSTOM_NET -DWOLFMQTT_BROKER_NO_LOG -DNO_MAIN_DRIVER -DENABLE_MQTT_TLS -DWOLFMQTT_BROKER_GET_TIME_S()=((WOLFMQTT_BROKER_TIME_T)0) -DBROKER_SLEEP_MS(ms)=do{}while(0)"

cp -r $SRC/wolfmqtt $SRC/wolfmqtt-broker
cd $SRC/wolfmqtt-broker/
./configure --enable-static --disable-examples --enable-mqtt5 \
    --enable-broker --enable-broker-persist
make -j$(nproc)
export CFLAGS="$CFLAGS -I $(realpath .)"

for broker_src in tests/fuzz/broker_fuzz.c src/mqtt_broker.c \
                  src/mqtt_broker_persist.c src/mqtt_broker_persist_posix.c
do
    $CC $CFLAGS $BROKER_FUZZ_CFLAGS \
        -DHAVE_CONFIG_H -I $SRC/wolfmqtt-broker \
        -c $SRC/wolfmqtt-broker/$broker_src \
        -o $SRC/wolfmqtt-fuzzers/$(basename $broker_src .c).broker.o
done

$CXX $CXXFLAGS \
    $SRC/wolfmqtt-fuzzers/broker_fuzz.broker.o \
    $SRC/wolfmqtt-fuzzers/mqtt_broker.broker.o \
    $SRC/wolfmqtt-fuzzers/mqtt_broker_persist.broker.o \
    $SRC/wolfmqtt-fuzzers/mqtt_broker_persist_posix.broker.o \
    $SRC/wolfmqtt-broker/src/.libs/libwolfmqtt.a \
    $SRC/wolfssl/src/.libs/libwolfssl.a \
    $LIB_FUZZING_ENGINE \
    -o $OUT/mqtt_broker_fuzzer

# Seed corpus (generated, structurally-valid record streams) and dictionary
python3 $SRC/wolfmqtt/tests/fuzz/gen_corpus.py $SRC/wolfmqtt-fuzzers/broker_corpus
(cd $SRC/wolfmqtt-fuzzers/broker_corpus && zip -q -r $OUT/mqtt_broker_fuzzer_seed_corpus.zip .)
cp $SRC/wolfmqtt/tests/fuzz/mqtt.dict $OUT/mqtt_broker_fuzzer.dict


# MQTT-SN client fuzzer
SN_FUZZ_CFLAGS="-DWOLFMQTT_SN -DENABLE_MQTT_TLS"

cp -r $SRC/wolfmqtt $SRC/wolfmqtt-sn
cd $SRC/wolfmqtt-sn/
./configure --enable-static --disable-examples --enable-mqtt5 --enable-sn
make -j$(nproc)
export CFLAGS="$CFLAGS -I $(realpath .)"

# --enable-sn compiles the SN sources into libwolfmqtt.a (BUILD_SN in
# configure.ac), so only the harness itself needs a separate compile.
$CC $CFLAGS $SN_FUZZ_CFLAGS \
    -DHAVE_CONFIG_H -I $SRC/wolfmqtt-sn \
    -c $SRC/wolfmqtt-sn/tests/fuzz/sn_client_fuzz.c \
    -o $SRC/wolfmqtt-fuzzers/sn_client_fuzz.o

$CXX $CXXFLAGS \
    $SRC/wolfmqtt-fuzzers/sn_client_fuzz.o \
    $SRC/wolfmqtt-sn/src/.libs/libwolfmqtt.a \
    $SRC/wolfssl/src/.libs/libwolfssl.a \
    $LIB_FUZZING_ENGINE \
    -o $OUT/mqtt_sn_client_fuzzer

# Seed corpus (generated, full SN handshake sequences) and dictionary
python3 $SRC/wolfmqtt/tests/fuzz/gen_sn_corpus.py $SRC/wolfmqtt-fuzzers/sn_corpus
(cd $SRC/wolfmqtt-fuzzers/sn_corpus && zip -q -r $OUT/mqtt_sn_client_fuzzer_seed_corpus.zip .)
cp $SRC/wolfmqtt/tests/fuzz/sn.dict $OUT/mqtt_sn_client_fuzzer.dict

# Packet codec fuzzer
PK_FUZZ_CFLAGS="-DWOLFMQTT_V5 -DENABLE_MQTT_TLS"

$CC $CFLAGS $PK_FUZZ_CFLAGS \
    -DHAVE_CONFIG_H -I $SRC/wolfmqtt \
    -c $SRC/wolfmqtt/tests/fuzz/packet_codec_fuzz.c \
    -o $SRC/wolfmqtt-fuzzers/packet_codec_fuzz.o

$CXX $CXXFLAGS \
    $SRC/wolfmqtt-fuzzers/packet_codec_fuzz.o \
    $SRC/wolfmqtt/src/.libs/libwolfmqtt.a \
    $SRC/wolfssl/src/.libs/libwolfssl.a \
    $LIB_FUZZING_ENGINE \
    -o $OUT/mqtt_packet_codec_fuzzer

# Seed corpus and dictionary
python3 $SRC/wolfmqtt/tests/fuzz/gen_packet_corpus.py $SRC/wolfmqtt-fuzzers/packet_corpus
(cd $SRC/wolfmqtt-fuzzers/packet_corpus && zip -q -r $OUT/mqtt_packet_codec_fuzzer_seed_corpus.zip .)
cp $SRC/wolfmqtt/tests/fuzz/packet.dict $OUT/mqtt_packet_codec_fuzzer.dict

