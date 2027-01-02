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

export USERCC=$CC
export HOST_CC=$CC
export NOLTO=1

sed 's/gcc-ar/llvm-ar/g' -i sys/static.sh
sys/static.sh || true
cp -r r2-static $OUT/

cp -r ../radare2-fuzz/targets .
export RADARE2_STATIC_BUILD=$OUT/r2-static

export CXXFLAGS="${CXXFLAGS} -I ${RADARE2_STATIC_BUILD}/usr/include/libr/sdb"

cd targets 
make

for target in $(ls *.cc); do
	fuzzer=$(echo $target | cut -d'.' -f1)
	cp $fuzzer $OUT
	cp $SRC/default.options $OUT/$fuzzer.options
done

for seed in $(ls corpora); do
	zip -j corpora/$seed.zip corpora/$seed/*
	cp corpora/$seed.zip $OUT
done
cd ..

# In-tree fuzz targets (test/fuzz). These are the targets radare2 maintains and
# builds itself with `meson -Denable_libfuzzer=true`; they are not part of
# radare2-fuzz/targets, so without this loop they never run here.
# Only targets that were built and executed locally against the static build are
# listed. fuzz_anal, fuzz_bin2, fuzz_cmd, fuzz_fs, fuzz_ia, fuzz_pdb_parse,
# fuzz_run_parseline and fuzz_types_parser need r_core/r_anal and are left out
# on purpose until someone can verify them.
IN_TREE_TARGETS="
	fuzz_bin
	fuzz_bin_demangle
	fuzz_dwarf
	fuzz_asn1_parse
	fuzz_axml_decode
	fuzz_bplist_parse
	fuzz_json_parse
	fuzz_pkcs7_parse
	fuzz_protobuf_decode
	fuzz_punycode_decode
	fuzz_x509_parse
"

for t in $IN_TREE_TARGETS; do
	$CC $CFLAGS \
		-I${RADARE2_STATIC_BUILD}/usr/include/libr \
		-I${RADARE2_STATIC_BUILD}/usr/include/libr/sdb \
		-Itest/fuzz \
		-c test/fuzz/$t.c -o $WORK/$t.o
	$CXX $CXXFLAGS $WORK/$t.o -o $OUT/$t \
		$LIB_FUZZING_ENGINE \
		${RADARE2_STATIC_BUILD}/usr/lib/libr.a \
		-lpthread -ldl -lm -lutil
	cp $SRC/default.options $OUT/$t.options
done
