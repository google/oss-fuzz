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

PRISM=$SRC/herb/vendor/prism

ruby "$PRISM/templates/template.rb"
ruby -e 'require_relative "lib/herb/bootstrap"; Herb::Bootstrap.generate_templates'

if [ "$SANITIZER" = "address" ]; then
  CFLAGS="$CFLAGS -fsanitize-ignorelist=$SRC/herb/fuzz/asan.ignore"
fi

mkdir -p "$WORK/objects"

for source in $(find src -name '*.c' ! -path src/main.c) $(find "$PRISM/src" -name '*.c'); do
  object="$WORK/objects/$(echo "$source" | tr '/' '_').o"
  $CC $CFLAGS -std=gnu99 -I"$PRISM/include" -c "$source" -o "$object"
done

rm -f "$WORK/libherb.a"
ar rcs "$WORK/libherb.a" "$WORK"/objects/*.o

$CC $CFLAGS -std=gnu99 -c fuzz/fuzz.c -o "$WORK/fuzz.o"

for target in lex parse parse_options extract diff; do
  fuzzer="herb_${target}_fuzzer"

  $CC $CFLAGS -std=gnu99 -I"$PRISM/include" -c "fuzz/$target.c" -o "$WORK/$target.o"
  $CXX $CXXFLAGS "$WORK/$target.o" "$WORK/fuzz.o" -o "$OUT/$fuzzer" $LIB_FUZZING_ENGINE "$WORK/libherb.a" -lm

  cp fuzz/dict "$OUT/$fuzzer.dict"
  zip -jq "$OUT/${fuzzer}_seed_corpus.zip" examples/*.erb
done
