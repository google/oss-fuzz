#!/bin/bash -eu
#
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

./autogen.sh
make install-libLTLIBRARIES

find /usr/local/lib -maxdepth 1 -name "libffms2.so*" -exec cp -Pf "{}" "$OUT" \;
DYNLIBS_TO_COPY="libavformat.so* libavcodec.so* libavutil.so* libswscale.so* libswresample.so*"

for dynlibname in $DYNLIBS_TO_COPY; do
  find /usr/lib -maxdepth 1 -name "${dynlibname}" -exec cp -Pf "{}" "$OUT" \;
done

for lib in "$OUT"/*.so*; do
  if [ -f "$lib" ] && [ ! -L "$lib" ]; then
    patchelf --set-rpath '$ORIGIN/' "$lib"
  fi
done

for f in $SRC/*_fuzzer.cc; do
  fuzzer=$(basename "$f" _fuzzer.cc)
  $CXX $CXXFLAGS -std=c++11 -I$SRC/ffms2/include \
    $SRC/${fuzzer}_fuzzer.cc -o $OUT/${fuzzer}_fuzzer \
    $LIB_FUZZING_ENGINE -lpthread $OUT/libffms2.so \
    $OUT/libavformat.so $OUT/libavcodec.so $OUT/libavutil.so \
    $OUT/libswscale.so $OUT/libswresample.so

  patchelf --set-rpath '$ORIGIN/' $OUT/${fuzzer}_fuzzer
done
