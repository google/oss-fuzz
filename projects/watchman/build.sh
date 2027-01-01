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

cd "$SRC/watchman"

# $SRC/shims comes first so watchman/Logging.h resolves to the shim; see
# $SRC/shims/README.md for why the shims exist.
COMMON_CXXFLAGS=(
  -std=c++20
  -DNDEBUG
  -DFMT_HEADER_ONLY
  -I"$SRC/shims"
  -I"$SRC/watchman"
)

JANSSON_SOURCES=(
  watchman/string.cpp
  watchman/thirdparty/jansson/dump.cpp
  watchman/thirdparty/jansson/error.cpp
  watchman/thirdparty/jansson/load.cpp
  watchman/thirdparty/jansson/strconv.cpp
  watchman/thirdparty/jansson/utf.cpp
  watchman/thirdparty/jansson/value.cpp
)

"$CXX" $CXXFLAGS "${COMMON_CXXFLAGS[@]}" \
  watchman/fuzz/BserDecode.cpp \
  watchman/bser.cpp \
  "${JANSSON_SOURCES[@]}" \
  -o "$OUT/bser_decode" \
  $LIB_FUZZING_ENGINE

"$CXX" $CXXFLAGS "${COMMON_CXXFLAGS[@]}" \
  watchman/fuzz/JsonDecode.cpp \
  "${JANSSON_SOURCES[@]}" \
  -o "$OUT/json_decode" \
  $LIB_FUZZING_ENGINE

# pybser_decode embeds CPython, so it needs the interpreter's include and link
# flags and a copy of libpython next to the binary.
PYTHON_CFLAGS=$(python3-config --includes)
if python3-config --embed --ldflags >/dev/null 2>&1; then
  PYTHON_LDFLAGS=$(python3-config --embed --ldflags)
else
  PYTHON_LDFLAGS=$(python3-config --ldflags)
fi

"$CC" $CFLAGS $PYTHON_CFLAGS \
  -c watchman/python/pywatchman/bser.c \
  -o "$WORK/pybser.o"

"$CXX" $CXXFLAGS "${COMMON_CXXFLAGS[@]}" $PYTHON_CFLAGS \
  watchman/fuzz/PyBserDecode.cpp \
  "$WORK/pybser.o" \
  -o "$OUT/pybser_decode" \
  $LIB_FUZZING_ENGINE $PYTHON_LDFLAGS

# Py_InitializeEx leaves interpreter state allocated for the process lifetime,
# which LeakSanitizer reports on every run.
cat > "$OUT/pybser_decode.options" <<'EOF'
[asan]
detect_leaks=0

[libfuzzer]
detect_leaks=0
EOF

PYTHON_LIBDIR=$(python3 -c 'import sysconfig; print(sysconfig.get_config_var("LIBDIR"))')
PYTHON_LDLIB=$(python3 -c 'import sysconfig; print(sysconfig.get_config_var("LDLIBRARY"))')
cp "$PYTHON_LIBDIR/$PYTHON_LDLIB" "$OUT/"

patchelf --set-rpath '$ORIGIN' "$OUT/pybser_decode"
