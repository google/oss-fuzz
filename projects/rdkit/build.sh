#!/bin/bash -eu
# Copyright 2020 Google Inc.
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

# Build zlib
git clone --depth 1 -b master https://github.com/madler/zlib.git $SRC/zlib
cd $SRC/zlib
OLD_CFLAGS="$CFLAGS"
export LDFLAGS="-fPIC $CFLAGS"
export CFLAGS="-fPIC $CFLAGS"
# Only build static libraries, so we don't accidentally link to zlib dynamically.
./configure --static
make -j$(nproc) clean
make -j$(nproc) all install
unset LDFLAGS
export CFLAGS="$OLD_CFLAGS"

# We're building `rdkit` using clang, but the boost package is built using gcc.
# For whatever reason, linking would fail.
# (Mismatch between libstdc++ and libc++ maybe?)
# It works if we build `rdkit` using gcc or build boost using clang instead.
# We've opted for building boost using clang.
cd $SRC && \
wget --quiet https://archives.boost.io/release/1.84.0/source/boost_1_84_0.tar.bz2 && \
tar xjf boost_1_84_0.tar.bz2 && \
cd $SRC/boost_1_84_0 && \
./bootstrap.sh --with-toolset=clang --with-libraries=serialization,system,iostreams,regex,program_options && \
# b2's clang toolset adds --target=x86_64-pc-linux (missing -gnu suffix),
# which breaks libc++ header search. Use a wrapper to fix the target triple.
cat > /tmp/clang_wrapper.sh << 'WRAPPER'
#!/bin/bash
args=()
for arg in "$@"; do
    if [[ "$arg" == "--target="* ]]; then
        args+=("--target=x86_64-unknown-linux-gnu")
    else
        args+=("$arg")
    fi
done
exec /usr/local/bin/clang++ "${args[@]}"
WRAPPER
chmod +x /tmp/clang_wrapper.sh && \
echo "using clang : : /tmp/clang_wrapper.sh ;" > ~/user-config.jam && \
./b2 -q -j$(nproc) toolset=clang linkflags="-fPIC $CXXFLAGS $CXXFLAGS_EXTRA" cxxflags="-fPIC $CXXFLAGS $CXXFLAGS_EXTRA" link=static install

cd $SRC/rdkit

mkdir -p build && cd build
# RDK_BUILD_CHEMDRAW_SUPPORT is ON by default and its CMakeLists links
# EXPAT::EXPAT, but only does a non-REQUIRED find_package(EXPAT); with no expat
# in the image the target is missing and CMake generation fails. None of the
# fuzz targets in Code/Fuzz touch ChemDraw, so turn the component off rather
# than pulling in an uninstrumented system expat.
cmake -DRDK_BUILD_PYTHON_WRAPPERS=OFF -DRDK_BUILD_FREETYPE_SUPPORT=OFF -DRDK_BUILD_CHEMDRAW_SUPPORT=OFF -DLIB_FUZZING_ENGINE=${LIB_FUZZING_ENGINE} -DRDK_BUILD_FUZZ_TARGETS=ON -DRDK_INSTALL_STATIC_LIBS=ON -DBoost_USE_STATIC_LIBS=ON ..
# Use -k to keep going past shared library link failures (coverage sanitizer
# causes __llvm_prf section errors in .so files). Fuzzers only need static libs.
make -j$(nproc) -k || true
make install -k || true

# Leave build directory
cd ..

# Copy the fuzzer executables, zip-ed corpora, options and dictionary files to $OUT
find . -type f -name '*_fuzzer' -exec cp -v '{}' $OUT ';'
find . -type f -name '*_fuzzer.dict' -exec cp -v '{}' $OUT ';'
#find . -type f -name '*_fuzzer.options' -exec cp -v '{}' $OUT ';'

# Seed corpora for the agent-added fuzz targets, kept generic so new targets
# need no build.sh edits:
# 1. Any fuzzer shipping committed seeds in Code/Fuzz/<name>_fuzzer_seeds/ is
#    packaged to the OSS-Fuzz convention <name>_fuzzer_seed_corpus.zip.
for seeds_dir in "$SRC"/rdkit/Code/Fuzz/*_fuzzer_seeds; do
    [ -d "$seeds_dir" ] || continue
    fuzzer="$(basename "$seeds_dir")"
    fuzzer="${fuzzer%_seeds}"
    zip -jq "$OUT/${fuzzer}_seed_corpus.zip" "$seeds_dir"/* 2>/dev/null || true
done

# 2. Curated upstream fixture files appended to a fuzzer's corpus, table
#    driven: "<fuzzer>|<data dir>|<comma-separated extensions>". Only regular
#    files at the top level of the data dir, capped at 64k each.
while IFS='|' read -r seed_fuzzer seed_data_dir seed_exts; do
    [ -n "$seed_fuzzer" ] || continue
    find_args=()
    seed_first=1
    IFS=',' read -ra seed_ext_list <<< "$seed_exts"
    for seed_ext in "${seed_ext_list[@]}"; do
        if [ "$seed_first" -eq 1 ]; then
            find_args+=( -name "*.${seed_ext}" )
            seed_first=0
        else
            find_args+=( -o -name "*.${seed_ext}" )
        fi
    done
    zip -jq "$OUT/${seed_fuzzer}_seed_corpus.zip" \
        $(find "$seed_data_dir" -maxdepth 1 -type f -size -64k \
           "${find_args[@]}") 2>/dev/null || true
done <<AGENT_SEED_DATA
file_parsers_matrix_fuzzer|$SRC/rdkit/Code/GraphMol/FileParsers/test_data|mol2,pdb,mae,png,xyz,tpl,tdt,cdxml,smi
reactions_fuzzer|$SRC/rdkit/Code/GraphMol/ChemReactions/testData|rxn
AGENT_SEED_DATA

corpora=$(find . -type d -name "*_fuzzer")
for corpus in $corpora; do
	corpus_basename=$(basename $corpus)
	zip -j $OUT/${corpus_basename}_seed_corpus.zip ${corpus}/*
done
