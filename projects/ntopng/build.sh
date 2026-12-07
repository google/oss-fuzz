#!/bin/bash -eu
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

# Disable code instrumentation
CFLAGS_SAVE="$CFLAGS"
CXXFLAGS_SAVE="$CXXFLAGS"
unset CFLAGS
unset CXXFLAGS
export AFL_NOOPT=1
# This is needed because oss-fuzz always uses it
export CFLAGS="-Wno-error=unused-command-line-argument"
export CXXFLAGS="-stdlib=libc++ -Wno-error=unused-command-line-argument"

### Dependencies that need static linking ###

# libpcap
cd $SRC/libpcap-1.9.1
./configure --disable-shared --disable-dbus --without-libnl --disable-rdma --disable-usb
make -j$(nproc)
make install

# zeromq
cd $SRC/zeromq-4.3.5
./autogen.sh
(
export CXXFLAGS="-Wno-error=missing-braces -Wno-error=unused-command-line-argument -stdlib=libc++"
./configure --without-docs --without-libsodium --enable-static --disable-shared --disable-perf
make -j$(nproc)
make install
)

# json-c
cd $SRC/json-c-json-c-0.17-20230812
mkdir build
cd build
cmake -DBUILD_SHARED_LIBS=OFF -DBUILD_TESTING=OFF ..
make -j$(nproc)
make install

# libmaxminddb
cd $SRC/libmaxminddb-1.7.1
./configure --disable-shared --enable-static --disable-binaries --disable-tests
make -j$(nproc)
make install

# net-snmp
cd $SRC/net-snmp-5.9.5.2
./configure \
  --enable-static \
  --disable-shared \
  --disable-agent \
  --disable-applications \
  --disable-manuals \
  --disable-scripts \
  --disable-mibs \
  --disable-embedded-perl \
  --without-perl-modules \
  --with-default-snmp-version="3" \
  --with-sys-contact="@@no.where" \
  --with-sys-location="Unknown" \
  --with-logfile="none" \
  --with-persistent-directory="/var/net-snmp"
make -j$(nproc)
make install


### ntopng dependecies ###

# Build nDPI
cd $NDPI_HOME
./autogen.sh
./configure --with-only-libndpi --disable-shared
make -j$(nproc)

# Build LUA
make -C $NTOPNG_HOME/third-party/lua-5.4.6 generic -j$(nproc)

# Build librrdtool
cd $SRC/rrdtool-1.x-1.10.3
./bootstrap
./configure --disable-libdbi --disable-libwrap --disable-rrdcgi --disable-libtool-lock \
    --disable-nls --disable-rpath --disable-perl --disable-ruby --disable-lua \
    --disable-tcl --disable-python --disable-dependency-tracking --disable-rrd_graph \
    --disable-rrdcached --enable-docs=no --disable-librados \
    --disable-shared --enable-static --prefix=/usr/
cd src
make -j$(nproc)
make install


# Re-enable code instrumentation
export CFLAGS="${CFLAGS_SAVE}"
export CXXFLAGS="${CXXFLAGS_SAVE}"
unset AFL_NOOPT

### Build ntopng ###

cd $NTOPNG_HOME

./autogen.sh

export LDFLAGS="-Wl,-Bstatic -lglib-2.0 -lpcre2-8 -Wl,-Bdynamic"
export LIBS="$(net-snmp-config --libs | sed 's/-L[^ ]*//g; s/-lnetsnmp//')" # For auto-detection of net-snmp *static* library
./configure --enable-fuzztargets --without-hiredis --with-zmq-static \
    --with-json-c-static --with-maxminddb-static

make -j$(nproc) fuzz_all

# Copy fuzzers
find fuzz/ -regex 'fuzz/fuzz_[a-z_]*\(\.\(zip\|dict\|options\)\)?' -exec cp {} $OUT/ \;

# Create the directory structure needed for fuzzing
mkdir -p $OUT/install $OUT/data-dir $OUT/docs $OUT/scripts/callbacks $OUT/lib
for lib in libglib-2.0.so.0 libpcre2-8.so.0; do
  for dir in /lib/x86_64-linux-gnu /usr/lib/x86_64-linux-gnu; do
    if [ -e "$dir/$lib" ]; then
      cp -L "$dir/$lib" "$OUT/lib/"
      break
    fi
  done
done
if [ -f "$OUT/lib/libglib-2.0.so.0" ]; then
  patchelf --force-rpath --set-rpath '$ORIGIN' "$OUT/lib/libglib-2.0.so.0"
fi
for fuzzer_bin in $OUT/fuzz_*; do
  if [ -f "$fuzzer_bin" ] && [ -x "$fuzzer_bin" ]; then
    patchelf --force-rpath --set-rpath '$ORIGIN/lib' "$fuzzer_bin"
  fi
done
