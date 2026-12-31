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

set -eu

UPSTREAM_SCRIPT="./scripts/fuzz/oss-fuzz-build.sh"
PATCHED_SCRIPT="$(mktemp /tmp/rtpproxy_oss_fuzz_build.XXXXXX.sh)"
trap 'rm -f "$PATCHED_SCRIPT"' EXIT

cp "$UPSTREAM_SCRIPT" "$PATCHED_SCRIPT"

# TODO(David): move this patch upstream
if [ -f /usr/local/bin/clang-22 ] && grep -q 'CLANG_VER=18' "$PATCHED_SCRIPT"; then
  echo "Adjusting clang version"
  sed -i 's/CLANG_VER=18/CLANG_VER=22/g' "$PATCHED_SCRIPT"
fi

# TODO: Move Ubuntu 24.04 compatibility patches upstream to sippy/rtpproxy:
#  1. Enable deb-src in Ubuntu 24.04 DEB822 /etc/apt/sources.list.d/ubuntu.sources.
#  2. Pin OpenSSL source version to installed libssl3t64 so libssl-dev_*.deb
#     installs cleanly without overwriting uninstrumented runtime libssl3t64.
#  3. Adapt OpenSSL 3.0 and libsrtp2 2.5 source package patching (Ubuntu 24.04
#     builds libsrtp2 with NSS by default, which has no static libraries, so
#     switch libsrtp2 back to --enable-openssl to link statically with the
#     instrumented OpenSSL build) and build binary-only debs (-b).
#  4. Link libsrtp2 dynamically in introspector mode (system pkg uses NSS).
if [ -f /etc/apt/sources.list.d/ubuntu.sources ]; then
  sed -i 's/^Types:[[:space:]]*deb[[:space:]]*$/Types: deb deb-src/' /etc/apt/sources.list.d/ubuntu.sources
fi

python3 - "$PATCHED_SCRIPT" << 'PYEOF'
import pathlib
import sys

script_path = pathlib.Path(sys.argv[1])
text = script_path.read_text()

old_source_fetch = '  apt-get source ${PKGNAME}'
new_source_fetch = '''  if [ "${PKGNAME}" = "libssl-dev" ]; then
    apt-get install -y libssl3t64
    local SSL_VER
    SSL_VER="$(dpkg-query -W -f='${Version}' libssl3t64)"
    apt-get source "openssl=${SSL_VER}" || apt-get source ${PKGNAME}
  else
    apt-get source ${PKGNAME}
  fi'''
if 'openssl=${SSL_VER}' not in text:
  assert old_source_fetch in text, 'Expected apt-get source line not found'
  text = text.replace(old_source_fetch, new_source_fetch, 1)

old_patch_block = '''  local PNAME="${PKGNAME}.patch"
  local PPATH="${OLD_PWD}/scripts/fuzz/${PNAME}"
  if [ -e "${PPATH}" ]
  then
    cp "${PPATH}" debian/patches
    echo "${PNAME}" >> debian/patches/series
  fi'''
new_patch_block = '''  if [ "${PKGNAME}" = "libssl-dev" ] && [ -e fuzz/client.c ]; then
    if ! grep -q '!defined(time)' fuzz/client.c || ! grep -q '!defined(time)' fuzz/server.c; then
      sed -i 's/#if !defined(_WIN32)$/#if !defined(_WIN32) \\&\\& !defined(time)/' fuzz/client.c fuzz/server.c
    fi
    grep -q '!defined(time)' fuzz/client.c
    grep -q '!defined(time)' fuzz/server.c
  elif [ "${PKGNAME}" = "libsrtp2-dev" ] && [ -e Makefile.in ]; then
    sed -i 's/$(CC) -shared/$(CC) $(CFLAGS) -shared/g' Makefile.in
    sed -i 's/--enable-nss/--enable-openssl/g' debian/rules
    sed -i 's/libnss3-dev/libssl-dev/g' debian/control
    grep -q '$(CC) $(CFLAGS) -shared' Makefile.in
    grep -q -- '--enable-openssl' debian/rules
    grep -q 'libssl-dev' debian/control
  else
    local PNAME="${PKGNAME}.patch"
    local PPATH="${OLD_PWD}/scripts/fuzz/${PNAME}"
    if [ -e "${PPATH}" ]
    then
      cp "${PPATH}" debian/patches
      echo "${PNAME}" >> debian/patches/series
    fi
  fi'''
if '--enable-openssl' not in text:
  assert old_patch_block in text, 'Expected upstream patch block not found'
  text = text.replace(old_patch_block, new_patch_block, 1)

old_buildpkg = 'dpkg-buildpackage -uc -us'
new_buildpkg = 'dpkg-buildpackage -b -uc -us'
if new_buildpkg not in text:
  assert old_buildpkg in text, 'Expected dpkg-buildpackage command not found'
  text = text.replace(old_buildpkg, new_buildpkg, 1)

old_dpkg = '  dpkg -i *.deb'
new_dpkg = '''  if [ "${PKGNAME}" = "libssl-dev" ]; then
    dpkg -i libssl-dev_*.deb
  else
    dpkg -i *.deb
  fi'''
if 'libssl-dev_*.deb' not in text:
  assert old_dpkg in text, 'Expected dpkg -i block not found'
  text = text.replace(old_dpkg, new_dpkg, 1)

old_introspector_link = '''  LIBSRTP="-L/usr/lib/x86_64-linux-gnu \\
   -Wl,-Bstatic `pkg-config --libs --static libsrtp2` -lssl -lcrypto \\
   -Wl,-Bdynamic -lpthread"'''
new_introspector_link = '''  if [ "${SANITIZER}" = "introspector" ]; then
    LIBSRTP="-L/usr/lib/x86_64-linux-gnu `pkg-config --libs libsrtp2` -lssl -lcrypto -lpthread"
  else
    LIBSRTP="-L/usr/lib/x86_64-linux-gnu \\
   -Wl,-Bstatic `pkg-config --libs --static libsrtp2` -lssl -lcrypto \\
   -Wl,-Bdynamic -lpthread"
  fi'''
if 'pkg-config --libs libsrtp2' not in text:
  assert old_introspector_link in text, 'Expected LIBSRTP link block not found'
  text = text.replace(old_introspector_link, new_introspector_link, 1)

old_reinstall = '  apt-get reinstall -y libssl1.1'
new_reinstall = '  true # runtime libssl3t64 was never overwritten'
if old_reinstall in text:
  text = text.replace(old_reinstall, new_reinstall, 1)

script_path.write_text(text)
PYEOF

bash -x "$PATCHED_SCRIPT"
