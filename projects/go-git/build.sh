#!/bin/bash -eu
# Copyright 2025 Google LLC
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

# This builds every Go native fuzz test of the go-git repositories:
# - Fuzz tests are discovered in every Go module of a repository, so new ones
#   are picked up without changes here.
# - Each one is built with compile_native_go_fuzzer_v2, which compiles the
#   fuzz test together with the other test files of its package, so fuzz
#   tests can use test helpers and the coverage build compiles unmodified
#   test packages.
# - Either a single repository is built (CIFuzz) or all of them (OSS-Fuzz).

GOPATH="${GOPATH:-/root/go}"
ORG_ROOT="${ORG_ROOT:-${GOPATH}/src/github.com/go-git}"
ORG_MODULE_PREFIX="github.com/go-git/"
PREBUILD_SCRIPT_PATH="${PREBUILD_SCRIPT_PATH:-tests/fuzz/oss_fuzz_prebuild.sh}"
POSTBUILD_SCRIPT_PATH="${POSTBUILD_SCRIPT_PATH:-tests/fuzz/oss_fuzz_postbuild.sh}"

# The tags go-118-fuzz-build and compile_native_go_fuzzer_v2 build with, so
# that go list selects the same files they compile.
FUZZ_BUILD_TAGS="gofuzz,gofuzz_libfuzzer,libfuzzer"

# HIDDEN_SUFFIX marks test files moved aside while a fuzzer is built.
HIDDEN_SUFFIX=".ossfuzz-hidden"

# source_prebuild_script sources the prebuild script, which executes project-specific
# code and exposes environment variables that are needed during the generic build process.
#
# Examples of usage may be organising directory structure for embedding
# files, downloading artifacts or setting environment variables.
function source_prebuild_script(){
	if [ -f "${PREBUILD_SCRIPT_PATH}" ]; then
		# shellcheck source=/dev/null
		. "${PREBUILD_SCRIPT_PATH}"
	fi
}

# source_postbuild_script sources the postbuild script, which executes project-specific
# code and unset environment variables that may break follow-up processes.
function source_postbuild_script(){
	if [ -f "${POSTBUILD_SCRIPT_PATH}" ]; then
		# shellcheck source=/dev/null
		. "${POSTBUILD_SCRIPT_PATH}"
	fi
}

# fuzzer_name prints the name of the fuzzer built from a fuzz test.
#
# Fuzzers of the go-git repository keep the name of their fuzz test, which
# their ClusterFuzz corpora are stored under. Fuzzers of the other
# repositories are prefixed with the repository and the package path, so
# that fuzz tests with the same name in different packages do not collide.
# For example, FuzzReader in github.com/go-git/x/plugin/zlib becomes
# x_plugin_zlib_FuzzReader.
#
# Args:
# 	import_path
# 	target
function fuzzer_name(){
	local import_path="$1"
	local target="$2"

	local repo_path="${import_path#"${ORG_MODULE_PREFIX}"}"
	local repo="${repo_path%%/*}"
	if [ "${repo}" = "go-git" ]; then
		echo "${target}"
		return
	fi

	local pkg="${repo_path#"${repo}"}"
	pkg="${pkg#/}"
	# Drop the major version suffix of a module path, such as /v6.
	pkg="$(echo "${pkg}" | sed -E 's;^v[0-9]+(/|$);;')"

	local name="${repo}"
	if [ -n "${pkg}" ]; then
		name="${name}_${pkg}"
	fi

	echo "${name//[^A-Za-z0-9_]/_}_${target}"
}

# hide_uncompiled_test_files moves aside the test files of a package
# directory that go test would not compile into the package itself: those of
# an external _test package, and those excluded by build constraints.
# compile_native_go_fuzzer_v2 renames every test file of the directory into
# the package, so either kind would break the build. An external test
# package declares a second package, and renaming drops the constraints that
# file names such as foo_windows_test.go carry.
#
# Args:
# 	dir
# 	test_files: the test files go list compiles into the package.
function hide_uncompiled_test_files(){
	local dir="$1"
	local test_files="$2"

	local file
	for file in "${dir}"/*_test.go; do
		if ! echo "${test_files}" | grep -qxF "$(basename "${file}")"; then
			mv "${file}" "${file}${HIDDEN_SUFFIX}"
		fi
	done
}

# restore_test_files undoes hide_uncompiled_test_files.
#
# Args:
# 	dir
function restore_test_files(){
	local dir="$1"

	local file
	for file in "${dir}"/*_test.go"${HIDDEN_SUFFIX}"; do
		if [ -e "${file}" ]; then
			mv "${file}" "${file%"${HIDDEN_SUFFIX}"}"
		fi
	done
}

# add_seed_corpus zips the go test corpus entries of a directory into the seed
# corpus of a fuzzer.
#
# addStdLibCorpusToFuzzer writes the zip under TMPDIR and renames it into OUT.
# A rename fails across filesystems, so TMPDIR points into OUT while it runs.
#
# Args:
# 	corpus_dir
# 	name: the fuzzer name.
function add_seed_corpus(){
	local corpus_dir="$1"
	local name="$2"

	local tmp_dir
	tmp_dir="$(mktemp -d "${OUT}/.seed-corpus.XXXXXX")"
	TMPDIR="${tmp_dir}" addStdLibCorpusToFuzzer -dir "${corpus_dir}" -fuzzer_name "${name}"
	rm -rf "${tmp_dir}"
}

# build_package_fuzzers builds the fuzz tests of one package.
#
# Args:
# 	dir: the package directory.
# 	import_path
# 	test_files: the test files go list compiles into the package, one per line.
# 	xtest_files: the test files of its external _test package, one per line.
function build_package_fuzzers(){
	local dir="$1"
	local import_path="$2"
	local test_files="$3"
	local xtest_files="$4"

	local file
	for file in ${xtest_files}; do
		if grep -qE '^func Fuzz\w*\(\w+ \*testing\.F\)' "${dir}/${file}"; then
			echo "WARNING: skipping the fuzz tests in ${import_path}/${file}." \
				"They are in the external test package $(grep -m1 '^package ' "${dir}/${file}"), which go-118-fuzz-build cannot build." \
				"Move them into the package under test."
		fi
	done

	local targets=""
	for file in ${test_files}; do
		targets+="$(grep -oP '^func \K(Fuzz\w*)(?=\(\w+ \*testing\.F\))' "${dir}/${file}" || true) "
	done

	local target
	for target in ${targets}; do
		local name
		name="$(fuzzer_name "${import_path}" "${target}")"
		if [ -e "${OUT}/${name}" ]; then
			echo "ERROR: ${import_path}.${target} would overwrite the fuzzer ${name}."
			exit 1
		fi

		echo "Building ${import_path}.${target} into ${name}"
		hide_uncompiled_test_files "${dir}" "${test_files}"
		compile_native_go_fuzzer_v2 "${import_path}" "${target}" "${name}"
		restore_test_files "${dir}"

		# Seed corpus entries checked in under testdata/fuzz, as go test
		# -fuzz writes them, become the seed corpus of the fuzzer.
		if [ -d "${dir}/testdata/fuzz/${target}" ]; then
			add_seed_corpus "${dir}/testdata/fuzz/${target}" "${name}"
		fi
	done
}

# go_native_build_all_fuzzers builds all Go Native fuzz tests defined in modules within
# the given project dir.
#
# Args:
# 	project_dir
function go_native_build_all_fuzzers(){
	local project_path="$1"

	cd "${project_path}"

	source_prebuild_script

	local modules
	modules=$(find "${project_path}" -name go.mod -not -path '*/testdata/*' -not -path '*/vendor/*' -exec dirname {} \; | sort)

	local module
	for module in ${modules}; do
		cd "${module}"

		# go list lists the packages of this module only, not those of
		# nested modules, which are visited on their own.
		local packages
		packages=$(go list -tags "${FUZZ_BUILD_TAGS}" \
			-f '{{.Dir}}|{{.ImportPath}}|{{join .TestGoFiles ","}}|{{join .XTestGoFiles ","}}' ./...)

		local line
		for line in ${packages}; do
			local dir import_path test_files xtest_files
			IFS='|' read -r dir import_path test_files xtest_files <<< "${line}"

			if ! grep -qE '^func Fuzz\w*\(\w+ \*testing\.F\)' -- "${dir}"/*_test.go 2>/dev/null; then
				continue
			fi

			build_package_fuzzers "${dir}" "${import_path}" "${test_files//,/$'\n'}" "${xtest_files//,/$'\n'}"
		done
	done

	cd "${project_path}"

	source_postbuild_script
}

function loop_through_org_repositories(){
	local repos=""
	repos="$(find "${ORG_ROOT}" -mindepth 1 -maxdepth 1 -type d | sort)"
	for repo in ${repos}; do
		go_native_build_all_fuzzers "${repo}"
	done
}

function main(){
	# CIFuzz builds the repository under test, which is checked out at SRC.
	if grep -qs "^module ${ORG_MODULE_PREFIX}" "${SRC}/go.mod"; then
		echo "Building Go Native fuzzers for ${SRC}"
		go_native_build_all_fuzzers "${SRC}"
		exit $?
	fi

	echo "Going through all repositories in ${ORG_ROOT}"
	loop_through_org_repositories
}

main
