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

rm lbclient_example_test.go
rm client_example_test.go
rm requestctx_setbodystreamwriter_example_test.go
rm fs_handler_example_test.go
rm server_example_test.go
rm fs_example_test.go
rm websocket/example_test.go
rm websocket/example_callbacks_test.go
compile_native_go_fuzzer_v2 github.com/valyala/fasthttp FuzzCookieParse fuzzCookieParse
compile_native_go_fuzzer_v2 github.com/valyala/fasthttp FuzzVisitHeaderParams fuzzVisitHeaderParams
compile_native_go_fuzzer_v2 github.com/valyala/fasthttp FuzzResponseReadLimitBody fuzzResponseReadLimitBody
compile_native_go_fuzzer_v2 github.com/valyala/fasthttp FuzzRequestReadLimitBody fuzzRequestReadLimitBody
compile_native_go_fuzzer_v2 github.com/valyala/fasthttp FuzzURIUpdateBytes fuzzURIUpdateBytes
compile_native_go_fuzzer_v2 github.com/valyala/fasthttp FuzzURIParse fuzzURIParse
compile_native_go_fuzzer_v2 github.com/valyala/fasthttp FuzzHeaderScanner fuzzTestHeaderScanner
compile_native_go_fuzzer_v2 github.com/valyala/fasthttp FuzzRequestReadLimitBodyAllocations fuzzRequestReadLimitBodyAllocations
compile_native_go_fuzzer_v2 github.com/valyala/fasthttp FuzzBodyDecompression fuzzBodyDecompression
compile_native_go_fuzzer_v2 github.com/valyala/fasthttp FuzzFSPathContainment fuzzFSPathContainment
compile_native_go_fuzzer_v2 github.com/valyala/fasthttp FuzzFSVHostIsolation fuzzFSVHostIsolation
compile_native_go_fuzzer_v2 github.com/valyala/fasthttp FuzzRequestFraming fuzzRequestFraming
compile_native_go_fuzzer_v2 github.com/valyala/fasthttp FuzzResponseFraming fuzzResponseFraming
compile_native_go_fuzzer_v2 github.com/valyala/fasthttp FuzzBodyStream fuzzBodyStream
compile_native_go_fuzzer_v2 github.com/valyala/fasthttp FuzzMultipartFraming fuzzMultipartFraming
compile_native_go_fuzzer_v2 github.com/valyala/fasthttp FuzzURIPath fuzzURIPath
compile_native_go_fuzzer_v2 github.com/valyala/fasthttp FuzzURIResolveReference fuzzURIResolveReference
compile_native_go_fuzzer_v2 github.com/valyala/fasthttp FuzzArgsParse fuzzArgsParse
compile_native_go_fuzzer_v2 github.com/valyala/fasthttp FuzzRequestCookies fuzzRequestCookies
compile_native_go_fuzzer_v2 github.com/valyala/fasthttp FuzzParseByteRange fuzzParseByteRange
compile_native_go_fuzzer_v2 github.com/valyala/fasthttp FuzzAcceptEncoding fuzzAcceptEncoding
compile_native_go_fuzzer_v2 github.com/valyala/fasthttp FuzzCookieMaxAge fuzzCookieMaxAge
compile_native_go_fuzzer_v2 github.com/valyala/fasthttp FuzzParseHTTPDate fuzzParseHTTPDate
compile_native_go_fuzzer_v2 github.com/valyala/fasthttp FuzzValidateIPv6Literal fuzzValidateIPv6Literal
compile_native_go_fuzzer_v2 github.com/valyala/fasthttp FuzzCanonicalizeHeaderKey fuzzCanonicalizeHeaderKey
compile_native_go_fuzzer_v2 github.com/valyala/fasthttp FuzzScanValueLine fuzzScanValueLine
compile_native_go_fuzzer_v2 github.com/valyala/fasthttp FuzzCaseInsensitiveCompare fuzzCaseInsensitiveCompare
compile_native_go_fuzzer_v2 github.com/valyala/fasthttp FuzzHeaderScannerMatchesReference fuzzHeaderScannerMatchesReference
compile_native_go_fuzzer_v2 github.com/valyala/fasthttp/fasthttpadaptor FuzzParseOriginForm fuzzParseOriginForm
compile_native_go_fuzzer_v2 github.com/valyala/fasthttp/fasthttpadaptor FuzzCanonicalHeaderKey fuzzCanonicalHeaderKey
compile_native_go_fuzzer_v2 github.com/valyala/fasthttp/websocket FuzzFrames fuzzFrames
compile_native_go_fuzzer_v2 github.com/valyala/fasthttp/websocket FuzzUTF8State fuzzUTF8State
