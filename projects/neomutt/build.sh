#!/bin/bash -eu
# Copyright 2019 Google Inc.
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

./configure --fuzzing --disable-doc --disable-nls
make fuzz -j$(nproc)

cp fuzz/address-fuzz $OUT/
cp fuzz/body-fuzz    $OUT/
cp fuzz/cli-fuzz     $OUT/
cp fuzz/date-fuzz    $OUT/
cp fuzz/mbox-fuzz    $OUT/
cp fuzz/pattern-fuzz $OUT/
cp fuzz/rfc2047-fuzz $OUT/
cp fuzz/imap-parser-fuzz $OUT/
cp fuzz/imap-parser.dict $OUT/
(cd fuzz/imap-parser-seeds && zip -q -r $OUT/imap-parser-fuzz_seed_corpus.zip .)
cp fuzz/url-parser-fuzz $OUT/
cp fuzz/url-parser.dict $OUT/
(cd fuzz/url-parser-seeds && zip -q -r $OUT/url-parser-fuzz_seed_corpus.zip .)
cp fuzz/nntp-newsrc-fuzz $OUT/
cp fuzz/nntp-newsrc.dict $OUT/
(cd fuzz/nntp-newsrc-seeds && zip -q -r $OUT/nntp-newsrc-fuzz_seed_corpus.zip .)
cp fuzz/maildir-mh-fuzz $OUT/
cp fuzz/maildir-mh.dict $OUT/
(cd fuzz/maildir-mh-seeds && zip -q -r $OUT/maildir-mh-fuzz_seed_corpus.zip .)
cp fuzz/date-dict.txt $OUT/date-fuzz.dict

cd $SRC/corpus-address
cp address-fuzz.options $OUT/
cp address-fuzz.dict $OUT/
cp body-fuzz.options $OUT/
cp body-fuzz.dict $OUT/

cd corpus
zip -q -r $OUT/address-fuzz_seed_corpus.zip .
zip -q -r $OUT/body-fuzz_seed_corpus.zip .

