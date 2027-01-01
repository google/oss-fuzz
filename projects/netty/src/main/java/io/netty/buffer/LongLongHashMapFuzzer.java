// Copyright 2022 Google LLC
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//      http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.
//
////////////////////////////////////////////////////////////////////////////////

package io.netty.buffer;
import com.code_intelligence.jazzer.api.FuzzedDataProvider;
import io.netty.util.internal.LongLongHashMap;

import java.util.HashMap;
import java.util.HashSet;
import java.util.Map;
import java.util.Set;


public class LongLongHashMapFuzzer {
    
    private FuzzedDataProvider fuzzedDataProvider;

    public LongLongHashMapFuzzer(FuzzedDataProvider fuzzedDataProvider) {
        this.fuzzedDataProvider = fuzzedDataProvider;
    }

    void test() {
        Map<Long, Long> expected = new HashMap<Long, Long>();
        LongLongHashMap actual = new LongLongHashMap(-1);
        while (fuzzedDataProvider.remainingBytes() >= 9 /* sizeof(long) + sizeof(byte) */) {
            long value = fuzzedDataProvider.consumeLong();
            if (expected.containsKey(value)) {
                if (fuzzedDataProvider.consumeBoolean()) {
                    actual.remove(value);
                    expected.remove(value);
                } else {
                    long v = expected.get(value);
                    actual.put(value, -v);
                    expected.put(value, -v);
                }
            } else {
                actual.put(value, value);
                expected.put(value, value);
            }
        }
    }

    public static void fuzzerTestOneInput(FuzzedDataProvider fuzzedDataProvider) {
        LongLongHashMapFuzzer fixture = new LongLongHashMapFuzzer(fuzzedDataProvider);
        fixture.test();
    }
}