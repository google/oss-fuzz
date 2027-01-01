// Copyright 2023 Google LLC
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

package jakarta.servlet.jsp;

import org.glassfish.wasp.taglibs.standard.lang.jstl.Evaluator;

import com.code_intelligence.jazzer.api.FuzzedDataProvider;


public class ParserFuzzer {

    private FuzzedDataProvider fuzzedDataProvider;

    public ParserFuzzer(FuzzedDataProvider fuzzedDataProvider) throws Exception {
        this.fuzzedDataProvider = fuzzedDataProvider;
    }

    void test() {
        try {
            String result = Evaluator.parseAndRender(fuzzedDataProvider.consumeRemainingAsString());
        } catch (JspException ex) {
            /* documented, ignore */
        } catch (IllegalArgumentException ex) {
            /* general purpose, ignore */
        }
    }

    public static void fuzzerTestOneInput(FuzzedDataProvider fuzzedDataProvider)  throws Exception {

        ParserFuzzer fixture = new ParserFuzzer(fuzzedDataProvider);
        fixture.test();
    }
}