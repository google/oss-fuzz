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

import com.code_intelligence.jazzer.api.FuzzedDataProvider;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import ch.qos.logback.classic.LoggerContext;

import ch.qos.logback.classic.LoggerContext;
import ch.qos.logback.classic.joran.JoranConfigurator;
import ch.qos.logback.core.joran.spi.JoranException;

import java.io.InputStream;
import java.io.ByteArrayInputStream;

public class JoranFuzzer {
	private final static Logger logger = LoggerFactory.getLogger(JoranFuzzer.class);
    private static LoggerContext lc;

    public static void fuzzerInitialize() {
        lc = (LoggerContext) LoggerFactory.getILoggerFactory();
        lc.reset();
    }

    public static void fuzzerTestOneInput(FuzzedDataProvider data) {
        String content = data.consumeString(1000);

        // https://bugs.chromium.org/p/oss-fuzz/issues/detail?id=47102
        if (content.contains("class=\"")) {
            return;
        }

        // A JoranConfigurator can only be used for a single configuration.
        JoranConfigurator configurator = new JoranConfigurator();
        configurator.setContext(lc);

        InputStream xmlcontent = new ByteArrayInputStream(content.getBytes());
        try {
            configurator.doConfigure(xmlcontent);
            logger.debug(data.consumeRemainingAsString());
        } catch (JoranException e) { }
	} 
}
