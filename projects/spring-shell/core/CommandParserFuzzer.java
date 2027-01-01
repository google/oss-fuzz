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
import com.code_intelligence.jazzer.api.FuzzerSecurityIssueMedium;

import org.springframework.shell.core.command.Command;
import org.springframework.shell.core.command.CommandOption;
import org.springframework.shell.core.command.CommandParser;
import org.springframework.shell.core.command.CommandRegistry;
import org.springframework.shell.core.command.DefaultCommandParser;
import org.springframework.shell.core.command.ParsedInput;

import java.util.Set;
public class CommandParserFuzzer {

    public static void fuzzerTestOneInput(FuzzedDataProvider data) {

        String longName1 = data.consumeString(200);
        String longName2 = data.consumeString(5);
        char shortName1 = data.consumeChar();
        String argument = data.consumeString(100);
        String description = data.consumeRemainingAsString();

        CommandOption option1 = CommandOption.with().longName(longName1).shortName(shortName1).description(description).build();
        CommandOption option2 = CommandOption.with().longName(longName2).description(description).build();
        Command command = Command.builder().name("command").options(option1, option2).execute(context -> {});
        CommandParser parser = new DefaultCommandParser(new CommandRegistry(Set.of(command)));

        // The parser splits the input line itself, so quote the argument to keep it one word.
        String quoted = "\"" + argument.replace("\\", "\\\\").replace("\"", "\\\"") + "\"";
        // Names with these characters are not a single word or not a plain option name.
        boolean plainName = !longName1.isEmpty()
                && longName1.chars().noneMatch(c -> Character.isWhitespace(c) || "=\"'\\".indexOf(c) >= 0);

        ParsedInput results;
        try {
            results = parser.parse("command --" + longName1 + " " + quoted);
        } catch (IllegalArgumentException e) {
            if (plainName) {
                throw new FuzzerSecurityIssueMedium("Something went wrong while parsing");
            }
            return;
        }

        if (plainName && results.options().stream()
                .noneMatch(o -> longName1.equals(o.longName()) && argument.equals(o.value()))) {
            throw new FuzzerSecurityIssueMedium("Parsed option does not match the input");
        }
    }
}
