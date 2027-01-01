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

import org.jline.reader.Candidate;
import org.jline.reader.ParsedLine;
import org.jline.reader.Parser;
import org.springframework.shell.core.command.Command;
import org.springframework.shell.core.command.CommandOption;
import org.springframework.shell.core.command.CommandRegistry;
import org.springframework.shell.jline.CommandCompleter;
import org.springframework.shell.jline.ExtendedDefaultParser;

import java.util.ArrayList;
import java.util.List;
import java.util.Set;
import java.util.concurrent.TimeUnit;


// Spring Shell 4 no longer generates bash completion scripts (BashCompletions).
// CommandCompleter now computes the completions for the registered commands.
public class BashCompletionsFuzzer {

    public static void fuzzerTestOneInput(FuzzedDataProvider data) {

        String name = data.consumeString(50);
        String longName = data.consumeString(50);
        char shortName = data.consumeChar();
        String line = data.consumeString(1000);

        // Commands must have a name.
        if (name.isBlank()) {
            return;
        }

        CommandOption option = CommandOption.with().longName(longName).shortName(shortName).type(TimeUnit.class).build();
        Command command = Command.builder().name(name).options(option).execute(context -> {});
        CommandCompleter completer = new CommandCompleter(new CommandRegistry(Set.of(command)));

        complete(completer, line);
        complete(completer, name + " " + line);
    }

    private static void complete(CommandCompleter completer, String line) {
        ParsedLine parsed = new ExtendedDefaultParser().parse(line, line.length(), Parser.ParseContext.COMPLETE);
        List<Candidate> candidates = new ArrayList<>();
        completer.complete(null, parsed, candidates);
    }
}
