#!/usr/bin/python3
# Copyright 2022 Google LLC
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
import sys
import atheris

import click
from click import exceptions


def TestOneInput(data):
  fdp = atheris.FuzzedDataProvider(data)

  # Create a command whose parser we can fuzz.
  # This can be extended further by creating logic that will create arbitrary
  # options.
  cmd = click.Command(
      "fuzz",
      add_help_option=False,
      params=[
          click.Option(["+z"], is_flag=True),
          click.Option(["-b"], is_flag=False),
          click.Option(["+c"], multiple=fdp.ConsumeBool()),
          click.Option(["-d"], default="abc"),
          click.Option(["+e"], type=int),
          click.Option(["-f"], type=click.Choice(["option1", "option2"])),
          click.Option(["!g"], type=click.Choice(["option1", "option2"])),
          click.Option(["!h"], default="abcd"),
      ],
  )
  ctx = click.Context(cmd)

  args = []
  for idx in range(fdp.ConsumeIntInRange(1, 15)):
    args.append(fdp.ConsumeUnicodeNoSurrogates(64))
  try:
    cmd.parse_args(ctx, args)
  except exceptions.ClickException:
    pass


def main():
  atheris.instrument_all()
  atheris.Setup(sys.argv, TestOneInput, enable_python_coverage=True)
  atheris.Fuzz()


if __name__ == "__main__":
  main()
