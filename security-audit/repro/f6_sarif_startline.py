# Copyright 2026 Google LLC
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
"""F6 probe: SARIF region.startLine derived from symbolized frame line."""
import os as _os

ROOT = _os.path.abspath(_os.path.join(_os.path.dirname(__file__), '..', '..'))
import json, logging, sys

logging.disable(logging.CRITICAL)
sys.path.insert(0, ROOT + '/infra/cifuzz')
import sarif_utils


def trace(loc):
  return f'''==1==ERROR: AddressSanitizer: heap-buffer-overflow on address 0x602000000011 at pc 0x1 bp 0x2 sp 0x3
READ of size 1 at 0x602000000011 thread T0
    #0 0x55 in parse_header {loc}
    #1 0x56 in LLVMFuzzerTestOneInput /src/proj/fuzz.c:10:3
SUMMARY: AddressSanitizer: heap-buffer-overflow {loc} in parse_header
'''


for loc in [
    '/src/proj/lib/parse.c:42:7', '/src/proj/lib/parse.c:0:7',
    '/src/proj/lib/parse.c:0', '/src/proj/lib/parse.c'
]:
  d = sarif_utils.get_sarif_data(trace(loc), '/out/my_fuzzer')
  res = d['runs'][0]['results']
  print(f'{loc:30s} ->',
        [(r['locations'][0]['physicalLocation']['artifactLocation']['uri'],
          r['locations'][0]['physicalLocation']['region']['startLine'])
         for r in res])

# Validate against the official OASIS SARIF 2.1.0 schema.
import jsonschema
import urllib.request

SCHEMA_URL = ('https://raw.githubusercontent.com/oasis-tcs/sarif-spec/main/'
              'sarif-2.1/schema/sarif-schema-2.1.0.json')
with urllib.request.urlopen(SCHEMA_URL,
                            timeout=30) as resp:  # official OASIS schema
  schema = json.load(resp)
for loc in ['/src/proj/lib/parse.c:42:7', '/src/proj/lib/parse.c:0:7']:
  d = sarif_utils.get_sarif_data(trace(loc), '/out/my_fuzzer')
  errs = list(jsonschema.Draft7Validator(schema).iter_errors(d))
  print(
      f'schema validation {loc}: {"VALID" if not errs else errs[0].message + " at " + "/".join(map(str, errs[0].absolute_path))}'
  )
