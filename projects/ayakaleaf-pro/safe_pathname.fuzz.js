// Copyright 2026 Google LLC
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

// File names come from uploads, zip files and Git pushes. A path is only stored
// if isClean() accepts it, so an accepted path must stay inside the project.

const assert = require('assert')
const safePathname = require('overleaf-editor-core/lib/safe_pathname')

module.exports.fuzz = function (buffer) {
  const pathname = buffer.toString('utf-8')
  if (!safePathname.isClean(pathname)) return

  for (const part of pathname.split('/')) {
    // An empty part is a leading, trailing or double slash
    assert.ok(
      part !== '' && part !== '.' && part !== '..',
      `unsafe path accepted: ${JSON.stringify(pathname)}`
    )
    assert.ok(
      !/[\\*\u0000-\u001F\u007F-\u009F]/.test(part),
      `bad character accepted: ${JSON.stringify(pathname)}`
    )
  }
}
