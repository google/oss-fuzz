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

// Comments and tracked changes are stored as positions next to the document.
// After any series of edits they must still point at the text they belong to.

const { FuzzedDataProvider } = require('@jazzer.js/core')
const RangesTracker = require('@overleaf/ranges-tracker')

const USERS = ['user1', 'user2']

module.exports.fuzz = function (buffer) {
  const data = new FuzzedDataProvider(buffer)
  let text = data.consumeString(50, 'utf-8')
  const tracker = new RangesTracker([], [])
  let comments = 0

  while (data.remainingBytes > 0) {
    tracker.track_changes = data.consumeBoolean()
    const metadata = {
      user_id: data.pickValue(USERS),
      ts: new Date('2024-01-01T00:00:00.000Z'),
    }
    const p = data.consumeIntegralInRange(0, text.length)
    const end = data.consumeIntegralInRange(p, Math.min(text.length, p + 20))
    const selected = text.slice(p, end)

    switch (data.consumeIntegralInRange(0, 2)) {
      case 0: {
        const i = data.consumeString(10, 'utf-8')
        if (i.length === 0) break
        text = text.slice(0, p) + i + text.slice(p)
        const op = { p, i }
        if (data.consumeBoolean()) op.u = true
        tracker.applyOp(op, metadata)
        break
      }
      case 1:
        if (selected.length === 0) break
        text = text.slice(0, p) + text.slice(end)
        tracker.applyOp({ p, d: selected }, metadata)
        break
      default:
        if (selected.length === 0) break
        tracker.applyOp({ p, c: selected, t: `comment${comments++}` }, metadata)
    }

    tracker.validate(text)
  }
}
