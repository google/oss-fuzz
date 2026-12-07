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

// Two people edit the same document at the same time. Whatever they type, both
// must end up with the same text, comments and tracked changes, and undoing an
// edit must bring the document back.

const assert = require('assert')
const { FuzzedDataProvider } = require('@jazzer.js/core')
const TextOperation = require('overleaf-editor-core/lib/operation/text_operation')
const StringFileData = require('overleaf-editor-core/lib/file_data/string_file_data')
const TrackingProps = require('overleaf-editor-core/lib/file_data/tracking_props')
const ClearTrackingProps = require('overleaf-editor-core/lib/file_data/clear_tracking_props')

const COMMENT_IDS = ['comment1', 'comment2', 'comment3']
const USERS = ['user1', 'user2']
const TIMES = ['2023-01-01T00:00:00.000Z', '2024-01-01T00:00:00.000Z']

function consumeText(data, maxLength) {
  // The editor refuses characters outside the BMP
  return data
    .consumeString(maxLength, 'utf-8')
    .replace(/[\uD800-\uDFFF]/g, '_')
}

function consumeTracking(data) {
  if (data.consumeIntegralInRange(0, 3) !== 0) return undefined
  return new TrackingProps(
    data.pickValue(['insert', 'delete']),
    data.pickValue(USERS),
    new Date(data.pickValue(TIMES))
  )
}

function consumeOperation(data, text) {
  const operation = new TextOperation()
  while (operation.baseLength < text.length && data.remainingBytes > 0) {
    const left = text.length - operation.baseLength
    const length = data.consumeIntegralInRange(1, Math.min(left, 20))
    switch (data.consumeIntegralInRange(0, 3)) {
      case 0: {
        const inserted = consumeText(data, 10)
        if (inserted.length === 0) break
        operation.insert(inserted, {
          tracking: consumeTracking(data),
          commentIds: data.consumeBoolean()
            ? [data.pickValue(COMMENT_IDS)]
            : undefined,
        })
        break
      }
      case 1:
        operation.remove(length)
        break
      case 2:
        operation.retain(length, { tracking: new ClearTrackingProps() })
        break
      default:
        operation.retain(length, { tracking: consumeTracking(data) })
    }
  }
  const left = text.length - operation.baseLength
  if (left > 0) operation.retain(left)
  return operation
}

function newFile(text) {
  return new StringFileData(
    text,
    COMMENT_IDS.map(id => ({ id, ranges: [], resolved: false }))
  )
}

function applyAll(text, ...operations) {
  const file = newFile(text)
  for (const operation of operations) operation.apply(file)
  return file.toRaw()
}

module.exports.fuzz = function (buffer) {
  const data = new FuzzedDataProvider(buffer)
  const text = consumeText(data, 50)
  const a = consumeOperation(data, text)
  const b = consumeOperation(data, text)

  const [aPrime, bPrime] = TextOperation.transform(a, b)
  assert.deepStrictEqual(
    applyAll(text, a.compose(bPrime)),
    applyAll(text, b.compose(aPrime)),
    'the two editors see different documents'
  )

  assert.deepStrictEqual(
    applyAll(text, a, a.invert(newFile(text))),
    newFile(text).toRaw(),
    'undo does not restore the document'
  )

  assert.ok(
    TextOperation.fromJSON(a.toJSON()).equals(a),
    'the operation changes when it is stored'
  )
}
