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

const { FuzzedDataProvider } = require('@jazzer.js/core');
const { BlendMode, Jimp, JimpMime, ResizeStrategy } = require('jimp');

// Keep the work done per input bounded.
const MAX_PIXELS = 1024 * 1024;

module.exports.fuzz = async function(data) {
  const provider = new FuzzedDataProvider(data);
  const int = (min, max) => provider.consumeIntegralInRange(min, max);
  const unit = () => int(-100, 100) / 100;
  const pick = (values) => values[int(0, values.length - 1)];

  const content = provider.consumeBytes(int(1, 4096));

  let image;
  try {
    image = await Jimp.fromBuffer(Buffer.from(content));
  } catch (error) {
    // Malformed images are rejected with an exception.
    return;
  }

  const { width, height } = image.bitmap;
  if (width < 1 || height < 1 || width * height > MAX_PIXELS) return;

  const original = image.clone();

  const w = int(1, width);
  const h = int(1, height);
  image.crop({ x: int(0, width - w), y: int(0, height - h), w, h });
  image.resize({
    w: int(1, width),
    h: int(1, height),
    mode: pick(Object.values(ResizeStrategy)),
  });

  image.blur(int(1, 100));
  image.contrast(unit());
  image.brightness(int(0, 200) / 100);
  image.color([
    { apply: 'hue', params: [int(-360, 360)] },
    { apply: 'lighten', params: [int(0, 100)] },
    { apply: 'saturate', params: [int(0, 100)] },
  ]);
  image.invert().greyscale().sepia();
  image.threshold({ max: int(0, 255) });
  image.convolute([
    [-1, -1, -1],
    [-1, 9, -1],
    [-1, -1, -1],
  ]);
  image.getPixelColor(int(0, image.bitmap.width - 1), int(0, image.bitmap.height - 1));

  original.composite(image, int(0, width - 1), int(0, height - 1), {
    mode: pick(Object.values(BlendMode)),
    opacitySource: int(0, 100) / 100,
    opacityDest: int(0, 100) / 100,
  });

  await original.getBuffer(pick([JimpMime.png, JimpMime.jpeg, JimpMime.bmp, JimpMime.tiff]));
};
