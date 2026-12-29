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

#![no_main]

use crabby_avif::decoder::Decoder;
use crabby_avif::decoder::ImageContentType;
use crabby_avif::decoder::Strictness;
use crabby_avif::image::Image;
use crabby_avif::image::Plane;
use crabby_avif::reformat::rgb;
use crabby_avif::CodecChoice;
use libfuzzer_sys::fuzz_target;

const MAX_INPUT_SIZE: usize = 1024 * 1024;
const MAX_FRAMES: u32 = 8;
const MAX_RGB_PIXELS: u64 = 16 << 20;

fn convert_to_rgb(image: &Image, max_threads: i32) {
    if image.width == 0
        || image.height == 0
        || !matches!(image.depth, 8 | 10 | 12 | 16)
        || !image.has_plane(Plane::Y)
    {
        return;
    }
    if u64::from(image.width) * u64::from(image.height) > MAX_RGB_PIXELS {
        return;
    }
    let mut rgb_image = rgb::Image::create_from_yuv(image);
    rgb_image.max_threads = max_threads;
    if rgb_image.allocate().is_ok() {
        let _ = rgb_image.convert_from_yuv(image);
    }
}

fuzz_target!(|data: &[u8]| {
    if data.len() > MAX_INPUT_SIZE {
        return;
    }
    for codec_choice in [CodecChoice::Dav1d, CodecChoice::Native] {
        for threads in [1u32, 2u32] {
            let mut decoder = Decoder::default();
            decoder.settings.codec_choice = codec_choice;
            decoder.settings.allow_progressive = true;
            decoder.settings.allow_sample_transform = true;
            decoder.settings.max_threads = threads;
            decoder.settings.strictness = Strictness::None;
            decoder.settings.image_content_to_decode = ImageContentType::All;
            decoder.set_io_vec(data.to_vec());

            if decoder.parse().is_err() {
                continue;
            }
            for _ in 0..MAX_FRAMES {
                if decoder.next_image().is_err() {
                    break;
                }
                if let Some(image) = decoder.image() {
                    if image.depth == 32 {
                        let _ = decoder.image_float();
                    } else {
                        convert_to_rgb(image, threads as i32);
                    }
                }
                if decoder.gainmap_present() {
                    convert_to_rgb(&decoder.gainmap().image, threads as i32);
                }
            }
        }
    }
});
