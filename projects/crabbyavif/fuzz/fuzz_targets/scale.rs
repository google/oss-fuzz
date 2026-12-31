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

use crabby_avif::image::Image;
use crabby_avif::AvifError;
use crabby_avif::Category;
use crabby_avif::PixelFormat;
use libfuzzer_sys::arbitrary::{self, Arbitrary};
use libfuzzer_sys::fuzz_target;

const PIXEL_FORMATS: [PixelFormat; 7] = [
    PixelFormat::Yuv444,
    PixelFormat::Yuv422,
    PixelFormat::Yuv420,
    PixelFormat::Yuv400,
    PixelFormat::AndroidP010,
    PixelFormat::AndroidNv12,
    PixelFormat::AndroidNv21,
];

// Avoid multi-gigabyte allocations in fuzzers while still fuzzing overflow
// error paths and valid dimensions (including > 32768 strips).
const MAX_FUZZ_PIXELS: u64 = 4 << 20;
const MAX_RUST_ALLOCATION_SIZE: u64 = 2_145_386_496;

#[derive(Arbitrary, Debug)]
struct ScaleInput {
    width: u32,
    height: u32,
    scaled_width: u32,
    scaled_height: u32,
    yuv_format_idx: u8,
    use_copy: bool,
}

fuzz_target!(|input: ScaleInput| {
    if input.scaled_width > input.width || input.scaled_height > input.height {
        return;
    }
    let yuv_format = PIXEL_FORMATS[(input.yuv_format_idx as usize) % PIXEL_FORMATS.len()];
    let depth: u8 = if yuv_format == PixelFormat::AndroidP010 { 10 } else { 8 };
    let pixel_size: u64 = if depth > 8 { 2 } else { 1 };
    let pixel_count = u64::from(input.width) * u64::from(input.height);
    if pixel_count > MAX_FUZZ_PIXELS && pixel_count <= (isize::MAX as u64) / pixel_size {
        return;
    }

    let mut image = Image {
        width: input.width,
        height: input.height,
        depth,
        yuv_format,
        ..Image::default()
    };
    if image.allocate_planes(Category::Color).is_err()
        || image.allocate_planes(Category::Alpha).is_err()
    {
        return;
    }
    if input.use_copy {
        let Ok(copied) = image.try_deep_clone() else {
            return;
        };
        image = copied;
    }
    if input.scaled_width == 0 || input.scaled_height == 0 {
        let _ = image.scale(input.scaled_width, input.scaled_height);
        return;
    }

    let res = image.scale(input.scaled_width, input.scaled_height);
    if (input.width > 65536 || input.height > 65536) && res.is_err() {
        return;
    }
    if matches!(
        yuv_format,
        PixelFormat::AndroidNv12 | PixelFormat::AndroidNv21
    ) && (input.scaled_width < 2 || input.scaled_height < 2)
        && res.is_err()
    {
        return;
    }
    let scaling_is_no_op = input.width == input.scaled_width && input.height == input.scaled_height;
    if !scaling_is_no_op && res == Err(AvifError::OutOfMemory) {
        let max_width = if yuv_format == PixelFormat::AndroidP010 {
            u64::from(input.width)
        } else {
            u64::from(input.scaled_width)
        };
        let max_height = if yuv_format == PixelFormat::AndroidP010 {
            u64::from(input.height)
        } else {
            u64::from(input.scaled_height)
        };
        let alloc_width = (max_width + 1) & !1;
        let alloc_height = (max_height + 1) & !1;
        if alloc_width * alloc_height * pixel_size >= MAX_RUST_ALLOCATION_SIZE {
            return;
        }
    }
    assert_eq!(res, Ok(()));
    assert_eq!(image.width, input.scaled_width);
    assert_eq!(image.height, input.scaled_height);
    assert_eq!(image.depth, depth);
    let expected_yuv_format = if yuv_format == PixelFormat::AndroidP010 && !scaling_is_no_op {
        PixelFormat::Yuv420
    } else {
        yuv_format
    };
    assert_eq!(image.yuv_format, expected_yuv_format);
});
