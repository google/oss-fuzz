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
use crabby_avif::image::ALL_PLANES;
use crabby_avif::reformat::rgb;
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

const RGB_FORMATS: [rgb::Format; 11] = [
    rgb::Format::Rgb,
    rgb::Format::Rgba,
    rgb::Format::Argb,
    rgb::Format::Bgr,
    rgb::Format::Bgra,
    rgb::Format::Abgr,
    rgb::Format::Rgb565,
    rgb::Format::Rgba1010102,
    rgb::Format::Gray,
    rgb::Format::GrayA,
    rgb::Format::AGray,
];

const CHROMA_UPSAMPLINGS: [rgb::ChromaUpsampling; 5] = [
    rgb::ChromaUpsampling::Automatic,
    rgb::ChromaUpsampling::Fastest,
    rgb::ChromaUpsampling::BestQuality,
    rgb::ChromaUpsampling::Nearest,
    rgb::ChromaUpsampling::Bilinear,
];

const MAX_FUZZ_PIXELS: u64 = 4 << 20;

#[derive(Arbitrary, Debug)]
struct ColorConversionInput {
    width: u32,
    height: u32,
    yuv_format_idx: u8,
    rgb_format_idx: u8,
    chroma_upsampling_idx: u8,
    max_threads: i8,
    ignore_alpha: bool,
    premultiply_alpha: bool,
    is_float: bool,
    fill_seed: u8,
}

fn fill_image_pixels(image: &mut Image, seed: u8) {
    let mask = ((1u32 << image.depth) - 1) as u16;
    let mut state: u32 = u32::from(seed).wrapping_mul(0x9E37_79B9) ^ 0x1234_5678;
    for plane in ALL_PLANES {
        let Some(pd) = image.plane_data(plane) else {
            continue;
        };
        let width = pd.width as usize;
        for y in 0..pd.height {
            if image.depth == 8 {
                if let Ok(row) = image.row_mut(plane, y) {
                    for px in &mut row[..width] {
                        state = state.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
                        *px = (state >> 24) as u8;
                    }
                }
            } else if let Ok(row) = image.row16_mut(plane, y) {
                for px in &mut row[..width] {
                    state = state.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
                    *px = ((state >> 16) as u16) & mask;
                }
            }
        }
    }
}

fuzz_target!(|input: ColorConversionInput| {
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
        alpha_present: true,
        ..Image::default()
    };
    if image.allocate_planes(Category::Color).is_err()
        || image.allocate_planes(Category::Alpha).is_err()
    {
        return;
    }
    if input.width == 0 || input.height == 0 {
        return;
    }
    fill_image_pixels(&mut image, input.fill_seed);

    let mut rgb_image = rgb::Image::create_from_yuv(&image);
    if yuv_format == PixelFormat::AndroidP010 {
        rgb_image.format = rgb::Format::Rgba1010102;
        rgb_image.depth = 10;
    } else {
        rgb_image.format = RGB_FORMATS[(input.rgb_format_idx as usize) % RGB_FORMATS.len()];
        if input.is_float {
            rgb_image.depth = 16;
            rgb_image.is_float = true;
        }
    }
    rgb_image.chroma_upsampling =
        CHROMA_UPSAMPLINGS[(input.chroma_upsampling_idx as usize) % CHROMA_UPSAMPLINGS.len()];
    rgb_image.ignore_alpha = input.ignore_alpha;
    rgb_image.premultiply_alpha = input.premultiply_alpha;
    rgb_image.max_threads = i32::from(input.max_threads).clamp(-1, 10);

    if rgb_image.allocate().is_err() {
        return;
    }
    if rgb_image.convert_from_yuv(&image).is_ok()
        && matches!(
            yuv_format,
            PixelFormat::Yuv444 | PixelFormat::Yuv422 | PixelFormat::Yuv420 | PixelFormat::Yuv400
        )
    {
        let mut yuv_out = Image {
            width: image.width,
            height: image.height,
            depth: image.depth,
            yuv_format: image.yuv_format,
            ..Image::default()
        };
        let _ = rgb_image.convert_to_yuv(&mut yuv_out);
    }
});
