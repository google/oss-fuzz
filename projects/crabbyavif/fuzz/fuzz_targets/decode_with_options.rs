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

use crabby_avif::decoder::DecodeOptions;
use crabby_avif::decoder::Decoder;
use crabby_avif::decoder::ImageContentType;
use crabby_avif::decoder::ImageSize;
use crabby_avif::decoder::Source;
use crabby_avif::decoder::Strictness;
use crabby_avif::image::Image;
use crabby_avif::image::Plane;
use crabby_avif::reformat::rgb;
use crabby_avif::utils::clap::CropRect;
use crabby_avif::AvifError;
use crabby_avif::AvifResult;
use crabby_avif::CodecChoice;
use libfuzzer_sys::fuzz_target;

const HEADER_SIZE: usize = 29;
const MAX_INPUT_SIZE: usize = 1024 * 1024;
const MAX_REGION_DECODE_FRAME_COUNT: u32 = 8;
const MAX_RGB_PIXELS: u64 = 16 << 20;

fn read_u32(bytes: &[u8]) -> u32 {
    u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]])
}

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

fn decoded_image(decoder: &Decoder, gain_map_only: bool) -> Option<&Image> {
    let image = decoder.image()?;
    if !gain_map_only {
        return Some(image);
    }
    if decoder.gainmap_present() {
        Some(&decoder.gainmap().image)
    } else {
        None
    }
}

fn arbitrary_valid_crop_rect(image: &Image, x: u32, y: u32, width: u32, height: u32) -> CropRect {
    let (mut base_width, mut base_height) = (image.width, image.height);
    if let Some(clap) = &image.clap {
        if let Ok(clap_rect) =
            CropRect::create_from(clap, image.width, image.height, image.yuv_format)
        {
            base_width = clap_rect.width;
            base_height = clap_rect.height;
        }
    }
    if base_width == 0 || base_height == 0 {
        return CropRect {
            x,
            y,
            width,
            height,
        };
    }
    let rx = x % base_width;
    let ry = y % base_height;
    let rw = 1 + width % (base_width - rx);
    let rh = 1 + height % (base_height - ry);
    CropRect {
        x: rx,
        y: ry,
        width: rw,
        height: rh,
    }
}

#[allow(clippy::too_many_arguments)]
fn arbitrary_valid_decode_options(
    image: &Image,
    x: u32,
    y: u32,
    width: u32,
    height: u32,
    enable_crop: bool,
    enable_scale: bool,
    scaled_width: u32,
    scaled_height: u32,
) -> DecodeOptions {
    let do_crop = enable_crop || !enable_scale;
    let mut options = DecodeOptions::default();
    let (mut region_width, mut region_height) = (image.width, image.height);
    if do_crop {
        let rect = arbitrary_valid_crop_rect(image, x, y, width, height);
        options.crop_rect = Some(rect);
        region_width = rect.width;
        region_height = rect.height;
    } else if let Some(clap) = &image.clap {
        if let Ok(clap_rect) =
            CropRect::create_from(clap, image.width, image.height, image.yuv_format)
        {
            region_width = clap_rect.width;
            region_height = clap_rect.height;
        }
    }
    if enable_scale {
        options.scaled_size = Some(ImageSize {
            width: if region_width == 0 { scaled_width } else { 1 + scaled_width % region_width },
            height: if region_height == 0 {
                scaled_height
            } else {
                1 + scaled_height % region_height
            },
        });
    }
    options
}

fn check_and_convert_to_rgb(
    decoder: &Decoder,
    result: &AvifResult<()>,
    expected_options: Option<&DecodeOptions>,
    gain_map_only: bool,
) {
    let Some(image) = decoded_image(decoder, gain_map_only) else {
        return;
    };
    if result.is_ok() {
        if let Some(opts) = expected_options {
            if opts.crop_rect.is_some() || opts.scaled_size.is_some() {
                let (expected_width, expected_height) = if let Some(sz) = opts.scaled_size {
                    (sz.width, sz.height)
                } else {
                    let rect = opts.crop_rect.unwrap();
                    (rect.width, rect.height)
                };
                assert_eq!(image.width, expected_width);
                assert_eq!(image.height, expected_height);
                assert!(image.clap.is_none());
            }
        }
    }
    if result.is_err() && !image.has_plane(Plane::Y) {
        return;
    }
    convert_to_rgb(image, decoder.settings.max_threads as i32);
}

fuzz_target!(|data: &[u8]| {
    if data.len() < HEADER_SIZE || data.len() - HEADER_SIZE > MAX_INPUT_SIZE {
        return;
    }
    let (header, avif_bytes) = data.split_at(HEADER_SIZE);
    let x = read_u32(&header[0..4]);
    let y = read_u32(&header[4..8]);
    let width = read_u32(&header[8..12]);
    let height = read_u32(&header[12..16]);
    let scaled_width = read_u32(&header[16..20]);
    let scaled_height = read_u32(&header[20..24]);
    let frame_index = read_u32(&header[24..28]);
    let flags = header[28];

    let codec_choice = if (flags & 1) != 0 { CodecChoice::Native } else { CodecChoice::Dav1d };
    let enable_crop = (flags & 2) != 0;
    let enable_scale = (flags & 4) != 0;
    let gain_map_only = (flags & 8) != 0;
    let use_thumbnail = (flags & 16) != 0;
    let sequential = (flags & 32) != 0;

    let mut decoder = Decoder::default();
    decoder.settings.codec_choice = codec_choice;
    decoder.settings.allow_sample_transform = true;
    decoder.settings.max_threads = 2;
    decoder.settings.strictness = Strictness::None;
    if gain_map_only {
        decoder.settings.image_content_to_decode = ImageContentType::GainMap;
    }
    if use_thumbnail {
        decoder.settings.source = Source::Thumbnail;
    }
    decoder.set_io_vec(avif_bytes.to_vec());

    if decoder.parse().is_err() {
        return;
    }
    let Some(parsed_image) = decoded_image(&decoder, gain_map_only) else {
        return;
    };
    let frame_count = decoder
        .image_count()
        .clamp(1, MAX_REGION_DECODE_FRAME_COUNT);
    let idx = frame_index % frame_count;

    let valid_options1 = arbitrary_valid_decode_options(
        parsed_image,
        x,
        y,
        width,
        height,
        enable_crop,
        enable_scale,
        scaled_width,
        scaled_height,
    );
    let valid_options2 = arbitrary_valid_decode_options(
        parsed_image,
        y,
        x,
        height,
        width,
        enable_crop,
        enable_scale,
        scaled_height,
        scaled_width,
    );

    let mut result = Err(AvifError::UnknownError(String::new()));
    if sequential {
        for _ in 0..=idx {
            result = decoder.next_image_with_options(&valid_options1);
            if result.is_err() {
                break;
            }
        }
    } else {
        result = decoder.nth_image_with_options(idx, &valid_options1);
    }
    check_and_convert_to_rgb(&decoder, &result, Some(&valid_options1), gain_map_only);

    let decoded_with_options = result.is_ok();
    let next_res = decoder.next_image();
    if decoded_with_options && next_res == Err(AvifError::NoImagesRemaining) {
        check_and_convert_to_rgb(&decoder, &Ok(()), Some(&valid_options1), gain_map_only);
    } else {
        check_and_convert_to_rgb(&decoder, &next_res, None, gain_map_only);
    }

    // Interleave full decodes and decodes with options on the same decoder.
    let full_res = decoder.nth_image_with_options(idx, &DecodeOptions::default());
    check_and_convert_to_rgb(&decoder, &full_res, None, gain_map_only);

    let opts2_res = decoder.nth_image_with_options(idx, &valid_options2);
    check_and_convert_to_rgb(&decoder, &opts2_res, Some(&valid_options2), gain_map_only);

    let raw_options = DecodeOptions {
        crop_rect: enable_crop.then_some(CropRect {
            x,
            y,
            width,
            height,
        }),
        scaled_size: enable_scale.then_some(ImageSize {
            width: scaled_width,
            height: scaled_height,
        }),
    };
    let raw_res = decoder.nth_image_with_options(idx, &raw_options);
    check_and_convert_to_rgb(&decoder, &raw_res, Some(&raw_options), gain_map_only);
});
