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
use crabby_avif::decoder::ProgressiveState;
use crabby_avif::gainmap::GainMap;
use crabby_avif::image::Image;
use crabby_avif::image::ALL_PLANES;
use crabby_avif::AvifError;
use crabby_avif::CodecChoice;
use libfuzzer_sys::fuzz_target;

const MAX_INPUT_SIZE: usize = 1024 * 1024;

fn verify_images(expected: &Image, actual: &Image) {
    assert_eq!(expected.width, actual.width);
    assert_eq!(expected.height, actual.height);
    assert_eq!(expected.depth, actual.depth);
    assert_eq!(expected.yuv_format, actual.yuv_format);
    assert_eq!(expected.yuv_range, actual.yuv_range);
    assert_eq!(
        expected.chroma_sample_position,
        actual.chroma_sample_position
    );
    assert_eq!(expected.color_primaries, actual.color_primaries);
    assert_eq!(
        expected.transfer_characteristics,
        actual.transfer_characteristics
    );
    assert_eq!(expected.matrix_coefficients, actual.matrix_coefficients);
    assert_eq!(expected.alpha_premultiplied, actual.alpha_premultiplied);
    assert_eq!(expected.icc, actual.icc);
    assert_eq!(expected.xmp, actual.xmp);
    assert_eq!(expected.exif, actual.exif);
    assert_eq!(expected.clli, actual.clli);
    assert_eq!(expected.pasp, actual.pasp);
    assert_eq!(expected.clap, actual.clap);
    assert_eq!(expected.irot_angle, actual.irot_angle);
    assert_eq!(expected.imir_axis, actual.imir_axis);

    if expected.width > 0 && expected.height > 0 {
        for plane in ALL_PLANES {
            assert_eq!(
                expected.has_plane(plane),
                actual.has_plane(plane),
                "plane presence mismatch in {plane:?}"
            );
            if !expected.has_plane(plane) {
                continue;
            }
            let width = expected.width(plane);
            let height = expected.height(plane);
            assert_eq!(width, actual.width(plane));
            assert_eq!(height, actual.height(plane));
            for y in 0..height as u32 {
                if expected.depth > 8 {
                    let row1 = expected.row16(plane, y).unwrap();
                    let row2 = actual.row16(plane, y).unwrap();
                    assert_eq!(&row1[..width], &row2[..width]);
                } else {
                    let row1 = expected.row(plane, y).unwrap();
                    let row2 = actual.row(plane, y).unwrap();
                    assert_eq!(&row1[..width], &row2[..width]);
                }
            }
        }
    }
}

fn verify_gainmaps(expected: &GainMap, actual: &GainMap) {
    assert_eq!(expected.metadata, actual.metadata);
    assert_eq!(expected.alt_icc, actual.alt_icc);
    assert_eq!(expected.alt_color_primaries, actual.alt_color_primaries);
    assert_eq!(
        expected.alt_transfer_characteristics,
        actual.alt_transfer_characteristics
    );
    assert_eq!(
        expected.alt_matrix_coefficients,
        actual.alt_matrix_coefficients
    );
    assert_eq!(expected.alt_yuv_range, actual.alt_yuv_range);
    assert_eq!(expected.alt_plane_count, actual.alt_plane_count);
    assert_eq!(expected.alt_plane_depth, actual.alt_plane_depth);
    assert_eq!(expected.alt_clli, actual.alt_clli);
    verify_images(&expected.image, &actual.image);
}

// The native AV1 decoder only supports still single-layer AVIF images; it is
// expected to fail on progressive, sequence, or multi-layer AVIF inputs.
fn is_progressive_sequence_or_multilayer(decoder: &Decoder, data: &[u8]) -> bool {
    if let Some(image) = decoder.image() {
        if !matches!(image.progressive_state, ProgressiveState::Unavailable)
            || image.image_sequence_track_present
        {
            return true;
        }
    }
    data.windows(4)
        .any(|w| w == b"a1op" || w == b"lsel" || w == b"a1lx")
}

fuzz_target!(|data: &[u8]| {
    if data.len() > MAX_INPUT_SIZE {
        return;
    }

    let mut dav1d_decoder = Decoder::default();
    dav1d_decoder.settings.codec_choice = CodecChoice::Dav1d;
    dav1d_decoder.settings.allow_progressive = true;
    dav1d_decoder.settings.image_content_to_decode = ImageContentType::All;
    dav1d_decoder.set_io_vec(data.to_vec());

    let mut native_decoder = Decoder::default();
    native_decoder.settings.codec_choice = CodecChoice::Native;
    native_decoder.settings.allow_progressive = true;
    native_decoder.settings.image_content_to_decode = ImageContentType::All;
    native_decoder.set_io_vec(data.to_vec());

    let dav1d_parse = dav1d_decoder.parse();
    let native_parse = native_decoder.parse();
    assert_eq!(
        dav1d_parse.is_ok(),
        native_parse.is_ok(),
        "parse mismatch: dav1d={dav1d_parse:?}, native={native_parse:?}"
    );
    if dav1d_parse.is_err() {
        return;
    }

    let dav1d_res = dav1d_decoder.next_image();
    let native_res = native_decoder.next_image();
    if let Err(dav1d_err) = dav1d_res {
        assert!(
            native_res.is_err(),
            "native next_image succeeded, but dav1d failed with: {dav1d_err:?}"
        );
        return;
    }
    if let Err(native_err) = native_res {
        let expected_diff = match &native_err {
            AvifError::UnknownError(msg) => {
                msg.contains("obu_forbidden_bit")
                    || msg.contains("non-uniform tile columns exceed MAX_TILE_COLS")
                    || msg.contains("non-uniform tile rows exceed MAX_TILE_ROWS")
            }
            _ => false,
        };
        assert!(
            is_progressive_sequence_or_multilayer(&dav1d_decoder, data) || expected_diff,
            "dav1d next_image succeeded, but native failed with: {native_err:?}"
        );
        return;
    }
    if is_progressive_sequence_or_multilayer(&dav1d_decoder, data) {
        return;
    }

    let dav1d_image = dav1d_decoder.image().expect("dav1d image was None");
    let native_image = native_decoder.image().expect("native image was None");
    verify_images(dav1d_image, native_image);

    assert_eq!(
        dav1d_decoder.gainmap_present(),
        native_decoder.gainmap_present()
    );
    if dav1d_decoder.gainmap_present() {
        verify_gainmaps(dav1d_decoder.gainmap(), native_decoder.gainmap());
    }
});
