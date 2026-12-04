//! The RDP 6.0 planar encoder (`rdpkit::planar::encode`, `encode_rle_plane`).
//!
//! The scan-line compressor is checked byte for byte against the specification: the 19-octet plane of
//! MS-RDPEGDI 3.1.9.2.3, the hundred-octet run of 3.1.9.2.2 and the two strings and the delta example of 3.1.9.2
//! (segments only; the string example is a character string, taken here as octets). Full streams are checked
//! by round trip through `planar::decode` (rows in stream order, B, G, R, A per pixel), derived by hand from
//! the layouts of 2.2.2.5.1, not specification vectors: the specification prints no complete planar stream.

use rdpkit::Error;
use rdpkit::planar::{EncodeParams, decode, decode_rle_plane, encode, encode_rle_plane};

/// The 19 octets of the SPEC 3.1.9.2.3 example: a 6 by 3 plane.
const SPEC_PLANE_STREAM: [u8; 19] = [
    0x13, 0xFF, 0x20, 0xFE, 0xFD, 0x60, 0x01, 0x7D, 0xF5, 0xC2, 0x9A, 0x38, 0x60, 0x01, 0x67, 0x8B,
    0xA3, 0x78, 0xAF,
];
const SPEC_PLANE: [[u8; 6]; 3] = [
    [255, 255, 255, 255, 254, 253],
    [254, 192, 132, 96, 75, 25],
    [253, 140, 62, 14, 135, 193],
];

fn params(cll: u8, sub: bool, rle: bool, alpha: bool) -> EncodeParams {
    EncodeParams {
        color_loss_level: cll,
        chroma_subsampling: sub,
        rle,
        alpha,
    }
}

/// A deterministic pseudo-random image, B, G, R, A per pixel, with runs so that RLE has work to do.
fn image(w: usize, h: usize, seed: u32) -> Vec<u8> {
    let mut x = seed.wrapping_mul(2_654_435_761).wrapping_add(12345);
    let mut out = Vec::with_capacity(w * h * 4);
    let mut cur = [0u8; 4];
    for _ in 0..w * h {
        x = x.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
        if (x >> 24) % 3 == 0 {
            cur = x.to_le_bytes();
        }
        out.extend_from_slice(&cur);
    }
    out
}

// ---- the scan-line compressor against the specification ----

#[test]
fn rle_plane_encodes_the_specification_example_byte_for_byte() {
    // MS-RDPEGDI 3.1.9.2.3: the 6 by 3 plane and the 19 octets that decode to it.
    let plane = SPEC_PLANE.concat();
    assert_eq!(
        encode_rle_plane(&plane, 6, 3).unwrap(),
        SPEC_PLANE_STREAM,
        "first line RAW[ff] RUN[3] RAW[fe fd], the two delta lines six RAW values each"
    );
}

#[test]
fn rle_plane_encodes_a_hundred_octet_run_as_the_specification_splits_it() {
    // 3.1.9.2.2: a hundred 'A' is 0x1F 0x41 0xF2 0x52 (16 + 47 + 37).
    assert_eq!(
        encode_rle_plane(&[0x41; 100], 100, 1).unwrap(),
        [0x1F, 0x41, 0xF2, 0x52]
    );
}

#[test]
fn rle_plane_encodes_the_string_and_delta_examples_of_3_1_9_2() {
    // AAAABBCCCCCD -> RAW[A] RUN[3]; RAW[BBC] RUN[4]; RAW[D] RUN[0].
    assert_eq!(
        encode_rle_plane(b"AAAABBCCCCCD", 12, 1).unwrap(),
        [0x13, b'A', 0x34, b'B', b'B', b'C', 0x10, b'D']
    );
    // 10..60 / 5..55 / 5..55: RAW of six, then RAW[-5] RUN[5] (-5 folds to 9), then a RUN-only line of six.
    let plane = [
        10, 20, 30, 40, 50, 60, 5, 15, 25, 35, 45, 55, 5, 15, 25, 35, 45, 55,
    ];
    assert_eq!(
        encode_rle_plane(&plane, 6, 3).unwrap(),
        [0x60, 10, 20, 30, 40, 50, 60, 0x15, 9, 0x06]
    );
}

/// The decoder reads every encoded plane back, for every width and run length around the segment limits
/// (a RAW of 15, a RUN of 15, 16 to 31, 32 to 47, the 48 and 49 remainders and beyond).
#[test]
fn rle_planes_round_trip_through_the_decoder() {
    for width in (1..=130).chain([200, 255, 256, 300]) {
        for height in [1usize, 2, 3] {
            for pattern in 0..5u8 {
                let plane: Vec<u8> = (0..width * height)
                    .map(|i| {
                        let (x, y) = (i % width, i / width);
                        match pattern {
                            0 => 0,
                            1 => 7,
                            2 => u8::try_from((x * 5 + y * 3) % 256).unwrap(),
                            3 => u8::try_from((x / 3 + y) % 256).unwrap(),
                            _ => u8::try_from(x / 17 * 9 % 256).unwrap(),
                        }
                    })
                    .collect();
                let e = encode_rle_plane(&plane, width, height).unwrap();
                let (back, used) = decode_rle_plane(&e, width, height).unwrap();
                assert!(
                    used == e.len() && back == plane,
                    "{width}x{height} pattern {pattern}"
                );
            }
        }
    }
    // Runs of every length from 1 to 120 inside a line of 130 with random neighbours.
    for run in 1..=120usize {
        let mut line = vec![1u8, 2, 3];
        line.extend(vec![9u8; run]);
        line.extend([4, 5, 6, 7, 8, 8, 3]);
        let w = line.len();
        let e = encode_rle_plane(&line, w, 1).unwrap();
        assert_eq!(decode_rle_plane(&e, w, 1).unwrap().0, line, "run {run}");
    }
}

#[test]
fn rle_planes_never_use_a_run_below_three_or_a_zero_control_byte() {
    // Every control byte of an encoded line decodes to RAW + RUN with RUN 0 or at least 3.
    for seed in 0..40u32 {
        let w = 1 + usize::try_from(seed).unwrap() * 3;
        let plane: Vec<u8> = image(w, 2, seed)
            .chunks_exact(4)
            .map(|p| p[0] % 4)
            .collect();
        let e = encode_rle_plane(&plane, w, 2).unwrap();
        let mut at = 0;
        while at < e.len() {
            let c = e[at];
            assert_ne!(c, 0);
            let (raw, run) = match c & 15 {
                1 => (0, 16 + usize::from(c >> 4)),
                2 => (0, 32 + usize::from(c >> 4)),
                n => (usize::from(c >> 4), usize::from(n)),
            };
            assert!(run == 0 || run >= 3, "control {c:#x}");
            at += 1 + raw;
        }
        assert_eq!(at, e.len());
    }
}

#[test]
fn rle_plane_checks_its_inputs() {
    assert_eq!(
        encode_rle_plane(&[0; 5], 2, 3),
        Err(Error::Invalid("planar plane length"))
    );
    assert!(matches!(
        encode_rle_plane(&[], 60_000, 60_000),
        Err(Error::TooLong(_))
    ));
    assert_eq!(encode_rle_plane(&[], 0, 7), Ok(Vec::new()));
}

// ---- whole streams ----

#[test]
fn argb_streams_round_trip_exactly_with_and_without_rle_and_alpha() {
    for (w, h) in [(1usize, 1usize), (2, 3), (7, 5), (16, 16), (33, 9)] {
        let px = image(w, h, u32::try_from(w * 31 + h).unwrap());
        for rle in [false, true] {
            for alpha in [false, true] {
                let s = encode(&px, w, h, &params(0, false, rle, alpha)).unwrap();
                let back = decode(&s, w, h).unwrap();
                let mut want = px.clone();
                if !alpha {
                    for p in want.chunks_exact_mut(4) {
                        p[3] = 0xFF;
                    }
                }
                assert!(back == want, "{w}x{h} rle {rle} alpha {alpha}");
            }
        }
    }
}

#[test]
fn the_format_header_and_the_raw_layout_follow_2_2_2_5_1() {
    // 2 by 1: octets B, G, R, A per pixel. Raw ARGB planes are alpha, red, green, blue, then one pad octet.
    let px = [1u8, 2, 3, 4, 5, 6, 7, 8];
    let s = encode(&px, 2, 1, &params(0, false, false, true)).unwrap();
    assert_eq!(s, [0x00, 4, 8, 3, 7, 2, 6, 1, 5, 0]);
    // No alpha plane sets NA (0x20); RLE sets 0x10 and drops the pad octet; subsampling sets 0x08.
    let s = encode(&px, 2, 1, &params(0, false, false, false)).unwrap();
    assert_eq!(s[0], 0x20);
    assert_eq!(s.len(), 1 + 6 + 1);
    let s = encode(&px, 2, 1, &params(0, false, true, false)).unwrap();
    assert_eq!(s[0], 0x30);
    let s = encode(&px, 2, 1, &params(5, true, true, true)).unwrap();
    assert_eq!(s[0], 0x05 | 0x08 | 0x10);
}

#[test]
fn rows_are_written_in_the_order_given() {
    // Two rows of one pixel: the first row passed is the first plane row (stream order, see the module
    // docs); the decoder returns the rows in the same order, so no flip happens in either direction.
    let px = [10u8, 20, 30, 0xFF, 11, 21, 31, 0xFF];
    let s = encode(&px, 1, 2, &params(0, false, false, false)).unwrap();
    assert_eq!(s, [0x20, 30, 31, 20, 21, 10, 11, 0]);
    assert_eq!(decode(&s, 1, 2).unwrap(), px);
}

/// Greys have no chroma and a luma that the floor keeps exact, so every level and shape is lossless.
#[test]
fn greys_round_trip_exactly_at_every_level_size_and_mode() {
    for (w, h) in [(1usize, 1usize), (3, 3), (4, 3), (9, 5), (17, 16)] {
        let px: Vec<u8> = (0..w * h)
            .flat_map(|i| {
                let v = u8::try_from((i * 37) % 256).unwrap();
                [v, v, v, 0xFF]
            })
            .collect();
        for cll in 1..=7 {
            for sub in [false, true] {
                for rle in [false, true] {
                    let s = encode(&px, w, h, &params(cll, sub, rle, false)).unwrap();
                    assert!(
                        decode(&s, w, h).unwrap() == px,
                        "{w}x{h} cll {cll} sub {sub} rle {rle}"
                    );
                }
            }
        }
    }
}

/// Colours whose chroma is a multiple of the quantum and whose `R + 2G + B` is a multiple of four come back
/// exactly. Octet 0 is the matrix red, octet 2 the matrix blue (the decoder's swap): (g + k, g, g - k).
#[test]
fn colours_with_exact_chroma_round_trip_with_subsampling() {
    for cll in 1u8..=7 {
        let k = 1i32 << (cll - 1);
        let (w, h) = (5usize, 3usize);
        let mut px = Vec::new();
        for y in 0..h {
            for x in 0..w {
                // A flat colour per 2 by 2 block so averaging is exact.
                let g = 100 + i32::try_from(y / 2 * 8 + x / 2 * 4).unwrap();
                let sign = if (x / 2 + y / 2) % 2 == 0 { 1 } else { -1 };
                px.extend_from_slice(&[
                    u8::try_from(g + sign * k).unwrap(),
                    u8::try_from(g).unwrap(),
                    u8::try_from(g - sign * k).unwrap(),
                    0xFF,
                ]);
            }
        }
        let s = encode(&px, w, h, &params(cll, true, true, false)).unwrap();
        assert!(decode(&s, w, h).unwrap() == px, "cll {cll}");
    }
}

#[test]
fn lossy_error_is_bounded_by_the_colour_loss_level() {
    let (w, h) = (11usize, 6usize);
    let px = image(w, h, 77);
    for cll in 1u8..=7 {
        let s = encode(&px, w, h, &params(cll, false, true, true)).unwrap();
        let back = decode(&s, w, h).unwrap();
        let bound = (1u8 << cll) + 2;
        for (i, (a, b)) in px.iter().zip(&back).enumerate() {
            if i % 4 == 3 {
                assert_eq!(a, b, "alpha {i}");
            } else {
                assert!(a.abs_diff(*b) <= bound, "cll {cll} octet {i}: {a} vs {b}");
            }
        }
    }
}

#[test]
fn channel_order_matches_the_decoder() {
    // Matrix red is octet 0: (200, 0, 0) has Y 50, Co 200, Cg -100; level 1 stores 100 and -50 (0xCE).
    let px = [200u8, 0, 0, 0xFF];
    let s = encode(&px, 1, 1, &params(1, false, false, false)).unwrap();
    assert_eq!(s, [0x21, 50, 100, 0xCE, 0]);
    assert_eq!(decode(&s, 1, 1).unwrap(), px);
    let px = [0u8, 0, 200, 0xFF];
    let s = encode(&px, 1, 1, &params(1, false, false, false)).unwrap();
    assert_eq!(s[2..4], [0x9C, 0xCE]);
    assert_eq!(decode(&s, 1, 1).unwrap(), px);
}

#[test]
fn encode_is_deterministic_and_checks_its_inputs() {
    let px = image(6, 4, 3);
    let p = params(2, true, true, true);
    assert_eq!(
        encode(&px, 6, 4, &p).unwrap(),
        encode(&px, 6, 4, &p).unwrap()
    );
    assert!(matches!(encode(&px, 0, 4, &p), Err(Error::Invalid(_))));
    assert!(matches!(encode(&px, 6, 0, &p), Err(Error::Invalid(_))));
    assert!(matches!(encode(&px[1..], 6, 4, &p), Err(Error::Invalid(_))));
    assert!(matches!(
        encode(&px, 6, 4, &params(8, false, true, true)),
        Err(Error::Invalid(_))
    ));
    // Subsampling needs colour loss (2.2.2.5.1: CS = 1 requires CLL > 0).
    assert_eq!(
        encode(&px, 6, 4, &params(0, true, true, true)),
        Err(Error::Invalid(
            "planar chroma subsampling without color loss"
        ))
    );
    // The size cap applies before any allocation.
    assert!(matches!(
        encode(&[], 60_000, 60_000, &p),
        Err(Error::TooLong(_))
    ));
}

/// Odd sizes, short buffers and every parameter combination: an error or a stream that decodes, never a panic.
#[test]
fn random_sizes_and_parameters_never_panic_and_decode_when_accepted() {
    for w in 0..10usize {
        for h in 0..8usize {
            let px = image(w, h, 5);
            for cll in 0..=8u8 {
                for sub in [false, true] {
                    for rle in [false, true] {
                        for alpha in [false, true] {
                            let p = params(cll, sub, rle, alpha);
                            let _ = encode(&px[..px.len() / 2], w, h, &p);
                            if let Ok(s) = encode(&px, w, h, &p) {
                                assert!(decode(&s, w, h).is_ok(), "{w}x{h} {p:?}");
                            }
                        }
                    }
                }
            }
        }
    }
}

/// Encoder streams accepted by a real client (and the row direction of a planar rectangle): needs a live peer.
#[test]
#[ignore = "not implemented: needs a live peer"]
fn encoder_streams_are_accepted_by_a_real_client_planar() {}
