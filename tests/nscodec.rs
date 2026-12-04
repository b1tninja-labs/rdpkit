//! `NSCodec` decoder (MS-RDPNSC).
//!
//! `decodes_spec_example` uses the one worked example in MS-RDPNSC section 4: a 15 by 10 image,
//! the 158-octet network dump and the 600-octet decompressed bitmap, both taken from the
//! specification's listing (one line per 16 octets, as printed). The other tests are hand-built
//! (DERIVED from the layouts of 2.2.2 and the colour steps of MS-RDPEGDI 3.1.9.1.x), not
//! specification vectors.

use rdpkit::Error;
use rdpkit::nscodec::{HEADER_LEN, Header, MAX_PIXELS, decode};

/// MS-RDPNSC section 4, "COMPRESSED BITMAP DATA (158 bytes)", 16 octets per line.
const SPEC_STREAM: &str = "\
71 00 00 00 07 00 00 00 0b 00 00 00 07 00 00 00
03 01 00 00 63 63 01 64 64 00 63 63 02 64 64 00
63 63 00 64 64 01 63 63 01 64 64 01 63 63 01 64
64 00 63 63 00 64 64 01 63 63 00 64 64 0c 63 63
00 64 64 0c 63 63 00 64 64 0c 63 63 00 64 64 0c
63 64 64 04 63 64 63 63 00 64 64 03 63 64 64 03
63 63 00 64 63 63 00 64 64 03 65 63 64 64 01 63
64 64 00 65 64 64 06 63 64 64 00 63 63 00 64 64
04 64 65 65 65 22 22 22 22 22 22 22 37 37 19 36
37 37 06 37 37 37 37 ff ff 90 ff ff ff ff";

/// MS-RDPNSC section 4, "FINAL DECOMPRESSED BITMAP DATA (600 bytes)", 16 octets per line.
const SPEC_BITMAP: &str = "\
ff 3f 0f ff ff 3f 0f ff ff 3f 0f ff ff 40 10 ff
ff 40 10 ff ff 3f 0f ff ff 3f 0f ff ff 3f 0f ff
ff 3f 0f ff ff 40 10 ff ff 40 10 ff ff 3f 0f ff
ff 3f 0f ff ff 40 10 ff ff 40 10 ff ff 3f 0f ff
ff 3f 0f ff ff 3f 0f ff ff 40 10 ff ff 40 10 ff
ff 40 10 ff ff 3f 0f ff ff 3f 0f ff ff 3f 0f ff
ff 40 10 ff ff 40 10 ff ff 3f 0f ff ff 3f 0f ff
ff 40 10 ff ff 40 10 ff ff 3f 0f ff ff 3f 0f ff
ff 40 10 ff ff 40 10 ff ff 40 10 ff ff 40 10 ff
ff 40 10 ff ff 40 10 ff ff 40 10 ff ff 40 10 ff
ff 40 10 ff ff 40 10 ff ff 40 10 ff ff 40 10 ff
ff 40 10 ff ff 3f 0f ff ff 3f 0f ff ff 40 10 ff
ff 40 10 ff ff 40 10 ff ff 40 10 ff ff 40 10 ff
ff 40 10 ff ff 40 10 ff ff 40 10 ff ff 40 10 ff
ff 40 10 ff ff 40 10 ff ff 40 10 ff ff 40 10 ff
ff 3f 0f ff ff 3f 0f ff ff 40 10 ff ff 40 10 ff
ff 40 10 ff ff 40 10 ff ff 40 10 ff ff 40 10 ff
ff 40 10 ff ff 40 10 ff ff 40 10 ff ff 40 10 ff
ff 40 10 ff ff 40 10 ff ff 40 10 ff ff 3f 0f ff
ff 3f 0f ff ff 40 10 ff ff 40 10 ff ff 40 10 ff
ff 40 10 ff ff 40 10 ff ff 40 10 ff ff 40 10 ff
ff 40 10 ff ff 40 10 ff ff 40 10 ff ff 40 10 ff
ff 40 10 ff ff 40 10 ff ff 3f 0f ff ff 40 10 ff
ff 40 10 ff ff 40 10 ff ff 40 10 ff ff 40 10 ff
ff 3c 14 ff ff 3b 13 ff ff 40 10 ff ff 3f 0f ff
ff 3f 0f ff ff 40 10 ff ff 40 10 ff ff 40 10 ff
ff 40 10 ff ff 3f 0f ff ff 40 10 ff ff 40 10 ff
ff 40 10 ff ff 40 10 ff ff 40 10 ff ff 3b 13 ff
ff 3b 13 ff ff 40 10 ff ff 3f 0f ff ff 3f 0f ff
ff 40 10 ff ff 40 10 ff ff 40 10 ff ff 40 10 ff
ff 41 11 ff ff 3f 0f ff ff 40 10 ff ff 40 10 ff
ff 40 10 ff ff 3f 0f ff ff 40 10 ff ff 40 10 ff
ff 41 11 ff ff 40 10 ff ff 40 10 ff ff 40 10 ff
ff 40 10 ff ff 40 10 ff ff 40 10 ff ff 40 10 ff
ff 3f 0f ff ff 40 10 ff ff 40 10 ff ff 3f 0f ff
ff 3f 0f ff ff 40 10 ff ff 40 10 ff ff 40 10 ff
ff 40 10 ff ff 40 10 ff ff 40 10 ff ff 40 10 ff
ff 41 11 ff ff 41 11 ff";

fn hex(s: &str) -> Vec<u8> {
    s.split_whitespace()
        .map(|t| u8::from_str_radix(t, 16).expect("hex octet"))
        .collect()
}

/// Build a stream from raw planes (each exactly the expected size).
fn raw_stream(cll: u8, sub: u8, y: &[u8], co: &[u8], cg: &[u8], a: &[u8]) -> Vec<u8> {
    let mut v = Vec::new();
    for p in [y, co, cg, a] {
        v.extend(u32::try_from(p.len()).unwrap().to_le_bytes());
    }
    v.extend([cll, sub, 0, 0]);
    for p in [y, co, cg, a] {
        v.extend_from_slice(p);
    }
    v
}

#[test]
fn decodes_spec_example() {
    let stream = hex(SPEC_STREAM);
    assert_eq!(stream.len(), 158);
    let expected = hex(SPEC_BITMAP);
    assert_eq!(expected.len(), 600);
    assert_eq!(decode(&stream, 15, 10).unwrap(), expected);
}

#[test]
fn spec_example_header() {
    let h = Header::parse(&hex(SPEC_STREAM)).unwrap();
    assert_eq!(
        h,
        Header {
            luma_len: 113,
            orange_len: 7,
            green_len: 11,
            alpha_len: 7,
            color_loss_level: 3,
            chroma_subsampling: true,
        }
    );
    assert_eq!(HEADER_LEN, 20);
}

/// Byte-order and convention sensitive: with Co non-zero the swapped B and R differ, so R, G, B,
/// A order with the MS-RDPEGDI 3.1.9.1.2 swap is the only layout that passes. DERIVED by hand:
/// level 1 keeps the stored octet as half the chroma value; Y 100, Co/2 8, Cg/2 -4 gives
/// R = 100 + 8 + 4 = 112, G = 96, B = 100 - 8 + 4 = 96; after the swap the octets are
/// (96, 96, 112).
#[test]
fn colour_conversion_order_and_swap() {
    let s = raw_stream(1, 0, &[100], &[8], &[0xFC], &[0x80]);
    assert_eq!(decode(&s, 1, 1).unwrap(), [96, 96, 112, 0x80]);
    // No alpha plane: opaque.
    let s = raw_stream(1, 0, &[100], &[8], &[0xFC], &[]);
    assert_eq!(decode(&s, 1, 1).unwrap(), [96, 96, 112, 0xFF]);
}

/// DERIVED: the colour loss level scales the stored octet and the result clamps to 0..255.
#[test]
fn colour_loss_level_and_clamp() {
    // Level 3: stored 4 is 4 << 2 = 16 as half chroma; Y 10 gives R 26, B -6 -> 0 before swap.
    let s = raw_stream(3, 0, &[10], &[4], &[0], &[]);
    assert_eq!(decode(&s, 1, 1).unwrap(), [0, 10, 26, 0xFF]);
    // Overflow: Y 250, Cg half 100 -> G 350 -> 255.
    let s = raw_stream(1, 0, &[250], &[0], &[100], &[]);
    assert_eq!(decode(&s, 1, 1).unwrap(), [150, 255, 150, 0xFF]);
}

/// DERIVED: 3 by 3 with subsampling has an 8-wide luma stride, a 4 by 2 chroma plane, and each
/// chroma sample covers a 2 by 2 block (the edge sample covers fewer).
#[test]
fn subsampled_chroma_is_supersampled() {
    let y = [100u8; 24];
    let co = [0, 2, 0, 0, 4, 6, 0, 0];
    let cg = [0u8; 8];
    let s = raw_stream(1, 1, &y, &co, &cg, &[]);
    let px = decode(&s, 3, 3).unwrap();
    assert_eq!(px.len(), 36);
    // Co half 0, 2, 4, 6 for chroma samples (0,0), (0,1), (1,0), (1,1); B (first octet) is
    // Y - Co/2 - Cg/2 and R is Y + Co/2 - Cg/2.
    let first = |x: usize, y: usize| px[(y * 3 + x) * 4];
    assert_eq!(first(0, 0), 100);
    assert_eq!(first(1, 1), 100);
    assert_eq!(first(2, 0), 98);
    assert_eq!(first(2, 1), 98);
    assert_eq!(first(0, 2), 96);
    assert_eq!(first(1, 2), 96);
    assert_eq!(first(2, 2), 94);
}

/// DERIVED: run (value, value, factor) and a literal, a 0xFF factor with a 32-bit length, and
/// `EndData`. A 3 by 3 plane is 9 octets: segments cover five, `EndData` the last four.
#[test]
fn rle_segments_decode() {
    // Plane of 9: run of 3 (factor 1), literal 7, run of 2 (factor 0)... = 3 + 1 + 2 = 6 > 5, so
    // use run of 4 (factor 2) plus literal 7, then EndData 1 2 3 4.
    let y_rle = [0x10, 0x10, 0x02, 0x07, 1, 2, 3, 4];
    let mut s = Vec::new();
    s.extend(8u32.to_le_bytes());
    s.extend(9u32.to_le_bytes());
    s.extend(9u32.to_le_bytes());
    s.extend(0u32.to_le_bytes());
    s.extend([1, 0, 0, 0]);
    s.extend(y_rle);
    s.extend([0u8; 18]);
    let px = decode(&s, 3, 3).unwrap();
    // Luma is 16,16,16,16,7,1,2,3,4; chroma zero; B == R == Y.
    let ys: Vec<u8> = px.chunks(4).map(|p| p[0]).collect();
    assert_eq!(ys, [16, 16, 16, 16, 7, 1, 2, 3, 4]);

    // The 32-bit length form of the run needs a plane big enough that the compressed form is
    // still smaller than the raw one: 8 by 4 is 32 octets, the run covers the 28 before EndData.
    let y_rle = [0x10, 0x10, 0xFF, 28, 0, 0, 0, 1, 2, 3, 4];
    let mut s2 = Vec::new();
    s2.extend(11u32.to_le_bytes());
    s2.extend(32u32.to_le_bytes());
    s2.extend(32u32.to_le_bytes());
    s2.extend(0u32.to_le_bytes());
    s2.extend([1, 0, 0, 0]);
    s2.extend(y_rle);
    s2.extend([0u8; 64]);
    let px = decode(&s2, 8, 4).unwrap();
    let ys: Vec<u8> = px.chunks(4).map(|p| p[0]).collect();
    let mut want = vec![16u8; 28];
    want.extend([1, 2, 3, 4]);
    assert_eq!(ys, want);
}

#[test]
fn malformed_headers() {
    let good = hex(SPEC_STREAM);
    assert_eq!(decode(&[], 15, 10), Err(Error::Truncated));
    assert_eq!(decode(&good[..19], 15, 10), Err(Error::Truncated));
    // Zero byte counts.
    for at in [0usize, 4, 8] {
        let mut b = good.clone();
        b[at..at + 4].fill(0);
        assert!(matches!(decode(&b, 15, 10), Err(Error::Invalid(_))));
    }
    // Colour loss level out of range, bad subsampling flag.
    for cll in [0u8, 8, 255] {
        let mut b = good.clone();
        b[16] = cll;
        assert!(matches!(decode(&b, 15, 10), Err(Error::Invalid(_))));
    }
    let mut b = good.clone();
    b[17] = 2;
    assert!(matches!(decode(&b, 15, 10), Err(Error::Invalid(_))));
    // Reserved is ignored.
    let mut b = good.clone();
    b[18] = 0xAA;
    b[19] = 0xBB;
    assert_eq!(decode(&b, 15, 10).unwrap(), hex(SPEC_BITMAP));
}

#[test]
fn malformed_dimensions() {
    let good = hex(SPEC_STREAM);
    assert!(matches!(decode(&good, 0, 10), Err(Error::Invalid(_))));
    assert!(matches!(decode(&good, 15, 0), Err(Error::Invalid(_))));
    assert!(matches!(
        decode(&good, u16::MAX, u16::MAX),
        Err(Error::Invalid(_))
    ));
    assert!(MAX_PIXELS < usize::from(u16::MAX) * usize::from(u16::MAX));
    // Wrong dimensions for the stream: the byte counts no longer match the plane sizes.
    assert!(decode(&good, 15, 11).is_err());
    assert!(decode(&good, 16, 10).is_err());
}

#[test]
fn malformed_lengths() {
    let good = hex(SPEC_STREAM);
    // Every strict prefix of the valid stream is rejected without panicking.
    for n in 0..good.len() {
        assert!(decode(&good[..n], 15, 10).is_err(), "prefix {n}");
    }
    // A byte count larger than the plane (luma 160 expected; claim 161) and larger than the data.
    let mut b = good.clone();
    b[0] = 161;
    assert!(decode(&b, 15, 10).is_err());
    // A byte count that runs past the stream.
    let mut b = good.clone();
    b[12] = 200;
    assert_eq!(decode(&b, 15, 10), Err(Error::Truncated));
    // Byte counts summing past u32 range must not overflow.
    let mut b = good.clone();
    for at in [0, 4, 8, 12] {
        b[at..at + 4].copy_from_slice(&u32::MAX.to_le_bytes());
    }
    assert_eq!(decode(&b, 15, 10), Err(Error::Truncated));
}

#[test]
fn malformed_rle() {
    // 8 by 4: planes of 32 octets, segments cover 28 and EndData the last four. Build a stream
    // around a given luma plane.
    let wrap = |luma: &[u8]| {
        let mut s = Vec::new();
        s.extend(u32::try_from(luma.len()).unwrap().to_le_bytes());
        s.extend(32u32.to_le_bytes());
        s.extend(32u32.to_le_bytes());
        s.extend(0u32.to_le_bytes());
        s.extend([1, 0, 0, 0]);
        s.extend_from_slice(luma);
        s.extend([0u8; 64]);
        s
    };
    // Run longer than the five octets the segments may cover.
    let r = decode(&wrap(&[5, 5, 0xFF, 29, 0, 0, 0, 1, 2, 3, 4]), 8, 4);
    assert!(matches!(r, Err(Error::Invalid(_))));
    // 32-bit run length of 0xFFFFFFFF: rejected, no giant allocation.
    let r = decode(
        &wrap(&[5, 5, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 1, 2, 3, 4]),
        8,
        4,
    );
    assert!(matches!(r, Err(Error::Invalid(_))));
    // Segments consume everything but EndData is missing.
    assert_eq!(decode(&wrap(&[5, 5, 2, 1]), 8, 4), Err(Error::Truncated));
    // Truncated run header.
    assert_eq!(decode(&wrap(&[5, 5]), 8, 4), Err(Error::Truncated));
    // Octets left over after EndData.
    let r = decode(&wrap(&[5, 5, 0xFF, 28, 0, 0, 0, 1, 2, 3, 4, 9]), 8, 4);
    assert!(matches!(r, Err(Error::Invalid(_))));
    // A plane of four octets or fewer cannot be compressed: 3 by 1 with a 2-octet luma.
    let s = raw_stream(1, 0, &[1, 2], &[0; 3], &[0; 3], &[]);
    assert!(matches!(decode(&s, 3, 1), Err(Error::Invalid(_))));
    // A byte count above the plane size with the data present: 1 by 1, luma of 2 octets.
    let s = raw_stream(1, 0, &[1, 2], &[0], &[0], &[]);
    assert!(matches!(decode(&s, 1, 1), Err(Error::Invalid(_))));
}

// ---- encoder (inverse of the decoder above) ----

use rdpkit::nscodec::{EncodeParams, decode_plane, encode, encode_plane};

fn params(level: u8, sub: bool, alpha: bool) -> EncodeParams {
    EncodeParams {
        color_loss_level: level,
        chroma_subsampling: sub,
        alpha,
    }
}

/// Split a stream into its four plane slices by the header byte counts.
fn plane_slices(stream: &[u8]) -> [&[u8]; 4] {
    let h = Header::parse(stream).unwrap();
    let mut at = HEADER_LEN;
    let mut out: [&[u8]; 4] = [&[]; 4];
    for (slot, len) in out
        .iter_mut()
        .zip([h.luma_len, h.orange_len, h.green_len, h.alpha_len])
    {
        let len = len as usize;
        *slot = &stream[at..at + len];
        at += len;
    }
    out
}

/// Every plane of the MS-RDPNSC section 4 stream, decoded and encoded again, is byte for byte the plane
/// in the specification's dump: the RLE flow of Figure 3 is canonical (one encoding per plane).
#[test]
fn spec_example_planes_re_encode_to_the_specification_bytes() {
    let stream = hex(SPEC_STREAM);
    let planes = plane_slices(&stream);
    // 15 by 10, subsampled: luma 16 * 10, each chroma plane 8 by 5 = 40 octets, alpha 15 * 10.
    let expected = [160usize, 40, 40, 150];
    for (slice, size) in planes.iter().zip(expected) {
        let raw = decode_plane(slice, size).unwrap();
        assert_eq!(raw.len(), size);
        assert_eq!(&encode_plane(&raw), slice, "plane of {size}");
    }
    // Every plane of the dump is RLE (113 < 160, 7 < 40, 11 < 40, 7 < 150).
    assert_eq!(planes.map(<[u8]>::len), [113, 7, 11, 7]);
}

/// The decoded specification bitmap, encoded with the parameters of the specification stream (level 3,
/// subsampled, alpha), has the specification's header fields and decodes back to the 600 octets, exactly
/// except where the decoder clamped a channel (octet 0 of the specification bitmap is 255 there, so the
/// transform lost the overshoot): at most one step off on those pixels only.
#[test]
fn spec_example_bitmap_survives_an_encode_decode_round_trip() {
    let bitmap = hex(SPEC_BITMAP);
    let s = encode(&bitmap, 15, 10, &params(3, true, true)).unwrap();
    assert_eq!(&s[16..18], &hex(SPEC_STREAM)[16..18]);
    // The two chroma planes and the alpha plane come out byte for byte as in the specification's stream
    // (averaging, rounding, the shift and the padding all agree); only the luma plane differs, by the
    // clamped pixels' lost overshoot.
    let spec_stream = hex(SPEC_STREAM);
    let (mine, theirs) = (plane_slices(&s), plane_slices(&spec_stream));
    for k in 1..4 {
        assert!(mine[k] == theirs[k], "plane {k}");
    }
    let back = decode(&s, 15, 10).unwrap();
    assert_eq!(back.len(), bitmap.len());
    let mut inexact = 0;
    for (a, b) in bitmap.chunks_exact(4).zip(back.chunks_exact(4)) {
        if a != b {
            inexact += 1;
            assert_eq!(a[0], 255, "only clamped pixels may differ");
            for k in 0..3 {
                assert!(a[k].abs_diff(b[k]) <= 1);
            }
        }
    }
    assert!(inexact < 30, "{inexact}");
}

/// Pixels of 0..=255 greys: Y exact, chroma zero, so every level and both subsampling modes are lossless.
fn greys(w: usize, h: usize) -> Vec<u8> {
    (0..w * h)
        .flat_map(|i| {
            let v = u8::try_from((i * 37 + i / w * 11) % 256).unwrap();
            [v, v, v, 0xFF]
        })
        .collect()
}

#[test]
fn greys_round_trip_exactly_at_every_level_and_size() {
    for (w, h) in [(1u16, 1u16), (3, 3), (4, 3), (8, 2), (9, 5), (17, 16)] {
        let px = greys(usize::from(w), usize::from(h));
        for level in 1..=7 {
            for sub in [false, true] {
                let s = encode(&px, w, h, &params(level, sub, false)).unwrap();
                assert_eq!(
                    decode(&s, w, h).unwrap(),
                    px,
                    "{w}x{h} level {level} sub {sub}"
                );
            }
        }
    }
}

/// Colours whose chroma is a multiple of the quantum and whose `R + 2G + B` is a multiple of four come back
/// exactly. (R, G, B) = (g + k, g, g - k) has Co = 2k, Cg = 0, Y = g.
#[test]
fn colours_with_exact_chroma_round_trip_at_each_level() {
    for level in 1u8..=7 {
        let k = 1i32 << (level - 1); // Co = 2k = 2^level
        let mut px = Vec::new();
        for (g, sign) in [(120i32, 1i32), (130, -1), (128, 1)] {
            let (r, b) = (g + sign * k, g - sign * k);
            // Output octet order of the decoder: octet 0 is the matrix blue, octet 2 the matrix red.
            px.extend_from_slice(&[
                u8::try_from(b).unwrap(),
                u8::try_from(g).unwrap(),
                u8::try_from(r).unwrap(),
                0x80,
            ]);
        }
        let s = encode(&px, 3, 1, &params(level, false, true)).unwrap();
        assert_eq!(decode(&s, 3, 1).unwrap(), px, "level {level}");
    }
}

/// An arbitrary image is lossy but bounded: the error per channel is below 2^level + 2 (chroma loses
/// level bits, luma rounds), and alpha is exact.
#[test]
fn lossy_error_is_bounded_by_the_colour_loss_level() {
    let (w, h) = (13u16, 7u16);
    let px: Vec<u8> = (0..usize::from(w) * usize::from(h) * 4)
        .map(|i| u8::try_from((i * 73 + i / 5 * 29) % 251).unwrap())
        .collect();
    for level in 1u8..=7 {
        let s = encode(&px, w, h, &params(level, false, true)).unwrap();
        let back = decode(&s, w, h).unwrap();
        let bound = (1i32 << level) + 2;
        for (i, (a, b)) in px.iter().zip(&back).enumerate() {
            if i % 4 == 3 {
                assert_eq!(a, b, "alpha at {i}");
            } else {
                // Clamping can only pull the value toward 0..255, never beyond the bound here.
                assert!(
                    (i32::from(*a) - i32::from(*b)).abs() <= bound,
                    "level {level} octet {i}: {a} vs {b}"
                );
            }
        }
    }
}

/// With subsampling, 2 by 2 blocks of one colour (edge blocks included) are reproduced exactly.
#[test]
fn subsampled_flat_blocks_round_trip_with_odd_dimensions() {
    let (w, h) = (5usize, 3usize);
    let mut px = Vec::new();
    for y in 0..h {
        for x in 0..w {
            let g = 100 + u8::try_from((y / 2) * 10 + (x / 2) * 4).unwrap();
            // Co = 4 (octet 2 minus octet 0), Cg = 0, luma g: (g + 2, g, g - 2) is Co 4, Y g.
            px.extend_from_slice(&[g - 2, g, g + 2, 0xFF]);
        }
    }
    let s = encode(&px, 5, 3, &params(2, true, false)).unwrap();
    assert_eq!(decode(&s, 5, 3).unwrap(), px);
}

#[test]
fn flat_images_compress_and_incompressible_planes_stay_raw() {
    // A flat 16 by 16 image: every plane is one long run, far shorter than 256.
    let flat: Vec<u8> = [50u8, 60, 70, 0xFF].repeat(256);
    let s = encode(&flat, 16, 16, &params(1, false, true)).unwrap();
    assert!(s.len() < 60, "{}", s.len());
    assert_eq!(decode(&s, 16, 16).unwrap().len(), 1024);
    // A plane with no repeats is raw (its byte count equals the plane size), so the encoder never
    // returns a stream longer than header + raw planes.
    let noisy: Vec<u8> = (0..16u32 * 16)
        .flat_map(|i| {
            let v = u8::try_from((i * 97 + 13) % 256).unwrap();
            [v, v, v, 0xFF]
        })
        .collect();
    let s = encode(&noisy, 16, 16, &params(1, false, false)).unwrap();
    let h = Header::parse(&s).unwrap();
    assert_eq!(h.luma_len, 256);
    assert_eq!(h.alpha_len, 0);
    assert!(s.len() <= HEADER_LEN + 3 * 256);
}

/// The run forms of 2.2.2.2.1: factor 0 is a run of 2, factor 0xFE a run of 256, and 257 and more use the
/// 0xFF form with a 32-bit length. A literal is a single octet (Figure 3).
#[test]
fn run_forms_literals_and_end_data() {
    // 4 octets of EndData after the body.
    let body = |n: usize, v: u8| {
        let mut p = vec![v; n];
        p.extend_from_slice(&[1, 2, 3, 4]);
        p
    };
    // A run is worth it only when it is shorter: 2 + 1 + 4 against n + 4 octets.
    assert_eq!(encode_plane(&body(3, 9)), body(3, 9));
    assert_eq!(encode_plane(&body(4, 9)), [9, 9, 2, 1, 2, 3, 4]);
    assert_eq!(encode_plane(&body(256, 9)), [9, 9, 0xFE, 1, 2, 3, 4]);
    // A run of two is factor 0 (the plane below is raw otherwise).
    let mut p = vec![9, 9];
    p.extend_from_slice(&[0; 20]);
    p.extend_from_slice(&[1, 2, 3, 4]);
    assert_eq!(encode_plane(&p), [9, 9, 0, 0, 0, 18, 1, 2, 3, 4]);
    assert_eq!(
        encode_plane(&body(257, 9)),
        [9, 9, 0xFF, 1, 1, 0, 0, 1, 2, 3, 4]
    );
    // A literal followed by a different run; the last body octet is a literal even when it equals EndData[0].
    let mut p = vec![5, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 6];
    p.extend_from_slice(&[6, 2, 3, 4]);
    let e = encode_plane(&p);
    assert_eq!(e, [5, 7, 7, 8, 6, 6, 2, 3, 4]);
    assert_eq!(decode_plane(&e, p.len()).unwrap(), p);
    // Planes of four octets or fewer, and incompressible ones, stay raw.
    assert_eq!(encode_plane(&[1, 1, 1, 1]), [1, 1, 1, 1]);
    assert_eq!(encode_plane(&[]), Vec::<u8>::new());
    assert_eq!(encode_plane(&body(1, 9)), body(1, 9));
}

#[test]
fn every_plane_length_round_trips_through_the_plane_codec() {
    for n in 0..70usize {
        for pattern in 0..4u8 {
            let plane: Vec<u8> = (0..n)
                .map(|i| match pattern {
                    0 => 7,
                    1 => u8::try_from(i / 3).unwrap(),
                    2 => u8::try_from(i % 2).unwrap(),
                    _ => u8::try_from(i * 31 % 256).unwrap(),
                })
                .collect();
            let e = encode_plane(&plane);
            assert!(e.len() <= plane.len().max(1) || plane.is_empty());
            assert_eq!(
                decode_plane(&e, n).unwrap(),
                plane,
                "n {n} pattern {pattern}"
            );
        }
    }
    // A long run needs the 32-bit form.
    let plane = vec![3u8; 100_000];
    let e = encode_plane(&plane);
    assert_eq!(decode_plane(&e, plane.len()).unwrap(), plane);
    assert_eq!(e.len(), 2 + 1 + 4 + 4);
}

#[test]
fn encode_is_deterministic_and_checks_its_inputs() {
    let px = greys(5, 5);
    let p = params(3, true, true);
    assert_eq!(
        encode(&px, 5, 5, &p).unwrap(),
        encode(&px, 5, 5, &p).unwrap()
    );
    // Dimensions, buffer length, level.
    assert!(matches!(encode(&px, 0, 5, &p), Err(Error::Invalid(_))));
    assert!(matches!(encode(&px, 5, 0, &p), Err(Error::Invalid(_))));
    assert!(matches!(
        encode(&px[..99], 5, 5, &p),
        Err(Error::Invalid(_))
    ));
    assert!(matches!(encode(&px, 5, 4, &p), Err(Error::Invalid(_))));
    for bad in [0u8, 8, 255] {
        assert!(matches!(
            encode(&px, 5, 5, &params(bad, false, true)),
            Err(Error::Invalid(_))
        ));
    }
    // The size cap applies to the encoder too (no allocation for a bogus huge request).
    assert!(matches!(
        encode(&[], u16::MAX, u16::MAX, &p),
        Err(Error::Invalid(_))
    ));
    // The header fields of an encoded stream are what the parameters said.
    let h = Header::parse(&encode(&px, 5, 5, &p).unwrap()).unwrap();
    assert_eq!((h.color_loss_level, h.chroma_subsampling), (3, true));
    assert!(h.alpha_len > 0, "an opaque alpha plane is one short run");
    let h = Header::parse(&encode(&px, 5, 5, &params(7, false, false)).unwrap()).unwrap();
    assert_eq!(
        (h.color_loss_level, h.chroma_subsampling, h.alpha_len),
        (7, false, 0)
    );
}

/// The matrix is the swapped one of the decoder: a pure red source (octet 2 of the decoder's order is the
/// matrix red) must come back as the same octets, and pure octet 0 must not be mistaken for it.
#[test]
fn channel_order_matches_the_decoder() {
    // Octets (B-slot, G, R-slot) = (0, 0, 200): Y = 50, Co = 200, Cg = -100; level 1 stores 100 and -50.
    let px = [0u8, 0, 200, 0xFF];
    let s = encode(&px, 1, 1, &params(1, false, true)).unwrap();
    let planes = plane_slices(&s);
    assert_eq!(planes[0], [50]);
    assert_eq!(planes[1], [100]);
    assert_eq!(planes[2], [(-50i8).to_le_bytes()[0]]);
    assert_eq!(decode(&s, 1, 1).unwrap(), px);
    let px = [200u8, 0, 0, 0xFF];
    let s = encode(&px, 1, 1, &params(1, false, true)).unwrap();
    assert_eq!(plane_slices(&s)[1], [(-100i8).to_le_bytes()[0]]);
    assert_eq!(decode(&s, 1, 1).unwrap(), px);
}

/// Odd sizes, short buffers and every parameter combination: an error or a stream, never a panic.
#[test]
fn random_sizes_and_parameters_never_panic() {
    for w in 0..12u16 {
        for h in 0..9u16 {
            let n = usize::from(w) * usize::from(h) * 4;
            let px: Vec<u8> = (0..n)
                .map(|i| u8::try_from(i * 13 % 256).unwrap())
                .collect();
            for level in 0..=8u8 {
                for sub in [false, true] {
                    for alpha in [false, true] {
                        let _ = encode(&px, w, h, &params(level, sub, alpha));
                        let _ = encode(&px[..n / 2], w, h, &params(level, sub, alpha));
                    }
                }
            }
        }
    }
}

/// Luma is rounded to nearest: Y = (R + 2G + B + 2) >> 2. Octets (2, 0, 0) have R + 2G + B = 2, which rounds up
/// to 1 (a floor would give 0). The rounding is the encoder's choice, so this pins the choice, not the specification.
#[test]
fn luma_rounds_to_nearest() {
    let s = encode(&[2, 0, 0, 0xFF], 1, 1, &params(1, false, false)).unwrap();
    assert_eq!(plane_slices(&s)[0], [1]);
    let s = encode(&[1, 0, 0, 0xFF], 1, 1, &params(1, false, false)).unwrap();
    assert_eq!(plane_slices(&s)[0], [0]);
}

/// Chroma is averaged over the 2 by 2 block (an edge repeats its last row and column), rounded half up, then
/// shifted right by the level. Two pixels with Co 8 and 0 (octet 2 is the matrix red, octet 0 the matrix
/// blue) average to 4 and store 1 at level 2; the padded chroma columns beyond the image repeat the last
/// pixel (Co 0).
#[test]
fn chroma_is_averaged_then_reduced() {
    let px = [100u8, 100, 108, 0xFF, 100, 100, 100, 0xFF];
    let s = encode(&px, 2, 1, &params(2, true, false)).unwrap();
    assert_eq!(plane_slices(&s)[1], [1, 0, 0, 0]);
    // Half up: Co 7 and 0 average to 3.5, which rounds to 4 (stored 1 at level 2); truncation would store 0.
    let odd = [100u8, 100, 107, 0xFF, 100, 100, 100, 0xFF];
    let s = encode(&odd, 2, 1, &params(2, true, false)).unwrap();
    assert_eq!(plane_slices(&s)[1], [1, 0, 0, 0]);
    // Level 3 turns the same average into 0. Co -6 on every sample is the nine-bit value 0x1FA, moved right by
    // three with zeros entering at the top: 0x3F (an arithmetic shift would store 0xFF; both recover to -8,
    // and the specification's own stream stores the logical form, see `reduce`).
    let s = encode(&px, 2, 1, &params(3, true, false)).unwrap();
    assert_eq!(plane_slices(&s)[1], [0, 0, 0, 0]);
    let neg = [106u8, 100, 100, 0xFF, 106, 100, 100, 0xFF];
    let s = encode(&neg, 2, 1, &params(3, true, false)).unwrap();
    assert_eq!(plane_slices(&s)[1], [0x3F; 4]);
}

/// Encoder streams accepted by a real client: needs a live peer.
#[test]
#[ignore = "not implemented: needs a live peer"]
fn encoder_streams_are_accepted_by_a_real_client_nscodec() {}
