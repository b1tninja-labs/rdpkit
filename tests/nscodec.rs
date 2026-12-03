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
