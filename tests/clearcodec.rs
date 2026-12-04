//! `ClearCodec`. The streams of examples 1 to 4 are the verbatim dumps of MS-RDPEGFX 4.1.1.1 to 4.1.1.4.
//! Examples 1, 3 and 4 hit caches "initialised by a previous packet" that the specification does not
//! show; those cache contents are DERIVED (marked) and only the positions come from the dump. Vectors
//! marked DERIVED are built by hand from the field tables of 2.2.4.1.

#![allow(clippy::many_single_char_names)]

use rdpkit::Error;
use rdpkit::clearcodec::ClearCodec;

/// Output pixel (B, G, R, 0xFF) at (x, y) of a `w`-wide result.
fn px(out: &[u8], w: usize, x: usize, y: usize) -> [u8; 4] {
    let i = (y * w + x) * 4;
    [out[i], out[i + 1], out[i + 2], out[i + 3]]
}

fn at_seq(seq: u8) -> ClearCodec {
    let mut c = ClearCodec::new();
    c.set_expected_seq(seq);
    c
}

// ---- sequence number (2.2.4.1) and output order ----

#[test]
fn a_new_decoder_decodes_the_specification_examples_as_mid_session_captures() {
    // The dumps of 4.1.1 start at 195, 13, 223 and 11: none is a first message (which MUST be 0) and
    // no two are consecutive. A default decoder takes the first value it sees.
    let mut c = ClearCodec::new();
    assert!(c.decode(&EXAMPLE_2, 78, 17).is_ok());
    assert_eq!(c.expected_seq(), 14);
    let mut c = ClearCodec::new();
    c.store_glyph(17, &[0; 72 * 3]).unwrap();
    assert!(c.decode(&[0x03, 0xC3, 0x11, 0x00], 8, 9).is_ok());
    assert_eq!(c.expected_seq(), 196);
    // After the first stream the +1 rule binds, and the counter wraps.
    let mut c = ClearCodec::new();
    c.decode(&stream(0, 0xFF, &[], &[], &[]), 1, 1).unwrap();
    assert_eq!(c.expected_seq(), 0);
    assert_eq!(
        c.decode(&stream(0, 5, &[], &[], &[]), 1, 1),
        Err(Error::Invalid("clearcodec seqNumber"))
    );
}

#[test]
fn strict_start_requires_the_first_stream_to_carry_zero() {
    let empty = |seq: u8| stream(0, seq, &[], &[], &[]);
    let mut c = ClearCodec::new();
    c.set_strict_start(true);
    assert_eq!(
        c.decode(&empty(13), 1, 1),
        Err(Error::Invalid("clearcodec seqNumber"))
    );
    c.decode(&empty(0), 1, 1).unwrap();
    c.decode(&empty(1), 1, 1).unwrap();
}

#[test]
fn output_is_bgra_and_converts_to_rgba() {
    let mut px = [1, 2, 3, 0xFF, 4, 5, 6, 0xFF, 9];
    rdpkit::clearcodec::bgra_to_rgba(&mut px);
    assert_eq!(px, [3, 2, 1, 0xFF, 6, 5, 4, 0xFF, 9]);
}

// ---- 4.1.1.1: glyph hit ----

#[test]
fn example_1_glyph_hit_copies_the_slot() {
    let mut c = at_seq(195);
    // DERIVED: the slot content (72 pixels, 8 x 9); the dump says only "position 17".
    let glyph: Vec<u8> = (0..72u8)
        .flat_map(|i| [i, i.wrapping_add(1), i.wrapping_add(2)])
        .collect();
    c.store_glyph(17, &glyph).unwrap();
    let out = c.decode(&[0x03, 0xC3, 0x11, 0x00], 8, 9).unwrap();
    assert_eq!(out.len(), 8 * 9 * 4);
    assert_eq!(px(&out, 8, 0, 0), [0, 1, 2, 0xFF]);
    assert_eq!(px(&out, 8, 7, 8), [71, 72, 73, 0xFF]);
    assert_eq!(c.expected_seq(), 196);
    // The slot is a linear stream: 4 x 18 and 72 x 1 are acceptable shapes, 8 x 8 is not.
    let mut c2 = at_seq(195);
    c2.store_glyph(17, &glyph).unwrap();
    assert_eq!(
        c2.decode(&[0x03, 0xC3, 0x11, 0x00], 4, 18).unwrap().len(),
        72 * 4
    );
    let mut c3 = at_seq(195);
    c3.store_glyph(17, &glyph).unwrap();
    assert_eq!(
        c3.decode(&[0x03, 0xC3, 0x11, 0x00], 8, 8),
        Err(Error::Invalid("glyph size"))
    );
}

#[test]
fn glyph_hit_on_an_empty_slot_is_invalid() {
    let mut c = at_seq(195);
    assert_eq!(
        c.decode(&[0x03, 0xC3, 0x11, 0x00], 8, 9),
        Err(Error::Invalid("empty glyph slot"))
    );
}

// ---- 4.1.1.2: subcodec RLEX, 78 x 17 ----

const EXAMPLE_2: [u8; 144] = [
    0x00, 0x0d, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x82, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x4e, 0x00, 0x11, 0x00, 0x75, 0x00, 0x00, 0x00, 0x02, 0x0e, 0xff, 0xff, 0xff, 0x00,
    0x00, 0x00, 0xdb, 0xff, 0xff, 0x00, 0x3a, 0x90, 0xff, 0xb6, 0x66, 0x66, 0xb6, 0xff, 0xb6, 0x66,
    0x00, 0x90, 0xdb, 0xff, 0x00, 0x00, 0x3a, 0xdb, 0x90, 0x3a, 0x3a, 0x90, 0xdb, 0x66, 0x00, 0x00,
    0xff, 0xff, 0xb6, 0x64, 0x64, 0x64, 0x11, 0x04, 0x11, 0x4c, 0x11, 0x4c, 0x11, 0x4c, 0x11, 0x4c,
    0x11, 0x4c, 0x00, 0x47, 0x13, 0x00, 0x01, 0x01, 0x04, 0x00, 0x01, 0x00, 0x00, 0x47, 0x16, 0x00,
    0x11, 0x02, 0x00, 0x47, 0x29, 0x00, 0x11, 0x01, 0x00, 0x49, 0x0a, 0x00, 0x01, 0x00, 0x04, 0x00,
    0x01, 0x00, 0x00, 0x4a, 0x0a, 0x00, 0x09, 0x00, 0x01, 0x00, 0x00, 0x47, 0x05, 0x00, 0x01, 0x01,
    0x1c, 0x00, 0x01, 0x00, 0x11, 0x4c, 0x11, 0x4c, 0x11, 0x4c, 0x00, 0x47, 0x0d, 0x4d, 0x00, 0x4d,
];

#[test]
fn example_2_rlex_subcodec_fills_the_bitmap() {
    let mut c = at_seq(13);
    let out = c.decode(&EXAMPLE_2, 78, 17).unwrap();
    assert_eq!(out.len(), 78 * 17 * 4);
    // First segment: five white pixels then black (indexes 0,0,0,0,0,1).
    for x in 0..5 {
        assert_eq!(px(&out, 78, x, 0), [0xFF, 0xFF, 0xFF, 0xFF], "x={x}");
    }
    assert_eq!(px(&out, 78, 5, 0), [0, 0, 0, 0xFF]);
    // Second segment: 76 + 1 white, then black; it crosses into the next row.
    assert_eq!(px(&out, 78, 6, 0), [0xFF, 0xFF, 0xFF, 0xFF]);
    assert_eq!(px(&out, 78, 77, 0), [0xFF, 0xFF, 0xFF, 0xFF]);
    assert_eq!(c.expected_seq(), 14);
}

#[test]
fn example_2_suite_segment_decodes_to_the_listed_colours() {
    // DERIVED from the sixteenth segment of the dump (stop 9, depth 2: indexes 7, 8, 9 = (B,G,R)
    // 90 db ff, 00 00 3a, db 90 3a in 4.1.1.2), with a run of 12 so the data fits 3 * area.
    let mut rlex = vec![0x0e];
    rlex.extend_from_slice(&EXAMPLE_2[28..28 + 42]);
    rlex.extend_from_slice(&[0x29, 0x0c]); // run of 12 start colours, then the suite 7, 8, 9 (45 octets = 3 * 15)
    let mut sub = vec![0, 0, 0, 0, 15, 0, 1, 0];
    sub.extend_from_slice(&u32::try_from(rlex.len()).unwrap().to_le_bytes());
    sub.push(0x02);
    sub.extend_from_slice(&rlex);
    let stream = stream(0, 0, &[], &[], &sub);
    let out = ClearCodec::new().decode(&stream, 15, 1).unwrap();
    assert_eq!(px(&out, 15, 11, 0), [0x90, 0xdb, 0xff, 0xFF]);
    assert_eq!(px(&out, 15, 13, 0), [0x00, 0x00, 0x3a, 0xFF]);
    assert_eq!(px(&out, 15, 14, 0), [0xdb, 0x90, 0x3a, 0xFF]);
}

/// DERIVED. A subcodec rectangle of `w` by 1 carrying the RLEX body `rlex`.
fn rlex_stream(w: u16, rlex: &[u8]) -> Vec<u8> {
    let mut sub = vec![0, 0, 0, 0];
    sub.extend_from_slice(&w.to_le_bytes());
    sub.extend_from_slice(&[1, 0]);
    sub.extend_from_slice(&u32::try_from(rlex.len()).unwrap().to_le_bytes());
    sub.push(0x02);
    sub.extend_from_slice(rlex);
    stream(0, 0, &[], &[], &sub)
}

#[test]
fn one_entry_rlex_palette_accepts_only_the_zero_segment_octet() {
    // 2.2.4.1.1.3.1.1 gives the stopIndex width as floor(log2(paletteCount - 1)) + 1, undefined for
    // one entry. The largest index is 0, which needs no bits, and suiteDepth (maximum 8 bits) then
    // spans the octet. With a stop index of 0 the only suite that fits is depth 0, so 0x00 is the one
    // valid octet whichever width a peer means; the decoder takes zero bits. A one-bit stop index
    // accepts the same set, so this test pins the observable behaviour, not the width.
    let mut rlex = vec![0x01, 0x10, 0x20, 0x30]; // one (B, G, R) entry
    rlex.extend_from_slice(&[0x00, 0x02]); // stop 0, depth 0, run 2, then the suite's one pixel
    let out = ClearCodec::new()
        .decode(&rlex_stream(3, &rlex), 3, 1)
        .unwrap();
    for x in 0..3 {
        assert_eq!(px(&out, 3, x, 0), [0x10, 0x20, 0x30, 0xFF], "x={x}");
    }
    for octet in 1..=255u8 {
        let bad = [0x01, 0x10, 0x20, 0x30, octet, 0x02];
        assert_eq!(
            ClearCodec::new().decode(&rlex_stream(3, &bad), 3, 1),
            Err(Error::Invalid("RLEX stopIndex or suiteDepth")),
            "octet {octet:#04x}"
        );
    }
}

// ---- 4.1.1.3: residual plus V-Bar hits, 64 x 24 ----

const EXAMPLE_3: [u8; 167] = [
    0x00, 0xdf, 0x0e, 0x00, 0x00, 0x00, 0x8b, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xfe, 0xfe,
    0xfe, 0xff, 0x80, 0x05, 0xff, 0xff, 0xff, 0x40, 0xfe, 0xfe, 0xfe, 0x40, 0x00, 0x00, 0x3f, 0x00,
    0x03, 0x00, 0x0b, 0x00, 0xfe, 0xfe, 0xfe, 0xc5, 0xd0, 0xc6, 0xd0, 0xc7, 0xd0, 0x68, 0xd4, 0x69,
    0xd4, 0x6a, 0xd4, 0x6b, 0xd4, 0x6c, 0xd4, 0x6d, 0xd4, 0x1a, 0xd4, 0x1a, 0xd4, 0xa6, 0xd0, 0x6e,
    0xd4, 0x6f, 0xd4, 0x70, 0xd4, 0x71, 0xd4, 0x72, 0xd4, 0x73, 0xd4, 0x74, 0xd4, 0x21, 0xd4, 0x22,
    0xd4, 0x23, 0xd4, 0x24, 0xd4, 0x25, 0xd4, 0xd9, 0xd0, 0xda, 0xd0, 0xdb, 0xd0, 0xc5, 0xd0, 0xc5,
    0xd0, 0xdc, 0xd0, 0xc2, 0xd0, 0x21, 0xd4, 0x22, 0xd4, 0x23, 0xd4, 0x24, 0xd4, 0x25, 0xd4, 0xc9,
    0xd0, 0xca, 0xd0, 0x5a, 0xd4, 0x2b, 0xd1, 0x28, 0xd1, 0x2c, 0xd1, 0x75, 0xd4, 0x27, 0xd4, 0x28,
    0xd4, 0x29, 0xd4, 0x2a, 0xd4, 0x1a, 0xd4, 0x1a, 0xd4, 0x1a, 0xd4, 0xb7, 0xd0, 0xb8, 0xd0, 0xb9,
    0xd0, 0xba, 0xd0, 0xbb, 0xd0, 0xbc, 0xd0, 0xbd, 0xd0, 0xbe, 0xd0, 0xbf, 0xd0, 0xc0, 0xd0, 0xc1,
    0xd0, 0xc2, 0xd0, 0xc3, 0xd0, 0xc4, 0xd0,
];

/// DERIVED: the 9-pixel V-Bar a previous packet stored at `index`; colours depend on the index.
fn seed_bar(index: usize) -> Vec<u8> {
    let i = u8::try_from(index % 200).unwrap();
    (0..9u8).flat_map(|r| [i, r, i ^ 0x55]).collect()
}

#[test]
fn example_3_residual_runs_and_vbar_hits() {
    let mut c = at_seq(223);
    // The 64 V-Bar headers start after the 11-octet band header at stream offset 14 + 14 + 11.
    let first = 14 + 14 + 11;
    for k in 0..64 {
        let h = u16::from_le_bytes([EXAMPLE_3[first + 2 * k], EXAMPLE_3[first + 2 * k + 1]]);
        assert_eq!(h & 0x8000, 0x8000, "all 64 are hits");
        let idx = usize::from(h & 0x7FFF);
        c.store_vbar(idx, &seed_bar(idx)).unwrap();
    }
    let out = c.decode(&EXAMPLE_3, 64, 24).unwrap();
    assert_eq!(out.len(), 64 * 24 * 4);
    // Residual: 1408 white-ish (254) pixels = rows 0 to 21; then 64 of 255 (row 22) and 64 of 254 (row 23).
    assert_eq!(px(&out, 64, 0, 0), [0xFE, 0xFE, 0xFE, 0xFF]);
    assert_eq!(px(&out, 64, 63, 2), [0xFE, 0xFE, 0xFE, 0xFF]);
    assert_eq!(px(&out, 64, 10, 12), [0xFE, 0xFE, 0xFE, 0xFF]);
    assert_eq!(px(&out, 64, 0, 22), [0xFF, 0xFF, 0xFF, 0xFF]);
    assert_eq!(px(&out, 64, 63, 22), [0xFF, 0xFF, 0xFF, 0xFF]);
    assert_eq!(px(&out, 64, 0, 23), [0xFE, 0xFE, 0xFE, 0xFF]);
    // Band rows 3..=11 take the seeded bars; rows outside keep the residual.
    for x in [0usize, 3, 63] {
        let h = u16::from_le_bytes([EXAMPLE_3[39 + 2 * x], EXAMPLE_3[40 + 2 * x]]);
        let bar = seed_bar(usize::from(h & 0x7FFF));
        for r in 0..9 {
            let want = [bar[r * 3], bar[r * 3 + 1], bar[r * 3 + 2], 0xFF];
            assert_eq!(px(&out, 64, x, 3 + r), want, "x={x} r={r}");
        }
        // Rows outside the band keep the residual.
        assert_eq!(px(&out, 64, x, 2), [0xFE, 0xFE, 0xFE, 0xFF]);
        assert_eq!(px(&out, 64, x, 12), [0xFE, 0xFE, 0xFE, 0xFF]);
    }
    // Hits do not move either cursor.
    assert_eq!((c.vbar_cursor(), c.short_vbar_cursor()), (0, 0));
}

#[test]
fn example_3_first_vbar_index_is_0x50c5() {
    // The dump decodes 0xd0c5 to index 0x50c5; a hit on an unseeded slot is refused.
    let mut c = at_seq(223);
    assert_eq!(
        c.decode(&EXAMPLE_3, 64, 24),
        Err(Error::Invalid("empty v-bar slot"))
    );
    let mut c = at_seq(223);
    c.store_vbar(0x50c5, &seed_bar(0x50c5)).unwrap();
    // Seeded with the wrong height (the dump requires 9 pixels): refused, not guessed.
    let mut c2 = at_seq(223);
    c2.store_vbar(0x50c5, &[0; 12]).unwrap();
    assert_eq!(
        c2.decode(&EXAMPLE_3, 64, 24),
        Err(Error::Invalid("cached v-bar height"))
    );
}

// ---- 4.1.1.4: short V-Bar miss then hits, with glyph storage, 7 x 15 ----

const EXAMPLE_4: [u8; 86] = [
    0x01, 0x0b, 0x78, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x06, 0x00, 0x00, 0x00, 0x0e, 0x00, 0x00, 0x00, 0x00, 0x00, 0x0f, 0xff, 0xff, 0xff,
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xb6, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xb6, 0x66, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xb6, 0x66, 0xdb, 0x90, 0x3a, 0xff, 0xff,
    0xb6, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x46, 0x91, 0x47, 0x91, 0x48, 0x91,
    0x49, 0x91, 0x4a, 0x91, 0x1b, 0x91,
];

#[test]
fn example_4_short_vbar_miss_then_hits_and_glyph_store() {
    let mut c = at_seq(11);
    // DERIVED: the cache contents behind the five hits (0x1146 to 0x114a) and the one at 0x111b.
    for (n, idx) in [0x1146usize, 0x1147, 0x1148, 0x1149, 0x114a, 0x111b]
        .into_iter()
        .enumerate()
    {
        let n = u8::try_from(n).unwrap();
        let bar: Vec<u8> = (0..15u8).flat_map(|r| [n, r, 0x80]).collect();
        c.store_vbar(idx, &bar).unwrap();
    }
    let out = c.decode(&EXAMPLE_4, 7, 15).unwrap();
    assert_eq!(out.len(), 7 * 15 * 4);
    // Column 0 is the short V-Bar of the dump: white, with (B,G,R) = db 90 3a at row 10.
    assert_eq!(px(&out, 7, 0, 0), [0xFF, 0xFF, 0xFF, 0xFF]);
    assert_eq!(px(&out, 7, 0, 9), [0xff, 0xb6, 0x66, 0xFF]);
    assert_eq!(px(&out, 7, 0, 10), [0xdb, 0x90, 0x3a, 0xFF]);
    assert_eq!(px(&out, 7, 0, 14), [0xFF, 0xFF, 0xFF, 0xFF]);
    // Columns 1..=6 are the seeded bars (n = 0..=5 in the order of the headers).
    assert_eq!(px(&out, 7, 1, 4), [0, 4, 0x80, 0xFF]);
    assert_eq!(px(&out, 7, 6, 14), [5, 14, 0x80, 0xFF]);
    // Both cursors advanced once (the miss writes both storages); the hits did not move them.
    assert_eq!((c.vbar_cursor(), c.short_vbar_cursor()), (1, 1));
    // The miss also stored the column in V-Bar storage position 0.
    assert_eq!(c.vbar(0).unwrap().len(), 45);
    assert_eq!(&c.vbar(0).unwrap()[30..33], &[0xdb, 0x90, 0x3a]);
    // glyphIndex 120 now holds the whole bitmap, and a glyph hit of the same area reproduces it.
    assert_eq!(c.glyph(120).unwrap().len(), 7 * 15 * 3);
    let hit = c.decode(&[0x03, 0x0c, 0x78, 0x00], 15, 7).unwrap();
    assert_eq!(hit.len(), out.len());
    assert_eq!(
        hit, out,
        "same linear pixel stream, any shape of equal area"
    );
}

// ---- DERIVED vectors for the paths the dumps do not show ----

/// DERIVED: a stream header (flags, seq) with the three layer sizes and the layers.
fn stream(flags: u8, seq: u8, residual: &[u8], bands: &[u8], sub: &[u8]) -> Vec<u8> {
    let mut v = vec![flags, seq];
    for l in [residual, bands, sub] {
        v.extend_from_slice(&u32::try_from(l.len()).unwrap().to_le_bytes());
    }
    v.extend_from_slice(residual);
    v.extend_from_slice(bands);
    v.extend_from_slice(sub);
    v
}

#[test]
fn layers_overwrite_in_order_residual_bands_subcodecs() {
    // 4 x 2: residual fills 8 pixels with blue (B=0xF0); a band overwrites column 1 (both rows) with
    // a short V-Bar miss of two green pixels; a raw subcodec overwrites pixel (3, 1) with red.
    let residual = [0xF0, 0x00, 0x00, 0x08];
    let mut bands = vec![1, 0, 1, 0, 0, 0, 1, 0, 0x11, 0x22, 0x33];
    bands.extend_from_slice(&[0x00, 0x02]); // YOn 0, YOff 2, x 0
    bands.extend_from_slice(&[0x00, 0xFF, 0x00, 0x00, 0xFF, 0x00]);
    let mut sub = vec![3, 0, 1, 0, 1, 0, 1, 0, 3, 0, 0, 0, 0x00];
    sub.extend_from_slice(&[0x00, 0x00, 0xFF]);
    let s = stream(0, 0, &residual, &bands, &sub);
    let out = ClearCodec::new().decode(&s, 4, 2).unwrap();
    assert_eq!(px(&out, 4, 0, 0), [0xF0, 0, 0, 0xFF]);
    assert_eq!(px(&out, 4, 1, 0), [0x00, 0xFF, 0x00, 0xFF]);
    assert_eq!(px(&out, 4, 1, 1), [0x00, 0xFF, 0x00, 0xFF]);
    assert_eq!(px(&out, 4, 3, 1), [0x00, 0x00, 0xFF, 0xFF]);
    assert_eq!(px(&out, 4, 3, 0), [0xF0, 0, 0, 0xFF]);
}

#[test]
fn short_vbar_hit_pads_with_the_band_background() {
    // DERIVED, header form by elimination (see the module notes). Band 1 x 4 with background
    // (1,2,3); the first V-Bar is a miss with one pixel at YOn 1; the second is a hit on short slot 0
    // with YOn 2.
    let mut bands = vec![0, 0, 1, 0, 0, 0, 3, 0, 1, 2, 3];
    bands.extend_from_slice(&[0x01, 0x02]); // miss: YOn 1, YOff 2
    bands.extend_from_slice(&[9, 9, 9]);
    bands.extend_from_slice(&[0x00, 0x40, 0x02]); // short hit: index 0, x = 01, YOn 2
    let s = stream(0, 0, &[], &bands, &[]);
    let mut c = ClearCodec::new();
    let out = c.decode(&s, 2, 4).unwrap();
    assert_eq!(px(&out, 2, 0, 0), [1, 2, 3, 0xFF]);
    assert_eq!(px(&out, 2, 0, 1), [9, 9, 9, 0xFF]);
    assert_eq!(px(&out, 2, 0, 2), [1, 2, 3, 0xFF]);
    assert_eq!(px(&out, 2, 1, 1), [1, 2, 3, 0xFF]);
    assert_eq!(px(&out, 2, 1, 2), [9, 9, 9, 0xFF]);
    assert_eq!(px(&out, 2, 1, 3), [1, 2, 3, 0xFF]);
    // The short hit stored a V-Bar but left the short cursor alone.
    assert_eq!((c.vbar_cursor(), c.short_vbar_cursor()), (2, 1));
}

#[test]
fn cache_reset_flag_rewinds_both_cursors() {
    let bands = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x00, 0x01, 7, 7, 7];
    let mut c = ClearCodec::new();
    c.decode(&stream(0, 0, &[], &bands, &[]), 1, 1).unwrap();
    c.decode(&stream(0, 1, &[], &bands, &[]), 1, 1).unwrap();
    assert_eq!((c.vbar_cursor(), c.short_vbar_cursor()), (2, 2));
    c.decode(&stream(0x04, 2, &[], &bands, &[]), 1, 1).unwrap();
    assert_eq!((c.vbar_cursor(), c.short_vbar_cursor()), (1, 1));
}

#[test]
fn glyph_miss_stores_and_sequence_wraps() {
    let mut c = at_seq(0xFF);
    let residual = [1, 2, 3, 4];
    let s = stream(0x01, 0xFF, &residual, &[], &[]);
    let mut full = s.clone();
    full.splice(2..2, 5u16.to_le_bytes());
    let out = c.decode(&full, 2, 2).unwrap();
    assert_eq!(px(&out, 2, 1, 1), [1, 2, 3, 0xFF]);
    assert_eq!(c.glyph(5).unwrap().len(), 12);
    assert_eq!(c.expected_seq(), 0, "0xFF is followed by 0x00");
}

#[test]
fn residual_run_forms_with_long_lengths() {
    // Factor 2 form (0xFF then u16) and factor 3 form (0xFF 0xFFFF u32), 300 and 70000 pixels.
    let mut r = vec![9, 9, 9, 0xFF, 0x2C, 0x01];
    r.extend_from_slice(&[8, 8, 8, 0xFF, 0xFF, 0xFF, 0x70, 0x11, 0x01, 0x00]);
    let out = ClearCodec::new()
        .decode(&stream(0, 0, &r, &[], &[]), 370, 190)
        .unwrap();
    assert_eq!(px(&out, 370, 299, 0), [9, 9, 9, 0xFF]);
    assert_eq!(px(&out, 370, 300, 0), [8, 8, 8, 0xFF]);
    // 370 x 189 = 69930 < 70300: the second run overshoots.
    assert!(
        ClearCodec::new()
            .decode(&stream(0, 0, &r, &[], &[]), 370, 189)
            .is_err()
    );
}

#[test]
fn rejects_bad_input_without_panicking() {
    let ok = stream(0, 0, &[1, 2, 3, 4], &[], &[]);
    assert!(ClearCodec::new().decode(&ok, 2, 2).is_ok());
    let inv =
        |r: Result<Vec<u8>, Error>, what: &'static str| assert_eq!(r, Err(Error::Invalid(what)));
    inv(ClearCodec::new().decode(&ok, 0, 2), "clearcodec dimensions");
    let mut small = ClearCodec::new();
    small.set_max_pixels(3);
    inv(small.decode(&ok, 2, 2), "clearcodec dimensions");
    inv(at_seq(1).decode(&ok, 2, 2), "clearcodec seqNumber");
    // A run longer than the bitmap, and a zero run.
    inv(
        ClearCodec::new().decode(&ok, 1, 2),
        "residual runs exceed the bitmap",
    );
    inv(
        ClearCodec::new().decode(&stream(0, 0, &[1, 2, 3, 0], &[], &[]), 2, 2),
        "residual run length",
    );
    // GLYPH_HIT without GLYPH_INDEX; glyphIndex 4000 (0x0FA0); a glyph flag on 33 x 32 pixels.
    inv(
        ClearCodec::new().decode(&[0x02, 0x00], 2, 2),
        "GLYPH_HIT without GLYPH_INDEX",
    );
    inv(
        ClearCodec::new().decode(&[0x03, 0x00, 0xA0, 0x0F], 2, 2),
        "glyphIndex",
    );
    inv(
        ClearCodec::new().decode(&[0x03, 0x00, 0x00, 0x00], 33, 32),
        "glyph larger than 1024 pixels",
    );
    // Payload after a glyph hit, and octets after the composite payload.
    inv(
        ClearCodec::new().decode(&[0x03, 0x00, 0x00, 0x00, 0x00], 2, 2),
        "payload after a glyph hit",
    );
    let mut extra = ok.clone();
    extra.push(0);
    inv(
        ClearCodec::new().decode(&extra, 2, 2),
        "octets after the composite payload",
    );
    // A layer size that runs past the stream.
    let mut lie = ok.clone();
    lie[2] = 9;
    assert_eq!(ClearCodec::new().decode(&lie, 2, 2), Err(Error::Truncated));
    // Bands: outside the bitmap, and taller than 52.
    let band = |y_end: u8| vec![0, 0, 0, 0, 0, 0, y_end, 0, 0, 0, 0, 0x00, 0x00];
    inv(
        ClearCodec::new().decode(&stream(0, 0, &[], &band(5), &[]), 1, 2),
        "band outside the bitmap",
    );
    inv(
        ClearCodec::new().decode(&stream(0, 0, &[], &band(52), &[]), 1, 60),
        "band taller than 52 pixels",
    );
    // Subcodec: unknown id, raw of the wrong size, outside the bitmap.
    let sub = |id: u8, count: u8, w: u8| {
        let mut v = vec![0, 0, 0, 0, w, 0, 1, 0, count, 0, 0, 0, id];
        v.extend(core::iter::repeat_n(0, usize::from(count)));
        v
    };
    assert_eq!(
        ClearCodec::new().decode(&stream(0, 0, &[], &[], &sub(9, 3, 1)), 2, 2),
        Err(Error::Unsupported("clearcodec subCodecId"))
    );
    inv(
        ClearCodec::new().decode(&stream(0, 0, &[], &[], &sub(0, 7, 2)), 2, 2),
        "bitmapDataByteCount",
    );
    inv(
        ClearCodec::new().decode(&stream(0, 0, &[], &[], &sub(0, 3, 3)), 2, 2),
        "subcodec outside the bitmap",
    );
    inv(
        ClearCodec::new().decode(&stream(0, 0, &[], &[], &sub(0, 2, 1)), 2, 2),
        "raw subcodec size",
    );
}

#[test]
fn every_truncation_of_the_examples_is_an_error() {
    for cut in 0..EXAMPLE_2.len() {
        assert!(
            at_seq(13).decode(&EXAMPLE_2[..cut], 78, 17).is_err(),
            "example 2 cut {cut}"
        );
    }
    for cut in 0..EXAMPLE_4.len() {
        let mut c = at_seq(11);
        for i in [0x1146usize, 0x1147, 0x1148, 0x1149, 0x114a, 0x111b] {
            c.store_vbar(i, &[0; 45]).unwrap();
        }
        assert!(
            c.decode(&EXAMPLE_4[..cut], 7, 15).is_err(),
            "example 4 cut {cut}"
        );
    }
}

#[test]
fn random_input_never_panics() {
    let mut state = 0x1234_5678_u32;
    let mut next = move || {
        state = state.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
        u8::try_from(state >> 24).unwrap()
    };
    for round in 0..3000 {
        let len = usize::from(next() % 64);
        let mut buf: Vec<u8> = (0..len).map(|_| next()).collect();
        if round % 2 == 0 && buf.len() > 14 {
            // Plausible layer sizes so the layers are reached.
            buf[0] &= 0x04;
            buf[1] = 0;
            let rest = u32::try_from(buf.len() - 14).unwrap();
            buf[2..6].copy_from_slice(&(rest / 3).to_le_bytes());
            buf[6..10].copy_from_slice(&(rest / 3).to_le_bytes());
            buf[10..14].copy_from_slice(&(rest - 2 * (rest / 3)).to_le_bytes());
        }
        let _ = ClearCodec::new().decode(&buf, 8, 8);
    }
}

#[test]
fn short_vbar_miss_with_yoff_over_31_and_yon_over_15() {
    // DERIVED: band of 52 rows; miss with YOn 40, YOff 50 (6 bits: 50 = 0x32), ten pixels.
    let mut bands = vec![0, 0, 0, 0, 0, 0, 51, 0, 1, 2, 3];
    bands.extend_from_slice(&[40, 50]);
    for i in 0..10u8 {
        bands.extend_from_slice(&[i, i, i]);
    }
    let out = ClearCodec::new()
        .decode(&stream(0, 0, &[], &bands, &[]), 1, 52)
        .unwrap();
    assert_eq!(px(&out, 1, 0, 39), [1, 2, 3, 0xFF]);
    assert_eq!(px(&out, 1, 0, 40), [0, 0, 0, 0xFF]);
    assert_eq!(px(&out, 1, 0, 49), [9, 9, 9, 0xFF]);
    assert_eq!(px(&out, 1, 0, 50), [1, 2, 3, 0xFF]);
}

// ==== the encoder (`ClearEncoder`) ====
//
// Byte-exact checks use the four dumps of 4.1.1 above: each is decoded, and the decoded pixels are encoded again with
// the encoder in the state the dump implies (sequence number, seeded caches). The cache contents behind the
// hits are DERIVED (the specification does not show them), so those four are "the specification's bytes given
// derived cache contents". Everything else is a round trip through `ClearCodec::decode`.

use rdpkit::clearcodec::{
    Band, ClearEncoder, Composite, EncodeOptions, GLYPH_SLOTS, MAX_BAND_HEIGHT, SHORT_VBAR_SLOTS,
    SubCodec, SubRect, VBAR_SLOTS,
};
use rdpkit::nscodec;

fn bgra(bgr: &[u8]) -> Vec<u8> {
    bgr.chunks_exact(3)
        .flat_map(|p| [p[0], p[1], p[2], 0xFF])
        .collect()
}

fn opts() -> EncodeOptions {
    EncodeOptions::default()
}

/// Encode with `enc`, decode with `dec`, require the identity (alpha 0xFF), return the stream.
#[allow(clippy::trivially_copy_pass_by_ref)]
fn round_trip(
    enc: &mut ClearEncoder,
    dec: &mut ClearCodec,
    img: &[u8],
    w: u16,
    h: u16,
    c: &Composite,
    o: &EncodeOptions,
) -> Vec<u8> {
    let s = enc.encode(img, w, h, c, o).unwrap();
    let out = dec.decode(&s, w, h).unwrap();
    let want: Vec<u8> = img
        .chunks_exact(4)
        .flat_map(|p| [p[0], p[1], p[2], 0xFF])
        .collect();
    assert!(out == want, "decode(encode(x)) differs from x");
    assert_eq!(
        (enc.vbar_cursor(), enc.short_vbar_cursor(), enc.next_seq()),
        (
            dec.vbar_cursor(),
            dec.short_vbar_cursor(),
            dec.expected_seq()
        ),
        "mirror and decoder agree on cursors and sequence"
    );
    s
}

/// A pseudo-random BGR image with horizontal and vertical structure.
fn pic(w: usize, h: usize, seed: u32, colours: u32) -> Vec<u8> {
    let mut x = seed.wrapping_mul(2_654_435_761).wrapping_add(99);
    let mut out = Vec::with_capacity(w * h * 4);
    let mut cur = [0u8; 3];
    for i in 0..w * h {
        x = x.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
        if (x >> 24) % 3 == 0 || i < w {
            let v = (x >> 8) % colours;
            cur = [
                u8::try_from(v * 37 % 256).unwrap(),
                u8::try_from(v * 91 % 256).unwrap(),
                u8::try_from(v * 5 % 256).unwrap(),
            ];
        }
        out.extend_from_slice(&[cur[0], cur[1], cur[2], 0xFF]);
    }
    out
}

fn assert_same_caches(enc: &ClearEncoder, dec: &ClearCodec) {
    for i in 0..VBAR_SLOTS {
        assert!(enc.vbar(i) == dec.vbar(i), "v-bar slot {i}");
    }
    for i in [0usize, 1, 17, 120, 3999] {
        assert!(enc.glyph(i) == dec.glyph(i), "glyph slot {i}");
    }
}

// ---- byte-exact against the dumps of 4.1.1 ----

#[test]
fn encodes_example_1_glyph_hit_to_the_specification_bytes() {
    let glyph: Vec<u8> = (0..72u8)
        .flat_map(|i| [i, i.wrapping_add(1), i.wrapping_add(2)])
        .collect();
    let mut enc = ClearEncoder::new();
    enc.set_next_seq(195);
    enc.store_glyph(17, &glyph).unwrap();
    let o = EncodeOptions {
        glyph_index: Some(17),
        ..opts()
    };
    let s = enc
        .encode(&bgra(&glyph), 8, 9, &Composite::residual_only(), &o)
        .unwrap();
    assert_eq!(s, [0x03, 0xC3, 0x11, 0x00]);
    assert_eq!(enc.next_seq(), 196);
}

#[test]
fn encodes_example_2_rlex_subcodec_to_the_specification_bytes() {
    let mut dec = at_seq(13);
    let img = dec.decode(&EXAMPLE_2, 78, 17).unwrap();
    let mut enc = ClearEncoder::new();
    enc.set_next_seq(13);
    let c = Composite::subcodec_for(78, 17, SubCodec::Rlex);
    let s = enc.encode(&img, 78, 17, &c, &opts()).unwrap();
    assert!(s == EXAMPLE_2, "RLEX stream of 4.1.1.2");
}

#[test]
fn encodes_example_3_residual_and_vbar_hits_to_the_specification_bytes() {
    // Seeds keyed on the whole index so no two slots hold the same column (the dump's 9-pixel bars).
    let bar = |idx: usize| -> Vec<u8> {
        (0..9u8)
            .flat_map(|r| {
                [
                    u8::try_from(idx & 0xFF).unwrap(),
                    u8::try_from(idx >> 8).unwrap(),
                    r,
                ]
            })
            .collect()
    };
    let mut dec = at_seq(223);
    let mut enc = ClearEncoder::new();
    enc.set_next_seq(223);
    for k in 0..64 {
        let h = u16::from_le_bytes([EXAMPLE_3[39 + 2 * k], EXAMPLE_3[40 + 2 * k]]);
        let idx = usize::from(h & 0x7FFF);
        dec.store_vbar(idx, &bar(idx)).unwrap();
        enc.store_vbar(idx, &bar(idx)).unwrap();
    }
    let img = dec.decode(&EXAMPLE_3, 64, 24).unwrap();
    // The band of the dump: x 0..=63, rows 3..=11, background fe fe fe. The residual layer is the dump's
    // three runs because the band's pixels are "don't care" and join the 1,408-pixel run.
    let c = Composite {
        residual: true,
        bands: vec![Band {
            x_start: 0,
            x_end: 63,
            y_start: 3,
            y_end: 11,
            background: Some([0xFE; 3]),
        }],
        subcodecs: vec![],
    };
    let s = enc.encode(&img, 64, 24, &c, &opts()).unwrap();
    assert!(s == EXAMPLE_3, "stream of 4.1.1.3");
}

#[test]
fn encodes_example_4_short_vbar_miss_hits_and_glyph_to_the_specification_bytes() {
    let seeds = [0x1146usize, 0x1147, 0x1148, 0x1149, 0x114a, 0x111b];
    let bar = |n: u8| -> Vec<u8> { (0..15u8).flat_map(|r| [n, r, 0x80]).collect() };
    let mut dec = at_seq(11);
    let mut enc = ClearEncoder::new();
    enc.set_next_seq(11);
    for (n, idx) in seeds.into_iter().enumerate() {
        let n = u8::try_from(n).unwrap();
        dec.store_vbar(idx, &bar(n)).unwrap();
        enc.store_vbar(idx, &bar(n)).unwrap();
    }
    let img = dec.decode(&EXAMPLE_4, 7, 15).unwrap();
    let o = EncodeOptions {
        glyph_index: Some(120),
        trim_short_vbars: false,
        ..opts()
    };
    // The dump's band background is black (00 00 00); with the whole column sent as the Short V-Bar it does not
    // matter for the pixels, but it is a byte of the stream.
    let mut c = Composite::bands_for(7, 15);
    c.bands[0].background = Some([0, 0, 0]);
    let s = enc.encode(&img, 7, 15, &c, &o).unwrap();
    assert!(s == EXAMPLE_4, "stream of 4.1.1.4");
    // The mirror holds what the decoder holds afterwards.
    assert_eq!((enc.vbar_cursor(), enc.short_vbar_cursor()), (1, 1));
    assert_eq!(enc.glyph(120), dec.glyph(120));
    assert_eq!(enc.vbar(0).unwrap().len(), 45);
    // With trimming on, the same image sends the column without its white rows (a shorter miss).
    let mut enc2 = ClearEncoder::new();
    enc2.set_next_seq(11);
    for (n, idx) in seeds.into_iter().enumerate() {
        enc2.store_vbar(idx, &bar(u8::try_from(n).unwrap()))
            .unwrap();
    }
    let t = enc2
        .encode(&img, 7, 15, &Composite::bands_for(7, 15), &opts())
        .unwrap();
    assert!(t.len() < s.len());
    let mut dec2 = at_seq(11);
    for (n, idx) in seeds.into_iter().enumerate() {
        dec2.store_vbar(idx, &bar(u8::try_from(n).unwrap()))
            .unwrap();
    }
    assert!(dec2.decode(&t, 7, 15).unwrap() == img);
}

// ---- round trips, layer by layer ----

#[test]
fn residual_layer_round_trips_and_uses_every_run_length_form() {
    for (w, h) in [(1u16, 1u16), (3, 2), (17, 9), (64, 64)] {
        let img = pic(usize::from(w), usize::from(h), u32::from(w) + 5, 6);
        let (mut enc, mut dec) = (ClearEncoder::new(), ClearCodec::new());
        round_trip(
            &mut enc,
            &mut dec,
            &img,
            w,
            h,
            &Composite::residual_only(),
            &opts(),
        );
    }
    // 300 by 300 of one colour is a single run of 90,000 (the 32-bit form); a run of exactly 255 and of
    // 65,535 take the 16-bit and 32-bit forms at their boundaries.
    for (w, h, extra) in [
        (300u16, 300u16, 9usize),
        (255, 1, 4),
        (65_535 / 5, 5, 4),
        (254, 1, 4),
    ] {
        let n = usize::from(w) * usize::from(h);
        let img = bgra(&[7, 8, 9].repeat(n));
        let (mut enc, mut dec) = (ClearEncoder::new(), ClearCodec::new());
        let s = round_trip(
            &mut enc,
            &mut dec,
            &img,
            w,
            h,
            &Composite::residual_only(),
            &opts(),
        );
        // flags, seq, three counts, then B G R and the length factors.
        let factors = match n {
            0..=254 => 1,
            255..=65_534 => 3,
            _ => 7,
        };
        assert_eq!(s.len(), 14 + 3 + factors, "{n} pixels {extra}");
    }
}

#[test]
fn bands_round_trip_with_hits_and_the_mirror_tracks_the_decoder() {
    let (w, h) = (23u16, 120u16); // bands of 52, 52 and 16 rows
    let c = Composite::bands_for(w, h);
    assert_eq!(c.bands.len(), 3);
    assert!(
        c.bands
            .iter()
            .all(|b| usize::from(b.y_end - b.y_start) < MAX_BAND_HEIGHT)
    );
    let img = pic(usize::from(w), usize::from(h), 4, 5);
    let (mut enc, mut dec) = (ClearEncoder::new(), ClearCodec::new());
    let first = round_trip(&mut enc, &mut dec, &img, w, h, &c, &opts());
    assert_same_caches(&enc, &dec);
    // The same image again: every column is a V-Bar hit (two octets), nothing is stored.
    let cursors = (enc.vbar_cursor(), enc.short_vbar_cursor());
    let second = round_trip(&mut enc, &mut dec, &img, w, h, &c, &opts());
    assert_eq!((enc.vbar_cursor(), enc.short_vbar_cursor()), cursors);
    assert!(
        second.len() < first.len() / 2,
        "{} vs {}",
        second.len(),
        first.len()
    );
    // 14 header octets, then per band 11 + 2 per column.
    assert_eq!(second.len(), 14 + 3 * 11 + 2 * 3 * usize::from(w));
}

#[test]
fn short_vbars_are_reused_at_other_offsets_and_backgrounds() {
    // A 3-pixel pattern drawn at row 2 of one band and row 5 of another, over different backgrounds: the
    // second is a Short V-Bar hit (header 0x4000 | index, then YOn).
    let pattern = [[1u8, 2, 3], [4, 5, 6], [7, 8, 9]];
    let make = |bg: [u8; 3], top: usize| -> Vec<u8> {
        let mut px = Vec::new();
        for y in 0..10 {
            let c = if (top..top + 3).contains(&y) {
                pattern[y - top]
            } else {
                bg
            };
            px.extend_from_slice(&[c[0], c[1], c[2], 0xFF]);
        }
        px
    };
    let (mut enc, mut dec) = (ClearEncoder::new(), ClearCodec::new());
    let c = Composite::bands_for(1, 10);
    let a = round_trip(&mut enc, &mut dec, &make([50; 3], 2), 1, 10, &c, &opts());
    assert_eq!(
        a.len(),
        14 + 11 + 2 + 9,
        "a miss: header, bands header, 2 octets, 3 pixels"
    );
    assert_eq!(&a[25..27], &[2, 5], "YOn 2, YOff 5");
    let b = round_trip(&mut enc, &mut dec, &make([60; 3], 5), 1, 10, &c, &opts());
    // A Short V-Bar hit: 0x4000 | index 0, then YOn 5.
    assert_eq!(&b[25..28], &[0x00, 0x40, 5]);
    // The hit stored the composed V-Bar, so the cursors agree (asserted in round_trip) and the next
    // identical column is a V-Bar hit on slot 1.
    let c2 = round_trip(&mut enc, &mut dec, &make([60; 3], 5), 1, 10, &c, &opts());
    assert_eq!(&c2[25..27], &[0x01, 0x80]);
}

#[test]
fn a_column_of_background_is_an_empty_short_vbar() {
    let img = bgra(&[9, 9, 9].repeat(6));
    let (mut enc, mut dec) = (ClearEncoder::new(), ClearCodec::new());
    let s = round_trip(
        &mut enc,
        &mut dec,
        &img,
        1,
        6,
        &Composite::bands_for(1, 6),
        &opts(),
    );
    // YOn 0, YOff 0, no pixels.
    assert_eq!(&s[25..27], &[0, 0]);
}

#[test]
fn explicit_band_backgrounds_and_partial_bands_with_a_residual_underneath() {
    let (w, h) = (12u16, 30u16);
    let img = pic(usize::from(w), usize::from(h), 8, 3);
    let c = Composite {
        residual: true,
        bands: vec![
            Band {
                x_start: 2,
                x_end: 9,
                y_start: 4,
                y_end: 20,
                background: Some([1, 2, 3]),
            },
            Band {
                x_start: 0,
                x_end: 11,
                y_start: 25,
                y_end: 29,
                background: None,
            },
        ],
        subcodecs: vec![],
    };
    let (mut enc, mut dec) = (ClearEncoder::new(), ClearCodec::new());
    round_trip(&mut enc, &mut dec, &img, w, h, &c, &opts());
    assert_same_caches(&enc, &dec);
}

#[test]
fn subcodec_layers_round_trip() {
    let (w, h) = (20u16, 12u16);
    let img = pic(usize::from(w), usize::from(h), 21, 4);
    for codec in [SubCodec::Raw, SubCodec::Rlex] {
        let c = Composite::subcodec_for(w, h, codec);
        let (mut enc, mut dec) = (ClearEncoder::new(), ClearCodec::new());
        let s = round_trip(&mut enc, &mut dec, &img, w, h, &c, &opts());
        // id of the first subcodec rectangle: flags, seq, three counts, x y w h, count, id.
        let id = s[14 + 12];
        assert_eq!(id, if codec == SubCodec::Raw { 0 } else { 2 });
        assert!(
            codec == SubCodec::Raw || s.len() < 14 + 13 + 3 * 240,
            "four colours compress"
        );
    }
    // Lossless NSCodec: grey pixels at every level are exact.
    let grey: Vec<u8> = (0..240usize)
        .flat_map(|i| {
            let v = u8::try_from(i * 7 % 256).unwrap();
            [v, v, v, 0xFF]
        })
        .collect();
    let ns = SubCodec::NsCodec(nscodec::EncodeParams {
        color_loss_level: 2,
        chroma_subsampling: true,
        alpha: true,
    });
    let c = Composite::subcodec_for(w, h, ns);
    let (mut enc, mut dec) = (ClearEncoder::new(), ClearCodec::new());
    let s = round_trip(&mut enc, &mut dec, &grey, w, h, &c, &opts());
    assert_eq!(s[14 + 12], 1, "NSCodec subcodec id");
    // The alpha plane is never carried: AlphaPlaneByteCount (header octets 12..16) is zero.
    assert_eq!(&s[14 + 13 + 12..14 + 13 + 16], &[0, 0, 0, 0]);
}

#[test]
fn subcodec_falls_back_to_raw_when_it_cannot_help() {
    // More than 127 colours: RLEX is impossible.
    let img: Vec<u8> = (0..200usize)
        .flat_map(|i| {
            [
                u8::try_from(i).unwrap(),
                u8::try_from(i / 2 + 1).unwrap(),
                9,
                0xFF,
            ]
        })
        .collect();
    let c = Composite::subcodec_for(20, 10, SubCodec::Rlex);
    let (mut enc, mut dec) = (ClearEncoder::new(), ClearCodec::new());
    let s = round_trip(&mut enc, &mut dec, &img, 20, 10, &c, &opts());
    assert_eq!(s[14 + 12], 0);
    // A single pixel: RLEX (1 + 3 + 2 octets) would exceed 3 * 1 * 1, which bitmapDataByteCount MUST NOT.
    let one = [1u8, 2, 3, 0xFF];
    let (mut enc, mut dec) = (ClearEncoder::new(), ClearCodec::new());
    let s = round_trip(
        &mut enc,
        &mut dec,
        &one,
        1,
        1,
        &Composite::subcodec_for(1, 1, SubCodec::Rlex),
        &opts(),
    );
    assert_eq!(s[14 + 12], 0);
    // NSCodec's 20-octet header makes a small rectangle larger than raw.
    let ns = SubCodec::NsCodec(nscodec::EncodeParams {
        color_loss_level: 1,
        chroma_subsampling: false,
        alpha: false,
    });
    let (mut enc, mut dec) = (ClearEncoder::new(), ClearCodec::new());
    let s = round_trip(
        &mut enc,
        &mut dec,
        &one,
        1,
        1,
        &Composite::subcodec_for(1, 1, ns),
        &opts(),
    );
    assert_eq!(s[14 + 12], 0);
}

#[test]
fn rlex_uses_suites_and_every_palette_size() {
    // 0 1 2 3 4 5 then 5 5 5: one suite then a run; a palette of one entry; 127 entries.
    let seq: Vec<u8> = [0u8, 1, 2, 3, 4, 5, 5, 5, 5]
        .iter()
        .flat_map(|&v| [v, 0, 0, 0xFF])
        .collect();
    let c = Composite::subcodec_for(9, 1, SubCodec::Rlex);
    let (mut enc, mut dec) = (ClearEncoder::new(), ClearCodec::new());
    let s = round_trip(&mut enc, &mut dec, &seq, 9, 1, &c, &opts());
    // count 6, palette 18 octets, then a segment (stop 5, depth 5: run 0) and one more for the three extra 5s.
    assert_eq!(s[14 + 13], 6);
    let seg = &s[14 + 13 + 1 + 18..];
    assert_eq!(seg, [5 | (5 << 3), 0, 5, 2]);
    // 127 colours, each twice, in rectangles wide enough for RLEX to win.
    let many: Vec<u8> = (0..127u8)
        .flat_map(|v| [v, v, 7, 0xFF, v, v, 7, 0xFF])
        .collect();
    let c = Composite::subcodec_for(254, 1, SubCodec::Rlex);
    let (mut enc, mut dec) = (ClearEncoder::new(), ClearCodec::new());
    let s = round_trip(&mut enc, &mut dec, &many, 254, 1, &c, &opts());
    assert_eq!(s[14 + 12], 2);
    assert_eq!(s[14 + 13], 127);
    // One colour: one segment, any rectangle.
    let flat = bgra(&[5, 5, 5].repeat(40));
    let c = Composite::subcodec_for(8, 5, SubCodec::Rlex);
    let (mut enc, mut dec) = (ClearEncoder::new(), ClearCodec::new());
    let s = round_trip(&mut enc, &mut dec, &flat, 8, 5, &c, &opts());
    assert_eq!(s[14 + 13..], [1, 5, 5, 5, 0, 39]);
}

#[test]
fn all_three_layers_compose_in_the_decoders_order() {
    let (w, h) = (30u16, 20u16);
    let img = pic(usize::from(w), usize::from(h), 5, 5);
    let c = Composite {
        residual: true,
        bands: vec![Band {
            x_start: 5,
            x_end: 24,
            y_start: 2,
            y_end: 12,
            background: None,
        }],
        subcodecs: vec![
            SubRect {
                x: 20,
                y: 8,
                width: 10,
                height: 12,
                codec: SubCodec::Raw,
            },
            SubRect {
                x: 0,
                y: 14,
                width: 12,
                height: 6,
                codec: SubCodec::Rlex,
            },
        ],
    };
    let (mut enc, mut dec) = (ClearEncoder::new(), ClearCodec::new());
    let s = round_trip(&mut enc, &mut dec, &img, w, h, &c, &opts());
    // All three layer byte counts are non-zero.
    let counts: Vec<u32> = (0..3)
        .map(|i| u32::from_le_bytes(s[2 + 4 * i..6 + 4 * i].try_into().unwrap()))
        .collect();
    assert!(counts.iter().all(|&n| n > 0), "{counts:?}");
}

#[test]
fn a_composite_must_cover_every_pixel_and_fit_the_bitmap() {
    let img = bgra(&[1, 2, 3].repeat(16));
    let mut enc = ClearEncoder::new();
    let run = |enc: &mut ClearEncoder, c: &Composite| enc.encode(&img, 4, 4, c, &opts());
    let bad = Error::Invalid("clearcodec composite leaves pixels uncovered");
    assert_eq!(run(&mut enc, &Composite::default()), Err(bad));
    let half = Composite::subcodec_for(4, 2, SubCodec::Raw);
    assert_eq!(run(&mut enc, &half), Err(bad));
    for b in [
        Band {
            x_start: 3,
            x_end: 2,
            y_start: 0,
            y_end: 0,
            background: None,
        },
        Band {
            x_start: 0,
            x_end: 4,
            y_start: 0,
            y_end: 0,
            background: None,
        },
        Band {
            x_start: 0,
            x_end: 0,
            y_start: 0,
            y_end: 4,
            background: None,
        },
    ] {
        let c = Composite {
            residual: true,
            bands: vec![b],
            subcodecs: vec![],
        };
        assert_eq!(run(&mut enc, &c), Err(Error::Invalid("clearcodec band")));
    }
    let tall = Composite::bands_for(1, 53);
    let big = bgra(&[0, 0, 0].repeat(53));
    let c = Composite {
        residual: true,
        bands: vec![Band {
            x_start: 0,
            x_end: 0,
            y_start: 0,
            y_end: 52,
            background: None,
        }],
        subcodecs: vec![],
    };
    assert_eq!(
        enc.encode(&big, 1, 53, &c, &opts()),
        Err(Error::Invalid("clearcodec band"))
    );
    assert_eq!(tall.bands.len(), 2, "bands_for splits at 52 rows");
    for r in [
        SubRect {
            x: 0,
            y: 0,
            width: 0,
            height: 1,
            codec: SubCodec::Raw,
        },
        SubRect {
            x: 3,
            y: 0,
            width: 2,
            height: 1,
            codec: SubCodec::Raw,
        },
        SubRect {
            x: 0,
            y: 3,
            width: 1,
            height: 2,
            codec: SubCodec::Raw,
        },
    ] {
        let c = Composite {
            residual: true,
            bands: vec![],
            subcodecs: vec![r],
        };
        assert_eq!(
            run(&mut enc, &c),
            Err(Error::Invalid("clearcodec subcodec rectangle"))
        );
    }
    // An invalid NSCodec parameter is the caller's error, not a silent fallback.
    let ns = SubCodec::NsCodec(nscodec::EncodeParams {
        color_loss_level: 0,
        chroma_subsampling: false,
        alpha: false,
    });
    assert!(matches!(
        run(&mut enc, &Composite::subcodec_for(4, 4, ns)),
        Err(Error::Invalid(_))
    ));
}

// ---- glyphs, sequence numbers, caches ----

#[test]
fn glyphs_are_stored_hit_and_replaced_like_the_decoder() {
    let a = pic(8, 8, 1, 4);
    let b = pic(8, 8, 2, 4);
    let o = EncodeOptions {
        glyph_index: Some(33),
        ..opts()
    };
    let (mut enc, mut dec) = (ClearEncoder::new(), ClearCodec::new());
    let c = Composite::residual_only();
    let first = round_trip(&mut enc, &mut dec, &a, 8, 8, &c, &o);
    assert_eq!(first[0], 0x01);
    assert_eq!(&first[2..4], &[33, 0]);
    // Same bitmap: a hit, four octets, flags 0x03.
    let hit = round_trip(&mut enc, &mut dec, &a, 8, 8, &c, &o);
    assert_eq!(hit, [0x03, 1, 33, 0]);
    // A different bitmap in the slot is sent in full and replaces it; then it hits.
    let miss = round_trip(&mut enc, &mut dec, &b, 8, 8, &c, &o);
    assert_eq!(miss[0], 0x01);
    let hit = round_trip(&mut enc, &mut dec, &b, 8, 8, &c, &o);
    assert_eq!(hit[0], 0x03);
    assert_same_caches(&enc, &dec);
    // The same area in another shape does not hit: the decoder holds the linear pixels, so a 16 by 4 image
    // equal to the slot's pixels would; the encoder compares the pixels, as the decoder does.
    let lin = round_trip(&mut enc, &mut dec, &b, 16, 4, &c, &o);
    assert_eq!(lin[0], 0x03);
}

#[test]
fn glyph_limits() {
    let mut enc = ClearEncoder::new();
    let small = pic(4, 4, 1, 3);
    let c = Composite::residual_only();
    for i in [4000u16, u16::MAX] {
        let o = EncodeOptions {
            glyph_index: Some(i),
            ..opts()
        };
        assert_eq!(
            enc.encode(&small, 4, 4, &c, &o),
            Err(Error::Invalid("clearcodec glyph index"))
        );
    }
    // 1,024 pixels is the most a glyph may have; 1,025 is refused, 1,024 is accepted.
    let o = EncodeOptions {
        glyph_index: Some(3999),
        ..opts()
    };
    let ok = pic(32, 32, 1, 3);
    assert!(enc.encode(&ok, 32, 32, &c, &o).is_ok());
    let over = pic(1025, 1, 1, 3);
    assert_eq!(
        enc.encode(&over, 1025, 1, &c, &o),
        Err(Error::Invalid("clearcodec glyph index"))
    );
    assert_eq!(GLYPH_SLOTS, 4000);
}

#[test]
fn sequence_numbers_start_at_zero_and_wrap() {
    let img = pic(3, 3, 1, 3);
    let (mut enc, mut dec) = (ClearEncoder::new(), ClearCodec::new());
    dec.set_strict_start(true);
    for i in 0..300usize {
        let s = round_trip(
            &mut enc,
            &mut dec,
            &img,
            3,
            3,
            &Composite::residual_only(),
            &opts(),
        );
        assert_eq!(usize::from(s[1]), i % 256);
    }
}

#[test]
fn the_caches_wrap_and_stay_in_step_with_the_decoder() {
    // 170 images of 200 columns of 4 pixels: 34,000 V-Bars, past the 32,768 slots. Columns are
    // pseudo-random so they do not hit; the cursors wrap in both.
    let (mut enc, mut dec) = (ClearEncoder::new(), ClearCodec::new());
    let c = Composite::bands_for(200, 4);
    let mut keep = Vec::new();
    let mut stored = 0usize;
    for k in 0..170u32 {
        let img = pic(200, 4, k + 1000, 250);
        let before = enc.vbar_cursor();
        round_trip(&mut enc, &mut dec, &img, 200, 4, &c, &opts());
        stored += (enc.vbar_cursor() + VBAR_SLOTS - before) % VBAR_SLOTS;
        if k == 0 || k == 169 {
            keep.push(img);
        }
    }
    assert!(
        stored > VBAR_SLOTS,
        "the V-Bar cursor wrapped ({stored} stored)"
    );
    assert!(enc.short_vbar_cursor() < SHORT_VBAR_SLOTS);
    assert_same_caches(&enc, &dec);
    // The oldest image's columns were overwritten; the encoder must not claim hits on stale slots.
    round_trip(&mut enc, &mut dec, &keep[0], 200, 4, &c, &opts());
    round_trip(&mut enc, &mut dec, &keep[1], 200, 4, &c, &opts());
}

#[test]
fn reset_caches_rewinds_both_cursors_in_both_directions() {
    let (mut enc, mut dec) = (ClearEncoder::new(), ClearCodec::new());
    let img = pic(10, 4, 3, 6);
    let c = Composite::bands_for(10, 4);
    round_trip(&mut enc, &mut dec, &img, 10, 4, &c, &opts());
    assert!(enc.vbar_cursor() > 0);
    let o = EncodeOptions {
        reset_caches: true,
        ..opts()
    };
    let img2 = pic(10, 4, 9, 6);
    let s = round_trip(&mut enc, &mut dec, &img2, 10, 4, &c, &o);
    assert_eq!(s[0] & 0x04, 0x04);
    assert!(enc.vbar_cursor() <= 10);
    assert_same_caches(&enc, &dec);
}

#[test]
fn the_encoder_is_deterministic_bounded_and_changes_nothing_on_error() {
    let img = pic(16, 16, 5, 7);
    let c = Composite {
        residual: true,
        bands: Composite::bands_for(16, 16).bands,
        subcodecs: vec![],
    };
    let a = ClearEncoder::new()
        .encode(&img, 16, 16, &c, &opts())
        .unwrap();
    let b = ClearEncoder::new()
        .encode(&img, 16, 16, &c, &opts())
        .unwrap();
    assert!(a == b);
    // Alpha of the input is ignored.
    let mut noisy = img.clone();
    for p in noisy.chunks_exact_mut(4) {
        p[3] = 0x12;
    }
    assert!(
        ClearEncoder::new()
            .encode(&noisy, 16, 16, &c, &opts())
            .unwrap()
            == a
    );
    // Errors: sizes, buffer length, cap.
    let mut enc = ClearEncoder::new();
    assert_eq!(
        enc.encode(&img, 0, 16, &c, &opts()),
        Err(Error::Invalid("clearcodec dimensions"))
    );
    assert_eq!(
        enc.encode(&img[1..], 16, 16, &c, &opts()),
        Err(Error::Invalid("clearcodec pixel buffer length"))
    );
    enc.set_max_pixels(255);
    assert_eq!(
        enc.encode(&img, 16, 16, &c, &opts()),
        Err(Error::Invalid("clearcodec dimensions"))
    );
    assert_eq!(
        ClearEncoder::new().encode(&[], u16::MAX, u16::MAX, &c, &opts()),
        Err(Error::Invalid("clearcodec dimensions"))
    );
    // A failed call leaves the sequence number and the cursors alone.
    let mut enc = ClearEncoder::new();
    enc.encode(&img, 16, 16, &c, &opts()).unwrap();
    let before = (enc.next_seq(), enc.vbar_cursor(), enc.short_vbar_cursor());
    let o = EncodeOptions {
        reset_caches: true,
        ..opts()
    };
    assert!(enc.encode(&img, 16, 16, &Composite::default(), &o).is_err());
    assert_eq!(
        (enc.next_seq(), enc.vbar_cursor(), enc.short_vbar_cursor()),
        before
    );
}

#[test]
fn encoder_store_hooks_validate_like_the_decoders() {
    let mut enc = ClearEncoder::new();
    assert!(enc.store_vbar(VBAR_SLOTS, &[0; 3]).is_err());
    assert!(enc.store_vbar(0, &[0; 4]).is_err());
    assert!(enc.store_glyph(GLYPH_SLOTS, &[0; 3]).is_err());
    assert!(enc.store_glyph(0, &[0; 2]).is_err());
    enc.store_vbar(5, &[1, 2, 3]).unwrap();
    assert_eq!(enc.vbar(5), Some(&[1u8, 2, 3][..]));
    assert_eq!(enc.vbar(6), None);
    assert_eq!(enc.glyph(4000), None);
}

/// Random bands, rectangles and options over small images: every call is an error or a stream the decoder
/// reproduces; nothing panics.
#[test]
fn random_composites_never_panic_and_round_trip_when_accepted() {
    let mut x = 0x1234_5678u32;
    let mut next = move |m: u32| {
        x = x.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
        (x >> 8) % m
    };
    let (mut enc, mut dec) = (ClearEncoder::new(), ClearCodec::new());
    let mut accepted = 0;
    for round in 0..2000u32 {
        let (w, h) = (
            u16::try_from(next(12)).unwrap(),
            u16::try_from(next(9)).unwrap(),
        );
        let img = pic(usize::from(w), usize::from(h), round, 1 + next(5));
        let mut c = Composite {
            residual: next(2) == 0,
            ..Composite::default()
        };
        for _ in 0..next(3) {
            c.bands.push(Band {
                x_start: u16::try_from(next(6)).unwrap(),
                x_end: u16::try_from(next(12)).unwrap(),
                y_start: u16::try_from(next(4)).unwrap(),
                y_end: u16::try_from(next(9)).unwrap(),
                background: (next(2) == 0).then_some([1, 2, 3]),
            });
        }
        for _ in 0..next(3) {
            c.subcodecs.push(SubRect {
                x: u16::try_from(next(6)).unwrap(),
                y: u16::try_from(next(4)).unwrap(),
                width: u16::try_from(next(8)).unwrap(),
                height: u16::try_from(next(6)).unwrap(),
                codec: [SubCodec::Raw, SubCodec::Rlex][usize::try_from(next(2)).unwrap()],
            });
        }
        let o = EncodeOptions {
            glyph_index: (next(3) == 0).then(|| u16::try_from(next(4)).unwrap()),
            reset_caches: next(5) == 0,
            trim_short_vbars: next(2) == 0,
        };
        let snapshot = enc.clone();
        match enc.encode(&img, w, h, &c, &o) {
            Ok(s) => {
                accepted += 1;
                let out = dec.decode(&s, w, h).unwrap();
                let want: Vec<u8> = img
                    .chunks_exact(4)
                    .flat_map(|p| [p[0], p[1], p[2], 0xFF])
                    .collect();
                assert!(out == want, "round {round}");
                assert_eq!(enc.next_seq(), dec.expected_seq());
            }
            Err(_) => assert_eq!(enc.next_seq(), snapshot.next_seq()),
        }
    }
    assert!(accepted > 30, "only {accepted} accepted");
}

/// A lossy `NSCodec` rectangle changes what the decoder reconstructs, so the glyph the encoder remembers must be
/// the reconstruction, not the source: the same image sent again is a glyph hit, and both sides hold the same slot.
#[test]
fn a_lossy_nscodec_glyph_is_remembered_as_the_decoder_reconstructed_it() {
    let (w, h) = (16u16, 16u16);
    // Strongly coloured pixels lose chroma bits at level 4.
    let img: Vec<u8> = (0..256usize)
        .flat_map(|i| {
            [
                u8::try_from(30 + i % 7 * 11).unwrap(),
                u8::try_from(200 - i % 5 * 13).unwrap(),
                u8::try_from(90 + i / 16 * 9).unwrap(),
                0xFF,
            ]
        })
        .collect();
    let ns = SubCodec::NsCodec(nscodec::EncodeParams {
        color_loss_level: 4,
        chroma_subsampling: true,
        alpha: false,
    });
    let c = Composite::subcodec_for(w, h, ns);
    let o = EncodeOptions {
        glyph_index: Some(5),
        ..opts()
    };
    let (mut enc, mut dec) = (ClearEncoder::new(), ClearCodec::new());
    let s = enc.encode(&img, w, h, &c, &o).unwrap();
    assert_eq!(
        s[14 + 12 + 2],
        1,
        "NSCodec subcodec id (after the glyph index)"
    );
    let out = dec.decode(&s, w, h).unwrap();
    assert_ne!(out, img, "the chosen level is lossy for this image");
    assert_eq!(enc.glyph(5), dec.glyph(5));
    // The decoder's reconstruction stays near the source (chroma loses 4 bits and is averaged).
    for (a, b) in img.chunks_exact(4).zip(out.chunks_exact(4)) {
        for k in 0..3 {
            assert!(a[k].abs_diff(b[k]) <= 80, "{a:?} vs {b:?}");
        }
    }
    // Sending the source again hits the slot only if the mirror kept the reconstruction; the hit and the
    // full stream decode to the same pixels.
    let again = enc.encode(&img, w, h, &c, &o).unwrap();
    assert_eq!(again, [0x03, 1, 5, 0]);
    assert_eq!(dec.decode(&again, w, h).unwrap(), out);
}

/// The band background is the most frequent colour; among equal counts the smallest B, G, R value, so the
/// choice does not depend on scan order.
#[test]
fn band_background_ties_take_the_smallest_colour() {
    let img = [4u8, 5, 6, 0xFF, 1, 2, 3, 0xFF];
    let mut enc = ClearEncoder::new();
    let s = enc
        .encode(&img, 1, 2, &Composite::bands_for(1, 2), &opts())
        .unwrap();
    // flags, seq, three counts, then xStart, xEnd, yStart, yEnd (8 octets) and the background.
    assert_eq!(&s[22..25], &[1, 2, 3]);
}

/// Encoder streams accepted by a real client (a `Screen` fed by a real server): needs a live peer.
#[test]
#[ignore = "not implemented: needs a live peer"]
fn encoder_streams_are_accepted_by_a_real_client_clearcodec() {}
