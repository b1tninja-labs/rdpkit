//! `ClearCodec`. The streams of examples 1 to 4 are the verbatim dumps of MS-RDPEGFX 4.1.1.1 to 4.1.1.4.
//! Examples 1, 3 and 4 hit caches "initialised by a previous packet" that the specification does not
//! show; those cache contents are DERIVED (marked) and only the positions come from the dump. Vectors
//! marked DERIVED are built by hand from the field tables of 2.2.4.1.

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
