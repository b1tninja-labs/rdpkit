//! Row `rdp.screenshot`, first half: framebuffer reconstruction from display updates.
//!
//! MS-RDPBCGR section 4 holds no Bitmap Update dump, and the pseudo-code of 3.1.9 comes with no
//! worked example, and there is no recorded real-server session here. MS-RDPEGDI 4.2.1 and 4.2.2
//! do hold two verbatim Interleaved RLE vectors, used at the end of this file. The other updates
//! below are built by hand from the layouts of 2.2.9.1.1.3.1.2.x and the order
//! semantics of 2.2.9.1.1.3.1.2.4, and the expected pixels were worked out on paper from the
//! pseudo-code in 3.1.9, not produced by running the decoder. The test covers: the update parser,
//! uncompressed bottom-up rows with padding, every standard RLE order family, the first-line
//! rules, back-to-back background runs, headerless streams, and multi-update sequencing at 16 bpp,
//! plus 32 bpp uncompressed. It does not show interoperability with a real server.

// Test vectors are a few octets long; the casts from small lengths cannot truncate.
#![allow(
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss,
    clippy::cast_lossless,
    clippy::unreadable_literal
)]

use rdpkit::Error;
use rdpkit::display::{
    BITMAP_COMPRESSION, Framebuffer, NO_BITMAP_COMPRESSION_HDR, parse_bitmap_update,
};

struct Rect {
    left: u16,
    top: u16,
    w: u16,
    h: u16,
    bpp: u16,
    flags: u16,
    data: Vec<u8>,
}

fn update(rects: &[Rect]) -> Vec<u8> {
    let mut v = vec![1, 0];
    v.extend((rects.len() as u16).to_le_bytes());
    for r in rects {
        for x in [
            r.left,
            r.top,
            r.left + r.w - 1,
            r.top + r.h - 1,
            r.w,
            r.h,
            r.bpp,
            r.flags,
            r.data.len() as u16,
        ] {
            v.extend(x.to_le_bytes());
        }
        v.extend(&r.data);
    }
    v
}

fn px16(p: &[u16]) -> Vec<u8> {
    p.iter().flat_map(|x| x.to_le_bytes()).collect()
}

/// A `TS_CD_HEADER` followed by the stream.
fn with_header(stream: &[u8], width: u16, height: u16, bpp_bytes: u16) -> Vec<u8> {
    let mut v = vec![0, 0];
    v.extend((stream.len() as u16).to_le_bytes());
    v.extend(width.to_le_bytes());
    v.extend((width * height * bpp_bytes).to_le_bytes());
    v.extend(stream);
    v
}

/// Rect 1: 4x4 at (0,0), 16 bpp, stream rows s0 (bottom) to s3 (top).
///  s0: color run x2 of 1111, lite dithered run 1 pair 2222/3333
///  s1: bg run 2, lite set-fg run 2 with fg 00F0
///  s2,s3: lite set-fg fgbg image of 8 pixels, fg 0001, mask A5
fn rect1() -> Rect {
    let mut s = vec![0x62];
    s.extend(px16(&[0x1111]));
    s.push(0xE1);
    s.extend(px16(&[0x2222, 0x3333]));
    s.push(0x02);
    s.push(0xC2);
    s.extend(px16(&[0x00F0]));
    s.push(0xD1);
    s.extend(px16(&[0x0001]));
    s.push(0xA5);
    Rect {
        left: 0,
        top: 0,
        w: 4,
        h: 4,
        bpp: 16,
        flags: BITMAP_COMPRESSION,
        data: with_header(&s, 4, 4, 2),
    }
}

const RECT1_STREAM_ROWS: [[u16; 4]; 4] = [
    [0x1111, 0x1111, 0x2222, 0x3333],
    [0x1111, 0x1111, 0x22D2, 0x33C3],
    [0x1110, 0x1111, 0x22D3, 0x33C3],
    [0x1110, 0x1110, 0x22D3, 0x33C2],
];

/// Rect 2: 4x2 at (8,0), 16 bpp.
///  s0: regular color image of 4 pixels
///  s1: white, black, bg run 1, bg run 1 (the second inserts a foreground pixel)
fn rect2() -> Rect {
    let mut s = vec![0x84];
    s.extend(px16(&[0x0100, 0x0200, 0x0300, 0x0400]));
    s.extend([0xFD, 0xFE, 0x01, 0x01]);
    Rect {
        left: 8,
        top: 0,
        w: 4,
        h: 2,
        bpp: 16,
        flags: BITMAP_COMPRESSION,
        data: with_header(&s, 4, 2, 2),
    }
}

const RECT2_STREAM_ROWS: [[u16; 4]; 2] = [
    [0x0100, 0x0200, 0x0300, 0x0400],
    [0xFFFF, 0x0000, 0x0300, 0xFBFF],
];

/// Rect 3: 8x2 at (0,6), 16 bpp, no compression header.
///  s0: `MEGA_MEGA` color run of 8 pixels of 1234
///  s1: special order 1 (mask 03, initial foreground white)
fn rect3() -> Rect {
    let mut s = vec![0xF3, 8, 0];
    s.extend(px16(&[0x1234]));
    s.push(0xF9);
    Rect {
        left: 0,
        top: 6,
        w: 8,
        h: 2,
        bpp: 16,
        flags: BITMAP_COMPRESSION | NO_BITMAP_COMPRESSION_HDR,
        data: s,
    }
}

const RECT3_STREAM_ROWS: [[u16; 8]; 2] = [
    [0x1234; 8],
    [
        0xEDCB, 0xEDCB, 0x1234, 0x1234, 0x1234, 0x1234, 0x1234, 0x1234,
    ],
];

/// Rect 4: 3x2 at (12,4), uncompressed 16 bpp; a 6-octet row is padded to 8. Bottom row first.
fn rect4() -> Rect {
    let mut d = px16(&[0xA1, 0xA2, 0xA3, 0xDEAD]);
    d.extend(px16(&[0xB1, 0xB2, 0xB3, 0xBEEF]));
    Rect {
        left: 12,
        top: 4,
        w: 3,
        h: 2,
        bpp: 16,
        flags: 0,
        data: d,
    }
}

#[test]
fn framebuffer_matches_hand_built_screen() {
    // Expected screen, top-down, built independently of the decoder.
    let mut expect = vec![[0u16; 16]; 8];
    for (i, row) in RECT1_STREAM_ROWS.iter().enumerate() {
        expect[3 - i][..4].copy_from_slice(row);
    }
    for (i, row) in RECT2_STREAM_ROWS.iter().enumerate() {
        expect[1 - i][8..12].copy_from_slice(row);
    }
    for (i, row) in RECT3_STREAM_ROWS.iter().enumerate() {
        expect[6 + 1 - i][..8].copy_from_slice(row);
    }
    expect[4][12..15].copy_from_slice(&[0xB1, 0xB2, 0xB3]);
    expect[5][12..15].copy_from_slice(&[0xA1, 0xA2, 0xA3]);

    let mut fb = Framebuffer::new(16, 8, 16).unwrap();
    // A session: two updates, the first with two rectangles.
    assert_eq!(fb.apply_bitmap_update(&update(&[rect1(), rect2()])), Ok(2));
    assert_eq!(fb.apply_bitmap_update(&update(&[rect3(), rect4()])), Ok(2));

    for (y, row) in expect.iter().enumerate() {
        for (x, &p) in row.iter().enumerate() {
            assert_eq!(
                fb.pixel(x as u16, y as u16),
                Some(u32::from(p)),
                "pixel ({x},{y})"
            );
        }
    }
    assert_eq!(fb.pixel(16, 0), None);
    let flat: Vec<u8> = expect
        .iter()
        .flatten()
        .flat_map(|p| p.to_le_bytes())
        .collect();
    assert_eq!(fb.as_bytes(), flat.as_slice());
}

#[test]
fn uncompressed_32bpp_and_parser() {
    let mut fb = Framebuffer::new(4, 2, 32).unwrap();
    let mut d = vec![];
    for p in [0x0000_0011u32, 0x0000_0022] {
        d.extend(p.to_le_bytes());
    }
    for p in [0x0033_4455u32, 0x0066_7788] {
        d.extend(p.to_le_bytes());
    }
    let u = update(&[Rect {
        left: 1,
        top: 0,
        w: 2,
        h: 2,
        bpp: 32,
        flags: 0,
        data: d,
    }]);
    let rects = parse_bitmap_update(&u).unwrap();
    assert_eq!(
        (rects.len(), rects[0].dest_right, rects[0].dest_bottom),
        (1, 2, 1)
    );
    fb.apply_bitmap_update(&u).unwrap();
    assert_eq!(fb.pixel(1, 0), Some(0x0033_4455));
    assert_eq!(fb.pixel(2, 0), Some(0x0066_7788));
    assert_eq!(fb.pixel(1, 1), Some(0x11));
    assert_eq!(fb.pixel(2, 1), Some(0x22));
    assert_eq!(fb.pixel(0, 0), Some(0));
}

#[test]
fn rejects_bad_updates_without_writing() {
    let mut fb = Framebuffer::new(16, 8, 16).unwrap();
    let before = fb.clone();
    let good = rect4();
    // A bad second rectangle must leave the framebuffer untouched.
    let mut bad = rect4();
    bad.data.pop();
    assert_eq!(
        fb.apply_bitmap_update(&update(&[good, bad])),
        Err(Error::Invalid("uncompressed bitmap length"))
    );
    assert_eq!(fb, before);

    let u = update(&[rect1()]);
    assert_eq!(
        fb.apply_bitmap_update(&u[..u.len() - 1]),
        Err(Error::Truncated)
    );
    let mut wrong_type = u.clone();
    wrong_type[0] = 2;
    assert_eq!(
        fb.apply_bitmap_update(&wrong_type),
        Err(Error::Invalid("bitmap update type"))
    );
    let mut trailing = u.clone();
    trailing.push(0);
    assert!(fb.apply_bitmap_update(&trailing).is_err());

    // Outside the framebuffer, wrong depth, compressed 32 bpp, 8 bpp.
    let mut off = rect4();
    off.left = 14;
    assert_eq!(
        fb.apply_bitmap_update(&update(&[off])),
        Err(Error::Invalid("bitmap outside the framebuffer"))
    );
    let mut deep = rect4();
    deep.bpp = 24;
    assert!(matches!(
        fb.apply_bitmap_update(&update(&[deep])),
        Err(Error::Unsupported(_))
    ));
    let mut fb32 = Framebuffer::new(16, 8, 32).unwrap();
    let mut c32 = rect4();
    c32.bpp = 32;
    c32.flags = BITMAP_COMPRESSION;
    // Compressed 32 bpp is the planar codec now: rect4's uncompressed octets are not a valid
    // compressed header (cbCompFirstRowSize MUST be 0).
    assert_eq!(
        fb32.apply_bitmap_update(&update(&[c32])),
        Err(Error::Invalid("cbCompFirstRowSize"))
    );
    // 8 bpp framebuffers exist now; a depth that is not in the spec's list does not.
    assert!(Framebuffer::new(4, 4, 8).is_ok());
    assert!(Framebuffer::new(4, 4, 12).is_err());

    // RLE streams: unassigned order code, output overrun, short fill, truncated operand.
    let rle = |stream: &[u8]| Rect {
        left: 0,
        top: 0,
        w: 4,
        h: 1,
        bpp: 16,
        flags: BITMAP_COMPRESSION | NO_BITMAP_COMPRESSION_HDR,
        data: stream.to_vec(),
    };
    for (stream, want) in [
        (&[0xA0u8][..], Error::Invalid("RLE order code")),
        (&[0xF5][..], Error::Invalid("RLE order code")),
        (&[0x65, 0, 0][..], Error::Invalid("RLE output overrun")),
        (
            &[0xFD][..],
            Error::Invalid("RLE stream does not fill the bitmap"),
        ),
        (&[0x63, 0][..], Error::Truncated),
    ] {
        assert_eq!(fb.apply_bitmap_update(&update(&[rle(stream)])), Err(want));
    }
    assert_eq!(fb, before);
}

#[test]
#[ignore = "not implemented: a capture of a real server session; NSCodec, RemoteFX and EGFX codecs"]
fn recorded_server_session_renders() {}

// ---------------------------------------------------------------------------------------------
// Added with the planar codec, 8 bpp and the remaining RLE forms. Vectors marked SPEC are the
// worked examples of MS-RDPEGDI 3.1.9.2.1 to 3.1.9.2.3, taken verbatim. Everything marked DERIVED
// was worked out by hand from the layouts and the pseudo-code; no specification vector was found
// for it (MS-RDPEGDI 4.2.1 and 4.2.2 are the only RLE vectors, see the end of this file), and
// none of it was checked against a real server.
// ---------------------------------------------------------------------------------------------

use rdpkit::display::{UPDATETYPE_PALETTE, decode_rle_plane};

/// The pixels of a rectangle as the stream orders them: element 0 is the bottom row on screen.
fn stream_rows(fb: &Framebuffer, left: u16, top: u16, w: u16, h: u16) -> Vec<Vec<u32>> {
    (0..h)
        .map(|s| {
            (0..w)
                .map(|x| fb.pixel(left + x, top + h - 1 - s).unwrap())
                .collect()
        })
        .collect()
}

/// A compressed rectangle at (0,0) with the 8-octet header.
fn compressed(w: u16, h: u16, bpp: u16, stream: &[u8]) -> Rect {
    Rect {
        left: 0,
        top: 0,
        w,
        h,
        bpp,
        flags: BITMAP_COMPRESSION,
        data: with_header(stream, w, h, bpp.div_ceil(8)),
    }
}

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

#[test]
fn rle_plane_matches_the_spec_examples() {
    // SPEC 3.1.9.2.3: the encoded 6x3 plane and its decoded values.
    let (plane, used) = decode_rle_plane(&SPEC_PLANE_STREAM, 6, 3).unwrap();
    assert_eq!(used, SPEC_PLANE_STREAM.len());
    assert_eq!(plane, SPEC_PLANE.concat());

    // SPEC 3.1.9.2.2: a hundred A's as 0x1F 0x41 0xF2 0x52 (the 16+47+37 split, with the
    // nRunLength 2 form carrying a RUN of 32 + cRawBytes).
    let (plane, used) = decode_rle_plane(&[0x1F, 0x41, 0xF2, 0x52], 100, 1).unwrap();
    assert_eq!((used, plane), (4, vec![0x41; 100]));

    // DERIVED: the nRunLength 1 form is 16 + cRawBytes with no RAW values, repeating the last
    // value of the scanline: 4 values of 7, then control 0x01 (RUN 16): 20 in all.
    let (plane, used) = decode_rle_plane(&[0x13, 0x07, 0x01], 20, 1).unwrap();
    assert_eq!((used, plane), (3, vec![7; 20]));

    // DERIVED: a later scanline with no RAW value starts from a delta of zero (the spec: "assumed
    // to be 0"), so it repeats the row above.
    let (plane, _) = decode_rle_plane(&[0x13, 0x09, 0x04], 4, 2).unwrap();
    assert_eq!(plane, vec![9; 8]);
}

#[test]
fn rle_plane_rejects_malformed_segments() {
    // A control byte MUST be nonzero (2.2.2.5.1.2).
    assert_eq!(
        decode_rle_plane(&[0x00], 4, 1),
        Err(Error::Invalid("RDP 6.0 RLE zero control byte"))
    );
    // RAW 1 plus RUN 3 is four values; the scanline holds two.
    assert_eq!(
        decode_rle_plane(&[0x13, 0x05], 2, 1),
        Err(Error::Invalid("RDP 6.0 RLE segment crosses a scanline"))
    );
    // Two RAW values announced, one present.
    assert_eq!(decode_rle_plane(&[0x20, 0x05], 2, 1), Err(Error::Truncated));
    // A plane that no stream this short can fill is refused before anything is allocated.
    assert_eq!(
        decode_rle_plane(&[0x13, 0x05], 60_000, 60_000),
        Err(Error::Truncated)
    );
}

fn planar(w: u16, h: u16, stream: &[u8]) -> Rect {
    compressed(w, h, 32, stream)
}

#[test]
fn planar_uncompressed_argb_planes() {
    // DERIVED. Header 0x00: CLL 0 (ARGB), no subsampling, RLE 0, NA 0 (alpha plane present).
    // 2x2; planes A, R, G, B in stream order, then the pad octet.
    let s = [
        0x00, // FormatHeader
        0xFF, 0xFF, 0x7F, 0x7F, // alpha
        0x01, 0x02, 0x03, 0x04, // red
        0x05, 0x06, 0x07, 0x08, // green
        0x09, 0x0A, 0x0B, 0x0C, // blue
        0x00, // pad
    ];
    let mut fb = Framebuffer::new(2, 2, 32).unwrap();
    fb.apply_bitmap_update(&update(&[planar(2, 2, &s)]))
        .unwrap();
    // The stream is bottom-up, like the other TS_BITMAP_DATA forms (unverified for planar).
    assert_eq!(
        stream_rows(&fb, 0, 0, 2, 2),
        vec![
            vec![0xFF01_0509, 0xFF02_060A],
            vec![0x7F03_070B, 0x7F04_080C]
        ]
    );
    // The same octets without the 8-octet header, flagged as such.
    let mut hdrless = planar(2, 2, &s);
    hdrless.flags |= NO_BITMAP_COMPRESSION_HDR;
    hdrless.data = s.to_vec();
    let mut fb2 = Framebuffer::new(2, 2, 32).unwrap();
    fb2.apply_bitmap_update(&update(&[hdrless])).unwrap();
    assert_eq!(fb, fb2);
}

#[test]
fn planar_stream_row_zero_is_the_bottom_row_of_the_rectangle() {
    // Decision D7a (docs/notes/display.md): the planar stream is bottom-up like the rest of
    // TS_BITMAP_DATA. The specification does not say so for planar data; this pins the choice in
    // absolute framebuffer coordinates, with four distinct pixels so neither a vertical nor a
    // horizontal flip, nor a transpose, passes. Header 0x20: CLL 0, no alpha plane, RLE 0.
    let s = [
        0x20, // FormatHeader
        0x01, 0x02, 0x03, 0x04, // red: stream rows [1 2] [3 4]
        0x10, 0x20, 0x30, 0x40, // green
        0xA0, 0xB0, 0xC0, 0xD0, // blue
        0x00, // pad
    ];
    let mut fb = Framebuffer::new(2, 2, 32).unwrap();
    fb.apply_bitmap_update(&update(&[planar(2, 2, &s)]))
        .unwrap();
    // Stream row 0 (red 1, 2) is the bottom row on screen.
    assert_eq!(fb.pixel(0, 1), Some(0xFF01_10A0));
    assert_eq!(fb.pixel(1, 1), Some(0xFF02_20B0));
    assert_eq!(fb.pixel(0, 0), Some(0xFF03_30C0));
    assert_eq!(fb.pixel(1, 0), Some(0xFF04_40D0));
}

#[test]
fn planar_red_and_blue_swap_only_on_the_ycocg_path() {
    // Decision D7b: MS-RDPEGDI 3.1.9.1.2 says a client MUST swap B and R "after applying the
    // inverse transformation", which only the CLL > 0 (AYCoCg) path performs. Header 0x20: CLL 0,
    // R 0x11, G 0x22, B 0x33 reach the pixel as they are. Header 0x21: CLL 1, Y 100, Co stored 20
    // (40 after the shift), Cg 0 give R 120, G 100, B 80 before the swap, so the pixel is
    // R 80, G 100, B 120; without the swap it would be 0xFF78_6450.
    let mut fb = Framebuffer::new(1, 1, 32).unwrap();
    fb.apply_bitmap_update(&update(&[planar(1, 1, &[0x20, 0x11, 0x22, 0x33, 0x00])]))
        .unwrap();
    assert_eq!(fb.pixel(0, 0), Some(0xFF11_2233));
    let mut fb = Framebuffer::new(1, 1, 32).unwrap();
    fb.apply_bitmap_update(&update(&[planar(1, 1, &[0x21, 100, 20, 0, 0x00])]))
        .unwrap();
    assert_eq!(fb.pixel(0, 0), Some(0xFF50_6478));
}

#[test]
fn planar_rle_planes_use_the_spec_vector() {
    // DERIVED around the SPEC 3.1.9.2.3 plane: header 0x30 (CLL 0, RLE 1, NA 1: no alpha plane),
    // red is the spec's 19-octet plane, green is 0x10 and blue 0x20 everywhere (first row one
    // RAW value and a RUN of 5, later rows RUN-only deltas of zero).
    let mut s = vec![0x30];
    s.extend(SPEC_PLANE_STREAM);
    s.extend([0x15, 0x10, 0x06, 0x06]);
    s.extend([0x15, 0x20, 0x06, 0x06]);
    let mut fb = Framebuffer::new(6, 3, 32).unwrap();
    fb.apply_bitmap_update(&update(&[planar(6, 3, &s)]))
        .unwrap();
    let want: Vec<Vec<u32>> = SPEC_PLANE
        .iter()
        .map(|row| {
            row.iter()
                .map(|&r| 0xFF00_1020 | (u32::from(r) << 16))
                .collect()
        })
        .collect();
    assert_eq!(stream_rows(&fb, 0, 0, 6, 3), want);
}

#[test]
fn planar_ayco_cg_color_loss_and_subsampling() {
    // DERIVED, no spec vector; the rounding of the halves, the R/B swap whenever CLL > 0 and the
    // bottom-up order are the open points recorded in docs/notes/display.md.
    //
    // No subsampling: header 0x02 (CLL 2, alpha present, RLE 0), 2x1.
    //  A  = FF 80
    //  Y  = 100 100
    //  Co = 10, -3   -> << 2 = 40, -12
    //  Cg = 5, -2    -> << 2 = 20, -8
    //  p0: R = (200+40-20)/2 = 110, G = (200+20)/2 = 110, B = (200-40-20)/2 = 70
    //  p1: R = (200-12+8)/2  = 98,  G = (200-8)/2  = 96,  B = (200+12+8)/2  = 110
    //  then R and B are swapped.
    let s = [0x02, 0xFF, 0x80, 100, 100, 10, 0xFD, 5, 0xFE, 0x00];
    let mut fb = Framebuffer::new(2, 1, 32).unwrap();
    fb.apply_bitmap_update(&update(&[planar(2, 1, &s)]))
        .unwrap();
    assert_eq!(fb.pixel(0, 0), Some(0xFF46_6E6E));
    assert_eq!(fb.pixel(1, 0), Some(0x806E_6062));

    // Subsampling: header 0x29 (CLL 1, CS, NA: no alpha), 3x3. Luma 100 everywhere; Co is a 2x2
    // plane of stored 2, 4, 6, 8 (<< 1 = 4, 8, 12, 16), Cg a 2x2 plane of zero. Each chroma
    // sample covers a 2x2 block, the odd edge a 1-wide or 1-high one. R = 100 + Co/2 and
    // B = 100 - Co/2, G = 100; after the swap R' = 100 - Co/2 and B' = 100 + Co/2.
    let mut s = vec![0x29];
    s.extend([100; 9]);
    s.extend([2, 4, 6, 8]);
    s.extend([0, 0, 0, 0]);
    s.push(0x00);
    let mut fb = Framebuffer::new(3, 3, 32).unwrap();
    fb.apply_bitmap_update(&update(&[planar(3, 3, &s)]))
        .unwrap();
    let px = |co: u32| 0xFF00_6400 | ((100 - co / 2) << 16) | (100 + co / 2);
    assert_eq!(
        stream_rows(&fb, 0, 0, 3, 3),
        vec![
            vec![px(4), px(4), px(8)],
            vec![px(4), px(4), px(8)],
            vec![px(12), px(12), px(16)],
        ]
    );
}

#[test]
fn planar_chroma_is_a_nine_bit_value_shifted_back_not_a_signed_octet() {
    // DERIVED from MS-RDPEGDI 3.1.9.1.2 (Co is 9-bit two's complement) and 3.1.9.1.4 (shifted
    // toward zero with zeros in the high-order bits), the reading the MS-RDPNSC section 4 vector
    // forces. Header 0x22: CLL 2, no subsampling, NA set (no alpha plane), RLE 0. 2x1.
    //  Y  = 100 100
    //  Co stored 0x7D -> 0x7D << 2 = 0x1F4 = -12 (nine bits); stored 0x10 -> 64
    //  Cg stored 0
    //  p0: R = 100 - 6 = 94, B = 100 + 6 = 106; p1: R = 132, B = 68; G = 100; R and B swapped.
    // Read as a signed octet the first sample would be 125 << 2 = 500.
    let s = [0x22, 100, 100, 0x7D, 0x10, 0, 0, 0x00];
    let mut fb = Framebuffer::new(2, 1, 32).unwrap();
    fb.apply_bitmap_update(&update(&[planar(2, 1, &s)]))
        .unwrap();
    assert_eq!(fb.pixel(0, 0), Some(0xFF6A_645E));
    assert_eq!(fb.pixel(1, 0), Some(0xFF44_6484));
}

#[test]
fn planar_rejects_inconsistent_streams() {
    let fb32 = || Framebuffer::new(2, 1, 32).unwrap();
    let run = |s: &[u8]| fb32().apply_bitmap_update(&update(&[planar(2, 1, s)]));
    assert_eq!(
        run(&[0x28, 0, 0, 0, 0, 0, 0, 0]),
        Err(Error::Invalid(
            "planar chroma subsampling without color loss"
        ))
    );
    // NA set, RLE 0: R, G, B (2 octets each) then one pad octet.
    let ok = [0x20, 1, 2, 3, 4, 5, 6, 0];
    assert!(run(&ok).is_ok());
    assert_eq!(run(&ok[..7]), Err(Error::Truncated));
    assert_eq!(run(&ok[..5]), Err(Error::Truncated));
    let mut long = ok.to_vec();
    long.push(0);
    assert_eq!(
        run(&long),
        Err(Error::Invalid("octets after the planar color planes"))
    );
    // RLE planes: nothing may follow the last one.
    let rle = [0x30, 0x20, 1, 2, 0x20, 3, 4, 0x20, 5, 6];
    assert!(run(&rle).is_ok());
    let mut long = rle.to_vec();
    long.push(0);
    assert_eq!(
        run(&long),
        Err(Error::Invalid("octets after the planar color planes"))
    );
    assert_eq!(run(&rle[..9]), Err(Error::Truncated));
    assert_eq!(
        run(&[0x30, 0x00]),
        Err(Error::Invalid("RDP 6.0 RLE zero control byte"))
    );
    // A bitmap larger than the screen is refused before it is decoded.
    let big = compressed(40, 40, 32, &[0x30]);
    let mut small = Framebuffer::new(8, 8, 32).unwrap();
    let mut u = update(&[big]);
    // Point the (inclusive) destination inside the 8x8 screen; the bitmap itself stays 40x40.
    u[8..10].copy_from_slice(&7u16.to_le_bytes());
    u[10..12].copy_from_slice(&7u16.to_le_bytes());
    assert_eq!(
        small.apply_bitmap_update(&u),
        Err(Error::Invalid(
            "compressed bitmap larger than the framebuffer"
        ))
    );
}

fn palette_update(entries: impl Fn(u8) -> [u8; 3]) -> Vec<u8> {
    let mut v = UPDATETYPE_PALETTE.to_le_bytes().to_vec();
    v.extend([0, 0]); // pad2Octets
    v.extend(256u32.to_le_bytes());
    for i in 0..=255u8 {
        v.extend(entries(i));
    }
    v
}

#[test]
fn eight_bpp_palette_and_bitmaps() {
    // DERIVED: no spec vector for a Palette Update or an 8 bpp rectangle.
    let mut fb = Framebuffer::new(5, 2, 8).unwrap();
    assert_eq!(fb.palette().len(), 256);
    assert_eq!(fb.palette()[7], [0, 0, 0]);
    fb.apply_palette_update(&palette_update(|i| [i, 255 - i, i.wrapping_mul(3)]))
        .unwrap();
    assert_eq!(fb.palette()[3], [3, 252, 9]);

    // Uncompressed 8 bpp: three pixels a row, each row padded to four octets, bottom row first.
    let r = Rect {
        left: 1,
        top: 0,
        w: 3,
        h: 2,
        bpp: 8,
        flags: 0,
        data: vec![1, 2, 3, 0xEE, 4, 5, 6, 0xEE],
    };
    fb.apply_bitmap_update(&update(&[r])).unwrap();
    assert_eq!(fb.pixel(1, 1), Some(1));
    assert_eq!(fb.pixel(3, 0), Some(6));
    assert_eq!(fb.palette_rgb(1, 1), Some([1, 254, 3]));
    assert_eq!(fb.palette_rgb(3, 0), Some([6, 249, 18]));
    assert_eq!(fb.palette_rgb(9, 9), None);

    // The palette is global: a new one recolors pixels already drawn.
    fb.apply_palette_update(&palette_update(|i| [i, i, i]))
        .unwrap();
    assert_eq!(fb.palette_rgb(3, 0), Some([6, 6, 6]));

    // Compressed 8 bpp is Interleaved RLE with one-octet pixels; DERIVED: a color image of 3
    // then white (0xFD, index 0xFF), in a 4x1 bitmap.
    let c = compressed(4, 1, 8, &[0x83, 0x0A, 0x0B, 0x0C, 0xFD]);
    let mut fb = Framebuffer::new(4, 1, 8).unwrap();
    fb.apply_bitmap_update(&update(&[c])).unwrap();
    assert_eq!(
        stream_rows(&fb, 0, 0, 4, 1),
        vec![vec![0x0A, 0x0B, 0x0C, 0xFF]]
    );
    // Black is index 0.
    let c = compressed(2, 1, 8, &[0xFE, 0xFD]);
    fb.apply_bitmap_update(&update(&[c])).unwrap();
    assert_eq!(stream_rows(&fb, 0, 0, 2, 1), vec![vec![0x00, 0xFF]]);
}

#[test]
fn palette_update_rejects_bad_input_without_changing_anything() {
    let mut fb = Framebuffer::new(2, 2, 8).unwrap();
    let before = fb.clone();
    let good = palette_update(|i| [i, 0, 0]);
    let mut bad_type = good.clone();
    bad_type[0] = 1;
    assert_eq!(
        fb.apply_palette_update(&bad_type),
        Err(Error::Invalid("palette update type"))
    );
    let mut bad_count = good.clone();
    bad_count[4] = 255;
    assert_eq!(
        fb.apply_palette_update(&bad_count),
        Err(Error::Invalid("palette numberColors"))
    );
    assert_eq!(
        fb.apply_palette_update(&good[..good.len() - 1]),
        Err(Error::Truncated)
    );
    assert_eq!(fb.apply_palette_update(&good[..3]), Err(Error::Truncated));
    let mut long = good.clone();
    long.push(0);
    assert_eq!(
        fb.apply_palette_update(&long),
        Err(Error::Invalid("octets after the palette entries"))
    );
    assert_eq!(fb, before);
    let mut fb16 = Framebuffer::new(2, 2, 16).unwrap();
    assert!(matches!(
        fb16.apply_palette_update(&good),
        Err(Error::Unsupported(_))
    ));
    assert_eq!(fb16.palette().len(), 0);
}

#[test]
fn rle_extended_regular_forms() {
    // DERIVED, 8 bpp so a pixel is one octet; the initial foreground is white (0xFF).
    //
    // 65x2. Row 0: regular color run with run length 0 and the extension octet 0 (32 pixels of
    // 7), then a regular foreground run with extension 1 (33 pixels, first line: the foreground
    // itself). Row 1: a regular background run with extension 0x21 (0x21 + 32 = 65 pixels).
    let s = [0x60, 0x00, 0x07, 0x20, 0x01, 0x00, 0x21];
    let mut fb = Framebuffer::new(65, 2, 8).unwrap();
    fb.apply_bitmap_update(&update(&[compressed(65, 2, 8, &s)]))
        .unwrap();
    let mut row0 = vec![7u32; 32];
    row0.extend([0xFF; 33]);
    assert_eq!(stream_rows(&fb, 0, 0, 65, 2), vec![row0.clone(), row0]);

    // 11x2. Row 0: a color run of 11 of 0x01. Row 1: a regular foreground/background image with
    // run length 0 and extension 10 (10 + 1 = 11 pixels): mask 0xFF covers 8 pixels, mask 0x05
    // the last 3 (bit 0 set, bit 1 clear, bit 2 set). Set bits XOR the foreground (0xFF) into the
    // pixel above, clear bits copy it.
    let s = [0x6B, 0x01, 0x40, 0x0A, 0xFF, 0x05];
    let mut fb = Framebuffer::new(11, 2, 8).unwrap();
    fb.apply_bitmap_update(&update(&[compressed(11, 2, 8, &s)]))
        .unwrap();
    let mut row1 = vec![0xFE; 8];
    row1.extend([0xFE, 0x01, 0xFE]);
    assert_eq!(stream_rows(&fb, 0, 0, 11, 2), vec![vec![1; 11], row1]);

    // Lite forms with the extension octet: a lite set-foreground run with extension 0x01
    // (16 + 1 = 17 pixels of the new foreground, 0x55), and a lite dithered run with extension
    // 0x00 (16 pairs, 32 pixels) in a 17x1 and a 32x1 bitmap.
    let mut fb = Framebuffer::new(17, 1, 8).unwrap();
    fb.apply_bitmap_update(&update(&[compressed(17, 1, 8, &[0xC0, 0x01, 0x55])]))
        .unwrap();
    assert_eq!(stream_rows(&fb, 0, 0, 17, 1), vec![vec![0x55; 17]]);
    let mut fb = Framebuffer::new(32, 1, 8).unwrap();
    fb.apply_bitmap_update(&update(&[compressed(32, 1, 8, &[0xE0, 0x00, 0x01, 0x02])]))
        .unwrap();
    let want: Vec<u32> = (0..32).map(|i| 1 + (i % 2)).collect();
    assert_eq!(stream_rows(&fb, 0, 0, 32, 1), vec![want]);
}

#[test]
fn rle_mega_mega_forms() {
    // DERIVED, 16 bpp, 4x7: one MEGA_MEGA order per scanline, each with a two-octet run length
    // of 4 (a MEGA_MEGA length may be small; the spec sets no minimum).
    let mut s = vec![];
    // row 0 (first line): MEGA_MEGA color image, 4 pixels.
    s.extend([0xF4, 4, 0]);
    s.extend(px16(&[0x0101, 0x0202, 0x0303, 0x0404]));
    // row 1: MEGA_MEGA set-foreground run, new foreground 0x0F0F: above XOR 0x0F0F.
    s.extend([0xF6, 4, 0]);
    s.extend(px16(&[0x0F0F]));
    // row 2: MEGA_MEGA foreground run, the foreground is still 0x0F0F: back to row 0.
    s.extend([0xF1, 4, 0]);
    // row 3: MEGA_MEGA background run (no foreground insertion: the order before was not one).
    s.extend([0xF0, 4, 0]);
    // row 4: MEGA_MEGA fg/bg image, 4 pixels, mask 0b0101 (pixels 0 and 2 XOR the foreground).
    s.extend([0xF2, 4, 0, 0x05]);
    // row 5: MEGA_MEGA set-foreground fg/bg image, new foreground 0x00FF, mask 0b1010.
    s.extend([0xF7, 4, 0]);
    s.extend(px16(&[0x00FF]));
    s.push(0x0A);
    // row 6: MEGA_MEGA dithered run of 2 pairs.
    s.extend([0xF8, 2, 0]);
    s.extend(px16(&[0x1111, 0x2222]));
    let mut fb = Framebuffer::new(4, 7, 16).unwrap();
    fb.apply_bitmap_update(&update(&[compressed(4, 7, 16, &s)]))
        .unwrap();
    let row0 = vec![0x0101, 0x0202, 0x0303, 0x0404];
    assert_eq!(
        stream_rows(&fb, 0, 0, 4, 7),
        vec![
            row0.clone(),
            vec![0x0E0E, 0x0D0D, 0x0C0C, 0x0B0B],
            row0.clone(),
            row0,
            vec![0x0E0E, 0x0202, 0x0C0C, 0x0404],
            vec![0x0E0E, 0x02FD, 0x0C0C, 0x04FB],
            vec![0x1111, 0x2222, 0x1111, 0x2222],
        ]
    );
}

#[test]
fn rle_special_order_2_at_24_bpp_and_15_bpp() {
    // DERIVED, 24 bpp, 8x2. Row 0: a regular color image of 2 pixels (0x010203, 0x040506) and a
    // regular color run of 6 of 0xAABBCC; pixels are three little-endian octets. Row 1: special
    // order 2 (0xFA), mask 0x05: pixels 0 and 2 are the pixel above XOR white (0xFFFFFF), the
    // rest copy it.
    let mut s = vec![0x82, 0x03, 0x02, 0x01, 0x06, 0x05, 0x04];
    s.extend([0x66, 0xCC, 0xBB, 0xAA]);
    s.push(0xFA);
    let mut fb = Framebuffer::new(8, 2, 24).unwrap();
    fb.apply_bitmap_update(&update(&[compressed(8, 2, 24, &s)]))
        .unwrap();
    let mut row0 = vec![0x01_0203, 0x04_0506];
    row0.extend([0xAA_BBCC; 6]);
    let row1 = vec![
        0xFE_FDFC, 0x04_0506, 0x55_4433, 0xAA_BBCC, 0xAA_BBCC, 0xAA_BBCC, 0xAA_BBCC, 0xAA_BBCC,
    ];
    assert_eq!(stream_rows(&fb, 0, 0, 8, 2), vec![row0, row1]);

    // DERIVED, 15 bpp, 4x2: white is 0x7FFF at this depth. Row 0: white, black, a color run of 2
    // of 0x1234. Row 1: a regular foreground run of 4: above XOR 0x7FFF.
    let mut s = vec![0xFD, 0xFE, 0x62];
    s.extend(px16(&[0x1234]));
    s.push(0x24);
    let mut fb = Framebuffer::new(4, 2, 15).unwrap();
    fb.apply_bitmap_update(&update(&[compressed(4, 2, 15, &s)]))
        .unwrap();
    assert_eq!(
        stream_rows(&fb, 0, 0, 4, 2),
        vec![
            vec![0x7FFF, 0x0000, 0x1234, 0x1234],
            vec![0x0000, 0x7FFF, 0x6DCB, 0x6DCB],
        ]
    );
}

// ---------------------------------------------------------------------------------------------
// MS-RDPEGDI 4.2.1 and 4.2.2: verbatim Interleaved RLE vectors
// ---------------------------------------------------------------------------------------------
//
// The annotated dumps of the Cache Bitmap (Revision 1) and (Revision 2) orders carry a compressed
// bitmap stream and, for 4.2.2, the decompressed octets. The stream is the same RLE_BITMAP_STREAM
// that a `TS_BITMAP_DATA` rectangle holds (MS-RDPEGDI 2.2.2.5 and MS-RDPBCGR 2.2.9.1.1.3.1.2.4),
// and both dumps set the no-compression-header flag, so the vectors are fed through
// `Framebuffer::apply_rect` as a compressed rectangle with `NO_BITMAP_COMPRESSION_HDR`. The
// decompressed dump is the decoder output in stream order, which is bottom-up: stream row 0 is
// the bottom scanline of the bitmap, so the framebuffer (top-down) holds the rows reversed.
// Earlier text in this file and in docs/notes/display.md said that no specification vector exists
// for the RLE decoder; that was wrong.

use rdpkit::display::BitmapRect;

fn hex_bytes(s: &str) -> Vec<u8> {
    (0..s.len() / 2)
        .map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap())
        .collect()
}

fn headerless_rect(w: u16, h: u16, bpp: u16, data: &[u8]) -> BitmapRect<'_> {
    BitmapRect {
        dest_left: 0,
        dest_top: 0,
        dest_right: w - 1,
        dest_bottom: h - 1,
        width: w,
        height: h,
        bits_per_pixel: bpp,
        flags: BITMAP_COMPRESSION | NO_BITMAP_COMPRESSION_HDR,
        data,
    }
}

#[test]
fn spec_4_2_1_eight_bpp_single_octet_stream() {
    // 4.2.1: a 16 by 1, 8 bpp bitmap compressed to the single octet 0x10 (a background run of 16
    // in the first line, which is black); the decompressed dump is sixteen zero octets.
    let mut fb = Framebuffer::new(16, 1, 8).unwrap();
    fb.apply_rect(&headerless_rect(16, 1, 8, &[0x10])).unwrap();
    assert_eq!(fb.as_bytes(), &[0u8; 16]);
    // The run must write the octets, not merely leave them: paint 0x55 first (a regular color
    // image of 16 pixels, code 0x80 with run length 16), then apply the vector over it.
    let mut paint = vec![0x90];
    paint.extend([0x55u8; 16]);
    let mut fb = Framebuffer::new(16, 1, 8).unwrap();
    fb.apply_rect(&headerless_rect(16, 1, 8, &paint)).unwrap();
    assert_eq!(fb.as_bytes(), &[0x55u8; 16]);
    fb.apply_rect(&headerless_rect(16, 1, 8, &[0x10])).unwrap();
    assert_eq!(fb.as_bytes(), &[0u8; 16]);
}

const SPEC_4_2_2_COMPRESSED: &str = concat!(
    "85ffff99d699d699d699d6068b99d699d699d6108408420842108499d699d699",
    "d699d6068499d699d699d6ffff166999d6066999d604cc8952036effff026e08",
    "420170084271ffffce18c601810842ce662902cd89520388108499d699d699d6",
    "0000000000000000d899d603f80100000000f06699d6056a99d600c4cc895203",
    "6effff026e08420170084271ffffce18c601810842ce662902cd8952030004d6",
    "99d6c3806100a58040ec52005a002d0024001200240012005a002d00a5805200",
    "c380610000000000cc8952036effff02cb18c684084208420842ffff",
);
const SPEC_4_2_2_DECOMPRESSED: &str = concat!(
    "ffff99d699d699d699d600000000000000000000000099d699d699d610840842",
    "0842108499d699d699d699d600000000000000000000000099d699d699d6ffff",
    "ffff99d699d699d699d600000000000000000000000099d699d699d610840842",
    "0842108499d699d699d699d699d699d699d699d699d699d699d699d699d6ffff",
    "ffff99d699d699d699d699d699d699d699d699d699d699d699d699d610840842",
    "0842108410841084108410841084108410841084108410841084108499d6ffff",
    "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff0842",
    "084208420842084208420842084208420842084208420842084208420842ffff",
    "0842084208420842084208420842084208420842084208420842084208420842",
    "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
    "ffff108410841084108410841084108410841084108410841084108410840842",
    "084299d699d699d699d699d699d699d699d699d699d699d699d699d699d6ffff",
    "ffff99d699d699d699d699d699d699d699d699d699d699d699d699d610840842",
    "0842108499d699d699d600000000000000000000000099d699d699d699d6ffff",
    "ffff99d699d699d600000000000000000000000099d699d699d699d610840842",
    "0842108499d699d699d600000000000000000000000099d699d699d699d6ffff",
    "ffff99d699d699d600000000000000000000000099d699d699d699d610840842",
    "0842108499d699d699d699d699d699d699d699d699d699d699d699d699d6ffff",
    "ffff99d699d699d699d699d699d699d699d699d699d699d699d699d610840842",
    "0842108499d699d699d699d699d699d699d699d699d699d699d699d699d6ffff",
    "ffff99d699d699d699d699d699d699d699d699d699d699d699d699d610840842",
    "0842108499d699d699d699d699d699d699d699d699d699d699d699d699d6ffff",
    "ffff99d699d699d699d699d699d699d699d699d699d699d699d699d610840842",
    "0842108499d699d699d699d699d699d699d699d699d699d699d699d699d6ffff",
    "ffff99d699d699d699d699d699d699d699d699d699d699d699d699d610840842",
    "0842108499d699d699d699d699d699d699d699d699d699d699d699d699d6ffff",
    "ffff99d699d699d699d699d699d699d699d699d699d699d699d699d610840842",
    "0842108499d699d699d699d699d699d699d699d699d699d699d699d699d6ffff",
    "ffff99d699d699d699d699d699d699d699d699d699d699d699d699d610840842",
    "0842108499d699d699d699d699d699d699d699d699d699d699d699d699d6ffff",
    "ffff99d699d699d699d699d699d699d699d699d699d699d699d699d610840842",
    "0842108499d699d699d699d699d699d699d699d699d699d699d699d699d6ffff",
    "ffff99d699d699d699d699d699d699d699d699d699d699d699d699d610840842",
    "0842108410841084108410841084108410841084108410841084108499d6ffff",
    "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff0842",
    "084208420842084208420842084208420842084208420842084208420842ffff",
    "0842084208420842084208420842084208420842084208420842084208420842",
    "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
    "ffff108410841084108410841084108410841084108410841084108410840842",
    "084299d699d699d699d699d699d699d699d699d699d699d699d699d699d6ffff",
    "ffff99d699d699d699d699d699d699d699d699d699d699d699d699d610840842",
    "0842108499d699d699d699d699d699d699d699d699d699d699d699d699d6ffff",
    "ffff99d699d699d699d699d699d699d699d699d699d699d699d699d610840842",
    "0842108499d699d699d60000000099d699d699d699d60000000099d699d6ffff",
    "ffff99d699d699d60000000099d699d699d699d60000000099d699d610840842",
    "0842108499d699d699d699d60000000099d699d60000000099d699d699d6ffff",
    "ffff99d699d699d699d60000000099d699d60000000099d699d699d610840842",
    "0842108499d699d699d699d699d6000000000000000099d699d699d699d6ffff",
    "ffff99d699d699d699d699d6000000000000000099d699d699d699d610840842",
    "0842108499d699d699d699d699d699d60000000099d699d699d699d699d6ffff",
    "ffff99d699d699d699d699d699d60000000099d699d699d699d699d610840842",
    "0842108499d699d699d699d699d6000000000000000099d699d699d699d6ffff",
    "ffff99d699d699d699d699d6000000000000000099d699d699d699d610840842",
    "0842108499d699d699d699d60000000099d699d60000000099d699d699d6ffff",
    "ffff99d699d699d699d60000000099d699d60000000099d699d699d610840842",
    "0842108499d699d699d60000000099d699d699d699d60000000099d699d6ffff",
    "ffff99d699d699d60000000099d699d699d699d60000000099d699d610840842",
    "0842108499d699d699d699d699d699d699d699d699d699d699d699d699d6ffff",
    "ffff99d699d699d699d699d699d699d699d699d699d699d699d699d610840842",
    "0842108499d699d699d699d699d699d699d699d699d699d699d699d699d6ffff",
    "ffff99d699d699d699d699d699d699d699d699d699d699d699d699d610840842",
    "0842108410841084108410841084108410841084108410841084108499d6ffff",
    "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff0842",
    "084208420842084208420842084208420842084208420842084208420842ffff",
);

#[test]
fn spec_4_2_2_sixteen_bpp_32x32_flips_bottom_up() {
    // 4.2.2: 32 by 32 at 16 bpp, 220 compressed octets to 2048 decompressed octets.
    let comp = hex_bytes(SPEC_4_2_2_COMPRESSED);
    let want = hex_bytes(SPEC_4_2_2_DECOMPRESSED);
    assert_eq!(comp.len(), 220);
    assert_eq!(want.len(), 2048);
    let mut fb = Framebuffer::new(32, 32, 16).unwrap();
    fb.apply_rect(&headerless_rect(32, 32, 16, &comp)).unwrap();
    // The framebuffer is top-down; the specification's decompressed octets are bottom-up.
    let row_bytes = 64;
    let got = fb.as_bytes();
    for y in 0..32 {
        let stream_row = 31 - y;
        assert_eq!(
            &got[y * row_bytes..(y + 1) * row_bytes],
            &want[stream_row * row_bytes..(stream_row + 1) * row_bytes],
            "framebuffer row {y}"
        );
    }
    // The first stream row (the bottom of the screen) starts ff ff 99 d6.
    assert_eq!(fb.pixel(0, 31), Some(0xFFFF));
    assert_eq!(fb.pixel(1, 31), Some(0xD699));
}

/// An allocation cap: a server picks the desktop size, so 65535 x 65535 must be refused before
/// anything is allocated (17 GiB at 32 bpp), and the limit is exact at its boundary.
#[test]
fn framebuffer_allocation_is_capped() {
    use rdpkit::display::{MAX_FRAMEBUFFER_BYTES, MAX_FRAMEBUFFER_PIXELS};
    for bpp in [8, 15, 16, 24, 32] {
        assert_eq!(
            Framebuffer::new(65535, 65535, bpp).unwrap_err(),
            Error::TooLong("framebuffer"),
            "{bpp} bpp"
        );
    }
    assert_eq!(MAX_FRAMEBUFFER_BYTES, 256 << 20);
    assert_eq!(MAX_FRAMEBUFFER_PIXELS, MAX_FRAMEBUFFER_BYTES / 4);
    // 4096 x 4096 x 4 is 64 MiB: under the default.
    assert!(Framebuffer::new(4096, 4096, 32).is_ok());
    // with_limit: exact boundary, in octets, depth included.
    assert!(Framebuffer::with_limit(10, 10, 32, 400).is_ok());
    assert_eq!(
        Framebuffer::with_limit(10, 10, 32, 399).unwrap_err(),
        Error::TooLong("framebuffer")
    );
    assert!(Framebuffer::with_limit(10, 10, 8, 100).is_ok());
    assert_eq!(
        Framebuffer::with_limit(10, 10, 8, 99).unwrap_err(),
        Error::TooLong("framebuffer")
    );
    // The other checks still come first or alongside: depth and zero size.
    assert!(matches!(
        Framebuffer::with_limit(1, 1, 7, 0),
        Err(Error::Unsupported(_))
    ));
    assert!(matches!(
        Framebuffer::with_limit(0, 1, 8, 0),
        Err(Error::Invalid(_))
    ));
}

/// A planar plane too large to be a screen is refused before its buffer is allocated, even when
/// the stream is long enough to pass the length check.
#[test]
fn rle_plane_beyond_the_pixel_cap_is_refused() {
    use rdpkit::display::MAX_FRAMEBUFFER_PIXELS;
    // 47 values per control octet at best: this stream could in principle fill the plane.
    let stream = vec![0x1F; (MAX_FRAMEBUFFER_PIXELS + 1).div_ceil(47)];
    assert_eq!(
        decode_rle_plane(&stream, MAX_FRAMEBUFFER_PIXELS + 1, 1).unwrap_err(),
        Error::TooLong("planar plane")
    );
    // A stream too short for even that is still reported as truncated, as before.
    assert_eq!(
        decode_rle_plane(&[0x1F], MAX_FRAMEBUFFER_PIXELS + 1, 1).unwrap_err(),
        Error::Truncated
    );
}

// ---------------------------------------------------------------------------------------------
// Server side: the Bitmap Update serialiser and the Interleaved RLE compressor
// ---------------------------------------------------------------------------------------------
//
// The compressor is the inverse of the decoder above, so the tests are round trips through
// `Framebuffer::apply_rect` (which is checked against the specification's own vectors earlier in
// this file) plus exact octets for the orders whose bytes follow from 2.2.9.1.1.3.1.2.4 and the
// MS-RDPEGDI 4.2.1 dump.

use rdpkit::display::{
    UPDATETYPE_BITMAP, compressed_data_header, encode_bitmap_update, encode_palette_update,
    rle_compress,
};

/// A deterministic generator for test images (no clock, no RNG).
struct Lcg(u64);
impl Lcg {
    fn next(&mut self) -> u32 {
        self.0 = self
            .0
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        (self.0 >> 33) as u32
    }
}

fn mask_for(bpp: u16) -> u32 {
    match bpp {
        8 => 0xFF,
        15 => 0x7FFF,
        16 => 0xFFFF,
        _ => 0xFF_FFFF,
    }
}

fn pixel_bytes(bpp: u16) -> usize {
    match bpp {
        8 => 1,
        15 | 16 => 2,
        _ => 3,
    }
}

fn stream_from(px: &[u32], bpp: u16) -> Vec<u8> {
    let n = pixel_bytes(bpp);
    px.iter()
        .flat_map(|p| p.to_le_bytes()[..n].to_vec())
        .collect()
}

/// Compress `stream`, decode it through the framebuffer and require the same octets back.
fn rle_round_trip(stream: &[u8], w: usize, h: usize, bpp: u16) -> Vec<u8> {
    let rle = rle_compress(stream, w, h, bpp).unwrap();
    let mut fb = Framebuffer::new(w as u16, h as u16, bpp).unwrap();
    fb.apply_rect(&headerless_rect(w as u16, h as u16, bpp, &rle))
        .unwrap_or_else(|e| panic!("{w}x{h} at {bpp}: {e:?}"));
    // The framebuffer is top-down; the stream is bottom-up.
    let row = w * pixel_bytes(bpp);
    let got = fb.as_bytes();
    for y in 0..h {
        let s = h - 1 - y;
        assert_eq!(
            &got[y * row..(y + 1) * row],
            &stream[s * row..(s + 1) * row],
            "{w}x{h} at {bpp}: framebuffer row {y}"
        );
    }
    rle
}

/// The code identifiers of the orders in `s`, in order. A walker written from 2.2.9.1.1.3.1.2.4,
/// not shared with the crate.
fn orders(s: &[u8], px: usize) -> Vec<u8> {
    let mut out = Vec::new();
    let mut at = 0;
    while at < s.len() {
        let head = s[at];
        at += 1;
        let id = if head >= 0xF0 {
            head
        } else if head >= 0xC0 {
            head >> 4
        } else {
            head >> 5
        };
        out.push(id);
        let ext = |at: &mut usize, mask: u8, add: usize| -> usize {
            let low = usize::from(head & mask);
            if low == 0 {
                *at += 1;
                usize::from(s[*at - 1]) + add
            } else {
                low
            }
        };
        let mega = |at: &mut usize| -> usize {
            *at += 2;
            usize::from(s[*at - 2]) | usize::from(s[*at - 1]) << 8
        };
        match id {
            0 | 1 => {
                ext(&mut at, 0x1F, 32);
            }
            2 => {
                let low = usize::from(head & 0x1F);
                let n = if low == 0 {
                    at += 1;
                    usize::from(s[at - 1]) + 1
                } else {
                    low * 8
                };
                at += n.div_ceil(8);
            }
            3 => {
                ext(&mut at, 0x1F, 32);
                at += px;
            }
            4 => {
                let n = ext(&mut at, 0x1F, 32);
                at += n * px;
            }
            0xC => {
                ext(&mut at, 0x0F, 16);
                at += px;
            }
            0xD => {
                let low = usize::from(head & 0x0F);
                let n = if low == 0 {
                    at += 1;
                    usize::from(s[at - 1]) + 1
                } else {
                    low * 8
                };
                at += px + n.div_ceil(8);
            }
            0xE => {
                ext(&mut at, 0x0F, 16);
                at += 2 * px;
            }
            0xF0 | 0xF1 => {
                mega(&mut at);
            }
            0xF2 => {
                let n = mega(&mut at);
                at += n.div_ceil(8);
            }
            0xF3 | 0xF6 => {
                mega(&mut at);
                at += px;
            }
            0xF4 => {
                let n = mega(&mut at);
                at += n * px;
            }
            0xF7 => {
                let n = mega(&mut at);
                at += px + n.div_ceil(8);
            }
            0xF8 => {
                mega(&mut at);
                at += 2 * px;
            }
            0xF9 | 0xFA | 0xFD | 0xFE => {}
            other => panic!("order {other:#x}"),
        }
    }
    assert_eq!(at, s.len(), "walker ended on an order boundary");
    out
}

#[test]
fn rle_compressor_reproduces_the_spec_4_2_1_stream() {
    // MS-RDPEGDI 4.2.1: sixteen black 8 bpp pixels on the first line are the single octet 0x10.
    assert_eq!(rle_compress(&[0u8; 16], 16, 1, 8).unwrap(), vec![0x10]);
}

#[test]
fn rle_compressor_round_trips_the_spec_4_2_2_bitmap() {
    let want = hex_bytes(SPEC_4_2_2_DECOMPRESSED);
    let rle = rle_round_trip(&want, 32, 32, 16);
    // The specification's own stream is 220 octets; any valid stream is acceptable, but a
    // compressor that does not compress this image is not one.
    assert!(rle.len() < 400, "{} octets", rle.len());
    // And the specification's stream decodes to the same image through the same path.
    let spec = hex_bytes(SPEC_4_2_2_COMPRESSED);
    let mut a = Framebuffer::new(32, 32, 16).unwrap();
    a.apply_rect(&headerless_rect(32, 32, 16, &spec)).unwrap();
    let mut b = Framebuffer::new(32, 32, 16).unwrap();
    b.apply_rect(&headerless_rect(32, 32, 16, &rle)).unwrap();
    assert_eq!(a.as_bytes(), b.as_bytes());
}

#[test]
fn rle_orders_have_the_exact_octets_the_layout_gives() {
    // Each vector is the single order the layout calls for; none comes from running the decoder.
    // Colour run of 40 (regular form with the extension octet, 40 - 32 = 8), then the pixel.
    assert_eq!(
        rle_compress(&[0x55; 40], 40, 1, 8).unwrap(),
        vec![0x60, 8, 0x55]
    );
    // Colour run of 400 is the MEGA_MEGA form, length little-endian.
    assert_eq!(
        rle_compress(&[0x55; 400], 400, 1, 8).unwrap(),
        vec![0xF3, 0x90, 0x01, 0x55]
    );
    // Black first line of 400: MEGA_MEGA background run.
    assert_eq!(
        rle_compress(&[0; 400], 400, 1, 8).unwrap(),
        vec![0xF0, 0x90, 0x01]
    );
    // Ten white pixels on the first line: a foreground run under the initial (white) colour.
    assert_eq!(rle_compress(&[0xFF; 10], 10, 1, 8).unwrap(), vec![0x2A]);
    // Eight pairs of two colours: a lite dithered run counted in pairs.
    let dith: Vec<u8> = (0..8).flat_map(|_| [1u8, 2]).collect();
    assert_eq!(rle_compress(&dith, 16, 1, 8).unwrap(), vec![0xE8, 1, 2]);
    // Sixteen pixels, white where the mask bit is set (low bit first): a regular FGBG image of
    // two mask octets.
    let masks = [0xB2u8, 0x4D];
    let img: Vec<u8> = (0..16)
        .map(|k| {
            if masks[k / 8] >> (k % 8) & 1 == 1 {
                0xFF
            } else {
                0
            }
        })
        .collect();
    assert_eq!(
        rle_compress(&img, 16, 1, 8).unwrap(),
        vec![0x42, 0xB2, 0x4D]
    );
    // The eight-pixel masks 0x03 and 0x05 have single-octet orders.
    let m = |bits: u8| -> Vec<u8> {
        (0..8)
            .map(|k| if bits >> k & 1 == 1 { 0xFF } else { 0 })
            .collect()
    };
    assert_eq!(rle_compress(&m(0x03), 8, 1, 8).unwrap(), vec![0xF9]);
    assert_eq!(rle_compress(&m(0x05), 8, 1, 8).unwrap(), vec![0xFA]);
    // A single white 16 bpp pixel is the single-octet WHITE order.
    assert_eq!(rle_compress(&[0xFF, 0xFF], 1, 1, 16).unwrap(), vec![0xFD]);
    // Literal pixels: a regular colour image of three 24 bpp pixels.
    let lit = [1u8, 2, 3, 4, 5, 6, 7, 8, 9];
    assert_eq!(
        rle_compress(&lit, 3, 1, 24).unwrap(),
        [&[0x83u8][..], &lit].concat()
    );
}

#[test]
fn rle_second_line_orders_refer_to_the_line_above() {
    // 8 wide, 2 high, 8 bpp. Stream row 0 is distinct literals; row 1 repeats it: a background
    // run of 8 (each pixel matches the one above).
    let row0 = [0x11u8, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88];
    let img = [row0, row0].concat();
    let rle = rle_round_trip(&img, 8, 2, 8);
    assert_eq!(rle, [&[0x88u8][..], &row0, &[0x08][..]].concat());
    // Row 1 is the row above with the foreground colour XORed in everywhere: a foreground run.
    let row1: Vec<u8> = row0.iter().map(|p| p ^ 0xFF).collect();
    let rle = rle_round_trip(&[&row0[..], &row1].concat(), 8, 2, 8);
    assert_eq!(rle, [&[0x88u8][..], &row0, &[0x28][..]].concat());
}

#[test]
fn rle_never_writes_two_background_runs_in_a_row() {
    // Two background runs back to back make the decoder insert a foreground pixel. A bitmap of
    // zeros is longer than one run can be (65535) and must still come back unchanged.
    let w = 400;
    let h = 400;
    let img = vec![0u8; w * h];
    let rle = rle_round_trip(&img, w, h, 8);
    let ids = orders(&rle, 1);
    for pair in ids.windows(2) {
        assert!(
            !(matches!(pair[0], 0 | 0xF0) && matches!(pair[1], 0 | 0xF0)),
            "adjacent background runs in {ids:x?}"
        );
    }
    assert!(ids.contains(&0xF0));
}

#[test]
fn rle_round_trips_every_depth_and_shape() {
    let mut rng = Lcg(7);
    for bpp in [8u16, 15, 16, 24] {
        let m = mask_for(bpp);
        for (w, h) in [
            (1usize, 1usize),
            (1, 9),
            (9, 1),
            (4, 4),
            (13, 7),
            (64, 64),
            (100, 3),
        ] {
            let n = w * h;
            let kinds: Vec<Vec<u32>> = vec![
                // noise
                (0..n).map(|_| rng.next() & m).collect(),
                // solid colours
                vec![0; n],
                vec![m; n],
                vec![0x2A & m; n],
                // two colours with long runs
                (0..n)
                    .map(|i| if (i / 5) % 2 == 0 { m } else { 0 })
                    .collect(),
                // vertical stripes (the line above repeats)
                (0..n).map(|i| ((i % w) as u32 * 37) & m).collect(),
                // vertical stripes with a flipped colour per row
                (0..n)
                    .map(|i| (((i % w) as u32 * 37) ^ if (i / w) % 2 == 1 { m } else { 0 }) & m)
                    .collect(),
                // checkerboard (dithered pairs)
                (0..n)
                    .map(|i| if (i + i / w) % 2 == 0 { m } else { 0x11 & m })
                    .collect(),
                // noise over a few colours
                (0..n)
                    .map(|_| [0, m, 0x33 & m, 0x44 & m][(rng.next() % 4) as usize])
                    .collect(),
                // a gradient
                (0..n).map(|i| (i as u32 * 3) & m).collect(),
            ];
            for px in &kinds {
                rle_round_trip(&stream_from(px, bpp), w, h, bpp);
            }
        }
    }
}

#[test]
fn rle_uses_every_order_family() {
    // The decoder accepts sixteen order kinds; the compressor must be able to write each of them
    // (otherwise a family of the layout is dead code). Images are chosen to need each one, and
    // every image round trips.
    let mut seen = std::collections::BTreeSet::new();
    let mut rng = Lcg(99);
    let mut add = |stream: Vec<u8>, w: usize, h: usize, bpp: u16| {
        let rle = rle_round_trip(&stream, w, h, bpp);
        seen.extend(orders(&rle, pixel_bytes(bpp)));
    };
    // Regular and mega runs, dithers and literals, long ones.
    add(vec![0; 300], 300, 1, 8);
    add(vec![0xFF; 300], 300, 1, 8);
    add(vec![9; 300], 300, 1, 8);
    add(vec![9; 20], 20, 1, 8);
    add(vec![0xFF; 20], 20, 1, 8);
    let dith: Vec<u8> = (0..400).flat_map(|_| [1u8, 2]).collect();
    add(dith, 800, 1, 8);
    let dith: Vec<u8> = (0..8).flat_map(|_| [1u8, 2]).collect();
    add(dith, 16, 1, 8);
    add((0..40).map(|i| (i * 7 + 1) as u8).collect(), 40, 1, 8);
    add((0..400).map(|_| rng.next() as u8 | 1).collect(), 400, 1, 8);
    // FGBG images, regular and mega, special and set variants.
    let bits = |n: usize, f: &dyn Fn(usize) -> bool| -> Vec<u8> {
        (0..n).map(|k| if f(k) { 0xFF } else { 0 }).collect()
    };
    add(
        bits(16, &|k| [0xB2u8, 0x4D][k / 8] >> (k % 8) & 1 == 1),
        16,
        1,
        8,
    );
    add(bits(8, &|k| k < 2), 8, 1, 8);
    add(bits(8, &|k| k == 0 || k == 2), 8, 1, 8);
    add(bits(1000, &|k| (k * k / 3) % 5 < 2), 1000, 1, 8);
    // A single white 16 bpp pixel, then literals.
    add(stream_from(&[0xFFFF, 1, 2, 3, 4, 5], 16), 6, 1, 16);
    // A small background run on the second line.
    let r0: Vec<u8> = (1..=8).collect();
    add([r0.clone(), r0].concat(), 8, 2, 8);
    // A foreground colour other than white: set variants (stripes whose colour differs from
    // the line above by 0x31), the "set FG run" and the "set FGBG image".
    let row: Vec<u8> = (0..40).map(|k| (k * 5 + 3) as u8).collect();
    let row2: Vec<u8> = row.iter().map(|p| p ^ 0x31).collect();
    add([&row[..], &row2].concat(), 40, 2, 8);
    let mut mixed = row.clone();
    mixed.extend((0..40).map(|k| {
        if (k * k) % 3 == 0 {
            row[k] ^ 0x31
        } else {
            row[k]
        }
    }));
    add(mixed, 40, 2, 8);
    let mut big = vec![0u8; 3000];
    big.extend((0..3000).map(|k| ((k * k) % 3 == 0) as u8 * 0x31));
    add(big, 3000, 2, 8);
    let mut longset = row.clone();
    longset.extend(row.iter().map(|p| p ^ 0x31));
    let r3: Vec<u8> = (0..3000).map(|k| (k % 251) as u8).collect();
    let r3b: Vec<u8> = r3.iter().map(|p| p ^ 0x31).collect();
    add([r3.clone(), r3b].concat(), 3000, 2, 8);
    // A single black pixel under a run (24 bpp keeps one black pixel worth an order).
    let mut up = vec![0x0A0B0Cu32; 8];
    up.extend([0, 1, 2, 3, 4, 5, 6, 7]);
    add(stream_from(&up, 24), 8, 2, 24);
    let want: &[u8] = &[
        0x00, 0x01, 0x02, 0x03, 0x04, 0x0C, 0x0D, 0x0E, 0xF0, 0xF1, 0xF2, 0xF3, 0xF8, 0xF9, 0xFA,
        0xFD, 0xFE,
    ];
    let missing: Vec<u8> = want.iter().copied().filter(|c| !seen.contains(c)).collect();
    assert!(
        missing.is_empty(),
        "never written: {missing:x?} (seen {seen:x?})"
    );
}

#[test]
fn rle_compressor_refuses_what_the_decoder_cannot_read() {
    assert_eq!(
        rle_compress(&[0; 4], 1, 1, 32),
        Err(Error::Unsupported("RLE at 32 bits per pixel"))
    );
    assert_eq!(
        rle_compress(&[0; 4], 1, 1, 12),
        Err(Error::Unsupported("bitmap color depth"))
    );
    assert_eq!(
        rle_compress(&[], 0, 1, 8),
        Err(Error::Invalid("bitmap size"))
    );
    assert_eq!(
        rle_compress(&[0; 5], 2, 2, 8),
        Err(Error::Invalid("RLE input length"))
    );
    assert!(matches!(
        rle_compress(&[], 70_000, 70_000, 8),
        Err(Error::TooLong(_))
    ));
}

#[test]
fn bitmap_update_serialiser_is_the_inverse_of_the_parser() {
    let a = BitmapRect {
        dest_left: 1,
        dest_top: 2,
        dest_right: 4,
        dest_bottom: 3,
        width: 4,
        height: 2,
        bits_per_pixel: 8,
        flags: 0,
        data: &[1, 2, 3, 4, 5, 6, 7, 8],
    };
    let b = BitmapRect {
        flags: BITMAP_COMPRESSION | NO_BITMAP_COMPRESSION_HDR,
        data: &[0x10],
        ..a.clone()
    };
    let bytes = encode_bitmap_update(&[a.clone(), b.clone()]).unwrap();
    // updateType 1, numberRectangles 2, then 18 octets per rectangle header (2.2.9.1.1.3.1.2.2).
    assert_eq!(&bytes[..4], &[1, 0, 2, 0]);
    assert_eq!(u16::from_le_bytes([bytes[4 + 16], bytes[4 + 17]]), 8);
    assert_eq!(parse_bitmap_update(&bytes).unwrap(), vec![a, b]);
    assert_eq!(UPDATETYPE_BITMAP, 1);
    // An empty update is two fields and no rectangles.
    assert_eq!(encode_bitmap_update(&[]).unwrap(), vec![1, 0, 0, 0]);
    // bitmapLength is 16 bits.
    let big = vec![0u8; 65_536];
    let r = BitmapRect {
        data: &big,
        ..headerless_rect(1, 1, 8, &[])
    };
    assert_eq!(
        encode_bitmap_update(&[r]),
        Err(Error::TooLong("bitmapLength"))
    );
}

#[test]
fn compressed_data_header_is_the_ts_cd_header() {
    // 2.2.9.1.1.3.1.2.3: cbCompFirstRowSize 0, main body size, scan width, uncompressed size.
    let h = compressed_data_header(0x34, 8, 0x40).unwrap();
    assert_eq!(h, [0, 0, 0x34, 0, 8, 0, 0x40, 0]);
    assert_eq!(
        compressed_data_header(1, 6, 1),
        Err(Error::Invalid("cbScanWidth not divisible by 4"))
    );
    assert_eq!(
        compressed_data_header(70_000, 8, 1),
        Err(Error::TooLong("cbCompMainBodySize"))
    );
    assert_eq!(
        compressed_data_header(1, 8, 70_000),
        Err(Error::TooLong("cbUncompressedSize"))
    );
    // A rectangle built with the header decodes through the header-checking path.
    let stream = [0x10u8; 1];
    let mut data = compressed_data_header(stream.len(), 16, 16)
        .unwrap()
        .to_vec();
    data.extend(stream);
    let rect = BitmapRect {
        flags: BITMAP_COMPRESSION,
        data: &data,
        ..headerless_rect(16, 1, 8, &[])
    };
    let mut fb = Framebuffer::new(16, 1, 8).unwrap();
    fb.apply_rect(&rect).unwrap();
}

#[test]
fn palette_update_serialiser_is_the_inverse_of_the_decoder() {
    let mut pal = [[0u8; 3]; 256];
    for (i, e) in pal.iter_mut().enumerate() {
        *e = [i as u8, (i * 3) as u8, 255 - i as u8];
    }
    let bytes = encode_palette_update(&pal);
    assert_eq!(&bytes[..8], &[2, 0, 0, 0, 0, 1, 0, 0]);
    let mut fb = Framebuffer::new(1, 1, 8).unwrap();
    fb.apply_palette_update(&bytes).unwrap();
    assert_eq!(fb.palette(), &pal[..]);
}

#[test]
fn rle_white_is_the_depth_specific_all_ones_value() {
    // 3.1.9 GetColorWhite: 0xFF at 8 bpp, 0x7FFF at 15, 0xFFFF at 16, 0xFFFFFF at 24. Ten white
    // pixels on the first line are one foreground run under the initial (white) colour, and a lone
    // white pixel is the WHITE order wherever it is cheaper than a colour run.
    assert_eq!(rle_compress(&[0xFF; 10], 10, 1, 8).unwrap(), vec![0x2A]);
    let ten = |px: &[u8]| px.repeat(10);
    assert_eq!(
        rle_compress(&ten(&[0xFF, 0x7F]), 10, 1, 15).unwrap(),
        vec![0x2A]
    );
    assert_eq!(
        rle_compress(&ten(&[0xFF, 0xFF]), 10, 1, 16).unwrap(),
        vec![0x2A]
    );
    assert_eq!(
        rle_compress(&ten(&[0xFF, 0xFF, 0xFF]), 10, 1, 24).unwrap(),
        vec![0x2A]
    );
    assert_eq!(rle_compress(&[0xFF, 0x7F], 1, 1, 15).unwrap(), vec![0xFD]);
    // A 15 bpp 0xFFFF is not white: it is a literal, whatever it decodes to.
    assert_ne!(rle_compress(&[0xFF, 0xFF], 1, 1, 15).unwrap(), vec![0xFD]);
}
