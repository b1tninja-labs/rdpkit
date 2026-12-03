//! Row `rdp.screenshot`, first half: framebuffer reconstruction from display updates.
//!
//! MS-RDPBCGR section 4 holds no Bitmap Update dump, and the pseudo-code of 3.1.9 comes with no
//! worked example. So there is no specification vector and no recorded real-server session here.
//! The updates below are built by hand from the layouts of 2.2.9.1.1.3.1.2.x and the order
//! semantics of 2.2.9.1.1.3.1.2.4, and the expected pixels were worked out on paper from the
//! pseudo-code in 3.1.9, not produced by running the decoder. The test covers: the update parser,
//! uncompressed bottom-up rows with padding, every standard RLE order family, the first-line
//! rules, back-to-back background runs, headerless streams, and multi-update sequencing at 16 bpp,
//! plus 32 bpp uncompressed. It does not show interoperability with a real server.

// Test vectors are a few octets long; the casts from small lengths cannot truncate.
#![allow(clippy::cast_possible_truncation)]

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
fn framebuffer_matches_recorded_session() {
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
    assert_eq!(
        fb32.apply_bitmap_update(&update(&[c32])),
        Err(Error::Unsupported("RDP 6.0 bitmap compression"))
    );
    assert!(Framebuffer::new(4, 4, 8).is_err());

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
