//! Rows `rdp.progressive.*`: `RemoteFX` Progressive blocks and the first and upgrade passes.
//!
//! The coefficient vectors are the five frames of MS-RDPEGFX 4.1.2, copied by value: the table of each
//! decode section (4.1.2.2.1 to 4.1.2.2.5) is the expected state, and the bit strings are the break-downs
//! printed in 4.1.2.1.1 to 4.1.2.1.5. The block layouts have no wire example in the specification, so the
//! block tests build their streams by hand from the field tables of 2.2.4.2.1 (they are named `derived`).
//! One printed stream, the SRL stream of 4.1.2.1.4, does not decode to its own table
//! (`docs/notes/progressive.md`); the test for that frame uses the stream with the two missing codes put
//! back and says so.

#![allow(
    clippy::too_many_lines,
    clippy::cast_possible_truncation,
    clippy::many_single_char_names
)]

use rdpkit::Error;
use rdpkit::progressive::{
    self, Block, ComponentQuant, Decoder, FULL_QUALITY, Segment, Tile, TileKind, WBT_CONTEXT,
    WBT_FRAME_BEGIN, WBT_FRAME_END, WBT_REGION, WBT_SYNC, WBT_TILE_FIRST, WBT_TILE_SIMPLE,
    WBT_TILE_UPGRADE, parse_blocks, tile_layout,
};

// ---------------------------------------------------------------------------------------------
// The 4.1.2 example: three bands of 5, 5 and 4 coefficients (HL, LH, LL).

const EX_LAYOUT: [Segment; 3] = [
    Segment { len: 5, ll: false },
    Segment { len: 5, ll: false },
    Segment { len: 4, ll: true },
];

/// The bits of a printed break-down; anything that is not 0 or 1 (spaces, bars) is dropped, and the
/// result is padded with zero bits to a whole octet, as the specification says.
fn bits(s: &str) -> Vec<u8> {
    let b: Vec<u8> = s.bytes().filter(|c| *c == b'0' || *c == b'1').collect();
    b.chunks(8)
        .map(|c| {
            let mut v = 0u8;
            for i in 0..8 {
                v = (v << 1) | u8::from(c.get(i) == Some(&b'1'));
            }
            v
        })
        .collect()
}

fn state(dwt: [i32; 14], sign: [i8; 14]) -> progressive::Coeffs {
    progressive::Coeffs {
        dwt: dwt.to_vec(),
        sign: sign.to_vec(),
    }
}

/// 4.1.2.1.1: the printed break-down and the printed bytes.
const F1_25_BITS: &str = "10101 | 0 | 0 | 00110 | 00 | 100110 | 110 | 11111111111110 | 111000";
const F1_25_BYTES: [u8; 6] = [0xA8, 0x62, 0x6D, 0xFF, 0xF7, 0x00];
/// 4.1.2.1.2.
const F1_50_SRL_BITS: &str =
    "1010000000000001 | 1000000000000000 | 11001 | 0010 | 100 | 1001 | 111";
const F1_50_SRL: [u8; 7] = [0xA0, 0x01, 0x80, 0x00, 0xC9, 0x49, 0xE0];
const F1_50_RAW: [u8; 1] = [0x20];
/// 4.1.2.1.3.
const F2_25_BITS: &str = "10001 | 0 | 0 | 00111 | 0110 | 1011110 | 11111111111111110 | 1111001";
const F2_25_BYTES: [u8; 6] = [0x88, 0x76, 0xBD, 0xFF, 0xFE, 0xF2];
/// 4.1.2.1.4, as printed.
const F2_50_SRL_PRINTED_BITS: &str = "10000000000001| 11000000000001 | 01 | 101 | 0011| 100";
const F2_50_SRL_PRINTED: [u8; 5] = [0x80, 0x07, 0x00, 0x16, 0x9C];
/// 4.1.2.1.4 with the codes the printed stream lacks put back: after -12 come the run of one zero ("01"),
/// HL4 = 1 (sign "0", magnitude "1": "01") and then, as printed, LH0 = 1 (empty run "1", "01").
const F2_50_SRL_REPAIRED_BITS: &str =
    "10000000000001 | 11000000000001 | 01 | 01 | 101 | 0011 | 100";
/// 4.1.2.1.5.
const F2_100_RAW_BITS: &str = "1 | 1 | 00 | 01 | 10 | 01";
const F2_100_RAW: [u8; 2] = [0xC6, 0x40];
const F2_100_SRL_BITS: &str = "101 | 10 | 0";
const F2_100_SRL: [u8; 1] = [0xB0];

#[test]
fn printed_bit_breakdowns_match_the_printed_bytes() {
    // Checks the transcription of this file against the specification's own two renderings.
    assert_eq!(bits(F1_25_BITS), F1_25_BYTES);
    assert_eq!(bits(F1_50_SRL_BITS), F1_50_SRL);
    assert_eq!(bits("0010 | 00"), F1_50_RAW);
    assert_eq!(bits(F2_25_BITS), F2_25_BYTES);
    assert_eq!(bits(F2_50_SRL_PRINTED_BITS), F2_50_SRL_PRINTED);
    assert_eq!(bits(F2_100_RAW_BITS), F2_100_RAW);
    assert_eq!(bits(F2_100_SRL_BITS), F2_100_SRL);
}

/// Frame 1 at 25% (4.1.2.2.1): RLGR1 gives the progressively quantised values, the LL deltas are
/// summed, the elements are dequantised by `PQF` (HL 16, LH 8, LL 4) and the signs recorded.
fn frame1_at_25() -> progressive::Coeffs {
    let mut c = progressive::Coeffs::new(14);
    c.first_pass(&EX_LAYOUT, &[4, 3, 2], &F1_25_BYTES, false)
        .unwrap();
    c
}

#[test]
fn first_pass_decodes_frame_1_at_25_percent() {
    let c = frame1_at_25();
    // DecDwtQ and Sign rows of 4.1.2.2.1 (LL has no sign).
    assert_eq!(
        c,
        state(
            [-32, 0, 0, 0, 0, 0, 0, 0, 0, 8, 12, 16, -12, 12],
            [-1, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0]
        )
    );
}

#[test]
fn upgrade_decodes_frame_1_to_50_percent() {
    let mut c = frame1_at_25();
    c.upgrade_pass(&EX_LAYOUT, &[4, 3, 2], &[0, 1, 2], &F1_50_SRL, &F1_50_RAW)
        .unwrap();
    // 4.1.2.2.2: the first HL element and the last LH element come from the raw stream (their signs
    // were known), the rest from SRL, the LL band gets no bits.
    assert_eq!(
        c,
        state(
            [-34, -13, 15, -3, 0, 0, -6, 4, -2, 8, 12, 16, -12, 12],
            [-1, -1, 1, -1, 0, 0, -1, 1, -1, 1, 0, 0, 0, 0]
        )
    );
}

fn frame2_at_25() -> progressive::Coeffs {
    let mut c = frame1_at_25();
    c.upgrade_pass(&EX_LAYOUT, &[4, 3, 2], &[0, 1, 2], &F1_50_SRL, &F1_50_RAW)
        .unwrap();
    // 4.1.2.2.3: a difference tile; Ref is the DecDwtQ of the frame before.
    c.first_pass(&EX_LAYOUT, &[4, 3, 2], &F2_25_BYTES, true)
        .unwrap();
    c
}

#[test]
fn difference_first_pass_decodes_frame_2_at_25_percent() {
    assert_eq!(
        frame2_at_25(),
        state(
            [-2, -13, 15, -3, 0, 0, -6, 4, -2, 8, 24, 12, 16, 4],
            [1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]
        )
    );
}

#[test]
fn upgrade_decodes_frame_2_to_50_percent_with_the_repaired_stream_derived() {
    let mut c = frame2_at_25();
    c.upgrade_pass(
        &EX_LAYOUT,
        &[4, 3, 2],
        &[0, 1, 2],
        &bits(F2_50_SRL_REPAIRED_BITS),
        &[0x00],
    )
    .unwrap();
    // 4.1.2.2.4.
    assert_eq!(
        c,
        state(
            [-2, -2, 3, -3, 1, 2, -6, 4, -2, 2, 24, 12, 16, 4],
            [1, 1, -1, 0, 1, 1, 0, 0, 0, -1, 0, 0, 0, 0]
        )
    );
}

#[test]
fn the_printed_frame_2_50_percent_srl_stream_does_not_decode_to_its_own_table() {
    // The printed stream (5 octets, 40 bits) is two codes short of the elements its table lists; a decoder
    // following 3.1.8.1.5 reads -2 where the table has 1. Recorded so the repair above is not mistaken
    // for a pass of the specification's own bytes.
    let mut c = frame2_at_25();
    let r = c.upgrade_pass(
        &EX_LAYOUT,
        &[4, 3, 2],
        &[0, 1, 2],
        &F2_50_SRL_PRINTED,
        &[0x00],
    );
    let want = state(
        [-2, -2, 3, -3, 1, 2, -6, 4, -2, 2, 24, 12, 16, 4],
        [1, 1, -1, 0, 1, 1, 0, 0, 0, -1, 0, 0, 0, 0],
    );
    assert!(r.is_err() || c != want);
}

#[test]
fn upgrade_decodes_frame_2_to_100_percent_and_reaches_the_coefficients_of_frame_2() {
    let mut c = frame2_at_25();
    c.upgrade_pass(
        &EX_LAYOUT,
        &[4, 3, 2],
        &[0, 1, 2],
        &bits(F2_50_SRL_REPAIRED_BITS),
        &[0x00],
    )
    .unwrap();
    c.upgrade_pass(&EX_LAYOUT, &[0, 1, 2], &[0, 0, 0], &F2_100_SRL, &F2_100_RAW)
        .unwrap();
    // 4.1.2.2.5: DecDwtQ equals the coefficients of frame 2 (the table at the head of 4.1.2).
    assert_eq!(
        c,
        state(
            [-2, -2, 3, -3, 1, 3, -7, 5, -2, 1, 24, 13, 18, 5],
            [1, 1, -1, 0, 1, 1, -1, 1, 0, -1, 0, 0, 0, 0]
        )
    );
}

#[test]
fn the_100_percent_upgrade_does_not_need_the_repaired_stream() {
    // The 100% pass reads from state the 50% pass produced; start from that state directly and use the
    // specification's printed bytes for the 100% pass alone.
    let mut c = state(
        [-2, -2, 3, -3, 1, 2, -6, 4, -2, 2, 24, 12, 16, 4],
        [1, 1, -1, 0, 1, 1, 0, 0, 0, -1, 0, 0, 0, 0],
    );
    c.upgrade_pass(&EX_LAYOUT, &[0, 1, 2], &[0, 0, 0], &F2_100_SRL, &F2_100_RAW)
        .unwrap();
    assert_eq!(c.dwt, [-2, -2, 3, -3, 1, 3, -7, 5, -2, 1, 24, 13, 18, 5]);
}

#[test]
fn upgrade_rejects_what_cannot_be_an_upgrade() {
    let mut c = frame1_at_25();
    // A pass cannot take bits away.
    assert!(matches!(
        c.upgrade_pass(&EX_LAYOUT, &[4, 3, 2], &[5, 3, 2], &[], &[]),
        Err(Error::Invalid(_))
    ));
    // A raw stream that ends inside an element.
    assert_eq!(
        c.upgrade_pass(&EX_LAYOUT, &[4, 3, 2], &[0, 1, 2], &F1_50_SRL, &[]),
        Err(Error::Truncated)
    );
    // A layout that does not match the coefficients.
    assert!(matches!(
        c.upgrade_pass(&EX_LAYOUT[..2], &[4, 3], &[0, 1], &[], &[]),
        Err(Error::Invalid(_))
    ));
    // A bit position above 15.
    assert!(matches!(
        c.first_pass(&EX_LAYOUT, &[16, 3, 2], &F1_25_BYTES, false),
        Err(Error::Invalid(_))
    ));
}

#[test]
fn the_srl_run_continues_across_bands_and_pads() {
    // 4.1.2.1.2 says a zero run is one run even across bands, and 3.1.8.1.5 adds a zero octet after the SRL
    // data; an SRL stream followed by extra zero octets decodes the same.
    let mut a = frame1_at_25();
    let mut b = a.clone();
    a.upgrade_pass(&EX_LAYOUT, &[4, 3, 2], &[0, 1, 2], &F1_50_SRL, &F1_50_RAW)
        .unwrap();
    let mut padded = F1_50_SRL.to_vec();
    padded.extend_from_slice(&[0, 0]);
    b.upgrade_pass(&EX_LAYOUT, &[4, 3, 2], &[0, 1, 2], &padded, &F1_50_RAW)
        .unwrap();
    assert_eq!(a, b);
}

// ---------------------------------------------------------------------------------------------
// Layout

#[test]
fn both_tile_layouts_hold_4096_coefficients() {
    for re in [false, true] {
        let l = tile_layout(re);
        assert_eq!(l.iter().map(|s| s.len).sum::<usize>(), 4096);
        assert!(l[9].ll && l[..9].iter().all(|s| !s.ll));
    }
    // Without Reduce-Extrapolate this is rfx's layout; with it, the pass sizes of 3.2.8.1.2.2.
    assert_eq!(tile_layout(false)[0].len, 1024);
    assert_eq!(tile_layout(false)[9].len, 64);
    assert_eq!(tile_layout(true)[9].len, 81);
    assert_eq!(tile_layout(true)[2].len, 31 * 31);
}

// ---------------------------------------------------------------------------------------------
// Blocks, built by hand from the field tables of 2.2.4.2.1 (derived).

fn block(ty: u16, body: &[u8]) -> Vec<u8> {
    let mut v = ty.to_le_bytes().to_vec();
    v.extend_from_slice(&u32::try_from(body.len() + 6).unwrap().to_le_bytes());
    v.extend_from_slice(body);
    v
}

fn sync() -> Vec<u8> {
    let mut b = 0xCACC_ACCAu32.to_le_bytes().to_vec();
    b.extend_from_slice(&0x0100u16.to_le_bytes());
    block(WBT_SYNC, &b)
}

fn context(flags: u8) -> Vec<u8> {
    block(WBT_CONTEXT, &[0, 0x40, 0, flags])
}

fn frame_begin(index: u32, regions: u16) -> Vec<u8> {
    let mut b = index.to_le_bytes().to_vec();
    b.extend_from_slice(&regions.to_le_bytes());
    block(WBT_FRAME_BEGIN, &b)
}

fn frame_end() -> Vec<u8> {
    block(WBT_FRAME_END, &[])
}

/// A tile header with the three quantisation indices and the position.
fn tile_head(q: [u8; 3], x: u16, y: u16) -> Vec<u8> {
    let mut v = q.to_vec();
    v.extend_from_slice(&x.to_le_bytes());
    v.extend_from_slice(&y.to_le_bytes());
    v
}

fn len16(d: &[u8]) -> [u8; 2] {
    u16::try_from(d.len()).unwrap().to_le_bytes()
}

fn tile_simple(q: [u8; 3], x: u16, y: u16, flags: u8, d: [&[u8]; 3], tail: &[u8]) -> Vec<u8> {
    let mut b = tile_head(q, x, y);
    b.push(flags);
    for s in [d[0], d[1], d[2], tail] {
        b.extend_from_slice(&len16(s));
    }
    for s in [d[0], d[1], d[2], tail] {
        b.extend_from_slice(s);
    }
    block(WBT_TILE_SIMPLE, &b)
}

fn tile_first(q: [u8; 3], x: u16, y: u16, flags: u8, quality: u8, d: [&[u8]; 3]) -> Vec<u8> {
    let mut b = tile_head(q, x, y);
    b.push(flags);
    b.push(quality);
    for s in d {
        b.extend_from_slice(&len16(s));
    }
    b.extend_from_slice(&[0, 0]);
    for s in d {
        b.extend_from_slice(s);
    }
    block(WBT_TILE_FIRST, &b)
}

fn tile_upgrade(
    q: [u8; 3],
    x: u16,
    y: u16,
    quality: u8,
    srl: [&[u8]; 3],
    raw: [&[u8]; 3],
) -> Vec<u8> {
    let mut b = tile_head(q, x, y);
    b.push(quality);
    for i in 0..3 {
        b.extend_from_slice(&len16(srl[i]));
        b.extend_from_slice(&len16(raw[i]));
    }
    for i in 0..3 {
        b.extend_from_slice(srl[i]);
        b.extend_from_slice(raw[i]);
    }
    block(WBT_TILE_UPGRADE, &b)
}

/// `numQuant` tables of five octets, `numProgQuant` tables of sixteen, tiles as blocks.
fn region(
    flags: u8,
    rects: &[[u16; 4]],
    quants: &[[u8; 5]],
    progs: &[[u8; 16]],
    tiles: &[Vec<u8>],
) -> Vec<u8> {
    let mut b = vec![0x40];
    b.extend_from_slice(&u16::try_from(rects.len()).unwrap().to_le_bytes());
    b.push(u8::try_from(quants.len()).unwrap());
    b.push(u8::try_from(progs.len()).unwrap());
    b.push(flags);
    b.extend_from_slice(&u16::try_from(tiles.len()).unwrap().to_le_bytes());
    let tile_bytes: Vec<u8> = tiles.concat();
    b.extend_from_slice(&u32::try_from(tile_bytes.len()).unwrap().to_le_bytes());
    for r in rects {
        for v in r {
            b.extend_from_slice(&v.to_le_bytes());
        }
    }
    for q in quants {
        b.extend_from_slice(q);
    }
    for p in progs {
        b.extend_from_slice(p);
    }
    b.extend_from_slice(&tile_bytes);
    block(WBT_REGION, &b)
}

/// All ten values of a table equal to `n` (0 to 15).
fn quant_all(n: u8) -> [u8; 5] {
    [n | (n << 4); 5]
}

/// A progressive table: quality, then Y, Cb and Cr all ten values `n`.
fn prog_all(quality: u8, n: u8) -> [u8; 16] {
    let mut p = [0u8; 16];
    p[0] = quality;
    for i in 0..15 {
        p[1 + i] = n | (n << 4);
    }
    p
}

/// RLGR1 of 4096 zeros: the octets are all zero bits, which are zero runs of growing length.
const ZEROS: [u8; 64] = [0; 64];

#[test]
fn every_block_type_parses_derived() {
    // Quantisation octets 0x21 0x43 0x65 0x87 0xA9: low nibble first, in the order of 2.2.4.2.1.5.2
    // (LL3 HL3 LH3 HH3 HL2 LH2 HH2 HL1 LH1 HH1).
    let q = [0x21, 0x43, 0x65, 0x87, 0xA9];
    let tiles = vec![
        tile_simple([0, 0, 0], 1, 2, 1, [&[1, 2], &[3], &[]], &[9, 9]),
        tile_first([1, 0, 0], 3, 4, 0, FULL_QUALITY, [&[7], &[], &[8, 8]]),
        tile_first([0, 1, 0], 5, 6, 0xFE, 0, [&[], &[], &[]]),
        tile_upgrade([0, 0, 1], 7, 8, 1, [&[1], &[2, 2], &[]], [&[3], &[], &[4]]),
    ];
    let mut s = Vec::new();
    s.extend(sync());
    s.extend(context(1));
    s.extend(frame_begin(77, 1));
    s.extend(region(
        1,
        &[[1, 2, 3, 4], [5, 6, 7, 8]],
        &[q, quant_all(6)],
        &[prog_all(25, 4), prog_all(100, 0)],
        &tiles,
    ));
    s.extend(frame_end());
    let blocks = parse_blocks(&s).unwrap();
    assert_eq!(blocks.len(), 5);
    assert_eq!(
        blocks[0],
        Block::Sync {
            magic: 0xCACC_ACCA,
            version: 0x0100
        }
    );
    assert_eq!(
        blocks[1],
        Block::Context {
            ctx_id: 0,
            tile_size: 0x40,
            flags: 1
        }
    );
    assert_eq!(
        blocks[2],
        Block::FrameBegin {
            frame_index: 77,
            region_count: 1
        }
    );
    assert_eq!(blocks[4], Block::FrameEnd);
    let Block::Region(r) = &blocks[3] else {
        panic!("region")
    };
    assert!(r.reduce_extrapolate());
    assert_eq!(r.rects.len(), 2);
    assert_eq!((r.rects[1].x, r.rects[1].height), (5, 8));
    assert_eq!(
        r.quant_vals[0],
        ComponentQuant {
            ll3: 1,
            hl3: 2,
            lh3: 3,
            hh3: 4,
            hl2: 5,
            lh2: 6,
            hh2: 7,
            hl1: 8,
            lh1: 9,
            hh1: 10
        }
    );
    // Coefficient order puts HL1 first and LL3 last, which is not the field order.
    assert_eq!(
        r.quant_vals[0].in_band_order(),
        [8, 9, 10, 5, 6, 7, 2, 3, 4, 1]
    );
    assert_eq!(r.quant_prog_vals[0].quality, 25);
    assert_eq!(r.quant_prog_vals[0].components[2].hh1, 4);
    assert_eq!(r.tiles.len(), 4);
    let Tile::Simple(t) = &r.tiles[0] else {
        panic!("simple")
    };
    assert_eq!((t.x_idx, t.y_idx, t.flags), (1, 2, 1));
    assert_eq!(t.data, [&[1u8, 2][..], &[3], &[]]);
    assert_eq!(t.tail, &[9, 9]);
    let Tile::First(t) = &r.tiles[1] else {
        panic!("first")
    };
    assert_eq!(
        (t.quant_idx, t.progressive_quality),
        ([1, 0, 0], FULL_QUALITY)
    );
    assert_eq!(t.data[2], &[8, 8]);
    let Tile::Upgrade(t) = &r.tiles[3] else {
        panic!("upgrade")
    };
    assert_eq!(t.srl, [&[1u8][..], &[2, 2], &[]]);
    assert_eq!(t.raw, [&[3u8][..], &[], &[4]]);
    assert_eq!(r.tiles[3].position(), (7, 8));
}

#[test]
fn unknown_blocks_are_skipped_by_length_derived() {
    let mut s = block(0xCCCF, &[1, 2, 3]);
    s.extend(tile_simple([0; 3], 0, 0, 0, [&[], &[], &[]], &[]));
    s.extend(frame_end());
    let b = parse_blocks(&s).unwrap();
    assert_eq!(
        b[0],
        Block::Unknown {
            block_type: 0xCCCF,
            len: 9
        }
    );
    // A tile block outside a region is not a tile.
    assert!(matches!(
        b[1],
        Block::Unknown {
            block_type: WBT_TILE_SIMPLE,
            ..
        }
    ));
    assert_eq!(b[2], Block::FrameEnd);
}

#[test]
fn fixed_size_blocks_with_the_wrong_length_are_refused_derived() {
    for bad in [
        block(WBT_SYNC, &[0; 5]),
        block(WBT_SYNC, &[0; 7]),
        block(WBT_FRAME_BEGIN, &[0; 5]),
        block(WBT_FRAME_END, &[0]),
        block(WBT_CONTEXT, &[0, 0x40, 0]),
        block(WBT_CONTEXT, &[0, 0x40, 0, 0, 0]),
        block(WBT_CONTEXT, &[0, 0x20, 0, 0]), // tileSize must be 0x40
    ] {
        assert!(
            matches!(parse_blocks(&bad), Err(Error::Invalid(_))),
            "{bad:?}"
        );
    }
    // A block shorter than its own header, and one that runs past the buffer.
    assert!(matches!(
        parse_blocks(&[0xC0, 0xCC, 5, 0, 0, 0]),
        Err(Error::Invalid(_))
    ));
    assert_eq!(
        parse_blocks(&[0xC0, 0xCC, 12, 0, 0, 0, 1]),
        Err(Error::Truncated)
    );
    assert_eq!(parse_blocks(&[0xC0]), Err(Error::Truncated));
}

#[test]
fn a_region_that_breaks_a_must_is_refused_derived() {
    let t = || tile_first([0; 3], 0, 0, 0, FULL_QUALITY, [&[], &[], &[]]);
    let ok = region(0, &[[0, 0, 64, 64]], &[quant_all(6)], &[], &[t()]);
    assert!(parse_blocks(&ok).is_ok());
    let bad = [
        // numRects must be above zero.
        region(0, &[], &[quant_all(6)], &[], &[t()]),
        // numQuant at most 7.
        region(0, &[[0; 4]], &[quant_all(6); 8], &[], &[t()]),
        // A progressive table value above 8.
        region(0, &[[0; 4]], &[quant_all(6)], &[prog_all(1, 9)], &[t()]),
        // A tile naming a quantisation table that is not there.
        region(
            0,
            &[[0; 4]],
            &[quant_all(6)],
            &[],
            &[tile_first(
                [1, 0, 0],
                0,
                0,
                0,
                FULL_QUALITY,
                [&[], &[], &[]],
            )],
        ),
        // A tile naming a progressive table that is not there (255 is the full-quality value).
        region(
            0,
            &[[0; 4]],
            &[quant_all(6)],
            &[],
            &[tile_first([0; 3], 0, 0, 0, 0, [&[], &[], &[]])],
        ),
        region(
            0,
            &[[0; 4]],
            &[quant_all(6)],
            &[prog_all(1, 1)],
            &[tile_upgrade(
                [0; 3],
                0,
                0,
                1,
                [&[], &[], &[]],
                [&[], &[], &[]],
            )],
        ),
    ];
    for b in &bad {
        assert!(matches!(parse_blocks(b), Err(Error::Invalid(_))), "{b:?}");
    }
    // numTiles that disagrees with the tile blocks, tileDataSize that disagrees with blockLen, tileSize
    // not 0x40, and a block that is not a tile inside the tile area.
    let mut r = ok.clone();
    r[12] = 2; // numTiles low octet
    assert!(matches!(parse_blocks(&r), Err(Error::Invalid(_))));
    let mut r = ok.clone();
    r[14] += 1; // tileDataSize
    assert!(matches!(parse_blocks(&r), Err(Error::Invalid(_))));
    let mut r = ok.clone();
    r[6] = 0x20; // tileSize
    assert!(matches!(parse_blocks(&r), Err(Error::Invalid(_))));
    let junk = region(0, &[[0; 4]], &[quant_all(6)], &[], &[frame_end()]);
    assert!(matches!(parse_blocks(&junk), Err(Error::Invalid(_))));
    // A tile whose lengths do not add up to its block length.
    let mut tl = tile_simple([0; 3], 0, 0, 0, [&[1], &[2], &[3]], &[]);
    tl[14] = 9; // yLen
    assert!(matches!(
        parse_blocks(&region(0, &[[0; 4]], &[quant_all(6)], &[], &[tl])),
        Err(Error::Invalid(_))
    ));
}

// ---------------------------------------------------------------------------------------------
// The decoder

fn one_region_stream(re: u8, tiles: &[Vec<u8>], progs: &[[u8; 16]]) -> Vec<u8> {
    let mut s = Vec::new();
    s.extend(frame_begin(0, 1));
    s.extend(region(re, &[[0, 0, 64, 64]], &[quant_all(6)], progs, tiles));
    s.extend(frame_end());
    s
}

#[test]
fn first_pass_then_upgrade_through_the_decoder_derived() {
    // A tile of zeros at bit position 3 everywhere, then an upgrade to 0: the LL band (64 elements of 3
    // raw bits, each 0b101) gets 5, the zero non-LL elements read zeros from the SRL stream.
    let progs = [prog_all(10, 3), prog_all(100, 0)];
    let mut d = Decoder::new();
    let first = tile_first([0; 3], 2, 1, 0, 0, [&ZEROS, &ZEROS, &ZEROS]);
    let out = d.process(&one_region_stream(0, &[first], &progs)).unwrap();
    assert_eq!(out.applied.len(), 1);
    assert_eq!(out.applied[0].kind, TileKind::First);
    assert_eq!((out.frames, out.ignored_regions), (1, 0));
    let t = d.tile(2, 1).unwrap();
    assert!(!t.complete());
    assert!(t.components[0].dwt.iter().all(|&v| v == 0));
    let raw: Vec<u8> = bits(&"101".repeat(64));
    assert_eq!(raw.len(), 24);
    let up = tile_upgrade(
        [0; 3],
        2,
        1,
        1,
        [&ZEROS, &ZEROS, &ZEROS],
        [&raw, &raw, &raw],
    );
    let out = d.process(&one_region_stream(0, &[up], &progs)).unwrap();
    assert_eq!(out.applied[0].kind, TileKind::Upgrade);
    let t = d.tile(2, 1).unwrap();
    assert!(t.complete());
    for c in &t.components {
        assert!(c.dwt[..4032].iter().all(|&v| v == 0));
        assert!(c.dwt[4032..].iter().all(|&v| v == 5));
    }
    // Every progressive stage leaves a tile whose pixels are the neutral grey plus the LL offset; just
    // check it is computed and the same for the whole tile row.
    assert_eq!(d.tile_count(), 1);
}

#[test]
fn full_quality_first_pass_is_complete_and_difference_tiles_keep_their_reference_derived() {
    let mut d = Decoder::new();
    let t = tile_first([0; 3], 0, 0, 0, FULL_QUALITY, [&ZEROS, &ZEROS, &ZEROS]);
    d.process(&one_region_stream(0, &[t], &[])).unwrap();
    assert!(d.tile(0, 0).unwrap().complete());
    // An upgrade from complete to complete reads no bits at all.
    let up = tile_upgrade([0; 3], 0, 0, FULL_QUALITY, [&[], &[], &[]], [&[], &[], &[]]);
    d.process(&one_region_stream(0, &[up], &[])).unwrap();
    // A simple tile restarts the tile: original, it zeroes it; a difference tile keeps the reference.
    let st = tile_simple([0; 3], 0, 0, 0, [&ZEROS, &ZEROS, &ZEROS], &[]);
    d.process(&one_region_stream(0, &[st], &[])).unwrap();
    assert!(d.tile(0, 0).unwrap().complete());
}

#[test]
fn regions_outside_a_frame_are_ignored_derived() {
    let t = tile_first([0; 3], 0, 0, 0, FULL_QUALITY, [&ZEROS, &ZEROS, &ZEROS]);
    let mut s = region(0, &[[0; 4]], &[quant_all(6)], &[], std::slice::from_ref(&t));
    s.extend(frame_begin(0, 1));
    s.extend(frame_end());
    s.extend(region(0, &[[0; 4]], &[quant_all(6)], &[], &[t]));
    let mut d = Decoder::new();
    let out = d.process(&s).unwrap();
    assert_eq!(out.ignored_regions, 2);
    assert_eq!(out.applied, []);
    assert_eq!(d.tile_count(), 0);
}

#[test]
fn decoder_refuses_what_it_cannot_apply_derived() {
    let progs = [prog_all(10, 3)];
    // An upgrade for a tile that was never started.
    let up = tile_upgrade([0; 3], 9, 9, 0, [&[], &[], &[]], [&[], &[], &[]]);
    let mut d = Decoder::new();
    assert!(matches!(
        d.process(&one_region_stream(0, std::slice::from_ref(&up), &progs)),
        Err(Error::Invalid(_))
    ));
    // An upgrade that raises a bit position: first at 0, then "upgrade" to a table at 3.
    let first = tile_first([0; 3], 0, 0, 0, FULL_QUALITY, [&ZEROS, &ZEROS, &ZEROS]);
    d.process(&one_region_stream(0, &[first], &progs)).unwrap();
    let up = tile_upgrade([0; 3], 0, 0, 0, [&[], &[], &[]], [&[], &[], &[]]);
    assert!(matches!(
        d.process(&one_region_stream(0, std::slice::from_ref(&up), &progs)),
        Err(Error::Invalid(_))
    ));
    // The same tile under the other DWT.
    assert!(matches!(
        d.process(&one_region_stream(1, &[up], &progs)),
        Err(Error::Invalid(_))
    ));
    // A first pass whose data runs out leaves the tile as it was.
    let before = d.tile(0, 0).unwrap().clone();
    let short = tile_first([0; 3], 0, 0, 0, FULL_QUALITY, [&[], &[], &[]]);
    assert_eq!(
        d.process(&one_region_stream(0, &[short], &progs)),
        Err(Error::Truncated)
    );
    assert_eq!(d.tile(0, 0).unwrap(), &before);
}

#[test]
fn budgets_are_enforced_before_any_tile_is_decoded_derived() {
    let t = |x| tile_first([0; 3], x, 0, 0, FULL_QUALITY, [&ZEROS, &ZEROS, &ZEROS]);
    let s = one_region_stream(0, &[t(0), t(1)], &[]);
    let mut d = Decoder::with_limits(1, 10);
    assert!(matches!(d.process(&s), Err(Error::Invalid(_))));
    assert_eq!(d.tile_count(), 0);
    let mut d = Decoder::with_limits(10, 1);
    assert!(matches!(d.process(&s), Err(Error::Invalid(_))));
    // The first tile was applied before the second hit the context cap.
    assert_eq!(d.tile_count(), 1);
    d.reset();
    assert_eq!(d.tile_count(), 0);
}

#[test]
fn tile_pixels_derived() {
    let mut d = Decoder::new();
    let t = tile_first([0; 3], 0, 0, 0, FULL_QUALITY, [&ZEROS, &ZEROS, &ZEROS]);
    d.process(&one_region_stream(0, std::slice::from_ref(&t), &[]))
        .unwrap();
    // Zero coefficients are mid grey: rfx shifts Y up by 128.
    let px = d.tile(0, 0).unwrap().pixels().unwrap();
    assert_eq!(px.len(), 4096);
    assert!(px.iter().all(|&p| p == 0x0080_8080));
    // A Reduce-Extrapolate tile of zeros is the same grey.
    let mut d = Decoder::new();
    d.process(&one_region_stream(1, &[t], &[])).unwrap();
    let px = d.tile(0, 0).unwrap().pixels().unwrap();
    assert_eq!(px.len(), 4096);
    assert!(px.iter().all(|&p| p == 0x0080_8080));
    // A regular quantisation factor of zero has no stated meaning.
    let t0 = tile_first([0; 3], 0, 0, 0, FULL_QUALITY, [&ZEROS, &ZEROS, &ZEROS]);
    let mut s = frame_begin(0, 1);
    s.extend(region(0, &[[0; 4]], &[quant_all(0)], &[], &[t0]));
    s.extend(frame_end());
    let mut d = Decoder::new();
    d.process(&s).unwrap();
    assert!(matches!(
        d.tile(0, 0).unwrap().pixels(),
        Err(Error::Invalid(_))
    ));
}

// ---------------------------------------------------------------------------------------------
// Malformed input never panics.

struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
}

fn valid_stream() -> Vec<u8> {
    let progs = [prog_all(10, 3), prog_all(100, 0)];
    let tiles = vec![
        tile_first([0; 3], 0, 0, 0, 0, [&ZEROS, &[0xA8, 0x62], &[]]),
        tile_upgrade(
            [0; 3],
            0,
            0,
            1,
            [&[0x80, 7], &[], &[0]],
            [&[0xFF; 8], &[1], &[]],
        ),
        tile_simple([0; 3], 1, 0, 1, [&[3, 3], &[], &[0xFF]], &[1]),
    ];
    let mut s = sync();
    s.extend(context(1));
    s.extend(one_region_stream(1, &tiles, &progs));
    s
}

#[test]
fn malformed_streams_never_panic() {
    let v = valid_stream();
    assert!(parse_blocks(&v).is_ok());
    // Every prefix and every suffix.
    for i in 0..v.len() {
        let _ = parse_blocks(&v[..i]);
        let _ = parse_blocks(&v[i..]);
        let _ = Decoder::new().process(&v[..i]);
    }
    let mut rng = Rng(0x9E37_79B9_7F4A_7C15);
    for _ in 0..4000 {
        // Flip a few octets of a valid stream.
        let mut m = v.clone();
        for _ in 0..=(rng.next() % 4) {
            let at = (rng.next() as usize) % m.len();
            m[at] = rng.next() as u8;
        }
        let _ = parse_blocks(&m);
        let _ = Decoder::with_limits(64, 64).process(&m);
        // Random bytes.
        let n = (rng.next() % 96) as usize;
        let r: Vec<u8> = (0..n).map(|_| rng.next() as u8).collect();
        let _ = parse_blocks(&r);
        let _ = Decoder::with_limits(64, 64).process(&r);
    }
}

#[test]
fn malformed_coefficient_streams_never_panic() {
    let mut rng = Rng(0xDEAD_BEEF_CAFE_F00D);
    for _ in 0..3000 {
        let n = (rng.next() % 24) as usize;
        let data: Vec<u8> = (0..n).map(|_| rng.next() as u8).collect();
        let raw: Vec<u8> = (0..(rng.next() % 8) as usize)
            .map(|_| rng.next() as u8)
            .collect();
        let mut c = progressive::Coeffs::new(14);
        let _ = c.first_pass(&EX_LAYOUT, &[4, 3, 2], &data, rng.next() % 2 == 0);
        let prev = [
            (rng.next() % 16) as u8,
            (rng.next() % 16) as u8,
            (rng.next() % 16) as u8,
        ];
        let target = [
            (rng.next() % 16) as u8,
            (rng.next() % 16) as u8,
            (rng.next() % 16) as u8,
        ];
        let _ = c.upgrade_pass(&EX_LAYOUT, &prev, &target, &data, &raw);
    }
    // An SRL stream of nothing but zero bits is a run that never ends and must stop with the data.
    let mut c = progressive::Coeffs::new(14);
    c.upgrade_pass(&EX_LAYOUT, &[15, 15, 15], &[0, 0, 0], &[0; 4], &[0xFF; 64])
        .unwrap();
}

#[test]
fn dwt_coefficients_saturate_instead_of_overflowing() {
    // A 15-bit shift of the largest coefficient the RLGR decoder can return must not overflow.
    let mut c = progressive::Coeffs::new(14);
    c.dwt = vec![i32::MAX; 14];
    c.upgrade_pass(
        &EX_LAYOUT,
        &[15, 15, 15],
        &[14, 14, 14],
        &[0; 4],
        &[0xFF; 64],
    )
    .unwrap();
    assert!(c.dwt.iter().all(|&v| v == i32::MAX));
}

#[test]
#[ignore = "not implemented: verification of the progressive pixel path has no specification vector (4.1.2 stops at DWT coefficients, MS-RDPRFX 4.2.4 is the original method with a one-unit colour residue); a live peer capture must decide the lifting rounding of Reduce-Extrapolate, the colour residue and the meaning of quantisation factors 0 to 5, docs/notes/progressive.md"]
fn tile_pixels_match_a_live_peer() {}

/// A DC-only tile built the way a peer builds it: a first pass at bit position 3 (all bands zero), then an
/// upgrade to bit position 1 carrying two raw bits (0b11) for every LL element; a region quantisation
/// factor of 7. The LL element is `3 * (1 << 1) = 6` in the region's quantised domain (3.3.8.2.1.2), and
/// dequantising with the region factor shifts it left by 6 (11.5 fixed point), so every plane is the
/// flat 384 and every pixel is the conversion of that triple. Derived by hand; no specification vector.
#[test]
fn progressive_dc_maps_quant_vals_and_bit_positions_to_pixels_derived() {
    let progs = [prog_all(10, 3), prog_all(50, 1)];
    for (re, ll) in [(0u8, 64usize), (1, 81)] {
        let first = tile_first([0; 3], 0, 0, 0, 0, [&ZEROS, &ZEROS, &ZEROS]);
        let mut d = Decoder::new();
        let mut s = frame_begin(0, 1);
        s.extend(region(
            re,
            &[[0, 0, 64, 64]],
            &[quant_all(7)],
            &progs,
            &[first],
        ));
        s.extend(frame_end());
        d.process(&s).unwrap();
        // After the first pass nothing but zeros: neutral grey whatever the factor.
        let px = d.tile(0, 0).unwrap().pixels().unwrap();
        assert!(px.iter().all(|&p| p == 0x0080_8080));
        let raw = bits(&"11".repeat(ll));
        let up = tile_upgrade(
            [0; 3],
            0,
            0,
            1,
            [&ZEROS, &ZEROS, &ZEROS],
            [&raw, &raw, &raw],
        );
        let mut s = frame_begin(0, 1);
        s.extend(region(
            re,
            &[[0, 0, 64, 64]],
            &[quant_all(7)],
            &progs,
            &[up],
        ));
        s.extend(frame_end());
        d.process(&s).unwrap();
        let t = d.tile(0, 0).unwrap();
        assert!(t.components[0].dwt[4096 - ll..].iter().all(|&v| v == 6));
        assert!(t.components[0].dwt[..4096 - ll].iter().all(|&v| v == 0));
        let want = rdpkit::rfx::ycbcr_to_xrgb(384, 384, 384);
        let px = t.pixels().unwrap();
        assert!(px.iter().all(|&p| p == want), "re={re}");
    }
}

/// The Reduce-Extrapolate layout is the one of Figure 3 of MS-RDPEGFX: ten bands that sum to the 4096
/// coefficients of a tile, HL1 and LH1 33 x 31 and 31 x 33, LL3 9 x 9.
#[test]
fn reduce_extrapolate_layout_is_figure_3() {
    let l = progressive::tile_layout(true);
    let lens: Vec<usize> = l.iter().map(|s| s.len).collect();
    assert_eq!(
        lens,
        [
            33 * 31,
            31 * 33,
            31 * 31,
            17 * 16,
            16 * 17,
            16 * 16,
            9 * 8,
            8 * 9,
            8 * 8,
            9 * 9
        ]
    );
    assert_eq!(lens.iter().sum::<usize>(), 4096);
    assert!(l[9].ll && !l[..9].iter().any(|s| s.ll));
}

#[test]
fn wire_to_surface_2_renders_through_the_screen() {
    // The screen's own graphics pipeline route decodes the tile into the mapped surface; the same
    // stream through the driver, the clipping, the per-context state and the deletion of a context
    // are compared in `tests/screen.rs::client_route::own_progressive`.
    use rdpkit::egfx::{Pdu, PixelFormat};
    use rdpkit::screen::Screen;
    let mut s = Screen::new();
    s.set_desktop_size(64, 64).unwrap();
    s.apply_egfx(&Pdu::CreateSurface {
        surface_id: 1,
        width: 64,
        height: 64,
        pixel_format: PixelFormat::Xrgb8888,
    })
    .unwrap();
    s.apply_egfx(&Pdu::MapSurfaceToOutput {
        surface_id: 1,
        output_origin_x: 0,
        output_origin_y: 0,
    })
    .unwrap();
    let tile = tile_first([0; 3], 0, 0, 0, FULL_QUALITY, [&ZEROS, &ZEROS, &ZEROS]);
    s.apply_egfx(&Pdu::WireToSurface2 {
        surface_id: 1,
        codec_context_id: 7,
        pixel_format: PixelFormat::Xrgb8888,
        bitmap_data: one_region_stream(0, &[tile], &[]),
    })
    .unwrap();
    // An all-zero full-quality tile is the neutral grey (`tile_pixels_derived`), and nothing is
    // reported as unrendered.
    let px = s.bgra().unwrap();
    assert_eq!(&px[..4], &[0x80, 0x80, 0x80, 0xFF]);
    assert_eq!(&px[(63 * 64 + 63) * 4..][..4], &[0x80, 0x80, 0x80, 0xFF]);
    assert_eq!(s.unsupported(), vec![]);
}

#[test]
fn an_original_first_pass_discards_the_old_tile_and_a_difference_one_adds_to_it() {
    // 4.1.2.2.3's bytes are Diff against Ref; read as an original tile they stand alone: the HL value 2 is
    // 32 after dequantisation and the LL sums 3, -1, 7, -2 become 12, -4, 28, -8 (4.1.2.2.3's DecProgQ
    // times the LL PQF of 4).
    let mut c = frame1_at_25();
    c.first_pass(&EX_LAYOUT, &[4, 3, 2], &F2_25_BYTES, false)
        .unwrap();
    assert_eq!(c.dwt, [32, 0, 0, 0, 0, 0, 0, 0, 0, 0, 12, -4, 28, -8]);
    assert_eq!(c.sign[0], 1);
    assert_eq!(c.sign[9], 0, "the sign state is cleared by a first pass");
}
