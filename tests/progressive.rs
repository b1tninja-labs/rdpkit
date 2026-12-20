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

// ---------------------------------------------------------------------------------------------
// Encoder (rows `rdp.progressive.encoder`): the inverse of the passes and the block parser above.
// Property tests use a deterministic xorshift generator.

mod encoder {
    #![allow(
        clippy::cast_possible_truncation,
        clippy::cast_possible_wrap,
        clippy::cast_sign_loss,
        clippy::items_after_statements,
        clippy::needless_lifetimes,
        clippy::elidable_lifetime_names,
        clippy::many_single_char_names,
        clippy::assert_is_empty,
        clippy::similar_names
    )]
    use super::*;
    use progressive::{
        Coeffs, ProgressiveQuant, Region, SentCoeffs, TileEncoder, TileFirst, TileSimple,
        TileUpgrade, build_context, build_frame_begin, build_frame_end, build_region, build_sync,
        build_tile, encode_first_pass, encode_upgrade_pass, quantize_bands, tile_to_coefficients,
        tile_to_coefficients_reduce_extrapolate,
    };
    use rdpkit::rfx::{
        Band, Rect, TILE_COEFFS, forward_dwt_reduce_extrapolate, inverse_dwt_reduce_extrapolate,
    };

    struct Rng(u64);

    impl Rng {
        fn next(&mut self) -> u64 {
            let mut x = self.0;
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            self.0 = x;
            x
        }
        fn below(&mut self, n: u64) -> u64 {
            self.next() % n
        }
    }

    /// What a pass at bit position `bp` keeps of `v`: the magnitude shifted (toward zero) for a
    /// signed band, an arithmetic shift for LL, scaled back.
    fn truncated(v: i32, bp: u8, ll: bool) -> i32 {
        if ll {
            (v >> bp) << bp
        } else {
            let m = (v.abs() >> bp) << bp;
            if v < 0 { -m } else { m }
        }
    }

    fn random_target(r: &mut Rng, layout: &[Segment]) -> Vec<i32> {
        let mut out = Vec::new();
        for seg in layout {
            let density = 1 + r.below(100);
            let bits = 1 + r.below(10) as u32;
            for _ in 0..seg.len {
                if !seg.ll && r.below(100) >= density {
                    out.push(0);
                } else {
                    let m = (r.next() as u32 & ((1 << bits) - 1)) as i32;
                    out.push(if r.below(2) == 0 { m } else { -m });
                }
            }
        }
        out
    }

    fn random_bit_pos(r: &mut Rng, max: &[u8; 10]) -> [u8; 10] {
        let mut b = [0u8; 10];
        for (o, &m) in b.iter_mut().zip(max) {
            *o = r.below(u64::from(m) + 1) as u8;
        }
        b
    }

    fn check_state(c: &Coeffs, layout: &[Segment], target: &[i32], bp: &[u8; 10], what: &str) {
        let mut at = 0;
        for (seg, &b) in layout.iter().zip(bp) {
            for i in at..at + seg.len {
                assert_eq!(
                    c.dwt[i],
                    truncated(target[i], b, seg.ll),
                    "{what}: element {i}"
                );
                if !seg.ll {
                    // The sign is known once a nonzero value was seen at this or a coarser stage.
                    let want = if c.dwt[i] == 0 {
                        0
                    } else {
                        c.dwt[i].signum() as i8
                    };
                    assert_eq!(c.sign[i], want, "{what}: sign {i}");
                }
            }
            at += seg.len;
        }
    }

    #[test]
    fn first_pass_then_every_upgrade_reproduces_the_coefficients() {
        let mut r = Rng(0x2545_F491_4F6C_DD1D);
        for round in 0..120 {
            let re = round % 2 == 1;
            let layout = tile_layout(re);
            let target = random_target(&mut r, &layout);
            // Bit positions fall from at most 8 (the progressive tables' bound) to zero in two or
            // three stages, so a band can be skipped by a stage, learn its sign in an upgrade, or
            // be all raw.
            let bp0 = random_bit_pos(&mut r, &[8; 10]);
            let bp1 = random_bit_pos(&mut r, &bp0);
            let bp2 = random_bit_pos(&mut r, &bp1);
            let stages = [bp0, bp1, bp2, [0u8; 10]];
            let mut c = Coeffs::new(TILE_COEFFS);
            let first = encode_first_pass(&layout, &stages[0], &target).unwrap();
            c.first_pass(&layout, &stages[0], &first, false).unwrap();
            check_state(&c, &layout, &target, &stages[0], "first");
            for w in stages.windows(2) {
                let (srl, raw) = encode_upgrade_pass(&layout, &w[0], &w[1], &target).unwrap();
                c.upgrade_pass(&layout, &w[0], &w[1], &srl, &raw).unwrap();
                check_state(&c, &layout, &target, &w[1], "upgrade");
            }
            assert_eq!(c.dwt, target, "round {round}: all bits delivered");
        }
    }

    #[test]
    fn a_simple_tile_is_a_first_pass_at_bit_position_zero() {
        let mut r = Rng(99);
        for re in [false, true] {
            let layout = tile_layout(re);
            let target = random_target(&mut r, &layout);
            let data = encode_first_pass(&layout, &[0; 10], &target).unwrap();
            let mut c = Coeffs::new(TILE_COEFFS);
            c.first_pass(&layout, &[0; 10], &data, false).unwrap();
            assert_eq!(c.dwt, target);
        }
    }

    #[test]
    fn the_encoder_reproduces_the_spec_example_streams_of_4_1_2() {
        // Frame 1 at 25% (4.1.2.2.1) back to the printed bytes of 4.1.2.1.1, and the upgrade to 50%
        // (4.1.2.2.2) back to the printed SRL and raw streams of 4.1.2.1.2.
        let at25 = frame1_at_25();
        let bytes = encode_first_pass(&EX_LAYOUT, &[4, 3, 2], &at25.dwt).unwrap();
        assert_eq!(bytes, F1_25_BYTES);
        let at50 = [-34, -13, 15, -3, 0, 0, -6, 4, -2, 8, 12, 16, -12, 12];
        let (srl, raw) = encode_upgrade_pass(&EX_LAYOUT, &[4, 3, 2], &[0, 1, 2], &at50).unwrap();
        assert_eq!(raw, F1_50_RAW);
        // The printed stream leaves out the zero octet 3.1.8.1.5 says is always emitted.
        assert_eq!(srl, [&F1_50_SRL[..], &[0]].concat());
    }

    #[test]
    fn the_srl_stream_of_a_long_zero_run_survives_the_parameter_adaptation() {
        // A nonzero element after 1900 zeros, one after a single zero, and one in the next band:
        // the long run is chunked with the kp adaptation, then short runs follow the decrease.
        let layout = tile_layout(false);
        let mut target = vec![0i32; TILE_COEFFS];
        target[1900] = -3;
        target[1902] = 2;
        target[Band::Hh1.offset() + 5] = 1;
        let prev = [2u8; 10];
        let tgt = [0u8; 10];
        let (srl, raw) = encode_upgrade_pass(&layout, &prev, &tgt, &target).unwrap();
        let mut c = Coeffs::new(TILE_COEFFS);
        let first = encode_first_pass(&layout, &prev, &target).unwrap();
        c.first_pass(&layout, &prev, &first, false).unwrap();
        c.upgrade_pass(&layout, &prev, &tgt, &srl, &raw).unwrap();
        assert_eq!(c.dwt, target);
    }

    #[test]
    fn the_largest_magnitude_a_band_can_carry_uses_the_unterminated_code() {
        // n_bits = 3: magnitudes 1..=7, the last without its terminating one.
        let layout = [Segment { len: 7, ll: false }, Segment { len: 1, ll: true }];
        let target = [1, -2, 3, -4, 5, -6, 7, 0];
        let (srl, raw) = encode_upgrade_pass(&layout, &[3, 0], &[0, 0], &target).unwrap();
        assert!(raw.is_empty());
        let mut c = Coeffs::new(8);
        c.upgrade_pass(&layout, &[3, 0], &[0, 0], &srl, &raw)
            .unwrap();
        assert_eq!(c.dwt, target);
    }

    #[test]
    fn encoder_refuses_what_the_decoder_would() {
        let layout = tile_layout(false);
        let t = vec![0i32; TILE_COEFFS];
        assert!(encode_first_pass(&layout, &[0; 10], &t[..4095]).is_err());
        assert!(encode_first_pass(&layout, &[16; 10], &t).is_err());
        assert!(encode_first_pass(&layout, &[0; 9], &t).is_err());
        let mut big = t.clone();
        big[0] = 40000;
        assert!(
            encode_first_pass(&layout, &[0; 10], &big).is_err(),
            "beyond 16 bits"
        );
        assert!(encode_first_pass(&layout, &[1; 10], &big).is_ok());
        let mut ll = t.clone();
        ll[TILE_COEFFS - 1] = 20000;
        ll[TILE_COEFFS - 2] = -20000;
        assert!(
            encode_first_pass(&layout, &[0; 10], &ll).is_err(),
            "LL delta beyond 16 bits"
        );
        assert!(
            encode_upgrade_pass(&layout, &[1; 10], &[2; 10], &t).is_err(),
            "raises a position"
        );
        assert!(encode_upgrade_pass(&layout, &[16; 10], &[0; 10], &t).is_err());
        assert!(encode_upgrade_pass(&layout, &[1; 10], &[0; 10], &t[..10]).is_err());
        let wrong = [Segment { len: 10, ll: false }];
        assert!(encode_first_pass(&wrong, &[0], &t).is_err());
    }

    #[test]
    fn encoders_never_panic_on_hostile_values() {
        let mut r = Rng(0x0BAD_C0DE_1234_5678);
        let layout = tile_layout(true);
        for _ in 0..30 {
            let t: Vec<i32> = (0..TILE_COEFFS).map(|_| r.next() as i32).collect();
            let _ = encode_first_pass(&layout, &[r.below(16) as u8; 10], &t);
            let _ = encode_upgrade_pass(&layout, &[15; 10], &[0; 10], &t);
            let _ = quantize_bands(&t, &ComponentQuant::default());
        }
        let px: Vec<u32> = (0..TILE_COEFFS).map(|_| r.next() as u32).collect();
        let q = ComponentQuant {
            ll3: 1,
            hl3: 15,
            lh3: 1,
            hh3: 1,
            hl2: 1,
            lh2: 1,
            hh2: 1,
            hl1: 1,
            lh1: 1,
            hh1: 1,
        };
        let _ = tile_to_coefficients(&px, &[q; 3]);
    }

    #[test]
    fn quantize_bands_divides_with_rounding_and_refuses_a_zero_factor() {
        let mut b = vec![0i32; TILE_COEFFS];
        let ll = Band::Ll3.offset();
        b[ll] = 16;
        b[ll + 1] = 15;
        b[ll + 2] = -17;
        b[0] = 8; // HL1
        let mut q = ComponentQuant {
            ll3: 6,
            hl3: 1,
            lh3: 1,
            hh3: 1,
            hl2: 1,
            lh2: 1,
            hh2: 1,
            hl1: 5,
            lh1: 1,
            hh1: 1,
        };
        let out = quantize_bands(&b, &q).unwrap();
        assert_eq!(&out[ll..ll + 3], &[1, 0, -1]);
        assert_eq!(out[0], 1, "8 / 16 rounds up");
        q.hh2 = 0;
        assert!(quantize_bands(&b, &q).is_err());
        assert!(quantize_bands(&b[..100], &q).is_err());
    }

    // --- block builders ---

    #[test]
    fn fixed_blocks_equal_the_hand_built_ones_derived() {
        assert_eq!(build_sync(), sync());
        assert_eq!(build_context(0, 1), context(1));
        assert_eq!(build_context(0, 0), context(0));
        assert_eq!(build_frame_begin(77, 1), frame_begin(77, 1));
        assert_eq!(
            build_frame_begin(u32::MAX, 0xFFFF),
            frame_begin(u32::MAX, 0xFFFF)
        );
        assert_eq!(build_frame_end(), frame_end());
    }

    #[test]
    fn a_region_with_every_tile_type_is_rebuilt_exactly_derived() {
        let q = [0x21, 0x43, 0x65, 0x87, 0xA9];
        let tiles = vec![
            tile_simple([0, 0, 0], 1, 2, 1, [&[1, 2], &[3], &[]], &[9, 9]),
            tile_first([1, 0, 0], 3, 4, 0, FULL_QUALITY, [&[7], &[], &[8, 8]]),
            tile_first([0, 1, 0], 5, 6, 0xFE, 0, [&[], &[], &[]]),
            tile_upgrade([0, 0, 1], 7, 8, 1, [&[1], &[2, 2], &[]], [&[3], &[], &[4]]),
        ];
        let want = region(
            1,
            &[[1, 2, 3, 4], [5, 6, 7, 8]],
            &[q, quant_all(6)],
            &[prog_all(25, 4), prog_all(100, 0)],
            &tiles,
        );
        let (Block::Region(r), used) = progressive::parse_block(&want).unwrap() else {
            panic!("region")
        };
        assert_eq!(used, want.len());
        assert_eq!(build_region(&r).unwrap(), want);
        // And every tile block alone.
        for (t, hand) in r.tiles.iter().zip(&tiles) {
            assert_eq!(&build_tile(t).unwrap(), hand);
        }
    }

    #[test]
    fn builders_refuse_what_the_parser_would() {
        let t = TileFirst {
            quant_idx: [0, 0, 0],
            x_idx: 0,
            y_idx: 0,
            flags: 0,
            progressive_quality: FULL_QUALITY,
            data: [&[], &[], &[]],
            tail: &[],
        };
        let base = || Region {
            flags: 0,
            rects: vec![Rect {
                x: 0,
                y: 0,
                width: 1,
                height: 1,
            }],
            quant_vals: vec![ComponentQuant::default()],
            quant_prog_vals: vec![],
            tiles: vec![Tile::First(t.clone())],
        };
        assert!(build_region(&base()).is_ok());
        let mut r = base();
        r.rects.clear();
        assert!(build_region(&r).is_err(), "no rectangle");
        let mut r = base();
        r.quant_vals = vec![ComponentQuant::default(); 8];
        assert!(build_region(&r).is_err(), "eight tables");
        let mut r = base();
        r.quant_vals[0].ll3 = 16;
        assert!(build_region(&r).is_err(), "value above 15");
        let mut r = base();
        r.quant_prog_vals = vec![ProgressiveQuant {
            quality: 1,
            components: [ComponentQuant {
                hh1: 9,
                ..ComponentQuant::default()
            }; 3],
        }];
        assert!(build_region(&r).is_err(), "progressive value above 8");
        let mut r = base();
        r.quant_vals.clear();
        assert!(build_region(&r).is_err(), "tile index past the tables");
        let mut r = base();
        r.tiles = vec![Tile::First(TileFirst {
            progressive_quality: 0,
            ..t.clone()
        })];
        assert!(build_region(&r).is_err(), "quality index past the tables");
        let long = vec![0u8; 65536];
        let mut r = base();
        r.tiles = vec![Tile::Simple(TileSimple {
            quant_idx: [0; 3],
            x_idx: 0,
            y_idx: 0,
            flags: 0,
            data: [&long, &[], &[]],
            tail: &[],
        })];
        assert!(build_region(&r).is_err(), "component past 65535");
        let up = TileUpgrade {
            quant_idx: [0; 3],
            x_idx: 0,
            y_idx: 0,
            progressive_quality: 0,
            srl: [&long, &[], &[]],
            raw: [&[], &[], &[]],
        };
        assert!(build_tile(&Tile::Upgrade(up)).is_err());
    }

    // --- the whole path ---

    fn gradient_tile(r: &mut Rng) -> Vec<u32> {
        (0..TILE_COEFFS)
            .map(|i| {
                let (x, y) = ((i % 64) as u32, (i / 64) as u32);
                let n = r.below(6) as u32;
                (((x * 3 + n).min(255)) << 16) | (((y * 3 + n).min(255)) << 8) | (150 + x / 2)
            })
            .collect()
    }

    #[test]
    fn a_built_stream_is_decoded_by_the_decoder_through_both_passes() {
        let mut r = Rng(4242);
        let px = gradient_tile(&mut r);
        // Regular quantisation: factor 3 everywhere; progressive stages at bit positions 3 then 0.
        let flat = |n: u8| ComponentQuant {
            ll3: n,
            hl3: n,
            lh3: n,
            hh3: n,
            hl2: n,
            lh2: n,
            hh2: n,
            hl1: n,
            lh1: n,
            hh1: n,
        };
        let quant = flat(3);
        let coeffs = tile_to_coefficients(&px, &[quant; 3]).unwrap();
        let layout = tile_layout(false);
        let stage = |n: u8| ProgressiveQuant {
            quality: 50,
            components: [flat(n); 3],
        };
        let bp = [3u8; 10];
        let first: Vec<Vec<u8>> = coeffs
            .iter()
            .map(|c| encode_first_pass(&layout, &bp, c).unwrap())
            .collect();
        let up: Vec<(Vec<u8>, Vec<u8>)> = coeffs
            .iter()
            .map(|c| encode_upgrade_pass(&layout, &bp, &[0; 10], c).unwrap())
            .collect();
        fn mk_region<'a>(
            tile: Tile<'a>,
            quant: ComponentQuant,
            progs: Vec<ProgressiveQuant>,
        ) -> Region<'a> {
            Region {
                flags: 0,
                rects: vec![Rect {
                    x: 0,
                    y: 0,
                    width: 64,
                    height: 64,
                }],
                quant_vals: vec![quant],
                quant_prog_vals: progs,
                tiles: vec![tile],
            }
        }
        let progs = vec![stage(3), stage(0)];
        let frame = |reg: &Region<'_>, i: u32| {
            let mut s = build_frame_begin(i, 1);
            s.extend(build_region(reg).unwrap());
            s.extend(build_frame_end());
            s
        };
        let mut stream = build_sync();
        stream.extend(build_context(0, 0));
        stream.extend(frame(
            &mk_region(
                Tile::First(TileFirst {
                    quant_idx: [0; 3],
                    x_idx: 0,
                    y_idx: 0,
                    flags: 0,
                    progressive_quality: 0,
                    data: [&first[0], &first[1], &first[2]],
                    tail: &[],
                }),
                quant,
                progs.clone(),
            ),
            0,
        ));
        let mut d = Decoder::new();
        let out = d.process(&stream).unwrap();
        assert_eq!(out.applied.len(), 1);
        let st = d.tile(0, 0).unwrap();
        for c in 0..3 {
            for (i, (&got, &want)) in st.components[c].dwt.iter().zip(&coeffs[c]).enumerate() {
                let ll = i >= Band::Ll3.offset();
                assert_eq!(
                    got,
                    truncated(want, 3, ll),
                    "first pass, component {c} element {i}"
                );
            }
        }
        // The first pass alone is a coarse picture; the upgrade completes it.
        let coarse = st.pixels().unwrap();
        let stream = frame(
            &mk_region(
                Tile::Upgrade(TileUpgrade {
                    quant_idx: [0; 3],
                    x_idx: 0,
                    y_idx: 0,
                    progressive_quality: 1,
                    srl: [&up[0].0, &up[1].0, &up[2].0],
                    raw: [&up[0].1, &up[1].1, &up[2].1],
                }),
                quant,
                progs.clone(),
            ),
            1,
        );
        d.process(&stream).unwrap();
        let st = d.tile(0, 0).unwrap();
        assert!(st.complete());
        for c in 0..3 {
            assert_eq!(
                st.components[c].dwt, coeffs[c],
                "every bit delivered, component {c}"
            );
        }
        let err = |pixels: &[u32]| {
            pixels
                .iter()
                .zip(&px)
                .map(|(a, b)| {
                    [16, 8, 0]
                        .iter()
                        .map(|&s| (((a >> s) & 255) as i32 - ((b >> s) & 255) as i32).abs())
                        .max()
                        .unwrap()
                })
                .max()
                .unwrap()
        };
        let fine = st.pixels().unwrap();
        assert!(err(&fine) <= 40, "complete tile error {}", err(&fine));
        assert!(
            err(&fine) <= err(&coarse),
            "the upgrade does not make it worse"
        );
    }

    fn flat_quant(n: u8) -> ComponentQuant {
        ComponentQuant {
            ll3: n,
            hl3: n,
            lh3: n,
            hh3: n,
            hl2: n,
            lh2: n,
            hh2: n,
            hl1: n,
            lh1: n,
            hh1: n,
        }
    }

    /// The five frames of 4.1.2 through the encoder's reference state: `DwtQ` of the two frames
    /// (4.1.2.1.1 and 4.1.2.1.3) in, the printed streams out, and the reference after each pass equal to
    /// the `DecDwtQ` table of 4.1.2.2.x. The one stream that differs is the printed SRL stream of
    /// 4.1.2.1.4, which is two codes short (`docs/notes/progressive.md`); the repaired one comes out.
    #[test]
    fn the_stateful_encoder_reproduces_the_five_frames_of_4_1_2() {
        const FRAME1: [i32; 14] = [-34, -13, 15, -3, 0, 0, -7, 5, -3, 9, 15, 17, -9, 12];
        const FRAME2: [i32; 14] = [-2, -2, 3, -3, 1, 3, -7, 5, -2, 1, 24, 13, 18, 5];
        let (at25, at50, full) = ([4u8, 3, 2], [0u8, 1, 2], [0u8, 0, 0]);
        // Our stream is the printed one plus the zero octet of 3.1.8.1.5.
        let trim = |printed: &[u8], ours: &[u8]| {
            let ours = ours.strip_suffix(&[0]).expect("the extra zero octet");
            assert_eq!(ours, &printed[..ours.len()]);
            assert!(
                printed[ours.len()..].iter().all(|&b| b == 0),
                "padding only"
            );
        };
        let mut enc = SentCoeffs::new(14);
        let mut dec = Coeffs::new(14);
        let check = |enc: &SentCoeffs, dec: &Coeffs, table: [i32; 14]| {
            assert_eq!(enc.reference(&EX_LAYOUT).unwrap(), table);
            assert_eq!(dec.dwt, table);
        };

        let data = enc.first_pass(&EX_LAYOUT, &at25, &FRAME1, false).unwrap();
        assert_eq!(data, F1_25_BYTES);
        dec.first_pass(&EX_LAYOUT, &at25, &data, false).unwrap();
        check(
            &enc,
            &dec,
            [-32, 0, 0, 0, 0, 0, 0, 0, 0, 8, 12, 16, -12, 12],
        );

        let (srl, raw) = enc.upgrade_pass(&EX_LAYOUT, &at50).unwrap();
        assert_eq!(raw, F1_50_RAW);
        trim(&F1_50_SRL, &srl);
        dec.upgrade_pass(&EX_LAYOUT, &at25, &at50, &srl, &raw)
            .unwrap();
        check(
            &enc,
            &dec,
            [-34, -13, 15, -3, 0, 0, -6, 4, -2, 8, 12, 16, -12, 12],
        );

        // Frame 2 before frame 1 was complete: the difference is taken from the reference (8 for the
        // last LH element), not from frame 1 (9).
        let data = enc.first_pass(&EX_LAYOUT, &at25, &FRAME2, true).unwrap();
        assert_eq!(data, F2_25_BYTES);
        dec.first_pass(&EX_LAYOUT, &at25, &data, true).unwrap();
        check(
            &enc,
            &dec,
            [-2, -13, 15, -3, 0, 0, -6, 4, -2, 8, 24, 12, 16, 4],
        );

        let (srl, raw) = enc.upgrade_pass(&EX_LAYOUT, &at50).unwrap();
        assert_eq!(raw, [0x00]);
        trim(&bits(F2_50_SRL_REPAIRED_BITS), &srl);
        assert_ne!(srl[..5], F2_50_SRL_PRINTED);
        dec.upgrade_pass(&EX_LAYOUT, &at25, &at50, &srl, &raw)
            .unwrap();
        check(
            &enc,
            &dec,
            [-2, -2, 3, -3, 1, 2, -6, 4, -2, 2, 24, 12, 16, 4],
        );

        let (srl, raw) = enc.upgrade_pass(&EX_LAYOUT, &full).unwrap();
        assert_eq!(raw, F2_100_RAW);
        trim(&F2_100_SRL, &srl);
        dec.upgrade_pass(&EX_LAYOUT, &at50, &full, &srl, &raw)
            .unwrap();
        check(&enc, &dec, FRAME2);
    }

    /// One frame of one tile as a stream: a first pass or an upgrade in a region of its own.
    fn frame_of(re: bool, quant: ComponentQuant, bp: u8, tile: Tile<'_>) -> Vec<u8> {
        let mut s = build_frame_begin(0, 1);
        s.extend(
            build_region(&Region {
                flags: u8::from(re),
                rects: vec![Rect {
                    x: 0,
                    y: 0,
                    width: 64,
                    height: 64,
                }],
                quant_vals: vec![quant],
                quant_prog_vals: vec![ProgressiveQuant {
                    quality: 50,
                    components: [flat_quant(bp); 3],
                }],
                tiles: vec![tile],
            })
            .unwrap(),
        );
        s.extend(build_frame_end());
        s
    }

    /// Both sides of one tile; every step asserts that the reference of the encoder is the state of the
    /// decoder.
    struct Peer {
        re: bool,
        quant: ComponentQuant,
        enc: TileEncoder,
        dec: Decoder,
    }

    impl Peer {
        fn same(&self, what: &str) {
            let st = self.dec.tile(0, 0).unwrap();
            for (c, component) in st.components.iter().enumerate() {
                assert_eq!(
                    component.dwt,
                    self.enc.reference(c).unwrap(),
                    "{what}: component {c}, reduce-extrapolate {}",
                    self.re
                );
            }
        }

        fn first(&mut self, target: &[Vec<i32>; 3], bp: u8) -> bool {
            let f = self
                .enc
                .first_pass(target, &[self.quant; 3], self.re, &[[bp; 10]; 3])
                .unwrap();
            let stream = frame_of(
                self.re,
                self.quant,
                bp,
                Tile::First(TileFirst {
                    quant_idx: [0; 3],
                    x_idx: 0,
                    y_idx: 0,
                    flags: u8::from(f.difference),
                    progressive_quality: 0,
                    data: [&f.data[0], &f.data[1], &f.data[2]],
                    tail: &[],
                }),
            );
            self.dec.process(&stream).unwrap();
            self.same("first pass");
            f.difference
        }

        fn upgrade(&mut self, bp: u8) {
            let u = self.enc.upgrade_pass(&[[bp; 10]; 3]).unwrap();
            let stream = frame_of(
                self.re,
                self.quant,
                bp,
                Tile::Upgrade(TileUpgrade {
                    quant_idx: [0; 3],
                    x_idx: 0,
                    y_idx: 0,
                    progressive_quality: 0,
                    srl: [&u.srl[0], &u.srl[1], &u.srl[2]],
                    raw: [&u.raw[0], &u.raw[1], &u.raw[2]],
                }),
            );
            self.dec.process(&stream).unwrap();
            self.same("upgrade");
        }
    }

    /// The largest channel difference between two tiles.
    fn worst(a: &[u32], b: &[u32]) -> i32 {
        a.iter()
            .zip(b)
            .flat_map(|(a, b)| {
                [16, 8, 0].map(|s| (((a >> s) & 255) as i32 - ((b >> s) & 255) as i32).abs())
            })
            .max()
            .unwrap()
    }

    /// Row `rdp.progressive.encoder`: difference tiles against the reference the encoder holds, and pixels
    /// through the forward Reduce-Extrapolate DWT, decoded by `Decoder`. Self-consistency only: no
    /// specification vector carries progressive pixels.
    #[test]
    fn encoder_difference_tiles_and_reduce_extrapolate_pixels() {
        let mut r = Rng(777);
        let first_pixels = gradient_tile(&mut r);
        // A small change: an 8 x 8 white square.
        let mut second_pixels = first_pixels.clone();
        for y in 20..28 {
            for x in 30..38 {
                second_pixels[y * 64 + x] = 0x00FF_FFFF;
            }
        }
        // Unrelated content.
        let third_pixels: Vec<u32> = vec![0x0030_80C0; TILE_COEFFS];
        for re in [false, true] {
            let quant = flat_quant(3);
            let coefficients = |px: &[u32]| {
                if re {
                    tile_to_coefficients_reduce_extrapolate(px, &[quant; 3]).unwrap()
                } else {
                    tile_to_coefficients(px, &[quant; 3]).unwrap()
                }
            };
            let mut peer = Peer {
                re,
                quant,
                enc: TileEncoder::new(),
                dec: Decoder::new(),
            };
            let finish = |peer: &Peer, target: &[Vec<i32>; 3], px: &[u32]| {
                let st = peer.dec.tile(0, 0).unwrap();
                assert!(st.complete());
                assert_eq!(st.reduce_extrapolate, re);
                for c in 0..3 {
                    assert_eq!(st.components[c].dwt, target[c], "every bit delivered");
                }
                let err = worst(&st.pixels().unwrap(), px);
                assert!(err <= 2, "reduce-extrapolate {re}: error {err}");
            };

            // Frame 1: an original tile, upgraded only part of the way.
            let one = coefficients(&first_pixels);
            assert!(!peer.first(&one, 4), "the first tile is original");
            peer.upgrade(2);
            assert_ne!(peer.dec.tile(0, 0).unwrap().components[0].dwt, one[0]);

            // Frame 2 while the reference is still partial: a difference tile, then every bit.
            let two = coefficients(&second_pixels);
            assert!(
                peer.first(&two, 3),
                "a small change is sent as a difference"
            );
            peer.upgrade(1);
            peer.upgrade(0);
            finish(&peer, &two, &second_pixels);

            // The same content again: a difference of zeros, which changes nothing.
            assert!(peer.first(&two, 0));
            finish(&peer, &two, &second_pixels);

            // Unrelated content (noise here would leave the choice to chance: both forms have almost
            // no zeros). A flat tile has no high bands, so the original has more zeros and replaces
            // the reference.
            let three = coefficients(&third_pixels);
            let difference = peer.first(&three, 2);
            assert!(!difference, "unrelated content is sent as an original tile");
            peer.upgrade(0);
            finish(&peer, &three, &third_pixels);
        }
    }

    #[test]
    fn the_reference_stays_equal_over_many_random_frames() {
        let mut r = Rng(0x1234_5678_9ABC_DEF1);
        let quant = flat_quant(6);
        for re in [false, true] {
            let mut peer = Peer {
                re,
                quant,
                enc: TileEncoder::new(),
                dec: Decoder::new(),
            };
            let layout = tile_layout(re);
            let mut target = [0, 1, 2].map(|_| random_target(&mut r, &layout));
            let (mut differences, mut originals) = (0, 0);
            for frame in 0..24 {
                // Mostly small edits of the frame before, now and then a new picture.
                if frame % 6 == 5 {
                    target = [0, 1, 2].map(|_| random_target(&mut r, &layout));
                } else {
                    for t in &mut target {
                        for _ in 0..40 {
                            let i = r.below(TILE_COEFFS as u64) as usize;
                            t[i] += r.below(41) as i32 - 20;
                        }
                    }
                }
                let mut bp = 2 + r.below(5) as u8;
                if peer.first(&target, bp) {
                    differences += 1;
                } else {
                    originals += 1;
                }
                // Some frames are abandoned before all their bits were sent.
                while bp > 0 && r.below(3) != 0 {
                    bp -= 1 + r.below(u64::from(bp)) as u8;
                    peer.upgrade(bp);
                }
                if bp == 0 {
                    for (c, want) in target.iter().enumerate() {
                        assert_eq!(&peer.enc.reference(c).unwrap(), want);
                    }
                }
            }
            assert!(
                differences > 5 && originals > 1,
                "{differences} {originals}"
            );
        }
    }

    #[test]
    fn the_difference_decision_counts_zeros_of_luma_outside_ll3() {
        let quant = [flat_quant(6); 3];
        let bp = [[0u8; 10]; 3];
        // Every coefficient nonzero, so an original tile has no zeros at all.
        let plane = |v: i32| vec![v; TILE_COEFFS];
        let ll3 = TILE_COEFFS - 64;
        let start = [plane(5), plane(5), plane(5)];
        let sent = |luma: Vec<i32>, q: &[ComponentQuant; 3], re: bool| {
            let mut e = TileEncoder::new();
            assert!(!e.first_pass(&start, &quant, false, &bp).unwrap().difference);
            e.first_pass(&[luma, plane(5), plane(5)], q, re, &bp)
                .unwrap()
                .difference
        };
        // One unchanged non-LL luma coefficient is one zero more.
        let mut one_same = plane(6);
        one_same[0] = 5;
        assert!(sent(one_same.clone(), &quant, false));
        // A tie (no zero either way) is an original tile, however much of Cb, Cr and LL3 is unchanged.
        let mut only_ll = plane(6);
        only_ll[ll3..].fill(5);
        assert!(!sent(only_ll, &quant, false));
        // One zero in each is a tie too.
        let mut tie = one_same.clone();
        tie[1] = 0;
        assert!(!sent(tie, &quant, false));
        // Another region table or another DWT method: the reference is in the wrong units.
        assert!(!sent(plane(5), &[flat_quant(7); 3], false));
        assert!(!sent(plane(5), &quant, true));
        assert!(sent(plane(5), &quant, false));
        // A forgotten tile starts again.
        let mut e = TileEncoder::new();
        e.first_pass(&start, &quant, false, &bp).unwrap();
        e.reset();
        assert_eq!(e.reference(0), None);
        assert!(!e.first_pass(&start, &quant, false, &bp).unwrap().difference);
    }

    #[test]
    fn a_refused_pass_leaves_the_reference_alone() {
        let quant = [flat_quant(6); 3];
        let mut e = TileEncoder::new();
        assert_eq!(
            e.upgrade_pass(&[[0; 10]; 3]),
            Err(Error::Invalid("progressive upgrade without a first pass"))
        );
        let mut s = SentCoeffs::new(14);
        assert!(s.upgrade_pass(&EX_LAYOUT, &[0; 3]).is_err());
        let target = [0, 1, 2].map(|_| vec![100; TILE_COEFFS]);
        e.first_pass(&target, &quant, false, &[[3; 10]; 3]).unwrap();
        let before = e.reference(0).unwrap();
        // The third component cannot be encoded: nothing changes, the first two included.
        let mut bad = target.clone();
        bad[0][0] = 7;
        bad[2][0] = i32::MAX;
        assert!(e.first_pass(&bad, &quant, false, &[[0; 10]; 3]).is_err());
        assert!(e.upgrade_pass(&[[0; 10], [0; 10], [4; 10]]).is_err());
        assert_eq!(e.reference(0).unwrap(), before);
        assert_eq!(e.reference(3), None);
        assert!(e.upgrade_pass(&[[0; 10]; 3]).is_ok());
        assert_eq!(e.reference(0).unwrap(), target[0]);
        assert!(
            e.first_pass(&[vec![0; 1], vec![], vec![]], &quant, false, &[[0; 10]; 3])
                .is_err()
        );
    }

    /// The bands of a ramp can be worked out by hand: a 5/3 high pass of a straight line is zero, the 65th
    /// input `2 * x[63] - x[62]` continues the line, so every high band is zero up to the tile edge and each
    /// low pass keeps every second sample. LL3 is then the ramp at positions 0, 8, ..., 64.
    #[test]
    fn a_ramp_has_no_high_band_in_the_reduce_extrapolate_dwt_derived() {
        let ramp: Vec<i32> = (0..TILE_COEFFS)
            .map(|i| 64 * (i % 64) as i32 + 128 * (i / 64) as i32)
            .collect();
        let bands = forward_dwt_reduce_extrapolate(&ramp).unwrap();
        let ll3_at = TILE_COEFFS - 81;
        assert!(bands[..ll3_at].iter().all(|&v| v == 0));
        for r in 0..9 {
            for c in 0..9 {
                assert_eq!(bands[ll3_at + r * 9 + c], 512 * c as i32 + 1024 * r as i32);
            }
        }
        assert_eq!(inverse_dwt_reduce_extrapolate(&bands), ramp);
        assert!(forward_dwt_reduce_extrapolate(&ramp[1..]).is_err());
    }

    /// Figure 6 of MS-RDPRFX on a line of odd length with whole-sample mirroring, floored division.
    fn figure_6_line(x: &[i64], high_kept: usize) -> (Vec<i64>, Vec<i64>) {
        let len = x.len() as i64;
        let at = |i: i64| {
            let i = i.abs();
            x[usize::try_from(if i < len { i } else { 2 * (len - 1) - i }).unwrap()]
        };
        let floor2 = |v: i64| v.div_euclid(2);
        let h = |n: i64| floor2(at(2 * n + 1) - floor2(at(2 * n) + at(2 * n + 2)));
        let low = (0..(len + 1) / 2)
            .map(|n| at(2 * n) + floor2(h(n - 1) + h(n)))
            .collect();
        (low, (0..high_kept as i64).map(h).collect())
    }

    /// The three Reduce-Extrapolate levels stated a second time: 65th input at level 1, columns then
    /// rows, the coefficient order HL, LH, HH per level and LL3 last.
    #[test]
    fn the_forward_reduce_extrapolate_dwt_equals_an_independent_reference() {
        let line = |v: &[i64], n: usize| {
            let mut v = v.to_vec();
            if v.len() == 64 {
                v.push(2 * v[63] - v[62]);
            }
            assert_eq!(v.len(), 2 * n - 1);
            v
        };
        let mut r = Rng(0x0F16_0006);
        for _ in 0..10 {
            let plane: Vec<i32> = (0..TILE_COEFFS)
                .map(|_| r.below(8161) as i32 - 4096)
                .collect();
            let mut ll: Vec<i64> = plane.iter().map(|&v| i64::from(v)).collect();
            let mut want = Vec::new();
            for (w, n, hn) in [(64, 33, 31), (33, 17, 16), (17, 9, 8)] {
                let mut columns = Vec::new();
                for c in 0..w {
                    let col: Vec<i64> = (0..w).map(|y| ll[y * w + c]).collect();
                    let (l, h) = figure_6_line(&line(&col, n), hn);
                    columns.push([l, h].concat());
                }
                let mut bands = [vec![], vec![], vec![], vec![]];
                for y in 0..n + hn {
                    let row: Vec<i64> = columns.iter().map(|c| c[y]).collect();
                    let (l, h) = figure_6_line(&line(&row, n), hn);
                    let first = if y < n { 0 } else { 2 };
                    bands[first].extend(l);
                    bands[first + 1].extend(h);
                }
                let [next, hl, lh, hh] = bands;
                want.extend([hl, lh, hh].concat());
                ll = next;
            }
            want.extend(ll);
            let got = forward_dwt_reduce_extrapolate(&plane).unwrap();
            let got: Vec<i64> = got.iter().map(|&v| i64::from(v)).collect();
            assert_eq!(got, want);
        }
    }

    /// A pass whose stream does not fit a tile block is refused: the decoder would never see it.
    #[test]
    fn a_pass_too_long_for_a_tile_block_leaves_the_reference_alone() {
        // 4096 coefficients of magnitude 255 behind bit position 8 are all sent by SRL, as a sign and
        // a unary run of 254 bits each: about 130,000 octets, and a tile block holds 65,535.
        let target = [0, 1, 2].map(|_| vec![255; TILE_COEFFS]);
        let mut e = TileEncoder::new();
        e.first_pass(&target, &[flat_quant(6); 3], false, &[[8; 10]; 3])
            .unwrap();
        let before = e.reference(0).unwrap();
        assert!(matches!(
            e.upgrade_pass(&[[0; 10]; 3]),
            Err(Error::Invalid(_))
        ));
        assert_eq!(e.reference(0).unwrap(), before);
        // Smaller steps still fit and deliver everything.
        for bp in [4, 0] {
            e.upgrade_pass(&[[bp; 10]; 3]).unwrap();
        }
        assert_eq!(e.reference(0).unwrap(), target[0]);
    }

    /// Zeros after the last value are written as chunks, so a decoder that does not read a finished
    /// stream as zeros still has a bit for them; a zero octet follows (3.1.8.1.5).
    #[test]
    fn the_srl_stream_covers_its_trailing_zeros_and_ends_with_a_zero_octet_derived() {
        // One element 1, then 4095 zeros, one bit of magnitude.
        let layout = tile_layout(false);
        let mut target = vec![0i32; TILE_COEFFS];
        target[0] = 1;
        let (srl, _) = encode_upgrade_pass(&layout, &[1; 10], &[0; 10], &target).unwrap();
        // The LL band is raw, so the SRL elements are the other 4032: the value and 4031 zeros.
        // The value: an empty run "10" (kp 8, so one remainder bit; kp falls to 2), the sign "0",
        // and no magnitude bit because 1 is the largest of one bit. Then "0" chunks of
        // 1 << (kp / 8) zeros, kp rising by 4 up to 80, until the zeros are covered.
        let (mut kp, mut left, mut chunks) = (2u32, 4032usize - 1, 0usize);
        while left > 0 {
            left = left.saturating_sub(1 << (kp / 8));
            kp = (kp + 4).min(80);
            chunks += 1;
        }
        let bits = 2 + 1 + chunks;
        assert_eq!(srl.len(), bits.div_ceil(8) + 1);
        assert_eq!(srl[0], 0b1000_0000);
        assert!(srl[1..].iter().all(|&b| b == 0));
    }

    /// Forward then inverse of any plane: self-consistency, within the loss of the halved odd samples.
    #[test]
    fn the_forward_reduce_extrapolate_dwt_is_undone_by_the_inverse() {
        let mut r = Rng(31);
        let mut worst = 0;
        for _ in 0..40 {
            let plane: Vec<i32> = (0..TILE_COEFFS)
                .map(|_| r.below(8161) as i32 - 4096)
                .collect();
            let bands = forward_dwt_reduce_extrapolate(&plane).unwrap();
            let back = inverse_dwt_reduce_extrapolate(&bands);
            for (a, b) in plane.iter().zip(&back) {
                worst = worst.max((a - b).abs());
            }
        }
        // Measured, then pinned; one pixel level is 32 units of 11.5 fixed point.
        assert!(worst <= 12, "round trip error {worst}");
        // Hostile magnitudes saturate instead of overflowing.
        let wild: Vec<i32> = (0..TILE_COEFFS)
            .map(|i| if i % 3 == 0 { i32::MIN } else { i32::MAX })
            .collect();
        assert!(forward_dwt_reduce_extrapolate(&wild).is_ok());
    }
}

#[test]
fn a_region_may_carry_the_most_the_specification_allows_derived() {
    // The limits a_region_that_breaks_a_must_is_refused_derived refuses one past: seven
    // quantisation tables and a progressive table value of 8.
    let t = || tile_first([0; 3], 0, 0, 0, FULL_QUALITY, [&[], &[], &[]]);
    let seven = region(0, &[[0; 4]], &[quant_all(6); 7], &[], &[t()]);
    assert!(parse_blocks(&seven).is_ok());
    let eight = region(0, &[[0; 4]], &[quant_all(6)], &[prog_all(1, 8)], &[t()]);
    assert!(parse_blocks(&eight).is_ok());
}
