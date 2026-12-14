//! Server-side update encoders (`src/update_server.rs`, `OrderEncoder`'s update framing).
//!
//! Every encoder is the inverse of a decoder that already exists, so the tests are round trips
//! through that decoder (the framebuffer for bitmaps, `PointerUpdate::decode`, `DataPdu::decode`,
//! `OutputPdu::decode` with the `Reassembler` and the bulk decompressors, `SurfaceCommand::decode`,
//! `OrderDecoder`). Exact octets are derived by hand from the layouts of MS-RDPBCGR 2.2.9 and are
//! marked DERIVED; the order octets are the MS-RDPEGDI 4.1.1 and 4.1.5 dumps that
//! `tests/orders.rs` also uses. No test here is an interoperability test against a real client.

#![allow(clippy::cast_possible_truncation, clippy::many_single_char_names)]

use rdpkit::Error;
use rdpkit::bulk::{
    MppcCompressor, MppcDecompressor, MppcKind, Rdp6BitOrder, Rdp6Compressor, Rdp6Decompressor,
};
use rdpkit::display::{BITMAP_COMPRESSION, Framebuffer, NO_BITMAP_COMPRESSION_HDR};
use rdpkit::fastpath::{Fragmentation, OutputPdu, Reassembler, Update, UpdateCode};
use rdpkit::orders::{Order, OrderDecoder, OrderEncoder};
use rdpkit::share::{DataBody, DataPdu};
use rdpkit::update::{
    ColorPointer, ErrorInfo, ExBitmapHeader, FrameAction, MonitorDef, MonitorLayout, PlaySound,
    Point, PointerUpdate, SaveSessionInfo, SetKeyboardImeStatus, SetKeyboardIndicators,
    SurfaceCommand,
};
use rdpkit::update_server::{
    BitmapCoding, FASTPATH_COMPRESS_THRESHOLD, FastPathBuilder, OutputCompression, PointerLimits,
    ServerUpdate, SlowPath, bitmap_rect, check_pointer, color_pointer_from_bgra, ex_bitmap,
    framed_surface_commands, new_pointer_from_bgra, pack_bitmap_updates, set_surface_bits,
    stream_surface_bits, tile_bitmap,
};

fn bytes_per_pixel(bpp: u16) -> usize {
    match bpp {
        8 => 1,
        15 | 16 => 2,
        24 => 3,
        _ => 4,
    }
}

/// A deterministic image, top-down, `w * h * bytes` octets; `kind` picks the content.
fn image(w: usize, h: usize, bpp: u16, kind: u8) -> Vec<u8> {
    let px = bytes_per_pixel(bpp);
    let mut seed = 0x1234_5678_u32 ^ (w as u32 * 31 + h as u32);
    let mut out = Vec::with_capacity(w * h * px);
    for i in 0..w * h {
        seed = seed.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
        let v = match kind {
            0 => seed >> 8,                                   // noise
            1 => 0x0040_8020,                                 // flat
            2 => ((i % w) as u32 * 9) ^ ((i / w) as u32 / 3), // gradient
            _ => {
                if (i / 7) % 2 == 0 {
                    0
                } else {
                    0x00FF_FFFF
                }
            }
        };
        out.extend_from_slice(&v.to_le_bytes()[..px]);
        // 15 bpp pixels keep their top bit clear.
        if bpp == 15 {
            let n = out.len();
            out[n - 1] &= 0x7F;
        }
    }
    out
}

/// Apply a Bitmap Update body to a fresh framebuffer and return it.
fn show(body: &[u8], fw: u16, fh: u16, bpp: u16) -> Framebuffer {
    let mut fb = Framebuffer::new(fw, fh, bpp).unwrap();
    fb.apply_bitmap_update(body).unwrap();
    fb
}

/// The pixels of the framebuffer rectangle (`left`, `top`, `w`, `h`), top-down.
fn region(fb: &Framebuffer, left: usize, top: usize, w: usize, h: usize) -> Vec<u8> {
    let px = bytes_per_pixel(fb.bits_per_pixel());
    let stride = usize::from(fb.width()) * px;
    let mut out = Vec::new();
    for y in top..top + h {
        out.extend_from_slice(&fb.as_bytes()[y * stride + left * px..y * stride + (left + w) * px]);
    }
    out
}

fn body_of(rects: &[rdpkit::update_server::OwnedBitmapRect]) -> Vec<u8> {
    let b: Vec<_> = rects.iter().map(|r| r.as_rect()).collect();
    rdpkit::display::encode_bitmap_update(&b).unwrap()
}

// ---- bitmap updates --------------------------------------------------------------------------

#[test]
fn uncompressed_bitmap_rects_round_trip_through_the_framebuffer() {
    for bpp in [8u16, 15, 16, 24, 32] {
        for (w, h) in [(1usize, 1usize), (3, 2), (5, 5), (16, 4), (7, 9)] {
            let img = image(w, h, bpp, 0);
            let r = bitmap_rect(
                &img,
                w as u16,
                h as u16,
                bpp,
                3,
                2,
                BitmapCoding::Uncompressed,
            )
            .unwrap();
            assert_eq!(r.flags, 0);
            assert_eq!((r.dest_left, r.dest_top), (3, 2));
            assert_eq!(
                (r.dest_right, r.dest_bottom),
                (3 + w as u16 - 1, 2 + h as u16 - 1)
            );
            // Rows are padded to four octets, bottom-up (2.2.9.1.1.3.1.2.2).
            let stride = (w * bytes_per_pixel(bpp)).next_multiple_of(4);
            assert_eq!(r.data.len(), stride * h);
            let fb = show(&body_of(&[r]), 32, 16, bpp);
            assert_eq!(region(&fb, 3, 2, w, h), img, "{bpp} bpp {w}x{h}");
        }
    }
}

#[test]
fn uncompressed_rows_are_bottom_up_and_zero_padded() {
    // DERIVED: 8 bpp, 3 wide, 2 high; top row 1 2 3, bottom row 4 5 6. The stream starts with the
    // bottom row, each row padded from 3 to 4 octets.
    let r = bitmap_rect(
        &[1, 2, 3, 4, 5, 6],
        3,
        2,
        8,
        0,
        0,
        BitmapCoding::Uncompressed,
    )
    .unwrap();
    assert_eq!(r.data, vec![4, 5, 6, 0, 1, 2, 3, 0]);
}

#[test]
fn rle_bitmap_rects_round_trip_with_and_without_the_header() {
    for bpp in [8u16, 15, 16, 24] {
        for (w, h) in [(4usize, 4usize), (5, 3), (13, 6), (32, 8)] {
            for kind in 0..4u8 {
                let img = image(w, h, bpp, kind);
                for header in [true, false] {
                    let r = bitmap_rect(
                        &img,
                        w as u16,
                        h as u16,
                        bpp,
                        5,
                        1,
                        BitmapCoding::Rle {
                            compression_header: header,
                        },
                    )
                    .unwrap();
                    if header {
                        assert_eq!(r.flags, BITMAP_COMPRESSION);
                        // cbScanWidth MUST be divisible by 4, so the width is rounded up and the
                        // destination keeps the real width.
                        assert_eq!(usize::from(r.width), w.next_multiple_of(4));
                    } else {
                        assert_eq!(r.flags, BITMAP_COMPRESSION | NO_BITMAP_COMPRESSION_HDR);
                        assert_eq!(usize::from(r.width), w);
                    }
                    assert_eq!(usize::from(r.dest_right), 5 + w - 1);
                    let fb = show(&body_of(&[r]), 64, 16, bpp);
                    assert_eq!(
                        region(&fb, 5, 1, w, h),
                        img,
                        "{bpp} bpp {w}x{h} kind {kind} header {header}"
                    );
                }
            }
        }
    }
}

#[test]
fn the_compressed_header_describes_the_stream() {
    // DERIVED from 2.2.9.1.1.3.1.2.3: a flat 8x4 8 bpp image.
    let img = vec![0x55u8; 32];
    let r = bitmap_rect(
        &img,
        8,
        4,
        8,
        0,
        0,
        BitmapCoding::Rle {
            compression_header: true,
        },
    )
    .unwrap();
    // cbCompFirstRowSize 0, cbCompMainBodySize, cbScanWidth 8, cbUncompressedSize 32.
    let main = u16::from_le_bytes([r.data[2], r.data[3]]);
    assert_eq!(&r.data[..2], &[0, 0]);
    assert_eq!(usize::from(main), r.data.len() - 8);
    assert_eq!(&r.data[4..8], &[8, 0, 32, 0]);
}

#[test]
fn auto_coding_picks_the_smaller_form() {
    let auto = BitmapCoding::Auto {
        compression_header: true,
    };
    // Flat image: compressed.
    let flat = bitmap_rect(&image(32, 32, 16, 1), 32, 32, 16, 0, 0, auto).unwrap();
    assert_eq!(flat.flags, BITMAP_COMPRESSION);
    assert!(flat.data.len() < 2048 / 4);
    // Noise at 8 bpp: RLE would expand it, so the uncompressed form wins.
    let noise = bitmap_rect(&image(32, 32, 8, 0), 32, 32, 8, 0, 0, auto).unwrap();
    assert_eq!(noise.flags, 0);
    // 32 bpp uses the planar codec: a flat image is compressed, noise is not (the planes
    // would be larger than the pixels).
    let flat32 = bitmap_rect(&image(32, 32, 32, 1), 32, 32, 32, 0, 0, auto).unwrap();
    assert_eq!(flat32.flags, BITMAP_COMPRESSION);
    assert!(flat32.data.len() < 4096 / 4);
    // Full 32-bit noise, alpha included: the planes cost more than the pixels.
    let mut seed = 99u32;
    let wild: Vec<u8> = (0..32 * 32 * 4)
        .map(|_| {
            seed = seed.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            (seed >> 24) as u8
        })
        .collect();
    let noise32 = bitmap_rect(&wild, 32, 32, 32, 0, 0, auto).unwrap();
    assert_eq!(noise32.flags, 0);
}

#[test]
fn bitmap_rect_refuses_what_cannot_be_sent() {
    let u = BitmapCoding::Uncompressed;
    assert_eq!(
        bitmap_rect(&[0; 4], 0, 1, 8, 0, 0, u),
        Err(Error::Invalid("bitmap size"))
    );
    assert_eq!(
        bitmap_rect(&[0; 3], 2, 2, 8, 0, 0, u),
        Err(Error::Invalid("bitmap pixel data length"))
    );
    assert_eq!(
        bitmap_rect(&[0; 4], 2, 2, 12, 0, 0, u),
        Err(Error::Unsupported("bitmap color depth"))
    );
    // The destination must stay inside 16 bits.
    assert_eq!(
        bitmap_rect(&[0; 4], 2, 2, 8, 65_535, 0, u),
        Err(Error::Invalid("bitmap destination"))
    );
    assert_eq!(
        bitmap_rect(&[0; 4], 2, 2, 8, 0, 65_535, u),
        Err(Error::Invalid("bitmap destination"))
    );
    // bitmapLength is 16 bits: 300 x 300 at 8 bpp does not fit uncompressed.
    assert_eq!(
        bitmap_rect(&vec![0; 90_000], 300, 300, 8, 0, 0, u),
        Err(Error::TooLong("bitmapLength"))
    );
}

#[test]
fn tiles_cover_the_image_and_updates_respect_the_size_bound() {
    let (w, h, bpp) = (150usize, 70usize, 16u16);
    let img = image(w, h, bpp, 0);
    let tiles = tile_bitmap(
        &img,
        w as u16,
        h as u16,
        bpp,
        10,
        6,
        64,
        64,
        BitmapCoding::Auto {
            compression_header: true,
        },
    )
    .unwrap();
    // 3 columns (64, 64, 22) by 2 rows (64, 6).
    assert_eq!(tiles.len(), 6);
    assert_eq!(
        (tiles[2].dest_left, tiles[2].dest_right),
        (10 + 128, 10 + 149)
    );
    assert_eq!((tiles[3].dest_top, tiles[3].dest_bottom), (6 + 64, 6 + 69));
    let one = show(&body_of(&tiles), 200, 100, bpp);
    assert_eq!(region(&one, 10, 6, w, h), img);

    // The same tiles in bodies of at most 9000 octets: more than one, each within the bound, and
    // together the same picture.
    let bodies = pack_bitmap_updates(&tiles, 9000).unwrap();
    assert!(bodies.len() > 1);
    let mut fb = Framebuffer::new(200, 100, bpp).unwrap();
    let mut rects = 0;
    for b in &bodies {
        assert!(b.len() <= 9000);
        rects += fb.apply_bitmap_update(b).unwrap();
    }
    assert_eq!(rects, tiles.len());
    assert_eq!(region(&fb, 10, 6, w, h), img);
    // One rectangle larger than the body bound is refused, not split.
    assert_eq!(
        pack_bitmap_updates(&tiles, 20),
        Err(Error::TooLong("bitmap rectangle larger than the update"))
    );
    assert!(
        tile_bitmap(
            &img,
            w as u16,
            h as u16,
            bpp,
            0,
            0,
            0,
            8,
            BitmapCoding::Uncompressed
        )
        .is_err()
    );
}

// ---- pointers --------------------------------------------------------------------------------

fn limits() -> PointerLimits {
    PointerLimits {
        max_dim: 32,
        cache_size: 25,
    }
}

#[test]
fn color_pointer_from_bgra_lays_out_both_masks() {
    // DERIVED from 2.2.9.1.1.4.4: 3 x 2, top row (B G R A): opaque (1,2,3), transparent, opaque
    // (7,8,9); bottom row three opaque pixels. XOR is 24 bpp bottom-up with each row padded from 9
    // to 10 octets; transparent pixels carry XOR 0. AND is 1 bpp bottom-up, padded to 2 octets, the
    // leftmost pixel in the high bit (the Windows convention: unverified).
    let top = [1, 2, 3, 255, 9, 9, 9, 0, 7, 8, 9, 255];
    let bottom = [10, 11, 12, 255, 13, 14, 15, 255, 16, 17, 18, 255];
    let bgra = [top, bottom].concat();
    let p = color_pointer_from_bgra(4, Point { x: 1, y: 0 }, 3, 2, &bgra).unwrap();
    assert_eq!(
        p.xor_mask,
        vec![
            10, 11, 12, 13, 14, 15, 16, 17, 18, 0, // bottom row
            1, 2, 3, 0, 0, 0, 7, 8, 9, 0, // top row, middle pixel transparent
        ]
    );
    assert_eq!(p.and_mask, vec![0, 0, 0x40, 0]);
    p.check_masks(24).unwrap();
    // It survives the wire.
    let u = PointerUpdate::Color(p);
    check_pointer(&u, &limits()).unwrap();
    assert_eq!(PointerUpdate::decode(&u.encode().unwrap()).unwrap(), u);
    assert_eq!(
        PointerUpdate::decode_fastpath(9, &u.encode_fastpath().unwrap()).unwrap(),
        u
    );
}

#[test]
fn new_pointer_from_bgra_keeps_the_alpha_in_the_xor_mask() {
    let bgra: Vec<u8> = (0..16).collect(); // 2 x 2
    let n = new_pointer_from_bgra(0, Point { x: 0, y: 0 }, 2, 2, &bgra).unwrap();
    assert_eq!(n.xor_bpp, 32);
    // Bottom row (octets 8..16) first.
    assert_eq!(n.pointer.xor_mask, (8..16).chain(0..8).collect::<Vec<u8>>());
    assert_eq!(n.pointer.and_mask, vec![0, 0, 0, 0]);
    let u = PointerUpdate::New(n);
    check_pointer(&u, &limits()).unwrap();
    assert_eq!(PointerUpdate::decode(&u.encode().unwrap()).unwrap(), u);
    assert_eq!(
        PointerUpdate::decode_fastpath(0xB, &u.encode_fastpath().unwrap()).unwrap(),
        u
    );
}

#[test]
fn pointer_builders_refuse_a_bad_image() {
    let h = Point { x: 0, y: 0 };
    assert_eq!(
        color_pointer_from_bgra(0, h, 0, 2, &[]),
        Err(Error::Invalid("pointer dimensions"))
    );
    assert_eq!(
        color_pointer_from_bgra(0, h, 2, 2, &[0; 15]),
        Err(Error::Invalid("pointer pixel data length"))
    );
    assert!(new_pointer_from_bgra(0, h, 2, 2, &[0; 17]).is_err());
}

#[test]
fn check_pointer_enforces_the_client_limits() {
    let h = Point { x: 0, y: 0 };
    let ok = color_pointer_from_bgra(0, h, 32, 32, &vec![255; 32 * 32 * 4]).unwrap();
    check_pointer(&PointerUpdate::Color(ok.clone()), &limits()).unwrap();
    // 33 wide exceeds the 32 default but not the 96 of LARGE_POINTER_FLAG_96x96.
    let wide = color_pointer_from_bgra(0, h, 33, 2, &vec![255; 33 * 2 * 4]).unwrap();
    assert_eq!(
        check_pointer(&PointerUpdate::Color(wide.clone()), &limits()),
        Err(Error::Invalid("pointer larger than the client allows"))
    );
    check_pointer(
        &PointerUpdate::Color(wide),
        &PointerLimits {
            max_dim: 96,
            cache_size: 25,
        },
    )
    .unwrap();
    // cacheIndex is below the cache size.
    let mut c = ok.clone();
    c.cache_index = 25;
    assert_eq!(
        check_pointer(&PointerUpdate::Color(c), &limits()),
        Err(Error::Invalid("pointer cache index"))
    );
    assert_eq!(
        check_pointer(&PointerUpdate::Cached(25), &limits()),
        Err(Error::Invalid("pointer cache index"))
    );
    check_pointer(&PointerUpdate::Cached(24), &limits()).unwrap();
    // The mask lengths follow the scan-line rule.
    let mut c = ok.clone();
    c.and_mask.pop();
    assert_eq!(
        check_pointer(&PointerUpdate::Color(c), &limits()),
        Err(Error::Invalid("pointer AND mask length"))
    );
    // Empty, and an XOR depth the layout does not know.
    let empty = ColorPointer {
        cache_index: 0,
        hot_spot: h,
        width: 0,
        height: 0,
        xor_mask: vec![],
        and_mask: vec![],
    };
    assert_eq!(
        check_pointer(&PointerUpdate::Color(empty), &limits()),
        Err(Error::Invalid("pointer dimensions"))
    );
    let mut n = new_pointer_from_bgra(0, h, 2, 2, &[0; 16]).unwrap();
    n.xor_bpp = 12;
    assert_eq!(
        check_pointer(&PointerUpdate::New(n), &limits()),
        Err(Error::Invalid("pointer xorBpp"))
    );
    // A Large Pointer is limited to 384, whatever the 96 flag says; it has no slow-path form.
    let big = new_pointer_from_bgra(0, h, 384, 2, &vec![0; 384 * 2 * 4]).unwrap();
    let large = PointerUpdate::Large(rdpkit::update::LargePointer {
        xor_bpp: 32,
        cache_index: 0,
        hot_spot: h,
        width: 384,
        height: 2,
        xor_mask: big.pointer.xor_mask,
        and_mask: big.pointer.and_mask,
    });
    check_pointer(&large, &limits()).unwrap();
    assert_eq!(
        rdpkit::update_server::encode_pointer_checked(&large, &limits()),
        Err(Error::Unsupported("large pointer on the slow path"))
    );
    assert_eq!(
        PointerUpdate::decode_fastpath(0xC, &large.encode_fastpath().unwrap()).unwrap(),
        large
    );
    // The system, position and hidden forms always pass.
    for u in [
        PointerUpdate::Hidden,
        PointerUpdate::Default,
        PointerUpdate::Position(Point { x: 5, y: 6 }),
    ] {
        check_pointer(&u, &limits()).unwrap();
        assert_eq!(
            rdpkit::update_server::encode_pointer_checked(&u, &limits()).unwrap(),
            u.encode().unwrap()
        );
    }
}

// ---- surface commands ------------------------------------------------------------------------

#[test]
fn set_surface_bits_has_exclusive_edges_and_an_opaque_payload() {
    // DERIVED from 2.2.9.2.1 and 2.2.9.2.1.1.
    let cmd =
        set_surface_bits(8, 4, ex_bitmap(32, 3, 16, 8, None, vec![0xAA, 0xBB, 0xCC])).unwrap();
    let bytes = cmd.encode().unwrap();
    assert_eq!(
        bytes,
        vec![
            0x01, 0x00, // CMDTYPE_SET_SURFACE_BITS
            0x08, 0x00, 0x04, 0x00, 0x18, 0x00, 0x0C, 0x00, // left, top, right 24, bottom 12
            0x20, 0x00, 0x00, 0x03, // bpp 32, flags 0, reserved 0, codecID 3
            0x10, 0x00, 0x08, 0x00, // width 16, height 8
            0x03, 0x00, 0x00, 0x00, // bitmapDataLength
            0xAA, 0xBB, 0xCC,
        ]
    );
    assert_eq!(SurfaceCommand::decode(&bytes).unwrap().0, cmd);
    // The stream form differs only by cmdType.
    let s =
        stream_surface_bits(8, 4, ex_bitmap(32, 3, 16, 8, None, vec![0xAA, 0xBB, 0xCC])).unwrap();
    let sb = s.encode().unwrap();
    assert_eq!(&sb[..2], &[0x06, 0x00]);
    assert_eq!(&sb[2..], &bytes[2..]);
    // With the extended header: flag 1 and 24 octets of identification and time.
    let hdr = ExBitmapHeader {
        high_unique_id: 1,
        low_unique_id: 2,
        tm_milliseconds: 3,
        tm_seconds: 4,
    };
    let h = set_surface_bits(0, 0, ex_bitmap(24, 0, 2, 2, Some(hdr), vec![9])).unwrap();
    let hb = h.encode().unwrap();
    assert_eq!(hb[10 + 1], 0x01);
    assert_eq!(hb.len(), 10 + 12 + 24 + 1);
    assert_eq!(SurfaceCommand::decode(&hb).unwrap().0, h);
    // Degenerate and overflowing destinations.
    assert_eq!(
        set_surface_bits(0, 0, ex_bitmap(32, 0, 0, 4, None, vec![])),
        Err(Error::Invalid("surface bitmap size"))
    );
    assert_eq!(
        set_surface_bits(65_535, 0, ex_bitmap(32, 0, 2, 2, None, vec![])),
        Err(Error::Invalid("surface destination"))
    );
    assert_eq!(
        stream_surface_bits(0, 65_535, ex_bitmap(32, 0, 2, 2, None, vec![])),
        Err(Error::Invalid("surface destination"))
    );
}

#[test]
fn frame_markers_surround_the_commands() {
    let cmd = set_surface_bits(0, 0, ex_bitmap(32, 1, 4, 4, None, vec![1])).unwrap();
    let all = framed_surface_commands(7, vec![cmd.clone()]);
    assert_eq!(all.len(), 3);
    // DERIVED from 2.2.9.2.3: cmdType 4, frameAction, frameId.
    assert_eq!(
        all[0].encode().unwrap(),
        vec![0x04, 0x00, 0x00, 0x00, 0x07, 0x00, 0x00, 0x00]
    );
    assert_eq!(
        all[2].encode().unwrap(),
        vec![0x04, 0x00, 0x01, 0x00, 0x07, 0x00, 0x00, 0x00]
    );
    let wire = SurfaceCommand::encode_all(&all).unwrap();
    assert_eq!(SurfaceCommand::decode_all(&wire).unwrap(), all);
    assert_eq!(
        all[0],
        SurfaceCommand::FrameMarker {
            action: FrameAction::Begin,
            frame_id: 7
        }
    );
}

// ---- slow path -------------------------------------------------------------------------------

#[test]
fn a_slow_path_update_is_a_data_pdu_with_the_update_body() {
    // DERIVED from 2.2.8.1.1.1.1 and 2.2.8.1.1.1.2: a Set Error Info PDU for error 7.
    let pdu = SlowPath::new(0x1234)
        .update(&ServerUpdate::SetErrorInfo(ErrorInfo(7)))
        .unwrap();
    assert_eq!(
        pdu,
        vec![
            0x16, 0x00, // totalLength 22
            0x17, 0x00, // PDUVersion 1, PDUTYPE_DATAPDU 7
            0xEA, 0x03, // pduSource: the server channel
            0x34, 0x12, 0x00, 0x00, // shareID
            0x00, 0x01, // pad1, STREAM_LOW
            0x16,
            0x00, // uncompressedLength (the whole PDU, as the server dumps 4.1.19 to 4.1.22 show)
            0x2F, 0x00, 0x00, 0x00, // PDUTYPE2_SET_ERROR_INFO, no compression
            0x07, 0x00, 0x00, 0x00, // errorInfo
        ]
    );
}

fn slow_body(update: &ServerUpdate) -> (u8, Vec<u8>) {
    let pdu = SlowPath::new(9).update(update).unwrap();
    match DataPdu::decode(&pdu).unwrap().body {
        DataBody::Other { pdu_type2, data } => (pdu_type2, data),
        other => panic!("{other:?}"),
    }
}

#[test]
fn every_slow_path_update_decodes_with_its_own_decoder() {
    use rdpkit::update::{AutoReconnectStatus, SynchronizeUpdate};
    // Bitmap, palette, synchronize, orders: PDUTYPE2_UPDATE with the updateType first.
    let img = image(4, 2, 8, 0);
    let rect = bitmap_rect(&img, 4, 2, 8, 0, 0, BitmapCoding::Uncompressed).unwrap();
    let up = ServerUpdate::bitmap(&[rect.as_rect()]).unwrap();
    let (t, d) = slow_body(&up);
    assert_eq!(t, 2);
    assert_eq!(&d[..2], &[1, 0]);
    assert_eq!(region(&show(&d, 8, 8, 8), 0, 0, 4, 2), img);
    let mut pal = [[0u8; 3]; 256];
    pal[5] = [1, 2, 3];
    let (t, d) = slow_body(&ServerUpdate::palette(&pal));
    assert_eq!((t, &d[..2]), (2, &[2u8, 0][..]));
    let mut fb = Framebuffer::new(1, 1, 8).unwrap();
    fb.apply_palette_update(&d).unwrap();
    assert_eq!(fb.palette()[5], [1, 2, 3]);
    let (t, d) = slow_body(&ServerUpdate::Synchronize);
    assert_eq!(t, 2);
    SynchronizeUpdate::decode(&d).unwrap();

    // Pointer.
    let u = PointerUpdate::Cached(3);
    let (t, d) = slow_body(&ServerUpdate::Pointer(u.clone()));
    assert_eq!(t, 0x1B);
    assert_eq!(PointerUpdate::decode(&d).unwrap(), u);

    // The session notices.
    let (t, d) = slow_body(&ServerUpdate::SetErrorInfo(ErrorInfo(0x1234)));
    assert_eq!(
        (t, ErrorInfo::decode(&d).unwrap()),
        (0x2F, ErrorInfo(0x1234))
    );
    let k = SetKeyboardIndicators {
        unit_id: 0,
        led_flags: 5,
    };
    let (t, d) = slow_body(&ServerUpdate::KeyboardIndicators(k));
    assert_eq!((t, SetKeyboardIndicators::decode(&d).unwrap()), (0x29, k));
    let i = SetKeyboardImeStatus {
        unit_id: 0,
        ime_state: 1,
        ime_conv_mode: 0x10,
    };
    let (t, d) = slow_body(&ServerUpdate::KeyboardImeStatus(i));
    assert_eq!((t, SetKeyboardImeStatus::decode(&d).unwrap()), (0x2D, i));
    let s = PlaySound {
        duration: 100,
        frequency: 440,
    };
    let (t, d) = slow_body(&ServerUpdate::PlaySound(s));
    assert_eq!((t, PlaySound::decode(&d).unwrap()), (0x22, s));
    let (t, d) = slow_body(&ServerUpdate::ArcStatus);
    assert_eq!(t, 0x32);
    AutoReconnectStatus::decode(&d).unwrap();
    let m = MonitorLayout {
        monitors: vec![MonitorDef {
            left: 0,
            top: 0,
            right: 1023,
            bottom: 767,
            flags: 1,
        }],
    };
    let (t, d) = slow_body(&ServerUpdate::MonitorLayout(m.clone()));
    assert_eq!((t, MonitorLayout::decode(&d).unwrap()), (0x37, m));
    let sess = SaveSessionInfo::PlainNotify;
    let (t, d) = slow_body(&ServerUpdate::SaveSessionInfo(sess.clone()));
    assert_eq!((t, SaveSessionInfo::decode(&d).unwrap()), (0x26, sess));

    // No slow-path form for these.
    let sp = SlowPath::new(1);
    assert_eq!(
        sp.update(&ServerUpdate::SurfaceCommands(vec![])),
        Err(Error::Unsupported("surface commands on the slow path"))
    );
}

#[test]
fn a_slow_path_pdu_larger_than_65535_octets_is_refused() {
    let sp = SlowPath::new(1);
    assert!(matches!(
        sp.data_pdu(2, vec![0; 70_000]),
        Err(Error::TooLong(_))
    ));
    assert!(sp.data_pdu(2, vec![0; 65_000]).is_ok());
}

// ---- orders ----------------------------------------------------------------------------------

fn hex(s: &str) -> Vec<u8> {
    s.split_whitespace()
        .map(|b| u8::from_str_radix(b, 16).unwrap())
        .collect()
}

#[test]
fn order_updates_are_framed_for_both_paths() {
    // The MS-RDPEGDI 4.1.1 DstBlt and 4.1.5 OpaqueRect dumps (as in tests/orders.rs).
    let wire = [
        hex("09 00 0c 48 00 37 01"),
        hex("09 0a 7c 00 04 00 03 73 02 06"),
    ]
    .concat();
    let mut fast = vec![0x02, 0x00];
    fast.extend_from_slice(&wire);
    let decoded: Vec<Order> = OrderDecoder::new().decode_fast_path_update(&fast).unwrap();
    // Encode them again, fresh history, both framings.
    let f = OrderEncoder::new()
        .encode_fast_path_update(&decoded)
        .unwrap();
    assert_eq!(f, fast);
    let s = OrderEncoder::new()
        .encode_slow_path_update(&decoded)
        .unwrap();
    let mut want = hex("00 00 00 00 02 00 00 00");
    want.extend_from_slice(&wire);
    assert_eq!(s, want);
    assert_eq!(
        OrderDecoder::new().decode_slow_path_update(&s).unwrap(),
        decoded
    );
    // Through ServerUpdate on both paths.
    let (n, data) = OrderEncoder::new().encode_orders(&decoded).unwrap();
    let up = ServerUpdate::Orders { number: n, data };
    assert_eq!(up.slow_path().unwrap(), (2, want));
    assert_eq!(up.fast_path().unwrap(), (UpdateCode::Orders, fast));
}

#[test]
fn a_failed_order_encode_leaves_the_history_alone() {
    let wire = hex("09 00 0c 48 00 37 01");
    let mut fast = vec![0x01, 0x00];
    fast.extend_from_slice(&wire);
    let ok = OrderDecoder::new().decode_fast_path_update(&fast).unwrap();
    let mut enc = OrderEncoder::new();
    let before = enc.encode_orders(&ok).unwrap();
    // A second encoder runs the same orders after a failure, and must write the same octets.
    let mut enc2 = OrderEncoder::new();
    let bad = [ok[0].clone(), Order::FrameMarker { action: 0 }];
    let _ = enc2.encode_orders(&bad);
    assert_eq!(enc2.encode_orders(&ok).unwrap(), before);
}

// ---- fast path -------------------------------------------------------------------------------

fn parse(pdu: &[u8]) -> OutputPdu {
    let (p, used) = OutputPdu::decode(pdu, false).unwrap();
    assert_eq!(used, pdu.len());
    p
}

/// Reassemble the updates of `pdus` (uncompressed) into complete ones.
fn reassemble(pdus: &[Vec<u8>]) -> Vec<(UpdateCode, Vec<u8>)> {
    let mut r = Reassembler::new(1 << 22);
    let mut out = Vec::new();
    for pdu in pdus {
        let p = parse(pdu);
        for u in p.parse_updates().unwrap() {
            if let Some(done) = r.push(&u).unwrap() {
                out.push((done.code, done.data));
            }
        }
    }
    assert!(!r.in_progress());
    out
}

#[test]
fn small_updates_share_a_pdu_and_use_the_short_length_form() {
    // DERIVED from 2.2.9.1.2 and 2.2.9.1.2.1: one hidden-pointer update is the update header 0x05,
    // size 0; the PDU is header 0x00, length 5.
    let mut b = FastPathBuilder::new(1000).unwrap();
    let pdus = b.build(&[(UpdateCode::PointerHidden, &[])]).unwrap();
    assert_eq!(pdus, vec![vec![0x00, 0x05, 0x05, 0x00, 0x00]]);
    // Three updates, one PDU, in order.
    let pdus = b
        .build(&[
            (UpdateCode::PointerHidden, &[]),
            (UpdateCode::PointerPosition, &[1, 0, 2, 0]),
            (UpdateCode::Synchronize, &[]),
        ])
        .unwrap();
    assert_eq!(pdus.len(), 1);
    assert_eq!(pdus[0].len(), 2 + 3 + 7 + 3);
    let first = parse(&pdus[0]);
    let ups = first.parse_updates().unwrap();
    let codes: Vec<_> = ups.iter().map(|u| u.code).collect();
    assert_eq!(
        codes,
        vec![
            UpdateCode::PointerHidden,
            UpdateCode::PointerPosition,
            UpdateCode::Synchronize
        ]
    );
    assert!(ups.iter().all(|u| u.fragmentation == Fragmentation::Single));
    // No updates, no PDUs.
    assert_eq!(b.build(&[]).unwrap(), Vec::<Vec<u8>>::new());
}

#[test]
fn a_pdu_above_127_octets_uses_the_two_octet_length() {
    let mut b = FastPathBuilder::new(1000).unwrap();
    let data = vec![7u8; 200];
    let pdu = b.build(&[(UpdateCode::Bitmap, &data)]).unwrap().remove(0);
    // 200 + 3 (update header and size) + 3 (header and two length octets).
    assert_eq!(pdu.len(), 206);
    assert_eq!(&pdu[..3], &[0x00, 0x80, 206]);
    assert_eq!(reassemble(&[pdu]), vec![(UpdateCode::Bitmap, data)]);
}

#[test]
fn updates_that_do_not_fit_one_pdu_start_a_new_one() {
    let mut b = FastPathBuilder::new(300).unwrap();
    let a = vec![1u8; 150];
    let c = vec![2u8; 150];
    let d = vec![3u8; 10];
    let pdus = b
        .build(&[
            (UpdateCode::Bitmap, &a),
            (UpdateCode::Bitmap, &c),
            (UpdateCode::Palette, &d),
        ])
        .unwrap();
    // 153 + 153 > 297, so the second starts a PDU; the third fits beside it.
    assert_eq!(pdus.len(), 2);
    assert!(pdus.iter().all(|p| p.len() <= 300));
    assert_eq!(
        reassemble(&pdus),
        vec![
            (UpdateCode::Bitmap, a),
            (UpdateCode::Bitmap, c),
            (UpdateCode::Palette, d)
        ]
    );
}

#[test]
fn a_large_update_is_fragmented_first_next_last() {
    let data: Vec<u8> = (0..40_000u32).map(|i| (i * 7 + i / 251) as u8).collect();
    let mut b = FastPathBuilder::new(16_383)
        .unwrap()
        .with_fragmentation(1 << 20);
    let pdus = b.build(&[(UpdateCode::Bitmap, &data)]).unwrap();
    assert_eq!(pdus.len(), 3);
    assert!(pdus.iter().all(|p| p.len() <= 16_383));
    let frags: Vec<_> = pdus
        .iter()
        .map(|p| parse(p).parse_updates().unwrap()[0].fragmentation)
        .collect();
    assert_eq!(
        frags,
        vec![
            Fragmentation::First,
            Fragmentation::Next,
            Fragmentation::Last
        ]
    );
    assert_eq!(reassemble(&pdus), vec![(UpdateCode::Bitmap, data.clone())]);
    // Two pieces: first and last only.
    let two = b.build(&[(UpdateCode::Bitmap, &data[..20_000])]).unwrap();
    let f2: Vec<_> = two
        .iter()
        .map(|p| parse(p).parse_updates().unwrap()[0].fragmentation)
        .collect();
    assert_eq!(f2, vec![Fragmentation::First, Fragmentation::Last]);
    // A fragmented update is not packed with its neighbours.
    let mixed = b
        .build(&[
            (UpdateCode::Synchronize, &[]),
            (UpdateCode::Bitmap, &data),
            (UpdateCode::Synchronize, &[]),
        ])
        .unwrap();
    assert_eq!(mixed.len(), 5);
    let r = reassemble(&mixed);
    assert_eq!(r.len(), 3);
    assert_eq!(r[1], (UpdateCode::Bitmap, data));
}

#[test]
fn fragmentation_needs_permission_and_a_bounded_size() {
    let data = vec![0u8; 5000];
    let mut b = FastPathBuilder::new(1000).unwrap();
    assert_eq!(
        b.build(&[(UpdateCode::Bitmap, &data)]),
        Err(Error::TooLong("fast-path update needs fragmentation"))
    );
    let mut b = FastPathBuilder::new(1000).unwrap().with_fragmentation(4999);
    assert_eq!(
        b.build(&[(UpdateCode::Bitmap, &data)]),
        Err(Error::TooLong("fast-path update above MaxRequestSize"))
    );
    let mut b = FastPathBuilder::new(1000).unwrap().with_fragmentation(5000);
    assert!(b.build(&[(UpdateCode::Bitmap, &data)]).is_ok());
    assert!(FastPathBuilder::new(63).is_err());
    assert!(FastPathBuilder::new(0x8000).is_err());
}

fn compressible(n: usize) -> Vec<u8> {
    let text = b"The quick brown fox jumps over the lazy dog. ";
    (0..n)
        .map(|i| text[i % text.len()] ^ (i / 997) as u8)
        .collect()
}

#[test]
fn mppc_compressed_updates_decompress_to_the_original() {
    for kind in [MppcKind::Rdp4, MppcKind::Rdp5] {
        let mut b = FastPathBuilder::new(2000)
            .unwrap()
            .with_fragmentation(1 << 20)
            .with_compression(OutputCompression::Mppc(MppcCompressor::new(kind)));
        let mut dec = MppcDecompressor::new(kind);
        let updates: Vec<Vec<u8>> = vec![compressible(400), compressible(9000), compressible(60)];
        let refs: Vec<(UpdateCode, &[u8])> = updates
            .iter()
            .map(|u| (UpdateCode::Bitmap, u.as_slice()))
            .collect();
        // Two builds, to cross a call boundary with the history intact.
        let mut pdus = b.build(&refs[..2]).unwrap();
        pdus.extend(b.build(&refs[2..]).unwrap());
        let mut asm = Reassembler::new(1 << 22);
        let mut got = Vec::new();
        let mut compressed_seen = 0;
        for pdu in &pdus {
            assert!(pdu.len() <= 2000);
            for u in parse(pdu).parse_updates().unwrap() {
                let flags = u.compression_flags.expect("compressed");
                assert_eq!(flags & 0x20, 0x20);
                compressed_seen += 1;
                let mut plain = Vec::new();
                dec.decompress(flags, u.data, &mut plain).unwrap();
                let u2 = Update {
                    compression_flags: None,
                    data: &plain,
                    ..u
                };
                if let Some(done) = asm.push(&u2).unwrap() {
                    got.push(done.data);
                }
            }
        }
        assert!(compressed_seen >= 3);
        assert_eq!(got, updates, "{kind:?}");
    }
}

#[test]
fn rdp4_pieces_stay_under_the_history_when_the_pdu_is_larger() {
    // A PDU may be far larger than the 8,192 octet RDP 4.0 history; each piece still has to be
    // smaller than the history (MS-RDPBCGR 3.1.8.1).
    let mut b = FastPathBuilder::new(16_383)
        .unwrap()
        .with_fragmentation(1 << 20)
        .with_compression(OutputCompression::Mppc(MppcCompressor::new(MppcKind::Rdp4)));
    let mut dec = MppcDecompressor::new(MppcKind::Rdp4);
    let big = compressible(30_000);
    let pdus = b.build(&[(UpdateCode::Bitmap, &big)]).unwrap();
    let mut plain = Vec::new();
    for pdu in &pdus {
        for u in parse(pdu).parse_updates().unwrap() {
            dec.decompress(u.compression_flags.unwrap(), u.data, &mut plain)
                .unwrap();
        }
    }
    assert_eq!(plain, big);
}

#[test]
fn rdp6_compressed_updates_decompress_to_the_original() {
    let order = Rdp6BitOrder::MsbFirst;
    let mut b = FastPathBuilder::new(3000)
        .unwrap()
        .with_fragmentation(1 << 20)
        .with_compression(OutputCompression::Rdp6(Rdp6Compressor::new(order)));
    let mut dec = Rdp6Decompressor::new(order);
    let big = compressible(20_000);
    let pdus = b.build(&[(UpdateCode::Bitmap, &big)]).unwrap();
    assert!(pdus.len() > 1);
    let mut asm = Reassembler::new(1 << 22);
    let mut out = None;
    for pdu in &pdus {
        for u in parse(pdu).parse_updates().unwrap() {
            let mut plain = Vec::new();
            dec.decompress(u.compression_flags.unwrap(), u.data, &mut plain)
                .unwrap();
            let u2 = Update {
                compression_flags: None,
                data: &plain,
                ..u
            };
            if let Some(d) = asm.push(&u2).unwrap() {
                out = Some(d.data);
            }
        }
    }
    assert_eq!(out.unwrap(), big);
}

#[test]
fn an_rdp6_update_that_would_expand_goes_out_flushed_and_uncompressed() {
    // MS-RDPBCGR 3.1.8.2.1: data tagged PACKET_COMPRESSED (0x20) MUST NOT be larger than the
    // original. Distinct octets of 0x80 and above have no match and long codes.
    let order = Rdp6BitOrder::LsbFirst;
    let mut b = FastPathBuilder::new(1000)
        .unwrap()
        .with_compression(OutputCompression::Rdp6(Rdp6Compressor::new(order)));
    let high: Vec<u8> = (0x80..=0xFF).collect();
    let pdus = b.build(&[(UpdateCode::Bitmap, &high)]).unwrap();
    let parsed = parse(&pdus[0]);
    let u = parsed.parse_updates().unwrap()[0];
    let flags = u.compression_flags.unwrap();
    assert_eq!(flags, 0x82, "PACKET_FLUSHED and the RDP 6.0 type");
    assert_eq!(u.data, high);
    let mut plain = Vec::new();
    Rdp6Decompressor::new(order)
        .decompress(flags, u.data, &mut plain)
        .unwrap();
    assert_eq!(plain, high);
}

#[test]
fn only_updates_over_fifty_octets_are_compressed() {
    let mut b = FastPathBuilder::new(1000)
        .unwrap()
        .with_compression(OutputCompression::Mppc(MppcCompressor::new(MppcKind::Rdp5)));
    let at = vec![b'a'; FASTPATH_COMPRESS_THRESHOLD];
    let over = vec![b'a'; FASTPATH_COMPRESS_THRESHOLD + 1];
    let pdus = b
        .build(&[(UpdateCode::Bitmap, &at), (UpdateCode::Bitmap, &over)])
        .unwrap();
    let first = parse(&pdus[0]);
    let ups = first.parse_updates().unwrap();
    assert_eq!(ups[0].compression_flags, None);
    assert!(ups[1].compression_flags.is_some());
}

#[test]
fn a_failed_build_makes_the_compressor_flush() {
    // The first update is compressed (history changes), the second cannot be sent. The caller never
    // sees the first, so the next packet must restart the history: PACKET_FLUSHED (0x80).
    let mut b = FastPathBuilder::new(1000)
        .unwrap()
        .with_compression(OutputCompression::Mppc(MppcCompressor::new(MppcKind::Rdp5)));
    let small = compressible(300);
    let huge = compressible(5000);
    assert!(
        b.build(&[(UpdateCode::Bitmap, &small), (UpdateCode::Bitmap, &huge)])
            .is_err()
    );
    let pdus = b.build(&[(UpdateCode::Bitmap, &small)]).unwrap();
    let flags = parse(&pdus[0]).parse_updates().unwrap()[0]
        .compression_flags
        .unwrap();
    assert_eq!(flags & 0x80, 0x80);
    // A fresh receiver decodes it.
    let mut dec = MppcDecompressor::new(MppcKind::Rdp5);
    let parsed = parse(&pdus[0]);
    let u = parsed.parse_updates().unwrap()[0];
    let mut plain = Vec::new();
    dec.decompress(flags, u.data, &mut plain).unwrap();
    assert_eq!(plain, small);
}

#[test]
fn server_updates_build_fast_path_pdus() {
    let mut b = FastPathBuilder::new(4000).unwrap();
    let cmds = framed_surface_commands(
        1,
        vec![set_surface_bits(0, 0, ex_bitmap(32, 1, 8, 8, None, vec![5; 64])).unwrap()],
    );
    let ptr = PointerUpdate::Position(Point { x: 10, y: 20 });
    let pdus = b
        .build_updates(&[
            ServerUpdate::Synchronize,
            ServerUpdate::Pointer(ptr.clone()),
            ServerUpdate::SurfaceCommands(cmds.clone()),
        ])
        .unwrap();
    let got = reassemble(&pdus);
    assert_eq!(got[0], (UpdateCode::Synchronize, vec![]));
    assert_eq!(got[1].0, UpdateCode::PointerPosition);
    assert_eq!(
        PointerUpdate::decode_fastpath(got[1].0.value(), &got[1].1).unwrap(),
        ptr
    );
    assert_eq!(got[2].0, UpdateCode::SurfaceCommands);
    assert_eq!(SurfaceCommand::decode_all(&got[2].1).unwrap(), cmds);
    // Hidden and default pointers have their own codes and no data.
    for (p, code) in [
        (PointerUpdate::Hidden, UpdateCode::PointerHidden),
        (PointerUpdate::Default, UpdateCode::PointerDefault),
    ] {
        assert_eq!(
            ServerUpdate::Pointer(p).fast_path().unwrap(),
            (code, vec![])
        );
    }
    // A bitmap update body travels as the Bitmap update.
    let img = image(4, 4, 16, 0);
    let rect = bitmap_rect(&img, 4, 4, 16, 2, 2, BitmapCoding::Uncompressed).unwrap();
    let pdus = b
        .build_updates(&[ServerUpdate::bitmap(&[rect.as_rect()]).unwrap()])
        .unwrap();
    let got = reassemble(&pdus);
    assert_eq!(got[0].0, UpdateCode::Bitmap);
    assert_eq!(region(&show(&got[0].1, 8, 8, 16), 2, 2, 4, 4), img);
    // The notices exist only as Share Data PDUs.
    assert_eq!(
        ServerUpdate::SetErrorInfo(ErrorInfo(1)).fast_path(),
        Err(Error::Unsupported("update with no fast-path form"))
    );
}

#[test]
fn bodies_are_filled_to_the_bound_and_no_further() {
    // Two 4x2 8 bpp rectangles: 18 + 8 octets each, so one body of 4 + 26 + 26 = 56 octets.
    let a = bitmap_rect(&[1; 8], 4, 2, 8, 0, 0, BitmapCoding::Uncompressed).unwrap();
    let b = bitmap_rect(&[2; 8], 4, 2, 8, 4, 0, BitmapCoding::Uncompressed).unwrap();
    let rects = [a, b];
    let exact = pack_bitmap_updates(&rects, 56).unwrap();
    assert_eq!(exact.len(), 1);
    assert_eq!(exact[0].len(), 56);
    let short = pack_bitmap_updates(&rects, 55).unwrap();
    assert_eq!(short.len(), 2);
    assert!(short.iter().all(|b| b.len() == 30));
    assert_eq!(pack_bitmap_updates(&[], 56).unwrap(), Vec::<Vec<u8>>::new());
}

#[test]
fn order_encoder_history_carries_across_update_calls() {
    // The encoder keeps its history from one update to the next, exactly as the decoder does, so
    // the second encoding of the same order is shorter and the pair decodes in sequence.
    let wire = hex("09 00 0c 48 00 37 01");
    let mut fast = vec![0x01, 0x00];
    fast.extend_from_slice(&wire);
    let ok = OrderDecoder::new().decode_fast_path_update(&fast).unwrap();
    let mut enc = OrderEncoder::new();
    let first = enc.encode_fast_path_update(&ok).unwrap();
    let second = enc.encode_fast_path_update(&ok).unwrap();
    assert_eq!(first, fast);
    assert!(second.len() < first.len(), "{second:x?} vs {first:x?}");
    let mut dec = OrderDecoder::new();
    assert_eq!(dec.decode_fast_path_update(&first).unwrap(), ok);
    assert_eq!(dec.decode_fast_path_update(&second).unwrap(), ok);
}

#[test]
fn a_pdu_is_filled_to_its_maximum_and_no_further() {
    // Maximum 300: the PDU header and two length octets leave 297 for updates, three octets of
    // each update being its header and size.
    let mut b = FastPathBuilder::new(300).unwrap();
    let a = vec![1u8; 150];
    let fits = vec![2u8; 141];
    let over = vec![2u8; 142];
    let one = b
        .build(&[(UpdateCode::Bitmap, &a), (UpdateCode::Bitmap, &fits)])
        .unwrap();
    assert_eq!(one.len(), 1);
    assert_eq!(one[0].len(), 300);
    let two = b
        .build(&[(UpdateCode::Bitmap, &a), (UpdateCode::Bitmap, &over)])
        .unwrap();
    assert_eq!(two.len(), 2);
    assert!(two.iter().all(|p| p.len() <= 300));
}

#[test]
#[ignore = "not implemented: a captured session or a Windows client to settle the open readings"]
fn server_update_readings_are_confirmed_by_a_real_client() {}

// ---- RDP 6.0 Bitmap Compression at 32 bpp ----------------------------------------------------

#[test]
fn planar_bitmap_rects_round_trip_at_32_bpp() {
    for (w, h) in [(4usize, 4usize), (5, 3), (13, 6), (32, 8), (1, 1)] {
        for kind in 0..4u8 {
            let img = image(w, h, 32, kind);
            for header in [true, false] {
                let r = bitmap_rect(
                    &img,
                    w as u16,
                    h as u16,
                    32,
                    5,
                    1,
                    BitmapCoding::Rle {
                        compression_header: header,
                    },
                )
                .unwrap();
                if header {
                    assert_eq!(r.flags, BITMAP_COMPRESSION);
                    assert_eq!(usize::from(r.width), w.next_multiple_of(4));
                    // cbCompMainBodySize and cbUncompressedSize of the 2.2.9.1.1.3.1.2.3 header.
                    let main = usize::from(u16::from_le_bytes([r.data[2], r.data[3]]));
                    assert_eq!(main, r.data.len() - 8);
                    let unc = usize::from(u16::from_le_bytes([r.data[6], r.data[7]]));
                    assert_eq!(unc, usize::from(r.width) * 4 * h);
                } else {
                    assert_eq!(r.flags, BITMAP_COMPRESSION | NO_BITMAP_COMPRESSION_HDR);
                    assert_eq!(usize::from(r.width), w);
                }
                assert_eq!(usize::from(r.dest_right), 5 + w - 1);
                let fb = show(&body_of(&[r]), 64, 16, 32);
                assert_eq!(
                    region(&fb, 5, 1, w, h),
                    img,
                    "32 bpp {w}x{h} kind {kind} header {header}"
                );
            }
        }
    }
}

#[test]
fn the_planar_stream_has_an_alpha_plane_only_when_a_pixel_is_not_opaque() {
    // FormatHeader is the first octet of the stream; NA (0x20) says there is no alpha plane and
    // RLE (0x10) that the planes are run-length coded (MS-RDPEGDI 2.2.2.5.1.1 as `planar.rs`
    // reads it).
    let no_header = BitmapCoding::Rle {
        compression_header: false,
    };
    let mut opaque = image(8, 8, 32, 2);
    for p in opaque.chunks_exact_mut(4) {
        p[3] = 0xFF;
    }
    let r = bitmap_rect(&opaque, 8, 8, 32, 0, 0, no_header).unwrap();
    assert_eq!(r.data[0], 0x10 | 0x20);
    let mut translucent = opaque.clone();
    translucent[4 * 9 + 3] = 0x80;
    let r = bitmap_rect(&translucent, 8, 8, 32, 0, 0, no_header).unwrap();
    assert_eq!(r.data[0], 0x10);
    let fb = show(&body_of(&[r]), 8, 8, 32);
    assert_eq!(region(&fb, 0, 0, 8, 8), translucent);
}

// ---- Standard RDP Security: sealed fast-path output ------------------------------------------

use rdpkit::info::{Mac, SEC_ENCRYPT, SEC_SECURE_CHECKSUM, SecurityHeader};
use rdpkit::security::{EncryptionMethod, Role, SecurityContext};

fn pair(method: EncryptionMethod, salted: bool) -> (SecurityContext, SecurityContext) {
    let (cr, sr) = ([0x11u8; 32], [0x22u8; 32]);
    let mut server = SecurityContext::new(Role::Server, method, &cr, &sr).unwrap();
    let mut client = SecurityContext::new(Role::Client, method, &cr, &sr).unwrap();
    server.set_salted_mac(salted);
    client.set_salted_mac(salted);
    (server, client)
}

/// The security header a client rebuilds from a Server Fast-Path Update PDU, and the ciphertext.
fn lift(pdu: &[u8], fips: bool) -> (bool, Vec<u8>) {
    let (p, used) = OutputPdu::decode(pdu, fips).unwrap();
    assert_eq!(used, pdu.len());
    let sig = p.security.signature.expect("FASTPATH_OUTPUT_ENCRYPTED");
    let mut flags = SEC_ENCRYPT;
    if p.security.secure_checksum {
        flags |= SEC_SECURE_CHECKSUM;
    }
    assert_eq!(p.security.fips.is_some(), fips);
    let mac = p.security.fips.map_or(Mac::NonFips(sig), |f| Mac::Fips {
        version: f.version,
        pad_len: f.pad_len,
        data_signature: sig,
    });
    let mut wire = Vec::new();
    SecurityHeader {
        flags,
        flags_hi: 0,
        mac,
    }
    .encode_into(&mut wire);
    wire.extend_from_slice(&p.updates);
    (p.security.secure_checksum, wire)
}

/// What a client does with a Server Fast-Path Update PDU: lift the MAC back into a security
/// header and `unprotect` it. Returns the salted flag the PDU carried and the plaintext updates.
fn open(client: &mut SecurityContext, pdu: &[u8]) -> (bool, Vec<u8>) {
    let (secure, wire) = lift(pdu, client.method() == EncryptionMethod::Fips);
    let (_, plain) = client.unprotect(&wire).unwrap();
    (secure, plain)
}

#[test]
fn sealed_fast_path_pdus_open_with_the_clients_security_context() {
    for (method, salted) in [
        (EncryptionMethod::Bit40, false),
        (EncryptionMethod::Bit56, true),
        (EncryptionMethod::Bit128, false),
        (EncryptionMethod::Bit128, true),
        (EncryptionMethod::Fips, false),
    ] {
        let (mut server, mut client) = pair(method, salted);
        let mut b = FastPathBuilder::new(400)
            .unwrap()
            .with_fragmentation(1 << 20)
            .with_protection(method);
        let a = compressible(100);
        let big = compressible(1500);
        let updates = [
            (UpdateCode::Bitmap, a.as_slice()),
            (UpdateCode::Orders, big.as_slice()),
        ];
        // Three calls: the RC4 stream and the packet counters run on across them.
        let mut got: Vec<(UpdateCode, Vec<u8>)> = Vec::new();
        let mut asm = Reassembler::new(1 << 20);
        for _ in 0..3 {
            let pdus = b.build_sealed(&mut server, &updates).unwrap();
            assert!(pdus.len() > 2, "the big update is fragmented");
            for pdu in &pdus {
                assert!(pdu.len() <= 400, "{method:?}: {}", pdu.len());
                let (secure, plain) = open(&mut client, pdu);
                assert_eq!(secure, salted, "{method:?}");
                for u in rdpkit::fastpath::parse_updates(&plain).unwrap() {
                    if let Some(done) = asm.push(&u).unwrap() {
                        got.push((done.code, done.data));
                    }
                }
            }
        }
        assert_eq!(got.len(), 6, "{method:?}");
        for two in got.chunks(2) {
            assert_eq!(two[0], (UpdateCode::Bitmap, a.clone()));
            assert_eq!(two[1], (UpdateCode::Orders, big.clone()));
        }
    }
}

#[test]
fn a_sealed_pdu_is_not_the_plain_one_and_a_flipped_octet_fails_the_mac() {
    let (mut server, mut client) = pair(EncryptionMethod::Bit128, true);
    let plain = compressible(200);
    let mut b = FastPathBuilder::new(1000)
        .unwrap()
        .with_protection(EncryptionMethod::Bit128);
    let pdus = b
        .build_sealed(&mut server, &[(UpdateCode::Bitmap, &plain)])
        .unwrap();
    let unsealed = FastPathBuilder::new(1000)
        .unwrap()
        .build(&[(UpdateCode::Bitmap, &plain)])
        .unwrap();
    // Eight octets of dataSignature more; the header flags are FASTPATH_OUTPUT_SECURE_CHECKSUM
    // and FASTPATH_OUTPUT_ENCRYPTED (2.2.9.1.2, the two high bits of the first octet); the
    // ciphertext is not the plaintext.
    assert_eq!(pdus[0].len(), unsealed[0].len() + 8);
    assert_eq!(pdus[0][0] >> 6, 0x3);
    assert_eq!(unsealed[0][0] >> 6, 0);
    assert!(!pdus[0].windows(32).any(|w| w == &plain[..32]));
    let (_, mut wire) = lift(&pdus[0], false);
    let last = wire.len() - 1;
    wire[last] ^= 1;
    assert!(client.unprotect(&wire).is_err());
}

#[test]
fn the_protection_reserve_keeps_a_sealed_pdu_within_the_bound() {
    for method in [EncryptionMethod::Bit128, EncryptionMethod::Fips] {
        // Updates that fill PDUs to the brim, at many lengths near the bound.
        for n in 60..120usize {
            let (mut server, _) = pair(method, false);
            let mut b = FastPathBuilder::new(200)
                .unwrap()
                .with_fragmentation(1 << 16)
                .with_protection(method);
            let data = vec![7u8; n * 3];
            let pdus = b
                .build_sealed(
                    &mut server,
                    &[(UpdateCode::Bitmap, &data), (UpdateCode::Bitmap, &data)],
                )
                .unwrap();
            assert!(pdus.iter().all(|p| p.len() <= 200), "{method:?} {n}");
        }
    }
    // Without the reserve a full PDU would grow past the bound when sealed, so the call is
    // refused (before the cipher moves) rather than sending an oversize PDU.
    let (mut server, _) = pair(EncryptionMethod::Bit128, false);
    let mut b = FastPathBuilder::new(200)
        .unwrap()
        .with_fragmentation(1 << 16);
    let data = vec![7u8; 1000];
    let r = b.build_sealed(&mut server, &[(UpdateCode::Bitmap, &data)]);
    assert!(matches!(r, Err(Error::TooLong(_))));
    // FIPS needs more room than RC4: four octets of fipsInformation and up to seven of padding.
    assert_eq!(OutputPdu::protection_overhead(EncryptionMethod::Bit128), 8);
    assert_eq!(OutputPdu::protection_overhead(EncryptionMethod::Fips), 19);
}

#[test]
fn a_failed_sealed_build_does_not_move_the_cipher() {
    let (mut server, mut client) = pair(EncryptionMethod::Bit128, false);
    let mut b = FastPathBuilder::new(300)
        .unwrap()
        .with_protection(EncryptionMethod::Bit128);
    let ok = vec![1u8; 100];
    let huge = vec![2u8; 5000];
    // No fragmentation allowed: the second update cannot be built, so nothing is protected.
    assert!(
        b.build_sealed(
            &mut server,
            &[(UpdateCode::Bitmap, &ok), (UpdateCode::Bitmap, &huge)]
        )
        .is_err()
    );
    let pdus = b
        .build_sealed(&mut server, &[(UpdateCode::Bitmap, &ok)])
        .unwrap();
    // The client, which saw nothing of the failed call, still opens the next PDU.
    let (_, plain) = open(&mut client, &pdus[0]);
    assert_eq!(
        rdpkit::fastpath::parse_updates(&plain).unwrap()[0].data,
        &ok[..]
    );
}

#[test]
fn compression_happens_before_the_seal() {
    // 3.3.5.9.3: compressed first, then MAC and encryption. The client opens the PDU, then
    // decompresses what is inside.
    let (mut server, mut client) = pair(EncryptionMethod::Bit128, true);
    let mut b = FastPathBuilder::new(2000)
        .unwrap()
        .with_protection(EncryptionMethod::Bit128)
        .with_compression(OutputCompression::Mppc(MppcCompressor::new(MppcKind::Rdp5)));
    let data = compressible(900);
    let pdus = b
        .build_sealed(&mut server, &[(UpdateCode::Bitmap, &data)])
        .unwrap();
    let (_, plain) = open(&mut client, &pdus[0]);
    let ups = rdpkit::fastpath::parse_updates(&plain).unwrap();
    let flags = ups[0].compression_flags.expect("compressed");
    assert!(ups[0].data.len() < data.len());
    let mut out = Vec::new();
    MppcDecompressor::new(MppcKind::Rdp5)
        .decompress(flags, ups[0].data, &mut out)
        .unwrap();
    assert_eq!(out, data);
}

#[test]
fn build_arrays_are_what_build_frames() {
    let mut a = FastPathBuilder::new(300)
        .unwrap()
        .with_fragmentation(1 << 16);
    let mut b = a.clone();
    let data = compressible(2000);
    let arrays = a.build_arrays(&[(UpdateCode::Bitmap, &data)]).unwrap();
    let pdus = b.build(&[(UpdateCode::Bitmap, &data)]).unwrap();
    assert_eq!(arrays.len(), pdus.len());
    for (arr, pdu) in arrays.iter().zip(&pdus) {
        assert_eq!(&parse(pdu).updates, arr);
    }
}

// ---- Shutdown Request Denied -----------------------------------------------------------------

#[test]
fn shutdown_denied_is_the_data_pdu_of_4_2_2() {
    // MS-RDPBCGR 4.2.2 `TS_SHUTDOWN_DENIED_PDU`, decrypted: 18 octets, `pduType2` 0x25, no body.
    // The dump's `pad1` is 0xA6 (a sender need not copy it, a receiver ignores it); ours writes
    // zero. The dump's `streamID` is 2.
    let dump = hex("12 00 17 00 ea 03 ea 03 02 00 a6 02 12 00 25 00 00 00");
    let mut expect = dump.clone();
    expect[10] = 0;
    let mut sp = SlowPath::new(0x0002_03ea);
    sp.stream_id = 2;
    let ours = sp.shutdown_denied().unwrap();
    assert_eq!(ours, expect);
    let d = DataPdu::decode(&ours).unwrap();
    assert_eq!(
        d.body,
        DataBody::Other {
            pdu_type2: 0x25,
            data: vec![]
        }
    );
}

#[test]
fn protect_refuses_a_pdu_that_cannot_be_framed_before_the_cipher_moves() {
    let (mut server, mut client) = pair(EncryptionMethod::Fips, false);
    // The largest array whose sealed PDU still fits the 15-bit length: the length field is three
    // octets and FIPS adds twelve of header and up to seven of padding.
    let most = rdpkit::fastpath::MAX_PDU_LENGTH
        - 3
        - OutputPdu::protection_overhead(EncryptionMethod::Fips);
    assert!(OutputPdu::protect(&mut server, &vec![0u8; most + 1]).is_err());
    // The refusal changed nothing: the next PDU opens with the client's fresh context.
    let pdu = OutputPdu::protect(&mut server, &vec![9u8; most]).unwrap();
    assert!(pdu.len() <= rdpkit::fastpath::MAX_PDU_LENGTH);
    let (_, plain) = open(&mut client, &pdu);
    assert_eq!(plain, vec![9u8; most]);
}

#[test]
#[ignore = "not implemented: a captured session or a Windows client to settle sealed fast-path output and 32 bpp planar rectangles"]
fn sealed_output_and_planar_32_bpp_are_confirmed_by_a_real_client() {}
