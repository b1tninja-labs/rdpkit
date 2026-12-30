//! Row `rdp.screenshot`, the assembly: `Screen` consumes session events and keeps a canvas.
//!
//! Vectors: the MS-RDPEGDI 4.2.2 Interleaved RLE dump and the MS-RDPNSC section 4 stream and
//! bitmap (verbatim), the MS-RDPRFX 4.2.3 encode data messages (verbatim; pixels are checked
//! against `rfx::decode_tileset`, which is itself only within one of the 4.2.4.4 dump), and the
//! MS-RDPEGDI 4.1.10 `Mem3Blt` order. Everything else is DERIVED by hand from the layouts: bitmap
//! updates, palette updates, pointers, EGFX commands and the events around them. There is no
//! recorded server session. A whole `Session` run is not repeated here (its fixture lives in
//! `tests/session_flow.rs`); the events are built the way `Session` emits them.

#![allow(clippy::cast_possible_truncation, clippy::similar_names)]

use rdpkit::Error;
use rdpkit::caps::{Bitmap, CapabilitySet};
use rdpkit::display::{BITMAP_COMPRESSION, Framebuffer, NO_BITMAP_COMPRESSION_HDR};
use rdpkit::dvc::DvcPdu;
use rdpkit::egfx::{
    self, CodecId, Color32, PixelFormat, Point16, Rect16, Segment, SegmentedData, WireToSurface1,
};
use rdpkit::orders::OrderDecoder;
use rdpkit::provenance::Provenance;
use rdpkit::screen::{
    DEFAULT_NSCODEC_ID, DEFAULT_RFX_CODEC_ID, EGFX_WORK_FACTOR, MAX_DIMENSION, MAX_EGFX_RECTS,
    PointerState, Rect, Screen, Unsupported, bgra_to_rgba8888,
};
use rdpkit::session::Event;
use rdpkit::update::{
    ColorPointer, ExBitmapData, FrameAction, LargePointer, NewPointer, Point, PointerUpdate,
    SurfaceBits, SurfaceCommand,
};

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

/// MS-RDPRFX 4.2.3 encode data messages, verbatim.
const DATA_423: &[&str] = &[
    "c4cc0e0000000100000000000100c6cc170000000100cd010000000000400040",
    "00c1ca0100c7ccd90300000100c2ca0000515001400100be0300006666778898",
    "c3cabe0300000000000000000026013d01480119821d10629d28852ca214b288",
    "52ca214b28852ca214b28852ca214b28852ca214b28852ca214b28852ca214b2",
    "8852ca214b28852ca214b28852ca214b28852ca214b28852ca214b28852ca214",
    "b28852ca214b28852ca214b00020f4400cc11e202622203323c423888650f122",
    "684c918510344c8478a20d13211e290689908f148344f423c520d13d08f14834",
    "4f423c520d13d08f148344f423c520d13d08f148344f423c520d13d08f148344",
    "f423c520000847701502e07fe49dc25171f499c957ff32879d17d6506e062fac",
    "a09c0c5f59413818beb28270317d65000010ff9c3341f1c4b03cffa215bd7bea",
    "869b5ffc788cf5eda868dafd3c457af4d4346d7e9e22bd7a6a1a36bf4f115ebd",
    "350d1b5fa788af5e9a868dafd3c457af4d4346d7e9e22030001b047f04315fc2",
    "94af05295e0a52bc14a578292578292578292568524af0524af0524ad0a495e0",
    "a495e0a495a1492bc1492bc1492b4292578292578292568524af0524af0524ad",
    "0a495e0a495e0a495a1492bc1492bc1492b429257829257800020f0200ac13fc",
    "c00a20102b27f980b008aa3d608c0b24ff3080c0aa13fcc20305909fe610182c",
    "84ff308182c84ff308182c84ff310305909fffd840605909fe6101816427f984",
    "060b213fcc20305909fe610305909fe610305909fe620000421500101501fe20",
    "84d5010a8ff140337817f9c203830178e101c100bc7080e0805e384070402f1c",
    "203820178e10000087d50870ef81a2d8fffffffbd12d4ea6ce20a4ef0578353a",
    "9b388293bc15e0d4ea66710527782bc129d4cce20a4ef0578253a999c4149de0",
    "af04a7533388293bc15e094ea66710527782bc0018001bfc11c10f4ac14f4ac1",
    "4f4aa14d95429e95429e95429b2a853d2a853d2a8536550a7a550a7a550a6caa",
    "14f4aa14f4aa14d95429e95429e95429b2a853d2a853d2a8536550a7a550a7a5",
    "50a6caa14f4aa14f4aa14d95429e95429e95429b2a800041e3803fe2099c0022",
    "0703e1267006071f04670061df0267000c3bfe013380061dff0099c0030eff80",
    "4ce001877fc0267000c3bfe013380061dff0099c0030eff804ce001877fc0267",
    "000c3bfe013380061dff0099c0030eff804ce001877fc026700000083c201ff1",
    "00f0050293843d20f05281c7ffffea54018005f54a803000b6a54018005f54a8",
    "03000bea950060016d4a80300000223fba08102b1ff2203e499c1f6e0f5a0ffb",
    "1846ae279b83cb41f31846ae279b83c5a0f98c22d7138dc1e2d07cc6116b89c6",
    "e0f1683e6308b5c4e37078b41f31845ae271b83c5a0f98c22d713083c000c5cc",
    "080000000100",
];

fn hex(s: &str) -> Vec<u8> {
    s.split_whitespace()
        .map(|t| u8::from_str_radix(t, 16).expect("hex octet"))
        .collect()
}

fn unhex(s: &[&str]) -> Vec<u8> {
    let joined: String = s.concat();
    (0..joined.len() / 2)
        .map(|i| u8::from_str_radix(&joined[2 * i..2 * i + 2], 16).unwrap())
        .collect()
}

fn screen(w: u16, h: u16) -> Screen {
    let mut s = Screen::new();
    s.set_desktop_size(w, h).unwrap();
    s
}

fn px(s: &Screen, x: usize, y: usize) -> [u8; 4] {
    let (w, _) = s.size().unwrap();
    let at = (y * w + x) * 4;
    s.bgra().unwrap()[at..at + 4].try_into().unwrap()
}

type TestRect = (u16, u16, u16, u16, u16, u16, Vec<u8>);

/// A Bitmap Update body holding the rectangles `(left, top, width, height, bpp, flags, data)`.
fn update(rects: &[TestRect]) -> Vec<u8> {
    let mut v = vec![1, 0];
    v.extend((rects.len() as u16).to_le_bytes());
    for (l, t, w, h, bpp, flags, data) in rects {
        for x in [
            *l,
            *t,
            l + w - 1,
            t + h - 1,
            *w,
            *h,
            *bpp,
            *flags,
            data.len() as u16,
        ] {
            v.extend(x.to_le_bytes());
        }
        v.extend(data);
    }
    v
}

fn expand5(v: u16) -> u8 {
    (((v & 31) << 3) | ((v & 31) >> 2)) as u8
}

fn expand6(v: u16) -> u8 {
    (((v & 63) << 2) | ((v & 63) >> 4)) as u8
}

#[test]
fn uncompressed_updates_at_every_depth_become_bgra() {
    let mut s = screen(8, 4);
    // 16 bpp, 2 x 1 at (1, 1): bottom-up rows, 4 octets per row. Red and blue in 5-6-5.
    let d16: Vec<u8> = [0xF800u16, 0x001F]
        .iter()
        .flat_map(|v| v.to_le_bytes())
        .collect();
    s.apply_bitmap_update(&update(&[(1, 1, 2, 1, 16, 0, d16)]))
        .unwrap();
    assert_eq!(px(&s, 1, 1), [0, 0, 255, 255]);
    assert_eq!(px(&s, 2, 1), [255, 0, 0, 255]);
    assert_eq!(s.last_bitmap_depth(), Some(16));
    // 15 bpp: 5-5-5, green is 0x03E0.
    let d15: Vec<u8> = [0x03E0u16, 0x0000]
        .iter()
        .flat_map(|v| v.to_le_bytes())
        .collect();
    s.apply_bitmap_update(&update(&[(0, 0, 2, 1, 15, 0, d15)]))
        .unwrap();
    assert_eq!(px(&s, 0, 0), [0, 255, 0, 255]);
    // The depth changes between updates without any error: the canvas is always 32 bpp.
    // 24 bpp, 1 x 1: octets B, G, R, padded to the next multiple of 4 (stride 4).
    s.apply_bitmap_update(&update(&[(3, 3, 1, 1, 24, 0, vec![0x11, 0x22, 0x33, 0])]))
        .unwrap();
    assert_eq!(px(&s, 3, 3), [0x11, 0x22, 0x33, 255]);
    // 32 bpp: B, G, R, X; X is not alpha.
    s.apply_bitmap_update(&update(&[(4, 3, 1, 1, 32, 0, vec![1, 2, 3, 0])]))
        .unwrap();
    assert_eq!(px(&s, 4, 3), [1, 2, 3, 255]);
    assert_eq!(s.last_bitmap_depth(), Some(32));
    assert_eq!(
        s.rgba8888().unwrap()[(3 * 8 + 4) * 4..][..4],
        [3, 2, 1, 255]
    );
}

#[test]
fn bottom_up_rows_are_flipped() {
    let mut s = screen(2, 2);
    // Row 0 of the stream is the bottom of the bitmap.
    let d: Vec<u8> = [0x0001u16, 0x0002, 0x0003, 0x0004]
        .iter()
        .flat_map(|v| v.to_le_bytes())
        .collect();
    s.apply_bitmap_update(&update(&[(0, 0, 2, 2, 16, 0, d)]))
        .unwrap();
    assert_eq!(px(&s, 0, 0)[0], expand5(3));
    assert_eq!(px(&s, 1, 0)[0], expand5(4));
    assert_eq!(px(&s, 0, 1)[0], expand5(1));
    assert_eq!(px(&s, 1, 1)[0], expand5(2));
}

#[test]
fn interleaved_rle_spec_vector_matches_the_framebuffer_decoder() {
    // MS-RDPEGDI 4.2.2: 32 x 32 at 16 bpp, 220 octets compressed.
    let stream = unhex(&[
        "85ffff99d699d699d699d6068b99d699d699d6108408420842108499d699d699",
        "d699d6068499d699d699d6ffff166999d6066999d604cc8952036effff026e08",
        "420170084271ffffce18c601810842ce662902cd89520388108499d699d699d6",
        "0000000000000000d899d603f80100000000f06699d6056a99d600c4cc895203",
        "6effff026e08420170084271ffffce18c601810842ce662902cd8952030004d6",
        "99d6c3806100a58040ec52005a002d0024001200240012005a002d00a5805200",
        "c380610000000000cc8952036effff02cb18c684084208420842ffff",
    ]);
    let flags = BITMAP_COMPRESSION | NO_BITMAP_COMPRESSION_HDR;
    let mut s = screen(40, 40);
    s.apply_bitmap_update(&update(&[(2, 3, 32, 32, 16, flags, stream.clone())]))
        .unwrap();
    // Reference: the framebuffer decoder, converted here with an independent 5-6-5 reading.
    let mut fb = Framebuffer::new(32, 32, 16).unwrap();
    fb.apply_rect(&rdpkit::display::BitmapRect {
        dest_left: 0,
        dest_top: 0,
        dest_right: 31,
        dest_bottom: 31,
        width: 32,
        height: 32,
        bits_per_pixel: 16,
        flags,
        data: &stream,
    })
    .unwrap();
    let mut distinct = std::collections::BTreeSet::new();
    for y in 0..32u16 {
        for x in 0..32u16 {
            let v = fb.pixel(x, y).unwrap() as u16;
            let want = [expand5(v), expand6(v >> 5), expand5(v >> 11), 255];
            assert_eq!(px(&s, 2 + usize::from(x), 3 + usize::from(y)), want);
            distinct.insert(want);
        }
    }
    assert!(distinct.len() > 3, "the vector is not a flat colour");
    assert_eq!(
        s.dirty().map(|r| (r.left, r.top, r.right, r.bottom)),
        Some((0, 0, 40, 40)),
        "the creation of the canvas is dirty too"
    );
    s.take_dirty();
    s.apply_bitmap_update(&update(&[(2, 3, 32, 32, 16, flags, stream)]))
        .unwrap();
    assert_eq!(
        s.dirty(),
        Some(Rect {
            left: 2,
            top: 3,
            right: 34,
            bottom: 35
        })
    );
}

fn palette_update(entry: (usize, [u8; 3])) -> Vec<u8> {
    let mut v = vec![2, 0, 0, 0, 0, 1, 0, 0];
    let mut e = vec![0u8; 768];
    e[entry.0 * 3..entry.0 * 3 + 3].copy_from_slice(&entry.1);
    v.extend(e);
    v
}

#[test]
fn palette_applies_to_pixels_drawn_after_it_and_later_updates_are_counted() {
    let mut s = screen(4, 1);
    // Before any palette the table is black.
    s.apply_bitmap_update(&update(&[(0, 0, 4, 1, 8, 0, vec![1, 1, 1, 1])]))
        .unwrap();
    assert_eq!(px(&s, 0, 0), [0, 0, 0, 255]);
    s.on_event(&Event::Palette(palette_update((1, [10, 20, 30]))))
        .unwrap();
    // Pixels drawn before the update keep their colour, and the screen says so.
    assert_eq!(s.unsupported(), vec![(Unsupported::PaletteAfterDraw, 1)]);
    assert_eq!(px(&s, 0, 0), [0, 0, 0, 255]);
    s.apply_bitmap_update(&update(&[(0, 0, 4, 1, 8, 0, vec![1, 1, 1, 1])]))
        .unwrap();
    // The palette entry is red, green, blue; the canvas is blue, green, red.
    assert_eq!(px(&s, 2, 0), [30, 20, 10, 255]);
}

#[test]
fn failing_updates_leave_the_canvas_untouched() {
    let mut s = Screen::new();
    // No desktop size yet.
    assert!(matches!(
        s.apply_bitmap_update(&update(&[(0, 0, 1, 1, 16, 0, vec![0, 0, 0, 0])])),
        Err(Error::Invalid(_))
    ));
    assert!(s.snapshot(Provenance::new("x", 0)).is_err());
    let mut s = screen(4, 4);
    let good = (0u16, 0u16, 1u16, 1u16, 16u16, 0u16, vec![0xFF, 0xFF, 0, 0]);
    // The second rectangle runs off the desktop: nothing of the first is drawn.
    let bad = (3, 3, 2, 1, 16, 0, vec![0; 4]);
    assert!(
        s.apply_bitmap_update(&update(&[good.clone(), bad]))
            .is_err()
    );
    assert_eq!(px(&s, 0, 0), [0, 0, 0, 255]);
    // A bad depth, a truncated update and garbage are errors, never panics.
    let weird = (0, 0, 1, 1, 7, 0, vec![0; 4]);
    assert!(s.apply_bitmap_update(&update(&[weird])).is_err());
    let full = update(&[good]);
    for cut in 0..full.len() {
        assert!(s.apply_bitmap_update(&full[..cut]).is_err());
    }
    assert!(s.apply_bitmap_update(&[0xFF; 40]).is_err());
    assert_eq!(px(&s, 0, 0), [0, 0, 0, 255]);
}

#[test]
fn desktop_size_bounds() {
    let mut s = Screen::new();
    assert!(s.set_desktop_size(0, 10).is_err());
    assert!(s.set_desktop_size(MAX_DIMENSION + 1, 1).is_err());
    // 16384 x 16384 passes the edge limit and fails the byte cap.
    assert!(matches!(
        s.set_desktop_size(MAX_DIMENSION, MAX_DIMENSION),
        Err(Error::Unsupported(_))
    ));
    assert!(s.size().is_none());
    s.set_desktop_size(MAX_DIMENSION, 1024).unwrap();
}

fn caps_event(w: u16, h: u16, depth: u16) -> Event {
    Event::ServerCapabilities {
        capabilities: vec![CapabilitySet::Bitmap(Bitmap {
            preferred_bits_per_pixel: depth,
            receive_1_bit_per_pixel: 1,
            receive_4_bits_per_pixel: 1,
            receive_8_bits_per_pixel: 1,
            desktop_width: w,
            desktop_height: h,
            desktop_resize_flag: 1,
            bitmap_compression_flag: 1,
            high_color_flags: 0,
            drawing_flags: 0,
            multiple_rectangle_support: 1,
        })],
        session_id: 0,
    }
}

#[test]
fn capabilities_create_the_canvas_and_reactivation_resizes_it() {
    let mut s = Screen::new();
    s.on_event(&caps_event(8, 4, 24)).unwrap();
    assert_eq!(s.size(), Some((8, 4)));
    assert_eq!(s.server_depth(), Some(24));
    s.on_event(&Event::Bitmap(update(&[(
        0,
        0,
        1,
        1,
        16,
        0,
        vec![0xFF, 0xFF, 0, 0],
    )])))
    .unwrap();
    s.take_dirty();
    // Deactivate All, then a Demand Active with the same size: the content stays.
    s.on_event(&Event::DeactivateAll).unwrap();
    assert!(s.awaiting_reactivation());
    s.on_event(&caps_event(8, 4, 24)).unwrap();
    assert!(!s.awaiting_reactivation());
    assert_ne!(px(&s, 0, 0), [0, 0, 0, 255]);
    assert_eq!(s.dirty(), None);
    // A new size replaces the canvas with a cleared one and marks it all dirty.
    s.on_event(&Event::DeactivateAll).unwrap();
    s.on_event(&caps_event(16, 8, 16)).unwrap();
    assert_eq!(s.size(), Some((16, 8)));
    assert_eq!(px(&s, 0, 0), [0, 0, 0, 255]);
    assert_eq!(s.server_depth(), Some(16));
    assert_eq!(
        s.take_dirty(),
        Some(Rect {
            left: 0,
            top: 0,
            right: 16,
            bottom: 8
        })
    );
    assert_eq!(s.dirty(), None);
    // Events with no display content are ignored without a count.
    s.on_event(&Event::SynchronizeUpdate).unwrap();
    s.on_event(&Event::Active).unwrap();
    assert_eq!(s.unsupported().len(), 0);
}

fn ex(codec_id: u8, w: u16, h: u16, data: Vec<u8>) -> ExBitmapData {
    ExBitmapData {
        bpp: 32,
        codec_id,
        width: w,
        height: h,
        header: None,
        data,
    }
}

fn set_bits(left: u16, top: u16, bitmap: ExBitmapData) -> SurfaceCommand {
    SurfaceCommand::SetBits(SurfaceBits {
        dest_left: left,
        dest_top: top,
        dest_right: left + bitmap.width,
        dest_bottom: top + bitmap.height,
        bitmap,
    })
}

#[test]
fn nscodec_surface_bits_land_at_the_destination() {
    let stream = hex(SPEC_STREAM);
    let rgba = hex(SPEC_BITMAP);
    let mut s = screen(30, 20);
    s.take_dirty();
    s.on_event(&Event::SurfaceCommands(vec![
        SurfaceCommand::FrameMarker {
            action: FrameAction::Begin,
            frame_id: 1,
        },
        set_bits(5, 7, ex(1, 15, 10, stream)),
        SurfaceCommand::FrameMarker {
            action: FrameAction::End,
            frame_id: 1,
        },
    ]))
    .unwrap();
    for y in 0..10 {
        for x in 0..15 {
            let o = (y * 15 + x) * 4;
            assert_eq!(
                px(&s, 5 + x, 7 + y),
                [rgba[o + 2], rgba[o + 1], rgba[o], 255]
            );
        }
    }
    assert_eq!(px(&s, 4, 7), [0, 0, 0, 255]);
    assert_eq!(
        s.dirty().map(|r| (r.left, r.top, r.right, r.bottom)),
        Some((5, 7, 20, 17))
    );
    assert_eq!(s.unsupported().len(), 0);
    // Clipped at the canvas edge: a bitmap hanging off the right side draws what fits.
    let mut s = screen(10, 10);
    s.apply_surface_commands(&[set_bits(5, 0, ex(1, 15, 10, hex(SPEC_STREAM)))])
        .unwrap();
    assert_ne!(px(&s, 9, 0), [0, 0, 0, 255]);
    // A corrupt stream is an error.
    assert!(
        s.apply_surface_commands(&[set_bits(0, 0, ex(1, 15, 10, vec![1, 2, 3]))])
            .is_err()
    );
}

#[test]
fn unencoded_32_bpp_surface_bits_are_painted_bottom_row_first() {
    let mut s = screen(8, 8);
    s.take_dirty();
    // Three octets of colour and one unused, two pixels a row, the bottom row first.
    let data = vec![
        1, 2, 3, 0, 4, 5, 6, 0, // bottom row
        7, 8, 9, 0, 10, 11, 12, 0, // top row
    ];
    s.apply_surface_commands(&[set_bits(3, 1, ex(0, 2, 2, data.clone()))])
        .unwrap();
    assert_eq!(px(&s, 3, 1), [7, 8, 9, 255]);
    assert_eq!(px(&s, 4, 1), [10, 11, 12, 255]);
    assert_eq!(px(&s, 3, 2), [1, 2, 3, 255]);
    assert_eq!(px(&s, 4, 2), [4, 5, 6, 255]);
    assert_eq!(px(&s, 2, 1), [0, 0, 0, 255]);
    assert_eq!(
        s.dirty().map(|r| (r.left, r.top, r.right, r.bottom)),
        Some((3, 1, 5, 3))
    );
    assert_eq!(s.unsupported(), []);

    // Clipped at the right and bottom edges: the top left pixel of the bitmap is what fits.
    let mut s = screen(4, 4);
    s.apply_surface_commands(&[set_bits(3, 3, ex(0, 2, 2, data))])
        .unwrap();
    assert_eq!(px(&s, 3, 3), [7, 8, 9, 255]);
}

#[test]
fn unencoded_surface_bits_must_hold_width_times_height_pixels() {
    let mut s = screen(8, 8);
    s.take_dirty();
    for len in [0, 15, 17] {
        let got = s.apply_surface_commands(&[set_bits(0, 0, ex(0, 2, 2, vec![9; len]))]);
        assert!(got.is_err(), "{len}");
    }
    assert_eq!(s.dirty(), None);
    // No pixels and no octets: nothing to draw, and not an error.
    s.apply_surface_commands(&[set_bits(0, 0, ex(0, 0, 2, Vec::new()))])
        .unwrap();
    assert_eq!(s.dirty(), None);
}

#[test]
fn surface_bits_with_other_codecs_are_counted_not_dropped() {
    let mut s = screen(8, 8);
    // The default ids are NSCodec 1 and RemoteFX 3; a caller that did not advertise RemoteFX says so.
    s.set_surface_codec_ids(Some(1), None);
    // Unencoded data at a depth other than 32 bpp, whose row stride is not stated.
    let mut raw16 = ex(0, 2, 2, vec![0; 8]);
    raw16.bpp = 16;
    s.apply_surface_commands(&[
        set_bits(0, 0, raw16),
        set_bits(0, 0, ex(9, 2, 2, vec![0; 16])),
        // RemoteFX was not configured, so id 3 is unknown here.
        set_bits(0, 0, ex(3, 2, 2, vec![0; 16])),
    ])
    .unwrap();
    assert_eq!(
        s.unsupported(),
        vec![
            (Unsupported::SurfaceBitsUnknownCodec, 2),
            (Unsupported::SurfaceBitsUnencoded, 1)
        ]
    );
    assert_eq!(s.unrendered_orders(), 0);
}

#[test]
fn remotefx_sequence_is_decoded_and_clipped_to_the_region() {
    let mut data = unhex(DATA_423);
    assert_eq!(data.len(), 0x406);
    let msgs = rdpkit::rfx::parse_messages(&data).unwrap();
    let rdpkit::rfx::Message::TileSet(ts) = &msgs[2] else {
        panic!("tileset")
    };
    let tiles = rdpkit::rfx::decode_tileset(ts).unwrap();
    let want = |x: usize, y: usize| {
        let v = tiles[0].pixels[y * 64 + x];
        [v as u8, (v >> 8) as u8, (v >> 16) as u8, 255]
    };
    drop(msgs);
    let mut s = screen(100, 100);
    s.set_surface_codec_ids(Some(1), Some(3));
    s.take_dirty();
    s.apply_surface_commands(&[set_bits(10, 20, ex(3, 64, 64, data.clone()))])
        .unwrap();
    for (x, y) in [(0, 0), (1, 0), (63, 63), (17, 40)] {
        assert_eq!(px(&s, 10 + x, 20 + y), want(x, y), "{x},{y}");
    }
    assert_ne!(want(0, 0), [0, 0, 0, 255]);
    assert_eq!(px(&s, 9, 20), [0, 0, 0, 255]);
    assert_eq!(
        s.dirty().map(|r| (r.left, r.top, r.right, r.bottom)),
        Some((10, 20, 74, 84))
    );
    // The region rectangle is x, y, width, height after its count; narrow the width to 32 and
    // only the left half of the tile is drawn.
    let at = data
        .windows(11)
        .position(|w| w == [0xcd, 1, 0, 0, 0, 0, 0, 0x40, 0, 0x40, 0])
        .unwrap();
    data[at + 7] = 0x20;
    let mut s = screen(100, 100);
    s.set_surface_codec_ids(Some(1), Some(3));
    s.apply_surface_commands(&[set_bits(10, 20, ex(3, 64, 64, data))])
        .unwrap();
    assert_eq!(px(&s, 10 + 31, 20 + 5), want(31, 5));
    assert_eq!(px(&s, 10 + 32, 20 + 5), [0, 0, 0, 255]);
    assert_eq!(px(&s, 10 + 63, 20 + 63), [0, 0, 0, 255]);
}

fn drawing_orders() -> Vec<rdpkit::orders::Order> {
    // MS-RDPEGDI 4.1.10, the Mem3Blt order, as a fast-path orders update (count, then the order).
    let mut body = vec![1, 0];
    body.extend(hex(
        "49 0e 3f 8e 01 00 3c 01 1f 01 40 00 0c 00 b8 ff ff 00 3b 1e ff 7f",
    ));
    OrderDecoder::new().decode_fast_path_update(&body).unwrap()
}

#[test]
fn orders_are_counted_as_unrendered_and_the_screenshot_says_so() {
    let mut s = screen(4, 2);
    let o = drawing_orders();
    assert_eq!(o.len(), 1);
    s.on_event(&Event::Orders(o.clone())).unwrap();
    s.on_event(&Event::Orders(o)).unwrap();
    assert_eq!(s.unrendered_orders(), 2);
    assert_eq!(s.unsupported(), vec![(Unsupported::PrimaryOrder, 2)]);
    let cap = s.snapshot(Provenance::new("sess-1", 1234)).unwrap();
    assert_eq!(cap.unrendered_orders, 2);
    assert!(!cap.is_complete());
}

#[test]
fn snapshot_is_untrusted_32bpp_bgra_with_provenance() {
    let mut s = screen(4, 2);
    s.apply_bitmap_update(&update(&[(1, 0, 1, 1, 24, 0, vec![1, 2, 3, 0])]))
        .unwrap();
    let cap = s.snapshot(Provenance::new("sess-1", 1234)).unwrap();
    assert!(cap.is_complete());
    let shot = &cap.screenshot;
    assert!(shot.is_untrusted());
    assert_eq!(shot.provenance().source_session(), "sess-1");
    assert_eq!(shot.provenance().captured_at(), 1234);
    let p = shot.payload();
    assert_eq!((p.width(), p.height(), p.bits_per_pixel()), (4, 2, 32));
    assert_eq!(p.data(), s.bgra().unwrap());
    assert_eq!(&p.data()[4..8], &[1, 2, 3, 255]);
    let rgba = Screen::screenshot_rgba8888(p).unwrap();
    assert_eq!(&rgba[4..8], &[3, 2, 1, 255]);
    let mut v = vec![1, 2, 3, 4, 9];
    bgra_to_rgba8888(&mut v);
    assert_eq!(v, [3, 2, 1, 4, 9]);
    assert!(format!("{shot}").contains("4x2 at 32 bpp"));
    // Later drawing does not change the snapshot already taken.
    s.apply_bitmap_update(&update(&[(0, 0, 1, 1, 24, 0, vec![9, 9, 9, 0])]))
        .unwrap();
    assert_eq!(&shot.payload().data()[0..4], &[0, 0, 0, 255]);
}

fn color_pointer(index: u16) -> ColorPointer {
    // 2 x 2, 24 bpp XOR (6 octets a row), 1 bpp AND (2 octets a row), bottom-up.
    // Bottom row: red pixel, white pixel. Top row: green pixel, white pixel.
    let mut xor = vec![0, 0, 255, 255, 255, 255];
    xor.extend([0, 255, 0, 255, 255, 255]);
    // AND: bottom row 0b01......: pixel 0 opaque, pixel 1 transparent-or-invert;
    // top row 0b00......: both opaque.
    let and = vec![0b0100_0000, 0, 0, 0];
    ColorPointer {
        cache_index: index,
        hot_spot: Point { x: 1, y: 0 },
        width: 2,
        height: 2,
        xor_mask: xor,
        and_mask: and,
    }
}

#[test]
fn pointer_shapes_are_stored_converted_and_selected() {
    let mut s = screen(4, 4);
    assert_eq!(s.pointer(), PointerState::Default);
    s.on_event(&Event::Pointer(PointerUpdate::Color(color_pointer(3))))
        .unwrap();
    assert_eq!(s.pointer(), PointerState::Shape(3));
    let shape = s.pointer_shape().unwrap();
    assert_eq!(
        (shape.width, shape.height, shape.hot_x, shape.hot_y),
        (2, 2, 1, 0)
    );
    // Top-down R, G, B, A: green, white / red, then pixel 1 of the bottom row has AND set with a
    // non-zero XOR (it inverts the screen), so it is transparent and the invert is counted.
    assert_eq!(
        shape.rgba,
        [
            0, 255, 0, 255, 255, 255, 255, 255, 255, 0, 0, 255, 0, 0, 0, 0
        ]
    );
    assert_eq!(s.unsupported(), vec![(Unsupported::PointerInvertPixels, 1)]);
    s.apply_pointer(&PointerUpdate::Hidden).unwrap();
    assert_eq!(s.pointer(), PointerState::Hidden);
    assert!(s.pointer_shape().is_none());
    s.apply_pointer(&PointerUpdate::Cached(3)).unwrap();
    assert_eq!(s.pointer(), PointerState::Shape(3));
    s.apply_pointer(&PointerUpdate::Default).unwrap();
    assert_eq!(s.pointer(), PointerState::Default);
    s.apply_pointer(&PointerUpdate::Position(Point { x: 7, y: 9 }))
        .unwrap();
    assert_eq!(s.pointer_position(), Some((7, 9)));
    assert!(s.cached_pointer(3).is_some());
    // A cache miss and an index past the store are counted; a 32 bpp pointer uses its alpha.
    s.apply_pointer(&PointerUpdate::Cached(4)).unwrap();
    let mut p = color_pointer(500);
    s.apply_pointer(&PointerUpdate::Color(p.clone())).unwrap();
    assert_eq!(
        s.unsupported(),
        vec![
            (Unsupported::PointerNotStored, 2),
            (Unsupported::PointerInvertPixels, 1)
        ]
    );
    p.cache_index = 1;
    p.xor_mask = vec![1, 2, 3, 0x80, 4, 5, 6, 0, 7, 8, 9, 0xFF, 1, 1, 1, 0];
    p.and_mask = vec![0xFF, 0, 0xFF, 0];
    s.apply_pointer(&PointerUpdate::New(NewPointer {
        xor_bpp: 32,
        pointer: p.clone(),
    }))
    .unwrap();
    let shape = s.cached_pointer(1).unwrap();
    // Top row first: (7,8,9,255) then (1,1,1,0); bottom row (3,2,1,128) then (6,5,4,0).
    assert_eq!(
        shape.rgba,
        [9, 8, 7, 255, 1, 1, 1, 0, 3, 2, 1, 128, 6, 5, 4, 0]
    );
    // A mask of the wrong length is an error.
    p.and_mask.pop();
    assert!(s.apply_pointer(&PointerUpdate::Color(p)).is_err());
}

fn egfx_msg(pdus: &[egfx::Pdu]) -> Vec<u8> {
    let data: Vec<u8> = pdus.iter().flat_map(|p| p.encode().unwrap()).collect();
    SegmentedData::Single(Segment {
        compressed: false,
        data,
    })
    .encode()
    .unwrap()
}

fn fill(surface_id: u16, b: u8, g: u8, r: u8, rects: Vec<Rect16>) -> egfx::Pdu {
    egfx::Pdu::SolidFill {
        surface_id,
        fill_pixel: Color32 { b, g, r, xa: 0xFF },
        rects,
    }
}

fn r16(left: u16, top: u16, right: u16, bottom: u16) -> Rect16 {
    Rect16 {
        left,
        top,
        right,
        bottom,
    }
}

#[test]
fn egfx_surfaces_fill_copy_cache_and_map_to_the_output() {
    let mut s = screen(4, 4);
    let create = |id| egfx::Pdu::CreateSurface {
        surface_id: id,
        width: 8,
        height: 8,
        pixel_format: PixelFormat::Xrgb8888,
    };
    s.apply_egfx(&egfx::Pdu::ResetGraphics {
        width: 16,
        height: 16,
        monitors: vec![],
    })
    .unwrap();
    assert_eq!(s.size(), Some((16, 16)));
    s.apply_egfx(&create(1)).unwrap();
    s.apply_egfx(&egfx::Pdu::MapSurfaceToOutput {
        surface_id: 1,
        output_origin_x: 4,
        output_origin_y: 2,
    })
    .unwrap();
    s.take_dirty();
    // The rectangle is exclusive: 2 x 2 pixels at (1, 1).
    s.apply_egfx(&fill(1, 10, 20, 30, vec![r16(1, 1, 3, 3)]))
        .unwrap();
    assert_eq!(px(&s, 5, 3), [10, 20, 30, 255]);
    assert_eq!(px(&s, 6, 4), [10, 20, 30, 255]);
    assert_eq!(px(&s, 7, 3), [0, 0, 0, 255]);
    assert_eq!(px(&s, 4, 2), [0, 0, 0, 255]);
    assert_eq!(
        s.dirty(),
        Some(Rect {
            left: 5,
            top: 3,
            right: 7,
            bottom: 5
        })
    );
    // Surface to surface within one surface, to two points, one of them partly outside.
    s.apply_egfx(&egfx::Pdu::SurfaceToSurface {
        surface_id_src: 1,
        surface_id_dest: 1,
        rect_src: r16(1, 1, 3, 3),
        dest_pts: vec![Point16 { x: 5, y: 5 }, Point16 { x: 7, y: 7 }],
    })
    .unwrap();
    assert_eq!(px(&s, 4 + 5, 2 + 5), [10, 20, 30, 255]);
    assert_eq!(px(&s, 4 + 7, 2 + 7), [10, 20, 30, 255]);
    // Cache the 2 x 2 block and place it again at (0, 0) of surface 1.
    s.apply_egfx(&egfx::Pdu::SurfaceToCache {
        surface_id: 1,
        cache_key: 99,
        cache_slot: 7,
        rect_src: r16(1, 1, 3, 3),
    })
    .unwrap();
    s.apply_egfx(&egfx::Pdu::CacheToSurface {
        cache_slot: 7,
        surface_id: 1,
        dest_pts: vec![Point16 { x: 0, y: 0 }],
    })
    .unwrap();
    assert_eq!(px(&s, 4, 2), [10, 20, 30, 255]);
    assert_eq!(s.unsupported().len(), 0);
    s.apply_egfx(&egfx::Pdu::EvictCacheEntry { cache_slot: 7 })
        .unwrap();
    s.apply_egfx(&egfx::Pdu::CacheToSurface {
        cache_slot: 7,
        surface_id: 1,
        dest_pts: vec![],
    })
    .unwrap();
    // Unknown surfaces and cache slots are counted.
    s.apply_egfx(&fill(9, 0, 0, 0, vec![r16(0, 0, 1, 1)]))
        .unwrap();
    assert_eq!(s.unsupported(), vec![(Unsupported::EgfxUnknownTarget, 2)]);
    // A deleted surface stops being drawn to the output.
    s.apply_egfx(&egfx::Pdu::DeleteSurface { surface_id: 1 })
        .unwrap();
    s.apply_egfx(&fill(1, 1, 1, 1, vec![r16(0, 0, 1, 1)]))
        .unwrap();
    assert_eq!(px(&s, 4, 2), [10, 20, 30, 255]);
}

#[test]
fn egfx_wire_to_surface_uncompressed_and_unsupported_codecs() {
    let mut s = screen(8, 8);
    s.apply_egfx(&egfx::Pdu::CreateSurface {
        surface_id: 2,
        width: 8,
        height: 8,
        pixel_format: PixelFormat::Argb8888,
    })
    .unwrap();
    s.apply_egfx(&egfx::Pdu::MapSurfaceToOutput {
        surface_id: 2,
        output_origin_x: 0,
        output_origin_y: 0,
    })
    .unwrap();
    let wire = |codec, data: Vec<u8>| {
        egfx::Pdu::WireToSurface1(WireToSurface1 {
            surface_id: 2,
            codec,
            pixel_format: PixelFormat::Argb8888,
            dest_rect: r16(2, 1, 4, 2),
            bitmap_data: data,
        })
    };
    // Two pixels B, G, R, A; the alpha is not composited.
    let msg = egfx_msg(&[wire(CodecId::Uncompressed, vec![1, 2, 3, 0, 4, 5, 6, 0x10])]);
    s.apply_egfx_message(&msg).unwrap();
    assert_eq!(px(&s, 2, 1), [1, 2, 3, 255]);
    assert_eq!(px(&s, 3, 1), [4, 5, 6, 255]);
    // A wrong length is an error and changes nothing.
    assert!(
        s.apply_egfx(&wire(CodecId::Uncompressed, vec![0; 4]))
            .is_err()
    );
    assert_eq!(px(&s, 2, 1), [1, 2, 3, 255]);
    for c in [
        CodecId::Avc420,
        CodecId::Avc444,
        CodecId::Planar,
        CodecId::Alpha,
    ] {
        s.apply_egfx(&wire(c, vec![0; 8])).unwrap();
    }
    // An empty progressive stream has no tile to draw: nothing is counted.
    s.apply_egfx(&egfx::Pdu::WireToSurface2 {
        surface_id: 2,
        codec_context_id: 1,
        pixel_format: PixelFormat::Argb8888,
        bitmap_data: vec![],
    })
    .unwrap();
    assert_eq!(
        s.unsupported(),
        vec![
            (Unsupported::EgfxAvc, 2),
            (Unsupported::EgfxPlanarOrAlpha, 2)
        ]
    );
}

#[test]
fn egfx_messages_arrive_through_the_dynamic_channel_events() {
    let mut s = screen(4, 4);
    let create = egfx_msg(&[egfx::Pdu::CreateSurface {
        surface_id: 1,
        width: 4,
        height: 4,
        pixel_format: PixelFormat::Xrgb8888,
    }]);
    // Before the channel is known, a message on channel 5 is somebody else's.
    s.on_event(&Event::DvcMessage {
        channel_id: 5,
        data: create.clone(),
    })
    .unwrap();
    s.on_event(&Event::Dvc(DvcPdu::CreateRequest {
        channel_id: 5,
        priority: 0,
        name: egfx::CHANNEL_NAME.to_vec(),
    }))
    .unwrap();
    s.on_event(&Event::DvcMessage {
        channel_id: 5,
        data: create,
    })
    .unwrap();
    s.on_event(&Event::DvcMessage {
        channel_id: 5,
        data: egfx_msg(&[
            egfx::Pdu::MapSurfaceToOutput {
                surface_id: 1,
                output_origin_x: 0,
                output_origin_y: 0,
            },
            fill(1, 7, 8, 9, vec![r16(0, 0, 4, 4)]),
        ]),
    })
    .unwrap();
    assert_eq!(px(&s, 3, 3), [7, 8, 9, 255]);
    // A hostile message is an error, not a panic.
    assert!(
        s.on_event(&Event::DvcMessage {
            channel_id: 5,
            data: vec![0xE0, 0x04, 1, 2]
        })
        .is_err()
    );
    // Closing the channel hands later messages back to nobody.
    s.on_event(&Event::Dvc(DvcPdu::Close { channel_id: 5 }))
        .unwrap();
    s.on_event(&Event::DvcMessage {
        channel_id: 5,
        data: egfx_msg(&[fill(1, 1, 1, 1, vec![r16(0, 0, 4, 4)])]),
    })
    .unwrap();
    assert_eq!(px(&s, 3, 3), [7, 8, 9, 255]);
}

#[test]
fn egfx_allocation_is_bounded() {
    let mut s = screen(4, 4);
    let big = |id, w, h| egfx::Pdu::CreateSurface {
        surface_id: id,
        width: w,
        height: h,
        pixel_format: PixelFormat::Xrgb8888,
    };
    assert!(s.apply_egfx(&big(1, 0, 5)).is_err());
    assert!(s.apply_egfx(&big(1, MAX_DIMENSION + 1, 5)).is_err());
    s.apply_egfx(&big(1, 8192, 4096)).unwrap();
    s.apply_egfx(&big(2, 8192, 4096)).unwrap();
    // The surfaces together are capped at 256 MiB, which these two take.
    assert!(s.apply_egfx(&big(3, 64, 64)).is_err());
    // Replacing a surface does not double count it.
    s.apply_egfx(&big(1, 8192, 4096)).unwrap();
    assert!(
        s.apply_egfx(&egfx::Pdu::ResetGraphics {
            width: 32766,
            height: 32766,
            monitors: vec![]
        })
        .is_err()
    );
}

// ---- fifth review (I1 to I3, I7) ------------------------------------------------------------

/// An 8 bpp interleaved RLE stream with no compression header that decodes to `pixels` zero
/// pixels: one `MEGA_MEGA_BG_RUN` order (three octets) per 65535 pixels.
fn bg_runs(pixels: usize) -> Vec<u8> {
    let mut v = Vec::new();
    let mut left = pixels;
    while left > 0 {
        let n = left.min(65535);
        v.push(0xF0);
        v.extend((n as u16).to_le_bytes());
        left -= n;
    }
    v
}

fn amplifier(edge: u16, copies: usize) -> Vec<u8> {
    let flags = BITMAP_COMPRESSION | NO_BITMAP_COMPRESSION_HDR;
    let rect = (
        0,
        0,
        edge,
        edge,
        8,
        flags,
        bg_runs(usize::from(edge) * usize::from(edge)),
    );
    update(&vec![rect; copies])
}

#[test]
fn bitmap_update_decoded_size_is_capped_before_decoding() {
    // The review's amplification: four full-canvas rectangles of a 4096 x 4096 desktop, each a
    // few hundred octets of runs that decode to 16 Mi pixels, peaked at 288 MiB. The budget is
    // refused before the first rectangle is decoded, so this is also fast.
    let mut s = screen(4096, 4096);
    let big = amplifier(4096, 4);
    assert!(big.len() < 4000, "{} octets", big.len());
    assert!(matches!(
        s.apply_bitmap_update(&big),
        Err(Error::TooLong(_))
    ));
    assert_eq!(px(&s, 0, 0), [0, 0, 0, 255]);
    assert!(s.last_bitmap_depth().is_none());
    // A thousand copies of a small rectangle is the same refusal.
    let mut s = screen(256, 256);
    assert!(matches!(
        s.apply_bitmap_update(&amplifier(256, 1000)),
        Err(Error::TooLong(_))
    ));
    // Two canvases' worth is accepted (the cap is a multiple of the canvas, not tighter than a
    // full-screen update sent twice), a third is not.
    s.apply_bitmap_update(&amplifier(256, 2)).unwrap();
    assert!(matches!(
        s.apply_bitmap_update(&amplifier(256, 3)),
        Err(Error::TooLong(_))
    ));
    // One full-canvas rectangle at 4096 x 4096 stays valid.
    let mut s = screen(4096, 4096);
    s.apply_bitmap_update(&amplifier(4096, 1)).unwrap();
}

fn create(id: u16, w: u16, h: u16) -> egfx::Pdu {
    egfx::Pdu::CreateSurface {
        surface_id: id,
        width: w,
        height: h,
        pixel_format: PixelFormat::Xrgb8888,
    }
}

fn map_to_origin(id: u16) -> egfx::Pdu {
    egfx::Pdu::MapSurfaceToOutput {
        surface_id: id,
        output_origin_x: 0,
        output_origin_y: 0,
    }
}

#[test]
fn egfx_solid_fill_work_is_budgeted() {
    // The review's case: 20 rectangles of the whole surface, 160 octets, 269 ms in release at
    // 8192 x 8192. Here 4096 x 4096; the budget is four surfaces per call.
    let mut s = screen(64, 64);
    s.apply_egfx(&create(1, 4096, 4096)).unwrap();
    let full = r16(0, 0, 4096, 4096);
    let twenty = fill(1, 9, 9, 9, vec![full; 20]);
    assert!(matches!(s.apply_egfx(&twenty), Err(Error::TooLong(_))));
    // Refused as a whole: nothing was filled (map the surface to look at it).
    s.apply_egfx(&map_to_origin(1)).unwrap();
    assert_eq!(px(&s, 0, 0), [0, 0, 0, 255]);
    // Three whole-surface rectangles are within the budget (the map above charged the copy to the
    // output, and so does each fill), a fifth is not; the budget is per call, so the next call
    // may fill again.
    assert_eq!(EGFX_WORK_FACTOR, 4);
    s.apply_egfx(&fill(1, 9, 9, 9, vec![full; 1])).unwrap();
    assert!(matches!(
        s.apply_egfx(&fill(1, 1, 1, 1, vec![full; 5])),
        Err(Error::TooLong(_))
    ));
    assert_eq!(px(&s, 0, 0), [9, 9, 9, 255]);
    s.apply_egfx(&fill(1, 2, 2, 2, vec![full])).unwrap();
    assert_eq!(px(&s, 0, 0), [2, 2, 2, 255]);
}

#[test]
fn egfx_rectangle_count_is_capped_even_when_each_is_cheap() {
    let mut s = screen(64, 64);
    s.apply_egfx(&create(1, 64, 64)).unwrap();
    let tiny = r16(0, 0, 1, 1);
    s.apply_egfx(&fill(1, 1, 2, 3, vec![tiny; MAX_EGFX_RECTS]))
        .unwrap();
    assert!(matches!(
        s.apply_egfx(&fill(1, 1, 2, 3, vec![tiny; MAX_EGFX_RECTS + 1])),
        Err(Error::TooLong(_))
    ));
    let s2s = |n| egfx::Pdu::SurfaceToSurface {
        surface_id_src: 1,
        surface_id_dest: 1,
        rect_src: tiny,
        dest_pts: vec![Point16 { x: 0, y: 0 }; n],
    };
    s.apply_egfx(&s2s(MAX_EGFX_RECTS)).unwrap();
    assert!(matches!(
        s.apply_egfx(&s2s(MAX_EGFX_RECTS + 1)),
        Err(Error::TooLong(_))
    ));
}

#[test]
fn egfx_copies_are_budgeted_and_refused_whole() {
    let mut s = screen(64, 64);
    s.apply_egfx(&create(1, 2048, 2048)).unwrap();
    s.apply_egfx(&create(2, 2048, 2048)).unwrap();
    s.apply_egfx(&map_to_origin(2)).unwrap();
    let whole = r16(0, 0, 2048, 2048);
    s.apply_egfx(&fill(1, 7, 7, 7, vec![whole])).unwrap();
    // Surface to surface: one extraction plus one blit per point: five points cost six surfaces
    // against a budget of four (plus one for the copy to the output, which is charged after).
    let s2s = |n| egfx::Pdu::SurfaceToSurface {
        surface_id_src: 1,
        surface_id_dest: 2,
        rect_src: whole,
        dest_pts: vec![Point16 { x: 0, y: 0 }; n],
    };
    assert!(matches!(s.apply_egfx(&s2s(5)), Err(Error::TooLong(_))));
    assert_eq!(px(&s, 0, 0), [0, 0, 0, 255]);
    s.apply_egfx(&s2s(2)).unwrap();
    assert_eq!(px(&s, 0, 0), [7, 7, 7, 255]);
    // Cache to surface, ten points of the whole surface.
    s.apply_egfx(&egfx::Pdu::SurfaceToCache {
        surface_id: 1,
        cache_key: 1,
        cache_slot: 0,
        rect_src: whole,
    })
    .unwrap();
    s.apply_egfx(&fill(2, 0, 0, 0, vec![whole])).unwrap();
    assert_eq!(px(&s, 0, 0), [0, 0, 0, 255]);
    let c2s = |n| egfx::Pdu::CacheToSurface {
        cache_slot: 0,
        surface_id: 2,
        dest_pts: vec![Point16 { x: 0, y: 0 }; n],
    };
    assert!(matches!(s.apply_egfx(&c2s(10)), Err(Error::TooLong(_))));
    assert_eq!(px(&s, 0, 0), [0, 0, 0, 255]);
    s.apply_egfx(&c2s(1)).unwrap();
    assert_eq!(px(&s, 0, 0), [7, 7, 7, 255]);
}

#[test]
fn egfx_message_budget_spans_its_commands_and_surface_creation_is_budgeted() {
    let mut s = screen(64, 64);
    s.apply_egfx(&create(1, 1024, 1024)).unwrap();
    let full = r16(0, 0, 1024, 1024);
    // One message of eight whole-surface fills: four fit, a later one is refused, the earlier
    // ones stay applied (as for any command list).
    let mut msg = vec![fill(1, 5, 5, 5, vec![full]); 4];
    msg.push(fill(1, 6, 6, 6, vec![full; 3]));
    msg.push(fill(1, 8, 8, 8, vec![full; 3]));
    assert!(matches!(
        s.apply_egfx_message(&egfx_msg(&msg)),
        Err(Error::TooLong(_))
    ));
    s.apply_egfx(&map_to_origin(1)).unwrap();
    assert_eq!(px(&s, 0, 0), [5, 5, 5, 255]);
    // A message that makes surfaces: 8192 x 4096 is a quarter of the allowance of 512 MiB of
    // pixels, so the fifth creation in one message is refused.
    let mut pdus = Vec::new();
    for _ in 0..5 {
        pdus.push(create(2, 8192, 4096));
        pdus.push(egfx::Pdu::DeleteSurface { surface_id: 2 });
    }
    assert!(matches!(
        s.apply_egfx_message(&egfx_msg(&pdus)),
        Err(Error::TooLong(_))
    ));
    // A creation followed by a fill of it in one message is fine.
    s.apply_egfx_message(&egfx_msg(&[
        create(3, 512, 512),
        fill(3, 1, 1, 1, vec![r16(0, 0, 512, 512)]),
    ]))
    .unwrap();
}

#[test]
fn desktop_sizes_up_to_the_egfx_maximum_are_accepted_within_the_byte_cap() {
    assert_eq!(MAX_DIMENSION, 32766);
    // MS-RDPEGFX 2.2.2.14: width and height up to 32766 each, here through a Demand Active.
    let mut s = Screen::new();
    s.on_event(&caps_event(32766, 64, 32)).unwrap();
    assert_eq!(s.size(), Some((32766, 64)));
    // The byte cap still binds, and the products do not wrap.
    assert!(matches!(
        s.on_event(&caps_event(32766, 32766, 32)),
        Err(Error::Unsupported(_))
    ));
    assert!(matches!(
        s.apply_egfx(&create(1, 32766, 32766)),
        Err(Error::Unsupported(_))
    ));
    assert!(s.apply_egfx(&create(1, 32767, 1)).is_err());
}

#[test]
fn pointer_dimensions_are_limited_before_conversion() {
    let mut s = screen(4, 4);
    // The review's case: 65535 x 256 at 1 bpp needs 2 MiB of mask and would store 63 MiB.
    let large = |w: u16, h: u16, bpp: u16| {
        let xs = (usize::from(w) * usize::from(bpp)).div_ceil(16) * 2;
        let ans = usize::from(w).div_ceil(16) * 2;
        PointerUpdate::Large(LargePointer {
            xor_bpp: bpp,
            cache_index: 0,
            hot_spot: Point { x: 0, y: 0 },
            width: w,
            height: h,
            xor_mask: vec![0; xs * usize::from(h)],
            and_mask: vec![0; ans * usize::from(h)],
        })
    };
    assert!(matches!(
        s.apply_pointer(&large(65535, 256, 1)),
        Err(Error::Invalid(_))
    ));
    assert!(s.cached_pointer(0).is_none());
    assert!(s.apply_pointer(&large(385, 1, 1)).is_err());
    assert!(s.apply_pointer(&large(1, 385, 1)).is_err());
    s.apply_pointer(&large(384, 384, 1)).unwrap();
    assert_eq!(s.cached_pointer(0).unwrap().rgba.len(), 384 * 384 * 4);
    // Color and New pointers stop at 96.
    let colour = |w: u16, h: u16| {
        let xs = (usize::from(w) * 3).div_ceil(2) * 2;
        let ans = usize::from(w).div_ceil(16) * 2;
        ColorPointer {
            cache_index: 1,
            hot_spot: Point { x: 0, y: 0 },
            width: w,
            height: h,
            xor_mask: vec![0; xs * usize::from(h)],
            and_mask: vec![0; ans * usize::from(h)],
        }
    };
    s.apply_pointer(&PointerUpdate::Color(colour(96, 96)))
        .unwrap();
    assert!(
        s.apply_pointer(&PointerUpdate::Color(colour(97, 1)))
            .is_err()
    );
    assert!(
        s.apply_pointer(&PointerUpdate::New(NewPointer {
            xor_bpp: 24,
            pointer: colour(1, 97)
        }))
        .is_err()
    );
}

#[test]
fn default_codec_ids_agree_with_the_capability_profile() {
    assert_eq!(DEFAULT_NSCODEC_ID, rdpkit::caps::CODEC_ID_NSCODEC);
    assert_eq!(DEFAULT_RFX_CODEC_ID, rdpkit::caps::CODEC_ID_REMOTEFX);
    // `CapabilityProfile::with_bitmap_codecs` advertises RemoteFX as CODEC_ID_REMOTEFX (3); a
    // default screen therefore treats id 3 as RemoteFX (a payload that is not a RemoteFX
    // message is an error, not an "unknown codec" count) and id 1 as NSCodec.
    let mut s = screen(8, 8);
    assert!(
        s.apply_surface_commands(&[set_bits(0, 0, ex(3, 2, 2, vec![0; 16]))])
            .is_err()
    );
    assert_eq!(s.unsupported().len(), 0);
    // A caller can still say it did not advertise RemoteFX.
    s.set_surface_codec_ids(Some(1), None);
    s.apply_surface_commands(&[set_bits(0, 0, ex(3, 2, 2, vec![0; 16]))])
        .unwrap();
    assert_eq!(
        s.unsupported(),
        vec![(Unsupported::SurfaceBitsUnknownCodec, 1)]
    );
}

// ---- An EgfxClient's output as the screen's picture ----
//
// The driver decodes; `Screen::apply_egfx_client` copies its output buffer and damage onto the canvas.
// Everything here is DERIVED (no recorded session); the progressive stream is built from the field
// tables of MS-RDPEGFX 2.2.4.2.1 and its zero-coefficient tile is the neutral grey of
// `tests/progressive.rs`, so the checks are about where pixels land, not what a peer's pixels are.

mod client_route {
    use super::{egfx_msg, fill, r16, screen};
    use rdpkit::dvc_manager::DvcHandler;
    use rdpkit::egfx::{
        self, CAPS_FLAG_AVC_DISABLED, CapSet, CodecId, Pdu, PixelFormat, WireToSurface1,
    };
    use rdpkit::egfx_client::{EgfxClient, EgfxConfig};
    use rdpkit::provenance::Provenance;
    use rdpkit::screen::{Rect, Screen, Unsupported};

    /// A driver with the channel open and the confirmation accepted, and the handler to feed it.
    fn session() -> (EgfxClient, Box<dyn DvcHandler>) {
        let client = EgfxClient::new(EgfxConfig::new(vec![CapSet::V10(0)]).unwrap());
        let mut handler = client.handler();
        assert!(handler.open(5, 0));
        let _ = client.take_outgoing();
        let _ = handler.message(
            5,
            &egfx_msg(&[Pdu::CapsConfirm {
                caps_set: CapSet::V10(CAPS_FLAG_AVC_DISABLED),
            }]),
        );
        assert!(!client.is_failed());
        (client, handler)
    }

    fn feed(handler: &mut Box<dyn DvcHandler>, pdus: &[Pdu]) {
        let _ = handler.message(5, &egfx_msg(pdus));
    }

    fn create(id: u16, w: u16, h: u16) -> Pdu {
        Pdu::CreateSurface {
            surface_id: id,
            width: w,
            height: h,
            pixel_format: PixelFormat::Xrgb8888,
        }
    }

    fn map(id: u16, x: u32, y: u32) -> Pdu {
        Pdu::MapSurfaceToOutput {
            surface_id: id,
            output_origin_x: x,
            output_origin_y: y,
        }
    }

    fn reset(w: u32, h: u32) -> Pdu {
        Pdu::ResetGraphics {
            width: w,
            height: h,
            monitors: vec![],
        }
    }

    fn frame(id: u32, mut pdus: Vec<Pdu>) -> Vec<Pdu> {
        pdus.insert(
            0,
            Pdu::StartFrame {
                timestamp: 0,
                frame_id: id,
            },
        );
        pdus.push(Pdu::EndFrame { frame_id: id });
        pdus
    }

    fn px(s: &Screen, x: usize, y: usize) -> [u8; 4] {
        super::px(s, x, y)
    }

    #[test]
    fn the_client_route_paints_the_same_canvas_and_dirty_rectangle_as_the_screens_own_route() {
        // The same server messages through the screen's own EGFX store and through a driver.
        let setup = [
            reset(16, 16),
            create(1, 8, 8),
            map(1, 4, 2),
            create(2, 4, 4),
            map(2, 0, 12),
        ];
        let draw = [
            fill(1, 10, 20, 30, vec![r16(1, 1, 3, 3)]),
            Pdu::SurfaceToSurface {
                surface_id_src: 1,
                surface_id_dest: 2,
                rect_src: r16(1, 1, 3, 3),
                dest_pts: vec![egfx::Point16 { x: 1, y: 1 }],
            },
            fill(2, 200, 100, 50, vec![r16(0, 0, 1, 4)]),
        ];

        let mut own = Screen::new();
        own.apply_egfx_message(&egfx_msg(&setup)).unwrap();
        own.take_dirty();
        own.apply_egfx_message(&egfx_msg(&draw)).unwrap();

        let (client, mut handler) = session();
        let mut via = Screen::new();
        feed(&mut handler, &frame(1, setup.to_vec()));
        via.apply_egfx_client(&client).unwrap();
        assert_eq!(via.size(), Some((16, 16)));
        via.take_dirty();
        feed(&mut handler, &frame(2, draw.to_vec()));
        via.apply_egfx_client(&client).unwrap();

        assert_eq!(via.bgra(), own.bgra());
        assert_eq!(via.dirty(), own.dirty());
        assert_eq!(
            via.dirty(),
            Some(Rect {
                left: 0,
                top: 3,
                right: 7,
                bottom: 16
            })
        );
        assert_eq!(px(&via, 5, 3), [10, 20, 30, 255]);
        assert_eq!(via.unsupported(), vec![]);
    }

    #[test]
    fn the_client_route_shares_the_canvas_with_the_bitmap_update_path() {
        let mut s = screen(16, 16);
        let (client, mut handler) = session();
        // The reset's damage is the whole output, so it is copied before anything is drawn by the other route.
        feed(
            &mut handler,
            &frame(1, vec![reset(16, 16), create(1, 4, 4), map(1, 8, 8)]),
        );
        s.take_dirty();
        s.apply_egfx_client(&client).unwrap();
        s.take_dirty();
        s.apply_bitmap_update(&super::update(&[(
            0,
            0,
            2,
            1,
            32,
            0,
            vec![1, 2, 3, 0, 4, 5, 6, 0],
        )]))
        .unwrap();
        feed(
            &mut handler,
            &frame(2, vec![fill(1, 9, 8, 7, vec![r16(0, 0, 2, 2)])]),
        );
        s.apply_egfx_client(&client).unwrap();
        assert_eq!(px(&s, 0, 0), [1, 2, 3, 255], "Bitmap Update pixel kept");
        assert_eq!(px(&s, 1, 0), [4, 5, 6, 255]);
        assert_eq!(px(&s, 9, 9), [9, 8, 7, 255], "EGFX pixel");
        assert_eq!(
            s.dirty(),
            Some(Rect {
                left: 0,
                top: 0,
                right: 10,
                bottom: 10
            }),
            "one dirty rectangle spans both routes"
        );
        // A second call with nothing new changes nothing.
        s.take_dirty();
        s.apply_egfx_client(&client).unwrap();
        assert_eq!(s.dirty(), None);
    }

    #[test]
    fn a_graphics_reset_to_a_new_size_replaces_the_canvas() {
        let (client, mut handler) = session();
        let mut s = Screen::new();
        // With no output yet there is nothing to copy.
        s.apply_egfx_client(&client).unwrap();
        assert_eq!(s.size(), None);
        feed(&mut handler, &frame(1, vec![reset(8, 8)]));
        s.apply_egfx_client(&client).unwrap();
        assert_eq!(s.size(), Some((8, 8)));
        feed(&mut handler, &frame(2, vec![reset(12, 6)]));
        s.take_dirty();
        s.apply_egfx_client(&client).unwrap();
        assert_eq!(s.size(), Some((12, 6)));
        assert_eq!(
            s.dirty(),
            Some(Rect {
                left: 0,
                top: 0,
                right: 12,
                bottom: 6
            })
        );
    }

    // The progressive stream: one frame, one region with a rectangle, one zero-coefficient first-pass
    // tile at full quality (no quantisation data is needed beyond one table).
    fn block(ty: u16, body: &[u8]) -> Vec<u8> {
        let mut v = ty.to_le_bytes().to_vec();
        v.extend_from_slice(&u32::try_from(body.len() + 6).unwrap().to_le_bytes());
        v.extend_from_slice(body);
        v
    }

    fn progressive_stream(rect: [u16; 4]) -> Vec<u8> {
        let d = [0u8; 64];
        let len = u16::try_from(d.len()).unwrap().to_le_bytes();
        let mut tile = vec![0, 0, 0, 0, 0, 0, 0, 0, 255];
        for _ in 0..3 {
            tile.extend_from_slice(&len);
        }
        tile.extend_from_slice(&[0, 0]);
        for _ in 0..3 {
            tile.extend_from_slice(&d);
        }
        let tile = block(0xCCC6, &tile);
        let mut region = vec![0x40, 1, 0, 1, 0, 0, 1, 0];
        region.extend_from_slice(&u32::try_from(tile.len()).unwrap().to_le_bytes());
        for v in rect {
            region.extend_from_slice(&v.to_le_bytes());
        }
        region.extend_from_slice(&[0x66; 5]);
        region.extend_from_slice(&tile);
        let mut begin = 0u32.to_le_bytes().to_vec();
        begin.extend_from_slice(&1u16.to_le_bytes());
        let mut s = block(0xCCC1, &begin);
        s.extend(block(0xCCC4, &region));
        s.extend(block(0xCCC2, &[]));
        s
    }

    #[test]
    fn progressive_content_reaches_the_canvas_clipped_and_is_not_counted_as_unrendered() {
        let (client, mut handler) = session();
        let mut s = Screen::new();
        let blue = Pdu::SolidFill {
            surface_id: 1,
            fill_pixel: egfx::Color32 {
                b: 255,
                g: 0,
                r: 0,
                xa: 255,
            },
            rects: vec![r16(0, 0, 64, 64)],
        };
        let wire = Pdu::WireToSurface2 {
            surface_id: 1,
            codec_context_id: 1,
            pixel_format: PixelFormat::Xrgb8888,
            bitmap_data: progressive_stream([8, 8, 16, 16]),
        };
        feed(
            &mut handler,
            &frame(
                1,
                vec![reset(64, 64), create(1, 64, 64), map(1, 0, 0), blue],
            ),
        );
        s.apply_egfx_client(&client).unwrap();
        s.take_dirty();
        feed(&mut handler, &frame(2, vec![wire.clone()]));
        s.apply_egfx_client(&client).unwrap();
        assert_eq!(px(&s, 8, 8), [0x80, 0x80, 0x80, 255]);
        assert_eq!(px(&s, 23, 23), [0x80, 0x80, 0x80, 255]);
        assert_eq!(px(&s, 7, 8), [255, 0, 0, 255], "outside the region");
        assert_eq!(px(&s, 24, 8), [255, 0, 0, 255], "outside the region");
        assert_eq!(
            s.dirty(),
            Some(Rect {
                left: 8,
                top: 8,
                right: 24,
                bottom: 24
            })
        );
        s.count_egfx_events(&client.take_events());
        assert_eq!(s.unsupported(), vec![]);
        assert!(s.snapshot(Provenance::new("p", 1)).unwrap().is_complete());

        // The screen's own route decodes Wire To Surface 2 too, to the same pixels (`own_progressive`).
        let mut own = Screen::new();
        own.apply_egfx_message(&egfx_msg(&[reset(64, 64), create(1, 64, 64), map(1, 0, 0)]))
            .unwrap();
        own.apply_egfx_message(&egfx_msg(&[fill(1, 255, 0, 0, vec![r16(0, 0, 64, 64)])]))
            .unwrap();
        own.apply_egfx_message(&egfx_msg(&[wire])).unwrap();
        assert_eq!(own.bgra(), s.bgra());
        assert_eq!(own.unsupported(), vec![]);
    }

    #[test]
    fn what_the_driver_could_not_draw_is_counted_and_the_capture_says_so() {
        let (client, mut handler) = session();
        let mut s = Screen::new();
        let wire1 = |codec| {
            Pdu::WireToSurface1(WireToSurface1 {
                surface_id: 1,
                codec,
                pixel_format: PixelFormat::Xrgb8888,
                dest_rect: r16(0, 0, 4, 4),
                bitmap_data: vec![1, 2, 3],
            })
        };
        feed(
            &mut handler,
            &frame(
                1,
                vec![
                    reset(8, 8),
                    create(1, 8, 8),
                    wire1(CodecId::Avc420),
                    wire1(CodecId::Avc444),
                    wire1(CodecId::Alpha),
                ],
            ),
        );
        s.apply_egfx_client(&client).unwrap();
        s.count_egfx_events(&client.take_events());
        assert_eq!(
            s.unsupported(),
            vec![
                (Unsupported::EgfxAvc, 2),
                (Unsupported::EgfxPlanarOrAlpha, 1)
            ]
        );
        let cap = s.snapshot(Provenance::new("p", 1)).unwrap();
        assert!(!cap.is_complete());
    }
    // Progressive on the screen's own route (hand-built streams, as `tests/progressive.rs` builds them).
    mod own_progressive {
        use super::{create, frame, map, px, reset, session};
        use super::{egfx_msg, r16};
        use rdpkit::Error;
        use rdpkit::egfx::{Pdu, PixelFormat};
        use rdpkit::screen::{Rect, Screen, Unsupported};

        const ZEROS: [u8; 64] = [0; 64];

        fn block(ty: u16, body: &[u8]) -> Vec<u8> {
            let mut v = ty.to_le_bytes().to_vec();
            v.extend_from_slice(&u32::try_from(body.len() + 6).unwrap().to_le_bytes());
            v.extend_from_slice(body);
            v
        }

        fn head(x: u16, y: u16) -> Vec<u8> {
            let mut v = vec![0, 0, 0];
            v.extend_from_slice(&x.to_le_bytes());
            v.extend_from_slice(&y.to_le_bytes());
            v
        }

        /// A first-pass tile at `(x, y)` using progressive table `quality`, all components zero.
        fn tile_first(x: u16, y: u16, quality: u8) -> Vec<u8> {
            let mut b = head(x, y);
            b.extend_from_slice(&[0, quality]);
            for _ in 0..3 {
                b.extend_from_slice(&64u16.to_le_bytes());
            }
            b.extend_from_slice(&[0, 0]);
            for _ in 0..3 {
                b.extend_from_slice(&ZEROS);
            }
            block(0xCCC6, &b)
        }

        /// An upgrade tile: zero SRL data, and 64 raw LL elements of 0b101 (24 octets) per component.
        fn tile_upgrade(x: u16, y: u16, quality: u8) -> Vec<u8> {
            let raw: Vec<u8> = "101"
                .repeat(64)
                .as_bytes()
                .chunks(8)
                .map(|c| c.iter().fold(0u8, |a, &d| (a << 1) | (d - b'0')))
                .collect();
            assert_eq!(raw.len(), 24);
            let mut b = head(x, y);
            b.push(quality);
            for _ in 0..3 {
                b.extend_from_slice(&64u16.to_le_bytes());
                b.extend_from_slice(&24u16.to_le_bytes());
            }
            for _ in 0..3 {
                b.extend_from_slice(&ZEROS);
                b.extend_from_slice(&raw);
            }
            block(0xCCC7, &b)
        }

        /// One frame with one region (`rect` is x, y, width, height), one quantisation table and
        /// the two progressive tables: quality 10 at bit position 3, quality 100 at 0.
        fn stream(rect: [u16; 4], tiles: &[Vec<u8>]) -> Vec<u8> {
            let tile_bytes = tiles.concat();
            let mut region = vec![0x40, 1, 0, 1, 2, 0];
            region.extend_from_slice(&u16::try_from(tiles.len()).unwrap().to_le_bytes());
            region.extend_from_slice(&u32::try_from(tile_bytes.len()).unwrap().to_le_bytes());
            for v in rect {
                region.extend_from_slice(&v.to_le_bytes());
            }
            region.extend_from_slice(&[0x66; 5]);
            for (quality, n) in [(10u8, 3u8), (100, 0)] {
                region.push(quality);
                region.extend_from_slice(&[n | (n << 4); 15]);
            }
            region.extend_from_slice(&tile_bytes);
            let mut begin = 0u32.to_le_bytes().to_vec();
            begin.extend_from_slice(&1u16.to_le_bytes());
            let mut s = block(0xCCC1, &begin);
            s.extend(block(0xCCC4, &region));
            s.extend(block(0xCCC2, &[]));
            s
        }

        fn wire(ctx: u32, data: Vec<u8>) -> Pdu {
            Pdu::WireToSurface2 {
                surface_id: 1,
                codec_context_id: ctx,
                pixel_format: PixelFormat::Xrgb8888,
                bitmap_data: data,
            }
        }

        fn setup() -> Vec<Pdu> {
            vec![reset(64, 64), create(1, 64, 64), map(1, 0, 0)]
        }

        /// Each group is one graphics pipeline message, so each has its own work budget.
        fn own(groups: &[Vec<Pdu>]) -> (Screen, Result<(), Error>) {
            let mut s = Screen::new();
            for g in groups {
                if let Err(e) = s.apply_egfx_message(&egfx_msg(g)) {
                    return (s, Err(e));
                }
            }
            (s, Ok(()))
        }

        #[test]
        fn the_own_route_keeps_tile_state_and_paints_what_the_driver_route_paints() {
            let (client, mut handler) = session();
            let mut driver = Screen::new();
            let mut mine = Screen::new();
            let steps = [
                // A first pass at a coarse bit position, clipped to a rectangle inside the tile ...
                wire(1, stream([8, 8, 16, 16], &[tile_first(0, 0, 0)])),
                // ... then an upgrade of the same tile, which needs the state the first pass left.
                wire(1, stream([8, 8, 16, 16], &[tile_upgrade(0, 0, 1)])),
            ];
            let mut canvases = Vec::new();
            for (i, step) in steps.iter().enumerate() {
                let pdus = if i == 0 {
                    let mut v = setup();
                    v.push(step.clone());
                    v
                } else {
                    vec![step.clone()]
                };
                let _ = handler.message(5, &egfx_msg(&frame(i as u32 + 1, pdus.clone())));
                driver.apply_egfx_client(&client).unwrap();
                mine.apply_egfx_message(&egfx_msg(&pdus)).unwrap();
                assert_eq!(mine.bgra(), driver.bgra(), "step {i}: same pixels");
                assert_eq!(
                    mine.dirty(),
                    driver.dirty(),
                    "step {i}: same dirty rectangle"
                );
                canvases.push(px(&mine, 8, 8));
                mine.take_dirty();
                driver.take_dirty();
            }
            assert_ne!(canvases[0], canvases[1], "the upgrade changed the tile");
            assert_eq!(px(&mine, 7, 8), [0, 0, 0, 255], "outside the region");
            assert_eq!(px(&mine, 24, 8), [0, 0, 0, 255], "outside the region");
            assert_eq!(mine.unsupported(), vec![]);
        }

        #[test]
        fn the_dirty_rectangle_is_the_region_inside_the_tile() {
            let pdus = vec![wire(1, stream([8, 8, 16, 16], &[tile_first(0, 0, 0)]))];
            let (mut s, r) = own(&[setup(), pdus]);
            r.unwrap();
            s.take_dirty();
            s.apply_egfx_message(&egfx_msg(&[wire(
                1,
                stream([8, 8, 16, 16], &[tile_upgrade(0, 0, 1)]),
            )]))
            .unwrap();
            assert_eq!(
                s.dirty(),
                Some(Rect {
                    left: 8,
                    top: 8,
                    right: 24,
                    bottom: 24
                })
            );
        }

        #[test]
        fn state_is_per_surface_and_codec_context_and_ends_with_the_context_surface_or_delete() {
            let first = wire(1, stream([0, 0, 64, 64], &[tile_first(0, 0, 0)]));
            let upgrade = |ctx| wire(ctx, stream([0, 0, 64, 64], &[tile_upgrade(0, 0, 1)]));
            let with = |extra: Vec<Pdu>| own(&[setup(), vec![first.clone()], extra]).1;
            assert_eq!(with(vec![upgrade(1)]), Ok(()), "the same context upgrades");
            assert!(
                matches!(with(vec![upgrade(2)]), Err(Error::Invalid(_))),
                "another context has no tile"
            );
            let delete = Pdu::DeleteEncodingContext {
                surface_id: 1,
                codec_context_id: 1,
            };
            assert!(matches!(
                with(vec![delete, upgrade(1)]),
                Err(Error::Invalid(_))
            ));
            assert!(
                matches!(
                    with(vec![create(1, 64, 64), upgrade(1)]),
                    Err(Error::Invalid(_))
                ),
                "creating a surface again starts it afresh"
            );
            // Deleting a surface frees its contexts: ten surfaces in turn never reach the limit of
            // eight contexts the driver also has.
            let mut groups = vec![setup()];
            for id in 2u16..12 {
                groups.push(vec![
                    create(id, 64, 64),
                    Pdu::WireToSurface2 {
                        surface_id: id,
                        codec_context_id: 1,
                        pixel_format: PixelFormat::Xrgb8888,
                        bitmap_data: stream([0, 0, 64, 64], &[tile_first(0, 0, 0)]),
                    },
                    Pdu::DeleteSurface { surface_id: id },
                ]);
            }
            assert_eq!(own(&groups).1, Ok(()));
        }

        #[test]
        fn an_unknown_surface_is_counted_and_a_tile_beyond_the_surface_draws_nothing() {
            let (mut s, r) = own(&[vec![reset(64, 64)]]);
            r.unwrap();
            s.apply_egfx(&wire(1, stream([0, 0, 64, 64], &[tile_first(0, 0, 0)])))
                .unwrap();
            assert_eq!(s.unsupported(), vec![(Unsupported::EgfxUnknownTarget, 1)]);
            let beyond = vec![wire(1, stream([0, 0, 512, 64], &[tile_first(5, 0, 0)]))];
            let (s, r) = own(&[setup(), beyond]);
            r.unwrap();
            assert_eq!(px(&s, 0, 0), [0, 0, 0, 255]);
            assert_eq!(s.unsupported(), vec![]);
        }

        #[test]
        fn the_work_of_a_stream_is_budgeted_and_refused_before_any_tile_is_written() {
            // 64 x 64 surface and canvas: the budget is 4 * 4096 pixels; a tile costs 4096 plus a
            // row per rectangle row it covers (64).
            let tiles = |n: u16| (0..n).map(|x| tile_first(x, 0, 0)).collect::<Vec<_>>();
            let ok = vec![wire(1, stream([0, 0, 512, 64], &tiles(3)))];
            let (s, r) = own(&[setup(), ok]);
            r.unwrap();
            assert_eq!(px(&s, 0, 0), [0x80, 0x80, 0x80, 255]);
            let many = vec![wire(1, stream([0, 0, 512, 64], &tiles(5)))];
            let (s, r) = own(&[setup(), many]);
            assert!(matches!(r, Err(Error::TooLong(_))));
            assert_eq!(
                px(&s, 0, 0),
                [0, 0, 0, 255],
                "nothing of the stream was written"
            );
            let _ = r16(0, 0, 0, 0);
        }
    }
}

/// Cache Bitmap Revision 3 decodes the payload Surface Bits decodes, so a cached and blitted
/// bitmap is the picture the same bytes paint directly.
#[test]
fn cache_bitmap_revision_3_takes_the_codecs_of_surface_bits() {
    use rdpkit::orders::{CacheBitmapV3, MemBlt, Order, PrimaryOrder};
    for (codec, w, h, data) in [
        (1u8, 15u16, 10u16, hex(SPEC_STREAM)),
        (3, 64, 64, unhex(DATA_423)),
    ] {
        let mut direct = screen_at_24(100, 100);
        direct
            .apply_surface_commands(&[set_bits(0, 0, ex(codec, w, h, data.clone()))])
            .unwrap();
        let mut bitmap_data = vec![32, 0, 0, codec];
        bitmap_data.extend(w.to_le_bytes());
        bitmap_data.extend(h.to_le_bytes());
        bitmap_data.extend((data.len() as u32).to_le_bytes());
        bitmap_data.extend(data);
        let mut cached = screen_at_24(100, 100);
        cached.apply_orders(&[
            Order::CacheBitmapV3(CacheBitmapV3 {
                cache_id: 2,
                bits_per_pixel_id: 6,
                flags: 0,
                cache_index: 9,
                key1: 0,
                key2: 0,
                bitmap_data,
            }),
            Order::Primary {
                bounds: None,
                order: PrimaryOrder::MemBlt(MemBlt {
                    cache_id: 2,
                    cache_index: 9,
                    width: i16::try_from(w).unwrap(),
                    height: i16::try_from(h).unwrap(),
                    rop: 0xCC,
                    ..MemBlt::default()
                }),
            },
        ]);
        assert_eq!(cached.unsupported(), vec![], "codec {codec}");
        assert_eq!(cached.bgra(), direct.bgra(), "codec {codec}");
        assert_ne!(
            cached.bgra(),
            screen_at_24(100, 100).bgra(),
            "codec {codec}"
        );
    }
}

fn screen_at_24(w: u16, h: u16) -> Screen {
    let mut s = Screen::new();
    s.on_event(&caps_event(w, h, 24)).unwrap();
    s
}
