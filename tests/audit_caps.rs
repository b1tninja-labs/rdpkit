//! The client's default Confirm Active capability sets, pinned against the field tables of the
//! specification (`docs/notes/audit-conn.md`, "largest remaining gap").
//!
//! `tests/session_flow.rs` compares the Confirm Active the session sends with
//! `default_capabilities` itself, so a wrong literal inside that function survives it. Every
//! value here is written out from the table it comes from, not read back from the code:
//!
//! * MS-RDPBCGR 2.2.7.1.1 General, 2.2.7.1.2 Bitmap, 2.2.7.1.3 Order, 2.2.7.1.5 Pointer,
//!   2.2.7.1.6 Input, 2.2.7.1.7 Brush, 2.2.7.1.10 Virtual Channel, 2.2.7.1.11 Sound,
//!   2.2.7.2.2 Control, 2.2.7.2.3 Window Activation, 2.2.7.2.4 Share, 2.2.7.2.5 Font;
//! * MS-RDPEGDI 2.2.1.1 Color Table Cache.
//!
//! Each choice is a MUST or SHOULD of the table, and the test comment names which. The last test
//! encodes the whole list and compares the octets with a layout written out by hand.

use rdpkit::caps::{CapabilitySet, ORDER_SUPPORT_LEN, encode_list};
use rdpkit::session::default_capabilities;

fn sets() -> Vec<CapabilitySet> {
    default_capabilities(1024, 768)
}

macro_rules! find {
    ($variant:ident) => {
        sets()
            .into_iter()
            .find_map(|s| match s {
                CapabilitySet::$variant(v) => Some(v),
                _ => None,
            })
            .expect(concat!("a ", stringify!($variant), " set"))
    };
}

/// 2.2.7.1.1: `osMajorType` `OSMAJORTYPE_WINDOWS` (1), `osMinorType` `OSMINORTYPE_WINDOWS_NT`
/// (3), `protocolVersion` MUST be `TS_CAPS_PROTOCOLVERSION` 0x0200; `extraFlags` are
/// `FASTPATH_OUTPUT_SUPPORTED` 0x0001, `LONG_CREDENTIALS_SUPPORTED` 0x0004,
/// `AUTORECONNECT_SUPPORTED` 0x0008 and `NO_BITMAP_COMPRESSION_HDR` 0x0400, and not
/// `ENC_SALTED_CHECKSUM` 0x0010; `refreshRectSupport` and `suppressOutputSupport` are
/// server-only flags and stay zero.
#[test]
fn general_set_values() {
    let g = find!(General);
    assert_eq!(g.os_major_type, 0x0001);
    assert_eq!(g.os_minor_type, 0x0003);
    assert_eq!(g.protocol_version, 0x0200);
    assert_eq!(g.extra_flags, 0x0001 | 0x0004 | 0x0008 | 0x0400);
    assert_eq!(g.extra_flags, 0x040d);
    assert_eq!(g.refresh_rect_support, 0);
    assert_eq!(g.suppress_output_support, 0);
}

/// 2.2.7.1.2: the desktop size comes from the arguments, in the right fields;
/// `receive1BitPerPixel`, `receive4BitsPerPixel` and `receive8BitsPerPixel` SHOULD be TRUE;
/// `desktopResizeFlag` TRUE (the session handles a Deactivation-Reactivation Sequence);
/// `bitmapCompressionFlag` and `multipleRectangleSupport` MUST be TRUE; `highColorFlags` SHOULD be
/// zero; `drawingFlags` zero, since no 32 bpp lossy compression is decoded.
#[test]
fn bitmap_set_values() {
    let b = find!(Bitmap);
    assert_eq!(b.preferred_bits_per_pixel, 24);
    assert_eq!(b.receive_1_bit_per_pixel, 1);
    assert_eq!(b.receive_4_bits_per_pixel, 1);
    assert_eq!(b.receive_8_bits_per_pixel, 1);
    assert_eq!((b.desktop_width, b.desktop_height), (1024, 768));
    assert_eq!(b.desktop_resize_flag, 1);
    assert_eq!(b.bitmap_compression_flag, 1);
    assert_eq!(b.high_color_flags, 0);
    assert_eq!(b.drawing_flags, 0);
    assert_eq!(b.multiple_rectangle_support, 1);
}

/// The two numbers in the desktop size are not mixed up and are taken from the arguments.
#[test]
fn bitmap_set_follows_the_requested_desktop() {
    let b = default_capabilities(1920, 1080)
        .into_iter()
        .find_map(|s| match s {
            CapabilitySet::Bitmap(b) => Some(b),
            _ => None,
        })
        .unwrap();
    assert_eq!((b.desktop_width, b.desktop_height), (1920, 1080));
}

/// 2.2.7.1.3: the granularities are "ignored and assumed to be" 1 and 20, `maximumOrderLevel`
/// SHOULD be `ORD_LEVEL_1_ORDERS` (1), `numberFonts` SHOULD be zero, `orderFlags` MUST include
/// `NEGOTIATEORDERSUPPORT` 0x0002 and the client MUST set `ZEROBOUNDSDELTASSUPPORT` 0x0008, plus
/// `COLORINDEXSUPPORT` 0x0020; not `SOLIDPATTERNBRUSHONLY` 0x0040 nor `ORDERFLAGS_EXTRA_FLAGS`
/// 0x0080. "If no primary drawing orders are supported, this array MUST be initialized to all
/// zeros", and the default list advertises none.
#[test]
fn order_set_values() {
    let o = find!(Order);
    assert_eq!(o.desktop_save_x_granularity, 1);
    assert_eq!(o.desktop_save_y_granularity, 20);
    assert_eq!(o.maximum_order_level, 1);
    assert_eq!(o.number_fonts, 0);
    assert_eq!(o.order_flags, 0x0002 | 0x0008 | 0x0020);
    assert_eq!(o.order_flags & (0x0040 | 0x0080), 0);
    assert_eq!(o.order_support, [0u8; ORDER_SUPPORT_LEN]);
    assert_eq!(o.order_support_ex_flags, 0);
    assert_eq!(o.desktop_save_size, 0);
    assert_eq!(o.text_ansi_code_page, 0);
}

/// 2.2.7.1.5: `colorPointerFlag` TRUE, the 24 bpp cache and the New Pointer Update cache both
/// have slots; a missing or zero `pointerCacheSize` means the server never uses the New Pointer
/// Update, so it is present and non-zero.
#[test]
fn pointer_set_values() {
    let p = find!(Pointer);
    assert_eq!(p.color_pointer_flag, 1);
    assert_eq!(p.color_pointer_cache_size, 20);
    assert_eq!(p.pointer_cache_size, Some(21));
}

/// 2.2.7.1.6: `INPUT_FLAG_SCANCODES` 0x0001 MUST be set; `INPUT_FLAG_MOUSEX` 0x0004,
/// `INPUT_FLAG_UNICODE` 0x0010 and `INPUT_FLAG_FASTPATH_INPUT2` 0x0020 (without it the client
/// cannot use fast-path input with RDP 5.2 and later servers). Not the RDP 5.0/5.1 flag 0x0008,
/// not relative mouse 0x0080, horizontal wheel 0x0100 or `QoE` timestamps 0x0200, which the client
/// does not send. The keyboard fields describe a US layout (0x00000409) with an IBM enhanced
/// keyboard (type 4) of subtype 0 and 12 function keys; the IME file name is empty.
#[test]
fn input_set_values() {
    let i = find!(Input);
    assert_eq!(i.input_flags, 0x0001 | 0x0004 | 0x0010 | 0x0020);
    assert_eq!(i.input_flags, 0x0035);
    assert_eq!(i.keyboard_layout, 0x0000_0409);
    assert_eq!(i.keyboard_type, 0x0000_0004);
    assert_eq!(i.keyboard_sub_type, 0);
    assert_eq!(i.keyboard_function_key, 12);
    assert_eq!(i.ime_file_name, [0u8; 64]);
}

/// 2.2.7.1.10: `VCCAPS_NO_COMPR` (0) in the default list, and no `VCChunkSize`: the server
/// determines the chunk size and ignores a client value. 2.2.7.2.4: `nodeID` SHOULD be zero from
/// a client.
#[test]
fn virtual_channel_and_share_sets() {
    let v = find!(VirtualChannel);
    assert_eq!(v.flags, 0);
    assert_eq!(v.vc_chunk_size, None);
    assert_eq!(find!(Share).node_id, 0);
}

/// MS-RDPEGDI 2.2.1.1: `colorTableCacheSize` is "assumed to be 0x0006". 2.2.7.1.11:
/// `SOUND_FLAG_BEEPS` 0x0001 (the session decodes the Play Sound PDU). 2.2.7.2.5:
/// `fontSupportFlags` SHOULD be `FONTSUPPORT_FONTLIST` 0x0001, and the field is present.
/// 2.2.7.1.7: `BRUSH_COLOR_8x8` (1) is the level this client can draw with: not `BRUSH_DEFAULT`
/// (0), not `BRUSH_COLOR_FULL` (2).
#[test]
fn cache_sound_font_and_brush_sets() {
    assert_eq!(find!(ColorCache).color_table_cache_size, 6);
    assert_eq!(find!(Sound).sound_flags, 0x0001);
    assert_eq!(find!(Font).font_support_flags, Some(0x0001));
    assert_eq!(find!(Brush).brush_support_level, 1);
}

/// The list holds exactly these sets, in this order, and no others: no Bitmap Cache, Glyph Cache,
/// Offscreen Cache, Large Pointer, Surface Commands or Bitmap Codecs set unless the caller asks
/// for one through `CapabilityProfile`.
#[test]
fn the_default_list_is_these_thirteen_sets_in_order() {
    let kinds: Vec<&str> = sets()
        .iter()
        .map(|s| match s {
            CapabilitySet::General(_) => "General",
            CapabilitySet::Bitmap(_) => "Bitmap",
            CapabilitySet::Order(_) => "Order",
            CapabilitySet::Pointer(_) => "Pointer",
            CapabilitySet::Input(_) => "Input",
            CapabilitySet::VirtualChannel(_) => "VirtualChannel",
            CapabilitySet::Share(_) => "Share",
            CapabilitySet::ColorCache(_) => "ColorCache",
            CapabilitySet::Sound(_) => "Sound",
            CapabilitySet::Font(_) => "Font",
            CapabilitySet::Brush(_) => "Brush",
            CapabilitySet::Control(_) => "Control",
            CapabilitySet::WindowActivation(_) => "WindowActivation",
            _ => "other",
        })
        .collect();
    assert_eq!(
        kinds,
        [
            "General",
            "Bitmap",
            "Order",
            "Pointer",
            "Input",
            "VirtualChannel",
            "Share",
            "ColorCache",
            "Sound",
            "Font",
            "Brush",
            "Control",
            "WindowActivation",
        ]
    );
}

fn le16(out: &mut Vec<u8>, v: u16) {
    out.extend_from_slice(&v.to_le_bytes());
}
fn le32(out: &mut Vec<u8>, v: u32) {
    out.extend_from_slice(&v.to_le_bytes());
}
fn header(out: &mut Vec<u8>, ty: u16, len: u16) {
    le16(out, ty);
    le16(out, len);
}

/// The whole list as the field tables lay it out, octet by octet: `numberCapabilities` 13 and
/// two padding octets (2.2.1.13.2.1), then each set with its `capabilitySetType` (the CAPSTYPE
/// value stated in its table) and `lengthCapability`.
#[test]
fn the_encoded_list_matches_the_field_tables() {
    let mut e = Vec::new();
    le16(&mut e, 13);
    le16(&mut e, 0);
    // General: type 1, 24 octets.
    header(&mut e, 1, 24);
    for v in [1, 3, 0x0200, 0, 0, 0x040d, 0, 0, 0] {
        le16(&mut e, v);
    }
    e.extend_from_slice(&[0, 0]); // refreshRectSupport, suppressOutputSupport
    // Bitmap: type 2, 28 octets.
    header(&mut e, 2, 28);
    for v in [24, 1, 1, 1, 1024, 768, 0, 1, 1] {
        le16(&mut e, v);
    }
    e.extend_from_slice(&[0, 0]); // highColorFlags, drawingFlags
    le16(&mut e, 1); // multipleRectangleSupport
    le16(&mut e, 0); // pad2octetsB
    // Order: type 3, 88 octets.
    header(&mut e, 3, 88);
    e.extend_from_slice(&[0; 16]); // terminalDescriptor
    le32(&mut e, 0); // pad4octetsA
    le16(&mut e, 1); // desktopSaveXGranularity
    le16(&mut e, 20); // desktopSaveYGranularity
    le16(&mut e, 0); // pad2octetsA
    le16(&mut e, 1); // maximumOrderLevel
    le16(&mut e, 0); // numberFonts
    le16(&mut e, 0x002a); // orderFlags
    e.extend_from_slice(&[0; 32]); // orderSupport
    le16(&mut e, 0); // textFlags
    le16(&mut e, 0); // orderSupportExFlags
    le32(&mut e, 0); // pad4octetsB
    le32(&mut e, 0); // desktopSaveSize
    le16(&mut e, 0); // pad2octetsC
    le16(&mut e, 0); // pad2octetsD
    le16(&mut e, 0); // textANSICodePage
    le16(&mut e, 0); // pad2octetsE
    // Pointer: type 8, 10 octets.
    header(&mut e, 8, 10);
    for v in [1, 20, 21] {
        le16(&mut e, v);
    }
    // Input: type 13, 88 octets.
    header(&mut e, 13, 88);
    le16(&mut e, 0x0035);
    le16(&mut e, 0);
    for v in [0x0409, 4, 0, 12] {
        le32(&mut e, v);
    }
    e.extend_from_slice(&[0; 64]);
    // Virtual Channel: type 20, 8 octets, no VCChunkSize.
    header(&mut e, 20, 8);
    le32(&mut e, 0);
    // Share: type 9.
    header(&mut e, 9, 8);
    le16(&mut e, 0);
    le16(&mut e, 0);
    // Color Table Cache: type 10.
    header(&mut e, 10, 8);
    le16(&mut e, 6);
    le16(&mut e, 0);
    // Sound: type 12.
    header(&mut e, 12, 8);
    le16(&mut e, 1);
    le16(&mut e, 0);
    // Font: type 14.
    header(&mut e, 14, 8);
    le16(&mut e, 1);
    le16(&mut e, 0);
    // Brush: type 15.
    header(&mut e, 15, 8);
    le32(&mut e, 1);
    // Control: type 5, 12 octets.
    header(&mut e, 5, 12);
    for v in [0, 0, 2, 2] {
        le16(&mut e, v);
    }
    // Window Activation: type 7, 12 octets.
    header(&mut e, 7, 12);
    for v in [0, 0, 0, 0] {
        le16(&mut e, v);
    }
    assert_eq!(encode_list(&sets()).unwrap(), e);
}
