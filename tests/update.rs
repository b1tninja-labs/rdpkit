//! Row `rdp.update`: pointer updates, Synchronize, Set Error Info, keyboard, Play Sound, Save
//! Session Info, Monitor Layout, Auto-Reconnect Status, Suppress Output, Refresh Rect, Frame
//! Acknowledge and Surface Commands.
//!
//! Specification vectors: the decrypted Save Session Info PDUs of MS-RDPBCGR 4.3.1 (Logon Info
//! Version 2), 4.3.2 (Plain Notify) and 4.3.3 (Logon Info Extended). Their long runs of zero
//! padding are generated (`zeros`), the other octets are as printed. Every other vector is
//! DERIVED by hand from the layouts of 2.2.x and is marked as such.

use rdpkit::Error;
use rdpkit::share::{SHARE_DATA_HEADER_LEN, STREAM_LOW, ShareControlHeader, ShareDataHeader};
use rdpkit::update::*;

fn hex(s: &str) -> Vec<u8> {
    let digits: Vec<u8> = s
        .bytes()
        .filter(u8::is_ascii_hexdigit)
        .map(|c| u8::try_from((c as char).to_digit(16).unwrap()).unwrap())
        .collect();
    digits.chunks(2).map(|p| (p[0] << 4) | p[1]).collect()
}

fn zeros(n: usize) -> Vec<u8> {
    vec![0; n]
}

fn cat(parts: &[&[u8]]) -> Vec<u8> {
    parts.concat()
}

fn utf16(s: &str) -> Vec<u16> {
    s.encode_utf16().collect()
}

/// Split a full decrypted Save Session Info PDU with `share.rs` and return the Data PDU body.
fn share_body(pdu: &[u8], pdu_type2: u8) -> Vec<u8> {
    let (ctrl, rest) = ShareControlHeader::decode(pdu).unwrap();
    assert_eq!(usize::from(ctrl.total_length), pdu.len());
    let (data, body) = ShareDataHeader::decode(rest).unwrap();
    assert_eq!(data.pdu_type2, pdu_type2);
    assert_eq!(data.stream_id, STREAM_LOW);
    assert_eq!(pdu.len() - body.len(), SHARE_DATA_HEADER_LEN);
    body.to_vec()
}

// ---- Synchronize update ----------------------------------------------------------------------

#[test]
fn synchronize_update() {
    // DERIVED: updateType 3 and two padding octets.
    assert_eq!(SynchronizeUpdate.encode(), hex("03 00 00 00"));
    assert_eq!(
        SynchronizeUpdate::decode(&hex("03 00 ff ff")),
        Ok(SynchronizeUpdate)
    );
    assert_eq!(
        SynchronizeUpdate::decode(&hex("01 00 00 00")),
        Err(Error::Invalid("synchronize updateType"))
    );
    assert_eq!(
        SynchronizeUpdate::decode(&hex("03 00 00")),
        Err(Error::Truncated)
    );
    assert!(SynchronizeUpdate::decode(&hex("03 00 00 00 00")).is_err());
    assert_eq!(
        SynchronizeUpdate::decode_fastpath(&[]),
        Ok(SynchronizeUpdate)
    );
    assert!(SynchronizeUpdate::decode_fastpath(&[0]).is_err());
}

// ---- pointer updates -------------------------------------------------------------------------

#[test]
fn pointer_position_and_system_pointers() {
    // DERIVED. Slow path: messageType 3, pad, xPos 0x0102, yPos 0x0304.
    let pos = PointerUpdate::Position(Point {
        x: 0x0102,
        y: 0x0304,
    });
    assert_eq!(pos.encode().unwrap(), hex("03 00 00 00 02 01 04 03"));
    assert_eq!(
        PointerUpdate::decode(&hex("03 00 aa bb 02 01 04 03")),
        Ok(pos.clone())
    );
    // Fast path: the Point alone, update code 8.
    assert_eq!(pos.fastpath_update_code(), FASTPATH_UPDATETYPE_PTR_POSITION);
    assert_eq!(pos.encode_fastpath().unwrap(), hex("02 01 04 03"));
    assert_eq!(
        PointerUpdate::decode_fastpath(FASTPATH_UPDATETYPE_PTR_POSITION, &hex("02 01 04 03")),
        Ok(pos)
    );
    // System pointers: one slow-path message with a 32-bit type, two empty fast-path codes.
    assert_eq!(
        PointerUpdate::Hidden.encode().unwrap(),
        hex("01 00 00 00 00 00 00 00")
    );
    assert_eq!(
        PointerUpdate::Default.encode().unwrap(),
        hex("01 00 00 00 00 7f 00 00")
    );
    assert_eq!(
        PointerUpdate::decode(&hex("01 00 00 00 00 7f 00 00")),
        Ok(PointerUpdate::Default)
    );
    assert_eq!(
        PointerUpdate::decode(&hex("01 00 00 00 01 00 00 00")),
        Err(Error::Invalid("systemPointerType"))
    );
    assert_eq!(
        PointerUpdate::Hidden.encode_fastpath().unwrap(),
        Vec::<u8>::new()
    );
    assert_eq!(
        PointerUpdate::decode_fastpath(FASTPATH_UPDATETYPE_PTR_NULL, &[]),
        Ok(PointerUpdate::Hidden)
    );
    assert_eq!(
        PointerUpdate::decode_fastpath(FASTPATH_UPDATETYPE_PTR_DEFAULT, &[]),
        Ok(PointerUpdate::Default)
    );
    assert!(PointerUpdate::decode_fastpath(FASTPATH_UPDATETYPE_PTR_NULL, &[0]).is_err());
    assert_eq!(
        PointerUpdate::Hidden.fastpath_update_code(),
        FASTPATH_UPDATETYPE_PTR_NULL
    );
    assert_eq!(
        PointerUpdate::Default.fastpath_update_code(),
        FASTPATH_UPDATETYPE_PTR_DEFAULT
    );
    assert_eq!(
        PointerUpdate::decode(&hex("02 00 00 00 00 00")),
        Err(Error::Unsupported("pointer messageType"))
    );
}

fn color_pointer_3x3() -> ColorPointer {
    // 24 bpp XOR, 3 pixels per line = 9 octets padded to 10; AND, 1 bpp, 3 pixels = 1 octet
    // padded to 2 (the examples of 2.2.9.1.1.4.4 give the same two strides).
    ColorPointer {
        cache_index: 2,
        hot_spot: Point { x: 1, y: 1 },
        width: 3,
        height: 3,
        xor_mask: (0..30).collect(),
        and_mask: (100..106).collect(),
    }
}

#[test]
fn mask_strides_follow_the_spec_examples() {
    // 2.2.9.1.1.4.4: a 3x3 24 bpp XOR line is 10 octets, a 7x7 AND line is 2.
    assert_eq!(xor_mask_stride(3, 24), 10);
    assert_eq!(and_mask_stride(7), 2);
    assert_eq!(and_mask_stride(16), 2);
    assert_eq!(and_mask_stride(17), 4);
    assert_eq!(xor_mask_stride(32, 1), 4);
    assert_eq!(xor_mask_stride(5, 4), 4);
    assert_eq!(xor_mask_stride(2, 32), 8);
    let p = color_pointer_3x3();
    assert_eq!(p.check_masks(24), Ok(()));
    let mut bad = p.clone();
    bad.xor_mask.pop();
    assert_eq!(
        bad.check_masks(24),
        Err(Error::Invalid("pointer XOR mask length"))
    );
    let mut bad = p;
    bad.and_mask.push(0);
    assert_eq!(
        bad.check_masks(24),
        Err(Error::Invalid("pointer AND mask length"))
    );
}

#[test]
fn color_pointer_layout() {
    // DERIVED. Field order: cacheIndex, hotSpot, width, height, lengthAndMask (6),
    // lengthXorMask (30), then the XOR bytes, then the AND bytes.
    let xor: Vec<u8> = (0..30).collect();
    let and: Vec<u8> = (100..106).collect();
    let wire = cat(&[
        &hex("06 00 00 00 02 00 01 00 01 00 03 00 03 00 06 00 1e 00"),
        &xor,
        &and,
    ]);
    let upd = PointerUpdate::Color(color_pointer_3x3());
    assert_eq!(upd.encode().unwrap(), wire);
    assert_eq!(PointerUpdate::decode(&wire), Ok(upd.clone()));
    // Fast path: the same structure without messageType and pad.
    assert_eq!(upd.encode_fastpath().unwrap(), wire[4..]);
    assert_eq!(
        PointerUpdate::decode_fastpath(FASTPATH_UPDATETYPE_COLOR, &wire[4..]),
        Ok(upd)
    );
    // The optional trailing pad octet is accepted and ignored; two are not.
    let mut padded = wire.clone();
    padded.push(0xAA);
    assert!(PointerUpdate::decode(&padded).is_ok());
    padded.push(0xAA);
    assert_eq!(
        PointerUpdate::decode(&padded),
        Err(Error::Invalid("octets after the pointer masks"))
    );
}

#[test]
fn new_pointer_carries_xor_bpp() {
    // DERIVED: 2x2 at 32 bpp (8 octets per XOR line), AND lines of 2 octets.
    let p = NewPointer {
        xor_bpp: 32,
        pointer: ColorPointer {
            cache_index: 5,
            hot_spot: Point { x: 0, y: 1 },
            width: 2,
            height: 2,
            xor_mask: (0..16).collect(),
            and_mask: vec![0xC0, 0, 0x80, 0],
        },
    };
    let upd = PointerUpdate::New(p.clone());
    let wire = cat(&[
        &hex("08 00 00 00 20 00 05 00 00 00 01 00 02 00 02 00 04 00 10 00"),
        &(0..16).collect::<Vec<u8>>(),
        &hex("c0 00 80 00"),
    ]);
    assert_eq!(upd.encode().unwrap(), wire);
    assert_eq!(PointerUpdate::decode(&wire), Ok(upd));
    assert_eq!(p.pointer.check_masks(p.xor_bpp), Ok(()));
}

#[test]
fn cached_pointer() {
    // DERIVED.
    let upd = PointerUpdate::Cached(0x0102);
    assert_eq!(upd.encode().unwrap(), hex("07 00 00 00 02 01"));
    assert_eq!(
        PointerUpdate::decode(&hex("07 00 00 00 02 01")),
        Ok(upd.clone())
    );
    assert_eq!(
        PointerUpdate::decode_fastpath(FASTPATH_UPDATETYPE_CACHED, &hex("02 01")),
        Ok(upd)
    );
    assert!(PointerUpdate::decode(&hex("07 00 00 00 02 01 00")).is_err());
    assert_eq!(
        PointerUpdate::decode(&hex("07 00 00 00 02")),
        Err(Error::Truncated)
    );
}

#[test]
fn large_pointer_field_order() {
    // DERIVED from 2.2.9.1.2.1.11: xorBpp, cacheIndex, hotSpot, width, height, then the two
    // 32-bit lengths with lengthAndMask first, then the XOR bytes and the AND bytes.
    let p = LargePointer {
        xor_bpp: 32,
        cache_index: 1,
        hot_spot: Point { x: 2, y: 3 },
        width: 2,
        height: 2,
        xor_mask: (0..16).collect(),
        and_mask: vec![0xC0, 0, 0x80, 0],
    };
    let wire = cat(&[
        &hex("20 00 01 00 02 00 03 00 02 00 02 00 04 00 00 00 10 00 00 00"),
        &(0..16).collect::<Vec<u8>>(),
        &hex("c0 00 80 00"),
    ]);
    let upd = PointerUpdate::Large(p.clone());
    assert_eq!(upd.encode_fastpath().unwrap(), wire);
    assert_eq!(
        upd.fastpath_update_code(),
        FASTPATH_UPDATETYPE_LARGE_POINTER
    );
    assert_eq!(
        PointerUpdate::decode_fastpath(FASTPATH_UPDATETYPE_LARGE_POINTER, &wire),
        Ok(upd.clone())
    );
    assert_eq!(p.check_masks(), Ok(()));
    // The large pointer has no slow-path form.
    assert_eq!(upd.message_type(), None);
    assert_eq!(
        upd.encode(),
        Err(Error::Unsupported("large pointer on the slow path"))
    );
    // 384 is the limit, 385 is refused.
    let mut big = wire.clone();
    big[8..10].copy_from_slice(&385u16.to_le_bytes());
    assert_eq!(
        PointerUpdate::decode_fastpath(FASTPATH_UPDATETYPE_LARGE_POINTER, &big),
        Err(Error::Invalid("large pointer dimensions"))
    );
    big[8..10].copy_from_slice(&384u16.to_le_bytes());
    // Now the lengths no longer match the data on the wire only if consumed; still decodes.
    assert!(PointerUpdate::decode_fastpath(FASTPATH_UPDATETYPE_LARGE_POINTER, &big).is_ok());
}

#[test]
fn pointer_dimension_limits_and_hostile_lengths() {
    let wire = PointerUpdate::Color(color_pointer_3x3()).encode().unwrap();
    // Width 33 passes the default (96) and fails a client limit of 32.
    let mut broad = wire.clone();
    broad[10..12].copy_from_slice(&33u16.to_le_bytes());
    assert!(PointerUpdate::decode(&broad).is_ok());
    assert_eq!(
        PointerUpdate::decode_with_limit(&broad, 32),
        Err(Error::Invalid("pointer dimensions"))
    );
    broad[10..12].copy_from_slice(&97u16.to_le_bytes());
    assert_eq!(
        PointerUpdate::decode(&broad),
        Err(Error::Invalid("pointer dimensions"))
    );
    // Mask lengths larger than the buffer are Truncated, without allocating.
    let mut huge = wire.clone();
    huge[16..18].copy_from_slice(&0xFFFFu16.to_le_bytes());
    assert_eq!(PointerUpdate::decode(&huge), Err(Error::Truncated));
    // A large pointer claiming 4 GiB of mask.
    let mut lp = hex("20 00 01 00 02 00 03 00 02 00 02 00 ff ff ff ff ff ff ff ff");
    lp.extend_from_slice(&[0; 8]);
    assert_eq!(
        PointerUpdate::decode_fastpath(FASTPATH_UPDATETYPE_LARGE_POINTER, &lp),
        Err(Error::Truncated)
    );
    assert_eq!(
        PointerUpdate::decode_fastpath(0xF, &[]),
        Err(Error::Unsupported("pointer update code"))
    );
}

#[test]
fn encode_refuses_masks_that_do_not_fit() {
    let mut c = color_pointer_3x3();
    c.xor_mask = vec![0; 0x1_0000];
    assert_eq!(
        PointerUpdate::Color(c).encode(),
        Err(Error::TooLong("pointer XOR mask"))
    );
}

// ---- Set Error Info --------------------------------------------------------------------------

#[test]
fn error_info_codes() {
    assert_eq!(ErrorInfo::decode(&hex("00 00 00 00")), Ok(ErrorInfo::NONE));
    assert!(ErrorInfo::NONE.is_none());
    // Values as printed in the 2.2.5.1.1 table: one from each block.
    assert_eq!(ErrorInfo::RPC_INITIATED_LOGOFF.0, 0x0000_0002);
    assert_eq!(ErrorInfo::SERVER_FRESH_CREDENTIALS_REQUIRED.0, 0x0000_000A);
    assert_eq!(ErrorInfo::LICENSE_NO_REMOTE_CONNECTIONS.0, 0x0000_010A);
    assert_eq!(
        ErrorInfo::CB_SESSION_ONLINE_VM_SESSMON_FAILED.0,
        0x0000_0412
    );
    assert_eq!(ErrorInfo::CONTROLPDUSEQUENCE.0, 0x0000_10CD);
    assert_eq!(ErrorInfo::BAD_FRAME_ACK_DATA.0, 0x0000_112C);
    assert_eq!(ErrorInfo::INVALIDMONITORCOUNT.0, 0x0000_1136);
    assert_eq!(ErrorInfo::DECRYPTFAILED2.0, 0x0000_1195);
    assert_eq!(ErrorInfo(0x10CD).name(), Some("ERRINFO_CONTROLPDUSEQUENCE"));
    assert_eq!(ErrorInfo(0).name(), Some("ERRINFO_NONE"));
    // Codes the table does not list are kept (0x8 and 0xD are gaps in it).
    let e = ErrorInfo::decode(&hex("08 00 00 00")).unwrap();
    assert_eq!(e, ErrorInfo(8));
    assert_eq!(e.name(), None);
    assert_eq!(ErrorInfo(0xDEAD_BEEF).encode(), hex("ef be ad de"));
    assert!(ErrorInfo::decode(&hex("01 00 00")).is_err());
    assert!(ErrorInfo::decode(&hex("01 00 00 00 00")).is_err());
}

// ---- keyboard, sound, auto-reconnect, frame acknowledge --------------------------------------

#[test]
fn keyboard_indicators_and_ime() {
    // DERIVED: UnitId first, then LedFlags.
    let k = SetKeyboardIndicators {
        unit_id: 0,
        led_flags: TS_SYNC_NUM_LOCK | TS_SYNC_CAPS_LOCK,
    };
    assert_eq!(k.encode(), hex("00 00 06 00"));
    assert_eq!(SetKeyboardIndicators::decode(&hex("00 00 06 00")), Ok(k));
    assert!(SetKeyboardIndicators::decode(&hex("00 00 06")).is_err());
    // DERIVED: UnitId (2), ImeState (4), ImeConvMode (4), so the state sits before the mode.
    let ime = SetKeyboardImeStatus {
        unit_id: 0,
        ime_state: IME_STATE_OPEN,
        ime_conv_mode: 0x0000_0009,
    };
    assert_eq!(ime.encode(), hex("00 00 01 00 00 00 09 00 00 00"));
    assert_eq!(
        SetKeyboardImeStatus::decode(&hex("00 00 01 00 00 00 09 00 00 00")),
        Ok(ime)
    );
    assert!(SetKeyboardImeStatus::decode(&hex("00 00 01 00 00 00 09 00 00")).is_err());
}

#[test]
fn play_sound_arc_status_and_frame_ack() {
    // DERIVED: duration then frequency.
    let s = PlaySound {
        duration: 500,
        frequency: 440,
    };
    assert_eq!(s.encode(), hex("f4 01 00 00 b8 01 00 00"));
    assert_eq!(PlaySound::decode(&s.encode()), Ok(s));
    assert!(PlaySound::decode(&hex("f4 01 00 00")).is_err());
    // arcStatus MUST be zero.
    assert_eq!(AutoReconnectStatus.encode(), hex("00 00 00 00"));
    assert_eq!(
        AutoReconnectStatus::decode(&hex("00 00 00 00")),
        Ok(AutoReconnectStatus)
    );
    assert_eq!(
        AutoReconnectStatus::decode(&hex("01 00 00 00")),
        Err(Error::Invalid("arcStatus"))
    );
    // Frame acknowledge: frameID, with 0xFFFFFFFF meaning everything in flight.
    let f = FrameAcknowledge { frame_id: 7 };
    assert_eq!(f.encode(), hex("07 00 00 00"));
    assert_eq!(FrameAcknowledge::decode(&f.encode()), Ok(f));
    assert_eq!(FrameAcknowledge::ALL_IN_FLIGHT, 0xFFFF_FFFF);
    assert_eq!(
        FrameAcknowledge::decode(&hex("ff ff ff ff")),
        Ok(FrameAcknowledge {
            frame_id: FrameAcknowledge::ALL_IN_FLIGHT
        })
    );
    assert_eq!(PDUTYPE2_FRAME_ACKNOWLEDGE, 56);
}

// ---- Suppress Output and Refresh Rect --------------------------------------------------------

#[test]
fn suppress_output() {
    // DERIVED: allowDisplayUpdates, three pad octets, then desktopRect only for ALLOW.
    assert_eq!(SuppressOutput::Suppress.encode(), hex("00 00 00 00"));
    let rect = InclusiveRect {
        left: 0,
        top: 0,
        right: 1023,
        bottom: 767,
    };
    let allow = SuppressOutput::Allow(rect);
    assert_eq!(allow.encode(), hex("01 00 00 00 00 00 00 00 ff 03 ff 02"));
    assert_eq!(SuppressOutput::decode(&allow.encode()), Ok(allow));
    assert_eq!(
        SuppressOutput::decode(&hex("00 aa bb cc")),
        Ok(SuppressOutput::Suppress)
    );
    // A rectangle after SUPPRESS MUST NOT be present; ALLOW without one is short.
    assert!(SuppressOutput::decode(&hex("00 00 00 00 00 00 00 00 00 00 00 00")).is_err());
    assert_eq!(
        SuppressOutput::decode(&hex("01 00 00 00")),
        Err(Error::Truncated)
    );
    assert_eq!(
        SuppressOutput::decode(&hex("02 00 00 00 00 00 00 00 00 00 00 00")),
        Err(Error::Invalid("allowDisplayUpdates"))
    );
}

#[test]
fn refresh_rect() {
    // DERIVED: numberOfAreas, three pad octets, then left/top/right/bottom per area, inclusive.
    let r = RefreshRect {
        areas: vec![
            InclusiveRect {
                left: 1,
                top: 2,
                right: 3,
                bottom: 4,
            },
            InclusiveRect {
                left: 10,
                top: 20,
                right: 30,
                bottom: 40,
            },
        ],
    };
    let wire = hex("02 00 00 00 01 00 02 00 03 00 04 00 0a 00 14 00 1e 00 28 00");
    assert_eq!(r.encode().unwrap(), wire);
    assert_eq!(RefreshRect::decode(&wire), Ok(r));
    assert_eq!(
        RefreshRect::decode(&hex("00 00 00 00")),
        Ok(RefreshRect::default())
    );
    // The count is checked before the rectangles are read.
    assert_eq!(
        RefreshRect::decode(&hex("ff 00 00 00 01 00")),
        Err(Error::Truncated)
    );
    assert!(RefreshRect::decode(&cat(&[&wire, &[0]])).is_err());
    let too_many = RefreshRect {
        areas: vec![
            InclusiveRect {
                left: 0,
                top: 0,
                right: 0,
                bottom: 0
            };
            256
        ],
    };
    assert_eq!(too_many.encode(), Err(Error::TooLong("refresh areas")));
}

// ---- Monitor Layout --------------------------------------------------------------------------

#[test]
fn monitor_layout() {
    // DERIVED: monitorCount then 20 octets per definition: left, top, right, bottom (signed,
    // inclusive corners), flags.
    let m = MonitorLayout {
        monitors: vec![
            MonitorDef {
                left: 0,
                top: 0,
                right: 1919,
                bottom: 1079,
                flags: TS_MONITOR_PRIMARY,
            },
            MonitorDef {
                left: -1280,
                top: 0,
                right: -1,
                bottom: 1023,
                flags: 0,
            },
        ],
    };
    let wire = hex("02 00 00 00
         00 00 00 00 00 00 00 00 7f 07 00 00 37 04 00 00 01 00 00 00
         00 fb ff ff 00 00 00 00 ff ff ff ff ff 03 00 00 00 00 00 00");
    assert_eq!(m.encode().unwrap(), wire);
    let back = MonitorLayout::decode(&wire).unwrap();
    assert_eq!(back, m);
    assert!(back.monitors[0].is_primary());
    assert!(!back.monitors[1].is_primary());
    // A count the buffer cannot satisfy is Truncated and allocates nothing.
    assert_eq!(
        MonitorLayout::decode(&hex("ff ff ff ff")),
        Err(Error::Truncated)
    );
    assert!(MonitorLayout::decode(&cat(&[&wire, &[0]])).is_err());
    assert_eq!(
        MonitorLayout::decode(&hex("00 00 00 00")),
        Ok(MonitorLayout::default())
    );
}

// ---- Save Session Info -----------------------------------------------------------------------

/// MS-RDPBCGR 4.3.1, decrypted: Share Control and Share Data Headers (18 octets).
const V2_HEADER: &str = "70 02 17 00 ea 03 ea 03 02 00 00 01 70 02 26 00 00 00";
/// 4.3.1 `infoType` through `cbUserName` (22 octets), as printed.
const V2_FIXED: &str = "01 00 00 00 01 00 12 00 00 00 02 00 00 00 0c 00 00 00 0e 00 00 00";
/// 4.3.1 `Domain` ("NTDEV") and `UserName` ("eltons"), as printed.
const V2_STRINGS: &str = "4e 00 54 00 44 00 45 00 56 00 00 00 \
                          65 00 6c 00 74 00 6f 00 6e 00 73 00 00 00";

fn spec_v2_pdu() -> Vec<u8> {
    cat(&[
        &hex(V2_HEADER),
        &hex(V2_FIXED),
        &zeros(558),
        &hex(V2_STRINGS),
    ])
}

#[test]
fn save_session_info_logon_v2_spec_dump() {
    let pdu = spec_v2_pdu();
    assert_eq!(pdu.len(), 0x270);
    let body = share_body(&pdu, PDUTYPE2_SAVE_SESSION_INFO);
    let info = SaveSessionInfo::decode(&body).unwrap();
    assert_eq!(
        info,
        SaveSessionInfo::LogonLong(LogonInfoV2 {
            session_id: 2,
            domain: utf16("NTDEV"),
            user_name: utf16("eltons"),
        })
    );
    // The dump's Size field is 0x12; encode reproduces the dump octet for octet.
    assert_eq!(info.encode().unwrap(), body);
    let SaveSessionInfo::LogonLong(v2) = info else {
        unreachable!()
    };
    assert_eq!(utf16_to_string_lossy(&v2.domain), "NTDEV");
    assert_eq!(utf16_to_string_lossy(&v2.user_name), "eltons");
}

#[test]
fn save_session_info_logon_v2_errors() {
    let body = share_body(&spec_v2_pdu(), PDUTYPE2_SAVE_SESSION_INFO);
    // The version must be 1.
    let mut bad = body.clone();
    bad[4] = 2;
    assert_eq!(
        SaveSessionInfo::decode(&bad),
        Err(Error::Invalid("logon info Version"))
    );
    // The Size field is not trusted: any value decodes.
    let mut sized = body.clone();
    sized[6..10].copy_from_slice(&0x240u32.to_le_bytes());
    assert!(SaveSessionInfo::decode(&sized).is_ok());
    // A string without its null terminator is refused.
    let mut unterminated = body.clone();
    let end = body.len() - 2;
    unterminated[end] = b'x';
    assert!(SaveSessionInfo::decode(&unterminated).is_err());
    // cbDomain beyond the buffer is Truncated, not an allocation.
    let mut huge = body.clone();
    huge[14..18].copy_from_slice(&0x7FFF_FFF0u32.to_le_bytes());
    assert_eq!(SaveSessionInfo::decode(&huge), Err(Error::Truncated));
    // Trailing octets are not part of the structure; zeros are tolerated (Windows Server 2025 sends 562 of them
    // after UserName, seen live), anything else is refused.
    assert_eq!(
        SaveSessionInfo::decode(&cat(&[&body, &zeros(562)])),
        SaveSessionInfo::decode(&body)
    );
    assert!(SaveSessionInfo::decode(&cat(&[&body, &[0, 1]])).is_err());
    assert!(SaveSessionInfo::decode(&cat(&[&body, &[1]])).is_err());
    // An odd size cannot be UTF-16.
    let mut odd = body.clone();
    odd[14] = 0x0d;
    assert!(SaveSessionInfo::decode(&odd).is_err());
}

#[test]
fn save_session_info_plain_notify_spec_dump() {
    // 4.3.2: infoType 2 and 576 octets of padding; PDU length 0x256.
    let pdu = cat(&[
        &hex("56 02 17 00 ea 03 ea 03 02 00 00 01 56 02 26 00 00 00"),
        &hex("02 00 00 00"),
        &zeros(576),
    ]);
    assert_eq!(pdu.len(), 0x256);
    let body = share_body(&pdu, PDUTYPE2_SAVE_SESSION_INFO);
    assert_eq!(
        SaveSessionInfo::decode(&body),
        Ok(SaveSessionInfo::PlainNotify)
    );
    assert_eq!(SaveSessionInfo::PlainNotify.encode().unwrap(), body);
    assert_eq!(
        SaveSessionInfo::decode(&body[..body.len() - 1]),
        Err(Error::Truncated)
    );
    assert!(SaveSessionInfo::decode(&cat(&[&body, &[0]])).is_err());
}

#[test]
fn save_session_info_extended_spec_dump() {
    // 4.3.3: infoType 3, Length 0x26, FieldsPresent 1, one 28-octet auto-reconnect packet,
    // 570 octets of padding; PDU length 0x276.
    let arc = "26 00 01 00 00 00 1c 00 00 00 1c 00 00 00 01 00 00 00 02 00 00 00 \
               a8 02 e7 25 e2 4c 82 b7 52 a5 53 50 34 98 a1 a8";
    let pdu = cat(&[
        &hex("76 02 17 00 ea 03 ea 03 02 00 00 01 76 02 26 00 00 00"),
        &hex("03 00 00 00"),
        &hex(arc),
        &zeros(570),
    ]);
    assert_eq!(pdu.len(), 0x276);
    let body = share_body(&pdu, PDUTYPE2_SAVE_SESSION_INFO);
    let info = SaveSessionInfo::decode(&body).unwrap();
    assert_eq!(
        info,
        SaveSessionInfo::Extended(LogonInfoExtended {
            auto_reconnect: Some(ArcScPrivatePacket {
                version: 1,
                logon_id: 2,
                arc_random_bits: [
                    0xa8, 0x02, 0xe7, 0x25, 0xe2, 0x4c, 0x82, 0xb7, 0x52, 0xa5, 0x53, 0x50, 0x34,
                    0x98, 0xa1, 0xa8
                ],
            }),
            logon_errors: None,
        })
    );
    assert_eq!(info.encode().unwrap(), body);
}

#[test]
fn save_session_info_extended_errors_and_both_fields() {
    // DERIVED: both fields, auto-reconnect first (fixed order), then the logon errors:
    // ErrorNotificationType ERROR_CODE_ACCESS_DENIED, data LOGON_FAILED_BAD_PASSWORD.
    let ex = SaveSessionInfo::Extended(LogonInfoExtended {
        auto_reconnect: Some(ArcScPrivatePacket {
            version: 1,
            logon_id: 9,
            arc_random_bits: [7; 16],
        }),
        logon_errors: Some(LogonErrorsInfo {
            error_notification_type: ERROR_CODE_ACCESS_DENIED,
            error_notification_data: 0,
        }),
    });
    let wire = ex.encode().unwrap();
    let head = hex("03 00 00 00 32 00 03 00 00 00 1c 00 00 00 1c 00 00 00 01 00 00 00 09 00 00 00");
    let tail = hex("08 00 00 00 ff ff ff ff 00 00 00 00");
    assert_eq!(&wire[..head.len()], &head[..]);
    assert_eq!(&wire[head.len()..head.len() + 16], &[7; 16]);
    assert_eq!(
        &wire[head.len() + 16..head.len() + 16 + tail.len()],
        &tail[..]
    );
    assert_eq!(wire.len(), 4 + 0x32 + 570);
    assert_eq!(SaveSessionInfo::decode(&wire), Ok(ex));
    // Length must match the fields that are present.
    let mut bad = wire.clone();
    bad[4] = 0x26;
    assert_eq!(
        SaveSessionInfo::decode(&bad),
        Err(Error::Invalid("logon extended Length"))
    );
    // An undefined FieldsPresent bit cannot be framed.
    let mut unknown = wire.clone();
    unknown[6] = 0x07;
    assert_eq!(
        SaveSessionInfo::decode(&unknown),
        Err(Error::Unsupported("logon extended FieldsPresent"))
    );
    // A cbLen other than 28 is refused.
    let mut cb = wire.clone();
    cb[14] = 0x1d;
    assert!(SaveSessionInfo::decode(&cb).is_err());
    assert_eq!(
        SaveSessionInfo::decode(&hex("09 00 00 00")),
        Err(Error::Unsupported("save session infoType"))
    );
}

#[test]
fn save_session_info_logon_v1() {
    // DERIVED: cbDomain, 52-octet Domain, cbUserName, 512-octet UserName, SessionId.
    let info = SaveSessionInfo::Logon(LogonInfoV1 {
        domain: utf16("CORP"),
        user_name: utf16("ann"),
        session_id: Some(3),
    });
    let wire = info.encode().unwrap();
    assert_eq!(wire.len(), 4 + 4 + 52 + 4 + 512 + 4);
    assert_eq!(&wire[..8], &hex("00 00 00 00 0a 00 00 00")[..]);
    assert_eq!(&wire[8..8 + 10], &hex("43 00 4f 00 52 00 50 00 00 00")[..]);
    assert!(wire[18..60].iter().all(|b| *b == 0));
    assert_eq!(&wire[60..64], &hex("08 00 00 00")[..]);
    assert_eq!(&wire[wire.len() - 4..], &hex("03 00 00 00")[..]);
    assert_eq!(SaveSessionInfo::decode(&wire), Ok(info));
    // Without SessionId (an RDP 4.0 server) the structure is 4 octets shorter.
    let short = SaveSessionInfo::Logon(LogonInfoV1 {
        domain: vec![],
        user_name: utf16("x"),
        session_id: None,
    });
    let w = short.encode().unwrap();
    assert_eq!(w.len(), 4 + 4 + 52 + 4 + 512);
    assert_eq!(SaveSessionInfo::decode(&w), Ok(short));
    // A domain of 26 code units does not fit with its terminator.
    let long = SaveSessionInfo::Logon(LogonInfoV1 {
        domain: vec![0x41; 26],
        user_name: vec![],
        session_id: None,
    });
    assert_eq!(long.encode(), Err(Error::TooLong("logon domain")));
    // cbDomain larger than the 52-octet field is refused.
    let mut bad = wire.clone();
    bad[4] = 54;
    assert!(SaveSessionInfo::decode(&bad).is_err());
}

// ---- Surface Commands ------------------------------------------------------------------------

#[test]
fn surface_commands_layouts() {
    // DERIVED from 2.2.9.2.1 and 2.2.9.2.1.1: cmdType, destLeft/Top/Right/Bottom, then
    // bpp, flags, reserved, codecID, width, height, bitmapDataLength, bitmapData.
    let set = SurfaceCommand::SetBits(SurfaceBits {
        dest_left: 10,
        dest_top: 20,
        dest_right: 14,
        dest_bottom: 22,
        bitmap: ExBitmapData {
            bpp: 32,
            codec_id: 3,
            width: 4,
            height: 2,
            header: None,
            data: vec![0xDE, 0xAD, 0xBE],
        },
    });
    let wire = hex("01 00 0a 00 14 00 0e 00 16 00  20 00 00 03 04 00 02 00 03 00 00 00 de ad be");
    assert_eq!(set.encode().unwrap(), wire);
    assert_eq!(SurfaceCommand::decode(&wire), Ok((set.clone(), &[][..])));

    // The stream variant has cmdType 6 and the same layout; the extended header sets flag 1
    // and sits between bitmapDataLength and bitmapData.
    let stream = SurfaceCommand::StreamBits(SurfaceBits {
        dest_left: 0,
        dest_top: 0,
        dest_right: 1,
        dest_bottom: 1,
        bitmap: ExBitmapData {
            bpp: 24,
            codec_id: 0,
            width: 1,
            height: 1,
            header: Some(ExBitmapHeader {
                high_unique_id: 1,
                low_unique_id: 2,
                tm_milliseconds: 3,
                tm_seconds: 4,
            }),
            data: vec![9],
        },
    });
    let wire2 = hex("06 00 00 00 00 00 01 00 01 00
         18 01 00 00 01 00 01 00 01 00 00 00
         01 00 00 00 02 00 00 00 03 00 00 00 00 00 00 00 04 00 00 00 00 00 00 00
         09");
    assert_eq!(stream.encode().unwrap(), wire2);
    assert_eq!(
        SurfaceCommand::decode(&wire2),
        Ok((stream.clone(), &[][..]))
    );

    // Frame markers: cmdType 4, frameAction, frameId.
    let begin = SurfaceCommand::FrameMarker {
        action: FrameAction::Begin,
        frame_id: 0x0102_0304,
    };
    let end = SurfaceCommand::FrameMarker {
        action: FrameAction::End,
        frame_id: 0x0102_0304,
    };
    assert_eq!(begin.encode().unwrap(), hex("04 00 00 00 04 03 02 01"));
    assert_eq!(end.encode().unwrap(), hex("04 00 01 00 04 03 02 01"));

    // An array of all four decodes in order and re-encodes identically.
    let all = vec![begin, set, stream, end];
    let bytes = SurfaceCommand::encode_all(&all).unwrap();
    assert_eq!(SurfaceCommand::decode_all(&bytes), Ok(all));
}

#[test]
fn surface_commands_errors() {
    assert_eq!(
        SurfaceCommand::decode_all(&hex("04 00 02 00 00 00 00 00")),
        Err(Error::Invalid("frameAction"))
    );
    assert_eq!(
        SurfaceCommand::decode_all(&hex("02 00 00 00")),
        Err(Error::Unsupported("surface command cmdType"))
    );
    assert_eq!(SurfaceCommand::decode_all(&[]), Ok(vec![]));
    // bitmapDataLength beyond the buffer.
    assert_eq!(
        SurfaceCommand::decode_all(&hex(
            "01 00 00 00 00 00 00 00 00 00  20 00 00 00 01 00 01 00 ff ff ff ff 00"
        )),
        Err(Error::Truncated)
    );
    // An undefined flag bit in TS_BITMAP_DATA_EX.
    assert_eq!(
        ExBitmapData::decode(&hex("20 02 00 00 01 00 01 00 00 00 00 00")),
        Err(Error::Invalid("TS_BITMAP_DATA_EX flags"))
    );
    // A header flag with no header octets.
    assert_eq!(
        ExBitmapData::decode(&hex("20 01 00 00 01 00 01 00 00 00 00 00")),
        Err(Error::Truncated)
    );
    assert!(ExBitmapData::decode(&hex("20 00 00 00 01 00 01 00 00 00 00 00 00")).is_err());
    // The reserved octet is ignored on decode.
    assert!(ExBitmapData::decode(&hex("20 00 ff 00 01 00 01 00 00 00 00 00")).is_ok());
}

// ---- nothing panics --------------------------------------------------------------------------

#[test]
fn truncations_and_garbage_never_panic() {
    let mut samples: Vec<Vec<u8>> = vec![
        spec_v2_pdu(),
        PointerUpdate::Color(color_pointer_3x3()).encode().unwrap(),
        SurfaceCommand::encode_all(&[SurfaceCommand::FrameMarker {
            action: FrameAction::End,
            frame_id: 1,
        }])
        .unwrap(),
        hex("02 00 00 00 01 00 02 00 03 00 04 00 0a 00 14 00 1e 00 28 00"),
    ];
    samples.push(vec![0xFF; 64]);
    for s in &samples {
        for n in 0..=s.len() {
            let t = &s[..n];
            let _ = PointerUpdate::decode(t);
            let _ = PointerUpdate::decode_fastpath(FASTPATH_UPDATETYPE_LARGE_POINTER, t);
            let _ = PointerUpdate::decode_fastpath(FASTPATH_UPDATETYPE_POINTER, t);
            let _ = SaveSessionInfo::decode(t);
            let _ = SurfaceCommand::decode_all(t);
            let _ = MonitorLayout::decode(t);
            let _ = RefreshRect::decode(t);
            let _ = SuppressOutput::decode(t);
            let _ = ExBitmapData::decode(t);
        }
    }
}

#[test]
fn pdu_type2_constants_match_the_table() {
    // 2.2.8.1.1.1.2 prints these in hex.
    assert_eq!(PDUTYPE2_UPDATE, 0x02);
    assert_eq!(PDUTYPE2_POINTER, 0x1B);
    assert_eq!(PDUTYPE2_REFRESH_RECT, 0x21);
    assert_eq!(PDUTYPE2_PLAY_SOUND, 0x22);
    assert_eq!(PDUTYPE2_SUPPRESS_OUTPUT, 0x23);
    assert_eq!(PDUTYPE2_SAVE_SESSION_INFO, 0x26);
    assert_eq!(PDUTYPE2_SET_KEYBOARD_INDICATORS, 0x29);
    assert_eq!(PDUTYPE2_SET_KEYBOARD_IME_STATUS, 0x2D);
    assert_eq!(PDUTYPE2_SET_ERROR_INFO, 0x2F);
    assert_eq!(PDUTYPE2_ARC_STATUS, 0x32);
    assert_eq!(PDUTYPE2_MONITOR_LAYOUT, 0x37);
}

/// The whole `errorInfo` table of 2.2.5.1.1, extracted mechanically from the page's table rows
/// (name and value) and compared with the constants; 120 rows.
const ERROR_INFO_TABLE: [(ErrorInfo, &str, u32); 120] = [
    (ErrorInfo::NONE, "ERRINFO_NONE", 0x0000_0000),
    (
        ErrorInfo::RPC_INITIATED_DISCONNECT,
        "ERRINFO_RPC_INITIATED_DISCONNECT",
        0x0000_0001,
    ),
    (
        ErrorInfo::RPC_INITIATED_LOGOFF,
        "ERRINFO_RPC_INITIATED_LOGOFF",
        0x0000_0002,
    ),
    (ErrorInfo::IDLE_TIMEOUT, "ERRINFO_IDLE_TIMEOUT", 0x0000_0003),
    (
        ErrorInfo::LOGON_TIMEOUT,
        "ERRINFO_LOGON_TIMEOUT",
        0x0000_0004,
    ),
    (
        ErrorInfo::DISCONNECTED_BY_OTHERCONNECTION,
        "ERRINFO_DISCONNECTED_BY_OTHERCONNECTION",
        0x0000_0005,
    ),
    (
        ErrorInfo::OUT_OF_MEMORY,
        "ERRINFO_OUT_OF_MEMORY",
        0x0000_0006,
    ),
    (
        ErrorInfo::SERVER_DENIED_CONNECTION,
        "ERRINFO_SERVER_DENIED_CONNECTION",
        0x0000_0007,
    ),
    (
        ErrorInfo::SERVER_INSUFFICIENT_PRIVILEGES,
        "ERRINFO_SERVER_INSUFFICIENT_PRIVILEGES",
        0x0000_0009,
    ),
    (
        ErrorInfo::SERVER_FRESH_CREDENTIALS_REQUIRED,
        "ERRINFO_SERVER_FRESH_CREDENTIALS_REQUIRED",
        0x0000_000a,
    ),
    (
        ErrorInfo::RPC_INITIATED_DISCONNECT_BYUSER,
        "ERRINFO_RPC_INITIATED_DISCONNECT_BYUSER",
        0x0000_000b,
    ),
    (
        ErrorInfo::LOGOFF_BY_USER,
        "ERRINFO_LOGOFF_BY_USER",
        0x0000_000c,
    ),
    (
        ErrorInfo::CLOSE_STACK_ON_DRIVER_NOT_READY,
        "ERRINFO_CLOSE_STACK_ON_DRIVER_NOT_READY",
        0x0000_000f,
    ),
    (
        ErrorInfo::SERVER_DWM_CRASH,
        "ERRINFO_SERVER_DWM_CRASH",
        0x0000_0010,
    ),
    (
        ErrorInfo::CLOSE_STACK_ON_DRIVER_FAILURE,
        "ERRINFO_CLOSE_STACK_ON_DRIVER_FAILURE",
        0x0000_0011,
    ),
    (
        ErrorInfo::CLOSE_STACK_ON_DRIVER_IFACE_FAILURE,
        "ERRINFO_CLOSE_STACK_ON_DRIVER_IFACE_FAILURE",
        0x0000_0012,
    ),
    (
        ErrorInfo::SERVER_WINLOGON_CRASH,
        "ERRINFO_SERVER_WINLOGON_CRASH",
        0x0000_0017,
    ),
    (
        ErrorInfo::SERVER_CSRSS_CRASH,
        "ERRINFO_SERVER_CSRSS_CRASH",
        0x0000_0018,
    ),
    (
        ErrorInfo::SERVER_SHUTDOWN,
        "ERRINFO_SERVER_SHUTDOWN",
        0x0000_0019,
    ),
    (
        ErrorInfo::SERVER_REBOOT,
        "ERRINFO_SERVER_REBOOT",
        0x0000_001a,
    ),
    (
        ErrorInfo::LICENSE_INTERNAL,
        "ERRINFO_LICENSE_INTERNAL",
        0x0000_0100,
    ),
    (
        ErrorInfo::LICENSE_NO_LICENSE_SERVER,
        "ERRINFO_LICENSE_NO_LICENSE_SERVER",
        0x0000_0101,
    ),
    (
        ErrorInfo::LICENSE_NO_LICENSE,
        "ERRINFO_LICENSE_NO_LICENSE",
        0x0000_0102,
    ),
    (
        ErrorInfo::LICENSE_BAD_CLIENT_MSG,
        "ERRINFO_LICENSE_BAD_CLIENT_MSG",
        0x0000_0103,
    ),
    (
        ErrorInfo::LICENSE_HWID_DOESNT_MATCH_LICENSE,
        "ERRINFO_LICENSE_HWID_DOESNT_MATCH_LICENSE",
        0x0000_0104,
    ),
    (
        ErrorInfo::LICENSE_BAD_CLIENT_LICENSE,
        "ERRINFO_LICENSE_BAD_CLIENT_LICENSE",
        0x0000_0105,
    ),
    (
        ErrorInfo::LICENSE_CANT_FINISH_PROTOCOL,
        "ERRINFO_LICENSE_CANT_FINISH_PROTOCOL",
        0x0000_0106,
    ),
    (
        ErrorInfo::LICENSE_CLIENT_ENDED_PROTOCOL,
        "ERRINFO_LICENSE_CLIENT_ENDED_PROTOCOL",
        0x0000_0107,
    ),
    (
        ErrorInfo::LICENSE_BAD_CLIENT_ENCRYPTION,
        "ERRINFO_LICENSE_BAD_CLIENT_ENCRYPTION",
        0x0000_0108,
    ),
    (
        ErrorInfo::LICENSE_CANT_UPGRADE_LICENSE,
        "ERRINFO_LICENSE_CANT_UPGRADE_LICENSE",
        0x0000_0109,
    ),
    (
        ErrorInfo::LICENSE_NO_REMOTE_CONNECTIONS,
        "ERRINFO_LICENSE_NO_REMOTE_CONNECTIONS",
        0x0000_010a,
    ),
    (
        ErrorInfo::CB_DESTINATION_NOT_FOUND,
        "ERRINFO_CB_DESTINATION_NOT_FOUND",
        0x0000_0400,
    ),
    (
        ErrorInfo::CB_LOADING_DESTINATION,
        "ERRINFO_CB_LOADING_DESTINATION",
        0x0000_0402,
    ),
    (
        ErrorInfo::CB_REDIRECTING_TO_DESTINATION,
        "ERRINFO_CB_REDIRECTING_TO_DESTINATION",
        0x0000_0404,
    ),
    (
        ErrorInfo::CB_SESSION_ONLINE_VM_WAKE,
        "ERRINFO_CB_SESSION_ONLINE_VM_WAKE",
        0x0000_0405,
    ),
    (
        ErrorInfo::CB_SESSION_ONLINE_VM_BOOT,
        "ERRINFO_CB_SESSION_ONLINE_VM_BOOT",
        0x0000_0406,
    ),
    (
        ErrorInfo::CB_SESSION_ONLINE_VM_NO_DNS,
        "ERRINFO_CB_SESSION_ONLINE_VM_NO_DNS",
        0x0000_0407,
    ),
    (
        ErrorInfo::CB_DESTINATION_POOL_NOT_FREE,
        "ERRINFO_CB_DESTINATION_POOL_NOT_FREE",
        0x0000_0408,
    ),
    (
        ErrorInfo::CB_CONNECTION_CANCELLED,
        "ERRINFO_CB_CONNECTION_CANCELLED",
        0x0000_0409,
    ),
    (
        ErrorInfo::CB_CONNECTION_ERROR_INVALID_SETTINGS,
        "ERRINFO_CB_CONNECTION_ERROR_INVALID_SETTINGS",
        0x0000_0410,
    ),
    (
        ErrorInfo::CB_SESSION_ONLINE_VM_BOOT_TIMEOUT,
        "ERRINFO_CB_SESSION_ONLINE_VM_BOOT_TIMEOUT",
        0x0000_0411,
    ),
    (
        ErrorInfo::CB_SESSION_ONLINE_VM_SESSMON_FAILED,
        "ERRINFO_CB_SESSION_ONLINE_VM_SESSMON_FAILED",
        0x0000_0412,
    ),
    (
        ErrorInfo::UNKNOWNPDUTYPE2,
        "ERRINFO_UNKNOWNPDUTYPE2",
        0x0000_10c9,
    ),
    (
        ErrorInfo::UNKNOWNPDUTYPE,
        "ERRINFO_UNKNOWNPDUTYPE",
        0x0000_10ca,
    ),
    (
        ErrorInfo::DATAPDUSEQUENCE,
        "ERRINFO_DATAPDUSEQUENCE",
        0x0000_10cb,
    ),
    (
        ErrorInfo::CONTROLPDUSEQUENCE,
        "ERRINFO_CONTROLPDUSEQUENCE",
        0x0000_10cd,
    ),
    (
        ErrorInfo::INVALIDCONTROLPDUACTION,
        "ERRINFO_INVALIDCONTROLPDUACTION",
        0x0000_10ce,
    ),
    (
        ErrorInfo::INVALIDINPUTPDUTYPE,
        "ERRINFO_INVALIDINPUTPDUTYPE",
        0x0000_10cf,
    ),
    (
        ErrorInfo::INVALIDINPUTPDUMOUSE,
        "ERRINFO_INVALIDINPUTPDUMOUSE",
        0x0000_10d0,
    ),
    (
        ErrorInfo::INVALIDREFRESHRECTPDU,
        "ERRINFO_INVALIDREFRESHRECTPDU",
        0x0000_10d1,
    ),
    (
        ErrorInfo::CREATEUSERDATAFAILED,
        "ERRINFO_CREATEUSERDATAFAILED",
        0x0000_10d2,
    ),
    (
        ErrorInfo::CONNECTFAILED,
        "ERRINFO_CONNECTFAILED",
        0x0000_10d3,
    ),
    (
        ErrorInfo::CONFIRMACTIVEWRONGSHAREID,
        "ERRINFO_CONFIRMACTIVEWRONGSHAREID",
        0x0000_10d4,
    ),
    (
        ErrorInfo::CONFIRMACTIVEWRONGORIGINATOR,
        "ERRINFO_CONFIRMACTIVEWRONGORIGINATOR",
        0x0000_10d5,
    ),
    (
        ErrorInfo::PERSISTENTKEYPDUBADLENGTH,
        "ERRINFO_PERSISTENTKEYPDUBADLENGTH",
        0x0000_10da,
    ),
    (
        ErrorInfo::PERSISTENTKEYPDUILLEGALFIRST,
        "ERRINFO_PERSISTENTKEYPDUILLEGALFIRST",
        0x0000_10db,
    ),
    (
        ErrorInfo::PERSISTENTKEYPDUTOOMANYTOTALKEYS,
        "ERRINFO_PERSISTENTKEYPDUTOOMANYTOTALKEYS",
        0x0000_10dc,
    ),
    (
        ErrorInfo::PERSISTENTKEYPDUTOOMANYCACHEKEYS,
        "ERRINFO_PERSISTENTKEYPDUTOOMANYCACHEKEYS",
        0x0000_10dd,
    ),
    (
        ErrorInfo::INPUTPDUBADLENGTH,
        "ERRINFO_INPUTPDUBADLENGTH",
        0x0000_10de,
    ),
    (
        ErrorInfo::BITMAPCACHEERRORPDUBADLENGTH,
        "ERRINFO_BITMAPCACHEERRORPDUBADLENGTH",
        0x0000_10df,
    ),
    (
        ErrorInfo::SECURITYDATATOOSHORT,
        "ERRINFO_SECURITYDATATOOSHORT",
        0x0000_10e0,
    ),
    (
        ErrorInfo::VCHANNELDATATOOSHORT,
        "ERRINFO_VCHANNELDATATOOSHORT",
        0x0000_10e1,
    ),
    (
        ErrorInfo::SHAREDATATOOSHORT,
        "ERRINFO_SHAREDATATOOSHORT",
        0x0000_10e2,
    ),
    (
        ErrorInfo::BADSUPRESSOUTPUTPDU,
        "ERRINFO_BADSUPRESSOUTPUTPDU",
        0x0000_10e3,
    ),
    (
        ErrorInfo::CONFIRMACTIVEPDUTOOSHORT,
        "ERRINFO_CONFIRMACTIVEPDUTOOSHORT",
        0x0000_10e5,
    ),
    (
        ErrorInfo::CAPABILITYSETTOOSMALL,
        "ERRINFO_CAPABILITYSETTOOSMALL",
        0x0000_10e7,
    ),
    (
        ErrorInfo::CAPABILITYSETTOOLARGE,
        "ERRINFO_CAPABILITYSETTOOLARGE",
        0x0000_10e8,
    ),
    (
        ErrorInfo::NOCURSORCACHE,
        "ERRINFO_NOCURSORCACHE",
        0x0000_10e9,
    ),
    (
        ErrorInfo::BADCAPABILITIES,
        "ERRINFO_BADCAPABILITIES",
        0x0000_10ea,
    ),
    (
        ErrorInfo::VIRTUALCHANNELDECOMPRESSIONERR,
        "ERRINFO_VIRTUALCHANNELDECOMPRESSIONERR",
        0x0000_10ec,
    ),
    (
        ErrorInfo::INVALIDVCCOMPRESSIONTYPE,
        "ERRINFO_INVALIDVCCOMPRESSIONTYPE",
        0x0000_10ed,
    ),
    (
        ErrorInfo::INVALIDCHANNELID,
        "ERRINFO_INVALIDCHANNELID",
        0x0000_10ef,
    ),
    (
        ErrorInfo::VCHANNELSTOOMANY,
        "ERRINFO_VCHANNELSTOOMANY",
        0x0000_10f0,
    ),
    (
        ErrorInfo::REMOTEAPPSNOTENABLED,
        "ERRINFO_REMOTEAPPSNOTENABLED",
        0x0000_10f3,
    ),
    (
        ErrorInfo::CACHECAPNOTSET,
        "ERRINFO_CACHECAPNOTSET",
        0x0000_10f4,
    ),
    (
        ErrorInfo::BITMAPCACHEERRORPDUBADLENGTH2,
        "ERRINFO_BITMAPCACHEERRORPDUBADLENGTH2",
        0x0000_10f5,
    ),
    (
        ErrorInfo::OFFSCRCACHEERRORPDUBADLENGTH,
        "ERRINFO_OFFSCRCACHEERRORPDUBADLENGTH",
        0x0000_10f6,
    ),
    (
        ErrorInfo::DNGCACHEERRORPDUBADLENGTH,
        "ERRINFO_DNGCACHEERRORPDUBADLENGTH",
        0x0000_10f7,
    ),
    (
        ErrorInfo::GDIPLUSPDUBADLENGTH,
        "ERRINFO_GDIPLUSPDUBADLENGTH",
        0x0000_10f8,
    ),
    (
        ErrorInfo::SECURITYDATATOOSHORT2,
        "ERRINFO_SECURITYDATATOOSHORT2",
        0x0000_1111,
    ),
    (
        ErrorInfo::SECURITYDATATOOSHORT3,
        "ERRINFO_SECURITYDATATOOSHORT3",
        0x0000_1112,
    ),
    (
        ErrorInfo::SECURITYDATATOOSHORT4,
        "ERRINFO_SECURITYDATATOOSHORT4",
        0x0000_1113,
    ),
    (
        ErrorInfo::SECURITYDATATOOSHORT5,
        "ERRINFO_SECURITYDATATOOSHORT5",
        0x0000_1114,
    ),
    (
        ErrorInfo::SECURITYDATATOOSHORT6,
        "ERRINFO_SECURITYDATATOOSHORT6",
        0x0000_1115,
    ),
    (
        ErrorInfo::SECURITYDATATOOSHORT7,
        "ERRINFO_SECURITYDATATOOSHORT7",
        0x0000_1116,
    ),
    (
        ErrorInfo::SECURITYDATATOOSHORT8,
        "ERRINFO_SECURITYDATATOOSHORT8",
        0x0000_1117,
    ),
    (
        ErrorInfo::SECURITYDATATOOSHORT9,
        "ERRINFO_SECURITYDATATOOSHORT9",
        0x0000_1118,
    ),
    (
        ErrorInfo::SECURITYDATATOOSHORT10,
        "ERRINFO_SECURITYDATATOOSHORT10",
        0x0000_1119,
    ),
    (
        ErrorInfo::SECURITYDATATOOSHORT11,
        "ERRINFO_SECURITYDATATOOSHORT11",
        0x0000_111a,
    ),
    (
        ErrorInfo::SECURITYDATATOOSHORT12,
        "ERRINFO_SECURITYDATATOOSHORT12",
        0x0000_111b,
    ),
    (
        ErrorInfo::SECURITYDATATOOSHORT13,
        "ERRINFO_SECURITYDATATOOSHORT13",
        0x0000_111c,
    ),
    (
        ErrorInfo::SECURITYDATATOOSHORT14,
        "ERRINFO_SECURITYDATATOOSHORT14",
        0x0000_111d,
    ),
    (
        ErrorInfo::SECURITYDATATOOSHORT15,
        "ERRINFO_SECURITYDATATOOSHORT15",
        0x0000_111e,
    ),
    (
        ErrorInfo::SECURITYDATATOOSHORT16,
        "ERRINFO_SECURITYDATATOOSHORT16",
        0x0000_111f,
    ),
    (
        ErrorInfo::SECURITYDATATOOSHORT17,
        "ERRINFO_SECURITYDATATOOSHORT17",
        0x0000_1120,
    ),
    (
        ErrorInfo::SECURITYDATATOOSHORT18,
        "ERRINFO_SECURITYDATATOOSHORT18",
        0x0000_1121,
    ),
    (
        ErrorInfo::SECURITYDATATOOSHORT19,
        "ERRINFO_SECURITYDATATOOSHORT19",
        0x0000_1122,
    ),
    (
        ErrorInfo::SECURITYDATATOOSHORT20,
        "ERRINFO_SECURITYDATATOOSHORT20",
        0x0000_1123,
    ),
    (
        ErrorInfo::SECURITYDATATOOSHORT21,
        "ERRINFO_SECURITYDATATOOSHORT21",
        0x0000_1124,
    ),
    (
        ErrorInfo::SECURITYDATATOOSHORT22,
        "ERRINFO_SECURITYDATATOOSHORT22",
        0x0000_1125,
    ),
    (
        ErrorInfo::SECURITYDATATOOSHORT23,
        "ERRINFO_SECURITYDATATOOSHORT23",
        0x0000_1126,
    ),
    (
        ErrorInfo::BADMONITORDATA,
        "ERRINFO_BADMONITORDATA",
        0x0000_1129,
    ),
    (
        ErrorInfo::VCDECOMPRESSEDREASSEMBLEFAILED,
        "ERRINFO_VCDECOMPRESSEDREASSEMBLEFAILED",
        0x0000_112a,
    ),
    (
        ErrorInfo::VCDATATOOLONG,
        "ERRINFO_VCDATATOOLONG",
        0x0000_112b,
    ),
    (
        ErrorInfo::BAD_FRAME_ACK_DATA,
        "ERRINFO_BAD_FRAME_ACK_DATA",
        0x0000_112c,
    ),
    (
        ErrorInfo::GRAPHICSMODENOTSUPPORTED,
        "ERRINFO_GRAPHICSMODENOTSUPPORTED",
        0x0000_112d,
    ),
    (
        ErrorInfo::GRAPHICSSUBSYSTEMRESETFAILED,
        "ERRINFO_GRAPHICSSUBSYSTEMRESETFAILED",
        0x0000_112e,
    ),
    (
        ErrorInfo::GRAPHICSSUBSYSTEMFAILED,
        "ERRINFO_GRAPHICSSUBSYSTEMFAILED",
        0x0000_112f,
    ),
    (
        ErrorInfo::TIMEZONEKEYNAMELENGTHTOOSHORT,
        "ERRINFO_TIMEZONEKEYNAMELENGTHTOOSHORT",
        0x0000_1130,
    ),
    (
        ErrorInfo::TIMEZONEKEYNAMELENGTHTOOLONG,
        "ERRINFO_TIMEZONEKEYNAMELENGTHTOOLONG",
        0x0000_1131,
    ),
    (
        ErrorInfo::DYNAMICDSTDISABLEDFIELDMISSING,
        "ERRINFO_DYNAMICDSTDISABLEDFIELDMISSING",
        0x0000_1132,
    ),
    (
        ErrorInfo::VCDECODINGERROR,
        "ERRINFO_VCDECODINGERROR",
        0x0000_1133,
    ),
    (
        ErrorInfo::VIRTUALDESKTOPTOOLARGE,
        "ERRINFO_VIRTUALDESKTOPTOOLARGE",
        0x0000_1134,
    ),
    (
        ErrorInfo::MONITORGEOMETRYVALIDATIONFAILED,
        "ERRINFO_MONITORGEOMETRYVALIDATIONFAILED",
        0x0000_1135,
    ),
    (
        ErrorInfo::INVALIDMONITORCOUNT,
        "ERRINFO_INVALIDMONITORCOUNT",
        0x0000_1136,
    ),
    (
        ErrorInfo::UPDATESESSIONKEYFAILED,
        "ERRINFO_UPDATESESSIONKEYFAILED",
        0x0000_1191,
    ),
    (
        ErrorInfo::DECRYPTFAILED,
        "ERRINFO_DECRYPTFAILED",
        0x0000_1192,
    ),
    (
        ErrorInfo::ENCRYPTFAILED,
        "ERRINFO_ENCRYPTFAILED",
        0x0000_1193,
    ),
    (
        ErrorInfo::ENCPKGMISMATCH,
        "ERRINFO_ENCPKGMISMATCH",
        0x0000_1194,
    ),
    (
        ErrorInfo::DECRYPTFAILED2,
        "ERRINFO_DECRYPTFAILED2",
        0x0000_1195,
    ),
];

#[test]
fn error_info_full_table_is_pinned() {
    for (code, name, value) in ERROR_INFO_TABLE {
        assert_eq!(code.0, value, "{name}");
        assert_eq!(code.name(), Some(name));
        assert_eq!(ErrorInfo::decode(&value.to_le_bytes()), Ok(code));
    }
    // No two rows share a value, and no other value in the range the table spans is named.
    let mut values: Vec<u32> = ERROR_INFO_TABLE.iter().map(|r| r.2).collect();
    values.sort_unstable();
    values.dedup();
    assert_eq!(values.len(), 120);
    let named = (0u32..0x2000)
        .filter(|v| ErrorInfo(*v).name().is_some())
        .count();
    assert_eq!(named, 120);
    // Two rows (SECURITYDATATOOSHORT7 and 17) carry the same description in the page; they are
    // still two codes with two names.
    assert_eq!(
        ErrorInfo(0x1116).name(),
        Some("ERRINFO_SECURITYDATATOOSHORT7")
    );
    assert_eq!(
        ErrorInfo(0x1120).name(),
        Some("ERRINFO_SECURITYDATATOOSHORT17")
    );
    assert_ne!(
        ErrorInfo::SECURITYDATATOOSHORT7,
        ErrorInfo::SECURITYDATATOOSHORT17
    );
    // Gaps the page leaves (0x8, 0xD, 0xE, 0x13 to 0x16) stay unnamed.
    for gap in [0x08, 0x0D, 0x0E, 0x13, 0x14, 0x15, 0x16] {
        assert_eq!(ErrorInfo(gap).name(), None);
    }
}
