//! Row `rdp.input`: slow-path and fast-path client input events (MS-RDPBCGR 2.2.8.1.1.3.1,
//! 2.2.8.1.2.2).

use rdpkit::Error;
use rdpkit::input::{
    FastPathEvent, InputEvent, InputPduData, KBDFLAGS_EXTENDED, KBDFLAGS_RELEASE, KeyboardEvent,
    PTRFLAGS_BUTTON1, PTRFLAGS_DOWN, PTRFLAGS_MOVE, PTRFLAGS_WHEEL, PTRFLAGS_WHEEL_NEGATIVE,
    PTRXFLAGS_BUTTON2, PTRXFLAGS_DOWN, PointerEvent, SlowPathEvent, TS_SYNC_CAPS_LOCK,
    TS_SYNC_NUM_LOCK, UnicodeKeyboardEvent, decode_fast_path_events, encode_fast_path_events,
};

fn sample_slow() -> InputPduData {
    InputPduData {
        events: vec![
            SlowPathEvent {
                event_time: 0,
                event: InputEvent::Sync(TS_SYNC_NUM_LOCK | TS_SYNC_CAPS_LOCK),
            },
            SlowPathEvent {
                event_time: 1,
                event: InputEvent::Scancode(KeyboardEvent {
                    flags: KBDFLAGS_EXTENDED | KBDFLAGS_RELEASE,
                    key_code: 0x4D,
                }),
            },
            SlowPathEvent {
                event_time: 2,
                event: InputEvent::Unicode(UnicodeKeyboardEvent {
                    flags: 0,
                    unicode_code: 0x20AC,
                }),
            },
            SlowPathEvent {
                event_time: 3,
                event: InputEvent::Mouse(PointerEvent {
                    flags: PTRFLAGS_DOWN | PTRFLAGS_BUTTON1,
                    x: 683,
                    y: 367,
                }),
            },
            SlowPathEvent {
                event_time: 4,
                event: InputEvent::MouseX(PointerEvent {
                    flags: PTRXFLAGS_DOWN | PTRXFLAGS_BUTTON2,
                    x: 1,
                    y: 2,
                }),
            },
        ],
    }
}

#[test]
fn key_and_pointer_events_encode() {
    // Byte layout from the field tables, little-endian per MS-RDPBCGR 2.2.
    let pdu = InputPduData {
        events: vec![
            SlowPathEvent {
                event_time: 0x0403_0201,
                event: InputEvent::Scancode(KeyboardEvent {
                    flags: KBDFLAGS_RELEASE,
                    key_code: 0x1E,
                }),
            },
            SlowPathEvent {
                event_time: 0,
                event: InputEvent::Mouse(PointerEvent {
                    flags: PTRFLAGS_MOVE,
                    x: 0x02AB,
                    y: 0x016F,
                }),
            },
        ],
    };
    let bytes = pdu.encode().unwrap();
    assert_eq!(
        bytes,
        [
            0x02, 0x00, 0x00, 0x00, // numEvents, pad
            0x01, 0x02, 0x03, 0x04, 0x04, 0x00, 0x00, 0x80, 0x1E, 0x00, 0x00,
            0x00, // scancode
            0x00, 0x00, 0x00, 0x00, 0x01, 0x80, 0x00, 0x08, 0xAB, 0x02, 0x6F, 0x01, // mouse
        ]
    );
    assert_eq!(InputPduData::decode(&bytes).unwrap(), pdu);
}

#[test]
fn slow_path_round_trip_all_kinds() {
    let pdu = sample_slow();
    let bytes = pdu.encode().unwrap();
    assert_eq!(bytes.len(), 4 + 5 * 12);
    assert_eq!(InputPduData::decode(&bytes).unwrap(), pdu);
}

#[test]
fn slow_path_empty_list() {
    let bytes = InputPduData::default().encode().unwrap();
    assert_eq!(bytes, [0, 0, 0, 0]);
    assert_eq!(
        InputPduData::decode(&bytes).unwrap(),
        InputPduData::default()
    );
}

#[test]
fn slow_path_padding_is_ignored() {
    let mut bytes = sample_slow().encode().unwrap();
    bytes[2] = 0xFF; // pad2Octets of the header
    bytes[4 + 10] = 0xAA; // pad of the sync event is its first two data octets
    assert!(InputPduData::decode(&bytes).is_ok());
}

#[test]
fn slow_path_truncated_event() {
    let bytes = sample_slow().encode().unwrap();
    assert_eq!(
        InputPduData::decode(&bytes[..bytes.len() - 1]),
        Err(Error::Truncated)
    );
    assert_eq!(InputPduData::decode(&bytes[..3]), Err(Error::Truncated));
}

#[test]
fn slow_path_length_mismatch() {
    let mut bytes = sample_slow().encode().unwrap();
    bytes.push(0);
    assert!(matches!(
        InputPduData::decode(&bytes),
        Err(Error::Invalid(_))
    ));
    // numEvents larger than what is present.
    let mut short = sample_slow().encode().unwrap();
    short[0] = 9;
    assert_eq!(InputPduData::decode(&short), Err(Error::Truncated));
}

#[test]
fn slow_path_unknown_and_unsupported_types() {
    let mut bytes = InputPduData {
        events: vec![SlowPathEvent {
            event_time: 0,
            event: InputEvent::Sync(0),
        }],
    }
    .encode()
    .unwrap();
    bytes[8] = 0x07; // messageType 0x0007 is not defined
    assert!(matches!(
        InputPduData::decode(&bytes),
        Err(Error::Invalid(_))
    ));
    bytes[8] = 0x02; // INPUT_EVENT_UNUSED, not decoded
    assert!(matches!(
        InputPduData::decode(&bytes),
        Err(Error::Unsupported(_))
    ));
    bytes[8] = 0x04;
    bytes[9] = 0x80; // INPUT_EVENT_MOUSEREL 0x8004, not decoded
    assert!(matches!(
        InputPduData::decode(&bytes),
        Err(Error::Unsupported(_))
    ));
}

#[test]
fn fast_path_annotated_mouse_move() {
    // MS-RDPBCGR 4.7: decrypted fpInputEvents of the annotated Fast-Path Input Event PDU.
    let dump = [0x20, 0x00, 0x08, 0xAB, 0x02, 0x6F, 0x01];
    let events = decode_fast_path_events(&dump, 1).unwrap();
    assert_eq!(
        events,
        [FastPathEvent::Mouse(PointerEvent {
            flags: PTRFLAGS_MOVE,
            x: 683,
            y: 367,
        })]
    );
    assert_eq!(encode_fast_path_events(&events).unwrap(), dump);
}

#[test]
fn fast_path_round_trip_all_kinds() {
    let events = [
        FastPathEvent::Scancode {
            flags: 0x01 | 0x02,
            key_code: 0x1D,
        },
        FastPathEvent::Unicode {
            flags: 0x01,
            unicode_code: 0x20AC,
        },
        FastPathEvent::Mouse(PointerEvent {
            flags: PTRFLAGS_WHEEL | PTRFLAGS_WHEEL_NEGATIVE | 0x78,
            x: 0,
            y: 0,
        }),
        FastPathEvent::MouseX(PointerEvent {
            flags: PTRXFLAGS_DOWN | PTRXFLAGS_BUTTON2,
            x: 10,
            y: 20,
        }),
        FastPathEvent::Sync { toggle_flags: 0x06 },
    ];
    let bytes = encode_fast_path_events(&events).unwrap();
    assert_eq!(
        bytes,
        [
            0x03, 0x1D, // scancode, release|extended
            0x81, 0xAC, 0x20, // unicode
            0x20, 0x78, 0x03, 0x00, 0x00, 0x00, 0x00, // mouse wheel
            0x40, 0x02, 0x80, 0x0A, 0x00, 0x14, 0x00, // mousex
            0x66, // sync, code 3 in the top bits
        ]
    );
    assert_eq!(decode_fast_path_events(&bytes, 5).unwrap(), events);
}

#[test]
fn fast_path_negative_cases() {
    // Truncated events.
    assert_eq!(
        decode_fast_path_events(&[0x20, 0, 8, 0xAB], 1),
        Err(Error::Truncated)
    );
    assert_eq!(decode_fast_path_events(&[0x00], 1), Err(Error::Truncated));
    assert_eq!(
        decode_fast_path_events(&[0x80, 0x01], 1),
        Err(Error::Truncated)
    );
    assert_eq!(decode_fast_path_events(&[], 1), Err(Error::Truncated));
    // Count larger than the data.
    assert_eq!(decode_fast_path_events(&[0x66], 2), Err(Error::Truncated));
    // Unknown event code 7.
    assert!(matches!(
        decode_fast_path_events(&[0xE0], 1),
        Err(Error::Invalid(_))
    ));
    // Not decoded: relative mouse (5) and QoE timestamp (6).
    assert!(matches!(
        decode_fast_path_events(&[0xA0], 1),
        Err(Error::Unsupported(_))
    ));
    assert!(matches!(
        decode_fast_path_events(&[0xC0], 1),
        Err(Error::Unsupported(_))
    ));
    // Length mismatch: trailing octets.
    assert!(matches!(
        decode_fast_path_events(&[0x66, 0x00], 1),
        Err(Error::Invalid(_))
    ));
    // Mouse header flags must be zero.
    assert!(matches!(
        decode_fast_path_events(&[0x21, 0, 8, 0, 0, 0, 0], 1),
        Err(Error::Invalid(_))
    ));
    // Flags wider than five bits cannot be encoded.
    assert!(matches!(
        encode_fast_path_events(&[FastPathEvent::Sync { toggle_flags: 0x20 }]),
        Err(Error::Invalid(_))
    ));
}
