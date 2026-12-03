//! Row `rdp.input.relative_qoe`: the relative mouse event on both paths and the fast-path `QoE`
//! timestamp event (MS-RDPBCGR 2.2.8.1.1.3.1.1.7, 2.2.8.1.2.2.6, 2.2.8.1.2.2.7), with the Input Capability Set gates
//! of 2.2.7.1.6. Section 4 prints no vector for either event; the bytes are derived from the field tables.

use rdpkit::Error;
use rdpkit::caps::{INPUT_FLAG_MOUSE_RELATIVE, INPUT_FLAG_QOE_TIMESTAMPS, INPUT_FLAG_SCANCODES};
use rdpkit::input::{
    FastPathEvent, InputEvent, InputPduData, PTRFLAGS_BUTTON1, PTRFLAGS_BUTTON3, PTRFLAGS_DOWN,
    PTRFLAGS_MOVE, PTRFLAGS_WHEEL, PTRXFLAGS_BUTTON2, RELATIVE_MOUSE_MIN_VERSION,
    RelativePointerEvent, SlowPathEvent, decode_fast_path_events, encode_fast_path_events,
    relative_mouse_allowed,
};

fn rel(flags: u16, x: i16, y: i16) -> RelativePointerEvent {
    RelativePointerEvent {
        flags,
        x_delta: x,
        y_delta: y,
    }
}

#[test]
fn relative_mouse_and_qoe_timestamp_events() {
    // Slow path: eventTime, messageType 0x8004, pointerFlags, xDelta, yDelta (signed).
    let pdu = InputPduData {
        events: vec![SlowPathEvent {
            event_time: 0x0403_0201,
            event: InputEvent::MouseRelative(rel(PTRFLAGS_MOVE, -3, 258)),
        }],
    };
    let bytes = pdu.encode().unwrap();
    assert_eq!(
        bytes,
        [
            0x01, 0x00, 0x00, 0x00, // numEvents, pad
            0x01, 0x02, 0x03, 0x04, // eventTime
            0x04, 0x80, // INPUT_EVENT_MOUSEREL
            0x00, 0x08, // PTRFLAGS_MOVE
            0xFD, 0xFF, // -3
            0x02, 0x01, // 258
        ]
    );
    assert_eq!(InputPduData::decode(&bytes).unwrap(), pdu);

    // Fast path: header 0xA0 (code 5, flags 0), pointerFlags, xDelta, yDelta.
    let events = [
        FastPathEvent::MouseRelative(rel(PTRFLAGS_DOWN | PTRFLAGS_BUTTON1, 0, 0)),
        FastPathEvent::MouseRelative(rel(PTRFLAGS_MOVE, i16::MIN, i16::MAX)),
        FastPathEvent::QoeTimestamp(0xDEAD_BEEF),
    ];
    let bytes = encode_fast_path_events(&events).unwrap();
    assert_eq!(
        bytes,
        [
            0xA0, 0x00, 0x90, 0x00, 0x00, 0x00, 0x00, //
            0xA0, 0x00, 0x08, 0x00, 0x80, 0xFF, 0x7F, //
            0xC0, 0xEF, 0xBE, 0xAD, 0xDE,
        ]
    );
    assert_eq!(decode_fast_path_events(&bytes, 3).unwrap(), events);
}

#[test]
fn relative_mouse_flag_rules() {
    // Extended buttons are legal; wheel and unknown bits are not; a press needs a button.
    for ok in [
        PTRFLAGS_DOWN | PTRXFLAGS_BUTTON2,
        PTRFLAGS_BUTTON3 | PTRFLAGS_MOVE,
        0,
    ] {
        let e = FastPathEvent::MouseRelative(rel(ok, 1, 1));
        let b = encode_fast_path_events(&[e]).unwrap();
        assert_eq!(decode_fast_path_events(&b, 1).unwrap(), [e]);
    }
    for bad in [
        PTRFLAGS_WHEEL,
        PTRFLAGS_DOWN,
        0x0004,
        PTRFLAGS_MOVE | 0x0008,
    ] {
        assert!(matches!(
            encode_fast_path_events(&[FastPathEvent::MouseRelative(rel(bad, 0, 0))]),
            Err(Error::Invalid(_))
        ));
        let b = [0xA0, bad.to_le_bytes()[0], bad.to_le_bytes()[1], 0, 0, 0, 0];
        assert!(matches!(
            decode_fast_path_events(&b, 1),
            Err(Error::Invalid(_))
        ));
        let pdu = InputPduData {
            events: vec![SlowPathEvent {
                event_time: 0,
                event: InputEvent::MouseRelative(rel(bad, 0, 0)),
            }],
        };
        assert!(pdu.encode().is_err());
        let mut raw = InputPduData {
            events: vec![SlowPathEvent {
                event_time: 0,
                event: InputEvent::MouseRelative(rel(0, 0, 0)),
            }],
        }
        .encode()
        .unwrap();
        raw[10..12].copy_from_slice(&bad.to_le_bytes());
        assert!(matches!(InputPduData::decode(&raw), Err(Error::Invalid(_))));
    }
}

#[test]
fn fast_path_relative_and_qoe_framing() {
    // Truncation, nonzero header flags, and trailing data.
    assert_eq!(
        decode_fast_path_events(&[0xA0, 0, 0, 0, 0, 0], 1),
        Err(Error::Truncated)
    );
    assert_eq!(
        decode_fast_path_events(&[0xC0, 1, 2, 3], 1),
        Err(Error::Truncated)
    );
    assert!(matches!(
        decode_fast_path_events(&[0xA1, 0, 0, 0, 0, 0, 0], 1),
        Err(Error::Invalid(_))
    ));
    assert!(matches!(
        decode_fast_path_events(&[0xC1, 0, 0, 0, 0], 1),
        Err(Error::Invalid(_))
    ));
    assert!(matches!(
        decode_fast_path_events(&[0xC0, 0, 0, 0, 0, 0], 1),
        Err(Error::Invalid(_))
    ));
}

#[test]
fn input_capability_gates() {
    let rel_ev = FastPathEvent::MouseRelative(rel(PTRFLAGS_MOVE, 1, 1));
    let qoe = FastPathEvent::QoeTimestamp(1);
    let slow_rel = InputEvent::MouseRelative(rel(PTRFLAGS_MOVE, 1, 1));
    let v = RELATIVE_MOUSE_MIN_VERSION;
    assert_eq!(v, 0x0008_0011);
    // Relative mouse needs both the flag and the version (2.2.7.1.6).
    assert!(
        rel_ev
            .check_capabilities(INPUT_FLAG_MOUSE_RELATIVE, v)
            .is_ok()
    );
    assert!(
        slow_rel
            .check_capabilities(INPUT_FLAG_MOUSE_RELATIVE, v + 1)
            .is_ok()
    );
    assert!(rel_ev.check_capabilities(INPUT_FLAG_SCANCODES, v).is_err());
    assert!(
        rel_ev
            .check_capabilities(INPUT_FLAG_MOUSE_RELATIVE, v - 1)
            .is_err()
    );
    assert!(slow_rel.check_capabilities(0, v).is_err());
    assert!(relative_mouse_allowed(INPUT_FLAG_MOUSE_RELATIVE, v));
    assert!(!relative_mouse_allowed(
        INPUT_FLAG_MOUSE_RELATIVE,
        0x0008_0010
    ));
    // QoE needs its flag only.
    assert!(qoe.check_capabilities(INPUT_FLAG_QOE_TIMESTAMPS, 0).is_ok());
    assert!(
        qoe.check_capabilities(INPUT_FLAG_MOUSE_RELATIVE, v)
            .is_err()
    );
    // Other events are not gated here.
    let sync = FastPathEvent::Sync { toggle_flags: 1 };
    assert!(sync.check_capabilities(0, 0).is_ok());
}
