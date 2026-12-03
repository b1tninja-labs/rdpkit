//! Row `rdp.touch`: the input channel PDUs of MS-RDPEI, touch and pen.
//!
//! The specification has no hex dumps for the PDUs. The integer vectors are the worked examples of
//! sections 2.2.2.1 to 2.2.2.5 verbatim; every PDU vector below is DERIVED from the field tables of
//! 2.2.2.6 and 2.2.3.x with the integers encoded by hand (see `docs/notes/touch.md`).

use rdpkit::Error;
use rdpkit::touch::{
    CHANNEL_NAME, CONTACT_FLAG_CANCELED, CONTACT_FLAG_DOWN, CONTACT_FLAG_INCONTACT,
    CONTACT_FLAG_INRANGE, CONTACT_FLAG_UP, CONTACT_FLAG_UPDATE,
    CS_READY_FLAGS_DISABLE_TIMESTAMP_INJECTION, CS_READY_FLAGS_SHOW_TOUCH_VISUALS, ContactError,
    ContactRect, ContactState, ContactTracker, Pdu, PenContact, PenEvent, PenFrame,
    RDPINPUT_PROTOCOL_V100, RDPINPUT_PROTOCOL_V300, SC_READY_MULTIPEN_INJECTION_SUPPORTED,
    TouchContact, TouchEvent, TouchFrame, contact_transition, is_valid_contact_flags,
    read_eight_byte_unsigned, read_four_byte_signed, read_four_byte_unsigned, read_two_byte_signed,
    read_two_byte_unsigned, write_eight_byte_unsigned, write_four_byte_signed,
    write_four_byte_unsigned, write_two_byte_signed, write_two_byte_unsigned,
};

fn hex(s: &str) -> Vec<u8> {
    let s: String = s.split_whitespace().collect();
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

fn enc<T: Copy>(f: fn(&mut Vec<u8>, T) -> Result<(), Error>, v: T) -> Result<Vec<u8>, Error> {
    let mut out = Vec::new();
    f(&mut out, v)?;
    Ok(out)
}

#[test]
fn channel_name_is_the_one_in_section_2_1() {
    assert_eq!(CHANNEL_NAME, "Microsoft::Windows::RDS::Input");
}

// The convention-sensitive part: the length code and sign sit in the top bits of the FIRST byte and
// the value is big-endian after them, while every fixed field of the PDU is little-endian.
#[test]
fn integer_examples_of_sections_2_2_2_1_to_2_2_2_5() {
    // 2.2.2.1: 0x1A1B is { 0x9A, 0x1B }.
    assert_eq!(enc(write_two_byte_unsigned, 0x1A1B).unwrap(), hex("9A 1B"));
    assert_eq!(read_two_byte_unsigned(&hex("9A 1B")).unwrap(), (0x1A1B, 2));
    // 2.2.2.2: -0x1A1B is { 0xDA, 0x1B }, -0x0002 is { 0x42 }.
    assert_eq!(enc(write_two_byte_signed, -0x1A1B).unwrap(), hex("DA 1B"));
    assert_eq!(read_two_byte_signed(&hex("DA 1B")).unwrap(), (-0x1A1B, 2));
    assert_eq!(enc(write_two_byte_signed, -2).unwrap(), hex("42"));
    assert_eq!(read_two_byte_signed(&hex("42")).unwrap(), (-2, 1));
    // 2.2.2.3: 0x001A1B1C is { 0x9A, 0x1B, 0x1C }.
    assert_eq!(
        enc(write_four_byte_unsigned, 0x001A_1B1C).unwrap(),
        hex("9A 1B 1C")
    );
    assert_eq!(
        read_four_byte_unsigned(&hex("9A 1B 1C")).unwrap(),
        (0x001A_1B1C, 3)
    );
    // 2.2.2.4: -0x001A1B1C is { 0xBA, 0x1B, 0x1C }, -0x00000002 is { 0x22 }.
    assert_eq!(
        enc(write_four_byte_signed, -0x001A_1B1C).unwrap(),
        hex("BA 1B 1C")
    );
    assert_eq!(
        read_four_byte_signed(&hex("BA 1B 1C")).unwrap(),
        (-0x001A_1B1C, 3)
    );
    assert_eq!(enc(write_four_byte_signed, -2).unwrap(), hex("22"));
    assert_eq!(read_four_byte_signed(&hex("22")).unwrap(), (-2, 1));
    // 2.2.2.5: 0x001A1B1C1D1E1F2A is { 0xDA, 0x1B, 0x1C, 0x1D, 0x1E, 0x1F, 0x2A }.
    let v = 0x001A_1B1C_1D1E_1F2A;
    assert_eq!(
        enc(write_eight_byte_unsigned, v).unwrap(),
        hex("DA 1B 1C 1D 1E 1F 2A")
    );
    assert_eq!(
        read_eight_byte_unsigned(&hex("DA 1B 1C 1D 1E 1F 2A")).unwrap(),
        (v, 7)
    );
}

#[test]
fn integer_width_boundaries_and_ranges() {
    // (value, encoded) pairs DERIVED from the bit layouts of 2.2.2.1 to 2.2.2.5.
    for (v, e) in [
        (0u16, "00"),
        (0x7F, "7F"),
        (0x80, "80 80"),
        (0x7FFF, "FF FF"),
    ] {
        assert_eq!(enc(write_two_byte_unsigned, v).unwrap(), hex(e));
        assert_eq!(read_two_byte_unsigned(&hex(e)).unwrap().0, v);
    }
    assert!(matches!(
        enc(write_two_byte_unsigned, 0x8000),
        Err(Error::TooLong(_))
    ));
    for (v, e) in [
        (0x3Fi16, "3F"),
        (0x40, "80 40"),
        (-0x3F, "7F"),
        (-0x40, "C0 40"),
        (0x3FFF, "BF FF"),
        (-0x3FFF, "FF FF"),
    ] {
        assert_eq!(enc(write_two_byte_signed, v).unwrap(), hex(e), "{v}");
        assert_eq!(read_two_byte_signed(&hex(e)).unwrap().0, v);
    }
    assert!(matches!(
        enc(write_two_byte_signed, 0x4000),
        Err(Error::TooLong(_))
    ));
    assert!(matches!(
        enc(write_two_byte_signed, i16::MIN),
        Err(Error::TooLong(_))
    ));
    for (v, e) in [
        (0x3Fu32, "3F"),
        (0x40, "40 40"),
        (0x3FFF, "7F FF"),
        (0x4000, "80 40 00"),
        (0x3F_FFFF, "BF FF FF"),
        (0x40_0000, "C0 40 00 00"),
        (0x3FFF_FFFF, "FF FF FF FF"),
    ] {
        assert_eq!(enc(write_four_byte_unsigned, v).unwrap(), hex(e), "{v:#x}");
        assert_eq!(read_four_byte_unsigned(&hex(e)).unwrap().0, v);
    }
    assert!(matches!(
        enc(write_four_byte_unsigned, 0x4000_0000),
        Err(Error::TooLong(_))
    ));
    for (v, e) in [
        (0x1Fi32, "1F"),
        (0x20, "40 20"),
        (-0x1F, "3F"),
        (0x1FFF, "5F FF"),
        (0x2000, "80 20 00"),
        (0x1F_FFFF, "9F FF FF"),
        (0x20_0000, "C0 20 00 00"),
        (0x1FFF_FFFF, "DF FF FF FF"),
        (-0x1FFF_FFFF, "FF FF FF FF"),
    ] {
        assert_eq!(enc(write_four_byte_signed, v).unwrap(), hex(e), "{v:#x}");
        assert_eq!(read_four_byte_signed(&hex(e)).unwrap().0, v);
    }
    assert!(matches!(
        enc(write_four_byte_signed, 0x2000_0000),
        Err(Error::TooLong(_))
    ));
    assert!(matches!(
        enc(write_four_byte_signed, i32::MIN),
        Err(Error::TooLong(_))
    ));
    for (v, e) in [
        (0x1Fu64, "1F"),
        (0x20, "20 20"),
        (0x1FFF, "3F FF"),
        (0x2000, "40 20 00"),
        (0x1F_FFFF_FFFF, "9F FF FF FF FF"),
        (0x20_0000_0000, "A0 20 00 00 00 00"),
        (0x1FFF_FFFF_FFFF_FFFF, "FF FF FF FF FF FF FF FF"),
    ] {
        assert_eq!(enc(write_eight_byte_unsigned, v).unwrap(), hex(e), "{v:#x}");
        assert_eq!(read_eight_byte_unsigned(&hex(e)).unwrap().0, v);
    }
    assert!(matches!(
        enc(write_eight_byte_unsigned, 0x2000_0000_0000_0000),
        Err(Error::TooLong(_))
    ));
}

#[test]
fn integer_decoding_is_lenient_about_width_and_strict_about_length() {
    // Not the shortest form, and negative zero: the specification forbids neither, so both read.
    assert_eq!(read_two_byte_unsigned(&hex("80 05")).unwrap(), (5, 2));
    assert_eq!(read_two_byte_signed(&hex("40")).unwrap(), (0, 1));
    assert_eq!(read_four_byte_signed(&hex("20")).unwrap(), (0, 1));
    // Bytes after the integer are not consumed.
    assert_eq!(read_two_byte_unsigned(&hex("05 FF")).unwrap(), (5, 1));
    // The length code promises more bytes than there are.
    assert_eq!(read_two_byte_unsigned(&hex("80")), Err(Error::Truncated));
    assert_eq!(
        read_four_byte_unsigned(&hex("C0 00 00")),
        Err(Error::Truncated)
    );
    assert_eq!(
        read_eight_byte_unsigned(&hex("FF 00 00")),
        Err(Error::Truncated)
    );
    assert_eq!(read_two_byte_signed(&[]), Err(Error::Truncated));
}

#[test]
fn flag_combinations_of_2_2_3_3_1_1() {
    let ok = [
        CONTACT_FLAG_UP,
        CONTACT_FLAG_UP | CONTACT_FLAG_CANCELED,
        CONTACT_FLAG_UPDATE,
        CONTACT_FLAG_UPDATE | CONTACT_FLAG_CANCELED,
        CONTACT_FLAG_DOWN | CONTACT_FLAG_INRANGE | CONTACT_FLAG_INCONTACT,
        CONTACT_FLAG_UPDATE | CONTACT_FLAG_INRANGE | CONTACT_FLAG_INCONTACT,
        CONTACT_FLAG_UP | CONTACT_FLAG_INRANGE,
        CONTACT_FLAG_UPDATE | CONTACT_FLAG_INRANGE,
    ];
    let count = (0u32..0x40).filter(|f| is_valid_contact_flags(*f)).count();
    assert_eq!(count, ok.len());
    for f in ok {
        assert!(is_valid_contact_flags(f));
    }
    assert!(!is_valid_contact_flags(0));
    assert!(!is_valid_contact_flags(CONTACT_FLAG_DOWN));
}

// DERIVED vectors. Header is eventId u16 LE, pduLength u32 LE (6 bytes included).
const SC_READY_V100: &str = "01 00 0A 00 00 00 00 00 01 00";
const SC_READY_V300: &str = "01 00 0E 00 00 00 00 00 03 00 01 00 00 00";
const CS_READY: &str = "02 00 10 00 00 00 03 00 00 00 00 00 03 00 0A 00";
const SUSPEND: &str = "04 00 06 00 00 00";
const RESUME: &str = "05 00 06 00 00 00";
const DISMISS: &str = "06 00 07 00 00 00 05";
// One frame, one contact: id 1, x 100, y -5, DOWN|INRANGE|INCONTACT, no optional fields.
const TOUCH_SIMPLE: &str = "03 00 10 00 00 00  00 01 01 00  01 00 40 64 25 19";
// Integers of the 2.2.2.x examples reused as fields; every optional field present.
const TOUCH_RICH: &str = "03 00 24 00 00 00  9A 1B 1C  01  01  DA 1B 1C 1D 1E 1F 2A  \
                          02 07 BA 1B 1C 5A 1B 1A  42 03 9A 1B DA 1B  41 3B  44 00";
const PEN_RICH: &str =
    "08 00 18 00 00 00  05  01  01 00  00 1F 0A 14 0A 01 42 00 81 67 C0 5A 80 5A";

fn touch_simple() -> Pdu {
    Pdu::Touch(TouchEvent {
        encode_time: 0,
        frames: vec![TouchFrame {
            frame_offset: 0,
            contacts: vec![TouchContact {
                contact_id: 1,
                x: 100,
                y: -5,
                contact_flags: CONTACT_FLAG_DOWN | CONTACT_FLAG_INRANGE | CONTACT_FLAG_INCONTACT,
                contact_rect: None,
                orientation: None,
                pressure: None,
            }],
        }],
    })
}

fn touch_rich() -> Pdu {
    Pdu::Touch(TouchEvent {
        encode_time: 0x001A_1B1C,
        frames: vec![TouchFrame {
            frame_offset: 0x001A_1B1C_1D1E_1F2A,
            contacts: vec![TouchContact {
                contact_id: 2,
                x: -0x001A_1B1C,
                y: 0x1A1B,
                contact_flags: CONTACT_FLAG_UPDATE | CONTACT_FLAG_INRANGE | CONTACT_FLAG_INCONTACT,
                contact_rect: Some(ContactRect {
                    left: -2,
                    top: 3,
                    right: 0x1A1B,
                    bottom: -0x1A1B,
                }),
                orientation: Some(315),
                pressure: Some(1024),
            }],
        }],
    })
}

fn pen_rich() -> Pdu {
    Pdu::Pen(PenEvent {
        encode_time: 5,
        frames: vec![PenFrame {
            frame_offset: 0,
            contacts: vec![PenContact {
                device_id: 0,
                x: 10,
                y: 20,
                contact_flags: CONTACT_FLAG_UPDATE | CONTACT_FLAG_INRANGE,
                pen_flags: Some(1),
                pressure: Some(512),
                rotation: Some(359),
                tilt_x: Some(-90),
                tilt_y: Some(90),
            }],
        }],
    })
}

fn vectors() -> Vec<(&'static str, Pdu)> {
    vec![
        (
            SC_READY_V100,
            Pdu::ScReady {
                protocol_version: RDPINPUT_PROTOCOL_V100,
                supported_features: None,
            },
        ),
        (
            SC_READY_V300,
            Pdu::ScReady {
                protocol_version: RDPINPUT_PROTOCOL_V300,
                supported_features: Some(SC_READY_MULTIPEN_INJECTION_SUPPORTED),
            },
        ),
        (
            CS_READY,
            Pdu::CsReady {
                flags: CS_READY_FLAGS_SHOW_TOUCH_VISUALS
                    | CS_READY_FLAGS_DISABLE_TIMESTAMP_INJECTION,
                protocol_version: RDPINPUT_PROTOCOL_V300,
                max_touch_contacts: 10,
            },
        ),
        (SUSPEND, Pdu::SuspendInput),
        (RESUME, Pdu::ResumeInput),
        (DISMISS, Pdu::DismissHoveringTouchContact { contact_id: 5 }),
        (TOUCH_SIMPLE, touch_simple()),
        (TOUCH_RICH, touch_rich()),
        (PEN_RICH, pen_rich()),
    ]
}

#[test]
fn derived_pdu_vectors_encode_and_decode_byte_exact() {
    for (h, pdu) in vectors() {
        let bytes = hex(h);
        assert_eq!(pdu.encode().unwrap(), bytes, "encode {h}");
        assert_eq!(Pdu::decode(&bytes).unwrap(), pdu, "decode {h}");
        assert_eq!(u16::from_le_bytes([bytes[0], bytes[1]]), pdu.event_id());
    }
}

#[test]
fn every_truncation_of_every_vector_is_an_error_not_a_panic() {
    for (h, _) in vectors() {
        let bytes = hex(h);
        for n in 0..bytes.len() {
            assert!(Pdu::decode(&bytes[..n]).is_err(), "{h} cut at {n}");
        }
    }
}

#[test]
fn single_byte_corruption_never_panics() {
    for (h, _) in vectors() {
        let bytes = hex(h);
        for i in 0..bytes.len() {
            for v in [0x00, 0x01, 0x7F, 0x80, 0xFF] {
                let mut b = bytes.clone();
                b[i] = v;
                let _ = Pdu::decode(&b);
            }
        }
    }
}

#[test]
fn pdu_length_must_match_the_buffer() {
    let mut b = hex(SUSPEND);
    b.push(0);
    assert_eq!(Pdu::decode(&b), Err(Error::Invalid("pduLength")));
    let mut b = hex(SUSPEND);
    b[2] = 0x07; // longer than the data
    assert_eq!(Pdu::decode(&b), Err(Error::Truncated));
    let mut b = hex(SUSPEND);
    b[2] = 0x05; // shorter than the data
    assert_eq!(Pdu::decode(&b), Err(Error::Invalid("pduLength")));
}

#[test]
fn unknown_event_id_is_unsupported() {
    // 0x0007 is not assigned in 2.2.2.6.
    assert!(matches!(
        Pdu::decode(&hex("07 00 06 00 00 00")),
        Err(Error::Unsupported(_))
    ));
}

#[test]
fn fixed_size_pdus_reject_wrong_sizes() {
    // SC_READY is 10 or 14 bytes.
    assert!(Pdu::decode(&hex("01 00 0B 00 00 00 00 00 01 00 00")).is_err());
    assert!(Pdu::decode(&hex("01 00 06 00 00 00")).is_err());
    // Suspend, resume and dismiss carry exactly their payload.
    assert!(Pdu::decode(&hex("04 00 07 00 00 00 00")).is_err());
    assert!(Pdu::decode(&hex("06 00 06 00 00 00")).is_err());
    assert!(Pdu::decode(&hex("02 00 11 00 00 00 03 00 00 00 00 00 03 00 0A 00 00")).is_err());
}

#[test]
fn counts_larger_than_the_data_are_refused() {
    // frameCount 0x7FFF with nothing after it, in a touch and a pen event.
    assert_eq!(
        Pdu::decode(&hex("03 00 09 00 00 00 00 FF FF")),
        Err(Error::Invalid("count exceeds data"))
    );
    assert!(Pdu::decode(&hex("08 00 09 00 00 00 00 FF FF")).is_err());
    // One frame whose contactCount is 0x7FFF.
    assert_eq!(
        Pdu::decode(&hex("03 00 0B 00 00 00 00 01 FF FF 00")),
        Err(Error::Invalid("count exceeds data"))
    );
}

#[test]
fn trailing_bytes_inside_pdu_length_are_refused() {
    let mut b = hex(TOUCH_SIMPLE);
    b.push(0);
    b[2] = 0x11;
    assert_eq!(Pdu::decode(&b), Err(Error::Invalid("trailing bytes")));
}

#[test]
fn contact_rules_are_enforced_on_decode_and_encode() {
    // contactFlags 0x01 (DOWN alone) is not an allowed combination.
    let mut b = hex(TOUCH_SIMPLE);
    b[15] = 0x01;
    assert_eq!(
        Pdu::decode(&b),
        Err(Error::Invalid("contactFlags combination"))
    );
    // Undefined fieldsPresent bit.
    let mut b = hex(TOUCH_SIMPLE);
    b[11] = 0x08;
    assert_eq!(
        Pdu::decode(&b),
        Err(Error::Invalid("touch contact fieldsPresent"))
    );
    // Orientation 360, pressure 1025.
    let mut b = hex(TOUCH_RICH);
    let n = b.len();
    b[n - 3] = 0x68;
    assert_eq!(Pdu::decode(&b), Err(Error::Invalid("orientation")));
    let mut b = hex(TOUCH_RICH);
    let n = b.len();
    b[n - 1] = 0x01;
    assert_eq!(Pdu::decode(&b), Err(Error::Invalid("pressure")));
    // Pen: rotation 360 (81 68), tiltX 91 (C0 5B).
    let mut b = hex(PEN_RICH);
    let n = b.len();
    b[n - 5] = 0x68;
    assert_eq!(Pdu::decode(&b), Err(Error::Invalid("rotation")));
    let mut b = hex(PEN_RICH);
    let n = b.len();
    b[n - 3] = 0x5B;
    assert_eq!(Pdu::decode(&b), Err(Error::Invalid("tiltX")));
    // Encode refuses the same.
    let Pdu::Touch(mut t) = touch_simple() else {
        unreachable!()
    };
    t.frames[0].contacts[0].contact_flags = CONTACT_FLAG_DOWN;
    assert!(Pdu::Touch(t).encode().is_err());
    let Pdu::Touch(mut t) = touch_simple() else {
        unreachable!()
    };
    t.frames[0].contacts[0].x = 0x2000_0000;
    assert!(matches!(Pdu::Touch(t).encode(), Err(Error::TooLong(_))));
    let Pdu::Touch(mut t) = touch_simple() else {
        unreachable!()
    };
    t.encode_time = 0x4000_0000;
    assert!(matches!(Pdu::Touch(t).encode(), Err(Error::TooLong(_))));
}

#[test]
fn frame_count_above_the_field_range_is_refused_on_encode() {
    let frames = vec![
        TouchFrame {
            frame_offset: 0,
            contacts: vec![]
        };
        0x8000
    ];
    let pdu = Pdu::Touch(TouchEvent {
        encode_time: 0,
        frames,
    });
    assert!(matches!(pdu.encode(), Err(Error::TooLong(_))));
}

#[test]
fn extremes_and_empty_frames_round_trip() {
    let pdu = Pdu::Touch(TouchEvent {
        encode_time: 0x3FFF_FFFF,
        frames: vec![
            TouchFrame {
                frame_offset: 0,
                contacts: vec![],
            },
            TouchFrame {
                frame_offset: 0x1FFF_FFFF_FFFF_FFFF,
                contacts: vec![TouchContact {
                    contact_id: 255,
                    x: -0x1FFF_FFFF,
                    y: 0x1FFF_FFFF,
                    contact_flags: CONTACT_FLAG_UP | CONTACT_FLAG_CANCELED,
                    contact_rect: Some(ContactRect {
                        left: -0x3FFF,
                        top: 0x3FFF,
                        right: 0,
                        bottom: 1,
                    }),
                    orientation: Some(0),
                    pressure: Some(0),
                }],
            },
        ],
    });
    assert_eq!(Pdu::decode(&pdu.encode().unwrap()).unwrap(), pdu);
}

// MS-RDPEI 3.1.1.1, Figure 2 (read from the figure in the pinned PDF, not the Learn page, which shows an
// image placeholder): the edges, as labelled, and nothing else.
const DOWN3: u32 = CONTACT_FLAG_DOWN | CONTACT_FLAG_INRANGE | CONTACT_FLAG_INCONTACT;
const HOVER: u32 = CONTACT_FLAG_UPDATE | CONTACT_FLAG_INRANGE;
const DRAG: u32 = CONTACT_FLAG_UPDATE | CONTACT_FLAG_INRANGE | CONTACT_FLAG_INCONTACT;
const LIFT: u32 = CONTACT_FLAG_UP | CONTACT_FLAG_INRANGE;
const EDGES: [(ContactState, u32, ContactState); 10] = [
    (ContactState::OutOfRange, HOVER, ContactState::Hovering),
    (ContactState::OutOfRange, DOWN3, ContactState::Engaged),
    (ContactState::Hovering, HOVER, ContactState::Hovering),
    (ContactState::Hovering, DOWN3, ContactState::Engaged),
    (
        ContactState::Hovering,
        CONTACT_FLAG_UPDATE,
        ContactState::OutOfRange,
    ),
    (
        ContactState::Hovering,
        CONTACT_FLAG_UPDATE | CONTACT_FLAG_CANCELED,
        ContactState::OutOfRange,
    ),
    (ContactState::Engaged, DRAG, ContactState::Engaged),
    (ContactState::Engaged, LIFT, ContactState::Hovering),
    (
        ContactState::Engaged,
        CONTACT_FLAG_UP,
        ContactState::OutOfRange,
    ),
    (
        ContactState::Engaged,
        CONTACT_FLAG_UP | CONTACT_FLAG_CANCELED,
        ContactState::OutOfRange,
    ),
];

#[test]
fn contact_state_machine() {
    // Every (state, flags) pair over all 64 flag values: exactly the figure's edges are legal.
    for from in [
        ContactState::OutOfRange,
        ContactState::Hovering,
        ContactState::Engaged,
    ] {
        for flags in 0..64u32 {
            let want = EDGES
                .iter()
                .find(|e| e.0 == from && e.1 == flags)
                .map(|e| e.2);
            assert_eq!(contact_transition(from, flags), want, "{from:?} {flags:#x}");
        }
    }
    // A tracker walks each edge from the right starting state and agrees with the table.
    for &(from, flags, to) in &EDGES {
        let mut t = ContactTracker::new();
        match from {
            ContactState::OutOfRange => {}
            ContactState::Hovering => {
                t.apply(1, HOVER, 10, 20).unwrap();
            }
            ContactState::Engaged => {
                t.apply(1, DOWN3, 10, 20).unwrap();
            }
        }
        assert_eq!(t.state(1), from);
        assert_eq!(t.apply(1, flags, 10, 20), Ok(to), "{from:?} {flags:#x}");
        assert_eq!(t.state(1), to);
        assert_eq!(
            t.active_count(),
            usize::from(to != ContactState::OutOfRange)
        );
    }
    // A whole life: hover, press, drag, lift to hover, leave range. Contact 2 is independent.
    let mut t = ContactTracker::new();
    assert_eq!(t.apply(1, HOVER, 5, 5), Ok(ContactState::Hovering));
    assert_eq!(t.apply(1, DOWN3, 6, 6), Ok(ContactState::Engaged));
    assert_eq!(t.apply(2, DOWN3, 100, 100), Ok(ContactState::Engaged));
    assert_eq!(t.apply(1, DRAG, 9, 9), Ok(ContactState::Engaged));
    assert_eq!(t.apply(1, LIFT, 9, 9), Ok(ContactState::Hovering));
    assert_eq!(t.apply(1, HOVER, 12, 12), Ok(ContactState::Hovering));
    assert_eq!(
        t.apply(1, CONTACT_FLAG_UPDATE, 12, 12),
        Ok(ContactState::OutOfRange)
    );
    assert_eq!(t.state(2), ContactState::Engaged);
    assert_eq!(t.active_count(), 1);
}

#[test]
fn contact_tracker_refusals_and_position_rule() {
    // A new contact cannot start with UP, a plain UPDATE, or a drag.
    for flags in [CONTACT_FLAG_UP, CONTACT_FLAG_UPDATE, DRAG, LIFT] {
        let mut t = ContactTracker::new();
        assert_eq!(
            t.apply(7, flags, 0, 0),
            Err(ContactError::IllegalTransition {
                contact_id: 7,
                from: ContactState::OutOfRange,
                flags
            })
        );
        assert_eq!(t.active_count(), 0);
    }
    // DOWN on an engaged contact is not an edge.
    let mut t = ContactTracker::new();
    t.apply(1, DOWN3, 1, 1).unwrap();
    assert_eq!(
        t.apply(1, DOWN3, 1, 1),
        Err(ContactError::IllegalTransition {
            contact_id: 1,
            from: ContactState::Engaged,
            flags: DOWN3
        })
    );
    // Flags outside the eight combinations are refused before the diagram is consulted.
    assert_eq!(
        t.apply(1, CONTACT_FLAG_DOWN, 1, 1),
        Err(ContactError::InvalidFlags {
            contact_id: 1,
            flags: CONTACT_FLAG_DOWN
        })
    );
    // 3.1.1.1: the position cannot change on engaged -> hovering or engaged -> out of range, only after.
    assert_eq!(
        t.apply(1, LIFT, 2, 1),
        Err(ContactError::PositionChanged { contact_id: 1 })
    );
    assert_eq!(
        t.apply(1, CONTACT_FLAG_UP, 1, 2),
        Err(ContactError::PositionChanged { contact_id: 1 })
    );
    assert_eq!(t.state(1), ContactState::Engaged);
    assert_eq!(t.apply(1, LIFT, 1, 1), Ok(ContactState::Hovering));
    // After the transition the position may change.
    assert_eq!(t.apply(1, HOVER, 50, 60), Ok(ContactState::Hovering));
    // Moving while engaged is allowed.
    t.apply(3, DOWN3, 0, 0).unwrap();
    assert_eq!(t.apply(3, DRAG, 500, -500), Ok(ContactState::Engaged));
    // The error text names the contact and carries no coordinates.
    let msg = ContactError::PositionChanged { contact_id: 9 }.to_string();
    assert!(msg.contains('9'));
}

fn touch_contact(id: u8, flags: u32, x: i32, y: i32) -> TouchContact {
    TouchContact {
        contact_id: id,
        x,
        y,
        contact_flags: flags,
        contact_rect: None,
        orientation: None,
        pressure: None,
    }
}

#[test]
fn contact_tracker_frames_are_all_or_nothing_and_pen_shares_the_diagram() {
    let mut t = ContactTracker::new();
    let ok = TouchFrame {
        frame_offset: 0,
        contacts: vec![touch_contact(1, DOWN3, 1, 1), touch_contact(2, HOVER, 2, 2)],
    };
    t.apply_touch_frame(&ok).unwrap();
    assert_eq!(t.active_count(), 2);
    // The second contact is illegal (UP from hovering): the first must not have been applied either.
    let bad = TouchFrame {
        frame_offset: 1,
        contacts: vec![
            touch_contact(1, LIFT, 1, 1),
            touch_contact(2, CONTACT_FLAG_UP, 2, 2),
        ],
    };
    assert!(t.apply_touch_frame(&bad).is_err());
    assert_eq!(t.state(1), ContactState::Engaged);
    assert_eq!(t.state(2), ContactState::Hovering);
    // Pen frames use deviceId as the key and the same edges.
    let mut p = ContactTracker::new();
    let pen = |flags, x, y| PenFrame {
        frame_offset: 0,
        contacts: vec![PenContact {
            device_id: 0,
            x,
            y,
            contact_flags: flags,
            pen_flags: None,
            pressure: None,
            rotation: None,
            tilt_x: None,
            tilt_y: None,
        }],
    };
    p.apply_pen_frame(&pen(DOWN3, 4, 4)).unwrap();
    assert_eq!(p.state(0), ContactState::Engaged);
    assert!(p.apply_pen_frame(&pen(LIFT, 5, 4)).is_err());
    p.apply_pen_frame(&pen(LIFT, 4, 4)).unwrap();
    assert_eq!(p.state(0), ContactState::Hovering);
    p.reset();
    assert_eq!(p.active_count(), 0);
}
