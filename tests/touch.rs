//! Row `rdp.touch`: the input channel PDUs of MS-RDPEI, touch and pen.
//!
//! The specification has no hex dumps for the PDUs. The integer vectors are the worked examples of
//! sections 2.2.2.1 to 2.2.2.5 verbatim; every PDU vector below is DERIVED from the field tables of
//! 2.2.2.6 and 2.2.3.x with the integers encoded by hand (see `docs/notes/touch.md`).

use rdpkit::Error;
use rdpkit::touch::{
    CHANNEL_NAME, CONTACT_FLAG_CANCELED, CONTACT_FLAG_DOWN, CONTACT_FLAG_INCONTACT,
    CONTACT_FLAG_INRANGE, CONTACT_FLAG_UP, CONTACT_FLAG_UPDATE,
    CS_READY_FLAGS_DISABLE_TIMESTAMP_INJECTION, CS_READY_FLAGS_SHOW_TOUCH_VISUALS, ContactRect,
    Pdu, PenContact, PenEvent, PenFrame, RDPINPUT_PROTOCOL_V100, RDPINPUT_PROTOCOL_V300,
    SC_READY_MULTIPEN_INJECTION_SUPPORTED, TouchContact, TouchEvent, TouchFrame,
    is_valid_contact_flags, read_eight_byte_unsigned, read_four_byte_signed,
    read_four_byte_unsigned, read_two_byte_signed, read_two_byte_unsigned,
    write_eight_byte_unsigned, write_four_byte_signed, write_four_byte_unsigned,
    write_two_byte_signed, write_two_byte_unsigned,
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

#[test]
#[ignore = "not implemented: the contact state machine (MS-RDPEI 3.1.1.1; the diagram is an image)"]
fn contact_state_machine() {}
