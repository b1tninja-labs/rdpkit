//! Fast-path framing (MS-RDPBCGR 2.2.8.1.2, 2.2.9.1.2, 2.2.9.1.2.1, 3.2.5.9.3.1, 4.7).

use rdpkit::Error;
use rdpkit::display::Framebuffer;
use rdpkit::fastpath::{
    FipsInfo, Fragmentation, InputPdu, OutputPdu, Reassembler, Security, Update, UpdateCode,
    apply_palette_update, bitmap_rects, fragment, parse_update, parse_updates, pdu_length,
};
use rdpkit::input::{FastPathEvent, PTRFLAGS_MOVE, PointerEvent};

/// 4.7 verbatim: header 0xc4 (secure checksum + encrypted, one event), length 0x11, signature, ciphertext.
const DUMP_4_7: [u8; 17] = [
    0xc4, 0x11, 0x30, 0x35, 0x6b, 0x5b, 0xb5, 0x34, 0xc8, 0x47, 0x26, 0x18, 0x5e, 0x76, 0x0e, 0xde,
    0x28,
];
/// 4.7 decrypted `fpInputEvents`.
const DUMP_4_7_PLAIN: [u8; 7] = [0x20, 0x00, 0x08, 0xab, 0x02, 0x6f, 0x01];

fn upd(code: UpdateCode, f: Fragmentation, data: &[u8]) -> Update<'_> {
    Update {
        code,
        fragmentation: f,
        compression_flags: None,
        data,
    }
}

fn plain(updates: Vec<u8>) -> OutputPdu {
    OutputPdu {
        security: Security::default(),
        updates,
    }
}

#[test]
fn dump_4_7_input_header_decodes_and_reencodes() {
    let (pdu, n) = InputPdu::decode(&DUMP_4_7, false).unwrap();
    assert_eq!(n, 17);
    assert_eq!(pdu.num_events, 1);
    assert!(pdu.security.secure_checksum);
    assert_eq!(
        pdu.security.signature,
        Some([0x30, 0x35, 0x6b, 0x5b, 0xb5, 0x34, 0xc8, 0x47])
    );
    assert_eq!(pdu.events, [0x26, 0x18, 0x5e, 0x76, 0x0e, 0xde, 0x28]);
    assert_eq!(pdu.encode().unwrap(), DUMP_4_7);
    // Encrypted: the events stay opaque.
    assert_eq!(
        pdu.decoded_events(),
        Err(Error::Unsupported("encrypted fast-path input events"))
    );
}

#[test]
fn dump_4_7_decrypted_events_frame_unencrypted() {
    // DERIVED: the 4.7 plaintext wrapped without encryption; one-octet length 2 + 7 = 9.
    let pdu = InputPdu {
        security: Security::default(),
        num_events: 1,
        events: DUMP_4_7_PLAIN.to_vec(),
    };
    let wire = pdu.encode().unwrap();
    assert_eq!(wire[..2], [0x04, 0x09]);
    assert_eq!(wire[2..], DUMP_4_7_PLAIN);
    let (back, _) = InputPdu::decode(&wire, false).unwrap();
    assert_eq!(
        back.decoded_events().unwrap(),
        vec![FastPathEvent::Mouse(PointerEvent {
            flags: PTRFLAGS_MOVE,
            x: 683,
            y: 367
        })]
    );
}

#[test]
fn input_event_count_above_fifteen_uses_separate_octet() {
    // DERIVED: 16 sync events (header only, one octet each).
    let events = vec![FastPathEvent::Sync { toggle_flags: 0 }; 16];
    let pdu = InputPdu::from_events(&events).unwrap();
    let wire = pdu.encode().unwrap();
    // header numEvents field 0, length 2 + 1 + 16 = 19, numEvents octet 16.
    assert_eq!(wire[..3], [0x00, 19, 16]);
    let (back, n) = InputPdu::decode(&wire, false).unwrap();
    assert_eq!(n, wire.len());
    assert_eq!(back, pdu);
    assert_eq!(back.decoded_events().unwrap(), events);
    // 15 stays in the header nibble.
    let w15 = InputPdu::from_events(&events[..15])
        .unwrap()
        .encode()
        .unwrap();
    assert_eq!(w15[0], 15 << 2);
}

#[test]
fn length_forms_are_convention_sensitive() {
    // DERIVED: 200 octets of body forces the two-octet form: length1 = 0x80 | high 7 bits,
    // length2 = low 8 bits, big-endian. Total 1 + 2 + 200 = 203 = 0x00CB.
    let wire = plain(vec![0xAA; 200]).encode().unwrap();
    assert_eq!(wire[..3], [0x00, 0x80, 0xCB]);
    // 300 octets: total 303 = 0x012F, so length1 = 0x81 and length2 = 0x2F (not 0x2F 0x81).
    let wire = plain(vec![0; 300]).encode().unwrap();
    assert_eq!(wire[..3], [0x00, 0x81, 0x2F]);
    assert_eq!(pdu_length(&wire).unwrap(), 303);
    // Boundary: 124 body octets + 1 + 1 = 126 fits one octet; 125 body makes 127, still one.
    let w = plain(vec![0; 125]).encode().unwrap();
    assert_eq!(w[1], 127);
    let w = plain(vec![0; 126]).encode().unwrap();
    assert_eq!(w[1] & 0x80, 0x80);
    assert_eq!(pdu_length(&w).unwrap(), w.len());
    // A non-minimal two-octet form is accepted on decode.
    let (p, n) = OutputPdu::decode(&[0x00, 0x80, 0x05, 1, 2], false).unwrap();
    assert_eq!((p.updates, n), (vec![1, 2], 5));
}

#[test]
fn output_pdu_with_fips_and_signature_round_trips() {
    // DERIVED: FIPS information is length 0x0010 (LE), version 1, padlen; then 8-octet signature.
    let pdu = OutputPdu {
        security: Security {
            secure_checksum: false,
            fips: Some(FipsInfo {
                version: 1,
                pad_len: 3,
            }),
            signature: Some([1, 2, 3, 4, 5, 6, 7, 8]),
        },
        updates: vec![9, 9],
    };
    let wire = pdu.encode().unwrap();
    assert_eq!(
        wire,
        [
            0x80, 16, 0x10, 0x00, 0x01, 0x03, 1, 2, 3, 4, 5, 6, 7, 8, 9, 9
        ]
    );
    let (back, n) = OutputPdu::decode(&wire, true).unwrap();
    assert_eq!(n, wire.len());
    assert_eq!(back, pdu);
    assert_eq!(
        back.parse_updates(),
        Err(Error::Unsupported("encrypted fast-path updates"))
    );
    // Reading it without the FIPS flag misreads the fields.
    assert_ne!(OutputPdu::decode(&wire, false).unwrap().0, pdu);
    // A wrong FIPS length is rejected.
    let mut bad = wire.clone();
    bad[2] = 0x20;
    assert!(OutputPdu::decode(&bad, true).is_err());
}

#[test]
fn malformed_pdus_are_rejected() {
    assert_eq!(pdu_length(&[]), Err(Error::Truncated));
    assert_eq!(pdu_length(&[0x00]), Err(Error::Truncated));
    assert_eq!(pdu_length(&[0x00, 0x80]), Err(Error::Truncated));
    assert!(matches!(
        pdu_length(&[0x03, 0x05]),
        Err(Error::Unsupported(_))
    ));
    assert!(matches!(pdu_length(&[0x01, 0x05]), Err(Error::Invalid(_))));
    // Declared length longer than the buffer.
    assert_eq!(
        OutputPdu::decode(&[0x00, 0x09, 0, 0], false),
        Err(Error::Truncated)
    );
    // Length shorter than its own field.
    assert!(OutputPdu::decode(&[0x00, 0x01], false).is_err());
    assert!(OutputPdu::decode(&[0x00, 0x80, 0x02], false).is_err());
    // Encrypted flag but the length leaves no room for the signature.
    assert!(OutputPdu::decode(&[0x80, 0x06, 1, 2, 3, 4], false).is_err());
    // Output reserved bits must be zero.
    assert!(OutputPdu::decode(&[0x04, 0x02], false).is_err());
    // Zero events cannot be encoded.
    let z = InputPdu {
        security: Security::default(),
        num_events: 0,
        events: vec![],
    };
    assert!(z.encode().is_err());
    // Oversized PDU.
    assert_eq!(
        plain(vec![0; 0x8000]).encode(),
        Err(Error::TooLong("fast-path PDU"))
    );
    // Input with numEvents header 0 and no separate octet.
    assert!(InputPdu::decode(&[0x00, 0x02], false).is_err());
    // Trailing stream octets are not consumed.
    let (_, n) = OutputPdu::decode(&[0x00, 0x03, 7, 0xFF, 0xFF], false).unwrap();
    assert_eq!(n, 3);
}

#[test]
fn update_header_bits_and_sizes() {
    // DERIVED: code 1 (bitmap), fragmentation 2 (first) in bits 4-5: header 0x21; size LE.
    let mut out = Vec::new();
    upd(UpdateCode::Bitmap, Fragmentation::First, &[7, 8, 9])
        .encode_into(&mut out)
        .unwrap();
    assert_eq!(out, [0x21, 0x03, 0x00, 7, 8, 9]);
    // Compression used: compression field 0x2 in the top two bits (0x80), flags octet follows.
    let mut out = Vec::new();
    Update {
        code: UpdateCode::Orders,
        fragmentation: Fragmentation::Single,
        compression_flags: Some(0x21),
        data: &[1],
    }
    .encode_into(&mut out)
    .unwrap();
    assert_eq!(out, [0x80, 0x21, 0x01, 0x00, 1]);
    let (u, n) = parse_update(&out).unwrap();
    assert_eq!((u.compression_flags, n), (Some(0x21), 5));
    // Fragmentation encodings: last 1, first 2, next 3.
    for (f, hi) in [(Fragmentation::Last, 0x10), (Fragmentation::Next, 0x30)] {
        let mut o = Vec::new();
        upd(UpdateCode::LargePointer, f, &[])
            .encode_into(&mut o)
            .unwrap();
        assert_eq!(o[0], 0x0C | hi);
    }
    // Undefined update code 7, undefined compression 0x1, truncated data.
    assert!(parse_update(&[0x07, 0, 0]).is_err());
    assert!(parse_update(&[0x40, 0, 0]).is_err());
    assert_eq!(parse_update(&[0x01, 0x05, 0x00, 1]), Err(Error::Truncated));
    // Two updates in one array, and a trailing partial one.
    let two = [0x03, 0, 0, 0x05, 0, 0];
    let v = parse_updates(&two).unwrap();
    assert_eq!(v.len(), 2);
    assert_eq!(v[1].code, UpdateCode::PointerHidden);
    assert_eq!(parse_updates(&[0x03, 0]), Err(Error::Truncated));
    // Data above 0xFFFF cannot be framed.
    let big = vec![0u8; 0x1_0000];
    assert!(
        upd(UpdateCode::Bitmap, Fragmentation::Single, &big)
            .encode_into(&mut Vec::new())
            .is_err()
    );
}

#[test]
fn reassembly_valid_sequences() {
    let mut r = Reassembler::new(100);
    let a = upd(UpdateCode::SurfaceCommands, Fragmentation::Single, &[1, 2]);
    let got = r.push(&a).unwrap().unwrap();
    assert_eq!(
        (got.code, got.data),
        (UpdateCode::SurfaceCommands, vec![1, 2])
    );
    // First, Next, Next, Last.
    let parts = [
        (Fragmentation::First, &[1u8][..]),
        (Fragmentation::Next, &[2][..]),
        (Fragmentation::Next, &[3][..]),
        (Fragmentation::Last, &[4][..]),
    ];
    for (i, (f, d)) in parts.iter().enumerate() {
        let out = r.push(&upd(UpdateCode::Bitmap, *f, d)).unwrap();
        assert_eq!(out.is_some(), i == 3);
        assert_eq!(r.in_progress(), i != 3);
    }
    // First, Next, Last through the fragment() helper.
    let data: Vec<u8> = (0..10).collect();
    let pieces = fragment(&data, 4).unwrap();
    assert_eq!(pieces.len(), 3);
    assert_eq!(pieces[0].0, Fragmentation::First);
    assert_eq!(pieces[1].0, Fragmentation::Next);
    assert_eq!(pieces[2].0, Fragmentation::Last);
    let mut last = None;
    for (f, d) in pieces {
        last = r.push(&upd(UpdateCode::Orders, f, d)).unwrap();
    }
    assert_eq!(last.unwrap().data, data);
    assert_eq!(fragment(&data, 64).unwrap()[0].0, Fragmentation::Single);
    assert!(fragment(&data, 0).is_err());
}

#[test]
fn reassembly_rejects_bad_sequences_and_resets() {
    let c = UpdateCode::Bitmap;
    let mut r = Reassembler::new(8);
    // Continuation without a start.
    assert!(r.push(&upd(c, Fragmentation::Next, &[1])).is_err());
    assert!(r.push(&upd(c, Fragmentation::Last, &[1])).is_err());
    // Start inside a fragment, and single inside a fragment.
    r.push(&upd(c, Fragmentation::First, &[1])).unwrap();
    assert!(r.push(&upd(c, Fragmentation::First, &[1])).is_err());
    assert!(!r.in_progress());
    r.push(&upd(c, Fragmentation::First, &[1])).unwrap();
    assert!(r.push(&upd(c, Fragmentation::Single, &[1])).is_err());
    // Code mismatch.
    r.push(&upd(c, Fragmentation::First, &[1])).unwrap();
    assert!(
        r.push(&upd(UpdateCode::Palette, Fragmentation::Last, &[1]))
            .is_err()
    );
    // Oversize: total 9 > 8, and a lone fragment above the bound.
    r.push(&upd(c, Fragmentation::First, &[0; 5])).unwrap();
    assert_eq!(
        r.push(&upd(c, Fragmentation::Next, &[0; 4])),
        Err(Error::TooLong("fast-path update"))
    );
    assert!(r.push(&upd(c, Fragmentation::Single, &[0; 9])).is_err());
    assert!(r.push(&upd(c, Fragmentation::First, &[0; 9])).is_err());
    // Exactly `max` octets is accepted, in every way of reaching it (the bound is the caller's, here 8;
    // the specification states none, so this pins the comparison, not a specified value). Unverified
    // against the specification.
    let one = r
        .push(&upd(c, Fragmentation::Single, &[7; 8]))
        .unwrap()
        .unwrap();
    assert_eq!(one.data, vec![7; 8]);
    assert!(
        r.push(&upd(c, Fragmentation::First, &[1; 8]))
            .unwrap()
            .is_none()
    );
    let done = r.push(&upd(c, Fragmentation::Last, &[])).unwrap().unwrap();
    assert_eq!(done.data, vec![1; 8]);
    assert!(
        r.push(&upd(c, Fragmentation::First, &[1; 5]))
            .unwrap()
            .is_none()
    );
    assert!(
        r.push(&upd(c, Fragmentation::Next, &[2; 2]))
            .unwrap()
            .is_none()
    );
    let done = r.push(&upd(c, Fragmentation::Last, &[3])).unwrap().unwrap();
    assert_eq!(done.data, [1, 1, 1, 1, 1, 2, 2, 3]);
    // One octet over on the last fragment of a sequence that was at the bound minus one.
    assert!(
        r.push(&upd(c, Fragmentation::First, &[1; 7]))
            .unwrap()
            .is_none()
    );
    assert!(r.push(&upd(c, Fragmentation::Last, &[3, 3])).is_err());
    // Compressed updates are unsupported, whatever the fragmentation.
    let comp = Update {
        code: c,
        fragmentation: Fragmentation::Single,
        compression_flags: Some(0x20),
        data: &[],
    };
    assert!(matches!(r.push(&comp), Err(Error::Unsupported(_))));
    // Recovers after errors.
    assert!(
        r.push(&upd(c, Fragmentation::Single, &[1]))
            .unwrap()
            .is_some()
    );
}

#[test]
fn typed_wrappers_hand_bodies_to_display() {
    // DERIVED: an empty TS_UPDATE_BITMAP_DATA (updateType 1, zero rectangles).
    let body = [0x01, 0x00, 0x00, 0x00];
    assert_eq!(bitmap_rects(UpdateCode::Bitmap, &body).unwrap().len(), 0);
    assert!(bitmap_rects(UpdateCode::Palette, &body).is_err());
    let mut fb = Framebuffer::new(2, 2, 16).unwrap();
    assert!(apply_palette_update(&mut fb, UpdateCode::Bitmap, &[]).is_err());
    // A 16 bpp framebuffer refuses palettes, through the display decoder.
    assert!(apply_palette_update(&mut fb, UpdateCode::Palette, &[]).is_err());
}

#[test]
fn end_to_end_output_pdu_with_fragments() {
    // DERIVED: one PDU carrying First and Last fragments of one bitmap update.
    let mut updates = Vec::new();
    upd(UpdateCode::Bitmap, Fragmentation::First, &[1, 0, 0])
        .encode_into(&mut updates)
        .unwrap();
    upd(UpdateCode::Bitmap, Fragmentation::Last, &[0])
        .encode_into(&mut updates)
        .unwrap();
    let wire = plain(updates).encode().unwrap();
    let (pdu, _) = OutputPdu::decode(&wire, false).unwrap();
    let mut r = Reassembler::new(64);
    let mut done = None;
    for u in pdu.parse_updates().unwrap() {
        done = r.push(&u).unwrap();
    }
    assert_eq!(done.unwrap().data, [1, 0, 0, 0]);
}

/// MS-RDPBCGR 3.2.5.8.1.2 says the data after `dataSignature` can be encrypted, and the packet
/// layout figures of 5.3.8 draw only header, length, MAC and one encrypted "Data" box, so the
/// optional `numEvents` octet is ciphertext when the PDU is encrypted.
#[test]
fn encrypted_event_count_octet_is_part_of_the_ciphertext() {
    let mut wire = vec![0x80, 0x00]; // flags ENCRYPTED, header numEvents 0, length1
    wire.extend_from_slice(&[1, 2, 3, 4, 5, 6, 7, 8]); // dataSignature
    wire.extend_from_slice(&[0x10, 0xAA, 0xBB]); // ciphertext, first octet is the count
    wire[1] = u8::try_from(wire.len()).unwrap();
    let (pdu, used) = InputPdu::decode(&wire, false).unwrap();
    assert_eq!(used, wire.len());
    assert_eq!(pdu.num_events, 0);
    assert_eq!(pdu.events, [0x10, 0xAA, 0xBB]);
    assert_eq!(pdu.encode().unwrap(), wire);
    let mut too_many = pdu.clone();
    too_many.num_events = 20;
    assert!(too_many.encode().is_err());
}
