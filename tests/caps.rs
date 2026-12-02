//! Row `rdp.capabilities`. The vector is the combined capabilities of the Demand Active PDU dump in
//! MS-RDPBCGR 4.1.12 (decrypted `TS_DEMAND_ACTIVE_PDU`, from `numberCapabilities` for 337 octets).
//! That dump's Font Capability Set is 4 octets long (the page calls it a bug), and several
//! fields the server left uninitialised are non-zero, so exact re-encoding is asserted only for
//! sets whose ignored fields are zero.

use rdpkit::Error;
use rdpkit::caps::{
    Bitmap, CapabilitySet, General, Input, VirtualChannel, decode_list, encode_list,
};

const COMBINED: [u8; 337] = [
    0x0d, 0x00, 0x00, 0x00, 0x09, 0x00, 0x08, 0x00, 0xea, 0x03, 0xdc, 0xe2, 0x01, 0x00, 0x18, 0x00,
    0x01, 0x00, 0x03, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, 0x1d, 0x04, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x01, 0x01, 0x14, 0x00, 0x08, 0x00, 0x02, 0x00, 0x00, 0x00, 0x16, 0x00, 0x28, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x70, 0xf6, 0x13, 0xf3, 0x01, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00,
    0x18, 0x00, 0x00, 0x00, 0x9c, 0xf6, 0x13, 0xf3, 0x61, 0xa6, 0x82, 0x80, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x50, 0x91, 0xbf, 0x0e, 0x00, 0x04, 0x00, 0x02, 0x00, 0x1c, 0x00, 0x18, 0x00, 0x01, 0x00,
    0x01, 0x00, 0x01, 0x00, 0x00, 0x05, 0x00, 0x04, 0x00, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00,
    0x01, 0x00, 0x00, 0x00, 0x03, 0x00, 0x58, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x40, 0x42, 0x0f, 0x00, 0x01, 0x00, 0x14, 0x00,
    0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x22, 0x00, 0x01, 0x01, 0x01, 0x01, 0x01, 0x00, 0x00, 0x01,
    0x01, 0x01, 0x01, 0x01, 0x00, 0x00, 0x00, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x00,
    0x01, 0x01, 0x01, 0x01, 0x00, 0x00, 0x00, 0x00, 0xa1, 0x06, 0x00, 0x00, 0x40, 0x42, 0x0f, 0x00,
    0x40, 0x42, 0x0f, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x0a, 0x00, 0x08, 0x00,
    0x06, 0x00, 0x00, 0x00, 0x12, 0x00, 0x08, 0x00, 0x01, 0x00, 0x00, 0x00, 0x08, 0x00, 0x0a, 0x00,
    0x01, 0x00, 0x19, 0x00, 0x19, 0x00, 0x0d, 0x00, 0x58, 0x00, 0x35, 0x00, 0x00, 0x00, 0xa1, 0x06,
    0x00, 0x00, 0x40, 0x42, 0x0f, 0x00, 0x0c, 0xf6, 0x13, 0xf3, 0x93, 0x5a, 0x37, 0xf3, 0x00, 0x90,
    0x30, 0xe1, 0x34, 0x1c, 0x38, 0xf3, 0x40, 0xf6, 0x13, 0xf3, 0x04, 0x00, 0x00, 0x00, 0x4c, 0x54,
    0xdc, 0xe2, 0x08, 0x50, 0xdc, 0xe2, 0x01, 0x00, 0x00, 0x00, 0x08, 0x50, 0xdc, 0xe2, 0x00, 0x00,
    0x00, 0x00, 0x38, 0xf6, 0x13, 0xf3, 0x2e, 0x05, 0x38, 0xf3, 0x08, 0x50, 0xdc, 0xe2, 0x2c, 0xf6,
    0x13, 0xf3, 0x00, 0x00, 0x00, 0x00, 0x08, 0x00, 0x0a, 0x00, 0x01, 0x00, 0x19, 0x00, 0x17, 0x00,
    0x08, 0x00, 0x00, 0x00, 0x00, 0x00, 0x18, 0x00, 0x0b, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00,
];

fn walk() -> Vec<(CapabilitySet, &'static [u8])> {
    let mut rest = &COMBINED[4..];
    let mut v = Vec::new();
    while !rest.is_empty() {
        let (set, used) = CapabilitySet::decode(rest).unwrap();
        v.push((set, &rest[..used]));
        rest = &rest[used..];
    }
    v
}

#[test]
fn capability_sets_round_trip() {
    let sets = decode_list(&COMBINED).unwrap();
    let types: Vec<u16> = sets.iter().map(CapabilitySet::cap_type).collect();
    assert_eq!(
        types,
        [
            9, 1, 0x14, 0x16, 0x0e, 2, 3, 0x0a, 0x12, 8, 0x0d, 0x17, 0x18
        ]
    );

    // Typed fields, from the annotations in 4.1.12.
    assert_eq!(
        sets[1],
        CapabilitySet::General(General {
            os_major_type: 1,
            os_minor_type: 3,
            protocol_version: 0x0200,
            extra_flags: 0x041d,
            refresh_rect_support: 1,
            suppress_output_support: 1,
        })
    );
    assert_eq!(
        sets[2],
        CapabilitySet::VirtualChannel(VirtualChannel {
            flags: 2,
            vc_chunk_size: None
        })
    );
    let CapabilitySet::Bitmap(b) = &sets[5] else {
        panic!("not bitmap")
    };
    assert_eq!(
        (
            b.preferred_bits_per_pixel,
            b.desktop_width,
            b.desktop_height
        ),
        (24, 1280, 1024)
    );
    assert_eq!(
        (b.desktop_resize_flag, b.multiple_rectangle_support),
        (1, 1)
    );
    let CapabilitySet::Order(o) = &sets[6] else {
        panic!("not order")
    };
    assert_eq!(o.order_flags, 0x0022);
    assert_eq!(o.desktop_save_size, 1_000_000);
    assert_eq!(o.desktop_save_y_granularity, 20);
    assert_eq!(o.order_support[0..5], [1; 5]);
    assert_eq!(o.order_support[5..7], [0; 2]);
    assert_eq!(o.order_support[0x1b], 1);
    let CapabilitySet::Input(i) = &sets[10] else {
        panic!("not input")
    };
    assert_eq!(i.input_flags, 0x0035);
    assert_eq!(i.keyboard_layout, 0x06a1);
    assert_eq!(i.ime_file_name[..4], [0x00, 0x90, 0x30, 0xe1]);
    // The 4-octet Font set carries no data and is kept as such.
    assert_eq!(
        sets[4],
        CapabilitySet::Unknown {
            cap_type: 0x0e,
            data: Vec::new()
        }
    );

    // Byte-exact where nothing ignored is non-zero.
    for (set, raw) in walk() {
        let mut out = Vec::new();
        set.encode(&mut out).unwrap();
        match set {
            CapabilitySet::Order(_) | CapabilitySet::Input(_) => {
                assert_eq!(CapabilitySet::decode(&out).unwrap().0, set);
            }
            _ => assert_eq!(out, raw, "type {}", set.cap_type()),
        }
    }

    // The list as a whole survives encode then decode.
    let again = encode_list(&sets).unwrap();
    assert_eq!(decode_list(&again).unwrap(), sets);
}

#[test]
fn unknown_set_round_trips_opaque() {
    let set = CapabilitySet::Unknown {
        cap_type: 0x7777,
        data: vec![1, 2, 3],
    };
    let mut out = Vec::new();
    set.encode(&mut out).unwrap();
    assert_eq!(out, [0x77, 0x77, 7, 0, 1, 2, 3]);
    assert_eq!(CapabilitySet::decode(&out).unwrap(), (set, 7));
}

#[test]
fn virtual_channel_with_chunk_size() {
    let set = CapabilitySet::VirtualChannel(VirtualChannel {
        flags: 1,
        vc_chunk_size: Some(1600),
    });
    let mut out = Vec::new();
    set.encode(&mut out).unwrap();
    assert_eq!(out, [0x14, 0, 12, 0, 1, 0, 0, 0, 0x40, 0x06, 0, 0]);
    assert_eq!(CapabilitySet::decode(&out).unwrap().0, set);
}

#[test]
fn input_and_bitmap_are_constructible() {
    // Public fields can be built without the decoder; ime_file_name is raw.
    let i = Input {
        input_flags: 1,
        keyboard_layout: 0x409,
        keyboard_type: 4,
        keyboard_sub_type: 0,
        keyboard_function_key: 12,
        ime_file_name: [0; 64],
    };
    let mut out = Vec::new();
    CapabilitySet::Input(i).encode(&mut out).unwrap();
    assert_eq!(out.len(), 88);
    assert_eq!(&out[..4], [0x0d, 0, 0x58, 0]);
    let _ = Bitmap {
        preferred_bits_per_pixel: 32,
        receive_1_bit_per_pixel: 1,
        receive_4_bits_per_pixel: 1,
        receive_8_bits_per_pixel: 1,
        desktop_width: 1,
        desktop_height: 1,
        desktop_resize_flag: 0,
        bitmap_compression_flag: 1,
        high_color_flags: 0,
        drawing_flags: 0,
        multiple_rectangle_support: 1,
    };
}

#[test]
fn length_shorter_than_header_is_invalid() {
    for len in [0u8, 3] {
        assert_eq!(
            CapabilitySet::decode(&[1, 0, len, 0, 0, 0]),
            Err(Error::Invalid("capability set length"))
        );
    }
}

#[test]
fn length_past_buffer_is_truncated() {
    assert_eq!(
        CapabilitySet::decode(&[0x14, 0, 8, 0, 2, 0, 0]),
        Err(Error::Truncated)
    );
    assert_eq!(CapabilitySet::decode(&[1, 0, 4]), Err(Error::Truncated));
}

#[test]
fn truncated_typed_body_is_rejected() {
    // Every proper prefix of the General set (24 octets) fails; the full set decodes.
    let (_, raw) = &walk()[1];
    for n in 0..raw.len() {
        assert!(CapabilitySet::decode(&raw[..n]).is_err(), "prefix {n}");
    }
    // A header that claims a short General set is invalid, not a short read.
    assert_eq!(
        CapabilitySet::decode(&[1, 0, 8, 0, 0, 0, 0, 0]),
        Err(Error::Invalid("general capability set length"))
    );
}

#[test]
fn list_errors() {
    assert_eq!(decode_list(&[1, 0]), Err(Error::Truncated));
    // Count says two sets, one present.
    assert_eq!(
        decode_list(&[2, 0, 0, 0, 0x0e, 0, 4, 0]),
        Err(Error::Truncated)
    );
    // Octets after the last set.
    assert_eq!(
        decode_list(&[1, 0, 0, 0, 0x0e, 0, 4, 0, 0]),
        Err(Error::Invalid("octets after the last capability set"))
    );
}

#[test]
fn oversized_unknown_is_too_long() {
    let set = CapabilitySet::Unknown {
        cap_type: 0x7777,
        data: vec![0; 65532],
    };
    let mut out = Vec::new();
    assert_eq!(set.encode(&mut out), Err(Error::TooLong("capability set")));
    assert_eq!(out.len(), 0);
}
