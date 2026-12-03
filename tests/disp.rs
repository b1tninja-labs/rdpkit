//! Row `rdp.disp`: display control channel PDUs (MS-RDPEDISP).
//!
//! MS-RDPEDISP section 4 holds no examples, so every vector here is DERIVED from the field tables of
//! 2.2.1.1, 2.2.2.1, 2.2.2.2 and 2.2.2.2.1 (all fields little-endian).

use rdpkit::Error;
use rdpkit::disp::{
    CHANNEL_NAME, CapsPdu, DispPdu, MONITOR_PRIMARY, Monitor, MonitorLayoutPdu, Orientation,
};

fn hex(s: &str) -> Vec<u8> {
    let s: String = s.split_whitespace().collect();
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

// DERIVED: caps, 2 monitors, factors 4096 and 2160.
const CAPS: &str = "05000000 14000000 02000000 00100000 70080000";
// DERIVED: one primary 1920x1080 at (0,0), 600x340 mm, landscape, 100% / 100%.
const ONE: &str = "02000000 38000000 28000000 01000000 \
    01000000 00000000 00000000 80070000 38040000 58020000 54010000 00000000 64000000 64000000";
// DERIVED: primary 1920x1080 plus a second 1280x1024 at (-1280, 0), portrait, 150% / 140%.
const TWO: &str = "02000000 60000000 28000000 02000000 \
    01000000 00000000 00000000 80070000 38040000 58020000 54010000 00000000 64000000 64000000 \
    00000000 00FBFFFF 00000000 00050000 00040000 00000000 00000000 5A000000 96000000 8C000000";

fn mon(left: i32, top: i32, w: u32, h: u32) -> Monitor {
    Monitor {
        flags: 0,
        left,
        top,
        width: w,
        height: h,
        physical_width: 0,
        physical_height: 0,
        orientation: 0,
        desktop_scale_factor: 100,
        device_scale_factor: 100,
    }
}
fn primary(w: u32, h: u32) -> Monitor {
    Monitor {
        flags: MONITOR_PRIMARY,
        ..mon(0, 0, w, h)
    }
}
fn layout(monitors: Vec<Monitor>) -> DispPdu {
    DispPdu::MonitorLayout(MonitorLayoutPdu { monitors })
}

#[test]
fn channel_name_is_the_one_in_2_1() {
    assert_eq!(CHANNEL_NAME, "Microsoft::Windows::RDS::DisplayControl");
}

#[test]
fn caps_roundtrip_and_bytes() {
    let pdu = DispPdu::Caps(CapsPdu {
        max_num_monitors: 2,
        max_monitor_area_factor_a: 4096,
        max_monitor_area_factor_b: 2160,
    });
    assert_eq!(pdu.encode().unwrap(), hex(CAPS));
    assert_eq!(DispPdu::decode(&hex(CAPS)).unwrap(), pdu);
}

#[test]
fn caps_max_area_is_the_product() {
    let c = CapsPdu {
        max_num_monitors: 2,
        max_monitor_area_factor_a: 4096,
        max_monitor_area_factor_b: 2160,
    };
    assert_eq!(c.max_area(), 2 * 4096 * 2160);
    let big = CapsPdu {
        max_num_monitors: u32::MAX,
        max_monitor_area_factor_a: u32::MAX,
        max_monitor_area_factor_b: u32::MAX,
    };
    assert_eq!(big.max_area(), u128::from(u32::MAX).pow(3));
}

#[test]
fn layout_one_monitor_bytes_and_roundtrip() {
    let pdu = layout(vec![Monitor {
        physical_width: 600,
        physical_height: 340,
        ..primary(1920, 1080)
    }]);
    assert_eq!(pdu.encode().unwrap(), hex(ONE));
    assert_eq!(DispPdu::decode(&hex(ONE)).unwrap(), pdu);
}

#[test]
fn layout_two_monitors_negative_left() {
    let DispPdu::MonitorLayout(l) = DispPdu::decode(&hex(TWO)).unwrap() else {
        panic!("not a layout");
    };
    assert_eq!(l.monitors.len(), 2);
    let m = &l.monitors[1];
    assert_eq!((m.left, m.top, m.width, m.height), (-1280, 0, 1280, 1024));
    assert!(!m.is_primary());
    assert_eq!(m.orientation(), Some(Orientation::Portrait));
    assert_eq!(m.scale_factors(), Some((150, 140)));
    assert_eq!(m.physical_size(), None);
    assert_eq!(
        DispPdu::MonitorLayout(l.clone()).encode().unwrap(),
        hex(TWO)
    );
    l.check_geometry().unwrap();
}

#[test]
fn ignorable_fields_are_carried_not_rejected() {
    let mut m = primary(1920, 1080);
    m.physical_width = 5;
    m.orientation = 45;
    m.desktop_scale_factor = 600;
    m.device_scale_factor = 120;
    let bytes = layout(vec![m]).encode().unwrap();
    let DispPdu::MonitorLayout(l) = DispPdu::decode(&bytes).unwrap() else {
        panic!()
    };
    assert_eq!(l.monitors[0], m);
    assert_eq!(m.physical_size(), None);
    assert_eq!(m.orientation(), None);
    assert_eq!(m.scale_factors(), None);
}

#[test]
fn scale_and_physical_boundaries() {
    let mut m = primary(200, 200);
    m.physical_width = 10;
    m.physical_height = 10_000;
    m.desktop_scale_factor = 500;
    m.device_scale_factor = 180;
    assert_eq!(m.physical_size(), Some((10, 10_000)));
    assert_eq!(m.scale_factors(), Some((500, 180)));
    m.physical_height = 10_001;
    m.desktop_scale_factor = 99;
    assert_eq!(m.physical_size(), None);
    assert_eq!(m.scale_factors(), None);
}

#[test]
fn dimension_limits_enforced_both_ways() {
    for (w, h, ok) in [
        (200, 200, true),
        (8192, 8192, true),
        (198, 200, false),
        (8194, 200, false),
        (200, 199, false),
        (200, 8193, false),
        (201, 200, false), // odd width (and in range)
        (202, 201, true),  // odd height is allowed
    ] {
        let r = layout(vec![primary(w, h)]).encode();
        assert_eq!(r.is_ok(), ok, "{w}x{h}");
        // Same verdict on decode, forging the bytes from a valid layout.
        let mut b = layout(vec![primary(1920, 1080)]).encode().unwrap();
        b[28..32].copy_from_slice(&w.to_le_bytes());
        b[32..36].copy_from_slice(&h.to_le_bytes());
        assert_eq!(DispPdu::decode(&b).is_ok(), ok, "decode {w}x{h}");
    }
}

#[test]
fn primary_must_be_at_origin_and_unique() {
    let off = Monitor {
        flags: MONITOR_PRIMARY,
        ..mon(10, 0, 800, 600)
    };
    assert!(matches!(layout(vec![off]).encode(), Err(Error::Invalid(_))));
    let two = layout(vec![
        primary(800, 600),
        Monitor {
            flags: 1,
            ..mon(0, 0, 800, 600)
        },
    ]);
    assert!(matches!(two.encode(), Err(Error::Invalid(_))));
    // Decode refuses the same.
    let mut b = layout(vec![primary(800, 600)]).encode().unwrap();
    b[20..24].copy_from_slice(&5i32.to_le_bytes());
    assert!(matches!(DispPdu::decode(&b), Err(Error::Invalid(_))));
}

#[test]
fn header_and_size_field_checks() {
    // Type unknown.
    let mut b = hex(CAPS);
    b[0] = 9;
    assert!(matches!(DispPdu::decode(&b), Err(Error::Unsupported(_))));
    // Length disagreeing with the type.
    let mut b = hex(CAPS);
    b[4] = 0x18;
    b.extend_from_slice(&[0; 4]);
    assert!(matches!(DispPdu::decode(&b), Err(Error::Invalid(_))));
    // Trailing data after the length.
    let mut b = hex(CAPS);
    b.push(0);
    assert!(matches!(DispPdu::decode(&b), Err(Error::Invalid(_))));
    // MonitorLayoutSize not 40.
    let mut b = hex(ONE);
    b[8] = 44;
    assert!(matches!(DispPdu::decode(&b), Err(Error::Invalid(_))));
    // Length below the header.
    let mut b = hex(CAPS);
    b[4] = 4;
    assert!(matches!(DispPdu::decode(&b), Err(Error::Invalid(_))));
}

#[test]
fn every_truncation_is_an_error_and_never_a_panic() {
    for full in [hex(CAPS), hex(ONE), hex(TWO)] {
        for n in 0..full.len() {
            assert!(DispPdu::decode(&full[..n]).is_err(), "prefix {n}");
        }
    }
}

#[test]
fn huge_monitor_count_is_rejected_without_allocating() {
    let mut b = hex(ONE);
    b[12..16].copy_from_slice(&u32::MAX.to_le_bytes());
    assert!(matches!(DispPdu::decode(&b), Err(Error::Invalid(_))));
    // Count smaller than the data.
    let mut b = hex(TWO);
    b[12] = 1;
    assert!(matches!(DispPdu::decode(&b), Err(Error::Invalid(_))));
    // Length field claiming more than the buffer holds.
    let mut b = hex(ONE);
    b[4..8].copy_from_slice(&u32::MAX.to_le_bytes());
    assert_eq!(DispPdu::decode(&b), Err(Error::Truncated));
}

#[test]
fn check_layout_against_caps() {
    let caps = CapsPdu {
        max_num_monitors: 2,
        max_monitor_area_factor_a: 1920,
        max_monitor_area_factor_b: 1080,
    };
    let ok = MonitorLayoutPdu {
        monitors: vec![primary(1920, 1080), mon(1920, 0, 1920, 1080)],
    };
    caps.check_layout(&ok).unwrap();
    let three = MonitorLayoutPdu {
        monitors: vec![
            primary(200, 200),
            mon(200, 0, 200, 200),
            mon(400, 0, 200, 200),
        ],
    };
    assert!(caps.check_layout(&three).is_err());
    let big = MonitorLayoutPdu {
        monitors: vec![primary(4096, 2160)],
    };
    assert!(caps.check_layout(&big).is_err());
    // Exactly at the limit passes.
    let exact = MonitorLayoutPdu {
        monitors: vec![primary(2 * 1920, 1080)],
    };
    caps.check_layout(&exact).unwrap();
}

#[test]
fn geometry_overlap_and_adjacency() {
    let g = |v: Vec<Monitor>| MonitorLayoutPdu { monitors: v }.check_geometry();
    g(vec![primary(800, 600)]).unwrap();
    g(vec![primary(800, 600), mon(800, 0, 800, 600)]).unwrap();
    // Corner touch only.
    g(vec![primary(800, 600), mon(800, 600, 800, 600)]).unwrap();
    assert!(g(vec![primary(800, 600), mon(799, 0, 800, 600)]).is_err());
    // Gap.
    assert!(g(vec![primary(800, 600), mon(900, 0, 800, 600)]).is_err());
    // Three in a row, the last touching only the middle one: fine.
    g(vec![
        primary(800, 600),
        mon(800, 0, 800, 600),
        mon(1600, 0, 800, 600),
    ])
    .unwrap();
    // Third monitor floating.
    assert!(
        g(vec![
            primary(800, 600),
            mon(800, 0, 800, 600),
            mon(5000, 0, 800, 600)
        ])
        .is_err()
    );
}

#[test]
fn empty_layout_roundtrips() {
    // Unverified in the specification: NumMonitors of zero is accepted.
    let p = layout(vec![]);
    let b = p.encode().unwrap();
    assert_eq!(b, hex("02000000 10000000 28000000 00000000"));
    assert_eq!(DispPdu::decode(&b).unwrap(), p);
}
