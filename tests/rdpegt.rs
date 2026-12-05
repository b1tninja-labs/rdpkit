//! Rows `rdp.rdpegt.*`: MS-RDPEGT. The vectors are the annotated dumps of 4.1 (a
//! `GEOMETRY_UPDATE`, with the `RGNDATA` of 4.1.1) and 4.2 (a `GEOMETRY_CLEAR`). The store is
//! exercised through a real `DvcManager`. What the text leaves open (the length of a message, an
//! ignorable region, the bounds) is a CHOSEN reading, marked in `docs/notes/rdpegt.md`.

use rdpkit::Error;
use rdpkit::dvc::{CapsRequest, DvcPdu, Sender};
use rdpkit::dvc_manager::{DvcLimits, DvcManager};
use rdpkit::rdpegt::{
    CHANNEL_NAME, Event, GeometryClient, GeometryLimits, GeometryUpdate, MAX_RECTS, Pdu, Rect,
    Region,
};

fn hex(s: &str) -> Vec<u8> {
    let digits: Vec<u8> = s
        .bytes()
        .filter(u8::is_ascii_hexdigit)
        .map(|c| u8::try_from((c as char).to_digit(16).unwrap()).unwrap())
        .collect();
    digits.chunks(2).map(|p| (p[0] << 4) | p[1]).collect()
}

/// 4.1: 121 octets, `cbGeometryData` 120.
const UPDATE: &str = "78000000 01000000 22020400 BA7A0080 01000000 00000000 E2010300 00000000
10000000 8A000000 F0010000 7E010000 23010000 72000000 78040000 CA020000
02000000 30000000 20000000 01000000 01000000 00000000 00000000 00000000
E0010000 F4000000 00000000 00000000 E0010000 F4000000 00";

/// 4.2: 73 octets, `cbGeometryData` 72.
const CLEAR: &str = "48000000 01000000 22020400 BA7A0080 02000000 00000000 00000000 00000000
00000000 00000000 00000000 00000000 00000000 00000000 00000000 00000000
00000000 00000000 00";

const MAPPING: u64 = 0x8000_7ABA_0004_0222;

fn rect(left: i32, top: i32, right: i32, bottom: i32) -> Rect {
    Rect {
        left,
        top,
        right,
        bottom,
    }
}

fn update_pdu() -> GeometryUpdate {
    match Pdu::decode(&hex(UPDATE)).unwrap() {
        Pdu::Update(u) => u,
        Pdu::Clear { .. } => panic!("not an update"),
    }
}

#[test]
fn spec_dumps_decode_and_encode_to_the_same_octets() {
    let raw = hex(UPDATE);
    assert_eq!(raw.len(), 121);
    let u = update_pdu();
    assert_eq!(u.mapping_id, MAPPING);
    assert_eq!(u.top_level_id, 0x3_01E2);
    assert_eq!(u.tracked, rect(16, 138, 496, 382));
    // The annotations of TopLevelTop and TopLevelBottom spell their octets "71000000" and
    // "CA010000" but give the values 114 and 714, which are the octets of the raw dump (0x72 and
    // 0x2CA). The raw dump is used.
    assert_eq!(u.top_level, rect(291, 114, 1144, 714));
    assert_eq!(
        u.region,
        Region {
            bound: rect(0, 0, 480, 244),
            rects: vec![rect(0, 0, 480, 244)]
        }
    );
    assert!(!u.region.is_ignorable());
    assert_eq!(Pdu::Update(u).encode().unwrap(), raw);

    let raw = hex(CLEAR);
    assert_eq!(raw.len(), 73);
    assert_eq!(
        Pdu::decode(&raw).unwrap(),
        Pdu::Clear {
            mapping_id: MAPPING
        }
    );
    assert_eq!(
        Pdu::Clear {
            mapping_id: MAPPING
        }
        .encode()
        .unwrap(),
        raw
    );

    // 4.1.1: the RGNDATA alone.
    let region = hex(
        "20000000 01000000 01000000 00000000 00000000 00000000 E0010000 F4000000
         00000000 00000000 E0010000 F4000000",
    );
    assert_eq!(region.len(), 48);
    let r = Region::decode(&region).unwrap();
    assert_eq!(r.rects.len(), 1);
    assert_eq!(r.encode().unwrap(), region);
}

#[test]
fn the_message_may_omit_the_reserved_octet() {
    // 2.2.1.1 calls cbGeometryData the length of the message; both examples count one octet
    // less than they hold. Both lengths are accepted.
    let raw = hex(UPDATE);
    assert_eq!(
        Pdu::decode(&raw[..120]).unwrap(),
        Pdu::decode(&raw).unwrap()
    );
    let raw = hex(CLEAR);
    assert_eq!(
        Pdu::decode(&raw[..72]).unwrap(),
        Pdu::Clear {
            mapping_id: MAPPING
        }
    );
    // Two octets more than cbGeometryData is too many.
    let mut raw = hex(UPDATE);
    raw.push(0);
    assert_eq!(
        Pdu::decode(&raw),
        Err(Error::Invalid("octets after the message"))
    );
    // One octet short of cbGeometryData is truncated.
    let raw = hex(UPDATE);
    assert_eq!(Pdu::decode(&raw[..119]), Err(Error::Truncated));
}

#[test]
fn a_clear_checks_nothing_after_update_type() {
    // 2.2.1.1: for a clear only MappingId, Version and cbGeometryData are valid.
    let mut raw = hex(CLEAR);
    raw[20..24].copy_from_slice(&7u32.to_le_bytes()); // Flags
    raw[64..68].copy_from_slice(&9u32.to_le_bytes()); // GeometryType
    raw[24] = 0xFF; // TopLevelId
    assert_eq!(
        Pdu::decode(&raw).unwrap(),
        Pdu::Clear {
            mapping_id: MAPPING
        }
    );
}

#[test]
fn malformed_messages_are_errors_not_panics() {
    for v in [UPDATE, CLEAR] {
        let raw = hex(v);
        for n in 0..raw.len() {
            let _ = Pdu::decode(&raw[..n]);
        }
    }
    let good = hex(UPDATE);
    let with = |at: usize, v: u32| {
        let mut r = good.clone();
        r[at..at + 4].copy_from_slice(&v.to_le_bytes());
        Pdu::decode(&r)
    };
    assert_eq!(with(0, 71), Err(Error::Invalid("cbGeometryData")));
    assert_eq!(with(4, 2), Err(Error::Invalid("Version")));
    assert_eq!(with(16, 3), Err(Error::Invalid("UpdateType")));
    assert_eq!(with(16, 0), Err(Error::Invalid("UpdateType")));
    assert_eq!(with(20, 1), Err(Error::Invalid("Flags")));
    assert_eq!(with(64, 1), Err(Error::Invalid("GeometryType")));
    assert_eq!(with(68, 47), Err(Error::Invalid("cbGeometryBuffer")));
    // RGNDATA: dwSize, iType, nCount that runs past the buffer or past the bound.
    assert_eq!(with(72, 16), Err(Error::Invalid("RGNDATAHEADER dwSize")));
    assert_eq!(with(76, 2), Err(Error::Invalid("RGNDATAHEADER iType")));
    assert_eq!(with(80, 2), Err(Error::Truncated));
    assert_eq!(
        with(80, 0),
        Err(Error::Invalid("octets after the last rectangle"))
    );
    assert_eq!(with(80, u32::MAX), Err(Error::TooLong("nCount")));
    assert!(Pdu::decode(&[]).is_err());
}

#[test]
fn a_region_that_must_be_ignored() {
    // 2.2.1.1: nCount zero, or no rectangle intersecting rcBound.
    let empty = Region {
        bound: rect(0, 0, 10, 10),
        rects: vec![],
    };
    assert!(empty.is_ignorable());
    let apart = Region {
        bound: rect(0, 0, 10, 10),
        rects: vec![rect(10, 0, 20, 10), rect(-5, -5, 0, 0)],
    };
    assert!(apart.is_ignorable());
    let touching = Region {
        bound: rect(0, 0, 10, 10),
        rects: vec![rect(10, 0, 20, 10), rect(9, 9, 12, 12)],
    };
    assert!(!touching.is_ignorable());
    // An empty rectangle intersects nothing.
    let degenerate = Region {
        bound: rect(0, 0, 10, 10),
        rects: vec![rect(5, 5, 5, 8)],
    };
    assert!(degenerate.is_ignorable());
    // Zero rectangles round-trip.
    assert_eq!(Region::decode(&empty.encode().unwrap()).unwrap(), empty);
}

#[test]
fn encoding_refuses_too_many_rectangles() {
    let r = Region {
        bound: Rect::default(),
        rects: vec![Rect::default(); MAX_RECTS + 1],
    };
    assert_eq!(r.encode(), Err(Error::TooLong("rectangles")));
    let ok = Region {
        bound: Rect::default(),
        rects: vec![Rect::default(); MAX_RECTS],
    };
    assert_eq!(Region::decode(&ok.encode().unwrap()).unwrap(), ok);
}

// ---------------------------------------------------------------------------------------------
// The client
// ---------------------------------------------------------------------------------------------

const CH: u32 = 3;

struct Rig {
    manager: DvcManager,
    client: GeometryClient,
}

impl Rig {
    fn new(limits: GeometryLimits) -> Self {
        let client = GeometryClient::with_limits(limits);
        let mut manager = DvcManager::new(DvcLimits::default());
        manager.register(CHANNEL_NAME, client.handler()).unwrap();
        manager
            .handle(&DvcPdu::CapsRequest(CapsRequest::V1).encode().unwrap())
            .unwrap();
        let out = manager
            .handle(
                &DvcPdu::CreateRequest {
                    channel_id: CH,
                    priority: 0,
                    name: CHANNEL_NAME.to_vec(),
                }
                .encode()
                .unwrap(),
            )
            .unwrap();
        assert_eq!(out.len(), 1);
        assert!(matches!(
            DvcPdu::decode(&out[0], Sender::Client).unwrap(),
            DvcPdu::CreateResponse { status: 0, .. }
        ));
        Self { manager, client }
    }

    /// Send a message; the client never replies, and the result says whether the manager closed
    /// the channel.
    fn send(&mut self, data: Vec<u8>) -> bool {
        let out = self
            .manager
            .handle(
                &DvcPdu::Data {
                    channel_id: CH,
                    data,
                }
                .encode()
                .unwrap(),
            )
            .unwrap();
        out.iter()
            .any(|p| matches!(DvcPdu::decode(p, Sender::Client), Ok(DvcPdu::Close { .. })))
    }
}

fn update_for(id: u64, top: i32) -> Vec<u8> {
    let mut u = update_pdu();
    u.mapping_id = id;
    u.tracked.top = top;
    Pdu::Update(u).encode().unwrap()
}

#[test]
fn updates_create_and_replace_and_clears_delete() {
    let mut r = Rig::new(GeometryLimits::default());
    assert!(!r.send(hex(UPDATE)));
    assert_eq!(r.client.mapping_ids(), vec![MAPPING]);
    assert_eq!(r.client.mapping(MAPPING).unwrap(), update_pdu());
    // The same id again replaces the geometry (2.2.1.1).
    r.send(update_for(MAPPING, 99));
    assert_eq!(r.client.mapping_count(), 1);
    assert_eq!(r.client.mapping(MAPPING).unwrap().tracked.top, 99);
    // A second mapping.
    r.send(update_for(5, 0));
    assert_eq!(r.client.mapping_ids(), vec![5, MAPPING]);
    // Clear (3.1.3): the mapping goes; a clear for an unknown id is ignored.
    r.send(hex(CLEAR));
    assert_eq!(r.client.mapping_ids(), vec![5]);
    r.send(hex(CLEAR));
    assert_eq!(r.client.mapping_ids(), vec![5]);
    assert_eq!(
        r.client.take_events(),
        vec![
            Event::Created(MAPPING),
            Event::Updated(MAPPING),
            Event::Created(5),
            Event::Cleared(MAPPING),
            Event::ClearIgnored(MAPPING),
        ]
    );
    assert_eq!(r.client.take_events(), vec![]);
}

#[test]
fn closing_the_channel_drops_every_mapping() {
    let mut r = Rig::new(GeometryLimits::default());
    r.send(update_for(1, 0));
    r.send(update_for(2, 0));
    assert_eq!(r.client.channel_id(), Some(CH));
    r.manager
        .handle(&DvcPdu::Close { channel_id: CH }.encode().unwrap())
        .unwrap();
    assert_eq!(r.client.mapping_count(), 0);
    assert_eq!(r.client.channel_id(), None);
    assert!(r.client.take_events().contains(&Event::Dropped(2)));
}

/// Captured from Windows Server 2025, 2026-12-05: the server creates the Geometry channel (priority 0) with channel
/// ids 11 and 12 within a millisecond of each other, and again later, while the first is still open. A client that
/// refuses every create after the first loses the channel the server then uses.
#[test]
fn several_channels_are_open_at_once_and_each_close_drops_only_its_mappings() {
    let mut r = Rig::new(GeometryLimits::default());
    r.send(update_for(1, 0));
    let out = r
        .manager
        .handle(
            &DvcPdu::CreateRequest {
                channel_id: 12,
                priority: 0,
                name: CHANNEL_NAME.to_vec(),
            }
            .encode()
            .unwrap(),
        )
        .unwrap();
    assert!(matches!(
        DvcPdu::decode(&out[0], Sender::Client).unwrap(),
        DvcPdu::CreateResponse { status: 0, .. }
    ));
    assert_eq!(r.client.channel_ids(), vec![CH, 12]);
    assert_eq!(r.client.channel_id(), Some(CH));
    r.manager
        .handle(
            &DvcPdu::Data {
                channel_id: 12,
                data: update_for(2, 0),
            }
            .encode()
            .unwrap(),
        )
        .unwrap();
    assert_eq!(r.client.mapping_ids(), vec![1, 2]);
    // Closing the second channel drops what it sent and keeps the first channel's mapping.
    r.manager
        .handle(&DvcPdu::Close { channel_id: 12 }.encode().unwrap())
        .unwrap();
    assert_eq!(r.client.mapping_ids(), vec![1]);
    assert_eq!(r.client.channel_ids(), vec![CH]);
    assert!(r.client.take_events().contains(&Event::Dropped(1)));
    // A mapping replaced by the other channel belongs to the other channel from then on.
    r.manager
        .handle(
            &DvcPdu::CreateRequest {
                channel_id: 12,
                priority: 0,
                name: CHANNEL_NAME.to_vec(),
            }
            .encode()
            .unwrap(),
        )
        .unwrap();
    r.manager
        .handle(
            &DvcPdu::Data {
                channel_id: 12,
                data: update_for(1, 5),
            }
            .encode()
            .unwrap(),
        )
        .unwrap();
    r.manager
        .handle(&DvcPdu::Close { channel_id: CH }.encode().unwrap())
        .unwrap();
    assert_eq!(r.client.mapping(1).unwrap().tracked.top, 5);
}

#[test]
fn the_channel_limit_refuses_a_create_beyond_it() {
    let r = Rig::new(GeometryLimits {
        max_channels: 1,
        ..GeometryLimits::default()
    });
    let mut r = r;
    let out = r
        .manager
        .handle(
            &DvcPdu::CreateRequest {
                channel_id: 12,
                priority: 0,
                name: CHANNEL_NAME.to_vec(),
            }
            .encode()
            .unwrap(),
        )
        .unwrap();
    assert!(matches!(
        DvcPdu::decode(&out[0], Sender::Client).unwrap(),
        DvcPdu::CreateResponse { status, .. } if status != 0
    ));
    assert_eq!(r.client.channel_ids(), vec![CH]);
}

#[test]
fn the_mapping_limit_rejects_new_ids_but_not_replacements() {
    let limits = GeometryLimits {
        max_mappings: 2,
        ..GeometryLimits::default()
    };
    let mut r = Rig::new(limits);
    r.send(update_for(1, 0));
    r.send(update_for(2, 0));
    r.send(update_for(3, 0));
    assert_eq!(r.client.mapping_ids(), vec![1, 2]);
    r.send(update_for(2, 7));
    assert_eq!(r.client.mapping(2).unwrap().tracked.top, 7);
    let events = r.client.take_events();
    assert!(events.contains(&Event::Rejected("mapping limit reached")));
    // A clear makes room.
    let mut clear = hex(CLEAR);
    clear[8..16].copy_from_slice(&1u64.to_le_bytes());
    r.send(clear);
    r.send(update_for(3, 0));
    assert_eq!(r.client.mapping_ids(), vec![2, 3]);
}

#[test]
fn invalid_messages_are_dropped_and_repeated_ones_close_the_channel() {
    let limits = GeometryLimits {
        max_rejections: 3,
        ..GeometryLimits::default()
    };
    let mut r = Rig::new(limits);
    r.send(update_for(1, 0));
    let mut bad = hex(UPDATE);
    bad[4] = 9; // Version
    assert!(!r.send(bad.clone()));
    assert!(!r.send(bad.clone()));
    assert_eq!(r.client.mapping_ids(), vec![1], "the store is untouched");
    assert!(r.send(bad), "the third rejection closes the channel");
    let events = r.client.take_events();
    assert_eq!(
        events
            .iter()
            .filter(|e| matches!(e, Event::Rejected("invalid message")))
            .count(),
        3
    );
    // The manager closed the channel, so the mappings went with it.
    assert_eq!(r.client.mapping_count(), 0);
}

#[test]
fn the_event_queue_is_bounded() {
    let limits = GeometryLimits {
        max_events: 3,
        ..GeometryLimits::default()
    };
    let mut r = Rig::new(limits);
    for id in 0..10 {
        r.send(update_for(id, 0));
    }
    let events = r.client.take_events();
    assert_eq!(
        events,
        vec![Event::Created(7), Event::Created(8), Event::Created(9)]
    );
}

#[test]
#[ignore = "not implemented: no live-peer capture of the geometry tracking channel; both vectors are specification dumps"]
fn live_server_exchange() {}
