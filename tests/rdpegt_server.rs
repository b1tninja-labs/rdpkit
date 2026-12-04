//! Rows `rdp.rdpegt.server.*`: the geometry tracking server (`src/rdpegt_server.rs`, MS-RDPEGT 3) against this
//! crate's own `GeometryClient`, through the real `DvcServerManager` and `DvcManager` pair. The vectors are the
//! annotated dumps of 4.1 (a `GEOMETRY_UPDATE` of a 480x244 window) and 4.2 (a `GEOMETRY_CLEAR`): the server's
//! octets must equal them. What the text leaves open (which regions the server refuses, the id policy) is a
//! CHOSEN reading marked in `docs/notes/rdpegt-server.md`.

#![allow(clippy::assert_is_empty, clippy::too_many_lines)]

use rdpkit::dvc::{DvcPdu, Sender};
use rdpkit::dvc_manager::{DvcLimits, DvcManager};
use rdpkit::dvc_server::{DvcServerLimits, DvcServerManager};
use rdpkit::rdpegt::{CHANNEL_NAME, Event as ClientEvent, GeometryClient, MAX_RECTS, Rect};
use rdpkit::rdpegt_server::{Event, GeometryServer, GeometryServerLimits};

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

fn data_of(pdu: &[u8]) -> Option<Vec<u8>> {
    match DvcPdu::decode(pdu, Sender::Server).unwrap() {
        DvcPdu::Data { data, .. } => Some(data),
        _ => None,
    }
}

struct Rig {
    server: DvcServerManager,
    client: DvcManager,
    cli: GeometryClient,
    srv: GeometryServer,
    channel: u32,
}

impl Rig {
    fn new() -> Self {
        Self::with_limits(GeometryServerLimits::default())
    }

    fn with_limits(limits: GeometryServerLimits) -> Self {
        let cli = GeometryClient::new();
        let mut client = DvcManager::new(DvcLimits::default());
        client.register(CHANNEL_NAME, cli.handler()).unwrap();
        let srv = GeometryServer::with_limits(limits);
        let mut server = DvcServerManager::new(DvcServerLimits::default());
        let caps = server.start().unwrap();
        let (channel, out) = server
            .create_channel(CHANNEL_NAME, 0, srv.handler())
            .unwrap();
        assert!(out.is_empty());
        let mut r = Self {
            server,
            client,
            cli,
            srv,
            channel,
        };
        r.pump(vec![caps]);
        assert_eq!(r.srv.channel_id(), Some(channel));
        r
    }

    fn pump(&mut self, mut to_client: Vec<Vec<u8>>) {
        for _ in 0..50 {
            for o in self.server.poll().unwrap() {
                to_client.push(o.pdu);
            }
            if to_client.is_empty() {
                return;
            }
            let mut to_server = Vec::new();
            for m in to_client.drain(..) {
                to_server.extend(self.client.handle(&m).unwrap());
            }
            for back in to_server {
                to_client.extend(self.server.handle(&back).unwrap());
            }
        }
        panic!("never quiet");
    }

    fn go(&mut self) {
        self.pump(Vec::new());
    }

    fn queued(&mut self) -> Vec<Vec<u8>> {
        self.server
            .poll()
            .unwrap()
            .iter()
            .map(|o| data_of(&o.pdu).unwrap())
            .collect()
    }
}

// ---------------------------------------------------------------------------------------------
// The dumps and the client
// ---------------------------------------------------------------------------------------------

#[test]
fn the_servers_octets_are_the_dumps_of_4_1_and_4_2() {
    let mut r = Rig::new();
    let id = MAPPING;
    r.srv
        .update_window(
            id,
            0x3_01E2,
            rect(16, 138, 496, 382),
            rect(291, 114, 1144, 714),
            vec![rect(0, 0, 480, 244)],
        )
        .unwrap();
    assert_eq!(r.queued(), vec![hex(UPDATE)]);
    r.srv.clear(id).unwrap();
    assert_eq!(r.queued(), vec![hex(CLEAR)]);
}

#[test]
fn windows_and_regions_reach_the_client_store_and_clears_remove_them() {
    let mut r = Rig::new();
    let a = r.srv.new_mapping_id();
    assert_eq!(a, 1);
    // 3.1.1: a window.
    r.srv
        .update_window(
            a,
            0x3_01E2,
            rect(16, 138, 496, 382),
            rect(291, 114, 1144, 714),
            vec![rect(0, 0, 240, 244), rect(240, 0, 480, 100)],
        )
        .unwrap();
    // 3.1.2: an arbitrary region, TopLevelId zero, the tracked rectangle from the origin.
    let b = r.srv.new_mapping_id();
    assert_eq!(b, 2);
    r.srv
        .update_region(
            b,
            300,
            200,
            rect(50, 60, 350, 260),
            vec![rect(10, 10, 20, 20)],
        )
        .unwrap();
    r.go();
    let ua = r.cli.mapping(a).unwrap();
    assert_eq!(ua.top_level_id, 0x3_01E2);
    assert_eq!(ua.tracked, rect(16, 138, 496, 382));
    assert_eq!(ua.top_level, rect(291, 114, 1144, 714));
    assert_eq!(ua.region.bound, rect(0, 0, 480, 244));
    assert_eq!(
        ua.region.rects,
        vec![rect(0, 0, 240, 244), rect(240, 0, 480, 100)]
    );
    assert!(!ua.region.is_ignorable());
    let ub = r.cli.mapping(b).unwrap();
    assert_eq!(ub.top_level_id, 0);
    assert_eq!(ub.tracked, rect(0, 0, 300, 200));
    assert_eq!(ub.top_level, rect(50, 60, 350, 260));
    assert_eq!(r.srv.mapping_ids(), vec![a, b]);
    assert_eq!(r.srv.mapping(a).unwrap().visible.len(), 2);
    // The same id again updates (2.2.1.1), the model and the client agree.
    r.srv
        .update_window(
            a,
            0x3_01E2,
            rect(20, 140, 500, 384),
            rect(291, 114, 1144, 714),
            vec![rect(0, 0, 480, 244)],
        )
        .unwrap();
    r.go();
    assert_eq!(r.cli.mapping(a).unwrap().tracked, rect(20, 140, 500, 384));
    assert_eq!(r.cli.mapping_count(), 2);
    // A clear deletes it on both ends and is not repeated for an unknown id.
    r.srv.clear(a).unwrap();
    assert!(r.srv.clear(a).is_err());
    r.go();
    assert_eq!(r.cli.mapping_ids(), vec![b]);
    assert_eq!(r.srv.mapping_ids(), vec![b]);
    assert_eq!(
        r.srv.take_events(),
        vec![
            Event::Created(a),
            Event::Created(b),
            Event::Updated(a),
            Event::Cleared(a)
        ]
    );
    let client_events = r.cli.take_events();
    assert!(client_events.contains(&ClientEvent::Cleared(a)));
    assert!(client_events.contains(&ClientEvent::Updated(a)));
    // The freed id is the lowest again.
    assert_eq!(r.srv.new_mapping_id(), 1);
}

#[test]
fn updates_the_client_would_ignore_or_that_break_the_geometry_are_refused() {
    let mut r = Rig::new();
    let ok = vec![rect(0, 0, 10, 10)];
    let tracked = rect(0, 0, 100, 100);
    let top = rect(0, 0, 200, 200);
    // No visible rectangle: the client MUST ignore the structure (2.2.1.1), so it is not sent.
    assert!(r.srv.update_window(1, 5, tracked, top, vec![]).is_err());
    // A window handle of zero is not window tracking (2.2.1.1: zero means no window tracking).
    assert!(r.srv.update_window(1, 0, tracked, top, ok.clone()).is_err());
    // Empty tracked or top-level rectangle.
    assert!(
        r.srv
            .update_window(1, 5, rect(5, 5, 5, 9), top, ok.clone())
            .is_err()
    );
    assert!(
        r.srv
            .update_window(1, 5, tracked, rect(9, 0, 3, 10), ok.clone())
            .is_err()
    );
    assert!(r.srv.update_region(1, 0, 10, top, ok.clone()).is_err());
    assert!(r.srv.update_region(1, 10, -1, top, ok.clone()).is_err());
    // An extent that overflows an i32 is refused, not wrapped.
    assert!(
        r.srv
            .update_region(1, 10, 10, rect(i32::MIN, 0, 5, 5), ok.clone())
            .is_err()
    );
    // Visible rectangles: empty, outside the tracked rectangle, overlapping.
    assert!(
        r.srv
            .update_window(2, 5, tracked, top, vec![rect(3, 3, 3, 9)])
            .is_err()
    );
    assert!(
        r.srv
            .update_window(2, 5, tracked, top, vec![rect(0, 0, 101, 10)])
            .is_err()
    );
    assert!(
        r.srv
            .update_window(2, 5, tracked, top, vec![rect(-1, 0, 10, 10)])
            .is_err()
    );
    assert!(
        r.srv
            .update_window(
                2,
                5,
                tracked,
                top,
                vec![rect(0, 0, 10, 10), rect(5, 5, 15, 15)]
            )
            .is_err()
    );
    // Rectangles that merely touch do not overlap.
    r.srv
        .update_window(
            2,
            5,
            tracked,
            top,
            vec![rect(0, 0, 10, 10), rect(10, 0, 20, 10)],
        )
        .unwrap();
    // A refusal changes nothing: only the ids that succeeded are tracked and queued.
    assert_eq!(r.srv.mapping_ids(), vec![2]);
    assert_eq!(r.queued().len(), 1);
    // Not open: nothing can be sent.
    let idle = GeometryServer::new();
    assert!(idle.update_window(1, 5, tracked, top, ok).is_err());
    assert!(idle.clear(1).is_err());
}

#[test]
fn the_channel_closing_drops_every_mapping_on_both_ends() {
    let mut r = Rig::new();
    r.srv
        .update_region(1, 10, 10, rect(0, 0, 10, 10), vec![rect(0, 0, 5, 5)])
        .unwrap();
    r.srv
        .update_region(2, 10, 10, rect(0, 0, 10, 10), vec![rect(0, 0, 5, 5)])
        .unwrap();
    r.go();
    assert_eq!(r.cli.mapping_count(), 2);
    let _ = r.srv.take_events();
    let close = r.server.close(r.channel).unwrap();
    r.pump(vec![close]);
    assert_eq!(r.cli.mapping_count(), 0);
    assert_eq!(r.srv.mapping_count(), 0);
    assert_eq!(r.srv.channel_id(), None);
    assert_eq!(r.srv.take_events(), vec![Event::Dropped(2)]);
    assert!(
        r.srv
            .update_region(1, 10, 10, rect(0, 0, 10, 10), vec![rect(0, 0, 5, 5)])
            .is_err()
    );
    // A new channel starts clean and the ids are free again.
    let (id, out) = r
        .server
        .create_channel(CHANNEL_NAME, 0, r.srv.handler())
        .unwrap();
    r.channel = id;
    r.pump(out);
    r.srv
        .update_region(1, 10, 10, rect(0, 0, 10, 10), vec![rect(0, 0, 5, 5)])
        .unwrap();
    r.go();
    assert_eq!(r.cli.mapping_ids(), vec![1]);
}

#[test]
fn bounds_hold_and_the_client_sending_something_is_ignored() {
    let limits = GeometryServerLimits {
        max_mappings: 2,
        max_rects: 3,
        max_outgoing: 3,
        max_events: 2,
    };
    let mut r = Rig::with_limits(limits);
    let top = rect(0, 0, 100, 100);
    let vis = |n: i32| {
        (0..n)
            .map(|i| rect(i * 2, 0, i * 2 + 1, 5))
            .collect::<Vec<_>>()
    };
    // Too many rectangles.
    assert!(r.srv.update_region(1, 100, 100, top, vis(4)).is_err());
    r.srv.update_region(1, 100, 100, top, vis(3)).unwrap();
    r.srv.update_region(2, 100, 100, top, vis(1)).unwrap();
    // A new id beyond the mapping bound is refused, a known one is updated.
    assert!(r.srv.update_region(3, 100, 100, top, vis(1)).is_err());
    r.srv.update_region(2, 100, 100, top, vis(2)).unwrap();
    // The outgoing queue holds three messages.
    assert!(r.srv.update_region(1, 100, 100, top, vis(1)).is_err());
    assert!(r.srv.clear(1).is_err());
    r.go();
    r.srv.clear(1).unwrap();
    r.go();
    assert_eq!(r.srv.mapping_ids(), vec![2]);
    // The event queue keeps the newest two.
    assert_eq!(r.srv.take_events().len(), 2);
    // The protocol has no client message: anything the client sends is ignored.
    let mut h = r.srv.handler();
    assert!(h.message(r.channel, &hex("00 01 02")).is_empty());
    assert!(h.message(r.channel, &[]).is_empty());
    assert_eq!(
        r.srv.take_events(),
        vec![Event::ClientMessageIgnored, Event::ClientMessageIgnored]
    );
    // The default bound on rectangles is the PDU's.
    let wide = GeometryServer::new();
    let _ = wide;
    assert_eq!(GeometryServerLimits::default().max_rects, MAX_RECTS);
}

#[test]
fn random_input_never_panics() {
    let mut x = 0x1357_9bdf_u32;
    let mut next = || {
        x = x.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
        i32::try_from(x >> 20).unwrap() - 2048
    };
    let r = Rig::new();
    for _ in 0..3000 {
        let t = rect(next(), next(), next(), next());
        let tl = rect(next(), next(), next(), next());
        let vis: Vec<Rect> = (0..(next().rem_euclid(5)))
            .map(|_| rect(next(), next(), next(), next()))
            .collect();
        let id = u64::try_from(next().rem_euclid(8)).unwrap();
        let _ = r.srv.update_window(
            id,
            u64::try_from(next().rem_euclid(3)).unwrap(),
            t,
            tl,
            vis.clone(),
        );
        let _ = r.srv.update_region(id, next(), next(), tl, vis);
        if next() % 3 == 0 {
            let _ = r.srv.clear(id);
        }
    }
    let _ = r.srv.take_events();
}

#[test]
#[ignore = "not implemented: needs a capture of a real Windows client displaying this server's geometry"]
fn live_client_exchange() {}
