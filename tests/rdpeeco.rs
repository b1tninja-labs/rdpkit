//! Rows `rdp.rdpeeco.*`: MS-RDPEECO. The protocol has two header-less messages (2.2.1, 2.2.2): the client
//! returns the octets of an `ECHO_REQUEST_PDU` in an `ECHO_RESPONSE_PDU`. Exercised through a real `DvcManager`.
//! The bounds (request size, refusals) are chosen, not stated.

use rdpkit::dvc::{CapsRequest, DvcPdu, Sender};
use rdpkit::dvc_manager::{DvcLimits, DvcManager};
use rdpkit::rdpeeco::{CHANNEL_NAME, EchoClient, EchoLimits, Event};

const CH: u32 = 9;

#[allow(clippy::needless_pass_by_value)]
fn enc(p: DvcPdu) -> Vec<u8> {
    p.encode().unwrap()
}

fn open(client: &EchoClient) -> DvcManager {
    let mut m = DvcManager::new(DvcLimits::default());
    m.register(CHANNEL_NAME, client.handler()).unwrap();
    m.handle(&enc(DvcPdu::CapsRequest(CapsRequest::V1)))
        .unwrap();
    let out = m
        .handle(&enc(DvcPdu::CreateRequest {
            channel_id: CH,
            priority: 2,
            name: CHANNEL_NAME.to_vec(),
        }))
        .unwrap();
    assert!(matches!(
        DvcPdu::decode(&out[0], Sender::Client).unwrap(),
        DvcPdu::CreateResponse { status: 0, .. }
    ));
    m
}

fn data(m: &mut DvcManager, payload: &[u8]) -> Vec<Vec<u8>> {
    m.handle(&enc(DvcPdu::Data {
        channel_id: CH,
        data: payload.to_vec(),
    }))
    .unwrap()
}

fn replies(out: &[Vec<u8>]) -> Vec<Vec<u8>> {
    out.iter()
        .map(|b| match DvcPdu::decode(b, Sender::Client).unwrap() {
            DvcPdu::Data { channel_id, data } => {
                assert_eq!(channel_id, CH);
                data
            }
            other => panic!("unexpected {other:?}"),
        })
        .collect()
}

#[test]
fn the_name_is_echo() {
    assert_eq!(CHANNEL_NAME, b"ECHO");
}

#[test]
fn a_request_comes_back_octet_for_octet() {
    let c = EchoClient::new();
    let mut m = open(&c);
    assert_eq!(c.channel_id(), Some(CH));
    let msg: Vec<u8> = (0..=255u8).collect();
    let out = data(&mut m, &msg);
    assert_eq!(replies(&out), vec![msg.clone()]);
    assert_eq!(c.echoed(), 1);
    assert_eq!(c.echoed_octets(), 256);
    assert_eq!(c.last_len(), Some(256));
    assert_eq!(c.take_events(), vec![Event::Echoed(256)]);
    // Each request is answered with its own octets, not the previous ones (3.2.1.1: the most recent).
    let out = data(&mut m, b"xy");
    assert_eq!(replies(&out), vec![b"xy".to_vec()]);
    assert_eq!(c.echoed(), 2);
    assert_eq!(c.echoed_octets(), 258);
    assert_eq!(c.last_len(), Some(2));
}

#[test]
fn a_request_over_the_limit_is_not_echoed_and_enough_of_them_close_the_channel() {
    let c = EchoClient::with_limits(EchoLimits {
        max_request: 4,
        max_events: 8,
        max_rejections: 2,
    });
    let mut m = open(&c);
    assert_eq!(replies(&data(&mut m, b"1234")), vec![b"1234".to_vec()]);
    assert_eq!(data(&mut m, b"12345").len(), 0);
    assert_eq!(c.echoed(), 1);
    assert!(m.is_open(CH));
    let out = data(&mut m, b"123456");
    assert!(matches!(
        DvcPdu::decode(out.last().unwrap(), Sender::Client).unwrap(),
        DvcPdu::Close { channel_id: CH }
    ));
    assert!(!m.is_open(CH));
    assert_eq!(c.channel_id(), None);
    assert_eq!(
        c.take_events(),
        vec![Event::Echoed(4), Event::Rejected(5), Event::Rejected(6)]
    );
}

#[test]
fn a_second_open_is_refused_and_close_frees_the_channel() {
    let c = EchoClient::new();
    let mut m = open(&c);
    let out = m
        .handle(&enc(DvcPdu::CreateRequest {
            channel_id: 10,
            priority: 2,
            name: CHANNEL_NAME.to_vec(),
        }))
        .unwrap();
    assert!(matches!(
        DvcPdu::decode(&out[0], Sender::Client).unwrap(),
        DvcPdu::CreateResponse { status, .. } if status != 0
    ));
    m.handle(&enc(DvcPdu::Close { channel_id: CH })).unwrap();
    assert_eq!(c.channel_id(), None);
}

#[test]
fn debug_shows_counts_and_no_octets() {
    let c = EchoClient::new();
    let mut m = open(&c);
    data(&mut m, b"secret-bytes");
    let d = format!("{c:?}");
    assert!(d.contains("echoed"), "{d}");
    assert!(!d.contains("secret") && !d.contains("115"), "{d}");
}

/// Captured from Windows Server 2025, 2026-12-05 (lengths and ids only): the server creates `ECHO` (id 9), the two
/// `Video` channels (10, 11) and `Geometry` (12) at priority 2 in one burst, closes 10, 11 and 12 within milliseconds of
/// the client's success responses, re-creates `Geometry` at priority 0 while another instance is still open, and keeps
/// sending 8-octet echo requests on id 9 (255 in 60 seconds, a median of 31 ms apart in bursts). All three handlers
/// share one manager here, as `rdpconnect --geometry --video --echo` registers them.
#[test]
fn the_windows_server_2025_opening_burst_with_echo_video_and_geometry_registered() {
    use rdpkit::rdpegt::{self, GeometryClient};
    use rdpkit::rdpevor::{self, PresentationRequest, VideoClient, VideoSample, VideoSink};

    struct Sink;
    impl VideoSink for Sink {
        fn start(&mut self, _: &PresentationRequest) -> bool {
            true
        }
        fn sample(&mut self, _: &VideoSample) {}
        fn stop(&mut self, _: u8) {}
    }
    let echo = EchoClient::new();
    let geometry = GeometryClient::new();
    let video = VideoClient::new(Box::new(Sink));
    let mut m = DvcManager::new(DvcLimits::default());
    m.register(CHANNEL_NAME, echo.handler()).unwrap();
    m.register(rdpegt::CHANNEL_NAME, geometry.handler())
        .unwrap();
    m.register(rdpevor::CONTROL_CHANNEL_NAME, video.control_handler())
        .unwrap();
    m.register(rdpevor::DATA_CHANNEL_NAME, video.data_handler())
        .unwrap();
    m.handle(&enc(DvcPdu::CapsRequest(CapsRequest::V3([
        13107, 4369, 2621, 1191,
    ]))))
    .unwrap();
    let create = |m: &mut DvcManager, id: u32, pri: u8, name: &[u8]| {
        let out = m
            .handle(&enc(DvcPdu::CreateRequest {
                channel_id: id,
                priority: pri,
                name: name.to_vec(),
            }))
            .unwrap();
        match DvcPdu::decode(&out[0], Sender::Client).unwrap() {
            DvcPdu::CreateResponse { status, .. } => status,
            other => panic!("{other:?}"),
        }
    };
    for (id, name) in [
        (9, CHANNEL_NAME),
        (10, rdpevor::CONTROL_CHANNEL_NAME),
        (11, rdpevor::DATA_CHANNEL_NAME),
        (12, rdpegt::CHANNEL_NAME),
    ] {
        assert_eq!(create(&mut m, id, 2, name), 0, "id {id}");
    }
    for id in [10, 11, 12] {
        m.handle(&enc(DvcPdu::Close { channel_id: id })).unwrap();
    }
    assert!(m.is_open(9) && !m.is_open(10) && !m.is_open(11) && !m.is_open(12));
    assert_eq!(video.control_channel_id(), None);
    assert_eq!(geometry.channel_ids(), Vec::<u32>::new());
    // Geometry again at priority 0, two instances at once (ids 11 and 12), as the server did.
    assert_eq!(create(&mut m, 11, 0, rdpegt::CHANNEL_NAME), 0);
    assert_eq!(create(&mut m, 12, 0, rdpegt::CHANNEL_NAME), 0);
    assert_eq!(geometry.channel_ids(), vec![11, 12]);
    // Names the client has no handler for are refused and the manager goes on.
    assert_ne!(create(&mut m, 13, 3, b"Microsoft::Windows::RDS::Notify"), 0);
    // Eight-octet echo requests, many in a row, each returned.
    for n in 0..255u32 {
        let mut req = n.to_le_bytes().to_vec();
        req.extend_from_slice(&[0u8; 4]);
        assert_eq!(replies(&data(&mut m, &req)), vec![req]);
    }
    assert_eq!(echo.echoed(), 255);
    assert_eq!(echo.echoed_octets(), 255 * 8);
}

#[test]
#[ignore = "not implemented: no live-server capture of the echo channel yet"]
fn live_server_exchange() {}
