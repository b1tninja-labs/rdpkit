//! The server end of a multitransport tunnel (`tunnel::TunnelServer`, MS-RDPEMT 3.2) against this
//! crate's own `TunnelClient`, against the dumps of MS-RDPEMT 4.1 and 4.2 and over `udp::Connection`
//! in both roles (the RDP-UDP layer has a server role already; the (D)TLS layer between the tunnel
//! and the datagrams is the caller's and is absent here, so the datagrams carry the tunnel PDUs in
//! the clear).
//!
//! The auto-detect subheaders are the octets derived in `docs/notes/tunnel.md` (the specification has
//! no dump of them); the create request and response are the dumps. Two instances of this crate
//! agreeing proves nothing about a peer.

#![allow(clippy::assert_is_empty, clippy::vec_init_then_push)]

use rdpkit::Error;
use rdpkit::redirect::{
    AutoDetectRequest, AutoDetectResponse, BwResultsKind, NetCharForm, RequestedProtocol,
    SecurityCookie,
};
use rdpkit::tunnel::{
    MultitransportRequestData, Subheader, TUNNEL_REFUSED_HRESULT, TunnelClient, TunnelEvent,
    TunnelKind, TunnelPdu, TunnelServer, TunnelServerEvent,
};
use rdpkit::udp::{Config, Connection, Event as UdpEvent, Mode};

/// MS-RDPEMT 4.1.
const CREATE_REQUEST: [u8; 28] = [
    0x00, 0x18, 0x00, 0x04, 0x07, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xe2, 0xf0, 0xd1, 0x08,
    0x56, 0x7f, 0xb4, 0x3a, 0xdc, 0xf4, 0xb3, 0xdc, 0x16, 0x92, 0x1e, 0x3a,
];
/// MS-RDPEMT 4.2.
const CREATE_RESPONSE: [u8; 8] = [0x01, 0x04, 0x00, 0x04, 0x00, 0x00, 0x00, 0x00];
/// The same response with `E_ABORT` (0x80004004) in `HrResponse`.
const REFUSAL: [u8; 8] = [0x01, 0x04, 0x00, 0x04, 0x04, 0x40, 0x00, 0x80];
const COOKIE: [u8; 16] = [
    0xe2, 0xf0, 0xd1, 0x08, 0x56, 0x7f, 0xb4, 0x3a, 0xdc, 0xf4, 0xb3, 0xdc, 0x16, 0x92, 0x1e, 0x3a,
];

fn request(id: u32, protocol: RequestedProtocol) -> MultitransportRequestData {
    MultitransportRequestData {
        request_id: id,
        requested_protocol: protocol,
        security_cookie: SecurityCookie(COOKIE),
    }
}

/// A tunnel of `kind` that matched the request of the dump (id 7).
fn opened(kind: TunnelKind) -> TunnelServer {
    let protocol = match kind {
        TunnelKind::Reliable => RequestedProtocol::UdpFecReliable,
        TunnelKind::Lossy => RequestedProtocol::UdpFecLossy,
    };
    let mut s = TunnelServer::new(kind, &[request(7, protocol)]);
    let out = s.handle(&CREATE_REQUEST).unwrap();
    assert_eq!(out.replies, [CREATE_RESPONSE.to_vec()]);
    assert!(s.is_open());
    s
}

/// A client tunnel that took the response of 4.2.
fn client(kind: TunnelKind) -> TunnelClient {
    let (mut c, req) = TunnelClient::new(kind, 7, SecurityCookie(COOKIE)).unwrap();
    assert_eq!(req, CREATE_REQUEST);
    c.handle(0, &CREATE_RESPONSE).unwrap();
    assert!(c.is_open());
    c
}

#[test]
fn the_dump_of_4_1_is_answered_with_the_dump_of_4_2() {
    let mut s = TunnelServer::new(
        TunnelKind::Reliable,
        &[request(7, RequestedProtocol::UdpFecReliable)],
    );
    assert!(!s.is_open());
    assert!(s.request().is_none());
    let out = s.handle(&CREATE_REQUEST).unwrap();
    assert_eq!(out.replies, [CREATE_RESPONSE.to_vec()]);
    assert_eq!(
        out.events,
        [TunnelServerEvent::Opened {
            request_id: 7,
            requested_protocol: RequestedProtocol::UdpFecReliable
        }]
    );
    assert!(s.is_open());
    assert_eq!(s.request().map(|r| r.request_id), Some(7));
    assert_eq!(s.kind(), TunnelKind::Reliable);
}

#[test]
fn a_create_request_that_matches_nothing_is_refused() {
    // The id, the cookie (every octet in turn) and the kind of tunnel must all match.
    let mut cases: Vec<(TunnelServer, &str)> = Vec::new();
    cases.push((
        TunnelServer::new(
            TunnelKind::Reliable,
            &[request(8, RequestedProtocol::UdpFecReliable)],
        ),
        "wrong id",
    ));
    cases.push((TunnelServer::new(TunnelKind::Reliable, &[]), "empty store"));
    cases.push((
        TunnelServer::new(
            TunnelKind::Lossy,
            &[request(7, RequestedProtocol::UdpFecReliable)],
        ),
        "a reliable request on the lossy tunnel",
    ));
    cases.push((
        TunnelServer::new(
            TunnelKind::Reliable,
            &[request(7, RequestedProtocol::UdpFecLossy)],
        ),
        "a lossy request on the reliable tunnel",
    ));
    for i in 0..16 {
        let mut r = request(7, RequestedProtocol::UdpFecReliable);
        r.security_cookie.0[i] ^= 0x01;
        cases.push((
            TunnelServer::new(TunnelKind::Reliable, &[r]),
            "wrong cookie",
        ));
    }
    for (mut s, why) in cases {
        let out = s.handle(&CREATE_REQUEST).unwrap();
        assert_eq!(out.replies, [REFUSAL.to_vec()], "{why}");
        assert_eq!(
            out.events,
            [TunnelServerEvent::Refused { request_id: 7 }],
            "{why}"
        );
        assert!(!s.is_open(), "{why}");
        assert!(s.request().is_none());
        // Nothing may be sent and nothing is read after the refusal.
        assert!(s.encode_data(&[1]).is_err());
        assert!(s.bandwidth_start().is_err());
        assert!(s.handle(&CREATE_REQUEST).is_err());
    }
    assert_eq!(
        TUNNEL_REFUSED_HRESULT,
        i32::from_le_bytes([0x04, 0x40, 0x00, 0x80])
    );
    // The matching one among several is found.
    let mut s = TunnelServer::new(
        TunnelKind::Reliable,
        &[
            request(1, RequestedProtocol::UdpFecReliable),
            request(7, RequestedProtocol::UdpFecReliable),
        ],
    );
    assert_eq!(
        s.handle(&CREATE_REQUEST).unwrap().replies,
        [CREATE_RESPONSE.to_vec()]
    );
}

#[test]
fn the_server_sends_nothing_before_the_create_request_matched() {
    let mut s = TunnelServer::new(
        TunnelKind::Lossy,
        &[request(7, RequestedProtocol::UdpFecLossy)],
    );
    // 3.1.5.5: no data, no measurement, before the successful response.
    assert!(s.encode_data(&[1, 2]).is_err());
    assert!(s.bandwidth_start().is_err());
    assert!(s.bandwidth_stop().is_err());
    assert!(
        s.network_characteristics_result(NetCharForm::BaseAndAverageRtt {
            base_rtt: 1,
            average_rtt: 2
        })
        .is_err()
    );
    // Data from the client before its create request is a violation, and the tunnel goes on.
    let early = TunnelPdu::Data {
        subheaders: Vec::new(),
        payload: vec![1],
    }
    .encode()
    .unwrap();
    assert!(matches!(s.handle(&early), Err(Error::Invalid(_))));
    assert!(!s.is_open());
    assert!(s.handle(&CREATE_RESPONSE).is_err());
    assert!(s.handle(&CREATE_REQUEST).is_ok());
    assert!(s.is_open());
    // Once open, a second create request and a create response are not for a server.
    assert!(s.handle(&CREATE_REQUEST).is_err());
    assert!(s.handle(&CREATE_RESPONSE).is_err());
    assert!(s.is_open());
}

#[test]
fn data_goes_both_ways_as_tunnel_data_pdus() {
    for kind in [TunnelKind::Reliable, TunnelKind::Lossy] {
        let mut s = opened(kind);
        let mut c = client(kind);
        // Action 2, PayloadLength 3, HeaderLength 4, then the payload.
        let down = s.encode_data(&[1, 2, 3]).unwrap();
        assert_eq!(down, [0x02, 0x03, 0x00, 0x04, 0x01, 0x02, 0x03]);
        assert_eq!(
            c.handle(10, &down).unwrap().events,
            [TunnelEvent::Data(vec![1, 2, 3])]
        );
        let up = c.encode_data(&[9, 8]).unwrap();
        assert_eq!(
            s.handle(&up).unwrap().events,
            [TunnelServerEvent::Data(vec![9, 8])]
        );
        // An empty data PDU is not an event.
        assert!(
            s.handle(&s.encode_data(&[]).unwrap())
                .unwrap()
                .events
                .is_empty()
        );
    }
}

#[test]
fn the_bandwidth_measurement_is_the_octets_of_the_start_and_stop_subheaders() {
    // The start and the stop of the reliable tunnel, then of the lossy one; the stop carries the
    // sequence number of the start (derived layouts: `docs/notes/tunnel.md`).
    let mut r = opened(TunnelKind::Reliable);
    assert_eq!(
        r.bandwidth_start().unwrap(),
        [0x02, 0x00, 0x00, 0x0a, 0x06, 0x00, 0x00, 0x00, 0x14, 0x00]
    );
    assert_eq!(
        r.bandwidth_stop().unwrap(),
        [0x02, 0x00, 0x00, 0x0a, 0x06, 0x00, 0x00, 0x00, 0x29, 0x04]
    );
    let mut l = opened(TunnelKind::Lossy);
    assert_eq!(
        l.bandwidth_start().unwrap(),
        [0x02, 0x00, 0x00, 0x0a, 0x06, 0x00, 0x00, 0x00, 0x14, 0x01]
    );
    assert_eq!(
        l.bandwidth_stop().unwrap(),
        [0x02, 0x00, 0x00, 0x0a, 0x06, 0x00, 0x00, 0x00, 0x29, 0x06]
    );
    // The next measurement has the next sequence number.
    assert_eq!(
        l.bandwidth_start().unwrap(),
        [0x02, 0x00, 0x00, 0x0a, 0x06, 0x00, 0x01, 0x00, 0x14, 0x01]
    );
    // A stop needs a start.
    let mut s = opened(TunnelKind::Lossy);
    assert!(s.bandwidth_stop().is_err());
}

#[test]
fn a_measurement_over_either_tunnel_ends_in_the_clients_results() {
    for kind in [TunnelKind::Reliable, TunnelKind::Lossy] {
        let mut s = opened(kind);
        let mut c = client(kind);
        for round in 0u16..2 {
            let t0 = 1000 * u64::from(round);
            let start = s.bandwidth_start().unwrap();
            assert!(c.handle(t0 + 100, &start).unwrap().replies.is_empty());
            // 3 payload datagrams of 500 octets each count into the client's byte count.
            for _ in 0..3 {
                let d = s.encode_data(&[0x5A; 500]).unwrap();
                c.handle(t0 + 150, &d).unwrap();
            }
            let stop = s.bandwidth_stop().unwrap();
            let out = c.handle(t0 + 200, &stop).unwrap();
            assert_eq!(out.replies.len(), 1, "{kind:?}");
            let got = s.handle(&out.replies[0]).unwrap();
            // 1500 octets in 100 ms: 120 kbit/s.
            assert_eq!(
                got.events,
                [TunnelServerEvent::BandwidthResults {
                    sequence_number: round,
                    time_delta: 100,
                    byte_count: 1500,
                    bandwidth_kbps: Some(120),
                }],
                "{kind:?} round {round}"
            );
            // The same results again (a lossy answer can arrive twice) are not a second event.
            assert!(s.handle(&out.replies[0]).unwrap().events.is_empty());
        }
    }
}

#[test]
fn results_for_another_measurement_are_ignored_and_bad_ones_are_errors() {
    let results = |seq: u16, kind: BwResultsKind, delta: u32, bytes: u32| {
        TunnelPdu::Data {
            subheaders: vec![Subheader::AutoDetectResponse(
                AutoDetectResponse::BwResults {
                    sequence_number: seq,
                    kind,
                    time_delta: delta,
                    byte_count: bytes,
                },
            )],
            payload: Vec::new(),
        }
        .encode()
        .unwrap()
    };
    let mut s = opened(TunnelKind::Lossy);
    // No measurement started: ignored.
    assert!(
        s.handle(&results(0, BwResultsKind::Continuous, 100, 1000))
            .unwrap()
            .events
            .is_empty()
    );
    s.bandwidth_start().unwrap();
    // Another sequence number: ignored. The right one comes through, with no rate for a zero delta.
    assert!(
        s.handle(&results(5, BwResultsKind::Continuous, 100, 1000))
            .unwrap()
            .events
            .is_empty()
    );
    // The connect-time form has no place in a tunnel.
    assert!(matches!(
        s.handle(&results(0, BwResultsKind::ConnectTime, 100, 1000)),
        Err(Error::Invalid(_))
    ));
    let out = s
        .handle(&results(0, BwResultsKind::Continuous, 0, 1000))
        .unwrap();
    assert_eq!(
        out.events,
        [TunnelServerEvent::BandwidthResults {
            sequence_number: 0,
            time_delta: 0,
            byte_count: 1000,
            bandwidth_kbps: None
        }]
    );
    // A request is not for a server.
    let bad = TunnelPdu::Data {
        subheaders: vec![Subheader::AutoDetectRequest(AutoDetectRequest::BwStart {
            sequence_number: 0,
            kind: rdpkit::redirect::BwStartKind::LossyUdp,
        })],
        payload: Vec::new(),
    }
    .encode()
    .unwrap();
    assert!(matches!(s.handle(&bad), Err(Error::Invalid(_))));
    // The tunnel is still usable after those errors.
    assert!(s.is_open());
    assert_eq!(s.encode_data(&[1]).unwrap().len(), 5);
    // Large numbers do not overflow the rate.
    s.bandwidth_start().unwrap();
    let out = s
        .handle(&results(1, BwResultsKind::Continuous, 1, u32::MAX))
        .unwrap();
    assert!(matches!(
        out.events[..],
        [TunnelServerEvent::BandwidthResults {
            bandwidth_kbps: Some(u32::MAX),
            ..
        }]
    ));
}

#[test]
fn a_network_characteristics_result_reaches_the_client_in_a_subheader() {
    let mut s = opened(TunnelKind::Lossy);
    let mut c = client(TunnelKind::Lossy);
    let form = NetCharForm::All {
        base_rtt: 10,
        bandwidth: 5000,
        average_rtt: 14,
    };
    let pdu = s.network_characteristics_result(form).unwrap();
    assert_eq!(
        c.handle(0, &pdu).unwrap().events,
        [TunnelEvent::NetworkCharacteristics(form)]
    );
}

#[test]
fn nothing_secret_is_in_debug() {
    let s = TunnelServer::new(
        TunnelKind::Reliable,
        &[request(7, RequestedProtocol::UdpFecReliable)],
    );
    let shown = format!("{s:?} {:?}", request(7, RequestedProtocol::UdpFecReliable));
    assert!(shown.contains("redacted"));
    assert!(!shown.contains("226, 240"), "{shown}");
    assert!(!shown.contains("e2f0"), "{shown}");
}

// ---------------------------------------------------------------------------------------------
// The tunnel over RDP-UDP connections in both roles
// ---------------------------------------------------------------------------------------------

fn exchange(c: &mut Connection, s: &mut Connection, now: u64) {
    for _ in 0..500 {
        let mut moved = false;
        while let Some(d) = c.poll_transmit(now) {
            moved = true;
            s.handle_datagram(now, &d).unwrap();
        }
        while let Some(d) = s.poll_transmit(now) {
            moved = true;
            c.handle_datagram(now, &d).unwrap();
        }
        if !moved {
            break;
        }
    }
}

fn data_of(c: &mut Connection) -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    while let Some(e) = c.poll_event() {
        if let UdpEvent::Data(d) = e {
            out.push(d);
        }
    }
    out
}

#[test]
fn a_tunnel_runs_over_the_server_role_of_the_udp_connection() {
    for (kind, mode) in [
        (TunnelKind::Reliable, Mode::Reliable),
        (TunnelKind::Lossy, Mode::Lossy),
    ] {
        let mut cu = Config::client(0x1000);
        cu.mode = mode;
        let mut cc = Connection::new(cu).unwrap();
        let mut su = Connection::new(Config::server(0x9000)).unwrap();
        exchange(&mut cc, &mut su, 0);
        assert!(cc.is_established() && su.is_established(), "{kind:?}");
        // The client's create request travels as the payload of the RDP-UDP connection.
        let protocol = match kind {
            TunnelKind::Reliable => RequestedProtocol::UdpFecReliable,
            TunnelKind::Lossy => RequestedProtocol::UdpFecLossy,
        };
        let mut server = TunnelServer::new(kind, &[request(7, protocol)]);
        let (mut tunnel, create) = TunnelClient::new(kind, 7, SecurityCookie(COOKIE)).unwrap();
        cc.send(&create).unwrap();
        exchange(&mut cc, &mut su, 1);
        let got = data_of(&mut su);
        assert_eq!(got, std::slice::from_ref(&create), "{kind:?}");
        let out = server.handle(&got[0]).unwrap();
        su.send(&out.replies[0]).unwrap();
        exchange(&mut cc, &mut su, 2);
        let got = data_of(&mut cc);
        assert_eq!(got, [CREATE_RESPONSE.to_vec()]);
        assert_eq!(
            tunnel.handle(2, &got[0]).unwrap().events,
            [TunnelEvent::Opened]
        );
        // A measurement across the connections, then DVC-sized data upstream.
        su.send(&server.bandwidth_start().unwrap()).unwrap();
        exchange(&mut cc, &mut su, 100);
        for d in data_of(&mut cc) {
            tunnel.handle(100, &d).unwrap();
        }
        for _ in 0..4 {
            su.send(&server.encode_data(&[0x33; 400]).unwrap()).unwrap();
            exchange(&mut cc, &mut su, 150);
        }
        for d in data_of(&mut cc) {
            tunnel.handle(150, &d).unwrap();
        }
        su.send(&server.bandwidth_stop().unwrap()).unwrap();
        exchange(&mut cc, &mut su, 200);
        let mut reply = Vec::new();
        for d in data_of(&mut cc) {
            reply.extend(tunnel.handle(200, &d).unwrap().replies);
        }
        assert_eq!(reply.len(), 1, "{kind:?}");
        cc.send(&reply[0]).unwrap();
        cc.send(&tunnel.encode_data(&[7; 10]).unwrap()).unwrap();
        exchange(&mut cc, &mut su, 201);
        let mut events = Vec::new();
        for d in data_of(&mut su) {
            events.extend(server.handle(&d).unwrap().events);
        }
        assert_eq!(
            events,
            [
                TunnelServerEvent::BandwidthResults {
                    sequence_number: 0,
                    time_delta: 100,
                    byte_count: 1600,
                    bandwidth_kbps: Some(128),
                },
                TunnelServerEvent::Data(vec![7; 10]),
            ],
            "{kind:?}"
        );
    }
}
