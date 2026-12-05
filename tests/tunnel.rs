//! Row `rdp.tunnel`: MS-RDPEMT tunnel PDUs and the auto-detect answers in their subheaders. The create
//! request and response are the dumps of MS-RDPEMT 4.1 and 4.2 (the extracted text of 4.1 lost the first
//! three octets of the dump, which the annotation gives: action 0, payload length 0x18, header length 4).
//! The data PDU octets and the auto-detect messages are DERIVED from MS-RDPEMT 2.2.1.1, 2.2.1.1.1 and
//! MS-RDPBCGR 2.2.14; the specification has no dump of either.

use rdpkit::Error;
use rdpkit::dvc::{TUNNELTYPE_UDPFECL, TUNNELTYPE_UDPFECR};
use rdpkit::redirect::{
    AutoDetectRequest, AutoDetectResponse, BwResultsKind, BwStartKind, BwStopKind, NetCharForm,
    RttRequestKind, SecurityCookie,
};
use rdpkit::tunnel::{
    RDPTUNNEL_ACTION_DATA, Subheader, TunnelClient, TunnelEvent, TunnelKind, TunnelPdu,
};

/// MS-RDPEMT 4.1.
const CREATE_REQUEST: [u8; 28] = [
    0x00, 0x18, 0x00, 0x04, 0x07, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xe2, 0xf0, 0xd1, 0x08,
    0x56, 0x7f, 0xb4, 0x3a, 0xdc, 0xf4, 0xb3, 0xdc, 0x16, 0x92, 0x1e, 0x3a,
];
/// MS-RDPEMT 4.2.
const CREATE_RESPONSE: [u8; 8] = [0x01, 0x04, 0x00, 0x04, 0x00, 0x00, 0x00, 0x00];
const COOKIE: [u8; 16] = [
    0xe2, 0xf0, 0xd1, 0x08, 0x56, 0x7f, 0xb4, 0x3a, 0xdc, 0xf4, 0xb3, 0xdc, 0x16, 0x92, 0x1e, 0x3a,
];

fn data(subs: Vec<Subheader>, payload: &[u8]) -> Vec<u8> {
    TunnelPdu::Data {
        subheaders: subs,
        payload: payload.to_vec(),
    }
    .encode()
    .unwrap()
}

fn start(seq: u16, kind: BwStartKind) -> Subheader {
    Subheader::AutoDetectRequest(AutoDetectRequest::BwStart {
        sequence_number: seq,
        kind,
    })
}

fn stop(seq: u16, kind: BwStopKind) -> Subheader {
    Subheader::AutoDetectRequest(AutoDetectRequest::BwStop {
        sequence_number: seq,
        kind,
    })
}

fn opened(kind: TunnelKind) -> TunnelClient {
    let (mut c, req) = TunnelClient::new(kind, 7, SecurityCookie(COOKIE)).unwrap();
    assert_eq!(req, CREATE_REQUEST);
    let out = c.handle(0, &CREATE_RESPONSE).unwrap();
    assert_eq!(out.events, vec![TunnelEvent::Opened]);
    assert!(c.is_open());
    c
}

/// The Bandwidth Measure Results subheader as a whole data PDU, written out: tunnel header (action 2,
/// payload length 0, header length 4 + 14), then `RDP_BW_RESULTS`: headerLength 0x0E, headerTypeId 1,
/// the sequence number, responseType 0x000B, timeDelta, byteCount.
fn results_pdu(seq: u16, delta: u32, bytes: u32) -> Vec<u8> {
    let mut v = vec![0x02, 0x00, 0x00, 0x12, 0x0E, 0x01];
    v.extend_from_slice(&seq.to_le_bytes());
    v.extend_from_slice(&[0x0B, 0x00]);
    v.extend_from_slice(&delta.to_le_bytes());
    v.extend_from_slice(&bytes.to_le_bytes());
    v
}

#[test]
fn create_request_and_response_match_the_dumps() {
    let req = TunnelPdu::CreateRequest {
        request_id: 7,
        security_cookie: SecurityCookie(COOKIE),
    };
    assert_eq!(req.encode().unwrap(), CREATE_REQUEST);
    assert_eq!(TunnelPdu::decode(&CREATE_REQUEST).unwrap(), req);
    let rsp = TunnelPdu::CreateResponse { hr_response: 0 };
    assert_eq!(rsp.encode().unwrap(), CREATE_RESPONSE);
    assert_eq!(TunnelPdu::decode(&CREATE_RESPONSE).unwrap(), rsp);
    // The cookie is a credential: it does not reach Debug.
    let shown = format!("{req:?}");
    assert!(
        shown.contains("redacted") && !shown.contains("226"),
        "{shown}"
    );
}

/// Mutation (resample, `tunnel.rs` 302): `payload[1]` read as `payload[2]` in the create request's
/// `RequestId`. The dumps of MS-RDPEMT 4.1 and 4.2 carry a request id of 7 and an `HrResponse` of 0,
/// which cannot tell the four octets apart, so these values are DERIVED from the field tables
/// (2.2.2.1: `RequestID` 4 octets then `Reserved` 4 then the 16-octet `SecurityCookie`; 2.2.2.2:
/// `HrResponse` 4 octets), little-endian, with a different value in each octet.
#[test]
fn create_request_id_and_response_code_use_all_four_octets_in_order() {
    let req = TunnelPdu::CreateRequest {
        request_id: 0x0403_0201,
        security_cookie: SecurityCookie(COOKIE),
    };
    let mut want = CREATE_REQUEST;
    want[4..8].copy_from_slice(&[0x01, 0x02, 0x03, 0x04]);
    assert_eq!(req.encode().unwrap(), want);
    assert_eq!(TunnelPdu::decode(&want).unwrap(), req);
    let rsp = TunnelPdu::CreateResponse {
        hr_response: i32::from_le_bytes([0x57, 0x00, 0x07, 0x80]),
    };
    let want = [0x01, 0x04, 0x00, 0x04, 0x57, 0x00, 0x07, 0x80];
    assert_eq!(rsp.encode().unwrap(), want);
    assert_eq!(TunnelPdu::decode(&want).unwrap(), rsp);
}

#[test]
fn data_pdu_carries_subheaders_before_the_payload() {
    let pdu = data(vec![start(1, BwStartKind::LossyUdp)], b"abc");
    // Action 2 and Flags 0; PayloadLength 3; HeaderLength 4 + 6; the Bandwidth Measure Start
    // (headerLength 6, type 0, sequence 1, requestType 0x0114); the payload.
    assert_eq!(
        pdu,
        [
            0x02, 0x03, 0x00, 0x0A, 0x06, 0x00, 0x01, 0x00, 0x14, 0x01, b'a', b'b', b'c'
        ]
    );
    assert_eq!(
        TunnelPdu::decode(&pdu).unwrap(),
        TunnelPdu::Data {
            subheaders: vec![start(1, BwStartKind::LossyUdp)],
            payload: b"abc".to_vec(),
        }
    );
    assert_eq!(RDPTUNNEL_ACTION_DATA, 2);
    // No subheaders: the header is the four octets.
    assert_eq!(data(vec![], b"xy"), [0x02, 0x02, 0x00, 0x04, b'x', b'y']);
    // An undefined subheader type is kept; the two stops and the result are accepted.
    let unknown = Subheader::Unknown {
        kind: 0x7f,
        data: vec![1, 2, 3],
    };
    let many = vec![
        unknown.clone(),
        stop(9, BwStopKind::LossyUdp),
        stop(10, BwStopKind::Continuous),
        Subheader::AutoDetectRequest(AutoDetectRequest::NetCharResult {
            sequence_number: 3,
            form: NetCharForm::All {
                base_rtt: 1,
                bandwidth: 2,
                average_rtt: 3,
            },
        }),
    ];
    let bytes = data(many.clone(), &[]);
    assert_eq!(bytes[3], 4 + 5 + 6 + 6 + 18);
    assert_eq!(
        TunnelPdu::decode(&bytes).unwrap(),
        TunnelPdu::Data {
            subheaders: many,
            payload: vec![]
        }
    );
}

#[test]
fn subheaders_that_cannot_exist_are_refused() {
    // A payload-bearing auto-detect message, an RTT request and a connect-time form are not subheaders.
    let bad = [
        Subheader::AutoDetectRequest(AutoDetectRequest::BwPayload {
            sequence_number: 1,
            payload: vec![0; 4],
        }),
        Subheader::AutoDetectRequest(AutoDetectRequest::RttRequest {
            sequence_number: 1,
            kind: RttRequestKind::Continuous,
        }),
        Subheader::AutoDetectRequest(AutoDetectRequest::BwStop {
            sequence_number: 1,
            kind: BwStopKind::ConnectTime { payload: vec![1] },
        }),
        Subheader::AutoDetectResponse(AutoDetectResponse::RttResponse { sequence_number: 1 }),
    ];
    for s in bad {
        assert!(matches!(s.encode(), Err(Error::Invalid(_))), "{s:?}");
    }
    // The same on decode: an RTT request and a Network Characteristics Sync are refused.
    for raw in [
        &[0x06u8, 0x00, 1, 0, 0x01, 0x00][..], // RTT measure request, 0x0001
        &[0x0E, 0x01, 1, 0, 0x18, 0x00, 0, 0, 0, 0, 0, 0, 0, 0], // Network Characteristics Sync
    ] {
        assert!(
            matches!(Subheader::decode(raw), Err(Error::Invalid(_))),
            "{raw:?}"
        );
    }
    // 8-bit length: more than 251 octets of subheaders do not fit.
    let long = Subheader::Unknown {
        kind: 9,
        data: vec![0; 250],
    };
    assert!(matches!(
        TunnelPdu::Data {
            subheaders: vec![long.clone(), long],
            payload: vec![]
        }
        .encode(),
        Err(Error::TooLong(_))
    ));
}

/// Mutation (resample, `tunnel.rs` 132): `len != buf.len() || len < 2` made `&&`. A subheader whose
/// `SubHeaderLength` is not the number of octets it fills is refused for that reason (MS-RDPEMT
/// 2.2.1.1.1), whichever way it is wrong and whatever its type says; a length under 2 as well.
#[test]
fn a_subheader_length_that_differs_from_its_octets_is_refused_as_such() {
    let want = Err(Error::Invalid("tunnel SubHeaderLength"));
    // A good Bandwidth Measure Start (length 6) and then the length octet one over and one under.
    let good = [0x06u8, 0x00, 0x01, 0x00, 0x14, 0x01];
    assert!(Subheader::decode(&good).is_ok());
    for len in [0x05u8, 0x07, 0x40] {
        let mut b = good;
        b[0] = len;
        assert_eq!(Subheader::decode(&b), want, "length octet {len}");
    }
    // Longer buffer than its length, shorter, and lengths 0 and 1 over two octets.
    assert_eq!(
        Subheader::decode(&[0x06, 0x00, 1, 0, 0x14, 0x01, 0x00]),
        want
    );
    assert_eq!(Subheader::decode(&[0x02, 0x00, 0x00]), want);
    assert_eq!(Subheader::decode(&[0x00, 0x09]), want);
    assert_eq!(Subheader::decode(&[0x01, 0x09]), want);
}

#[test]
fn malformed_tunnel_pdus_are_errors_not_panics() {
    let good = data(vec![start(1, BwStartKind::LossyUdp)], b"abc");
    // Every prefix is short; every extension has trailing octets.
    for n in 0..good.len() {
        assert!(TunnelPdu::decode(&good[..n]).is_err(), "prefix {n}");
    }
    let mut longer = good.clone();
    longer.push(0);
    assert_eq!(
        TunnelPdu::decode(&longer),
        Err(Error::Invalid("tunnel PDU trailing octets"))
    );
    // Flags must be zero (2.2.1.1); an undefined action is unsupported; HeaderLength under 4.
    let mut flags = good.clone();
    flags[0] |= 0x10;
    assert!(matches!(TunnelPdu::decode(&flags), Err(Error::Invalid(_))));
    let mut action = good.clone();
    action[0] = 0x03;
    assert!(matches!(
        TunnelPdu::decode(&action),
        Err(Error::Unsupported(_))
    ));
    let mut short_header = good.clone();
    short_header[3] = 3;
    assert!(matches!(
        TunnelPdu::decode(&short_header),
        Err(Error::Invalid(_))
    ));
    // A subheader whose length passes the header, or is under 2, or does not match its structure.
    let mut over = good.clone();
    over[4] = 7;
    assert!(TunnelPdu::decode(&over).is_err());
    let mut under = good.clone();
    under[4] = 1;
    assert!(TunnelPdu::decode(&under).is_err());
    // A create PDU with a header over 4 octets, a wrong length, or a non-zero Reserved.
    let mut req = CREATE_REQUEST;
    req[3] = 5;
    assert!(TunnelPdu::decode(&req).is_err());
    let mut req = CREATE_REQUEST;
    req[8] = 1;
    assert_eq!(
        TunnelPdu::decode(&req),
        Err(Error::Invalid("tunnel create request Reserved"))
    );
    let mut rsp = CREATE_RESPONSE;
    rsp[1] = 8;
    assert!(TunnelPdu::decode(&rsp).is_err());
    // Payload over 16 bits.
    assert!(matches!(
        TunnelPdu::Data {
            subheaders: vec![],
            payload: vec![0; 65_536]
        }
        .encode(),
        Err(Error::TooLong(_))
    ));
}

#[test]
fn client_waits_for_a_successful_create_response() {
    let (mut c, _) = TunnelClient::new(TunnelKind::Lossy, 7, SecurityCookie(COOKIE)).unwrap();
    // 3.1.5.5: no data before the response, either way.
    assert!(c.encode_data(b"x").is_err());
    assert!(c.handle(0, &data(vec![], b"x")).is_err());
    // A refusal (a negative HRESULT) tells the caller to disconnect (3.3.5.1) and the tunnel is dead.
    let mut refused = CREATE_RESPONSE;
    refused[4..].copy_from_slice(&0x8007_0005u32.to_le_bytes());
    let out = c.handle(0, &refused).unwrap();
    assert_eq!(
        out.events,
        vec![TunnelEvent::Rejected {
            hr_response: i32::from_le_bytes(0x8007_0005u32.to_le_bytes())
        }]
    );
    assert!(!c.is_open());
    assert!(c.handle(0, &CREATE_RESPONSE).is_err());
    assert!(c.encode_data(b"x").is_err());

    // An accepted tunnel carries data both ways and refuses PDUs that are not for a client.
    let mut c = opened(TunnelKind::Reliable);
    assert_eq!(c.encode_data(b"dvc").unwrap(), data(vec![], b"dvc"));
    let out = c.handle(5, &data(vec![], b"dvc")).unwrap();
    assert_eq!(out.events, vec![TunnelEvent::Data(b"dvc".to_vec())]);
    assert!(c.handle(5, &CREATE_RESPONSE).is_err());
    assert!(c.handle(5, &CREATE_REQUEST).is_err());
    // The soft-sync tunnel types.
    assert_eq!(TunnelKind::Reliable.tunnel_type(), TUNNELTYPE_UDPFECR);
    assert_eq!(TunnelKind::Lossy.tunnel_type(), TUNNELTYPE_UDPFECL);
}

#[test]
fn a_stop_with_the_wrong_sequence_number_is_not_answered() {
    let mut c = opened(TunnelKind::Lossy);
    c.handle(1000, &data(vec![start(5, BwStartKind::LossyUdp)], &[]))
        .unwrap();
    assert_eq!(c.sequence_number_store(), Some(5));
    c.handle(1010, &data(vec![], &[0; 100])).unwrap();
    // 3.2.5.14, 0x0629 step 1: not the stored number, so step 2 is skipped. The measurement goes on.
    let out = c
        .handle(1020, &data(vec![stop(6, BwStopKind::LossyUdp)], &[]))
        .unwrap();
    assert_eq!(out.replies.len(), 0);
    c.handle(1030, &data(vec![], &[0; 20])).unwrap();
    let out = c
        .handle(1100, &data(vec![stop(5, BwStopKind::LossyUdp)], &[]))
        .unwrap();
    assert_eq!(out.replies, vec![results_pdu(5, 100, 120)]);
    // A Stop with no Start at all has no stored number and is not answered.
    let mut fresh = opened(TunnelKind::Lossy);
    let out = fresh
        .handle(1, &data(vec![stop(0, BwStopKind::LossyUdp)], &[]))
        .unwrap();
    assert_eq!(out.replies.len(), 0);
    // A later Start stores its own number and restarts both stores.
    c.handle(2000, &data(vec![start(9, BwStartKind::LossyUdp)], &[]))
        .unwrap();
    assert_eq!(c.sequence_number_store(), Some(9));
    assert_eq!(c.byte_count(), Some(0));
    let out = c
        .handle(2050, &data(vec![stop(5, BwStopKind::LossyUdp)], &[]))
        .unwrap();
    assert!(out.replies.is_empty(), "the old number no longer matches");
}

#[test]
fn a_repeated_stop_is_answered_again_with_the_same_values() {
    // The answer travels on a lossy channel and may be lost, so the server may ask again; the timer
    // stopped at the first answer and the count no longer grows.
    let mut c = opened(TunnelKind::Lossy);
    c.handle(100, &data(vec![start(2, BwStartKind::LossyUdp)], &[]))
        .unwrap();
    c.handle(150, &data(vec![], &[0; 40])).unwrap();
    let a = c
        .handle(200, &data(vec![stop(2, BwStopKind::LossyUdp)], &[]))
        .unwrap();
    c.handle(260, &data(vec![], &[0; 500])).unwrap();
    let b = c
        .handle(300, &data(vec![stop(2, BwStopKind::LossyUdp)], &[]))
        .unwrap();
    assert_eq!(a.replies, vec![results_pdu(2, 100, 40)]);
    assert_eq!(a.replies, b.replies);
}

#[test]
fn the_reliable_tunnel_answers_0x0014_and_0x0429_the_same_way() {
    let mut c = opened(TunnelKind::Reliable);
    c.handle(10, &data(vec![start(1, BwStartKind::Continuous)], &[]))
        .unwrap();
    // The reliable pair keeps no sequence number store.
    assert_eq!(c.sequence_number_store(), None);
    c.handle(20, &data(vec![], &[0; 1000])).unwrap();
    let out = c
        .handle(60, &data(vec![stop(77, BwStopKind::Continuous)], &[]))
        .unwrap();
    // The answer echoes the Stop's sequence number and goes back in a subheader on the same tunnel.
    assert_eq!(out.replies, vec![results_pdu(77, 50, 1000)]);
    assert_eq!(
        TunnelPdu::decode(&out.replies[0]).unwrap(),
        TunnelPdu::Data {
            subheaders: vec![Subheader::AutoDetectResponse(
                AutoDetectResponse::BwResults {
                    sequence_number: 77,
                    kind: BwResultsKind::Continuous,
                    time_delta: 50,
                    byte_count: 1000,
                }
            )],
            payload: vec![]
        }
    );
    // A second Stop for the finished measurement is ignored.
    let out = c
        .handle(70, &data(vec![stop(78, BwStopKind::Continuous)], &[]))
        .unwrap();
    assert_eq!(out.replies.len(), 0);
}

/// What a Windows Server 2025 put on its reliable tunnel (2026-12-05, `docs/notes/live-udp.md`): the Tunnel Create
/// Response of 4.2, then subheader-only data PDUs with a `HeaderLength` of 10 (the Bandwidth Measure Start 0x0014 and
/// Stop 0x0429, 24 of them in one connection), of 18 (the Network Characteristics Result with the base and average
/// round-trip times) and of 22 (the result with all three fields), and in return this client sent 12 PDUs of
/// `HeaderLength` 18 (the Bandwidth Measure Results). The lengths are the capture's, the field values are not kept.
#[test]
fn the_pdu_sizes_seen_on_a_windows_reliable_tunnel_are_the_sizes_written_and_read() {
    let mut c = opened(TunnelKind::Reliable);
    let start_pdu = data(vec![start(1, BwStartKind::Continuous)], &[]);
    let stop_pdu = data(vec![stop(2, BwStopKind::Continuous)], &[]);
    for pdu in [&start_pdu, &stop_pdu] {
        assert_eq!(
            &pdu[1..4],
            &[0x00, 0x00, 10],
            "PayloadLength 0, HeaderLength 10"
        );
    }
    c.handle(5, &start_pdu).unwrap();
    let out = c.handle(9, &stop_pdu).unwrap();
    assert_eq!(out.replies.len(), 1);
    assert_eq!(
        &out.replies[0][1..4],
        &[0x00, 0x00, 18],
        "the results go back in a 14 octet subheader"
    );
    let netchar = |form| {
        data(
            vec![Subheader::AutoDetectRequest(
                AutoDetectRequest::NetCharResult {
                    sequence_number: 1,
                    form,
                },
            )],
            &[],
        )
    };
    let rtt = netchar(NetCharForm::BaseAndAverageRtt {
        base_rtt: 3,
        average_rtt: 50,
    });
    let all = netchar(NetCharForm::All {
        base_rtt: 3,
        bandwidth: 512,
        average_rtt: 50,
    });
    assert_eq!(rtt[3], 18);
    assert_eq!(all[3], 22);
    for (pdu, form) in [
        (
            rtt,
            NetCharForm::BaseAndAverageRtt {
                base_rtt: 3,
                average_rtt: 50,
            },
        ),
        (
            all,
            NetCharForm::All {
                base_rtt: 3,
                bandwidth: 512,
                average_rtt: 50,
            },
        ),
    ] {
        let out = c.handle(20, &pdu).unwrap();
        assert_eq!(out.events, vec![TunnelEvent::NetworkCharacteristics(form)]);
        assert_eq!(out.replies.len(), 0);
    }
}

#[test]
fn requests_for_the_other_kind_of_tunnel_are_errors() {
    let mut lossy = opened(TunnelKind::Lossy);
    let mut reliable = opened(TunnelKind::Reliable);
    for s in [
        start(1, BwStartKind::Continuous),
        start(1, BwStartKind::ConnectTime),
        stop(1, BwStopKind::Continuous),
    ] {
        assert!(
            lossy.handle(1, &data(vec![s.clone()], &[])).is_err(),
            "{s:?}"
        );
    }
    for s in [
        start(1, BwStartKind::LossyUdp),
        start(1, BwStartKind::ConnectTime),
        stop(1, BwStopKind::LossyUdp),
    ] {
        assert!(
            reliable.handle(1, &data(vec![s.clone()], &[])).is_err(),
            "{s:?}"
        );
    }
    // A response in a request's place, and the tunnel is usable afterwards.
    let rsp = Subheader::AutoDetectResponse(AutoDetectResponse::BwResults {
        sequence_number: 1,
        kind: BwResultsKind::Continuous,
        time_delta: 1,
        byte_count: 1,
    });
    assert!(lossy.handle(1, &data(vec![rsp], &[])).is_err());
    assert!(lossy.handle(2, &data(vec![], b"ok")).is_ok());
}

#[test]
fn network_characteristics_results_are_reported() {
    let mut c = opened(TunnelKind::Lossy);
    let form = NetCharForm::BandwidthAndAverageRtt {
        bandwidth: 9000,
        average_rtt: 40,
    };
    let out = c
        .handle(
            1,
            &data(
                vec![Subheader::AutoDetectRequest(
                    AutoDetectRequest::NetCharResult {
                        sequence_number: 1,
                        form,
                    },
                )],
                b"d",
            ),
        )
        .unwrap();
    assert_eq!(
        out.events,
        vec![
            TunnelEvent::NetworkCharacteristics(form),
            TunnelEvent::Data(b"d".to_vec())
        ]
    );
}

#[test]
fn counts_saturate_instead_of_wrapping() {
    // The time delta and byte count are 32-bit fields: a clock that jumps far ahead gives the maximum.
    let mut c = opened(TunnelKind::Lossy);
    c.handle(0, &data(vec![start(1, BwStartKind::LossyUdp)], &[]))
        .unwrap();
    let out = c
        .handle(u64::MAX, &data(vec![stop(1, BwStopKind::LossyUdp)], &[]))
        .unwrap();
    assert_eq!(out.replies, vec![results_pdu(1, u32::MAX, 0)]);
    // A clock that goes backwards gives zero rather than a huge number.
    let mut c = opened(TunnelKind::Lossy);
    c.handle(500, &data(vec![start(1, BwStartKind::LossyUdp)], &[]))
        .unwrap();
    let out = c
        .handle(400, &data(vec![stop(1, BwStopKind::LossyUdp)], &[]))
        .unwrap();
    assert_eq!(out.replies, vec![results_pdu(1, 0, 0)]);
}

#[test]
fn no_single_octet_change_or_prefix_makes_the_decoder_or_client_panic() {
    let pdus = [
        CREATE_REQUEST.to_vec(),
        CREATE_RESPONSE.to_vec(),
        data(
            vec![
                start(1, BwStartKind::LossyUdp),
                stop(1, BwStopKind::LossyUdp),
                Subheader::Unknown {
                    kind: 5,
                    data: vec![1, 2],
                },
            ],
            b"payload",
        ),
        results_pdu(3, 4, 5),
    ];
    for pdu in &pdus {
        for n in 0..=pdu.len() {
            let _ = TunnelPdu::decode(&pdu[..n]);
        }
        for i in 0..pdu.len() {
            for v in 0..=255u8 {
                let mut bad = pdu.clone();
                bad[i] = v;
                let _ = TunnelPdu::decode(&bad);
                for kind in [TunnelKind::Lossy, TunnelKind::Reliable] {
                    let mut c = opened(kind);
                    let _ = c.handle(1, &bad);
                    let _ = c.handle(2, &bad);
                }
            }
        }
    }
}

#[test]
#[ignore = "not implemented: needs the RDP-UDP transports with TLS and DTLS, which the core does not own (ROADMAP.md D6), and a live server; also the Session wiring, a Lite compressor and tunnelled static channels (docs/notes/tunnel.md)"]
fn live_multitransport_session_carries_dvc_data_and_autodetect() {}

#[test]
fn shared_stores_replace_the_tunnels_own_for_one_call() {
    use rdpkit::tunnel::AutoDetectStores;

    let mut c = opened(TunnelKind::Lossy);
    let mut shared = AutoDetectStores::default();
    c.handle_shared(
        100,
        &data(vec![start(4, BwStartKind::LossyUdp)], &[]),
        &mut shared,
    )
    .unwrap();
    // The Start went to the shared stores; the tunnel's own are untouched.
    assert_eq!(shared.sequence_number, Some(4));
    assert_eq!(c.sequence_number_store(), None);
    assert_eq!(c.stores(), &AutoDetectStores::default());
    c.handle_shared(150, &data(vec![], &[0; 30]), &mut shared)
        .unwrap();
    let out = c
        .handle_shared(
            200,
            &data(vec![stop(4, BwStopKind::LossyUdp)], &[]),
            &mut shared,
        )
        .unwrap();
    assert_eq!(out.replies, vec![results_pdu(4, 100, 30)]);
    // An error leaves the stores swapped back all the same.
    assert!(c.handle_shared(210, &[0xFF], &mut shared).is_err());
    assert_eq!(shared.sequence_number, Some(4));
    assert_eq!(c.stores(), &AutoDetectStores::default());
}
