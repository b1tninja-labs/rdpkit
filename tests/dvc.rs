//! Row `rdp.dvc`. Vectors are the annotated dumps in MS-RDPEDYC 4.1 to 4.4. Two of them carry a
//! non-zero `Sp` field the specification calls unused (4.1.1: 2, 4.3.2: 1); those decode, and the
//! encoder writes zero, so they re-encode identically except for the first octet.

use rdpkit::Error;
use rdpkit::channel::{CHANNEL_CHUNK_LENGTH, Reassembler, encode_chunks};
use rdpkit::dvc::{
    CapsRequest, DVC_MAX_PDU_LEN, DvcPdu, DvcReassembler, SOFT_SYNC_CHANNEL_LIST_PRESENT,
    SOFT_SYNC_TCP_FLUSHED, Sender, SoftSyncChannelList, TUNNELTYPE_UDPFECL, TUNNELTYPE_UDPFECR,
    fragment,
};

const Q: u8 = 0x71;

/// MS-RDPEDYC 4.1.1.
const CAPS_V2: [u8; 12] = [
    0x58, 0, 2, 0, 0x33, 0x33, 0x11, 0x11, 0x3d, 0x0a, 0xa7, 0x04,
];
/// MS-RDPEDYC 4.1.2.
const CAPS_RSP: [u8; 4] = [0x50, 0, 2, 0];
/// MS-RDPEDYC 4.2.1.
const CREATE_REQ: [u8; 10] = [0x10, 0x03, b't', b'e', b's', b't', b'd', b'v', b'c', 0];
/// MS-RDPEDYC 4.2.2.
const CREATE_RSP: [u8; 6] = [0x10, 0x03, 0, 0, 0, 0];
/// MS-RDPEDYC 4.4.1.
const CLOSE: [u8; 2] = [0x40, 0x03];

fn data_first_dump() -> Vec<u8> {
    // MS-RDPEDYC 4.3.1: header 24, ChannelId 3, Length 0x0c7b = 3195, then 1600 - 4 octets of 0x71.
    let mut v = vec![0x24, 0x03, 0x7b, 0x0c];
    v.resize(1600, Q);
    v
}

fn data_dump() -> Vec<u8> {
    // MS-RDPEDYC 4.3.2: header 34 (Sp = 1), ChannelId 3, then 1600 - 2 octets of 0x71.
    let mut v = vec![0x34, 0x03];
    v.resize(1600, Q);
    v
}

#[test]
fn caps_request_and_response() {
    let req = DvcPdu::decode(&CAPS_V2, Sender::Server).unwrap();
    assert_eq!(
        req,
        DvcPdu::CapsRequest(CapsRequest::V2([0x3333, 0x1111, 0x0a3d, 0x04a7]))
    );
    let mut again = CAPS_V2;
    again[0] = 0x50; // Sp written as zero
    assert_eq!(req.encode().unwrap(), again);

    let rsp = DvcPdu::decode(&CAPS_RSP, Sender::Client).unwrap();
    assert_eq!(rsp, DvcPdu::CapsResponse { version: 2 });
    assert_eq!(rsp.encode().unwrap(), CAPS_RSP);

    // Version 1 and 3 requests round-trip; V1 is four octets, V3 twelve.
    for c in [CapsRequest::V1, CapsRequest::V3([1, 2, 3, 4])] {
        let pdu = DvcPdu::CapsRequest(c);
        let bytes = pdu.encode().unwrap();
        assert_eq!(bytes.len(), if c == CapsRequest::V1 { 4 } else { 12 });
        assert_eq!(DvcPdu::decode(&bytes, Sender::Server).unwrap(), pdu);
    }
}

#[test]
fn caps_rejects_bad_input() {
    assert!(matches!(
        DvcPdu::decode(&[0x50, 0, 4, 0], Sender::Client),
        Err(Error::Invalid(_))
    ));
    assert!(matches!(
        DvcPdu::decode(&[0x50, 1, 2, 0], Sender::Client),
        Err(Error::Invalid(_))
    ));
    assert_eq!(
        DvcPdu::decode(&CAPS_V2[..10], Sender::Server),
        Err(Error::Truncated)
    );
    assert!(matches!(
        DvcPdu::CapsResponse { version: 0 }.encode(),
        Err(Error::Invalid(_))
    ));
}

/// Mutation (resample, `dvc.rs` 181): the accepted range `1..=3` of a capabilities response made
/// `1..=4`. MS-RDPEDYC 2.2.1.2: `Version` is 0x0001, 0x0002 or 0x0003 and nothing else.
#[test]
fn capabilities_response_version_is_one_to_three_only() {
    for v in [1u16, 2, 3] {
        let bytes = DvcPdu::CapsResponse { version: v }.encode().unwrap();
        assert_eq!(bytes, [0x50, 0, u8::try_from(v).unwrap(), 0]);
    }
    for v in [0u16, 4, 5, 0x0100, u16::MAX] {
        assert!(
            matches!(
                DvcPdu::CapsResponse { version: v }.encode(),
                Err(Error::Invalid(_))
            ),
            "version {v}"
        );
    }
}

/// Mutation (resample, `dvc.rs` 422): `r.finish()?` deleted after the version of a client's
/// capabilities response. The PDU is four octets (MS-RDPEDYC 2.2.1.2); an octet after it is refused.
#[test]
fn capabilities_response_with_a_trailing_octet_is_refused() {
    assert_eq!(
        DvcPdu::decode(&[0x50, 0, 2, 0], Sender::Client).unwrap(),
        DvcPdu::CapsResponse { version: 2 }
    );
    assert!(matches!(
        DvcPdu::decode(&[0x50, 0, 2, 0, 0], Sender::Client),
        Err(Error::Invalid(_))
    ));
}

/// Mutation (resample, `dvc.rs` 291): `r.finish()?` deleted after a client's Create Response, which
/// is `CreationStatus` and nothing more (MS-RDPEDYC 2.2.2.2); an octet after it is refused. Only a
/// robustness sweep elsewhere caught this one.
#[test]
fn create_response_with_a_trailing_octet_is_refused() {
    assert!(DvcPdu::decode(&CREATE_RSP, Sender::Client).is_ok());
    let mut long = CREATE_RSP.to_vec();
    long.push(0);
    assert!(matches!(
        DvcPdu::decode(&long, Sender::Client),
        Err(Error::Invalid(_))
    ));
}

/// Mutation (resample, `dvc.rs` 438): `r.finish()?` deleted after a server's capabilities request.
/// Versions 1, 2 and 3 are 4, 12 and 12 octets (MS-RDPEDYC 2.2.1.1, 4.1.1); one more is refused.
#[test]
fn capabilities_request_with_a_trailing_octet_is_refused() {
    let v1 = [0x50, 0, 1, 0];
    assert_eq!(
        DvcPdu::decode(&v1, Sender::Server).unwrap(),
        DvcPdu::CapsRequest(CapsRequest::V1)
    );
    let mut v1_long = v1.to_vec();
    v1_long.push(0);
    assert!(matches!(
        DvcPdu::decode(&v1_long, Sender::Server),
        Err(Error::Invalid(_))
    ));
    assert!(DvcPdu::decode(&CAPS_V2, Sender::Server).is_ok());
    let mut v2_long = CAPS_V2.to_vec();
    v2_long.push(0);
    assert!(matches!(
        DvcPdu::decode(&v2_long, Sender::Server),
        Err(Error::Invalid(_))
    ));
}

/// Mutation (resample, `dvc.rs` 632): `data.len() > total` made `>=` in the Data First arm of
/// `DvcReassembler`. A Data First whose data is the whole announced message completes it
/// (MS-RDPEDYC 3.1.5.2.2); one octet more than announced is refused.
#[test]
fn a_data_first_holding_the_whole_message_completes_it_and_one_more_octet_does_not() {
    let first = |total_length: u32, data: &[u8]| DvcPdu::DataFirst {
        channel_id: 3,
        total_length,
        data: data.to_vec(),
    };
    assert_eq!(
        DvcReassembler::new(3, 100).push(&first(5, b"abcde")),
        Ok(Some(b"abcde".to_vec()))
    );
    assert_eq!(
        DvcReassembler::new(3, 100).push(&first(5, b"abcdef")),
        Err(Error::Invalid("data longer than total length"))
    );
    assert_eq!(
        DvcReassembler::new(3, 100).push(&first(5, b"abcd")),
        Ok(None)
    );
}

#[test]
fn create_request_and_response() {
    let req = DvcPdu::decode(&CREATE_REQ, Sender::Server).unwrap();
    assert_eq!(
        req,
        DvcPdu::CreateRequest {
            channel_id: 3,
            priority: 0,
            name: b"testdvc".to_vec()
        }
    );
    assert_eq!(req.encode().unwrap(), CREATE_REQ);

    let rsp = DvcPdu::decode(&CREATE_RSP, Sender::Client).unwrap();
    assert_eq!(
        rsp,
        DvcPdu::CreateResponse {
            channel_id: 3,
            status: 0
        }
    );
    assert_eq!(rsp.encode().unwrap(), CREATE_RSP);

    // Wider channel ids and a priority; a failure HRESULT is negative.
    for id in [0xFF, 0x100, 0xFFFF, 0x1_0000, u32::MAX] {
        let r = DvcPdu::CreateRequest {
            channel_id: id,
            priority: 3,
            name: b"x".to_vec(),
        };
        assert_eq!(
            DvcPdu::decode(&r.encode().unwrap(), Sender::Server).unwrap(),
            r
        );
        let s = DvcPdu::CreateResponse {
            channel_id: id,
            status: i32::MIN,
        };
        assert_eq!(
            DvcPdu::decode(&s.encode().unwrap(), Sender::Client).unwrap(),
            s
        );
    }
}

#[test]
fn create_rejects_bad_input() {
    // Name not terminated, name with an inner NUL, width code 3.
    assert!(matches!(
        DvcPdu::decode(&[0x10, 3, b'a'], Sender::Server),
        Err(Error::Invalid(_))
    ));
    assert!(matches!(
        DvcPdu::decode(&[0x10, 3, b'a', 0, b'b', 0], Sender::Server),
        Err(Error::Invalid(_))
    ));
    assert!(matches!(
        DvcPdu::decode(&[0x13, 3, 0], Sender::Server),
        Err(Error::Invalid(_))
    ));
    let bad_priority = DvcPdu::CreateRequest {
        channel_id: 1,
        priority: 4,
        name: vec![],
    };
    assert!(matches!(bad_priority.encode(), Err(Error::Invalid(_))));
    let bad_name = DvcPdu::CreateRequest {
        channel_id: 1,
        priority: 0,
        name: vec![0],
    };
    assert!(matches!(bad_name.encode(), Err(Error::Invalid(_))));
}

#[test]
fn data_first_and_data_dumps() {
    let df = DvcPdu::decode(&data_first_dump(), Sender::Server).unwrap();
    assert_eq!(
        df,
        DvcPdu::DataFirst {
            channel_id: 3,
            total_length: 3195,
            data: vec![Q; 1596]
        }
    );
    assert_eq!(df.encode().unwrap(), data_first_dump());

    let d = DvcPdu::decode(&data_dump(), Sender::Client).unwrap();
    assert_eq!(
        d,
        DvcPdu::Data {
            channel_id: 3,
            data: vec![Q; 1598]
        }
    );
    let mut again = data_dump();
    again[0] = 0x30;
    assert_eq!(d.encode().unwrap(), again);

    // Data longer than the announced total is refused.
    assert!(matches!(
        DvcPdu::decode(&[0x20, 3, 1, 9, 9], Sender::Server),
        Err(Error::Invalid(_))
    ));
}

#[test]
fn close_dump() {
    let c = DvcPdu::decode(&CLOSE, Sender::Server).unwrap();
    assert_eq!(c, DvcPdu::Close { channel_id: 3 });
    assert_eq!(c.encode().unwrap(), CLOSE);
    assert_eq!(DvcPdu::decode(&CLOSE, Sender::Client).unwrap(), c);
    assert!(matches!(
        DvcPdu::decode(&[0x40, 3, 0], Sender::Client),
        Err(Error::Invalid(_))
    ));
}

/// MS-RDPEDYC 4.3.3: a Data First Compressed on channel 3 with a total length of 3195.
const DATA_FIRST_COMPRESSED: [u8; 12] = [
    0x64, 0x03, 0x7b, 0x0c, 0xe0, 0x26, 0x38, 0xc4, 0x3f, 0xf4, 0x74, 0x01,
];
/// MS-RDPEDYC 4.3.4: a Data Compressed on channel 3.
const DATA_COMPRESSED: [u8; 9] = [0x70, 0x03, 0xe0, 0x26, 0x88, 0x7f, 0xe8, 0xf4, 0x02];

#[test]
fn compressed_data_pdus_match_the_dumps() {
    let first = DvcPdu::DataFirstCompressed {
        channel_id: 3,
        total_length: 3195,
        data: DATA_FIRST_COMPRESSED[4..].to_vec(),
    };
    assert_eq!(first.encode().unwrap(), DATA_FIRST_COMPRESSED);
    // Either side may send them.
    for s in [Sender::Server, Sender::Client] {
        assert_eq!(DvcPdu::decode(&DATA_FIRST_COMPRESSED, s).unwrap(), first);
    }
    let next = DvcPdu::DataCompressed {
        channel_id: 3,
        data: DATA_COMPRESSED[2..].to_vec(),
    };
    assert_eq!(next.encode().unwrap(), DATA_COMPRESSED);
    assert_eq!(
        DvcPdu::decode(&DATA_COMPRESSED, Sender::Server).unwrap(),
        next
    );
    // Wide ids and lengths use the wider codes.
    let wide = DvcPdu::DataFirstCompressed {
        channel_id: 70_000,
        total_length: 70_000,
        data: vec![0xe0, 6, 1],
    };
    let bytes = wide.encode().unwrap();
    assert_eq!(bytes[0], 0x6A);
    assert_eq!(DvcPdu::decode(&bytes, Sender::Server).unwrap(), wide);
    // A Len code of 3 is invalid; a channel id with nothing after it is truncated.
    assert!(matches!(
        DvcPdu::decode(&[0x6C, 3, 1], Sender::Server),
        Err(Error::Invalid(_))
    ));
    assert_eq!(
        DvcPdu::decode(&[0x70], Sender::Server),
        Err(Error::Truncated)
    );
    assert_eq!(
        DvcPdu::decode(&[0x73, 3], Sender::Server),
        Err(Error::Invalid("width code"))
    );
}

#[test]
fn unknown_commands() {
    assert!(matches!(
        DvcPdu::decode(&[0xA0], Sender::Server),
        Err(Error::Invalid(_))
    ));
    assert_eq!(DvcPdu::decode(&[], Sender::Server), Err(Error::Truncated));
}

fn one_list() -> Vec<SoftSyncChannelList> {
    vec![SoftSyncChannelList {
        tunnel_type: 1,
        dvc_ids: vec![1],
    }]
}

#[test]
fn soft_sync_round_trip() {
    let req = DvcPdu::SoftSyncRequest {
        flags: SOFT_SYNC_TCP_FLUSHED | SOFT_SYNC_CHANNEL_LIST_PRESENT,
        channel_lists: vec![
            SoftSyncChannelList {
                tunnel_type: TUNNELTYPE_UDPFECR,
                dvc_ids: vec![3, 7],
            },
            SoftSyncChannelList {
                tunnel_type: TUNNELTYPE_UDPFECL,
                dvc_ids: vec![],
            },
        ],
    };
    let bytes = req.encode().unwrap();
    // Derived from the 2.2.5.1 layout, not from a dump: header, pad, Length = 8 + 14 + 6 = 28.
    assert_eq!(&bytes[..10], &[0x80, 0, 28, 0, 0, 0, 3, 0, 2, 0]);
    assert_eq!(bytes.len(), 2 + 28);
    assert_eq!(DvcPdu::decode(&bytes, Sender::Server).unwrap(), req);
    // Length that disagrees with the PDU.
    let mut bad = bytes.clone();
    bad[2] = 29;
    assert!(matches!(
        DvcPdu::decode(&bad, Sender::Server),
        Err(Error::Invalid(_))
    ));

    let flushed_only = DvcPdu::SoftSyncRequest {
        flags: SOFT_SYNC_TCP_FLUSHED,
        channel_lists: vec![],
    };
    let b = flushed_only.encode().unwrap();
    assert_eq!(b, [0x80, 0, 8, 0, 0, 0, 1, 0, 0, 0]);
    assert_eq!(DvcPdu::decode(&b, Sender::Server).unwrap(), flushed_only);
    let mismatched = DvcPdu::SoftSyncRequest {
        flags: SOFT_SYNC_TCP_FLUSHED,
        channel_lists: one_list(),
    };
    assert!(matches!(mismatched.encode(), Err(Error::Invalid(_))));

    let rsp = DvcPdu::SoftSyncResponse {
        tunnels: vec![TUNNELTYPE_UDPFECR, TUNNELTYPE_UDPFECL],
    };
    let b = rsp.encode().unwrap();
    assert_eq!(&b[..6], &[0x90, 0, 2, 0, 0, 0]);
    assert_eq!(DvcPdu::decode(&b, Sender::Client).unwrap(), rsp);
}

#[test]
fn soft_sync_requires_tcp_flushed() {
    // 2.2.5.1 and 3.3.5.3.1: SOFT_SYNC_TCP_FLUSHED MUST be set (review finding E3).
    for (flags, lists) in [(0, vec![]), (SOFT_SYNC_CHANNEL_LIST_PRESENT, one_list())] {
        let req = DvcPdu::SoftSyncRequest {
            flags,
            channel_lists: lists,
        };
        assert_eq!(
            req.encode(),
            Err(Error::Invalid("soft-sync TCP flushed flag"))
        );
    }
    // Decode: the same rule on a request with the flag cleared.
    let mut b = DvcPdu::SoftSyncRequest {
        flags: SOFT_SYNC_TCP_FLUSHED,
        channel_lists: vec![],
    }
    .encode()
    .unwrap();
    b[6] = 0;
    assert_eq!(
        DvcPdu::decode(&b, Sender::Server),
        Err(Error::Invalid("soft-sync TCP flushed flag"))
    );
}

#[test]
fn fragment_reproduces_spec_split_and_reassembles() {
    let msg = vec![Q; 3195];
    let pdus = fragment(3, &msg, DVC_MAX_PDU_LEN).unwrap();
    assert_eq!(pdus.len(), 3);
    // 4.3.1 and 4.3.2: Data First carries 1600 - 4, the next Data 1600 - 2.
    assert_eq!(pdus[0].encode().unwrap(), data_first_dump());
    let second = pdus[1].encode().unwrap();
    assert_eq!(second.len(), 1600);
    assert_eq!(&second[..2], &[0x30, 0x03]);
    assert_eq!(
        pdus[2],
        DvcPdu::Data {
            channel_id: 3,
            data: vec![Q]
        }
    );

    let mut r = DvcReassembler::new(3, 1 << 20);
    assert_eq!(r.push(&pdus[0]).unwrap(), None);
    assert_eq!(r.push(&pdus[1]).unwrap(), None);
    assert_eq!(r.push(&pdus[2]).unwrap(), Some(msg));

    // Small messages are a single Data PDU; empty included.
    for n in [0, 1, 1598] {
        let p = fragment(3, &vec![1; n], DVC_MAX_PDU_LEN).unwrap();
        assert_eq!(p.len(), 1);
        assert_eq!(p[0].encode().unwrap().len(), n + 2);
    }
    assert_eq!(
        fragment(3, &vec![1; 1599], DVC_MAX_PDU_LEN).unwrap().len(),
        2
    );
    assert!(fragment(3, b"x", 2).is_err());
}

#[test]
fn dvc_reassembler_rejects_bad_sequences() {
    let pdus = fragment(3, &vec![Q; 3195], DVC_MAX_PDU_LEN).unwrap();
    let mut r = DvcReassembler::new(3, 1 << 20);
    // Data First inside a message.
    r.push(&pdus[0]).unwrap();
    assert!(matches!(r.push(&pdus[0]), Err(Error::Invalid(_))));
    // Data past the announced total.
    r.push(&pdus[0]).unwrap();
    r.push(&pdus[1]).unwrap();
    let over = DvcPdu::Data {
        channel_id: 3,
        data: vec![0; 2],
    };
    assert!(matches!(r.push(&over), Err(Error::Invalid(_))));
    // Another channel; a PDU that carries no data; a bound.
    let other = DvcPdu::Data {
        channel_id: 4,
        data: vec![],
    };
    assert!(matches!(r.push(&other), Err(Error::Invalid(_))));
    let close = DvcPdu::Close { channel_id: 3 };
    assert!(matches!(r.push(&close), Err(Error::Invalid(_))));
    assert_eq!(
        DvcReassembler::new(3, 100).push(&pdus[0]),
        Err(Error::TooLong("DVC message"))
    );
    // A Data PDU alone is a whole message.
    let mut r = DvcReassembler::new(3, 100);
    let d = DvcPdu::Data {
        channel_id: 3,
        data: vec![5],
    };
    assert_eq!(r.push(&d).unwrap(), Some(vec![5]));
}

fn on_wire(pdu: &DvcPdu) -> Vec<Vec<u8>> {
    encode_chunks(&pdu.encode().unwrap(), CHANNEL_CHUNK_LENGTH).unwrap()
}

fn deliver(r: &mut Reassembler, chunks: &[Vec<u8>], from: Sender) -> Vec<DvcPdu> {
    chunks
        .iter()
        .filter_map(|c| r.push(c).unwrap())
        .map(|m| DvcPdu::decode(&m, from).unwrap())
        .collect()
}

/// The row anchor: open a channel, move a message in both directions, close it, with every PDU
/// carried through the static-channel chunking of `rdpkit::channel` and back.
#[test]
fn channel_create_data_close() {
    // Static channel receive side: one reassembler per direction.
    let mut at_client = Reassembler::new(1 << 20);
    let mut at_server = Reassembler::new(1 << 20);

    // Capabilities (4.1.1 / 4.1.2).
    let caps = DvcPdu::decode(&CAPS_V2, Sender::Server).unwrap();
    let got = deliver(&mut at_client, &on_wire(&caps), Sender::Server);
    assert_eq!(got, [caps]);
    let rsp = DvcPdu::CapsResponse { version: 2 };
    let got = deliver(&mut at_server, &on_wire(&rsp), Sender::Client);
    assert_eq!(got, [rsp]);

    // Create (4.2.1 / 4.2.2).
    let create = DvcPdu::decode(&CREATE_REQ, Sender::Server).unwrap();
    let got = deliver(&mut at_client, &on_wire(&create), Sender::Server);
    assert_eq!(got, [create]);
    let created = DvcPdu::decode(&CREATE_RSP, Sender::Client).unwrap();
    let got = deliver(&mut at_server, &on_wire(&created), Sender::Client);
    assert_eq!(got, [created]);

    // A 3195-octet message server to client (4.3.1 / 4.3.2), a short one back.
    let msg: Vec<u8> = (0..3195u32)
        .map(|i| u8::try_from(i % 251).unwrap())
        .collect();
    let mut dvc = DvcReassembler::new(3, 1 << 20);
    let mut message = None;
    for pdu in fragment(3, &msg, DVC_MAX_PDU_LEN).unwrap() {
        for received in deliver(&mut at_client, &on_wire(&pdu), Sender::Server) {
            if let Some(m) = dvc.push(&received).unwrap() {
                message = Some(m);
            }
        }
    }
    assert_eq!(message, Some(msg));
    let reply = DvcPdu::Data {
        channel_id: 3,
        data: b"ok".to_vec(),
    };
    let back = deliver(&mut at_server, &on_wire(&reply), Sender::Client);
    let mut dvc_back = DvcReassembler::new(3, 16);
    assert_eq!(dvc_back.push(&back[0]).unwrap(), Some(b"ok".to_vec()));

    // Close (4.4.1); the same PDU answers it.
    let close = DvcPdu::decode(&CLOSE, Sender::Server).unwrap();
    let got = deliver(&mut at_client, &on_wire(&close), Sender::Server);
    assert_eq!(got, std::slice::from_ref(&close));
    let got = deliver(&mut at_server, &on_wire(&close), Sender::Client);
    assert_eq!(got, [close]);
}
