//! Row `rdp.x224`. The vector is the annotated dump in MS-RDPBCGR 4.1.1.

use rdpkit::Error;
use rdpkit::x224::{
    CORRELATION_INFO_PRESENT, ConnectionConfirm, ConnectionRequest, NegData, NegReq,
};

const DUMP: [u8; 44] = [
    0x03, 0x00, 0x00, 0x2c, 0x27, 0xe0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x43, 0x6f, 0x6f, 0x6b, 0x69,
    0x65, 0x3a, 0x20, 0x6d, 0x73, 0x74, 0x73, 0x68, 0x61, 0x73, 0x68, 0x3d, 0x65, 0x6c, 0x74, 0x6f,
    0x6e, 0x73, 0x0d, 0x0a, 0x01, 0x00, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00,
];

fn dump_request() -> ConnectionRequest {
    ConnectionRequest {
        src_ref: 0,
        routing: b"Cookie: mstshash=eltons\r\n".to_vec(),
        neg_req: Some(NegReq {
            flags: 0,
            requested_protocols: 0,
        }),
        correlation_id: None,
    }
}

#[test]
fn connection_request_round_trips() {
    let req = dump_request();
    assert_eq!(req.encode().unwrap(), DUMP);
    assert_eq!(ConnectionRequest::decode(&DUMP).unwrap(), req);
}

#[test]
fn request_without_variable_part_round_trips() {
    let req = ConnectionRequest {
        src_ref: 0x1234,
        routing: Vec::new(),
        neg_req: None,
        correlation_id: None,
    };
    let bytes = req.encode().unwrap();
    assert_eq!(bytes, [3, 0, 0, 11, 6, 0xe0, 0, 0, 0x12, 0x34, 0]);
    assert_eq!(ConnectionRequest::decode(&bytes).unwrap(), req);
}

#[test]
fn neg_req_without_cookie_decodes_little_endian() {
    let req = ConnectionRequest {
        src_ref: 0,
        routing: Vec::new(),
        neg_req: Some(NegReq {
            flags: 0x01,
            requested_protocols: 0x0000_000b,
        }),
        correlation_id: None,
    };
    let bytes = req.encode().unwrap();
    assert_eq!(&bytes[11..], [1, 1, 8, 0, 0x0b, 0, 0, 0]);
    assert_eq!(ConnectionRequest::decode(&bytes).unwrap(), req);
}

#[test]
fn malformed_requests_are_rejected() {
    assert_eq!(
        ConnectionRequest::decode(&DUMP[..20]),
        Err(Error::Truncated)
    );
    let mut bad = DUMP;
    bad[0] = 4;
    assert!(matches!(
        ConnectionRequest::decode(&bad),
        Err(Error::Invalid(_))
    ));
    let mut bad = DUMP;
    bad[5] = 0xd0;
    assert!(matches!(
        ConnectionRequest::decode(&bad),
        Err(Error::Invalid(_))
    ));
    let mut bad = DUMP;
    bad[10] = 0x40; // class 4
    assert!(matches!(
        ConnectionRequest::decode(&bad),
        Err(Error::Unsupported(_))
    ));
    let mut long = dump_request();
    long.routing = b"x\r\n".repeat(50);
    assert!(matches!(long.encode(), Err(Error::TooLong(_))));
}

#[test]
fn connection_confirm_round_trips() {
    let cc = ConnectionConfirm {
        dst_ref: 0,
        src_ref: 0x1234,
        variable: Vec::new(),
    };
    let bytes = cc.encode().unwrap();
    assert_eq!(bytes, [3, 0, 0, 11, 6, 0xd0, 0, 0, 0x12, 0x34, 0]);
    assert_eq!(ConnectionConfirm::decode(&bytes).unwrap(), cc);
    assert!(matches!(
        ConnectionConfirm::decode(&DUMP),
        Err(Error::Invalid(_))
    ));
}

#[test]
fn negotiation_response_and_failure_round_trip() {
    let rsp = NegData::Response {
        flags: 0x01,
        selected_protocol: 2,
    };
    assert_eq!(rsp.to_bytes(), [2, 1, 8, 0, 2, 0, 0, 0]);
    let cc = ConnectionConfirm::with_neg_data(0, 0x1234, rsp);
    let bytes = cc.encode().unwrap();
    assert_eq!(&bytes[..4], [3, 0, 0, 19]);
    assert_eq!(
        ConnectionConfirm::decode(&bytes).unwrap().neg_data(),
        Ok(Some(rsp))
    );
    let fail = NegData::Failure { failure_code: 5 };
    assert_eq!(fail.to_bytes(), [3, 0, 8, 0, 5, 0, 0, 0]);
    assert_eq!(NegData::from_bytes(&fail.to_bytes()), Ok(fail));
    assert!(NegData::from_bytes(&[3, 1, 8, 0, 5, 0, 0, 0]).is_err());
    assert!(NegData::from_bytes(&[9, 0, 8, 0, 0, 0, 0, 0]).is_err());
    assert!(NegData::from_bytes(&[2, 0, 8, 0]).is_err());
}

#[test]
fn correlation_info_round_trips_and_must_match_its_flag() {
    let mut id = [0xAA; 16];
    id[3] = 0x0D; // a CR LF in the id must not be taken for the routing terminator
    id[4] = 0x0A;
    let req = ConnectionRequest {
        src_ref: 0,
        routing: Vec::new(),
        neg_req: Some(NegReq {
            flags: CORRELATION_INFO_PRESENT,
            requested_protocols: 3,
        }),
        correlation_id: Some(id),
    };
    let bytes = req.encode().unwrap();
    assert_eq!(bytes.len(), 4 + 7 + 8 + 36);
    assert_eq!(&bytes[19..23], [6, 0, 36, 0]);
    assert_eq!(ConnectionRequest::decode(&bytes).unwrap(), req);

    let mut no_flag = req.clone();
    no_flag.neg_req = Some(NegReq {
        flags: 0,
        requested_protocols: 3,
    });
    assert!(matches!(no_flag.encode(), Err(Error::Invalid(_))));
    let mut no_id = req;
    no_id.correlation_id = None;
    assert!(matches!(no_id.encode(), Err(Error::Invalid(_))));

    let mut dirty = bytes;
    *dirty.last_mut().unwrap() = 1; // reserved field must be zero
    assert!(matches!(
        ConnectionRequest::decode(&dirty),
        Err(Error::Invalid(_))
    ));
}
