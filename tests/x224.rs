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
    long.routing = [vec![b'x'; 270], b"\r\n".to_vec()].concat();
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

// The tests below were added after re-reading T.123 (01/2007) clause 8 and X.224 (11/1995)
// clause 13 against the pinned PDFs; ISO/IEC 8073:1997 carries the same text.

#[test]
fn tpkt_header_follows_t123_clause_8() {
    use rdpkit::x224::{decode_tpkt_header, encode_tpkt_header};
    // Octet 1 is 0000 0011, octet 2 reserved, octets 3 and 4 the whole-packet length.
    assert_eq!(encode_tpkt_header(3).unwrap(), [3, 0, 0, 7]);
    // Minimum TPKT length 7 (a TPDU of at least 3 octets), maximum 65535 (TPDU of 65531).
    assert_eq!(decode_tpkt_header(&[3, 0, 0, 7]), Ok(7));
    assert_eq!(
        decode_tpkt_header(&[3, 0, 0, 6]),
        Err(Error::Invalid("TPKT length"))
    );
    assert_eq!(encode_tpkt_header(65531).unwrap(), [3, 0, 0xff, 0xff]);
    assert_eq!(encode_tpkt_header(65532), Err(Error::TooLong("TPKT")));
    assert_eq!(decode_tpkt_header(&[3, 0, 0xff, 0xff]), Ok(65535));
    assert_eq!(
        decode_tpkt_header(&[2, 0, 0, 7]),
        Err(Error::Invalid("TPKT version"))
    );
}

#[test]
fn data_tpdu_header_bytes_follow_x224_13_7() {
    // 13.7.3: code 1111 000y (ROA 0 when not negotiated), EOT = bit 8 of octet 3, TPDU-NR =
    // bits 7 to 1 of octet 3 (zero in class 0); 13.2.1: LI = 2.
    let h = rdpkit::x224::DATA_TPDU_HEADER;
    assert_eq!(h, [0x02, 0xf0, 0x80]);
    assert_eq!(h[0], 2);
    assert_eq!(h[1] & 0xf0, 0xf0);
    assert_eq!(h[1] & 0x0f, 0);
    assert_eq!(h[2] >> 7, 1);
    assert_eq!(h[2] & 0x7f, 0);
}

#[test]
fn cr_fixed_part_follows_x224_13_3_3() {
    let req = ConnectionRequest {
        src_ref: 0x1234,
        routing: vec![],
        neg_req: None,
        correlation_id: None,
    };
    // LI 6, CR 1110 + CDT 0000, DST-REF 0, SRC-REF, class 0 with options 0000.
    assert_eq!(
        req.encode().unwrap(),
        [3, 0, 0, 11, 6, 0xe0, 0, 0, 0x12, 0x34, 0]
    );
}

fn token_request(token_len: usize) -> ConnectionRequest {
    // `token_len` counts the terminating CR LF.
    let mut routing = vec![b'x'; token_len - 2];
    routing.extend_from_slice(b"\r\n");
    ConnectionRequest {
        src_ref: 0,
        routing,
        neg_req: None,
        correlation_id: None,
    }
}

#[test]
fn cr_routing_token_beyond_128_octets_round_trips() {
    // MS-RDPBCGR 3.2.5.3.1 and 2.2.13.1: the token is opaque LoadBalanceInfo, so the bound is
    // the one-octet LI (X.224 13.2.1), not the 128 octets of X.224 13.3. A 134-octet token with an
    // rdpNegReq gives LI 6 + 134 + 8 = 148.
    let mut cr = token_request(134);
    cr.neg_req = Some(NegReq {
        flags: 0,
        requested_protocols: 3,
    });
    let bytes = cr.encode().unwrap();
    assert_eq!(bytes[4], 148);
    assert_eq!(bytes.len(), 4 + 149);
    assert_eq!(ConnectionRequest::decode(&bytes).unwrap(), cr);
}

#[test]
fn cr_length_indicator_maximum_is_254_for_encode_and_decode() {
    // LI 254: 6 fixed + 248 routing octets (with CR LF).
    let at_limit = token_request(248);
    let bytes = at_limit.encode().unwrap();
    assert_eq!(bytes[4], 254);
    assert_eq!(ConnectionRequest::decode(&bytes).unwrap(), at_limit);
    assert_eq!(token_request(249).encode(), Err(Error::TooLong("CR TPDU")));
    // decode agrees: LI 255 is reserved, and nothing above 254 can be expressed.
    let mut reserved = bytes;
    reserved[4] = 255;
    assert_eq!(
        ConnectionRequest::decode(&reserved),
        Err(Error::Invalid("length indicator"))
    );
}

#[test]
fn length_indicator_maximum_is_254_x224_13_2_1() {
    // 13.2.1: LI at most 254, 255 reserved. A CC has no 128-octet cap, so 248 variable octets
    // (LI 254) encode and 249 do not.
    let cc = |n: usize| ConnectionConfirm {
        dst_ref: 0,
        src_ref: 0,
        variable: vec![0; n],
    };
    let bytes = cc(248).encode().unwrap();
    assert_eq!(bytes[4], 254);
    assert_eq!(ConnectionConfirm::decode(&bytes).unwrap(), cc(248));
    assert_eq!(cc(249).encode(), Err(Error::TooLong("CC TPDU")));
    let mut reserved = bytes.clone();
    reserved[4] = 255;
    assert_eq!(
        ConnectionConfirm::decode(&reserved),
        Err(Error::Invalid("length indicator"))
    );
}

#[test]
fn cc_code_and_class_follow_x224_13_4_3() {
    let cc = ConnectionConfirm::with_neg_data(
        0x0102,
        0x0304,
        NegData::Response {
            flags: 0,
            selected_protocol: 0,
        },
    );
    let mut bytes = cc.encode().unwrap();
    // LI 14, CC 1101 + CDT 0000, DST-REF, SRC-REF, class 0.
    assert_eq!(&bytes[4..11], [14, 0xd0, 1, 2, 3, 4, 0]);
    // A class other than 0 is not something this codec speaks.
    bytes[10] = 0x20;
    assert_eq!(
        ConnectionConfirm::decode(&bytes),
        Err(Error::Unsupported("transport class other than 0"))
    );
}

#[test]
fn rdp_variable_part_is_not_an_x224_parameter_list() {
    // X.224 13.2.3 reads the variable part as code, length, value; "no parameter code uses bits
    // 8 and 7 with the value 00". RDP_NEG_REQ opens with type 0x01, which does. The crate
    // follows MS-RDPBCGR, so an X.224 TPDU size parameter (13.3.4 b: code 1100 0000, length 1,
    // value 0000 1011 for 2048 octets), which a CR receiver should ignore, is rejected here.
    let neg = ConnectionRequest {
        src_ref: 0,
        routing: vec![],
        neg_req: Some(NegReq {
            flags: 0,
            requested_protocols: 0,
        }),
        correlation_id: None,
    };
    assert_eq!(neg.encode().unwrap()[11] >> 6, 0b00);
    let mut tpdu_size = neg.encode().unwrap();
    tpdu_size.truncate(11);
    tpdu_size.extend_from_slice(&[0xc0, 0x01, 0x0b]);
    tpdu_size[3] = 14;
    tpdu_size[4] = 9;
    assert_eq!(
        ConnectionRequest::decode(&tpdu_size),
        Err(Error::Invalid("variable part"))
    );
}

#[test]
fn user_data_is_not_permitted_in_class_0_x224_13_3_5() {
    let mut bytes = ConnectionRequest {
        src_ref: 0,
        routing: vec![],
        neg_req: None,
        correlation_id: None,
    }
    .encode()
    .unwrap();
    bytes.push(0x55);
    bytes[3] += 1;
    assert_eq!(
        ConnectionRequest::decode(&bytes),
        Err(Error::Unsupported("user data"))
    );
}

/// `PROTOCOL_RDSTLS` (0x04) and `PROTOCOL_RDSAAD` (0x10) are plain bits of `requestedProtocols` and
/// values of `selectedProtocol` (MS-RDPBCGR 2.2.1.1.1, 2.2.1.2.1, 5.4.5.3.1, 5.4.5.4.1): they
/// travel through the request and the response with every other bit untouched, little-endian.
#[test]
fn rdstls_and_rds_aad_bits_travel_in_the_negotiation() {
    let req = ConnectionRequest {
        src_ref: 0,
        routing: Vec::new(),
        neg_req: Some(NegReq {
            flags: 0,
            requested_protocols: 0x01 | 0x04 | 0x10,
        }),
        correlation_id: None,
    };
    let bytes = req.encode().unwrap();
    assert_eq!(&bytes[bytes.len() - 8..], [1, 0, 8, 0, 0x15, 0, 0, 0]);
    assert_eq!(ConnectionRequest::decode(&bytes).unwrap(), req);
    for selected in [0x04_u32, 0x10] {
        let rsp = NegData::Response {
            flags: 0,
            selected_protocol: selected,
        };
        assert_eq!(
            rsp.to_bytes(),
            [2, 0, 8, 0, selected.to_le_bytes()[0], 0, 0, 0]
        );
        let cc = ConnectionConfirm::with_neg_data(0, 1, rsp);
        let decoded = ConnectionConfirm::decode(&cc.encode().unwrap()).unwrap();
        assert_eq!(decoded.neg_data(), Ok(Some(rsp)));
    }
}
