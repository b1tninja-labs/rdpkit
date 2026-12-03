//! Row `rdp.mcs`. The vectors are the annotated dumps in MS-RDPBCGR 4.1.3 (Connect Initial) and
//! 4.1.4 (Connect Response).

use rdpkit::Error;
use rdpkit::mcs::{ConnectInitial, ConnectResponse, DomainParameters, McsResult};

fn hex(s: &str) -> Vec<u8> {
    s.split_whitespace()
        .map(|b| u8::from_str_radix(b, 16).unwrap())
        .collect()
}

/// MS-RDPBCGR 4.1.3, 416 octets.
fn initial_dump() -> Vec<u8> {
    hex("03 00 01 a0 02 f0 80 7f 65 82 01 94 04 01 01 04
         01 01 01 01 ff 30 19 02 01 22 02 01 02 02 01 00
         02 01 01 02 01 00 02 01 01 02 02 ff ff 02 01 02
         30 19 02 01 01 02 01 01 02 01 01 02 01 01 02 01
         00 02 01 01 02 02 04 20 02 01 02 30 1c 02 02 ff
         ff 02 02 fc 17 02 02 ff ff 02 01 01 02 01 00 02
         01 01 02 02 ff ff 02 01 02 04 82 01 33 00 05 00
         14 7c 00 01 81 2a 00 08 00 10 00 01 c0 00 44 75
         63 61 81 1c 01 c0 d8 00 04 00 08 00 00 05 00 04
         01 ca 03 aa 09 04 00 00 ce 0e 00 00 45 00 4c 00
         54 00 4f 00 4e 00 53 00 2d 00 44 00 45 00 56 00
         32 00 00 00 00 00 00 00 00 00 00 00 04 00 00 00
         00 00 00 00 0c 00 00 00 00 00 00 00 00 00 00 00
         00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00
         00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00
         00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00
         00 00 00 00 00 00 00 00 01 ca 01 00 00 00 00 00
         18 00 07 00 01 00 36 00 39 00 37 00 31 00 32 00
         2d 00 37 00 38 00 33 00 2d 00 30 00 33 00 35 00
         37 00 39 00 37 00 34 00 2d 00 34 00 32 00 37 00
         31 00 34 00 00 00 00 00 00 00 00 00 00 00 00 00
         00 00 00 00 00 00 00 00 00 00 00 00 04 c0 0c 00
         0d 00 00 00 00 00 00 00 02 c0 0c 00 1b 00 00 00
         00 00 00 00 03 c0 2c 00 03 00 00 00 72 64 70 64
         72 00 00 00 00 00 80 80 63 6c 69 70 72 64 72 00
         00 00 a0 c0 72 64 70 73 6e 64 00 00 00 00 00 c0")
}

/// MS-RDPBCGR 4.1.4, 337 octets.
fn response_dump() -> Vec<u8> {
    hex("03 00 01 51 02 f0 80 7f 66 82 01 45 0a 01 00 02
         01 00 30 1a 02 01 22 02 01 03 02 01 00 02 01 01
         02 01 00 02 01 01 02 03 00 ff f8 02 01 02 04 82
         01 1f 00 05 00 14 7c 00 01 2a 14 76 0a 01 01 00
         01 c0 00 4d 63 44 6e 81 08 01 0c 0c 00 04 00 08
         00 00 00 00 00 03 0c 10 00 eb 03 03 00 ec 03 ed
         03 ee 03 00 00 02 0c ec 00 02 00 00 00 02 00 00
         00 20 00 00 00 b8 00 00 00 10 11 77 20 30 61 0a
         12 e4 34 a1 1e f2 c3 9f 31 7d a4 5f 01 89 34 96
         e0 ff 11 08 69 7f 1a c3 d2 01 00 00 00 01 00 00
         00 01 00 00 00 06 00 5c 00 52 53 41 31 48 00 00
         00 00 02 00 00 3f 00 00 00 01 00 01 00 cb 81 fe
         ba 6d 61 c3 55 05 d5 5f 2e 87 f8 71 94 d6 f1 a5
         cb f1 5f 0c 3d f8 70 02 96 c4 fb 9b c8 3c 2d 55
         ae e8 ff 32 75 ea 68 79 e5 a2 01 fd 31 a0 b1 1f
         55 a6 1f c1 f6 d1 83 88 63 26 56 12 bc 00 00 00
         00 00 00 00 00 08 00 48 00 e9 e1 d6 28 46 8b 4e
         f5 0a df fd ee 21 99 ac b4 e1 8f 5f 81 57 82 ef
         9d 96 52 63 27 18 29 db b3 4a fd 9a da 42 ad b5
         69 21 89 0e 1d c0 4c 1a a8 aa 71 3e 0f 54 b9 9a
         e4 99 68 3f 6c d6 76 84 61 00 00 00 00 00 00 00
         00")
}

fn params(v: [u32; 8]) -> DomainParameters {
    DomainParameters {
        max_channel_ids: v[0],
        max_user_ids: v[1],
        max_token_ids: v[2],
        num_priorities: v[3],
        min_throughput: v[4],
        max_height: v[5],
        max_mcs_pdu_size: v[6],
        protocol_version: v[7],
    }
}

#[test]
fn connect_initial_and_response_round_trip() {
    // Connect Initial: the dump writes 65535 as `02 02 ff ff` (unsigned), so it decodes but
    // re-encodes in the X.690 form with a padding octet.
    let dump = initial_dump();
    assert_eq!((dump.len(), dump[3]), (416, 0xa0));
    let ci = ConnectInitial::decode(&dump).unwrap();
    assert_eq!(ci.calling_domain_selector, [1]);
    assert_eq!(ci.called_domain_selector, [1]);
    assert!(ci.upward_flag);
    assert_eq!(ci.target_parameters, params([34, 2, 0, 1, 0, 1, 65535, 2]));
    assert_eq!(ci.minimum_parameters, params([1, 1, 1, 1, 0, 1, 1056, 2]));
    assert_eq!(
        ci.maximum_parameters,
        params([65535, 64535, 65535, 1, 0, 1, 65535, 2])
    );
    assert_eq!(ci.user_data.len(), 307);
    assert_eq!(&ci.user_data[..5], [0x00, 0x05, 0x00, 0x14, 0x7c]);
    let again = ci.encode().unwrap();
    assert_eq!(ConnectInitial::decode(&again).unwrap(), ci);
    assert_eq!(again.len(), dump.len() + 5);

    // Connect Response: byte-exact.
    let dump = response_dump();
    assert_eq!((dump.len(), dump[3]), (337, 0x51));
    let cr = ConnectResponse::decode(&dump).unwrap();
    assert_eq!(cr.result, McsResult::Successful);
    assert_eq!(cr.called_connect_id, 0);
    assert_eq!(cr.domain_parameters, params([34, 3, 0, 1, 0, 1, 65528, 2]));
    assert_eq!(cr.user_data.len(), 287);
    assert_eq!(cr.encode().unwrap(), dump);
}

#[test]
fn integer_forms() {
    // Values around the sign boundary survive a round trip.
    for v in [
        0,
        1,
        0x7f,
        0x80,
        0xff,
        0x100,
        0x7fff,
        0x8000,
        0xffff,
        0x7fff_ffff,
        u32::MAX,
    ] {
        let cr = ConnectResponse {
            result: McsResult::UserRejected,
            called_connect_id: v,
            domain_parameters: params([v; 8]),
            user_data: vec![],
        };
        assert_eq!(ConnectResponse::decode(&cr.encode().unwrap()).unwrap(), cr);
    }
}

#[test]
fn truncation_is_reported() {
    for dump in [initial_dump(), response_dump()] {
        for cut in [0, 3, 6, 8, 20, dump.len() - 1] {
            let r1 = ConnectInitial::decode(&dump[..cut]);
            let r2 = ConnectResponse::decode(&dump[..cut]);
            assert!(r1.is_err() && r2.is_err(), "cut {cut}");
        }
    }
    assert_eq!(
        ConnectResponse::decode(&response_dump()[..336]),
        Err(Error::Truncated)
    );
}

#[test]
fn wrong_tag_is_rejected() {
    // Response decoded as Initial and vice versa.
    assert_eq!(
        ConnectInitial::decode(&response_dump()),
        Err(Error::Invalid("BER tag"))
    );
    assert_eq!(
        ConnectResponse::decode(&initial_dump()),
        Err(Error::Invalid("BER tag"))
    );
    // `result` tag changed from ENUMERATED to INTEGER.
    let mut d = response_dump();
    d[12] = 0x02;
    assert_eq!(ConnectResponse::decode(&d), Err(Error::Invalid("BER tag")));
    // Not an X.224 Data TPDU.
    let mut d = response_dump();
    d[5] = 0xe0;
    assert_eq!(
        ConnectResponse::decode(&d),
        Err(Error::Invalid("X.224 Data TPDU"))
    );
}

#[test]
fn bad_lengths_are_rejected() {
    // Outer BER length larger than the packet.
    let mut d = response_dump();
    d[11] = 0x46;
    assert_eq!(ConnectResponse::decode(&d), Err(Error::Truncated));
    // Outer BER length smaller than the content: the body then runs short of userData.
    let mut d = response_dump();
    d[11] = 0x44;
    assert!(ConnectResponse::decode(&d).is_err());
    // Indefinite length form.
    let mut d = response_dump();
    d[9] = 0x80;
    assert_eq!(
        ConnectResponse::decode(&d),
        Err(Error::Invalid("indefinite BER length"))
    );
    // domainParameters sequence length wrong (26 -> 25): leaves one octet over.
    let mut d = response_dump();
    d[19] = 0x19;
    assert!(ConnectResponse::decode(&d).is_err());
    // Trailing octet after the TPKT.
    let mut d = response_dump();
    d.push(0);
    assert_eq!(
        ConnectResponse::decode(&d),
        Err(Error::Invalid("trailing octets after TPKT"))
    );
    // Result value outside the enumeration.
    let mut d = response_dump();
    d[14] = 16;
    assert_eq!(
        ConnectResponse::decode(&d),
        Err(Error::Invalid("Result value"))
    );
    // Zero-length INTEGER (calledConnectId).
    let mut d = response_dump();
    d[16] = 0;
    assert!(ConnectResponse::decode(&d).is_err());
}

#[test]
fn encode_reports_oversize() {
    let ci = ConnectInitial {
        calling_domain_selector: vec![1],
        called_domain_selector: vec![1],
        upward_flag: false,
        target_parameters: params([0; 8]),
        minimum_parameters: params([0; 8]),
        maximum_parameters: params([0; 8]),
        user_data: vec![0; 70_000],
    };
    assert_eq!(ci.encode(), Err(Error::TooLong("TPKT")));
}

/// A minimal Connect-Response (T.125 clause 7) with `called_id` as the raw `calledConnectId`
/// TLV, so a test can feed INTEGER spellings the encoder never writes. Short lengths only.
fn response_with_called_id(called_id: &[u8]) -> Vec<u8> {
    let mut seq = vec![0x30, 24];
    for _ in 0..8 {
        seq.extend_from_slice(&[0x02, 0x01, 0x01]);
    }
    let mut body = vec![0x0a, 0x01, 0x00];
    body.extend_from_slice(called_id);
    body.extend_from_slice(&seq);
    body.extend_from_slice(&[0x04, 0x00]);
    let mut pdu = vec![0x7f, 0x66, u8::try_from(body.len()).unwrap()];
    pdu.extend_from_slice(&body);
    let mut out = vec![0x03, 0x00, 0x00, u8::try_from(4 + 3 + pdu.len()).unwrap()];
    out.extend_from_slice(&[0x02, 0xf0, 0x80]);
    out.extend_from_slice(&pdu);
    out
}

#[test]
fn integer_65535_dump_form_is_accepted_and_x690_form_is_written() {
    // T.125 clause 7: `INTEGER (0..MAX)`. X.690 8.3.3 makes the contents a two's-complement
    // number and 8.3.2 forbids a redundant leading octet, so 65535 is `00 ff ff` and the
    // MS-RDPBCGR 4.1.3 spelling `ff ff` is -1: not canonical. The decoder still reads it as the
    // unsigned value; the encoder never writes it.
    let canonical = response_with_called_id(&[0x02, 0x03, 0x00, 0xff, 0xff]);
    let dump_form = response_with_called_id(&[0x02, 0x02, 0xff, 0xff]);
    let a = ConnectResponse::decode(&canonical).unwrap();
    let b = ConnectResponse::decode(&dump_form).unwrap();
    assert_eq!(a.called_connect_id, 65535);
    assert_eq!(a, b);
    assert_eq!(a.encode().unwrap(), canonical);
    assert_ne!(a.encode().unwrap(), dump_form);
}

#[test]
fn integer_padding_follows_x690_8_3_2() {
    // X.690 8.3.2: first octet and bit 8 of the second shall not be all zero (or all ones).
    // 128 needs one leading zero, 127 none, 256 none.
    for (v, tlv) in [
        (127_u32, &[0x02, 0x01, 0x7f][..]),
        (128, &[0x02, 0x02, 0x00, 0x80]),
        (255, &[0x02, 0x02, 0x00, 0xff]),
        (256, &[0x02, 0x02, 0x01, 0x00]),
        (32768, &[0x02, 0x03, 0x00, 0x80, 0x00]),
    ] {
        let pdu = response_with_called_id(tlv);
        let cr = ConnectResponse::decode(&pdu).unwrap();
        assert_eq!(cr.called_connect_id, v);
        assert_eq!(cr.encode().unwrap(), pdu);
    }
    // Redundant leading zero (`00 7f`, `00 00 ff`) breaks 8.3.2 and is rejected.
    for tlv in [
        &[0x02, 0x02, 0x00, 0x7f][..],
        &[0x02, 0x03, 0x00, 0x00, 0xff],
    ] {
        assert_eq!(
            ConnectResponse::decode(&response_with_called_id(tlv)),
            Err(Error::Invalid("redundant INTEGER padding"))
        );
    }
}

#[test]
fn padded_integer_is_not_ber_and_stays_rejected() {
    // X.690 8.3.2 is in clause 8, which BER shares: the minimal form is required in BER as well as
    // DER (8.1.3.5 note 2 grants a sender's option for the length octets only, not for INTEGER).
    // `02 04 00 00 ff ff` is therefore not BER and is rejected; the minimal spelling
    // `02 03 00 ff ff` is what the encoder writes.
    let padded = response_with_called_id(&[0x02, 0x04, 0x00, 0x00, 0xff, 0xff]);
    assert_eq!(
        ConnectResponse::decode(&padded),
        Err(Error::Invalid("redundant INTEGER padding"))
    );
    let minimal = response_with_called_id(&[0x02, 0x03, 0x00, 0xff, 0xff]);
    assert_eq!(
        ConnectResponse::decode(&minimal).unwrap().encode().unwrap(),
        minimal
    );
}

#[test]
fn domain_parameters_field_order_follows_t125_clause_7() {
    // T.125 clause 7 `DomainParameters`: maxChannelIds, maxUserIds, maxTokenIds, numPriorities,
    // minThroughput, maxHeight, maxMCSPDUsize, protocolVersion (confirmed with the text
    // extracted in raw mode; layout mode garbles this block).
    let cr = ConnectResponse {
        result: McsResult::Successful,
        called_connect_id: 0,
        domain_parameters: params([1, 2, 3, 4, 5, 6, 7, 8]),
        user_data: vec![],
    };
    let bytes = cr.encode().unwrap();
    let seq: Vec<u8> = (1..=8).flat_map(|v| [0x02, 0x01, v]).collect();
    let mut want = vec![0x30, 24];
    want.extend_from_slice(&seq);
    assert!(bytes.windows(want.len()).any(|w| w == want));
}

#[test]
fn application_tags_are_high_tag_number_form() {
    // T.125 clause 7: Connect-Initial is [APPLICATION 101], Connect-Response [APPLICATION 102],
    // both IMPLICIT SEQUENCE. X.690 8.1.2.4: a tag number of 31 or more takes a leading octet
    // (class application 01, constructed 1, number bits 11111 = 0x7f) and then the number, 101 =
    // 0x65 and 102 = 0x66.
    let cr = response_with_called_id(&[0x02, 0x01, 0x00]);
    assert_eq!(&cr[7..9], [0x7f, 0x66]);
    assert_eq!(cr[7] >> 6, 0b01);
    assert_eq!(cr[7] & 0x20, 0x20);
    assert_eq!(cr[7] & 0x1f, 0x1f);
    let ci = initial_dump();
    assert_eq!(&ci[7..9], [0x7f, 0x65]);
}

#[test]
fn result_enumeration_is_zero_to_fifteen() {
    // T.125 clause 7 `Result ::= ENUMERATED` rt-successful (0) to rt-user-rejected (15); X.690
    // 8.4 encodes an ENUMERATED as an INTEGER. Sixteen is not in the BER-version type.
    for v in 0..=15_u8 {
        let mut d = response_with_called_id(&[0x02, 0x01, 0x00]);
        d[12] = v;
        assert_eq!(ConnectResponse::decode(&d).unwrap().result as u8, v);
    }
    let mut d = response_with_called_id(&[0x02, 0x01, 0x00]);
    d[12] = 16;
    assert_eq!(
        ConnectResponse::decode(&d),
        Err(Error::Invalid("Result value"))
    );
}

#[test]
fn data_tpdu_header_is_class_0_dt_with_eot() {
    // X.224 13.7.3: octet 2 is 1111 000y with ROA 0, octet 3 is EOT (bit 8) and TPDU-NR (bits 7
    // to 1, zero in class 0); 13.2.1: LI is 2 for this two-octet header. A TPDU with EOT clear
    // continues a TSDU, which this crate does not reassemble.
    let d = response_with_called_id(&[0x02, 0x01, 0x00]);
    assert_eq!(&d[4..7], [0x02, 0xf0, 0x80]);
    assert_eq!(ConnectResponse::decode(&d).unwrap().called_connect_id, 0);
    let mut no_eot = d.clone();
    no_eot[6] = 0x00;
    assert_eq!(
        ConnectResponse::decode(&no_eot),
        Err(Error::Invalid("X.224 Data TPDU"))
    );
}
